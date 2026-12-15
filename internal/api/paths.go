package api

import (
	"cmp"
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// pathReprobeInterval is how often RunPathProbe tries the routes ranked
// above the active one. It is a var so tests shorten it.
var pathReprobeInterval = 60 * time.Second

// discoveryInterval is the least time between the starts of two discovery
// runs. It is a var so tests shorten it.
var discoveryInterval = 60 * time.Second

// discoveryTimeout bounds one discovery run. It is a var so tests shorten
// it.
var discoveryTimeout = 5 * time.Second

// Discoverer finds uplink Nodes on the site's network for the control
// plane at controlPlane, a host:port, in the order they are to be tried.
type Discoverer interface {
	Discover(ctx context.Context, controlPlane string) []UplinkRoute
}

// UplinkRoute is an uplink Node the client may reach the control plane
// through: from the local configuration (api.uplinks), from the pull's
// uplinks list, or discovered on the site's network.
type UplinkRoute struct {
	NodeID      string   // lowercase UUID
	Addresses   []string // 1 to 8, tried in order
	Port        int
	Priority    int
	Fingerprint [32]byte
	KeyName     string // empty: no Proxy-Authorization
	KeySecret   string
	Local       bool // from api.uplinks
	// Retained marks a route kept while it is the active one although the
	// pull no longer lists it usable. One passed while it is not the active
	// route is not ranked.
	Retained bool
	// Discovered is the source of a discovered route, "dns" or "mdns", and
	// empty for a local or pull route.
	Discovered string
}

// route is one ranked path to the control plane: route 0, the direct
// connection or the proxy, with a nil uplink, or an uplink Node.
type route struct {
	kind   string
	uplink *UplinkRoute
}

// routeID is a route's identity: its kind, and for an uplink route the
// node id and whether it comes from the local configuration or from a
// discovery, so a discovered route and a local or pull route for one
// uplink Node are two routes.
type routeID struct {
	kind       string
	nodeID     string
	local      bool
	discovered bool
}

func (r *route) id() routeID {
	if r.uplink == nil {
		return routeID{kind: r.kind}
	}
	return routeID{kind: r.kind, nodeID: r.uplink.NodeID, local: r.uplink.Local, discovered: r.uplink.Discovered != ""}
}

// pathKey is what a pathConn compares with the active route: the route's
// identity and, for route 0, the route itself, which SetProxy replaces with
// a route of the same identity when one proxy follows another. An uplink
// route is compared by identity alone, because every ranking builds its
// uplink routes anew.
type pathKey struct {
	id   routeID
	zero *route
}

// key returns r's pathKey.
func (r *route) key() pathKey {
	if r.uplink == nil {
		return pathKey{id: r.id(), zero: r}
	}
	return pathKey{id: r.id()}
}

// path is the heartbeat's form of r.
func (r *route) path() ControlPlanePath {
	if r.uplink == nil {
		return ControlPlanePath{Kind: r.kind}
	}
	return ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: r.uplink.NodeID}
}

// pathAttrs are the log attributes that name r, with the uplink Node's id
// for an uplink route under idKey and, for a discovered one, its source
// under discoveredKey.
func (r *route) pathAttrs(kindKey, idKey, discoveredKey string) []any {
	attrs := []any{kindKey, r.kind}
	if r.uplink != nil {
		attrs = append(attrs, idKey, r.uplink.NodeID)
		if r.uplink.Discovered != "" {
			attrs = append(attrs, discoveredKey, r.uplink.Discovered)
		}
	}
	return attrs
}

// walkRun is a walk in progress. done is closed when it ends, and found
// then reports whether it made a route active.
type walkRun struct {
	done  chan struct{}
	found bool
}

// paths is the client's ranking of its routes and the active one. mu
// guards every field; walkMu serializes the walks, their discovery runs and
// the probe, which dial and discover without holding mu.
type paths struct {
	walkMu sync.Mutex

	mu     sync.Mutex
	route0 *route
	nodeID string
	local  []UplinkRoute
	pulled []UplinkRoute
	ranked []*route
	active *route
	// gen counts the changes of the active route, so a dial that failed on
	// a route since replaced knows it.
	gen uint64
	// failing holds the routes whose failure was logged and that have not
	// worked since.
	failing map[routeID]bool
	// unreachable is set when a walk found no route that works, and
	// cleared by the next dial that succeeds.
	unreachable bool
	walk        *walkRun
	// activeKey is the key of the active route, set with it under mu and
	// read without mu by the first write of each request on a pathConn.
	activeKey atomic.Pointer[pathKey]
	// wake signals RunPathProbe, without blocking, on every SetUplinks,
	// SetUplinkChoice, SetProxy and SetDiscoverer(nil).
	wake chan struct{}
	// skipVerify is set for a client that skips the verification of the
	// control plane's certificate, which ranks no uplink route, and
	// skipWarned holds the sorted node ids SetUplinks last warned about.
	skipVerify bool
	skipWarned []string
	// discoverer finds uplink Nodes when every ranked route failed; nil
	// finds none. discovered holds the routes of the last discovery run in
	// the order it returned them, and discoveredAt when that run started,
	// zero before the first. contradicted holds the discovered routes the
	// last ranking left out because a local or pull route has their node
	// id and another fingerprint. discovererGen counts the SetDiscoverer
	// calls, so a run that started before one stores nothing.
	discoverer    Discoverer
	discovered    []UplinkRoute
	discoveredAt  time.Time
	contradicted  []UplinkRoute
	discovererGen uint64
	// choice is the uplink choice, the node ids of the pull routes to rank
	// in the order to try them, and nil for none; see SetUplinkChoice.
	choice []string
}

// initPaths ranks route 0 and the local uplink routes and makes route 0
// active.
func (c *ControlPlane) initPaths(kind string, local []UplinkRoute) {
	p := &c.paths
	p.route0 = &route{kind: kind}
	p.local = local
	p.failing = map[routeID]bool{}
	p.wake = make(chan struct{}, 1)
	p.active = p.route0
	c.rerankLocked()
}

// rankLocked ranks the routes: route 0 first, then the local and pull
// routes by priority, pull routes before local routes at equal priority,
// then by node id, and last the discovered routes in the order the
// discovery returned them, whatever their priority. A route for the node
// itself is never ranked, nor is a retained route other than the active
// one, nor any uplink route while skipVerify is set: without verification
// the uplink Node would hold the TLS session.
//
// With an uplink choice the pull routes the choice names come right after
// route 0, in the choice's order, then the local routes by priority and
// node id, then the discovered routes. A pull route the choice does not
// name is not ranked, retained or not, and neither is a discovered route
// resolved to the node of such a route.
//
// A discovered route is resolved first against the local and pull routes,
// retained ones and the node's own included, in rank order without the
// choice: when its fingerprint is one of theirs it takes the node id and
// the access key of the first such route; otherwise, when its node id is
// one of theirs, it is not ranked and goes to contradicted; otherwise it
// keeps its node id and holds no key. A second discovered route of an
// identity already ranked is not ranked.
//
// A route of the active route's identity becomes the active route, so the
// active route takes new addresses, port, pin and key; when none is left,
// the top route becomes active.
func (p *paths) rankLocked() {
	activeID := p.active.id()
	var chosen, ups []*route
	add := func(routes []UplinkRoute, pulled bool) {
		if p.skipVerify {
			return
		}
		for i := range routes {
			u := &routes[i]
			r := &route{kind: ControlPlanePathUplink, uplink: u}
			if u.NodeID == p.nodeID || (u.Retained && r.id() != activeID) {
				continue
			}
			switch {
			case !pulled || p.choice == nil:
				ups = append(ups, r)
			case slices.Contains(p.choice, u.NodeID):
				chosen = append(chosen, r)
			}
		}
	}
	add(p.pulled, true)
	add(p.local, false)
	slices.SortStableFunc(chosen, func(a, b *route) int {
		return cmp.Compare(slices.Index(p.choice, a.uplink.NodeID), slices.Index(p.choice, b.uplink.NodeID))
	})
	slices.SortStableFunc(ups, func(a, b *route) int { return compareUplinks(a.uplink, b.uplink) })
	p.ranked = append([]*route{p.route0}, chosen...)
	p.ranked = append(p.ranked, ups...)
	p.contradicted = nil
	if !p.skipVerify {
		p.rankDiscoveredLocked()
	}
	for _, r := range p.ranked {
		if r.id() == activeID {
			p.active = r
			return
		}
	}
	p.active = p.route0
	p.gen++
}

// compareUplinks orders local and pull routes: by priority, pull routes
// before local routes at equal priority, then by node id.
func compareUplinks(a, b *UplinkRoute) int {
	return cmp.Or(
		cmp.Compare(a.Priority, b.Priority),
		compareBool(a.Local, b.Local),
		strings.Compare(a.NodeID, b.NodeID),
	)
}

// rankDiscoveredLocked appends the discovered routes to p.ranked, resolved
// against the local and pull routes as rankLocked describes, and fills
// p.contradicted. p.mu is held.
func (p *paths) rankDiscoveredLocked() {
	known := make([]*UplinkRoute, 0, len(p.pulled)+len(p.local))
	for i := range p.pulled {
		known = append(known, &p.pulled[i])
	}
	for i := range p.local {
		known = append(known, &p.local[i])
	}
	slices.SortStableFunc(known, compareUplinks)

	for i := range p.discovered {
		u := p.discovered[i]
		k := slices.IndexFunc(known, func(k *UplinkRoute) bool { return k.Fingerprint == u.Fingerprint })
		switch {
		case k >= 0:
			u.NodeID, u.KeyName, u.KeySecret = known[k].NodeID, known[k].KeyName, known[k].KeySecret
		case slices.ContainsFunc(known, func(k *UplinkRoute) bool { return k.NodeID == u.NodeID }):
			p.contradicted = append(p.contradicted, u)
			continue
		default:
			u.KeyName, u.KeySecret = "", ""
		}
		if u.NodeID == p.nodeID || p.unchosenLocked(u.NodeID) {
			continue
		}
		r := &route{kind: ControlPlanePathUplink, uplink: &u}
		if slices.ContainsFunc(p.ranked, func(q *route) bool { return q.id() == r.id() }) {
			continue
		}
		p.ranked = append(p.ranked, r)
	}
}

// unchosenLocked reports whether an uplink choice is set and leaves out a
// pull route of nodeID. p.mu is held.
func (p *paths) unchosenLocked(nodeID string) bool {
	return p.choice != nil && !slices.Contains(p.choice, nodeID) &&
		slices.ContainsFunc(p.pulled, func(u UplinkRoute) bool { return u.NodeID == nodeID })
}

// compareBool orders false before true.
func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case !a:
		return -1
	default:
		return 1
	}
}

// SetUplinks replaces the pull's uplink routes with routes, and keeps the
// local ones. The active route stays active when the new ranking holds a
// route of its identity, and takes that route's addresses, port, pin and
// key; otherwise the top route becomes active. It wakes RunPathProbe. It is
// safe for concurrent use.
//
// A client that skips the certificate verification keeps the routes, so a
// restart with verification on uses them, and ranks none of them. It warns
// when the list holds node ids other than the ones it last warned about.
func (c *ControlPlane) SetUplinks(routes []UplinkRoute) {
	pulled := make([]UplinkRoute, len(routes))
	ids := make([]string, len(routes))
	for i, r := range routes {
		r.Addresses = slices.Clone(r.Addresses)
		r.Local = false
		pulled[i] = r
		ids[i] = r.NodeID
	}
	slices.Sort(ids)
	p := &c.paths
	p.mu.Lock()
	p.pulled = pulled
	changed := c.rerankLocked()
	warn := p.skipVerify && len(ids) > 0 && !slices.Equal(ids, p.skipWarned)
	if warn {
		p.skipWarned = ids
	}
	p.mu.Unlock()
	if warn {
		c.logger.Warn("uplink Nodes not used: tls_insecure_skip_verify is set", "component", "api", "count", len(ids))
	}
	if changed {
		c.httpClient.CloseIdleConnections()
	}
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// SetNodeID sets the node's own id, whose uplink routes are never ranked:
// a heartbeat that named the node itself as its path would be refused. It
// is safe for concurrent use.
func (c *ControlPlane) SetNodeID(id string) {
	p := &c.paths
	p.mu.Lock()
	p.nodeID = strings.ToLower(id)
	changed := c.rerankLocked()
	p.mu.Unlock()
	if changed {
		c.httpClient.CloseIdleConnections()
	}
}

// SetUplinkChoice narrows and orders the pull's uplink routes to ids, the
// node ids of an uplink choice in the order to try them: the pull routes
// of those nodes rank right after route 0, in that order, and every other
// pull route is not ranked. A chosen node without a pull route is skipped,
// and a choice that names no pull route ranks none. The local routes rank
// after the chosen ones, and the discovered routes last; see rankLocked.
// nil removes the choice, and the pull routes rank by priority again.
//
// The active route stays active when the new ranking holds a route of its
// identity; otherwise the top route becomes active, and the idle
// connections are closed. It wakes RunPathProbe. A client that skips the
// certificate verification keeps the choice and ranks no uplink route. It
// is safe for concurrent use.
func (c *ControlPlane) SetUplinkChoice(ids []string) {
	var choice []string
	if ids != nil {
		choice = make([]string, len(ids))
		for i, id := range ids {
			choice[i] = strings.ToLower(id)
		}
	}
	p := &c.paths
	p.mu.Lock()
	p.choice = choice
	changed := c.rerankLocked()
	p.mu.Unlock()
	if changed {
		c.httpClient.CloseIdleConnections()
	}
	c.wakeProbe()
}

// SetDiscoverer makes d find uplink Nodes when every ranked route to the
// control plane has failed. A client discovers only with an https base URL
// and the certificate verification on. A discovery run that started
// before the call stores nothing.
//
// nil removes the discoverer and drops the routes its runs found: the
// routes are ranked again without them, and a discoverer set later runs at
// the next failed dial. When the active route was a discovered one, route
// 0 becomes active and the idle connections are closed; RunPathProbe is
// woken. It is safe for concurrent use.
func (c *ControlPlane) SetDiscoverer(d Discoverer) {
	p := &c.paths
	p.mu.Lock()
	p.discoverer = d
	p.discovererGen++
	if d != nil {
		p.mu.Unlock()
		return
	}
	p.discovered = nil
	p.discoveredAt = time.Time{}
	changed := c.rerankLocked()
	p.mu.Unlock()
	if changed {
		c.httpClient.CloseIdleConnections()
	}
	c.wakeProbe()
}

// discoveryDueLocked reports whether a failed dial to the control plane
// runs a discovery: a discoverer is set, the client dials the control
// plane's TLS session itself (an https base URL) and verifies it, and no
// discovery started within discoveryInterval. dialControlPlane returns
// before it for a dial to any other address. p.mu is held.
func (c *ControlPlane) discoveryDueLocked() bool {
	p := &c.paths
	if p.discoverer == nil || c.cpAddress == "" || p.skipVerify {
		return false
	}
	return p.discoveredAt.IsZero() || time.Since(p.discoveredAt) >= discoveryInterval
}

// discover runs one discovery when it is due, and reports whether it ran.
// It is called under walkMu, with a ctx that no request cancels, and bounds
// the run with discoveryTimeout. The routes it found replace those of the
// last run, and the routes are ranked again; the active route keeps its
// identity as it does across SetUplinks. A run during which SetDiscoverer
// was called stores nothing. Each discovered route the ranking left out
// because it contradicts a local or pull route is logged here, once per
// run.
func (c *ControlPlane) discover(ctx context.Context) bool {
	p := &c.paths
	p.mu.Lock()
	if !c.discoveryDueLocked() {
		p.mu.Unlock()
		return false
	}
	d, gen := p.discoverer, p.discovererGen
	p.discoveredAt = time.Now()
	p.mu.Unlock()

	dctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	routes := d.Discover(dctx, c.cpAddress)
	cancel()
	found := make([]UplinkRoute, 0, len(routes))
	for _, r := range routes {
		if r.Discovered == "" {
			continue
		}
		r.Addresses = slices.Clone(r.Addresses)
		r.Local, r.Retained = false, false
		found = append(found, r)
	}

	p.mu.Lock()
	if p.discovererGen != gen {
		p.mu.Unlock()
		return true
	}
	p.discovered = found
	changed := c.rerankLocked()
	contradicted := slices.Clone(p.contradicted)
	p.mu.Unlock()
	for _, u := range contradicted {
		c.logger.Warn("discovered uplink Node contradicts a known one",
			"component", "api", "uplink_node_id", u.NodeID, "discovered", u.Discovered)
	}
	if changed {
		c.httpClient.CloseIdleConnections()
	}
	return true
}

// rerankLocked ranks the routes again and publishes the active route's
// path and key. It reports whether the active route changed its identity.
func (c *ControlPlane) rerankLocked() bool {
	p := &c.paths
	before := p.active.id()
	p.rankLocked()
	key := p.active.key()
	p.activeKey.Store(&key)
	path := p.active.path()
	c.pathValue.Store(&path)
	return p.active.id() != before
}

// replaceRoute0 makes z route 0. Routes are read without p.mu, so route 0
// is replaced by a new route of z's kind, never changed, and the new route
// is the active one when the old one was. A failure of the new route is
// logged even when the old one's was. The path and the active key are
// published, the idle connections are closed and RunPathProbe is woken.
func (c *ControlPlane) replaceRoute0(z *zeroRoute) {
	p := &c.paths
	p.mu.Lock()
	c.zero.Store(z)
	old := p.route0
	p.route0 = &route{kind: z.kind}
	if p.active == old {
		p.active = p.route0
	}
	delete(p.failing, old.id())
	delete(p.failing, p.route0.id())
	p.gen++
	c.rerankLocked()
	p.mu.Unlock()
	c.httpClient.CloseIdleConnections()
	c.wakeProbe()
}

// wakeProbe signals RunPathProbe without blocking.
func (c *ControlPlane) wakeProbe() {
	select {
	case c.paths.wake <- struct{}{}:
	default:
	}
}

// rankedPaths returns the ranked routes' paths, route 0 first.
func (c *ControlPlane) rankedPaths() []ControlPlanePath {
	p := &c.paths
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]ControlPlanePath, len(p.ranked))
	for i, r := range p.ranked {
		out[i] = r.path()
	}
	return out
}

// dialControlPlane is the transport's DialTLSContext: it returns a TLS
// connection to address, a host:port in the ASCII form net/http dials.
//
// A dial to the control plane's own host and port takes the active route.
// When that fails while more than one route is ranked, or a discovery is
// due, the dial walks the ranking: one walk at a time, it tries the other
// routes from the top, then runs the discovery when it is due and tries
// the routes it ranked, makes the first that works active and returns its
// connection; see walkPaths. A dial that fails while a walk runs waits for
// it, and its discovery, and then dials the route it found, once; one
// whose route was replaced while it dialed dials the new active route,
// once. When no route works the error joins every route's error in rank
// order. With one ranked route the route's error is returned as it is, and
// nothing is logged, unless a discovery found a route to try.
//
// A dial to any other host and port, such as an execution output upload
// URL, takes the active route once and never moves it: an uplink Node
// refuses a destination outside its list, and that refusal says nothing
// about the path. Neither does a dial whose ctx ended: it returns its error
// and moves nothing.
func (c *ControlPlane) dialControlPlane(ctx context.Context, _, address string) (net.Conn, error) {
	p := &c.paths
	p.mu.Lock()
	r, gen := p.active, p.gen
	p.mu.Unlock()

	conn, _, err := c.dialRoute(ctx, r, address)
	if address != c.cpAddress {
		return conn, err
	}
	if err == nil {
		c.routeWorked(r)
		return conn, nil
	}
	// net/http cancels the dial of a request that an idle connection served
	// meanwhile, or that gave up, when idle connections are closed. Nobody
	// waits for this dial, and its error says nothing about the route.
	if ctx.Err() != nil {
		return nil, err
	}

	p.mu.Lock()
	single := len(p.ranked) <= 1
	if single && p.walk == nil && !c.discoveryDueLocked() {
		p.mu.Unlock()
		return nil, err
	}
	if !single {
		c.routeFailedLocked(r, err)
	}
	if w := p.walk; w != nil {
		p.mu.Unlock()
		select {
		case <-w.done:
		case <-ctx.Done():
			return nil, err
		}
		if !w.found {
			return nil, err
		}
		p.mu.Lock()
		next := p.active
		p.mu.Unlock()
		return c.dialOnce(ctx, next, address)
	}
	if p.gen != gen {
		next := p.active
		p.mu.Unlock()
		return c.dialOnce(ctx, next, address)
	}
	w := &walkRun{done: make(chan struct{})}
	p.walk = w
	p.mu.Unlock()

	conn, err = c.walkPaths(ctx, address, r, err)

	p.mu.Lock()
	p.walk = nil
	w.found = err == nil
	close(w.done)
	p.mu.Unlock()
	return conn, err
}

// dialOnce dials address on r and records the result, without a walk.
func (c *ControlPlane) dialOnce(ctx context.Context, r *route, address string) (net.Conn, error) {
	conn, _, err := c.dialRoute(ctx, r, address)
	if err != nil {
		c.paths.mu.Lock()
		c.routeFailedLocked(r, err)
		c.paths.mu.Unlock()
		return nil, err
	}
	c.routeWorked(r)
	return conn, nil
}

// walkPaths tries the ranked routes from the top, except failed, whose
// error failedErr is, under walkMu. The first that works becomes active and
// its connection is returned.
//
// When none works it runs the discovery, when that is due, and then tries
// each route of the new ranking whose identity it has not tried, in rank
// order; the first that works becomes active with reason failover. A walk
// that started with one ranked route logs that route's failure before the
// first of them, and returns failedErr as it is, logging nothing, when the
// discovery did not run or gave it no route to try.
//
// Otherwise, when no route works, it returns the join of every ranked
// route's error in rank order, followed by those of the routes it tried
// that are no longer ranked, and logs that the control plane is unreachable
// with the number of ranked routes, once per run of such walks.
func (c *ControlPlane) walkPaths(ctx context.Context, address string, failed *route, failedErr error) (net.Conn, error) {
	p := &c.paths
	p.walkMu.Lock()
	defer p.walkMu.Unlock()

	// net/http cancels the dial of a request that gave up when idle
	// connections are closed. Other dials wait for this walk, so it goes on.
	ctx = context.WithoutCancel(ctx)
	p.mu.Lock()
	ranked := slices.Clone(p.ranked)
	p.mu.Unlock()

	// tried holds the error of each route the walk tried, in the order it
	// tried them, the failed route first.
	type attempt struct {
		id  routeID
		err error
	}
	tried := []attempt{{failed.id(), failedErr}}
	wasTried := func(id routeID) bool {
		return slices.ContainsFunc(tried, func(a attempt) bool { return a.id == id })
	}
	// try dials r and reports the connection, or records the failure.
	try := func(r *route) net.Conn {
		conn, dialed, err := c.dialRoute(ctx, r, address)
		if err != nil {
			p.mu.Lock()
			c.routeFailedLocked(r, err)
			p.mu.Unlock()
			tried = append(tried, attempt{r.id(), err})
			return nil
		}
		c.routeWorked(r)
		c.makeActive(r, dialed, "failover")
		return conn
	}

	for _, r := range ranked {
		if wasTried(r.id()) {
			continue
		}
		if conn := try(r); conn != nil {
			return conn, nil
		}
	}

	single := len(ranked) <= 1
	final := ranked
	triedNew := false
	if c.discover(ctx) {
		p.mu.Lock()
		final = slices.Clone(p.ranked)
		p.mu.Unlock()
		for _, r := range final {
			if wasTried(r.id()) {
				continue
			}
			if single && !triedNew {
				p.mu.Lock()
				c.routeFailedLocked(failed, failedErr)
				p.mu.Unlock()
			}
			triedNew = true
			if conn := try(r); conn != nil {
				return conn, nil
			}
		}
	}
	if single && !triedNew {
		return nil, failedErr
	}

	errs := make([]error, 0, len(tried))
	for _, r := range final {
		if i := slices.IndexFunc(tried, func(a attempt) bool { return a.id == r.id() }); i >= 0 {
			errs = append(errs, tried[i].err)
		}
	}
	for _, a := range tried {
		if !slices.ContainsFunc(final, func(r *route) bool { return r.id() == a.id }) {
			errs = append(errs, a.err)
		}
	}

	p.mu.Lock()
	logged := p.unreachable
	p.unreachable = true
	p.mu.Unlock()
	if !logged {
		c.logger.Warn("control plane unreachable on every path", "component", "api", "paths", len(final))
	}
	return nil, errors.Join(errs...)
}

// dialRoute dials address on r and returns the connection with the
// uplink address that carried it, empty for route 0. A connection to the
// control plane's own host and port is a pathConn of r.
func (c *ControlPlane) dialRoute(ctx context.Context, r *route, address string) (net.Conn, string, error) {
	var (
		conn   net.Conn
		dialed string
		err    error
	)
	if r.uplink == nil {
		conn, err = c.dialRoute0(ctx, address)
	} else {
		conn, dialed, err = c.dialUplink(ctx, r.uplink, address)
	}
	if err != nil || address != c.cpAddress {
		return conn, dialed, err
	}
	pc := &pathConn{Conn: conn, paths: &c.paths, key: r.key()}
	pc.check.Store(true)
	return pc, dialed, nil
}

// errPathChanged is the error of a write on a pathConn whose route is no
// longer the active one.
var errPathChanged = errors.New("api: the path to the control plane changed since the connection was made")

// pathConn is a connection to the control plane on the route whose key it
// holds. Once that route is no longer the active one, or route 0 was
// replaced, the first write of the connection's next request closes the
// connection and fails with nothing written.
//
// The guard keeps a connection on an earlier path from carrying a later
// request. Closing the idle connections misses one that is busy when the
// path changes: net/http hands it back to the pool when its response ends
// and reuses it. A request on such a connection fails before it sends a
// byte, and net/http retries a request that wrote nothing on a reused
// connection on a new one, which the active route carries; every request
// body of the client can be sent again. A new connection whose route went
// stale before its first write fails its request, which is not retried.
//
// The guard checks the first write of a request only. A request whose body
// is still being written when the path changes finishes on the route it
// started on, because net/http does not send a request with a body again
// once part of it was written. The connection speaks HTTP/1.1, which writes
// the next request only after it read the answer to the last one, so a
// write after a read that returned data starts a request. A response read before its request's body ended
// moves the check to the body's next write, which leaves the connection's
// next request unchecked.
//
// Read never fails for the guard, so a response in progress and an event
// stream end as they would have. A connection handed to a WebSocket is kept
// off the guard; see keep.
type pathConn struct {
	net.Conn
	paths *paths
	key   pathKey
	kept  atomic.Bool
	// check is set while the next write starts a request: when the
	// connection is made, and whenever Read returns data.
	check atomic.Bool
}

// Write writes b. The first write of a request fails, with nothing written,
// once the connection's route is no longer the active one, unless the
// connection was kept.
func (pc *pathConn) Write(b []byte) (int, error) {
	if pc.check.Swap(false) && !pc.kept.Load() && *pc.paths.activeKey.Load() != pc.key {
		_ = pc.Close()
		return 0, errPathChanged
	}
	return pc.Conn.Write(b)
}

// Read reads into b, and once it returned data marks the next write as the
// start of a request.
func (pc *pathConn) Read(b []byte) (int, error) {
	n, err := pc.Conn.Read(b)
	if n > 0 {
		pc.check.Store(true)
	}
	return n, err
}

// keep exempts the connection from the guard: it carries a WebSocket, which
// net/http never reuses and whose writes belong to a session that outlives
// any path change.
func (pc *pathConn) keep() {
	pc.kept.Store(true)
}

// routeFailedLocked logs the failure of r, once until it works again.
// p.mu is held.
func (c *ControlPlane) routeFailedLocked(r *route, err error) {
	p := &c.paths
	if p.failing[r.id()] {
		return
	}
	p.failing[r.id()] = true
	attrs := append([]any{"component", "api"}, r.pathAttrs("path", "uplink_node_id", "discovered")...)
	c.logger.Warn("control plane path failed", append(attrs, "error", err)...)
}

// routeWorked records that a dial on r reached the control plane, and
// logs that the control plane is reachable again after a walk found no
// route.
func (c *ControlPlane) routeWorked(r *route) {
	p := &c.paths
	p.mu.Lock()
	delete(p.failing, r.id())
	again := p.unreachable
	p.unreachable = false
	p.mu.Unlock()
	if again {
		attrs := append([]any{"component", "api"}, r.pathAttrs("path", "uplink_node_id", "discovered")...)
		c.logger.Info("control plane reachable again", attrs...)
	}
}

// makeActive makes the route of r's identity the active one, when one is
// still ranked, logs the change with reason and closes the idle
// connections, so none on the old route is used again. dialed is the
// uplink address that reached the control plane.
func (c *ControlPlane) makeActive(r *route, dialed, reason string) {
	p := &c.paths
	p.mu.Lock()
	from := p.active
	i := slices.IndexFunc(p.ranked, func(q *route) bool { return q.id() == r.id() })
	if i < 0 || from.id() == r.id() {
		p.mu.Unlock()
		return
	}
	p.active = p.ranked[i]
	p.gen++
	c.rerankLocked()
	p.mu.Unlock()

	attrs := append([]any{"component", "api"}, from.pathAttrs("from", "from_uplink_node_id", "from_discovered")...)
	attrs = append(attrs, r.pathAttrs("to", "to_uplink_node_id", "to_discovered")...)
	if r.uplink != nil {
		attrs = append(attrs, "address", dialed)
	}
	c.logger.Info("control plane path changed", append(attrs, "reason", reason)...)
	c.httpClient.CloseIdleConnections()
}

// RunPathProbe returns the client to a better path. Every
// pathReprobeInterval, and whenever SetUplinks, SetUplinkChoice, SetProxy
// or SetDiscoverer(nil) ran, it tries each route ranked above the active
// one, in order, with the dial requests use and under the walk's lock,
// closes the connection, and makes the first that works active. While the
// active route is the top one it dials nothing. It never runs a discovery.
// It returns when ctx ends.
func (c *ControlPlane) RunPathProbe(ctx context.Context) {
	ticker := time.NewTicker(pathReprobeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-c.paths.wake:
		}
		c.probePaths(ctx)
	}
}

// probePaths runs one probe of the routes ranked above the active one.
func (c *ControlPlane) probePaths(ctx context.Context) {
	p := &c.paths
	if len(c.routesAbove()) == 0 {
		return
	}
	p.walkMu.Lock()
	defer p.walkMu.Unlock()
	for _, r := range c.routesAbove() {
		if ctx.Err() != nil {
			return
		}
		conn, dialed, err := c.dialRoute(ctx, r, c.cpAddress)
		if err != nil {
			p.mu.Lock()
			c.routeFailedLocked(r, err)
			p.mu.Unlock()
			continue
		}
		conn.Close()
		c.routeWorked(r)
		c.makeActive(r, dialed, "preferred")
		return
	}
}

// routesAbove returns the routes ranked above the active one, top first.
func (c *ControlPlane) routesAbove() []*route {
	p := &c.paths
	p.mu.Lock()
	defer p.mu.Unlock()
	i := slices.Index(p.ranked, p.active)
	if i <= 0 {
		return nil
	}
	return slices.Clone(p.ranked[:i])
}
