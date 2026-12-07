package api

import (
	"cmp"
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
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
	// wake signals RunPathProbe, without blocking, on every SetUplinks.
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
	// id and another fingerprint.
	discoverer   Discoverer
	discovered   []UplinkRoute
	discoveredAt time.Time
	contradicted []UplinkRoute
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
	p.rankLocked()
	path := p.route0.path()
	c.pathValue.Store(&path)
}

// rankLocked ranks the routes: route 0 first, then the local and pull
// routes by priority, pull routes before local routes at equal priority,
// then by node id, and last the discovered routes in the order the
// discovery returned them, whatever their priority. A route for the node
// itself is never ranked, nor is a retained route other than the active
// one, nor any uplink route while skipVerify is set: without verification
// the uplink Node would hold the TLS session.
//
// A discovered route is resolved first against the local and pull routes,
// retained ones and the node's own included, in rank order: when its
// fingerprint is one of theirs it takes the node id and the access key of
// the first such route; otherwise, when its node id is one of theirs, it
// is not ranked and goes to contradicted; otherwise it keeps its node id
// and holds no key. A second discovered route of an identity already
// ranked is not ranked.
//
// A route of the active route's identity becomes the active route, so the
// active route takes new addresses, port, pin and key; when none is left,
// the top route becomes active.
func (p *paths) rankLocked() {
	activeID := p.active.id()
	var ups []*route
	add := func(routes []UplinkRoute) {
		if p.skipVerify {
			return
		}
		for i := range routes {
			u := &routes[i]
			r := &route{kind: ControlPlanePathUplink, uplink: u}
			if u.NodeID == p.nodeID || (u.Retained && r.id() != activeID) {
				continue
			}
			ups = append(ups, r)
		}
	}
	add(p.pulled)
	add(p.local)
	slices.SortStableFunc(ups, func(a, b *route) int { return compareUplinks(a.uplink, b.uplink) })
	p.ranked = append([]*route{p.route0}, ups...)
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
		if u.NodeID == p.nodeID {
			continue
		}
		r := &route{kind: ControlPlanePathUplink, uplink: &u}
		if slices.ContainsFunc(p.ranked, func(q *route) bool { return q.id() == r.id() }) {
			continue
		}
		p.ranked = append(p.ranked, r)
	}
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

// SetDiscoverer makes d find uplink Nodes when every ranked route to the
// control plane has failed; nil removes it. A client discovers only with an
// https base URL and the certificate verification on. It is safe for
// concurrent use.
func (c *ControlPlane) SetDiscoverer(d Discoverer) {
	p := &c.paths
	p.mu.Lock()
	p.discoverer = d
	p.mu.Unlock()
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
// identity as it does across SetUplinks. Each discovered route the ranking
// left out because it contradicts a local or pull route is logged here,
// once per run.
func (c *ControlPlane) discover(ctx context.Context) bool {
	p := &c.paths
	p.mu.Lock()
	if !c.discoveryDueLocked() {
		p.mu.Unlock()
		return false
	}
	d := p.discoverer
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
// path. It reports whether the active route changed its identity.
func (c *ControlPlane) rerankLocked() bool {
	p := &c.paths
	before := p.active.id()
	p.rankLocked()
	path := p.active.path()
	c.pathValue.Store(&path)
	return p.active.id() != before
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
// about the path.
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
// uplink address that carried it, empty for route 0.
func (c *ControlPlane) dialRoute(ctx context.Context, r *route, address string) (net.Conn, string, error) {
	if r.uplink == nil {
		conn, err := c.dialRoute0(ctx, address)
		return conn, "", err
	}
	return c.dialUplink(ctx, r.uplink, address)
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
// pathReprobeInterval, and whenever SetUplinks ran, it tries each route
// ranked above the active one, in order, with the dial requests use and
// under the walk's lock, closes the connection, and makes the first that
// works active. While the active route is the top one it dials nothing. It
// never runs a discovery. It returns when ctx ends.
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
