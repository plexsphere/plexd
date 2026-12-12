//go:build linux

package hostfw

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/google/nftables"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/pace"
)

// DefaultInterval is the time between two interval checks when
// Config.Interval is 0: the default heartbeat interval.
const DefaultInterval = 30 * time.Second

// settleDelay is how long a check waits after the first nftables change
// event of a burst; later events within it fold into the same check.
const settleDelay = time.Second

// The triggers a check logs in "host firewall opened for forwarding" and
// "host firewall opened for uplink connections". A change of the input port
// is a change of the set the guard keeps open, and checks with trigger
// paths.
const (
	triggerStart    = "start"
	triggerPaths    = "paths"
	triggerChange   = "nftables_change"
	triggerInterval = "interval"
)

// Config configures a Guard.
type Config struct {
	// PolicyEnabled is policy.enabled. Without plexd's forward chain behind
	// an accept, nothing of plexd's filters what passes, so with false the
	// guard opens nothing and only reports, with reason policy_disabled.
	PolicyEnabled bool
	// Open is policy.open_host_firewall. With false the guard opens nothing
	// and reports with reason opening_disabled.
	Open bool
	// Interval is the time between two interval checks, which also catch
	// changes of the legacy table; 0 reads as DefaultInterval.
	Interval time.Duration
	// InNetns runs every netlink and legacy call; nil calls them directly.
	// The real-kernel tests point it at a network namespace, as
	// nettest.Netns.Do does.
	InNetns func(func() error) error
}

// Guard keeps the paths plexd forwards open in the host firewall and
// reports the directions it may not or cannot open. It is safe for
// concurrent use: Add, Remove and Blocked may be called from any goroutine,
// and Run checks the firewall on its own.
//
// A check lists the foreign forward base chains (nftables_linux.go) and the
// legacy filter table (legacy_linux.go), evaluates every path against each
// of them (eval.go), and for each blocked direction:
//
//   - with PolicyEnabled false, reports its first blocker with
//     policy_disabled;
//   - otherwise, with Open false, reports it with opening_disabled;
//   - otherwise wants plexd's accept at the head of every nftables
//     blocker's target, and reports the first blocker that remains: a
//     legacy one as legacy_backend, an nftables one whose insert failed as
//     open_failed.
//
// It then deletes every plexd rule that is not wanted and duplicates of a
// wanted one, and inserts every wanted rule that is missing. A wanted rule
// that exists is left alone, so a plexd that was killed and starts again
// leaves no gap, unless a rule above it drops its direction: then it goes
// back to the head of its chain.
//
// The log lines are transitions only: Info "host firewall opened for
// forwarding" for each path an inserted accept opens, Info "host firewall
// accept removed" for each deleted one, Warn "host firewall drops forwarded
// traffic" when a direction enters the report or its entry changes, with
// the rule an operator would add, and Info "host firewall no longer drops
// forwarded traffic" when it leaves the report while its path is still
// wanted. They carry component=hostfw.
//
// The input port (SetInputPort) is checked the same way against every
// foreign filter base chain on the input hook, for each of its sources the
// chain's table sees and each of its interfaces, with one accept per source
// at the head of each chain that drops it, commented "plexd uplink <port>
// <prefix>". Its blocks are logged with Warn "host firewall drops uplink
// connections", Info "host firewall opened for uplink connections" and
// Info "host firewall no longer drops uplink connections", and never enter
// Blocked: the heartbeat's report has no kind for them.
type Guard struct {
	cfg    Config
	logger *slog.Logger

	// conn, subscribe, legacy and ifindex are the guard's view of the
	// kernel; tests replace them.
	conn      nftConn
	subscribe func() (<-chan *nftables.MonitorEvent, func(), error)
	legacy    func() (map[string]*fwChain, error)
	ifindex   func(name string) (int, bool)
	settle    time.Duration
	// afterCheck, when set, is called after every check with its trigger.
	afterCheck func(trigger string)

	// pacer carries the interval SetInterval hands over to Run. Run keeps
	// the interval in force in a variable of its own, so cfg is never
	// written once the guard is built.
	pacer pace.Setter

	// mu guards the fields below it.
	mu    sync.Mutex
	paths map[Path]struct{}
	// input is the input port, nil without one. SetInputPort replaces it
	// and never changes the one it replaced.
	input   *InputPort
	report  []api.ForwardingBlocked
	closed  bool
	running bool

	// changed holds a signal while the set changed after the last check.
	changed chan struct{}
	// stop is closed by Close; done is closed when Run returns.
	stop chan struct{}
	done chan struct{}

	// The fields below belong to the goroutine that runs the checks.
	//
	// logged is the entry each reported direction was last logged with,
	// and inputLogged that of each source of the input port.
	logged      map[Path]api.ForwardingBlocked
	inputLogged map[inputSource]inputEntry
	// checkFailing, legacyFailing, watchFailing and truncating are set
	// while a run of such failures or truncations has been logged.
	checkFailing  bool
	legacyFailing bool
	watchFailing  bool
	truncating    bool
	// lastEmpty is set when the last check ran with an empty set and no
	// input port.
	lastEmpty bool
}

var (
	_ Paths      = (*Guard)(nil)
	_ InputPorts = (*Guard)(nil)
)

// New returns a guard with an empty set; Run starts its checks. Its log
// lines carry component=hostfw.
func New(cfg Config, logger *slog.Logger) *Guard {
	// A connection that is not lasting opens a netlink socket per call, in
	// the network namespace of the calling thread, so it never fails here.
	conn, _ := nftables.New()
	g := newGuard(cfg, logger, conn)
	g.subscribe = g.monitor
	g.legacy = newLegacyReader().read
	g.ifindex = func(name string) (int, bool) {
		ifi, err := net.InterfaceByName(name)
		if err != nil {
			return 0, false
		}
		return ifi.Index, true
	}
	return g
}

// newGuard returns a guard over conn without a watch, legacy table or
// interfaces; New and the tests fill those in.
func newGuard(cfg Config, logger *slog.Logger, conn nftConn) *Guard {
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	return &Guard{
		cfg:       cfg,
		logger:    logger.With("component", "hostfw"),
		conn:      conn,
		subscribe: func() (<-chan *nftables.MonitorEvent, func(), error) { return nil, nil, errors.New("no watch") },
		legacy:    func() (map[string]*fwChain, error) { return nil, nil },
		ifindex:   func(string) (int, bool) { return 0, false },
		settle:    settleDelay,
		paths:     map[Path]struct{}{},
		changed:   make(chan struct{}, 1),
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
		logged:    map[Path]api.ForwardingBlocked{},

		inputLogged: map[inputSource]inputEntry{},
	}
}

// Add adds paths to the set. A path with an empty In or Out is ignored,
// because its rule would match every interface. A change of the set makes
// Run check with trigger paths. After Close, Add does nothing.
func (g *Guard) Add(paths ...Path) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return
	}
	changed := false
	for _, p := range paths {
		if p.In == "" || p.Out == "" {
			continue
		}
		if _, ok := g.paths[p]; !ok {
			g.paths[p] = struct{}{}
			changed = true
		}
	}
	if changed {
		g.signal()
	}
}

// Remove removes paths from the set; a path not in it changes nothing. A
// change of the set makes Run check with trigger paths. After Close, Remove
// does nothing.
func (g *Guard) Remove(paths ...Path) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return
	}
	changed := false
	for _, p := range paths {
		if _, ok := g.paths[p]; ok {
			delete(g.paths, p)
			changed = true
		}
	}
	if changed {
		g.signal()
	}
}

// SetInputPort sets the input port to a copy of p, with each source
// masked, and makes Run check with trigger paths when it changed. A nil p,
// or one without a source or an interface, opens nothing: the next check
// deletes the accepts of the port it replaced. After Close, SetInputPort
// does nothing.
func (g *Guard) SetInputPort(p *InputPort) {
	var next *InputPort
	if p != nil && len(p.Sources) > 0 && len(p.In) > 0 {
		next = &InputPort{Port: p.Port, In: slices.Clone(p.In)}
		for _, source := range p.Sources {
			if source = source.Masked(); !slices.Contains(next.Sources, source) {
				next.Sources = append(next.Sources, source)
			}
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || equalInputPorts(g.input, next) {
		return
	}
	g.input = next
	g.signal()
}

// equalInputPorts reports whether a and b open the same port for the same
// sources and interfaces, in the same order.
func equalInputPorts(a, b *InputPort) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Port == b.Port && slices.Equal(a.Sources, b.Sources) && slices.Equal(a.In, b.In)
}

// signal notes a change of the set for Run. The caller holds mu.
func (g *Guard) signal() {
	select {
	case g.changed <- struct{}{}:
	default:
	}
}

// Blocked returns a copy of the last report: nil before the first check and
// while nothing is blocked.
func (g *Guard) Blocked() []api.ForwardingBlocked {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.report) == 0 {
		return nil
	}
	return slices.Clone(g.report)
}

// SetInterval sets the time between two interval checks to d. A d <= 0 is
// ignored. Run takes the value at its next select and runs the next interval
// check d after it; a value set before Run replaces Config.Interval from the
// start. SetInterval is safe for concurrent use.
func (g *Guard) SetInterval(d time.Duration) {
	g.pacer.Set(d)
}

// Run checks the firewall until ctx ends or Close is called: once with
// trigger start, which sweeps the accepts a killed run left, then with
// trigger paths after every change of the set, nftables_change 1 s after
// the first nftables change event of a burst, and interval every
// Config.Interval, or the interval SetInterval set last. While the set is
// empty and no input port is set no check runs, except the one right after
// that began.
//
// It subscribes to nftables change events and keeps only table, chain and
// rule events of families ip, ip6 and inet whose table is not plexd's own, so
// plexd's own policy applies never trigger a check. A failed subscribe logs
// Warn "host firewall change watch unavailable", once per run of failures,
// and is retried at each interval tick. A closed event channel, which also
// means changes were missed, logs Warn "host firewall change watch stopped",
// checks at once and subscribes again at the next tick.
//
// Run returns ctx.Err() when ctx ends and nil after Close. A second Run, and
// a Run after Close, return nil at once.
func (g *Guard) Run(ctx context.Context) error {
	g.mu.Lock()
	if g.closed || g.running {
		g.mu.Unlock()
		return nil
	}
	g.running = true
	g.mu.Unlock()
	defer close(g.done)

	interval := g.cfg.Interval
	select {
	case d := <-g.pacer.Changed():
		interval = d
	default:
	}
	g.runCheck(triggerStart)
	events, stopWatch := g.watch()
	defer func() {
		if stopWatch != nil {
			stopWatch()
		}
	}()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var settle <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-g.stop:
			return nil
		case d := <-g.pacer.Changed():
			interval = d
			ticker.Reset(interval)
		case <-g.changed:
			g.runCheck(triggerPaths)
		case ev, ok := <-events:
			if !ok {
				g.logger.Warn("host firewall change watch stopped")
				stopWatch()
				events, stopWatch, settle = nil, nil, nil
				g.runCheck(triggerChange)
				continue
			}
			if settle == nil && relevantEvent(ev) {
				settle = time.After(g.settle)
			}
		case <-settle:
			settle = nil
			g.runCheck(triggerChange)
		case <-ticker.C:
			if events == nil {
				events, stopWatch = g.watch()
			}
			g.runCheck(triggerInterval)
		}
	}
}

// Close makes Run return, waits for it, then deletes every plexd accept, of
// the paths and of the input port, in one final pass. A failure there is
// returned as "hostfw: close: %w". After Close, Add, Remove and
// SetInputPort do nothing; a second Close returns nil.
func (g *Guard) Close() error {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil
	}
	g.closed = true
	running := g.running
	g.mu.Unlock()
	close(g.stop)
	if running {
		<-g.done
	}
	if err := g.sweep(); err != nil {
		return fmt.Errorf("hostfw: close: %w", err)
	}
	return nil
}

// sweep deletes every plexd accept.
func (g *Guard) sweep() error {
	return g.inNetns(func() error {
		tables, err := listForeign(g.conn)
		if err != nil {
			return err
		}
		var errs []error
		for _, t := range tables {
			for _, r := range t.plexd {
				if err := deleteRule(g.conn, r); err != nil {
					errs = append(errs, err)
					continue
				}
				g.logRemoved(r)
			}
		}
		return errors.Join(errs...)
	})
}

// inNetns runs fn through Config.InNetns.
func (g *Guard) inNetns(fn func() error) error {
	if g.cfg.InNetns == nil {
		return fn()
	}
	return g.cfg.InNetns(fn)
}

// watch subscribes to nftables change events. It returns a nil channel,
// which never delivers, when the subscribe failed.
func (g *Guard) watch() (<-chan *nftables.MonitorEvent, func()) {
	events, stop, err := g.subscribe()
	if err != nil {
		if !g.watchFailing {
			g.logger.Warn("host firewall change watch unavailable", "error", err)
		}
		g.watchFailing = true
		return nil, nil
	}
	g.watchFailing = false
	return events, stop
}

// monitor subscribes to every nftables change event of the namespace.
//
// DECISION: the monitor asks for all actions and objects and Run filters by
// the event's type (#274). github.com/google/nftables v0.3.0 tests a
// message against a narrower filter with monitorFlags&1<<msgType, which Go
// reads as (monitorFlags&1)<<msgType, so a filter without NEWTABLE
// delivers nothing.
func (g *Guard) monitor() (<-chan *nftables.MonitorEvent, func(), error) {
	var (
		mon    *nftables.Monitor
		events chan *nftables.MonitorEvent
	)
	err := g.inNetns(func() error {
		conn, err := nftables.New()
		if err != nil {
			return err
		}
		mon = nftables.NewMonitor(
			nftables.WithMonitorAction(nftables.MonitorActionAny),
			nftables.WithMonitorObject(nftables.MonitorObjectAny),
		)
		events, err = conn.AddMonitor(mon)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	stop := func() {
		_ = mon.Close()
		// The monitor's goroutines close the channel once its socket is
		// gone; drain it so neither stays blocked on a send.
		for range events {
		}
	}
	return events, stop, nil
}

// relevantEvent reports whether ev is a table, chain or rule event of a
// table of family ip, ip6 or inet that is not plexd's own. An event whose
// object could not be decoded counts, since a check costs little.
func relevantEvent(ev *nftables.MonitorEvent) bool {
	var table *nftables.Table
	switch ev.Type {
	case nftables.MonitorEventTypeNewTable, nftables.MonitorEventTypeDelTable:
		table, _ = ev.Data.(*nftables.Table)
	case nftables.MonitorEventTypeNewChain, nftables.MonitorEventTypeDelChain:
		if c, ok := ev.Data.(*nftables.Chain); ok && c != nil {
			table = c.Table
		}
	case nftables.MonitorEventTypeNewRule, nftables.MonitorEventTypeDelRule:
		if r, ok := ev.Data.(*nftables.Rule); ok && r != nil {
			table = r.Table
		}
	default:
		return false
	}
	if table == nil {
		return true
	}
	return foreignFamily(table.Family) && !ownTable(table.Name)
}

// runCheck runs a check unless the set is empty, no input port is set, and
// the last check already ran so.
func (g *Guard) runCheck(trigger string) {
	g.mu.Lock()
	paths := slices.Collect(maps.Keys(g.paths))
	input := g.input
	g.mu.Unlock()
	empty := len(paths) == 0 && input == nil
	if empty && g.lastEmpty && trigger != triggerStart {
		return
	}
	if g.check(trigger, paths, input) {
		g.lastEmpty = empty
	}
	if g.afterCheck != nil {
		g.afterCheck(trigger)
	}
}

// blocker is a base chain that drops one direction.
type blocker struct {
	// table is nil for the legacy filter table.
	table *nftTable
	// chain is the base chain, target the chain an accept goes to.
	chain, target string
}

// wantKey identifies one wanted accept: its table and chain, and the
// interfaces of a path's accept or the port and source of an input
// port's.
type wantKey struct {
	table   *nftTable
	chain   string
	in, out string
	port    uint16
	source  netip.Prefix
}

// input reports whether k is an input port's accept.
func (k wantKey) input() bool { return k.source.IsValid() }

// comment is the comment of k's accept.
func (k wantKey) comment() string {
	if k.input() {
		return uplinkComment(k.port, k.source)
	}
	return forwardComment(k.in, k.out)
}

// ruleKey is the accept r, one of the plexd rules of t, is.
func ruleKey(t *nftTable, r *nftables.Rule) wantKey {
	k := wantKey{table: t, chain: r.Chain.Name}
	if port, source, ok := uplinkTarget(r); ok {
		k.port, k.source = port, source
	} else {
		k.in, k.out = forwardInterfaces(r)
	}
	return k
}

// inputSource is one source of an input port.
type inputSource struct {
	port   uint16
	source netip.Prefix
}

// inputBlocker is a base chain on the input hook that drops connections from
// a source of the input port arriving on in.
type inputBlocker struct {
	blocker
	in string
}

// inputEntry is the block of one source of the input port as logged.
type inputEntry struct {
	inputSource
	in, table, chain, reason string
}

// check runs one check of paths and input, and reports whether it could
// list the firewall.
func (g *Guard) check(trigger string, paths []Path, input *InputPort) bool {
	slices.SortFunc(paths, comparePaths)
	var (
		tables    []*nftTable
		legacy    map[string]*fwChain
		legacyErr error
		ifindex   = map[string]int{}
	)
	err := g.inNetns(func() error {
		var err error
		if tables, err = listForeign(g.conn); err != nil {
			return err
		}
		if len(paths) > 0 {
			legacy, legacyErr = g.legacy()
		}
		var names []string
		for _, p := range paths {
			names = append(names, p.In, p.Out)
		}
		if input != nil {
			names = append(names, input.In...)
		}
		for _, name := range names {
			if index, ok := g.ifindex(name); ok {
				ifindex[name] = index
			}
		}
		return nil
	})
	if err != nil {
		if !g.checkFailing {
			g.logger.Warn("host firewall check failed", "error", err)
		}
		g.checkFailing = true
		return false
	}
	g.checkFailing = false
	if legacyErr != nil {
		if !g.legacyFailing {
			g.logger.Warn("host firewall legacy iptables unreadable", "error", legacyErr)
		}
		g.legacyFailing = true
		legacy = nil
	} else {
		g.legacyFailing = false
	}

	// Evaluate every path against every foreign base chain, in the order
	// of family, table and chain name, and then the legacy FORWARD.
	blockers := make(map[Path][]blocker, len(paths))
	wanted := map[wantKey][]Path{}
	// shadowed holds the wanted accepts whose direction a base chain still
	// drops with plexd's accepts in place.
	shadowed := map[wantKey]bool{}
	for _, p := range paths {
		var bs []blocker
		for _, t := range tables {
			for _, name := range t.bases {
				if v, target := evaluate(t.chains, t.chains[name], p.In, p.Out, ifindex); v == verdictDrop {
					bs = append(bs, blocker{table: t, chain: name, target: target})
				}
			}
		}
		if forward := legacy[legacyForward]; forward != nil {
			if v, target := evaluate(legacy, forward, p.In, p.Out, ifindex); v == verdictDrop {
				bs = append(bs, blocker{chain: legacyForward, target: target})
			}
		}
		blockers[p] = bs
		if !g.cfg.PolicyEnabled || !g.cfg.Open {
			continue
		}
		for _, b := range bs {
			if b.table == nil {
				continue
			}
			k := wantKey{table: b.table, chain: b.target, in: p.In, out: p.Out}
			wanted[k] = append(wanted[k], p)
			if !reached(b.table.chains, b.table.chains[b.chain], p.In, p.Out, ifindex) {
				shadowed[k] = true
			}
		}
	}

	inputBlockers := g.blockInput(input, tables, ifindex, wanted, shadowed)

	failed := g.write(trigger, tables, wanted, shadowed)
	g.reportInput(input, inputBlockers, failed)

	var report []api.ForwardingBlocked
	for _, p := range paths {
		bs := blockers[p]
		if len(bs) == 0 {
			continue
		}
		var (
			b      blocker
			reason string
			err    error
		)
		switch {
		case !g.cfg.PolicyEnabled:
			b, reason = bs[0], api.ForwardingBlockedPolicyDisabled
		case !g.cfg.Open:
			b, reason = bs[0], api.ForwardingBlockedOpeningDisabled
		default:
			for _, c := range bs {
				if c.table == nil {
					b, reason = c, api.ForwardingBlockedLegacyBackend
					break
				}
				if ferr, ok := failed[wantKey{table: c.table, chain: c.target, in: p.In, out: p.Out}]; ok {
					b, reason, err = c, api.ForwardingBlockedOpenFailed, ferr
					break
				}
			}
			if reason == "" {
				continue
			}
		}
		entry := entryFor(p, b, reason)
		g.logBlocked(p, entry, b, err)
		report = append(report, entry)
	}

	g.logCleared(report, paths)
	if len(report) > api.MaxForwardingBlocked {
		if !g.truncating {
			g.logger.Warn("host firewall report truncated", "entries", len(report), "kept", api.MaxForwardingBlocked)
		}
		g.truncating = true
		report = report[:api.MaxForwardingBlocked]
	} else {
		g.truncating = false
	}

	g.mu.Lock()
	g.report = report
	g.mu.Unlock()
	return true
}

// blockInput evaluates a TCP SYN to the port of input from each of its
// sources on each of its interfaces against every input base chain of the
// tables that see the source's family, and returns the chains that drop
// each source, in the order of family, table and chain, with the first
// interface they drop it on. With PolicyEnabled and Open it adds the accept
// each of them wants to wanted, and to shadowed when a rule above plexd's
// accepts drops the source.
func (g *Guard) blockInput(input *InputPort, tables []*nftTable, ifindex map[string]int, wanted map[wantKey][]Path, shadowed map[wantKey]bool) map[netip.Prefix][]inputBlocker {
	if input == nil {
		return nil
	}
	blockers := map[netip.Prefix][]inputBlocker{}
	for _, source := range input.Sources {
		for _, t := range tables {
			if !seesSource(t.table.Family, source) {
				continue
			}
			for _, name := range t.inputs {
				found := false
				for _, in := range input.In {
					d := inputDirection(source, input.Port, in, ifindex)
					v, target := evaluateInput(t.chains, t.chains[name], d)
					if v != verdictDrop {
						continue
					}
					if !found {
						blockers[source] = append(blockers[source], inputBlocker{blocker: blocker{table: t, chain: name, target: target}, in: in})
						found = true
					}
					if !g.cfg.PolicyEnabled || !g.cfg.Open {
						continue
					}
					k := wantKey{table: t, chain: target, port: input.Port, source: source}
					wanted[k] = nil
					if !reachedInput(t.chains, t.chains[name], d) {
						shadowed[k] = true
					}
				}
			}
		}
	}
	return blockers
}

// reportInput logs the block of each source of input that blockers hold,
// as check reports a path's: its first blocker with policy_disabled or
// opening_disabled, or the first whose accept failed to insert with
// open_failed. failed holds the error of each insert that failed.
func (g *Guard) reportInput(input *InputPort, blockers map[netip.Prefix][]inputBlocker, failed map[wantKey]error) {
	current := map[inputSource]bool{}
	if input != nil {
		for _, source := range input.Sources {
			bs := blockers[source]
			if len(bs) == 0 {
				continue
			}
			var (
				b      inputBlocker
				reason string
				err    error
			)
			switch {
			case !g.cfg.PolicyEnabled:
				b, reason = bs[0], api.ForwardingBlockedPolicyDisabled
			case !g.cfg.Open:
				b, reason = bs[0], api.ForwardingBlockedOpeningDisabled
			default:
				for _, c := range bs {
					if ferr, ok := failed[wantKey{table: c.table, chain: c.target, port: input.Port, source: source}]; ok {
						b, reason, err = c, api.ForwardingBlockedOpenFailed, ferr
						break
					}
				}
				if reason == "" {
					continue
				}
			}
			key := inputSource{port: input.Port, source: source}
			g.logInputBlocked(inputEntry{
				inputSource: key, in: b.in,
				table: tableName(b.table.table), chain: b.chain, reason: reason,
			}, b, err)
			current[key] = true
		}
	}
	g.logInputCleared(current, input)
}

// logInputBlocked logs Warn "host firewall drops uplink connections" for
// entry when it is new or changed. err is the failed insert of an
// open_failed entry.
func (g *Guard) logInputBlocked(entry inputEntry, b inputBlocker, err error) {
	if last, ok := g.inputLogged[entry.inputSource]; ok && last == entry {
		return
	}
	g.inputLogged[entry.inputSource] = entry
	attrs := []any{
		"port", entry.port, "source", entry.source.String(), "in", entry.in,
		"backend", api.ForwardingBackendNftables, "table", entry.table, "chain", entry.chain,
		"reason", entry.reason, "rule", inputCommand(b.table.table, b.target, entry.port, entry.source),
	}
	if err != nil {
		attrs = append(attrs, "error", err)
	}
	g.logger.Warn("host firewall drops uplink connections", attrs...)
}

// logInputCleared logs Info "host firewall no longer drops uplink
// connections" for each logged source current no longer holds, while it is
// a source of input, the port the check ran with, and forgets every such
// source.
func (g *Guard) logInputCleared(current map[inputSource]bool, input *InputPort) {
	var cleared []inputSource
	for k := range g.inputLogged {
		if !current[k] {
			cleared = append(cleared, k)
		}
	}
	slices.SortFunc(cleared, func(a, b inputSource) int {
		return cmp.Or(cmp.Compare(a.port, b.port), a.source.Compare(b.source))
	})
	for _, k := range cleared {
		delete(g.inputLogged, k)
		if input != nil && k.port == input.Port && slices.Contains(input.Sources, k.source) {
			g.logger.Info("host firewall no longer drops uplink connections", "port", k.port, "source", k.source.String())
		}
	}
}

// write deletes every plexd accept, of a path or of the input port, that is
// not wanted and the duplicates of a wanted one, and inserts every wanted
// one that is missing. A wanted accept in shadowed that is not at the head
// of its chain counts as missing: it is deleted and inserted at the head
// again. It returns the error of each insert that failed.
//
// DECISION: an accept that a rule above it shadows goes back to the head
// (#274). The issue keeps an existing accept so a restart leaves no gap,
// and puts a new one at the head so it is reached. A drop an operator
// inserts above plexd's accept would otherwise black-hole the direction
// with nothing reported, while a restart over the same ruleset would put
// the accept above the drop. Only an accept that is not at the head moves,
// so a walk that misreads a ruleset can never make the guard move the same
// accept on every check.
func (g *Guard) write(trigger string, tables []*nftTable, wanted map[wantKey][]Path, shadowed map[wantKey]bool) map[wantKey]error {
	failed := map[wantKey]error{}
	_ = g.inNetns(func() error {
		kept := map[wantKey]bool{}
		for _, t := range tables {
			for _, r := range t.plexd {
				k := ruleKey(t, r)
				if _, ok := wanted[k]; ok && !kept[k] && (!shadowed[k] || atHead(t.chains[k.chain], k.comment())) {
					kept[k] = true
					continue
				}
				if err := deleteRule(g.conn, r); err != nil {
					g.logger.Warn("host firewall accept removal failed", append(ruleAttrs(r), "error", err)...)
					continue
				}
				g.logRemoved(r)
			}
		}
		keys := make([]wantKey, 0, len(wanted))
		for k := range wanted {
			if !kept[k] {
				keys = append(keys, k)
			}
		}
		slices.SortFunc(keys, compareWants)
		for _, k := range keys {
			if k.input() {
				if err := insertInputAccept(g.conn, k.table.table, k.table.nft[k.chain], k.port, k.source); err != nil {
					failed[k] = err
					continue
				}
				g.logger.Info("host firewall opened for uplink connections",
					"port", k.port, "source", k.source.String(), "table", tableName(k.table.table), "chain", k.chain, "trigger", trigger)
				continue
			}
			if err := insertAccept(g.conn, k.table.table, k.table.nft[k.chain], k.in, k.out); err != nil {
				failed[k] = err
				continue
			}
			for _, p := range wanted[k] {
				attrs := append(pathAttrs(p), "table", tableName(k.table.table), "chain", k.chain, "trigger", trigger)
				g.logger.Info("host firewall opened for forwarding", attrs...)
			}
		}
		return nil
	})
	return failed
}

// atHead reports whether the first rule of c that carries comment comes
// before every rule that is not one of plexd's accepts.
func atHead(c *fwChain, comment string) bool {
	for _, r := range c.Rules {
		if r.Comment == comment {
			return true
		}
		if !plexdComment(r.Comment) {
			return false
		}
	}
	return false
}

// pathAttrs are the log attributes of p: path, id when set, in and out.
func pathAttrs(p Path) []any {
	attrs := []any{"path", p.Kind}
	if p.ID != "" {
		attrs = append(attrs, "id", p.ID)
	}
	return append(attrs, "in", p.In, "out", p.Out)
}

// logRemoved logs a deleted plexd accept.
func (g *Guard) logRemoved(r *nftables.Rule) {
	g.logger.Info("host firewall accept removed", ruleAttrs(r)...)
}

// ruleAttrs are the log attributes of r, one of plexd's accepts: port and
// source of an input port's, in and out of a path's, then its table and
// chain.
func ruleAttrs(r *nftables.Rule) []any {
	var attrs []any
	if port, source, ok := uplinkTarget(r); ok {
		attrs = []any{"port", port, "source", source.String()}
	} else {
		in, out := forwardInterfaces(r)
		attrs = []any{"in", in, "out", out}
	}
	return append(attrs, "table", tableName(r.Table), "chain", r.Chain.Name)
}

// logBlocked logs Warn "host firewall drops forwarded traffic" for the
// entry of p when it enters the report or changes. err is the failed insert
// of an open_failed entry.
//
// DECISION: the Warn is logged again when any member of the entry changes,
// its backend and table as well as the chain and reason the issue names
// (#274). A blocker that moves from nftables to the legacy table keeps its
// chain name, FORWARD, and the only Warn in the journal would otherwise
// name a table and a rule that no longer apply.
func (g *Guard) logBlocked(p Path, entry api.ForwardingBlocked, b blocker, err error) {
	if last, ok := g.logged[p]; ok && last == entry {
		return
	}
	g.logged[p] = entry
	attrs := append(pathAttrs(p),
		"backend", entry.Backend, "table", entry.Table, "chain", entry.Chain,
		"reason", entry.Reason, "rule", ruleToAdd(b, entry.In, entry.Out),
	)
	if err != nil {
		attrs = append(attrs, "error", err)
	}
	g.logger.Warn("host firewall drops forwarded traffic", attrs...)
}

// logCleared logs Info "host firewall no longer drops forwarded traffic"
// for each logged direction report no longer holds, while its path is
// among paths, the set the check ran with, and forgets every such
// direction. The set the check ran with, not the live one: a path removed
// and added back during the check is not in its report, and was not
// checked.
func (g *Guard) logCleared(report []api.ForwardingBlocked, paths []Path) {
	current := make(map[Path]bool, len(report))
	for _, e := range report {
		current[Path{Kind: e.Path, ID: e.ID, In: e.In, Out: e.Out}] = true
	}
	var cleared []Path
	for p := range g.logged {
		if !current[p] {
			cleared = append(cleared, p)
		}
	}
	slices.SortFunc(cleared, comparePaths)
	for _, p := range cleared {
		delete(g.logged, p)
		if slices.Contains(paths, p) {
			g.logger.Info("host firewall no longer drops forwarded traffic", pathAttrs(p)...)
		}
	}
}

// entryFor is the report entry of path p, blocked by b for reason.
func entryFor(p Path, b blocker, reason string) api.ForwardingBlocked {
	e := api.ForwardingBlocked{
		Path:   p.Kind,
		ID:     p.ID,
		In:     p.In,
		Out:    p.Out,
		Chain:  b.chain,
		Reason: reason,
	}
	if b.table == nil {
		e.Backend, e.Table = api.ForwardingBackendIptablesLegacy, "filter"
	} else {
		e.Backend, e.Table = api.ForwardingBackendNftables, tableName(b.table.table)
	}
	return e
}

// ruleToAdd is the command that opens in to out at the head of b's target
// by hand.
func ruleToAdd(b blocker, in, out string) string {
	if b.table == nil {
		return fmt.Sprintf("iptables-legacy -I %s -i %s -o %s -j ACCEPT", b.target, in, out)
	}
	return nftCommand(b.table.table, b.target, in, out)
}

// comparePaths orders paths by Kind, ID, In and Out, the order of the
// report.
func comparePaths(a, b Path) int {
	return cmp.Or(
		cmp.Compare(a.Kind, b.Kind),
		cmp.Compare(a.ID, b.ID),
		cmp.Compare(a.In, b.In),
		cmp.Compare(a.Out, b.Out),
	)
}

// compareWants orders wanted accepts by family, table, chain, interfaces,
// port and source, so the inserts of a check run in a fixed order.
func compareWants(a, b wantKey) int {
	return cmp.Or(
		cmp.Compare(tableName(a.table.table), tableName(b.table.table)),
		cmp.Compare(a.chain, b.chain),
		cmp.Compare(a.in, b.in),
		cmp.Compare(a.out, b.out),
		cmp.Compare(a.port, b.port),
		a.source.Compare(b.source),
	)
}
