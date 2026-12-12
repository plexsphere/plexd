//go:build linux

package hostfw

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"

	"github.com/plexsphere/plexd/internal/api"
)

const (
	guardIPv4 = nftables.TableFamilyIPv4
	guardINet = nftables.TableFamilyINet

	// guardWait bounds every wait for something the guard does on its own
	// goroutine.
	guardWait = 10 * time.Second
	// guardQuiet is how long a test watches for a check that must not come.
	guardQuiet = 300 * time.Millisecond
	// guardPoke is the settle of the tests that use change events only to
	// trigger the next check.
	guardPoke = 10 * time.Millisecond

	guardDockerUserKey = "ip filter DOCKER-USER"
	guardOpenedMsg     = "host firewall opened for forwarding"
	guardRemovedMsg    = "host firewall accept removed"
	guardDropsMsg      = "host firewall drops forwarded traffic"
	guardClearedMsg    = "host firewall no longer drops forwarded traffic"
)

var (
	guardOn      = Config{PolicyEnabled: true, Open: true, Interval: time.Hour}
	guardTransit = Path{Kind: api.ForwardingPathAreaTransit, In: "plexd0", Out: "plexd0"}
)

// ---------------------------------------------------------------------------
// Rulesets
// ---------------------------------------------------------------------------

// guardDocker returns Docker's forward chains: ip filter FORWARD with policy
// drop jumps to DOCKER-USER, which ends in a return.
func guardDocker() *nftFake {
	nft := newNftFake()
	nft.addChain(guardIPv4, "filter", "FORWARD", nftables.ChainHookForward, nftPolicy(nftables.ChainPolicyDrop))
	nft.addChain(guardIPv4, "filter", "DOCKER-USER", nil, nil)
	nft.addRule(guardIPv4, "filter", "FORWARD", nil, nftJump("DOCKER-USER"))
	nft.addRule(guardIPv4, "filter", "DOCKER-USER", nil, &expr.Verdict{Kind: expr.VerdictReturn})
	return nft
}

// guardLegacyDocker returns Docker's chains in the legacy filter table, in
// the model legacy_linux.go fills.
func guardLegacyDocker() map[string]*fwChain {
	return map[string]*fwChain{
		"FORWARD": {Name: "FORWARD", Base: true, Policy: verdictDrop, Rules: []fwRule{
			{Exprs: []fwExpr{{kind: exprVerdict, verdict: verdictJump, chain: "DOCKER-USER"}}},
		}},
		"DOCKER-USER": {Name: "DOCKER-USER", Rules: []fwRule{
			{Exprs: []fwExpr{{kind: exprVerdict, verdict: verdictReturn}}},
		}},
	}
}

// plexdRules lists every rule that carries a "plexd forward " comment as
// "<family> <table> <chain>: <comment>", in the order of the chains and
// their rules, and uplinkRules every rule that carries a "plexd uplink "
// one.
func (f *nftFake) plexdRules() []string  { return f.commentedRules("plexd forward ") }
func (f *nftFake) uplinkRules() []string { return f.commentedRules("plexd uplink ") }

func (f *nftFake) commentedRules(prefix string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.chains {
		for _, r := range c.rules {
			comment, _ := userdata.GetString(r.UserData, userdata.TypeComment)
			if strings.HasPrefix(comment, prefix) {
				out = append(out, nftFakeKey(c.family, c.table, c.name)+": "+comment)
			}
		}
	}
	return out
}

// guardSpyConn calls spy with the method's name before every call it
// passes on to nftFake.
type guardSpyConn struct {
	*nftFake
	spy func(method string)
}

func (c guardSpyConn) ListChains() ([]*nftables.Chain, error) {
	c.spy("ListChains")
	return c.nftFake.ListChains()
}

func (c guardSpyConn) GetRules(t *nftables.Table, ch *nftables.Chain) ([]*nftables.Rule, error) {
	c.spy("GetRules")
	return c.nftFake.GetRules(t, ch)
}

func (c guardSpyConn) InsertRule(r *nftables.Rule) *nftables.Rule {
	c.spy("InsertRule")
	return c.nftFake.InsertRule(r)
}

func (c guardSpyConn) DelRule(r *nftables.Rule) error {
	c.spy("DelRule")
	return c.nftFake.DelRule(r)
}

func (c guardSpyConn) Flush() error {
	c.spy("Flush")
	return c.nftFake.Flush()
}

// guardLegacy is the legacy seam: it returns the chains or the error a test
// set and counts its reads. It has no write, so a guard that wanted to
// write to the legacy table could not.
type guardLegacy struct {
	mu     sync.Mutex
	chains map[string]*fwChain
	err    error
	reads  int
}

func (l *guardLegacy) set(chains map[string]*fwChain, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.chains, l.err = chains, err
}

func (l *guardLegacy) read() (map[string]*fwChain, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reads++
	return l.chains, l.err
}

func (l *guardLegacy) readCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.reads
}

// guardEntry is the report entry of p.
func guardEntry(p Path, backend, table, chain, reason string) api.ForwardingBlocked {
	return api.ForwardingBlocked{
		Path: p.Kind, ID: p.ID, In: p.In, Out: p.Out,
		Backend: backend, Table: table, Chain: chain, Reason: reason,
	}
}

func guardRuleEvent(family nftables.TableFamily, table string) *nftables.MonitorEvent {
	return &nftables.MonitorEvent{
		Type: nftables.MonitorEventTypeNewRule,
		Data: &nftables.Rule{Table: &nftables.Table{Name: table, Family: family}},
	}
}

// ---------------------------------------------------------------------------
// Logs
// ---------------------------------------------------------------------------

// guardLogs is the mutex-guarded buffer a JSON slog handler writes to: the
// guard logs from its own goroutine while the test reads.
type guardLogs struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *guardLogs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// records returns the attributes of every record at level with msg, in
// order: each value as a string, without time, level and msg.
func (l *guardLogs) records(t *testing.T, level slog.Level, msg string) []map[string]string {
	t.Helper()
	l.mu.Lock()
	data := l.buf.String()
	l.mu.Unlock()
	var out []map[string]string
	for _, line := range strings.Split(data, "\n") {
		if line == "" {
			continue
		}
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if m[slog.MessageKey] != msg || m[slog.LevelKey] != level.String() {
			continue
		}
		attrs := map[string]string{}
		for k, v := range m {
			if k == slog.TimeKey || k == slog.LevelKey || k == slog.MessageKey {
				continue
			}
			attrs[k] = fmt.Sprint(v)
		}
		out = append(out, attrs)
	}
	return out
}

// ---------------------------------------------------------------------------
// The harness
// ---------------------------------------------------------------------------

// guardCheck is what the harness saw when a check ended, taken on the
// guard's goroutine so a later check cannot change it.
type guardCheck struct {
	trigger     string
	nft         nftFakeCounts
	legacyReads int
	subscribes  int
	blocked     []api.ForwardingBlocked
	// at is when the check ended.
	at time.Time
}

// guardHarness runs a guard built with newGuard over an nftFake, with a
// change watch, a legacy table and interfaces the test controls, and hands
// the test every check through afterCheck.
type guardHarness struct {
	t      *testing.T
	g      *Guard
	nft    *nftFake
	logs   *guardLogs
	legacy *guardLegacy
	checks chan guardCheck

	// mu guards the watch the fake subscribe hands out.
	mu           sync.Mutex
	events       chan *nftables.MonitorEvent
	subscribes   int
	subscribeErr error

	cancel  context.CancelFunc
	runDone chan struct{}
	runErr  error
}

func newGuardHarness(t *testing.T, cfg Config, nft *nftFake) *guardHarness {
	t.Helper()
	h := &guardHarness{
		t:      t,
		nft:    nft,
		logs:   &guardLogs{},
		legacy: &guardLegacy{},
		checks: make(chan guardCheck, 256),
	}
	logger := slog.New(slog.NewJSONHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h.g = newGuard(cfg, logger, nft)
	h.g.subscribe = h.subscribe
	h.g.legacy = h.legacy.read
	ifindex := map[string]int{"plexd0": 7, "eth0": 2}
	h.g.ifindex = func(name string) (int, bool) {
		index, ok := ifindex[name]
		return index, ok
	}
	h.g.afterCheck = h.afterCheck
	t.Cleanup(h.stop)
	return h
}

// run starts Run on its own goroutine.
func (h *guardHarness) run() {
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	h.runDone = make(chan struct{})
	go func() {
		defer close(h.runDone)
		h.runErr = h.g.Run(ctx)
	}()
}

// waitRun waits for Run to return and returns its error.
func (h *guardHarness) waitRun() error {
	h.t.Helper()
	select {
	case <-h.runDone:
		return h.runErr
	case <-time.After(guardWait):
		h.t.Fatalf("Run did not return within %v", guardWait)
		return nil
	}
}

func (h *guardHarness) stop() {
	_ = h.g.Close()
	if h.cancel == nil {
		return
	}
	h.cancel()
	select {
	case <-h.runDone:
	case <-time.After(guardWait):
		h.t.Errorf("Run did not return within %v of Close", guardWait)
	}
}

func (h *guardHarness) afterCheck(trigger string) {
	h.mu.Lock()
	subscribes := h.subscribes
	h.mu.Unlock()
	c := guardCheck{
		trigger:     trigger,
		nft:         h.nft.calls(),
		legacyReads: h.legacy.readCount(),
		subscribes:  subscribes,
		blocked:     h.g.Blocked(),
		at:          time.Now(),
	}
	select {
	case h.checks <- c:
	case <-h.g.stop:
	}
}

// subscribe hands the guard a new event channel the test sends on, or the
// error the test set.
func (h *guardHarness) subscribe() (<-chan *nftables.MonitorEvent, func(), error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.subscribes++
	if h.subscribeErr != nil {
		return nil, nil, h.subscribeErr
	}
	h.events = make(chan *nftables.MonitorEvent, 16)
	return h.events, func() {}, nil
}

func (h *guardHarness) setSubscribeErr(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.subscribeErr = err
}

// watching waits until the guard holds a watch and returns its channel.
func (h *guardHarness) watching() chan *nftables.MonitorEvent {
	h.t.Helper()
	deadline := time.Now().Add(guardWait)
	for {
		h.mu.Lock()
		events := h.events
		h.mu.Unlock()
		if events != nil {
			return events
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("the guard held no change watch within %v", guardWait)
		}
		time.Sleep(time.Millisecond)
	}
}

// send sends ev on the guard's watch.
func (h *guardHarness) send(ev *nftables.MonitorEvent) {
	h.t.Helper()
	select {
	case h.watching() <- ev:
	case <-time.After(guardWait):
		h.t.Fatalf("the guard took no change event within %v", guardWait)
	}
}

// closeWatch closes the guard's watch, as the monitor does when its socket
// fails or overflows.
func (h *guardHarness) closeWatch() {
	h.t.Helper()
	events := h.watching()
	h.mu.Lock()
	h.events = nil
	h.mu.Unlock()
	close(events)
}

// poke sends a change event of ip filter and returns the check it
// triggers. The test set g.settle to guardPoke.
func (h *guardHarness) poke() guardCheck {
	h.t.Helper()
	h.send(guardRuleEvent(guardIPv4, "filter"))
	return h.expect(triggerChange)
}

// next returns the next check.
func (h *guardHarness) next() guardCheck {
	h.t.Helper()
	select {
	case c := <-h.checks:
		return c
	case <-time.After(guardWait):
		h.t.Fatalf("no check within %v", guardWait)
		return guardCheck{}
	}
}

// expect returns the next check and fails unless its trigger is trigger.
func (h *guardHarness) expect(trigger string) guardCheck {
	h.t.Helper()
	c := h.next()
	if c.trigger != trigger {
		h.t.Fatalf("check trigger: got %q, want %q", c.trigger, trigger)
	}
	return c
}

// until returns the first check that satisfies cond.
func (h *guardHarness) until(what string, cond func(guardCheck) bool) guardCheck {
	h.t.Helper()
	deadline := time.After(guardWait)
	for {
		select {
		case c := <-h.checks:
			if cond(c) {
				return c
			}
		case <-deadline:
			h.t.Fatalf("no check %s within %v", what, guardWait)
			return guardCheck{}
		}
	}
}

// quiet fails when a check ends within d.
func (h *guardHarness) quiet(d time.Duration) {
	h.t.Helper()
	select {
	case c := <-h.checks:
		h.t.Fatalf("got a check with trigger %q, want none within %v", c.trigger, d)
	case <-time.After(d):
	}
}

func (h *guardHarness) records(level slog.Level, msg string) []map[string]string {
	h.t.Helper()
	return h.logs.records(h.t, level, msg)
}

// only returns the attributes of the one record at level with msg.
func (h *guardHarness) only(level slog.Level, msg string) map[string]string {
	h.t.Helper()
	recs := h.records(level, msg)
	if len(recs) != 1 {
		h.t.Fatalf("%s %q: got %d records %v, want 1", level, msg, len(recs), recs)
	}
	return recs[0]
}

// count returns how many records at level carry msg.
func (h *guardHarness) count(level slog.Level, msg string) int {
	h.t.Helper()
	return len(h.records(level, msg))
}

func (h *guardHarness) pathCount() int {
	h.g.mu.Lock()
	defer h.g.mu.Unlock()
	return len(h.g.paths)
}

func guardWantAttrs(t *testing.T, what string, got, want map[string]string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s: got %v, want %v", what, got, want)
	}
}

func guardWantBlocked(t *testing.T, what string, got, want []api.ForwardingBlocked) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s: got report %+v, want %+v", what, got, want)
	}
}

// ---------------------------------------------------------------------------
// Opening and reporting
// ---------------------------------------------------------------------------

func TestGuard_ReportsWithoutOpening(t *testing.T) {
	tests := []struct {
		name   string
		cfg    Config
		reason string
	}{
		{"policy disabled", Config{PolicyEnabled: false, Open: true}, api.ForwardingBlockedPolicyDisabled},
		{"opening disabled", Config{PolicyEnabled: true, Open: false}, api.ForwardingBlockedOpeningDisabled},
		{"both off", Config{}, api.ForwardingBlockedPolicyDisabled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.cfg.Interval = time.Hour
			h := newGuardHarness(t, tt.cfg, guardDocker())
			h.g.settle = guardPoke
			h.run()
			h.expect(triggerStart)
			h.g.Add(guardTransit)

			want := []api.ForwardingBlocked{guardEntry(guardTransit, api.ForwardingBackendNftables, "ip filter", "FORWARD", tt.reason)}
			for i, c := range []guardCheck{h.expect(triggerPaths), h.poke()} {
				guardWantBlocked(t, fmt.Sprintf("check %d", i+1), c.blocked, want)
				if c.nft.inserts != 0 || c.nft.deletes != 0 {
					t.Errorf("check %d: got %d inserts and %d deletes, want none", i+1, c.nft.inserts, c.nft.deletes)
				}
			}
			if got := h.nft.plexdRules(); len(got) != 0 {
				t.Errorf("plexd rules: got %q, want none", got)
			}
		})
	}
}

func TestGuard_OpensABlockedPath(t *testing.T) {
	h := newGuardHarness(t, guardOn, guardDocker())
	h.g.settle = guardPoke
	h.run()
	h.expect(triggerStart)
	h.g.Add(guardTransit)

	c := h.expect(triggerPaths)
	if c.nft.inserts != 1 || c.nft.deletes != 0 {
		t.Fatalf("got %d inserts and %d deletes, want 1 insert", c.nft.inserts, c.nft.deletes)
	}
	guardWantBlocked(t, "after the insert", c.blocked, nil)
	rules := h.nft.rules(guardIPv4, "filter", "DOCKER-USER")
	want := acceptRule(&nftables.Table{Name: "filter", Family: guardIPv4}, &nftables.Chain{Name: "DOCKER-USER"}, "plexd0", "plexd0")
	if len(rules) != 2 || !reflect.DeepEqual(rules[0].Exprs, want.Exprs) || !reflect.DeepEqual(rules[0].UserData, want.UserData) {
		t.Fatalf("DOCKER-USER: got %d rules, want plexd's accept at the head, ahead of the return", len(rules))
	}
	guardWantAttrs(t, guardOpenedMsg, h.only(slog.LevelInfo, guardOpenedMsg), map[string]string{
		"component": "hostfw", "path": "area_transit", "in": "plexd0", "out": "plexd0",
		"table": "ip filter", "chain": "DOCKER-USER", "trigger": "paths",
	})
	if n := h.count(slog.LevelWarn, guardDropsMsg); n != 0 {
		t.Errorf("%q: got %d records, want none", guardDropsMsg, n)
	}

	// The next check finds the accept and leaves it alone.
	c = h.poke()
	if c.nft.inserts != 1 || c.nft.deletes != 0 {
		t.Errorf("second check: got %d inserts and %d deletes in all, want 1 insert", c.nft.inserts, c.nft.deletes)
	}
	if n := h.count(slog.LevelInfo, guardOpenedMsg); n != 1 {
		t.Errorf("%q: got %d records, want 1", guardOpenedMsg, n)
	}
}

// TestGuard_PathsWithTheSameInterfacesShareOneAccept also checks that the
// Info line carries id only when the path has one.
func TestGuard_PathsWithTheSameInterfacesShareOneAccept(t *testing.T) {
	bridge := Path{Kind: api.ForwardingPathBridgeAccess, In: "plexd0", Out: "eth0"}
	user := Path{Kind: api.ForwardingPathUserAccess, ID: "ua-1", In: "plexd0", Out: "eth0"}
	h := newGuardHarness(t, guardOn, guardDocker())
	h.run()
	h.expect(triggerStart)
	h.g.Add(user, bridge)

	if c := h.expect(triggerPaths); c.nft.inserts != 1 {
		t.Fatalf("got %d inserts, want 1 for both paths", c.nft.inserts)
	}
	got := h.records(slog.LevelInfo, guardOpenedMsg)
	want := []map[string]string{
		{"component": "hostfw", "path": "bridge_access", "in": "plexd0", "out": "eth0", "table": "ip filter", "chain": "DOCKER-USER", "trigger": "paths"},
		{"component": "hostfw", "path": "user_access", "id": "ua-1", "in": "plexd0", "out": "eth0", "table": "ip filter", "chain": "DOCKER-USER", "trigger": "paths"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%q: got %v, want %v", guardOpenedMsg, got, want)
	}

	// The accept stays while one of its paths wants it.
	h.g.Remove(bridge)
	if c := h.expect(triggerPaths); c.nft.deletes != 0 {
		t.Errorf("after removing one path: got %d deletes, want none", c.nft.deletes)
	}
	h.g.Remove(user)
	if c := h.expect(triggerPaths); c.nft.deletes != 1 {
		t.Errorf("after removing both paths: got %d deletes, want 1", c.nft.deletes)
	}
	if got := h.nft.plexdRules(); len(got) != 0 {
		t.Errorf("plexd rules: got %q, want none", got)
	}
}

// TestGuard_LegacyBackendIsReported reports a direction the legacy filter
// table drops with legacy_backend. The legacy seam has no write, so the
// guard cannot have written to the legacy table; the test checks it read
// the table.
func TestGuard_LegacyBackendIsReported(t *testing.T) {
	tests := []struct {
		name        string
		nft         func() *nftFake
		wantInserts int
		wantPlexd   []string
	}{
		{
			name: "legacy only",
			nft: func() *nftFake {
				// A foreign nftables chain that passes the direction.
				nft := newNftFake()
				nft.addChain(guardIPv4, "filter", "FORWARD", nftables.ChainHookForward, nftPolicy(nftables.ChainPolicyAccept))
				return nft
			},
		},
		{
			// The nftables blocker is opened; the legacy one remains and
			// is the one reported.
			name:        "nftables opened first",
			nft:         guardDocker,
			wantInserts: 1,
			wantPlexd:   []string{"ip filter DOCKER-USER: plexd forward plexd0 plexd0"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newGuardHarness(t, guardOn, tt.nft())
			h.legacy.set(guardLegacyDocker(), nil)
			h.run()
			h.expect(triggerStart)
			h.g.Add(guardTransit)

			c := h.expect(triggerPaths)
			guardWantBlocked(t, "report", c.blocked, []api.ForwardingBlocked{
				guardEntry(guardTransit, api.ForwardingBackendIptablesLegacy, "filter", "FORWARD", api.ForwardingBlockedLegacyBackend),
			})
			if c.legacyReads != 1 {
				t.Errorf("legacy reads: got %d, want 1", c.legacyReads)
			}
			if c.nft.inserts != tt.wantInserts || c.nft.deletes != 0 {
				t.Errorf("got %d inserts and %d deletes, want %d inserts", c.nft.inserts, c.nft.deletes, tt.wantInserts)
			}
			if got := h.nft.plexdRules(); !reflect.DeepEqual(got, tt.wantPlexd) {
				t.Errorf("plexd rules: got %q, want %q", got, tt.wantPlexd)
			}
			if got := h.only(slog.LevelWarn, guardDropsMsg)["rule"]; got != "iptables-legacy -I DOCKER-USER -i plexd0 -o plexd0 -j ACCEPT" {
				t.Errorf("rule: got %q, want the iptables-legacy command", got)
			}
		})
	}
}

func TestGuard_RetriesAFailedInsert(t *testing.T) {
	nft := guardDocker()
	nft.setFlushErr(guardDockerUserKey, syscall.ENOENT)
	h := newGuardHarness(t, guardOn, nft)
	h.g.settle = guardPoke
	h.run()
	h.expect(triggerStart)
	h.g.Add(guardTransit)

	wantBlocked := []api.ForwardingBlocked{guardEntry(guardTransit, api.ForwardingBackendNftables, "ip filter", "FORWARD", api.ForwardingBlockedOpenFailed)}
	c := h.expect(triggerPaths)
	if c.nft.inserts != 1 {
		t.Fatalf("got %d inserts, want 1", c.nft.inserts)
	}
	guardWantBlocked(t, "after the failed insert", c.blocked, wantBlocked)
	guardWantAttrs(t, guardDropsMsg, h.only(slog.LevelWarn, guardDropsMsg), map[string]string{
		"component": "hostfw", "path": "area_transit", "in": "plexd0", "out": "plexd0",
		"backend": "nftables", "table": "ip filter", "chain": "FORWARD", "reason": "open_failed",
		"rule":  `nft insert rule ip filter DOCKER-USER iifname "plexd0" oifname "plexd0" accept`,
		"error": "hostfw: insert into ip filter DOCKER-USER: no such file or directory",
	})

	// The next check tries again.
	c = h.poke()
	if c.nft.inserts != 2 {
		t.Fatalf("after the retry: got %d inserts, want 2", c.nft.inserts)
	}
	guardWantBlocked(t, "after the failed retry", c.blocked, wantBlocked)
	if n := h.count(slog.LevelWarn, guardDropsMsg); n != 1 {
		t.Errorf("%q after an unchanged entry: got %d records, want 1", guardDropsMsg, n)
	}

	// Once the insert succeeds, the entry clears.
	nft.setFlushErr(guardDockerUserKey, nil)
	c = h.poke()
	if c.nft.inserts != 3 {
		t.Fatalf("after the successful insert: got %d inserts, want 3", c.nft.inserts)
	}
	guardWantBlocked(t, "after the successful insert", c.blocked, nil)
	guardWantAttrs(t, guardClearedMsg, h.only(slog.LevelInfo, guardClearedMsg), map[string]string{
		"component": "hostfw", "path": "area_transit", "in": "plexd0", "out": "plexd0",
	})
	if got, want := h.nft.plexdRules(), []string{"ip filter DOCKER-USER: plexd forward plexd0 plexd0"}; !reflect.DeepEqual(got, want) {
		t.Errorf("plexd rules: got %q, want %q", got, want)
	}

	if c = h.poke(); c.nft.inserts != 3 {
		t.Errorf("a check after the success: got %d inserts, want 3", c.nft.inserts)
	}
	if n := h.count(slog.LevelInfo, guardClearedMsg); n != 1 {
		t.Errorf("%q: got %d records, want 1", guardClearedMsg, n)
	}
}

func TestGuard_SteadyRulesetWritesOnce(t *testing.T) {
	nft := guardDocker()
	// An accept a killed run left for a path no one adds again.
	nft.addPlexdRule(guardIPv4, "filter", "DOCKER-USER", "eth9", "plexd0")
	h := newGuardHarness(t, guardOn, nft)
	h.g.settle = guardPoke
	h.run()

	start := h.expect(triggerStart)
	if start.nft.deletes != 1 || start.nft.inserts != 0 {
		t.Fatalf("start check: got %d deletes and %d inserts, want the leftover deleted", start.nft.deletes, start.nft.inserts)
	}
	guardWantAttrs(t, guardRemovedMsg, h.only(slog.LevelInfo, guardRemovedMsg), map[string]string{
		"component": "hostfw", "in": "eth9", "out": "plexd0", "table": "ip filter", "chain": "DOCKER-USER",
	})

	h.g.Add(guardTransit)
	h.expect(triggerPaths)
	h.poke()
	last := h.poke()
	got := nftFakeCounts{
		list:    last.nft.list - start.nft.list,
		rules:   last.nft.rules - start.nft.rules,
		inserts: last.nft.inserts - start.nft.inserts,
		deletes: last.nft.deletes - start.nft.deletes,
	}
	// One ListChains and one GetRules per chain of ip filter per check.
	if want := (nftFakeCounts{list: 3, rules: 6, inserts: 1}); got != want {
		t.Errorf("three checks: got %+v, want %+v", got, want)
	}
	if got, want := h.nft.plexdRules(), []string{"ip filter DOCKER-USER: plexd forward plexd0 plexd0"}; !reflect.DeepEqual(got, want) {
		t.Errorf("plexd rules: got %q, want %q", got, want)
	}
}

// TestGuard_StartKeepsAWantedAccept restarts plexd over the accepts of its
// last run: the wanted one stays, so the path sees no gap, and its
// duplicate and a stale one go.
func TestGuard_StartKeepsAWantedAccept(t *testing.T) {
	nft := newNftFake()
	nft.addChain(guardIPv4, "filter", "FORWARD", nftables.ChainHookForward, nftPolicy(nftables.ChainPolicyDrop))
	nft.addChain(guardIPv4, "filter", "DOCKER-USER", nil, nil)
	nft.addRule(guardIPv4, "filter", "FORWARD", nil, nftJump("DOCKER-USER"))
	nft.addPlexdRule(guardIPv4, "filter", "FORWARD", "plexd0", "eth0")
	kept := nft.addPlexdRule(guardIPv4, "filter", "DOCKER-USER", "plexd0", "plexd0")
	nft.addPlexdRule(guardIPv4, "filter", "DOCKER-USER", "plexd0", "plexd0")
	returnHandle := nft.addRule(guardIPv4, "filter", "DOCKER-USER", nil, &expr.Verdict{Kind: expr.VerdictReturn})
	h := newGuardHarness(t, guardOn, nft)
	h.g.Add(guardTransit)
	h.run()

	for _, c := range []guardCheck{h.expect(triggerStart), h.expect(triggerPaths)} {
		if c.nft.inserts != 0 || c.nft.deletes != 2 {
			t.Errorf("%s check: got %d inserts and %d deletes in all, want 0 and 2", c.trigger, c.nft.inserts, c.nft.deletes)
		}
		guardWantBlocked(t, c.trigger+" check", c.blocked, nil)
	}
	var handles []uint64
	for _, r := range h.nft.rules(guardIPv4, "filter", "DOCKER-USER") {
		handles = append(handles, r.Handle)
	}
	if want := []uint64{kept, returnHandle}; !reflect.DeepEqual(handles, want) {
		t.Errorf("DOCKER-USER handles: got %v, want %v", handles, want)
	}
	if got := len(h.nft.rules(guardIPv4, "filter", "FORWARD")); got != 1 {
		t.Errorf("FORWARD: got %d rules, want only the jump", got)
	}
	got := h.records(slog.LevelInfo, guardRemovedMsg)
	want := []map[string]string{
		{"component": "hostfw", "in": "plexd0", "out": "plexd0", "table": "ip filter", "chain": "DOCKER-USER"},
		{"component": "hostfw", "in": "plexd0", "out": "eth0", "table": "ip filter", "chain": "FORWARD"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%q: got %v, want %v", guardRemovedMsg, got, want)
	}
	if n := h.count(slog.LevelInfo, guardOpenedMsg); n != 0 {
		t.Errorf("%q: got %d records, want none", guardOpenedMsg, n)
	}
}

func TestGuard_RemoveAndCloseDeleteTheAccepts(t *testing.T) {
	nft := guardDocker()
	h := newGuardHarness(t, guardOn, nft)
	// Count the deletes made while Run still runs and after it returned.
	var whileRunning, afterRun atomic.Int32
	h.g.conn = guardSpyConn{nftFake: nft, spy: func(method string) {
		if method != "DelRule" {
			return
		}
		select {
		case <-h.g.done:
			afterRun.Add(1)
		default:
			whileRunning.Add(1)
		}
	}}
	bridge := Path{Kind: api.ForwardingPathBridgeAccess, In: "plexd0", Out: "eth0"}
	h.run()
	h.expect(triggerStart)
	h.g.Add(guardTransit, bridge)
	if c := h.expect(triggerPaths); c.nft.inserts != 2 {
		t.Fatalf("got %d inserts, want 2", c.nft.inserts)
	}

	h.g.Remove(guardTransit)
	if c := h.expect(triggerPaths); c.nft.deletes != 1 {
		t.Fatalf("after Remove: got %d deletes, want 1", c.nft.deletes)
	}
	if got, want := h.nft.plexdRules(), []string{"ip filter DOCKER-USER: plexd forward plexd0 eth0"}; !reflect.DeepEqual(got, want) {
		t.Errorf("plexd rules after Remove: got %q, want %q", got, want)
	}
	guardWantAttrs(t, guardRemovedMsg, h.only(slog.LevelInfo, guardRemovedMsg), map[string]string{
		"component": "hostfw", "in": "plexd0", "out": "plexd0", "table": "ip filter", "chain": "DOCKER-USER",
	})
	if n := h.count(slog.LevelInfo, guardClearedMsg); n != 0 {
		t.Errorf("%q: got %d records, want none for a path that was never reported", guardClearedMsg, n)
	}

	if err := h.g.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-h.g.done:
	default:
		t.Fatal("Close returned while Run still ran")
	}
	if err := h.waitRun(); err != nil {
		t.Errorf("Run after Close: got %v, want nil", err)
	}
	if got := h.nft.plexdRules(); len(got) != 0 {
		t.Errorf("plexd rules after Close: got %q, want none", got)
	}
	if got, want := [2]int32{whileRunning.Load(), afterRun.Load()}, [2]int32{1, 1}; got != want {
		t.Errorf("deletes while Run ran and after it returned: got %v, want %v", got, want)
	}
	if got := h.records(slog.LevelInfo, guardRemovedMsg); len(got) != 2 || got[1]["out"] != "eth0" {
		t.Errorf("%q: got %v, want a second record for plexd0 to eth0", guardRemovedMsg, got)
	}

	// After Close, Add and Remove change nothing, a second Close does
	// nothing, and Run returns at once.
	h.g.Add(Path{Kind: api.ForwardingPathSiteToSite, ID: "t1", In: "plexd0", Out: "wg-s2s-t1"})
	h.g.Remove(bridge)
	if n := h.pathCount(); n != 1 {
		t.Errorf("set after Close: got %d paths, want 1", n)
	}
	select {
	case <-h.g.changed:
		t.Error("Add or Remove after Close signaled a check")
	default:
	}
	if err := h.g.Close(); err != nil {
		t.Errorf("second Close: got %v, want nil", err)
	}
	if err := h.g.Run(context.Background()); err != nil {
		t.Errorf("Run after Close: got %v, want nil", err)
	}
	if got := h.nft.calls().deletes; got != 2 {
		t.Errorf("deletes: got %d, want 2", got)
	}
}

func TestGuard_CloseReturnsADeleteFailure(t *testing.T) {
	nft := guardDocker()
	h := newGuardHarness(t, guardOn, nft)
	h.run()
	h.expect(triggerStart)
	h.g.Add(guardTransit)
	if c := h.expect(triggerPaths); c.nft.inserts != 1 {
		t.Fatalf("got %d inserts, want 1", c.nft.inserts)
	}

	nft.setFlushErr(guardDockerUserKey, syscall.EPERM)
	err := h.g.Close()
	if want := "hostfw: close: hostfw: delete from ip filter DOCKER-USER: operation not permitted"; err == nil || err.Error() != want {
		t.Fatalf("Close: got %v, want %s", err, want)
	}
	if !errors.Is(err, syscall.EPERM) {
		t.Errorf("Close: got %v without EPERM in its chain, want it wrapped", err)
	}
	if got := h.nft.plexdRules(); len(got) != 1 {
		t.Errorf("plexd rules: got %q, want the accept the delete failed for", got)
	}
	if n := h.count(slog.LevelInfo, guardRemovedMsg); n != 0 {
		t.Errorf("%q: got %d records, want none", guardRemovedMsg, n)
	}
}

// TestGuard_RunsEveryCallInNetns checks that every netlink and legacy call
// runs inside Config.InNetns, the seam the real-kernel tests point at a
// namespace.
func TestGuard_RunsEveryCallInNetns(t *testing.T) {
	var depth, inNetns, outside atomic.Int32
	cfg := guardOn
	cfg.InNetns = func(fn func() error) error {
		inNetns.Add(1)
		depth.Add(1)
		defer depth.Add(-1)
		return fn()
	}
	nft := guardDocker()
	h := newGuardHarness(t, cfg, nft)
	note := func(string) {
		if depth.Load() == 0 {
			outside.Add(1)
		}
	}
	h.g.conn = guardSpyConn{nftFake: nft, spy: note}
	readLegacy := h.g.legacy
	h.g.legacy = func() (map[string]*fwChain, error) {
		note("legacy")
		return readLegacy()
	}
	h.run()
	h.expect(triggerStart)
	h.g.Add(guardTransit)
	if c := h.expect(triggerPaths); c.nft.inserts != 1 || c.legacyReads != 1 {
		t.Fatalf("got %d inserts and %d legacy reads, want 1 and 1", c.nft.inserts, c.legacyReads)
	}
	h.g.Remove(guardTransit)
	h.expect(triggerPaths)
	h.g.Add(guardTransit)
	h.expect(triggerPaths)
	if err := h.g.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if got := h.nft.calls(); got.inserts != 2 || got.deletes != 2 {
		t.Errorf("calls: got %+v, want 2 inserts and 2 deletes", got)
	}
	if n := outside.Load(); n != 0 {
		t.Errorf("calls outside InNetns: got %d, want 0", n)
	}
	if n := inNetns.Load(); n == 0 {
		t.Error("InNetns: got no call, want one per check, write pass and the sweep")
	}
}

// ---------------------------------------------------------------------------
// Failures and the set
// ---------------------------------------------------------------------------

func TestGuard_ListingFailureKeepsTheLastReport(t *testing.T) {
	tests := []struct {
		name    string
		inject  func(f *nftFake, err error)
		wantErr string
	}{
		{
			name:    "list chains",
			inject:  func(f *nftFake, err error) { f.setListErr(err) },
			wantErr: "hostfw: list chains: operation not permitted",
		},
		{
			name:    "list rules",
			inject:  func(f *nftFake, err error) { f.setRulesErr(guardDockerUserKey, err) },
			wantErr: "hostfw: list rules of ip filter DOCKER-USER: operation not permitted",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nft := guardDocker()
			h := newGuardHarness(t, guardOn, nft)
			h.legacy.set(guardLegacyDocker(), nil)
			h.g.settle = guardPoke
			h.run()
			h.expect(triggerStart)
			h.g.Add(guardTransit)
			first := h.expect(triggerPaths)
			if first.nft.inserts != 1 || len(first.blocked) != 1 {
				t.Fatalf("first check: got %d inserts and report %+v, want 1 insert and the legacy entry", first.nft.inserts, first.blocked)
			}

			// Two failing checks: one that would delete, one that would
			// insert.
			tt.inject(nft, syscall.EPERM)
			bridge := Path{Kind: api.ForwardingPathBridgeAccess, In: "eth0", Out: "plexd0"}
			h.g.Remove(guardTransit)
			failed := []guardCheck{h.expect(triggerPaths)}
			h.g.Add(bridge)
			failed = append(failed, h.expect(triggerPaths))
			for i, c := range failed {
				if c.nft.inserts != 1 || c.nft.deletes != 0 {
					t.Errorf("failing check %d: got %d inserts and %d deletes in all, want 1 and 0", i+1, c.nft.inserts, c.nft.deletes)
				}
				guardWantBlocked(t, fmt.Sprintf("failing check %d", i+1), c.blocked, first.blocked)
			}
			guardWantAttrs(t, "host firewall check failed", h.only(slog.LevelWarn, "host firewall check failed"), map[string]string{
				"component": "hostfw", "error": tt.wantErr,
			})

			// The next check that can list catches up.
			tt.inject(nft, nil)
			c := h.poke()
			if c.nft.inserts != 2 || c.nft.deletes != 1 {
				t.Errorf("recovered check: got %d inserts and %d deletes in all, want 2 and 1", c.nft.inserts, c.nft.deletes)
			}
			guardWantBlocked(t, "recovered check", c.blocked, []api.ForwardingBlocked{
				guardEntry(bridge, api.ForwardingBackendIptablesLegacy, "filter", "FORWARD", api.ForwardingBlockedLegacyBackend),
			})
			if got, want := nft.plexdRules(), []string{"ip filter DOCKER-USER: plexd forward eth0 plexd0"}; !reflect.DeepEqual(got, want) {
				t.Errorf("plexd rules: got %q, want %q", got, want)
			}
		})
	}
}

func TestGuard_BlockedIsNilBeforeTheFirstCheck(t *testing.T) {
	h := newGuardHarness(t, Config{PolicyEnabled: true, Open: false, Interval: time.Hour}, guardDocker())
	h.g.Add(guardTransit)
	if got := h.g.Blocked(); got != nil {
		t.Fatalf("before the first check: got %+v, want nil", got)
	}
	h.run()
	c := h.expect(triggerStart)
	want := []api.ForwardingBlocked{guardEntry(guardTransit, api.ForwardingBackendNftables, "ip filter", "FORWARD", api.ForwardingBlockedOpeningDisabled)}
	guardWantBlocked(t, "after the start check", c.blocked, want)

	// Blocked returns a copy.
	h.g.Blocked()[0].Reason = "changed"
	guardWantBlocked(t, "after changing a returned report", h.g.Blocked(), want)
}

// TestGuard_EmptySetIsCheckedOnce lists the firewall at the start and once
// after the set became empty, and not on the ticks between.
func TestGuard_EmptySetIsCheckedOnce(t *testing.T) {
	h := newGuardHarness(t, Config{PolicyEnabled: true, Open: true, Interval: 20 * time.Millisecond}, guardDocker())
	h.run()
	c := h.expect(triggerStart)
	guardWantBlocked(t, "start check", c.blocked, nil)
	if c.nft.list != 1 || c.legacyReads != 0 {
		t.Errorf("start check: got %d ListChains and %d legacy reads, want 1 and 0", c.nft.list, c.legacyReads)
	}
	h.quiet(guardQuiet)
	if got := h.nft.calls().list; got != 1 {
		t.Errorf("ListChains after %v of ticks: got %d, want 1", guardQuiet, got)
	}

	h.g.Add(guardTransit)
	h.until("that inserts the accept", func(c guardCheck) bool { return c.nft.inserts == 1 })
	h.g.Remove(guardTransit)
	last := h.until("that deletes the accept", func(c guardCheck) bool { return c.nft.deletes == 1 })
	h.quiet(guardQuiet)
	if got := h.nft.calls().list; got != last.nft.list {
		t.Errorf("ListChains after %v of ticks with an empty set: got %d, want %d", guardQuiet, got, last.nft.list)
	}
}

func TestGuard_AddIgnoresAPathWithoutAnInterface(t *testing.T) {
	empty := []Path{
		{Kind: api.ForwardingPathAreaTransit, In: "", Out: "plexd0"},
		{Kind: api.ForwardingPathAreaTransit, In: "plexd0", Out: ""},
		{Kind: api.ForwardingPathAreaTransit},
	}

	g := newGuard(guardOn, slog.New(slog.DiscardHandler), newNftFake())
	g.Add(empty...)
	g.mu.Lock()
	n := len(g.paths)
	g.mu.Unlock()
	if n != 0 {
		t.Errorf("set: got %d paths, want none", n)
	}
	select {
	case <-g.changed:
		t.Error("Add of paths without an interface signaled a check")
	default:
	}

	h := newGuardHarness(t, guardOn, guardDocker())
	h.run()
	h.expect(triggerStart)
	h.g.Add(empty...)
	h.quiet(guardQuiet)
	h.g.Add(guardTransit)
	if c := h.expect(triggerPaths); c.nft.inserts != 1 {
		t.Errorf("got %d inserts, want 1", c.nft.inserts)
	}
	if got, want := h.nft.plexdRules(), []string{"ip filter DOCKER-USER: plexd forward plexd0 plexd0"}; !reflect.DeepEqual(got, want) {
		t.Errorf("plexd rules: got %q, want %q", got, want)
	}
}

func TestGuard_RemoveOfAnUnknownPathChangesNothing(t *testing.T) {
	user := Path{Kind: api.ForwardingPathUserAccess, ID: "ua-1", In: "plexd0", Out: "wg-ua-1"}
	// The set is keyed by all four fields.
	unknown := []Path{
		{Kind: api.ForwardingPathUserAccess, ID: "ua-2", In: "plexd0", Out: "wg-ua-1"},
		{Kind: api.ForwardingPathSiteToSite, ID: "ua-1", In: "plexd0", Out: "wg-ua-1"},
		{Kind: api.ForwardingPathUserAccess, ID: "ua-1", In: "wg-ua-1", Out: "plexd0"},
		{Kind: api.ForwardingPathUserAccess, ID: "ua-1", In: "plexd0", Out: ""},
	}

	g := newGuard(guardOn, slog.New(slog.DiscardHandler), newNftFake())
	g.Add(user)
	<-g.changed
	g.Remove(unknown...)
	g.mu.Lock()
	paths := guardSetPaths(g.paths)
	g.mu.Unlock()
	if want := []Path{user}; !reflect.DeepEqual(paths, want) {
		t.Errorf("set: got %v, want %v", paths, want)
	}
	select {
	case <-g.changed:
		t.Error("Remove of unknown paths signaled a check")
	default:
	}

	h := newGuardHarness(t, guardOn, guardDocker())
	h.run()
	h.expect(triggerStart)
	h.g.Add(user)
	h.expect(triggerPaths)
	h.g.Remove(unknown...)
	h.quiet(guardQuiet)
	if got := h.nft.calls(); got.inserts != 1 || got.deletes != 0 {
		t.Errorf("calls: got %+v, want 1 insert and no delete", got)
	}
}

// guardSetPaths returns the paths of a set.
func guardSetPaths(set map[Path]struct{}) []Path {
	out := make([]Path, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	return out
}

// ---------------------------------------------------------------------------
// The report
// ---------------------------------------------------------------------------

func TestGuard_ReportIsSorted(t *testing.T) {
	sorted := []Path{
		{Kind: api.ForwardingPathAreaTransit, In: "plexd0", Out: "plexd0"},
		{Kind: api.ForwardingPathBridgeAccess, In: "eth0", Out: "plexd0"},
		{Kind: api.ForwardingPathBridgeAccess, In: "plexd0", Out: "eth0"},
		{Kind: api.ForwardingPathSiteToSite, ID: "t1", In: "plexd0", Out: "wg-s2s-t1"},
		{Kind: api.ForwardingPathSiteToSite, ID: "t1", In: "wg-s2s-t1", Out: "plexd0"},
		{Kind: api.ForwardingPathUserAccess, ID: "a", In: "eth1", Out: "plexd0"},
		{Kind: api.ForwardingPathUserAccess, ID: "a", In: "plexd0", Out: "eth1"},
		{Kind: api.ForwardingPathUserAccess, ID: "a", In: "plexd0", Out: "eth2"},
		{Kind: api.ForwardingPathUserAccess, ID: "b", In: "plexd0", Out: "tailscale0"},
	}
	added := []Path{sorted[8], sorted[4], sorted[7], sorted[2], sorted[6], sorted[0], sorted[5], sorted[3], sorted[1]}
	h := newGuardHarness(t, Config{PolicyEnabled: true, Open: false, Interval: time.Hour}, guardDocker())
	h.run()
	h.expect(triggerStart)
	h.g.Add(added...)

	var want []api.ForwardingBlocked
	for _, p := range sorted {
		want = append(want, guardEntry(p, api.ForwardingBackendNftables, "ip filter", "FORWARD", api.ForwardingBlockedOpeningDisabled))
	}
	guardWantBlocked(t, "report", h.expect(triggerPaths).blocked, want)
}

func TestGuard_ReportIsTruncated(t *testing.T) {
	// 1,030 blocked directions: 500 user access providers and 14 tunnels,
	// both ways, area transit and one bridge direction.
	var paths []Path
	for i := range 500 {
		id, link := fmt.Sprintf("ua-%04d", i), fmt.Sprintf("wg-ua-%04d", i)
		paths = append(paths,
			Path{Kind: api.ForwardingPathUserAccess, ID: id, In: "plexd0", Out: link},
			Path{Kind: api.ForwardingPathUserAccess, ID: id, In: link, Out: "plexd0"})
	}
	for i := range 14 {
		id, link := fmt.Sprintf("s2s-%02d", i), fmt.Sprintf("wg-s2s-%02d", i)
		paths = append(paths,
			Path{Kind: api.ForwardingPathSiteToSite, ID: id, In: "plexd0", Out: link},
			Path{Kind: api.ForwardingPathSiteToSite, ID: id, In: link, Out: "plexd0"})
	}
	paths = append(paths, guardTransit, Path{Kind: api.ForwardingPathBridgeAccess, In: "plexd0", Out: "eth0"})
	if len(paths) != 1030 {
		t.Fatalf("fixture: got %d paths, want 1030", len(paths))
	}
	sorted := slices.Clone(paths)
	slices.SortFunc(sorted, func(a, b Path) int {
		return cmp.Or(strings.Compare(a.Kind, b.Kind), strings.Compare(a.ID, b.ID), strings.Compare(a.In, b.In), strings.Compare(a.Out, b.Out))
	})
	slices.Reverse(paths)

	h := newGuardHarness(t, Config{PolicyEnabled: true, Open: false, Interval: time.Hour}, guardDocker())
	h.run()
	h.expect(triggerStart)
	h.g.Add(paths...)

	c := h.expect(triggerPaths)
	if len(c.blocked) != api.MaxForwardingBlocked {
		t.Fatalf("report: got %d entries, want %d", len(c.blocked), api.MaxForwardingBlocked)
	}
	for i, e := range c.blocked {
		if got := (Path{Kind: e.Path, ID: e.ID, In: e.In, Out: e.Out}); got != sorted[i] {
			t.Fatalf("report entry %d: got %+v, want %+v", i, got, sorted[i])
		}
	}
	guardWantAttrs(t, "host firewall report truncated", h.only(slog.LevelWarn, "host firewall report truncated"), map[string]string{
		"component": "hostfw", "entries": "1030", "kept": "1027",
	})

	// A second check over the limit logs nothing new.
	h.g.Add(Path{Kind: api.ForwardingPathUserAccess, ID: "ua-0500", In: "plexd0", Out: "wg-ua-0500"})
	if c := h.expect(triggerPaths); len(c.blocked) != api.MaxForwardingBlocked {
		t.Fatalf("second report: got %d entries, want %d", len(c.blocked), api.MaxForwardingBlocked)
	}
	if n := h.count(slog.LevelWarn, "host firewall report truncated"); n != 1 {
		t.Errorf("truncation Warn after two checks: got %d records, want 1", n)
	}

	// A check under the limit ends the run; the next one over it logs again.
	h.g.Remove(paths[:10]...)
	if c := h.expect(triggerPaths); len(c.blocked) != 1021 {
		t.Fatalf("report under the limit: got %d entries, want 1021", len(c.blocked))
	}
	h.g.Add(paths[:10]...)
	h.expect(triggerPaths)
	if recs := h.records(slog.LevelWarn, "host firewall report truncated"); len(recs) != 2 || recs[1]["entries"] != "1031" {
		t.Errorf("truncation Warn after a new run: got %v, want a second record with entries=1031", recs)
	}
}

func TestGuard_DropWarnNamesTheRule(t *testing.T) {
	tests := []struct {
		name   string
		cfg    Config
		nft    func() *nftFake
		legacy map[string]*fwChain
		path   Path
		want   map[string]string
	}{
		{
			name: "ip table with DOCKER-USER",
			cfg:  Config{PolicyEnabled: true, Open: false},
			nft:  guardDocker,
			path: guardTransit,
			want: map[string]string{
				"component": "hostfw", "path": "area_transit", "in": "plexd0", "out": "plexd0",
				"backend": "nftables", "table": "ip filter", "chain": "FORWARD", "reason": "opening_disabled",
				"rule": `nft insert rule ip filter DOCKER-USER iifname "plexd0" oifname "plexd0" accept`,
			},
		},
		{
			name: "inet table",
			cfg:  Config{PolicyEnabled: false, Open: true},
			nft: func() *nftFake {
				nft := newNftFake()
				nft.addChain(guardINet, "fw", "forward", nftables.ChainHookForward, nftPolicy(nftables.ChainPolicyDrop))
				return nft
			},
			path: Path{Kind: api.ForwardingPathSiteToSite, ID: "t1", In: "plexd0", Out: "wg-s2s-t1"},
			want: map[string]string{
				"component": "hostfw", "path": "site_to_site", "id": "t1", "in": "plexd0", "out": "wg-s2s-t1",
				"backend": "nftables", "table": "inet fw", "chain": "forward", "reason": "policy_disabled",
				"rule": `nft insert rule inet fw forward meta nfproto ipv4 iifname "plexd0" oifname "wg-s2s-t1" accept`,
			},
		},
		{
			name:   "legacy table",
			cfg:    Config{PolicyEnabled: true, Open: true},
			nft:    newNftFake,
			legacy: guardLegacyDocker(),
			path:   Path{Kind: api.ForwardingPathUserAccess, ID: "ua-1", In: "wg-ua-1", Out: "plexd0"},
			want: map[string]string{
				"component": "hostfw", "path": "user_access", "id": "ua-1", "in": "wg-ua-1", "out": "plexd0",
				"backend": "iptables_legacy", "table": "filter", "chain": "FORWARD", "reason": "legacy_backend",
				"rule": "iptables-legacy -I DOCKER-USER -i wg-ua-1 -o plexd0 -j ACCEPT",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.cfg.Interval = time.Hour
			h := newGuardHarness(t, tt.cfg, tt.nft())
			h.legacy.set(tt.legacy, nil)
			h.g.settle = guardPoke
			h.run()
			h.expect(triggerStart)
			h.g.Add(tt.path)
			h.expect(triggerPaths)
			h.poke()
			if c := h.poke(); len(c.blocked) != 1 {
				t.Fatalf("report: got %+v, want one entry", c.blocked)
			}
			got := h.records(slog.LevelWarn, guardDropsMsg)
			if want := []map[string]string{tt.want}; !reflect.DeepEqual(got, want) {
				t.Errorf("%q over three checks: got %v, want once %v", guardDropsMsg, got, tt.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Triggers
// ---------------------------------------------------------------------------

func TestGuard_RelevantEvent(t *testing.T) {
	table := func(family nftables.TableFamily, name string) *nftables.Table {
		return &nftables.Table{Name: name, Family: family}
	}
	tests := []struct {
		name string
		ev   *nftables.MonitorEvent
		want bool
	}{
		{"ip filter rule", guardRuleEvent(guardIPv4, "filter"), true},
		{"ip filter rule deleted", &nftables.MonitorEvent{Type: nftables.MonitorEventTypeDelRule, Data: &nftables.Rule{Table: table(guardIPv4, "filter")}}, true},
		{"inet firewalld chain", &nftables.MonitorEvent{Type: nftables.MonitorEventTypeNewChain, Data: &nftables.Chain{Table: table(guardINet, "firewalld")}}, true},
		{"ip filter chain deleted", &nftables.MonitorEvent{Type: nftables.MonitorEventTypeDelChain, Data: &nftables.Chain{Table: table(guardIPv4, "filter")}}, true},
		{"ip filter table", &nftables.MonitorEvent{Type: nftables.MonitorEventTypeNewTable, Data: table(guardIPv4, "filter")}, true},
		{"ip filter table deleted", &nftables.MonitorEvent{Type: nftables.MonitorEventTypeDelTable, Data: table(guardIPv4, "filter")}, true},
		{"rule that did not decode", &nftables.MonitorEvent{Type: nftables.MonitorEventTypeNewRule}, true},
		{"inet plexd rule", guardRuleEvent(guardINet, "plexd"), false},
		{"ip plexd-mss rule", guardRuleEvent(guardIPv4, "plexd-mss"), false},
		{"ip plexd-mesh-nat chain", &nftables.MonitorEvent{Type: nftables.MonitorEventTypeNewChain, Data: &nftables.Chain{Table: table(guardIPv4, "plexd-mesh-nat")}}, false},
		{"inet plexd table", &nftables.MonitorEvent{Type: nftables.MonitorEventTypeNewTable, Data: table(guardINet, "plexd")}, false},
		// ip6 tables hold input chains that can drop the input port (#262).
		{"ip6 filter rule", guardRuleEvent(nftables.TableFamilyIPv6, "filter"), true},
		{"bridge filter rule", guardRuleEvent(nftables.TableFamilyBridge, "filter"), false},
		{"ip filter set", &nftables.MonitorEvent{Type: nftables.MonitorEventTypeNewSet, Data: &nftables.Set{Table: table(guardIPv4, "filter")}}, false},
		{"out of band", &nftables.MonitorEvent{Type: nftables.MonitorEventTypeOOB}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := relevantEvent(tt.ev); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// TestGuard_ForeignChangesTriggerOneCheck runs with the real settle of 1 s.
func TestGuard_ForeignChangesTriggerOneCheck(t *testing.T) {
	h := newGuardHarness(t, guardOn, guardDocker())
	h.run()
	h.expect(triggerStart)
	h.g.Add(guardTransit)
	h.expect(triggerPaths)

	// Rule events of plexd's own tables trigger nothing.
	for _, table := range []string{"plexd", "plexd-mss"} {
		family := guardIPv4
		if table == "plexd" {
			family = guardINet
		}
		h.send(guardRuleEvent(family, table))
	}
	h.quiet(settleDelay + 500*time.Millisecond)

	// Three events of ip filter within one second fold into one check. They
	// are 100 ms apart, so the second and third arrive while the settle of
	// the first runs.
	began := time.Now()
	for i := range 3 {
		if i > 0 {
			time.Sleep(100 * time.Millisecond)
		}
		h.send(guardRuleEvent(guardIPv4, "filter"))
	}
	h.expect(triggerChange)
	if elapsed := time.Since(began); elapsed < settleDelay {
		t.Errorf("check after %v of the first event, want at least the settle of %v", elapsed, settleDelay)
	}
	h.quiet(settleDelay + 500*time.Millisecond)
}

func TestGuard_ClosedWatchChecksAndResubscribes(t *testing.T) {
	h := newGuardHarness(t, Config{PolicyEnabled: true, Open: true, Interval: time.Second}, guardDocker())
	h.run()
	h.expect(triggerStart)
	h.g.Add(guardTransit)
	if c := h.expect(triggerPaths); c.subscribes != 1 {
		t.Fatalf("got %d subscribes, want 1", c.subscribes)
	}

	h.closeWatch()
	// A check at once, before the tick, without a new subscribe yet.
	if c := h.next(); c.trigger != triggerChange || c.subscribes != 1 {
		t.Fatalf("after the watch closed: got a check with trigger %q at %d subscribes, want %q at 1", c.trigger, c.subscribes, triggerChange)
	}
	// The tick subscribes again before its check.
	if c := h.next(); c.trigger != triggerInterval || c.subscribes != 2 {
		t.Fatalf("next check: got trigger %q at %d subscribes, want %q at 2", c.trigger, c.subscribes, triggerInterval)
	}
	guardWantAttrs(t, "host firewall change watch stopped", h.only(slog.LevelWarn, "host firewall change watch stopped"), map[string]string{
		"component": "hostfw",
	})
	if n := h.count(slog.LevelWarn, "host firewall change watch unavailable"); n != 0 {
		t.Errorf("%q: got %d records, want none", "host firewall change watch unavailable", n)
	}
}

func TestGuard_SubscribeErrorKeepsIntervalChecks(t *testing.T) {
	h := newGuardHarness(t, Config{PolicyEnabled: true, Open: true, Interval: 20 * time.Millisecond}, guardDocker())
	h.setSubscribeErr(syscall.EPERM)
	h.g.Add(guardTransit)
	h.run()
	if c := h.expect(triggerStart); c.nft.inserts != 1 {
		t.Fatalf("start check: got %d inserts, want 1", c.nft.inserts)
	}
	// One failed subscribe after the start check, and one at each tick
	// before its check.
	for k := 1; k <= 3; k++ {
		c := h.until(fmt.Sprintf("with trigger interval number %d", k), func(c guardCheck) bool { return c.trigger == triggerInterval })
		if c.subscribes != 1+k {
			t.Errorf("interval check %d: got %d subscribes, want %d", k, c.subscribes, 1+k)
		}
	}
	guardWantAttrs(t, "host firewall change watch unavailable", h.only(slog.LevelWarn, "host firewall change watch unavailable"), map[string]string{
		"component": "hostfw", "error": "operation not permitted",
	})
}

// TestGuard_SetIntervalBeforeRun covers an interval set before Run: it
// replaces the hour of Config.Interval, so an interval check follows the
// start check one new interval later.
func TestGuard_SetIntervalBeforeRun(t *testing.T) {
	const interval = 20 * time.Millisecond
	h := newGuardHarness(t, Config{PolicyEnabled: true, Open: true, Interval: time.Hour}, guardDocker())
	h.g.Add(guardTransit)
	h.g.SetInterval(interval)
	h.run()
	start := h.expect(triggerStart)

	c := h.until("with trigger interval", func(c guardCheck) bool { return c.trigger == triggerInterval })
	if d := c.at.Sub(start.at); d < interval {
		t.Errorf("interval check %v after the start check, want at least the new %v interval", d, interval)
	}
}

// TestGuard_SetIntervalDuringRun covers a change while Run waits out an
// hour: the next interval check comes one new interval after the change, and
// the one after it one more interval later, from the same Run.
func TestGuard_SetIntervalDuringRun(t *testing.T) {
	const interval = 20 * time.Millisecond
	h := newGuardHarness(t, Config{PolicyEnabled: true, Open: true, Interval: time.Hour}, guardDocker())
	h.g.Add(guardTransit)
	h.run()
	h.expect(triggerStart)

	set := time.Now()
	h.g.SetInterval(interval)
	first := h.until("with trigger interval", func(c guardCheck) bool { return c.trigger == triggerInterval })
	second := h.until("with trigger interval after it", func(c guardCheck) bool { return c.trigger == triggerInterval })
	if d := first.at.Sub(set); d < interval {
		t.Errorf("interval check %v after the change, want at least the new %v interval", d, interval)
	}
	if d := second.at.Sub(set); d < 2*interval {
		t.Errorf("second interval check %v after the change, want at least two new %v intervals", d, interval)
	}
	if h.g.cfg.Interval != time.Hour {
		t.Errorf("cfg.Interval = %v, want the configured 1h: Run keeps the new interval to itself", h.g.cfg.Interval)
	}
}

func TestGuard_RunReturnsTheContextError(t *testing.T) {
	h := newGuardHarness(t, guardOn, guardDocker())
	h.run()
	h.expect(triggerStart)
	if err := h.g.Run(context.Background()); err != nil {
		t.Errorf("second Run: got %v, want nil at once", err)
	}
	h.cancel()
	if err := h.waitRun(); !errors.Is(err, context.Canceled) {
		t.Errorf("Run after cancel: got %v, want %v", err, context.Canceled)
	}
}

func TestGuard_ZeroIntervalReadsAsTheDefault(t *testing.T) {
	g := newGuard(Config{}, slog.New(slog.DiscardHandler), newNftFake())
	if g.cfg.Interval != 30*time.Second {
		t.Errorf("interval: got %v, want 30s", g.cfg.Interval)
	}
}

// ---------------------------------------------------------------------------
// Legacy failures
// ---------------------------------------------------------------------------

func TestGuard_LegacyUnreadable(t *testing.T) {
	tests := []struct {
		name       string
		getsockopt func(opt int, buf []byte) error
		// perCheck is the getsockopt calls of one read.
		perCheck int
		wantErr  string
		wantIs   error
	}{
		{
			name: "malformed table",
			getsockopt: func(opt int, buf []byte) error {
				if opt == iptSoGetInfo {
					binary.NativeEndian.PutUint32(buf[getInfoValidHooks:], 1<<hookForward)
					binary.NativeEndian.PutUint32(buf[getInfoSizeOff:], 50)
				}
				// The entries stay 50 zero bytes, which end inside the
				// first entry.
				return nil
			},
			perCheck: 2,
			wantErr:  "hostfw: legacy: malformed table: entry at 0 ends past the table",
			wantIs:   ErrLegacyMalformed,
		},
		{
			name:       "get info refused",
			getsockopt: func(int, []byte) error { return syscall.EPERM },
			perCheck:   1,
			wantErr:    "hostfw: legacy: get info: operation not permitted",
			wantIs:     syscall.EPERM,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			names := filepath.Join(t.TempDir(), "ip_tables_names")
			if err := os.WriteFile(names, []byte("nat\nfilter\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			// The reader's error is the one the guard gets.
			if _, err := (&legacyReader{names: names, getsockopt: tt.getsockopt}).read(); err == nil || err.Error() != tt.wantErr || !errors.Is(err, tt.wantIs) {
				t.Fatalf("read: got %v, want %s wrapping %v", err, tt.wantErr, tt.wantIs)
			}

			var calls atomic.Int32
			reader := &legacyReader{names: names, getsockopt: func(opt int, buf []byte) error {
				calls.Add(1)
				return tt.getsockopt(opt, buf)
			}}
			h := newGuardHarness(t, guardOn, guardDocker())
			h.g.legacy = reader.read
			h.g.settle = guardPoke
			h.run()
			h.expect(triggerStart)
			h.g.Add(guardTransit)

			for i, c := range []guardCheck{h.expect(triggerPaths), h.poke()} {
				// The check goes on without legacy blockers: the nftables
				// chain is opened and nothing is reported.
				guardWantBlocked(t, fmt.Sprintf("check %d", i+1), c.blocked, nil)
				if c.nft.inserts != 1 {
					t.Errorf("check %d: got %d inserts in all, want 1", i+1, c.nft.inserts)
				}
			}
			if got, want := int(calls.Load()), 2*tt.perCheck; got != want {
				t.Errorf("getsockopt calls: got %d, want %d", got, want)
			}
			guardWantAttrs(t, "host firewall legacy iptables unreadable", h.only(slog.LevelWarn, "host firewall legacy iptables unreadable"), map[string]string{
				"component": "hostfw", "error": tt.wantErr,
			})
		})
	}
}

// insertHead puts a rule at the head of a chain, as nft insert rule does,
// without counting it as one of the guard's inserts.
func (f *nftFake) insertHead(family nftables.TableFamily, table, chain string, userData []byte, exprs ...expr.Any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.find(family, table, chain)
	if c == nil {
		panic("nftFake: no chain " + nftFakeKey(family, table, chain))
	}
	f.nextHandle++
	c.rules = append([]*nftables.Rule{{Handle: f.nextHandle, Exprs: exprs, UserData: userData}}, c.rules...)
}

// An operator's drop inserted above plexd's accept would drop the direction
// with nothing reported: the guard moves its accept back to the head, as a
// restart over the same ruleset would put it there.
func TestGuard_ShadowedAcceptMovesToTheHead(t *testing.T) {
	h := newGuardHarness(t, guardOn, guardDocker())
	h.g.settle = guardPoke
	h.run()
	h.expect(triggerStart)
	h.g.Add(guardTransit)
	if c := h.expect(triggerPaths); c.nft.inserts != 1 {
		t.Fatalf("after the Add: got %d inserts, want 1", c.nft.inserts)
	}

	h.nft.insertHead(guardIPv4, "filter", "DOCKER-USER", nil, nftIfaces("plexd0", "plexd0", expr.VerdictDrop)...)
	c := h.poke()
	if c.nft.inserts != 2 || c.nft.deletes != 1 {
		t.Fatalf("after the drop: got %d inserts and %d deletes in all, want 2 and 1", c.nft.inserts, c.nft.deletes)
	}
	guardWantBlocked(t, "after the move", c.blocked, nil)
	rules := h.nft.rules(guardIPv4, "filter", "DOCKER-USER")
	if len(rules) != 3 || ruleComment(rules[0].UserData) != "plexd forward plexd0 plexd0" || ruleComment(rules[1].UserData) != "" {
		t.Fatalf("DOCKER-USER: got %d rules, want plexd's accept, the operator's drop and the return", len(rules))
	}
	guardWantAttrs(t, guardRemovedMsg, h.only(slog.LevelInfo, guardRemovedMsg), map[string]string{
		"component": "hostfw", "in": "plexd0", "out": "plexd0", "table": "ip filter", "chain": "DOCKER-USER",
	})
	opened := h.records(slog.LevelInfo, guardOpenedMsg)
	if len(opened) != 2 || opened[1]["trigger"] != triggerChange {
		t.Fatalf("%q: got %v, want a second record with trigger %s", guardOpenedMsg, opened, triggerChange)
	}

	// Back at the head, the accept is reached and stays.
	if c := h.poke(); c.nft.inserts != 2 || c.nft.deletes != 1 {
		t.Errorf("next check: got %d inserts and %d deletes in all, want 2 and 1", c.nft.inserts, c.nft.deletes)
	}
}

// An accept at the head stays even when the walk finds its direction still
// dropped, so a ruleset the walk misreads never makes the guard move the
// same accept on every check. Here plexd's comment sits on a rule that
// matches other interfaces.
func TestGuard_AcceptAtTheHeadIsNotMovedAgain(t *testing.T) {
	nft := guardDocker()
	nft.insertHead(guardIPv4, "filter", "DOCKER-USER", forwardTag("plexd0", "plexd0"), nftIfaces("other0", "other0", expr.VerdictAccept)...)
	h := newGuardHarness(t, guardOn, nft)
	h.g.settle = guardPoke
	h.g.Add(guardTransit)
	h.run()
	h.expect(triggerStart)
	h.expect(triggerPaths)
	if c := h.poke(); c.nft.inserts != 0 || c.nft.deletes != 0 {
		t.Errorf("got %d inserts and %d deletes, want none", c.nft.inserts, c.nft.deletes)
	}
}

// The Info that a direction no longer drops follows the set the check ran
// with: a path removed and added back while a check runs is not in that
// check's report, and the check did not look at it.
func TestGuard_ClearedFollowsTheCheckedSet(t *testing.T) {
	h := newGuardHarness(t, Config{PolicyEnabled: true, Open: false, Interval: time.Hour}, guardDocker())
	h.g.Add(guardTransit)
	if !h.g.check(triggerStart, []Path{guardTransit}, nil) {
		t.Fatal("the first check could not list the firewall")
	}
	if n := h.count(slog.LevelWarn, guardDropsMsg); n != 1 {
		t.Fatalf("%q: got %d records, want 1", guardDropsMsg, n)
	}

	// A check that ran without the path, while the set holds it.
	if !h.g.check(triggerPaths, nil, nil) {
		t.Fatal("the second check could not list the firewall")
	}
	if n := h.count(slog.LevelInfo, guardClearedMsg); n != 0 {
		t.Errorf("%q: got %d records, want none: the firewall still drops the path", guardClearedMsg, n)
	}

	// The path is checked again and enters the report anew.
	h.g.check(triggerPaths, []Path{guardTransit}, nil)
	if n := h.count(slog.LevelWarn, guardDropsMsg); n != 2 {
		t.Errorf("%q: got %d records, want 2", guardDropsMsg, n)
	}
}

// The Warn follows a change of the entry's backend and table, not only of
// its chain and reason: an operator who applied the nft rule the first
// Warn named learns that the legacy table still drops the direction.
func TestGuard_DropWarnFollowsABackendChange(t *testing.T) {
	h := newGuardHarness(t, Config{PolicyEnabled: true, Open: false, Interval: time.Hour}, guardDocker())
	h.legacy.set(guardLegacyDocker(), nil)
	h.g.settle = guardPoke
	h.g.Add(guardTransit)
	h.run()
	h.expect(triggerStart)
	h.expect(triggerPaths)

	h.nft.addRule(guardIPv4, "filter", "FORWARD", nil, nftIfaces("plexd0", "plexd0", expr.VerdictAccept)...)
	c := h.poke()
	want := []api.ForwardingBlocked{guardEntry(guardTransit, api.ForwardingBackendIptablesLegacy, "filter", "FORWARD", api.ForwardingBlockedOpeningDisabled)}
	guardWantBlocked(t, "after the nft accept", c.blocked, want)
	warns := h.records(slog.LevelWarn, guardDropsMsg)
	if len(warns) != 2 {
		t.Fatalf("%q: got %d records, want 2", guardDropsMsg, len(warns))
	}
	guardWantAttrs(t, guardDropsMsg, warns[1], map[string]string{
		"component": "hostfw", "path": "area_transit", "in": "plexd0", "out": "plexd0",
		"backend": "iptables_legacy", "table": "filter", "chain": "FORWARD", "reason": "opening_disabled",
		"rule": "iptables-legacy -I DOCKER-USER -i plexd0 -o plexd0 -j ACCEPT",
	})
	if c := h.poke(); len(c.blocked) != 1 {
		t.Fatalf("next check: got %+v, want one entry", c.blocked)
	}
	if n := h.count(slog.LevelWarn, guardDropsMsg); n != 2 {
		t.Errorf("%q after an unchanged check: got %d records, want 2", guardDropsMsg, n)
	}
}

// ---------------------------------------------------------------------------
// The input port
// ---------------------------------------------------------------------------

const (
	guardIPv6 = nftables.TableFamilyIPv6

	guardUplinkOpenedMsg  = "host firewall opened for uplink connections"
	guardUplinkDropsMsg   = "host firewall drops uplink connections"
	guardUplinkClearedMsg = "host firewall no longer drops uplink connections"
)

var (
	guardSource4 = netip.MustParsePrefix("10.0.0.0/8")
	guardSource6 = netip.MustParsePrefix("2001:db8::/32")
)

// guardPort is the input port 8443 for sources, on eth0.
func guardPort(port uint16, sources ...netip.Prefix) *InputPort {
	return &InputPort{Port: port, Sources: sources, In: []string{"eth0"}}
}

// guardInputDrop returns a ruleset with one filter base chain on the input
// hook with policy drop.
func guardInputDrop(family nftables.TableFamily, table, chain string) *nftFake {
	nft := newNftFake()
	nft.addChain(family, table, chain, nftables.ChainHookInput, nftPolicy(nftables.ChainPolicyDrop))
	return nft
}

// nftTCPDport is tcp dport <port> as nft encodes it.
func nftTCPDport(port uint16) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{6}},
		&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binary.BigEndian.AppendUint16(nil, port)},
	}
}

// nftSaddr is ip saddr <prefix> for an IPv4 prefix that ends on a byte, as
// nft encodes it: a load of the prefix's bytes and a cmp.
func nftSaddr(prefix string) []expr.Any {
	p := netip.MustParsePrefix(prefix)
	size := uint32(p.Bits() / 8)
	return []expr.Any{
		&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: size},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: p.Addr().AsSlice()[:size]},
	}
}

func TestGuard_InputPortOpensAnInetInputChain(t *testing.T) {
	h := newGuardHarness(t, guardOn, guardInputDrop(guardINet, "filter", "input"))
	h.g.settle = guardPoke
	h.run()
	h.expect(triggerStart)
	h.g.SetInputPort(guardPort(8443, guardSource4, guardSource6))

	c := h.expect(triggerPaths)
	if c.nft.inserts != 2 || c.nft.deletes != 0 {
		t.Fatalf("got %d inserts and %d deletes, want 2 inserts", c.nft.inserts, c.nft.deletes)
	}
	guardWantBlocked(t, "the forwarding report", c.blocked, nil)
	table := &nftables.Table{Name: "filter", Family: guardINet}
	rules := h.nft.rules(guardINet, "filter", "input")
	if len(rules) != 2 {
		t.Fatalf("inet filter input: got %d rules, want 2", len(rules))
	}
	// Each source in its own batch, IPv4 first, so the IPv6 accept heads
	// the chain.
	for i, source := range []netip.Prefix{guardSource6, guardSource4} {
		want := inputAcceptRule(table, &nftables.Chain{Name: "input"}, 8443, source)
		if !reflect.DeepEqual(rules[i].Exprs, want.Exprs) || !reflect.DeepEqual(rules[i].UserData, want.UserData) {
			t.Errorf("rule %d: got %s %q, want %s %q", i, nftDescribe(rules[i].Exprs), ruleComment(rules[i].UserData), nftDescribe(want.Exprs), ruleComment(want.UserData))
		}
	}
	opened := h.records(slog.LevelInfo, guardUplinkOpenedMsg)
	if len(opened) != 2 {
		t.Fatalf("%q: got %v, want 2 records", guardUplinkOpenedMsg, opened)
	}
	guardWantAttrs(t, guardUplinkOpenedMsg, opened[0], map[string]string{
		"component": "hostfw", "port": "8443", "source": "10.0.0.0/8", "table": "inet filter", "chain": "input", "trigger": "paths",
	})
	if opened[1]["source"] != "2001:db8::/32" {
		t.Errorf("%q: got %v, want the second for 2001:db8::/32", guardUplinkOpenedMsg, opened[1])
	}
	if n := h.count(slog.LevelWarn, guardUplinkDropsMsg); n != 0 {
		t.Errorf("%q: got %d records, want none", guardUplinkDropsMsg, n)
	}

	// With no path in the set, the input port alone keeps the checks
	// running, and the next one finds the accepts and leaves them.
	if c := h.poke(); c.nft.inserts != 2 || c.nft.deletes != 0 {
		t.Errorf("next check: got %d inserts and %d deletes in all, want 2 and 0", c.nft.inserts, c.nft.deletes)
	}
	// The same port again signals nothing.
	h.g.SetInputPort(guardPort(8443, guardSource4, guardSource6))
	h.quiet(guardQuiet)
}

// An ip table sees only IPv4 and an ip6 table only IPv6, so each gets only
// the accept of its family.
func TestGuard_InputPortFamilies(t *testing.T) {
	tests := []struct {
		family nftables.TableFamily
		want   string
	}{
		{guardIPv4, "ip filter INPUT: plexd uplink 8443 10.0.0.0/8"},
		{guardIPv6, "ip6 filter INPUT: plexd uplink 8443 2001:db8::/32"},
	}
	for _, tt := range tests {
		t.Run(familyName(tt.family), func(t *testing.T) {
			h := newGuardHarness(t, guardOn, guardInputDrop(tt.family, "filter", "INPUT"))
			h.g.SetInputPort(guardPort(8443, guardSource4, guardSource6))
			h.run()
			if c := h.expect(triggerStart); c.nft.inserts != 1 {
				t.Fatalf("got %d inserts, want 1", c.nft.inserts)
			}
			if got := h.nft.uplinkRules(); !reflect.DeepEqual(got, []string{tt.want}) {
				t.Errorf("uplink rules: got %q, want [%q]", got, tt.want)
			}
		})
	}
}

// An operator's rule ahead of the drop that certainly accepts the port for
// the source leaves nothing to add; one that is narrower, or that the
// evaluator cannot read, does not.
func TestGuard_InputPortOperatorRules(t *testing.T) {
	lookup := append(nftSaddr("10.0.0.0/8")[:1:1], &expr.Lookup{SourceRegister: 1, SetName: "allowed"})
	tests := []struct {
		name    string
		rule    []expr.Any
		inserts int
	}{
		{"tcp dport 8443 accept", nftTCPDport(8443), 0},
		{"ip saddr 10.0.0.0/8 tcp dport 8443 accept", slices.Concat(nftSaddr("10.0.0.0/8"), nftTCPDport(8443)), 0},
		{`iifname "eth0" accept`, nftIfaces("eth0", "", expr.VerdictAccept)[:2], 0},
		{"ip saddr 10.1.0.0/16 tcp dport 8443 accept", slices.Concat(nftSaddr("10.1.0.0/16"), nftTCPDport(8443)), 1},
		{"tcp dport 9443 accept", nftTCPDport(9443), 1},
		{"ct state established accept", []expr.Any{&expr.Ct{Register: 1, Key: expr.CtKeySTATE}, &expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0, 0, 0, 0}}}, 1},
		{"ip saddr @allowed accept", lookup, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nft := guardInputDrop(guardIPv4, "filter", "INPUT")
			nft.addRule(guardIPv4, "filter", "INPUT", nil, append(slices.Clone(tt.rule), &expr.Verdict{Kind: expr.VerdictAccept})...)
			h := newGuardHarness(t, guardOn, nft)
			h.g.SetInputPort(guardPort(8443, guardSource4))
			h.run()
			if c := h.expect(triggerStart); c.nft.inserts != tt.inserts {
				t.Errorf("got %d inserts, want %d", c.nft.inserts, tt.inserts)
			}
		})
	}
}

// A changed port deletes the accepts of the old one and inserts the new
// ones; a nil port deletes them all, and the checks stop again.
func TestGuard_InputPortChangeAndRemoval(t *testing.T) {
	h := newGuardHarness(t, guardOn, guardInputDrop(guardINet, "filter", "input"))
	h.g.settle = guardPoke
	h.run()
	h.expect(triggerStart)
	h.g.SetInputPort(guardPort(8443, guardSource4, guardSource6))
	if c := h.expect(triggerPaths); c.nft.inserts != 2 {
		t.Fatalf("8443: got %d inserts, want 2", c.nft.inserts)
	}

	h.g.SetInputPort(guardPort(9443, guardSource4, guardSource6))
	if c := h.expect(triggerPaths); c.nft.inserts != 4 || c.nft.deletes != 2 {
		t.Fatalf("9443: got %d inserts and %d deletes in all, want 4 and 2", c.nft.inserts, c.nft.deletes)
	}
	want := []string{
		"inet filter input: plexd uplink 9443 2001:db8::/32",
		"inet filter input: plexd uplink 9443 10.0.0.0/8",
	}
	if got := h.nft.uplinkRules(); !reflect.DeepEqual(got, want) {
		t.Errorf("uplink rules after the change: got %q, want %q", got, want)
	}
	removed := h.records(slog.LevelInfo, guardRemovedMsg)
	if len(removed) != 2 {
		t.Fatalf("%q: got %v, want 2 records", guardRemovedMsg, removed)
	}
	// In the order of the chain, which the IPv6 accept heads.
	guardWantAttrs(t, guardRemovedMsg, removed[1], map[string]string{
		"component": "hostfw", "port": "8443", "source": "10.0.0.0/8", "table": "inet filter", "chain": "input",
	})

	h.g.SetInputPort(nil)
	if c := h.expect(triggerPaths); c.nft.deletes != 4 {
		t.Fatalf("nil: got %d deletes in all, want 4", c.nft.deletes)
	}
	if got := h.nft.uplinkRules(); len(got) != 0 {
		t.Errorf("uplink rules after nil: got %q, want none", got)
	}
	// Without a path or a port the checks stop, as with an empty set.
	h.send(guardRuleEvent(guardIPv4, "filter"))
	h.quiet(guardQuiet)
}

// A port without a source or an interface opens nothing and logs nothing,
// and replaces the port it follows.
func TestGuard_InputPortWithoutInOrSources(t *testing.T) {
	h := newGuardHarness(t, guardOn, guardInputDrop(guardINet, "filter", "input"))
	h.g.settle = guardPoke
	h.g.SetInputPort(&InputPort{Port: 8443, In: []string{"eth0"}})
	h.g.SetInputPort(&InputPort{Port: 8443, Sources: []netip.Prefix{guardSource4}})
	h.run()
	if c := h.expect(triggerStart); c.nft.inserts != 0 {
		t.Fatalf("got %d inserts, want none", c.nft.inserts)
	}
	h.quiet(guardQuiet)

	h.g.SetInputPort(guardPort(8443, guardSource4))
	if c := h.expect(triggerPaths); c.nft.inserts != 1 {
		t.Fatalf("got %d inserts, want 1", c.nft.inserts)
	}
	h.g.SetInputPort(&InputPort{Port: 8443, Sources: []netip.Prefix{guardSource4}})
	if c := h.expect(triggerPaths); c.nft.deletes != 1 {
		t.Fatalf("without In: got %d deletes, want 1", c.nft.deletes)
	}
	for _, msg := range []string{guardUplinkDropsMsg, guardUplinkClearedMsg} {
		if n := h.count(slog.LevelWarn, msg) + h.count(slog.LevelInfo, msg); n != 0 {
			t.Errorf("%q: got %d records, want none", msg, n)
		}
	}
}

func TestGuard_InputPortReportsWithoutOpening(t *testing.T) {
	tests := []struct {
		name   string
		cfg    Config
		reason string
	}{
		{"opening disabled", Config{PolicyEnabled: true, Open: false}, "opening_disabled"},
		{"policy disabled", Config{PolicyEnabled: false, Open: true}, "policy_disabled"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.cfg.Interval = time.Hour
			h := newGuardHarness(t, tt.cfg, guardInputDrop(guardINet, "filter", "input"))
			h.g.settle = guardPoke
			h.run()
			h.expect(triggerStart)
			h.g.SetInputPort(guardPort(8443, guardSource4))
			for i, c := range []guardCheck{h.expect(triggerPaths), h.poke()} {
				if c.nft.inserts != 0 {
					t.Errorf("check %d: got %d inserts, want none", i+1, c.nft.inserts)
				}
				guardWantBlocked(t, fmt.Sprintf("check %d", i+1), c.blocked, nil)
			}
			guardWantAttrs(t, guardUplinkDropsMsg, h.only(slog.LevelWarn, guardUplinkDropsMsg), map[string]string{
				"component": "hostfw", "port": "8443", "source": "10.0.0.0/8", "in": "eth0",
				"backend": "nftables", "table": "inet filter", "chain": "input", "reason": tt.reason,
				"rule": "nft insert rule inet filter input ip saddr 10.0.0.0/8 tcp dport 8443 accept",
			})
		})
	}
}

// A failed insert is reported with open_failed and its error, and the
// insert that succeeds later clears it.
func TestGuard_InputPortOpenFailed(t *testing.T) {
	nft := guardInputDrop(guardINet, "filter", "input")
	nft.setFlushErr("inet filter input", errors.New("refused"))
	h := newGuardHarness(t, guardOn, nft)
	h.g.settle = guardPoke
	h.run()
	h.expect(triggerStart)
	h.g.SetInputPort(guardPort(8443, guardSource4))
	c := h.expect(triggerPaths)
	guardWantBlocked(t, "the forwarding report", c.blocked, nil)
	guardWantAttrs(t, guardUplinkDropsMsg, h.only(slog.LevelWarn, guardUplinkDropsMsg), map[string]string{
		"component": "hostfw", "port": "8443", "source": "10.0.0.0/8", "in": "eth0",
		"backend": "nftables", "table": "inet filter", "chain": "input", "reason": "open_failed",
		"rule":  "nft insert rule inet filter input ip saddr 10.0.0.0/8 tcp dport 8443 accept",
		"error": "hostfw: insert into inet filter input: refused",
	})

	nft.setFlushErr("inet filter input", nil)
	h.poke()
	if got := h.nft.uplinkRules(); !reflect.DeepEqual(got, []string{"inet filter input: plexd uplink 8443 10.0.0.0/8"}) {
		t.Errorf("uplink rules: got %q, want the accept", got)
	}
	guardWantAttrs(t, guardUplinkClearedMsg, h.only(slog.LevelInfo, guardUplinkClearedMsg), map[string]string{
		"component": "hostfw", "port": "8443", "source": "10.0.0.0/8",
	})
	if n := h.count(slog.LevelInfo, guardUplinkOpenedMsg); n != 1 {
		t.Errorf("%q: got %d records, want 1", guardUplinkOpenedMsg, n)
	}
}

// Close deletes the input port's accepts beside the paths', and after it
// SetInputPort does nothing.
func TestGuard_CloseDeletesTheUplinkAccepts(t *testing.T) {
	nft := guardDocker()
	nft.addChain(guardINet, "filter", "input", nftables.ChainHookInput, nftPolicy(nftables.ChainPolicyDrop))
	h := newGuardHarness(t, guardOn, nft)
	h.g.Add(guardTransit)
	h.g.SetInputPort(guardPort(8443, guardSource4))
	h.run()
	if c := h.expect(triggerStart); c.nft.inserts != 2 {
		t.Fatalf("got %d inserts, want 2", c.nft.inserts)
	}
	if err := h.g.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := slices.Concat(h.nft.plexdRules(), h.nft.uplinkRules()); len(got) != 0 {
		t.Errorf("plexd rules after Close: got %q, want none", got)
	}
	removed := h.records(slog.LevelInfo, guardRemovedMsg)
	if len(removed) != 2 || removed[0]["port"] != "8443" || removed[1]["in"] != "plexd0" {
		t.Errorf("%q: got %v, want the uplink accept and the forward accept", guardRemovedMsg, removed)
	}

	h.g.SetInputPort(guardPort(9443, guardSource4))
	h.g.mu.Lock()
	port := h.g.input.Port
	h.g.mu.Unlock()
	if port != 8443 {
		t.Errorf("input port after Close: got %d, want 8443", port)
	}
}

// A killed plexd leaves its uplink accept behind; the first check deletes
// it while no input port is set.
func TestGuard_StartDeletesALeftUplinkAccept(t *testing.T) {
	nft := guardInputDrop(guardINet, "filter", "input")
	left := inputAcceptRule(&nftables.Table{Name: "filter", Family: guardINet}, &nftables.Chain{Name: "input"}, 8443, guardSource4)
	nft.addRule(guardINet, "filter", "input", left.UserData, left.Exprs...)
	h := newGuardHarness(t, guardOn, nft)
	h.run()
	if c := h.expect(triggerStart); c.nft.deletes != 1 || c.nft.inserts != 0 {
		t.Fatalf("got %d deletes and %d inserts, want 1 delete", c.nft.deletes, c.nft.inserts)
	}
	guardWantAttrs(t, guardRemovedMsg, h.only(slog.LevelInfo, guardRemovedMsg), map[string]string{
		"component": "hostfw", "port": "8443", "source": "10.0.0.0/8", "table": "inet filter", "chain": "input",
	})
}

// An operator's drop inserted above plexd's uplink accept moves the accept
// back to the head, as for a path.
func TestGuard_ShadowedUplinkAcceptMovesToTheHead(t *testing.T) {
	h := newGuardHarness(t, guardOn, guardInputDrop(guardINet, "filter", "input"))
	h.g.settle = guardPoke
	h.run()
	h.expect(triggerStart)
	h.g.SetInputPort(guardPort(8443, guardSource4))
	if c := h.expect(triggerPaths); c.nft.inserts != 1 {
		t.Fatalf("got %d inserts, want 1", c.nft.inserts)
	}
	h.nft.insertHead(guardINet, "filter", "input", nil, append(nftTCPDport(8443), &expr.Verdict{Kind: expr.VerdictDrop})...)
	if c := h.poke(); c.nft.inserts != 2 || c.nft.deletes != 1 {
		t.Fatalf("after the drop: got %d inserts and %d deletes in all, want 2 and 1", c.nft.inserts, c.nft.deletes)
	}
	rules := h.nft.rules(guardINet, "filter", "input")
	if len(rules) != 2 || ruleComment(rules[0].UserData) != "plexd uplink 8443 10.0.0.0/8" {
		t.Fatalf("inet filter input: got %d rules, want plexd's accept ahead of the operator's drop", len(rules))
	}
	if c := h.poke(); c.nft.inserts != 2 || c.nft.deletes != 1 {
		t.Errorf("next check: got %d inserts and %d deletes in all, want 2 and 1", c.nft.inserts, c.nft.deletes)
	}
}
