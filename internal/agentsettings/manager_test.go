package agentsettings

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/plexsphere/plexd/internal/api"
)

var _ PasswordFetcher = (*api.ControlPlane)(nil)

// The ids and revisions the manager tests deliver.
const (
	mgrNodeID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3"
	uplinkA   = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1"
	uplinkB   = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2"
	pwFirst   = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1"
	pwSecond  = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c2"
	proxyOne  = "https://ops@proxy-one.example:3128"
	proxyTwo  = "https://ops@proxy-two.example:3128"
)

var (
	revA = strings.Repeat("a", 64)
	revB = strings.Repeat("b", 64)
	revC = strings.Repeat("c", 64)
)

// testTrialTimeout is the trial window of the manager tests, so a rollback
// reads "no state pull succeeded within 30s".
const testTrialTimeout = 30 * time.Second

// passwordOf is the password the fake fetcher seals for id.
func passwordOf(id string) string { return "secret-" + id[len(id)-2:] }

// sealPassword seals password for the node nodeID under nsk with the
// contract's additional data, as the control plane does.
func sealPassword(t *testing.T, nsk []byte, nodeID, passwordID string, password []byte) []byte {
	t.Helper()
	return sealWithAAD(t, nsk, []byte("plexsphere/tenancy/agent-proxy-password/v1|"+nodeID+"|"+passwordID), password)
}

// sealWithAAD seals plaintext under nsk with the additional data aad.
func sealWithAAD(t *testing.T, nsk, aad, plaintext []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(nsk)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	return gcm.Seal(nonce, nonce, plaintext, aad)
}

// recordingApplier records every call that puts a value in force. Its
// CheckProxy is a real client's, with an https base URL and verification
// on, unless check replaces it.
type recordingApplier struct {
	mu      sync.Mutex
	calls   []string
	proxies []*api.ProxyOverride
	// proxyErr is what SetProxy returns.
	proxyErr error
	// ntpErr is what SetNTPServers returns for a list.
	ntpErr error
	check  func(api.ProxyOverride) error
}

func (a *recordingApplier) record(call string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, call)
}

func (a *recordingApplier) SetLogLevel(level string) { a.record("SetLogLevel(" + level + ")") }
func (a *recordingApplier) SetHeartbeatInterval(d time.Duration) {
	a.record("SetHeartbeatInterval(" + d.String() + ")")
}

func (a *recordingApplier) SetReconcileInterval(d time.Duration) {
	a.record("SetReconcileInterval(" + d.String() + ")")
}
func (a *recordingApplier) CheckProxy(p api.ProxyOverride) error { return a.check(p) }

func (a *recordingApplier) SetProxy(p *api.ProxyOverride) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.proxyErr != nil {
		a.calls = append(a.calls, "SetProxy(refused)")
		return a.proxyErr
	}
	if p == nil {
		a.calls = append(a.calls, "SetProxy(nil)")
	} else {
		cp := *p
		a.calls = append(a.calls, "SetProxy("+p.URL+" password="+p.Password+")")
		a.proxies = append(a.proxies, &cp)
	}
	return nil
}

func (a *recordingApplier) SetUplinkChoice(ids []string) {
	if ids == nil {
		a.record("SetUplinkChoice(nil)")
		return
	}
	a.record("SetUplinkChoice(" + strings.Join(ids, ",") + ")")
}

func (a *recordingApplier) SetDiscovery(enabled bool) {
	a.record("SetDiscovery(" + strconv.FormatBool(enabled) + ")")
}

func (a *recordingApplier) SetSTUNServers(servers []string) {
	a.record("SetSTUNServers(" + strings.Join(servers, ",") + ")")
}

func (a *recordingApplier) SetNTPServers(servers []string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if servers == nil {
		a.calls = append(a.calls, "SetNTPServers(nil)")
		return nil
	}
	a.calls = append(a.calls, "SetNTPServers("+strings.Join(servers, ",")+")")
	// The manager hands over a copy, so this reaches neither the report nor
	// the file.
	servers[0] = "changed by the applier"
	return a.ntpErr
}

// setNTPErr sets what SetNTPServers returns for a list, which the goroutine
// of Run may ask at the same time.
func (a *recordingApplier) setNTPErr(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ntpErr = err
}

// take returns the calls recorded since the last take.
func (a *recordingApplier) take() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.calls
	a.calls = nil
	return out
}

// fakePasswordFetcher serves the password of each id sealed for the node
// unless respond answers otherwise, and records the ids fetched.
type fakePasswordFetcher struct {
	mu      sync.Mutex
	t       *testing.T
	nsk     []byte
	calls   []string
	respond func(id string) ([]byte, error)
}

func (f *fakePasswordFetcher) FetchProxyPassword(_ context.Context, nodeID, passwordID string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, passwordID)
	respond := f.respond
	f.mu.Unlock()
	if nodeID != mgrNodeID {
		return nil, fmt.Errorf("fetch for node %q, want %q", nodeID, mgrNodeID)
	}
	if respond != nil {
		return respond(passwordID)
	}
	return sealPassword(f.t, f.nsk, mgrNodeID, passwordID, []byte(passwordOf(passwordID))), nil
}

// take returns the ids fetched since the last take.
func (f *fakePasswordFetcher) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.calls
	f.calls = nil
	return out
}

// logSink is a log sink safe for the test to read.
type logSink struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *logSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *logSink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// lines returns the log lines whose message is msg.
func (s *logSink) lines(msg string) []string {
	var out []string
	for line := range strings.SplitSeq(s.String(), "\n") {
		if strings.Contains(line, `msg="`+msg+`"`) {
			out = append(out, line)
		}
	}
	return out
}

// count returns how often msg was logged.
func (s *logSink) count(msg string) int { return len(s.lines(msg)) }

// harness is a Manager with recording fakes around it.
type harness struct {
	t        *testing.T
	dir      string
	nsk      []byte
	opts     Options
	applier  *recordingApplier
	fetcher  *fakePasswordFetcher
	logs     *logSink
	triggers atomic.Int64
	notifies atomic.Int64
	m        *Manager
}

// newHarness returns a harness for mgrNodeID in a fresh data directory, on
// a host whose local values are the defaults and that can discover. mutate
// changes the options before the manager is built.
func newHarness(t *testing.T, mutate ...func(*Options)) *harness {
	t.Helper()
	h := &harness{t: t, dir: t.TempDir(), nsk: bytes.Repeat([]byte{7}, 32), logs: &logSink{}}
	client, err := api.NewControlPlane(api.Config{BaseURL: "https://cp.example"}, "test", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	h.applier = &recordingApplier{check: client.CheckProxy}
	h.fetcher = &fakePasswordFetcher{t: t, nsk: h.nsk}
	h.opts = Options{
		DataDir:          h.dir,
		NodeID:           mgrNodeID,
		NSK:              h.nsk,
		Config:           Config{TrialTimeout: testTrialTimeout},
		Local:            testLocal(),
		Applier:          h.applier,
		Passwords:        h.fetcher,
		TriggerReconcile: func() { h.triggers.Add(1) },
		Logger:           slog.New(slog.NewTextHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	h.opts.Notify = func() {
		h.notifies.Add(1)
		checkReportRules(t, h.m.Report())
	}
	for _, fn := range mutate {
		fn(&h.opts)
	}
	h.m = New(h.opts)
	return h
}

// restart returns a harness on the same data directory and fakes with a
// new manager built from opts after mutate.
func (h *harness) restart(mutate ...func(*Options)) *harness {
	h.t.Helper()
	n := &harness{t: h.t, dir: h.dir, nsk: h.nsk, applier: h.applier, fetcher: h.fetcher, logs: &logSink{}}
	n.opts = h.opts
	n.opts.TriggerReconcile = func() { n.triggers.Add(1) }
	n.opts.Notify = func() {
		n.notifies.Add(1)
		checkReportRules(h.t, n.m.Report())
	}
	n.opts.Logger = slog.New(slog.NewTextHandler(n.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	for _, fn := range mutate {
		fn(&n.opts)
	}
	h.applier.take()
	h.fetcher.take()
	n.m = New(n.opts)
	return n
}

// testLocal is a host that sets no value of its own and can discover, with
// discovery on.
func testLocal() Local {
	return Local{
		LogLevel:                "info",
		LogLevelSource:          SourceDefault,
		HeartbeatInterval:       time.Minute,
		HeartbeatIntervalSource: SourceDefault,
		ReconcileInterval:       time.Minute,
		ReconcileIntervalSource: SourceDefault,
		ProxySource:             SourceDefault,
		DiscoveryEnabled:        true,
		DiscoveryEnabledSource:  SourceDefault,
		DiscoveryPossible:       true,
		STUNServers:             []string{"stun.l.google.com:19302", "stun.cloudflare.com:3478"},
		STUNServersSource:       SourceDefault,
	}
}

// builtinSTUNServers is the report's value of the built-in STUN servers.
const builtinSTUNServers = "stun.l.google.com:19302,stun.cloudflare.com:3478"

// pinned returns an option mutation that pins keys.
func pinned(keys ...string) func(*Options) {
	return func(o *Options) { o.Config.Pinned = keys }
}

// refusing is an option mutation that sets agent_settings.accept to false.
func refusing(o *Options) {
	no := false
	o.Config.Accept = &no
}

// blk returns an agent_settings block with revision rev and the members
// members, written as JSON object members without the braces.
func blk(rev, members string) string {
	if members == "" {
		return `{"revision":"` + rev + `"}`
	}
	return `{"revision":"` + rev + `",` + members + `}`
}

// proxyMember returns a proxy member of url with the password passwordID,
// "" for none.
func proxyMember(url, passwordID string) string {
	if passwordID == "" {
		return `"proxy":{"url":"` + url + `"}`
	}
	return `"proxy":{"url":"` + url + `","password_id":"` + passwordID + `"}`
}

// allKeys is a block member list delivering every key of the catalog, each
// with a value other than the local one.
var allKeys = strings.Join([]string{
	`"log_level":"debug"`,
	`"heartbeat_interval_seconds":30`,
	`"reconcile_interval_seconds":20`,
	proxyMember(proxyOne, pwFirst),
	`"uplink_choice":["` + uplinkB + `","` + uplinkA + `"]`,
	`"discovery_enabled":false`,
	`"stun_servers":["stun.site.example:3478"]`,
	`"ntp_servers":["ntp.site.example"]`,
}, ",")

// observe runs Observe with a pull whose agent_settings member is raw; ""
// leaves the member out.
func (h *harness) observe(raw string) {
	h.t.Helper()
	snap := &api.NodeStateSnapshot{}
	if raw != "" {
		snap.AgentSettings = json.RawMessage(raw)
	}
	h.m.Observe(context.Background(), snap)
}

// report returns the manager's report after checking it against the
// control plane's rules.
func (h *harness) report() api.AgentSettingsStatusRequest {
	h.t.Helper()
	r := h.m.Report()
	checkReportRules(h.t, r)
	return r
}

// entry returns the report's entry of key.
func (h *harness) entry(key string) api.AgentSettingReportEntry {
	h.t.Helper()
	for _, e := range h.report().Settings {
		if e.Key == key {
			return e
		}
	}
	h.t.Fatalf("the report has no entry for %s", key)
	return api.AgentSettingReportEntry{}
}

// wantEntry checks the source, state, value and detail of key's entry; a
// value of "-" wants none.
func (h *harness) wantEntry(key string, source Source, state State, value, detail string) {
	h.t.Helper()
	e := h.entry(key)
	got := ""
	if e.Value != nil {
		got = *e.Value
	} else {
		got = "-"
	}
	if e.Source != string(source) || e.State != string(state) || got != value || e.Detail != detail {
		h.t.Errorf("%s = {source %s, state %s, value %s, detail %q}, want {source %s, state %s, value %s, detail %q}",
			key, e.Source, e.State, got, e.Detail, source, state, value, detail)
	}
}

// wantCalls checks the Applier calls since the last check.
func (h *harness) wantCalls(want ...string) {
	h.t.Helper()
	got := h.applier.take()
	if !slices.Equal(got, want) {
		h.t.Errorf("Applier calls = %q, want %q", got, want)
	}
}

// wantFetches checks the password fetches since the last check.
func (h *harness) wantFetches(want ...string) {
	h.t.Helper()
	got := h.fetcher.take()
	if !slices.Equal(got, want) {
		h.t.Errorf("password fetches = %q, want %q", got, want)
	}
}

// checkReportRules fails t when r breaks a rule the control plane checks a
// report against (internal/identity/tenancy/agent_settings_report.go at
// plexsphere b6d56881), or one this package keeps beyond them: one entry per
// key in catalog order and a non-nil Settings.
func checkReportRules(t *testing.T, r api.AgentSettingsStatusRequest) {
	t.Helper()
	if r.Revision != nil && !revisionPattern.MatchString(*r.Revision) {
		t.Errorf("report: revision %q is not 64 lowercase hex characters", *r.Revision)
	}
	if r.Settings == nil {
		t.Errorf("report: settings is nil, which sends null")
	}
	keys := make([]string, 0, len(r.Settings))
	for _, e := range r.Settings {
		keys = append(keys, e.Key)
	}
	if !slices.Equal(keys, Catalog) {
		t.Errorf("report: keys %q, want the catalog %q", keys, Catalog)
	}
	sources := []string{"default", "local", "control_plane"}
	states := []string{"not_delivered", "applied", "pending_restart", "pinned", "refused", "invalid", "failed", "rolled_back"}
	for i, e := range r.Settings {
		fail := func(format string, args ...any) {
			t.Errorf("report: settings[%d] (%s): %s", i, e.Key, fmt.Sprintf(format, args...))
		}
		if !slices.Contains(sources, e.Source) {
			fail("source %q is not a source", e.Source)
		}
		if !slices.Contains(states, e.State) {
			fail("state %q is not a state", e.State)
		}
		if e.State == "pending_restart" {
			fail("plexd never reports pending_restart")
		}
		if e.State == "applied" && e.Source != "control_plane" {
			fail("applied with source %s, want control_plane", e.Source)
		}
		if e.State == "pinned" && e.Source != "local" {
			fail("pinned with source %s, want local", e.Source)
		}
		if e.State == "refused" && r.Accepts {
			fail("refused while accepts is true")
		}
		if e.State == "applied" && !r.Accepts {
			fail("applied while accepts is false")
		}
		if e.Detail != "" {
			if !State(e.State).carriesDetail() {
				fail("detail on state %s", e.State)
			}
			if len(e.Detail) > 256 {
				fail("detail of %d bytes", len(e.Detail))
			}
			if !utf8.ValidString(e.Detail) {
				fail("detail is not UTF-8")
			}
			for _, c := range []byte(e.Detail) {
				if c < 0x20 || c == 0x7f {
					fail("detail holds the control byte %#x", c)
				}
			}
		}
		if e.Value == nil {
			continue
		}
		v := *e.Value
		if e.Key == KeyProxy {
			fail("proxy carries a value")
		}
		if len(v) > 1024 {
			fail("value of %d bytes", len(v))
		}
		switch e.Key {
		case KeyLogLevel:
			if !validLogLevel(v) {
				fail("value %q is not a log level", v)
			}
		case KeyHeartbeatInterval, KeyReconcileInterval:
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 || d%time.Second != 0 {
				fail("value %q is not a duration of whole positive seconds", v)
			}
		case KeyDiscoveryEnabled:
			if v != "true" && v != "false" {
				fail("value %q is not true or false", v)
			}
		case KeyUplinkChoice:
			for part := range strings.SplitSeq(v, ",") {
				if !isLowercaseUUID(part) {
					fail("value %q is not node ids joined by commas", v)
				}
			}
		case KeySTUNServers:
			for part := range strings.SplitSeq(v, ",") {
				if !canonicalSTUNServer(part) {
					fail("value %q is not host:port entries joined by commas", v)
				}
			}
		case KeyNTPServers:
			for part := range strings.SplitSeq(v, ",") {
				if !canonicalNTPServer(part) {
					fail("value %q is not names or addresses joined by commas", v)
				}
			}
		}
	}
}

// TestNew_Defaults covers a manager built from bare options: a zero
// trial_timeout is the default, nil funcs do nothing, a nil logger
// discards, and before Restore or Observe every key reads not_delivered
// with the local value in force.
func TestNew_Defaults(t *testing.T) {
	m := New(Options{NodeID: mgrNodeID, Local: testLocal(), DataDir: t.TempDir()})
	if m.timeout != DefaultTrialTimeout {
		t.Errorf("timeout = %s, want %s", m.timeout, DefaultTrialTimeout)
	}
	r := m.Report()
	checkReportRules(t, r)
	if r.Revision != nil || !r.Accepts {
		t.Errorf("report = revision %v, accepts %v, want none and true", r.Revision, r.Accepts)
	}
	for _, e := range r.Settings {
		if e.State != string(StateNotDelivered) {
			t.Errorf("%s = %s, want not_delivered", e.Key, e.State)
		}
	}
	m.Restore()
	m.Observe(context.Background(), &api.NodeStateSnapshot{AgentSettings: json.RawMessage(blk(revA, allKeys))})
	if got := m.LogLevel(); got != "debug" {
		t.Errorf("LogLevel() = %q, want debug through a manager without an Applier", got)
	}
}

// TestObserve_AppliesAllKeysOnce covers a block with a member for every key:
// each applies through the Applier once, the path keys on trial, and the same
// block again applies nothing and confirms the trial. The NTP servers alone
// go to the Applier with every block. The getters return the delivered
// values.
func TestObserve_AppliesAllKeysOnce(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, allKeys))
	h.wantCalls(
		"SetLogLevel(debug)",
		"SetHeartbeatInterval(30s)",
		"SetReconcileInterval(20s)",
		"SetSTUNServers(stun.site.example:3478)",
		"SetNTPServers(ntp.site.example)",
		"SetProxy("+proxyOne+" password="+passwordOf(pwFirst)+")",
		"SetUplinkChoice("+uplinkB+","+uplinkA+")",
		"SetDiscovery(false)",
	)
	h.wantFetches(pwFirst)

	h.observe(blk(revA, allKeys))
	h.wantCalls("SetNTPServers(ntp.site.example)")
	h.wantFetches()
	h.observe(blk(revA, allKeys))
	h.wantCalls("SetNTPServers(ntp.site.example)")

	h.wantEntry(KeyLogLevel, SourceControlPlane, StateApplied, "debug", "")
	h.wantEntry(KeyHeartbeatInterval, SourceControlPlane, StateApplied, "30s", "")
	h.wantEntry(KeyReconcileInterval, SourceControlPlane, StateApplied, "20s", "")
	h.wantEntry(KeyProxy, SourceControlPlane, StateApplied, "-", "")
	h.wantEntry(KeyUplinkChoice, SourceControlPlane, StateApplied, uplinkB+","+uplinkA, "")
	h.wantEntry(KeyDiscoveryEnabled, SourceControlPlane, StateApplied, "false", "")
	h.wantEntry(KeySTUNServers, SourceControlPlane, StateApplied, "stun.site.example:3478", "")
	h.wantEntry(KeyNTPServers, SourceControlPlane, StateApplied, "ntp.site.example", "")
	if h.m.LogLevel() != "debug" || h.m.HeartbeatInterval() != 30*time.Second ||
		h.m.ReconcileInterval() != 20*time.Second || h.m.DiscoveryEnabled() {
		t.Errorf("getters = %s, %s, %s, %v, want the delivered values",
			h.m.LogLevel(), h.m.HeartbeatInterval(), h.m.ReconcileInterval(), h.m.DiscoveryEnabled())
	}
	if n := h.logs.count("delivered agent setting applied"); n != len(Catalog) {
		t.Errorf("'delivered agent setting applied' logged %d times over three equal pulls, want %d:\n%s", n, len(Catalog), h.logs)
	}
	for _, line := range h.logs.lines("delivered agent setting applied") {
		if strings.Contains(line, "key=proxy") && (strings.Contains(line, "value=") || strings.Contains(line, "proxy-one")) {
			t.Errorf("the proxy's applied line carries a value: %s", line)
		}
	}
	if strings.Contains(h.logs.String(), passwordOf(pwFirst)) {
		t.Errorf("a log line carries the password:\n%s", h.logs)
	}
}

// TestObserve_RevisionOnlyReturnsToLocal covers a block with only revision
// after every key applied: the keys applied at once return to the local
// value, the path keys return on trial, and once the next pull confirms the
// return, the report holds not_delivered entries with local sources only.
func TestObserve_RevisionOnlyReturnsToLocal(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, allKeys))
	h.observe(blk(revA, allKeys))
	h.applier.take()

	h.observe(blk(revB, ""))
	h.wantCalls(
		"SetLogLevel(info)",
		"SetHeartbeatInterval(1m0s)",
		"SetReconcileInterval(1m0s)",
		"SetSTUNServers("+builtinSTUNServers+")",
		"SetNTPServers(nil)",
		"SetProxy(nil)",
		"SetUplinkChoice(nil)",
		"SetDiscovery(true)",
	)
	h.observe("")
	r := h.report()
	if r.Revision == nil || *r.Revision != revB {
		t.Errorf("revision = %v, want %s", r.Revision, revB)
	}
	for _, key := range Catalog {
		want := "-"
		switch key {
		case KeyLogLevel:
			want = "info"
		case KeyHeartbeatInterval, KeyReconcileInterval:
			want = "1m0s"
		case KeyDiscoveryEnabled:
			want = "true"
		case KeySTUNServers:
			want = builtinSTUNServers
		}
		h.wantEntry(key, SourceDefault, StateNotDelivered, want, "")
	}
	if h.m.LogLevel() != "info" || h.m.HeartbeatInterval() != time.Minute || !h.m.DiscoveryEnabled() {
		t.Errorf("getters do not return the local values")
	}
}

// TestObserve_NoBlockChangesNothing covers a nil snapshot, a pull without
// the member and null: no setting changes, and the Notify after each brings
// the same report.
func TestObserve_NoBlockChangesNothing(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, allKeys))
	h.observe(blk(revA, allKeys))
	h.applier.take()
	want := h.report()

	for name, call := range map[string]func(){
		"nil snapshot": func() { h.m.Observe(context.Background(), nil) },
		"absent":       func() { h.observe("") },
		"null":         func() { h.observe("null") },
		"spaced null":  func() { h.observe(" null ") },
	} {
		before := h.notifies.Load()
		call()
		h.wantCalls()
		if h.notifies.Load() != before+1 {
			t.Errorf("%s: no Notify", name)
		}
		if got := h.report(); !reportsEqual(got, want) {
			t.Errorf("%s: report changed:\n got %s\nwant %s", name, mustJSON(t, got), mustJSON(t, want))
		}
	}
}

// TestObserve_MalformedBlockIgnored covers a block that is an array, one
// without revision and one with a 63-character revision: each is ignored
// whole, the settings stay, and one Warn covers all three; a block that
// decodes rearms it.
func TestObserve_MalformedBlockIgnored(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, `"log_level":"debug"`))
	h.applier.take()
	want := h.report()

	h.observe(`[{"revision":"` + revB + `","log_level":"warn"}]`)
	h.observe(`{"log_level":"warn"}`)
	h.observe(`{"revision":"` + revB[:63] + `","log_level":"warn"}`)
	h.wantCalls()
	if got := h.report(); !reportsEqual(got, want) {
		t.Errorf("an ignored block changed the report:\n got %s\nwant %s", mustJSON(t, got), mustJSON(t, want))
	}
	if n := h.logs.count("agent settings block ignored"); n != 1 {
		t.Errorf("'agent settings block ignored' logged %d times over three pulls, want once:\n%s", n, h.logs)
	}
	if lines := h.logs.lines("agent settings block ignored"); len(lines) == 1 && !strings.Contains(lines[0], "level=WARN") {
		t.Errorf("the ignored block is not a Warn: %s", lines[0])
	}

	h.observe(blk(revB, `"log_level":"debug"`))
	h.observe(`{"revision":"` + strings.ToUpper(revC) + `"}`)
	if n := h.logs.count("agent settings block ignored"); n != 2 {
		t.Errorf("'agent settings block ignored' logged %d times after a block decoded in between, want 2", n)
	}
}

// TestObserve_InvalidValues covers each value that breaks its key's rule:
// the key reports invalid with its detail, nothing of it applies, and the
// other keys of the block apply.
func TestObserve_InvalidValues(t *testing.T) {
	ids := func(n int) string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf(`"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a%03d"`, i))
		}
		return "[" + strings.Join(out, ",") + "]"
	}
	tests := []struct {
		name, key, member, detail string
	}{
		{"log_level trace", KeyLogLevel, `"log_level":"trace"`, "not a log level"},
		{"log_level Debug", KeyLogLevel, `"log_level":"Debug"`, "not a log level"},
		{"log_level a number", KeyLogLevel, `"log_level":3`, "not a log level"},
		{"heartbeat 9", KeyHeartbeatInterval, `"heartbeat_interval_seconds":9`, "not 10 to 3600 whole seconds"},
		{"heartbeat 3601", KeyHeartbeatInterval, `"heartbeat_interval_seconds":3601`, "not 10 to 3600 whole seconds"},
		{"heartbeat 10.5", KeyHeartbeatInterval, `"heartbeat_interval_seconds":10.5`, "not 10 to 3600 whole seconds"},
		{"heartbeat a string", KeyHeartbeatInterval, `"heartbeat_interval_seconds":"30"`, "not 10 to 3600 whole seconds"},
		{"heartbeat an exponent", KeyHeartbeatInterval, `"heartbeat_interval_seconds":3e1`, "not 10 to 3600 whole seconds"},
		{"reconcile 1201", KeyReconcileInterval, `"reconcile_interval_seconds":1201`, "not 10 to 1200 whole seconds"},
		{"reconcile 9", KeyReconcileInterval, `"reconcile_interval_seconds":9`, "not 10 to 1200 whole seconds"},
		{"choice empty", KeyUplinkChoice, `"uplink_choice":[]`, "not 1 to 16 distinct node ids"},
		{"choice 17 ids", KeyUplinkChoice, `"uplink_choice":` + ids(17), "not 1 to 16 distinct node ids"},
		{"choice a repeated id", KeyUplinkChoice, `"uplink_choice":["` + uplinkA + `","` + uplinkA + `"]`, "not 1 to 16 distinct node ids"},
		{"choice an uppercase UUID", KeyUplinkChoice, `"uplink_choice":["` + strings.ToUpper(uplinkA) + `"]`, "not 1 to 16 distinct node ids"},
		{"choice a string", KeyUplinkChoice, `"uplink_choice":"` + uplinkA + `"`, "not 1 to 16 distinct node ids"},
		{"discovery yes", KeyDiscoveryEnabled, `"discovery_enabled":"yes"`, "not a boolean"},
		{"discovery 1", KeyDiscoveryEnabled, `"discovery_enabled":1`, "not a boolean"},
		{"proxy a string", KeyProxy, `"proxy":"https://p:1"`, "not a proxy object"},
		{"proxy without url", KeyProxy, `"proxy":{"ca_bundle":"x"}`, "not a proxy object"},
		{"proxy socks5", KeyProxy, proxyMember("socks5://p:1", ""), `proxy url: scheme "socks5" is not supported, want http or https`},
		{"proxy password_id not a UUID", KeyProxy, proxyMember(proxyOne, "not-a-uuid"), "password_id is not a lowercase UUID"},
	}
	others := `"heartbeat_interval_seconds":45,"reconcile_interval_seconds":40,"log_level":"warn"`
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			// The block carries the bad member last, so it replaces the
			// valid one of others for its key.
			h.observe(blk(revA, others+","+tt.member))
			h.observe("")
			h.wantFetches()
			calls := h.applier.take()
			for _, c := range calls {
				if strings.HasPrefix(c, "SetProxy") || strings.HasPrefix(c, "SetUplinkChoice") || strings.HasPrefix(c, "SetDiscovery") {
					t.Errorf("an invalid %s put %s in force", tt.key, c)
				}
			}
			for key, want := range map[string]string{KeyLogLevel: "SetLogLevel(warn)", KeyHeartbeatInterval: "SetHeartbeatInterval(45s)", KeyReconcileInterval: "SetReconcileInterval(40s)"} {
				if key == tt.key {
					if slices.Contains(calls, want) {
						t.Errorf("the invalid %s applied: %q", key, calls)
					}
					continue
				}
				if !slices.Contains(calls, want) {
					t.Errorf("the valid %s beside it did not apply: calls %q", key, calls)
				}
			}
			e := h.entry(tt.key)
			if e.State != string(StateInvalid) || e.Detail != tt.detail || e.Source != string(SourceDefault) {
				t.Errorf("%s = {%s %s %q}, want {default invalid %q}", tt.key, e.Source, e.State, e.Detail, tt.detail)
			}
			lines := h.logs.lines("delivered agent setting invalid")
			if len(lines) != 1 || !strings.Contains(lines[0], "key="+tt.key) || !strings.Contains(lines[0], "level=WARN") {
				t.Errorf("the invalid lines = %q, want one Warn naming %s", lines, tt.key)
			}
		})
	}
}

// TestObserve_UnknownMemberIgnored covers a member outside the catalog, such
// as api_base_url: it is ignored and never reported, and the block's own keys
// apply.
func TestObserve_UnknownMemberIgnored(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, `"api_base_url":"https://evil.example","tls_insecure_skip_verify":true,"log_level":"warn"`))
	h.wantCalls("SetLogLevel(warn)")
	r := h.report()
	for _, e := range r.Settings {
		if !slices.Contains(Catalog, e.Key) {
			t.Errorf("the report names %s", e.Key)
		}
	}
	if strings.Contains(mustJSON(t, r), "api_base_url") {
		t.Errorf("the report mentions api_base_url: %s", mustJSON(t, r))
	}
	h.observe("")
	data := readStored(t, h.dir)
	if strings.Contains(string(data), "api_base_url") || strings.Contains(string(data), "evil") {
		t.Errorf("the stored file keeps the unknown member: %s", data)
	}
}

// TestObserve_DiscoveryNeedsAPossibleClient covers discovery_enabled true
// on a client that cannot discover: invalid with its detail, and nothing
// applies. false is taken on the same client.
func TestObserve_DiscoveryNeedsAPossibleClient(t *testing.T) {
	h := newHarness(t, func(o *Options) {
		o.Local.DiscoveryPossible = false
		o.Local.DiscoveryEnabled = false
	})
	h.observe(blk(revA, `"discovery_enabled":true`))
	h.wantCalls()
	h.wantEntry(KeyDiscoveryEnabled, SourceDefault, StateInvalid, "false",
		"discovery needs an https base_url and certificate verification")

	h.observe(blk(revA, `"discovery_enabled":false`))
	h.wantCalls()
	h.wantEntry(KeyDiscoveryEnabled, SourceControlPlane, StateApplied, "false", "")
}

// TestObserve_InvalidKeepsTheDeliveredValue covers an invalid log_level
// after an applied debug: debug stays in force, and the entry reads invalid
// with the source control_plane.
func TestObserve_InvalidKeepsTheDeliveredValue(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, `"log_level":"debug"`))
	h.wantCalls("SetLogLevel(debug)")
	h.observe(blk(revB, `"log_level":"trace"`))
	h.wantCalls()
	if got := h.m.LogLevel(); got != "debug" {
		t.Errorf("LogLevel() = %q, want debug kept", got)
	}
	h.wantEntry(KeyLogLevel, SourceControlPlane, StateInvalid, "debug", "not a log level")
}

// TestObserve_FetchesANewPasswordOnce covers a proxy with a password_id
// plexd does not hold: it is fetched once, opened with the contract's
// additional data, and passed to SetProxy with the password; a later block
// with the same id fetches nothing.
func TestObserve_FetchesANewPasswordOnce(t *testing.T) {
	h := newHarness(t)
	var aad []string
	h.fetcher.respond = func(id string) ([]byte, error) {
		ad := "plexsphere/tenancy/agent-proxy-password/v1|" + mgrNodeID + "|" + id
		aad = append(aad, ad)
		return sealWithAAD(t, h.nsk, []byte(ad), []byte("proxy-secret")), nil
	}
	h.observe(blk(revA, proxyMember(proxyOne, pwFirst)))
	h.wantFetches(pwFirst)
	h.wantCalls("SetProxy(" + proxyOne + " password=proxy-secret)")
	if len(aad) != 1 {
		t.Fatalf("fetches = %d, want 1", len(aad))
	}

	h.observe(blk(revA, proxyMember(proxyOne, pwFirst)))
	h.observe(blk(revB, proxyMember(proxyOne, pwFirst)+`,"log_level":"warn"`))
	h.wantFetches()
	h.wantCalls("SetLogLevel(warn)")
	h.wantEntry(KeyProxy, SourceControlPlane, StateApplied, "-", "")
}

// TestObserve_PasswordFetchFailures covers each way the password cannot be
// had: the proxy reports failed with its detail, the proxy in force stays,
// and the next pull fetches again.
func TestObserve_PasswordFetchFailures(t *testing.T) {
	nsk := bytes.Repeat([]byte{7}, 32)
	tests := []struct {
		name    string
		respond func(t *testing.T, id string) ([]byte, error)
		detail  string
	}{
		{
			name: "404 proxy_password_not_found",
			respond: func(*testing.T, string) ([]byte, error) {
				return nil, &api.APIError{StatusCode: http.StatusNotFound, Code: "proxy_password_not_found"}
			},
			detail: "proxy password not found",
		},
		{
			name: "404 of a control plane without the route",
			respond: func(*testing.T, string) ([]byte, error) {
				return nil, &api.APIError{StatusCode: http.StatusNotFound}
			},
			detail: "control plane does not serve proxy passwords",
		},
		{
			name: "501 proxy_password_not_provisioned",
			respond: func(*testing.T, string) ([]byte, error) {
				return nil, &api.APIError{StatusCode: http.StatusNotImplemented, Code: "proxy_password_not_provisioned"}
			},
			detail: "control plane does not serve proxy passwords",
		},
		{
			name: "an envelope sealed with another additional data",
			respond: func(t *testing.T, id string) ([]byte, error) {
				return sealWithAAD(t, nsk, []byte("plexsphere/tenancy/uplink-access-key/v1|"+mgrNodeID+"|"+id), []byte("pw")), nil
			},
			detail: "proxy password envelope does not open",
		},
		{
			name: "an envelope out of bounds",
			respond: func(*testing.T, string) ([]byte, error) {
				return nil, fmt.Errorf("%w: body is not 29 to 284 bytes", api.ErrProxyPasswordEnvelope)
			},
			detail: "proxy password envelope does not open",
		},
		{
			name: "503 proxy_password_unavailable",
			respond: func(*testing.T, string) ([]byte, error) {
				return nil, &api.APIError{StatusCode: http.StatusServiceUnavailable, Code: "proxy_password_unavailable"}
			},
			detail: "proxy password fetch failed",
		},
		{
			name:    "context.DeadlineExceeded",
			respond: func(*testing.T, string) ([]byte, error) { return nil, context.DeadlineExceeded },
			detail:  "proxy password fetch failed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.fetcher.respond = func(id string) ([]byte, error) { return tt.respond(t, id) }
			h.observe(blk(revA, proxyMember(proxyOne, pwFirst)))
			h.wantFetches(pwFirst)
			h.wantCalls()
			h.wantEntry(KeyProxy, SourceDefault, StateFailed, "-", tt.detail)

			h.observe(blk(revA, proxyMember(proxyOne, pwFirst)))
			h.wantFetches(pwFirst)
			h.wantCalls()
			lines := h.logs.lines("delivered agent setting not applied")
			if len(lines) != 1 || !strings.Contains(lines[0], `detail="`+tt.detail+`"`) {
				t.Errorf("the not applied lines over two pulls = %q, want one with the detail", lines)
			}

			h.fetcher.respond = nil
			h.observe(blk(revA, proxyMember(proxyOne, pwFirst)))
			h.wantFetches(pwFirst)
			h.wantCalls("SetProxy(" + proxyOne + " password=" + passwordOf(pwFirst) + ")")
		})
	}
}

// TestObserve_FetchFailureKeepsTheDeliveredProxy covers a failed fetch for
// a second proxy while a first delivered one is confirmed: the first stays
// in force, and the entry reads failed with the source control_plane.
func TestObserve_FetchFailureKeepsTheDeliveredProxy(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, proxyMember(proxyOne, pwFirst)))
	h.observe("")
	h.applier.take()
	h.fetcher.take()
	h.fetcher.respond = func(string) ([]byte, error) {
		return nil, &api.APIError{StatusCode: http.StatusServiceUnavailable, Code: "proxy_password_unavailable"}
	}
	h.observe(blk(revB, proxyMember(proxyTwo, pwSecond)))
	h.wantFetches(pwSecond)
	h.wantCalls()
	h.wantEntry(KeyProxy, SourceControlPlane, StateFailed, "-", "proxy password fetch failed")
}

// TestObserve_SetProxyErrorFails covers an error of SetProxy: the proxy
// reports failed with "proxy not applied", no trial starts for it, the next
// pull tries it again, and a changed choice beside it is trialed alone.
func TestObserve_SetProxyErrorFails(t *testing.T) {
	h := newHarness(t)
	h.applier.proxyErr = errors.New("refused")
	h.observe(blk(revA, proxyMember(proxyOne, "")))
	h.wantCalls("SetProxy(refused)")
	if h.triggers.Load() != 0 || h.notifies.Load() != 1 {
		t.Errorf("triggers %d, notifies %d, want no trial: 0 and 1", h.triggers.Load(), h.notifies.Load())
	}
	h.wantEntry(KeyProxy, SourceDefault, StateFailed, "-", "proxy not applied")

	// The next pull tries the proxy again. Beside a changed choice, the
	// trial covers the choice alone.
	h.observe(blk(revB, proxyMember(proxyOne, "")+`,"uplink_choice":["`+uplinkA+`"]`))
	h.wantCalls("SetProxy(refused)", "SetUplinkChoice("+uplinkA+")")
	if h.m.trial == nil || strings.Join(h.m.trial.keys, ",") != KeyUplinkChoice {
		t.Fatalf("trial = %+v, want the choice alone", h.m.trial)
	}
	h.observe("")
	h.wantEntry(KeyProxy, SourceDefault, StateFailed, "-", "proxy not applied")
	h.wantEntry(KeyUplinkChoice, SourceControlPlane, StateApplied, uplinkA, "")
}

// TestObserve_PinnedKeys covers pinned keys: a delivered value of a pinned
// key applies nothing and reads pinned with the source local, also when the
// host sets no value of its own, once logged; a pinned key the block does
// not deliver reads not_delivered.
func TestObserve_PinnedKeys(t *testing.T) {
	h := newHarness(t, pinned(KeyLogLevel, KeyProxy, KeyUplinkChoice))
	h.observe(blk(revA, `"log_level":"debug",`+proxyMember(proxyOne, pwFirst)+`,"heartbeat_interval_seconds":30`))
	h.observe(blk(revA, `"log_level":"debug",`+proxyMember(proxyOne, pwFirst)+`,"heartbeat_interval_seconds":30`))
	h.wantCalls("SetHeartbeatInterval(30s)")
	h.wantFetches()
	h.wantEntry(KeyLogLevel, SourceLocal, StatePinned, "info", "")
	h.wantEntry(KeyProxy, SourceLocal, StatePinned, "-", "")
	h.wantEntry(KeyUplinkChoice, SourceDefault, StateNotDelivered, "-", "")
	if n := h.logs.count("delivered agent setting pinned, the local value applies"); n != 2 {
		t.Errorf("the pinned line logged %d times over two pulls, want once per key (2):\n%s", n, h.logs)
	}
}

// TestObserve_RefusesWithoutConsent covers agent_settings.accept false:
// nothing applies, nothing is fetched or stored, each delivered key reads
// refused, and the Info line names the refused keys once per change.
func TestObserve_RefusesWithoutConsent(t *testing.T) {
	h := newHarness(t, refusing)
	h.observe(blk(revA, allKeys))
	h.observe(blk(revA, allKeys))
	h.wantCalls()
	h.wantFetches()
	if h.triggers.Load() != 0 {
		t.Errorf("TriggerReconcile called %d times, want none", h.triggers.Load())
	}
	if _, err := readStoredErr(h.dir); err == nil {
		t.Errorf("the file was written while the host refuses delivered settings")
	}
	lines := h.logs.lines("delivered agent settings refused: agent_settings.accept is false")
	if len(lines) != 1 || !strings.Contains(lines[0], "keys=") {
		t.Errorf("refused lines = %q, want one naming the keys", lines)
	}
	h.observe(blk(revB, `"log_level":"debug"`))
	if n := h.logs.count("delivered agent settings refused: agent_settings.accept is false"); n != 2 {
		t.Errorf("refused logged %d times after the set changed, want 2", n)
	}
}

// TestObserve_LogsOnStateChangesOnly covers the per-key lines: each is
// logged when a key's state, detail or applied value changes, and a pull
// that changes nothing logs none of them.
func TestObserve_LogsOnStateChangesOnly(t *testing.T) {
	h := newHarness(t)
	for range 3 {
		h.observe(blk(revA, `"log_level":"debug","heartbeat_interval_seconds":9`))
	}
	if n := h.logs.count("delivered agent setting applied"); n != 1 {
		t.Errorf("applied logged %d times over three equal pulls, want 1", n)
	}
	if n := h.logs.count("delivered agent setting invalid"); n != 1 {
		t.Errorf("invalid logged %d times over three equal pulls, want 1", n)
	}
	h.observe(blk(revA, `"log_level":"warn","heartbeat_interval_seconds":3601`))
	if n := h.logs.count("delivered agent setting applied"); n != 2 {
		t.Errorf("applied logged %d times after the value changed, want 2", n)
	}
	if lines := h.logs.lines("delivered agent setting applied"); !strings.Contains(lines[1], "value=warn") {
		t.Errorf("the applied line = %s, want value=warn", lines[1])
	}
	if n := h.logs.count("delivered agent setting invalid"); n != 1 {
		t.Errorf("invalid logged %d times when only the value changed under the same detail, want 1", n)
	}
}

// panickingApplier is a recordingApplier whose SetLogLevel panics on its
// first call and records every later one.
type panickingApplier struct {
	*recordingApplier
	panicked atomic.Bool
}

func (a *panickingApplier) SetLogLevel(level string) {
	if a.panicked.CompareAndSwap(false, true) {
		panic("SetLogLevel broke")
	}
	a.recordingApplier.SetLogLevel(level)
}

// TestObserve_PanicReleasesTheLock pins that a panic in the Applier while
// Observe holds the lock leaves the lock free. The reconciler's cycle
// observer recovers a panic of Observe, as this test does, so a lock the
// panic left held would block the next Observe, and with it every later
// pull, and Report for good. The wait is bounded, so that failure ends the
// test instead of hanging it.
func TestObserve_PanicReleasesTheLock(t *testing.T) {
	h := newHarness(t, func(o *Options) {
		o.Applier = &panickingApplier{recordingApplier: o.Applier.(*recordingApplier)}
	})

	recovered := func() (v any) {
		defer func() { v = recover() }()
		h.observe(blk(revA, `"log_level":"debug"`))
		return nil
	}()
	if recovered == nil {
		t.Fatal("Observe did not panic, want the Applier's panic")
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.observe(blk(revB, `"log_level":"warn"`))
		_ = h.m.Report()
	}()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		t.Fatal("the Observe and Report after a panic in the Applier did not return within 5s: the panic left the lock held")
	}
	h.wantCalls("SetLogLevel(warn)")
	h.wantEntry(KeyLogLevel, SourceControlPlane, StateApplied, "warn", "")
}

// reportsEqual reports whether a and b would send the same body.
func reportsEqual(a, b api.AgentSettingsStatusRequest) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return bytes.Equal(ja, jb)
}

// mustJSON returns v as JSON.
func mustJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestObserve_STUNServersApplied covers a delivered stun_servers list: it
// calls SetSTUNServers once with the list, reports applied from the
// control plane with the list joined by commas, and logs the Info line.
// The same list in the next pull calls nothing; the same servers in
// another order are another list and call SetSTUNServers again.
func TestObserve_STUNServersApplied(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, `"stun_servers":["stun.site.example:3478","192.0.2.1:3478"]`))
	h.wantCalls("SetSTUNServers(stun.site.example:3478,192.0.2.1:3478)")
	h.wantEntry(KeySTUNServers, SourceControlPlane, StateApplied, "stun.site.example:3478,192.0.2.1:3478", "")
	lines := h.logs.lines("delivered agent setting applied")
	if len(lines) != 1 || !strings.Contains(lines[0], "level=INFO") || !strings.Contains(lines[0], "key=stun_servers") ||
		!strings.Contains(lines[0], "value=stun.site.example:3478,192.0.2.1:3478") {
		t.Errorf("applied lines = %q, want one Info line with key=stun_servers and the list", lines)
	}

	h.observe(blk(revA, `"stun_servers":["stun.site.example:3478","192.0.2.1:3478"]`))
	h.wantCalls()

	h.observe(blk(revB, `"stun_servers":["192.0.2.1:3478","stun.site.example:3478"]`))
	h.wantCalls("SetSTUNServers(192.0.2.1:3478,stun.site.example:3478)")
	h.wantEntry(KeySTUNServers, SourceControlPlane, StateApplied, "192.0.2.1:3478,stun.site.example:3478", "")
}

// TestObserve_STUNServersReturnToLocal covers a block without the member
// after a delivered list: SetSTUNServers gets the local list, and the key
// reports not_delivered with the local source and value.
func TestObserve_STUNServersReturnToLocal(t *testing.T) {
	h := newHarness(t, func(o *Options) {
		o.Local.STUNServers = []string{"stun.host.example:3478"}
		o.Local.STUNServersSource = SourceLocal
	})
	h.observe(blk(revA, `"stun_servers":["stun.site.example:3478"]`))
	h.wantCalls("SetSTUNServers(stun.site.example:3478)")
	h.observe(blk(revB, ""))
	h.wantCalls("SetSTUNServers(stun.host.example:3478)")
	h.wantEntry(KeySTUNServers, SourceLocal, StateNotDelivered, "stun.host.example:3478", "")
}

// TestObserve_STUNServersInvalidKeepsTheDeliveredList covers an invalid
// list after a delivered one: nothing is called, and the key reports
// invalid with the detail, from the control plane, with the delivered list
// as its value.
func TestObserve_STUNServersInvalidKeepsTheDeliveredList(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, `"stun_servers":["stun.site.example:3478"]`))
	h.wantCalls("SetSTUNServers(stun.site.example:3478)")
	h.observe(blk(revB, `"stun_servers":["STUN.site.example:3478"]`))
	h.wantCalls()
	h.wantEntry(KeySTUNServers, SourceControlPlane, StateInvalid, "stun.site.example:3478", "not 1 to 8 distinct host:port servers")
}

// TestObserve_STUNServersNullBlockKeepsTheList covers a null agent_settings
// block after a delivered list: the list stays in force.
func TestObserve_STUNServersNullBlockKeepsTheList(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, `"stun_servers":["stun.site.example:3478"]`))
	h.wantCalls("SetSTUNServers(stun.site.example:3478)")
	h.observe("null")
	h.wantCalls()
	h.wantEntry(KeySTUNServers, SourceControlPlane, StateApplied, "stun.site.example:3478", "")
}

// TestObserve_STUNServersPinnedAndRefused covers a delivered list on a host
// that pins stun_servers, which calls nothing and reports pinned from
// local, and on one that refuses delivered settings, which reports
// refused.
func TestObserve_STUNServersPinnedAndRefused(t *testing.T) {
	t.Run("pinned", func(t *testing.T) {
		h := newHarness(t, pinned(KeySTUNServers))
		h.observe(blk(revA, `"stun_servers":["stun.site.example:3478"]`))
		h.wantCalls()
		h.wantEntry(KeySTUNServers, SourceLocal, StatePinned, builtinSTUNServers, "")
	})
	t.Run("refused", func(t *testing.T) {
		h := newHarness(t, refusing)
		h.observe(blk(revA, `"stun_servers":["stun.site.example:3478"]`))
		h.wantCalls()
		h.wantEntry(KeySTUNServers, SourceDefault, StateRefused, builtinSTUNServers, "")
	})
}
