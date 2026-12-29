package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/agentsettings"
	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/proxytest"
	"github.com/plexsphere/plexd/internal/tlstest"
	"github.com/plexsphere/plexd/internal/tunnel"
)

// TestRunUp_LogsAtTheFileLevel pins the repair of the file's log_level
// through the real entry point. A config file that says log_level: debug,
// with neither --log-level nor PLEXD_LOG_LEVEL set, used to log at Info,
// because the flag's default of info outranked the file. The file's mode
// fails validation, which runAgent checks right after it builds the logger,
// so runUp returns with the logger built and nothing started.
func TestRunUp_LogsAtTheFileLevel(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := "mode: not-a-mode\nlog_level: debug\ndata_dir: " + dir + "\napi:\n  base_url: https://cp.example.com\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("PLEXD_LOG_LEVEL", "")

	// A run without --log-level holds the flag's default.
	flag := rootCmd.PersistentFlags().Lookup("log-level")
	if flag == nil {
		t.Fatal("rootCmd has no --log-level flag")
	}
	oldCfgFile, oldAPIURL, oldAPIProxy, oldMode, oldLogLevel := cfgFile, apiURL, apiProxy, mode, logLevel
	t.Cleanup(func() {
		cfgFile, apiURL, apiProxy, mode, logLevel = oldCfgFile, oldAPIURL, oldAPIProxy, oldMode, oldLogLevel
	})
	cfgFile, apiURL, apiProxy, mode, logLevel = path, "", "", "", flag.DefValue

	var (
		leveler slog.Leveler
		handler slog.Handler
	)
	build := newLogHandler
	t.Cleanup(func() { newLogHandler = build })
	newLogHandler = func(lvl slog.Leveler) slog.Handler {
		leveler, handler = lvl, build(lvl)
		return handler
	}

	err := runUp(upCmd, nil)
	if err == nil || !strings.Contains(err.Error(), "invalid mode") {
		t.Fatalf("runUp() = %v, want the validation failure of the mode", err)
	}
	if leveler == nil {
		t.Fatal("runUp built no log handler before validation")
	}
	if got := leveler.Level(); got != slog.LevelDebug {
		t.Errorf("log level = %v, want %v from the file", got, slog.LevelDebug)
	}
	if !handler.Enabled(t.Context(), slog.LevelDebug) {
		t.Error("the log handler is not enabled for Debug, want it to log at the file's level")
	}
}

// TestParseLogLevel pins the mapping of level names: the four names map to
// their slog levels, and any other name, the empty one included, reads as
// info.
func TestParseLogLevel(t *testing.T) {
	tests := []struct {
		name string
		want slog.Level
	}{
		{"debug", slog.LevelDebug},
		{"info", slog.LevelInfo},
		{"warn", slog.LevelWarn},
		{"error", slog.LevelError},
		{"", slog.LevelInfo},
		{"trace", slog.LevelInfo},
		{"DEBUG", slog.LevelInfo},
	}
	for _, tt := range tests {
		if got := parseLogLevel(tt.name); got != tt.want {
			t.Errorf("parseLogLevel(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// agentSettingsRevision is a revision an agent_settings block carries: 64
// lowercase hex characters.
var agentSettingsRevision = strings.Repeat("5e", 32)

// The listeners of an agentSettingsControlPlane: the base URL's, which
// plexd reaches directly, and the one the tunnels of a stand-in proxy lead
// to.
const (
	viaDirect = "direct"
	viaProxy  = "proxy"
)

// agentSettingsControlPlane is a control plane whose state pull answers the
// state a test sets. It counts the pulls of each listener it serves, keeps
// the body of every agent settings report, desktop status report, desktop
// relay status report and time server status report and the time of every
// heartbeat, and holds the event stream open as a real control plane does: an
// empty object would end each stream at once, and the reconnect engine dials
// again without a wait after a clean close. Every other route, the
// heartbeat's included, answers an empty object.
type agentSettingsControlPlane struct {
	state atomic.Pointer[string]

	mu                 sync.Mutex
	pulls              map[string]int
	reports            [][]byte
	desktopStatus      []string
	desktopRelayStatus []string
	timeServerStatus   []string
	heartbeats         []time.Time
}

func newAgentSettingsControlPlane(state string) *agentSettingsControlPlane {
	cp := &agentSettingsControlPlane{pulls: make(map[string]int)}
	cp.setState(state)
	return cp
}

func (cp *agentSettingsControlPlane) setState(state string) { cp.state.Store(&state) }

// handler serves the control plane on a listener named via.
func (cp *agentSettingsControlPlane) handler(via string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/events"):
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, ": ok\n\n")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/state"):
			cp.mu.Lock()
			cp.pulls[via]++
			cp.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, *cp.state.Load())
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/agent-settings-status"):
			body, _ := io.ReadAll(r.Body)
			cp.mu.Lock()
			cp.reports = append(cp.reports, body)
			cp.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"accepted_at":"2026-12-12T00:00:00Z"}`)
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/desktop-status"):
			body, _ := io.ReadAll(r.Body)
			cp.mu.Lock()
			cp.desktopStatus = append(cp.desktopStatus, strings.TrimSpace(string(body)))
			cp.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"accepted_at":"2026-12-17T00:00:00Z"}`)
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/desktop-relay-status"):
			body, _ := io.ReadAll(r.Body)
			cp.mu.Lock()
			cp.desktopRelayStatus = append(cp.desktopRelayStatus, strings.TrimSpace(string(body)))
			cp.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"accepted_at":"2026-12-21T00:00:00Z"}`)
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/time-server-status"):
			body, _ := io.ReadAll(r.Body)
			cp.mu.Lock()
			cp.timeServerStatus = append(cp.timeServerStatus, strings.TrimSpace(string(body)))
			cp.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"accepted_at":"2026-12-29T00:00:00Z"}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/heartbeat"):
			cp.mu.Lock()
			cp.heartbeats = append(cp.heartbeats, time.Now())
			cp.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, "{}")
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, "{}")
		}
	})
}

// desktopStatusReports returns the body of every desktop status report
// received so far.
func (cp *agentSettingsControlPlane) desktopStatusReports() []string {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return slices.Clone(cp.desktopStatus)
}

// desktopRelayStatusReports returns the body of every desktop relay status
// report received so far.
func (cp *agentSettingsControlPlane) desktopRelayStatusReports() []string {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return slices.Clone(cp.desktopRelayStatus)
}

// timeServerStatusReports returns the body of every time server status report
// received so far.
func (cp *agentSettingsControlPlane) timeServerStatusReports() []string {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return slices.Clone(cp.timeServerStatus)
}

// heartbeatTimes returns when each heartbeat received so far arrived.
func (cp *agentSettingsControlPlane) heartbeatTimes() []time.Time {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return slices.Clone(cp.heartbeats)
}

// pullsVia returns the number of state pulls the listener via answered.
func (cp *agentSettingsControlPlane) pullsVia(via string) int {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.pulls[via]
}

// sentReports decodes every agent settings report received so far, with
// unknown members refused as the control plane refuses them.
func (cp *agentSettingsControlPlane) sentReports(t *testing.T) []api.AgentSettingsStatusRequest {
	t.Helper()
	cp.mu.Lock()
	bodies := slices.Clone(cp.reports)
	cp.mu.Unlock()
	out := make([]api.AgentSettingsStatusRequest, 0, len(bodies))
	for i, body := range bodies {
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		var req api.AgentSettingsStatusRequest
		if err := dec.Decode(&req); err != nil {
			t.Fatalf("report %d does not decode: %v: %s", i, err, body)
		}
		out = append(out, req)
	}
	return out
}

// lastEntry returns the entry of key in the last report received, and
// false before a report arrived.
func (cp *agentSettingsControlPlane) lastEntry(t *testing.T, key string) (api.AgentSettingReportEntry, bool) {
	t.Helper()
	reports := cp.sentReports(t)
	if len(reports) == 0 {
		return api.AgentSettingReportEntry{}, false
	}
	for _, e := range reports[len(reports)-1].Settings {
		if e.Key == key {
			return e, true
		}
	}
	return api.AgentSettingReportEntry{}, false
}

// agentSettingsRig is a daemon of a resumed node against an
// agentSettingsControlPlane over TLS, with its data directory and the CA
// the client verifies the control plane with. The control plane has to be
// https: the client takes no delivered proxy in front of an http one.
type agentSettingsRig struct {
	cp      *agentSettingsControlPlane
	ca      *tlstest.CA
	direct  *httptest.Server
	guard   *recordingHostFirewallGuard
	dataDir string
}

// newAgentSettingsRig writes the configuration of the daemon and seeds its
// identity. The test starts it with startRunUp, after it replaced the log
// handler it needs. The mesh interface is a stand-in, so the test needs no
// privilege, the pinned MTU skips the STUN probe, and the host firewall
// guard is a recorder, so the run is the same on every platform.
func newAgentSettingsRig(t *testing.T, state string) *agentSettingsRig {
	t.Helper()
	return newAgentSettingsRigWith(t, state, "")
}

// newAgentSettingsRigWith is newAgentSettingsRig with extraYAML appended to
// the configuration as further top-level blocks.
func newAgentSettingsRigWith(t *testing.T, state, extraYAML string) *agentSettingsRig {
	t.Helper()
	return newAgentSettingsRigWithTunnel(t, state, "tunnel:\n  enabled: false\n", extraYAML)
}

// newAgentSettingsRigWithTunnel is newAgentSettingsRigWith with tunnelYAML as
// the tunnel block, as upDaemonYAMLWithTunnel takes it.
func newAgentSettingsRigWithTunnel(t *testing.T, state, tunnelYAML, extraYAML string) *agentSettingsRig {
	t.Helper()
	// Outside a cluster no PlexdHook list runs; an ambient
	// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	cp := newAgentSettingsControlPlane(state)
	ca := tlstest.NewCA(t)
	direct := ca.Server(t, cp.handler(viaDirect))
	useWGController(t, &statsWGController{})
	guard := &recordingHostFirewallGuard{}
	useHostFirewallGuard(t, guard)
	dataDir := writeUpConfigWithAPI(t, direct.URL, "  tls_ca_file: "+ca.File()+"\n", upDaemonYAMLWithTunnel(t, tunnelYAML)+
		"reconcile:\n  interval: 1s\n"+
		"wireguard:\n  interface_name: "+readdressTestInterface+"\n  mtu: 1420\n"+extraYAML)
	seedIdentity(t, dataDir, upResumedNodeID, upResumedNSK)
	return &agentSettingsRig{cp: cp, ca: ca, direct: direct, guard: guard, dataDir: dataDir}
}

// waitForFirstReport waits until the daemon sent its first agent settings
// report, which its start sends before any block arrived.
func (rig *agentSettingsRig) waitForFirstReport(t *testing.T) {
	t.Helper()
	waitUntil(t, "the first agent settings report", func() bool {
		return len(rig.cp.sentReports(t)) > 0
	})
}

// lockedLog is a writer that keeps what a text handler writes, for the
// goroutines of a daemon at once.
type lockedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// TestRunUp_ReportsAgentSettingsAtStart pins the report a start sends
// before any block arrived: no revision, the host's consent, and every key
// in catalog order, each not_delivered with the host's own value and its
// source. The file sets log_level and reconcile.interval, so those two read
// local, and the rest default; the file sets no nat.stun_servers, so
// stun_servers reads the built-in list. ntp_servers has no value of the
// host.
func TestRunUp_ReportsAgentSettingsAtStart(t *testing.T) {
	rig := newAgentSettingsRig(t, "{}")
	shutdown := startRunUp(t)
	defer shutdown()

	rig.waitForFirstReport(t)
	first := rig.cp.sentReports(t)[0]
	if first.Revision != nil {
		t.Errorf("revision = %q, want none before a block arrived", *first.Revision)
	}
	if !first.Accepts {
		t.Error("accepts = false, want true without agent_settings.accept")
	}
	value := func(s string) *string { return &s }
	want := []api.AgentSettingReportEntry{
		{Key: agentsettings.KeyLogLevel, Source: "local", State: "not_delivered", Value: value("error")},
		{Key: agentsettings.KeyHeartbeatInterval, Source: "default", State: "not_delivered", Value: value("30s")},
		{Key: agentsettings.KeyReconcileInterval, Source: "local", State: "not_delivered", Value: value("1s")},
		{Key: agentsettings.KeyProxy, Source: "default", State: "not_delivered"},
		{Key: agentsettings.KeyUplinkChoice, Source: "default", State: "not_delivered"},
		{Key: agentsettings.KeyDiscoveryEnabled, Source: "default", State: "not_delivered", Value: value("true")},
		{Key: agentsettings.KeySTUNServers, Source: "default", State: "not_delivered", Value: value("stun.l.google.com:19302,stun.cloudflare.com:3478")},
		{Key: agentsettings.KeyNTPServers, Source: "default", State: "not_delivered"},
	}
	if len(first.Settings) != len(want) {
		t.Fatalf("entries = %+v, want %d", first.Settings, len(want))
	}
	for i, w := range want {
		got := first.Settings[i]
		if got.Key != w.Key || got.Source != w.Source || got.State != w.State || got.Detail != "" ||
			(got.Value == nil) != (w.Value == nil) || (got.Value != nil && *got.Value != *w.Value) {
			t.Errorf("entry %d = %s, want %s", i, formatReportEntry(got), formatReportEntry(w))
		}
	}
}

// formatReportEntry renders e with its value, for a test failure.
func formatReportEntry(e api.AgentSettingReportEntry) string {
	value := "<none>"
	if e.Value != nil {
		value = *e.Value
	}
	return fmt.Sprintf("{key %s, source %s, state %s, value %s, detail %q}", e.Key, e.Source, e.State, value, e.Detail)
}

// TestRunUp_DeliveredLogLevel pins that a delivered log_level: debug moves
// the level of the logger runAgent built while it runs. The handler is a
// text handler with the level newLogHandler is handed, as in production,
// and the file says error: no Debug line is written before the delivery,
// and one is after it.
func TestRunUp_DeliveredLogLevel(t *testing.T) {
	logs := &lockedLog{}
	build := newLogHandler
	t.Cleanup(func() { newLogHandler = build })
	newLogHandler = func(lvl slog.Leveler) slog.Handler {
		return slog.NewTextHandler(logs, &slog.HandlerOptions{Level: lvl})
	}
	rig := newAgentSettingsRig(t, "{}")
	shutdown := startRunUp(t)
	defer shutdown()

	// The cycles of the first two pulls are over once a third pull
	// arrives. The second found no drift, which the reconciler logs at
	// Debug.
	waitUntil(t, "three state pulls", func() bool { return rig.cp.pullsVia(viaDirect) >= 3 })
	if out := logs.String(); strings.Contains(out, " level=DEBUG ") {
		t.Fatalf("a Debug line before the delivery, at log_level error:\n%s", out)
	}

	rig.cp.setState(fmt.Sprintf(`{"agent_settings":{"revision":%q,"log_level":"debug"}}`, agentSettingsRevision))
	waitUntil(t, "a Debug line after the delivered debug", func() bool {
		return strings.Contains(logs.String(), " level=DEBUG ")
	})
	waitUntil(t, "the report of the delivered level", func() bool {
		e, ok := rig.cp.lastEntry(t, agentsettings.KeyLogLevel)
		return ok && e.State == "applied" && e.Source == "control_plane" && e.Value != nil && *e.Value == "debug"
	})
}

// TestRunUp_DeliveredSTUNServers pins that a pull delivering stun_servers
// reaches the manager plexd up runs: the next report reads the key applied
// from the control plane with the delivered list. Where plexd serves desktop
// sessions, the next attach offers the viewer the delivered list too: an
// attach reads the servers in force when it starts, not those of the start.
func TestRunUp_DeliveredSTUNServers(t *testing.T) {
	desktopDeps := useDesktopSessionDeps(t)
	rig := newAgentSettingsRigWithTunnel(t, "{}", "", "")
	shutdown := startRunUp(t)
	defer shutdown()

	rig.waitForFirstReport(t)
	attachServers := desktopDeps.wired(t).STUNServers
	if !desktopSessionsServed {
		if attachServers != nil {
			t.Fatal("a build that serves no desktop sessions wired their STUN servers")
		}
	} else if got, want := attachServers(), []string{"stun.l.google.com:19302", "stun.cloudflare.com:3478"}; !slices.Equal(got, want) {
		t.Errorf("STUN servers of a desktop attach before the delivery = %q, want the built-in %q", got, want)
	}

	rig.cp.setState(fmt.Sprintf(`{"agent_settings":{"revision":%q,"stun_servers":["stun.site.example:3478"]}}`, agentSettingsRevision))
	waitUntil(t, "the report of the delivered STUN servers", func() bool {
		e, ok := rig.cp.lastEntry(t, agentsettings.KeySTUNServers)
		return ok && e.State == "applied" && e.Source == "control_plane" && e.Value != nil && *e.Value == "stun.site.example:3478"
	})
	if desktopSessionsServed {
		waitUntil(t, "the delivered STUN servers at a desktop attach", func() bool {
			return slices.Equal(attachServers(), []string{"stun.site.example:3478"})
		})
	}
}

// desktopDepsCapture keeps what plexd up wired desktop sessions with, and
// the relay wiring it handed desktopSessionDeps.
type desktopDepsCapture struct {
	mu    sync.Mutex
	deps  *tunnel.DesktopSessionDeps
	relay desktopRelayWiring
}

// useDesktopSessionDeps records, for one test, what plexd up wires desktop
// sessions with. It wires the same.
func useDesktopSessionDeps(t *testing.T) *desktopDepsCapture {
	t.Helper()
	c := &desktopDepsCapture{}
	build := newDesktopSessionDeps
	t.Cleanup(func() { newDesktopSessionDeps = build })
	newDesktopSessionDeps = func(allowed bool, verifier *api.Ed25519Verifier, reporter tunnel.DesktopReporter, stunServers func() []string, relay desktopRelayWiring, logger *slog.Logger) tunnel.DesktopSessionDeps {
		deps := build(allowed, verifier, reporter, stunServers, relay, logger)
		c.mu.Lock()
		defer c.mu.Unlock()
		c.deps = &deps
		c.relay = relay
		return deps
	}
	return c
}

// reporterAlone reports whether deps hold reporter and nothing else: nothing
// that serves a screen, and nothing of the relayed path.
func reporterAlone(deps tunnel.DesktopSessionDeps, reporter tunnel.DesktopReporter) bool {
	return deps.Reporter == reporter && deps.Keys == nil && deps.Opener == nil && deps.Connect == nil && deps.STUNServers == nil &&
		deps.Relays == nil && deps.PeerMeshAddr == nil && deps.MeshAddr == nil && deps.OpenPinhole == nil
}

// wired waits until plexd up wired desktop sessions, and returns with what.
func (c *desktopDepsCapture) wired(t *testing.T) tunnel.DesktopSessionDeps {
	t.Helper()
	var deps *tunnel.DesktopSessionDeps
	waitUntil(t, "the wiring of desktop sessions", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		deps = c.deps
		return deps != nil
	})
	return *deps
}

// wiredRelay waits until plexd up wired desktop sessions, and returns the
// relay wiring it handed desktopSessionDeps, which every build gets.
func (c *desktopDepsCapture) wiredRelay(t *testing.T) desktopRelayWiring {
	t.Helper()
	c.wired(t)
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.relay
}

// TestRunUp_DeliveredProxy pins that a delivered proxy carries the pulls
// after it. The proxy's tunnels lead to a second listener of the control
// plane, so a pull that arrives there went through the proxy. The trial
// that the delivery starts is confirmed by that pull, and the report then
// says the proxy is the control plane's and applied.
func TestRunUp_DeliveredProxy(t *testing.T) {
	rig := newAgentSettingsRig(t, "{}")
	upstream := rig.ca.Server(t, rig.cp.handler(viaProxy))
	proxy := startStandinProxy(t, proxytest.Options{
		Target:   rig.direct.Listener.Addr().String(),
		Upstream: upstream.Listener.Addr().String(),
	})
	logs := useRecordingDaemonLog(t)
	shutdown := startRunUp(t)
	defer shutdown()

	rig.waitForFirstReport(t)
	if n := proxy.Stats().Tunnels; n != 0 {
		t.Fatalf("tunnels before the delivery = %d, want 0", n)
	}
	rig.cp.setState(fmt.Sprintf(`{"agent_settings":{"revision":%q,"proxy":{"url":"http://%s"}}}`,
		agentSettingsRevision, proxy.Addr()))

	waitUntil(t, "a tunnel through the delivered proxy", func() bool { return proxy.Stats().Tunnels > 0 })
	waitUntil(t, "a state pull through the delivered proxy", func() bool { return rig.cp.pullsVia(viaProxy) > 0 })
	waitUntil(t, "the report of the applied proxy", func() bool {
		e, ok := rig.cp.lastEntry(t, agentsettings.KeyProxy)
		return ok && e.State == "applied" && e.Source == "control_plane"
	})

	reports := rig.cp.sentReports(t)
	last := reports[len(reports)-1]
	if last.Revision == nil || *last.Revision != agentSettingsRevision {
		t.Errorf("revision of the last report = %v, want %s", last.Revision, agentSettingsRevision)
	}
	if e, _ := rig.cp.lastEntry(t, agentsettings.KeyProxy); e.Value != nil {
		t.Errorf("proxy entry carries the value %q, want none", *e.Value)
	}
	if n := logs.count(slog.LevelInfo, "agent settings path change on trial"); n != 1 {
		t.Errorf("trials = %d, want 1", n)
	}
	if got := logs.attrsOf(slog.LevelInfo, "agent settings path change on trial")["keys"]; got != "[proxy]" {
		t.Errorf("keys of the trial = %q, want [proxy]", got)
	}
	if n := logs.count(slog.LevelInfo, "agent settings path change confirmed"); n != 1 {
		t.Errorf("confirmations = %d, want 1", n)
	}
	if n := logs.count(slog.LevelWarn, "agent settings path change rolled back"); n != 0 {
		t.Errorf("rollbacks = %d, want 0", n)
	}
}

// TestRunUp_DeliveredProxyRollsBack pins the rollback of a delivered proxy
// that cuts the node off: a proxy on a closed port fails every pull, so no
// pull confirms the trial, and when the trial times out plexd returns to
// the direct path, the pulls reach the control plane again, and the report
// says the proxy was rolled back. The trial timeout is shortened through
// the manager's seam, below the 30 s the configuration allows.
func TestRunUp_DeliveredProxyRollsBack(t *testing.T) {
	const trialTimeout = 5 * time.Second
	build := newAgentSettingsManager
	t.Cleanup(func() { newAgentSettingsManager = build })
	newAgentSettingsManager = func(opts agentsettings.Options) *agentsettings.Manager {
		opts.Config.TrialTimeout = trialTimeout
		return build(opts)
	}
	rig := newAgentSettingsRig(t, "{}")
	logs := useRecordingDaemonLog(t)
	shutdown := startRunUp(t)
	defer shutdown()

	rig.waitForFirstReport(t)
	rig.cp.setState(fmt.Sprintf(`{"agent_settings":{"revision":%q,"proxy":{"url":"http://%s"}}}`,
		agentSettingsRevision, closedLoopbackAddr(t)))

	waitUntil(t, "the trial of the delivered proxy", func() bool {
		return logs.count(slog.LevelInfo, "agent settings path change on trial") > 0
	})
	waitUntil(t, "the rollback of the delivered proxy", func() bool {
		return logs.count(slog.LevelWarn, "agent settings path change rolled back") > 0
	})
	attrs := logs.attrsOf(slog.LevelWarn, "agent settings path change rolled back")
	if attrs["keys"] != "[proxy]" || attrs["timeout"] != trialTimeout.String() {
		t.Errorf("rollback attributes = %v, want keys [proxy] and timeout %s", attrs, trialTimeout)
	}
	// No pull reached the control plane through the closed port, so
	// nothing confirmed the trial.
	if n := logs.count(slog.LevelInfo, "agent settings path change confirmed"); n != 0 {
		t.Errorf("confirmations = %d, want 0", n)
	}

	direct := rig.cp.pullsVia(viaDirect)
	waitUntil(t, "a state pull that reaches the control plane directly again", func() bool {
		return rig.cp.pullsVia(viaDirect) > direct
	})
	waitUntil(t, "the report of the rolled-back proxy", func() bool {
		e, ok := rig.cp.lastEntry(t, agentsettings.KeyProxy)
		return ok && e.State == "rolled_back"
	})
	e, _ := rig.cp.lastEntry(t, agentsettings.KeyProxy)
	if e.Source != "default" {
		t.Errorf("source of the rolled-back proxy = %q, want default: no local proxy is set", e.Source)
	}
	if want := "no state pull succeeded within " + trialTimeout.String(); e.Detail != want {
		t.Errorf("detail = %q, want %q", e.Detail, want)
	}
	if e.Value != nil {
		t.Errorf("proxy entry carries the value %q, want none", *e.Value)
	}
}

// TestRunUp_RestoresDeliveredHeartbeatInterval pins the fan-out of
// runAgent both ways, on the host firewall guard. A delivered heartbeat
// interval reaches the guard while plexd runs. The next start restores it
// from agent-settings.json and hands it to the guard as the guard
// registers, before any pull: the pulls of that start carry no block,
// which changes nothing. TestRunUp_RegistersTheHeartbeatLoops pins which
// loops register with the fan-out, and TestRunUp_DeliveredHeartbeatInterval
// that the heartbeat itself follows a delivered interval.
func TestRunUp_RestoresDeliveredHeartbeatInterval(t *testing.T) {
	rig := newAgentSettingsRig(t, "{}")
	// The first run is stopped halfway through the test, and by the defer
	// when the test fails before that.
	var stopOnce sync.Once
	first := startRunUp(t)
	stopFirst := func() { stopOnce.Do(first) }
	defer stopFirst()
	rig.waitForFirstReport(t)
	if got := rig.guard.recordedIntervals(); len(got) != 0 {
		t.Errorf("guard intervals before a delivery = %v, want none", got)
	}

	rig.cp.setState(fmt.Sprintf(`{"agent_settings":{"revision":%q,"heartbeat_interval_seconds":45}}`, agentSettingsRevision))
	waitUntil(t, "the report of the delivered interval", func() bool {
		e, ok := rig.cp.lastEntry(t, agentsettings.KeyHeartbeatInterval)
		return ok && e.State == "applied" && e.Source == "control_plane" && e.Value != nil && *e.Value == "45s"
	})
	if got, want := rig.guard.recordedIntervals(), []time.Duration{45 * time.Second}; !slices.Equal(got, want) {
		t.Errorf("guard intervals after the delivery = %v, want %v", got, want)
	}
	stopFirst()
	if _, err := os.Stat(filepath.Join(rig.dataDir, agentsettings.FileName)); err != nil {
		t.Fatalf("stored agent settings: %v", err)
	}

	rig.cp.setState("{}")
	guard := &recordingHostFirewallGuard{}
	useHostFirewallGuard(t, guard)
	sent := len(rig.cp.sentReports(t))
	pulls := rig.cp.pullsVia(viaDirect)
	shutdown := startRunUp(t)
	defer shutdown()

	waitUntil(t, "the first report of the second start", func() bool {
		return len(rig.cp.sentReports(t)) > sent
	})
	if got, want := guard.recordedIntervals(), []time.Duration{45 * time.Second}; !slices.Equal(got, want) {
		t.Errorf("guard intervals of the second start = %v, want %v from the stored settings", got, want)
	}
	restored := rig.cp.sentReports(t)[sent]
	if restored.Revision == nil || *restored.Revision != agentSettingsRevision {
		t.Errorf("revision of the restored report = %v, want %s", restored.Revision, agentSettingsRevision)
	}
	if len(restored.Settings) != len(agentsettings.Catalog) {
		t.Fatalf("entries of the restored report = %+v, want %d", restored.Settings, len(agentsettings.Catalog))
	}
	e := restored.Settings[1]
	if e.Key != agentsettings.KeyHeartbeatInterval || e.State != "applied" || e.Source != "control_plane" ||
		e.Value == nil || *e.Value != "45s" {
		t.Errorf("heartbeat entry of the restored report = %s, want applied control_plane 45s", formatReportEntry(e))
	}
	// A pull of the second start carries no block, which keeps what is
	// held and hands the guard nothing new.
	waitUntil(t, "a state pull of the second start", func() bool {
		return rig.cp.pullsVia(viaDirect) > pulls+1
	})
	if got, want := guard.recordedIntervals(), []time.Duration{45 * time.Second}; !slices.Equal(got, want) {
		t.Errorf("guard intervals after a pull of the second start = %v, want %v", got, want)
	}
}

// TestRunUp_RegistersTheHeartbeatLoops pins the loops runAgent registers
// with the fan-out of the heartbeat interval, by the names it registers
// them under, in their order. The rig's node has a WireGuard device and a
// host firewall guard, so the guard, the handshake reporter and the
// round-trip probe register beside the heartbeat, the status reports, the
// policy status reporter, the uplink status reporter and the time server
// status reporter.
//
// The relay, ingress, user access, site-to-site and desktop relay status
// reporters register only in bridge mode. No runUp test reaches bridge
// mode: the bridge managers it builds and the relays it starts have no fakes
// in this harness. Their five registrations are therefore not pinned here.
func TestRunUp_RegistersTheHeartbeatLoops(t *testing.T) {
	var fanout atomic.Pointer[intervalFanout]
	build := newIntervalFanout
	t.Cleanup(func() { newIntervalFanout = build })
	newIntervalFanout = func() *intervalFanout {
		f := build()
		fanout.Store(f)
		return f
	}
	rig := newAgentSettingsRig(t, "{}")
	shutdown := startRunUp(t)
	defer shutdown()

	// runAgent starts the reconciler after the last loop registered.
	waitUntil(t, "a state pull", func() bool { return rig.cp.pullsVia(viaDirect) > 0 })
	f := fanout.Load()
	if f == nil {
		t.Fatal("runAgent built no fan-out through newIntervalFanout")
	}
	want := []string{
		"host firewall guard",
		"heartbeat",
		"status reports",
		"handshake reporter",
		"policy status reporter",
		"round-trip probe",
		"uplink status reporter",
		"time server status reporter",
	}
	if got := f.registered(); !slices.Equal(got, want) {
		t.Errorf("loops registered with the fan-out = %q, want %q", got, want)
	}
}

// TestRunUp_DeliveredHeartbeatInterval pins that a delivered heartbeat
// interval re-paces the heartbeat itself. The file sets heartbeat.interval
// to 1h, so after the heartbeat of the start the next one is an hour away.
// A delivered heartbeat_interval_seconds of 10 restarts the heartbeat's
// wait when the pull that carries it is applied, about a second after the
// state changed, so the second heartbeat arrives about 11 s after the
// change. The bounds leave room for a loaded host and stay inside
// waitUntil's 30 s.
func TestRunUp_DeliveredHeartbeatInterval(t *testing.T) {
	rig := newAgentSettingsRigWith(t, "{}", "heartbeat:\n  interval: 1h\n")
	shutdown := startRunUp(t)
	defer shutdown()

	rig.waitForFirstReport(t)
	waitUntil(t, "the heartbeat of the start", func() bool { return len(rig.cp.heartbeatTimes()) > 0 })
	if n := len(rig.cp.heartbeatTimes()); n != 1 {
		t.Fatalf("heartbeats before the delivery = %d, want 1 on the local interval of 1h", n)
	}

	delivered := time.Now()
	rig.cp.setState(fmt.Sprintf(`{"agent_settings":{"revision":%q,"heartbeat_interval_seconds":10}}`, agentSettingsRevision))
	waitUntil(t, "a second heartbeat on the delivered interval", func() bool { return len(rig.cp.heartbeatTimes()) > 1 })
	after := rig.cp.heartbeatTimes()[1].Sub(delivered)
	if after < 9*time.Second || after > 20*time.Second {
		t.Errorf("second heartbeat %v after the delivery, want about 11s: the delivered 10s after the pull that applies it", after)
	}
	waitUntil(t, "the report of the delivered interval", func() bool {
		e, ok := rig.cp.lastEntry(t, agentsettings.KeyHeartbeatInterval)
		return ok && e.State == "applied" && e.Source == "control_plane" && e.Value != nil && *e.Value == "10s"
	})
}
