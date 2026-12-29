package cmd

import (
	"context"
	"crypto/sha256"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/agent"
	"github.com/plexsphere/plexd/internal/agentsettings"
	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/nat"
	"github.com/plexsphere/plexd/internal/proxytest"
	"github.com/plexsphere/plexd/internal/reconcile"
	"github.com/plexsphere/plexd/internal/timeserver"
	"github.com/plexsphere/plexd/internal/tlstest"
)

// intervalRecorder records every interval a fan-out hands it.
type intervalRecorder struct {
	mu  sync.Mutex
	got []time.Duration
}

func (r *intervalRecorder) set(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, d)
}

func (r *intervalRecorder) recorded() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.got)
}

// TestIntervalFanout pins the three edges of the fan-out: a loop that
// registers before any set is handed nothing and runs on the interval it
// was built with, a set reaches every registered loop, and a loop that
// registers after a set is handed the last interval set, which is how a
// restored heartbeat interval reaches loops built after the restore. The
// fan-out keeps the names of the loops in the order they registered.
func TestIntervalFanout(t *testing.T) {
	t.Run("add before any set calls nothing", func(t *testing.T) {
		var f intervalFanout
		var early intervalRecorder
		f.add("early", early.set)
		if got := early.recorded(); len(got) != 0 {
			t.Errorf("intervals handed to a loop added before any set = %v, want none", got)
		}
	})

	t.Run("set reaches every loop", func(t *testing.T) {
		var f intervalFanout
		var a, b intervalRecorder
		f.add("first", a.set)
		f.add("second", b.set)
		f.set(45 * time.Second)
		f.set(time.Minute)
		want := []time.Duration{45 * time.Second, time.Minute}
		if got := a.recorded(); !slices.Equal(got, want) {
			t.Errorf("first loop got %v, want %v", got, want)
		}
		if got := b.recorded(); !slices.Equal(got, want) {
			t.Errorf("second loop got %v, want %v", got, want)
		}
		if got, want := f.registered(), []string{"first", "second"}; !slices.Equal(got, want) {
			t.Errorf("registered() = %q, want %q", got, want)
		}
	})

	t.Run("add after set replays the last value", func(t *testing.T) {
		var f intervalFanout
		f.set(45 * time.Second)
		f.set(time.Minute)
		var late intervalRecorder
		f.add("late", late.set)
		if got, want := late.recorded(), []time.Duration{time.Minute}; !slices.Equal(got, want) {
			t.Errorf("loop added after two sets got %v, want only the last %v", got, want)
		}
		f.set(2 * time.Minute)
		if got, want := late.recorded(), []time.Duration{time.Minute, 2 * time.Minute}; !slices.Equal(got, want) {
			t.Errorf("loop added after a set, after the next set, got %v, want %v", got, want)
		}
	})
}

// loadLocalAgentSettings runs the configuration through loadMergedConfig,
// as runUp does, with file as the config file ("" for none), env set and
// --log-level set to flagLevel, and returns localAgentSettings of the
// result. Every variable the merge reads for a setting key is cleared
// first, so an ambient one changes nothing.
func loadLocalAgentSettings(t *testing.T, file string, env map[string]string, flagLevel string) agentsettings.Local {
	t.Helper()
	for _, name := range []string{
		"PLEXD_LOG_LEVEL", "PLEXD_API_PROXY", "PLEXD_API_PROXY_CA_FILE",
		"PLEXD_API_PROXY_PASSWORD_FILE", "PLEXD_API_TLS_CA_FILE",
		"PLEXD_API_PINNED_KEYS", "PLEXD_AGENT_SETTINGS_ACCEPT",
		"PLEXD_AGENT_SETTINGS_PINNED",
	} {
		t.Setenv(name, "")
	}
	for name, value := range env {
		t.Setenv(name, value)
	}
	oldAPIURL, oldAPIProxy, oldMode, oldLogLevel := apiURL, apiProxy, mode, logLevel
	oldProject, oldHandle, oldResourceID := projectID, resourceHandle, requestedResourceID
	t.Cleanup(func() {
		apiURL, apiProxy, mode, logLevel = oldAPIURL, oldAPIProxy, oldMode, oldLogLevel
		projectID, resourceHandle, requestedResourceID = oldProject, oldHandle, oldResourceID
	})
	apiURL, apiProxy, mode = "", "", ""
	projectID, resourceHandle, requestedResourceID = "", "", ""
	value := flagLevel
	if value == "" {
		// Without a flag on the command line the variable holds the flag's
		// default.
		value = rootCmd.PersistentFlags().Lookup("log-level").DefValue
	}
	if err := rootCmd.PersistentFlags().Set("log-level", value); err != nil {
		t.Fatalf("set --log-level: %v", err)
	}

	path := filepath.Join(t.TempDir(), "config.yaml")
	if file != "" {
		if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}
	cfg, _, err := loadMergedConfig(path)
	if err != nil {
		t.Fatalf("loadMergedConfig: %v", err)
	}
	return localAgentSettings(cfg)
}

// TestLocalAgentSettings pins the host's value and source of each key by
// the issue's table, through the merge runUp runs: a key is local when the
// host's configuration names it, from whichever layer reaches it, and
// default otherwise.
func TestLocalAgentSettings(t *testing.T) {
	const base = "api:\n  base_url: https://cp.example.com\n"
	const (
		def   = agentsettings.SourceDefault
		local = agentsettings.SourceLocal
	)
	// defaults is the result for a configuration that names none of the
	// keys, with an https base URL.
	defaults := agentsettings.Local{
		LogLevel:                "info",
		LogLevelSource:          def,
		HeartbeatInterval:       agent.DefaultHeartbeatInterval,
		HeartbeatIntervalSource: def,
		ReconcileInterval:       reconcile.DefaultInterval,
		ReconcileIntervalSource: def,
		ProxySource:             def,
		DiscoveryEnabled:        true,
		DiscoveryEnabledSource:  def,
		DiscoveryPossible:       true,
		STUNServers:             nat.DefaultSTUNServers,
		STUNServersSource:       def,
	}
	with := func(edit func(l *agentsettings.Local)) agentsettings.Local {
		l := defaults
		l.STUNServers = slices.Clone(defaults.STUNServers)
		edit(&l)
		return l
	}
	tests := []struct {
		name      string
		file      string
		env       map[string]string
		flagLevel string
		want      agentsettings.Local
	}{
		{
			name: "no config file",
			want: with(func(l *agentsettings.Local) { l.DiscoveryPossible = false }),
		},
		{
			name: "a file that names none of the keys",
			file: base,
			want: defaults,
		},
		{
			name:      "log_level from --log-level",
			file:      base,
			flagLevel: "warn",
			want:      with(func(l *agentsettings.Local) { l.LogLevel, l.LogLevelSource = "warn", local }),
		},
		{
			name: "log_level from PLEXD_LOG_LEVEL",
			file: base,
			env:  map[string]string{"PLEXD_LOG_LEVEL": "error"},
			want: with(func(l *agentsettings.Local) { l.LogLevel, l.LogLevelSource = "error", local }),
		},
		{
			name: "log_level from the file",
			file: base + "log_level: debug\n",
			want: with(func(l *agentsettings.Local) { l.LogLevel, l.LogLevelSource = "debug", local }),
		},
		{
			name: "an unknown log_level reads as info",
			file: base + "log_level: trace\n",
			want: with(func(l *agentsettings.Local) { l.LogLevel, l.LogLevelSource = "info", local }),
		},
		{
			name: "both intervals from the file",
			file: base + "heartbeat:\n  interval: 1500ms\nreconcile:\n  interval: 15s\n",
			want: with(func(l *agentsettings.Local) {
				l.HeartbeatInterval, l.HeartbeatIntervalSource = 1500*time.Millisecond, local
				l.ReconcileInterval, l.ReconcileIntervalSource = 15*time.Second, local
			}),
		},
		{
			name: "proxy from PLEXD_API_PROXY",
			file: base,
			env:  map[string]string{"PLEXD_API_PROXY": "http://proxy.example:3128"},
			want: with(func(l *agentsettings.Local) { l.ProxySource = local }),
		},
		{
			name: "discovery_enabled true from the file",
			file: base + "  discovery:\n    enabled: true\n",
			want: with(func(l *agentsettings.Local) { l.DiscoveryEnabled, l.DiscoveryEnabledSource = true, local }),
		},
		{
			name: "discovery_enabled false from the file",
			file: base + "  discovery:\n    enabled: false\n",
			want: with(func(l *agentsettings.Local) { l.DiscoveryEnabled, l.DiscoveryEnabledSource = false, local }),
		},
		{
			name: "no discovery with tls_insecure_skip_verify",
			file: base + "  tls_insecure_skip_verify: true\n",
			want: with(func(l *agentsettings.Local) { l.DiscoveryPossible = false }),
		},
		{
			name: "stun_servers from the file",
			file: base + "nat:\n  stun_servers: [\"stun.site.example:3478\", \"192.0.2.1:3478\"]\n",
			want: with(func(l *agentsettings.Local) {
				l.STUNServers, l.STUNServersSource = []string{"stun.site.example:3478", "192.0.2.1:3478"}, local
			}),
		},
		{
			name: "an empty stun_servers from the file",
			file: base + "nat:\n  enabled: false\n  stun_servers: []\n",
			want: with(func(l *agentsettings.Local) { l.STUNServers, l.STUNServersSource = []string{}, local }),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := loadLocalAgentSettings(t, tt.file, tt.env, tt.flagLevel); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("localAgentSettings() =\n%+v\nwant\n%+v", got, tt.want)
			}
		})
	}
}

// TestLocalAgentSettings_SkipVerifyRefusesDeliveredDiscovery pins the
// issue's case end to end: a manager built from the local values of a
// configuration with tls_insecure_skip_verify reports a delivered
// discovery_enabled true as invalid, with the detail that names why.
func TestLocalAgentSettings_SkipVerifyRefusesDeliveredDiscovery(t *testing.T) {
	local := loadLocalAgentSettings(t, "api:\n  base_url: https://cp.example.com\n  tls_insecure_skip_verify: true\n", nil, "")
	m := agentsettings.New(agentsettings.Options{
		DataDir: t.TempDir(),
		NodeID:  "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1",
		Local:   local,
	})
	m.Observe(context.Background(), &api.NodeStateSnapshot{
		AgentSettings: []byte(`{"revision":"` + strings.Repeat("a", 64) + `","discovery_enabled":true}`),
	})
	for _, e := range m.Report().Settings {
		if e.Key != agentsettings.KeyDiscoveryEnabled {
			continue
		}
		const detail = "discovery needs an https base_url and certificate verification"
		if e.State != "invalid" || e.Detail != detail {
			t.Errorf("discovery_enabled = %+v, want invalid with %q", e, detail)
		}
		return
	}
	t.Fatal("the report has no discovery_enabled entry")
}

// recordingReconcileControl records what the applier hands the reconciler.
type recordingReconcileControl struct {
	mu        sync.Mutex
	intervals []time.Duration
	triggers  int
}

func (r *recordingReconcileControl) SetInterval(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.intervals = append(r.intervals, d)
}

func (r *recordingReconcileControl) TriggerReconcile() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.triggers++
}

func (r *recordingReconcileControl) recorded() ([]time.Duration, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.intervals), r.triggers
}

// newTestApplier returns the applier plexd up builds, over a client of an
// https control plane that is never dialed.
func newTestApplier(t *testing.T) *agentSettingsApplier {
	t.Helper()
	cfg := &agent.AgentConfig{API: api.Config{BaseURL: "https://cp.example.com"}}
	client, err := api.NewControlPlane(cfg.API, "test", discardLogger())
	if err != nil {
		t.Fatalf("NewControlPlane: %v", err)
	}
	levelVar := new(slog.LevelVar)
	levelVar.Set(slog.LevelInfo)
	timeSrv := newTimeServer(timeserver.Options{})
	t.Cleanup(timeSrv.Close)
	return &agentSettingsApplier{
		levelVar:    levelVar,
		fanout:      &intervalFanout{},
		client:      client,
		cfg:         cfg,
		logger:      discardLogger(),
		stunServers: nat.NewServerList(nat.DefaultSTUNServers),
		timeServer:  timeSrv,
	}
}

// The uplink Nodes the routing subtests of TestAgentSettingsApplier rank.
const (
	applierUplinkA = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1"
	applierUplinkB = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2"
	applierUplinkD = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e4"
)

// newRoutingTestApplier returns the applier plexd up builds, over a client
// whose base URL names a closed loopback port, so a request walks the
// ranking past route 0, and the uplink route of a proxytest stand-in for
// each of nodeIDs, with the priorities 10, 20 and so on in their order.
// Each stand-in admits a CONNECT to the base URL's host:port only and
// carries it to a control plane that answers every request with an empty
// object. The client verifies that control plane with tls_ca_file and pins
// each stand-in's key, as it does an uplink Node's.
func newRoutingTestApplier(t *testing.T, nodeIDs ...string) (*agentSettingsApplier, []api.UplinkRoute, []*proxytest.Proxy) {
	t.Helper()
	ca := tlstest.NewCA(t)
	cp := ca.Server(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}))
	target := closedLoopbackAddr(t)
	cfg := &agent.AgentConfig{API: api.Config{BaseURL: "https://" + target, TLSCAFile: ca.File()}}
	client, err := api.NewControlPlane(cfg.API, "test", discardLogger())
	if err != nil {
		t.Fatalf("NewControlPlane: %v", err)
	}
	var (
		routes   []api.UplinkRoute
		standins []*proxytest.Proxy
	)
	for i, id := range nodeIDs {
		standinTLS := tlstest.NewCA(t).ServerTLSConfig(t)
		standin := startStandinProxy(t, proxytest.Options{
			TLS:      standinTLS,
			Target:   target,
			Upstream: cp.Listener.Addr().String(),
		})
		routes = append(routes, api.UplinkRoute{
			NodeID:      id,
			Addresses:   []string{"127.0.0.1"},
			Port:        standin.Addr().(*net.TCPAddr).Port,
			Priority:    10 * (i + 1),
			Fingerprint: sha256.Sum256(standinTLS.Certificates[0].Leaf.RawSubjectPublicKeyInfo),
		})
		standins = append(standins, standin)
	}
	levelVar := new(slog.LevelVar)
	levelVar.Set(slog.LevelInfo)
	return &agentSettingsApplier{
		levelVar: levelVar,
		fanout:   &intervalFanout{},
		client:   client,
		cfg:      cfg,
		logger:   discardLogger(),
	}, routes, standins
}

// wantClientPath fails t unless the client's active path is kind, through
// the uplink Node uplinkID for an uplink path.
func wantClientPath(t *testing.T, a *agentSettingsApplier, kind, uplinkID, when string) {
	t.Helper()
	if got := a.client.Path(); got.Kind != kind || got.UplinkNodeID != uplinkID {
		t.Errorf("client path %s = %+v, want kind %q through %q", when, got, kind, uplinkID)
	}
}

// TestAgentSettingsApplier pins where each setter of the applier lands in
// plexd up: the level variable of the process logger, the loops of the
// fan-out, the reconciler once it is handed over, the discoverer seam, the
// time server, and the control plane client.
func TestAgentSettingsApplier(t *testing.T) {
	t.Run("SetSTUNServers stores the list", func(t *testing.T) {
		a := newTestApplier(t)
		want := []string{"stun.site.example:3478", "192.0.2.1:3478"}
		a.SetSTUNServers(want)
		if got := a.stunServers.Load(); !slices.Equal(got, want) {
			t.Errorf("servers after SetSTUNServers = %q, want %q", got, want)
		}
	})

	t.Run("SetNTPServers reaches the time server and returns its error", func(t *testing.T) {
		ts := useTimeServer(t)
		a := newTestApplier(t)
		if err := a.SetNTPServers([]string{stubNTPServer}); err != nil {
			t.Fatalf("SetNTPServers with a free port = %v, want nil", err)
		}
		ts.waitForStubTime(t)
		if err := a.SetNTPServers(nil); err != nil {
			t.Fatalf("SetNTPServers(nil) = %v, want nil", err)
		}
		held, err := net.ListenPacket("udp4", ts.localAddr())
		if err != nil {
			t.Fatalf("the port after SetNTPServers(nil): %v, want it free", err)
		}
		defer held.Close()
		err = a.SetNTPServers([]string{stubNTPServer})
		if want := "could not open " + ts.localAddr() + ": "; err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("SetNTPServers with a held port = %v, want an error that starts with %q", err, want)
		}
	})

	t.Run("SetLogLevel moves the level variable", func(t *testing.T) {
		a := newTestApplier(t)
		a.SetLogLevel("debug")
		if got := a.levelVar.Level(); got != slog.LevelDebug {
			t.Errorf("level after SetLogLevel(debug) = %v, want %v", got, slog.LevelDebug)
		}
		a.SetLogLevel("error")
		if got := a.levelVar.Level(); got != slog.LevelError {
			t.Errorf("level after SetLogLevel(error) = %v, want %v", got, slog.LevelError)
		}
	})

	t.Run("SetHeartbeatInterval reaches the registered loops", func(t *testing.T) {
		a := newTestApplier(t)
		var early, late intervalRecorder
		a.fanout.add("early", early.set)
		a.SetHeartbeatInterval(45 * time.Second)
		a.fanout.add("late", late.set)
		want := []time.Duration{45 * time.Second}
		if got := early.recorded(); !slices.Equal(got, want) {
			t.Errorf("loop registered before = %v, want %v", got, want)
		}
		if got := late.recorded(); !slices.Equal(got, want) {
			t.Errorf("loop registered after = %v, want %v", got, want)
		}
	})

	t.Run("SetReconcileInterval waits for the reconciler", func(t *testing.T) {
		a := newTestApplier(t)
		r := reconcile.NewReconciler(nil, reconcile.Config{Interval: time.Minute}, discardLogger())
		// The state age floor is three intervals, so MaxAge under a limit
		// of one second reads the reconciler's interval.
		r.SetMaxAgeSeconds(1)

		a.SetReconcileInterval(20 * time.Second)
		if got, want := r.MaxAge(), 3*time.Minute; got != want {
			t.Errorf("MaxAge after SetReconcileInterval before setReconciler = %v, want %v from the built interval", got, want)
		}
		a.setReconciler(r)
		a.SetReconcileInterval(20 * time.Second)
		if got, want := r.MaxAge(), time.Minute; got != want {
			t.Errorf("MaxAge after SetReconcileInterval(20s) = %v, want %v", got, want)
		}
	})

	t.Run("triggerReconcile waits for the reconciler", func(t *testing.T) {
		a := newTestApplier(t)
		a.triggerReconcile()
		a.SetReconcileInterval(20 * time.Second)
		r := &recordingReconcileControl{}
		a.setReconciler(r)
		if intervals, triggers := r.recorded(); len(intervals) != 0 || triggers != 0 {
			t.Errorf("before setReconciler the reconciler got intervals %v and %d triggers, want none", intervals, triggers)
		}
		a.triggerReconcile()
		a.SetReconcileInterval(30 * time.Second)
		intervals, triggers := r.recorded()
		if want := []time.Duration{30 * time.Second}; !slices.Equal(intervals, want) {
			t.Errorf("intervals = %v, want %v", intervals, want)
		}
		if triggers != 1 {
			t.Errorf("triggers = %d, want 1", triggers)
		}
	})

	// The seam's discoverer finds the stand-in of uplink Node D, so a
	// request after SetDiscovery(true) reaches the control plane through
	// it only when the client holds that discoverer. SetDiscovery(false)
	// hands the client no discoverer, which drops the discovered route
	// and moves the client back to route 0.
	t.Run("SetDiscovery passes enabled to the discoverer seam and its discoverer to the client", func(t *testing.T) {
		a, routes, standins := newRoutingTestApplier(t, applierUplinkD)
		discovered := routes[0]
		discovered.Discovered = "dns"
		d := &recordingDiscoverer{routes: []api.UplinkRoute{discovered}}
		var (
			mu   sync.Mutex
			args []bool
			cfgs []*agent.AgentConfig
		)
		old := newUplinkDiscoverer
		t.Cleanup(func() { newUplinkDiscoverer = old })
		newUplinkDiscoverer = func(cfg *agent.AgentConfig, enabled bool, _ *slog.Logger) api.Discoverer {
			mu.Lock()
			defer mu.Unlock()
			args = append(args, enabled)
			cfgs = append(cfgs, cfg)
			if enabled {
				return d
			}
			return nil
		}
		a.SetDiscovery(true)
		if err := a.client.GetJSON(t.Context(), "/v1/discovery-test", &struct{}{}); err != nil {
			t.Fatalf("request after SetDiscovery(true) = %v, want it carried through the discovered uplink Node", err)
		}
		if calls := d.recorded(); len(calls) != 1 {
			t.Errorf("Discover calls = %q, want 1", calls)
		}
		if n := standins[0].Stats().Tunnels; n < 1 {
			t.Errorf("tunnels through the discovered uplink Node = %d, want at least 1", n)
		}
		wantClientPath(t, a, api.ControlPlanePathUplink, applierUplinkD, "after SetDiscovery(true)")
		a.SetDiscovery(false)
		wantClientPath(t, a, api.ControlPlanePathDirect, "", "after SetDiscovery(false)")
		mu.Lock()
		defer mu.Unlock()
		if want := []bool{true, false}; !slices.Equal(args, want) {
			t.Errorf("enabled handed to newUplinkDiscoverer = %v, want %v", args, want)
		}
		for i, cfg := range cfgs {
			if cfg != a.cfg {
				t.Errorf("call %d got config %p, want the applier's %p", i, cfg, a.cfg)
			}
		}
	})

	// Uplink Node A ranks before B by priority. The choice of B alone
	// leaves A out, so a request reaches the control plane through B, and
	// the choice of A alone then leaves the active route out, which moves
	// the client back to route 0.
	t.Run("SetUplinkChoice ranks the pull routes of the client", func(t *testing.T) {
		a, routes, standins := newRoutingTestApplier(t, applierUplinkA, applierUplinkB)
		a.client.SetUplinks(routes)
		a.SetUplinkChoice([]string{applierUplinkB})
		if err := a.client.GetJSON(t.Context(), "/v1/uplink-choice-test", &struct{}{}); err != nil {
			t.Fatalf("request after SetUplinkChoice(B) = %v, want it carried through uplink Node B", err)
		}
		wantClientPath(t, a, api.ControlPlanePathUplink, applierUplinkB, "after SetUplinkChoice(B)")
		if n := standins[0].Stats().Tunnels; n != 0 {
			t.Errorf("tunnels through uplink Node A, which the choice leaves out = %d, want 0", n)
		}
		a.SetUplinkChoice([]string{applierUplinkA})
		wantClientPath(t, a, api.ControlPlanePathDirect, "", "after SetUplinkChoice(A)")
	})

	t.Run("CheckProxy and SetProxy reach the client", func(t *testing.T) {
		a := newTestApplier(t)
		refused := api.ProxyOverride{URL: "socks5://proxy.example:1080"}
		err := a.CheckProxy(refused)
		if err == nil {
			t.Fatal("CheckProxy(socks5) = nil, want the client's refusal")
		}
		if want := a.client.CheckProxy(refused); want == nil || err.Error() != want.Error() {
			t.Errorf("CheckProxy(socks5) = %v, want the client's %v", err, want)
		}
		if err := a.CheckProxy(api.ProxyOverride{URL: "http://proxy.example:3128"}); err != nil {
			t.Errorf("CheckProxy(http proxy) = %v, want nil", err)
		}

		if err := a.SetProxy(&refused); err == nil {
			t.Error("SetProxy(socks5) = nil, want the client's refusal")
		}
		if got := a.client.Path().Kind; got != api.ControlPlanePathDirect {
			t.Errorf("path after a refused SetProxy = %q, want %q", got, api.ControlPlanePathDirect)
		}
		if err := a.SetProxy(&api.ProxyOverride{URL: "http://proxy.example:3128"}); err != nil {
			t.Fatalf("SetProxy(http proxy) = %v", err)
		}
		if got := a.client.Path().Kind; got != api.ControlPlanePathProxy {
			t.Errorf("path after SetProxy = %q, want %q", got, api.ControlPlanePathProxy)
		}
		if err := a.SetProxy(nil); err != nil {
			t.Fatalf("SetProxy(nil) = %v", err)
		}
		if got := a.client.Path().Kind; got != api.ControlPlanePathDirect {
			t.Errorf("path after SetProxy(nil) = %q, want %q", got, api.ControlPlanePathDirect)
		}
	})
}

// TestObserveContained pins that a panic in the state store's cycle
// observer is logged as the reconciler logs one of its own observer and
// goes no further, so the agent settings manager that observes the cycle
// after it still runs, and that an observer that returns is called once
// and logs nothing.
func TestObserveContained(t *testing.T) {
	logs := newRecordingHandler()
	logger := slog.New(logs)
	desired := &api.NodeStateSnapshot{}

	var calls int
	observeContained(t.Context(), logger, func(_ context.Context, got *api.NodeStateSnapshot) {
		calls++
		if got != desired {
			t.Errorf("observer got %p, want the cycle's snapshot %p", got, desired)
		}
	}, desired)
	if calls != 1 {
		t.Errorf("observer calls = %d, want 1", calls)
	}
	if n := logs.countAt(slog.LevelError); n != 0 {
		t.Errorf("Error records after an observer that returned = %d, want 0", n)
	}

	observeContained(t.Context(), logger, func(context.Context, *api.NodeStateSnapshot) {
		panic("store observer broke")
	}, desired)
	if n := logs.count(slog.LevelError, "cycle observer panicked"); n != 1 {
		t.Fatalf("records %q = %d, want 1", "cycle observer panicked", n)
	}
	attrs := logs.attrsOf(slog.LevelError, "cycle observer panicked")
	if attrs["component"] != "reconcile" {
		t.Errorf("component = %q, want reconcile", attrs["component"])
	}
	if !strings.Contains(attrs["error"], "store observer broke") {
		t.Errorf("error = %q, want the panic value", attrs["error"])
	}
}
