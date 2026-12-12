package cmd

import (
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/plexsphere/plexd/internal/agent"
	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/dnssd"
)

// The build tests below call the build functions themselves, not the seams
// that TestMain replaces. Neither opens a socket: dnssd.NewDiscoverer and
// dnssd.NewResponder open nothing until Discover and Announce run, which
// no test here calls. The caller tests at the end replace the discoverer
// seam with a recorder that returns no discoverer.

// TestBuildUplinkDiscoverer pins when plexd up and plexd join get a
// discoverer: only while enabled is set, the base URL is https and the
// certificate verification is on. Every other configuration gets an
// untyped nil, which the callers' nil check sees as none. enabled decides
// alone, so the file's api.discovery.enabled does not override a value
// passed in its place.
func TestBuildUplinkDiscoverer(t *testing.T) {
	off := false
	tests := []struct {
		name    string
		mutate  func(cfg *agent.AgentConfig)
		enabled bool
		want    bool
	}{
		{
			name:   "not enabled where discovery is possible",
			mutate: func(*agent.AgentConfig) {},
		},
		{
			name:    "an http base URL",
			mutate:  func(cfg *agent.AgentConfig) { cfg.API.BaseURL = "http://cp.example" },
			enabled: true,
		},
		{
			name:    "tls_insecure_skip_verify with the discovery key unset",
			mutate:  func(cfg *agent.AgentConfig) { cfg.API.TLSInsecureSkipVerify = true },
			enabled: true,
		},
		{
			name:    "an https base URL",
			mutate:  func(*agent.AgentConfig) {},
			enabled: true,
			want:    true,
		},
		{
			name:    "enabled over a file that turns discovery off",
			mutate:  func(cfg *agent.AgentConfig) { cfg.API.Discovery.Enabled = &off },
			enabled: true,
			want:    true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &agent.AgentConfig{}
			cfg.API.BaseURL = "https://cp.example"
			cfg.WireGuard.InterfaceName = "plexd0"
			tt.mutate(cfg)

			d := buildUplinkDiscoverer(cfg, tt.enabled, slog.New(slog.DiscardHandler))
			if !tt.want {
				if d != nil {
					t.Errorf("buildUplinkDiscoverer() = %T, want an untyped nil", d)
				}
				return
			}
			if got, ok := d.(*dnssd.Discoverer); !ok || got == nil {
				t.Errorf("buildUplinkDiscoverer() = %T, want a non-nil *dnssd.Discoverer", d)
			}
		})
	}
}

// TestBuildUplinkAnnouncer pins when plexd up hands the uplink server an
// announcer: only with uplink.enabled and uplink.announce not false. Every
// other configuration gets an untyped nil, which the server takes as
// announcing nothing.
func TestBuildUplinkAnnouncer(t *testing.T) {
	off := false
	tests := []struct {
		name   string
		mutate func(cfg *agent.AgentConfig)
		want   bool
	}{
		{
			name:   "uplink enabled false",
			mutate: func(cfg *agent.AgentConfig) { cfg.Uplink.Enabled = false },
		},
		{
			name:   "announce false",
			mutate: func(cfg *agent.AgentConfig) { cfg.Uplink.Announce = &off },
		},
		{
			name:   "enabled with announce unset",
			mutate: func(*agent.AgentConfig) {},
			want:   true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &agent.AgentConfig{}
			cfg.Uplink.Enabled = true
			tt.mutate(cfg)

			a := buildUplinkAnnouncer(cfg, "plexd0", slog.New(slog.DiscardHandler))
			if !tt.want {
				if a != nil {
					t.Errorf("buildUplinkAnnouncer() = %T, want an untyped nil", a)
				}
				return
			}
			if got, ok := a.(*dnssd.Responder); !ok || got == nil {
				t.Errorf("buildUplinkAnnouncer() = %T, want a non-nil *dnssd.Responder", a)
			}
		})
	}
}

// recordDiscoverySwitch makes newUplinkDiscoverer record the enabled
// argument of every call and return no discoverer, until the test ends. It
// returns a function that reads what was recorded so far.
func recordDiscoverySwitch(t *testing.T) func() []bool {
	t.Helper()
	var (
		mu  sync.Mutex
		got []bool
	)
	old := newUplinkDiscoverer
	t.Cleanup(func() { newUplinkDiscoverer = old })
	newUplinkDiscoverer = func(_ *agent.AgentConfig, enabled bool, _ *slog.Logger) api.Discoverer {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, enabled)
		return nil
	}
	return func() []bool {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(got)
	}
}

// discoverySwitchCases are the api blocks the caller tests below add to
// the configuration, and the switch each caller must hand the seam.
var discoverySwitchCases = []struct {
	name    string
	apiYAML string
	want    bool
}{
	{name: "api.discovery.enabled false", apiYAML: "  discovery:\n    enabled: false\n", want: false},
	{name: "without api.discovery.enabled", want: true},
}

// TestRunUp_PassesTheDiscoverySwitch pins that plexd up hands the
// discoverer seam api.discovery.enabled, and true without the key. The
// control plane refuses the registration, which ends the start right after
// the client got its discoverer.
func TestRunUp_PassesTheDiscoverySwitch(t *testing.T) {
	for _, tt := range discoverySwitchCases {
		t.Run(tt.name, func(t *testing.T) {
			apiBase, requests := countingControlPlane(t)
			useFirewallController(t, &passingFirewallController{})
			recorded := recordDiscoverySwitch(t)
			writeUpConfigWithAPI(t, apiBase, tt.apiYAML, "")

			err := runUp(upCmd, nil)
			if err == nil || !strings.Contains(err.Error(), "registration") {
				t.Fatalf("runUp() = %v, want the registration failure", err)
			}
			if requests.Load() == 0 {
				t.Error("control plane received no requests, want the registration attempt")
			}
			if got, want := recorded(), []bool{tt.want}; !slices.Equal(got, want) {
				t.Errorf("enabled handed to newUplinkDiscoverer = %v, want %v", got, want)
			}
		})
	}
}

// TestJoinCommand_PassesTheDiscoverySwitch pins the same for plexd join:
// it hands the discoverer seam api.discovery.enabled, and true without the
// key, before the registration the control plane refuses.
func TestJoinCommand_PassesTheDiscoverySwitch(t *testing.T) {
	for _, tt := range discoverySwitchCases {
		t.Run(tt.name, func(t *testing.T) {
			oldCfgFile, oldAPIURL, oldAPIProxy, oldTokenFile := cfgFile, apiURL, apiProxy, joinTokenFile
			oldProject, oldHandle, oldResourceID := projectID, resourceHandle, requestedResourceID
			t.Cleanup(func() {
				cfgFile, apiURL, apiProxy, joinTokenFile = oldCfgFile, oldAPIURL, oldAPIProxy, oldTokenFile
				projectID, resourceHandle, requestedResourceID = oldProject, oldHandle, oldResourceID
			})
			apiProxy, joinTokenFile = "", ""
			projectID, resourceHandle, requestedResourceID = "", "", ""
			// An ambient variable of these would outrank the file's api block.
			for _, name := range []string{
				"PLEXD_API_TLS_CA_FILE", "PLEXD_API_PROXY", "PLEXD_API_PROXY_CA_FILE",
				"PLEXD_API_PROXY_PASSWORD_FILE", "PLEXD_API_PINNED_KEYS",
			} {
				t.Setenv(name, "")
			}

			apiBase, requests := countingControlPlane(t)
			recorded := recordDiscoverySwitch(t)
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "config.yaml")
			cfg := "data_dir: " + dir + "\n" +
				"api:\n" +
				"  base_url: " + apiBase + "\n" +
				tt.apiYAML +
				"registration:\n" +
				"  project_id: 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0\n" +
				"  resource_handle: join-discovery-switch-test\n" +
				"  token_value: psb_test_join_discovery_switch_token\n" +
				"  max_retry_duration: 1s\n"
			if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			stderr := redirectStderr(t)

			// The explicit empty --api keeps an ambient PLEXD_API, which feeds
			// the flag default at package init, from replacing the file's base
			// URL.
			_, err := executeCmd(t, "join", "--config", cfgPath, "--api=")

			rootCmd.SetOut(nil)
			rootCmd.SetErr(nil)

			if err == nil || !strings.Contains(err.Error(), "plexd join: registration") {
				t.Fatalf("plexd join = %v, want the registration failure\nstderr:\n%s", err, stderr())
			}
			if requests.Load() == 0 {
				t.Error("control plane received no requests, want the registration attempt")
			}
			if got, want := recorded(), []bool{tt.want}; !slices.Equal(got, want) {
				t.Errorf("enabled handed to newUplinkDiscoverer = %v, want %v", got, want)
			}
		})
	}
}
