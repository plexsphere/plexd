package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/health"
	"github.com/plexsphere/plexd/internal/meshdns"
	"github.com/plexsphere/plexd/internal/upgrade"
)

func TestAgentConfig_ApplyDefaults(t *testing.T) {
	var cfg AgentConfig
	cfg.ApplyDefaults()

	if cfg.Mode != DefaultMode {
		t.Errorf("Mode = %q, want %q", cfg.Mode, DefaultMode)
	}
	if cfg.LogLevel != DefaultLogLevel {
		t.Errorf("LogLevel = %q, want %q", cfg.LogLevel, DefaultLogLevel)
	}
	if cfg.DataDir != DefaultDataDir {
		t.Errorf("DataDir = %q, want %q", cfg.DataDir, DefaultDataDir)
	}
	if cfg.Upgrade.ReleaseBaseURL != "https://github.com/plexsphere/plexd/releases/download" {
		t.Errorf("Upgrade.ReleaseBaseURL = %q, want %q", cfg.Upgrade.ReleaseBaseURL, "https://github.com/plexsphere/plexd/releases/download")
	}
	if cfg.Upgrade.SigningIdentityRegexp != upgrade.DefaultSigningIdentityRegexp {
		t.Errorf("Upgrade.SigningIdentityRegexp = %q, want %q", cfg.Upgrade.SigningIdentityRegexp, upgrade.DefaultSigningIdentityRegexp)
	}
	if cfg.Upgrade.SigningIssuer != "https://token.actions.githubusercontent.com" {
		t.Errorf("Upgrade.SigningIssuer = %q, want %q", cfg.Upgrade.SigningIssuer, "https://token.actions.githubusercontent.com")
	}
	if cfg.Upgrade.TrustedRootPath != "" {
		t.Errorf("Upgrade.TrustedRootPath = %q, want empty", cfg.Upgrade.TrustedRootPath)
	}
	if cfg.Health.Listen != health.DefaultListen {
		t.Errorf("Health.Listen = %q, want %q", cfg.Health.Listen, health.DefaultListen)
	}
	// A config file without a health block must still bring the listener up:
	// the shipped DaemonSet probes /healthz and /readyz unconditionally, so an
	// unbound probe target means a liveness failure and a restart loop.
	if !cfg.Health.IsEnabled() {
		t.Error("Health.IsEnabled() = false, want true for an omitted health block")
	}
	// Both are propagated from the top-level data_dir at runtime and never
	// appear in YAML, so defaulting them here is what lets an empty config
	// validate.
	if cfg.Registration.DataDir != DefaultDataDir {
		t.Errorf("Registration.DataDir = %q, want %q", cfg.Registration.DataDir, DefaultDataDir)
	}
	if cfg.NodeAPI.DataDir != DefaultDataDir {
		t.Errorf("NodeAPI.DataDir = %q, want %q", cfg.NodeAPI.DataDir, DefaultDataDir)
	}
	// A config that reaches ApplyDefaults through a file is an
	// operator-expressed configuration, so action execution stays on unless it
	// says otherwise. Only ParseConfig's absent-file path turns it off.
	if !cfg.Actions.IsEnabled() {
		t.Error("Actions.IsEnabled() = false, want true for an omitted actions block")
	}
}

// TestAgentConfig_ApplyDefaults_TopLevelDataDirWins pins the propagation
// contract with values that differ on both sides: the subsystem fields are
// overwritten from the top level, never merged or preserved.
func TestAgentConfig_ApplyDefaults_TopLevelDataDirWins(t *testing.T) {
	var cfg AgentConfig
	cfg.DataDir = "/tmp/plexd-top"
	cfg.Registration.DataDir = "/tmp/plexd-registration"
	cfg.NodeAPI.DataDir = "/tmp/plexd-nodeapi"
	cfg.ApplyDefaults()

	if cfg.Registration.DataDir != "/tmp/plexd-top" {
		t.Errorf("Registration.DataDir = %q, want %q", cfg.Registration.DataDir, "/tmp/plexd-top")
	}
	if cfg.NodeAPI.DataDir != "/tmp/plexd-top" {
		t.Errorf("NodeAPI.DataDir = %q, want %q", cfg.NodeAPI.DataDir, "/tmp/plexd-top")
	}
}

// TestAgentConfig_ApplyDefaults_RolloutHooksDir pins where rolled-out hooks
// live: <data_dir>/hooks, derived from the top-level data dir whether that is
// the default or set, and overwriting whatever the field held before.
func TestAgentConfig_ApplyDefaults_RolloutHooksDir(t *testing.T) {
	t.Run("default data dir", func(t *testing.T) {
		var cfg AgentConfig
		cfg.ApplyDefaults()

		want := filepath.Join(DefaultDataDir, "hooks")
		if cfg.Actions.RolloutHooksDir != want {
			t.Errorf("Actions.RolloutHooksDir = %q, want %q", cfg.Actions.RolloutHooksDir, want)
		}
	})

	t.Run("top-level data dir wins", func(t *testing.T) {
		var cfg AgentConfig
		cfg.DataDir = "/tmp/plexd-top"
		cfg.Actions.RolloutHooksDir = "/tmp/plexd-elsewhere"
		cfg.ApplyDefaults()

		want := filepath.Join("/tmp/plexd-top", "hooks")
		if cfg.Actions.RolloutHooksDir != want {
			t.Errorf("Actions.RolloutHooksDir = %q, want %q", cfg.Actions.RolloutHooksDir, want)
		}
	})
}

func TestAgentConfig_Validate_InvalidMode(t *testing.T) {
	cfg := validConfig()
	cfg.Mode = "invalid"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for invalid mode")
	}
}

func TestParseConfig_ValidYAML(t *testing.T) {
	yaml := `
mode: bridge
log_level: debug
data_dir: /tmp/plexd
api:
  base_url: "https://example.com"
registration:
  data_dir: /tmp/plexd
  project_id: 11111111-2222-3333-4444-555555555555
  resource_handle: my-resource
  requested_resource_id: substrate-id-1
node_api:
  data_dir: /tmp/plexd
health:
  enabled: false
  listen: "127.0.0.1:19101"
heartbeat:
  node_id: "node-1"
`
	path := writeTemp(t, yaml)
	cfg, found, err := ParseConfig(path)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if !found {
		t.Error("found = false, want true for an existing file")
	}
	if cfg.Mode != "bridge" {
		t.Errorf("Mode = %q, want %q", cfg.Mode, "bridge")
	}
	if cfg.LogLevel != "debug" {
		t.Errorf("LogLevel = %q, want %q", cfg.LogLevel, "debug")
	}
	if cfg.DataDir != "/tmp/plexd" {
		t.Errorf("DataDir = %q, want %q", cfg.DataDir, "/tmp/plexd")
	}
	if cfg.API.BaseURL != "https://example.com" {
		t.Errorf("API.BaseURL = %q, want %q", cfg.API.BaseURL, "https://example.com")
	}
	if cfg.Registration.ProjectID != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("Registration.ProjectID = %q, want %q", cfg.Registration.ProjectID, "11111111-2222-3333-4444-555555555555")
	}
	if cfg.Registration.ResourceHandle != "my-resource" {
		t.Errorf("Registration.ResourceHandle = %q, want %q", cfg.Registration.ResourceHandle, "my-resource")
	}
	if cfg.Registration.RequestedResourceID != "substrate-id-1" {
		t.Errorf("Registration.RequestedResourceID = %q, want %q", cfg.Registration.RequestedResourceID, "substrate-id-1")
	}
	// An explicit false must survive parsing: that opt-out is the only way to
	// turn the listener off now that an omitted block enables it.
	if cfg.Health.IsEnabled() {
		t.Error("Health.IsEnabled() = true, want false for an explicit enabled: false")
	}
	if cfg.Health.Listen != "127.0.0.1:19101" {
		t.Errorf("Health.Listen = %q, want %q", cfg.Health.Listen, "127.0.0.1:19101")
	}
}

func TestParseConfig_UpgradeSection(t *testing.T) {
	yaml := `
api:
  base_url: "https://example.com"
registration:
  data_dir: /tmp/plexd
node_api:
  data_dir: /tmp/plexd
heartbeat:
  node_id: "node-1"
upgrade:
  release_base_url: "https://mirror.example.com/releases"
  signing_issuer: "https://issuer.example.com"
`
	path := writeTemp(t, yaml)
	cfg, found, err := ParseConfig(path)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if !found {
		t.Error("found = false, want true for an existing file")
	}
	if cfg.Upgrade.ReleaseBaseURL != "https://mirror.example.com/releases" {
		t.Errorf("Upgrade.ReleaseBaseURL = %q, want %q", cfg.Upgrade.ReleaseBaseURL, "https://mirror.example.com/releases")
	}
	if cfg.Upgrade.SigningIssuer != "https://issuer.example.com" {
		t.Errorf("Upgrade.SigningIssuer = %q, want %q", cfg.Upgrade.SigningIssuer, "https://issuer.example.com")
	}
	// Unset fields still receive their defaults.
	if cfg.Upgrade.SigningIdentityRegexp != upgrade.DefaultSigningIdentityRegexp {
		t.Errorf("Upgrade.SigningIdentityRegexp = %q, want default", cfg.Upgrade.SigningIdentityRegexp)
	}
}

func TestParseConfig_UpgradeInvalidRegexp(t *testing.T) {
	yaml := `
api:
  base_url: "https://example.com"
registration:
  data_dir: /tmp/plexd
node_api:
  data_dir: /tmp/plexd
heartbeat:
  node_id: "node-1"
upgrade:
  signing_identity_regexp: "("
`
	path := writeTemp(t, yaml)
	cfg, found, err := ParseConfig(path)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if !found {
		t.Error("found = false, want true for an existing file")
	}
	// Parsing no longer validates; the bad pattern surfaces once the caller
	// validates the merged config.
	err = cfg.Validate()
	if err == nil {
		t.Fatal("expected error for invalid signing_identity_regexp")
	}
	if !strings.Contains(err.Error(), "upgrade: config: compile signing_identity_regexp:") {
		t.Errorf("err = %q, want it to contain %q", err.Error(), "upgrade: config: compile signing_identity_regexp:")
	}
}

func TestParseConfig_MissingRequiredField(t *testing.T) {
	// api.BaseURL is required, but only once the caller validates: the file may
	// legitimately omit it and have --api or PLEXD_API supply it.
	yaml := `
mode: node
registration:
  data_dir: /tmp/plexd
node_api:
  data_dir: /tmp/plexd
heartbeat:
  node_id: "node-1"
`
	path := writeTemp(t, yaml)
	cfg, found, err := ParseConfig(path)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if !found {
		t.Error("found = false, want true for an existing file")
	}
	err = cfg.Validate()
	if err == nil {
		t.Fatal("expected error for missing api.base_url")
	}
	if err.Error() != "api: config: BaseURL is required" {
		t.Errorf("Validate() error = %q, want %q", err.Error(), "api: config: BaseURL is required")
	}
}

func TestParseConfig_DefaultValues(t *testing.T) {
	// Minimal YAML with only required fields; verify defaults are applied.
	yaml := `
api:
  base_url: "https://example.com"
registration:
  data_dir: /tmp/plexd
node_api:
  data_dir: /tmp/plexd
heartbeat:
  node_id: "node-1"
`
	path := writeTemp(t, yaml)
	cfg, found, err := ParseConfig(path)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if !found {
		t.Error("found = false, want true for an existing file")
	}
	if cfg.Mode != DefaultMode {
		t.Errorf("Mode = %q, want %q", cfg.Mode, DefaultMode)
	}
	if cfg.LogLevel != DefaultLogLevel {
		t.Errorf("LogLevel = %q, want %q", cfg.LogLevel, DefaultLogLevel)
	}
	if cfg.DataDir != DefaultDataDir {
		t.Errorf("DataDir = %q, want %q", cfg.DataDir, DefaultDataDir)
	}
}

// TestParseConfig_ActionsDisabledByFile pins the kill switch against
// defaulting. The override is deliberately minimal — the shape an operator
// writes when the rest of the actions block is fine as-is — because that is
// the case where an omitted key and an explicit false are easiest to confuse:
// getting it wrong hands the control plane command execution on the node.
func TestParseConfig_ActionsDisabledByFile(t *testing.T) {
	path := writeTemp(t, "actions:\n  enabled: false\n")
	cfg, found, err := ParseConfig(path)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if !found {
		t.Error("found = false, want true for an existing file")
	}
	if cfg.Actions.IsEnabled() {
		t.Error("Actions.IsEnabled() = true, want false for an explicit enabled: false")
	}
}

// TestParseConfig_RolloutsDisabledByFile pins the node owner's veto on
// rolled-out hooks through the whole load: an explicit false in the file
// survives defaulting, and it leaves the actions switch alone.
func TestParseConfig_RolloutsDisabledByFile(t *testing.T) {
	path := writeTemp(t, "actions:\n  rollouts_enabled: false\n")
	cfg, found, err := ParseConfig(path)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if !found {
		t.Error("found = false, want true for an existing file")
	}
	if cfg.Actions.IsRolloutsEnabled() {
		t.Error("Actions.IsRolloutsEnabled() = true, want false for an explicit rollouts_enabled: false")
	}
	if !cfg.Actions.IsEnabled() {
		t.Error("Actions.IsEnabled() = false, want true: rollouts_enabled must not disable actions")
	}
}

// TestParseConfig_DNS pins the mesh DNS resolver's switch through the whole
// load. An existing deployment sets no dns key and must get the resolver on
// the default port, and `enabled: false` is the Node operator's only way out,
// so it must survive defaulting exactly as written.
func TestParseConfig_DNS(t *testing.T) {
	tests := []struct {
		name        string
		yaml        string
		wantEnabled bool
		wantPort    int
	}{
		{name: "no dns key", yaml: "mode: node\n", wantEnabled: true, wantPort: meshdns.DefaultListenPort},
		{name: "enabled false", yaml: "dns:\n  enabled: false\n", wantEnabled: false, wantPort: meshdns.DefaultListenPort},
		{name: "listen_port set", yaml: "dns:\n  listen_port: 5300\n", wantEnabled: true, wantPort: 5300},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, found, err := ParseConfig(writeTemp(t, tt.yaml))
			if err != nil {
				t.Fatalf("ParseConfig: %v", err)
			}
			if !found {
				t.Error("found = false, want true for an existing file")
			}
			if got := cfg.DNS.IsEnabled(); got != tt.wantEnabled {
				t.Errorf("DNS.IsEnabled() = %v, want %v", got, tt.wantEnabled)
			}
			if cfg.DNS.ListenPort != tt.wantPort {
				t.Errorf("DNS.ListenPort = %d, want %d", cfg.DNS.ListenPort, tt.wantPort)
			}
		})
	}
}

// TestAgentConfig_Validate_DNS pins that the agent validates its dns block, so
// a port the resolver can never bind fails the load rather than turning into a
// bind warning at every start, while a disabled resolver's port is not checked.
func TestAgentConfig_Validate_DNS(t *testing.T) {
	disabled := false
	tests := []struct {
		name    string
		enabled *bool
		port    int
		wantErr string
	}{
		{name: "default port", port: 0},
		{name: "port too large", port: 70000, wantErr: "meshdns: config: ListenPort must be between 1 and 65535"},
		{name: "port negative", port: -1, wantErr: "meshdns: config: ListenPort must be between 1 and 65535"},
		{name: "port too large while disabled", enabled: &disabled, port: 70000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cfg AgentConfig
			cfg.API.BaseURL = "https://example.com"
			cfg.DNS.Enabled = tt.enabled
			cfg.DNS.ListenPort = tt.port
			cfg.ApplyDefaults()

			err := cfg.Validate()
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("Validate() = %v, want nil", err)
			case tt.wantErr != "" && err == nil:
				t.Errorf("Validate() = nil, want %q", tt.wantErr)
			case tt.wantErr != "" && err.Error() != tt.wantErr:
				t.Errorf("Validate() = %q, want %q", err.Error(), tt.wantErr)
			}
		})
	}
}

// TestParseConfig_RolloutHooksDirIsNoYAMLKey pins that the rollout directory
// cannot be moved from the file. plexd owns that directory and removes what it
// did not install there, so a key that pointed it at hooks_dir or any other
// operator-filled directory would cost the operator's files. The loader does
// not decode strictly, so the key loads without an error and has no effect.
func TestParseConfig_RolloutHooksDirIsNoYAMLKey(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	yaml := fmt.Sprintf("data_dir: %q\nactions:\n  hooks_dir: /etc/plexd/hooks\n  rollout_hooks_dir: /etc/plexd/hooks\n", dataDir)
	path := writeTemp(t, yaml)
	cfg, found, err := ParseConfig(path)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if !found {
		t.Error("found = false, want true for an existing file")
	}
	want := filepath.Join(dataDir, "hooks")
	if cfg.Actions.RolloutHooksDir != want {
		t.Errorf("Actions.RolloutHooksDir = %q, want %q: a rollout_hooks_dir key must not set it", cfg.Actions.RolloutHooksDir, want)
	}
}

// TestParseConfig_RemovedRelayKeys pins that a file written for an older
// plexd keeps loading: the relay's port, session cap and TTL moved to the
// state pull, and the keys that set them locally now have no effect.
func TestParseConfig_RemovedRelayKeys(t *testing.T) {
	yaml := `
mode: bridge
bridge:
  enabled: true
  access_interface: eth1
  access_subnets: ["10.0.0.0/24"]
  relay_enabled: true
  relay_listen_port: 51821
  max_relay_sessions: 100
  session_ttl: 5m
`
	path := writeTemp(t, yaml)
	cfg, found, err := ParseConfig(path)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if !found {
		t.Error("found = false, want true for an existing file")
	}
	if !cfg.Bridge.RelayEnabled {
		t.Error("Bridge.RelayEnabled = false, want true")
	}
	if err := cfg.Bridge.Validate(); err != nil {
		t.Errorf("Bridge.Validate() = %v, want nil", err)
	}
}

// TestParseConfig_RemovedACMEKeys pins that a file written for an older plexd
// keeps loading: an acme rule takes its directory and contact from the state
// pull and needs no local switch, and the keys that set them locally now have
// no effect.
func TestParseConfig_RemovedACMEKeys(t *testing.T) {
	yaml := `
mode: bridge
bridge:
  enabled: true
  access_interface: eth1
  access_subnets: ["10.0.0.0/24"]
  ingress_enabled: true
  acme_enabled: true
  acme_allowed_hosts: ["app.example.com"]
  acme_email: ops@example.com
  acme_directory_url: https://acme-staging-v02.api.letsencrypt.org/directory
`
	path := writeTemp(t, yaml)
	cfg, found, err := ParseConfig(path)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if !found {
		t.Error("found = false, want true for an existing file")
	}
	if cfg.Bridge.IngressEnabled == nil || !*cfg.Bridge.IngressEnabled {
		t.Errorf("Bridge.IngressEnabled = %v, want a pointer to true", cfg.Bridge.IngressEnabled)
	}
	if err := cfg.Bridge.Validate(); err != nil {
		t.Errorf("Bridge.Validate() = %v, want nil", err)
	}
}

// TestParseConfig_ReplacedUserAccessKeys pins that a file written for an
// older plexd keeps loading: the control plane delivers each user access
// provider, the six keys of the local model have no effect, and the bridge
// config names those that are set, which plexd up logs once. Values the old
// validation refused load as well.
func TestParseConfig_ReplacedUserAccessKeys(t *testing.T) {
	yaml := `
mode: bridge
bridge:
  enabled: true
  access_interface: eth1
  access_subnets: ["10.0.0.0/24"]
  user_access_enabled: true
  user_access_interface_name: wg-access
  user_access_listen_port: 70000
  max_access_peers: 0
  user_access_provider_type: wireguard
  auth_key_env: PLEXD_TAILSCALE_AUTH_KEY
  setup_key_env: PLEXD_NETBIRD_SETUP_KEY
`
	path := writeTemp(t, yaml)
	cfg, found, err := ParseConfig(path)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if !found {
		t.Error("found = false, want true for an existing file")
	}
	if cfg.Bridge.UserAccessEnabled == nil || !*cfg.Bridge.UserAccessEnabled {
		t.Errorf("Bridge.UserAccessEnabled = %v, want a pointer to true", cfg.Bridge.UserAccessEnabled)
	}
	want := []string{"user_access_interface_name", "user_access_listen_port", "user_access_provider_type", "auth_key_env", "setup_key_env"}
	if got := cfg.Bridge.ReplacedUserAccessKeys(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("Bridge.ReplacedUserAccessKeys() = %q, want %q: max_access_peers is set to its zero value", got, want)
	}
	if err := cfg.Bridge.Validate(); err != nil {
		t.Errorf("Bridge.Validate() = %v, want nil", err)
	}
}

// TestParseConfig_BridgeUserAccessSwitch pins bridge.user_access_enabled
// through the whole load. A bridge that sets no key serves the providers the
// pull enables, and `user_access_enabled: false` is the host operator's only
// way to keep user access off, so it must survive defaulting exactly as
// written. A node outside bridge mode may carry false but not true.
func TestParseConfig_BridgeUserAccessSwitch(t *testing.T) {
	const bridgeBlock = `
api:
  base_url: https://example.com
mode: bridge
bridge:
  enabled: true
  access_interface: eth1
  access_subnets: ["10.0.0.0/24"]
`
	const nodeBlock = "api:\n  base_url: https://example.com\nmode: node\n"
	tests := []struct {
		name         string
		yaml         string
		wantNil      bool
		wantOptedOut bool
		wantErr      string
	}{
		{name: "no user_access_enabled key", yaml: bridgeBlock, wantNil: true},
		{name: "user_access_enabled false", yaml: bridgeBlock + "  user_access_enabled: false\n", wantOptedOut: true},
		{name: "user_access_enabled true", yaml: bridgeBlock + "  user_access_enabled: true\n"},
		{name: "mode node without a bridge block", yaml: nodeBlock, wantNil: true},
		{name: "mode node with user_access_enabled false", yaml: nodeBlock + "bridge:\n  user_access_enabled: false\n", wantOptedOut: true},
		{name: "mode node with user_access_enabled true", yaml: nodeBlock + "bridge:\n  user_access_enabled: true\n", wantErr: "bridge: config: user access requires bridge mode to be enabled"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, found, err := ParseConfig(writeTemp(t, tt.yaml))
			if err != nil {
				t.Fatalf("ParseConfig: %v", err)
			}
			if !found {
				t.Error("found = false, want true for an existing file")
			}
			if got := cfg.Bridge.UserAccessEnabled == nil; got != tt.wantNil {
				t.Errorf("Bridge.UserAccessEnabled == nil is %v, want %v", got, tt.wantNil)
			}
			if got := cfg.Bridge.UserAccessOptedOut(); got != tt.wantOptedOut {
				t.Errorf("Bridge.UserAccessOptedOut() = %v, want %v", got, tt.wantOptedOut)
			}
			err = cfg.Validate()
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("Validate() = %v, want nil", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Errorf("Validate() = %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

// TestParseConfig_BridgeIngressSwitch pins bridge.ingress_enabled through the
// whole load. A bridge that sets no key serves public ingress, and
// `ingress_enabled: false` is the host operator's only way to keep the host
// closed, so it must survive defaulting exactly as written. A node outside
// bridge mode carries no key and must load.
func TestParseConfig_BridgeIngressSwitch(t *testing.T) {
	const bridgeBlock = `
api:
  base_url: https://example.com
mode: bridge
bridge:
  enabled: true
  access_interface: eth1
  access_subnets: ["10.0.0.0/24"]
`
	tests := []struct {
		name         string
		yaml         string
		wantNil      bool
		wantOptedOut bool
	}{
		{name: "no ingress_enabled key", yaml: bridgeBlock, wantNil: true, wantOptedOut: false},
		{name: "ingress_enabled false", yaml: bridgeBlock + "  ingress_enabled: false\n", wantOptedOut: true},
		{name: "ingress_enabled true", yaml: bridgeBlock + "  ingress_enabled: true\n", wantOptedOut: false},
		{name: "mode node without a bridge block", yaml: "api:\n  base_url: https://example.com\nmode: node\n", wantNil: true, wantOptedOut: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, found, err := ParseConfig(writeTemp(t, tt.yaml))
			if err != nil {
				t.Fatalf("ParseConfig: %v", err)
			}
			if !found {
				t.Error("found = false, want true for an existing file")
			}
			if got := cfg.Bridge.IngressEnabled == nil; got != tt.wantNil {
				t.Errorf("Bridge.IngressEnabled == nil is %v, want %v", got, tt.wantNil)
			}
			if got := cfg.Bridge.IngressOptedOut(); got != tt.wantOptedOut {
				t.Errorf("Bridge.IngressOptedOut() = %v, want %v", got, tt.wantOptedOut)
			}
			if err := cfg.Validate(); err != nil {
				t.Errorf("Validate() = %v, want nil", err)
			}
		})
	}
}

// TestParseConfig_BridgeDesktopRelaySwitch pins bridge.desktop_relay_enabled
// and the relay's two ports through the whole load. A bridge that sets no key
// serves the relay on 3478 and 443, and `desktop_relay_enabled: false` is the
// host operator's only way to keep the relay's ports closed, so it must
// survive defaulting exactly as written. A node outside bridge mode may carry
// false but not true, and a port outside 1 to 65535 is refused; both errors
// name the key.
func TestParseConfig_BridgeDesktopRelaySwitch(t *testing.T) {
	const bridgeBlock = `
api:
  base_url: https://example.com
mode: bridge
bridge:
  enabled: true
  access_interface: eth1
  access_subnets: ["10.0.0.0/24"]
`
	const nodeBlock = "api:\n  base_url: https://example.com\nmode: node\n"
	tests := []struct {
		name         string
		yaml         string
		wantNil      bool
		wantOptedOut bool
		wantUDP      int
		wantTLS      int
		wantErr      string
	}{
		{name: "no desktop relay key", yaml: bridgeBlock, wantNil: true, wantUDP: 3478, wantTLS: 443},
		{name: "desktop_relay_enabled false", yaml: bridgeBlock + "  desktop_relay_enabled: false\n", wantOptedOut: true, wantUDP: 3478, wantTLS: 443},
		{name: "desktop_relay_enabled true", yaml: bridgeBlock + "  desktop_relay_enabled: true\n", wantUDP: 3478, wantTLS: 443},
		{name: "ports set", yaml: bridgeBlock + "  desktop_relay_udp_port: 13478\n  desktop_relay_tls_port: 8443\n", wantNil: true, wantUDP: 13478, wantTLS: 8443},
		{name: "ports set to 0", yaml: bridgeBlock + "  desktop_relay_udp_port: 0\n  desktop_relay_tls_port: 0\n", wantNil: true, wantUDP: 3478, wantTLS: 443},
		{name: "ports 1 and 65535", yaml: bridgeBlock + "  desktop_relay_udp_port: 1\n  desktop_relay_tls_port: 65535\n", wantNil: true, wantUDP: 1, wantTLS: 65535},
		{name: "udp port 65536", yaml: bridgeBlock + "  desktop_relay_udp_port: 65536\n", wantNil: true, wantUDP: 65536, wantTLS: 443, wantErr: "bridge: config: desktop_relay_udp_port: 65536 is not 1 to 65535"},
		{name: "udp port -1", yaml: bridgeBlock + "  desktop_relay_udp_port: -1\n", wantNil: true, wantUDP: -1, wantTLS: 443, wantErr: "bridge: config: desktop_relay_udp_port: -1 is not 1 to 65535"},
		{name: "tls port 65536", yaml: bridgeBlock + "  desktop_relay_tls_port: 65536\n", wantNil: true, wantUDP: 3478, wantTLS: 65536, wantErr: "bridge: config: desktop_relay_tls_port: 65536 is not 1 to 65535"},
		{name: "tls port -443 while opted out", yaml: bridgeBlock + "  desktop_relay_enabled: false\n  desktop_relay_tls_port: -443\n", wantOptedOut: true, wantUDP: 3478, wantTLS: -443, wantErr: "bridge: config: desktop_relay_tls_port: -443 is not 1 to 65535"},
		{name: "mode node without a bridge block", yaml: nodeBlock, wantNil: true, wantUDP: 3478, wantTLS: 443},
		{name: "mode node with desktop_relay_enabled false", yaml: nodeBlock + "bridge:\n  desktop_relay_enabled: false\n", wantOptedOut: true, wantUDP: 3478, wantTLS: 443},
		{name: "mode node with desktop_relay_enabled true", yaml: nodeBlock + "bridge:\n  desktop_relay_enabled: true\n", wantUDP: 3478, wantTLS: 443, wantErr: "bridge: config: desktop_relay_enabled: true requires bridge mode to be enabled"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, found, err := ParseConfig(writeTemp(t, tt.yaml))
			if err != nil {
				t.Fatalf("ParseConfig: %v", err)
			}
			if !found {
				t.Error("found = false, want true for an existing file")
			}
			if got := cfg.Bridge.DesktopRelayEnabled == nil; got != tt.wantNil {
				t.Errorf("Bridge.DesktopRelayEnabled == nil is %v, want %v", got, tt.wantNil)
			}
			if got := cfg.Bridge.DesktopRelayOptedOut(); got != tt.wantOptedOut {
				t.Errorf("Bridge.DesktopRelayOptedOut() = %v, want %v", got, tt.wantOptedOut)
			}
			if cfg.Bridge.DesktopRelayUDPPort != tt.wantUDP {
				t.Errorf("Bridge.DesktopRelayUDPPort = %d, want %d", cfg.Bridge.DesktopRelayUDPPort, tt.wantUDP)
			}
			if cfg.Bridge.DesktopRelayTLSPort != tt.wantTLS {
				t.Errorf("Bridge.DesktopRelayTLSPort = %d, want %d", cfg.Bridge.DesktopRelayTLSPort, tt.wantTLS)
			}
			err = cfg.Validate()
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("Validate() = %v, want nil", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Errorf("Validate() = %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

// TestParseConfig_UplinkSection parses the uplink section, and checks that
// the agent's Validate validates it and that a file without it validates as
// before.
func TestParseConfig_UplinkSection(t *testing.T) {
	const base = "api:\n  base_url: https://example.com\n"
	cfg, _, err := ParseConfig(writeTemp(t, base+`
uplink:
  enabled: true
  allowed_sources: ["10.0.0.0/8", "2001:db8::/32"]
  access_keys:
    - name: site-local
      secret_file: /etc/plexd/uplink-site-local.key
`))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if !cfg.Uplink.Enabled || len(cfg.Uplink.AllowedSources) != 2 || len(cfg.Uplink.AccessKeys) != 1 || cfg.Uplink.AccessKeys[0].Name != "site-local" {
		t.Errorf("Uplink = %+v, want the section as written", cfg.Uplink)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate() = %v, want nil", err)
	}

	cfg, _, err = ParseConfig(writeTemp(t, base))
	if err != nil {
		t.Fatalf("ParseConfig without the section: %v", err)
	}
	if cfg.Uplink.Enabled || cfg.Uplink.AllowedSources != nil || cfg.Uplink.AccessKeys != nil {
		t.Errorf("Uplink without the section = %+v, want the zero value", cfg.Uplink)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate() without the section = %v, want nil", err)
	}

	cfg, _, err = ParseConfig(writeTemp(t, base+"uplink:\n  access_keys:\n    - name: a:b\n      secret_file: /k\n"))
	if err != nil {
		t.Fatalf("ParseConfig with a bad key name: %v", err)
	}
	if err := cfg.Validate(); err == nil || err.Error() != `uplink: config: access_keys[0]: name "a:b" holds a ':'` {
		t.Errorf("Validate() = %v, want the uplink section's error", err)
	}
}

// TestParseConfig_TimeServer pins the switch of the time server through the
// whole load. A host serves other machines while the control plane marks it,
// unless its owner writes enabled: false.
func TestParseConfig_TimeServer(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want bool
	}{
		{name: "no section", yaml: "mode: node\n", want: true},
		{name: "an empty section", yaml: "time_server: {}\n", want: true},
		{name: "enabled true", yaml: "time_server:\n  enabled: true\n", want: true},
		{name: "enabled false", yaml: "time_server:\n  enabled: false\n", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, _, err := ParseConfig(writeTemp(t, tt.yaml))
			if err != nil {
				t.Fatalf("ParseConfig: %v", err)
			}
			if got := cfg.TimeServer.IsEnabled(); got != tt.want {
				t.Errorf("TimeServer.IsEnabled() = %v, want %v", got, tt.want)
			}
		})
	}

	t.Run("an absent file", func(t *testing.T) {
		cfg, _, err := ParseConfig(filepath.Join(t.TempDir(), "config.yaml"))
		if err != nil {
			t.Fatalf("ParseConfig: %v", err)
		}
		if !cfg.TimeServer.IsEnabled() {
			t.Error("TimeServer.IsEnabled() = false, want true without a file")
		}
	})
}

// TestParseConfig_AgentSettings covers the agent_settings section through the
// whole load: a file without it accepts delivered settings, pins nothing and
// trials a path change for 2m, the section parses as written, and Explicit
// records which of log_level, heartbeat.interval and reconcile.interval the
// file set before defaulting fills them in. A missing file sets none of them.
func TestParseConfig_AgentSettings(t *testing.T) {
	const base = "api:\n  base_url: https://example.com\n"

	t.Run("without the section", func(t *testing.T) {
		cfg, _, err := ParseConfig(writeTemp(t, base))
		if err != nil {
			t.Fatalf("ParseConfig: %v", err)
		}
		if !cfg.AgentSettings.Accepts() {
			t.Error("AgentSettings.Accepts() = false, want true without the section")
		}
		if len(cfg.AgentSettings.Pinned) != 0 {
			t.Errorf("AgentSettings.Pinned = %q, want none", cfg.AgentSettings.Pinned)
		}
		if cfg.AgentSettings.TrialTimeout != 2*time.Minute {
			t.Errorf("AgentSettings.TrialTimeout = %s, want 2m", cfg.AgentSettings.TrialTimeout)
		}
		if cfg.Explicit != (ExplicitKeys{}) {
			t.Errorf("Explicit = %+v, want no key set by a file that sets none", cfg.Explicit)
		}
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate() = %v, want nil", err)
		}
	})

	t.Run("the section as written", func(t *testing.T) {
		cfg, _, err := ParseConfig(writeTemp(t, base+`
agent_settings:
  accept: false
  pinned: [log_level, proxy, ntp_servers]
  trial_timeout: 45s
`))
		if err != nil {
			t.Fatalf("ParseConfig: %v", err)
		}
		if cfg.AgentSettings.Accepts() {
			t.Error("AgentSettings.Accepts() = true, want false as written")
		}
		if want := []string{"log_level", "proxy", "ntp_servers"}; !slices.Equal(cfg.AgentSettings.Pinned, want) {
			t.Errorf("AgentSettings.Pinned = %q, want %q", cfg.AgentSettings.Pinned, want)
		}
		if cfg.AgentSettings.TrialTimeout != 45*time.Second {
			t.Errorf("AgentSettings.TrialTimeout = %s, want 45s", cfg.AgentSettings.TrialTimeout)
		}
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate() = %v, want nil", err)
		}
	})

	t.Run("a trial_timeout in minutes", func(t *testing.T) {
		cfg, _, err := ParseConfig(writeTemp(t, base+"agent_settings:\n  trial_timeout: 2m\n"))
		if err != nil {
			t.Fatalf("ParseConfig: %v", err)
		}
		if cfg.AgentSettings.TrialTimeout != 2*time.Minute {
			t.Errorf("AgentSettings.TrialTimeout = %s, want 2m", cfg.AgentSettings.TrialTimeout)
		}
	})

	t.Run("Explicit from the file", func(t *testing.T) {
		tests := []struct {
			name string
			yaml string
			want ExplicitKeys
		}{
			{name: "log_level", yaml: "log_level: debug\n", want: ExplicitKeys{LogLevel: true}},
			{name: "heartbeat.interval", yaml: "heartbeat:\n  interval: 1500ms\n", want: ExplicitKeys{HeartbeatInterval: true}},
			{name: "reconcile.interval", yaml: "reconcile:\n  interval: 30s\n", want: ExplicitKeys{ReconcileInterval: true}},
			{name: "nat.stun_servers", yaml: "nat:\n  stun_servers: [\"stun.site.example:3478\"]\n", want: ExplicitKeys{STUNServers: true}},
			{name: "nat.stun_servers empty", yaml: "nat:\n  stun_servers: []\n", want: ExplicitKeys{STUNServers: true}},
			{name: "nat without stun_servers", yaml: "nat:\n  refresh_interval: 30s\n", want: ExplicitKeys{}},
			{
				name: "all three",
				yaml: "log_level: info\nheartbeat:\n  interval: 30s\nreconcile:\n  interval: 60s\n",
				want: ExplicitKeys{LogLevel: true, HeartbeatInterval: true, ReconcileInterval: true},
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				cfg, _, err := ParseConfig(writeTemp(t, base+tt.yaml))
				if err != nil {
					t.Fatalf("ParseConfig: %v", err)
				}
				if cfg.Explicit != tt.want {
					t.Errorf("Explicit = %+v, want %+v", cfg.Explicit, tt.want)
				}
			})
		}
	})

	t.Run("an absent file", func(t *testing.T) {
		cfg, found, err := ParseConfig(filepath.Join(t.TempDir(), "config.yaml"))
		if err != nil {
			t.Fatalf("ParseConfig: %v", err)
		}
		if found {
			t.Fatal("found = true, want false for an absent file")
		}
		if cfg.Explicit != (ExplicitKeys{}) {
			t.Errorf("Explicit = %+v, want no key set without a file", cfg.Explicit)
		}
		if !cfg.AgentSettings.Accepts() {
			t.Error("AgentSettings.Accepts() = false, want true without a file")
		}
		if cfg.AgentSettings.TrialTimeout != 2*time.Minute {
			t.Errorf("AgentSettings.TrialTimeout = %s, want 2m", cfg.AgentSettings.TrialTimeout)
		}
	})
}

// TestAgentConfig_Validate_AgentSettings pins that the agent validates its
// agent_settings section, so a pin the host cannot mean and a trial window
// outside its bounds fail the load with an error that names the key.
func TestAgentConfig_Validate_AgentSettings(t *testing.T) {
	const base = "api:\n  base_url: https://example.com\n"
	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name:    "a pin outside the setting keys",
			yaml:    "agent_settings:\n  pinned: [api_base_url]\n",
			wantErr: `agentsettings: config: pinned[0]: "api_base_url" is not a setting key`,
		},
		{
			name:    "a pin listed twice",
			yaml:    "agent_settings:\n  pinned: [proxy, proxy]\n",
			wantErr: `agentsettings: config: pinned[1]: "proxy" is listed twice`,
		},
		{
			name:    "trial_timeout 29s",
			yaml:    "agent_settings:\n  trial_timeout: 29s\n",
			wantErr: "agentsettings: config: trial_timeout: 29s is outside 30s to 1h",
		},
		{
			name:    "trial_timeout 61m",
			yaml:    "agent_settings:\n  trial_timeout: 61m\n",
			wantErr: "agentsettings: config: trial_timeout: 1h1m0s is outside 30s to 1h",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, _, err := ParseConfig(writeTemp(t, base+tt.yaml))
			if err != nil {
				t.Fatalf("ParseConfig: %v", err)
			}
			err = cfg.Validate()
			if err == nil || err.Error() != tt.wantErr {
				t.Errorf("Validate() = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestParseConfig_AbsentFile(t *testing.T) {
	// The DaemonSet mounts the config as optional, so a missing file must yield
	// a defaulted config that flags and environment overrides can complete.
	cfg, found, err := ParseConfig("/nonexistent/path/config.yaml")
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if found {
		t.Error("found = true, want false for a non-existent file")
	}
	if cfg.Mode != DefaultMode {
		t.Errorf("Mode = %q, want %q", cfg.Mode, DefaultMode)
	}
	if cfg.DataDir != DefaultDataDir {
		t.Errorf("DataDir = %q, want %q", cfg.DataDir, DefaultDataDir)
	}
	if !cfg.Health.IsEnabled() {
		t.Error("Health.IsEnabled() = false, want true without a config file")
	}
	if cfg.Registration.DataDir != DefaultDataDir {
		t.Errorf("Registration.DataDir = %q, want %q", cfg.Registration.DataDir, DefaultDataDir)
	}
	if cfg.NodeAPI.DataDir != DefaultDataDir {
		t.Errorf("NodeAPI.DataDir = %q, want %q", cfg.NodeAPI.DataDir, DefaultDataDir)
	}
	// Actions.Enabled is the only kill switch on control-plane-driven
	// execution, and it defaults to on. Without a file there is no operator
	// policy to honour, so it must come up off: a deleted or unmounted config
	// must not silently undo actions.enabled: false.
	if cfg.Actions.IsEnabled() {
		t.Error("Actions.IsEnabled() = true, want false without a config file")
	}

	// An API base URL from --api or PLEXD_API is all the merged config needs.
	cfg.API.BaseURL = "https://example.com"
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate() = %v, want nil", err)
	}
}

// TestParseConfig_EmptyFile guards the actions kill switch against the gap the
// absent-file path leaves open. yaml.Unmarshal accepts empty input without an
// error, so a zero-byte file would otherwise parse as an operator-supplied
// config and hand back Actions.Enabled unset — that is, action execution on —
// for a truncated write, a ConfigMap key that rendered to nothing, or a
// bootstrap that has not written the file yet.
func TestParseConfig_EmptyFile(t *testing.T) {
	for _, body := range []string{"", "\n", "  \n  \n"} {
		t.Run(fmt.Sprintf("%q", body), func(t *testing.T) {
			path := writeTemp(t, body)
			cfg, found, err := ParseConfig(path)
			if err == nil {
				t.Fatalf("expected an error for an empty file, got cfg with Actions.IsEnabled() = %v", cfg.Actions.IsEnabled())
			}
			if found {
				t.Error("found = true, want false alongside the error")
			}
			if !strings.Contains(err.Error(), "is empty") {
				t.Errorf("err = %q, want it to contain %q", err.Error(), "is empty")
			}
			if !strings.Contains(err.Error(), path) {
				t.Errorf("err = %q, want it to contain the path %q", err.Error(), path)
			}
		})
	}
}

func TestParseConfig_UnreadableFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not enforced on windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses file permissions, so the read cannot fail")
	}
	path := writeTemp(t, "mode: node\n")
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o644) })

	// A file that exists but cannot be read stays fatal: silently falling back
	// to defaults would hide a misconfigured mount.
	_, _, err := ParseConfig(path)
	if err == nil {
		t.Fatal("expected error for an unreadable file")
	}
	if !strings.Contains(err.Error(), "agent: config: read") {
		t.Errorf("err = %q, want it to contain %q", err.Error(), "agent: config: read")
	}
	if !strings.Contains(err.Error(), path) {
		t.Errorf("err = %q, want it to contain the path %q", err.Error(), path)
	}
}

func TestParseConfig_InvalidYAML(t *testing.T) {
	path := writeTemp(t, "{{invalid yaml")
	_, _, err := ParseConfig(path)
	if err == nil {
		t.Fatal("expected error for invalid YAML")
	}
	if !strings.Contains(err.Error(), "agent: config: parse") {
		t.Errorf("err = %q, want it to contain %q", err.Error(), "agent: config: parse")
	}
	if !strings.Contains(err.Error(), path) {
		t.Errorf("err = %q, want it to contain the path %q", err.Error(), path)
	}
}

// validConfig returns an AgentConfig that passes Validate after ApplyDefaults.
// The API base URL is the only field defaults cannot supply.
func validConfig() AgentConfig {
	var cfg AgentConfig
	cfg.API.BaseURL = "https://example.com"
	cfg.ApplyDefaults()
	return cfg
}

// writeTemp writes content to a temporary YAML file and returns its path.
func writeTemp(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	return path
}
