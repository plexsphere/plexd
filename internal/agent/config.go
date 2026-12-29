package agent

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"

	"github.com/plexsphere/plexd/internal/actions"
	"github.com/plexsphere/plexd/internal/agentsettings"
	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/auditfwd"
	"github.com/plexsphere/plexd/internal/bridge"
	"github.com/plexsphere/plexd/internal/health"
	"github.com/plexsphere/plexd/internal/integrity"
	"github.com/plexsphere/plexd/internal/logfwd"
	"github.com/plexsphere/plexd/internal/meshdns"
	"github.com/plexsphere/plexd/internal/metrics"
	"github.com/plexsphere/plexd/internal/nat"
	"github.com/plexsphere/plexd/internal/nodeapi"
	"github.com/plexsphere/plexd/internal/paths"
	"github.com/plexsphere/plexd/internal/peerexchange"
	"github.com/plexsphere/plexd/internal/policy"
	"github.com/plexsphere/plexd/internal/reconcile"
	"github.com/plexsphere/plexd/internal/registration"
	"github.com/plexsphere/plexd/internal/timeserver"
	"github.com/plexsphere/plexd/internal/tunnel"
	"github.com/plexsphere/plexd/internal/upgrade"
	"github.com/plexsphere/plexd/internal/uplink"
	"github.com/plexsphere/plexd/internal/wireguard"
)

const (
	// DefaultMode is the default operating mode.
	DefaultMode = "node"

	// DefaultLogLevel is the default log level.
	DefaultLogLevel = "info"
)

// DefaultDataDir is the default data directory. It is resolved per platform,
// which is why it is a var rather than a const.
var DefaultDataDir = paths.DataDir()

// AgentConfig is the top-level configuration for the plexd agent.
// It aggregates all subsystem configurations and is populated from
// a YAML configuration file via ParseConfig.
type AgentConfig struct {
	// Mode is the operating mode: "node" or "bridge".
	// Default: "node"
	Mode string `yaml:"mode"`

	// LogLevel is the log level: "debug", "info", "warn", "error".
	// Default: "info"
	LogLevel string `yaml:"log_level"`

	// DataDir is the directory for persistent agent data.
	// Default: paths.DataDir()
	DataDir string `yaml:"data_dir"`

	API          api.Config          `yaml:"api"`
	Registration registration.Config `yaml:"registration"`
	Reconcile    reconcile.Config    `yaml:"reconcile"`
	NodeAPI      nodeapi.Config      `yaml:"node_api"`
	Health       health.Config       `yaml:"health"`
	Actions      actions.Config      `yaml:"actions"`
	Policy       policy.Config       `yaml:"policy"`
	WireGuard    wireguard.Config    `yaml:"wireguard"`
	DNS          meshdns.Config      `yaml:"dns"`
	Metrics      metrics.Config      `yaml:"metrics"`
	LogFwd       logfwd.Config       `yaml:"log_fwd"`
	AuditFwd     auditfwd.Config     `yaml:"audit_fwd"`
	Integrity    integrity.Config    `yaml:"integrity"`
	Upgrade      upgrade.Config      `yaml:"upgrade"`
	Tunnel       tunnel.Config       `yaml:"tunnel"`
	NAT          nat.Config          `yaml:"nat"`
	PeerExchange peerexchange.Config `yaml:"peer_exchange"`
	Bridge       bridge.Config       `yaml:"bridge"`
	Uplink       uplink.Config       `yaml:"uplink"`
	TimeServer   timeserver.Config   `yaml:"time_server"`
	Heartbeat    HeartbeatConfig     `yaml:"heartbeat"`

	// AgentSettings is the host's say over the settings the control plane
	// delivers: consent, the keys it keeps its own value for, and the trial
	// window of a path change.
	AgentSettings agentsettings.Config `yaml:"agent_settings"`

	// Explicit records which keys the local configuration set, as opposed to
	// a default filling them in. ParseConfig fills it from the file, and the
	// flag and environment merge adds log_level. It is not part of the YAML
	// surface, so DumpConfig does not print it.
	Explicit ExplicitKeys `yaml:"-"`
}

// ExplicitKeys records which of the keys a delivered setting overrides the
// local configuration set. A delivered setting reports the source local for
// such a key and default for the others.
type ExplicitKeys struct {
	// LogLevel is set when the file, --log-level or PLEXD_LOG_LEVEL names a
	// level.
	LogLevel bool
	// HeartbeatInterval is set when the file sets heartbeat.interval.
	HeartbeatInterval bool
	// ReconcileInterval is set when the file sets reconcile.interval.
	ReconcileInterval bool
	// STUNServers is set when the file sets nat.stun_servers, an empty
	// list included.
	STUNServers bool
}

// ApplyDefaults sets default values for zero-valued fields.
func (c *AgentConfig) ApplyDefaults() {
	if c.Mode == "" {
		c.Mode = DefaultMode
	}
	if c.LogLevel == "" {
		c.LogLevel = DefaultLogLevel
	}
	if c.DataDir == "" {
		c.DataDir = DefaultDataDir
	}
	c.API.ApplyDefaults()
	c.Registration.ApplyDefaults()
	c.Reconcile.ApplyDefaults()
	c.NodeAPI.ApplyDefaults()
	c.Health.ApplyDefaults()
	c.Actions.ApplyDefaults()
	c.Policy.ApplyDefaults()
	c.WireGuard.ApplyDefaults()
	c.DNS.ApplyDefaults()
	c.Metrics.ApplyDefaults()
	c.LogFwd.ApplyDefaults()
	c.AuditFwd.ApplyDefaults()
	c.Integrity.ApplyDefaults()
	c.Upgrade.ApplyDefaults()
	c.Tunnel.ApplyDefaults()
	c.NAT.ApplyDefaults()
	c.PeerExchange.ApplyDefaults()
	c.Bridge.ApplyDefaults()
	c.Heartbeat.ApplyDefaults()
	c.AgentSettings.ApplyDefaults()
	// Propagate the top-level data dir into the subsystem configs. All four
	// fields are excluded from the YAML surface (yaml:"-"), so this is their
	// only source. The integrity verifier watches the same host key file the
	// tunnel loads, so it takes the path from tunnel rather than respelling it.
	// Rolled-out hooks live under data_dir because plexd owns that directory
	// and the systemd unit plexd generates already lets it write there.
	c.Registration.DataDir = c.DataDir
	c.NodeAPI.DataDir = c.DataDir
	c.Integrity.HostKeyPath = tunnel.HostKeyPath(c.DataDir)
	c.Actions.RolloutHooksDir = filepath.Join(c.DataDir, "hooks")
}

// Validate checks that required fields are set and values are acceptable.
func (c *AgentConfig) Validate() error {
	if c.Mode != "node" && c.Mode != "bridge" {
		return fmt.Errorf("agent: config: invalid mode %q (must be \"node\" or \"bridge\")", c.Mode)
	}
	if err := c.API.Validate(); err != nil {
		return err
	}
	if err := c.Registration.Validate(); err != nil {
		return err
	}
	if err := c.Reconcile.Validate(); err != nil {
		return err
	}
	if err := c.NodeAPI.Validate(); err != nil {
		return err
	}
	if err := c.Health.Validate(); err != nil {
		return err
	}
	if err := c.Actions.Validate(); err != nil {
		return err
	}
	if err := c.Policy.Validate(); err != nil {
		return err
	}
	if err := c.WireGuard.Validate(); err != nil {
		return err
	}
	if err := c.DNS.Validate(); err != nil {
		return err
	}
	if err := c.Metrics.Validate(); err != nil {
		return err
	}
	if err := c.LogFwd.Validate(); err != nil {
		return err
	}
	if err := c.AuditFwd.Validate(); err != nil {
		return err
	}
	if err := c.Integrity.Validate(); err != nil {
		return err
	}
	if err := c.Upgrade.Validate(); err != nil {
		return err
	}
	if err := c.Tunnel.Validate(); err != nil {
		return err
	}
	if err := c.NAT.Validate(); err != nil {
		return err
	}
	if err := c.PeerExchange.Validate(); err != nil {
		return err
	}
	if err := c.Bridge.Validate(); err != nil {
		return err
	}
	if err := c.Uplink.Validate(); err != nil {
		return err
	}
	if err := c.AgentSettings.Validate(); err != nil {
		return err
	}
	// Heartbeat is deliberately not validated here: its NodeID only exists
	// after registration, so plexd up validates the constructed config instead.
	return nil
}

// ParseConfig reads a YAML configuration file and returns an AgentConfig with
// defaults applied. An absent file is not an error: it is treated as an empty
// config, and the returned bool reports whether the file was found. A file
// that exists but cannot be read, that is empty, or that does not parse, is an
// error.
// Validating the result is the caller's responsibility, once the CLI flag and
// environment overrides have been merged in.
func ParseConfig(path string) (*AgentConfig, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			var cfg AgentConfig
			cfg.ApplyDefaults()
			// An unset Actions.Enabled means on, and it is the only kill
			// switch on control-plane-driven execution. An absent file carries
			// no operator-expressed policy, so it must not enable it: a
			// deleted or unmounted config would otherwise silently undo
			// actions.enabled: false. PLEXD_ACTIONS_ENABLED turns it back on
			// for a deliberately file-less deployment.
			disabled := false
			cfg.Actions.Enabled = &disabled
			return &cfg, false, nil
		}
		return nil, false, fmt.Errorf("agent: config: read %s: %w", path, err)
	}
	// A file with no content is not a configuration. yaml.Unmarshal accepts it
	// silently, so it would come back as "found" with every field defaulted —
	// including the actions kill switch, which the absent-file path above
	// deliberately turns off. A truncated write, a Helm template that rendered
	// an empty ConfigMap key, and a bootstrap that created the file before
	// writing it all land here, and none of them carry operator intent.
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, false, fmt.Errorf("agent: config: %s is empty: remove the file to run without one, or supply a configuration", path)
	}
	var cfg AgentConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, false, fmt.Errorf("agent: config: parse %s: %w", path, err)
	}
	// Defaulting fills these keys in, so whether the file set them is read
	// before it.
	cfg.Explicit = ExplicitKeys{
		LogLevel:          cfg.LogLevel != "",
		HeartbeatInterval: cfg.Heartbeat.Interval != 0,
		ReconcileInterval: cfg.Reconcile.Interval != 0,
		STUNServers:       cfg.NAT.STUNServers != nil,
	}
	cfg.ApplyDefaults()
	return &cfg, true, nil
}
