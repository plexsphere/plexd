// Package tunnel implements secure access tunneling for plexd mesh nodes.
package tunnel

import (
	"errors"
	"fmt"
	"time"

	"gopkg.in/yaml.v3"
)

// DefaultMaxSessions is the default maximum number of concurrent tunnel sessions.
const DefaultMaxSessions = 10

// DefaultTimeout is the default session timeout.
const DefaultTimeout = 30 * time.Minute

// Config holds the configuration for secure access tunneling.
type Config struct {
	// Enabled controls whether tunneling is active.
	// Default: true (set by ApplyDefaults).
	Enabled bool `yaml:"enabled"`

	// disabledInFile records that the config file says enabled: false, which
	// ApplyDefaults cannot tell from an absent key by Enabled alone.
	disabledInFile bool

	// MaxSessions is the maximum number of concurrent tunnel sessions.
	// Default: 10
	MaxSessions int `yaml:"max_sessions"`

	// DefaultTimeout is the default/maximum session timeout.
	// Default: 30m
	DefaultTimeout time.Duration `yaml:"default_timeout"`

	// SSHListenAddr is the address for the SSH mesh server to listen on.
	// If empty, the SSH server is not started.
	SSHListenAddr string `yaml:"ssh_listen_addr"`

	// HostKeyDir is the directory for storing the SSH host key.
	// If empty, a transient key is generated (not persisted).
	HostKeyDir string `yaml:"host_key_dir"`

	// SSHSessionsEnabled lets the node refuse mediated ssh sessions while it
	// keeps serving tcp ones. nil means allowed; read it through
	// SSHSessionsAllowed.
	SSHSessionsEnabled *bool `yaml:"ssh_sessions_enabled"`

	// DesktopSessionsEnabled lets the node refuse desktop sessions while it
	// keeps serving the others. nil means allowed; read it through
	// DesktopSessionsAllowed. The session helper reads it too, so plexd alone
	// cannot open a screen against it.
	DesktopSessionsEnabled *bool `yaml:"desktop_sessions_enabled"`

	// SessionSigningPublicKey is the standard-base64 Ed25519 key the session
	// helper verifies session tokens against. When set it wins over the
	// key the helper pins from identity.json on its first run.
	SessionSigningPublicKey string `yaml:"session_signing_public_key"`
}

// SSHSessionsAllowed reports whether the node serves mediated ssh sessions:
// true unless ssh_sessions_enabled is explicitly false.
func (c *Config) SSHSessionsAllowed() bool {
	return c.SSHSessionsEnabled == nil || *c.SSHSessionsEnabled
}

// DesktopSessionsAllowed reports whether the node serves desktop sessions: true
// unless desktop_sessions_enabled or enabled is false.
func (c *Config) DesktopSessionsAllowed() bool {
	return c.Enabled && (c.DesktopSessionsEnabled == nil || *c.DesktopSessionsEnabled)
}

// UnmarshalYAML decodes the tunnel block and records an explicit
// enabled: false, so that ApplyDefaults keeps it.
func (c *Config) UnmarshalYAML(node *yaml.Node) error {
	type plain Config
	if err := node.Decode((*plain)(c)); err != nil {
		return err
	}
	var set struct {
		Enabled *bool `yaml:"enabled"`
	}
	if err := node.Decode(&set); err != nil {
		return err
	}
	c.disabledInFile = set.Enabled != nil && !*set.Enabled
	return nil
}

// ApplyDefaults sets default values for zero-valued fields.
// On a zero-valued Config, Enabled defaults to true. A config file that says
// enabled: false keeps tunneling off whatever other keys it sets.
func (c *Config) ApplyDefaults() {
	// On a zero-valued Config (MaxSessions == 0), the caller wants defaults
	// including Enabled=true. If MaxSessions was set explicitly, the caller
	// constructed the config intentionally and we respect Enabled as-is.
	if c.MaxSessions == 0 {
		c.Enabled = !c.disabledInFile
		c.MaxSessions = DefaultMaxSessions
		c.DefaultTimeout = DefaultTimeout
	}
	if c.DefaultTimeout == 0 {
		c.DefaultTimeout = DefaultTimeout
	}
}

// Validate checks that configuration values are within acceptable ranges.
func (c *Config) Validate() error {
	// The key is read by the session helper, which runs whether or not plexd
	// serves sessions, so a broken value is refused under enabled: false too.
	if c.SessionSigningPublicKey != "" {
		if _, err := ParseSessionSigningPublicKey(c.SessionSigningPublicKey); err != nil {
			return fmt.Errorf("tunnel: config: session_signing_public_key: %w", err)
		}
	}
	if !c.Enabled {
		return nil
	}
	if c.MaxSessions <= 0 {
		return errors.New("tunnel: config: MaxSessions must be positive when enabled")
	}
	if c.DefaultTimeout < time.Minute {
		return errors.New("tunnel: config: DefaultTimeout must be at least 1m when enabled")
	}
	return nil
}
