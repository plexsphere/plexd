// Package agentsettings applies the settings the control plane delivers in
// the agent_settings block of the state pull: the log level, the
// heartbeat and reconcile intervals, the proxy, the uplink choice, the
// discovery switch, the STUN servers and the NTP servers. A delivered value
// overrides the host's own value unless the host refuses delivered settings
// or pins the key.
//
// The host's say over delivered settings is the agent_settings section of
// the agent configuration, which Config holds.
package agentsettings

import (
	"fmt"
	"slices"
	"time"
)

// The setting keys, in catalog order. Each names one delivered setting in the
// report, in the pin list and in the log.
const (
	// KeyLogLevel is the level of the process logger.
	KeyLogLevel = "log_level"
	// KeyHeartbeatInterval is the heartbeat interval and the cadence of the
	// loops that follow it.
	KeyHeartbeatInterval = "heartbeat_interval"
	// KeyReconcileInterval is the interval of the reconciler.
	KeyReconcileInterval = "reconcile_interval"
	// KeyProxy is the proxy of the control plane client's first route.
	KeyProxy = "proxy"
	// KeyUplinkChoice is the choice of uplink Nodes the client ranks.
	KeyUplinkChoice = "uplink_choice"
	// KeyDiscoveryEnabled is the switch of the client's uplink discovery.
	KeyDiscoveryEnabled = "discovery_enabled"
	// KeySTUNServers is the list of STUN servers endpoint discovery and the
	// path MTU probe ask.
	KeySTUNServers = "stun_servers"
	// KeyNTPServers is the list of NTP servers plexd takes the time it
	// offers from.
	KeyNTPServers = "ntp_servers"
)

// Catalog lists the setting keys in catalog order, which is the order of the
// report's entries. Callers must not modify it.
var Catalog = []string{
	KeyLogLevel,
	KeyHeartbeatInterval,
	KeyReconcileInterval,
	KeyProxy,
	KeyUplinkChoice,
	KeyDiscoveryEnabled,
	KeySTUNServers,
	KeyNTPServers,
}

const (
	// DefaultTrialTimeout is the default time a delivered path change has to
	// prove itself with a state pull before it is rolled back.
	DefaultTrialTimeout = 2 * time.Minute
	// MinTrialTimeout is the shortest trial_timeout a configuration holds.
	MinTrialTimeout = 30 * time.Second
	// MaxTrialTimeout is the longest trial_timeout a configuration holds.
	MaxTrialTimeout = time.Hour
)

// Config is the agent_settings section of the agent configuration: the
// host's consent to delivered settings, the keys it keeps its own value for,
// and the trial window of a path change. Config is passed as a constructor
// argument: this package reads no configuration file.
type Config struct {
	// Accept is the consent to delivered settings. False refuses every
	// delivered setting. A pointer, so an unset key stays distinguishable
	// from an explicit false: unlike actions.enabled, a delivered setting
	// carries no code and no trust anchor, so the consent holds with and
	// without a configuration file.
	// Default: true (nil reads as accepted).
	Accept *bool `yaml:"accept"`

	// Pinned lists the setting keys the host keeps its own value for. Each
	// entry is one of the keys of Catalog, at most once.
	// Default: none
	Pinned []string `yaml:"pinned"`

	// TrialTimeout is how long a delivered path change runs on trial: when
	// no state pull succeeds within it, the change is rolled back.
	// Default: DefaultTrialTimeout, from MinTrialTimeout to MaxTrialTimeout.
	TrialTimeout time.Duration `yaml:"trial_timeout"`
}

// ApplyDefaults sets default values for zero-valued fields. Accept is left
// untouched, because nil already means accepted, and writing a value into it
// would erase the difference between an omitted key and an operator's
// `false`.
func (c *Config) ApplyDefaults() {
	if c.TrialTimeout == 0 {
		c.TrialTimeout = DefaultTrialTimeout
	}
}

// Validate checks that each pinned entry is a setting key listed once and
// that trial_timeout lies from 30s to 1h.
func (c *Config) Validate() error {
	for i, key := range c.Pinned {
		if !slices.Contains(Catalog, key) {
			return fmt.Errorf("agentsettings: config: pinned[%d]: %q is not a setting key", i, key)
		}
		if slices.Contains(c.Pinned[:i], key) {
			return fmt.Errorf("agentsettings: config: pinned[%d]: %q is listed twice", i, key)
		}
	}
	if c.TrialTimeout < MinTrialTimeout || c.TrialTimeout > MaxTrialTimeout {
		return fmt.Errorf("agentsettings: config: trial_timeout: %s is outside 30s to 1h", c.TrialTimeout)
	}
	return nil
}

// Accepts reports whether delivered settings apply: true unless accept is
// false.
func (c *Config) Accepts() bool {
	return c.Accept == nil || *c.Accept
}

// IsPinned reports whether the host keeps its own value for key.
func (c *Config) IsPinned(key string) bool {
	return slices.Contains(c.Pinned, key)
}
