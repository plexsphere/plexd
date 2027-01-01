package bridge

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/hostfw"
)

// Manager manages bridge mode routing between the mesh and access-side interfaces.
// SetForwardPaths comes before every other call. Setup, Teardown, UpdateRoutes
// and BridgeStatus may run at the same time.
type Manager struct {
	ctrl   RouteController
	cfg    Config
	logger *slog.Logger
	relay  *Relay

	// relayStatus exists with or without local consent: a bridge without it
	// reports stopped or not_consented. It is safe for concurrent use.
	relayStatus *RelayStatusTracker

	// forwardPaths is the host firewall guard's set of forwarded paths; nil
	// where no guard runs. See SetForwardPaths.
	forwardPaths hostfw.Paths

	// mu protects the fields below from concurrent access by Setup, Teardown
	// and the status readers: plexd up tears the manager down while the status
	// report publisher may still sample it.
	mu            sync.Mutex
	active        bool
	meshIface     string
	activeRoutes  map[string]struct{}
	natConfigured bool
}

// NewManager creates a new Manager. Config defaults are applied automatically.
func NewManager(ctrl RouteController, cfg Config, logger *slog.Logger) *Manager {
	cfg.ApplyDefaults()

	var relay *Relay
	if cfg.RelayEnabled {
		relay = NewRelay(logger)
	}

	return &Manager{
		ctrl:         ctrl,
		cfg:          cfg,
		logger:       logger,
		relay:        relay,
		relayStatus:  NewRelayStatusTracker(),
		activeRoutes: make(map[string]struct{}),
	}
}

// SetForwardPaths hands the manager the set of paths the host firewall guard
// keeps open (internal/hostfw). Setup adds both directions of the access
// routes, between the mesh interface and bridge.access_interface, once
// forwarding is on, and a failed Setup and Teardown remove them where they
// switch forwarding off. A nil p, as on a platform without a guard, does
// nothing. plexd up calls it before Setup.
func (m *Manager) SetForwardPaths(p hostfw.Paths) {
	m.forwardPaths = p
}

// accessPaths returns both directions of the access routes as the guard
// keys them: into the access network from the mesh, and back.
func (m *Manager) accessPaths() []hostfw.Path {
	return meshPaths(api.ForwardingPathBridgeAccess, "", m.meshIface, m.cfg.AccessInterface)
}

// meshPaths returns both directions of a path of kind between the mesh
// interface and iface, as the host firewall guard keys them: id is the
// provider or tunnel the path serves, empty for bridge mode's access routes.
func meshPaths(kind, id, meshIface, iface string) []hostfw.Path {
	return []hostfw.Path{
		{Kind: kind, ID: id, In: meshIface, Out: iface},
		{Kind: kind, ID: id, In: iface, Out: meshIface},
	}
}

// Setup configures bridge mode routing: enables forwarding, adds routes, and
// optionally configures NAT masquerading. When bridge mode is disabled this is a no-op.
// On partial route failure, previously added routes in this call are rolled back.
func (m *Manager) Setup(meshIface string) error {
	if !m.cfg.Enabled {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	m.meshIface = meshIface

	// Enable IP forwarding.
	if err := m.ctrl.EnableForwarding(meshIface, m.cfg.AccessInterface); err != nil {
		return fmt.Errorf("bridge: setup: enable forwarding: %w", err)
	}
	// From here on the access routes are forwarded, so the guard opens or
	// reports a host firewall that drops them.
	if m.forwardPaths != nil {
		m.forwardPaths.Add(m.accessPaths()...)
	}

	// Add routes with rollback on failure.
	var added []string
	for _, subnet := range m.cfg.AccessSubnets {
		if err := m.ctrl.AddRoute(subnet, m.cfg.AccessInterface); err != nil {
			m.logger.Error("bridge: setup: add route failed, rolling back",
				"component", "bridge",
				"subnet", subnet,
				"error", err,
			)
			m.rollbackSetup(added)
			return fmt.Errorf("bridge: setup: add route %q: %w", subnet, err)
		}
		added = append(added, subnet)
	}

	// Track active routes.
	for _, subnet := range added {
		m.activeRoutes[subnet] = struct{}{}
	}

	// Configure NAT if enabled.
	if m.cfg.natEnabled() {
		if err := m.ctrl.AddNATMasquerade(m.cfg.AccessInterface); err != nil {
			m.logger.Error("bridge: setup: add NAT masquerade failed, rolling back",
				"component", "bridge",
				"error", err,
			)
			m.rollbackSetup(subnetsFromSet(m.activeRoutes))
			m.activeRoutes = make(map[string]struct{})
			return fmt.Errorf("bridge: setup: add NAT masquerade: %w", err)
		}
		m.natConfigured = true
	}

	m.active = true

	m.logger.Info("bridge mode configured",
		"component", "bridge",
		"mesh_iface", meshIface,
		"access_iface", m.cfg.AccessInterface,
		"subnets", m.cfg.AccessSubnets,
		"nat", m.cfg.natEnabled(),
	)

	return nil
}

// rollbackSetup removes the given routes, hands the access paths back to the
// host firewall guard and disables forwarding, logging any errors. Used during
// Setup to undo partial progress on failure.
func (m *Manager) rollbackSetup(subnets []string) {
	for i := len(subnets) - 1; i >= 0; i-- {
		if rerr := m.ctrl.RemoveRoute(subnets[i], m.cfg.AccessInterface); rerr != nil {
			m.logger.Error("bridge: setup: rollback remove route failed",
				"component", "bridge",
				"subnet", subnets[i],
				"error", rerr,
			)
		}
	}
	if m.forwardPaths != nil {
		m.forwardPaths.Remove(m.accessPaths()...)
	}
	if derr := m.ctrl.DisableForwarding(m.meshIface, m.cfg.AccessInterface); derr != nil {
		m.logger.Error("bridge: setup: rollback disable forwarding failed",
			"component", "bridge",
			"error", derr,
		)
	}
}

// subnetsFromSet returns the keys of a subnet set as a slice.
func subnetsFromSet(set map[string]struct{}) []string {
	result := make([]string, 0, len(set))
	for k := range set {
		result = append(result, k)
	}
	return result
}

// Teardown removes all bridge-specific routing rules, NAT masquerading, and
// disables forwarding, and hands the access paths back to the host firewall
// guard. Idempotent: calling Teardown when inactive returns nil.
// Errors are aggregated via errors.Join; cleanup continues even on failure.
func (m *Manager) Teardown() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active {
		return nil
	}

	var errs []error

	// Remove all active routes.
	for subnet := range m.activeRoutes {
		if err := m.ctrl.RemoveRoute(subnet, m.cfg.AccessInterface); err != nil {
			m.logger.Error("bridge: teardown: remove route failed",
				"component", "bridge",
				"subnet", subnet,
				"error", err,
			)
			errs = append(errs, err)
		}
	}
	m.activeRoutes = make(map[string]struct{})

	// Remove NAT masquerade if it was configured.
	if m.natConfigured {
		if err := m.ctrl.RemoveNATMasquerade(m.cfg.AccessInterface); err != nil {
			m.logger.Error("bridge: teardown: remove NAT masquerade failed",
				"component", "bridge",
				"error", err,
			)
			errs = append(errs, err)
		}
		m.natConfigured = false
	}

	// Disable forwarding. The access routes are no longer forwarded, so the
	// guard stops opening them, whether or not the switch went back.
	if m.forwardPaths != nil {
		m.forwardPaths.Remove(m.accessPaths()...)
	}
	if err := m.ctrl.DisableForwarding(m.meshIface, m.cfg.AccessInterface); err != nil {
		m.logger.Error("bridge: teardown: disable forwarding failed",
			"component", "bridge",
			"error", err,
		)
		errs = append(errs, err)
	}

	// Stop relay if configured.
	if m.relay != nil {
		if err := m.relay.Stop(); err != nil {
			m.logger.Error("bridge: teardown: stop relay failed",
				"component", "bridge",
				"error", err,
			)
			errs = append(errs, err)
		}
	}

	m.active = false

	return errors.Join(errs...)
}

// Relay returns the relay, or nil when local consent (Config.RelayEnabled) is
// off. The relay runs only while the state pull enables it; see
// RelayReconcileHandler.
func (m *Manager) Relay() *Relay {
	return m.relay
}

// EnableRelayKernelForwarding lets the relay forward the transport datagrams
// of the sessions it placed in the kernel, through the mesh interface Setup
// recorded, where the platform has a kernel path. Without local relay consent
// there is no relay and it does nothing. plexd up calls it after Setup and
// before the reconcile loop starts, so the first Configure already tries the
// kernel path. Setup does not call it, so the manager tests that set
// RelayEnabled never load a program into the kernel of a developer who runs
// them as root.
func (m *Manager) EnableRelayKernelForwarding() {
	if m.relay == nil {
		return
	}
	m.relay.useKernel(m.meshIface)
}

// RelayStatusTracker returns the tracker RelayReconcileHandler records the
// relay's state on and the RelayStatusReporter reads. It is never nil, with or
// without local consent, and Teardown leaves it as it is: the reporter sends
// its own stopped report when plexd shuts down.
func (m *Manager) RelayStatusTracker() *RelayStatusTracker {
	return m.relayStatus
}

// UpdateRoutes computes the diff between current active routes and the desired
// subnets, adding new and removing stale routes.
func (m *Manager) UpdateRoutes(subnets []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	desired := make(map[string]struct{}, len(subnets))
	for _, s := range subnets {
		desired[s] = struct{}{}
	}

	var errs []error

	// Remove stale routes.
	for subnet := range m.activeRoutes {
		if _, ok := desired[subnet]; !ok {
			if err := m.ctrl.RemoveRoute(subnet, m.cfg.AccessInterface); err != nil {
				m.logger.Error("bridge: update routes: remove stale route failed",
					"component", "bridge",
					"subnet", subnet,
					"error", err,
				)
				errs = append(errs, err)
			} else {
				delete(m.activeRoutes, subnet)
			}
		}
	}

	// Add new routes.
	for _, subnet := range subnets {
		if _, ok := m.activeRoutes[subnet]; !ok {
			if err := m.ctrl.AddRoute(subnet, m.cfg.AccessInterface); err != nil {
				m.logger.Error("bridge: update routes: add route failed",
					"component", "bridge",
					"subnet", subnet,
					"error", err,
				)
				errs = append(errs, err)
			} else {
				m.activeRoutes[subnet] = struct{}{}
			}
		}
	}

	return errors.Join(errs...)
}

// BridgeStatus returns bridge status for heartbeat reporting.
// Returns nil when bridge mode is not active.
func (m *Manager) BridgeStatus() *api.BridgeInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active {
		return nil
	}
	info := &api.BridgeInfo{
		Enabled:         true,
		AccessInterface: m.cfg.AccessInterface,
		ActiveRoutes:    len(m.activeRoutes),
	}
	if m.relay != nil {
		info.RelayEnabled = m.relay.Running()
		info.ActiveRelaySessions = m.relay.ActiveCount()
	}
	return info
}

// BridgeCapabilities returns a map that describes the bridge configuration.
// Registration carries no capabilities, and plexd up does not call it.
// Returns nil when bridge mode is disabled.
func (m *Manager) BridgeCapabilities() map[string]string {
	if !m.cfg.Enabled {
		return nil
	}
	caps := map[string]string{
		"bridge":           "true",
		"access_interface": m.cfg.AccessInterface,
	}
	for i, s := range m.cfg.AccessSubnets {
		caps[fmt.Sprintf("access_subnet_%d", i)] = s
	}
	if m.cfg.RelayEnabled {
		caps["relay"] = "true"
	}
	return caps
}
