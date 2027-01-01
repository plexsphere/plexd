//go:build linux

package cmd

import (
	"context"
	"crypto/ed25519"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"

	"github.com/plexsphere/plexd/internal/agent"
	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/bridge"
	"github.com/plexsphere/plexd/internal/hostfw"
	"github.com/plexsphere/plexd/internal/logfwd"
	"github.com/plexsphere/plexd/internal/meshdns"
	"github.com/plexsphere/plexd/internal/metrics"
	"github.com/plexsphere/plexd/internal/policy"
	"github.com/plexsphere/plexd/internal/tunnel"
	"github.com/plexsphere/plexd/internal/wireguard"
)

// newSystemReader creates a LinuxSystemReader on Linux.
func newSystemReader(_ *slog.Logger) metrics.SystemReader {
	return metrics.NewLinuxSystemReader("", "")
}

// newSystemLogSource builds the journald source on Linux. It returns nil when
// journalctl is missing so the caller skips the journald log source entirely
// rather than warning about an unusable facility on every collect cycle.
func newSystemLogSource(hostname string, logger *slog.Logger) logfwd.LogSource {
	if !logfwd.JournalctlAvailable() {
		logger.Info("journald not available, journald log source disabled")
		return nil
	}
	return logfwd.NewJournaldSource(logfwd.NewJournalctlReader(), hostname, logger)
}

// newWGController creates a NetlinkController for WireGuard on Linux.
func newWGController(logger *slog.Logger) wireguard.WGController {
	return wireguard.NewNetlinkController(logger)
}

// newMeshDNSRegistrar returns the registrar that registers the mesh resolver
// with systemd-resolved over D-Bus. It opens no connection here: each Apply and
// Revert opens its own, so a host without the bus or without systemd-resolved
// still runs the resolver and learns that on the first pull.
func newMeshDNSRegistrar(logger *slog.Logger) meshdns.Registrar {
	return meshdns.NewResolvedRegistrar(logger)
}

// meshDNSLeftoversOutliveTheRun is false on Linux: the registration lives on
// the mesh interface's link, and a start whose resolver listens has just
// created that link, so nothing a killed run registered is left to remove.
const meshDNSLeftoversOutliveTheRun = false

// meshDNSListensOnLoopback is false on Linux: systemd-resolved sends a query
// for a per-link server out through the mesh link, so only a listener on the
// node's own mesh IP is reached, which the kernel delivers locally.
const meshDNSListensOnLoopback = false

// timeServerNeedsReturnPath is false on Linux: the nftables chain accepts the
// answers to what the node sends by connection tracking.
const timeServerNeedsReturnPath = false

// meshDNSBindHint is logged when the resolver cannot bind its port, which
// systemd-resolved reaches on any port.
const meshDNSBindHint = "set dns.listen_port to a free port"

// policyCapabilityHint is carried by both firewall-baseline failures. The
// kernel reports a dropped capability as a bare EPERM on a netlink call, which
// names neither what the process is missing nor the setting that turns the
// whole path off, so the operator's two next steps go in the message rather
// than in the source.
const policyCapabilityHint = "policy enforcement needs CAP_NET_ADMIN, " +
	"grant it to the container or set policy.enabled: false to run this node without enforcement"

// newFirewallController creates an NftablesController for policy enforcement on Linux.
func newFirewallController(logger *slog.Logger, _ string) policy.FirewallController {
	return policy.NewNftablesController(logger)
}

// newRouteController creates a NetlinkRouteController for bridge routing on Linux.
func newRouteController(logger *slog.Logger, _ policy.FirewallController) bridge.RouteController {
	return bridge.NewNetlinkRouteController(logger)
}

// newAreaForwardingFlag returns the route controller itself on Linux: the
// NetlinkRouteController writes the per-interface forwarding switch a border
// Node of an Area raises, so plexd up probes it for the area_forwarding
// feature and drives it through the area forwarder. It returns an untyped
// nil for any other route controller, a nil one included, which leaves the
// Node without the feature and without a forwarder.
func newAreaForwardingFlag(routes bridge.RouteController) bridge.TransitFlag {
	if r, ok := routes.(*bridge.NetlinkRouteController); ok && r != nil {
		return r
	}
	return nil
}

// newHostFirewallGuard returns the host firewall guard on Linux, where plexd
// forwards through the kernel's forward hook and a forward base chain of
// another table can drop that traffic. It opens a blocked path only with
// policy enforcement on and policy.open_host_firewall not false, and its
// interval check, which also catches changes of the legacy iptables table,
// runs every heartbeat interval.
func newHostFirewallGuard(cfg *agent.AgentConfig, logger *slog.Logger) hostFirewallGuard {
	return hostfw.New(hostfw.Config{
		PolicyEnabled: cfg.Policy.IsEnabled(),
		Open:          cfg.Policy.OpenHostFirewallEnabled(),
		Interval:      cfg.Heartbeat.Interval,
	}, logger)
}

// newMeshRewriter returns nil on Linux: the NetlinkRouteController rewrites
// the source of user access and site-to-site traffic in the kernel, so no
// device of this process needs the in-process rewriter.
func newMeshRewriter(_ bool, _ *slog.Logger) *wireguard.MeshRewriter {
	return nil
}

// newAccessController creates a NetlinkAccessController for user access on
// Linux. The rewriter is unused: a kernel interface does not run through it.
func newAccessController(logger *slog.Logger, _ *wireguard.MeshRewriter) bridge.AccessController {
	return bridge.NewNetlinkAccessController(logger)
}

// newMeshSourceRewriter returns the route controller itself on Linux: the
// NetlinkRouteController rewrites the source of user access and site-to-site
// traffic into the mesh in its nftables table plexd-mesh-nat. It returns nil
// for any other route controller, which serves no user access provider and
// no site-to-site tunnel. The firewall controller and the in-process
// rewriter play no part here.
func newMeshSourceRewriter(routes bridge.RouteController, _ policy.FirewallController, _ *wireguard.MeshRewriter) bridge.MeshSourceRewriter {
	if r, ok := routes.(*bridge.NetlinkRouteController); ok && r != nil {
		return r
	}
	return nil
}

// newDeviceFirewall returns the firewall controller itself on Linux:
// NftablesController judges what the devices of a user access provider send in
// a table of its own beside the policy's, and reads the connections of their
// logged rules from the one NFLOG group plexd has. It returns an untyped nil
// for any other firewall controller, a nil one included, which leaves the
// bridge without device rules and without the user_access_policy feature. The
// sink is unused: policy.NewEnforcer gave the controller the same one. The
// in-process rewriter plays no part here.
func newDeviceFirewall(fw policy.FirewallController, _ *wireguard.MeshRewriter, _ policy.ConnSink) policy.DeviceFirewall {
	if c, ok := fw.(*policy.NftablesController); ok && c != nil {
		return c
	}
	return nil
}

// vendorTrafficOnInterface is true on Linux: what the devices behind a
// tailscale or netbird provider send arrives on the vendor client's interface,
// where the device rules judge it.
const vendorTrafficOnInterface = true

// newTunnelProviders returns the providers of the site-to-site kinds other
// than wireguard: strongSwan for ipsec, with its connection files in
// swanctlDir, and an openvpn process for openvpn.
func newTunnelProviders(swanctlDir string, logger *slog.Logger) map[string]bridge.TunnelProvider {
	return map[string]bridge.TunnelProvider{
		api.SiteToSiteKindIPsec:   bridge.NewIPsecProvider(bridge.NewStdCommandExecutor(), swanctlDir, logger),
		api.SiteToSiteKindOpenVPN: bridge.NewOpenVPNProvider(bridge.NewStdCommandExecutor(), bridge.DefaultTunnelConfigDir, logger),
	}
}

// newNATExempter returns nil on Linux: the bridge NAT masquerades only what
// leaves through bridge.access_interface, so it never translates what is
// forwarded between the mesh and a tunnel's link.
func newNATExempter(_ policy.FirewallController) bridge.NATExempter {
	return nil
}

// forwardingKnobIsShared is false on Linux: each interface has a forwarding
// knob of its own, and DisableForwarding would switch off the mesh
// interface's, which belongs to the bridge manager, so the user access and
// site-to-site managers never release forwarding.
const forwardingKnobIsShared = false

// newVPNController creates a NetlinkVPNController for site-to-site tunnels on
// Linux. The mesh IP is unused: the tunnel link stays unnumbered, because a
// netlink route names the link itself. The rewriter is unused too: a kernel
// link does not run through it.
func newVPNController(logger *slog.Logger, _ string, _ *wireguard.MeshRewriter) bridge.VPNController {
	return bridge.NewNetlinkVPNController(logger)
}

// newVPNReaddresser returns nil on Linux: a tunnel link stays unnumbered
// (newVPNController), and the source rewrite of what a tunnel forwards is a
// masquerade on the mesh interface, so no site-to-site tunnel holds the mesh
// address.
func newVPNReaddresser(_ bridge.VPNController, _ *bridge.SiteToSiteManager) func(context.Context, netip.Addr) error {
	return nil
}

// sessionHelperSocket is where plexd-session-helper.socket listens. The tests
// point it elsewhere, because a host that runs plexd has a socket there.
var sessionHelperSocket = tunnel.DefaultSessionHelperSocket

// newSessionLauncher returns the launcher ssh sessions start their processes
// through: the session helper, as newSessionHelperClient reaches it.
//
// Under systemd plexd runs sandboxed, and a child helper inherits the sandbox:
// its shells cannot switch users. A missing socket there is a unit that was
// not installed, so it is warned about once.
func newSessionLauncher(verifier *api.Ed25519Verifier, logger *slog.Logger) tunnel.SessionLauncher {
	if helperSocketMissingUnderSystemd() {
		logger.Warn("plexd-session-helper.socket is not listening; ssh sessions run inside plexd's own sandbox and cannot switch users",
			"socket", sessionHelperSocket,
		)
	}
	return newSessionHelperClient(verifier, logger)
}

// newSessionHelperClient returns a client of the session helper:
// plexd-session-helper.socket when it listens, else this binary run as `plexd
// session-helper --child`, trusting the verifier's keys.
func newSessionHelperClient(verifier *api.Ed25519Verifier, logger *slog.Logger) *tunnel.SessionHelperClient {
	exe, err := os.Executable()
	if err != nil {
		exe = "/proc/self/exe"
	}
	child := func(keys []ed25519.PublicKey) *exec.Cmd {
		cmd := exec.Command(exe, sessionHelperChildArgs(keys)...)
		cmd.Stderr = sessionHelperStderr()
		return cmd
	}
	return tunnel.NewSessionHelperClient(sessionHelperSocket, child, verifier, logger)
}

// helperSocketMissingUnderSystemd reports whether plexd runs as a systemd
// service while plexd-session-helper.socket does not listen. Each kind of
// session that needs the helper warns about it in its own words.
func helperSocketMissingUnderSystemd() bool {
	if os.Getenv("INVOCATION_ID") == "" {
		return false
	}
	info, err := os.Stat(sessionHelperSocket)
	return err != nil || info.Mode()&os.ModeSocket == 0
}
