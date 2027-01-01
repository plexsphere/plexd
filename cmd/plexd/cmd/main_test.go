package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/plexsphere/plexd/internal/agent"
	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/bridge"
	"github.com/plexsphere/plexd/internal/meshdns"
	"github.com/plexsphere/plexd/internal/policy"
	"github.com/plexsphere/plexd/internal/timeserver"
	"github.com/plexsphere/plexd/internal/tunnel"
	"github.com/plexsphere/plexd/internal/uplink"
	"github.com/plexsphere/plexd/internal/wireguard"
)

// TestMain turns the mesh DNS subsystem off for every test of the package
// before any of them runs. No test may reach the real system bus: on Linux the
// registrar talks to systemd-resolved, on macOS it writes configd's dynamic
// store with scutil, and a run that starts no resolver, as well as every
// drain, reverts the mesh interface's resolver settings. On a developer
// machine that runs plexd, a revert from a test would drop the live
// registration of that node. A test that exercises the
// wiring installs a recording fake with useMeshDNSRegistrar.
//
// It turns the host firewall guard off as well. On Linux the guard inserts
// accepts into the host's nftables ruleset and deletes every plexd accept it
// finds there, at start and when it closes, so a test run as root on a
// developer machine that is a live Node would open, or close, that node's
// forwarded paths. A test that exercises the wiring installs a recording
// guard with useHostFirewallGuard.
//
// It turns the uplink discovery and the uplink announcement off too, so no
// test multicasts on the host's links or queries its resolvers: a real
// discoverer does both once every route to the control plane has failed,
// and a real announcer binds the mDNS port and answers queries on the
// host's links while the uplink listener runs. A test that exercises the
// wiring replaces newUplinkDiscoverer or newUplinkAnnouncer with a fake and
// restores it when it ends.
//
// It points the keeper directory of new desktops at an empty directory of its
// own. plexd up sweeps that directory after every pull, and at the start when
// desktop sessions are off, and ends the desktop of every keeper it finds there
// that belongs to no live session: a test run as root on a developer machine
// that is a live Node would end that node's kept desktops. A test that
// exercises the sweep points desktopKeeperDir at a directory of its own and
// restores it when it ends.
//
// It gives plexd up a time server that answers on testTimePort and opens no
// socket to a server, so no test takes the host's UDP port 123, which a time
// client of the host may use, or asks an NTP server. A test that exercises
// the wiring replaces it with useTimeServer.
//
// It gives a bridge no access controller, no source rewriter, no device
// firewall, no VPN controller and no tunnel provider. The start of a bridge
// removes, through them, the interfaces, the source rewrites, the device rules
// and the tunnel files an earlier run left, so a test run as root on a
// developer machine that is a live bridge would take down what that node
// serves, or let its devices into the mesh unjudged. A test that exercises the
// wiring replaces accessController, meshSourceRewriter, deviceFirewall,
// vpnController or buildTunnelProviders with a fake and restores it when it
// ends. The vendor clients of user access are no seam: a test whose pull lists
// a tailscale or netbird provider points the PATH at an empty directory, or
// plexd up would run the host's own client.
func TestMain(m *testing.M) {
	meshDNSRegistrar = func(*slog.Logger) meshdns.Registrar { return nil }
	buildHostFirewallGuard = func(*agent.AgentConfig, *slog.Logger) hostFirewallGuard { return nil }
	newUplinkDiscoverer = func(*agent.AgentConfig, bool, *slog.Logger) api.Discoverer { return nil }
	newUplinkAnnouncer = func(*agent.AgentConfig, string, *slog.Logger) uplink.Announcer { return nil }
	newTimeServer = func(o timeserver.Options) *timeserver.Server {
		o.Port = testTimePort
		o.Dial = func(context.Context, netip.AddrPort) (net.Conn, error) {
			return nil, errors.New("a test without useTimeServer asks no NTP server")
		}
		return timeserver.New(o)
	}
	accessController = func(*slog.Logger, *wireguard.MeshRewriter) bridge.AccessController { return nil }
	meshSourceRewriter = func(bridge.RouteController, policy.FirewallController, *wireguard.MeshRewriter) bridge.MeshSourceRewriter {
		return nil
	}
	deviceFirewall = func(policy.FirewallController, *wireguard.MeshRewriter, policy.ConnSink) policy.DeviceFirewall {
		return nil
	}
	vpnController = func(*slog.Logger, string, *wireguard.MeshRewriter) bridge.VPNController { return nil }
	buildTunnelProviders = func(string, *slog.Logger) map[string]bridge.TunnelProvider { return nil }
	keeperDir, err := os.MkdirTemp("", "plexd-cmd-desktops")
	if err != nil {
		fmt.Fprintln(os.Stderr, "TestMain:", err)
		os.Exit(1)
	}
	desktopKeeperDir = keeperDir
	code := m.Run()
	os.RemoveAll(keeperDir)
	os.Exit(code)
}

// testTimePort is the UDP port of the time server TestMain installs.
const testTimePort = 10123

// TestMain_KeepsTestsOffTheSystemBus pins the guard TestMain installs: a test
// that does not call useMeshDNSRegistrar gets no registrar at all, so runUp
// starts no resolver and calls nothing on the host's resolver.
func TestMain_KeepsTestsOffTheSystemBus(t *testing.T) {
	if r := meshDNSRegistrar(slog.Default()); r != nil {
		t.Errorf("meshDNSRegistrar() = %T, want nil: a test without useMeshDNSRegistrar must not reach the system bus", r)
	}
}

// TestMain_KeepsTestsOffTheHostFirewall pins the other seam TestMain
// installs: a test that does not call useHostFirewallGuard gets no guard at
// all, so runUp neither inserts into nor deletes from the host's nftables
// ruleset.
func TestMain_KeepsTestsOffTheHostFirewall(t *testing.T) {
	if g := buildHostFirewallGuard(&agent.AgentConfig{}, slog.Default()); g != nil {
		t.Errorf("buildHostFirewallGuard() = %T, want nil: a test without useHostFirewallGuard must not reach the host firewall", g)
	}
}

// TestMain_KeepsTestsOffTheLocalLink pins the uplink seams TestMain
// installs: a configuration for which the real constructors build a
// discoverer and an announcer gets neither, so no test that leaves the
// seams alone queries the host's resolvers or multicasts on its links.
func TestMain_KeepsTestsOffTheLocalLink(t *testing.T) {
	cfg := &agent.AgentConfig{}
	cfg.API.BaseURL = "https://cp.example"
	cfg.Uplink.Enabled = true
	if d := newUplinkDiscoverer(cfg, true, slog.Default()); d != nil {
		t.Errorf("newUplinkDiscoverer() = %T, want nil: a test without a fake discoverer must not query the host's resolvers or its links", d)
	}
	if a := newUplinkAnnouncer(cfg, "plexd0", slog.Default()); a != nil {
		t.Errorf("newUplinkAnnouncer() = %T, want nil: a test without a recording announcer must not answer on the host's links", a)
	}
}

// TestMain_KeepsTestsOffTheNTPPort pins the time server TestMain installs: a
// test that does not call useTimeServer gets one on testTimePort. The port is
// held, by this test or by another program, so the time server cannot open
// it and names it.
func TestMain_KeepsTestsOffTheNTPPort(t *testing.T) {
	addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), testTimePort)
	if held, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr)); err == nil {
		defer held.Close()
	}
	srv := newTimeServer(timeserver.Options{})
	defer srv.Close()
	err := srv.SetServers([]string{stubNTPServer})
	if want := "could not open " + addr.String() + ": "; err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("SetServers() = %v, want an error that starts with %q: a test without useTimeServer must not reach UDP port 123", err, want)
	}
}

// TestMain_KeepsTestsOffKeptDesktops pins the keeper directory TestMain
// installs: a test that does not set desktopKeeperDir sweeps an empty
// directory of the test run and never the host's, so it ends no kept desktop
// of the node it runs on.
func TestMain_KeepsTestsOffKeptDesktops(t *testing.T) {
	if desktopKeeperDir == tunnel.DefaultDesktopKeeperDir || !strings.HasPrefix(desktopKeeperDir, os.TempDir()) {
		t.Fatalf("desktopKeeperDir = %q, want a directory of the test run: a test must not reach the host's %s", desktopKeeperDir, tunnel.DefaultDesktopKeeperDir)
	}
	entries, err := os.ReadDir(desktopKeeperDir)
	if err != nil || len(entries) != 0 {
		t.Errorf("desktopKeeperDir holds %d entries (%v), want an empty directory", len(entries), err)
	}
}

// TestMain_KeepsTestsOffTheHostBridge pins the bridge seams TestMain installs:
// arguments for which the real constructors build a controller, a rewriter, a
// device firewall or a provider give none, so a test that starts a bridge
// without fakes of its own removes no interface, no rewrite, no device rule and
// no tunnel file of the host. On macOS and Windows newTunnelProviders builds
// none either, so its check cannot fail there.
func TestMain_KeepsTestsOffTheHostBridge(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	fw := newFirewallController(logger, "plexd0")
	rewriter := wireguard.NewMeshRewriter(logger)
	if c := accessController(logger, rewriter); c != nil {
		t.Errorf("accessController() = %T, want nil: a test without a fake must not remove the host's user access interfaces", c)
	}
	if r := meshSourceRewriter(newRouteController(logger, fw), fw, rewriter); r != nil {
		t.Errorf("meshSourceRewriter() = %T, want nil: a test without a fake must not remove the host's source rewrites", r)
	}
	if d := deviceFirewall(fw, rewriter, nil); d != nil {
		t.Errorf("deviceFirewall() = %T, want nil: a test without a fake must not remove the host's device rules", d)
	}
	if c := vpnController(logger, "100.64.0.1", rewriter); c != nil {
		t.Errorf("vpnController() = %T, want nil: a test without a fake must not remove the host's tunnel interfaces", c)
	}
	if p := buildTunnelProviders(t.TempDir(), logger); len(p) != 0 {
		t.Errorf("buildTunnelProviders() = %v, want none: a test without a fake must not remove the host's tunnel files", p)
	}
}
