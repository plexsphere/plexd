package cmd

import (
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/plexsphere/plexd/internal/agent"
	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/meshdns"
	"github.com/plexsphere/plexd/internal/tunnel"
	"github.com/plexsphere/plexd/internal/uplink"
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
func TestMain(m *testing.M) {
	meshDNSRegistrar = func(*slog.Logger) meshdns.Registrar { return nil }
	buildHostFirewallGuard = func(*agent.AgentConfig, *slog.Logger) hostFirewallGuard { return nil }
	newUplinkDiscoverer = func(*agent.AgentConfig, bool, *slog.Logger) api.Discoverer { return nil }
	newUplinkAnnouncer = func(*agent.AgentConfig, string, *slog.Logger) uplink.Announcer { return nil }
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
