//go:build linux && (amd64 || arm64)

package cmd

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/tunnel"
)

// desktopSessionsServed says that this build serves desktop sessions.
const desktopSessionsServed = true

const desktopHelperSocketWarning = "plexd-session-helper.socket is not listening; desktop sessions are declined, since plexd's own sandbox cannot reach a screen"

func testVerifier(t *testing.T) *api.Ed25519Verifier {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return api.NewEd25519Verifier("kid", pub)
}

// plexdTempKeeperDir returns a fresh keeper directory under /tmp, where the
// path of a keeper socket stays within sun_path.
func plexdTempKeeperDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "plexd-k")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// plexdUseKeeperDir points desktopKeeperDir at dir until the test ends.
func plexdUseKeeperDir(t *testing.T, dir string) {
	t.Helper()
	prev := desktopKeeperDir
	t.Cleanup(func() { desktopKeeperDir = prev })
	desktopKeeperDir = dir
}

// plexdKeeperSocketOf is where the keeper of sessionID's new desktop listens in
// dir: the first 32 hex characters of the id's SHA-256, and .sock.
func plexdKeeperSocketOf(dir, sessionID string) string {
	sum := sha256.Sum256([]byte(sessionID))
	return filepath.Join(dir, hex.EncodeToString(sum[:16])+".sock")
}

// plexdServeKeeper listens on path as the keeper of a new desktop. It reads the
// request line of each connection, publishes it, and closes the connection, as
// a keeper does once the desktop an end request asked for is gone.
func plexdServeKeeper(t *testing.T, path string) <-chan tunnel.LaunchRequest {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	requests := make(chan tunnel.LaunchRequest, 8)
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			line, err := bufio.NewReader(conn).ReadBytes('\n')
			var req tunnel.LaunchRequest
			if err != nil || json.Unmarshal(line, &req) != nil {
				t.Errorf("the keeper read the request line %q: %v", line, err)
			} else {
				requests <- req
			}
			_ = conn.Close()
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return requests
}

// A node that serves desktop sessions gets everything an attach needs, the
// relayed path's wiring included. One whose operator turned them off gets the
// reporter, which posts the turned_off rows, the keeper, which ends the new
// desktops an earlier start kept, and nothing that could open the screen or
// offer a relay. Both keepers look in desktopKeeperDir.
func TestDesktopSessionDeps(t *testing.T) {
	useSessionHelperSocket(t, filepath.Join(t.TempDir(), "helper.sock"))
	t.Setenv("INVOCATION_ID", "")
	dir := plexdTempKeeperDir(t)
	plexdUseKeeperDir(t, dir)
	verifier := testVerifier(t)
	reporter := &controlPlaneSessionReporter{nodeID: upTestNodeID}
	servers := []string{"stun.example:3478"}
	stunServers := func() []string { return servers }
	relay, pinholes := testDesktopRelayWiring(reporter)
	logger := slog.New(slog.DiscardHandler)

	// keepsInDir ends the desktop of sess-1 through keeper, whose keeper
	// listens in dir.
	keepsInDir := func(name string, keeper desktop.Keeper) {
		t.Helper()
		requests := plexdServeKeeper(t, plexdKeeperSocketOf(dir, "sess-1"))
		if err := keeper.End(t.Context(), "sess-1"); err != nil {
			t.Errorf("%s: End() = %v, want nil", name, err)
		}
		want := tunnel.LaunchRequest{Version: 1, SessionID: "sess-1", Mode: tunnel.LaunchModeDesktopEnd}
		select {
		case req := <-requests:
			if req != want {
				t.Errorf("%s: the keeper read %+v, want %+v", name, req, want)
			}
		default:
			t.Errorf("%s: the keeper in desktopKeeperDir read nothing", name)
		}
		_ = os.Remove(plexdKeeperSocketOf(dir, "sess-1"))
	}

	off := desktopSessionDeps(false, verifier, reporter, stunServers, relay, logger)
	if !reporterAlone(off, reporter) {
		t.Errorf("deps of a node that turned desktop sessions off = %+v, want the reporter and the keeper alone", off)
	}
	if keeper, ok := off.Keeper.(helperDesktopOpener); !ok || keeper.client == nil {
		t.Errorf("Keeper of a node that turned desktop sessions off = %#v, want the session helper", off.Keeper)
	} else {
		keepsInDir("off", keeper)
	}

	on := desktopSessionDeps(true, verifier, reporter, stunServers, relay, logger)
	if on.Keys != tunnel.SigningKeySource(verifier) {
		t.Errorf("Keys = %v, want the verifier", on.Keys)
	}
	if opener, ok := on.Opener.(helperDesktopOpener); !ok || opener.client == nil {
		t.Errorf("Opener = %#v, want the session helper", on.Opener)
	}
	if on.Keeper == nil || any(on.Keeper) != any(on.Opener) {
		t.Errorf("Keeper = %#v, want the opener", on.Keeper)
	} else {
		keepsInDir("on", on.Keeper)
	}
	if on.Connect == nil || reflect.ValueOf(on.Connect).Pointer() != reflect.ValueOf(desktop.Connect).Pointer() {
		t.Error("Connect is not desktop.Connect")
	}
	if on.STUNServers == nil {
		t.Fatal("STUNServers is nil")
	}
	servers = []string{"stun.changed.example:3478"}
	if got := on.STUNServers(); !slices.Equal(got, servers) {
		t.Errorf("STUNServers() = %q after a change, want %q: an attach reads them when it starts", got, servers)
	}
	if on.Reporter != tunnel.DesktopReporter(reporter) {
		t.Errorf("Reporter = %v, want the session reporter", on.Reporter)
	}

	// The relayed path's members are the wiring's, each told apart by what
	// it answers.
	if on.Relays != tunnel.DesktopRelayFetcher(reporter) {
		t.Errorf("Relays = %v, want the session reporter", on.Relays)
	}
	if on.PeerMeshAddr == nil || on.MeshAddr == nil || on.OpenPinhole == nil {
		t.Fatalf("PeerMeshAddr, MeshAddr or OpenPinhole is nil: %+v", on)
	}
	if got := on.PeerMeshAddr(wiredBridgeID); got != wiredBridgeMeshAddr {
		t.Errorf("PeerMeshAddr(%s) = %v, want %v", wiredBridgeID, got, wiredBridgeMeshAddr)
	}
	if got := on.MeshAddr(); got != wiredNodeMeshAddr {
		t.Errorf("MeshAddr() = %v, want %v", got, wiredNodeMeshAddr)
	}
	local := netip.AddrPortFrom(wiredNodeMeshAddr, 50000)
	if _, err := on.OpenPinhole(local, wiredBridgeMeshAddr); err != nil {
		t.Errorf("OpenPinhole() error = %v", err)
	}
	if got, want := pinholes(), []string{local.String() + ">" + wiredBridgeMeshAddr.String()}; !slices.Equal(got, want) {
		t.Errorf("pinholes opened through the wiring = %q, want %q", got, want)
	}
}

// desktop_relay is declared where desktop sessions are allowed and WireGuard
// came up, and nowhere else: without the mesh address the relayed path has
// nothing to gather on.
func TestDesktopHeartbeatFeatures(t *testing.T) {
	for _, tc := range []struct {
		allowed, wgReady bool
		want             []string
	}{
		{true, true, []string{api.FeatureDesktopRelay}},
		{true, false, nil},
		{false, true, nil},
		{false, false, nil},
	} {
		if got := desktopHeartbeatFeatures(tc.allowed, tc.wgReady); !slices.Equal(got, tc.want) {
			t.Errorf("desktopHeartbeatFeatures(%v, %v) = %q, want %q", tc.allowed, tc.wgReady, got, tc.want)
		}
	}
}

// A missing helper socket under systemd is warned about once for desktop
// sessions, in words of their own, and the warning about ssh sessions is not
// repeated.
func TestNewDesktopOpener_WarnsWithoutSocketUnderSystemd(t *testing.T) {
	verifier := testVerifier(t)
	for _, tc := range helperSocketCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			useSessionHelperSocket(t, tc.socket)
			t.Setenv("INVOCATION_ID", tc.invocationID)
			logs := newRecordingHandler()
			if newDesktopOpener(verifier, slog.New(logs)).client == nil {
				t.Fatal("newDesktopOpener() has no client, want the session helper")
			}
			want := 0
			if tc.warns {
				want = 1
			}
			if n := logs.count(slog.LevelWarn, desktopHelperSocketWarning); n != want {
				t.Errorf("warned %d times, want %d", n, want)
			}
			if n := logs.countAt(slog.LevelWarn); n != want {
				t.Errorf("%d warnings in all, want %d", n, want)
			}
		})
	}
}

// A node that turned desktop sessions off gets its keeper without a warning
// about the helper's socket: the warning is for a node that serves desktop
// sessions, and ending a kept desktop needs no helper.
func TestDesktopSessionDeps_KeeperWarnsNothing(t *testing.T) {
	verifier := testVerifier(t)
	reporter := &controlPlaneSessionReporter{nodeID: upTestNodeID}
	for _, tc := range helperSocketCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			useSessionHelperSocket(t, tc.socket)
			t.Setenv("INVOCATION_ID", tc.invocationID)
			logs := newRecordingHandler()
			if deps := desktopSessionDeps(false, verifier, reporter, nil, desktopRelayWiring{}, slog.New(logs)); deps.Keeper == nil {
				t.Fatal("Keeper = nil, want the session helper")
			}
			if n := logs.countAt(slog.LevelWarn); n != 0 {
				t.Errorf("%d warnings, want none", n)
			}
		})
	}
}

// sweepKeptDesktops ends every desktop kept in desktopKeeperDir from a
// goroutine wg tracks, and a node without the directory has nothing to end.
func TestSweepKeptDesktops(t *testing.T) {
	const ended = "ended a kept desktop without a live session"

	t.Run("a kept desktop", func(t *testing.T) {
		dir := plexdTempKeeperDir(t)
		plexdUseKeeperDir(t, dir)
		requests := plexdServeKeeper(t, plexdKeeperSocketOf(dir, "sess-1"))
		logs := newRecordingHandler()
		var wg sync.WaitGroup
		sweepKeptDesktops(t.Context(), &wg, slog.New(logs))
		wg.Wait()

		want := tunnel.LaunchRequest{Version: 1, Mode: tunnel.LaunchModeDesktopEnd}
		select {
		case req := <-requests:
			if req != want {
				t.Errorf("the keeper read %+v, want %+v", req, want)
			}
		default:
			t.Error("the keeper read nothing")
		}
		if n := logs.count(slog.LevelInfo, ended); n != 1 {
			t.Errorf("logged %d ends, want 1", n)
		}
		if n := logs.countAt(slog.LevelWarn); n != 0 {
			t.Errorf("%d warnings, want none", n)
		}
	})

	t.Run("no keeper directory", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "plexd-desktops")
		plexdUseKeeperDir(t, dir)
		logs := newRecordingHandler()
		var wg sync.WaitGroup
		sweepKeptDesktops(t.Context(), &wg, slog.New(logs))
		wg.Wait()
		if n := logs.countAt(slog.LevelWarn) + logs.countAt(slog.LevelInfo); n != 0 {
			t.Errorf("%d warnings and ends, want none", n)
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the sweep left %s behind: %v", dir, err)
		}
	})
}

// A start that does not serve desktop sessions ends what an earlier start kept
// before the first pull that carries a sessions block. A start that serves them
// leaves that to the session dispatcher. The control plane's state has no
// sessions block, so the dispatcher sweeps nothing.
func TestRunUp_SweepsKeptDesktopsWhenDesktopSessionsAreOff(t *testing.T) {
	for _, tc := range []struct {
		name, tunnel string
		sweeps       bool
	}{
		{"desktop sessions served", "", false},
		{"desktop_sessions_enabled false", "tunnel:\n  desktop_sessions_enabled: false\n", true},
		{"tunnel enabled false", "tunnel:\n  enabled: false\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useSessionHelperSocket(t, filepath.Join(t.TempDir(), "helper.sock"))
			dir := plexdTempKeeperDir(t)
			plexdUseKeeperDir(t, dir)
			requests := plexdServeKeeper(t, plexdKeeperSocketOf(dir, "sess-kept"))
			rig := newAgentSettingsRigWithTunnel(t, "{}", tc.tunnel, "")
			shutdown := startRunUp(t)
			defer shutdown()

			if !tc.sweeps {
				pulls := rig.cp.pullsVia(viaDirect)
				waitUntil(t, "two more state pulls", func() bool { return rig.cp.pullsVia(viaDirect) >= pulls+2 })
				select {
				case req := <-requests:
					t.Errorf("the keeper read %+v, want nothing", req)
				default:
				}
				return
			}
			select {
			case req := <-requests:
				if want := (tunnel.LaunchRequest{Version: 1, Mode: tunnel.LaunchModeDesktopEnd}); req != want {
					t.Errorf("the keeper read %+v, want %+v", req, want)
				}
			case <-time.After(30 * time.Second):
				t.Error("the kept desktop was not ended")
			}
		})
	}
}

// The opener asks the helper behind the socket for the screen, with the
// session's id and token and nothing else, and hands on the helper's refusal.
func TestHelperDesktopOpener_AsksTheHelper(t *testing.T) {
	socket := shortSocketPath(t)
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	useSessionHelperSocket(t, socket)
	t.Setenv("INVOCATION_ID", "")

	requests := make(chan tunnel.LaunchRequest, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		line, err := bufio.NewReader(conn).ReadBytes('\n')
		var req tunnel.LaunchRequest
		if err != nil || json.Unmarshal(line, &req) != nil {
			close(requests)
			return
		}
		requests <- req
		_, _ = io.WriteString(conn, `{"error":"desktop sessions are disabled on this node"}`+"\n")
	}()

	opener := newDesktopOpener(testVerifier(t), slog.New(slog.DiscardHandler))
	src, err := opener.Open(t.Context(), desktop.OpenRequest{SessionID: "sess-desktop", Token: "the-token"}, func() {
		t.Error("onAwaiting was called, but nobody was asked")
	})
	decline := (*desktop.DeclineError)(nil)
	if src != nil || !errors.As(err, &decline) || decline.Reason != api.DesktopDeclineTurnedOff {
		t.Fatalf("Open = %v, %v; want the helper's refusal as turned_off", src, err)
	}
	req, ok := <-requests
	if !ok {
		t.Fatal("the helper read no request")
	}
	if req.Mode != tunnel.LaunchModeDesktop || req.SessionID != "sess-desktop" || req.Token != "the-token" ||
		req.User != "" || req.Command != "" || req.Term != "" || req.PTY {
		t.Errorf("request = %+v, want the desktop mode with the session's id and token alone", req)
	}
}

// TestRunUp_ReportsDesktopStatus pins the one desktop status report of a
// start: enabled with both modes without the keys, and opted_out
// without modes when either key turns desktop sessions off.
func TestRunUp_ReportsDesktopStatus(t *testing.T) {
	for _, tc := range []struct {
		name, tunnel, want string
	}{
		{"without the keys", "", `{"state":"enabled","modes":["current_screen","new_desktop"]}`},
		{"desktop_sessions_enabled false", "tunnel:\n  desktop_sessions_enabled: false\n", `{"state":"opted_out"}`},
		{"tunnel enabled false", "tunnel:\n  enabled: false\n", `{"state":"opted_out"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useSessionHelperSocket(t, filepath.Join(t.TempDir(), "helper.sock"))
			rig := newAgentSettingsRigWithTunnel(t, "{}", tc.tunnel, "")
			shutdown := startRunUp(t)
			defer shutdown()

			waitUntil(t, "the desktop status report", func() bool { return len(rig.cp.desktopStatusReports()) > 0 })
			// The report is sent once per start: a few pulls later there is
			// still one.
			pulls := rig.cp.pullsVia(viaDirect)
			waitUntil(t, "two more state pulls", func() bool { return rig.cp.pullsVia(viaDirect) >= pulls+2 })
			if got := rig.cp.desktopStatusReports(); !slices.Equal(got, []string{tc.want}) {
				t.Errorf("desktop status reports = %q, want %s once", got, tc.want)
			}
		})
	}
}
