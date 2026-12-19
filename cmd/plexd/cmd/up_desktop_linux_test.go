//go:build linux && (amd64 || arm64)

package cmd

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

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

// A node that serves desktop sessions gets everything an attach needs. One
// whose operator turned them off gets the reporter alone, which posts the
// turned_off rows, and nothing that could open the screen.
func TestDesktopSessionDeps(t *testing.T) {
	useSessionHelperSocket(t, filepath.Join(t.TempDir(), "helper.sock"))
	t.Setenv("INVOCATION_ID", "")
	verifier := testVerifier(t)
	reporter := &controlPlaneSessionReporter{nodeID: upTestNodeID}
	servers := []string{"stun.example:3478"}
	stunServers := func() []string { return servers }
	logger := slog.New(slog.DiscardHandler)

	if off := desktopSessionDeps(false, verifier, reporter, stunServers, logger); !reporterAlone(off, reporter) {
		t.Errorf("deps of a node that turned desktop sessions off = %+v, want the reporter alone", off)
	}

	on := desktopSessionDeps(true, verifier, reporter, stunServers, logger)
	if on.Keys != tunnel.SigningKeySource(verifier) {
		t.Errorf("Keys = %v, want the verifier", on.Keys)
	}
	if opener, ok := on.Opener.(helperDesktopOpener); !ok || opener.client == nil {
		t.Errorf("Opener = %#v, want the session helper", on.Opener)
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
			if newDesktopOpener(verifier, slog.New(logs)) == nil {
				t.Fatal("newDesktopOpener() = nil, want the session helper")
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
