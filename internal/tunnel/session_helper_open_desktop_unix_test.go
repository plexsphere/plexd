//go:build linux || darwin

package tunnel

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/frame"
)

// answerCanSwitchUsers makes plexd one that can or cannot switch users until the
// test ends.
func answerCanSwitchUsers(t *testing.T, can bool) {
	t.Helper()
	prev := canSwitchUsers
	canSwitchUsers = func() bool { return can }
	t.Cleanup(func() { canSwitchUsers = prev })
}

// serveDesktopHelper serves a stand-in for the helper on a socket: serve runs
// once the request line was read, with the rest of the connection. It returns a
// client and where the requests arrive.
func serveDesktopHelper(t *testing.T, logger *slog.Logger, serve func(*bufio.Reader, *net.UnixConn)) (*SessionHelperClient, <-chan LaunchRequest) {
	t.Helper()
	requests := make(chan LaunchRequest, 1)
	path := serveHelperSocket(t, nil, func(c *net.UnixConn) {
		r := bufio.NewReader(c)
		line, err := r.ReadBytes('\n')
		var req LaunchRequest
		if err != nil || json.Unmarshal(line, &req) != nil {
			t.Errorf("request line %q: %v", line, err)
		}
		requests <- req
		serve(r, c)
	})
	return NewSessionHelperClient(path, nil, staticKeys{}, logger), requests
}

func wantDecline(t *testing.T, err error, reason, detail string) {
	t.Helper()
	var decline *desktop.DeclineError
	if !errors.As(err, &decline) || *decline != (desktop.DeclineError{Reason: reason, Detail: detail}) {
		t.Errorf("OpenDesktop() error = %#v, want the decline %s with %q", err, reason, detail)
	}
}

// Where the helper's socket does not exist, a plexd in its own sandbox starts no
// child: it could not become the screen's user, and the attach would end without
// a word about the remedy.
func TestOpenDesktop_MissingHelperSocket(t *testing.T) {
	answerCanSwitchUsers(t, false)
	file := filepath.Join(t.TempDir(), "helper.sock")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"no file":       filepath.Join(t.TempDir(), "absent.sock"),
		"not a socket":  file,
		"no path given": "",
	} {
		t.Run(name, func(t *testing.T) {
			client := NewSessionHelperClient(path, func([]ed25519.PublicKey) *exec.Cmd {
				t.Error("a child helper was started")
				return exec.Command("/bin/false")
			}, staticKeys{}, discardLogger())
			_, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "s", Token: "t"}, nil)
			wantDecline(t, err, api.DesktopDeclineScreenUnavailable, "the session helper is not installed; run plexd install and restart plexd")
		})
	}
}

// A socket that exists and does not answer the dial is a fault of the node, and
// no reason to fall back to a child even for a plexd that could.
func TestOpenDesktop_DialFailureDoesNotFallBack(t *testing.T) {
	answerCanSwitchUsers(t, true)
	dead := filepath.Join(shortTempDir(t), "dead.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: dead, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	ln.Close()

	for _, tt := range []struct{ path, want string }{
		{dead, "tunnel: session helper: dial " + dead + ": "},
		// ENOTDIR, which root gets as well.
		{"/dev/null/helper.sock", "tunnel: session helper: stat /dev/null/helper.sock: "},
	} {
		client := NewSessionHelperClient(tt.path, func([]ed25519.PublicKey) *exec.Cmd {
			t.Error("a child helper was started")
			return exec.Command("/bin/false")
		}, staticKeys{}, discardLogger())
		_, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "s", Token: "t"}, nil)
		var decline *desktop.DeclineError
		if err == nil || errors.As(err, &decline) || !strings.HasPrefix(err.Error(), tt.want) {
			t.Errorf("OpenDesktop() error = %v, want %q and no decline", err, tt.want)
		}
	}
}

func TestCapableOfSwitchingUsers(t *testing.T) {
	for _, tt := range []struct {
		name, status string
		want         bool
	}{
		{"root", "Name:\tplexd\nUid:\t0\t0\t0\t0\nCapPrm:\t000001ffffffffff\nCapEff:\t000001ffffffffff\n", true},
		{"root under plexd's unit", "Name:\tplexd\nUid:\t0\t0\t0\t0\nCapPrm:\t0000008000003400\nCapEff:\t0000008000003400\n", false},
		{"setuid alone", "CapEff:\t0000000000000080\n", false},
		{"setgid alone", "CapEff:\t0000000000000040\n", false},
		{"another user", "Uid:\t1000\t1000\t1000\t1000\nCapPrm:\t00000000000000c0\nCapEff:\t0000000000000000\n", false},
		{"no mask", "CapEff:\tnone\n", false},
		{"no line", "Name:\tCapEff:\n", false},
		{"nothing", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := capableOfSwitchingUsers([]byte(tt.status)); got != tt.want {
				t.Errorf("capableOfSwitchingUsers() = %v, want %v", got, tt.want)
			}
		})
	}
}

// A refusal of the helper, and a helper that does not know the mode, become the
// declines a viewer can read. The helper's own words are for the log.
func TestOpenDesktop_Refusals(t *testing.T) {
	const unopenable = "the session helper could not open the screen"
	for _, tt := range []struct {
		name, answer   string
		reason, detail string
	}{
		{"key only plexd trusts", `{"error":"token refused: ` + ErrSessionTokenSignature.Error() + `"}` + "\n",
			api.DesktopDeclineTokenRefused, "the session helper does not trust the key that signed the token"},
		{"token that expired on the way", `{"error":"token refused: ` + ErrSessionTokenExpired.Error() + `"}` + "\n",
			api.DesktopDeclineTokenRefused, "the session helper refused the token: expired"},
		{"opted out", `{"error":"desktop sessions are disabled on this node"}` + "\n",
			api.DesktopDeclineTurnedOff, "desktop sessions are disabled on this node"},
		{"helper from before the mode", `{"error":"expected 3 file descriptors, got 0"}` + "\n", api.DesktopDeclineScreenUnavailable, unopenable},
		{"unknown mode", `{"error":"unknown mode \"desktop\""}` + "\n", api.DesktopDeclineScreenUnavailable, unopenable},
		{"an exit status", `{"exit_status":0}` + "\n", api.DesktopDeclineScreenUnavailable, unopenable},
		{"half a line", `{"error":"tok`, api.DesktopDeclineScreenUnavailable, unopenable},
		{"nothing", "", api.DesktopDeclineScreenUnavailable, unopenable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var logs syncBuffer
			client, _ := serveDesktopHelper(t, slog.New(slog.NewTextHandler(&logs, nil)), func(_ *bufio.Reader, c *net.UnixConn) {
				_, _ = io.WriteString(c, tt.answer)
			})
			_, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "sess-1", Token: "the-token"}, func() {
				t.Error("onAwaiting was called")
			})
			wantDecline(t, err, tt.reason, tt.detail)
			if got := logs.String(); !strings.Contains(got, "session_id=sess-1") || strings.Contains(got, "the-token") {
				t.Errorf("log = %q, want the session and never the token", got)
			}
		})
	}

	// A helper that finds no signing key exits with the request unread, which
	// resets the connection.
	t.Run("a reset", func(t *testing.T) {
		path := serveHelperSocket(t, nil, func(c *net.UnixConn) { time.Sleep(50 * time.Millisecond) })
		client := NewSessionHelperClient(path, nil, staticKeys{}, discardLogger())
		_, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "s", Token: "t"}, nil)
		wantDecline(t, err, api.DesktopDeclineScreenUnavailable, unopenable)
	})

	t.Run("a token over any size", func(t *testing.T) {
		client, _ := serveDesktopHelper(t, discardLogger(), func(*bufio.Reader, *net.UnixConn) {})
		_, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "s", Token: strings.Repeat("x", maxLaunchRequestBytes)}, nil)
		if err == nil || err.Error() != "tunnel: session helper: request exceeds 16384 bytes" {
			t.Errorf("OpenDesktop() error = %v, want the request refused", err)
		}
	})
}

func TestOpenDesktop_Approval(t *testing.T) {
	asked := make(chan struct{}, 2)
	stopped := make(chan error, 1)
	client, requests := serveDesktopHelper(t, discardLogger(), func(r *bufio.Reader, c *net.UnixConn) {
		out := frame.NewWriter(c)
		_ = out.Write(frame.Approval, nil)
		<-asked
		// Both in one segment: what follows the first message is not lost.
		_, _ = c.Write(append([]byte{byte(frame.Opened), 0, 0, 0, 0, byte(frame.Clipboard), 0, 0, 0, 4}, "text"...))
		if typ, payload, err := frame.Read(r); err != nil || typ != frame.Start {
			t.Errorf("the helper read %q %q, %v; want the start", byte(typ), payload, err)
		}
		_, _, err := frame.Read(r)
		stopped <- err
	})

	// The largest token there is travels in one request.
	token := strings.Repeat("x", maxSessionTokenBytes)
	src, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "sess-1", Token: token}, func() { asked <- struct{}{} })
	if err != nil {
		t.Fatalf("OpenDesktop() error: %v", err)
	}
	if req, want := <-requests, (LaunchRequest{Version: 1, SessionID: "sess-1", Token: token, Mode: LaunchModeDesktop}); req != want {
		t.Errorf("request = %+v, want %+v", req, want)
	}
	if got, want := <-src.Events(), (desktop.ClipboardEvent{Text: "text"}); got != want {
		t.Errorf("first event = %#v, want %#v", got, want)
	}
	src.Start()
	src.Close()
	if err := <-stopped; err != io.EOF {
		t.Errorf("the helper read %v, want the half-close", err)
	}
}

// A canceled open takes the question off the screen before it returns: the
// helper reads the end of the connection and has closed its own by then.
func TestOpenDesktop_Canceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	letGo := make(chan struct{})
	client, _ := serveDesktopHelper(t, discardLogger(), func(r *bufio.Reader, c *net.UnixConn) {
		_ = frame.NewWriter(c).Write(frame.Approval, nil)
		if _, _, err := frame.Read(r); err != io.EOF {
			t.Errorf("the helper read %v, want the half-close", err)
		}
		time.Sleep(50 * time.Millisecond)
		close(letGo)
	})
	_, err := client.OpenDesktop(ctx, desktop.OpenRequest{SessionID: "s", Token: "t"}, cancel)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("OpenDesktop() error = %v, want context.Canceled", err)
	}
	select {
	case <-letGo:
	default:
		t.Error("OpenDesktop returned before the helper let go")
	}
}

// TestLockDesktopKeeperDir takes the lock twice: the second holder gets it only
// once the first let go, and a directory that does not exist is an error.
func TestLockDesktopKeeperDir(t *testing.T) {
	dir := t.TempDir()
	first, err := lockDesktopKeeperDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	taken := make(chan error, 1)
	go func() {
		second, err := lockDesktopKeeperDir(dir)
		if err == nil {
			second.Close()
		}
		taken <- err
	}()
	select {
	case err := <-taken:
		t.Fatalf("the second lock was taken while the first was held: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	first.Close()
	select {
	case err := <-taken:
		if err != nil {
			t.Fatalf("second lock: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the second lock was not taken after the first let go")
	}

	if _, err := lockDesktopKeeperDir(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("lockDesktopKeeperDir(missing) = %v, want an error that wraps os.ErrNotExist", err)
	}
}
