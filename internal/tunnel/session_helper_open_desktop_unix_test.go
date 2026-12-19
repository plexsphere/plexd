//go:build linux || darwin

package tunnel

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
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

// plexdKeeperDir returns a fresh keeper directory under /tmp. A keeper socket's
// name is 37 bytes, and under t.TempDir, or macOS's $TMPDIR, its path can
// exceed sun_path.
func plexdKeeperDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "plexd-k")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// plexdFakeKeeper listens on path as the keeper of a new desktop does. Each
// connection's request line is read and published on the returned channel, and
// serve gets the rest of the connection, which is closed once serve returned.
func plexdFakeKeeper(t *testing.T, path string, serve func(*bufio.Reader, *net.UnixConn)) <-chan LaunchRequest {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	requests := make(chan LaunchRequest, 8)
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer c.Close()
				r := bufio.NewReader(c)
				line, err := r.ReadBytes('\n')
				var req LaunchRequest
				if err != nil || json.Unmarshal(line, &req) != nil {
					t.Errorf("the keeper read the request line %q: %v", line, err)
					return
				}
				requests <- req
				serve(r, c)
			})
		}
	})
	t.Cleanup(func() {
		ln.Close()
		wg.Wait()
	})
	return requests
}

// plexdStaleSocket leaves a socket file at path that nobody listens on, as a
// keeper that was killed does.
func plexdStaleSocket(t *testing.T, path string) {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ln.SetUnlinkOnClose(false)
	ln.Close()
}

// plexdOpenAndClose serves an attach as a helper or keeper does: the screen is
// open at once, and the connection closes once plexd let it go.
func plexdOpenAndClose(r *bufio.Reader, c *net.UnixConn) {
	_ = frame.NewWriter(c).Write(frame.Opened, nil)
	_, _ = io.Copy(io.Discard, r)
}

// plexdNoChild is a child helper that fails the test when it is started.
func plexdNoChild(t *testing.T) func([]ed25519.PublicKey) *exec.Cmd {
	return func([]ed25519.PublicKey) *exec.Cmd {
		t.Error("a child helper was started")
		return exec.Command("/bin/false")
	}
}

// A later attach of a new desktop goes to the keeper that holds it, with the
// request the helper would have read, and the helper's socket is not asked.
func TestOpenDesktop_UsesTheKeeperSocket(t *testing.T) {
	dir := plexdKeeperDir(t)
	started := make(chan error, 1)
	requests := plexdFakeKeeper(t, desktopKeeperSocket(dir, "sess-1"), func(r *bufio.Reader, c *net.UnixConn) {
		_ = frame.NewWriter(c).Write(frame.Opened, nil)
		typ, _, err := frame.Read(r)
		if err == nil && typ != frame.Start {
			err = fmt.Errorf("the keeper read %q, want the start", byte(typ))
		}
		started <- err
		_, _ = io.Copy(io.Discard, r)
	})
	helper := serveHelperSocket(t, nil, func(*net.UnixConn) { t.Error("the helper's socket was dialed") })
	client := NewSessionHelperClient(helper, plexdNoChild(t), staticKeys{}, discardLogger())
	client.SetDesktopKeeperDir(dir)

	src, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "sess-1", Token: "the-token", NewDesktop: true}, nil)
	if err != nil {
		t.Fatalf("OpenDesktop() error: %v", err)
	}
	if req, want := <-requests, (LaunchRequest{Version: 1, SessionID: "sess-1", Token: "the-token", Mode: LaunchModeDesktop}); req != want {
		t.Errorf("the keeper read %+v, want %+v", req, want)
	}
	src.Start()
	if err := <-started; err != nil {
		t.Error(err)
	}
	src.Close()
}

// Where no keeper listens, a new desktop goes to the helper's socket: the
// keeper socket or its directory is missing, a killed keeper left its socket
// behind, or the dial fails otherwise, which is logged. A request for the
// current screen never dials the keeper directory.
func TestOpenDesktop_FallsBackWithoutAKeeper(t *testing.T) {
	const warning = "cannot reach the keeper of the session's desktop; asking the session helper"
	for _, tt := range []struct {
		name string
		// keeperDir prepares the keeper directory in dir and returns it.
		keeperDir func(t *testing.T, dir string) string
		warns     bool
	}{
		{"no keeper socket", func(_ *testing.T, dir string) string { return dir }, false},
		{"no keeper directory", func(_ *testing.T, dir string) string { return filepath.Join(dir, "absent") }, false},
		{"a stale keeper socket", func(t *testing.T, dir string) string {
			plexdStaleSocket(t, desktopKeeperSocket(dir, "sess-1"))
			return dir
		}, false},
		// ENOTDIR, which root gets as well.
		{"a keeper directory that is a file", func(t *testing.T, dir string) string {
			file := filepath.Join(dir, "file")
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			return file
		}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var logs syncBuffer
			client, requests := serveDesktopHelper(t, slog.New(slog.NewTextHandler(&logs, nil)), plexdOpenAndClose)
			client.SetDesktopKeeperDir(tt.keeperDir(t, plexdKeeperDir(t)))

			src, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "sess-1", Token: "the-token", NewDesktop: true}, nil)
			if err != nil {
				t.Fatalf("OpenDesktop() error: %v", err)
			}
			src.Close()
			if req, want := <-requests, (LaunchRequest{Version: 1, SessionID: "sess-1", Token: "the-token", Mode: LaunchModeDesktop}); req != want {
				t.Errorf("the helper read %+v, want %+v", req, want)
			}
			warned := strings.Contains(logs.String(), fmt.Sprintf("level=WARN msg=%q", warning))
			if warned != tt.warns {
				t.Errorf("warned %v, want %v:\n%s", warned, tt.warns, logs.String())
			}
			if strings.Contains(logs.String(), "the-token") {
				t.Error("the log holds the token")
			}
		})
	}

	t.Run("the current screen", func(t *testing.T) {
		dir := plexdKeeperDir(t)
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: desktopKeeperSocket(dir, "sess-1"), Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		client, requests := serveDesktopHelper(t, discardLogger(), plexdOpenAndClose)
		client.SetDesktopKeeperDir(dir)

		src, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "sess-1", Token: "the-token"}, nil)
		if err != nil {
			t.Fatalf("OpenDesktop() error: %v", err)
		}
		src.Close()
		<-requests
		// A dial would wait in the listener's backlog by now. A deadline that
		// passed already would not even look there.
		_ = ln.SetDeadline(time.Now().Add(50 * time.Millisecond))
		if c, err := ln.AcceptUnix(); err == nil {
			c.Close()
			t.Error("a request for the current screen dialed the keeper")
		}
	})
}

// A new desktop needs the helper's socket: a child of plexd ends with plexd and
// cannot keep a desktop, so none is started, whether or not plexd could switch
// users.
func TestOpenDesktop_NewDesktopNeedsTheSocket(t *testing.T) {
	file := filepath.Join(t.TempDir(), "helper.sock")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, can := range []bool{true, false} {
		for name, path := range map[string]string{
			"no file":       filepath.Join(t.TempDir(), "absent.sock"),
			"not a socket":  file,
			"no path given": "",
		} {
			t.Run(fmt.Sprintf("%s, can switch users %v", name, can), func(t *testing.T) {
				answerCanSwitchUsers(t, can)
				client := NewSessionHelperClient(path, plexdNoChild(t), staticKeys{}, discardLogger())
				client.SetDesktopKeeperDir(plexdKeeperDir(t))
				_, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "s", Token: "t", NewDesktop: true}, nil)
				wantDecline(t, err, api.DesktopDeclineNewDesktopUnavailable, "the session helper is not installed; run plexd install and restart plexd")
			})
		}
	}
}

// EndDesktop returns once the keeper closed the connection, which it does when
// the desktop is gone. Without a keeper there is nothing to end, and a keeper
// that does not close in time is an error.
func TestEndDesktop(t *testing.T) {
	endRequest := LaunchRequest{Version: 1, SessionID: "sess-1", Mode: LaunchModeDesktopEnd}

	t.Run("no socket", func(t *testing.T) {
		client := NewSessionHelperClient("", nil, staticKeys{}, discardLogger())
		client.SetDesktopKeeperDir(plexdKeeperDir(t))
		if err := client.EndDesktop(t.Context(), "sess-1"); err != nil {
			t.Errorf("EndDesktop() = %v, want nil", err)
		}
	})

	t.Run("a stale socket", func(t *testing.T) {
		dir := plexdKeeperDir(t)
		plexdStaleSocket(t, desktopKeeperSocket(dir, "sess-1"))
		client := NewSessionHelperClient("", nil, staticKeys{}, discardLogger())
		client.SetDesktopKeeperDir(dir)
		if err := client.EndDesktop(t.Context(), "sess-1"); err != nil {
			t.Errorf("EndDesktop() = %v, want nil", err)
		}
	})

	t.Run("the keeper closes", func(t *testing.T) {
		dir := plexdKeeperDir(t)
		gone := make(chan struct{})
		requests := plexdFakeKeeper(t, desktopKeeperSocket(dir, "sess-1"), func(*bufio.Reader, *net.UnixConn) {
			// The desktop takes a moment to go, and the keeper closes after.
			time.Sleep(100 * time.Millisecond)
			close(gone)
		})
		client := NewSessionHelperClient("", nil, staticKeys{}, discardLogger())
		client.SetDesktopKeeperDir(dir)
		if err := client.EndDesktop(t.Context(), "sess-1"); err != nil {
			t.Errorf("EndDesktop() = %v, want nil", err)
		}
		select {
		case <-gone:
		default:
			t.Error("EndDesktop returned before the keeper closed the connection")
		}
		if req := <-requests; req != endRequest {
			t.Errorf("the keeper read %+v, want %+v", req, endRequest)
		}
	})

	t.Run("the keeper never closes", func(t *testing.T) {
		dir := plexdKeeperDir(t)
		requests := plexdFakeKeeper(t, desktopKeeperSocket(dir, "sess-1"), func(r *bufio.Reader, _ *net.UnixConn) {
			// Until plexd gives up and closes its end.
			_, _ = io.Copy(io.Discard, r)
		})
		client := NewSessionHelperClient("", nil, staticKeys{}, discardLogger())
		client.SetDesktopKeeperDir(dir)
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		err := client.EndDesktop(ctx, "sess-1")
		const want = "tunnel: session helper: the desktop of session sess-1 did not end: context deadline exceeded"
		if !errors.Is(err, context.DeadlineExceeded) || err.Error() != want {
			t.Errorf("EndDesktop() = %v, want %q", err, want)
		}
		if req := <-requests; req != endRequest {
			t.Errorf("the keeper read %+v, want %+v", req, endRequest)
		}
	})

	t.Run("a keeper that refuses", func(t *testing.T) {
		dir := plexdKeeperDir(t)
		plexdFakeKeeper(t, desktopKeeperSocket(dir, "sess-1"), func(_ *bufio.Reader, c *net.UnixConn) {
			_, _ = io.WriteString(c, `{"error":"unknown mode \"desktop-end\""}`+"\n")
		})
		client := NewSessionHelperClient("", nil, staticKeys{}, discardLogger())
		client.SetDesktopKeeperDir(dir)
		err := client.EndDesktop(t.Context(), "sess-1")
		if !errors.Is(err, ErrSessionHelperRefused) || !strings.HasSuffix(err.Error(), `unknown mode "desktop-end"`) {
			t.Errorf("EndDesktop() = %v, want the keeper's refusal", err)
		}
	})

	// A dial that fails otherwise says nothing of whether a keeper holds a
	// desktop, so it is no nil. ENOTDIR, which root gets as well.
	t.Run("a dial that fails otherwise", func(t *testing.T) {
		file := filepath.Join(plexdKeeperDir(t), "file")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		client := NewSessionHelperClient("", nil, staticKeys{}, discardLogger())
		client.SetDesktopKeeperDir(file)
		err := client.EndDesktop(t.Context(), "sess-1")
		if !errors.Is(err, syscall.ENOTDIR) || !strings.HasPrefix(err.Error(), "tunnel: session helper: dial "+desktopKeeperSocket(file, "sess-1")+": ") {
			t.Errorf("EndDesktop() = %v, want the dial's ENOTDIR", err)
		}
	})
}

// SweepDesktops ends the desktops of the keepers that belong to no live
// session, all at once, removes the sockets nobody listens on, and leaves the
// keepers of live sessions alone.
func TestSweepDesktops(t *testing.T) {
	const ended = "ended a kept desktop without a live session"
	sweepEnd := LaunchRequest{Version: 1, Mode: LaunchModeDesktopEnd}

	t.Run("no directory", func(t *testing.T) {
		client := NewSessionHelperClient("", nil, staticKeys{}, discardLogger())
		client.SetDesktopKeeperDir(filepath.Join(plexdKeeperDir(t), "absent"))
		if err := client.SweepDesktops(t.Context(), nil); err != nil {
			t.Errorf("SweepDesktops() = %v, want nil", err)
		}
	})

	t.Run("an empty directory", func(t *testing.T) {
		client := NewSessionHelperClient("", nil, staticKeys{}, discardLogger())
		client.SetDesktopKeeperDir(plexdKeeperDir(t))
		if err := client.SweepDesktops(t.Context(), nil); err != nil {
			t.Errorf("SweepDesktops() = %v, want nil", err)
		}
	})

	t.Run("live and ended sessions", func(t *testing.T) {
		dir := plexdKeeperDir(t)
		// Both keepers of ended sessions hold their connection until both read
		// the end: the desktops end beside each other, not one after the other.
		arrived := make(chan struct{}, 2)
		release := make(chan struct{})
		var releaseOnce sync.Once
		releaseBoth := func() { releaseOnce.Do(func() { close(release) }) }
		holdUntilBoth := func(*bufio.Reader, *net.UnixConn) {
			arrived <- struct{}{}
			<-release
		}
		endedA := plexdFakeKeeper(t, desktopKeeperSocket(dir, "sess-ended-a"), holdUntilBoth)
		endedB := plexdFakeKeeper(t, desktopKeeperSocket(dir, "sess-ended-b"), holdUntilBoth)
		// Before the keepers' own cleanup, which waits for them.
		t.Cleanup(releaseBoth)
		live := plexdFakeKeeper(t, desktopKeeperSocket(dir, "sess-live"), func(*bufio.Reader, *net.UnixConn) {})
		stale := desktopKeeperSocket(dir, "sess-killed")
		plexdStaleSocket(t, stale)
		staleLive := desktopKeeperSocket(dir, "sess-live-killed")
		plexdStaleSocket(t, staleLive)
		other := filepath.Join(dir, "notes")
		if err := os.WriteFile(other, nil, 0o600); err != nil {
			t.Fatal(err)
		}

		var logs syncBuffer
		client := NewSessionHelperClient("", nil, staticKeys{}, slog.New(slog.NewTextHandler(&logs, nil)))
		client.SetDesktopKeeperDir(dir)
		swept := make(chan error, 1)
		go func() { swept <- client.SweepDesktops(t.Context(), []string{"sess-live", "sess-live-killed"}) }()
		for range 2 {
			select {
			case <-arrived:
			case <-time.After(5 * time.Second):
				t.Fatal("the desktops were not ended beside each other")
			}
		}
		releaseBoth()
		if err := <-swept; err != nil {
			t.Errorf("SweepDesktops() = %v, want nil", err)
		}

		for name, requests := range map[string]<-chan LaunchRequest{"sess-ended-a": endedA, "sess-ended-b": endedB} {
			if req := <-requests; req != sweepEnd {
				t.Errorf("the keeper of %s read %+v, want %+v", name, req, sweepEnd)
			}
		}
		select {
		case req := <-live:
			t.Errorf("the keeper of the live session read %+v", req)
		default:
		}
		if _, err := os.Lstat(stale); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the stale socket of an ended session is still there: %v", err)
		}
		for _, path := range []string{staleLive, other} {
			if _, err := os.Lstat(path); err != nil {
				t.Errorf("%s is gone: %v", path, err)
			}
		}
		got := logs.String()
		if n := strings.Count(got, fmt.Sprintf("level=INFO msg=%q", ended)); n != 3 {
			t.Errorf("logged %d ends, want 3:\n%s", n, got)
		}
		for _, id := range []string{"sess-ended-a", "sess-ended-b", "sess-killed"} {
			if !strings.Contains(got, "socket="+desktopKeeperSocket(dir, id)) {
				t.Errorf("the log does not name the socket of %s:\n%s", id, got)
			}
		}
	})

	for name, live := range map[string][]string{"no live session": {}, "a nil list": nil} {
		t.Run(name, func(t *testing.T) {
			dir := plexdKeeperDir(t)
			requests := plexdFakeKeeper(t, desktopKeeperSocket(dir, "sess-1"), func(*bufio.Reader, *net.UnixConn) {})
			stale := desktopKeeperSocket(dir, "sess-2")
			plexdStaleSocket(t, stale)
			client := NewSessionHelperClient("", nil, staticKeys{}, discardLogger())
			client.SetDesktopKeeperDir(dir)
			if err := client.SweepDesktops(t.Context(), live); err != nil {
				t.Errorf("SweepDesktops() = %v, want nil", err)
			}
			if req := <-requests; req != sweepEnd {
				t.Errorf("the keeper read %+v, want %+v", req, sweepEnd)
			}
			if _, err := os.Lstat(stale); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the stale socket is still there: %v", err)
			}
		})
	}

	// A desktop that does not end is logged, and the others end all the same.
	t.Run("a desktop that does not end", func(t *testing.T) {
		dir := plexdKeeperDir(t)
		plexdFakeKeeper(t, desktopKeeperSocket(dir, "sess-1"), func(_ *bufio.Reader, c *net.UnixConn) {
			_, _ = io.WriteString(c, `{"error":"malformed request"}`+"\n")
		})
		requests := plexdFakeKeeper(t, desktopKeeperSocket(dir, "sess-2"), func(*bufio.Reader, *net.UnixConn) {})
		var logs syncBuffer
		client := NewSessionHelperClient("", nil, staticKeys{}, slog.New(slog.NewTextHandler(&logs, nil)))
		client.SetDesktopKeeperDir(dir)
		if err := client.SweepDesktops(t.Context(), nil); err != nil {
			t.Errorf("SweepDesktops() = %v, want nil", err)
		}
		<-requests
		lines := map[string]string{}
		for line := range strings.Lines(logs.String()) {
			for _, id := range []string{"sess-1", "sess-2"} {
				if strings.Contains(line, " socket="+desktopKeeperSocket(dir, id)+" ") || strings.HasSuffix(line, " socket="+desktopKeeperSocket(dir, id)+"\n") {
					lines[id] += line
				}
			}
		}
		if got := lines["sess-1"]; !strings.Contains(got, `level=WARN msg="a kept desktop without a live session did not end"`) || !strings.Contains(got, "malformed request") {
			t.Errorf("the failed end is logged as %q, want a warning with the keeper's refusal", got)
		}
		if got := lines["sess-2"]; !strings.Contains(got, fmt.Sprintf("level=INFO msg=%q", ended)) {
			t.Errorf("the other end is logged as %q, want %q", got, ended)
		}
	})

	t.Run("an unreadable directory", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads a directory whatever its mode says")
		}
		dir := filepath.Join(plexdKeeperDir(t), "desktops")
		if err := os.Mkdir(dir, 0o000); err != nil {
			t.Fatal(err)
		}
		client := NewSessionHelperClient("", nil, staticKeys{}, discardLogger())
		client.SetDesktopKeeperDir(dir)
		err := client.SweepDesktops(t.Context(), nil)
		if !errors.Is(err, syscall.EACCES) || !strings.HasPrefix(err.Error(), "tunnel: session helper: read "+dir+": ") {
			t.Errorf("SweepDesktops() = %v, want the read's EACCES", err)
		}
	})
}

// plexdRemoveWhileLocked holds the lock of dir as a keeper does while it takes
// its socket, and runs removeStaleDesktopKeeper of path with ctx meanwhile. The
// removal has to wait for the lock and leave path alone until then. meanwhile
// runs while the lock is still held, once the removal had time to act; the
// result is what removeStaleDesktopKeeper returned after the lock was let go.
func plexdRemoveWhileLocked(t *testing.T, ctx context.Context, dir, path string, meanwhile func()) (removed bool, err error) {
	t.Helper()
	lock, err := lockDesktopKeeperDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	type result struct {
		removed bool
		err     error
	}
	done := make(chan result, 1)
	go func() {
		removed, err := removeStaleDesktopKeeper(ctx, dir, path)
		done <- result{removed, err}
	}()
	select {
	case r := <-done:
		t.Fatalf("removeStaleDesktopKeeper() = %v, %v while a keeper held the lock", r.removed, r.err)
	case <-time.After(100 * time.Millisecond):
	}
	if _, err := os.Lstat(path); err != nil {
		t.Errorf("the socket went while a keeper held the lock: %v", err)
	}
	meanwhile()
	lock.Close()
	select {
	case r := <-done:
		return r.removed, r.err
	case <-time.After(5 * time.Second):
		t.Fatal("removeStaleDesktopKeeper did not return once the lock was let go")
		return false, nil
	}
}

// removeStaleDesktopKeeper removes a socket nobody listens on only under the
// lock of its directory and while a second dial is still refused: a keeper that
// took the socket while plexd waited for the lock keeps it, and nothing is
// removed once ctx ended.
func TestRemoveStaleDesktopKeeper(t *testing.T) {
	t.Run("nobody listens", func(t *testing.T) {
		dir := plexdKeeperDir(t)
		path := desktopKeeperSocket(dir, "sess-1")
		plexdStaleSocket(t, path)
		removed, err := removeStaleDesktopKeeper(t.Context(), dir, path)
		if !removed || err != nil {
			t.Errorf("removeStaleDesktopKeeper() = %v, %v, want true, nil", removed, err)
		}
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the stale socket is still there: %v", err)
		}
	})

	// The keeper replaces the stale socket as it does at its start: it
	// removes the file and listens anew, all under the lock.
	t.Run("a keeper took the socket meanwhile", func(t *testing.T) {
		dir := plexdKeeperDir(t)
		path := desktopKeeperSocket(dir, "sess-1")
		plexdStaleSocket(t, path)
		removed, err := plexdRemoveWhileLocked(t, t.Context(), dir, path, func() {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			t.Cleanup(func() { ln.Close() })
		})
		if removed || err != nil {
			t.Errorf("removeStaleDesktopKeeper() = %v, %v, want false, nil", removed, err)
		}
		conn, err := net.Dial("unix", path)
		if err != nil {
			t.Fatalf("the keeper's socket is gone: %v", err)
		}
		conn.Close()
	})

	t.Run("the socket went meanwhile", func(t *testing.T) {
		dir := plexdKeeperDir(t)
		path := desktopKeeperSocket(dir, "sess-1")
		plexdStaleSocket(t, path)
		removed, err := plexdRemoveWhileLocked(t, t.Context(), dir, path, func() {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		})
		if removed || err != nil {
			t.Errorf("removeStaleDesktopKeeper() = %v, %v, want false, nil", removed, err)
		}
	})

	t.Run("ctx ended while it waited for the lock", func(t *testing.T) {
		dir := plexdKeeperDir(t)
		path := desktopKeeperSocket(dir, "sess-1")
		plexdStaleSocket(t, path)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		removed, err := plexdRemoveWhileLocked(t, ctx, dir, path, cancel)
		if removed || !errors.Is(err, context.Canceled) {
			t.Errorf("removeStaleDesktopKeeper() = %v, %v, want false and an error that wraps context.Canceled", removed, err)
		}
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("the socket was removed after ctx ended: %v", err)
		}
	})

	t.Run("no directory", func(t *testing.T) {
		dir := filepath.Join(plexdKeeperDir(t), "absent")
		removed, err := removeStaleDesktopKeeper(t.Context(), dir, desktopKeeperSocket(dir, "sess-1"))
		if removed || !errors.Is(err, os.ErrNotExist) {
			t.Errorf("removeStaleDesktopKeeper() = %v, %v, want false and an error that wraps os.ErrNotExist", removed, err)
		}
	})
}
