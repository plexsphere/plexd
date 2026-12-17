//go:build linux

package x11

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/frame"
)

const testDisplay = 7

// fakeServer listens where the X server of testDisplay would and gives its one
// client to serve, together with the request the client opened with.
func fakeServer(t *testing.T, serve func(conn net.Conn, hello []byte)) {
	t.Helper()
	useSocketDir(t)
	ln, err := net.Listen("unix", filepath.Join(socketDir, "X"+strconv.Itoa(testDisplay)))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		hello := make([]byte, 12)
		if _, err := io.ReadFull(conn, hello); err != nil {
			return
		}
		pad := func(n uint16) int { return (int(n) + 3) &^ 3 }
		rest := make([]byte, pad(binary.LittleEndian.Uint16(hello[6:]))+pad(binary.LittleEndian.Uint16(hello[8:])))
		if _, err := io.ReadFull(conn, rest); err != nil {
			return
		}
		serve(conn, append(hello, rest...))
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
}

// useSocketDir points the package to an empty directory, and xgb to no
// authority file: a test must not read the one of the person who runs it.
func useSocketDir(t *testing.T) {
	t.Helper()
	old := socketDir
	socketDir = t.TempDir()
	t.Cleanup(func() { socketDir = old })
	t.Setenv("XAUTHORITY", "/nonexistent")
}

// failed is the answer of a server that refuses a client.
func failed(reason string) []byte {
	padded := append([]byte(reason), make([]byte, (4-len(reason)%4)%4)...)
	head := []byte{0, byte(len(reason)), 11, 0, 0, 0, byte(len(padded) / 4), 0}
	return append(head, padded...)
}

// accepted is the answer of a server that lets a client in.
func accepted(setup *xproto.SetupInfo) []byte {
	data := setup.Bytes()
	binary.LittleEndian.PutUint16(data[6:], uint16((len(data)-8)/4))
	return data
}

func connectToFake(t *testing.T, ctx context.Context, cookie []byte) (log string, err error) {
	t.Helper()
	var buf bytes.Buffer
	b, err := Connect(ctx, frame.SetupMessage{Display: frame.DisplayX11, XDisplay: testDisplay, XCookie: cookie}, nil,
		slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if b != nil {
		_ = b.Close()
	}
	if err == nil {
		t.Fatal("Connect succeeded")
	}
	return buf.String(), err
}

func wantDecline(t *testing.T, err error, detail string) {
	t.Helper()
	var declined *desktop.DeclineError
	if !errors.As(err, &declined) {
		t.Fatalf("error = %v, want a *desktop.DeclineError", err)
	}
	if declined.Reason != api.DesktopDeclineScreenUnavailable || declined.Detail != detail {
		t.Fatalf("declined with %q, %q, want %q, %q", declined.Reason, declined.Detail, api.DesktopDeclineScreenUnavailable, detail)
	}
}

func TestConnect_RefusedByServer(t *testing.T) {
	const detail = "the X server of display :7 refused the connection"
	cookie := []byte("0123456789abcdef")

	t.Run("the server answers Failed", func(t *testing.T) {
		var hello []byte
		fakeServer(t, func(conn net.Conn, got []byte) {
			hello = got
			_, _ = conn.Write(failed("Invalid MIT-MAGIC-COOKIE-1 key"))
		})
		log, err := connectToFake(t, t.Context(), cookie)
		wantDecline(t, err, detail)
		if !bytes.Contains(hello, append([]byte("MIT-MAGIC-COOKIE-1\x00\x00"), cookie...)) {
			t.Errorf("the client opened with %q, want it to hold the cookie", hello)
		}
		if !strings.Contains(log, "Invalid MIT-MAGIC-COOKIE-1 key") {
			t.Errorf("the log does not say why: %s", log)
		}
		for _, secret := range []string{string(cookie), "30313233"} {
			if strings.Contains(log, secret) || strings.Contains(err.Error(), secret) {
				t.Errorf("the cookie shows in %q or %q", log, err)
			}
		}
	})
	t.Run("without a cookie none is sent", func(t *testing.T) {
		// The environment names an authority file with an entry for every
		// display. It is not read: neither its cookie nor its protocol
		// reaches the server.
		for _, tt := range []struct {
			name     string
			protocol string
			home     bool
		}{
			{name: "no authority file"},
			{name: "XAUTHORITY", protocol: "MIT-MAGIC-COOKIE-1"},
			{name: "HOME", protocol: "MIT-MAGIC-COOKIE-1", home: true},
			{name: "another protocol", protocol: "XDM-AUTHORIZATION-1"},
		} {
			t.Run(tt.name, func(t *testing.T) {
				var hello []byte
				fakeServer(t, func(conn net.Conn, got []byte) {
					hello = got
					_, _ = conn.Write(failed("No protocol specified\n"))
				})
				if tt.protocol != "" {
					dir := t.TempDir()
					path := filepath.Join(dir, ".Xauthority")
					if err := os.WriteFile(path, authority(tt.protocol, []byte("PLANTEDCOOKIE!!!")), 0o600); err != nil {
						t.Fatal(err)
					}
					if tt.home {
						t.Setenv("XAUTHORITY", "")
						t.Setenv("HOME", dir)
					} else {
						t.Setenv("XAUTHORITY", path)
					}
				}
				_, err := connectToFake(t, t.Context(), nil)
				wantDecline(t, err, detail)
				if len(hello) != 12 {
					t.Errorf("the client opened with %q, want no authority data", hello)
				}
			})
		}
	})
	t.Run("the server hangs up", func(t *testing.T) {
		fakeServer(t, func(net.Conn, []byte) {})
		_, err := connectToFake(t, t.Context(), cookie)
		wantDecline(t, err, detail)
	})
	t.Run("the server hangs up after the setup", func(t *testing.T) {
		fakeServer(t, func(conn net.Conn, _ []byte) {
			_, _ = conn.Write(accepted(testSetup(24, 32, 0xff0000, 0xff00, 0xff)))
		})
		_, err := connectToFake(t, t.Context(), cookie)
		wantDecline(t, err, detail)
	})
	t.Run("no server listens", func(t *testing.T) {
		useSocketDir(t)
		_, err := connectToFake(t, t.Context(), cookie)
		wantDecline(t, err, detail)
	})
}

func TestConnect_DeclinesDepth(t *testing.T) {
	fakeServer(t, func(conn net.Conn, _ []byte) {
		_, _ = conn.Write(accepted(testSetup(16, 16, 0xf800, 0x7e0, 0x1f)))
		_, _ = io.Copy(io.Discard, conn)
	})
	_, err := connectToFake(t, t.Context(), nil)
	wantDecline(t, err, "the X server of display :7 has a colour depth of 16 bits, and plexd reads 24 and 32 only")
}

func TestConnect_DeclinesMissingExtension(t *testing.T) {
	fakeServer(t, func(conn net.Conn, _ []byte) {
		_, _ = conn.Write(accepted(testSetup(24, 32, 0xff0000, 0xff00, 0xff)))
		// Every request is a question for an extension, and the answer is no.
		for sequence := uint16(1); ; sequence++ {
			head := make([]byte, 4)
			if _, err := io.ReadFull(conn, head); err != nil {
				return
			}
			if _, err := io.CopyN(io.Discard, conn, int64(binary.LittleEndian.Uint16(head[2:]))*4-4); err != nil {
				return
			}
			reply := make([]byte, 32)
			reply[0] = 1
			binary.LittleEndian.PutUint16(reply[2:], sequence)
			if _, err := conn.Write(reply); err != nil {
				return
			}
		}
	})
	_, err := connectToFake(t, t.Context(), nil)
	wantDecline(t, err, "the X server of display :7 lacks the extension XFIXES")
}

// TestConnect_Canceled checks that a server that never answers does not hold up
// a caller that gives up, and that this is no decline.
func TestConnect_Canceled(t *testing.T) {
	for _, tt := range []struct {
		name string
		talk func(net.Conn)
	}{
		{"before the setup", func(net.Conn) {}},
		{"after the setup", func(conn net.Conn) {
			_, _ = conn.Write(accepted(testSetup(24, 32, 0xff0000, 0xff00, 0xff)))
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			fakeServer(t, func(conn net.Conn, _ []byte) {
				tt.talk(conn)
				time.AfterFunc(20*time.Millisecond, cancel)
				_, _ = io.Copy(io.Discard, conn)
			})
			_, err := connectToFake(t, ctx, nil)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("error = %v, want context.Canceled", err)
			}
			var declined *desktop.DeclineError
			if errors.As(err, &declined) {
				t.Errorf("error = %v, want no decline", err)
			}
		})
	}
}

func TestConnect_OddCookie(t *testing.T) {
	_, err := connectToFake(t, t.Context(), []byte("short"))
	if strings.Contains(err.Error(), "short") {
		t.Errorf("the cookie shows in %q", err)
	}
}

// TestPump_EndsAfterQuit checks that events nobody handles any more do not keep
// the pump, and Close with it.
func TestPump_EndsAfterQuit(t *testing.T) {
	fakeServer(t, func(conn net.Conn, _ []byte) {
		_, _ = conn.Write(accepted(testSetup(24, 32, 0xff0000, 0xff00, 0xff)))
		for range 10 {
			_, _ = conn.Write(xproto.MappingNotifyEvent{}.Bytes())
		}
		_, _ = io.Copy(io.Discard, conn)
	})
	raw, err := net.Dial("unix", filepath.Join(socketDir, "X"+strconv.Itoa(testDisplay)))
	if err != nil {
		t.Fatal(err)
	}
	b := &backend{logger: slog.New(slog.DiscardHandler), quit: make(chan struct{}), done: make(chan struct{})}
	if b.conn, err = xgb.NewConnNet(raw); err != nil {
		t.Fatal(err)
	}
	events := make(chan xgb.Event)
	b.wg.Add(1)
	go b.pump(events)
	<-events
	close(b.quit)
	_ = raw.Close()
	ended := make(chan struct{})
	go func() {
		b.wg.Wait()
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the pump waits for somebody to take an event")
	}
	select {
	case <-b.done:
		t.Error("Done is closed after quit")
	default:
	}
}
