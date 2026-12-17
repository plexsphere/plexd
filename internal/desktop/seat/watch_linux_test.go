//go:build linux

package seat

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/plexsphere/plexd/internal/desktop/frame"
)

func watchFake(t *testing.T, logind *fakeLogind, servers xServers) *Watcher {
	t.Helper()
	w, err := watch(t.Context(), slog.New(slog.DiscardHandler), logind.connect, servers)
	if err != nil {
		t.Fatalf("watch: %v", err)
	}
	t.Cleanup(func() {
		if err := w.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return w
}

// unavailable reports whether st holds the sentence and nothing else.
func unavailable(st State, sentence string) bool {
	return reflect.DeepEqual(st, State{Unavailable: sentence})
}

// changed reports whether a change is announced, and takes it.
func changed(w *Watcher) bool {
	synctest.Wait()
	select {
	case <-w.Changed():
		return true
	default:
		return false
	}
}

// greeter turns a session into a display manager's sign-in screen.
func greeter(props map[string]any) map[string]any {
	all := map[string]any{
		"User": []any{uint32(42), greetPath}, "Name": "gdm", "Class": "greeter", "Desktop": "GNOME-Greeter:GNOME",
	}
	for name, value := range props {
		all[name] = value
	}
	return all
}

func TestFind_Declines(t *testing.T) {
	tests := []struct {
		name  string
		setup func(l *fakeLogind, h *fakeHost)
		want  State
	}{
		{"no active session", func(l *fakeLogind, _ *fakeHost) {
			l.addSession("2", nil)
		}, State{Unavailable: "no session is active on seat0"}},
		{"no seat0", func(l *fakeLogind, _ *fakeHost) {
			delete(l.objects, seatPath)
		}, State{Unavailable: "no session is active on seat0"}},
		{"session gone", func(l *fakeLogind, _ *fakeHost) {
			l.activate("2")
		}, State{Unavailable: "no session is active on seat0"}},
		{"closing session", func(l *fakeLogind, _ *fakeHost) {
			l.addSession("2", map[string]any{"State": "closing"})
			l.activate("2")
		}, State{Unavailable: "no session is active on seat0"}},
		{"text console", func(l *fakeLogind, _ *fakeHost) {
			l.addSession("2", map[string]any{"Type": "tty", "Desktop": ""})
			l.activate("2")
		}, State{Unavailable: "the active session on seat0 is a text console",
			SessionID: "2", UID: 1000, GID: 1001, RuntimeDir: "/run/user/1000"}},
		{"Wayland sign-in screen", func(l *fakeLogind, _ *fakeHost) {
			l.addSession("c1", greeter(nil))
			l.activate("c1")
		}, State{Unavailable: "nobody is signed in, and this Node's sign-in screen does not let another program read it",
			SessionID: "c1", UID: 42, GID: 43, NobodySignedIn: true,
			Display: frame.DisplayWayland, Desktop: "GNOME-Greeter:GNOME", RuntimeDir: "/run/user/42"}},
		{"Wayland lock screen of a display manager", func(l *fakeLogind, _ *fakeHost) {
			l.addSession("c1", greeter(map[string]any{"Class": "lock-screen", "LockedHint": true}))
			l.activate("c1")
		}, State{Unavailable: "nobody is signed in, and this Node's sign-in screen does not let another program read it",
			SessionID: "c1", UID: 42, GID: 43, NobodySignedIn: true,
			Display: frame.DisplayWayland, Desktop: "GNOME-Greeter:GNOME", RuntimeDir: "/run/user/42"}},
		{"locked GNOME session", func(l *fakeLogind, _ *fakeHost) {
			l.addSession("2", map[string]any{"LockedHint": true})
			l.activate("2")
		}, State{Unavailable: "the screen is locked, and GNOME lets no other program read a locked screen",
			SessionID: "2", UID: 1000, GID: 1001, Locked: true,
			Display: frame.DisplayWayland, Desktop: "ubuntu:GNOME", RuntimeDir: "/run/user/1000"}},
		{"X server does not answer", func(l *fakeLogind, _ *fakeHost) {
			l.addSession("2", map[string]any{"Type": "x11", "Display": ":3", "Desktop": "XFCE"})
			l.activate("2")
		}, State{Unavailable: "the X server of display :3 refused the connection",
			SessionID: "2", UID: 1000, GID: 1001,
			Display: frame.DisplayX11, XDisplay: 3, Desktop: "XFCE", RuntimeDir: "/run/user/1000"}},
		{"another user's X server", func(l *fakeLogind, h *fakeHost) {
			h.run(fakeXServer{socket: "X0", uid: 1001})
			l.addSession("2", map[string]any{"Type": "x11", "Display": ":0"})
			l.activate("2")
		}, State{Unavailable: "the session helper could not open the screen",
			SessionID: "2", UID: 1000, GID: 1001,
			Display: frame.DisplayX11, Desktop: "ubuntu:GNOME", RuntimeDir: "/run/user/1000"}},
		{"no X server found", func(l *fakeLogind, _ *fakeHost) {
			l.addSession("2", map[string]any{"Type": "x11"})
			l.activate("2")
		}, State{Unavailable: "the session helper could not open the screen",
			SessionID: "2", UID: 1000, GID: 1001,
			Display: frame.DisplayX11, Desktop: "ubuntu:GNOME", RuntimeDir: "/run/user/1000"}},
		{"unknown session type", func(l *fakeLogind, _ *fakeHost) {
			l.addSession("2", map[string]any{"Type": "unspecified"})
			l.activate("2")
		}, State{Unavailable: "the session helper could not open the screen",
			SessionID: "2", UID: 1000, GID: 1001, Desktop: "ubuntu:GNOME", RuntimeDir: "/run/user/1000"}},
		{"logind refuses to answer", func(l *fakeLogind, _ *fakeHost) {
			l.fail = dbus.Error{Name: "org.freedesktop.DBus.Error.NameHasNoOwner"}
		}, State{Unavailable: "logind does not answer on this Node"}},
		{"no logind service", func(l *fakeLogind, _ *fakeHost) {
			l.fail = dbus.Error{Name: "org.freedesktop.DBus.Error.ServiceUnknown"}
		}, State{Unavailable: "logind does not answer on this Node"}},
		{"logind does not reply", func(l *fakeLogind, _ *fakeHost) {
			l.fail = dbus.Error{Name: "org.freedesktop.DBus.Error.NoReply"}
		}, State{Unavailable: "logind does not answer on this Node"}},
		{"connection closed", func(l *fakeLogind, _ *fakeHost) {
			l.fail = dbus.ErrClosed
		}, State{Unavailable: "logind does not answer on this Node"}},
		// godbus hands the read error of a broken connection to every call
		// that waits.
		{"connection broken", func(l *fakeLogind, _ *fakeHost) {
			l.fail = io.EOF
		}, State{Unavailable: "logind does not answer on this Node"}},
		// logind before systemd 230 has no LockedHint.
		{"session without a property it reads", func(l *fakeLogind, _ *fakeHost) {
			l.addSession("2", nil)
			delete(l.objects[sessionPath("2")], "LockedHint")
			l.activate("2")
		}, State{Unavailable: "the session helper could not open the screen"}},
		{"seat0 property of another type", func(l *fakeLogind, _ *fakeHost) {
			l.addSession("2", nil)
			l.objects[seatPath]["ActiveSession"] = dbus.MakeVariant([]any{"2", "/org/freedesktop/login1/session/2"})
		}, State{Unavailable: "the session helper could not open the screen"}},
		{"user property of another type", func(l *fakeLogind, _ *fakeHost) {
			l.addSession("2", nil)
			l.objects[userPath]["GID"] = dbus.MakeVariant("1001")
			l.activate("2")
		}, State{Unavailable: "the session helper could not open the screen"}},

		{"GNOME on Wayland", func(l *fakeLogind, _ *fakeHost) {
			l.addSession("2", nil)
			l.activate("2")
		}, State{SessionID: "2", UID: 1000, GID: 1001,
			Display: frame.DisplayWayland, Desktop: "ubuntu:GNOME", RuntimeDir: "/run/user/1000"}},
		// The agent declines it, when no Mutter answers on the user's bus.
		{"another Wayland compositor", func(l *fakeLogind, _ *fakeHost) {
			l.addSession("2", map[string]any{"Desktop": "KDE"})
			l.activate("2")
		}, State{SessionID: "2", UID: 1000, GID: 1001,
			Display: frame.DisplayWayland, Desktop: "KDE", RuntimeDir: "/run/user/1000"}},
		{"locked X session", func(l *fakeLogind, h *fakeHost) {
			h.run(fakeXServer{socket: "X0", uid: 1000, cgroup: "/user.slice/session-2.scope"})
			l.addSession("2", map[string]any{"Type": "x11", "LockedHint": true, "Desktop": "XFCE"})
			l.activate("2")
		}, State{SessionID: "2", UID: 1000, GID: 1001,
			Display: frame.DisplayX11, Desktop: "XFCE", RuntimeDir: "/run/user/1000"}},
		{"X sign-in screen", func(l *fakeLogind, h *fakeHost) {
			h.run(fakeXServer{socket: "X1", args: []string{":1", "vt2", "-auth", h.authority("root", 0, cookieOf('r'))}})
			l.addSession("c1", greeter(map[string]any{"Type": "x11", "Display": ":1", "Desktop": "lightdm-gtk-greeter"}))
			l.activate("c1")
		}, State{SessionID: "c1", UID: 42, GID: 43, NobodySignedIn: true,
			Display: frame.DisplayX11, XDisplay: 1, XCookie: cookieOf('r'),
			Desktop: "lightdm-gtk-greeter", RuntimeDir: "/run/user/42"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logind, host := newFakeLogind(), newFakeHost(t)
			w := watchFake(t, logind, host.servers())
			tt.setup(logind, host)
			if got := w.State(t.Context()); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("State = %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestWatcher_FollowsTheActiveSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logind := newFakeLogind()
		logind.addSession("c1", greeter(nil))
		logind.addSession("2", nil)
		logind.activate("c1")
		w := watchFake(t, logind, xServers{})
		follows := func(want ...dbus.ObjectPath) {
			t.Helper()
			slices.Sort(want)
			if got := logind.bus().follows(); !slices.Equal(got, want) {
				t.Errorf("follows %v, want %v", got, want)
			}
		}
		follows(seatPath)
		if changed(w) {
			t.Error("a change is announced before there is one")
		}
		if st := w.State(t.Context()); st.SessionID != "c1" {
			t.Fatalf("State = %+v, want session c1", st)
		}
		follows(seatPath, sessionPath("c1"))

		logind.activate("")
		if !changed(w) {
			t.Error("the end of the active session is not announced")
		}
		logind.bus().takeAsked()
		if st := w.State(t.Context()); !unavailable(st, noSession) {
			t.Errorf("State = %+v, want no session", st)
		}
		// An empty seat has no session to read: logind names "/" for it.
		if asked := logind.bus().takeAsked(); !slices.Equal(asked, []dbus.ObjectPath{seatPath}) {
			t.Errorf("State on an empty seat asked for %v, want only seat0", asked)
		}

		logind.activate("2")
		if !changed(w) {
			t.Error("a new active session is not announced")
		}
		if st := w.State(t.Context()); st.SessionID != "2" || st.Unavailable != "" {
			t.Fatalf("State = %+v, want session 2", st)
		}
		follows(seatPath, sessionPath("2"))

		logind.set(sessionPath("2"), sessionInterface, "IdleHint", true)
		if changed(w) {
			t.Error("an idle session is announced")
		}
		// Two changes before anybody looks are one.
		logind.set(sessionPath("2"), sessionInterface, "IdleHint", false)
		logind.set(sessionPath("2"), sessionInterface, "LockedHint", true)
		logind.set(sessionPath("2"), sessionInterface, "State", "online")
		if !changed(w) {
			t.Error("a locked session is not announced")
		}
		if changed(w) {
			t.Error("the changes are announced twice")
		}
		if st := w.State(t.Context()); !st.Locked {
			t.Errorf("State = %+v, want it locked", st)
		}
		logind.set(sessionPath("2"), sessionInterface, "LockedHint", false)
		if !changed(w) {
			t.Error("an unlocked session is not announced")
		}
		if st := w.State(t.Context()); st.Locked || st.Unavailable != "" {
			t.Errorf("State = %+v, want it readable", st)
		}
	})
}

func TestWatcher_ConnectsAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logind := newFakeLogind()
		logind.addSession("2", nil)
		logind.activate("2")
		w := watchFake(t, logind, xServers{})
		if st := w.State(t.Context()); st.Unavailable != "" {
			t.Fatalf("State = %+v, want it readable", st)
		}

		// The bus daemon ends, and stays away for a while.
		logind.configure(func(l *fakeLogind) { l.refuse = errors.New("connection refused") })
		_ = logind.bus().close()
		if !changed(w) {
			t.Error("the end of the bus is not announced")
		}
		for range 3 {
			if st := w.State(t.Context()); !unavailable(st, "logind does not answer on this Node") {
				t.Errorf("State without a bus = %+v", st)
			}
			time.Sleep(retryInterval)
		}
		if changed(w) {
			t.Error("a change is announced while logind is away")
		}

		logind.configure(func(l *fakeLogind) { l.refuse = nil })
		time.Sleep(retryInterval)
		if !changed(w) {
			t.Error("the return of the bus is not announced")
		}
		if st := w.State(t.Context()); st.SessionID != "2" || st.Unavailable != "" {
			t.Errorf("State after the bus came back = %+v, want session 2", st)
		}
		// The new connection follows what the old one did.
		logind.set(sessionPath("2"), sessionInterface, "LockedHint", true)
		if !changed(w) {
			t.Error("a change on the new connection is not announced")
		}
	})
}

// TestWatcher_LogindStops covers a logind that goes away while the bus stays:
// NameOwnerChanged announces it, and a State that finds nobody has run try
// until it is back.
func TestWatcher_LogindStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logind := newFakeLogind()
		logind.addSession("2", nil)
		logind.activate("2")
		w := watchFake(t, logind, xServers{})

		logind.configure(func(l *fakeLogind) { l.fail = dbus.Error{Name: "org.freedesktop.DBus.Error.NameHasNoOwner"} })
		logind.bus().sigs <- &dbus.Signal{Name: signalOwnerChanged, Body: []any{logindBusName, ":1.5", ""}}
		if !changed(w) {
			t.Error("the end of logind is not announced")
		}
		if st := w.State(t.Context()); !unavailable(st, NoLogind) {
			t.Errorf("State = %+v, want no logind", st)
		}
		time.Sleep(3 * retryInterval)
		changed(w)

		logind.configure(func(l *fakeLogind) { l.fail = nil })
		time.Sleep(retryInterval)
		if !changed(w) {
			t.Error("the return of logind is not announced")
		}
		if st := w.State(t.Context()); st.SessionID != "2" {
			t.Errorf("State = %+v, want session 2", st)
		}
	})
}

// TestWatcher_KeepsTheLinkOnAnUnreadableAnswer covers a logind that answers
// with a session the lookup cannot read, here one without LockedHint as logind
// before systemd 230 has it: another connection gets the same answer, so the
// connection stays, the problem is logged once and nothing is announced until
// the session changes.
func TestWatcher_KeepsTheLinkOnAnUnreadableAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var buf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		logind := newFakeLogind()
		logind.addSession("2", nil)
		delete(logind.objects[sessionPath("2")], "LockedHint")
		logind.activate("2")
		w, err := watch(t.Context(), logger, logind.connect, xServers{})
		if err != nil {
			t.Fatal(err)
		}

		// A caller that waits for a readable screen, as the session helper
		// does.
		for range 10 {
			if st := w.State(t.Context()); !unavailable(st, unopenable) {
				t.Errorf("State = %+v, want %q", st, unopenable)
			}
			if changed(w) {
				t.Error("a change is announced while logind gives the same answer")
			}
			time.Sleep(retryInterval)
		}
		select {
		case <-logind.bus().done():
			t.Error("the connection was given up")
		default:
		}
		var attempts int
		logind.configure(func(l *fakeLogind) { attempts = l.attempts })
		if attempts != 1 {
			t.Errorf("%d connections, want 1", attempts)
		}

		// The connection still follows the session.
		logind.set(sessionPath("2"), sessionInterface, "LockedHint", false)
		if !changed(w) {
			t.Error("a change of the session is not announced")
		}
		if st := w.State(t.Context()); st.SessionID != "2" || st.Unavailable != "" {
			t.Errorf("State = %+v, want session 2", st)
		}
		if err := w.Close(); err != nil {
			t.Error(err)
		}
		logs := buf.String()
		if n := strings.Count(logs, "level=WARN"); n != 1 {
			t.Errorf("%d warnings for one answer, want 1:\n%s", n, logs)
		}
		if n := strings.Count(logs, "level=INFO"); n != 0 {
			t.Errorf("%d lines about the connection, want none:\n%s", n, logs)
		}
	})
}

// TestWatcher_LogindHangs proves that a logind that takes calls and answers
// none holds nobody longer than answerTimeout.
func TestWatcher_LogindHangs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logind := newFakeLogind()
		w := watchFake(t, logind, xServers{})
		logind.configure(func(l *fakeLogind) { l.hang = true })

		// A caller that gives up first leaves the connection alone.
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		w.State(ctx)
		if changed(w) {
			t.Error("a caller that gave up ended the connection")
		}

		start := time.Now()
		if st := w.State(t.Context()); !unavailable(st, NoLogind) {
			t.Errorf("State = %+v, want no logind", st)
		}
		if took := time.Since(start); took != answerTimeout {
			t.Errorf("State took %v, want %v", took, answerTimeout)
		}
		time.Sleep(3 * answerTimeout)
		logind.configure(func(l *fakeLogind) { l.hang = false })
		changed(w)
		time.Sleep(answerTimeout + retryInterval)
		if !changed(w) {
			t.Error("the return of logind is not announced")
		}
		if st := w.State(t.Context()); !unavailable(st, noSession) {
			t.Errorf("State = %+v, want no session", st)
		}
	})
}

func TestWatch_FailsWithoutLogind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tests := map[string]func(*fakeLogind){
			"no bus":         func(l *fakeLogind) { l.refuse = errors.New("no such file or directory") },
			"no logind":      func(l *fakeLogind) { l.fail = dbus.Error{Name: "org.freedesktop.DBus.Error.NameHasNoOwner"} },
			"silent logind":  func(l *fakeLogind) { l.hang = true },
			"another answer": func(l *fakeLogind) { l.objects[seatPath]["ActiveSession"] = dbus.MakeVariant("2") },
		}
		for name, setup := range tests {
			logind := newFakeLogind()
			setup(logind)
			start := time.Now()
			w, err := watch(t.Context(), nil, logind.connect, xServers{})
			if err == nil {
				_ = w.Close()
				t.Errorf("%s: watch succeeded", name)
			}
			if took := time.Since(start); took > answerTimeout {
				t.Errorf("%s: watch took %v, want at most %v", name, took, answerTimeout)
			}
		}
	})
}

// TestWatch_SilentBus proves that the real connection gives up on a bus daemon
// that accepts and never speaks, once its context ends.
func TestWatch_SilentBus(t *testing.T) {
	dir, err := os.MkdirTemp("", "bus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "bus")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path="+socket)

	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if w, err := Watch(ctx, slog.New(slog.DiscardHandler)); err == nil {
		_ = w.Close()
		t.Error("Watch succeeded on a silent bus")
	}

	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path="+filepath.Join(dir, "missing"))
	if w, err := Watch(t.Context(), slog.New(slog.DiscardHandler)); err == nil {
		_ = w.Close()
		t.Error("Watch succeeded without a bus")
	}
}

func TestWatcher_EndsWithItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logind := newFakeLogind()
		ctx, cancel := context.WithCancel(t.Context())
		w, err := watch(ctx, slog.New(slog.DiscardHandler), logind.connect, xServers{})
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		synctest.Wait()
		select {
		case <-logind.bus().done():
		default:
			t.Error("the connection outlived the context")
		}
		if st := w.State(t.Context()); !unavailable(st, NoLogind) {
			t.Errorf("State after the end = %+v, want no logind", st)
		}
		for range 2 {
			if err := w.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		}
		if logind.attempts != 1 {
			t.Errorf("%d connections, want 1", logind.attempts)
		}
	})
}

// TestWatcher_Logs proves that a problem is logged once for as long as it
// lasts, again when it comes back or meets another session, and that no line
// holds the cookie.
func TestWatcher_Logs(t *testing.T) {
	// watchLogged returns a Watcher whose log is complete once it is closed.
	watchLogged := func(t *testing.T, logind *fakeLogind, host *fakeHost) (*Watcher, *bytes.Buffer) {
		t.Helper()
		var buf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		w, err := watch(t.Context(), logger, logind.connect, host.servers())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = w.Close() })
		return w, &buf
	}
	warnings := func(logs string) []string {
		var lines []string
		for line := range strings.Lines(logs) {
			if strings.Contains(line, "level=WARN") {
				lines = append(lines, line)
			}
		}
		return lines
	}

	t.Run("as long as it lasts", func(t *testing.T) {
		logind, host := newFakeLogind(), newFakeHost(t)
		logind.addSession("2", map[string]any{"Type": "x11", "Display": ":0"})
		logind.activate("2")
		w, buf := watchLogged(t, logind, host)
		for range 3 {
			w.State(t.Context())
		}
		if n := strings.Count(buf.String(), "level=WARN"); n != 1 {
			t.Errorf("%d warnings for one problem, want 1:\n%s", n, buf.String())
		}

		// The server comes up, first with a file of somebody else.
		cookie := []byte("0123456789abcdef")
		file := host.authority("a", 1001, cookie)
		host.run(fakeXServer{socket: "X0", uid: 1000, args: []string{"-auth", file}})
		if st := w.State(t.Context()); st.Unavailable != "" || st.XCookie != nil {
			t.Errorf("State = %+v, want a display without a cookie", st)
		}
		host.owners["a"] = 1000
		if st := w.State(t.Context()); !bytes.Equal(st.XCookie, cookie) {
			t.Errorf("State = %+v, want the cookie", st)
		}
		if err := w.Close(); err != nil {
			t.Error(err)
		}
		logs := buf.String()
		if n := strings.Count(logs, "level=WARN"); n != 2 {
			t.Errorf("%d warnings for two problems, want 2:\n%s", n, logs)
		}
		for _, secret := range []string{string(cookie), hex.EncodeToString(cookie), fmt.Sprintf("%v", cookie)} {
			if strings.Contains(logs, secret) {
				t.Errorf("the log holds the cookie:\n%s", logs)
			}
		}
	})

	// bob signs in after alice, with a moment without an active session
	// between them, and his X server is missing as well.
	t.Run("in another session", func(t *testing.T) {
		logind, host := newFakeLogind(), newFakeHost(t)
		logind.addSession("2", map[string]any{"Type": "x11"})
		logind.addSession("3", map[string]any{"Type": "x11", "Name": "bob"})
		w, buf := watchLogged(t, logind, host)
		for _, id := range []string{"2", "", "3"} {
			logind.activate(id)
			want := unopenable
			if id == "" {
				want = noSession
			}
			for range 2 {
				if st := w.State(t.Context()); st.Unavailable != want {
					t.Errorf("session %q: State = %+v, want %q", id, st, want)
				}
			}
		}
		if err := w.Close(); err != nil {
			t.Error(err)
		}
		lines := warnings(buf.String())
		if len(lines) != 2 || !strings.Contains(lines[0], "session=2 user=alice") || !strings.Contains(lines[1], "session=3 user=bob") {
			t.Errorf("warnings %q, want one of session 2 and one of session 3:\n%s", lines, buf.String())
		}
	})

	// The X server goes away twice, and the screen is readable between.
	t.Run("again", func(t *testing.T) {
		logind, host := newFakeLogind(), newFakeHost(t)
		host.run(fakeXServer{socket: "X0", uid: 1000, args: []string{"-auth", host.authority("a", 1000, cookieOf('a'))}})
		logind.addSession("2", map[string]any{"Type": "x11", "Display": ":0"})
		logind.activate("2")
		w, buf := watchLogged(t, logind, host)
		server := host.peers["X0"]
		for range 2 {
			if st := w.State(t.Context()); st.Unavailable != "" {
				t.Errorf("State = %+v, want it readable", st)
			}
			delete(host.peers, "X0")
			for range 2 {
				if st := w.State(t.Context()); st.Unavailable != fmt.Sprintf(refusedFormat, 0) {
					t.Errorf("State = %+v, want a refusing X server", st)
				}
			}
			host.peers["X0"] = server
		}
		if err := w.Close(); err != nil {
			t.Error(err)
		}
		if lines := warnings(buf.String()); len(lines) != 2 {
			t.Errorf("%d warnings for a problem that came back once, want 2:\n%s", len(lines), buf.String())
		}
	})
}
