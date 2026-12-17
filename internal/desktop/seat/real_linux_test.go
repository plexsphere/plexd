//go:build linux

package seat

import (
	"bufio"
	"bytes"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/prop"

	"github.com/plexsphere/plexd/internal/desktop/frame"
)

// objectRef is a D-Bus (so) or (uo), as logind refers to a session or a user.
type objectRef[T any] struct {
	ID   T
	Path dbus.ObjectPath
}

// startBusDaemon runs a dbus-daemon on address until the test ends, or until
// the returned function is called.
func startBusDaemon(t *testing.T, address string) (stop func()) {
	t.Helper()
	cmd := exec.Command("dbus-daemon", "--session", "--nofork", "--nopidfile", "--print-address", "--address="+address)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start dbus-daemon: %v", err)
	}
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}
	t.Cleanup(stop)
	if _, err := bufio.NewReader(stdout).ReadString('\n'); err != nil {
		t.Fatalf("dbus-daemon printed no address: %v", err)
	}
	return stop
}

// exportedLogind is a logind with one seat, one user and two sessions on a
// real bus.
type exportedLogind struct {
	conn     *dbus.Conn
	seat     *prop.Properties
	sessions map[string]*prop.Properties
}

func exportLogind(t *testing.T, address string) *exportedLogind {
	t.Helper()
	conn, err := dbus.Connect(address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	export := func(path dbus.ObjectPath, iface string, values map[string]any) *prop.Properties {
		props := map[string]*prop.Prop{}
		for name, value := range values {
			props[name] = &prop.Prop{Value: value, Emit: prop.EmitTrue}
		}
		p, err := prop.Export(conn, path, prop.Map{iface: props})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	uid := uint32(os.Getuid())
	export(userPath, userInterface, map[string]any{"GID": uint32(os.Getgid()), "RuntimePath": "/run/user/1000"})
	l := &exportedLogind{conn: conn, sessions: map[string]*prop.Properties{}}
	l.seat = export(seatPath, seatInterface, map[string]any{"ActiveSession": objectRef[string]{"", "/"}})
	for id, kind := range map[string]string{"2": "wayland", "3": "x11"} {
		l.sessions[id] = export(sessionPath(id), sessionInterface, map[string]any{
			"Id": id, "User": objectRef[uint32]{uid, userPath}, "Name": "alice", "Type": kind,
			"Class": "user", "State": "active", "Desktop": "ubuntu:GNOME", "Display": "",
			"Scope": "session-" + id + ".scope", "VTNr": uint32(2), "LockedHint": false, "IdleHint": false,
		})
	}
	l.own(t)
	return l
}

func (l *exportedLogind) own(t *testing.T) {
	t.Helper()
	if reply, err := l.conn.RequestName(logindBusName, dbus.NameFlagDoNotQueue); err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("RequestName = %v, %v", reply, err)
	}
}

func (l *exportedLogind) activate(id string) {
	l.seat.SetMust(seatInterface, "ActiveSession", objectRef[string]{id, sessionPath(id)})
}

// TestWatcher_Real follows a logind on a private bus, through godbus, a real
// dbus-daemon and, for the X session, a process with a socket and a command
// line. Each change has to be announced from what arrives on the bus, before
// State is asked again. It needs the program dbus-daemon and no privilege.
func TestWatcher_Real(t *testing.T) {
	if os.Getenv("PLEXD_TEST_REAL_DESKTOP") != "1" {
		t.Skip("set PLEXD_TEST_REAL_DESKTOP=1 to run against a real dbus-daemon")
	}
	dir, err := os.MkdirTemp("", "bus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	address := "unix:path=" + filepath.Join(dir, "bus")
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", address)
	stopDaemon := startBusDaemon(t, address)
	logind := exportLogind(t, address)

	servers := newXServers()
	authority := writeAuthority(t, "7", cookieOf('a'))
	servers.sockets = startXServerChild(t, 7, ":7", "-auth", authority, "vt2")
	w, err := watch(t.Context(), slog.New(slog.DiscardHandler), connectSystemBus, servers)
	if err != nil {
		t.Fatalf("watch: %v", err)
	}
	t.Cleanup(func() {
		if err := w.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	// await waits until State satisfies ok, looking again after each change
	// only.
	await := func(what string, ok func(State) bool) {
		t.Helper()
		deadline := time.After(20 * time.Second)
		for {
			st := w.State(t.Context())
			if ok(st) {
				return
			}
			select {
			case <-w.Changed():
			case <-deadline:
				t.Fatalf("%s: State = %+v", what, st)
			}
		}
	}
	// settle takes the announcements of what came before. The announcement
	// of a change can come after the State that already showed it, so it
	// waits until none came for a while.
	const settleTime = 200 * time.Millisecond
	settle := func() {
		for {
			select {
			case <-w.Changed():
			case <-time.After(settleTime):
				return
			}
		}
	}
	// announced makes a change that the Watcher is to announce from what
	// arrives on the bus alone, before anybody asks State again.
	announced := func(what string, change func()) {
		t.Helper()
		settle()
		change()
		select {
		case <-w.Changed():
		case <-time.After(5 * time.Second):
			t.Errorf("%s is not announced", what)
		}
	}
	// quiet makes a change that nobody is to hear of.
	quiet := func(what string, change func()) {
		t.Helper()
		settle()
		change()
		select {
		case <-w.Changed():
			t.Errorf("%s is announced", what)
		case <-time.After(settleTime):
		}
	}

	await("no session", func(st State) bool { return unavailable(st, noSession) })
	announced("a new active session", func() { logind.activate("2") })
	await("GNOME session", func(st State) bool {
		return st.Unavailable == "" && st.SessionID == "2" && st.Display == frame.DisplayWayland &&
			st.UID == uint32(os.Getuid()) && st.GID == uint32(os.Getgid()) &&
			st.Desktop == "ubuntu:GNOME" && st.RuntimeDir == "/run/user/1000"
	})
	quiet("an idle session", func() {
		logind.sessions["2"].SetMust(sessionInterface, "IdleHint", true)
	})
	announced("a locked session", func() {
		logind.sessions["2"].SetMust(sessionInterface, "LockedHint", true)
	})
	await("locked session", func(st State) bool { return st.Locked && st.Unavailable == lockedScreen })
	announced("another session type", func() {
		logind.sessions["2"].SetMust(sessionInterface, "Type", "tty")
	})
	await("text console", func(st State) bool { return st.SessionID == "2" && st.Unavailable == textConsole })

	announced("another active session", func() { logind.activate("3") })
	await("X session", func(st State) bool {
		return st.Unavailable == "" && st.SessionID == "3" && st.Display == frame.DisplayX11 &&
			st.XDisplay == 7 && bytes.Equal(st.XCookie, cookieOf('a'))
	})
	quiet("a change of the session that was left", func() {
		logind.sessions["2"].SetMust(sessionInterface, "LockedHint", false)
	})

	// logind restarts.
	announced("a logind that stopped", func() {
		if _, err := logind.conn.ReleaseName(logindBusName); err != nil {
			t.Fatal(err)
		}
	})
	await("logind gone", func(st State) bool { return unavailable(st, NoLogind) })
	announced("a logind that came back", func() { logind.own(t) })
	await("logind back", func(st State) bool { return st.SessionID == "3" })

	// The bus daemon restarts, and logind with it.
	announced("the end of the bus", stopDaemon)
	await("bus gone", func(st State) bool { return unavailable(st, NoLogind) })
	if err := os.Remove(filepath.Join(dir, "bus")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	announced("a bus that came back", func() {
		startBusDaemon(t, address)
		exportLogind(t, address).activate("2")
	})
	await("bus back", func(st State) bool { return st.SessionID == "2" && st.Unavailable == "" })
}
