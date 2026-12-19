//go:build linux

package newdesktop

import (
	"bufio"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/plexsphere/plexd/internal/desktop/frame"
)

// startSessionBus starts a dbus-daemon of its own with its socket in dir and
// returns its address and its process. It skips the test where no dbus-daemon
// is installed.
func startSessionBus(t *testing.T, dir string) (string, *os.Process) {
	t.Helper()
	path, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("dbus-daemon is not installed")
	}
	daemon := exec.Command(path, "--session", "--nofork", "--print-address=1", "--address=unix:path="+filepath.Join(dir, "bus"))
	daemon.Stderr = os.Stderr
	stdout, err := daemon.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = daemon.Process.Kill()
		_ = daemon.Wait()
	})
	address, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(address), daemon.Process
}

// connectSessionBus connects the test to the bus at address.
func connectSessionBus(t *testing.T, address string) *dbus.Conn {
	t.Helper()
	bus, err := dbus.Connect(address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bus.Close() })
	return bus
}

func requestName(t *testing.T, bus *dbus.Conn, name string) {
	t.Helper()
	if reply, err := bus.RequestName(name, dbus.NameFlagDoNotQueue); err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("RequestName(%s) = %v, %v", name, reply, err)
	}
}

// gnomeFixture is a Node with a session bus of its own and the stand-in for
// gnome-shell.
type gnomeFixture struct {
	standIns *standIns
	address  string
	// daemon is the dbus-daemon of the session bus.
	daemon     *os.Process
	runtimeDir string
	opt        options
}

// newGNOMEFixture makes the fixture. shell is what the stand-in does, and with
// bus false the agent has no DBUS_SESSION_BUS_ADDRESS.
func newGNOMEFixture(t *testing.T, shell string, bus bool) *gnomeFixture {
	t.Helper()
	s := newStandIns(t)
	address, daemon := startSessionBus(t, s.home)
	f := &gnomeFixture{standIns: s, address: address, daemon: daemon, runtimeDir: t.TempDir()}
	vars := []string{"XDG_RUNTIME_DIR=" + f.runtimeDir, shellEnv + "=" + shell, "XDG_CURRENT_DESKTOP=agent"}
	if bus {
		vars = append(vars, "DBUS_SESSION_BUS_ADDRESS="+f.address)
	}
	f.opt = testOptions(t, s.environ(vars...), map[string]string{"gnome-shell": s.path(standInShell)})
	return f
}

// GNOME Shell starts headless on the user's session bus, and the desktop ends
// with it.
func TestStartGNOME(t *testing.T) {
	f := newGNOMEFixture(t, "own", true)
	d, err := start(t.Context(), "gnome", slog.New(slog.DiscardHandler), f.opt)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if setup := d.Setup(); !reflect.DeepEqual(setup, frame.SetupMessage{Display: frame.DisplayWayland, Desktop: "GNOME"}) {
		t.Errorf("Setup = %+v, want GNOME on Wayland", setup)
	}
	shell := f.standIns.await(t, standInShell)
	if want := []string{"--headless", "--wayland", "--virtual-monitor", "1920x1080"}; !slices.Equal(shell.Args, want) {
		t.Errorf("GNOME Shell runs with %q, want %q", shell.Args, want)
	}
	wantEnv := map[string]string{
		"XDG_SESSION_TYPE":         "wayland",
		"XDG_CURRENT_DESKTOP":      "GNOME",
		"XDG_SESSION_DESKTOP":      "gnome",
		"DBUS_SESSION_BUS_ADDRESS": f.address,
	}
	if !reflect.DeepEqual(shell.Env, wantEnv) {
		t.Errorf("GNOME Shell has the environment %v, want %v", shell.Env, wantEnv)
	}
	if shell.Stdin != os.DevNull {
		t.Errorf("GNOME Shell reads %s, want %s", shell.Stdin, os.DevNull)
	}
	if pid := d.procs[0].cmd.Process.Pid; pid != shell.PID {
		t.Errorf("the desktop started the process %d, and GNOME Shell is %d: the shell did not exec it", pid, shell.PID)
	}
	if entries, err := os.ReadDir(f.runtimeDir); err != nil || len(entries) != 0 {
		t.Errorf("the runtime directory holds %v, %v; want nothing", entries, err)
	}

	if err := d.procs[0].cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	// SIGINT is no signal the stand-in waits for, so it is killed by it.
	expectDone(t, d, "GNOME Shell ended (signal SIGINT)")
	if err := d.Close(); err != nil {
		t.Errorf("Close = %v", err)
	}
	f.standIns.expectGone(t, standInShell)
}

// A GNOME Shell that ends with a status says so.
func TestStartGNOME_EndsWithAStatus(t *testing.T) {
	f := newGNOMEFixture(t, "own", true)
	d, err := start(t.Context(), "gnome", slog.New(slog.DiscardHandler), f.opt)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	f.standIns.await(t, standInShell)
	if err := d.Close(); err != nil {
		t.Errorf("Close = %v", err)
	}
	// The stand-in ends with status 1 on SIGTERM, as a second GNOME Shell of
	// a user does on its own.
	expectDone(t, d, "GNOME Shell ended (status 1)")
}

func TestStartGNOME_Guards(t *testing.T) {
	alreadyRuns := `user "alice" already runs GNOME Shell, which runs once per user`
	for _, tc := range []struct {
		name  string
		shell string
		// bus is whether the agent has a session bus.
		bus bool
		// owned is a name the test owns before the start.
		owned string
		// foreign makes the test take the name of ScreenCast once the
		// stand-in owns the one of RemoteDesktop.
		foreign bool
		// shellWait replaces the bound of the wait for GNOME Shell.
		shellWait time.Duration
		detail    string
		// started is set when GNOME Shell ran far enough to write its
		// record, and notStarted when it may not have been started at all.
		// A shell that is killed in time can be either.
		started, notStarted bool
	}{
		{name: "without a session bus", shell: "own", bus: false,
			detail: `user "alice" has no session bus`, notStarted: true},
		{name: "org.gnome.Shell has an owner", shell: "own", bus: true, owned: shellName,
			detail: alreadyRuns, notStarted: true},
		{name: "org.gnome.Mutter.ScreenCast has an owner", shell: "own", bus: true, owned: screenCastName,
			detail: alreadyRuns, notStarted: true},
		{name: "org.gnome.Mutter.RemoteDesktop has an owner", shell: "own", bus: true, owned: remoteDesktopName,
			detail: alreadyRuns, notStarted: true},
		{name: "another process owns a name of Mutter afterwards", shell: "half", bus: true, foreign: true,
			detail: `another GNOME Shell of user "alice" owns the session bus`, started: true},
		{name: "GNOME Shell ends first", shell: "exit", bus: true,
			detail: "GNOME Shell ended before it offered its screen (status 1)", started: true},
		{name: "GNOME Shell does not offer its screen in time", shell: "silent", bus: true, shellWait: 2 * time.Second,
			detail: "GNOME Shell did not offer its screen in time"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGNOMEFixture(t, tc.shell, tc.bus)
			if tc.shellWait != 0 {
				f.opt.shellWait = tc.shellWait
			}
			test := connectSessionBus(t, f.address)
			if tc.owned != "" {
				requestName(t, test, tc.owned)
			}

			type result struct {
				d   *Desktop
				err error
			}
			started := make(chan result, 1)
			go func() {
				d, err := start(t.Context(), "gnome", slog.New(slog.DiscardHandler), f.opt)
				started <- result{d, err}
			}()
			if tc.foreign {
				// The stand-in records itself once it owns its name.
				f.standIns.await(t, standInShell)
				requestName(t, test, screenCastName)
			}
			var r result
			select {
			case r = <-started:
			case <-time.After(2 * time.Minute):
				t.Fatal("the start did not return")
			}
			if r.d != nil {
				_ = r.d.Close()
				t.Fatal("a desktop started")
			}
			expectDecline(t, r.err, tc.detail)

			if tc.started {
				f.standIns.await(t, standInShell)
			}
			if _, ok := f.standIns.recorded(t, standInShell); ok && tc.notStarted {
				t.Error("GNOME Shell was started")
			}
			// A shell that was started is killed and reaped before the
			// refusal.
			f.standIns.expectGone(t, standInShell)
		})
	}
}

// GNOME Shell's whole start has one bound, shellWait: the time the session bus
// takes to answer before the shell starts counts against the wait for its
// screen, so that a start takes at most what plexd's open of a new desktop
// counts on.
func TestStartGNOME_OneBoundForTheWholeStart(t *testing.T) {
	const wait = 4 * time.Second
	f := newGNOMEFixture(t, "silent", true)
	f.opt.shellWait = wait
	// The bus answers the connection and the checks of the owners after half
	// the bound, and the shell never offers its screen.
	if err := f.daemon.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	resume := time.AfterFunc(wait/2, func() { _ = f.daemon.Signal(syscall.SIGCONT) })
	t.Cleanup(func() {
		resume.Stop()
		_ = f.daemon.Signal(syscall.SIGCONT)
	})

	began := time.Now()
	d, err := start(t.Context(), "gnome", slog.New(slog.DiscardHandler), f.opt)
	took := time.Since(began)
	if d != nil {
		_ = d.Close()
		t.Fatal("a desktop started")
	}
	expectDecline(t, err, "GNOME Shell did not offer its screen in time")
	// Two bounds one after the other would end the start after one and a
	// half.
	if took >= wait+wait/4 {
		t.Errorf("the start declined after %v, want within about the bound of %v", took, wait)
	}
	f.standIns.await(t, standInShell)
	f.standIns.expectGone(t, standInShell)
}
