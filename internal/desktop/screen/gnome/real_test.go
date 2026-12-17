//go:build linux

package gnome

import (
	"bufio"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/frame"
	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// TestGNOME_Real runs the scenarios on a dbus-daemon, which checks the match
// rules, the senders and the passing of descriptors that the bus of the other
// tests only imitates, and then puts input on a running GNOME Shell. It needs
// dbus-daemon, the session of a GNOME Shell, gjs with GTK 4, and no privilege.
func TestGNOME_Real(t *testing.T) {
	if os.Getenv("PLEXD_TEST_REAL_DESKTOP") == "" {
		t.Skip("set PLEXD_TEST_REAL_DESKTOP=1 in a GNOME Shell session to run against a dbus-daemon and that shell")
	}
	for _, name := range slices.Sorted(maps.Keys(scenarios)) {
		t.Run(name, func(t *testing.T) { scenarios[name](t, startDaemon(t)) })
	}
	t.Run("ShellInputRightAfterOpen", shellInputRightAfterOpen)
}

// startDaemon starts a dbus-daemon that ends with the test, and returns its
// address.
func startDaemon(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "plexd-bus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	cmd := exec.Command("dbus-daemon", "--session", "--nofork", "--nopidfile", "--nosyslog",
		"--print-address=1", "--address=unix:path="+filepath.Join(dir, "bus"))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start dbus-daemon: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	address, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("read the address of dbus-daemon: %v", err)
	}
	return strings.TrimSpace(address)
}

// shellWindow is a GTK 4 window for gjs that fills the screen below GNOME
// Shell's top bar in magenta and prints what reaches it: ready with its size
// once it is drawn at that size, a line for each button and each key.
const shellWindow = `
import Gdk from 'gi://Gdk?version=4.0';
import Gio from 'gi://Gio';
import Gtk from 'gi://Gtk?version=4.0';

const app = new Gtk.Application({
    application_id: 'com.plexsphere.test.ShellInput',
    flags: Gio.ApplicationFlags.NON_UNIQUE,
});
app.connect('activate', () => {
    const area = new Gtk.DrawingArea();
    area.set_draw_func((_area, cr) => {
        cr.setSourceRGB(1, 0, 1);
        cr.paint();
        cr.$dispose();
    });
    const window = new Gtk.ApplicationWindow({application: app, child: area, decorated: false});
    const clicks = new Gtk.GestureClick({button: 0, propagation_phase: Gtk.PropagationPhase.CAPTURE});
    clicks.connect('pressed', (gesture, _presses, x, y) =>
        print(` + "`" + `button ${gesture.get_current_button()} ${Math.round(x)} ${Math.round(y)}` + "`" + `));
    window.add_controller(clicks);
    const keys = new Gtk.EventControllerKey({propagation_phase: Gtk.PropagationPhase.CAPTURE});
    keys.connect('key-pressed', (_controller, keyval) => {
        print(` + "`" + `key ${Gdk.keyval_name(keyval)}` + "`" + `);
        return false;
    });
    window.add_controller(keys);
    // A frame drawn after the compositor maximized the window has its size.
    let ready = false;
    window.connect('realize', () => {
        window.get_frame_clock().connect('after-paint', () => {
            if (ready || !window.maximized)
                return;
            ready = true;
            print(` + "`" + `ready ${window.get_width()} ${window.get_height()}` + "`" + `);
        });
    });
    window.maximize();
    window.present();
});
app.run([]);
`

// shellInputRightAfterOpen puts input on a GNOME Shell right after the screen
// opened and expects all of it at a window. A headless GNOME Shell, as the
// suite runs, has no mouse and no keyboard of its own, and its pointer starts
// in the hot corner: what Mutter makes of the first events of a session shows
// here. It needs the session bus of the shell in DBUS_SESSION_BUS_ADDRESS,
// its PipeWire and Wayland sockets in XDG_RUNTIME_DIR, and gjs with GTK 4.
func shellInputRightAfterOpen(t *testing.T) {
	address := os.Getenv("DBUS_SESSION_BUS_ADDRESS")
	if address == "" {
		t.Fatal("DBUS_SESSION_BUS_ADDRESS is not set: run this test with the session bus of the GNOME Shell to drive")
	}
	bus, err := dbus.Connect(address, dbus.WithContext(t.Context()))
	if err != nil {
		t.Fatalf("session bus %s: %v", address, err)
	}
	t.Cleanup(func() { _ = bus.Close() })
	shell := bus.Object("org.gnome.Shell", "/org/gnome/Shell")
	overview := func() bool {
		t.Helper()
		active, err := shell.GetProperty("org.gnome.Shell.OverviewActive")
		if err != nil {
			t.Fatalf("GNOME Shell does not answer on the session bus: %v", err)
		}
		return active.Value() == true
	}
	// GNOME Shell opens its overview when it has started, and a window would
	// open in there. Closing it sets the scene; it is not input.
	if overview() {
		if err := shell.SetProperty("org.gnome.Shell.OverviewActive", dbus.MakeVariant(false)); err != nil {
			t.Fatalf("close the overview: %v", err)
		}
		eventually(t, "closed overview", func() bool { return !overview() })
	}

	script := filepath.Join(t.TempDir(), "window.js")
	if err := os.WriteFile(script, []byte(shellWindow), 0o600); err != nil {
		t.Fatal(err)
	}
	window := exec.Command("gjs", "-m", script)
	window.Env = append(os.Environ(), "GDK_BACKEND=wayland", "GSK_RENDERER=cairo", "GTK_A11Y=none")
	if os.Getenv("WAYLAND_DISPLAY") == "" {
		window.Env = append(window.Env, "WAYLAND_DISPLAY=wayland-0")
	}
	window.Stderr = t.Output()
	stdout, err := window.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := window.Start(); err != nil {
		t.Fatalf("start the window with gjs: %v", err)
	}
	lines := make(chan string, 16)
	go func() {
		defer close(lines)
		for scanner := bufio.NewScanner(stdout); scanner.Scan(); {
			lines <- scanner.Text()
		}
	}()
	t.Cleanup(func() {
		_ = window.Process.Kill()
		_ = window.Wait()
		for range lines {
		}
	})
	next := func(what string) string {
		t.Helper()
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatalf("the window ended before %s", what)
			}
			t.Logf("the window: %s", line)
			return line
		case <-time.After(testTimeout):
			t.Fatalf("the window printed no %s within %s", what, testTimeout)
			return ""
		}
	}
	var width, height int
	if _, err := fmt.Sscanf(next("ready"), "ready %d %d", &width, &height); err != nil {
		t.Fatalf("the window is not ready: %v", err)
	}

	const x, y = 0.25, 0.5
	logger := slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelDebug}))
	open := func() screen.Backend {
		t.Helper()
		s, err := Connect(t.Context(), frame.SetupMessage{Desktop: "GNOME"}, address, nil, logger)
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		t.Cleanup(func() { _ = s.Close() })
		if err := s.Open(t.Context()); err != nil {
			t.Fatalf("Open: %v", err)
		}
		return s
	}
	// A window that GNOME Shell has just put on the screen takes no pointer
	// for a frame or two, and a click goes to what was there before, with
	// animations and without. So the window has to be on the screen before
	// the screen opens, which a recording of its own shows. It ends before
	// the one that gets the input starts, and takes its pointer and keyboard
	// along. The cursor is drawn into the picture and may hide one of the two
	// places, never both.
	scene := open()
	var img screen.Image
	magenta := func(x, y float64) bool {
		p := img.Pix[int(y*float64(img.Height))*img.Stride+int(x*float64(img.Width))*4:]
		return p[0] == 0xff && p[1] == 0 && p[2] == 0xff
	}
	for shown := false; !shown; {
		if err := scene.Grab(&img); err == nil {
			shown = magenta(x, y) || magenta(1-x, y)
		}
		if !shown {
			select {
			case <-scene.Changed():
			case <-time.After(testTimeout):
				t.Fatalf("the window is not on the screen within %s", testTimeout)
			}
		}
	}
	if err := scene.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s := open()
	keyQ, _ := desktop.EvdevKey("KeyQ")
	keyW, _ := desktop.EvdevKey("KeyW")
	for _, err := range []error{
		s.PointerMove(x, y),
		s.PointerButton(0, true), s.PointerButton(0, false),
		s.Key(keyQ, true), s.Key(keyQ, false),
		s.Key(keyW, true), s.Key(keyW, false),
	} {
		if err != nil {
			t.Fatalf("input: %v", err)
		}
	}

	// The window spans the width of the screen, so the click lands a quarter
	// of the way across it.
	var button, at, below int
	if _, err := fmt.Sscanf(next("button"), "button %d %d %d", &button, &at, &below); err != nil || button != 1 {
		t.Fatalf("the window got no click of the left button: %v", err)
	}
	if want := x * float64(width); math.Abs(float64(at)-want) > 1 {
		t.Errorf("the click is at %d in the window, want %.0f", at, want)
	}
	for _, want := range []string{"key q", "key w"} {
		if got := next(want); got != want {
			t.Errorf("the window got %q, want %q", got, want)
		}
	}
	if overview() {
		t.Error("the overview opened")
	}
}
