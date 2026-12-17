//go:build linux

package gnome

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"math"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/frame"
	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// fixture is a backend between a fake Mutter and a fake PipeWire.
type fixture struct {
	t      *testing.T
	bus    string
	mutter *fakeMutter
	pipe   *fakePipeWire
	opt    options
}

// newFixture starts a compositor on bus. The waits that a test sits out are
// short, the others are the real ones.
func newFixture(t *testing.T, bus string) *fixture {
	t.Helper()
	pipe := &fakePipeWire{width: 1280, height: 720}
	opt := defaultOptions()
	opt.openPicture = pipe.open
	opt.socket = "/run/user/1000/pipewire-0"
	opt.closedGrace = 50 * time.Millisecond
	opt.settle = 200 * time.Millisecond
	opt.firstPicture = testTimeout
	return &fixture{t: t, bus: bus, mutter: newFakeMutter(t, bus).own(), pipe: pipe, opt: opt}
}

func (f *fixture) connect() *backend {
	f.t.Helper()
	b, err := connect(f.t.Context(), frame.SetupMessage{Desktop: "GNOME"}, f.bus, nil, discard(), f.opt)
	if err != nil {
		f.t.Fatalf("connect: %v", err)
	}
	f.t.Cleanup(func() { _ = b.Close() })
	return b
}

// open returns an open backend whose first change is taken.
func (f *fixture) open() *backend {
	f.t.Helper()
	b := f.connect()
	if err := b.Open(f.t.Context()); err != nil {
		f.t.Fatalf("Open: %v", err)
	}
	await(f.t, "the first picture", b.Changed())
	return b
}

func discard() *slog.Logger { return slog.New(slog.DiscardHandler) }

func await[T any](t *testing.T, what string, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(testTimeout):
		t.Fatalf("no %s within %s", what, testTimeout)
		panic("unreachable")
	}
}

// wantDecline checks that err is the contract's refusal of a screen that cannot
// be read, with this sentence.
func wantDecline(t *testing.T, err error, detail string) {
	t.Helper()
	var declined *desktop.DeclineError
	if !errors.As(err, &declined) {
		t.Fatalf("error = %v, want a *desktop.DeclineError", err)
	}
	if declined.Reason != api.DesktopDeclineScreenUnavailable || declined.Detail != detail {
		t.Errorf("declined = %q, %q, want %q, %q", declined.Reason, declined.Detail, api.DesktopDeclineScreenUnavailable, detail)
	}
}

// scenarios are the tests that run against the bus of the test process and,
// in TestGNOME_Real, against a dbus-daemon.
var scenarios = map[string]func(t *testing.T, bus string){
	"OpensInOrder":            opensInOrder,
	"ClosedByLock":            closedByLock,
	"ClosedByStopButton":      closedByStopButton,
	"LockedWhileOpening":      lockedWhileOpening,
	"InhibitedCast":           inhibitedCast,
	"ShellStartsLate":         shellStartsLate,
	"ShellEnds":               shellEnds,
	"XwaylandEnds":            xwaylandEnds,
	"WithoutClipboard":        withoutClipboard,
	"MonitorChanges":          monitorChanges,
	"MonitorGoneForAMoment":   monitorGoneForAMoment,
	"ClipboardFromScreen":     clipboardFromScreen,
	"ClipboardTakenOver":      clipboardTakenOver,
	"ClipboardEmptyAtAttach":  clipboardEmptyAtAttach,
	"ClipboardFromViewer":     clipboardFromViewer,
	"Input":                   input,
	"IgnoresForeignSignals":   ignoresForeignSignals,
	"StopsTheSessionAtTheEnd": stopsTheSessionAtTheEnd,
}

func TestGNOME_OpensInOrder(t *testing.T)            { opensInOrder(t, newTestBus(t)) }
func TestGNOME_ClosedByLock(t *testing.T)            { closedByLock(t, newTestBus(t)) }
func TestGNOME_ClosedByStopButton(t *testing.T)      { closedByStopButton(t, newTestBus(t)) }
func TestGNOME_LockedWhileOpening(t *testing.T)      { lockedWhileOpening(t, newTestBus(t)) }
func TestGNOME_InhibitedCast(t *testing.T)           { inhibitedCast(t, newTestBus(t)) }
func TestGNOME_ShellStartsLate(t *testing.T)         { shellStartsLate(t, newTestBus(t)) }
func TestGNOME_ShellEnds(t *testing.T)               { shellEnds(t, newTestBus(t)) }
func TestGNOME_XwaylandEnds(t *testing.T)            { xwaylandEnds(t, newTestBus(t)) }
func TestGNOME_WithoutClipboard(t *testing.T)        { withoutClipboard(t, newTestBus(t)) }
func TestGNOME_MonitorChanges(t *testing.T)          { monitorChanges(t, newTestBus(t)) }
func TestGNOME_MonitorGoneForAMoment(t *testing.T)   { monitorGoneForAMoment(t, newTestBus(t)) }
func TestGNOME_ClipboardFromScreen(t *testing.T)     { clipboardFromScreen(t, newTestBus(t)) }
func TestGNOME_ClipboardTakenOver(t *testing.T)      { clipboardTakenOver(t, newTestBus(t)) }
func TestGNOME_ClipboardEmptyAtAttach(t *testing.T)  { clipboardEmptyAtAttach(t, newTestBus(t)) }
func TestGNOME_ClipboardFromViewer(t *testing.T)     { clipboardFromViewer(t, newTestBus(t)) }
func TestGNOME_Input(t *testing.T)                   { input(t, newTestBus(t)) }
func TestGNOME_IgnoresForeignSignals(t *testing.T)   { ignoresForeignSignals(t, newTestBus(t)) }
func TestGNOME_StopsTheSessionAtTheEnd(t *testing.T) { stopsTheSessionAtTheEnd(t, newTestBus(t)) }

func opensInOrder(t *testing.T, bus string) {
	f := newFixture(t, bus)
	b := f.connect()
	if calls := f.mutter.seen(); len(calls) != 0 {
		t.Errorf("calls before Open: %q, want none", calls)
	}
	var img screen.Image
	if err := b.Grab(&img); err == nil {
		t.Error("Grab before Open returned a picture")
	}

	if err := b.Open(t.Context()); err != nil {
		t.Fatalf("Open: %v", err)
	}
	want := []string{
		"RemoteDesktop.CreateSession",
		"org.freedesktop.DBus.Properties.Get org.gnome.Mutter.RemoteDesktop.Session SessionId",
		`ScreenCast.CreateSession remote-desktop-session-id="the-session-id"`,
		"ScreenCast.Session.RecordMonitor  cursor-mode=@u 1",
		"RemoteDesktop.Session.Start",
		// Mutter makes the pointer and the keyboard before the viewer's
		// first event, which would be lost otherwise.
		"RemoteDesktop.Session.NotifyPointerMotionRelative 1 0",
		"RemoteDesktop.Session.NotifyPointerMotionRelative 0 1",
		"RemoteDesktop.Session.NotifyKeyboardKeycode 0 true",
		"RemoteDesktop.Session.EnableClipboard",
	}
	if calls := f.mutter.seen(); !slices.Equal(calls, want) {
		t.Errorf("calls = %q, want %q", calls, want)
	}
	pic := f.pipe.picture(t, 0)
	if pic.node != 100 || f.pipe.sockets[0] != f.opt.socket {
		t.Errorf("pictures come from node %d of %s, want 100 of %s", pic.node, f.pipe.sockets[0], f.opt.socket)
	}

	await(t, "the first picture", b.Changed())
	if err := b.Grab(&img); err != nil {
		t.Fatalf("Grab: %v", err)
	}
	if img.Width != 1280 || img.Height != 720 || img.Pix[0] != 100 {
		t.Errorf("picture = %dx%d of node %d, want 1280x720 of node 100", img.Width, img.Height, img.Pix[0])
	}
	select {
	case <-b.Changed():
		t.Error("a change without one on the screen")
	case <-time.After(50 * time.Millisecond):
	}
	pic.draw()
	await(t, "the next picture", b.Changed())
	select {
	case <-b.Done():
		t.Errorf("the backend ended: %v", b.Err())
	default:
	}
}

func closedByLock(t *testing.T, bus string) {
	f := newFixture(t, bus)
	b := f.open()
	f.mutter.lock()
	await(t, "the end of the capture", b.Done())
	if err := b.Err(); !errors.Is(err, screen.ErrCaptureClosed) {
		t.Errorf("Err = %v, want %v", err, screen.ErrCaptureClosed)
	}
	if err := b.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	// The next attach finds the lock itself.
	wantDecline(t, f.connect().Open(t.Context()), lockedDetail)
}

func closedByStopButton(t *testing.T, bus string) {
	f := newFixture(t, bus)
	b := f.open()
	f.mutter.seen()
	f.mutter.closeSession()
	await(t, "the end of the capture", b.Done())
	if err := b.Err(); !errors.Is(err, screen.ErrCaptureClosed) {
		t.Errorf("Err = %v, want %v", err, screen.ErrCaptureClosed)
	}
	// PipeWire may still deliver what the person stopped.
	var img screen.Image
	if err := b.Grab(&img); !errors.Is(err, screen.ErrCaptureClosed) {
		t.Errorf("Grab after the stop = %v, want %v", err, screen.ErrCaptureClosed)
	}
	if err := b.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if !f.pipe.picture(t, 0).isClosed() {
		t.Error("the PipeWire connection is still open")
	}
	if n := f.mutter.count("RemoteDesktop.Session.Stop"); n != 0 {
		t.Errorf("%d calls of Stop on a session that is closed, want none", n)
	}
	f.open()
}

func lockedWhileOpening(t *testing.T, bus string) {
	f := newFixture(t, bus)
	f.mutter.plant(func() { f.mutter.onCall["RecordMonitor"] = f.mutter.lock })
	wantDecline(t, f.connect().Open(t.Context()), lockedDetail)
}

// TestGNOME_StoppedWhileOpening proves that a session the person stopped right
// after its start is not reported as a locked screen.
func TestGNOME_StoppedWhileOpening(t *testing.T) {
	f := newFixture(t, newTestBus(t))
	f.pipe.opened = func(ctx context.Context) error {
		f.mutter.closeSession()
		<-ctx.Done()
		return ctx.Err()
	}
	if err := f.connect().Open(t.Context()); !errors.Is(err, screen.ErrCaptureClosed) {
		t.Errorf("Open = %v, want %v", err, screen.ErrCaptureClosed)
	}
}

func inhibitedCast(t *testing.T, bus string) {
	f := newFixture(t, bus)
	f.mutter.plant(func() { f.mutter.inhibitedCast = true })
	wantDecline(t, f.connect().Open(t.Context()), lockedDetail)
}

// TestGNOME_OpenFails covers the refusals that are no lock: they reach the log
// as they are and end at once.
func TestGNOME_OpenFails(t *testing.T) {
	for _, method := range []string{"CreateSession", "RecordMonitor", "Start"} {
		t.Run(method, func(t *testing.T) {
			f := newFixture(t, newTestBus(t))
			f.mutter.plant(func() { f.mutter.refuseCall[method] = "planted" })
			err := f.connect().Open(t.Context())
			var declined *desktop.DeclineError
			if err == nil || errors.As(err, &declined) || !strings.Contains(err.Error(), "planted") {
				t.Errorf("Open = %v, want the planted error", err)
			}
		})
	}
	t.Run("no node", func(t *testing.T) {
		f := newFixture(t, newTestBus(t))
		f.mutter.plant(func() { f.mutter.neverAnnounce = true })
		f.opt.callTimeout = 300 * time.Millisecond
		if err := f.connect().Open(t.Context()); err == nil || !strings.Contains(err.Error(), "no PipeWire node") {
			t.Errorf("Open = %v, want the missing node", err)
		}
	})
}

func TestGNOME_NoSharedMemoryBuffer(t *testing.T) {
	f := newFixture(t, newTestBus(t))
	f.pipe.opened = func(context.Context) error { return errNoSharedMemory }
	wantDecline(t, f.connect().Open(t.Context()), "GNOME delivered no picture in shared memory within 5 s")
	f.mutter.awaitCall("u1:ScreenCast.Stream.Stop")
}

// TestGNOME_OpensAStillScreen proves that a compositor that paints nothing
// after the start delays Open and does not end it.
func TestGNOME_OpensAStillScreen(t *testing.T) {
	f := newFixture(t, newTestBus(t))
	f.pipe.blank = true
	f.opt.firstPicture = 50 * time.Millisecond
	b := f.connect()
	if err := b.Open(t.Context()); err != nil {
		t.Fatalf("Open: %v", err)
	}
	await(t, "a change after Open", b.Changed())
	var img screen.Image
	img.Resize(1, 1)
	img.Pix[0] = 7
	if err := b.Grab(&img); err != nil {
		t.Fatalf("Grab: %v", err)
	}
	if img.Width != 1280 || img.Height != 720 || slices.Max(img.Pix) != 0 {
		t.Errorf("picture = %dx%d, want a black one of 1280x720", img.Width, img.Height)
	}
	f.pipe.picture(t, 0).draw()
	await(t, "the first picture", b.Changed())
	if err := b.Grab(&img); err != nil || img.Pix[0] != 100 {
		t.Errorf("Grab = %v, %d, want the picture of node 100", err, img.Pix[0])
	}
}

func TestGNOME_UnsupportedCompositor(t *testing.T) {
	for _, tc := range []struct{ desktop, want string }{
		{"KDE", "the Wayland compositor of this session (KDE) is not supported"},
		{"sway", "the Wayland compositor of this session (sway) is not supported"},
		{"", "the Wayland compositor of this session is not supported"},
	} {
		opt := defaultOptions()
		opt.shellWait = time.Hour
		_, err := connect(t.Context(), frame.SetupMessage{Desktop: tc.desktop}, newTestBus(t), nil, discard(), opt)
		wantDecline(t, err, tc.want)
	}
	// A shell that does not come is declined too, after its wait.
	opt := defaultOptions()
	opt.shellWait = 50 * time.Millisecond
	_, err := connect(t.Context(), frame.SetupMessage{Desktop: "ubuntu:GNOME"}, newTestBus(t), nil, discard(), opt)
	wantDecline(t, err, "the Wayland compositor of this session (ubuntu:GNOME) is not supported")
}

func TestIsGNOME(t *testing.T) {
	for desktopName, want := range map[string]bool{
		"GNOME": true, "gnome-classic": true, "ubuntu": true, "ubuntu:GNOME": true,
		"KDE": false, "sway": false, "": false,
	} {
		if got := isGNOME(desktopName); got != want {
			t.Errorf("isGNOME(%q) = %v, want %v", desktopName, got, want)
		}
	}
}

func shellStartsLate(t *testing.T, bus string) {
	mutter := newFakeMutter(t, bus)
	opt := defaultOptions()
	opt.shellWait = testTimeout
	opt.openPicture = (&fakePipeWire{width: 1280, height: 720}).open
	started := make(chan struct{})
	time.AfterFunc(100*time.Millisecond, func() {
		defer close(started)
		mutter.own()
	})
	b, err := connect(t.Context(), frame.SetupMessage{Desktop: "ubuntu"}, bus, nil, discard(), opt)
	<-started
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer b.Close()
	if err := b.Open(t.Context()); err != nil {
		t.Errorf("Open: %v", err)
	}
}

// TestConnect_Bus covers a session bus that is not there, one that does not
// answer, and one that ends while the compositor is awaited.
func TestConnect_Bus(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	t.Run("missing", func(t *testing.T) {
		b, err := Connect(t.Context(), frame.SetupMessage{}, "unix:path=/nonexistent/bus", nil, nil)
		if err == nil || b != nil {
			t.Errorf("Connect = %v, %v, want an error", b, err)
		}
	})
	t.Run("silent", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		if _, err := Connect(ctx, frame.SetupMessage{}, silentBus(t), nil, nil); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Connect = %v, want %v", err, context.DeadlineExceeded)
		}
	})
	t.Run("ends", func(t *testing.T) {
		bus := startTestBus(t)
		time.AfterFunc(50*time.Millisecond, bus.stop)
		if _, err := Connect(t.Context(), frame.SetupMessage{Desktop: "GNOME"}, bus.address, nil, nil); err == nil {
			t.Error("Connect returned no error")
		}
	})
}

func shellEnds(t *testing.T, bus string) {
	for name, end := range map[string]func(f *fixture){
		"a crash": func(f *fixture) { f.pipe.picture(t, 0).end() },
		// A shell that quits closes the session like the stop button does.
		"a logout": func(f *fixture) {
			f.mutter.closeSession()
			time.Sleep(20 * time.Millisecond)
		},
	} {
		f := newFixture(t, bus)
		// The end of the shell has to come during the wait.
		f.opt.closedGrace = time.Hour
		b := f.open()
		end(f)
		_ = f.mutter.conn.Close()
		await(t, "end of the backend after "+name, b.Done())
		wantDecline(t, b.Err(), shellGoneDetail)
		_ = b.Close()
	}
}

// xwaylandEnds ends Xwayland during a stream, as GNOME does some seconds after
// the last X11 program closed. The shell gives up its name for X11 then and
// runs on.
func xwaylandEnds(t *testing.T, bus string) {
	f := newFixture(t, bus)
	f.mutter.ownName(x11Name)
	b := f.open()
	f.mutter.releaseName(x11Name)
	// The bus sends the change of the owner before what the shell sends next.
	f.mutter.copyText("after Xwayland")
	select {
	case text := <-b.Copied():
		if text != "after Xwayland" {
			t.Errorf("copied %q", text)
		}
	case <-b.Done():
		t.Fatalf("the backend ended: %v", b.Err())
	case <-time.After(testTimeout):
		t.Fatalf("no copied text within %s", testTimeout)
	}
}

func TestGNOME_LostPipeWire(t *testing.T) {
	f := newFixture(t, newTestBus(t))
	b := f.open()
	f.pipe.picture(t, 0).end()
	await(t, "the end of the backend", b.Done())
	wantDecline(t, b.Err(), pictureLostDetail)
	var img screen.Image
	if err := b.Grab(&img); err == nil {
		t.Error("Grab returned a picture after the end")
	}
}

func TestGNOME_LostBus(t *testing.T) {
	bus := startTestBus(t)
	f := newFixture(t, bus.address)
	b := f.open()
	bus.stop()
	await(t, "the end of the backend", b.Done())
	wantDecline(t, b.Err(), busLostDetail)
	// The loop still releases what the viewer held, and then closes.
	if err := b.Key(30, false); err == nil {
		t.Error("Key returned no error without a bus")
	}
	if err := b.SetClipboard("text"); err == nil {
		t.Error("SetClipboard returned no error without a bus")
	}
	_ = b.Close()
}

func withoutClipboard(t *testing.T, bus string) {
	f := newFixture(t, bus)
	f.mutter.plant(func() { f.mutter.noClipboard = true })
	b := f.open()
	if err := b.SetClipboard("text"); err != nil {
		t.Errorf("SetClipboard: %v", err)
	}
	f.mutter.copyText("text of the screen")
	select {
	case text := <-b.Copied():
		t.Errorf("copied %q without a clipboard", text)
	case <-time.After(50 * time.Millisecond):
	}
	if n := f.mutter.count("RemoteDesktop.Session.SetSelection"); n != 0 {
		t.Errorf("%d calls of SetSelection, want none", n)
	}
}

func monitorChanges(t *testing.T, bus string) {
	f := newFixture(t, bus)
	b := f.open()
	f.mutter.seen()

	f.pipe.resize(1920, 1080)
	first := f.pipe.picture(t, 0)
	first.end()
	f.mutter.setMonitor(true)
	second := f.pipe.picture(t, 1)
	await(t, "a change after the monitor changed", b.Changed())

	var img screen.Image
	if err := b.Grab(&img); err != nil {
		t.Fatalf("Grab: %v", err)
	}
	if img.Width != 1920 || img.Height != 1080 || img.Pix[0] != byte(second.node) || second.node == first.node {
		t.Errorf("picture = %dx%d of node %d, want 1920x1080 of node %d", img.Width, img.Height, img.Pix[0], second.node)
	}
	// The pointer moves in the new recording.
	if err := b.PointerMove(0.5, 0.5); err != nil {
		t.Fatalf("PointerMove: %v", err)
	}
	f.mutter.awaitCall("RemoteDesktop.Session.NotifyPointerMotionAbsolute")
	f.mutter.awaitCall("u1:ScreenCast.Stream.Stop")
	eventually(t, "the end of the first PipeWire connection", first.isClosed)
	calls := slices.DeleteFunc(f.mutter.seen(), func(call string) bool { return call == "u1:ScreenCast.Stream.Stop" })
	want := []string{
		"ScreenCast.Session.RecordMonitor  cursor-mode=@u 1",
		"u2:ScreenCast.Stream.Start",
		"RemoteDesktop.Session.NotifyPointerMotionAbsolute /org/gnome/Mutter/ScreenCast/Stream/u2 960 540",
	}
	if !slices.Equal(calls, want) {
		t.Errorf("calls = %q, want %q", calls, want)
	}
	select {
	case <-b.Done():
		t.Errorf("the backend ended: %v", b.Err())
	default:
	}
}

func monitorGoneForAMoment(t *testing.T, bus string) {
	f := newFixture(t, bus)
	b := f.open()
	f.mutter.setMonitor(false)
	f.pipe.picture(t, 0).end()
	// Whoever asks for the picture now gets the next one.
	grabbed := make(chan error, 1)
	var img screen.Image
	go func() { grabbed <- b.Grab(&img) }()
	eventually(t, "attempt without a monitor", func() bool {
		return f.mutter.count("ScreenCast.Session.RecordMonitor") == 2
	})
	f.mutter.setMonitor(true)
	if err := await(t, "the picture of the monitor that came back", grabbed); err != nil {
		t.Fatalf("Grab: %v", err)
	}
	if second := f.pipe.picture(t, 1); img.Pix[0] != byte(second.node) {
		t.Errorf("picture of node %d, want %d", img.Pix[0], second.node)
	}
}

// TestGNOME_PictureGone covers a recording that has shown a picture and has
// none any more: one that ended, and one that runs on and changes its size.
// pipewire keeps the picture of a stream that ends until its Done is closed.
func TestGNOME_PictureGone(t *testing.T) {
	t.Run("at the end", func(t *testing.T) {
		f := newFixture(t, newTestBus(t))
		b := f.open()
		var img screen.Image
		if err := b.Grab(&img); err != nil {
			t.Fatalf("Grab: %v", err)
		}
		first := f.pipe.picture(t, 0)
		first.end()
		grabbed := make(chan error, 1)
		go func() { grabbed <- b.Grab(&img) }()
		// Grab waits for the next recording, and no black picture comes
		// in between.
		eventually(t, "a copy after the end", func() bool { return first.missed() > 0 })
		f.mutter.setMonitor(true)
		if err := await(t, "the picture of the next recording", grabbed); err != nil {
			t.Fatalf("Grab: %v", err)
		}
		if second := f.pipe.picture(t, 1); img.Pix[0] != byte(second.node) {
			t.Errorf("picture of node %d, want %d", img.Pix[0], second.node)
		}
	})
	t.Run("while it runs", func(t *testing.T) {
		f := newFixture(t, newTestBus(t))
		b := f.open()
		var img screen.Image
		if err := b.Grab(&img); err != nil {
			t.Fatalf("Grab: %v", err)
		}
		grab := func() error {
			t.Helper()
			grabbed := make(chan error, 1)
			go func() { grabbed <- b.Grab(&img) }()
			return await(t, "the end of Grab", grabbed)
		}
		pic := f.pipe.picture(t, 0)
		pic.vanish()
		for i := range 2 {
			if err := grab(); err != nil || img.Width != 1280 || slices.Max(img.Pix) != 0 {
				t.Errorf("Grab = %v, %dx%d, want a black picture of 1280x720", err, img.Width, img.Height)
			}
			// The stream runs, so it changes its size: Grab copies once and
			// waits for no end.
			if n := pic.missed(); n != i+1 {
				t.Errorf("%d copies without a picture after %d Grabs, want %d", n, i+1, i+1)
			}
		}
		pic.draw()
		if err := grab(); err != nil || img.Pix[0] != byte(pic.node) {
			t.Errorf("Grab = %v, %d, want the picture of node %d", err, img.Pix[0], pic.node)
		}
	})
}

// TestGNOME_MonitorChangeFails covers the ends of a stream whose monitor does
// not come back.
func TestGNOME_MonitorChangeFails(t *testing.T) {
	t.Run("no monitor", func(t *testing.T) {
		f := newFixture(t, newTestBus(t))
		f.opt.monitorWait = 50 * time.Millisecond
		b := f.open()
		f.mutter.setMonitor(false)
		await(t, "the end of the backend", b.Done())
		wantDecline(t, b.Err(), noMonitorDetail)
	})
	t.Run("no shared memory", func(t *testing.T) {
		f := newFixture(t, newTestBus(t))
		b := f.open()
		f.pipe.mu.Lock()
		f.pipe.opened = func(context.Context) error { return errNoSharedMemory }
		f.pipe.mu.Unlock()
		f.mutter.setMonitor(true)
		await(t, "the end of the backend", b.Done())
		wantDecline(t, b.Err(), noSharedMemoryDetail)
	})
}

// TestGNOME_MonitorChangesWhileOpening proves that Open starts over when the
// stream it waits for is gone.
func TestGNOME_MonitorChangesWhileOpening(t *testing.T) {
	f := newFixture(t, newTestBus(t))
	attempts := 0
	f.pipe.opened = func(ctx context.Context) error {
		if attempts++; attempts > 1 {
			return nil
		}
		f.mutter.setMonitor(true)
		<-ctx.Done()
		return ctx.Err()
	}
	b := f.open()
	if b.rec.stream != "/org/gnome/Mutter/ScreenCast/Stream/u2" || attempts != 2 {
		t.Errorf("recording %s after %d attempts, want the second stream after 2", b.rec.stream, attempts)
	}
}

func clipboardFromScreen(t *testing.T, bus string) {
	f := newFixture(t, bus)
	f.mutter.source(func(w *os.File) { _, _ = w.WriteString("held before") })
	f.mutter.plant(func() { f.mutter.heldText = true })
	f.opt.clipboardTimeout = 200 * time.Millisecond
	b := f.open()
	nothing := func(after string) {
		t.Helper()
		select {
		case text := <-b.Copied():
			t.Errorf("copied %q after %s", text, after)
		case <-time.After(100 * time.Millisecond):
		}
	}
	nothing("the attach")

	f.mutter.copyText("Grüße, 世界")
	if text := await(t, "the copied text", b.Copied()); text != "Grüße, 世界" {
		t.Errorf("copied %q", text)
	}
	f.mutter.copyText("Grüße, 世界")
	nothing("the same text")
	f.mutter.owner(false, "image/png")
	nothing("a picture")
	f.mutter.owner(false)
	nothing("an empty clipboard")
	f.mutter.copyText("")
	nothing("an empty text")
	f.mutter.copyText(strings.Repeat("x", maxText+1))
	nothing("a text over the limit")
	f.mutter.copyText("not \xff UTF-8")
	nothing("a text that is not UTF-8")

	// A program that never answers holds up nothing but its own text.
	stuck := make(chan struct{})
	f.mutter.source(func(*os.File) { <-stuck })
	reads := f.mutter.count("RemoteDesktop.Session.SelectionRead")
	f.mutter.owner(false, "text/plain", textType)
	eventually(t, "the read of a program that hangs", func() bool {
		return f.mutter.count("RemoteDesktop.Session.SelectionRead") > reads
	})
	eventually(t, "the end of a read that hangs", func() bool {
		f.mutter.mu.Lock()
		defer f.mutter.mu.Unlock()
		return f.mutter.reading != nil && !f.mutter.reading.pending()
	})
	nothing("a program that does not answer")
	close(stuck)
	long := strings.Repeat("y", maxText)
	f.mutter.copyText(long)
	if text := await(t, "the copied text", b.Copied()); text != long {
		t.Errorf("copied %d bytes, want %d", len(text), len(long))
	}
}

// TestGNOME_ClipboardReadIsBounded proves that the text of a program that
// writes without end is read no further than a text that can be sent.
func TestGNOME_ClipboardReadIsBounded(t *testing.T) {
	f := newFixture(t, newTestBus(t))
	f.opt.clipboardTimeout = time.Hour
	b := f.open()
	stuck := make(chan struct{})
	defer close(stuck)
	wrote := make(chan error, 1)
	f.mutter.source(func(w *os.File) {
		// More than a pipe holds, and no end.
		_, err := w.WriteString(strings.Repeat("z", 1<<20))
		wrote <- err
		<-stuck
	})
	f.mutter.owner(false, "text/plain", textType)
	eventually(t, "the end of the read", func() bool {
		f.mutter.mu.Lock()
		defer f.mutter.mu.Unlock()
		return f.mutter.reading != nil && !f.mutter.reading.pending()
	})
	if err := await(t, "the end of the write", wrote); !errors.Is(err, syscall.EPIPE) {
		t.Errorf("write = %v, want %v", err, syscall.EPIPE)
	}
	select {
	case text := <-b.Copied():
		t.Errorf("copied %d bytes", len(text))
	case <-time.After(100 * time.Millisecond):
	}
}

// TestGNOME_CopiedInARow proves that a transfer that still runs gives way to a
// newer text.
func TestGNOME_CopiedInARow(t *testing.T) {
	f := newFixture(t, newTestBus(t))
	f.opt.clipboardTimeout = time.Hour
	b := f.open()
	copied := func(want string) {
		t.Helper()
		if text := await(t, "the newer text", b.Copied()); text != want {
			t.Errorf("copied %q, want %q", text, want)
		}
	}
	stuck := make(chan struct{})
	defer close(stuck)
	f.mutter.source(func(*os.File) { <-stuck })
	f.mutter.owner(false, "text/plain", textType)
	f.mutter.awaitCall("RemoteDesktop.Session.SelectionRead")
	f.mutter.copyText("after the pipe")
	copied("after the pipe")

	// Mutter refuses a second read while the first is open. The newer text has
	// to wait until the pipe of the older one is there and closed.
	f.mutter.source(func(*os.File) { <-stuck })
	f.mutter.plant(func() {
		f.mutter.onCall["SelectionRead"] = func() {
			f.mutter.plant(func() { delete(f.mutter.onCall, "SelectionRead") })
			f.mutter.copyText("before the pipe")
			time.Sleep(50 * time.Millisecond)
		}
	})
	f.mutter.owner(false, "text/plain", textType)
	copied("before the pipe")
}

// clipboardTakenOver ends the program that owned the clipboard before the
// attach. Mutter then owns the text itself and reports that as a new owner.
func clipboardTakenOver(t *testing.T, bus string) {
	const held = "a password from before"
	for name, tc := range map[string]struct {
		// source answers the read of the held text. The program ends after it.
		source func(w *os.File)
		// between happens before the program ends.
		between func(f *fixture, b *backend)
	}{
		"after its text was read": {
			source: func(w *os.File) { _, _ = w.WriteString(held) },
			between: func(f *fixture, b *backend) {
				eventually(t, "text from before in the backend", func() bool {
					b.clip.mu.Lock()
					defer b.clip.mu.Unlock()
					return b.clip.last == held
				})
			},
		},
		"before its text was read": {
			source:  func(*os.File) {},
			between: func(*fixture, *backend) {},
		},
	} {
		f := newFixture(t, bus)
		f.mutter.source(tc.source)
		f.mutter.plant(func() { f.mutter.heldText = true })
		b := f.open()
		f.mutter.awaitCall("RemoteDesktop.Session.SelectionRead")
		tc.between(f, b)
		f.mutter.source(func(w *os.File) { _, _ = w.WriteString(held) })
		f.mutter.programEnds()
		select {
		case text := <-b.Copied():
			t.Errorf("%s: copied %q, which the clipboard held before the attach", name, text)
		case <-time.After(200 * time.Millisecond):
		}
		f.mutter.copyText("something new")
		if text := await(t, "the copied text", b.Copied()); text != "something new" {
			t.Errorf("%s: copied %q", name, text)
		}
		// What Mutter keeps from here on was copied during the stream.
		f.mutter.source(func(w *os.File) { _, _ = w.WriteString("new and orphaned") })
		f.mutter.programEnds()
		if text := await(t, "the text of a program that ended", b.Copied()); text != "new and orphaned" {
			t.Errorf("%s: copied %q", name, text)
		}
		if err := b.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		_ = f.mutter.conn.Close()
	}
}

// clipboardEmptyAtAttach copies a text in the one type of a text Mutter took
// over, on a clipboard that held nothing at the attach. Mutter reports no
// owner before EnableClipboard's reply then.
func clipboardEmptyAtAttach(t *testing.T, bus string) {
	f := newFixture(t, bus)
	b := f.open()
	f.mutter.source(func(w *os.File) { _, _ = w.WriteString("copied during the stream") })
	f.mutter.owner(false, textType)
	if text := await(t, "the copied text", b.Copied()); text != "copied during the stream" {
		t.Errorf("copied %q", text)
	}
}

func clipboardFromViewer(t *testing.T, bus string) {
	f := newFixture(t, bus)
	b := f.open()
	if err := b.SetClipboard("vom Betrachter: ü"); err != nil {
		t.Fatalf("SetClipboard: %v", err)
	}
	if got := f.mutter.awaitCall("RemoteDesktop.Session.SetSelection"); got != `RemoteDesktop.Session.SetSelection mime-types=["text/plain;charset=utf-8"]` {
		t.Errorf("call = %s", got)
	}
	if text, ok := f.mutter.paste(textType); !ok || text != "vom Betrachter: ü" {
		t.Errorf("pasted %q, %v", text, ok)
	}
	if text, ok := f.mutter.paste("text/html"); ok || text != "" {
		t.Errorf("pasted %q, %v as a type that was not offered", text, ok)
	}
	// Neither the viewer's own ownership nor a clipboard manager that takes the
	// text over is a copy.
	f.mutter.source(func(w *os.File) { _, _ = w.WriteString("vom Betrachter: ü") })
	f.mutter.programEnds()
	select {
	case text := <-b.Copied():
		t.Errorf("the viewer's own text came back: %q", text)
	case <-time.After(100 * time.Millisecond):
	}
}

func input(t *testing.T, bus string) {
	f := newFixture(t, bus)
	b := f.connect()
	if err := b.Key(30, true); err == nil {
		t.Error("Key before Open returned no error")
	}
	if err := b.PointerMove(0, 0); err == nil {
		t.Error("PointerMove before Open returned no error")
	}
	if err := b.Open(t.Context()); err != nil {
		t.Fatalf("Open: %v", err)
	}
	f.mutter.seen()

	key, _ := desktop.EvdevKey("KeyA")
	for _, err := range []error{
		b.Key(key, true), b.Key(key, false),
		b.PointerMove(0.25, 1),
		b.PointerButton(0, true), b.PointerButton(0, false),
		b.PointerButton(1, true), b.PointerButton(2, true), b.PointerButton(3, true), b.PointerButton(4, true),
		b.Wheel(0, 2), b.Wheel(0, -1), b.Wheel(3, 0), b.Wheel(-1, 1), b.Wheel(0, 0),
	} {
		if err != nil {
			t.Errorf("input: %v", err)
		}
	}
	for _, button := range []int{-1, 5} {
		if err := b.PointerButton(button, true); err == nil {
			t.Errorf("PointerButton(%d) returned no error", button)
		}
	}
	want := []string{
		"NotifyKeyboardKeycode 30 true", "NotifyKeyboardKeycode 30 false",
		"NotifyPointerMotionAbsolute /org/gnome/Mutter/ScreenCast/Stream/u1 320 719",
		"NotifyPointerButton 272 true", "NotifyPointerButton 272 false",
		"NotifyPointerButton 274 true", "NotifyPointerButton 273 true", "NotifyPointerButton 275 true", "NotifyPointerButton 276 true",
		"NotifyPointerAxisDiscrete 0 2", "NotifyPointerAxisDiscrete 0 -1", "NotifyPointerAxisDiscrete 1 3",
		"NotifyPointerAxisDiscrete 0 1", "NotifyPointerAxisDiscrete 1 -1",
	}
	eventually(t, "all input", func() bool { return f.mutter.count("RemoteDesktop.Session.Notify") == len(want) })
	for i, call := range f.mutter.seen() {
		if got := strings.TrimPrefix(call, "RemoteDesktop.Session."); got != want[i] {
			t.Errorf("call %d = %q, want %q", i, got, want[i])
		}
	}
}

// TestPointerPosition places a position from 0 to 1 in the pixels of the
// recorded monitor, whatever size the encoder makes of the picture.
func TestPointerPosition(t *testing.T) {
	for _, tc := range []struct {
		position float64
		size     int
		want     float64
	}{
		{0, 3840, 0}, {0.5, 3840, 1920}, {0.25, 2160, 540}, {1, 3840, 3839}, {0.9999999, 3840, 3839}, {1, 0, 0},
	} {
		if got := pixel(tc.position, tc.size); math.Abs(got-tc.want) > 1e-9 {
			t.Errorf("pixel(%v, %d) = %v, want %v", tc.position, tc.size, got, tc.want)
		}
	}
}

// ignoresForeignSignals sends what another session and another program of the
// same user can send.
func ignoresForeignSignals(t *testing.T, bus string) {
	f := newFixture(t, bus)
	b := f.open()
	other, err := dbus.Connect(bus)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := other.Emit(fakeSession, remoteDesktopSession+".Closed"); err != nil {
		t.Fatal(err)
	}
	if err := other.Emit("/org/freedesktop/DBus", busName+".NameOwnerChanged", screenCastName, b.shell, ""); err != nil {
		t.Logf("the bus refuses a forged NameOwnerChanged: %v", err)
	}
	f.mutter.emit("/org/gnome/Mutter/RemoteDesktop/Session/u7", remoteDesktopSession+".Closed")
	f.mutter.emit("/org/gnome/Mutter/RemoteDesktop/Session/u7", remoteDesktopSession+".SelectionOwnerChanged",
		map[string]dbus.Variant{"mime-types": dbus.MakeVariant(mimeTypes{[]string{textType}})})
	// What the session itself sends still arrives, after all of the above.
	f.mutter.copyText("still here")
	if text := await(t, "the copied text", b.Copied()); text != "still here" {
		t.Errorf("copied %q", text)
	}
	select {
	case <-b.Done():
		t.Errorf("the backend ended: %v", b.Err())
	case <-time.After(4 * f.opt.closedGrace):
	}
	if n := f.mutter.count("RemoteDesktop.Session.SelectionRead"); n != 1 {
		t.Errorf("%d reads of the clipboard, want 1", n)
	}
}

func stopsTheSessionAtTheEnd(t *testing.T, bus string) {
	f := newFixture(t, bus)
	b := f.open()
	f.mutter.seen()
	// The loop releases what is held and closes right after.
	if err := b.Key(42, false); err != nil {
		t.Fatalf("Key: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	calls := f.mutter.seen()
	if len(calls) < 2 || calls[0] != "RemoteDesktop.Session.NotifyKeyboardKeycode 42 false" || calls[1] != "RemoteDesktop.Session.Stop" {
		t.Errorf("calls = %q, want the release of the key and then the stop", calls)
	}
	if !f.pipe.picture(t, 0).isClosed() {
		t.Error("the PipeWire connection is still open")
	}
	_ = b.Close()
	if err := b.Key(42, true); err == nil {
		t.Error("Key returned no error after Close")
	}
	select {
	case <-b.Done():
		t.Error("Done is closed, but the screen did not end on its own")
	default:
	}
}

// TestGNOME_CloseEndsOpen proves that Close from another goroutine ends an Open
// that waits.
func TestGNOME_CloseEndsOpen(t *testing.T) {
	f := newFixture(t, newTestBus(t))
	waiting := make(chan struct{})
	f.pipe.opened = func(ctx context.Context) error {
		close(waiting)
		<-ctx.Done()
		return ctx.Err()
	}
	b := f.connect()
	opened := make(chan error, 1)
	go func() { opened <- b.Open(t.Context()) }()
	await(t, "the wait for PipeWire", waiting)
	if err := b.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if err := await(t, "the end of Open", opened); err == nil {
		t.Error("Open returned no error after Close")
	}
}

type fakeNotifier struct {
	canAsk  bool
	notices int
}

func (n *fakeNotifier) CanAsk() bool { return n.canAsk }
func (n *fakeNotifier) Ask(_ context.Context, shown func()) (bool, error) {
	shown()
	return true, nil
}
func (n *fakeNotifier) ShowNotice() error { n.notices++; return nil }

func TestAskAndNotice(t *testing.T) {
	bus := newTestBus(t)
	newFakeMutter(t, bus).own()
	shown := 0
	ask := func(n asker) (bool, error) {
		t.Helper()
		b, err := connect(t.Context(), frame.SetupMessage{}, bus, n, discard(), defaultOptions())
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		if err := b.ShowNotice(); err != nil {
			t.Errorf("ShowNotice: %v", err)
		}
		return b.Ask(t.Context(), func() { shown++ })
	}
	if _, err := ask(nil); !errors.Is(err, screen.ErrCannotAsk) {
		t.Errorf("Ask without a notifier = %v, want %v", err, screen.ErrCannotAsk)
	}
	if _, err := ask(&fakeNotifier{}); !errors.Is(err, screen.ErrCannotAsk) {
		t.Errorf("Ask without actions = %v, want %v", err, screen.ErrCannotAsk)
	}
	n := &fakeNotifier{canAsk: true}
	if allowed, err := ask(n); !allowed || err != nil || shown != 1 || n.notices != 1 {
		t.Errorf("Ask = %v, %v, shown %d times, %d notices, want true, nil, 1, 1", allowed, err, shown, n.notices)
	}
}

// TestConnect_NilNotifier proves that a caller without a notifier can pass
// its nil *screen.Notifier: the backend then has no way to ask.
func TestConnect_NilNotifier(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	bus := newTestBus(t)
	newFakeMutter(t, bus).own()
	var n *screen.Notifier
	b, err := Connect(t.Context(), frame.SetupMessage{Desktop: "GNOME"}, bus, n, discard())
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer b.Close()
	if err := b.ShowNotice(); err != nil {
		t.Errorf("ShowNotice: %v", err)
	}
	if _, err := b.Ask(t.Context(), func() { t.Error("a question was shown") }); !errors.Is(err, screen.ErrCannotAsk) {
		t.Errorf("Ask = %v, want %v", err, screen.ErrCannotAsk)
	}
}

// TestConnect_RuntimeDir proves that a process without XDG_RUNTIME_DIR does
// not look for PipeWire in its working directory.
func TestConnect_RuntimeDir(t *testing.T) {
	bus := newTestBus(t)
	newFakeMutter(t, bus).own()
	for _, dir := range []string{"", "run/user/1000"} {
		t.Setenv("XDG_RUNTIME_DIR", dir)
		b, err := Connect(t.Context(), frame.SetupMessage{Desktop: "GNOME"}, bus, nil, discard())
		if err == nil {
			_ = b.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "XDG_RUNTIME_DIR") {
			t.Errorf("Connect with XDG_RUNTIME_DIR %q = %v, want an error that names it", dir, err)
		}
	}
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
	if opt := defaultOptions(); opt.socket != "/run/user/1000/pipewire-0" {
		t.Errorf("socket = %q, want /run/user/1000/pipewire-0", opt.socket)
	}
}

func TestSerials(t *testing.T) {
	var s serials
	s.last.Store(math.MaxUint32 - 1)
	if a, b := s.GetSerial(), s.GetSerial(); a != math.MaxUint32 || b != 1 {
		t.Errorf("serials = %d, %d, want %d, 1", a, b, uint32(math.MaxUint32))
	}
}

// TestGNOME_LogsNoText proves that no text of the clipboard reaches the log.
func TestGNOME_LogsNoText(t *testing.T) {
	f := newFixture(t, newTestBus(t))
	var log bytes.Buffer
	b, err := connect(t.Context(), frame.SetupMessage{}, f.bus, nil, slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})), f.opt)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Open(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.mutter.copyText("secret-of-the-screen")
	await(t, "the copied text", b.Copied())
	f.mutter.copyText("secret-of-the-screen \xff")
	if err := b.SetClipboard("secret-of-the-viewer"); err != nil {
		t.Fatal(err)
	}
	f.mutter.paste(textType)
	f.mutter.paste("text/html")
	_ = b.Close()
	if strings.Contains(log.String(), "secret") {
		t.Errorf("the log holds text of the clipboard:\n%s", log.String())
	}
}
