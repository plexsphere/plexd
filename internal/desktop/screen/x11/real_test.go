//go:build linux

package x11

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/randr"
	"github.com/jezek/xgb/xproto"

	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/frame"
	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// The tests in this file and in the other *_real_test.go files start an Xvfb of
// their own. They run where PLEXD_TEST_REAL_DESKTOP is 1, and there a missing
// Xvfb is a failure.

// realWait bounds every wait for something that has to happen.
const realWait = 5 * time.Second

// quiet is how long nothing may happen where nothing is expected.
const quiet = 700 * time.Millisecond

type realServer struct {
	display int
	cmd     *exec.Cmd
	exited  chan struct{}
}

// startXvfb starts an X server with a screen of 1280 by 720 pixels on the
// first display that is free.
func startXvfb(t *testing.T, depth int, args ...string) *realServer {
	t.Helper()
	return startXvfbAs(t, nil, depth, args...)
}

// asNobody runs a command as the user nobody, without CAP_IPC_OWNER: an X
// server that may not attach the segments of the user that runs the test.
var asNobody = []string{"setpriv", "--reuid=65534", "--regid=65534", "--clear-groups"}

// startXvfbAs is startXvfb with the server started by the command as, which
// needs root.
func startXvfbAs(t *testing.T, as []string, depth int, args ...string) *realServer {
	t.Helper()
	if os.Getenv("PLEXD_TEST_REAL_DESKTOP") != "1" {
		t.Skip("set PLEXD_TEST_REAL_DESKTOP=1 to run against an Xvfb")
	}
	if as != nil && os.Geteuid() != 0 {
		t.Fatalf("%s needs root", as[0])
	}
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	// -noreset keeps the state of the server when its last client leaves, as
	// display managers start it.
	argv := slices.Concat(as, []string{"Xvfb", "-displayfd", "3", "-screen", "0", fmt.Sprintf("1280x720x%d", depth), "-nolisten", "tcp", "-noreset"}, args)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.ExtraFiles = []*os.File{write}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = write.Close()
	s := &realServer{cmd: cmd, exited: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(s.exited)
	}()
	t.Cleanup(s.kill)
	_ = read.SetReadDeadline(time.Now().Add(2 * realWait))
	line, err := bufio.NewReader(read).ReadString('\n')
	if err != nil {
		t.Fatalf("Xvfb names no display: %v", err)
	}
	if s.display, err = strconv.Atoi(strings.TrimSpace(line)); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *realServer) kill() {
	_ = s.cmd.Process.Kill()
	<-s.exited
}

func connectReal(t *testing.T, s *realServer, cookie []byte) (*backend, error) {
	t.Helper()
	b, err := connect(t.Context(), frame.SetupMessage{Display: frame.DisplayX11, XDisplay: s.display, XCookie: cookie}, nil,
		slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelDebug})))
	if err == nil {
		t.Cleanup(func() { _ = b.Close() })
	}
	return b, err
}

func mustConnect(t *testing.T, s *realServer) *backend {
	t.Helper()
	b, err := connectReal(t, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustOpen(t *testing.T, s *realServer) *backend {
	t.Helper()
	b := mustConnect(t, s)
	must(t, b.Open(t.Context()))
	return b
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// client is a second program on the server. It uses the core protocol only: the
// extensions of xgb are set up once per process.
type client struct {
	t      *testing.T
	conn   *xgb.Conn
	root   xproto.Window
	events chan xgb.Event
}

// newClient connects a client. A test makes it before the backend: see
// handshake.
func newClient(t *testing.T, s *realServer) *client {
	t.Helper()
	t.Setenv("XAUTHORITY", "/nonexistent")
	raw, err := net.Dial("unix", fmt.Sprintf("%s/X%d", socketDir, s.display))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := xgb.NewConnNet(raw)
	if err != nil {
		t.Fatal(err)
	}
	c := &client{t: t, conn: conn, root: xproto.Setup(conn).DefaultScreen(conn).Root, events: make(chan xgb.Event, 4096)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(c.events)
		for {
			ev, xerr := conn.WaitForEvent()
			if ev == nil && xerr == nil {
				return
			}
			if ev != nil {
				c.events <- ev
			}
		}
	}()
	t.Cleanup(func() {
		_ = raw.Close()
		<-done
	})
	return c
}

// window maps a window of one colour that no window manager touches, and waits
// until it is there.
func (c *client) window(x, y, w, h int, colour uint32, events uint32) xproto.Window {
	c.t.Helper()
	id, err := xproto.NewWindowId(c.conn)
	must(c.t, err)
	must(c.t, xproto.CreateWindowChecked(c.conn, 0, id, c.root, int16(x), int16(y), uint16(w), uint16(h), 0,
		xproto.WindowClassInputOutput, 0, xproto.CwBackPixel|xproto.CwOverrideRedirect|xproto.CwEventMask,
		[]uint32{colour, 1, events | xproto.EventMaskStructureNotify}).Check())
	must(c.t, xproto.MapWindowChecked(c.conn, id).Check())
	waitEvent[xproto.MapNotifyEvent](c)
	return id
}

// paint gives a window another colour.
func (c *client) paint(window xproto.Window, colour uint32) {
	c.t.Helper()
	xproto.ChangeWindowAttributes(c.conn, window, xproto.CwBackPixel, []uint32{colour})
	must(c.t, xproto.ClearAreaChecked(c.conn, false, window, 0, 0, 0, 0).Check())
}

// waitEvent returns the next event of the type T and drops the others.
func waitEvent[T xgb.Event](c *client) T {
	c.t.Helper()
	timeout := time.After(realWait)
	for {
		select {
		case ev, ok := <-c.events:
			if !ok {
				c.t.Fatal("the client lost its connection")
			}
			if ev, ok := ev.(T); ok {
				return ev
			}
		case <-timeout:
			var want T
			c.t.Fatalf("no %T within %v", want, realWait)
		}
	}
}

func waitChanged(t *testing.T, b *backend) {
	t.Helper()
	select {
	case <-b.Changed():
	case <-time.After(realWait):
		t.Fatalf("no change within %v", realWait)
	}
}

func wantNoChange(t *testing.T, b *backend) {
	t.Helper()
	select {
	case <-b.Changed():
		t.Fatal("a change although nothing happened")
	case <-time.After(quiet):
	}
}

// grabUntil grabs until ok accepts the picture.
func grabUntil(t *testing.T, b *backend, what string, ok func(*screen.Image) bool) *screen.Image {
	t.Helper()
	img := &screen.Image{}
	deadline := time.Now().Add(realWait)
	for {
		must(t, b.Grab(img))
		if ok(img) {
			return img
		}
		if time.Now().After(deadline) {
			t.Fatalf("the picture never showed %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// authority is an authority file with one entry for every host and display:
// data for the protocol name.
func authority(name string, data []byte) []byte {
	const anyHost = 0xffff
	file := binary.BigEndian.AppendUint16(nil, anyHost)
	for _, field := range [][]byte{nil, nil, []byte(name), data} {
		file = binary.BigEndian.AppendUint16(file, uint16(len(field)))
		file = append(file, field...)
	}
	return file
}

// writeAuthority writes an authority file that lets cookie in.
func writeAuthority(t *testing.T, cookie []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "authority")
	must(t, os.WriteFile(path, authority("MIT-MAGIC-COOKIE-1", cookie), 0o600))
	return path
}

func TestConnect_Real(t *testing.T) {
	cookie := []byte("\x00\x01\x02\x03\xf0\xf1\xf2\xf3 plexd!\n")
	s := startXvfb(t, 24, "-auth", writeAuthority(t, cookie))
	refused := fmt.Sprintf("the X server of display :%d refused the connection", s.display)

	for _, wrong := range [][]byte{nil, []byte("0123456789abcdef")} {
		_, err := connectReal(t, s, wrong)
		wantDecline(t, err, refused)
	}
	b, err := connectReal(t, s, cookie)
	must(t, err)
	must(t, b.Open(t.Context()))
	if b.Err() != nil {
		t.Errorf("Err = %v while the server runs", b.Err())
	}
	s.kill()
	select {
	case <-b.Done():
	case <-time.After(realWait):
		t.Fatal("Done stays open after the server has gone")
	}
	wantDecline(t, b.Err(), fmt.Sprintf("the X server of display :%d closed the connection", s.display))
	if err := b.Grab(&screen.Image{}); err == nil {
		t.Error("Grab succeeds without a server")
	}
	if err := b.Key(30, true); err == nil {
		t.Error("Key succeeds without a server")
	}
	must(t, b.Close())
	must(t, b.Close())
}

func TestConnect_Depth_Real(t *testing.T) {
	s := startXvfb(t, 16)
	_, err := connectReal(t, s, nil)
	wantDecline(t, err, fmt.Sprintf("the X server of display :%d has a colour depth of 16 bits, and plexd reads 24 and 32 only", s.display))
}

// ownSegments returns the modes of the SysV segments this process made.
func ownSegments(t *testing.T) (modes []string) {
	t.Helper()
	data, err := os.ReadFile("/proc/sysvipc/shm")
	must(t, err)
	for line := range strings.Lines(string(data)) {
		if f := strings.Fields(line); len(f) > 4 && f[4] == strconv.Itoa(os.Getpid()) {
			modes = append(modes, f[2])
		}
	}
	return modes
}

// TestPicture_Real reads a window and the cursor over it, and checks that a
// still screen says nothing. The second run goes through the connection.
func TestPicture_Real(t *testing.T) {
	for _, tt := range []struct {
		name   string
		as     []string
		args   []string
		shared bool
	}{
		{name: "shared memory", shared: true},
		{name: "strips", args: []string{"-extension", "MIT-SHM"}},
		// The server has MIT-SHM and refuses the segment.
		{name: "shared memory refused", as: asNobody},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const (
				red   = 0xc81e1e
				green = 0x1ec81e
				blue  = 0x0000ff
			)
			// The pointer is polled once per interval, and a move it finds
			// is a change within a few of them.
			const interval = 20 * time.Millisecond
			const pollWait = 10 * interval
			s := startXvfbAs(t, tt.as, 24, tt.args...)
			c := newClient(t, s)
			window := c.window(200, 100, 300, 200, red, 0)
			b := mustOpen(t, s)
			b.SetInterval(interval)

			waitChanged(t, b)
			img := &screen.Image{}
			must(t, b.Grab(img))
			if img.Width != 1280 || img.Height != 720 {
				t.Fatalf("picture of %dx%d, want 1280x720", img.Width, img.Height)
			}
			if b.picture.shared != tt.shared {
				t.Fatalf("shared = %v, want %v", b.picture.shared, tt.shared)
			}
			if modes := ownSegments(t); tt.shared && (len(modes) != 1 || modes[0] != "1600") {
				t.Errorf("segments with the modes %v, want one of 1600, marked for removal", modes)
			} else if !tt.shared && len(modes) != 0 {
				t.Errorf("segments with the modes %v, want none", modes)
			}
			for _, p := range [][2]int{{200, 100}, {499, 100}, {200, 299}, {499, 299}} {
				if got := pixelAt(img, p[0], p[1]); got != red {
					t.Errorf("pixel %v = %#06x, want %#06x", p, got, red)
				}
			}
			for _, p := range [][2]int{{199, 100}, {500, 299}, {200, 99}, {499, 300}} {
				if got := pixelAt(img, p[0], p[1]); got == red {
					t.Errorf("pixel %v belongs to the window", p)
				}
			}
			wantNoChange(t, b)

			c.paint(window, green)
			waitChanged(t, b)
			must(t, b.Grab(img))
			if got := pixelAt(img, 300, 250); got != green {
				t.Errorf("pixel after the window changed = %#06x, want %#06x", got, green)
			}
			wantNoChange(t, b)

			// A cursor of 8 by 8 blue pixels with its hot spot at 2, 3.
			c.setCursor(window, 8, 2, 3)
			must(t, b.PointerMove(320.5/1280, 200.5/720))
			waitChanged(t, b)
			blueAt := func(img *screen.Image) (x0, y0, count int) {
				x0, y0 = -1, -1
				for y := range img.Height {
					for x := range img.Width {
						if pixelAt(img, x, y) == blue {
							if count++; count == 1 {
								x0, y0 = x, y
							}
						}
					}
				}
				return x0, y0, count
			}
			img = grabUntil(t, b, "the cursor", func(img *screen.Image) bool {
				_, _, n := blueAt(img)
				return n > 0
			})
			if x, y, n := blueAt(img); x != 318 || y != 197 || n != 64 {
				t.Errorf("cursor of %d pixels at %d,%d, want 64 at 318,197", n, x, y)
			}
			// The poll follows SetInterval. Once a minute is longer than
			// anything this test waits for, so no poll falls between the
			// move below and the end of quiet. waitQuiet comes after it so
			// that run has the minute before the pointer moves.
			b.SetInterval(time.Minute)
			waitQuiet(t, b)

			// Only the pointer moves: nothing is damaged, and only a poll
			// finds the move.
			must(t, b.PointerMove(400.5/1280, 250.5/720))
			select {
			case <-b.Changed():
				t.Fatalf("a change within %v of a move of the pointer, polled once a minute", quiet)
			case <-time.After(quiet):
			}
			b.SetInterval(interval)
			select {
			case <-b.Changed():
			case <-time.After(pollWait):
				t.Fatalf("no change within %v of a move of the pointer, polled every %v", pollWait, interval)
			}
			must(t, b.Grab(img))
			if x, y, n := blueAt(img); x != 398 || y != 247 || n != 64 {
				t.Errorf("cursor of %d pixels at %d,%d after a move, want 64 at 398,247", n, x, y)
			}
			wantNoChange(t, b)

			// Only its picture changes.
			c.setCursor(window, 4, 0, 0)
			waitChanged(t, b)
			must(t, b.Grab(img))
			if x, y, n := blueAt(img); x != 400 || y != 250 || n != 16 {
				t.Errorf("cursor of %d pixels at %d,%d after it changed, want 16 at 400,250", n, x, y)
			}

			must(t, b.Close())
			if modes := ownSegments(t); len(modes) != 0 {
				t.Errorf("segments with the modes %v are left after Close", modes)
			}
		})
	}
}

// waitQuiet grabs until the screen says nothing more.
func waitQuiet(t *testing.T, b *backend) {
	t.Helper()
	img := &screen.Image{}
	for range 20 {
		must(t, b.Grab(img))
		select {
		case <-b.Changed():
		case <-time.After(quiet):
			return
		}
	}
	t.Fatal("the screen never comes to rest")
}

// setCursor gives a window a blue square as its cursor.
func (c *client) setCursor(window xproto.Window, size, hotX, hotY uint16) {
	c.t.Helper()
	pixmap, err := xproto.NewPixmapId(c.conn)
	must(c.t, err)
	must(c.t, xproto.CreatePixmapChecked(c.conn, 1, pixmap, xproto.Drawable(c.root), size, size).Check())
	gc, err := xproto.NewGcontextId(c.conn)
	must(c.t, err)
	must(c.t, xproto.CreateGCChecked(c.conn, gc, xproto.Drawable(pixmap), xproto.GcForeground, []uint32{1}).Check())
	must(c.t, xproto.PolyFillRectangleChecked(c.conn, xproto.Drawable(pixmap), gc, []xproto.Rectangle{{Width: size, Height: size}}).Check())
	cursor, err := xproto.NewCursorId(c.conn)
	must(c.t, err)
	must(c.t, xproto.CreateCursorChecked(c.conn, cursor, pixmap, pixmap, 0, 0, 0xffff, 0, 0, 0, hotX, hotY).Check())
	must(c.t, xproto.ChangeWindowAttributesChecked(c.conn, window, xproto.CwCursor, []uint32{uint32(cursor)}).Check())
}

// setResolution gives the one output of Xvfb another mode, smaller than the
// screen it started with.
func setResolution(t *testing.T, b *backend, width, height uint16) {
	t.Helper()
	res, err := randr.GetScreenResourcesCurrent(b.conn, b.root).Reply()
	must(t, err)
	name := fmt.Sprintf("plexd-%dx%d", width, height)
	mode, err := randr.CreateMode(b.conn, b.root, randr.ModeInfo{
		Width: width, Height: height, DotClock: 40_000_000,
		HsyncStart: width + 40, HsyncEnd: width + 80, Htotal: width + 120,
		VsyncStart: height + 1, VsyncEnd: height + 5, Vtotal: height + 28,
		NameLen: uint16(len(name)),
	}, name).Reply()
	must(t, err)
	must(t, randr.AddOutputModeChecked(b.conn, res.Outputs[0], mode.Mode).Check())
	set := func(mode randr.Mode, outputs []randr.Output) {
		reply, err := randr.SetCrtcConfig(b.conn, res.Crtcs[0], 0, 0, 0, 0, mode, randr.RotationRotate0, outputs).Reply()
		must(t, err)
		if reply.Status != randr.SetConfigSuccess {
			t.Fatalf("the mode is refused with %d", reply.Status)
		}
	}
	set(0, nil)
	must(t, randr.SetScreenSizeChecked(b.conn, b.root, width, height, 200, 150).Check())
	set(mode.Mode, res.Outputs[:1])
}

// TestMonitors_Real follows the monitor: one defined at an offset, another
// resolution, and a size the server refuses.
func TestMonitors_Real(t *testing.T) {
	const red = 0xc81e1e
	s := startXvfb(t, 24)
	c := newClient(t, s)
	c.window(100, 50, 20, 10, red, 0)
	b := mustOpen(t, s)
	must(t, b.Grab(&screen.Image{}))

	name, err := xproto.InternAtom(b.conn, false, 5, "right").Reply()
	must(t, err)
	must(t, randr.SetMonitorChecked(b.conn, b.root, randr.MonitorInfo{
		Name: name.Atom, Primary: true, X: 100, Y: 50, Width: 640, Height: 400,
	}).Check())
	waitChanged(t, b)
	img := grabUntil(t, b, "the new monitor", func(img *screen.Image) bool { return img.Width == 640 && img.Height == 400 })
	if a, z := pixelAt(img, 0, 0), pixelAt(img, 20, 10); a != red || z == red {
		t.Errorf("pixels at the monitor's corner = %#06x and %#06x, want the window's corner there", a, z)
	}
	for _, p := range []struct {
		x, y         float64
		wantX, wantY int16
	}{{0, 0, 100, 50}, {1, 1, 739, 449}, {0.5, 0.5, 420, 250}} {
		must(t, b.PointerMove(p.x, p.y))
		at, err := xproto.QueryPointer(c.conn, c.root).Reply()
		must(t, err)
		if at.RootX != p.wantX || at.RootY != p.wantY {
			t.Errorf("pointer at %d,%d for %v,%v, want %d,%d", at.RootX, at.RootY, p.x, p.y, p.wantX, p.wantY)
		}
	}
	must(t, randr.DeleteMonitorChecked(b.conn, b.root, name.Atom).Check())
	grabUntil(t, b, "the whole screen", func(img *screen.Image) bool { return img.Width == 1280 })
	waitQuiet(t, b)

	setResolution(t, b, 800, 600)
	waitChanged(t, b)
	img = grabUntil(t, b, "the new resolution", func(img *screen.Image) bool { return img.Width == 800 && img.Height == 600 })
	if got := pixelAt(img, 110, 55); got != red {
		t.Errorf("pixel of the window = %#06x after the change, want %#06x", got, red)
	}

	// The picture is read before the event arrives that says how small the
	// screen has become.
	b.mu.Lock()
	b.monitor = area{width: 1280, height: 720}
	b.mu.Unlock()
	must(t, b.Grab(img))
	if img.Width != 800 || img.Height != 600 {
		t.Errorf("picture of %dx%d, want 800x600", img.Width, img.Height)
	}
}

// TestInput_Real types into a window of another client, and clicks and scrolls
// there.
func TestInput_Real(t *testing.T) {
	s := startXvfb(t, 24)
	c := newClient(t, s)
	window := c.window(200, 100, 300, 200, 0xffffff, xproto.EventMaskKeyPress|xproto.EventMaskKeyRelease|
		xproto.EventMaskButtonPress|xproto.EventMaskButtonRelease|xproto.EventMaskPointerMotion)
	must(t, xproto.SetInputFocusChecked(c.conn, xproto.InputFocusPointerRoot, window, 0).Check())
	b := mustOpen(t, s)

	keys, err := xproto.GetKeyboardMapping(c.conn, b.setup.MinKeycode, byte(b.setup.MaxKeycode-b.setup.MinKeycode+1)).Reply()
	must(t, err)
	press := func(code string, pressed bool) {
		key, known := desktop.EvdevKey(code)
		if !known {
			t.Fatalf("no key %s", code)
		}
		must(t, b.Key(key, pressed))
	}
	typed := ""
	stroke := func(code string) {
		press(code, true)
		ev := waitEvent[xproto.KeyPressEvent](c)
		shifted := 0
		if ev.State&xproto.ModMaskShift != 0 {
			shifted = 1
		}
		typed += string(rune(keys.Keysyms[int(ev.Detail-b.setup.MinKeycode)*int(keys.KeysymsPerKeycode)+shifted]))
		press(code, false)
		waitEvent[xproto.KeyReleaseEvent](c)
	}
	press("ShiftLeft", true)
	waitEvent[xproto.KeyPressEvent](c)
	stroke("KeyH")
	stroke("Digit1")
	press("ShiftLeft", false)
	waitEvent[xproto.KeyReleaseEvent](c)
	stroke("KeyI")
	if typed != "H!i" {
		t.Errorf("typed %q, want %q", typed, "H!i")
	}

	must(t, b.PointerMove(350.5/1280, 200.5/720))
	if ev := waitEvent[xproto.MotionNotifyEvent](c); ev.EventX != 150 || ev.EventY != 100 {
		t.Errorf("pointer at %d,%d of the window, want 150,100", ev.EventX, ev.EventY)
	}
	for button, want := range []xproto.Button{1, 2, 3, 8, 9} {
		must(t, b.PointerButton(button, true))
		if ev := waitEvent[xproto.ButtonPressEvent](c); ev.Detail != want || ev.EventX != 150 || ev.EventY != 100 {
			t.Errorf("button %d arrived as %d at %d,%d, want %d at 150,100", button, ev.Detail, ev.EventX, ev.EventY, want)
		}
		must(t, b.PointerButton(button, false))
		if ev := waitEvent[xproto.ButtonReleaseEvent](c); ev.Detail != want {
			t.Errorf("button %d went up as %d, want %d", button, ev.Detail, want)
		}
	}
	for _, tt := range []struct {
		dx, dy int
		want   []xproto.Button
	}{{0, 2, []xproto.Button{5, 5}}, {0, -1, []xproto.Button{4}}, {-1, 1, []xproto.Button{6, 5}}, {2, 0, []xproto.Button{7, 7}}} {
		must(t, b.Wheel(tt.dx, tt.dy))
		for _, want := range tt.want {
			if ev := waitEvent[xproto.ButtonPressEvent](c); ev.Detail != want {
				t.Errorf("wheel %d,%d arrived as button %d, want %d", tt.dx, tt.dy, ev.Detail, want)
			}
			waitEvent[xproto.ButtonReleaseEvent](c)
		}
	}
	if err := b.PointerButton(5, true); err == nil {
		t.Error("button 5 is accepted")
	}

	// Another program that grabs the server stops the input of every client
	// but this one.
	must(t, xproto.GrabServerChecked(c.conn).Check())
	sent := make(chan error, 1)
	go func() { sent <- b.Key(30, true) }()
	select {
	case err := <-sent:
		must(t, err)
	case <-time.After(realWait):
		t.Error("a grab of the server stops the input")
	}
	must(t, xproto.UngrabServerChecked(c.conn).Check())
}
