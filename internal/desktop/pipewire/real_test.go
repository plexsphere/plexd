//go:build linux

package pipewire

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"github.com/plexsphere/plexd/internal/desktop/screen"
)

const (
	remoteDesktop = "org.gnome.Mutter.RemoteDesktop"
	screenCast    = "org.gnome.Mutter.ScreenCast"
)

// mutterCast is a recording of the primary monitor of a running Mutter.
type mutterCast struct {
	t       *testing.T
	bus     *dbus.Conn
	session dbus.BusObject
	stream  dbus.ObjectPath
	node    uint32
}

func recordMonitor(t *testing.T) *mutterCast {
	t.Helper()
	// dbus.ConnectSessionBus would start a bus of its own without the address,
	// and Mutter would then seem to be missing.
	address := os.Getenv("DBUS_SESSION_BUS_ADDRESS")
	if address == "" {
		t.Fatal("DBUS_SESSION_BUS_ADDRESS is not set: run this test with the session bus of the Mutter to record")
	}
	bus, err := dbus.Connect(address, dbus.WithContext(t.Context()))
	if err != nil {
		t.Fatalf("session bus %s: %v", address, err)
	}
	t.Cleanup(func() { _ = bus.Close() })
	c := &mutterCast{t: t, bus: bus}
	var session, cast dbus.ObjectPath
	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	must("CreateSession", bus.Object(remoteDesktop, "/org/gnome/Mutter/RemoteDesktop").Call(remoteDesktop+".CreateSession", 0).Store(&session))
	c.session = bus.Object(remoteDesktop, session)
	id, err := c.session.GetProperty(remoteDesktop + ".Session.SessionId")
	must("SessionId", err)
	must("CreateSession", bus.Object(screenCast, "/org/gnome/Mutter/ScreenCast").Call(screenCast+".CreateSession", 0,
		map[string]dbus.Variant{"remote-desktop-session-id": id}).Store(&cast))
	must("RecordMonitor", bus.Object(screenCast, cast).Call(screenCast+".Session.RecordMonitor", 0, "",
		map[string]dbus.Variant{"cursor-mode": dbus.MakeVariant(uint32(1))}).Store(&c.stream))
	signals := make(chan *dbus.Signal, 16)
	bus.Signal(signals)
	must("AddMatchSignal", bus.AddMatchSignal(dbus.WithMatchInterface(screenCast+".Stream")))
	must("Start", c.session.Call(remoteDesktop+".Session.Start", 0).Err)
	timeout := time.After(10 * time.Second)
	for {
		select {
		case s := <-signals:
			if s.Name == screenCast+".Stream.PipeWireStreamAdded" {
				c.node = s.Body[0].(uint32)
				return c
			}
		case <-timeout:
			t.Fatal("Mutter named no PipeWire node within 10 s")
		}
	}
}

// move moves the pointer, which Mutter draws into the picture.
func (c *mutterCast) move(x, y float64) {
	c.t.Helper()
	if err := c.session.Call(remoteDesktop+".Session.NotifyPointerMotionAbsolute", 0, string(c.stream), x, y).Err; err != nil {
		c.t.Fatalf("move the pointer: %v", err)
	}
}

// TestPipeWire_Real receives the monitor of a running Mutter. It needs the
// session bus in DBUS_SESSION_BUS_ADDRESS and the PipeWire daemon of that
// session in XDG_RUNTIME_DIR. With PLEXD_RECORD_PIPEWIRE it writes the
// exchange to that file.
func TestPipeWire_Real(t *testing.T) {
	if os.Getenv("PLEXD_TEST_REAL_DESKTOP") == "" {
		t.Skip("set PLEXD_TEST_REAL_DESKTOP=1 in a GNOME session to run this test")
	}
	cast := recordMonitor(t)
	before := openDescriptors(t)
	logger := slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelDebug}))
	path := filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "pipewire-0")

	// Nothing to link to is not a matter of the memory.
	if s, err := Connect(t.Context(), path, 1<<20, logger); err == nil || errors.Is(err, ErrNoSharedMemory) {
		t.Errorf("Connect to a node that does not exist: %v, %v", s, err)
	}

	began := time.Now()
	r := &recorder{}
	s := connectReal(t, path, cast.node, logger, r)
	w, h := s.Size()
	t.Logf("connected after %s to node %d: %d by %d", time.Since(began), cast.node, w, h)
	if w == 0 || h == 0 {
		t.Fatalf("Size() = %d, %d", w, h)
	}

	cast.move(10, 10)
	await(t, s)
	t.Logf("first picture after %s", time.Since(began))
	var img screen.Image
	if err := s.Copy(&img); err != nil {
		t.Fatal(err)
	}
	if img.Width != w || img.Height != h {
		t.Errorf("the picture is %d by %d, want %d by %d", img.Width, img.Height, w, h)
	}
	blank := true
	for i := 0; i+3 < len(img.Pix); i += 4 {
		if img.Pix[i]|img.Pix[i+1]|img.Pix[i+2] != 0 {
			blank = false
			break
		}
	}
	if blank {
		t.Error("the picture is black")
	}

	pictures, began := 0, time.Now()
	for i := range 100 {
		cast.move(float64(100+5*i), 200)
		select {
		case <-s.Changed():
			pictures++
			if err := s.Copy(&img); err != nil {
				t.Fatal(err)
			}
		case <-time.After(33 * time.Millisecond):
		}
	}
	t.Logf("%d pictures in %s for 100 moves of the pointer", pictures, time.Since(began))
	if pictures < 20 {
		t.Errorf("%d pictures arrived for 100 moves of the pointer", pictures)
	}

	// The panel of GNOME Shell shows the time, so a new minute changes the
	// picture. The screen settles and stays still within one minute.
	if left := time.Minute - time.Duration(time.Now().UnixNano())%time.Minute; left < 5*time.Second {
		time.Sleep(left)
	}
	settle(s)
	busy := processorTime(t)
	select {
	case <-s.Changed():
		t.Error("a picture arrived while nothing changed")
	case <-time.After(2 * time.Second):
	}
	busy = processorTime(t) - busy
	t.Logf("%s of processor time in 2 s of a still screen", busy)
	if busy > 20*time.Millisecond {
		t.Errorf("a still screen took %s of processor time in 2 s", busy)
	}
	// The still picture can be read again.
	if err := s.Copy(&img); err != nil {
		t.Errorf("Copy of a still screen: %v", err)
	}

	// Mutter ends the recording, and its node with it. The picture stays
	// until Done is closed, which copies all the way through the end show.
	copies := make(chan error, 1)
	go func() {
		var img screen.Image
		for n := 0; ; n++ {
			err := s.Copy(&img)
			select {
			case <-s.Done():
				t.Logf("%d copies until the end", n)
				copies <- nil
				return
			default:
			}
			if err != nil {
				copies <- fmt.Errorf("copy %d before the end: %w", n, err)
				return
			}
		}
	}()
	if err := cast.session.Call(remoteDesktop+".Session.Stop", 0).Err; err != nil {
		t.Fatalf("Stop: %v", err)
	}
	select {
	case <-s.Done():
		t.Logf("ended with: %v", s.Err())
	case <-time.After(5 * time.Second):
		t.Error("the stream outlived its node")
		// Close ends the copies, which would otherwise wait for Done for
		// ever, so that the leak checks below still run.
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}
	if err := <-copies; err != nil {
		t.Error(err)
	}
	if err := s.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	r.passing.Wait()
	if left := mappedMemory(t); left != "" {
		t.Errorf("memory is still mapped:\n%s", left)
	}
	if now := openDescriptors(t); now > before {
		t.Errorf("%d descriptors are open, %d were before", now, before)
	}
}

// connectReal connects to the daemon, through a recorder when the exchange is
// to be recorded.
func connectReal(t *testing.T, path string, node uint32, logger *slog.Logger, r *recorder) *Stream {
	t.Helper()
	target := os.Getenv("PLEXD_RECORD_PIPEWIRE")
	if target == "" {
		s, err := Connect(t.Context(), path, node, logger)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	daemon, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	r.write(fmt.Sprintf("source=%d", node))
	s, err := open(t.Context(), r.between(t, daemon), node, bufferTimeout, logger)
	t.Cleanup(func() {
		if err := r.save(target); err != nil {
			t.Error(err)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	s.shared.RLock()
	defer s.shared.RUnlock()
	r.write(fmt.Sprintf("server_version=%d", s.own.load(activationServerVersion)))
	return s
}

func await(t *testing.T, s *Stream) {
	t.Helper()
	select {
	case <-s.Changed():
	case <-s.Done():
		t.Fatalf("the stream ended: %v", s.Err())
	case <-time.After(5 * time.Second):
		t.Fatal("no picture within 5 s")
	}
}

// settle waits until no picture arrived for half a second.
func settle(s *Stream) {
	for {
		select {
		case <-s.Changed():
		case <-time.After(500 * time.Millisecond):
			return
		}
	}
}

func processorTime(t *testing.T) time.Duration {
	t.Helper()
	var usage unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &usage); err != nil {
		t.Fatal(err)
	}
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}

func openDescriptors(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// mappedMemory returns the mappings of shared memory files.
func mappedMemory(t *testing.T) string {
	t.Helper()
	maps, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for line := range strings.Lines(string(maps)) {
		if strings.Contains(line, "/memfd:") {
			left = append(left, strings.TrimSpace(line))
		}
	}
	return strings.Join(left, "\n")
}
