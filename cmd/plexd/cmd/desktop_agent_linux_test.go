//go:build linux && (amd64 || arm64)

package cmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/frame"
	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// desktopAgentChild names the variable that makes a copy of the test binary run
// `plexd` with the arguments it holds, as the session helper runs the agent.
const desktopAgentChild = "PLEXD_TEST_DESKTOP_AGENT_ARGS"

// runAsDesktopAgentChild runs the command line desktopAgentChild holds and
// reports true when this process is such a copy.
func runAsDesktopAgentChild(t *testing.T) bool {
	args := os.Getenv(desktopAgentChild)
	if args == "" {
		return false
	}
	rootCmd.SetArgs(strings.Fields(args))
	if err := rootCmd.Execute(); err != nil {
		t.Fatal(err)
	}
	return true
}

// lockedBuffer collects what a child writes on stdout and stderr at once.
type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// startDesktopAgent starts `plexd desktop-agent args` in a copy of the test
// binary with one end of a socketpair as its fd 3, and returns the other end.
// The child gets no environment but the variable that makes it the agent.
func startDesktopAgent(t *testing.T, args string) (*exec.Cmd, *net.UnixConn, *lockedBuffer) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	mine := os.NewFile(uintptr(fds[0]), "helper")
	theirs := os.NewFile(uintptr(fds[1]), "agent")

	out := &lockedBuffer{}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	cmd.Env = []string{desktopAgentChild + "=desktop-agent " + args}
	cmd.ExtraFiles = []*os.File{theirs}
	cmd.Stdout, cmd.Stderr = out, out
	err = cmd.Start()
	_ = theirs.Close()
	if err != nil {
		_ = mine.Close()
		t.Fatal(err)
	}
	c, err := net.FileConn(mine)
	_ = mine.Close()
	if err != nil {
		t.Fatal(err)
	}
	conn := c.(*net.UnixConn)
	t.Cleanup(func() {
		_ = conn.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	// One key frame of the card under -race takes a few seconds on a loaded
	// host; nothing here may wait for ever.
	if err := conn.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	return cmd, conn, out
}

// expectMessage reads the next message and fails unless it has type want.
func expectMessage(t *testing.T, conn net.Conn, want frame.Type, out *lockedBuffer) []byte {
	t.Helper()
	got, payload, err := frame.Read(conn)
	if err != nil || got != want {
		t.Fatalf("the agent sent %q, %v; want %q\n%s", byte(got), err, byte(want), out)
	}
	return payload
}

// streamCard sends the setup of a card and a viewer, and checks that the agent
// answers with O and then a key frame.
func streamCard(t *testing.T, conn net.Conn, out *lockedBuffer) {
	t.Helper()
	w := frame.NewWriter(conn)
	if err := w.WriteJSON(frame.Setup, frame.SetupMessage{Display: frame.DisplayCard, Card: "the screen is locked"}); err != nil {
		t.Fatal(err)
	}
	expectMessage(t, conn, frame.Opened, out)
	if err := w.Write(frame.Start, nil); err != nil {
		t.Fatal(err)
	}
	keyFrame, _, data, err := frame.DecodeFrame(expectMessage(t, conn, frame.Frame, out))
	if err != nil || !keyFrame || len(data) == 0 {
		t.Fatalf("the first frame: key frame %v with %d bytes, %v; want a key frame", keyFrame, len(data), err)
	}
}

// expectEnd checks that the agent closed its end without another message and
// exited with status 0.
func expectEnd(t *testing.T, cmd *exec.Cmd, conn net.Conn, out *lockedBuffer) {
	t.Helper()
	if got, _, err := frame.Read(conn); !errors.Is(err, io.EOF) {
		t.Errorf("after the end the agent sent %q, %v; want io.EOF", byte(got), err)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("the agent exited with %v, want status 0\n%s", err, out)
	}
}

// The command is there for the session helper to start, and hidden from
// everyone else.
func TestDesktopAgentCmd_IsHidden(t *testing.T) {
	cmd, _, err := rootCmd.Find([]string{"desktop-agent"})
	if err != nil || cmd != desktopAgentCmd {
		t.Fatalf("rootCmd.Find(desktop-agent) = %v, %v; want the desktop agent", cmd, err)
	}
	if !cmd.Hidden {
		t.Error("desktop-agent is listed in the help")
	}
	if cmd.Flags().Lookup("card") == nil {
		t.Error("desktop-agent has no --card")
	}
	if cmd.Flags().Lookup("new-desktop") == nil {
		t.Error("desktop-agent has no --new-desktop")
	}
	if err := cmd.Args(cmd, []string{"x11"}); err == nil {
		t.Error("desktop-agent takes an argument; what to open travels on fd 3")
	}
}

// The agent as the helper starts a card: the setup on fd 3 gets O, the viewer a
// key frame, and a half-close by the helper ends the agent without another
// message.
func TestDesktopAgent_CardOnFd3(t *testing.T) {
	if runAsDesktopAgentChild(t) {
		return
	}
	cmd, conn, out := startDesktopAgent(t, "--card")
	streamCard(t, conn, out)
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	expectEnd(t, cmd, conn, out)
}

// SIGTERM, which systemd sends the helper's instance and its agents alike, ends
// the agent the way a stop from the helper does, and not by the signal's
// default action, which would leave the viewer's keys held down.
func TestDesktopAgent_StopsOnSIGTERM(t *testing.T) {
	if runAsDesktopAgentChild(t) {
		return
	}
	cmd, conn, out := startDesktopAgent(t, "--card")
	streamCard(t, conn, out)
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	expectEnd(t, cmd, conn, out)
}

// The card and a screen do not mix: the helper starts a card as nobody, and a
// screen as its user.
func TestDesktopAgentOpener_RefusesAMismatch(t *testing.T) {
	for _, tc := range []struct {
		name  string
		card  bool
		setup frame.SetupMessage
	}{
		{"--card with an X screen", true, frame.SetupMessage{Display: frame.DisplayX11, XDisplay: 0}},
		{"--card with a Wayland screen", true, frame.SetupMessage{Display: frame.DisplayWayland, Desktop: "GNOME"}},
		{"a card without --card", false, frame.SetupMessage{Display: frame.DisplayCard, Card: "the screen is locked"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend, err := desktopAgentOpener(tc.card, "", slog.New(slog.DiscardHandler))(t.Context(), tc.setup)
			if err == nil || backend != nil {
				t.Fatalf("open = %v, %v; want a refusal", backend, err)
			}
			if decline := (*desktop.DeclineError)(nil); errors.As(err, &decline) {
				t.Errorf("open = %v; want an error for the log, not a decline a viewer reads", err)
			}
		})
	}
}

func TestDesktopAgentOpener_UnknownDisplay(t *testing.T) {
	backend, err := desktopAgentOpener(false, "", slog.New(slog.DiscardHandler))(t.Context(), frame.SetupMessage{Display: "mir"})
	if err == nil || backend != nil || !strings.Contains(err.Error(), `"mir"`) {
		t.Fatalf("open = %v, %v; want an error that names the display", backend, err)
	}
}

func TestDesktopAgentOpener_Card(t *testing.T) {
	backend, err := desktopAgentOpener(true, "", slog.New(slog.DiscardHandler))(t.Context(), frame.SetupMessage{Display: frame.DisplayCard, Card: "the screen is locked"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backend.Close() }()
	var img screen.Image
	if err := backend.Grab(&img); err != nil || img.Width == 0 {
		t.Errorf("Grab = %v with a %dx%d picture, want the card", err, img.Width, img.Height)
	}
}

// Without a session bus, or with one that cannot be reached, the screen gets no
// notifier, and the agent says so once.
func TestConnectNotifier_WithoutABus(t *testing.T) {
	logs := newRecordingHandler()
	if n := connectNotifier(t.Context(), "", slog.New(logs)); n != nil {
		t.Errorf("connectNotifier(\"\") = %v, want nil", n)
	}
	if n := logs.countAt(slog.LevelInfo); n != 0 {
		t.Errorf("%d lines without a bus, want none", n)
	}

	address := "unix:path=" + filepath.Join(t.TempDir(), "bus")
	if n := connectNotifier(t.Context(), address, slog.New(logs)); n != nil {
		t.Errorf("connectNotifier(%q) = %v, want nil", address, n)
	}
	if n := logs.count(slog.LevelInfo, "no notification service on the session bus"); n != 1 {
		t.Errorf("logged %d times that the bus has no notification service, want 1", n)
	}
}

// closeOrder records the order in which the parts of a notified screen close.
type closeOrder struct {
	mu    sync.Mutex
	order []string
}

func (o *closeOrder) add(what string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.order = append(o.order, what)
}

func (o *closeOrder) take() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.order)
}

type closingScreen struct {
	screen.Backend
	order *closeOrder
	err   error
}

func (s closingScreen) Close() error { s.order.add("screen"); return s.err }

type closingNotifier struct {
	order *closeOrder
	err   error
}

func (n closingNotifier) Close() error { n.order.add("notifier"); return n.err }

// The screen may withdraw its notice through the notifier while it closes, so
// the notifier closes after it, and an error of either is returned.
func TestNotifiedBackend_ClosesTheNotifierAfterTheScreen(t *testing.T) {
	order := &closeOrder{}
	screenErr, notifierErr := errors.New("screen"), errors.New("notifier")
	b := notifiedBackend{
		Backend:  closingScreen{order: order, err: screenErr},
		notifier: closingNotifier{order: order, err: notifierErr},
	}
	err := b.Close()
	if got := order.take(); !slices.Equal(got, []string{"screen", "notifier"}) {
		t.Errorf("closed %v, want the screen and then the notifier", got)
	}
	if !errors.Is(err, screenErr) || !errors.Is(err, notifierErr) {
		t.Errorf("Close = %v, want both errors", err)
	}
}

// fakeSessionBus is a session bus with a notification service on a unix
// socket. It speaks as much of the wire protocol as a screen.Notifier needs: the
// handshake, Hello, GetCapabilities, Notify and CloseNotification.
type fakeSessionBus struct {
	listener net.Listener
	served   sync.WaitGroup

	mu     sync.Mutex
	conns  []net.Conn
	closed bool
}

// startFakeSessionBus starts a fake session bus and returns its address. It
// stops when the test ends.
func startFakeSessionBus(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bus")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	b := &fakeSessionBus{listener: listener}
	b.served.Add(1)
	go b.accept()
	t.Cleanup(func() {
		_ = listener.Close()
		b.mu.Lock()
		b.closed = true
		for _, conn := range b.conns {
			_ = conn.Close()
		}
		b.mu.Unlock()
		b.served.Wait()
	})
	return "unix:path=" + path
}

func (b *fakeSessionBus) accept() {
	defer b.served.Done()
	for {
		conn, err := b.listener.Accept()
		if err != nil {
			return
		}
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			_ = conn.Close()
			return
		}
		b.conns = append(b.conns, conn)
		b.served.Add(1)
		b.mu.Unlock()
		go func() {
			defer b.served.Done()
			defer func() { _ = conn.Close() }()
			serveFakeSessionBus(conn)
		}()
	}
}

func serveFakeSessionBus(conn net.Conn) {
	in := bufio.NewReader(conn)
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		answer := "REJECTED EXTERNAL\r\n"
		switch {
		case strings.HasPrefix(line, "AUTH EXTERNAL"):
			answer = "OK 0123456789abcdef0123456789abcdef\r\n"
		case strings.HasPrefix(line, "NEGOTIATE_UNIX_FD"):
			answer = "ERROR\r\n"
		case strings.HasPrefix(line, "BEGIN"):
			answerFakeSessionBus(conn, in)
			return
		}
		if _, err := io.WriteString(conn, answer); err != nil {
			return
		}
	}
}

// answerFakeSessionBus answers every method call until the connection ends.
func answerFakeSessionBus(conn net.Conn, in io.Reader) {
	var notifications uint32
	for {
		msg, err := dbus.DecodeMessage(in)
		if err != nil {
			return
		}
		var body []any
		switch member, _ := msg.Headers[dbus.FieldMember].Value().(string); member {
		case "Hello":
			body = []any{":1.7"}
		case "GetCapabilities":
			body = []any{[]string{"body", "actions"}}
		case "Notify":
			notifications++
			body = []any{notifications}
		}
		reply := &dbus.Message{Type: dbus.TypeMethodReply, Headers: map[dbus.HeaderField]dbus.Variant{
			dbus.FieldReplySerial: dbus.MakeVariant(msg.Serial()),
		}, Body: body}
		if len(body) > 0 {
			reply.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(body...))
		}
		if err := reply.EncodeTo(conn, binary.LittleEndian); err != nil {
			return
		}
	}
}

// standInScreen is the screen the stand-ins for x11.Connect and gnome.Connect
// return. It shows its notice through the notifier it was handed while it
// closes, as a real screen may withdraw its own then.
type standInScreen struct {
	screen.Backend
	notifier *screen.Notifier
	closed   int
	// closingNotice is what ShowNotice returned in Close.
	closingNotice error
}

func (s *standInScreen) Close() error {
	s.closed++
	if s.notifier != nil {
		s.closingNotice = s.notifier.ShowNotice()
	}
	return nil
}

// The opener connects a notifier to the session bus it was given and hands it
// to the screen. Closing what the opener returned closes the screen and then
// the notifier, which the screen may still use while it closes; a screen that
// does not open has the notifier closed at once; and without a bus no notifier
// is made. A closed notifier reaches the bus no more, so ShowNotice tells
// whether it was closed.
func TestDesktopAgentOpener_Notifier(t *testing.T) {
	x11Setup := frame.SetupMessage{Display: frame.DisplayX11, XDisplay: 10}
	gnomeSetup := frame.SetupMessage{Display: frame.DisplayWayland, Desktop: "GNOME"}
	refused := errors.New("the screen does not open")
	for _, tc := range []struct {
		name  string
		setup frame.SetupMessage
		// bus is whether the agent was given a session bus.
		bus bool
		// openErr is what the stand-in for the screen's Connect returns.
		openErr error
	}{
		{name: "X11 closes the screen and then the notifier", setup: x11Setup, bus: true},
		{name: "GNOME closes the screen and then the notifier", setup: gnomeSetup, bus: true},
		{name: "X11 that does not open closes the notifier", setup: x11Setup, bus: true, openErr: refused},
		{name: "GNOME that does not open closes the notifier", setup: gnomeSetup, bus: true, openErr: refused},
		{name: "X11 without a bus gets no notifier", setup: x11Setup},
		{name: "GNOME without a bus gets no notifier", setup: gnomeSetup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			address := ""
			if tc.bus {
				address = startFakeSessionBus(t)
			}
			oldNotifier, oldX11, oldGNOME := newNotifier, connectX11, connectGNOME
			t.Cleanup(func() { newNotifier, connectX11, connectGNOME = oldNotifier, oldX11, oldGNOME })

			var (
				asked     int
				made      []*screen.Notifier
				connected []string
				handed    *screen.Notifier
				opened    *standInScreen
			)
			newNotifier = func(ctx context.Context, busAddress string, logger *slog.Logger) (*screen.Notifier, error) {
				asked++
				n, err := screen.NewNotifier(ctx, busAddress, logger)
				if err != nil {
					return nil, err
				}
				made = append(made, n)
				t.Cleanup(func() { _ = n.Close() })
				return n, nil
			}
			open := func(display string, n *screen.Notifier) (screen.Backend, error) {
				connected = append(connected, display)
				handed = n
				if tc.openErr != nil {
					return nil, tc.openErr
				}
				opened = &standInScreen{notifier: n}
				return opened, nil
			}
			connectX11 = func(_ context.Context, _ frame.SetupMessage, n *screen.Notifier, _ *slog.Logger) (screen.Backend, error) {
				return open(frame.DisplayX11, n)
			}
			connectGNOME = func(_ context.Context, _ frame.SetupMessage, busAddress string, n *screen.Notifier, _ *slog.Logger) (screen.Backend, error) {
				if busAddress != address {
					t.Errorf("gnome.Connect got the bus %q, want %q", busAddress, address)
				}
				return open(frame.DisplayWayland, n)
			}

			backend, err := desktopAgentOpener(false, address, slog.New(slog.DiscardHandler))(t.Context(), tc.setup)
			if !slices.Equal(connected, []string{tc.setup.Display}) {
				t.Fatalf("connected to the screens %v, want %s", connected, tc.setup.Display)
			}
			if !tc.bus {
				if asked != 0 || handed != nil {
					t.Errorf("without a bus a notifier was asked for %d times and the screen got %v, want none", asked, handed)
				}
				if err != nil || backend != screen.Backend(opened) {
					t.Fatalf("open = %v, %v; want the screen itself", backend, err)
				}
				if err := backend.Close(); err != nil || opened.closed != 1 {
					t.Errorf("Close = %v and closed the screen %d times, want once", err, opened.closed)
				}
				return
			}
			if len(made) != 1 || handed != made[0] {
				t.Fatalf("made the notifiers %v and handed the screen %v, want one, handed on", made, handed)
			}
			notifier := made[0]
			if tc.openErr != nil {
				if !errors.Is(err, tc.openErr) || backend != nil {
					t.Fatalf("open = %v, %v; want the screen's error", backend, err)
				}
				if err := notifier.ShowNotice(); err == nil {
					t.Error("the notifier is still open after the screen did not open")
				}
				return
			}
			if err != nil || backend == nil {
				t.Fatalf("open = %v, %v; want the screen", backend, err)
			}
			if err := notifier.ShowNotice(); err != nil {
				t.Fatalf("the open screen's notifier does not reach the bus: %v", err)
			}
			if err := backend.Close(); err != nil {
				t.Errorf("Close = %v", err)
			}
			if opened.closed != 1 {
				t.Errorf("closed the screen %d times, want once", opened.closed)
			}
			if opened.closingNotice != nil {
				t.Errorf("the screen could not reach the bus through its notifier while it closed: %v", opened.closingNotice)
			}
			if err := notifier.ShowNotice(); err == nil {
				t.Error("the notifier is still open after Close")
			}
		})
	}
}

// notificationService is the notification service of a real session bus. It
// counts how often it was asked what it can do.
type notificationService struct {
	mu    sync.Mutex
	asked int
}

func (s *notificationService) GetCapabilities() ([]string, *dbus.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked++
	return []string{"body", "actions"}, nil
}

func (s *notificationService) timesAsked() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.asked
}

// startSessionBus starts a dbus-daemon of its own and returns its address.
func startSessionBus(t *testing.T) string {
	t.Helper()
	daemon := exec.Command("dbus-daemon", "--session", "--nofork", "--print-address=1", "--address=unix:path="+t.TempDir()+"/bus")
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
	return strings.TrimSpace(address)
}

// uniqueNames returns the connections the bus has, sorted.
func uniqueNames(t *testing.T, conn *dbus.Conn) []string {
	t.Helper()
	var names []string
	if err := conn.BusObject().Call("org.freedesktop.DBus.ListNames", 0).Store(&names); err != nil {
		t.Fatal(err)
	}
	names = slices.DeleteFunc(names, func(name string) bool { return !strings.HasPrefix(name, ":") })
	slices.Sort(names)
	return names
}

// TestDesktopAgentOpener_Notifier_Real opens a GNOME screen on a session bus
// with a notification service and no compositor. The agent connects its
// notifier to the bus it was given, the refusal names the session's desktop,
// and no connection to the bus stays behind.
func TestDesktopAgentOpener_Notifier_Real(t *testing.T) {
	if os.Getenv("PLEXD_TEST_REAL_DESKTOP") == "" {
		t.Skip("set PLEXD_TEST_REAL_DESKTOP=1 to run against a dbus-daemon")
	}
	address := startSessionBus(t)
	server, err := dbus.Connect(address)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	service := &notificationService{}
	if err := server.Export(service, "/org/freedesktop/Notifications", "org.freedesktop.Notifications"); err != nil {
		t.Fatal(err)
	}
	if reply, err := server.RequestName("org.freedesktop.Notifications", dbus.NameFlagDoNotQueue); err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("RequestName = %v, %v", reply, err)
	}
	before := uniqueNames(t, server)

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	backend, err := desktopAgentOpener(false, address, slog.New(slog.DiscardHandler))(ctx, frame.SetupMessage{Display: frame.DisplayWayland, Desktop: "KDE"})
	decline := (*desktop.DeclineError)(nil)
	if backend != nil || !errors.As(err, &decline) || decline.Reason != api.DesktopDeclineScreenUnavailable ||
		decline.Detail != "the Wayland compositor of this session (KDE) is not supported" {
		t.Fatalf("open = %v, %v; want the decline of an unsupported compositor", backend, err)
	}
	if n := service.timesAsked(); n != 1 {
		t.Errorf("the notification service was asked %d times what it can do, want 1", n)
	}
	deadline := time.Now().Add(10 * time.Second)
	for names := uniqueNames(t, server); !slices.Equal(names, before); names = uniqueNames(t, server) {
		if time.Now().After(deadline) {
			t.Fatalf("connections to the bus after the refusal: %v, want %v", names, before)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// errNewdesktopNoRealDesktop is what startNewDesktop returns in a test that put
// no stand-in in its place.
var errNewdesktopNoRealDesktop = errors.New("desktop agent: a test starts no real desktop")

// No test starts a real desktop: its Close kills every process of the cgroup
// the test runs in, a shell of the user on a developer's machine included. A
// test that needs a desktop puts a stand-in in place of startNewDesktop, and
// copies of the test binary that run the agent start from here as well.
func init() {
	startNewDesktop = func(context.Context, string, *slog.Logger) (startedDesktop, error) {
		return nil, errNewdesktopNoRealDesktop
	}
}

// TestDesktopAgent_TestsStartNoRealDesktop pins the guard above.
func TestDesktopAgent_TestsStartNoRealDesktop(t *testing.T) {
	if d, err := startNewDesktop(t.Context(), "auto", slog.New(slog.DiscardHandler)); d != nil || !errors.Is(err, errNewdesktopNoRealDesktop) {
		t.Fatalf("startNewDesktop = %v, %v; want the refusal of a test", d, err)
	}
}

// newdesktopFakeDesktop is a desktop the agent's tests start in place of one
// of package newdesktop.
type newdesktopFakeDesktop struct {
	setup frame.SetupMessage
	done  chan struct{}
	// err is set before done is closed.
	err      error
	order    *closeOrder
	closeErr error
	closed   atomic.Int32
}

func newdesktopNewFake(order *closeOrder) *newdesktopFakeDesktop {
	return &newdesktopFakeDesktop{
		setup: frame.SetupMessage{Display: frame.DisplayX11, XDisplay: 42, XCookie: []byte("0123456789abcdef")},
		done:  make(chan struct{}),
		order: order,
	}
}

func (d *newdesktopFakeDesktop) Setup() frame.SetupMessage { return d.setup }
func (d *newdesktopFakeDesktop) Done() <-chan struct{}     { return d.done }

func (d *newdesktopFakeDesktop) Err() error {
	select {
	case <-d.done:
		return d.err
	default:
		return nil
	}
}

func (d *newdesktopFakeDesktop) end(err error) {
	d.err = err
	close(d.done)
}

func (d *newdesktopFakeDesktop) Close() error {
	d.closed.Add(1)
	if d.order != nil {
		d.order.add("desktop")
	}
	return d.closeErr
}

// newdesktopFakeScreen is the screen of a new desktop in a test: a card, or
// nothing, that counts the notices and the questions asked of it, and ends
// when the test says so.
type newdesktopFakeScreen struct {
	screen.Backend
	notices, asks atomic.Int32
	done          chan struct{}
	// err is set before done is closed.
	err      error
	order    *closeOrder
	closeErr error
}

func newdesktopNewFakeScreen(backend screen.Backend, order *closeOrder) *newdesktopFakeScreen {
	return &newdesktopFakeScreen{Backend: backend, done: make(chan struct{}), order: order}
}

func (s *newdesktopFakeScreen) ShowNotice() error {
	s.notices.Add(1)
	return nil
}

func (s *newdesktopFakeScreen) Ask(context.Context, func()) (bool, error) {
	s.asks.Add(1)
	return false, screen.ErrCannotAsk
}

func (s *newdesktopFakeScreen) Done() <-chan struct{} { return s.done }

func (s *newdesktopFakeScreen) Err() error {
	select {
	case <-s.done:
		return s.err
	default:
		return nil
	}
}

func (s *newdesktopFakeScreen) end(err error) {
	s.err = err
	close(s.done)
}

func (s *newdesktopFakeScreen) Close() error {
	s.order.add("screen")
	if s.Backend != nil {
		_ = s.Backend.Close()
	}
	return s.closeErr
}

// newdesktopUseFakes puts start in place of startNewDesktop and connect in
// place of connectX11 for the test.
func newdesktopUseFakes(t *testing.T, start func(ctx context.Context, session string) (startedDesktop, error), connect func(setup frame.SetupMessage, notifier *screen.Notifier) (screen.Backend, error)) {
	t.Helper()
	oldStart, oldX11 := startNewDesktop, connectX11
	t.Cleanup(func() { startNewDesktop, connectX11 = oldStart, oldX11 })
	startNewDesktop = func(ctx context.Context, session string, _ *slog.Logger) (startedDesktop, error) {
		return start(ctx, session)
	}
	connectX11 = func(_ context.Context, setup frame.SetupMessage, notifier *screen.Notifier, _ *slog.Logger) (screen.Backend, error) {
		return connect(setup, notifier)
	}
}

// newdesktopSocketpair returns the two ends of a connection between a keeper
// and its agent.
func newdesktopSocketpair(t *testing.T) (keeper, agent *net.UnixConn) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	var conns []*net.UnixConn
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "end"+strconv.Itoa(i))
		c, err := net.FileConn(f)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		conn := c.(*net.UnixConn)
		t.Cleanup(func() { _ = conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
	}
	return conns[0], conns[1]
}

// newdesktopServe runs the agent of a new desktop on agent and returns what it
// returned.
func newdesktopServe(t *testing.T, agent net.Conn) <-chan error {
	t.Helper()
	served := make(chan error, 1)
	go func() { served <- serveNewDesktop(t.Context(), agent, "", slog.New(slog.DiscardHandler)) }()
	return served
}

func newdesktopAwait(t *testing.T, served <-chan error) error {
	t.Helper()
	select {
	case err := <-served:
		return err
	case <-time.After(2 * time.Minute):
		t.Fatal("the agent did not end")
		return nil
	}
}

// expectKeyFrame reads the next message and fails unless it is a key frame.
func expectKeyFrame(t *testing.T, conn net.Conn, out *lockedBuffer) {
	t.Helper()
	keyFrame, _, data, err := frame.DecodeFrame(expectMessage(t, conn, frame.Frame, out))
	if err != nil || !keyFrame || len(data) == 0 {
		t.Fatalf("a frame: key frame %v with %d bytes, %v; want a key frame", keyFrame, len(data), err)
	}
}

// Nobody sits at a new desktop, so its screen shows no notice and asks
// nothing, at the first Start and at one after a Pause, and the stream goes on.
// A setup that asks for approval, which the keeper never sends, opens the
// desktop all the same: approval_required does not apply to a new desktop.
func TestDesktopAgent_NewDesktopShowsNoNotice(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup frame.SetupMessage
		// before are the messages the agent sends before Opened.
		before []frame.Type
	}{
		{name: "the keeper's setup", setup: frame.SetupMessage{Display: frame.DisplayNew, Session: "xfce"}},
		// The screen's agent answers an approval it was not asked for with
		// Allowed, which plexd skips before Opened. It never sends Approval,
		// which would tell the viewer to wait for somebody.
		{name: "a setup that asks for approval", setup: frame.SetupMessage{Display: frame.DisplayNew, Session: "xfce", ApprovalRequired: true},
			before: []frame.Type{frame.Allowed}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			order := &closeOrder{}
			d := newdesktopNewFake(order)
			var (
				mu       sync.Mutex
				sessions []string
				setups   []frame.SetupMessage
				fake     *newdesktopFakeScreen
			)
			newdesktopUseFakes(t,
				func(_ context.Context, session string) (startedDesktop, error) {
					mu.Lock()
					defer mu.Unlock()
					sessions = append(sessions, session)
					return d, nil
				},
				func(setup frame.SetupMessage, notifier *screen.Notifier) (screen.Backend, error) {
					if notifier != nil {
						t.Error("the screen of a new desktop got a notifier")
					}
					card, err := screen.NewCard("a new desktop")
					if err != nil {
						return nil, err
					}
					mu.Lock()
					defer mu.Unlock()
					setups = append(setups, setup)
					fake = newdesktopNewFakeScreen(card, order)
					return fake, nil
				})

			keeper, agent := newdesktopSocketpair(t)
			served := newdesktopServe(t, agent)
			out := &lockedBuffer{}
			w := frame.NewWriter(keeper)
			if err := w.WriteJSON(frame.Setup, tc.setup); err != nil {
				t.Fatal(err)
			}
			for _, msg := range tc.before {
				expectMessage(t, keeper, msg, out)
			}
			expectMessage(t, keeper, frame.Opened, out)
			if err := w.Write(frame.Start, nil); err != nil {
				t.Fatal(err)
			}
			expectKeyFrame(t, keeper, out)
			// The keeper pauses the agent when the viewer leaves, and starts it
			// again for the next one, which asks for a key frame.
			for _, msg := range []frame.Type{frame.Pause, frame.Start, frame.KeyFrame} {
				if err := w.Write(msg, nil); err != nil {
					t.Fatal(err)
				}
			}
			expectKeyFrame(t, keeper, out)
			if err := keeper.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if got, _, err := frame.Read(keeper); !errors.Is(err, io.EOF) {
				t.Errorf("after the stop the agent sent %q, %v; want io.EOF", byte(got), err)
			}
			if err := newdesktopAwait(t, served); err != nil {
				t.Errorf("the agent returned %v, want nil", err)
			}

			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(sessions, []string{"xfce"}) {
				t.Errorf("started the desktops %q, want xfce once", sessions)
			}
			if len(setups) != 1 || !reflect.DeepEqual(setups[0], d.setup) {
				t.Errorf("the screen connected to %+v, want the desktop's %+v", setups, d.setup)
			}
			if n, m := fake.notices.Load(), fake.asks.Load(); n != 0 || m != 0 {
				t.Errorf("the screen was asked to show the notice %d times and to ask %d times, want neither", n, m)
			}
			if got := order.take(); len(got) < 2 || got[0] != "screen" || got[1] != "desktop" {
				t.Errorf("closed %v, want the screen and then the desktop", got)
			}
		})
	}
}

// newdesktopAwaitUnread waits until a message of the agent is in conn's receive
// queue, and leaves it there.
func newdesktopAwaitUnread(t *testing.T, conn *net.UnixConn) {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var n int
	var peekErr error
	err = raw.Read(func(fd uintptr) bool {
		var b [1]byte
		n, _, peekErr = syscall.Recvfrom(int(fd), b[:], syscall.MSG_PEEK)
		return !errors.Is(peekErr, syscall.EAGAIN)
	})
	if err != nil || peekErr != nil || n != 1 {
		t.Fatalf("waiting for a message of the agent: %d bytes, %v, %v", n, err, peekErr)
	}
}

// The agent of a new desktop takes its connection from fd 0, as the unit
// passes it, and bounds its threads itself. A connection that ends, as the
// keeper's does when it is killed, ends the desktop too. A keeper killed while
// a message of the agent is still unread resets the connection instead of
// closing it, which is the agent's stop all the same: it exits with status 0,
// so that its unit does not fail.
func TestDesktopAgent_NewDesktopOnFd0(t *testing.T) {
	const recordEnv = "PLEXD_TEST_NEWDESKTOP_AGENT_RECORD"
	record := func(line string) {
		f, err := os.OpenFile(os.Getenv(recordEnv), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = f.Close() }()
		if _, err := fmt.Fprintln(f, line); err != nil {
			t.Error(err)
		}
	}
	newdesktopUseFakes(t,
		func(_ context.Context, session string) (startedDesktop, error) {
			record("start " + session)
			return &newdesktopRecordingDesktop{newdesktopFakeDesktop: newdesktopNewFake(nil), record: record}, nil
		},
		func(frame.SetupMessage, *screen.Notifier) (screen.Backend, error) {
			return screen.NewCard("a new desktop")
		})
	if runAsDesktopAgentChild(t) {
		return
	}

	for _, tc := range []struct {
		name string
		// unread leaves the agent's key frame unread when the keeper goes
		// away, so that the agent reads ECONNRESET instead of EOF.
		unread bool
	}{
		{name: "the keeper read every message"},
		{name: "a message of the agent is unread", unread: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			mine := os.NewFile(uintptr(fds[0]), "keeper")
			theirs := os.NewFile(uintptr(fds[1]), "agent")
			path := filepath.Join(t.TempDir(), "record")
			out := &lockedBuffer{}
			cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
			// GOMAXPROCS=7 is what the child runs with unless the agent bounds
			// its threads itself. Without it the child would take the default
			// of the host, which is 2 on a host with two CPUs, and prove
			// nothing there.
			cmd.Env = []string{desktopAgentChild + "=desktop-agent --new-desktop", recordEnv + "=" + path, "GOMAXPROCS=7"}
			cmd.Stdin = theirs
			cmd.Stdout, cmd.Stderr = out, out
			err = cmd.Start()
			_ = theirs.Close()
			if err != nil {
				_ = mine.Close()
				t.Fatal(err)
			}
			c, err := net.FileConn(mine)
			_ = mine.Close()
			if err != nil {
				t.Fatal(err)
			}
			conn := c.(*net.UnixConn)
			t.Cleanup(func() {
				_ = conn.Close()
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			})
			if err := conn.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
				t.Fatal(err)
			}

			w := frame.NewWriter(conn)
			if err := w.WriteJSON(frame.Setup, frame.SetupMessage{Display: frame.DisplayNew, Session: "xfce"}); err != nil {
				t.Fatal(err)
			}
			expectMessage(t, conn, frame.Opened, out)
			if err := w.Write(frame.Start, nil); err != nil {
				t.Fatal(err)
			}
			if tc.unread {
				newdesktopAwaitUnread(t, conn)
			} else {
				expectKeyFrame(t, conn, out)
			}
			// The keeper goes away without a word.
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Wait(); err != nil {
				t.Fatalf("the agent exited with %v, want status 0\n%s", err, out)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			if len(lines) < 2 || lines[0] != "start xfce" || slices.ContainsFunc(lines[1:], func(l string) bool { return l != "close with GOMAXPROCS 2" }) {
				t.Errorf("the agent did %q, want the start of xfce and the close of the desktop with GOMAXPROCS 2\n%s", lines, out)
			}
		})
	}
}

// newdesktopGoneKeeper is the agent's end of the connection to a keeper that
// went away after its setup: a write fails with EPIPE, and a read waits until
// the agent closes the connection.
type newdesktopGoneKeeper struct {
	setup     bytes.Reader
	closed    chan struct{}
	closeOnce sync.Once
}

func newdesktopNewGoneKeeper(t *testing.T, setup frame.SetupMessage) *newdesktopGoneKeeper {
	t.Helper()
	var buf bytes.Buffer
	if err := frame.NewWriter(&buf).WriteJSON(frame.Setup, setup); err != nil {
		t.Fatal(err)
	}
	c := &newdesktopGoneKeeper{closed: make(chan struct{})}
	c.setup.Reset(buf.Bytes())
	return c
}

// Read is called by the agent's reader alone.
func (c *newdesktopGoneKeeper) Read(p []byte) (int, error) {
	if c.setup.Len() > 0 {
		return c.setup.Read(p)
	}
	<-c.closed
	return 0, net.ErrClosed
}

func (c *newdesktopGoneKeeper) Write([]byte) (int, error) {
	return 0, &net.OpError{Op: "write", Net: "unix", Err: os.NewSyscallError("write", syscall.EPIPE)}
}

func (c *newdesktopGoneKeeper) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

// The unit of a new desktop runs the agent from a shell, its main process, so
// a stop or a kill of the unit reaches the shell alone. The agent ends with
// the shell all the same: it ends its desktop and closes its connection once
// the shell was killed, while the keeper's end of the connection stays open.
func TestDesktopAgent_NewDesktopEndsWithItsShell(t *testing.T) {
	const recordEnv = "PLEXD_TEST_NEWDESKTOP_SHELL_RECORD"
	record := func(line string) {
		f, err := os.OpenFile(os.Getenv(recordEnv), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = f.Close() }()
		if _, err := fmt.Fprintln(f, line); err != nil {
			t.Error(err)
		}
	}
	newdesktopUseFakes(t,
		func(_ context.Context, session string) (startedDesktop, error) {
			record("start " + session)
			return &newdesktopRecordingDesktop{newdesktopFakeDesktop: newdesktopNewFake(nil), record: record}, nil
		},
		func(frame.SetupMessage, *screen.Notifier) (screen.Backend, error) {
			return screen.NewCard("a new desktop")
		})
	if runAsDesktopAgentChild(t) {
		return
	}

	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	mine := os.NewFile(uintptr(fds[0]), "keeper")
	theirs := os.NewFile(uintptr(fds[1]), "agent")
	dir := t.TempDir()
	path := filepath.Join(dir, "record")
	// The agent writes into a file, not into a pipe the test copies from: the
	// agent holds the pipe, and the wait for the shell would wait for the
	// agent too. A failure shows what it wrote.
	outFile, err := os.Create(filepath.Join(dir, "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = outFile.Close() }()
	t.Cleanup(func() {
		if output, _ := os.ReadFile(outFile.Name()); t.Failed() {
			t.Logf("the agent wrote:\n%s", output)
		}
	})
	argv := desktopUnitShell(os.Args[0], "-test.run=^"+t.Name()+"$")
	shell := exec.Command(argv[0], argv[1:]...)
	shell.Env = []string{desktopAgentChild + "=desktop-agent --new-desktop", recordEnv + "=" + path}
	shell.Stdin = theirs
	shell.Stdout, shell.Stderr = outFile, outFile
	err = shell.Start()
	_ = theirs.Close()
	if err != nil {
		_ = mine.Close()
		t.Fatal(err)
	}
	c, err := net.FileConn(mine)
	_ = mine.Close()
	if err != nil {
		t.Fatal(err)
	}
	conn := c.(*net.UnixConn)
	// Closing the keeper's end ends an agent that outlived its shell.
	t.Cleanup(func() {
		_ = conn.Close()
		_ = shell.Process.Kill()
		_ = shell.Wait()
	})
	if err := conn.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
		t.Fatal(err)
	}

	w := frame.NewWriter(conn)
	if err := w.WriteJSON(frame.Setup, frame.SetupMessage{Display: frame.DisplayNew, Session: "xfce"}); err != nil {
		t.Fatal(err)
	}
	expectMessage(t, conn, frame.Opened, &lockedBuffer{})
	if err := w.Write(frame.Start, nil); err != nil {
		t.Fatal(err)
	}
	expectKeyFrame(t, conn, &lockedBuffer{})

	if err := shell.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = shell.Wait()
	// The agent holds the other end of the connection now, and nothing else
	// does: the end of the stream is the end of the agent.
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, conn); err != nil {
		t.Fatalf("the agent did not end with its shell: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The screen's end closes the desktop, and the agent's end closes it again.
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) < 2 || lines[0] != "start xfce" || slices.ContainsFunc(lines[1:], func(l string) bool { return !strings.HasPrefix(l, "close ") }) {
		t.Errorf("the agent did %q, want the start of xfce and the close of the desktop", lines)
	}
}

// A write to a keeper that is gone fails with EPIPE, which is the agent's stop
// as the end of the keeper's connection is: the agent ends the desktop and
// returns nil.
func TestDesktopAgent_NewDesktopBrokenPipeIsAStop(t *testing.T) {
	d := newdesktopNewFake(nil)
	newdesktopUseFakes(t,
		func(context.Context, string) (startedDesktop, error) { return d, nil },
		func(frame.SetupMessage, *screen.Notifier) (screen.Backend, error) {
			return screen.NewCard("a new desktop")
		})
	conn := newdesktopNewGoneKeeper(t, frame.SetupMessage{Display: frame.DisplayNew, Session: "xfce"})
	served := make(chan error, 1)
	go func() { served <- serveNewDesktop(t.Context(), conn, "", slog.New(slog.DiscardHandler)) }()
	if err := newdesktopAwait(t, served); err != nil {
		t.Errorf("the agent returned %v, want nil", err)
	}
	if n := d.closed.Load(); n == 0 {
		t.Error("the desktop was not closed")
	}
}

// newdesktopRecordingDesktop is a fake desktop that writes down its Close, in
// a copy of the test binary where the test cannot look.
type newdesktopRecordingDesktop struct {
	*newdesktopFakeDesktop
	record func(string)
}

func (d *newdesktopRecordingDesktop) Close() error {
	d.record("close with GOMAXPROCS " + strconv.Itoa(runtime.GOMAXPROCS(0)))
	return d.newdesktopFakeDesktop.Close()
}

// A desktop that does not start, a screen that does not open on it and a
// setup of another display each end the agent with a refusal, and a desktop
// that started is ended.
func TestDesktopAgent_NewDesktopRefusals(t *testing.T) {
	declined := &desktop.DeclineError{Reason: api.DesktopDeclineNewDesktopUnavailable, Detail: "Xvfb is not installed"}
	for _, tc := range []struct {
		name    string
		setup   frame.SetupMessage
		start   error
		connect error
		want    frame.End
		// started is whether a desktop started, which has to end.
		started bool
	}{
		{name: "the desktop does not start", setup: frame.SetupMessage{Display: frame.DisplayNew, Session: "auto"}, start: declined,
			want: frame.End{Kind: frame.EndDeclined, Reason: api.DesktopDeclineNewDesktopUnavailable, Detail: "Xvfb is not installed"}},
		{name: "the screen does not open", setup: frame.SetupMessage{Display: frame.DisplayNew, Session: "auto"}, connect: errors.New("no X server"),
			want:    frame.End{Kind: frame.EndDeclined, Reason: api.DesktopDeclineScreenUnavailable, Detail: "the session helper could not open the screen"},
			started: true},
		{name: "the setup names an X screen", setup: frame.SetupMessage{Display: frame.DisplayX11, XDisplay: 0},
			want: frame.End{Kind: frame.EndDeclined, Reason: api.DesktopDeclineScreenUnavailable, Detail: "the session helper could not open the screen"}},
		{name: "the setup names a card", setup: frame.SetupMessage{Display: frame.DisplayCard, Card: "the screen is locked"},
			want: frame.End{Kind: frame.EndDeclined, Reason: api.DesktopDeclineScreenUnavailable, Detail: "the session helper could not open the screen"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newdesktopNewFake(nil)
			var starts atomic.Int32
			newdesktopUseFakes(t,
				func(context.Context, string) (startedDesktop, error) {
					starts.Add(1)
					if tc.start != nil {
						return nil, tc.start
					}
					return d, nil
				},
				func(frame.SetupMessage, *screen.Notifier) (screen.Backend, error) {
					return nil, tc.connect
				})
			keeper, agent := newdesktopSocketpair(t)
			served := newdesktopServe(t, agent)
			out := &lockedBuffer{}
			if err := frame.NewWriter(keeper).WriteJSON(frame.Setup, tc.setup); err != nil {
				t.Fatal(err)
			}
			var end frame.End
			if err := json.Unmarshal(expectMessage(t, keeper, frame.Ended, out), &end); err != nil {
				t.Fatal(err)
			}
			if end != tc.want {
				t.Errorf("the agent ended with %+v, want %+v", end, tc.want)
			}
			if err := newdesktopAwait(t, served); err != nil {
				t.Errorf("the agent returned %v, want nil", err)
			}
			if tc.setup.Display != frame.DisplayNew && starts.Load() != 0 {
				t.Error("a desktop started for another display")
			}
			if n := d.closed.Load(); tc.started != (n > 0) {
				t.Errorf("the desktop was closed %d times; started %v", n, tc.started)
			}
		})
	}
}

// The screen of a new desktop ends when the desktop does, and with its reason,
// also when the X11 backend learns first that its server went away.
func TestDesktopAgent_NewDesktopEndsWithTheDesktop(t *testing.T) {
	desktopEnded := errors.New("the X session xfce ended (status 0)")
	screenEnded := &desktop.DeclineError{Reason: api.DesktopDeclineScreenUnavailable, Detail: "the X server of display :42 closed the connection"}
	for _, tc := range []struct {
		name string
		// desktopAfter and screenAfter are when each ends, negative for never.
		desktopAfter, screenAfter time.Duration
		want                      error
		// ended is how long after the start the screen ends.
		ended time.Duration
	}{
		{"the desktop ends", time.Second, -1, desktopEnded, time.Second},
		{"the desktop ends first", time.Second, 2 * time.Second, desktopEnded, time.Second},
		{"the screen ends, and the desktop within the grace", time.Second + newDesktopEndGrace/2, time.Second, desktopEnded, time.Second + newDesktopEndGrace/2},
		{"the screen ends alone", -1, time.Second, screenEnded, time.Second + newDesktopEndGrace},
		{"the desktop ends after the grace", time.Second + 2*newDesktopEndGrace, time.Second, screenEnded, time.Second + newDesktopEndGrace},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				order := &closeOrder{}
				d := newdesktopNewFake(order)
				fake := newdesktopNewFakeScreen(nil, order)
				s := newNewDesktopScreen(fake, d)
				began := time.Now()
				if tc.desktopAfter >= 0 {
					time.AfterFunc(tc.desktopAfter, func() { d.end(desktopEnded) })
				}
				if tc.screenAfter >= 0 {
					time.AfterFunc(tc.screenAfter, func() { fake.end(screenEnded) })
				}
				done := s.Done()
				if s.Done() != done {
					t.Error("Done returned two channels")
				}
				if s.Err() != nil {
					t.Errorf("Err = %v before the end", s.Err())
				}
				<-done
				if took := time.Since(began); took != tc.ended {
					t.Errorf("the screen ended after %v, want %v", took, tc.ended)
				}
				if err := s.Err(); err != tc.want {
					t.Errorf("Err = %v, want %v", err, tc.want)
				}
				// Let the later end happen before the bubble ends.
				time.Sleep(3 * time.Second)
				if err := s.Close(); err != nil {
					t.Errorf("Close = %v", err)
				}
			})
		})
	}
}

// Close closes the screen and then the desktop, and returns the errors of
// both. A screen closed before it ended leaves nothing running.
func TestDesktopAgent_NewDesktopClosesTheScreenFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		order := &closeOrder{}
		d := newdesktopNewFake(order)
		d.closeErr = errors.New("desktop")
		fake := newdesktopNewFakeScreen(nil, order)
		fake.closeErr = errors.New("screen")
		s := newNewDesktopScreen(fake, d)
		err := s.Close()
		if got := order.take(); !slices.Equal(got, []string{"screen", "desktop"}) {
			t.Errorf("closed %v, want the screen and then the desktop", got)
		}
		if !errors.Is(err, fake.closeErr) || !errors.Is(err, d.closeErr) {
			t.Errorf("Close = %v, want both errors", err)
		}
		// The agent may close a screen twice.
		_ = s.Close()
		synctest.Wait()
		select {
		case <-s.Done():
			t.Error("a screen that was closed ended on its own")
		default:
		}
	})
}

// The agent ends a desktop that a start brought up after the agent gave up
// waiting for it, and starts none once it ends.
func TestDesktopAgent_NewDesktopStartedLateIsClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := newdesktopNewFake(nil)
		release := make(chan struct{})
		var starts atomic.Int32
		oldStart := startNewDesktop
		defer func() { startNewDesktop = oldStart }()
		startNewDesktop = func(context.Context, string, *slog.Logger) (startedDesktop, error) {
			starts.Add(1)
			<-release
			return d, nil
		}
		kept := &keptDesktop{}
		started := make(chan struct{})
		go func() {
			defer close(started)
			if _, err := kept.start(context.Background(), "xfce", slog.New(slog.DiscardHandler)); err != nil {
				t.Error(err)
			}
		}()
		synctest.Wait()
		closed := make(chan error, 1)
		go func() { closed <- kept.close() }()
		synctest.Wait()
		select {
		case err := <-closed:
			t.Fatalf("close returned %v while a start was under way", err)
		default:
		}
		close(release)
		if err := <-closed; err != nil {
			t.Errorf("close = %v", err)
		}
		<-started
		if n := d.closed.Load(); n != 1 {
			t.Errorf("the desktop that came late was closed %d times, want once", n)
		}
		if late, err := kept.start(context.Background(), "xfce", slog.New(slog.DiscardHandler)); late != nil || err == nil {
			t.Errorf("a start after the end = %v, %v; want a refusal", late, err)
		}
		if n := starts.Load(); n != 1 {
			t.Errorf("started %d desktops, want 1", n)
		}
	})
}

// --card and --new-desktop name two agents of their own.
func TestDesktopAgent_CardAndNewDesktopExcludeEachOther(t *testing.T) {
	t.Cleanup(func() {
		for _, name := range []string{"card", "new-desktop"} {
			f := desktopAgentCmd.Flags().Lookup(name)
			_ = f.Value.Set("false")
			f.Changed = false
		}
	})
	_, err := executeCmd(t, "desktop-agent", "--card", "--new-desktop")
	if err == nil || err.Error() != "desktop agent: --card and --new-desktop exclude each other" {
		t.Fatalf("desktop-agent --card --new-desktop = %v, want the refusal", err)
	}
}
