//go:build linux && (amd64 || arm64)

package cmd

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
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
