//go:build linux && (amd64 || arm64)

package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"github.com/plexsphere/plexd/internal/desktop/frame"
	"github.com/plexsphere/plexd/internal/desktop/newdesktop"
	"github.com/plexsphere/plexd/internal/desktop/screen"
	"github.com/plexsphere/plexd/internal/desktop/screen/gnome"
	"github.com/plexsphere/plexd/internal/desktop/screen/x11"
)

var (
	desktopAgentCard       bool
	desktopAgentNewDesktop bool
)

// newNotifier, connectX11, connectGNOME and startNewDesktop indirect what the
// opener builds a screen from, so that tests can stand in for the session bus,
// the X server, GNOME Shell and a new desktop.
var (
	newNotifier     = screen.NewNotifier
	connectX11      = x11.Connect
	connectGNOME    = gnome.Connect
	startNewDesktop = func(ctx context.Context, session string, logger *slog.Logger) (startedDesktop, error) {
		d, err := newdesktop.Start(ctx, session, logger)
		if err != nil {
			// A nil *newdesktop.Desktop in the interface would not compare
			// equal to nil.
			return nil, err
		}
		return d, nil
	}
)

// startedDesktop is a desktop the agent started, as package newdesktop starts
// one.
type startedDesktop interface {
	// Setup is the screen of the desktop, for the backend to connect to.
	Setup() frame.SetupMessage
	// Done is closed when the desktop ended, and Err says why.
	Done() <-chan struct{}
	Err() error
	// Close ends the desktop and every process in it.
	Close() error
}

// newDesktopEndGrace is how long the screen of a new desktop that ended waits
// for the desktop to say why. The X11 backend learns that its server closed
// the connection before the agent learns that the server ended.
const newDesktopEndGrace = 200 * time.Millisecond

var desktopAgentCmd = &cobra.Command{
	Use:   "desktop-agent",
	Short: "Serve the screen of a desktop session",
	Long: "Serve the screen of a desktop session to the session helper on fd 3: read\n" +
		"which screen to open, ask the person at it for approval when the session\n" +
		"needs it, then send its picture and put the viewer's keys, pointer and\n" +
		"clipboard on it until the helper stops the agent. Keys and buttons the\n" +
		"viewer still holds are released on every way out, SIGTERM included.\n\n" +
		"It is not run by hand. plexd session-helper starts it as the user whose\n" +
		"session is on seat0, and with --card as nobody, to show a picture that says\n" +
		"why the screen cannot be read. With --new-desktop it runs from a shell, the\n" +
		"main process of the unit a keeper of a new desktop starts: it serves the\n" +
		"keeper on fd 0, starts the desktop itself, shows no notice, ends with the\n" +
		"shell and ends the desktop when it ends.",
	Hidden:       true,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runDesktopAgent,
}

func init() {
	desktopAgentCmd.Flags().BoolVar(&desktopAgentCard, "card", false, "show the card the helper sends instead of a screen")
	desktopAgentCmd.Flags().BoolVar(&desktopAgentNewDesktop, "new-desktop", false, "start the desktop the keeper names and serve it on fd 0")
	rootCmd.AddCommand(desktopAgentCmd)
}

// runDesktopAgent serves the helper's connection on fd 3, or with --new-desktop
// the keeper's on fd 0. The agent takes nothing from its command line but its
// two flags. Its log goes to stderr, which the helper hands on to its own
// journal, and the unit of a new desktop to the system's.
//
// The agent of a screen reads DBUS_SESSION_BUS_ADDRESS from its environment,
// on GNOME also XDG_RUNTIME_DIR for PipeWire's socket, and through the Go
// runtime GOMAXPROCS. What to open, the X cookie among it, comes on the
// connection, so that neither /proc nor ps shows it.
//
// With --new-desktop the connection names the session only. The agent reads
// the environment PAM's login service gave the unit, XDG_RUNTIME_DIR, PATH,
// XDG_DATA_DIRS and DBUS_SESSION_BUS_ADDRESS among it, and passes it on to
// the desktop, so it sets GOMAXPROCS itself. It makes the X cookie itself and
// keeps it in a 0600 authority file in XDG_RUNTIME_DIR, whose path Xvfb's
// -auth and the X session's XAUTHORITY name. The cookie is on no command line,
// but the file stays behind when the agent is killed before it closed the
// desktop.
func runDesktopAgent(cmd *cobra.Command, _ []string) error {
	if desktopAgentCard && desktopAgentNewDesktop {
		return errors.New("desktop agent: --card and --new-desktop exclude each other")
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	// The agent wants the socket as a net.Conn. A Read that waits on it returns
	// once it is closed, which the agent needs to end while the helper is silent;
	// a Read on an os.File around a blocking descriptor would not return.
	var fd int
	var f *os.File
	if desktopAgentNewDesktop {
		// The unit passes no variable of plexd's own, because the whole
		// desktop inherits its environment, so the agent bounds its threads
		// as the helper does through GOMAXPROCS for a screen's agent.
		runtime.GOMAXPROCS(2)
		// systemd passes the keeper's socket as the unit's standard input.
		// net.FileConn takes a copy, and fd 0 is closed with os.Stdin: the
		// programs of the desktop get /dev/null there.
		fd, f = 0, os.Stdin
	} else {
		fd, f = 3, os.NewFile(3, "plexd-desktop-agent")
	}
	conn, err := net.FileConn(f)
	f.Close()
	if err != nil {
		return fmt.Errorf("desktop agent: fd %d: %w", fd, err)
	}
	ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	busAddress := os.Getenv("DBUS_SESSION_BUS_ADDRESS")
	if desktopAgentNewDesktop {
		if err := endWithItsShell(); err != nil {
			conn.Close()
			return fmt.Errorf("desktop agent: %w", err)
		}
		return serveNewDesktop(ctx, conn, busAddress, logger)
	}
	return screen.Run(ctx, conn, desktopAgentOpener(desktopAgentCard, busAddress, logger), logger)
}

// endWithItsShell has the kernel send the agent SIGTERM once its parent ended,
// which the agent takes as a stop. The unit of a new desktop runs the agent
// from a shell, its main process (desktopUnitShell), so a stop or a kill of the
// unit reaches the shell alone: the agent runs in the scope of its logind
// session, outside the unit's cgroup. The signal belongs to the thread that
// asks for it, so that thread stays the main goroutine's for the rest of the
// agent's run. A parent that ended before the agent asked is caught by the
// second look at the parent's id.
func endWithItsShell() error {
	runtime.LockOSThread()
	parent := os.Getppid()
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGTERM), 0, 0, 0); err != nil {
		return fmt.Errorf("ask for the parent's death signal: %w", err)
	}
	if os.Getppid() != parent {
		return errors.New("the shell that runs the agent ended")
	}
	return nil
}

// serveNewDesktop runs the agent of a new desktop on conn, and ends the desktop
// after the agent ended. The end of the desktop waits for its processes and
// kills its cgroup, which takes longer than the agent's end may: Run gives the
// screen's Close a fraction of a second. So it is closed here again, after
// Run, with whatever time the keeper leaves the unit. A desktop that came after
// Run gave up waiting for it is closed here too.
//
// The end of the keeper's connection is the agent's stop, however it ends. A
// keeper that is killed while a message of the agent is still unread in its
// socket resets the connection, and the agent reads ECONNRESET instead of EOF;
// a write to a keeper that is gone fails with EPIPE. Neither fails the agent:
// it exits with status 0, because a unit whose main process failed stays
// loaded as failed, and no keeper is left to reset it.
func serveNewDesktop(ctx context.Context, conn io.ReadWriteCloser, busAddress string, logger *slog.Logger) error {
	kept := &keptDesktop{}
	err := screen.Run(ctx, conn, startedDesktopOpener(kept, busAddress, logger), logger)
	if closeErr := kept.close(); closeErr != nil {
		logger.Warn("the new desktop did not end cleanly", "component", "desktop", "error", closeErr)
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		logger.Info("the keeper's connection ended", "component", "desktop", "error", err)
		return nil
	}
	return err
}

// keptDesktop is the desktop the agent started, which it ends when it ends.
type keptDesktop struct {
	mu      sync.Mutex
	desktop startedDesktop
	closed  bool
	// starting counts the starts under way, which close waits for.
	starting sync.WaitGroup
}

// start starts the desktop session names and keeps it. It refuses once the
// agent ends.
func (k *keptDesktop) start(ctx context.Context, session string, logger *slog.Logger) (startedDesktop, error) {
	k.mu.Lock()
	if k.closed {
		k.mu.Unlock()
		return nil, errors.New("desktop agent: the agent ends before the desktop started")
	}
	k.starting.Add(1)
	k.mu.Unlock()
	defer k.starting.Done()

	d, err := startNewDesktop(ctx, session, logger)
	if err != nil {
		return nil, err
	}
	k.mu.Lock()
	k.desktop = d
	k.mu.Unlock()
	return d, nil
}

// close waits for a start under way, which ends with the context Run gave it,
// and closes the desktop.
func (k *keptDesktop) close() error {
	k.mu.Lock()
	k.closed = true
	k.mu.Unlock()
	k.starting.Wait()
	k.mu.Lock()
	d := k.desktop
	k.mu.Unlock()
	if d == nil {
		return nil
	}
	return d.Close()
}

// startedDesktopOpener returns the screen.Opener of the agent of a new desktop.
// It starts the desktop the keeper's setup names, connects the X11 or the GNOME
// backend to it, and returns a newDesktopScreen. The screen gets no notifier:
// a notice would reach the desktop's own notification service and be in the
// picture. A setup of any other display is refused.
func startedDesktopOpener(kept *keptDesktop, busAddress string, logger *slog.Logger) screen.Opener {
	return func(ctx context.Context, setup frame.SetupMessage) (screen.Backend, error) {
		if setup.Display != frame.DisplayNew {
			return nil, fmt.Errorf("desktop agent: the setup names the display %q, and --new-desktop is set", setup.Display)
		}
		d, err := kept.start(ctx, setup.Session, logger)
		if err != nil {
			return nil, err
		}
		// A screen that does not open leaves the desktop to kept, which
		// closes it after Run.
		backend, err := openScreen(ctx, d.Setup(), busAddress, nil, logger)
		if err != nil {
			return nil, err
		}
		return newNewDesktopScreen(backend, d), nil
	}
}

// newDesktopScreen is the screen of a new desktop. Nobody sits at the desktop,
// so it shows no notice and asks nothing. It ends when the desktop ends, and
// its Close ends the desktop after the screen.
type newDesktopScreen struct {
	screen.Backend
	desktop startedDesktop

	done     chan struct{}
	quit     chan struct{}
	quitOnce sync.Once
	mu       sync.Mutex
	// err is set before done is closed.
	err error
}

func newNewDesktopScreen(backend screen.Backend, d startedDesktop) *newDesktopScreen {
	s := &newDesktopScreen{Backend: backend, desktop: d, done: make(chan struct{}), quit: make(chan struct{})}
	go s.watch()
	return s
}

// watch closes done when the screen or the desktop ended, and keeps why. When
// the screen ends first, the desktop's reason wins if it comes within
// newDesktopEndGrace: "Xvfb ended (status 1)" says more than that the X server
// closed the connection.
func (s *newDesktopScreen) watch() {
	var err error
	select {
	case <-s.desktop.Done():
		err = s.desktop.Err()
	case <-s.Backend.Done():
		timer := time.NewTimer(newDesktopEndGrace)
		defer timer.Stop()
		select {
		case <-s.desktop.Done():
			err = s.desktop.Err()
		case <-timer.C:
			err = s.Backend.Err()
		case <-s.quit:
			return
		}
	case <-s.quit:
		return
	}
	s.mu.Lock()
	s.err = err
	s.mu.Unlock()
	close(s.done)
}

// ShowNotice shows nothing: nobody sits at a new desktop, and the notice would
// be in the picture.
func (s *newDesktopScreen) ShowNotice() error { return nil }

// Ask asks nobody and allows: approval_required does not apply to a new
// desktop. The keeper never sets it in the setup, and a setup that has it
// anyway must not open the question in a desktop nobody sits at, where it
// would wait for its timeout and decline the attach. The agent then sends
// Allowed before Opened, which plexd skips, and never Approval.
func (s *newDesktopScreen) Ask(context.Context, func()) (bool, error) { return true, nil }

func (s *newDesktopScreen) Done() <-chan struct{} { return s.done }

func (s *newDesktopScreen) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// Close closes the screen and then the desktop, which the screen draws from
// until it closed.
func (s *newDesktopScreen) Close() error {
	s.quitOnce.Do(func() { close(s.quit) })
	return errors.Join(s.Backend.Close(), s.desktop.Close())
}

// desktopAgentOpener returns the screen.Opener of an agent. card is --card, and
// busAddress is the user's session bus, empty when the helper passed none. A
// card setup and --card have to agree: the helper starts a card as nobody, and
// only a card may run without a screen's user behind it.
func desktopAgentOpener(card bool, busAddress string, logger *slog.Logger) screen.Opener {
	return func(ctx context.Context, setup frame.SetupMessage) (screen.Backend, error) {
		if card != (setup.Display == frame.DisplayCard) {
			return nil, fmt.Errorf("desktop agent: the setup names the display %q, and --card is %t", setup.Display, card)
		}
		if card {
			return screen.NewCard(setup.Card)
		}
		notifier := connectNotifier(ctx, busAddress, logger)
		backend, err := openScreen(ctx, setup, busAddress, notifier, logger)
		if notifier == nil {
			return backend, err
		}
		if err != nil {
			_ = notifier.Close()
			return nil, err
		}
		return notifiedBackend{Backend: backend, notifier: notifier}, nil
	}
}

// openScreen connects to the screen the setup names. notifier may be nil.
func openScreen(ctx context.Context, setup frame.SetupMessage, busAddress string, notifier *screen.Notifier, logger *slog.Logger) (screen.Backend, error) {
	switch setup.Display {
	case frame.DisplayX11:
		return connectX11(ctx, setup, notifier, logger)
	case frame.DisplayWayland:
		return connectGNOME(ctx, setup, busAddress, notifier, logger)
	}
	return nil, fmt.Errorf("desktop agent: unknown display %q", setup.Display)
}

// connectNotifier connects to the notification service on the session bus at
// busAddress. It returns nil without a bus, or when the bus or its service
// cannot be reached; the screen then asks in a window of its own, or not at
// all, and GNOME shows its own indicator only.
func connectNotifier(ctx context.Context, busAddress string, logger *slog.Logger) *screen.Notifier {
	if busAddress == "" {
		return nil
	}
	notifier, err := newNotifier(ctx, busAddress, logger)
	if err != nil {
		logger.Info("no notification service on the session bus", "component", "desktop", "error", err)
		return nil
	}
	return notifier
}

// notifiedBackend is a screen with the notifier it shows the notice and asks
// through. The notifier is closed after the screen, which may still use it while
// it closes.
type notifiedBackend struct {
	screen.Backend
	notifier io.Closer
}

func (b notifiedBackend) Close() error {
	return errors.Join(b.Backend.Close(), b.notifier.Close())
}
