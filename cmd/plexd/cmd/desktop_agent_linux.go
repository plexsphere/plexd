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
	"syscall"

	"github.com/spf13/cobra"

	"github.com/plexsphere/plexd/internal/desktop/frame"
	"github.com/plexsphere/plexd/internal/desktop/screen"
	"github.com/plexsphere/plexd/internal/desktop/screen/gnome"
	"github.com/plexsphere/plexd/internal/desktop/screen/x11"
)

var desktopAgentCard bool

// newNotifier, connectX11 and connectGNOME indirect what the opener builds a
// screen from, so that tests can stand in for the session bus, the X server and
// GNOME Shell.
var (
	newNotifier  = screen.NewNotifier
	connectX11   = x11.Connect
	connectGNOME = gnome.Connect
)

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
		"why the screen cannot be read.",
	Hidden:       true,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runDesktopAgent,
}

func init() {
	desktopAgentCmd.Flags().BoolVar(&desktopAgentCard, "card", false, "show the card the helper sends instead of a screen")
	rootCmd.AddCommand(desktopAgentCmd)
}

// runDesktopAgent serves the helper's connection on fd 3. The agent takes
// nothing from its command line but --card. From its environment it reads
// DBUS_SESSION_BUS_ADDRESS, on GNOME also XDG_RUNTIME_DIR for PipeWire's socket,
// and through the Go runtime GOMAXPROCS. What to open, the X cookie among it,
// comes on fd 3, so that neither /proc nor ps shows it. Its log goes to stderr,
// which the helper hands on to its own journal.
func runDesktopAgent(cmd *cobra.Command, _ []string) error {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	// The agent wants the socket as a net.Conn. A Read that waits on it returns
	// once it is closed, which the agent needs to end while the helper is silent;
	// a Read on an os.File around a blocking descriptor would not return.
	f := os.NewFile(3, "plexd-desktop-agent")
	conn, err := net.FileConn(f)
	f.Close()
	if err != nil {
		return fmt.Errorf("desktop agent: fd 3: %w", err)
	}
	ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return screen.Run(ctx, conn, desktopAgentOpener(desktopAgentCard, os.Getenv("DBUS_SESSION_BUS_ADDRESS"), logger), logger)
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
