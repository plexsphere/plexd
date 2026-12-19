//go:build linux

package newdesktop

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/plexsphere/plexd/internal/desktop/frame"
)

// The names GNOME Shell owns on the user's session bus. The screen is captured
// through the two of Mutter.
const (
	shellName         = "org.gnome.Shell"
	screenCastName    = "org.gnome.Mutter.ScreenCast"
	remoteDesktopName = "org.gnome.Mutter.RemoteDesktop"
)

// The message bus itself.
const (
	busName           = "org.freedesktop.DBus"
	errNameHasNoOwner = "org.freedesktop.DBus.Error.NameHasNoOwner"
)

// errForeignOwner is a name of Mutter that a process owns which the start did
// not start.
var errForeignOwner = errors.New("desktop: new desktop: another process owns a name of Mutter")

// startGNOME starts GNOME Shell in headless mode on the user's session bus and
// returns once it owns both names of Mutter under its own process id. The
// connection to the bus, the check of the owners and the wait for the names
// share one bound, shellWait: plexd gives the whole open of a new desktop a
// bound of its own, which counts on GNOME Shell's start taking no longer.
//
// The check of the owner is the guard against capturing the screen of a GNOME
// Shell the user already runs on a seat: that one shows a notice and asks, a
// new desktop does neither. GNOME Shell runs once per user, so a second one
// would give up, but the names of the first could make it look started.
func (d *Desktop) startGNOME(ctx context.Context, gnomeShell, userName string) error {
	address := d.opt.getenv("DBUS_SESSION_BUS_ADDRESS")
	if address == "" {
		return unavailable(fmt.Sprintf("user %q has no session bus", userName))
	}
	noBus := unavailable(fmt.Sprintf("the session bus of user %q does not answer", userName))
	starting, cancel := context.WithTimeout(ctx, d.opt.shellWait)
	defer cancel()
	bus, err := connectBus(starting, address)
	if err != nil {
		if ctx.Err() != nil {
			return startError(ctx)
		}
		d.logger.Warn("the session bus does not answer", "error", err)
		return noBus
	}
	defer func() { _ = bus.Close() }()
	for _, name := range []string{shellName, screenCastName, remoteDesktopName} {
		var owned bool
		if err := callBus(starting, bus, "NameHasOwner", name).Store(&owned); err != nil {
			if ctx.Err() != nil {
				return startError(ctx)
			}
			d.logger.Warn("the session bus does not answer", "error", err)
			return noBus
		}
		if owned {
			return unavailable(fmt.Sprintf("user %q already runs GNOME Shell, which runs once per user", userName))
		}
	}

	// sh execs GNOME Shell, which keeps the process id the agent started.
	cmd := exec.Command(shell, "-lc", `exec "$0" "$@"`, gnomeShell, "--headless", "--wayland", "--virtual-monitor", screenSize)
	// os/exec keeps the last value of a key, so these win over the agent's.
	cmd.Env = append(slices.Clip(d.opt.environ), "XDG_SESSION_TYPE=wayland", "XDG_CURRENT_DESKTOP=GNOME", "XDG_SESSION_DESKTOP=gnome")
	// Stdin is /dev/null.
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	p, err := d.spawn("GNOME Shell", cmd)
	if err != nil {
		d.logger.Warn("GNOME Shell could not be started", "error", err)
		return unavailable("GNOME Shell could not be started")
	}
	if err := d.awaitShell(ctx, starting, bus, p, userName); err != nil {
		return err
	}
	d.setup = frame.SetupMessage{Display: frame.DisplayWayland, Desktop: "GNOME"}
	d.logger.Info("a new desktop started", "session", sessionGNOME)
	return nil
}

// awaitShell waits until the shell p owns both names of Mutter, for as long as
// waiting, the rest of the start's bound, lasts. ctx is the context of the
// start. The caller kills the shell when it returns an error.
func (d *Desktop) awaitShell(ctx, waiting context.Context, bus *dbus.Conn, p *process, userName string) error {
	poll := time.NewTicker(d.opt.shellPoll)
	defer poll.Stop()
	pid := uint32(p.cmd.Process.Pid)
	for {
		offered, err := ownsMutter(waiting, bus, pid)
		switch {
		case errors.Is(err, errForeignOwner):
			return unavailable(fmt.Sprintf("another GNOME Shell of user %q owns the session bus", userName))
		case err != nil && ctx.Err() != nil:
			return startError(ctx)
		case err != nil && waiting.Err() != nil:
			return unavailable("GNOME Shell did not offer its screen in time")
		case err != nil:
			d.logger.Warn("the session bus does not answer", "error", err)
			return unavailable(fmt.Sprintf("the session bus of user %q does not answer", userName))
		case offered:
			return nil
		}
		select {
		case <-p.waited:
			return unavailable(fmt.Sprintf("GNOME Shell ended before it offered its screen (%s)", p.exit()))
		case <-poll.C:
		case <-waiting.Done():
			if ctx.Err() != nil {
				return startError(ctx)
			}
			return unavailable("GNOME Shell did not offer its screen in time")
		}
	}
}

// ownsMutter reports whether the process pid owns both names of Mutter. It
// returns errForeignOwner when another process owns one of them.
func ownsMutter(ctx context.Context, bus *dbus.Conn, pid uint32) (bool, error) {
	both := true
	for _, name := range []string{remoteDesktopName, screenCastName} {
		var owner string
		err := callBus(ctx, bus, "GetNameOwner", name).Store(&owner)
		if errorName(err) == errNameHasNoOwner {
			both = false
			continue
		}
		if err != nil {
			return false, err
		}
		var ownerPID uint32
		err = callBus(ctx, bus, "GetConnectionUnixProcessID", owner).Store(&ownerPID)
		if errorName(err) == errNameHasNoOwner {
			// The owner left between the two questions.
			both = false
			continue
		}
		if err != nil {
			return false, err
		}
		if ownerPID != pid {
			return false, errForeignOwner
		}
	}
	return both, nil
}

// connectBus connects to the session bus at address.
func connectBus(ctx context.Context, address string) (*dbus.Conn, error) {
	// godbus bounds the handshake by nothing but the connection's own context,
	// which has to outlive ctx.
	busCtx, closeBus := context.WithCancel(context.Background())
	stop := context.AfterFunc(ctx, closeBus)
	bus, err := dbus.Connect(address, dbus.WithContext(busCtx))
	if err != nil || !stop() {
		closeBus()
		if bus != nil {
			_ = bus.Close()
		}
		if err == nil {
			err = ctx.Err()
		}
		return nil, fmt.Errorf("desktop: new desktop: connect to the session bus: %w", err)
	}
	return bus, nil
}

func callBus(ctx context.Context, bus *dbus.Conn, method string, args ...any) *dbus.Call {
	return bus.BusObject().CallWithContext(ctx, busName+"."+method, 0, args...)
}

// errorName returns the name of the D-Bus error err carries, "" for none.
func errorName(err error) string {
	var reply dbus.Error
	if errors.As(err, &reply) {
		return reply.Name
	}
	return ""
}
