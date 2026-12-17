//go:build linux

package gnome

import (
	"context"
	"errors"

	"github.com/godbus/dbus/v5"
)

// The names of Mutter's interfaces on the session bus, from its
// data/dbus-interfaces. The bus name of an interface is the interface's name.
const (
	remoteDesktopName    = "org.gnome.Mutter.RemoteDesktop"
	remoteDesktopPath    = dbus.ObjectPath("/org/gnome/Mutter/RemoteDesktop")
	remoteDesktopSession = remoteDesktopName + ".Session"

	screenCastName    = "org.gnome.Mutter.ScreenCast"
	screenCastPath    = dbus.ObjectPath("/org/gnome/Mutter/ScreenCast")
	screenCastSession = screenCastName + ".Session"
	screenCastStream  = screenCastName + ".Stream"

	displayConfigName = "org.gnome.Mutter.DisplayConfig"
)

// The message bus itself.
const (
	busName = "org.freedesktop.DBus"

	errNameHasNoOwner = "org.freedesktop.DBus.Error.NameHasNoOwner"
	errUnknownMethod  = "org.freedesktop.DBus.Error.UnknownMethod"
	errLimitsExceeded = "org.freedesktop.DBus.Error.LimitsExceeded"
)

// cursorEmbedded is the cursor-mode of a recording with the pointer drawn in.
const cursorEmbedded = uint32(1)

// call calls a method of the compositor and waits for the reply, at most
// opt.callTimeout.
func (b *backend) call(ctx context.Context, path dbus.ObjectPath, method string, args ...any) *dbus.Call {
	ctx, cancel := context.WithTimeout(ctx, b.opt.callTimeout)
	defer cancel()
	return b.bus.Object(b.shell, path).CallWithContext(ctx, method, dbus.FlagNoAutoStart, args...)
}

// callBus calls a method of the message bus.
func (b *backend) callBus(ctx context.Context, method string, args ...any) *dbus.Call {
	ctx, cancel := context.WithTimeout(ctx, b.opt.callTimeout)
	defer cancel()
	return b.bus.BusObject().CallWithContext(ctx, busName+"."+method, 0, args...)
}

func (b *backend) subscribe(ctx context.Context, rule []dbus.MatchOption) error {
	ctx, cancel := context.WithTimeout(ctx, b.opt.callTimeout)
	defer cancel()
	return b.bus.AddMatchSignalContext(ctx, rule...)
}

// send calls a method of the compositor without waiting for an answer, so a
// shell that is busy for a moment does not hold up the pictures. Mutter takes
// the calls in their order.
//
// It uses Go and not Call: godbus's Call never returns when a call without a
// reply meets a closed connection.
func (b *backend) send(path dbus.ObjectPath, method string, args ...any) error {
	return b.bus.Object(b.shell, path).Go(method, dbus.FlagNoReplyExpected|dbus.FlagNoAutoStart, nil, args...).Err
}

// errorName returns the D-Bus name of an error reply, and "" for any other
// error.
func errorName(err error) string {
	var reply dbus.Error
	if errors.As(err, &reply) {
		return reply.Name
	}
	return ""
}
