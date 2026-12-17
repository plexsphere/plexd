//go:build linux

package seat

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/godbus/dbus/v5"
)

// The objects and interfaces of systemd-logind the lookup reads. seat0 is the
// seat of the machine's own screen and keyboard; every other seat is one an
// administrator set up by hand.
const (
	logindBusName    = "org.freedesktop.login1"
	seatPath         = dbus.ObjectPath("/org/freedesktop/login1/seat/seat0")
	seatInterface    = "org.freedesktop.login1.Seat"
	sessionInterface = "org.freedesktop.login1.Session"
	userInterface    = "org.freedesktop.login1.User"

	propertiesInterface = "org.freedesktop.DBus.Properties"
	methodGetAll        = propertiesInterface + ".GetAll"

	busDaemonName      = "org.freedesktop.DBus"
	busDaemonPath      = dbus.ObjectPath("/org/freedesktop/DBus")
	signalChanged      = propertiesInterface + ".PropertiesChanged"
	signalOwnerChanged = busDaemonName + ".NameOwnerChanged"

	// logind answers it for a session or a user that is gone.
	dbusErrUnknownObject = "org.freedesktop.DBus.Error.UnknownObject"
)

// What logind calls the types and classes the lookup tells apart.
const (
	typeX11     = "x11"
	typeWayland = "wayland"
	typeTTY     = "tty"

	classGreeter    = "greeter"
	classLockScreen = "lock-screen"

	// stateClosing is a session whose login ended while some of its processes
	// still run.
	stateClosing = "closing"
)

// errNoSession reports that seat0 has no active session.
var errNoSession = errors.New("no active session")

// unreadableError reports an answer of logind that the lookup cannot read: a
// property that is missing or of another type. Another connection gets the
// same answer.
type unreadableError string

func (e unreadableError) Error() string { return string(e) }

// bus is the seam to logind on the system bus, so unit tests replace it with a
// fake and no test depends on the sessions of the host it runs on.
type bus interface {
	// properties returns every property of iface on the object at path.
	properties(ctx context.Context, path dbus.ObjectPath, iface string) (map[string]dbus.Variant, error)
	// follow has signals yield the PropertiesChanged of iface on the object
	// at path, and unfollow ends that.
	follow(ctx context.Context, path dbus.ObjectPath, iface string) error
	unfollow(ctx context.Context, path dbus.ObjectPath, iface string) error
	// signals yields the changes of what is followed, and a NameOwnerChanged
	// when logind stops or starts.
	signals() <-chan *dbus.Signal
	// done is closed when the connection has ended.
	done() <-chan struct{}
	close() error
}

// systemBus is the bus on a real connection. Every call to logind carries
// FlagNoAutoStart, so a stopped logind stays stopped and counts as one that
// does not answer.
type systemBus struct {
	conn    *dbus.Conn
	changes chan *dbus.Signal
}

// connectSystemBus opens a private connection to the system bus that ends with
// ctx. godbus sends Hello without a context of its own, so a bus daemon that
// never answers it is given up only because ctx ends.
func connectSystemBus(ctx context.Context) (bus, error) {
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	b := systemBus{conn: conn, changes: make(chan *dbus.Signal, 16)}
	conn.Signal(b.changes)
	err = conn.AddMatchSignalContext(ctx,
		dbus.WithMatchSender(busDaemonName),
		dbus.WithMatchObjectPath(busDaemonPath),
		dbus.WithMatchInterface(busDaemonName),
		dbus.WithMatchMember("NameOwnerChanged"),
		dbus.WithMatchArg(0, logindBusName))
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return b, nil
}

func (b systemBus) properties(ctx context.Context, path dbus.ObjectPath, iface string) (map[string]dbus.Variant, error) {
	var props map[string]dbus.Variant
	err := b.conn.Object(logindBusName, path).
		CallWithContext(ctx, methodGetAll, dbus.FlagNoAutoStart, iface).Store(&props)
	return props, err
}

func (b systemBus) follow(ctx context.Context, path dbus.ObjectPath, iface string) error {
	return b.conn.AddMatchSignalContext(ctx, changesOf(path, iface)...)
}

func (b systemBus) unfollow(ctx context.Context, path dbus.ObjectPath, iface string) error {
	return b.conn.RemoveMatchSignalContext(ctx, changesOf(path, iface)...)
}

func changesOf(path dbus.ObjectPath, iface string) []dbus.MatchOption {
	return []dbus.MatchOption{
		dbus.WithMatchSender(logindBusName),
		dbus.WithMatchObjectPath(path),
		dbus.WithMatchInterface(propertiesInterface),
		dbus.WithMatchMember("PropertiesChanged"),
		dbus.WithMatchArg(0, iface),
	}
}

func (b systemBus) signals() <-chan *dbus.Signal { return b.changes }

func (b systemBus) done() <-chan struct{} { return b.conn.Context().Done() }

func (b systemBus) close() error { return b.conn.Close() }

// session is what logind says of a session and its user.
type session struct {
	id         string
	uid, gid   uint32
	name       string
	kind       string
	class      string
	state      string
	desktop    string
	display    string
	scope      string
	vt         uint32
	locked     bool
	runtimeDir string
}

// activeSessionPath returns the object of seat0's active session, or
// errNoSession. A logind without seat0 has no session on it either.
func activeSessionPath(ctx context.Context, b bus) (dbus.ObjectPath, error) {
	props, err := b.properties(ctx, seatPath, seatInterface)
	if isUnknownObject(err) {
		return "", errNoSession
	}
	if err != nil {
		return "", fmt.Errorf("read seat0: %w", err)
	}
	active, err := property[[]any](props, "ActiveSession")
	if err != nil {
		return "", err
	}
	if len(active) == 2 {
		id, idOK := active[0].(string)
		path, pathOK := active[1].(dbus.ObjectPath)
		if idOK && pathOK {
			if id == "" {
				return "", errNoSession
			}
			return path, nil
		}
	}
	return "", unreadableError("property ActiveSession has an unexpected type")
}

// readSession reads the session at path and its user. It takes uid and gid
// from logind and not from /etc/passwd, because a display manager may run its
// sign-in screen under a user no file lists.
func readSession(ctx context.Context, b bus, path dbus.ObjectPath) (session, error) {
	props, err := b.properties(ctx, path, sessionInterface)
	if err != nil {
		return session{}, fmt.Errorf("read session %s: %w", path, err)
	}
	var s session
	owner, ownerErr := property[[]any](props, "User")
	err = errors.Join(ownerErr,
		load(props, "Id", &s.id),
		load(props, "Name", &s.name),
		load(props, "Type", &s.kind),
		load(props, "Class", &s.class),
		load(props, "State", &s.state),
		load(props, "Desktop", &s.desktop),
		load(props, "Display", &s.display),
		load(props, "Scope", &s.scope),
		load(props, "VTNr", &s.vt),
		load(props, "LockedHint", &s.locked))
	if err != nil {
		return session{}, fmt.Errorf("read session %s: %w", path, err)
	}
	if len(owner) != 2 {
		return session{}, fmt.Errorf("read session %s: %w", path, unreadableError("property User has an unexpected type"))
	}
	uid, uidOK := owner[0].(uint32)
	userPath, pathOK := owner[1].(dbus.ObjectPath)
	if !uidOK || !pathOK {
		return session{}, fmt.Errorf("read session %s: %w", path, unreadableError("property User has an unexpected type"))
	}
	s.uid = uid

	props, err = b.properties(ctx, userPath, userInterface)
	if err != nil {
		return session{}, fmt.Errorf("read user %s: %w", userPath, err)
	}
	if err := errors.Join(load(props, "GID", &s.gid), load(props, "RuntimePath", &s.runtimeDir)); err != nil {
		return session{}, fmt.Errorf("read user %s: %w", userPath, err)
	}
	return s, nil
}

// property returns the property name with the Go type godbus gives its D-Bus
// type. It is strict, where Variant.Store converts a number to a string: a uid
// that was not understood must not pass for 0.
func property[T any](props map[string]dbus.Variant, name string) (T, error) {
	var zero T
	v, ok := props[name]
	if !ok {
		return zero, unreadableError("property " + name + " is missing")
	}
	value, ok := v.Value().(T)
	if !ok {
		return zero, unreadableError("property " + name + " has an unexpected type")
	}
	return value, nil
}

func load[T any](props map[string]dbus.Variant, name string, dst *T) error {
	value, err := property[T](props, name)
	*dst = value
	return err
}

// isUnknownObject reports whether logind answered that the object is gone.
// godbus fills the error of a call with an Error value.
func isUnknownObject(err error) bool {
	var dbusErr dbus.Error
	return errors.As(err, &dbusErr) && dbusErr.Name == dbusErrUnknownObject
}

// unreadable reports whether err is an answer of logind that the lookup cannot
// read. Every other error counts as a logind that does not answer, as most of
// them are: the connection ended or broke, the call timed out, or the bus
// daemon said that nobody owns logind's name or that logind did not reply.
func unreadable(err error) bool {
	var answer unreadableError
	return errors.As(err, &answer)
}

// concernsScreen reports whether sig can change a State. The idle hints change
// all the time on a desktop and say nothing about its screen. A signal is a
// hint only, since any local process can send one to this connection: what the
// screen is, State reads from logind.
func concernsScreen(sig *dbus.Signal) bool {
	if sig.Name == signalOwnerChanged {
		return true
	}
	if sig.Name != signalChanged || len(sig.Body) != 3 {
		return false
	}
	iface, _ := sig.Body[0].(string)
	changed, _ := sig.Body[1].(map[string]dbus.Variant)
	invalidated, _ := sig.Body[2].([]string)
	var names []string
	switch iface {
	case seatInterface:
		names = []string{"ActiveSession"}
	case sessionInterface:
		names = []string{"LockedHint", "Type", "Class", "State", "Display"}
	}
	for _, name := range names {
		if _, ok := changed[name]; ok || slices.Contains(invalidated, name) {
			return true
		}
	}
	return false
}
