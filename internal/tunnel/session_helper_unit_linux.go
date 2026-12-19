//go:build linux && (amd64 || arm64)

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
)

// What a desktop unit is started and ended through.
const (
	systemdBusName = "org.freedesktop.systemd1"
	systemdPath    = dbus.ObjectPath("/org/freedesktop/systemd1")
	systemdManager = "org.freedesktop.systemd1.Manager"
	systemdUnit    = "org.freedesktop.systemd1.Unit"
	systemdService = "org.freedesktop.systemd1.Service"
	logindBusName  = "org.freedesktop.login1"
	logindPath     = dbus.ObjectPath("/org/freedesktop/login1")
	logindManager  = "org.freedesktop.login1.Manager"
	logindSession  = "org.freedesktop.login1.Session"
	propertiesGet  = "org.freedesktop.DBus.Properties.Get"
)

// The D-Bus errors the start and the end of a desktop unit look for.
const (
	dbusErrNoSuchUnit      = "org.freedesktop.systemd1.NoSuchUnit"
	dbusErrNoSessionForPID = "org.freedesktop.login1.NoSessionForPID"
)

// systemdSilentErrors are the answers of a bus on which systemd is not there to
// answer itself.
var systemdSilentErrors = []string{
	"org.freedesktop.DBus.Error.ServiceUnknown",
	"org.freedesktop.DBus.Error.NameHasNoOwner",
	"org.freedesktop.DBus.Error.NoReply",
	"org.freedesktop.DBus.Error.Timeout",
	"org.freedesktop.DBus.Error.TimedOut",
	"org.freedesktop.DBus.Error.Disconnected",
	"org.freedesktop.DBus.Error.NoServer",
}

// The ExecMainStatus values systemd's executor exits with when it cannot start
// the unit's command, from systemd.exec(5).
const (
	execStatusExec = 203 // the command could not be executed
	execStatusUser = 217 // User= names nobody systemd knows
	execStatusPAM  = 224 // PAM refused the session
)

const (
	// desktopUnitStartTimeout bounds the start of a desktop unit, from the
	// connection to the bus to the end of its start job. PAM and logind's
	// session run in that job.
	desktopUnitStartTimeout = 20 * time.Second
	// desktopUnitKillTimeout bounds the cleanup after a start that failed, and
	// Kill beside desktopScopeGrace, each on a connection of its own.
	desktopUnitKillTimeout = 5 * time.Second
	// desktopUnitPollInterval is the wait between two looks at a unit that is
	// on its way down.
	desktopUnitPollInterval = 20 * time.Millisecond
	// desktopScopeGrace is how long Kill gives the scope of the unit's logind
	// session to empty before it kills what is left there.
	desktopScopeGrace = 2 * time.Second
)

// The details of a desktop unit that did not start, beside those of its exit
// status.
const (
	unitSystemdSilent = "systemd does not answer on this Node"
	unitStartLate     = "systemd did not start the desktop unit in time"
)

// desktopUnitSpec is what a desktop unit runs: Command, the agent's argv, as the
// login user User, with Stdin, the agent's end of a socketpair, as its fd 0.
type desktopUnitSpec struct {
	User    string
	Command []string
	Stdin   *os.File
}

// desktopUnit is a desktop unit that started.
type desktopUnit struct {
	// Name is the service unit, and PID its main process, the shell that runs
	// the agent and exits with it, or 0 when systemd did not tell.
	Name string
	PID  uint32
	// Session is the id of the logind session the unit's PAM session opened,
	// and Scope that session's scope unit. Both are empty without one.
	Session, Scope string

	kill   func()
	exited <-chan struct{}
}

// Kill ends every process of the unit and of its session's scope, and has
// systemd forget the unit. It uses a connection of its own, bounded by
// desktopUnitKillTimeout and desktopScopeGrace, because the context the unit
// was started with may be gone.
func (u *desktopUnit) Kill() { u.kill() }

// Exited is closed once the unit's main process ended. Where the process cannot
// be watched it never closes, and the end of the agent's connection is what
// tells.
func (u *desktopUnit) Exited() <-chan struct{} { return u.exited }

// unitBus is the seam to systemd and logind on the system bus, so tests replace
// it with a fake and no test reaches the host's systemd.
type unitBus interface {
	// call calls method, given as interface.member, on the object at path of
	// the service dest, and stores the reply's values in ret.
	call(ctx context.Context, dest string, path dbus.ObjectPath, method string, args []any, ret ...any) error
	// watchJobs has jobs yield systemd's JobRemoved signals.
	watchJobs(ctx context.Context) error
	jobs() <-chan *dbus.Signal
	close() error
}

// systemUnitBus is the bus on a real connection. Every call carries
// FlagNoAutoStart, as the repository's other calls to system services do.
type systemUnitBus struct {
	conn    *dbus.Conn
	removed chan *dbus.Signal
}

// connectUnitBus opens a private connection to the system bus that ends with
// ctx. godbus sends Hello without a context of its own, so a bus daemon that
// never answers it is given up only because ctx ends.
func connectUnitBus(ctx context.Context) (unitBus, error) {
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	// godbus never drops a signal: it waits in a goroutine of its own for room
	// in the channel, until the connection closes.
	return &systemUnitBus{conn: conn, removed: make(chan *dbus.Signal, 64)}, nil
}

func (b *systemUnitBus) call(ctx context.Context, dest string, path dbus.ObjectPath, method string, args []any, ret ...any) error {
	c := b.conn.Object(dest, path).CallWithContext(ctx, method, dbus.FlagNoAutoStart, args...)
	if len(ret) == 0 {
		return c.Err
	}
	return c.Store(ret...)
}

func (b *systemUnitBus) watchJobs(ctx context.Context) error {
	b.conn.Signal(b.removed)
	return b.conn.AddMatchSignalContext(ctx,
		dbus.WithMatchSender(systemdBusName),
		dbus.WithMatchObjectPath(systemdPath),
		dbus.WithMatchInterface(systemdManager),
		dbus.WithMatchMember("JobRemoved"))
}

func (b *systemUnitBus) jobs() <-chan *dbus.Signal { return b.removed }

func (b *systemUnitBus) close() error { return b.conn.Close() }

// desktopUnits starts desktop units through connect.
type desktopUnits struct {
	connect func(context.Context) (unitBus, error)
	// pid names the unit: a helper keeps one desktop at most.
	pid int
	// startTimeout, killTimeout, poll and scopeGrace are
	// desktopUnitStartTimeout, desktopUnitKillTimeout, desktopUnitPollInterval
	// and desktopScopeGrace outside tests.
	startTimeout, killTimeout, poll, scopeGrace time.Duration
}

// startDesktopUnit starts the unit of a new desktop: a transient service that
// runs spec.Command as spec.User in a logind session of that user without a
// seat, and returns once its main process runs. Every refusal is a
// *desktop.DeclineError with new_desktop_unavailable; an error of another kind
// means that ctx ended first. A unit that did not start is ended and forgotten
// before it returns.
func startDesktopUnit(ctx context.Context, spec desktopUnitSpec) (*desktopUnit, error) {
	return systemDesktopUnits().start(ctx, spec)
}

// systemDesktopUnits starts the desktop units of this helper through the system
// bus, with the bounds of a Node.
func systemDesktopUnits() desktopUnits {
	return desktopUnits{
		connect:      connectUnitBus,
		pid:          os.Getpid(),
		startTimeout: desktopUnitStartTimeout,
		killTimeout:  desktopUnitKillTimeout,
		poll:         desktopUnitPollInterval,
		scopeGrace:   desktopScopeGrace,
	}
}

// transientProperty is one property of StartTransientUnit, and transientAux one
// auxiliary unit, of which a desktop unit has none.
type transientProperty struct {
	Name  string
	Value dbus.Variant
}

type transientAux struct {
	Name  string
	Props []transientProperty
}

// transientExec is one command of ExecStart: its path, its argv, and whether a
// failure of it counts.
type transientExec struct {
	Path          string
	Args          []string
	IgnoreFailure bool
}

// desktopUnitProperties are the properties of the unit of spec.
//
// DECISION: the unit sets no XDG_SEAT and no XDG_SESSION_TYPE, so pam_systemd
// opens a session without a seat, and no variable of plexd's own: the whole
// desktop inherits the unit's environment. XDG_SESSION_CLASS=user makes it a
// session of the user's, with the user's manager and session bus. PAM sets
// PATH, from /etc/environment.
//
// DECISION: CollectMode=inactive-or-failed has systemd forget the unit once it
// ended, failed or not, also when no keeper is left to reset it, as after a
// keeper was killed. systemd would forget a unit that failed to start at once
// with it, and its ExecMainStatus with it, so AddRef has the unit kept for the
// connection that started it, until the start read the status and let go of it
// (UnrefUnit).
func desktopUnitProperties(spec desktopUnitSpec) []transientProperty {
	return []transientProperty{
		{"Description", dbus.MakeVariant("plexd desktop for " + spec.User)},
		{"Type", dbus.MakeVariant("exec")},
		{"User", dbus.MakeVariant(spec.User)},
		{"PAMName", dbus.MakeVariant("login")},
		// "-" lets a missing home pass, and "~" is the user's home.
		{"WorkingDirectory", dbus.MakeVariant("-~")},
		{"Environment", dbus.MakeVariant([]string{"XDG_SESSION_CLASS=user"})},
		{"StandardInputFileDescriptor", dbus.MakeVariant(dbus.UnixFD(spec.Stdin.Fd()))},
		{"StandardOutput", dbus.MakeVariant("journal")},
		{"StandardError", dbus.MakeVariant("journal")},
		{"SyslogIdentifier", dbus.MakeVariant("plexd-desktop")},
		{"ExecStart", dbus.MakeVariant([]transientExec{{Path: spec.Command[0], Args: spec.Command}})},
		{"CollectMode", dbus.MakeVariant("inactive-or-failed")},
		{"AddRef", dbus.MakeVariant(true)},
	}
}

func (s desktopUnits) start(ctx context.Context, spec desktopUnitSpec) (*desktopUnit, error) {
	if len(spec.Command) == 0 || spec.Stdin == nil {
		return nil, errors.New("tunnel: desktop unit: no command or no standard input")
	}
	name := fmt.Sprintf("plexd-desktop-%d.service", s.pid)
	bound, cancel := context.WithTimeout(ctx, s.startTimeout)
	defer cancel()

	b, err := s.connect(bound)
	if err != nil {
		return nil, s.startError(ctx, err)
	}
	defer b.close()
	manager := func(method string, args []any, ret ...any) error {
		return b.call(bound, systemdBusName, systemdPath, systemdManager+"."+method, args, ret...)
	}

	// A unit of an earlier helper with the same pid may have failed. NoSuchUnit
	// is the usual answer, and any other error shows again below.
	_ = manager("ResetFailedUnit", []any{name})
	// The signal of the job may come before the reply that names it.
	if err := b.watchJobs(bound); err != nil {
		return nil, s.abandon(name, s.startError(ctx, err))
	}
	if err := manager("Subscribe", nil); err != nil {
		return nil, s.abandon(name, s.startError(ctx, err))
	}
	var job dbus.ObjectPath
	if err := manager("StartTransientUnit", []any{name, "fail", desktopUnitProperties(spec), []transientAux(nil)}, &job); err != nil {
		return nil, s.abandon(name, s.startError(ctx, err))
	}
	result, err := jobResult(bound, b.jobs(), job)
	switch {
	case err != nil && ctx.Err() == nil && bound.Err() != nil:
		return nil, s.abandon(name, unitDecline(unitStartLate))
	case err != nil:
		return nil, s.abandon(name, s.startError(ctx, err))
	case result != "done":
		// The unit is this connection's (AddRef) until it lets go, so systemd
		// keeps the failed unit and its status that long.
		var status int32
		if path, err := unitPath(bound, b, name); err == nil {
			status, _ = readProperty[int32](bound, b, systemdBusName, path, systemdService, "ExecMainStatus")
		}
		_ = manager("UnrefUnit", []any{name})
		s.cleanup(name, "")
		return nil, unitDecline(unitFailure(status, spec))
	}

	u := &desktopUnit{Name: name}
	if path, err := unitPath(bound, b, name); err == nil {
		// A main process that is gone already leaves 0 here, and the unit may
		// be gone with it.
		u.PID, _ = readProperty[uint32](bound, b, systemdBusName, path, systemdService, "MainPID")
	}
	u.Session, u.Scope = s.session(bound, b, u.PID)
	exited, stop, watched := watchProcess(u.PID)
	u.exited = exited
	u.kill = func() {
		s.cleanup(u.Name, u.Scope)
		if watched {
			select {
			case <-exited:
			case <-time.After(s.killTimeout):
			}
		}
		stop()
	}
	return u, nil
}

// startError is the error of a start that failed with err before systemd said
// how its job ended.
func (s desktopUnits) startError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("tunnel: desktop unit: %w", ctx.Err())
	}
	name := dbusErrorName(err)
	if name == "" || slices.Contains(systemdSilentErrors, name) {
		return unitDecline(unitSystemdSilent)
	}
	return unitDecline(fmt.Sprintf("systemd refused the desktop unit (%s)", name))
}

// abandon ends what a start that failed may have left, and returns err. The
// start call may have reached systemd although its answer did not come back.
func (s desktopUnits) abandon(name string, err error) error {
	s.cleanup(name, "")
	return err
}

// session returns the logind session the main process pid runs in and that
// session's scope, or two empty strings without one.
func (s desktopUnits) session(ctx context.Context, b unitBus, pid uint32) (id, scope string) {
	if pid == 0 {
		// logind would answer for the caller.
		return "", ""
	}
	var path dbus.ObjectPath
	if err := b.call(ctx, logindBusName, logindPath, logindManager+".GetSessionByPID", []any{pid}, &path); err != nil {
		// NoSessionForPID above all: PAM opened none, and the unit's own
		// cgroup holds every process of the desktop.
		return "", ""
	}
	id, _ = readProperty[string](ctx, b, logindBusName, path, logindSession, "Id")
	scope, _ = readProperty[string](ctx, b, logindBusName, path, logindSession, "Scope")
	return id, scope
}

// cleanup kills every process of the unit name and of the scope unit scope,
// waits until systemd has the unit down, and has systemd forget it, on a
// connection of its own bounded by killTimeout, and by scopeGrace more with a
// scope.
//
// DECISION: every step runs whatever the one before answered, NoSuchUnit
// included: a unit that is gone already needs nothing, and one that cannot be
// killed may still be forgotten. A unit that failed is reset too: CollectMode
// has systemd forget it only once nothing holds it, and the start's connection
// may still (AddRef).
//
// DECISION: the unit is killed first, and the scope gets scopeGrace to empty
// before what is left in it is killed. The unit's main process, the shell that
// runs the agent, runs in the scope, and so do the agent and the shell's child
// (sd-pam), which closes the PAM session once the shell ended. A kill of the
// scope at once would cut that close, and the session's close steps would
// never run. Killing the shell first gives (sd-pam) its close also when the
// agent did not stop, and the agent ends with its shell.
func (s desktopUnits) cleanup(name, scope string) {
	bound := s.killTimeout
	if scope != "" {
		bound += s.scopeGrace
	}
	ctx, cancel := context.WithTimeout(context.Background(), bound)
	defer cancel()
	b, err := s.connect(ctx)
	if err != nil {
		return
	}
	defer b.close()
	manager := func(method string, args ...any) error {
		return b.call(ctx, systemdBusName, systemdPath, systemdManager+"."+method, args)
	}

	_ = manager("KillUnit", name, "all", int32(unix.SIGKILL))
	if scope != "" && !s.scopeEmptied(ctx, b, scope) {
		_ = manager("KillUnit", scope, "all", int32(unix.SIGKILL))
	}
	s.waitDown(ctx, b, name)
	_ = manager("ResetFailedUnit", name)
}

// scopeEmptied waits scopeGrace at most until the scope unit scope is gone,
// inactive or failed, and reports whether it is.
func (s desktopUnits) scopeEmptied(ctx context.Context, b unitBus, scope string) bool {
	grace, cancel := context.WithTimeout(ctx, s.scopeGrace)
	defer cancel()
	return s.waitDown(grace, b, scope)
}

// waitDown waits until the unit name is gone, inactive or failed, and reports
// whether it is: false when ctx ended first or systemd did not tell. Only a
// unit that failed already can be reset, and systemd learns of a killed main
// process a moment after the kill.
func (s desktopUnits) waitDown(ctx context.Context, b unitBus, name string) bool {
	for {
		path, err := unitPath(ctx, b, name)
		if err != nil {
			return dbusErrorName(err) == dbusErrNoSuchUnit
		}
		state, err := readProperty[string](ctx, b, systemdBusName, path, systemdUnit, "ActiveState")
		if err != nil {
			return false
		}
		if state == "inactive" || state == "failed" {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(s.poll):
		}
	}
}

// unitDecline is a refusal of a new desktop with detail.
func unitDecline(detail string) *desktop.DeclineError {
	return &desktop.DeclineError{Reason: api.DesktopDeclineNewDesktopUnavailable, Detail: detail}
}

// unitFailure is the detail of a unit whose job failed with the unit's
// ExecMainStatus status.
func unitFailure(status int32, spec desktopUnitSpec) string {
	switch status {
	case execStatusPAM:
		return fmt.Sprintf("PAM's login service refused a session for user %q", spec.User)
	case execStatusUser:
		return fmt.Sprintf("systemd does not know user %q", spec.User)
	case execStatusExec:
		return fmt.Sprintf("user %q cannot run %s", spec.User, spec.Command[0])
	}
	return fmt.Sprintf("systemd could not start the desktop unit (status %d)", status)
}

// jobResult waits for the JobRemoved of job among removed and returns its
// result: done, or why the job ended without the unit.
func jobResult(ctx context.Context, removed <-chan *dbus.Signal, job dbus.ObjectPath) (string, error) {
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case sig, ok := <-removed:
			switch {
			case !ok && ctx.Err() != nil:
				return "", ctx.Err()
			case !ok:
				return "", dbus.ErrClosed
			case sig.Name != systemdManager+".JobRemoved" || len(sig.Body) != 4:
				continue
			}
			if path, _ := sig.Body[1].(dbus.ObjectPath); path != job {
				continue
			}
			result, _ := sig.Body[3].(string)
			return result, nil
		}
	}
}

// unitPath returns the object of the loaded unit name.
func unitPath(ctx context.Context, b unitBus, name string) (dbus.ObjectPath, error) {
	var path dbus.ObjectPath
	err := b.call(ctx, systemdBusName, systemdPath, systemdManager+".GetUnit", []any{name}, &path)
	return path, err
}

// readProperty reads the property name of iface with the Go type godbus gives
// its D-Bus type. It is strict, where Variant.Store converts.
func readProperty[T any](ctx context.Context, b unitBus, dest string, path dbus.ObjectPath, iface, name string) (T, error) {
	var zero T
	var v dbus.Variant
	if err := b.call(ctx, dest, path, propertiesGet, []any{iface, name}, &v); err != nil {
		return zero, err
	}
	value, ok := v.Value().(T)
	if !ok {
		return zero, fmt.Errorf("tunnel: desktop unit: %s.%s has the type %s", iface, name, v.Signature())
	}
	return value, nil
}

// dbusErrorName returns the name of the D-Bus error in err's chain, or "" when
// there is none. godbus fills Call.Err with an Error value for an error reply,
// while its NewError returns a pointer, so both forms are looked for.
func dbusErrorName(err error) string {
	var value dbus.Error
	if errors.As(err, &value) {
		return value.Name
	}
	var ptr *dbus.Error
	if errors.As(err, &ptr) && ptr != nil {
		return ptr.Name
	}
	return ""
}

// watchProcess returns a channel that is closed once the process pid ended,
// which need not be a child, and stop, which ends the watch. watched is false
// where the process cannot be watched: there is no pid, or the kernel has no
// pidfd. The channel then never closes.
//
// DECISION: the pidfd waits in the runtime's poller, so a watch holds no thread,
// and stop ends it by closing the file.
func watchProcess(pid uint32) (exited <-chan struct{}, stop func(), watched bool) {
	done := make(chan struct{})
	none := func() {}
	if pid == 0 {
		return done, none, false
	}
	fd, err := unix.PidfdOpen(int(pid), 0)
	if errors.Is(err, unix.ESRCH) {
		close(done)
		return done, none, true
	}
	if err != nil {
		return done, none, false
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return done, none, false
	}
	pidfd := os.NewFile(uintptr(fd), "pidfd")
	raw, err := pidfd.SyscallConn()
	if err != nil {
		pidfd.Close()
		return done, none, false
	}
	go func() {
		ended := false
		// A pidfd reads as ready once its process ended.
		err := raw.Read(func(fd uintptr) bool {
			for {
				n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
				if errors.Is(err, unix.EINTR) {
					continue
				}
				ended = err == nil && n > 0
				return err != nil || ended
			}
		})
		if err == nil && ended {
			close(done)
		}
	}()
	return done, func() { pidfd.Close() }, true
}
