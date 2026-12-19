//go:build linux

// Package newdesktop starts a desktop for the user the process runs as: an X
// session on an Xvfb server, or GNOME Shell in headless mode. `plexd
// desktop-agent --new-desktop` runs it from the shell that is the main process
// of a desktop unit, inside a logind session of the user without a seat, and
// streams the desktop through the X11 or the GNOME backend of package screen.
package newdesktop

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/frame"
)

// screenSize is the size of a new desktop, the size the encoder decision was
// measured at. A program in the desktop may change it with RandR.
const screenSize = "1920x1080"

// shell runs the programs of a desktop. As a login shell it gives them the
// user's profile.
const shell = "/bin/sh"

// options are the bounds and the seams of a start. Tests shorten the bounds and
// point the seams at stand-ins.
type options struct {
	// environ is the environment of the agent, which PAM set: XDG_RUNTIME_DIR,
	// DBUS_SESSION_BUS_ADDRESS, XDG_DATA_DIRS and PATH come from it, and the
	// desktop's programs inherit it.
	environ []string
	// lookPath finds a program on the agent's PATH.
	lookPath func(file string) (string, error)
	// userName returns the name of the user the agent runs as.
	userName func() string
	// procRoot is where proc is mounted. Close finds the agent's cgroup, the
	// mount of the cgroup2 hierarchy and the (sd-pam) of the unit through it.
	procRoot string
	// parent returns the process id of the agent's parent, the shell that is
	// the unit's main process.
	parent func() int

	// displayWait bounds the wait for the number of Xvfb's display.
	displayWait time.Duration
	// sessionSettle is how long the program of an X session has to run before
	// its start counts.
	sessionSettle time.Duration
	// shellWait bounds GNOME Shell's start: the connection to the session
	// bus, the check of the names' owners and the wait for GNOME Shell's
	// names, together. shellPoll is how often the names are looked up
	// meanwhile.
	shellWait, shellPoll time.Duration
	// stopGrace is how long Close waits for the desktop to end after SIGTERM.
	stopGrace time.Duration
	// killPause is the pause between two passes of the kill of the cgroup.
	killPause time.Duration
}

func defaultOptions() options {
	return options{
		environ:       os.Environ(),
		lookPath:      exec.LookPath,
		userName:      currentUserName,
		procRoot:      "/proc",
		parent:        os.Getppid,
		displayWait:   10 * time.Second,
		sessionSettle: time.Second,
		shellWait:     30 * time.Second,
		shellPoll:     100 * time.Millisecond,
		stopGrace:     time.Second,
		killPause:     50 * time.Millisecond,
	}
}

// getenv returns the value of key in the agent's environment, the first one
// as os.Getenv does.
func (o options) getenv(key string) string {
	for _, kv := range o.environ {
		if k, v, ok := strings.Cut(kv, "="); ok && k == key {
			return v
		}
	}
	return ""
}

// currentUserName returns the name of the user the process runs as, and the
// uid when the user has no name.
func currentUserName() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return strconv.Itoa(os.Getuid())
}

// Desktop is a desktop Start started. It runs until Close, or until its X
// server, its X session or GNOME Shell ends.
type Desktop struct {
	opt    options
	logger *slog.Logger
	setup  frame.SetupMessage
	// authority is the X authority file, "" for GNOME Shell.
	authority string
	// procs are what the desktop started: the X server and the program of the
	// X session in that order, or GNOME Shell.
	procs []*process

	done chan struct{}
	// err is set before done is closed.
	err error

	closeOnce sync.Once
	closeErr  error
}

// Start starts a desktop for the user the process runs as. session is the value
// of tunnel.new_desktop_session: auto, gnome or the name of an X session; ""
// counts as auto. ctx bounds the start only. Every refusal is a
// *desktop.DeclineError with api.DesktopDeclineNewDesktopUnavailable and a
// detail that names the cause.
func Start(ctx context.Context, session string, logger *slog.Logger) (*Desktop, error) {
	return start(ctx, session, logger, defaultOptions())
}

func start(ctx context.Context, session string, logger *slog.Logger, opt options) (*Desktop, error) {
	if logger == nil {
		logger = slog.Default()
	}
	logger = logger.With("component", "desktop")
	userName := opt.userName()
	runtimeDir := opt.getenv("XDG_RUNTIME_DIR")
	if info, err := os.Stat(runtimeDir); !filepath.IsAbs(runtimeDir) || err != nil || !info.IsDir() {
		// pam_systemd sets the variable and logind makes the directory, both
		// only for a session it opened.
		return nil, unavailable(fmt.Sprintf("PAM's login service opened no logind session for user %q", userName))
	}
	c, err := choose(session, opt)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, startError(ctx)
	}
	d := &Desktop{opt: opt, logger: logger, done: make(chan struct{})}
	if c.gnomeShell != "" {
		err = d.startGNOME(ctx, c.gnomeShell, userName)
	} else {
		err = d.startX(ctx, c, runtimeDir, userName)
	}
	if err != nil {
		d.abort()
		return nil, err
	}
	d.watch()
	return d, nil
}

// unavailable returns the refusal of a desktop that cannot be started.
func unavailable(detail string) error {
	return &desktop.DeclineError{Reason: api.DesktopDeclineNewDesktopUnavailable, Detail: detail}
}

// startError is a start that ctx cut short.
func startError(ctx context.Context) error {
	return fmt.Errorf("desktop: new desktop: start: %w", context.Cause(ctx))
}

// Setup is what a backend of package screen connects to: the display and the
// cookie of the X server, or GNOME Shell.
func (d *Desktop) Setup() frame.SetupMessage { return d.setup }

// Done is closed when the X server, the program of the X session or GNOME Shell
// ended, and Err says which.
func (d *Desktop) Done() <-chan struct{} { return d.done }

// Err says which program ended and how, for example "the X session xfce ended
// (status 0)", "Xvfb ended (status 1)" or "GNOME Shell ended (status 1)". It is
// nil until Done is closed.
func (d *Desktop) Err() error {
	select {
	case <-d.done:
		return d.err
	default:
		return nil
	}
}

// endedError tells which program of a desktop ended and how. Its text begins
// with the program's name, which can be capitalized.
type endedError struct{ what, how string }

func (e *endedError) Error() string { return e.what + " ended (" + e.how + ")" }

// process is a program the desktop started. A goroutine waits for it, so that
// it is reaped as soon as it ends.
type process struct {
	// what names the program in an Err: "Xvfb", "the X session xfce" or "GNOME
	// Shell".
	what   string
	cmd    *exec.Cmd
	waited chan struct{}
}

// spawn starts cmd as a program of the desktop.
func (d *Desktop) spawn(what string, cmd *exec.Cmd) (*process, error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &process{what: what, cmd: cmd, waited: make(chan struct{})}
	go func() {
		defer close(p.waited)
		_ = cmd.Wait()
	}()
	d.procs = append(d.procs, p)
	return p, nil
}

// exit says how the program ended: "status <n>", or "signal <name>" when a
// signal killed it. Call it once waited is closed.
func (p *process) exit() string {
	state := p.cmd.ProcessState
	if ws, ok := state.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return "signal " + unix.SignalName(ws.Signal())
	}
	return "status " + strconv.Itoa(state.ExitCode())
}

func (p *process) signal(sig syscall.Signal) {
	// A program that was reaped already returns os.ErrProcessDone.
	_ = p.cmd.Process.Signal(sig)
}

// watch closes done once the X server, the program of the X session or GNOME
// Shell ended.
func (d *Desktop) watch() {
	server := d.procs[0]
	var session *process
	var sessionEnded <-chan struct{}
	if len(d.procs) > 1 {
		session = d.procs[1]
		sessionEnded = session.waited
	}
	go func() {
		ended := server
		select {
		case <-server.waited:
		case <-sessionEnded:
			ended = session
			// A session loses its display when the X server ends, so a server
			// that ended too is the cause.
			select {
			case <-server.waited:
				ended = server
			default:
			}
		}
		d.err = &endedError{what: ended.what, how: ended.exit()}
		close(d.done)
	}()
}

// waitAll waits for every process for at most d and reports whether all ended.
func waitAll(procs []*process, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	for _, p := range procs {
		select {
		case <-p.waited:
		case <-timer.C:
			return false
		}
	}
	return true
}

// abort ends what a start that failed had started: it kills the programs and
// removes the authority file. The cgroup is left alone, because the keeper ends
// the unit of a desktop that did not start.
func (d *Desktop) abort() {
	for _, p := range d.procs {
		p.signal(syscall.SIGKILL)
	}
	if !waitAll(d.procs, d.opt.stopGrace) {
		d.logger.Warn("a program of the desktop that did not start outlived its kill")
	}
	if err := d.removeAuthority(); err != nil {
		d.logger.Warn("the X authority file of the desktop that did not start stays", "error", err)
	}
}

func (d *Desktop) removeAuthority() error {
	if d.authority == "" {
		return nil
	}
	if err := os.Remove(d.authority); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("desktop: new desktop: %w", err)
	}
	return nil
}

// Close ends the desktop. It sends SIGTERM to the program of the X session and
// to the X server, or to GNOME Shell, and waits for them for at most a second.
// Then it sends SIGKILL to every process of the agent's cgroup but the agent,
// the shell that runs it and their (sd-pam), which closes the unit's PAM
// session after the shell exited, in three passes at most, so that nothing the
// desktop started outlives it, and removes the authority file. A second Close
// waits for the first and returns its error.
func (d *Desktop) Close() error {
	d.closeOnce.Do(func() { d.closeErr = d.close() })
	return d.closeErr
}

func (d *Desktop) close() error {
	// The session's program first, then the X server it draws on.
	for _, p := range slices.Backward(d.procs) {
		p.signal(syscall.SIGTERM)
	}
	waitAll(d.procs, d.opt.stopGrace)
	var errs []error
	if err := d.killCgroup(); err != nil {
		errs = append(errs, err)
	}
	// A program outside the agent's cgroup is not reached by the kill above.
	for _, p := range d.procs {
		p.signal(syscall.SIGKILL)
	}
	if waitAll(d.procs, d.opt.stopGrace) {
		// Every program ended, so done is closed or about to be.
		<-d.done
	} else {
		errs = append(errs, errors.New("desktop: new desktop: a program of the desktop outlived its kill"))
	}
	if err := d.removeAuthority(); err != nil {
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	d.logger.Info("the new desktop ended")
	return nil
}
