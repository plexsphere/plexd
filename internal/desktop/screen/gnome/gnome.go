//go:build linux

// Package gnome is the screen of a GNOME session on Wayland. It drives the
// interfaces of Mutter, the compositor in GNOME Shell, on the user's session
// bus: org.gnome.Mutter.RemoteDesktop puts input on the screen and carries the
// clipboard, org.gnome.Mutter.ScreenCast records the primary monitor, and the
// picture arrives through PipeWire. Neither asks the person at the screen for
// consent, which is why the caller asks before Open when the session needs it.
//
// Mutter promises no compatibility for these interfaces. What this package
// relies on was read in the sources of Mutter 46.2 and 50.1 and seen in a
// headless GNOME Shell 46.0 and 50.1.
package gnome

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/frame"
	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// The sentences of a screen that cannot be read, which an operator sees.
const (
	lockedDetail         = "the screen is locked, and GNOME lets no other program read a locked screen"
	noSharedMemoryDetail = "GNOME delivered no picture in shared memory within 5 s"
	shellGoneDetail      = "GNOME Shell of this session ended"
	busLostDetail        = "the connection to the session bus was lost"
	pictureLostDetail    = "the connection to PipeWire was lost"
	noMonitorDetail      = "GNOME has no monitor it can record"
)

// asker is the part of a *screen.Notifier the backend needs: it asks the
// person at the screen and shows the notice.
type asker interface {
	CanAsk() bool
	Ask(ctx context.Context, shown func()) (allowed bool, err error)
	ShowNotice() error
}

// picture is the part of a pipewire.Stream the backend needs: the pictures of
// one recording of Mutter.
type picture interface {
	// Changed holds a value when a new picture arrived. Its capacity is 1.
	Changed() <-chan struct{}
	// Copy copies the newest picture into dst, which it resizes. It returns
	// errNoPicture before the first one, between two sizes, and after the end.
	// The picture of a recording that ends stays until Done is closed.
	Copy(dst *screen.Image) error
	// Size stays the size of the last picture after the end.
	Size() (w, h int)
	// Done is closed when no further picture comes, and Err says why.
	Done() <-chan struct{}
	Err() error
	Close() error
}

var (
	// errNoSharedMemory is what options.openPicture returns when Mutter offered
	// no buffer in shared memory in time.
	errNoSharedMemory = errors.New("desktop: gnome: no picture in shared memory")
	// errNoPicture is what picture.Copy returns before the first picture.
	errNoPicture = errors.New("desktop: gnome: no picture arrived yet")
)

// stopTimeout bounds the wait for the end of Mutter's session. Whoever closes
// the screen has little more time than this before the process is killed.
const stopTimeout = 300 * time.Millisecond

// options are the parts of a backend a test replaces.
type options struct {
	// openPicture connects to the node nodeID of the PipeWire daemon at socket.
	openPicture func(ctx context.Context, socket string, nodeID uint32, logger *slog.Logger) (picture, error)
	// socket is the path of the user's PipeWire socket.
	socket string

	// shellWait is how long a GNOME session may take to bring up its
	// compositor: the shell owns its names only some seconds after logind
	// calls the session active.
	shellWait time.Duration
	// callTimeout bounds one method call, and the wait for what Mutter signals
	// in answer to one.
	callTimeout time.Duration
	// closedGrace is how long the end of a session waits for the end of the
	// shell. A shell that quits closes its sessions first, and both arrive
	// together.
	closedGrace time.Duration
	// settle bounds the wait for the reason of a failure. It is longer than
	// closedGrace. The bus and PipeWire
	// are two connections, so a recording can be gone before the signal that
	// says why.
	settle time.Duration
	// firstPicture bounds the wait for the first picture of a recording.
	firstPicture time.Duration
	// monitorWait is how long a running stream may be without a monitor that
	// can be recorded.
	monitorWait time.Duration
	// clipboardTimeout bounds the transfer of one text.
	clipboardTimeout time.Duration
}

func defaultOptions() options {
	return options{
		openPicture:      openPipeWire,
		socket:           pipeWireSocket(os.Getenv("XDG_RUNTIME_DIR")),
		shellWait:        5 * time.Second,
		callTimeout:      5 * time.Second,
		closedGrace:      200 * time.Millisecond,
		settle:           500 * time.Millisecond,
		firstPicture:     time.Second,
		monitorWait:      5 * time.Second,
		clipboardTimeout: 5 * time.Second,
	}
}

// pipeWireSocket returns the path of the user's PipeWire socket in runtimeDir,
// and "" when runtimeDir is not an absolute path: a relative one would be
// looked up in the working directory of the process.
func pipeWireSocket(runtimeDir string) string {
	if !filepath.IsAbs(runtimeDir) {
		return ""
	}
	return filepath.Join(runtimeDir, "pipewire-0")
}

// backend is the screen.Backend of one GNOME session.
//
// Two goroutines serve it: dispatch takes the signals of the bus in their
// order, and follow passes the changes of the picture on and records again
// after a monitor changed. A third reads the clipboard.
type backend struct {
	opt      options
	logger   *slog.Logger
	notifier asker

	bus     *dbus.Conn
	signals chan *dbus.Signal
	// shell is the unique bus name of the compositor. Calls go to it and
	// signals count only from it, so a program that takes over one of Mutter's
	// names in mid-stream gets nothing.
	shell string

	// ctx ends with the backend, whether it ended on its own or was closed.
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	changed chan struct{}
	copied  chan string
	done    chan struct{}

	mu  sync.RWMutex
	err error
	// session and cast are the paths of Mutter's two session objects.
	session, cast dbus.ObjectPath
	// started is true once the RemoteDesktop session runs.
	started bool
	// layout ends when the monitors change; each change begins a new one.
	layout       context.Context
	layoutChange context.CancelFunc
	// node receives the PipeWire node of the stream nodeOf.
	nodeOf dbus.ObjectPath
	node   chan uint32
	rec    *recording
	clip   *clipboard
}

var _ screen.Backend = (*backend)(nil)

// Connect finds the compositor of a GNOME session on the session bus at
// busAddress. A session whose compositor has no interfaces of Mutter is
// refused with a *desktop.DeclineError that names setup.Desktop. notifier asks
// and tells the person at the screen. It may be nil: the screen then has no way
// to ask and shows GNOME's own indicator only. It stays with the caller, who
// closes it after the backend. The socket of PipeWire is found through
// XDG_RUNTIME_DIR, without which Connect fails.
func Connect(ctx context.Context, setup frame.SetupMessage, busAddress string, notifier *screen.Notifier, logger *slog.Logger) (screen.Backend, error) {
	// A nil *screen.Notifier in the interface would not compare equal to nil.
	var n asker
	if notifier != nil {
		n = notifier
	}
	opt := defaultOptions()
	if opt.socket == "" {
		return nil, fmt.Errorf("desktop: gnome: find the socket of PipeWire: XDG_RUNTIME_DIR is %q, not an absolute path", os.Getenv("XDG_RUNTIME_DIR"))
	}
	b, err := connect(ctx, setup, busAddress, n, logger, opt)
	if err != nil {
		// A nil *backend in the interface would not compare equal to nil.
		return nil, err
	}
	return b, nil
}

func connect(ctx context.Context, setup frame.SetupMessage, busAddress string, notifier asker, logger *slog.Logger, opt options) (*backend, error) {
	if logger == nil {
		logger = slog.Default()
	}
	b := &backend{
		opt:      opt,
		logger:   logger,
		notifier: notifier,
		signals:  make(chan *dbus.Signal, 16),
		changed:  make(chan struct{}, 1),
		copied:   make(chan string),
		done:     make(chan struct{}),
	}
	b.ctx, b.cancel = context.WithCancel(context.Background())
	b.layout, b.layoutChange = context.WithCancel(b.ctx)

	// godbus bounds the handshake by nothing but the connection's own context,
	// which has to outlive ctx.
	busCtx, closeBus := context.WithCancel(context.Background())
	stop := context.AfterFunc(ctx, closeBus)
	bus, err := dbus.Connect(busAddress,
		dbus.WithContext(busCtx),
		dbus.WithSignalHandler(dbus.NewSequentialSignalHandler()),
		dbus.WithSerialGenerator(&serials{}),
	)
	if err != nil || !stop() {
		closeBus()
		b.cancel()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, fmt.Errorf("desktop: gnome: connect to the session bus: %w", err)
	}
	b.bus = bus
	bus.Signal(b.signals)

	if err := b.findShell(ctx, setup.Desktop); err != nil {
		_ = b.Close()
		return nil, err
	}
	b.spawn(b.dispatch)
	return b, nil
}

// serials numbers the messages to the bus. godbus's own generator remembers the
// number of each call that wants no reply for as long as the connection lives,
// and every motion of the pointer is such a call.
type serials struct{ last atomic.Uint32 }

func (s *serials) GetSerial() uint32 {
	for {
		// 0 is no valid serial.
		if n := s.last.Add(1); n != 0 {
			return n
		}
	}
}

func (s *serials) RetireSerial(uint32) {}

// findShell waits for the process that owns Mutter's names and subscribes to
// its signals.
func (b *backend) findShell(ctx context.Context, desktopName string) error {
	for _, rule := range [][]dbus.MatchOption{
		{dbus.WithMatchSender(busName), dbus.WithMatchInterface(busName), dbus.WithMatchMember("NameOwnerChanged"), dbus.WithMatchArg(0, remoteDesktopName)},
		{dbus.WithMatchSender(busName), dbus.WithMatchInterface(busName), dbus.WithMatchMember("NameOwnerChanged"), dbus.WithMatchArg(0, screenCastName)},
		{dbus.WithMatchSender(remoteDesktopName), dbus.WithMatchInterface(remoteDesktopSession)},
		{dbus.WithMatchSender(screenCastName), dbus.WithMatchInterface(screenCastStream)},
		{dbus.WithMatchSender(displayConfigName), dbus.WithMatchInterface(displayConfigName), dbus.WithMatchMember("MonitorsChanged")},
	} {
		if err := b.subscribe(ctx, rule); err != nil {
			return fmt.Errorf("desktop: gnome: subscribe to the signals of the compositor: %w", err)
		}
	}

	var wait time.Duration
	if isGNOME(desktopName) {
		wait = b.opt.shellWait
	}
	timeout := time.NewTimer(wait)
	defer timeout.Stop()
	for {
		shell, err := b.shellOwner(ctx)
		if err != nil {
			return fmt.Errorf("desktop: gnome: look for the compositor: %w", err)
		}
		if shell != "" {
			b.shell = shell
			return nil
		}
		select {
		case _, ok := <-b.signals:
			// One of the names got an owner, or the bus went away, which the
			// next question finds out.
			if !ok {
				return errors.New("desktop: gnome: look for the compositor: " + busLostDetail)
			}
		case <-timeout.C:
			return unavailable(unsupportedDetail(desktopName))
		case <-ctx.Done():
			return fmt.Errorf("desktop: gnome: look for the compositor: %w", ctx.Err())
		}
	}
}

// shellOwner returns the unique name of the process that owns both of the
// interfaces the backend needs, or "" while there is none.
func (b *backend) shellOwner(ctx context.Context) (string, error) {
	var owner string
	for _, name := range []string{remoteDesktopName, screenCastName} {
		err := b.callBus(ctx, "GetNameOwner", name).Store(&owner)
		if errorName(err) == errNameHasNoOwner {
			return "", nil
		}
		if err != nil {
			return "", err
		}
	}
	return owner, nil
}

// isGNOME tells from logind's name of the desktop whether a compositor that is
// not there yet will have Mutter's interfaces. Ubuntu calls its GNOME "ubuntu".
func isGNOME(desktopName string) bool {
	name := strings.ToLower(desktopName)
	return strings.Contains(name, "gnome") || strings.Contains(name, "ubuntu")
}

func unsupportedDetail(desktopName string) string {
	if desktopName == "" {
		return "the Wayland compositor of this session is not supported"
	}
	return "the Wayland compositor of this session (" + desktopName + ") is not supported"
}

// unavailable returns the refusal of a screen that cannot be read.
func unavailable(detail string) error {
	return &desktop.DeclineError{Reason: api.DesktopDeclineScreenUnavailable, Detail: detail}
}

// dispatch takes the signals of the bus until the connection ends.
func (b *backend) dispatch() {
	for sig := range b.signals {
		b.handle(sig)
	}
	b.end(unavailable(busLostDetail))
}

func (b *backend) handle(sig *dbus.Signal) {
	if sig.Name == busName+".NameOwnerChanged" {
		if sig.Sender == busName && ownerLeft(sig.Body, b.shell) {
			b.end(unavailable(shellGoneDetail))
		}
		return
	}
	if sig.Sender != b.shell {
		return
	}

	b.mu.RLock()
	session, nodeOf, node, clip := b.session, b.nodeOf, b.node, b.clip
	b.mu.RUnlock()
	switch sig.Name {
	case remoteDesktopSession + ".Closed":
		if sig.Path == session {
			// A lock, the stop button, or a shell that quits because the person
			// logged out.
			time.AfterFunc(b.opt.closedGrace, func() { b.end(screen.ErrCaptureClosed) })
		}
	case remoteDesktopSession + ".SelectionOwnerChanged":
		// Mutter sends these two to everyone who listens, so another session's
		// arrive here too.
		if sig.Path == session && clip != nil {
			clip.ownerChanged(sig)
		}
	case remoteDesktopSession + ".SelectionTransfer":
		if sig.Path == session && clip != nil {
			clip.transferRequested(sig)
		}
	case screenCastStream + ".PipeWireStreamAdded":
		var id uint32
		if sig.Path == nodeOf && dbus.Store(sig.Body, &id) == nil {
			select {
			case node <- id:
			default:
			}
		}
	case displayConfigName + ".MonitorsChanged":
		b.mu.Lock()
		b.layoutChange()
		b.layout, b.layoutChange = context.WithCancel(b.ctx)
		b.mu.Unlock()
	}
}

// ownerLeft tells from the body of a NameOwnerChanged whether owner gave up
// one of the names the backend uses. The shell has more names, and it gives
// some up while it runs: org.gnome.Mutter.X11 when Xwayland ends.
func ownerLeft(body []any, owner string) bool {
	var name, before, after string
	if dbus.Store(body, &name, &before, &after) != nil {
		return false
	}
	return (name == remoteDesktopName || name == screenCastName) && before == owner && after != owner
}

// end ends the backend because its screen is gone. The first reason counts, and
// none after Close.
func (b *backend) end(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ctx.Err() != nil {
		return
	}
	b.err = err
	close(b.done)
	b.cancel()
}

// spawn starts f on a goroutine Close waits for, unless the backend ended.
func (b *backend) spawn(f func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ctx.Err() == nil {
		b.wg.Go(f)
	}
}

// Done implements screen.Backend.
func (b *backend) Done() <-chan struct{} { return b.done }

// Err implements screen.Backend.
func (b *backend) Err() error {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.err
}

// Ask implements screen.Backend.
func (b *backend) Ask(ctx context.Context, shown func()) (bool, error) {
	if b.notifier == nil || !b.notifier.CanAsk() {
		return false, screen.ErrCannotAsk
	}
	return b.notifier.Ask(ctx, shown)
}

// ShowNotice implements screen.Backend. GNOME Shell shows an indicator with a
// stop button of its own while it is recorded; the notification says who is
// watching.
func (b *backend) ShowNotice() error {
	if b.notifier == nil {
		return nil
	}
	return b.notifier.ShowNotice()
}

// Close implements screen.Backend.
func (b *backend) Close() error {
	b.mu.Lock()
	b.cancel()
	stop := b.started && !errors.Is(b.err, screen.ErrCaptureClosed)
	session, rec := b.session, b.rec
	b.started, b.rec = false, nil
	b.mu.Unlock()

	if stop {
		// Mutter takes the calls in their order, so what the loop released
		// before is released. A shell that does not answer loses nothing: it
		// closes the session when the connection ends.
		ctx, cancel := context.WithTimeout(context.Background(), stopTimeout)
		if err := b.call(ctx, session, remoteDesktopSession+".Stop").Err; err != nil {
			b.logger.Debug("gnome: stop the remote desktop session", "error", err)
		}
		cancel()
	}
	if rec != nil {
		rec.close(b)
	}
	err := b.bus.Close()
	b.wg.Wait()
	return err
}
