//go:build linux

// Package x11 is the screen.Backend of an X server. DAMAGE says when the
// picture changed and MIT-SHM reads it, XFIXES gives the cursor, RandR the
// primary monitor, XTEST takes the input, and the CLIPBOARD selection carries
// the text. The notice and the approval dialog are windows of its own.
package x11

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/damage"
	"github.com/jezek/xgb/randr"
	"github.com/jezek/xgb/shm"
	"github.com/jezek/xgb/xfixes"
	"github.com/jezek/xgb/xproto"
	"github.com/jezek/xgb/xtest"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/frame"
	"github.com/plexsphere/plexd/internal/desktop/screen"
)

const (
	// connectTimeout bounds Connect as a whole. The server is on this machine
	// and answers in milliseconds, so only one that hangs reaches it.
	connectTimeout = 10 * time.Second
	// closeTimeout bounds the goodbye to the server in Close. It is short,
	// because the loop gives Close less than half a second.
	closeTimeout = 300 * time.Millisecond
	// defaultInterval is how often the pointer is polled until SetInterval says
	// otherwise: the shortest interval of the loop's pacer.
	defaultInterval = 33 * time.Millisecond
	// cookieBytes is the length of a MIT-MAGIC-COOKIE-1.
	cookieBytes = 16
)

// socketDir is where X servers listen. The tests replace it.
var socketDir = "/tmp/.X11-unix"

func init() {
	// xgb writes to standard error on its own, "Could not get authority info"
	// for a display without a cookie among it. What matters in those lines also
	// comes back as an error.
	xgb.Logger = log.New(io.Discard, "", 0)
}

// errClosed is returned by a call that Close ended.
var errClosed = errors.New("desktop: x11: the screen is closed")

// backend is a connection to one X server.
//
// Two goroutines serve it: pump takes the events off xgb's queue, and run
// handles them, polls the pointer and watches over the notice. The methods of
// screen.Backend run on the caller's goroutine. xgb allows requests from all of
// them.
type backend struct {
	logger   *slog.Logger
	notifier *screen.Notifier
	display  int
	// cookie is the one the connection was opened with. A dialog whose
	// connection ended uses it to ask whether the server is still there.
	cookie []byte

	raw    net.Conn
	conn   *xgb.Conn
	setup  *xproto.SetupInfo
	root   xproto.Window
	depth  byte
	format pixelFormat
	atoms  map[string]xproto.Atom
	// hasMonitors says that the server lists its monitors, which RandR does
	// from version 1.5 on.
	hasMonitors bool

	changed   chan struct{}
	copied    chan string
	intervals chan time.Duration

	quit      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup

	done chan struct{}
	err  error

	// grabMu is held for the length of a Grab, so that Close does not take the
	// shared memory away under it. It guards what only Open, Grab and Close
	// touch.
	grabMu  sync.Mutex
	damage  damage.Damage
	region  xfixes.Region
	hasSHM  bool
	picture picture

	// clipboard is the state of the run goroutine's transfers.
	clipboard clipboardReader

	// mu guards everything below.
	mu      sync.Mutex
	monitor area
	cursor  *cursorImage
	// cursorStale says that the cursor has another picture than the one held.
	cursorStale bool
	// drawnPointer is where the last Grab saw the pointer.
	drawnPointer pointer
	interval     time.Duration
	opened       bool
	notice       *notice
	dialog       *dialogWindow
	selection    selection
}

// Connect connects to the X server setup names. notifier may be nil; approval
// is asked for through it when it can ask, and in a window otherwise.
//
// A server that does not let plexd in, or lacks what the capture needs, is a
// *desktop.DeclineError. ctx bounds Connect only.
func Connect(ctx context.Context, setup frame.SetupMessage, notifier *screen.Notifier, logger *slog.Logger) (screen.Backend, error) {
	b, err := connect(ctx, setup, notifier, logger)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func connect(ctx context.Context, setup frame.SetupMessage, notifier *screen.Notifier, logger *slog.Logger) (*backend, error) {
	if n := len(setup.XCookie); n != 0 && n != cookieBytes {
		return nil, fmt.Errorf("desktop: x11: a cookie of %d bytes, want %d", n, cookieBytes)
	}
	b := &backend{
		logger:    logger.With("component", "desktop"),
		notifier:  notifier,
		display:   setup.XDisplay,
		cookie:    setup.XCookie,
		changed:   make(chan struct{}, 1),
		copied:    make(chan string, copiedBacklog),
		intervals: make(chan time.Duration, 1),
		quit:      make(chan struct{}),
		done:      make(chan struct{}),
		interval:  defaultInterval,
	}

	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	raw, err := b.dial(ctx)
	if err != nil {
		return nil, b.refused(parent, err)
	}
	b.raw = raw
	// xgb knows no context. Closing the connection ends whatever it waits for.
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })

	// DECISION: xgb opens the connection with the request the backend wrote.
	// Given no cookie, xgb reads the authority file that XAUTHORITY or HOME
	// names and sends the entry it finds there, or gives up on one of another
	// protocol. The setup's cookie, or none, is all the agent may send. So xgb
	// gets a cookie that is never sent, which keeps it away from the file.
	opening := &opening{Conn: raw, hello: hello(setup.XCookie)}
	if b.conn, err = xgb.NewConnNetWithCookieHex(opening, strings.Repeat("00", cookieBytes)); err != nil {
		_ = raw.Close()
		stop()
		return nil, b.refused(parent, err)
	}
	if err := b.handshake(); err != nil {
		_ = raw.Close()
		stop()
		if declined := (*desktop.DeclineError)(nil); errors.As(err, &declined) {
			return nil, err
		}
		return nil, b.refused(parent, err)
	}
	if !stop() {
		return nil, b.refused(parent, context.Cause(ctx))
	}

	events := make(chan xgb.Event)
	b.wg.Add(2)
	go b.pump(events)
	go b.run(events)
	return b, nil
}

// dial connects to the socket of the X server.
func (b *backend) dial(ctx context.Context) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "unix", fmt.Sprintf("%s/X%d", socketDir, b.display))
}

// hello is the request a client opens a connection with: the byte order xgb
// speaks, version 11.0, and cookie when there is one.
func hello(cookie []byte) []byte {
	const protocol = "MIT-MAGIC-COOKIE-1"
	if len(cookie) == 0 {
		return []byte{'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	}
	msg := make([]byte, 12+xgb.Pad(len(protocol))+xgb.Pad(len(cookie)))
	msg[0], msg[2] = 'l', 11
	binary.LittleEndian.PutUint16(msg[6:], uint16(len(protocol)))
	binary.LittleEndian.PutUint16(msg[8:], uint16(len(cookie)))
	copy(msg[12:], protocol)
	copy(msg[12+xgb.Pad(len(protocol)):], cookie)
	return msg
}

// opening is the connection as xgb gets it. The first write, xgb's request to
// open the connection, sends hello in its place.
type opening struct {
	net.Conn
	// hello is nil once it was sent. Only xgb writes, first in
	// NewConnNetWithCookieHex and later on the goroutine that it starts.
	hello []byte
}

func (c *opening) Write(p []byte) (int, error) {
	if c.hello == nil {
		return c.Conn.Write(p)
	}
	msg := c.hello
	c.hello = nil
	if _, err := c.Conn.Write(msg); err != nil {
		return 0, err
	}
	return len(p), nil
}

// refused is the answer for a server that did not let plexd in: the decline the
// contract has for it, or parent's error when the caller gave up.
func (b *backend) refused(parent context.Context, err error) error {
	if cause := parent.Err(); cause != nil {
		return fmt.Errorf("desktop: x11: connect to display :%d: %w", b.display, cause)
	}
	b.logger.Warn("X server refused the connection", "display", b.display, "error", err)
	return b.unavailable("the X server of display :%d refused the connection", b.display)
}

func (b *backend) unavailable(format string, args ...any) error {
	return &desktop.DeclineError{
		Reason: api.DesktopDeclineScreenUnavailable,
		Detail: fmt.Sprintf(format, args...),
	}
}

// handshake learns what the server is and prepares the extensions.
//
// xgb keeps the events and errors of the extensions in maps of the whole
// process, which each Init below writes and the reader of every connection
// reads, without a lock. So all of them run here, before anything asks the
// server for an event, and an agent opens one connection only.
func (b *backend) handshake() error {
	b.setup = xproto.Setup(b.conn)
	root := b.setup.DefaultScreen(b.conn)
	b.root, b.depth = root.Root, root.RootDepth
	var err error
	if b.format, err = formatOf(b.setup, root); err != nil {
		return b.unavailable("the X server of display :%d has %s", b.display, err)
	}

	for _, e := range []struct {
		name string
		init func(*xgb.Conn) error
	}{
		{"XFIXES", xfixes.Init},
		{"DAMAGE", damage.Init},
		{"XTEST", xtest.Init},
	} {
		if err := e.init(b.conn); err != nil {
			if errors.Is(err, io.EOF) {
				return err
			}
			return b.unavailable("the X server of display :%d lacks the extension %s", b.display, e.name)
		}
	}
	b.hasSHM = shm.Init(b.conn) == nil
	b.hasMonitors = randr.Init(b.conn) == nil

	// Each extension wants to hear its client's version before anything else.
	if _, err := xfixes.QueryVersion(b.conn, 5, 0).Reply(); err != nil {
		return err
	}
	if _, err := damage.QueryVersion(b.conn, 1, 1).Reply(); err != nil {
		return err
	}
	if b.hasMonitors {
		v, err := randr.QueryVersion(b.conn, 1, 5).Reply()
		if err != nil {
			return err
		}
		b.hasMonitors = v.MajorVersion > 1 || v.MinorVersion >= 5
	}
	if b.atoms, err = internAtoms(b.conn); err != nil {
		return err
	}
	b.monitor, err = b.readMonitor()
	return err
}

// The atoms the backend uses.
const (
	atomClipboard     = "CLIPBOARD"
	atomUTF8          = "UTF8_STRING"
	atomIncr          = "INCR"
	atomTargets       = "TARGETS"
	atomTimestamp     = "TIMESTAMP"
	atomTransfer      = "PLEXD_CLIPBOARD"
	atomProtocols     = "WM_PROTOCOLS"
	atomDeleteWindow  = "WM_DELETE_WINDOW"
	atomNetName       = "_NET_WM_NAME"
	atomNetType       = "_NET_WM_WINDOW_TYPE"
	atomNetTypeDialog = "_NET_WM_WINDOW_TYPE_DIALOG"
	atomNetTypeNotice = "_NET_WM_WINDOW_TYPE_NOTIFICATION"
	atomNetState      = "_NET_WM_STATE"
	atomNetStateAbove = "_NET_WM_STATE_ABOVE"
)

func internAtoms(conn *xgb.Conn) (map[string]xproto.Atom, error) {
	names := []string{
		atomClipboard, atomUTF8, atomIncr, atomTargets, atomTimestamp, atomTransfer,
		atomProtocols, atomDeleteWindow, atomNetName, atomNetType, atomNetTypeDialog,
		atomNetTypeNotice, atomNetState, atomNetStateAbove,
	}
	cookies := make([]xproto.InternAtomCookie, len(names))
	for i, name := range names {
		cookies[i] = xproto.InternAtom(conn, false, uint16(len(name)), name)
	}
	atoms := make(map[string]xproto.Atom, len(names))
	for i, name := range names {
		reply, err := cookies[i].Reply()
		if err != nil {
			return nil, fmt.Errorf("desktop: x11: intern %s: %w", name, err)
		}
		atoms[name] = reply.Atom
	}
	return atoms, nil
}

// isXError says whether the server refused a request. Every other error means
// that the connection is gone.
func isXError(err error) bool {
	var xerr xgb.Error
	return errors.As(err, &xerr)
}

// pump hands the events to run. It reads until xgb ends, also after quit: xgb's
// reader waits for room in its queue, and it would stay behind.
func (b *backend) pump(events chan<- xgb.Event) {
	defer b.wg.Done()
	defer close(events)
	for {
		ev, xerr := b.conn.WaitForEvent()
		if ev == nil && xerr == nil {
			break
		}
		if xerr != nil {
			// The answer to a request nobody waits for, such as a property on a
			// window that has gone in the meantime.
			b.logger.Debug("X server refused a request", "display", b.display, "error", xerr)
			continue
		}
		select {
		case events <- ev:
		case <-b.quit:
		}
	}
	select {
	case <-b.quit:
	default:
		b.err = b.unavailable("the X server of display :%d closed the connection", b.display)
		close(b.done)
	}
}

// run handles the events and does what has to be done by the clock.
func (b *backend) run(events <-chan xgb.Event) {
	defer b.wg.Done()
	// Nothing needs the clock before Open sends the first interval.
	ticker := time.NewTicker(time.Hour)
	ticker.Stop()
	defer ticker.Stop()
	for {
		select {
		case <-b.quit:
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			b.handle(ev)
		case d := <-b.intervals:
			ticker.Reset(d)
		case now := <-ticker.C:
			b.pollPointer()
			b.keepNoticeOnTop(now)
			b.expireTransfer(now)
		}
	}
}

func (b *backend) handle(ev xgb.Event) {
	switch ev := ev.(type) {
	case damage.NotifyEvent:
		b.signal()
	case xfixes.CursorNotifyEvent:
		b.cursorChanged()
	case randr.ScreenChangeNotifyEvent, randr.NotifyEvent:
		b.monitorChanged()
	case xproto.ConfigureNotifyEvent:
		// The root window reports a monitor that was defined by hand.
		if ev.Window == b.root {
			b.monitorChanged()
			return
		}
		b.toDialog(ev.Window, ev)
	case xfixes.SelectionNotifyEvent:
		b.ownerChanged(ev)
	case xproto.SelectionNotifyEvent:
		b.transferAnswered(ev)
	case xproto.PropertyNotifyEvent:
		b.transferContinued(ev)
	case xproto.SelectionRequestEvent:
		b.serveSelection(ev)
	case xproto.MapNotifyEvent:
		b.toDialog(ev.Window, ev)
	case xproto.DestroyNotifyEvent:
		b.toDialog(ev.Window, ev)
	case xproto.KeyPressEvent:
		b.toDialog(ev.Event, ev)
	case xproto.ButtonPressEvent:
		b.toDialog(ev.Event, ev)
	case xproto.ButtonReleaseEvent:
		b.toDialog(ev.Event, ev)
	case xproto.ClientMessageEvent:
		b.toDialog(ev.Window, ev)
	}
}

func (b *backend) monitorChanged() {
	changed, err := b.followMonitor()
	if err != nil {
		b.logger.Debug("monitor not read", "display", b.display, "error", err)
		return
	}
	if changed {
		b.signal()
	}
}

// signal puts a value into Changed unless one is there.
func (b *backend) signal() {
	select {
	case b.changed <- struct{}{}:
	default:
	}
}

// Open implements screen.Backend.
func (b *backend) Open(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.grabMu.Lock()
	defer b.grabMu.Unlock()
	if b.damage != 0 {
		return errors.New("desktop: x11: open twice")
	}

	// The events come first and what they report on is read after them, so that
	// a change in between is seen at least once.
	if err := b.watchMonitor(); err != nil {
		return err
	}
	if err := xfixes.SelectCursorInputChecked(b.conn, b.root, xfixes.CursorNotifyMaskDisplayCursor).Check(); err != nil {
		return fmt.Errorf("desktop: x11: watch the cursor: %w", err)
	}
	if err := b.openClipboard(); err != nil {
		return err
	}
	// Without this a program that grabs the server, as window managers do while
	// a window is moved, would stop the very input that lets it go again.
	if err := xtest.GrabControlChecked(b.conn, true).Check(); err != nil {
		return fmt.Errorf("desktop: x11: ignore server grabs: %w", err)
	}
	if err := b.openDamage(); err != nil {
		return err
	}

	// A server that refuses the picture is found out here, where the attach can
	// still be declined.
	if err := b.refresh(xproto.Rectangle{}); err != nil {
		return err
	}

	b.mu.Lock()
	b.opened, b.cursorStale = true, true
	interval := b.interval
	b.mu.Unlock()
	b.setPolling(interval)
	b.signal()
	return nil
}

func (b *backend) watchMonitor() error {
	if b.hasMonitors {
		const mask = randr.NotifyMaskScreenChange | randr.NotifyMaskCrtcChange | randr.NotifyMaskOutputChange
		if err := randr.SelectInputChecked(b.conn, b.root, mask).Check(); err != nil {
			return fmt.Errorf("desktop: x11: watch the monitors: %w", err)
		}
	}
	if err := xproto.ChangeWindowAttributesChecked(b.conn, b.root, xproto.CwEventMask, []uint32{xproto.EventMaskStructureNotify}).Check(); err != nil {
		return fmt.Errorf("desktop: x11: watch the screen: %w", err)
	}
	_, err := b.followMonitor()
	return err
}

func (b *backend) openDamage() error {
	region, err := xfixes.NewRegionId(b.conn)
	if err != nil {
		return fmt.Errorf("desktop: x11: %w", err)
	}
	if err := xfixes.CreateRegionChecked(b.conn, region, nil).Check(); err != nil {
		return fmt.Errorf("desktop: x11: create a region: %w", err)
	}
	id, err := damage.NewDamageId(b.conn)
	if err != nil {
		return fmt.Errorf("desktop: x11: %w", err)
	}
	// One event for the first change after each Grab is all the loop needs.
	if err := damage.CreateChecked(b.conn, id, xproto.Drawable(b.root), damage.ReportLevelNonEmpty).Check(); err != nil {
		return fmt.Errorf("desktop: x11: watch the picture: %w", err)
	}
	b.region, b.damage = region, id
	return nil
}

// Changed implements screen.Backend.
func (b *backend) Changed() <-chan struct{} { return b.changed }

// SetInterval implements screen.Backend.
func (b *backend) SetInterval(d time.Duration) {
	d = max(d, time.Millisecond)
	b.mu.Lock()
	b.interval = d
	opened := b.opened
	b.mu.Unlock()
	if opened {
		b.setPolling(d)
	}
}

// setPolling hands run the interval, in place of one it did not take yet.
func (b *backend) setPolling(d time.Duration) {
	select {
	case <-b.intervals:
	default:
	}
	b.intervals <- d
}

// Done implements screen.Backend.
func (b *backend) Done() <-chan struct{} { return b.done }

// Err implements screen.Backend.
func (b *backend) Err() error {
	select {
	case <-b.done:
		return b.err
	default:
		return nil
	}
}

// Close implements screen.Backend.
func (b *backend) Close() error {
	b.closeOnce.Do(func() {
		close(b.quit)
		// The server takes the windows down and lets the memory go by itself
		// once the connection ends, but a moment later. One answered request
		// means that this one and all before it are done. The deadline ends
		// every call that waits for a server that hangs, a Grab among them.
		_ = b.raw.SetDeadline(time.Now().Add(closeTimeout))
		b.grabMu.Lock()
		defer b.grabMu.Unlock()
		b.releasePicture()
		b.damage = 0
		b.dropNotice()
		_, _ = xproto.GetInputFocus(b.conn).Reply()
		_ = b.raw.Close()
		b.wg.Wait()
	})
	return nil
}
