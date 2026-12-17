//go:build linux

package gnome

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// fakeMutter owns Mutter's names on a bus and answers as Mutter 50.1 does: a
// session closed by a lock refuses a new one, a stream of a monitor that
// changed ends without a word to the session, and EnableClipboard reports the
// owner there is before it replies.
type fakeMutter struct {
	t    *testing.T
	conn *dbus.Conn

	mu    sync.Mutex
	calls []string
	// A test sets these through plant.
	noClipboard   bool
	inhibitedCast bool
	refuseCall    map[string]string
	onCall        map[string]func()
	// heldText says that a program owns the clipboard before the session is
	// connected to it.
	heldText      bool
	neverAnnounce bool

	inhibited bool
	monitor   bool
	streams   int
	session   dbus.ObjectPath
	peer      dbus.Sender
	live      map[dbus.ObjectPath]bool
	nodes     map[uint32]dbus.ObjectPath
	pastes    map[uint32]*paste
	serial    uint32
	sources   map[string]func(w *os.File)
	reading   *selectionPipe
}

// selectionPipe is one transfer to the session. Its read end is the one that
// travels with the reply, which Mutter keeps open for a moment longer. The fake
// holds its lock to touch it.
type selectionPipe struct {
	read, write *os.File
	replied     time.Time
	written     chan struct{}
}

// pending reports whether Mutter would refuse another transfer: this one is not
// finished and nobody closed the pipe.
func (p *selectionPipe) pending() bool {
	select {
	case <-p.written:
		return false
	default:
	}
	if p.replied.IsZero() || time.Since(p.replied) < 25*time.Millisecond {
		return true
	}
	_ = p.read.Close()
	fds := []unix.PollFd{{Fd: int32(p.write.Fd()), Events: unix.POLLOUT}}
	_, err := unix.Poll(fds, 0)
	return err != nil || fds[0].Revents&unix.POLLERR == 0
}

type paste struct {
	read, write *os.File
	done        chan bool
}

const (
	fakeSession = dbus.ObjectPath("/org/gnome/Mutter/RemoteDesktop/Session/u1")
	fakeCast    = dbus.ObjectPath("/org/gnome/Mutter/ScreenCast/Session/u1")
)

var errFakeUnknownObject = dbus.NewError("org.freedesktop.DBus.Error.UnknownMethod", []any{"Object does not exist"})

func fakeFailure(text string) *dbus.Error {
	return dbus.NewError("org.freedesktop.DBus.Error.Failed", []any{text})
}

// newFakeMutter connects the fake to the bus. It owns no name before own.
func newFakeMutter(t *testing.T, bus string) *fakeMutter {
	t.Helper()
	m := &fakeMutter{
		t:          t,
		monitor:    true,
		refuseCall: map[string]string{},
		onCall:     map[string]func(){},
		live:       map[dbus.ObjectPath]bool{},
		nodes:      map[uint32]dbus.ObjectPath{},
		pastes:     map[uint32]*paste{},
		sources:    map[string]func(*os.File){},
	}
	conn, err := dbus.Connect(bus, dbus.WithIncomingInterceptor(m.record))
	if err != nil {
		t.Fatalf("connect the fake compositor: %v", err)
	}
	m.conn = conn
	t.Cleanup(func() { _ = conn.Close() })
	m.export(remoteDesktopPath, remoteDesktopName, map[string]any{"CreateSession": m.createSession})
	m.export(screenCastPath, screenCastName, map[string]any{"CreateSession": m.createCast})
	return m
}

// plant changes how the fake answers.
func (m *fakeMutter) plant(change func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	change()
}

// own takes Mutter's names, the last step of a shell that starts.
func (m *fakeMutter) own() *fakeMutter {
	m.t.Helper()
	for _, name := range []string{screenCastName, remoteDesktopName, displayConfigName} {
		if reply, err := m.conn.RequestName(name, dbus.NameFlagDoNotQueue); err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
			m.t.Fatalf("own %s: %v, %v", name, reply, err)
		}
	}
	return m
}

// x11Name is the name Mutter owns while Xwayland runs.
const x11Name = "org.gnome.Mutter.X11"

// ownName takes one more name.
func (m *fakeMutter) ownName(name string) {
	m.t.Helper()
	if reply, err := m.conn.RequestName(name, dbus.NameFlagDoNotQueue); err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		m.t.Fatalf("own %s: %v, %v", name, reply, err)
	}
}

// releaseName gives a name up while the shell runs on.
func (m *fakeMutter) releaseName(name string) {
	m.t.Helper()
	if reply, err := m.conn.ReleaseName(name); err != nil || reply != dbus.ReleaseNameReplyReleased {
		m.t.Fatalf("release %s: %v, %v", name, reply, err)
	}
}

func (m *fakeMutter) export(path dbus.ObjectPath, iface string, methods map[string]any) {
	if err := m.conn.ExportMethodTable(methods, path, iface); err != nil {
		m.t.Errorf("export %s: %v", iface, err)
	}
}

// record notes each call in the order it arrives, which the handlers do not
// keep.
func (m *fakeMutter) record(msg *dbus.Message) {
	if msg.Type != dbus.TypeMethodCall {
		return
	}
	iface, _ := msg.Headers[dbus.FieldInterface].Value().(string)
	member, _ := msg.Headers[dbus.FieldMember].Value().(string)
	path, _ := msg.Headers[dbus.FieldPath].Value().(dbus.ObjectPath)
	call := strings.TrimPrefix(iface, "org.gnome.Mutter.") + "." + member
	if strings.HasPrefix(iface, screenCastStream) {
		call = string(path[strings.LastIndex(string(path), "/")+1:]) + ":" + call
	}
	for _, arg := range msg.Body {
		if options, ok := arg.(map[string]dbus.Variant); ok {
			for _, key := range slices.Sorted(maps.Keys(options)) {
				call += " " + key + "=" + options[key].String()
			}
			continue
		}
		call += fmt.Sprintf(" %v", arg)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, call)
}

// seen returns the calls so far and forgets them.
func (m *fakeMutter) seen() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	calls := m.calls
	m.calls = nil
	return calls
}

// awaitCall waits for a call that begins with prefix and returns it.
func (m *fakeMutter) awaitCall(prefix string) string {
	m.t.Helper()
	var found string
	eventually(m.t, "a call "+prefix, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		for _, call := range m.calls {
			if strings.HasPrefix(call, prefix) {
				found = call
				return true
			}
		}
		return false
	})
	return found
}

func (m *fakeMutter) count(prefix string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, call := range m.calls {
		if strings.HasPrefix(call, prefix) {
			n++
		}
	}
	return n
}

// enter runs what a test planted for method and returns the planted refusal.
func (m *fakeMutter) enter(method string) *dbus.Error {
	m.mu.Lock()
	refusal, hook := m.refuseCall[method], m.onCall[method]
	m.mu.Unlock()
	if hook != nil {
		hook()
	}
	if refusal != "" {
		return fakeFailure(refusal)
	}
	return nil
}

func (m *fakeMutter) createSession(sender dbus.Sender) (dbus.ObjectPath, *dbus.Error) {
	if err := m.enter("CreateSession"); err != nil {
		return "/", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.inhibited {
		return "/", fakeFailure("Session creation inhibited")
	}
	m.session, m.peer = fakeSession, sender
	m.export(fakeSession, "org.freedesktop.DBus.Properties", map[string]any{
		"Get": func(iface, property string) (dbus.Variant, *dbus.Error) {
			if iface != remoteDesktopSession || property != "SessionId" {
				return dbus.Variant{}, fakeFailure("no property " + iface + "." + property)
			}
			return dbus.MakeVariant("the-session-id"), nil
		},
	})
	methods := map[string]any{
		"Start":                       m.startSession,
		"Stop":                        func() *dbus.Error { return nil },
		"NotifyKeyboardKeycode":       func(uint32, bool) *dbus.Error { return nil },
		"NotifyPointerButton":         func(int32, bool) *dbus.Error { return nil },
		"NotifyPointerAxisDiscrete":   func(uint32, int32) *dbus.Error { return nil },
		"NotifyPointerMotionAbsolute": func(string, float64, float64) *dbus.Error { return nil },
		"NotifyPointerMotionRelative": func(float64, float64) *dbus.Error { return nil },
		"SetSelection":                m.setSelection,
		"SelectionRead":               m.selectionRead,
		"SelectionWrite":              m.selectionWrite,
		"SelectionWriteDone":          m.selectionWriteDone,
	}
	if !m.noClipboard {
		methods["EnableClipboard"] = m.enableClipboard
	}
	m.export(fakeSession, remoteDesktopSession, methods)
	return fakeSession, nil
}

func (m *fakeMutter) createCast(properties map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
	m.mu.Lock()
	inhibited := m.inhibitedCast
	m.mu.Unlock()
	if inhibited {
		return "/", fakeFailure("Session creation inhibited")
	}
	if id, _ := properties["remote-desktop-session-id"].Value().(string); id != "the-session-id" {
		return "/", fakeFailure("No remote desktop session")
	}
	m.export(fakeCast, screenCastSession, map[string]any{"RecordMonitor": m.recordMonitor})
	return fakeCast, nil
}

func (m *fakeMutter) recordMonitor(connector string, properties map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
	if err := m.enter("RecordMonitor"); err != nil {
		return "/", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.session == "" {
		return "/", errFakeUnknownObject
	}
	if !m.monitor || connector != "" {
		return "/", fakeFailure("Unknown monitor")
	}
	if mode, _ := properties["cursor-mode"].Value().(uint32); mode > 2 {
		return "/", fakeFailure("Unknown cursor mode")
	}
	m.streams++
	stream := dbus.ObjectPath(fmt.Sprintf("/org/gnome/Mutter/ScreenCast/Stream/u%d", m.streams))
	m.live[stream] = true
	m.export(stream, screenCastStream, map[string]any{
		"Start": func() *dbus.Error { m.announce(stream); return nil },
		"Stop":  func() *dbus.Error { return nil },
	})
	return stream, nil
}

func (m *fakeMutter) startSession() *dbus.Error {
	if err := m.enter("Start"); err != nil {
		return err
	}
	m.mu.Lock()
	streams := slices.Collect(maps.Keys(m.live))
	m.mu.Unlock()
	for _, stream := range streams {
		m.announce(stream)
	}
	return nil
}

// announce sends the node of a stream to the session's owner only.
func (m *fakeMutter) announce(stream dbus.ObjectPath) {
	m.mu.Lock()
	peer, silent := m.peer, m.neverAnnounce
	node := uint32(100 + len(m.nodes))
	m.nodes[node] = stream
	m.mu.Unlock()
	if silent {
		return
	}
	m.conn.Send(&dbus.Message{
		Type: dbus.TypeSignal,
		Headers: map[dbus.HeaderField]dbus.Variant{
			dbus.FieldDestination: dbus.MakeVariant(string(peer)),
			dbus.FieldPath:        dbus.MakeVariant(stream),
			dbus.FieldInterface:   dbus.MakeVariant(screenCastStream),
			dbus.FieldMember:      dbus.MakeVariant("PipeWireStreamAdded"),
			dbus.FieldSignature:   dbus.MakeVariant(dbus.SignatureOf(node)),
		},
		Body: []any{node},
	}, nil)
}

func (m *fakeMutter) emit(path dbus.ObjectPath, name string, args ...any) {
	if err := m.conn.Emit(path, name, args...); err != nil {
		m.t.Errorf("emit %s: %v", name, err)
	}
}

// closeSession does what the stop button of the shell does.
func (m *fakeMutter) closeSession() {
	m.mu.Lock()
	session := m.session
	m.session = ""
	m.live = map[dbus.ObjectPath]bool{}
	m.mu.Unlock()
	if session == "" {
		return
	}
	_ = m.conn.Export(nil, session, remoteDesktopSession)
	m.emit(session, remoteDesktopSession+".Closed")
}

// lock does what the shell does when the screen locks: it closes the sessions
// and refuses new ones.
func (m *fakeMutter) lock() {
	m.mu.Lock()
	m.inhibited = true
	m.mu.Unlock()
	m.closeSession()
}

// setMonitor plugs the monitor in or out, or changes its size: either ends the
// streams, and only DisplayConfig says so.
func (m *fakeMutter) setMonitor(there bool) {
	m.mu.Lock()
	m.monitor = there
	m.live = map[dbus.ObjectPath]bool{}
	m.mu.Unlock()
	m.emit("/org/gnome/Mutter/DisplayConfig", displayConfigName+".MonitorsChanged")
}

// mimeTypes is the list of types as Mutter sends it, in a struct of one member.
type mimeTypes struct{ Types []string }

// owner tells the session that the clipboard belongs to a program with types.
// With own the program is the session itself.
func (m *fakeMutter) owner(own bool, types ...string) {
	options := map[string]dbus.Variant{}
	if len(types) > 0 {
		options["mime-types"] = dbus.MakeVariant(mimeTypes{types})
		options["session-is-owner"] = dbus.MakeVariant(own)
	}
	m.emit(fakeSession, remoteDesktopSession+".SelectionOwnerChanged", options)
}

// copyText puts text on the clipboard as a program at the screen.
func (m *fakeMutter) copyText(text string) {
	m.source(func(w *os.File) { _, _ = w.WriteString(text) })
	m.owner(false, "text/plain", textType, "UTF8_STRING")
}

// programEnds has Mutter offer the text of the program that owned the
// clipboard, under the one type it kept.
func (m *fakeMutter) programEnds() {
	m.owner(false)
	m.owner(false, textType)
}

// source sets who answers the next reads of the clipboard.
func (m *fakeMutter) source(write func(w *os.File)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sources[textType] = write
}

func (m *fakeMutter) enableClipboard(map[string]dbus.Variant) *dbus.Error {
	m.mu.Lock()
	held := m.heldText
	m.mu.Unlock()
	if held {
		m.owner(false, "text/plain", textType, "UTF8_STRING")
	}
	return nil
}

func (m *fakeMutter) setSelection(options map[string]dbus.Variant) *dbus.Error {
	types, ok := options["mime-types"].Value().([]string)
	if !ok {
		return fakeFailure("No mime types in mime types list")
	}
	m.owner(true, types...)
	return nil
}

func (m *fakeMutter) selectionRead(mimeType string) (dbus.UnixFD, *dbus.Error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	write := m.sources[mimeType]
	if write == nil {
		return -1, fakeFailure("No selection owner available")
	}
	if m.reading != nil && m.reading.pending() {
		return -1, dbus.NewError(errLimitsExceeded, []any{"Tried to read in parallel"})
	}
	r, w, err := os.Pipe()
	if err != nil {
		return -1, fakeFailure(err.Error())
	}
	fd := dbus.UnixFD(r.Fd())
	p := &selectionPipe{read: r, write: w, written: make(chan struct{})}
	m.reading = p
	m.t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
	// The hook runs without the lock, so that it can change the owner.
	m.mu.Unlock()
	_ = m.enter("SelectionRead")
	m.mu.Lock()
	p.replied = time.Now()
	go func() {
		write(w)
		m.mu.Lock()
		defer m.mu.Unlock()
		close(p.written)
		_ = w.Close()
	}()
	return fd, nil
}

// paste asks the session for its text as a program at the screen does, and
// returns what arrived.
func (m *fakeMutter) paste(mimeType string) (text string, ok bool) {
	m.t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		m.t.Fatal(err)
	}
	defer r.Close()
	p := &paste{read: r, write: w, done: make(chan bool, 1)}
	m.mu.Lock()
	m.serial++
	serial := m.serial
	m.pastes[serial] = p
	m.mu.Unlock()
	m.emit(fakeSession, remoteDesktopSession+".SelectionTransfer", mimeType, serial)
	select {
	case ok = <-p.done:
	case <-time.After(testTimeout):
		m.t.Fatal("no answer to a paste")
	}
	_ = w.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		m.t.Fatal(err)
	}
	return string(data), ok
}

func (m *fakeMutter) selectionWrite(serial uint32) (dbus.UnixFD, *dbus.Error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.pastes[serial]
	if p == nil {
		return -1, fakeFailure("Transfer serial doesn't match any transfer request")
	}
	return dbus.UnixFD(p.write.Fd()), nil
}

func (m *fakeMutter) selectionWriteDone(serial uint32, success bool) *dbus.Error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p := m.pastes[serial]; p != nil {
		p.done <- success
	}
	return nil
}

// fakePicture is one connection to the fake's PipeWire. Its pixels all hold
// the number of its node. As a pipewire.Stream, it has no picture once it
// ended or was closed, and it still knows its size.
type fakePicture struct {
	node          uint32
	width, height int
	changed       chan struct{}
	done          chan struct{}
	err           error

	mu     sync.Mutex
	blank  bool
	closed bool
	ended  bool
	// misses counts the copies without a picture.
	misses int
}

func newFakePicture(node uint32, w, h int) *fakePicture {
	return &fakePicture{node: node, width: w, height: h, changed: make(chan struct{}, 1), done: make(chan struct{})}
}

func (p *fakePicture) Changed() <-chan struct{} { return p.changed }
func (p *fakePicture) Size() (w, h int)         { return p.width, p.height }
func (p *fakePicture) Done() <-chan struct{}    { return p.done }
func (p *fakePicture) Err() error               { return p.err }

func (p *fakePicture) Copy(dst *screen.Image) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.blank || p.ended {
		p.misses++
		return errNoPicture
	}
	dst.Resize(p.width, p.height)
	for i := range dst.Pix {
		dst.Pix[i] = byte(p.node)
	}
	return nil
}

// Close ends the stream, which then has no error.
func (p *fakePicture) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	p.finish(nil)
	return nil
}

func (p *fakePicture) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

// draw announces a new picture.
func (p *fakePicture) draw() {
	p.mu.Lock()
	p.blank = false
	p.mu.Unlock()
	select {
	case p.changed <- struct{}{}:
	default:
	}
}

// vanish lets go of the picture, as pipewire does while a running stream
// changes its size.
func (p *fakePicture) vanish() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.blank = true
}

func (p *fakePicture) missed() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.misses
}

// end is a lost connection or a node that is gone.
func (p *fakePicture) end() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.finish(errors.New("the node is gone"))
}

// finish ends the stream once. The caller holds mu.
func (p *fakePicture) finish(err error) {
	if !p.ended {
		p.ended, p.err = true, err
		close(p.done)
	}
}

// fakePipeWire hands out pictures of its size and remembers them.
type fakePipeWire struct {
	mu            sync.Mutex
	width, height int
	// opened takes a request before a picture is handed out, for what a test
	// wants to happen in between.
	opened   func(ctx context.Context) error
	blank    bool
	pictures []*fakePicture
	sockets  []string
}

func (p *fakePipeWire) open(ctx context.Context, socket string, node uint32, _ *slog.Logger) (picture, error) {
	p.mu.Lock()
	opened := p.opened
	p.mu.Unlock()
	if opened != nil {
		if err := opened(ctx); err != nil {
			return nil, err
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	pic := newFakePicture(node, p.width, p.height)
	if pic.blank = p.blank; !pic.blank {
		pic.draw()
	}
	p.pictures = append(p.pictures, pic)
	p.sockets = append(p.sockets, socket)
	return pic, nil
}

func (p *fakePipeWire) resize(w, h int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.width, p.height = w, h
}

// picture waits for the nth picture.
func (p *fakePipeWire) picture(t *testing.T, n int) *fakePicture {
	t.Helper()
	var pic *fakePicture
	eventually(t, fmt.Sprintf("picture %d", n), func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		if len(p.pictures) > n {
			pic = p.pictures[n]
		}
		return pic != nil
	})
	return pic
}

// testTimeout is how long a test waits for what has to happen.
const testTimeout = 10 * time.Second

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(testTimeout); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no %s within %s", what, testTimeout)
		}
	}
}
