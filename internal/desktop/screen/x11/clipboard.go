//go:build linux

package x11

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xfixes"
	"github.com/jezek/xgb/xproto"

	"github.com/plexsphere/plexd/internal/desktop"
)

const (
	// maxCopiedBytes bounds a text read from the clipboard. A longer one fits
	// into no message to the viewer.
	maxCopiedBytes = desktop.MaxChannelMessageBytes
	// copiedBacklog is how many copied texts wait for the loop. Beyond it the
	// oldest goes: what counts of a clipboard is what it holds now.
	copiedBacklog = 4
	// transferTimeout ends a read whose owner stopped answering.
	transferTimeout = 10 * time.Second
	// changePropertyHeader is the length of a ChangeProperty request without
	// its value.
	changePropertyHeader = 24
	// longBytes is the size of one element of a property of format 32.
	longBytes = 4
)

// selection is the text on the clipboard as far as this side knows. The zero
// value knows nothing. It is guarded by the backend's mu.
type selection struct {
	// window owns the selection while a text of the viewer is on it.
	window xproto.Window
	// offered is the last text of the viewer. It is kept after another program
	// took the selection over: the server asks for it no longer, and the events
	// that say so may be older than the next SetClipboard.
	offered string
	// since is when the server made window the owner.
	since xproto.Timestamp
	// both is the text the viewer and the screen hold, when known is true.
	both  string
	known bool
}

// offer takes a text of the viewer.
func (s *selection) offer(text string) {
	s.offered, s.both, s.known = text, text, true
}

// copiedText takes a text that was copied on the screen and reports whether the
// viewer has to hear of it. A clipboard manager takes the selection over with
// the very text it holds, so the same text is not news.
func (s *selection) copiedText(text string) bool {
	if s.known && s.both == text {
		return false
	}
	s.both, s.known = text, true
	return true
}

// openClipboard makes the window that owns the selection and asks for news of
// the owner. What the clipboard holds now is not read.
func (b *backend) openClipboard() error {
	window, err := b.createHelperWindow(0)
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.selection.window = window
	b.mu.Unlock()
	// A selection without an owner holds no text, so only a new owner counts.
	const mask = xfixes.SelectionEventMaskSetSelectionOwner
	if err := xfixes.SelectSelectionInputChecked(b.conn, window, b.atoms[atomClipboard], mask).Check(); err != nil {
		return fmt.Errorf("desktop: x11: watch the clipboard: %w", err)
	}
	return nil
}

// createHelperWindow makes a window nobody sees, which selections need on both
// sides.
func (b *backend) createHelperWindow(events uint32) (xproto.Window, error) {
	window, err := xproto.NewWindowId(b.conn)
	if err != nil {
		return 0, fmt.Errorf("desktop: x11: %w", err)
	}
	err = xproto.CreateWindowChecked(b.conn, 0, window, b.root, -1, -1, 1, 1, 0,
		xproto.WindowClassInputOnly, xproto.WindowClassCopyFromParent,
		xproto.CwOverrideRedirect|xproto.CwEventMask, []uint32{1, events}).Check()
	if err != nil {
		return 0, fmt.Errorf("desktop: x11: create a window: %w", err)
	}
	return window, nil
}

// Copied implements screen.Backend.
func (b *backend) Copied() <-chan string { return b.copied }

// SetClipboard implements screen.Backend.
func (b *backend) SetClipboard(text string) error {
	// Each reader gets the text in one request, and the bound of a message to
	// the viewer lies far below what a server takes.
	if limit := int(b.setup.MaximumRequestLength)*longBytes - changePropertyHeader; len(text) > limit {
		return fmt.Errorf("desktop: x11: a text of %d bytes for the clipboard, the server takes %d", len(text), limit)
	}
	b.mu.Lock()
	b.selection.offer(text)
	window := b.selection.window
	b.mu.Unlock()
	if window == 0 {
		return errors.New("desktop: x11: the screen is not open")
	}
	if err := xproto.SetSelectionOwnerChecked(b.conn, window, b.atoms[atomClipboard], xproto.TimeCurrentTime).Check(); err != nil {
		return fmt.Errorf("desktop: x11: take the clipboard: %w", err)
	}
	return nil
}

// serveSelection answers a program that pastes the viewer's text.
func (b *backend) serveSelection(ev xproto.SelectionRequestEvent) {
	b.mu.Lock()
	s := b.selection
	b.mu.Unlock()
	if ev.Owner != s.window || ev.Selection != b.atoms[atomClipboard] {
		return
	}
	answer := xproto.SelectionNotifyEvent{
		Time:      ev.Time,
		Requestor: ev.Requestor,
		Selection: ev.Selection,
		Target:    ev.Target,
		Property:  ev.Property,
	}
	if answer.Property == xproto.AtomNone {
		// A client from before the ICCCM names no property and means this one.
		answer.Property = ev.Target
	}
	switch ev.Target {
	case b.atoms[atomTargets]:
		b.setLongs(ev.Requestor, answer.Property, xproto.AtomAtom,
			uint32(b.atoms[atomTargets]), uint32(b.atoms[atomTimestamp]), uint32(b.atoms[atomUTF8]))
	case b.atoms[atomTimestamp]:
		b.setLongs(ev.Requestor, answer.Property, xproto.AtomInteger, uint32(s.since))
	case b.atoms[atomUTF8]:
		b.setBytes(ev.Requestor, answer.Property, b.atoms[atomUTF8], s.offered)
	default:
		answer.Property = xproto.AtomNone
	}
	xproto.SendEvent(b.conn, false, ev.Requestor, xproto.EventMaskNoEvent, string(answer.Bytes()))
}

func (b *backend) setBytes(window xproto.Window, property, kind xproto.Atom, value string) {
	xproto.ChangeProperty(b.conn, xproto.PropModeReplace, window, property, kind, 8, uint32(len(value)), []byte(value))
}

func (b *backend) setLongs(window xproto.Window, property, kind xproto.Atom, values ...uint32) {
	data := make([]byte, longBytes*len(values))
	for i, v := range values {
		xgb.Put32(data[longBytes*i:], v)
	}
	xproto.ChangeProperty(b.conn, xproto.PropModeReplace, window, property, kind, 32, uint32(len(values)), data)
}

// clipboardReader reads the text of one owner after the other. Only the run
// goroutine touches it.
type clipboardReader struct {
	current *transfer
	// next is the time of an owner that came while current was read, when
	// waiting is true.
	next    xproto.Timestamp
	waiting bool
}

// transfer is one read of the selection. Each has a window of its own, so an
// answer that comes after it was given up belongs to nothing.
type transfer struct {
	window   xproto.Window
	deadline time.Time
	// overtaken says that the viewer's text took the place of this one while it
	// was read.
	overtaken bool
	textReader
}

// property is what GetProperty returned.
type property struct {
	kind   xproto.Atom
	format byte
	value  []byte
	// more says that the property is longer than what was read of it.
	more bool
}

// textReader puts the text of a selection together.
type textReader struct {
	utf8, incr xproto.Atom
	// parts says that the owner sends the text in parts, each after the one
	// before it was deleted. An empty one is the last.
	parts bool
	text  []byte
	// over says that the text passed the bound. The rest is taken from the
	// owner, which waits for it, and thrown away.
	over bool
}

// progress says how a read goes on.
type progress int

const (
	// readDone means the text is complete.
	readDone progress = iota
	// readOn means the owner has more, once the property is deleted.
	readOn
	// readDropped means there is no text to have.
	readDropped
)

// begin takes the answer to the request for the text.
func (r *textReader) begin(p property) progress {
	switch {
	case p.kind == r.incr:
		// The value is the least the owner will send. Over the bound nothing is
		// begun, and no owner waits for this side.
		if len(p.value) >= longBytes && xgb.Get32(p.value) > maxCopiedBytes {
			return readDropped
		}
		r.parts = true
		return readOn
	case p.kind != r.utf8 || p.format != 8:
		return readDropped
	}
	r.add(p)
	if r.over {
		return readDropped
	}
	return readDone
}

// part takes the next part of a text that comes in several.
func (r *textReader) part(p property) progress {
	if p.kind != r.utf8 || p.format != 8 {
		return readDropped
	}
	if len(p.value) == 0 {
		if r.over {
			return readDropped
		}
		return readDone
	}
	r.add(p)
	return readOn
}

func (r *textReader) add(p property) {
	if r.over || p.more || len(r.text)+len(p.value) > maxCopiedBytes {
		r.over, r.text = true, nil
		return
	}
	r.text = append(r.text, p.value...)
}

// result returns the text as the viewer can have it: without the zero byte some
// programs end it with. ok is false for nothing, and for what is no UTF-8.
func (r *textReader) result() (text string, ok bool) {
	text = strings.TrimRight(string(r.text), "\x00")
	return text, text != "" && utf8.ValidString(text)
}

// ownerChanged starts to read the text a program has put on the clipboard.
func (b *backend) ownerChanged(ev xfixes.SelectionNotifyEvent) {
	if ev.Selection != b.atoms[atomClipboard] || ev.Owner == xproto.WindowNone {
		return
	}
	b.mu.Lock()
	own := ev.Owner == b.selection.window
	if own {
		b.selection.since = ev.SelectionTimestamp
	}
	b.mu.Unlock()
	r := &b.clipboard
	if own {
		r.waiting = false
		if r.current != nil {
			r.current.overtaken = true
		}
		return
	}
	if r.current != nil {
		r.next, r.waiting = ev.Timestamp, true
		return
	}
	b.startTransfer(ev.Timestamp)
}

func (b *backend) startTransfer(at xproto.Timestamp) {
	window, err := b.createHelperWindow(xproto.EventMaskPropertyChange)
	if err != nil {
		b.logger.Debug("clipboard not read", "display", b.display, "error", err)
		return
	}
	b.clipboard.current = &transfer{
		window:     window,
		deadline:   time.Now().Add(transferTimeout),
		textReader: textReader{utf8: b.atoms[atomUTF8], incr: b.atoms[atomIncr]},
	}
	xproto.ConvertSelection(b.conn, window, b.atoms[atomClipboard], b.atoms[atomUTF8], b.atoms[atomTransfer], at)
}

// transferAnswered handles the owner's answer to the request for the text.
func (b *backend) transferAnswered(ev xproto.SelectionNotifyEvent) {
	t := b.clipboard.current
	if t == nil || ev.Requestor != t.window || t.parts {
		return
	}
	if ev.Property == xproto.AtomNone {
		// The owner has no text, only a picture perhaps.
		b.endTransfer(t, readDropped)
		return
	}
	b.advance(t, t.begin)
}

// transferContinued handles a part of a text that comes in several.
func (b *backend) transferContinued(ev xproto.PropertyNotifyEvent) {
	t := b.clipboard.current
	if t == nil || ev.Window != t.window || ev.Atom != b.atoms[atomTransfer] || ev.State != xproto.PropertyNewValue || !t.parts {
		return
	}
	b.advance(t, t.part)
}

// advance reads the property of t and hands it to step.
func (b *backend) advance(t *transfer, step func(property) progress) {
	const longs = maxCopiedBytes/longBytes + 1
	reply, err := xproto.GetProperty(b.conn, false, t.window, b.atoms[atomTransfer], xproto.GetPropertyTypeAny, 0, longs).Reply()
	if err != nil {
		b.endTransfer(t, readDropped)
		return
	}
	p := property{kind: reply.Type, format: reply.Format, value: reply.Value, more: reply.BytesAfter > 0}
	if how := step(p); how != readOn {
		b.endTransfer(t, how)
		return
	}
	// The owner sends the next part when this one is gone.
	xproto.DeleteProperty(b.conn, t.window, b.atoms[atomTransfer])
}

// endTransfer hands a complete text on and turns to the owner that came in the
// meantime.
func (b *backend) endTransfer(t *transfer, how progress) {
	xproto.DestroyWindow(b.conn, t.window)
	b.clipboard.current = nil
	if text, ok := t.result(); ok && how == readDone && !t.overtaken {
		b.mu.Lock()
		news := b.selection.copiedText(text)
		b.mu.Unlock()
		if news {
			b.yieldCopied(text)
		}
	}
	if b.clipboard.waiting {
		b.clipboard.waiting = false
		b.startTransfer(b.clipboard.next)
	}
}

// yieldCopied puts text into Copied, in place of the oldest when it is full.
// Only the run goroutine sends, so the second attempt finds room.
func (b *backend) yieldCopied(text string) {
	for {
		select {
		case b.copied <- text:
			return
		default:
		}
		select {
		case <-b.copied:
		default:
		}
	}
}

// expireTransfer gives up on an owner that stopped answering.
func (b *backend) expireTransfer(now time.Time) {
	if t := b.clipboard.current; t != nil && now.After(t.deadline) {
		b.endTransfer(t, readDropped)
	}
}
