//go:build linux

package x11

import (
	"context"
	"fmt"
	"image"
	"io"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"

	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// dialogTitle is what a window manager writes above the approval dialog.
const dialogTitle = "Share this screen?"

// The buttons of the approval dialog, from the left to the right.
const (
	buttonRefuse = iota
	buttonAllow
	buttonCount

	noButton = -1
)

var buttonLabels = [buttonCount]string{buttonRefuse: screen.RefuseLabel, buttonAllow: screen.AllowLabel}

// answer is what the person has decided.
type answer int

const (
	answerNone answer = iota
	answerAllow
	answerRefuse
)

// approvalDialog is the state of the dialog: which button has the focus, and
// which one the mouse holds down. A new one starts on Refuse, so that a key
// meant for another window does not let anybody in.
type approvalDialog struct {
	buttons [buttonCount]image.Rectangle
	focus   int
	held    int
}

func newApprovalDialog(buttons [buttonCount]image.Rectangle) *approvalDialog {
	return &approvalDialog{buttons: buttons, focus: buttonRefuse, held: noButton}
}

// The keys of the dialog, as X11 keysyms. The second value is the same key on
// the number pad, or Tab with Shift held.
const (
	keyBackTab = 0xfe20
	keyTab     = 0xff09
	keyEnter   = 0xff0d
	keyEscape  = 0xff1b
	keyLeft    = 0xff51
	keyUp      = 0xff52
	keyRight   = 0xff53
	keyDown    = 0xff54
	keySpace   = 0x0020

	keyPadSpace = 0xff80
	keyPadTab   = 0xff89
	keyPadEnter = 0xff8d
	keyPadLeft  = 0xff96
	keyPadUp    = 0xff97
	keyPadRight = 0xff98
	keyPadDown  = 0xff99
)

// key handles a key that went down.
func (d *approvalDialog) key(sym xproto.Keysym) answer {
	switch sym {
	case keyTab, keyPadTab, keyBackTab:
		// With two buttons, forward and back are the same step.
		d.focus = (d.focus + 1) % buttonCount
	case keyLeft, keyUp, keyPadLeft, keyPadUp:
		d.focus = max(d.focus-1, 0)
	case keyRight, keyDown, keyPadRight, keyPadDown:
		d.focus = min(d.focus+1, buttonCount-1)
	case keyEnter, keyPadEnter, keySpace, keyPadSpace:
		return answerOf(d.focus)
	case keyEscape:
		return answerRefuse
	}
	return answerNone
}

// press handles the left mouse button going down at x and y.
func (d *approvalDialog) press(x, y int) {
	d.held = d.buttonAt(x, y)
	if d.held != noButton {
		d.focus = d.held
	}
}

// release handles the left mouse button going up. A click counts when it ends
// on the button it began on.
func (d *approvalDialog) release(x, y int) answer {
	held := d.held
	d.held = noButton
	if held == noButton || d.buttonAt(x, y) != held {
		return answerNone
	}
	return answerOf(held)
}

func (d *approvalDialog) buttonAt(x, y int) int {
	for i, r := range d.buttons {
		if image.Pt(x, y).In(r) {
			return i
		}
	}
	return noButton
}

func answerOf(button int) answer {
	if button == buttonAllow {
		return answerAllow
	}
	return answerRefuse
}

// Ask implements screen.Backend.
func (b *backend) Ask(ctx context.Context, shown func()) (allowed bool, err error) {
	if b.notifier != nil && b.notifier.CanAsk() {
		return b.notifier.Ask(ctx, shown)
	}
	return b.askInWindow(ctx, shown)
}

// dialogWindow takes the events of the dialog's window from run to
// askInWindow, until gone is closed.
type dialogWindow struct {
	window xproto.Window
	events chan xgb.Event
	gone   chan struct{}
}

// toDialog hands ev to the dialog when window is the dialog's.
func (b *backend) toDialog(window xproto.Window, ev xgb.Event) {
	b.mu.Lock()
	d := b.dialog
	b.mu.Unlock()
	if d == nil || d.window != window {
		return
	}
	select {
	case d.events <- ev:
	case <-d.gone:
	case <-b.quit:
	}
}

// askInWindow asks in a window of its own. shown is called when the window is
// on the screen.
func (b *backend) askInWindow(ctx context.Context, shown func()) (allowed bool, err error) {
	layout := layoutDialog(screen.ApprovalText, b.monitorNow())
	state := newApprovalDialog(layout.buttons)
	window, err := b.createDialog(&layout, state.focus)
	if err != nil {
		return false, err
	}
	defer xproto.DestroyWindow(b.conn, window)
	keys, err := b.readKeymap()
	if err != nil {
		return false, err
	}
	managed, err := b.windowManagerRuns()
	if err != nil {
		return false, err
	}

	d := &dialogWindow{window: window, events: make(chan xgb.Event), gone: make(chan struct{})}
	b.mu.Lock()
	b.dialog = d
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		b.dialog = nil
		b.mu.Unlock()
		close(d.gone)
	}()
	if err := xproto.MapWindowChecked(b.conn, window).Check(); err != nil {
		return false, fmt.Errorf("desktop: x11: show the approval dialog: %w", err)
	}

	takeFocus := func() {
		// A window manager gives the keyboard to a new window itself. Where
		// none runs, nobody else does.
		if managed {
			return
		}
		if err := xproto.SetInputFocusChecked(b.conn, xproto.InputFocusPointerRoot, window, xproto.TimeCurrentTime).Check(); err != nil {
			b.logger.Debug("approval dialog without the keyboard", "display", b.display, "error", err)
		}
	}
	onScreen := false
	for {
		var ev xgb.Event
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-b.done:
			// xkill and the force quit of a window manager close a window by
			// ending the connection of its client. That answers the question,
			// unless the server went away.
			if onScreen && b.letsIn(ctx) {
				b.logger.Info("approval dialog closed with its connection, taken as a refusal", "display", b.display)
				return false, nil
			}
			return false, b.err
		case <-b.quit:
			return false, errClosed
		case ev = <-d.events:
		}

		focus, given := state.focus, answerNone
		switch ev := ev.(type) {
		case xproto.MapNotifyEvent:
			onScreen = true
			takeFocus()
			if shown != nil {
				shown()
				shown = nil
			}
		case xproto.KeyPressEvent:
			given = state.key(keys.symbol(ev.Detail))
		case xproto.ButtonPressEvent:
			if ev.Detail == xproto.ButtonIndex1 {
				takeFocus()
				state.press(int(ev.EventX), int(ev.EventY))
			}
		case xproto.ButtonReleaseEvent:
			if ev.Detail == xproto.ButtonIndex1 {
				given = state.release(int(ev.EventX), int(ev.EventY))
			}
		case xproto.ClientMessageEvent:
			if ev.Type == b.atoms[atomProtocols] && ev.Format == 32 && xproto.Atom(ev.Data.Data32[0]) == b.atoms[atomDeleteWindow] {
				given = answerRefuse
			}
		case xproto.DestroyNotifyEvent:
			given = answerRefuse
		}
		if given != answerNone {
			return given == answerAllow, nil
		}
		if state.focus != focus {
			if err := b.repaint(window, layout.draw(state.focus)); err != nil {
				return false, err
			}
		}
	}
}

// letsIn says whether the X server lets a new connection in with the cookie of
// this one.
func (b *backend) letsIn(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	raw, err := b.dial(ctx)
	if err != nil {
		return false
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	if _, err := raw.Write(hello(b.cookie)); err != nil {
		return false
	}
	// The answer begins with 1 when the client is in.
	head := make([]byte, 8)
	if _, err := io.ReadFull(raw, head); err != nil {
		return false
	}
	return head[0] == 1
}

// createDialog makes the window of the dialog in the middle of the monitor, as
// one a window manager handles.
func (b *backend) createDialog(l *dialogLayout, focus int) (xproto.Window, error) {
	monitor := b.monitorNow()
	x, y := monitor.x+max((monitor.width-l.width)/2, 0), monitor.y+max((monitor.height-l.height)/2, 0)
	const events = xproto.EventMaskStructureNotify | xproto.EventMaskKeyPress | xproto.EventMaskButtonPress | xproto.EventMaskButtonRelease
	window, err := b.createWindow(l.draw(focus), x, y, dialogTitle, false, events)
	if err != nil {
		return 0, err
	}
	b.setLongs(window, b.atoms[atomProtocols], xproto.AtomAtom, uint32(b.atoms[atomDeleteWindow]))
	b.setLongs(window, b.atoms[atomNetType], xproto.AtomAtom, uint32(b.atoms[atomNetTypeDialog]))
	b.setLongs(window, b.atoms[atomNetState], xproto.AtomAtom, uint32(b.atoms[atomNetStateAbove]))

	// WM_HINTS with its first flag: the window takes the keyboard.
	b.setLongs(window, xproto.AtomWmHints, xproto.AtomWmHints, 1, 1, 0, 0, 0, 0, 0, 0, 0)
	// WM_NORMAL_HINTS: the position is meant, and the window has one size.
	const positioned, smallest, largest = 1 << 2, 1 << 4, 1 << 5
	w, h := uint32(l.width), uint32(l.height)
	b.setLongs(window, xproto.AtomWmNormalHints, xproto.AtomWmSizeHints,
		positioned|smallest|largest, uint32(int32(x)), uint32(int32(y)), w, h, w, h, w, h, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	return window, nil
}

// windowManagerRuns says whether a program manages the windows: only one client
// at a time can have their requests redirected to it.
func (b *backend) windowManagerRuns() (bool, error) {
	reply, err := xproto.GetWindowAttributes(b.conn, b.root).Reply()
	if err != nil {
		return false, fmt.Errorf("desktop: x11: look for a window manager: %w", err)
	}
	return reply.AllEventMasks&xproto.EventMaskSubstructureRedirect != 0, nil
}

// keymap is the first symbol of every key, which is all the dialog asks for:
// its keys are the same in every layout.
type keymap struct {
	lowest  xproto.Keycode
	perCode int
	symbols []xproto.Keysym
}

func (b *backend) readKeymap() (keymap, error) {
	lowest, highest := b.setup.MinKeycode, b.setup.MaxKeycode
	reply, err := xproto.GetKeyboardMapping(b.conn, lowest, byte(highest-lowest+1)).Reply()
	if err != nil {
		return keymap{}, fmt.Errorf("desktop: x11: read the keyboard: %w", err)
	}
	return keymap{lowest: lowest, perCode: int(reply.KeysymsPerKeycode), symbols: reply.Keysyms}, nil
}

func (k keymap) symbol(code xproto.Keycode) xproto.Keysym {
	i := (int(code) - int(k.lowest)) * k.perCode
	if i < 0 || i >= len(k.symbols) {
		return 0
	}
	return k.symbols[i]
}
