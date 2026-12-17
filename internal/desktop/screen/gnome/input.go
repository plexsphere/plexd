//go:build linux

package gnome

import (
	"errors"
	"fmt"

	"github.com/godbus/dbus/v5"
)

// errNotOpen is returned by what needs a recording before Open and after Close.
var errNotOpen = errors.New("desktop: gnome: the screen is not open")

// evdevButtons are the buttons left, middle, right, back and forward by the
// codes of Linux's input-event-codes.h, which Mutter expects: BTN_LEFT,
// BTN_MIDDLE, BTN_RIGHT, BTN_SIDE and BTN_EXTRA.
var evdevButtons = [...]int32{0x110, 0x112, 0x111, 0x113, 0x114}

// The axes of NotifyPointerAxisDiscrete.
const (
	axisVertical   = uint32(0)
	axisHorizontal = uint32(1)
)

// Key implements screen.Injector.
func (b *backend) Key(key uint16, pressed bool) error {
	return b.inject("NotifyKeyboardKeycode", uint32(key), pressed)
}

// PointerMove implements screen.Injector. Mutter takes the position in the
// pixels of the recording and works the scale and the place of the monitor out
// itself.
func (b *backend) PointerMove(x, y float64) error {
	b.mu.RLock()
	rec := b.rec
	b.mu.RUnlock()
	if rec == nil {
		return errNotOpen
	}
	w, h := rec.picture.Size()
	return b.inject("NotifyPointerMotionAbsolute", string(rec.stream), pixel(x, w), pixel(y, h))
}

// pixel places a position from 0 to 1 on an axis of size pixels. The right and
// the lower edge are the last pixel: one further is the next monitor.
func pixel(position float64, size int) float64 {
	return max(min(position*float64(size), float64(size-1)), 0)
}

// PointerButton implements screen.Injector.
func (b *backend) PointerButton(button int, pressed bool) error {
	if button < 0 || button >= len(evdevButtons) {
		return fmt.Errorf("desktop: gnome: pointer button %d does not exist", button)
	}
	return b.inject("NotifyPointerButton", evdevButtons[button], pressed)
}

// Wheel implements screen.Injector.
func (b *backend) Wheel(dx, dy int) error {
	// Mutter refuses a turn by no step.
	if dy != 0 {
		if err := b.inject("NotifyPointerAxisDiscrete", axisVertical, int32(dy)); err != nil {
			return err
		}
	}
	if dx != 0 {
		return b.inject("NotifyPointerAxisDiscrete", axisHorizontal, int32(dx))
	}
	return nil
}

// prepareInput has Mutter make the pointer and the keyboard of a session that
// has just started. Mutter makes each with the first event that needs it. On a
// screen without a mouse or a keyboard of its own, as a headless GNOME Shell
// has, the windows learn of a device only then and bind it some 10 ms later,
// and Mutter hands the events in between to no window: the viewer's first
// move, click and keys were lost. Nothing on the bus says when the windows have
// bound a device, so input cannot wait for that. Made at the start, the
// devices are there while Open still waits for the first picture.
//
// DECISION: the pointer moves one pixel to the right and then one down, and
// key 0 makes the keyboard. A headless GNOME Shell leaves its pointer at 0,0,
// where the two barriers of its hot corner meet. Mutter stops a slanting motion
// that starts on a barrier there and counts the distance it stopped as
// pressure: the viewer's first move ended at the top edge and opened the
// overview. A straight motion passes, and the two steps leave both barriers.
// Anywhere else the pointer moves by a pixel each way. A longer move could
// reach the dock or depend on the height of the top bar. Key 0 is
// KEY_RESERVED: Mutter 42.9, 46.2 and 50.1 refuse it after they made the
// keyboard and before they count or send it, and log a warning, so nothing is
// pressed. A real key would type, or switch the input method.
func (b *backend) prepareInput(session dbus.ObjectPath) {
	for _, event := range []struct {
		method string
		args   []any
	}{
		{"NotifyPointerMotionRelative", []any{1.0, 0.0}},
		{"NotifyPointerMotionRelative", []any{0.0, 1.0}},
		{"NotifyKeyboardKeycode", []any{uint32(0), true}},
	} {
		if err := b.send(session, remoteDesktopSession+"."+event.method, event.args...); err != nil {
			// The bus is gone, which the next call finds out.
			b.logger.Debug("gnome: prepare the input devices", "error", err)
			return
		}
	}
}

// inject sends what the viewer did to the running session.
func (b *backend) inject(method string, args ...any) error {
	b.mu.RLock()
	session, started := b.session, b.started
	b.mu.RUnlock()
	if !started {
		return errNotOpen
	}
	if err := b.send(session, remoteDesktopSession+"."+method, args...); err != nil {
		return fmt.Errorf("desktop: gnome: %s: %w", method, err)
	}
	return nil
}
