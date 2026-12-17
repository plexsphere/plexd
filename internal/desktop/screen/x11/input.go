//go:build linux

package x11

import (
	"fmt"
	"math"

	"github.com/jezek/xgb/xproto"
	"github.com/jezek/xgb/xtest"
)

const (
	// keycodeOffset lies between the evdev code of a key and its X11 keycode.
	keycodeOffset = 8
	// maxWheelSteps bounds the steps of one call: each is two requests to the
	// server, and the viewer names the number.
	maxWheelSteps = 64
)

// pointerButtons are the X11 buttons for MouseEvent.button 0 to 4. The numbers
// 4 to 7 between them are the wheel.
var pointerButtons = [...]byte{1, 2, 3, 8, 9}

// The X11 buttons of the wheel.
const (
	wheelUp    = 4
	wheelDown  = 5
	wheelLeft  = 6
	wheelRight = 7
)

// keycodeOf returns the X11 keycode of an evdev code. ok is false for one that
// is outside the range the server has.
func keycodeOf(key uint16, lowest, highest xproto.Keycode) (code byte, ok bool) {
	c := int(key) + keycodeOffset
	return byte(c), c >= int(lowest) && c <= int(highest)
}

// wheelButton returns the button and the number of steps for one axis.
func wheelButton(steps int, negative, positive byte) (button byte, count int) {
	if steps < 0 {
		// Bounded before the sign is turned: the smallest int has no positive
		// counterpart.
		return negative, -max(steps, -maxWheelSteps)
	}
	return positive, min(steps, maxWheelSteps)
}

// pointerPosition returns the pixel of the root window for a position from 0 to
// 1 across and down the monitor. The monitor counts in its own pixels, also
// when the picture the viewer sees was halved.
func pointerPosition(monitor area, x, y float64) (rootX, rootY int16) {
	along := func(offset, size int, at float64) int16 {
		pixel := min(max(int(at*float64(size)), 0), size-1)
		return int16(min(offset+pixel, math.MaxInt16))
	}
	return along(monitor.x, monitor.width, x), along(monitor.y, monitor.height, y)
}

// fake sends one event through XTEST and waits until the server has it. A key
// the loop releases before Close has really gone up then.
func (b *backend) fake(kind, detail byte, x, y int16) error {
	if err := xtest.FakeInputChecked(b.conn, kind, detail, 0, b.root, x, y, 0).Check(); err != nil {
		return fmt.Errorf("desktop: x11: input: %w", err)
	}
	return nil
}

// Key implements screen.Injector.
func (b *backend) Key(key uint16, pressed bool) error {
	code, ok := keycodeOf(key, b.setup.MinKeycode, b.setup.MaxKeycode)
	if !ok {
		return fmt.Errorf("desktop: x11: the server has no keycode for key %d", key)
	}
	if pressed {
		return b.fake(xproto.KeyPress, code, 0, 0)
	}
	return b.fake(xproto.KeyRelease, code, 0, 0)
}

// PointerMove implements screen.Injector.
func (b *backend) PointerMove(x, y float64) error {
	rootX, rootY := pointerPosition(b.monitorNow(), x, y)
	return b.fake(xproto.MotionNotify, 0, rootX, rootY)
}

// PointerButton implements screen.Injector.
func (b *backend) PointerButton(button int, pressed bool) error {
	if button < 0 || button >= len(pointerButtons) {
		return fmt.Errorf("desktop: x11: no button %d", button)
	}
	if pressed {
		return b.fake(xproto.ButtonPress, pointerButtons[button], 0, 0)
	}
	return b.fake(xproto.ButtonRelease, pointerButtons[button], 0, 0)
}

// Wheel implements screen.Injector.
func (b *backend) Wheel(dx, dy int) error {
	horizontal, columns := wheelButton(dx, wheelLeft, wheelRight)
	vertical, rows := wheelButton(dy, wheelUp, wheelDown)
	for range columns {
		if err := b.click(horizontal); err != nil {
			return err
		}
	}
	for range rows {
		if err := b.click(vertical); err != nil {
			return err
		}
	}
	return nil
}

func (b *backend) click(button byte) error {
	if err := b.fake(xproto.ButtonPress, button, 0, 0); err != nil {
		return err
	}
	return b.fake(xproto.ButtonRelease, button, 0, 0)
}
