//go:build linux

package x11

import (
	"fmt"

	"github.com/jezek/xgb/xfixes"
	"github.com/jezek/xgb/xproto"

	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// cursorImage is the pointer's picture: one ARGB pixel per element, the colours
// multiplied by the alpha, and the hot spot that sits at the pointer's position.
type cursorImage struct {
	width, height int
	hotX, hotY    int
	pix           []uint32
}

// covers says whether a part of the cursor shows in a picture of w by h pixels
// with the pointer at x and y.
func (c *cursorImage) covers(x, y, w, h int) bool {
	at := area{x: x - c.hotX, y: y - c.hotY, width: c.width, height: c.height}
	return !at.intersect(area{width: w, height: h}).empty()
}

// composeCursor draws the cursor into img with its hot spot at x and y. What
// lies outside the picture is left out.
func composeCursor(img *screen.Image, c *cursorImage, x, y int) {
	left, top := x-c.hotX, y-c.hotY
	for row := max(0, -top); row < min(c.height, img.Height-top); row++ {
		for col := max(0, -left); col < min(c.width, img.Width-left); col++ {
			p := c.pix[row*c.width+col]
			alpha := p >> 24
			if alpha == 0 {
				continue
			}
			dst := img.Pix[(top+row)*img.Stride+(left+col)*bytesPerPixel:][:3]
			for i := range dst {
				// The colour is already multiplied, so only the ground is
				// weighted. The bound holds for a cursor whose colours pass
				// its alpha, which would wrap around.
				colour := p >> (8 * i) & 0xff
				dst[i] = byte(min(colour+(uint32(dst[i])*(255-alpha)+127)/255, 255))
			}
		}
	}
}

// readCursor fetches the picture of the current cursor, nil when the server has
// none.
func (b *backend) readCursor() (*cursorImage, error) {
	reply, err := xfixes.GetCursorImage(b.conn).Reply()
	if err != nil {
		if isXError(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("desktop: x11: read the cursor: %w", err)
	}
	return &cursorImage{
		width:  int(reply.Width),
		height: int(reply.Height),
		hotX:   int(reply.Xhot),
		hotY:   int(reply.Yhot),
		pix:    reply.CursorImage,
	}, nil
}

// pointer is where the pointer was read. here is false while it is on another
// screen of the display.
type pointer struct {
	x, y int
	here bool
}

func pointerOf(reply *xproto.QueryPointerReply) pointer {
	return pointer{x: int(reply.RootX), y: int(reply.RootY), here: reply.SameScreen}
}

// shows says whether the cursor c at p is visible on the monitor.
func (p pointer) shows(c *cursorImage, monitor area) bool {
	return p.here && c != nil && c.covers(p.x-monitor.x, p.y-monitor.y, monitor.width, monitor.height)
}

// pollPointer looks whether the pointer moved since the last Grab: moving it
// damages nothing, so no event says it.
func (b *backend) pollPointer() {
	reply, err := xproto.QueryPointer(b.conn, b.root).Reply()
	if err != nil {
		// The connection is gone, and the pump says so.
		return
	}
	now := pointerOf(reply)
	b.mu.Lock()
	moved := now != b.drawnPointer &&
		(now.shows(b.cursor, b.monitor) || b.drawnPointer.shows(b.cursor, b.monitor))
	b.mu.Unlock()
	if moved {
		b.signal()
	}
}

// cursorChanged notes that the cursor has another picture now, which the next
// Grab reads. An animated cursor on another monitor changes nothing.
func (b *backend) cursorChanged() {
	b.mu.Lock()
	b.cursorStale = true
	visible := b.cursor == nil || b.drawnPointer.shows(b.cursor, b.monitor)
	b.mu.Unlock()
	if visible {
		b.signal()
	}
}
