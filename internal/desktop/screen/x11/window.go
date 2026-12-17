//go:build linux

package x11

import (
	"fmt"

	"github.com/jezek/xgb/xproto"

	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// putImageHeader is the length of a PutImage request without its data.
const putImageHeader = 24

// scaleOf returns how much larger a window is drawn on monitor: on a screen
// with many pixels the text would be too small to read.
func scaleOf(monitor area) int {
	const standardHeight = 1080
	return max((monitor.height+standardHeight/2)/standardHeight, 1)
}

// upload puts img into a pixmap. As the background of a window the server draws
// it by itself whenever a part of the window comes to light, so no window of
// this package handles exposures. The caller frees the pixmap.
func (b *backend) upload(img *screen.Image) (xproto.Pixmap, error) {
	fail := func(err error) (xproto.Pixmap, error) {
		return 0, fmt.Errorf("desktop: x11: draw a window: %w", err)
	}
	pixmap, err := xproto.NewPixmapId(b.conn)
	if err != nil {
		return fail(err)
	}
	if err := xproto.CreatePixmapChecked(b.conn, b.depth, pixmap, xproto.Drawable(b.root), uint16(img.Width), uint16(img.Height)).Check(); err != nil {
		return fail(err)
	}
	gc, err := xproto.NewGcontextId(b.conn)
	if err == nil {
		err = xproto.CreateGCChecked(b.conn, gc, xproto.Drawable(pixmap), 0, nil).Check()
	}
	if err != nil {
		xproto.FreePixmap(b.conn, pixmap)
		return fail(err)
	}
	defer xproto.FreeGC(b.conn, gc)

	data, stride := b.format.fromImage(img), img.Width*bytesPerPixel
	limit := int(b.setup.MaximumRequestLength)*longBytes - putImageHeader
	for _, s := range strips(strip{rows: img.Height}, stride, limit) {
		err := xproto.PutImageChecked(b.conn, xproto.ImageFormatZPixmap, xproto.Drawable(pixmap), gc,
			uint16(img.Width), uint16(s.rows), 0, int16(s.y), 0, b.depth, data[s.y*stride:][:s.rows*stride]).Check()
		if err != nil {
			xproto.FreePixmap(b.conn, pixmap)
			return fail(err)
		}
	}
	return pixmap, nil
}

// createWindow makes a window that shows img, with its upper left corner at x
// and y. It is not mapped yet.
func (b *backend) createWindow(img *screen.Image, x, y int, name string, unmanaged bool, events uint32) (xproto.Window, error) {
	pixmap, err := b.upload(img)
	if err != nil {
		return 0, err
	}
	// The window keeps the picture.
	defer xproto.FreePixmap(b.conn, pixmap)
	window, err := xproto.NewWindowId(b.conn)
	if err != nil {
		return 0, fmt.Errorf("desktop: x11: %w", err)
	}
	override := uint32(0)
	if unmanaged {
		override = 1
	}
	err = xproto.CreateWindowChecked(b.conn, xproto.WindowClassCopyFromParent, window, b.root,
		int16(x), int16(y), uint16(img.Width), uint16(img.Height), 0,
		xproto.WindowClassInputOutput, xproto.WindowClassCopyFromParent,
		xproto.CwBackPixmap|xproto.CwOverrideRedirect|xproto.CwEventMask,
		[]uint32{uint32(pixmap), override, events}).Check()
	if err != nil {
		return 0, fmt.Errorf("desktop: x11: create a window: %w", err)
	}
	b.setBytes(window, xproto.AtomWmName, xproto.AtomString, name)
	b.setBytes(window, b.atoms[atomNetName], b.atoms[atomUTF8], name)
	b.setBytes(window, xproto.AtomWmClass, xproto.AtomString, "plexd\x00plexd\x00")
	return window, nil
}

// repaint gives window the picture img.
func (b *backend) repaint(window xproto.Window, img *screen.Image) error {
	pixmap, err := b.upload(img)
	if err != nil {
		return err
	}
	defer xproto.FreePixmap(b.conn, pixmap)
	if err := xproto.ChangeWindowAttributesChecked(b.conn, window, xproto.CwBackPixmap, []uint32{uint32(pixmap)}).Check(); err != nil {
		return fmt.Errorf("desktop: x11: draw a window: %w", err)
	}
	xproto.ClearArea(b.conn, false, window, 0, 0, 0, 0)
	return nil
}
