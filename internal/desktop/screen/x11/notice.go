//go:build linux

package x11

import (
	"fmt"
	"time"

	"github.com/jezek/xgb/shape"
	"github.com/jezek/xgb/xfixes"
	"github.com/jezek/xgb/xproto"

	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// noticeCheckInterval is how often the notice looks whether another window
// covers it. A screen locker raises itself too, so the two would otherwise take
// turns without a pause.
const noticeCheckInterval = time.Second

// notice is the small window that says that the screen is shared.
type notice struct {
	window        xproto.Window
	width, height int
	// on is the monitor the window was placed for.
	on area
	// checked is when the windows above it were looked at last.
	checked time.Time
}

// noticePosition returns where the notice sits: at the top centre of monitor.
// On a monitor narrower than the notice its beginning shows.
func noticePosition(monitor area, width int) (x, y int) {
	return monitor.x + max((monitor.width-width)/2, 0), monitor.y
}

// ShowNotice implements screen.Backend. The window belongs to no window
// manager, and it takes neither the focus nor a click: its input shape is
// empty, so what lies under it stays in reach.
func (b *backend) ShowNotice() error {
	b.mu.Lock()
	monitor, shown := b.monitor, b.notice != nil
	b.mu.Unlock()
	if shown {
		return nil
	}
	n, err := b.createNotice(monitor)
	if err != nil {
		return err
	}
	b.keepNotice(n)
	return nil
}

// createNotice shows a notice placed for monitor.
func (b *backend) createNotice(monitor area) (*notice, error) {
	img := drawNotice(screen.NoticeText, scaleOf(monitor))
	x, y := noticePosition(monitor, img.Width)
	window, err := b.createWindow(img, x, y, screen.NoticeText, true, 0)
	if err != nil {
		return nil, err
	}
	b.setLongs(window, b.atoms[atomNetType], xproto.AtomAtom, uint32(b.atoms[atomNetTypeNotice]))

	nowhere, err := xfixes.NewRegionId(b.conn)
	if err != nil {
		return nil, fmt.Errorf("desktop: x11: %w", err)
	}
	xfixes.CreateRegion(b.conn, nowhere, nil)
	defer xfixes.DestroyRegion(b.conn, nowhere)
	if err := xfixes.SetWindowShapeRegionChecked(b.conn, window, shape.SkInput, 0, 0, nowhere).Check(); err != nil {
		return nil, fmt.Errorf("desktop: x11: keep the notice out of the input: %w", err)
	}
	if err := xproto.MapWindowChecked(b.conn, window).Check(); err != nil {
		return nil, fmt.Errorf("desktop: x11: show the notice: %w", err)
	}
	return &notice{window: window, width: img.Width, height: img.Height, on: monitor, checked: time.Now()}, nil
}

// keepNotice records n. A change of the monitor while n was made moved no
// notice, so n is placed again.
func (b *backend) keepNotice(n *notice) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.notice = n
	b.placeNotice()
}

// placeNotice moves the notice to the monitor of now, unless it is there. The
// caller holds mu.
func (b *backend) placeNotice() {
	n := b.notice
	if n == nil || n.on == b.monitor {
		return
	}
	n.on = b.monitor
	x, y := noticePosition(n.on, n.width)
	xproto.ConfigureWindow(b.conn, n.window, xproto.ConfigWindowX|xproto.ConfigWindowY, []uint32{uint32(int32(x)), uint32(int32(y))})
}

// keepNoticeOnTop raises the notice when another window covers it, at most once
// per noticeCheckInterval. It looks at the order of the windows itself: under a
// compositing manager the server tells a covered window that it is in full
// view.
func (b *backend) keepNoticeOnTop(now time.Time) {
	b.mu.Lock()
	n := b.notice
	due := n != nil && now.Sub(n.checked) >= noticeCheckInterval
	var own area
	if due {
		n.checked = now
		x, y := noticePosition(n.on, n.width)
		own = area{x: x, y: y, width: n.width, height: n.height}
	}
	b.mu.Unlock()
	if due && b.covered(n.window, own) {
		xproto.ConfigureWindow(b.conn, n.window, xproto.ConfigWindowStackMode, []uint32{xproto.StackModeAbove})
	}
}

// covered says whether a visible window above the notice's window overlaps
// own, where the notice is.
func (b *backend) covered(noticeWindow xproto.Window, own area) bool {
	tree, err := xproto.QueryTree(b.conn, b.root).Reply()
	if err != nil {
		return false
	}
	// The children come from the bottom to the top.
	above := tree.Children
	for i, window := range tree.Children {
		if window == noticeWindow {
			above = tree.Children[i+1:]
		}
	}
	attributes := make([]xproto.GetWindowAttributesCookie, len(above))
	geometries := make([]xproto.GetGeometryCookie, len(above))
	for i, window := range above {
		attributes[i] = xproto.GetWindowAttributes(b.conn, window)
		geometries[i] = xproto.GetGeometry(b.conn, xproto.Drawable(window))
	}
	hidden := false
	for i := range above {
		a, aerr := attributes[i].Reply()
		g, gerr := geometries[i].Reply()
		if aerr != nil || gerr != nil {
			// It closed in the meantime.
			continue
		}
		border := 2 * int(g.BorderWidth)
		other := area{x: int(g.X), y: int(g.Y), width: int(g.Width) + border, height: int(g.Height) + border}
		if a.MapState == xproto.MapStateViewable && a.Class == xproto.WindowClassInputOutput && !other.intersect(own).empty() {
			hidden = true
		}
	}
	return hidden
}

// dropNotice takes the notice away.
func (b *backend) dropNotice() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.notice != nil {
		xproto.DestroyWindow(b.conn, b.notice.window)
		b.notice = nil
	}
}
