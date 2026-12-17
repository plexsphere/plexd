//go:build linux

package x11

import (
	"fmt"

	"github.com/jezek/xgb/randr"
	"github.com/jezek/xgb/xproto"
)

// area is a rectangle on the screen, in the pixels of the root window.
type area struct{ x, y, width, height int }

func (a area) empty() bool { return a.width <= 0 || a.height <= 0 }

// intersect returns what a and b share, which is empty when they do not touch.
func (a area) intersect(b area) area {
	x, y := max(a.x, b.x), max(a.y, b.y)
	out := area{
		x: x, y: y,
		width:  min(a.x+a.width, b.x+b.width) - x,
		height: min(a.y+a.height, b.y+b.height) - y,
	}
	if out.empty() {
		return area{}
	}
	return out
}

// primaryMonitor picks the monitor to capture: the primary one, else the first,
// else the whole screen. What a monitor shows of nothing, because it reaches
// over the edge of the screen, is cut off: reading it is an error.
func primaryMonitor(monitors []randr.MonitorInfo, whole area) area {
	var first area
	for _, m := range monitors {
		a := area{x: int(m.X), y: int(m.Y), width: int(m.Width), height: int(m.Height)}.intersect(whole)
		if a.empty() {
			continue
		}
		if m.Primary {
			return a
		}
		if first.empty() {
			first = a
		}
	}
	if first.empty() {
		return whole
	}
	return first
}

// readMonitor asks the server where the captured monitor is now.
func (b *backend) readMonitor() (area, error) {
	geometry := xproto.GetGeometry(b.conn, xproto.Drawable(b.root))
	var monitors []randr.MonitorInfo
	if b.hasMonitors {
		reply, err := randr.GetMonitors(b.conn, b.root, true).Reply()
		if err != nil {
			return area{}, fmt.Errorf("desktop: x11: read the monitors: %w", err)
		}
		monitors = reply.Monitors
	}
	g, err := geometry.Reply()
	if err != nil {
		return area{}, fmt.Errorf("desktop: x11: read the size of the screen: %w", err)
	}
	return primaryMonitor(monitors, area{width: int(g.Width), height: int(g.Height)}), nil
}

func (b *backend) monitorNow() area {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.monitor
}

// followMonitor takes over a change of the monitor and reports whether there
// was one. The notice moves along, also when a Grab saw the change before the
// event that tells run.
func (b *backend) followMonitor() (changed bool, err error) {
	now, err := b.readMonitor()
	if err != nil {
		return false, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	changed = now != b.monitor
	b.monitor = now
	b.placeNotice()
	return changed, nil
}
