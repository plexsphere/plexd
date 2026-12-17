//go:build linux

package x11

import (
	"errors"
	"fmt"

	"github.com/jezek/xgb/damage"
	"github.com/jezek/xgb/shm"
	"github.com/jezek/xgb/xfixes"
	"github.com/jezek/xgb/xproto"
	"golang.org/x/sys/unix"

	"github.com/plexsphere/plexd/internal/desktop/screen"
)

const (
	allPlanes = 0xffffffff
	// maxStripBytes bounds one GetImage reply. Without shared memory the whole
	// picture passes through the connection, and xgb keeps each reply in one
	// new buffer.
	maxStripBytes = 1 << 20
	// refreshAttempts is how often the picture is read again after the server
	// refused its rectangle.
	refreshAttempts = 5
)

// picture is the copy of the monitor without the cursor, in the server's
// pixels. It stays between two grabs, so a grab reads only the rows that
// changed. Grab owns it, under grabMu.
type picture struct {
	monitor area
	// pix holds the rows of the monitor without padding. It is the shared
	// segment itself when the server writes there, else memory of our own.
	pix []byte
	seg shm.Seg
	// shared says that pix is a segment the server has attached.
	shared bool
	// complete is false until every row of the monitor was read once.
	complete bool
}

func (p *picture) stride() int { return p.monitor.width * bytesPerPixel }

// strip is a run of whole rows.
type strip struct{ y, rows int }

// strips cuts rows into parts of at most limit bytes, each of one row at least.
func strips(rows strip, stride, limit int) []strip {
	step := max(limit/stride, 1)
	var out []strip
	for y := rows.y; y < rows.y+rows.rows; y += step {
		out = append(out, strip{y: y, rows: min(step, rows.y+rows.rows-y)})
	}
	return out
}

// Grab implements screen.Backend.
func (b *backend) Grab(img *screen.Image) error {
	b.grabMu.Lock()
	defer b.grabMu.Unlock()
	if b.damage == 0 {
		return errors.New("desktop: x11: the screen is not open")
	}

	// What changed up to here is in this picture. The channel is emptied before
	// the server is asked, so a change in the meantime still counts.
	select {
	case <-b.changed:
	default:
	}
	b.mu.Lock()
	cursor, stale := b.cursor, b.cursorStale
	b.cursorStale = false
	b.mu.Unlock()

	// The damage moves into the region in the same step that clears it, and the
	// rows are read after that: nothing drawn in between is lost, and at worst
	// it is read twice.
	damage.Subtract(b.conn, b.damage, xfixes.RegionNone, b.region)
	region := xfixes.FetchRegion(b.conn, b.region)
	pointing := xproto.QueryPointer(b.conn, b.root)
	damaged, err := region.Reply()
	if err != nil {
		return fmt.Errorf("desktop: x11: read the damage: %w", err)
	}
	if err := b.refresh(damaged.Extents); err != nil {
		return err
	}
	if stale {
		if cursor, err = b.readCursor(); err != nil {
			return err
		}
	}
	reply, err := pointing.Reply()
	if err != nil {
		return fmt.Errorf("desktop: x11: read the pointer: %w", err)
	}

	at, monitor := pointerOf(reply), b.picture.monitor
	b.format.toImage(img, b.picture.pix, monitor.width, monitor.height)
	if at.shows(cursor, monitor) {
		composeCursor(img, cursor, at.x-monitor.x, at.y-monitor.y)
	}
	// Both at once: pollPointer takes the two together for what was drawn.
	b.mu.Lock()
	b.cursor, b.drawnPointer = cursor, at
	b.mu.Unlock()
	return nil
}

// refresh reads the rows damaged touches, and all of them when the monitor is
// another one than before. The caller holds grabMu.
func (b *backend) refresh(damaged xproto.Rectangle) error {
	var err error
	for range refreshAttempts {
		if monitor := b.monitorNow(); monitor != b.picture.monitor {
			if err := b.resizePicture(monitor); err != nil {
				return err
			}
		}
		if err = b.readRows(damagedRows(damaged, &b.picture)); err == nil {
			b.picture.complete = true
			return nil
		}
		b.picture.complete = false
		if !isXError(err) {
			return err
		}
		// The rectangle reaches over the edge of a screen that became smaller,
		// and the event that says so is still on its way.
		if _, err := b.followMonitor(); err != nil {
			return err
		}
	}
	return err
}

// damagedRows returns the rows of the picture that extents, a rectangle on the
// root window, touches: all of them while the picture is not complete.
func damagedRows(extents xproto.Rectangle, p *picture) strip {
	if !p.complete {
		return strip{rows: p.monitor.height}
	}
	hit := area{
		x: int(extents.X), y: int(extents.Y),
		width: int(extents.Width), height: int(extents.Height),
	}.intersect(p.monitor)
	if hit.empty() {
		return strip{}
	}
	return strip{y: hit.y - p.monitor.y, rows: hit.height}
}

// readRows reads rows of the monitor into the picture.
func (b *backend) readRows(rows strip) error {
	if rows.rows == 0 {
		return nil
	}
	p := &b.picture
	if p.shared {
		_, err := shm.GetImage(b.conn, xproto.Drawable(b.root),
			int16(p.monitor.x), int16(p.monitor.y+rows.y), uint16(p.monitor.width), uint16(rows.rows),
			allPlanes, xproto.ImageFormatZPixmap, p.seg, uint32(rows.y*p.stride())).Reply()
		if err != nil {
			return fmt.Errorf("desktop: x11: read the screen: %w", err)
		}
		return nil
	}
	for _, s := range strips(rows, p.stride(), maxStripBytes) {
		reply, err := xproto.GetImage(b.conn, xproto.ImageFormatZPixmap, xproto.Drawable(b.root),
			int16(p.monitor.x), int16(p.monitor.y+s.y), uint16(p.monitor.width), uint16(s.rows), allPlanes).Reply()
		if err != nil {
			return fmt.Errorf("desktop: x11: read the screen: %w", err)
		}
		want := s.rows * p.stride()
		if len(reply.Data) < want {
			return fmt.Errorf("desktop: x11: read the screen: %d bytes for %d rows, want %d", len(reply.Data), s.rows, want)
		}
		copy(p.pix[s.y*p.stride():], reply.Data[:want])
	}
	return nil
}

// resizePicture gives the picture the size of monitor, in shared memory where
// the server takes it.
func (b *backend) resizePicture(monitor area) error {
	b.releasePicture()
	size := monitor.width * monitor.height * bytesPerPixel
	if b.hasSHM {
		pix, seg, err := b.shareMemory(size)
		if err == nil {
			b.picture = picture{monitor: monitor, pix: pix, seg: seg, shared: true}
			return nil
		}
		if !isXError(err) && !errors.Is(err, errNoSegment) {
			return err
		}
		// An X server in another IPC namespace or without the right to the
		// segment refuses it every time.
		b.hasSHM = false
		b.logger.Info("no shared memory with the X server, the picture goes through the connection", "display", b.display, "error", err)
	}
	b.picture = picture{monitor: monitor, pix: make([]byte, size)}
	return nil
}

// errNoSegment marks a failure of this side to make a segment.
var errNoSegment = errors.New("desktop: x11: no shared memory segment")

// shareMemory makes a SysV segment of size bytes and has the server attach it.
// xgb passes no descriptors, so the newer way over a file is out.
func (b *backend) shareMemory(size int) (pix []byte, seg shm.Seg, err error) {
	id, err := unix.SysvShmGet(unix.IPC_PRIVATE, size, unix.IPC_CREAT|0o600)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", errNoSegment, err)
	}
	// A segment outlives its process. Marked for removal, it goes with the last
	// side that detaches, however this process ends, and a marked segment can
	// no longer be attached. So the mark comes right after the server's answer.
	defer func() { _, _ = unix.SysvShmCtl(id, unix.IPC_RMID, nil) }()

	pix, err = unix.SysvShmAttach(id, 0, 0)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", errNoSegment, err)
	}
	seg, err = shm.NewSegId(b.conn)
	if err == nil {
		err = shm.AttachChecked(b.conn, seg, uint32(id), false).Check()
	}
	if err != nil {
		_ = unix.SysvShmDetach(pix)
		return nil, 0, fmt.Errorf("desktop: x11: attach the shared memory: %w", err)
	}
	return pix[:size], seg, nil
}

// releasePicture lets the memory of the picture go, on both sides.
func (b *backend) releasePicture() {
	if b.picture.shared {
		shm.Detach(b.conn, b.picture.seg)
		_ = unix.SysvShmDetach(b.picture.pix)
	}
	b.picture = picture{}
}
