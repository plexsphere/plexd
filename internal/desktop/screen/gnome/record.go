//go:build linux

package gnome

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// recording is one ScreenCast stream of the primary monitor and the PipeWire
// connection its pictures arrive on.
type recording struct {
	stream  dbus.ObjectPath
	picture picture
	// layout is the arrangement of the monitors the recording was made in.
	layout context.Context
	// replaced is closed when another recording took its place.
	replaced chan struct{}
}

// Open implements screen.Backend.
func (b *backend) Open(ctx context.Context) error {
	opening, cancel := joined(ctx, b.ctx)
	defer cancel()
	err := b.open(opening)
	if err == nil {
		return nil
	}

	// A call on a session Mutter closed says only that the session is unknown.
	// The signal that says why is on its way.
	var declined *desktop.DeclineError
	if !errors.As(err, &declined) && !sleepUntil(ctx, b.ctx.Done(), b.opt.settle) {
		return err
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.err == nil {
		return err
	}
	if errors.Is(b.err, screen.ErrCaptureClosed) && !b.started {
		// The stop button appears with the start, so a session that is closed
		// before was closed by a lock.
		return unavailable(lockedDetail)
	}
	return b.err
}

func (b *backend) open(ctx context.Context) error {
	var session, cast dbus.ObjectPath
	if err := b.call(ctx, remoteDesktopPath, remoteDesktopName+".CreateSession").Store(&session); err != nil {
		return createSessionError("remote desktop", err)
	}
	b.mu.Lock()
	b.session = session
	b.mu.Unlock()

	var id dbus.Variant
	if err := b.call(ctx, session, "org.freedesktop.DBus.Properties.Get", remoteDesktopSession, "SessionId").Store(&id); err != nil {
		return fmt.Errorf("desktop: gnome: read the id of the remote desktop session: %w", err)
	}
	// The id ties the recording to the session that injects the input: the
	// positions of the pointer are then given in the recorded picture.
	properties := map[string]dbus.Variant{"remote-desktop-session-id": id}
	if err := b.call(ctx, screenCastPath, screenCastName+".CreateSession", properties).Store(&cast); err != nil {
		return createSessionError("screen cast", err)
	}
	b.mu.Lock()
	b.cast = cast
	b.mu.Unlock()

	rec, err := b.record(ctx, b.opt.settle)
	if err != nil {
		return err
	}
	b.mu.Lock()
	if b.ctx.Err() != nil {
		b.mu.Unlock()
		rec.close(b)
		return b.ctx.Err()
	}
	b.rec = rec
	b.mu.Unlock()
	b.enableClipboard(ctx)
	b.pictureChanged()
	b.spawn(func() { b.follow(rec) })
	return nil
}

// createSessionError turns a refused CreateSession into the error of Open.
// GNOME Shell inhibits the sessions while its screen is locked. It does so a
// moment before logind knows of the lock, and at times with no lock at all.
func createSessionError(kind string, err error) error {
	if strings.Contains(err.Error(), "inhibited") {
		return unavailable(lockedDetail)
	}
	return fmt.Errorf("desktop: gnome: create a %s session: %w", kind, err)
}

// record begins to record the primary monitor and returns once its first picture
// is there. A change of the monitors during the attempt ends it, and the next
// one follows. After any other failure record waits up to patience for such a
// change: a monitor that is switched is gone for a moment.
func (b *backend) record(ctx context.Context, patience time.Duration) (*recording, error) {
	for {
		b.mu.RLock()
		layout := b.layout
		b.mu.RUnlock()
		rec, err := b.recordOnce(ctx, layout)
		if err == nil {
			return rec, nil
		}
		if ctx.Err() != nil || errors.Is(err, errNoSharedMemory) || !sleepUntil(ctx, layout.Done(), patience) {
			if errors.Is(err, errNoSharedMemory) {
				err = unavailable(noSharedMemoryDetail)
			}
			return nil, err
		}
		b.logger.Debug("gnome: the monitors changed during the start of a recording", "error", err)
	}
}

func (b *backend) recordOnce(ctx, layout context.Context) (_ *recording, err error) {
	ctx, cancel := joined(ctx, layout)
	defer cancel()

	rec := &recording{layout: layout, replaced: make(chan struct{})}
	b.mu.RLock()
	cast, session, started := b.cast, b.session, b.started
	b.mu.RUnlock()
	// The empty name is the primary monitor.
	properties := map[string]dbus.Variant{"cursor-mode": dbus.MakeVariant(cursorEmbedded)}
	if err := b.call(ctx, cast, screenCastSession+".RecordMonitor", "", properties).Store(&rec.stream); err != nil {
		return nil, fmt.Errorf("desktop: gnome: record the primary monitor: %w", err)
	}
	defer func() {
		if err != nil {
			rec.close(b)
		}
	}()

	node := make(chan uint32, 1)
	b.mu.Lock()
	b.nodeOf, b.node = rec.stream, node
	b.mu.Unlock()
	// The session starts the stream recorded before it. A later one is started
	// on its own.
	if started {
		err = b.call(ctx, rec.stream, screenCastStream+".Start").Err
	} else if err = b.call(ctx, session, remoteDesktopSession+".Start").Err; err == nil {
		b.mu.Lock()
		b.started = true
		b.mu.Unlock()
		b.prepareInput(session)
	}
	if err != nil {
		return nil, fmt.Errorf("desktop: gnome: start the recording: %w", err)
	}

	timeout := time.NewTimer(b.opt.callTimeout)
	defer timeout.Stop()
	var id uint32
	select {
	case id = <-node:
	case <-timeout.C:
		return nil, errors.New("desktop: gnome: the compositor announced no PipeWire node")
	case <-ctx.Done():
		return nil, fmt.Errorf("desktop: gnome: wait for the PipeWire node: %w", ctx.Err())
	}
	rec.picture, err = b.opt.openPicture(ctx, b.opt.socket, id, b.logger)
	if err != nil {
		rec.picture = nil
		return nil, fmt.Errorf("desktop: gnome: receive the pictures of the compositor: %w", err)
	}
	// Mutter paints the screen when a recording starts, so the first picture
	// follows within a frame. A screen that paints nothing, as one that is
	// switched off, is recorded all the same.
	first := time.NewTimer(b.opt.firstPicture)
	defer first.Stop()
	select {
	case <-rec.picture.Changed():
	case <-first.C:
		b.logger.Warn("gnome: no picture yet from the compositor", "waited", b.opt.firstPicture)
	case <-rec.picture.Done():
		return nil, fmt.Errorf("desktop: gnome: receive the pictures of the compositor: %w", rec.picture.Err())
	case <-ctx.Done():
		return nil, fmt.Errorf("desktop: gnome: wait for the first picture: %w", ctx.Err())
	}
	b.logger.Debug("gnome: recording the primary monitor", "stream", string(rec.stream), "node", id)
	return rec, nil
}

// close lets go of the recording. Mutter knows nothing of a stream it closed
// itself, so the answer does not matter.
func (r *recording) close(b *backend) {
	if err := b.send(r.stream, screenCastStream+".Stop"); err != nil {
		b.logger.Debug("gnome: stop a recording", "error", err)
	}
	if r.picture != nil {
		if err := r.picture.Close(); err != nil {
			b.logger.Debug("gnome: close the PipeWire connection", "error", err)
		}
	}
}

// follow passes on the changes of the picture and replaces the recording when
// the monitors change. Mutter ends the stream of a monitor that changed its
// size, its place or its scale, and tells a session made with a RemoteDesktop
// session nothing about it: the pictures just stop.
func (b *backend) follow(rec *recording) {
	for {
		select {
		case <-b.ctx.Done():
			return
		case <-rec.picture.Changed():
			b.pictureChanged()
			continue
		case <-rec.layout.Done():
		case <-rec.picture.Done():
			// PipeWire may say that the stream is gone before the bus says that
			// the monitors changed, that the session closed or that the shell
			// ended.
			if !sleepUntil(b.ctx, rec.layout.Done(), b.opt.settle) {
				if b.ctx.Err() == nil {
					b.logger.Warn("gnome: the pictures of the compositor ended", "error", rec.picture.Err())
				}
				b.end(unavailable(pictureLostDetail))
				return
			}
		}

		next, err := b.record(b.ctx, b.opt.monitorWait)
		if err != nil {
			if b.ctx.Err() != nil {
				return
			}
			b.logger.Warn("gnome: recording again after the monitors changed failed", "error", err)
			var declined *desktop.DeclineError
			if !errors.As(err, &declined) {
				err = unavailable(noMonitorDetail)
			}
			b.end(err)
			return
		}
		b.mu.Lock()
		if b.ctx.Err() != nil {
			b.mu.Unlock()
			next.close(b)
			return
		}
		b.rec = next
		close(rec.replaced)
		b.mu.Unlock()
		rec.close(b)
		rec = next
		w, h := rec.picture.Size()
		b.logger.Info("gnome: recording the primary monitor again after the monitors changed", "width", w, "height", h)
		b.pictureChanged()
	}
}

func (b *backend) pictureChanged() {
	select {
	case b.changed <- struct{}{}:
	default:
	}
}

// Changed implements screen.Backend.
func (b *backend) Changed() <-chan struct{} { return b.changed }

// Grab implements screen.Backend. A picture whose stream ended is about to be
// replaced or to end the backend, and Grab waits for either. A running
// recording without a picture, before its first one or between two sizes, is
// black, so that the viewer can still wake the screen up. Once the backend
// ended, Grab returns why, and nothing that PipeWire may still deliver.
func (b *backend) Grab(img *screen.Image) error {
	for {
		b.mu.RLock()
		rec, ended := b.rec, b.err
		if rec == nil {
			b.mu.RUnlock()
			return errNotOpen
		}
		if ended != nil {
			b.mu.RUnlock()
			return fmt.Errorf("desktop: gnome: copy the picture: %w", ended)
		}
		// The lock keeps the recording from being closed during the copy.
		err := rec.picture.Copy(img)
		// A stream that ended has no picture either, and still knows its size.
		// pipewire keeps the picture until Done is closed, so a running one
		// without a picture has not sent its first yet or changes its size.
		running := !isDone(rec.picture.Done())
		if w, h := rec.picture.Size(); errors.Is(err, errNoPicture) && running && w > 0 && h > 0 {
			img.Resize(w, h)
			clear(img.Pix)
			err = nil
		}
		b.mu.RUnlock()
		if err == nil {
			return nil
		}
		if running {
			return fmt.Errorf("desktop: gnome: copy the picture: %w", err)
		}
		select {
		case <-rec.replaced:
		case <-b.ctx.Done():
			return fmt.Errorf("desktop: gnome: copy the picture: %w", err)
		}
	}
}

// isDone reports whether done is closed.
func isDone(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

// SetInterval implements screen.Backend. Mutter sends each change on its own,
// and nothing is polled.
func (b *backend) SetInterval(time.Duration) {}

// joined returns a context that ends with either of two.
func joined(ctx, other context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(other, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

// sleepUntil waits for event for at most limit and reports whether it came.
func sleepUntil(ctx context.Context, event <-chan struct{}, limit time.Duration) bool {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-event:
	case <-timer.C:
	case <-ctx.Done():
		return false
	}
	// With a limit of 0 the timer and the event can both be ready.
	select {
	case <-event:
		return ctx.Err() == nil
	default:
		return false
	}
}
