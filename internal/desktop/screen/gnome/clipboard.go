//go:build linux

package gnome

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"github.com/plexsphere/plexd/internal/desktop"
)

// textType is the one MIME type the clipboard is read and offered in. Mutter
// offers the UTF8_STRING of an X11 program under it and the reverse.
const textType = "text/plain;charset=utf-8"

// maxText bounds what is read from the clipboard. A longer text does not fit
// into the message that would carry it.
const maxText = desktop.MaxChannelMessageBytes

// readAgain is the time between two tries to read while Mutter still holds the
// pipe of the read before.
const readAgain = 10 * time.Millisecond

// clipboard carries text between the viewer and the clipboard of the session.
type clipboard struct {
	b *backend
	// offered holds a value when the owner of the clipboard changed.
	offered chan struct{}

	mu    sync.Mutex
	offer offer
	// first is the place of the first owner reported, NoSequence before.
	first dbus.Sequence
	// supersede ends the transfer of a text that is no longer the newest.
	supersede context.CancelFunc
	// text is what the viewer put on the clipboard.
	text string
	// last is the text that crossed last in either direction, or the one the
	// clipboard held when the stream opened. It is not sent.
	last string
}

// offer is what the owner of the clipboard offers.
type offer struct {
	// sequence is the place of the signal among the messages of the bus.
	sequence dbus.Sequence
	// readable says that the owner has text and is not the viewer.
	readable bool
	// types counts the types it offers. A program has several names for a text,
	// and Mutter, which keeps the text of a program that ended, has one.
	types int
}

// enableClipboard connects the clipboard of the session. A Mutter without the
// method has a stream without a clipboard.
func (b *backend) enableClipboard(ctx context.Context) {
	clip := &clipboard{b: b, offered: make(chan struct{}, 1)}
	b.mu.Lock()
	b.clip = clip
	session := b.session
	b.mu.Unlock()

	reply := b.call(ctx, session, remoteDesktopSession+".EnableClipboard", map[string]dbus.Variant{})
	if reply.Err != nil {
		b.mu.Lock()
		b.clip = nil
		b.mu.Unlock()
		if errorName(reply.Err) == errUnknownMethod {
			b.logger.Info("gnome: this version of the compositor has no clipboard for a remote desktop")
		} else {
			b.logger.Warn("gnome: the clipboard is not available", "error", reply.Err)
		}
		return
	}
	// Mutter reports the owner the clipboard has at this moment before it
	// replies. That text was not copied for the viewer.
	b.spawn(func() { clip.run(b.ctx, reply.ResponseSequence) })
}

// ownerChanged takes a SelectionOwnerChanged signal.
func (c *clipboard) ownerChanged(sig *dbus.Signal) {
	own, types := selectionOwner(sig.Body)
	c.mu.Lock()
	if c.first == dbus.NoSequence {
		c.first = sig.Sequence
	}
	c.offer = offer{
		sequence: sig.Sequence,
		readable: !own && slices.Contains(types, textType),
		types:    len(types),
	}
	if c.supersede != nil {
		c.supersede()
	}
	c.mu.Unlock()
	select {
	case c.offered <- struct{}{}:
	default:
	}
}

// selectionOwner reads the options of a SelectionOwnerChanged. An empty set
// says that the clipboard has no owner.
func selectionOwner(body []any) (own bool, types []string) {
	var options map[string]dbus.Variant
	if dbus.Store(body, &options) != nil {
		return false, nil
	}
	own, _ = options["session-is-owner"].Value().(bool)
	// Mutter wraps the list in a struct of one member.
	value := options["mime-types"].Value()
	if wrapped, ok := value.([]any); ok && len(wrapped) == 1 {
		value = wrapped[0]
	}
	types, _ = value.([]string)
	return own, types
}

// run reads each text the clipboard gets. enabled is the sequence number of
// EnableClipboard's reply: the owner reported before it was there before.
//
// The text of that owner is read too, but never sent. When its program ends,
// Mutter offers the text itself and reports that as a new owner. Until the text
// is known or out of Mutter's hands, whatever Mutter may offer itself counts as
// it. A clipboard whose first owner came after the reply held nothing: the
// signals arrive in their order, so an owner from before would have come first.
func (c *clipboard) run(ctx context.Context, enabled dbus.Sequence) {
	var held struct {
		text  string
		known bool
	}
	gone := held
	gone.known = true
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.offered:
		}
		newer, supersede := context.WithCancel(ctx)
		c.mu.Lock()
		offer, first := c.offer, c.first
		c.supersede = supersede
		c.mu.Unlock()
		before := offer.sequence < enabled
		if !held.known && first > enabled {
			held = gone
		}
		if !offer.readable {
			supersede()
			if before || offer.types > 0 {
				held = gone
			}
			continue
		}
		text, err := c.read(newer)
		supersede()
		if err != nil {
			if ctx.Err() == nil {
				c.b.logger.Debug("gnome: the copied text is not sent", "error", err)
			}
			if !before && offer.types > 1 {
				held = gone
			}
			continue
		}

		c.mu.Lock()
		known, newest := text == c.last, c.offer == offer
		if newest {
			c.last = text
		}
		c.mu.Unlock()
		old := before || offer.types == 1 && (!held.known || text == held.text)
		held = gone
		if old {
			held.text = text
		}
		if old || known || !newest {
			continue
		}
		select {
		case c.b.copied <- text:
		case <-ctx.Done():
			return
		}
	}
}

// read reads the text of the clipboard's owner through a pipe.
//
// Mutter refuses a read while the pipe of the one before is open on its side,
// and that is the case for a moment after its reply, or until the reply to a
// read that was given up arrives and callPipe closes it. A refused read is
// tried again.
func (c *clipboard) read(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.b.opt.clipboardTimeout)
	defer cancel()
	f, err := c.b.callPipe(ctx, "SelectionRead", textType)
	for errorName(err) == errLimitsExceeded {
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("desktop: gnome: read the clipboard: %w", ctx.Err())
		case <-time.After(readAgain):
		}
		f, err = c.b.callPipe(ctx, "SelectionRead", textType)
	}
	if err != nil {
		return "", err
	}
	defer f.Close() //nolint:errcheck // Read side; the data is in hand or given up.
	stop := context.AfterFunc(ctx, func() { _ = f.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()

	data, err := io.ReadAll(io.LimitReader(f, maxText+1))
	switch {
	case ctx.Err() != nil:
		return "", fmt.Errorf("desktop: gnome: read the clipboard: %w", ctx.Err())
	case err != nil:
		return "", fmt.Errorf("desktop: gnome: read the clipboard: %w", err)
	case len(data) > maxText:
		return "", errors.New("desktop: gnome: the copied text is too long")
	case len(data) == 0:
		// Mutter also ends the pipe without data when the owner did not answer.
		return "", errors.New("desktop: gnome: the copied text is empty")
	case !utf8.Valid(data):
		return "", errors.New("desktop: gnome: the copied text is not valid UTF-8")
	}
	return string(data), nil
}

// transferRequested takes a SelectionTransfer signal: a program pastes what the
// viewer put on the clipboard.
func (c *clipboard) transferRequested(sig *dbus.Signal) {
	var mimeType string
	var serial uint32
	if dbus.Store(sig.Body, &mimeType, &serial) != nil {
		return
	}
	c.b.spawn(func() {
		err := c.write(mimeType, serial)
		if err != nil && c.b.ctx.Err() == nil {
			c.b.logger.Debug("gnome: the viewer's text did not reach the program that pastes it", "error", err)
		}
		// Without an answer the program would wait until Mutter gives up.
		if err := c.b.inject("SelectionWriteDone", serial, err == nil); err != nil {
			c.b.logger.Debug("gnome: answer a paste", "error", err)
		}
	})
}

func (c *clipboard) write(mimeType string, serial uint32) error {
	if mimeType != textType {
		return fmt.Errorf("desktop: gnome: paste as %q", mimeType)
	}
	ctx, cancel := context.WithTimeout(c.b.ctx, c.b.opt.clipboardTimeout)
	defer cancel()
	f, err := c.b.callPipe(ctx, "SelectionWrite", serial)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = f.SetWriteDeadline(time.Unix(1, 0)) })
	defer stop()
	c.mu.Lock()
	text := c.text
	c.mu.Unlock()
	_, err = f.WriteString(text)
	return errors.Join(err, f.Close())
}

// callPipe calls a method of the session that returns one end of a pipe.
func (b *backend) callPipe(ctx context.Context, method string, args ...any) (*os.File, error) {
	b.mu.RLock()
	session := b.session
	b.mu.RUnlock()
	reply := make(chan *dbus.Call, 1)
	b.bus.Object(b.shell, session).Go(remoteDesktopSession+"."+method, dbus.FlagNoAutoStart, reply, args...)
	select {
	case call := <-reply:
		return pipeOf(call)
	case <-ctx.Done():
		// A reply that comes later still carries a descriptor, which nobody
		// else would close.
		b.wg.Go(func() {
			if f, err := pipeOf(<-reply); err == nil {
				_ = f.Close()
			}
		})
		return nil, fmt.Errorf("desktop: gnome: %s: %w", method, ctx.Err())
	}
}

func pipeOf(call *dbus.Call) (*os.File, error) {
	var fd dbus.UnixFD
	if err := call.Store(&fd); err != nil {
		return nil, fmt.Errorf("desktop: gnome: %s: %w", call.Method, err)
	}
	// Only a descriptor that does not block takes a deadline.
	if err := unix.SetNonblock(int(fd), true); err != nil {
		_ = unix.Close(int(fd))
		return nil, fmt.Errorf("desktop: gnome: %s: %w", call.Method, err)
	}
	return os.NewFile(uintptr(fd), "clipboard"), nil
}

// Copied implements screen.Backend.
func (b *backend) Copied() <-chan string { return b.copied }

// SetClipboard implements screen.Backend.
func (b *backend) SetClipboard(text string) error {
	b.mu.RLock()
	clip := b.clip
	b.mu.RUnlock()
	if clip == nil {
		return nil
	}
	// Mutter may offer the text itself and report that as a copy, at once or
	// when the stream ends. A text that is being read is not the newest any
	// more.
	clip.mu.Lock()
	clip.text, clip.last = text, text
	clip.offer = offer{}
	clip.mu.Unlock()
	return b.inject("SetSelection", map[string]dbus.Variant{"mime-types": dbus.MakeVariant([]string{textType})})
}
