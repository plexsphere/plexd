// Package screen is the part of a desktop stream that runs as the user of the
// screen: it captures the picture, encodes it, injects the viewer's input,
// carries the clipboard, shows the notice and asks for approval. `plexd
// desktop-agent` runs it, and it talks to the session helper in the framing of
// package frame. How a display server is reached is behind the Backend seam.
package screen

import (
	"context"
	"time"
)

// Image is a picture as a Backend delivers it: four bytes per pixel in the
// order blue, green, red, unused, Stride bytes per row.
type Image struct {
	Pix           []byte
	Stride        int
	Width, Height int
}

// Resize makes the image w by h pixels and reuses its memory when it fits. The
// content is undefined afterwards.
func (m *Image) Resize(w, h int) {
	m.Width, m.Height, m.Stride = w, h, w*4
	if n := m.Stride * h; cap(m.Pix) < n {
		m.Pix = make([]byte, n)
	} else {
		m.Pix = m.Pix[:n]
	}
}

// Injector puts input on a screen.
type Injector interface {
	// Key presses or releases the key with the evdev code key.
	Key(key uint16, pressed bool) error
	// PointerMove moves the pointer to x and y, each from 0 to 1 across and
	// down the picture, which is the whole of the captured monitor.
	PointerMove(x, y float64) error
	// PointerButton presses or releases a button, numbered from 0 to 4 as
	// MouseEvent.button numbers it: left, middle, right, back, forward.
	PointerButton(button int, pressed bool) error
	// Wheel turns the wheel by whole steps: positive is right and down.
	Wheel(dx, dy int) error
}

// Backend is one screen. The loop calls its methods from one goroutine, with two
// exceptions. Close may come from another, more than once, and while a call
// hangs; that call should return then. And when a call hangs at the end of a
// stream, another goroutine calls Key and PointerButton to release what the
// viewer still holds down, before it calls Close.
type Backend interface {
	Injector

	// Ask asks the person at the screen for approval and waits for the answer.
	// shown is called once, when the question is on the screen. Canceling ctx
	// takes the question away. A screen with no way to ask returns
	// ErrCannotAsk.
	Ask(ctx context.Context, shown func()) (allowed bool, err error)
	// Open begins the capture. Nothing is read from the screen before.
	Open(ctx context.Context) error
	// ShowNotice shows the person that the screen is shared, until Close. An
	// error ends the stream before anything is captured.
	ShowNotice() error

	// Changed holds a value when the picture, the cursor in it included,
	// changed since the last Grab. Its capacity is 1.
	Changed() <-chan struct{}
	// Grab copies the current picture with the cursor drawn in into img, which
	// it resizes.
	Grab(img *Image) error
	// SetInterval says how often the loop grabs at most. A backend that has to
	// poll for something polls that often.
	SetInterval(d time.Duration)

	// Copied yields each text that is copied on the screen after Open, and
	// never the one SetClipboard put there or the one the clipboard held
	// before.
	Copied() <-chan string
	SetClipboard(text string) error

	// Done is closed when the screen ended on its own, and Err says why: a
	// *desktop.DeclineError when it can no longer be read, ErrCaptureClosed
	// when the compositor closed the capture, any other error otherwise.
	Done() <-chan struct{}
	Err() error

	Close() error
}
