package screen

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/frame"
)

const (
	// defaultKbps is the bitrate until the helper names one.
	defaultKbps = 2000
	// endGrace is how long a screen that could not be read has to say why it
	// ended.
	endGrace = 200 * time.Millisecond
)

// errNoNotice ends a stream whose screen could not show the notice: the person
// at the screen must see that it is shared.
var errNoNotice = errors.New("desktop: screen: the notice that the screen is shared could not be shown")

// stream is one viewer on an open screen. Its state belongs to the goroutine of
// run.
//
// One picture is in the encoder at a time, and the next is captured only when
// the helper took its frame. So a slow connection holds the capture back, and
// neither it nor the encoder holds up the input.
type stream struct {
	agent   *agent
	backend Backend
	input   *viewerInput
	clip    clipboard
	// refused is set once the screen refused an input, which is logged once.
	refused bool

	// encoding is nil until the viewer is attached.
	encoding *encoding
	pacer    *pacer
	img      Image
	kbps     int
	interval time.Duration
	// captured is when img was read.
	captured time.Time
	// changed and keyFrame are the reasons for a capture, and busy, a picture in
	// the encoder, the one against it.
	changed, keyFrame, busy bool
}

func newStream(a *agent, backend Backend, input *viewerInput) *stream {
	return &stream{agent: a, backend: backend, input: input, kbps: defaultKbps, interval: minInterval}
}

// run serves the screen until ctx ends or the screen does, and returns why. It
// waits for the viewer, shows the notice, and captures from then on: first at
// once, and then whenever the picture changed or a key frame was asked for, an
// interval apart.
func (s *stream) run(ctx context.Context) error {
	timer := time.NewTimer(0)
	defer timer.Stop()
	copied := s.backend.Copied()
	for {
		// A still screen wakes nothing up: there is no timer then, and no
		// channel with a value.
		var due <-chan time.Time
		if s.encoding != nil && !s.busy && (s.changed || s.keyFrame) {
			wait := s.interval - time.Since(s.captured)
			if wait <= 0 {
				if err := s.capture(); err != nil {
					return err
				}
				continue
			}
			timer.Reset(wait)
			due = timer.C
		}
		var changes <-chan struct{}
		var results <-chan error
		if s.encoding != nil {
			results = s.encoding.results
			if !s.changed {
				changes = s.backend.Changed()
			}
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.backend.Done():
			return endOfScreen(s.backend, nil)
		case <-due:
		case <-changes:
			s.changed = true
		case err := <-results:
			if err != nil {
				return err
			}
			s.busy = false
		case text, ok := <-copied:
			if !ok {
				copied = nil
				continue
			}
			// What was copied before the viewer came stays here.
			if s.encoding != nil && s.clip.send(text) {
				s.encoding.sendText(text)
			}
		case <-s.agent.inbox.ready:
			if err := s.serve(ctx, s.agent.inbox.take()); err != nil {
				return err
			}
		}
	}
}

// capture reads the screen and hands the picture to the encoder.
func (s *stream) capture() error {
	// A change from here on counts for the next picture.
	select {
	case <-s.backend.Changed():
	default:
	}
	s.captured = time.Now()
	stamp := s.agent.captureTime()
	if err := s.backend.Grab(&s.img); err != nil {
		return endOfScreen(s.backend, err)
	}
	s.encoding.jobs <- encodeJob{img: &s.img, keyFrame: s.keyFrame, kbps: s.kbps, interval: s.interval, stamp: stamp}
	s.changed, s.keyFrame, s.busy = false, false, true

	if interval := s.pacer.update(); interval != s.interval {
		s.agent.logger.Debug("the time between two frames changed", "from", s.interval, "to", interval)
		s.interval = interval
		s.backend.SetInterval(interval)
	}
	return nil
}

// serve does what the helper asked for. An input the screen refuses does not
// end the stream.
func (s *stream) serve(ctx context.Context, r requests) error {
	if r.kbps != 0 {
		s.kbps = r.kbps
	}
	s.keyFrame = s.keyFrame || r.keyFrame
	if r.start && s.encoding == nil {
		// The person learns of the viewer before the viewer sees anything, and
		// a screen that cannot tell them is not shared at all.
		if err := s.backend.ShowNotice(); err != nil {
			return fmt.Errorf("%w: %w", errNoNotice, err)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.encoding = s.agent.startEncoding()
		s.pacer = newPacer(time.Now, s.agent.cpu)
		s.backend.SetInterval(s.interval)
		s.keyFrame = true
	}
	for _, ev := range r.events {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var err error
		if !ev.isClipboard {
			err = s.input.apply(ev.input)
		} else if s.clip.receive(ev.text) {
			err = s.backend.SetClipboard(ev.text)
		}
		if err != nil && !s.refused {
			s.refused = true
			s.agent.logger.Warn("the screen refused the viewer's input, which is logged once", "error", err)
		}
	}
	return nil
}

// endOfScreen returns why the screen ended. err is the error of a failed Grab,
// if there was one: the capture may break a moment before the backend learns
// that the compositor closed it.
func endOfScreen(backend Backend, err error) error {
	if err != nil && !closesWithin(backend.Done(), endGrace) {
		return err
	}
	if cause := backend.Err(); cause != nil {
		return cause
	}
	if err != nil {
		return err
	}
	return errors.New("desktop: screen: the screen ended")
}

// clipboard decides which texts travel.
type clipboard struct {
	// received and sent are the last texts in each direction, nil for none.
	received, sent *string
}

// receive notes a text of the viewer and reports whether the screen gets it.
func (c *clipboard) receive(text string) bool {
	if _, ok := desktop.EncodeClipboard(text); !ok {
		return false
	}
	c.received, c.sent = &text, nil
	return true
}

// send reports whether a text that was copied on the screen goes to the viewer:
// not the one the viewer sent, not the same one again, and none whose message
// would pass the contract's bound.
func (c *clipboard) send(text string) bool {
	if c.received != nil && *c.received == text || c.sent != nil && *c.sent == text {
		return false
	}
	if _, ok := desktop.EncodeClipboard(text); !ok {
		return false
	}
	c.sent = &text
	return true
}

// encoding is the goroutine that encodes the pictures of a stream and sends
// what comes out. It is the only one that waits for the helper to take a frame.
type encoding struct {
	// jobs holds a picture, which belongs to the goroutine until its result.
	jobs    chan encodeJob
	results chan error
	// texts holds the newest text for the viewer.
	texts chan string
	quit  chan struct{}
	done  chan struct{}
}

type encodeJob struct {
	img      *Image
	keyFrame bool
	kbps     int
	interval time.Duration
	// stamp is the capture time that travels with the frame.
	stamp time.Duration
}

func (a *agent) startEncoding() *encoding {
	e := &encoding{
		jobs:    make(chan encodeJob, 1),
		results: make(chan error, 1),
		texts:   make(chan string, 1),
		quit:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	a.mu.Lock()
	a.encoding = e
	a.mu.Unlock()
	go func() {
		defer close(e.done)
		e.run(a.out)
	}()
	return e
}

func (e *encoding) run(out *frame.Writer) {
	var enc encoder
	defer func() { _ = enc.close() }()
	for {
		select {
		case <-e.quit:
			return
		case job := <-e.jobs:
			e.results <- job.do(&enc, out)
		case text := <-e.texts:
			// A connection that takes no text takes no frame either, and the
			// next one says so.
			_ = out.Write(frame.Clipboard, []byte(text))
		}
	}
}

func (j encodeJob) do(enc *encoder, out *frame.Writer) error {
	data, keyFrame, err := enc.encode(j.img, j.keyFrame, j.kbps, j.interval)
	if err != nil {
		return err
	}
	if err := out.Write(frame.Frame, frame.EncodeFrame(keyFrame, j.stamp, data)); err != nil {
		return &writeError{err}
	}
	return nil
}

// sendText hands text over, in place of one that did not leave yet.
func (e *encoding) sendText(text string) {
	select {
	case <-e.texts:
	default:
	}
	e.texts <- text
}
