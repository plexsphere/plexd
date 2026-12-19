package screen

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/frame"
)

// approvalTimeout is how long the question stands.
const approvalTimeout = 60 * time.Second

// The end of the agent takes four steps: the loop returns, what is held down is
// released when the screen hangs, the screen is let go, and the last message
// leaves. Each has a bound of its own, so that a step that hangs leaves the next
// ones their time, and the end as a whole, the waits for the reader and the
// encoder included, takes exitBudget at most. The helper kills an agent 1.5 s
// after it told it to stop (agentStopGrace in internal/tunnel), and the process
// needs the rest to exit.
const (
	loopStep    = 250 * time.Millisecond
	releaseStep = 250 * time.Millisecond
	// closeStep is the longest: the screens of X11 and GNOME give a server that
	// hangs 300 ms to answer their goodbye.
	closeStep   = 450 * time.Millisecond
	messageStep = 250 * time.Millisecond
	exitBudget  = loopStep + releaseStep + closeStep + messageStep
)

// The details of the refusals that the agent words itself.
const (
	detailCannotOpen = "the session helper could not open the screen"
	detailCannotAsk  = "this session offers no way to ask for approval"
)

// Opener builds the Backend for a setup. It reads nothing from the screen yet:
// Backend.Ask comes before Backend.Open.
type Opener func(ctx context.Context, setup frame.SetupMessage) (Backend, error)

// Run is the agent. It reads the setup from conn, asks for approval when the
// setup requires it, opens the screen, says so, waits for a viewer and streams
// until the other side half-closes or closes conn, ctx ends, or the screen ends.
// Whatever ends it, the viewer's keys and buttons are released first. A pause
// ends the viewer's part in the same way and keeps the screen open for the next
// one.
//
// It closes conn. A blocked Read or Write has to return then, as those of a
// net.Conn do; an os.File around a blocking descriptor does not.
//
// The error is nil when Run was told to stop and when it told the helper why the
// screen ended. Run returns even when the screen hangs, and leaves the goroutine
// that waits for the screen behind, because the process ends next.
func Run(ctx context.Context, conn io.ReadWriteCloser, open Opener, logger *slog.Logger) error {
	return newAgent(conn, open, logger).run(ctx)
}

// agent is one Run. read takes the messages of the helper, serve calls the
// Backend, and the goroutine of an encoding turns pictures into frames. run
// waits for all three.
type agent struct {
	conn   io.ReadWriteCloser
	out    *frame.Writer
	open   Opener
	logger *slog.Logger
	// cpu returns the CPU time the process used, and captureTime the time that
	// travels with a frame.
	cpu         func() (time.Duration, error)
	captureTime func() time.Duration

	setup chan frame.SetupMessage
	inbox *inbox
	// exitBy is when the end has to be over. run sets it when the end begins,
	// and only run reads it.
	exitBy time.Time

	// What follows is set by the goroutine of serve and used by run at the end.
	mu        sync.Mutex
	backend   Backend
	input     *viewerInput
	encoding  *encoding
	opened    bool
	abandoned bool
}

func newAgent(conn io.ReadWriteCloser, open Opener, logger *slog.Logger) *agent {
	return &agent{
		conn:        conn,
		out:         frame.NewWriter(conn),
		open:        open,
		logger:      logger.With("component", "desktop"),
		cpu:         processCPU,
		captureTime: monotonicTime,
		setup:       make(chan frame.SetupMessage, 1),
		inbox:       newInbox(),
	}
}

// readEnd is the cause with which the end of the connection ends the agent. err
// is nil when the helper closed it between two messages, which means stop.
type readEnd struct{ err error }

func (e *readEnd) Error() string {
	if e.err == nil {
		return "desktop: screen: the helper told the agent to stop"
	}
	return e.err.Error()
}

// writeError is a message that did not reach the helper.
type writeError struct{ err error }

func (e *writeError) Error() string { return "desktop: screen: write to the helper: " + e.err.Error() }
func (e *writeError) Unwrap() error { return e.err }

func (a *agent) run(ctx context.Context) error {
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)

	read := make(chan struct{})
	go func() {
		defer close(read)
		stop(&readEnd{a.read()})
	}()

	ended := make(chan error, 1)
	served := make(chan struct{})
	go func() {
		defer close(served)
		ended <- a.serve(ctx)
	}()

	select {
	case <-served:
	case <-ctx.Done():
	}
	a.exitBy = time.Now().Add(exitBudget)
	// A screen that hangs keeps serve in its call. The input is then released
	// from here.
	answers := a.step(served, loopStep)
	a.letGo(answers)

	var end error
	if answers {
		end = <-ended
	}
	if broken := (*writeError)(nil); errors.As(end, &broken) {
		// The helper is gone, and no last message goes out. How it went tells
		// a stop from a failure.
		a.step(read, messageStep)
	}
	a.mu.Lock()
	encoding := a.encoding
	a.mu.Unlock()
	if encoding != nil {
		encoding.stop()
	}
	err := a.finish(ctx, end, encoding)

	// Both return once conn is closed. They get what is left of the budget.
	_ = a.conn.Close()
	a.step(read, exitBudget)
	if encoding != nil {
		a.step(encoding.done, exitBudget)
	}
	return err
}

// finish tells the helper why the screen ended, when the helper is there to
// hear it, and returns the error of Run. end is what serve returned.
func (a *agent) finish(ctx context.Context, end error, encoding *encoding) error {
	if ctx.Err() != nil {
		stopped := (*readEnd)(nil)
		if !errors.As(context.Cause(ctx), &stopped) {
			return nil
		}
		if !errors.Is(stopped.err, errInputPiledUp) {
			return stopped.err
		}
		end = stopped.err
	}
	if broken := (*writeError)(nil); errors.As(end, &broken) {
		return end
	}
	// A frame on its way goes first, and none may follow. The two share the
	// step of the last message.
	began := time.Now()
	if encoding != nil && !a.step(encoding.done, messageStep) {
		return errHelperTakesNothing
	}
	return a.sendEnd(end, messageStep-time.Since(began))
}

// letGo closes the screen. answers is false when serve is stuck in a call of it.
func (a *agent) letGo(answers bool) {
	a.mu.Lock()
	a.abandoned = true
	backend, input := a.backend, a.input
	a.mu.Unlock()
	if backend == nil {
		return
	}
	if !answers {
		a.logger.Warn("the screen hangs, releasing the viewer's input around it")
		if !a.stepRun(func() { a.release(input) }, releaseStep) {
			a.logger.Warn("the screen did not take the release of the viewer's input")
		}
	}
	if !a.stepRun(func() {
		if err := backend.Close(); err != nil {
			a.logger.Warn("closing the screen failed", "error", err)
		}
	}, closeStep) {
		a.logger.Warn("the screen was not let go in time")
	}
}

func (a *agent) release(input *viewerInput) {
	if err := input.release(); err != nil {
		a.logger.Warn("releasing the viewer's input failed", "error", err)
	}
}

// releaseInput releases the input of the viewer the screen has now: a pause
// gives the next viewer an input of its own.
func (a *agent) releaseInput() {
	a.mu.Lock()
	input := a.input
	a.mu.Unlock()
	a.release(input)
}

// sendEnd writes the last message, for at most d.
func (a *agent) sendEnd(cause error, d time.Duration) error {
	a.mu.Lock()
	opened := a.opened
	a.mu.Unlock()
	end := endOf(cause, opened)
	a.logger.Info("the screen ended", "kind", end.Kind, "reason", end.Reason, "detail", end.Detail, "error", cause)
	sent := make(chan error, 1)
	if !a.stepRun(func() { sent <- a.out.WriteJSON(frame.Ended, end) }, d) {
		return errors.New("desktop: screen: the helper does not take the last message")
	}
	if err := <-sent; err != nil {
		return &writeError{err}
	}
	return nil
}

// endOf words the last message. Before the screen opened it is a refusal, whose
// detail a viewer reads, so an error without a sentence of its own goes to the
// log only. After that the detail is for the log of plexd.
func endOf(cause error, opened bool) frame.End {
	decline := (*desktop.DeclineError)(nil)
	declined := errors.As(cause, &decline)
	switch {
	case !opened && declined:
		return frame.End{Kind: frame.EndDeclined, Reason: decline.Reason, Detail: desktop.CleanDetail(decline.Detail)}
	case !opened:
		return frame.End{Kind: frame.EndDeclined, Reason: api.DesktopDeclineScreenUnavailable, Detail: detailCannotOpen}
	case errors.Is(cause, errNoNotice):
		// Whatever the screen's error wraps, the stream ended for the notice.
		return frame.End{Kind: frame.EndClosed, Detail: desktop.CleanDetail(cause.Error())}
	case errors.Is(cause, ErrCaptureClosed):
		return frame.End{Kind: frame.EndClosed, Reason: frame.EndCaptureClosed, Detail: desktop.CleanDetail(cause.Error())}
	case declined:
		return frame.End{Kind: frame.EndClosed, Detail: desktop.CleanDetail(decline.Detail)}
	default:
		return frame.End{Kind: frame.EndClosed, Detail: desktop.CleanDetail(cause.Error())}
	}
}

// read takes the messages of the helper until the connection ends. It waits for
// nothing else, so it sees the end while the screen hangs.
func (a *agent) read() error {
	haveSetup := false
	for {
		t, payload, err := frame.Read(a.conn)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("desktop: screen: read from the helper: %w", err)
		}
		switch t {
		case frame.Setup:
			if haveSetup {
				continue
			}
			var setup frame.SetupMessage
			if json.Unmarshal(payload, &setup) != nil {
				// The error of the decoder may quote the message, which holds
				// the X cookie.
				return errors.New("desktop: screen: the setup is malformed")
			}
			haveSetup = true
			a.setup <- setup
		case frame.Start:
			a.inbox.start()
		case frame.Pause:
			a.inbox.pause()
		case frame.KeyFrame:
			a.inbox.put(func(r *requests) { r.keyFrame = true })
		case frame.Bitrate:
			kbps, err := frame.DecodeBitrate(payload)
			if err != nil {
				a.logger.Debug("dropped a bitrate", "error", err)
				continue
			}
			a.inbox.put(func(r *requests) { r.kbps = kbps })
		case frame.Input:
			msg, ok := desktop.ParseInput(payload)
			if !ok {
				continue
			}
			if err := a.inbox.event(viewerEvent{input: msg}); err != nil {
				return err
			}
		case frame.Clipboard:
			if err := a.inbox.event(viewerEvent{isClipboard: true, text: string(payload)}); err != nil {
				return err
			}
		}
	}
}

// serve takes the screen from the setup to its end and returns why it ended.
func (a *agent) serve(ctx context.Context) error {
	var setup frame.SetupMessage
	select {
	case setup = <-a.setup:
	case <-ctx.Done():
		return ctx.Err()
	}
	backend, err := a.open(ctx, setup)
	if err != nil {
		return err
	}
	input := newViewerInput(backend)
	if !a.adopt(backend, input) {
		return ctx.Err()
	}
	if setup.ApprovalRequired {
		if err := a.approve(ctx, backend); err != nil {
			return err
		}
	}
	if err := backend.Open(ctx); err != nil {
		return err
	}
	a.mu.Lock()
	a.opened = true
	a.mu.Unlock()
	if err := a.out.Write(frame.Opened, nil); err != nil {
		return &writeError{err}
	}
	defer a.releaseInput()
	return newStream(a, backend, input).run(ctx)
}

// adopt hands the screen to run, which closes it. A screen that came after run
// gave up waiting is closed at once.
func (a *agent) adopt(backend Backend, input *viewerInput) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.abandoned {
		_ = backend.Close()
		return false
	}
	a.backend, a.input = backend, input
	return true
}

// approve asks the person at the screen and returns nil once they allowed.
func (a *agent) approve(ctx context.Context, backend Backend) error {
	asking, cancel := context.WithTimeout(ctx, approvalTimeout)
	defer cancel()
	var once sync.Once
	allowed, err := backend.Ask(asking, func() {
		once.Do(func() {
			if err := a.out.Write(frame.Approval, nil); err != nil {
				a.logger.Debug("announcing the question failed", "error", err)
			}
		})
	})
	switch {
	case err == nil && allowed:
		if err := a.out.Write(frame.Allowed, nil); err != nil {
			return &writeError{err}
		}
		return nil
	case ctx.Err() != nil:
		return ctx.Err()
	case asking.Err() != nil:
		return &desktop.DeclineError{Reason: api.DesktopDeclineApprovalTimedOut}
	case errors.Is(err, ErrCannotAsk):
		return &desktop.DeclineError{Reason: api.DesktopDeclineApprovalTimedOut, Detail: detailCannotAsk}
	case err != nil:
		return err
	default:
		return &desktop.DeclineError{Reason: api.DesktopDeclineApprovalRefused}
	}
}

// closesWithin waits for done for at most d and reports whether it was closed.
// A done that is closed already counts also when d is not positive.
func closesWithin(done <-chan struct{}, d time.Duration) bool {
	select {
	case <-done:
		return true
	default:
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// step is a step of the end: it waits for done for at most d, and not past
// exitBy, and reports whether done was closed.
func (a *agent) step(done <-chan struct{}, d time.Duration) bool {
	return closesWithin(done, min(d, time.Until(a.exitBy)))
}

// stepRun runs f as a step of at most d and reports whether it returned.
func (a *agent) stepRun(f func(), d time.Duration) bool {
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	return a.step(done, d)
}
