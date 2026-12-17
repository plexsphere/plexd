package desktop

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/plexsphere/plexd/internal/desktop/frame"
)

// FramedConn is a connection that carries the messages of package frame and
// can be closed for writing alone, as a Unix socket can.
type FramedConn interface {
	io.ReadWriteCloser
	CloseWrite() error
}

// framedStopTimeout bounds how long a stopped helper may take to let the screen
// go and close its end. It leaves room for the moment the helper gives its agent
// before it kills it.
const framedStopTimeout = 2 * time.Second

// errHelperGone means that the helper's end closed without a last message.
var errHelperGone = errors.New("desktop: the session helper closed the connection")

// OpenFramed opens the screen behind conn, the connection to a session helper
// that already has the request. It reads until the screen is open, calls
// onAwaiting once if the person at it is asked first, and returns the Source,
// which owns conn from then on.
//
// A refusal of the helper is a *DeclineError. Canceling ctx makes the helper
// stop, and OpenFramed returns ctx's error once it has, so a question it showed
// is off the screen by then. conn is closed on every error.
func OpenFramed(ctx context.Context, conn FramedConn, onAwaiting func()) (Source, error) {
	r := bufio.NewReaderSize(conn, frame.MaxMessageBytes)

	stopped := context.AfterFunc(ctx, func() { stopHelper(conn) })
	err := awaitOpened(r, onAwaiting)
	if !stopped() {
		// The helper was told to stop. Whatever it still answered, what counts
		// is that it lets go: it closes its end, or stopHelper closes ours.
		_, _ = io.Copy(io.Discard, r)
		err = ctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, err
	}

	s := &framedSource{
		conn:   conn,
		out:    frame.NewWriter(conn),
		events: make(chan Event),
		closed: make(chan struct{}),
		gone:   make(chan struct{}),
	}
	go s.read(r)
	return s, nil
}

// stopHelper half-closes conn, which tells the helper to stop, and closes it
// for good once framedStopTimeout passed. The timer may find conn closed
// already, which does no harm.
func stopHelper(conn FramedConn) {
	_ = conn.CloseWrite()
	time.AfterFunc(framedStopTimeout, func() { conn.Close() })
}

// awaitOpened reads messages until the screen is open.
func awaitOpened(r io.Reader, onAwaiting func()) error {
	for {
		t, payload, err := frame.Read(r)
		if err != nil {
			return helperGone(err)
		}
		switch t {
		case frame.Approval:
			if onAwaiting != nil {
				onAwaiting()
				onAwaiting = nil
			}
		case frame.Opened:
			return nil
		case frame.Ended:
			end, err := decodeEnd(payload)
			if err != nil {
				return err
			}
			if end.Kind == frame.EndDeclined {
				return &DeclineError{Reason: end.Reason, Detail: end.Detail}
			}
			return fmt.Errorf("desktop: the screen ended before it opened: %s", end.Detail)
		}
	}
}

func decodeEnd(payload []byte) (frame.End, error) {
	var end frame.End
	if err := json.Unmarshal(payload, &end); err != nil {
		return frame.End{}, fmt.Errorf("desktop: the session helper's last message is not valid: %w", err)
	}
	return end, nil
}

// helperGone names a connection that ended, and keeps what else went wrong
// with it.
func helperGone(err error) error {
	if errors.Is(err, io.EOF) {
		return errHelperGone
	}
	return fmt.Errorf("%w: %w", errHelperGone, err)
}

// framedSource is the Source behind a session helper.
//
// A write that fails is not reported: it means that the helper is gone, and the
// reader says so with the EndedEvent.
type framedSource struct {
	conn   FramedConn
	out    *frame.Writer
	events chan Event

	closeOnce sync.Once
	closed    chan struct{} // closed by Close
	gone      chan struct{} // closed when the helper's end closed
}

var _ Source = (*framedSource)(nil)

// read turns the helper's messages into events until the connection ends.
func (s *framedSource) read(r io.Reader) {
	defer close(s.gone)
	s.emit(EndedEvent{Detail: s.forward(r)})
	close(s.events)
	// The helper closes its end once the screen is let go. Close waits for that.
	_, _ = io.Copy(io.Discard, r)
}

// forward returns why the source ended.
func (s *framedSource) forward(r io.Reader) (detail string) {
	for {
		t, payload, err := frame.Read(r)
		if err != nil {
			return helperGone(err).Error()
		}
		switch t {
		case frame.Frame:
			key, captured, data, err := frame.DecodeFrame(payload)
			if err != nil {
				return err.Error()
			}
			s.emit(FrameEvent{KeyFrame: key, CaptureTime: captured, Data: data})
		case frame.Clipboard:
			s.emit(ClipboardEvent{Text: string(payload)})
		case frame.Ended:
			end, err := decodeEnd(payload)
			if err != nil {
				return err.Error()
			}
			return end.Detail
		}
	}
}

// emit hands e to the receiver. Once Close was called it drops e, so that the
// helper never waits for a reader that left.
func (s *framedSource) emit(e Event) {
	select {
	case <-s.closed:
		return
	default:
	}
	select {
	case s.events <- e:
	case <-s.closed:
	}
}

func (s *framedSource) Events() <-chan Event { return s.events }

func (s *framedSource) Start() { _ = s.out.Write(frame.Start, nil) }

func (s *framedSource) RequestKeyFrame() { _ = s.out.Write(frame.KeyFrame, nil) }

func (s *framedSource) SetBitrate(kbps int) {
	_ = s.out.Write(frame.Bitrate, frame.EncodeBitrate(kbps))
}

func (s *framedSource) Input(m InputMessage) { _ = s.out.Write(frame.Input, m.Encode()) }

func (s *framedSource) SetClipboard(text string) {
	_ = s.out.Write(frame.Clipboard, []byte(text))
}

// Close tells the helper to stop and waits until it closed its end, at most
// framedStopTimeout.
func (s *framedSource) Close() error {
	s.closeOnce.Do(func() {
		close(s.closed)
		stopHelper(s.conn)
	})
	<-s.gone
	s.conn.Close()
	return nil
}
