package desktop

import (
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop/frame"
)

// halfConn is one end of a connection that can be closed for writing alone.
// Unlike a socket it lets a synctest bubble tell that its readers wait.
type halfConn struct {
	*io.PipeReader
	w *io.PipeWriter
}

func (c halfConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c halfConn) CloseWrite() error           { return c.w.Close() }
func (c halfConn) Close() error {
	c.w.Close()
	return c.PipeReader.Close()
}

// helperEnd returns plexd's end of a helper connection and the helper's.
func helperEnd(t *testing.T) (plexd, helper halfConn) {
	t.Helper()
	fromHelper, toPlexd := io.Pipe()
	fromPlexd, toHelper := io.Pipe()
	plexd, helper = halfConn{fromHelper, toHelper}, halfConn{fromPlexd, toPlexd}
	t.Cleanup(func() {
		plexd.Close()
		helper.Close()
	})
	return plexd, helper
}

type openResult struct {
	src Source
	err error
}

func openFramed(ctx context.Context, conn FramedConn, onAwaiting func()) <-chan openResult {
	done := make(chan openResult, 1)
	go func() {
		src, err := OpenFramed(ctx, conn, onAwaiting)
		done <- openResult{src, err}
	}()
	return done
}

// openSource is OpenFramed against a helper that opens the screen at once.
func openSource(t *testing.T, conn FramedConn, helper *frame.Writer) Source {
	t.Helper()
	done := openFramed(t.Context(), conn, nil)
	if err := helper.Write(frame.Opened, nil); err != nil {
		t.Fatalf("write opened: %v", err)
	}
	got := <-done
	if got.err != nil {
		t.Fatalf("OpenFramed: %v", got.err)
	}
	return got.src
}

func TestOpenFramed_Refused(t *testing.T) {
	tests := []struct {
		name    string
		answer  func(*frame.Writer, halfConn)
		decline *DeclineError
		want    string
	}{
		{"declined", func(w *frame.Writer, _ halfConn) {
			_ = w.WriteJSON(frame.Ended, frame.End{Kind: frame.EndDeclined, Reason: api.DesktopDeclineScreenUnavailable, Detail: "no session is active on seat0"})
		}, &DeclineError{Reason: api.DesktopDeclineScreenUnavailable, Detail: "no session is active on seat0"}, ""},
		{"closed", func(w *frame.Writer, _ halfConn) {
			_ = w.WriteJSON(frame.Ended, frame.End{Kind: frame.EndClosed, Detail: "another user"})
		}, nil, "another user"},
		{"last message is not JSON", func(w *frame.Writer, _ halfConn) { _ = w.Write(frame.Ended, []byte("{")) }, nil, "not valid"},
		{"no answer", func(_ *frame.Writer, c halfConn) { _ = c.CloseWrite() }, nil, errHelperGone.Error()},
		{"half a message", func(_ *frame.Writer, c halfConn) {
			_, _ = c.Write([]byte{byte(frame.Opened), 0})
			_ = c.CloseWrite()
		}, nil, io.ErrUnexpectedEOF.Error()},
		{"oversized message", func(_ *frame.Writer, c halfConn) { _, _ = c.Write([]byte{'?', 0xff, 0xff, 0xff, 0xff}) }, nil, frame.ErrTooLarge.Error()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				plexd, helper := helperEnd(t)
				done := openFramed(t.Context(), plexd, nil)
				// A message of a type this plexd does not know is skipped.
				w := frame.NewWriter(helper)
				_ = w.Write(frame.Type('?'), []byte("newer"))
				tt.answer(w, helper)

				got := <-done
				var decline *DeclineError
				switch {
				case got.err == nil:
					t.Fatal("OpenFramed returned a source")
				case errors.As(got.err, &decline) != (tt.decline != nil) || decline != nil && *decline != *tt.decline:
					t.Errorf("OpenFramed = %#v, want decline %#v", got.err, tt.decline)
				case !strings.Contains(got.err.Error(), tt.want):
					t.Errorf("OpenFramed = %v, want it to contain %q", got.err, tt.want)
				}
				// The helper sees that plexd left.
				if _, err := io.Copy(io.Discard, helper); err != nil {
					t.Errorf("the helper's read ended with %v, want EOF", err)
				}
			})
		})
	}
}

func TestOpenFramed_Approval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		plexd, helper := helperEnd(t)
		asked := 0
		done := openFramed(t.Context(), plexd, func() { asked++ })
		w := frame.NewWriter(helper)
		_ = w.Write(frame.Approval, nil)
		_ = w.Write(frame.Approval, nil)
		synctest.Wait()
		if asked != 1 {
			t.Errorf("onAwaiting ran %d times, want once", asked)
		}
		select {
		case got := <-done:
			t.Fatalf("OpenFramed returned %v before the screen opened", got.err)
		default:
		}
		_ = w.Write(frame.Opened, nil)
		got := <-done
		if got.err != nil {
			t.Fatalf("OpenFramed: %v", got.err)
		}
		helper.Close()
		_ = got.src.Close()
	})
}

// TestOpenFramed_Canceled pins that a canceled open withdraws the question
// before it returns: it waits for the helper to let go, and not for ever.
func TestOpenFramed_Canceled(t *testing.T) {
	for _, tt := range []struct {
		name   string
		answer bool          // whether the helper still says that the screen is open
		after  time.Duration // how long it takes to let go
		want   time.Duration
	}{
		{"helper stops", false, 300 * time.Millisecond, 300 * time.Millisecond},
		{"helper had opened the screen", true, 300 * time.Millisecond, 300 * time.Millisecond},
		{"helper hangs", false, time.Minute, framedStopTimeout},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				plexd, helper := helperEnd(t)
				ctx, cancel := context.WithCancel(t.Context())
				done := openFramed(ctx, plexd, nil)
				letGo := make(chan struct{})
				go func() {
					defer close(letGo)
					// EOF is the stop signal.
					_, _ = io.Copy(io.Discard, helper)
					if tt.answer {
						_ = frame.NewWriter(helper).Write(frame.Opened, nil)
					}
					time.Sleep(tt.after)
					helper.Close()
				}()
				synctest.Wait()
				start := time.Now()
				cancel()
				if got := <-done; !errors.Is(got.err, context.Canceled) {
					t.Errorf("OpenFramed = %v, %v, want context.Canceled", got.src, got.err)
				}
				if got := time.Since(start); got != tt.want {
					t.Errorf("OpenFramed returned after %v, want %v", got, tt.want)
				}
				<-letGo
			})
		})
	}
}

func TestFramedSource_Events(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		plexd, helper := helperEnd(t)
		w := frame.NewWriter(helper)
		src := openSource(t, plexd, w)
		go func() {
			_ = w.Write(frame.Frame, frame.EncodeFrame(true, time.Second, []byte("key")))
			_ = w.Write(frame.Type('?'), []byte("newer"))
			_ = w.Write(frame.Clipboard, []byte("Grüße"))
			_ = w.Write(frame.Frame, frame.EncodeFrame(false, 2*time.Second, []byte("inter")))
			_ = w.WriteJSON(frame.Ended, frame.End{Kind: frame.EndClosed, Detail: "stopped"})
			helper.Close()
		}()
		var got []Event
		for e := range src.Events() {
			got = append(got, e)
		}
		want := []Event{
			FrameEvent{KeyFrame: true, CaptureTime: time.Second, Data: []byte("key")},
			ClipboardEvent{Text: "Grüße"},
			FrameEvent{CaptureTime: 2 * time.Second, Data: []byte("inter")},
			EndedEvent{Detail: "stopped"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("events = %+v, want %+v", got, want)
		}
		if err := src.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
}

// TestFramedSource_HelperDies covers a helper that ends without a last message,
// and one that sends what is no frame.
func TestFramedSource_HelperDies(t *testing.T) {
	for name, last := range map[string][]byte{
		"between messages": nil,
		"inside a message": {byte(frame.Frame), 0, 0, 0, 20, 1},
		"empty frame":      {byte(frame.Frame), 0, 0, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				plexd, helper := helperEnd(t)
				src := openSource(t, plexd, frame.NewWriter(helper))
				go func() {
					_, _ = helper.Write(last)
					helper.Close()
				}()
				ended, ok := (<-src.Events()).(EndedEvent)
				if !ok || ended.Detail == "" {
					t.Errorf("event = %#v, want an EndedEvent with a detail", ended)
				}
				if e, open := <-src.Events(); open {
					t.Errorf("event %#v after the EndedEvent", e)
				}
				_ = src.Close()
			})
		})
	}
}

func TestFramedSource_Requests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		plexd, helper := helperEnd(t)
		src := openSource(t, plexd, frame.NewWriter(helper))
		move := InputMessage{Type: InputPointerMove, X: 0.5, Y: 1}
		go func() {
			src.Start()
			src.RequestKeyFrame()
			src.SetBitrate(1500)
			src.Input(move)
			src.SetClipboard("text")
			// Over the framing's limit, so it is dropped.
			src.SetClipboard(strings.Repeat("x", frame.MaxMessageBytes+1))
			src.Close()
			// After Close nothing happens, and nothing blocks.
			src.Start()
			src.Close()
		}()
		type message struct {
			t       frame.Type
			payload string
		}
		var got []message
		for {
			typ, payload, err := frame.Read(helper)
			if err != nil {
				if err != io.EOF {
					t.Errorf("Read: %v, want the half-close", err)
				}
				break
			}
			got = append(got, message{typ, string(payload)})
		}
		want := []message{
			{frame.Start, ""},
			{frame.KeyFrame, ""},
			{frame.Bitrate, "\x00\x00\x05\xdc"},
			{frame.Input, `{"type":"pointer_move","x":0.5,"y":1}`},
			{frame.Clipboard, "text"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("the helper read %q, want %q", got, want)
		}
		helper.Close()
	})
}

// TestFramedSource_Close pins that Close neither waits for a receiver of the
// events nor for a helper that hangs.
func TestFramedSource_Close(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		plexd, helper := helperEnd(t)
		w := frame.NewWriter(helper)
		src := openSource(t, plexd, w)
		// Nobody receives these.
		sent := make(chan struct{})
		go func() {
			defer close(sent)
			for w.Write(frame.Clipboard, []byte("text")) == nil {
				time.Sleep(10 * time.Millisecond)
			}
		}()
		synctest.Wait()
		start := time.Now()
		if err := src.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if got := time.Since(start); got != framedStopTimeout {
			t.Errorf("Close returned after %v, want %v", got, framedStopTimeout)
		}
		for e := range src.Events() {
			t.Errorf("event %#v after Close", e)
		}
		<-sent
	})
}
