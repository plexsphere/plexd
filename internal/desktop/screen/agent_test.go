package screen

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/frame"
)

// fakeBackend is a small screen that writes down what is done with it.
type fakeBackend struct {
	// ask answers Ask, and open and notice are what Open and ShowNotice return.
	ask    func(ctx context.Context, shown func()) (bool, error)
	open   func(ctx context.Context) error
	notice error

	changed chan struct{}
	copied  chan string
	done    chan struct{}
	err     error
	closed  chan struct{}
	// hangs names the calls that return only once the screen is closed, and
	// hangsClosed lets even Close wait until it is closed itself.
	hangs       string
	hangsClosed chan struct{}

	mu      sync.Mutex
	calls   []string
	grabs   int
	grabErr error
	picture *Image
	once    sync.Once
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		changed: make(chan struct{}, 1),
		copied:  make(chan string),
		done:    make(chan struct{}),
		closed:  make(chan struct{}),
		picture: solid(32, 24, [3]byte{60, 120, 180}),
	}
}

func (b *fakeBackend) record(format string, args ...any) {
	call := fmt.Sprintf(format, args...)
	b.mu.Lock()
	b.calls = append(b.calls, call)
	hangs := b.hangs != "" && strings.HasPrefix(call, b.hangs)
	b.mu.Unlock()
	if hangs {
		<-b.closed
	}
}

// hang makes every call that begins with prefix hang from now on.
func (b *fakeBackend) hang(prefix string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.hangs = prefix
}

// take returns what was done since the last take, without the captures.
func (b *fakeBackend) take() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	calls := slices.DeleteFunc(b.calls, func(s string) bool { return s == "grab" || strings.HasPrefix(s, "interval") })
	b.calls = nil
	return calls
}

func (b *fakeBackend) grabbed() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.grabs
}

// change puts another picture on the screen.
func (b *fakeBackend) change(rgb [3]byte) {
	b.mu.Lock()
	b.picture = solid(b.picture.Width, b.picture.Height, rgb)
	b.mu.Unlock()
	select {
	case b.changed <- struct{}{}:
	default:
	}
}

// end ends the screen on its own.
func (b *fakeBackend) end(err error) {
	b.err = err
	close(b.done)
}

func (b *fakeBackend) Ask(ctx context.Context, shown func()) (bool, error) {
	b.record("ask")
	if b.ask == nil {
		return false, ErrCannotAsk
	}
	return b.ask(ctx, shown)
}

func (b *fakeBackend) Open(ctx context.Context) error {
	b.record("open")
	if b.open == nil {
		return nil
	}
	return b.open(ctx)
}

func (b *fakeBackend) ShowNotice() error        { b.record("notice"); return b.notice }
func (b *fakeBackend) Changed() <-chan struct{} { return b.changed }

func (b *fakeBackend) Grab(img *Image) error {
	b.record("grab")
	b.mu.Lock()
	defer b.mu.Unlock()
	b.grabs++
	img.Resize(b.picture.Width, b.picture.Height)
	copy(img.Pix, b.picture.Pix)
	return b.grabErr
}

func (b *fakeBackend) SetInterval(d time.Duration) { b.record("interval %v", d) }
func (b *fakeBackend) Copied() <-chan string       { return b.copied }
func (b *fakeBackend) SetClipboard(text string) error {
	b.record("clipboard %s", text)
	return nil
}
func (b *fakeBackend) Key(key uint16, pressed bool) error {
	b.record("key %d %v", key, pressed)
	return nil
}
func (b *fakeBackend) PointerMove(x, y float64) error { b.record("move %g %g", x, y); return nil }
func (b *fakeBackend) PointerButton(button int, pressed bool) error {
	b.record("button %d %v", button, pressed)
	return nil
}
func (b *fakeBackend) Wheel(dx, dy int) error { b.record("wheel %d %d", dx, dy); return nil }
func (b *fakeBackend) Done() <-chan struct{}  { return b.done }
func (b *fakeBackend) Err() error             { return b.err }

func (b *fakeBackend) Close() error {
	b.once.Do(func() {
		b.mu.Lock()
		b.calls = append(b.calls, "close")
		b.mu.Unlock()
		if b.hangsClosed != nil {
			<-b.hangsClosed
		}
		close(b.closed)
	})
	return nil
}

// duplex is one end of a connection whose directions close by themselves.
type duplex struct {
	*io.PipeReader
	*io.PipeWriter
}

func (d duplex) Close() error {
	_ = d.PipeWriter.Close()
	return d.PipeReader.Close()
}

// received is a message of the agent.
type received struct {
	frame.Type
	payload []byte
}

// helper is the other side of an agent under test. It lives in a synctest
// bubble: after settle, everything that happens without more time has happened.
type helper struct {
	t       *testing.T
	conn    duplex
	out     *frame.Writer
	backend *fakeBackend
	agent   *agent
	log     *strings.Builder

	mu       sync.Mutex
	messages []received
	readErr  error
	// stalled holds the reader back while it is locked.
	stalled chan struct{}

	result chan error
	cancel context.CancelFunc
}

type options struct {
	setup frame.SetupMessage
	open  Opener
	cpu   func() (time.Duration, error)
}

// startAgent runs an agent on backend and sends it the setup.
func startAgent(t *testing.T, backend *fakeBackend, opts options) *helper {
	t.Helper()
	agentReads, helperWrites := io.Pipe()
	helperReads, agentWrites := io.Pipe()
	h := &helper{
		t:       t,
		conn:    duplex{helperReads, helperWrites},
		backend: backend,
		log:     &strings.Builder{},
		stalled: make(chan struct{}, 1),
		result:  make(chan error, 1),
	}
	h.out = frame.NewWriter(h.conn)
	if opts.open == nil {
		opts.open = func(context.Context, frame.SetupMessage) (Backend, error) { return backend, nil }
	}
	logger := slog.New(slog.NewTextHandler(h.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	a := newAgent(duplex{agentReads, agentWrites}, opts.open, logger)
	h.agent = a
	if opts.cpu == nil {
		opts.cpu = func() (time.Duration, error) { return 0, nil }
	}
	a.cpu = opts.cpu
	epoch := time.Now()
	a.captureTime = func() time.Duration { return time.Since(epoch) }

	ctx, cancel := context.WithCancel(t.Context())
	h.cancel = cancel
	go func() { h.result <- a.run(ctx) }()
	go func() {
		for {
			h.stalled <- struct{}{}
			<-h.stalled
			typ, payload, err := frame.Read(h.conn)
			h.mu.Lock()
			if err != nil {
				h.readErr = err
				h.mu.Unlock()
				return
			}
			h.messages = append(h.messages, received{typ, payload})
			h.mu.Unlock()
		}
	}()
	h.sendJSON(frame.Setup, opts.setup)
	return h
}

func (h *helper) send(t frame.Type, payload []byte) {
	h.t.Helper()
	if err := h.out.Write(t, payload); err != nil {
		h.t.Fatalf("send %q: %v", byte(t), err)
	}
}

func (h *helper) sendJSON(t frame.Type, v any) {
	h.t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		h.t.Fatal(err)
	}
	h.send(t, data)
}

func (h *helper) input(msgs ...desktop.InputMessage) {
	h.t.Helper()
	for _, msg := range msgs {
		h.send(frame.Input, msg.Encode())
	}
}

// settle waits until the agent has done what it can do now.
func (h *helper) settle() { synctest.Wait() }

// take returns the messages that arrived since the last take.
func (h *helper) take() []received {
	h.mu.Lock()
	defer h.mu.Unlock()
	messages := h.messages
	h.messages = nil
	return messages
}

// expect settles and fails t unless the messages since the last take have the
// types of want, in order. It returns them.
func (h *helper) expect(want string) []received {
	h.t.Helper()
	h.settle()
	got := h.take()
	types := make([]byte, 0, len(got))
	for _, msg := range got {
		types = append(types, byte(msg.Type))
	}
	if string(types) != want {
		h.t.Fatalf("the agent sent %q, want %q", types, want)
	}
	return got
}

// wait returns what Run returned and fails t when that takes longer than limit.
func (h *helper) wait(limit time.Duration) error {
	h.t.Helper()
	started := time.Now()
	err := <-h.result
	if took := time.Since(started); took > limit {
		h.t.Errorf("the agent took %v to end, want at most %v", took, limit)
	}
	h.settle()
	return err
}

// stop closes the helper's side for writing, as plexd does to stop a stream,
// and expects an orderly end.
func (h *helper) stop() {
	h.t.Helper()
	if err := h.conn.PipeWriter.Close(); err != nil {
		h.t.Fatal(err)
	}
	if err := h.wait(0); err != nil {
		h.t.Errorf("Run = %v, want nil", err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !errors.Is(h.readErr, io.EOF) {
		h.t.Errorf("the connection ended with %v, want io.EOF", h.readErr)
	}
}

// stream starts a stream on backend and swallows the first frame.
func (h *helper) stream() {
	h.t.Helper()
	h.send(frame.Start, nil)
	h.expect("OF")
	h.backend.take()
}

// encoding returns the encoding of the agent, nil while it encodes nothing.
func (h *helper) encoding() *encoding {
	h.agent.mu.Lock()
	defer h.agent.mu.Unlock()
	return h.agent.encoding
}

// frameOf takes a frame message apart.
func frameOf(t *testing.T, msg received) (keyFrame bool, captured time.Duration, data []byte) {
	t.Helper()
	keyFrame, captured, data, err := frame.DecodeFrame(msg.payload)
	if err != nil {
		t.Fatal(err)
	}
	return keyFrame, captured, data
}

func endMessage(t *testing.T, msg received) frame.End {
	t.Helper()
	var end frame.End
	if err := json.Unmarshal(msg.payload, &end); err != nil {
		t.Fatal(err)
	}
	return end
}

func TestAgent_Order(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		backend := newFakeBackend()
		answer := make(chan bool)
		backend.ask = func(ctx context.Context, shown func()) (bool, error) {
			shown()
			shown()
			return <-answer, nil
		}
		h := startAgent(t, backend, options{setup: frame.SetupMessage{ApprovalRequired: true}})
		h.expect("A")

		// Nothing is read from the screen before the person allowed it, even when
		// plexd asks to start.
		h.send(frame.Start, nil)
		h.send(frame.KeyFrame, nil)
		backend.change([3]byte{1, 2, 3})
		time.Sleep(10 * time.Second)
		h.expect("")
		if got, want := backend.take(), []string{"ask"}; !slices.Equal(got, want) || backend.grabbed() != 0 {
			t.Errorf("before the answer the agent did %q with %d captures, want %q and none", got, backend.grabbed(), want)
		}

		answer <- true
		msgs := h.expect("YOF")
		if keyFrame, _, _ := frameOf(t, msgs[2]); !keyFrame {
			t.Error("the first frame is no key frame")
		}
		if got, want := backend.take(), []string{"open", "notice"}; !slices.Equal(got, want) {
			t.Errorf("after the answer the agent did %q, want %q", got, want)
		}
		h.stop()
		if got, want := backend.take(), []string{"close"}; !slices.Equal(got, want) {
			t.Errorf("at the end the agent did %q, want %q", got, want)
		}
	})
}

func TestAgent_WaitsForTheViewer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		backend := newFakeBackend()
		h := startAgent(t, backend, options{})
		backend.change([3]byte{1, 2, 3})
		backend.copied <- "copied before the viewer came"
		h.input(key("KeyA", true))
		h.send(frame.Clipboard, []byte("sent before the viewer came"))
		time.Sleep(time.Minute)
		h.expect("O")
		if got, want := backend.take(), []string{"open"}; !slices.Equal(got, want) || backend.grabbed() != 0 {
			t.Errorf("without a viewer the agent did %q with %d captures, want %q and none", got, backend.grabbed(), want)
		}
		h.send(frame.Start, nil)
		h.expect("F")
		if got, want := backend.take(), []string{"notice"}; !slices.Equal(got, want) {
			t.Errorf("at the start the agent did %q, want %q", got, want)
		}
		h.stop()
	})
}

func TestAgent_FramesFollowChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		backend := newFakeBackend()
		h := startAgent(t, backend, options{})
		d := newDecoder(t)
		h.send(frame.Start, nil)
		keyFrame, first, data := frameOf(t, h.expect("OF")[1])
		if !keyFrame {
			t.Error("the first frame is no key frame")
		}
		checkColour(t, d.decode(data), 16, 12, [3]byte{60, 120, 180})

		time.Sleep(5 * time.Second)
		h.expect("")
		if got := backend.grabbed(); got != 1 {
			t.Errorf("a still screen was captured %d times, want once", got)
		}

		backend.change([3]byte{200, 40, 40})
		keyFrame, second, data := frameOf(t, h.expect("F")[0])
		if keyFrame {
			t.Error("a change made a key frame")
		}
		if second-first != 5*time.Second {
			t.Errorf("the frames are %v apart, want the 5s between their captures", second-first)
		}
		checkColour(t, d.decode(data), 16, 12, [3]byte{200, 40, 40})

		// What changes while the interval passes comes in one frame.
		time.Sleep(time.Second)
		for i := range 3 {
			backend.change([3]byte{200, 40, 40 + byte(i)})
			time.Sleep(time.Millisecond)
			h.settle()
		}
		time.Sleep(time.Second)
		h.expect("FF")

		// A key frame on request shows the picture as it is, and comes without a
		// change.
		time.Sleep(time.Second)
		h.send(frame.KeyFrame, nil)
		keyFrame, _, data = frameOf(t, h.expect("F")[0])
		if !keyFrame {
			t.Error("the frame that was asked for is no key frame")
		}
		checkColour(t, newDecoder(t).decode(data), 16, 12, [3]byte{200, 40, 42})

		time.Sleep(5 * time.Second)
		h.expect("")
		h.stop()
	})
}

func TestAgent_Pace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		backend := newFakeBackend()
		var mu sync.Mutex
		var used, perFrame time.Duration
		h := startAgent(t, backend, options{cpu: func() (time.Duration, error) {
			mu.Lock()
			defer mu.Unlock()
			return used, nil
		}})
		h.stream()

		// play changes the screen every millisecond for d and returns the times
		// between the frames.
		play := func(d time.Duration) (gaps []time.Duration) {
			last := time.Duration(-1)
			for range d / time.Millisecond {
				backend.change([3]byte{byte(time.Now().UnixMilli()), 0, 0})
				time.Sleep(time.Millisecond)
				h.settle()
				for _, msg := range h.take() {
					_, captured, _ := frameOf(t, msg)
					if last >= 0 {
						gaps = append(gaps, captured-last)
					}
					last = captured
					mu.Lock()
					used += perFrame
					mu.Unlock()
				}
			}
			return gaps
		}

		for _, gap := range play(time.Second) {
			if gap != minInterval {
				t.Fatalf("two frames of a moving screen are %v apart, want %v", gap, minInterval)
			}
		}
		mu.Lock()
		perFrame = 60 * time.Millisecond
		mu.Unlock()
		gaps := play(6 * time.Second)
		settled := gaps[len(gaps)-1]
		if cores := float64(perFrame) / float64(settled); cores > maxCores || cores < minCores {
			t.Errorf("with %v of work per frame the frames end up %v apart", perFrame, settled)
		}
		told := ""
		backend.mu.Lock()
		for _, call := range backend.calls {
			if strings.HasPrefix(call, "interval") {
				told = call
			}
		}
		backend.mu.Unlock()
		if want := fmt.Sprintf("interval %v", settled); told != want {
			t.Errorf("the screen was told %q last, want %q", told, want)
		}
		h.stop()
	})
}

// A helper that takes no frame holds the capture back, and the input goes on.
func TestAgent_SlowHelper(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		backend := newFakeBackend()
		h := startAgent(t, backend, options{})
		h.stream()
		h.stalled <- struct{}{}
		grabbed := backend.grabbed()
		for i := range 100 {
			backend.change([3]byte{byte(i), 0, 0})
			time.Sleep(50 * time.Millisecond)
		}
		// The reader had begun to wait for one more message when it was stalled.
		if got := backend.grabbed() - grabbed; got > 2 {
			t.Errorf("%d pictures were captured while the helper took none", got)
		}
		backend.take()
		h.input(key("KeyA", true))
		h.settle()
		if got, want := backend.take(), []string{"key 30 true"}; !slices.Equal(got, want) {
			t.Errorf("the screen got %q, want %q", got, want)
		}
		<-h.stalled
		backend.change([3]byte{0, 250, 0})
		h.settle()
		time.Sleep(time.Second)
		h.settle()
		msgs := h.take()
		if len(msgs) == 0 || backend.grabbed() <= grabbed+2 {
			t.Errorf("the stream did not go on: %d messages, %d captures", len(msgs), backend.grabbed()-grabbed)
		}
		h.stop()
	})
}

func TestAgent_ReleasesInput(t *testing.T) {
	held := []string{"button 0 false", "key 42 false", "close"}
	for _, tt := range []struct {
		name string
		end  func(*helper)
		// sent are the messages the agent ends with, and failed says that Run
		// returns an error.
		sent   string
		failed bool
	}{
		{name: "the helper half-closes", end: func(h *helper) { _ = h.conn.PipeWriter.Close() }},
		{name: "the helper is gone", end: func(h *helper) { _ = h.conn.Close() }},
		{name: "the process is told to end", end: func(h *helper) { h.cancel() }},
		{name: "the screen ends", end: func(h *helper) { h.backend.end(errors.New("gone")) }, sent: "E"},
		{name: "the capture fails", end: func(h *helper) {
			h.backend.mu.Lock()
			h.backend.grabErr = errors.New("gone")
			h.backend.mu.Unlock()
			h.backend.change([3]byte{})
		}, sent: "E"},
		{name: "a message is over its limit", failed: true, end: func(h *helper) {
			go func() { _, _ = h.conn.Write([]byte{'I', 0xff, 0, 0, 0}) }()
		}},
		{name: "a message is cut off", failed: true, end: func(h *helper) {
			go func() {
				_, _ = h.conn.Write([]byte{'I', 0, 0, 0, 9, '{'})
				_ = h.conn.PipeWriter.Close()
			}()
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				backend := newFakeBackend()
				h := startAgent(t, backend, options{})
				h.stream()
				h.input(key("ShiftLeft", true), button(0, true), key("KeyA", true), key("KeyA", false))
				h.settle()
				if got, want := backend.take(), []string{"key 42 true", "button 0 true", "key 30 true", "key 30 false"}; !slices.Equal(got, want) {
					t.Fatalf("the screen got %q, want %q", got, want)
				}
				tt.end(h)
				if err := h.wait(time.Second); (err != nil) != tt.failed {
					t.Errorf("Run = %v, want an error: %v", err, tt.failed)
				}
				if got := backend.take(); !slices.Equal(got, held) {
					t.Errorf("at the end the screen got %q, want %q", got, held)
				}
				h.expect(tt.sent)
				_ = h.conn.Close()
			})
		})
	}
}

// A pause ends the part of the viewer and keeps the screen: the encoder stops,
// the viewer's keys and buttons are released, and nothing is read from the
// screen or sent until the next start, which begins with a key frame and lets
// the next viewer press keys again.
func TestStream_Pause(t *testing.T) {
	// lastInterval returns the interval the screen was told last.
	lastInterval := func(b *fakeBackend) string {
		b.mu.Lock()
		defer b.mu.Unlock()
		told := ""
		for _, call := range b.calls {
			if strings.HasPrefix(call, "interval") {
				told = call
			}
		}
		return told
	}

	t.Run("a pause and a later start", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			backend := newFakeBackend()
			h := startAgent(t, backend, options{})
			h.stream()
			h.input(key("ShiftLeft", true), button(0, true))
			h.settle()
			if got, want := backend.take(), []string{"key 42 true", "button 0 true"}; !slices.Equal(got, want) {
				t.Fatalf("the screen got %q, want %q", got, want)
			}
			first := h.encoding()

			h.send(frame.Pause, nil)
			h.settle()
			if got, want := lastInterval(backend), fmt.Sprintf("interval %v", maxInterval); got != want {
				t.Errorf("while paused the screen was told %q last, want %q", got, want)
			}
			if got, want := backend.take(), []string{"button 0 false", "key 42 false"}; !slices.Equal(got, want) {
				t.Errorf("at the pause the screen got %q, want %q", got, want)
			}
			if h.encoding() != nil || !closesWithin(first.done, 0) {
				t.Error("the encoder did not stop at the pause")
			}

			// Nothing of the screen leaves and nothing of the viewer arrives
			// while it is paused, whatever happens on the screen.
			grabbed := backend.grabbed()
			for i := range 5 {
				backend.change([3]byte{byte(i), 200, 0})
				backend.copied <- fmt.Sprintf("copied while paused %d", i)
				h.input(key("KeyA", true), button(2, true))
				h.send(frame.Clipboard, []byte("sent while paused"))
				h.send(frame.KeyFrame, nil)
				time.Sleep(time.Second)
			}
			h.expect("")
			if got := backend.take(); len(got) != 0 || backend.grabbed() != grabbed {
				t.Errorf("while paused the screen got %q and was captured %d times, want nothing", got, backend.grabbed()-grabbed)
			}

			h.send(frame.Bitrate, frame.EncodeBitrate(900))
			h.send(frame.Start, nil)
			keyFrame, _, data := frameOf(t, h.expect("F")[0])
			if !keyFrame {
				t.Error("the first frame after the start is no key frame")
			}
			// A decoder that saw nothing before reads it.
			checkColour(t, newDecoder(t).decode(data), 16, 12, [3]byte{4, 200, 0})
			if got, want := lastInterval(backend), fmt.Sprintf("interval %v", minInterval); got != want {
				t.Errorf("after the start the screen was told %q last, want %q", got, want)
			}
			if got, want := backend.take(), []string{"notice"}; !slices.Equal(got, want) {
				t.Errorf("at the start the screen got %q, want %q", got, want)
			}
			if second := h.encoding(); second == nil || second == first {
				t.Error("the start did not start another encoder")
			}

			h.input(key("ShiftLeft", true), button(0, true))
			h.settle()
			if got, want := backend.take(), []string{"key 42 true", "button 0 true"}; !slices.Equal(got, want) {
				t.Errorf("after the start the screen got %q, want %q", got, want)
			}
			time.Sleep(time.Second)
			backend.change([3]byte{9, 9, 9})
			if keyFrame, _, _ := frameOf(t, h.expect("F")[0]); keyFrame {
				t.Error("a change after the start made a key frame")
			}
			h.stop()
			if got, want := backend.take(), []string{"button 0 false", "key 42 false", "close"}; !slices.Equal(got, want) {
				t.Errorf("at the end the screen got %q, want %q", got, want)
			}
		})
	})

	// A keeper that hands the desktop to a later attach sends Pause, Bitrate
	// and Start back to back. A screen that hangs in an input keeps the loop
	// away until all of them arrived, so they come in one take.
	t.Run("a takeover, the pause and the start in one take", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			backend := newFakeBackend()
			h := startAgent(t, backend, options{})
			h.stream()
			h.input(key("ShiftLeft", true))
			h.settle()
			backend.take()
			first := h.encoding()

			backend.hang("move")
			h.input(desktop.InputMessage{Type: desktop.InputPointerMove, X: 0.5, Y: 0.5})
			h.settle()
			// The first viewer's, queued behind the move.
			h.input(key("KeyA", true))
			h.send(frame.Pause, nil)
			h.send(frame.Bitrate, frame.EncodeBitrate(900))
			h.send(frame.Start, nil)
			// The second viewer's.
			h.input(key("KeyB", true))
			h.settle()
			if got, want := backend.take(), []string{"move 0.5 0.5"}; !slices.Equal(got, want) {
				t.Fatalf("while the move hangs the screen got %q, want %q", got, want)
			}

			close(backend.closed)
			h.settle()
			// The screen answers again, and its Close has a channel to close.
			backend.hang("")
			backend.closed = make(chan struct{})
			msgs := h.expect("F")
			if keyFrame, _, _ := frameOf(t, msgs[0]); !keyFrame {
				t.Error("the first frame of the later attach is no key frame")
			}
			if got, want := backend.take(), []string{"key 42 false", "notice", "key 48 true"}; !slices.Equal(got, want) {
				t.Errorf("at the takeover the screen got %q, want %q", got, want)
			}
			if second := h.encoding(); second == nil || second == first || !closesWithin(first.done, 0) {
				t.Error("the takeover did not replace the encoder")
			}
			h.stop()
			if got, want := backend.take(), []string{"key 48 false", "close"}; !slices.Equal(got, want) {
				t.Errorf("at the end the screen got %q, want %q", got, want)
			}
		})
	})

	t.Run("a pause before the first start", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			backend := newFakeBackend()
			h := startAgent(t, backend, options{})
			h.expect("O")
			h.send(frame.Pause, nil)
			h.settle()
			if got, want := backend.take(), []string{"open"}; !slices.Equal(got, want) {
				t.Errorf("the screen got %q, want %q", got, want)
			}
			h.send(frame.Start, nil)
			if keyFrame, _, _ := frameOf(t, h.expect("F")[0]); !keyFrame {
				t.Error("the first frame is no key frame")
			}
			h.input(key("KeyA", true))
			h.settle()
			if got, want := backend.take(), []string{"notice", "key 30 true"}; !slices.Equal(got, want) {
				t.Errorf("the screen got %q, want %q", got, want)
			}
			h.stop()
		})
	})

	t.Run("the end while paused", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			backend := newFakeBackend()
			h := startAgent(t, backend, options{})
			h.stream()
			h.input(key("ShiftLeft", true))
			h.settle()
			backend.take()
			h.send(frame.Pause, nil)
			h.settle()
			if got, want := backend.take(), []string{"key 42 false"}; !slices.Equal(got, want) {
				t.Errorf("at the pause the screen got %q, want %q", got, want)
			}
			h.stop()
			if got, want := backend.take(), []string{"close"}; !slices.Equal(got, want) {
				t.Errorf("at the end the screen got %q, want %q", got, want)
			}
			h.expect("")
		})
	})

	// A viewer often leaves while a picture is in the encoder. The pause waits
	// for its frame, which leaves before the pause is done, and none follows.
	// The next start captures again and begins with a key frame, although the
	// stream had a picture in the encoder when it was paused.
	t.Run("a frame on its way at the pause", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			backend := newFakeBackend()
			h := startAgent(t, backend, options{})
			h.stream()
			h.input(key("ShiftLeft", true))
			// The reader takes one more frame, and the next one waits.
			h.stalled <- struct{}{}
			backend.change([3]byte{1, 1, 1})
			time.Sleep(time.Second)
			backend.change([3]byte{2, 2, 2})
			time.Sleep(time.Second)
			h.expect("F")
			backend.take()
			first := h.encoding()

			h.send(frame.Pause, nil)
			time.Sleep(pauseStep / 2)
			h.settle()
			if got := backend.take(); len(got) != 0 || h.encoding() != first || closesWithin(first.done, 0) {
				t.Fatalf("the pause went on while the frame was on its way: the screen got %q", got)
			}
			<-h.stalled
			h.expect("F")
			if got, want := lastInterval(backend), fmt.Sprintf("interval %v", maxInterval); got != want {
				t.Errorf("while paused the screen was told %q last, want %q", got, want)
			}
			if got, want := backend.take(), []string{"key 42 false"}; !slices.Equal(got, want) {
				t.Errorf("at the pause the screen got %q, want %q", got, want)
			}
			if h.encoding() != nil || !closesWithin(first.done, 0) {
				t.Error("the encoder did not stop at the pause")
			}

			grabbed := backend.grabbed()
			for i := range 3 {
				backend.change([3]byte{byte(i), 0, 200})
				time.Sleep(time.Second)
			}
			h.expect("")
			if got := backend.grabbed(); got != grabbed {
				t.Errorf("while paused the screen was captured %d times, want none", got-grabbed)
			}

			h.send(frame.Start, nil)
			keyFrame, _, data := frameOf(t, h.expect("F")[0])
			if !keyFrame {
				t.Error("the first frame after the start is no key frame")
			}
			checkColour(t, newDecoder(t).decode(data), 16, 12, [3]byte{2, 0, 200})
			if got, want := backend.take(), []string{"notice"}; !slices.Equal(got, want) {
				t.Errorf("at the start the screen got %q, want %q", got, want)
			}
			h.stop()
			if got, want := backend.take(), []string{"close"}; !slices.Equal(got, want) {
				t.Errorf("at the end the screen got %q, want %q", got, want)
			}
		})
	})

	// The pause waits for the frame on its way, so that none follows it. A
	// helper that does not take it within pauseStep takes nothing any more.
	t.Run("a frame that does not leave", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			backend := newFakeBackend()
			h := startAgent(t, backend, options{})
			h.stream()
			h.input(key("ShiftLeft", true))
			// The reader takes one more frame, and the next one hangs.
			h.stalled <- struct{}{}
			backend.change([3]byte{1, 1, 1})
			time.Sleep(time.Second)
			backend.change([3]byte{2, 2, 2})
			time.Sleep(time.Second)
			h.settle()
			backend.take()

			h.send(frame.Pause, nil)
			if err := h.wait(pauseStep + endBudget); !errors.Is(err, errHelperTakesNothing) {
				t.Errorf("Run = %v, want %v", err, errHelperTakesNothing)
			}
			if got, want := backend.take(), []string{"key 42 false", "close"}; !slices.Equal(got, want) {
				t.Errorf("at the end the screen got %q, want %q", got, want)
			}
			<-h.stalled
			_ = h.conn.Close()
		})
	})
}

// A pause drops what the viewer sent and the screen did not take yet, and what
// the viewer sends before the next start. That start and the pause come in one
// take when they arrive together, and neither cancels the other.
func TestInbox_Pause(t *testing.T) {
	press := viewerEvent{input: key("KeyA", true)}
	text := viewerEvent{isClipboard: true, text: "text"}
	later := viewerEvent{input: key("KeyB", true)}
	check := func(t *testing.T, b *inbox, want requests) {
		t.Helper()
		select {
		case <-b.ready:
		default:
			t.Error("the loop was not woken up")
		}
		if got := b.take(); !reflect.DeepEqual(got, want) {
			t.Errorf("the loop takes %+v, want %+v", got, want)
		}
	}
	queue := func(t *testing.T, b *inbox, events ...viewerEvent) {
		t.Helper()
		for _, ev := range events {
			if err := b.event(ev); err != nil {
				t.Fatal(err)
			}
		}
	}

	t.Run("drops what is queued", func(t *testing.T) {
		b := newInbox()
		b.start()
		b.put(func(r *requests) { r.keyFrame, r.kbps = true, 500 })
		queue(t, b, press, text)
		b.pause()
		check(t, b, requests{pause: true})
	})

	t.Run("drops what comes before the next start", func(t *testing.T) {
		b := newInbox()
		b.start()
		check(t, b, requests{start: true})
		b.pause()
		queue(t, b, press, text)
		check(t, b, requests{pause: true})
		queue(t, b, press)
		b.put(func(r *requests) { r.keyFrame = true })
		check(t, b, requests{keyFrame: true})
	})

	t.Run("a later start clears it", func(t *testing.T) {
		b := newInbox()
		b.start()
		b.take()
		b.pause()
		check(t, b, requests{pause: true})
		b.start()
		queue(t, b, press, text)
		check(t, b, requests{start: true, events: []viewerEvent{press, text}})
	})

	t.Run("the pause and the start in one take", func(t *testing.T) {
		b := newInbox()
		b.start()
		b.take()
		queue(t, b, press)
		b.pause()
		b.put(func(r *requests) { r.kbps = 900 })
		queue(t, b, press)
		b.start()
		queue(t, b, later)
		check(t, b, requests{pause: true, start: true, kbps: 900, events: []viewerEvent{later}})
	})
}

// The write of a frame may fail before the read sees that the helper is gone.
// That is a stop like any other, and a helper that stays and reads nothing is
// not.
func TestAgent_HelperStopsReading(t *testing.T) {
	for _, gone := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			backend := newFakeBackend()
			h := startAgent(t, backend, options{})
			h.stream()
			h.input(key("KeyA", true))
			h.settle()
			_ = h.conn.PipeReader.Close()
			backend.change([3]byte{1, 2, 3})
			if gone {
				time.Sleep(100 * time.Millisecond)
				_ = h.conn.PipeWriter.Close()
			}
			if err := h.wait(time.Second); (err == nil) != gone {
				t.Errorf("the helper is gone: %v, and Run = %v", gone, err)
			}
			if got, want := backend.take(), []string{"key 30 true", "key 30 false", "close"}; !slices.Equal(got, want) {
				t.Errorf("the screen got %q, want %q", got, want)
			}
			_ = h.conn.Close()
		})
	}
}

// endBudget is how long the end of an agent may take, from the moment it was
// told to stop or its screen ended to the return of Run. The helper kills an
// agent 1.5 s after it told it to stop (agentStopGrace in internal/tunnel), and
// the process needs the rest to exit.
const endBudget = 1200 * time.Millisecond

// Every step of the end takes as long as the agent lets it, and all of them fit
// in endBudget: the loop hangs in a press, the release of the held keys hangs,
// Close hangs, and the helper takes no last message. Input that piles up behind
// the press ends the stream, which is an end with a last message.
func TestAgent_EndFitsTheBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		backend := newFakeBackend()
		backend.hangsClosed = make(chan struct{})
		h := startAgent(t, backend, options{})
		h.stream()
		h.input(key("ShiftLeft", true))
		h.settle()
		// The reader takes one more message, this frame, and then none.
		h.stalled <- struct{}{}
		backend.change([3]byte{9, 9, 9})
		time.Sleep(time.Second)
		h.settle()
		backend.take()
		backend.hang("key")
		h.input(key("KeyA", true))
		h.settle()
		for i := range maxQueued + 1 {
			h.input(key("KeyB", i%2 == 0))
		}
		err := h.wait(endBudget)
		if err == nil || !strings.Contains(err.Error(), "the helper does not take the last message") {
			t.Errorf("Run = %v, want the last message to have been given its time", err)
		}
		if got, want := backend.take(), []string{"key 30 true", "key 30 false", "close"}; !slices.Equal(got, want) {
			t.Errorf("the screen got %q, want %q", got, want)
		}
		for _, line := range []string{"the screen hangs", "the screen did not take the release", "the screen was not let go in time"} {
			if !strings.Contains(h.log.String(), line) {
				t.Errorf("the log lacks %q:\n%s", line, h.log)
			}
		}
		close(backend.hangsClosed)
		<-h.stalled
		_ = h.conn.Close()
	})
}

// A step of the end waits no longer than the budget lasts, and a step whose
// channel is closed already succeeds also once the budget is spent.
func TestAgent_StepKeepsToTheBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &agent{exitBy: time.Now().Add(100 * time.Millisecond)}
		began := time.Now()
		if a.step(make(chan struct{}), time.Second) {
			t.Error("a step on a channel nobody closes succeeded")
		}
		if took := time.Since(began); took != 100*time.Millisecond {
			t.Errorf("the step took %v, want the 100ms left of the budget", took)
		}
		closed := make(chan struct{})
		close(closed)
		// A timer that is due and a closed channel would be a draw for select.
		for range 100 {
			if !a.step(closed, time.Second) {
				t.Fatal("a step on a closed channel failed after the budget was spent")
			}
		}
	})
}

// A screen that does not return from a call holds up neither the release nor
// the end of the process.
func TestAgent_HangingScreen(t *testing.T) {
	for _, tt := range []struct {
		name  string
		hangs string
		poke  func(*helper)
		want  []string
	}{
		{
			name:  "in a capture",
			hangs: "grab",
			poke:  func(h *helper) { h.backend.change([3]byte{9, 9, 9}) },
			want:  []string{"key 42 false", "close"},
		},
		{
			name:  "in a press",
			hangs: "key 30 true",
			poke:  func(h *helper) { h.input(key("KeyA", true)) },
			want:  []string{"key 30 true", "key 30 false", "key 42 false", "close"},
		},
		{
			name:  "in a release",
			hangs: "key 42 false",
			poke:  func(h *helper) { h.input(key("ShiftLeft", false)) },
			want:  []string{"key 42 false", "key 42 false", "close"},
		},
	} {
		for _, closeHangs := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, close hangs %v", tt.name, closeHangs), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					backend := newFakeBackend()
					if closeHangs {
						backend.hangsClosed = make(chan struct{})
					}
					h := startAgent(t, backend, options{})
					h.stream()
					h.input(key("ShiftLeft", true))
					h.settle()
					backend.take()
					backend.hang(tt.hangs)
					time.Sleep(time.Second)
					tt.poke(h)
					h.settle()

					_ = h.conn.PipeWriter.Close()
					if err := h.wait(endBudget); err != nil {
						t.Errorf("Run = %v, want nil", err)
					}
					if got := backend.take(); !slices.Equal(got, tt.want) {
						t.Errorf("the screen got %q, want %q", got, tt.want)
					}
					if closeHangs {
						close(backend.hangsClosed)
					}
					_ = h.conn.Close()
				})
			})
		}
	}
}

// A screen that takes no input any more ends the stream instead of letting the
// input grow without a bound.
func TestAgent_InputPilesUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		backend := newFakeBackend()
		h := startAgent(t, backend, options{})
		h.stream()
		backend.hang("move")
		h.input(desktop.InputMessage{Type: desktop.InputPointerMove, X: 1})
		h.settle()
		for i := range maxQueued + 1 {
			h.input(key("KeyA", i%2 == 0))
		}
		if err := h.wait(endBudget); err != nil {
			t.Errorf("Run = %v, want nil", err)
		}
		end := endMessage(t, h.expect("E")[0])
		if end.Kind != frame.EndClosed || !strings.Contains(end.Detail, "does not take the input") {
			t.Errorf("the last message is %+v", end)
		}
		_ = h.conn.Close()
	})
}

func TestAgent_MergesPositions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		backend := newFakeBackend()
		h := startAgent(t, backend, options{})
		h.stream()
		backend.hang("key 1 ")
		h.input(key("Escape", true))
		h.settle()
		move := func(x float64) desktop.InputMessage {
			return desktop.InputMessage{Type: desktop.InputPointerMove, X: x, Y: 0.5}
		}
		h.input(move(0.1), move(0.2), move(0.3), button(0, true), move(0.4), move(0.5), button(0, false), scroll(0, 40), scroll(0, 40), scroll(60, 40))
		// Scrolling merges only as far as one message may turn the wheel, so
		// a wait loses no step, and a message past the bound stays cut alone.
		h.input(move(0.6), scroll(0, 600), scroll(0, 600), scroll(0, 600), move(0.7), scroll(-700, 0), scroll(-700, 0), move(0.8), scroll(0, -1e6), scroll(0, -60))
		h.settle()
		backend.take()
		close(backend.closed)
		h.settle()
		want := []string{
			"move 0.3 0.5", "button 0 true", "move 0.5 0.5", "button 0 false", "wheel 1 2",
			"move 0.6 0.5", "wheel 0 20", "wheel 0 10", "move 0.7 0.5", "wheel -11 0", "wheel -12 0",
			"move 0.8 0.5", "wheel 0 -20", "wheel 0 -1",
		}
		if got := backend.take(); !slices.Equal(got, want) {
			t.Errorf("the screen got %q, want %q", got, want)
		}
		backend.hang("")
		backend.closed = make(chan struct{})
		h.stop()
	})
}

func TestAgent_EndReasons(t *testing.T) {
	decline := &desktop.DeclineError{Reason: api.DesktopDeclineScreenUnavailable, Detail: "the X server of display :7 refused the connection"}
	secret := errors.New("open /run/user/1000/bus: permission denied")
	openWith := func(err error) Opener {
		return func(context.Context, frame.SetupMessage) (Backend, error) { return nil, err }
	}
	failing := func(err error) func(*fakeBackend) {
		return func(b *fakeBackend) { b.open = func(context.Context) error { return err } }
	}
	ending := func(err error) func(*helper) {
		return func(h *helper) { h.backend.end(err) }
	}
	for _, tt := range []struct {
		name string
		open Opener
		// prepare shapes the screen, and end ends an open one.
		prepare func(*fakeBackend)
		end     func(*helper)
		sent    string
		want    frame.End
	}{
		{
			name: "no connection, with a reason", open: openWith(fmt.Errorf("x11: %w", decline)), sent: "E",
			want: frame.End{Kind: "declined", Reason: "screen_unavailable", Detail: decline.Detail},
		},
		{
			name: "no connection, without one", open: openWith(secret), sent: "E",
			want: frame.End{Kind: "declined", Reason: "screen_unavailable", Detail: "the session helper could not open the screen"},
		},
		{
			name: "no capture, with a reason", prepare: failing(decline), sent: "E",
			want: frame.End{Kind: "declined", Reason: "screen_unavailable", Detail: decline.Detail},
		},
		{
			name: "no capture, without one", prepare: failing(secret), sent: "E",
			want: frame.End{Kind: "declined", Reason: "screen_unavailable", Detail: "the session helper could not open the screen"},
		},
		{
			name: "the compositor closes the capture", end: ending(fmt.Errorf("gnome: %w", ErrCaptureClosed)), sent: "OFE",
			want: frame.End{Kind: "closed", Reason: "capture_closed", Detail: "gnome: desktop: screen: the compositor closed the capture"},
		},
		{
			name: "the screen can no longer be read", end: ending(decline), sent: "OFE",
			want: frame.End{Kind: "closed", Detail: decline.Detail},
		},
		{
			name: "the screen ends with an error", end: ending(errors.New("the X server closed the connection\n")), sent: "OFE",
			want: frame.End{Kind: "closed", Detail: "the X server closed the connection"},
		},
		{
			name: "the screen ends without one", end: ending(nil), sent: "OFE",
			want: frame.End{Kind: "closed", Detail: "desktop: screen: the screen ended"},
		},
		{
			name: "a capture fails a moment before the compositor says why", sent: "OFE",
			end: func(h *helper) {
				h.backend.mu.Lock()
				h.backend.grabErr = errors.New("the stream is gone")
				h.backend.mu.Unlock()
				h.backend.change([3]byte{})
				time.Sleep(100 * time.Millisecond)
				h.backend.end(ErrCaptureClosed)
			},
			want: frame.End{Kind: "closed", Reason: "capture_closed", Detail: "desktop: screen: the compositor closed the capture"},
		},
		{
			name: "a capture fails", sent: "OFE",
			end: func(h *helper) {
				h.backend.mu.Lock()
				h.backend.grabErr = errors.New("the stream is gone")
				h.backend.mu.Unlock()
				h.backend.change([3]byte{})
			},
			want: frame.End{Kind: "closed", Detail: "the stream is gone"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				backend := newFakeBackend()
				if tt.prepare != nil {
					tt.prepare(backend)
				}
				h := startAgent(t, backend, options{open: tt.open})
				if tt.end != nil {
					h.send(frame.Start, nil)
					h.settle()
					time.Sleep(time.Second)
					tt.end(h)
				}
				if err := h.wait(endGrace); err != nil {
					t.Errorf("Run = %v, want nil after the helper was told", err)
				}
				msgs := h.expect(tt.sent)
				if got := endMessage(t, msgs[len(msgs)-1]); got != tt.want {
					t.Errorf("the last message is %+v, want %+v", got, tt.want)
				}
				if tt.open == nil && !slices.Contains(backend.take(), "close") {
					t.Error("the screen was not closed")
				}
				if tt.want.Detail == detailCannotOpen && !strings.Contains(h.log.String(), secret.Error()) {
					t.Errorf("the log does not hold the cause:\n%s", h.log)
				}
				_ = h.conn.Close()
			})
		})
	}
}

// The person at the screen always sees that it is shared. A screen that cannot
// show the notice ends the stream before anything is captured, and the last
// message says why, whatever the screen's error wraps.
func TestAgent_NoticeFails(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
	}{
		{"an error", errors.New("desktop: x11: show the notice: BadAlloc")},
		{"a refusal", fmt.Errorf("x11: %w", &desktop.DeclineError{Reason: api.DesktopDeclineScreenUnavailable, Detail: "the X server of display :7 refused the connection"})},
		{"a closed capture", fmt.Errorf("gnome: %w", ErrCaptureClosed)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				backend := newFakeBackend()
				backend.notice = tt.err
				h := startAgent(t, backend, options{})
				h.expect("O")
				backend.take()
				backend.change([3]byte{1, 2, 3})
				h.send(frame.Start, nil)
				end := endMessage(t, h.expect("E")[0])
				if err := h.wait(endGrace); err != nil {
					t.Errorf("Run = %v, want nil after the helper was told", err)
				}
				want := frame.End{Kind: frame.EndClosed, Detail: desktop.CleanDetail("desktop: screen: the notice that the screen is shared could not be shown: " + tt.err.Error())}
				if end != want {
					t.Errorf("the last message is %+v, want %+v", end, want)
				}
				if got, want := backend.take(), []string{"notice", "close"}; !slices.Equal(got, want) || backend.grabbed() != 0 {
					t.Errorf("the screen got %q with %d captures, want %q and none", got, backend.grabbed(), want)
				}
				_ = h.conn.Close()
			})
		})
	}
}

// A stop reaches the agent in each step before the stream, and the step ends
// with its context.
func TestAgent_StopBeforeTheStream(t *testing.T) {
	wait := func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}
	for _, tt := range []struct {
		name  string
		setup frame.SetupMessage
		open  Opener
		ask   func(context.Context, func()) (bool, error)
		begin func(context.Context) error
		sent  string
	}{
		{name: "while it connects", open: func(ctx context.Context, _ frame.SetupMessage) (Backend, error) { return nil, wait(ctx) }},
		{
			name: "while it asks", setup: frame.SetupMessage{ApprovalRequired: true}, sent: "A",
			ask: func(ctx context.Context, shown func()) (bool, error) { shown(); return false, wait(ctx) },
		},
		{name: "while it opens the screen", begin: wait},
		{name: "while it waits for the viewer", sent: "O"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				backend := newFakeBackend()
				backend.ask, backend.open = tt.ask, tt.begin
				h := startAgent(t, backend, options{setup: tt.setup, open: tt.open})
				h.expect(tt.sent)
				h.stop()
				h.expect("")
				if closed := slices.Contains(backend.take(), "close"); closed != (tt.open == nil) {
					t.Errorf("the screen was closed: %v", closed)
				}
			})
		})
	}
}

// A connection to a display may outlast the patience of the agent. The screen
// it brings then is closed and not used.
func TestAgent_ScreenComesTooLate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		backend := newFakeBackend()
		opening := make(chan struct{})
		h := startAgent(t, backend, options{open: func(context.Context, frame.SetupMessage) (Backend, error) {
			close(opening)
			time.Sleep(time.Minute)
			return backend, nil
		}})
		// A stop that comes before the agent began to open a screen opens
		// none, so the stop waits for the opener.
		<-opening
		_ = h.conn.PipeWriter.Close()
		if err := h.wait(endBudget); err != nil {
			t.Errorf("Run = %v, want nil", err)
		}
		time.Sleep(time.Minute)
		h.settle()
		if got, want := backend.take(), []string{"close"}; !slices.Equal(got, want) {
			t.Errorf("the screen got %q, want %q", got, want)
		}
		_ = h.conn.Close()
	})
}

func TestAgent_Setup(t *testing.T) {
	t.Run("reaches the opener once, past what is unknown", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			want := frame.SetupMessage{Display: frame.DisplayX11, XDisplay: 7, XCookie: []byte("0123456789abcdef"), Desktop: "ubuntu:GNOME"}
			var got []frame.SetupMessage
			backend := newFakeBackend()
			h := startAgent(t, backend, options{setup: want, open: func(_ context.Context, setup frame.SetupMessage) (Backend, error) {
				got = append(got, setup)
				return backend, nil
			}})
			h.sendJSON(frame.Setup, frame.SetupMessage{Display: frame.DisplayCard})
			h.send('?', []byte("a message of a later version"))
			h.send(frame.Bitrate, []byte("x"))
			h.stream()
			h.stop()
			if len(got) != 1 || got[0].XDisplay != 7 || string(got[0].XCookie) != string(want.XCookie) || got[0].Desktop != want.Desktop {
				t.Errorf("the opener got %+v", got)
			}
		})
	})

	t.Run("a malformed one ends the agent and stays out of the log", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			agentReads, helperWrites := io.Pipe()
			helperReads, agentWrites := io.Pipe()
			var log strings.Builder
			result := make(chan error, 1)
			go func() {
				result <- Run(t.Context(), duplex{agentReads, agentWrites}, nil, slog.New(slog.NewTextHandler(&log, nil)))
			}()
			if err := frame.NewWriter(helperWrites).Write(frame.Setup, []byte(`{"x_cookie":"c2VjcmV0","x_display":"c2VjcmV0"}`)); err != nil {
				t.Fatal(err)
			}
			err := <-result
			if err == nil || strings.Contains(err.Error()+log.String(), "c2VjcmV0") {
				t.Errorf("Run = %v, log %q", err, log.String())
			}
			_ = helperReads.Close()
		})
	})
}

func TestAgent_Clipboard(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		backend := newFakeBackend()
		h := startAgent(t, backend, options{})
		h.stream()

		copyText := func(text string) {
			backend.copied <- text
			h.settle()
		}
		copyText("von hier: grüße")
		if got := h.expect("C")[0]; string(got.payload) != "von hier: grüße" {
			t.Errorf("the viewer got %q", got.payload)
		}
		copyText("von hier: grüße")
		h.expect("")

		h.send(frame.Clipboard, []byte("von dort: 世界"))
		h.settle()
		if got, want := backend.take(), []string{"clipboard von dort: 世界"}; !slices.Equal(got, want) {
			t.Errorf("the screen got %q, want %q", got, want)
		}
		// The screen's own clipboard may hand the viewer's text back.
		copyText("von dort: 世界")
		h.expect("")
		copyText("von hier: grüße")
		h.expect("C")

		h.send(frame.Clipboard, []byte{0xff, 0xfe})
		h.send(frame.Clipboard, []byte(strings.Repeat("x", desktop.MaxChannelMessageBytes)))
		h.settle()
		if got := backend.take(); len(got) != 0 {
			t.Errorf("the screen got %d texts that are not UTF-8 or too long", len(got))
		}
		h.stop()
	})
}

func TestClipboard_Bound(t *testing.T) {
	const overhead = len(`{"type":"clipboard","text":""}`)
	for _, tt := range []struct {
		name string
		text string
		want bool
	}{
		{"at the bound", strings.Repeat("a", desktop.MaxChannelMessageBytes-overhead), true},
		{"a byte over it", strings.Repeat("a", desktop.MaxChannelMessageBytes-overhead+1), false},
		{"over it once it is quoted", strings.Repeat("\n", desktop.MaxChannelMessageBytes/2), false},
		{"not UTF-8", "\xff", false},
	} {
		var out, in clipboard
		if got := out.send(tt.text); got != tt.want {
			t.Errorf("%s: sent = %v, want %v", tt.name, got, tt.want)
		}
		if got := in.receive(tt.text); got != tt.want {
			t.Errorf("%s: received = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestEncodeJob(t *testing.T) {
	var sent bytes.Buffer
	e := newTestEncoder(t)
	job := encodeJob{img: solid(16, 16, [3]byte{1, 2, 3}), kbps: 1000, interval: 2 * minInterval, stamp: 5 * time.Second}
	if err := job.do(e, frame.NewWriter(&sent)); err != nil {
		t.Fatal(err)
	}
	if e.kbps != 2000 {
		t.Errorf("the encoder is told %d kbit/s, want 2000", e.kbps)
	}
	typ, payload, err := frame.Read(&sent)
	if err != nil || typ != frame.Frame {
		t.Fatalf("sent %q, %v", byte(typ), err)
	}
	if keyFrame, stamp, _ := frameOf(t, received{typ, payload}); !keyFrame || stamp != job.stamp {
		t.Errorf("key frame %v at %v, want one at %v", keyFrame, stamp, job.stamp)
	}
}

func TestAgent_Bitrate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		backend := newFakeBackend()
		backend.picture = noise(160, 120)
		h := startAgent(t, backend, options{})
		h.stream()
		size := func(kbps int) (bytes int) {
			h.send(frame.Bitrate, frame.EncodeBitrate(kbps))
			for i := range 8 {
				backend.mu.Lock()
				backend.picture = noise(160, 120)
				for j := range backend.picture.Pix {
					backend.picture.Pix[j] += byte(i * j)
				}
				backend.mu.Unlock()
				backend.changed <- struct{}{}
				time.Sleep(time.Second)
				h.settle()
				for _, msg := range h.take() {
					bytes += len(msg.payload)
				}
			}
			return bytes
		}
		// Noise does not shrink below a size, whatever the quantizer.
		if low, high := size(100), size(20000); 2*high < 3*low {
			t.Errorf("8 frames of noise take %d bytes at 100 kbit/s and %d at 20000", low, high)
		}
		h.stop()
	})
}

// The agent runs on a socket, where a half-close and a close have to end a read
// and a write that wait.
func TestAgent_Socket(t *testing.T) {
	for _, tt := range []struct {
		name string
		end  func(conn *net.TCPConn, cancel context.CancelFunc) error
	}{
		{"half-close", func(conn *net.TCPConn, _ context.CancelFunc) error { return conn.CloseWrite() }},
		{"cancel", func(_ *net.TCPConn, cancel context.CancelFunc) error { cancel(); return nil }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = listener.Close() }()
			conn, err := net.Dial("tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			agentConn, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			backend := newFakeBackend()
			result := make(chan error, 1)
			go func() {
				result <- Run(ctx, agentConn, func(context.Context, frame.SetupMessage) (Backend, error) { return backend, nil }, slog.New(slog.DiscardHandler))
			}()
			out := frame.NewWriter(conn)
			if err := errors.Join(out.WriteJSON(frame.Setup, frame.SetupMessage{}), out.Write(frame.Start, nil)); err != nil {
				t.Fatal(err)
			}
			for _, want := range []frame.Type{frame.Opened, frame.Frame} {
				if got, _, err := frame.Read(conn); err != nil || got != want {
					t.Fatalf("the agent sent %q, %v, want %q", byte(got), err, byte(want))
				}
			}
			if err := tt.end(conn.(*net.TCPConn), cancel); err != nil {
				t.Fatal(err)
			}
			if err := <-result; err != nil {
				t.Errorf("Run = %v, want nil", err)
			}
			if _, _, err := frame.Read(conn); !errors.Is(err, io.EOF) {
				t.Errorf("after the end the connection says %v, want io.EOF", err)
			}
			if !slices.Contains(backend.take(), "close") {
				t.Error("the screen was not closed")
			}
		})
	}
}

func TestAgent_Card(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := startAgent(t, newFakeBackend(), options{
			setup: frame.SetupMessage{Display: frame.DisplayCard, Card: "the screen is locked"},
			open: func(_ context.Context, setup frame.SetupMessage) (Backend, error) {
				return NewCard(setup.Card)
			},
		})
		h.send(frame.Start, nil)
		_, _, data := frameOf(t, h.expect("OF")[1])
		got := newDecoder(t).decode(data)
		if got.Width != cardWidth || got.Height != cardHeight {
			t.Errorf("the card decodes at %dx%d", got.Width, got.Height)
		}
		checkColour(t, got, 5, 5, [3]byte{cardBackground.R, cardBackground.G, cardBackground.B})
		h.input(key("KeyA", true), scroll(0, 600))
		h.send(frame.Clipboard, []byte("text"))
		time.Sleep(time.Minute)
		h.expect("")
		h.stop()
	})
}
