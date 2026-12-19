package screen

import (
	"errors"
	"math"
	"sync"

	"github.com/plexsphere/plexd/internal/desktop"
)

// maxQueued bounds the input that waits for the screen. A person does not fill
// it while the screen answers at all.
const maxQueued = 1024

// errInputPiledUp ends a stream whose screen takes no input any more.
var errInputPiledUp = errors.New("desktop: screen: the screen does not take the input")

// inbox holds what the helper sent until the loop gets to it. The goroutine
// that reads the connection never waits here, so it sees the end of the
// connection even while the screen hangs.
type inbox struct {
	// ready holds a value when something arrived since the last take.
	ready chan struct{}

	mu      sync.Mutex
	pending requests
	started bool
}

// requests is what arrived since the last take. What only its last value or its
// presence matters for is merged.
type requests struct {
	// pause says that the viewer left. It counts first: everything else here
	// arrived after it, the start of the next viewer included.
	pause    bool
	start    bool
	keyFrame bool
	// kbps is 0 when no bitrate arrived.
	kbps int
	// events are in the order they came in: a paste follows its text.
	events []viewerEvent
}

// viewerEvent is one input event, or a text for the clipboard.
type viewerEvent struct {
	input       desktop.InputMessage
	isClipboard bool
	text        string
}

func newInbox() *inbox { return &inbox{ready: make(chan struct{}, 1)} }

// put changes the pending requests with f.
func (b *inbox) put(f func(*requests)) {
	b.mu.Lock()
	f(&b.pending)
	b.mu.Unlock()
	select {
	case b.ready <- struct{}{}:
	default:
	}
}

func (b *inbox) take() requests {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := b.pending
	b.pending = requests{}
	return r
}

// start notes that a viewer is attached. What a viewer sent counts from then on.
func (b *inbox) start() {
	b.put(func(r *requests) {
		r.start = true
		b.started = true
	})
}

// pause notes that the viewer left. What arrived before and did not reach the
// screen yet was the viewer's and is dropped, and nothing counts until the next
// start.
//
// DECISION: the pause and a start after it travel together and do not cancel
// out. A keeper that hands the desktop to a later attach sends Pause, Bitrate
// and Start back to back, and the stream has to end the first viewer's part,
// its held keys included, before the second one's begins with a key frame.
func (b *inbox) pause() {
	b.put(func(r *requests) {
		*r = requests{pause: true}
		b.started = false
	})
}

// event queues ev. Positions that nothing came between become one, so a slow
// screen falls behind by a moment and not by a long way. So does scrolling, as
// long as the sum stays inside what one message may turn the wheel by: past
// that bound the screen would lose steps the viewer scrolled.
func (b *inbox) event(ev viewerEvent) error {
	var err error
	b.put(func(r *requests) {
		if !b.started {
			return
		}
		if n := len(r.events); n > 0 && !ev.isClipboard && !r.events[n-1].isClipboard && r.events[n-1].input.Type == ev.input.Type {
			switch last := &r.events[n-1].input; ev.input.Type {
			case desktop.InputPointerMove:
				*last = ev.input
				return
			case desktop.InputPointerScroll:
				dx, dy := last.DX+ev.input.DX, last.DY+ev.input.DY
				if math.Abs(dx) <= maxWheelPixels && math.Abs(dy) <= maxWheelPixels {
					last.DX, last.DY = dx, dy
					return
				}
			}
		}
		if len(r.events) == maxQueued {
			err = errInputPiledUp
			return
		}
		r.events = append(r.events, ev)
	})
	return err
}
