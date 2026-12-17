package screen

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"testing"

	"github.com/plexsphere/plexd/internal/desktop"
)

// recorder is an Injector that writes down what it is told.
type recorder struct {
	calls []string
	fail  map[string]error
}

func (r *recorder) record(format string, args ...any) error {
	call := fmt.Sprintf(format, args...)
	r.calls = append(r.calls, call)
	return r.fail[call]
}

func (r *recorder) Key(key uint16, pressed bool) error { return r.record("key %d %v", key, pressed) }
func (r *recorder) PointerMove(x, y float64) error     { return r.record("move %g %g", x, y) }
func (r *recorder) PointerButton(button int, pressed bool) error {
	return r.record("button %d %v", button, pressed)
}
func (r *recorder) Wheel(dx, dy int) error { return r.record("wheel %d %d", dx, dy) }

// take returns the calls since the last take.
func (r *recorder) take() []string {
	calls := r.calls
	r.calls = nil
	return calls
}

func key(code string, pressed bool) desktop.InputMessage {
	return desktop.InputMessage{Type: desktop.InputKey, Code: code, Pressed: pressed}
}

func button(n int, pressed bool) desktop.InputMessage {
	return desktop.InputMessage{Type: desktop.InputPointerButton, Button: n, Pressed: pressed}
}

func scroll(dx, dy float64) desktop.InputMessage {
	return desktop.InputMessage{Type: desktop.InputPointerScroll, DX: dx, DY: dy}
}

func TestReleaseHeldKeys(t *testing.T) {
	for _, tt := range []struct {
		name     string
		messages []desktop.InputMessage
		fail     map[string]error
		during   []string
		released []string
	}{
		{
			name:     "what is still down is released, in a fixed order",
			messages: []desktop.InputMessage{key("ShiftLeft", true), key("KeyA", true), key("KeyA", false), key("ControlLeft", true), button(2, true), button(0, true)},
			during:   []string{"key 42 true", "key 30 true", "key 30 false", "key 29 true", "button 2 true", "button 0 true"},
			released: []string{"button 0 false", "button 2 false", "key 29 false", "key 42 false"},
		},
		{
			name:     "a repeated press reaches the screen once",
			messages: []desktop.InputMessage{key("KeyA", true), key("KeyA", true), key("KeyA", true), button(0, true), button(0, true)},
			during:   []string{"key 30 true", "button 0 true"},
			released: []string{"button 0 false", "key 30 false"},
		},
		{
			name:     "a release of what the viewer does not hold is dropped",
			messages: []desktop.InputMessage{key("KeyA", false), button(1, false)},
		},
		{
			name:     "an unknown key is dropped",
			messages: []desktop.InputMessage{key("Power", true)},
		},
		{
			name:     "a failed press may have arrived and is released",
			messages: []desktop.InputMessage{key("KeyA", true)},
			fail:     map[string]error{"key 30 true": errors.New("no answer")},
			during:   []string{"key 30 true"},
			released: []string{"key 30 false"},
		},
		{
			name:     "a failed release is tried again at the end",
			messages: []desktop.InputMessage{button(0, true), button(0, false)},
			fail:     map[string]error{"button 0 false": errors.New("no answer")},
			during:   []string{"button 0 true", "button 0 false"},
			released: []string{"button 0 false"},
		},
		{
			name:     "one that cannot be released does not keep the others down",
			messages: []desktop.InputMessage{button(0, true), key("KeyA", true)},
			fail:     map[string]error{"button 0 false": errors.New("no answer")},
			during:   []string{"button 0 true", "key 30 true"},
			released: []string{"button 0 false", "key 30 false"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rec := &recorder{fail: tt.fail}
			v := newViewerInput(rec)
			for _, msg := range tt.messages {
				_ = v.apply(msg)
			}
			if got := rec.take(); !slices.Equal(got, tt.during) {
				t.Errorf("during the stream the screen got %q, want %q", got, tt.during)
			}
			_ = v.release()
			if got := rec.take(); !slices.Equal(got, tt.released) {
				t.Errorf("at the end the screen got %q, want %q", got, tt.released)
			}
			_ = v.apply(key("KeyB", true))
			_ = v.apply(button(1, true))
			_ = v.release()
			if got := rec.take(); len(got) != 0 {
				t.Errorf("after the release the screen got %q, want nothing", got)
			}
		})
	}
}

func TestScrollSteps(t *testing.T) {
	for _, tt := range []struct {
		name     string
		messages []desktop.InputMessage
		want     []string
	}{
		{"one step per 60 pixels", []desktop.InputMessage{scroll(0, 60), scroll(0, -120), scroll(180, 0)}, []string{"wheel 0 1", "wheel 0 -2", "wheel 3 0"}},
		{"small movements add up", []desktop.InputMessage{scroll(0, 25), scroll(0, 25), scroll(0, 25), scroll(0, 45)}, []string{"wheel 0 1", "wheel 0 1"}},
		{"both ways at once", []desktop.InputMessage{scroll(30, -30), scroll(30, -30)}, []string{"wheel 1 -1"}},
		{"turning back undoes the rest first", []desktop.InputMessage{scroll(0, 50), scroll(0, -60), scroll(0, -50)}, []string{"wheel 0 -1"}},
		{"a message is bounded and leaves nothing behind", []desktop.InputMessage{scroll(0, 1e6), scroll(0, 59), scroll(0, 1)}, []string{"wheel 0 20", "wheel 0 1"}},
		{"the rest outlasts a message at the bound", []desktop.InputMessage{scroll(0, -30), scroll(0, -1200), scroll(0, -30)}, []string{"wheel 0 -20", "wheel 0 -1"}},
		{"the largest numbers", []desktop.InputMessage{scroll(math.MaxFloat64, -math.MaxFloat64), scroll(math.Inf(1), math.Inf(-1)), scroll(0, 60)}, []string{"wheel 20 -20", "wheel 20 -20", "wheel 0 1"}},
		{"nothing for nothing", []desktop.InputMessage{scroll(0, 0), scroll(1, 1)}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rec := &recorder{}
			v := newViewerInput(rec)
			for _, msg := range tt.messages {
				if err := v.apply(msg); err != nil {
					t.Fatal(err)
				}
			}
			if got := rec.take(); !slices.Equal(got, tt.want) {
				t.Errorf("the screen got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestViewerInput_Pointer(t *testing.T) {
	rec := &recorder{}
	v := newViewerInput(rec)
	if err := v.apply(desktop.InputMessage{Type: desktop.InputPointerMove, X: 0.25, Y: 1}); err != nil {
		t.Fatal(err)
	}
	if got, want := rec.take(), []string{"move 0.25 1"}; !slices.Equal(got, want) {
		t.Errorf("the screen got %q, want %q", got, want)
	}
}
