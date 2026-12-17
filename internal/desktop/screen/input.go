package screen

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/plexsphere/plexd/internal/desktop"
)

const (
	// wheelStepPixels are the CSS pixels of one step of the wheel.
	wheelStepPixels = 60
	// maxWheelSteps bounds the steps one message turns the wheel by. Each step
	// is a click of its own on an X server, and a message may name any number.
	maxWheelSteps = 20
	// maxWheelPixels are the pixels of maxWheelSteps.
	maxWheelPixels = maxWheelSteps * wheelStepPixels
)

// viewerInput puts the viewer's input on a screen and knows the keys and
// buttons the viewer holds down, so that none stays pressed when the stream
// ends. apply belongs to one goroutine. release may come from another, because
// it must not wait for a screen that hangs.
type viewerInput struct {
	to Injector
	// wheelX and wheelY are the pixels that do not make a step yet.
	wheelX, wheelY float64

	mu       sync.Mutex
	released bool
	keys     map[uint16]bool
	buttons  map[int]bool
}

func newViewerInput(to Injector) *viewerInput {
	return &viewerInput{to: to, keys: make(map[uint16]bool), buttons: make(map[int]bool)}
}

// apply puts one input event on the screen.
func (v *viewerInput) apply(msg desktop.InputMessage) error {
	switch msg.Type {
	case desktop.InputKey:
		key, known := desktop.EvdevKey(msg.Code)
		if !known {
			return nil
		}
		return hold(v, v.keys, key, msg.Pressed, v.to.Key)
	case desktop.InputPointerMove:
		return v.to.PointerMove(msg.X, msg.Y)
	case desktop.InputPointerButton:
		return hold(v, v.buttons, msg.Button, msg.Pressed, v.to.PointerButton)
	case desktop.InputPointerScroll:
		dx, dy := wheelSteps(&v.wheelX, msg.DX), wheelSteps(&v.wheelY, msg.DY)
		if dx == 0 && dy == 0 {
			return nil
		}
		return v.to.Wheel(dx, dy)
	}
	return nil
}

// hold presses or releases one key or button and keeps held up to date. A press
// of one that is down already is the keyboard repeat of the viewer's machine,
// and the screen repeats a held key by itself. A release of one the viewer did
// not press would lift what the person at the screen holds. Neither reaches the
// screen.
//
// held says so before a press and only after a release, so whatever a call that
// hangs or fails leaves behind is released at the end.
func hold[K comparable](v *viewerInput, held map[K]bool, k K, pressed bool, inject func(K, bool) error) error {
	v.mu.Lock()
	pass := !v.released && held[k] != pressed
	if pass && pressed {
		held[k] = true
	}
	v.mu.Unlock()
	if !pass {
		return nil
	}
	if err := inject(k, pressed); err != nil {
		return err
	}
	if !pressed {
		v.mu.Lock()
		delete(held, k)
		v.mu.Unlock()
	}
	return nil
}

// release lets go of every key and button that is held. No press passes after
// it, and only the first call does something.
func (v *viewerInput) release() error {
	v.mu.Lock()
	v.released = true
	keys, buttons := slices.Sorted(maps.Keys(v.keys)), slices.Sorted(maps.Keys(v.buttons))
	clear(v.keys)
	clear(v.buttons)
	v.mu.Unlock()

	var errs []error
	for _, button := range buttons {
		if err := v.to.PointerButton(button, false); err != nil {
			errs = append(errs, fmt.Errorf("release button %d: %w", button, err))
		}
	}
	for _, key := range keys {
		if err := v.to.Key(key, false); err != nil {
			errs = append(errs, fmt.Errorf("release key %d: %w", key, err))
		}
	}
	return errors.Join(errs...)
}

// wheelSteps adds pixels to what is left of the messages before and returns the
// whole steps in it. What passes maxWheelPixels is dropped first, so a message
// cannot keep the wheel turning after it, and what is left stays: it is less
// than a step, so the steps stay within maxWheelSteps. pixels may be infinite.
func wheelSteps(left *float64, pixels float64) int {
	sum := *left + max(-maxWheelPixels, min(pixels, maxWheelPixels))
	steps := int(sum / wheelStepPixels)
	*left = sum - float64(steps)*wheelStepPixels
	return steps
}
