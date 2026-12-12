// Package pace hands a new interval to a loop that ticks while it runs.
//
// A loop that ticks at an interval holds a Setter. Any goroutine calls Set
// with the new interval, and the loop selects on Changed beside its ticker or
// timer, stores the value and resets the ticker or timer, so the next tick
// comes one new interval after the change. At the top of its Run the loop
// takes a value already waiting on Changed without blocking, so an interval
// set before Run applies from the first tick.
//
// The package is a leaf: it imports nothing of plexd, so every package that
// runs such a loop can use it.
package pace

import (
	"sync"
	"time"
)

// Setter hands the latest interval to one loop. Set never blocks: a value
// the loop has not taken yet is replaced, so the loop sees only the latest.
//
// The zero value is ready to use, so a struct that holds a Setter needs no
// constructor to set one up. A nil *Setter ignores Set and returns a nil
// channel from Changed, which never delivers. A Setter is safe for concurrent
// use and must not be copied after its first use.
type Setter struct {
	mu sync.Mutex
	// ch holds the value the loop has not taken yet. It has a capacity of
	// one and is made on first use.
	ch chan time.Duration
}

// NewSetter returns a Setter that holds no interval.
func NewSetter() *Setter {
	return &Setter{}
}

// Set hands d to the loop. A d <= 0 is ignored and leaves a waiting value in
// place. A value the loop has not taken yet is replaced, so the latest Set
// wins.
func (s *Setter) Set(d time.Duration) {
	if s == nil || d <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ch := s.chanLocked()
	select {
	case <-ch:
	default:
	}
	// Only Set sends, under mu, and the receive above left the channel
	// empty, so this send never blocks.
	ch <- d
}

// Changed returns the channel the loop receives each new interval on. It is
// the same channel for the life of s. A value set before the loop reads it
// waits there until the loop does.
func (s *Setter) Changed() <-chan time.Duration {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.chanLocked()
}

// chanLocked returns ch, making it on first use. s.mu must be held.
func (s *Setter) chanLocked() chan time.Duration {
	if s.ch == nil {
		s.ch = make(chan time.Duration, 1)
	}
	return s.ch
}
