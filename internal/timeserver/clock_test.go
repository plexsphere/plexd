package timeserver

import (
	"testing"
	"time"
)

// TestReadClock checks the clock of the system the test runs on: elapsed
// goes on through a pause, and slept stays where it is while the host is
// awake.
func TestReadClock(t *testing.T) {
	t.Run("elapsed goes on", func(t *testing.T) {
		before, _ := readClock()
		// The timer runs on a clock of its own, which is coarser on Windows
		// and adjusted on Linux, so the pause is longer than what it proves.
		time.Sleep(70 * time.Millisecond)
		after, _ := readClock()
		if grown := after - before; grown < 50*time.Millisecond || grown > 10*time.Second {
			t.Errorf("elapsed grew by %v over a pause of 70ms", grown)
		}
	})

	t.Run("slept stands still", func(t *testing.T) {
		var largest time.Duration
		for i := range 110 {
			_, slept := readClock()
			switch {
			case i == 0:
				largest = slept
			case i < 10:
				largest = max(largest, slept)
			case slept > largest+suspendGrowth:
				t.Fatalf("reading %d: slept grew from %v to %v on a host that is awake", i, largest, slept)
			}
		}
	})
}

// TestSleepMeter checks that more than 10 ms of growth over the largest
// reading is a suspend, and that a smaller reading changes nothing.
func TestSleepMeter(t *testing.T) {
	m := sleepMeter{largest: time.Hour}
	for i, step := range []struct {
		slept time.Duration
		want  bool
	}{
		{time.Hour, false},
		{time.Hour - 20*time.Millisecond, false},
		{time.Hour + 10*time.Millisecond, false},
		{time.Hour + 20*time.Millisecond, false},
		{time.Hour + 30*time.Millisecond + 1, true},
		{time.Hour + 30*time.Millisecond + 1, false},
	} {
		if got := m.suspended(step.slept); got != step.want {
			t.Errorf("step %d: suspended(%v) = %v, want %v", i, step.slept, got, step.want)
		}
	}
}
