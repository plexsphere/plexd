package timeserver

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestReadClock_Unadjusted checks that elapsed is the clock no time client
// adjusts.
func TestReadClock_Unadjusted(t *testing.T) {
	raw := func() time.Duration {
		var ts unix.Timespec
		if err := unix.ClockGettime(unix.CLOCK_MONOTONIC_RAW, &ts); err != nil {
			t.Fatal(err)
		}
		return time.Duration(ts.Nano())
	}
	before := raw()
	elapsed, _ := readClock()
	after := raw()
	if elapsed < before || elapsed > after {
		t.Errorf("elapsed = %v, want CLOCK_MONOTONIC_RAW, between %v and %v", elapsed, before, after)
	}
}
