package timeserver

import (
	"time"

	"golang.org/x/sys/unix"
)

// readClock reads CLOCK_MONOTONIC_RAW as elapsed, and CLOCK_BOOTTIME minus
// CLOCK_MONOTONIC as slept. elapsed comes first: a suspend between the reads
// then shows in slept, and not only at the next call.
//
// The kernel knows the three clocks since 2.6.39, which is older than any
// kernel Go runs on, so reading them does not fail.
func readClock() (elapsed, slept time.Duration) {
	var raw, boot, mono unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC_RAW, &raw)
	_ = unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot)
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono)
	return time.Duration(raw.Nano()), time.Duration(boot.Nano() - mono.Nano())
}
