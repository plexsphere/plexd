package timeserver

import (
	"time"

	"golang.org/x/sys/unix"
)

// readClock reads CLOCK_UPTIME_RAW as elapsed, and CLOCK_MONOTONIC_RAW,
// which goes on while the Mac sleeps, minus CLOCK_UPTIME_RAW as slept. macOS
// has both since 10.12, which is older than any release Go runs on, so
// reading them does not fail.
func readClock() (elapsed, slept time.Duration) {
	var raw, uptime unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC_RAW, &raw)
	_ = unix.ClockGettime(unix.CLOCK_UPTIME_RAW, &uptime)
	return time.Duration(uptime.Nano()), time.Duration(raw.Nano() - uptime.Nano())
}
