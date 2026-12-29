//go:build !linux && !darwin && !windows

package timeserver

import "time"

var processStart = time.Now()

// readClock reads the time since the start of the process as elapsed, and no
// sleep.
func readClock() (elapsed, slept time.Duration) {
	return time.Since(processStart), 0
}
