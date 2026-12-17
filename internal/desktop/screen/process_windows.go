package screen

import (
	"fmt"
	"time"

	"golang.org/x/sys/windows"
)

// processCPU returns the CPU time this process used so far, in user and kernel
// mode.
func processCPU() (time.Duration, error) {
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(windows.CurrentProcess(), &creation, &exit, &kernel, &user); err != nil {
		return 0, fmt.Errorf("desktop: screen: GetProcessTimes: %w", err)
	}
	return span(kernel) + span(user), nil
}

// span returns a FILETIME that holds a span of time, in units of 100 ns.
// Filetime.Nanoseconds would take it for a date.
func span(ft windows.Filetime) time.Duration {
	return time.Duration(int64(ft.HighDateTime)<<32|int64(ft.LowDateTime)) * 100
}

// monotonicTime is the capture time of a frame. No agent runs on Windows yet,
// so it counts from the start of the process.
func monotonicTime() time.Duration { return time.Since(processStart) }

var processStart = time.Now()
