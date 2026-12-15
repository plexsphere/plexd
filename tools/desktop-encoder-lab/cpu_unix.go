//go:build unix

package main

import (
	"fmt"
	"runtime"
	"syscall"
	"time"
)

// processUsage returns the CPU time this process has used so far, user
// plus system, and its peak resident set size in bytes.
func processUsage() (cpu time.Duration, peakRSS int64, err error) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0, 0, fmt.Errorf("getrusage: %w", err)
	}
	peakRSS = int64(ru.Maxrss)
	// darwin counts ru_maxrss in bytes, Linux and the BSDs in KiB.
	if runtime.GOOS != "darwin" {
		peakRSS *= 1024
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano()), peakRSS, nil
}
