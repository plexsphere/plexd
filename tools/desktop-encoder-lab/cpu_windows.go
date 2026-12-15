package main

import (
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

// processMemoryCounters is PROCESS_MEMORY_COUNTERS of psapi.h; only the
// peak working set is read.
type processMemoryCounters struct {
	cb                 uint32
	_                  uint32 // PageFaultCount
	peakWorkingSetSize uintptr
	_                  [7]uintptr // WorkingSetSize to PeakPagefileUsage
}

var procK32GetProcessMemoryInfo = syscall.NewLazyDLL("kernel32.dll").NewProc("K32GetProcessMemoryInfo")

// processUsage returns the CPU time this process has used so far, user
// plus kernel, and its peak working set in bytes.
func processUsage() (cpu time.Duration, peakRSS int64, err error) {
	process, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0, 0, fmt.Errorf("GetCurrentProcess: %w", err)
	}
	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(process, &creation, &exit, &kernel, &user); err != nil {
		return 0, 0, fmt.Errorf("GetProcessTimes: %w", err)
	}
	var counters processMemoryCounters
	counters.cb = uint32(unsafe.Sizeof(counters))
	if ok, _, err := procK32GetProcessMemoryInfo.Call(uintptr(process), uintptr(unsafe.Pointer(&counters)), uintptr(counters.cb)); ok == 0 {
		return 0, 0, fmt.Errorf("K32GetProcessMemoryInfo: %w", err)
	}
	return filetimeDuration(kernel) + filetimeDuration(user), int64(counters.peakWorkingSetSize), nil
}

// filetimeDuration returns a FILETIME that holds a span of time, in units
// of 100 ns, as a Duration. Filetime.Nanoseconds would treat it as a date.
func filetimeDuration(ft syscall.Filetime) time.Duration {
	return time.Duration(int64(ft.HighDateTime)<<32|int64(ft.LowDateTime)) * 100
}
