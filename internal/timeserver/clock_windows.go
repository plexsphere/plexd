package timeserver

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// x/sys/windows carries no binding for the two clocks, so both are resolved
// from kernelbase at first use; kernel32 does not export them.
// NewLazySystemDLL loads the library from System32 only.
var (
	modkernelbase                         = windows.NewLazySystemDLL("kernelbase.dll")
	procQueryInterruptTimePrecise         = modkernelbase.NewProc("QueryInterruptTimePrecise")
	procQueryUnbiasedInterruptTimePrecise = modkernelbase.NewProc("QueryUnbiasedInterruptTimePrecise")
)

// interruptTimeUnit is the unit of both clocks.
const interruptTimeUnit = 100 * time.Nanosecond

var processStart = time.Now()

// readClock reads QueryUnbiasedInterruptTimePrecise as elapsed, and
// QueryInterruptTimePrecise, which goes on while the host sleeps, minus it as
// slept. Where one of them is missing, it reads the time since the start of
// the process, and no sleep. Windows 10 and later export both.
func readClock() (elapsed, slept time.Duration) {
	if procQueryInterruptTimePrecise.Find() != nil || procQueryUnbiasedInterruptTimePrecise.Find() != nil {
		return time.Since(processStart), 0
	}
	var biased, unbiased uint64
	_, _, _ = procQueryInterruptTimePrecise.Call(uintptr(unsafe.Pointer(&biased)))
	_, _, _ = procQueryUnbiasedInterruptTimePrecise.Call(uintptr(unsafe.Pointer(&unbiased)))
	return time.Duration(unbiased) * interruptTimeUnit, time.Duration(int64(biased-unbiased)) * interruptTimeUnit
}
