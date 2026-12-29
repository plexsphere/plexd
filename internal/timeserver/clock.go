package timeserver

import "time"

// Every system has a readClock of its own:
//
//	func readClock() (elapsed, slept time.Duration)
//
// elapsed counts while the host runs, at the rate of its hardware: no time
// client adjusts it, and it stands still while the host is suspended. slept
// is the time the host spent suspended since its boot. readClock reads the
// clock that includes the sleep before the one that does not, so the time
// between the two reads makes slept smaller and never larger.

// suspendGrowth is the growth of slept that still passes for the distance
// between two clock reads. More of it is a suspend.
const suspendGrowth = 10 * time.Millisecond

// sleepMeter tells a suspend of the host from the readings of slept. A
// reading can come out too small and never too large, so the meter keeps the
// largest one.
type sleepMeter struct {
	largest time.Duration
}

// suspended takes a reading of slept and reports whether the host was
// suspended since the reading before it.
func (m *sleepMeter) suspended(slept time.Duration) bool {
	growth := slept - m.largest
	m.largest = max(m.largest, slept)
	return growth > suspendGrowth
}
