package timeserver

import "testing"

// TestReadClock_Procedures checks that kernelbase.dll exports both clocks, so
// that readClock does not fall back to the time since the start of the
// process, which knows no suspend.
func TestReadClock_Procedures(t *testing.T) {
	if err := procQueryInterruptTimePrecise.Find(); err != nil {
		t.Error(err)
	}
	if err := procQueryUnbiasedInterruptTimePrecise.Find(); err != nil {
		t.Error(err)
	}
}
