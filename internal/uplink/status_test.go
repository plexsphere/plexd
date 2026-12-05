package uplink

import (
	"testing"
	"time"
)

// signaled reports whether ch holds a signal, and takes it.
func signaled(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func TestStatusTracker(t *testing.T) {
	tr := NewStatusTracker()
	if _, known := tr.Get(); known {
		t.Error("a new tracker holds a status")
	}
	bound := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	running := Status{State: "running", ListenPort: 8443, BoundAt: bound, Fingerprint: "fp"}

	tr.Set(Status{State: "stopped"})
	if !signaled(tr.Changed()) {
		t.Error("the first Set did not signal")
	}
	tr.Set(Status{State: "stopped"})
	if signaled(tr.Changed()) {
		t.Error("an unchanged Set signaled")
	}
	tr.Set(running)
	tr.Set(Status{State: "running", ListenPort: 8443, BoundAt: bound.In(time.FixedZone("X", 3600)), Fingerprint: "fp"})
	if !signaled(tr.Changed()) || signaled(tr.Changed()) {
		t.Error("a change followed by the same instant in another zone did not signal exactly once")
	}
	if got, known := tr.Get(); !known || !got.equal(running) {
		t.Errorf("Get = %+v, %v, want %+v", got, known, running)
	}
	for _, s := range []Status{
		{State: "running", ListenPort: 9443, BoundAt: bound, Fingerprint: "fp"},
		{State: "running", ListenPort: 9443, BoundAt: bound.Add(time.Second), Fingerprint: "fp"},
		{State: "running", ListenPort: 9443, BoundAt: bound.Add(time.Second), Fingerprint: "fp2"},
		{State: "bind_failed", ListenPort: 9443},
	} {
		tr.Set(s)
		if !signaled(tr.Changed()) {
			t.Errorf("Set(%+v) did not signal", s)
		}
	}
	tr.notify()
	if !signaled(tr.Changed()) {
		t.Error("notify did not signal")
	}
}
