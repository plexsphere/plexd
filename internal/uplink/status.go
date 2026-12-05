package uplink

import (
	"sync"
	"time"
)

// Status is the state of the node's uplink listener as the dispatch handler
// and the server record it: the handler writes stopped and not_consented,
// the server running and bind_failed. The reporter adds the addresses when
// it sends a report.
type Status struct {
	// State is one of the api.UplinkState* constants.
	State string
	// ListenPort is the listener's port for running and bind_failed.
	ListenPort uint16
	// BoundAt is when the running listener was bound.
	BoundAt time.Time
	// Fingerprint is the running listener's key fingerprint.
	Fingerprint string
}

func (s Status) equal(o Status) bool {
	return s.State == o.State && s.ListenPort == o.ListenPort && s.BoundAt.Equal(o.BoundAt) && s.Fingerprint == o.Fingerprint
}

// StatusTracker holds the listener's Status for the reporter, and signals
// a change of it, or of the reported addresses, on Changed.
type StatusTracker struct {
	mu      sync.Mutex
	status  Status
	known   bool
	changed chan struct{} // capacity 1
}

// NewStatusTracker returns a tracker that holds no status yet.
func NewStatusTracker() *StatusTracker {
	return &StatusTracker{changed: make(chan struct{}, 1)}
}

// Set stores s, and signals Changed when no status was held or s differs
// from the held one. Several changes before the reader wakes collapse into
// one signal, and the reader then sees the latest status.
func (t *StatusTracker) Set(s Status) {
	t.mu.Lock()
	defer t.mu.Unlock()
	changed := !t.known || !t.status.equal(s)
	t.status = s
	t.known = true
	if changed {
		t.notify()
	}
}

// Get returns the held status and whether one was ever set.
func (t *StatusTracker) Get() (Status, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.status, t.known
}

// Changed returns the channel a change is signaled on.
func (t *StatusTracker) Changed() <-chan struct{} {
	return t.changed
}

// notify signals Changed without blocking: a full channel already carries
// the signal.
func (t *StatusTracker) notify() {
	select {
	case t.changed <- struct{}{}:
	default:
	}
}
