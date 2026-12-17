//go:build linux

package pipewire

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Where the fields of an activation record lie: struct pw_node_activation in
// src/pipewire/private.h, the same from PipeWire 0.3 to 1.6.
const (
	activationStatus        = 0
	activationPending       = 16
	activationClientVersion = 540
	activationServerVersion = 544
	activationDriver        = 548

	activationBytes = 552
)

// The status of a node in the graph.
const (
	statusNotTriggered = 0 // the driver prepared the next cycle
	statusTriggered    = 1 // its eventfd was written
	statusAwake        = 2
	statusFinished     = 3
	statusInactive     = 4 // not scheduled
)

// activation is a node's record in memory that every node of its graph shares
// with the daemon. A cycle of the graph counts down the record of each node
// and wakes it when the count reaches zero, without a message on the socket.
//
// DECISION: the rules differ by the version the daemon left in the record.
// From version 1 on, a node takes part only after it wrote its own version and
// the id of the driver it follows, and every change of the status is a
// compare-and-swap, so that a node the daemon stopped or restarted in the
// meantime drops out of the cycle. PipeWire 1.0 reports version 0, where the
// daemon alone does this bookkeeping: the client leaves both fields alone and
// stores the status.
type activation struct {
	*mapping
	versioned bool
}

func newActivation(m *mapping) (*activation, error) {
	if !m.holds(0, activationBytes) {
		return nil, fmt.Errorf("%w: an activation record of %d bytes", errUnmappable, len(m.data))
	}
	return &activation{mapping: m, versioned: m.load(activationServerVersion) >= 1}, nil
}

// announce tells the daemon which rules the client follows.
func (a *activation) announce() {
	if a.versioned {
		a.store(activationClientVersion, 1)
	}
}

// follow names the driver whose cycles the node takes part in. The daemon
// skips a node that follows another one.
func (a *activation) follow(driver uint32) {
	if a.versioned {
		a.store(activationDriver, driver)
	}
}

// start makes the node ready to be scheduled.
func (a *activation) start() { a.store(activationStatus, statusFinished) }

// stop takes the node out of the graph. It reports whether the node still owed
// the others a signal in the cycle that runs.
func (a *activation) stop() bool {
	return a.versioned && a.swap(activationStatus, statusInactive) <= statusAwake
}

// begin starts the node's part of a cycle. It returns false when the daemon
// took the wake-up back.
func (a *activation) begin() bool {
	if a.versioned {
		return a.compareAndSwap(activationStatus, statusTriggered, statusAwake)
	}
	a.store(activationStatus, statusAwake)
	return true
}

// finish ends the node's part. It returns false when the cycle no longer waits
// for it.
func (a *activation) finish() bool {
	if a.versioned {
		return a.compareAndSwap(activationStatus, statusAwake, statusFinished)
	}
	a.store(activationStatus, statusFinished)
	return true
}

// peer is a node that waits for this one in every cycle: the driver.
type peer struct {
	*activation
	signal int
}

// notify counts the peer down, and wakes it when this node was the last it
// waited for.
func (p *peer) notify() error {
	if p.decrement(activationPending) != 0 {
		return nil
	}
	if !p.versioned {
		p.store(activationStatus, statusTriggered)
	} else if !p.compareAndSwap(activationStatus, statusNotTriggered, statusTriggered) {
		return nil
	}
	if _, err := unix.Write(p.signal, order.AppendUint64(nil, 1)); err != nil && err != unix.EAGAIN {
		return fmt.Errorf("signal the driver: %w", err)
	}
	return nil
}

func (p *peer) close() {
	p.unmap()
	_ = unix.Close(p.signal)
}
