package bridge

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/policy"
	"github.com/plexsphere/plexd/internal/reconcile"
)

// TransitRules is the firewall half of forwarding between Areas: the rule
// that decides, ahead of the compiled rules, what arrives on the mesh
// interface and leaves through it. *policy.Enforcer satisfies it.
type TransitRules interface {
	SetTransit(iface string, mode policy.TransitMode) error
}

// Compile-time check that the Enforcer is the TransitRules plexd up hands
// the forwarder.
var _ TransitRules = (*policy.Enforcer)(nil)

// areaForwardingState is the state AreaForwarder.Apply brings the Node into.
type areaForwardingState int

const (
	// areaUnset is the Node before Areas: no switch raised, TransitUnset.
	// A forwarder starts in it.
	areaUnset areaForwardingState = iota
	// areaForward is an acting border Node: TransitForward, the switch
	// raised.
	areaForward
	// areaBlock is a Node that applies Areas and is no acting border Node:
	// the switch put back, TransitBlock.
	areaBlock
)

// AreaForwarder makes a border Node of an Area forward between its peers,
// with the source unchanged and ahead of its compiled ruleset, and keeps
// every other Node that applies Areas from forwarding between them, as the
// "Areas" section of plexsphere's agent contract asks. It drives the
// forwarding switch of the mesh interface (TransitFlag) and the transit rule
// of the policy backend (TransitRules) from the area block of each pull.
//
// DECISION: the forwarding switch and the firewall rule live behind two
// small seams, TransitFlag in internal/bridge and policy.TransitController
// behind TransitRules in internal/policy, and this one type drives both from
// a reconcile handler of its own, AreaForwardingReconcileHandler (#220). The
// WireGuard manager learns nothing about forwarding: it programs the Area
// routes, and what a border Node does with a packet between two peers is a
// matter of the kernel's switch and the firewall alone.
//
// The documented limits that concern this type: with policy.enabled false
// plexd installs no rule, so the transit rule is never installed, the host's
// own firewall decides what a border Node forwards, and the ICMP redirects
// its kernel sends for a forwarded flow are not dropped. A plexd that is
// killed leaves a raised switch on the interface; the next run reads 1,
// cannot tell it from a switch the host or bridge mode raised, and never
// lowers it, so its rules decide what is forwarded.
//
// Whether the heartbeat declares area_forwarding is read on every Apply, so
// a Node that withdrew the feature, because its switch can no longer be
// written and reads 0, takes the block state with the next pull that marks
// it a border Node, and one that declared it again forwards with the next.
type AreaForwarder struct {
	flag        TransitFlag
	rules       TransitRules
	iface       string
	policyIface string
	declared    func() bool
	logger      *slog.Logger

	// mu guards every field below. Apply and Close hold it across their
	// calls, so a cycle the reconciler runs while plexd shuts down cannot
	// interleave with Close.
	mu sync.Mutex
	// state is the state the last Apply brought the Node into.
	state areaForwardingState
	// areaID is the Area of the pull that entered areaForward, which the
	// line that leaves it names.
	areaID string
	// warned is set while a run of pulls with border true on a forwarder
	// that did not declare the feature has been logged.
	warned bool
	// closed is set by Close. A closed forwarder makes no call.
	closed bool
	// dirty is set while the last Apply failed: the steps of it that
	// succeeded stay done, so the kernel may hold neither its old state nor
	// the new one, and the next Apply makes the calls of the state it asks
	// for whatever state is recorded.
	dirty bool
}

// NewAreaForwarder returns an AreaForwarder in the state of a Node before
// Areas: nothing raised, TransitUnset. A Node whose pulls carry no area
// block therefore makes no call. flag is the forwarding switch of iface,
// the mesh interface, and rules the policy backend whose rules are built for
// policyIface, the interface Sync and Withdraw take. declared tells whether
// plexd declares area_forwarding in its heartbeat; Apply calls it once per
// call, and while it returns false, or when it is nil, a pull's border true
// makes no border Node. Its log lines carry component=area.
func NewAreaForwarder(flag TransitFlag, rules TransitRules, iface, policyIface string, declared func() bool, logger *slog.Logger) *AreaForwarder {
	return &AreaForwarder{
		flag:        flag,
		rules:       rules,
		iface:       iface,
		policyIface: policyIface,
		declared:    declared,
		logger:      logger.With("component", "area"),
	}
}

// Apply brings the Node into the state area asks for, and makes no call
// when the Node is in it already and the last Apply did not fail:
//
//   - area is nil: RestoreTransit(iface), then SetTransit(policyIface,
//     TransitUnset). The Areas do not shape the Node, and its rules decide
//     what it forwards, as before Areas.
//   - area.Border is true and declared returns true:
//     SetTransit(policyIface, TransitForward), then RaiseTransit(iface). The
//     rule goes first, so the kernel never forwards under the compiled rules
//     alone.
//   - any other area: RestoreTransit(iface), then SetTransit(policyIface,
//     TransitBlock).
//
// A failed step is returned as "area forwarding: raise forwarding: %w",
// "area forwarding: restore forwarding: %w" or "area forwarding: set transit
// rules: %w", and the state is not recorded, so the reconciler, which
// applies a snapshot again after a failed handler, makes the same calls
// again. The steps that succeeded are not undone, so until an Apply
// succeeds every Apply makes the calls of the state it asks for, also of
// the state recorded before the failure: each step is safe to repeat,
// because SetTransit makes no call for the mode held, RaiseTransit writes
// only a switch at 0 and RestoreTransit only after a raise of its own. A
// failed SetTransit(TransitForward) skips the raise. A failed
// RestoreTransit does not skip the rule that follows it: a Node that cannot
// lower its switch still stops forwarding under the transit drop, or under
// its rules for a nil area, and the errors of both steps are joined.
//
// Entering the forward state logs "area forwarding enabled" at Info with
// interface and area_id, and leaving it "area forwarding disabled" with the
// area_id it was entered with; an Apply that repairs the state recorded
// logs neither. A pull with border true while declared returns false logs
// "area forwarding requested but not declared" at Warn with
// interface and area_id, once per run of such pulls; a pull without border
// true ends the run. After Close, Apply makes no call.
//
// DECISION: a Node that applies Areas and is no acting border Node gets an
// explicit drop for what arrives on the mesh interface and leaves through it
// (#220). The contract says such a Node forwards nothing between peers, and
// a bridge, whose kernel forwards for bridge mode, would otherwise leave
// that to its compiled rules, which match by address and may admit a packet
// between two peers. Only the nftables backend renders the drop: macOS and
// Windows have no TransitFlag, so plexd up builds no forwarder there, and
// their policy backends are no TransitController.
func (f *AreaForwarder) Apply(area *api.NodeStateArea) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}

	declared := f.declared != nil && f.declared()
	want := areaBlock
	switch {
	case area == nil:
		want = areaUnset
	case area.Border && declared:
		want = areaForward
	}
	if area != nil && area.Border && !declared {
		if !f.warned {
			f.warned = true
			f.logger.Warn("area forwarding requested but not declared",
				"interface", f.iface,
				"area_id", area.ID,
			)
		}
	} else {
		f.warned = false
	}
	if want == f.state && !f.dirty {
		return nil
	}

	var err error
	switch want {
	case areaForward:
		err = f.forward()
	case areaBlock:
		err = f.stop(policy.TransitBlock)
	default:
		err = f.stop(policy.TransitUnset)
	}
	if err != nil {
		f.dirty = true
		return err
	}
	f.dirty = false
	if want == f.state {
		return nil
	}

	if f.state == areaForward {
		f.logger.Info("area forwarding disabled",
			"interface", f.iface,
			"area_id", f.areaID,
		)
	}
	f.state = want
	if want == areaForward {
		f.areaID = area.ID
		f.logger.Info("area forwarding enabled",
			"interface", f.iface,
			"area_id", f.areaID,
		)
	}
	return nil
}

// forward installs the transit accept, then raises the switch.
func (f *AreaForwarder) forward() error {
	if err := f.rules.SetTransit(f.policyIface, policy.TransitForward); err != nil {
		return fmt.Errorf("area forwarding: set transit rules: %w", err)
	}
	if err := f.flag.RaiseTransit(f.iface); err != nil {
		return fmt.Errorf("area forwarding: raise forwarding: %w", err)
	}
	return nil
}

// stop puts the switch back, then sets the transit rules to mode, also when
// the switch could not be put back.
func (f *AreaForwarder) stop(mode policy.TransitMode) error {
	var errs []error
	if err := f.flag.RestoreTransit(f.iface); err != nil {
		errs = append(errs, fmt.Errorf("area forwarding: restore forwarding: %w", err))
	}
	if err := f.rules.SetTransit(f.policyIface, mode); err != nil {
		errs = append(errs, fmt.Errorf("area forwarding: set transit rules: %w", err))
	}
	return errors.Join(errs...)
}

// Close puts back the forwarding switch (RestoreTransit) and closes the
// forwarder, so an Apply after it makes no call: a cycle the reconciler runs
// while plexd shuts down must not raise the switch again, which is why the
// Enforcer has a closed flag too. It leaves the transit rules to the
// Enforcer's Teardown, which removes the chains. Leaving the forward state
// logs "area forwarding disabled". A failed restore is returned as "area
// forwarding: restore forwarding: %w"; the forwarder is closed all the same,
// and a second Close tries the restore again.
func (f *AreaForwarder) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	if err := f.flag.RestoreTransit(f.iface); err != nil {
		return fmt.Errorf("area forwarding: restore forwarding: %w", err)
	}
	if f.state == areaForward {
		f.logger.Info("area forwarding disabled",
			"interface", f.iface,
			"area_id", f.areaID,
		)
	}
	f.state = areaUnset
	return nil
}

// AreaForwardingReconcileHandler returns a reconcile.ReconcileHandler that
// hands the area block of the desired snapshot to f.Apply. A nil snapshot
// does nothing. A nil area block, also the one a withdrawal applies, puts
// the Node back into its state before Areas. The handler's error is Apply's,
// so the reconciler applies the snapshot again with its next cycle.
func AreaForwardingReconcileHandler(f *AreaForwarder) reconcile.ReconcileHandler {
	return func(_ context.Context, desired *api.NodeStateSnapshot, _ reconcile.StateDiff) error {
		if desired == nil {
			return nil
		}
		return f.Apply(desired.Area)
	}
}
