package reconcile

import (
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/plexsphere/plexd/internal/api"
)

// StateDiff describes the drift between a desired NodeStateSnapshot (from the
// control plane) and the current locally-observed snapshot. The four flags of
// the pointer blocks (policy, bridge, state and reports) are presence-aware: a
// nil block and a populated block are distinct, so null on the wire ("not
// populated") drives convergence rather than a no-op. SharedSubnetsChanged is
// not: a nil and an empty shared_subnets list both mean no shared subnet.
// AreaChanged is presence-aware for the area block, whose null is a state,
// and not for the lists inside it.
type StateDiff struct {
	PeersToAdd    []api.SnapshotPeer
	PeersToRemove []string          // node IDs
	PeersToUpdate []api.SnapshotPeer // peers with changed fields

	PolicyChanged  bool
	BridgeChanged  bool
	StateChanged   bool
	ReportsChanged bool
	// SharedSubnetsChanged is true when the shared_subnets lists differ in
	// length, in a Subnet, or in a Bridges list compared in order, because
	// the order is the failover order. A nil and an empty list are equal, as
	// are a nil and an empty Bridges list.
	SharedSubnetsChanged bool
	// AreaChanged is true when one area block is nil and the other is not, or
	// when the two differ in ID, in Border, or in their routes compared in
	// order: in length, in an AreaID, or in a Prefixes or Via list compared
	// in order, because the order of Via is the order the node walks. A nil
	// and an empty Routes, Prefixes or Via list are equal.
	AreaChanged bool
}

// IsEmpty reports whether there is no drift at all.
func (d StateDiff) IsEmpty() bool {
	return len(d.PeersToAdd) == 0 &&
		len(d.PeersToRemove) == 0 &&
		len(d.PeersToUpdate) == 0 &&
		!d.PolicyChanged &&
		!d.BridgeChanged &&
		!d.StateChanged &&
		!d.ReportsChanged &&
		!d.SharedSubnetsChanged &&
		!d.AreaChanged
}

// Summary returns a compact human-readable description of the diff for the
// cycle log, e.g. "peers+1-0~2 policy bridge state reports shared_subnets
// area". Only changed parts are mentioned; an empty diff returns "none".
func (d StateDiff) Summary() string {
	if d.IsEmpty() {
		return "none"
	}
	var parts []string
	if len(d.PeersToAdd) > 0 || len(d.PeersToRemove) > 0 || len(d.PeersToUpdate) > 0 {
		parts = append(parts, fmt.Sprintf("peers+%d-%d~%d",
			len(d.PeersToAdd), len(d.PeersToRemove), len(d.PeersToUpdate)))
	}
	if d.PolicyChanged {
		parts = append(parts, "policy")
	}
	if d.BridgeChanged {
		parts = append(parts, "bridge")
	}
	if d.StateChanged {
		parts = append(parts, "state")
	}
	if d.ReportsChanged {
		parts = append(parts, "reports")
	}
	if d.SharedSubnetsChanged {
		parts = append(parts, "shared_subnets")
	}
	if d.AreaChanged {
		parts = append(parts, "area")
	}
	return strings.Join(parts, " ")
}

// ComputeDiff compares the desired snapshot from the control plane against the
// current local snapshot and returns a StateDiff describing what has changed.
func ComputeDiff(desired, current *api.NodeStateSnapshot) StateDiff {
	var diff StateDiff

	if desired == nil {
		return diff
	}

	cur := current
	if cur == nil {
		cur = &api.NodeStateSnapshot{}
	}

	diffPeers(desired.Peers, cur.Peers, &diff)
	diff.PolicyChanged = diffPolicy(desired.Policy, cur.Policy)
	// reflect.DeepEqual on the block pointers is already presence-aware: two
	// nils are equal, a nil and a populated block are not, and two populated
	// blocks compare by value.
	diff.BridgeChanged = !reflect.DeepEqual(desired.Bridge, cur.Bridge)
	diff.StateChanged = !reflect.DeepEqual(desired.State, cur.State)
	diff.ReportsChanged = !reflect.DeepEqual(desired.Reports, cur.Reports)
	diff.SharedSubnetsChanged = sharedSubnetsChanged(desired.SharedSubnets, cur.SharedSubnets)
	diff.AreaChanged = areaChanged(desired.Area, cur.Area)

	return diff
}

// areaChanged reports whether the area blocks differ. It is presence-aware: a
// nil block means the Areas do not shape the node, so nil against a block is
// a change, also against a block without routes. Two blocks compare by ID,
// Border and their routes in order, each route by AreaID and by its Prefixes
// and Via in order, because the order of Via is the order the node walks.
// slices.EqualFunc and slices.Equal compare lengths, so a nil and an empty
// list are equal: a pull that drops a list and one that carries [] read the
// same.
func areaChanged(desired, current *api.NodeStateArea) bool {
	if desired == nil || current == nil {
		return desired != current
	}
	return desired.ID != current.ID ||
		desired.Border != current.Border ||
		!slices.EqualFunc(desired.Routes, current.Routes, func(d, c api.NodeStateAreaRoute) bool {
			return d.AreaID == c.AreaID &&
				slices.Equal(d.Prefixes, c.Prefixes) &&
				slices.Equal(d.Via, c.Via)
		})
}

// sharedSubnetsChanged reports whether the shared_subnets lists differ. The
// entries compare in order, and each entry's Bridges in order, because the
// order is the failover order. slices.EqualFunc and slices.Equal compare
// lengths, so nil and empty are equal: a pull that drops the key and one that
// carries [] read the same.
func sharedSubnetsChanged(desired, current []api.NodeStateSharedSubnet) bool {
	return !slices.EqualFunc(desired, current, func(d, c api.NodeStateSharedSubnet) bool {
		return d.Subnet == c.Subnet && slices.Equal(d.Bridges, c.Bridges)
	})
}

func diffPeers(desired, current []api.SnapshotPeer, diff *StateDiff) {
	currentByID := make(map[string]api.SnapshotPeer, len(current))
	for _, p := range current {
		currentByID[p.NodeID] = p
	}

	desiredByID := make(map[string]struct{}, len(desired))
	for _, dp := range desired {
		desiredByID[dp.NodeID] = struct{}{}
		cp, exists := currentByID[dp.NodeID]
		if !exists {
			diff.PeersToAdd = append(diff.PeersToAdd, dp)
			continue
		}
		if peerChanged(dp, cp) {
			diff.PeersToUpdate = append(diff.PeersToUpdate, dp)
		}
	}

	for _, cp := range current {
		if _, exists := desiredByID[cp.NodeID]; !exists {
			diff.PeersToRemove = append(diff.PeersToRemove, cp.NodeID)
		}
	}
}

// peerChanged reports whether a field the WireGuard handler programs from
// differs. FallbackEndpoints and EndpointCandidates compare in order, because
// the order is the dial order, and RoutedSubnets in order, because the order
// is the order of the peer's allowed IPs; slices.Equal treats nil and empty as
// equal, so a pull that drops a field and one that carries [] read the same.
func peerChanged(desired, current api.SnapshotPeer) bool {
	return desired.MeshIP != current.MeshIP ||
		desired.PublicKey != current.PublicKey ||
		desired.Endpoint != current.Endpoint ||
		desired.FallbackEndpoint != current.FallbackEndpoint ||
		!slices.Equal(desired.FallbackEndpoints, current.FallbackEndpoints) ||
		!slices.Equal(desired.EndpointCandidates, current.EndpointCandidates) ||
		!slices.Equal(desired.RoutedSubnets, current.RoutedSubnets)
}

// diffPolicy is presence-aware. When both blocks are populated it compares ONLY
// the Fingerprint byte-for-byte: revision-only bumps and rule-array differences
// with equal fingerprints are NOT changes. The fingerprint is an opaque
// comparison key and is never re-derived from the rules.
func diffPolicy(desired, current *api.PolicySnapshot) bool {
	if desired == nil && current == nil {
		return false
	}
	if desired == nil || current == nil {
		return true
	}
	// An empty fingerprint is not a usable comparison key. If the control plane
	// omits it, "" == "" would read as "no change" forever and freeze the
	// firewall at the first applied revision. Treat a missing desired
	// fingerprint as always-changed so the ruleset keeps reconciling.
	if desired.Fingerprint == "" {
		return true
	}
	return desired.Fingerprint != current.Fingerprint
}
