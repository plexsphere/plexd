package reconcile

import (
	"slices"
	"sync"

	"github.com/plexsphere/plexd/internal/api"
)

// stateSnapshot holds the last-known desired state received from the control
// plane: the peers, policy, bridge, state, reports, shared_subnets and area
// blocks, which ComputeDiff compares. No other block is stored. All access is
// protected by a sync.RWMutex so concurrent goroutines can safely read while
// the reconcile loop writes. Reachability is the node's own health projection,
// not desired state, so it is never stored. Neither is the signing key: a
// dispatch handler installs it on every pull, and there is nothing for the
// differ to converge on. Nor is the mesh address: like the signing key, a
// dispatch handler applies mesh_ip on every pull, so a step that failed is
// tried again on the next one. Nor is the secret inventory: the node API's
// dispatch handler hands it to the secret index on every pull. Nor are the
// mesh DNS names of the dns block: the mesh resolver's dispatch handler takes
// them on every pull. Nor is the failure-detection time: the WireGuard
// manager's dispatch handler takes it on every pull. Nor is the time server
// mark: the time server's dispatch handler takes it on every pull. Nor are the
// executions, sessions and hooks blocks: their dispatch handlers take them on
// every pull.
type stateSnapshot struct {
	mu            sync.RWMutex
	peers         []api.SnapshotPeer
	policy        *api.PolicySnapshot
	bridge        *api.BridgeSnapshot
	state         *api.NodeStateBlock
	reports       *api.NodeStateBlock
	sharedSubnets []api.NodeStateSharedSubnet
	area          *api.NodeStateArea
}

// NewStateSnapshot returns a new, empty snapshot.
func NewStateSnapshot() *stateSnapshot {
	return &stateSnapshot{}
}

// Get returns a deep copy of the current snapshot as an api.NodeStateSnapshot.
// It carries the stored Peers, Policy, Bridge, State, Reports, SharedSubnets
// and Area; every other block is not stored, so it is always nil, and MeshIP
// is always empty.
func (s *stateSnapshot) Get() api.NodeStateSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return api.NodeStateSnapshot{
		Peers:         copyPeers(s.peers),
		Policy:        copyPolicy(s.policy),
		Bridge:        copyBridge(s.bridge),
		State:         copyBlock(s.state),
		Reports:       copyBlock(s.reports),
		SharedSubnets: copySharedSubnets(s.sharedSubnets),
		Area:          copyArea(s.area),
	}
}

// Update atomically replaces the entire snapshot with the desired state.
// The snapshot stores deep copies of all blocks so that later mutations of
// the source do not affect the stored state.
func (s *stateSnapshot) Update(desired *api.NodeStateSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.peers = copyPeers(desired.Peers)
	s.policy = copyPolicy(desired.Policy)
	s.bridge = copyBridge(desired.Bridge)
	s.state = copyBlock(desired.State)
	s.reports = copyBlock(desired.Reports)
	s.sharedSubnets = copySharedSubnets(desired.SharedSubnets)
	s.area = copyArea(desired.Area)
}

// ---------------------------------------------------------------------------
// Deep-copy helpers
// ---------------------------------------------------------------------------

func copyPeers(src []api.SnapshotPeer) []api.SnapshotPeer {
	dst := slices.Clone(src)
	for i := range dst {
		dst[i].FallbackEndpoints = slices.Clone(src[i].FallbackEndpoints)
		dst[i].EndpointCandidates = slices.Clone(src[i].EndpointCandidates)
		dst[i].RoutedSubnets = slices.Clone(src[i].RoutedSubnets)
	}
	return dst
}

func copySharedSubnets(src []api.NodeStateSharedSubnet) []api.NodeStateSharedSubnet {
	dst := slices.Clone(src)
	for i := range dst {
		dst[i].Bridges = slices.Clone(src[i].Bridges)
	}
	return dst
}

// copyArea returns a deep copy of src: the routes and each route's Prefixes
// and Via. slices.Clone keeps a nil list nil and an empty one empty, so the
// copy reads as the block it was taken from.
func copyArea(src *api.NodeStateArea) *api.NodeStateArea {
	if src == nil {
		return nil
	}
	cp := *src
	cp.Routes = slices.Clone(src.Routes)
	for i := range cp.Routes {
		cp.Routes[i].Prefixes = slices.Clone(src.Routes[i].Prefixes)
		cp.Routes[i].Via = slices.Clone(src.Routes[i].Via)
	}
	return &cp
}

func copyPolicy(src *api.PolicySnapshot) *api.PolicySnapshot {
	return src.Clone()
}

func copyBridge(src *api.BridgeSnapshot) *api.BridgeSnapshot {
	if src == nil {
		return nil
	}
	return &api.BridgeSnapshot{
		Relay:        copyRelay(src.Relay),
		UserAccess:   copyUserAccess(src.UserAccess),
		Ingress:      copyIngress(src.Ingress),
		SiteToSite:   copySiteToSite(src.SiteToSite),
		DesktopRelay: copyDesktopRelay(src.DesktopRelay),
	}
}

// copyDesktopRelay returns a deep copy of src, its acme member included. A
// stored snapshot that dropped the block would make ComputeDiff report bridge
// drift on every pull that carries it.
func copyDesktopRelay(src *api.DesktopRelayConfig) *api.DesktopRelayConfig {
	if src == nil {
		return nil
	}
	cp := *src
	if src.ACME != nil {
		acme := *src.ACME
		cp.ACME = &acme
	}
	return &cp
}

func copyRelay(src *api.RelayConfig) *api.RelayConfig {
	if src == nil {
		return nil
	}
	cp := *src
	cp.Assignments = slices.Clone(src.Assignments)
	cp.RelayPeers = slices.Clone(src.RelayPeers)
	return &cp
}

func copyUserAccess(src *api.UserAccessConfig) *api.UserAccessConfig {
	if src == nil {
		return nil
	}
	cp := *src
	cp.Providers = slices.Clone(src.Providers)
	for i := range cp.Providers {
		cp.Providers[i].Devices = slices.Clone(src.Providers[i].Devices)
		cp.Providers[i].Rules = copyUserAccessRules(src.Providers[i].Rules)
	}
	return &cp
}

// copyUserAccessRules returns a deep copy of src, each rule's Ports included.
// slices.Clone keeps a nil list nil and an empty one empty, and the two differ:
// nil comes from a control plane that predates device rules, and an empty list
// allows a provider's devices nothing.
func copyUserAccessRules(src []api.UserAccessRule) []api.UserAccessRule {
	dst := slices.Clone(src)
	for i := range dst {
		if src[i].Ports != nil {
			ports := *src[i].Ports
			dst[i].Ports = &ports
		}
	}
	return dst
}

func copyIngress(src *api.IngressConfig) *api.IngressConfig {
	if src == nil {
		return nil
	}
	cp := *src
	cp.Rules = slices.Clone(src.Rules)
	for i, r := range cp.Rules {
		if r.ClientAuth != nil {
			ca := *r.ClientAuth
			cp.Rules[i].ClientAuth = &ca
		}
	}
	if src.ACME != nil {
		acme := *src.ACME
		cp.ACME = &acme
	}
	return &cp
}

func copySiteToSite(src *api.SiteToSiteConfig) *api.SiteToSiteConfig {
	if src == nil {
		return nil
	}
	cp := *src
	cp.Tunnels = slices.Clone(src.Tunnels)
	for i := range cp.Tunnels {
		cp.Tunnels[i].AllowedSubnets = slices.Clone(src.Tunnels[i].AllowedSubnets)
	}
	return &cp
}

func copyBlock(src *api.NodeStateBlock) *api.NodeStateBlock {
	if src == nil {
		return nil
	}
	return &api.NodeStateBlock{
		Metadata: slices.Clone(src.Metadata),
		Data:     slices.Clone(src.Data),
		Reports:  slices.Clone(src.Reports),
	}
}
