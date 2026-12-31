package reconcile

import (
	"encoding/json"
	"reflect"
	"sync"
	"testing"

	"github.com/plexsphere/plexd/internal/api"
)

func sampleSnapshot() *api.NodeStateSnapshot {
	return &api.NodeStateSnapshot{
		MeshIP: "10.0.0.9",
		Peers: []api.SnapshotPeer{
			{NodeID: "node-1", PublicKey: "pk-1", MeshIP: "10.0.0.1", FallbackEndpoint: "1.2.3.4:51820", FallbackEndpoints: []string{"1.2.3.4:51820", "5.6.7.8:51820"}, EndpointCandidates: []string{"10.0.0.5:51820"}, RoutedSubnets: []string{"10.20.0.0/16"}},
		},
		// Populated so the never-stored assertions below bite instead of holding
		// vacuously against a fixture that never carried the block.
		Reachability: json.RawMessage(`{"state":"never_reported","changed_at":"2026-01-01T00:00:00Z"}`),
		Policy: &api.PolicySnapshot{
			RevisionID:  "rev-1",
			Fingerprint: "fp-1",
			Rules: []api.PolicyRule{
				{Protocol: "tcp", SourceCIDR: "10.0.0.0/24", DestinationCIDR: "0.0.0.0/0", Ports: &api.PortRange{From: 443, To: 443}},
			},
			Revisions: []api.PolicyRevisionRef{{PolicyID: "pol-1", RevisionID: "rev-1"}},
		},
		Bridge: &api.BridgeSnapshot{
			UserAccess: &api.UserAccessConfig{
				Enabled: true,
				Providers: []api.UserAccessProvider{
					{
						ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", Slug: "field-team", Kind: api.UserAccessKindWireGuard,
						ListenPort: 51821, AddressPool: "10.100.0.0/24", MaxDevices: 64,
						Devices: []api.UserAccessDevice{{ID: "dev-1", Slug: "alice-laptop", PublicKey: "ua-1", Address: "10.100.0.2"}},
					},
				},
			},
			SiteToSite: &api.SiteToSiteConfig{
				Enabled: true,
				Tunnels: []api.SiteToSiteTunnel{
					{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", Slug: "branch", Kind: api.SiteToSiteKindWireGuard, RemoteHost: "203.0.113.1", RemotePort: 51820, AllowedSubnets: []string{"172.16.0.0/16", "172.17.0.0/16"}},
				},
			},
		},
		State: &api.NodeStateBlock{
			Metadata: []api.StateEntry{{Key: "env", Value: "prod"}},
			Data:     []api.StateEntry{{Key: "app/config", Value: "x"}},
			Reports:  []api.StateEntry{},
		},
		Reports: &api.NodeStateBlock{
			Metadata: []api.StateEntry{{Key: "env", Value: "prod"}},
			Data:     []api.StateEntry{},
			Reports:  []api.StateEntry{},
		},
		Secrets:          &[]api.NodeStateSecret{{Name: "db-password", Version: 2}},
		FailureDetection: json.RawMessage(`{"detect_after_seconds":15}`),
	}
}

func TestStateSnapshot_InitiallyEmpty(t *testing.T) {
	snap := NewStateSnapshot()
	got := snap.Get()

	if got.Peers != nil {
		t.Errorf("expected nil Peers, got %v", got.Peers)
	}
	if got.Policy != nil {
		t.Errorf("expected nil Policy, got %v", got.Policy)
	}
	if got.Bridge != nil {
		t.Errorf("expected nil Bridge, got %v", got.Bridge)
	}
	if got.State != nil {
		t.Errorf("expected nil State, got %v", got.State)
	}
	if got.Reports != nil {
		t.Errorf("expected nil Reports, got %v", got.Reports)
	}
	if got.Area != nil {
		t.Errorf("expected nil Area, got %+v", got.Area)
	}
	// Reachability is never stored.
	if got.Reachability != nil {
		t.Errorf("expected nil Reachability, got %v", got.Reachability)
	}
}

func TestStateSnapshot_Update(t *testing.T) {
	snap := NewStateSnapshot()
	snap.Update(sampleSnapshot())

	got := snap.Get()

	if len(got.Peers) != 1 || got.Peers[0].NodeID != "node-1" {
		t.Fatalf("Peers mismatch: %+v", got.Peers)
	}
	if got.Policy == nil || got.Policy.Fingerprint != "fp-1" {
		t.Fatalf("Policy mismatch: %+v", got.Policy)
	}
	if len(got.Policy.Rules) != 1 || got.Policy.Rules[0].Ports == nil || got.Policy.Rules[0].Ports.From != 443 {
		t.Fatalf("Policy rules mismatch: %+v", got.Policy.Rules)
	}
	if got.Bridge == nil || got.Bridge.UserAccess == nil || len(got.Bridge.UserAccess.Providers) != 1 {
		t.Fatalf("Bridge mismatch: %+v", got.Bridge)
	}
	if got.State == nil || len(got.State.Metadata) != 1 || got.State.Metadata[0].Value != "prod" {
		t.Fatalf("State mismatch: %+v", got.State)
	}
	if got.Reports == nil || len(got.Reports.Metadata) != 1 {
		t.Fatalf("Reports mismatch: %+v", got.Reports)
	}
	// Reachability is not desired state.
	if got.Reachability != nil {
		t.Errorf("expected nil Reachability after update, got %v", got.Reachability)
	}
	// Neither is the secret inventory: the node API's dispatch handler
	// consumes it on every pull.
	if got.Secrets != nil {
		t.Errorf("expected nil Secrets after update, got %v", got.Secrets)
	}
	// Nor is the failure-detection time: the WireGuard manager's dispatch
	// handler takes it on every pull.
	if got.FailureDetection != nil {
		t.Errorf("expected nil FailureDetection after update, got %s", got.FailureDetection)
	}
	// Nor is the mesh address: its dispatch handler applies it on every pull.
	if got.MeshIP != "" {
		t.Errorf("expected empty MeshIP after update, got %q", got.MeshIP)
	}
}

func TestStateSnapshot_UpdateCopiesData(t *testing.T) {
	snap := NewStateSnapshot()
	desired := sampleSnapshot()
	snap.Update(desired)

	// Mutate the source after Update — snapshot must be unaffected.
	desired.Peers[0].NodeID = "mutated"
	desired.Peers[0].FallbackEndpoints[0] = "mutated"
	desired.Peers[0].EndpointCandidates[0] = "mutated"
	desired.Peers[0].RoutedSubnets[0] = "mutated"
	desired.Policy.Rules[0].SourceCIDR = "mutated"
	desired.Policy.Rules[0].Ports.From = 8443
	desired.Policy.Revisions[0].RevisionID = "mutated"
	desired.Bridge.UserAccess.Providers[0].Devices[0].Address = "mutated"
	desired.Bridge.SiteToSite.Tunnels[0].AllowedSubnets[0] = "mutated"
	desired.State.Metadata[0].Value = "mutated"
	desired.Reports.Metadata[0].Value = "mutated"

	got := snap.Get()

	if got.Peers[0].NodeID == "mutated" {
		t.Error("Peers were not copied on Update")
	}
	if got.Peers[0].FallbackEndpoints[0] == "mutated" {
		t.Error("Peer fallback endpoints were not copied on Update")
	}
	if got.Peers[0].EndpointCandidates[0] == "mutated" {
		t.Error("Peer endpoint candidates were not copied on Update")
	}
	if got.Peers[0].RoutedSubnets[0] == "mutated" {
		t.Error("Peer routed subnets were not copied on Update")
	}
	if got.Policy.Rules[0].SourceCIDR == "mutated" {
		t.Error("Policy rules were not copied on Update")
	}
	if got.Policy.Rules[0].Ports.From == 8443 {
		t.Error("Policy rule port range pointer was not deep-copied on Update")
	}
	if len(got.Policy.Revisions) != 1 || got.Policy.Revisions[0].RevisionID != "rev-1" {
		t.Errorf("Policy revisions = %+v, want the stored [{pol-1 rev-1}] unaffected by the source", got.Policy.Revisions)
	}
	if got.Bridge.UserAccess.Providers[0].Devices[0].Address == "mutated" {
		t.Error("Bridge user access devices were not copied on Update")
	}
	if got.Bridge.SiteToSite.Tunnels[0].AllowedSubnets[0] == "mutated" {
		t.Error("Bridge site-to-site allowed subnets were not copied on Update")
	}
	if got.State.Metadata[0].Value == "mutated" {
		t.Error("State block was not copied on Update")
	}
	if got.Reports.Metadata[0].Value == "mutated" {
		t.Error("Reports block was not copied on Update")
	}
}

func TestStateSnapshot_GetReturnsCopy(t *testing.T) {
	snap := NewStateSnapshot()
	snap.Update(sampleSnapshot())

	got := snap.Get()

	// Mutate the returned value — snapshot must be unaffected.
	got.Peers[0].NodeID = "mutated"
	got.Peers[0].FallbackEndpoints[0] = "mutated"
	got.Peers[0].EndpointCandidates[0] = "mutated"
	got.Peers[0].RoutedSubnets[0] = "mutated"
	got.Policy.Rules[0].SourceCIDR = "mutated"
	got.Policy.Rules[0].Ports.To = 8443
	got.Bridge.UserAccess.Providers[0].Devices[0].Address = "mutated"
	got.Bridge.SiteToSite.Tunnels[0].AllowedSubnets[1] = "mutated"
	got.State.Metadata[0].Value = "mutated"

	got2 := snap.Get()

	if got2.Peers[0].NodeID == "mutated" {
		t.Error("Get did not return a copy of Peers")
	}
	if got2.Peers[0].FallbackEndpoints[0] == "mutated" {
		t.Error("Get did not return a copy of the peer fallback endpoints")
	}
	if got2.Peers[0].EndpointCandidates[0] == "mutated" {
		t.Error("Get did not return a copy of the peer endpoint candidates")
	}
	if got2.Peers[0].RoutedSubnets[0] == "mutated" {
		t.Error("Get did not return a copy of the peer routed subnets")
	}
	if got2.Policy.Rules[0].SourceCIDR == "mutated" {
		t.Error("Get did not return a copy of Policy rules")
	}
	if got2.Policy.Rules[0].Ports.To == 8443 {
		t.Error("Get did not deep-copy the port range pointer")
	}
	if got2.Bridge.UserAccess.Providers[0].Devices[0].Address == "mutated" {
		t.Error("Get did not return a copy of Bridge user access devices")
	}
	if got2.Bridge.SiteToSite.Tunnels[0].AllowedSubnets[1] == "mutated" {
		t.Error("Get did not return a copy of Bridge site-to-site allowed subnets")
	}
	if got2.State.Metadata[0].Value == "mutated" {
		t.Error("Get did not return a copy of the State block")
	}
}

// TestStateSnapshot_CopiesIngressACME proves copyIngress clones the block's
// acme member on both Update and Get, so a stored snapshot never aliases the
// pulled one.
func TestStateSnapshot_CopiesIngressACME(t *testing.T) {
	snap := NewStateSnapshot()
	desired := &api.NodeStateSnapshot{
		Bridge: &api.BridgeSnapshot{
			Ingress: &api.IngressConfig{
				Rules: []api.IngressRule{{ID: "r1", Slug: "api", ListenPort: 443, Mode: api.IngressModeACME, SNIHost: "api.example.com"}},
				ACME:  &api.IngressACME{DirectoryURL: "https://ca.example/dir", ContactEmail: "ops@example.com"},
			},
		},
	}
	snap.Update(desired)

	got := snap.Get()
	if diff := ComputeDiff(desired, &got); diff.BridgeChanged {
		t.Fatalf("stored ingress = %+v, want %+v", got.Bridge.Ingress, desired.Bridge.Ingress)
	}

	// Mutate the source after Update — snapshot must be unaffected.
	desired.Bridge.Ingress.ACME.DirectoryURL = "https://mutated.example/dir"
	if got2 := snap.Get(); got2.Bridge.Ingress.ACME.DirectoryURL != "https://ca.example/dir" {
		t.Error("the ingress acme member was not copied on Update")
	}

	// Mutate the returned value — snapshot must be unaffected.
	got.Bridge.Ingress.ACME.ContactEmail = "mutated@example.com"
	if got3 := snap.Get(); got3.Bridge.Ingress.ACME.ContactEmail != "ops@example.com" {
		t.Error("Get did not return a copy of the ingress acme member")
	}
}

// TestStateSnapshot_CopiesDesktopRelay proves copyBridge keeps the
// desktop_relay child, so a pull that carries it again reads as no bridge
// drift, and clones the child and its acme member on both Update and Get. A
// changed host, a block that went away and a block without acme are drift.
func TestStateSnapshot_CopiesDesktopRelay(t *testing.T) {
	block := func() *api.DesktopRelayConfig {
		return &api.DesktopRelayConfig{
			Host: "relay.example.com",
			ACME: &api.IngressACME{DirectoryURL: "https://ca.example/dir", ContactEmail: "ops@example.com"},
		}
	}
	snap := NewStateSnapshot()
	desired := &api.NodeStateSnapshot{Bridge: &api.BridgeSnapshot{DesktopRelay: block()}}
	snap.Update(desired)

	got := snap.Get()
	if diff := ComputeDiff(desired, &got); diff.BridgeChanged {
		t.Fatalf("stored desktop relay = %+v, want %+v", got.Bridge.DesktopRelay, desired.Bridge.DesktopRelay)
	}
	if got.Bridge.DesktopRelay == desired.Bridge.DesktopRelay || got.Bridge.DesktopRelay.ACME == desired.Bridge.DesktopRelay.ACME {
		t.Error("the stored desktop relay shares memory with the pulled block")
	}

	// Mutate the source after Update — snapshot must be unaffected.
	desired.Bridge.DesktopRelay.Host = "mutated.example.com"
	desired.Bridge.DesktopRelay.ACME.DirectoryURL = "https://mutated.example/dir"
	got2 := snap.Get()
	if got2.Bridge.DesktopRelay.Host != "relay.example.com" {
		t.Error("the desktop relay block was not copied on Update")
	}
	if got2.Bridge.DesktopRelay.ACME.DirectoryURL != "https://ca.example/dir" {
		t.Error("the desktop relay's acme member was not copied on Update")
	}

	// Mutate the returned value — snapshot must be unaffected.
	got.Bridge.DesktopRelay.ACME.ContactEmail = "mutated@example.com"
	if got3 := snap.Get(); got3.Bridge.DesktopRelay.ACME.ContactEmail != "ops@example.com" {
		t.Error("Get did not return a copy of the desktop relay's acme member")
	}

	stored := snap.Get()
	for _, tc := range []struct {
		name string
		next *api.DesktopRelayConfig
	}{
		{"another host", &api.DesktopRelayConfig{Host: "relay2.example.com", ACME: block().ACME}},
		{"no acme", &api.DesktopRelayConfig{Host: "relay.example.com"}},
		{"no block", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := &api.NodeStateSnapshot{Bridge: &api.BridgeSnapshot{DesktopRelay: tc.next}}
			if diff := ComputeDiff(next, &stored); !diff.BridgeChanged {
				t.Errorf("BridgeChanged = false for desktop relay %+v after %+v, want true", tc.next, stored.Bridge.DesktopRelay)
			}
		})
	}

	// A block without acme is kept without it.
	bare := &api.NodeStateSnapshot{Bridge: &api.BridgeSnapshot{DesktopRelay: &api.DesktopRelayConfig{Host: "relay.example.com"}}}
	snap.Update(bare)
	got4 := snap.Get()
	if got4.Bridge.DesktopRelay == nil || got4.Bridge.DesktopRelay.ACME != nil {
		t.Errorf("stored desktop relay = %+v, want the host without acme", got4.Bridge.DesktopRelay)
	}
	if diff := ComputeDiff(bare, &got4); diff.BridgeChanged {
		t.Errorf("BridgeChanged = true for the stored block without acme, want false")
	}
}

// TestStateSnapshot_CopiesIngressClientAuth proves copyIngress clones each
// rule's client_auth member on both Update and Get, so a stored rule never
// shares its ClientAuth pointer with the rule it was copied from, and keeps a
// rule without the member without it.
func TestStateSnapshot_CopiesIngressClientAuth(t *testing.T) {
	const bundle = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU…\n-----END CERTIFICATE-----\n"
	snap := NewStateSnapshot()
	desired := &api.NodeStateSnapshot{
		Bridge: &api.BridgeSnapshot{
			Ingress: &api.IngressConfig{
				Enabled: true,
				Rules: []api.IngressRule{
					{ID: "r1", Slug: "api", ListenPort: 443, Mode: api.IngressModeACME, SNIHost: "api.example.com", ClientAuth: &api.IngressClientAuth{CABundle: bundle}},
					{ID: "r2", Slug: "web", ListenPort: 443, Mode: api.IngressModeTerminate, SNIHost: "web.example.com", CertificateSecretName: "web-cert"},
				},
			},
		},
	}
	snap.Update(desired)

	got := snap.Get()
	if diff := ComputeDiff(desired, &got); diff.BridgeChanged {
		t.Fatalf("stored ingress = %+v, want %+v", got.Bridge.Ingress, desired.Bridge.Ingress)
	}
	if got.Bridge.Ingress.Rules[0].ClientAuth == desired.Bridge.Ingress.Rules[0].ClientAuth {
		t.Error("the stored rule shares its ClientAuth pointer with the pulled rule")
	}
	if got.Bridge.Ingress.Rules[1].ClientAuth != nil {
		t.Errorf("rule web ClientAuth = %+v, want nil", got.Bridge.Ingress.Rules[1].ClientAuth)
	}

	// A change of the source after Update leaves the snapshot as it was.
	desired.Bridge.Ingress.Rules[0].ClientAuth.CABundle = "mutated"
	if got2 := snap.Get(); got2.Bridge.Ingress.Rules[0].ClientAuth.CABundle != bundle {
		t.Error("the ingress rule's client_auth member was not copied on Update")
	}

	// A change of a value Get returned leaves the snapshot as it was.
	got.Bridge.Ingress.Rules[0].ClientAuth.CABundle = "mutated"
	got2 := snap.Get()
	if got2.Bridge.Ingress.Rules[0].ClientAuth.CABundle != bundle {
		t.Error("Get did not return a copy of the ingress rule's client_auth member")
	}
	if got2.Bridge.Ingress.Rules[0].ClientAuth == got.Bridge.Ingress.Rules[0].ClientAuth {
		t.Error("two results of Get share a rule's ClientAuth pointer")
	}
}

// TestStateSnapshot_CopiesRelayAssignments proves copyRelay clones the relay
// assignments on both Update and Get, and keeps an empty list empty: a nil
// copy of the [] a pull decodes would make ComputeDiff report bridge drift on
// every pull.
func TestStateSnapshot_CopiesRelayAssignments(t *testing.T) {
	snap := NewStateSnapshot()
	desired := &api.NodeStateSnapshot{
		Bridge: &api.BridgeSnapshot{
			Relay: &api.RelayConfig{
				Enabled:    true,
				ListenPort: 51821,
				Assignments: []api.RelayAssignment{
					{PeerNodeID: "node-1", FallbackEndpoint: "203.0.113.50", FallbackEndpointPort: 51821},
				},
			},
		},
	}
	snap.Update(desired)

	got := snap.Get()
	if diff := ComputeDiff(desired, &got); diff.BridgeChanged {
		t.Fatalf("stored relay = %+v, want %+v", got.Bridge.Relay, desired.Bridge.Relay)
	}

	// Mutate the source after Update — snapshot must be unaffected.
	desired.Bridge.Relay.Assignments[0].PeerNodeID = "mutated"
	if got2 := snap.Get(); got2.Bridge.Relay.Assignments[0].PeerNodeID == "mutated" {
		t.Error("Relay assignments were not copied on Update")
	}

	// Mutate the returned value — snapshot must be unaffected.
	got.Bridge.Relay.Assignments[0].FallbackEndpoint = "mutated"
	if got3 := snap.Get(); got3.Bridge.Relay.Assignments[0].FallbackEndpoint == "mutated" {
		t.Error("Get did not return a copy of the relay assignments")
	}

	empty := &api.NodeStateSnapshot{
		Bridge: &api.BridgeSnapshot{
			Relay: &api.RelayConfig{ListenPort: 51821, Assignments: []api.RelayAssignment{}},
		},
	}
	snap.Update(empty)
	got = snap.Get()
	if got.Bridge.Relay.Assignments == nil {
		t.Error("empty relay assignments were copied to nil, want an empty non-nil slice")
	}
	if diff := ComputeDiff(empty, &got); diff.BridgeChanged {
		t.Error("an unchanged relay block with no assignments reads as bridge drift")
	}
}

// TestStateSnapshot_CopiesRelayPeers proves copyRelay clones the relay peers
// on both Update and Get, so a caller can change the RelayPeers of a copy
// without changing the stored state, and keeps an empty list empty: a nil
// copy of the [] a pull decodes would make ComputeDiff report bridge drift on
// every pull.
func TestStateSnapshot_CopiesRelayPeers(t *testing.T) {
	served := func() []api.RelayPeer {
		return []api.RelayPeer{
			{NodeID: "node-b1", PublicKey: "pk-b1"},
			{NodeID: "node-c1", PublicKey: "pk-c1"},
		}
	}
	snap := NewStateSnapshot()
	desired := &api.NodeStateSnapshot{
		Bridge: &api.BridgeSnapshot{
			Relay: &api.RelayConfig{Enabled: true, ListenPort: 51821, Assignments: []api.RelayAssignment{}, RelayPeers: served()},
		},
	}
	snap.Update(desired)

	got := snap.Get()
	if diff := ComputeDiff(desired, &got); diff.BridgeChanged {
		t.Fatalf("stored relay = %+v, want %+v", got.Bridge.Relay, desired.Bridge.Relay)
	}

	// Mutate the source after Update: the snapshot must be unaffected.
	desired.Bridge.Relay.RelayPeers[0].PublicKey = "mutated"
	if got2 := snap.Get(); !reflect.DeepEqual(got2.Bridge.Relay.RelayPeers, served()) {
		t.Errorf("stored relay peers = %+v after mutating the source, want %+v", got2.Bridge.Relay.RelayPeers, served())
	}

	// Mutate the returned value: the snapshot must be unaffected.
	got.Bridge.Relay.RelayPeers[1].NodeID = "mutated"
	if got3 := snap.Get(); !reflect.DeepEqual(got3.Bridge.Relay.RelayPeers, served()) {
		t.Errorf("stored relay peers = %+v after mutating a copy, want %+v", got3.Bridge.Relay.RelayPeers, served())
	}

	empty := &api.NodeStateSnapshot{
		Bridge: &api.BridgeSnapshot{
			Relay: &api.RelayConfig{ListenPort: 51821, Assignments: []api.RelayAssignment{}, RelayPeers: []api.RelayPeer{}},
		},
	}
	snap.Update(empty)
	got = snap.Get()
	if got.Bridge.Relay.RelayPeers == nil {
		t.Error("empty relay peers were copied to nil, want an empty non-nil slice")
	}
	if diff := ComputeDiff(empty, &got); diff.BridgeChanged {
		t.Error("an unchanged relay block with no relay peers reads as bridge drift")
	}
}

// TestStateSnapshot_CopiesArea proves copyArea clones the area block, its
// routes and each route's Prefixes and Via on both Update and Get, so a caller
// can change the Area of a copy without changing the stored state.
func TestStateSnapshot_CopiesArea(t *testing.T) {
	served := func() *api.NodeStateArea {
		return &api.NodeStateArea{
			ID:     "area-a",
			Border: true,
			Routes: []api.NodeStateAreaRoute{
				{AreaID: "area-b", Prefixes: []string{"10.61.0.0/16", "10.99.0.9/32"}, Via: []string{"border-1", "border-2"}},
				{AreaID: "area-c", Prefixes: []string{"10.62.0.0/16"}, Via: []string{"border-2"}},
			},
		}
	}
	snap := NewStateSnapshot()
	desired := &api.NodeStateSnapshot{Area: served()}
	snap.Update(desired)

	got := snap.Get()
	if !reflect.DeepEqual(got.Area, served()) {
		t.Fatalf("stored area = %+v, want %+v", got.Area, served())
	}
	if diff := ComputeDiff(desired, &got); !diff.IsEmpty() {
		t.Fatalf("diff against the stored area = %s, want none", diff.Summary())
	}

	// Mutate the source after Update: the snapshot must be unaffected.
	desired.Area.ID = "mutated"
	desired.Area.Routes[0].Prefixes[0] = "mutated"
	desired.Area.Routes[1].Via[0] = "mutated"
	if got2 := snap.Get(); !reflect.DeepEqual(got2.Area, served()) {
		t.Errorf("stored area = %+v after mutating the source, want %+v", got2.Area, served())
	}

	// Mutate the returned value: the snapshot must be unaffected.
	got.Area.Border = false
	got.Area.Routes[0].AreaID = "mutated"
	got.Area.Routes[0].Prefixes[1] = "mutated"
	got.Area.Routes[0].Via[1] = "mutated"
	got.Area.Routes[1].Prefixes = append(got.Area.Routes[1].Prefixes, "mutated")
	if got3 := snap.Get(); !reflect.DeepEqual(got3.Area, served()) {
		t.Errorf("stored area = %+v after mutating a copy, want %+v", got3.Area, served())
	}
	if got4 := snap.Get(); got4.Area == got.Area {
		t.Error("two results of Get share the Area pointer")
	}

	// A pull with a nil block replaces the stored one: null is a state.
	snap.Update(&api.NodeStateSnapshot{})
	if got5 := snap.Get(); got5.Area != nil {
		t.Errorf("stored area after a pull without one = %+v, want nil", got5.Area)
	}
}

// TestStateSnapshot_CopiesUserAccessDevices proves copyUserAccess clones each
// provider and its devices on both Update and Get, so mutating a copied
// provider's device leaves the stored snapshot unchanged, and keeps an empty
// device list empty: a nil copy of the [] a pull decodes would make
// ComputeDiff report bridge drift on every pull.
func TestStateSnapshot_CopiesUserAccessDevices(t *testing.T) {
	snap := NewStateSnapshot()
	desired := &api.NodeStateSnapshot{
		Bridge: &api.BridgeSnapshot{
			UserAccess: &api.UserAccessConfig{
				Enabled: true,
				Providers: []api.UserAccessProvider{
					{
						ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", Slug: "field-team", Kind: api.UserAccessKindWireGuard,
						ListenPort: 51821, AddressPool: "10.99.0.0/24", MaxDevices: 64,
						Devices: []api.UserAccessDevice{
							{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1", Slug: "alice-laptop", PublicKey: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", Address: "10.99.0.2"},
						},
					},
					{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2", Slug: "tailnet", Kind: api.UserAccessKindTailscale, AuthSecretName: "ts-join"},
				},
			},
		},
	}
	snap.Update(desired)

	got := snap.Get()
	if diff := ComputeDiff(desired, &got); diff.BridgeChanged {
		t.Fatalf("stored user access = %+v, want %+v", got.Bridge.UserAccess, desired.Bridge.UserAccess)
	}

	// Mutate the source after Update: the snapshot must be unaffected.
	desired.Bridge.UserAccess.Providers[0].Devices[0].Address = "10.99.0.9"
	desired.Bridge.UserAccess.Providers[1].AuthSecretName = "mutated"
	if got2 := snap.Get(); got2.Bridge.UserAccess.Providers[0].Devices[0].Address != "10.99.0.2" {
		t.Error("user access devices were not copied on Update")
	} else if got2.Bridge.UserAccess.Providers[1].AuthSecretName != "ts-join" {
		t.Error("user access providers were not copied on Update")
	}

	// Mutate a device of the returned copy: the snapshot must be unaffected.
	got.Bridge.UserAccess.Providers[0].Devices[0].PublicKey = "mutated"
	got.Bridge.UserAccess.Providers[0].Devices = append(got.Bridge.UserAccess.Providers[0].Devices, api.UserAccessDevice{ID: "extra"})
	got3 := snap.Get()
	if devices := got3.Bridge.UserAccess.Providers[0].Devices; len(devices) != 1 || devices[0].PublicKey != "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=" {
		t.Errorf("stored devices = %+v after mutating a copy, want the one device unchanged", devices)
	}

	empty := &api.NodeStateSnapshot{
		Bridge: &api.BridgeSnapshot{
			UserAccess: &api.UserAccessConfig{
				Enabled:   true,
				Providers: []api.UserAccessProvider{{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", Kind: api.UserAccessKindWireGuard, Devices: []api.UserAccessDevice{}}},
			},
		},
	}
	snap.Update(empty)
	got = snap.Get()
	if got.Bridge.UserAccess.Providers[0].Devices == nil {
		t.Error("an empty device list was copied to nil, want an empty non-nil slice")
	}
	if diff := ComputeDiff(empty, &got); diff.BridgeChanged {
		t.Error("an unchanged user access block with no devices reads as bridge drift")
	}
}

// TestStateSnapshot_CopiesUserAccessRules proves copyUserAccess clones each
// provider's device rules and each rule's Ports on both Update and Get, so
// changing a copied rule leaves the stored one unchanged, and keeps a nil list
// nil and an empty one empty: a copy that turned one into the other would make
// ComputeDiff report bridge drift on every pull.
func TestStateSnapshot_CopiesUserAccessRules(t *testing.T) {
	served := func() []api.UserAccessProvider {
		return []api.UserAccessProvider{
			{
				ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", Slug: "field-team", Kind: api.UserAccessKindWireGuard,
				Rules: []api.UserAccessRule{
					{DeviceID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1", Protocol: "tcp", DestinationCIDR: "10.42.0.7/32", Ports: &api.PortRange{From: 443, To: 443}, Log: true},
					{Protocol: "icmp", DestinationCIDR: "10.42.0.0/16"},
				},
			},
			{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2", Slug: "tailnet", Kind: api.UserAccessKindTailscale, Rules: []api.UserAccessRule{}},
			{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e3", Slug: "without-rules", Kind: api.UserAccessKindNetbird},
		}
	}
	snap := NewStateSnapshot()
	// check compares the stored providers with the served ones. DeepEqual tells
	// a nil list from an empty one and compares Ports by value.
	check := func(when string) {
		t.Helper()
		if got := snap.Get().Bridge.UserAccess.Providers; !reflect.DeepEqual(got, served()) {
			gotJSON, _ := json.Marshal(got)
			wantJSON, _ := json.Marshal(served())
			t.Errorf("stored providers after %s =\n  %s\nwant\n  %s", when, gotJSON, wantJSON)
		}
	}

	desired := &api.NodeStateSnapshot{
		Bridge: &api.BridgeSnapshot{UserAccess: &api.UserAccessConfig{Enabled: true, Providers: served()}},
	}
	snap.Update(desired)
	check("Update")
	got := snap.Get()
	if diff := ComputeDiff(desired, &got); diff.BridgeChanged {
		t.Error("an unchanged user access block with device rules reads as bridge drift")
	}

	// Mutate the source after Update: the snapshot must be unaffected.
	desired.Bridge.UserAccess.Providers[0].Rules[0].Ports.From = 1
	desired.Bridge.UserAccess.Providers[0].Rules[1].DestinationCIDR = "mutated"
	check("mutating the source")

	// Mutate the rules of the returned copy: the snapshot must be unaffected.
	got.Bridge.UserAccess.Providers[0].Rules[0].Ports.To = 65535
	got.Bridge.UserAccess.Providers[0].Rules[1].Protocol = "mutated"
	check("mutating a copy")
}

// TestStateSnapshot_CopiesSharedSubnets proves copySharedSubnets clones the
// entries and each entry's Bridges on both Update and Get, the Acceptance
// Criterion "mutate a Bridges slice after Update and read the stored snapshot
// unchanged".
func TestStateSnapshot_CopiesSharedSubnets(t *testing.T) {
	served := func() []api.NodeStateSharedSubnet {
		return []api.NodeStateSharedSubnet{
			{Subnet: "10.20.0.0/16", Bridges: []string{"bridge-a", "bridge-b"}},
			{Subnet: "10.21.0.0/16", Bridges: []string{"bridge-b", "bridge-a"}},
		}
	}
	snap := NewStateSnapshot()
	desired := &api.NodeStateSnapshot{SharedSubnets: served()}
	snap.Update(desired)

	got := snap.Get()
	if !reflect.DeepEqual(got.SharedSubnets, served()) {
		t.Fatalf("stored shared subnets = %+v, want %+v", got.SharedSubnets, served())
	}

	// Mutate the source after Update: the snapshot must be unaffected.
	desired.SharedSubnets[0].Bridges[0] = "mutated"
	desired.SharedSubnets[1].Subnet = "mutated"
	if got2 := snap.Get(); !reflect.DeepEqual(got2.SharedSubnets, served()) {
		t.Errorf("stored shared subnets = %+v after mutating the source, want %+v", got2.SharedSubnets, served())
	}

	// Mutate a Bridges slice of the returned value: the snapshot must be
	// unaffected.
	got.SharedSubnets[1].Bridges[1] = "mutated"
	if got3 := snap.Get(); !reflect.DeepEqual(got3.SharedSubnets, served()) {
		t.Errorf("stored shared subnets = %+v after mutating a copy, want %+v", got3.SharedSubnets, served())
	}
}

func TestStateSnapshot_ConcurrentAccess(t *testing.T) {
	snap := NewStateSnapshot()
	desired := sampleSnapshot()
	snap.Update(desired)

	const goroutines = 20
	const iterations = 200

	var wg sync.WaitGroup
	wg.Add(goroutines)

	for g := 0; g < goroutines; g++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				if id%2 == 0 {
					snap.Update(desired)
				} else {
					got := snap.Get()
					_ = got.Peers
				}
			}
		}(g)
	}

	wg.Wait()
}
