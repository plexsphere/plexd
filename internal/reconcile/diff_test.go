package reconcile

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/plexsphere/plexd/internal/api"
)

func TestComputeDiff_PeersAdded(t *testing.T) {
	desired := &api.NodeStateSnapshot{
		Peers: []api.SnapshotPeer{
			{NodeID: "p1", PublicKey: "pk1", MeshIP: "10.0.0.1", FallbackEndpoint: "1.2.3.4:51820"},
		},
	}
	current := &api.NodeStateSnapshot{}

	diff := ComputeDiff(desired, current)

	if len(diff.PeersToAdd) != 1 {
		t.Fatalf("expected 1 peer to add, got %d", len(diff.PeersToAdd))
	}
	if diff.PeersToAdd[0].NodeID != "p1" {
		t.Errorf("expected peer node ID p1, got %s", diff.PeersToAdd[0].NodeID)
	}
	if len(diff.PeersToRemove) != 0 {
		t.Errorf("expected 0 peers to remove, got %d", len(diff.PeersToRemove))
	}
}

func TestComputeDiff_PeersRemoved(t *testing.T) {
	// An explicit empty desired peers list against a populated current removes
	// every peer.
	desired := &api.NodeStateSnapshot{Peers: []api.SnapshotPeer{}}
	current := &api.NodeStateSnapshot{
		Peers: []api.SnapshotPeer{
			{NodeID: "p1", PublicKey: "pk1", MeshIP: "10.0.0.1"},
			{NodeID: "p2", PublicKey: "pk2", MeshIP: "10.0.0.2"},
		},
	}

	diff := ComputeDiff(desired, current)

	if len(diff.PeersToRemove) != 2 {
		t.Fatalf("expected 2 peers to remove, got %d", len(diff.PeersToRemove))
	}
	if len(diff.PeersToAdd) != 0 {
		t.Errorf("expected 0 peers to add, got %d", len(diff.PeersToAdd))
	}
}

func TestComputeDiff_PeersUpdated(t *testing.T) {
	t.Run("public key change is an update", func(t *testing.T) {
		desired := &api.NodeStateSnapshot{
			Peers: []api.SnapshotPeer{{NodeID: "p1", PublicKey: "pk-new", MeshIP: "10.0.0.1"}},
		}
		current := &api.NodeStateSnapshot{
			Peers: []api.SnapshotPeer{{NodeID: "p1", PublicKey: "pk-old", MeshIP: "10.0.0.1"}},
		}

		diff := ComputeDiff(desired, current)

		if len(diff.PeersToUpdate) != 1 {
			t.Fatalf("expected 1 peer to update, got %d", len(diff.PeersToUpdate))
		}
		if diff.PeersToUpdate[0].PublicKey != "pk-new" {
			t.Errorf("expected updated public key pk-new, got %s", diff.PeersToUpdate[0].PublicKey)
		}
	})

	t.Run("fallback_endpoint-only change is an update", func(t *testing.T) {
		desired := &api.NodeStateSnapshot{
			Peers: []api.SnapshotPeer{{NodeID: "p1", PublicKey: "pk1", MeshIP: "10.0.0.1", FallbackEndpoint: "5.6.7.8:51820"}},
		}
		current := &api.NodeStateSnapshot{
			Peers: []api.SnapshotPeer{{NodeID: "p1", PublicKey: "pk1", MeshIP: "10.0.0.1", FallbackEndpoint: "1.2.3.4:51820"}},
		}

		diff := ComputeDiff(desired, current)

		if len(diff.PeersToUpdate) != 1 {
			t.Fatalf("expected 1 peer to update on fallback_endpoint change, got %d", len(diff.PeersToUpdate))
		}
		if diff.PeersToUpdate[0].FallbackEndpoint != "5.6.7.8:51820" {
			t.Errorf("expected updated fallback endpoint, got %s", diff.PeersToUpdate[0].FallbackEndpoint)
		}
		if len(diff.PeersToAdd) != 0 || len(diff.PeersToRemove) != 0 {
			t.Errorf("expected no adds/removes, got add=%d remove=%d", len(diff.PeersToAdd), len(diff.PeersToRemove))
		}
	})

	t.Run("endpoint-only change is an update", func(t *testing.T) {
		for _, tc := range []struct{ name, from, to string }{
			{"new value", "198.51.100.7:51820", "198.51.100.8:51820"},
			{"first observation", "", "198.51.100.7:51820"},
			{"observation went stale", "198.51.100.7:51820", ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				desired := &api.NodeStateSnapshot{
					Peers: []api.SnapshotPeer{{NodeID: "p1", PublicKey: "pk1", MeshIP: "10.0.0.1", Endpoint: tc.to}},
				}
				current := &api.NodeStateSnapshot{
					Peers: []api.SnapshotPeer{{NodeID: "p1", PublicKey: "pk1", MeshIP: "10.0.0.1", Endpoint: tc.from}},
				}

				diff := ComputeDiff(desired, current)

				if len(diff.PeersToUpdate) != 1 {
					t.Fatalf("expected 1 peer to update on endpoint change %q -> %q, got %d", tc.from, tc.to, len(diff.PeersToUpdate))
				}
				if diff.PeersToUpdate[0].Endpoint != tc.to {
					t.Errorf("updated Endpoint = %q, want %q", diff.PeersToUpdate[0].Endpoint, tc.to)
				}
				if len(diff.PeersToAdd) != 0 || len(diff.PeersToRemove) != 0 {
					t.Errorf("expected no adds/removes, got add=%d remove=%d", len(diff.PeersToAdd), len(diff.PeersToRemove))
				}
			})
		}
	})

	t.Run("endpoint_candidates-only change is an update", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			from, to []string
		}{
			{"first candidates", nil, []string{"10.0.0.5:51820"}},
			{"candidate replaced", []string{"10.0.0.5:51820"}, []string{"10.0.0.6:51820"}},
			{"order changed", []string{"10.0.0.5:51820", "172.31.4.9:51820"}, []string{"172.31.4.9:51820", "10.0.0.5:51820"}},
			{"candidates withdrawn", []string{"10.0.0.5:51820"}, nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				desired := &api.NodeStateSnapshot{
					Peers: []api.SnapshotPeer{{NodeID: "p1", PublicKey: "pk1", MeshIP: "10.0.0.1", EndpointCandidates: tc.to}},
				}
				current := &api.NodeStateSnapshot{
					Peers: []api.SnapshotPeer{{NodeID: "p1", PublicKey: "pk1", MeshIP: "10.0.0.1", EndpointCandidates: tc.from}},
				}

				diff := ComputeDiff(desired, current)

				if len(diff.PeersToUpdate) != 1 {
					t.Fatalf("PeersToUpdate = %d, want 1", len(diff.PeersToUpdate))
				}
				if got := diff.PeersToUpdate[0].EndpointCandidates; !slices.Equal(got, tc.to) {
					t.Errorf("updated EndpointCandidates = %v, want %v", got, tc.to)
				}
				if len(diff.PeersToAdd) != 0 || len(diff.PeersToRemove) != 0 {
					t.Errorf("add/remove = %d/%d, want 0/0", len(diff.PeersToAdd), len(diff.PeersToRemove))
				}
			})
		}
	})

	t.Run("nil and empty endpoint_candidates are not an update", func(t *testing.T) {
		desired := &api.NodeStateSnapshot{
			Peers: []api.SnapshotPeer{{NodeID: "p1", PublicKey: "pk1", MeshIP: "10.0.0.1", EndpointCandidates: []string{}}},
		}
		current := &api.NodeStateSnapshot{
			Peers: []api.SnapshotPeer{{NodeID: "p1", PublicKey: "pk1", MeshIP: "10.0.0.1"}},
		}

		if diff := ComputeDiff(desired, current); len(diff.PeersToUpdate) != 0 {
			t.Errorf("nil vs empty candidates should not update, got %d", len(diff.PeersToUpdate))
		}
	})

	t.Run("fallback_endpoints-only change is an update", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			from, to []string
		}{
			{"standby replaced", []string{"203.0.113.1:51820", "203.0.113.2:51820"}, []string{"203.0.113.1:51820", "203.0.113.3:51820"}},
			{"standbys reordered", []string{"203.0.113.1:51820", "203.0.113.2:51820", "203.0.113.3:51820"}, []string{"203.0.113.1:51820", "203.0.113.3:51820", "203.0.113.2:51820"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				desired := &api.NodeStateSnapshot{
					Peers: []api.SnapshotPeer{{NodeID: "p1", PublicKey: "pk1", MeshIP: "10.0.0.1", FallbackEndpoint: tc.to[0], FallbackEndpoints: tc.to}},
				}
				current := &api.NodeStateSnapshot{
					Peers: []api.SnapshotPeer{{NodeID: "p1", PublicKey: "pk1", MeshIP: "10.0.0.1", FallbackEndpoint: tc.from[0], FallbackEndpoints: tc.from}},
				}

				diff := ComputeDiff(desired, current)

				if len(diff.PeersToUpdate) != 1 {
					t.Fatalf("PeersToUpdate = %d, want 1", len(diff.PeersToUpdate))
				}
				if got := diff.PeersToUpdate[0].FallbackEndpoints; !slices.Equal(got, tc.to) {
					t.Errorf("updated FallbackEndpoints = %v, want %v", got, tc.to)
				}
				if len(diff.PeersToAdd) != 0 || len(diff.PeersToRemove) != 0 {
					t.Errorf("add/remove = %d/%d, want 0/0", len(diff.PeersToAdd), len(diff.PeersToRemove))
				}
			})
		}
	})

	t.Run("nil and empty fallback_endpoints are not an update", func(t *testing.T) {
		desired := &api.NodeStateSnapshot{
			Peers: []api.SnapshotPeer{{NodeID: "p1", PublicKey: "pk1", MeshIP: "10.0.0.1", FallbackEndpoints: []string{}}},
		}
		current := &api.NodeStateSnapshot{
			Peers: []api.SnapshotPeer{{NodeID: "p1", PublicKey: "pk1", MeshIP: "10.0.0.1"}},
		}

		if diff := ComputeDiff(desired, current); len(diff.PeersToUpdate) != 0 {
			t.Errorf("nil vs empty fallback_endpoints should not update, got %d", len(diff.PeersToUpdate))
		}
	})

	t.Run("routed_subnets-only change is an update", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			from, to []string
		}{
			{"first subnet", nil, []string{"10.20.0.0/16"}},
			{"subnet replaced", []string{"10.20.0.0/16"}, []string{"10.21.0.0/16"}},
			{"order changed", []string{"10.20.0.0/16", "10.21.0.0/16"}, []string{"10.21.0.0/16", "10.20.0.0/16"}},
			{"subnets withdrawn", []string{"10.20.0.0/16"}, nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				desired := &api.NodeStateSnapshot{
					Peers: []api.SnapshotPeer{
						{NodeID: "p1", PublicKey: "pk1", MeshIP: "10.0.0.1", RoutedSubnets: tc.to},
						{NodeID: "p2", PublicKey: "pk2", MeshIP: "10.0.0.2"},
					},
				}
				current := &api.NodeStateSnapshot{
					Peers: []api.SnapshotPeer{
						{NodeID: "p1", PublicKey: "pk1", MeshIP: "10.0.0.1", RoutedSubnets: tc.from},
						{NodeID: "p2", PublicKey: "pk2", MeshIP: "10.0.0.2"},
					},
				}

				diff := ComputeDiff(desired, current)

				if len(diff.PeersToUpdate) != 1 {
					t.Fatalf("PeersToUpdate = %d, want 1", len(diff.PeersToUpdate))
				}
				if got := diff.PeersToUpdate[0]; got.NodeID != "p1" || !slices.Equal(got.RoutedSubnets, tc.to) {
					t.Errorf("updated peer = %s with RoutedSubnets %v, want p1 with %v", got.NodeID, got.RoutedSubnets, tc.to)
				}
				if len(diff.PeersToAdd) != 0 || len(diff.PeersToRemove) != 0 {
					t.Errorf("add/remove = %d/%d, want 0/0", len(diff.PeersToAdd), len(diff.PeersToRemove))
				}
			})
		}
	})

	t.Run("nil and empty routed_subnets are not an update", func(t *testing.T) {
		desired := &api.NodeStateSnapshot{
			Peers: []api.SnapshotPeer{{NodeID: "p1", PublicKey: "pk1", MeshIP: "10.0.0.1", RoutedSubnets: []string{}}},
		}
		current := &api.NodeStateSnapshot{
			Peers: []api.SnapshotPeer{{NodeID: "p1", PublicKey: "pk1", MeshIP: "10.0.0.1"}},
		}

		if diff := ComputeDiff(desired, current); len(diff.PeersToUpdate) != 0 {
			t.Errorf("nil vs empty routed_subnets should not update, got %d", len(diff.PeersToUpdate))
		}
	})

	t.Run("identical peer is not an update", func(t *testing.T) {
		peer := api.SnapshotPeer{NodeID: "p1", PublicKey: "pk1", MeshIP: "10.0.0.1", FallbackEndpoint: "1.2.3.4:51820"}
		desired := &api.NodeStateSnapshot{Peers: []api.SnapshotPeer{peer}}
		current := &api.NodeStateSnapshot{Peers: []api.SnapshotPeer{peer}}

		diff := ComputeDiff(desired, current)

		if len(diff.PeersToUpdate) != 0 {
			t.Errorf("identical peer should not update, got %d", len(diff.PeersToUpdate))
		}
	})
}

func TestComputeDiff_PolicyFingerprintShortCircuit(t *testing.T) {
	t.Run("different rules but equal fingerprint is not a change", func(t *testing.T) {
		desired := &api.NodeStateSnapshot{
			Policy: &api.PolicySnapshot{
				RevisionID:  "rev-2",
				Fingerprint: "fp-same",
				Rules: []api.PolicyRule{
					{Protocol: "tcp", SourceCIDR: "10.0.0.0/24", DestinationCIDR: "0.0.0.0/0"},
				},
			},
		}
		current := &api.NodeStateSnapshot{
			Policy: &api.PolicySnapshot{
				RevisionID:  "rev-1",
				Fingerprint: "fp-same",
				Rules:       []api.PolicyRule{}, // deliberately different rule set
			},
		}

		diff := ComputeDiff(desired, current)

		if diff.PolicyChanged {
			t.Error("equal fingerprint must short-circuit: PolicyChanged should be false despite differing rules")
		}
	})

	t.Run("revision-only bump is not a change", func(t *testing.T) {
		rules := []api.PolicyRule{{Protocol: "any", SourceCIDR: "10.0.0.0/8", DestinationCIDR: "10.0.0.0/8"}}
		desired := &api.NodeStateSnapshot{Policy: &api.PolicySnapshot{RevisionID: "rev-2", Fingerprint: "fp", Rules: rules}}
		current := &api.NodeStateSnapshot{Policy: &api.PolicySnapshot{RevisionID: "rev-1", Fingerprint: "fp", Rules: rules}}

		diff := ComputeDiff(desired, current)

		if diff.PolicyChanged {
			t.Error("revision-only bump should not change policy")
		}
	})

	t.Run("fingerprint change is a change", func(t *testing.T) {
		rules := []api.PolicyRule{{Protocol: "any", SourceCIDR: "10.0.0.0/8", DestinationCIDR: "10.0.0.0/8"}}
		desired := &api.NodeStateSnapshot{Policy: &api.PolicySnapshot{RevisionID: "rev-1", Fingerprint: "fp-new", Rules: rules}}
		current := &api.NodeStateSnapshot{Policy: &api.PolicySnapshot{RevisionID: "rev-1", Fingerprint: "fp-old", Rules: rules}}

		diff := ComputeDiff(desired, current)

		if !diff.PolicyChanged {
			t.Error("fingerprint change should set PolicyChanged")
		}
	})
}

func TestComputeDiff_PolicyNullToPopulated(t *testing.T) {
	desired := &api.NodeStateSnapshot{Policy: &api.PolicySnapshot{Fingerprint: "fp"}}
	current := &api.NodeStateSnapshot{Policy: nil}

	diff := ComputeDiff(desired, current)

	if !diff.PolicyChanged {
		t.Error("nil→populated policy should set PolicyChanged")
	}
}

// An empty desired fingerprint must not be treated as a valid comparison key:
// "" == "" would read as "no change" forever and freeze the firewall at the
// first applied revision.
func TestComputeDiff_PolicyEmptyFingerprintAlwaysChanged(t *testing.T) {
	rules := []api.PolicyRule{{Protocol: "tcp"}}
	desired := &api.NodeStateSnapshot{Policy: &api.PolicySnapshot{Fingerprint: "", Rules: rules}}
	current := &api.NodeStateSnapshot{Policy: &api.PolicySnapshot{Fingerprint: "", Rules: rules}}

	diff := ComputeDiff(desired, current)

	if !diff.PolicyChanged {
		t.Error("empty desired fingerprint should set PolicyChanged, not short-circuit")
	}
}

func TestComputeDiff_PolicyPopulatedToNull(t *testing.T) {
	desired := &api.NodeStateSnapshot{Policy: nil}
	current := &api.NodeStateSnapshot{Policy: &api.PolicySnapshot{Fingerprint: "fp"}}

	diff := ComputeDiff(desired, current)

	if !diff.PolicyChanged {
		t.Error("populated→nil policy should set PolicyChanged")
	}
}

func TestComputeDiff_BridgeTransitions(t *testing.T) {
	// The two relay blocks share Enabled and Assignments and differ only in
	// listen_port, so the deep change below is a listen_port change.
	assignments := []api.RelayAssignment{{PeerNodeID: "p1", FallbackEndpoint: "203.0.113.1", FallbackEndpointPort: 51820}}
	populated := &api.BridgeSnapshot{Relay: &api.RelayConfig{Enabled: true, ListenPort: 51820, Assignments: assignments}}
	changed := &api.BridgeSnapshot{Relay: &api.RelayConfig{Enabled: true, ListenPort: 51821, Assignments: assignments}}
	// A change of relay_peers is bridge drift, so the relay's reconcile
	// handler sees it.
	withRelayPeers := &api.BridgeSnapshot{Relay: &api.RelayConfig{
		Enabled: true, ListenPort: 51820, Assignments: assignments,
		RelayPeers: []api.RelayPeer{{NodeID: "n-other-area", PublicKey: "pk-other"}},
	}}

	tests := []struct {
		name    string
		desired *api.BridgeSnapshot
		current *api.BridgeSnapshot
		want    bool
	}{
		{"nil to nil", nil, nil, false},
		{"nil to populated", populated, nil, true},
		{"populated to nil", nil, populated, true},
		{"populated deep change", changed, populated, true},
		{"populated no change", populated, populated, false},
		{"relay peer added", withRelayPeers, populated, true},
		{"relay peers no change", withRelayPeers, withRelayPeers, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			diff := ComputeDiff(&api.NodeStateSnapshot{Bridge: tt.desired}, &api.NodeStateSnapshot{Bridge: tt.current})
			if diff.BridgeChanged != tt.want {
				t.Errorf("BridgeChanged = %v, want %v", diff.BridgeChanged, tt.want)
			}
		})
	}
}

// TestComputeDiff_IngressCertificateSourceIsBridgeDrift proves a changed
// directory_url, contact_email or certificate_secret_name is bridge drift, so
// the ingress reconcile handler sees it.
func TestComputeDiff_IngressCertificateSourceIsBridgeDrift(t *testing.T) {
	block := func(dir, contact, secret string) *api.BridgeSnapshot {
		return &api.BridgeSnapshot{Ingress: &api.IngressConfig{
			Rules: []api.IngressRule{
				{ID: "r1", Slug: "api", ListenPort: 443, Mode: api.IngressModeACME, SNIHost: "api.example.com"},
				{ID: "r2", Slug: "mqtt", ListenPort: 8883, Mode: api.IngressModeTerminate, SNIHost: "mqtt.example.com", CertificateSecretName: secret},
			},
			ACME: &api.IngressACME{DirectoryURL: dir, ContactEmail: contact},
		}}
	}
	current := block("https://ca.example/dir", "ops@example.com", "mqtt-cert")

	tests := []struct {
		name    string
		desired *api.BridgeSnapshot
	}{
		{"directory_url", block("https://other.example/dir", "ops@example.com", "mqtt-cert")},
		{"contact_email", block("https://ca.example/dir", "admin@example.com", "mqtt-cert")},
		{"certificate_secret_name", block("https://ca.example/dir", "ops@example.com", "mqtt-cert-2")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			diff := ComputeDiff(&api.NodeStateSnapshot{Bridge: tt.desired}, &api.NodeStateSnapshot{Bridge: current})
			if !diff.BridgeChanged {
				t.Errorf("a changed %s did not set BridgeChanged", tt.name)
			}
		})
	}
	same := block("https://ca.example/dir", "ops@example.com", "mqtt-cert")
	if diff := ComputeDiff(&api.NodeStateSnapshot{Bridge: same}, &api.NodeStateSnapshot{Bridge: current}); diff.BridgeChanged {
		t.Error("an unchanged block reads as bridge drift")
	}
}

// TestComputeDiff_UserAccessRulesAreBridgeDrift proves a changed list of a
// user access provider's device rules is bridge drift, so the user access
// reconcile handler sees it. An absent and an empty list are two states: the
// bridge forwards the devices' traffic into the mesh under the first and drops
// it under the second.
func TestComputeDiff_UserAccessRulesAreBridgeDrift(t *testing.T) {
	// pull and rule return fresh values on every call, as every pull decodes
	// them, so equal lists compare by value and not by identity.
	pull := func(rules []api.UserAccessRule) *api.NodeStateSnapshot {
		return &api.NodeStateSnapshot{Bridge: &api.BridgeSnapshot{UserAccess: &api.UserAccessConfig{
			Enabled:   true,
			Providers: []api.UserAccessProvider{{ID: "ua-1", Slug: "field-team", Kind: api.UserAccessKindWireGuard, Rules: rules}},
		}}}
	}
	rule := func(port int, log bool) []api.UserAccessRule {
		return []api.UserAccessRule{{Protocol: "tcp", DestinationCIDR: "10.42.0.7/32", Ports: &api.PortRange{From: port, To: port}, Log: log}}
	}

	tests := []struct {
		name             string
		desired, current []api.UserAccessRule
		want             bool
	}{
		{"absent to empty", []api.UserAccessRule{}, nil, true},
		{"empty to absent", nil, []api.UserAccessRule{}, true},
		{"empty to one rule", rule(443, false), []api.UserAccessRule{}, true},
		{"one rule to empty", []api.UserAccessRule{}, rule(443, false), true},
		{"log changed", rule(443, true), rule(443, false), true},
		{"port changed", rule(8443, false), rule(443, false), true},
		{"absent no change", nil, nil, false},
		{"empty no change", []api.UserAccessRule{}, []api.UserAccessRule{}, false},
		{"one rule no change", rule(443, true), rule(443, true), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if diff := ComputeDiff(pull(tt.desired), pull(tt.current)); diff.BridgeChanged != tt.want {
				t.Errorf("BridgeChanged = %v, want %v", diff.BridgeChanged, tt.want)
			}
		})
	}
}

func TestComputeDiff_StateTransitions(t *testing.T) {
	populated := &api.NodeStateBlock{Metadata: []api.StateEntry{{Key: "env", Value: "prod"}}}
	changed := &api.NodeStateBlock{Metadata: []api.StateEntry{{Key: "env", Value: "staging"}}}

	tests := []struct {
		name    string
		desired *api.NodeStateBlock
		current *api.NodeStateBlock
		want    bool
	}{
		{"nil to nil", nil, nil, false},
		{"nil to populated", populated, nil, true},
		{"populated to nil", nil, populated, true},
		{"populated deep change", changed, populated, true},
		{"populated no change", populated, populated, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			diff := ComputeDiff(&api.NodeStateSnapshot{State: tt.desired}, &api.NodeStateSnapshot{State: tt.current})
			if diff.StateChanged != tt.want {
				t.Errorf("StateChanged = %v, want %v", diff.StateChanged, tt.want)
			}
		})
	}
}

func TestComputeDiff_ReportsTransitions(t *testing.T) {
	populated := &api.NodeStateBlock{Data: []api.StateEntry{{Key: "k", Value: "v1"}}}
	changed := &api.NodeStateBlock{Data: []api.StateEntry{{Key: "k", Value: "v2"}}}

	tests := []struct {
		name    string
		desired *api.NodeStateBlock
		current *api.NodeStateBlock
		want    bool
	}{
		{"nil to nil", nil, nil, false},
		{"nil to populated", populated, nil, true},
		{"populated to nil", nil, populated, true},
		{"populated deep change", changed, populated, true},
		{"populated no change", populated, populated, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			diff := ComputeDiff(&api.NodeStateSnapshot{Reports: tt.desired}, &api.NodeStateSnapshot{Reports: tt.current})
			if diff.ReportsChanged != tt.want {
				t.Errorf("ReportsChanged = %v, want %v", diff.ReportsChanged, tt.want)
			}
		})
	}
}

// TestComputeDiff_SharedSubnetsTransitions proves the differ's Acceptance
// Criteria for the shared_subnets block: "compare nil with [] and read
// SharedSubnetsChanged false and IsEmpty true", and "change a subnet, add an
// entry, and swap two bridges of one entry, and read SharedSubnetsChanged
// true and shared_subnets in Summary each time".
func TestComputeDiff_SharedSubnetsTransitions(t *testing.T) {
	// served returns a fresh list on every call, as every pull decodes one, so
	// an unchanged block compares by value and not by identity.
	served := func() []api.NodeStateSharedSubnet {
		return []api.NodeStateSharedSubnet{
			{Subnet: "10.20.0.0/16", Bridges: []string{"bridge-a", "bridge-b"}},
		}
	}

	tests := []struct {
		name             string
		desired, current []api.NodeStateSharedSubnet
		want             bool
	}{
		{"nil to empty", []api.NodeStateSharedSubnet{}, nil, false},
		{"empty to nil", nil, []api.NodeStateSharedSubnet{}, false},
		{
			"nil and empty bridges",
			[]api.NodeStateSharedSubnet{{Subnet: "10.20.0.0/16", Bridges: []string{}}},
			[]api.NodeStateSharedSubnet{{Subnet: "10.20.0.0/16"}},
			false,
		},
		{"populated no change", served(), served(), false},
		{"nil to populated", served(), nil, true},
		{"populated to empty", []api.NodeStateSharedSubnet{}, served(), true},
		{
			"subnet changed",
			[]api.NodeStateSharedSubnet{{Subnet: "10.21.0.0/16", Bridges: []string{"bridge-a", "bridge-b"}}},
			served(),
			true,
		},
		{
			"entry added",
			append(served(), api.NodeStateSharedSubnet{Subnet: "10.21.0.0/16", Bridges: []string{"bridge-b", "bridge-a"}}),
			served(),
			true,
		},
		{
			"bridges swapped",
			[]api.NodeStateSharedSubnet{{Subnet: "10.20.0.0/16", Bridges: []string{"bridge-b", "bridge-a"}}},
			served(),
			true,
		},
		{
			"standby dropped",
			[]api.NodeStateSharedSubnet{{Subnet: "10.20.0.0/16", Bridges: []string{"bridge-a"}}},
			served(),
			true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			diff := ComputeDiff(&api.NodeStateSnapshot{SharedSubnets: tt.desired}, &api.NodeStateSnapshot{SharedSubnets: tt.current})
			if diff.SharedSubnetsChanged != tt.want {
				t.Errorf("SharedSubnetsChanged = %v, want %v", diff.SharedSubnetsChanged, tt.want)
			}
			if tt.want {
				if got := diff.Summary(); got != "shared_subnets" {
					t.Errorf("Summary = %q, want %q", got, "shared_subnets")
				}
			} else if !diff.IsEmpty() {
				t.Errorf("diff = %s, want none", diff.Summary())
			}
		})
	}
}

// TestComputeDiff_AreaTransitions proves the differ's Acceptance Criterion
// for the area block: ComputeDiff sets AreaChanged for nil against a block,
// for a changed Border, a changed prefix and a reordered via, and not for two
// nil blocks or for nil against empty Routes lists of two otherwise equal
// blocks, and Summary prints area.
func TestComputeDiff_AreaTransitions(t *testing.T) {
	// served returns a fresh block on every call, as every pull decodes one,
	// so an unchanged block compares by value and not by identity.
	served := func() *api.NodeStateArea {
		return &api.NodeStateArea{
			ID:     "area-a",
			Border: false,
			Routes: []api.NodeStateAreaRoute{
				{AreaID: "area-b", Prefixes: []string{"10.61.0.0/16", "10.99.0.9/32"}, Via: []string{"border-1", "border-2"}},
				{AreaID: "area-c", Prefixes: []string{"10.62.0.0/16"}, Via: []string{"border-2"}},
			},
		}
	}
	with := func(change func(a *api.NodeStateArea)) *api.NodeStateArea {
		a := served()
		change(a)
		return a
	}

	tests := []struct {
		name             string
		desired, current *api.NodeStateArea
		want             bool
	}{
		{"nil to nil", nil, nil, false},
		{"nil to populated", served(), nil, true},
		{"populated to nil", nil, served(), true},
		{"nil to a block without routes", &api.NodeStateArea{ID: "area-a", Routes: []api.NodeStateAreaRoute{}}, nil, true},
		{"populated no change", served(), served(), false},
		{
			"nil and empty routes",
			&api.NodeStateArea{ID: "area-a", Border: true, Routes: []api.NodeStateAreaRoute{}},
			&api.NodeStateArea{ID: "area-a", Border: true},
			false,
		},
		{
			"nil and empty prefixes and via",
			&api.NodeStateArea{ID: "area-a", Routes: []api.NodeStateAreaRoute{{AreaID: "area-b", Prefixes: []string{}, Via: []string{}}}},
			&api.NodeStateArea{ID: "area-a", Routes: []api.NodeStateAreaRoute{{AreaID: "area-b"}}},
			false,
		},
		{"id changed", with(func(a *api.NodeStateArea) { a.ID = "area-z" }), served(), true},
		{"border changed", with(func(a *api.NodeStateArea) { a.Border = true }), served(), true},
		{"area id changed", with(func(a *api.NodeStateArea) { a.Routes[1].AreaID = "area-d" }), served(), true},
		{"prefix changed", with(func(a *api.NodeStateArea) { a.Routes[0].Prefixes[1] = "10.99.0.10/32" }), served(), true},
		{"prefix added", with(func(a *api.NodeStateArea) { a.Routes[1].Prefixes = append(a.Routes[1].Prefixes, "172.16.0.0/16") }), served(), true},
		{"via reordered", with(func(a *api.NodeStateArea) { a.Routes[0].Via = []string{"border-2", "border-1"} }), served(), true},
		{"via entry dropped", with(func(a *api.NodeStateArea) { a.Routes[0].Via = a.Routes[0].Via[:1] }), served(), true},
		{"routes reordered", with(func(a *api.NodeStateArea) { a.Routes[0], a.Routes[1] = a.Routes[1], a.Routes[0] }), served(), true},
		{"route dropped", with(func(a *api.NodeStateArea) { a.Routes = a.Routes[:1] }), served(), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			diff := ComputeDiff(&api.NodeStateSnapshot{Area: tt.desired}, &api.NodeStateSnapshot{Area: tt.current})
			if diff.AreaChanged != tt.want {
				t.Errorf("AreaChanged = %v, want %v", diff.AreaChanged, tt.want)
			}
			if tt.want {
				if got := diff.Summary(); got != "area" {
					t.Errorf("Summary = %q, want %q", got, "area")
				}
			} else if !diff.IsEmpty() {
				t.Errorf("diff = %s, want none", diff.Summary())
			}
		})
	}
}

// TestComputeDiff_SecretsNotDiffed proves the secret inventory never counts as
// drift: the node API's dispatch handler consumes it on every pull, so a pull
// whose only change is the secrets block reports an empty diff.
func TestComputeDiff_SecretsNotDiffed(t *testing.T) {
	desired := &api.NodeStateSnapshot{Secrets: &[]api.NodeStateSecret{{Name: "db-password", Version: 3}}}
	current := &api.NodeStateSnapshot{Secrets: &[]api.NodeStateSecret{{Name: "db-password", Version: 2}}}
	if diff := ComputeDiff(desired, current); !diff.IsEmpty() {
		t.Errorf("a secrets-only change: diff = %+v, want empty", diff)
	}
	if diff := ComputeDiff(desired, &api.NodeStateSnapshot{}); !diff.IsEmpty() {
		t.Errorf("secrets against a nil block: diff = %+v, want empty", diff)
	}
}

func TestComputeDiff_NilDesired(t *testing.T) {
	diff := ComputeDiff(nil, &api.NodeStateSnapshot{Policy: &api.PolicySnapshot{Fingerprint: "fp"}})
	if !diff.IsEmpty() {
		t.Error("nil desired should yield an empty diff")
	}
}

func TestComputeDiff_NilCurrent(t *testing.T) {
	desired := &api.NodeStateSnapshot{
		Peers:   []api.SnapshotPeer{{NodeID: "p1", PublicKey: "pk1"}},
		Policy:  &api.PolicySnapshot{Fingerprint: "fp"},
		Bridge:  &api.BridgeSnapshot{},
		State:   &api.NodeStateBlock{},
		Reports: &api.NodeStateBlock{},
		Area:    &api.NodeStateArea{},
	}

	diff := ComputeDiff(desired, nil)

	if len(diff.PeersToAdd) != 1 {
		t.Errorf("expected 1 peer to add against nil current, got %d", len(diff.PeersToAdd))
	}
	if !diff.PolicyChanged || !diff.BridgeChanged || !diff.StateChanged || !diff.ReportsChanged || !diff.AreaChanged {
		t.Errorf("all populated blocks should be changed against nil current: %+v", diff)
	}
}

func TestStateDiff_IsEmpty(t *testing.T) {
	var diff StateDiff
	if !diff.IsEmpty() {
		t.Fatal("zero-value StateDiff should be empty")
	}
	if got := diff.Summary(); got != "none" {
		t.Errorf("empty Summary = %q, want %q", got, "none")
	}
}

func TestStateDiff_Summary(t *testing.T) {
	diff := StateDiff{
		PeersToAdd:           []api.SnapshotPeer{{NodeID: "p1"}},
		PeersToUpdate:        []api.SnapshotPeer{{NodeID: "p2"}, {NodeID: "p3"}},
		PolicyChanged:        true,
		BridgeChanged:        true,
		StateChanged:         true,
		ReportsChanged:       true,
		SharedSubnetsChanged: true,
		AreaChanged:          true,
	}
	if diff.IsEmpty() {
		t.Fatal("populated StateDiff should not be empty")
	}
	if (StateDiff{AreaChanged: true}).IsEmpty() {
		t.Error("a StateDiff with AreaChanged alone reads as empty")
	}
	want := "peers+1-0~2 policy bridge state reports shared_subnets area"
	if got := diff.Summary(); got != want {
		t.Errorf("Summary = %q, want %q", got, want)
	}
}

// The dns block is consumed on the dispatch seam, every pull, by the mesh
// resolver. It is not desired state the differ converges on, so a pull that
// changes only the names is no drift and runs no reconcile handler.
func TestComputeDiff_DNSIsNoDrift(t *testing.T) {
	block := &api.NodeStateDNS{
		SearchDomain: "openstack.lab.internal",
		Zones:        []string{"lab.internal", "openstack.lab.internal"},
		Hosts:        []api.NodeStateDNSHost{{NodeID: "n-1", FQDN: "web.openstack.lab.internal", MeshIP: "10.42.0.2"}},
		ReverseZones: []string{"42.10.in-addr.arpa"},
	}
	renamed := &api.NodeStateDNS{
		SearchDomain: "openstack.lab.internal",
		Zones:        []string{"lab.internal", "openstack.lab.internal"},
		Hosts:        []api.NodeStateDNSHost{{NodeID: "n-1", FQDN: "db-1.openstack.lab.internal", MeshIP: "10.42.0.2"}},
		ReverseZones: []string{"42.10.in-addr.arpa"},
	}

	tests := []struct {
		name             string
		desired, current *api.NodeStateDNS
	}{
		{"nil to populated", block, nil},
		{"populated to nil", nil, block},
		{"renamed host", renamed, block},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			diff := ComputeDiff(&api.NodeStateSnapshot{DNS: tt.desired}, &api.NodeStateSnapshot{DNS: tt.current})
			if !diff.IsEmpty() {
				t.Errorf("diff = %s, want none for a change of the dns block alone", diff.Summary())
			}
		})
	}
}

// The failure_detection block is consumed on the dispatch seam, every pull, by
// the WireGuard manager. It is not desired state the differ converges on, so a
// pull that changes only the failure-detection time is no drift and runs no
// reconcile handler.
func TestComputeDiff_FailureDetectionIsNoDrift(t *testing.T) {
	fifteen := json.RawMessage(`{"detect_after_seconds":15}`)
	sixty := json.RawMessage(`{"detect_after_seconds":60}`)

	tests := []struct {
		name             string
		desired, current json.RawMessage
	}{
		{"nil to populated", fifteen, nil},
		{"populated to nil", nil, fifteen},
		{"populated to null", json.RawMessage("null"), fifteen},
		{"changed value", sixty, fifteen},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			diff := ComputeDiff(&api.NodeStateSnapshot{FailureDetection: tt.desired}, &api.NodeStateSnapshot{FailureDetection: tt.current})
			if !diff.IsEmpty() {
				t.Errorf("diff = %s, want none for a change of the failure_detection block alone", diff.Summary())
			}
		})
	}
}

// mesh_ip is consumed on the dispatch seam, every pull, as the signing key is.
// It is not desired state the differ converges on, so a pull that changes only
// the node's own address is no drift and runs no reconcile handler.
func TestComputeDiff_MeshIPIsNoDrift(t *testing.T) {
	tests := []struct {
		name             string
		desired, current string
	}{
		{"empty to populated", "10.99.0.1", ""},
		{"populated to empty", "", "10.99.0.1"},
		{"changed address", "10.99.0.9", "10.99.0.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			diff := ComputeDiff(&api.NodeStateSnapshot{MeshIP: tt.desired}, &api.NodeStateSnapshot{MeshIP: tt.current})
			if !diff.IsEmpty() {
				t.Errorf("diff = %s, want none for a change of mesh_ip alone", diff.Summary())
			}
		})
	}
}
