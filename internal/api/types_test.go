package api

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/tlstest"
)

// roundTrip marshals v to JSON, then unmarshals back into a new value of the
// same type and returns the raw JSON bytes. It fails the test on any error.
func roundTrip[T any](t *testing.T, v T) ([]byte, T) {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got T
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return data, got
}

// requireEqual re-marshals both values and compares JSON bytes. This avoids
// direct struct comparison issues with time.Time and json.RawMessage.
func requireEqual(t *testing.T, want, got any) {
	t.Helper()
	a, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("marshal want: %v", err)
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal got: %v", err)
	}
	if string(a) != string(b) {
		t.Errorf("mismatch\nwant: %s\n got: %s", a, b)
	}
}

func TestTypesRegisterRequest(t *testing.T) {
	// Spec request example (issue #18 contract).
	orig := RegisterRequest{
		ProjectID:      "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0",
		ResourceHandle: "edge-router-01",
		BootstrapToken: "psb_prod_aebagbafaydqqbrhibbsa3kqaq_node_xxxxxxxxxxxxxxxxxxxxxxxxxx",
		Nonce:          "f3f8c0b8-7a0a-8a0a-a0a0-a0a0a0a0a0a0",
		PublicKey:      "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// Verify snake_case keys.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"project_id", "resource_handle", "bootstrap_token", "nonce", "public_key"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}

	// requested_resource_id is omitted when empty.
	if _, ok := raw["requested_resource_id"]; ok {
		t.Error("requested_resource_id should be omitted when empty")
	}

	// requested_resource_id is present when set.
	orig.RequestedResourceID = "substrate-42"
	data2, got2 := roundTrip(t, orig)
	requireEqual(t, orig, got2)
	if s := string(data2); !strings.Contains(s, `"requested_resource_id"`) {
		t.Errorf("requested_resource_id should be present when set, got: %s", s)
	}
}

func TestTypesRegisterResponse(t *testing.T) {
	// Spec response example (issue #18 contract).
	orig := RegisterResponse{
		NodeID:           "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3",
		MeshIP:           "100.64.0.1",
		SigningPublicKey: "MCowBQYDK2VwAyEA0123456789abcdefghijklmnopqrstuvwxyz0123=",
		SigningKeyID:     "did:web:plexsphere.com#key-2026-04",
		NSK:              "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		PeerSnapshot:     []RegisterPeer{},
		DomainMeshCIDR:   "100.64.0.0/10",
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// Verify snake_case keys, including the new fields.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"node_id", "mesh_ip", "signing_public_key", "signing_key_id", "nsk", "peer_snapshot", "domain_mesh_cidr"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}
}

func TestTypesRegisterPeer(t *testing.T) {
	orig := RegisterPeer{
		NodeID:           "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
		MeshIP:           "100.64.0.2",
		PublicKey:        "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
		FallbackEndpoint: "203.0.113.1:51820",
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// Verify snake_case keys.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"node_id", "mesh_ip", "public_key", "fallback_endpoint"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}

	// fallback_endpoint is omitted when empty.
	orig.FallbackEndpoint = ""
	data2, got2 := roundTrip(t, orig)
	requireEqual(t, orig, got2)
	if s := string(data2); strings.Contains(s, `"fallback_endpoint"`) {
		t.Errorf("fallback_endpoint should be omitted when empty, got: %s", s)
	}
}

func TestTypesHeartbeatRequest(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	orig := HeartbeatRequest{
		ClientNow:      now,
		BinaryChecksum: "3b0c4429b1a4f1d2e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f7081920",
		BinaryVersion:  "1.2.3",
		NATSummary: map[string]any{
			"endpoint": "203.0.113.9:51820",
			"nat_type": "full_cone",
		},
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// Exactly the four contract keys, nothing more.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 4 {
		t.Errorf("expected exactly 4 JSON keys, got %d: %v", len(raw), raw)
	}
	for _, key := range []string{"client_now", "binary_checksum", "binary_version", "nat_summary"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}

	// A declared feature adds the features member as a fifth key.
	declared := orig
	declared.Features = []string{FeatureMeshReaddress}
	data, gotDeclared := roundTrip(t, declared)
	requireEqual(t, declared, gotDeclared)
	raw = nil
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 5 {
		t.Errorf("with features: expected exactly 5 JSON keys, got %d: %v", len(raw), raw)
	}
	if got := string(raw["features"]); got != `["mesh_readdress"]` {
		t.Errorf("features = %s, want [\"mesh_readdress\"]", got)
	}

	// A nil or empty list leaves the member off, so a node that declares
	// nothing sends the four keys a control plane predating it accepts.
	for name, features := range map[string][]string{"nil": nil, "empty": {}} {
		undeclared := orig
		undeclared.Features = features
		out, err := json.Marshal(undeclared)
		if err != nil {
			t.Fatalf("%s features: marshal: %v", name, err)
		}
		raw = nil
		if err := json.Unmarshal(out, &raw); err != nil {
			t.Fatal(err)
		}
		if _, ok := raw["features"]; ok || len(raw) != 4 {
			t.Errorf("%s features: got %d JSON keys %v, want the 4 without features", name, len(raw), raw)
		}
	}

	// A nil NATSummary marshals as JSON null, while an empty non-nil map
	// marshals as {}. The contract requires nat_summary to be an object, so
	// builders must pass a non-nil map to avoid emitting null.
	nilData, err := json.Marshal(HeartbeatRequest{ClientNow: now})
	if err != nil {
		t.Fatalf("marshal nil summary: %v", err)
	}
	if !strings.Contains(string(nilData), `"nat_summary":null`) {
		t.Errorf("nil NATSummary should marshal as null, got: %s", nilData)
	}
	emptyData, err := json.Marshal(HeartbeatRequest{ClientNow: now, NATSummary: map[string]any{}})
	if err != nil {
		t.Fatalf("marshal empty summary: %v", err)
	}
	if !strings.Contains(string(emptyData), `"nat_summary":{}`) {
		t.Errorf("empty NATSummary should marshal as {}, got: %s", emptyData)
	}
}

func TestTypesHeartbeatRequest_ForwardingBlocked(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	base := HeartbeatRequest{
		ClientNow:      now,
		BinaryChecksum: "3b0c4429b1a4f1d2e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f7081920",
		BinaryVersion:  "1.2.3",
		NATSummary:     map[string]any{},
	}
	keys := func(t *testing.T, data []byte) map[string]json.RawMessage {
		t.Helper()
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(data, &raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}

	// A nil or empty list leaves the member off: the member only appears
	// while a path is blocked.
	for name, blocked := range map[string][]ForwardingBlocked{"nil": nil, "empty": {}} {
		req := base
		req.ForwardingBlocked = blocked
		data, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("%s: marshal: %v", name, err)
		}
		if raw := keys(t, data); len(raw) != 4 {
			t.Errorf("%s forwarding_blocked: got %d JSON keys %v, want the 4 without forwarding_blocked", name, len(raw), raw)
		}
	}

	// An entry without an ID leaves id off and carries the other seven
	// members; an entry with one carries all eight.
	req := base
	req.ForwardingBlocked = []ForwardingBlocked{
		{
			Path:    ForwardingPathAreaTransit,
			In:      "plexd0",
			Out:     "plexd0",
			Backend: ForwardingBackendNftables,
			Table:   "ip filter",
			Chain:   "FORWARD",
			Reason:  ForwardingBlockedOpeningDisabled,
		},
		{
			Path:    ForwardingPathUserAccess,
			ID:      "ua-1",
			In:      "plexd0",
			Out:     "wg-ua-1",
			Backend: ForwardingBackendIptablesLegacy,
			Table:   "filter",
			Chain:   "FORWARD",
			Reason:  ForwardingBlockedLegacyBackend,
		},
	}
	data, got := roundTrip(t, req)
	requireEqual(t, req, got)
	if raw := keys(t, data); len(raw) != 5 {
		t.Errorf("with forwarding_blocked: got %d JSON keys %v, want 5", len(raw), raw)
	}
	var entries []map[string]json.RawMessage
	if err := json.Unmarshal(keys(t, data)["forwarding_blocked"], &entries); err != nil {
		t.Fatalf("forwarding_blocked: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("forwarding_blocked has %d entries, want 2", len(entries))
	}
	seven := []string{"path", "in", "out", "backend", "table", "chain", "reason"}
	if _, ok := entries[0]["id"]; ok || len(entries[0]) != 7 {
		t.Errorf("entry without ID = %v, want the 7 members %v without id", entries[0], seven)
	}
	for _, key := range append(seven, "id") {
		if _, ok := entries[1][key]; !ok {
			t.Errorf("entry with ID lacks %q: %v", key, entries[1])
		}
	}
	for _, key := range seven {
		if _, ok := entries[0][key]; !ok {
			t.Errorf("entry without ID lacks %q: %v", key, entries[0])
		}
	}
}

func TestTypesHeartbeatRequest_PlatformAndPath(t *testing.T) {
	base := HeartbeatRequest{
		ClientNow:      time.Now().UTC().Truncate(time.Second),
		BinaryChecksum: "3b0c4429b1a4f1d2e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f7081920",
		BinaryVersion:  "1.2.3",
		NATSummary:     map[string]any{},
	}
	keys := func(t *testing.T, data []byte) map[string]json.RawMessage {
		t.Helper()
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(data, &raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}

	// Both members set: six keys, each member as the contract spells it,
	// and the request round-trips.
	full := base
	full.Platform = &NodePlatform{OS: "linux", Arch: "amd64", Kernel: "6.8.0-147-generic", Distribution: "Ubuntu 24.04.1 LTS"}
	full.ControlPlanePath = &ControlPlanePath{Kind: ControlPlanePathDirect}
	data, got := roundTrip(t, full)
	requireEqual(t, full, got)
	if got.Platform == nil || *got.Platform != *full.Platform {
		t.Errorf("round-tripped platform = %+v, want %+v", got.Platform, *full.Platform)
	}
	if got.ControlPlanePath == nil || *got.ControlPlanePath != *full.ControlPlanePath {
		t.Errorf("round-tripped control_plane_path = %+v, want %+v", got.ControlPlanePath, *full.ControlPlanePath)
	}
	raw := keys(t, data)
	if len(raw) != 6 {
		t.Errorf("with both members: got %d JSON keys %v, want 6", len(raw), raw)
	}
	if got, want := string(raw["platform"]), `{"os":"linux","arch":"amd64","kernel":"6.8.0-147-generic","distribution":"Ubuntu 24.04.1 LTS"}`; got != want {
		t.Errorf("platform = %s, want %s", got, want)
	}
	if got, want := string(raw["control_plane_path"]), `{"kind":"direct"}`; got != want {
		t.Errorf("control_plane_path = %s, want %s", got, want)
	}

	// An empty kernel and distribution leave their keys off, and so does
	// an empty uplink_node_id.
	for _, tt := range []struct {
		name string
		v    any
		want string
	}{
		{name: "platform without kernel and distribution", v: NodePlatform{OS: "linux", Arch: "amd64"}, want: `{"os":"linux","arch":"amd64"}`},
		{name: "proxy path", v: ControlPlanePath{Kind: ControlPlanePathProxy}, want: `{"kind":"proxy"}`},
		{name: "uplink path", v: ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0aa"}, want: `{"kind":"uplink","uplink_node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0aa"}`},
	} {
		out, err := json.Marshal(tt.v)
		if err != nil {
			t.Fatalf("%s: marshal: %v", tt.name, err)
		}
		if string(out) != tt.want {
			t.Errorf("%s = %s, want %s", tt.name, out, tt.want)
		}
	}

	// Nil members leave both keys off: the request carries the four keys
	// TestTypesHeartbeatRequest pins.
	out, err := json.Marshal(base)
	if err != nil {
		t.Fatalf("nil members: marshal: %v", err)
	}
	raw = keys(t, out)
	for _, key := range []string{"platform", "control_plane_path"} {
		if _, ok := raw[key]; ok {
			t.Errorf("nil members: the request carries %q: %s", key, out)
		}
	}
	if len(raw) != 4 {
		t.Errorf("nil members: got %d JSON keys %v, want 4", len(raw), raw)
	}
	for _, key := range []string{"client_now", "binary_checksum", "binary_version", "nat_summary"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("nil members: expected JSON key %q", key)
		}
	}
}

func TestMaxForwardingBlocked(t *testing.T) {
	if MaxForwardingBlocked != 1027 {
		t.Errorf("MaxForwardingBlocked = %d, want 1027", MaxForwardingBlocked)
	}
}

func TestTypesHeartbeatResponse(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	orig := HeartbeatResponse{
		AcceptedAt: now,
		Reconcile:  true,
		RotateKeys: false,
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 3 {
		t.Errorf("expected exactly 3 JSON keys, got %d: %v", len(raw), raw)
	}
	for _, key := range []string{"accepted_at", "reconcile", "rotate_keys"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}
}

func TestTypesEndpointRequest(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	tests := []struct {
		name        string
		portMapping string
		wantKeys    []string
	}{
		{name: "with port_mapping", portMapping: "translated", wantKeys: []string{"endpoint", "nat_type", "port_mapping", "reported_at"}},
		// An empty value is omitted, so the body stays what a control plane
		// without the member accepts.
		{name: "without port_mapping", wantKeys: []string{"endpoint", "nat_type", "reported_at"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			orig := EndpointRequest{
				Endpoint:    "203.0.113.9:51820",
				NATType:     "full_cone",
				PortMapping: tt.portMapping,
				ReportedAt:  now,
			}
			data, got := roundTrip(t, orig)
			requireEqual(t, orig, got)

			var raw map[string]json.RawMessage
			if err := json.Unmarshal(data, &raw); err != nil {
				t.Fatal(err)
			}
			if len(raw) != len(tt.wantKeys) {
				t.Errorf("expected exactly %d JSON keys, got %d: %s", len(tt.wantKeys), len(raw), data)
			}
			for _, key := range tt.wantKeys {
				if _, ok := raw[key]; !ok {
					t.Errorf("expected JSON key %q", key)
				}
			}
			if tt.portMapping != "" && string(raw["port_mapping"]) != `"`+tt.portMapping+`"` {
				t.Errorf("port_mapping = %s, want %q", raw["port_mapping"], tt.portMapping)
			}
		})
	}
}

func TestTypesEndpointResponse(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	orig := EndpointResponse{
		AcceptedAt: now,
		StaleAfter: now.Add(5 * time.Minute),
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 2 {
		t.Errorf("expected exactly 2 JSON keys, got %d: %v", len(raw), raw)
	}
	for _, key := range []string{"accepted_at", "stale_after"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}
}

func TestTypesEndpointCandidatesRequest(t *testing.T) {
	// The contract's request example.
	orig := EndpointCandidatesRequest{
		Candidates: []string{"10.0.0.5:51820", "[fd00:10::5]:51820"},
		ReportedAt: time.Date(2026, 10, 21, 10, 15, 30, 0, time.UTC),
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	const want = `{"candidates":["10.0.0.5:51820","[fd00:10::5]:51820"],"reported_at":"2026-10-21T10:15:30Z"}`
	if string(data) != want {
		t.Errorf("serialized = %s, want %s", data, want)
	}
}

func TestTypesEndpointCandidatesResponse(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	orig := EndpointCandidatesResponse{
		AcceptedAt: now,
		StaleAfter: now.Add(5 * time.Minute),
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 2 {
		t.Errorf("expected exactly 2 JSON keys, got %d: %v", len(raw), raw)
	}
	for _, key := range []string{"accepted_at", "stale_after"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}
}

func TestTypesHandshakeReportRequest(t *testing.T) {
	// The contract's request example: the first entry carries a round-trip
	// time and the shared subnet the node routes through that peer, the second
	// carries neither, so it sends neither member.
	rtt := int32(23400)
	orig := HandshakeReportRequest{
		ObservedAt: time.Date(2026, 10, 21, 10, 15, 30, 0, time.UTC),
		Peers: []HandshakeReportPeer{
			{PeerNodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a2", LastHandshakeAgeSeconds: 42, Endpoint: "198.51.100.7:51820", RTTMicroseconds: &rtt, SharedSubnets: []string{"10.20.0.0/16"}},
			{PeerNodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3", LastHandshakeAgeSeconds: 117, Endpoint: "[2001:db8::7]:51820"},
		},
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	const want = `{"observed_at":"2026-10-21T10:15:30Z","peers":[` +
		`{"peer_node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a2","last_handshake_age_seconds":42,"endpoint":"198.51.100.7:51820","rtt_microseconds":23400,"shared_subnets":["10.20.0.0/16"]},` +
		`{"peer_node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3","last_handshake_age_seconds":117,"endpoint":"[2001:db8::7]:51820"}]}`
	if string(data) != want {
		t.Errorf("serialized =\n  %s\nwant\n  %s", data, want)
	}

	// The handler decodes with DisallowUnknownFields, so the envelope and each
	// entry must carry exactly the contract's keys: the three required ones,
	// and rtt_microseconds and shared_subnets only on the entry that holds a
	// value.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 2 {
		t.Errorf("expected exactly 2 JSON keys, got %d: %v", len(raw), raw)
	}
	for _, key := range []string{"observed_at", "peers"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}
	var entries []map[string]json.RawMessage
	if err := json.Unmarshal(raw["peers"], &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("peers = %d entries, want 2", len(entries))
	}
	wantKeys := [][]string{
		{"peer_node_id", "last_handshake_age_seconds", "endpoint", "rtt_microseconds", "shared_subnets"},
		{"peer_node_id", "last_handshake_age_seconds", "endpoint"},
	}
	for i, entry := range entries {
		if len(entry) != len(wantKeys[i]) {
			t.Errorf("peers[%d]: expected exactly %d JSON keys, got %d: %v", i, len(wantKeys[i]), len(entry), entry)
		}
		for _, key := range wantKeys[i] {
			if _, ok := entry[key]; !ok {
				t.Errorf("peers[%d]: expected JSON key %q", i, key)
			}
		}
	}
	if v := string(entries[0]["rtt_microseconds"]); v != "23400" {
		t.Errorf("peers[0].rtt_microseconds = %s, want 23400", v)
	}
	if v := string(entries[0]["shared_subnets"]); v != `["10.20.0.0/16"]` {
		t.Errorf("peers[0].shared_subnets = %s, want [\"10.20.0.0/16\"]", v)
	}
}

// A zero-valued entry still carries all three required keys: the contract
// refuses an entry missing its age, and an age of 0 is a handshake within the
// last second. It carries no rtt_microseconds, which a nil pointer leaves off,
// and no shared_subnets, which a nil list leaves off.
func TestTypesHandshakeReportPeer_ZeroValuesOnWire(t *testing.T) {
	data, got := roundTrip(t, HandshakeReportPeer{})
	requireEqual(t, HandshakeReportPeer{}, got)

	const want = `{"peer_node_id":"","last_handshake_age_seconds":0,"endpoint":""}`
	if string(data) != want {
		t.Errorf("serialized = %s, want %s", data, want)
	}
}

func TestTypesHandshakeReportResponse(t *testing.T) {
	// The contract's 200 example.
	const src = `{"accepted_at":"2026-10-21T10:15:30.123Z","recorded":2,"ignored":0}`
	var got HandshakeReportResponse
	if err := json.Unmarshal([]byte(src), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	wantAcceptedAt := time.Date(2026, 10, 21, 10, 15, 30, 123_000_000, time.UTC)
	if !got.AcceptedAt.Equal(wantAcceptedAt) {
		t.Errorf("AcceptedAt = %v, want %v", got.AcceptedAt, wantAcceptedAt)
	}
	if got.Recorded != 2 {
		t.Errorf("Recorded = %d, want 2", got.Recorded)
	}
	if got.Ignored != 0 {
		t.Errorf("Ignored = %d, want 0", got.Ignored)
	}

	data, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 3 {
		t.Errorf("expected exactly 3 JSON keys, got %d: %v", len(raw), raw)
	}
	for _, key := range []string{"accepted_at", "recorded", "ignored"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}
}

func TestTypesKeyRotateRequest(t *testing.T) {
	orig := KeyRotateRequest{
		NewPublicKey: "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// The v1 contract serializes to exactly one member: the server identifies
	// the node from the NSK bearer credential, so there is no node_id.
	const want = `{"new_public_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="}`
	if string(data) != want {
		t.Errorf("serialized = %s, want %s", data, want)
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 1 {
		t.Errorf("expected exactly 1 JSON key, got %d: %v", len(raw), raw)
	}
	if _, ok := raw["new_public_key"]; !ok {
		t.Errorf("expected JSON key %q", "new_public_key")
	}
	if _, ok := raw["node_id"]; ok {
		t.Error("node_id must not be present in the v1 keys/rotate request")
	}
}

func TestTypesKeyRotateResponse(t *testing.T) {
	const src = `{"rotation_id":"e2e-rotation-0001","kid":"did:web:plexsphere.com#psk-2026-04","wrap_key_version":3}`
	var got KeyRotateResponse
	if err := json.Unmarshal([]byte(src), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.RotationID != "e2e-rotation-0001" {
		t.Errorf("RotationID = %q, want %q", got.RotationID, "e2e-rotation-0001")
	}
	if got.KID != "did:web:plexsphere.com#psk-2026-04" {
		t.Errorf("KID = %q, want %q", got.KID, "did:web:plexsphere.com#psk-2026-04")
	}
	if got.WrapKeyVersion != 3 {
		t.Errorf("WrapKeyVersion = %d, want 3", got.WrapKeyVersion)
	}

	data, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 3 {
		t.Errorf("expected exactly 3 JSON keys, got %d: %v", len(raw), raw)
	}
	for _, key := range []string{"rotation_id", "kid", "wrap_key_version"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}
}

func TestNodeStateSnapshot_RoundTrip(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	orig := NodeStateSnapshot{
		MeshIP: "10.42.0.9",
		Peers: []SnapshotPeer{
			{NodeID: "n-002", MeshIP: "10.42.0.2", PublicKey: "pk", FallbackEndpoint: "1.2.3.4:51820"},
		},
		Reachability: json.RawMessage(`{"state":"healthy","last_heartbeat_at":"2026-01-01T00:00:00Z","changed_at":"2026-01-01T00:00:00Z"}`),
		Policy: &PolicySnapshot{
			RevisionID:  "rev-1",
			Fingerprint: "0123456789012345678901234567890123456789012=",
			Rules: []PolicyRule{
				{Protocol: "tcp", SourceCIDR: "10.42.0.0/24", DestinationCIDR: "0.0.0.0/0", Ports: &PortRange{From: 443, To: 443}},
			},
		},
		Bridge: &BridgeSnapshot{
			Relay: &RelayConfig{
				Enabled:     true,
				ListenPort:  51821,
				Assignments: []RelayAssignment{{PeerNodeID: "n-002", FallbackEndpoint: "1.2.3.4", FallbackEndpointPort: 51820}},
				RelayPeers:  []RelayPeer{{NodeID: "n-004", PublicKey: "pubkey-4"}},
			},
		},
		State: &NodeStateBlock{
			Metadata: []StateEntry{{Key: "region", Value: "us-east"}},
			Data:     []StateEntry{{Key: "app/config", Value: "x"}},
			Reports:  []StateEntry{},
		},
		Reports: &NodeStateBlock{
			Metadata: []StateEntry{},
			Data:     []StateEntry{},
			Reports:  []StateEntry{},
		},
		Executions: []NodeStateExecution{
			{
				ExecutionID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0",
				Action:      "gather_info",
				Type:        ActionKindBuiltin,
				Status:      ExecutionStatusPending,
				RequestedAt: now,
				ExpiresAt:   now.Add(5 * time.Minute),
			},
		},
		Sessions: &[]NodeStateSession{
			{
				SessionID:          "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b0",
				JTI:                "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b0",
				Kind:               SessionKindTCP,
				Target:             SessionTarget{TCP: &SessionTargetTCP{Host: "10.42.0.5", Port: 5432}},
				ExpiresAt:          now.Add(30 * time.Minute),
				IdleTimeoutSeconds: 300,
			},
		},
		Secrets: &[]NodeStateSecret{
			{Name: "api-token", Version: 1},
			{Name: "db-password", Version: 2},
		},
		SigningKey: &NodeStateSigningKey{
			KeyID:     "signing-domain-0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1-1767225600000000000",
			PublicKey: "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
		},
		Hooks: &[]NodeStateHook{
			{Name: "backup-db", Version: 2, Checksum: "REA9yHQRkMbFu76wJTDLSMvpMnUd9WeDatQzSknU1Qg="},
		},
		DNS: &NodeStateDNS{
			SearchDomain: "openstack.lab.internal",
			Zones:        []string{"lab.internal", "openstack.lab.internal"},
			Hosts: []NodeStateDNSHost{
				{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d2", FQDN: "db-1.openstack.lab.internal", MeshIP: "10.42.0.3"},
			},
			Records:      sixDNSRecords(),
			ReverseZones: []string{"42.10.in-addr.arpa"},
		},
		FailureDetection: json.RawMessage(`{"detect_after_seconds":15}`),
		SharedSubnets: []NodeStateSharedSubnet{
			{Subnet: "10.20.0.0/16", Bridges: []string{"n-002", "n-003"}},
		},
		Area: &NodeStateArea{
			ID:     "area-1",
			Border: true,
			Routes: []NodeStateAreaRoute{
				{AreaID: "area-2", Prefixes: []string{"10.42.8.0/22", "10.61.0.0/16"}, Via: []string{"n-002", "n-003"}},
			},
		},
		StateFreshness: json.RawMessage(`{"max_age_seconds":86400}`),
		AgentSettings:  json.RawMessage(`{"revision":"` + strings.Repeat("3f1c", 16) + `","log_level":"warn"}`),
		PlexdRelease:   json.RawMessage(`{"version":"v0.46.0","download_url":"https://cp.example.com/downloads/plexd","checksums":[]}`),
		TimeServer:     json.RawMessage(`{"serve":true}`),
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// Exactly the twenty-one contract keys must appear.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 21 {
		t.Errorf("expected exactly 21 JSON keys, got %d: %v", len(raw), raw)
	}
	if got := string(raw["mesh_ip"]); got != `"10.42.0.9"` {
		t.Errorf("mesh_ip = %s, want \"10.42.0.9\"", got)
	}
	if got := string(raw["failure_detection"]); got != `{"detect_after_seconds":15}` {
		t.Errorf("failure_detection = %s, want the block byte for byte", got)
	}
	if got, want := string(raw["shared_subnets"]), `[{"subnet":"10.20.0.0/16","bridges":["n-002","n-003"]}]`; got != want {
		t.Errorf("shared_subnets = %s, want %s", got, want)
	}
	if got := string(raw["state_freshness"]); got != `{"max_age_seconds":86400}` {
		t.Errorf("state_freshness = %s, want the block byte for byte", got)
	}
	if got, want := string(raw["agent_settings"]), string(orig.AgentSettings); got != want {
		t.Errorf("agent_settings = %s, want the block byte for byte", got)
	}
	if got, want := string(raw["plexd_release"]), string(orig.PlexdRelease); got != want {
		t.Errorf("plexd_release = %s, want the block byte for byte", got)
	}
	if got := string(raw["time_server"]); got != `{"serve":true}` {
		t.Errorf("time_server = %s, want the member byte for byte", got)
	}
	if got, want := string(raw["area"]), `{"id":"area-1","border":true,"routes":[{"area_id":"area-2","prefixes":["10.42.8.0/22","10.61.0.0/16"],"via":["n-002","n-003"]}]}`; got != want {
		t.Errorf("area = %s, want %s", got, want)
	}
	for _, key := range []string{"mesh_ip", "peers", "reachability", "policy", "bridge", "state", "reports", "executions", "sessions", "secrets", "signing_key", "hooks", "dns", "failure_detection", "shared_subnets", "area", "state_freshness", "uplink", "agent_settings", "plexd_release", "time_server"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}
}

func TestNodeStateSnapshot_NullBlocks(t *testing.T) {
	// Decoding explicit nulls yields nil pointers.
	const nullBlocks = `{"peers":[],"reachability":null,"policy":null,"bridge":null,"state":null,"reports":null,"executions":[],"sessions":[]}`
	var snap NodeStateSnapshot
	if err := json.Unmarshal([]byte(nullBlocks), &snap); err != nil {
		t.Fatalf("unmarshal null blocks: %v", err)
	}
	if snap.Policy != nil || snap.Bridge != nil || snap.State != nil || snap.Reports != nil {
		t.Errorf("null blocks should decode to nil pointers, got %+v", snap)
	}
	if snap.Peers == nil || len(snap.Peers) != 0 {
		t.Errorf("peers = %v, want empty non-nil slice", snap.Peers)
	}
	if snap.Executions == nil || len(snap.Executions) != 0 {
		t.Errorf("executions = %v, want empty non-nil slice", snap.Executions)
	}
	if snap.Sessions == nil || len(*snap.Sessions) != 0 {
		t.Errorf("sessions = %v, want a non-nil pointer to an empty slice", snap.Sessions)
	}
	// A control plane that predates mesh_ip leaves the key out, which decodes
	// to the empty string: the node keeps its address.
	if snap.MeshIP != "" {
		t.Errorf("mesh_ip from a pull without the key = %q, want empty", snap.MeshIP)
	}

	// A populated zero-value block decodes to a NON-nil pointer — distinct from
	// a null block.
	const populatedPolicy = `{"peers":[],"reachability":null,"policy":{},"bridge":null,"state":null,"reports":null,"executions":[],"sessions":[]}`
	var snap2 NodeStateSnapshot
	if err := json.Unmarshal([]byte(populatedPolicy), &snap2); err != nil {
		t.Fatalf("unmarshal populated policy: %v", err)
	}
	if snap2.Policy == nil {
		t.Error("policy:{} should decode to a non-nil pointer, distinct from null")
	}

	// Marshalling nil blocks emits literal null with all twenty-one keys
	// PRESENT, area, uplink, agent_settings, plexd_release and time_server
	// among them.
	out, err := json.Marshal(NodeStateSnapshot{})
	if err != nil {
		t.Fatalf("marshal zero value: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(out, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 21 {
		t.Errorf("expected exactly 21 JSON keys, got %d: %v", len(raw), raw)
	}
	for _, key := range []string{"mesh_ip", "peers", "reachability", "policy", "bridge", "state", "reports", "executions", "sessions", "secrets", "signing_key", "hooks", "dns", "failure_detection", "shared_subnets", "area", "state_freshness", "uplink", "agent_settings", "plexd_release", "time_server"} {
		v, ok := raw[key]
		if !ok {
			t.Errorf("key %q absent, want present with null value", key)
			continue
		}
		if key == "peers" || key == "executions" {
			continue // nil slice marshals as null; presence is what matters
		}
		if key == "mesh_ip" {
			// A string member has no null; the empty string is its zero value.
			if string(v) != `""` {
				t.Errorf("key %q = %s, want \"\"", key, v)
			}
			continue
		}
		if string(v) != "null" {
			t.Errorf("key %q = %s, want null", key, v)
		}
	}
}

// TestNodeStateSnapshot_MeshIP pins the shapes the mesh_ip member arrives in.
// An absent key decodes to the empty string, which the node reads as "keep
// your address". The member is typed, so a value of another JSON type fails
// the decode, as a malformed peers does.
func TestNodeStateSnapshot_MeshIP(t *testing.T) {
	for body, want := range map[string]string{
		`{"peers":[]}`:                       "",
		`{"mesh_ip":"10.99.0.9","peers":[]}`: "10.99.0.9",
	} {
		var snap NodeStateSnapshot
		if err := json.Unmarshal([]byte(body), &snap); err != nil {
			t.Fatalf("unmarshal %s: %v, want nil", body, err)
		}
		if snap.MeshIP != want {
			t.Errorf("MeshIP from %s = %q, want %q", body, snap.MeshIP, want)
		}
	}

	var snap NodeStateSnapshot
	err := json.Unmarshal([]byte(`{"mesh_ip":7,"peers":[]}`), &snap)
	var typeErr *json.UnmarshalTypeError
	if !errors.As(err, &typeErr) || typeErr.Field != "mesh_ip" {
		t.Fatalf("unmarshal a numeric mesh_ip = %v, want a *json.UnmarshalTypeError on mesh_ip", err)
	}
}

// TestNodeStateSnapshot_SharedSubnetsBlock pins the shapes the shared_subnets
// block arrives in. An absent key, null and [] all decode without an error to
// no entry, which the node reads as no shared subnet. The member is typed, so
// a value of another JSON type fails the decode, as a malformed peers does.
func TestNodeStateSnapshot_SharedSubnetsBlock(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"absent", `{"peers":[]}`},
		{"null", `{"peers":[],"shared_subnets":null}`},
		{"empty", `{"peers":[],"shared_subnets":[]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var snap NodeStateSnapshot
			if err := json.Unmarshal([]byte(tc.body), &snap); err != nil {
				t.Fatalf("unmarshal %s: %v, want nil", tc.body, err)
			}
			if len(snap.SharedSubnets) != 0 {
				t.Errorf("SharedSubnets = %v, want none", snap.SharedSubnets)
			}
		})
	}

	for _, tc := range []struct{ name, body string }{
		{"shared_subnets", `{"peers":[],"shared_subnets":"x"}`},
		{"peers", `{"peers":"x"}`},
	} {
		t.Run("malformed "+tc.name, func(t *testing.T) {
			var snap NodeStateSnapshot
			err := json.Unmarshal([]byte(tc.body), &snap)
			var typeErr *json.UnmarshalTypeError
			if !errors.As(err, &typeErr) {
				t.Fatalf("unmarshal %s = %v, want a *json.UnmarshalTypeError", tc.body, err)
			}
			if typeErr.Field != tc.name {
				t.Errorf("UnmarshalTypeError.Field = %q, want %q", typeErr.Field, tc.name)
			}
		})
	}
}

// TestNodeStateSnapshot_AreaBlock pins the shapes the area block arrives in.
// null and an absent key both decode to a nil block, which the node reads as
// "the Areas do not shape this node". A block with an empty routes list
// decodes to an empty, non-nil Routes. The member is typed, so a value of
// another JSON type fails the decode, as a malformed peers does.
func TestNodeStateSnapshot_AreaBlock(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"absent", `{"peers":[]}`},
		{"null", `{"peers":[],"area":null}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var snap NodeStateSnapshot
			if err := json.Unmarshal([]byte(tc.body), &snap); err != nil {
				t.Fatalf("unmarshal %s: %v, want nil", tc.body, err)
			}
			if snap.Area != nil {
				t.Errorf("Area = %+v, want nil", snap.Area)
			}
		})
	}

	t.Run("empty routes", func(t *testing.T) {
		var snap NodeStateSnapshot
		if err := json.Unmarshal([]byte(`{"peers":[],"area":{"id":"a","border":true,"routes":[]}}`), &snap); err != nil {
			t.Fatalf("unmarshal: %v, want nil", err)
		}
		if snap.Area == nil {
			t.Fatal("Area = nil, want a block")
		}
		if snap.Area.ID != "a" || !snap.Area.Border {
			t.Errorf("Area = %+v, want id a and border true", snap.Area)
		}
		if snap.Area.Routes == nil || len(snap.Area.Routes) != 0 {
			t.Errorf("Routes = %#v, want an empty, non-nil list", snap.Area.Routes)
		}
	})

	t.Run("malformed", func(t *testing.T) {
		var snap NodeStateSnapshot
		err := json.Unmarshal([]byte(`{"peers":[],"area":"x"}`), &snap)
		var typeErr *json.UnmarshalTypeError
		if !errors.As(err, &typeErr) {
			t.Fatalf("unmarshal a string area = %v, want a *json.UnmarshalTypeError", err)
		}
		if typeErr.Field != "area" {
			t.Errorf("UnmarshalTypeError.Field = %q, want %q", typeErr.Field, "area")
		}
	})
}

// TestNodeStateSnapshot_UplinkBlock decodes the contract's serve example and
// one uplinks entry with every member, and pins that an absent key and null
// both decode to a nil block, which the node reads as "keep the role you
// hold".
func TestNodeStateSnapshot_UplinkBlock(t *testing.T) {
	const body = `{"peers":[],"uplink":{
		"serve":{
			"listen_port":8443,
			"allowed_sources":["10.20.8.0/24","2001:db8:20:8::/64"],
			"access_keys":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1","name":"site-2026"}],
			"destinations":[{"host":"api.plexsphere.example.com","port":443}]
		},
		"uplinks":[{
			"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1",
			"addresses":["192.0.2.10","2001:db8::10"],
			"port":8443,
			"priority":100,
			"fingerprint":"47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
			"access_key":{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1","name":"site-2026"}
		}]
	}}`
	var snap NodeStateSnapshot
	if err := json.Unmarshal([]byte(body), &snap); err != nil {
		t.Fatalf("unmarshal: %v, want nil", err)
	}
	key := UplinkAccessKeyRef{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1", Name: "site-2026"}
	want := &NodeStateUplink{
		Serve: &NodeStateUplinkServe{
			ListenPort:     8443,
			AllowedSources: []string{"10.20.8.0/24", "2001:db8:20:8::/64"},
			AccessKeys:     []UplinkAccessKeyRef{key},
			Destinations:   []UplinkDestination{{Host: "api.plexsphere.example.com", Port: 443}},
		},
		Uplinks: []NodeStateUplinkEntry{{
			NodeID:      "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1",
			Addresses:   []string{"192.0.2.10", "2001:db8::10"},
			Port:        8443,
			Priority:    100,
			Fingerprint: "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
			AccessKey:   &key,
		}},
	}
	if !reflect.DeepEqual(snap.Uplink, want) {
		t.Errorf("Uplink = %+v, want %+v", snap.Uplink, want)
	}

	for _, tc := range []struct{ name, body string }{
		{"absent", `{"peers":[]}`},
		{"null", `{"peers":[],"uplink":null}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var snap NodeStateSnapshot
			if err := json.Unmarshal([]byte(tc.body), &snap); err != nil {
				t.Fatalf("unmarshal %s: %v, want nil", tc.body, err)
			}
			if snap.Uplink != nil {
				t.Errorf("Uplink = %+v, want nil", snap.Uplink)
			}
		})
	}
}

// TestNodeStateSnapshot_SigningKeyBlock pins the shapes the signing_key block
// arrives in. null and an absent key both decode to a nil pointer, which the
// node reads as "keep the key you hold"; a populated block carries both values.
func TestNodeStateSnapshot_SigningKeyBlock(t *testing.T) {
	const others = `"peers":[],"reachability":null,"policy":null,"bridge":null,"state":null,"reports":null,"executions":[],"sessions":[]`
	for _, src := range []string{`{` + others + `,"signing_key":null}`, `{` + others + `}`} {
		var snap NodeStateSnapshot
		if err := json.Unmarshal([]byte(src), &snap); err != nil {
			t.Fatalf("unmarshal %s: %v", src, err)
		}
		if snap.SigningKey != nil {
			t.Errorf("signing_key from %s = %+v, want a nil pointer", src, snap.SigningKey)
		}
	}

	var snap NodeStateSnapshot
	if err := json.Unmarshal([]byte(`{`+others+`,"signing_key":{"key_id":"k","public_key":"p"}}`), &snap); err != nil {
		t.Fatalf("unmarshal populated: %v", err)
	}
	if snap.SigningKey == nil || snap.SigningKey.KeyID != "k" || snap.SigningKey.PublicKey != "p" {
		t.Errorf("signing_key = %+v, want key_id k and public_key p", snap.SigningKey)
	}
}

// TestNodeStateSnapshot_SecretsBlock pins the shapes the secrets block arrives
// in. A populated block carries each entry's name and version, and [] decodes to
// a non-nil pointer to an empty slice: the node may read nothing. null and an
// absent key both decode to a nil pointer, which the node API reads as "keep the
// secret index". None of them is a decode error.
func TestNodeStateSnapshot_SecretsBlock(t *testing.T) {
	const others = `"peers":[],"reachability":null,"policy":null,"bridge":null,"state":null,"reports":null,"executions":[],"sessions":[]`

	var populated NodeStateSnapshot
	if err := json.Unmarshal([]byte(`{`+others+`,"secrets":[{"name":"db-password","version":2}]}`), &populated); err != nil {
		t.Fatalf("unmarshal populated: %v", err)
	}
	want := []NodeStateSecret{{Name: "db-password", Version: 2}}
	if populated.Secrets == nil || !slices.Equal(*populated.Secrets, want) {
		t.Errorf("secrets = %#v, want a pointer to %#v", populated.Secrets, want)
	}

	tests := []struct {
		name    string
		src     string
		wantNil bool
	}{
		{name: "empty array", src: `{` + others + `,"secrets":[]}`},
		{name: "null", src: `{` + others + `,"secrets":null}`, wantNil: true},
		{name: "key absent", src: `{` + others + `}`, wantNil: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var snap NodeStateSnapshot
			if err := json.Unmarshal([]byte(tt.src), &snap); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if tt.wantNil {
				if snap.Secrets != nil {
					t.Errorf("secrets = %#v, want a nil pointer", snap.Secrets)
				}
				return
			}
			if snap.Secrets == nil || len(*snap.Secrets) != 0 {
				t.Errorf("secrets = %#v, want a non-nil pointer to an empty slice", snap.Secrets)
			}
		})
	}
}

// TestNodeStateSnapshot_HooksBlock pins the shapes the hooks block arrives in.
// A populated block carries each entry's name, version and checksum, and []
// decodes to a non-nil pointer to an empty slice: the node should run no
// rolled-out hook. null and an absent key both decode to a nil pointer, which
// the installer reads as "keep every rolled-out hook". None of them is a decode
// error.
func TestNodeStateSnapshot_HooksBlock(t *testing.T) {
	const others = `"peers":[],"reachability":null,"policy":null,"bridge":null,"state":null,"reports":null,"executions":[],"sessions":[]`
	sum := sha256.Sum256([]byte("#!/bin/sh\necho backup\n"))
	checksum := base64.StdEncoding.EncodeToString(sum[:])

	var populated NodeStateSnapshot
	src := `{` + others + `,"hooks":[{"name":"backup-db","version":2,"checksum":"` + checksum + `"}]}`
	if err := json.Unmarshal([]byte(src), &populated); err != nil {
		t.Fatalf("unmarshal populated: %v", err)
	}
	want := []NodeStateHook{{Name: "backup-db", Version: 2, Checksum: checksum}}
	if populated.Hooks == nil || !slices.Equal(*populated.Hooks, want) {
		t.Errorf("hooks = %#v, want a pointer to %#v", populated.Hooks, want)
	}

	tests := []struct {
		name    string
		src     string
		wantNil bool
	}{
		{name: "empty array", src: `{` + others + `,"hooks":[]}`},
		{name: "null", src: `{` + others + `,"hooks":null}`, wantNil: true},
		{name: "key absent", src: `{` + others + `}`, wantNil: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var snap NodeStateSnapshot
			if err := json.Unmarshal([]byte(tt.src), &snap); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if tt.wantNil {
				if snap.Hooks != nil {
					t.Errorf("hooks = %#v, want a nil pointer", snap.Hooks)
				}
				return
			}
			if snap.Hooks == nil || len(*snap.Hooks) != 0 {
				t.Errorf("hooks = %#v, want a non-nil pointer to an empty slice", snap.Hooks)
			}
		})
	}
}

// TestNodeStateSnapshot_DNSBlock pins the shapes the dns block arrives in. null
// and an absent key both decode to a nil pointer, which the mesh resolver reads
// as "keep the names you hold". A block with four empty lists decodes to a
// non-nil pointer: the Domain has no names, and the node answers none. None of
// them is a decode error.
func TestNodeStateSnapshot_DNSBlock(t *testing.T) {
	const others = `"peers":[],"reachability":null,"policy":null,"bridge":null,"state":null,"reports":null,"executions":[],"sessions":[]`
	for _, src := range []string{`{` + others + `,"dns":null}`, `{` + others + `}`} {
		var snap NodeStateSnapshot
		if err := json.Unmarshal([]byte(src), &snap); err != nil {
			t.Fatalf("unmarshal %s: %v", src, err)
		}
		if snap.DNS != nil {
			t.Errorf("dns from %s = %+v, want a nil pointer", src, snap.DNS)
		}
	}

	var empty NodeStateSnapshot
	if err := json.Unmarshal([]byte(`{`+others+`,"dns":{"search_domain":"","zones":[],"hosts":[],"reverse_zones":[]}}`), &empty); err != nil {
		t.Fatalf("unmarshal empty block: %v", err)
	}
	if empty.DNS == nil {
		t.Fatal("dns with four empty lists = nil, want a non-nil block")
	}
	if empty.DNS.SearchDomain != "" || len(empty.DNS.Zones) != 0 || len(empty.DNS.Hosts) != 0 || len(empty.DNS.ReverseZones) != 0 {
		t.Errorf("dns = %+v, want an empty search domain and three empty lists", empty.DNS)
	}

	var populated NodeStateSnapshot
	src := `{` + others + `,"dns":{"search_domain":"openstack.lab.internal","zones":["lab.internal"],` +
		`"hosts":[{"node_id":"n-1","fqdn":"web.openstack.lab.internal","mesh_ip":"10.42.0.2"}],"reverse_zones":["42.10.in-addr.arpa"]}}`
	if err := json.Unmarshal([]byte(src), &populated); err != nil {
		t.Fatalf("unmarshal populated: %v", err)
	}
	wantHosts := []NodeStateDNSHost{{NodeID: "n-1", FQDN: "web.openstack.lab.internal", MeshIP: "10.42.0.2"}}
	if populated.DNS == nil || populated.DNS.SearchDomain != "openstack.lab.internal" ||
		!slices.Equal(populated.DNS.Zones, []string{"lab.internal"}) ||
		!slices.Equal(populated.DNS.Hosts, wantHosts) ||
		!slices.Equal(populated.DNS.ReverseZones, []string{"42.10.in-addr.arpa"}) {
		t.Errorf("dns = %+v, want the populated block", populated.DNS)
	}
}

// TestNodeStateSnapshot_FailureDetectionBlock pins the shapes the
// failure_detection block arrives in. A missing key decodes to an empty value
// and null to the literal null, which the WireGuard manager's dispatch handler
// both reads as "keep the value you hold". The block is carried raw, so a
// value of the wrong type, such as a string, does not fail the decode of the
// envelope: its consumer decodes it on its own, and the peers and the policy
// beside it arrive intact.
func TestNodeStateSnapshot_FailureDetectionBlock(t *testing.T) {
	const others = `"peers":[{"node_id":"n-1","mesh_ip":"10.42.0.2","public_key":"pk"}],"reachability":null,` +
		`"policy":{"revision_id":"rev-1","fingerprint":"fp","rules":[]},"bridge":null,"state":null,"reports":null,"executions":[],"sessions":[]`

	tests := []struct {
		name string
		src  string
		want string
	}{
		{name: "key absent", src: `{` + others + `}`, want: ""},
		{name: "null", src: `{` + others + `,"failure_detection":null}`, want: "null"},
		{name: "a string", src: `{` + others + `,"failure_detection":"soon"}`, want: `"soon"`},
		{name: "populated", src: `{` + others + `,"failure_detection":{"detect_after_seconds":15}}`, want: `{"detect_after_seconds":15}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var snap NodeStateSnapshot
			if err := json.Unmarshal([]byte(tt.src), &snap); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if got := string(snap.FailureDetection); got != tt.want {
				t.Errorf("failure_detection = %q, want %q", got, tt.want)
			}
			if len(snap.Peers) != 1 || snap.Peers[0].NodeID != "n-1" {
				t.Errorf("peers = %+v, want the one peer n-1", snap.Peers)
			}
			if snap.Policy == nil || snap.Policy.RevisionID != "rev-1" {
				t.Errorf("policy = %+v, want revision rev-1", snap.Policy)
			}
		})
	}

	var block NodeStateFailureDetection
	if err := json.Unmarshal([]byte(`{"detect_after_seconds":9000000000000}`), &block); err != nil || block.DetectAfterSeconds != 9000000000000 {
		t.Errorf("decode of 9000000000000 = %+v, %v, want the value and no error", block, err)
	}
}

// TestNodeStateSnapshot_StateFreshnessBlock pins the shapes the
// state_freshness member arrives in: an absent key, null and a block decode
// without error, and so does a block whose max_age_seconds is a string,
// because the member is carried raw and decoded leniently by the reconciler.
func TestNodeStateSnapshot_StateFreshnessBlock(t *testing.T) {
	const others = `"peers":[{"node_id":"n-1","mesh_ip":"10.42.0.2","public_key":"pk"}],"reachability":null,` +
		`"policy":{"revision_id":"rev-1","fingerprint":"fp","rules":[]},"bridge":null,"state":null,"reports":null,"executions":[],"sessions":[]`

	tests := []struct {
		name string
		src  string
		want string
	}{
		{name: "key absent", src: `{` + others + `}`, want: ""},
		{name: "null", src: `{` + others + `,"state_freshness":null}`, want: "null"},
		{name: "populated", src: `{` + others + `,"state_freshness":{"max_age_seconds":3600}}`, want: `{"max_age_seconds":3600}`},
		{name: "a string value", src: `{` + others + `,"state_freshness":{"max_age_seconds":"x"}}`, want: `{"max_age_seconds":"x"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var snap NodeStateSnapshot
			if err := json.Unmarshal([]byte(tt.src), &snap); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if got := string(snap.StateFreshness); got != tt.want {
				t.Errorf("state_freshness = %q, want %q", got, tt.want)
			}
			if len(snap.Peers) != 1 || snap.Peers[0].NodeID != "n-1" {
				t.Errorf("peers = %+v, want the one peer n-1", snap.Peers)
			}
			if snap.Policy == nil || snap.Policy.RevisionID != "rev-1" {
				t.Errorf("policy = %+v, want revision rev-1", snap.Policy)
			}
		})
	}

	var block NodeStateFreshness
	if err := json.Unmarshal([]byte(`{"max_age_seconds":3600}`), &block); err != nil || block.MaxAgeSeconds == nil || *block.MaxAgeSeconds != 3600 {
		t.Errorf("decode of {\"max_age_seconds\":3600} = %+v, %v, want 3600 and no error", block, err)
	}
	block = NodeStateFreshness{}
	if err := json.Unmarshal([]byte(`{"max_age_seconds":null}`), &block); err != nil || block.MaxAgeSeconds != nil {
		t.Errorf("decode of {\"max_age_seconds\":null} = %+v, %v, want a nil MaxAgeSeconds and no error", block, err)
	}
}

// TestNodeStateSnapshot_AgentSettingsBlock pins the shapes the
// agent_settings member arrives in: an absent key decodes to nil, null to
// the raw null, and a block to the raw object byte for byte. A block of
// another JSON type, or one whose members plexd cannot use, decodes without
// error too: the member is carried raw, so it never fails the pull that
// carries the peers and the policy.
func TestNodeStateSnapshot_AgentSettingsBlock(t *testing.T) {
	const others = `"peers":[{"node_id":"n-1","mesh_ip":"10.42.0.2","public_key":"pk"}],"reachability":null,` +
		`"policy":{"revision_id":"rev-1","fingerprint":"fp","rules":[]},"bridge":null,"state":null,"reports":null,"executions":[],"sessions":[]`
	block := `{"revision":"` + strings.Repeat("3f1c", 16) + `","log_level":"warn","reconcile_interval_seconds":30,` +
		`"proxy":{"url":"https://ops@proxy.example.com:3128","password_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b7"}}`

	tests := []struct {
		name    string
		src     string
		want    string
		wantNil bool
	}{
		{name: "key absent", src: `{` + others + `}`, wantNil: true},
		{name: "null", src: `{` + others + `,"agent_settings":null}`, want: "null"},
		{name: "populated", src: `{` + others + `,"agent_settings":` + block + `}`, want: block},
		{name: "an array", src: `{` + others + `,"agent_settings":[1,2]}`, want: `[1,2]`},
		{name: "a member of another type", src: `{` + others + `,"agent_settings":{"log_level":7}}`, want: `{"log_level":7}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var snap NodeStateSnapshot
			if err := json.Unmarshal([]byte(tt.src), &snap); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if tt.wantNil {
				if snap.AgentSettings != nil {
					t.Errorf("agent_settings = %q, want nil", snap.AgentSettings)
				}
			} else if got := string(snap.AgentSettings); got != tt.want {
				t.Errorf("agent_settings = %q, want %q", got, tt.want)
			}
			if len(snap.Peers) != 1 || snap.Peers[0].NodeID != "n-1" {
				t.Errorf("peers = %+v, want the one peer n-1", snap.Peers)
			}
			if snap.Policy == nil || snap.Policy.RevisionID != "rev-1" {
				t.Errorf("policy = %+v, want revision rev-1", snap.Policy)
			}
		})
	}
}

// TestNodeStateSnapshot_PlexdReleaseBlock pins the shapes the plexd_release
// member arrives in: an absent key decodes to nil, null to the raw null, and
// a block to the raw object byte for byte. A block of another JSON type
// decodes without error too: the member is carried raw, so it never fails
// the pull that carries the peers and the policy. The contract's example
// decodes into NodeStatePlexdRelease.
func TestNodeStateSnapshot_PlexdReleaseBlock(t *testing.T) {
	const others = `"peers":[{"node_id":"n-1","mesh_ip":"10.42.0.2","public_key":"pk"}],"reachability":null,` +
		`"policy":{"revision_id":"rev-1","fingerprint":"fp","rules":[]},"bridge":null,"state":null,"reports":null,"executions":[],"sessions":[]`
	digest := strings.Repeat("0a", 32)
	block := `{"version":"v0.46.0","download_url":"https://api.plexsphere.example.com/downloads/plexd","checksums":[` +
		`{"platform":"linux-amd64","sha256":"` + digest + `"},{"platform":"linux-arm64","sha256":"` + digest + `"},` +
		`{"platform":"linux-mipsle","sha256":"` + digest + `"}]}`

	tests := []struct {
		name    string
		src     string
		want    string
		wantNil bool
	}{
		{name: "key absent", src: `{` + others + `}`, wantNil: true},
		{name: "null", src: `{` + others + `,"plexd_release":null}`, want: "null"},
		{name: "populated", src: `{` + others + `,"plexd_release":` + block + `}`, want: block},
		{name: "an array", src: `{` + others + `,"plexd_release":[1,2]}`, want: `[1,2]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var snap NodeStateSnapshot
			if err := json.Unmarshal([]byte(tt.src), &snap); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if tt.wantNil {
				if snap.PlexdRelease != nil {
					t.Errorf("plexd_release = %q, want nil", snap.PlexdRelease)
				}
			} else if got := string(snap.PlexdRelease); got != tt.want {
				t.Errorf("plexd_release = %q, want %q", got, tt.want)
			}
			if len(snap.Peers) != 1 || snap.Policy == nil {
				t.Errorf("peers = %+v, policy = %+v, want the pull's other blocks", snap.Peers, snap.Policy)
			}
		})
	}

	var release NodeStatePlexdRelease
	if err := json.Unmarshal([]byte(block), &release); err != nil {
		t.Fatalf("decode the contract's example: %v", err)
	}
	want := NodeStatePlexdRelease{
		Version:     "v0.46.0",
		DownloadURL: "https://api.plexsphere.example.com/downloads/plexd",
		Checksums: []PlexdPlatformChecksum{
			{Platform: "linux-amd64", SHA256: digest},
			{Platform: "linux-arm64", SHA256: digest},
			{Platform: "linux-mipsle", SHA256: digest},
		},
	}
	requireEqual(t, want, release)
}

// TestNodeStateSnapshot_TimeServer pins the shapes the time_server member
// arrives in: an absent key decodes to nil, null to the raw null, and the
// contract's object to the raw object byte for byte. A member of another JSON
// type decodes without error too: it is carried raw, so it never fails the
// pull that carries the peers and the policy. The object decodes into
// NodeStateTimeServer, which tells a missing serve from false.
func TestNodeStateSnapshot_TimeServer(t *testing.T) {
	const others = `"peers":[{"node_id":"n-1","mesh_ip":"10.42.0.2","public_key":"pk"}],"reachability":null,` +
		`"policy":{"revision_id":"rev-1","fingerprint":"fp","rules":[]},"bridge":null,"state":null,"reports":null,"executions":[],"sessions":[]`

	tests := []struct {
		name    string
		src     string
		want    string
		wantNil bool
	}{
		{name: "key absent", src: `{` + others + `}`, wantNil: true},
		{name: "null", src: `{` + others + `,"time_server":null}`, want: "null"},
		{name: "the contract's example", src: `{` + others + `,"time_server":{"serve":true}}`, want: `{"serve":true}`},
		{name: "a string", src: `{` + others + `,"time_server":"yes"}`, want: `"yes"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var snap NodeStateSnapshot
			if err := json.Unmarshal([]byte(tt.src), &snap); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if tt.wantNil {
				if snap.TimeServer != nil {
					t.Errorf("time_server = %q, want nil", snap.TimeServer)
				}
			} else if got := string(snap.TimeServer); got != tt.want {
				t.Errorf("time_server = %q, want %q", got, tt.want)
			}
			if len(snap.Peers) != 1 || snap.Policy == nil {
				t.Errorf("peers = %+v, policy = %+v, want the pull's other blocks", snap.Peers, snap.Policy)
			}
		})
	}

	for src, want := range map[string]*bool{
		`{"serve":true}`:  new(true),
		`{"serve":false}`: new(false),
		`{}`:              nil,
	} {
		var mark NodeStateTimeServer
		if err := json.Unmarshal([]byte(src), &mark); err != nil {
			t.Fatalf("decode %s: %v", src, err)
		}
		requireEqual(t, NodeStateTimeServer{Serve: want}, mark)
	}
}

// sixDNSRecords returns one record of each type the contract names, as the
// "Mesh DNS names" section's example has them.
func sixDNSRecords() []NodeStateDNSRecord {
	return []NodeStateDNSRecord{
		{FQDN: "_postgres._tcp.openstack.lab.internal", Type: "SRV", Priority: new(0), Weight: new(5), Port: new(5432), Target: "db.lab.internal"},
		{FQDN: "db.lab.internal", Type: "A", Address: "10.20.0.5"},
		{FQDN: "db.lab.internal", Type: "AAAA", Address: "fd00:20::5"},
		{FQDN: "edge.example.com", Type: "TXT", Text: []string{"owner=edge-team"}},
		{FQDN: "lab.internal", Type: "MX", Priority: new(10), Target: "relay.example.com"},
		{FQDN: "wiki.openstack.lab.internal", Type: "CNAME", Target: "wiki.example.com"},
	}
}

// TestNodeStateDNSRecord_Wire pins the wire form of a record: a priority or
// weight of 0 is sent as 0, and a record carries no member its type does not
// take.
func TestNodeStateDNSRecord_Wire(t *testing.T) {
	recs := sixDNSRecords()
	wantKeys := map[string][]string{
		"SRV":   {"fqdn", "port", "priority", "target", "type", "weight"},
		"A":     {"address", "fqdn", "type"},
		"AAAA":  {"address", "fqdn", "type"},
		"TXT":   {"fqdn", "text", "type"},
		"MX":    {"fqdn", "priority", "target", "type"},
		"CNAME": {"fqdn", "target", "type"},
	}
	for _, rec := range recs {
		data, got := roundTrip(t, rec)
		requireEqual(t, rec, got)
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(data, &raw); err != nil {
			t.Fatal(err)
		}
		keys := slices.Sorted(maps.Keys(raw))
		if !slices.Equal(keys, wantKeys[rec.Type]) {
			t.Errorf("%s record marshals the keys %q, want %q", rec.Type, keys, wantKeys[rec.Type])
		}
		if rec.Type == "SRV" && string(raw["priority"]) != "0" {
			t.Errorf("SRV record marshals priority %s, want 0", raw["priority"])
		}
	}
}

// TestNodeStateDNS_Records pins how the records member of the dns block
// decodes: an absent key and null both give a nil Records, which the resolver
// reads as no records, and [] gives an empty one.
func TestNodeStateDNS_Records(t *testing.T) {
	const others = `"search_domain":"","zones":[],"hosts":[],"reverse_zones":[]`
	for _, src := range []string{`{` + others + `}`, `{` + others + `,"records":null}`} {
		var block NodeStateDNS
		if err := json.Unmarshal([]byte(src), &block); err != nil {
			t.Fatalf("unmarshal %s: %v", src, err)
		}
		if block.Records != nil {
			t.Errorf("records from %s = %+v, want nil", src, block.Records)
		}
	}
	var empty NodeStateDNS
	if err := json.Unmarshal([]byte(`{`+others+`,"records":[]}`), &empty); err != nil {
		t.Fatalf("unmarshal empty records: %v", err)
	}
	if empty.Records == nil || len(empty.Records) != 0 {
		t.Errorf("records from [] = %#v, want an empty non-nil slice", empty.Records)
	}
}

// TestNodeStateDNS_Forwarding pins how the forwarding member of the dns block
// decodes and encodes. The contract's example decodes into its three forward
// zones and its catch-all. An absent key and null both give a nil Forwarding,
// which the resolver reads as "keep the forwarding you hold", and a nil
// Forwarding is marshaled without the key, so the mock control plane can serve
// a block without the member.
func TestNodeStateDNS_Forwarding(t *testing.T) {
	const others = `"search_domain":"","zones":[],"hosts":[],"records":[],"reverse_zones":[]`
	var example NodeStateDNS
	src := `{` + others + `,"forwarding":{"forward_zones":[` +
		`{"zone":"2.0.192.in-addr.arpa","resolvers":["10.1.2.3"]},` +
		`{"zone":"corp.example.com","resolvers":["10.1.2.3","10.1.2.4"]},` +
		`{"zone":"corp.local","resolvers":["10.1.2.5"]}],` +
		`"catch_all":["10.1.2.53"]}}`
	if err := json.Unmarshal([]byte(src), &example); err != nil {
		t.Fatalf("unmarshal the contract's example: %v", err)
	}
	want := &NodeStateDNSForwarding{
		ForwardZones: []NodeStateDNSForwardZone{
			{Zone: "2.0.192.in-addr.arpa", Resolvers: []string{"10.1.2.3"}},
			{Zone: "corp.example.com", Resolvers: []string{"10.1.2.3", "10.1.2.4"}},
			{Zone: "corp.local", Resolvers: []string{"10.1.2.5"}},
		},
		CatchAll: []string{"10.1.2.53"},
	}
	if !reflect.DeepEqual(example.Forwarding, want) {
		t.Errorf("forwarding = %+v, want %+v", example.Forwarding, want)
	}

	for _, src := range []string{`{` + others + `}`, `{` + others + `,"forwarding":null}`} {
		var block NodeStateDNS
		if err := json.Unmarshal([]byte(src), &block); err != nil {
			t.Fatalf("unmarshal %s: %v", src, err)
		}
		if block.Forwarding != nil {
			t.Errorf("forwarding from %s = %+v, want a nil pointer", src, block.Forwarding)
		}
	}

	out, err := json.Marshal(NodeStateDNS{})
	if err != nil {
		t.Fatalf("marshal a block without forwarding: %v", err)
	}
	if strings.Contains(string(out), "forwarding") {
		t.Errorf("marshaled block %s carries a forwarding key, want none for a nil Forwarding", out)
	}
	out, err = json.Marshal(NodeStateDNS{Forwarding: &NodeStateDNSForwarding{ForwardZones: []NodeStateDNSForwardZone{}, CatchAll: []string{}}})
	if err != nil {
		t.Fatalf("marshal a block with an empty forwarding: %v", err)
	}
	if !strings.Contains(string(out), `"forwarding":{"forward_zones":[],"catch_all":[]}`) {
		t.Errorf("marshaled block %s, want the forwarding member with two empty lists", out)
	}
}

// TestNodeStateSnapshot_SessionsBlock pins the three shapes the sessions block
// can arrive in. [] is the contract form of "no live sessions" and decodes to a
// non-nil pointer; null and an absent key both decode to a nil pointer, which is
// what keeps a control plane that failed to populate the block from reading as a
// teardown of every live session. None of the three is a decode error.
func TestNodeStateSnapshot_SessionsBlock(t *testing.T) {
	const others = `"peers":[],"reachability":null,"policy":null,"bridge":null,"state":null,"reports":null,"executions":[]`
	tests := []struct {
		name    string
		src     string
		wantNil bool
	}{
		{name: "empty array", src: `{` + others + `,"sessions":[]}`},
		{name: "null", src: `{` + others + `,"sessions":null}`, wantNil: true},
		{name: "key absent", src: `{` + others + `}`, wantNil: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var snap NodeStateSnapshot
			if err := json.Unmarshal([]byte(tt.src), &snap); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if tt.wantNil {
				if snap.Sessions != nil {
					t.Errorf("sessions = %#v, want a nil pointer", snap.Sessions)
				}
				return
			}
			if snap.Sessions == nil || len(*snap.Sessions) != 0 {
				t.Errorf("sessions = %#v, want a non-nil pointer to an empty slice", snap.Sessions)
			}
		})
	}
}

func TestSnapshotPeer_OmitsEmptyFallbackEndpoint(t *testing.T) {
	orig := SnapshotPeer{NodeID: "n-002", MeshIP: "10.42.0.2", PublicKey: "pk"}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)
	if s := string(data); strings.Contains(s, `"fallback_endpoint"`) {
		t.Errorf("fallback_endpoint should be omitted when empty, got: %s", s)
	}

	orig.FallbackEndpoint = "203.0.113.1:51820"
	data2, got2 := roundTrip(t, orig)
	requireEqual(t, orig, got2)
	if s := string(data2); !strings.Contains(s, `"fallback_endpoint"`) {
		t.Errorf("fallback_endpoint should be present when set, got: %s", s)
	}
}

func TestSnapshotPeer_Endpoint(t *testing.T) {
	const withEndpoint = `{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2","mesh_ip":"10.99.0.3","public_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","endpoint":"198.51.100.7:51820"}`
	var got SnapshotPeer
	if err := json.Unmarshal([]byte(withEndpoint), &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if got.Endpoint != "198.51.100.7:51820" {
		t.Errorf("Endpoint = %q, want %q", got.Endpoint, "198.51.100.7:51820")
	}

	const withoutEndpoint = `{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2","mesh_ip":"10.99.0.3","public_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}`
	var absent SnapshotPeer
	if err := json.Unmarshal([]byte(withoutEndpoint), &absent); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if absent.Endpoint != "" {
		t.Errorf("Endpoint = %q for a peer without the key, want empty", absent.Endpoint)
	}

	data, err := json.Marshal(absent)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if s := string(data); strings.Contains(s, `"endpoint"`) {
		t.Errorf("endpoint should be omitted when empty, got: %s", s)
	}
}

func TestSnapshotPeer_EndpointCandidates(t *testing.T) {
	const withCandidates = `{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1","mesh_ip":"10.99.0.2","public_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","endpoint_candidates":["10.0.0.5:51820","[fd00:10::5]:51820"]}`
	var got SnapshotPeer
	if err := json.Unmarshal([]byte(withCandidates), &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if want := []string{"10.0.0.5:51820", "[fd00:10::5]:51820"}; !slices.Equal(got.EndpointCandidates, want) {
		t.Errorf("EndpointCandidates = %v, want %v", got.EndpointCandidates, want)
	}

	const withoutCandidates = `{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1","mesh_ip":"10.99.0.2","public_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="}`
	var absent SnapshotPeer
	if err := json.Unmarshal([]byte(withoutCandidates), &absent); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if absent.EndpointCandidates != nil {
		t.Errorf("EndpointCandidates = %#v for a peer without the key, want nil", absent.EndpointCandidates)
	}

	data, err := json.Marshal(absent)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if s := string(data); strings.Contains(s, `"endpoint_candidates"`) {
		t.Errorf("endpoint_candidates should be omitted when nil, got: %s", s)
	}
}

func TestSnapshotPeer_FallbackEndpoints(t *testing.T) {
	const withSet = `{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1","mesh_ip":"10.99.0.2","public_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","fallback_endpoint":"203.0.113.1:51820","fallback_endpoints":["203.0.113.1:51820","[2001:db8::1]:51821"]}`
	var got SnapshotPeer
	if err := json.Unmarshal([]byte(withSet), &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if want := []string{"203.0.113.1:51820", "[2001:db8::1]:51821"}; !slices.Equal(got.FallbackEndpoints, want) {
		t.Errorf("FallbackEndpoints = %v, want %v", got.FallbackEndpoints, want)
	}

	for name, doc := range map[string]string{
		"without the key": `{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1","mesh_ip":"10.99.0.2","public_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","fallback_endpoint":"203.0.113.1:51820"}`,
		"with null":       `{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1","mesh_ip":"10.99.0.2","public_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","fallback_endpoints":null}`,
	} {
		var absent SnapshotPeer
		if err := json.Unmarshal([]byte(doc), &absent); err != nil {
			t.Fatalf("%s: Unmarshal: %v", name, err)
		}
		if absent.FallbackEndpoints != nil {
			t.Errorf("%s: FallbackEndpoints = %#v, want nil", name, absent.FallbackEndpoints)
		}
	}

	data, err := json.Marshal(SnapshotPeer{NodeID: "n-001", FallbackEndpoint: "203.0.113.1:51820"})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if s := string(data); strings.Contains(s, `"fallback_endpoints"`) {
		t.Errorf("fallback_endpoints should be omitted when nil, got: %s", s)
	}
}

func TestSnapshotPeer_RoutedSubnets(t *testing.T) {
	const withSubnets = `{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1","mesh_ip":"10.99.0.2","public_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","routed_subnets":["10.20.0.0/16","10.30.0.0/16"]}`
	var got SnapshotPeer
	if err := json.Unmarshal([]byte(withSubnets), &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if want := []string{"10.20.0.0/16", "10.30.0.0/16"}; !slices.Equal(got.RoutedSubnets, want) {
		t.Errorf("RoutedSubnets = %v, want %v", got.RoutedSubnets, want)
	}

	// A peer that routes no network decodes to an empty list either way: the
	// member is absent, or it carries [].
	for name, doc := range map[string]string{
		"without the key": `{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1","mesh_ip":"10.99.0.2","public_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="}`,
		"with []":         `{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1","mesh_ip":"10.99.0.2","public_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","routed_subnets":[]}`,
	} {
		var empty SnapshotPeer
		if err := json.Unmarshal([]byte(doc), &empty); err != nil {
			t.Fatalf("%s: Unmarshal: %v", name, err)
		}
		if len(empty.RoutedSubnets) != 0 {
			t.Errorf("%s: RoutedSubnets = %#v, want an empty list", name, empty.RoutedSubnets)
		}
	}

	data, err := json.Marshal(SnapshotPeer{NodeID: "n-001"})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if s := string(data); strings.Contains(s, `"routed_subnets"`) {
		t.Errorf("routed_subnets should be omitted when nil, got: %s", s)
	}
}

func TestPeer_RoutedSubnetsTag(t *testing.T) {
	orig := Peer{ID: "n-002", AllowedIPs: []string{"10.99.0.2/32", "10.20.0.0/16"}, RoutedSubnets: []string{"10.20.0.0/16"}}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)
	if s := string(data); !strings.Contains(s, `"routed_subnets":["10.20.0.0/16"]`) {
		t.Errorf("routed subnets should serialize under the routed_subnets key, got: %s", s)
	}

	orig.RoutedSubnets = nil
	data, _ = roundTrip(t, orig)
	if s := string(data); strings.Contains(s, `"routed_subnets"`) {
		t.Errorf("routed_subnets should be omitted when nil, got: %s", s)
	}
}

func TestPeer_FallbacksTag(t *testing.T) {
	orig := Peer{ID: "n-002", Endpoints: []string{"203.0.113.1:51820", "203.0.113.2:51820"}, Fallbacks: []string{"203.0.113.1:51820", "203.0.113.2:51820"}}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)
	if s := string(data); !strings.Contains(s, `"fallbacks":["203.0.113.1:51820","203.0.113.2:51820"]`) {
		t.Errorf("fallbacks should serialize under the fallbacks key, got: %s", s)
	}

	orig.Fallbacks = nil
	data, _ = roundTrip(t, orig)
	if s := string(data); strings.Contains(s, `"fallbacks"`) {
		t.Errorf("fallbacks should be omitted when nil, got: %s", s)
	}
}

func TestPeer_EndpointsTag(t *testing.T) {
	orig := Peer{ID: "n-002", Endpoint: "10.0.0.5:51820", Endpoints: []string{"10.0.0.5:51820", "203.0.113.1:51820"}}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)
	if s := string(data); !strings.Contains(s, `"endpoints":["10.0.0.5:51820","203.0.113.1:51820"]`) {
		t.Errorf("endpoints should serialize under the endpoints key, got: %s", s)
	}

	orig.Endpoints = nil
	data, _ = roundTrip(t, orig)
	if s := string(data); strings.Contains(s, `"endpoints"`) {
		t.Errorf("endpoints should be omitted when nil, got: %s", s)
	}
}

func TestPolicyRule_PortsOmittedWhenNil(t *testing.T) {
	// Nil Ports → no "ports" key (icmp carries no ports).
	orig := PolicyRule{Protocol: "icmp", SourceCIDR: "10.0.0.0/8", DestinationCIDR: "10.0.0.0/8"}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)
	if s := string(data); strings.Contains(s, `"ports"`) {
		t.Errorf("ports should be omitted when nil, got: %s", s)
	}

	// Set Ports → {"from":443,"to":443}.
	orig.Protocol = "tcp"
	orig.Ports = &PortRange{From: 443, To: 443}
	data2, got2 := roundTrip(t, orig)
	requireEqual(t, orig, got2)
	if s := string(data2); !strings.Contains(s, `"ports":{"from":443,"to":443}`) {
		t.Errorf(`ports should serialize as {"from":443,"to":443}, got: %s`, s)
	}
}

// TestPolicyRule_DecodesAllowOnlyFormat pins how the allow-only rule format
// reads: log is a plain boolean whose absence means false, and the action key
// of the format before plexsphere/plexsphere#1058 survives decoding whenever
// it is present, an empty value included, so the engine can refuse anything
// but allow.
func TestPolicyRule_DecodesAllowOnlyFormat(t *testing.T) {
	var logged PolicyRule
	if err := json.Unmarshal([]byte(`{"protocol":"tcp","source_cidr":"10.99.0.2/32","destination_cidr":"10.99.0.1/32","ports":{"from":22,"to":22},"log":true}`), &logged); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if !logged.Log || logged.LegacyAction != nil {
		t.Errorf("Log = %v, LegacyAction = %v; want true, nil", logged.Log, logged.LegacyAction)
	}

	for _, body := range []string{
		`{"protocol":"any","source_cidr":"fd00:99::/64","destination_cidr":"fd00:99::1/128"}`,
		`{"protocol":"any","source_cidr":"fd00:99::/64","destination_cidr":"fd00:99::1/128","log":null}`,
	} {
		var r PolicyRule
		if err := json.Unmarshal([]byte(body), &r); err != nil {
			t.Fatalf("Unmarshal(%s) error = %v", body, err)
		}
		if r.Log {
			t.Errorf("Unmarshal(%s): Log = true, want false", body)
		}
	}

	for _, action := range []string{"deny", ""} {
		var r PolicyRule
		body := `{"action":"` + action + `","protocol":"any","source_cidr":"10.0.0.0/8","destination_cidr":"10.0.0.0/8"}`
		if err := json.Unmarshal([]byte(body), &r); err != nil {
			t.Fatalf("Unmarshal(%s) error = %v", body, err)
		}
		if r.LegacyAction == nil || *r.LegacyAction != action {
			t.Errorf("Unmarshal(%s): LegacyAction = %v, want %q", body, r.LegacyAction, action)
		}
	}
}

func TestPolicyRule_MarshalOmitsLogAndAction(t *testing.T) {
	data, err := json.Marshal(PolicyRule{Protocol: "any", SourceCIDR: "10.0.0.0/8", DestinationCIDR: "10.0.0.0/8"})
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	for _, key := range []string{`"log"`, `"action"`} {
		if strings.Contains(string(data), key) {
			t.Errorf("Marshal() = %s, want no %s key", data, key)
		}
	}
}

// The pull names every compiled row's (Policy, revision) pair in revisions,
// which plexd echoes in its policy status report; a control plane before
// plexsphere/plexsphere#1059 sends no such key.
func TestPolicySnapshot_DecodesRevisions(t *testing.T) {
	const withRevisions = `{"revision_id":"r1","fingerprint":"fp","rules":[],` +
		`"revisions":[{"policy_id":"p1","revision_id":"r1"},{"policy_id":"p2","revision_id":"r7"}]}`
	var got PolicySnapshot
	if err := json.Unmarshal([]byte(withRevisions), &got); err != nil {
		t.Fatalf("Unmarshal(%s) error = %v", withRevisions, err)
	}
	want := []PolicyRevisionRef{{PolicyID: "p1", RevisionID: "r1"}, {PolicyID: "p2", RevisionID: "r7"}}
	if !slices.Equal(got.Revisions, want) {
		t.Errorf("Revisions = %+v, want %+v", got.Revisions, want)
	}

	const withoutRevisions = `{"revision_id":"r1","fingerprint":"fp","rules":[]}`
	var old PolicySnapshot
	if err := json.Unmarshal([]byte(withoutRevisions), &old); err != nil {
		t.Fatalf("Unmarshal(%s) error = %v", withoutRevisions, err)
	}
	if old.Revisions != nil {
		t.Errorf("Revisions = %+v, want nil for a block without the key", old.Revisions)
	}
}

// Clone backs the reconciler's stored snapshot and the Enforcer's record of
// what it installed, so a later change to the pulled block must not reach
// either through a shared slice or pointer.
func TestPolicySnapshot_Clone(t *testing.T) {
	action := "allow"
	src := &PolicySnapshot{
		RevisionID:  "r1",
		Fingerprint: "fp",
		Rules: []PolicyRule{
			{Protocol: "tcp", SourceCIDR: "10.0.0.0/24", DestinationCIDR: "10.0.0.1/32", Ports: &PortRange{From: 443, To: 443}, LegacyAction: &action},
		},
		Revisions: []PolicyRevisionRef{{PolicyID: "p1", RevisionID: "r1"}},
	}
	got := src.Clone()
	if !reflect.DeepEqual(got, src) {
		t.Fatalf("Clone() = %+v, want a copy equal to %+v", got, src)
	}

	src.Rules[0].SourceCIDR = "mutated"
	src.Rules[0].Ports.From = 8443
	*src.Rules[0].LegacyAction = "deny"
	src.Revisions[0].RevisionID = "mutated"

	if got.Rules[0].SourceCIDR != "10.0.0.0/24" {
		t.Errorf("Rules share memory with the source: SourceCIDR = %q", got.Rules[0].SourceCIDR)
	}
	if got.Rules[0].Ports.From != 443 {
		t.Errorf("Ports shares memory with the source: From = %d", got.Rules[0].Ports.From)
	}
	if *got.Rules[0].LegacyAction != "allow" {
		t.Errorf("LegacyAction shares memory with the source: %q", *got.Rules[0].LegacyAction)
	}
	if got.Revisions[0].RevisionID != "r1" {
		t.Errorf("Revisions share memory with the source: RevisionID = %q", got.Revisions[0].RevisionID)
	}
}

func TestPolicySnapshot_CloneNil(t *testing.T) {
	var p *PolicySnapshot
	if got := p.Clone(); got != nil {
		t.Errorf("(*PolicySnapshot)(nil).Clone() = %+v, want nil", got)
	}
}

func TestTypesMetricPoint(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	orig := MetricPoint{
		Timestamp: now,
		Group:     "system",
		PeerID:    "",
		Data:      json.RawMessage(`{"cpu":0.42}`),
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// PeerID should be omitted when empty.
	if s := string(data); strings.Contains(s, `"peer_id"`) {
		t.Errorf("peer_id should be omitted when empty, got: %s", s)
	}

	// With PeerID set.
	orig.PeerID = "n-002"
	data2, got2 := roundTrip(t, orig)
	requireEqual(t, orig, got2)
	if s := string(data2); !strings.Contains(s, `"peer_id"`) {
		t.Errorf("peer_id should be present when set, got: %s", s)
	}
}

func TestTypesLogEntry(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	orig := LogEntry{
		Timestamp: now,
		Source:    "systemd",
		Unit:      "plexd.service",
		Message:   "started",
		Severity:  "info",
		Hostname:  "node-1",
	}
	_, got := roundTrip(t, orig)
	requireEqual(t, orig, got)
}

func TestTypesMetricSample(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	orig := MetricSample{
		Group:     MetricGroupPeerLatency,
		Name:      "rtt_ms",
		Value:     12.5,
		Labels:    map[string]string{"peer_id": "n-002"},
		Timestamp: now,
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// Exactly the five contract keys, nothing more.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 5 {
		t.Errorf("expected exactly 5 JSON keys, got %d: %v", len(raw), raw)
	}
	for _, key := range []string{"group", "name", "value", "labels", "timestamp"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}

	// labels is omitted when empty.
	orig.Labels = nil
	data2, got2 := roundTrip(t, orig)
	requireEqual(t, orig, got2)
	if s := string(data2); strings.Contains(s, `"labels"`) {
		t.Errorf("labels should be omitted when empty, got: %s", s)
	}
}

func TestTypesLogLine(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	orig := LogLine{
		Severity:  "info",
		Unit:      "plexd.service",
		Hostname:  "node-1",
		Message:   "started",
		Timestamp: now,
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// Exactly the five contract keys, nothing more.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 5 {
		t.Errorf("expected exactly 5 JSON keys, got %d: %v", len(raw), raw)
	}
	for _, key := range []string{"severity", "unit", "hostname", "message", "timestamp"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}

	// unit and hostname are omitted when empty.
	orig.Unit = ""
	orig.Hostname = ""
	data2, got2 := roundTrip(t, orig)
	requireEqual(t, orig, got2)
	if s := string(data2); strings.Contains(s, `"unit"`) {
		t.Errorf("unit should be omitted when empty, got: %s", s)
	}
	if s := string(data2); strings.Contains(s, `"hostname"`) {
		t.Errorf("hostname should be omitted when empty, got: %s", s)
	}
}

func TestTypesAuditEvent(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	orig := AuditEvent{
		Source:    "systemd",
		Action:    "unit_start",
		Outcome:   "success",
		Timestamp: now,
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// Exactly the four contract keys, nothing more.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 4 {
		t.Errorf("expected exactly 4 JSON keys, got %d: %v", len(raw), raw)
	}
	for _, key := range []string{"source", "action", "outcome", "timestamp"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}
}

func TestTypesIngestReceipt(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	orig := IngestReceipt{
		AcceptedAt: now,
		Records:    17,
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// Exactly the two contract keys, nothing more.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 2 {
		t.Errorf("expected exactly 2 JSON keys, got %d: %v", len(raw), raw)
	}
	for _, key := range []string{"accepted_at", "records"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}
}

func TestTypesNodeStateReportRequest(t *testing.T) {
	orig := NodeStateReportRequest{
		Value:       "healthy",
		WorkloadTag: "app/web",
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// Exactly the two contract keys, nothing more.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 2 {
		t.Errorf("expected exactly 2 JSON keys, got %d: %v", len(raw), raw)
	}
	for _, key := range []string{"value", "workload_tag"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}

	// workload_tag is omitted when empty.
	orig.WorkloadTag = ""
	data2, got2 := roundTrip(t, orig)
	requireEqual(t, orig, got2)
	if s := string(data2); strings.Contains(s, `"workload_tag"`) {
		t.Errorf("workload_tag should be omitted when empty, got: %s", s)
	}
}

func TestTypesNodeStateReportResponse(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	orig := NodeStateReportResponse{
		AcceptedAt: now,
		Key:        "app/web",
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// Exactly the two contract keys, nothing more.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 2 {
		t.Errorf("expected exactly 2 JSON keys, got %d: %v", len(raw), raw)
	}
	for _, key := range []string{"accepted_at", "key"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}
}

func TestTypesNodeStateExecution(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	orig := NodeStateExecution{
		ExecutionID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0",
		Action:      "gather_info",
		Type:        ActionKindBuiltin,
		Parameters: map[string]json.RawMessage{
			"target":   json.RawMessage(`"10.42.0.5"`),
			"retries":  json.RawMessage(`3`),
			"since_ns": json.RawMessage(`1769500800123456789`),
			"verbose":  json.RawMessage(`true`),
			"label":    json.RawMessage(`null`),
			"tags":     json.RawMessage(`["a","b"]`),
			"nested":   json.RawMessage(`{"k":"v"}`),
		},
		Status:      ExecutionStatusPending,
		RequestedAt: now,
		ExpiresAt:   now.Add(5 * time.Minute),
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// Verify snake_case keys: exactly the seven contract keys, nothing more.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 7 {
		t.Errorf("expected exactly 7 JSON keys, got %d: %v", len(raw), raw)
	}
	for _, key := range []string{"execution_id", "action", "type", "parameters", "status", "requested_at", "expires_at"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}

	// A parameter value keeps the JSON text it arrived as. since_ns is the
	// regression: decoded into an any it would come back as 1769500800123456800,
	// because float64 cannot hold an integer that large.
	wantParams := map[string]string{
		"target":   `"10.42.0.5"`,
		"retries":  `3`,
		"since_ns": `1769500800123456789`,
		"verbose":  `true`,
		"label":    `null`,
		"tags":     `["a","b"]`,
		"nested":   `{"k":"v"}`,
	}
	for name, want := range wantParams {
		if got := string(got.Parameters[name]); got != want {
			t.Errorf("Parameters[%q] = %s, want %s", name, got, want)
		}
	}

	// A null parameters block decodes to a nil map, not an empty one.
	const nullParams = `{"execution_id":"exec-1","action":"restart","type":"hook","parameters":null,` +
		`"status":"ack","requested_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-01T00:05:00Z"}`
	var nulled NodeStateExecution
	if err := json.Unmarshal([]byte(nullParams), &nulled); err != nil {
		t.Fatalf("unmarshal null parameters: %v", err)
	}
	if nulled.Parameters != nil {
		t.Errorf("parameters:null should decode to a nil map, got %#v", nulled.Parameters)
	}
	if nulled.Type != ActionKindHook {
		t.Errorf("Type = %q, want %q", nulled.Type, ActionKindHook)
	}
	if nulled.Status != ExecutionStatusAck {
		t.Errorf("Status = %q, want %q", nulled.Status, ExecutionStatusAck)
	}
	// An entry nobody cancelled omits cancel_requested_at, so the keys above are
	// the whole wire shape.
	if nulled.CancelRequestedAt != nil {
		t.Errorf("CancelRequestedAt = %v for an entry without the key, want nil", nulled.CancelRequestedAt)
	}
}

// TestTypesNodeStateExecution_CancelRequestedAt pins the optional cancel request
// a started entry carries once an operator cancelled its Execution.
func TestTypesNodeStateExecution_CancelRequestedAt(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	requested := now.Add(-time.Minute)
	orig := NodeStateExecution{
		ExecutionID:       "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0",
		Action:            "deploy",
		Type:              ActionKindHook,
		Status:            ExecutionStatusStarted,
		RequestedAt:       now.Add(-5 * time.Minute),
		ExpiresAt:         now.Add(5 * time.Minute),
		CancelRequestedAt: &requested,
	}

	t.Run("set", func(t *testing.T) {
		data, got := roundTrip(t, orig)
		requireEqual(t, orig, got)

		var raw map[string]json.RawMessage
		if err := json.Unmarshal(data, &raw); err != nil {
			t.Fatal(err)
		}
		if len(raw) != 8 {
			t.Errorf("expected exactly 8 JSON keys, got %d: %v", len(raw), raw)
		}
		if _, ok := raw["cancel_requested_at"]; !ok {
			t.Error(`expected JSON key "cancel_requested_at"`)
		}
		if got.CancelRequestedAt == nil || !got.CancelRequestedAt.Equal(requested) {
			t.Errorf("CancelRequestedAt = %v, want %v", got.CancelRequestedAt, requested)
		}
	})

	t.Run("nil is omitted", func(t *testing.T) {
		plain := orig
		plain.CancelRequestedAt = nil
		data, err := json.Marshal(plain)
		if err != nil {
			t.Fatal(err)
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(data, &raw); err != nil {
			t.Fatal(err)
		}
		if len(raw) != 7 {
			t.Errorf("expected exactly 7 JSON keys, got %d: %v", len(raw), raw)
		}
		if _, ok := raw["cancel_requested_at"]; ok {
			t.Error(`unexpected JSON key "cancel_requested_at" for a nil request`)
		}
	})

	t.Run("null decodes to nil", func(t *testing.T) {
		const body = `{"execution_id":"exec-1","action":"deploy","type":"hook","parameters":null,` +
			`"status":"started","requested_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-01T00:05:00Z",` +
			`"cancel_requested_at":null}`
		var got NodeStateExecution
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if got.CancelRequestedAt != nil {
			t.Errorf("CancelRequestedAt = %v for a null value, want nil", got.CancelRequestedAt)
		}
	})

	t.Run("malformed value fails the decode", func(t *testing.T) {
		const body = `{"execution_id":"exec-1","action":"deploy","type":"hook","parameters":null,` +
			`"status":"started","requested_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-01T00:05:00Z",` +
			`"cancel_requested_at":"yesterday"}`
		var got NodeStateExecution
		if err := json.Unmarshal([]byte(body), &got); err == nil {
			t.Fatalf("unmarshal of a malformed cancel_requested_at succeeded with %v, want an error", got.CancelRequestedAt)
		}
	})
}

// TestTypesNodeStateExecution_PlexdHookType pins the wire value the control
// plane dispatches a PlexdHook with. A typo in the constant would turn every
// such dispatch into unsupported_action_type.
func TestTypesNodeStateExecution_PlexdHookType(t *testing.T) {
	const body = `{"execution_id":"exec-1","action":"e2e-pinned","type":"plexd_hook","parameters":{"count":3},` +
		`"status":"pending","requested_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-01T00:05:00Z"}`
	var got NodeStateExecution
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Type != ActionKindPlexdHook {
		t.Errorf("Type = %q, want %q", got.Type, ActionKindPlexdHook)
	}
	if got.Action != "e2e-pinned" {
		t.Errorf("Action = %q, want the PlexdHook's metadata.name %q", got.Action, "e2e-pinned")
	}
}

func TestTypesNodeStateSession(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	tests := []struct {
		name       string
		session    NodeStateSession
		targetKey  string
		targetKeys []string
	}{
		{
			name: "ssh",
			session: NodeStateSession{
				SessionID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b0",
				JTI:       "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b0",
				Kind:      SessionKindSSH,
				Target: SessionTarget{SSH: &SessionTargetSSH{
					User:            "operator",
					AllowedCommands: []string{"systemctl restart plexd", "journalctl -u plexd"},
				}},
				ExpiresAt:          now.Add(30 * time.Minute),
				IdleTimeoutSeconds: 300,
			},
			targetKey:  "ssh",
			targetKeys: []string{"user", "allowed_commands"},
		},
		{
			name: "ssh, not as the superuser",
			session: NodeStateSession{
				SessionID:          "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b5",
				JTI:                "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b5",
				Kind:               SessionKindSSH,
				Target:             SessionTarget{SSH: &SessionTargetSSH{User: "operator", SuperuserDenied: true}},
				ExpiresAt:          now.Add(30 * time.Minute),
				IdleTimeoutSeconds: 300,
			},
			targetKey:  "ssh",
			targetKeys: []string{"user", "superuser_denied"},
		},
		{
			name: "k8s",
			session: NodeStateSession{
				SessionID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
				JTI:       "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
				Kind:      SessionKindK8s,
				Target: SessionTarget{K8s: &SessionTargetK8s{
					User:              "alice@example.com",
					ImpersonateGroups: []string{"sre", "oncall"},
				}},
				ExpiresAt:          now.Add(15 * time.Minute),
				IdleTimeoutSeconds: 120,
			},
			targetKey:  "k8s",
			targetKeys: []string{"user", "impersonate_groups"},
		},
		{
			name: "tcp",
			session: NodeStateSession{
				SessionID:          "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2",
				JTI:                "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2",
				Kind:               SessionKindTCP,
				Target:             SessionTarget{TCP: &SessionTargetTCP{Host: "10.42.0.5", Port: 5432}},
				ExpiresAt:          now.Add(1 * time.Hour),
				IdleTimeoutSeconds: 60,
			},
			targetKey:  "tcp",
			targetKeys: []string{"host", "port"},
		},
		{
			name: "desktop, a new desktop with approval",
			session: NodeStateSession{
				SessionID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b3",
				JTI:       "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b3",
				Kind:      SessionKindDesktop,
				Target: SessionTarget{Desktop: &SessionTargetDesktop{
					Mode:             DesktopModeNewDesktop,
					User:             "alice",
					ApprovalRequired: true,
				}},
				ExpiresAt:          now.Add(1 * time.Hour),
				IdleTimeoutSeconds: 900,
			},
			targetKey:  "desktop",
			targetKeys: []string{"mode", "user", "approval_required"},
		},
		{
			name: "desktop, a new desktop not as the superuser",
			session: NodeStateSession{
				SessionID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b6",
				JTI:       "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b6",
				Kind:      SessionKindDesktop,
				Target: SessionTarget{Desktop: &SessionTargetDesktop{
					Mode:            DesktopModeNewDesktop,
					User:            "alice",
					SuperuserDenied: true,
				}},
				ExpiresAt:          now.Add(1 * time.Hour),
				IdleTimeoutSeconds: 900,
			},
			targetKey:  "desktop",
			targetKeys: []string{"mode", "user", "superuser_denied"},
		},
		{
			name: "desktop, the current screen without approval",
			session: NodeStateSession{
				SessionID:          "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b4",
				JTI:                "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b4",
				Kind:               SessionKindDesktop,
				Target:             SessionTarget{Desktop: &SessionTargetDesktop{Mode: DesktopModeCurrentScreen}},
				ExpiresAt:          now.Add(1 * time.Hour),
				IdleTimeoutSeconds: 900,
			},
			targetKey:  "desktop",
			targetKeys: []string{"mode"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, got := roundTrip(t, tt.session)
			requireEqual(t, tt.session, got)

			// Verify snake_case keys: exactly the six contract keys, nothing more.
			var raw map[string]json.RawMessage
			if err := json.Unmarshal(data, &raw); err != nil {
				t.Fatal(err)
			}
			if len(raw) != 6 {
				t.Errorf("expected exactly 6 JSON keys, got %d: %v", len(raw), raw)
			}
			for _, key := range []string{"session_id", "jti", "kind", "target", "expires_at", "idle_timeout_seconds"} {
				if _, ok := raw[key]; !ok {
					t.Errorf("expected JSON key %q", key)
				}
			}

			// The target carries exactly the one-of member the kind selects.
			var target map[string]json.RawMessage
			if err := json.Unmarshal(raw["target"], &target); err != nil {
				t.Fatalf("decode target: %v", err)
			}
			if len(target) != 1 {
				t.Errorf("expected exactly 1 one-of member, got %d: %v", len(target), target)
			}
			member, ok := target[tt.targetKey]
			if !ok {
				t.Fatalf("target missing member %q: %v", tt.targetKey, target)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(member, &fields); err != nil {
				t.Fatalf("decode target.%s: %v", tt.targetKey, err)
			}
			if len(fields) != len(tt.targetKeys) {
				t.Errorf("target.%s = %s, want exactly the keys %v", tt.targetKey, member, tt.targetKeys)
			}
			for _, key := range tt.targetKeys {
				if _, ok := fields[key]; !ok {
					t.Errorf("target.%s missing key %q", tt.targetKey, key)
				}
			}
		})
	}

	// An entry without idle_timeout_seconds means "no idle window": it decodes
	// to a zero, not to a default.
	const noIdle = `{"session_id":"sess-1","jti":"sess-1","kind":"tcp",` +
		`"target":{"tcp":{"host":"10.42.0.5","port":5432}},"expires_at":"2026-01-01T00:30:00Z"}`
	var got NodeStateSession
	if err := json.Unmarshal([]byte(noIdle), &got); err != nil {
		t.Fatalf("unmarshal without idle_timeout_seconds: %v", err)
	}
	if got.IdleTimeoutSeconds != 0 {
		t.Errorf("IdleTimeoutSeconds = %d, want 0", got.IdleTimeoutSeconds)
	}
	if got.Kind != SessionKindTCP {
		t.Errorf("Kind = %q, want %q", got.Kind, SessionKindTCP)
	}
	if got.Target.TCP == nil || got.Target.TCP.Port != 5432 {
		t.Errorf("Target.TCP = %+v, want host 10.42.0.5 port 5432", got.Target.TCP)
	}
	if got.Target.SSH != nil || got.Target.K8s != nil || got.Target.Desktop != nil {
		t.Errorf("unset one-of members should stay nil, got %+v", got.Target)
	}
}

// contractDesktopSessionExample is the desktop entry of the pull's sessions
// block that the contract prints in "The desktop entry of the pull", a part of
// its section "Desktop sessions" (plexsphere/plexsphere@e04db42814,
// docs/reference/api/plexd-agent-contract.md).
const contractDesktopSessionExample = `{
  "session_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2",
  "jti": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2",
  "kind": "desktop",
  "target": { "desktop": { "mode": "new_desktop", "user": "alice", "direct_path_disabled": true, "superuser_denied": true } },
  "expires_at": "2026-12-14T14:00:00Z",
  "idle_timeout_seconds": 900
}`

func TestSessionTargetDesktop_DecodesContractExample(t *testing.T) {
	var got NodeStateSession
	if err := json.Unmarshal([]byte(contractDesktopSessionExample), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	want := NodeStateSession{
		SessionID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2",
		JTI:       "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2",
		Kind:      SessionKindDesktop,
		Target: SessionTarget{Desktop: &SessionTargetDesktop{
			Mode:               DesktopModeNewDesktop,
			User:               "alice",
			DirectPathDisabled: true,
			SuperuserDenied:    true,
		}},
		ExpiresAt:          time.Date(2026, 12, 14, 14, 0, 0, 0, time.UTC),
		IdleTimeoutSeconds: 900,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("session = %+v with target.desktop %+v, want %+v with %+v", got, got.Target.Desktop, want, want.Target.Desktop)
	}

	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(contractDesktopSessionExample)); err != nil {
		t.Fatalf("compact the contract's example: %v", err)
	}
	data, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(data) != compact.String() {
		t.Errorf("marshal = %s, want the contract's example %s", data, compact.String())
	}
}

// A desktop target decodes into the Desktop member alone, and a target of
// another kind leaves that member nil. The control plane sends
// approval_required, direct_path_disabled and superuser_denied only when they
// are true, so an absent approval_required asks nobody, an absent
// direct_path_disabled leaves the direct path open, and an absent
// superuser_denied makes no statement on the account.
func TestSessionTarget_DecodesEachKind(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want SessionTarget
	}{
		{
			name: "desktop, the current screen",
			raw:  `{"desktop":{"mode":"current_screen"}}`,
			want: SessionTarget{Desktop: &SessionTargetDesktop{Mode: DesktopModeCurrentScreen}},
		},
		{
			name: "desktop, the current screen with approval",
			raw:  `{"desktop":{"mode":"current_screen","approval_required":true}}`,
			want: SessionTarget{Desktop: &SessionTargetDesktop{Mode: DesktopModeCurrentScreen, ApprovalRequired: true}},
		},
		{
			name: "desktop, the current screen off the direct path",
			raw:  `{"desktop":{"mode":"current_screen","direct_path_disabled":true}}`,
			want: SessionTarget{Desktop: &SessionTargetDesktop{Mode: DesktopModeCurrentScreen, DirectPathDisabled: true}},
		},
		{
			name: "desktop, a new desktop without approval",
			raw:  `{"desktop":{"mode":"new_desktop","user":"alice"}}`,
			want: SessionTarget{Desktop: &SessionTargetDesktop{Mode: DesktopModeNewDesktop, User: "alice"}},
		},
		{
			name: "desktop, every member",
			raw:  `{"desktop":{"mode":"new_desktop","user":"alice","approval_required":true,"direct_path_disabled":true,"superuser_denied":true}}`,
			want: SessionTarget{Desktop: &SessionTargetDesktop{
				Mode: DesktopModeNewDesktop, User: "alice", ApprovalRequired: true, DirectPathDisabled: true, SuperuserDenied: true,
			}},
		},
		{
			name: "ssh",
			raw:  `{"ssh":{"user":"operator","allowed_commands":["uptime"]}}`,
			want: SessionTarget{SSH: &SessionTargetSSH{User: "operator", AllowedCommands: []string{"uptime"}}},
		},
		{
			name: "ssh, not as the superuser",
			raw:  `{"ssh":{"user":"operator","allowed_commands":["uptime"],"superuser_denied":true}}`,
			want: SessionTarget{SSH: &SessionTargetSSH{User: "operator", AllowedCommands: []string{"uptime"}, SuperuserDenied: true}},
		},
		{
			name: "k8s",
			raw:  `{"k8s":{"user":"alice@example.com","impersonate_groups":["sre"]}}`,
			want: SessionTarget{K8s: &SessionTargetK8s{User: "alice@example.com", ImpersonateGroups: []string{"sre"}}},
		},
		{
			name: "tcp",
			raw:  `{"tcp":{"host":"10.42.0.5","port":5432}}`,
			want: SessionTarget{TCP: &SessionTargetTCP{Host: "10.42.0.5", Port: 5432}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got SessionTarget
			if err := json.Unmarshal([]byte(tt.raw), &got); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				gotJSON, _ := json.Marshal(got)
				t.Errorf("target = %s, want %s", gotJSON, tt.raw)
			}
			data, err := json.Marshal(tt.want)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(data) != tt.raw {
				t.Errorf("marshal = %s, want %s", data, tt.raw)
			}
		})
	}

	// The control plane never sends a flag as false or null, but either reads as
	// an absent one, and the node leaves a false one out.
	for _, tt := range []struct {
		name string
		raw  string
		want SessionTarget
		out  string
	}{
		{
			name: "desktop, every flag false",
			raw:  `{"desktop":{"mode":"current_screen","approval_required":false,"direct_path_disabled":false,"superuser_denied":false}}`,
			want: SessionTarget{Desktop: &SessionTargetDesktop{Mode: DesktopModeCurrentScreen}},
			out:  `{"desktop":{"mode":"current_screen"}}`,
		},
		{
			name: "desktop, superuser_denied null",
			raw:  `{"desktop":{"mode":"new_desktop","user":"alice","superuser_denied":null}}`,
			want: SessionTarget{Desktop: &SessionTargetDesktop{Mode: DesktopModeNewDesktop, User: "alice"}},
			out:  `{"desktop":{"mode":"new_desktop","user":"alice"}}`,
		},
		{
			name: "ssh, superuser_denied false",
			raw:  `{"ssh":{"user":"operator","superuser_denied":false}}`,
			want: SessionTarget{SSH: &SessionTargetSSH{User: "operator"}},
			out:  `{"ssh":{"user":"operator"}}`,
		},
		{
			name: "ssh, superuser_denied null",
			raw:  `{"ssh":{"user":"operator","superuser_denied":null}}`,
			want: SessionTarget{SSH: &SessionTargetSSH{User: "operator"}},
			out:  `{"ssh":{"user":"operator"}}`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var got SessionTarget
			if err := json.Unmarshal([]byte(tt.raw), &got); err != nil {
				t.Fatalf("decode: %v", err)
			}
			data, err := json.Marshal(got)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("target = %s, want %s", data, tt.out)
			}
			if string(data) != tt.out {
				t.Errorf("marshal = %s, want %s", data, tt.out)
			}
		})
	}
}

func TestTypesIntegrityViolationsRequest(t *testing.T) {
	digest := base64.StdEncoding.EncodeToString(make([]byte, sha256.Size))
	orig := IntegrityViolationsRequest{
		Violations: []IntegrityViolationReport{{
			Kind:             IntegrityKindBinaryChecksum,
			DetectedBy:       IntegrityDetectorStartupScan,
			ArtifactID:       "/usr/local/bin/plexd",
			ExpectedChecksum: digest,
			ObservedChecksum: digest,
		}},
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	var raw struct {
		Violations []map[string]json.RawMessage `json:"violations"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw.Violations) != 1 {
		t.Fatalf("violations = %d entries, want 1", len(raw.Violations))
	}

	entry := raw.Violations[0]
	for _, key := range []string{"kind", "detected_by", "artifact_id", "expected_checksum", "observed_checksum"} {
		if _, ok := entry[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}
	// The handler decodes with DisallowUnknownFields, so the two fields the
	// agent used to send must be gone rather than merely unread, and the
	// fingerprint pair must stay absent on a checksum kind.
	for _, key := range []string{"type", "path", "actual_checksum", "detail", "timestamp",
		"observed_fingerprint", "expected_fingerprint"} {
		if _, ok := entry[key]; ok {
			t.Errorf("unexpected JSON key %q on a binary_checksum entry", key)
		}
	}
}

func TestTypesIntegrityViolationReport_HostKeyOmitsChecksums(t *testing.T) {
	orig := IntegrityViolationReport{
		Kind:                IntegrityKindSSHHostKey,
		DetectedBy:          IntegrityDetectorStartupScan,
		ArtifactID:          "/var/lib/plexd/ssh_host_ed25519_key",
		ObservedFingerprint: "SHA256:6QGz1Q4iE2zG5p2N3oRZb8ZsT4nKqJgY3oZmP8eFvWk",
		ExpectedFingerprint: "SHA256:7QGz1Q4iE2zG5p2N3oRZb8ZsT4nKqJgY3oZmP8eFvWk",
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"observed_fingerprint", "expected_fingerprint"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}
	for _, key := range []string{"observed_checksum", "expected_checksum"} {
		if _, ok := raw[key]; ok {
			t.Errorf("ssh_host_key entry carries %q, which the contract refuses", key)
		}
	}
}

func TestBridgeInfo_JSONRoundTrip(t *testing.T) {
	orig := BridgeInfo{
		Enabled:         true,
		AccessInterface: "eth1",
		ActiveRoutes:    5,
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// Verify snake_case keys.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"enabled", "access_interface", "active_routes"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}
}

// TestTypesBridgeInfo round-trips BridgeInfo directly. Bridge managers still
// produce this type (issue #23 reuses it), so its wire shape must stay covered
// even though it no longer travels in the heartbeat request.
func TestTypesBridgeInfo(t *testing.T) {
	// Base case.
	orig := BridgeInfo{
		Enabled:         true,
		AccessInterface: "eth1",
		ActiveRoutes:    3,
	}
	_, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// Relay-fields variant.
	relay := BridgeInfo{
		Enabled:             true,
		AccessInterface:     "eth1",
		ActiveRoutes:        3,
		RelayEnabled:        true,
		ActiveRelaySessions: 2,
	}
	_, gotRelay := roundTrip(t, relay)
	requireEqual(t, relay, gotRelay)
}

// TestRelayConfig_JSONRoundTrip pins the bridge.relay block in the control
// plane's NodeStateBridgeRelay shape: a populated block decodes field for field
// and re-encodes to the same bytes, an empty assignment list stays an empty
// list, and a null block is no relay at all.
func TestRelayConfig_JSONRoundTrip(t *testing.T) {
	t.Run("populated block", func(t *testing.T) {
		const block = `{"enabled":true,"listen_port":51821,"assignments":[{"peer_node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1","fallback_endpoint":"203.0.113.50","fallback_endpoint_port":51821}],"relay_peers":[{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1","public_key":"pubkey-c1"}]}`
		var got RelayConfig
		if err := json.Unmarshal([]byte(block), &got); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		want := RelayConfig{
			Enabled:    true,
			ListenPort: 51821,
			Assignments: []RelayAssignment{
				{PeerNodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", FallbackEndpoint: "203.0.113.50", FallbackEndpointPort: 51821},
			},
			RelayPeers: []RelayPeer{
				{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1", PublicKey: "pubkey-c1"},
			},
		}
		if got.Enabled != want.Enabled || got.ListenPort != want.ListenPort || !slices.Equal(got.Assignments, want.Assignments) || !slices.Equal(got.RelayPeers, want.RelayPeers) {
			t.Errorf("decoded = %#v, want %#v", got, want)
		}

		out, err := json.Marshal(got)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if string(out) != block {
			t.Errorf("re-encoded block differs\nwant: %s\n got: %s", block, out)
		}
	})

	t.Run("disabled block without assignments", func(t *testing.T) {
		var got RelayConfig
		if err := json.Unmarshal([]byte(`{"enabled":false,"listen_port":51821,"assignments":[]}`), &got); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if got.Enabled {
			t.Error("Enabled = true, want false")
		}
		if got.ListenPort != 51821 {
			t.Errorf("ListenPort = %d, want 51821", got.ListenPort)
		}
		if got.Assignments == nil || len(got.Assignments) != 0 {
			t.Errorf("Assignments = %#v, want empty non-nil slice", got.Assignments)
		}
	})

	// A control plane that predates relay_peers leaves the key out, which
	// decodes to a nil list; one that serves no relay peer sends [].
	t.Run("relay peers absent and empty", func(t *testing.T) {
		var absent RelayConfig
		if err := json.Unmarshal([]byte(`{"enabled":true,"listen_port":51821,"assignments":[]}`), &absent); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if absent.RelayPeers != nil {
			t.Errorf("RelayPeers without the key = %#v, want nil", absent.RelayPeers)
		}
		var empty RelayConfig
		if err := json.Unmarshal([]byte(`{"enabled":true,"listen_port":51821,"assignments":[],"relay_peers":[]}`), &empty); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if empty.RelayPeers == nil || len(empty.RelayPeers) != 0 {
			t.Errorf("RelayPeers from [] = %#v, want an empty, non-nil list", empty.RelayPeers)
		}
	})

	t.Run("null relay block", func(t *testing.T) {
		var got BridgeSnapshot
		if err := json.Unmarshal([]byte(`{"relay":null,"user_access":null,"ingress":null,"site_to_site":null}`), &got); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if got.Relay != nil {
			t.Errorf("Relay = %+v, want a nil pointer", got.Relay)
		}
	})
}

func TestBridgeInfo_RelayFields_JSONRoundTrip(t *testing.T) {
	orig := BridgeInfo{
		Enabled:             true,
		AccessInterface:     "eth1",
		ActiveRoutes:        5,
		RelayEnabled:        true,
		ActiveRelaySessions: 3,
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// Verify relay-specific snake_case keys.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"relay_enabled", "active_relay_sessions"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}
}

func TestUserAccessConfig_JSONRoundTrip(t *testing.T) {
	orig := UserAccessConfig{
		Enabled: true,
		Providers: []UserAccessProvider{
			{
				ID:          "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1",
				Slug:        "field-team",
				Kind:        UserAccessKindWireGuard,
				ListenPort:  51821,
				AddressPool: "10.99.0.0/24",
				MaxDevices:  64,
				Devices: []UserAccessDevice{
					{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1", Slug: "alice-laptop", PublicKey: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", Address: "10.99.0.2"},
				},
			},
			{
				ID:             "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2",
				Slug:           "tailnet",
				Kind:           UserAccessKindTailscale,
				AuthSecretName: "tailscale-auth-key",
			},
		},
	}
	data, got := roundTrip(t, orig)
	if !reflect.DeepEqual(orig, got) {
		t.Errorf("round trip = %+v, want %+v", got, orig)
	}

	// Each provider carries the members of its kind and no others.
	const want = `{"enabled":true,"providers":[` +
		`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","slug":"field-team","kind":"wireguard","listen_port":51821,"address_pool":"10.99.0.0/24","max_devices":64,` +
		`"devices":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1","slug":"alice-laptop","public_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","address":"10.99.0.2"}]},` +
		`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2","slug":"tailnet","kind":"tailscale","auth_secret_name":"tailscale-auth-key"}]}`
	if string(data) != want {
		t.Errorf("JSON =\n  %s\nwant\n  %s", data, want)
	}
}

// TestUserAccessConfig_DecodesContractBlock decodes the example block of the
// agent contract's User access section (plexsphere/plexsphere@27d679ef,
// docs/reference/api/plexd-agent-contract.md) and encodes it to the same JSON:
// a provider with a rule for one device and one for all of them, and one whose
// empty rules allow nothing.
func TestUserAccessConfig_DecodesContractBlock(t *testing.T) {
	const block = `{
  "user_access": {
    "enabled": true,
    "providers": [
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1",
        "slug": "field-team",
        "kind": "wireguard",
        "listen_port": 51821,
        "address_pool": "10.99.0.0/24",
        "max_devices": 64,
        "devices": [
          {
            "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1",
            "slug": "alice-laptop",
            "public_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "address": "10.99.0.2"
          },
          {
            "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d2",
            "slug": "bob-phone",
            "public_key": "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=",
            "address": "10.99.0.3"
          }
        ],
        "rules": [
          {
            "device_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1",
            "protocol": "tcp",
            "destination_cidr": "10.42.0.7/32",
            "ports": { "from": 443, "to": 443 },
            "log": true
          },
          {
            "protocol": "icmp",
            "destination_cidr": "10.42.0.0/16"
          }
        ]
      },
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2",
        "slug": "tailnet",
        "kind": "tailscale",
        "auth_secret_name": "tailscale-auth-key",
        "rules": []
      }
    ]
  }
}`
	var bridge BridgeSnapshot
	if err := json.Unmarshal([]byte(block), &bridge); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if bridge.UserAccess == nil {
		t.Fatal("UserAccess is nil")
	}
	if !bridge.UserAccess.Enabled {
		t.Error("UserAccess.Enabled = false, want true")
	}
	got := bridge.UserAccess.Providers
	if len(got) != 2 {
		t.Fatalf("%d providers, want 2: %+v", len(got), got)
	}
	if len(got[0].Devices) != 2 {
		t.Errorf("%d devices on the first provider, want 2", len(got[0].Devices))
	}
	if got[1].AuthSecretName != "tailscale-auth-key" {
		t.Errorf("second provider's AuthSecretName = %q, want tailscale-auth-key", got[1].AuthSecretName)
	}
	want := []UserAccessProvider{
		{
			ID:          "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1",
			Slug:        "field-team",
			Kind:        UserAccessKindWireGuard,
			ListenPort:  51821,
			AddressPool: "10.99.0.0/24",
			MaxDevices:  64,
			Devices: []UserAccessDevice{
				{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1", Slug: "alice-laptop", PublicKey: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", Address: "10.99.0.2"},
				{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d2", Slug: "bob-phone", PublicKey: "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=", Address: "10.99.0.3"},
			},
			Rules: []UserAccessRule{
				{DeviceID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1", Protocol: "tcp", DestinationCIDR: "10.42.0.7/32", Ports: &PortRange{From: 443, To: 443}, Log: true},
				{Protocol: "icmp", DestinationCIDR: "10.42.0.0/16"},
			},
		},
		{
			ID:             "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2",
			Slug:           "tailnet",
			Kind:           UserAccessKindTailscale,
			AuthSecretName: "tailscale-auth-key",
			Rules:          []UserAccessRule{},
		},
	}
	// DeepEqual tells the empty list of the second provider from a nil one.
	if !reflect.DeepEqual(got, want) {
		gotJSON, _ := json.Marshal(got)
		wantJSON, _ := json.Marshal(want)
		t.Errorf("Providers =\n  %s\nwant\n  %s", gotJSON, wantJSON)
	}

	var members map[string]json.RawMessage
	if err := json.Unmarshal([]byte(block), &members); err != nil {
		t.Fatalf("decode the example's members: %v", err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, members["user_access"]); err != nil {
		t.Fatalf("compact the contract's example: %v", err)
	}
	data, err := json.Marshal(bridge.UserAccess)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(data) != compact.String() {
		t.Errorf("JSON =\n  %s\nwant the contract's example\n  %s", data, compact.String())
	}
}

// TestUserAccessProvider_RulesAbsentNullAndEmpty decodes a provider without
// rules and one with "rules": null into a nil Rules, which marshals without
// the key, and one with "rules": [] into an empty Rules, which marshals as [].
// An absent list leaves the provider's traffic unfiltered and an empty one
// allows nothing, so neither may turn into the other. The test also pins the
// name of the feature by which a bridge declares that it applies the rules.
func TestUserAccessProvider_RulesAbsentNullAndEmpty(t *testing.T) {
	const head = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2","slug":"tailnet","kind":"tailscale","auth_secret_name":"tailscale-auth-key"`
	for _, tc := range []struct {
		member  string
		wantNil bool
		want    string
	}{
		{member: ``, wantNil: true, want: ``},
		{member: `,"rules":null`, wantNil: true, want: ``},
		{member: `,"rules":[]`, wantNil: false, want: `,"rules":[]`},
	} {
		var p UserAccessProvider
		if err := json.Unmarshal([]byte(head+tc.member+`}`), &p); err != nil {
			t.Fatalf("decode %q: %v", tc.member, err)
		}
		if (p.Rules == nil) != tc.wantNil || len(p.Rules) != 0 {
			t.Errorf("decode %q: Rules = %#v, want no rule and nil %t", tc.member, p.Rules, tc.wantNil)
		}
		data, err := json.Marshal(p)
		if err != nil {
			t.Fatalf("marshal %q: %v", tc.member, err)
		}
		if want := head + tc.want + `}`; string(data) != want {
			t.Errorf("decode %q, marshal: %s, want %s", tc.member, data, want)
		}
	}

	if got := FeatureUserAccessPolicy; got != "user_access_policy" {
		t.Errorf("FeatureUserAccessPolicy = %q, want user_access_policy", got)
	}
}

// TestUserAccessConfig_DecodesEmptyLists decodes a block without providers
// and a provider with "devices": [] to empty lists without an error, and a
// block in the shape before plexsphere/plexsphere#1108 to no providers, so a
// control plane that still sends it has nothing served.
func TestUserAccessConfig_DecodesEmptyLists(t *testing.T) {
	for _, body := range []string{`{"enabled":true}`, `{"enabled":true,"providers":[]}`, `{"enabled":true,"providers":null}`} {
		var got UserAccessConfig
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatalf("decode %s: %v", body, err)
		}
		if len(got.Providers) != 0 {
			t.Errorf("decode %s: Providers = %+v, want none", body, got.Providers)
		}
	}

	var got UserAccessConfig
	const noDevices = `{"enabled":true,"providers":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","slug":"field-team","kind":"wireguard","listen_port":51821,"address_pool":"10.99.0.0/24","max_devices":64,"devices":[]}]}`
	if err := json.Unmarshal([]byte(noDevices), &got); err != nil {
		t.Fatalf("decode a provider without devices: %v", err)
	}
	if len(got.Providers) != 1 {
		t.Fatalf("%d providers, want 1", len(got.Providers))
	}
	if devices := got.Providers[0].Devices; devices == nil || len(devices) != 0 {
		t.Errorf("Devices = %#v, want an empty list", devices)
	}

	var old UserAccessConfig
	const oldShape = `{"enabled":true,"interface_name":"wg-access0","listen_port":51821,"peers":[{"public_key":"ua-pub-key-001","allowed_ips":["10.100.0.1/32"],"label":"admin-laptop"}]}`
	if err := json.Unmarshal([]byte(oldShape), &old); err != nil {
		t.Fatalf("decode the old shape: %v", err)
	}
	if !old.Enabled || len(old.Providers) != 0 {
		t.Errorf("old shape = %+v, want enabled and no providers", old)
	}
}

func TestValidUserAccessProviderID(t *testing.T) {
	const id = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1"
	for _, s := range []string{id, strings.ToUpper(id)} {
		if !ValidUserAccessProviderID(s) {
			t.Errorf("ValidUserAccessProviderID(%q) = false, want true", s)
		}
	}
	for _, s := range []string{
		"",
		"not-a-uuid",
		"00000000-0000-0000-0000-000000000000",
		strings.ReplaceAll(id, "-", ""),
		"{" + id + "}",
		id[:35] + "g",
		id[:8] + "x" + id[9:],
	} {
		if ValidUserAccessProviderID(s) {
			t.Errorf("ValidUserAccessProviderID(%q) = true, want false", s)
		}
	}
}

func TestUserAccessInfo_JSONRoundTrip(t *testing.T) {
	orig := UserAccessInfo{
		Enabled: true,
		Providers: []UserAccessProviderInfo{
			{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", Slug: "field-team", Kind: UserAccessKindWireGuard, Interface: "wg-ua-a0a0a0e1", Health: UserAccessHealthUp, ListenPort: 51821, Devices: 2, ConnectedDevices: 1},
			{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2", Slug: "tailnet", Kind: UserAccessKindTailscale, Health: UserAccessHealthDown, Reason: "auth_secret_not_listed"},
		},
	}
	data, got := roundTrip(t, orig)
	if !reflect.DeepEqual(orig, got) {
		t.Errorf("round trip = %+v, want %+v", got, orig)
	}

	// A provider that is down carries no interface or port, and both counts
	// are always present.
	const want = `{"enabled":true,"providers":[` +
		`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","slug":"field-team","kind":"wireguard","interface":"wg-ua-a0a0a0e1","health":"up","listen_port":51821,"devices":2,"connected_devices":1},` +
		`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2","slug":"tailnet","kind":"tailscale","health":"down","reason":"auth_secret_not_listed","devices":0,"connected_devices":0}]}`
	if string(data) != want {
		t.Errorf("JSON =\n  %s\nwant\n  %s", data, want)
	}
}

// TestTypesUserAccessInfo pins the payload of a bridge without providers,
// which is also the one a node outside bridge mode publishes.
func TestTypesUserAccessInfo(t *testing.T) {
	for _, tc := range []struct {
		info UserAccessInfo
		want string
	}{
		{UserAccessInfo{}, `{"enabled":false}`},
		{UserAccessInfo{Enabled: true}, `{"enabled":true}`},
	} {
		data, got := roundTrip(t, tc.info)
		if string(data) != tc.want {
			t.Errorf("JSON = %s, want %s", data, tc.want)
		}
		if !reflect.DeepEqual(tc.info, got) {
			t.Errorf("round trip = %+v, want %+v", got, tc.info)
		}
	}
}

func TestIngressConfig_JSONRoundTrip(t *testing.T) {
	orig := IngressConfig{
		Enabled: true,
		Rules: []IngressRule{
			{
				ID:            "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1",
				Slug:          "web",
				ListenPort:    443,
				Mode:          IngressModePassthrough,
				SNIHost:       "web.example.com",
				TargetNodeID:  "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
				TargetAddress: "10.42.0.5",
				TargetPort:    8443,
			},
			{
				ID:            "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2",
				Slug:          "ssh",
				ListenPort:    2222,
				Mode:          IngressModePassthrough,
				TargetNodeID:  "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2",
				TargetAddress: "fd00::7",
				TargetPort:    22,
			},
		},
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"enabled", "rules"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q, got: %s", key, data)
		}
	}
}

func TestIngressRule_JSONRoundTrip(t *testing.T) {
	orig := IngressRule{
		ID:            "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1",
		Slug:          "web",
		ListenPort:    443,
		Mode:          IngressModeTerminate,
		SNIHost:       "web.example.com",
		TargetNodeID:  "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
		TargetAddress: "10.42.0.5",
		TargetPort:    8443,
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"id", "slug", "listen_port", "mode", "sni_host", "target_node_id", "target_address", "target_port"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}

	// A rule without a host emits no sni_host key.
	orig.Mode = IngressModePassthrough
	orig.SNIHost = ""
	data2, got2 := roundTrip(t, orig)
	requireEqual(t, orig, got2)
	if s := string(data2); strings.Contains(s, `"sni_host"`) {
		t.Errorf("sni_host should be omitted when empty, got: %s", s)
	}

	// A rule with request conditions and strip_path_prefix round-trips with
	// both members.
	cond := orig
	cond.Mode = IngressModeTerminate
	cond.SNIHost = "web.example.com"
	cond.CertificateSecretName = "web-cert"
	cond.Conditions = IngressConditions{
		PathPrefix: "/api",
		Headers:    []IngressHeaderCondition{{Name: "x-tenant", Value: "acme"}, {Name: "x-version", Value: "2"}},
	}
	cond.StripPathPrefix = true
	data3, got3 := roundTrip(t, cond)
	if !got3.Equal(cond) {
		t.Errorf("round trip = %+v, want %+v", got3, cond)
	}
	for _, want := range []string{`"conditions":{"path_prefix":"/api","headers":[{"name":"x-tenant","value":"acme"},{"name":"x-version","value":"2"}]}`, `"strip_path_prefix":true`} {
		if !strings.Contains(string(data3), want) {
			t.Errorf("marshaled rule %s does not contain %s", data3, want)
		}
	}

	// A rule with two targets round-trips with both, in order, beside the
	// deprecated members that name the first.
	multi := orig
	multi.Targets = []IngressTarget{
		{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", Address: "10.42.0.5", Port: 8443},
		{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", Address: "fd00::6", Port: 8444},
	}
	data4, got4 := roundTrip(t, multi)
	requireEqual(t, multi, got4)
	const wantTargets = `"targets":[{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1","address":"10.42.0.5","port":8443},{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2","address":"fd00::6","port":8444}]`
	if !strings.Contains(string(data4), wantTargets) {
		t.Errorf("marshaled rule %s does not contain %s", data4, wantTargets)
	}

	// A rule with client_auth round-trips with its bundle's text.
	withCA := orig
	withCA.Mode = IngressModeTerminate
	withCA.SNIHost = "web.example.com"
	withCA.CertificateSecretName = "web-cert"
	withCA.ClientAuth = &IngressClientAuth{CABundle: "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU…\n-----END CERTIFICATE-----\n"}
	data5, got5 := roundTrip(t, withCA)
	if !got5.Equal(withCA) {
		t.Errorf("round trip = %+v, want %+v", got5, withCA)
	}
	if got5.ClientAuth == nil || got5.ClientAuth.CABundle != withCA.ClientAuth.CABundle {
		t.Errorf("round trip ClientAuth = %+v, want %+v", got5.ClientAuth, withCA.ClientAuth)
	}
	const wantClientAuth = `"client_auth":{"ca_bundle":"-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU…\n-----END CERTIFICATE-----\n"}`
	if !strings.Contains(string(data5), wantClientAuth) {
		t.Errorf("marshaled rule %s does not contain %s", data5, wantClientAuth)
	}

	// A rule in the shape before the control plane's rule model decodes
	// without an error, into a rule with an empty ID.
	var old IngressRule
	if err := json.Unmarshal([]byte(`{"rule_id":"ingress-001","listen_port":443,"target_addr":"10.99.0.2:8443","mode":"tcp","hostname":"app.example.com","cert_pem":"-----BEGIN CERTIFICATE-----"}`), &old); err != nil {
		t.Fatalf("decode old shape: %v", err)
	}
	if old.ID != "" {
		t.Errorf("ID = %q, want empty", old.ID)
	}
}

// TestIngressConfig_DecodesContractBlock decodes the example block of the
// agent contract's Public ingress section (plexsphere/plexsphere@834500a,
// docs/reference/api/plexd-agent-contract.md), wrapped in an object as the
// pull carries it, with the api rule's two targets and its client_auth member
// of plexsphere/plexsphere@8c76f19. The rules shop-api and shop-web share
// their host by their path prefixes, and shop-api strips its prefix.
func TestIngressConfig_DecodesContractBlock(t *testing.T) {
	const block = `{
"bridge": {
  "ingress": {
    "acme": {
      "directory_url": "https://acme-v02.api.letsencrypt.org/directory",
      "contact_email": "ops@example.com"
    },
    "enabled": true,
    "rules": [
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1",
        "slug": "api",
        "protocol": "tcp",
        "listen_port": 443,
        "mode": "acme",
        "sni_host": "api.example.com",
        "targets": [
          { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", "address": "10.42.0.7", "port": 8443 },
          { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", "address": "10.42.0.8", "port": 8443 }
        ],
        "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
        "target_address": "10.42.0.7",
        "target_port": 8443,
        "client_auth": {
          "ca_bundle": "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU…\n-----END CERTIFICATE-----\n"
        }
      },
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2",
        "slug": "apps",
        "protocol": "tcp",
        "listen_port": 443,
        "mode": "passthrough",
        "sni_host": "*.apps.example.com",
        "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2",
        "target_address": "10.42.0.8",
        "target_port": 443
      },
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f5",
        "slug": "dns",
        "protocol": "udp",
        "listen_port": 53,
        "mode": "passthrough",
        "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
        "target_address": "10.42.0.7",
        "target_port": 53
      },
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f3",
        "slug": "mqtt",
        "protocol": "tcp",
        "listen_port": 8883,
        "mode": "terminate",
        "sni_host": "mqtt.example.com",
        "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
        "target_address": "10.42.0.7",
        "target_port": 1883,
        "certificate_secret_name": "mqtt-cert"
      },
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f6",
        "slug": "shop-api",
        "protocol": "tcp",
        "listen_port": 443,
        "mode": "terminate",
        "sni_host": "shop.example.com",
        "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2",
        "target_address": "10.42.0.8",
        "target_port": 8080,
        "certificate_secret_name": "shop-cert",
        "conditions": {
          "path_prefix": "/api"
        },
        "strip_path_prefix": true
      },
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f7",
        "slug": "shop-web",
        "protocol": "tcp",
        "listen_port": 443,
        "mode": "terminate",
        "sni_host": "shop.example.com",
        "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
        "target_address": "10.42.0.7",
        "target_port": 3000,
        "certificate_secret_name": "shop-cert",
        "conditions": {
          "path_prefix": "/"
        }
      },
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f4",
        "slug": "ssh",
        "protocol": "tcp",
        "listen_port": 2222,
        "mode": "passthrough",
        "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2",
        "target_address": "10.42.0.8",
        "target_port": 22
      }
    ]
  }
}
}`
	var pull struct {
		Bridge BridgeSnapshot `json:"bridge"`
	}
	if err := json.Unmarshal([]byte(block), &pull); err != nil {
		t.Fatalf("decode: %v", err)
	}
	bridge := pull.Bridge
	if bridge.Ingress == nil {
		t.Fatal("Ingress is nil")
	}
	if !bridge.Ingress.Enabled {
		t.Error("Ingress.Enabled = false, want true")
	}
	// contractCABundle is the api rule's ca_bundle once JSON decodes its
	// escapes; … stands for the rest of the certificate.
	const contractCABundle = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU…\n-----END CERTIFICATE-----\n"
	want := []IngressRule{
		{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1", Slug: "api", Protocol: IngressProtocolTCP, ListenPort: 443, Mode: IngressModeACME, SNIHost: "api.example.com", Targets: []IngressTarget{
			{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", Address: "10.42.0.7", Port: 8443},
			{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", Address: "10.42.0.8", Port: 8443},
		}, TargetNodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", TargetAddress: "10.42.0.7", TargetPort: 8443,
			ClientAuth: &IngressClientAuth{CABundle: contractCABundle}},
		{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2", Slug: "apps", Protocol: IngressProtocolTCP, ListenPort: 443, Mode: IngressModePassthrough, SNIHost: "*.apps.example.com", TargetNodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", TargetAddress: "10.42.0.8", TargetPort: 443},
		{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f5", Slug: "dns", Protocol: IngressProtocolUDP, ListenPort: 53, Mode: IngressModePassthrough, TargetNodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", TargetAddress: "10.42.0.7", TargetPort: 53},
		{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f3", Slug: "mqtt", Protocol: IngressProtocolTCP, ListenPort: 8883, Mode: IngressModeTerminate, SNIHost: "mqtt.example.com", TargetNodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", TargetAddress: "10.42.0.7", TargetPort: 1883, CertificateSecretName: "mqtt-cert"},
		{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f6", Slug: "shop-api", Protocol: IngressProtocolTCP, ListenPort: 443, Mode: IngressModeTerminate, SNIHost: "shop.example.com", TargetNodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", TargetAddress: "10.42.0.8", TargetPort: 8080, CertificateSecretName: "shop-cert", Conditions: IngressConditions{PathPrefix: "/api"}, StripPathPrefix: true},
		{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f7", Slug: "shop-web", Protocol: IngressProtocolTCP, ListenPort: 443, Mode: IngressModeTerminate, SNIHost: "shop.example.com", TargetNodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", TargetAddress: "10.42.0.7", TargetPort: 3000, CertificateSecretName: "shop-cert", Conditions: IngressConditions{PathPrefix: "/"}},
		{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f4", Slug: "ssh", Protocol: IngressProtocolTCP, ListenPort: 2222, Mode: IngressModePassthrough, TargetNodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", TargetAddress: "10.42.0.8", TargetPort: 22},
	}
	requireEqual(t, want, bridge.Ingress.Rules)
	bySlug := make(map[string]IngressRule, len(bridge.Ingress.Rules))
	for _, r := range bridge.Ingress.Rules {
		bySlug[r.Slug] = r
	}
	if got := bySlug["dns"]; got.Protocol != "udp" {
		t.Errorf("rule dns Protocol = %q, want %q", got.Protocol, "udp")
	}
	if got := bySlug["ssh"]; got.Protocol != "tcp" {
		t.Errorf("rule ssh Protocol = %q, want %q", got.Protocol, "tcp")
	}
	if got := bySlug["ssh"]; got.SNIHost != "" {
		t.Errorf("rule ssh = %+v, want an empty SNIHost", got)
	}
	if got := bySlug["shop-api"]; got.Conditions.PathPrefix != "/api" || !got.StripPathPrefix {
		t.Errorf("rule shop-api = %+v, want the path prefix /api with strip_path_prefix", got)
	}
	if got := bySlug["shop-web"]; got.Conditions.PathPrefix != "/" || got.StripPathPrefix {
		t.Errorf("rule shop-web = %+v, want the path prefix / without strip_path_prefix", got)
	}
	for _, r := range bridge.Ingress.Rules {
		if r.Slug != "shop-api" && r.Slug != "shop-web" && !r.Conditions.IsZero() {
			t.Errorf("rule %s Conditions = %+v, want none", r.Slug, r.Conditions)
		}
	}
	withSecret := map[string]bool{"mqtt": true, "shop-api": true, "shop-web": true}
	for _, r := range bridge.Ingress.Rules {
		if !withSecret[r.Slug] && r.CertificateSecretName != "" {
			t.Errorf("rule %s CertificateSecretName = %q, want empty", r.Slug, r.CertificateSecretName)
		}
	}
	if got := bySlug["api"]; got.ClientAuth == nil || got.ClientAuth.CABundle != contractCABundle {
		t.Errorf("rule api ClientAuth = %+v, want the ca_bundle %q", got.ClientAuth, contractCABundle)
	}
	for _, r := range bridge.Ingress.Rules {
		if r.Slug != "api" && r.ClientAuth != nil {
			t.Errorf("rule %s ClientAuth = %+v, want nil", r.Slug, r.ClientAuth)
		}
	}
	requireEqual(t, &IngressACME{
		DirectoryURL: "https://acme-v02.api.letsencrypt.org/directory",
		ContactEmail: "ops@example.com",
	}, bridge.Ingress.ACME)

	// A rule object without protocol, as a control plane before
	// plexsphere/plexsphere#1110 sends it, decodes to an empty Protocol.
	var bare IngressRule
	if err := json.Unmarshal([]byte(`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f4","slug":"ssh","listen_port":2222,"mode":"passthrough","target_node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2","target_address":"10.42.0.8","target_port":22}`), &bare); err != nil {
		t.Fatalf("decode a rule without protocol: %v", err)
	}
	if bare.Protocol != "" {
		t.Errorf("rule without protocol: Protocol = %q, want empty", bare.Protocol)
	}
}

// TestIngressConfig_ACMEAndSecretNamePresence decodes a block without an acme
// key and one with "acme": null into a nil ACME, and marshals a block with a
// nil ACME and a rule without a Secret name without either key.
func TestIngressConfig_ACMEAndSecretNamePresence(t *testing.T) {
	for _, body := range []string{`{"rules":[]}`, `{"rules":[],"acme":null}`} {
		var cfg IngressConfig
		if err := json.Unmarshal([]byte(body), &cfg); err != nil {
			t.Fatalf("decode %s: %v", body, err)
		}
		if cfg.ACME != nil {
			t.Errorf("decode %s: ACME = %+v, want nil", body, cfg.ACME)
		}
	}

	out, err := json.Marshal(IngressConfig{Rules: []IngressRule{{ID: "r1", Slug: "web", ListenPort: 443, Mode: IngressModePassthrough}}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, key := range []string{`"acme"`, `"certificate_secret_name"`} {
		if strings.Contains(string(out), key) {
			t.Errorf("marshalled block %s carries %s, want no such key", out, key)
		}
	}
}

// TestIngressRule_ConditionsPresence decodes a rule whose conditions are
// absent, null, empty or an empty headers list into a rule without
// conditions, and marshals such a rule with neither conditions nor
// strip_path_prefix.
func TestIngressRule_ConditionsPresence(t *testing.T) {
	const head = `{"id":"r1","slug":"web","listen_port":443,"mode":"terminate","sni_host":"web.example.com"`
	for _, member := range []string{``, `,"conditions":null`, `,"conditions":{}`, `,"conditions":{"headers":[]}`} {
		var r IngressRule
		if err := json.Unmarshal([]byte(head+member+`}`), &r); err != nil {
			t.Fatalf("decode %q: %v", member, err)
		}
		if !r.Conditions.IsZero() {
			t.Errorf("decode %q: Conditions = %+v, want IsZero", member, r.Conditions)
		}
		if r.StripPathPrefix {
			t.Errorf("decode %q: StripPathPrefix = true, want false", member)
		}
		out, err := json.Marshal(r)
		if err != nil {
			t.Fatalf("marshal %q: %v", member, err)
		}
		for _, key := range []string{`"conditions"`, `"strip_path_prefix"`} {
			if strings.Contains(string(out), key) {
				t.Errorf("decode %q, marshal: %s carries %s, want no such key", member, out, key)
			}
		}
	}

	for _, c := range []IngressConditions{{PathPrefix: "/"}, {Headers: []IngressHeaderCondition{{Name: "x-a", Value: "1"}}}} {
		if c.IsZero() {
			t.Errorf("%+v.IsZero() = true, want false", c)
		}
	}
}

// TestIngressRule_TargetsPresence decodes a rule without targets, with
// "targets": null and with "targets": [] into a rule without targets, which
// marshals without the key.
func TestIngressRule_TargetsPresence(t *testing.T) {
	const head = `{"id":"r1","slug":"web","listen_port":443,"mode":"passthrough","target_node_id":"n1","target_address":"10.42.0.7","target_port":8443`
	for _, member := range []string{``, `,"targets":null`, `,"targets":[]`} {
		var r IngressRule
		if err := json.Unmarshal([]byte(head+member+`}`), &r); err != nil {
			t.Fatalf("decode %q: %v", member, err)
		}
		if len(r.Targets) != 0 {
			t.Errorf("decode %q: Targets = %+v, want none", member, r.Targets)
		}
		out, err := json.Marshal(r)
		if err != nil {
			t.Fatalf("marshal %q: %v", member, err)
		}
		if strings.Contains(string(out), `"targets"`) {
			t.Errorf("decode %q, marshal: %s carries targets, want no such key", member, out)
		}
	}
}

// TestIngressRule_ClientAuthPresence decodes a rule whose client_auth is
// absent or null into a nil ClientAuth, which marshals without the key, and a
// rule whose client_auth is {} or carries an empty ca_bundle into a non-nil
// ClientAuth with an empty bundle: presence is the requirement, and an empty
// bundle is a requirement no client meets.
func TestIngressRule_ClientAuthPresence(t *testing.T) {
	const head = `{"id":"r1","slug":"web","listen_port":443,"mode":"terminate","sni_host":"web.example.com","certificate_secret_name":"web-cert"`
	for _, member := range []string{``, `,"client_auth":null`} {
		var r IngressRule
		if err := json.Unmarshal([]byte(head+member+`}`), &r); err != nil {
			t.Fatalf("decode %q: %v", member, err)
		}
		if r.ClientAuth != nil {
			t.Errorf("decode %q: ClientAuth = %+v, want nil", member, r.ClientAuth)
		}
		out, err := json.Marshal(r)
		if err != nil {
			t.Fatalf("marshal %q: %v", member, err)
		}
		if strings.Contains(string(out), `"client_auth"`) {
			t.Errorf("decode %q, marshal: %s carries client_auth, want no such key", member, out)
		}
	}

	for _, member := range []string{`,"client_auth":{}`, `,"client_auth":{"ca_bundle": ""}`} {
		var r IngressRule
		if err := json.Unmarshal([]byte(head+member+`}`), &r); err != nil {
			t.Fatalf("decode %q: %v", member, err)
		}
		if r.ClientAuth == nil {
			t.Errorf("decode %q: ClientAuth = nil, want a requirement with an empty bundle", member)
			continue
		}
		if r.ClientAuth.CABundle != "" {
			t.Errorf("decode %q: CABundle = %q, want empty", member, r.ClientAuth.CABundle)
		}
		out, err := json.Marshal(r)
		if err != nil {
			t.Fatalf("marshal %q: %v", member, err)
		}
		if want := `"client_auth":{"ca_bundle":""}`; !strings.Contains(string(out), want) {
			t.Errorf("decode %q, marshal: %s does not contain %s", member, out, want)
		}
	}
}

// TestIngressRule_Equal compares rules that differ in one member each, a nil
// against an empty Headers and Targets, and two bundles of equal text behind
// different ClientAuth pointers.
func TestIngressRule_Equal(t *testing.T) {
	// blockA and blockB stand for two CA certificates, and blockB2 differs
	// from blockB in one byte. Equal compares the text and parses nothing.
	const (
		blockA  = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUa\n-----END CERTIFICATE-----\n"
		blockB  = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUb\n-----END CERTIFICATE-----\n"
		blockB2 = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUc\n-----END CERTIFICATE-----\n"
	)
	base := IngressRule{
		ID:                    "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f6",
		Slug:                  "shop-api",
		Protocol:              IngressProtocolTCP,
		ListenPort:            443,
		Mode:                  IngressModeTerminate,
		SNIHost:               "shop.example.com",
		TargetNodeID:          "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2",
		TargetAddress:         "10.42.0.8",
		TargetPort:            8080,
		CertificateSecretName: "shop-cert",
		Conditions: IngressConditions{
			PathPrefix: "/api",
			Headers:    []IngressHeaderCondition{{Name: "x-a", Value: "1"}, {Name: "x-b", Value: "2"}},
		},
		StripPathPrefix: true,
		Targets: []IngressTarget{
			{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", Address: "10.42.0.8", Port: 8080},
			{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", Address: "10.42.0.7", Port: 8080},
		},
		ClientAuth: &IngressClientAuth{CABundle: blockA + blockB},
	}
	clone := func() IngressRule {
		r := base
		r.Conditions.Headers = slices.Clone(base.Conditions.Headers)
		r.Targets = slices.Clone(base.Targets)
		ca := *base.ClientAuth
		r.ClientAuth = &ca
		return r
	}
	if !base.Equal(clone()) {
		t.Fatal("a rule does not equal its copy")
	}

	// Equal texts behind different pointers compare equal: DeepEqual follows
	// the pointer. The edits below change a copy's bundle in place, so the
	// copy must not share the pointer of base.
	other := clone()
	if other.ClientAuth == base.ClientAuth {
		t.Fatal("the copy shares the ClientAuth pointer of base")
	}
	if !base.Equal(other) || !other.Equal(base) {
		t.Error("two rules with equal bundle texts behind different pointers compare unequal")
	}

	edits := map[string]func(*IngressRule){
		"id":                      func(r *IngressRule) { r.ID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f7" },
		"slug":                    func(r *IngressRule) { r.Slug = "shop-web" },
		"protocol":                func(r *IngressRule) { r.Protocol = IngressProtocolUDP },
		"listen_port":             func(r *IngressRule) { r.ListenPort = 8443 },
		"mode":                    func(r *IngressRule) { r.Mode = IngressModeACME },
		"sni_host":                func(r *IngressRule) { r.SNIHost = "other.example.com" },
		"target_node_id":          func(r *IngressRule) { r.TargetNodeID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1" },
		"target_address":          func(r *IngressRule) { r.TargetAddress = "10.42.0.9" },
		"target_port":             func(r *IngressRule) { r.TargetPort = 8081 },
		"certificate_secret_name": func(r *IngressRule) { r.CertificateSecretName = "other-cert" },
		"path_prefix":             func(r *IngressRule) { r.Conditions.PathPrefix = "/web" },
		"a header's name":         func(r *IngressRule) { r.Conditions.Headers[0].Name = "x-c" },
		"a header's value":        func(r *IngressRule) { r.Conditions.Headers[0].Value = "3" },
		"the order of two headers": func(r *IngressRule) {
			h := r.Conditions.Headers
			h[0], h[1] = h[1], h[0]
		},
		"one header fewer":   func(r *IngressRule) { r.Conditions.Headers = r.Conditions.Headers[:1] },
		"strip_path_prefix":  func(r *IngressRule) { r.StripPathPrefix = false },
		"a target's address": func(r *IngressRule) { r.Targets[1].Address = "10.42.0.9" },
		"a target's port":    func(r *IngressRule) { r.Targets[1].Port = 8081 },
		"a target's node id": func(r *IngressRule) { r.Targets[1].NodeID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b3" },
		"the order of two targets": func(r *IngressRule) {
			tg := r.Targets
			tg[0], tg[1] = tg[1], tg[0]
		},
		"one target fewer": func(r *IngressRule) { r.Targets = r.Targets[:1] },

		// A nil against a non-nil ClientAuth, and bundles whose texts differ.
		"client_auth":             func(r *IngressRule) { r.ClientAuth = nil },
		"an empty ca_bundle":      func(r *IngressRule) { r.ClientAuth.CABundle = "" },
		"a byte of the ca_bundle": func(r *IngressRule) { r.ClientAuth.CABundle = blockA + blockB2 },
		"the order of the ca_bundle's blocks": func(r *IngressRule) {
			r.ClientAuth.CABundle = blockB + blockA
		},
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			r := clone()
			edit(&r)
			if base.Equal(r) || r.Equal(base) {
				t.Errorf("rules that differ in %s compare equal", name)
			}
		})
	}

	nilHeaders, emptyHeaders := clone(), clone()
	nilHeaders.Conditions.Headers = nil
	emptyHeaders.Conditions.Headers = []IngressHeaderCondition{}
	if !nilHeaders.Equal(emptyHeaders) || !emptyHeaders.Equal(nilHeaders) {
		t.Error("a nil and an empty Headers compare unequal")
	}

	nilTargets, emptyTargets := clone(), clone()
	nilTargets.Targets = nil
	emptyTargets.Targets = []IngressTarget{}
	if !nilTargets.Equal(emptyTargets) || !emptyTargets.Equal(nilTargets) {
		t.Error("a nil and an empty Targets compare unequal")
	}

	noCA1, noCA2 := clone(), clone()
	noCA1.ClientAuth, noCA2.ClientAuth = nil, nil
	if !noCA1.Equal(noCA2) {
		t.Error("two rules without ClientAuth compare unequal")
	}
}

// TestIngressConfig_EnabledPresence decodes a block without enabled and one
// with "enabled": false into a false Enabled, which opens no public listener,
// and marshals the zero block with "enabled":false: the member is never
// omitted.
func TestIngressConfig_EnabledPresence(t *testing.T) {
	for _, body := range []string{`{"rules":[]}`, `{"enabled":false,"rules":[]}`} {
		var cfg IngressConfig
		if err := json.Unmarshal([]byte(body), &cfg); err != nil {
			t.Fatalf("decode %s: %v", body, err)
		}
		if cfg.Enabled {
			t.Errorf("decode %s: Enabled = true, want false", body)
		}
	}

	out, err := json.Marshal(IngressConfig{})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(out), `"enabled":false`) {
		t.Errorf("marshalled zero block %s, want it to carry \"enabled\":false", out)
	}
}

// TestBridgeSnapshot_IngressPresence decodes an absent and a null ingress
// child into a nil Ingress, and an empty or null rule list into a non-nil
// Ingress without rules.
func TestBridgeSnapshot_IngressPresence(t *testing.T) {
	for _, tc := range []struct {
		body    string
		wantNil bool
	}{
		{body: `{"ingress":null}`, wantNil: true},
		{body: `{}`, wantNil: true},
		{body: `{"ingress":{"rules":[]}}`, wantNil: false},
		{body: `{"ingress":{"rules":null}}`, wantNil: false},
	} {
		t.Run(tc.body, func(t *testing.T) {
			var bridge BridgeSnapshot
			if err := json.Unmarshal([]byte(tc.body), &bridge); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if tc.wantNil {
				if bridge.Ingress != nil {
					t.Errorf("Ingress = %+v, want nil", bridge.Ingress)
				}
				return
			}
			if bridge.Ingress == nil {
				t.Fatal("Ingress is nil, want a block")
			}
			if len(bridge.Ingress.Rules) != 0 {
				t.Errorf("Rules = %+v, want none", bridge.Ingress.Rules)
			}
		})
	}
}

// TestBridgeSnapshot_DesktopRelayPresence decodes an absent and a null
// desktop_relay child into a nil DesktopRelay, which serves no relay over
// TLS, the block of the contract's "The relay over TLS"
// (plexsphere/plexsphere@22ca4725e5) into its host and ACME account, and a
// block without acme, which the control plane sends when no directory
// resolves, into a nil ACME.
func TestBridgeSnapshot_DesktopRelayPresence(t *testing.T) {
	// The contract prints the member of the pull; the test wraps it in the
	// bridge block's braces.
	const contractBlock = `{"desktop_relay": {
    "host": "relay.example.com",
    "acme": {
      "directory_url": "https://acme-v02.api.letsencrypt.org/directory",
      "contact_email": "ops@example.com"
    }
  }}`
	for _, tc := range []struct {
		name string
		body string
		want *DesktopRelayConfig
	}{
		{name: "absent", body: `{}`},
		{name: "null", body: `{"desktop_relay":null}`},
		{name: "a bridge block that carries every child but the relay", body: `{"relay":null,"user_access":null,"ingress":null,"site_to_site":null}`},
		{
			name: "the contract's block",
			body: contractBlock,
			want: &DesktopRelayConfig{Host: "relay.example.com", ACME: &IngressACME{
				DirectoryURL: "https://acme-v02.api.letsencrypt.org/directory",
				ContactEmail: "ops@example.com",
			}},
		},
		{
			name: "no directory resolves",
			body: `{"desktop_relay":{"host":"relay.example.com"}}`,
			want: &DesktopRelayConfig{Host: "relay.example.com"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var bridge BridgeSnapshot
			if err := json.Unmarshal([]byte(tc.body), &bridge); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if !reflect.DeepEqual(bridge.DesktopRelay, tc.want) {
				t.Errorf("DesktopRelay = %+v, want %+v", bridge.DesktopRelay, tc.want)
			}
		})
	}

	// The block marshals back without an acme member when it has none, and
	// the bridge block carries the child as null when it is nil, like its
	// siblings.
	data, err := json.Marshal(BridgeSnapshot{DesktopRelay: &DesktopRelayConfig{Host: "relay.example.com"}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	const want = `{"relay":null,"user_access":null,"ingress":null,"site_to_site":null,"desktop_relay":{"host":"relay.example.com"}}`
	if string(data) != want {
		t.Errorf("marshal = %s, want %s", data, want)
	}
	if data, err = json.Marshal(BridgeSnapshot{}); err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(data), `"desktop_relay":null`) {
		t.Errorf("marshal of an empty block = %s, want it to carry \"desktop_relay\":null", data)
	}
}

func TestIngressInfo_JSONRoundTrip(t *testing.T) {
	orig := IngressInfo{
		Enabled:         true,
		RuleCount:       3,
		ConnectionCount: 42,
		ACMEEnabled:     true,
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// Verify snake_case keys.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"enabled", "rule_count", "connection_count", "acme_enabled"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}
}

// TestTypesIngressInfo round-trips IngressInfo directly. The ingress manager
// still produces this type; it no longer travels in the heartbeat.
func TestTypesIngressInfo(t *testing.T) {
	orig := IngressInfo{
		Enabled:         true,
		RuleCount:       2,
		ConnectionCount: 15,
	}
	_, got := roundTrip(t, orig)
	requireEqual(t, orig, got)
}

func TestBridgeInfo_IngressFields_JSONRoundTrip(t *testing.T) {
	orig := BridgeInfo{
		Enabled:             true,
		AccessInterface:     "eth1",
		ActiveRoutes:        5,
		RelayEnabled:        true,
		ActiveRelaySessions: 3,
		IngressEnabled:      true,
		ActiveIngressRules:  4,
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// Verify ingress-specific snake_case keys.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"ingress_enabled", "active_ingress_rules"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}
}

func TestSiteToSiteConfig_JSONRoundTrip(t *testing.T) {
	orig := SiteToSiteConfig{
		Enabled: true,
		Tunnels: []SiteToSiteTunnel{
			{
				ID:              "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1",
				Slug:            "branch-berlin",
				Kind:            SiteToSiteKindWireGuard,
				RemoteHost:      "vpn.branch.example.com",
				RemotePort:      51820,
				AllowedSubnets:  []string{"10.20.0.0/16"},
				ListenPort:      51830,
				RemotePublicKey: "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
			},
			{
				ID:             "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e3",
				Slug:           "office",
				Kind:           SiteToSiteKindOpenVPN,
				RemoteHost:     "203.0.113.30",
				RemotePort:     1194,
				AllowedSubnets: []string{"10.40.0.0/16"},
				AuthSecretName: "office-ovpn",
			},
		},
	}
	data, got := roundTrip(t, orig)
	if !reflect.DeepEqual(orig, got) {
		t.Errorf("round trip = %+v, want %+v", got, orig)
	}

	// Each tunnel carries the members of its kind and no others: a
	// wireguard tunnel without a preshared key carries no auth_secret_name.
	const want = `{"enabled":true,"tunnels":[` +
		`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","slug":"branch-berlin","kind":"wireguard","remote_host":"vpn.branch.example.com","remote_port":51820,"allowed_subnets":["10.20.0.0/16"],"listen_port":51830,"remote_public_key":"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="},` +
		`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e3","slug":"office","kind":"openvpn","remote_host":"203.0.113.30","remote_port":1194,"allowed_subnets":["10.40.0.0/16"],"auth_secret_name":"office-ovpn"}]}`
	if string(data) != want {
		t.Errorf("JSON =\n  %s\nwant\n  %s", data, want)
	}
}

// TestSiteToSiteConfig_DecodesContractBlock decodes the example block of the
// agent contract's Site-to-site tunnels section
// (plexsphere/plexsphere@4935e06, docs/reference/api/plexd-agent-contract.md).
func TestSiteToSiteConfig_DecodesContractBlock(t *testing.T) {
	const block = `{
  "site_to_site": {
    "enabled": true,
    "tunnels": [
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1",
        "slug": "branch-berlin",
        "kind": "wireguard",
        "remote_host": "vpn.branch.example.com",
        "remote_port": 51820,
        "allowed_subnets": ["10.20.0.0/16"],
        "listen_port": 51830,
        "remote_public_key": "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
        "auth_secret_name": "branch-berlin-psk"
      },
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2",
        "slug": "dc-east",
        "kind": "ipsec",
        "remote_host": "203.0.113.10",
        "remote_port": 500,
        "allowed_subnets": ["10.30.0.0/16", "10.31.0.0/16"],
        "auth_secret_name": "dc-east-ike"
      }
    ]
  }
}`
	var bridge BridgeSnapshot
	if err := json.Unmarshal([]byte(block), &bridge); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if bridge.SiteToSite == nil {
		t.Fatal("SiteToSite is nil")
	}
	if !bridge.SiteToSite.Enabled {
		t.Error("SiteToSite.Enabled = false, want true")
	}
	got := bridge.SiteToSite.Tunnels
	if len(got) != 2 {
		t.Fatalf("%d tunnels, want 2: %+v", len(got), got)
	}
	first := got[0]
	if first.ListenPort != 51830 || first.RemotePublicKey != "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=" || first.AuthSecretName != "branch-berlin-psk" {
		t.Errorf("first tunnel = %+v, want listen_port 51830, the remote public key and branch-berlin-psk", first)
	}
	if want := []string{"10.30.0.0/16", "10.31.0.0/16"}; !slices.Equal(got[1].AllowedSubnets, want) {
		t.Errorf("second tunnel's AllowedSubnets = %q, want %q", got[1].AllowedSubnets, want)
	}
	want := []SiteToSiteTunnel{
		{
			ID:              "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1",
			Slug:            "branch-berlin",
			Kind:            SiteToSiteKindWireGuard,
			RemoteHost:      "vpn.branch.example.com",
			RemotePort:      51820,
			AllowedSubnets:  []string{"10.20.0.0/16"},
			ListenPort:      51830,
			RemotePublicKey: "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
			AuthSecretName:  "branch-berlin-psk",
		},
		{
			ID:             "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2",
			Slug:           "dc-east",
			Kind:           SiteToSiteKindIPsec,
			RemoteHost:     "203.0.113.10",
			RemotePort:     500,
			AllowedSubnets: []string{"10.30.0.0/16", "10.31.0.0/16"},
			AuthSecretName: "dc-east-ike",
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Tunnels =\n  %+v\nwant\n  %+v", got, want)
	}
}

// TestSiteToSiteConfig_DecodesEmptyLists decodes a block without tunnels and
// a tunnel with "allowed_subnets": [] to empty lists without an error, and a
// block in the shape before plexsphere/plexsphere#1107 to tunnels without an
// id, which a bridge neither serves nor reports.
func TestSiteToSiteConfig_DecodesEmptyLists(t *testing.T) {
	for _, body := range []string{`{"enabled":true}`, `{"enabled":true,"tunnels":[]}`, `{"enabled":true,"tunnels":null}`} {
		var got SiteToSiteConfig
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatalf("decode %s: %v", body, err)
		}
		if len(got.Tunnels) != 0 {
			t.Errorf("decode %s: Tunnels = %+v, want none", body, got.Tunnels)
		}
	}

	var got SiteToSiteConfig
	const noSubnets = `{"enabled":true,"tunnels":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2","slug":"dc-east","kind":"ipsec","remote_host":"203.0.113.10","remote_port":500,"allowed_subnets":[],"auth_secret_name":"dc-east-ike"}]}`
	if err := json.Unmarshal([]byte(noSubnets), &got); err != nil {
		t.Fatalf("decode a tunnel without subnets: %v", err)
	}
	if len(got.Tunnels) != 1 {
		t.Fatalf("%d tunnels, want 1", len(got.Tunnels))
	}
	if subnets := got.Tunnels[0].AllowedSubnets; subnets == nil || len(subnets) != 0 {
		t.Errorf("AllowedSubnets = %#v, want an empty list", subnets)
	}

	var old SiteToSiteConfig
	const oldShape = `{"enabled":true,"tunnels":[{"tunnel_id":"s2s-001","remote_endpoint":"198.51.100.1:51820","remote_public_key":"rpk-001","local_subnets":["10.99.0.0/24"],"remote_subnets":["172.16.0.0/16"],"psk":"s2s-psk","interface_name":"wg-s2s0","listen_port":51822,"provider_type":"ipsec"}]}`
	if err := json.Unmarshal([]byte(oldShape), &old); err != nil {
		t.Fatalf("decode the old shape: %v", err)
	}
	if !old.Enabled || len(old.Tunnels) != 1 {
		t.Fatalf("old shape = %+v, want enabled and one tunnel", old)
	}
	if tunnel := old.Tunnels[0]; tunnel.ID != "" || tunnel.Kind != "" || len(tunnel.AllowedSubnets) != 0 {
		t.Errorf("old-shape tunnel = %+v, want no id, no kind and no subnets", tunnel)
	}
}

func TestValidSiteToSiteTunnelID(t *testing.T) {
	const id = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1"
	for _, s := range []string{id, strings.ToUpper(id)} {
		if !ValidSiteToSiteTunnelID(s) {
			t.Errorf("ValidSiteToSiteTunnelID(%q) = false, want true", s)
		}
	}
	for _, s := range []string{
		"",
		"s2s-001",
		"not-a-uuid",
		"00000000-0000-0000-0000-000000000000",
		strings.ReplaceAll(id, "-", ""),
		"{" + id + "}",
		id[:35] + "g",
		id[:8] + "x" + id[9:],
	} {
		if ValidSiteToSiteTunnelID(s) {
			t.Errorf("ValidSiteToSiteTunnelID(%q) = true, want false", s)
		}
	}
}

func TestSiteToSiteInfo_JSONRoundTrip(t *testing.T) {
	orig := SiteToSiteInfo{
		Enabled: true,
		Tunnels: []SiteToSiteTunnelInfo{
			{
				ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", Slug: "branch-berlin", Kind: SiteToSiteKindWireGuard, Interface: "wg-s2s-a0a0a0e1",
				Health: SiteToSiteHealthUp, Established: true, ListenPort: 51830,
				RemoteHost: "vpn.branch.example.com", RemotePort: 51820, AllowedSubnets: []string{"10.20.0.0/16"},
			},
			{
				ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2", Slug: "dc-east", Kind: SiteToSiteKindIPsec,
				Health: SiteToSiteHealthDown, Reason: "kind_not_served",
				RemoteHost: "203.0.113.10", RemotePort: 500, AllowedSubnets: []string{"10.30.0.0/16", "10.31.0.0/16"},
			},
		},
	}
	data, got := roundTrip(t, orig)
	if !reflect.DeepEqual(orig, got) {
		t.Errorf("round trip = %+v, want %+v", got, orig)
	}

	// A tunnel that is down carries no interface and no port, and
	// established is always present.
	const want = `{"enabled":true,"tunnels":[` +
		`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","slug":"branch-berlin","kind":"wireguard","interface":"wg-s2s-a0a0a0e1","health":"up","established":true,"listen_port":51830,"remote_host":"vpn.branch.example.com","remote_port":51820,"allowed_subnets":["10.20.0.0/16"]},` +
		`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2","slug":"dc-east","kind":"ipsec","health":"down","reason":"kind_not_served","established":false,"remote_host":"203.0.113.10","remote_port":500,"allowed_subnets":["10.30.0.0/16","10.31.0.0/16"]}]}`
	if string(data) != want {
		t.Errorf("JSON =\n  %s\nwant\n  %s", data, want)
	}
}

func TestIngressInfo_ACMEEnabled_JSONRoundTrip(t *testing.T) {
	orig := IngressInfo{
		Enabled:         true,
		RuleCount:       2,
		ConnectionCount: 10,
		ACMEEnabled:     true,
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["acme_enabled"]; !ok {
		t.Errorf("expected JSON key %q", "acme_enabled")
	}

	// ACMEEnabled false should still be present (not omitempty).
	orig.ACMEEnabled = false
	data2, _ := roundTrip(t, orig)
	if s := string(data2); !strings.Contains(s, `"acme_enabled"`) {
		t.Errorf("acme_enabled should be present even when false, got: %s", s)
	}
}

// TestTypesSiteToSiteInfo pins the payload of a bridge without tunnels,
// which is also the one a node outside bridge mode publishes.
func TestTypesSiteToSiteInfo(t *testing.T) {
	for _, tc := range []struct {
		info SiteToSiteInfo
		want string
	}{
		{SiteToSiteInfo{}, `{"enabled":false}`},
		{SiteToSiteInfo{Enabled: true}, `{"enabled":true}`},
	} {
		data, got := roundTrip(t, tc.info)
		if string(data) != tc.want {
			t.Errorf("JSON = %s, want %s", data, tc.want)
		}
		if !reflect.DeepEqual(tc.info, got) {
			t.Errorf("round trip = %+v, want %+v", got, tc.info)
		}
	}
}

// TestSigningKeyRotation_JSONDecode proves the signing_key_rotated payload
// decodes from the contract's snake_case keys into every field.
func TestSigningKeyRotation_JSONDecode(t *testing.T) {
	raw := `{
		"key_id": "kid-new",
		"public_key": "cHVia2V5LWJhc2U2NA==",
		"previous_key_id": "kid-old",
		"transition_expires": "2025-01-15T10:30:00Z"
	}`

	var rot SigningKeyRotation
	if err := json.Unmarshal([]byte(raw), &rot); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if rot.KeyID != "kid-new" {
		t.Errorf("KeyID = %q, want %q", rot.KeyID, "kid-new")
	}
	if rot.PublicKey != "cHVia2V5LWJhc2U2NA==" {
		t.Errorf("PublicKey = %q, want %q", rot.PublicKey, "cHVia2V5LWJhc2U2NA==")
	}
	if rot.PreviousKeyID != "kid-old" {
		t.Errorf("PreviousKeyID = %q, want %q", rot.PreviousKeyID, "kid-old")
	}
	wantTime := time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC)
	if !rot.TransitionExpires.Equal(wantTime) {
		t.Errorf("TransitionExpires = %v, want %v", rot.TransitionExpires, wantTime)
	}

	var keys map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &keys); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"key_id", "public_key", "previous_key_id", "transition_expires"} {
		if _, ok := keys[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}
}

// TestSessionRevocation_JSONDecode proves the session_revoked payload decodes
// from the control plane's SSEEventSessionRevoked keys into every field.
func TestSessionRevocation_JSONDecode(t *testing.T) {
	raw := `{
		"session_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
		"jti": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
		"revoked_at": "2026-10-26T07:00:00Z",
		"revoke_reason": "operator_request"
	}`

	var rev SessionRevocation
	if err := json.Unmarshal([]byte(raw), &rev); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	const id = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1"
	if rev.SessionID != id {
		t.Errorf("SessionID = %q, want %q", rev.SessionID, id)
	}
	if rev.JTI != id {
		t.Errorf("JTI = %q, want %q", rev.JTI, id)
	}
	wantTime := time.Date(2026, 10, 26, 7, 0, 0, 0, time.UTC)
	if !rev.RevokedAt.Equal(wantTime) {
		t.Errorf("RevokedAt = %v, want %v", rev.RevokedAt, wantTime)
	}
	if rev.RevokeReason != RevokeReasonOperatorRequest {
		t.Errorf("RevokeReason = %q, want %q", rev.RevokeReason, RevokeReasonOperatorRequest)
	}
}

// TestSessionConnectRequest_JSONDecode proves the session_connect payload
// decodes from the control plane's access.SessionConnectRequested keys, beside
// the event header members plexd does not read.
func TestSessionConnectRequest_JSONDecode(t *testing.T) {
	raw := `{
		"event_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1",
		"occurred_at": "2026-10-27T09:00:00Z",
		"session_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
		"connection_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c2",
		"expires_at": "2026-10-27T09:00:10Z"
	}`

	var req SessionConnectRequest
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if want := "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1"; req.SessionID != want {
		t.Errorf("SessionID = %q, want %q", req.SessionID, want)
	}
	if want := "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c2"; req.ConnectionID != want {
		t.Errorf("ConnectionID = %q, want %q", req.ConnectionID, want)
	}
	if want := time.Date(2026, 10, 27, 9, 0, 10, 0, time.UTC); !req.ExpiresAt.Equal(want) {
		t.Errorf("ExpiresAt = %v, want %v", req.ExpiresAt, want)
	}
}

func TestLocalEndpointConfig_Validate(t *testing.T) {
	tests := []struct {
		name       string
		cfg        LocalEndpointConfig
		wantErr    bool
		errContain string
	}{
		{
			name: "zero value is valid",
			cfg:  LocalEndpointConfig{},
		},
		{
			name: "valid HTTPS with secret key",
			cfg: LocalEndpointConfig{
				URL:       "https://metrics.local:9090/ingest",
				SecretKey: "my-secret-token",
			},
		},
		{
			name:       "rejects HTTP scheme",
			cfg:        LocalEndpointConfig{URL: "http://metrics.local:9090/ingest", SecretKey: "my-secret-token"},
			wantErr:    true,
			errContain: "must be HTTPS",
		},
		{
			name:       "rejects malformed URL",
			cfg:        LocalEndpointConfig{URL: "://bad", SecretKey: "my-secret-token"},
			wantErr:    true,
			errContain: "invalid",
		},
		{
			name:       "requires secret key when URL is set",
			cfg:        LocalEndpointConfig{URL: "https://metrics.local:9090/ingest"},
			wantErr:    true,
			errContain: "SecretKey is required",
		},
		{
			name: "secret key without URL is harmless no-op",
			cfg:  LocalEndpointConfig{SecretKey: "orphaned-secret"},
		},
		{
			name: "rejects both TLS options",
			cfg: LocalEndpointConfig{
				URL:                   "https://metrics.local:9090/ingest",
				SecretKey:             "my-secret-token",
				TLSCAFile:             "/etc/plexd/local-ca.pem",
				TLSInsecureSkipVerify: true,
			},
			wantErr:    true,
			errContain: "tls_ca_file and tls_insecure_skip_verify are mutually exclusive",
		},
		{
			name: "both TLS options without URL stay unvalidated",
			cfg: LocalEndpointConfig{
				TLSCAFile:             "/etc/plexd/local-ca.pem",
				TLSInsecureSkipVerify: true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate("test")
			if tt.wantErr {
				if err == nil {
					t.Fatalf("Validate() = nil, want error containing %q", tt.errContain)
				}
				if !strings.Contains(err.Error(), tt.errContain) {
					t.Errorf("Validate() error = %q, want error containing %q", err.Error(), tt.errContain)
				}
				return
			}
			if err != nil {
				t.Errorf("Validate() = %v, want nil", err)
			}
		})
	}
}

// Each pipeline's Config.Validate passes its own name as the prefix, as
// metrics does here, so the text an operator reads names the pipeline whose
// endpoint sets both options.
func TestLocalEndpointConfig_ValidateTLSOptionsText(t *testing.T) {
	cfg := LocalEndpointConfig{
		URL:                   "https://metrics.local:9090/ingest",
		SecretKey:             "my-secret-token",
		TLSCAFile:             "/etc/plexd/local-ca.pem",
		TLSInsecureSkipVerify: true,
	}
	const want = "metrics: config: local_endpoint: tls_ca_file and tls_insecure_skip_verify are mutually exclusive"

	err := cfg.Validate("metrics")
	if err == nil {
		t.Fatalf("Validate(%q) = nil, want %q", "metrics", want)
	}
	if err.Error() != want {
		t.Errorf("Validate(%q) error = %q, want %q", "metrics", err.Error(), want)
	}
}

func TestLocalEndpointConfig_TLSClientConfig(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := ca.Server(t, http.NotFoundHandler())
	missing := filepath.Join(t.TempDir(), "missing-ca.pem")
	empty := writeCAFixture(t, "empty-ca.pem", nil)

	tests := []struct {
		name string
		cfg  LocalEndpointConfig
		// wantErr is the exact error text, or its start when wantPrefix is set.
		wantErr    string
		wantPrefix bool
		// check inspects the config of a case that wants no error.
		check func(t *testing.T, got *tls.Config)
	}{
		{
			name: "neither option",
			cfg:  LocalEndpointConfig{},
			check: func(t *testing.T, got *tls.Config) {
				if got != nil {
					t.Error("TLSClientConfig() returned a config, want nil so the transport's defaults apply")
				}
			},
		},
		{
			name: "skip verify alone",
			cfg:  LocalEndpointConfig{TLSInsecureSkipVerify: true},
			check: func(t *testing.T, got *tls.Config) {
				if got == nil || !got.InsecureSkipVerify {
					t.Error("TLSClientConfig() returned no config with InsecureSkipVerify set")
				}
			},
		},
		{
			name: "CA file",
			cfg:  LocalEndpointConfig{TLSCAFile: ca.File()},
			check: func(t *testing.T, got *tls.Config) {
				if got == nil || got.RootCAs == nil {
					t.Fatal("TLSClientConfig() returned no config with RootCAs set")
				}
				if got.MinVersion != tls.VersionTLS12 {
					t.Errorf("MinVersion = %#x, want %#x", got.MinVersion, tls.VersionTLS12)
				}
				if got.InsecureSkipVerify {
					t.Error("InsecureSkipVerify = true, want false")
				}
				requireVerifies(t, got.RootCAs, srv)
			},
		},
		{
			name:    "both options",
			cfg:     LocalEndpointConfig{TLSCAFile: ca.File(), TLSInsecureSkipVerify: true},
			wantErr: "tls_ca_file and tls_insecure_skip_verify are mutually exclusive",
		},
		{
			name:       "missing CA file",
			cfg:        LocalEndpointConfig{TLSCAFile: missing},
			wantErr:    "tls_ca_file: read CA file:",
			wantPrefix: true,
		},
		{
			name:    "empty CA file",
			cfg:     LocalEndpointConfig{TLSCAFile: empty},
			wantErr: "tls_ca_file: no certificate found in CA file " + empty,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.cfg.TLSClientConfig(slog.Default())
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("TLSClientConfig() error = %v, want nil", err)
				}
				tt.check(t, got)
				return
			}
			if err == nil {
				t.Fatalf("TLSClientConfig() error = nil, want %q", tt.wantErr)
			}
			if tt.wantPrefix {
				if !strings.HasPrefix(err.Error(), tt.wantErr) {
					t.Errorf("TLSClientConfig() error = %q, want it to start with %q", err, tt.wantErr)
				}
			} else if err.Error() != tt.wantErr {
				t.Errorf("TLSClientConfig() error = %q, want %q", err, tt.wantErr)
			}
			if got != nil {
				t.Error("TLSClientConfig() returned a config beside the error, want nil")
			}
		})
	}
}

func TestBridgeInfo_SiteToSiteFields_JSONRoundTrip(t *testing.T) {
	orig := BridgeInfo{
		Enabled:                 true,
		AccessInterface:         "eth1",
		ActiveRoutes:            5,
		RelayEnabled:            true,
		ActiveRelaySessions:     3,
		IngressEnabled:          true,
		ActiveIngressRules:      4,
		SiteToSiteEnabled:       true,
		ActiveSiteToSiteTunnels: 2,
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	// Verify site-to-site-specific snake_case keys.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"site_to_site_enabled", "active_site_to_site_tunnels"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q", key)
		}
	}
}

func TestExecutionCallbackRequest_AckOnly(t *testing.T) {
	// The ack-only callback serializes to exactly one member.
	data, err := json.Marshal(ExecutionCallbackRequest{Status: ExecutionStatusAck})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	const want = `{"status":"ack"}`
	if string(data) != want {
		t.Errorf("serialized = %s, want %s", data, want)
	}
}

func TestExecutionCallbackRequest_TerminalInlineOutput(t *testing.T) {
	code := 0
	req := ExecutionCallbackRequest{
		Status:   ExecutionStatusSucceeded,
		ExitCode: &code,
		Output:   &ExecutionOutput{Inline: "aGVsbG8="},
	}
	data, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	// The exit_code pointer keeps an explicit zero on the wire.
	if string(raw["exit_code"]) != "0" {
		t.Errorf("exit_code = %s, want 0", raw["exit_code"])
	}
	if string(raw["status"]) != `"succeeded"` {
		t.Errorf("status = %s, want %q", raw["status"], "succeeded")
	}
	// error and declared_output_bytes stay absent when unset.
	if _, ok := raw["error"]; ok {
		t.Error("error should be omitted when empty")
	}
	if _, ok := raw["declared_output_bytes"]; ok {
		t.Error("declared_output_bytes should be omitted when zero")
	}
	var out map[string]json.RawMessage
	if err := json.Unmarshal(raw["output"], &out); err != nil {
		t.Fatalf("decode output: %v", err)
	}
	if string(out["inline"]) != `"aGVsbG8="` {
		t.Errorf("output.inline = %s, want base64 body", out["inline"])
	}
	if _, ok := out["object_key"]; ok {
		t.Error("object_key should be omitted for inline output")
	}
}

func TestExecutionCallbackRequest_DeclaringForm(t *testing.T) {
	// A large declared output length rides along without an output object.
	data, err := json.Marshal(ExecutionCallbackRequest{
		Status:              ExecutionStatusStarted,
		DeclaredOutputBytes: 32 * 1024,
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if string(raw["declared_output_bytes"]) != "32768" {
		t.Errorf("declared_output_bytes = %s, want 32768", raw["declared_output_bytes"])
	}
	if _, ok := raw["output"]; ok {
		t.Error("output should be omitted when only the length is declared")
	}
}

func TestExecutionCallbackRequest_ObjectKeyOutput(t *testing.T) {
	req := ExecutionCallbackRequest{
		Status: ExecutionStatusSucceeded,
		Output: &ExecutionOutput{
			ObjectKey: "outputs/exec-1.bin",
			SHA256:    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
	}
	data, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	var out map[string]json.RawMessage
	if err := json.Unmarshal(raw["output"], &out); err != nil {
		t.Fatalf("decode output: %v", err)
	}
	for _, key := range []string{"object_key", "sha256"} {
		if _, ok := out[key]; !ok {
			t.Errorf("output missing key %q", key)
		}
	}
	if _, ok := out["inline"]; ok {
		t.Error("inline should be omitted for an already-uploaded output")
	}
}

func TestExecutionCallbackResponse_Decode(t *testing.T) {
	const src = `{"status":"awaiting_output","output_upload_url":"https://store.example.com/outputs/exec-1?sig=abc"}`
	var got ExecutionCallbackResponse
	if err := json.Unmarshal([]byte(src), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Status != "awaiting_output" {
		t.Errorf("Status = %q, want %q", got.Status, "awaiting_output")
	}
	if got.OutputUploadURL != "https://store.example.com/outputs/exec-1?sig=abc" {
		t.Errorf("OutputUploadURL = %q, want the presigned URL", got.OutputUploadURL)
	}

	// output_upload_url is omitted when the callback declared no upload.
	data, err := json.Marshal(ExecutionCallbackResponse{Status: "ack"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if s := string(data); strings.Contains(s, "output_upload_url") {
		t.Errorf("output_upload_url should be omitted when empty, got: %s", s)
	}
}

func TestSessionActivityRequest_TCPStarted(t *testing.T) {
	req := SessionActivityRequest{
		TCP: &TCPActivity{
			Phase:            TCPPhaseSessionStarted,
			TargetHost:       "10.42.0.5",
			TargetPort:       5432,
			ListenerEndpoint: "127.0.0.1:34517",
		},
	}
	data, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	// Exactly one one-of member appears.
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		t.Fatal(err)
	}
	if len(top) != 1 {
		t.Errorf("expected exactly 1 one-of member, got %d: %v", len(top), top)
	}
	var tcp map[string]json.RawMessage
	if err := json.Unmarshal(top["tcp"], &tcp); err != nil {
		t.Fatalf("decode tcp: %v", err)
	}
	for _, key := range []string{"phase", "target_host", "target_port", "listener_endpoint"} {
		if _, ok := tcp[key]; !ok {
			t.Errorf("tcp missing key %q", key)
		}
	}
	// A session_started row omits the byte counters and the terminated_by reason.
	for _, key := range []string{"bytes_in", "bytes_out", "terminated_by"} {
		if _, ok := tcp[key]; ok {
			t.Errorf("session_started should omit %q", key)
		}
	}
}

// A session_active row carries the phase alone: every other TCPActivity field
// is omitempty, so the wire bytes are a constant.
func TestSessionActivityRequest_TCPActive(t *testing.T) {
	data, err := json.Marshal(SessionActivityRequest{TCP: &TCPActivity{Phase: TCPPhaseSessionActive}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"tcp":{"phase":"session_active"}}`
	if string(data) != want {
		t.Errorf("marshal = %s, want %s", data, want)
	}
}

func TestSessionActivityRequest_TCPEnded(t *testing.T) {
	var in, out int64 = 0, 0
	req := SessionActivityRequest{
		TCP: &TCPActivity{
			Phase:        TCPPhaseSessionEnded,
			BytesIn:      &in,
			BytesOut:     &out,
			TerminatedBy: TerminatedByIdleTimeout,
		},
	}
	data, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		t.Fatal(err)
	}
	var tcp map[string]json.RawMessage
	if err := json.Unmarshal(top["tcp"], &tcp); err != nil {
		t.Fatalf("decode tcp: %v", err)
	}
	// The byte-count pointers keep explicit zeros on a session_ended row.
	if string(tcp["bytes_in"]) != "0" {
		t.Errorf("bytes_in = %s, want 0", tcp["bytes_in"])
	}
	if string(tcp["bytes_out"]) != "0" {
		t.Errorf("bytes_out = %s, want 0", tcp["bytes_out"])
	}
	if string(tcp["terminated_by"]) != `"idle_timeout"` {
		t.Errorf("terminated_by = %s, want %q", tcp["terminated_by"], "idle_timeout")
	}
	// The listener address rides only on the session_started row.
	if _, ok := tcp["listener_endpoint"]; ok {
		t.Error("session_ended should omit listener_endpoint")
	}
}

func TestSessionActivityRequest_SSHRoundTrip(t *testing.T) {
	started := time.Now().UTC().Truncate(time.Second)
	completed := started.Add(90 * time.Second)
	code := 0
	orig := SessionActivityRequest{
		SSH: &SSHActivity{
			Command:     "systemctl restart plexd",
			ExitCode:    &code,
			StartedAt:   &started,
			CompletedAt: &completed,
		},
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		t.Fatal(err)
	}
	if _, ok := top["ssh"]; !ok {
		t.Error("expected ssh member")
	}
	if _, ok := top["tcp"]; ok {
		t.Error("tcp should be omitted when only ssh is set")
	}
}

// An ssh lifecycle row carries its phase and exactly one of listener_endpoint
// and terminated_by. The command fields are omitted rather than sent empty: the
// control plane refuses a row that carries both shapes as mixed.
func TestSSHActivity_LifecycleRowMarshal(t *testing.T) {
	for _, tc := range []struct {
		name string
		row  SSHActivity
		want string
	}{
		{
			name: "session_started",
			row:  SSHActivity{Phase: SSHPhaseSessionStarted, ListenerEndpoint: "10.99.0.1:40000"},
			want: `{"phase":"session_started","listener_endpoint":"10.99.0.1:40000"}`,
		},
		{
			name: "session_ended",
			row:  SSHActivity{Phase: SSHPhaseSessionEnded, TerminatedBy: TerminatedByIdleTimeout},
			want: `{"phase":"session_ended","terminated_by":"idle_timeout"}`,
		},
		{
			name: "command row omits the lifecycle fields",
			row:  SSHActivity{Command: "uptime"},
			want: `{"command":"uptime"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(tc.row)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(data) != tc.want {
				t.Errorf("marshal = %s, want %s", data, tc.want)
			}
		})
	}
}

// The wanted rows are the table of the contract's "Desktop activity rows", a
// part of its section "Desktop sessions" (plexsphere/plexsphere@22ca4725e5),
// the relayed stream's row it prints below the table, and the no_path
// declines of its "Decline reasons". The control plane refuses a member on a
// phase it does not belong to, relay_node_id on a direct stream included, so
// every member a row leaves empty has to stay off the wire.
func TestSessionActivityRequest_DesktopRows(t *testing.T) {
	for _, tc := range []struct {
		name string
		row  DesktopActivity
		want string
	}{
		{
			name: "session_started",
			row:  DesktopActivity{Phase: DesktopPhaseSessionStarted},
			want: `{"desktop":{"phase":"session_started"}}`,
		},
		{
			name: "session_active",
			row:  DesktopActivity{Phase: DesktopPhaseSessionActive},
			want: `{"desktop":{"phase":"session_active"}}`,
		},
		{
			name: "stream_started",
			row:  DesktopActivity{Phase: DesktopPhaseStreamStarted, Path: DesktopPathDirect},
			want: `{"desktop":{"phase":"stream_started","path":"direct"}}`,
		},
		{
			name: "stream_ended",
			row:  DesktopActivity{Phase: DesktopPhaseStreamEnded},
			want: `{"desktop":{"phase":"stream_ended"}}`,
		},
		{
			name: "session_declined",
			row:  DesktopActivity{Phase: DesktopPhaseSessionDeclined, DeclineReason: DesktopDeclineApprovalRefused},
			want: `{"desktop":{"phase":"session_declined","decline_reason":"approval_refused"}}`,
		},
		{
			name: "session_ended",
			row:  DesktopActivity{Phase: DesktopPhaseSessionEnded, TerminatedBy: TerminatedByIdleTimeout},
			want: `{"desktop":{"phase":"session_ended","terminated_by":"idle_timeout"}}`,
		},
		{
			// Not in the table: the contract's text adds decline_detail.
			name: "session_declined with a detail",
			row: DesktopActivity{
				Phase:         DesktopPhaseSessionDeclined,
				DeclineReason: DesktopDeclineScreenUnavailable,
				DeclineDetail: "no session is active on this screen",
			},
			want: `{"desktop":{"phase":"session_declined","decline_reason":"screen_unavailable",` +
				`"decline_detail":"no session is active on this screen"}}`,
		},
		{
			name: "stream_started over the relay",
			row: DesktopActivity{
				Phase:       DesktopPhaseStreamStarted,
				Path:        DesktopPathRelay,
				RelayNodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1",
			},
			want: `{"desktop":{"phase":"stream_started","path":"relay","relay_node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1"}}`,
		},
		{
			name: "session_declined, no bridge relays",
			row: DesktopActivity{
				Phase:         DesktopPhaseSessionDeclined,
				DeclineReason: DesktopDeclineNoPath,
				DeclineDetail: DesktopNoPathNoBridgeRelays,
			},
			want: `{"desktop":{"phase":"session_declined","decline_reason":"no_path","decline_detail":"no bridge relays"}}`,
		},
		{
			name: "session_declined, relay offer unavailable",
			row: DesktopActivity{
				Phase:         DesktopPhaseSessionDeclined,
				DeclineReason: DesktopDeclineNoPath,
				DeclineDetail: DesktopNoPathOfferUnavailable,
			},
			want: `{"desktop":{"phase":"session_declined","decline_reason":"no_path","decline_detail":"relay offer unavailable"}}`,
		},
		{
			name: "session_declined, no candidate pair connected",
			row: DesktopActivity{
				Phase:         DesktopPhaseSessionDeclined,
				DeclineReason: DesktopDeclineNoPath,
				DeclineDetail: DesktopNoPathNoCandidatePair,
			},
			want: `{"desktop":{"phase":"session_declined","decline_reason":"no_path","decline_detail":"no candidate pair connected"}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, got := roundTrip(t, SessionActivityRequest{Desktop: &tc.row})
			if string(data) != tc.want {
				t.Errorf("marshal = %s, want %s", data, tc.want)
			}
			if got.Desktop == nil || *got.Desktop != tc.row {
				t.Errorf("round trip = %+v, want %+v", got.Desktop, tc.row)
			}
		})
	}
}

// The control plane matches these values byte for byte, so their spelling is
// pinned here against the contract's section "Desktop sessions"
// (plexsphere/plexsphere@47ea9214), and the relay's against its sections "The
// relayed path" to "Decline reasons" (plexsphere/plexsphere@22ca4725e5).
func TestDesktopWireValues(t *testing.T) {
	for _, tt := range []struct{ got, want string }{
		{FeatureDesktopRelay, "desktop_relay"},
		{SessionKindDesktop, "desktop"},
		{DesktopModeCurrentScreen, "current_screen"},
		{DesktopModeNewDesktop, "new_desktop"},
		{DesktopStateEnabled, "enabled"},
		{DesktopStateOptedOut, "opted_out"},
		{DesktopPhaseSessionStarted, "session_started"},
		{DesktopPhaseSessionActive, "session_active"},
		{DesktopPhaseStreamStarted, "stream_started"},
		{DesktopPhaseStreamEnded, "stream_ended"},
		{DesktopPhaseSessionDeclined, "session_declined"},
		{DesktopPhaseSessionEnded, "session_ended"},
		{DesktopPathDirect, "direct"},
		{DesktopPathRelay, "relay"},
		{DesktopDeclineTurnedOff, "turned_off"},
		{DesktopDeclineTokenRefused, "token_refused"},
		{DesktopDeclineProtocolUnsupported, "protocol_unsupported"},
		{DesktopDeclineApprovalRefused, "approval_refused"},
		{DesktopDeclineApprovalTimedOut, "approval_timed_out"},
		{DesktopDeclineScreenCaptureNotGranted, "screen_capture_not_granted"},
		{DesktopDeclineInputControlNotGranted, "input_control_not_granted"},
		{DesktopDeclineScreenUnavailable, "screen_unavailable"},
		{DesktopDeclineUserUnknown, "user_unknown"},
		{DesktopDeclineNewDesktopUnavailable, "new_desktop_unavailable"},
		{DesktopDeclineNoPath, "no_path"},
		// The details of a no_path decline; the contract fixes the first two.
		{DesktopNoPathNoBridgeRelays, "no bridge relays"},
		{DesktopNoPathOfferUnavailable, "relay offer unavailable"},
		{DesktopNoPathNoCandidatePair, "no candidate pair connected"},
		// The states of the desktop relay status and of its tls member.
		{DesktopRelayServing, "serving"},
		{DesktopRelayBindFailed, "bind_failed"},
		{DesktopRelayOptedOut, "opted_out"},
		{DesktopRelayTLSServing, "serving"},
		{DesktopRelayTLSCertificateNotReady, "certificate_not_ready"},
		{DesktopRelayTLSBindFailed, "bind_failed"},
		// The terminated_by of a session_ended row.
		{TerminatedByTTLExpired, "ttl_expired"},
		{TerminatedByIdleTimeout, "idle_timeout"},
		{TerminatedByPlexdClose, "plexd_close"},
		{TerminatedByOperatorRevoke, "operator_revoke"},
	} {
		if tt.got != tt.want {
			t.Errorf("constant = %q, want %q", tt.got, tt.want)
		}
	}
	if MaxDesktopDeclineDetailChars != 256 {
		t.Errorf("MaxDesktopDeclineDetailChars = %d, want 256", MaxDesktopDeclineDetailChars)
	}
}

func TestSessionActivityRequest_K8sRoundTrip(t *testing.T) {
	orig := SessionActivityRequest{
		K8s: &K8sActivity{
			Verb:         "get",
			ResourceKind: "pods",
			Namespace:    "default",
			Name:         "web-0",
			StatusCode:   200,
			DurationMS:   42,
		},
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		t.Fatal(err)
	}
	var k8s map[string]json.RawMessage
	if err := json.Unmarshal(top["k8s"], &k8s); err != nil {
		t.Fatalf("decode k8s: %v", err)
	}
	for _, key := range []string{"verb", "resource_kind", "namespace", "name", "status_code", "duration_ms"} {
		if _, ok := k8s[key]; !ok {
			t.Errorf("k8s missing key %q", key)
		}
	}
}

// Both inventories are optional, and `null` where the contract expects an
// array fails the decode upstream. An executor with no builtins hands over an
// empty slice, not nil, so both forms must leave the key off entirely.
func TestCapabilityManifestRequest_OmitsEmptyInventories(t *testing.T) {
	for _, tc := range []struct {
		name string
		req  CapabilityManifestRequest
	}{
		{name: "nil", req: CapabilityManifestRequest{BinaryVersion: "v1.2.3"}},
		{name: "empty", req: CapabilityManifestRequest{
			BinaryVersion:  "v1.2.3",
			BuiltinActions: []ActionInfo{},
			PlexdHooks:     []DiscoveredPlexdHook{},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(tc.req)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			var top map[string]json.RawMessage
			if err := json.Unmarshal(data, &top); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"builtin_actions", "plexd_hooks"} {
				if raw, ok := top[key]; ok {
					t.Errorf("%s = %s, want the key absent", key, raw)
				}
			}
		})
	}

	digest := "sha256:" + strings.Repeat("ab", 32)
	data, err := json.Marshal(CapabilityManifestRequest{
		BinaryVersion:  "v1.2.3",
		BuiltinActions: []ActionInfo{{Name: "system.info", Description: "Report OS info"}},
		PlexdHooks:     []DiscoveredPlexdHook{{Name: "nightly", ImageDigest: digest}},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(data)
	if want := `"builtin_actions":[{"name":"system.info","description":"Report OS info"}]`; !strings.Contains(s, want) {
		t.Errorf("manifest = %s, want it to contain %s", s, want)
	}
	if want := `"plexd_hooks":[{"name":"nightly","image_digest":"` + digest + `"}]`; !strings.Contains(s, want) {
		t.Errorf("manifest = %s, want it to contain %s", s, want)
	}
}

// A builtin registered without parameters carries no parameters key rather than
// `"parameters": null`. The node API's GET /v1/actions shares the struct.
func TestActionInfo_OmitsNilParameters(t *testing.T) {
	orig := ActionInfo{Name: "service.restart", Description: "Restart plexd"}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)
	if s := string(data); strings.Contains(s, `"parameters"`) {
		t.Errorf("parameters should be omitted when nil, got: %s", s)
	}

	orig.Parameters = []ActionParam{{Name: "version", Type: "string", Required: true, Description: "Target version"}}
	data2, got2 := roundTrip(t, orig)
	requireEqual(t, orig, got2)
	if s := string(data2); !strings.Contains(s, `"parameters":[{"name":"version"`) {
		t.Errorf("parameters should be present when set, got: %s", s)
	}
}

// Only name and image_digest are required. The optional members stay off the
// wire when unset; timeout_seconds in particular never goes out, because the
// PlexdHook CRD has no field to fill it from.
func TestDiscoveredPlexdHook_WireShape(t *testing.T) {
	digest := "sha256:" + strings.Repeat("0f", 32)

	minimal := DiscoveredPlexdHook{Name: "nightly", ImageDigest: digest}
	data, got := roundTrip(t, minimal)
	requireEqual(t, minimal, got)
	if want := `{"name":"nightly","image_digest":"` + digest + `"}`; string(data) != want {
		t.Errorf("minimal entry = %s, want %s", data, want)
	}

	full := DiscoveredPlexdHook{
		Name:           "nightly",
		ImageDigest:    digest,
		Parameters:     map[string]string{"retention": "7d"},
		TimeoutSeconds: 300,
		Sandbox:        true,
	}
	data, got = roundTrip(t, full)
	requireEqual(t, full, got)
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"name", "image_digest", "parameters", "timeout_seconds", "sandbox"} {
		if _, ok := top[key]; !ok {
			t.Errorf("full entry missing key %q: %s", key, data)
		}
	}
	if got := string(top["parameters"]); got != `{"retention":"7d"}` {
		t.Errorf("parameters = %s, want a string map", got)
	}
}

// requireEqual cannot see a key renamed on both sides, so the exact bytes pin
// the four keys the contract names.
func TestDeclaredHook_JSONRoundTrip(t *testing.T) {
	orig := DeclaredHook{
		Name:        "post-install",
		Checksum:    testDigestB64,
		Description: "Runs after install",
		Parameters: []ActionParam{
			{Name: "target", Type: "string", Required: true, Default: "/srv", Description: "Where to install"},
			{Name: "force", Type: "bool", Description: "Overwrite what is there"},
		},
		TimeoutSeconds: 90,
		SandboxLevel:   "none",
	}
	data, got := roundTrip(t, orig)
	requireEqual(t, orig, got)

	want := `{"name":"post-install","checksum":"` + testDigestB64 + `",` +
		`"description":"Runs after install",` +
		`"parameters":[` +
		`{"name":"target","type":"string","required":true,"default":"/srv","description":"Where to install"},` +
		`{"name":"force","type":"bool","required":false,"description":"Overwrite what is there"}],` +
		`"timeout_seconds":90,"sandbox_level":"none"}`
	if string(data) != want {
		t.Errorf("entry = %s, want %s", data, want)
	}
}

// A hook with no metadata stays on the wire as the short entry, which every
// control plane accepts. An empty parameter list counts as none.
func TestDeclaredHook_OmitsEmptyMetadata(t *testing.T) {
	for _, tc := range []struct {
		name string
		hook DeclaredHook
	}{
		{name: "nil parameters", hook: DeclaredHook{Name: "post-install", Checksum: testDigestB64}},
		{name: "empty parameters", hook: DeclaredHook{Name: "post-install", Checksum: testDigestB64, Parameters: []ActionParam{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(tc.hook)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if want := `{"name":"post-install","checksum":"` + testDigestB64 + `"}`; string(data) != want {
				t.Errorf("entry = %s, want %s", data, want)
			}
		})
	}
}

// A rolled-out hook carries its source and version after the sidecar fields,
// and a hook placed by other means carries neither key, so a node with no
// rolled-out hook sends the entry it sent before rollouts existed.
func TestDeclaredHook_SourceAndVersion(t *testing.T) {
	local := DeclaredHook{Name: "post-install", Checksum: testDigestB64}
	data, err := json.Marshal(local)
	if err != nil {
		t.Fatalf("marshal local: %v", err)
	}
	if want := `{"name":"post-install","checksum":"` + testDigestB64 + `"}`; string(data) != want {
		t.Errorf("local entry = %s, want %s", data, want)
	}

	rollout := DeclaredHook{Name: "backup-db", Checksum: testDigestB64, Source: HookSourceRollout, Version: 2}
	data, got := roundTrip(t, rollout)
	requireEqual(t, rollout, got)
	if want := `{"name":"backup-db","checksum":"` + testDigestB64 + `","source":"rollout","version":2}`; string(data) != want {
		t.Errorf("rollout entry = %s, want %s", data, want)
	}
}

// hook_rollout_errors stays off the wire when the node has none, because the
// control plane reads an absent list as [] and a control plane that predates
// the key refuses it. A populated entry carries its four members, and an empty
// detail is left out.
func TestCapabilityManifestRequest_HookRolloutErrors(t *testing.T) {
	data, err := json.Marshal(CapabilityManifestRequest{BinaryVersion: "v1.2.3"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		t.Fatal(err)
	}
	if raw, ok := top["hook_rollout_errors"]; ok {
		t.Errorf("hook_rollout_errors = %s, want the key absent", raw)
	}

	req := CapabilityManifestRequest{
		BinaryVersion: "v1.2.3",
		HookRolloutErrors: []HookRolloutError{
			{Name: "backup-db", Version: 2, Code: HookRolloutCodeFetchFailed, Detail: "404 hook_not_assigned"},
			{Name: "rotate-logs", Version: 1, Code: HookRolloutCodeCollision},
		},
	}
	data, got := roundTrip(t, req)
	requireEqual(t, req, got)
	want := `"hook_rollout_errors":[` +
		`{"name":"backup-db","version":2,"code":"fetch_failed","detail":"404 hook_not_assigned"},` +
		`{"name":"rotate-logs","version":1,"code":"collision"}]`
	if !strings.Contains(string(data), want) {
		t.Errorf("manifest = %s, want it to contain %s", data, want)
	}
}

// The four documented rollout error codes and both sources are wire values the
// control plane names, so their spelling is pinned here.
func TestHookRolloutWireValues(t *testing.T) {
	for _, tt := range []struct{ got, want string }{
		{HookVersionEnvelopeType, "hook_version"},
		{HookSourceLocal, "local"},
		{HookSourceRollout, "rollout"},
		{HookRolloutCodeCollision, "collision"},
		{HookRolloutCodeVerificationFailed, "verification_failed"},
		{HookRolloutCodeFetchFailed, "fetch_failed"},
		{HookRolloutCodeInstallFailed, "install_failed"},
	} {
		if tt.got != tt.want {
			t.Errorf("constant = %q, want %q", tt.got, tt.want)
		}
	}
	if MaxHookRolloutErrors != 64 {
		t.Errorf("MaxHookRolloutErrors = %d, want 64", MaxHookRolloutErrors)
	}
	if MaxHookRolloutDetailChars != 1024 {
		t.Errorf("MaxHookRolloutDetailChars = %d, want 1024", MaxHookRolloutDetailChars)
	}
}

// The node API's hook list carries a rolled-out hook's version and leaves the
// key off for a local hook, which has none.
func TestHookInfo_Version(t *testing.T) {
	local := HookInfo{Name: "post-install", Source: HookSourceLocal}
	data, err := json.Marshal(local)
	if err != nil {
		t.Fatalf("marshal local: %v", err)
	}
	if strings.Contains(string(data), `"version"`) {
		t.Errorf("local hook = %s, want no version key", data)
	}

	rollout := HookInfo{Name: "backup-db", Source: HookSourceRollout, Version: 2}
	data, got := roundTrip(t, rollout)
	requireEqual(t, rollout, got)
	if !strings.Contains(string(data), `"source":"rollout"`) || !strings.Contains(string(data), `"version":2`) {
		t.Errorf("rollout hook = %s, want source rollout and version 2", data)
	}
}

// TestNodeHookVersion_DecodesContractExample decodes the 200 body the
// "Published hooks" section of plexsphere's agent contract prints, and its
// envelope's payload into HookVersionPayload.
func TestNodeHookVersion_DecodesContractExample(t *testing.T) {
	const body = `{
  "envelope": {
    "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1",
    "type": "hook_version",
    "scope": "domain:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1",
    "key_id": "signing-domain-0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1-1767225600000000000",
    "issued_at": "2026-05-02T10:00:00Z",
    "payload": {
      "project_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
      "name": "backup-db",
      "version": 1,
      "checksum": "REA9yHQRkMbFu76wJTDLSMvpMnUd9WeDatQzSknU1Qg=",
      "description": "Dump the application database to /var/backups.",
      "parameters": [
        { "name": "database", "type": "string", "description": "Database to dump." }
      ],
      "timeout_seconds": 600,
      "sandbox_level": "none"
    },
    "signature": "c2ln"
  },
  "script_base64": "IyEvYmluL3NoCnBnX2R1bXAgLUZjIGFwcCA+IC92YXIvYmFja3Vwcy9hcHAuZHVtcAo="
}`
	var hv NodeHookVersion
	if err := json.Unmarshal([]byte(body), &hv); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	env := hv.Envelope
	if env.ID != "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1" || env.Type != HookVersionEnvelopeType ||
		env.Scope != "domain:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1" ||
		env.KeyID != "signing-domain-0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1-1767225600000000000" ||
		!env.IssuedAt.Equal(time.Date(2026, 5, 2, 10, 0, 0, 0, time.UTC)) || env.Signature != "c2ln" {
		t.Errorf("envelope = %+v, want the contract example's members", env)
	}
	script, err := base64.StdEncoding.DecodeString(hv.ScriptBase64)
	if err != nil {
		t.Fatalf("script_base64: %v", err)
	}
	if want := "#!/bin/sh\npg_dump -Fc app > /var/backups/app.dump\n"; string(script) != want {
		t.Errorf("script = %q, want %q", script, want)
	}

	var payload HookVersionPayload
	if err := json.Unmarshal(env.Payload, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	want := HookVersionPayload{
		ProjectID:      "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
		Name:           "backup-db",
		Version:        1,
		Checksum:       "REA9yHQRkMbFu76wJTDLSMvpMnUd9WeDatQzSknU1Qg=",
		Description:    "Dump the application database to /var/backups.",
		Parameters:     []ActionParam{{Name: "database", Type: "string", Description: "Database to dump."}},
		TimeoutSeconds: 600,
		SandboxLevel:   "none",
	}
	requireEqual(t, want, payload)
}

// The payload's optional members stay off the wire when unset, the way the
// control plane sends a version that declares none of them. sandbox_level is
// always present.
func TestHookVersionPayload_OmitsUndeclaredFields(t *testing.T) {
	p := HookVersionPayload{ProjectID: "p", Name: "backup-db", Version: 1, Checksum: testDigestB64}
	data, got := roundTrip(t, p)
	requireEqual(t, p, got)
	want := `{"project_id":"p","name":"backup-db","version":1,"checksum":"` + testDigestB64 + `","sandbox_level":""}`
	if string(data) != want {
		t.Errorf("payload = %s, want %s", data, want)
	}
}

func TestIngressStatusRequest_JSON(t *testing.T) {
	age := func(s int64) *int64 { return &s }
	// The api entry of the contract's section "Ingress status"
	// (plexsphere/plexsphere@8c76f19), as the contract writes it.
	const contractAPIEntryText = `{ "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1", "listener": "listening",
      "certificate": "ready", "dial": "succeeded", "dial_age_seconds": 2,
      "targets": [
        { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", "port": 8443, "dial": "succeeded", "dial_age_seconds": 2 },
        { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", "port": 8443, "dial": "failed", "dial_reason": "timeout", "dial_age_seconds": 14 }
      ],
      "client_auth_enforced": true,
      "client_refusals": [
        { "reason": "no_certificate", "age_seconds": 40 },
        { "reason": "unknown_authority", "age_seconds": 310 }
      ] }`
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(contractAPIEntryText)); err != nil {
		t.Fatalf("compact the contract's api entry: %v", err)
	}
	contractAPIEntry := compact.String()
	tests := []struct {
		name string
		req  IngressStatusRequest
		want string
	}{
		{
			name: "no rules",
			req:  IngressStatusRequest{State: IngressStateEnabled},
			want: `{"state":"enabled"}`,
		},
		{
			name: "a dial less than a second ago",
			req: IngressStatusRequest{State: IngressStateEnabled, Rules: []IngressStatusRule{{
				ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f1", Listener: IngressListenerListening,
				Certificate: IngressCertificateNotRequired, Dial: IngressDialSucceeded, DialAgeSeconds: age(0),
			}}},
			want: `{"state":"enabled","rules":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f1","listener":"listening","certificate":"not_required","dial":"succeeded","dial_age_seconds":0}]}`,
		},
		{
			name: "no dial age",
			req: IngressStatusRequest{State: IngressStateEnabled, Rules: []IngressStatusRule{{
				ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f1", Listener: IngressListenerListening,
				Certificate: IngressCertificateNotRequired, Dial: IngressDialNone,
			}}},
			want: `{"state":"enabled","rules":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f1","listener":"listening","certificate":"not_required","dial":"none"}]}`,
		},
		{
			name: "two targets",
			req: IngressStatusRequest{State: IngressStateEnabled, Rules: []IngressStatusRule{{
				ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1", Listener: IngressListenerListening,
				Certificate: IngressCertificateReady, Dial: IngressDialSucceeded, DialAgeSeconds: age(2),
				Targets: []IngressStatusTarget{
					{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", Port: 8443, Dial: IngressDialSucceeded, DialAgeSeconds: age(2)},
					{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", Port: 8443, Dial: IngressDialFailed, DialReason: "timeout", DialAgeSeconds: age(14)},
				},
				ClientAuthEnforced: true,
				ClientRefusals: []IngressStatusClientRefusal{
					{Reason: "no_certificate", AgeSeconds: 40},
					{Reason: "unknown_authority", AgeSeconds: 310},
				},
			}}},
			want: `{"state":"enabled","rules":[` + contractAPIEntry + `]}`,
		},
		{
			name: "a client refused less than a second ago",
			req: IngressStatusRequest{State: IngressStateEnabled, Rules: []IngressStatusRule{{
				ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f1", Listener: IngressListenerListening,
				Certificate: IngressCertificateNotRequired, Dial: IngressDialNone,
				ClientAuthEnforced: true,
				ClientRefusals:     []IngressStatusClientRefusal{{Reason: "certificate_expired", AgeSeconds: 0}},
			}}},
			want: `{"state":"enabled","rules":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f1","listener":"listening","certificate":"not_required","dial":"none",` +
				`"client_auth_enforced":true,"client_refusals":[{"reason":"certificate_expired","age_seconds":0}]}]}`,
		},
		{
			name: "client auth enforced without refusals",
			req: IngressStatusRequest{State: IngressStateEnabled, Rules: []IngressStatusRule{{
				ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f1", Listener: IngressListenerListening,
				Certificate: IngressCertificateNotRequired, Dial: IngressDialNone,
				ClientAuthEnforced: true,
			}}},
			want: `{"state":"enabled","rules":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f1","listener":"listening","certificate":"not_required","dial":"none","client_auth_enforced":true}]}`,
		},
		{
			name: "client auth not enforced",
			req: IngressStatusRequest{State: IngressStateEnabled, Rules: []IngressStatusRule{{
				ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f1", Listener: IngressListenerListening,
				Certificate: IngressCertificateNotRequired, Dial: IngressDialNone,
				ClientAuthEnforced: false, ClientRefusals: nil,
			}}},
			want: `{"state":"enabled","rules":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f1","listener":"listening","certificate":"not_required","dial":"none"}]}`,
		},
		{
			name: "a target dialled less than a second ago and one not dialled",
			req: IngressStatusRequest{State: IngressStateEnabled, Rules: []IngressStatusRule{{
				ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f1", Listener: IngressListenerListening,
				Certificate: IngressCertificateNotRequired, Dial: IngressDialSucceeded, DialAgeSeconds: age(0),
				Targets: []IngressStatusTarget{
					{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", Port: 9000, Dial: IngressDialSucceeded, DialAgeSeconds: age(0)},
					{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", Port: 9001, Dial: IngressDialNone},
				},
			}}},
			want: `{"state":"enabled","rules":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f1","listener":"listening","certificate":"not_required","dial":"succeeded","dial_age_seconds":0,"targets":[` +
				`{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1","port":9000,"dial":"succeeded","dial_age_seconds":0},` +
				`{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1","port":9001,"dial":"none"}]}]}`,
		},
		{
			name: "a rule that does not listen",
			req: IngressStatusRequest{State: IngressStateEnabled, Rules: []IngressStatusRule{{
				ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f1", Listener: IngressListenerNotListening, ListenerReason: "listen_failed",
			}}},
			want: `{"state":"enabled","rules":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f1","listener":"not_listening","listener_reason":"listen_failed"}]}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := json.Marshal(tt.req)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("JSON =\n  %s\nwant\n  %s", got, tt.want)
			}
		})
	}
}

func TestDesktopStatusRequest_JSON(t *testing.T) {
	// The report of "Desktop status" in the contract's section "Desktop
	// sessions" (plexsphere/plexsphere@47ea9214), as the contract writes it.
	const contractExampleText = `{ "state": "enabled", "modes": ["current_screen"] }`
	var contractExample bytes.Buffer
	if err := json.Compact(&contractExample, []byte(contractExampleText)); err != nil {
		t.Fatalf("compact the contract's report: %v", err)
	}
	tests := []struct {
		name string
		req  DesktopStatusRequest
		want string
	}{
		{
			name: "the contract's example",
			req:  DesktopStatusRequest{State: DesktopStateEnabled, Modes: []string{DesktopModeCurrentScreen}},
			want: contractExample.String(),
		},
		{
			name: "opted out",
			req:  DesktopStatusRequest{State: DesktopStateOptedOut},
			want: `{"state":"opted_out"}`,
		},
		{
			name: "opted out with an empty list",
			req:  DesktopStatusRequest{State: DesktopStateOptedOut, Modes: []string{}},
			want: `{"state":"opted_out"}`,
		},
		{
			name: "both modes",
			req: DesktopStatusRequest{State: DesktopStateEnabled, Modes: []string{
				DesktopModeCurrentScreen, DesktopModeNewDesktop,
			}},
			want: `{"state":"enabled","modes":["current_screen","new_desktop"]}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := json.Marshal(tt.req)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("JSON = %s, want %s", got, tt.want)
			}
		})
	}
}

// The control plane refuses an unknown member and a member a state does not
// take, so each shape a bridge sends must marshal to exactly the members the
// contract's "Desktop relay status" (plexsphere/plexsphere@22ca4725e5) admits.
func TestDesktopRelayStatusRequest_JSON(t *testing.T) {
	compact := func(text string) string {
		t.Helper()
		var b bytes.Buffer
		if err := json.Compact(&b, []byte(text)); err != nil {
			t.Fatalf("compact the contract's report: %v", err)
		}
		return b.String()
	}
	tests := []struct {
		name string
		req  DesktopRelayStatusRequest
		want string
	}{
		{
			name: "the contract's example over UDP",
			req:  DesktopRelayStatusRequest{State: DesktopRelayServing, UDPPort: 3478},
			want: compact(`{ "state": "serving", "udp_port": 3478 }`),
		},
		{
			name: "the contract's example with tls",
			req: DesktopRelayStatusRequest{State: DesktopRelayServing, UDPPort: 3478, TLS: &DesktopRelayStatusTLS{
				Host: "relay.example.com", Port: 443, State: DesktopRelayTLSServing,
			}},
			want: compact(`{ "state": "serving", "udp_port": 3478, "tls": { "host": "relay.example.com", "port": 443, "state": "serving" } }`),
		},
		{
			name: "opted out",
			req:  DesktopRelayStatusRequest{State: DesktopRelayOptedOut},
			want: `{"state":"opted_out"}`,
		},
		{
			name: "bind failed",
			req:  DesktopRelayStatusRequest{State: DesktopRelayBindFailed, UDPPort: 3478},
			want: `{"state":"bind_failed","udp_port":3478}`,
		},
		{
			name: "certificate not ready with its reason",
			req: DesktopRelayStatusRequest{State: DesktopRelayServing, UDPPort: 3478, TLS: &DesktopRelayStatusTLS{
				Host: "relay.example.com", Port: 443, State: DesktopRelayTLSCertificateNotReady, Reason: "acme_not_issued",
			}},
			want: `{"state":"serving","udp_port":3478,"tls":{"host":"relay.example.com","port":443,"state":"certificate_not_ready","reason":"acme_not_issued"}}`,
		},
		{
			name: "the TLS port bind failed",
			req: DesktopRelayStatusRequest{State: DesktopRelayServing, UDPPort: 3478, TLS: &DesktopRelayStatusTLS{
				Host: "relay.example.com", Port: 443, State: DesktopRelayTLSBindFailed,
			}},
			want: `{"state":"serving","udp_port":3478,"tls":{"host":"relay.example.com","port":443,"state":"bind_failed"}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := json.Marshal(tt.req)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("JSON = %s, want %s", got, tt.want)
			}
		})
	}
}

// The control plane refuses an unknown member and an unknown state, so each
// report must marshal to state alone, with a name the contract's "The time
// server status report" (plexsphere/plexsphere@b6d5688149) lists.
func TestTimeServerStatusRequest_JSON(t *testing.T) {
	tests := []struct {
		name  string
		state string
		want  string
	}{
		{name: "opted out", state: TimeServerOptedOut, want: `{"state":"opted_out"}`},
		{name: "no NTP servers", state: TimeServerNoNTPServers, want: `{"state":"no_ntp_servers"}`},
		{name: "bind failed", state: TimeServerBindFailed, want: `{"state":"bind_failed"}`},
		{name: "unsynchronised", state: TimeServerUnsynchronised, want: `{"state":"unsynchronised"}`},
		{name: "serving", state: TimeServerServing, want: `{"state":"serving"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := json.Marshal(TimeServerStatusRequest{State: tt.state})
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("JSON = %s, want %s", got, tt.want)
			}
		})
	}
}

// contractDesktopRelayOfferExample is the offer of the contract's "The relay
// offer" (plexsphere/plexsphere@22ca4725e5): one bridge that also serves the
// relay over TLS, with the username and credential of the contract's test
// vector.
const contractDesktopRelayOfferExample = `{
  "relays": [
    {
      "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1",
      "urls": ["turn:203.0.113.50:3478?transport=udp", "turn:[2001:db8::50]:3478?transport=udp", "turns:relay.example.com:443?transport=tcp"],
      "username": "1:1797689600:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0",
      "credential": "iigpBjTtX3jwsoTyo7W9QzTq+WVX46JabqXrXZQ6voI="
    }
  ]
}`

// contractDesktopRelayOfferEntry is the one entry of
// contractDesktopRelayOfferExample.
var contractDesktopRelayOfferEntry = DesktopRelayOffer{
	NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1",
	URLs: []string{
		"turn:203.0.113.50:3478?transport=udp",
		"turn:[2001:db8::50]:3478?transport=udp",
		"turns:relay.example.com:443?transport=tcp",
	},
	Username:   "1:1797689600:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0",
	Credential: "iigpBjTtX3jwsoTyo7W9QzTq+WVX46JabqXrXZQ6voI=",
}

// offerCredentials lists the credentials of r's entries for a failure
// message, which DesktopRelayOffer's String leaves out.
func offerCredentials(r *DesktopRelayOfferResponse) []string {
	creds := make([]string, 0, len(r.Relays))
	for _, o := range r.Relays {
		creds = append(creds, o.Credential)
	}
	return creds
}

// The contract's offer decodes into one entry whose URLs keep their order,
// the turns: URL last, and whose username and credential are the test
// vector's. The node ignores a member of an entry it does not know, and a
// relays sent as null, which the contract never sends, holds no entry.
func TestDesktopRelayOfferResponse_DecodesContractExample(t *testing.T) {
	var got DesktopRelayOfferResponse
	if err := json.Unmarshal([]byte(contractDesktopRelayOfferExample), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	want := DesktopRelayOfferResponse{Relays: []DesktopRelayOffer{contractDesktopRelayOfferEntry}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("offer = %+v with credentials %q, want %+v with %q",
			got, offerCredentials(&got), want, offerCredentials(&want))
	}
	urls := got.Relays[0].URLs
	if len(urls) != 3 || !strings.HasPrefix(urls[2], "turns:") {
		t.Errorf("URLs = %v, want three with the turns: URL last", urls)
	}

	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(contractDesktopRelayOfferExample)); err != nil {
		t.Fatalf("compact the contract's example: %v", err)
	}
	data, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(data) != compact.String() {
		t.Errorf("marshal = %s, want the contract's example %s", data, compact.String())
	}

	t.Run("an unknown member of an entry", func(t *testing.T) {
		const body = `{"relays":[{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1",` +
			`"urls":["turn:203.0.113.50:3478?transport=udp"],"username":"u","credential":"c",` +
			`"region":"eu-central","weight":{"a":1}}],"next":null}`
		var got DesktopRelayOfferResponse
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatalf("decode: %v", err)
		}
		want := DesktopRelayOfferResponse{Relays: []DesktopRelayOffer{{
			NodeID:     "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1",
			URLs:       []string{"turn:203.0.113.50:3478?transport=udp"},
			Username:   "u",
			Credential: "c",
		}}}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("offer = %+v with credentials %q, want %+v with %q",
				got, offerCredentials(&got), want, offerCredentials(&want))
		}
	})

	t.Run("relays null", func(t *testing.T) {
		var got DesktopRelayOfferResponse
		if err := json.Unmarshal([]byte(`{"relays":null}`), &got); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(got.Relays) != 0 {
			t.Errorf("Relays = %+v, want no entry", got.Relays)
		}
	})
}

// A logged or printed offer entry or offer never holds a credential, whichever
// slog handler or fmt verb renders it, and still names the bridge.
func TestDesktopRelayOffer_LogValueHoldsNoCredential(t *testing.T) {
	entry := contractDesktopRelayOfferEntry
	second := contractDesktopRelayOfferEntry
	second.NodeID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c2"
	second.Credential = "c2Vjb25kLWNyZWRlbnRpYWwtdGhhdC1tdXN0LW5vdC1sZWFr"
	offer := DesktopRelayOfferResponse{Relays: []DesktopRelayOffer{entry, second}}

	check := func(t *testing.T, out string) {
		t.Helper()
		for _, secret := range []string{entry.Credential, second.Credential} {
			if strings.Contains(out, secret) {
				t.Errorf("output holds the credential %s:\n%s", secret, out)
			}
		}
		for _, want := range []string{entry.NodeID, second.NodeID, entry.Username, "turns:relay.example.com:443?transport=tcp"} {
			if !strings.Contains(out, want) {
				t.Errorf("output lacks %s:\n%s", want, out)
			}
		}
	}

	for _, tc := range []struct {
		name    string
		handler func(io.Writer) slog.Handler
		// slice says whether the handler prints a bare []DesktopRelayOffer
		// without the credential: the text handler prints it through %+v and
		// so through String, the JSON handler marshals it whole, which
		// DesktopRelayOffer's doc tells callers to avoid.
		slice bool
	}{
		{"text", func(w io.Writer) slog.Handler { return slog.NewTextHandler(w, nil) }, true},
		{"json", func(w io.Writer) slog.Handler { return slog.NewJSONHandler(w, nil) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(tc.handler(&buf))
			logger.Info("entry", "relay", entry)
			logger.Info("entry pointer", "relay", &entry)
			logger.Info("offer", "offer", offer)
			logger.Info("offer pointer", "offer", &offer)
			if tc.slice {
				logger.Info("relays", "relays", offer.Relays)
			}
			check(t, buf.String())
		})
	}

	// fmt prints the same shapes, and a bare slice of entries, without the
	// credential under every verb that renders a value, an error that wraps
	// one included.
	t.Run("fmt", func(t *testing.T) {
		var out strings.Builder
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			for _, arg := range []any{entry, &entry, offer.Relays, offer, &offer} {
				fmt.Fprintf(&out, verb, arg)
				out.WriteByte('\n')
			}
		}
		fmt.Fprintln(&out, fmt.Errorf("offer %v: %w", offer, errors.New("refused")))
		check(t, out.String())
	})

	// String keeps the layout of %+v, and GoString a composite literal.
	short := DesktopRelayOffer{NodeID: "n", URLs: []string{"turn:a", "turns:b"}, Username: "u", Credential: "c"}
	if got, want := fmt.Sprintf("%v", short), "{NodeID:n URLs:[turn:a turns:b] Username:u}"; got != want {
		t.Errorf("%%v = %s, want %s", got, want)
	}
	if got, want := fmt.Sprintf("%#v", short), `api.DesktopRelayOffer{NodeID:"n", URLs:[]string{"turn:a", "turns:b"}, Username:"u"}`; got != want {
		t.Errorf("%%#v = %s, want %s", got, want)
	}

	// An offer without an entry still says so.
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("offer", "offer", DesktopRelayOfferResponse{Relays: []DesktopRelayOffer{}})
	if !strings.Contains(buf.String(), "offer.count=0") {
		t.Errorf("log output of an empty offer = %s, want offer.count=0", buf.String())
	}
}

func TestUserAccessStatusRequest_JSON(t *testing.T) {
	connected := func(n int) *int { return &n }
	const key = "hT2bUq7k3mS0eQ4vJ9xR1nC6pW8aL5dF2gH7jK0zY3M="
	tests := []struct {
		name string
		req  UserAccessStatusRequest
		want string
	}{
		{
			name: "opted out",
			req:  UserAccessStatusRequest{State: UserAccessStateOptedOut},
			want: `{"state":"opted_out"}`,
		},
		{
			name: "no providers",
			req:  UserAccessStatusRequest{State: UserAccessStateEnabled},
			want: `{"state":"enabled"}`,
		},
		{
			// The report of the contract's section "User access status".
			name: "the contract's example",
			req: UserAccessStatusRequest{State: UserAccessStateEnabled, Providers: []UserAccessStatusProvider{
				{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", Health: UserAccessHealthUp, PublicKey: key, ConnectedDevices: connected(1)},
				{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2", Health: UserAccessHealthDown, Reason: "auth_secret_not_listed"},
			}},
			want: `{"state":"enabled","providers":[` +
				`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","health":"up","public_key":"` + key + `","connected_devices":1},` +
				`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2","health":"down","reason":"auth_secret_not_listed"}]}`,
		},
		{
			name: "no device connected",
			req: UserAccessStatusRequest{State: UserAccessStateEnabled, Providers: []UserAccessStatusProvider{{
				ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", Health: UserAccessHealthUp, PublicKey: key, ConnectedDevices: connected(0),
			}}},
			want: `{"state":"enabled","providers":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","health":"up","public_key":"` + key + `","connected_devices":0}]}`,
		},
		{
			name: "a vendor provider that is up",
			req: UserAccessStatusRequest{State: UserAccessStateEnabled, Providers: []UserAccessStatusProvider{{
				ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2", Health: UserAccessHealthUp,
			}}},
			want: `{"state":"enabled","providers":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2","health":"up"}]}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := json.Marshal(tt.req)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("JSON =\n  %s\nwant\n  %s", got, tt.want)
			}
		})
	}
}

func TestValidIngressRuleID(t *testing.T) {
	const id = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f1"
	for _, s := range []string{id, strings.ToUpper(id)} {
		if !ValidIngressRuleID(s) {
			t.Errorf("ValidIngressRuleID(%q) = false, want true", s)
		}
	}
	for _, s := range []string{
		"",
		"id-web",
		"00000000-0000-0000-0000-000000000000",
		strings.ReplaceAll(id, "-", ""),
		"{" + id + "}",
		id[:35] + "g",
		id[:8] + "x" + id[9:],
	} {
		if ValidIngressRuleID(s) {
			t.Errorf("ValidIngressRuleID(%q) = true, want false", s)
		}
	}
}

func TestValidIngressReason(t *testing.T) {
	for _, s := range []string{"a", "listen_failed", "acme_not_issued", "x9_", "a" + strings.Repeat("b", 62)} {
		if !ValidIngressReason(s) {
			t.Errorf("ValidIngressReason(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"", "Policy Denied", "9lives", "_x", "listen-failed", "a" + strings.Repeat("b", 63)} {
		if ValidIngressReason(s) {
			t.Errorf("ValidIngressReason(%q) = true, want false", s)
		}
	}
}

// The signing_key example of the contract's "### Key changes"
// (docs/reference/api/plexd-agent-contract.md in plexsphere at a22bb46e).
const contractKeyChangesExample = `{"signing_key": {
  "key_id": "domain-2026-05",
  "public_key": "…",
  "key_changes": [
    {
      "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
      "type": "signing_key_change",
      "scope": "domain:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1",
      "key_id": "domain-2026-04",
      "issued_at": "2026-05-01T12:00:00Z",
      "payload": {
        "key_id": "domain-2026-05",
        "public_key": "…"
      },
      "signature": "…"
    }
  ]
}}`

func TestNodeStateSigningKey_DecodesContractExample(t *testing.T) {
	var snap NodeStateSnapshot
	if err := json.Unmarshal([]byte(contractKeyChangesExample), &snap); err != nil {
		t.Fatalf("decode: %v", err)
	}
	sk := snap.SigningKey
	if sk == nil || sk.KeyID != "domain-2026-05" || sk.PublicKey != "…" || len(sk.KeyChanges) != 1 {
		t.Fatalf("signing_key = %+v, want domain-2026-05 with one statement", sk)
	}
	st := sk.KeyChanges[0]
	want := Envelope{
		ID:        "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
		Type:      EventTypeSigningKeyChange,
		Scope:     "domain:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1",
		KeyID:     "domain-2026-04",
		IssuedAt:  time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC),
		Signature: "…",
	}
	payload := st.Payload
	st.Payload = nil
	if !reflect.DeepEqual(st, want) {
		t.Errorf("statement = %+v, want %+v", st, want)
	}
	var p SigningKeyChangePayload
	if err := json.Unmarshal(payload, &p); err != nil || p != (SigningKeyChangePayload{KeyID: "domain-2026-05", PublicKey: "…"}) {
		t.Errorf("payload %s = %+v (%v), want domain-2026-05", payload, p, err)
	}

	for doc, wantNil := range map[string]bool{
		`{"key_id":"k","public_key":"p","key_changes":[]}`: false,
		`{"key_id":"k","public_key":"p"}`:                  true,
	} {
		var sk NodeStateSigningKey
		if err := json.Unmarshal([]byte(doc), &sk); err != nil {
			t.Fatalf("decode %s: %v", doc, err)
		}
		if (sk.KeyChanges == nil) != wantNil || len(sk.KeyChanges) != 0 {
			t.Errorf("%s: key_changes = %#v, want nil %v and empty", doc, sk.KeyChanges, wantNil)
		}
	}

	for doc, want := range map[string]bool{
		`{"node_id":"n","pull_signed":true}`:  true,
		`{"node_id":"n","pull_signed":false}`: false,
		`{"node_id":"n"}`:                     false,
	} {
		var resp RegisterResponse
		if err := json.Unmarshal([]byte(doc), &resp); err != nil || resp.PullSigned != want {
			t.Errorf("%s: PullSigned = %v (%v), want %v", doc, resp.PullSigned, err, want)
		}
	}
}
