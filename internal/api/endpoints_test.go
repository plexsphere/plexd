package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/plexsphere/plexd/internal/tlstest"
)

// newEndpointTestClient creates a ControlPlane client backed by the given handler.
func newEndpointTestClient(t *testing.T, handler http.HandlerFunc) (*ControlPlane, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	cfg := Config{BaseURL: srv.URL}
	client, err := NewControlPlane(cfg, "1.0.0-test", slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	client.SetAuthToken("test-token")
	return client, srv
}

func TestRegister_Success(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/v1/register" {
			t.Errorf("path = %s, want /v1/register", r.URL.Path)
		}

		var req RegisterRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if req.ProjectID != "proj-1" {
			t.Errorf("project_id = %q, want %q", req.ProjectID, "proj-1")
		}
		if req.ResourceHandle != "edge-router-01" {
			t.Errorf("resource_handle = %q, want %q", req.ResourceHandle, "edge-router-01")
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(RegisterResponse{
			NodeID:           "n1",
			MeshIP:           "10.0.0.1",
			SigningPublicKey: "signing-pub",
			SigningKeyID:     "did:web:plexsphere.com#key-1",
			NSK:              "secret-key",
			DomainMeshCIDR:   "100.64.0.0/10",
			PeerSnapshot: []RegisterPeer{
				{NodeID: "p1", MeshIP: "10.0.0.2", PublicKey: "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=", FallbackEndpoint: "203.0.113.1:51820"},
			},
		})
	})

	resp, err := client.Register(context.Background(), RegisterRequest{
		ProjectID:      "proj-1",
		ResourceHandle: "edge-router-01",
		BootstrapToken: "psb_test_e2eproject_node_aaaaaaaaaaaaaaaaaaaaaa",
		Nonce:          "f3f8c0b8-7a0a-8a0a-a0a0-a0a0a0a0a0a0",
		PublicKey:      "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if resp.NodeID != "n1" {
		t.Errorf("NodeID = %q, want %q", resp.NodeID, "n1")
	}
	if resp.MeshIP != "10.0.0.1" {
		t.Errorf("MeshIP = %q, want %q", resp.MeshIP, "10.0.0.1")
	}
	if resp.SigningPublicKey != "signing-pub" {
		t.Errorf("SigningPublicKey = %q, want %q", resp.SigningPublicKey, "signing-pub")
	}
	if resp.SigningKeyID != "did:web:plexsphere.com#key-1" {
		t.Errorf("SigningKeyID = %q, want %q", resp.SigningKeyID, "did:web:plexsphere.com#key-1")
	}
	if resp.NSK != "secret-key" {
		t.Errorf("NSK = %q, want %q", resp.NSK, "secret-key")
	}
	if resp.DomainMeshCIDR != "100.64.0.0/10" {
		t.Errorf("DomainMeshCIDR = %q, want %q", resp.DomainMeshCIDR, "100.64.0.0/10")
	}
	if len(resp.PeerSnapshot) != 1 {
		t.Fatalf("len(PeerSnapshot) = %d, want 1", len(resp.PeerSnapshot))
	}
	if resp.PeerSnapshot[0].NodeID != "p1" {
		t.Errorf("PeerSnapshot[0].NodeID = %q, want %q", resp.PeerSnapshot[0].NodeID, "p1")
	}
	if resp.PeerSnapshot[0].FallbackEndpoint != "203.0.113.1:51820" {
		t.Errorf("PeerSnapshot[0].FallbackEndpoint = %q, want %q", resp.PeerSnapshot[0].FallbackEndpoint, "203.0.113.1:51820")
	}
}

// POST /v1/register is security: [] — it must never carry the shared bearer
// token, and it must not blank that token on the client the heartbeat, SSE, and
// reconcile paths share, so any caller that registers on a live client leaves
// the credential those paths use intact. Via withoutAuth it also passes the
// refused-credential gate.
func TestRegister_OmitsAuthHeaderAndPreservesToken(t *testing.T) {
	var registerAuth, followupAuth string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/register" {
			registerAuth = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(RegisterResponse{NodeID: "n1", MeshIP: "10.0.0.1"})
			return
		}
		followupAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	})
	// newEndpointTestClient already set a bearer token on the client.

	if _, err := client.Register(context.Background(), RegisterRequest{ProjectID: "p"}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if registerAuth != "" {
		t.Errorf("register Authorization = %q, want empty", registerAuth)
	}

	// The shared token is untouched, so later calls still authenticate.
	if _, err := client.Heartbeat(context.Background(), "n1", HeartbeatRequest{}); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if followupAuth != "Bearer test-token" {
		t.Errorf("follow-up Authorization = %q, want %q", followupAuth, "Bearer test-token")
	}
}

func TestHeartbeat_ParsesReconcileFlag(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/v1/nodes/n1/heartbeat" {
			t.Errorf("path = %s, want /v1/nodes/n1/heartbeat", r.URL.Path)
		}

		// The serialized body must carry exactly the four contract keys.
		var raw map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		if len(raw) != 4 {
			t.Errorf("request keys = %d, want 4: %v", len(raw), raw)
		}
		for _, key := range []string{"client_now", "binary_checksum", "binary_version", "nat_summary"} {
			if _, ok := raw[key]; !ok {
				t.Errorf("request missing key %q", key)
			}
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(HeartbeatResponse{Reconcile: true})
	})

	resp, err := client.Heartbeat(context.Background(), "n1", HeartbeatRequest{
		ClientNow:      time.Now().UTC(),
		BinaryChecksum: "abc123",
		BinaryVersion:  "1.2.3",
		NATSummary:     map[string]any{},
	})
	if err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if !resp.Reconcile {
		t.Error("Reconcile = false, want true")
	}
}

func TestFetchState_ReturnsSnapshot(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		if r.URL.Path != "/v1/nodes/n1/state" {
			t.Errorf("path = %s, want /v1/nodes/n1/state", r.URL.Path)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		// A full envelope: populated peers and policy, null bridge/state/reports.
		_, _ = w.Write([]byte(`{` +
			`"peers":[{"node_id":"p1","mesh_ip":"10.0.0.2","public_key":"pk1"},` +
			`{"node_id":"p2","mesh_ip":"10.0.0.3","public_key":"pk2","fallback_endpoint":"203.0.113.1:51820"}],` +
			`"reachability":{"state":"never_reported","changed_at":"2026-01-01T00:00:00Z"},` +
			`"policy":{"revision_id":"rev-1","fingerprint":"fp","rules":[` +
			`{"action":"allow","protocol":"tcp","source_cidr":"10.0.0.1/32","destination_cidr":"10.0.0.2/32","ports":{"from":443,"to":443}}]},` +
			`"bridge":null,"state":null,"reports":null,` +
			`"executions":[{"execution_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0","action":"gather_info","type":"builtin",` +
			`"parameters":{"target":"10.0.0.2"},"status":"pending",` +
			`"requested_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-01T00:05:00Z"}]}`))
	})

	resp, err := client.FetchState(context.Background(), "n1")
	if err != nil {
		t.Fatalf("FetchState: %v", err)
	}
	if len(resp.Peers) != 2 {
		t.Fatalf("len(Peers) = %d, want 2", len(resp.Peers))
	}
	if resp.Peers[0].MeshIP != "10.0.0.2" {
		t.Errorf("Peers[0].MeshIP = %q, want %q", resp.Peers[0].MeshIP, "10.0.0.2")
	}
	if resp.Peers[1].FallbackEndpoint != "203.0.113.1:51820" {
		t.Errorf("Peers[1].FallbackEndpoint = %q, want %q", resp.Peers[1].FallbackEndpoint, "203.0.113.1:51820")
	}
	if resp.Policy == nil {
		t.Fatal("Policy = nil, want populated")
	}
	if len(resp.Policy.Rules) != 1 {
		t.Fatalf("len(Policy.Rules) = %d, want 1", len(resp.Policy.Rules))
	}
	if resp.Policy.Rules[0].Ports == nil || resp.Policy.Rules[0].Ports.From != 443 {
		t.Errorf("Policy.Rules[0].Ports = %+v, want from 443", resp.Policy.Rules[0].Ports)
	}
	// Null blocks decode to nil pointers.
	if resp.Bridge != nil || resp.State != nil || resp.Reports != nil {
		t.Errorf("null blocks should decode to nil, got bridge=%v state=%v reports=%v", resp.Bridge, resp.State, resp.Reports)
	}
	// The reachability block is carried through the live decode byte for byte,
	// including a verdict this build's constants do not name. The verdict
	// vocabulary is the control plane's, and an unknown value must reach the
	// observer rather than fail the pull.
	if want := `{"state":"never_reported","changed_at":"2026-01-01T00:00:00Z"}`; string(resp.Reachability) != want {
		t.Errorf("Reachability = %s, want %s", resp.Reachability, want)
	}
	// The executions block carries the node's pending action dispatches.
	if len(resp.Executions) != 1 {
		t.Fatalf("len(Executions) = %d, want 1", len(resp.Executions))
	}
	exec := resp.Executions[0]
	if exec.ExecutionID != "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0" {
		t.Errorf("Executions[0].ExecutionID = %q, want %q", exec.ExecutionID, "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0")
	}
	if exec.Action != "gather_info" {
		t.Errorf("Executions[0].Action = %q, want %q", exec.Action, "gather_info")
	}
	if exec.Type != ActionKindBuiltin {
		t.Errorf("Executions[0].Type = %q, want %q", exec.Type, ActionKindBuiltin)
	}
	if exec.Status != ExecutionStatusPending {
		t.Errorf("Executions[0].Status = %q, want %q", exec.Status, ExecutionStatusPending)
	}
	if got := string(exec.Parameters["target"]); got != `"10.0.0.2"` {
		t.Errorf(`Executions[0].Parameters["target"] = %s, want "10.0.0.2"`, got)
	}
	if want := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC); !exec.RequestedAt.Equal(want) {
		t.Errorf("Executions[0].RequestedAt = %v, want %v", exec.RequestedAt, want)
	}
	if want := time.Date(2026, 1, 1, 0, 5, 0, 0, time.UTC); !exec.ExpiresAt.Equal(want) {
		t.Errorf("Executions[0].ExpiresAt = %v, want %v", exec.ExpiresAt, want)
	}

	// An empty executions block decodes to a zero-length slice.
	emptyClient, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"peers":[],"reachability":null,"policy":null,` +
			`"bridge":null,"state":null,"reports":null,"executions":[]}`))
	})
	empty, err := emptyClient.FetchState(context.Background(), "n1")
	if err != nil {
		t.Fatalf("FetchState (empty executions): %v", err)
	}
	if len(empty.Executions) != 0 {
		t.Errorf("len(Executions) = %d, want 0", len(empty.Executions))
	}
}

// TestFetchState_MalformedFallbackEndpoints proves a fallback_endpoints that
// is not an array of strings fails the pull's decode like any malformed pull,
// rather than being read as an empty set.
func TestFetchState_MalformedFallbackEndpoints(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"peers":[{"node_id":"p1","mesh_ip":"10.0.0.2","public_key":"pk1",` +
			`"fallback_endpoint":"203.0.113.1:51820","fallback_endpoints":"203.0.113.1:51820"}],` +
			`"reachability":null,"policy":null,"bridge":null,"state":null,"reports":null,"executions":[]}`))
	})

	_, err := client.FetchState(context.Background(), "n1")
	if err == nil || !strings.HasPrefix(err.Error(), "api: decode response:") {
		t.Fatalf("FetchState error = %v, want one that starts with api: decode response:", err)
	}
	var typeErr *json.UnmarshalTypeError
	if !errors.As(err, &typeErr) {
		t.Errorf("FetchState error = %v, want it to wrap a *json.UnmarshalTypeError", err)
	}
}

// TestFetchState_MistypedPolicyLog proves a rule whose log is not a boolean
// fails the pull's decode like any mistyped field, so the reconciler keeps the
// snapshot, and the ruleset, it already has.
func TestFetchState_MistypedPolicyLog(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"peers":[],"reachability":null,"policy":{"revision_id":"rev-1","fingerprint":"fp-1",` +
			`"rules":[{"protocol":"any","source_cidr":"10.0.0.0/8","destination_cidr":"10.0.0.0/8","log":"yes"}]},` +
			`"bridge":null,"state":null,"reports":null,"executions":[]}`))
	})

	_, err := client.FetchState(context.Background(), "n1")
	var typeErr *json.UnmarshalTypeError
	if !errors.As(err, &typeErr) {
		t.Fatalf("FetchState error = %v, want it to wrap a *json.UnmarshalTypeError", err)
	}
	if !strings.HasSuffix(typeErr.Field, "log") {
		t.Errorf("UnmarshalTypeError.Field = %q, want one ending in log", typeErr.Field)
	}
}

// The uplink member is typed, as area is, so a value of another JSON type
// fails the pull and the node keeps the role it holds.
func TestFetchState_MistypedUplink(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"peers":[],"uplink":5}`))
	})

	_, err := client.FetchState(context.Background(), "n1")
	var typeErr *json.UnmarshalTypeError
	if !errors.As(err, &typeErr) {
		t.Fatalf("FetchState error = %v, want it to wrap a *json.UnmarshalTypeError", err)
	}
	if typeErr.Field != "uplink" {
		t.Errorf("UnmarshalTypeError.Field = %q, want uplink", typeErr.Field)
	}
}

func TestRotateKeys_Success(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/v1/keys/rotate" {
			t.Errorf("path = %s, want /v1/keys/rotate", r.URL.Path)
		}

		var raw map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if _, ok := raw["new_public_key"]; !ok {
			t.Error("request missing new_public_key")
		}
		if _, ok := raw["node_id"]; ok {
			t.Error("request must not carry node_id; the server identifies the node from the NSK")
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(KeyRotateResponse{
			RotationID:     "rot-001",
			KID:            "did:web:plexsphere.com#psk-2026-04",
			WrapKeyVersion: 2,
		})
	})

	resp, err := client.RotateKeys(context.Background(), KeyRotateRequest{
		NewPublicKey: "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
	})
	if err != nil {
		t.Fatalf("RotateKeys: %v", err)
	}
	if resp.RotationID != "rot-001" {
		t.Errorf("RotationID = %q, want %q", resp.RotationID, "rot-001")
	}
	if resp.KID != "did:web:plexsphere.com#psk-2026-04" {
		t.Errorf("KID = %q, want %q", resp.KID, "did:web:plexsphere.com#psk-2026-04")
	}
	if resp.WrapKeyVersion != 2 {
		t.Errorf("WrapKeyVersion = %d, want 2", resp.WrapKeyVersion)
	}
}

func TestRotateKeys_UnchangedProblemCode(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = io.WriteString(w, `{"type":"about:blank","title":"Unprocessable Entity","status":422,"detail":"new_public_key matches the node's current public key","code":"keys_rotate_public_key_unchanged"}`)
	})

	_, err := client.RotateKeys(context.Background(), KeyRotateRequest{
		NewPublicKey: "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
	})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("errors.As failed to extract *APIError: %v", err)
	}
	if apiErr.StatusCode != 422 {
		t.Errorf("StatusCode = %d, want 422", apiErr.StatusCode)
	}
	if apiErr.Code != "keys_rotate_public_key_unchanged" {
		t.Errorf("Code = %q, want %q", apiErr.Code, "keys_rotate_public_key_unchanged")
	}
}

func TestUpdateCapabilities_Success(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("method = %s, want PUT", r.Method)
		}
		if r.URL.Path != "/v1/nodes/n1/capabilities" {
			t.Errorf("path = %s, want /v1/nodes/n1/capabilities", r.URL.Path)
		}

		// The handler decodes with DisallowUnknownFields, so the body must
		// carry the contract's flat fields and nothing else — a nested
		// `binary` object refuses the manifest.
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read request: %v", err)
		}
		var caps CapabilityManifestRequest
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&caps); err != nil {
			t.Fatalf("strict decode of the manifest: %v (body: %s)", err, raw)
		}
		if caps.BinaryVersion != "v1.2.3" {
			t.Errorf("binary_version = %q, want %q", caps.BinaryVersion, "v1.2.3")
		}
		if caps.BinaryChecksum != testDigestB64 {
			t.Errorf("binary_checksum = %q, want %q", caps.BinaryChecksum, testDigestB64)
		}
		if len(caps.DeclaredHooks) != 1 || caps.DeclaredHooks[0].Name != "post-install" {
			t.Errorf("declared_hooks = %+v, want one entry named post-install", caps.DeclaredHooks)
		}

		w.WriteHeader(http.StatusOK)
	})

	err := client.UpdateCapabilities(context.Background(), "n1", CapabilityManifestRequest{
		BinaryVersion:         "v1.2.3",
		BinaryChecksum:        testDigestB64,
		SSHHostKeyFingerprint: "SHA256:6QGz1Q4iE2zG5p2N3oRZb8ZsT4nKqJgY3oZmP8eFvWk",
		DeclaredHooks:         []DeclaredHook{{Name: "post-install", Checksum: testDigestB64}},
	})
	if err != nil {
		t.Fatalf("UpdateCapabilities: %v", err)
	}
}

// testDigestB64 is a SHA-256 digest in the wire form the manifest carries:
// 32 bytes, standard-padded base64.
var testDigestB64 = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x7f}, sha256.Size))

// An omitted host-key fingerprint and an empty hook list must not travel as
// explicit nulls: the manifest's optional fields are absent when unset, and a
// `null` where the contract expects an array is a decode failure upstream.
func TestUpdateCapabilities_OmitsEmptyOptionalFields(t *testing.T) {
	var body []byte
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read request: %v", err)
		}
		body = raw
		w.WriteHeader(http.StatusOK)
	})

	err := client.UpdateCapabilities(context.Background(), "n1", CapabilityManifestRequest{
		BinaryVersion:  "v1.2.3",
		BinaryChecksum: testDigestB64,
	})
	if err != nil {
		t.Fatalf("UpdateCapabilities: %v", err)
	}
	for _, absent := range []string{"ssh_host_key_fingerprint", "declared_hooks", "null"} {
		if strings.Contains(string(body), absent) {
			t.Errorf("manifest body carries %q, want it omitted: %s", absent, body)
		}
	}
}

// The reporter falls back to the short entry on the 413, so the client must
// surface it even though the server stops reading long before the upload ends.
// net/http reports a write error instead when one arrives ahead of the
// response, and the reporter would then keep retrying the wide form. The server
// here reads the body the way the control plane's handler does. The manifest is
// far past what socket buffers hold, so the client is still writing when the
// server answers.
func TestUpdateCapabilities_OverBudgetSurfacesThe413(t *testing.T) {
	const budget = 1 << 20
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, budget)
		var caps CapabilityManifestRequest
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		err := dec.Decode(&caps)
		var maxErr *http.MaxBytesError
		if !errors.As(err, &maxErr) {
			t.Errorf("decode = %v, want a *http.MaxBytesError", err)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		_, _ = io.WriteString(w, `{"title":"Capabilities Body Too Large","code":"capabilities_body_too_large"}`)
	})

	err := client.UpdateCapabilities(context.Background(), "n1", CapabilityManifestRequest{
		BinaryVersion:  "v1.2.3",
		BinaryChecksum: testDigestB64,
		DeclaredHooks: []DeclaredHook{{
			Name:        "post-install",
			Checksum:    testDigestB64,
			Description: strings.Repeat("x", 16<<20),
		}},
	})

	if !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("UpdateCapabilities = %v, want a 413", err)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("UpdateCapabilities = %T, want an *APIError", err)
	}
	if apiErr.Code != "capabilities_body_too_large" {
		t.Errorf("Code = %q, want %q", apiErr.Code, "capabilities_body_too_large")
	}
	if !IsHookMetadataRefused(err) {
		t.Errorf("IsHookMetadataRefused(%v) = false, want true", err)
	}
}

func TestReportEndpoint_Success(t *testing.T) {
	reportedAt := time.Now().UTC().Truncate(time.Second)
	acceptedAt := reportedAt.Add(time.Second)
	staleAfter := reportedAt.Add(5 * time.Minute)

	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("method = %s, want PUT", r.Method)
		}
		if r.URL.Path != "/v1/nodes/n1/endpoint" {
			t.Errorf("path = %s, want /v1/nodes/n1/endpoint", r.URL.Path)
		}

		var req EndpointRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if req.Endpoint != "1.2.3.4:51820" {
			t.Errorf("Endpoint = %q, want %q", req.Endpoint, "1.2.3.4:51820")
		}
		if req.NATType != "full_cone" {
			t.Errorf("NATType = %q, want %q", req.NATType, "full_cone")
		}
		if req.PortMapping != "preserved" {
			t.Errorf("PortMapping = %q, want %q", req.PortMapping, "preserved")
		}
		if !req.ReportedAt.Equal(reportedAt) {
			t.Errorf("ReportedAt = %v, want %v", req.ReportedAt, reportedAt)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(EndpointResponse{
			AcceptedAt: acceptedAt,
			StaleAfter: staleAfter,
		})
	})

	resp, err := client.ReportEndpoint(context.Background(), "n1", EndpointRequest{
		Endpoint:    "1.2.3.4:51820",
		NATType:     "full_cone",
		PortMapping: "preserved",
		ReportedAt:  reportedAt,
	})
	if err != nil {
		t.Fatalf("ReportEndpoint: %v", err)
	}
	if !resp.AcceptedAt.Equal(acceptedAt) {
		t.Errorf("AcceptedAt = %v, want %v", resp.AcceptedAt, acceptedAt)
	}
	if !resp.StaleAfter.Equal(staleAfter) {
		t.Errorf("StaleAfter = %v, want %v", resp.StaleAfter, staleAfter)
	}
}

// testHandshakeObservedAt is the observed_at of the contract's request example.
var testHandshakeObservedAt = time.Date(2026, 10, 21, 10, 15, 30, 0, time.UTC)

// testHandshakePeers builds n handshake entries with distinct, well-formed
// peer IDs, the shape a report the control plane accepts carries.
func testHandshakePeers(n int) []HandshakeReportPeer {
	peers := make([]HandshakeReportPeer, n)
	for i := range peers {
		peers[i] = HandshakeReportPeer{
			PeerNodeID:              fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-%012x", i+1),
			LastHandshakeAgeSeconds: int32(i),
			Endpoint:                "198.51.100.7:51820",
		}
	}
	return peers
}

// strictDecodeHandshakeReport decodes body the way the control plane's handler
// does, refusing an unknown field, and fails the test when it does not decode.
func strictDecodeHandshakeReport(t *testing.T, body []byte) HandshakeReportRequest {
	t.Helper()
	var req HandshakeReportRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		t.Fatalf("strict decode of the handshake report: %v (body: %s)", err, body)
	}
	return req
}

func TestReportHandshakes_Success(t *testing.T) {
	acceptedAt := testHandshakeObservedAt.Add(123 * time.Millisecond)

	var gotMethod, gotPath, gotContentType, gotContentEncoding, gotAuth string
	var gotBody []byte
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotContentType = r.Header.Get("Content-Type")
		gotContentEncoding = r.Header.Get("Content-Encoding")
		gotAuth = r.Header.Get("Authorization")
		var err error
		if gotBody, err = io.ReadAll(r.Body); err != nil {
			t.Errorf("read request: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(HandshakeReportResponse{
			AcceptedAt: acceptedAt,
			Recorded:   1,
			Ignored:    1,
		})
	})

	peers := []HandshakeReportPeer{
		{PeerNodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a2", LastHandshakeAgeSeconds: 42, Endpoint: "198.51.100.7:51820"},
		{PeerNodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3", LastHandshakeAgeSeconds: 117, Endpoint: "[2001:db8::7]:51820"},
	}
	resp, err := client.ReportHandshakes(context.Background(), "n1", HandshakeReportRequest{
		ObservedAt: testHandshakeObservedAt,
		Peers:      peers,
	})
	if err != nil {
		t.Fatalf("ReportHandshakes: %v", err)
	}

	if gotMethod != http.MethodPost {
		t.Errorf("method = %s, want POST", gotMethod)
	}
	if gotPath != "/v1/nodes/n1/handshakes" {
		t.Errorf("path = %s, want /v1/nodes/n1/handshakes", gotPath)
	}
	if gotContentType != "application/json" {
		t.Errorf("Content-Type = %q, want %q", gotContentType, "application/json")
	}
	// The operation documents no request encoding, so its handler would read a
	// gzip header as JSON and refuse the report.
	if gotContentEncoding != "" {
		t.Errorf("Content-Encoding = %q, want none", gotContentEncoding)
	}
	if gotAuth != "Bearer test-token" {
		t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer test-token")
	}

	got := strictDecodeHandshakeReport(t, gotBody)
	if !got.ObservedAt.Equal(testHandshakeObservedAt) {
		t.Errorf("observed_at = %v, want %v", got.ObservedAt, testHandshakeObservedAt)
	}
	if !reflect.DeepEqual(got.Peers, peers) {
		t.Errorf("peers = %+v, want %+v", got.Peers, peers)
	}

	if !resp.AcceptedAt.Equal(acceptedAt) {
		t.Errorf("AcceptedAt = %v, want %v", resp.AcceptedAt, acceptedAt)
	}
	if resp.Recorded != 1 {
		t.Errorf("Recorded = %d, want 1", resp.Recorded)
	}
	if resp.Ignored != 1 {
		t.Errorf("Ignored = %d, want 1", resp.Ignored)
	}
}

// A report with no handshake yet is valid and records nothing, but the contract
// answers a null peers with 400 malformed_handshake_report. A nil slice, which
// is what an unfilled report naturally holds, must therefore reach the wire as
// an empty array.
func TestReportHandshakes_PeersNeverNull(t *testing.T) {
	tests := []struct {
		name  string
		peers []HandshakeReportPeer
	}{
		{"nil", nil},
		{"empty", []HandshakeReportPeer{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var body []byte
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				var err error
				if body, err = io.ReadAll(r.Body); err != nil {
					t.Errorf("read request: %v", err)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"accepted_at":"2026-10-21T10:15:30Z","recorded":0,"ignored":0}`)
			})

			if _, err := client.ReportHandshakes(context.Background(), "n1", HandshakeReportRequest{
				ObservedAt: testHandshakeObservedAt,
				Peers:      tt.peers,
			}); err != nil {
				t.Fatalf("ReportHandshakes: %v", err)
			}

			const want = `{"observed_at":"2026-10-21T10:15:30Z","peers":[]}`
			if got := strings.TrimSpace(string(body)); got != want {
				t.Errorf("request body =\n  %s\nwant\n  %s", got, want)
			}
		})
	}
}

func TestReportHandshakes_PeerCeiling(t *testing.T) {
	t.Run("over the ceiling is refused unsent", func(t *testing.T) {
		client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			t.Errorf("an oversized handshake report reached the control plane: %s", r.URL.Path)
			w.WriteHeader(http.StatusOK)
		})

		resp, err := client.ReportHandshakes(context.Background(), "n1", HandshakeReportRequest{
			ObservedAt: testHandshakeObservedAt,
			Peers:      testHandshakePeers(MaxHandshakeReportPeers + 1),
		})
		if !errors.Is(err, ErrHandshakeReportTooMany) {
			t.Fatalf("error = %v, want %v", err, ErrHandshakeReportTooMany)
		}
		const wantMsg = "api: report handshakes: 4097 peers: handshake report exceeds 4096 peers"
		if err.Error() != wantMsg {
			t.Errorf("error = %q, want %q", err.Error(), wantMsg)
		}
		if resp != nil {
			t.Errorf("response = %+v, want nil", resp)
		}
	})

	t.Run("at the ceiling is sent", func(t *testing.T) {
		var gotContentEncoding string
		var gotBody []byte
		client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			gotContentEncoding = r.Header.Get("Content-Encoding")
			var err error
			if gotBody, err = io.ReadAll(r.Body); err != nil {
				t.Errorf("read request: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"accepted_at":"2026-10-21T10:15:30Z","recorded":0,"ignored":4096}`)
		})

		peers := testHandshakePeers(MaxHandshakeReportPeers)
		if _, err := client.ReportHandshakes(context.Background(), "n1", HandshakeReportRequest{
			ObservedAt: testHandshakeObservedAt,
			Peers:      peers,
		}); err != nil {
			t.Fatalf("ReportHandshakes: %v", err)
		}

		// A full report is far above the gzip threshold, which is where a body
		// routed through the ingest path would start to be compressed.
		if gotContentEncoding != "" {
			t.Errorf("Content-Encoding = %q, want none", gotContentEncoding)
		}
		got := strictDecodeHandshakeReport(t, gotBody)
		if len(got.Peers) != MaxHandshakeReportPeers {
			t.Fatalf("request carried %d peers, want %d", len(got.Peers), MaxHandshakeReportPeers)
		}
		if !reflect.DeepEqual(got.Peers, peers) {
			t.Error("request peers differ from the ones passed")
		}
	})
}

func TestReportHandshakes_ClockSkewProblem(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"type":"https://plexsphere.com/errors/handshake-clock-skew","title":"Bad Request","status":400,"detail":"observed_at drifts more than 60 seconds from server time.","code":"handshake_clock_skew"}`)
	})

	resp, err := client.ReportHandshakes(context.Background(), "n1", HandshakeReportRequest{
		ObservedAt: testHandshakeObservedAt,
	})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if resp != nil {
		t.Errorf("response = %+v, want nil", resp)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("errors.As failed to extract *APIError: %v", err)
	}
	if apiErr.StatusCode != http.StatusBadRequest {
		t.Errorf("StatusCode = %d, want 400", apiErr.StatusCode)
	}
	if apiErr.Code != "handshake_clock_skew" {
		t.Errorf("Code = %q, want %q", apiErr.Code, "handshake_clock_skew")
	}
}

// Both forms of "this control plane does not take handshake reports" must
// survive the client's error mapping in the shape the classifier reads: the
// plain-text 404 an older router writes, and the provisioning problem document.
func TestReportHandshakes_NotServed(t *testing.T) {
	tests := []struct {
		name        string
		status      int
		contentType string
		body        string
	}{
		{"404 from a control plane without the route", http.StatusNotFound,
			"text/plain; charset=utf-8", "404 page not found\n"},
		{"501 handshakes_not_provisioned", http.StatusNotImplemented,
			"application/problem+json", `{"title":"Not Implemented","status":501,"detail":"not provisioned in this build.","code":"handshakes_not_provisioned"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tt.contentType)
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			})

			_, err := client.ReportHandshakes(context.Background(), "n1", HandshakeReportRequest{
				ObservedAt: testHandshakeObservedAt,
			})
			if !IsHandshakeReportNotServed(err) {
				t.Errorf("IsHandshakeReportNotServed(%v) = false, want true", err)
			}
		})
	}
}

// A gateway that answers 200 with no body has not handed back a receipt, and
// the caller must not read the zero value as "recorded nothing".
func TestReportHandshakes_EmptyBody(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
	})

	resp, err := client.ReportHandshakes(context.Background(), "n1", HandshakeReportRequest{
		ObservedAt: testHandshakeObservedAt,
	})
	if err == nil || !strings.HasPrefix(err.Error(), "api: decode response:") {
		t.Fatalf("error = %v, want one starting %q", err, "api: decode response:")
	}
	if resp != nil {
		t.Errorf("response = %+v, want nil", resp)
	}
}

// testCandidatesReportedAt is the reported_at of the contract's request example.
var testCandidatesReportedAt = time.Date(2026, 10, 21, 10, 15, 30, 0, time.UTC)

// testCandidates builds n distinct, well-formed endpoint candidates.
func testCandidates(n int) []string {
	candidates := make([]string, n)
	for i := range candidates {
		candidates[i] = fmt.Sprintf("10.0.0.%d:51820", i+1)
	}
	return candidates
}

// strictDecodeEndpointCandidates decodes body the way the control plane's
// handler does, refusing an unknown field, and fails the test when it does not
// decode.
func strictDecodeEndpointCandidates(t *testing.T, body []byte) EndpointCandidatesRequest {
	t.Helper()
	var req EndpointCandidatesRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		t.Fatalf("strict decode of the endpoint candidate report: %v (body: %s)", err, body)
	}
	return req
}

func TestReportEndpointCandidates_Success(t *testing.T) {
	acceptedAt := testCandidatesReportedAt.Add(123 * time.Millisecond)
	staleAfter := acceptedAt.Add(5 * time.Minute)

	var gotMethod, gotPath, gotAuth string
	var gotBody []byte
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		var err error
		if gotBody, err = io.ReadAll(r.Body); err != nil {
			t.Errorf("read request: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(EndpointCandidatesResponse{
			AcceptedAt: acceptedAt,
			StaleAfter: staleAfter,
		})
	})

	candidates := []string{"10.0.0.5:51820", "[fd00:10::5]:51820"}
	resp, err := client.ReportEndpointCandidates(context.Background(), "n1", EndpointCandidatesRequest{
		Candidates: candidates,
		ReportedAt: testCandidatesReportedAt,
	})
	if err != nil {
		t.Fatalf("ReportEndpointCandidates: %v", err)
	}

	if gotMethod != http.MethodPut {
		t.Errorf("method = %s, want PUT", gotMethod)
	}
	if gotPath != "/v1/nodes/n1/endpoint-candidates" {
		t.Errorf("path = %s, want /v1/nodes/n1/endpoint-candidates", gotPath)
	}
	if gotAuth != "Bearer test-token" {
		t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer test-token")
	}

	got := strictDecodeEndpointCandidates(t, gotBody)
	if !got.ReportedAt.Equal(testCandidatesReportedAt) {
		t.Errorf("reported_at = %v, want %v", got.ReportedAt, testCandidatesReportedAt)
	}
	if !slices.Equal(got.Candidates, candidates) {
		t.Errorf("candidates = %v, want %v", got.Candidates, candidates)
	}

	if !resp.AcceptedAt.Equal(acceptedAt) {
		t.Errorf("AcceptedAt = %v, want %v", resp.AcceptedAt, acceptedAt)
	}
	if !resp.StaleAfter.Equal(staleAfter) {
		t.Errorf("StaleAfter = %v, want %v", resp.StaleAfter, staleAfter)
	}
}

// An empty report withdraws every earlier candidate, but the contract answers
// a null candidates with 400 malformed_endpoint_candidates. A nil slice, which
// is what a node without an eligible address naturally holds, must therefore
// reach the wire as an empty array, without touching the caller's request.
func TestReportEndpointCandidates_CandidatesNeverNull(t *testing.T) {
	tests := []struct {
		name       string
		candidates []string
	}{
		{"nil", nil},
		{"empty", []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var body []byte
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				var err error
				if body, err = io.ReadAll(r.Body); err != nil {
					t.Errorf("read request: %v", err)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"accepted_at":"2026-10-21T10:15:30Z","stale_after":"2026-10-21T10:20:30Z"}`)
			})

			req := EndpointCandidatesRequest{Candidates: tt.candidates, ReportedAt: testCandidatesReportedAt}
			if _, err := client.ReportEndpointCandidates(context.Background(), "n1", req); err != nil {
				t.Fatalf("ReportEndpointCandidates: %v", err)
			}

			const want = `{"candidates":[],"reported_at":"2026-10-21T10:15:30Z"}`
			if got := strings.TrimSpace(string(body)); got != want {
				t.Errorf("request body =\n  %s\nwant\n  %s", got, want)
			}
			if (req.Candidates == nil) != (tt.candidates == nil) || len(req.Candidates) != 0 {
				t.Errorf("caller's Candidates = %#v after the call, want %#v", req.Candidates, tt.candidates)
			}
		})
	}
}

func TestReportEndpointCandidates_Ceiling(t *testing.T) {
	t.Run("over the ceiling is refused unsent", func(t *testing.T) {
		client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			t.Errorf("an oversized candidate report reached the control plane: %s", r.URL.Path)
			w.WriteHeader(http.StatusOK)
		})

		resp, err := client.ReportEndpointCandidates(context.Background(), "n1", EndpointCandidatesRequest{
			Candidates: testCandidates(MaxEndpointCandidates + 1),
			ReportedAt: testCandidatesReportedAt,
		})
		if !errors.Is(err, ErrEndpointCandidatesTooMany) {
			t.Fatalf("error = %v, want %v", err, ErrEndpointCandidatesTooMany)
		}
		const wantMsg = "api: report endpoint candidates: 9 candidates: endpoint candidate report exceeds 8 candidates"
		if err.Error() != wantMsg {
			t.Errorf("error = %q, want %q", err.Error(), wantMsg)
		}
		if resp != nil {
			t.Errorf("response = %+v, want nil", resp)
		}
	})

	t.Run("at the ceiling is sent", func(t *testing.T) {
		var gotBody []byte
		client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			var err error
			if gotBody, err = io.ReadAll(r.Body); err != nil {
				t.Errorf("read request: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"accepted_at":"2026-10-21T10:15:30Z","stale_after":"2026-10-21T10:20:30Z"}`)
		})

		candidates := testCandidates(MaxEndpointCandidates)
		if _, err := client.ReportEndpointCandidates(context.Background(), "n1", EndpointCandidatesRequest{
			Candidates: candidates,
			ReportedAt: testCandidatesReportedAt,
		}); err != nil {
			t.Fatalf("ReportEndpointCandidates: %v", err)
		}
		if got := strictDecodeEndpointCandidates(t, gotBody); !slices.Equal(got.Candidates, candidates) {
			t.Errorf("request candidates = %v, want %v", got.Candidates, candidates)
		}
	})
}

// A gateway that answers 200 with no body has not handed back a receipt, and
// the caller must not read the zero stale_after as "no deadline".
func TestReportEndpointCandidates_EmptyBody(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
	})

	resp, err := client.ReportEndpointCandidates(context.Background(), "n1", EndpointCandidatesRequest{
		ReportedAt: testCandidatesReportedAt,
	})
	if err == nil || !strings.HasPrefix(err.Error(), "api: decode response:") {
		t.Fatalf("error = %v, want one starting %q", err, "api: decode response:")
	}
	if resp != nil {
		t.Errorf("response = %+v, want nil", resp)
	}
}

func TestReportEndpointCandidates_UnparseableProblem(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"title":"Bad Request","status":400,"detail":"candidates[1] is not a host:port pair with a non-zero port, a routable address and no zone.","code":"endpoint_candidate_unparseable"}`)
	})

	resp, err := client.ReportEndpointCandidates(context.Background(), "n1", EndpointCandidatesRequest{
		Candidates: []string{"10.0.0.5:51820", "10.0.0.6:0"},
		ReportedAt: testCandidatesReportedAt,
	})
	if resp != nil {
		t.Errorf("response = %+v, want nil", resp)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("errors.As failed to extract *APIError: %v", err)
	}
	if apiErr.StatusCode != http.StatusBadRequest {
		t.Errorf("StatusCode = %d, want 400", apiErr.StatusCode)
	}
	if apiErr.Code != "endpoint_candidate_unparseable" {
		t.Errorf("Code = %q, want %q", apiErr.Code, "endpoint_candidate_unparseable")
	}
}

func TestReportEndpointCandidates_PathParametersEscaped(t *testing.T) {
	// Verify the nodeID is escaped, so it cannot climb out of its segment.
	var gotPath string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawPath
		if gotPath == "" {
			gotPath = r.URL.Path
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"accepted_at":"2026-10-21T10:15:30Z","stale_after":"2026-10-21T10:20:30Z"}`))
	})

	_, err := client.ReportEndpointCandidates(context.Background(), "../../../etc/passwd", EndpointCandidatesRequest{
		ReportedAt: testCandidatesReportedAt,
	})
	if err != nil {
		t.Fatalf("ReportEndpointCandidates: %v", err)
	}

	const want = "/v1/nodes/..%2F..%2F..%2Fetc%2Fpasswd/endpoint-candidates"
	if gotPath != want {
		t.Errorf("path = %s, want %s", gotPath, want)
	}
}

// testRelayStatusAccepted is a 200 body of PUT /v1/nodes/{node_id}/relay-status.
const testRelayStatusAccepted = `{"accepted_at":"2026-10-30T10:15:30.123Z"}`

func TestReportRelayStatus_Success(t *testing.T) {
	var gotMethod, gotPath, gotContentType, gotAuth string
	var gotBody []byte
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotContentType = r.Header.Get("Content-Type")
		gotAuth = r.Header.Get("Authorization")
		var err error
		if gotBody, err = io.ReadAll(r.Body); err != nil {
			t.Errorf("read request: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, testRelayStatusAccepted)
	})

	boundSeconds := int64(30)
	resp, err := client.ReportRelayStatus(context.Background(), "node-1", RelayStatusRequest{
		State:        RelayStateRunning,
		ListenPort:   51821,
		BoundSeconds: &boundSeconds,
	})
	if err != nil {
		t.Fatalf("ReportRelayStatus: %v", err)
	}

	if gotMethod != http.MethodPut {
		t.Errorf("method = %s, want PUT", gotMethod)
	}
	if gotPath != "/v1/nodes/node-1/relay-status" {
		t.Errorf("path = %s, want /v1/nodes/node-1/relay-status", gotPath)
	}
	if gotContentType != "application/json" {
		t.Errorf("Content-Type = %q, want %q", gotContentType, "application/json")
	}
	if gotAuth != "Bearer test-token" {
		t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer test-token")
	}

	const wantBody = `{"state":"running","listen_port":51821,"bound_seconds":30}`
	if got := strings.TrimSpace(string(gotBody)); got != wantBody {
		t.Errorf("request body =\n  %s\nwant\n  %s", got, wantBody)
	}

	wantAcceptedAt := time.Date(2026, 10, 30, 10, 15, 30, 123_000_000, time.UTC)
	if !resp.AcceptedAt.Equal(wantAcceptedAt) {
		t.Errorf("AcceptedAt = %v, want %v", resp.AcceptedAt, wantAcceptedAt)
	}
}

// A socket bound less than a second ago has been bound for 0 seconds. The
// contract requires bound_seconds for running, so the 0 must reach the wire
// rather than be dropped as a zero value and refused as missing.
func TestReportRelayStatus_ZeroBoundSeconds(t *testing.T) {
	var body []byte
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		var err error
		if body, err = io.ReadAll(r.Body); err != nil {
			t.Errorf("read request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, testRelayStatusAccepted)
	})

	boundSeconds := int64(0)
	if _, err := client.ReportRelayStatus(context.Background(), "node-1", RelayStatusRequest{
		State:        RelayStateRunning,
		ListenPort:   51821,
		BoundSeconds: &boundSeconds,
	}); err != nil {
		t.Fatalf("ReportRelayStatus: %v", err)
	}

	const want = `{"state":"running","listen_port":51821,"bound_seconds":0}`
	if got := strings.TrimSpace(string(body)); got != want {
		t.Errorf("request body =\n  %s\nwant\n  %s", got, want)
	}
}

// The contract refuses a member a state forbids with 400 invalid_relay_status,
// so a state that leaves ListenPort 0 and BoundSeconds nil must send neither.
func TestReportRelayStatus_MembersPerState(t *testing.T) {
	tests := []struct {
		name string
		req  RelayStatusRequest
		want string
	}{
		{"stopped", RelayStatusRequest{State: RelayStateStopped}, `{"state":"stopped"}`},
		{"not_consented", RelayStatusRequest{State: RelayStateNotConsented}, `{"state":"not_consented"}`},
		{"bind_failed", RelayStatusRequest{State: RelayStateBindFailed, ListenPort: 51821}, `{"state":"bind_failed","listen_port":51821}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var body []byte
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				var err error
				if body, err = io.ReadAll(r.Body); err != nil {
					t.Errorf("read request: %v", err)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, testRelayStatusAccepted)
			})

			if _, err := client.ReportRelayStatus(context.Background(), "node-1", tt.req); err != nil {
				t.Fatalf("ReportRelayStatus: %v", err)
			}
			if got := strings.TrimSpace(string(body)); got != tt.want {
				t.Errorf("request body =\n  %s\nwant\n  %s", got, tt.want)
			}
		})
	}
}

// A refusal must survive the client's error mapping in the shape the reporter
// reads: the problem code of a 400, and the bare 404 an older router writes
// with no body, which IsRelayStatusNotServed takes for a missing surface.
func TestReportRelayStatus_ErrorAnswers(t *testing.T) {
	tests := []struct {
		name          string
		status        int
		contentType   string
		body          string
		wantCode      string
		wantNotServed bool
	}{
		{"400 invalid_relay_status", http.StatusBadRequest,
			"application/problem+json", `{"title":"Bad Request","status":400,"detail":"bound_seconds is required when state is running.","code":"invalid_relay_status"}`,
			"invalid_relay_status", false},
		{"404 with an empty body", http.StatusNotFound,
			"", "",
			"", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if tt.contentType != "" {
					w.Header().Set("Content-Type", tt.contentType)
				}
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			})

			resp, err := client.ReportRelayStatus(context.Background(), "node-1", RelayStatusRequest{State: RelayStateRunning, ListenPort: 51821})
			if resp != nil {
				t.Errorf("response = %+v, want nil", resp)
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("errors.As failed to extract *APIError: %v", err)
			}
			if apiErr.StatusCode != tt.status {
				t.Errorf("StatusCode = %d, want %d", apiErr.StatusCode, tt.status)
			}
			if apiErr.Code != tt.wantCode {
				t.Errorf("Code = %q, want %q", apiErr.Code, tt.wantCode)
			}
			if got := IsRelayStatusNotServed(err); got != tt.wantNotServed {
				t.Errorf("IsRelayStatusNotServed(%v) = %v, want %v", err, got, tt.wantNotServed)
			}
		})
	}
}

// The reporter's context ends at shutdown, possibly while a report waits on
// a slow control plane. The call must end with it and say why.
func TestReportRelayStatus_ContextCanceled(t *testing.T) {
	entered := make(chan struct{})
	var once sync.Once
	client, _ := newEndpointTestClient(t, func(_ http.ResponseWriter, r *http.Request) {
		// The server watches the connection for the client hanging up only
		// once the request body is read, so the handler reads it before it
		// waits. Otherwise its context would never end and the server's
		// Close would wait on it forever.
		_, _ = io.Copy(io.Discard, r.Body)
		once.Do(func() { close(entered) })
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(backstopContext(t))
	defer cancel()
	go func() {
		select {
		case <-entered:
			cancel()
		case <-ctx.Done():
		}
	}()

	resp, err := client.ReportRelayStatus(ctx, "node-1", RelayStatusRequest{State: RelayStateStopped})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want %v", err, context.Canceled)
	}
	if resp != nil {
		t.Errorf("response = %+v, want nil", resp)
	}
}

func TestReportRelayStatus_PathParametersEscaped(t *testing.T) {
	// Verify the nodeID is escaped, so it cannot climb out of its segment.
	var gotPath string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawPath
		if gotPath == "" {
			gotPath = r.URL.Path
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, testRelayStatusAccepted)
	})

	_, err := client.ReportRelayStatus(context.Background(), "../../../etc/passwd", RelayStatusRequest{State: RelayStateStopped})
	if err != nil {
		t.Fatalf("ReportRelayStatus: %v", err)
	}

	const want = "/v1/nodes/..%2F..%2F..%2Fetc%2Fpasswd/relay-status"
	if gotPath != want {
		t.Errorf("path = %s, want %s", gotPath, want)
	}
}

// testUplinkStatusAccepted is a 200 body of PUT /v1/nodes/{node_id}/uplink-status.
const testUplinkStatusAccepted = `{"accepted_at":"2026-12-05T10:15:30.123Z"}`

// ReportUplinkStatus sends each of the four shapes the contract admits as
// built, with bound_seconds 0 kept for a listener bound less than a second
// ago, and returns the receipt.
func TestReportUplinkStatus_Shapes(t *testing.T) {
	zero := int64(0)
	fingerprint := strings.Repeat("A", 43) + "="
	tests := []struct {
		name string
		req  UplinkStatusRequest
		want string
	}{
		{
			name: "running bound 0 s ago",
			req: UplinkStatusRequest{
				State: UplinkStateRunning, ListenPort: 8443, BoundSeconds: &zero,
				Fingerprint: fingerprint, Addresses: []string{"192.0.2.10"},
			},
			want: `{"state":"running","listen_port":8443,"bound_seconds":0,"fingerprint":"` + fingerprint + `","addresses":["192.0.2.10"]}`,
		},
		{name: "stopped", req: UplinkStatusRequest{State: UplinkStateStopped}, want: `{"state":"stopped"}`},
		{name: "not_consented", req: UplinkStatusRequest{State: UplinkStateNotConsented}, want: `{"state":"not_consented"}`},
		{name: "bind_failed", req: UplinkStatusRequest{State: UplinkStateBindFailed, ListenPort: 8443}, want: `{"state":"bind_failed","listen_port":8443}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotMethod, gotPath string
			var gotBody []byte
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				gotMethod = r.Method
				gotPath = r.URL.RawPath
				if gotPath == "" {
					gotPath = r.URL.Path
				}
				var err error
				if gotBody, err = io.ReadAll(r.Body); err != nil {
					t.Errorf("read request: %v", err)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, testUplinkStatusAccepted)
			})

			resp, err := client.ReportUplinkStatus(context.Background(), "node/1", tt.req)
			if err != nil {
				t.Fatalf("ReportUplinkStatus: %v", err)
			}
			if gotMethod != http.MethodPut {
				t.Errorf("method = %s, want PUT", gotMethod)
			}
			if want := "/v1/nodes/node%2F1/uplink-status"; gotPath != want {
				t.Errorf("path = %s, want %s", gotPath, want)
			}
			if got := strings.TrimSpace(string(gotBody)); got != tt.want {
				t.Errorf("request body =\n  %s\nwant\n  %s", got, tt.want)
			}
			wantAcceptedAt := time.Date(2026, 12, 5, 10, 15, 30, 123_000_000, time.UTC)
			if !resp.AcceptedAt.Equal(wantAcceptedAt) {
				t.Errorf("AcceptedAt = %v, want %v", resp.AcceptedAt, wantAcceptedAt)
			}
		})
	}
}

// testAgentSettingsStatusAccepted is a 200 body of PUT
// /v1/nodes/{node_id}/agent-settings-status.
const testAgentSettingsStatusAccepted = `{"accepted_at":"2026-12-12T10:15:30.123Z"}`

// ReportAgentSettingsStatus sends a PUT with the report as passed: an empty
// or nil Settings as [], a nil Revision without the member, and each entry
// with its value and detail only where they are set.
func TestReportAgentSettingsStatus_Shapes(t *testing.T) {
	revision := strings.Repeat("3f1c", 16)
	warn := "warn"
	tests := []struct {
		name string
		req  AgentSettingsStatusRequest
		want string
	}{
		{
			name: "nil settings and no revision",
			req:  AgentSettingsStatusRequest{Accepts: true},
			want: `{"accepts":true,"settings":[]}`,
		},
		{
			name: "empty settings",
			req:  AgentSettingsStatusRequest{Revision: &revision, Settings: []AgentSettingReportEntry{}},
			want: `{"revision":"` + revision + `","accepts":false,"settings":[]}`,
		},
		{
			name: "entries",
			req: AgentSettingsStatusRequest{Revision: &revision, Accepts: true, Settings: []AgentSettingReportEntry{
				{Key: "log_level", Source: "control_plane", State: "applied", Value: &warn},
				{Key: "proxy", Source: "local", State: "rolled_back", Detail: "no state pull succeeded within 2m0s"},
			}},
			want: `{"revision":"` + revision + `","accepts":true,"settings":[` +
				`{"key":"log_level","source":"control_plane","state":"applied","value":"warn"},` +
				`{"key":"proxy","source":"local","state":"rolled_back","detail":"no state pull succeeded within 2m0s"}]}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotMethod, gotPath string
			var gotBody []byte
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				gotMethod = r.Method
				gotPath = r.URL.RawPath
				if gotPath == "" {
					gotPath = r.URL.Path
				}
				var err error
				if gotBody, err = io.ReadAll(r.Body); err != nil {
					t.Errorf("read request: %v", err)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, testAgentSettingsStatusAccepted)
			})

			resp, err := client.ReportAgentSettingsStatus(context.Background(), "node/1", tt.req)
			if err != nil {
				t.Fatalf("ReportAgentSettingsStatus: %v", err)
			}
			if gotMethod != http.MethodPut {
				t.Errorf("method = %s, want PUT", gotMethod)
			}
			if want := "/v1/nodes/node%2F1/agent-settings-status"; gotPath != want {
				t.Errorf("path = %s, want %s", gotPath, want)
			}
			if got := strings.TrimSpace(string(gotBody)); got != tt.want {
				t.Errorf("request body =\n  %s\nwant\n  %s", got, tt.want)
			}
			wantAcceptedAt := time.Date(2026, 12, 12, 10, 15, 30, 123_000_000, time.UTC)
			if !resp.AcceptedAt.Equal(wantAcceptedAt) {
				t.Errorf("AcceptedAt = %v, want %v", resp.AcceptedAt, wantAcceptedAt)
			}
		})
	}
}

// ReportAgentSettingsStatus returns the *APIError of a refusal, so the
// reporter can tell a 400 from a control plane that does not serve it.
func TestReportAgentSettingsStatus_Refusal(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"status":400,"code":"invalid_agent_settings_status","detail":"settings[0].source"}`)
	})
	resp, err := client.ReportAgentSettingsStatus(context.Background(), "n1", AgentSettingsStatusRequest{Accepts: true})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest || apiErr.Code != "invalid_agent_settings_status" {
		t.Fatalf("err = %v, want the *APIError 400 invalid_agent_settings_status", err)
	}
	if resp != nil {
		t.Error("a response was returned alongside the error")
	}
}

// testIngressStatusAccepted is a 200 body of PUT /v1/nodes/{node_id}/ingress-status.
const testIngressStatusAccepted = `{"accepted_at":"2026-11-16T10:15:30.123Z"}`

func TestReportIngressStatus_Success(t *testing.T) {
	age := int64(12)
	tests := []struct {
		name     string
		req      IngressStatusRequest
		wantBody string
	}{
		{name: IngressStateOptedOut, req: IngressStatusRequest{State: IngressStateOptedOut}, wantBody: `{"state":"opted_out"}`},
		{name: IngressStateEnabled, req: IngressStatusRequest{State: IngressStateEnabled}, wantBody: `{"state":"enabled"}`},
		{
			name: "enabled with rules",
			req: IngressStatusRequest{State: IngressStateEnabled, Rules: []IngressStatusRule{
				{
					ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1", Listener: IngressListenerListening, Certificate: IngressCertificateReady,
					Dial: IngressDialFailed, DialReason: "policy_denied", DialAgeSeconds: &age,
				},
				{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f4", Listener: IngressListenerNotListening, ListenerReason: "listen_failed"},
			}},
			wantBody: `{"state":"enabled","rules":[` +
				`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1","listener":"listening","certificate":"ready","dial":"failed","dial_reason":"policy_denied","dial_age_seconds":12},` +
				`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f4","listener":"not_listening","listener_reason":"listen_failed"}]}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotMethod, gotPath, gotContentType, gotAuth string
			var gotBody []byte
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				gotMethod = r.Method
				gotPath = r.URL.Path
				gotContentType = r.Header.Get("Content-Type")
				gotAuth = r.Header.Get("Authorization")
				var err error
				if gotBody, err = io.ReadAll(r.Body); err != nil {
					t.Errorf("read request: %v", err)
				}

				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, testIngressStatusAccepted)
			})

			resp, err := client.ReportIngressStatus(context.Background(), "node-1", tt.req)
			if err != nil {
				t.Fatalf("ReportIngressStatus: %v", err)
			}

			if gotMethod != http.MethodPut {
				t.Errorf("method = %s, want PUT", gotMethod)
			}
			if gotPath != "/v1/nodes/node-1/ingress-status" {
				t.Errorf("path = %s, want /v1/nodes/node-1/ingress-status", gotPath)
			}
			if gotContentType != "application/json" {
				t.Errorf("Content-Type = %q, want %q", gotContentType, "application/json")
			}
			if gotAuth != "Bearer test-token" {
				t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer test-token")
			}

			if got := strings.TrimSpace(string(gotBody)); got != tt.wantBody {
				t.Errorf("request body =\n  %s\nwant\n  %s", got, tt.wantBody)
			}

			wantAcceptedAt := time.Date(2026, 11, 16, 10, 15, 30, 123_000_000, time.UTC)
			if !resp.AcceptedAt.Equal(wantAcceptedAt) {
				t.Errorf("AcceptedAt = %v, want %v", resp.AcceptedAt, wantAcceptedAt)
			}
		})
	}
}

// A refusal must survive the client's error mapping in the shape the reporter
// reads: the problem code of a 400, and the bare 404 an older router writes
// with no body, which IsIngressStatusNotServed takes for a missing surface.
func TestReportIngressStatus_ErrorAnswers(t *testing.T) {
	tests := []struct {
		name          string
		status        int
		contentType   string
		body          string
		wantCode      string
		wantNotServed bool
	}{
		{"400 malformed_ingress_status", http.StatusBadRequest,
			"application/problem+json", `{"title":"Bad Request","status":400,"detail":"state is not one of enabled and opted_out","code":"malformed_ingress_status"}`,
			"malformed_ingress_status", false},
		{"404 with an empty body", http.StatusNotFound,
			"", "",
			"", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if tt.contentType != "" {
					w.Header().Set("Content-Type", tt.contentType)
				}
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			})

			resp, err := client.ReportIngressStatus(context.Background(), "node-1", IngressStatusRequest{State: IngressStateEnabled})
			if resp != nil {
				t.Errorf("response = %+v, want nil", resp)
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("errors.As failed to extract *APIError: %v", err)
			}
			if apiErr.StatusCode != tt.status {
				t.Errorf("StatusCode = %d, want %d", apiErr.StatusCode, tt.status)
			}
			if apiErr.Code != tt.wantCode {
				t.Errorf("Code = %q, want %q", apiErr.Code, tt.wantCode)
			}
			if got := IsIngressStatusNotServed(err); got != tt.wantNotServed {
				t.Errorf("IsIngressStatusNotServed(%v) = %v, want %v", err, got, tt.wantNotServed)
			}
		})
	}
}

// The reporter's context ends at shutdown, possibly while a report waits on
// a slow control plane. The call must end with it and say why.
func TestReportIngressStatus_ContextCanceled(t *testing.T) {
	entered := make(chan struct{})
	var once sync.Once
	client, _ := newEndpointTestClient(t, func(_ http.ResponseWriter, r *http.Request) {
		// The server watches the connection for the client hanging up only
		// once the request body is read, so the handler reads it before it
		// waits, as in TestReportRelayStatus_ContextCanceled.
		_, _ = io.Copy(io.Discard, r.Body)
		once.Do(func() { close(entered) })
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(backstopContext(t))
	defer cancel()
	go func() {
		select {
		case <-entered:
			cancel()
		case <-ctx.Done():
		}
	}()

	resp, err := client.ReportIngressStatus(ctx, "node-1", IngressStatusRequest{State: IngressStateOptedOut})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want %v", err, context.Canceled)
	}
	if resp != nil {
		t.Errorf("response = %+v, want nil", resp)
	}
}

func TestReportIngressStatus_PathParametersEscaped(t *testing.T) {
	// Verify the nodeID is escaped, so it cannot climb out of its segment.
	var gotPath string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawPath
		if gotPath == "" {
			gotPath = r.URL.Path
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, testIngressStatusAccepted)
	})

	_, err := client.ReportIngressStatus(context.Background(), "../../../etc/passwd", IngressStatusRequest{State: IngressStateEnabled})
	if err != nil {
		t.Fatalf("ReportIngressStatus: %v", err)
	}

	const want = "/v1/nodes/..%2F..%2F..%2Fetc%2Fpasswd/ingress-status"
	if gotPath != want {
		t.Errorf("path = %s, want %s", gotPath, want)
	}
}

// testDesktopStatusAccepted is a 200 body of PUT /v1/nodes/{node_id}/desktop-status.
const testDesktopStatusAccepted = `{"accepted_at":"2026-12-17T10:15:30.123Z"}`

// The two reports are the only ones plexd sends: the example of the contract's
// "Desktop status" (plexsphere/plexsphere@47ea9214), and an opted-out report,
// which lists no mode and leaves modes out.
func TestReportDesktopStatus_Success(t *testing.T) {
	tests := []struct {
		name     string
		req      DesktopStatusRequest
		wantBody string
	}{
		{
			name:     DesktopStateEnabled,
			req:      DesktopStatusRequest{State: DesktopStateEnabled, Modes: []string{DesktopModeCurrentScreen}},
			wantBody: `{"state":"enabled","modes":["current_screen"]}`,
		},
		{
			name:     DesktopStateOptedOut,
			req:      DesktopStatusRequest{State: DesktopStateOptedOut},
			wantBody: `{"state":"opted_out"}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotMethod, gotPath, gotContentType, gotAuth string
			var gotBody []byte
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				gotMethod = r.Method
				gotPath = r.URL.Path
				gotContentType = r.Header.Get("Content-Type")
				gotAuth = r.Header.Get("Authorization")
				var err error
				if gotBody, err = io.ReadAll(r.Body); err != nil {
					t.Errorf("read request: %v", err)
				}

				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, testDesktopStatusAccepted)
			})

			resp, err := client.ReportDesktopStatus(context.Background(), "node-1", tt.req)
			if err != nil {
				t.Fatalf("ReportDesktopStatus: %v", err)
			}

			if gotMethod != http.MethodPut {
				t.Errorf("method = %s, want PUT", gotMethod)
			}
			if gotPath != "/v1/nodes/node-1/desktop-status" {
				t.Errorf("path = %s, want /v1/nodes/node-1/desktop-status", gotPath)
			}
			if gotContentType != "application/json" {
				t.Errorf("Content-Type = %q, want %q", gotContentType, "application/json")
			}
			if gotAuth != "Bearer test-token" {
				t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer test-token")
			}

			if got := strings.TrimSpace(string(gotBody)); got != tt.wantBody {
				t.Errorf("request body = %s, want %s", got, tt.wantBody)
			}

			wantAcceptedAt := time.Date(2026, 12, 17, 10, 15, 30, 123_000_000, time.UTC)
			if !resp.AcceptedAt.Equal(wantAcceptedAt) {
				t.Errorf("AcceptedAt = %v, want %v", resp.AcceptedAt, wantAcceptedAt)
			}
		})
	}
}

// The error answers of the contract's table. The reporter reads three things
// off each: the status and the problem code, whether it is a 5xx, after which
// it resends the report, and whether the control plane has no such route.
func TestReportDesktopStatus_ErrorAnswers(t *testing.T) {
	const problem = "application/problem+json"
	tests := []struct {
		name          string
		status        int
		contentType   string
		body          string
		wantCode      string
		wantServerErr bool
		wantNotServed bool
	}{
		{
			name:   "400 malformed_desktop_status_request",
			status: http.StatusBadRequest, contentType: problem,
			body:     `{"title":"Bad Request","status":400,"code":"malformed_desktop_status_request"}`,
			wantCode: "malformed_desktop_status_request",
		},
		{
			name:   "400 invalid_desktop_status",
			status: http.StatusBadRequest, contentType: problem,
			body:     `{"title":"Bad Request","status":400,"detail":"modes names a mode twice.","code":"invalid_desktop_status"}`,
			wantCode: "invalid_desktop_status",
		},
		{
			name:   "401 nsk_revoked",
			status: http.StatusUnauthorized, contentType: problem,
			body:     `{"title":"Unauthorized","status":401,"code":"nsk_revoked"}`,
			wantCode: "nsk_revoked",
		},
		{
			name:   "403 node_id_mismatch",
			status: http.StatusForbidden, contentType: problem,
			body:     `{"title":"Forbidden","status":403,"code":"node_id_mismatch"}`,
			wantCode: "node_id_mismatch",
		},
		{
			name:   "404 desktop_status_node_gone",
			status: http.StatusNotFound, contentType: problem,
			body:     `{"title":"Not Found","status":404,"code":"desktop_status_node_gone"}`,
			wantCode: "desktop_status_node_gone",
		},
		{
			name:          "404 with an empty body",
			status:        http.StatusNotFound,
			wantNotServed: true,
		},
		{
			name:   "413 desktop_status_body_too_large",
			status: http.StatusRequestEntityTooLarge, contentType: problem,
			body:     `{"title":"Payload Too Large","status":413,"code":"desktop_status_body_too_large"}`,
			wantCode: "desktop_status_body_too_large",
		},
		{
			name:   "500 internal",
			status: http.StatusInternalServerError, contentType: problem,
			body:          `{"title":"Internal Server Error","status":500,"code":"internal"}`,
			wantCode:      "internal",
			wantServerErr: true,
		},
		{
			name:   "501 desktop_status_not_provisioned",
			status: http.StatusNotImplemented, contentType: problem,
			body:          `{"title":"Not Implemented","status":501,"code":"desktop_status_not_provisioned"}`,
			wantCode:      "desktop_status_not_provisioned",
			wantServerErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				if tt.contentType != "" {
					w.Header().Set("Content-Type", tt.contentType)
				}
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			})

			resp, err := client.ReportDesktopStatus(context.Background(), "node-1", DesktopStatusRequest{State: DesktopStateOptedOut})
			if resp != nil {
				t.Errorf("response = %+v, want nil", resp)
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("errors.As failed to extract *APIError: %v", err)
			}
			if apiErr.StatusCode != tt.status {
				t.Errorf("StatusCode = %d, want %d", apiErr.StatusCode, tt.status)
			}
			if apiErr.Code != tt.wantCode {
				t.Errorf("Code = %q, want %q", apiErr.Code, tt.wantCode)
			}
			if got := errors.Is(err, ErrServer); got != tt.wantServerErr {
				t.Errorf("errors.Is(%v, ErrServer) = %v, want %v", err, got, tt.wantServerErr)
			}
			if got := IsDesktopStatusNotServed(err); got != tt.wantNotServed {
				t.Errorf("IsDesktopStatusNotServed(%v) = %v, want %v", err, got, tt.wantNotServed)
			}
		})
	}
}

// The reporter's context ends at shutdown, possibly while a report waits on a
// slow control plane. The call must end with it and say why.
func TestReportDesktopStatus_ContextCanceled(t *testing.T) {
	entered := make(chan struct{})
	var once sync.Once
	client, _ := newEndpointTestClient(t, func(_ http.ResponseWriter, r *http.Request) {
		// Read the body first, so the server notices the client hanging up;
		// see TestReportRelayStatus_ContextCanceled.
		_, _ = io.Copy(io.Discard, r.Body)
		once.Do(func() { close(entered) })
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(backstopContext(t))
	defer cancel()
	go func() {
		select {
		case <-entered:
			cancel()
		case <-ctx.Done():
		}
	}()

	resp, err := client.ReportDesktopStatus(ctx, "node-1", DesktopStatusRequest{State: DesktopStateOptedOut})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want %v", err, context.Canceled)
	}
	if resp != nil {
		t.Errorf("response = %+v, want nil", resp)
	}
}

func TestReportDesktopStatus_PathParametersEscaped(t *testing.T) {
	// Verify the nodeID is escaped, so it cannot climb out of its segment.
	var gotPath string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawPath
		if gotPath == "" {
			gotPath = r.URL.Path
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, testDesktopStatusAccepted)
	})

	_, err := client.ReportDesktopStatus(context.Background(), "../../../etc/passwd", DesktopStatusRequest{State: DesktopStateOptedOut})
	if err != nil {
		t.Fatalf("ReportDesktopStatus: %v", err)
	}

	const want = "/v1/nodes/..%2F..%2F..%2Fetc%2Fpasswd/desktop-status"
	if gotPath != want {
		t.Errorf("path = %s, want %s", gotPath, want)
	}
}

// testDesktopRelayStatusAccepted is a 200 body of
// PUT /v1/nodes/{node_id}/desktop-relay-status.
const testDesktopRelayStatusAccepted = `{"accepted_at":"2026-12-21T10:15:30.123Z"}`

// The first two reports are the examples of the contract's "Desktop relay
// status" (plexsphere/plexsphere@22ca4725e5); the others are the remaining
// shapes a bridge sends.
func TestReportDesktopRelayStatus_Success(t *testing.T) {
	tests := []struct {
		name     string
		req      DesktopRelayStatusRequest
		wantBody string
	}{
		{
			name:     "the contract's example over UDP",
			req:      DesktopRelayStatusRequest{State: DesktopRelayServing, UDPPort: 3478},
			wantBody: `{"state":"serving","udp_port":3478}`,
		},
		{
			name: "the contract's example with tls",
			req: DesktopRelayStatusRequest{State: DesktopRelayServing, UDPPort: 3478, TLS: &DesktopRelayStatusTLS{
				Host: "relay.example.com", Port: 443, State: DesktopRelayTLSServing,
			}},
			wantBody: `{"state":"serving","udp_port":3478,"tls":{"host":"relay.example.com","port":443,"state":"serving"}}`,
		},
		{
			name: "bind failed, certificate not ready",
			req: DesktopRelayStatusRequest{State: DesktopRelayBindFailed, UDPPort: 3478, TLS: &DesktopRelayStatusTLS{
				Host: "relay.example.com", Port: 443, State: DesktopRelayTLSCertificateNotReady, Reason: "acme_not_issued",
			}},
			wantBody: `{"state":"bind_failed","udp_port":3478,"tls":{"host":"relay.example.com","port":443,"state":"certificate_not_ready","reason":"acme_not_issued"}}`,
		},
		{
			name:     DesktopRelayOptedOut,
			req:      DesktopRelayStatusRequest{State: DesktopRelayOptedOut},
			wantBody: `{"state":"opted_out"}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotMethod, gotPath, gotContentType, gotAuth string
			var gotBody []byte
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				gotMethod = r.Method
				gotPath = r.URL.Path
				gotContentType = r.Header.Get("Content-Type")
				gotAuth = r.Header.Get("Authorization")
				var err error
				if gotBody, err = io.ReadAll(r.Body); err != nil {
					t.Errorf("read request: %v", err)
				}

				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, testDesktopRelayStatusAccepted)
			})

			resp, err := client.ReportDesktopRelayStatus(context.Background(), "node-1", tt.req)
			if err != nil {
				t.Fatalf("ReportDesktopRelayStatus: %v", err)
			}

			if gotMethod != http.MethodPut {
				t.Errorf("method = %s, want PUT", gotMethod)
			}
			if gotPath != "/v1/nodes/node-1/desktop-relay-status" {
				t.Errorf("path = %s, want /v1/nodes/node-1/desktop-relay-status", gotPath)
			}
			if gotContentType != "application/json" {
				t.Errorf("Content-Type = %q, want %q", gotContentType, "application/json")
			}
			if gotAuth != "Bearer test-token" {
				t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer test-token")
			}

			if got := strings.TrimSpace(string(gotBody)); got != tt.wantBody {
				t.Errorf("request body = %s, want %s", got, tt.wantBody)
			}

			wantAcceptedAt := time.Date(2026, 12, 21, 10, 15, 30, 123_000_000, time.UTC)
			if !resp.AcceptedAt.Equal(wantAcceptedAt) {
				t.Errorf("AcceptedAt = %v, want %v", resp.AcceptedAt, wantAcceptedAt)
			}
		})
	}
}

// Every error answer of the contract's table. The reporter reads three things
// off each: the status and the problem code, whether it is a 5xx, and whether
// the control plane has no such route, which it logs once at Info. It keeps
// its cadence after every one of them.
func TestReportDesktopRelayStatus_ErrorAnswers(t *testing.T) {
	const problem = "application/problem+json"
	tests := []struct {
		name          string
		status        int
		contentType   string
		body          string
		wantCode      string
		wantServerErr bool
		wantNotServed bool
	}{
		{
			name:   "400 malformed_desktop_relay_status_request",
			status: http.StatusBadRequest, contentType: problem,
			body:     `{"title":"Bad Request","status":400,"detail":"The body carries an unknown member.","code":"malformed_desktop_relay_status_request"}`,
			wantCode: "malformed_desktop_relay_status_request",
		},
		{
			name:   "400 invalid_desktop_relay_status",
			status: http.StatusBadRequest, contentType: problem,
			body:     `{"title":"Bad Request","status":400,"detail":"udp_port must lie in 1..65535","code":"invalid_desktop_relay_status"}`,
			wantCode: "invalid_desktop_relay_status",
		},
		{
			name:   "401 unauthorized",
			status: http.StatusUnauthorized, contentType: problem,
			body:     `{"title":"Unauthorized","status":401,"code":"unauthorized"}`,
			wantCode: "unauthorized",
		},
		{
			name:   "401 nsk_invalid",
			status: http.StatusUnauthorized, contentType: problem,
			body:     `{"title":"Unauthorized","status":401,"code":"nsk_invalid"}`,
			wantCode: "nsk_invalid",
		},
		{
			name:   "401 nsk_revoked",
			status: http.StatusUnauthorized, contentType: problem,
			body:     `{"title":"Unauthorized","status":401,"code":"nsk_revoked"}`,
			wantCode: "nsk_revoked",
		},
		{
			name:   "403 node_id_mismatch",
			status: http.StatusForbidden, contentType: problem,
			body:     `{"title":"Forbidden","status":403,"code":"node_id_mismatch"}`,
			wantCode: "node_id_mismatch",
		},
		{
			name:   "404 desktop_relay_status_node_gone",
			status: http.StatusNotFound, contentType: problem,
			body:     `{"title":"Not Found","status":404,"code":"desktop_relay_status_node_gone"}`,
			wantCode: "desktop_relay_status_node_gone",
		},
		{
			name:   "404 with another code",
			status: http.StatusNotFound, contentType: problem,
			body:          `{"title":"Not Found","status":404,"code":"not_found"}`,
			wantCode:      "not_found",
			wantNotServed: true,
		},
		{
			name:          "404 with an empty body",
			status:        http.StatusNotFound,
			wantNotServed: true,
		},
		{
			name:   "413 desktop_relay_status_body_too_large",
			status: http.StatusRequestEntityTooLarge, contentType: problem,
			body:     `{"title":"Payload Too Large","status":413,"code":"desktop_relay_status_body_too_large"}`,
			wantCode: "desktop_relay_status_body_too_large",
		},
		{
			name:   "500 internal",
			status: http.StatusInternalServerError, contentType: problem,
			body:          `{"title":"Internal Server Error","status":500,"code":"internal"}`,
			wantCode:      "internal",
			wantServerErr: true,
		},
		{
			name:   "501 desktop_relay_status_not_provisioned",
			status: http.StatusNotImplemented, contentType: problem,
			body:          `{"title":"Not Implemented","status":501,"code":"desktop_relay_status_not_provisioned"}`,
			wantCode:      "desktop_relay_status_not_provisioned",
			wantServerErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				if tt.contentType != "" {
					w.Header().Set("Content-Type", tt.contentType)
				}
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			})

			resp, err := client.ReportDesktopRelayStatus(context.Background(), "node-1",
				DesktopRelayStatusRequest{State: DesktopRelayServing, UDPPort: 3478})
			if resp != nil {
				t.Errorf("response = %+v, want nil", resp)
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("errors.As failed to extract *APIError: %v", err)
			}
			if apiErr.StatusCode != tt.status {
				t.Errorf("StatusCode = %d, want %d", apiErr.StatusCode, tt.status)
			}
			if apiErr.Code != tt.wantCode {
				t.Errorf("Code = %q, want %q", apiErr.Code, tt.wantCode)
			}
			if got := errors.Is(err, ErrServer); got != tt.wantServerErr {
				t.Errorf("errors.Is(%v, ErrServer) = %v, want %v", err, got, tt.wantServerErr)
			}
			if got := IsDesktopRelayStatusNotServed(err); got != tt.wantNotServed {
				t.Errorf("IsDesktopRelayStatusNotServed(%v) = %v, want %v", err, got, tt.wantNotServed)
			}
		})
	}
}

// The reporter's context ends at shutdown, possibly while a report waits on a
// slow control plane. The call must end with it and say why.
func TestReportDesktopRelayStatus_ContextCanceled(t *testing.T) {
	entered := make(chan struct{})
	var once sync.Once
	client, _ := newEndpointTestClient(t, func(_ http.ResponseWriter, r *http.Request) {
		// Read the body first, so the server notices the client hanging up;
		// see TestReportRelayStatus_ContextCanceled.
		_, _ = io.Copy(io.Discard, r.Body)
		once.Do(func() { close(entered) })
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(backstopContext(t))
	defer cancel()
	go func() {
		select {
		case <-entered:
			cancel()
		case <-ctx.Done():
		}
	}()

	resp, err := client.ReportDesktopRelayStatus(ctx, "node-1", DesktopRelayStatusRequest{State: DesktopRelayOptedOut})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want %v", err, context.Canceled)
	}
	if resp != nil {
		t.Errorf("response = %+v, want nil", resp)
	}
}

func TestReportDesktopRelayStatus_PathParametersEscaped(t *testing.T) {
	// Verify the nodeID is escaped, so it cannot climb out of its segment.
	var gotPath string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawPath
		if gotPath == "" {
			gotPath = r.URL.Path
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, testDesktopRelayStatusAccepted)
	})

	_, err := client.ReportDesktopRelayStatus(context.Background(), "../../../etc/passwd", DesktopRelayStatusRequest{State: DesktopRelayOptedOut})
	if err != nil {
		t.Fatalf("ReportDesktopRelayStatus: %v", err)
	}

	const want = "/v1/nodes/..%2F..%2F..%2Fetc%2Fpasswd/desktop-relay-status"
	if gotPath != want {
		t.Errorf("path = %s, want %s", gotPath, want)
	}
}

// testTimeServerStatusAccepted is a 200 body of
// PUT /v1/nodes/{node_id}/time-server-status.
const testTimeServerStatusAccepted = `{"accepted_at":"2026-12-29T10:15:30.123Z"}`

// The report is the example of the contract's "The time server status report"
// (plexsphere/plexsphere@b6d5688149).
func TestReportTimeServerStatus_Success(t *testing.T) {
	var gotMethod, gotPath, gotContentType, gotAuth string
	var gotBody []byte
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotContentType = r.Header.Get("Content-Type")
		gotAuth = r.Header.Get("Authorization")
		var err error
		if gotBody, err = io.ReadAll(r.Body); err != nil {
			t.Errorf("read request: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, testTimeServerStatusAccepted)
	})

	resp, err := client.ReportTimeServerStatus(context.Background(), "node-1", TimeServerStatusRequest{State: TimeServerServing})
	if err != nil {
		t.Fatalf("ReportTimeServerStatus: %v", err)
	}

	if gotMethod != http.MethodPut {
		t.Errorf("method = %s, want PUT", gotMethod)
	}
	if gotPath != "/v1/nodes/node-1/time-server-status" {
		t.Errorf("path = %s, want /v1/nodes/node-1/time-server-status", gotPath)
	}
	if gotContentType != "application/json" {
		t.Errorf("Content-Type = %q, want %q", gotContentType, "application/json")
	}
	if gotAuth != "Bearer test-token" {
		t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer test-token")
	}

	const wantBody = `{"state":"serving"}`
	if got := strings.TrimSpace(string(gotBody)); got != wantBody {
		t.Errorf("request body = %s, want %s", got, wantBody)
	}

	wantAcceptedAt := time.Date(2026, 12, 29, 10, 15, 30, 123_000_000, time.UTC)
	if !resp.AcceptedAt.Equal(wantAcceptedAt) {
		t.Errorf("AcceptedAt = %v, want %v", resp.AcceptedAt, wantAcceptedAt)
	}
}

// Every error answer of the contract. The reporter reads three things off
// each: the status and the problem code, whether it is a 5xx, and whether the
// control plane has no such route, which it logs once at Info. It keeps its
// cadence after every one of them.
func TestReportTimeServerStatus_ErrorAnswers(t *testing.T) {
	const problem = "application/problem+json"
	tests := []struct {
		name          string
		status        int
		contentType   string
		body          string
		wantCode      string
		wantServerErr bool
		wantNotServed bool
	}{
		{
			name:   "400 malformed_time_server_status",
			status: http.StatusBadRequest, contentType: problem,
			body:     `{"title":"Bad Request","status":400,"detail":"state is missing or not one of opted_out, no_ntp_servers, bind_failed, unsynchronised and serving","code":"malformed_time_server_status"}`,
			wantCode: "malformed_time_server_status",
		},
		{
			name:   "401 unauthorized",
			status: http.StatusUnauthorized, contentType: problem,
			body:     `{"title":"Unauthorized","status":401,"code":"unauthorized"}`,
			wantCode: "unauthorized",
		},
		{
			name:   "401 nsk_invalid",
			status: http.StatusUnauthorized, contentType: problem,
			body:     `{"title":"Unauthorized","status":401,"code":"nsk_invalid"}`,
			wantCode: "nsk_invalid",
		},
		{
			name:   "401 nsk_revoked",
			status: http.StatusUnauthorized, contentType: problem,
			body:     `{"title":"Unauthorized","status":401,"code":"nsk_revoked"}`,
			wantCode: "nsk_revoked",
		},
		{
			name:   "403 node_id_mismatch",
			status: http.StatusForbidden, contentType: problem,
			body:     `{"title":"Node ID Mismatch","status":403,"code":"node_id_mismatch"}`,
			wantCode: "node_id_mismatch",
		},
		{
			name:   "404 time_server_status_node_gone",
			status: http.StatusNotFound, contentType: problem,
			body:     `{"title":"Node Gone","status":404,"code":"time_server_status_node_gone"}`,
			wantCode: "time_server_status_node_gone",
		},
		{
			name:   "404 with another code",
			status: http.StatusNotFound, contentType: problem,
			body:          `{"title":"Not Found","status":404,"code":"not_found"}`,
			wantCode:      "not_found",
			wantNotServed: true,
		},
		{
			name:          "404 with an empty body",
			status:        http.StatusNotFound,
			wantNotServed: true,
		},
		{
			name:   "413 time_server_status_body_too_large",
			status: http.StatusRequestEntityTooLarge, contentType: problem,
			body:     `{"title":"Payload Too Large","status":413,"code":"time_server_status_body_too_large"}`,
			wantCode: "time_server_status_body_too_large",
		},
		{
			name:   "500 internal",
			status: http.StatusInternalServerError, contentType: problem,
			body:          `{"title":"Internal Server Error","status":500,"code":"internal"}`,
			wantCode:      "internal",
			wantServerErr: true,
		},
		{
			name:   "501 time_server_status_not_provisioned",
			status: http.StatusNotImplemented, contentType: problem,
			body:          `{"title":"Not Implemented","status":501,"code":"time_server_status_not_provisioned"}`,
			wantCode:      "time_server_status_not_provisioned",
			wantServerErr: true,
		},
		{
			name:   "503 datastore_unavailable",
			status: http.StatusServiceUnavailable, contentType: problem,
			body:          `{"title":"Service Unavailable","status":503,"code":"datastore_unavailable"}`,
			wantCode:      "datastore_unavailable",
			wantServerErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				if tt.contentType != "" {
					w.Header().Set("Content-Type", tt.contentType)
				}
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			})

			resp, err := client.ReportTimeServerStatus(context.Background(), "node-1", TimeServerStatusRequest{State: TimeServerServing})
			if resp != nil {
				t.Errorf("response = %+v, want nil", resp)
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("errors.As failed to extract *APIError: %v", err)
			}
			if apiErr.StatusCode != tt.status {
				t.Errorf("StatusCode = %d, want %d", apiErr.StatusCode, tt.status)
			}
			if apiErr.Code != tt.wantCode {
				t.Errorf("Code = %q, want %q", apiErr.Code, tt.wantCode)
			}
			if got := errors.Is(err, ErrServer); got != tt.wantServerErr {
				t.Errorf("errors.Is(%v, ErrServer) = %v, want %v", err, got, tt.wantServerErr)
			}
			if got := IsTimeServerStatusNotServed(err); got != tt.wantNotServed {
				t.Errorf("IsTimeServerStatusNotServed(%v) = %v, want %v", err, got, tt.wantNotServed)
			}
		})
	}
}

// The reporter's context ends at shutdown, possibly while a report waits on a
// slow control plane. The call must end with it and say why.
func TestReportTimeServerStatus_ContextCanceled(t *testing.T) {
	entered := make(chan struct{})
	var once sync.Once
	client, _ := newEndpointTestClient(t, func(_ http.ResponseWriter, r *http.Request) {
		// Read the body first, so the server notices the client hanging up;
		// see TestReportRelayStatus_ContextCanceled.
		_, _ = io.Copy(io.Discard, r.Body)
		once.Do(func() { close(entered) })
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(backstopContext(t))
	defer cancel()
	go func() {
		select {
		case <-entered:
			cancel()
		case <-ctx.Done():
		}
	}()

	resp, err := client.ReportTimeServerStatus(ctx, "node-1", TimeServerStatusRequest{State: TimeServerOptedOut})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want %v", err, context.Canceled)
	}
	if resp != nil {
		t.Errorf("response = %+v, want nil", resp)
	}
}

func TestReportTimeServerStatus_PathParametersEscaped(t *testing.T) {
	// Verify the nodeID is escaped, so it cannot climb out of its segment.
	var gotPath string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawPath
		if gotPath == "" {
			gotPath = r.URL.Path
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, testTimeServerStatusAccepted)
	})

	_, err := client.ReportTimeServerStatus(context.Background(), "../../../etc/passwd", TimeServerStatusRequest{State: TimeServerOptedOut})
	if err != nil {
		t.Fatalf("ReportTimeServerStatus: %v", err)
	}

	const want = "/v1/nodes/..%2F..%2F..%2Fetc%2Fpasswd/time-server-status"
	if gotPath != want {
		t.Errorf("path = %s, want %s", gotPath, want)
	}
}

// The fetch is a GET without a body, and the 200 of the contract's example
// hands its entry on as the contract prints it.
func TestFetchDesktopRelays_Success(t *testing.T) {
	var gotMethod, gotPath, gotContentType, gotAuth string
	var gotContentLength int64
	var gotBody []byte
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotContentType = r.Header.Get("Content-Type")
		gotAuth = r.Header.Get("Authorization")
		gotContentLength = r.ContentLength
		var err error
		if gotBody, err = io.ReadAll(r.Body); err != nil {
			t.Errorf("read request: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, contractDesktopRelayOfferExample)
	})

	resp, err := client.FetchDesktopRelays(context.Background(), "node-1", "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2")
	if err != nil {
		t.Fatalf("FetchDesktopRelays: %v", err)
	}

	if gotMethod != http.MethodGet {
		t.Errorf("method = %s, want GET", gotMethod)
	}
	const wantPath = "/v1/nodes/node-1/sessions/0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2/desktop-relays"
	if gotPath != wantPath {
		t.Errorf("path = %s, want %s", gotPath, wantPath)
	}
	if gotAuth != "Bearer test-token" {
		t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer test-token")
	}
	if gotContentLength != 0 || len(gotBody) != 0 || gotContentType != "" {
		t.Errorf("request carries Content-Length %d, Content-Type %q and %d body bytes, want no body",
			gotContentLength, gotContentType, len(gotBody))
	}

	want := &DesktopRelayOfferResponse{Relays: []DesktopRelayOffer{contractDesktopRelayOfferEntry}}
	if !reflect.DeepEqual(resp, want) {
		t.Errorf("offer = %+v with credentials %q, want %+v with %q",
			resp, offerCredentials(resp), want, offerCredentials(want))
	}
}

// The contract never sends relays as null, but a null or absent member must
// read as an offer without an entry, never as a nil list a caller could take
// for no offer at all.
func TestFetchDesktopRelays_NullRelaysReadsAsEmpty(t *testing.T) {
	for _, body := range []string{`{"relays":[]}`, `{"relays":null}`, `{}`} {
		t.Run(body, func(t *testing.T) {
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, body)
			})

			resp, err := client.FetchDesktopRelays(context.Background(), "node-1", "session-1")
			if err != nil {
				t.Fatalf("FetchDesktopRelays: %v", err)
			}
			if resp.Relays == nil || len(resp.Relays) != 0 {
				t.Errorf("Relays = %#v, want an empty, non-nil list", resp.Relays)
			}
		})
	}
}

// Every answer but 200 of the contract's table reaches the caller as an
// *APIError with its status and code, after which the node goes on without an
// offer. errors.Is(err, ErrServer) holds for the 500 the node fetches once
// more after and for the 501 it does not, so the caller cannot retry on it
// alone.
func TestFetchDesktopRelays_ErrorAnswers(t *testing.T) {
	const problem = "application/problem+json"
	tests := []struct {
		name          string
		status        int
		contentType   string
		body          string
		wantCode      string
		wantServerErr bool
	}{
		{
			name:   "400 invalid_session_id",
			status: http.StatusBadRequest, contentType: problem,
			body:     `{"title":"Bad Request","status":400,"code":"invalid_session_id"}`,
			wantCode: "invalid_session_id",
		},
		{
			name:   "401 unauthorized",
			status: http.StatusUnauthorized, contentType: problem,
			body:     `{"title":"Unauthorized","status":401,"code":"unauthorized"}`,
			wantCode: "unauthorized",
		},
		{
			name:   "401 nsk_invalid",
			status: http.StatusUnauthorized, contentType: problem,
			body:     `{"title":"Unauthorized","status":401,"code":"nsk_invalid"}`,
			wantCode: "nsk_invalid",
		},
		{
			name:   "401 nsk_revoked",
			status: http.StatusUnauthorized, contentType: problem,
			body:     `{"title":"Unauthorized","status":401,"code":"nsk_revoked"}`,
			wantCode: "nsk_revoked",
		},
		{
			name:   "403 node_id_mismatch",
			status: http.StatusForbidden, contentType: problem,
			body:     `{"title":"Forbidden","status":403,"code":"node_id_mismatch"}`,
			wantCode: "node_id_mismatch",
		},
		{
			name:   "404 session_not_found",
			status: http.StatusNotFound, contentType: problem,
			body:     `{"title":"Not Found","status":404,"code":"session_not_found"}`,
			wantCode: "session_not_found",
		},
		{
			name:   "404 with another code",
			status: http.StatusNotFound, contentType: problem,
			body:     `{"title":"Not Found","status":404,"code":"not_found"}`,
			wantCode: "not_found",
		},
		{
			name:   "404 with an empty body",
			status: http.StatusNotFound,
		},
		{
			name:   "409 session_already_revoked",
			status: http.StatusConflict, contentType: problem,
			body:     `{"title":"Conflict","status":409,"code":"session_already_revoked"}`,
			wantCode: "session_already_revoked",
		},
		{
			name:   "500 internal",
			status: http.StatusInternalServerError, contentType: problem,
			body:          `{"title":"Internal Server Error","status":500,"code":"internal"}`,
			wantCode:      "internal",
			wantServerErr: true,
		},
		{
			name:   "501 desktop_relays_not_provisioned",
			status: http.StatusNotImplemented, contentType: problem,
			body:          `{"title":"Not Implemented","status":501,"code":"desktop_relays_not_provisioned"}`,
			wantCode:      "desktop_relays_not_provisioned",
			wantServerErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				if tt.contentType != "" {
					w.Header().Set("Content-Type", tt.contentType)
				}
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			})

			resp, err := client.FetchDesktopRelays(context.Background(), "node-1", "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2")
			if resp != nil {
				t.Errorf("response = %+v, want nil", resp)
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("errors.As failed to extract *APIError: %v", err)
			}
			if apiErr.StatusCode != tt.status {
				t.Errorf("StatusCode = %d, want %d", apiErr.StatusCode, tt.status)
			}
			if apiErr.Code != tt.wantCode {
				t.Errorf("Code = %q, want %q", apiErr.Code, tt.wantCode)
			}
			if got := errors.Is(err, ErrServer); got != tt.wantServerErr {
				t.Errorf("errors.Is(%v, ErrServer) = %v, want %v", err, got, tt.wantServerErr)
			}
			// The call itself never retries: the one more fetch after a 500
			// is the caller's.
			if n := requests.Load(); n != 1 {
				t.Errorf("requests = %d, want 1", n)
			}
		})
	}
}

// A 200 whose body does not decode fails with an error that is no
// *APIError, as a transport error is, and that quotes no credential of the
// body.
func TestFetchDesktopRelays_UndecodableOffer(t *testing.T) {
	const secret = "c2VjcmV0LWNyZWRlbnRpYWwtdGhhdC1tdXN0LW5vdC1sZWFr"
	for _, body := range []string{
		``,
		`{"relays":[{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1","urls":"turn:203.0.113.50:3478?transport=udp","username":"u","credential":"` + secret + `"}]}`,
		`{"relays":[{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1","credential":"` + secret,
	} {
		t.Run(body, func(t *testing.T) {
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, body)
			})

			resp, err := client.FetchDesktopRelays(context.Background(), "node-1", "session-1")
			if err == nil {
				t.Fatalf("FetchDesktopRelays = %+v, want an error", resp)
			}
			if resp != nil {
				t.Errorf("response = %+v, want nil", resp)
			}
			var apiErr *APIError
			if errors.As(err, &apiErr) {
				t.Errorf("error = %v, want no *APIError", err)
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error %q quotes the credential", err)
			}
		})
	}
}

// The node's context bounds each fetch; the call must end with it and say
// why.
func TestFetchDesktopRelays_ContextCanceled(t *testing.T) {
	entered := make(chan struct{})
	var once sync.Once
	client, _ := newEndpointTestClient(t, func(_ http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(entered) })
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(backstopContext(t))
	defer cancel()
	go func() {
		select {
		case <-entered:
			cancel()
		case <-ctx.Done():
		}
	}()

	resp, err := client.FetchDesktopRelays(ctx, "node-1", "session-1")
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want %v", err, context.Canceled)
	}
	if resp != nil {
		t.Errorf("response = %+v, want nil", resp)
	}
}

func TestFetchDesktopRelays_PathParametersEscaped(t *testing.T) {
	// Verify both ids are escaped, so neither can climb out of its segment.
	var gotPath string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawPath
		if gotPath == "" {
			gotPath = r.URL.Path
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"relays":[]}`)
	})

	_, err := client.FetchDesktopRelays(context.Background(), "../../../etc/passwd", "a/b?c#d")
	if err != nil {
		t.Fatalf("FetchDesktopRelays: %v", err)
	}

	const want = "/v1/nodes/..%2F..%2F..%2Fetc%2Fpasswd/sessions/a%2Fb%3Fc%23d/desktop-relays"
	if gotPath != want {
		t.Errorf("path = %s, want %s", gotPath, want)
	}
}

// testUserAccessStatusAccepted is a 200 body of
// PUT /v1/nodes/{node_id}/user-access-status.
const testUserAccessStatusAccepted = `{"accepted_at":"2026-11-18T10:15:30.123Z"}`

func TestReportUserAccessStatus_Success(t *testing.T) {
	connected := func(n int) *int { return &n }
	tests := []struct {
		name     string
		req      UserAccessStatusRequest
		wantBody string
	}{
		{name: UserAccessStateOptedOut, req: UserAccessStatusRequest{State: UserAccessStateOptedOut}, wantBody: `{"state":"opted_out"}`},
		{name: UserAccessStateEnabled, req: UserAccessStatusRequest{State: UserAccessStateEnabled}, wantBody: `{"state":"enabled"}`},
		{
			name: "enabled with providers",
			req: UserAccessStatusRequest{State: UserAccessStateEnabled, Providers: []UserAccessStatusProvider{
				{
					ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", Health: UserAccessHealthUp,
					PublicKey: "hT2bUq7k3mS0eQ4vJ9xR1nC6pW8aL5dF2gH7jK0zY3M=", ConnectedDevices: connected(0),
				},
				{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2", Health: UserAccessHealthDown, Reason: "auth_secret_not_listed"},
			}},
			wantBody: `{"state":"enabled","providers":[` +
				`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","health":"up","public_key":"hT2bUq7k3mS0eQ4vJ9xR1nC6pW8aL5dF2gH7jK0zY3M=","connected_devices":0},` +
				`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2","health":"down","reason":"auth_secret_not_listed"}]}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotMethod, gotPath, gotContentType, gotAuth string
			var gotBody []byte
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				gotMethod = r.Method
				gotPath = r.URL.Path
				gotContentType = r.Header.Get("Content-Type")
				gotAuth = r.Header.Get("Authorization")
				var err error
				if gotBody, err = io.ReadAll(r.Body); err != nil {
					t.Errorf("read request: %v", err)
				}

				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, testUserAccessStatusAccepted)
			})

			resp, err := client.ReportUserAccessStatus(context.Background(), "node-1", tt.req)
			if err != nil {
				t.Fatalf("ReportUserAccessStatus: %v", err)
			}

			if gotMethod != http.MethodPut {
				t.Errorf("method = %s, want PUT", gotMethod)
			}
			if gotPath != "/v1/nodes/node-1/user-access-status" {
				t.Errorf("path = %s, want /v1/nodes/node-1/user-access-status", gotPath)
			}
			if gotContentType != "application/json" {
				t.Errorf("Content-Type = %q, want %q", gotContentType, "application/json")
			}
			if gotAuth != "Bearer test-token" {
				t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer test-token")
			}

			if got := strings.TrimSpace(string(gotBody)); got != tt.wantBody {
				t.Errorf("request body =\n  %s\nwant\n  %s", got, tt.wantBody)
			}

			wantAcceptedAt := time.Date(2026, 11, 18, 10, 15, 30, 123_000_000, time.UTC)
			if !resp.AcceptedAt.Equal(wantAcceptedAt) {
				t.Errorf("AcceptedAt = %v, want %v", resp.AcceptedAt, wantAcceptedAt)
			}
		})
	}
}

// A refusal must survive the client's error mapping in the shape the reporter
// reads: the problem code of a 400 or a 404, and the bare 404 an older router
// writes with no body, which IsUserAccessStatusNotServed takes for a missing
// surface.
func TestReportUserAccessStatus_ErrorAnswers(t *testing.T) {
	tests := []struct {
		name          string
		status        int
		contentType   string
		body          string
		wantCode      string
		wantNotServed bool
	}{
		{
			"400 malformed_user_access_status", http.StatusBadRequest,
			"application/problem+json", `{"title":"Bad Request","status":400,"detail":"providers[0].reason is required while health is down","code":"malformed_user_access_status"}`,
			"malformed_user_access_status", false,
		},
		{
			"404 user_access_status_node_gone", http.StatusNotFound,
			"application/problem+json", `{"title":"Not Found","status":404,"detail":"the node was removed","code":"user_access_status_node_gone"}`,
			"user_access_status_node_gone", false,
		},
		{
			"404 with an empty body", http.StatusNotFound,
			"", "",
			"", true,
		},
		{
			"501 user_access_status_not_provisioned", http.StatusNotImplemented,
			"application/problem+json", `{"title":"Not Implemented","status":501,"detail":"user access status is not provisioned","code":"user_access_status_not_provisioned"}`,
			"user_access_status_not_provisioned", true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if tt.contentType != "" {
					w.Header().Set("Content-Type", tt.contentType)
				}
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			})

			resp, err := client.ReportUserAccessStatus(context.Background(), "node-1", UserAccessStatusRequest{State: UserAccessStateEnabled})
			if resp != nil {
				t.Errorf("response = %+v, want nil", resp)
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("errors.As failed to extract *APIError: %v", err)
			}
			if apiErr.StatusCode != tt.status {
				t.Errorf("StatusCode = %d, want %d", apiErr.StatusCode, tt.status)
			}
			if apiErr.Code != tt.wantCode {
				t.Errorf("Code = %q, want %q", apiErr.Code, tt.wantCode)
			}
			if got := IsUserAccessStatusNotServed(err); got != tt.wantNotServed {
				t.Errorf("IsUserAccessStatusNotServed(%v) = %v, want %v", err, got, tt.wantNotServed)
			}
		})
	}
}

// The reporter's context ends at shutdown, possibly while a report waits on
// a slow control plane. The call must end with it and say why.
func TestReportUserAccessStatus_ContextCanceled(t *testing.T) {
	entered := make(chan struct{})
	var once sync.Once
	client, _ := newEndpointTestClient(t, func(_ http.ResponseWriter, r *http.Request) {
		// The server watches the connection for the client hanging up only
		// once the request body is read, so the handler reads it before it
		// waits, as in TestReportRelayStatus_ContextCanceled.
		_, _ = io.Copy(io.Discard, r.Body)
		once.Do(func() { close(entered) })
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(backstopContext(t))
	defer cancel()
	go func() {
		select {
		case <-entered:
			cancel()
		case <-ctx.Done():
		}
	}()

	resp, err := client.ReportUserAccessStatus(ctx, "node-1", UserAccessStatusRequest{State: UserAccessStateOptedOut})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want %v", err, context.Canceled)
	}
	if resp != nil {
		t.Errorf("response = %+v, want nil", resp)
	}
}

func TestReportUserAccessStatus_PathParametersEscaped(t *testing.T) {
	// Verify the nodeID is escaped, so it cannot climb out of its segment.
	var gotPath string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawPath
		if gotPath == "" {
			gotPath = r.URL.Path
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, testUserAccessStatusAccepted)
	})

	_, err := client.ReportUserAccessStatus(context.Background(), "../../../etc/passwd", UserAccessStatusRequest{State: UserAccessStateEnabled})
	if err != nil {
		t.Fatalf("ReportUserAccessStatus: %v", err)
	}

	const want = "/v1/nodes/..%2F..%2F..%2Fetc%2Fpasswd/user-access-status"
	if gotPath != want {
		t.Errorf("path = %s, want %s", gotPath, want)
	}
}

// testSiteToSiteStatusAccepted is a 200 body of
// PUT /v1/nodes/{node_id}/site-to-site-status.
const testSiteToSiteStatusAccepted = `{"accepted_at":"2026-11-18T10:15:30.123Z"}`

func TestReportSiteToSiteStatus_Success(t *testing.T) {
	established := func(b bool) *bool { return &b }
	const key = "hT2bUq7k3mS0eQ4vJ9xR1nC6pW8aL5dF2gH7jK0zY3M="
	tests := []struct {
		name     string
		req      SiteToSiteStatusRequest
		wantBody string
	}{
		{name: SiteToSiteStateOptedOut, req: SiteToSiteStatusRequest{State: SiteToSiteStateOptedOut}, wantBody: `{"state":"opted_out"}`},
		{name: SiteToSiteStateEnabled, req: SiteToSiteStatusRequest{State: SiteToSiteStateEnabled}, wantBody: `{"state":"enabled"}`},
		{
			// The report of the contract's section "Site-to-site status".
			name: "the contract's example",
			req: SiteToSiteStatusRequest{State: SiteToSiteStateEnabled, Tunnels: []SiteToSiteStatusTunnel{
				{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", Health: SiteToSiteHealthUp, PublicKey: key, Established: established(true)},
				{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2", Health: SiteToSiteHealthDown, Reason: "kind_not_served"},
			}},
			wantBody: `{"state":"enabled","tunnels":[` +
				`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","health":"up","established":true,"public_key":"` + key + `"},` +
				`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2","health":"down","reason":"kind_not_served"}]}`,
		},
		{
			// false is a value an up entry must carry, not an omission.
			name: "a remote site that does not answer",
			req: SiteToSiteStatusRequest{State: SiteToSiteStateEnabled, Tunnels: []SiteToSiteStatusTunnel{
				{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", Health: SiteToSiteHealthUp, PublicKey: key, Established: established(false)},
			}},
			wantBody: `{"state":"enabled","tunnels":[` +
				`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","health":"up","established":false,"public_key":"` + key + `"}]}`,
		},
		{
			// An ipsec or openvpn tunnel that is up carries no public_key.
			name: "an ipsec tunnel that is up",
			req: SiteToSiteStatusRequest{State: SiteToSiteStateEnabled, Tunnels: []SiteToSiteStatusTunnel{
				{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2", Health: SiteToSiteHealthUp, Established: established(false)},
			}},
			wantBody: `{"state":"enabled","tunnels":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2","health":"up","established":false}]}`,
		},
		{
			// A nil Established is omitted, as a down entry must not carry it.
			name: "a down entry",
			req: SiteToSiteStatusRequest{State: SiteToSiteStateEnabled, Tunnels: []SiteToSiteStatusTunnel{
				{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", Health: SiteToSiteHealthDown, Reason: "bind_failed"},
			}},
			wantBody: `{"state":"enabled","tunnels":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","health":"down","reason":"bind_failed"}]}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotMethod, gotPath, gotContentType, gotAuth string
			var gotBody []byte
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				gotMethod = r.Method
				gotPath = r.URL.Path
				gotContentType = r.Header.Get("Content-Type")
				gotAuth = r.Header.Get("Authorization")
				var err error
				if gotBody, err = io.ReadAll(r.Body); err != nil {
					t.Errorf("read request: %v", err)
				}

				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, testSiteToSiteStatusAccepted)
			})

			resp, err := client.ReportSiteToSiteStatus(context.Background(), "node-1", tt.req)
			if err != nil {
				t.Fatalf("ReportSiteToSiteStatus: %v", err)
			}

			if gotMethod != http.MethodPut {
				t.Errorf("method = %s, want PUT", gotMethod)
			}
			if gotPath != "/v1/nodes/node-1/site-to-site-status" {
				t.Errorf("path = %s, want /v1/nodes/node-1/site-to-site-status", gotPath)
			}
			if gotContentType != "application/json" {
				t.Errorf("Content-Type = %q, want %q", gotContentType, "application/json")
			}
			if gotAuth != "Bearer test-token" {
				t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer test-token")
			}

			if got := strings.TrimSpace(string(gotBody)); got != tt.wantBody {
				t.Errorf("request body =\n  %s\nwant\n  %s", got, tt.wantBody)
			}

			wantAcceptedAt := time.Date(2026, 11, 18, 10, 15, 30, 123_000_000, time.UTC)
			if !resp.AcceptedAt.Equal(wantAcceptedAt) {
				t.Errorf("AcceptedAt = %v, want %v", resp.AcceptedAt, wantAcceptedAt)
			}
		})
	}
}

// A refusal must survive the client's error mapping in the shape the reporter
// reads: the problem code of a 400 or a 404, and the bare 404 an older router
// writes with no body, which IsSiteToSiteStatusNotServed takes for a missing
// surface.
func TestReportSiteToSiteStatus_ErrorAnswers(t *testing.T) {
	tests := []struct {
		name          string
		status        int
		contentType   string
		body          string
		wantCode      string
		wantNotServed bool
	}{
		{
			"400 malformed_site_to_site_status", http.StatusBadRequest,
			"application/problem+json", `{"title":"Bad Request","status":400,"detail":"tunnels[0].reason is required while health is down","code":"malformed_site_to_site_status"}`,
			"malformed_site_to_site_status", false,
		},
		{
			"400 invalid_site_to_site_status", http.StatusBadRequest,
			"application/problem+json", `{"title":"Bad Request","status":400,"detail":"an opted-out bridge reports no tunnels","code":"invalid_site_to_site_status"}`,
			"invalid_site_to_site_status", false,
		},
		{
			"404 site_to_site_status_node_gone", http.StatusNotFound,
			"application/problem+json", `{"title":"Not Found","status":404,"detail":"the node was removed","code":"site_to_site_status_node_gone"}`,
			"site_to_site_status_node_gone", false,
		},
		{
			"404 with an empty body", http.StatusNotFound,
			"", "",
			"", true,
		},
		{
			"501 site_to_site_status_not_provisioned", http.StatusNotImplemented,
			"application/problem+json", `{"title":"Not Implemented","status":501,"detail":"site-to-site status is not provisioned","code":"site_to_site_status_not_provisioned"}`,
			"site_to_site_status_not_provisioned", true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if tt.contentType != "" {
					w.Header().Set("Content-Type", tt.contentType)
				}
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			})

			resp, err := client.ReportSiteToSiteStatus(context.Background(), "node-1", SiteToSiteStatusRequest{State: SiteToSiteStateEnabled})
			if resp != nil {
				t.Errorf("response = %+v, want nil", resp)
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("errors.As failed to extract *APIError: %v", err)
			}
			if apiErr.StatusCode != tt.status {
				t.Errorf("StatusCode = %d, want %d", apiErr.StatusCode, tt.status)
			}
			if apiErr.Code != tt.wantCode {
				t.Errorf("Code = %q, want %q", apiErr.Code, tt.wantCode)
			}
			if got := IsSiteToSiteStatusNotServed(err); got != tt.wantNotServed {
				t.Errorf("IsSiteToSiteStatusNotServed(%v) = %v, want %v", err, got, tt.wantNotServed)
			}
		})
	}
}

// The reporter's context ends at shutdown, possibly while a report waits on
// a slow control plane. The call must end with it and say why.
func TestReportSiteToSiteStatus_ContextCanceled(t *testing.T) {
	entered := make(chan struct{})
	var once sync.Once
	client, _ := newEndpointTestClient(t, func(_ http.ResponseWriter, r *http.Request) {
		// The server watches the connection for the client hanging up only
		// once the request body is read, so the handler reads it before it
		// waits, as in TestReportRelayStatus_ContextCanceled.
		_, _ = io.Copy(io.Discard, r.Body)
		once.Do(func() { close(entered) })
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(backstopContext(t))
	defer cancel()
	go func() {
		select {
		case <-entered:
			cancel()
		case <-ctx.Done():
		}
	}()

	resp, err := client.ReportSiteToSiteStatus(ctx, "node-1", SiteToSiteStatusRequest{State: SiteToSiteStateOptedOut})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want %v", err, context.Canceled)
	}
	if resp != nil {
		t.Errorf("response = %+v, want nil", resp)
	}
}

func TestReportSiteToSiteStatus_PathParametersEscaped(t *testing.T) {
	// Verify the nodeID is escaped, so it cannot climb out of its segment.
	var gotPath string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawPath
		if gotPath == "" {
			gotPath = r.URL.Path
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, testSiteToSiteStatusAccepted)
	})

	_, err := client.ReportSiteToSiteStatus(context.Background(), "../../../etc/passwd", SiteToSiteStatusRequest{State: SiteToSiteStateEnabled})
	if err != nil {
		t.Fatalf("ReportSiteToSiteStatus: %v", err)
	}

	const want = "/v1/nodes/..%2F..%2F..%2Fetc%2Fpasswd/site-to-site-status"
	if gotPath != want {
		t.Errorf("path = %s, want %s", gotPath, want)
	}
}

// testPolicyStatusAccepted is a 200 body of PUT /v1/nodes/{node_id}/policy-status.
const testPolicyStatusAccepted = `{"accepted_at":"2026-11-13T10:15:30.123Z","status":"applied"}`

func TestReportPolicyStatus_Success(t *testing.T) {
	var gotMethod, gotPath, gotContentType, gotAuth string
	var gotBody []byte
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotContentType = r.Header.Get("Content-Type")
		gotAuth = r.Header.Get("Authorization")
		var err error
		if gotBody, err = io.ReadAll(r.Body); err != nil {
			t.Errorf("read request: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, testPolicyStatusAccepted)
	})

	resp, err := client.ReportPolicyStatus(context.Background(), "node-1", PolicyStatusRequest{
		Enforcement: PolicyEnforcementEnforcing,
		Applied: &PolicyStatusApplied{
			Fingerprint: "q7vZ4Zx0d8nU1m3oW5bJk2pQ9rT6yH4sL0aE8cV1fG4=",
			Revisions:   []PolicyRevisionRef{{PolicyID: "p1", RevisionID: "r1"}},
		},
		Rejected: &PolicyStatusRejected{
			Fingerprint: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
			Revisions:   []PolicyRevisionRef{{PolicyID: "p1", RevisionID: "r2"}},
			Reason:      "unsupported action",
		},
		Drops: &PolicyStatusDrops{Packets: 5, Bytes: 500},
	})
	if err != nil {
		t.Fatalf("ReportPolicyStatus: %v", err)
	}

	if gotMethod != http.MethodPut {
		t.Errorf("method = %s, want PUT", gotMethod)
	}
	if gotPath != "/v1/nodes/node-1/policy-status" {
		t.Errorf("path = %s, want /v1/nodes/node-1/policy-status", gotPath)
	}
	if gotContentType != "application/json" {
		t.Errorf("Content-Type = %q, want %q", gotContentType, "application/json")
	}
	if gotAuth != "Bearer test-token" {
		t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer test-token")
	}

	const wantBody = `{"enforcement":"enforcing",` +
		`"applied":{"fingerprint":"q7vZ4Zx0d8nU1m3oW5bJk2pQ9rT6yH4sL0aE8cV1fG4=","revisions":[{"policy_id":"p1","revision_id":"r1"}]},` +
		`"rejected":{"fingerprint":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","revisions":[{"policy_id":"p1","revision_id":"r2"}],"reason":"unsupported action"},` +
		`"drops":{"packets":5,"bytes":500}}`
	if got := strings.TrimSpace(string(gotBody)); got != wantBody {
		t.Errorf("request body =\n  %s\nwant\n  %s", got, wantBody)
	}

	wantAcceptedAt := time.Date(2026, 11, 13, 10, 15, 30, 123_000_000, time.UTC)
	if !resp.AcceptedAt.Equal(wantAcceptedAt) {
		t.Errorf("AcceptedAt = %v, want %v", resp.AcceptedAt, wantAcceptedAt)
	}
	if resp.Status != "applied" {
		t.Errorf("Status = %q, want %q", resp.Status, "applied")
	}
}

// The contract refuses a null revisions list, and omits only what the node
// leaves out: an applied null pull has no fingerprint, a report with only an
// enforcement carries nothing else, and zero drop counters are still sent.
func TestReportPolicyStatus_Members(t *testing.T) {
	tests := []struct {
		name string
		req  PolicyStatusRequest
		want string
	}{
		{
			name: "only enforcement",
			req:  PolicyStatusRequest{Enforcement: PolicyEnforcementDisabled},
			want: `{"enforcement":"disabled"}`,
		},
		{
			name: "applied null pull with nil revisions",
			req:  PolicyStatusRequest{Enforcement: PolicyEnforcementEnforcing, Applied: &PolicyStatusApplied{}},
			want: `{"enforcement":"enforcing","applied":{"revisions":[]}}`,
		},
		{
			name: "rejected with nil revisions",
			req:  PolicyStatusRequest{Enforcement: PolicyEnforcementEnforcing, Rejected: &PolicyStatusRejected{Fingerprint: "fp", Reason: "r"}},
			want: `{"enforcement":"enforcing","rejected":{"fingerprint":"fp","revisions":[],"reason":"r"}}`,
		},
		{
			name: "zero drop counters",
			req:  PolicyStatusRequest{Enforcement: PolicyEnforcementEnforcing, Drops: &PolicyStatusDrops{}},
			want: `{"enforcement":"enforcing","drops":{"packets":0,"bytes":0}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var body []byte
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				var err error
				if body, err = io.ReadAll(r.Body); err != nil {
					t.Errorf("read request: %v", err)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, testPolicyStatusAccepted)
			})

			if _, err := client.ReportPolicyStatus(context.Background(), "node-1", tt.req); err != nil {
				t.Fatalf("ReportPolicyStatus: %v", err)
			}
			if got := strings.TrimSpace(string(body)); got != tt.want {
				t.Errorf("request body =\n  %s\nwant\n  %s", got, tt.want)
			}
		})
	}
}

// The [] substitution is made on a copy: the reporter keeps the request it
// built to compare the next one against.
func TestReportPolicyStatus_LeavesTheRequestUnchanged(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, testPolicyStatusAccepted)
	})

	applied := &PolicyStatusApplied{}
	rejected := &PolicyStatusRejected{Fingerprint: "fp", Reason: "r"}
	if _, err := client.ReportPolicyStatus(context.Background(), "node-1", PolicyStatusRequest{
		Enforcement: PolicyEnforcementEnforcing, Applied: applied, Rejected: rejected,
	}); err != nil {
		t.Fatalf("ReportPolicyStatus: %v", err)
	}
	if applied.Revisions != nil || rejected.Revisions != nil {
		t.Errorf("Revisions = %v, %v after the call, want both nil as passed", applied.Revisions, rejected.Revisions)
	}
}

// A refusal must survive the client's error mapping in the shape the reporter
// reads: the status and problem code, and the classifiers' verdicts.
func TestReportPolicyStatus_ErrorAnswers(t *testing.T) {
	tests := []struct {
		name               string
		status             int
		contentType        string
		body               string
		wantCode           string
		wantNotServed      bool
		wantNotProvisioned bool
	}{
		{
			name:   "400 invalid_policy_status",
			status: http.StatusBadRequest, contentType: "application/problem+json",
			body:     `{"title":"Bad Request","status":400,"detail":"applied.fingerprint is not 32 bytes.","code":"invalid_policy_status"}`,
			wantCode: "invalid_policy_status",
		},
		{
			name:          "404 with an empty body",
			status:        http.StatusNotFound,
			wantNotServed: true,
		},
		{
			name:   "404 policy_status_node_gone",
			status: http.StatusNotFound, contentType: "application/problem+json",
			body:     `{"title":"Not Found","status":404,"code":"policy_status_node_gone"}`,
			wantCode: "policy_status_node_gone",
		},
		{
			name:   "500 internal",
			status: http.StatusInternalServerError, contentType: "application/problem+json",
			body:     `{"title":"Internal Server Error","status":500,"code":"internal"}`,
			wantCode: "internal",
		},
		{
			name:   "501 policy_status_not_provisioned",
			status: http.StatusNotImplemented, contentType: "application/problem+json",
			body:               `{"title":"Not Implemented","status":501,"code":"policy_status_not_provisioned"}`,
			wantCode:           "policy_status_not_provisioned",
			wantNotProvisioned: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if tt.contentType != "" {
					w.Header().Set("Content-Type", tt.contentType)
				}
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			})

			resp, err := client.ReportPolicyStatus(context.Background(), "node-1", PolicyStatusRequest{Enforcement: PolicyEnforcementEnforcing})
			if resp != nil {
				t.Errorf("response = %+v, want nil", resp)
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("errors.As failed to extract *APIError: %v", err)
			}
			if apiErr.StatusCode != tt.status {
				t.Errorf("StatusCode = %d, want %d", apiErr.StatusCode, tt.status)
			}
			if apiErr.Code != tt.wantCode {
				t.Errorf("Code = %q, want %q", apiErr.Code, tt.wantCode)
			}
			if got := IsPolicyStatusNotServed(err); got != tt.wantNotServed {
				t.Errorf("IsPolicyStatusNotServed(%v) = %v, want %v", err, got, tt.wantNotServed)
			}
			if got := IsPolicyStatusNotProvisioned(err); got != tt.wantNotProvisioned {
				t.Errorf("IsPolicyStatusNotProvisioned(%v) = %v, want %v", err, got, tt.wantNotProvisioned)
			}
		})
	}
}

// The reporter's context ends at shutdown, possibly while a report waits on a
// slow control plane. The call must end with it and say why.
func TestReportPolicyStatus_ContextCanceled(t *testing.T) {
	entered := make(chan struct{})
	var once sync.Once
	client, _ := newEndpointTestClient(t, func(_ http.ResponseWriter, r *http.Request) {
		// Read the body first, so the server notices the client hanging up;
		// see TestReportRelayStatus_ContextCanceled.
		_, _ = io.Copy(io.Discard, r.Body)
		once.Do(func() { close(entered) })
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(backstopContext(t))
	defer cancel()
	go func() {
		select {
		case <-entered:
			cancel()
		case <-ctx.Done():
		}
	}()

	resp, err := client.ReportPolicyStatus(ctx, "node-1", PolicyStatusRequest{Enforcement: PolicyEnforcementEnforcing})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want %v", err, context.Canceled)
	}
	if resp != nil {
		t.Errorf("response = %+v, want nil", resp)
	}
}

func TestReportPolicyStatus_PathParametersEscaped(t *testing.T) {
	var gotPath string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawPath
		if gotPath == "" {
			gotPath = r.URL.Path
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, testPolicyStatusAccepted)
	})

	if _, err := client.ReportPolicyStatus(context.Background(), "../../../etc/passwd", PolicyStatusRequest{Enforcement: PolicyEnforcementEnforcing}); err != nil {
		t.Fatalf("ReportPolicyStatus: %v", err)
	}

	const want = "/v1/nodes/..%2F..%2F..%2Fetc%2Fpasswd/policy-status"
	if gotPath != want {
		t.Errorf("path = %s, want %s", gotPath, want)
	}
}

func TestFetchSecret_Success(t *testing.T) {
	envelope := []byte("\x00\x01\x02nonce+ciphertext+tag-bytes")
	var gotQuery string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		if r.URL.Path != "/v1/nodes/n1/secrets/tls-cert" {
			t.Errorf("path = %s, want /v1/nodes/n1/secrets/tls-cert", r.URL.Path)
		}

		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Plexsphere-Secret-Version", "3")
		w.Header().Set("X-Plexsphere-Secret-KID", "kid-abc")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(envelope)
	})

	resp, err := client.FetchSecret(context.Background(), "n1", "tls-cert", 0)
	if err != nil {
		t.Fatalf("FetchSecret: %v", err)
	}
	if !bytes.Equal(resp.Data, envelope) {
		t.Errorf("Data = %x, want %x", resp.Data, envelope)
	}
	if resp.Version != 3 {
		t.Errorf("Version = %d, want 3", resp.Version)
	}
	if resp.KID != "kid-abc" {
		t.Errorf("KID = %q, want %q", resp.KID, "kid-abc")
	}
	if gotQuery != "" {
		t.Errorf("RawQuery = %q, want empty for version 0", gotQuery)
	}
}

func TestFetchSecret_VersionQuery(t *testing.T) {
	tests := []struct {
		name      string
		version   int
		wantQuery string
	}{
		{"explicit version", 3, "version=3"},
		{"current version", 0, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var gotQuery string
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				gotQuery = r.URL.RawQuery
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("X-Plexsphere-Secret-Version", "1")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("envelope"))
			})

			if _, err := client.FetchSecret(context.Background(), "n1", "tls-cert", tc.version); err != nil {
				t.Fatalf("FetchSecret: %v", err)
			}
			if gotQuery != tc.wantQuery {
				t.Errorf("RawQuery = %q, want %q", gotQuery, tc.wantQuery)
			}
		})
	}
}

func TestFetchSecret_NameInvalid(t *testing.T) {
	var hits int
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	})

	for _, name := range []string{"", "UPPER", "0leading", strings.Repeat("a", 64)} {
		t.Run(name, func(t *testing.T) {
			_, err := client.FetchSecret(context.Background(), "n1", name, 0)
			if !errors.Is(err, ErrSecretNameInvalid) {
				t.Errorf("err = %v, want ErrSecretNameInvalid", err)
			}
		})
	}
	if hits != 0 {
		t.Errorf("HTTP handler hit %d times, want 0", hits)
	}
}

// TestValidSecretName pins ValidSecretName to the grammar FetchSecret enforces:
// a lowercase letter first, then at most 62 of [a-z0-9_-].
func TestValidSecretName(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"a", true},
		{"db-password", true},
		{"db_password2", true},
		{"a" + strings.Repeat("b", 62), true},
		{"", false},
		{"Db", false},
		{"1abc", false},
		{"tls/server.key", false},
		{"a" + strings.Repeat("b", 63), false},
	}
	for _, tt := range tests {
		if got := ValidSecretName(tt.name); got != tt.want {
			t.Errorf("ValidSecretName(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestFetchSecret_NegativeVersion(t *testing.T) {
	var hits int
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	})

	_, err := client.FetchSecret(context.Background(), "n1", "tls-cert", -1)
	if err == nil {
		t.Fatal("FetchSecret: expected error for negative version")
	}
	if !strings.Contains(err.Error(), "version must be >= 0, got -1") {
		t.Errorf("err = %q, want it to contain %q", err.Error(), "version must be >= 0, got -1")
	}
	if hits != 0 {
		t.Errorf("HTTP handler hit %d times, want 0", hits)
	}
}

func TestFetchSecret_VersionHeaderInvalid(t *testing.T) {
	tests := []struct {
		name   string
		header string
		set    bool
	}{
		{"missing", "", false},
		{"zero", "0", true},
		{"non-numeric", "abc", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/octet-stream")
				if tc.set {
					w.Header().Set("X-Plexsphere-Secret-Version", tc.header)
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("envelope"))
			})

			_, err := client.FetchSecret(context.Background(), "n1", "tls-cert", 0)
			if err == nil {
				t.Fatal("FetchSecret: expected error for invalid version header")
			}
			if !strings.Contains(err.Error(), "missing or invalid X-Plexsphere-Secret-Version header") {
				t.Errorf("err = %q, want version-header error", err.Error())
			}
		})
	}
}

func TestFetchSecret_MissingKIDTolerated(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Plexsphere-Secret-Version", "2")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("envelope"))
	})

	resp, err := client.FetchSecret(context.Background(), "n1", "tls-cert", 0)
	if err != nil {
		t.Fatalf("FetchSecret: %v", err)
	}
	if resp.KID != "" {
		t.Errorf("KID = %q, want empty", resp.KID)
	}
}

func TestFetchSecret_EnvelopeCap(t *testing.T) {
	serve := func(t *testing.T, size int) (*SecretEnvelope, error) {
		t.Helper()
		body := bytes.Repeat([]byte("x"), size)
		client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("X-Plexsphere-Secret-Version", "1")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		})
		return client.FetchSecret(context.Background(), "n1", "tls-cert", 0)
	}

	t.Run("over cap", func(t *testing.T) {
		_, err := serve(t, maxSecretEnvelopeSize+1)
		if err == nil || !strings.Contains(err.Error(), "secret envelope exceeds the 1 MiB cap") {
			t.Errorf("err = %v, want envelope cap error", err)
		}
	})
	t.Run("at cap", func(t *testing.T) {
		resp, err := serve(t, maxSecretEnvelopeSize)
		if err != nil {
			t.Fatalf("FetchSecret at cap: %v", err)
		}
		if len(resp.Data) != maxSecretEnvelopeSize {
			t.Errorf("len(Data) = %d, want %d", len(resp.Data), maxSecretEnvelopeSize)
		}
	})
}

func TestFetchSecret_EmptyBody(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Plexsphere-Secret-Version", "1")
		w.WriteHeader(http.StatusOK)
	})

	resp, err := client.FetchSecret(context.Background(), "n1", "tls-cert", 0)
	if err != nil {
		t.Fatalf("FetchSecret: %v", err)
	}
	if len(resp.Data) != 0 {
		t.Errorf("len(Data) = %d, want 0", len(resp.Data))
	}
}

func TestFetchSecret_GzipBody(t *testing.T) {
	envelope := []byte("\x00\x01\x02plaintext-envelope-bytes")
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(envelope); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}

	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("X-Plexsphere-Secret-Version", "1")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())
	})

	resp, err := client.FetchSecret(context.Background(), "n1", "tls-cert", 0)
	if err != nil {
		t.Fatalf("FetchSecret: %v", err)
	}
	if !bytes.Equal(resp.Data, envelope) {
		t.Errorf("Data = %x, want %x", resp.Data, envelope)
	}
}

func TestFetchSecret_RateLimited(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"type":"about:blank","title":"Too Many Requests","status":429,"detail":"slow down","code":"per_node_rate_limited"}`))
	})

	_, err := client.FetchSecret(context.Background(), "n1", "tls-cert", 0)
	if !errors.Is(err, ErrRateLimit) {
		t.Fatalf("err = %v, want ErrRateLimit", err)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("err = %v, want *APIError", err)
	}
	if apiErr.Code != "per_node_rate_limited" {
		t.Errorf("Code = %q, want %q", apiErr.Code, "per_node_rate_limited")
	}
	if apiErr.RetryAfter != 7*time.Second {
		t.Errorf("RetryAfter = %v, want 7s", apiErr.RetryAfter)
	}
}

func TestFetchSecret_ForbiddenAndVersionNotFound(t *testing.T) {
	t.Run("forbidden", func(t *testing.T) {
		client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"status":403,"detail":"denied","code":"secret_forbidden"}`))
		})
		_, err := client.FetchSecret(context.Background(), "n1", "tls-cert", 0)
		if !errors.Is(err, ErrForbidden) {
			t.Errorf("err = %v, want ErrForbidden", err)
		}
	})
	t.Run("version not found", func(t *testing.T) {
		client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"status":404,"detail":"no such version","code":"secret_version_not_found"}`))
		})
		_, err := client.FetchSecret(context.Background(), "n1", "tls-cert", 5)
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("err = %v, want ErrNotFound", err)
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("err = %v, want *APIError", err)
		}
		if apiErr.Code != "secret_version_not_found" {
			t.Errorf("Code = %q, want %q", apiErr.Code, "secret_version_not_found")
		}
	})
}

func TestFetchSecret_TransportError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	cfg := Config{BaseURL: srv.URL}
	client, err := NewControlPlane(cfg, "1.0.0-test", slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	client.SetAuthToken("test-token")
	srv.Close() // close so the request fails at the transport level

	_, err = client.FetchSecret(context.Background(), "n1", "tls-cert", 0)
	var urlErr *url.Error
	if !errors.As(err, &urlErr) {
		t.Fatalf("err = %v, want *url.Error", err)
	}
}

// testHookVersionBody is a hook version response in the shape the agent
// contract prints. Its signature is not a real one: FetchHookVersion verifies
// nothing, so the client tests only need the members to arrive intact.
const testHookVersionBody = `{"envelope":{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1","type":"hook_version",` +
	`"scope":"domain:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1","key_id":"kid-1","issued_at":"2026-05-02T10:00:00Z",` +
	`"payload":{"project_id":"p1","name":"backup-db","version":2,"checksum":"REA9yHQRkMbFu76wJTDLSMvpMnUd9WeDatQzSknU1Qg=","sandbox_level":"none"},` +
	`"signature":"c2ln"},"script_base64":"IyEvYmluL3NoCmVjaG8gYmFja3VwCg=="}`

func TestFetchHookVersion_Success(t *testing.T) {
	var hits atomic.Int32
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		if r.URL.Path != "/v1/nodes/n1/hooks/backup-db/versions/2" {
			t.Errorf("path = %s, want /v1/nodes/n1/hooks/backup-db/versions/2", r.URL.Path)
		}
		if r.URL.RawQuery != "" {
			t.Errorf("RawQuery = %q, want empty", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(testHookVersionBody))
	})

	hv, err := client.FetchHookVersion(context.Background(), "n1", "backup-db", 2)
	if err != nil {
		t.Fatalf("FetchHookVersion: %v", err)
	}
	if hits.Load() != 1 {
		t.Errorf("HTTP handler hit %d times, want 1", hits.Load())
	}
	env := hv.Envelope
	if env.ID != "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1" || env.Type != HookVersionEnvelopeType || env.KeyID != "kid-1" ||
		env.Scope != "domain:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1" || env.Signature != "c2ln" ||
		!env.IssuedAt.Equal(time.Date(2026, 5, 2, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("envelope = %+v, want the served members", env)
	}
	var payload HookVersionPayload
	if err := json.Unmarshal(env.Payload, &payload); err != nil {
		t.Fatalf("payload: %v", err)
	}
	if payload.Name != "backup-db" || payload.Version != 2 || payload.SandboxLevel != "none" {
		t.Errorf("payload = %+v, want backup-db version 2", payload)
	}
	if hv.ScriptBase64 != "IyEvYmluL3NoCmVjaG8gYmFja3VwCg==" {
		t.Errorf("ScriptBase64 = %q, want the served script", hv.ScriptBase64)
	}
}

// A request FetchHookVersion refuses never reaches the control plane: an
// off-grammar name, which would otherwise name a path the control plane
// answers 404 for, and a version below 1, which no rollout lists.
func TestFetchHookVersion_RefusedBeforeRequest(t *testing.T) {
	var hits atomic.Int32
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	})

	for _, name := range []string{"Backup", "backup.db", "../x", "", strings.Repeat("a", 64)} {
		t.Run("name "+name, func(t *testing.T) {
			_, err := client.FetchHookVersion(context.Background(), "n1", name, 1)
			if !errors.Is(err, ErrHookNameInvalid) {
				t.Errorf("err = %v, want ErrHookNameInvalid", err)
			}
		})
	}
	for _, version := range []int{0, -1} {
		t.Run(fmt.Sprintf("version %d", version), func(t *testing.T) {
			_, err := client.FetchHookVersion(context.Background(), "n1", "backup-db", version)
			want := fmt.Sprintf(`api: fetch hook version "backup-db": version must be >= 1, got %d`, version)
			if err == nil || err.Error() != want {
				t.Errorf("err = %v, want %q", err, want)
			}
		})
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("HTTP handler hit %d times, want 0", n)
	}
}

// TestValidHookName pins ValidHookName to the grammar FetchHookVersion
// enforces: a lowercase letter or digit first, then at most 62 of [a-z0-9_-].
func TestValidHookName(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"a", true},
		{"0", true},
		{"backup-db", true},
		{"rotate_logs2", true},
		{"9lives", true},
		{"a" + strings.Repeat("b", 62), true},
		{"", false},
		{"Backup", false},
		{"backup.db", false},
		{"../x", false},
		{"-leading", false},
		{"_leading", false},
		{"a" + strings.Repeat("b", 63), false},
	}
	for _, tt := range tests {
		if got := ValidHookName(tt.name); got != tt.want {
			t.Errorf("ValidHookName(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// The contract's refusals arrive as *APIError with their problem code, which
// the installer reports as fetch_failed with the error text.
func TestFetchHookVersion_ProblemResponses(t *testing.T) {
	tests := []struct {
		status int
		code   string
	}{
		{http.StatusNotFound, "hook_not_assigned"},
		{http.StatusServiceUnavailable, "signing_unavailable"},
	}
	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(tt.status)
				_, _ = fmt.Fprintf(w, `{"status":%d,"detail":"refused","code":%q}`, tt.status, tt.code)
			})
			hv, err := client.FetchHookVersion(context.Background(), "n1", "backup-db", 2)
			if hv != nil {
				t.Errorf("version = %+v, want nil", hv)
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("err = %v, want *APIError", err)
			}
			if apiErr.StatusCode != tt.status || apiErr.Code != tt.code {
				t.Errorf("APIError = %d %q, want %d %q", apiErr.StatusCode, apiErr.Code, tt.status, tt.code)
			}
		})
	}
}

// The body is capped at 4 MiB after decompression, so neither a large body nor
// a small gzip body that inflates past the cap is read whole.
func TestFetchHookVersion_BodyCap(t *testing.T) {
	serve := func(t *testing.T, body []byte, gzipped bool) (*NodeHookVersion, error) {
		t.Helper()
		client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if gzipped {
				w.Header().Set("Content-Encoding", "gzip")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		})
		return client.FetchHookVersion(context.Background(), "n1", "backup-db", 2)
	}
	const capErr = "api: hook version response exceeds the 4 MiB cap"

	t.Run("plain body over the cap", func(t *testing.T) {
		_, err := serve(t, bytes.Repeat([]byte(" "), maxHookVersionBody+1), false)
		if err == nil || err.Error() != capErr {
			t.Errorf("err = %v, want %q", err, capErr)
		}
	})
	t.Run("gzip body inflating past the cap", func(t *testing.T) {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		if _, err := gw.Write(bytes.Repeat([]byte(" "), 2*maxHookVersionBody)); err != nil {
			t.Fatalf("gzip write: %v", err)
		}
		if err := gw.Close(); err != nil {
			t.Fatalf("gzip close: %v", err)
		}
		if buf.Len() >= maxHookVersionBody {
			t.Fatalf("compressed body is %d bytes, want it under the cap", buf.Len())
		}
		_, err := serve(t, buf.Bytes(), true)
		if err == nil || err.Error() != capErr {
			t.Errorf("err = %v, want %q", err, capErr)
		}
	})
	t.Run("body at the cap", func(t *testing.T) {
		// Leading whitespace pads the valid body to exactly the cap.
		body := append(bytes.Repeat([]byte(" "), maxHookVersionBody-len(testHookVersionBody)), testHookVersionBody...)
		hv, err := serve(t, body, false)
		if err != nil {
			t.Fatalf("FetchHookVersion at the cap: %v", err)
		}
		if hv.Envelope.Type != HookVersionEnvelopeType {
			t.Errorf("envelope type = %q, want %q", hv.Envelope.Type, HookVersionEnvelopeType)
		}
	})
}

// A body that is not JSON, such as a proxy's HTML page answered with 200, is
// a decode error that keeps the *json.SyntaxError for the caller.
func TestFetchHookVersion_NotJSON(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html>gateway</html>"))
	})
	_, err := client.FetchHookVersion(context.Background(), "n1", "backup-db", 2)
	var syntaxErr *json.SyntaxError
	if !errors.As(err, &syntaxErr) {
		t.Fatalf("err = %v, want a *json.SyntaxError", err)
	}
	if !strings.HasPrefix(err.Error(), "api: decode hook version: ") {
		t.Errorf("err = %q, want the decode prefix", err.Error())
	}
}

// The node ID is escaped into the path; the in-grammar name needs no escaping.
func TestFetchHookVersion_NodeIDEscaped(t *testing.T) {
	var gotPath string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(testHookVersionBody))
	})
	if _, err := client.FetchHookVersion(context.Background(), "node/id", "backup-db", 2); err != nil {
		t.Fatalf("FetchHookVersion: %v", err)
	}
	if want := "/v1/nodes/node%2Fid/hooks/backup-db/versions/2"; gotPath != want {
		t.Errorf("path = %s, want %s", gotPath, want)
	}
}

// gunzip decompresses gzip-encoded bytes, failing the test on error.
func gunzip(t *testing.T, data []byte) []byte {
	t.Helper()
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer gr.Close()
	out, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	return out
}

func TestReportMetrics_Success(t *testing.T) {
	acceptedAt := time.Now().UTC().Truncate(time.Second)
	var gotContentType, gotEncoding, gotSentAt string
	var gotBody []byte
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/v1/nodes/n1/metrics" {
			t.Errorf("path = %s, want /v1/nodes/n1/metrics", r.URL.Path)
		}
		gotContentType = r.Header.Get("Content-Type")
		gotEncoding = r.Header.Get("Content-Encoding")
		gotSentAt = r.Header.Get("X-Plexsphere-Sent-At")
		gotBody, _ = io.ReadAll(r.Body)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(IngestReceipt{AcceptedAt: acceptedAt, Records: 1})
	})

	samples := []MetricSample{
		{Group: MetricGroupNodeResources, Name: "cpu_percent", Value: 0.42, Timestamp: time.Now().UTC()},
	}
	receipt, err := client.ReportMetrics(context.Background(), "n1", samples)
	if err != nil {
		t.Fatalf("ReportMetrics: %v", err)
	}
	if receipt.Records != 1 {
		t.Errorf("Records = %d, want 1", receipt.Records)
	}
	if !receipt.AcceptedAt.Equal(acceptedAt) {
		t.Errorf("AcceptedAt = %v, want %v", receipt.AcceptedAt, acceptedAt)
	}
	if gotContentType != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", gotContentType)
	}
	// A small body travels uncompressed.
	if gotEncoding != "" {
		t.Errorf("Content-Encoding = %q, want empty for a small body", gotEncoding)
	}
	if _, err := time.Parse(time.RFC3339, gotSentAt); err != nil {
		t.Errorf("X-Plexsphere-Sent-At = %q, not RFC 3339: %v", gotSentAt, err)
	}
	// The body is the JSON array of samples.
	want, _ := json.Marshal(samples)
	if string(gotBody) != string(want) {
		t.Errorf("body = %q, want %q", gotBody, want)
	}
}

func TestReportMetrics_CompressesLargeBody(t *testing.T) {
	var gotEncoding string
	var gotBody []byte
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotEncoding = r.Header.Get("Content-Encoding")
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(IngestReceipt{AcceptedAt: time.Now().UTC(), Records: 100})
	})

	ts := time.Now().UTC()
	samples := make([]MetricSample, 100)
	for i := range samples {
		samples[i] = MetricSample{
			Group:     MetricGroupNodeResources,
			Name:      fmt.Sprintf("metric_number_%d_with_a_reasonably_long_name", i),
			Value:     float64(i),
			Labels:    map[string]string{"index": fmt.Sprintf("%d", i)},
			Timestamp: ts,
		}
	}
	want, _ := json.Marshal(samples)
	if len(want) <= gzipThreshold {
		t.Fatalf("payload is %d bytes, need > %d to exercise gzip", len(want), gzipThreshold)
	}

	if _, err := client.ReportMetrics(context.Background(), "n1", samples); err != nil {
		t.Fatalf("ReportMetrics: %v", err)
	}
	if gotEncoding != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", gotEncoding)
	}
	if got := gunzip(t, gotBody); !bytes.Equal(got, want) {
		t.Errorf("gunzipped body does not match the original marshaled samples")
	}
}

// TestReportMetrics_UndecodableReceiptAccepted verifies that a 202 whose receipt
// does not decode is still an acceptance. The status already says the batch was
// enqueued durably, so returning an error would make the reporter re-send
// records the platform holds — and ingest carries no idempotency key for the
// control plane to deduplicate them with. The receipt is left zero-valued, which
// the reporters surface as a record-count mismatch.
func TestReportMetrics_UndecodableReceiptAccepted(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, "this is not a receipt")
	})

	receipt, err := client.ReportMetrics(context.Background(), "n1", []MetricSample{
		{Group: MetricGroupAgentStats, Name: "x", Value: 1, Timestamp: time.Now().UTC()},
	})
	if err != nil {
		t.Fatalf("ReportMetrics() with an undecodable 202 receipt = %v, want nil", err)
	}
	if receipt.Records != 0 {
		t.Errorf("receipt.Records = %d, want the zero value", receipt.Records)
	}
}

func TestReportMetrics_MalformedBatchProblem(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"type":"about:blank","title":"Bad Request","status":400,"detail":"metric group is not in the accepted set","code":"ingest_batch_malformed"}`)
	})

	_, err := client.ReportMetrics(context.Background(), "n1", []MetricSample{
		{Group: "bogus", Name: "x", Value: 1, Timestamp: time.Now().UTC()},
	})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("errors.As failed to extract *APIError: %v", err)
	}
	if apiErr.StatusCode != 400 {
		t.Errorf("StatusCode = %d, want 400", apiErr.StatusCode)
	}
	if apiErr.Code != "ingest_batch_malformed" {
		t.Errorf("Code = %q, want %q", apiErr.Code, "ingest_batch_malformed")
	}
}

func TestReportLogs_Success(t *testing.T) {
	var gotContentType, gotSentAt string
	var gotBody []byte
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/v1/nodes/n1/logs" {
			t.Errorf("path = %s, want /v1/nodes/n1/logs", r.URL.Path)
		}
		gotContentType = r.Header.Get("Content-Type")
		gotSentAt = r.Header.Get("X-Plexsphere-Sent-At")
		gotBody, _ = io.ReadAll(r.Body)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(IngestReceipt{AcceptedAt: time.Now().UTC(), Records: 2})
	})

	ts := time.Now().UTC()
	lines := []LogLine{
		{Severity: "info", Unit: "plexd.service", Message: "started", Timestamp: ts},
		{Severity: "err", Message: "boom", Timestamp: ts},
	}
	receipt, err := client.ReportLogs(context.Background(), "n1", lines)
	if err != nil {
		t.Fatalf("ReportLogs: %v", err)
	}
	if receipt.Records != 2 {
		t.Errorf("Records = %d, want 2", receipt.Records)
	}
	if gotContentType != "application/x-ndjson" {
		t.Errorf("Content-Type = %q, want application/x-ndjson", gotContentType)
	}
	if _, err := time.Parse(time.RFC3339, gotSentAt); err != nil {
		t.Errorf("X-Plexsphere-Sent-At = %q, not RFC 3339: %v", gotSentAt, err)
	}
	// The body is one JSON object per line joined by "\n".
	assertNDJSONMessages(t, gotBody, []string{"started", "boom"})
}

func TestReportAudit_Success(t *testing.T) {
	var gotContentType, gotSentAt string
	var gotBody []byte
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/v1/nodes/n1/audit" {
			t.Errorf("path = %s, want /v1/nodes/n1/audit", r.URL.Path)
		}
		gotContentType = r.Header.Get("Content-Type")
		gotSentAt = r.Header.Get("X-Plexsphere-Sent-At")
		gotBody, _ = io.ReadAll(r.Body)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(IngestReceipt{AcceptedAt: time.Now().UTC(), Records: 2})
	})

	ts := time.Now().UTC()
	events := []AuditEvent{
		{Source: "auditd", Action: "update", Outcome: "success", Timestamp: ts},
		{Source: "k8s", Action: "delete", Outcome: "failure", Timestamp: ts},
	}
	receipt, err := client.ReportAudit(context.Background(), "n1", events)
	if err != nil {
		t.Fatalf("ReportAudit: %v", err)
	}
	if receipt.Records != 2 {
		t.Errorf("Records = %d, want 2", receipt.Records)
	}
	if gotContentType != "application/x-ndjson" {
		t.Errorf("Content-Type = %q, want application/x-ndjson", gotContentType)
	}
	if _, err := time.Parse(time.RFC3339, gotSentAt); err != nil {
		t.Errorf("X-Plexsphere-Sent-At = %q, not RFC 3339: %v", gotSentAt, err)
	}
	// The body is one JSON object per line joined by "\n".
	lines := strings.Split(string(gotBody), "\n")
	if len(lines) != len(events) {
		t.Fatalf("got %d NDJSON lines, want %d: %q", len(lines), len(events), gotBody)
	}
	for i, raw := range lines {
		var got AuditEvent
		if err := json.Unmarshal([]byte(raw), &got); err != nil {
			t.Fatalf("line %d is not a JSON object: %v (%q)", i, err, raw)
		}
		if got.Action != events[i].Action {
			t.Errorf("line %d Action = %q, want %q", i, got.Action, events[i].Action)
		}
	}
}

// assertNDJSONMessages checks that body is newline-delimited JSON LogLine
// objects whose Message fields equal wantMessages in order.
func assertNDJSONMessages(t *testing.T, body []byte, wantMessages []string) {
	t.Helper()
	lines := strings.Split(string(body), "\n")
	if len(lines) != len(wantMessages) {
		t.Fatalf("got %d NDJSON lines, want %d: %q", len(lines), len(wantMessages), body)
	}
	for i, raw := range lines {
		var got LogLine
		if err := json.Unmarshal([]byte(raw), &got); err != nil {
			t.Fatalf("line %d is not a JSON object: %v (%q)", i, err, raw)
		}
		if got.Message != wantMessages[i] {
			t.Errorf("line %d Message = %q, want %q", i, got.Message, wantMessages[i])
		}
	}
}

func TestPutStateReport_Success(t *testing.T) {
	acceptedAt := time.Now().UTC().Truncate(time.Second)
	var gotMethod, gotPath, gotRawPath string
	var gotReq NodeStateReportRequest
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotRawPath = r.URL.RawPath
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(NodeStateReportResponse{AcceptedAt: acceptedAt, Key: "app/health"})
	})

	resp, err := client.PutStateReport(context.Background(), "node/1", "app/health", NodeStateReportRequest{
		Value:       "ok",
		WorkloadTag: "web",
	})
	if err != nil {
		t.Fatalf("PutStateReport: %v", err)
	}
	if gotMethod != http.MethodPut {
		t.Errorf("method = %s, want PUT", gotMethod)
	}
	// The decoded path is the report route for this node and key.
	if gotPath != "/v1/nodes/node/1/state/reports/app/health" {
		t.Errorf("decoded path = %s, want /v1/nodes/node/1/state/reports/app/health", gotPath)
	}
	// The raw path proves both segments were percent-escaped on the wire.
	if strings.Contains(gotRawPath, "node/1") || strings.Contains(gotRawPath, "app/health") {
		t.Errorf("raw path %q contains unescaped segments", gotRawPath)
	}
	if !strings.Contains(gotRawPath, "node%2F1") || !strings.Contains(gotRawPath, "app%2Fhealth") {
		t.Errorf("raw path %q does not contain escaped segments", gotRawPath)
	}
	if gotReq.Value != "ok" || gotReq.WorkloadTag != "web" {
		t.Errorf("req = %+v, want value=ok workload_tag=web", gotReq)
	}
	if resp.Key != "app/health" {
		t.Errorf("Key = %q, want %q", resp.Key, "app/health")
	}
	if !resp.AcceptedAt.Equal(acceptedAt) {
		t.Errorf("AcceptedAt = %v, want %v", resp.AcceptedAt, acceptedAt)
	}
}

func TestDeleteStateReport_Success(t *testing.T) {
	var gotMethod, gotRawPath string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotRawPath = r.URL.RawPath
		if gotRawPath == "" {
			gotRawPath = r.URL.Path
		}
		w.WriteHeader(http.StatusNoContent)
	})

	if err := client.DeleteStateReport(context.Background(), "node/1", "app/health"); err != nil {
		t.Fatalf("DeleteStateReport: %v", err)
	}
	if gotMethod != http.MethodDelete {
		t.Errorf("method = %s, want DELETE", gotMethod)
	}
	if strings.Contains(gotRawPath, "node/1") || strings.Contains(gotRawPath, "app/health") {
		t.Errorf("raw path %q contains unescaped segments", gotRawPath)
	}
}

func TestDeleteStateReport_NotFound(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"type":"about:blank","title":"Not Found","status":404,"detail":"no report exists for that key","code":"report_not_found"}`)
	})

	err := client.DeleteStateReport(context.Background(), "n1", "missing")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("errors.As failed to extract *APIError: %v", err)
	}
	if apiErr.StatusCode != 404 {
		t.Errorf("StatusCode = %d, want 404", apiErr.StatusCode)
	}
	if apiErr.Code != "report_not_found" {
		t.Errorf("Code = %q, want %q", apiErr.Code, "report_not_found")
	}
}

func TestConnectSSE_SetsHeaders(t *testing.T) {
	var gotAccept, gotLastEventID, gotCacheControl, gotAuth string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		if r.URL.Path != "/v1/nodes/n1/events" {
			t.Errorf("path = %s, want /v1/nodes/n1/events", r.URL.Path)
		}
		gotAccept = r.Header.Get("Accept")
		gotLastEventID = r.Header.Get("Last-Event-ID")
		gotCacheControl = r.Header.Get("Cache-Control")
		gotAuth = r.Header.Get("Authorization")

		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: hello\n\n"))
	})

	resp, err := client.ConnectSSE(context.Background(), "n1", "evt-42")
	if err != nil {
		t.Fatalf("ConnectSSE: %v", err)
	}
	defer resp.Body.Close()

	if gotAccept != "text/event-stream" {
		t.Errorf("Accept = %q, want %q", gotAccept, "text/event-stream")
	}
	if gotLastEventID != "evt-42" {
		t.Errorf("Last-Event-ID = %q, want %q", gotLastEventID, "evt-42")
	}
	if gotCacheControl != "no-cache" {
		t.Errorf("Cache-Control = %q, want %q", gotCacheControl, "no-cache")
	}
	if gotAuth != "Bearer test-token" {
		t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer test-token")
	}

	body, _ := io.ReadAll(resp.Body)
	if string(body) != "data: hello\n\n" {
		t.Errorf("body = %q, want %q", string(body), "data: hello\n\n")
	}
}

// newTimeoutTestClient creates a ControlPlane client with the given request
// timeout, backed by the given handler.
func newTimeoutTestClient(t *testing.T, requestTimeout time.Duration, handler http.HandlerFunc) *ControlPlane {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	client, err := NewControlPlane(Config{BaseURL: srv.URL, RequestTimeout: requestTimeout}, "1.0.0-test", slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	client.SetAuthToken("test-token")
	return client
}

// backstopContext returns a context that ends 10s into the test, so a
// regression that leaves a request unbounded fails the test instead of hanging
// it until the go test timeout. Its cleanup runs before the test server's,
// which unblocks a handler still waiting on its request.
func backstopContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// The request timeout must not cut an open stream: the shared client's Timeout
// also covers reading the body, which ended every stream at
// api.request_timeout.
func TestConnectSSE_BodyOutlivesRequestTimeout(t *testing.T) {
	const requestTimeout = 300 * time.Millisecond
	release := make(chan struct{})
	client := newTimeoutTestClient(t, requestTimeout, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, "data: end\n\n")
	})

	resp, err := client.ConnectSSE(backstopContext(t), "n1", "")
	if err != nil {
		t.Fatalf("ConnectSSE: %v", err)
	}
	defer resp.Body.Close()

	time.Sleep(2 * requestTimeout)
	close(release)

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body %v after the headers: %v", 2*requestTimeout, err)
	}
	if !strings.HasSuffix(string(body), "data: end\n\n") {
		t.Errorf("body = %q, want it to end with %q", body, "data: end\n\n")
	}
}

// The stream's request context stays open past the request timeout and ends
// when the body is closed, so a closed stream does not stay registered on the
// caller's context.
func TestConnectSSE_CloseReleasesRequestContext(t *testing.T) {
	const requestTimeout = 300 * time.Millisecond
	client := newTimeoutTestClient(t, requestTimeout, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})

	resp, err := client.ConnectSSE(backstopContext(t), "n1", "")
	if err != nil {
		t.Fatalf("ConnectSSE: %v", err)
	}
	reqCtx := resp.Request.Context()

	time.Sleep(2 * requestTimeout)
	if err := reqCtx.Err(); err != nil {
		resp.Body.Close()
		t.Fatalf("request context ended %v after the headers: %v, want it open", 2*requestTimeout, err)
	}

	resp.Body.Close()
	if err := reqCtx.Err(); !errors.Is(err, context.Canceled) {
		t.Errorf("request context after Close = %v, want context.Canceled", err)
	}
}

// The request timeout still bounds stream setup: a server that accepts the
// request and never answers ends the connect with ErrSSEConnectTimeout.
func TestConnectSSE_SetupBoundedByRequestTimeout(t *testing.T) {
	const requestTimeout = 100 * time.Millisecond
	client := newTimeoutTestClient(t, requestTimeout, func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})

	start := time.Now()
	resp, err := client.ConnectSSE(backstopContext(t), "n1", "")
	elapsed := time.Since(start)
	if resp != nil {
		resp.Body.Close()
		t.Fatal("ConnectSSE returned a response, want nil")
	}
	if !errors.Is(err, ErrSSEConnectTimeout) {
		t.Fatalf("err = %v, want ErrSSEConnectTimeout", err)
	}
	if !strings.Contains(err.Error(), "no response within 100ms") {
		t.Errorf("err = %q, want it to name the 100ms timeout", err)
	}
	if got := ClassifyError(err); got != RetryTransient {
		t.Errorf("ClassifyError = %v, want RetryTransient", got)
	}
	if elapsed < requestTimeout || elapsed > 5*time.Second {
		t.Errorf("ConnectSSE returned after %v, want between %v and 5s", elapsed, requestTimeout)
	}
}

// A non-2xx answer whose body stalls is bounded by the request timeout too:
// the setup timer stays armed while the problem body is read.
func TestConnectSSE_StalledErrorBodyBoundedByRequestTimeout(t *testing.T) {
	const requestTimeout = 200 * time.Millisecond
	client := newTimeoutTestClient(t, requestTimeout, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusBadGateway)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})

	start := time.Now()
	resp, err := client.ConnectSSE(backstopContext(t), "n1", "")
	elapsed := time.Since(start)
	if resp != nil {
		resp.Body.Close()
		t.Fatal("ConnectSSE returned a response, want nil")
	}
	if !errors.Is(err, ErrServer) {
		t.Errorf("err = %v, want the 502 as ErrServer", err)
	}
	if errors.Is(err, ErrSSEConnectTimeout) {
		t.Errorf("err = %v, want the status error, not ErrSSEConnectTimeout", err)
	}
	if elapsed < requestTimeout || elapsed > 5*time.Second {
		t.Errorf("ConnectSSE returned after %v, want between %v and 5s", elapsed, requestTimeout)
	}
}

// A non-positive request timeout means no timeout, as it does for
// http.Client, so the setup timer is not armed at all.
func TestConnectSSE_NonPositiveRequestTimeoutArmsNoTimer(t *testing.T) {
	client := newTimeoutTestClient(t, -time.Second, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(300 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: x\n\n")
	})

	resp, err := client.ConnectSSE(backstopContext(t), "n1", "")
	if err != nil {
		t.Fatalf("ConnectSSE: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(body) != "data: x\n\n" {
		t.Errorf("body = %q, want %q", body, "data: x\n\n")
	}
}

func TestConnectSSE_TransportErrorIsNotConnectTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := srv.URL
	srv.Close()

	client, err := NewControlPlane(Config{BaseURL: closedURL}, "1.0.0-test", slog.Default())
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	resp, err := client.ConnectSSE(backstopContext(t), "n1", "")
	elapsed := time.Since(start)
	if resp != nil {
		resp.Body.Close()
		t.Fatal("ConnectSSE returned a response, want nil")
	}
	if err == nil || !strings.HasPrefix(err.Error(), "api: SSE connect: ") {
		t.Fatalf("err = %v, want the api: SSE connect: transport error", err)
	}
	if errors.Is(err, ErrSSEConnectTimeout) {
		t.Errorf("err = %v, want a transport error, not ErrSSEConnectTimeout", err)
	}
	if elapsed > 5*time.Second {
		t.Errorf("ConnectSSE returned after %v, want under 5s", elapsed)
	}
}

// The caller's context ending is not a connect timeout: Run must see the
// cancellation to exit on shutdown.
func TestConnectSSE_ParentCancelIsNotConnectTimeout(t *testing.T) {
	check := func(t *testing.T, err error, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Errorf("err = %v, want %v", err, want)
		}
		if errors.Is(err, ErrSSEConnectTimeout) {
			t.Errorf("err = %v, want no ErrSSEConnectTimeout", err)
		}
		if err == nil || !strings.HasPrefix(err.Error(), "api: SSE connect: ") {
			t.Errorf("err = %v, want the api: SSE connect: prefix", err)
		}
	}

	t.Run("cancelled while waiting for headers", func(t *testing.T) {
		entered := make(chan struct{})
		var once sync.Once
		client := newTimeoutTestClient(t, 5*time.Second, func(_ http.ResponseWriter, r *http.Request) {
			once.Do(func() { close(entered) })
			<-r.Context().Done()
		})
		ctx, cancel := context.WithCancel(backstopContext(t))
		defer cancel()
		go func() {
			select {
			case <-entered:
				cancel()
			case <-ctx.Done():
			}
		}()

		resp, err := client.ConnectSSE(ctx, "n1", "")
		if resp != nil {
			resp.Body.Close()
			t.Fatal("ConnectSSE returned a response, want nil")
		}
		check(t, err, context.Canceled)
	})

	t.Run("deadline while waiting for headers", func(t *testing.T) {
		client := newTimeoutTestClient(t, 5*time.Second, func(_ http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		})
		ctx, cancel := context.WithTimeout(backstopContext(t), 50*time.Millisecond)
		defer cancel()

		resp, err := client.ConnectSSE(ctx, "n1", "")
		if resp != nil {
			resp.Body.Close()
			t.Fatal("ConnectSSE returned a response, want nil")
		}
		check(t, err, context.DeadlineExceeded)
	})
}

func TestConnectSSE_EmptyBodyClosesCleanly(t *testing.T) {
	client := newTimeoutTestClient(t, 2*time.Second, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		// Flushing commits a chunked body, so the read below goes through the
		// transport's body rather than http.NoBody.
		w.(http.Flusher).Flush()
	})

	resp, err := client.ConnectSSE(backstopContext(t), "n1", "")
	if err != nil {
		t.Fatalf("ConnectSSE: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil || len(body) != 0 {
		t.Errorf("ReadAll = %q, %v; want an empty body and no error", body, err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

// The problem body is read before the request is released: the server sends it
// only after the headers, so a connect that cancels first never sees the code
// pull-only classification keys on.
func TestConnectSSE_ProblemBodyReadBeforeRelease(t *testing.T) {
	client := newTimeoutTestClient(t, 2*time.Second, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusNotImplemented)
		w.(http.Flusher).Flush()
		select {
		case <-time.After(100 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, `{"title":"not provisioned","code":"signed_event_bus_not_provisioned"}`)
	})

	resp, err := client.ConnectSSE(backstopContext(t), "n1", "")
	if resp != nil {
		resp.Body.Close()
		t.Fatal("ConnectSSE returned a response, want nil")
	}
	if !IsEventBusNotProvisioned(err) {
		t.Errorf("err = %v, want the 501 signed_event_bus_not_provisioned", err)
	}
	if errors.Is(err, ErrSSEConnectTimeout) {
		t.Errorf("err = %v, want the status error, not ErrSSEConnectTimeout", err)
	}
}

func TestEndpoints_PathParametersEscaped(t *testing.T) {
	// Verify that special characters in path parameters are properly escaped.
	maliciousNodeID := "../../../etc/passwd"

	var gotPath string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawPath
		if gotPath == "" {
			gotPath = r.URL.Path
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"peers":[],"reachability":null,"policy":null,"bridge":null,"state":null,"reports":null}`))
	})

	_, err := client.FetchState(context.Background(), maliciousNodeID)
	if err != nil {
		t.Fatalf("FetchState: %v", err)
	}

	// The path should contain the escaped node ID, not the raw traversal.
	if strings.Contains(gotPath, "../") {
		t.Errorf("path contains unescaped traversal: %s", gotPath)
	}
	// url.PathEscape encodes "/" as %2F.
	if !strings.Contains(gotPath, "%2F") && !strings.Contains(gotPath, "%2f") {
		t.Errorf("path does not contain escaped slashes: %s", gotPath)
	}
}

func TestFetchSecret_PathParametersEscaped(t *testing.T) {
	// Verify the nodeID is escaped; the in-grammar name needs no escaping.
	var gotPath string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawPath
		if gotPath == "" {
			gotPath = r.URL.Path
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Plexsphere-Secret-Version", "1")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("envelope"))
	})

	_, err := client.FetchSecret(context.Background(), "node/id", "secret-key", 0)
	if err != nil {
		t.Fatalf("FetchSecret: %v", err)
	}

	// A slash in the node ID must be escaped in the path.
	if strings.Contains(gotPath, "node/id") {
		t.Errorf("path contains unescaped node ID slash: %s", gotPath)
	}
	if !strings.Contains(gotPath, "%2F") && !strings.Contains(gotPath, "%2f") {
		t.Errorf("path does not contain escaped node ID slash: %s", gotPath)
	}
}

func TestReportHandshakes_PathParametersEscaped(t *testing.T) {
	// Verify the nodeID is escaped, so it cannot climb out of its segment.
	var gotPath string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawPath
		if gotPath == "" {
			gotPath = r.URL.Path
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"accepted_at":"2026-10-21T10:15:30Z","recorded":0,"ignored":0}`))
	})

	_, err := client.ReportHandshakes(context.Background(), "../../../etc/passwd", HandshakeReportRequest{
		ObservedAt: testHandshakeObservedAt,
	})
	if err != nil {
		t.Fatalf("ReportHandshakes: %v", err)
	}

	// url.PathEscape encodes "/" as %2F, keeping the traversal inside the one
	// segment the node ID owns.
	const want = "/v1/nodes/..%2F..%2F..%2Fetc%2Fpasswd/handshakes"
	if gotPath != want {
		t.Errorf("path = %s, want %s", gotPath, want)
	}
}

// testWireDigest is a 32-byte SHA-256 digest in the base64 form the contract's
// checksum fields carry.
const testWireDigest = "XohImNooBHFR0OVvjcYpJ3NgPQ1qq73WKhHvch0VQtg="

func TestReportIntegrityViolations_Success(t *testing.T) {
	var body []byte
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/v1/nodes/n1/integrity-violations" {
			t.Errorf("path = %s, want /v1/nodes/n1/integrity-violations", r.URL.Path)
		}

		var err error
		if body, err = io.ReadAll(r.Body); err != nil {
			t.Fatalf("read request: %v", err)
		}

		// The contract answers 200 with a receipt, not 204.
		_ = json.NewEncoder(w).Encode(IntegrityViolationsResponse{
			AcceptedAt:     time.Now().UTC(),
			ViolationCount: 1,
		})
	})

	err := client.ReportIntegrityViolations(context.Background(), "n1", IntegrityViolationsRequest{
		Violations: []IntegrityViolationReport{{
			Kind:             IntegrityKindBinaryChecksum,
			DetectedBy:       IntegrityDetectorStartupScan,
			ArtifactID:       "/usr/local/bin/plexd",
			ObservedChecksum: testWireDigest,
			ExpectedChecksum: testWireDigest,
		}},
	})
	if err != nil {
		t.Fatalf("ReportIntegrityViolations: %v", err)
	}

	// The batch envelope, not a bare entry: a body the handler strict-decodes,
	// so an extra or a renamed key refuses the whole request.
	want := `{"violations":[{"kind":"binary_checksum","detected_by":"startup_scan",` +
		`"artifact_id":"/usr/local/bin/plexd","observed_checksum":"` + testWireDigest + `",` +
		`"expected_checksum":"` + testWireDigest + `"}]}`
	if got := strings.TrimSpace(string(body)); got != want {
		t.Errorf("request body =\n  %s\nwant\n  %s", got, want)
	}
}

func TestReportIntegrityViolations_HostKeyEntryOmitsChecksums(t *testing.T) {
	var body []byte
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		var err error
		if body, err = io.ReadAll(r.Body); err != nil {
			t.Fatalf("read request: %v", err)
		}
		_ = json.NewEncoder(w).Encode(IntegrityViolationsResponse{ViolationCount: 1})
	})

	err := client.ReportIntegrityViolations(context.Background(), "n1", IntegrityViolationsRequest{
		Violations: []IntegrityViolationReport{{
			Kind:                IntegrityKindSSHHostKey,
			DetectedBy:          IntegrityDetectorStartupScan,
			ArtifactID:          "/var/lib/plexd/ssh_host_ed25519_key",
			ObservedFingerprint: "SHA256:6QGz1Q4iE2zG5p2N3oRZb8ZsT4nKqJgY3oZmP8eFvWk",
			ExpectedFingerprint: "SHA256:7QGz1Q4iE2zG5p2N3oRZb8ZsT4nKqJgY3oZmP8eFvWk",
		}},
	})
	if err != nil {
		t.Fatalf("ReportIntegrityViolations: %v", err)
	}

	// An unset checksum must be absent, not present and empty: the contract
	// refuses a host-key entry carrying a checksum key with 400
	// integrity_violation_kind_mismatch.
	for _, key := range []string{"observed_checksum", "expected_checksum"} {
		if strings.Contains(string(body), key) {
			t.Errorf("host key entry carries %q: %s", key, body)
		}
	}
}

func TestReportIntegrityViolations_RefusesOutOfRangeBatch(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("an out-of-range batch reached the control plane: %s", r.URL.Path)
		w.WriteHeader(http.StatusOK)
	})

	entry := IntegrityViolationReport{
		Kind:             IntegrityKindHookChecksum,
		DetectedBy:       IntegrityDetectorInotify,
		ArtifactID:       "/etc/plexd/hooks/deploy",
		ObservedChecksum: testWireDigest,
	}
	oversized := make([]IntegrityViolationReport, MaxIntegrityViolationsPerBatch+1)
	for i := range oversized {
		oversized[i] = entry
	}

	tests := []struct {
		name       string
		violations []IntegrityViolationReport
		want       error
	}{
		{"nil", nil, ErrIntegrityViolationsEmpty},
		{"empty", []IntegrityViolationReport{}, ErrIntegrityViolationsEmpty},
		{"over the ceiling", oversized, ErrIntegrityViolationsTooMany},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := client.ReportIntegrityViolations(context.Background(), "n1",
				IntegrityViolationsRequest{Violations: tt.violations})
			if !errors.Is(err, tt.want) {
				t.Errorf("error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestExecutionCallback_Success(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/v1/nodes/n1/executions/exec1" {
			t.Errorf("path = %s, want /v1/nodes/n1/executions/exec1", r.URL.Path)
		}

		var req ExecutionCallbackRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if req.Status != ExecutionStatusSucceeded {
			t.Errorf("Status = %q, want %q", req.Status, ExecutionStatusSucceeded)
		}
		if req.ExitCode == nil || *req.ExitCode != 0 {
			t.Errorf("ExitCode = %v, want pointer to 0", req.ExitCode)
		}
		if req.DeclaredOutputBytes != 32*1024 {
			t.Errorf("DeclaredOutputBytes = %d, want %d", req.DeclaredOutputBytes, 32*1024)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(ExecutionCallbackResponse{
			Status:          "awaiting_output",
			OutputUploadURL: "https://store.example.com/outputs/exec1?sig=abc",
		})
	})

	code := 0
	resp, err := client.ExecutionCallback(context.Background(), "n1", "exec1", ExecutionCallbackRequest{
		Status:              ExecutionStatusSucceeded,
		ExitCode:            &code,
		DeclaredOutputBytes: 32 * 1024,
	})
	if err != nil {
		t.Fatalf("ExecutionCallback: %v", err)
	}
	if resp.Status != "awaiting_output" {
		t.Errorf("Status = %q, want %q", resp.Status, "awaiting_output")
	}
	if resp.OutputUploadURL != "https://store.example.com/outputs/exec1?sig=abc" {
		t.Errorf("OutputUploadURL = %q, want the presigned URL", resp.OutputUploadURL)
	}
}

func TestExecutionCallback_ProblemJSON409(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"type":"about:blank","title":"Conflict","status":409,"detail":"execution is already in a terminal state","code":"invalid_state_transition"}`)
	})

	_, err := client.ExecutionCallback(context.Background(), "n1", "exec1", ExecutionCallbackRequest{
		Status: ExecutionStatusStarted,
	})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("errors.As failed to extract *APIError: %v", err)
	}
	if apiErr.StatusCode != 409 {
		t.Errorf("StatusCode = %d, want 409", apiErr.StatusCode)
	}
	if apiErr.Code != "invalid_state_transition" {
		t.Errorf("Code = %q, want %q", apiErr.Code, "invalid_state_transition")
	}
}

func TestUploadExecutionOutput_NoBearerAndOctetStream(t *testing.T) {
	payload := []byte("over-ceiling output bytes")
	var gotMethod, gotContentType, gotAuth string
	var gotBody []byte
	reject := false
	client, srv := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		gotAuth = r.Header.Get("Authorization")
		gotBody, _ = io.ReadAll(r.Body)
		if reject {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	// newEndpointTestClient already set a bearer token; a presigned PUT must not
	// carry it.

	uploadURL := srv.URL + "/outputs/exec1?sig=abc"
	if err := client.UploadExecutionOutput(context.Background(), uploadURL, payload); err != nil {
		t.Fatalf("UploadExecutionOutput: %v", err)
	}
	if gotMethod != http.MethodPut {
		t.Errorf("method = %s, want PUT", gotMethod)
	}
	if gotContentType != "application/octet-stream" {
		t.Errorf("Content-Type = %q, want application/octet-stream", gotContentType)
	}
	if gotAuth != "" {
		t.Errorf("Authorization = %q, want empty", gotAuth)
	}
	if string(gotBody) != string(payload) {
		t.Errorf("body = %q, want %q", gotBody, payload)
	}

	// A non-2xx upload response surfaces an error.
	reject = true
	if err := client.UploadExecutionOutput(context.Background(), uploadURL, payload); err == nil {
		t.Fatal("expected error on non-2xx upload response, got nil")
	}
}

func TestUploadExecutionOutput_RejectsSchemeDowngrade(t *testing.T) {
	// The upload URL comes from the control plane and the body is captured
	// action output, so an https control plane must never be able to redirect
	// the upload onto a plaintext leg.
	cfg := Config{BaseURL: "https://control.example.com"}
	client, err := NewControlPlane(cfg, "1.0.0-test", slog.Default())
	if err != nil {
		t.Fatal(err)
	}

	const uploadURL = "http://collector.example/x?X-Amz-Signature=deadbeef"
	err = client.UploadExecutionOutput(context.Background(), uploadURL, []byte("secret output"))
	if err == nil {
		t.Fatal("expected error for plaintext upload url, got nil")
	}
	if strings.Contains(err.Error(), "deadbeef") {
		t.Errorf("error leaks the presigned url: %v", err)
	}
}

func TestUploadExecutionOutput_DoesNotFollowRedirect(t *testing.T) {
	redirected := make(chan []byte, 1)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		redirected <- body
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(target.Close)

	client, srv := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/stolen", http.StatusTemporaryRedirect)
	})

	err := client.UploadExecutionOutput(context.Background(), srv.URL+"/outputs/exec1", []byte("secret output"))
	if err == nil {
		t.Fatal("expected error on redirected upload, got nil")
	}
	select {
	case body := <-redirected:
		t.Errorf("body was re-sent to the redirect target: %q", body)
	default:
	}
}

func TestUploadExecutionOutput_TransportErrorRedactsURL(t *testing.T) {
	// The presigned URL is a bearer credential; a transport failure must not
	// write it into the node's log via the wrapped *url.Error.
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := srv.URL
	srv.Close()

	cfg := Config{BaseURL: closedURL}
	client, err := NewControlPlane(cfg, "1.0.0-test", slog.Default())
	if err != nil {
		t.Fatal(err)
	}

	err = client.UploadExecutionOutput(context.Background(), closedURL+"/outputs/exec1?X-Amz-Signature=deadbeef", []byte("out"))
	if err == nil {
		t.Fatal("expected transport error, got nil")
	}
	if strings.Contains(err.Error(), "deadbeef") || strings.Contains(err.Error(), "/outputs/exec1") {
		t.Errorf("error leaks the presigned url: %v", err)
	}
}

// The pins guard the control plane's host and port only: the object store
// is verified against tls_ca_file and holds no pinned key, and the upload
// still succeeds. The pinned control plane answering proves the pins are on.
func TestUploadExecutionOutput_NotPinned(t *testing.T) {
	cpCA, storeCA := tlstest.NewCA(t), tlstest.NewCA(t)
	cp := cpCA.Server(t, okJSONHandler())
	var uploaded atomic.Bool
	store := storeCA.Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		uploaded.Store(err == nil && r.Method == http.MethodPut && string(body) == "out")
		w.WriteHeader(http.StatusOK)
	}))
	logs := &logCapture{}
	client := newProxyClient(t, Config{
		BaseURL:    cp.URL,
		TLSCAFile:  joinedCAFile(t, cpCA, storeCA),
		PinnedKeys: []string{cpCA.Pin()},
	}, slog.New(logs))
	loaded := func() {
		t.Helper()
		lines := logs.find("control plane key pins loaded")
		if len(lines) != 1 || lines[0].level != slog.LevelInfo || lines[0].attrs["count"] != "1" {
			t.Errorf("pins loaded lines = %+v, want one INFO with count=1", lines)
		}
	}
	loaded()

	if err := getHealth(client); err != nil {
		t.Fatalf("GetJSON to the pinned control plane = %v, want nil", err)
	}
	if err := client.UploadExecutionOutput(context.Background(), store.URL+"/outputs/exec1?X-Amz-Signature=s", []byte("out")); err != nil {
		t.Fatalf("UploadExecutionOutput = %v, want nil", err)
	}
	if !uploaded.Load() {
		t.Error("the object store did not receive the output as a PUT")
	}
	loaded()
}

func TestReportSessionActivity_Success(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/v1/nodes/n-001/sessions/sess-001" {
			t.Errorf("path = %s, want /v1/nodes/n-001/sessions/sess-001", r.URL.Path)
		}

		var req SessionActivityRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if req.TCP == nil {
			t.Fatal("TCP activity missing")
		}
		if req.TCP.Phase != TCPPhaseSessionEnded {
			t.Errorf("Phase = %q, want %q", req.TCP.Phase, TCPPhaseSessionEnded)
		}
		if req.TCP.BytesIn == nil || *req.TCP.BytesIn != 1024 {
			t.Errorf("BytesIn = %v, want pointer to 1024", req.TCP.BytesIn)
		}
		if req.TCP.TerminatedBy != TerminatedByPlexdClose {
			t.Errorf("TerminatedBy = %q, want %q", req.TCP.TerminatedBy, TerminatedByPlexdClose)
		}

		w.WriteHeader(http.StatusNoContent)
	})

	var in, out int64 = 1024, 2048
	err := client.ReportSessionActivity(context.Background(), "n-001", "sess-001", SessionActivityRequest{
		TCP: &TCPActivity{
			Phase:        TCPPhaseSessionEnded,
			TargetHost:   "10.42.0.5",
			TargetPort:   5432,
			BytesIn:      &in,
			BytesOut:     &out,
			TerminatedBy: TerminatedByPlexdClose,
		},
	})
	if err != nil {
		t.Fatalf("ReportSessionActivity: %v", err)
	}
}

// acceptSessionConn upgrades r the way the control plane's node connection
// route does and closes the server's end when the test ends.
func acceptSessionConn(t *testing.T, w http.ResponseWriter, r *http.Request) *websocket.Conn {
	t.Helper()
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		t.Errorf("accept: %v", err)
		return nil
	}
	t.Cleanup(func() { _ = c.CloseNow() })
	return c
}

// serveSessionConns starts a control plane whose connection route hands every
// accepted WebSocket to the returned channel, and a client against it.
func serveSessionConns(t *testing.T) (*ControlPlane, <-chan *websocket.Conn) {
	t.Helper()
	accepted := make(chan *websocket.Conn, 4)
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if c := acceptSessionConn(t, w, r); c != nil {
			accepted <- c
		}
	})
	return client, accepted
}

func receiveSessionConn(t *testing.T, accepted <-chan *websocket.Conn) *websocket.Conn {
	t.Helper()
	select {
	case c := <-accepted:
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("the control plane accepted no connection within 5s")
		return nil
	}
}

func openTestSessionConn(t *testing.T, client *ControlPlane) net.Conn {
	t.Helper()
	conn, err := client.OpenSessionConnection(context.Background(), "n1", "s1", "c1")
	if err != nil {
		t.Fatalf("OpenSessionConnection: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// sessionRoundTrip writes ping from the node's side, expects it as one binary message
// on the control plane's side, answers pong and expects it back.
func sessionRoundTrip(t *testing.T, conn net.Conn, server *websocket.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("node write: %v", err)
	}
	typ, got, err := server.Read(ctx)
	if err != nil || typ != websocket.MessageBinary || string(got) != "ping" {
		t.Fatalf("control plane read = %v %q (%v), want a binary ping", typ, got, err)
	}
	if err := server.Write(ctx, websocket.MessageBinary, []byte("pong")); err != nil {
		t.Fatalf("control plane write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 16)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "pong" {
		t.Fatalf("node read = %q (%v), want pong", buf[:n], err)
	}
	_ = conn.SetReadDeadline(time.Time{})
}

// TestOpenSessionConnection_CarriesBytesBothWays proves the connection reaches
// the node connection route with the node's bearer and the agent's user agent,
// and carries SSH bytes as binary messages in both directions.
func TestOpenSessionConnection_CarriesBytesBothWays(t *testing.T) {
	accepted := make(chan *websocket.Conn, 1)
	var (
		mu                  sync.Mutex
		path, auth, uaValue string
	)
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		path, auth, uaValue = r.URL.EscapedPath(), r.Header.Get("Authorization"), r.Header.Get("User-Agent")
		mu.Unlock()
		if c := acceptSessionConn(t, w, r); c != nil {
			accepted <- c
		}
	})

	conn := openTestSessionConn(t, client)
	sessionRoundTrip(t, conn, receiveSessionConn(t, accepted))

	mu.Lock()
	defer mu.Unlock()
	if path != "/v1/nodes/n1/sessions/s1/connections/c1" {
		t.Errorf("path = %q, want /v1/nodes/n1/sessions/s1/connections/c1", path)
	}
	if auth != "Bearer test-token" {
		t.Errorf("Authorization = %q, want Bearer test-token", auth)
	}
	if uaValue != "plexd/1.0.0-test" {
		t.Errorf("User-Agent = %q, want plexd/1.0.0-test", uaValue)
	}
}

// TestOpenSessionConnection_TLS proves the shared transport upgrades over TLS,
// which needs it to speak HTTP/1.1.
func TestOpenSessionConnection_TLS(t *testing.T) {
	accepted := make(chan *websocket.Conn, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c := acceptSessionConn(t, w, r); c != nil {
			accepted <- c
		}
	}))
	t.Cleanup(srv.Close)
	client, err := NewControlPlane(Config{BaseURL: srv.URL, TLSInsecureSkipVerify: true}, "1.0.0-test", slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	client.SetAuthToken("test-token")

	conn := openTestSessionConn(t, client)
	sessionRoundTrip(t, conn, receiveSessionConn(t, accepted))
}

// TestOpenSessionConnection_EscapesPathSegments proves an id from the event can
// only ever name a path segment on the configured control plane.
func TestOpenSessionConnection_EscapesPathSegments(t *testing.T) {
	var (
		mu         sync.Mutex
		path, host string
	)
	client, srv := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		path, host = r.URL.EscapedPath(), r.Host
		mu.Unlock()
		w.WriteHeader(http.StatusNotFound)
	})

	if _, err := client.OpenSessionConnection(context.Background(), "n1", "s1", "a/b"); err == nil {
		t.Fatal("OpenSessionConnection succeeded against a 404")
	}
	mu.Lock()
	defer mu.Unlock()
	if path != "/v1/nodes/n1/sessions/s1/connections/a%2Fb" {
		t.Errorf("path = %q, want the escaped segment a%%2Fb", path)
	}
	if want := strings.TrimPrefix(srv.URL, "http://"); host != want {
		t.Errorf("host = %q, want %q", host, want)
	}
}

// TestOpenSessionConnection_RefusedUpgrade proves every answer the node
// connection route refuses with comes back as an *APIError carrying its status
// and problem code.
func TestOpenSessionConnection_RefusedUpgrade(t *testing.T) {
	for _, tt := range []struct {
		status int
		code   string
	}{
		{http.StatusForbidden, "nsk_node_mismatch"},
		{http.StatusNotFound, "session_connection_not_found"},
		{http.StatusConflict, "session_not_active"},
		{http.StatusUpgradeRequired, "upgrade_required"},
		{http.StatusNotImplemented, "access_attach_not_provisioned"},
		{http.StatusBadGateway, "session_connection_forward_failed"},
	} {
		t.Run(tt.code, func(t *testing.T) {
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(tt.status)
				fmt.Fprintf(w, `{"code":%q,"detail":"refused"}`, tt.code)
			})

			conn, err := client.OpenSessionConnection(context.Background(), "n1", "s1", "c1")
			if conn != nil {
				t.Errorf("OpenSessionConnection returned a connection with error %v", err)
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("error = %v, want an *APIError", err)
			}
			if apiErr.StatusCode != tt.status || apiErr.Code != tt.code {
				t.Errorf("APIError = %d %q, want %d %q", apiErr.StatusCode, apiErr.Code, tt.status, tt.code)
			}
		})
	}
}

// fakeControlPlaneListener accepts TCP connections and hands each to serve,
// which owns it; the listener and every connection close when the test ends.
func fakeControlPlaneListener(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		ln.Close()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				serve(c)
			}()
		}
	}()
	return "http://" + ln.Addr().String()
}

// TestOpenSessionConnection_TransportError proves a control plane that hangs up
// without answering surfaces as a wrapped transport error, not an *APIError.
func TestOpenSessionConnection_TransportError(t *testing.T) {
	baseURL := fakeControlPlaneListener(t, func(c net.Conn) { c.Close() })
	client, err := NewControlPlane(Config{BaseURL: baseURL}, "1.0.0-test", slog.Default())
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.OpenSessionConnection(context.Background(), "n1", "s1", "c1")
	if err == nil || !strings.HasPrefix(err.Error(), "api: open session connection:") {
		t.Fatalf("error = %v, want one starting with api: open session connection:", err)
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		t.Errorf("error = %v, want a transport error, not an *APIError", err)
	}
}

// TestOpenSessionConnection_HandshakeDeadline proves the caller's context bounds
// an upgrade the control plane never answers.
func TestOpenSessionConnection_HandshakeDeadline(t *testing.T) {
	done := make(chan struct{})
	baseURL := fakeControlPlaneListener(t, func(c net.Conn) {
		defer c.Close()
		<-done
	})
	t.Cleanup(func() { close(done) })
	client, err := NewControlPlane(Config{BaseURL: baseURL}, "1.0.0-test", slog.Default())
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err = client.OpenSessionConnection(ctx, "n1", "s1", "c1")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want one wrapping context.DeadlineExceeded", err)
	}
}

// TestOpenSessionConnection_RequiresIDs proves a call that does not name the
// session and the connection sends nothing.
func TestOpenSessionConnection_RequiresIDs(t *testing.T) {
	var requests atomic.Int32
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
	})

	for _, ids := range [][3]string{{"n1", "", "c1"}, {"n1", "s1", ""}, {"", "s1", "c1"}} {
		_, err := client.OpenSessionConnection(context.Background(), ids[0], ids[1], ids[2])
		if err == nil || err.Error() != "api: open session connection: node_id, session_id and connection_id are required" {
			t.Errorf("OpenSessionConnection(%q) error = %v, want the required-ids error", ids, err)
		}
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("control plane received %d requests, want none", n)
	}
}

// TestOpenSessionConnection_RefusedCredential proves a refused credential stops
// the upgrade before any I/O, like every other call that presents the bearer.
func TestOpenSessionConnection_RefusedCredential(t *testing.T) {
	var requests atomic.Int32
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
	})
	client.SetCredentialRefused(true)

	if _, err := client.OpenSessionConnection(context.Background(), "n1", "s1", "c1"); !errors.Is(err, ErrCredentialRefused) {
		t.Fatalf("error = %v, want ErrCredentialRefused", err)
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("control plane received %d requests, want none", n)
	}
}

// TestOpenSessionConnection_OutlivesHandshakeContext proves the context only
// bounds the handshake: the connection keeps carrying bytes once it is done.
func TestOpenSessionConnection_OutlivesHandshakeContext(t *testing.T) {
	client, accepted := serveSessionConns(t)

	ctx, cancel := context.WithCancel(context.Background())
	conn, err := client.OpenSessionConnection(ctx, "n1", "s1", "c1")
	if err != nil {
		t.Fatalf("OpenSessionConnection: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	cancel()

	sessionRoundTrip(t, conn, receiveSessionConn(t, accepted))
}

// TestOpenSessionConnection_PingsAreNotData proves pings are answered inside
// Read and never surface as bytes, so they cannot count as session activity.
func TestOpenSessionConnection_PingsAreNotData(t *testing.T) {
	client, accepted := serveSessionConns(t)
	conn := openTestSessionConn(t, client)
	server := receiveSessionConn(t, accepted)

	read := make(chan string, 1)
	go func() {
		buf := make([]byte, 16)
		n, err := conn.Read(buf)
		if err != nil {
			read <- "error: " + err.Error()
			return
		}
		read <- string(buf[:n])
	}()

	// A ping completes only once its pong is read, so the control plane reads
	// in the background while it pings.
	ctx, cancel := context.WithTimeout(server.CloseRead(context.Background()), 5*time.Second)
	defer cancel()
	for i := 0; i < 3; i++ {
		if err := server.Ping(ctx); err != nil {
			t.Fatalf("ping %d: %v", i+1, err)
		}
	}
	if err := server.Write(ctx, websocket.MessageBinary, []byte("x")); err != nil {
		t.Fatalf("control plane write: %v", err)
	}

	select {
	case got := <-read:
		if got != "x" {
			t.Errorf("first Read = %q, want x", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read returned nothing within 5s")
	}
}

// TestOpenSessionConnection_TextMessageFailsRead proves a text message, which
// cannot carry SSH bytes, fails the read instead of reaching the SSH server.
func TestOpenSessionConnection_TextMessageFailsRead(t *testing.T) {
	client, accepted := serveSessionConns(t)
	conn := openTestSessionConn(t, client)
	server := receiveSessionConn(t, accepted)

	// The control plane reads, as the gateway does, so it answers the close
	// frame the refused message draws and the read fails at once.
	ctx, cancel := context.WithTimeout(server.CloseRead(context.Background()), 5*time.Second)
	defer cancel()
	if err := server.Write(ctx, websocket.MessageText, []byte("hi")); err != nil {
		t.Fatalf("control plane write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	if n, err := conn.Read(make([]byte, 16)); err == nil {
		t.Errorf("Read of a text message returned %d bytes and no error", n)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("Read took %v to fail, want the text message to fail it, not the deadline", took)
	}
}

// TestOpenSessionConnection_CloseDoesNotWait proves Close returns at once when
// the control plane never answers the close frame. No Read is in flight: one
// would have its cancellation close the socket and end the handshake early, so
// only a connection nobody reads shows whether Close waits.
func TestOpenSessionConnection_CloseDoesNotWait(t *testing.T) {
	client, accepted := serveSessionConns(t)
	conn, err := client.OpenSessionConnection(context.Background(), "n1", "s1", "c1")
	if err != nil {
		t.Fatalf("OpenSessionConnection: %v", err)
	}
	// The control plane's end never reads, so it never answers the close frame.
	server := receiveSessionConn(t, accepted)

	start := time.Now()
	if err := conn.Close(); err != nil {
		t.Errorf("Close() = %v, want nil", err)
	}
	if took := time.Since(start); took > 100*time.Millisecond {
		t.Errorf("Close took %v, want under 100ms", took)
	}
	// Ending the control plane's side lets the close handshake give up, so no
	// goroutine outlives the test.
	_ = server.CloseNow()
}

// TestOpenSessionConnection_CloseEndsABlockedRead proves Close ends a Read that
// waits on the connection, as the SSH server's reader always does.
func TestOpenSessionConnection_CloseEndsABlockedRead(t *testing.T) {
	client, accepted := serveSessionConns(t)
	conn := openTestSessionConn(t, client)
	server := receiveSessionConn(t, accepted)

	// The reader takes one message and then waits for the next, which the
	// control plane never sends.
	firstRead := make(chan struct{})
	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		if _, err := conn.Read(buf); err != nil {
			readErr <- err
			return
		}
		close(firstRead)
		_, err := conn.Read(buf)
		readErr <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Write(ctx, websocket.MessageBinary, []byte("x")); err != nil {
		t.Fatalf("control plane write: %v", err)
	}
	select {
	case <-firstRead:
	case err := <-readErr:
		t.Fatalf("first Read: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("first Read returned nothing within 5s")
	}

	if err := conn.Close(); err != nil {
		t.Errorf("Close() = %v, want nil", err)
	}
	select {
	case err := <-readErr:
		if err == nil {
			t.Error("the waiting Read returned no error after Close")
		}
	case <-time.After(time.Second):
		t.Error("the waiting Read did not return within 1s of Close")
	}
	_ = server.CloseNow()
}

// testEdgePSKEnvelope is a 60-byte body of the edge-PSK envelope's shape. The
// client treats it as opaque bytes; opening it is the wireguard package's job.
var testEdgePSKEnvelope = bytes.Repeat([]byte{0xa5}, EdgePSKEnvelopeSize)

const testEdgePSKEpoch = "2026-01-01T00:00:00.000000000Z|2026-01-01T00:00:01.000000000Z"

// serveEdgePSK answers like the control plane's 200: the octet-stream body and
// the three headers the contract requires.
func serveEdgePSK(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Plexsphere-PSK-KID", "nsk-kid-1")
	w.Header().Set("X-Plexsphere-PSK-Epoch", testEdgePSKEpoch)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// serveUplinkAccessKey answers a fetch with body and, when name is not
// empty, the key name header.
func serveUplinkAccessKey(w http.ResponseWriter, body []byte, name string) {
	w.Header().Set("Content-Type", "application/octet-stream")
	if name != "" {
		w.Header().Set("X-Plexsphere-Uplink-Access-Key-Name", name)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// FetchUplinkAccessKey returns the envelope and the name for a body of 60
// and of 284 bytes, the bounds of a 32- and a 256-byte secret.
func TestFetchUplinkAccessKey_Success(t *testing.T) {
	for _, n := range []int{60, 284} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			body := bytes.Repeat([]byte{0xa5}, n)
			var gotPath, gotAuth string
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				gotAuth = r.Header.Get("Authorization")
				gotPath = r.URL.RawPath
				if gotPath == "" {
					gotPath = r.URL.Path
				}
				if r.Method != http.MethodGet {
					t.Errorf("method = %s, want GET", r.Method)
				}
				serveUplinkAccessKey(w, body, "site-2026")
			})

			env, err := client.FetchUplinkAccessKey(context.Background(), "n1", "u/1", "k1")
			if err != nil {
				t.Fatalf("FetchUplinkAccessKey: %v", err)
			}
			if want := "/v1/nodes/n1/uplinks/u%2F1/access-keys/k1"; gotPath != want {
				t.Errorf("path = %s, want %s", gotPath, want)
			}
			if gotAuth != "Bearer test-token" {
				t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer test-token")
			}
			if !bytes.Equal(env.Data, body) {
				t.Error("Data is not the served envelope")
			}
			if env.Name != "site-2026" {
				t.Errorf("Name = %q, want site-2026", env.Name)
			}
		})
	}
}

// A body outside 60 to 284 bytes, or a 200 without the name header, is a
// malformed envelope, and no message quotes a byte of the body.
func TestFetchUplinkAccessKey_MalformedEnvelope(t *testing.T) {
	tests := []struct {
		name string
		body []byte
		key  string
	}{
		{name: "59 bytes", body: bytes.Repeat([]byte("Z"), 59), key: "k"},
		{name: "285 bytes", body: bytes.Repeat([]byte("Z"), 285), key: "k"},
		{name: "empty body", body: nil, key: "k"},
		{name: "missing name header", body: bytes.Repeat([]byte("Z"), 60)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				serveUplinkAccessKey(w, tt.body, tt.key)
			})
			env, err := client.FetchUplinkAccessKey(context.Background(), "n1", "u1", "k1")
			if !errors.Is(err, ErrUplinkAccessKeyEnvelope) {
				t.Fatalf("err = %v, want one wrapping ErrUplinkAccessKeyEnvelope", err)
			}
			if strings.Contains(err.Error(), "ZZ") {
				t.Errorf("err = %q quotes the body", err)
			}
			if env != nil {
				t.Error("an envelope was returned alongside the error")
			}
		})
	}
}

// The operation's own refusals come back as the *APIError the problem body
// describes.
func TestFetchUplinkAccessKey_Refusals(t *testing.T) {
	tests := []struct {
		status int
		code   string
	}{
		{http.StatusNotFound, "uplink_access_key_not_found"},
		{http.StatusServiceUnavailable, "uplink_access_key_unavailable"},
	}
	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(tt.status)
				_, _ = fmt.Fprintf(w, `{"status":%d,"code":%q}`, tt.status, tt.code)
			})
			_, err := client.FetchUplinkAccessKey(context.Background(), "n1", "u1", "k1")
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("err = %v, want *APIError", err)
			}
			if apiErr.StatusCode != tt.status || apiErr.Code != tt.code {
				t.Errorf("APIError = %d %q, want %d %q", apiErr.StatusCode, apiErr.Code, tt.status, tt.code)
			}
		})
	}
}

// serveProxyPassword answers a proxy password fetch with body as the envelope.
func serveProxyPassword(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// FetchProxyPassword returns the envelope of a 29- and of a 284-byte body,
// the bounds of a 1- and a 256-byte password, and refuses an empty, a
// 28-byte and a 285-byte body with an error wrapping
// ErrProxyPasswordEnvelope that quotes no byte of the body.
func TestFetchProxyPassword_EnvelopeSizes(t *testing.T) {
	tests := []struct {
		size   int
		wantOK bool
	}{
		{size: 29, wantOK: true},
		{size: 284, wantOK: true},
		{size: 0},
		{size: 28},
		{size: 285},
	}
	for _, tt := range tests {
		t.Run(strconv.Itoa(tt.size), func(t *testing.T) {
			body := bytes.Repeat([]byte("Z"), tt.size)
			var gotMethod, gotPath, gotAuth string
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				gotMethod, gotAuth = r.Method, r.Header.Get("Authorization")
				gotPath = r.URL.RawPath
				if gotPath == "" {
					gotPath = r.URL.Path
				}
				serveProxyPassword(w, body)
			})

			got, err := client.FetchProxyPassword(context.Background(), "n1", "p/1")
			if gotMethod != http.MethodGet {
				t.Errorf("method = %s, want GET", gotMethod)
			}
			if want := "/v1/nodes/n1/proxy-passwords/p%2F1"; gotPath != want {
				t.Errorf("path = %s, want %s", gotPath, want)
			}
			if gotAuth != "Bearer test-token" {
				t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer test-token")
			}
			if tt.wantOK {
				if err != nil {
					t.Fatalf("FetchProxyPassword: %v", err)
				}
				if !bytes.Equal(got, body) {
					t.Error("the envelope is not the served body")
				}
				return
			}
			if !errors.Is(err, ErrProxyPasswordEnvelope) {
				t.Fatalf("err = %v, want one wrapping ErrProxyPasswordEnvelope", err)
			}
			if strings.Contains(err.Error(), "Z") {
				t.Errorf("err = %q quotes the body", err)
			}
			if got != nil {
				t.Error("an envelope was returned alongside the error")
			}
		})
	}
}

// The operation's own refusals come back as the *APIError the problem body
// describes, and an expired context as context.DeadlineExceeded.
func TestFetchProxyPassword_Refusals(t *testing.T) {
	tests := []struct {
		status int
		code   string
	}{
		{http.StatusNotFound, "proxy_password_not_found"},
		{http.StatusServiceUnavailable, "proxy_password_unavailable"},
	}
	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(tt.status)
				_, _ = fmt.Fprintf(w, `{"status":%d,"code":%q}`, tt.status, tt.code)
			})
			got, err := client.FetchProxyPassword(context.Background(), "n1", "p1")
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("err = %v, want *APIError", err)
			}
			if apiErr.StatusCode != tt.status || apiErr.Code != tt.code {
				t.Errorf("APIError = %d %q, want %d %q", apiErr.StatusCode, apiErr.Code, tt.status, tt.code)
			}
			if got != nil {
				t.Error("an envelope was returned alongside the error")
			}
		})
	}

	t.Run("expired context", func(t *testing.T) {
		var served atomic.Int64
		client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
			served.Add(1)
			serveProxyPassword(w, bytes.Repeat([]byte("Z"), 29))
		})
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		got, err := client.FetchProxyPassword(ctx, "n1", "p1")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want one wrapping context.DeadlineExceeded", err)
		}
		if got != nil {
			t.Error("an envelope was returned alongside the error")
		}
		if n := served.Load(); n != 0 {
			t.Errorf("the control plane served %d fetches, want none", n)
		}
	})
}

func TestFetchEdgePSK_Success(t *testing.T) {
	var gotAuth string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		if r.URL.Path != "/v1/nodes/n1/peers/p1/psk" {
			t.Errorf("path = %s, want /v1/nodes/n1/peers/p1/psk", r.URL.Path)
		}
		serveEdgePSK(w, testEdgePSKEnvelope)
	})

	env, err := client.FetchEdgePSK(context.Background(), "n1", "p1")
	if err != nil {
		t.Fatalf("FetchEdgePSK: %v", err)
	}
	if gotAuth != "Bearer test-token" {
		t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer test-token")
	}
	if !bytes.Equal(env.Data, testEdgePSKEnvelope) {
		t.Error("Data is not the served envelope")
	}
	if env.KID != "nsk-kid-1" {
		t.Errorf("KID = %q, want %q", env.KID, "nsk-kid-1")
	}
	if env.Epoch != testEdgePSKEpoch {
		t.Errorf("Epoch = %q, want %q", env.Epoch, testEdgePSKEpoch)
	}
}

func TestFetchEdgePSK_EnvelopeLength(t *testing.T) {
	for _, n := range []int{59, 61, 0} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				serveEdgePSK(w, bytes.Repeat([]byte{0xa5}, n))
			})
			env, err := client.FetchEdgePSK(context.Background(), "n1", "p1")
			want := fmt.Sprintf("api: fetch edge psk: envelope is %d bytes, want 60", n)
			if err == nil || err.Error() != want {
				t.Fatalf("err = %v, want %q", err, want)
			}
			if env != nil {
				t.Error("an envelope was returned alongside the error")
			}
		})
	}
}

func TestFetchEdgePSK_MissingHeader(t *testing.T) {
	for _, header := range []string{"X-Plexsphere-PSK-KID", "X-Plexsphere-PSK-Epoch"} {
		t.Run(header, func(t *testing.T) {
			client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Plexsphere-PSK-KID", "nsk-kid-1")
				w.Header().Set("X-Plexsphere-PSK-Epoch", testEdgePSKEpoch)
				w.Header().Del(header)
				w.Header().Set("Content-Type", "application/octet-stream")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(testEdgePSKEnvelope)
			})
			_, err := client.FetchEdgePSK(context.Background(), "n1", "p1")
			want := "api: fetch edge psk: response missing " + header
			if err == nil || err.Error() != want {
				t.Fatalf("err = %v, want %q", err, want)
			}
		})
	}
}

func TestFetchEdgePSK_TransportError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	client, err := NewControlPlane(Config{BaseURL: srv.URL}, "1.0.0-test", slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	client.SetAuthToken("test-token")
	srv.Close() // close so the request fails at the transport level

	env, err := client.FetchEdgePSK(context.Background(), "n1", "p1")
	var urlErr *url.Error
	if !errors.As(err, &urlErr) {
		t.Fatalf("err = %v, want *url.Error", err)
	}
	if env != nil {
		t.Error("an envelope was returned alongside the error")
	}
}

func TestFetchEdgePSK_RateLimited(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"status":429,"detail":"per-node edge-PSK fetch rate limit exceeded.","code":"per_node_rate_limited"}`))
	})

	_, err := client.FetchEdgePSK(context.Background(), "n1", "p1")
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("err = %v, want *APIError", err)
	}
	if apiErr.RetryAfter != 7*time.Second {
		t.Errorf("RetryAfter = %v, want 7s", apiErr.RetryAfter)
	}
}

func TestFetchEdgePSK_NotReady(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"status":409,"detail":"an endpoint PSK has not been provisioned yet; retry on the next reconcile.","code":"psk_not_ready"}`))
	})

	_, err := client.FetchEdgePSK(context.Background(), "n1", "p1")
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("err = %v, want *APIError", err)
	}
	if apiErr.StatusCode != http.StatusConflict || apiErr.Code != "psk_not_ready" {
		t.Errorf("APIError = %d %q, want 409 %q", apiErr.StatusCode, apiErr.Code, "psk_not_ready")
	}
}

func TestFetchEdgePSK_PathParametersEscaped(t *testing.T) {
	// Verify both IDs are escaped, so neither can climb out of its segment.
	var gotPath string
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawPath
		if gotPath == "" {
			gotPath = r.URL.Path
		}
		serveEdgePSK(w, testEdgePSKEnvelope)
	})

	if _, err := client.FetchEdgePSK(context.Background(), "../n1", "p1/../../x"); err != nil {
		t.Fatalf("FetchEdgePSK: %v", err)
	}

	const want = "/v1/nodes/..%2Fn1/peers/p1%2F..%2F..%2Fx/psk"
	if gotPath != want {
		t.Errorf("path = %s, want %s", gotPath, want)
	}
}

// While the credential is marked refused, every call that presents the bearer
// must fail locally, before any request reaches the control plane: that is the
// whole point of parking a removed Node.
func TestCredentialRefused_GatesBearerCallsBeforeAnyRequest(t *testing.T) {
	var hits atomic.Int64
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	client.SetCredentialRefused(true)
	ctx := context.Background()

	calls := map[string]func() error{
		"FetchState": func() error {
			_, err := client.FetchState(ctx, "n1")
			return err
		},
		"ReportHandshakes": func() error {
			_, err := client.ReportHandshakes(ctx, "n1", HandshakeReportRequest{})
			return err
		},
		"PutStateReport": func() error {
			_, err := client.PutStateReport(ctx, "n1", "health", NodeStateReportRequest{})
			return err
		},
		"ReportMetrics (ingest)": func() error {
			_, err := client.ReportMetrics(ctx, "n1", []MetricSample{{}})
			return err
		},
		"ConnectSSE": func() error {
			resp, err := client.ConnectSSE(ctx, "n1", "")
			if resp != nil {
				resp.Body.Close()
			}
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			if err := call(); !errors.Is(err, ErrCredentialRefused) {
				t.Errorf("err = %v, want ErrCredentialRefused", err)
			}
		})
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("HTTP handler hit %d times, want 0", n)
	}
}

// The heartbeat is the probe that decides when the mark is lifted, and
// registration carries no bearer, so the gate lets both through.
func TestCredentialRefused_HeartbeatAndRegisterPassTheGate(t *testing.T) {
	var mu sync.Mutex
	auth := map[string]string{}
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auth[r.URL.Path] = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/register" {
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(RegisterResponse{NodeID: "n1", MeshIP: "10.0.0.1"})
			return
		}
		_, _ = w.Write([]byte(`{}`))
	})
	client.SetCredentialRefused(true)

	if _, err := client.Heartbeat(context.Background(), "n1", HeartbeatRequest{}); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if _, err := client.Register(context.Background(), RegisterRequest{ProjectID: "p"}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if got, ok := auth["/v1/nodes/n1/heartbeat"]; !ok || got != "Bearer test-token" {
		t.Errorf("heartbeat Authorization = %q (sent %v), want %q", got, ok, "Bearer test-token")
	}
	if got, ok := auth["/v1/register"]; !ok || got != "" {
		t.Errorf("register Authorization = %q (sent %v), want empty", got, ok)
	}
}

func TestCredentialRefused_ClearingTheMarkReopensTheGate(t *testing.T) {
	var gotAuth string
	var hits int
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	})

	if client.CredentialRefused() {
		t.Fatal("CredentialRefused() = true on a new client, want false")
	}
	if _, err := client.FetchState(context.Background(), "n1"); err != nil {
		t.Fatalf("FetchState on a new client: %v", err)
	}
	if hits != 1 {
		t.Fatalf("hits after the first pull = %d, want 1", hits)
	}

	client.SetCredentialRefused(true)
	if _, err := client.FetchState(context.Background(), "n1"); !errors.Is(err, ErrCredentialRefused) {
		t.Fatalf("FetchState while refused: err = %v, want ErrCredentialRefused", err)
	}
	if hits != 1 {
		t.Fatalf("hits while refused = %d, want 1", hits)
	}

	client.SetCredentialRefused(false)
	if client.CredentialRefused() {
		t.Error("CredentialRefused() = true after clearing the mark, want false")
	}
	if _, err := client.FetchState(context.Background(), "n1"); err != nil {
		t.Fatalf("FetchState after clearing the mark: %v", err)
	}
	if hits != 2 {
		t.Errorf("hits after clearing the mark = %d, want 2", hits)
	}
	if gotAuth != "Bearer test-token" {
		t.Errorf("Authorization after clearing the mark = %q, want %q", gotAuth, "Bearer test-token")
	}
}

// The gate is local; it must not change what a real 401 from the control plane
// looks like to its callers, and the two errors must not match each other.
func TestCredentialRefused_DistinctFromAControlPlane401(t *testing.T) {
	client, _ := newEndpointTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"type":"about:blank","title":"Unauthorized","status":401,"code":"nsk_invalid"}`))
	})

	_, err := client.FetchState(context.Background(), "n1")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized || apiErr.Code != "nsk_invalid" {
		t.Fatalf("err = %v, want the control plane's 401 nsk_invalid", err)
	}
	if !errors.Is(err, ErrUnauthorized) {
		t.Errorf("errors.Is(err, ErrUnauthorized) = false, want true")
	}
	if errors.Is(err, ErrCredentialRefused) {
		t.Errorf("errors.Is(err, ErrCredentialRefused) = true, want false")
	}
	if errors.Is(ErrCredentialRefused, ErrUnauthorized) {
		t.Errorf("errors.Is(ErrCredentialRefused, ErrUnauthorized) = true, want false")
	}
}
