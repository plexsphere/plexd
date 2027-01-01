package mockapi_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"
	"go.uber.org/goleak"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/plexsphere/plexd/internal/agentsettings"
	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/dnssd"
	"github.com/plexsphere/plexd/internal/nodeapi"
	"github.com/plexsphere/plexd/internal/proxytest"
	"github.com/plexsphere/plexd/internal/tunnel"
	"github.com/plexsphere/plexd/test/e2e/mockapi"
)

// withBearerEnvelope serves the mock behind a shim that stamps the node's
// bearer envelope on any request that arrives without one. The mock refuses
// authenticated routes that do not present it, and these tests are about the
// handlers behind that gate, not about the credential — a test that means to
// exercise the gate itself serves srv.Handler() directly and sets (or omits)
// the header it wants.
func withBearerEnvelope(srv *mockapi.Server) http.Handler {
	gated := srv.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			r.Header.Set("Authorization", "Bearer "+srv.BearerEnvelope())
		}
		gated.ServeHTTP(w, r)
	})
}

func newTestServer(t *testing.T) (*mockapi.Server, *httptest.Server) {
	t.Helper()
	srv := mockapi.New()
	ts := httptest.NewServer(withBearerEnvelope(srv))
	t.Cleanup(ts.Close)
	return srv, ts
}

// Register contract fixtures (issue #18). These mirror the mock's unexported
// constants; the mock package is imported as an external test package.
const (
	testMockProjectID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0"
	testMockNodeID    = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3"
	testNodeToken     = "psb_test_e2eproject_node_aaaaaaaaaaaaaaaaaaaaaa"
	testValidPubKey   = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
)

// registerBody is a valid new-contract JSON body for POST /v1/register.
const registerBody = `{"project_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0","resource_handle":"edge-router-01","bootstrap_token":"psb_test_e2eproject_node_aaaaaaaaaaaaaaaaaaaaaa","nonce":"11111111-1111-4111-8111-111111111111","public_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}`

// nonceCounter yields unique nonces for register tests that need distinct ones.
var nonceCounter atomic.Uint64

// freshNonce returns a unique, canonically-shaped UUID nonce.
func freshNonce() string {
	n := nonceCounter.Add(1)
	return fmt.Sprintf("%08x-0000-4000-8000-%012x", n, n)
}

// validRegisterFields returns a mutable map of valid register request fields,
// including a fresh nonce.
func validRegisterFields() map[string]any {
	return map[string]any{
		"project_id":      testMockProjectID,
		"resource_handle": "edge-router-01",
		"bootstrap_token": testNodeToken,
		"nonce":           freshNonce(),
		"public_key":      testValidPubKey,
	}
}

// validHexChecksum is a shape-valid 64-char lowercase hex SHA-256 digest.
var validHexChecksum = strings.Repeat("ab", 32)

// validHeartbeatBody builds a contract-valid heartbeat request body with a
// fresh client_now so it never trips the mock's clock-skew check. nat_summary
// is an empty object, matching what the agent sends before NAT discovery.
func validHeartbeatBody() string {
	return fmt.Sprintf(
		`{"client_now":%q,"binary_checksum":%q,"binary_version":"1.2.3","nat_summary":{}}`,
		time.Now().UTC().Format(time.RFC3339),
		validHexChecksum,
	)
}

// validEndpointBody builds a contract-valid endpoint request body with a fresh
// reported_at so it never trips the mock's clock-skew check.
func validEndpointBody() string {
	return fmt.Sprintf(
		`{"endpoint":"203.0.113.10:51820","nat_type":"full_cone","reported_at":%q}`,
		time.Now().UTC().Format(time.RFC3339),
	)
}

// Test body constants for new endpoints.
const (
	keyRotateKey  = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
	keyRotateBody = `{"new_public_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="}`
	// capabilitiesBody is a contract-valid capability manifest: the flat
	// binary_version / binary_checksum pair the handler requires, with the
	// digest in the wire form (32 bytes, standard-padded base64).
	capabilitiesBody = `{"binary_version":"v1.2.3","binary_checksum":"f39/f39/f39/f39/f39/f39/f39/f39/f39/f39/f38="}`
	reportBody       = `{"value":"cpu ok","workload_tag":"web"}`
	metricsBatchBody = `[{"group":"node_resources","name":"cpu.load","value":0.5,"timestamp":"2025-01-01T00:00:00Z"}]`
	logsBatchBody    = `{"severity":"info","unit":"main","message":"started","timestamp":"2025-01-01T00:00:00Z"}`
	auditBatchBody   = `{"source":"auditd","action":"execve","outcome":"success","timestamp":"2025-01-01T00:00:00Z"}`
	// wireDigest is a 32-byte SHA-256 digest in the wire form the contract's
	// checksum fields carry.
	wireDigest             = `f39/f39/f39/f39/f39/f39/f39/f39/f39/f39/f38=`
	integrityViolationBody = `{"violations":[{"kind":"binary_checksum","detected_by":"startup_scan",` +
		`"artifact_id":"/usr/local/bin/plexd","observed_checksum":"` + wireDigest + `",` +
		`"expected_checksum":"` + wireDigest + `"}]}`
)

// doRequest creates and sends an HTTP request with the given method, url, and body.
func doRequest(t *testing.T, method, url, body string) *http.Response {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		t.Fatalf("create %s request: %v", method, err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	return resp
}

// getAssertions fetches counters from the /test/assertions HTTP endpoint.
func getAssertions(t *testing.T, baseURL string) mockapi.AssertionCounters {
	t.Helper()
	resp, err := http.Get(baseURL + "/test/assertions")
	if err != nil {
		t.Fatalf("GET /test/assertions: %v", err)
	}
	defer resp.Body.Close()
	var a mockapi.AssertionCounters
	if err := json.NewDecoder(resp.Body).Decode(&a); err != nil {
		t.Fatalf("decode assertions: %v", err)
	}
	return a
}

// getCapturedBody fetches the last captured request body for the given endpoint
// key via GET /test/last-request/{endpoint} and returns the raw bytes.
func getCapturedBody(t *testing.T, baseURL, endpoint string) []byte {
	t.Helper()
	resp, err := http.Get(baseURL + "/test/last-request/" + endpoint)
	if err != nil {
		t.Fatalf("GET last-request/%s: %v", endpoint, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET last-request/%s status = %d, want %d", endpoint, resp.StatusCode, http.StatusOK)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read last-request/%s body: %v", endpoint, err)
	}
	return data
}

// localCounterFields contains the JSON field names of local endpoint counters
// that are only incremented via the TLS handler (not the main HTTP mux).
var localCounterFields = map[string]bool{
	"LocalMetricsCount": true,
	"LocalLogsCount":    true,
	"LocalAuditCount":   true,
}

// statefulCounterFields contains counters whose value depends on server state
// beyond a simple per-call increment, so they are exempt from the uniform
// non-zero pass in assertAllCountersEqual. KeyRotateCount advances only on a
// completing rotation, which n identical unarmed submissions cannot reach.
// ExecutionUploadCount advances only through the presign-then-PUT leg, which the
// flat fan-out does not drive uniformly. SecretsRateLimitedCount advances only
// while the secret rate limit is armed, which the flat fan-out never arms, and
// RegisterRateLimitedCount only while the token rate limit of
// POST /test/configure-register is armed, which it never arms either.
// EventsRequestCount advances only on GET .../events, which the flat fan-out
// never opens. UnauthorizedCount advances only when the bearer gate refuses a
// request, and a run in which it moves at all is a failing run — the tests that
// drive it assert on it directly. SessionActivityRejectedCount advances only on
// a liveness refusal, which a fan-out posting to a seeded live session never
// draws. The three SessionConnection counters advance only through a relay
// that POST /test/session-connect opened, which the flat fan-out never opens.
// NoncedPullCount advances only on a pull that carries a nonce, which the flat
// fan-out never sends.
var statefulCounterFields = map[string]bool{
	"KeyRotateCount":                 true,
	"ExecutionUploadCount":           true,
	"SecretsRateLimitedCount":        true,
	"RegisterRateLimitedCount":       true,
	"EventsRequestCount":             true,
	"UnauthorizedCount":              true,
	"SessionActivityRejectedCount":   true,
	"SessionConnectionCount":         true,
	"SessionConnectionRejectedCount": true,
	"SessionConnectionTimeoutCount":  true,
	"NoncedPullCount":                true,
}

// assertAllCountersEqual checks that every field in the AssertionCounters struct
// equals the expected value. Useful for InitialZero and ConcurrentCounters tests.
// Fields in localCounterFields and statefulCounterFields are excluded from this
// check when want != 0 (the former are only incremented via the TLS handler; the
// latter never reach a uniform count).
func assertAllCountersEqual(t *testing.T, a mockapi.AssertionCounters, want int64) {
	t.Helper()
	v := reflect.ValueOf(a)
	typ := v.Type()
	for i := 0; i < v.NumField(); i++ {
		name := typ.Field(i).Name
		if want != 0 && (localCounterFields[name] || statefulCounterFields[name]) {
			continue
		}
		got := v.Field(i).Int()
		if got != want {
			t.Errorf("%s = %d, want %d", name, got, want)
		}
	}
}

// makeEnvelope creates an Envelope with the given event type and ID.
func makeEnvelope(eventType, eventID string, payload json.RawMessage) api.Envelope {
	return api.Envelope{
		Type:      eventType,
		ID:        eventID,
		IssuedAt:  time.Now().UTC(),
		Payload:   payload,
		Signature: "sig-" + eventID,
	}
}

// connectSSE opens an SSE connection to /v1/nodes/{nodeID}/events and returns
// the response. The caller must close resp.Body. The context timeout controls
// the connection lifetime.
func connectSSE(t *testing.T, baseURL, nodeID string, timeout time.Duration) *http.Response {
	t.Helper()
	return connectSSECursor(t, baseURL, nodeID, "", timeout)
}

// connectSSECursor opens an SSE connection, optionally seeding a Last-Event-ID
// cursor (sent only when non-empty). The caller must close resp.Body. The mock
// flushes the 200 headers only after registering the client, so once this
// returns a subsequent broadcast is guaranteed to reach the live stream.
func connectSSECursor(t *testing.T, baseURL, nodeID, lastEventID string, timeout time.Duration) *http.Response {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/nodes/"+nodeID+"/events", nil)
	if err != nil {
		t.Fatalf("create SSE request: %v", err)
	}
	req.Header.Set("Accept", "text/event-stream")
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET events: %v", err)
	}
	return resp
}

// sseFrames reads complete SSE event frames from a stream body in a single
// background goroutine, forwarding each frame (the text up to and including its
// terminating blank line) on a channel. One reader per body keeps reads
// race-free; the channel closes when the body errors or is closed.
type sseFrames struct {
	ch chan string
}

// startSSEFrames begins reading SSE frames from body. Keep-alive comment lines
// (":"-prefixed) are folded into the next frame, which is harmless when tests
// use a long keep-alive interval.
func startSSEFrames(body io.Reader) *sseFrames {
	f := &sseFrames{ch: make(chan string, 128)}
	go func() {
		defer close(f.ch)
		r := bufio.NewReader(body)
		var b strings.Builder
		for {
			line, err := r.ReadString('\n')
			b.WriteString(line)
			if line == "\n" || line == "\r\n" {
				f.ch <- b.String()
				b.Reset()
			}
			if err != nil {
				return
			}
		}
	}()
	return f
}

// next returns the next SSE frame, or "" and false if the timeout elapses or the
// stream ended before a frame arrived.
func (f *sseFrames) next(timeout time.Duration) (string, bool) {
	select {
	case frame, ok := <-f.ch:
		return frame, ok
	case <-time.After(timeout):
		return "", false
	}
}

// sseFrameID extracts the integer id from an SSE frame's "id:" line.
func sseFrameID(t *testing.T, frame string) uint64 {
	t.Helper()
	for _, line := range strings.Split(frame, "\n") {
		if after, ok := strings.CutPrefix(line, "id:"); ok {
			n, err := strconv.ParseUint(strings.TrimSpace(after), 10, 64)
			if err != nil {
				t.Fatalf("parse frame id from %q: %v", line, err)
			}
			return n
		}
	}
	t.Fatalf("frame has no id line: %q", frame)
	return 0
}

// sseFrameEnvelope decodes the api.Envelope carried on an SSE frame's "data:"
// lines.
func sseFrameEnvelope(t *testing.T, frame string) api.Envelope {
	t.Helper()
	var data strings.Builder
	for _, line := range strings.Split(frame, "\n") {
		if after, ok := strings.CutPrefix(line, "data:"); ok {
			data.WriteString(strings.TrimPrefix(after, " "))
		}
	}
	var env api.Envelope
	if err := json.Unmarshal([]byte(data.String()), &env); err != nil {
		t.Fatalf("decode envelope from frame %q: %v", frame, err)
	}
	return env
}

// ---------------------------------------------------------------------------
// GET /v1/health (unauthenticated liveness)
// ---------------------------------------------------------------------------

func TestHealth_ReturnsStatusShape(t *testing.T) {
	_, ts := newTestServer(t)

	// No Authorization header: the health endpoint is unauthenticated.
	req, err := http.NewRequest(http.MethodGet, ts.URL+"/v1/health", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/health: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/json")
	}

	var body struct {
		Status string              `json:"status"`
		Checks []map[string]string `json:"checks"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Status != "ok" {
		t.Errorf("status = %q, want %q", body.Status, "ok")
	}
	if len(body.Checks) == 0 {
		t.Fatal("checks is empty, want at least one entry")
	}
	for _, key := range []string{"name", "status", "detail"} {
		if _, ok := body.Checks[0][key]; !ok {
			t.Errorf("checks[0] missing key %q", key)
		}
	}
}

func TestHealth_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Post(ts.URL+"/v1/health", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /v1/health: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

// ---------------------------------------------------------------------------
// POST /v1/register
// ---------------------------------------------------------------------------

func TestRegister_ReturnsFixtureAndCounterViaHTTP(t *testing.T) {
	_, ts := newTestServer(t)

	// Call register twice with fresh nonces (each nonce is single-use).
	for i := 0; i < 2; i++ {
		body, err := json.Marshal(validRegisterFields())
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		resp, err := http.Post(ts.URL+"/v1/register", "application/json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatalf("POST /v1/register #%d: %v", i+1, err)
		}

		if resp.StatusCode != http.StatusCreated {
			resp.Body.Close()
			t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusCreated)
		}

		var reg api.RegisterResponse
		if err := json.NewDecoder(resp.Body).Decode(&reg); err != nil {
			resp.Body.Close()
			t.Fatalf("decode: %v", err)
		}
		resp.Body.Close()

		// Verify every response field on the first call.
		if i == 0 {
			if reg.NodeID != testMockNodeID {
				t.Errorf("NodeID = %q, want %q", reg.NodeID, testMockNodeID)
			}
			if reg.MeshIP != "10.99.0.1" {
				t.Errorf("MeshIP = %q, want %q", reg.MeshIP, "10.99.0.1")
			}
			if reg.SigningPublicKey == "" {
				t.Error("SigningPublicKey is empty")
			}
			if reg.SigningKeyID != "did:web:plexsphere.com#key-e2e" {
				t.Errorf("SigningKeyID = %q, want %q", reg.SigningKeyID, "did:web:plexsphere.com#key-e2e")
			}
			if len(reg.NSK) != 44 {
				t.Errorf("len(NSK) = %d, want 44 (standard-padded base64)", len(reg.NSK))
			}
			if reg.DomainMeshCIDR != "10.99.0.0/24" {
				t.Errorf("DomainMeshCIDR = %q, want %q", reg.DomainMeshCIDR, "10.99.0.0/24")
			}
			if len(reg.PeerSnapshot) != 2 {
				t.Fatalf("len(PeerSnapshot) = %d, want 2", len(reg.PeerSnapshot))
			}
			for _, p := range reg.PeerSnapshot {
				if p.NodeID == "" || p.PublicKey == "" || p.MeshIP == "" {
					t.Errorf("peer %q has empty required fields", p.NodeID)
				}
			}
			// The first peer has a fallback endpoint; the second does not.
			if reg.PeerSnapshot[0].FallbackEndpoint == "" {
				t.Error("PeerSnapshot[0].FallbackEndpoint is empty, want set")
			}
			if reg.PeerSnapshot[1].FallbackEndpoint != "" {
				t.Errorf("PeerSnapshot[1].FallbackEndpoint = %q, want empty", reg.PeerSnapshot[1].FallbackEndpoint)
			}
		}
	}

	// Verify registration_count is 2 via /test/assertions HTTP endpoint.
	a := getAssertions(t, ts.URL)
	if a.RegisterCount != 2 {
		t.Errorf("registration_count = %d, want 2", a.RegisterCount)
	}
}

func TestRegister_InvalidBody_Returns400(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Post(ts.URL+"/v1/register", "application/json", strings.NewReader("not-json"))
	if err != nil {
		t.Fatalf("POST /v1/register: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/problem+json")
	}
}

func TestRegister_DenialTaxonomy(t *testing.T) {
	longStr := strings.Repeat("a", 4097)
	// 43 'A' + '=' decodes to 32 zero bytes: a shape-valid but forbidden key.
	zeroKey := strings.Repeat("A", 43) + "="

	tests := []struct {
		name       string
		rawBody    string // used verbatim when non-empty (undecodable body case)
		mutate     func(map[string]any)
		wantStatus int
		wantCode   string // "" means the code member must be absent
	}{
		{name: "invalid_body", rawBody: "not-json", wantStatus: http.StatusBadRequest},
		{name: "empty_bootstrap_token", mutate: func(m map[string]any) { m["bootstrap_token"] = "" }, wantStatus: http.StatusUnprocessableEntity},
		{name: "empty_nonce", mutate: func(m map[string]any) { m["nonce"] = "" }, wantStatus: http.StatusUnprocessableEntity},
		{name: "empty_resource_handle", mutate: func(m map[string]any) { m["resource_handle"] = "" }, wantStatus: http.StatusUnprocessableEntity},
		{name: "zero_project_id", mutate: func(m map[string]any) { m["project_id"] = "00000000-0000-0000-0000-000000000000" }, wantStatus: http.StatusUnprocessableEntity},
		{name: "non_uuid_project_id", mutate: func(m map[string]any) { m["project_id"] = "not-a-uuid" }, wantStatus: http.StatusUnprocessableEntity},
		{name: "field_too_long", mutate: func(m map[string]any) { m["requested_resource_id"] = longStr }, wantStatus: http.StatusUnprocessableEntity},
		{name: "public_key_bad_shape", mutate: func(m map[string]any) { m["public_key"] = "short" }, wantStatus: http.StatusBadRequest, wantCode: "public_key_invalid"},
		{name: "public_key_all_zero", mutate: func(m map[string]any) { m["public_key"] = zeroKey }, wantStatus: http.StatusBadRequest, wantCode: "public_key_invalid"},
		{name: "malformed_token", mutate: func(m map[string]any) { m["bootstrap_token"] = "not-a-psb-token" }, wantStatus: http.StatusForbidden},
		{name: "kind_mismatch", mutate: func(m map[string]any) { m["bootstrap_token"] = "psb_test_e2eproject_bridge_aaaaaaaaaaaaaaaaaaaaaa" }, wantStatus: http.StatusForbidden, wantCode: "kind_mismatch"},
		{name: "token_consumed", mutate: func(m map[string]any) { m["bootstrap_token"] = "psb_test_e2eproject_node_consumedaaaaaaaaaaaaaa" }, wantStatus: http.StatusForbidden, wantCode: "token_consumed"},
		{name: "token_expired", mutate: func(m map[string]any) { m["bootstrap_token"] = "psb_test_e2eproject_node_expiredaaaaaaaaaaaaaaa" }, wantStatus: http.StatusForbidden, wantCode: "token_expired"},
		{name: "token_revoked", mutate: func(m map[string]any) { m["bootstrap_token"] = "psb_test_e2eproject_node_revokedaaaaaaaaaaaaaaa" }, wantStatus: http.StatusForbidden, wantCode: "token_revoked"},
		{name: "project_mismatch", mutate: func(m map[string]any) { m["project_id"] = "11111111-1111-1111-1111-111111111111" }, wantStatus: http.StatusForbidden, wantCode: "project_mismatch"},
		{name: "resource_not_found", mutate: func(m map[string]any) { m["resource_handle"] = "unknown-resource" }, wantStatus: http.StatusNotFound, wantCode: "resource_not_found"},
		{name: "pool_exhausted", mutate: func(m map[string]any) { m["resource_handle"] = "exhausted-pool" }, wantStatus: http.StatusServiceUnavailable, wantCode: "pool_exhausted"},
		{name: "subrange_exhausted", mutate: func(m map[string]any) { m["resource_handle"] = "exhausted-subrange" }, wantStatus: http.StatusServiceUnavailable, wantCode: "subrange_exhausted"},
		{name: "allocator_contention", mutate: func(m map[string]any) { m["resource_handle"] = "contended-allocator" }, wantStatus: http.StatusServiceUnavailable, wantCode: "allocator_contention"},
		{name: "boom_internal", mutate: func(m map[string]any) { m["resource_handle"] = "boom-internal" }, wantStatus: http.StatusInternalServerError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			body := tt.rawBody
			if body == "" {
				m := validRegisterFields()
				if tt.mutate != nil {
					tt.mutate(m)
				}
				b, err := json.Marshal(m)
				if err != nil {
					t.Fatalf("marshal: %v", err)
				}
				body = string(b)
			}

			resp := doRequest(t, http.MethodPost, ts.URL+"/v1/register", body)
			defer resp.Body.Close()

			if resp.StatusCode != tt.wantStatus {
				t.Errorf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}
			if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
				t.Errorf("Content-Type = %q, want %q", ct, "application/problem+json")
			}

			var problem map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			// RFC 9457 required members.
			for _, member := range []string{"type", "title", "status", "detail", "instance", "correlation_id"} {
				if _, ok := problem[member]; !ok {
					t.Errorf("problem missing required member %q", member)
				}
			}
			if got := resp.Header.Get("X-Correlation-Id"); got == "" || problem["correlation_id"] != got {
				t.Errorf("X-Correlation-Id header = %q, want the correlation_id member %v", got, problem["correlation_id"])
			}
			if tt.wantCode == "" {
				if _, ok := problem["code"]; ok {
					t.Errorf("problem should omit code member, got %v", problem["code"])
				}
			} else if problem["code"] != tt.wantCode {
				t.Errorf("code = %v, want %q", problem["code"], tt.wantCode)
			}
		})
	}
}

func TestRegister_NonceCollision(t *testing.T) {
	_, ts := newTestServer(t)

	m := validRegisterFields()
	nonce := freshNonce()
	m["nonce"] = nonce
	body, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	// First registration with the nonce succeeds.
	resp := doRequest(t, http.MethodPost, ts.URL+"/v1/register", string(body))
	if resp.StatusCode != http.StatusCreated {
		resp.Body.Close()
		t.Fatalf("first register status = %d, want %d", resp.StatusCode, http.StatusCreated)
	}
	resp.Body.Close()

	// Replaying the same nonce is rejected with nonce_collision.
	resp = doRequest(t, http.MethodPost, ts.URL+"/v1/register", string(body))
	if resp.StatusCode != http.StatusForbidden {
		resp.Body.Close()
		t.Fatalf("replay status = %d, want %d", resp.StatusCode, http.StatusForbidden)
	}
	var problem map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	resp.Body.Close()
	if problem["code"] != "nonce_collision" {
		t.Errorf("replay code = %v, want %q", problem["code"], "nonce_collision")
	}

	// A different nonce succeeds again — only the used nonce is blocked.
	m["nonce"] = freshNonce()
	body2, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	resp = doRequest(t, http.MethodPost, ts.URL+"/v1/register", string(body2))
	if resp.StatusCode != http.StatusCreated {
		resp.Body.Close()
		t.Fatalf("fresh-nonce status = %d, want %d", resp.StatusCode, http.StatusCreated)
	}
	resp.Body.Close()
}

func TestRegister_DeniedRequestDoesNotConsumeNonce(t *testing.T) {
	_, ts := newTestServer(t)
	nonce := freshNonce()

	// A 404 denial (unknown resource) must NOT record the nonce.
	m := validRegisterFields()
	m["nonce"] = nonce
	m["resource_handle"] = "unknown-resource"
	body, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	resp := doRequest(t, http.MethodPost, ts.URL+"/v1/register", string(body))
	if resp.StatusCode != http.StatusNotFound {
		resp.Body.Close()
		t.Fatalf("denied status = %d, want %d", resp.StatusCode, http.StatusNotFound)
	}
	resp.Body.Close()

	// Reusing the same nonce on an otherwise-valid request now succeeds.
	m2 := validRegisterFields()
	m2["nonce"] = nonce
	body2, err := json.Marshal(m2)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	resp = doRequest(t, http.MethodPost, ts.URL+"/v1/register", string(body2))
	if resp.StatusCode != http.StatusCreated {
		resp.Body.Close()
		t.Fatalf("reuse-after-denial status = %d, want %d", resp.StatusCode, http.StatusCreated)
	}
	resp.Body.Close()
}

func TestRegister_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/v1/register")
	if err != nil {
		t.Fatalf("GET /v1/register: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

// postRegister sends a register body built from m and returns the response.
func postRegister(t *testing.T, baseURL string, m map[string]any) *http.Response {
	t.Helper()
	body, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return doRequest(t, http.MethodPost, baseURL+"/v1/register", string(body))
}

// An armed token rate limit refuses exactly the next N valid registrations
// with the control plane's 429 token_rate_limited and the armed Retry-After,
// and like the control plane it records nothing: the refused nonce succeeds
// once the budget is spent. A token-state denial comes first and spends none.
func TestRegister_RateLimit(t *testing.T) {
	_, ts := newTestServer(t)

	cfg := doRequest(t, http.MethodPost, ts.URL+"/test/configure-register", `{"rate_limit_next":2,"retry_after_seconds":7}`)
	cfg.Body.Close()
	if cfg.StatusCode != http.StatusNoContent {
		t.Fatalf("configure-register status = %d, want %d", cfg.StatusCode, http.StatusNoContent)
	}

	assertLimited := func(t *testing.T, i int, m map[string]any) {
		t.Helper()
		resp := postRegister(t, ts.URL, m)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("registration %d status = %d, want %d", i, resp.StatusCode, http.StatusTooManyRequests)
		}
		if got := resp.Header.Get("Retry-After"); got != "7" {
			t.Errorf("registration %d Retry-After = %q, want %q", i, got, "7")
		}
		if code := problemCode(t, resp); code != "token_rate_limited" {
			t.Errorf("registration %d code = %q, want %q", i, code, "token_rate_limited")
		}
	}

	first := validRegisterFields()
	assertLimited(t, 1, first)

	consumed := validRegisterFields()
	consumed["bootstrap_token"] = "psb_test_e2eproject_node_consumedaaaaaaaaaaaaaa"
	resp := postRegister(t, ts.URL, consumed)
	if resp.StatusCode != http.StatusForbidden {
		resp.Body.Close()
		t.Fatalf("consumed-token status = %d, want %d", resp.StatusCode, http.StatusForbidden)
	}
	if code := problemCode(t, resp); code != "token_consumed" {
		t.Errorf("consumed-token code = %q, want %q", code, "token_consumed")
	}
	resp.Body.Close()

	assertLimited(t, 2, validRegisterFields())

	resp = postRegister(t, ts.URL, first)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("registration with the first refused nonce after the budget: status = %d, want %d", resp.StatusCode, http.StatusCreated)
	}

	if got := getAssertions(t, ts.URL).RegisterRateLimitedCount; got != 2 {
		t.Errorf("registration_rate_limited_count = %d, want 2", got)
	}

	t.Run("never armed", func(t *testing.T) {
		_, fresh := newTestServer(t)
		resp := postRegister(t, fresh.URL, validRegisterFields())
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusCreated)
		}
		if got := getAssertions(t, fresh.URL).RegisterRateLimitedCount; got != 0 {
			t.Errorf("registration_rate_limited_count = %d, want 0", got)
		}
	})
}

// POST /test/configure-register decodes strictly. A body it refuses, and an
// empty object, arm nothing.
func TestConfigureRegister_Validation(t *testing.T) {
	_, ts := newTestServer(t)

	for _, tt := range []struct {
		name, body string
		want       int
	}{
		{"empty object", `{}`, http.StatusNoContent},
		{"zero-length body", "", http.StatusBadRequest},
		{"unknown field", `{"rate_limit_next":1,"retry_after":5}`, http.StatusBadRequest},
		{"not JSON", `rate_limit_next=1`, http.StatusBadRequest},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-register", tt.body)
			resp.Body.Close()
			if resp.StatusCode != tt.want {
				t.Errorf("status = %d, want %d", resp.StatusCode, tt.want)
			}
		})
	}

	resp := postRegister(t, ts.URL, validRegisterFields())
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Errorf("register status after the refused bodies = %d, want %d (nothing armed)", resp.StatusCode, http.StatusCreated)
	}
	if got := getAssertions(t, ts.URL).RegisterRateLimitedCount; got != 0 {
		t.Errorf("registration_rate_limited_count = %d, want 0", got)
	}

	wrong, err := http.Get(ts.URL + "/test/configure-register")
	if err != nil {
		t.Fatalf("GET /test/configure-register: %v", err)
	}
	wrong.Body.Close()
	if wrong.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET status = %d, want %d", wrong.StatusCode, http.StatusMethodNotAllowed)
	}
}

// ---------------------------------------------------------------------------
// POST /v1/nodes/{id}/heartbeat
// ---------------------------------------------------------------------------

func TestHeartbeat_ReturnsReconcileTrueAndCounterIncrements(t *testing.T) {
	_, ts := newTestServer(t)

	// Call heartbeat 3 times.
	for i := 0; i < 3; i++ {
		resp, err := http.Post(ts.URL+"/v1/nodes/node-1/heartbeat", "application/json", strings.NewReader(validHeartbeatBody()))
		if err != nil {
			t.Fatalf("POST heartbeat #%d: %v", i+1, err)
		}

		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
		}

		var hb api.HeartbeatResponse
		if err := json.NewDecoder(resp.Body).Decode(&hb); err != nil {
			resp.Body.Close()
			t.Fatalf("decode: %v", err)
		}
		resp.Body.Close()

		if hb.AcceptedAt.IsZero() {
			t.Errorf("call #%d: AcceptedAt is zero, want a fresh timestamp", i+1)
		}
		if !hb.Reconcile {
			t.Errorf("call #%d: Reconcile = false, want true", i+1)
		}
		if hb.RotateKeys {
			t.Errorf("call #%d: RotateKeys = true, want false", i+1)
		}
	}

	// Verify heartbeat_count is 3 via /test/assertions.
	a := getAssertions(t, ts.URL)
	if a.HeartbeatCount != 3 {
		t.Errorf("heartbeat_count = %d, want 3", a.HeartbeatCount)
	}
}

func TestHeartbeat_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/v1/nodes/node-1/heartbeat")
	if err != nil {
		t.Fatalf("GET heartbeat: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

func TestHeartbeat_AcceptsAnyNodeID(t *testing.T) {
	_, ts := newTestServer(t)

	for _, id := range []string{"node-1", "node-2", "node-abc"} {
		resp, err := http.Post(ts.URL+"/v1/nodes/"+id+"/heartbeat", "application/json", strings.NewReader(validHeartbeatBody()))
		if err != nil {
			t.Fatalf("POST heartbeat %s: %v", id, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Errorf("heartbeat %s: status = %d, want %d", id, resp.StatusCode, http.StatusOK)
		}
		resp.Body.Close()
	}
}

func TestHeartbeat_DenialTaxonomy(t *testing.T) {
	const path = "/v1/nodes/node-1/heartbeat"
	base64Checksum := base64.StdEncoding.EncodeToString(make([]byte, 32))

	tests := []struct {
		name       string
		mutate     func(map[string]any)
		wantStatus int
		wantCode   string // asserted for rejections (wantStatus != 200)
	}{
		{name: "unknown_field", mutate: func(m map[string]any) { m["surprise"] = "x" }, wantStatus: http.StatusBadRequest, wantCode: "malformed_heartbeat_request"},
		{name: "nat_summary_null", mutate: func(m map[string]any) { m["nat_summary"] = nil }, wantStatus: http.StatusBadRequest, wantCode: "malformed_heartbeat_request"},
		{name: "client_now_ahead", mutate: func(m map[string]any) { m["client_now"] = time.Now().UTC().Add(61 * time.Second).Format(time.RFC3339) }, wantStatus: http.StatusBadRequest, wantCode: "clock_skew"},
		{name: "client_now_behind", mutate: func(m map[string]any) { m["client_now"] = time.Now().UTC().Add(-61 * time.Second).Format(time.RFC3339) }, wantStatus: http.StatusBadRequest, wantCode: "clock_skew"},
		{name: "malformed_checksum", mutate: func(m map[string]any) { m["binary_checksum"] = "zz" }, wantStatus: http.StatusBadRequest, wantCode: "binary_checksum_empty"},
		{name: "blank_version", mutate: func(m map[string]any) { m["binary_version"] = "   " }, wantStatus: http.StatusBadRequest, wantCode: "binary_version_empty"},
		// Both checksum wire forms are accepted.
		{name: "base64_checksum_accepted", mutate: func(m map[string]any) { m["binary_checksum"] = base64Checksum }, wantStatus: http.StatusOK},
		{name: "fully_valid", mutate: nil, wantStatus: http.StatusOK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			m := map[string]any{
				"client_now":      time.Now().UTC().Format(time.RFC3339),
				"binary_checksum": validHexChecksum,
				"binary_version":  "1.2.3",
				"nat_summary":     map[string]any{},
			}
			if tt.mutate != nil {
				tt.mutate(m)
			}
			body, err := json.Marshal(m)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}

			resp := doRequest(t, http.MethodPost, ts.URL+path, string(body))
			defer resp.Body.Close()

			if resp.StatusCode != tt.wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}

			if tt.wantStatus == http.StatusOK {
				var hb api.HeartbeatResponse
				if err := json.NewDecoder(resp.Body).Decode(&hb); err != nil {
					t.Fatalf("decode: %v", err)
				}
				if hb.AcceptedAt.IsZero() {
					t.Error("AcceptedAt is zero, want a fresh timestamp")
				}
				if !hb.Reconcile || hb.RotateKeys {
					t.Errorf("flags = {Reconcile:%v RotateKeys:%v}, want {true false}", hb.Reconcile, hb.RotateKeys)
				}
				return
			}

			if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
				t.Errorf("Content-Type = %q, want %q", ct, "application/problem+json")
			}
			var problem map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			for _, member := range []string{"type", "title", "status", "detail", "instance"} {
				if _, ok := problem[member]; !ok {
					t.Errorf("problem missing required member %q", member)
				}
			}
			if problem["code"] != tt.wantCode {
				t.Errorf("code = %v, want %q", problem["code"], tt.wantCode)
			}
			if problem["instance"] != path {
				t.Errorf("instance = %v, want %q", problem["instance"], path)
			}
		})
	}
}

// heartbeatBodyWithFeatures builds a contract-valid heartbeat body that
// carries features, or no features key at all when features is nil.
func heartbeatBodyWithFeatures(t *testing.T, features []string) string {
	t.Helper()
	m := map[string]any{
		"client_now":      time.Now().UTC().Format(time.RFC3339),
		"binary_checksum": validHexChecksum,
		"binary_version":  "1.2.3",
		"nat_summary":     map[string]any{},
	}
	if features != nil {
		m["features"] = features
	}
	body, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal heartbeat: %v", err)
	}
	return string(body)
}

// declareFeatures sends a heartbeat that carries features, or none when
// features is nil, and fails the test unless the mock accepts it.
func declareFeatures(t *testing.T, baseURL string, features []string) {
	t.Helper()
	status, code := answerStatusAndCode(t, http.MethodPost, baseURL+"/v1/nodes/node-1/heartbeat", heartbeatBodyWithFeatures(t, features))
	if status != http.StatusOK {
		t.Fatalf("heartbeat with features %q: status = %d (code %q), want %d", features, status, code, http.StatusOK)
	}
}

// answerStatusAndCode sends a request and returns the answer's status and the
// code member of its JSON body, empty when the body carries none.
func answerStatusAndCode(t *testing.T, method, url, body string) (int, string) {
	t.Helper()
	resp := doRequest(t, method, url, body)
	defer resp.Body.Close()
	var answer struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil {
		t.Fatalf("%s %s: decode answer: %v", method, url, err)
	}
	return resp.StatusCode, answer.Code
}

// TestHeartbeat_RefusesInvalidFeatures pins that a heartbeat whose features
// list holds more than 16 names, or a name outside the contract's grammar, is
// refused with 400 invalid_features and changes nothing: it does not count,
// and the declaration of the heartbeat before it stays.
func TestHeartbeat_RefusesInvalidFeatures(t *testing.T) {
	_, ts := newTestServer(t)
	declareFeatures(t, ts.URL, []string{api.FeatureMeshReaddress})

	seventeen := make([]string, 17)
	for i := range seventeen {
		seventeen[i] = fmt.Sprintf("feature_%d", i)
	}
	for _, tt := range []struct {
		name     string
		features []string
	}{
		{"seventeen names", seventeen},
		{"upper-case name", []string{"Mesh"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			status, code := answerStatusAndCode(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/heartbeat", heartbeatBodyWithFeatures(t, tt.features))
			if status != http.StatusBadRequest || code != "invalid_features" {
				t.Errorf("answer = %d %q, want %d %q", status, code, http.StatusBadRequest, "invalid_features")
			}
		})
	}

	if got := getAssertions(t, ts.URL).HeartbeatCount; got != 1 {
		t.Errorf("heartbeat_count = %d, want 1 (the refused heartbeats do not count)", got)
	}
	if status, code := answerStatusAndCode(t, http.MethodPost, ts.URL+"/test/readdress", `{"mesh_ip":"10.99.0.9"}`); status != http.StatusOK {
		t.Errorf("readdress after the refused heartbeats = %d %q, want %d (mesh_readdress still declared)", status, code, http.StatusOK)
	}
}

// heartbeatBodyWithForwardingBlocked builds a contract-valid heartbeat body
// that carries entries as its forwarding_blocked list, marshaled through the
// api struct as the agent marshals it.
func heartbeatBodyWithForwardingBlocked(t *testing.T, entries []api.ForwardingBlocked) string {
	t.Helper()
	body, err := json.Marshal(api.HeartbeatRequest{
		ClientNow:         time.Now().UTC(),
		BinaryChecksum:    validHexChecksum,
		BinaryVersion:     "1.2.3",
		NATSummary:        map[string]any{},
		ForwardingBlocked: entries,
	})
	if err != nil {
		t.Fatalf("marshal heartbeat: %v", err)
	}
	return string(body)
}

// validForwardingBlocked returns a forwarding_blocked entry that keeps every
// rule: the area_transit direction a border Node on a Docker host reports.
func validForwardingBlocked() api.ForwardingBlocked {
	return api.ForwardingBlocked{
		Path:    api.ForwardingPathAreaTransit,
		In:      "plexd0",
		Out:     "plexd0",
		Backend: api.ForwardingBackendNftables,
		Table:   "ip filter",
		Chain:   "FORWARD",
		Reason:  api.ForwardingBlockedOpeningDisabled,
	}
}

// forwardingBlockedList returns n copies of validForwardingBlocked.
func forwardingBlockedList(n int) []api.ForwardingBlocked {
	entries := make([]api.ForwardingBlocked, n)
	for i := range entries {
		entries[i] = validForwardingBlocked()
	}
	return entries
}

// answerProblem sends a request and returns the answer's status and the code
// and detail members of its JSON body, empty when the body carries none.
func answerProblem(t *testing.T, method, url, body string) (status int, code, detail string) {
	t.Helper()
	resp := doRequest(t, method, url, body)
	defer resp.Body.Close()
	var answer struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil {
		t.Fatalf("%s %s: decode answer: %v", method, url, err)
	}
	return resp.StatusCode, answer.Code, answer.Detail
}

// TestHeartbeat_AcceptsForwardingBlocked pins that a heartbeat whose
// forwarding_blocked list keeps every rule is accepted and counted, at the
// limits of each rule too, and that GET /test/last-request/heartbeat serves
// the body with the member as the agent sent it.
func TestHeartbeat_AcceptsForwardingBlocked(t *testing.T) {
	for _, tt := range []struct {
		name    string
		entries []api.ForwardingBlocked
	}{
		{name: "one entry", entries: []api.ForwardingBlocked{validForwardingBlocked()}},
		{name: "every path, backend and reason", entries: []api.ForwardingBlocked{
			{Path: api.ForwardingPathAreaTransit, In: "plexd0", Out: "plexd0", Backend: api.ForwardingBackendNftables, Table: "ip filter", Chain: "FORWARD", Reason: api.ForwardingBlockedPolicyDisabled},
			{Path: api.ForwardingPathBridgeAccess, In: "eth0", Out: "plexd0", Backend: api.ForwardingBackendIptablesLegacy, Table: "filter", Chain: "FORWARD", Reason: api.ForwardingBlockedLegacyBackend},
			{Path: api.ForwardingPathSiteToSite, ID: "tunnel-1", In: "plexd0", Out: "wg-s2s-1", Backend: api.ForwardingBackendNftables, Table: "inet firewalld", Chain: "filter_FORWARD", Reason: api.ForwardingBlockedOpenFailed},
			{Path: api.ForwardingPathUserAccess, ID: "provider-1", In: "plexd0", Out: "tailscale0", Backend: api.ForwardingBackendNftables, Table: "ip filter", Chain: "FORWARD", Reason: api.ForwardingBlockedOpeningDisabled},
		}},
		{name: "names at their limits", entries: []api.ForwardingBlocked{{
			Path:    api.ForwardingPathUserAccess,
			ID:      "provider-1",
			In:      strings.Repeat("i", 15),
			Out:     strings.Repeat("o", 15),
			Backend: api.ForwardingBackendNftables,
			Table:   strings.Repeat("t", 255),
			Chain:   strings.Repeat("c", 255),
			Reason:  api.ForwardingBlockedOpenFailed,
		}}},
		{name: "MaxForwardingBlocked entries", entries: forwardingBlockedList(api.MaxForwardingBlocked)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			status, code, detail := answerProblem(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/heartbeat", heartbeatBodyWithForwardingBlocked(t, tt.entries))
			if status != http.StatusOK {
				t.Fatalf("answer = %d %q (%s), want %d", status, code, detail, http.StatusOK)
			}
			if got := getAssertions(t, ts.URL).HeartbeatCount; got != 1 {
				t.Errorf("heartbeat_count = %d, want 1", got)
			}

			raw := getCapturedBody(t, ts.URL, "heartbeat")
			if !bytes.Contains(raw, []byte(`"forwarding_blocked":[`)) {
				t.Fatalf("last heartbeat body = %s, want it to carry forwarding_blocked", raw)
			}
			var served api.HeartbeatRequest
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&served); err != nil {
				t.Fatalf("decode last heartbeat body: %v", err)
			}
			if !slices.Equal(served.ForwardingBlocked, tt.entries) {
				t.Errorf("served forwarding_blocked = %+v, want %+v", served.ForwardingBlocked, tt.entries)
			}
		})
	}
}

// TestHeartbeat_RefusesInvalidForwardingBlocked pins that a heartbeat whose
// forwarding_blocked list breaks a rule is refused with 400
// malformed_heartbeat_request and a detail that states the rule, and changes
// nothing: it does not count, and the declaration of the heartbeat before it
// stays.
func TestHeartbeat_RefusesInvalidForwardingBlocked(t *testing.T) {
	const (
		ruleCount   = "forwarding_blocked holds more than 1027 entries"
		rulePath    = "every path in forwarding_blocked must be one of area_transit, bridge_access, user_access, site_to_site"
		ruleBackend = "every backend in forwarding_blocked must be one of nftables, iptables_legacy"
		ruleReason  = "every reason in forwarding_blocked must be one of policy_disabled, opening_disabled, legacy_backend, open_failed"
		ruleID      = "every id in forwarding_blocked must be set for user_access and site_to_site and absent for area_transit and bridge_access"
		ruleIface   = "every in and out in forwarding_blocked must hold 1 to 15 bytes"
		ruleName    = "every table and chain in forwarding_blocked must hold 1 to 255 bytes"
	)
	// entry returns a valid entry changed by mutate, as the only entry of a
	// list.
	entry := func(mutate func(*api.ForwardingBlocked)) []api.ForwardingBlocked {
		e := validForwardingBlocked()
		mutate(&e)
		return []api.ForwardingBlocked{e}
	}

	_, ts := newTestServer(t)
	declareFeatures(t, ts.URL, []string{api.FeatureMeshReaddress})

	for _, tt := range []struct {
		name    string
		entries []api.ForwardingBlocked
		want    string
	}{
		{name: "count above MaxForwardingBlocked", entries: forwardingBlockedList(api.MaxForwardingBlocked + 1), want: ruleCount},
		{name: "unknown path", entries: entry(func(e *api.ForwardingBlocked) { e.Path = "relay" }), want: rulePath},
		{name: "empty path", entries: entry(func(e *api.ForwardingBlocked) { e.Path = "" }), want: rulePath},
		{name: "unknown backend", entries: entry(func(e *api.ForwardingBlocked) { e.Backend = "iptables" }), want: ruleBackend},
		{name: "unknown reason", entries: entry(func(e *api.ForwardingBlocked) { e.Reason = "blocked" }), want: ruleReason},
		{name: "id set for area_transit", entries: entry(func(e *api.ForwardingBlocked) { e.ID = "x" }), want: ruleID},
		{name: "id set for bridge_access", entries: entry(func(e *api.ForwardingBlocked) { e.Path, e.ID = api.ForwardingPathBridgeAccess, "x" }), want: ruleID},
		{name: "id empty for user_access", entries: entry(func(e *api.ForwardingBlocked) { e.Path = api.ForwardingPathUserAccess }), want: ruleID},
		{name: "id empty for site_to_site", entries: entry(func(e *api.ForwardingBlocked) { e.Path = api.ForwardingPathSiteToSite }), want: ruleID},
		{name: "empty in", entries: entry(func(e *api.ForwardingBlocked) { e.In = "" }), want: ruleIface},
		{name: "in of 16 bytes", entries: entry(func(e *api.ForwardingBlocked) { e.In = strings.Repeat("i", 16) }), want: ruleIface},
		{name: "empty out", entries: entry(func(e *api.ForwardingBlocked) { e.Out = "" }), want: ruleIface},
		{name: "out of 16 bytes", entries: entry(func(e *api.ForwardingBlocked) { e.Out = strings.Repeat("o", 16) }), want: ruleIface},
		{name: "empty table", entries: entry(func(e *api.ForwardingBlocked) { e.Table = "" }), want: ruleName},
		{name: "table of 256 bytes", entries: entry(func(e *api.ForwardingBlocked) { e.Table = strings.Repeat("t", 256) }), want: ruleName},
		{name: "empty chain", entries: entry(func(e *api.ForwardingBlocked) { e.Chain = "" }), want: ruleName},
		{name: "chain of 256 bytes", entries: entry(func(e *api.ForwardingBlocked) { e.Chain = strings.Repeat("c", 256) }), want: ruleName},
		{name: "invalid entry after a valid one", entries: append(forwardingBlockedList(1), entry(func(e *api.ForwardingBlocked) { e.Reason = "" })...), want: ruleReason},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := getAssertions(t, ts.URL).HeartbeatCount
			status, code, detail := answerProblem(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/heartbeat", heartbeatBodyWithForwardingBlocked(t, tt.entries))
			if status != http.StatusBadRequest || code != "malformed_heartbeat_request" {
				t.Errorf("answer = %d %q, want %d %q", status, code, http.StatusBadRequest, "malformed_heartbeat_request")
			}
			if detail != tt.want {
				t.Errorf("detail = %q, want %q", detail, tt.want)
			}
			if got := getAssertions(t, ts.URL).HeartbeatCount; got != before {
				t.Errorf("heartbeat_count = %d, want %d (the refused heartbeat does not count)", got, before)
			}
		})
	}

	if status, code := answerStatusAndCode(t, http.MethodPost, ts.URL+"/test/readdress", `{"mesh_ip":"10.99.0.9"}`); status != http.StatusOK {
		t.Errorf("readdress after the refused heartbeats = %d %q, want %d (mesh_readdress still declared)", status, code, http.StatusOK)
	}
}

// heartbeatBodyWith builds a contract-valid heartbeat body changed by
// mutate, marshaled through the api struct as the agent marshals it.
func heartbeatBodyWith(t *testing.T, mutate func(*api.HeartbeatRequest)) string {
	t.Helper()
	req := api.HeartbeatRequest{
		ClientNow:      time.Now().UTC(),
		BinaryChecksum: validHexChecksum,
		BinaryVersion:  "1.2.3",
		NATSummary:     map[string]any{},
	}
	mutate(&req)
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal heartbeat: %v", err)
	}
	return string(body)
}

// TestHeartbeat_PlatformAndPath pins the platform and control_plane_path
// checks. A heartbeat whose platform breaks a rule is refused with 400
// invalid_platform, and one whose path breaks a rule with 400
// invalid_control_plane_path, each with a detail that states the rule and
// never the value, and changes nothing: it does not count, and the
// declaration of the heartbeat before it stays. forwarding_blocked is
// checked before platform, and platform before control_plane_path. A
// heartbeat that keeps every rule is counted, and GET
// /test/last-request/heartbeat serves each member as the agent sent it.
func TestHeartbeat_PlatformAndPath(t *testing.T) {
	const (
		ruleOS           = "platform os must match ^[a-z0-9][a-z0-9_]{0,31}$"
		ruleArch         = "platform arch must match ^[a-z0-9][a-z0-9_]{0,31}$"
		ruleKernelLen    = "platform kernel must hold 1 to 64 bytes"
		ruleKernelText   = "platform kernel must be UTF-8 without control characters"
		ruleDistLen      = "platform distribution must hold 1 to 128 bytes"
		ruleDistText     = "platform distribution must be UTF-8 without control characters"
		ruleKind         = "control_plane_path kind must match ^[a-z][a-z0-9_]{0,31}$"
		ruleUplinkAbsent = "control_plane_path uplink_node_id must be absent for every kind but uplink"
		ruleUplinkNeeded = "control_plane_path uplink_node_id is required for uplink"
		ruleUplinkUUID   = "control_plane_path uplink_node_id must be a UUID of 36 characters"
		ruleUplinkSelf   = "control_plane_path uplink_node_id must not be the Node's own id"
		otherNodeID      = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0aa"
	)
	// platform returns a valid platform changed by mutate.
	platform := func(mutate func(*api.NodePlatform)) *api.NodePlatform {
		p := &api.NodePlatform{OS: "linux", Arch: "amd64", Kernel: "6.8.0-147-generic", Distribution: "Ubuntu 24.04.1 LTS"}
		mutate(p)
		return p
	}
	path := func(kind, uplink string) *api.ControlPlanePath {
		return &api.ControlPlanePath{Kind: kind, UplinkNodeID: uplink}
	}
	direct := path(api.ControlPlanePathDirect, "")

	_, ts := newTestServer(t)
	declareFeatures(t, ts.URL, []string{api.FeatureMeshReaddress})

	for _, tt := range []struct {
		name     string
		platform *api.NodePlatform
		path     *api.ControlPlanePath
		blocked  []api.ForwardingBlocked
		code     string
		detail   string
		value    string // the refused value, which the detail never holds
	}{
		{name: "os Linux", platform: platform(func(p *api.NodePlatform) { p.OS = "Linux" }), path: direct, code: "invalid_platform", detail: ruleOS, value: "Linux"},
		{name: "os empty", platform: platform(func(p *api.NodePlatform) { p.OS = "" }), path: direct, code: "invalid_platform", detail: ruleOS},
		{name: "arch x86-64", platform: platform(func(p *api.NodePlatform) { p.Arch = "x86-64" }), path: direct, code: "invalid_platform", detail: ruleArch, value: "x86-64"},
		{name: "kernel of 65 bytes", platform: platform(func(p *api.NodePlatform) { p.Kernel = strings.Repeat("k", 65) }), path: direct, code: "invalid_platform", detail: ruleKernelLen, value: strings.Repeat("k", 65)},
		{name: "kernel with a newline", platform: platform(func(p *api.NodePlatform) { p.Kernel = "6.8.0\nrefused" }), path: direct, code: "invalid_platform", detail: ruleKernelText, value: "refused"},
		{name: "distribution of 129 bytes", platform: platform(func(p *api.NodePlatform) { p.Distribution = strings.Repeat("d", 129) }), path: direct, code: "invalid_platform", detail: ruleDistLen, value: strings.Repeat("d", 129)},
		{name: "distribution with DEL", platform: platform(func(p *api.NodePlatform) { p.Distribution = "Ubuntu\x7frefused" }), path: direct, code: "invalid_platform", detail: ruleDistText, value: "refused"},
		{name: "kind Direct", platform: platform(func(*api.NodePlatform) {}), path: path("Direct", ""), code: "invalid_control_plane_path", detail: ruleKind, value: "Direct"},
		{name: "kind empty", path: path("", ""), code: "invalid_control_plane_path", detail: ruleKind},
		{name: "direct with an uplink_node_id", path: path(api.ControlPlanePathDirect, otherNodeID), code: "invalid_control_plane_path", detail: ruleUplinkAbsent, value: otherNodeID},
		{name: "uplink without an uplink_node_id", path: path(api.ControlPlanePathUplink, ""), code: "invalid_control_plane_path", detail: ruleUplinkNeeded},
		{name: "uplink with not-a-uuid", path: path(api.ControlPlanePathUplink, "not-a-uuid"), code: "invalid_control_plane_path", detail: ruleUplinkUUID, value: "not-a-uuid"},
		{name: "uplink with the Node's own id in upper case", path: path(api.ControlPlanePathUplink, strings.ToUpper(testMockNodeID)), code: "invalid_control_plane_path", detail: ruleUplinkSelf, value: testMockNodeID},
		{
			name:     "forwarding_blocked and platform both broken",
			platform: platform(func(p *api.NodePlatform) { p.OS = "Linux" }),
			blocked:  []api.ForwardingBlocked{{Path: "relay", In: "plexd0", Out: "plexd0", Backend: api.ForwardingBackendNftables, Table: "ip filter", Chain: "FORWARD", Reason: api.ForwardingBlockedOpeningDisabled}},
			code:     "malformed_heartbeat_request",
			detail:   "every path in forwarding_blocked must be one of area_transit, bridge_access, user_access, site_to_site",
		},
		{name: "platform and control_plane_path both broken", platform: platform(func(p *api.NodePlatform) { p.OS = "Linux" }), path: path("Direct", ""), code: "invalid_platform", detail: ruleOS},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := getAssertions(t, ts.URL).HeartbeatCount
			body := heartbeatBodyWith(t, func(req *api.HeartbeatRequest) {
				req.Platform, req.ControlPlanePath, req.ForwardingBlocked = tt.platform, tt.path, tt.blocked
			})
			status, code, detail := answerProblem(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/heartbeat", body)
			if status != http.StatusBadRequest || code != tt.code {
				t.Errorf("answer = %d %q, want %d %q", status, code, http.StatusBadRequest, tt.code)
			}
			if detail != tt.detail {
				t.Errorf("detail = %q, want %q", detail, tt.detail)
			}
			if tt.value != "" && strings.Contains(strings.ToLower(detail), strings.ToLower(tt.value)) {
				t.Errorf("detail %q holds the refused value %q", detail, tt.value)
			}
			if got := getAssertions(t, ts.URL).HeartbeatCount; got != before {
				t.Errorf("heartbeat_count = %d, want %d (the refused heartbeat does not count)", got, before)
			}
		})
	}
	if status, code := answerStatusAndCode(t, http.MethodPost, ts.URL+"/test/readdress", `{"mesh_ip":"10.99.0.9"}`); status != http.StatusOK {
		t.Errorf("readdress after the refused heartbeats = %d %q, want %d (mesh_readdress still declared)", status, code, http.StatusOK)
	}

	for _, tt := range []struct {
		name     string
		platform *api.NodePlatform
		path     *api.ControlPlanePath
	}{
		{name: "os and arch with a direct path", platform: &api.NodePlatform{OS: "linux", Arch: "amd64"}, path: direct},
		{name: "kernel and distribution at their limits", platform: platform(func(p *api.NodePlatform) {
			p.Kernel, p.Distribution = strings.Repeat("k", 64), strings.Repeat("d", 128)
		})},
		{name: "a kind the contract does not name", path: path("relay_tcp", "")},
		{name: "uplink through another Node", path: path(api.ControlPlanePathUplink, otherNodeID)},
		{name: "neither member"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := getAssertions(t, ts.URL).HeartbeatCount
			body := heartbeatBodyWith(t, func(req *api.HeartbeatRequest) {
				req.Platform, req.ControlPlanePath = tt.platform, tt.path
			})
			status, code, detail := answerProblem(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/heartbeat", body)
			if status != http.StatusOK {
				t.Fatalf("answer = %d %q (%s), want %d", status, code, detail, http.StatusOK)
			}
			if got := getAssertions(t, ts.URL).HeartbeatCount; got != before+1 {
				t.Errorf("heartbeat_count = %d, want %d", got, before+1)
			}

			raw := getCapturedBody(t, ts.URL, "heartbeat")
			var served api.HeartbeatRequest
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&served); err != nil {
				t.Fatalf("decode last heartbeat body: %v", err)
			}
			if !reflect.DeepEqual(served.Platform, tt.platform) {
				t.Errorf("served platform = %+v, want %+v (body %s)", served.Platform, tt.platform, raw)
			}
			if !reflect.DeepEqual(served.ControlPlanePath, tt.path) {
				t.Errorf("served control_plane_path = %+v, want %+v (body %s)", served.ControlPlanePath, tt.path, raw)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// GET /v1/nodes/{id}/state
// ---------------------------------------------------------------------------

// policyFingerprint mirrors the mock's MOCK-INTERNAL canonicalization so the
// test can assert the served policy.fingerprint equals base64(sha256(compact
// JSON of the rules)). plexd itself never re-derives it — this is test-only.
func policyFingerprint(t *testing.T, rules []api.PolicyRule) string {
	t.Helper()
	data, err := json.Marshal(rules)
	if err != nil {
		t.Fatalf("marshal rules: %v", err)
	}
	sum := sha256.Sum256(data)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func TestState_ReturnsPeersAndPolicy(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/v1/nodes/node-1/state")
	if err != nil {
		t.Fatalf("GET state: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	// Capture the raw envelope so we can assert on exact JSON keys.
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}

	// All six envelope keys must be present, even when a block is unpopulated.
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	for _, key := range []string{"peers", "reachability", "policy", "bridge", "state", "reports"} {
		if _, ok := envelope[key]; !ok {
			t.Errorf("envelope missing key %q", key)
		}
	}

	// The peers JSON must never carry psk/allowed_ips: PSKs are fetched per edge.
	for _, forbidden := range []string{`"psk"`, `"allowed_ips"`} {
		if bytes.Contains(envelope["peers"], []byte(forbidden)) {
			t.Errorf("peers JSON must not contain %s: %s", forbidden, envelope["peers"])
		}
	}
	// Peer ...a0b1 carries no direct endpoint, only an endpoint candidate and
	// its relay fallback (TestState_ServesFixtureEndpointCandidates pins the
	// candidate), and peer ...a0b2 only a direct endpoint, so the agent's dial
	// order meets both shapes. Peer ...a0b1 routes one network, so every
	// suite's node programs one peer route, and peer ...a0b2 routes none and
	// carries no routed_subnets member.
	var peers []map[string]json.RawMessage
	if err := json.Unmarshal(envelope["peers"], &peers); err != nil {
		t.Fatalf("unmarshal peers: %v", err)
	}
	if len(peers) == 2 {
		if _, ok := peers[0]["endpoint"]; ok {
			t.Errorf("peer %s carries an endpoint, want none: %s", peers[0]["node_id"], envelope["peers"])
		}
		if got := string(peers[1]["endpoint"]); got != `"198.51.100.20:51820"` {
			t.Errorf("peer %s endpoint = %s, want \"198.51.100.20:51820\"", peers[1]["node_id"], got)
		}
		if got := string(peers[0]["routed_subnets"]); got != `["10.50.0.0/16"]` {
			t.Errorf("peer %s routed_subnets = %s, want [\"10.50.0.0/16\"]", peers[0]["node_id"], got)
		}
		if _, ok := peers[1]["routed_subnets"]; ok {
			t.Errorf("peer %s carries routed_subnets, want none: %s", peers[1]["node_id"], envelope["peers"])
		}
	}

	var state api.NodeStateSnapshot
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatalf("decode: %v", err)
	}

	// Peers: exactly two, node_id ascending, with 44-char base64 keys.
	if len(state.Peers) != 2 {
		t.Fatalf("len(Peers) = %d, want 2", len(state.Peers))
	}
	if state.Peers[0].NodeID >= state.Peers[1].NodeID {
		t.Errorf("peers not node_id ascending: %q, %q", state.Peers[0].NodeID, state.Peers[1].NodeID)
	}
	for _, p := range state.Peers {
		if p.NodeID == "" || p.PublicKey == "" || p.MeshIP == "" {
			t.Errorf("peer %q has empty required fields", p.NodeID)
		}
		if len(p.PublicKey) != 44 {
			t.Errorf("peer %q public key len = %d, want 44 (base64)", p.NodeID, len(p.PublicKey))
		}
	}

	// Policy: one merged block; the fingerprint is the base64 SHA-256 of the rules.
	if state.Policy == nil {
		t.Fatal("Policy is nil")
	}
	if len(state.Policy.Rules) != 3 {
		t.Fatalf("len(Policy.Rules) = %d, want 3", len(state.Policy.Rules))
	}
	if want := policyFingerprint(t, state.Policy.Rules); state.Policy.Fingerprint != want {
		t.Errorf("policy.fingerprint = %q, want %q", state.Policy.Fingerprint, want)
	}
	// The block merges one compiled row, so revisions names one pair, whose
	// revision_id is the block's.
	if state.Policy.RevisionID != testFixtureRevisionID {
		t.Errorf("policy.revision_id = %q, want %q", state.Policy.RevisionID, testFixtureRevisionID)
	}
	wantRevisions := []api.PolicyRevisionRef{{PolicyID: testFixturePolicyID, RevisionID: testFixtureRevisionID}}
	if !reflect.DeepEqual(state.Policy.Revisions, wantRevisions) {
		t.Errorf("policy.revisions = %+v, want %+v", state.Policy.Revisions, wantRevisions)
	}
	// The allow-only format: no rule carries an action key, one asks for
	// logging, and one is IPv6.
	var rawPolicy struct {
		Rules []map[string]json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(envelope["policy"], &rawPolicy); err != nil {
		t.Fatalf("unmarshal policy block: %v", err)
	}
	for i, r := range rawPolicy.Rules {
		if _, ok := r["action"]; ok {
			t.Errorf("policy rule %d carries an action key", i)
		}
	}
	logged, ipv6 := 0, 0
	for _, r := range state.Policy.Rules {
		if r.Log {
			logged++
		}
		if strings.Contains(r.SourceCIDR, ":") {
			ipv6++
		}
	}
	if logged != 1 || ipv6 != 1 {
		t.Errorf("policy rules with log = %d and IPv6 = %d, want 1 and 1", logged, ipv6)
	}

	// Verify state_count increments.
	a := getAssertions(t, ts.URL)
	if a.StateCount != 1 {
		t.Errorf("state_count = %d, want 1", a.StateCount)
	}
}

// ---------------------------------------------------------------------------
// GET /v1/nodes/{id}/events
// ---------------------------------------------------------------------------

func TestEvents_SSEStream(t *testing.T) {
	_, ts := newTestServer(t)

	resp := connectSSE(t, ts.URL, "node-1", 3*time.Second)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("Content-Type = %q, want %q", ct, "text/event-stream")
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("Cache-Control = %q, want %q", cc, "no-cache")
	}
	if v := resp.Header.Get("X-Plexsphere-API-Version"); v == "" {
		t.Error("X-Plexsphere-API-Version header is empty, want the served API version")
	}

	// Tail-from-now: no unsolicited initial event arrives on connect.
	frames := startSSEFrames(resp.Body)
	if frame, ok := frames.next(300 * time.Millisecond); ok {
		t.Errorf("unexpected unsolicited event on connect: %q", frame)
	}

	// An injected event is the first frame the client sees, well-formed: the
	// first broadcast on a fresh server carries stream sequence 1.
	envJSON, _ := json.Marshal(makeEnvelope("stream_test", "evt-stream-001", json.RawMessage(`{"k":"v"}`)))
	injectResp := doRequest(t, http.MethodPost, ts.URL+"/test/inject-event", string(envJSON))
	injectResp.Body.Close()

	frame, ok := frames.next(3 * time.Second)
	if !ok {
		t.Fatal("timed out waiting for injected event")
	}
	for _, want := range []string{"id: 1", "event: stream_test", "data:"} {
		if !strings.Contains(frame, want) {
			t.Errorf("frame missing %q, got: %q", want, frame)
		}
	}
}

func TestEvents_SSEKeepAlive(t *testing.T) {
	srv := mockapi.New()
	srv.KeepAliveInterval = 50 * time.Millisecond // fast interval for testing
	ts := httptest.NewServer(withBearerEnvelope(srv))
	t.Cleanup(ts.Close)

	resp := connectSSE(t, ts.URL, "node-1", 2*time.Second)
	defer resp.Body.Close()

	// Read initial event + at least one keep-alive comment.
	// With 50ms interval, we should see a keep-alive within 200ms.
	buf := make([]byte, 8192)
	var accumulated string
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			accumulated += string(buf[:n])
		}
		if strings.Contains(accumulated, ": keep-alive") {
			break
		}
		if err != nil {
			t.Fatalf("read SSE: %v (got so far: %q)", err, accumulated)
		}
	}

	if !strings.Contains(accumulated, ": keep-alive") {
		t.Errorf("expected keep-alive comment in SSE stream, got: %q", accumulated)
	}
}

func TestEvents_ClientDisconnect(t *testing.T) {
	_, ts := newTestServer(t)

	resp := connectSSE(t, ts.URL, "n1", 500*time.Millisecond)
	resp.Body.Close()

	// If we got here without panicking, disconnect was handled gracefully.
}

// ---------------------------------------------------------------------------
// Contract event stream: sequences, replay, descope (issue #25)
// ---------------------------------------------------------------------------

// mockVerifier registers against the mock and builds a real agent-side verifier
// from the mock's advertised signing key id and public key.
func mockVerifier(t *testing.T, baseURL string) *api.Ed25519Verifier {
	t.Helper()
	resp := doRequest(t, http.MethodPost, baseURL+"/v1/register", registerBody)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register status = %d, want %d", resp.StatusCode, http.StatusCreated)
	}
	var reg api.RegisterResponse
	if err := json.NewDecoder(resp.Body).Decode(&reg); err != nil {
		t.Fatalf("decode register: %v", err)
	}
	pub, err := base64.StdEncoding.DecodeString(reg.SigningPublicKey)
	if err != nil {
		t.Fatalf("decode signing public key: %v", err)
	}
	return api.NewEd25519Verifier(reg.SigningKeyID, ed25519.PublicKey(pub))
}

// configureEvents flips the mock's event stream mode via POST
// /test/configure-events, failing the test on a non-204 answer.
func configureEvents(t *testing.T, baseURL, mode string) {
	t.Helper()
	resp := doRequest(t, http.MethodPost, baseURL+"/test/configure-events", fmt.Sprintf(`{"mode":%q}`, mode))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("configure-events %s status = %d, want %d", mode, resp.StatusCode, http.StatusNoContent)
	}
}

// TestEvents_InjectRoundTripVerifies proves the mock signs injected envelopes
// with a key a real agent verifier accepts: the client supplies only
// id/type/scope/payload and the mock stamps issued_at, key_id, and signature.
func TestEvents_InjectRoundTripVerifies(t *testing.T) {
	_, ts := newTestServer(t)
	verifier := mockVerifier(t, ts.URL)

	resp := connectSSE(t, ts.URL, "node-1", 5*time.Second)
	defer resp.Body.Close()
	frames := startSSEFrames(resp.Body)

	body := `{"id":"evt-rt-001","type":"node_state_updated","scope":"node/n1","payload":{"ok":true}}`
	injectResp := doRequest(t, http.MethodPost, ts.URL+"/test/inject-event", body)
	injectResp.Body.Close()
	if injectResp.StatusCode != http.StatusNoContent {
		t.Fatalf("inject status = %d, want %d", injectResp.StatusCode, http.StatusNoContent)
	}

	frame, ok := frames.next(3 * time.Second)
	if !ok {
		t.Fatal("timed out waiting for injected event")
	}
	env := sseFrameEnvelope(t, frame)
	if env.KeyID == "" || env.Signature == "" {
		t.Fatalf("mock did not stamp key_id/signature: %+v", env)
	}
	// The request sent scope node/n1; the mock signs under its Domain instead.
	if env.Scope != "domain:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1" {
		t.Errorf("scope = %q, want the mock's Domain scope", env.Scope)
	}
	if err := verifier.Verify(context.Background(), env); err != nil {
		t.Errorf("agent verifier rejected mock-signed envelope: %v", err)
	}
}

// registerMock registers against the mock and returns its answer.
func registerMock(t *testing.T, baseURL string) api.RegisterResponse {
	t.Helper()
	resp := doRequest(t, http.MethodPost, baseURL+"/v1/register", registerBody)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register status = %d, want %d", resp.StatusCode, http.StatusCreated)
	}
	var reg api.RegisterResponse
	if err := json.NewDecoder(resp.Body).Decode(&reg); err != nil {
		t.Fatalf("decode register: %v", err)
	}
	return reg
}

// rotateMockSigningKey calls POST /test/rotate-signing-key and returns the new
// key it answers with.
func rotateMockSigningKey(t *testing.T, baseURL string) api.NodeStateSigningKey {
	t.Helper()
	resp := doRequest(t, http.MethodPost, baseURL+"/test/rotate-signing-key", "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rotate-signing-key status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	var key api.NodeStateSigningKey
	if err := json.NewDecoder(resp.Body).Decode(&key); err != nil {
		t.Fatalf("decode rotate-signing-key: %v", err)
	}
	return key
}

// TestState_CarriesTheSigningKey pins that every pull carries the key register
// handed out, also when the configured snapshot holds another one.
func TestState_CarriesTheSigningKey(t *testing.T) {
	_, ts := newTestServer(t)
	reg := registerMock(t, ts.URL)
	want := api.NodeStateSigningKey{KeyID: reg.SigningKeyID, PublicKey: reg.SigningPublicKey}

	if got := getState(t, ts.URL).SigningKey; got == nil || got.KeyID != want.KeyID || got.PublicKey != want.PublicKey {
		t.Fatalf("signing_key = %+v, want register's %+v", got, want)
	}

	configured := getState(t, ts.URL)
	configured.SigningKey = &api.NodeStateSigningKey{KeyID: "configured", PublicKey: "AAAA"}
	body, err := json.Marshal(configured)
	if err != nil {
		t.Fatal(err)
	}
	resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-state", string(body))
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("configure-state status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}
	if got := getState(t, ts.URL).SigningKey; got == nil || got.KeyID != want.KeyID || got.PublicKey != want.PublicKey {
		t.Errorf("signing_key after configure-state = %+v, want register's %+v", got, want)
	}
}

// signedPullClient registers against the mock and returns a real agent
// client of it that checks every pull under the key registration handed out,
// as plexd up does, and requires the signature as registration says.
func signedPullClient(t *testing.T, srv *mockapi.Server, baseURL string) (*api.ControlPlane, api.RegisterResponse) {
	t.Helper()
	reg := registerMock(t, baseURL)
	pub, err := base64.StdEncoding.DecodeString(reg.SigningPublicKey)
	if err != nil {
		t.Fatalf("decode signing public key: %v", err)
	}
	cp, err := api.NewControlPlane(api.Config{BaseURL: baseURL}, "e2e", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("NewControlPlane: %v", err)
	}
	cp.SetAuthToken(srv.BearerEnvelope())
	cp.SetPullVerification(api.PullVerification{Verifier: api.NewEd25519Verifier(reg.SigningKeyID, pub), Required: reg.PullSigned})
	return cp, reg
}

// configurePullSignature sets the mock's pull answer mode, failing the test
// on an answer other than 204.
func configurePullSignature(t *testing.T, baseURL, mode string) {
	t.Helper()
	resp := doRequest(t, http.MethodPost, baseURL+"/test/configure-pull-signature", fmt.Sprintf(`{"mode":%q}`, mode))
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("configure-pull-signature %s status = %d, want %d", mode, resp.StatusCode, http.StatusNoContent)
	}
}

// wantPullRefused fails unless err is a refused pull whose text holds reason.
func wantPullRefused(t *testing.T, err error, reason string) {
	t.Helper()
	if !errors.Is(err, api.ErrPullRefused) || !strings.Contains(err.Error(), reason) {
		t.Errorf("FetchState = %v, want a refused pull with %q", err, reason)
	}
}

// The mock signs every pull as the contract says, and chains each rotation
// with a statement the outgoing key signs, so a real client verifies pulls
// across a rotation, and refuses once a rotation carries no statement.
func TestState_SignedPull(t *testing.T) {
	srv, ts := newTestServer(t)
	cp, reg := signedPullClient(t, srv, ts.URL)
	if !reg.PullSigned {
		t.Error("register answered pull_signed false, want true")
	}
	pull := func() (*api.NodeStateSnapshot, error) {
		return cp.FetchState(context.Background(), testMockNodeID)
	}
	if _, err := pull(); err != nil {
		t.Fatalf("FetchState = %v, want a verified pull", err)
	}

	rotated := rotateMockSigningKey(t, ts.URL)
	snap, err := pull()
	if err != nil {
		t.Fatalf("FetchState after a rotation = %v, want a verified pull", err)
	}
	changes := snap.SigningKey.KeyChanges
	if snap.SigningKey.KeyID != rotated.KeyID || len(changes) != 1 {
		t.Fatalf("signing_key = %+v, want %s with one statement", snap.SigningKey, rotated.KeyID)
	}
	var payload api.SigningKeyChangePayload
	if err := json.Unmarshal(changes[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if changes[0].Type != api.EventTypeSigningKeyChange || changes[0].KeyID != reg.SigningKeyID ||
		payload.KeyID != rotated.KeyID || payload.PublicKey != rotated.PublicKey {
		t.Errorf("statement = %+v with payload %+v, want %s to %s", changes[0], payload, reg.SigningKeyID, rotated.KeyID)
	}

	resp := doRequest(t, http.MethodPost, ts.URL+"/test/rotate-signing-key", `{"statement":false}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rotate-signing-key without a statement status = %d, want 200", resp.StatusCode)
	}
	if got := getState(t, ts.URL).SigningKey.KeyChanges; got == nil || len(got) != 0 {
		t.Errorf("key_changes after a rotation without a statement = %#v, want []", got)
	}
	_, err = pull()
	wantPullRefused(t, err, "no key change path")
}

// Each mode of POST /test/configure-pull-signature draws its refusal from a
// real client, and sign verifies again.
func TestState_PullSignatureModes(t *testing.T) {
	srv, ts := newTestServer(t)
	cp, _ := signedPullClient(t, srv, ts.URL)
	pull := func() error {
		_, err := cp.FetchState(context.Background(), testMockNodeID)
		return err
	}
	if err := pull(); err != nil {
		t.Fatalf("FetchState = %v, want a verified pull", err)
	}
	for _, tt := range []struct{ mode, reason string }{
		{"omit", "no Plexsphere-Pull-Signature header"},
		{"wrong-body", "body_sha256 differs from the body received"},
		{"replay", "nonce differs from the one sent"},
		{"unchained-key", "no key change path from did:web:plexsphere.com#key-e2e to did:web:plexsphere.com#key-e2e-unchained"},
	} {
		configurePullSignature(t, ts.URL, tt.mode)
		wantPullRefused(t, pull(), tt.reason)
	}
	configurePullSignature(t, ts.URL, "sign")
	if err := pull(); err != nil {
		t.Errorf("FetchState in sign mode again = %v, want a verified pull", err)
	}

	for _, body := range []string{`{"mode":"other"}`, `{"mode":"sign","other":1}`} {
		resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-pull-signature", body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("configure-pull-signature %s status = %d, want 400", body, resp.StatusCode)
		}
	}
}

// A nonce off the contract's pattern, or given twice, is refused before
// anything is composed.
func TestState_InvalidPullNonce(t *testing.T) {
	_, ts := newTestServer(t)
	for name, nonces := range map[string][]string{
		"!!":            {"!!"},
		"21 characters": {strings.Repeat("A", 21)},
		"87 characters": {strings.Repeat("A", 87)},
		"given twice":   {strings.Repeat("A", 22), strings.Repeat("B", 22)},
	} {
		req, err := http.NewRequest(http.MethodGet, ts.URL+"/v1/nodes/"+testMockNodeID+"/state", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range nonces {
			req.Header.Add(api.PullNonceHeader, n)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var problem struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&problem)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || problem.Code != "invalid_pull_nonce" {
			t.Errorf("%s: status %d code %q, want 400 invalid_pull_nonce", name, resp.StatusCode, problem.Code)
		}
	}
}

// signed_pull_count counts the pulls answered with a header, and
// nonced_pull_count the pulls that came with a valid nonce.
func TestState_SignedPullCounters(t *testing.T) {
	srv, ts := newTestServer(t)
	cp, _ := signedPullClient(t, srv, ts.URL)
	want := func(step string, signed, nonced int64) {
		t.Helper()
		if a := getAssertions(t, ts.URL); a.SignedPullCount != signed || a.NoncedPullCount != nonced {
			t.Errorf("%s: signed_pull_count %d nonced_pull_count %d, want %d and %d", step, a.SignedPullCount, a.NoncedPullCount, signed, nonced)
		}
	}
	if _, err := cp.FetchState(context.Background(), testMockNodeID); err != nil {
		t.Fatal(err)
	}
	want("the client's pull", 1, 1)
	getState(t, ts.URL)
	want("a pull without a nonce", 2, 1)
	configurePullSignature(t, ts.URL, "omit")
	_, _ = cp.FetchState(context.Background(), testMockNodeID)
	want("a pull answered without a header", 2, 2)
}

// TestState_CarriesTheDNSBlock pins the dns block a fresh mock serves, which
// the e2e suites resolve against, its records in the wire form the contract
// gives them, its forwarding member as two empty lists, that a block
// configured without the forwarding member is served without the key, the
// "keep the forwarding held" signal of the contract, and that a state
// configured without a dns key is served with null, the "keep the names held"
// signal.
func TestState_CarriesTheDNSBlock(t *testing.T) {
	_, ts := newTestServer(t)

	raw, ok := stateEnvelope(t, ts.URL)["dns"]
	if !ok {
		t.Fatal("envelope missing key \"dns\"")
	}
	var got api.NodeStateDNS
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		t.Fatalf("decode dns %s: %v", raw, err)
	}
	want := api.NodeStateDNS{
		SearchDomain: "app.e2e.internal",
		Zones:        []string{"app.e2e.internal", "e2e.internal"},
		Hosts: []api.NodeStateDNSHost{
			{NodeID: testMockNodeID, FQDN: "node-1.app.e2e.internal", MeshIP: "10.99.0.1"},
			{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", FQDN: "peer-1.app.e2e.internal", MeshIP: "10.99.0.2"},
			{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", FQDN: "peer-2.app.e2e.internal", MeshIP: "10.99.0.3"},
		},
		Records: []api.NodeStateDNSRecord{
			{FQDN: "_db._tcp.app.e2e.internal", Type: "SRV", Priority: new(0), Weight: new(5), Port: new(5432), Target: "db.e2e.internal"},
			{FQDN: "alias.app.e2e.internal", Type: "CNAME", Target: "peer-2.app.e2e.internal"},
			{FQDN: "db.e2e.internal", Type: "A", Address: "192.0.2.10"},
			{FQDN: "db.e2e.internal", Type: "A", Address: "192.0.2.11"},
			{FQDN: "db.e2e.internal", Type: "AAAA", Address: "2001:db8::10"},
			{FQDN: "e2e.internal", Type: "MX", Priority: new(10), Target: "mail.example.com"},
			{FQDN: "e2e.internal", Type: "TXT", Text: []string{"v=e2e", "owner=plexd"}},
			{FQDN: "ext.e2e.internal", Type: "CNAME", Target: "ext.example.com"},
		},
		ReverseZones: []string{"0.99.10.in-addr.arpa"},
		Forwarding: &api.NodeStateDNSForwarding{
			ForwardZones: []api.NodeStateDNSForwardZone{},
			CatchAll:     []string{},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("dns = %+v, want %+v", got, want)
	}
	if !sort.SliceIsSorted(got.Hosts, func(i, j int) bool { return got.Hosts[i].FQDN < got.Hosts[j].FQDN }) {
		t.Errorf("dns hosts = %+v, want ordered by fqdn", got.Hosts)
	}
	if !sort.SliceIsSorted(got.Records, func(i, j int) bool {
		a, b := got.Records[i], got.Records[j]
		return a.FQDN < b.FQDN || a.FQDN == b.FQDN && a.Type < b.Type
	}) {
		t.Errorf("dns records = %+v, want ordered by fqdn, then type", got.Records)
	}

	// The wire form: a priority of 0 is sent as 0, and an A record carries
	// no member its type does not take.
	var wire struct {
		Records []map[string]json.RawMessage `json:"records"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatalf("decode records %s: %v", raw, err)
	}
	for _, r := range wire.Records {
		switch string(r["type"]) {
		case `"SRV"`:
			if string(r["priority"]) != "0" {
				t.Errorf("SRV record %s has priority %s, want 0", r["fqdn"], r["priority"])
			}
		case `"A"`:
			for _, key := range []string{"target", "priority", "weight", "port", "text"} {
				if v, ok := r[key]; ok {
					t.Errorf("A record %s carries %s=%s, want no such key", r["fqdn"], key, v)
				}
			}
		}
	}

	// The forwarding member's lists are sent as [], never as null or left
	// out, as the contract has them.
	var block map[string]json.RawMessage
	if err := json.Unmarshal(raw, &block); err != nil {
		t.Fatalf("decode dns %s: %v", raw, err)
	}
	rawForwarding, ok := block["forwarding"]
	if !ok {
		t.Fatalf("dns %s missing key \"forwarding\"", raw)
	}
	var forwarding map[string]json.RawMessage
	if err := json.Unmarshal(rawForwarding, &forwarding); err != nil {
		t.Fatalf("decode forwarding %s: %v", rawForwarding, err)
	}
	if len(forwarding) != 2 {
		t.Errorf("forwarding = %s, want exactly forward_zones and catch_all", rawForwarding)
	}
	for _, key := range []string{"forward_zones", "catch_all"} {
		if v, ok := forwarding[key]; !ok || string(v) != "[]" {
			t.Errorf("forwarding %s = %s (present %t), want []", key, v, ok)
		}
	}

	// Configure the served state with the forwarding member removed from
	// its dns block, and read the raw block back: the member stays out.
	withoutForwarding := stateEnvelope(t, ts.URL)
	delete(block, "forwarding")
	dnsWithoutForwarding, err := json.Marshal(block)
	if err != nil {
		t.Fatal(err)
	}
	withoutForwarding["dns"] = dnsWithoutForwarding
	configureStateEnvelope(t, ts.URL, withoutForwarding)
	raw, ok = stateEnvelope(t, ts.URL)["dns"]
	if !ok {
		t.Fatal("envelope after configure-state missing key \"dns\"")
	}
	block = nil
	if err := json.Unmarshal(raw, &block); err != nil {
		t.Fatalf("decode dns after configure-state %s: %v", raw, err)
	}
	if v, ok := block["forwarding"]; ok {
		t.Errorf("dns after configure-state without forwarding carries forwarding=%s, want no such key", v)
	}
	if _, ok := block["zones"]; !ok {
		t.Errorf("dns after configure-state without forwarding = %s, want the rest of the block", raw)
	}

	// Configure the served state with its dns key removed, the way a suite
	// splices a state together, and read the raw answer back.
	configured := stateEnvelope(t, ts.URL)
	delete(configured, "dns")
	body, err := json.Marshal(configured)
	if err != nil {
		t.Fatal(err)
	}
	resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-state", string(body))
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("configure-state status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}
	raw, ok = stateEnvelope(t, ts.URL)["dns"]
	if !ok {
		t.Fatal("envelope after configure-state missing key \"dns\", want it present as null")
	}
	if string(raw) != "null" {
		t.Errorf("dns after configure-state without a dns key = %s, want null", raw)
	}
}

// TestState_CarriesTheFailureDetectionBlock pins the failure_detection block a
// fresh mock serves, the 15 s the control plane serves for a Domain that never
// set it, that a configured block is served back byte for byte, and that a
// state configured without the key is served with null, the "keep the value
// held" signal of the contract.
func TestState_CarriesTheFailureDetectionBlock(t *testing.T) {
	_, ts := newTestServer(t)

	raw, ok := stateEnvelope(t, ts.URL)["failure_detection"]
	if !ok {
		t.Fatal("envelope missing key \"failure_detection\"")
	}
	if want := `{"detect_after_seconds":15}`; string(raw) != want {
		t.Errorf("failure_detection = %s, want %s", raw, want)
	}

	// Configure the served state with another value and read the raw block
	// back: the mock serves it as configured.
	configured := stateEnvelope(t, ts.URL)
	want := `{"detect_after_seconds":20}`
	configured["failure_detection"] = json.RawMessage(want)
	configureStateEnvelope(t, ts.URL, configured)
	raw, ok = stateEnvelope(t, ts.URL)["failure_detection"]
	if !ok {
		t.Fatal("envelope after configure-state missing key \"failure_detection\"")
	}
	if string(raw) != want {
		t.Errorf("failure_detection after configure-state = %s, want %s", raw, want)
	}

	// Configure the served state with its failure_detection key removed, the
	// way a suite splices a state together, and read the raw answer back.
	withoutBlock := stateEnvelope(t, ts.URL)
	delete(withoutBlock, "failure_detection")
	configureStateEnvelope(t, ts.URL, withoutBlock)
	raw, ok = stateEnvelope(t, ts.URL)["failure_detection"]
	if !ok {
		t.Fatal("envelope after configure-state missing key \"failure_detection\", want it present as null")
	}
	if string(raw) != "null" {
		t.Errorf("failure_detection after configure-state without the key = %s, want null", raw)
	}
}

// TestState_CarriesTheStateFreshnessMember pins the state_freshness member a
// fresh mock serves, null, what a control plane without a maximum age sends;
// that configure-state takes a block, with the 204 every caller of the route
// expects; and that the next pull serves the block back byte for byte.
func TestState_CarriesTheStateFreshnessMember(t *testing.T) {
	_, ts := newTestServer(t)

	raw, ok := stateEnvelope(t, ts.URL)["state_freshness"]
	if !ok {
		t.Fatal("envelope missing key \"state_freshness\", want it present as null")
	}
	if string(raw) != "null" {
		t.Errorf("state_freshness = %s, want null", raw)
	}

	configured := stateEnvelope(t, ts.URL)
	want := `{"max_age_seconds":180}`
	configured["state_freshness"] = json.RawMessage(want)
	configureStateEnvelope(t, ts.URL, configured)
	raw, ok = stateEnvelope(t, ts.URL)["state_freshness"]
	if !ok {
		t.Fatal("envelope after configure-state missing key \"state_freshness\"")
	}
	if string(raw) != want {
		t.Errorf("state_freshness after configure-state = %s, want %s", raw, want)
	}
}

// TestState_CarriesTheSharedSubnetsBlock proves the Mock criterion "Get the
// default state and read "shared_subnets":[]; put a state with an entry and
// read it back": a fresh mock serves the block as [], a configured entry is
// served back with its bridges in order, and a state configured with null is
// served with [] again, since the contract never sends null.
func TestState_CarriesTheSharedSubnetsBlock(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/v1/nodes/node-1/state")
	if err != nil {
		t.Fatalf("GET state: %v", err)
	}
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if !bytes.Contains(raw, []byte(`"shared_subnets":[]`)) {
		t.Errorf("default state = %s, want it to carry \"shared_subnets\":[]", raw)
	}

	// Configure the served state with one entry, the way a suite splices a
	// state together, and read it back from the pull.
	want := []api.NodeStateSharedSubnet{
		{Subnet: "10.20.0.0/16", Bridges: []string{testFixturePeerB2, testFixturePeerB1}},
	}
	encoded, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	configured := stateEnvelope(t, ts.URL)
	configured["shared_subnets"] = encoded
	configureStateEnvelope(t, ts.URL, configured)
	if got := getState(t, ts.URL).SharedSubnets; !reflect.DeepEqual(got, want) {
		t.Errorf("shared_subnets after configure-state = %+v, want %+v", got, want)
	}

	// Configure it with null and read [] back.
	withNull := stateEnvelope(t, ts.URL)
	withNull["shared_subnets"] = json.RawMessage("null")
	configureStateEnvelope(t, ts.URL, withNull)
	if got := stateEnvelope(t, ts.URL)["shared_subnets"]; string(got) != "[]" {
		t.Errorf("shared_subnets after configure-state with null = %s, want [] (never null)", got)
	}
}

// TestState_CarriesTheAreaBlock proves the mock criterion for the area
// member: a fresh mock serves it as null, the state of a node the Areas do
// not shape; a configured block is served back byte for byte; and a state
// whose area block carries a member outside the contract is refused with 400
// by the strict decode of configure-state and leaves the served block as it
// was.
func TestState_CarriesTheAreaBlock(t *testing.T) {
	_, ts := newTestServer(t)

	raw, ok := stateEnvelope(t, ts.URL)["area"]
	if !ok {
		t.Fatal("envelope missing key \"area\", want it present as null")
	}
	if string(raw) != "null" {
		t.Errorf("area = %s, want null", raw)
	}

	// Configure the served state with a block, the way a suite splices a
	// state together, and read the raw block back.
	configured := stateEnvelope(t, ts.URL)
	want := `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a8","border":false,"routes":[` +
		`{"area_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a9","prefixes":["10.61.0.0/16","10.99.0.9/32"],` +
		`"via":["` + testFixturePeerB1 + `","` + testFixturePeerB2 + `"]}]}`
	configured["area"] = json.RawMessage(want)
	configureStateEnvelope(t, ts.URL, configured)
	raw, ok = stateEnvelope(t, ts.URL)["area"]
	if !ok {
		t.Fatal("envelope after configure-state missing key \"area\"")
	}
	if string(raw) != want {
		t.Errorf("area after configure-state = %s, want %s", raw, want)
	}

	// A member the contract does not name, in the block or in a route, is
	// refused, and the block configured before is served on.
	for _, unknown := range []string{
		`{"id":"a","border":true,"routes":[],"name":"x"}`,
		`{"id":"a","border":true,"routes":[{"area_id":"b","prefixes":[],"via":[],"border":"x"}]}`,
	} {
		withUnknown := stateEnvelope(t, ts.URL)
		withUnknown["area"] = json.RawMessage(unknown)
		body, err := json.Marshal(withUnknown)
		if err != nil {
			t.Fatal(err)
		}
		resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-state", string(body))
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("configure-state with area %s: status = %d, want %d", unknown, resp.StatusCode, http.StatusBadRequest)
		}
		if raw := stateEnvelope(t, ts.URL)["area"]; string(raw) != want {
			t.Errorf("area after a refused configure-state = %s, want %s", raw, want)
		}
	}
}

// configureStateEnvelope posts envelope, a served state with members changed
// by key, to /test/configure-state, failing the test on a non-204 answer.
func configureStateEnvelope(t *testing.T, baseURL string, envelope map[string]json.RawMessage) {
	t.Helper()
	body, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	resp := doRequest(t, http.MethodPost, baseURL+"/test/configure-state", string(body))
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("configure-state status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}
}

// TestRotateSigningKey_RoundTrip walks the path a node enrolled before its
// Domain had a key of its own takes: the mock switches keys, the node refuses
// the next envelope until a pull hands it the new key, and then accepts both
// the envelope and a session token signed with it.
func TestRotateSigningKey_RoundTrip(t *testing.T) {
	_, ts := newTestServer(t)
	verifier := mockVerifier(t, ts.URL)

	key := rotateMockSigningKey(t, ts.URL)
	if !strings.HasPrefix(key.KeyID, "signing-domain-0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1-") {
		t.Errorf("key_id = %q, want the minted Domain key form", key.KeyID)
	}
	if pub, err := base64.StdEncoding.DecodeString(key.PublicKey); err != nil || len(pub) != ed25519.PublicKeySize {
		t.Fatalf("public_key %q decodes to %d bytes (err %v), want 32", key.PublicKey, len(pub), err)
	}
	pulled := getState(t, ts.URL).SigningKey
	if pulled == nil || pulled.KeyID != key.KeyID || pulled.PublicKey != key.PublicKey {
		t.Fatalf("pull's signing_key = %+v, want the rotated %+v", pulled, key)
	}

	resp := connectSSE(t, ts.URL, "node-1", 5*time.Second)
	defer resp.Body.Close()
	frames := startSSEFrames(resp.Body)
	inject := doRequest(t, http.MethodPost, ts.URL+"/test/inject-event", `{"id":"evt-rotated","type":"node_state_updated","payload":{}}`)
	inject.Body.Close()
	if inject.StatusCode != http.StatusNoContent {
		t.Fatalf("inject status = %d, want %d", inject.StatusCode, http.StatusNoContent)
	}
	frame, ok := frames.next(3 * time.Second)
	if !ok {
		t.Fatal("timed out waiting for injected event")
	}
	env := sseFrameEnvelope(t, frame)
	if env.KeyID != key.KeyID {
		t.Errorf("envelope key_id = %q, want the rotated %q", env.KeyID, key.KeyID)
	}
	if err := verifier.Verify(context.Background(), env); err == nil || err.Error() != "api: verifier: unknown signing key id" {
		t.Errorf("verifier from register: error = %v, want unknown signing key id", err)
	}
	if changed, err := verifier.Install(*pulled); err != nil || !changed {
		t.Fatalf("Install(pulled) = %v, %v; want true, nil", changed, err)
	}
	if err := verifier.Verify(context.Background(), env); err != nil {
		t.Errorf("verifier after installing the pulled key: %v", err)
	}

	tokenResp := mintMockSessionToken(t, ts.URL, `{"session_id":"sess-rotated","user":"root","ttl_seconds":600}`)
	defer tokenResp.Body.Close()
	if tokenResp.StatusCode != http.StatusOK {
		t.Fatalf("session-token status = %d, want %d", tokenResp.StatusCode, http.StatusOK)
	}
	var answer struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(tokenResp.Body).Decode(&answer); err != nil {
		t.Fatalf("decode token: %v", err)
	}
	now := time.Now()
	if _, err := tunnel.VerifySessionToken(answer.Token, verifier.TrustedKeys(now), "sess-rotated", "root", now); err != nil {
		t.Errorf("session token under the rotated key: %v", err)
	}
}

func TestRotateSigningKey_WrongMethod(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodGet, ts.URL+"/test/rotate-signing-key", "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

// TestRotateSigningKey_ConcurrentWithInject rotates the key while 20 goroutines
// inject events and pulls read it; under -race it proves every reader takes
// the key under signingMu.
func TestRotateSigningKey_ConcurrentWithInject(t *testing.T) {
	_, ts := newTestServer(t)
	sseResp := connectSSE(t, ts.URL, "node-1", 10*time.Second)
	defer sseResp.Body.Close()
	startSSEFrames(sseResp.Body)

	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 5 {
				body := fmt.Sprintf(`{"id":"evt-conc-%d-%d","type":"node_state_updated","payload":{}}`, i, j)
				resp := doRequest(t, http.MethodPost, ts.URL+"/test/inject-event", body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusNoContent {
					t.Errorf("inject %d/%d: status = %d, want %d", i, j, resp.StatusCode, http.StatusNoContent)
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		// This loop checks each status with t.Errorf, as the other concurrency
		// tests do, rather than through helpers that stop with t.Fatalf.
		for i := range 10 {
			for _, req := range []struct{ method, path string }{
				{http.MethodPost, "/test/rotate-signing-key"},
				{http.MethodGet, "/v1/nodes/node-1/state"},
			} {
				resp := doRequest(t, req.method, ts.URL+req.path, "")
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Errorf("%s %s #%d: status = %d, want %d", req.method, req.path, i, resp.StatusCode, http.StatusOK)
				}
			}
		}
	}()
	wg.Wait()
}

// TestReaddress_FollowsTheDeclaredFeatures pins that the mock moves the node
// only while its latest accepted heartbeat declared mesh_readdress: a list with
// a duplicate and another name declares it, and a heartbeat without the list
// withdraws it, after which a move is refused and changes nothing.
func TestReaddress_FollowsTheDeclaredFeatures(t *testing.T) {
	_, ts := newTestServer(t)

	declareFeatures(t, ts.URL, []string{api.FeatureMeshReaddress, api.FeatureMeshReaddress, "zz"})
	if status, code := answerStatusAndCode(t, http.MethodPost, ts.URL+"/test/readdress", `{"mesh_ip":"10.99.0.9"}`); status != http.StatusOK {
		t.Fatalf("readdress after declaring mesh_readdress = %d %q, want %d", status, code, http.StatusOK)
	}

	declareFeatures(t, ts.URL, nil)
	status, code := answerStatusAndCode(t, http.MethodPost, ts.URL+"/test/readdress", `{"mesh_ip":"10.99.0.1"}`)
	if status != http.StatusConflict || code != "node_cannot_readdress" {
		t.Errorf("readdress after a heartbeat without features = %d %q, want %d %q", status, code, http.StatusConflict, "node_cannot_readdress")
	}
	if got := getState(t, ts.URL).MeshIP; got != "10.99.0.9" {
		t.Errorf("mesh_ip after the refused move = %q, want %q", got, "10.99.0.9")
	}
}

// TestReaddress_RefusesInvalidBodies pins that an address outside the Domain's
// mesh, a value that is no address and a body with an unknown key are each
// refused with 400 and leave the node's address alone, while the node has
// declared mesh_readdress.
func TestReaddress_RefusesInvalidBodies(t *testing.T) {
	_, ts := newTestServer(t)
	declareFeatures(t, ts.URL, []string{api.FeatureMeshReaddress})

	for _, tt := range []struct {
		name, body, wantCode string
	}{
		{"outside the mesh", `{"mesh_ip":"192.168.0.5"}`, "invalid_mesh_ip"},
		{"no address", `{"mesh_ip":"x"}`, "invalid_mesh_ip"},
		{"unknown key", `{"mesh_ip":"10.99.0.9","previous_mesh_ip":"10.99.0.1"}`, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			status, code := answerStatusAndCode(t, http.MethodPost, ts.URL+"/test/readdress", tt.body)
			if status != http.StatusBadRequest || code != tt.wantCode {
				t.Errorf("answer = %d %q, want %d %q", status, code, http.StatusBadRequest, tt.wantCode)
			}
		})
	}
	if got := getState(t, ts.URL).MeshIP; got != "10.99.0.1" {
		t.Errorf("mesh_ip after the refused bodies = %q, want %q", got, "10.99.0.1")
	}

	resp := doRequest(t, http.MethodGet, ts.URL+"/test/readdress", "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

// TestReaddress_MovesTheNodeAddress pins that a move answers both addresses
// and that the next pull carries the new one in mesh_ip and in the node's
// dns.hosts entry, whatever the configured snapshot holds, as does the answer
// of the next registration.
func TestReaddress_MovesTheNodeAddress(t *testing.T) {
	srv, ts := newTestServer(t)
	declareFeatures(t, ts.URL, []string{api.FeatureMeshReaddress})

	resp := doRequest(t, http.MethodPost, ts.URL+"/test/readdress", `{"mesh_ip":"10.99.0.9"}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("readdress status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	var answer map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil {
		t.Fatalf("decode readdress: %v", err)
	}
	if want := map[string]string{"mesh_ip": "10.99.0.9", "previous_mesh_ip": "10.99.0.1"}; !reflect.DeepEqual(answer, want) {
		t.Errorf("readdress answer = %v, want %v", answer, want)
	}

	// The pull right after the move carries the new address.
	configured := getState(t, ts.URL)
	if configured.DNS == nil || len(configured.DNS.Hosts) == 0 || configured.DNS.Hosts[0].NodeID != testMockNodeID {
		t.Fatalf("dns = %+v, want the fixture's block with the node's entry first", configured.DNS)
	}
	if configured.MeshIP != "10.99.0.9" || configured.DNS.Hosts[0].MeshIP != "10.99.0.9" {
		t.Errorf("first pull = mesh_ip %q, node host %q; want both %q", configured.MeshIP, configured.DNS.Hosts[0].MeshIP, "10.99.0.9")
	}

	// The configured snapshot names the node at another address, which the
	// pull overrides without rewriting the fixture.
	configured.MeshIP = "10.99.0.77"
	configured.DNS.Hosts[0].MeshIP = "10.99.0.77"
	body, err := json.Marshal(configured)
	if err != nil {
		t.Fatal(err)
	}
	configure := doRequest(t, http.MethodPost, ts.URL+"/test/configure-state", string(body))
	configure.Body.Close()
	if configure.StatusCode != http.StatusNoContent {
		t.Fatalf("configure-state status = %d, want %d", configure.StatusCode, http.StatusNoContent)
	}

	state := getState(t, ts.URL)
	if state.MeshIP != "10.99.0.9" {
		t.Errorf("mesh_ip = %q, want %q", state.MeshIP, "10.99.0.9")
	}
	if state.DNS == nil {
		t.Fatal("dns = null, want the fixture's block")
	}
	wantHosts := []api.NodeStateDNSHost{
		{NodeID: testMockNodeID, FQDN: "node-1.app.e2e.internal", MeshIP: "10.99.0.9"},
		{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", FQDN: "peer-1.app.e2e.internal", MeshIP: "10.99.0.2"},
		{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", FQDN: "peer-2.app.e2e.internal", MeshIP: "10.99.0.3"},
	}
	if !reflect.DeepEqual(state.DNS.Hosts, wantHosts) {
		t.Errorf("dns hosts = %+v, want %+v", state.DNS.Hosts, wantHosts)
	}
	if fixture := srv.GetState(); fixture.MeshIP != "10.99.0.77" || fixture.DNS.Hosts[0].MeshIP != "10.99.0.77" {
		t.Errorf("configured fixture = mesh_ip %q, node host %q; want both left at %q", fixture.MeshIP, fixture.DNS.Hosts[0].MeshIP, "10.99.0.77")
	}

	if got := registerMock(t, ts.URL).MeshIP; got != "10.99.0.9" {
		t.Errorf("register mesh_ip = %q, want %q", got, "10.99.0.9")
	}
}

// TestInjectEvent_UncanonicalPayload_Returns400 pins that a payload the
// canonical form cannot carry is refused rather than signed or dropped.
func TestInjectEvent_UncanonicalPayload_Returns400(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPost, ts.URL+"/test/inject-event", `{"id":"evt-big","type":"node_state_updated","payload":1e400}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
}

// TestEvents_MonotonicSequences asserts consecutive broadcasts carry frame ids
// 1, 2, 3.
func TestEvents_MonotonicSequences(t *testing.T) {
	_, ts := newTestServer(t)

	resp := connectSSE(t, ts.URL, "node-1", 5*time.Second)
	defer resp.Body.Close()
	frames := startSSEFrames(resp.Body)

	for i := 1; i <= 3; i++ {
		r := doRequest(t, http.MethodPost, ts.URL+"/test/inject-event",
			fmt.Sprintf(`{"id":"evt-seq-%d","type":"seq_test","payload":{}}`, i))
		r.Body.Close()
	}
	for want := uint64(1); want <= 3; want++ {
		frame, ok := frames.next(3 * time.Second)
		if !ok {
			t.Fatalf("timed out waiting for frame %d", want)
		}
		if got := sseFrameID(t, frame); got != want {
			t.Errorf("frame id = %d, want %d", got, want)
		}
	}
}

// TestEvents_RingCapDropsOldest broadcasts 70 envelopes with no clients and
// asserts the replay ring holds exactly the last 64 (seq 7..70).
func TestEvents_RingCapDropsOldest(t *testing.T) {
	srv := mockapi.New()
	srv.KeepAliveInterval = 10 * time.Second
	ts := httptest.NewServer(withBearerEnvelope(srv))
	t.Cleanup(ts.Close)

	for i := 1; i <= 70; i++ {
		srv.BroadcastSSE(makeEnvelope("ring_test", fmt.Sprintf("evt-ring-%d", i), json.RawMessage(`{}`)))
	}

	resp := connectSSECursor(t, ts.URL, "node-1", "0", 5*time.Second)
	defer resp.Body.Close()
	frames := startSSEFrames(resp.Body)

	for i := 0; i < eventRingReplayCount; i++ {
		frame, ok := frames.next(3 * time.Second)
		if !ok {
			t.Fatalf("timed out after %d replayed frames", i)
		}
		if got, want := sseFrameID(t, frame), uint64(7+i); got != want {
			t.Errorf("replayed frame %d seq = %d, want %d", i, got, want)
		}
	}
	// The ring holds exactly 64 entries: no 65th replay frame arrives.
	if frame, ok := frames.next(300 * time.Millisecond); ok {
		t.Errorf("unexpected 65th replay frame: %q", frame)
	}
}

// eventRingReplayCount mirrors the mock's ring capacity for the ring-cap test.
const eventRingReplayCount = 64

// TestEvents_RecordsWhileDescoped asserts a broadcast made while descoped is
// still recorded and replays once the stream is restored.
func TestEvents_RecordsWhileDescoped(t *testing.T) {
	srv := mockapi.New()
	srv.KeepAliveInterval = 10 * time.Second
	ts := httptest.NewServer(withBearerEnvelope(srv))
	t.Cleanup(ts.Close)

	configureEvents(t, ts.URL, "descoped")
	srv.BroadcastSSE(makeEnvelope("descoped_record", "evt-descoped-001", json.RawMessage(`{}`)))
	configureEvents(t, ts.URL, "streaming")

	resp := connectSSECursor(t, ts.URL, "node-1", "0", 5*time.Second)
	defer resp.Body.Close()
	frames := startSSEFrames(resp.Body)

	frame, ok := frames.next(3 * time.Second)
	if !ok {
		t.Fatal("timed out waiting for the event recorded while descoped")
	}
	if !strings.Contains(frame, "descoped_record") {
		t.Errorf("expected the descoped-broadcast event, got: %q", frame)
	}
	if got := sseFrameID(t, frame); got != 1 {
		t.Errorf("replayed seq = %d, want 1", got)
	}
}

// TestEvents_ReplayFromCursor asserts a Last-Event-ID cursor replays exactly the
// buffered envelopes above it, in order, then continues live.
func TestEvents_ReplayFromCursor(t *testing.T) {
	srv := mockapi.New()
	srv.KeepAliveInterval = 10 * time.Second
	ts := httptest.NewServer(withBearerEnvelope(srv))
	t.Cleanup(ts.Close)

	for i := 1; i <= 5; i++ {
		srv.BroadcastSSE(makeEnvelope("replay_test", fmt.Sprintf("evt-replay-%d", i), json.RawMessage(`{}`)))
	}

	resp := connectSSECursor(t, ts.URL, "node-1", "2", 5*time.Second)
	defer resp.Body.Close()
	frames := startSSEFrames(resp.Body)

	for want := uint64(3); want <= 5; want++ {
		frame, ok := frames.next(3 * time.Second)
		if !ok {
			t.Fatalf("timed out waiting for replay frame %d", want)
		}
		if got := sseFrameID(t, frame); got != want {
			t.Errorf("replay frame id = %d, want %d", got, want)
		}
	}

	// Live delivery continues after replay: a fresh broadcast is seq 6.
	srv.BroadcastSSE(makeEnvelope("replay_test", "evt-replay-live", json.RawMessage(`{}`)))
	frame, ok := frames.next(3 * time.Second)
	if !ok {
		t.Fatal("timed out waiting for the live event after replay")
	}
	if got := sseFrameID(t, frame); got != 6 {
		t.Errorf("live frame id = %d, want 6", got)
	}
}

// TestEvents_TailFromNow asserts that both an absent and an empty Last-Event-ID
// header replay nothing.
func TestEvents_TailFromNow(t *testing.T) {
	tests := []struct {
		name   string
		header func(r *http.Request)
	}{
		{"absent_header", func(r *http.Request) {}},
		{"empty_header", func(r *http.Request) { r.Header.Set("Last-Event-ID", "") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := mockapi.New()
			srv.KeepAliveInterval = 10 * time.Second
			ts := httptest.NewServer(withBearerEnvelope(srv))
			t.Cleanup(ts.Close)

			// Buffer events the tail-from-now stream must NOT replay.
			for i := 1; i <= 3; i++ {
				srv.BroadcastSSE(makeEnvelope("tail_test", fmt.Sprintf("evt-tail-%d", i), json.RawMessage(`{}`)))
			}

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/v1/nodes/node-1/events", nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Header.Set("Accept", "text/event-stream")
			tt.header(req)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("GET events: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
			}

			frames := startSSEFrames(resp.Body)
			if frame, ok := frames.next(300 * time.Millisecond); ok {
				t.Errorf("tail-from-now replayed a buffered event: %q", frame)
			}
		})
	}
}

// TestEvents_BadCursor asserts an unparseable or negative Last-Event-ID is a 400
// problem+json without opening the stream.
func TestEvents_BadCursor(t *testing.T) {
	for _, cursor := range []string{"abc", "-1"} {
		t.Run(cursor, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := connectSSECursor(t, ts.URL, "node-1", cursor, 3*time.Second)
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
			}
			if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
				t.Errorf("Content-Type = %q, want %q", ct, "application/problem+json")
			}
			var problem map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			if problem["code"] != "invalid_cursor" {
				t.Errorf("code = %v, want %q", problem["code"], "invalid_cursor")
			}
		})
	}
}

// TestEvents_DescopedMode asserts descoping answers the spec's 501, tears down an
// open stream, and that streaming restores 200.
func TestEvents_DescopedMode(t *testing.T) {
	srv := mockapi.New()
	srv.KeepAliveInterval = 10 * time.Second
	ts := httptest.NewServer(withBearerEnvelope(srv))
	t.Cleanup(ts.Close)

	// An open stream in streaming mode is torn down when the mode flips.
	openResp := connectSSE(t, ts.URL, "node-1", 10*time.Second)
	defer openResp.Body.Close()

	configureEvents(t, ts.URL, "descoped")

	closed := make(chan struct{})
	go func() {
		buf := make([]byte, 512)
		for {
			if _, err := openResp.Body.Read(buf); err != nil {
				close(closed)
				return
			}
		}
	}()
	select {
	case <-closed:
		// Stream closed as expected.
	case <-time.After(3 * time.Second):
		t.Error("open stream did not close after the descope flip")
	}

	// A new events request while descoped is the spec's 501.
	descResp := connectSSE(t, ts.URL, "node-1", 3*time.Second)
	defer descResp.Body.Close()
	if descResp.StatusCode != http.StatusNotImplemented {
		t.Errorf("descoped status = %d, want %d", descResp.StatusCode, http.StatusNotImplemented)
	}
	if ct := descResp.Header.Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/problem+json")
	}
	var problem map[string]any
	if err := json.NewDecoder(descResp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if problem["code"] != "signed_event_bus_not_provisioned" {
		t.Errorf("code = %v, want %q", problem["code"], "signed_event_bus_not_provisioned")
	}

	// Flipping back to streaming restores a 200 stream.
	configureEvents(t, ts.URL, "streaming")
	okResp := connectSSE(t, ts.URL, "node-1", 3*time.Second)
	defer okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Errorf("restored status = %d, want %d", okResp.StatusCode, http.StatusOK)
	}
}

// TestConfigureEvents_Validation asserts strict validation of
// POST /test/configure-events and its method-not-allowed fallback.
func TestConfigureEvents_Validation(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		body       string
		wantStatus int
	}{
		{"unknown_mode", http.MethodPost, `{"mode":"bogus"}`, http.StatusBadRequest},
		{"malformed_body", http.MethodPost, "not-json", http.StatusBadRequest},
		{"unknown_field", http.MethodPost, `{"mode":"streaming","extra":1}`, http.StatusBadRequest},
		{"wrong_method", http.MethodGet, "", http.StatusMethodNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doRequest(t, tt.method, ts.URL+"/test/configure-events", tt.body)
			defer resp.Body.Close()
			if resp.StatusCode != tt.wantStatus {
				t.Errorf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}
		})
	}
}

// TestEvents_RequestCountIncrements asserts every events request is counted,
// including the bad-cursor 400 and descoped 501 answers.
func TestEvents_RequestCountIncrements(t *testing.T) {
	_, ts := newTestServer(t)

	// A bad cursor (400) counts.
	badResp := connectSSECursor(t, ts.URL, "node-1", "abc", 3*time.Second)
	badResp.Body.Close()

	// Descoped answers (501) count.
	configureEvents(t, ts.URL, "descoped")
	for i := 0; i < 2; i++ {
		resp := connectSSE(t, ts.URL, "node-1", 3*time.Second)
		resp.Body.Close()
	}

	a := getAssertions(t, ts.URL)
	if a.EventsRequestCount != 3 {
		t.Errorf("events_request_count = %d, want 3 (1 bad-cursor 400 + 2 descoped 501)", a.EventsRequestCount)
	}
}

// ---------------------------------------------------------------------------
// GET /test/assertions
// ---------------------------------------------------------------------------

func TestAssertions_ReturnsCorrectCountsAfterMixedCalls(t *testing.T) {
	_, ts := newTestServer(t)

	// Call register once.
	resp, err := http.Post(ts.URL+"/v1/register", "application/json", strings.NewReader(registerBody))
	if err != nil {
		t.Fatalf("POST register: %v", err)
	}
	resp.Body.Close()

	// Call heartbeat twice.
	for i := 0; i < 2; i++ {
		resp, err := http.Post(ts.URL+"/v1/nodes/n1/heartbeat", "application/json", strings.NewReader(validHeartbeatBody()))
		if err != nil {
			t.Fatalf("POST heartbeat #%d: %v", i+1, err)
		}
		resp.Body.Close()
	}

	// Call state once.
	resp, err = http.Get(ts.URL + "/v1/nodes/n1/state")
	if err != nil {
		t.Fatalf("GET state: %v", err)
	}
	resp.Body.Close()

	// Call all new endpoints.
	// Arm a pending rotation so the keys/rotate call below completes (the
	// registered key differs from keyRotateBody's fresh key).
	resp = doRequest(t, http.MethodPost, ts.URL+"/test/configure-heartbeat", `{"reconcile":true,"rotate_keys":true}`)
	resp.Body.Close()
	resp = doRequest(t, http.MethodPost, ts.URL+"/v1/keys/rotate", keyRotateBody)
	resp.Body.Close()
	resp = doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/n1/capabilities", capabilitiesBody)
	resp.Body.Close()
	resp = doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/n1/endpoint", validEndpointBody())
	resp.Body.Close()
	resp = doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/n1/endpoint-candidates", endpointCandidatesBody("10.0.0.5:51820"))
	resp.Body.Close()
	resp, err = http.Get(ts.URL + "/v1/nodes/n1/secrets/db-password")
	if err != nil {
		t.Fatalf("GET secrets: %v", err)
	}
	resp.Body.Close()
	// Exercise both per-key report legs: PUT stores the entry, DELETE removes it.
	reportPath := ts.URL + "/v1/nodes/n1/state/reports/cpu.load"
	resp = doRequest(t, http.MethodPut, reportPath, reportBody)
	resp.Body.Close()
	resp = doRequest(t, http.MethodDelete, reportPath, "")
	resp.Body.Close()
	// Drive one execution through the over-ceiling upload leg: the declaring
	// callback (ack→started→declare) mints a presigned URL, and the PUT stores
	// the bytes. This exercises both the callback and upload routes/counters.
	uploadURL := declareExecUpload(t, ts.URL, "exec-mixed", 4)
	putResp := doRequest(t, http.MethodPut, uploadURL, "abcd")
	putResp.Body.Close()
	resp = doIngest(t, http.MethodPost, ts.URL+"/v1/nodes/n1/metrics", "application/json", metricsBatchBody, nil)
	resp.Body.Close()
	resp = doIngest(t, http.MethodPost, ts.URL+"/v1/nodes/n1/logs", "application/x-ndjson", logsBatchBody, nil)
	resp.Body.Close()
	resp = doIngest(t, http.MethodPost, ts.URL+"/v1/nodes/n1/audit", "application/x-ndjson", auditBatchBody, nil)
	resp.Body.Close()
	// The activity endpoint answers only for a live session of the row's kind,
	// and the relay offer only for a live desktop session.
	configureSessions(t, ts.URL, stateSession("sess-001", 22), sessionOfKind("sess-desktop-001", api.SessionKindDesktop))
	resp = doRequest(t, http.MethodPost, ts.URL+"/v1/nodes/"+testMockNodeID+"/sessions/sess-001", `{"tcp":{"phase":"session_started"}}`)
	resp.Body.Close()
	resp = doRequest(t, http.MethodGet, desktopRelaysURL(ts.URL, "sess-desktop-001"), "")
	resp.Body.Close()
	resp = doRequest(t, http.MethodPost, ts.URL+"/v1/nodes/n1/integrity-violations", integrityViolationBody)
	resp.Body.Close()
	resp = doRequest(t, http.MethodPost, ts.URL+"/v1/nodes/n1/handshakes", handshakeBody())
	resp.Body.Close()
	resp = doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/n1/policy-status", policyStatusBody(t, fixturePolicyReport()))
	resp.Body.Close()
	resp = doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/n1/ingress-status", ingressStatusBody(t, api.IngressStateEnabled))
	resp.Body.Close()
	resp = doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/n1/user-access-status", userAccessStatusContractExample)
	resp.Body.Close()
	resp = doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/n1/site-to-site-status", siteToSiteStatusContractExample)
	resp.Body.Close()
	resp = doRequest(t, http.MethodPut, ts.URL+desktopStatusPath, desktopStatusContractExample)
	resp.Body.Close()
	resp = doRequest(t, http.MethodPut, ts.URL+desktopRelayStatusPath, desktopRelayStatusContractExample)
	resp.Body.Close()
	resp = doRequest(t, http.MethodPut, ts.URL+timeServerStatusPath, timeServerStatusContractExample)
	resp.Body.Close()
	// The hook version fetch serves only a version the hooks block lists.
	publishHookVersions(t, ts.URL, hookVersionEntry("backup-db", 1, testHookScript, nil))
	resp = doRequest(t, http.MethodGet, hookVersionURL(ts.URL, testMockNodeID, "backup-db", 1), "")
	resp.Body.Close()

	// Inject one SSE event.
	envJSON, _ := json.Marshal(makeEnvelope("test_mixed", "evt-mixed-001", json.RawMessage(`{}`)))
	resp = doRequest(t, http.MethodPost, ts.URL+"/test/inject-event", string(envJSON))
	resp.Body.Close()

	// Verify all counters via /test/assertions.
	a := getAssertions(t, ts.URL)
	if a.RegisterCount != 1 {
		t.Errorf("registration_count = %d, want 1", a.RegisterCount)
	}
	if a.HeartbeatCount != 2 {
		t.Errorf("heartbeat_count = %d, want 2", a.HeartbeatCount)
	}
	if a.StateCount != 1 {
		t.Errorf("state_count = %d, want 1", a.StateCount)
	}
	if a.KeyRotateCount != 1 {
		t.Errorf("key_rotate_count = %d, want 1", a.KeyRotateCount)
	}
	if a.CapabilitiesCount != 1 {
		t.Errorf("capabilities_count = %d, want 1", a.CapabilitiesCount)
	}
	if a.EndpointCount != 1 {
		t.Errorf("endpoint_count = %d, want 1", a.EndpointCount)
	}
	if a.EndpointCandidatesCount != 1 {
		t.Errorf("endpoint_candidates_count = %d, want 1", a.EndpointCandidatesCount)
	}
	if a.SecretsCount != 1 {
		t.Errorf("secrets_count = %d, want 1", a.SecretsCount)
	}
	if a.ReportPutCount != 1 {
		t.Errorf("report_put_count = %d, want 1", a.ReportPutCount)
	}
	if a.ReportDeleteCount != 1 {
		t.Errorf("report_delete_count = %d, want 1", a.ReportDeleteCount)
	}
	if a.ExecutionCallbackCount != 3 {
		t.Errorf("execution_callback_count = %d, want 3", a.ExecutionCallbackCount)
	}
	if a.ExecutionUploadCount != 1 {
		t.Errorf("execution_upload_count = %d, want 1", a.ExecutionUploadCount)
	}
	if a.MetricsCount != 1 {
		t.Errorf("metrics_count = %d, want 1", a.MetricsCount)
	}
	if a.LogsCount != 1 {
		t.Errorf("logs_count = %d, want 1", a.LogsCount)
	}
	if a.AuditCount != 1 {
		t.Errorf("audit_count = %d, want 1", a.AuditCount)
	}
	if a.SessionActivityCount != 1 {
		t.Errorf("session_activity_count = %d, want 1", a.SessionActivityCount)
	}
	if a.SessionActivityRejectedCount != 0 {
		t.Errorf("session_activity_rejected_count = %d, want 0", a.SessionActivityRejectedCount)
	}
	if a.IntegrityViolationCount != 1 {
		t.Errorf("integrity_violation_count = %d, want 1", a.IntegrityViolationCount)
	}
	if a.HandshakeReportCount != 1 {
		t.Errorf("handshake_report_count = %d, want 1", a.HandshakeReportCount)
	}
	if a.PolicyStatusCount != 1 {
		t.Errorf("policy_status_count = %d, want 1", a.PolicyStatusCount)
	}
	if a.IngressStatusCount != 1 {
		t.Errorf("ingress_status_count = %d, want 1", a.IngressStatusCount)
	}
	if a.UserAccessStatusCount != 1 {
		t.Errorf("user_access_status_count = %d, want 1", a.UserAccessStatusCount)
	}
	if a.SiteToSiteStatusCount != 1 {
		t.Errorf("site_to_site_status_count = %d, want 1", a.SiteToSiteStatusCount)
	}
	if a.DesktopStatusCount != 1 {
		t.Errorf("desktop_status_count = %d, want 1", a.DesktopStatusCount)
	}
	if a.DesktopRelayStatusCount != 1 {
		t.Errorf("desktop_relay_status_count = %d, want 1", a.DesktopRelayStatusCount)
	}
	if a.DesktopRelaysFetchCount != 1 {
		t.Errorf("desktop_relays_fetch_count = %d, want 1", a.DesktopRelaysFetchCount)
	}
	if a.TimeServerStatusCount != 1 {
		t.Errorf("time_server_status_count = %d, want 1", a.TimeServerStatusCount)
	}
	if a.HookFetchCount != 1 {
		t.Errorf("hook_fetch_count = %d, want 1", a.HookFetchCount)
	}
	if a.InjectEventCount != 1 {
		t.Errorf("inject_event_count = %d, want 1", a.InjectEventCount)
	}
}

func TestAssertions_InitialZero(t *testing.T) {
	_, ts := newTestServer(t)

	a := getAssertions(t, ts.URL)
	assertAllCountersEqual(t, a, 0)
}

// ---------------------------------------------------------------------------
// Concurrent counters
// ---------------------------------------------------------------------------

func TestConcurrentCounters(t *testing.T) {
	srv, ts := newTestServer(t)

	// The session activity fan-out posts tcp rows, so its id has to resolve to a
	// live tcp session for all n of them to count as accepted, and the relay
	// offer fan-out fetches the offer of a live desktop session. The hook
	// version fan-out fetches a configured version, so the hooks block has to
	// list it. One snapshot carries both blocks, because each one replaces the
	// fixture.
	configured := configureHookVersions(t, ts.URL, 0, hookVersionEntry("conc-hook", 1, testHookScript, nil))
	sessions := []api.NodeStateSession{stateSession("sess-conc", 22), sessionOfKind("sess-conc-desktop", api.SessionKindDesktop)}
	hooks := []api.NodeStateHook{{Name: "conc-hook", Version: 1, Checksum: configured[0].Checksum}}
	srv.SetState(api.NodeStateSnapshot{Sessions: &sessions, Hooks: &hooks})
	// The uplink access key fan-out fetches a configured key.
	configureUplinkKeys(t, ts.URL, `{"keys":[{"uplink_node_id":"`+testUplinkNodeID+`","key_id":"`+testUplinkKeyID+`","name":"site-e2e","secret":"`+testUplinkSecret+`"}]}`)
	// The proxy password fan-out fetches a configured password.
	configureProxyPasswords(t, ts.URL, `{"passwords":[{"password_id":"`+testProxyPasswordID+`","password":"`+testProxyPassword+`"}]}`)

	const n = 100

	type endpointDef struct {
		method string
		path   string
		body   string
	}
	endpoints := []endpointDef{
		{http.MethodPost, "/v1/register", registerBody},
		{http.MethodPost, "/v1/nodes/node-1/heartbeat", validHeartbeatBody()},
		{http.MethodGet, "/v1/nodes/node-1/state", ""},
		{http.MethodPut, "/v1/nodes/node-1/capabilities", capabilitiesBody},
		{http.MethodPut, "/v1/nodes/node-1/endpoint", validEndpointBody()},
		{http.MethodPut, "/v1/nodes/node-1/endpoint-candidates", endpointCandidatesBody("10.0.0.5:51820")},
		{http.MethodGet, "/v1/nodes/node-1/secrets/key1", ""},
		{http.MethodPost, "/v1/nodes/node-1/metrics", metricsBatchBody},
		{http.MethodPost, "/v1/nodes/node-1/logs", logsBatchBody},
		{http.MethodPost, "/v1/nodes/node-1/audit", auditBatchBody},
		{http.MethodPost, "/v1/nodes/" + testMockNodeID + "/sessions/sess-conc", `{"tcp":{"phase":"session_started"}}`},
		{http.MethodPost, "/v1/nodes/" + testMockNodeID + "/sessions/sess-conc", `{"tcp":{"phase":"session_active"}}`},
		{http.MethodPost, "/v1/nodes/node-1/integrity-violations", integrityViolationBody},
		{http.MethodPost, "/v1/nodes/node-1/handshakes", handshakeBody(handshakeEntry(testFixturePeerB1, 5, "198.51.100.7:51820"))},
		{http.MethodPut, "/v1/nodes/node-1/policy-status", policyStatusBody(t, fixturePolicyReport())},
		{http.MethodPut, "/v1/nodes/node-1/ingress-status", ingressStatusBody(t, api.IngressStateOptedOut)},
		{http.MethodPut, "/v1/nodes/node-1/user-access-status", userAccessStatusContractExample},
		{http.MethodPut, "/v1/nodes/node-1/site-to-site-status", siteToSiteStatusContractExample},
		{http.MethodGet, "/v1/nodes/" + testMockNodeID + "/peers/" + testFixturePeerB1 + "/psk", ""},
		{http.MethodGet, "/v1/nodes/" + testMockNodeID + "/hooks/conc-hook/versions/1", ""},
		{http.MethodPut, uplinkStatusPath, `{"state":"stopped"}`},
		{http.MethodGet, uplinkAccessKeyPath(testMockNodeID, testUplinkNodeID, testUplinkKeyID), ""},
		{http.MethodPut, agentSettingsStatusPath, agentSettingsStartReport},
		{http.MethodPut, desktopStatusPath, desktopStatusContractExample},
		{http.MethodPut, desktopRelayStatusPath, desktopRelayStatusContractExample},
		{http.MethodGet, "/v1/nodes/" + testMockNodeID + "/sessions/sess-conc-desktop/desktop-relays", ""},
		{http.MethodPut, timeServerStatusPath, timeServerStatusContractExample},
		{http.MethodGet, proxyPasswordPath(testMockNodeID, testProxyPasswordID), ""},
		{http.MethodGet, "/downloads/plexd/linux-amd64", ""},
		{http.MethodPost, "/test/inject-event", `{"id":"e1","type":"conc","payload":{},"signature":"s"}`},
	}

	// http.DefaultClient keeps two idle connections per host, and a response
	// whose body is closed without being read cannot be reused at all, so this
	// fan-out of well over a thousand requests used to need a socket each.
	// Windows runs out of ephemeral ports long before the last one lands, and
	// the failures were dropped on the floor, surfacing as counters that were
	// merely short — which reads like a lost update in the server rather than a
	// request that never arrived. Pool the connections, bound the burst, drain
	// every body, and report what fails.
	transport := &http.Transport{
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 128,
		IdleConnTimeout:     30 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport}
	inFlight := make(chan struct{}, 64)
	errs := make(chan error, 8*n*len(endpoints))

	send := func(req *http.Request) {
		inFlight <- struct{}{}
		defer func() { <-inFlight }()
		resp, err := client.Do(req)
		if err != nil {
			errs <- err
			return
		}
		defer resp.Body.Close()
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			errs <- err
		}
	}

	var wg sync.WaitGroup
	wg.Add(n * len(endpoints))

	for _, ep := range endpoints {
		for i := 0; i < n; i++ {
			go func(e endpointDef) {
				defer wg.Done()
				var bodyReader io.Reader
				if e.body != "" {
					bodyReader = strings.NewReader(e.body)
				}
				req, err := http.NewRequest(e.method, ts.URL+e.path, bodyReader)
				if err != nil {
					errs <- err
					return
				}
				if e.body != "" {
					req.Header.Set("Content-Type", "application/json")
				}
				// Harmless on non-ingest routes; the metrics/logs/audit ingest
				// gate rejects a missing X-Plexsphere-Sent-At with 400.
				req.Header.Set("X-Plexsphere-Sent-At", time.Now().UTC().Format(time.RFC3339))
				send(req)
			}(ep)
		}
	}

	// Report writes need a distinct key per goroutine: each goroutine PUTs then
	// DELETEs its own key so both the put and delete counters reach n without the
	// two racing on a shared key (a delete of a missing key is a 404 that does not
	// count).
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			path := ts.URL + "/v1/nodes/node-1/state/reports/" + fmt.Sprintf("report.conc.%d", i)
			putReq, err := http.NewRequest(http.MethodPut, path, strings.NewReader(reportBody))
			if err != nil {
				errs <- err
				return
			}
			putReq.Header.Set("Content-Type", "application/json")
			send(putReq)
			delReq, err := http.NewRequest(http.MethodDelete, path, nil)
			if err != nil {
				errs <- err
				return
			}
			send(delReq)
		}(i)
	}

	// Execution callbacks need a distinct execution id per request; concurrent
	// callbacks for one id would fight the state machine. Fire n absent→ack
	// callbacks across n distinct ids so the callback counter reaches n.
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			eid := fmt.Sprintf("exec-conc-%d", i)
			req, err := http.NewRequest(http.MethodPost, ts.URL+"/v1/nodes/"+testMockNodeID+"/executions/"+eid, strings.NewReader(`{"status":"ack"}`))
			if err != nil {
				errs <- err
				return
			}
			req.Header.Set("Content-Type", "application/json")
			send(req)
		}(i)
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("request failed: %v", err)
	}

	a := getAssertions(t, ts.URL)
	assertAllCountersEqual(t, a, n)

	// KeyRotateCount and ExecutionUploadCount are stateful (see
	// statefulCounterFields) and exempt from the uniform pass above. No
	// keys/rotate calls and no presigned uploads run here, so both stay zero.
	if a.KeyRotateCount != 0 {
		t.Errorf("key_rotate_count = %d, want 0", a.KeyRotateCount)
	}
	if a.ExecutionUploadCount != 0 {
		t.Errorf("execution_upload_count = %d, want 0", a.ExecutionUploadCount)
	}
	// Every session activity row above named the seeded live session, so no
	// liveness refusal was drawn.
	if a.SessionActivityRejectedCount != 0 {
		t.Errorf("session_activity_rejected_count = %d, want 0", a.SessionActivityRejectedCount)
	}
	// The history holds every one of those rows, n of each of the two bodies.
	if rows := sessionRows(t, ts.URL, "sess-conc"); len(rows) != 2*n {
		t.Errorf("session rows = %d, want %d", len(rows), 2*n)
	}
	// No relay was opened, so no session connection was delivered, refused or
	// waited out.
	if a.SessionConnectionCount != 0 || a.SessionConnectionRejectedCount != 0 || a.SessionConnectionTimeoutCount != 0 {
		t.Errorf("session connection counters = %d/%d/%d (delivered/rejected/timed out), want 0/0/0",
			a.SessionConnectionCount, a.SessionConnectionRejectedCount, a.SessionConnectionTimeoutCount)
	}
	// Every request above presented the node's envelope, so nothing may have
	// been turned away.
	if a.UnauthorizedCount != 0 {
		t.Errorf("unauthorized_count = %d, want 0", a.UnauthorizedCount)
	}
}

// ---------------------------------------------------------------------------
// Key rotate endpoint
// ---------------------------------------------------------------------------

// registerNode performs a successful registration so the mock records the node's
// public key (nodePublicKey), a precondition for the rotation state machine.
func registerNode(t *testing.T, baseURL string) {
	t.Helper()
	resp := doRequest(t, http.MethodPost, baseURL+"/v1/register", registerBody)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register status = %d, want %d", resp.StatusCode, http.StatusCreated)
	}
}

// armRotation arms a pending rotation via the configure-heartbeat fixture.
func armRotation(t *testing.T, baseURL string) {
	t.Helper()
	resp := doRequest(t, http.MethodPost, baseURL+"/test/configure-heartbeat", `{"reconcile":true,"rotate_keys":true}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("configure-heartbeat status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}
}

// rotateBodyForKey builds a keys/rotate request body carrying the given key.
func rotateBodyForKey(key string) string {
	return fmt.Sprintf(`{"new_public_key":%q}`, key)
}

// freshRotateKey returns a valid 44-char standard-base64 X25519 key derived from
// seed. Seed 0 yields the register fixture key, so callers pass seed >= 2 for a
// key distinct from both the registered key and keyRotateKey (seed 1).
func freshRotateKey(seed byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// problemCode decodes an application/problem+json body and returns its code
// member, failing the test if the content type is wrong.
func problemCode(t *testing.T, resp *http.Response) string {
	t.Helper()
	if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/problem+json")
	}
	var problem map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	code, _ := problem["code"].(string)
	return code
}

func TestKeyRotate_CompletionFlow(t *testing.T) {
	_, ts := newTestServer(t)

	registerNode(t, ts.URL)
	armRotation(t, ts.URL)

	// Submit a fresh key: the armed rotation completes with a receipt.
	resp := doRequest(t, http.MethodPost, ts.URL+"/v1/keys/rotate", keyRotateBody)
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	var kr api.KeyRotateResponse
	if err := json.NewDecoder(resp.Body).Decode(&kr); err != nil {
		resp.Body.Close()
		t.Fatalf("decode: %v", err)
	}
	resp.Body.Close()
	if kr.RotationID == "" {
		t.Error("rotation_id is empty")
	}
	if kr.KID == "" {
		t.Error("kid is empty")
	}
	if kr.WrapKeyVersion < 1 {
		t.Errorf("wrap_key_version = %d, want >= 1", kr.WrapKeyVersion)
	}

	// Completion disarms: a second, different fresh key finds no pending rotation.
	resp2 := doRequest(t, http.MethodPost, ts.URL+"/v1/keys/rotate", rotateBodyForKey(freshRotateKey(9)))
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusConflict {
		t.Fatalf("second rotate status = %d, want %d", resp2.StatusCode, http.StatusConflict)
	}
	if code := problemCode(t, resp2); code != "keys_rotate_no_pending_rotation" {
		t.Errorf("code = %q, want %q", code, "keys_rotate_no_pending_rotation")
	}

	// The counter moved exactly once.
	a := getAssertions(t, ts.URL)
	if a.KeyRotateCount != 1 {
		t.Errorf("key_rotate_count = %d, want 1", a.KeyRotateCount)
	}
}

func TestKeyRotate_IdempotentRetry(t *testing.T) {
	_, ts := newTestServer(t)

	registerNode(t, ts.URL)
	armRotation(t, ts.URL)

	first := doRequest(t, http.MethodPost, ts.URL+"/v1/keys/rotate", keyRotateBody)
	var kr1 api.KeyRotateResponse
	if err := json.NewDecoder(first.Body).Decode(&kr1); err != nil {
		first.Body.Close()
		t.Fatalf("decode first: %v", err)
	}
	first.Body.Close()

	// Resubmitting the same key replays the stored receipt without moving the counter.
	second := doRequest(t, http.MethodPost, ts.URL+"/v1/keys/rotate", keyRotateBody)
	if second.StatusCode != http.StatusOK {
		second.Body.Close()
		t.Fatalf("retry status = %d, want %d", second.StatusCode, http.StatusOK)
	}
	var kr2 api.KeyRotateResponse
	if err := json.NewDecoder(second.Body).Decode(&kr2); err != nil {
		second.Body.Close()
		t.Fatalf("decode second: %v", err)
	}
	second.Body.Close()

	if kr2.RotationID != kr1.RotationID {
		t.Errorf("retry rotation_id = %q, want identical %q", kr2.RotationID, kr1.RotationID)
	}
	if kr2.WrapKeyVersion != kr1.WrapKeyVersion {
		t.Errorf("retry wrap_key_version = %d, want identical %d", kr2.WrapKeyVersion, kr1.WrapKeyVersion)
	}

	a := getAssertions(t, ts.URL)
	if a.KeyRotateCount != 1 {
		t.Errorf("key_rotate_count = %d, want 1 (retry must not move the counter)", a.KeyRotateCount)
	}
}

func TestKeyRotate_ArmingSources(t *testing.T) {
	tests := []struct {
		name string
		arm  func(t *testing.T, baseURL string)
	}{
		{
			name: "configure_heartbeat_fixture",
			arm:  armRotation,
		},
		{
			name: "served_heartbeat_response",
			arm: func(t *testing.T, baseURL string) {
				// Configure the fixture, then serve one heartbeat carrying
				// rotate_keys=true.
				cfg := doRequest(t, http.MethodPost, baseURL+"/test/configure-heartbeat", `{"reconcile":true,"rotate_keys":true}`)
				cfg.Body.Close()
				hb := doRequest(t, http.MethodPost, baseURL+"/v1/nodes/node-1/heartbeat", validHeartbeatBody())
				hb.Body.Close()
			},
		},
		{
			name: "injected_rotate_keys_event",
			arm: func(t *testing.T, baseURL string) {
				env := makeEnvelope(api.EventRotateKeys, "evt-rotate-001", json.RawMessage(`{}`))
				body, _ := json.Marshal(env)
				resp := doRequest(t, http.MethodPost, baseURL+"/test/inject-event", string(body))
				resp.Body.Close()
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			registerNode(t, ts.URL)
			tt.arm(t, ts.URL)

			// Armed: the fresh key completes.
			resp := doRequest(t, http.MethodPost, ts.URL+"/v1/keys/rotate", keyRotateBody)
			if resp.StatusCode != http.StatusOK {
				resp.Body.Close()
				t.Fatalf("rotate status = %d, want %d", resp.StatusCode, http.StatusOK)
			}
			resp.Body.Close()

			// Completion disarms: a second, different fresh key finds no pending rotation.
			resp2 := doRequest(t, http.MethodPost, ts.URL+"/v1/keys/rotate", rotateBodyForKey(freshRotateKey(7)))
			defer resp2.Body.Close()
			if resp2.StatusCode != http.StatusConflict {
				t.Fatalf("second rotate status = %d, want %d", resp2.StatusCode, http.StatusConflict)
			}
			if code := problemCode(t, resp2); code != "keys_rotate_no_pending_rotation" {
				t.Errorf("code = %q, want %q", code, "keys_rotate_no_pending_rotation")
			}
		})
	}
}

func TestKeyRotate_DenialTaxonomy(t *testing.T) {
	const path = "/v1/keys/rotate"

	tests := []struct {
		name       string
		setup      func(t *testing.T, baseURL string)
		body       string
		wantStatus int
		wantCode   string
	}{
		{name: "invalid_json", body: "not-json", wantStatus: http.StatusBadRequest, wantCode: "malformed_keys_rotate_request"},
		{name: "unknown_field", body: fmt.Sprintf(`{"new_public_key":%q,"node_id":"n1"}`, keyRotateKey), wantStatus: http.StatusBadRequest, wantCode: "malformed_keys_rotate_request"},
		{name: "body_too_large", body: fmt.Sprintf(`{"new_public_key":%q}`, strings.Repeat("a", 5000)), wantStatus: http.StatusRequestEntityTooLarge, wantCode: "keys_rotate_body_too_large"},
		{name: "not_44_char_key", body: `{"new_public_key":"short"}`, wantStatus: http.StatusUnprocessableEntity, wantCode: "keys_rotate_public_key_invalid"},
		{name: "zero_key", body: `{"new_public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`, wantStatus: http.StatusUnprocessableEntity, wantCode: "keys_rotate_public_key_invalid"},
		{
			name:       "unchanged_key_while_armed",
			setup:      func(t *testing.T, baseURL string) { registerNode(t, baseURL); armRotation(t, baseURL) },
			body:       rotateBodyForKey(testValidPubKey),
			wantStatus: http.StatusUnprocessableEntity,
			wantCode:   "keys_rotate_public_key_unchanged",
		},
		{
			name:       "unarmed_fresh_key",
			setup:      registerNode,
			body:       keyRotateBody,
			wantStatus: http.StatusConflict,
			wantCode:   "keys_rotate_no_pending_rotation",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			if tt.setup != nil {
				tt.setup(t, ts.URL)
			}

			resp := doRequest(t, http.MethodPost, ts.URL+path, tt.body)
			defer resp.Body.Close()
			if resp.StatusCode != tt.wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}
			if code := problemCode(t, resp); code != tt.wantCode {
				t.Errorf("code = %q, want %q", code, tt.wantCode)
			}
		})
	}
}

func TestKeyRotate_InvalidBody_Returns400(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPost, ts.URL+"/v1/keys/rotate", "not-json")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
	if code := problemCode(t, resp); code != "malformed_keys_rotate_request" {
		t.Errorf("code = %q, want %q", code, "malformed_keys_rotate_request")
	}
}

func TestKeyRotate_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/v1/keys/rotate")
	if err != nil {
		t.Fatalf("GET key rotate: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

// ---------------------------------------------------------------------------
// Capabilities endpoint
// ---------------------------------------------------------------------------

func TestCapabilities_Returns204AndCounter(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/capabilities", capabilitiesBody)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}

	a := getAssertions(t, ts.URL)
	if a.CapabilitiesCount != 1 {
		t.Errorf("capabilities_count = %d, want 1", a.CapabilitiesCount)
	}
}

func TestCapabilities_InvalidBody_Returns400(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/capabilities", "not-json")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
}

func TestCapabilities_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/capabilities", "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

// testImageDigest is a canonical image digest for plexd_hooks fixtures.
const testImageDigest = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// manifestWith returns capabilitiesBody with the given members added, so a case
// differs from a manifest the mock accepts only in what it sets.
func manifestWith(t *testing.T, extra map[string]any) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(capabilitiesBody), &m); err != nil {
		t.Fatal(err)
	}
	for k, v := range extra {
		m[k] = v
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Inventory fixtures: a plexd_hooks entry, a builtin action, a parameter, and
// n distinct copies of each.
func plexdHookEntry(name, digest string) map[string]any {
	return map[string]any{"name": name, "image_digest": digest}
}

func builtinActionEntry(name string, params ...map[string]any) map[string]any {
	return map[string]any{"name": name, "description": "the " + name + " builtin", "parameters": params}
}

func actionParamEntry(name string) map[string]any {
	return map[string]any{"name": name, "type": "string", "required": false, "description": "the " + name + " parameter"}
}

func plexdHookEntries(n int) []map[string]any {
	out := make([]map[string]any, n)
	for i := range out {
		out[i] = plexdHookEntry(fmt.Sprintf("hook-%03d", i), testImageDigest)
	}
	return out
}

func builtinActionEntries(n int) []map[string]any {
	out := make([]map[string]any, n)
	for i := range out {
		out[i] = builtinActionEntry(fmt.Sprintf("action.%03d", i))
	}
	return out
}

func actionParamEntries(n int) []map[string]any {
	out := make([]map[string]any, n)
	for i := range out {
		out[i] = actionParamEntry(fmt.Sprintf("param_%02d", i))
	}
	return out
}

// declaredHookEntry is a declared_hooks entry: a name, a valid digest, and the
// given metadata members.
func declaredHookEntry(name string, metadata map[string]any) map[string]any {
	entry := map[string]any{"name": name, "checksum": wireDigest}
	for k, v := range metadata {
		entry[k] = v
	}
	return entry
}

// wideHookEntry is a declared_hooks entry carrying all four metadata fields.
func wideHookEntry() map[string]any {
	return declaredHookEntry("nightly", map[string]any{
		"description":     "rotates the nightly backup",
		"parameters":      []map[string]any{actionParamEntry("retention")},
		"timeout_seconds": 300,
		"sandbox_level":   "none",
	})
}

// hookManifest is a manifest declaring the given hooks.
func hookManifest(t *testing.T, entries ...map[string]any) string {
	t.Helper()
	return manifestWith(t, map[string]any{"declared_hooks": entries})
}

// hookParams is a hook's parameters member holding one parameter whose field is
// set to value.
func hookParams(field, value string) map[string]any {
	param := actionParamEntry("retention")
	param[field] = value
	return map[string]any{"parameters": []map[string]any{param}}
}

// Both inventories in the shape the contract defines are accepted and counted,
// up to and including their caps.
func TestCapabilities_ValidInventories_Accepted(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra map[string]any
	}{
		{name: "both inventories", extra: map[string]any{
			"plexd_hooks": []map[string]any{
				{"name": "nightly-backup", "image_digest": testImageDigest, "parameters": map[string]string{"retention": "7d"}, "timeout_seconds": 300, "sandbox": true},
				plexdHookEntry("disk-check", testImageDigest),
			},
			"builtin_actions": []map[string]any{
				builtinActionEntry("service.upgrade", actionParamEntry("version"), actionParamEntry("checksum")),
				builtinActionEntry("system.info"),
			},
		}},
		{name: "128 hooks", extra: map[string]any{"plexd_hooks": plexdHookEntries(128)}},
		{name: "128 actions", extra: map[string]any{"builtin_actions": builtinActionEntries(128)}},
		{name: "64 parameters on one action", extra: map[string]any{
			"builtin_actions": []map[string]any{builtinActionEntry("wide", actionParamEntries(64)...)},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/capabilities", manifestWith(t, tc.extra))
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				body, _ := io.ReadAll(resp.Body)
				t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, http.StatusNoContent, body)
			}
			if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 1 {
				t.Errorf("capabilities_count = %d, want 1", a.CapabilitiesCount)
			}
		})
	}
}

// An action registered without parameters may reach the handler as
// `"parameters": null`. That is zero parameters, not a violation.
func TestCapabilities_NullActionParameters_Accepted(t *testing.T) {
	_, ts := newTestServer(t)

	body := manifestWith(t, map[string]any{
		"builtin_actions": []map[string]any{{"name": "service.restart", "description": "Restart plexd", "parameters": nil}},
	})
	if !strings.Contains(body, `"parameters":null`) {
		t.Fatalf("fixture lost its null parameters: %s", body)
	}

	resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/capabilities", body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}
}

// Every inventory invariant the contract states answers 422 with its own code,
// and a refused manifest is not counted.
func TestCapabilities_InventoryViolations_Return422(t *testing.T) {
	upperDigest := "sha256:" + strings.ToUpper(strings.TrimPrefix(testImageDigest, "sha256:"))

	for _, tc := range []struct {
		name  string
		extra map[string]any
		code  string
	}{
		{name: "hook without a name", code: "plexd_hook_invalid",
			extra: map[string]any{"plexd_hooks": []map[string]any{plexdHookEntry("  ", testImageDigest)}}},
		{name: "hook image digest missing", code: "plexd_hook_invalid",
			extra: map[string]any{"plexd_hooks": []map[string]any{{"name": "nightly"}}}},
		{name: "hook image digest is a tag", code: "plexd_hook_invalid",
			extra: map[string]any{"plexd_hooks": []map[string]any{plexdHookEntry("nightly", "latest")}}},
		{name: "hook image digest in uppercase hex", code: "plexd_hook_invalid",
			extra: map[string]any{"plexd_hooks": []map[string]any{plexdHookEntry("nightly", upperDigest)}}},
		{name: "negative hook timeout", code: "plexd_hook_invalid",
			extra: map[string]any{"plexd_hooks": []map[string]any{{"name": "nightly", "image_digest": testImageDigest, "timeout_seconds": -1}}}},
		{name: "duplicate hook", code: "plexd_hook_duplicate",
			extra: map[string]any{"plexd_hooks": []map[string]any{plexdHookEntry("nightly", testImageDigest), plexdHookEntry("nightly", testImageDigest)}}},
		{name: "129 hooks", code: "plexd_hooks_too_many",
			extra: map[string]any{"plexd_hooks": plexdHookEntries(129)}},
		{name: "action without a name", code: "builtin_action_invalid",
			extra: map[string]any{"builtin_actions": []map[string]any{builtinActionEntry(" ")}}},
		{name: "parameter without a name", code: "builtin_action_invalid",
			extra: map[string]any{"builtin_actions": []map[string]any{builtinActionEntry("service.upgrade", actionParamEntry(""))}}},
		{name: "parameter declared twice", code: "builtin_action_invalid",
			extra: map[string]any{"builtin_actions": []map[string]any{builtinActionEntry("service.upgrade", actionParamEntry("version"), actionParamEntry("version"))}}},
		{name: "duplicate action", code: "builtin_action_duplicate",
			extra: map[string]any{"builtin_actions": []map[string]any{builtinActionEntry("system.info"), builtinActionEntry("system.info")}}},
		{name: "129 actions", code: "builtin_actions_too_many",
			extra: map[string]any{"builtin_actions": builtinActionEntries(129)}},
		{name: "65 parameters on one action", code: "builtin_actions_too_many",
			extra: map[string]any{"builtin_actions": []map[string]any{builtinActionEntry("wide", actionParamEntries(65)...)}}},
		// plexd_hooks is checked before builtin_actions, the contract's order.
		{name: "both inventories invalid", code: "plexd_hook_invalid",
			extra: map[string]any{
				"plexd_hooks":     []map[string]any{plexdHookEntry("", testImageDigest)},
				"builtin_actions": []map[string]any{builtinActionEntry("")},
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/capabilities", manifestWith(t, tc.extra))
			defer resp.Body.Close()
			assertProblem(t, resp, http.StatusUnprocessableEntity, tc.code)
			if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 0 {
				t.Errorf("capabilities_count = %d, want 0 for a refused manifest", a.CapabilitiesCount)
			}
		})
	}
}

// An entry carrying all four metadata fields is accepted and counted.
func TestCapabilities_WideEntryAccepted(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/capabilities", hookManifest(t, wideHookEntry()))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, http.StatusNoContent, body)
	}
	if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 1 {
		t.Errorf("capabilities_count = %d, want 1", a.CapabilitiesCount)
	}
}

// Each metadata rule accepts a value at its limit and refuses one past it, and
// a refused manifest is not counted. A case sends one rule, because 64
// parameters with four 4096-character fields is a mebibyte of text alone and
// draws the 413. The text is multi-byte, so a limit counted in bytes fails at
// the limit, not only past it.
func TestCapabilities_HookMetadataLimits(t *testing.T) {
	text := func(n int) string { return strings.Repeat("é", n) }

	for _, tc := range []struct {
		name string
		at   map[string]any
		past map[string]any
		code string
	}{
		{name: "description", code: "declared_hook_invalid",
			at:   map[string]any{"description": text(4096)},
			past: map[string]any{"description": text(4097)}},
		// The count covers the string as written, whitespace included.
		{name: "description counted raw", code: "declared_hook_invalid",
			at:   map[string]any{"description": text(4096)},
			past: map[string]any{"description": text(4096) + "\n"}},
		{name: "sandbox_level", code: "declared_hook_invalid",
			at:   map[string]any{"sandbox_level": text(64)},
			past: map[string]any{"sandbox_level": text(65)}},
		{name: "timeout_seconds ceiling", code: "declared_hook_invalid",
			at:   map[string]any{"timeout_seconds": 86400},
			past: map[string]any{"timeout_seconds": 86401}},
		{name: "timeout_seconds floor", code: "declared_hook_invalid",
			at:   map[string]any{"timeout_seconds": 0},
			past: map[string]any{"timeout_seconds": -1}},
		{name: "parameter count", code: "declared_hooks_too_many",
			at:   map[string]any{"parameters": actionParamEntries(64)},
			past: map[string]any{"parameters": actionParamEntries(65)}},
		{name: "parameter name", code: "declared_hook_invalid",
			at: hookParams("name", text(4096)), past: hookParams("name", text(4097))},
		{name: "parameter type", code: "declared_hook_invalid",
			at: hookParams("type", text(4096)), past: hookParams("type", text(4097))},
		{name: "parameter default", code: "declared_hook_invalid",
			at: hookParams("default", text(4096)), past: hookParams("default", text(4097))},
		{name: "parameter description", code: "declared_hook_invalid",
			at: hookParams("description", text(4096)), past: hookParams("description", text(4097))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			target := ts.URL + "/v1/nodes/node-1/capabilities"

			at := doRequest(t, http.MethodPut, target, hookManifest(t, declaredHookEntry("nightly", tc.at)))
			defer at.Body.Close()
			if at.StatusCode != http.StatusNoContent {
				body, _ := io.ReadAll(at.Body)
				t.Fatalf("at the limit: status = %d, want %d (body: %s)", at.StatusCode, http.StatusNoContent, body)
			}
			if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 1 {
				t.Fatalf("capabilities_count = %d, want 1 at the limit", a.CapabilitiesCount)
			}

			past := doRequest(t, http.MethodPut, target, hookManifest(t, declaredHookEntry("nightly", tc.past)))
			defer past.Body.Close()
			assertProblem(t, past, http.StatusBadRequest, tc.code)
			if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 1 {
				t.Errorf("capabilities_count = %d, want 1 after a refused manifest", a.CapabilitiesCount)
			}
		})
	}
}

// Every metadata value the contract forbids refuses the whole manifest.
func TestCapabilities_HookMetadataViolations(t *testing.T) {
	for _, tc := range []struct {
		name  string
		entry map[string]any
	}{
		{name: "negative timeout", entry: declaredHookEntry("nightly", map[string]any{"timeout_seconds": -1})},
		{name: "timeout past a day", entry: declaredHookEntry("nightly", map[string]any{"timeout_seconds": 86401})},
		{name: "NUL in the description", entry: declaredHookEntry("nightly", map[string]any{"description": "a\x00b"})},
		{name: "NUL in the sandbox level", entry: declaredHookEntry("nightly", map[string]any{"sandbox_level": "a\x00b"})},
		{name: "NUL in the hook name", entry: declaredHookEntry("night\x00ly", nil)},
		{name: "empty parameter name", entry: declaredHookEntry("nightly", hookParams("name", ""))},
		{name: "blank parameter name", entry: declaredHookEntry("nightly", hookParams("name", "   "))},
		{name: "repeated parameter name", entry: declaredHookEntry("nightly", map[string]any{
			"parameters": []map[string]any{actionParamEntry("retention"), actionParamEntry("retention")},
		})},
		{name: "NUL in a parameter name", entry: declaredHookEntry("nightly", hookParams("name", "a\x00b"))},
		{name: "NUL in a parameter type", entry: declaredHookEntry("nightly", hookParams("type", "a\x00b"))},
		{name: "NUL in a parameter default", entry: declaredHookEntry("nightly", hookParams("default", "a\x00b"))},
		{name: "NUL in a parameter description", entry: declaredHookEntry("nightly", hookParams("description", "a\x00b"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/capabilities", hookManifest(t, tc.entry))
			defer resp.Body.Close()
			assertProblem(t, resp, http.StatusBadRequest, "declared_hook_invalid")
			if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 0 {
				t.Errorf("capabilities_count = %d, want 0 for a refused manifest", a.CapabilitiesCount)
			}
		})
	}
}

// One entry that breaks a rule refuses the whole manifest, wherever it sits.
func TestCapabilities_HookMetadataViolationOnALaterEntry(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/capabilities", hookManifest(t,
		declaredHookEntry("first", nil),
		declaredHookEntry("second", map[string]any{"timeout_seconds": -1})))
	defer resp.Body.Close()
	assertProblem(t, resp, http.StatusBadRequest, "declared_hook_invalid")
	if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 0 {
		t.Errorf("capabilities_count = %d, want 0 for a refused manifest", a.CapabilitiesCount)
	}
}

// A manifest breaking two rules gets the code the real handler reaches first:
// a repeated hook before its metadata, and the hook's own fields, then the
// parameter cap, before any one parameter.
func TestCapabilities_HookMetadataOrder(t *testing.T) {
	blankFirst := actionParamEntries(65)
	blankFirst[0]["name"] = " "

	for _, tc := range []struct {
		name    string
		entries []map[string]any
		code    string
	}{
		{name: "a repeated hook outranks its metadata", code: "declared_hook_duplicate",
			entries: []map[string]any{
				declaredHookEntry("nightly", nil),
				declaredHookEntry("nightly", map[string]any{"timeout_seconds": -1}),
			}},
		{name: "a bad description outranks the parameter cap", code: "declared_hook_invalid",
			entries: []map[string]any{declaredHookEntry("nightly", map[string]any{
				"description": strings.Repeat("a", 4097), "parameters": actionParamEntries(65),
			})}},
		{name: "a bad sandbox level outranks the parameter cap", code: "declared_hook_invalid",
			entries: []map[string]any{declaredHookEntry("nightly", map[string]any{
				"sandbox_level": strings.Repeat("a", 65), "parameters": actionParamEntries(65),
			})}},
		{name: "a bad timeout outranks the parameter cap", code: "declared_hook_invalid",
			entries: []map[string]any{declaredHookEntry("nightly", map[string]any{
				"timeout_seconds": -1, "parameters": actionParamEntries(65),
			})}},
		{name: "the parameter cap outranks a blank parameter name", code: "declared_hooks_too_many",
			entries: []map[string]any{declaredHookEntry("nightly", map[string]any{"parameters": blankFirst})}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/capabilities", hookManifest(t, tc.entries...))
			defer resp.Body.Close()
			assertProblem(t, resp, http.StatusBadRequest, tc.code)
		})
	}
}

// Parameter names are compared raw, as the real handler compares them, so two
// names that trim alike are two parameters.
func TestCapabilities_HookParameterNamesComparedRaw(t *testing.T) {
	_, ts := newTestServer(t)

	body := hookManifest(t, declaredHookEntry("nightly", map[string]any{
		"parameters": []map[string]any{actionParamEntry("retention"), actionParamEntry(" retention")},
	}))
	resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/capabilities", body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}
}

// A hook may reach the handler with `"parameters": null`. That is zero
// parameters, not a violation.
func TestCapabilities_NullHookParameters_Accepted(t *testing.T) {
	_, ts := newTestServer(t)

	body := hookManifest(t, declaredHookEntry("nightly", map[string]any{"parameters": nil}))
	if !strings.Contains(body, `"parameters":null`) {
		t.Fatalf("fixture lost its null parameters: %s", body)
	}

	resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/capabilities", body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}
	if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 1 {
		t.Errorf("capabilities_count = %d, want 1", a.CapabilitiesCount)
	}
}

// An entry key outside the contract fails the strict decode. HookInfo's sandbox
// is the near miss: plexd holds it under that name and the wire calls it
// sandbox_level.
func TestCapabilities_UnknownHookKey_Refused(t *testing.T) {
	_, ts := newTestServer(t)

	body := hookManifest(t, declaredHookEntry("nightly", map[string]any{"sandbox": "none"}))
	resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/capabilities", body)
	defer resp.Body.Close()
	assertProblem(t, resp, http.StatusBadRequest, "malformed_capabilities_request")
	if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 0 {
		t.Errorf("capabilities_count = %d, want 0 for a refused manifest", a.CapabilitiesCount)
	}
}

func TestCapabilities_BodyCap(t *testing.T) {
	const capBytes = 1 << 20
	padded := func(n int) string {
		return capabilitiesBody + strings.Repeat(" ", n-len(capabilitiesBody))
	}

	t.Run("exactly 1 MiB is accepted", func(t *testing.T) {
		_, ts := newTestServer(t)
		resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/capabilities", padded(capBytes))
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusNoContent)
		}
		if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 1 {
			t.Errorf("capabilities_count = %d, want 1", a.CapabilitiesCount)
		}
	})

	t.Run("one byte more is refused", func(t *testing.T) {
		_, ts := newTestServer(t)
		resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/capabilities", padded(capBytes+1))
		defer resp.Body.Close()
		assertProblem(t, resp, http.StatusRequestEntityTooLarge, "capabilities_body_too_large")
		if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 0 {
			t.Errorf("capabilities_count = %d, want 0", a.CapabilitiesCount)
		}
		// The capture runs ahead of the cap, so a test can read what was refused.
		if got := getCapturedBody(t, ts.URL, "capabilities"); len(got) != capBytes {
			t.Errorf("captured %d bytes, want %d", len(got), capBytes)
		}
	})
}

// TestConfigureCapabilities asserts POST /test/configure-capabilities fails
// exactly the next N manifests, refuses hook metadata while that is armed, and
// that a refused body changes nothing.
func TestConfigureCapabilities(t *testing.T) {
	configure := func(t *testing.T, baseURL, body string, want int) {
		t.Helper()
		resp := doRequest(t, http.MethodPost, baseURL+"/test/configure-capabilities", body)
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("configure-capabilities(%q) status = %d, want %d", body, resp.StatusCode, want)
		}
	}
	put := func(t *testing.T, baseURL, body string) *http.Response {
		t.Helper()
		resp := doRequest(t, http.MethodPut, baseURL+"/v1/nodes/node-1/capabilities", body)
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}

	t.Run("fails_exactly_the_next_n_puts", func(t *testing.T) {
		_, ts := newTestServer(t)
		configure(t, ts.URL, `{"fail_next":2}`, http.StatusNoContent)

		// Each failed PUT carries its own version, so the captured body below can
		// only be that PUT's and not one left behind by an earlier request.
		for i := 1; i <= 2; i++ {
			body := manifestWith(t, map[string]any{"binary_version": fmt.Sprintf("v1.2.%d", i)})
			assertProblem(t, put(t, ts.URL, body), http.StatusInternalServerError, "internal")

			if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 0 {
				t.Errorf("PUT %d: capabilities_count = %d, want 0 for a failed PUT", i, a.CapabilitiesCount)
			}
			if got := getCapturedBody(t, ts.URL, "capabilities"); string(got) != body {
				t.Errorf("PUT %d: captured body = %q, want %q", i, got, body)
			}
		}

		// The count is spent: the third PUT is accepted and is the only one counted.
		if resp := put(t, ts.URL, capabilitiesBody); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("third PUT status = %d, want %d", resp.StatusCode, http.StatusNoContent)
		}
		if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 1 {
			t.Errorf("capabilities_count = %d, want 1", a.CapabilitiesCount)
		}
	})

	t.Run("fails_ahead_of_validation", func(t *testing.T) {
		_, ts := newTestServer(t)
		configure(t, ts.URL, `{"fail_next":1}`, http.StatusNoContent)

		// The same invalid manifest meets the armed failure first and the
		// validation only once the count is spent.
		assertProblem(t, put(t, ts.URL, "not-json"), http.StatusInternalServerError, "internal")
		if got := getCapturedBody(t, ts.URL, "capabilities"); string(got) != "not-json" {
			t.Errorf("captured body = %q, want %q", got, "not-json")
		}
		assertProblem(t, put(t, ts.URL, "not-json"), http.StatusBadRequest, "malformed_capabilities_request")
	})

	t.Run("zero_clears_a_pending_count", func(t *testing.T) {
		_, ts := newTestServer(t)
		configure(t, ts.URL, `{"fail_next":5}`, http.StatusNoContent)
		configure(t, ts.URL, `{"fail_next":0}`, http.StatusNoContent)

		if resp := put(t, ts.URL, capabilitiesBody); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("PUT status = %d, want %d", resp.StatusCode, http.StatusNoContent)
		}
		if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 1 {
			t.Errorf("capabilities_count = %d, want 1", a.CapabilitiesCount)
		}
	})

	t.Run("refused_body_keeps_the_pending_count", func(t *testing.T) {
		_, ts := newTestServer(t)
		configure(t, ts.URL, `{"fail_next":1,"refuse_hook_metadata":true}`, http.StatusNoContent)

		for _, body := range []string{
			`{"fail_next":-1}`,
			"garbage",
			"",
			`{"fail_next":"2"}`,
			`{"fail_next":1.5}`,
			`{"fail_nxt":2}`,
			`{"refuse_hook_metadata":"yes"}`,
			`{"fail_next":2,"refuse_hook_metadata":"yes"}`,
			`{"fail_next":-1,"refuse_hook_metadata":false}`,
		} {
			configure(t, ts.URL, body, http.StatusBadRequest)
		}

		// The count armed before the refused bodies is still one: not cleared by
		// them and not raised by the ones that name 2.
		assertProblem(t, put(t, ts.URL, capabilitiesBody), http.StatusInternalServerError, "internal")
		if resp := put(t, ts.URL, capabilitiesBody); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("second PUT status = %d, want %d", resp.StatusCode, http.StatusNoContent)
		}
		// The refusal armed beside it is still set: no refused body lifted it.
		assertProblem(t, put(t, ts.URL, hookManifest(t, wideHookEntry())), http.StatusBadRequest, "malformed_capabilities_request")
	})

	t.Run("refused_body_does_not_arm_the_refusal", func(t *testing.T) {
		_, ts := newTestServer(t)

		for _, body := range []string{
			`{"refuse_hook_metadata":"yes"}`,
			`{"fail_next":-1,"refuse_hook_metadata":true}`,
		} {
			configure(t, ts.URL, body, http.StatusBadRequest)
		}

		if resp := put(t, ts.URL, hookManifest(t, wideHookEntry())); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("wide PUT status = %d, want %d", resp.StatusCode, http.StatusNoContent)
		}
	})

	t.Run("armed_refusal_refuses_a_wide_manifest_and_takes_a_short_one", func(t *testing.T) {
		_, ts := newTestServer(t)
		configure(t, ts.URL, `{"refuse_hook_metadata":true}`, http.StatusNoContent)

		wide := hookManifest(t, wideHookEntry())
		assertProblem(t, put(t, ts.URL, wide), http.StatusBadRequest, "malformed_capabilities_request")
		if got := getCapturedBody(t, ts.URL, "capabilities"); string(got) != wide {
			t.Errorf("captured body = %q, want %q", got, wide)
		}
		if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 0 {
			t.Errorf("capabilities_count = %d, want 0 for a refused manifest", a.CapabilitiesCount)
		}

		if resp := put(t, ts.URL, hookManifest(t, declaredHookEntry("nightly", nil))); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("short PUT status = %d, want %d", resp.StatusCode, http.StatusNoContent)
		}
		if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 1 {
			t.Errorf("capabilities_count = %d, want 1", a.CapabilitiesCount)
		}
	})

	t.Run("armed_refusal_sees_each_field_on_any_entry", func(t *testing.T) {
		_, ts := newTestServer(t)
		configure(t, ts.URL, `{"refuse_hook_metadata":true}`, http.StatusNoContent)

		for _, metadata := range []map[string]any{
			{"description": "rotates the nightly backup"},
			{"parameters": actionParamEntries(1)},
			{"timeout_seconds": 300},
			{"sandbox_level": "none"},
		} {
			body := hookManifest(t, declaredHookEntry("short", nil), declaredHookEntry("wide", metadata))
			assertProblem(t, put(t, ts.URL, body), http.StatusBadRequest, "malformed_capabilities_request")
		}
	})

	t.Run("armed_refusal_reads_null_parameters_as_none", func(t *testing.T) {
		_, ts := newTestServer(t)
		configure(t, ts.URL, `{"refuse_hook_metadata":true}`, http.StatusNoContent)

		// One parameter is metadata, so this PUT shows the refusal is armed.
		oneParameter := hookManifest(t, declaredHookEntry("nightly", map[string]any{"parameters": actionParamEntries(1)}))
		assertProblem(t, put(t, ts.URL, oneParameter), http.StatusBadRequest, "malformed_capabilities_request")

		null := hookManifest(t, declaredHookEntry("nightly", map[string]any{"parameters": nil}))
		if resp := put(t, ts.URL, null); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("null parameters: status = %d, want %d", resp.StatusCode, http.StatusNoContent)
		}
		if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 1 {
			t.Errorf("capabilities_count = %d, want 1", a.CapabilitiesCount)
		}
	})

	t.Run("armed_refusal_stays_ahead_of_the_invariants", func(t *testing.T) {
		_, ts := newTestServer(t)
		configure(t, ts.URL, `{"refuse_hook_metadata":true}`, http.StatusNoContent)

		// An older decoder stops at the key, so it never sees the value is bad.
		body := hookManifest(t, declaredHookEntry("nightly", map[string]any{"timeout_seconds": -1}))
		assertProblem(t, put(t, ts.URL, body), http.StatusBadRequest, "malformed_capabilities_request")

		// Nor does it reach the envelope's own checks.
		body = manifestWith(t, map[string]any{
			"binary_version": "",
			"declared_hooks": []map[string]any{wideHookEntry()},
		})
		assertProblem(t, put(t, ts.URL, body), http.StatusBadRequest, "malformed_capabilities_request")
	})

	t.Run("armed_failure_stays_ahead_of_the_refusal", func(t *testing.T) {
		_, ts := newTestServer(t)
		configure(t, ts.URL, `{"fail_next":1,"refuse_hook_metadata":true}`, http.StatusNoContent)

		wide := hookManifest(t, wideHookEntry())
		assertProblem(t, put(t, ts.URL, wide), http.StatusInternalServerError, "internal")
		assertProblem(t, put(t, ts.URL, wide), http.StatusBadRequest, "malformed_capabilities_request")
	})

	t.Run("body_cap_stays_ahead_of_the_failure", func(t *testing.T) {
		_, ts := newTestServer(t)
		configure(t, ts.URL, `{"fail_next":1}`, http.StatusNoContent)

		tooLarge := capabilitiesBody + strings.Repeat(" ", 1<<20)
		assertProblem(t, put(t, ts.URL, tooLarge), http.StatusRequestEntityTooLarge, "capabilities_body_too_large")

		// The refused body spent no count, so the next PUT still meets the failure.
		assertProblem(t, put(t, ts.URL, capabilitiesBody), http.StatusInternalServerError, "internal")
	})

	t.Run("disarmed_refusal_takes_a_wide_manifest", func(t *testing.T) {
		_, ts := newTestServer(t)
		configure(t, ts.URL, `{"refuse_hook_metadata":true}`, http.StatusNoContent)
		configure(t, ts.URL, `{"refuse_hook_metadata":false}`, http.StatusNoContent)

		if resp := put(t, ts.URL, hookManifest(t, wideHookEntry())); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("wide PUT status = %d, want %d", resp.StatusCode, http.StatusNoContent)
		}
		if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 1 {
			t.Errorf("capabilities_count = %d, want 1", a.CapabilitiesCount)
		}
	})

	t.Run("a_field_left_out_resets", func(t *testing.T) {
		_, ts := newTestServer(t)

		configure(t, ts.URL, `{"refuse_hook_metadata":true}`, http.StatusNoContent)
		configure(t, ts.URL, `{"fail_next":0}`, http.StatusNoContent)
		if resp := put(t, ts.URL, hookManifest(t, wideHookEntry())); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("PUT after a POST without refuse_hook_metadata: status = %d, want %d", resp.StatusCode, http.StatusNoContent)
		}

		configure(t, ts.URL, `{"fail_next":1}`, http.StatusNoContent)
		configure(t, ts.URL, `{"refuse_hook_metadata":false}`, http.StatusNoContent)
		if resp := put(t, ts.URL, capabilitiesBody); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("PUT after a POST without fail_next: status = %d, want %d", resp.StatusCode, http.StatusNoContent)
		}
	})

	t.Run("get_answers_405", func(t *testing.T) {
		_, ts := newTestServer(t)

		resp, err := http.Get(ts.URL + "/test/configure-capabilities")
		if err != nil {
			t.Fatalf("GET configure-capabilities: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
		}
		// net/http answers 405 on its own for a route with a method, in plain
		// text. The JSON body is what shows the mock's own fallback is registered.
		if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q, want %q", ct, "application/json")
		}
	})
}

// ---------------------------------------------------------------------------
// Endpoint (NAT) endpoint
// ---------------------------------------------------------------------------

func TestEndpoint_ReturnsFixtureAndCounter(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/endpoint", validEndpointBody())
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	var er api.EndpointResponse
	if err := json.NewDecoder(resp.Body).Decode(&er); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if er.AcceptedAt.IsZero() {
		t.Error("AcceptedAt is zero, want a fresh timestamp")
	}
	if er.StaleAfter.IsZero() {
		t.Error("StaleAfter is zero, want a deadline")
	}
	if !er.StaleAfter.After(er.AcceptedAt) {
		t.Errorf("StaleAfter %v, want after AcceptedAt %v", er.StaleAfter, er.AcceptedAt)
	}

	a := getAssertions(t, ts.URL)
	if a.EndpointCount != 1 {
		t.Errorf("endpoint_count = %d, want 1", a.EndpointCount)
	}
}

func TestEndpoint_InvalidBody_Returns400(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/endpoint", "not-json")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/problem+json")
	}
	var problem map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if problem["code"] != "malformed_endpoint_request" {
		t.Errorf("code = %v, want %q", problem["code"], "malformed_endpoint_request")
	}
}

func TestEndpoint_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/endpoint", "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

func TestEndpoint_DenialTaxonomy(t *testing.T) {
	const path = "/v1/nodes/node-1/endpoint"

	tests := []struct {
		name       string
		mutate     func(map[string]any)
		wantStatus int
		wantCode   string // asserted for rejections (wantStatus != 200)
	}{
		// The oversized body must expand a KNOWN field so strict decoding is not
		// what trips first — the 4 KiB cap is.
		{name: "body_too_large", mutate: func(m map[string]any) { m["endpoint"] = strings.Repeat("a", 5000) }, wantStatus: http.StatusRequestEntityTooLarge, wantCode: "endpoint_body_too_large"},
		{name: "unknown_field", mutate: func(m map[string]any) { m["surprise"] = "x" }, wantStatus: http.StatusBadRequest, wantCode: "malformed_endpoint_request"},
		{name: "nat_type_outside_enum", mutate: func(m map[string]any) { m["nat_type"] = "cone" }, wantStatus: http.StatusBadRequest, wantCode: "malformed_endpoint_request"},
		{name: "port_mapping_preserved", mutate: func(m map[string]any) { m["port_mapping"] = "preserved" }, wantStatus: http.StatusOK},
		{name: "port_mapping_translated", mutate: func(m map[string]any) { m["port_mapping"] = "translated" }, wantStatus: http.StatusOK},
		// JSON null counts as an absent member.
		{name: "port_mapping_null", mutate: func(m map[string]any) { m["port_mapping"] = nil }, wantStatus: http.StatusOK},
		{name: "port_mapping_outside_enum", mutate: func(m map[string]any) { m["port_mapping"] = "forwarded" }, wantStatus: http.StatusBadRequest, wantCode: "malformed_endpoint_request"},
		// The empty string is refused, not read as absent.
		{name: "port_mapping_empty", mutate: func(m map[string]any) { m["port_mapping"] = "" }, wantStatus: http.StatusBadRequest, wantCode: "malformed_endpoint_request"},
		{name: "reported_at_skew", mutate: func(m map[string]any) { m["reported_at"] = time.Now().UTC().Add(61 * time.Second).Format(time.RFC3339) }, wantStatus: http.StatusBadRequest, wantCode: "endpoint_clock_skew"},
		{name: "loopback_host", mutate: func(m map[string]any) { m["endpoint"] = "127.0.0.1:51820" }, wantStatus: http.StatusBadRequest, wantCode: "endpoint_unparseable"},
		{name: "link_local_host", mutate: func(m map[string]any) { m["endpoint"] = "169.254.10.9:51820" }, wantStatus: http.StatusBadRequest, wantCode: "endpoint_unparseable"},
		{name: "unspecified_host", mutate: func(m map[string]any) { m["endpoint"] = "0.0.0.0:51820" }, wantStatus: http.StatusBadRequest, wantCode: "endpoint_unparseable"},
		{name: "zero_port", mutate: func(m map[string]any) { m["endpoint"] = "203.0.113.5:0" }, wantStatus: http.StatusBadRequest, wantCode: "endpoint_unparseable"},
		{name: "portless", mutate: func(m map[string]any) { m["endpoint"] = "203.0.113.5" }, wantStatus: http.StatusBadRequest, wantCode: "endpoint_unparseable"},
		{name: "valid", mutate: nil, wantStatus: http.StatusOK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			m := map[string]any{
				"endpoint":    "203.0.113.10:51820",
				"nat_type":    "full_cone",
				"reported_at": time.Now().UTC().Format(time.RFC3339),
			}
			if tt.mutate != nil {
				tt.mutate(m)
			}
			body, err := json.Marshal(m)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}

			resp := doRequest(t, http.MethodPut, ts.URL+path, string(body))
			defer resp.Body.Close()

			if resp.StatusCode != tt.wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}

			if tt.wantStatus == http.StatusOK {
				var er api.EndpointResponse
				if err := json.NewDecoder(resp.Body).Decode(&er); err != nil {
					t.Fatalf("decode: %v", err)
				}
				// Default TTL is 5 minutes.
				if !er.AcceptedAt.Add(5 * time.Minute).Equal(er.StaleAfter) {
					t.Errorf("stale_after = %v, want accepted_at + 5m (%v)", er.StaleAfter, er.AcceptedAt.Add(5*time.Minute))
				}
				return
			}

			if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
				t.Errorf("Content-Type = %q, want %q", ct, "application/problem+json")
			}
			var problem map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			for _, member := range []string{"type", "title", "status", "detail", "instance"} {
				if _, ok := problem[member]; !ok {
					t.Errorf("problem missing required member %q", member)
				}
			}
			if problem["code"] != tt.wantCode {
				t.Errorf("code = %v, want %q", problem["code"], tt.wantCode)
			}
			if problem["instance"] != path {
				t.Errorf("instance = %v, want %q", problem["instance"], path)
			}
		})
	}
}

func TestEndpoint_ConfigureTTL(t *testing.T) {
	_, ts := newTestServer(t)

	// Configure a 40s TTL.
	cfg := doRequest(t, http.MethodPost, ts.URL+"/test/configure-endpoint", `{"ttl_seconds":40}`)
	if cfg.StatusCode != http.StatusNoContent {
		cfg.Body.Close()
		t.Fatalf("configure-endpoint status = %d, want %d", cfg.StatusCode, http.StatusNoContent)
	}
	cfg.Body.Close()

	// A subsequent report reflects the new TTL.
	resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/endpoint", validEndpointBody())
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("endpoint status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	var er api.EndpointResponse
	if err := json.NewDecoder(resp.Body).Decode(&er); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got := er.StaleAfter.Sub(er.AcceptedAt); got != 40*time.Second {
		t.Errorf("stale_after - accepted_at = %v, want %v", got, 40*time.Second)
	}

	// Invalid bodies are rejected with 400.
	for _, body := range []string{`{"ttl_seconds":0}`, "garbage"} {
		bad := doRequest(t, http.MethodPost, ts.URL+"/test/configure-endpoint", body)
		if bad.StatusCode != http.StatusBadRequest {
			bad.Body.Close()
			t.Errorf("configure-endpoint(%q) status = %d, want %d", body, bad.StatusCode, http.StatusBadRequest)
			continue
		}
		bad.Body.Close()
	}

	// Wrong method is rejected with 405.
	wrong, err := http.Get(ts.URL + "/test/configure-endpoint")
	if err != nil {
		t.Fatalf("GET configure-endpoint: %v", err)
	}
	defer wrong.Body.Close()
	if wrong.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET configure-endpoint status = %d, want %d", wrong.StatusCode, http.StatusMethodNotAllowed)
	}
}

// ---------------------------------------------------------------------------
// Endpoint candidates endpoint (issue #98)
// ---------------------------------------------------------------------------

// endpointCandidatesPath is PUT /v1/nodes/{mockNode}/endpoint-candidates.
const endpointCandidatesPath = "/v1/nodes/" + testMockNodeID + "/endpoint-candidates"

// endpointCandidatesBodyAt renders an endpoint candidates report made at
// reportedAt that carries candidates, an empty array when there are none.
func endpointCandidatesBodyAt(reportedAt time.Time, candidates ...string) string {
	if candidates == nil {
		candidates = []string{}
	}
	list, err := json.Marshal(candidates)
	if err != nil {
		panic("marshal candidates: " + err.Error()) // a []string always marshals
	}
	return fmt.Sprintf(`{"candidates":%s,"reported_at":%q}`, list, reportedAt.UTC().Format(time.RFC3339Nano))
}

// endpointCandidatesBody renders a report made now, so it never trips the
// mock's clock-skew check.
func endpointCandidatesBody(candidates ...string) string {
	return endpointCandidatesBodyAt(time.Now(), candidates...)
}

// decodeEndpointCandidatesReceipt strict-decodes a 200 endpoint candidates
// answer.
func decodeEndpointCandidatesReceipt(t *testing.T, resp *http.Response) api.EndpointCandidatesResponse {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, http.StatusOK, body)
	}
	var receipt api.EndpointCandidatesResponse
	dec := json.NewDecoder(resp.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&receipt); err != nil {
		t.Fatalf("decode receipt: %v", err)
	}
	return receipt
}

// An empty array is a valid report that withdraws every earlier candidate, and
// up to eight distinct routable entries are accepted. Each accepted report
// answers accepted_at and stale_after, the latter the endpoint TTL (5 minutes
// by default) later, and only an accepted report is counted.
func TestEndpointCandidates_AcceptsAndCountsOnlyTheAccepted(t *testing.T) {
	_, ts := newTestServer(t)

	eight := make([]string, 8)
	for i := range eight {
		eight[i] = fmt.Sprintf("10.0.0.%d:51820", i+1)
	}

	reports := []struct {
		name string
		body string
		want int
	}{
		{"empty array", endpointCandidatesBody(), http.StatusOK},
		{"two valid entries", endpointCandidatesBody("10.0.0.5:51820", "[fd00:10::5]:51820"), http.StatusOK},
		{"null candidates", `{"candidates":null,"reported_at":"` + time.Now().UTC().Format(time.RFC3339Nano) + `"}`, http.StatusBadRequest},
		{"eight entries, the ceiling", endpointCandidatesBody(eight...), http.StatusOK},
		{"IPv4-mapped public address and the port bounds", endpointCandidatesBody("[::ffff:203.0.113.5]:1", "[2001:db8::5]:65535"), http.StatusOK},
		{"unparseable entry", endpointCandidatesBody("10.0.0.5:51820", "10.0.0.6:0"), http.StatusBadRequest},
	}

	accepted := int64(0)
	for _, rep := range reports {
		resp := doRequest(t, http.MethodPut, ts.URL+endpointCandidatesPath, rep.body)
		if rep.want != http.StatusOK {
			if resp.StatusCode != rep.want {
				t.Errorf("%s: status = %d, want %d", rep.name, resp.StatusCode, rep.want)
			}
			resp.Body.Close()
			continue
		}
		receipt := decodeEndpointCandidatesReceipt(t, resp)
		resp.Body.Close()
		accepted++
		if receipt.AcceptedAt.IsZero() {
			t.Errorf("%s: accepted_at is unset", rep.name)
		}
		if got := receipt.StaleAfter.Sub(receipt.AcceptedAt); got != 5*time.Minute {
			t.Errorf("%s: stale_after - accepted_at = %v, want %v", rep.name, got, 5*time.Minute)
		}
	}

	if a := getAssertions(t, ts.URL); a.EndpointCandidatesCount != accepted {
		t.Errorf("endpoint_candidates_count = %d, want %d (the accepted reports only)", a.EndpointCandidatesCount, accepted)
	}
}

// TestEndpointCandidates_DenialTaxonomy walks the contract's 400 refusals in
// its gate order: structure, then the clock, then each entry's form. A report
// that breaks an earlier gate is refused by that one, whatever it breaks later,
// and a refused report is never counted.
func TestEndpointCandidates_DenialTaxonomy(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	nine := make([]string, 9)
	for i := range nine {
		nine[i] = fmt.Sprintf("10.0.0.%d:51820", i+1)
	}
	unparseable := func(i int) string {
		return fmt.Sprintf("candidates[%d] is not a host:port pair with a non-zero port, a routable address and no zone.", i)
	}

	tests := []struct {
		name       string
		body       string
		wantCode   string
		wantDetail string // checked only when non-empty
	}{
		{"not json", "not-json", "malformed_endpoint_candidates", ""},
		{"unknown field", `{"candidates":[],"reported_at":"` + now + `","endpoint":"203.0.113.10:51820"}`, "malformed_endpoint_candidates", ""},
		{"candidates not an array", `{"candidates":"10.0.0.5:51820","reported_at":"` + now + `"}`, "malformed_endpoint_candidates", ""},
		{"candidates missing", `{"reported_at":"` + now + `"}`, "malformed_endpoint_candidates", "candidates is required and must be an array, not null."},
		{"candidates null", `{"candidates":null,"reported_at":"` + now + `"}`, "malformed_endpoint_candidates", "candidates is required and must be an array, not null."},
		{"reported_at missing", `{"candidates":["10.0.0.5:51820"]}`, "malformed_endpoint_candidates", "reported_at is required and must not be the zero time."},
		{"reported_at zero", `{"candidates":["10.0.0.5:51820"],"reported_at":"0001-01-01T00:00:00Z"}`, "malformed_endpoint_candidates", "reported_at is required and must not be the zero time."},
		{"nine entries", endpointCandidatesBody(nine...), "malformed_endpoint_candidates", "candidates carries 9 entries, at most 8 are accepted."},
		{"duplicate entry", endpointCandidatesBody("10.0.0.5:51820", "10.0.0.6:51820", "10.0.0.5:51820"), "malformed_endpoint_candidates", "candidates[2] repeats an earlier entry."},
		{
			// Structure is judged before the clock.
			"malformed beats clock skew",
			`{"candidates":null,"reported_at":"` + time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano) + `"}`,
			"malformed_endpoint_candidates", "",
		},
		{
			// A duplicate is structural, so it is judged before the entries' form.
			"malformed beats unparseable",
			endpointCandidatesBody("10.0.0.6:0", "10.0.0.6:0"),
			"malformed_endpoint_candidates", "candidates[1] repeats an earlier entry.",
		},
		{"reported_at 61 s old", endpointCandidatesBodyAt(time.Now().Add(-61*time.Second), "10.0.0.5:51820"), "endpoint_clock_skew", ""},
		// The table is built before the first subtest runs, and every moment
		// spent since brings a future reported_at closer to the window, so this
		// case keeps a margin a slow runner cannot use up.
		{"reported_at 2 min ahead", endpointCandidatesBodyAt(time.Now().Add(2*time.Minute), "10.0.0.5:51820"), "endpoint_clock_skew", ""},
		{"clock skew beats unparseable", endpointCandidatesBodyAt(time.Now().Add(-61*time.Second), "10.0.0.6:0"), "endpoint_clock_skew", ""},
		{
			"port 0 names its index",
			endpointCandidatesBody("10.0.0.5:51820", "10.0.0.6:0"),
			"endpoint_candidate_unparseable",
			"candidates[1] is not a host:port pair with a non-zero port, a routable address and no zone.",
		},
		{"empty entry", endpointCandidatesBody(""), "endpoint_candidate_unparseable", unparseable(0)},
		{"without a port", endpointCandidatesBody("10.0.0.5"), "endpoint_candidate_unparseable", unparseable(0)},
		{"port above 65535", endpointCandidatesBody("10.0.0.5:65536"), "endpoint_candidate_unparseable", unparseable(0)},
		{"a hostname", endpointCandidatesBody("node-b.example:51820"), "endpoint_candidate_unparseable", unparseable(0)},
		{"IPv6 without brackets", endpointCandidatesBody("fd00:10::5:51820"), "endpoint_candidate_unparseable", unparseable(0)},
		{"zoned IPv6 address", endpointCandidatesBody("[fd00:10::5%eth0]:51820"), "endpoint_candidate_unparseable", unparseable(0)},
		{"IPv4 loopback", endpointCandidatesBody("127.0.0.1:51820"), "endpoint_candidate_unparseable", unparseable(0)},
		{"IPv6 loopback", endpointCandidatesBody("[::1]:51820"), "endpoint_candidate_unparseable", unparseable(0)},
		{"IPv4-mapped loopback", endpointCandidatesBody("[::ffff:127.0.0.1]:51820"), "endpoint_candidate_unparseable", unparseable(0)},
		{"IPv4 link-local unicast", endpointCandidatesBody("169.254.10.9:51820"), "endpoint_candidate_unparseable", unparseable(0)},
		{"IPv6 link-local unicast", endpointCandidatesBody("[fe80::1]:51820"), "endpoint_candidate_unparseable", unparseable(0)},
		{"IPv4-mapped link-local unicast", endpointCandidatesBody("[::ffff:169.254.10.9]:51820"), "endpoint_candidate_unparseable", unparseable(0)},
		{"IPv4 link-local multicast", endpointCandidatesBody("224.0.0.251:51820"), "endpoint_candidate_unparseable", unparseable(0)},
		{"IPv6 link-local multicast", endpointCandidatesBody("[ff02::1]:51820"), "endpoint_candidate_unparseable", unparseable(0)},
		{"IPv4 multicast", endpointCandidatesBody("239.1.2.3:51820"), "endpoint_candidate_unparseable", unparseable(0)},
		{"IPv6 multicast", endpointCandidatesBody("[ff05::2]:51820"), "endpoint_candidate_unparseable", unparseable(0)},
		{"IPv4 unspecified", endpointCandidatesBody("0.0.0.0:51820"), "endpoint_candidate_unparseable", unparseable(0)},
		{"IPv6 unspecified", endpointCandidatesBody("[::]:51820"), "endpoint_candidate_unparseable", unparseable(0)},
		// netip classifies an IPv4-mapped address as unspecified only once it
		// is unmapped, so this case is the one that needs the handler's Unmap.
		{"IPv4-mapped unspecified", endpointCandidatesBody("[::ffff:0.0.0.0]:51820"), "endpoint_candidate_unparseable", unparseable(0)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doRequest(t, http.MethodPut, ts.URL+endpointCandidatesPath, tt.body)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				body, _ := io.ReadAll(resp.Body)
				t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, http.StatusBadRequest, body)
			}
			if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
				t.Errorf("Content-Type = %q, want %q", ct, "application/problem+json")
			}

			var problem map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			for _, member := range []string{"type", "title", "status", "detail", "instance"} {
				if _, ok := problem[member]; !ok {
					t.Errorf("problem missing required member %q", member)
				}
			}
			if problem["code"] != tt.wantCode {
				t.Errorf("code = %v, want %q (detail: %v)", problem["code"], tt.wantCode, problem["detail"])
			}
			if tt.wantDetail != "" && problem["detail"] != tt.wantDetail {
				t.Errorf("detail = %v, want %q", problem["detail"], tt.wantDetail)
			}
			if problem["instance"] != endpointCandidatesPath {
				t.Errorf("instance = %v, want %q", problem["instance"], endpointCandidatesPath)
			}

			// A refused report must not be counted as accepted.
			if a := getAssertions(t, ts.URL); a.EndpointCandidatesCount != 0 {
				t.Errorf("endpoint_candidates_count = %d, want 0", a.EndpointCandidatesCount)
			}
		})
	}
}

// The 4 KiB cap is inclusive and exact: a report padded to 4096 bytes is
// accepted, and one byte more draws the contract's 413 before any decoding.
func TestEndpointCandidates_BodyCap(t *testing.T) {
	const capBytes = 4096
	padded := func(n int) string {
		body := endpointCandidatesBody("10.0.0.5:51820")
		return body + strings.Repeat(" ", n-len(body))
	}

	t.Run("exactly 4 KiB is accepted", func(t *testing.T) {
		_, ts := newTestServer(t)
		resp := doRequest(t, http.MethodPut, ts.URL+endpointCandidatesPath, padded(capBytes))
		defer resp.Body.Close()
		decodeEndpointCandidatesReceipt(t, resp)
	})

	t.Run("one byte more is refused", func(t *testing.T) {
		_, ts := newTestServer(t)
		resp := doRequest(t, http.MethodPut, ts.URL+endpointCandidatesPath, padded(capBytes+1))
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusRequestEntityTooLarge)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
			t.Errorf("Content-Type = %q, want %q", ct, "application/problem+json")
		}

		var problem map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
			t.Fatalf("decode problem: %v", err)
		}
		if problem["code"] != "endpoint_candidates_body_too_large" {
			t.Errorf("code = %v, want %q", problem["code"], "endpoint_candidates_body_too_large")
		}
		if a := getAssertions(t, ts.URL); a.EndpointCandidatesCount != 0 {
			t.Errorf("endpoint_candidates_count = %d, want 0", a.EndpointCandidatesCount)
		}
	})
}

// The accepted report's stale_after follows the TTL /test/configure-endpoint
// sets, the one the endpoint report answers with too.
func TestEndpointCandidates_StaleAfterFollowsConfiguredTTL(t *testing.T) {
	_, ts := newTestServer(t)

	cfg := doRequest(t, http.MethodPost, ts.URL+"/test/configure-endpoint", `{"ttl_seconds":40}`)
	cfg.Body.Close()
	if cfg.StatusCode != http.StatusNoContent {
		t.Fatalf("configure-endpoint status = %d, want %d", cfg.StatusCode, http.StatusNoContent)
	}

	resp := doRequest(t, http.MethodPut, ts.URL+endpointCandidatesPath, endpointCandidatesBody("10.0.0.5:51820"))
	defer resp.Body.Close()
	receipt := decodeEndpointCandidatesReceipt(t, resp)
	if got := receipt.StaleAfter.Sub(receipt.AcceptedAt); got != 40*time.Second {
		t.Errorf("stale_after - accepted_at = %v, want %v", got, 40*time.Second)
	}
}

// The body is captured under endpoint-candidates, which is what the Docker e2e
// run reads back to check the agent's report.
func TestEndpointCandidates_CapturesRequestBody(t *testing.T) {
	_, ts := newTestServer(t)

	body := endpointCandidatesBody("10.0.0.5:51820", "[fd00:10::5]:51820")
	resp := doRequest(t, http.MethodPut, ts.URL+endpointCandidatesPath, body)
	decodeEndpointCandidatesReceipt(t, resp)
	resp.Body.Close()

	if got := string(getCapturedBody(t, ts.URL, "endpoint-candidates")); got != body {
		t.Errorf("captured body = %s, want %s", got, body)
	}
}

func TestEndpointCandidates_WrongMethod_Returns405(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doRequest(t, method, ts.URL+endpointCandidatesPath, "")
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
			}
		})
	}
}

// The route sits behind the bearer-envelope gate like every node route: a
// report without the envelope, or with any other credential, is a 401 that
// reaches neither the handler nor its counter.
func TestEndpointCandidates_RequiresBearerEnvelope(t *testing.T) {
	tests := []struct {
		name   string
		header string
	}{
		{"no header", ""},
		{"wrong credential", "Bearer wrong-token-value"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := mockapi.New()
			ts := httptest.NewServer(srv.Handler())
			t.Cleanup(ts.Close)

			req, err := http.NewRequest(http.MethodPut, ts.URL+endpointCandidatesPath, strings.NewReader(endpointCandidatesBody("10.0.0.5:51820")))
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Header.Set("Content-Type", "application/json")
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("PUT endpoint-candidates: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
			}

			a := srv.Assertions()
			if a.UnauthorizedCount != 1 {
				t.Errorf("unauthorized_count = %d, want 1", a.UnauthorizedCount)
			}
			if a.EndpointCandidatesCount != 0 {
				t.Errorf("endpoint_candidates_count = %d, want 0", a.EndpointCandidatesCount)
			}
		})
	}
}

// Peer ...a0b1 carries one endpoint candidate, so on a device that came up its
// dial order is 192.0.2.10:51820, then its fallback 203.0.113.1:51820, and the
// Docker e2e run sees endpoint selection switch it once the first entry times
// out. Peer ...a0b2 carries none, so the member is absent from its JSON.
func TestState_ServesFixtureEndpointCandidates(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/v1/nodes/" + testMockNodeID + "/state")
	if err != nil {
		t.Fatalf("GET state: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	var envelope struct {
		Peers []map[string]json.RawMessage `json:"peers"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if len(envelope.Peers) != 2 {
		t.Fatalf("len(peers) = %d, want 2", len(envelope.Peers))
	}

	for _, p := range envelope.Peers {
		var id string
		if err := json.Unmarshal(p["node_id"], &id); err != nil {
			t.Fatalf("decode node_id %s: %v", p["node_id"], err)
		}
		raw, ok := p["endpoint_candidates"]
		switch id {
		case testFixturePeerB1:
			var got []string
			if !ok {
				t.Errorf("peer %s carries no endpoint_candidates, want [\"192.0.2.10:51820\"]", id)
			} else if err := json.Unmarshal(raw, &got); err != nil || len(got) != 1 || got[0] != "192.0.2.10:51820" {
				t.Errorf("peer %s endpoint_candidates = %s, want [\"192.0.2.10:51820\"]", id, raw)
			}
		case testFixturePeerB2:
			if ok {
				t.Errorf("peer %s endpoint_candidates = %s, want the member absent", id, raw)
			}
		default:
			t.Errorf("unexpected fixture peer %q", id)
		}
	}
}

// ---------------------------------------------------------------------------
// Drift endpoint removed (no POST /v1/nodes/{id}/drift upstream)
// ---------------------------------------------------------------------------

func TestDrift_RouteRemoved_Returns404(t *testing.T) {
	_, ts := newTestServer(t)

	// The drift route no longer exists, so a POST falls through the mux default.
	resp := doRequest(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/drift", `{}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusNotFound)
	}
}

// ---------------------------------------------------------------------------
// Secrets endpoint
// ---------------------------------------------------------------------------

func TestSecrets_ReturnsFixtureWithPathKey(t *testing.T) {
	srv, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/v1/nodes/node-1/secrets/db-password")
	if err != nil {
		t.Fatalf("GET secrets: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	if got := resp.Header.Get("X-Plexsphere-Secret-Version"); got != "1" {
		t.Errorf("X-Plexsphere-Secret-Version = %q, want %q", got, "1")
	}
	if got := resp.Header.Get("X-Plexsphere-Secret-KID"); got != "e2e-nsk-kid-1" {
		t.Errorf("X-Plexsphere-Secret-KID = %q, want %q", got, "e2e-nsk-kid-1")
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want %q", got, "no-store")
	}
	if got := resp.Header.Get("Content-Type"); got != "application/octet-stream" {
		t.Errorf("Content-Type = %q, want %q", got, "application/octet-stream")
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	plaintext, err := nodeapi.DecryptSecret(srv.NSK(), body)
	if err != nil {
		t.Fatalf("DecryptSecret: %v", err)
	}
	if plaintext != srv.ExpectedBearerToken() {
		t.Errorf("decrypted = %q, want %q", plaintext, srv.ExpectedBearerToken())
	}

	a := getAssertions(t, ts.URL)
	if a.SecretsCount != 1 {
		t.Errorf("secrets_count = %d, want 1", a.SecretsCount)
	}
}

func TestSecrets_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/secrets/db-password", "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

func TestSecrets_FreshNoncePerFetch(t *testing.T) {
	_, ts := newTestServer(t)

	get := func() []byte {
		t.Helper()
		resp, err := http.Get(ts.URL + "/v1/nodes/node-1/secrets/db-password")
		if err != nil {
			t.Fatalf("GET secrets: %v", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		return body
	}

	if first, second := get(), get(); bytes.Equal(first, second) {
		t.Error("two fetches produced identical envelopes, want a fresh nonce each time")
	}
}

func TestSecrets_KeyOutsideGrammarReturns404(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/v1/nodes/node-1/secrets/DB-password")
	if err != nil {
		t.Fatalf("GET secrets: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusNotFound)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want application/problem+json", ct)
	}
	var problem struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if problem.Code != "secret_not_found" {
		t.Errorf("code = %q, want %q", problem.Code, "secret_not_found")
	}
}

func TestSecrets_VersionAboveCurrentReturns404(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/v1/nodes/node-1/secrets/db-password?version=2")
	if err != nil {
		t.Fatalf("GET secrets: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusNotFound)
	}
	var problem struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if problem.Code != "secret_version_not_found" {
		t.Errorf("code = %q, want %q", problem.Code, "secret_version_not_found")
	}
}

func TestSecrets_InvalidVersionReturns400(t *testing.T) {
	_, ts := newTestServer(t)

	for _, q := range []string{"version=abc", "version=0"} {
		resp, err := http.Get(ts.URL + "/v1/nodes/node-1/secrets/db-password?" + q)
		if err != nil {
			t.Fatalf("GET secrets ?%s: %v", q, err)
		}
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("?%s: status = %d, want %d", q, resp.StatusCode, http.StatusBadRequest)
		}
		resp.Body.Close()
	}
}

func TestSecrets_ConfigureCurrentVersion(t *testing.T) {
	_, ts := newTestServer(t)

	cfg := doRequest(t, http.MethodPost, ts.URL+"/test/configure-secrets", `{"current_version":3}`)
	if cfg.StatusCode != http.StatusNoContent {
		cfg.Body.Close()
		t.Fatalf("configure-secrets status = %d, want %d", cfg.StatusCode, http.StatusNoContent)
	}
	cfg.Body.Close()

	// An unversioned fetch now serves the raised current version.
	unversioned, err := http.Get(ts.URL + "/v1/nodes/node-1/secrets/db-password")
	if err != nil {
		t.Fatalf("GET secrets: %v", err)
	}
	defer unversioned.Body.Close()
	if unversioned.StatusCode != http.StatusOK {
		t.Fatalf("unversioned status = %d, want %d", unversioned.StatusCode, http.StatusOK)
	}
	if got := unversioned.Header.Get("X-Plexsphere-Secret-Version"); got != "3" {
		t.Errorf("unversioned X-Plexsphere-Secret-Version = %q, want %q", got, "3")
	}

	// A ?version below the current one is served with its own version header.
	pinned, err := http.Get(ts.URL + "/v1/nodes/node-1/secrets/db-password?version=2")
	if err != nil {
		t.Fatalf("GET secrets ?version=2: %v", err)
	}
	defer pinned.Body.Close()
	if pinned.StatusCode != http.StatusOK {
		t.Fatalf("?version=2 status = %d, want %d", pinned.StatusCode, http.StatusOK)
	}
	if got := pinned.Header.Get("X-Plexsphere-Secret-Version"); got != "2" {
		t.Errorf("?version=2 X-Plexsphere-Secret-Version = %q, want %q", got, "2")
	}

	// A ?version above the current one is a 404 secret_version_not_found.
	above, err := http.Get(ts.URL + "/v1/nodes/node-1/secrets/db-password?version=4")
	if err != nil {
		t.Fatalf("GET secrets ?version=4: %v", err)
	}
	defer above.Body.Close()
	if above.StatusCode != http.StatusNotFound {
		t.Fatalf("?version=4 status = %d, want %d", above.StatusCode, http.StatusNotFound)
	}
	if code := problemCode(t, above); code != "secret_version_not_found" {
		t.Errorf("?version=4 code = %q, want %q", code, "secret_version_not_found")
	}
}

// configureSecrets posts body to POST /test/configure-secrets and fails the
// test unless the answer has the status want.
func configureSecrets(t *testing.T, baseURL, body string, want int) {
	t.Helper()
	resp := doRequest(t, http.MethodPost, baseURL+"/test/configure-secrets", body)
	defer resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("configure-secrets %s: status = %d, want %d", body, resp.StatusCode, want)
	}
}

// fetchSecret fetches /v1/nodes/node-1/secrets/<key>, where key may carry a
// ?version selector, requires a 200, and returns the served
// X-Plexsphere-Secret-Version and the plaintext the envelope opens to under
// the mock's NSK.
func fetchSecret(t *testing.T, srv *mockapi.Server, baseURL, key string) (version, plaintext string) {
	t.Helper()
	resp, err := http.Get(baseURL + "/v1/nodes/node-1/secrets/" + key)
	if err != nil {
		t.Fatalf("GET secrets/%s: %v", key, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET secrets/%s: status = %d, want %d", key, resp.StatusCode, http.StatusOK)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("GET secrets/%s: read body: %v", key, err)
	}
	plaintext, err = nodeapi.DecryptSecret(srv.NSK(), body)
	if err != nil {
		t.Fatalf("GET secrets/%s: DecryptSecret: %v", key, err)
	}
	return resp.Header.Get("X-Plexsphere-Secret-Version"), plaintext
}

func TestSecrets_NamedSecretServesItsValueAtItsVersion(t *testing.T) {
	srv, ts := newTestServer(t)

	configureSecrets(t, ts.URL, `{"secrets":[{"name":"tls","version":2,"value":"v"}]}`, http.StatusNoContent)

	// An unversioned fetch and ?version=2 both serve the value at version 2.
	for _, key := range []string{"tls", "tls?version=2"} {
		version, plaintext := fetchSecret(t, srv, ts.URL, key)
		if version != "2" {
			t.Errorf("%s: X-Plexsphere-Secret-Version = %q, want %q", key, version, "2")
		}
		if plaintext != "v" {
			t.Errorf("%s: decrypted = %q, want %q", key, plaintext, "v")
		}
	}

	// A named Secret holds one version: ?version=1 is a 404 although it lies
	// below the served one.
	older, err := http.Get(ts.URL + "/v1/nodes/node-1/secrets/tls?version=1")
	if err != nil {
		t.Fatalf("GET secrets/tls?version=1: %v", err)
	}
	defer older.Body.Close()
	if older.StatusCode != http.StatusNotFound {
		t.Fatalf("?version=1 status = %d, want %d", older.StatusCode, http.StatusNotFound)
	}
	if code := problemCode(t, older); code != "secret_version_not_found" {
		t.Errorf("?version=1 code = %q, want %q", code, "secret_version_not_found")
	}

	// A name outside the set keeps the fixture answer.
	if _, plaintext := fetchSecret(t, srv, ts.URL, "db-password"); plaintext != srv.ExpectedBearerToken() {
		t.Errorf("db-password: decrypted = %q, want the fixture token %q", plaintext, srv.ExpectedBearerToken())
	}
}

func TestSecrets_NamedSecretsChangeOnlyWithTheMember(t *testing.T) {
	srv, ts := newTestServer(t)

	configureSecrets(t, ts.URL, `{"secrets":[{"name":"tls","version":2,"value":"v"}]}`, http.StatusNoContent)

	// A body without the member leaves the set alone.
	configureSecrets(t, ts.URL, `{}`, http.StatusNoContent)
	if version, plaintext := fetchSecret(t, srv, ts.URL, "tls"); version != "2" || plaintext != "v" {
		t.Errorf("after {}: tls = version %q, %q; want version %q, %q", version, plaintext, "2", "v")
	}

	// An empty member clears the set, so tls gets the fixture answer again.
	configureSecrets(t, ts.URL, `{"secrets":[]}`, http.StatusNoContent)
	if version, plaintext := fetchSecret(t, srv, ts.URL, "tls"); version != "1" || plaintext != srv.ExpectedBearerToken() {
		t.Errorf("after {\"secrets\":[]}: tls = version %q, %q; want version %q, the fixture token %q",
			version, plaintext, "1", srv.ExpectedBearerToken())
	}
}

func TestSecrets_ConfigureInvalidNamedSecretReturns400(t *testing.T) {
	_, ts := newTestServer(t)

	for _, body := range []string{
		`{"secrets":[{"name":"Tls","version":1,"value":"v"}]}`,
		`{"secrets":[{"name":"tls","version":0,"value":"v"}]}`,
	} {
		configureSecrets(t, ts.URL, body, http.StatusBadRequest)
	}
}

func TestSecrets_RateLimit(t *testing.T) {
	_, ts := newTestServer(t)

	cfg := doRequest(t, http.MethodPost, ts.URL+"/test/configure-secrets", `{"rate_limit_next":2,"retry_after_seconds":7}`)
	if cfg.StatusCode != http.StatusNoContent {
		cfg.Body.Close()
		t.Fatalf("configure-secrets status = %d, want %d", cfg.StatusCode, http.StatusNoContent)
	}
	cfg.Body.Close()

	// The next two fetches are throttled with a 429 carrying Retry-After: 7.
	for i := 1; i <= 2; i++ {
		resp, err := http.Get(ts.URL + "/v1/nodes/node-1/secrets/db-password")
		if err != nil {
			t.Fatalf("throttled GET %d: %v", i, err)
		}
		if resp.StatusCode != http.StatusTooManyRequests {
			resp.Body.Close()
			t.Fatalf("fetch %d status = %d, want %d", i, resp.StatusCode, http.StatusTooManyRequests)
		}
		if got := resp.Header.Get("Retry-After"); got != "7" {
			t.Errorf("fetch %d Retry-After = %q, want %q", i, got, "7")
		}
		if code := problemCode(t, resp); code != "per_node_rate_limited" {
			t.Errorf("fetch %d code = %q, want %q", i, code, "per_node_rate_limited")
		}
		resp.Body.Close()
	}

	// Exactly two fetches were throttled; none of them served an envelope.
	a := getAssertions(t, ts.URL)
	if a.SecretsRateLimitedCount != 2 {
		t.Errorf("secrets_rate_limited_count = %d, want 2", a.SecretsRateLimitedCount)
	}
	if a.SecretsCount != 0 {
		t.Errorf("secrets_count = %d, want 0 while throttled", a.SecretsCount)
	}

	// The budget is spent: the third fetch serves a 200 envelope.
	served, err := http.Get(ts.URL + "/v1/nodes/node-1/secrets/db-password")
	if err != nil {
		t.Fatalf("post-throttle GET: %v", err)
	}
	defer served.Body.Close()
	if served.StatusCode != http.StatusOK {
		t.Fatalf("third fetch status = %d, want %d", served.StatusCode, http.StatusOK)
	}

	// secrets_count counts only the served 200, not the two throttled fetches.
	a = getAssertions(t, ts.URL)
	if a.SecretsCount != 1 {
		t.Errorf("secrets_count = %d, want 1 (served envelopes only)", a.SecretsCount)
	}
	if a.SecretsRateLimitedCount != 2 {
		t.Errorf("secrets_rate_limited_count = %d, want 2", a.SecretsRateLimitedCount)
	}
}

func TestSecrets_ConfigureWrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/test/configure-secrets")
	if err != nil {
		t.Fatalf("GET configure-secrets: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

// ---------------------------------------------------------------------------
// Per-key state report endpoint
// ---------------------------------------------------------------------------

// putReport issues PUT /v1/nodes/node-1/state/reports/{key} with the given JSON
// body and returns the response.
func putReport(t *testing.T, baseURL, key, body string) *http.Response {
	t.Helper()
	return doRequest(t, http.MethodPut, baseURL+"/v1/nodes/node-1/state/reports/"+key, body)
}

func TestReport_PutStoresSortedInBothBuckets(t *testing.T) {
	_, ts := newTestServer(t)

	// PUT two keys out of order; both mirrored buckets must end up key-ascending.
	resp := putReport(t, ts.URL, "zeta", `{"value":"z","workload_tag":"web"}`)
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		t.Fatalf("PUT zeta status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	var ack api.NodeStateReportResponse
	if err := json.NewDecoder(resp.Body).Decode(&ack); err != nil {
		resp.Body.Close()
		t.Fatalf("decode ack: %v", err)
	}
	resp.Body.Close()
	if ack.Key != "zeta" {
		t.Errorf("ack.Key = %q, want %q", ack.Key, "zeta")
	}
	if ack.AcceptedAt.IsZero() {
		t.Error("ack.AcceptedAt is zero, want a fresh timestamp")
	}

	resp = putReport(t, ts.URL, "alpha", `{"value":"a"}`)
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		t.Fatalf("PUT alpha status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	resp.Body.Close()

	state := getState(t, ts.URL)
	for name, block := range map[string]*api.NodeStateBlock{"state": state.State, "reports": state.Reports} {
		if block == nil {
			t.Fatalf("%s block is nil", name)
		}
		if len(block.Reports) != 2 {
			t.Fatalf("%s: len(Reports) = %d, want 2", name, len(block.Reports))
		}
		if block.Reports[0].Key != "alpha" || block.Reports[1].Key != "zeta" {
			t.Errorf("%s: Reports not key-ascending: %q, %q", name, block.Reports[0].Key, block.Reports[1].Key)
		}
		if block.Reports[1].WorkloadTag != "web" {
			t.Errorf("%s: zeta WorkloadTag = %q, want %q", name, block.Reports[1].WorkloadTag, "web")
		}
	}

	a := getAssertions(t, ts.URL)
	if a.ReportPutCount != 2 {
		t.Errorf("report_put_count = %d, want 2", a.ReportPutCount)
	}
}

func TestReport_PutReplacesExistingKey(t *testing.T) {
	_, ts := newTestServer(t)

	resp := putReport(t, ts.URL, "cpu", `{"value":"first"}`)
	resp.Body.Close()
	resp = putReport(t, ts.URL, "cpu", `{"value":"second"}`)
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		t.Fatalf("second PUT status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	resp.Body.Close()

	state := getState(t, ts.URL)
	if len(state.State.Reports) != 1 {
		t.Fatalf("len(State.Reports) = %d, want 1", len(state.State.Reports))
	}
	if got := state.State.Reports[0].Value; got != "second" {
		t.Errorf("Value = %q, want %q", got, "second")
	}
}

func TestReport_PutRejections(t *testing.T) {
	tests := []struct {
		name string
		key  string
		body string
	}{
		{"bad_key", "Bad_Key", `{"value":"x"}`},
		{"oversized_value", "cpu", fmt.Sprintf(`{"value":%q}`, strings.Repeat("a", 4097))},
		{"unknown_field", "cpu", `{"value":"x","surprise":true}`},
		{"malformed_body", "cpu", "not-json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := putReport(t, ts.URL, tt.key, tt.body)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
			}
			if code := problemCode(t, resp); code != "invalid_report" {
				t.Errorf("code = %q, want %q", code, "invalid_report")
			}

			// A rejected PUT must not advance the counter or store an entry.
			a := getAssertions(t, ts.URL)
			if a.ReportPutCount != 0 {
				t.Errorf("report_put_count = %d, want 0", a.ReportPutCount)
			}
			if state := getState(t, ts.URL); len(state.State.Reports) != 0 {
				t.Errorf("State.Reports len = %d, want 0", len(state.State.Reports))
			}
		})
	}
}

func TestReport_DeleteRemovesFromBothBuckets(t *testing.T) {
	_, ts := newTestServer(t)

	resp := putReport(t, ts.URL, "cpu", `{"value":"x"}`)
	resp.Body.Close()

	resp = doRequest(t, http.MethodDelete, ts.URL+"/v1/nodes/node-1/state/reports/cpu", "")
	if resp.StatusCode != http.StatusNoContent {
		resp.Body.Close()
		t.Fatalf("DELETE status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}
	resp.Body.Close()

	state := getState(t, ts.URL)
	if len(state.State.Reports) != 0 {
		t.Errorf("State.Reports len = %d, want 0", len(state.State.Reports))
	}
	if len(state.Reports.Reports) != 0 {
		t.Errorf("Reports.Reports len = %d, want 0", len(state.Reports.Reports))
	}

	a := getAssertions(t, ts.URL)
	if a.ReportDeleteCount != 1 {
		t.Errorf("report_delete_count = %d, want 1", a.ReportDeleteCount)
	}
}

func TestReport_DeleteMissingKey_Returns404(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodDelete, ts.URL+"/v1/nodes/node-1/state/reports/ghost", "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusNotFound)
	}
	if code := problemCode(t, resp); code != "report_not_found" {
		t.Errorf("code = %q, want %q", code, "report_not_found")
	}

	a := getAssertions(t, ts.URL)
	if a.ReportDeleteCount != 0 {
		t.Errorf("report_delete_count = %d, want 0", a.ReportDeleteCount)
	}
}

func TestReport_DeleteBadKey_Returns400(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodDelete, ts.URL+"/v1/nodes/node-1/state/reports/Bad_Key", "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
	if code := problemCode(t, resp); code != "invalid_report" {
		t.Errorf("code = %q, want %q", code, "invalid_report")
	}
}

func TestReport_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/v1/nodes/node-1/state/reports/cpu")
	if err != nil {
		t.Fatalf("GET report: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

// ---------------------------------------------------------------------------
// Telemetry ingest endpoints (metrics, logs, audit)
// ---------------------------------------------------------------------------

// doIngest sends body to a platform ingest endpoint with the given content type
// and a fresh RFC 3339 X-Plexsphere-Sent-At header (so the default gates pass).
// A header override with an empty value deletes that header, letting a test drop
// the sent-at or set an unsupported Content-Encoding.
func doIngest(t *testing.T, method, url, contentType, body string, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("create %s request: %v", method, err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-Plexsphere-Sent-At", time.Now().UTC().Format(time.RFC3339))
	for k, v := range headers {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	return resp
}

// assertProblem asserts resp carries the given status and RFC 9457 problem code.
func assertProblem(t *testing.T, resp *http.Response, wantStatus int, wantCode string) {
	t.Helper()
	if resp.StatusCode != wantStatus {
		t.Fatalf("status = %d, want %d", resp.StatusCode, wantStatus)
	}
	if code := problemCode(t, resp); code != wantCode {
		t.Errorf("code = %q, want %q", code, wantCode)
	}
}

// assertRecords asserts resp is a 202 ingest receipt whose records field equals
// want and whose accepted_at is fresh.
func assertRecords(t *testing.T, resp *http.Response, want int) {
	t.Helper()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusAccepted)
	}
	var rcpt api.IngestReceipt
	if err := json.NewDecoder(resp.Body).Decode(&rcpt); err != nil {
		t.Fatalf("decode receipt: %v", err)
	}
	if rcpt.Records != want {
		t.Errorf("records = %d, want %d", rcpt.Records, want)
	}
	if rcpt.AcceptedAt.IsZero() {
		t.Error("accepted_at is zero, want a fresh timestamp")
	}
}

// ingestSurface describes one of the three platform ingest endpoints for the
// gate tests shared across metrics, logs, and audit.
type ingestSurface struct {
	name        string
	path        string
	contentType string
	validBody   string
	counter     func(mockapi.AssertionCounters) int64
}

func ingestSurfaces() []ingestSurface {
	return []ingestSurface{
		{"metrics", "/v1/nodes/node-1/metrics", "application/json", metricsBatchBody, func(a mockapi.AssertionCounters) int64 { return a.MetricsCount }},
		{"logs", "/v1/nodes/node-1/logs", "application/x-ndjson", logsBatchBody, func(a mockapi.AssertionCounters) int64 { return a.LogsCount }},
		{"audit", "/v1/nodes/node-1/audit", "application/x-ndjson", auditBatchBody, func(a mockapi.AssertionCounters) int64 { return a.AuditCount }},
	}
}

func TestIngest_ValidBatch_Returns202(t *testing.T) {
	for _, sf := range ingestSurfaces() {
		t.Run(sf.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doIngest(t, http.MethodPost, ts.URL+sf.path, sf.contentType, sf.validBody, nil)
			defer resp.Body.Close()
			assertRecords(t, resp, 1)

			if got := sf.counter(getAssertions(t, ts.URL)); got != 1 {
				t.Errorf("%s counter = %d, want 1", sf.name, got)
			}
		})
	}
}

// TestIngest_RecordsCountsElements proves records equals the array length for
// metrics and the non-blank line count for logs and audit (blank lines skipped).
func TestIngest_RecordsCountsElements(t *testing.T) {
	_, ts := newTestServer(t)

	metrics := `[{"group":"node_resources","name":"cpu.load","value":0.5,"timestamp":"2025-01-01T00:00:00Z"},` +
		`{"group":"peer_latency","name":"rtt.ms","value":12,"timestamp":"2025-01-01T00:00:01Z"}]`
	resp := doIngest(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/metrics", "application/json", metrics, nil)
	assertRecords(t, resp, 2)
	resp.Body.Close()

	logs := `{"severity":"info","message":"a","timestamp":"2025-01-01T00:00:00Z"}` + "\n\n" +
		`{"severity":"err","message":"b","timestamp":"2025-01-01T00:00:01Z"}`
	resp = doIngest(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/logs", "application/x-ndjson", logs, nil)
	assertRecords(t, resp, 2)
	resp.Body.Close()

	audit := `{"source":"auditd","action":"execve","outcome":"success","timestamp":"2025-01-01T00:00:00Z"}` + "\n" +
		`{"source":"k8s","action":"create","outcome":"allow","timestamp":"2025-01-01T00:00:01Z"}`
	resp = doIngest(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/audit", "application/x-ndjson", audit, nil)
	assertRecords(t, resp, 2)
	resp.Body.Close()
}

// TestIngest_HeaderGates exercises the two header gates on all three surfaces:
// an unsupported Content-Encoding is 415 ingest_encoding_unsupported, and a
// missing or unparseable X-Plexsphere-Sent-At is 400 ingest_sent_at_invalid.
func TestIngest_HeaderGates(t *testing.T) {
	gates := []struct {
		name       string
		headers    map[string]string
		wantStatus int
		wantCode   string
	}{
		{"unsupported_encoding", map[string]string{"Content-Encoding": "br"}, http.StatusUnsupportedMediaType, "ingest_encoding_unsupported"},
		{"missing_sent_at", map[string]string{"X-Plexsphere-Sent-At": ""}, http.StatusBadRequest, "ingest_sent_at_invalid"},
		{"unparseable_sent_at", map[string]string{"X-Plexsphere-Sent-At": "not-a-timestamp"}, http.StatusBadRequest, "ingest_sent_at_invalid"},
	}
	for _, sf := range ingestSurfaces() {
		for _, g := range gates {
			t.Run(sf.name+"/"+g.name, func(t *testing.T) {
				_, ts := newTestServer(t)

				resp := doIngest(t, http.MethodPost, ts.URL+sf.path, sf.contentType, sf.validBody, g.headers)
				defer resp.Body.Close()
				assertProblem(t, resp, g.wantStatus, g.wantCode)

				if got := sf.counter(getAssertions(t, ts.URL)); got != 0 {
					t.Errorf("%s counter = %d, want 0", sf.name, got)
				}
			})
		}
	}
}

func TestMetricsIngest_BatchMalformed(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"empty_array", `[]`},
		{"non_array", `{"group":"node_resources"}`},
		{"unknown_field", `[{"group":"node_resources","name":"cpu","value":1,"timestamp":"2025-01-01T00:00:00Z","surprise":true}]`},
		{"bad_group", `[{"group":"system","name":"cpu","value":1,"timestamp":"2025-01-01T00:00:00Z"}]`},
		{"empty_name", `[{"group":"node_resources","name":"","value":1,"timestamp":"2025-01-01T00:00:00Z"}]`},
		{"zero_timestamp", `[{"group":"node_resources","name":"cpu","value":1,"timestamp":"0001-01-01T00:00:00Z"}]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doIngest(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/metrics", "application/json", tt.body, nil)
			defer resp.Body.Close()
			assertProblem(t, resp, http.StatusBadRequest, "ingest_batch_malformed")

			if a := getAssertions(t, ts.URL); a.MetricsCount != 0 {
				t.Errorf("metrics_count = %d, want 0", a.MetricsCount)
			}
		})
	}
}

func TestMetrics_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/v1/nodes/node-1/metrics")
	if err != nil {
		t.Fatalf("GET metrics: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

// ---------------------------------------------------------------------------
// Logs endpoint
// ---------------------------------------------------------------------------

func TestLogsIngest_BatchMalformed(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"empty", ``},
		{"blank_only", "\n   \n"},
		{"undecodable_line", `{not json}`},
		{"unknown_field", `{"severity":"info","message":"x","timestamp":"2025-01-01T00:00:00Z","surprise":1}`},
		{"bad_severity", `{"severity":"loud","message":"x","timestamp":"2025-01-01T00:00:00Z"}`},
		{"empty_message", `{"severity":"info","message":"","timestamp":"2025-01-01T00:00:00Z"}`},
		{"zero_timestamp", `{"severity":"info","message":"x","timestamp":"0001-01-01T00:00:00Z"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doIngest(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/logs", "application/x-ndjson", tt.body, nil)
			defer resp.Body.Close()
			assertProblem(t, resp, http.StatusBadRequest, "ingest_batch_malformed")

			if a := getAssertions(t, ts.URL); a.LogsCount != 0 {
				t.Errorf("logs_count = %d, want 0", a.LogsCount)
			}
		})
	}
}

func TestLogs_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/v1/nodes/node-1/logs")
	if err != nil {
		t.Fatalf("GET logs: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

// ---------------------------------------------------------------------------
// Audit endpoint
// ---------------------------------------------------------------------------

func TestAuditIngest_BatchMalformed(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"empty", ``},
		{"blank_only", "\n   \n"},
		{"undecodable_line", `{not json}`},
		{"unknown_field", `{"source":"auditd","action":"x","outcome":"ok","timestamp":"2025-01-01T00:00:00Z","surprise":1}`},
		{"bad_source", `{"source":"syslog","action":"x","outcome":"ok","timestamp":"2025-01-01T00:00:00Z"}`},
		{"empty_action", `{"source":"auditd","action":"","outcome":"ok","timestamp":"2025-01-01T00:00:00Z"}`},
		{"empty_outcome", `{"source":"auditd","action":"x","outcome":"","timestamp":"2025-01-01T00:00:00Z"}`},
		{"zero_timestamp", `{"source":"auditd","action":"x","outcome":"ok","timestamp":"0001-01-01T00:00:00Z"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doIngest(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/audit", "application/x-ndjson", tt.body, nil)
			defer resp.Body.Close()
			assertProblem(t, resp, http.StatusBadRequest, "ingest_batch_malformed")

			if a := getAssertions(t, ts.URL); a.AuditCount != 0 {
				t.Errorf("audit_count = %d, want 0", a.AuditCount)
			}
		})
	}
}

func TestAudit_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/v1/nodes/node-1/audit")
	if err != nil {
		t.Fatalf("GET audit: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

// ---------------------------------------------------------------------------
// Release channel fixture (GET /releases/{tag}/{asset})
// ---------------------------------------------------------------------------

func TestReleases_ServesFixtureAndValidBundle(t *testing.T) {
	_, ts := newTestServer(t)

	want, err := os.ReadFile("testdata/fixture.bin")
	if err != nil {
		t.Fatalf("read fixture.bin: %v", err)
	}

	resp, err := http.Get(ts.URL + "/releases/v9.9.9/plexd-linux-amd64")
	if err != nil {
		t.Fatalf("GET binary asset: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("binary status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/octet-stream" {
		t.Errorf("binary Content-Type = %q, want %q", ct, "application/octet-stream")
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read binary body: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("binary body does not match fixture.bin (%d vs %d bytes)", len(got), len(want))
	}

	bundleResp, err := http.Get(ts.URL + "/releases/v9.9.9/plexd-linux-amd64.sigstore.json")
	if err != nil {
		t.Fatalf("GET bundle asset: %v", err)
	}
	defer bundleResp.Body.Close()
	if bundleResp.StatusCode != http.StatusOK {
		t.Fatalf("bundle status = %d, want %d", bundleResp.StatusCode, http.StatusOK)
	}
	bundle, err := io.ReadAll(bundleResp.Body)
	if err != nil {
		t.Fatalf("read bundle body: %v", err)
	}
	if !json.Valid(bundle) {
		t.Error("bundle body is not valid JSON")
	}
}

func TestReleases_GarbageBundleForV998(t *testing.T) {
	_, ts := newTestServer(t)

	bundleResp, err := http.Get(ts.URL + "/releases/v9.9.8/plexd-linux-arm64.sigstore.json")
	if err != nil {
		t.Fatalf("GET bundle asset: %v", err)
	}
	defer bundleResp.Body.Close()
	if bundleResp.StatusCode != http.StatusOK {
		t.Fatalf("bundle status = %d, want %d", bundleResp.StatusCode, http.StatusOK)
	}
	bundle, err := io.ReadAll(bundleResp.Body)
	if err != nil {
		t.Fatalf("read bundle body: %v", err)
	}
	if json.Valid(bundle) {
		t.Error("v9.9.8 bundle should be garbage non-JSON, but it parsed as valid JSON")
	}

	want, err := os.ReadFile("testdata/fixture.bin")
	if err != nil {
		t.Fatalf("read fixture.bin: %v", err)
	}
	binResp, err := http.Get(ts.URL + "/releases/v9.9.8/plexd-linux-arm64")
	if err != nil {
		t.Fatalf("GET binary asset: %v", err)
	}
	defer binResp.Body.Close()
	if binResp.StatusCode != http.StatusOK {
		t.Fatalf("binary status = %d, want %d", binResp.StatusCode, http.StatusOK)
	}
	got, err := io.ReadAll(binResp.Body)
	if err != nil {
		t.Fatalf("read binary body: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("binary body does not match fixture.bin (%d vs %d bytes)", len(got), len(want))
	}
}

func TestReleases_UnknownTagOrAsset_Returns404(t *testing.T) {
	_, ts := newTestServer(t)

	// Unknown tag.
	resp, err := http.Get(ts.URL + "/releases/v1.0.0/plexd-linux-amd64")
	if err != nil {
		t.Fatalf("GET unknown tag: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown tag status = %d, want %d", resp.StatusCode, http.StatusNotFound)
	}

	// Unknown asset under a known tag.
	resp, err = http.Get(ts.URL + "/releases/v9.9.9/evil.bin")
	if err != nil {
		t.Fatalf("GET unknown asset: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown asset status = %d, want %d", resp.StatusCode, http.StatusNotFound)
	}

	// Wrong method on a valid releases path.
	resp = doRequest(t, http.MethodPost, ts.URL+"/releases/v9.9.9/plexd-linux-amd64", "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("wrong method status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

// ---------------------------------------------------------------------------
// plexd download mirror (GET /downloads/plexd/{asset})
// ---------------------------------------------------------------------------

// The mirror serves fixture.bin for each of its three platforms and the
// fixture's bundle for each <platform>.sigstore.json, without a bearer, and
// counts each asset it served.
func TestPlexdDownload_ServesTheFixtures(t *testing.T) {
	srv := mockapi.New()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	binary, err := os.ReadFile("testdata/fixture.bin")
	if err != nil {
		t.Fatalf("read fixture.bin: %v", err)
	}
	bundle, err := os.ReadFile("testdata/fixture.sigstore.json")
	if err != nil {
		t.Fatalf("read fixture.sigstore.json: %v", err)
	}

	served := int64(0)
	for _, platform := range []string{"linux-amd64", "linux-arm64", "linux-mipsle"} {
		for asset, want := range map[string][]byte{platform: binary, platform + ".sigstore.json": bundle} {
			resp, err := http.Get(ts.URL + "/downloads/plexd/" + asset)
			if err != nil {
				t.Fatalf("GET %s: %v", asset, err)
			}
			got, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK || !bytes.Equal(got, want) {
				t.Errorf("GET %s = %d, %d bytes, %v, want 200 and the fixture's %d bytes", asset, resp.StatusCode, len(got), err, len(want))
			}
			served++
		}
	}
	if a := srv.Assertions(); a.PlexdDownloadCount != served || a.UnauthorizedCount != 0 {
		t.Errorf("plexd_download_count = %d, unauthorized_count = %d, want %d and 0", a.PlexdDownloadCount, a.UnauthorizedCount, served)
	}
}

// An asset the mirror does not serve is a 404 problem with code
// plexd_download_not_found that counts nowhere, and another method is a
// 405.
func TestPlexdDownload_Refusals(t *testing.T) {
	_, ts := newTestServer(t)
	for _, asset := range []string{"darwin-arm64", "linux-amd64.exe", "darwin-arm64.sigstore.json"} {
		status, code, _ := answerProblem(t, http.MethodGet, ts.URL+"/downloads/plexd/"+asset, "")
		if status != http.StatusNotFound || code != "plexd_download_not_found" {
			t.Errorf("GET %s = %d %s, want 404 plexd_download_not_found", asset, status, code)
		}
	}
	resp := doRequest(t, http.MethodPost, ts.URL+"/downloads/plexd/linux-amd64", "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
	if a := getAssertions(t, ts.URL); a.PlexdDownloadCount != 0 {
		t.Errorf("plexd_download_count = %d after refusals, want 0", a.PlexdDownloadCount)
	}
}

// ---------------------------------------------------------------------------
// Retired mock-era routes now return 404
// ---------------------------------------------------------------------------

func TestRetiredRoutes_Return404(t *testing.T) {
	_, ts := newTestServer(t)

	// With their handlers and method-not-allowed fallbacks removed, no mux
	// pattern matches these paths, so Go's ServeMux answers 404.
	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v1/ping"},
		{http.MethodGet, "/v1/nodes/n1/metadata"},
		{http.MethodPost, "/v1/nodes/n1/deregister"},
		{http.MethodGet, "/v1/artifacts/plexd/1.0.0/linux/amd64"},
	}
	for _, c := range cases {
		resp := doRequest(t, c.method, ts.URL+c.path, "")
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s %s status = %d, want %d", c.method, c.path, resp.StatusCode, http.StatusNotFound)
		}
	}
}

// ---------------------------------------------------------------------------
// Integrity violation endpoint
// ---------------------------------------------------------------------------

func TestIntegrityViolations_Returns200AndCounter(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/integrity-violations", integrityViolationBody)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	// The contract's receipt, not an empty 204: the rows and the alert are
	// committed before the response is written.
	var receipt api.IntegrityViolationsResponse
	if err := json.NewDecoder(resp.Body).Decode(&receipt); err != nil {
		t.Fatalf("decode receipt: %v", err)
	}
	if receipt.ViolationCount != 1 {
		t.Errorf("violation_count = %d, want 1", receipt.ViolationCount)
	}
	if receipt.AcceptedAt.IsZero() {
		t.Error("accepted_at is unset")
	}

	a := getAssertions(t, ts.URL)
	if a.IntegrityViolationCount != 1 {
		t.Errorf("integrity_violation_count = %d, want 1", a.IntegrityViolationCount)
	}
}

// TestIntegrityViolations_RefusesNonContractBody walks every way an agent can
// diverge from the contract's envelope. The fixture used to accept whatever the
// agent sent, so the report was dead on every node and the suite stayed green;
// each case here is a divergence that must now fail the suite instead.
func TestIntegrityViolations_RefusesNonContractBody(t *testing.T) {
	entry := func(fields string) string {
		return `{"violations":[{` + fields + `}]}`
	}
	valid := `"kind":"binary_checksum","detected_by":"startup_scan",` +
		`"artifact_id":"/usr/local/bin/plexd","observed_checksum":"` + wireDigest + `"`

	tests := []struct {
		name     string
		body     string
		wantCode string
	}{
		{"not json", "not-json", "malformed_integrity_violations_request"},
		{
			// The shape the agent sent before this endpoint was corrected.
			"bare entry, no envelope",
			`{"type":"binary","path":"/usr/local/bin/plexd","expected_checksum":"abc",` +
				`"actual_checksum":"def","detail":"mismatch","timestamp":"2025-01-01T00:00:00Z"}`,
			"malformed_integrity_violations_request",
		},
		{"unknown field", entry(valid + `,"detail":"mismatch"`), "malformed_integrity_violations_request"},
		{"empty batch", `{"violations":[]}`, "integrity_violations_empty"},
		{"missing violations key", `{}`, "integrity_violations_empty"},
		{
			"kind outside the enum",
			entry(`"kind":"binary","detected_by":"startup_scan","artifact_id":"p","observed_checksum":"` + wireDigest + `"`),
			"integrity_violation_kind_invalid",
		},
		{
			"detected_by missing",
			entry(`"kind":"binary_checksum","artifact_id":"p","observed_checksum":"` + wireDigest + `"`),
			"integrity_violation_detected_by_invalid",
		},
		{
			"detected_by outside the enum",
			entry(`"kind":"hook_checksum","detected_by":"periodic","artifact_id":"p","observed_checksum":"` + wireDigest + `"`),
			"integrity_violation_detected_by_invalid",
		},
		{
			"artifact_id whitespace only",
			entry(`"kind":"binary_checksum","detected_by":"startup_scan","artifact_id":"  ","observed_checksum":"` + wireDigest + `"`),
			"integrity_violation_artifact_id_empty",
		},
		{
			// A hex digest decodes as base64 to 48 bytes, which is the mistake
			// this check exists for.
			"hex digest",
			entry(`"kind":"binary_checksum","detected_by":"startup_scan","artifact_id":"p",` +
				`"observed_checksum":"5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"`),
			"integrity_violation_checksum_invalid",
		},
		{
			"observed_checksum missing on a checksum kind",
			entry(`"kind":"hook_checksum","detected_by":"pre_dispatch","artifact_id":"p"`),
			"integrity_violation_checksum_invalid",
		},
		{
			"fingerprint on a checksum kind",
			entry(valid + `,"observed_fingerprint":"SHA256:abc"`),
			"integrity_violation_kind_mismatch",
		},
		{
			"checksum on the host-key kind",
			entry(`"kind":"ssh_host_key","detected_by":"startup_scan","artifact_id":"k",` +
				`"observed_checksum":"` + wireDigest + `","observed_fingerprint":"SHA256:abc"`),
			"integrity_violation_kind_mismatch",
		},
		{
			"host-key fingerprint outside the canonical form",
			entry(`"kind":"ssh_host_key","detected_by":"startup_scan","artifact_id":"k",` +
				`"observed_fingerprint":"MD5:aa:bb"`),
			"integrity_violation_host_key_fingerprint_invalid",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			path := "/v1/nodes/node-1/integrity-violations"

			resp := doRequest(t, http.MethodPost, ts.URL+path, tt.body)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
			}

			var problem map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			if problem["code"] != tt.wantCode {
				t.Errorf("code = %v, want %q", problem["code"], tt.wantCode)
			}

			// A refused batch must not be counted as delivered.
			if a := getAssertions(t, ts.URL); a.IntegrityViolationCount != 0 {
				t.Errorf("integrity_violation_count = %d, want 0", a.IntegrityViolationCount)
			}
		})
	}
}

func TestIntegrityViolations_OversizedBatch_Returns400(t *testing.T) {
	_, ts := newTestServer(t)

	entry := `{"kind":"hook_checksum","detected_by":"inotify","artifact_id":"h",` +
		`"observed_checksum":"` + wireDigest + `"}`
	entries := make([]string, api.MaxIntegrityViolationsPerBatch+1)
	for i := range entries {
		entries[i] = entry
	}
	body := `{"violations":[` + strings.Join(entries, ",") + `]}`

	resp := doRequest(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/integrity-violations", body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}

	var problem map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if problem["code"] != "integrity_violations_too_many" {
		t.Errorf("code = %v, want %q", problem["code"], "integrity_violations_too_many")
	}
}

func TestIntegrityViolations_OversizedBody_Returns413(t *testing.T) {
	_, ts := newTestServer(t)

	// One entry whose artifact_id alone pushes the envelope past the 32 KiB cap.
	body := `{"violations":[{"kind":"binary_checksum","detected_by":"startup_scan","artifact_id":"` +
		strings.Repeat("a", 40*1024) + `","observed_checksum":"` + wireDigest + `"}]}`

	resp := doRequest(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/integrity-violations", body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusRequestEntityTooLarge)
	}

	var problem map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if problem["code"] != "integrity_violations_body_too_large" {
		t.Errorf("code = %v, want %q", problem["code"], "integrity_violations_body_too_large")
	}
}

// TestIntegrityViolations_AcceptsHostKeyEntry pins the third kind: the agent's
// host-key detector is the only producer of a fingerprint pair, and the fixture
// must accept it as readily as it accepts a checksum entry.
func TestIntegrityViolations_AcceptsHostKeyEntry(t *testing.T) {
	_, ts := newTestServer(t)

	body := `{"violations":[{"kind":"ssh_host_key","detected_by":"startup_scan",` +
		`"artifact_id":"/var/lib/plexd/ssh_host_ed25519_key",` +
		`"observed_fingerprint":"SHA256:6QGz1Q4iE2zG5p2N3oRZb8ZsT4nKqJgY3oZmP8eFvWk",` +
		`"expected_fingerprint":"SHA256:7QGz1Q4iE2zG5p2N3oRZb8ZsT4nKqJgY3oZmP8eFvWk"}]}`

	resp := doRequest(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/integrity-violations", body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
}

func TestIntegrityViolations_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/v1/nodes/node-1/integrity-violations")
	if err != nil {
		t.Fatalf("GET integrity violations: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

// ---------------------------------------------------------------------------
// Handshake report endpoint (issue #100)
// ---------------------------------------------------------------------------

// The state fixture's two peers. A handshake report entry naming one of them is
// recorded; any other id is ignored.
const (
	testFixturePeerB1 = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1"
	testFixturePeerB2 = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2"
	// testUnknownPeer is a well-formed UUID no fixture lists.
	testUnknownPeer = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f9"
)

// handshakesURL builds POST /v1/nodes/{mockNode}/handshakes.
func handshakesURL(baseURL string) string {
	return baseURL + "/v1/nodes/" + testMockNodeID + "/handshakes"
}

// handshakeEntry renders one contract-valid handshake report entry.
func handshakeEntry(peerID string, age int64, endpoint string) string {
	return fmt.Sprintf(`{"peer_node_id":%q,"last_handshake_age_seconds":%d,"endpoint":%q}`, peerID, age, endpoint)
}

// handshakeEntryRTT renders a handshake report entry that carries
// rtt_microseconds. rtt is the member's JSON value verbatim, so a test can send
// null or a string as well as a number.
func handshakeEntryRTT(peerID string, age int64, endpoint, rtt string) string {
	return fmt.Sprintf(`{"peer_node_id":%q,"last_handshake_age_seconds":%d,"endpoint":%q,"rtt_microseconds":%s}`,
		peerID, age, endpoint, rtt)
}

// handshakeEntryShared renders a handshake report entry that carries
// shared_subnets. subnets is the member's JSON value verbatim, so a test can
// send null or [] as well as a list.
func handshakeEntryShared(peerID string, age int64, endpoint, subnets string) string {
	return fmt.Sprintf(`{"peer_node_id":%q,"last_handshake_age_seconds":%d,"endpoint":%q,"shared_subnets":%s}`,
		peerID, age, endpoint, subnets)
}

// sharedSubnetList renders n distinct /32 network prefixes as a JSON array.
func sharedSubnetList(n int) string {
	subnets := make([]string, n)
	for i := range subnets {
		subnets[i] = fmt.Sprintf(`"10.20.%d.%d/32"`, i/256, i%256)
	}
	return "[" + strings.Join(subnets, ",") + "]"
}

// handshakeBodyAt renders a handshake report observed at observedAt, carrying
// the given entries verbatim.
func handshakeBodyAt(observedAt time.Time, entries ...string) string {
	return fmt.Sprintf(`{"observed_at":%q,"peers":[%s]}`,
		observedAt.UTC().Format(time.RFC3339Nano), strings.Join(entries, ","))
}

// handshakeBody renders a handshake report observed now, so it never trips the
// mock's clock-skew check.
func handshakeBody(entries ...string) string {
	return handshakeBodyAt(time.Now(), entries...)
}

// decodeHandshakeReceipt strict-decodes a 200 handshake report answer.
func decodeHandshakeReceipt(t *testing.T, resp *http.Response) api.HandshakeReportResponse {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, http.StatusOK, body)
	}
	var receipt api.HandshakeReportResponse
	dec := json.NewDecoder(resp.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&receipt); err != nil {
		t.Fatalf("decode receipt: %v", err)
	}
	return receipt
}

func TestHandshakes_RecordsFixturePeersAndIgnoresTheRest(t *testing.T) {
	_, ts := newTestServer(t)

	body := handshakeBody(
		handshakeEntry(testFixturePeerB1, 5, "198.51.100.7:51820"),
		handshakeEntry(testUnknownPeer, 130, "[2001:db8::7]:51820"),
	)
	resp := doRequest(t, http.MethodPost, handshakesURL(ts.URL), body)
	defer resp.Body.Close()

	receipt := decodeHandshakeReceipt(t, resp)
	if receipt.Recorded != 1 || receipt.Ignored != 1 {
		t.Errorf("recorded = %d, ignored = %d, want 1 and 1", receipt.Recorded, receipt.Ignored)
	}
	if receipt.AcceptedAt.IsZero() {
		t.Error("accepted_at is unset")
	}

	if a := getAssertions(t, ts.URL); a.HandshakeReportCount != 1 {
		t.Errorf("handshake_report_count = %d, want 1", a.HandshakeReportCount)
	}
	if got := string(getCapturedBody(t, ts.URL, "handshakes")); got != body {
		t.Errorf("captured body = %s, want %s", got, body)
	}
}

// rtt_microseconds is optional: a value in 1..2147483647, null and an absent
// member all pass, and the entry that carries it is recorded like any other.
// Each case sends the member on one fixture peer beside a second fixture peer
// without it, since an id may appear only once in a report.
func TestHandshakes_AcceptsTheRoundTripTime(t *testing.T) {
	tests := []struct {
		name  string
		entry string
	}{
		{"one microsecond", handshakeEntryRTT(testFixturePeerB1, 5, "198.51.100.7:51820", "1")},
		{"23.4 ms", handshakeEntryRTT(testFixturePeerB1, 5, "198.51.100.7:51820", "23400")},
		{"int32 ceiling", handshakeEntryRTT(testFixturePeerB1, 5, "198.51.100.7:51820", "2147483647")},
		{"null", handshakeEntryRTT(testFixturePeerB1, 5, "198.51.100.7:51820", "null")},
		{"absent", handshakeEntry(testFixturePeerB1, 5, "198.51.100.7:51820")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			body := handshakeBody(tt.entry, handshakeEntry(testFixturePeerB2, 9, "198.51.100.8:51820"))
			resp := doRequest(t, http.MethodPost, handshakesURL(ts.URL), body)
			defer resp.Body.Close()

			receipt := decodeHandshakeReceipt(t, resp)
			if receipt.Recorded != 2 || receipt.Ignored != 0 {
				t.Errorf("recorded = %d, ignored = %d, want 2 and 0", receipt.Recorded, receipt.Ignored)
			}
			if a := getAssertions(t, ts.URL); a.HandshakeReportCount != 1 {
				t.Errorf("handshake_report_count = %d, want 1", a.HandshakeReportCount)
			}
			if got := string(getCapturedBody(t, ts.URL, "handshakes")); got != body {
				t.Errorf("captured body = %s, want %s", got, body)
			}
		})
	}
}

// A string where the contract wants an integer fails the strict decode, so the
// refusal names the decode rather than the range check.
func TestHandshakes_RefusesAStringRoundTripTimeInTheDecode(t *testing.T) {
	_, ts := newTestServer(t)

	body := handshakeBody(handshakeEntryRTT(testFixturePeerB1, 5, "198.51.100.7:51820", `"12"`))
	resp := doRequest(t, http.MethodPost, handshakesURL(ts.URL), body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, http.StatusBadRequest, b)
	}

	var problem map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if problem["code"] != "malformed_handshake_report" {
		t.Errorf("code = %v, want malformed_handshake_report (detail: %v)", problem["code"], problem["detail"])
	}
	detail, _ := problem["detail"].(string)
	const decodePrefix = "request body is not a valid HandshakeReportRequest: "
	if !strings.HasPrefix(detail, decodePrefix) || !strings.Contains(detail, "rtt_microseconds") {
		t.Errorf("detail = %q, want the decode's refusal (prefix %q) naming rtt_microseconds", detail, decodePrefix)
	}
	if a := getAssertions(t, ts.URL); a.HandshakeReportCount != 0 {
		t.Errorf("handshake_report_count = %d, want 0", a.HandshakeReportCount)
	}
}

// TestHandshakes_AcceptsSharedSubnets proves the Mock criterion "Post a report
// with shared_subnets: ["10.20.0.0/16"] and read 200 and the member in GET
// /test/last-request/handshakes; post null and [] and read 200". The ceiling is
// inclusive: 256 entries pass. An absent member passes too, which
// TestHandshakes_RecordsFixturePeersAndIgnoresTheRest covers. Each case sends
// the member on one fixture peer beside a second fixture peer without it.
func TestHandshakes_AcceptsSharedSubnets(t *testing.T) {
	tests := []struct {
		name    string
		subnets string
	}{
		{"one subnet", `["10.20.0.0/16"]`},
		{"null", "null"},
		{"empty", "[]"},
		{"256 subnets", sharedSubnetList(256)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			body := handshakeBody(
				handshakeEntryShared(testFixturePeerB1, 5, "198.51.100.7:51820", tt.subnets),
				handshakeEntry(testFixturePeerB2, 9, "198.51.100.8:51820"),
			)
			resp := doRequest(t, http.MethodPost, handshakesURL(ts.URL), body)
			defer resp.Body.Close()

			receipt := decodeHandshakeReceipt(t, resp)
			if receipt.Recorded != 2 || receipt.Ignored != 0 {
				t.Errorf("recorded = %d, ignored = %d, want 2 and 0", receipt.Recorded, receipt.Ignored)
			}
			if a := getAssertions(t, ts.URL); a.HandshakeReportCount != 1 {
				t.Errorf("handshake_report_count = %d, want 1", a.HandshakeReportCount)
			}
			captured := getCapturedBody(t, ts.URL, "handshakes")
			if string(captured) != body {
				t.Errorf("captured body = %s, want %s", captured, body)
			}
			if member := `"shared_subnets":` + tt.subnets; !strings.Contains(string(captured), member) {
				t.Errorf("captured body = %s, want it to carry %s", captured, member)
			}
		})
	}
}

// An empty report is valid and records nothing. It is the body phase 4b of the
// e2e run reads, because the fixture peers never complete a handshake there.
func TestHandshakes_EmptyPeers_Returns200(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPost, handshakesURL(ts.URL), handshakeBody())
	defer resp.Body.Close()

	receipt := decodeHandshakeReceipt(t, resp)
	if receipt.Recorded != 0 || receipt.Ignored != 0 {
		t.Errorf("recorded = %d, ignored = %d, want 0 and 0", receipt.Recorded, receipt.Ignored)
	}
	if a := getAssertions(t, ts.URL); a.HandshakeReportCount != 1 {
		t.Errorf("handshake_report_count = %d, want 1", a.HandshakeReportCount)
	}
}

// The recorded count follows the current state fixture, the mock's stand-in for
// the Domain's live peers: once the fixture drops its peers, an id it used to
// list is ignored, as a deregistered peer is.
func TestHandshakes_RecordedFollowsStateFixture(t *testing.T) {
	srv, ts := newTestServer(t)

	body := handshakeBody(
		handshakeEntry(testFixturePeerB1, 5, "198.51.100.7:51820"),
		handshakeEntry(strings.ToUpper(testFixturePeerB2), 9, "198.51.100.8:51820"),
	)
	resp := doRequest(t, http.MethodPost, handshakesURL(ts.URL), body)
	receipt := decodeHandshakeReceipt(t, resp)
	resp.Body.Close()
	if receipt.Recorded != 2 || receipt.Ignored != 0 {
		t.Errorf("default fixture: recorded = %d, ignored = %d, want 2 and 0 (ids compare case-insensitively)",
			receipt.Recorded, receipt.Ignored)
	}

	srv.SetState(api.NodeStateSnapshot{})
	resp = doRequest(t, http.MethodPost, handshakesURL(ts.URL), body)
	receipt = decodeHandshakeReceipt(t, resp)
	resp.Body.Close()
	if receipt.Recorded != 0 || receipt.Ignored != 2 {
		t.Errorf("peerless fixture: recorded = %d, ignored = %d, want 0 and 2", receipt.Recorded, receipt.Ignored)
	}
}

// TestHandshakes_RefusesNonContractBody walks the contract's 400 refusals in its
// gate order. A refused report is never counted, and a report that breaks an
// earlier gate is refused by that one, whatever it breaks later. Its shared
// subnet cases prove the Mock criterion "Post ["10.20.0.1/16"], ["x"], a
// repeated entry and 257 entries and read 400 malformed_handshake_report with
// the detail that names the entry by index".
func TestHandshakes_RefusesNonContractBody(t *testing.T) {
	valid := handshakeEntry(testFixturePeerB1, 5, "198.51.100.7:51820")
	now := time.Now().UTC().Format(time.RFC3339Nano)
	tooMany := make([]string, 4097)
	for i := range tooMany {
		tooMany[i] = handshakeEntry(fmt.Sprintf("%08x-0000-4000-8000-%012x", i+1, i+1), 5, "198.51.100.7:51820")
	}

	tests := []struct {
		name       string
		body       string
		wantCode   string
		wantDetail string // checked only when non-empty
	}{
		{"not json", "not-json", "malformed_handshake_report", ""},
		{"unknown field", `{"observed_at":"` + now + `","peers":[],"node_id":"x"}`, "malformed_handshake_report", ""},
		{
			"unknown entry field",
			handshakeBody(`{"peer_node_id":"` + testFixturePeerB1 + `","last_handshake_age_seconds":5,"endpoint":"198.51.100.7:51820","rx_bytes":1}`),
			"malformed_handshake_report", "",
		},
		{"observed_at missing", `{"peers":[]}`, "malformed_handshake_report", ""},
		{"observed_at zero", `{"observed_at":"0001-01-01T00:00:00Z","peers":[]}`, "malformed_handshake_report", ""},
		{"peers missing", `{"observed_at":"` + now + `"}`, "malformed_handshake_report", ""},
		{"peers null", `{"observed_at":"` + now + `","peers":null}`, "malformed_handshake_report", ""},
		{"more than 4096 entries", handshakeBody(tooMany...), "malformed_handshake_report", ""},
		{
			"peer_node_id missing",
			handshakeBody(`{"last_handshake_age_seconds":5,"endpoint":"198.51.100.7:51820"}`),
			"malformed_handshake_report", "",
		},
		{"peer_node_id not a uuid", handshakeBody(handshakeEntry("peer-1", 5, "198.51.100.7:51820")), "malformed_handshake_report", ""},
		{
			"peer_node_id all zero",
			handshakeBody(handshakeEntry("00000000-0000-0000-0000-000000000000", 5, "198.51.100.7:51820")),
			"malformed_handshake_report", "",
		},
		{
			"age missing",
			handshakeBody(`{"peer_node_id":"` + testFixturePeerB1 + `","endpoint":"198.51.100.7:51820"}`),
			"malformed_handshake_report", "",
		},
		{"age -1", handshakeBody(handshakeEntry(testFixturePeerB1, -1, "198.51.100.7:51820")), "malformed_handshake_report", ""},
		{"age above int32", handshakeBody(handshakeEntry(testFixturePeerB1, 2147483648, "198.51.100.7:51820")), "malformed_handshake_report", ""},
		{
			"rtt 0",
			handshakeBody(handshakeEntryRTT(testFixturePeerB1, 5, "198.51.100.7:51820", "0")),
			"malformed_handshake_report", "peers[0].rtt_microseconds is outside 1..2147483647.",
		},
		{
			"rtt -1",
			handshakeBody(handshakeEntryRTT(testFixturePeerB1, 5, "198.51.100.7:51820", "-1")),
			"malformed_handshake_report", "peers[0].rtt_microseconds is outside 1..2147483647.",
		},
		{
			"rtt above int32",
			handshakeBody(handshakeEntryRTT(testFixturePeerB1, 5, "198.51.100.7:51820", "2147483648")),
			"malformed_handshake_report", "peers[0].rtt_microseconds is outside 1..2147483647.",
		},
		{
			"shared subnet with host bits",
			handshakeBody(handshakeEntryShared(testFixturePeerB1, 5, "198.51.100.7:51820", `["10.20.0.1/16"]`)),
			"malformed_handshake_report", "peers[0].shared_subnets[0] is not a network prefix.",
		},
		{
			// The detail names both indexes of the entry it refuses.
			"shared subnet with host bits on a later entry",
			handshakeBody(valid, handshakeEntryShared(testFixturePeerB2, 9, "198.51.100.8:51820", `["10.21.0.0/16","10.20.0.1/16"]`)),
			"malformed_handshake_report", "peers[1].shared_subnets[1] is not a network prefix.",
		},
		{
			"shared subnet not a prefix",
			handshakeBody(handshakeEntryShared(testFixturePeerB1, 5, "198.51.100.7:51820", `["x"]`)),
			"malformed_handshake_report", "peers[0].shared_subnets[0] is not a network prefix.",
		},
		{
			"repeated shared subnet",
			handshakeBody(handshakeEntryShared(testFixturePeerB1, 5, "198.51.100.7:51820", `["10.20.0.0/16","10.20.0.0/16"]`)),
			"malformed_handshake_report", "peers[0].shared_subnets[1] repeats an earlier entry.",
		},
		{
			// Entries compare as parsed prefixes, not as strings.
			"repeated shared subnet in another spelling",
			handshakeBody(handshakeEntryShared(testFixturePeerB1, 5, "198.51.100.7:51820", `["fd00::/64","10.20.0.0/16","fd00:0::/64"]`)),
			"malformed_handshake_report", "peers[0].shared_subnets[2] repeats an earlier entry.",
		},
		{
			"more than 256 shared subnets",
			handshakeBody(handshakeEntryShared(testFixturePeerB1, 5, "198.51.100.7:51820", sharedSubnetList(257))),
			"malformed_handshake_report", "peers[0].shared_subnets carries 257 entries, at most 256 are accepted.",
		},
		{
			"repeated peer_node_id",
			handshakeBody(valid, handshakeEntry(testFixturePeerB1, 9, "198.51.100.8:51820")),
			"malformed_handshake_report", "",
		},
		{
			"repeated peer_node_id in another case",
			handshakeBody(valid, handshakeEntry(strings.ToUpper(testFixturePeerB1), 9, "198.51.100.8:51820")),
			"malformed_handshake_report", "",
		},
		{
			// Structure is judged over the whole report before the clock.
			"malformed beats clock skew",
			handshakeBodyAt(time.Now().Add(-time.Hour), handshakeEntry(testFixturePeerB1, -1, "198.51.100.7:51820")),
			"malformed_handshake_report", "",
		},
		{
			// The round-trip time's range is structural too.
			"rtt out of range beats clock skew",
			handshakeBodyAt(time.Now().Add(-time.Hour), handshakeEntryRTT(testFixturePeerB1, 5, "198.51.100.7:51820", "0")),
			"malformed_handshake_report", "peers[0].rtt_microseconds is outside 1..2147483647.",
		},
		{
			// So is the form of the shared subnets.
			"shared subnet not a prefix beats clock skew",
			handshakeBodyAt(time.Now().Add(-time.Hour), handshakeEntryShared(testFixturePeerB1, 5, "198.51.100.7:51820", `["x"]`)),
			"malformed_handshake_report", "peers[0].shared_subnets[0] is not a network prefix.",
		},
		{
			// A later entry's structure is judged before an earlier entry's endpoint.
			"malformed beats endpoint",
			handshakeBody(handshakeEntry(testFixturePeerB1, 5, "198.51.100.7:0"), handshakeEntry(testUnknownPeer, -1, "198.51.100.8:51820")),
			"malformed_handshake_report", "",
		},
		{"observed_at 61 s old", handshakeBodyAt(time.Now().Add(-61*time.Second), valid), "handshake_clock_skew", ""},
		// The table is built before the first subtest runs, and every moment
		// spent since brings a future observed_at closer to the window, so this
		// case keeps a margin a slow runner cannot use up.
		{"observed_at 2 min ahead", handshakeBodyAt(time.Now().Add(2*time.Minute), valid), "handshake_clock_skew", ""},
		{
			"clock skew beats endpoint",
			handshakeBodyAt(time.Now().Add(-61*time.Second), handshakeEntry(testFixturePeerB1, 5, "198.51.100.7:0")),
			"handshake_clock_skew", "",
		},
		{
			"port 0",
			handshakeBody(valid, handshakeEntry(testUnknownPeer, 5, "198.51.100.7:0")),
			"handshake_endpoint_unparseable",
			"peers[1].endpoint is not a host:port pair with a non-zero port, a specified address, and no zone.",
		},
		{
			"endpoint missing",
			handshakeBody(`{"peer_node_id":"` + testFixturePeerB1 + `","last_handshake_age_seconds":5}`),
			"handshake_endpoint_unparseable",
			"peers[0].endpoint is not a host:port pair with a non-zero port, a specified address, and no zone.",
		},
		{"endpoint without a port", handshakeBody(handshakeEntry(testFixturePeerB1, 5, "198.51.100.7")), "handshake_endpoint_unparseable", ""},
		{"endpoint a hostname", handshakeBody(handshakeEntry(testFixturePeerB1, 5, "node-b.example:51820")), "handshake_endpoint_unparseable", ""},
		{"IPv6 endpoint without brackets", handshakeBody(handshakeEntry(testFixturePeerB1, 5, "2001:db8::7:51820")), "handshake_endpoint_unparseable", ""},
		{"unspecified IPv4 address", handshakeBody(handshakeEntry(testFixturePeerB1, 5, "0.0.0.0:51820")), "handshake_endpoint_unparseable", ""},
		{"unspecified IPv6 address", handshakeBody(handshakeEntry(testFixturePeerB1, 5, "[::]:51820")), "handshake_endpoint_unparseable", ""},
		{"zoned IPv6 address", handshakeBody(handshakeEntry(testFixturePeerB1, 5, "[fe80::1%eth0]:51820")), "handshake_endpoint_unparseable", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doRequest(t, http.MethodPost, handshakesURL(ts.URL), tt.body)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				body, _ := io.ReadAll(resp.Body)
				t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, http.StatusBadRequest, body)
			}
			if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
				t.Errorf("content-type = %q, want application/problem+json", ct)
			}

			var problem map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			if problem["code"] != tt.wantCode {
				t.Errorf("code = %v, want %q (detail: %v)", problem["code"], tt.wantCode, problem["detail"])
			}
			if tt.wantDetail != "" && problem["detail"] != tt.wantDetail {
				t.Errorf("detail = %v, want %q", problem["detail"], tt.wantDetail)
			}

			// A refused report must not be counted as delivered.
			if a := getAssertions(t, ts.URL); a.HandshakeReportCount != 0 {
				t.Errorf("handshake_report_count = %d, want 0", a.HandshakeReportCount)
			}
		})
	}
}

// The contract's ceiling is inclusive: 4096 entries are a valid report.
func TestHandshakes_AcceptsTheEntryCeiling(t *testing.T) {
	_, ts := newTestServer(t)

	entries := make([]string, 4096)
	for i := range entries {
		entries[i] = handshakeEntry(fmt.Sprintf("%08x-0000-4000-8000-%012x", i+1, i+1), 5, "198.51.100.7:51820")
	}
	resp := doRequest(t, http.MethodPost, handshakesURL(ts.URL), handshakeBody(entries...))
	defer resp.Body.Close()

	receipt := decodeHandshakeReceipt(t, resp)
	if receipt.Recorded != 0 || receipt.Ignored != 4096 {
		t.Errorf("recorded = %d, ignored = %d, want 0 and 4096", receipt.Recorded, receipt.Ignored)
	}
}

// The contract refuses what WireGuard never uses for a peer and nothing else: a
// loopback or link-local endpoint without a zone is as reportable as a public
// one.
func TestHandshakes_AcceptsLoopbackAndLinkLocalEndpoints(t *testing.T) {
	_, ts := newTestServer(t)

	body := handshakeBody(
		handshakeEntry(testFixturePeerB1, 0, "127.0.0.1:1"),
		handshakeEntry(testFixturePeerB2, 2147483647, "[fe80::1]:51820"),
	)
	resp := doRequest(t, http.MethodPost, handshakesURL(ts.URL), body)
	defer resp.Body.Close()

	receipt := decodeHandshakeReceipt(t, resp)
	if receipt.Recorded != 2 {
		t.Errorf("recorded = %d, want 2", receipt.Recorded)
	}
}

// The 1 MiB cap is inclusive and exact. captureBody keeps exactly 1 MiB too, so
// without the handler's own check a longer body would arrive truncated and draw
// a 400 instead of the contract's 413.
func TestHandshakes_BodyCap(t *testing.T) {
	const capBytes = 1 << 20
	padded := func(n int) string {
		body := handshakeBody()
		return body + strings.Repeat(" ", n-len(body))
	}

	t.Run("exactly 1 MiB is accepted", func(t *testing.T) {
		_, ts := newTestServer(t)
		resp := doRequest(t, http.MethodPost, handshakesURL(ts.URL), padded(capBytes))
		defer resp.Body.Close()
		decodeHandshakeReceipt(t, resp)
	})

	t.Run("one byte more is refused", func(t *testing.T) {
		_, ts := newTestServer(t)
		resp := doRequest(t, http.MethodPost, handshakesURL(ts.URL), padded(capBytes+1))
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusRequestEntityTooLarge)
		}

		var problem map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
			t.Fatalf("decode problem: %v", err)
		}
		if problem["code"] != "handshake_report_too_large" {
			t.Errorf("code = %v, want %q", problem["code"], "handshake_report_too_large")
		}
		if a := getAssertions(t, ts.URL); a.HandshakeReportCount != 0 {
			t.Errorf("handshake_report_count = %d, want 0", a.HandshakeReportCount)
		}
	})
}

func TestHandshakes_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(handshakesURL(ts.URL))
	if err != nil {
		t.Fatalf("GET handshakes: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

// The route sits behind the bearer-envelope gate like every node route: a
// report without the envelope, or with any other credential, is a 401 that
// reaches neither the handler nor its counter.
func TestHandshakes_RequiresBearerEnvelope(t *testing.T) {
	tests := []struct {
		name   string
		header string
	}{
		{"no header", ""},
		{"wrong credential", "Bearer wrong-token-value"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := mockapi.New()
			ts := httptest.NewServer(srv.Handler())
			t.Cleanup(ts.Close)

			req, err := http.NewRequest(http.MethodPost, handshakesURL(ts.URL), strings.NewReader(handshakeBody()))
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Header.Set("Content-Type", "application/json")
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("POST handshakes: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
			}

			a := srv.Assertions()
			if a.UnauthorizedCount != 1 {
				t.Errorf("unauthorized_count = %d, want 1", a.UnauthorizedCount)
			}
			if a.HandshakeReportCount != 0 {
				t.Errorf("handshake_report_count = %d, want 0", a.HandshakeReportCount)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Policy status report endpoint (issue #177)
// ---------------------------------------------------------------------------

// policyStatusPath is PUT /v1/nodes/{mockNode}/policy-status.
const policyStatusPath = "/v1/nodes/" + testMockNodeID + "/policy-status"

// The one revision pair of the fixture's policy block: a policy id no other
// fixture uses and the block's own revision id.
const (
	testFixturePolicyID   = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1"
	testFixtureRevisionID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1"
)

// staleFingerprint is a well-formed fingerprint the fixture never serves.
var staleFingerprint = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))

// fixturePolicyReport returns the report of an enforcing node that applied the
// policy block a fresh mock serves: it echoes the block's fingerprint and
// revisions and carries drop counters.
func fixturePolicyReport() api.PolicyStatusRequest {
	served := mockapi.New().GetState().Policy
	return api.PolicyStatusRequest{
		Enforcement: api.PolicyEnforcementEnforcing,
		Applied:     &api.PolicyStatusApplied{Fingerprint: served.Fingerprint, Revisions: served.Revisions},
		Drops:       &api.PolicyStatusDrops{Packets: 5, Bytes: 500},
	}
}

// policyStatusBody renders a report in plexd's own wire types, so the tests
// also prove that the mock accepts what the agent's encoder produces.
func policyStatusBody(t *testing.T, req api.PolicyStatusRequest) string {
	t.Helper()
	data, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal policy status report: %v", err)
	}
	return string(data)
}

// revisionPair renders one {policy_id, revision_id} pair.
func revisionPair(policyID, revisionID string) string {
	return fmt.Sprintf(`{"policy_id":%q,"revision_id":%q}`, policyID, revisionID)
}

// ascendingRevisionPairs renders n pairs, strictly ascending by policy_id.
func ascendingRevisionPairs(n int) string {
	pairs := make([]string, n)
	for i := range pairs {
		pairs[i] = revisionPair(fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-%012x", i+1), testFixtureRevisionID)
	}
	return "[" + strings.Join(pairs, ",") + "]"
}

// decodePolicyStatusReceipt strict-decodes a 200 policy status answer.
func decodePolicyStatusReceipt(t *testing.T, resp *http.Response) api.PolicyStatusResponse {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, http.StatusOK, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/json")
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want %q", cc, "no-store")
	}
	var receipt api.PolicyStatusResponse
	dec := json.NewDecoder(resp.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&receipt); err != nil {
		t.Fatalf("decode receipt: %v", err)
	}
	return receipt
}

// TestPolicyStatus_DerivesStatus walks the contract's status table, first match
// wins, against the policy block the fixture serves and against a fixture that
// serves policy: null. Every report is valid, so each one is answered 200 with
// the derived status and a fresh accepted_at, and counted.
func TestPolicyStatus_DerivesStatus(t *testing.T) {
	fixture := fixturePolicyReport()
	applied := fixture.Applied
	staleApplied := &api.PolicyStatusApplied{
		Fingerprint: staleFingerprint,
		Revisions:   []api.PolicyRevisionRef{{PolicyID: testFixturePolicyID, RevisionID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c0"}},
	}
	nullApplied := &api.PolicyStatusApplied{Revisions: []api.PolicyRevisionRef{}}
	rejectedServed := &api.PolicyStatusRejected{
		Fingerprint: applied.Fingerprint,
		Revisions:   applied.Revisions,
		Reason:      `policy: unsupported action "deny"`,
	}
	rejectedStale := &api.PolicyStatusRejected{
		Fingerprint: staleFingerprint,
		Revisions:   staleApplied.Revisions,
		Reason:      "apply failed",
	}
	enforcing := api.PolicyEnforcementEnforcing

	tests := []struct {
		name       string
		nullPolicy bool // the fixture serves policy: null
		req        api.PolicyStatusRequest
		want       string
	}{
		{"applied echoes the served block", false, fixture, "applied"},
		{"enforcement disabled", false, api.PolicyStatusRequest{Enforcement: api.PolicyEnforcementDisabled, Applied: applied}, "not_enforced"},
		{"enforcement unavailable", false, api.PolicyStatusRequest{Enforcement: api.PolicyEnforcementUnavailable}, "not_enforced"},
		{"enforcement disabled beats a served rejection", false, api.PolicyStatusRequest{Enforcement: api.PolicyEnforcementDisabled, Rejected: rejectedServed}, "not_enforced"},
		{"rejected names the served fingerprint", false, api.PolicyStatusRequest{Enforcement: enforcing, Applied: staleApplied, Rejected: rejectedServed}, "rejected"},
		{"rejected beats applied", false, api.PolicyStatusRequest{Enforcement: enforcing, Applied: applied, Rejected: rejectedServed}, "rejected"},
		{"rejected names another fingerprint", false, api.PolicyStatusRequest{Enforcement: enforcing, Applied: applied, Rejected: rejectedStale}, "applied"},
		{"stale applied fingerprint", false, api.PolicyStatusRequest{Enforcement: enforcing, Applied: staleApplied}, "pending"},
		{"nothing applied yet", false, api.PolicyStatusRequest{Enforcement: enforcing}, "pending"},
		{"applied without fingerprint while a block is served", false, api.PolicyStatusRequest{Enforcement: enforcing, Applied: nullApplied}, "pending"},
		{"applied without fingerprint while policy is null", true, api.PolicyStatusRequest{Enforcement: enforcing, Applied: nullApplied}, "applied"},
		{"applied fingerprint while policy is null", true, api.PolicyStatusRequest{Enforcement: enforcing, Applied: applied}, "pending"},
		{"rejected while policy is null", true, api.PolicyStatusRequest{Enforcement: enforcing, Rejected: rejectedServed}, "pending"},
		{"rejected beside the applied null pull", true, api.PolicyStatusRequest{Enforcement: enforcing, Applied: nullApplied, Rejected: rejectedServed}, "applied"},
		{"enforcement disabled while policy is null", true, api.PolicyStatusRequest{Enforcement: api.PolicyEnforcementDisabled}, "not_enforced"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, ts := newTestServer(t)
			if tt.nullPolicy {
				state := srv.GetState()
				state.Policy = nil
				srv.SetState(state)
			}

			before := time.Now().UTC()
			resp := doRequest(t, http.MethodPut, ts.URL+policyStatusPath, policyStatusBody(t, tt.req))
			defer resp.Body.Close()
			receipt := decodePolicyStatusReceipt(t, resp)
			after := time.Now().UTC()

			if receipt.Status != tt.want {
				t.Errorf("status = %q, want %q", receipt.Status, tt.want)
			}
			if receipt.AcceptedAt.Before(before) || receipt.AcceptedAt.After(after) {
				t.Errorf("accepted_at = %v, want between %v and %v", receipt.AcceptedAt, before, after)
			}
			if a := getAssertions(t, ts.URL); a.PolicyStatusCount != 1 {
				t.Errorf("policy_status_count = %d, want 1", a.PolicyStatusCount)
			}
		})
	}
}

// The status follows the block the fixture serves at the moment of the report:
// the same report reads applied, then pending once the served block changes.
func TestPolicyStatus_FollowsTheServedBlock(t *testing.T) {
	srv, ts := newTestServer(t)
	body := policyStatusBody(t, fixturePolicyReport())

	resp := doRequest(t, http.MethodPut, ts.URL+policyStatusPath, body)
	if got := decodePolicyStatusReceipt(t, resp).Status; got != "applied" {
		t.Errorf("before the change: status = %q, want %q", got, "applied")
	}
	resp.Body.Close()

	state := srv.GetState()
	state.Policy = &api.PolicySnapshot{
		RevisionID:  "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c2",
		Fingerprint: staleFingerprint,
		Rules:       []api.PolicyRule{},
		Revisions:   []api.PolicyRevisionRef{{PolicyID: testFixturePolicyID, RevisionID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c2"}},
	}
	srv.SetState(state)

	resp = doRequest(t, http.MethodPut, ts.URL+policyStatusPath, body)
	if got := decodePolicyStatusReceipt(t, resp).Status; got != "pending" {
		t.Errorf("after the change: status = %q, want %q", got, "pending")
	}
	resp.Body.Close()

	if a := getAssertions(t, ts.URL); a.PolicyStatusCount != 2 {
		t.Errorf("policy_status_count = %d, want 2", a.PolicyStatusCount)
	}
}

// Values at the edges of the contract's rules are accepted: two lists of 4096
// revisions, a reason of 1024 bytes, counters of zero, upper-case UUIDs, and
// optional members sent as null, which read as absent.
func TestPolicyStatus_AcceptsTheContractBounds(t *testing.T) {
	fp := fixturePolicyReport().Applied.Fingerprint
	fixturePairs := "[" + revisionPair(testFixturePolicyID, testFixtureRevisionID) + "]"
	rejected := func(reason string) string {
		return fmt.Sprintf(`{"enforcement":"enforcing","rejected":{"fingerprint":%q,"revisions":%s,"reason":%s}}`, fp, fixturePairs, reason)
	}

	tests := []struct {
		name string
		body string
		want string
	}{
		{
			"4096 revisions in each list",
			fmt.Sprintf(`{"enforcement":"enforcing","applied":{"fingerprint":%q,"revisions":%s},"rejected":{"fingerprint":%q,"revisions":%s,"reason":"apply failed"}}`,
				staleFingerprint, ascendingRevisionPairs(4096), fp, ascendingRevisionPairs(4096)),
			"rejected",
		},
		{"reason of 1024 ASCII bytes", rejected(`"` + strings.Repeat("a", 1024) + `"`), "rejected"},
		{"reason of 512 two-byte runes", rejected(`"` + strings.Repeat("ä", 512) + `"`), "rejected"},
		// encoding/json turns invalid UTF-8 into U+FFFD while it decodes, on the
		// control plane as here, so such a reason arrives valid.
		{"reason with an invalid UTF-8 byte", rejected("\"apply \xff failed\""), "rejected"},
		{"counters of zero", `{"enforcement":"enforcing","drops":{"packets":0,"bytes":0}}`, "pending"},
		{"counters at the int64 ceiling", `{"enforcement":"enforcing","drops":{"packets":9223372036854775807,"bytes":9223372036854775807}}`, "pending"},
		{
			"upper-case UUIDs",
			fmt.Sprintf(`{"enforcement":"enforcing","applied":{"fingerprint":%q,"revisions":[%s]}}`, fp, revisionPair(strings.ToUpper(testFixturePolicyID), strings.ToUpper(testFixtureRevisionID))),
			"applied",
		},
		{"optional members sent as null", `{"enforcement":"enforcing","applied":null,"rejected":null,"drops":null}`, "pending"},
		{"applied fingerprint sent as null", `{"enforcement":"enforcing","applied":{"fingerprint":null,"revisions":[]}}`, "pending"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := doRequest(t, http.MethodPut, ts.URL+policyStatusPath, tt.body)
			defer resp.Body.Close()
			if got := decodePolicyStatusReceipt(t, resp).Status; got != tt.want {
				t.Errorf("status = %q, want %q", got, tt.want)
			}
			if a := getAssertions(t, ts.URL); a.PolicyStatusCount != 1 {
				t.Errorf("policy_status_count = %d, want 1", a.PolicyStatusCount)
			}
		})
	}
}

// TestPolicyStatus_DenialTaxonomy walks the contract's two 400 codes: what the
// JSON decoder refuses answers malformed_policy_status, and a decoded value
// that breaks a rule answers invalid_policy_status with a detail naming the
// member. A refused report is never counted.
func TestPolicyStatus_DenialTaxonomy(t *testing.T) {
	fp := fixturePolicyReport().Applied.Fingerprint
	fixturePair := revisionPair(testFixturePolicyID, testFixtureRevisionID)
	applied := func(revisions string) string {
		return fmt.Sprintf(`{"enforcement":"enforcing","applied":{"fingerprint":%q,"revisions":%s}}`, fp, revisions)
	}
	appliedFingerprint := func(fingerprint string) string {
		return fmt.Sprintf(`{"enforcement":"enforcing","applied":{"fingerprint":%q,"revisions":[%s]}}`, fingerprint, fixturePair)
	}
	rejected := func(members ...string) string {
		return `{"enforcement":"enforcing","rejected":{` + strings.Join(members, ",") + `}}`
	}
	rejectedFP := fmt.Sprintf(`"fingerprint":%q`, fp)
	rejectedRevs := `"revisions":[` + fixturePair + `]`
	reason := func(r string) string { return `"reason":` + r }
	drops := func(members string) string {
		return `{"enforcement":"enforcing","drops":{` + members + `}}`
	}
	valid := applied("[" + fixturePair + "]")
	fp31 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 31))
	const (
		pidB1 = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1"
		pidB2 = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2"
	)
	const fingerprintDetail = " is not 32 bytes in standard base64 with padding."
	const orderDetail = " is not above the one before it; revisions must be strictly ascending by policy_id."

	tests := []struct {
		name       string
		body       string
		wantCode   string
		wantDetail string // checked only when non-empty
	}{
		{"empty body", "", "malformed_policy_status", ""},
		{"not json", "not-json", "malformed_policy_status", ""},
		{"null body", "null", "malformed_policy_status", ""},
		{"an array", `[{"enforcement":"enforcing"}]`, "malformed_policy_status", ""},
		{"a string", `"enforcing"`, "malformed_policy_status", ""},
		{"unknown member", `{"enforcement":"enforcing","revision_id":"x"}`, "malformed_policy_status", ""},
		{"unknown member in applied", `{"enforcement":"enforcing","applied":{"revisions":[],"rules":[]}}`, "malformed_policy_status", ""},
		{"unknown member in a pair", applied(`[{"policy_id":"` + testFixturePolicyID + `","revision_id":"` + testFixtureRevisionID + `","name":"x"}]`), "malformed_policy_status", ""},
		{"enforcement of the wrong type", `{"enforcement":true}`, "malformed_policy_status", ""},
		{"revisions of the wrong type", `{"enforcement":"enforcing","applied":{"revisions":{}}}`, "malformed_policy_status", ""},
		{"policy_id not a UUID", applied("[" + revisionPair("pol-e2e-001", testFixtureRevisionID) + "]"), "malformed_policy_status", ""},
		{"revision_id a number", applied(`[{"policy_id":"` + testFixturePolicyID + `","revision_id":7}]`), "malformed_policy_status", ""},
		{"counter above the int64 range", drops(`"packets":9223372036854775808,"bytes":0`), "malformed_policy_status", ""},
		{"fractional counter", drops(`"packets":1.5,"bytes":0`), "malformed_policy_status", ""},
		{"trailing data", valid + "x", "malformed_policy_status", ""},
		{"a second report", valid + valid, "malformed_policy_status", ""},

		{"enforcement missing", `{}`, "invalid_policy_status", "enforcement is required."},
		{"enforcement null", `{"enforcement":null}`, "invalid_policy_status", "enforcement is required."},
		{"enforcement outside the enum", `{"enforcement":"enabled"}`, "invalid_policy_status", "enforcement is not one of enforcing, disabled and unavailable."},
		{"applied.revisions missing", fmt.Sprintf(`{"enforcement":"enforcing","applied":{"fingerprint":%q}}`, fp), "invalid_policy_status", "applied.revisions is required and must be an array, not null."},
		{"applied.revisions null", applied("null"), "invalid_policy_status", "applied.revisions is required and must be an array, not null."},
		{"applied fingerprint of 31 bytes", appliedFingerprint(fp31), "invalid_policy_status", "applied.fingerprint" + fingerprintDetail},
		{"applied fingerprint without padding", appliedFingerprint(strings.TrimRight(fp, "=")), "invalid_policy_status", "applied.fingerprint" + fingerprintDetail},
		{"applied fingerprint in hex", appliedFingerprint(validHexChecksum), "invalid_policy_status", "applied.fingerprint" + fingerprintDetail},
		{"rejected.fingerprint missing", rejected(rejectedRevs, reason(`"apply failed"`)), "invalid_policy_status", "rejected.fingerprint is required."},
		{"rejected fingerprint of 31 bytes", rejected(fmt.Sprintf(`"fingerprint":%q`, fp31), rejectedRevs, reason(`"apply failed"`)), "invalid_policy_status", "rejected.fingerprint" + fingerprintDetail},
		{"rejected.revisions missing", rejected(rejectedFP, reason(`"apply failed"`)), "invalid_policy_status", "rejected.revisions is required and must be an array, not null."},
		{"rejected.reason missing", rejected(rejectedFP, rejectedRevs), "invalid_policy_status", "rejected.reason is required."},
		{"rejected.reason null", rejected(rejectedFP, rejectedRevs, reason("null")), "invalid_policy_status", "rejected.reason is required."},
		{"empty reason", rejected(rejectedFP, rejectedRevs, reason(`""`)), "invalid_policy_status", "rejected.reason is empty."},
		{"reason of 1025 bytes", rejected(rejectedFP, rejectedRevs, reason(`"`+strings.Repeat("a", 1025)+`"`)), "invalid_policy_status", "rejected.reason is 1025 bytes, at most 1024 are accepted."},
		{"reason with a newline", rejected(rejectedFP, rejectedRevs, reason(`"line one\nline two"`)), "invalid_policy_status", "rejected.reason carries the control character U+000A."},
		{"reason with a NUL", rejected(rejectedFP, rejectedRevs, reason(`"apply\u0000failed"`)), "invalid_policy_status", "rejected.reason carries the control character U+0000."},
		{"reason with U+007F", rejected(rejectedFP, rejectedRevs, reason(`"apply\u007ffailed"`)), "invalid_policy_status", "rejected.reason carries the control character U+007F."},
		{"drops.packets missing", drops(`"bytes":0`), "invalid_policy_status", "drops.packets is required."},
		{"drops.bytes null", drops(`"packets":0,"bytes":null`), "invalid_policy_status", "drops.bytes is required."},
		{"negative packets", drops(`"packets":-1,"bytes":0`), "invalid_policy_status", "drops.packets is negative."},
		{"negative bytes", drops(`"packets":0,"bytes":-40`), "invalid_policy_status", "drops.bytes is negative."},
		{"policy_id missing", applied(`[{"revision_id":"` + testFixtureRevisionID + `"}]`), "invalid_policy_status", "applied.revisions[0].policy_id is required."},
		{"revision_id null", applied(`[{"policy_id":"` + testFixturePolicyID + `","revision_id":null}]`), "invalid_policy_status", "applied.revisions[0].revision_id is required."},
		{"zero policy_id", applied("[" + revisionPair("00000000-0000-0000-0000-000000000000", testFixtureRevisionID) + "]"), "invalid_policy_status", "applied.revisions[0].policy_id is the zero UUID."},
		{"zero revision_id", rejected(rejectedFP, `"revisions":[`+revisionPair(testFixturePolicyID, "00000000-0000-0000-0000-000000000000")+`]`, reason(`"apply failed"`)), "invalid_policy_status", "rejected.revisions[0].revision_id is the zero UUID."},
		{"revisions out of order", applied("[" + revisionPair(pidB2, testFixtureRevisionID) + "," + revisionPair(pidB1, testFixtureRevisionID) + "]"), "invalid_policy_status", "applied.revisions[1].policy_id" + orderDetail},
		{"policy_id repeats", applied("[" + revisionPair(pidB1, testFixtureRevisionID) + "," + revisionPair(pidB1, "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c2") + "]"), "invalid_policy_status", "applied.revisions[1].policy_id" + orderDetail},
		// UUIDs compare by value, as the control plane's decoded ones do, so
		// the same id in another case repeats it.
		{"policy_id repeats in another case", applied("[" + revisionPair(strings.ToUpper(pidB1), testFixtureRevisionID) + "," + revisionPair(pidB1, testFixtureRevisionID) + "]"), "invalid_policy_status", "applied.revisions[1].policy_id" + orderDetail},
		{"rejected revisions out of order", rejected(rejectedFP, `"revisions":[`+revisionPair(pidB2, testFixtureRevisionID)+","+revisionPair(pidB1, testFixtureRevisionID)+`]`, reason(`"apply failed"`)), "invalid_policy_status", "rejected.revisions[1].policy_id" + orderDetail},
		{"4097 revisions", applied(ascendingRevisionPairs(4097)), "invalid_policy_status", "applied.revisions carries 4097 revisions, at most 4096 are accepted."},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doRequest(t, http.MethodPut, ts.URL+policyStatusPath, tt.body)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				body, _ := io.ReadAll(resp.Body)
				t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, http.StatusBadRequest, body)
			}
			if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
				t.Errorf("Content-Type = %q, want %q", ct, "application/problem+json")
			}
			if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
				t.Errorf("Cache-Control = %q, want %q", cc, "no-store")
			}

			var problem map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			for _, member := range []string{"type", "title", "status", "detail", "instance"} {
				if _, ok := problem[member]; !ok {
					t.Errorf("problem missing required member %q", member)
				}
			}
			if problem["code"] != tt.wantCode {
				t.Errorf("code = %v, want %q (detail: %v)", problem["code"], tt.wantCode, problem["detail"])
			}
			if tt.wantDetail != "" && problem["detail"] != tt.wantDetail {
				t.Errorf("detail = %v, want %q", problem["detail"], tt.wantDetail)
			}
			if problem["instance"] != policyStatusPath {
				t.Errorf("instance = %v, want %q", problem["instance"], policyStatusPath)
			}

			// A refused report must not be counted as accepted.
			if a := getAssertions(t, ts.URL); a.PolicyStatusCount != 0 {
				t.Errorf("policy_status_count = %d, want 0", a.PolicyStatusCount)
			}
		})
	}
}

// The 1 MiB cap is inclusive and exact. captureBody keeps exactly 1 MiB too, so
// without the handler's drain a longer body would arrive truncated and draw a
// 400 instead of the contract's 413. The cap is judged before the decode.
func TestPolicyStatus_BodyCap(t *testing.T) {
	const capBytes = 1 << 20
	padded := func(n int) string {
		body := policyStatusBody(t, fixturePolicyReport())
		return body + strings.Repeat(" ", n-len(body))
	}

	t.Run("exactly 1 MiB is accepted", func(t *testing.T) {
		_, ts := newTestServer(t)
		resp := doRequest(t, http.MethodPut, ts.URL+policyStatusPath, padded(capBytes))
		defer resp.Body.Close()
		if got := decodePolicyStatusReceipt(t, resp).Status; got != "applied" {
			t.Errorf("status = %q, want %q", got, "applied")
		}
	})

	for _, tt := range []struct {
		name string
		body string
	}{
		{"one byte more is refused", padded(capBytes + 1)},
		{"the cap is judged before the decode", strings.Repeat("x", capBytes+1)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := doRequest(t, http.MethodPut, ts.URL+policyStatusPath, tt.body)
			defer resp.Body.Close()
			assertProblem(t, resp, http.StatusRequestEntityTooLarge, "policy_status_body_too_large")
			if a := getAssertions(t, ts.URL); a.PolicyStatusCount != 0 {
				t.Errorf("policy_status_count = %d, want 0", a.PolicyStatusCount)
			}
		})
	}
}

// The body is captured under policy-status, which is what the Docker e2e run
// reads back to check the agent's report. Before any report there is nothing
// to read.
func TestPolicyStatus_CapturesRequestBody(t *testing.T) {
	_, ts := newTestServer(t)

	none, err := http.Get(ts.URL + "/test/last-request/policy-status")
	if err != nil {
		t.Fatalf("GET last-request/policy-status: %v", err)
	}
	none.Body.Close()
	if none.StatusCode != http.StatusNotFound {
		t.Errorf("before any report: status = %d, want %d", none.StatusCode, http.StatusNotFound)
	}

	body := policyStatusBody(t, fixturePolicyReport())
	resp := doRequest(t, http.MethodPut, ts.URL+policyStatusPath, body)
	decodePolicyStatusReceipt(t, resp)
	resp.Body.Close()

	if got := string(getCapturedBody(t, ts.URL, "policy-status")); got != body {
		t.Errorf("captured body = %s, want %s", got, body)
	}
}

func TestPolicyStatus_WrongMethod_Returns405(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doRequest(t, method, ts.URL+policyStatusPath, "")
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
			}
		})
	}
}

// The route sits behind the bearer-envelope gate like every node route: a
// report without the envelope, or with any other credential, is a 401 that
// reaches neither the handler nor its counter.
func TestPolicyStatus_RequiresBearerEnvelope(t *testing.T) {
	tests := []struct {
		name   string
		header string
	}{
		{"no header", ""},
		{"wrong credential", "Bearer wrong-token-value"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := mockapi.New()
			ts := httptest.NewServer(srv.Handler())
			t.Cleanup(ts.Close)

			req, err := http.NewRequest(http.MethodPut, ts.URL+policyStatusPath, strings.NewReader(policyStatusBody(t, fixturePolicyReport())))
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Header.Set("Content-Type", "application/json")
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("PUT policy-status: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
			}

			a := srv.Assertions()
			if a.UnauthorizedCount != 1 {
				t.Errorf("unauthorized_count = %d, want 1", a.UnauthorizedCount)
			}
			if a.PolicyStatusCount != 0 {
				t.Errorf("policy_status_count = %d, want 0", a.PolicyStatusCount)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Ingress status report endpoint (issue #191)
// ---------------------------------------------------------------------------

// ingressStatusPath is PUT /v1/nodes/{mockNode}/ingress-status.
const ingressStatusPath = "/v1/nodes/" + testMockNodeID + "/ingress-status"

// ingressStatusBody renders a report in plexd's own wire type, so the tests
// also prove that the mock accepts what the agent's encoder produces.
func ingressStatusBody(t *testing.T, state string) string {
	t.Helper()
	data, err := json.Marshal(api.IngressStatusRequest{State: state})
	if err != nil {
		t.Fatalf("marshal ingress status report: %v", err)
	}
	return string(data)
}

// decodeIngressStatusReceipt strict-decodes a 200 ingress status answer.
func decodeIngressStatusReceipt(t *testing.T, resp *http.Response) api.IngressStatusResponse {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, http.StatusOK, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/json")
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want %q", cc, "no-store")
	}
	var receipt api.IngressStatusResponse
	dec := json.NewDecoder(resp.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&receipt); err != nil {
		t.Fatalf("decode receipt: %v", err)
	}
	return receipt
}

// ingressStatusRuleID returns a canonical rule id for the n-th entry.
func ingressStatusRuleID(n int) string {
	return fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-%012x", n+1)
}

// ingressStatusRulesBody renders a report with rule entries in plexd's own
// wire type.
func ingressStatusRulesBody(t *testing.T, state string, rules []api.IngressStatusRule) string {
	t.Helper()
	data, err := json.Marshal(api.IngressStatusRequest{State: state, Rules: rules})
	if err != nil {
		t.Fatalf("marshal ingress status report: %v", err)
	}
	return string(data)
}

// putIngressStatusProblem sends body and requires a 400 with code and detail,
// and that the refusal was not counted.
func putIngressStatusProblem(t *testing.T, body, code, detail string) {
	t.Helper()
	_, ts := newTestServer(t)
	resp := doRequest(t, http.MethodPut, ts.URL+ingressStatusPath, body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		got, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, http.StatusBadRequest, got)
	}
	var problem map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if problem["code"] != code || problem["detail"] != detail {
		t.Errorf("problem = %v %q, want %s %q", problem["code"], problem["detail"], code, detail)
	}
	if a := getAssertions(t, ts.URL); a.IngressStatusCount != 0 {
		t.Errorf("ingress_status_count = %d after a refusal, want 0", a.IngressStatusCount)
	}
}

// TestIngressStatus_AcceptsNoRules reads an absent rules, a null and an empty
// array alike: a report without entries.
func TestIngressStatus_AcceptsNoRules(t *testing.T) {
	_, ts := newTestServer(t)
	for _, body := range []string{`{"state":"enabled"}`, `{"state":"enabled","rules":null}`, `{"state":"enabled","rules":[]}`} {
		resp := doRequest(t, http.MethodPut, ts.URL+ingressStatusPath, body)
		decodeIngressStatusReceipt(t, resp)
		resp.Body.Close()
	}
	if a := getAssertions(t, ts.URL); a.IngressStatusCount != 3 {
		t.Errorf("ingress_status_count = %d, want 3", a.IngressStatusCount)
	}
}

// ingressStatusContractExample is the four-entry example of the agent
// contract (plexsphere/plexsphere@8c76f19 docs/reference/api/plexd-agent-contract.md,
// "Ingress status") whole: its first entry enforces client certificates and
// carries two refusal entries.
const ingressStatusContractExample = `{
  "state": "enabled",
  "rules": [
    { "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1", "listener": "listening",
      "certificate": "ready", "dial": "succeeded", "dial_age_seconds": 2,
      "targets": [
        { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", "port": 8443, "dial": "succeeded", "dial_age_seconds": 2 },
        { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", "port": 8443, "dial": "failed", "dial_reason": "timeout", "dial_age_seconds": 14 }
      ],
      "client_auth_enforced": true,
      "client_refusals": [
        { "reason": "no_certificate", "age_seconds": 40 },
        { "reason": "unknown_authority", "age_seconds": 310 }
      ] },
    { "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f5", "listener": "listening",
      "certificate": "not_required", "dial": "failed", "dial_reason": "policy_denied", "dial_age_seconds": 3,
      "targets": [
        { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", "port": 53, "dial": "failed", "dial_reason": "policy_denied", "dial_age_seconds": 3 }
      ] },
    { "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f3", "listener": "listening",
      "certificate": "not_ready", "certificate_reason": "certificate_secret_not_listed", "dial": "none",
      "targets": [
        { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", "port": 1883, "dial": "none" }
      ] },
    { "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f4", "listener": "not_listening", "listener_reason": "listen_failed" }
  ]
}`

// TestIngressStatus_AcceptsTheContractExample sends the contract's example
// whole, and then reports whose targets are null and [], on a listening and
// on a not_listening entry: both carry no target entries, so neither breaks
// the rule that target entries stand only beside a listening entry. A
// client_auth_enforced of false or null says the bridge does not enforce,
// which stands beside not_listening, and a client_refusals of null or []
// carries no refusal entries, which stands beside any entry: one that
// enforces, one that listens without enforcing and one that does not listen.
func TestIngressStatus_AcceptsTheContractExample(t *testing.T) {
	const (
		listening    = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1","listener":"listening","certificate":"ready","dial":"none","targets":`
		notListening = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f4","listener":"not_listening","listener_reason":"listen_failed","targets":`
		// The entries the client_auth bodies build on, up to the members
		// each body adds.
		enforcing    = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1","listener":"listening","certificate":"ready","dial":"none","client_auth_enforced":true`
		notEnforcing = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2","listener":"listening","certificate":"ready","dial":"none"`
		notListen    = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f4","listener":"not_listening","listener_reason":"listen_failed"`
	)
	refusals := func(value string) string {
		return `{"state":"enabled","rules":[` + enforcing + `,"client_refusals":` + value + `},` +
			notEnforcing + `,"client_refusals":` + value + `},` + notListen + `,"client_refusals":` + value + `}]}`
	}
	bodies := []struct {
		name, body string
	}{
		{"the contract's example", ingressStatusContractExample},
		{"targets null", `{"state":"enabled","rules":[` + listening + `null},` + notListening + `null}]}`},
		{"targets []", `{"state":"enabled","rules":[` + listening + `[]},` + notListening + `[]}]}`},
		{"client_auth_enforced false beside not_listening", `{"state":"enabled","rules":[` + enforcing + `},` + notListen + `,"client_auth_enforced":false}]}`},
		{"client_auth_enforced null beside not_listening", `{"state":"enabled","rules":[` + enforcing + `},` + notListen + `,"client_auth_enforced":null}]}`},
		{"client_auth_enforced false beside listening", `{"state":"enabled","rules":[` + notEnforcing + `,"client_auth_enforced":false}]}`},
		{"client_refusals null", refusals(`null`)},
		{"client_refusals []", refusals(`[]`)},
		{
			"the range bounds of age_seconds",
			`{"state":"enabled","rules":[` + enforcing + `,"client_refusals":[{"reason":"no_certificate","age_seconds":0},{"reason":"unknown_authority","age_seconds":2147483647}]}]}`,
		},
		{"plexd's encoder", ingressStatusRulesBody(t, api.IngressStateEnabled, []api.IngressStatusRule{
			{
				ID: ingressStatusRuleID(0), Listener: api.IngressListenerListening,
				Certificate: api.IngressCertificateReady, Dial: api.IngressDialNone,
				ClientAuthEnforced: true,
				ClientRefusals: []api.IngressStatusClientRefusal{
					{Reason: "no_certificate", AgeSeconds: 0},
					{Reason: "certificate_expired", AgeSeconds: 12},
				},
			},
			{ID: ingressStatusRuleID(1), Listener: api.IngressListenerNotListening, ListenerReason: "listen_failed"},
		})},
	}
	for _, tt := range bodies {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := doRequest(t, http.MethodPut, ts.URL+ingressStatusPath, tt.body)
			defer resp.Body.Close()
			decodeIngressStatusReceipt(t, resp)
			if got := string(getCapturedBody(t, ts.URL, "ingress-status")); got != tt.body {
				t.Errorf("captured body = %s, want the report as sent", got)
			}
			if a := getAssertions(t, ts.URL); a.IngressStatusCount != 1 {
				t.Errorf("ingress_status_count = %d, want 1", a.IngressStatusCount)
			}
		})
	}
}

func TestIngressStatus_MoreRulesThanAReportCarries(t *testing.T) {
	entries := make([]api.IngressStatusRule, api.MaxIngressStatusRules+1)
	for i := range entries {
		entries[i] = api.IngressStatusRule{ID: ingressStatusRuleID(i), Listener: api.IngressListenerNotListening, ListenerReason: "listen_failed"}
	}
	putIngressStatusProblem(t, ingressStatusRulesBody(t, api.IngressStateEnabled, entries),
		"malformed_ingress_status", "rules carries more than 1024 entries")
}

// TestIngressStatus_MalformedRuleEntries refuses an entry whose member breaks
// its own rule with malformed_ingress_status and a detail that names the
// entry and the member.
func TestIngressStatus_MalformedRuleEntries(t *testing.T) {
	const id = `"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1"`
	tests := []struct {
		name, entry, detail string
	}{
		{"no id", `{"listener":"not_listening","listener_reason":"listen_failed"}`, "rules[0].id is not a rule id"},
		{"id x", `{"id":"x","listener":"not_listening","listener_reason":"listen_failed"}`, "rules[0].id is not a rule id"},
		{"the zero UUID", `{"id":"00000000-0000-0000-0000-000000000000","listener":"not_listening","listener_reason":"listen_failed"}`, "rules[0].id is not a rule id"},
		{"no listener", `{` + id + `}`, "rules[0].listener is not one of listening and not_listening"},
		{"listener up", `{` + id + `,"listener":"up"}`, "rules[0].listener is not one of listening and not_listening"},
		{"a reason with a space", `{` + id + `,"listener":"listening","certificate":"not_required","dial":"failed","dial_reason":"Policy Denied","dial_age_seconds":1}`, "rules[0].dial_reason is not a reason token"},
		{"a negative dial age", `{` + id + `,"listener":"listening","certificate":"not_required","dial":"failed","dial_reason":"refused","dial_age_seconds":-1}`, "rules[0].dial_age_seconds is outside 0..2147483647"},
		{"an unknown member", `{` + id + `,"listener":"not_listening","listener_reason":"listen_failed","state":"up"}`, "rules[0] is not a valid rule entry"},
		{"an entry that is no object", `"x"`, "rules[0] is not a valid rule entry"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			putIngressStatusProblem(t, `{"state":"enabled","rules":[`+tt.entry+`]}`, "malformed_ingress_status", tt.detail)
		})
	}
}

// TestIngressStatus_InvalidRuleEntries refuses a report whose members
// disagree with each other with invalid_ingress_status.
func TestIngressStatus_InvalidRuleEntries(t *testing.T) {
	const (
		a = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1","listener":"not_listening","listener_reason":"listen_failed"}`
		b = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1","listener":"listening","certificate":"ready","dial":"none"}`
	)
	tests := []struct {
		name, body, detail string
	}{
		{"an opted-out bridge with rules", `{"state":"opted_out","rules":[` + a + `]}`, "an opted-out bridge reports no rules"},
		{"two entries with one id", `{"state":"enabled","rules":[` + a + `,` + b + `]}`, "rules[1].id repeats rules[0].id"},
		{
			"a listening entry without certificate",
			`{"state":"enabled","rules":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1","listener":"listening","dial":"none"}]}`,
			"rules[0] misses certificate while listener is listening",
		},
		{
			"a not_listening entry with dial",
			`{"state":"enabled","rules":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1","listener":"not_listening","listener_reason":"listen_failed","dial":"none"}]}`,
			"rules[0] carries dial while listener is not_listening",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			putIngressStatusProblem(t, tt.body, "invalid_ingress_status", tt.detail)
		})
	}
}

// The rule entries the target entry tests build on: a valid entry that does
// not listen, a listening entry up to the start of its targets, and a valid
// target entry.
const (
	ingressStatusNotListeningEntry = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1","listener":"not_listening","listener_reason":"listen_failed"}`
	ingressStatusListeningTargets  = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2","listener":"listening","certificate":"ready","dial":"none","targets":[`
	ingressStatusTarget            = `{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1","port":8443,"dial":"none"}`
)

// ingressStatusTargetsBody renders a report whose first rule entry does not
// listen and whose second listens with targets, the given target entries, so
// a detail about them names rules[1].
func ingressStatusTargetsBody(targets ...string) string {
	return `{"state":"enabled","rules":[` + ingressStatusNotListeningEntry + `,` +
		ingressStatusListeningTargets + strings.Join(targets, ",") + `]}]}`
}

// ingressStatusTargetEntries returns n valid target entries, each on a Node of
// its own.
func ingressStatusTargetEntries(n int) []string {
	entries := make([]string, n)
	for j := range entries {
		entries[j] = fmt.Sprintf(`{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0%02x","port":8443,"dial":"none"}`, 0xb1+j)
	}
	return entries
}

// TestIngressStatus_MalformedTargetEntries refuses a rule entry whose targets
// hold more than eight entries, and a target entry whose member breaks its own
// rule, with malformed_ingress_status and a detail that names the rule entry,
// the target entry and the member. These shape rules run with those of the
// rule entry, so they answer before a presence breach of an earlier entry.
func TestIngressStatus_MalformedTargetEntries(t *testing.T) {
	t.Run("eight entries are accepted", func(t *testing.T) {
		_, ts := newTestServer(t)
		resp := doRequest(t, http.MethodPut, ts.URL+ingressStatusPath, ingressStatusTargetsBody(ingressStatusTargetEntries(8)...))
		defer resp.Body.Close()
		decodeIngressStatusReceipt(t, resp)
	})

	const node = `"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2"`
	tests := []struct {
		name, body, detail string
	}{
		{
			"targets that is no array",
			`{"state":"enabled","rules":[` + ingressStatusNotListeningEntry + `,{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2","listener":"listening","certificate":"ready","dial":"none","targets":{}}]}`,
			"rules[1] is not a valid rule entry",
		},
		{"nine entries", ingressStatusTargetsBody(ingressStatusTargetEntries(9)...), "rules[1].targets carries more than 8 entries"},
		{"an entry that is no object", ingressStatusTargetsBody(ingressStatusTarget, `"x"`), "rules[1].targets[1] is not a valid target entry"},
		{"an unknown member", ingressStatusTargetsBody(ingressStatusTarget, `{`+node+`,"port":8443,"dial":"none","address":"10.99.0.3"}`), "rules[1].targets[1] is not a valid target entry"},
		{"a member of the wrong type", ingressStatusTargetsBody(ingressStatusTarget, `{`+node+`,"port":"8443","dial":"none"}`), "rules[1].targets[1] is not a valid target entry"},
		{"no node_id", ingressStatusTargetsBody(ingressStatusTarget, `{"port":8443,"dial":"none"}`), "rules[1].targets[1].node_id is not a Node id"},
		{"node_id null", ingressStatusTargetsBody(ingressStatusTarget, `{"node_id":null,"port":8443,"dial":"none"}`), "rules[1].targets[1].node_id is not a Node id"},
		{"node_id x", ingressStatusTargetsBody(ingressStatusTarget, `{"node_id":"x","port":8443,"dial":"none"}`), "rules[1].targets[1].node_id is not a Node id"},
		{"the zero UUID", ingressStatusTargetsBody(ingressStatusTarget, `{"node_id":"00000000-0000-0000-0000-000000000000","port":8443,"dial":"none"}`), "rules[1].targets[1].node_id is not a Node id"},
		{"a null entry", ingressStatusTargetsBody(ingressStatusTarget, `null`), "rules[1].targets[1].node_id is not a Node id"},
		{"no port", ingressStatusTargetsBody(ingressStatusTarget, `{`+node+`,"dial":"none"}`), "rules[1].targets[1].port is outside 1..65535"},
		{"port 0", ingressStatusTargetsBody(ingressStatusTarget, `{`+node+`,"port":0,"dial":"none"}`), "rules[1].targets[1].port is outside 1..65535"},
		{"port 65536", ingressStatusTargetsBody(ingressStatusTarget, `{`+node+`,"port":65536,"dial":"none"}`), "rules[1].targets[1].port is outside 1..65535"},
		{"no dial", ingressStatusTargetsBody(ingressStatusTarget, `{`+node+`,"port":8443}`), "rules[1].targets[1].dial is not one of none, succeeded and failed"},
		{"dial up", ingressStatusTargetsBody(ingressStatusTarget, `{`+node+`,"port":8443,"dial":"up"}`), "rules[1].targets[1].dial is not one of none, succeeded and failed"},
		{"a reason with a space", ingressStatusTargetsBody(ingressStatusTarget, `{`+node+`,"port":8443,"dial":"failed","dial_reason":"Timed Out","dial_age_seconds":1}`), "rules[1].targets[1].dial_reason is not a reason token"},
		{"a negative dial age", ingressStatusTargetsBody(ingressStatusTarget, `{`+node+`,"port":8443,"dial":"succeeded","dial_age_seconds":-1}`), "rules[1].targets[1].dial_age_seconds is outside 0..2147483647"},
		{"a dial age past the range", ingressStatusTargetsBody(ingressStatusTarget, `{`+node+`,"port":8443,"dial":"succeeded","dial_age_seconds":2147483648}`), "rules[1].targets[1].dial_age_seconds is outside 0..2147483647"},
		{"the members in the contract's order", ingressStatusTargetsBody(ingressStatusTarget, `{`+node+`,"port":0,"dial":"up"}`), "rules[1].targets[1].port is outside 1..65535"},
		{
			"the rule entry's own members before its targets",
			`{"state":"enabled","rules":[` + ingressStatusNotListeningEntry + `,{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2","listener":"listening","certificate":"ready","dial":"failed","dial_reason":"Refused","dial_age_seconds":1,"targets":["x"]}]}`,
			"rules[1].dial_reason is not a reason token",
		},
		{
			"before a presence breach of an earlier entry",
			`{"state":"enabled","rules":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1","listener":"not_listening","listener_reason":"listen_failed","dial":"none"},` +
				ingressStatusListeningTargets + `"x"]}]}`,
			"rules[1].targets[0] is not a valid target entry",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			putIngressStatusProblem(t, tt.body, "malformed_ingress_status", tt.detail)
		})
	}
}

// TestIngressStatus_InvalidTargetEntries refuses target entries beside an
// entry that does not listen, a target entry that repeats the node_id and
// port of an earlier one of its rule, and one that breaks the presence rules
// of a target, with invalid_ingress_status. The rule entry's presence rows
// run first, then its target entries in body order, each checked for a
// repeat before its presence rows.
func TestIngressStatus_InvalidTargetEntries(t *testing.T) {
	t.Run("one Node with two ports is no repeat", func(t *testing.T) {
		_, ts := newTestServer(t)
		resp := doRequest(t, http.MethodPut, ts.URL+ingressStatusPath,
			ingressStatusTargetsBody(ingressStatusTarget, `{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1","port":8444,"dial":"none"}`))
		defer resp.Body.Close()
		decodeIngressStatusReceipt(t, resp)
	})

	const (
		node        = `"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2","port":8443`
		notListenID = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2","listener":"not_listening","listener_reason":"listen_failed"`
	)
	tests := []struct {
		name, body, detail string
	}{
		{
			"target entries beside not_listening",
			`{"state":"enabled","rules":[` + ingressStatusNotListeningEntry + `,` + notListenID + `,"targets":[` + ingressStatusTarget + `]}]}`,
			"rules[1] carries targets while listener is not_listening",
		},
		{
			"the targets row after dial_age_seconds",
			`{"state":"enabled","rules":[` + ingressStatusNotListeningEntry + `,` + notListenID + `,"dial_age_seconds":1,"targets":[` + ingressStatusTarget + `]}]}`,
			"rules[1] carries dial_age_seconds while listener is not_listening",
		},
		{"a repeated node_id and port", ingressStatusTargetsBody(ingressStatusTarget, ingressStatusTarget), "rules[1].targets[1] repeats rules[1].targets[0]"},
		{
			"a repeat in another case",
			ingressStatusTargetsBody(ingressStatusTarget, `{"node_id":"0190A8B8-A0C0-7A0A-8A0A-A0A0A0A0A0B1","port":8443,"dial":"none"}`),
			"rules[1].targets[1] repeats rules[1].targets[0]",
		},
		{
			"a repeat before the presence rows",
			ingressStatusTargetsBody(ingressStatusTarget, `{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1","port":8443,"dial":"none","dial_reason":"refused"}`),
			"rules[1].targets[1] repeats rules[1].targets[0]",
		},
		{"dial_reason beside none", ingressStatusTargetsBody(ingressStatusTarget, `{`+node+`,"dial":"none","dial_reason":"refused"}`), "rules[1].targets[1] carries dial_reason while dial is none"},
		{"dial_reason beside succeeded", ingressStatusTargetsBody(ingressStatusTarget, `{`+node+`,"dial":"succeeded","dial_reason":"refused","dial_age_seconds":1}`), "rules[1].targets[1] carries dial_reason while dial is succeeded"},
		{"failed without dial_reason", ingressStatusTargetsBody(ingressStatusTarget, `{`+node+`,"dial":"failed","dial_age_seconds":1}`), "rules[1].targets[1] misses dial_reason while dial is failed"},
		{"dial_age_seconds beside none", ingressStatusTargetsBody(ingressStatusTarget, `{`+node+`,"dial":"none","dial_age_seconds":0}`), "rules[1].targets[1] carries dial_age_seconds while dial is none"},
		{"succeeded without dial_age_seconds", ingressStatusTargetsBody(ingressStatusTarget, `{`+node+`,"dial":"succeeded"}`), "rules[1].targets[1] misses dial_age_seconds while dial is succeeded"},
		{"failed without dial_age_seconds", ingressStatusTargetsBody(ingressStatusTarget, `{`+node+`,"dial":"failed","dial_reason":"refused"}`), "rules[1].targets[1] misses dial_age_seconds while dial is failed"},
		{
			"the rule entry's presence rows before its targets",
			`{"state":"enabled","rules":[` + ingressStatusNotListeningEntry + `,{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2","listener":"listening","certificate":"ready","dial":"failed","dial_age_seconds":1,"targets":[{` + node + `,"dial":"none","dial_reason":"refused"}]}]}`,
			"rules[1] misses dial_reason while dial is failed",
		},
		{
			"an earlier entry's targets before a later repeated id",
			`{"state":"enabled","rules":[` + ingressStatusListeningTargets + `{` + node + `,"dial":"none","dial_reason":"refused"}]},` +
				`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2","listener":"not_listening","listener_reason":"listen_failed"}]}`,
			"rules[0].targets[0] carries dial_reason while dial is none",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			putIngressStatusProblem(t, tt.body, "invalid_ingress_status", tt.detail)
		})
	}
}

// The rule entries the client certificate tests build on: a valid entry that
// enforces client certificates and carries one refusal entry, a listening
// entry up to the members a test adds, and a valid refusal entry.
const (
	mockCAEnforcingEntry = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1","listener":"listening","certificate":"ready","dial":"none",` +
		`"client_auth_enforced":true,"client_refusals":[{"reason":"no_certificate","age_seconds":40}]}`
	mockCAListeningEntry = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2","listener":"listening","certificate":"ready","dial":"none"`
	mockCARefusal        = `{"reason":"unknown_authority","age_seconds":310}`
)

// mockCAClientAuthBody renders a report whose first rule entry enforces
// client certificates and whose second listens with members, the members
// after its dial, so a detail about them names rules[1].
func mockCAClientAuthBody(members string) string {
	return `{"state":"enabled","rules":[` + mockCAEnforcingEntry + `,` + mockCAListeningEntry + members + `}]}`
}

// mockCARefusalsBody renders the report of mockCAClientAuthBody whose second
// entry enforces client certificates and carries refusals, the given refusal
// entries.
func mockCARefusalsBody(refusals ...string) string {
	return mockCAClientAuthBody(`,"client_auth_enforced":true,"client_refusals":[` + strings.Join(refusals, ",") + `]`)
}

// mockCARefusalEntries returns n valid refusal entries, each with a reason of
// its own.
func mockCARefusalEntries(n int) []string {
	entries := make([]string, n)
	for j := range entries {
		entries[j] = fmt.Sprintf(`{"reason":"refused_%d","age_seconds":%d}`, j, j)
	}
	return entries
}

// mockCAReasonValues returns the reason values body carries: the value of
// every member named reason or ending in _reason, and every string a
// client_refusals holds, as its value or as an entry.
func mockCAReasonValues(t *testing.T, body string) []string {
	t.Helper()
	var doc any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("decode body %s: %v", body, err)
	}
	var reasons []string
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for name, member := range v {
				s, isString := member.(string)
				switch {
				case isString && (name == "reason" || strings.HasSuffix(name, "_reason")):
					reasons = append(reasons, s)
				case isString && name == "client_refusals":
					reasons = append(reasons, s)
				case name == "client_refusals":
					if entries, isArray := member.([]any); isArray {
						for _, entry := range entries {
							if s, isString := entry.(string); isString {
								reasons = append(reasons, s)
							}
						}
					}
				}
				walk(member)
			}
		case []any:
			for _, entry := range v {
				walk(entry)
			}
		}
	}
	walk(doc)
	return reasons
}

// mockCAPutProblem sends an accepted report and then body to one server, and
// requires a 400 with code and detail for body, a detail that repeats no
// reason value of body, and an ingress_status_count that the refusal left at
// the one accepted report.
func mockCAPutProblem(t *testing.T, body, code, detail string) {
	t.Helper()
	_, ts := newTestServer(t)
	accepted := doRequest(t, http.MethodPut, ts.URL+ingressStatusPath, `{"state":"enabled","rules":[`+mockCAEnforcingEntry+`]}`)
	decodeIngressStatusReceipt(t, accepted)
	accepted.Body.Close()

	resp := doRequest(t, http.MethodPut, ts.URL+ingressStatusPath, body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		got, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, http.StatusBadRequest, got)
	}
	var problem map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if problem["code"] != code || problem["detail"] != detail {
		t.Errorf("problem = %v %q, want %s %q", problem["code"], problem["detail"], code, detail)
	}
	got, _ := problem["detail"].(string)
	reasons := mockCAReasonValues(t, body)
	if len(reasons) == 0 {
		t.Fatalf("body %s carries no reason value to look for in the detail", body)
	}
	for _, reason := range reasons {
		// An empty reason is in every string and quotes nothing.
		if reason != "" && strings.Contains(got, reason) {
			t.Errorf("detail %q repeats the reason %q of the body", got, reason)
		}
	}
	if a := getAssertions(t, ts.URL); a.IngressStatusCount != 1 {
		t.Errorf("ingress_status_count = %d after a refusal, want the 1 of the accepted report", a.IngressStatusCount)
	}
}

// TestIngressStatus_MalformedClientAuth refuses a rule entry whose
// client_auth_enforced is no boolean, whose client_refusals is no array or
// holds more than eight entries, and a refusal entry that is no object,
// carries a member the contract does not define, or a reason or an
// age_seconds outside its rule, with malformed_ingress_status and the
// contract's detail, which names the rule entry and the refusal entry by
// index and never a reason of the body. These shape rules run after those of
// the entry's own members and of its target entries, and before a presence
// breach of an earlier entry.
func TestIngressStatus_MalformedClientAuth(t *testing.T) {
	t.Run("eight entries are accepted", func(t *testing.T) {
		_, ts := newTestServer(t)
		resp := doRequest(t, http.MethodPut, ts.URL+ingressStatusPath, mockCARefusalsBody(mockCARefusalEntries(8)...))
		defer resp.Body.Close()
		decodeIngressStatusReceipt(t, resp)
	})

	const (
		notBoolean   = "rules[1].client_auth_enforced is not a boolean"
		notArray     = "rules[1].client_refusals is not an array"
		tooMany      = "rules[1].client_refusals carries more than 8 entries"
		notObject    = "rules[1].client_refusals[1] is not an object"
		notDefined   = "rules[1].client_refusals[1] carries a member IngressStatusReportRuleClientRefusal does not define"
		notReason    = "rules[1].client_refusals[1].reason is not a reason token"
		outsideRange = "rules[1].client_refusals[1].age_seconds is outside 0..2147483647"
	)
	tests := []struct {
		name, body, detail string
	}{
		{"client_auth_enforced a string", mockCAClientAuthBody(`,"client_auth_enforced":"true","client_refusals":[` + mockCARefusal + `]`), notBoolean},
		{"client_auth_enforced a number", mockCAClientAuthBody(`,"client_auth_enforced":1`), notBoolean},
		{"client_auth_enforced an object", mockCAClientAuthBody(`,"client_auth_enforced":{}`), notBoolean},
		{"client_auth_enforced an array", mockCAClientAuthBody(`,"client_auth_enforced":[true]`), notBoolean},

		{"client_refusals an object", mockCAClientAuthBody(`,"client_auth_enforced":true,"client_refusals":` + mockCARefusal), notArray},
		{"client_refusals a string", mockCAClientAuthBody(`,"client_auth_enforced":true,"client_refusals":"unknown_authority"`), notArray},
		{"client_refusals a number", mockCAClientAuthBody(`,"client_auth_enforced":true,"client_refusals":0`), notArray},
		{"client_refusals a boolean", mockCAClientAuthBody(`,"client_auth_enforced":true,"client_refusals":true`), notArray},

		{"nine entries", mockCARefusalsBody(mockCARefusalEntries(9)...), tooMany},
		{"the count before the entries", mockCARefusalsBody(append([]string{`"unknown_authority"`}, mockCARefusalEntries(8)...)...), tooMany},

		{"an entry that is a string", mockCARefusalsBody(mockCARefusal, `"certificate_expired"`), notObject},
		{"an entry that is a number", mockCARefusalsBody(mockCARefusal, `1`), notObject},
		{"an entry that is an array", mockCARefusalsBody(mockCARefusal, `[]`), notObject},
		{"an entry that is a boolean", mockCARefusalsBody(mockCARefusal, `true`), notObject},

		{
			"an unknown member of the reason grammar",
			mockCARefusalsBody(mockCARefusal, `{"reason":"certificate_expired","age_seconds":1,"subject":"CN=client"}`),
			"rules[1].client_refusals[1] carries the unknown member subject",
		},
		{
			"the first unknown member in sorted order",
			mockCARefusalsBody(mockCARefusal, `{"reason":"certificate_expired","age_seconds":1,"subject":"CN=client","issuer":"CN=ca"}`),
			"rules[1].client_refusals[1] carries the unknown member issuer",
		},
		{"a member name in another case", mockCARefusalsBody(mockCARefusal, `{"Reason":"certificate_expired","age_seconds":1}`), notDefined},
		{"a member name outside the grammar", mockCARefusalsBody(mockCARefusal, `{"reason":"certificate_expired","age-seconds":1}`), notDefined},
		{
			"a name outside the grammar sorts first",
			mockCARefusalsBody(mockCARefusal, `{"reason":"certificate_expired","age_seconds":1,"subject":"CN=client","Issuer":"CN=ca"}`),
			notDefined,
		},
		{"an unknown member before the reason", mockCARefusalsBody(mockCARefusal, `{"reason":"Not A Token","age_seconds":1,"subject":"CN=client"}`), "rules[1].client_refusals[1] carries the unknown member subject"},

		{"no reason", mockCARefusalsBody(mockCARefusal, `{"age_seconds":1}`), notReason},
		{"reason null", mockCARefusalsBody(mockCARefusal, `{"reason":null,"age_seconds":1}`), notReason},
		{"a reason with spaces", mockCARefusalsBody(mockCARefusal, `{"reason":"Certificate Expired","age_seconds":1}`), notReason},
		{"an empty reason", mockCARefusalsBody(mockCARefusal, `{"reason":"","age_seconds":1}`), notReason},
		{"a reason of 64 characters", mockCARefusalsBody(mockCARefusal, `{"reason":"`+strings.Repeat("r", 64)+`","age_seconds":1}`), notReason},
		{"a reason that is a number", mockCARefusalsBody(mockCARefusal, `{"reason":7,"age_seconds":1}`), notReason},
		{"a null entry", mockCARefusalsBody(mockCARefusal, `null`), notReason},
		{"an empty entry", mockCARefusalsBody(mockCARefusal, `{}`), notReason},
		{"the reason before the age", mockCARefusalsBody(mockCARefusal, `{"reason":"Expired","age_seconds":-1}`), notReason},
		{"an age of the wrong type before a malformed reason", mockCARefusalsBody(mockCARefusal, `{"reason":"Expired","age_seconds":"1"}`), outsideRange},

		{"no age_seconds", mockCARefusalsBody(mockCARefusal, `{"reason":"certificate_expired"}`), outsideRange},
		{"age_seconds null", mockCARefusalsBody(mockCARefusal, `{"reason":"certificate_expired","age_seconds":null}`), outsideRange},
		{"a negative age", mockCARefusalsBody(mockCARefusal, `{"reason":"certificate_expired","age_seconds":-1}`), outsideRange},
		{"an age past the range", mockCARefusalsBody(mockCARefusal, `{"reason":"certificate_expired","age_seconds":2147483648}`), outsideRange},
		{"an age past int64", mockCARefusalsBody(mockCARefusal, `{"reason":"certificate_expired","age_seconds":9223372036854775808}`), outsideRange},
		{"an age that is no integer", mockCARefusalsBody(mockCARefusal, `{"reason":"certificate_expired","age_seconds":1.5}`), outsideRange},
		{"an age that is a string", mockCARefusalsBody(mockCARefusal, `{"reason":"certificate_expired","age_seconds":"1"}`), outsideRange},

		{"the refusal entries in body order", mockCARefusalsBody(`{"reason":"Expired","age_seconds":1}`, `"certificate_expired"`), "rules[1].client_refusals[0].reason is not a reason token"},
		{
			"client_auth_enforced before client_refusals",
			mockCAClientAuthBody(`,"client_auth_enforced":"yes","client_refusals":{}`),
			notBoolean,
		},
		{
			"the rule entry's own members first",
			`{"state":"enabled","rules":[` + mockCAEnforcingEntry + `,{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2","listener":"listening","certificate":"ready","dial":"up","client_auth_enforced":"yes"}]}`,
			"rules[1].dial is not one of none, succeeded and failed",
		},
		{"the target entries first", mockCAClientAuthBody(`,"targets":["x"],"client_auth_enforced":"yes"`), "rules[1].targets[0] is not a valid target entry"},
		{
			"before a presence breach of an earlier entry",
			`{"state":"enabled","rules":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1","listener":"not_listening","listener_reason":"listen_failed",` +
				`"client_auth_enforced":true,"client_refusals":[{"reason":"no_certificate","age_seconds":40}]},` +
				mockCAListeningEntry + `,"client_auth_enforced":true,"client_refusals":[` + mockCARefusal + `,"certificate_expired"]}]}`,
			notObject,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockCAPutProblem(t, tt.body, "malformed_ingress_status", tt.detail)
		})
	}
}

// TestIngressStatus_InvalidClientAuth refuses a client_auth_enforced of true
// beside a listener of not_listening, refusal entries beside a
// client_auth_enforced that is not true, and a refusal entry that repeats
// the reason of an earlier one of its rule, with invalid_ingress_status. The
// rule entry's presence rows and its target rules run first, then these
// rules, the repeat last, before the rules of the next entry. A refused
// report leaves ingress_status_count as it was.
func TestIngressStatus_InvalidClientAuth(t *testing.T) {
	const (
		notListening = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2","listener":"not_listening","listener_reason":"listen_failed"`
		enforcedNot  = "rules[1] carries client_auth_enforced while listener is not_listening"
		refusalsNot  = "rules[1] carries client_refusals while client_auth_enforced is not true"
	)
	report := func(second string) string {
		return `{"state":"enabled","rules":[` + mockCAEnforcingEntry + `,` + second + `]}`
	}
	tests := []struct {
		name, body, detail string
	}{
		{"client_auth_enforced beside not_listening", report(notListening + `,"client_auth_enforced":true}`), enforcedNot},
		{
			"client_auth_enforced before client_refusals",
			report(notListening + `,"client_auth_enforced":true,"client_refusals":[` + mockCARefusal + `]}`),
			enforcedNot,
		},
		{"client_refusals without client_auth_enforced", mockCAClientAuthBody(`,"client_refusals":[` + mockCARefusal + `]`), refusalsNot},
		{"client_refusals beside client_auth_enforced null", mockCAClientAuthBody(`,"client_auth_enforced":null,"client_refusals":[` + mockCARefusal + `]`), refusalsNot},
		{"client_refusals beside client_auth_enforced false", mockCAClientAuthBody(`,"client_auth_enforced":false,"client_refusals":[` + mockCARefusal + `]`), refusalsNot},
		{"client_refusals beside not_listening", report(notListening + `,"client_auth_enforced":false,"client_refusals":[` + mockCARefusal + `]}`), refusalsNot},

		{
			"a repeated reason",
			mockCARefusalsBody(mockCARefusal, `{"reason":"no_certificate","age_seconds":2}`, `{"reason":"unknown_authority","age_seconds":12}`),
			"rules[1].client_refusals[2] repeats rules[1].client_refusals[0]",
		},
		{
			"a repeat names the first entry with the reason",
			mockCARefusalsBody(mockCARefusal, mockCARefusal, mockCARefusal),
			"rules[1].client_refusals[1] repeats rules[1].client_refusals[0]",
		},
		{
			"the presence rows first",
			report(`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2","listener":"listening","dial":"none","client_refusals":[` + mockCARefusal + `]}`),
			"rules[1] misses certificate while listener is listening",
		},
		{
			"the target rules first",
			mockCAClientAuthBody(`,"targets":[{"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1","port":8443,"dial":"none","dial_reason":"refused"}],` +
				`"client_refusals":[` + mockCARefusal + `]`),
			"rules[1].targets[0] carries dial_reason while dial is none",
		},
		{
			"the presence rows before a repeat",
			mockCAClientAuthBody(`,"client_refusals":[` + mockCARefusal + `,` + mockCARefusal + `]`),
			refusalsNot,
		},
		{
			"an earlier entry's repeat before a later repeated id",
			`{"state":"enabled","rules":[` + mockCAListeningEntry + `,"client_auth_enforced":true,"client_refusals":[` + mockCARefusal + `,` + mockCARefusal + `]},` +
				notListening + `}]}`,
			"rules[0].client_refusals[1] repeats rules[0].client_refusals[0]",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockCAPutProblem(t, tt.body, "invalid_ingress_status", tt.detail)
		})
	}
}

// TestIngressStatus_AcceptsBothStates sends each of the contract's two states
// once. Each is answered 200 with a fresh accepted_at, and each is counted.
func TestIngressStatus_AcceptsBothStates(t *testing.T) {
	_, ts := newTestServer(t)

	for _, state := range []string{api.IngressStateEnabled, api.IngressStateOptedOut} {
		func() {
			before := time.Now().UTC()
			resp := doRequest(t, http.MethodPut, ts.URL+ingressStatusPath, ingressStatusBody(t, state))
			defer resp.Body.Close()
			receipt := decodeIngressStatusReceipt(t, resp)
			after := time.Now().UTC()

			if receipt.AcceptedAt.Before(before) || receipt.AcceptedAt.After(after) {
				t.Errorf("state %s: accepted_at = %v, want between %v and %v", state, receipt.AcceptedAt, before, after)
			}
		}()
	}

	if a := getAssertions(t, ts.URL); a.IngressStatusCount != 2 {
		t.Errorf("ingress_status_count = %d, want 2", a.IngressStatusCount)
	}
}

// TestIngressStatus_DenialTaxonomy walks the contract's one 400 code. What the
// JSON decoder refuses answers malformed_ingress_status with a detail naming
// the decode error; a missing or null state and a state outside the two answer
// it with the contract's fixed details. A refused report is never counted.
func TestIngressStatus_DenialTaxonomy(t *testing.T) {
	const (
		decodeDetail  = "request body is not a valid ingress status report: "
		missingDetail = "state is missing"
		outsideDetail = "state is not one of enabled and opted_out"
	)

	tests := []struct {
		name       string
		body       string
		wantDetail string // the exact detail; "" asks for a decode error's detail
	}{
		{"empty body", "", ""},
		{"empty object", `{}`, missingDetail},
		{"state null", `{"state":null}`, missingDetail},
		{"state outside the two", `{"state":"paused"}`, outsideDetail},
		{"unknown member", `{"state":"enabled","rule":[]}`, ""},
		{"rules of the wrong type", `{"state":"enabled","rules":{}}`, ""},
		{"trailing data", `{"state":"enabled"}{}`, ""},
		{"not json", "not-json", ""},
		{"null body", "null", ""},
		{"an array", `[{"state":"enabled"}]`, ""},
		{"a string", `"enabled"`, ""},
		{"state of the wrong type", `{"state":true}`, ""},
		{"empty state", `{"state":""}`, outsideDetail},
		{"state in another case", `{"state":"Enabled"}`, outsideDetail},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doRequest(t, http.MethodPut, ts.URL+ingressStatusPath, tt.body)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				body, _ := io.ReadAll(resp.Body)
				t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, http.StatusBadRequest, body)
			}
			if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
				t.Errorf("Content-Type = %q, want %q", ct, "application/problem+json")
			}
			if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
				t.Errorf("Cache-Control = %q, want %q", cc, "no-store")
			}

			var problem map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			if problem["code"] != "malformed_ingress_status" {
				t.Errorf("code = %v, want %q (detail: %v)", problem["code"], "malformed_ingress_status", problem["detail"])
			}
			detail, _ := problem["detail"].(string)
			switch {
			case tt.wantDetail != "" && detail != tt.wantDetail:
				t.Errorf("detail = %q, want %q", detail, tt.wantDetail)
			case tt.wantDetail == "" && (!strings.HasPrefix(detail, decodeDetail) || detail == decodeDetail):
				t.Errorf("detail = %q, want %q followed by the decode error", detail, decodeDetail)
			}
			if problem["instance"] != ingressStatusPath {
				t.Errorf("instance = %v, want %q", problem["instance"], ingressStatusPath)
			}

			// A refused report must not be counted as accepted.
			if a := getAssertions(t, ts.URL); a.IngressStatusCount != 0 {
				t.Errorf("ingress_status_count = %d, want 0", a.IngressStatusCount)
			}
		})
	}
}

// The 2 MiB cap is inclusive and exact, and it is judged before the decode. A
// report at the cap is larger than the 1 MiB other routes capture, and the
// capture keeps it whole.
func TestIngressStatus_BodyCap(t *testing.T) {
	const capBytes = 2 << 20
	padded := func(n int) string {
		body := ingressStatusBody(t, api.IngressStateEnabled)
		return body + strings.Repeat(" ", n-len(body))
	}

	t.Run("exactly 2 MiB is accepted and captured whole", func(t *testing.T) {
		_, ts := newTestServer(t)
		body := padded(capBytes)
		resp := doRequest(t, http.MethodPut, ts.URL+ingressStatusPath, body)
		defer resp.Body.Close()
		decodeIngressStatusReceipt(t, resp)
		if got := getCapturedBody(t, ts.URL, "ingress-status"); string(got) != body {
			t.Errorf("captured body of %d bytes differs from the %d bytes sent", len(got), len(body))
		}
		if a := getAssertions(t, ts.URL); a.IngressStatusCount != 1 {
			t.Errorf("ingress_status_count = %d, want 1", a.IngressStatusCount)
		}
	})

	// The contract sizes the cap for 1,024 rules of eight targets each. With
	// the longest reason tokens plexd sends and the largest ages, such a
	// report passes 1 MiB and stays under the cap.
	t.Run("1,024 rules of eight targets each are accepted", func(t *testing.T) {
		_, ts := newTestServer(t)
		age := int64(api.MaxIngressStatusDialAgeSeconds)
		entries := make([]api.IngressStatusRule, api.MaxIngressStatusRules)
		for i := range entries {
			targets := make([]api.IngressStatusTarget, api.MaxIngressStatusTargets)
			for j := range targets {
				targets[j] = api.IngressStatusTarget{
					NodeID:         fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0%02x", 0xb1+j),
					Port:           65535,
					Dial:           api.IngressDialFailed,
					DialReason:     "policy_denied",
					DialAgeSeconds: &age,
				}
			}
			entries[i] = api.IngressStatusRule{
				ID:                ingressStatusRuleID(i),
				Listener:          api.IngressListenerListening,
				Certificate:       api.IngressCertificateNotReady,
				CertificateReason: "certificate_secret_not_listed",
				Dial:              api.IngressDialFailed,
				DialReason:        "policy_denied",
				DialAgeSeconds:    &age,
				Targets:           targets,
			}
		}
		body := ingressStatusRulesBody(t, api.IngressStateEnabled, entries)
		if len(body) <= 1<<20 || len(body) > capBytes {
			t.Fatalf("the report takes %d bytes, want more than 1 MiB and at most 2 MiB", len(body))
		}
		resp := doRequest(t, http.MethodPut, ts.URL+ingressStatusPath, body)
		defer resp.Body.Close()
		decodeIngressStatusReceipt(t, resp)
		if got := getCapturedBody(t, ts.URL, "ingress-status"); string(got) != body {
			t.Errorf("captured body of %d bytes differs from the %d bytes sent", len(got), len(body))
		}
	})

	// 5 KiB was over the cap before the report carried rule entries.
	t.Run("a valid report of 5 KiB is accepted", func(t *testing.T) {
		_, ts := newTestServer(t)
		entries := make([]api.IngressStatusRule, 0, 45)
		for i := range 45 {
			entries = append(entries, api.IngressStatusRule{ID: ingressStatusRuleID(i), Listener: api.IngressListenerNotListening, ListenerReason: "listen_failed"})
		}
		body := ingressStatusRulesBody(t, api.IngressStateEnabled, entries)
		if len(body) > 5<<10 || len(body) <= 4<<10 {
			t.Fatalf("the entries take %d bytes, want between 4 and 5 KiB before the padding", len(body))
		}
		body += strings.Repeat(" ", 5<<10-len(body))
		resp := doRequest(t, http.MethodPut, ts.URL+ingressStatusPath, body)
		defer resp.Body.Close()
		decodeIngressStatusReceipt(t, resp)
	})

	for _, tt := range []struct {
		name string
		body string
	}{
		{"one byte more is refused", padded(capBytes + 1)},
		{"the cap is judged before the decode", strings.Repeat("x", capBytes+1)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := doRequest(t, http.MethodPut, ts.URL+ingressStatusPath, tt.body)
			defer resp.Body.Close()
			if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
				t.Errorf("Cache-Control = %q, want %q", cc, "no-store")
			}
			assertProblem(t, resp, http.StatusRequestEntityTooLarge, "ingress_status_body_too_large")
			if a := getAssertions(t, ts.URL); a.IngressStatusCount != 0 {
				t.Errorf("ingress_status_count = %d, want 0", a.IngressStatusCount)
			}
		})
	}
}

// The body is captured under ingress-status, which is what the systemd e2e run
// reads back to check the bridge's report. Before any report there is nothing
// to read.
func TestIngressStatus_CapturesRequestBody(t *testing.T) {
	_, ts := newTestServer(t)

	none, err := http.Get(ts.URL + "/test/last-request/ingress-status")
	if err != nil {
		t.Fatalf("GET last-request/ingress-status: %v", err)
	}
	none.Body.Close()
	if none.StatusCode != http.StatusNotFound {
		t.Errorf("before any report: status = %d, want %d", none.StatusCode, http.StatusNotFound)
	}

	for _, state := range []string{api.IngressStateEnabled, api.IngressStateOptedOut} {
		body := ingressStatusBody(t, state)
		resp := doRequest(t, http.MethodPut, ts.URL+ingressStatusPath, body)
		decodeIngressStatusReceipt(t, resp)
		resp.Body.Close()

		if got := string(getCapturedBody(t, ts.URL, "ingress-status")); got != body {
			t.Errorf("captured body = %s, want %s", got, body)
		}
	}
}

func TestIngressStatus_WrongMethod_Returns405(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doRequest(t, method, ts.URL+ingressStatusPath, ingressStatusBody(t, api.IngressStateEnabled))
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
			}
			if a := getAssertions(t, ts.URL); a.IngressStatusCount != 0 {
				t.Errorf("ingress_status_count = %d, want 0", a.IngressStatusCount)
			}
		})
	}
}

// The route sits behind the bearer-envelope gate like every node route: a
// report without the envelope, or with any other credential, is a 401
// unauthorized that reaches neither the handler nor its counter.
func TestIngressStatus_RequiresBearerEnvelope(t *testing.T) {
	tests := []struct {
		name   string
		header string
	}{
		{"no header", ""},
		{"wrong credential", "Bearer wrong-token-value"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := mockapi.New()
			ts := httptest.NewServer(srv.Handler())
			t.Cleanup(ts.Close)

			req, err := http.NewRequest(http.MethodPut, ts.URL+ingressStatusPath, strings.NewReader(ingressStatusBody(t, api.IngressStateEnabled)))
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Header.Set("Content-Type", "application/json")
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("PUT ingress-status: %v", err)
			}
			defer resp.Body.Close()
			assertProblem(t, resp, http.StatusUnauthorized, "unauthorized")

			a := srv.Assertions()
			if a.UnauthorizedCount != 1 {
				t.Errorf("unauthorized_count = %d, want 1", a.UnauthorizedCount)
			}
			if a.IngressStatusCount != 0 {
				t.Errorf("ingress_status_count = %d, want 0", a.IngressStatusCount)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// User access status report endpoint (issue #211)
// ---------------------------------------------------------------------------

// userAccessStatusPath is PUT /v1/nodes/{mockNode}/user-access-status.
const userAccessStatusPath = "/v1/nodes/" + testMockNodeID + "/user-access-status"

// userAccessStatusContractExample is the two-entry example of the agent
// contract (plexsphere/plexsphere@4935e06 docs/reference/api/plexd-agent-contract.md,
// "User access status").
const userAccessStatusContractExample = `{
  "state": "enabled",
  "providers": [
    { "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", "health": "up",
      "public_key": "hT2bUq7k3mS0eQ4vJ9xR1nC6pW8aL5dF2gH7jK0zY3M=", "connected_devices": 1 },
    { "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2", "health": "down", "reason": "auth_secret_not_listed" }
  ]
}`

// userAccessStatusKey is the public key of the contract's example, a valid
// WireGuard public key in standard base64.
const userAccessStatusKey = "hT2bUq7k3mS0eQ4vJ9xR1nC6pW8aL5dF2gH7jK0zY3M="

// userAccessStatusProvider is one provider entry in the shape plexd sends it:
// reason only while down, public_key and connected_devices only for a
// wireguard provider that is up, and a connected_devices of 0 sent as 0.
type userAccessStatusProvider struct {
	ID               string `json:"id"`
	Health           string `json:"health"`
	Reason           string `json:"reason,omitempty"`
	PublicKey        string `json:"public_key,omitempty"`
	ConnectedDevices *int   `json:"connected_devices,omitempty"`
}

// userAccessStatusBody renders a report of state and entries, without a
// providers member when there are no entries.
func userAccessStatusBody(t *testing.T, state string, entries []userAccessStatusProvider) string {
	t.Helper()
	data, err := json.Marshal(struct {
		State     string                     `json:"state"`
		Providers []userAccessStatusProvider `json:"providers,omitempty"`
	}{state, entries})
	if err != nil {
		t.Fatalf("marshal user access status report: %v", err)
	}
	return string(data)
}

// userAccessStatusProviderID returns a canonical provider id for the n-th
// entry.
func userAccessStatusProviderID(n int) string {
	return fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-%012x", n+1)
}

// putUserAccessStatus sends body to the user access status route and returns
// the answer.
func putUserAccessStatus(t *testing.T, baseURL, body string) *http.Response {
	t.Helper()
	return doRequest(t, http.MethodPut, baseURL+userAccessStatusPath, body)
}

// decodeUserAccessStatusReceipt strict-decodes a 200 user access status
// answer and returns its accepted_at.
func decodeUserAccessStatusReceipt(t *testing.T, resp *http.Response) time.Time {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, http.StatusOK, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/json")
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want %q", cc, "no-store")
	}
	var receipt struct {
		AcceptedAt *time.Time `json:"accepted_at"`
	}
	dec := json.NewDecoder(resp.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&receipt); err != nil {
		t.Fatalf("decode receipt: %v", err)
	}
	if receipt.AcceptedAt == nil {
		t.Fatal("receipt carries no accepted_at")
	}
	return *receipt.AcceptedAt
}

// putUserAccessStatusProblem sends body to a fresh mock and requires a 400
// problem with code and detail, the no-store directive and the route as its
// instance, and that the refusal was not counted.
func putUserAccessStatusProblem(t *testing.T, body, code, detail string) {
	t.Helper()
	_, ts := newTestServer(t)
	resp := putUserAccessStatus(t, ts.URL, body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		got, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, http.StatusBadRequest, got)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/problem+json")
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want %q", cc, "no-store")
	}
	var problem map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if problem["code"] != code || problem["detail"] != detail {
		t.Errorf("problem = %v %q, want %s %q", problem["code"], problem["detail"], code, detail)
	}
	if problem["instance"] != userAccessStatusPath {
		t.Errorf("instance = %v, want %q", problem["instance"], userAccessStatusPath)
	}
	if a := getAssertions(t, ts.URL); a.UserAccessStatusCount != 0 {
		t.Errorf("user_access_status_count = %d after a refusal, want 0", a.UserAccessStatusCount)
	}
}

// TestUserAccessStatus_AcceptsTheContractExample sends the contract's example
// as it is printed: a 200 with a fresh accepted_at in UTC, the body captured
// as sent, and one count.
func TestUserAccessStatus_AcceptsTheContractExample(t *testing.T) {
	_, ts := newTestServer(t)
	before := time.Now().UTC()
	resp := putUserAccessStatus(t, ts.URL, userAccessStatusContractExample)
	defer resp.Body.Close()
	acceptedAt := decodeUserAccessStatusReceipt(t, resp)
	after := time.Now().UTC()

	if acceptedAt.Before(before) || acceptedAt.After(after) {
		t.Errorf("accepted_at = %v, want between %v and %v", acceptedAt, before, after)
	}
	if acceptedAt.Location() != time.UTC {
		t.Errorf("accepted_at = %v, want UTC", acceptedAt)
	}
	if got := string(getCapturedBody(t, ts.URL, "user-access-status")); got != userAccessStatusContractExample {
		t.Errorf("captured body = %s, want the example as sent", got)
	}
	if a := getAssertions(t, ts.URL); a.UserAccessStatusCount != 1 {
		t.Errorf("user_access_status_count = %d, want 1", a.UserAccessStatusCount)
	}
}

// TestUserAccessStatus_AcceptsEveryValidShape sends one report of each shape
// the contract allows: both states without entries, an absent, null and
// empty providers alike, the edges of connected_devices, an up entry without
// public_key and connected_devices as a vendor provider sends it, members
// sent as null where omitting them is allowed, and an id in upper case.
// Each one is answered 200 and counted.
func TestUserAccessStatus_AcceptsEveryValidShape(t *testing.T) {
	zero, ceiling := 0, 1024
	const id = `"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1"`
	tests := []struct {
		name, body string
	}{
		{"enabled without providers", `{"state":"enabled"}`},
		{"enabled with null providers", `{"state":"enabled","providers":null}`},
		{"enabled with no entry", `{"state":"enabled","providers":[]}`},
		{"opted out", `{"state":"opted_out"}`},
		{"opted out with null providers", `{"state":"opted_out","providers":null}`},
		{"opted out with no entry", `{"state":"opted_out","providers":[]}`},
		{"no device connected", userAccessStatusBody(t, "enabled", []userAccessStatusProvider{
			{ID: userAccessStatusProviderID(0), Health: "up", PublicKey: userAccessStatusKey, ConnectedDevices: &zero},
		})},
		{"1024 devices connected", userAccessStatusBody(t, "enabled", []userAccessStatusProvider{
			{ID: userAccessStatusProviderID(0), Health: "up", PublicKey: userAccessStatusKey, ConnectedDevices: &ceiling},
		})},
		{"a vendor provider that is up", userAccessStatusBody(t, "enabled", []userAccessStatusProvider{
			{ID: userAccessStatusProviderID(0), Health: "up"},
		})},
		{"every kind of entry", userAccessStatusBody(t, "enabled", []userAccessStatusProvider{
			{ID: userAccessStatusProviderID(0), Health: "up", PublicKey: userAccessStatusKey, ConnectedDevices: &zero},
			{ID: userAccessStatusProviderID(1), Health: "down", Reason: "bind_failed"},
			{ID: userAccessStatusProviderID(2), Health: "up"},
			{ID: userAccessStatusProviderID(3), Health: "down", Reason: "kind_not_served"},
		})},
		{"a reason of 63 characters", userAccessStatusBody(t, "enabled", []userAccessStatusProvider{
			{ID: userAccessStatusProviderID(0), Health: "down", Reason: "r" + strings.Repeat("_9", 31)},
		})},
		{"an up entry with a null reason", `{"state":"enabled","providers":[{` + id + `,"health":"up","reason":null}]}`},
		{"a down entry with null up members", `{"state":"enabled","providers":[{` + id + `,"health":"down","reason":"join_failed","public_key":null,"connected_devices":null}]}`},
		{"an id in upper case", `{"state":"enabled","providers":[{"id":"0190A8B8-A0C0-7A0A-8A0A-A0A0A0A0A0E1","health":"up"}]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := putUserAccessStatus(t, ts.URL, tt.body)
			defer resp.Body.Close()
			decodeUserAccessStatusReceipt(t, resp)
			if a := getAssertions(t, ts.URL); a.UserAccessStatusCount != 1 {
				t.Errorf("user_access_status_count = %d, want 1", a.UserAccessStatusCount)
			}
		})
	}
}

// TestUserAccessStatus_DenialTaxonomy walks the refusals of the report as a
// whole, each malformed_user_access_status. What the JSON decoder refuses
// carries the control plane's one fixed detail, which quotes nothing of the
// body; a missing or null state, a null body among them, and a state outside
// the two carry the contract's sentences.
func TestUserAccessStatus_DenialTaxonomy(t *testing.T) {
	const (
		decodeDetail  = "request body is not a valid user access status report; it carries only state and providers"
		missingDetail = "state is missing"
		outsideDetail = "state is not one of enabled and opted_out"
	)
	tests := []struct {
		name, body, detail string
	}{
		{"empty body", "", decodeDetail},
		{"empty object", `{}`, missingDetail},
		{"state null", `{"state":null}`, missingDetail},
		{"providers without state", `{"providers":[]}`, missingDetail},
		{"null body", "null", missingDetail},
		{"state outside the two", `{"state":"paused"}`, outsideDetail},
		{"empty state", `{"state":""}`, outsideDetail},
		{"state in another case", `{"state":"Enabled"}`, outsideDetail},
		{"an unknown member", `{"state":"enabled","provider":[]}`, decodeDetail},
		{"providers of the wrong type", `{"state":"enabled","providers":{}}`, decodeDetail},
		{"state of the wrong type", `{"state":true}`, decodeDetail},
		{"data after the report", `{"state":"enabled"}{}`, decodeDetail},
		{"not json", "not-json", decodeDetail},
		{"an array", `[{"state":"enabled"}]`, decodeDetail},
		{"a string", `"enabled"`, decodeDetail},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			putUserAccessStatusProblem(t, tt.body, "malformed_user_access_status", tt.detail)
		})
	}
}

// TestUserAccessStatus_MalformedProviderEntries refuses an entry whose member
// breaks its own rule or the presence rules of its health with
// malformed_user_access_status and a detail that names the entry by index and
// the member, and never a value of the body.
func TestUserAccessStatus_MalformedProviderEntries(t *testing.T) {
	const id = `"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1"`
	const key = `"public_key":"` + userAccessStatusKey + `"`
	const keyDetail = "providers[0].public_key is not a WireGuard public key of 44 characters of standard base64"
	const devicesDetail = "providers[0].connected_devices is not between 0 and 1024"
	tests := []struct {
		name, entry, detail string
	}{
		{"no id", `{"health":"up"}`, "providers[0].id is missing"},
		{"a null id", `{"id":null,"health":"up"}`, "providers[0].id is missing"},
		{"id x", `{"id":"x","health":"up"}`, "providers[0].id is not a provider id"},
		{"the zero UUID", `{"id":"00000000-0000-0000-0000-000000000000","health":"up"}`, "providers[0].id is not a provider id"},
		{"an id that is a number", `{"id":7,"health":"up"}`, "providers[0].id is not a provider id"},
		{"no health", `{` + id + `}`, "providers[0].health is missing"},
		{"health outside the two", `{` + id + `,"health":"degraded"}`, "providers[0].health is not one of up and down"},
		{"health in another case", `{` + id + `,"health":"Up"}`, "providers[0].health is not one of up and down"},
		{"a reason with a space", `{` + id + `,"health":"down","reason":"Auth Secret"}`, "providers[0].reason is not a reason token"},
		{"a reason of 64 characters", `{` + id + `,"health":"down","reason":"` + strings.Repeat("r", 64) + `"}`, "providers[0].reason is not a reason token"},
		{"a key of 43 characters", `{` + id + `,"health":"up","public_key":"` + userAccessStatusKey[1:] + `"}`, keyDetail},
		{"a key in the URL alphabet", `{` + id + `,"health":"up","public_key":"` + strings.Replace(userAccessStatusKey, "2", "-", 1) + `"}`, keyDetail},
		{"a key with set unused bits", `{` + id + `,"health":"up","public_key":"` + strings.Replace(userAccessStatusKey, "M=", "N=", 1) + `"}`, keyDetail},
		{"a key that is a number", `{` + id + `,"health":"up","public_key":1}`, keyDetail},
		{"1025 devices connected", `{` + id + `,"health":"up",` + key + `,"connected_devices":1025}`, devicesDetail},
		{"a negative device count", `{` + id + `,"health":"up",` + key + `,"connected_devices":-1}`, devicesDetail},
		{"a fractional device count", `{` + id + `,"health":"up",` + key + `,"connected_devices":1.5}`, devicesDetail},
		{"a device count that is a string", `{` + id + `,"health":"up",` + key + `,"connected_devices":"1"}`, devicesDetail},
		{"a down entry without reason", `{` + id + `,"health":"down"}`, "providers[0].reason is required while health is down"},
		{"a down entry with a null reason", `{` + id + `,"health":"down","reason":null}`, "providers[0].reason is required while health is down"},
		{"a down entry with a key", `{` + id + `,"health":"down","reason":"bind_failed",` + key + `}`, "providers[0].public_key is set while health is down"},
		{"a down entry with a device count", `{` + id + `,"health":"down","reason":"bind_failed","connected_devices":0}`, "providers[0].connected_devices is set while health is down"},
		{"an up entry with reason", `{` + id + `,"health":"up","reason":"bind_failed"}`, "providers[0].reason is set while health is up"},
		{"an unknown member", `{` + id + `,"health":"up","pid":4242}`, "providers[0] carries the unknown member pid"},
		{"two unknown members", `{` + id + `,"health":"up","zone":"a","kind":"wireguard"}`, "providers[0] carries the unknown member kind"},
		{"an unknown member outside the grammar", `{` + id + `,"health":"up","Pid":4242}`, "providers[0] carries a member UserAccessStatusReportProvider does not define"},
		{"a member in another case", `{"ID":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","health":"up"}`, "providers[0] carries a member UserAccessStatusReportProvider does not define"},
		{"an entry that is a string", `"x"`, "providers[0] is not an object"},
		{"an entry that is an array", `[]`, "providers[0] is not an object"},
		{"a null entry", `null`, "providers[0].id is missing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			putUserAccessStatusProblem(t, `{"state":"enabled","providers":[`+tt.entry+`]}`, "malformed_user_access_status", tt.detail)
		})
	}

	// The contract's own example of a detail: the fourth entry is named by
	// its index once the three before it pass.
	t.Run("the entry is named by its index", func(t *testing.T) {
		zero := 0
		entries := []userAccessStatusProvider{
			{ID: userAccessStatusProviderID(0), Health: "up", PublicKey: userAccessStatusKey, ConnectedDevices: &zero},
			{ID: userAccessStatusProviderID(1), Health: "down", Reason: "bind_failed"},
			{ID: userAccessStatusProviderID(2), Health: "up"},
			{ID: userAccessStatusProviderID(3), Health: "down"},
		}
		putUserAccessStatusProblem(t, userAccessStatusBody(t, "enabled", entries),
			"malformed_user_access_status", "providers[3].reason is required while health is down")
	})
}

// TestUserAccessStatus_InvalidReports refuses a report whose entries are each
// well formed but disagree with the state or with each other with
// invalid_user_access_status. An entry that is malformed as well answers
// malformed_user_access_status, since every entry passes the shape rules
// before the consistency rules run.
func TestUserAccessStatus_InvalidReports(t *testing.T) {
	const (
		a      = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","health":"down","reason":"bind_failed"}`
		aUpper = `{"id":"0190A8B8-A0C0-7A0A-8A0A-A0A0A0A0A0E1","health":"up"}`
		b      = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2","health":"up"}`
		bad    = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","health":"down"}`
	)
	tests := []struct {
		name, body, code, detail string
	}{
		{"an opted-out bridge with an entry", `{"state":"opted_out","providers":[` + a + `]}`, "invalid_user_access_status", "an opted-out bridge reports no providers"},
		{"two entries with one id", `{"state":"enabled","providers":[` + a + `,` + a + `]}`, "invalid_user_access_status", "providers[1].id repeats providers[0].id"},
		{"one id in two spellings", `{"state":"enabled","providers":[` + a + `,` + aUpper + `]}`, "invalid_user_access_status", "providers[1].id repeats providers[0].id"},
		{"a repeat after another entry", `{"state":"enabled","providers":[` + a + `,` + b + `,` + a + `]}`, "invalid_user_access_status", "providers[2].id repeats providers[0].id"},
		{"an opted-out bridge with a malformed entry", `{"state":"opted_out","providers":[` + bad + `]}`, "malformed_user_access_status", "providers[0].reason is required while health is down"},
		{"a repeat that is malformed", `{"state":"enabled","providers":[` + a + `,` + bad + `]}`, "malformed_user_access_status", "providers[1].reason is required while health is down"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			putUserAccessStatusProblem(t, tt.body, tt.code, tt.detail)
		})
	}
}

// TestUserAccessStatus_ProviderCeiling accepts 256 entries of the longest
// form, which fit the 64 KiB cap, and refuses a 257th entry.
func TestUserAccessStatus_ProviderCeiling(t *testing.T) {
	longest := func(n int) []userAccessStatusProvider {
		ceiling := 1024
		entries := make([]userAccessStatusProvider, n)
		for i := range entries {
			entries[i] = userAccessStatusProvider{ID: userAccessStatusProviderID(i), Health: "up", PublicKey: userAccessStatusKey, ConnectedDevices: &ceiling}
		}
		return entries
	}

	t.Run("256 entries are accepted", func(t *testing.T) {
		_, ts := newTestServer(t)
		body := userAccessStatusBody(t, "enabled", longest(256))
		if len(body) > 64<<10 {
			t.Fatalf("256 entries take %d bytes, more than the 64 KiB cap", len(body))
		}
		resp := putUserAccessStatus(t, ts.URL, body)
		defer resp.Body.Close()
		decodeUserAccessStatusReceipt(t, resp)
		if a := getAssertions(t, ts.URL); a.UserAccessStatusCount != 1 {
			t.Errorf("user_access_status_count = %d, want 1", a.UserAccessStatusCount)
		}
	})

	t.Run("257 entries are refused", func(t *testing.T) {
		putUserAccessStatusProblem(t, userAccessStatusBody(t, "enabled", longest(257)),
			"malformed_user_access_status", "providers carries more than 256 entries")
	})
}

// The 64 KiB cap is inclusive and exact, and it is judged before the decode.
func TestUserAccessStatus_BodyCap(t *testing.T) {
	const capBytes = 64 << 10
	padded := func(n int) string {
		body := userAccessStatusContractExample
		return body + strings.Repeat(" ", n-len(body))
	}

	t.Run("exactly 64 KiB is accepted", func(t *testing.T) {
		_, ts := newTestServer(t)
		resp := putUserAccessStatus(t, ts.URL, padded(capBytes))
		defer resp.Body.Close()
		decodeUserAccessStatusReceipt(t, resp)
		if a := getAssertions(t, ts.URL); a.UserAccessStatusCount != 1 {
			t.Errorf("user_access_status_count = %d, want 1", a.UserAccessStatusCount)
		}
	})

	for _, tt := range []struct {
		name string
		body string
	}{
		{"one byte more is refused", padded(capBytes + 1)},
		{"the cap is judged before the decode", strings.Repeat("x", capBytes+1)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := putUserAccessStatus(t, ts.URL, tt.body)
			defer resp.Body.Close()
			if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
				t.Errorf("Cache-Control = %q, want %q", cc, "no-store")
			}
			assertProblem(t, resp, http.StatusRequestEntityTooLarge, "user_access_status_body_too_large")
			if a := getAssertions(t, ts.URL); a.UserAccessStatusCount != 0 {
				t.Errorf("user_access_status_count = %d, want 0", a.UserAccessStatusCount)
			}
		})
	}
}

// The body is captured under user-access-status before it is judged, so the
// last report reads back whether the mock accepted it or not. Before any
// report there is nothing to read.
func TestUserAccessStatus_CapturesRequestBody(t *testing.T) {
	_, ts := newTestServer(t)

	none, err := http.Get(ts.URL + "/test/last-request/user-access-status")
	if err != nil {
		t.Fatalf("GET last-request/user-access-status: %v", err)
	}
	none.Body.Close()
	if none.StatusCode != http.StatusNotFound {
		t.Errorf("before any report: status = %d, want %d", none.StatusCode, http.StatusNotFound)
	}

	for _, tt := range []struct {
		body string
		want int
	}{
		{userAccessStatusContractExample, http.StatusOK},
		{`{"state":"opted_out"}`, http.StatusOK},
		{`{"state":"paused"}`, http.StatusBadRequest},
	} {
		resp := putUserAccessStatus(t, ts.URL, tt.body)
		resp.Body.Close()
		if resp.StatusCode != tt.want {
			t.Errorf("PUT %s: status = %d, want %d", tt.body, resp.StatusCode, tt.want)
		}
		if got := string(getCapturedBody(t, ts.URL, "user-access-status")); got != tt.body {
			t.Errorf("captured body = %s, want %s", got, tt.body)
		}
	}
}

func TestUserAccessStatus_WrongMethod_Returns405(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doRequest(t, method, ts.URL+userAccessStatusPath, userAccessStatusContractExample)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
			}
			if a := getAssertions(t, ts.URL); a.UserAccessStatusCount != 0 {
				t.Errorf("user_access_status_count = %d, want 0", a.UserAccessStatusCount)
			}
		})
	}
}

// The route sits behind the bearer-envelope gate like every node route: a
// report without the envelope, or with any other credential, is a 401
// unauthorized that reaches neither the handler nor its counter.
func TestUserAccessStatus_RequiresBearerEnvelope(t *testing.T) {
	tests := []struct {
		name   string
		header string
	}{
		{"no header", ""},
		{"wrong credential", "Bearer wrong-token-value"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := mockapi.New()
			ts := httptest.NewServer(srv.Handler())
			t.Cleanup(ts.Close)

			req, err := http.NewRequest(http.MethodPut, ts.URL+userAccessStatusPath, strings.NewReader(userAccessStatusContractExample))
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Header.Set("Content-Type", "application/json")
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("PUT user-access-status: %v", err)
			}
			defer resp.Body.Close()
			assertProblem(t, resp, http.StatusUnauthorized, "unauthorized")

			a := srv.Assertions()
			if a.UnauthorizedCount != 1 {
				t.Errorf("unauthorized_count = %d, want 1", a.UnauthorizedCount)
			}
			if a.UserAccessStatusCount != 0 {
				t.Errorf("user_access_status_count = %d, want 0", a.UserAccessStatusCount)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Site-to-site status report endpoint (issue #212)
// ---------------------------------------------------------------------------

// siteToSiteStatusPath is PUT /v1/nodes/{mockNode}/site-to-site-status.
const siteToSiteStatusPath = "/v1/nodes/" + testMockNodeID + "/site-to-site-status"

// siteToSiteStatusContractExample is the two-entry example of the agent
// contract (plexsphere/plexsphere@4935e06 docs/reference/api/plexd-agent-contract.md,
// "Site-to-site status").
const siteToSiteStatusContractExample = `{
  "state": "enabled",
  "tunnels": [
    { "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", "health": "up",
      "public_key": "hT2bUq7k3mS0eQ4vJ9xR1nC6pW8aL5dF2gH7jK0zY3M=", "established": true },
    { "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2", "health": "down", "reason": "kind_not_served" }
  ]
}`

// siteToSiteStatusKey is the public key of the contract's example, a valid
// WireGuard public key in standard base64.
const siteToSiteStatusKey = "hT2bUq7k3mS0eQ4vJ9xR1nC6pW8aL5dF2gH7jK0zY3M="

// siteToSiteStatusTunnel is one tunnel entry in the shape plexd sends it:
// reason only while down, established exactly while up and sent as false
// when the remote site does not answer, and public_key only for a wireguard
// tunnel that is up.
type siteToSiteStatusTunnel struct {
	ID          string `json:"id"`
	Health      string `json:"health"`
	Reason      string `json:"reason,omitempty"`
	Established *bool  `json:"established,omitempty"`
	PublicKey   string `json:"public_key,omitempty"`
}

// siteToSiteStatusBody renders a report of state and entries, without a
// tunnels member when there are no entries.
func siteToSiteStatusBody(t *testing.T, state string, entries []siteToSiteStatusTunnel) string {
	t.Helper()
	data, err := json.Marshal(struct {
		State   string                   `json:"state"`
		Tunnels []siteToSiteStatusTunnel `json:"tunnels,omitempty"`
	}{state, entries})
	if err != nil {
		t.Fatalf("marshal site-to-site status report: %v", err)
	}
	return string(data)
}

// siteToSiteStatusTunnelID returns a canonical tunnel id for the n-th entry.
func siteToSiteStatusTunnelID(n int) string {
	return fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-%012x", n+1)
}

// putSiteToSiteStatus sends body to the site-to-site status route and
// returns the answer.
func putSiteToSiteStatus(t *testing.T, baseURL, body string) *http.Response {
	t.Helper()
	return doRequest(t, http.MethodPut, baseURL+siteToSiteStatusPath, body)
}

// decodeSiteToSiteStatusReceipt strict-decodes a 200 site-to-site status
// answer and returns its accepted_at.
func decodeSiteToSiteStatusReceipt(t *testing.T, resp *http.Response) time.Time {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, http.StatusOK, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/json")
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want %q", cc, "no-store")
	}
	var receipt struct {
		AcceptedAt *time.Time `json:"accepted_at"`
	}
	dec := json.NewDecoder(resp.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&receipt); err != nil {
		t.Fatalf("decode receipt: %v", err)
	}
	if receipt.AcceptedAt == nil {
		t.Fatal("receipt carries no accepted_at")
	}
	return *receipt.AcceptedAt
}

// putSiteToSiteStatusProblem sends body to a fresh mock and requires a 400
// problem with code and detail, the no-store directive and the route as its
// instance, and that the refusal was not counted.
func putSiteToSiteStatusProblem(t *testing.T, body, code, detail string) {
	t.Helper()
	_, ts := newTestServer(t)
	resp := putSiteToSiteStatus(t, ts.URL, body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		got, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, http.StatusBadRequest, got)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/problem+json")
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want %q", cc, "no-store")
	}
	var problem map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if problem["code"] != code || problem["detail"] != detail {
		t.Errorf("problem = %v %q, want %s %q", problem["code"], problem["detail"], code, detail)
	}
	if problem["instance"] != siteToSiteStatusPath {
		t.Errorf("instance = %v, want %q", problem["instance"], siteToSiteStatusPath)
	}
	if a := getAssertions(t, ts.URL); a.SiteToSiteStatusCount != 0 {
		t.Errorf("site_to_site_status_count = %d after a refusal, want 0", a.SiteToSiteStatusCount)
	}
}

// TestSiteToSiteStatus_AcceptsTheContractExample sends the contract's
// example as it is printed: a 200 with a fresh accepted_at in UTC, the body
// captured as sent, and one count.
func TestSiteToSiteStatus_AcceptsTheContractExample(t *testing.T) {
	_, ts := newTestServer(t)
	before := time.Now().UTC()
	resp := putSiteToSiteStatus(t, ts.URL, siteToSiteStatusContractExample)
	defer resp.Body.Close()
	acceptedAt := decodeSiteToSiteStatusReceipt(t, resp)
	after := time.Now().UTC()

	if acceptedAt.Before(before) || acceptedAt.After(after) {
		t.Errorf("accepted_at = %v, want between %v and %v", acceptedAt, before, after)
	}
	if acceptedAt.Location() != time.UTC {
		t.Errorf("accepted_at = %v, want UTC", acceptedAt)
	}
	if got := string(getCapturedBody(t, ts.URL, "site-to-site-status")); got != siteToSiteStatusContractExample {
		t.Errorf("captured body = %s, want the example as sent", got)
	}
	if a := getAssertions(t, ts.URL); a.SiteToSiteStatusCount != 1 {
		t.Errorf("site_to_site_status_count = %d, want 1", a.SiteToSiteStatusCount)
	}
}

// TestSiteToSiteStatus_AcceptsEveryValidShape sends one report of each shape
// the contract allows: both states without entries, an absent, null and
// empty tunnels alike, an up entry whose remote site does not answer, an up
// entry without public_key as an ipsec or openvpn tunnel sends it, members
// sent as null where omitting them is allowed, and an id in upper case. Each
// one is answered 200 and counted.
func TestSiteToSiteStatus_AcceptsEveryValidShape(t *testing.T) {
	yes, no := true, false
	const id = `"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1"`
	tests := []struct {
		name, body string
	}{
		{"enabled without tunnels", `{"state":"enabled"}`},
		{"enabled with null tunnels", `{"state":"enabled","tunnels":null}`},
		{"enabled with no entry", `{"state":"enabled","tunnels":[]}`},
		{"opted out", `{"state":"opted_out"}`},
		{"opted out with null tunnels", `{"state":"opted_out","tunnels":null}`},
		{"opted out with no entry", `{"state":"opted_out","tunnels":[]}`},
		{"a remote site that does not answer", siteToSiteStatusBody(t, "enabled", []siteToSiteStatusTunnel{
			{ID: siteToSiteStatusTunnelID(0), Health: "up", Established: &no, PublicKey: siteToSiteStatusKey},
		})},
		{"an ipsec tunnel that is up", siteToSiteStatusBody(t, "enabled", []siteToSiteStatusTunnel{
			{ID: siteToSiteStatusTunnelID(0), Health: "up", Established: &yes},
		})},
		{"every kind of entry", siteToSiteStatusBody(t, "enabled", []siteToSiteStatusTunnel{
			{ID: siteToSiteStatusTunnelID(0), Health: "up", Established: &yes, PublicKey: siteToSiteStatusKey},
			{ID: siteToSiteStatusTunnelID(1), Health: "down", Reason: "bind_failed"},
			{ID: siteToSiteStatusTunnelID(2), Health: "up", Established: &no},
			{ID: siteToSiteStatusTunnelID(3), Health: "down", Reason: "remote_host_unresolved"},
		})},
		{"a reason of 63 characters", siteToSiteStatusBody(t, "enabled", []siteToSiteStatusTunnel{
			{ID: siteToSiteStatusTunnelID(0), Health: "down", Reason: "r" + strings.Repeat("_9", 31)},
		})},
		{"an up entry with a null reason", `{"state":"enabled","tunnels":[{` + id + `,"health":"up","established":false,"reason":null}]}`},
		{"a down entry with null up members", `{"state":"enabled","tunnels":[{` + id + `,"health":"down","reason":"client_missing","established":null,"public_key":null}]}`},
		{"an id in upper case", `{"state":"enabled","tunnels":[{"id":"0190A8B8-A0C0-7A0A-8A0A-A0A0A0A0A0E1","health":"up","established":true}]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := putSiteToSiteStatus(t, ts.URL, tt.body)
			defer resp.Body.Close()
			decodeSiteToSiteStatusReceipt(t, resp)
			if a := getAssertions(t, ts.URL); a.SiteToSiteStatusCount != 1 {
				t.Errorf("site_to_site_status_count = %d, want 1", a.SiteToSiteStatusCount)
			}
		})
	}
}

// TestSiteToSiteStatus_DenialTaxonomy walks the refusals of the report as a
// whole, each malformed_site_to_site_status. What the JSON decoder refuses
// carries the control plane's one fixed detail, which quotes nothing of the
// body; a missing or null state, a null body among them, and a state outside
// the two carry the contract's sentences.
func TestSiteToSiteStatus_DenialTaxonomy(t *testing.T) {
	const (
		decodeDetail  = "request body is not a valid site-to-site status report; it carries only state and tunnels"
		missingDetail = "state is missing"
		outsideDetail = "state is not one of enabled and opted_out"
	)
	tests := []struct {
		name, body, detail string
	}{
		{"empty body", "", decodeDetail},
		{"empty object", `{}`, missingDetail},
		{"state null", `{"state":null}`, missingDetail},
		{"tunnels without state", `{"tunnels":[]}`, missingDetail},
		{"null body", "null", missingDetail},
		{"state outside the two", `{"state":"paused"}`, outsideDetail},
		{"empty state", `{"state":""}`, outsideDetail},
		{"state in another case", `{"state":"Enabled"}`, outsideDetail},
		{"an unknown member", `{"state":"enabled","tunnel":[]}`, decodeDetail},
		{"the user access member", `{"state":"enabled","providers":[]}`, decodeDetail},
		{"tunnels of the wrong type", `{"state":"enabled","tunnels":{}}`, decodeDetail},
		{"state of the wrong type", `{"state":true}`, decodeDetail},
		{"data after the report", `{"state":"enabled"}{}`, decodeDetail},
		{"not json", "not-json", decodeDetail},
		{"an array", `[{"state":"enabled"}]`, decodeDetail},
		{"a string", `"enabled"`, decodeDetail},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			putSiteToSiteStatusProblem(t, tt.body, "malformed_site_to_site_status", tt.detail)
		})
	}
}

// TestSiteToSiteStatus_MalformedTunnelEntries refuses an entry whose member
// breaks its own rule or the presence rules of its health with
// malformed_site_to_site_status and a detail that names the entry by index
// and the member, and never a value of the body.
func TestSiteToSiteStatus_MalformedTunnelEntries(t *testing.T) {
	const id = `"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1"`
	const key = `"public_key":"` + siteToSiteStatusKey + `"`
	const keyDetail = "tunnels[0].public_key is not a WireGuard public key of 44 characters of standard base64"
	const establishedDetail = "tunnels[0].established is not a boolean"
	tests := []struct {
		name, entry, detail string
	}{
		{"no id", `{"health":"up","established":true}`, "tunnels[0].id is missing"},
		{"a null id", `{"id":null,"health":"up","established":true}`, "tunnels[0].id is missing"},
		{"id x", `{"id":"x","health":"up","established":true}`, "tunnels[0].id is not a tunnel id"},
		{"the zero UUID", `{"id":"00000000-0000-0000-0000-000000000000","health":"up","established":true}`, "tunnels[0].id is not a tunnel id"},
		{"an id that is a number", `{"id":7,"health":"up","established":true}`, "tunnels[0].id is not a tunnel id"},
		{"no health", `{` + id + `}`, "tunnels[0].health is missing"},
		{"health outside the two", `{` + id + `,"health":"degraded"}`, "tunnels[0].health is not one of up and down"},
		{"health in another case", `{` + id + `,"health":"Up","established":true}`, "tunnels[0].health is not one of up and down"},
		{"a reason with a space", `{` + id + `,"health":"down","reason":"Kind Not Served"}`, "tunnels[0].reason is not a reason token"},
		{"a reason of 64 characters", `{` + id + `,"health":"down","reason":"` + strings.Repeat("r", 64) + `"}`, "tunnels[0].reason is not a reason token"},
		{"an established that is a string", `{` + id + `,"health":"up","established":"yes"}`, establishedDetail},
		{"an established that is a number", `{` + id + `,"health":"up","established":1}`, establishedDetail},
		{"a key of 43 characters", `{` + id + `,"health":"up","established":true,"public_key":"` + siteToSiteStatusKey[1:] + `"}`, keyDetail},
		{"a key in the URL alphabet", `{` + id + `,"health":"up","established":true,"public_key":"` + strings.Replace(siteToSiteStatusKey, "2", "-", 1) + `"}`, keyDetail},
		{"a key with set unused bits", `{` + id + `,"health":"up","established":true,"public_key":"` + strings.Replace(siteToSiteStatusKey, "M=", "N=", 1) + `"}`, keyDetail},
		{"a key that is a number", `{` + id + `,"health":"up","established":true,"public_key":1}`, keyDetail},
		{"a down entry without reason", `{` + id + `,"health":"down"}`, "tunnels[0].reason is required while health is down"},
		{"a down entry with a null reason", `{` + id + `,"health":"down","reason":null}`, "tunnels[0].reason is required while health is down"},
		{"a down entry with a key", `{` + id + `,"health":"down","reason":"bind_failed",` + key + `}`, "tunnels[0].public_key is set while health is down"},
		{"a down entry with established", `{` + id + `,"health":"down","reason":"bind_failed","established":false}`, "tunnels[0].established is set while health is down"},
		{"a down entry with established true", `{` + id + `,"health":"down","reason":"bind_failed","established":true}`, "tunnels[0].established is set while health is down"},
		{"an up entry with reason", `{` + id + `,"health":"up","established":true,"reason":"bind_failed"}`, "tunnels[0].reason is set while health is up"},
		{"an up entry without established", `{` + id + `,"health":"up",` + key + `}`, "tunnels[0].established is required while health is up"},
		{"an up entry with a null established", `{` + id + `,"health":"up","established":null}`, "tunnels[0].established is required while health is up"},
		{"an unknown member", `{` + id + `,"health":"up","established":true,"pid":4242}`, "tunnels[0] carries the unknown member pid"},
		{"two unknown members", `{` + id + `,"health":"up","established":true,"zone":"a","kind":"wireguard"}`, "tunnels[0] carries the unknown member kind"},
		{"a user access member", `{` + id + `,"health":"up","established":true,"connected_devices":0}`, "tunnels[0] carries the unknown member connected_devices"},
		{"an unknown member outside the grammar", `{` + id + `,"health":"up","established":true,"Pid":4242}`, "tunnels[0] carries a member SiteToSiteStatusReportTunnel does not define"},
		{"a member in another case", `{"ID":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","health":"up","established":true}`, "tunnels[0] carries a member SiteToSiteStatusReportTunnel does not define"},
		{"an entry that is a string", `"x"`, "tunnels[0] is not an object"},
		{"an entry that is an array", `[]`, "tunnels[0] is not an object"},
		{"a null entry", `null`, "tunnels[0].id is missing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			putSiteToSiteStatusProblem(t, `{"state":"enabled","tunnels":[`+tt.entry+`]}`, "malformed_site_to_site_status", tt.detail)
		})
	}

	// The contract's own example of a detail: the fourth entry is named by
	// its index once the three before it pass.
	t.Run("the entry is named by its index", func(t *testing.T) {
		yes, no := true, false
		entries := []siteToSiteStatusTunnel{
			{ID: siteToSiteStatusTunnelID(0), Health: "up", Established: &yes, PublicKey: siteToSiteStatusKey},
			{ID: siteToSiteStatusTunnelID(1), Health: "down", Reason: "bind_failed"},
			{ID: siteToSiteStatusTunnelID(2), Health: "up", Established: &no},
			{ID: siteToSiteStatusTunnelID(3), Health: "down"},
		}
		putSiteToSiteStatusProblem(t, siteToSiteStatusBody(t, "enabled", entries),
			"malformed_site_to_site_status", "tunnels[3].reason is required while health is down")
	})
}

// TestSiteToSiteStatus_InvalidReports refuses a report whose entries are
// each well formed but disagree with the state or with each other with
// invalid_site_to_site_status. An entry that is malformed as well answers
// malformed_site_to_site_status, since every entry passes the shape rules
// before the consistency rules run.
func TestSiteToSiteStatus_InvalidReports(t *testing.T) {
	const (
		a      = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","health":"down","reason":"bind_failed"}`
		aUpper = `{"id":"0190A8B8-A0C0-7A0A-8A0A-A0A0A0A0A0E1","health":"up","established":false}`
		b      = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2","health":"up","established":true}`
		bad    = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","health":"down"}`
	)
	tests := []struct {
		name, body, code, detail string
	}{
		{"an opted-out bridge with an entry", `{"state":"opted_out","tunnels":[` + a + `]}`, "invalid_site_to_site_status", "an opted-out bridge reports no tunnels"},
		{"two entries with one id", `{"state":"enabled","tunnels":[` + a + `,` + a + `]}`, "invalid_site_to_site_status", "tunnels[1].id repeats tunnels[0].id"},
		{"one id in two spellings", `{"state":"enabled","tunnels":[` + a + `,` + aUpper + `]}`, "invalid_site_to_site_status", "tunnels[1].id repeats tunnels[0].id"},
		{"a repeat after another entry", `{"state":"enabled","tunnels":[` + a + `,` + b + `,` + a + `]}`, "invalid_site_to_site_status", "tunnels[2].id repeats tunnels[0].id"},
		{"an opted-out bridge with a malformed entry", `{"state":"opted_out","tunnels":[` + bad + `]}`, "malformed_site_to_site_status", "tunnels[0].reason is required while health is down"},
		{"a repeat that is malformed", `{"state":"enabled","tunnels":[` + a + `,` + bad + `]}`, "malformed_site_to_site_status", "tunnels[1].reason is required while health is down"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			putSiteToSiteStatusProblem(t, tt.body, tt.code, tt.detail)
		})
	}
}

// TestSiteToSiteStatus_TunnelCeiling accepts 256 entries of the longest
// form, which fit the 64 KiB cap, and refuses a 257th entry.
func TestSiteToSiteStatus_TunnelCeiling(t *testing.T) {
	longest := func(n int) []siteToSiteStatusTunnel {
		no := false
		entries := make([]siteToSiteStatusTunnel, n)
		for i := range entries {
			entries[i] = siteToSiteStatusTunnel{ID: siteToSiteStatusTunnelID(i), Health: "up", Established: &no, PublicKey: siteToSiteStatusKey}
		}
		return entries
	}

	t.Run("256 entries are accepted", func(t *testing.T) {
		_, ts := newTestServer(t)
		body := siteToSiteStatusBody(t, "enabled", longest(256))
		if len(body) > 64<<10 {
			t.Fatalf("256 entries take %d bytes, more than the 64 KiB cap", len(body))
		}
		resp := putSiteToSiteStatus(t, ts.URL, body)
		defer resp.Body.Close()
		decodeSiteToSiteStatusReceipt(t, resp)
		if a := getAssertions(t, ts.URL); a.SiteToSiteStatusCount != 1 {
			t.Errorf("site_to_site_status_count = %d, want 1", a.SiteToSiteStatusCount)
		}
	})

	t.Run("257 entries are refused", func(t *testing.T) {
		putSiteToSiteStatusProblem(t, siteToSiteStatusBody(t, "enabled", longest(257)),
			"malformed_site_to_site_status", "tunnels carries more than 256 entries")
	})
}

// The 64 KiB cap is inclusive and exact, and it is judged before the decode.
func TestSiteToSiteStatus_BodyCap(t *testing.T) {
	const capBytes = 64 << 10
	padded := func(n int) string {
		body := siteToSiteStatusContractExample
		return body + strings.Repeat(" ", n-len(body))
	}

	t.Run("exactly 64 KiB is accepted", func(t *testing.T) {
		_, ts := newTestServer(t)
		resp := putSiteToSiteStatus(t, ts.URL, padded(capBytes))
		defer resp.Body.Close()
		decodeSiteToSiteStatusReceipt(t, resp)
		if a := getAssertions(t, ts.URL); a.SiteToSiteStatusCount != 1 {
			t.Errorf("site_to_site_status_count = %d, want 1", a.SiteToSiteStatusCount)
		}
	})

	for _, tt := range []struct {
		name string
		body string
	}{
		{"one byte more is refused", padded(capBytes + 1)},
		{"the cap is judged before the decode", strings.Repeat("x", capBytes+1)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := putSiteToSiteStatus(t, ts.URL, tt.body)
			defer resp.Body.Close()
			if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
				t.Errorf("Cache-Control = %q, want %q", cc, "no-store")
			}
			assertProblem(t, resp, http.StatusRequestEntityTooLarge, "site_to_site_status_body_too_large")
			if a := getAssertions(t, ts.URL); a.SiteToSiteStatusCount != 0 {
				t.Errorf("site_to_site_status_count = %d, want 0", a.SiteToSiteStatusCount)
			}
		})
	}
}

// The body is captured under site-to-site-status before it is judged, so
// the last report reads back whether the mock accepted it or not. Before any
// report there is nothing to read.
func TestSiteToSiteStatus_CapturesRequestBody(t *testing.T) {
	_, ts := newTestServer(t)

	none, err := http.Get(ts.URL + "/test/last-request/site-to-site-status")
	if err != nil {
		t.Fatalf("GET last-request/site-to-site-status: %v", err)
	}
	none.Body.Close()
	if none.StatusCode != http.StatusNotFound {
		t.Errorf("before any report: status = %d, want %d", none.StatusCode, http.StatusNotFound)
	}

	for _, tt := range []struct {
		body string
		want int
	}{
		{siteToSiteStatusContractExample, http.StatusOK},
		{`{"state":"opted_out"}`, http.StatusOK},
		{`{"state":"paused"}`, http.StatusBadRequest},
	} {
		resp := putSiteToSiteStatus(t, ts.URL, tt.body)
		resp.Body.Close()
		if resp.StatusCode != tt.want {
			t.Errorf("PUT %s: status = %d, want %d", tt.body, resp.StatusCode, tt.want)
		}
		if got := string(getCapturedBody(t, ts.URL, "site-to-site-status")); got != tt.body {
			t.Errorf("captured body = %s, want %s", got, tt.body)
		}
	}
}

func TestSiteToSiteStatus_WrongMethod_Returns405(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doRequest(t, method, ts.URL+siteToSiteStatusPath, siteToSiteStatusContractExample)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
			}
			if a := getAssertions(t, ts.URL); a.SiteToSiteStatusCount != 0 {
				t.Errorf("site_to_site_status_count = %d, want 0", a.SiteToSiteStatusCount)
			}
		})
	}
}

// The route sits behind the bearer-envelope gate like every node route: a
// report without the envelope, or with any other credential, is a 401
// unauthorized that reaches neither the handler nor its counter.
func TestSiteToSiteStatus_RequiresBearerEnvelope(t *testing.T) {
	tests := []struct {
		name   string
		header string
	}{
		{"no header", ""},
		{"wrong credential", "Bearer wrong-token-value"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := mockapi.New()
			ts := httptest.NewServer(srv.Handler())
			t.Cleanup(ts.Close)

			req, err := http.NewRequest(http.MethodPut, ts.URL+siteToSiteStatusPath, strings.NewReader(siteToSiteStatusContractExample))
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Header.Set("Content-Type", "application/json")
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("PUT site-to-site-status: %v", err)
			}
			defer resp.Body.Close()
			assertProblem(t, resp, http.StatusUnauthorized, "unauthorized")

			a := srv.Assertions()
			if a.UnauthorizedCount != 1 {
				t.Errorf("unauthorized_count = %d, want 1", a.UnauthorizedCount)
			}
			if a.SiteToSiteStatusCount != 0 {
				t.Errorf("site_to_site_status_count = %d, want 0", a.SiteToSiteStatusCount)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Execution callback endpoint (issue #22)
// ---------------------------------------------------------------------------

// execCallbackURL builds POST /v1/nodes/{mockNode}/executions/{eid}.
func execCallbackURL(baseURL, eid string) string {
	return baseURL + "/v1/nodes/" + testMockNodeID + "/executions/" + eid
}

// postExecCallback posts one execution callback body and returns the response.
func postExecCallback(t *testing.T, baseURL, eid, body string) *http.Response {
	t.Helper()
	return doRequest(t, http.MethodPost, execCallbackURL(baseURL, eid), body)
}

// declareExecUpload drives eid through ack→started→declare and returns the
// one-time presigned upload URL minted by the declaring callback.
func declareExecUpload(t *testing.T, baseURL, eid string, declaredBytes int) string {
	t.Helper()
	for _, body := range []string{`{"status":"ack"}`, `{"status":"started"}`} {
		resp := postExecCallback(t, baseURL, eid, body)
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			t.Fatalf("declareExecUpload %s: setup status = %d, want %d", eid, resp.StatusCode, http.StatusOK)
		}
		resp.Body.Close()
	}
	resp := postExecCallback(t, baseURL, eid, fmt.Sprintf(`{"status":"started","declared_output_bytes":%d}`, declaredBytes))
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		t.Fatalf("declareExecUpload %s: declare status = %d, want %d", eid, resp.StatusCode, http.StatusOK)
	}
	var cr api.ExecutionCallbackResponse
	if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
		resp.Body.Close()
		t.Fatalf("declareExecUpload %s: decode: %v", eid, err)
	}
	resp.Body.Close()
	if cr.OutputUploadURL == "" {
		t.Fatalf("declareExecUpload %s: output_upload_url is empty", eid)
	}
	return cr.OutputUploadURL
}

func TestExecutionCallback_AckStartedSucceededInline(t *testing.T) {
	_, ts := newTestServer(t)
	const eid = "exec-flow-001"

	steps := []struct {
		body   string
		status string
	}{
		{`{"status":"ack"}`, "ack"},
		{`{"status":"started"}`, "started"},
		{fmt.Sprintf(`{"status":"succeeded","exit_code":0,"output":{"inline":%q}}`, base64.StdEncoding.EncodeToString([]byte("done"))), "succeeded"},
	}
	for _, step := range steps {
		resp := postExecCallback(t, ts.URL, eid, step.body)
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			t.Fatalf("status %q: got %d, want %d", step.status, resp.StatusCode, http.StatusOK)
		}
		var cr api.ExecutionCallbackResponse
		if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
			resp.Body.Close()
			t.Fatalf("decode %q: %v", step.status, err)
		}
		resp.Body.Close()
		if cr.Status != step.status {
			t.Errorf("status = %q, want %q", cr.Status, step.status)
		}
	}

	if a := getAssertions(t, ts.URL); a.ExecutionCallbackCount != 3 {
		t.Errorf("execution_callback_count = %d, want 3", a.ExecutionCallbackCount)
	}

	// The last captured body is the succeeded callback.
	captured := getCapturedBody(t, ts.URL, "execution_callback")
	if !bytes.Contains(captured, []byte(`"succeeded"`)) {
		t.Errorf("captured execution_callback = %s, want the succeeded callback", captured)
	}
}

func TestExecutionCallback_IllegalTransitions(t *testing.T) {
	tests := []struct {
		name  string
		setup []string
		jump  string
	}{
		{"absent_to_started", nil, `{"status":"started"}`},
		{"absent_to_succeeded", nil, `{"status":"succeeded"}`},
		{"ack_to_succeeded", []string{`{"status":"ack"}`}, `{"status":"succeeded"}`},
		{"ack_to_failed", []string{`{"status":"ack"}`}, `{"status":"failed"}`},
		{"ack_to_cancelled", []string{`{"status":"ack"}`}, `{"status":"cancelled"}`},
		{"ack_to_ack", []string{`{"status":"ack"}`}, `{"status":"ack"}`},
		{"started_to_ack", []string{`{"status":"ack"}`, `{"status":"started"}`}, `{"status":"ack"}`},
		{"plain_started_to_started", []string{`{"status":"ack"}`, `{"status":"started"}`}, `{"status":"started"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			eid := "exec-" + tt.name
			for i, body := range tt.setup {
				resp := postExecCallback(t, ts.URL, eid, body)
				if resp.StatusCode != http.StatusOK {
					resp.Body.Close()
					t.Fatalf("setup #%d: status = %d, want %d", i, resp.StatusCode, http.StatusOK)
				}
				resp.Body.Close()
			}
			resp := postExecCallback(t, ts.URL, eid, tt.jump)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusConflict {
				t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusConflict)
			}
			if code := problemCode(t, resp); code != "invalid_state_transition" {
				t.Errorf("code = %q, want %q", code, "invalid_state_transition")
			}
		})
	}
}

func TestExecutionCallback_TerminalIsFinal(t *testing.T) {
	tests := []struct {
		name string
		next string
	}{
		{"then_started", `{"status":"started"}`},
		{"then_succeeded", `{"status":"succeeded"}`},
		{"then_failed", `{"status":"failed"}`},
		{"then_ack", `{"status":"ack"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			eid := "exec-term-" + tt.name
			// Drive to a terminal state: ack→started→succeeded.
			for _, body := range []string{`{"status":"ack"}`, `{"status":"started"}`, `{"status":"succeeded"}`} {
				resp := postExecCallback(t, ts.URL, eid, body)
				resp.Body.Close()
			}
			resp := postExecCallback(t, ts.URL, eid, tt.next)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusConflict {
				t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusConflict)
			}
			if code := problemCode(t, resp); code != "execution_already_terminal" {
				t.Errorf("code = %q, want %q", code, "execution_already_terminal")
			}
		})
	}
}

func TestExecutionCallback_ForeignNodeID_Returns403(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPost, ts.URL+"/v1/nodes/foreign-node/executions/exec-1", `{"status":"ack"}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusForbidden)
	}
	if code := problemCode(t, resp); code != "nsk_node_mismatch" {
		t.Errorf("code = %q, want %q", code, "nsk_node_mismatch")
	}
}

func TestExecutionCallback_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(execCallbackURL(ts.URL, "exec-1"))
	if err != nil {
		t.Fatalf("GET execution callback: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

func TestExecutionCallback_OverCeilingUploadFlow(t *testing.T) {
	_, ts := newTestServer(t)
	const eid = "exec-upload-001"
	output := []byte(strings.Repeat("x", 20000)) // over the 16 KiB inline ceiling
	sum := sha256.Sum256(output)
	sha := fmt.Sprintf("%x", sum[:])

	// ack → started → declare mints the presigned URL.
	uploadURL := declareExecUpload(t, ts.URL, eid, len(output))
	u, err := url.Parse(uploadURL)
	if err != nil {
		t.Fatalf("parse upload url: %v", err)
	}
	if u.Path != "/exec-output/"+eid {
		t.Errorf("upload url path = %q, want %q", u.Path, "/exec-output/"+eid)
	}

	// PUT the bytes → 200, execution_upload_count = 1.
	put := doRequest(t, http.MethodPut, uploadURL, string(output))
	if put.StatusCode != http.StatusOK {
		put.Body.Close()
		t.Fatalf("PUT upload status = %d, want %d", put.StatusCode, http.StatusOK)
	}
	put.Body.Close()
	if a := getAssertions(t, ts.URL); a.ExecutionUploadCount != 1 {
		t.Errorf("execution_upload_count = %d, want 1", a.ExecutionUploadCount)
	}

	// Terminal callback with the matching object_key + sha256 → 200.
	term := postExecCallback(t, ts.URL, eid, fmt.Sprintf(`{"status":"succeeded","output":{"object_key":"exec-output/%s","sha256":%q}}`, eid, sha))
	defer term.Body.Close()
	if term.StatusCode != http.StatusOK {
		t.Fatalf("terminal status = %d, want %d", term.StatusCode, http.StatusOK)
	}
}

func TestExecOutputUpload_Errors(t *testing.T) {
	_, ts := newTestServer(t)
	const eid = "exec-upload-errs"
	output := []byte(strings.Repeat("y", 18000))

	uploadURL := declareExecUpload(t, ts.URL, eid, len(output))

	// Unknown token → 404.
	unknown := doRequest(t, http.MethodPut, ts.URL+"/exec-output/"+eid+"?token=nope", "data")
	if unknown.StatusCode != http.StatusNotFound {
		unknown.Body.Close()
		t.Fatalf("unknown token status = %d, want %d", unknown.StatusCode, http.StatusNotFound)
	}
	unknown.Body.Close()

	// A body larger than declared → 413 (the token stays unused).
	over := doRequest(t, http.MethodPut, uploadURL, string(output)+"z")
	if over.StatusCode != http.StatusRequestEntityTooLarge {
		over.Body.Close()
		t.Fatalf("over-declared status = %d, want %d", over.StatusCode, http.StatusRequestEntityTooLarge)
	}
	over.Body.Close()

	// The first well-sized PUT → 200.
	first := doRequest(t, http.MethodPut, uploadURL, string(output))
	if first.StatusCode != http.StatusOK {
		first.Body.Close()
		t.Fatalf("first PUT status = %d, want %d", first.StatusCode, http.StatusOK)
	}
	first.Body.Close()

	// A second PUT with the same token → 409 (one-time URL).
	second := doRequest(t, http.MethodPut, uploadURL, string(output))
	defer second.Body.Close()
	if second.StatusCode != http.StatusConflict {
		t.Fatalf("second PUT status = %d, want %d", second.StatusCode, http.StatusConflict)
	}
}

func TestExecutionCallback_MalformedAndCeiling(t *testing.T) {
	t.Run("sha256_mismatch", func(t *testing.T) {
		_, ts := newTestServer(t)
		const eid = "exec-mismatch"
		output := []byte(strings.Repeat("z", 20000))

		uploadURL := declareExecUpload(t, ts.URL, eid, len(output))
		put := doRequest(t, http.MethodPut, uploadURL, string(output))
		put.Body.Close()

		wrongSHA := strings.Repeat("00", 32)
		term := postExecCallback(t, ts.URL, eid, fmt.Sprintf(`{"status":"succeeded","output":{"object_key":"exec-output/%s","sha256":%q}}`, eid, wrongSHA))
		defer term.Body.Close()
		if term.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d", term.StatusCode, http.StatusBadRequest)
		}
		if code := problemCode(t, term); code != "malformed_execution_callback" {
			t.Errorf("code = %q, want %q", code, "malformed_execution_callback")
		}
	})

	simple := []struct {
		name       string
		body       string
		wantStatus int
		wantCode   string
	}{
		{"unknown_field", `{"status":"ack","surprise":"x"}`, http.StatusBadRequest, "malformed_execution_callback"},
		{"bad_status", `{"status":"bogus"}`, http.StatusBadRequest, "malformed_execution_callback"},
		{"inline_over_ceiling", fmt.Sprintf(`{"status":"succeeded","output":{"inline":%q}}`, base64.StdEncoding.EncodeToString(make([]byte, 16385))), http.StatusRequestEntityTooLarge, "inline_output_too_large"},
	}
	for _, tt := range simple {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := postExecCallback(t, ts.URL, "exec-"+tt.name, tt.body)
			defer resp.Body.Close()
			if resp.StatusCode != tt.wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}
			if code := problemCode(t, resp); code != tt.wantCode {
				t.Errorf("code = %q, want %q", code, tt.wantCode)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Executions block delivery (issue #51)
// ---------------------------------------------------------------------------

// stateExecution builds one configured executions entry with a future deadline,
// the only shape the state handler serves.
func stateExecution(eid, status string) api.NodeStateExecution {
	now := time.Now().UTC()
	return api.NodeStateExecution{
		ExecutionID: eid,
		Action:      "service.restart",
		Type:        api.ActionKindBuiltin,
		Parameters:  map[string]json.RawMessage{"unit": json.RawMessage(`"plexd"`)},
		Status:      status,
		RequestedAt: now,
		ExpiresAt:   now.Add(time.Hour),
	}
}

// configureExecutions posts a snapshot carrying only the given executions block.
func configureExecutions(t *testing.T, baseURL string, execs ...api.NodeStateExecution) {
	t.Helper()
	body, err := json.Marshal(api.NodeStateSnapshot{Executions: execs})
	if err != nil {
		t.Fatalf("marshal state: %v", err)
	}
	resp := doRequest(t, http.MethodPost, baseURL+"/test/configure-state", string(body))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("configure-state status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}
}

// servedExecutions returns the served executions block keyed by execution id.
func servedExecutions(t *testing.T, baseURL string) map[string]api.NodeStateExecution {
	t.Helper()
	served := make(map[string]api.NodeStateExecution)
	for _, exec := range getState(t, baseURL).Executions {
		served[exec.ExecutionID] = exec
	}
	return served
}

// callbackStatus posts one bare status callback and returns its HTTP status.
func callbackStatus(t *testing.T, baseURL, eid, status string) int {
	t.Helper()
	resp := postExecCallback(t, baseURL, eid, fmt.Sprintf(`{"status":%q}`, status))
	defer resp.Body.Close()
	return resp.StatusCode
}

// stateEnvelope returns the served state as raw JSON members, so a test can tell
// [] from null.
func stateEnvelope(t *testing.T, baseURL string) map[string]json.RawMessage {
	t.Helper()
	resp, err := http.Get(baseURL + "/v1/nodes/node-1/state")
	if err != nil {
		t.Fatalf("GET state: %v", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatalf("unmarshal %s: %v", raw, err)
	}
	return envelope
}

// servedExecutionMembers returns the served executions block as raw JSON members
// keyed by execution id, so a test can tell an absent key from a present one.
func servedExecutionMembers(t *testing.T, baseURL string) map[string]map[string]json.RawMessage {
	t.Helper()
	var entries []map[string]json.RawMessage
	if err := json.Unmarshal(stateEnvelope(t, baseURL)["executions"], &entries); err != nil {
		t.Fatalf("unmarshal executions: %v", err)
	}
	served := make(map[string]map[string]json.RawMessage, len(entries))
	for _, entry := range entries {
		var eid string
		if err := json.Unmarshal(entry["execution_id"], &eid); err != nil {
			t.Fatalf("unmarshal execution_id %s: %v", entry["execution_id"], err)
		}
		served[eid] = entry
	}
	return served
}

// testCancelRequestedAt is the instant every cancel request in these tests
// carries, and testCancelRequestedAtJSON is how the state handler serializes it.
var testCancelRequestedAt = time.Date(2026, time.January, 1, 0, 1, 0, 0, time.UTC)

const testCancelRequestedAtJSON = `"2026-01-01T00:01:00Z"`

// withCancelRequest returns entry carrying the operator's cancel request.
func withCancelRequest(entry api.NodeStateExecution) api.NodeStateExecution {
	at := testCancelRequestedAt
	entry.CancelRequestedAt = &at
	return entry
}

// advanceExecution drives eid through the given callbacks, failing the test
// unless each is accepted.
func advanceExecution(t *testing.T, baseURL, eid string, statuses ...string) {
	t.Helper()
	for _, status := range statuses {
		if got := callbackStatus(t, baseURL, eid, status); got != http.StatusOK {
			t.Fatalf("callback %q for %q status = %d, want %d", status, eid, got, http.StatusOK)
		}
	}
}

// assertCallbackConflict posts one bare status callback and fails the test
// unless it is answered 409 with the problem code wantCode.
func assertCallbackConflict(t *testing.T, baseURL, eid, status, wantCode string) {
	t.Helper()
	resp := postExecCallback(t, baseURL, eid, fmt.Sprintf(`{"status":%q}`, status))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("callback %q for %q status = %d, want %d", status, eid, resp.StatusCode, http.StatusConflict)
	}
	if code := problemCode(t, resp); code != wantCode {
		t.Errorf("callback %q for %q code = %q, want %q", status, eid, code, wantCode)
	}
}

func TestConfigureState_SeedsExecutionStates(t *testing.T) {
	_, ts := newTestServer(t)
	const (
		pendingID = "exec-seed-pending"
		ackID     = "exec-seed-ack"
		startedID = "exec-seed-started"
	)
	configureExecutions(t, ts.URL,
		stateExecution(pendingID, api.ExecutionStatusPending),
		stateExecution(ackID, api.ExecutionStatusAck),
		stateExecution(startedID, api.ExecutionStatusStarted),
	)

	// A pending entry seeds nothing, so the id is still unseen: started is
	// refused and ack is the only legal first callback.
	if got := callbackStatus(t, ts.URL, pendingID, api.ExecutionStatusStarted); got != http.StatusConflict {
		t.Errorf("pending id → started status = %d, want %d", got, http.StatusConflict)
	}
	if got := callbackStatus(t, ts.URL, pendingID, api.ExecutionStatusAck); got != http.StatusOK {
		t.Errorf("pending id → ack status = %d, want %d", got, http.StatusOK)
	}

	// An ack entry resumes mid-roster: the acknowledgement is not repeatable and
	// started is the next legal step.
	if got := callbackStatus(t, ts.URL, ackID, api.ExecutionStatusAck); got != http.StatusConflict {
		t.Errorf("ack id → ack status = %d, want %d", got, http.StatusConflict)
	}
	if got := callbackStatus(t, ts.URL, ackID, api.ExecutionStatusStarted); got != http.StatusOK {
		t.Errorf("ack id → started status = %d, want %d", got, http.StatusOK)
	}

	// A started entry is the orphan path: the node reports the terminal status of
	// a run it inherited without ever having sent ack or started itself.
	if got := callbackStatus(t, ts.URL, startedID, api.ExecutionStatusFailed); got != http.StatusOK {
		t.Errorf("started id → failed status = %d, want %d", got, http.StatusOK)
	}
}

func TestConfigureState_ExecutionSeedDoesNotRegressLiveState(t *testing.T) {
	_, ts := newTestServer(t)
	const eid = "exec-seed-live"
	configureExecutions(t, ts.URL, stateExecution(eid, api.ExecutionStatusPending))

	for _, status := range []string{api.ExecutionStatusAck, api.ExecutionStatusStarted} {
		if got := callbackStatus(t, ts.URL, eid, status); got != http.StatusOK {
			t.Fatalf("callback %q status = %d, want %d", status, got, http.StatusOK)
		}
	}

	// Re-posting the snapshot at its stale configured status must not pull the
	// live execution back to ack.
	configureExecutions(t, ts.URL, stateExecution(eid, api.ExecutionStatusAck))

	served := servedExecutions(t, ts.URL)
	entry, ok := served[eid]
	if !ok {
		t.Fatalf("served executions = %v, want an entry for %q", served, eid)
	}
	if entry.Status != api.ExecutionStatusStarted {
		t.Errorf("served status = %q, want %q", entry.Status, api.ExecutionStatusStarted)
	}
}

func TestState_ExecutionsCarryLiveStatus(t *testing.T) {
	_, ts := newTestServer(t)
	const eid = "exec-project-live"
	configureExecutions(t, ts.URL, stateExecution(eid, api.ExecutionStatusPending))

	// Untouched, the entry is served with its configured status.
	if got := servedExecutions(t, ts.URL)[eid].Status; got != api.ExecutionStatusPending {
		t.Errorf("served status before the callback = %q, want %q", got, api.ExecutionStatusPending)
	}

	if got := callbackStatus(t, ts.URL, eid, api.ExecutionStatusAck); got != http.StatusOK {
		t.Fatalf("ack status = %d, want %d", got, http.StatusOK)
	}

	// The acknowledged entry keeps reappearing, now at its live status.
	entry := servedExecutions(t, ts.URL)[eid]
	if entry.Status != api.ExecutionStatusAck {
		t.Errorf("served status after the callback = %q, want %q", entry.Status, api.ExecutionStatusAck)
	}
	if entry.Action != "service.restart" || entry.Type != api.ActionKindBuiltin {
		t.Errorf("served entry = %+v, want the configured action and type", entry)
	}
}

func TestState_TerminalExecutionDrains(t *testing.T) {
	_, ts := newTestServer(t)
	const (
		liveID = "exec-drain-live"
		doneID = "exec-drain-done"
	)
	configureExecutions(t, ts.URL,
		stateExecution(liveID, api.ExecutionStatusPending),
		stateExecution(doneID, api.ExecutionStatusPending),
	)

	for _, status := range []string{api.ExecutionStatusAck, api.ExecutionStatusStarted, api.ExecutionStatusSucceeded} {
		if got := callbackStatus(t, ts.URL, doneID, status); got != http.StatusOK {
			t.Fatalf("callback %q status = %d, want %d", status, got, http.StatusOK)
		}
	}

	served := servedExecutions(t, ts.URL)
	if _, ok := served[doneID]; ok {
		t.Errorf("served executions still carry %q after its terminal callback", doneID)
	}
	if _, ok := served[liveID]; !ok {
		t.Errorf("served executions = %v, want the undelivered entry %q", served, liveID)
	}
}

func TestState_ExpiredExecutionsAreNotServed(t *testing.T) {
	_, ts := newTestServer(t)
	const freshID = "exec-expiry-fresh"

	expired := stateExecution("exec-expiry-past", api.ExecutionStatusPending)
	expired.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	noDeadline := stateExecution("exec-expiry-none", api.ExecutionStatusPending)
	noDeadline.ExpiresAt = time.Time{}
	configureExecutions(t, ts.URL, expired, noDeadline, stateExecution(freshID, api.ExecutionStatusPending))

	served := servedExecutions(t, ts.URL)
	if len(served) != 1 {
		t.Fatalf("served executions = %v, want only %q", served, freshID)
	}
	if _, ok := served[freshID]; !ok {
		t.Errorf("served executions = %v, want the unexpired entry %q", served, freshID)
	}
}

func TestState_EmptyExecutionsSerializeAsArray(t *testing.T) {
	t.Run("none_configured", func(t *testing.T) {
		_, ts := newTestServer(t)
		configureExecutions(t, ts.URL)

		envelope := stateEnvelope(t, ts.URL)
		if got, ok := envelope["executions"]; !ok || string(got) != "[]" {
			t.Errorf("executions = %s, want [] (never null)", got)
		}
	})

	t.Run("all_drained", func(t *testing.T) {
		_, ts := newTestServer(t)
		const eid = "exec-empty-drained"
		configureExecutions(t, ts.URL, stateExecution(eid, api.ExecutionStatusPending))

		for _, status := range []string{api.ExecutionStatusAck, api.ExecutionStatusStarted, api.ExecutionStatusFailed} {
			if got := callbackStatus(t, ts.URL, eid, status); got != http.StatusOK {
				t.Fatalf("callback %q status = %d, want %d", status, got, http.StatusOK)
			}
		}

		envelope := stateEnvelope(t, ts.URL)
		if got := envelope["executions"]; string(got) != "[]" {
			t.Errorf("executions = %s, want [] (never null)", got)
		}
	})
}

func TestConfigureState_CancelRequestOnStartedExecutionIsServed(t *testing.T) {
	tests := []struct {
		name string
		// stage configures eid and leaves it at started carrying the request.
		stage func(t *testing.T, baseURL, eid string)
	}{
		{
			// The node inherited the run: the fixture says started.
			name: "configured_started",
			stage: func(t *testing.T, baseURL, eid string) {
				configureExecutions(t, baseURL, withCancelRequest(stateExecution(eid, api.ExecutionStatusStarted)))
			},
		},
		{
			// The node advanced the run itself, and the re-posted fixture still
			// says pending: the tracked started wins, so the run is not ended.
			name: "tracked_started",
			stage: func(t *testing.T, baseURL, eid string) {
				configureExecutions(t, baseURL, stateExecution(eid, api.ExecutionStatusPending))
				advanceExecution(t, baseURL, eid, api.ExecutionStatusAck, api.ExecutionStatusStarted)
				configureExecutions(t, baseURL, withCancelRequest(stateExecution(eid, api.ExecutionStatusPending)))
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			eid := "exec-cancel-" + tt.name
			tt.stage(t, ts.URL, eid)

			entry, ok := servedExecutionMembers(t, ts.URL)[eid]
			if !ok {
				t.Fatalf("served executions carry no entry for %q, want the started entry", eid)
			}
			if got := string(entry["status"]); got != `"started"` {
				t.Errorf("served status = %s, want %q", got, "started")
			}
			if got := string(entry["cancel_requested_at"]); got != testCancelRequestedAtJSON {
				t.Errorf("served cancel_requested_at = %s, want %s", got, testCancelRequestedAtJSON)
			}

			// The node stopped the run and reports it from started.
			if got := callbackStatus(t, ts.URL, eid, api.ExecutionStatusCancelled); got != http.StatusOK {
				t.Fatalf("cancelled status = %d, want %d", got, http.StatusOK)
			}
			if _, ok := servedExecutionMembers(t, ts.URL)[eid]; ok {
				t.Errorf("served executions still carry %q after its cancelled callback", eid)
			}
		})
	}
}

func TestConfigureState_CancelRequestEndsWaitingExecution(t *testing.T) {
	tests := []struct {
		status string
		// next is the callback the node would send next for status.
		next string
	}{
		{api.ExecutionStatusPending, api.ExecutionStatusAck},
		{api.ExecutionStatusAck, api.ExecutionStatusStarted},
	}
	for _, tt := range tests {
		t.Run(tt.status, func(t *testing.T) {
			_, ts := newTestServer(t)
			eid := "exec-cancel-waiting-" + tt.status
			configureExecutions(t, ts.URL, withCancelRequest(stateExecution(eid, tt.status)))

			if served := servedExecutionMembers(t, ts.URL); len(served) != 0 {
				t.Errorf("served executions = %v, want none: a waiting target ends at the cancel", served)
			}
			assertCallbackConflict(t, ts.URL, eid, tt.next, "execution_already_terminal")
		})
	}
}

func TestConfigureState_CancelRequestEndsTrackedAck(t *testing.T) {
	_, ts := newTestServer(t)
	const eid = "exec-cancel-tracked-ack"
	configureExecutions(t, ts.URL, stateExecution(eid, api.ExecutionStatusPending))
	advanceExecution(t, ts.URL, eid, api.ExecutionStatusAck)

	// The re-posted fixture still says pending; the tracked ack is what the
	// cancel ends, overwriting the state the node advanced.
	configureExecutions(t, ts.URL, withCancelRequest(stateExecution(eid, api.ExecutionStatusPending)))

	if served := servedExecutionMembers(t, ts.URL); len(served) != 0 {
		t.Errorf("served executions = %v, want none: an acknowledged target ends at the cancel", served)
	}
	assertCallbackConflict(t, ts.URL, eid, api.ExecutionStatusStarted, "execution_already_terminal")
}

func TestState_ExecutionWithoutCancelRequestOmitsKey(t *testing.T) {
	_, ts := newTestServer(t)
	const eid = "exec-cancel-absent"
	configureExecutions(t, ts.URL, stateExecution(eid, api.ExecutionStatusPending))

	entry, ok := servedExecutionMembers(t, ts.URL)[eid]
	if !ok {
		t.Fatalf("served executions carry no entry for %q", eid)
	}
	if got, ok := entry["cancel_requested_at"]; ok {
		t.Errorf("served entry carries cancel_requested_at = %s, want no such key", got)
	}
}

func TestConfigureState_CancelRequestLeavesSettledExecution(t *testing.T) {
	// The re-posted fixture may carry any configured status; the tracked terminal
	// state is what counts, so none of them revives or re-ends the execution.
	for _, configured := range []string{api.ExecutionStatusPending, api.ExecutionStatusAck, api.ExecutionStatusStarted} {
		t.Run(configured, func(t *testing.T) {
			_, ts := newTestServer(t)
			eid := "exec-cancel-settled-" + configured
			configureExecutions(t, ts.URL, stateExecution(eid, api.ExecutionStatusPending))
			advanceExecution(t, ts.URL, eid, api.ExecutionStatusAck, api.ExecutionStatusStarted, api.ExecutionStatusSucceeded)

			configureExecutions(t, ts.URL, withCancelRequest(stateExecution(eid, configured)))

			if served := servedExecutionMembers(t, ts.URL); len(served) != 0 {
				t.Errorf("served executions = %v, want none: a settled execution stays drained", served)
			}
			// The execution is still terminal, so the node's late cancelled
			// report is refused as past the end rather than accepted.
			assertCallbackConflict(t, ts.URL, eid, api.ExecutionStatusCancelled, "execution_already_terminal")
			if a := getAssertions(t, ts.URL); a.ExecutionCallbackCount != 3 {
				t.Errorf("execution_callback_count = %d, want 3", a.ExecutionCallbackCount)
			}
		})
	}
}

func TestExecutionCallback_CancelledFromUnseenIsRefused(t *testing.T) {
	tests := []struct {
		name  string
		stage func(t *testing.T, baseURL, eid string)
	}{
		{"unconfigured", func(*testing.T, string, string) {}},
		{"configured_pending", func(t *testing.T, baseURL, eid string) {
			configureExecutions(t, baseURL, stateExecution(eid, api.ExecutionStatusPending))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			eid := "exec-cancel-unseen-" + tt.name
			tt.stage(t, ts.URL, eid)
			assertCallbackConflict(t, ts.URL, eid, api.ExecutionStatusCancelled, "invalid_state_transition")
		})
	}
}

// ---------------------------------------------------------------------------
// Sessions block delivery (issue #52)
// ---------------------------------------------------------------------------

// stateSession builds one configured tcp sessions entry with a future deadline,
// the only shape the state handler serves.
func stateSession(sid string, port int) api.NodeStateSession {
	return api.NodeStateSession{
		SessionID:          sid,
		JTI:                sid,
		Kind:               api.SessionKindTCP,
		Target:             api.SessionTarget{TCP: &api.SessionTargetTCP{Host: "10.10.0.5", Port: port}},
		ExpiresAt:          time.Now().UTC().Add(time.Hour),
		IdleTimeoutSeconds: 300,
	}
}

// sessionOfKind builds one configured sessions entry of the given kind with a
// future deadline. The mock accepts a session of any kind, so k8s rows are
// testable against it even though plexd produces none. A desktop entry asks for
// the current screen without an approval.
func sessionOfKind(sid, kind string) api.NodeStateSession {
	session := stateSession(sid, 22)
	switch kind {
	case api.SessionKindSSH:
		session.Kind = api.SessionKindSSH
		session.Target = api.SessionTarget{SSH: &api.SessionTargetSSH{User: "ops"}}
	case api.SessionKindK8s:
		session.Kind = api.SessionKindK8s
		session.Target = api.SessionTarget{K8s: &api.SessionTargetK8s{User: "ops"}}
	case api.SessionKindDesktop:
		session.Kind = api.SessionKindDesktop
		session.Target = api.SessionTarget{Desktop: &api.SessionTargetDesktop{Mode: api.DesktopModeCurrentScreen}}
	}
	return session
}

// configureSessions posts a snapshot carrying only the given sessions block.
func configureSessions(t *testing.T, baseURL string, sessions ...api.NodeStateSession) {
	t.Helper()
	body, err := json.Marshal(api.NodeStateSnapshot{Sessions: &sessions})
	if err != nil {
		t.Fatalf("marshal state: %v", err)
	}
	resp := doRequest(t, http.MethodPost, baseURL+"/test/configure-state", string(body))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("configure-state status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}
}

// servedSessions returns the served sessions block keyed by session id.
func servedSessions(t *testing.T, baseURL string) map[string]api.NodeStateSession {
	t.Helper()
	served := make(map[string]api.NodeStateSession)
	for _, session := range *getState(t, baseURL).Sessions {
		served[session.SessionID] = session
	}
	return served
}

func TestState_SessionsServed(t *testing.T) {
	_, ts := newTestServer(t)
	const (
		firstID  = "sess-served-first"
		secondID = "sess-served-second"
	)
	configureSessions(t, ts.URL, stateSession(firstID, 22), stateSession(secondID, 5432))

	// The block is desired state, not a queue: every pull redelivers both entries.
	for pull := 1; pull <= 2; pull++ {
		served := servedSessions(t, ts.URL)
		if len(served) != 2 {
			t.Fatalf("pull %d served sessions = %v, want both entries", pull, served)
		}
		entry, ok := served[firstID]
		if !ok {
			t.Fatalf("pull %d served sessions = %v, want %q", pull, served, firstID)
		}
		if entry.Kind != api.SessionKindTCP || entry.JTI != firstID {
			t.Errorf("pull %d served entry = %+v, want kind %q and jti %q", pull, entry, api.SessionKindTCP, firstID)
		}
		if entry.Target.TCP == nil {
			t.Fatalf("pull %d served entry %q carries no tcp target", pull, firstID)
		}
		if entry.Target.TCP.Host != "10.10.0.5" || entry.Target.TCP.Port != 22 {
			t.Errorf("pull %d tcp target = %+v, want 10.10.0.5:22", pull, *entry.Target.TCP)
		}
		if entry.IdleTimeoutSeconds != 300 {
			t.Errorf("pull %d idle_timeout_seconds = %d, want 300", pull, entry.IdleTimeoutSeconds)
		}
		if got := served[secondID].Target.TCP; got == nil || got.Port != 5432 {
			t.Errorf("pull %d second entry tcp target = %+v, want port 5432", pull, got)
		}
	}
}

func TestState_ExpiredSessionsAreNotServed(t *testing.T) {
	_, ts := newTestServer(t)
	const freshID = "sess-expiry-fresh"

	expired := stateSession("sess-expiry-past", 22)
	expired.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	noDeadline := stateSession("sess-expiry-none", 22)
	noDeadline.ExpiresAt = time.Time{}
	configureSessions(t, ts.URL, expired, noDeadline, stateSession(freshID, 22))

	served := servedSessions(t, ts.URL)
	if len(served) != 1 {
		t.Fatalf("served sessions = %v, want only %q", served, freshID)
	}
	if _, ok := served[freshID]; !ok {
		t.Errorf("served sessions = %v, want the unexpired entry %q", served, freshID)
	}
}

func TestState_EmptySessionsSerializeAsArray(t *testing.T) {
	t.Run("none_configured", func(t *testing.T) {
		_, ts := newTestServer(t)
		configureSessions(t, ts.URL)

		envelope := stateEnvelope(t, ts.URL)
		if got, ok := envelope["sessions"]; !ok || string(got) != "[]" {
			t.Errorf("sessions = %s, want [] (never null)", got)
		}
	})

	t.Run("all_expired", func(t *testing.T) {
		_, ts := newTestServer(t)
		expired := stateSession("sess-empty-expired", 22)
		expired.ExpiresAt = time.Now().UTC().Add(-time.Minute)
		configureSessions(t, ts.URL, expired)

		envelope := stateEnvelope(t, ts.URL)
		if got := envelope["sessions"]; string(got) != "[]" {
			t.Errorf("sessions = %s, want [] (never null)", got)
		}
	})
}

// TestState_EmptySecretsSerializeAsArray proves the pull serves the secrets
// block as [] when no phase configured one, never null, as the contract
// requires of an empty inventory.
func TestState_EmptySecretsSerializeAsArray(t *testing.T) {
	_, ts := newTestServer(t)
	resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-state", `{}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("configure-state status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}

	envelope := stateEnvelope(t, ts.URL)
	if got, ok := envelope["secrets"]; !ok || string(got) != "[]" {
		t.Errorf("secrets = %s, want [] (never null)", got)
	}
}

// TestState_ConfiguredSecretsServed proves a secrets block configured through
// /test/configure-state is served verbatim and in order.
func TestState_ConfiguredSecretsServed(t *testing.T) {
	_, ts := newTestServer(t)
	want := []api.NodeStateSecret{
		{Name: "api-token", Version: 1},
		{Name: "db-password", Version: 2},
	}
	body, err := json.Marshal(api.NodeStateSnapshot{Secrets: &want})
	if err != nil {
		t.Fatalf("marshal state: %v", err)
	}
	resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-state", string(body))
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("configure-state status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}

	got := getState(t, ts.URL).Secrets
	if got == nil || !reflect.DeepEqual(*got, want) {
		t.Errorf("served secrets = %v, want %v", got, want)
	}
}

func TestConfigureState_RepostDrainsSessions(t *testing.T) {
	_, ts := newTestServer(t)
	const (
		keptID    = "sess-repost-kept"
		revokedID = "sess-repost-revoked"
	)
	kept := stateSession(keptID, 22)
	configureSessions(t, ts.URL, kept, stateSession(revokedID, 5432))

	if served := servedSessions(t, ts.URL); len(served) != 2 {
		t.Fatalf("served sessions = %v, want both entries", served)
	}

	// Revocation is a re-posted fixture without the entry: no teardown endpoint.
	configureSessions(t, ts.URL, kept)

	served := servedSessions(t, ts.URL)
	if _, ok := served[revokedID]; ok {
		t.Errorf("served sessions = %v, want %q dropped by the re-post", served, revokedID)
	}
	if _, ok := served[keptID]; !ok {
		t.Errorf("served sessions = %v, want the still-configured entry %q", served, keptID)
	}
}

// ---------------------------------------------------------------------------
// Session activity endpoint (issue #22)
// ---------------------------------------------------------------------------

// sessionURL builds POST /v1/nodes/{mockNode}/sessions/{sid}.
func sessionURL(baseURL, sid string) string {
	return baseURL + "/v1/nodes/" + testMockNodeID + "/sessions/" + sid
}

func TestSessionActivity_ValidRows(t *testing.T) {
	tests := []struct {
		name string
		kind string
		body string
	}{
		{"tcp_started", api.SessionKindTCP, `{"tcp":{"phase":"session_started","target_host":"203.0.113.9","target_port":22}}`},
		{"tcp_ended", api.SessionKindTCP, `{"tcp":{"phase":"session_ended","bytes_in":0,"bytes_out":0,"terminated_by":"operator_revoke"}}`},
		{"ssh", api.SessionKindSSH, `{"ssh":{"command":"ls -la","exit_code":0}}`},
		{"k8s", api.SessionKindK8s, `{"k8s":{"verb":"get","resource_kind":"pods","namespace":"default"}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			// Only a live session of the row's own kind draws the 204.
			configureSessions(t, ts.URL, sessionOfKind("sess-"+tt.name, tt.kind))
			resp := doRequest(t, http.MethodPost, sessionURL(ts.URL, "sess-"+tt.name), tt.body)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusNoContent)
			}
			if a := getAssertions(t, ts.URL); a.SessionActivityCount != 1 {
				t.Errorf("session_activity_count = %d, want 1", a.SessionActivityCount)
			}
			if captured := getCapturedBody(t, ts.URL, "session_activity"); string(captured) != tt.body {
				t.Errorf("captured session_activity = %q, want %q", captured, tt.body)
			}
		})
	}
}

// plexd posts two lifecycle rows per ssh session and a command row per command.
// Its session_started row carries no listener_endpoint since an ssh session
// binds no listener, and the row older agents post with one is still admitted.
func TestSessionActivity_SSHLifecycleRows(t *testing.T) {
	for _, body := range []string{
		`{"ssh":{"phase":"session_started"}}`,
		`{"ssh":{"phase":"session_started","listener_endpoint":"10.99.0.1:40000"}}`,
		`{"ssh":{"phase":"session_ended","terminated_by":"plexd_close"}}`,
		`{"ssh":{"command":"ls"}}`,
	} {
		t.Run(body, func(t *testing.T) {
			_, ts := newTestServer(t)
			configureSessions(t, ts.URL, sessionOfKind("sess-ssh-row", api.SessionKindSSH))
			resp := doRequest(t, http.MethodPost, sessionURL(ts.URL, "sess-ssh-row"), body)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusNoContent)
			}
		})
	}
}

func TestSessionActivity_AcceptsListenerEndpoint(t *testing.T) {
	_, ts := newTestServer(t)
	// The listener endpoint the node opened for the mediated session travels on
	// the tcp row and must survive the strict decode.
	const body = `{"tcp":{"phase":"session_started","target_host":"203.0.113.9","target_port":22,"listener_endpoint":"10.42.0.1:45123"}}`
	configureSessions(t, ts.URL, stateSession("sess-listener-endpoint", 22))

	resp := doRequest(t, http.MethodPost, sessionURL(ts.URL, "sess-listener-endpoint"), body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}
	if a := getAssertions(t, ts.URL); a.SessionActivityCount != 1 {
		t.Errorf("session_activity_count = %d, want 1", a.SessionActivityCount)
	}
	if captured := getCapturedBody(t, ts.URL, "session_activity"); string(captured) != body {
		t.Errorf("captured session_activity = %q, want %q", captured, body)
	}
}

func TestSessionActivity_Denials(t *testing.T) {
	longCommand := strings.Repeat("a", 1025)
	tests := []struct {
		name string
		kind string
		body string
	}{
		{"zero_members", api.SessionKindTCP, `{}`},
		{"two_members", api.SessionKindTCP, `{"ssh":{"command":"ls"},"k8s":{"verb":"get"}}`},
		{"ssh_missing_command", api.SessionKindSSH, `{"ssh":{"exit_code":0}}`},
		{"ssh_empty", api.SessionKindSSH, `{"ssh":{}}`},
		{"ssh_command_and_phase", api.SessionKindSSH, `{"ssh":{"command":"ls","phase":"session_started"}}`},
		{"ssh_bad_phase", api.SessionKindSSH, `{"ssh":{"phase":"session_paused"}}`},
		{"ssh_ended_with_listener_endpoint", api.SessionKindSSH, `{"ssh":{"phase":"session_ended","listener_endpoint":"10.99.0.1:1"}}`},
		{"ssh_started_with_terminated_by", api.SessionKindSSH, `{"ssh":{"phase":"session_started","terminated_by":"plexd_close"}}`},
		{"ssh_ended_bad_terminated_by", api.SessionKindSSH, `{"ssh":{"phase":"session_ended","terminated_by":"who_knows"}}`},
		{"ssh_command_with_terminated_by", api.SessionKindSSH, `{"ssh":{"command":"ls","terminated_by":"plexd_close"}}`},
		{"ssh_command_too_long", api.SessionKindSSH, fmt.Sprintf(`{"ssh":{"command":%q}}`, longCommand)},
		{"k8s_missing_verb", api.SessionKindK8s, `{"k8s":{"resource_kind":"pods"}}`},
		{"bad_tcp_phase", api.SessionKindTCP, `{"tcp":{"phase":"session_paused"}}`},
		{"bad_terminated_by", api.SessionKindTCP, `{"tcp":{"phase":"session_ended","terminated_by":"who_knows"}}`},
		{"unknown_field", api.SessionKindTCP, `{"tcp":{"phase":"session_started"},"surprise":true}`},
		{"desktop_and_tcp", api.SessionKindDesktop, `{"desktop":{"phase":"session_started"},"tcp":{"phase":"session_started"}}`},
		{"desktop_null", api.SessionKindDesktop, `{"desktop":null}`},
		{"desktop_empty", api.SessionKindDesktop, `{"desktop":{}}`},
		{"desktop_bad_phase", api.SessionKindDesktop, `{"desktop":{"phase":"paused"}}`},
		{"desktop_unknown_field", api.SessionKindDesktop, `{"desktop":{"phase":"session_started","listener_endpoint":"10.99.0.1:1"}}`},
		{"desktop_stream_started_without_path", api.SessionKindDesktop, `{"desktop":{"phase":"stream_started"}}`},
		{"desktop_stream_started_null_path", api.SessionKindDesktop, `{"desktop":{"phase":"stream_started","path":null}}`},
		{"desktop_stream_started_empty_path", api.SessionKindDesktop, `{"desktop":{"phase":"stream_started","path":""}}`},
		{"desktop_stream_started_unknown_path", api.SessionKindDesktop, `{"desktop":{"phase":"stream_started","path":"relayed"}}`},
		{"desktop_relay_without_relay_node_id", api.SessionKindDesktop, `{"desktop":{"phase":"stream_started","path":"relay"}}`},
		{"desktop_relay_null_relay_node_id", api.SessionKindDesktop, `{"desktop":{"phase":"stream_started","path":"relay","relay_node_id":null}}`},
		{"desktop_relay_empty_relay_node_id", api.SessionKindDesktop, `{"desktop":{"phase":"stream_started","path":"relay","relay_node_id":""}}`},
		{"desktop_relay_non_uuid_relay_node_id", api.SessionKindDesktop, `{"desktop":{"phase":"stream_started","path":"relay","relay_node_id":"bridge-1"}}`},
		{"desktop_relay_uppercase_relay_node_id", api.SessionKindDesktop, `{"desktop":{"phase":"stream_started","path":"relay","relay_node_id":"0190A8B8-A0C0-7A0A-8A0A-A0A0A0A0A0B1"}}`},
		{"desktop_relay_relay_node_id_of_no_peer", api.SessionKindDesktop, `{"desktop":{"phase":"stream_started","path":"relay","relay_node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1"}}`},
		{"desktop_relay_relay_node_id_of_the_node", api.SessionKindDesktop, `{"desktop":{"phase":"stream_started","path":"relay","relay_node_id":"` + testMockNodeID + `"}}`},
		{"desktop_relay_relay_node_id_of_another_type", api.SessionKindDesktop, `{"desktop":{"phase":"stream_started","path":"relay","relay_node_id":1}}`},
		{"desktop_direct_with_relay_node_id", api.SessionKindDesktop, `{"desktop":{"phase":"stream_started","path":"direct","relay_node_id":"` + testFixturePeerB1 + `"}}`},
		{"desktop_relay_node_id_without_path", api.SessionKindDesktop, `{"desktop":{"phase":"stream_started","relay_node_id":"` + testFixturePeerB1 + `"}}`},
		{"desktop_session_started_with_relay_node_id", api.SessionKindDesktop, `{"desktop":{"phase":"session_started","relay_node_id":"` + testFixturePeerB1 + `"}}`},
		{"desktop_session_active_with_relay_node_id", api.SessionKindDesktop, `{"desktop":{"phase":"session_active","relay_node_id":"` + testFixturePeerB1 + `"}}`},
		{"desktop_stream_ended_with_relay_node_id", api.SessionKindDesktop, `{"desktop":{"phase":"stream_ended","relay_node_id":"` + testFixturePeerB1 + `"}}`},
		{"desktop_declined_with_relay_node_id", api.SessionKindDesktop,
			`{"desktop":{"phase":"session_declined","decline_reason":"no_path","relay_node_id":"` + testFixturePeerB1 + `"}}`},
		{"desktop_ended_with_relay_node_id", api.SessionKindDesktop, `{"desktop":{"phase":"session_ended","relay_node_id":"` + testFixturePeerB1 + `"}}`},
		{"desktop_ended_with_empty_relay_node_id", api.SessionKindDesktop, `{"desktop":{"phase":"session_ended","relay_node_id":""}}`},
		{"desktop_stream_started_with_reason", api.SessionKindDesktop, `{"desktop":{"phase":"stream_started","path":"direct","decline_reason":"turned_off"}}`},
		{"desktop_session_started_with_path", api.SessionKindDesktop, `{"desktop":{"phase":"session_started","path":"direct"}}`},
		{"desktop_session_active_with_path", api.SessionKindDesktop, `{"desktop":{"phase":"session_active","path":"direct"}}`},
		{"desktop_stream_ended_with_path", api.SessionKindDesktop, `{"desktop":{"phase":"stream_ended","path":"direct"}}`},
		{"desktop_stream_ended_with_empty_path", api.SessionKindDesktop, `{"desktop":{"phase":"stream_ended","path":""}}`},
		{"desktop_stream_ended_with_terminated_by", api.SessionKindDesktop, `{"desktop":{"phase":"stream_ended","terminated_by":"plexd_close"}}`},
		{"desktop_declined_without_reason", api.SessionKindDesktop, `{"desktop":{"phase":"session_declined","decline_detail":"x"}}`},
		{"desktop_declined_unknown_reason", api.SessionKindDesktop, `{"desktop":{"phase":"session_declined","decline_reason":"busy"}}`},
		{"desktop_declined_with_path", api.SessionKindDesktop, `{"desktop":{"phase":"session_declined","decline_reason":"turned_off","path":"direct"}}`},
		{"desktop_declined_with_terminated_by", api.SessionKindDesktop, `{"desktop":{"phase":"session_declined","decline_reason":"turned_off","terminated_by":"plexd_close"}}`},
		{"desktop_declined_detail_too_long", api.SessionKindDesktop,
			`{"desktop":{"phase":"session_declined","decline_reason":"turned_off","decline_detail":"` + strings.Repeat("\u00e4", 257) + `"}}`},
		{"desktop_declined_detail_with_newline", api.SessionKindDesktop, `{"desktop":{"phase":"session_declined","decline_reason":"turned_off","decline_detail":"a\nb"}}`},
		{"desktop_declined_detail_with_tab", api.SessionKindDesktop, `{"desktop":{"phase":"session_declined","decline_reason":"turned_off","decline_detail":"a\tb"}}`},
		{"desktop_declined_detail_with_c1", api.SessionKindDesktop, `{"desktop":{"phase":"session_declined","decline_reason":"turned_off","decline_detail":"a\u009bb"}}`},
		{"desktop_ended_with_detail", api.SessionKindDesktop, `{"desktop":{"phase":"session_ended","decline_detail":"x"}}`},
		{"desktop_ended_bad_terminated_by", api.SessionKindDesktop, `{"desktop":{"phase":"session_ended","terminated_by":"taken_over"}}`},
		{"desktop_ended_empty_terminated_by", api.SessionKindDesktop, `{"desktop":{"phase":"session_ended","terminated_by":""}}`},
		{"desktop_started_with_terminated_by", api.SessionKindDesktop, `{"desktop":{"phase":"session_started","terminated_by":"plexd_close"}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			// The structural gate runs ahead of the liveness resolution, so
			// seeding a live session of the row's kind proves the 400 is a verdict
			// on the row itself and not the refusal an unknown id would draw.
			configureSessions(t, ts.URL, sessionOfKind("sess-"+tt.name, tt.kind))
			resp := doRequest(t, http.MethodPost, sessionURL(ts.URL, "sess-"+tt.name), tt.body)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
			}
			if code := problemCode(t, resp); code != "malformed_session_activity" {
				t.Errorf("code = %q, want %q", code, "malformed_session_activity")
			}
		})
	}
}

// assertActivityCounters checks the accepted and the refused session activity
// counter together, since a verdict is only proven by what both of them read.
func assertActivityCounters(t *testing.T, baseURL string, wantAccepted, wantRejected int64) {
	t.Helper()
	a := getAssertions(t, baseURL)
	if a.SessionActivityCount != wantAccepted {
		t.Errorf("session_activity_count = %d, want %d", a.SessionActivityCount, wantAccepted)
	}
	if a.SessionActivityRejectedCount != wantRejected {
		t.Errorf("session_activity_rejected_count = %d, want %d", a.SessionActivityRejectedCount, wantRejected)
	}
}

// assertSessionActiveCount checks the counter of accepted session_active rows,
// which moves apart from the two assertActivityCounters reads.
func assertSessionActiveCount(t *testing.T, baseURL string, want int64) {
	t.Helper()
	if a := getAssertions(t, baseURL); a.SessionActiveCount != want {
		t.Errorf("session_active_count = %d, want %d", a.SessionActiveCount, want)
	}
}

func TestSessionActivity_KindMismatch_Returns400(t *testing.T) {
	_, ts := newTestServer(t)
	configureSessions(t, ts.URL, sessionOfKind("sess-kind", api.SessionKindSSH))

	// A shape-valid tcp row against an ssh session: the platform cross-checks the
	// variant against the persisted session, and the spec folds the mismatch into
	// the structural code rather than giving it one of its own.
	resp := doRequest(t, http.MethodPost, sessionURL(ts.URL, "sess-kind"), `{"tcp":{"phase":"session_started"}}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/problem+json")
	}
	var problem map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if code, _ := problem["code"].(string); code != "malformed_session_activity" {
		t.Errorf("code = %q, want %q", code, "malformed_session_activity")
	}
	const wantDetail = "activity variant does not match the session's kind"
	if detail, _ := problem["detail"].(string); detail != wantDetail {
		t.Errorf("detail = %q, want %q", detail, wantDetail)
	}
	// A 400 is a verdict on the row, so it counts on neither counter.
	assertActivityCounters(t, ts.URL, 0, 0)
}

func TestSessionActivity_UnknownSession_Returns404(t *testing.T) {
	tests := []struct {
		name string
		// seedOther configures an unrelated session. Without it the fixture's
		// sessions block was never set at all, and the resolution has to read the
		// nil pointer as "no sessions" rather than panic on it.
		seedOther bool
	}{
		{"never_configured", true},
		{"nil_block", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			if tt.seedOther {
				configureSessions(t, ts.URL, stateSession("sess-other", 22))
			}

			resp := doRequest(t, http.MethodPost, sessionURL(ts.URL, "sess-unknown"), `{"tcp":{"phase":"session_started"}}`)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusNotFound)
			}
			if code := problemCode(t, resp); code != "session_not_found" {
				t.Errorf("code = %q, want %q", code, "session_not_found")
			}
			assertActivityCounters(t, ts.URL, 0, 1)
		})
	}
}

func TestSessionActivity_RevokedSession_Returns409(t *testing.T) {
	_, ts := newTestServer(t)
	configureSessions(t, ts.URL, stateSession("sess-rev", 22))
	// Revocation is a re-posted fixture without the entry. The registry keeps the
	// id, which is what separates this answer from the 404 of an unknown id.
	configureSessions(t, ts.URL)

	resp := doRequest(t, http.MethodPost, sessionURL(ts.URL, "sess-rev"), `{"tcp":{"phase":"session_started"}}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusConflict)
	}
	if code := problemCode(t, resp); code != "session_already_revoked" {
		t.Errorf("code = %q, want %q", code, "session_already_revoked")
	}
	assertActivityCounters(t, ts.URL, 0, 1)
}

func TestSessionActivity_ExpiredSession_Returns409(t *testing.T) {
	_, ts := newTestServer(t)
	expired := stateSession("sess-exp", 22)
	expired.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	configureSessions(t, ts.URL, expired)

	resp := doRequest(t, http.MethodPost, sessionURL(ts.URL, "sess-exp"), `{"tcp":{"phase":"session_started"}}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusConflict)
	}
	if code := problemCode(t, resp); code != "session_expired" {
		t.Errorf("code = %q, want %q", code, "session_expired")
	}
	assertActivityCounters(t, ts.URL, 0, 1)
}

func TestSessionActivity_ReconfiguredSessionIsLiveAgain(t *testing.T) {
	_, ts := newTestServer(t)
	configureSessions(t, ts.URL, stateSession("sess-again", 22))
	configureSessions(t, ts.URL)
	// The registry is never pruned, so a re-posted entry has to take the fixture
	// back to live rather than stay refused for having once been drained.
	configureSessions(t, ts.URL, stateSession("sess-again", 22))

	resp := doRequest(t, http.MethodPost, sessionURL(ts.URL, "sess-again"), `{"tcp":{"phase":"session_started"}}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}
	assertActivityCounters(t, ts.URL, 1, 0)
}

// postActivity posts one session activity row and returns its status and, for a
// problem answer, its problem code.
func postActivity(t *testing.T, baseURL, sid, body string) (int, string) {
	t.Helper()
	resp := doRequest(t, http.MethodPost, sessionURL(baseURL, sid), body)
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return resp.StatusCode, ""
	}
	return resp.StatusCode, problemCode(t, resp)
}

// TestSessionActivity_DeadSessionRecordsOneEndingRow covers the control plane's
// admission since plexsphere/plexsphere#931: a revoked or expired ssh, tcp or
// desktop session records its session_ended row once, and answers the usual 409
// to the same row posted again.
func TestSessionActivity_DeadSessionRecordsOneEndingRow(t *testing.T) {
	expired := stateSession("sess-dead", 22)
	expired.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	expiredDesktop := sessionOfKind("sess-dead", api.SessionKindDesktop)
	expiredDesktop.ExpiresAt = expired.ExpiresAt

	tests := []struct {
		name     string
		session  api.NodeStateSession
		drain    bool
		body     string
		wantCode string
	}{
		{"revoked_tcp", stateSession("sess-dead", 22), true, `{"tcp":{"phase":"session_ended","bytes_in":10,"bytes_out":20,"terminated_by":"operator_revoke"}}`, "session_already_revoked"},
		{"revoked_ssh", sessionOfKind("sess-dead", api.SessionKindSSH), true, `{"ssh":{"phase":"session_ended","terminated_by":"operator_revoke"}}`, "session_already_revoked"},
		{"revoked_desktop", sessionOfKind("sess-dead", api.SessionKindDesktop), true, `{"desktop":{"phase":"session_ended","terminated_by":"operator_revoke"}}`, "session_already_revoked"},
		{"expired_tcp", expired, false, `{"tcp":{"phase":"session_ended","bytes_in":0,"bytes_out":0,"terminated_by":"ttl_expired"}}`, "session_expired"},
		{"expired_desktop", expiredDesktop, false, `{"desktop":{"phase":"session_ended","terminated_by":"ttl_expired"}}`, "session_expired"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			configureSessions(t, ts.URL, tt.session)
			if tt.drain {
				configureSessions(t, ts.URL)
			}

			if status, code := postActivity(t, ts.URL, "sess-dead", tt.body); status != http.StatusNoContent {
				t.Fatalf("first session_ended = %d %q, want 204", status, code)
			}
			status, code := postActivity(t, ts.URL, "sess-dead", tt.body)
			if status != http.StatusConflict || code != tt.wantCode {
				t.Errorf("second session_ended = %d %q, want 409 %q", status, code, tt.wantCode)
			}
			assertActivityCounters(t, ts.URL, 1, 1)
		})
	}
}

// TestSessionActivity_DeadSessionRefusesOtherRows pins that the ending row is
// the only row a dead session records: anything else, a session_ended in the
// member another kind calls for included, keeps the 409.
func TestSessionActivity_DeadSessionRefusesOtherRows(t *testing.T) {
	tests := []struct {
		name string
		kind string
		body string
	}{
		{"ssh_ended_on_tcp_session", api.SessionKindTCP, `{"ssh":{"phase":"session_ended","terminated_by":"plexd_close"}}`},
		{"ssh_command", api.SessionKindSSH, `{"ssh":{"command":"ls"}}`},
		{"tcp_started", api.SessionKindTCP, `{"tcp":{"phase":"session_started"}}`},
		{"tcp_active", api.SessionKindTCP, `{"tcp":{"phase":"session_active"}}`},
		{"k8s_row", api.SessionKindK8s, `{"k8s":{"verb":"get"}}`},
		{"desktop_ended_on_tcp_session", api.SessionKindTCP, `{"desktop":{"phase":"session_ended","terminated_by":"plexd_close"}}`},
		{"tcp_ended_on_desktop_session", api.SessionKindDesktop, `{"tcp":{"phase":"session_ended","bytes_in":0,"bytes_out":0,"terminated_by":"plexd_close"}}`},
		{"desktop_started", api.SessionKindDesktop, `{"desktop":{"phase":"session_started"}}`},
		{"desktop_active", api.SessionKindDesktop, `{"desktop":{"phase":"session_active"}}`},
		{"desktop_stream_started", api.SessionKindDesktop, `{"desktop":{"phase":"stream_started","path":"direct"}}`},
		{"desktop_stream_ended", api.SessionKindDesktop, `{"desktop":{"phase":"stream_ended"}}`},
		{"desktop_declined", api.SessionKindDesktop, `{"desktop":{"phase":"session_declined","decline_reason":"turned_off"}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			configureSessions(t, ts.URL, sessionOfKind("sess-dead", tt.kind))
			configureSessions(t, ts.URL)

			status, code := postActivity(t, ts.URL, "sess-dead", tt.body)
			if status != http.StatusConflict || code != "session_already_revoked" {
				t.Errorf("status = %d %q, want 409 %q", status, code, "session_already_revoked")
			}
			assertActivityCounters(t, ts.URL, 0, 1)
			assertSessionActiveCount(t, ts.URL, 0)
		})
	}
}

// TestSessionActivity_EndRecordedWhileLiveRefusedAfterRevoke covers a listener
// whose end the session already recorded while it was live: after the
// revocation, a further ending row is refused.
func TestSessionActivity_EndRecordedWhileLiveRefusedAfterRevoke(t *testing.T) {
	_, ts := newTestServer(t)
	configureSessions(t, ts.URL, stateSession("sess-ended", 22))

	for _, body := range []string{
		`{"tcp":{"phase":"session_started"}}`,
		`{"tcp":{"phase":"session_ended","bytes_in":0,"bytes_out":0,"terminated_by":"idle_timeout"}}`,
	} {
		if status, code := postActivity(t, ts.URL, "sess-ended", body); status != http.StatusNoContent {
			t.Fatalf("live row %s = %d %q, want 204", body, status, code)
		}
	}
	configureSessions(t, ts.URL)

	status, code := postActivity(t, ts.URL, "sess-ended", `{"tcp":{"phase":"session_ended","bytes_in":0,"bytes_out":0,"terminated_by":"plexd_close"}}`)
	if status != http.StatusConflict || code != "session_already_revoked" {
		t.Errorf("ending row after the revocation = %d %q, want 409 %q", status, code, "session_already_revoked")
	}
	assertActivityCounters(t, ts.URL, 2, 1)
}

// TestSessionActivity_RebindAfterEndAdmitsNextEnd covers a listener bound again
// after its predecessor ended, as a node does after a restart: the newest
// lifecycle row is a session_started, so the new listener's end is recorded.
func TestSessionActivity_RebindAfterEndAdmitsNextEnd(t *testing.T) {
	_, ts := newTestServer(t)
	configureSessions(t, ts.URL, stateSession("sess-rebound", 22))

	for _, body := range []string{
		`{"tcp":{"phase":"session_started"}}`,
		`{"tcp":{"phase":"session_ended","bytes_in":0,"bytes_out":0,"terminated_by":"plexd_close"}}`,
		`{"tcp":{"phase":"session_started"}}`,
	} {
		if status, code := postActivity(t, ts.URL, "sess-rebound", body); status != http.StatusNoContent {
			t.Fatalf("live row %s = %d %q, want 204", body, status, code)
		}
	}
	configureSessions(t, ts.URL)

	status, code := postActivity(t, ts.URL, "sess-rebound", `{"tcp":{"phase":"session_ended","bytes_in":0,"bytes_out":0,"terminated_by":"operator_revoke"}}`)
	if status != http.StatusNoContent {
		t.Errorf("ending row of the rebound listener = %d %q, want 204", status, code)
	}
	assertActivityCounters(t, ts.URL, 4, 0)
}

// TestSessionActivity_SessionActiveTouchesOnly covers the row a tcp tunnel
// posts while it forwards bytes. The control plane records it only as a
// last-active touch, so the mock counts it on session_active_count and on
// neither activity counter.
func TestSessionActivity_SessionActiveTouchesOnly(t *testing.T) {
	_, ts := newTestServer(t)
	configureSessions(t, ts.URL, stateSession("sess-active", 22))

	const body = `{"tcp":{"phase":"session_active"}}`
	for i := 1; i <= 2; i++ {
		if status, code := postActivity(t, ts.URL, "sess-active", body); status != http.StatusNoContent {
			t.Fatalf("session_active row #%d = %d %q, want 204", i, status, code)
		}
	}
	assertSessionActiveCount(t, ts.URL, 2)
	assertActivityCounters(t, ts.URL, 0, 0)
	if captured := getCapturedBody(t, ts.URL, "session_activity"); string(captured) != body {
		t.Errorf("captured session_activity = %q, want %q", captured, body)
	}
}

// A session_active row in the tcp member belongs to a tcp session. On a live
// session of another kind it is the kind mismatch the control plane refuses, and
// on an id no session carries it is the 404 every row draws.
func TestSessionActivity_SessionActiveOutsideALiveTCPSession(t *testing.T) {
	tests := []struct {
		name       string
		kind       string
		wantStatus int
		wantCode   string
		wantReject int64
	}{
		{"ssh_session", api.SessionKindSSH, http.StatusBadRequest, "malformed_session_activity", 0},
		{"k8s_session", api.SessionKindK8s, http.StatusBadRequest, "malformed_session_activity", 0},
		{"desktop_session", api.SessionKindDesktop, http.StatusBadRequest, "malformed_session_activity", 0},
		{"unknown_session", "", http.StatusNotFound, "session_not_found", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			sid := "sess-unknown"
			if tt.kind != "" {
				sid = "sess-" + tt.kind
				configureSessions(t, ts.URL, sessionOfKind(sid, tt.kind))
			}

			status, code := postActivity(t, ts.URL, sid, `{"tcp":{"phase":"session_active"}}`)
			if status != tt.wantStatus || code != tt.wantCode {
				t.Errorf("status = %d %q, want %d %q", status, code, tt.wantStatus, tt.wantCode)
			}
			assertSessionActiveCount(t, ts.URL, 0)
			assertActivityCounters(t, ts.URL, 0, tt.wantReject)
		})
	}
}

// The listener endpoint belongs on the session_started row, and the control
// plane answers a session_active row that names one with a 400.
func TestSessionActivity_SessionActiveWithListenerEndpoint_Returns400(t *testing.T) {
	_, ts := newTestServer(t)
	configureSessions(t, ts.URL, stateSession("sess-active", 22))

	status, code := postActivity(t, ts.URL, "sess-active", `{"tcp":{"phase":"session_active","listener_endpoint":"10.99.0.1:40000"}}`)
	if status != http.StatusBadRequest || code != "malformed_session_activity" {
		t.Errorf("status = %d %q, want 400 %q", status, code, "malformed_session_activity")
	}
	assertSessionActiveCount(t, ts.URL, 0)
	assertActivityCounters(t, ts.URL, 0, 0)
}

// A session_active row is not the ending row, so an expired session refuses it
// like any other row, and the refusal counts as one.
func TestSessionActivity_SessionActiveOnExpiredSession_Returns409(t *testing.T) {
	_, ts := newTestServer(t)
	expired := stateSession("sess-active-exp", 22)
	expired.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	configureSessions(t, ts.URL, expired)

	status, code := postActivity(t, ts.URL, "sess-active-exp", `{"tcp":{"phase":"session_active"}}`)
	if status != http.StatusConflict || code != "session_expired" {
		t.Errorf("status = %d %q, want 409 %q", status, code, "session_expired")
	}
	assertSessionActiveCount(t, ts.URL, 0)
	assertActivityCounters(t, ts.URL, 0, 1)
}

// TestSessionActivity_SessionActiveIsNotALifecycleRow pins that a
// session_active row leaves the session's newest lifecycle row alone. Recorded
// as one, it would hide the session_ended row before it, and the revoked
// session would record a second end for a listener that already ended.
func TestSessionActivity_SessionActiveIsNotALifecycleRow(t *testing.T) {
	_, ts := newTestServer(t)
	configureSessions(t, ts.URL, stateSession("sess-touched", 22))

	for _, body := range []string{
		`{"tcp":{"phase":"session_started"}}`,
		`{"tcp":{"phase":"session_ended","bytes_in":0,"bytes_out":0,"terminated_by":"plexd_close"}}`,
		`{"tcp":{"phase":"session_active"}}`,
	} {
		if status, code := postActivity(t, ts.URL, "sess-touched", body); status != http.StatusNoContent {
			t.Fatalf("live row %s = %d %q, want 204", body, status, code)
		}
	}
	configureSessions(t, ts.URL)

	status, code := postActivity(t, ts.URL, "sess-touched", `{"tcp":{"phase":"session_ended","bytes_in":0,"bytes_out":0,"terminated_by":"operator_revoke"}}`)
	if status != http.StatusConflict || code != "session_already_revoked" {
		t.Errorf("ending row after the revocation = %d %q, want 409 %q", status, code, "session_already_revoked")
	}
	assertSessionActiveCount(t, ts.URL, 1)
	assertActivityCounters(t, ts.URL, 2, 1)
}

func TestSessionActivity_ForeignNodeID_Returns403(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPost, ts.URL+"/v1/nodes/foreign-node/sessions/sess-1", `{"tcp":{"phase":"session_started"}}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusForbidden)
	}
	if code := problemCode(t, resp); code != "nsk_node_mismatch" {
		t.Errorf("code = %q, want %q", code, "nsk_node_mismatch")
	}
}

func TestSessionActivity_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(sessionURL(ts.URL, "sess-1"))
	if err != nil {
		t.Fatalf("GET session activity: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

// ---------------------------------------------------------------------------
// Session connections (issue #137)
// ---------------------------------------------------------------------------

// canonicalUUIDRe matches a version 4 UUID in canonical lowercase form, the
// shape of the ids the relay mints.
var canonicalUUIDRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// verifyNoGoroutineLeak fails the test when a goroutine started during it
// outlives it, a relay and its splice included. Called before the test builds
// its server, the check runs after every later cleanup, the server's close
// among them.
func verifyNoGoroutineLeak(t *testing.T) {
	t.Helper()
	ignore := goleak.IgnoreCurrent()
	t.Cleanup(func() { goleak.VerifyNone(t, ignore) })
}

// newSessionConnectServer serves a fresh mock whose relays wait the given time
// for the node's connection.
func newSessionConnectServer(t *testing.T, wait time.Duration) (*mockapi.Server, *httptest.Server) {
	t.Helper()
	srv := mockapi.New()
	srv.SessionConnectWait = wait
	ts := httptest.NewServer(withBearerEnvelope(srv))
	t.Cleanup(ts.Close)
	return srv, ts
}

// sessionConnectionURL builds
// GET /v1/nodes/{nodeID}/sessions/{sid}/connections/{cid}.
func sessionConnectionURL(baseURL, nodeID, sid, cid string) string {
	return baseURL + "/v1/nodes/" + nodeID + "/sessions/" + sid + "/connections/" + cid
}

// openRelay asks the mock for a relay to sessionID through
// POST /test/session-connect and returns the minted connection id and the
// port the relay listens on.
func openRelay(t *testing.T, baseURL, sessionID string) (connectionID string, port int) {
	t.Helper()
	resp := doRequest(t, http.MethodPost, baseURL+"/test/session-connect", fmt.Sprintf(`{"session_id":%q}`, sessionID))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("session-connect status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	var answer struct {
		ConnectionID string `json:"connection_id"`
		Port         int    `json:"port"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil {
		t.Fatalf("decode session-connect answer: %v", err)
	}
	if !canonicalUUIDRe.MatchString(answer.ConnectionID) {
		t.Fatalf("connection_id = %q, want a canonical UUID", answer.ConnectionID)
	}
	if answer.Port < 1 || answer.Port > 65535 {
		t.Fatalf("port = %d, want an ephemeral port", answer.Port)
	}
	return answer.ConnectionID, answer.Port
}

// attachClient connects a client to the relay on port, as a browser terminal
// attaches, and returns it with the session_connect envelope the relay
// published on frames. The relay registers the connection it awaits before it
// publishes, so once this returns the route finds the connection id.
func attachClient(t *testing.T, port int, frames *sseFrames) (net.Conn, api.Envelope) {
	t.Helper()
	client, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 5*time.Second)
	if err != nil {
		t.Fatalf("connect to the relay on port %d: %v", port, err)
	}
	t.Cleanup(func() { client.Close() })
	frame, ok := frames.next(5 * time.Second)
	if !ok {
		t.Fatal("timed out waiting for the session_connect event")
	}
	env := sseFrameEnvelope(t, frame)
	if env.Type != api.EventSessionConnect {
		t.Fatalf("event type = %q, want %q", env.Type, api.EventSessionConnect)
	}
	return client, env
}

// dialNode opens the connection the node opens for a session_connect event:
// a WebSocket on target with the node's bearer, read and written as binary
// messages. The dial's error and response are returned for a refused open.
func dialNode(t *testing.T, srv *mockapi.Server, target string) (net.Conn, *http.Response, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, resp, err := websocket.Dial(ctx, target, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + srv.BearerEnvelope()}},
	})
	if err != nil {
		return nil, resp, err
	}
	conn := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	t.Cleanup(func() { conn.Close() })
	return conn, resp, nil
}

// mustDialNode opens the node's connection on target and fails the test when
// the mock refuses it.
func mustDialNode(t *testing.T, srv *mockapi.Server, target string) net.Conn {
	t.Helper()
	conn, resp, err := dialNode(t, srv, target)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("open the node's connection: %v (status %d)", err, status)
	}
	return conn
}

// assertCarries writes payload into from and fails the test unless to reads
// exactly those bytes. The write runs on its own goroutine, so a payload larger
// than the socket buffers cannot stall the read.
func assertCarries(t *testing.T, from, to net.Conn, payload []byte) {
	t.Helper()
	wrote := make(chan error, 1)
	go func() {
		_, err := from.Write(payload)
		wrote <- err
	}()
	if err := to.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(to, got); err != nil {
		t.Fatalf("read the spliced bytes: %v", err)
	}
	if err := to.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("clear read deadline: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("the spliced bytes differ from the bytes written")
	}
	if err := <-wrote; err != nil {
		t.Fatalf("write the bytes to splice: %v", err)
	}
}

// awaitHangUp reads conn until its peer hangs up and returns the bytes read and
// the read's error, nil for a clean end of stream. It fails the test when conn
// is still open after 5 s.
//
// A relay that hangs up on the node's connection while it is reading from it
// drops the TCP connection at once, and that can beat the close frame, so the
// node's read may end in an error rather than EOF. Only the client's plain TCP
// connection is held to a clean end.
func awaitHangUp(t *testing.T, conn net.Conn, what string) ([]byte, error) {
	t.Helper()
	type result struct {
		data []byte
		err  error
	}
	ended := make(chan result, 1)
	go func() {
		data, err := io.ReadAll(conn)
		ended <- result{data, err}
	}()
	select {
	case r := <-ended:
		return r.data, r.err
	case <-time.After(5 * time.Second):
		conn.Close()
		<-ended
		t.Fatalf("%s is still open 5s later", what)
		return nil, nil
	}
}

// TestSessionConnection_RouteRefusals covers the answers the connection route
// gives before it accepts an upgrade, each against a relay still waiting, and
// that none of them takes the connection id: every relay is then served once
// its session is live again.
func TestSessionConnection_RouteRefusals(t *testing.T) {
	verifyNoGoroutineLeak(t)
	srv, ts := newTestServer(t)
	live := sessionOfKind("sess-conn-live", api.SessionKindSSH)
	other := sessionOfKind("sess-conn-other", api.SessionKindSSH)
	drained := sessionOfKind("sess-conn-drained", api.SessionKindSSH)
	lapsed := sessionOfKind("sess-conn-lapsed", api.SessionKindSSH)
	lapsed.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	configureSessions(t, ts.URL, live, other, drained, lapsed)

	resp := connectSSE(t, ts.URL, testMockNodeID, 30*time.Second)
	defer resp.Body.Close()
	frames := startSSEFrames(resp.Body)

	liveCID, port := openRelay(t, ts.URL, live.SessionID)
	liveClient, _ := attachClient(t, port, frames)
	drainedCID, port := openRelay(t, ts.URL, drained.SessionID)
	drainedClient, _ := attachClient(t, port, frames)
	lapsedCID, port := openRelay(t, ts.URL, lapsed.SessionID)
	lapsedClient, _ := attachClient(t, port, frames)
	// The fixture stops listing the drained session after its relay began to
	// wait, as a revocation that lands during an attach does.
	configureSessions(t, ts.URL, live, other, lapsed)

	// The route sits behind the bearer gate like every node route.
	gated := httptest.NewServer(srv.Handler())
	t.Cleanup(gated.Close)

	tests := []struct {
		name string
		url  string
		// plain sends a GET without the upgrade headers, upgradeOnly one with
		// Upgrade but no Connection: Upgrade, where the others dial a
		// WebSocket as the node does.
		plain       bool
		upgradeOnly bool
		bearer      bool
		wantStatus  int
		wantCode    string
	}{
		{
			name:       "another node's path",
			url:        sessionConnectionURL(ts.URL, "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff", live.SessionID, liveCID),
			bearer:     true,
			wantStatus: http.StatusForbidden, wantCode: "nsk_node_mismatch",
		},
		{
			name:       "unknown connection id",
			url:        sessionConnectionURL(ts.URL, testMockNodeID, live.SessionID, "0190a8b8-a0c0-4a0a-8a0a-a0a0a0a0a0ff"),
			bearer:     true,
			wantStatus: http.StatusNotFound, wantCode: "session_connection_not_found",
		},
		{
			name:       "connection id minted for another session",
			url:        sessionConnectionURL(ts.URL, testMockNodeID, other.SessionID, liveCID),
			bearer:     true,
			wantStatus: http.StatusNotFound, wantCode: "session_connection_not_found",
		},
		{
			name:       "session the fixture no longer lists",
			url:        sessionConnectionURL(ts.URL, testMockNodeID, drained.SessionID, drainedCID),
			bearer:     true,
			wantStatus: http.StatusConflict, wantCode: "session_not_active",
		},
		{
			name:       "session past its expires_at",
			url:        sessionConnectionURL(ts.URL, testMockNodeID, lapsed.SessionID, lapsedCID),
			bearer:     true,
			wantStatus: http.StatusConflict, wantCode: "session_not_active",
		},
		{
			name:       "no upgrade headers",
			url:        sessionConnectionURL(ts.URL, testMockNodeID, live.SessionID, liveCID),
			plain:      true,
			bearer:     true,
			wantStatus: http.StatusUpgradeRequired, wantCode: "upgrade_required",
		},
		{
			name:        "upgrade without connection upgrade",
			url:         sessionConnectionURL(ts.URL, testMockNodeID, live.SessionID, liveCID),
			upgradeOnly: true,
			bearer:      true,
			wantStatus:  http.StatusUpgradeRequired, wantCode: "upgrade_required",
		},
		{
			name:       "no bearer",
			url:        sessionConnectionURL(gated.URL, testMockNodeID, live.SessionID, liveCID),
			wantStatus: http.StatusUnauthorized, wantCode: "unauthorized",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var resp *http.Response
			switch {
			case tt.plain:
				resp = doRequest(t, http.MethodGet, tt.url, "")
				defer resp.Body.Close()
			case tt.upgradeOnly:
				req, err := http.NewRequest(http.MethodGet, tt.url, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Upgrade", "websocket")
				req.Header.Set("Connection", "keep-alive")
				resp, err = http.DefaultClient.Do(req)
				if err != nil {
					t.Fatalf("GET %s: %v", tt.url, err)
				}
				defer resp.Body.Close()
			case tt.bearer:
				conn, dialResp, err := dialNode(t, srv, tt.url)
				if err == nil {
					conn.Close()
					t.Fatal("the WebSocket upgrade succeeded, want it refused")
				}
				if dialResp == nil {
					t.Fatalf("dial error %v carries no response", err)
				}
				resp = dialResp
			default:
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				ws, dialResp, err := websocket.Dial(ctx, tt.url, nil)
				if err == nil {
					_ = ws.CloseNow()
					t.Fatal("the WebSocket upgrade succeeded without the bearer, want it refused")
				}
				if dialResp == nil {
					t.Fatalf("dial error %v carries no response", err)
				}
				resp = dialResp
			}
			if resp.StatusCode != tt.wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}
			if code := problemCode(t, resp); code != tt.wantCode {
				t.Errorf("code = %q, want %q", code, tt.wantCode)
			}
			if tt.wantStatus == http.StatusUpgradeRequired && resp.Header.Get("Upgrade") != "websocket" {
				t.Errorf("Upgrade = %q, want websocket", resp.Header.Get("Upgrade"))
			}
		})
	}

	// The two 404s, the two 409s and the two 426s count; the 403 and the
	// gate's 401 do not.
	a := srv.Assertions()
	if a.SessionConnectionRejectedCount != 6 {
		t.Errorf("session_connection_rejected_count = %d, want 6", a.SessionConnectionRejectedCount)
	}
	if a.UnauthorizedCount != 1 {
		t.Errorf("unauthorized_count = %d, want 1", a.UnauthorizedCount)
	}
	if a.SessionConnectionCount != 0 || a.SessionConnectionTimeoutCount != 0 {
		t.Errorf("session_connection_count = %d, session_connection_timeout_count = %d, want 0 and 0",
			a.SessionConnectionCount, a.SessionConnectionTimeoutCount)
	}

	// No refusal took a connection id: with both sessions live again, each
	// relay is served, and hanging up its client ends the node's connection.
	lapsed.ExpiresAt = time.Now().UTC().Add(time.Hour)
	configureSessions(t, ts.URL, live, other, drained, lapsed)
	for _, relay := range []struct {
		sid, cid string
		client   net.Conn
	}{
		{live.SessionID, liveCID, liveClient},
		{drained.SessionID, drainedCID, drainedClient},
		{lapsed.SessionID, lapsedCID, lapsedClient},
	} {
		node := mustDialNode(t, srv, sessionConnectionURL(ts.URL, testMockNodeID, relay.sid, relay.cid))
		assertCarries(t, relay.client, node, []byte("attach "+relay.sid))
		relay.client.Close()
		// The node's read may end in an error rather than EOF: see awaitHangUp.
		_, _ = awaitHangUp(t, node, "the node's connection for "+relay.sid)
	}
	if got := srv.Assertions().SessionConnectionCount; got != 3 {
		t.Errorf("session_connection_count = %d, want 3", got)
	}
}

func TestSessionConnect_RequiresSessionID(t *testing.T) {
	for _, tc := range []struct {
		name, body string
	}{
		{"empty session_id", `{"session_id":""}`},
		{"no session_id", `{}`},
		{"not json", `not json`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := doRequest(t, http.MethodPost, ts.URL+"/test/session-connect", tc.body)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
			}
		})
	}
}

func TestSessionConnect_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)
	for _, tc := range []struct {
		method, path string
	}{
		{http.MethodGet, "/test/session-connect"},
		{http.MethodPost, "/v1/nodes/" + testMockNodeID + "/sessions/sess-1/connections/conn-1"},
	} {
		resp := doRequest(t, tc.method, ts.URL+tc.path, "")
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s %s status = %d, want %d", tc.method, tc.path, resp.StatusCode, http.StatusMethodNotAllowed)
		}
	}
}

// TestSessionConnect_SplicesNodeConnectionToClient walks one attach: the
// client on the relay's port makes the mock publish one signed session_connect
// naming the session and the minted connection id, the node's WebSocket on the
// route is spliced to the client byte for byte in both directions, the id
// serves once, and the client hanging up ends the node's connection.
func TestSessionConnect_SplicesNodeConnectionToClient(t *testing.T) {
	verifyNoGoroutineLeak(t)
	srv, ts := newTestServer(t)
	verifier := mockVerifier(t, ts.URL)
	session := sessionOfKind("sess-conn-splice", api.SessionKindSSH)
	configureSessions(t, ts.URL, session)

	resp := connectSSE(t, ts.URL, testMockNodeID, 30*time.Second)
	defer resp.Body.Close()
	frames := startSSEFrames(resp.Body)

	cid, port := openRelay(t, ts.URL, session.SessionID)
	client, env := attachClient(t, port, frames)

	if want := "evt-session-connect-" + cid; env.ID != want {
		t.Errorf("event id = %q, want %q", env.ID, want)
	}
	if err := verifier.Verify(context.Background(), env); err != nil {
		t.Errorf("the agent's verifier refused the session_connect envelope: %v", err)
	}
	var req api.SessionConnectRequest
	if err := json.Unmarshal(env.Payload, &req); err != nil {
		t.Fatalf("decode the session_connect payload: %v", err)
	}
	if req.SessionID != session.SessionID || req.ConnectionID != cid {
		t.Errorf("payload names session %q and connection %q, want %q and %q",
			req.SessionID, req.ConnectionID, session.SessionID, cid)
	}
	if got := req.ExpiresAt.Sub(env.IssuedAt); got != mockapi.DefaultSessionConnectWait {
		t.Errorf("expires_at lies %v after issued_at, want %v", got, mockapi.DefaultSessionConnectWait)
	}
	var header struct {
		EventID    string    `json:"event_id"`
		OccurredAt time.Time `json:"occurred_at"`
	}
	if err := json.Unmarshal(env.Payload, &header); err != nil {
		t.Fatalf("decode the session_connect header members: %v", err)
	}
	if !canonicalUUIDRe.MatchString(header.EventID) || header.EventID == cid {
		t.Errorf("event_id = %q, want a canonical UUID of its own", header.EventID)
	}
	if !header.OccurredAt.Equal(env.IssuedAt) {
		t.Errorf("occurred_at = %v, want the envelope's issued_at %v", header.OccurredAt, env.IssuedAt)
	}

	// The relay takes one client and closes its listener before it publishes.
	if second, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 10*time.Second); err == nil {
		second.Close()
		t.Error("a second client reached the relay's port, want the listener closed after the first")
	}

	target := sessionConnectionURL(ts.URL, testMockNodeID, session.SessionID, cid)
	node := mustDialNode(t, srv, target)
	toNode := make([]byte, 64*1024)
	if _, err := rand.Read(toNode); err != nil {
		t.Fatalf("generate bytes: %v", err)
	}
	toClient := make([]byte, 256)
	for i := range toClient {
		toClient[i] = byte(255 - i)
	}
	assertCarries(t, client, node, toNode)
	assertCarries(t, node, client, toClient)
	a := srv.Assertions()
	if a.SessionConnectionCount != 1 {
		t.Errorf("session_connection_count = %d, want 1", a.SessionConnectionCount)
	}
	if a.SessionConnectionTimeoutCount != 0 {
		t.Errorf("session_connection_timeout_count = %d, want 0", a.SessionConnectionTimeoutCount)
	}

	// The id serves once.
	if conn, resp, err := dialNode(t, srv, target); err == nil {
		conn.Close()
		t.Error("a second open of the delivered connection id succeeded, want 404")
	} else if resp == nil || resp.StatusCode != http.StatusNotFound || problemCode(t, resp) != "session_connection_not_found" {
		t.Errorf("a second open of the delivered connection id failed with %v, want 404 session_connection_not_found", err)
	}
	if got := srv.Assertions().SessionConnectionRejectedCount; got != 1 {
		t.Errorf("session_connection_rejected_count = %d, want 1", got)
	}

	client.Close()
	// The node's read may end in an error rather than EOF: see awaitHangUp.
	_, _ = awaitHangUp(t, node, "the node's connection after the client hung up")

	// Exactly one session_connect: the next frame is an event injected now.
	marker, _ := json.Marshal(makeEnvelope("marker", "evt-conn-marker", json.RawMessage(`{}`)))
	injectResp := doRequest(t, http.MethodPost, ts.URL+"/test/inject-event", string(marker))
	injectResp.Body.Close()
	frame, ok := frames.next(5 * time.Second)
	if !ok {
		t.Fatal("timed out waiting for the marker event")
	}
	if got := sseFrameEnvelope(t, frame); got.ID != "evt-conn-marker" {
		t.Errorf("next event after the attach = %q (%s), want the marker", got.ID, got.Type)
	}
}

// TestSessionConnect_ServesTheAgentsClient drives the attach with the agent's
// own client: api.ControlPlane.OpenSessionConnection, presenting the node's
// bearer to the gate itself, opens the connection the relay awaits, and reads
// the route's refusal of a second open as the *APIError its caller logs.
func TestSessionConnect_ServesTheAgentsClient(t *testing.T) {
	verifyNoGoroutineLeak(t)
	srv, ts := newTestServer(t)
	gated := httptest.NewServer(srv.Handler())
	t.Cleanup(gated.Close)
	session := sessionOfKind("sess-conn-agent", api.SessionKindSSH)
	configureSessions(t, ts.URL, session)

	resp := connectSSE(t, ts.URL, testMockNodeID, 30*time.Second)
	defer resp.Body.Close()
	frames := startSSEFrames(resp.Body)

	cp, err := api.NewControlPlane(api.Config{BaseURL: gated.URL}, "e2e", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("NewControlPlane: %v", err)
	}
	cp.SetAuthToken(srv.BearerEnvelope())

	cid, port := openRelay(t, ts.URL, session.SessionID)
	client, _ := attachClient(t, port, frames)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	node, err := cp.OpenSessionConnection(ctx, testMockNodeID, session.SessionID, cid)
	if err != nil {
		t.Fatalf("OpenSessionConnection: %v", err)
	}
	t.Cleanup(func() { node.Close() })
	assertCarries(t, client, node, []byte("SSH-2.0-OpenSSH_9.6\r\n"))
	assertCarries(t, node, client, []byte("SSH-2.0-plexd\r\n"))
	a := srv.Assertions()
	if a.SessionConnectionCount != 1 || a.UnauthorizedCount != 0 {
		t.Errorf("session_connection_count = %d, unauthorized_count = %d, want 1 and 0",
			a.SessionConnectionCount, a.UnauthorizedCount)
	}

	_, err = cp.OpenSessionConnection(ctx, testMockNodeID, session.SessionID, cid)
	var apiErr *api.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound || apiErr.Code != "session_connection_not_found" {
		t.Errorf("a second open = %v, want an *APIError with 404 session_connection_not_found", err)
	}

	client.Close()
	// The node's read may end in an error rather than EOF: see awaitHangUp.
	_, _ = awaitHangUp(t, node, "the agent's connection after the client hung up")
}

// TestSessionConnect_NodeHangUpClosesClient covers the other direction of the
// splice: the node closing its connection ends the client's.
func TestSessionConnect_NodeHangUpClosesClient(t *testing.T) {
	verifyNoGoroutineLeak(t)
	srv, ts := newTestServer(t)
	session := sessionOfKind("sess-conn-hangup", api.SessionKindSSH)
	configureSessions(t, ts.URL, session)

	resp := connectSSE(t, ts.URL, testMockNodeID, 30*time.Second)
	defer resp.Body.Close()
	frames := startSSEFrames(resp.Body)

	cid, port := openRelay(t, ts.URL, session.SessionID)
	client, _ := attachClient(t, port, frames)
	node := mustDialNode(t, srv, sessionConnectionURL(ts.URL, testMockNodeID, session.SessionID, cid))
	assertCarries(t, node, client, []byte("SSH-2.0-plexd\r\n"))

	node.Close()
	if _, err := awaitHangUp(t, client, "the client after the node hung up"); err != nil {
		t.Errorf("the client's read ended with %v, want EOF", err)
	}
}

// TestSessionConnect_RelayTimesOutWithoutNode covers a node that never
// connects: the relay closes its client once expires_at passes, counts the
// timeout, and the expired connection id is a 404 from then on.
func TestSessionConnect_RelayTimesOutWithoutNode(t *testing.T) {
	verifyNoGoroutineLeak(t)
	srv, ts := newSessionConnectServer(t, 300*time.Millisecond)
	session := sessionOfKind("sess-conn-timeout", api.SessionKindSSH)
	configureSessions(t, ts.URL, session)

	resp := connectSSE(t, ts.URL, testMockNodeID, 30*time.Second)
	defer resp.Body.Close()
	frames := startSSEFrames(resp.Body)

	cid, port := openRelay(t, ts.URL, session.SessionID)
	client, env := attachClient(t, port, frames)
	var req api.SessionConnectRequest
	if err := json.Unmarshal(env.Payload, &req); err != nil {
		t.Fatalf("decode the session_connect payload: %v", err)
	}

	data, err := awaitHangUp(t, client, "the client of a relay the node never served")
	if err != nil || len(data) != 0 {
		t.Errorf("the client read %q and ended with %v, want EOF and nothing", data, err)
	}
	if now := time.Now(); now.Before(req.ExpiresAt) {
		t.Errorf("the relay closed its client at %v, before expires_at %v", now, req.ExpiresAt)
	}
	a := srv.Assertions()
	if a.SessionConnectionTimeoutCount != 1 {
		t.Errorf("session_connection_timeout_count = %d, want 1", a.SessionConnectionTimeoutCount)
	}
	if a.SessionConnectionCount != 0 {
		t.Errorf("session_connection_count = %d, want 0", a.SessionConnectionCount)
	}

	// The connection id expired with the relay's wait.
	conn, dialResp, err := dialNode(t, srv, sessionConnectionURL(ts.URL, testMockNodeID, session.SessionID, cid))
	if err == nil {
		conn.Close()
		t.Fatal("an open after expires_at succeeded, want 404")
	}
	if dialResp == nil || dialResp.StatusCode != http.StatusNotFound {
		t.Fatalf("an open after expires_at failed with %v, want 404", err)
	}
	if code := problemCode(t, dialResp); code != "session_connection_not_found" {
		t.Errorf("code = %q, want %q", code, "session_connection_not_found")
	}
	if got := srv.Assertions().SessionConnectionRejectedCount; got != 1 {
		t.Errorf("session_connection_rejected_count = %d, want 1", got)
	}
}

// ---------------------------------------------------------------------------
// Last request body capture
// ---------------------------------------------------------------------------

func TestLastRequest_Returns404WhenNoCapturedBody(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/test/last-request/drift")
	if err != nil {
		t.Fatalf("GET last-request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusNotFound)
	}
}

func TestLastRequest_ReturnsCapturedBody(t *testing.T) {
	_, ts := newTestServer(t)

	// Send a capabilities request to capture the body.
	resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/capabilities", capabilitiesBody)
	resp.Body.Close()

	// Retrieve the captured body.
	resp, err := http.Get(ts.URL + "/test/last-request/capabilities")
	if err != nil {
		t.Fatalf("GET last-request: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/octet-stream" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/octet-stream")
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(body) != capabilitiesBody {
		t.Errorf("captured body = %q, want %q", string(body), capabilitiesBody)
	}
}

func TestLastRequest_RegisterBodyCaptured(t *testing.T) {
	_, ts := newTestServer(t)

	// Send a register request to capture the body.
	resp, err := http.Post(ts.URL+"/v1/register", "application/json", strings.NewReader(registerBody))
	if err != nil {
		t.Fatalf("POST register: %v", err)
	}
	resp.Body.Close()

	// Retrieve the captured body via the HTTP endpoint.
	resp, err = http.Get(ts.URL + "/test/last-request/register")
	if err != nil {
		t.Fatalf("GET last-request/register: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/octet-stream" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/octet-stream")
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(body) != registerBody {
		t.Errorf("captured body = %q, want %q", string(body), registerBody)
	}
}

func TestLastRequestBody_InitiallyEmpty(t *testing.T) {
	srv, _ := newTestServer(t)

	_, ok := srv.LastRequestBody("drift")
	if ok {
		t.Error("expected no captured body initially")
	}
}

func TestLastRequestBody_StoredAfterCapture(t *testing.T) {
	srv, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/capabilities", capabilitiesBody)
	resp.Body.Close()

	data, ok := srv.LastRequestBody("capabilities")
	if !ok {
		t.Fatal("expected captured body")
	}
	if string(data) != capabilitiesBody {
		t.Errorf("captured body = %q, want %q", string(data), capabilitiesBody)
	}
}

// ---------------------------------------------------------------------------
// Edge cases
// ---------------------------------------------------------------------------

func TestUnknownRoute_Returns404(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/v1/does-not-exist")
	if err != nil {
		t.Fatalf("GET unknown: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusNotFound)
	}
}

func TestHandler_NotNil(t *testing.T) {
	srv := mockapi.New()
	if srv.Handler() == nil {
		t.Error("Handler() returned nil")
	}
}

// ---------------------------------------------------------------------------
// SSE broadcast / inject-event
// ---------------------------------------------------------------------------

func TestInjectEvent_DeliversToConnectedClient(t *testing.T) {
	srv := mockapi.New()
	srv.KeepAliveInterval = 10 * time.Second // long interval so keep-alives don't interfere
	ts := httptest.NewServer(withBearerEnvelope(srv))
	t.Cleanup(ts.Close)

	// Connect an SSE client. The stream tails from now, so nothing arrives until
	// an event is injected.
	resp := connectSSE(t, ts.URL, "node-1", 5*time.Second)
	defer resp.Body.Close()
	frames := startSSEFrames(resp.Body)

	// Inject an event via POST /test/inject-event.
	envJSON, _ := json.Marshal(makeEnvelope("test_injected", "evt-inject-001", json.RawMessage(`{"action":"test"}`)))
	injectResp := doRequest(t, http.MethodPost, ts.URL+"/test/inject-event", string(envJSON))
	defer injectResp.Body.Close()
	if injectResp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /test/inject-event status = %d, want %d", injectResp.StatusCode, http.StatusNoContent)
	}

	// Read the injected event from the SSE stream.
	injectedEvt, ok := frames.next(3 * time.Second)
	if !ok {
		t.Fatal("timed out waiting for injected event")
	}
	if !strings.Contains(injectedEvt, "test_injected") {
		t.Errorf("expected injected event type, got: %q", injectedEvt)
	}
	if !strings.Contains(injectedEvt, "evt-inject-001") {
		t.Errorf("expected injected event ID, got: %q", injectedEvt)
	}
	if !strings.Contains(injectedEvt, `"action":"test"`) {
		t.Errorf("expected injected payload in data, got: %q", injectedEvt)
	}
}

func TestInjectEvent_CounterIncrements(t *testing.T) {
	_, ts := newTestServer(t)

	envJSON, _ := json.Marshal(makeEnvelope("test_counter", "evt-counter-001", json.RawMessage(`{}`)))

	// Inject twice.
	for i := 0; i < 2; i++ {
		resp := doRequest(t, http.MethodPost, ts.URL+"/test/inject-event", string(envJSON))
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("inject #%d: status = %d, want %d", i+1, resp.StatusCode, http.StatusNoContent)
		}
	}

	a := getAssertions(t, ts.URL)
	if a.InjectEventCount != 2 {
		t.Errorf("inject_event_count = %d, want 2", a.InjectEventCount)
	}
}

func TestInjectEvent_MultipleClients(t *testing.T) {
	srv := mockapi.New()
	srv.KeepAliveInterval = 10 * time.Second
	ts := httptest.NewServer(withBearerEnvelope(srv))
	t.Cleanup(ts.Close)

	// Connect two SSE clients, each tailing from now.
	readers := make([]*sseFrames, 2)
	for i := range readers {
		resp := connectSSE(t, ts.URL, "node-1", 5*time.Second)
		defer resp.Body.Close()
		readers[i] = startSSEFrames(resp.Body)
	}

	// Inject one event.
	envJSON, _ := json.Marshal(makeEnvelope("multi_test", "evt-multi-001", json.RawMessage(`{"multi":true}`)))
	injectResp := doRequest(t, http.MethodPost, ts.URL+"/test/inject-event", string(envJSON))
	injectResp.Body.Close()

	// Both clients should receive the event.
	for i, f := range readers {
		evt, ok := f.next(3 * time.Second)
		if !ok {
			t.Fatalf("client %d: timed out waiting for event", i)
		}
		if !strings.Contains(evt, "multi_test") {
			t.Errorf("client %d: expected multi_test event, got: %q", i, evt)
		}
		if !strings.Contains(evt, "evt-multi-001") {
			t.Errorf("client %d: expected event ID evt-multi-001, got: %q", i, evt)
		}
	}
}

func TestInjectEvent_InvalidBody_Returns400(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPost, ts.URL+"/test/inject-event", "not-json")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
}

// ---------------------------------------------------------------------------
// State enriched fixture tests
// ---------------------------------------------------------------------------

func getState(t *testing.T, baseURL string) api.NodeStateSnapshot {
	t.Helper()
	resp, err := http.Get(baseURL + "/v1/nodes/node-1/state")
	if err != nil {
		t.Fatalf("GET state: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	var state api.NodeStateSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&state); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return state
}

func TestState_ReturnsBridgeSubtree(t *testing.T) {
	_, ts := newTestServer(t)
	state := getState(t, ts.URL)

	if state.Bridge == nil {
		t.Fatal("Bridge is nil")
	}
	// The bridge subtree carries four of its five children; the fixture asks
	// for no relay over TLS, so desktop_relay is null.
	if state.Bridge.DesktopRelay != nil {
		t.Errorf("Bridge.DesktopRelay = %+v, want nil", state.Bridge.DesktopRelay)
	}
	if state.Bridge.Relay == nil {
		t.Error("Bridge.Relay is nil")
	}
	if state.Bridge.UserAccess == nil {
		t.Error("Bridge.UserAccess is nil")
	}
	if state.Bridge.Ingress == nil {
		t.Error("Bridge.Ingress is nil")
	}
	if state.Bridge.SiteToSite == nil {
		t.Error("Bridge.SiteToSite is nil")
	}
}

func TestState_ReturnsRelayChild(t *testing.T) {
	_, ts := newTestServer(t)
	state := getState(t, ts.URL)

	if state.Bridge == nil || state.Bridge.Relay == nil {
		t.Fatal("Bridge.Relay is nil")
	}
	relay := state.Bridge.Relay
	if !relay.Enabled {
		t.Error("Relay.Enabled = false, want true")
	}
	if relay.ListenPort != 51820 {
		t.Errorf("Relay.ListenPort = %d, want 51820", relay.ListenPort)
	}
	if len(relay.Assignments) != 1 {
		t.Fatalf("len(Relay.Assignments) = %d, want 1", len(relay.Assignments))
	}
	a := relay.Assignments[0]
	if a.PeerNodeID != "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1" {
		t.Errorf("Relay.Assignments[0].PeerNodeID = %q, want 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", a.PeerNodeID)
	}
	if a.FallbackEndpoint != "203.0.113.1" {
		t.Errorf("Relay.Assignments[0].FallbackEndpoint = %q, want 203.0.113.1", a.FallbackEndpoint)
	}
	if a.FallbackEndpointPort != 51820 {
		t.Errorf("Relay.Assignments[0].FallbackEndpointPort = %d, want 51820", a.FallbackEndpointPort)
	}

	// The assignment mirrors the fallback_endpoint of the peer it names.
	found := false
	for _, p := range state.Peers {
		if p.NodeID != a.PeerNodeID {
			continue
		}
		found = true
		if want := a.FallbackEndpoint + ":" + strconv.Itoa(a.FallbackEndpointPort); p.FallbackEndpoint != want {
			t.Errorf("peer %s fallback_endpoint = %q, want %q to match its relay assignment", p.NodeID, p.FallbackEndpoint, want)
		}
	}
	if !found {
		t.Errorf("no peer %s in the fixture, want the peer the relay assignment names", a.PeerNodeID)
	}

	// The fixture's relay block holds no relay peer, and the pull serves the
	// member as [], as a control plane that knows Areas does, never as null.
	var bridge struct {
		Relay map[string]json.RawMessage `json:"relay"`
	}
	if err := json.Unmarshal(stateEnvelope(t, ts.URL)["bridge"], &bridge); err != nil {
		t.Fatalf("decode bridge.relay: %v", err)
	}
	if got, ok := bridge.Relay["relay_peers"]; !ok || string(got) != "[]" {
		t.Errorf("bridge.relay relay_peers = %s (present %t), want []", got, ok)
	}
}

func TestState_ReturnsUserAccessChild(t *testing.T) {
	_, ts := newTestServer(t)
	state := getState(t, ts.URL)

	if state.Bridge == nil || state.Bridge.UserAccess == nil {
		t.Fatal("Bridge.UserAccess is nil")
	}
	ua := state.Bridge.UserAccess
	if !ua.Enabled {
		t.Error("UserAccess.Enabled = false, want true")
	}
	want := []api.UserAccessProvider{
		{
			ID:          "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1",
			Slug:        "field-team",
			Kind:        api.UserAccessKindWireGuard,
			ListenPort:  51821,
			AddressPool: "10.98.0.0/24",
			MaxDevices:  64,
			Devices: []api.UserAccessDevice{{
				ID:        "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1",
				Slug:      "alice-laptop",
				PublicKey: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
				Address:   "10.98.0.2",
			}},
			Rules: []api.UserAccessRule{
				{
					DeviceID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1", Protocol: "tcp", DestinationCIDR: "10.99.0.2/32",
					Ports: &api.PortRange{From: 443, To: 443}, Log: true,
				},
				{Protocol: "icmp", DestinationCIDR: "10.99.0.0/24"},
			},
		},
		{
			ID:             "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2",
			Slug:           "tailnet",
			Kind:           api.UserAccessKindTailscale,
			AuthSecretName: "ts-join",
			Rules:          []api.UserAccessRule{},
		},
	}
	if !reflect.DeepEqual(ua.Providers, want) {
		t.Errorf("UserAccess.Providers =\n  %s\nwant\n  %s", settingsJSON(t, ua.Providers), settingsJSON(t, want))
	}
	for _, p := range ua.Providers {
		if !api.ValidUserAccessProviderID(p.ID) {
			t.Errorf("provider %s has an id the control plane would refuse", p.Slug)
		}
		for _, d := range p.Devices {
			if key, err := base64.StdEncoding.DecodeString(d.PublicKey); err != nil || len(d.PublicKey) != 44 || len(key) != 32 {
				t.Errorf("device %s has no 44-character key of 32 bytes", d.Slug)
			}
		}
	}

	// The wire carries the members of each provider's kind and no others.
	resp, err := http.Get(ts.URL + "/v1/nodes/node-1/state")
	if err != nil {
		t.Fatalf("GET state: %v", err)
	}
	defer resp.Body.Close()
	var raw struct {
		Bridge struct {
			UserAccess struct {
				Providers []map[string]json.RawMessage `json:"providers"`
			} `json:"user_access"`
		} `json:"bridge"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	wantKeys := [][]string{
		{"address_pool", "devices", "id", "kind", "listen_port", "max_devices", "rules", "slug"},
		{"auth_secret_name", "id", "kind", "rules", "slug"},
	}
	if len(raw.Bridge.UserAccess.Providers) != len(wantKeys) {
		t.Fatalf("%d providers on the wire, want %d", len(raw.Bridge.UserAccess.Providers), len(wantKeys))
	}
	for i, p := range raw.Bridge.UserAccess.Providers {
		var got []string
		for k := range p {
			got = append(got, k)
		}
		sort.Strings(got)
		if !reflect.DeepEqual(got, wantKeys[i]) {
			t.Errorf("provider %d members = %q, want %q", i, got, wantKeys[i])
		}
	}
}

func TestState_ReturnsIngressChild(t *testing.T) {
	_, ts := newTestServer(t)
	state := getState(t, ts.URL)

	if state.Bridge == nil || state.Bridge.Ingress == nil {
		t.Fatal("Bridge.Ingress is nil")
	}
	ing := state.Bridge.Ingress
	if !ing.Enabled {
		t.Error("Ingress.Enabled = false, want true")
	}
	if len(ing.Rules) != 1 {
		t.Fatalf("len(Ingress.Rules) = %d, want 1", len(ing.Rules))
	}
	want := api.IngressRule{
		ID:            "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1",
		Slug:          "web",
		Protocol:      api.IngressProtocolTCP,
		ListenPort:    443,
		Mode:          api.IngressModePassthrough,
		SNIHost:       "web.e2e.internal",
		Targets:       []api.IngressTarget{{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", Address: "10.99.0.2", Port: 8443}},
		TargetNodeID:  "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
		TargetAddress: "10.99.0.2",
		TargetPort:    8443,
	}
	if got := ing.Rules[0]; !got.Equal(want) {
		t.Errorf("Ingress.Rules[0] = %+v, want %+v", got, want)
	}
}

// TestConfigureState_IngressRuleTargets posts the served state back to
// /test/configure-state and reads the fixture rule's targets from the next
// pull, then posts the rule with a second target and reads both back in
// their order.
func TestConfigureState_IngressRuleTargets(t *testing.T) {
	_, ts := newTestServer(t)
	first := api.IngressTarget{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", Address: "10.99.0.2", Port: 8443}
	second := api.IngressTarget{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", Address: "10.99.0.3", Port: 8443}

	// servedTargets returns the targets of the served rule as the wire
	// carries them, so the test reads the member and not a default of the
	// decode.
	servedTargets := func() []api.IngressTarget {
		t.Helper()
		var bridge struct {
			Ingress struct {
				Rules []struct {
					Targets *[]api.IngressTarget `json:"targets"`
				} `json:"rules"`
			} `json:"ingress"`
		}
		if err := json.Unmarshal(stateEnvelope(t, ts.URL)["bridge"], &bridge); err != nil {
			t.Fatalf("decode served bridge: %v", err)
		}
		if len(bridge.Ingress.Rules) != 1 || bridge.Ingress.Rules[0].Targets == nil {
			t.Fatalf("served ingress rules = %+v, want one rule that carries targets", bridge.Ingress.Rules)
		}
		return *bridge.Ingress.Rules[0].Targets
	}

	envelope := stateEnvelope(t, ts.URL)
	configureStateEnvelope(t, ts.URL, envelope)
	if got := servedTargets(); !reflect.DeepEqual(got, []api.IngressTarget{first}) {
		t.Errorf("targets after the round trip = %+v, want the fixture's one target %+v", got, first)
	}

	var bridge api.BridgeSnapshot
	if err := json.Unmarshal(envelope["bridge"], &bridge); err != nil {
		t.Fatalf("decode bridge: %v", err)
	}
	bridge.Ingress.Rules[0].Targets = append(bridge.Ingress.Rules[0].Targets, second)
	raw, err := json.Marshal(bridge)
	if err != nil {
		t.Fatalf("marshal bridge: %v", err)
	}
	envelope["bridge"] = raw
	configureStateEnvelope(t, ts.URL, envelope)
	if got, want := servedTargets(), []api.IngressTarget{first, second}; !reflect.DeepEqual(got, want) {
		t.Errorf("targets after configure-state = %+v, want %+v", got, want)
	}
}

// TestConfigureState_IngressRuleConditions posts a bridge block whose rules
// carry request conditions and strip_path_prefix, as the control plane sends
// them, and reads both members back from the next pull.
func TestConfigureState_IngressRuleConditions(t *testing.T) {
	_, ts := newTestServer(t)
	envelope := stateEnvelope(t, ts.URL)
	envelope["bridge"] = json.RawMessage(`{"ingress": {"enabled": true, "rules": [
		{"id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f6", "slug": "shop-api", "protocol": "tcp", "listen_port": 443,
		 "mode": "terminate", "sni_host": "shop.example.com", "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2",
		 "target_address": "10.42.0.8", "target_port": 8080, "certificate_secret_name": "shop-cert",
		 "conditions": {"path_prefix": "/api", "headers": [{"name": "x-tenant", "value": "acme"}]},
		 "strip_path_prefix": true},
		{"id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f7", "slug": "shop-web", "protocol": "tcp", "listen_port": 443,
		 "mode": "terminate", "sni_host": "shop.example.com", "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
		 "target_address": "10.42.0.7", "target_port": 3000, "certificate_secret_name": "shop-cert",
		 "conditions": {"path_prefix": "/"}}]}}`)
	configureStateEnvelope(t, ts.URL, envelope)

	state := getState(t, ts.URL)
	if state.Bridge == nil || state.Bridge.Ingress == nil || len(state.Bridge.Ingress.Rules) != 2 {
		t.Fatalf("Bridge after configure-state = %+v, want two ingress rules", state.Bridge)
	}
	api1, web := state.Bridge.Ingress.Rules[0], state.Bridge.Ingress.Rules[1]
	wantAPI := api.IngressConditions{PathPrefix: "/api", Headers: []api.IngressHeaderCondition{{Name: "x-tenant", Value: "acme"}}}
	if !reflect.DeepEqual(api1.Conditions, wantAPI) || !api1.StripPathPrefix {
		t.Errorf("shop-api Conditions, StripPathPrefix = %+v, %v, want %+v, true", api1.Conditions, api1.StripPathPrefix, wantAPI)
	}
	if web.Conditions.PathPrefix != "/" || len(web.Conditions.Headers) != 0 || web.StripPathPrefix {
		t.Errorf("shop-web Conditions, StripPathPrefix = %+v, %v, want the prefix / alone, false", web.Conditions, web.StripPathPrefix)
	}

	raw := stateEnvelope(t, ts.URL)["bridge"]
	if strings.Count(string(raw), `"strip_path_prefix"`) != 1 {
		t.Errorf("served bridge %s carries strip_path_prefix %d times, want once (shop-api only)", raw, strings.Count(string(raw), `"strip_path_prefix"`))
	}
}

// TestConfigureState_IngressRuleClientAuth posts a bridge block whose rules
// carry client_auth, as the control plane sends it, and reads it back from
// the next pull: a bundle byte for byte, a client_auth of {} as a requirement
// with an empty bundle, and a client_auth of null as no requirement, served
// without the member. The served block posted back serves the same rules.
func TestConfigureState_IngressRuleClientAuth(t *testing.T) {
	_, ts := newTestServer(t)
	const bundle = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUc2VsZi1zaWduZWQrL3Rlc3Q=\n-----END CERTIFICATE-----\n" +
		"-----BEGIN CERTIFICATE-----\nMIIBtDCCAVqgAwIBAgIUc2Vjb25kK2F1dGhvcml0eQ==\n-----END CERTIFICATE-----\n"
	quoted, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}
	envelope := stateEnvelope(t, ts.URL)
	envelope["bridge"] = json.RawMessage(`{"ingress": {"enabled": true, "rules": [
		{"id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f6", "slug": "shop-api", "protocol": "tcp", "listen_port": 443,
		 "mode": "terminate", "sni_host": "shop.example.com", "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2",
		 "target_address": "10.42.0.8", "target_port": 8080, "certificate_secret_name": "shop-cert",
		 "client_auth": {"ca_bundle": ` + string(quoted) + `}},
		{"id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f7", "slug": "shop-admin", "protocol": "tcp", "listen_port": 443,
		 "mode": "terminate", "sni_host": "admin.example.com", "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
		 "target_address": "10.42.0.7", "target_port": 3000, "certificate_secret_name": "admin-cert",
		 "client_auth": {}},
		{"id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f8", "slug": "shop-web", "protocol": "tcp", "listen_port": 443,
		 "mode": "terminate", "sni_host": "www.example.com", "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
		 "target_address": "10.42.0.7", "target_port": 8080, "certificate_secret_name": "www-cert",
		 "client_auth": null}]}}`)
	configureStateEnvelope(t, ts.URL, envelope)

	state := getState(t, ts.URL)
	if state.Bridge == nil || state.Bridge.Ingress == nil || len(state.Bridge.Ingress.Rules) != 3 {
		t.Fatalf("Bridge after configure-state = %+v, want three ingress rules", state.Bridge)
	}
	rules := state.Bridge.Ingress.Rules
	if ca := rules[0].ClientAuth; ca == nil || ca.CABundle != bundle {
		t.Errorf("shop-api ClientAuth = %+v, want the bundle as posted", ca)
	}
	if ca := rules[1].ClientAuth; ca == nil || ca.CABundle != "" {
		t.Errorf("shop-admin ClientAuth = %+v, want a requirement with an empty bundle", ca)
	}
	if ca := rules[2].ClientAuth; ca != nil {
		t.Errorf("shop-web ClientAuth = %+v, want nil", ca)
	}

	// The wire carries the member of the first two rules with ca_bundle alone,
	// and not the member of the third.
	var served struct {
		Ingress struct {
			Rules []map[string]json.RawMessage `json:"rules"`
		} `json:"ingress"`
	}
	if err := json.Unmarshal(stateEnvelope(t, ts.URL)["bridge"], &served); err != nil {
		t.Fatalf("decode served bridge: %v", err)
	}
	if len(served.Ingress.Rules) != 3 {
		t.Fatalf("served %d ingress rules, want 3", len(served.Ingress.Rules))
	}
	for i, want := range []map[string]string{{"ca_bundle": bundle}, {"ca_bundle": ""}} {
		var got map[string]string
		if err := json.Unmarshal(served.Ingress.Rules[i]["client_auth"], &got); err != nil {
			t.Fatalf("decode served client_auth of rule %d: %v", i, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("served client_auth of rule %d = %q, want %q", i, got, want)
		}
	}
	if ca, sent := served.Ingress.Rules[2]["client_auth"]; sent {
		t.Errorf("served shop-web carries client_auth %s, want no member", ca)
	}

	configureStateEnvelope(t, ts.URL, stateEnvelope(t, ts.URL))
	again := getState(t, ts.URL)
	if again.Bridge == nil || again.Bridge.Ingress == nil || len(again.Bridge.Ingress.Rules) != len(rules) {
		t.Fatalf("Bridge after the second round trip = %+v, want three ingress rules", again.Bridge)
	}
	for i, rule := range again.Bridge.Ingress.Rules {
		if !rule.Equal(rules[i]) {
			t.Errorf("rule %d after the second round trip = %+v, want %+v", i, rule, rules[i])
		}
	}
}

// TestState_ReturnsSiteToSiteChild pins the fixture's site_to_site block:
// the two tunnels of the contract's example, in the shape the control plane
// delivers, each with the members of its kind and no others.
func TestState_ReturnsSiteToSiteChild(t *testing.T) {
	_, ts := newTestServer(t)
	state := getState(t, ts.URL)

	if state.Bridge == nil || state.Bridge.SiteToSite == nil {
		t.Fatal("Bridge.SiteToSite is nil")
	}
	s2s := state.Bridge.SiteToSite
	if !s2s.Enabled {
		t.Error("SiteToSite.Enabled = false, want true")
	}
	want := []api.SiteToSiteTunnel{
		{
			ID:              "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1",
			Slug:            "branch-berlin",
			Kind:            api.SiteToSiteKindWireGuard,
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
			Kind:           api.SiteToSiteKindIPsec,
			RemoteHost:     "203.0.113.10",
			RemotePort:     500,
			AllowedSubnets: []string{"10.30.0.0/16", "10.31.0.0/16"},
			AuthSecretName: "dc-east-ike",
		},
	}
	if !reflect.DeepEqual(s2s.Tunnels, want) {
		t.Errorf("SiteToSite.Tunnels =\n  %+v\nwant\n  %+v", s2s.Tunnels, want)
	}
	for _, tunnel := range s2s.Tunnels {
		if !api.ValidSiteToSiteTunnelID(tunnel.ID) {
			t.Errorf("tunnel %s has an id the control plane would refuse", tunnel.Slug)
		}
		if tunnel.RemotePublicKey == "" {
			continue
		}
		if key, err := base64.StdEncoding.DecodeString(tunnel.RemotePublicKey); err != nil || len(tunnel.RemotePublicKey) != 44 || len(key) != 32 {
			t.Errorf("tunnel %s has no remote public key of 44 characters and 32 bytes", tunnel.Slug)
		}
	}

	// The wire carries the members of each tunnel's kind and no others.
	resp, err := http.Get(ts.URL + "/v1/nodes/node-1/state")
	if err != nil {
		t.Fatalf("GET state: %v", err)
	}
	defer resp.Body.Close()
	var raw struct {
		Bridge struct {
			SiteToSite struct {
				Tunnels []map[string]json.RawMessage `json:"tunnels"`
			} `json:"site_to_site"`
		} `json:"bridge"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	wantKeys := [][]string{
		{"allowed_subnets", "auth_secret_name", "id", "kind", "listen_port", "remote_host", "remote_port", "remote_public_key", "slug"},
		{"allowed_subnets", "auth_secret_name", "id", "kind", "remote_host", "remote_port", "slug"},
	}
	if len(raw.Bridge.SiteToSite.Tunnels) != len(wantKeys) {
		t.Fatalf("%d tunnels on the wire, want %d", len(raw.Bridge.SiteToSite.Tunnels), len(wantKeys))
	}
	for i, tunnel := range raw.Bridge.SiteToSite.Tunnels {
		var got []string
		for k := range tunnel {
			got = append(got, k)
		}
		sort.Strings(got)
		if !reflect.DeepEqual(got, wantKeys[i]) {
			t.Errorf("tunnel %d members = %q, want %q", i, got, wantKeys[i])
		}
	}
}

func TestState_ReturnsStateBlockEntries(t *testing.T) {
	_, ts := newTestServer(t)
	state := getState(t, ts.URL)

	if state.State == nil {
		t.Fatal("State block is nil")
	}
	if len(state.State.Data) != 2 {
		t.Fatalf("len(State.Data) = %d, want 2", len(state.State.Data))
	}

	keys := map[string]bool{}
	for _, d := range state.State.Data {
		keys[d.Key] = true
		if d.Value == "" {
			t.Errorf("State data entry %q has empty Value", d.Key)
		}
	}
	if !keys["app/config"] {
		t.Error("State data missing key 'app/config'")
	}
	if !keys["certs/ca"] {
		t.Error("State data missing key 'certs/ca'")
	}

	// Metadata bucket carries the two entries, key-ascending.
	if len(state.State.Metadata) != 2 {
		t.Fatalf("len(State.Metadata) = %d, want 2", len(state.State.Metadata))
	}
	if state.State.Metadata[0].Key >= state.State.Metadata[1].Key {
		t.Errorf("State.Metadata not key-ascending: %q, %q", state.State.Metadata[0].Key, state.State.Metadata[1].Key)
	}
}

func TestState_ReportsMirrorsState(t *testing.T) {
	_, ts := newTestServer(t)
	state := getState(t, ts.URL)

	if state.State == nil || state.Reports == nil {
		t.Fatal("State and Reports blocks must both be populated")
	}
	if !reflect.DeepEqual(state.State, state.Reports) {
		t.Errorf("reports block does not mirror state block:\nstate=%+v\nreports=%+v", state.State, state.Reports)
	}
}

func TestInjectEvent_NoClients_Succeeds(t *testing.T) {
	_, ts := newTestServer(t)

	envJSON, _ := json.Marshal(makeEnvelope("no_clients_test", "evt-noclient-001", json.RawMessage(`{}`)))
	resp := doRequest(t, http.MethodPost, ts.URL+"/test/inject-event", string(envJSON))
	defer resp.Body.Close()

	// Should succeed even with no connected clients.
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}
}

func TestBroadcastSSE_Programmatic(t *testing.T) {
	srv := mockapi.New()
	srv.KeepAliveInterval = 10 * time.Second
	ts := httptest.NewServer(withBearerEnvelope(srv))
	t.Cleanup(ts.Close)

	// Connect an SSE client, tailing from now.
	resp := connectSSE(t, ts.URL, "node-1", 5*time.Second)
	defer resp.Body.Close()
	frames := startSSEFrames(resp.Body)

	// Use the Go API directly instead of the HTTP endpoint.
	srv.BroadcastSSE(makeEnvelope("programmatic_test", "evt-prog-001", json.RawMessage(`{"via":"go_api"}`)))

	// Read the broadcast event.
	evt, ok := frames.next(3 * time.Second)
	if !ok {
		t.Fatal("timed out waiting for broadcast event")
	}
	if !strings.Contains(evt, "programmatic_test") {
		t.Errorf("expected programmatic_test event, got: %q", evt)
	}
	if !strings.Contains(evt, "evt-prog-001") {
		t.Errorf("expected event ID evt-prog-001, got: %q", evt)
	}
}

// ---------------------------------------------------------------------------
// SetState / GetState
// ---------------------------------------------------------------------------

func TestSetState_UpdatesSnapshot(t *testing.T) {
	srv, ts := newTestServer(t)

	newState := api.NodeStateSnapshot{
		Peers: []api.SnapshotPeer{
			{NodeID: "peer-new", PublicKey: "new-pub-key", MeshIP: "10.99.1.1", FallbackEndpoint: "198.51.100.1:51820"},
		},
		Policy: &api.PolicySnapshot{RevisionID: "rev-x", Fingerprint: "fp-x"},
	}
	srv.SetState(newState)

	resp, err := http.Get(ts.URL + "/v1/nodes/node-1/state")
	if err != nil {
		t.Fatalf("GET state: %v", err)
	}
	defer resp.Body.Close()

	var got api.NodeStateSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if len(got.Peers) != 1 {
		t.Fatalf("len(Peers) = %d, want 1", len(got.Peers))
	}
	if got.Peers[0].NodeID != "peer-new" {
		t.Errorf("Peers[0].NodeID = %q, want %q", got.Peers[0].NodeID, "peer-new")
	}
	if got.Policy == nil || got.Policy.Fingerprint != "fp-x" {
		t.Errorf("Policy = %+v, want fingerprint fp-x", got.Policy)
	}
}

func TestSetState_ViaHTTP(t *testing.T) {
	_, ts := newTestServer(t)

	newState := api.NodeStateSnapshot{
		Peers: []api.SnapshotPeer{
			{NodeID: "peer-http", PublicKey: "http-pub-key", MeshIP: "10.99.2.1", FallbackEndpoint: "198.51.100.2:51820"},
		},
	}
	body, err := json.Marshal(newState)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	resp := doRequest(t, http.MethodPut, ts.URL+"/test/state", string(body))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("PUT /test/state status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}

	// Now GET state and verify the update round-tripped.
	getResp, err := http.Get(ts.URL + "/v1/nodes/node-1/state")
	if err != nil {
		t.Fatalf("GET state: %v", err)
	}
	defer getResp.Body.Close()

	var got api.NodeStateSnapshot
	if err := json.NewDecoder(getResp.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if len(got.Peers) != 1 {
		t.Fatalf("len(Peers) = %d, want 1", len(got.Peers))
	}
	if got.Peers[0].NodeID != "peer-http" {
		t.Errorf("Peers[0].NodeID = %q, want %q", got.Peers[0].NodeID, "peer-http")
	}
}

func TestSetState_DefaultMatchesOriginal(t *testing.T) {
	_, ts := newTestServer(t)
	state := getState(t, ts.URL)

	// Peers mirror the register fixture, node_id ascending.
	if len(state.Peers) != 2 {
		t.Fatalf("len(Peers) = %d, want 2", len(state.Peers))
	}
	if state.Peers[0].NodeID != "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1" {
		t.Errorf("Peers[0].NodeID = %q", state.Peers[0].NodeID)
	}
	if state.Peers[1].NodeID != "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2" {
		t.Errorf("Peers[1].NodeID = %q", state.Peers[1].NodeID)
	}

	// Merged policy with three rules.
	if state.Policy == nil {
		t.Fatal("Policy is nil")
	}
	if len(state.Policy.Rules) != 3 {
		t.Errorf("len(Policy.Rules) = %d, want 3", len(state.Policy.Rules))
	}

	// Bridge subtree and four of its five children populated; desktop_relay
	// is null in the fixture.
	if state.Bridge == nil {
		t.Fatal("Bridge is nil")
	}
	if state.Bridge.Relay == nil || state.Bridge.UserAccess == nil || state.Bridge.Ingress == nil || state.Bridge.SiteToSite == nil {
		t.Error("Bridge subtree missing a child")
	}

	// State block metadata and data entries.
	if state.State == nil {
		t.Fatal("State block is nil")
	}
	if len(state.State.Metadata) != 2 {
		t.Errorf("len(State.Metadata) = %d, want 2", len(state.State.Metadata))
	}
	if len(state.State.Data) != 2 {
		t.Errorf("len(State.Data) = %d, want 2", len(state.State.Data))
	}
}

func TestGetState_NormalizesEmptyPeers(t *testing.T) {
	srv, _ := newTestServer(t)

	// A fixture with nil peers must still return a non-nil (empty) slice so it
	// serializes as [] rather than null.
	srv.SetState(api.NodeStateSnapshot{})
	got := srv.GetState()
	if got.Peers == nil {
		t.Error("GetState().Peers is nil, want a non-nil empty slice")
	}
	if len(got.Peers) != 0 {
		t.Errorf("GetState().Peers = %v, want empty", got.Peers)
	}
}

func TestGetState_NormalizesEmptyExecutions(t *testing.T) {
	srv, _ := newTestServer(t)

	// The seventh block is normalized like peers: a fixture with no executions
	// still returns a non-nil (empty) slice so it serializes as [], not null.
	srv.SetState(api.NodeStateSnapshot{})
	got := srv.GetState()
	if got.Executions == nil {
		t.Error("GetState().Executions is nil, want a non-nil empty slice")
	}
	if len(got.Executions) != 0 {
		t.Errorf("GetState().Executions = %v, want empty", got.Executions)
	}
}

func TestState_EmptyPeersSerializeAsArray(t *testing.T) {
	_, ts := newTestServer(t)

	// configure-state with an envelope carrying nil peers and nil blocks.
	body, err := json.Marshal(api.NodeStateSnapshot{})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-state", string(body))
	resp.Body.Close()

	getResp, err := http.Get(ts.URL + "/v1/nodes/node-1/state")
	if err != nil {
		t.Fatalf("GET state: %v", err)
	}
	defer getResp.Body.Close()
	raw, err := io.ReadAll(getResp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}

	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, key := range []string{"peers", "reachability", "policy", "bridge", "state", "reports"} {
		if _, ok := envelope[key]; !ok {
			t.Errorf("envelope missing key %q", key)
		}
	}
	// peers is [] (never null) even when emptied.
	if string(envelope["peers"]) != "[]" {
		t.Errorf("peers = %s, want [] (never null)", envelope["peers"])
	}
	// Unpopulated blocks serialize as null.
	for _, key := range []string{"policy", "bridge", "state", "reports"} {
		if string(envelope[key]) != "null" {
			t.Errorf("%s = %s, want null (unpopulated)", key, envelope[key])
		}
	}
}

func TestSetState_ConcurrentSafe(t *testing.T) {
	srv, ts := newTestServer(t)

	const n = 100
	var wg sync.WaitGroup
	wg.Add(n * 2) // n writers + n readers

	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			srv.SetState(api.NodeStateSnapshot{
				Peers: []api.SnapshotPeer{
					{NodeID: fmt.Sprintf("peer-%d", i), PublicKey: "pk", MeshIP: "10.0.0.1", FallbackEndpoint: "1.2.3.4:51820"},
				},
			})
		}(i)
		go func() {
			defer wg.Done()
			resp, err := http.Get(ts.URL + "/v1/nodes/node-1/state")
			if err != nil {
				return
			}
			resp.Body.Close()
		}()
	}

	wg.Wait()
}

func TestSetState_InvalidBody_Returns400(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPut, ts.URL+"/test/state", "not-json")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
}

func TestSetState_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/test/state")
	if err != nil {
		t.Fatalf("GET /test/state: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

// ---------------------------------------------------------------------------
// POST /test/configure-state
// ---------------------------------------------------------------------------

func TestConfigureState_ReplacesActiveFixture(t *testing.T) {
	_, ts := newTestServer(t)

	customState := api.NodeStateSnapshot{
		Peers: []api.SnapshotPeer{{
			NodeID:    "custom-peer",
			PublicKey: "custom-key",
			MeshIP:    "10.0.0.99",
		}},
		Policy: &api.PolicySnapshot{RevisionID: "rev-c", Fingerprint: "fp-c"},
	}
	body, err := json.Marshal(customState)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-state", string(body))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /test/configure-state status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}

	// Verify GET /v1/nodes/{id}/state returns the custom state.
	stateResp := doRequest(t, http.MethodGet, ts.URL+"/v1/nodes/node-1/state", "")
	defer stateResp.Body.Close()
	var got api.NodeStateSnapshot
	if err := json.NewDecoder(stateResp.Body).Decode(&got); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if len(got.Peers) != 1 || got.Peers[0].NodeID != "custom-peer" {
		t.Errorf("peers = %v, want 1 peer with node_id custom-peer", got.Peers)
	}
	if got.Policy == nil || got.Policy.Fingerprint != "fp-c" {
		t.Errorf("policy = %+v, want fingerprint fp-c", got.Policy)
	}
}

func TestConfigureState_InvalidJSON_Returns400(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-state", "not-json")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
}

func TestConfigureState_UnknownField_Returns400(t *testing.T) {
	_, ts := newTestServer(t)

	// A typo in a block key ("policies" for "policy") must not be accepted:
	// otherwise the fixture stores Policy == nil while the caller believes it
	// configured a fingerprint, and every downstream policy assertion becomes
	// indistinguishable from "no policy block at all".
	const typo = `{"peers":[],"reachability":null,"policies":{"revision_id":"rev-c","fingerprint":"fp-c","rules":[]},"bridge":null,"state":null,"reports":null}`

	resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-state", typo)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}

	// The rejected payload must not have replaced the fixture.
	stateResp := doRequest(t, http.MethodGet, ts.URL+"/v1/nodes/node-1/state", "")
	defer stateResp.Body.Close()
	var got api.NodeStateSnapshot
	if err := json.NewDecoder(stateResp.Body).Decode(&got); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if got.Policy == nil {
		t.Error("policy = nil, want the default fixture policy retained")
	}
}

func TestConfigureState_UnknownNestedField_Returns400(t *testing.T) {
	_, ts := newTestServer(t)

	// Strictness must reach nested blocks too, so a renamed PolicySnapshot json
	// tag cannot silently degrade the stored fingerprint.
	const typo = `{"peers":[],"reachability":null,"policy":{"revision_id":"rev-c","finger_print":"fp-c","rules":[]},"bridge":null,"state":null,"reports":null}`

	resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-state", typo)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
}

func TestConfigureState_CounterStillIncrements(t *testing.T) {
	_, ts := newTestServer(t)

	// Configure a custom state.
	customState := api.NodeStateSnapshot{
		Peers: []api.SnapshotPeer{{NodeID: "p1", PublicKey: "k1", MeshIP: "10.0.0.1"}},
	}
	body, _ := json.Marshal(customState)
	resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-state", string(body))
	resp.Body.Close()

	// Call GET /v1/nodes/{id}/state twice.
	for i := 0; i < 2; i++ {
		r := doRequest(t, http.MethodGet, ts.URL+"/v1/nodes/node-1/state", "")
		r.Body.Close()
	}

	a := getAssertions(t, ts.URL)
	if a.StateCount != 2 {
		t.Errorf("state_count = %d, want 2", a.StateCount)
	}
}

func TestConfigureState_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/test/configure-state")
	if err != nil {
		t.Fatalf("GET /test/configure-state: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

func TestConfigureState_CapturesRequestBody(t *testing.T) {
	_, ts := newTestServer(t)

	customState := api.NodeStateSnapshot{
		Policy: &api.PolicySnapshot{Fingerprint: "capture"},
	}
	body, err := json.Marshal(customState)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-state", string(body))
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /test/configure-state status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}

	captured := getCapturedBody(t, ts.URL, "configure_state")
	if string(captured) != string(body) {
		t.Errorf("captured body = %q, want %q", string(captured), string(body))
	}
}

func TestSetState_PutCapturesRequestBody(t *testing.T) {
	_, ts := newTestServer(t)

	customState := api.NodeStateSnapshot{
		Policy: &api.PolicySnapshot{Fingerprint: "put-capture"},
	}
	body, err := json.Marshal(customState)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	resp := doRequest(t, http.MethodPut, ts.URL+"/test/state", string(body))
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT /test/state status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}

	// Both PUT /test/state and POST /test/configure-state share the same capture key.
	captured := getCapturedBody(t, ts.URL, "configure_state")
	if string(captured) != string(body) {
		t.Errorf("captured body = %q, want %q", string(captured), string(body))
	}
}

// ---------------------------------------------------------------------------
// Concurrency: inject-event + configure-state
// ---------------------------------------------------------------------------

func TestConcurrent_InjectEventAndConfigureState(t *testing.T) {
	srv := mockapi.New()
	srv.KeepAliveInterval = 10 * time.Second
	ts := httptest.NewServer(withBearerEnvelope(srv))
	t.Cleanup(ts.Close)

	// Connect an SSE client so BroadcastSSE has a target, draining frames in the
	// background so the stream keeps flowing.
	sseResp := connectSSE(t, ts.URL, "node-1", 10*time.Second)
	defer sseResp.Body.Close()
	startSSEFrames(sseResp.Body)

	const n = 50
	var wg sync.WaitGroup
	wg.Add(n * 3) // n inject-event + n configure-state + n state-reads

	// Concurrent inject-event calls.
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			env := api.Envelope{
				Type:      "concurrent_test",
				ID:        fmt.Sprintf("evt-conc-%d", i),
				Payload:   json.RawMessage(`{"i":` + fmt.Sprint(i) + `}`),
				Signature: "sig",
			}
			body, _ := json.Marshal(env)
			resp := doRequest(t, http.MethodPost, ts.URL+"/test/inject-event", string(body))
			resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				t.Errorf("inject #%d: status = %d, want %d", i, resp.StatusCode, http.StatusNoContent)
			}
		}(i)
	}

	// Concurrent configure-state calls.
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			state := api.NodeStateSnapshot{
				Peers: []api.SnapshotPeer{{
					NodeID:    fmt.Sprintf("conc-peer-%d", i),
					PublicKey: "pk",
					MeshIP:    fmt.Sprintf("10.0.%d.1", i%256),
				}},
			}
			body, _ := json.Marshal(state)
			resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-state", string(body))
			resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				t.Errorf("configure-state #%d: status = %d, want %d", i, resp.StatusCode, http.StatusNoContent)
			}
		}(i)
	}

	// Concurrent state reads.
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			resp, err := http.Get(ts.URL + "/v1/nodes/node-1/state")
			if err != nil {
				return
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("state read: status = %d, want %d", resp.StatusCode, http.StatusOK)
			}
		}()
	}

	wg.Wait()

	// All inject-event calls should have been counted.
	a := getAssertions(t, ts.URL)
	if a.InjectEventCount != int64(n) {
		t.Errorf("inject_event_count = %d, want %d", a.InjectEventCount, n)
	}
	// State reads should be at least n (concurrent readers) plus any from configure-state.
	if a.StateCount < int64(n) {
		t.Errorf("state_count = %d, want >= %d", a.StateCount, n)
	}
}

// ---------------------------------------------------------------------------
// POST /test/configure-heartbeat
// ---------------------------------------------------------------------------

func TestConfigureHeartbeat_UpdatesResponse(t *testing.T) {
	_, ts := newTestServer(t)

	// Default heartbeat response should have Reconcile=true, RotateKeys=false.
	resp := doRequest(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/heartbeat", validHeartbeatBody())
	defer resp.Body.Close()
	var hb api.HeartbeatResponse
	if err := json.NewDecoder(resp.Body).Decode(&hb); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !hb.Reconcile {
		t.Errorf("default Reconcile = false, want true")
	}
	if hb.RotateKeys {
		t.Errorf("default RotateKeys = true, want false")
	}

	// Configure heartbeat to return RotateKeys=true.
	configBody := `{"reconcile":true,"rotate_keys":true}`
	cfgResp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-heartbeat", configBody)
	defer cfgResp.Body.Close()
	if cfgResp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /test/configure-heartbeat status = %d, want %d", cfgResp.StatusCode, http.StatusNoContent)
	}

	// Verify heartbeat response changed.
	resp2 := doRequest(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/heartbeat", validHeartbeatBody())
	defer resp2.Body.Close()
	var hb2 api.HeartbeatResponse
	if err := json.NewDecoder(resp2.Body).Decode(&hb2); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !hb2.RotateKeys {
		t.Errorf("RotateKeys = false after configure, want true")
	}
	if !hb2.Reconcile {
		t.Errorf("Reconcile = false after configure, want true")
	}
}

func TestConfigureHeartbeat_InvalidBody(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-heartbeat", "not-json")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("POST /test/configure-heartbeat with invalid body: status = %d, want %d",
			resp.StatusCode, http.StatusBadRequest)
	}
}

func TestConfigureHeartbeat_WrongMethod(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/test/configure-heartbeat")
	if err != nil {
		t.Fatalf("GET /test/configure-heartbeat: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET /test/configure-heartbeat: status = %d, want %d",
			resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

func TestConfigureHeartbeat_ResetToDefault(t *testing.T) {
	_, ts := newTestServer(t)

	// Set RotateKeys=true.
	cfgResp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-heartbeat",
		`{"reconcile":true,"rotate_keys":true}`)
	defer cfgResp.Body.Close()

	// Reset to default.
	resetResp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-heartbeat",
		`{"reconcile":true,"rotate_keys":false}`)
	defer resetResp.Body.Close()

	// Verify heartbeat is back to default.
	resp := doRequest(t, http.MethodPost, ts.URL+"/v1/nodes/node-1/heartbeat", validHeartbeatBody())
	defer resp.Body.Close()
	var hb api.HeartbeatResponse
	if err := json.NewDecoder(resp.Body).Decode(&hb); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if hb.RotateKeys {
		t.Errorf("RotateKeys = true after reset, want false")
	}
}

func TestConfigureHeartbeat_CapturesRequestBody(t *testing.T) {
	srv, ts := newTestServer(t)

	body := `{"reconcile":false,"rotate_keys":true}`
	resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-heartbeat", body)
	defer resp.Body.Close()

	data, ok := srv.LastRequestBody("configure_heartbeat")
	if !ok {
		t.Fatal("no captured configure_heartbeat body")
	}
	if string(data) != body {
		t.Errorf("captured body = %q, want %q", string(data), body)
	}
}

// ---------------------------------------------------------------------------
// Local Endpoint Tests
// ---------------------------------------------------------------------------

// newTLSTestServer creates a test server with the TLSHandler for local endpoints.
func newTLSTestServer(t *testing.T) (*mockapi.Server, *httptest.Server) {
	t.Helper()
	srv := mockapi.New()
	ts := httptest.NewTLSServer(srv.TLSHandler())
	t.Cleanup(ts.Close)
	return srv, ts
}

// tlsClient returns an HTTP client that skips TLS verification.
func tlsClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
}

func TestAssertions_IncludesLocalCounters(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/test/assertions")
	if err != nil {
		t.Fatalf("GET /test/assertions: %v", err)
	}
	defer resp.Body.Close()

	var raw map[string]json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		t.Fatalf("decode: %v", err)
	}
	for _, key := range []string{"local_metrics_count", "local_logs_count", "local_audit_count"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("assertions JSON missing key %q", key)
		}
	}
}

func TestLocalEndpoint_RequiresAuth(t *testing.T) {
	_, ts := newTLSTestServer(t)
	client := tlsClient()

	for _, path := range []string{"/local/metrics", "/local/logs", "/local/audit"} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(`[{"test":true}]`))
		req.Header.Set("Content-Type", "application/json")
		// No Authorization header.
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("POST %s without auth: status = %d, want %d", path, resp.StatusCode, http.StatusUnauthorized)
		}
	}
}

func TestLocalEndpoint_AcceptsValidAuth(t *testing.T) {
	srv, ts := newTLSTestServer(t)
	client := tlsClient()
	token := srv.ExpectedBearerToken()

	endpoints := []struct {
		path    string
		counter func() int64
	}{
		{"/local/metrics", func() int64 { return srv.Assertions().LocalMetricsCount }},
		{"/local/logs", func() int64 { return srv.Assertions().LocalLogsCount }},
		{"/local/audit", func() int64 { return srv.Assertions().LocalAuditCount }},
	}

	for _, ep := range endpoints {
		before := ep.counter()
		req, _ := http.NewRequest(http.MethodPost, ts.URL+ep.path, strings.NewReader(`[{"test":true}]`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", ep.path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Errorf("POST %s with valid auth: status = %d, want %d", ep.path, resp.StatusCode, http.StatusNoContent)
		}
		after := ep.counter()
		if after != before+1 {
			t.Errorf("POST %s: counter = %d, want %d", ep.path, after, before+1)
		}
	}
}

func TestLocalEndpoint_RejectsWrongToken(t *testing.T) {
	srv, ts := newTLSTestServer(t)
	client := tlsClient()

	endpoints := []struct {
		path    string
		counter func() int64
	}{
		{"/local/metrics", func() int64 { return srv.Assertions().LocalMetricsCount }},
		{"/local/logs", func() int64 { return srv.Assertions().LocalLogsCount }},
		{"/local/audit", func() int64 { return srv.Assertions().LocalAuditCount }},
	}

	for _, ep := range endpoints {
		before := ep.counter()
		req, _ := http.NewRequest(http.MethodPost, ts.URL+ep.path, strings.NewReader(`[{"test":true}]`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer wrong-token-value")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", ep.path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("POST %s with wrong token: status = %d, want %d", ep.path, resp.StatusCode, http.StatusUnauthorized)
		}
		after := ep.counter()
		if after != before {
			t.Errorf("POST %s with wrong token: counter changed from %d to %d", ep.path, before, after)
		}
	}
}

// TestGenerateCATLSConfig pins that the mock presents a leaf only, and that
// the leaf chains to the returned CA for every name a suite reaches the mock
// by, so a client that trusts the CA verifies the mock without skipping
// verification (issue #231).
func TestGenerateCATLSConfig(t *testing.T) {
	cfg, caPEM := mockapi.GenerateCATLSConfig()

	if len(cfg.Certificates) != 1 {
		t.Fatalf("config holds %d certificates, want 1", len(cfg.Certificates))
	}
	chain := cfg.Certificates[0].Certificate
	if len(chain) != 1 {
		t.Fatalf("certificate carries %d DER blocks, want the leaf only", len(chain))
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if leaf.IsCA {
		t.Error("presented certificate is a CA, want a leaf")
	}

	// A leaf placed in the roots verifies against itself, so the PEM must be
	// shown to be a CA of its own, or a self-signed leaf returned as its own
	// "CA" would pass the checks below.
	block, rest := pem.Decode(caPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("CA PEM %q holds no CERTIFICATE block", caPEM)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		t.Errorf("CA PEM holds data after its certificate: %q", rest)
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	if !ca.IsCA {
		t.Error("CA PEM certificate is not a CA")
	}
	if ca.Equal(leaf) {
		t.Error("CA PEM is the presented leaf, want the CA that signed it")
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatalf("no certificate appended from the CA PEM %q", caPEM)
	}
	for _, name := range []string{"mock-api", "localhost", "plexd-e2e-mockapi"} {
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: roots}); err != nil {
			t.Errorf("leaf does not verify for %q against the CA: %v", name, err)
		}
	}
}

// TestTLSCARoute pins GET /test/tls-ca. Sent without an Authorization header,
// as a suite sends it before its node holds a credential, it answers 404
// until a CA is set and the exact PEM after.
func TestTLSCARoute(t *testing.T) {
	// srv.Handler() directly, not newTestServer: its shim stamps the bearer
	// on every request, which would hide a route that needs one.
	srv := mockapi.New()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	get := func() (*http.Response, []byte) {
		t.Helper()
		resp, err := http.Get(ts.URL + "/test/tls-ca")
		if err != nil {
			t.Fatalf("GET /test/tls-ca: %v", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		return resp, body
	}

	resp, body := get()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("before SetTLSCA: status = %d, want %d (body: %s)", resp.StatusCode, http.StatusNotFound, body)
	}

	_, caPEM := mockapi.GenerateCATLSConfig()
	srv.SetTLSCA(caPEM)

	resp, body = get()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("after SetTLSCA: status = %d, want %d (body: %s)", resp.StatusCode, http.StatusOK, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/x-pem-file" {
		t.Errorf("content-type = %q, want application/x-pem-file", ct)
	}
	if !bytes.Equal(body, caPEM) {
		t.Errorf("body = %q, want the PEM passed to SetTLSCA %q", body, caPEM)
	}
}

// TestServer_ProxyStats pins GET /test/proxy. Sent without an Authorization
// header, it reads zero counts for both proxies before SetProxies and for one
// that does not run, and the counts of a proxy that does.
func TestServer_ProxyStats(t *testing.T) {
	// srv.Handler() directly, for the reason TestTLSCARoute gives.
	srv := mockapi.New()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	type proxies struct {
		Plain *proxytest.Stats `json:"plain"`
		TLS   *proxytest.Stats `json:"tls"`
	}
	want := func(when string, plain, tls proxytest.Stats) {
		t.Helper()
		resp, err := http.Get(ts.URL + "/test/proxy")
		if err != nil {
			t.Fatalf("%s: GET /test/proxy: %v", when, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200", when, resp.StatusCode)
		}
		// Pointers, so a member the response lacks is not read as zero counts.
		var got proxies
		if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
			t.Fatalf("%s: decode: %v", when, err)
		}
		if want := (proxies{Plain: &plain, TLS: &tls}); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: plain = %+v, tls = %+v; want %+v, %+v", when, got.Plain, got.TLS, plain, tls)
		}
	}
	want("before SetProxies", proxytest.Stats{}, proxytest.Stats{})

	proxy, err := proxytest.Listen("127.0.0.1:0", proxytest.Options{})
	if err != nil {
		t.Fatalf("proxytest.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- proxy.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("proxy: %v", err)
		}
	})
	srv.SetProxies(nil, proxy)

	target := ts.Listener.Addr().String()
	conn, err := net.Dial("tcp", proxy.Addr().String())
	if err != nil {
		t.Fatalf("dial the proxy: %v", err)
	}
	defer conn.Close()
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatalf("send the CONNECT: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read the answer to the CONNECT: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}
	want("after a tunnel", proxytest.Stats{}, proxytest.Stats{Tunnels: 1, Targets: []string{target}})
}

// standinTarget is the one CONNECT target the stand-ins of these tests
// admit, a name this host does not resolve: only the upstream is dialed.
const standinTarget = "mock-api.invalid:8444"

// standinRig is a mock whose uplink stand-ins lead their tunnels to
// upstream, a TLS server that answers every request with "control plane".
type standinRig struct {
	srv      *mockapi.Server
	ts       *httptest.Server
	upstream *httptest.Server
	cancel   context.CancelFunc
}

// newStandinRig builds a standinRig and fails the test when a goroutine
// started during it outlives its cleanups, the stand-ins' among them.
func newStandinRig(t *testing.T) *standinRig {
	t.Helper()
	verifyNoGoroutineLeak(t)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "control plane")
	}))
	t.Cleanup(upstream.Close)
	srv := mockapi.New()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.SetUplinkStandins(ctx, upstream.Listener.Addr().String(), standinTarget)
	return &standinRig{srv: srv, ts: ts, upstream: upstream, cancel: cancel}
}

// do sends method to /test/uplink-standins/name with body and returns the
// status and the body of the answer.
func (rig *standinRig) do(t *testing.T, method, name, body string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, rig.ts.URL+"/test/uplink-standins/"+name, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rig.ts.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, name, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, data
}

// put starts the stand-in name on port with the access key site-a/secret
// and returns the fingerprint it answered.
func (rig *standinRig) put(t *testing.T, name string, port int) string {
	t.Helper()
	status, body := rig.do(t, http.MethodPut, name, fmt.Sprintf(`{"port": %d, "access_key": {"name": "site-a", "secret": "standin-secret"}}`, port))
	if status != http.StatusOK {
		t.Fatalf("PUT %s: status %d, want 200 (body: %s)", name, status, body)
	}
	var got struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("PUT %s: decode %s: %v", name, body, err)
	}
	return got.Fingerprint
}

// wantProblem fails the test unless status and body are a problem with
// the status and the code given.
func wantProblem(t *testing.T, what string, status int, body []byte, wantStatus int, wantCode string) {
	t.Helper()
	var problem struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(body, &problem)
	if status != wantStatus || problem.Code != wantCode {
		t.Errorf("%s: %d %q, want %d %q (body: %s)", what, status, problem.Code, wantStatus, wantCode, body)
	}
}

// freeStandinPort returns a TCP port free on every address when it
// returns.
func freeStandinPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

// standinTunnel opens a tunnel through the stand-in on port with the
// credentials user:password, and returns the connection, the fingerprint
// of the leaf the stand-in served and the status of the CONNECT. On a 200
// the connection carries the tunnel.
func standinTunnel(t *testing.T, port int, user, password string) (net.Conn, string, int) {
	t.Helper()
	conn, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("dial the stand-in: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	sum := sha256.Sum256(conn.ConnectionState().PeerCertificates[0].RawSubjectPublicKeyInfo)
	auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", standinTarget, standinTarget, auth); err != nil {
		t.Fatalf("send the CONNECT: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read the answer to the CONNECT: %v", err)
	}
	resp.Body.Close()
	return conn, base64.StdEncoding.EncodeToString(sum[:]), resp.StatusCode
}

// throughTunnel sends a request to the upstream inside the tunnel conn and
// returns the answer's body.
func (rig *standinRig) throughTunnel(t *testing.T, conn net.Conn) string {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(rig.upstream.Certificate())
	inner := tls.Client(conn, &tls.Config{RootCAs: roots, ServerName: "example.com"})
	if err := inner.Handshake(); err != nil {
		t.Fatalf("TLS handshake inside the tunnel: %v", err)
	}
	if _, err := io.WriteString(inner, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(inner), nil)
	if err != nil {
		t.Fatalf("read the answer inside the tunnel: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// A PUT answers the fingerprint of the leaf the stand-in serves, and the
// stand-in tunnels a CONNECT to the target to the upstream TLS listener.
func TestUplinkStandins_PutServesTheFingerprintAndTunnels(t *testing.T) {
	rig := newStandinRig(t)
	port := freeStandinPort(t)
	fingerprint := rig.put(t, "a", port)
	if len(fingerprint) != 44 {
		t.Errorf("fingerprint %q has %d characters, want 44", fingerprint, len(fingerprint))
	}
	conn, served, status := standinTunnel(t, port, "site-a", "standin-secret")
	if served != fingerprint {
		t.Errorf("served leaf's fingerprint = %s, want the answered %s", served, fingerprint)
	}
	if status != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", status)
	}
	if got := rig.throughTunnel(t, conn); got != "control plane" {
		t.Errorf("answer through the tunnel = %q, want %q", got, "control plane")
	}
}

// A second PUT of a name that runs is 409 standin_running.
func TestUplinkStandins_PutOfARunningNameConflicts(t *testing.T) {
	rig := newStandinRig(t)
	rig.put(t, "a", freeStandinPort(t))
	status, body := rig.do(t, http.MethodPut, "a", fmt.Sprintf(`{"port": %d}`, freeStandinPort(t)))
	wantProblem(t, "second PUT", status, body, http.StatusConflict, "standin_running")
}

// A PUT whose body is not the stand-in request is 400.
func TestUplinkStandins_PutRefusesABadBody(t *testing.T) {
	rig := newStandinRig(t)
	for _, body := range []string{
		`{"port": 8447, "extra": true}`,
		`{"port": 8447, "access_key": {"name": "a", "secret": "s", "id": "x"}}`,
		`{"port": 0}`,
		`{"port": 65536}`,
		`{"port": 8447, "access_key": {"name": "", "secret": "s"}}`,
		`{"port": 8447} {}`,
		`not json`,
	} {
		status, data := rig.do(t, http.MethodPut, "a", body)
		wantProblem(t, body, status, data, http.StatusBadRequest, "malformed_standin_request")
	}
}

// A mock without the API TLS listener or a target, or whose context ended,
// answers a PUT with 503 standins_unavailable.
func TestUplinkStandins_UnavailableWithoutAListener(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(srv *mockapi.Server, ctx context.Context)
	}{
		{"never set", func(*mockapi.Server, context.Context) {}},
		{"no listener", func(srv *mockapi.Server, ctx context.Context) { srv.SetUplinkStandins(ctx, "", standinTarget) }},
		{"no target", func(srv *mockapi.Server, ctx context.Context) { srv.SetUplinkStandins(ctx, "127.0.0.1:8444", "") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := mockapi.New()
			ts := httptest.NewServer(srv.Handler())
			t.Cleanup(ts.Close)
			tc.set(srv, t.Context())
			rig := &standinRig{srv: srv, ts: ts}
			status, body := rig.do(t, http.MethodPut, "a", `{"port": 8447}`)
			wantProblem(t, "PUT", status, body, http.StatusServiceUnavailable, "standins_unavailable")
		})
	}
	t.Run("context ended", func(t *testing.T) {
		rig := newStandinRig(t)
		rig.cancel()
		status, body := rig.do(t, http.MethodPut, "a", `{"port": 8447}`)
		wantProblem(t, "PUT", status, body, http.StatusServiceUnavailable, "standins_unavailable")
	})
}

// A DELETE closes the stand-in's listener and its open tunnels and answers
// 204; a name that does not run is 404.
func TestUplinkStandins_DeleteClosesTheListenerAndTheTunnels(t *testing.T) {
	rig := newStandinRig(t)
	port := freeStandinPort(t)
	rig.put(t, "a", port)
	conn, _, status := standinTunnel(t, port, "site-a", "standin-secret")
	if status != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", status)
	}

	if status, body := rig.do(t, http.MethodDelete, "a", ""); status != http.StatusNoContent {
		t.Fatalf("DELETE: status %d, want 204 (body: %s)", status, body)
	}
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("read on the tunnel after the DELETE = %d bytes, %v; want it closed", n, err)
	}
	if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second); err == nil {
		c.Close()
		t.Error("the stand-in's port still accepts after the DELETE")
	}

	status, body := rig.do(t, http.MethodDelete, "a", "")
	wantProblem(t, "second DELETE", status, body, http.StatusNotFound, "standin_not_running")
	status, body = rig.do(t, http.MethodDelete, "never", "")
	wantProblem(t, "DELETE of a name never PUT", status, body, http.StatusNotFound, "standin_not_running")
}

// A PUT after a DELETE of the same name serves the same key.
func TestUplinkStandins_KeepsTheKeyAcrossRuns(t *testing.T) {
	rig := newStandinRig(t)
	first := rig.put(t, "a", freeStandinPort(t))
	if status, body := rig.do(t, http.MethodDelete, "a", ""); status != http.StatusNoContent {
		t.Fatalf("DELETE: status %d, want 204 (body: %s)", status, body)
	}
	port := freeStandinPort(t)
	if second := rig.put(t, "a", port); second != first {
		t.Errorf("fingerprint after the DELETE = %s, want %s", second, first)
	}
	if _, served, _ := standinTunnel(t, port, "site-a", "standin-secret"); served != first {
		t.Errorf("served leaf's fingerprint = %s, want %s", served, first)
	}
	if other := rig.put(t, "b", freeStandinPort(t)); other == first {
		t.Error("stand-in b serves stand-in a's key")
	}
}

// GET /test/proxy reports each stand-in name with the counts of every run
// summed.
func TestUplinkStandins_ProxyStatsSumTheRuns(t *testing.T) {
	rig := newStandinRig(t)
	port := freeStandinPort(t)
	rig.put(t, "a", port)
	if _, _, status := standinTunnel(t, port, "site-a", "standin-secret"); status != http.StatusOK {
		t.Fatalf("first run: CONNECT status = %d, want 200", status)
	}
	if status, body := rig.do(t, http.MethodDelete, "a", ""); status != http.StatusNoContent {
		t.Fatalf("DELETE: status %d, want 204 (body: %s)", status, body)
	}
	port = freeStandinPort(t)
	rig.put(t, "a", port)
	if _, _, status := standinTunnel(t, port, "site-a", "standin-secret"); status != http.StatusOK {
		t.Fatalf("second run: CONNECT status = %d, want 200", status)
	}
	if _, _, status := standinTunnel(t, port, "site-a", "wrong"); status != http.StatusProxyAuthRequired {
		t.Fatalf("second run, wrong secret: CONNECT status = %d, want 407", status)
	}

	want := map[string]proxytest.Stats{"a": {Tunnels: 2, RefusedAuth: 1, Targets: []string{standinTarget}}}
	check := func(when string) {
		t.Helper()
		resp, err := rig.ts.Client().Get(rig.ts.URL + "/test/proxy")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var got struct {
			UplinkStandins map[string]proxytest.Stats `json:"uplink_standins"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got.UplinkStandins, want) {
			t.Errorf("%s: uplink_standins = %+v, want %+v", when, got.UplinkStandins, want)
		}
	}
	check("while the second run serves")
	if status, body := rig.do(t, http.MethodDelete, "a", ""); status != http.StatusNoContent {
		t.Fatalf("second DELETE: status %d, want 204 (body: %s)", status, body)
	}
	check("after both runs ended")
}

// Every stand-in stops when the context SetUplinkStandins took ends: its
// listener and its tunnels close, and no goroutine is left.
func TestUplinkStandins_StopWithTheContext(t *testing.T) {
	rig := newStandinRig(t)
	portA, portB := freeStandinPort(t), freeStandinPort(t)
	rig.put(t, "a", portA)
	rig.put(t, "b", portB)
	conn, _, status := standinTunnel(t, portA, "site-a", "standin-secret")
	if status != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", status)
	}

	rig.cancel()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("read on the tunnel after the end = %d bytes, %v; want it closed", n, err)
	}
	for _, port := range []int{portA, portB} {
		deadline := time.Now().Add(5 * time.Second)
		for {
			c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
			if err != nil {
				break
			}
			c.Close()
			if time.Now().After(deadline) {
				t.Fatalf("port %d still accepts 5s after the end", port)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

// standinAnnounceID is the node id the announcing stand-ins of these tests
// name, in upper case, which the stand-in announces lowercased.
const standinAnnounceID = "0190A8B8-A0C0-7A0A-8A0A-A0A0A0A0A0D5"

// recordingAnnouncer stands in for the mDNS responder of a stand-in. It
// records a copy of each service the stand-in announces, nil for
// Announce(nil), and whether the port of the last service announced
// accepted a connection on 127.0.0.1 at that moment.
type recordingAnnouncer struct {
	mu        sync.Mutex
	services  []*dnssd.Service
	listening []bool
	port      int
}

// Announce records svc and whether the stand-in's port accepts.
func (a *recordingAnnouncer) Announce(svc *dnssd.Service) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if svc != nil {
		c := *svc
		c.Addresses = slices.Clone(svc.Addresses)
		a.services = append(a.services, &c)
		a.port = svc.Port
	} else {
		a.services = append(a.services, nil)
	}
	accepted := false
	if a.port != 0 {
		if conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(a.port)), 2*time.Second); err == nil {
			conn.Close()
			accepted = true
		}
	}
	a.listening = append(a.listening, accepted)
}

// calls returns the services recorded so far and, for each call, whether
// the stand-in's port accepted.
func (a *recordingAnnouncer) calls() ([]*dnssd.Service, []bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.services), slices.Clone(a.listening)
}

// describeServices formats services for a failure message, nil as nil.
func describeServices(services []*dnssd.Service) string {
	parts := make([]string, len(services))
	for i, svc := range services {
		parts[i] = "nil"
		if svc != nil {
			parts[i] = fmt.Sprintf("%+v", *svc)
		}
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// recordStandinResponders makes every stand-in that announces take a new
// recordingAnnouncer until the test ends, and returns a function that lists
// those made so far, in order. Called before the test builds its mock, the
// replacement outlives the mock's cleanups.
func recordStandinResponders(t *testing.T) func() []*recordingAnnouncer {
	t.Helper()
	var mu sync.Mutex
	var made []*recordingAnnouncer
	mockapi.ReplaceNewStandinResponder(t, func() mockapi.StandinAnnouncer {
		a := &recordingAnnouncer{}
		mu.Lock()
		made = append(made, a)
		mu.Unlock()
		return a
	})
	return func() []*recordingAnnouncer {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(made)
	}
}

// standinInterfaceAddrs is what the announcing stand-ins of these tests
// read as the mock's interface addresses: loopback and link-local ones of
// both families, which they leave out, one IPv4 address in its 16-byte and
// its 4-byte form, and both net.Addr types the platforms return, out of
// order.
func standinInterfaceAddrs() ([]net.Addr, error) {
	return []net.Addr{
		&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
		&net.IPNet{IP: net.ParseIP("2001:db8::7"), Mask: net.CIDRMask(64, 128)},
		&net.IPNet{IP: net.ParseIP("192.0.2.7"), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("fe80::7"), Mask: net.CIDRMask(64, 128)},
		&net.IPNet{IP: net.ParseIP("::1"), Mask: net.CIDRMask(128, 128)},
		&net.IPNet{IP: net.ParseIP("169.254.0.7"), Mask: net.CIDRMask(16, 32)},
		&net.IPAddr{IP: net.ParseIP("10.0.0.7")},
		&net.IPNet{IP: net.ParseIP("192.0.2.7").To4(), Mask: net.CIDRMask(24, 32)},
	}, nil
}

// A stand-in PUT with announce makes a responder once its proxy listens,
// which announces the node id, lowercased, the stand-in's port and the
// fingerprint the PUT answers, the control plane, and the mock's unicast
// addresses without loopback and link-local ones, each once and IPv4
// first. Its DELETE announces nil while the proxy still listens. A PUT
// without announce makes no responder.
func TestUplinkStandins_AnnounceAnswersMDNSUntilTheDelete(t *testing.T) {
	responders := recordStandinResponders(t)
	mockapi.ReplaceStandinAddresses(t, standinInterfaceAddrs)
	rig := newStandinRig(t)
	port := freeStandinPort(t)

	status, body := rig.do(t, http.MethodPut, "m",
		fmt.Sprintf(`{"port": %d, "announce": {"node_id": %q, "control_plane": "mock-api:8444"}}`, port, standinAnnounceID))
	if status != http.StatusOK {
		t.Fatalf("PUT m: status %d, want 200 (body: %s)", status, body)
	}
	var put struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.Unmarshal(body, &put); err != nil {
		t.Fatalf("PUT m: decode %s: %v", body, err)
	}
	made := responders()
	if len(made) != 1 {
		t.Fatalf("the PUT made %d responders, want 1", len(made))
	}
	want := []*dnssd.Service{{
		NodeID:       strings.ToLower(standinAnnounceID),
		Port:         port,
		Fingerprint:  put.Fingerprint,
		ControlPlane: "mock-api:8444",
		Addresses: []netip.Addr{
			netip.MustParseAddr("10.0.0.7"),
			netip.MustParseAddr("192.0.2.7"),
			netip.MustParseAddr("2001:db8::7"),
		},
	}}
	services, listening := made[0].calls()
	if !reflect.DeepEqual(services, want) {
		t.Fatalf("after the PUT the responder got %s, want %s", describeServices(services), describeServices(want))
	}
	if !reflect.DeepEqual(listening, []bool{true}) {
		t.Errorf("the stand-in's port accepted %v at each call, want [true]: the stand-in announces once its proxy listens", listening)
	}

	if status, body := rig.do(t, http.MethodDelete, "m", ""); status != http.StatusNoContent {
		t.Fatalf("DELETE m: status %d, want 204 (body: %s)", status, body)
	}
	want = append(want, nil)
	services, listening = made[0].calls()
	if !reflect.DeepEqual(services, want) {
		t.Errorf("after the DELETE the responder got %s, want %s", describeServices(services), describeServices(want))
	}
	if !reflect.DeepEqual(listening, []bool{true, true}) {
		t.Errorf("the stand-in's port accepted %v at each call, want [true true]: the DELETE stops answering before it stops the proxy", listening)
	}

	rig.put(t, "a", freeStandinPort(t))
	if n := len(responders()); n != 1 {
		t.Errorf("after a PUT without announce %d responders were made, want still 1", n)
	}
}

// A stand-in PUT whose announce does not hold a node id in UUID form and a
// control plane that is a host:port is 400 malformed_standin_request and
// makes no responder.
func TestUplinkStandins_PutRefusesABadAnnounce(t *testing.T) {
	responders := recordStandinResponders(t)
	rig := newStandinRig(t)
	id := strings.ToLower(standinAnnounceID)
	for _, tc := range []struct {
		name     string
		announce string
	}{
		{"a node id that is not a UUID", `{"node_id": "m", "control_plane": "mock-api:8444"}`},
		{"a node id one digit short", fmt.Sprintf(`{"node_id": %q, "control_plane": "mock-api:8444"}`, id[:35])},
		{"a node id in braces", fmt.Sprintf(`{"node_id": "{%s}", "control_plane": "mock-api:8444"}`, id)},
		{"no node id", `{"control_plane": "mock-api:8444"}`},
		{"no control plane", fmt.Sprintf(`{"node_id": %q}`, id)},
		{"a control plane without a port", fmt.Sprintf(`{"node_id": %q, "control_plane": "mock-api"}`, id)},
		{"a control plane without a host", fmt.Sprintf(`{"node_id": %q, "control_plane": ":8444"}`, id)},
		{"a control plane with port 0", fmt.Sprintf(`{"node_id": %q, "control_plane": "mock-api:0"}`, id)},
		{"a control plane with port 65536", fmt.Sprintf(`{"node_id": %q, "control_plane": "mock-api:65536"}`, id)},
		{"an unknown member", fmt.Sprintf(`{"node_id": %q, "control_plane": "mock-api:8444", "port": 8452}`, id)},
		{"not an object", `"m"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body := rig.do(t, http.MethodPut, "m", `{"port": 8447, "announce": `+tc.announce+`}`)
			wantProblem(t, tc.announce, status, body, http.StatusBadRequest, "malformed_standin_request")
		})
	}
	if n := len(responders()); n != 0 {
		t.Errorf("the refused PUTs made %d responders, want none", n)
	}
}

// getMDNSBrowse sends GET /test/mdns-browse to ts and returns the body of
// its 200 answer, failing the test on any other status or a content type
// that is not JSON.
func getMDNSBrowse(t *testing.T, ts *httptest.Server) []byte {
	t.Helper()
	status, body, contentType := testRouteWithType(t, ts, http.MethodGet, "/test/mdns-browse", "")
	if status != http.StatusOK || contentType != "application/json" {
		t.Fatalf("GET /test/mdns-browse: %d %q, want 200 application/json (body: %s)", status, contentType, body)
	}
	return body
}

// GET /test/mdns-browse runs browseMDNS under a deadline of at most 2 s and
// answers its records in its order as the JSON objects of the issue's
// boundary 11: the fingerprint in padded standard base64, the addresses a
// list even when a record holds none, and the control plane empty when a
// record names none.
func TestMDNSBrowse_AnswersTheBrowsedRecords(t *testing.T) {
	fpM := sha256.Sum256([]byte("stand-in m"))
	fpN := sha256.Sum256([]byte("uplink n"))
	left := make(chan time.Duration, 1)
	mockapi.ReplaceBrowseMDNS(t, func(ctx context.Context) []dnssd.Record {
		deadline, ok := ctx.Deadline()
		if !ok {
			left <- -1
		} else {
			left <- time.Until(deadline)
		}
		return []dnssd.Record{
			{
				Source: "mdns", Instance: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d5._plexd-uplink._tcp.local",
				NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d5", Addresses: []string{"192.0.2.7", "2001:db8::7"},
				Port: 8452, Priority: 100, Weight: 0, Fingerprint: fpM, ControlPlane: "mock-api:8444",
			},
			{
				Source: "mdns", Instance: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d6._plexd-uplink._tcp.local",
				NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d6",
				Port:   8453, Priority: 7, Weight: 3, Fingerprint: fpN,
			},
		}
	})
	_, ts := newTestServer(t)

	body := getMDNSBrowse(t, ts)
	var got []map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	want := []map[string]any{
		{
			"source": "mdns", "instance": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d5._plexd-uplink._tcp.local",
			"node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d5", "addresses": []any{"192.0.2.7", "2001:db8::7"},
			"port": float64(8452), "priority": float64(100), "weight": float64(0),
			"fingerprint": base64.StdEncoding.EncodeToString(fpM[:]), "control_plane": "mock-api:8444",
		},
		{
			"source": "mdns", "instance": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d6._plexd-uplink._tcp.local",
			"node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d6", "addresses": []any{},
			"port": float64(8453), "priority": float64(7), "weight": float64(3),
			"fingerprint": base64.StdEncoding.EncodeToString(fpN[:]), "control_plane": "",
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("GET /test/mdns-browse = %s, want %v", body, want)
	}
	if d := <-left; d <= 0 || d > 2*time.Second {
		t.Errorf("the browse had %v left of its deadline, want a deadline at most 2s away", d)
	}
}

// GET /test/mdns-browse answers [] when the browse finds no record.
func TestMDNSBrowse_AnswersAnEmptyListForNone(t *testing.T) {
	mockapi.ReplaceBrowseMDNS(t, func(context.Context) []dnssd.Record { return nil })
	_, ts := newTestServer(t)
	if body := getMDNSBrowse(t, ts); strings.TrimSpace(string(body)) != "[]" {
		t.Errorf("GET /test/mdns-browse = %s, want []", body)
	}
}

// testRouteWithType sends method to path on ts with body and returns the
// status, the body and the content type of the answer.
func testRouteWithType(t *testing.T, ts *httptest.Server, method, path, body string) (int, []byte, string) {
	t.Helper()
	resp := doRequest(t, method, ts.URL+path, body)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: read the answer: %v", method, path, err)
	}
	return resp.StatusCode, data, resp.Header.Get("Content-Type")
}

// testRoute sends method to path on ts with body and returns the status and
// the body of the answer.
func testRoute(t *testing.T, ts *httptest.Server, method, path, body string) (int, []byte) {
	t.Helper()
	status, data, _ := testRouteWithType(t, ts, method, path, body)
	return status, data
}

// dnssdRig is a mock whose /test/dnssd routes reach a DNS stub that serves
// on 127.0.0.1 until the test ends.
type dnssdRig struct {
	stub *mockapi.DNSStub
	ts   *httptest.Server
}

// newDNSSDRig builds a dnssdRig.
func newDNSSDRig(t *testing.T) *dnssdRig {
	t.Helper()
	stub := serveDNSStub(t)
	srv := mockapi.New()
	srv.SetDNSStub(stub)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &dnssdRig{stub: stub, ts: ts}
}

// put sends PUT /test/dnssd/domain with body and fails the test unless the
// mock answers 204.
func (rig *dnssdRig) put(t *testing.T, domain, body string) {
	t.Helper()
	if status, data := testRoute(t, rig.ts, http.MethodPut, "/test/dnssd/"+domain, body); status != http.StatusNoContent {
		t.Fatalf("PUT /test/dnssd/%s: status %d, want 204 (body: %s)", domain, status, data)
	}
}

// queries returns the counts GET /test/dnssd answers, failing the test on
// any status but 200.
func (rig *dnssdRig) queries(t *testing.T) map[string]int {
	t.Helper()
	status, body := testRoute(t, rig.ts, http.MethodGet, "/test/dnssd", "")
	if status != http.StatusOK {
		t.Fatalf("GET /test/dnssd: status %d, want 200 (body: %s)", status, body)
	}
	var got struct {
		Queries map[string]int `json:"queries"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("GET /test/dnssd: decode %s: %v", body, err)
	}
	return got.Queries
}

// dnssdTXT are the TXT strings of the instance dnssdInstanceJSON returns.
var dnssdTXT = []string{
	"id=0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d3",
	"fp=" + base64.StdEncoding.EncodeToString(make([]byte, 32)),
	"cp=mock-api:8444",
}

// dnssdInstanceJSON returns a valid instance of the body of PUT
// /test/dnssd/{domain}, as a map a test changes before it marshals it.
func dnssdInstanceJSON() map[string]any {
	return map[string]any{
		"name": "node-a", "target": "host-a", "address": "192.0.2.10",
		"port": 8450, "priority": 10, "weight": 5, "txt": dnssdTXT,
	}
}

// dnssdBody returns the body of PUT /test/dnssd/{domain} with instances, an
// empty list when there are none.
func dnssdBody(t *testing.T, instances ...map[string]any) string {
	t.Helper()
	if instances == nil {
		instances = []map[string]any{}
	}
	data, err := json.Marshal(map[string]any{"instances": instances})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// PUT /test/dnssd/site.e2e answers 204 and makes the stub publish the
// body's instance under site.e2e: the PTR record at the service name, the
// SRV and TXT records at the instance name and the A record at the target.
// A second PUT with an empty list keeps the domain set, with no instance.
func TestDNSSD_PutPublishesTheDomain(t *testing.T) {
	rig := newDNSSDRig(t)
	rig.put(t, "site.e2e", dnssdBody(t, dnssdInstanceJSON()))

	const service = "_plexd-uplink._tcp.site.e2e."
	const instance = "node-a." + service
	addr := rig.stub.Addr()
	checkReply(t, askStub(t, addr, "udp", 1, service, dnsmessage.TypePTR), 1, service, dnsmessage.TypePTR,
		dnsmessage.RCodeSuccess, ptrRecord(instance))
	checkReply(t, askStub(t, addr, "udp", 2, instance, dnsmessage.TypeSRV), 2, instance, dnsmessage.TypeSRV,
		dnsmessage.RCodeSuccess, srvRecord(10, 5, 8450, "host-a.site.e2e."))
	checkReply(t, askStub(t, addr, "udp", 3, instance, dnsmessage.TypeTXT), 3, instance, dnsmessage.TypeTXT,
		dnsmessage.RCodeSuccess, txtRecord(dnssdTXT...))
	checkReply(t, askStub(t, addr, "udp", 4, "host-a.site.e2e.", dnsmessage.TypeA), 4, "host-a.site.e2e.", dnsmessage.TypeA,
		dnsmessage.RCodeSuccess, aRecord("192.0.2.10"))

	rig.put(t, "site.e2e", dnssdBody(t))
	checkReply(t, askStub(t, addr, "udp", 5, service, dnsmessage.TypePTR), 5, service, dnsmessage.TypePTR,
		dnsmessage.RCodeSuccess)
	checkReply(t, askStub(t, addr, "udp", 6, "host-a.site.e2e.", dnsmessage.TypeA), 6, "host-a.site.e2e.", dnsmessage.TypeA,
		dnsmessage.RCodeNameError)
}

// PUT /test/dnssd/{domain} takes each rule at its edge: labels of 63 bytes,
// a domain of 253 bytes and one of a single label, port 1 and 65535,
// priority and weight 0 and 65535, a TXT string of 255 bytes, and an
// instance without txt.
func TestDNSSD_PutTakesTheEdges(t *testing.T) {
	rig := newDNSSDRig(t)
	long := dnssdInstanceJSON()
	long["name"] = strings.Repeat("n", 63)
	long["target"] = strings.Repeat("t", 63)
	long["port"], long["priority"], long["weight"] = 65535, 0, 65535
	long["txt"] = []string{strings.Repeat("x", 255)}
	short := dnssdInstanceJSON()
	short["port"], short["priority"], short["weight"] = 1, 65535, 0
	delete(short, "txt")
	for _, tc := range []struct {
		name   string
		domain string
		body   string
	}{
		{"a domain of 253 bytes", strings.Repeat(strings.Repeat("d", 63)+".", 3) + strings.Repeat("d", 61), dnssdBody(t, long, short)},
		{"a domain of one label", "e2e", dnssdBody(t, short)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig.put(t, tc.domain, tc.body)
			if !rig.stub.DeleteDNSSDDomain(tc.domain) {
				t.Errorf("the PUT answered 204 and did not set the domain %q", tc.domain)
			}
		})
	}
}

// A PUT /test/dnssd/{domain} whose body is not the strict shape, whose
// instance breaks a rule, or whose domain is not a DNS name is 400
// malformed_dnssd_request and sets no domain.
func TestDNSSD_PutRefusesABadRequest(t *testing.T) {
	rig := newDNSSDRig(t)
	with := func(key string, value any) string {
		in := dnssdInstanceJSON()
		in[key] = value
		return dnssdBody(t, in)
	}
	valid := dnssdBody(t, dnssdInstanceJSON())
	for _, tc := range []struct {
		name   string
		domain string
		body   string
	}{
		{"an unknown member", "site.e2e", `{"instances": [], "ttl": 10}`},
		{"an unknown member in an instance", "site.e2e", with("ttl", 10)},
		{"no instances", "site.e2e", `{}`},
		{"null instances", "site.e2e", `{"instances": null}`},
		{"instances that are not a list", "site.e2e", `{"instances": {}}`},
		{"data after the object", "site.e2e", `{"instances": []} {}`},
		{"a brace after the object", "site.e2e", `{"instances": []}}`},
		{"no JSON", "site.e2e", `not json`},
		{"no body", "site.e2e", ``},
		{"an IPv6 address", "site.e2e", with("address", "2001:db8::10")},
		{"an IPv4-mapped IPv6 address", "site.e2e", with("address", "::ffff:192.0.2.10")},
		{"a host name as the address", "site.e2e", with("address", "host-a")},
		{"no address", "site.e2e", with("address", "")},
		{"port 0", "site.e2e", with("port", 0)},
		{"port 65536", "site.e2e", with("port", 65536)},
		{"a port that is a string", "site.e2e", with("port", "8450")},
		{"priority -1", "site.e2e", with("priority", -1)},
		{"priority 65536", "site.e2e", with("priority", 65536)},
		{"weight -1", "site.e2e", with("weight", -1)},
		{"weight 65536", "site.e2e", with("weight", 65536)},
		{"a dotted name", "site.e2e", with("name", "node.a")},
		{"an empty name", "site.e2e", with("name", "")},
		{"a name of 64 bytes", "site.e2e", with("name", strings.Repeat("n", 64))},
		{"a dotted target", "site.e2e", with("target", "host.a")},
		{"an empty target", "site.e2e", with("target", "")},
		{"a TXT string of 256 bytes", "site.e2e", with("txt", []string{"id=x", strings.Repeat("x", 256)})},
		{"an empty label in the domain", "site..e2e", valid},
		{"a trailing dot in the domain", "site.e2e.", valid},
		{"a domain label of 64 bytes", strings.Repeat("d", 64) + ".e2e", valid},
		{"a domain of 254 bytes", strings.Repeat(strings.Repeat("d", 63)+".", 3) + strings.Repeat("d", 62), valid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body := testRoute(t, rig.ts, http.MethodPut, "/test/dnssd/"+tc.domain, tc.body)
			wantProblem(t, tc.name, status, body, http.StatusBadRequest, "malformed_dnssd_request")
			if rig.stub.DeleteDNSSDDomain(tc.domain) {
				t.Errorf("the refused PUT set the domain %q", tc.domain)
			}
		})
	}
}

// DELETE /test/dnssd/site.e2e answers 204 and returns the stub to the
// answers of a name under no set domain. A second DELETE, and one of a
// domain never set, answer 404 dnssd_domain_not_set.
func TestDNSSD_DeleteStopsPublishing(t *testing.T) {
	rig := newDNSSDRig(t)
	rig.put(t, "site.e2e", dnssdBody(t, dnssdInstanceJSON()))
	if status, body := testRoute(t, rig.ts, http.MethodDelete, "/test/dnssd/site.e2e", ""); status != http.StatusNoContent {
		t.Fatalf("DELETE: status %d, want 204 (body: %s)", status, body)
	}
	addr := rig.stub.Addr()
	const service = "_plexd-uplink._tcp.site.e2e."
	checkReply(t, askStub(t, addr, "udp", 1, service, dnsmessage.TypePTR), 1, service, dnsmessage.TypePTR,
		dnsmessage.RCodeSuccess)
	checkReply(t, askStub(t, addr, "udp", 2, "host-a.site.e2e.", dnsmessage.TypeA), 2, "host-a.site.e2e.", dnsmessage.TypeA,
		dnsmessage.RCodeSuccess, aRecord(mockapi.DNSStubAddress))

	status, body := testRoute(t, rig.ts, http.MethodDelete, "/test/dnssd/site.e2e", "")
	wantProblem(t, "second DELETE", status, body, http.StatusNotFound, "dnssd_domain_not_set")
	status, body = testRoute(t, rig.ts, http.MethodDelete, "/test/dnssd/other.e2e", "")
	wantProblem(t, "DELETE of a domain never set", status, body, http.StatusNotFound, "dnssd_domain_not_set")
}

// GET /test/dnssd answers the stub's PTR, SRV and TXT query counts for
// names in set domains, with every key present and 0 before any query. A
// query outside every set domain, and an A query, count nowhere.
func TestDNSSD_GetCountsTheQueries(t *testing.T) {
	rig := newDNSSDRig(t)
	if got, want := rig.queries(t), map[string]int{"PTR": 0, "SRV": 0, "TXT": 0}; !reflect.DeepEqual(got, want) {
		t.Errorf("before any query: queries = %v, want %v", got, want)
	}
	rig.put(t, "site.e2e", dnssdBody(t, dnssdInstanceJSON()))
	addr := rig.stub.Addr()
	const instance = "node-a._plexd-uplink._tcp.site.e2e."
	askStub(t, addr, "udp", 1, "_plexd-uplink._tcp.site.e2e.", dnsmessage.TypePTR)
	askStub(t, addr, "tcp", 2, instance, dnsmessage.TypeSRV)
	askStub(t, addr, "udp", 3, instance, dnsmessage.TypeTXT)
	askStub(t, addr, "udp", 4, "host-a.site.e2e.", dnsmessage.TypeA)
	askStub(t, addr, "udp", 5, "_plexd-uplink._tcp.other.e2e.", dnsmessage.TypePTR)
	if got, want := rig.queries(t), map[string]int{"PTR": 1, "SRV": 1, "TXT": 1}; !reflect.DeepEqual(got, want) {
		t.Errorf("after the queries: queries = %v, want %v", got, want)
	}
}

// A mock without a DNS stub answers every PUT, whatever its body, every
// DELETE and GET /test/dnssd with 503 dns_stub_unavailable.
func TestDNSSD_UnavailableWithoutAStub(t *testing.T) {
	_, ts := newTestServer(t)
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPut, "/test/dnssd/site.e2e", dnssdBody(t, dnssdInstanceJSON())},
		{http.MethodPut, "/test/dnssd/site.e2e", `{"instances": [], "ttl": 10}`},
		{http.MethodDelete, "/test/dnssd/site.e2e", ""},
		{http.MethodGet, "/test/dnssd", ""},
	} {
		status, body := testRoute(t, ts, tc.method, tc.path, tc.body)
		wantProblem(t, tc.method+" "+tc.path+" "+tc.body, status, body, http.StatusServiceUnavailable, "dns_stub_unavailable")
	}
}

// The DNS-SD and mDNS browse routes answer any other method with 405.
func TestDNSSD_OtherMethodsAre405(t *testing.T) {
	_, ts := newTestServer(t)
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/test/dnssd/site.e2e"},
		{http.MethodGet, "/test/dnssd/site.e2e"},
		{http.MethodPost, "/test/dnssd"},
		{http.MethodDelete, "/test/dnssd"},
		{http.MethodPost, "/test/mdns-browse"},
	} {
		if status, body := testRoute(t, ts, tc.method, tc.path, ""); status != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: status %d, want 405 (body: %s)", tc.method, tc.path, status, body)
		}
	}
}

func TestHandleSecrets_ReturnsDecryptableResponse(t *testing.T) {
	srv, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/v1/nodes/node-1/secrets/local-bearer-token")
	if err != nil {
		t.Fatalf("GET secrets: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}

	plaintext, err := nodeapi.DecryptSecret(srv.NSK(), body)
	if err != nil {
		t.Fatalf("DecryptSecret: %v", err)
	}
	if plaintext != srv.ExpectedBearerToken() {
		t.Errorf("decrypted = %q, want %q", plaintext, srv.ExpectedBearerToken())
	}
}

// nsk must be served in the standard-padded base64 form the register contract
// specifies, decoding to the 32-byte AES-256-GCM key. Serving the raw bytes
// instead would let the suite pass against a shape production never sends.
func TestRegister_ReturnsBase64EncodedNSK(t *testing.T) {
	s, ts := newTestServer(t)

	resp, err := http.Post(ts.URL+"/v1/register", "application/json", strings.NewReader(registerBody))
	if err != nil {
		t.Fatalf("POST /v1/register: %v", err)
	}
	defer resp.Body.Close()

	var reg api.RegisterResponse
	if err := json.NewDecoder(resp.Body).Decode(&reg); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(reg.NSK) != 44 {
		t.Errorf("len(NSK) = %d, want 44 (standard-padded base64)", len(reg.NSK))
	}
	raw, err := base64.StdEncoding.DecodeString(reg.NSK)
	if err != nil {
		t.Fatalf("nsk is not standard base64: %v", err)
	}
	if len(raw) != 32 {
		t.Errorf("decoded nsk = %d bytes, want 32", len(raw))
	}
	if !bytes.Equal(raw, s.NSK()) {
		t.Errorf("decoded nsk = %x, want %x", raw, s.NSK())
	}
}

// ---------------------------------------------------------------------------
// Bearer envelope gate (issue #60)
// ---------------------------------------------------------------------------

// agentEnvelope assembles the credential exactly as the agent does — the
// `plexd` environment tag, the node's UUID bytes followed by the decoded nsk,
// unpadded base64url — from the fixture's own material.
func agentEnvelope(t *testing.T, srv *mockapi.Server) string {
	t.Helper()
	id, err := hex.DecodeString(strings.ReplaceAll(testMockNodeID, "-", ""))
	if err != nil {
		t.Fatalf("decode node id: %v", err)
	}
	return "nsk_plexd_" + base64.RawURLEncoding.EncodeToString(append(id, srv.NSK()...))
}

// The gate is what makes the agent's credential observable to the e2e suite. It
// has to refuse precisely what the control plane refuses — above all the raw
// base64 nsk, which two releases presented and which the mock used to admit,
// leaving the whole suite green while every deployed node answered 401.
func TestBearerEnvelopeGate(t *testing.T) {
	srv := mockapi.New()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	stateURL := ts.URL + "/v1/nodes/" + testMockNodeID + "/state"
	rawNSK := base64.StdEncoding.EncodeToString(srv.NSK())

	// A payload whose base64url spells an underscore is not an exotic case: the
	// fixture's own credential contains one, and a parser that splits on every
	// separator refuses every real envelope.
	envelope := agentEnvelope(t, srv)
	if !strings.Contains(strings.TrimPrefix(envelope, "nsk_plexd_"), "_") {
		t.Fatal("fixture payload has no underscore, so this suite no longer covers the separator case")
	}

	tests := []struct {
		name   string
		header string
		want   int
	}{
		{"agent envelope is admitted", "Bearer " + envelope, http.StatusOK},
		{"fixture envelope is admitted", "Bearer " + srv.BearerEnvelope(), http.StatusOK},
		{"raw base64 nsk is refused", "Bearer " + rawNSK, http.StatusUnauthorized},
		{"no header is refused", "", http.StatusUnauthorized},
		{"wrong scheme is refused", "Basic " + envelope, http.StatusUnauthorized},
		{"envelope without an env segment is refused", "Bearer nsk__" + strings.TrimPrefix(envelope, "nsk_plexd_"), http.StatusUnauthorized},
		{"padded base64 payload is refused", "Bearer nsk_plexd_" + base64.URLEncoding.EncodeToString(append([]byte("0123456789abcdef"), srv.NSK()...)), http.StatusUnauthorized},
		{"truncated payload is refused", "Bearer nsk_plexd_" + base64.RawURLEncoding.EncodeToString(srv.NSK()), http.StatusUnauthorized},
		{"another node's id is refused", "Bearer nsk_plexd_" + base64.RawURLEncoding.EncodeToString(append([]byte("0123456789abcdef"), srv.NSK()...)), http.StatusUnauthorized},
		{"another node's key is refused", "Bearer nsk_plexd_" + base64.RawURLEncoding.EncodeToString(append(mustNodeIDBytes(t), bytes.Repeat([]byte{0x11}, 32)...)), http.StatusUnauthorized},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, stateURL, nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("GET state: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tt.want {
				body, _ := io.ReadAll(resp.Body)
				t.Errorf("status = %d, want %d (body: %s)", resp.StatusCode, tt.want, body)
			}
			if tt.want != http.StatusUnauthorized {
				return
			}
			if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
				t.Errorf("content-type = %q, want application/problem+json", ct)
			}
		})
	}

	// Every refusal is counted, so a suite can assert the agent was never
	// turned away without reading the log.
	if got := srv.Assertions().UnauthorizedCount; got == 0 {
		t.Error("unauthorized_count = 0 after the refused cases, want the refusals counted")
	}
}

// mustNodeIDBytes returns the fixture node id as its 16 raw UUID bytes.
func mustNodeIDBytes(t *testing.T) []byte {
	t.Helper()
	id, err := hex.DecodeString(strings.ReplaceAll(testMockNodeID, "-", ""))
	if err != nil {
		t.Fatalf("decode node id: %v", err)
	}
	return id
}

// The routes that carry no bearer must stay reachable without one: registration
// is `security: []` in the spec, and the health probe is what the container
// healthcheck dials before the node holds any credential at all.
func TestBearerEnvelopeGate_ExemptRoutes(t *testing.T) {
	srv := mockapi.New()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/v1/health")
	if err != nil {
		t.Fatalf("GET health: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		t.Error("GET /v1/health = 401, want the probe to answer without a credential")
	}

	resp, err = http.Post(ts.URL+"/v1/register", "application/json", strings.NewReader(registerBody))
	if err != nil {
		t.Fatalf("POST register: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		t.Error("POST /v1/register = 401, want registration to run without a credential")
	}
	if got := srv.Assertions().UnauthorizedCount; got != 0 {
		t.Errorf("unauthorized_count = %d after exempt routes, want 0", got)
	}
}

// ---------------------------------------------------------------------------
// Session tokens (issue #93)
// ---------------------------------------------------------------------------

// mintMockSessionToken asks the mock for a session token and returns the
// response.
func mintMockSessionToken(t *testing.T, baseURL, body string) *http.Response {
	t.Helper()
	return doRequest(t, http.MethodPost, baseURL+"/test/session-token", body)
}

func TestSessionToken_VerifiesAgainstMockKey(t *testing.T) {
	_, ts := newTestServer(t)
	verifier := mockVerifier(t, ts.URL)

	resp := mintMockSessionToken(t, ts.URL, `{"session_id":"sess-token","user":"root","allowed_commands":["uptime"],"ttl_seconds":600}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	var answer struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil {
		t.Fatalf("decode: %v", err)
	}

	now := time.Now()
	claims, err := tunnel.VerifySessionToken(answer.Token, verifier.TrustedKeys(now), "sess-token", "root", now)
	if err != nil {
		t.Fatalf("VerifySessionToken() error: %v", err)
	}
	if strings.Join(claims.AllowedCommands, ",") != "uptime" {
		t.Errorf("allowed commands = %q, want [uptime]", claims.AllowedCommands)
	}
	if left := time.Until(claims.Expiry); left < 590*time.Second || left > 601*time.Second {
		t.Errorf("token expires in %v, want about ttl_seconds", left)
	}

	header, _, _ := strings.Cut(answer.Token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		t.Fatalf("decode header: %v", err)
	}
	if want := `{"alg":"EdDSA","kid":"did:web:plexsphere.com#key-e2e","typ":"at+jwt"}`; string(raw) != want {
		t.Errorf("header = %s, want %s", raw, want)
	}
}

func TestSessionToken_Refusals(t *testing.T) {
	for _, tc := range []struct {
		name, body string
	}{
		{"empty session_id", `{"session_id":"","user":"root","ttl_seconds":60}`},
		{"empty user", `{"session_id":"sess","user":"","ttl_seconds":60}`},
		{"zero ttl", `{"session_id":"sess","user":"root","ttl_seconds":0}`},
		{"ttl above an hour", `{"session_id":"sess","user":"root","ttl_seconds":3601}`},
		{"unknown kind", `{"session_id":"sess","kind":"tcp","user":"root","ttl_seconds":60}`},
		{"empty kind", `{"session_id":"sess","kind":"","user":"root","ttl_seconds":60}`},
		{"ssh with a mode", `{"session_id":"sess","user":"root","mode":"current_screen","ttl_seconds":60}`},
		{"ssh with approval_required", `{"session_id":"sess","user":"root","approval_required":true,"ttl_seconds":60}`},
		{"ssh with direct_path_disabled", `{"session_id":"sess","user":"root","direct_path_disabled":true,"ttl_seconds":60}`},
		{"explicit ssh with direct_path_disabled", `{"session_id":"sess","kind":"ssh","user":"root","direct_path_disabled":true,"ttl_seconds":60}`},
		{"direct_path_disabled of another type", `{"session_id":"sess","kind":"desktop","mode":"current_screen","direct_path_disabled":"yes","ttl_seconds":60}`},
		{"ssh with superuser_denied of another type", `{"session_id":"sess","user":"root","superuser_denied":"yes","ttl_seconds":60}`},
		{"new_desktop with superuser_denied of another type", `{"session_id":"sess","kind":"desktop","mode":"new_desktop","user":"alice","superuser_denied":1,"ttl_seconds":60}`},
		{"desktop without a mode", `{"session_id":"sess","kind":"desktop","ttl_seconds":60}`},
		{"desktop with an unknown mode", `{"session_id":"sess","kind":"desktop","mode":"second_screen","ttl_seconds":60}`},
		{"current_screen with a user", `{"session_id":"sess","kind":"desktop","mode":"current_screen","user":"root","ttl_seconds":60}`},
		{"new_desktop without a user", `{"session_id":"sess","kind":"desktop","mode":"new_desktop","ttl_seconds":60}`},
		{"desktop with allowed_commands", `{"session_id":"sess","kind":"desktop","mode":"current_screen","allowed_commands":["uptime"],"ttl_seconds":60}`},
		{"desktop with an empty session_id", `{"session_id":"","kind":"desktop","mode":"current_screen","ttl_seconds":60}`},
		{"desktop with a zero ttl", `{"session_id":"sess","kind":"desktop","mode":"current_screen","ttl_seconds":0}`},
		{"unknown member", `{"session_id":"sess","user":"root","ttl_seconds":60,"approval":true}`},
		{"not json", `not json`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := mintMockSessionToken(t, ts.URL, tc.body)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
			}
		})
	}

	// The status alone would not tell this refusal from that of a member the
	// mock does not know.
	t.Run("current_screen with superuser_denied", func(t *testing.T) {
		_, ts := newTestServer(t)
		resp := mintMockSessionToken(t, ts.URL, `{"session_id":"sess","kind":"desktop","mode":"current_screen","superuser_denied":true,"ttl_seconds":60}`)
		defer resp.Body.Close()
		var answer struct {
			Error string `json:"error"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if want := "superuser_denied belongs to an ssh or a new_desktop token"; resp.StatusCode != http.StatusBadRequest || answer.Error != want {
			t.Errorf("answer = %d %q, want %d %q", resp.StatusCode, answer.Error, http.StatusBadRequest, want)
		}
	})
}

func TestSessionToken_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)
	resp, err := http.Get(ts.URL + "/test/session-token")
	if err != nil {
		t.Fatalf("GET session token: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

// ---------------------------------------------------------------------------
// Edge PSK
// ---------------------------------------------------------------------------

const testEdgePSKEpoch = "2026-01-01T00:00:00.000000000Z|2026-01-01T00:00:01.000000000Z"

func edgePSKURL(base, nodeID, peerID string) string {
	return base + "/v1/nodes/" + nodeID + "/peers/" + peerID + "/psk"
}

// openTestEdgePSK opens an edge-PSK envelope with the contract's additional
// authenticated data spelled out here, independently of plexd's own code.
func openTestEdgePSK(t *testing.T, nsk, envelope []byte, self, peer, epoch string) []byte {
	t.Helper()
	block, err := aes.NewCipher(nsk)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	aad := []byte("plexsphere/mesh/edge-psk/v1|" + self + "|" + peer + "|" + epoch)
	plaintext, err := gcm.Open(nil, envelope[:gcm.NonceSize()], envelope[gcm.NonceSize():], aad)
	if err != nil {
		t.Fatalf("the envelope does not open with the contract's AAD: %v", err)
	}
	return plaintext
}

func TestEdgePSK_ServesSealedFixturePSK(t *testing.T) {
	srv, ts := newTestServer(t)

	resp, err := http.Get(edgePSKURL(ts.URL, testMockNodeID, testFixturePeerB1))
	if err != nil {
		t.Fatalf("GET psk: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	for header, want := range map[string]string{
		"Content-Type":           "application/octet-stream",
		"Cache-Control":          "no-store",
		"X-Plexsphere-PSK-KID":   "mock-nsk-1",
		"X-Plexsphere-PSK-Epoch": testEdgePSKEpoch,
	} {
		if got := resp.Header.Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if len(body) != 60 {
		t.Fatalf("body is %d bytes, want 60", len(body))
	}
	plaintext := openTestEdgePSK(t, srv.NSK(), body, testMockNodeID, testFixturePeerB1, testEdgePSKEpoch)
	want := sha256.Sum256([]byte("mock-edge-psk|" + testFixturePeerB1))
	if !bytes.Equal(plaintext, want[:]) {
		t.Error("the envelope does not carry the fixture PSK")
	}

	if a := getAssertions(t, ts.URL); a.EdgePSKCount != 1 {
		t.Errorf("edge_psk_count = %d, want 1", a.EdgePSKCount)
	}
}

func TestEdgePSK_Refusals(t *testing.T) {
	tests := []struct {
		name, nodeID, peerID string
		wantStatus           int
		wantCode             string
	}{
		{"another node", "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff", testFixturePeerB1, http.StatusForbidden, "node_id_mismatch"},
		{"unknown peer", testMockNodeID, "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff", http.StatusNotFound, "peer_not_found"},
		{"peer is the node itself", testMockNodeID, testMockNodeID, http.StatusNotFound, "peer_not_found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, ts := newTestServer(t)
			resp, err := http.Get(edgePSKURL(ts.URL, tt.nodeID, tt.peerID))
			if err != nil {
				t.Fatalf("GET psk: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tt.wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}
			var problem struct {
				Code string `json:"code"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			if problem.Code != tt.wantCode {
				t.Errorf("code = %q, want %q", problem.Code, tt.wantCode)
			}
			if a := srv.Assertions(); a.EdgePSKCount != 0 {
				t.Errorf("edge_psk_count = %d after a refusal, want 0", a.EdgePSKCount)
			}
		})
	}
}

func TestEdgePSK_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)

	resp := doRequest(t, http.MethodPost, edgePSKURL(ts.URL, testMockNodeID, testFixturePeerB1), "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
	}
}

func TestEdgePSK_RequiresBearer(t *testing.T) {
	srv := mockapi.New()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	resp, err := http.Get(edgePSKURL(ts.URL, testMockNodeID, testFixturePeerB1))
	if err != nil {
		t.Fatalf("GET psk: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
	}
	if a := srv.Assertions(); a.EdgePSKCount != 0 {
		t.Errorf("edge_psk_count = %d without the bearer envelope, want 0", a.EdgePSKCount)
	}
}

// ---------------------------------------------------------------------------
// Published hook versions (issue #156)
// ---------------------------------------------------------------------------

// testHookScript is the script the published hook version fixtures serve.
const testHookScript = "#!/bin/sh\necho backup-db\n"

// lowerUUIDRe matches a lowercase hyphenated UUID, the form the contract gives
// an envelope id.
var lowerUUIDRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// hookVersionEntry is one entry of POST /test/configure-hook-versions: the given
// pair and script, and the given extra members.
func hookVersionEntry(name string, version int, script string, extra map[string]any) map[string]any {
	entry := map[string]any{
		"name":          name,
		"version":       version,
		"script_base64": base64.StdEncoding.EncodeToString([]byte(script)),
	}
	for k, v := range extra {
		entry[k] = v
	}
	return entry
}

// configuredHookVersion is one entry of the answer to
// POST /test/configure-hook-versions.
type configuredHookVersion struct {
	Name     string `json:"name"`
	Version  int    `json:"version"`
	Checksum string `json:"checksum"`
}

// hookVersionsBody is a POST /test/configure-hook-versions body carrying the
// given versions and fail_next.
func hookVersionsBody(t *testing.T, failNext int, entries ...map[string]any) string {
	t.Helper()
	if entries == nil {
		entries = []map[string]any{}
	}
	data, err := json.Marshal(map[string]any{"versions": entries, "fail_next": failNext})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// configureHookVersions posts the given versions and fail_next, requires a 200,
// and returns the answer's versions, decoded strictly so a member the route
// grows shows up here.
func configureHookVersions(t *testing.T, baseURL string, failNext int, entries ...map[string]any) []configuredHookVersion {
	t.Helper()
	resp := doRequest(t, http.MethodPost, baseURL+"/test/configure-hook-versions", hookVersionsBody(t, failNext, entries...))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("configure-hook-versions status = %d, want %d (body: %s)", resp.StatusCode, http.StatusOK, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("configure-hook-versions Content-Type = %q, want %q", ct, "application/json")
	}
	var answer struct {
		Versions []configuredHookVersion `json:"versions"`
	}
	dec := json.NewDecoder(resp.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&answer); err != nil {
		t.Fatalf("decode configure-hook-versions answer: %v", err)
	}
	return answer.Versions
}

// configureHooks posts a snapshot carrying only the given hooks block.
func configureHooks(t *testing.T, baseURL string, hooks ...api.NodeStateHook) {
	t.Helper()
	if hooks == nil {
		hooks = []api.NodeStateHook{}
	}
	body, err := json.Marshal(api.NodeStateSnapshot{Hooks: &hooks})
	if err != nil {
		t.Fatalf("marshal state: %v", err)
	}
	resp := doRequest(t, http.MethodPost, baseURL+"/test/configure-state", string(body))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("configure-state status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}
}

// publishHookVersions configures the given versions with no armed failure and
// a hooks block that lists each of them with its checksum, as a rollout of
// each would, and returns the configure answer.
func publishHookVersions(t *testing.T, baseURL string, entries ...map[string]any) []configuredHookVersion {
	t.Helper()
	configured := configureHookVersions(t, baseURL, 0, entries...)
	hooks := make([]api.NodeStateHook, 0, len(configured))
	for _, c := range configured {
		hooks = append(hooks, api.NodeStateHook{Name: c.Name, Version: c.Version, Checksum: c.Checksum})
	}
	configureHooks(t, baseURL, hooks...)
	return configured
}

func hookVersionURL(baseURL, nodeID, name string, version int) string {
	return fmt.Sprintf("%s/v1/nodes/%s/hooks/%s/versions/%d", baseURL, nodeID, name, version)
}

// fetchHookVersion fetches a version as the registered node, requires a 200,
// and decodes the body strictly into the contract's NodeHookVersion.
func fetchHookVersion(t *testing.T, baseURL, name string, version int) api.NodeHookVersion {
	t.Helper()
	resp := doRequest(t, http.MethodGet, hookVersionURL(baseURL, testMockNodeID, name, version), "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET version %d of %s: status = %d, want %d (body: %s)", version, name, resp.StatusCode, http.StatusOK, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/json")
	}
	var hv api.NodeHookVersion
	dec := json.NewDecoder(resp.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&hv); err != nil {
		t.Fatalf("decode hook version: %v", err)
	}
	return hv
}

// wireChecksum is the SHA-256 of b in the wire form: 32 bytes, standard base64.
func wireChecksum(b []byte) string {
	sum := sha256.Sum256(b)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// hookVersionPayload decodes a served envelope's payload strictly into the
// contract's HookVersionPayload.
func hookVersionPayload(t *testing.T, hv api.NodeHookVersion) api.HookVersionPayload {
	t.Helper()
	var payload api.HookVersionPayload
	dec := json.NewDecoder(bytes.NewReader(hv.Envelope.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		t.Fatalf("decode hook version payload %s: %v", hv.Envelope.Payload, err)
	}
	return payload
}

// servedScript decodes a served version's script.
func servedScript(t *testing.T, hv api.NodeHookVersion) []byte {
	t.Helper()
	script, err := base64.StdEncoding.DecodeString(hv.ScriptBase64)
	if err != nil {
		t.Fatalf("script_base64 is not standard base64: %v", err)
	}
	return script
}

// The configure answer names each version with the checksum of its script as
// configured, in the order configured, so a test can splice it into the
// hooks block. A tampered script keeps the checksum of the untampered one,
// which is what makes the served script fail it.
func TestConfigureHookVersions_AnswersChecksums(t *testing.T) {
	_, ts := newTestServer(t)

	const otherScript = "#!/bin/sh\necho rotate-logs\n"
	got := configureHookVersions(t, ts.URL, 0,
		hookVersionEntry("rotate-logs", 1, otherScript, nil),
		hookVersionEntry("backup-db", 2, testHookScript, nil),
		hookVersionEntry("backup-db", 3, testHookScript, map[string]any{"tamper": "script"}),
	)
	want := []configuredHookVersion{
		{Name: "rotate-logs", Version: 1, Checksum: wireChecksum([]byte(otherScript))},
		{Name: "backup-db", Version: 2, Checksum: wireChecksum([]byte(testHookScript))},
		{Name: "backup-db", Version: 3, Checksum: wireChecksum([]byte(testHookScript))},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("answer = %+v, want %+v", got, want)
	}

	// An empty set is a set too: the answer lists nothing rather than null.
	resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-hook-versions", `{}`)
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != `{"versions":[]}` {
		t.Errorf("empty configure: status = %d, body = %s; want 200 {\"versions\":[]}", resp.StatusCode, body)
	}
}

// Every body the route refuses answers 400 and changes nothing: neither the
// served set nor the armed failure.
func TestConfigureHookVersions_Refusals(t *testing.T) {
	valid := hookVersionEntry("rotate-logs", 1, testHookScript, nil)
	with := func(member string, value any) map[string]any {
		return hookVersionEntry("rotate-logs", 1, testHookScript, map[string]any{member: value})
	}

	for _, tc := range []struct {
		name string
		body func(t *testing.T) string
	}{
		{"not JSON", func(*testing.T) string { return "not-json" }},
		{"unknown top-level field", func(*testing.T) string { return `{"versions":[],"fail_nxt":1}` }},
		{"unknown entry field", func(t *testing.T) string { return hookVersionsBody(t, 0, with("sandbox", "none")) }},
		{"unknown parameter field", func(t *testing.T) string {
			return hookVersionsBody(t, 0, with("parameters", []map[string]any{{"name": "database", "kind": "string"}}))
		}},
		{"unknown tamper", func(t *testing.T) string { return hookVersionsBody(t, 0, with("tamper", "checksum")) }},
		{"uppercase name", func(t *testing.T) string { return hookVersionsBody(t, 0, with("name", "Backup")) }},
		{"dotted name", func(t *testing.T) string { return hookVersionsBody(t, 0, with("name", "backup.db")) }},
		{"path name", func(t *testing.T) string { return hookVersionsBody(t, 0, with("name", "../x")) }},
		{"empty name", func(t *testing.T) string { return hookVersionsBody(t, 0, with("name", "")) }},
		{"64-character name", func(t *testing.T) string { return hookVersionsBody(t, 0, with("name", strings.Repeat("a", 64))) }},
		{"version 0", func(t *testing.T) string { return hookVersionsBody(t, 0, with("version", 0)) }},
		{"negative version", func(t *testing.T) string { return hookVersionsBody(t, 0, with("version", -1)) }},
		{"script not base64", func(t *testing.T) string { return hookVersionsBody(t, 0, with("script_base64", "not base64!")) }},
		{"script in URL base64", func(t *testing.T) string {
			return hookVersionsBody(t, 0, with("script_base64", base64.RawURLEncoding.EncodeToString([]byte{0xfb, 0xff})))
		}},
		{"pair configured twice", func(t *testing.T) string { return hookVersionsBody(t, 0, valid, valid) }},
		{"negative fail_next", func(t *testing.T) string { return hookVersionsBody(t, -1, valid) }},
		{"fail_next as a string", func(*testing.T) string { return `{"versions":[],"fail_next":"2"}` }},
		// A refused entry after a valid one leaves the valid one out as well.
		{"bad entry after a good one", func(t *testing.T) string {
			return hookVersionsBody(t, 3, valid, hookVersionEntry("Backup", 1, testHookScript, nil))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			configured := configureHookVersions(t, ts.URL, 0, hookVersionEntry("backup-db", 1, testHookScript, nil))
			configureHooks(t, ts.URL,
				api.NodeStateHook{Name: "backup-db", Version: 1, Checksum: configured[0].Checksum},
				api.NodeStateHook{Name: "rotate-logs", Version: 1, Checksum: configured[0].Checksum},
			)

			resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-hook-versions", tc.body(t))
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				body, _ := io.ReadAll(resp.Body)
				t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, http.StatusBadRequest, body)
			}

			// The set configured before is still served, with no failure armed,
			// and the refused body added nothing to it.
			fetchHookVersion(t, ts.URL, "backup-db", 1)
			notAdded := doRequest(t, http.MethodGet, hookVersionURL(ts.URL, testMockNodeID, "rotate-logs", 1), "")
			defer notAdded.Body.Close()
			assertProblem(t, notAdded, http.StatusNotFound, "hook_not_assigned")
		})
	}
}

// Each POST replaces the whole set, so a version left out is no longer served.
func TestConfigureHookVersions_ReplacesTheSet(t *testing.T) {
	_, ts := newTestServer(t)

	publishHookVersions(t, ts.URL, hookVersionEntry("backup-db", 1, testHookScript, nil))
	fetchHookVersion(t, ts.URL, "backup-db", 1)

	configured := configureHookVersions(t, ts.URL, 0, hookVersionEntry("backup-db", 2, testHookScript, nil))
	configureHooks(t, ts.URL,
		api.NodeStateHook{Name: "backup-db", Version: 1, Checksum: configured[0].Checksum},
		api.NodeStateHook{Name: "backup-db", Version: 2, Checksum: configured[0].Checksum},
	)
	resp := doRequest(t, http.MethodGet, hookVersionURL(ts.URL, testMockNodeID, "backup-db", 1), "")
	defer resp.Body.Close()
	assertProblem(t, resp, http.StatusNotFound, "hook_not_assigned")
	fetchHookVersion(t, ts.URL, "backup-db", 2)
}

// A served version passes the checks a node makes before it installs one: the
// envelope is a hook_version envelope signed by the key register and the pull
// hand out, its payload names the fetched pair, and the script hashes to the
// payload's checksum, which is the one the configure answer gave for the
// hooks block.
func TestHookVersion_ServesVerifiableVersion(t *testing.T) {
	_, ts := newTestServer(t)
	verifier := mockVerifier(t, ts.URL)
	pulled := pulledSigningKey(t, ts.URL)

	params := []api.ActionParam{{Name: "database", Type: "string", Description: "Database to dump."}}
	before := time.Now()
	configured := publishHookVersions(t, ts.URL,
		hookVersionEntry("backup-db", 2, testHookScript, map[string]any{
			"description":     "Dump the application database.",
			"parameters":      params,
			"timeout_seconds": 600,
		}),
		hookVersionEntry("rotate-logs", 1, "#!/bin/sh\n", nil),
	)
	after := time.Now()

	hv := fetchHookVersion(t, ts.URL, "backup-db", 2)
	env := hv.Envelope
	if env.Type != "hook_version" {
		t.Errorf("type = %q, want %q", env.Type, "hook_version")
	}
	if !lowerUUIDRe.MatchString(env.ID) {
		t.Errorf("id = %q, want a lowercase hyphenated UUID", env.ID)
	}
	if env.Scope != "domain:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1" {
		t.Errorf("scope = %q, want the mock's Domain scope", env.Scope)
	}
	if env.KeyID != pulled.KeyID {
		t.Errorf("key_id = %q, want the pull's %q", env.KeyID, pulled.KeyID)
	}
	if env.IssuedAt.Before(before) || env.IssuedAt.After(after) {
		t.Errorf("issued_at = %v, want the configure time, between %v and %v", env.IssuedAt, before, after)
	}
	if env.IssuedAt.Location() != time.UTC {
		t.Errorf("issued_at = %v, want UTC", env.IssuedAt)
	}
	if err := verifier.VerifySignature(env); err != nil {
		t.Errorf("VerifySignature() = %v, want nil", err)
	}

	wantPayload := api.HookVersionPayload{
		ProjectID:      testMockProjectID,
		Name:           "backup-db",
		Version:        2,
		Checksum:       configured[0].Checksum,
		Description:    "Dump the application database.",
		Parameters:     params,
		TimeoutSeconds: 600,
		SandboxLevel:   "none",
	}
	if got := hookVersionPayload(t, hv); !reflect.DeepEqual(got, wantPayload) {
		t.Errorf("payload = %+v, want %+v", got, wantPayload)
	}
	script := servedScript(t, hv)
	if string(script) != testHookScript {
		t.Errorf("script = %q, want %q", script, testHookScript)
	}
	if wireChecksum(script) != configured[0].Checksum {
		t.Errorf("script SHA-256 = %s, want the payload checksum %s", wireChecksum(script), configured[0].Checksum)
	}

	// A version that declares no sidecar fields leaves them out of the payload,
	// and sandbox_level, which the payload always carries, reads none.
	bare := fetchHookVersion(t, ts.URL, "rotate-logs", 1)
	var members map[string]json.RawMessage
	if err := json.Unmarshal(bare.Envelope.Payload, &members); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for k := range members {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if got, want := strings.Join(keys, ","), "checksum,name,project_id,sandbox_level,version"; got != want {
		t.Errorf("bare payload keys = %s, want %s", got, want)
	}
	if got := string(members["sandbox_level"]); got != `"none"` {
		t.Errorf("bare sandbox_level = %s, want \"none\"", got)
	}
	if err := verifier.VerifySignature(bare.Envelope); err != nil {
		t.Errorf("VerifySignature(bare) = %v, want nil", err)
	}

	if a := getAssertions(t, ts.URL); a.HookFetchCount != 2 {
		t.Errorf("hook_fetch_count = %d, want 2", a.HookFetchCount)
	}
}

// pulledSigningKey returns the signing key the mock's pull hands the node.
func pulledSigningKey(t *testing.T, baseURL string) api.NodeStateSigningKey {
	t.Helper()
	key := getState(t, baseURL).SigningKey
	if key == nil {
		t.Fatal("the pull carries no signing_key")
	}
	return *key
}

// A sandbox level the version declares is served as declared, so a test can
// hand a node one it refuses.
func TestHookVersion_ServesTheConfiguredSandboxLevel(t *testing.T) {
	_, ts := newTestServer(t)
	publishHookVersions(t, ts.URL, hookVersionEntry("backup-db", 1, testHookScript, map[string]any{"sandbox_level": "container"}))

	if got := hookVersionPayload(t, fetchHookVersion(t, ts.URL, "backup-db", 1)).SandboxLevel; got != "container" {
		t.Errorf("sandbox_level = %q, want %q", got, "container")
	}
}

// The id and issued_at are fixed when the version is configured, and the
// signature is made when it is served: after a key rotation the same version
// is served under the new key, which a verifier holding only the old key
// refuses and one that installed the pulled key accepts.
func TestHookVersion_SignedWhenServed(t *testing.T) {
	_, ts := newTestServer(t)
	verifier := mockVerifier(t, ts.URL)
	publishHookVersions(t, ts.URL, hookVersionEntry("backup-db", 1, testHookScript, nil))

	first := fetchHookVersion(t, ts.URL, "backup-db", 1)
	rotated := rotateMockSigningKey(t, ts.URL)
	second := fetchHookVersion(t, ts.URL, "backup-db", 1)

	if second.Envelope.ID != first.Envelope.ID || !second.Envelope.IssuedAt.Equal(first.Envelope.IssuedAt) {
		t.Errorf("second fetch id/issued_at = %s/%v, want the first's %s/%v",
			second.Envelope.ID, second.Envelope.IssuedAt, first.Envelope.ID, first.Envelope.IssuedAt)
	}
	if second.Envelope.KeyID != rotated.KeyID {
		t.Errorf("key_id after the rotation = %q, want %q", second.Envelope.KeyID, rotated.KeyID)
	}
	if err := verifier.VerifySignature(second.Envelope); err == nil || err.Error() != "api: verifier: unknown signing key id" {
		t.Errorf("VerifySignature under the old key = %v, want unknown signing key id", err)
	}
	if _, err := verifier.Install(rotated); err != nil {
		t.Fatalf("Install(rotated) = %v", err)
	}
	if err := verifier.VerifySignature(second.Envelope); err != nil {
		t.Errorf("VerifySignature under the rotated key = %v, want nil", err)
	}
}

// Each tamper mode spoils exactly the check it names: "script" serves a script
// that no longer hashes to the payload's checksum under a valid signature, and
// "signature" a signature that no longer verifies over an intact script. Both
// are served with a 200, as a node would meet them.
func TestHookVersion_TamperModes(t *testing.T) {
	for _, tc := range []struct {
		tamper          string
		wantSignatureOK bool
		wantScriptOK    bool
	}{
		{tamper: "", wantSignatureOK: true, wantScriptOK: true},
		{tamper: "script", wantSignatureOK: true, wantScriptOK: false},
		{tamper: "signature", wantSignatureOK: false, wantScriptOK: true},
	} {
		t.Run("tamper="+tc.tamper, func(t *testing.T) {
			_, ts := newTestServer(t)
			verifier := mockVerifier(t, ts.URL)
			configured := publishHookVersions(t, ts.URL,
				hookVersionEntry("backup-db", 3, testHookScript, map[string]any{"tamper": tc.tamper}))

			hv := fetchHookVersion(t, ts.URL, "backup-db", 3)
			sigErr := verifier.VerifySignature(hv.Envelope)
			if (sigErr == nil) != tc.wantSignatureOK {
				t.Errorf("VerifySignature() = %v, want ok = %v", sigErr, tc.wantSignatureOK)
			}
			if sigErr != nil && sigErr.Error() != "api: verifier: signature verification failed" {
				t.Errorf("VerifySignature() = %v, want signature verification failed", sigErr)
			}

			script := servedScript(t, hv)
			payload := hookVersionPayload(t, hv)
			if payload.Checksum != configured[0].Checksum {
				t.Errorf("payload checksum = %s, want the configured %s", payload.Checksum, configured[0].Checksum)
			}
			if got := wireChecksum(script) == payload.Checksum; got != tc.wantScriptOK {
				t.Errorf("script hashes to the payload checksum = %v, want %v", got, tc.wantScriptOK)
			}
			if tc.tamper == "script" && string(script[:len(script)-1]) != testHookScript {
				t.Errorf("tampered script = %q, want the configured script with one byte appended", script)
			}

			if a := getAssertions(t, ts.URL); a.HookFetchCount != 1 {
				t.Errorf("hook_fetch_count = %d, want 1", a.HookFetchCount)
			}
		})
	}
}

// A pair is served only while the fixture's hooks block lists it and a version
// of it is configured. Every other fetch is 404 hook_not_assigned and is not
// counted.
func TestHookVersion_NotAssigned(t *testing.T) {
	checksum := wireChecksum([]byte(testHookScript))
	for _, tc := range []struct {
		name    string
		hooks   *[]api.NodeStateHook
		version string
	}{
		{name: "null hooks block", hooks: nil, version: "1"},
		{name: "empty hooks block", hooks: &[]api.NodeStateHook{}, version: "1"},
		{name: "block lists another version", hooks: &[]api.NodeStateHook{{Name: "backup-db", Version: 2, Checksum: checksum}}, version: "1"},
		{name: "block lists another hook", hooks: &[]api.NodeStateHook{{Name: "rotate-logs", Version: 1, Checksum: checksum}}, version: "1"},
		{name: "block lists a version not configured", hooks: &[]api.NodeStateHook{{Name: "backup-db", Version: 2, Checksum: checksum}}, version: "2"},
		{name: "version is not a number", hooks: &[]api.NodeStateHook{{Name: "backup-db", Version: 1, Checksum: checksum}}, version: "one"},
		{name: "version with a leading zero", hooks: &[]api.NodeStateHook{{Name: "backup-db", Version: 1, Checksum: checksum}}, version: "01"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, ts := newTestServer(t)
			configureHookVersions(t, ts.URL, 0, hookVersionEntry("backup-db", 1, testHookScript, nil))
			srv.SetState(api.NodeStateSnapshot{Hooks: tc.hooks})

			resp := doRequest(t, http.MethodGet, ts.URL+"/v1/nodes/"+testMockNodeID+"/hooks/backup-db/versions/"+tc.version, "")
			defer resp.Body.Close()
			assertProblem(t, resp, http.StatusNotFound, "hook_not_assigned")
			if a := srv.Assertions(); a.HookFetchCount != 0 {
				t.Errorf("hook_fetch_count = %d after a 404, want 0", a.HookFetchCount)
			}
		})
	}
}

// A path naming another node is refused as the contract refuses it.
func TestHookVersion_ForeignNodeID_Returns403(t *testing.T) {
	srv, ts := newTestServer(t)
	publishHookVersions(t, ts.URL, hookVersionEntry("backup-db", 1, testHookScript, nil))

	resp := doRequest(t, http.MethodGet, hookVersionURL(ts.URL, "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff", "backup-db", 1), "")
	defer resp.Body.Close()
	assertProblem(t, resp, http.StatusForbidden, "node_id_mismatch")
	if a := srv.Assertions(); a.HookFetchCount != 0 {
		t.Errorf("hook_fetch_count = %d after a 403, want 0", a.HookFetchCount)
	}
}

// fail_next answers exactly the next N fetches of an assigned version with 503
// signing_unavailable. A fetch the mock refuses before it would sign spends no
// count, and the next POST sets the count afresh.
func TestHookVersion_SigningUnavailable(t *testing.T) {
	get := func(t *testing.T, baseURL, name string) *http.Response {
		t.Helper()
		resp := doRequest(t, http.MethodGet, hookVersionURL(baseURL, testMockNodeID, name, 1), "")
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}

	t.Run("fails_exactly_the_next_n_fetches", func(t *testing.T) {
		srv, ts := newTestServer(t)
		configured := configureHookVersions(t, ts.URL, 2, hookVersionEntry("backup-db", 1, testHookScript, nil))
		configureHooks(t, ts.URL, api.NodeStateHook{Name: "backup-db", Version: 1, Checksum: configured[0].Checksum})

		for i := 1; i <= 2; i++ {
			assertProblem(t, get(t, ts.URL, "backup-db"), http.StatusServiceUnavailable, "signing_unavailable")
		}
		fetchHookVersion(t, ts.URL, "backup-db", 1)
		if a := srv.Assertions(); a.HookFetchCount != 1 {
			t.Errorf("hook_fetch_count = %d, want 1: only the 200 counts", a.HookFetchCount)
		}
	})

	t.Run("a_refused_fetch_spends_no_count", func(t *testing.T) {
		_, ts := newTestServer(t)
		configured := configureHookVersions(t, ts.URL, 1, hookVersionEntry("backup-db", 1, testHookScript, nil))
		configureHooks(t, ts.URL, api.NodeStateHook{Name: "backup-db", Version: 1, Checksum: configured[0].Checksum})

		assertProblem(t, get(t, ts.URL, "rotate-logs"), http.StatusNotFound, "hook_not_assigned")
		assertProblem(t, get(t, ts.URL, "backup-db"), http.StatusServiceUnavailable, "signing_unavailable")
		fetchHookVersion(t, ts.URL, "backup-db", 1)
	})

	t.Run("a_post_sets_the_count_afresh", func(t *testing.T) {
		_, ts := newTestServer(t)
		configureHookVersions(t, ts.URL, 5, hookVersionEntry("backup-db", 1, testHookScript, nil))
		configured := configureHookVersions(t, ts.URL, 0, hookVersionEntry("backup-db", 1, testHookScript, nil))
		configureHooks(t, ts.URL, api.NodeStateHook{Name: "backup-db", Version: 1, Checksum: configured[0].Checksum})

		fetchHookVersion(t, ts.URL, "backup-db", 1)
	})
}

// Under concurrent fetches the armed count is spent exactly: N answers are 503
// and every other one a counted 200.
func TestHookVersion_FailNextUnderConcurrency(t *testing.T) {
	srv, ts := newTestServer(t)
	const fetches, failNext = 40, 10
	configured := configureHookVersions(t, ts.URL, failNext, hookVersionEntry("backup-db", 1, testHookScript, nil))
	configureHooks(t, ts.URL, api.NodeStateHook{Name: "backup-db", Version: 1, Checksum: configured[0].Checksum})

	var ok, unavailable atomic.Int64
	var wg sync.WaitGroup
	for range fetches {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// http.Get, not doRequest: a helper that stops with t.Fatalf must not
			// run outside the test goroutine.
			resp, err := http.Get(hookVersionURL(ts.URL, testMockNodeID, "backup-db", 1))
			if err != nil {
				t.Errorf("GET hook version: %v", err)
				return
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, resp.Body)
			switch resp.StatusCode {
			case http.StatusOK:
				ok.Add(1)
			case http.StatusServiceUnavailable:
				unavailable.Add(1)
			default:
				t.Errorf("status = %d, want 200 or 503", resp.StatusCode)
			}
		}()
	}
	wg.Wait()

	if unavailable.Load() != failNext || ok.Load() != fetches-failNext {
		t.Errorf("answers = %d x 200, %d x 503; want %d and %d", ok.Load(), unavailable.Load(), fetches-failNext, failNext)
	}
	if a := srv.Assertions(); a.HookFetchCount != fetches-failNext {
		t.Errorf("hook_fetch_count = %d, want %d", a.HookFetchCount, fetches-failNext)
	}
}

// The fetch is a node route, so it sits behind the NSK bearer gate.
func TestHookVersion_RequiresBearer(t *testing.T) {
	srv := mockapi.New()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	publishHookVersions(t, ts.URL, hookVersionEntry("backup-db", 1, testHookScript, nil))

	resp := doRequest(t, http.MethodGet, hookVersionURL(ts.URL, testMockNodeID, "backup-db", 1), "")
	defer resp.Body.Close()
	assertProblem(t, resp, http.StatusUnauthorized, "unauthorized")
	if a := srv.Assertions(); a.HookFetchCount != 0 {
		t.Errorf("hook_fetch_count = %d without the bearer envelope, want 0", a.HookFetchCount)
	}
}

// Both new routes answer another method with the mock's own JSON 405. net/http
// answers 405 on its own for a route with a method, in plain text, so the
// content type is what shows the fallback is registered.
func TestHookVersionRoutes_WrongMethod_Returns405(t *testing.T) {
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/v1/nodes/" + testMockNodeID + "/hooks/backup-db/versions/1"},
		{http.MethodPut, "/v1/nodes/" + testMockNodeID + "/hooks/backup-db/versions/1"},
		{http.MethodGet, "/test/configure-hook-versions"},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doRequest(t, tc.method, ts.URL+tc.path, "")
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
			}
			if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
				t.Errorf("Content-Type = %q, want %q", ct, "application/json")
			}
		})
	}
}

// rolloutErrorEntry is one hook_rollout_errors entry.
func rolloutErrorEntry(name string, version int, code, detail string) map[string]any {
	entry := map[string]any{"name": name, "version": version, "code": code}
	if detail != "" {
		entry["detail"] = detail
	}
	return entry
}

// rolloutErrorEntries is n valid hook_rollout_errors entries.
func rolloutErrorEntries(n int) []map[string]any {
	out := make([]map[string]any, n)
	for i := range out {
		out[i] = rolloutErrorEntry(fmt.Sprintf("hook-%03d", i), 1, "fetch_failed", "")
	}
	return out
}

// A manifest with the members the contract's Published hooks section adds is
// accepted and counted: rollout entries with their versions, a local entry
// with and without its source, and rollout errors of every documented code and
// of a code the contract does not document but whose shape it takes.
func TestCapabilities_RolloutMembersAccepted(t *testing.T) {
	_, ts := newTestServer(t)

	body := manifestWith(t, map[string]any{
		"declared_hooks": []map[string]any{
			declaredHookEntry("backup-db", map[string]any{"source": "rollout", "version": 2}),
			declaredHookEntry("rotate-logs", map[string]any{"source": "rollout", "version": 1, "description": "rotates the logs"}),
			declaredHookEntry("nightly", map[string]any{"source": "local"}),
			declaredHookEntry("disk-check", nil),
		},
		"hook_rollout_errors": []map[string]any{
			rolloutErrorEntry("e2e-collide", 1, "collision", "hooks_dir holds a hook of this name"),
			rolloutErrorEntry("e2e-rollout", 3, "verification_failed", "script checksum mismatch"),
			rolloutErrorEntry("0-first-digit", 1, "fetch_failed", ""),
			rolloutErrorEntry("install_me", 7, "install_failed", "actions are disabled on this node"),
			rolloutErrorEntry("newer", 1, "a_newer_agents_code_2", ""),
		},
	})
	resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/capabilities", body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		got, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, http.StatusNoContent, got)
	}
	if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 1 {
		t.Errorf("capabilities_count = %d, want 1", a.CapabilitiesCount)
	}
}

// Each limit on the rollout members accepts a value at the limit and refuses
// one past it with the limit's code, and a refused manifest is not counted.
// The detail is multi-byte, so a limit counted in bytes fails at the limit.
func TestCapabilities_RolloutMemberLimits(t *testing.T) {
	rolloutHook := func(version int) map[string]any {
		return map[string]any{"declared_hooks": []map[string]any{
			declaredHookEntry("backup-db", map[string]any{"source": "rollout", "version": version}),
		}}
	}
	rolloutErrors := func(entries ...map[string]any) map[string]any {
		return map[string]any{"hook_rollout_errors": entries}
	}

	for _, tc := range []struct {
		name     string
		at, past map[string]any
		code     string
	}{
		{
			name: "declared hook version ceiling", code: "declared_hook_invalid",
			at: rolloutHook(2147483647), past: rolloutHook(2147483648),
		},
		{
			name: "declared hook version floor", code: "declared_hook_invalid",
			at: rolloutHook(1), past: rolloutHook(0),
		},
		{
			name: "rollout error count", code: "hook_rollout_errors_too_many",
			at:   map[string]any{"hook_rollout_errors": rolloutErrorEntries(64)},
			past: map[string]any{"hook_rollout_errors": rolloutErrorEntries(65)},
		},
		{
			name: "rollout error version ceiling", code: "hook_rollout_error_invalid",
			at:   rolloutErrors(rolloutErrorEntry("backup-db", 2147483647, "fetch_failed", "")),
			past: rolloutErrors(rolloutErrorEntry("backup-db", 2147483648, "fetch_failed", "")),
		},
		{
			name: "rollout error version floor", code: "hook_rollout_error_invalid",
			at:   rolloutErrors(rolloutErrorEntry("backup-db", 1, "fetch_failed", "")),
			past: rolloutErrors(rolloutErrorEntry("backup-db", 0, "fetch_failed", "")),
		},
		{
			name: "rollout error name length", code: "hook_rollout_error_invalid",
			at:   rolloutErrors(rolloutErrorEntry(strings.Repeat("a", 63), 1, "fetch_failed", "")),
			past: rolloutErrors(rolloutErrorEntry(strings.Repeat("a", 64), 1, "fetch_failed", "")),
		},
		{
			name: "rollout error code length", code: "hook_rollout_error_invalid",
			at:   rolloutErrors(rolloutErrorEntry("backup-db", 1, strings.Repeat("a", 64), "")),
			past: rolloutErrors(rolloutErrorEntry("backup-db", 1, strings.Repeat("a", 65), "")),
		},
		{
			name: "rollout error detail length", code: "hook_rollout_error_invalid",
			at:   rolloutErrors(rolloutErrorEntry("backup-db", 1, "fetch_failed", strings.Repeat("é", 1024))),
			past: rolloutErrors(rolloutErrorEntry("backup-db", 1, "fetch_failed", strings.Repeat("é", 1025))),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			target := ts.URL + "/v1/nodes/node-1/capabilities"

			at := doRequest(t, http.MethodPut, target, manifestWith(t, tc.at))
			defer at.Body.Close()
			if at.StatusCode != http.StatusNoContent {
				body, _ := io.ReadAll(at.Body)
				t.Fatalf("at the limit: status = %d, want %d (body: %s)", at.StatusCode, http.StatusNoContent, body)
			}

			past := doRequest(t, http.MethodPut, target, manifestWith(t, tc.past))
			defer past.Body.Close()
			assertProblem(t, past, http.StatusBadRequest, tc.code)
			if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 1 {
				t.Errorf("capabilities_count = %d, want 1 after a refused manifest", a.CapabilitiesCount)
			}
		})
	}
}

// Every breach of the rules on the rollout members refuses the whole manifest
// with the code the contract names for it.
func TestCapabilities_RolloutMemberViolations(t *testing.T) {
	hook := func(metadata map[string]any) map[string]any {
		return map[string]any{"declared_hooks": []map[string]any{
			declaredHookEntry("first", nil),
			declaredHookEntry("backup-db", metadata),
		}}
	}
	rolloutError := func(name string, version int, code, detail string) map[string]any {
		return map[string]any{"hook_rollout_errors": []map[string]any{
			rolloutErrorEntry("first", 1, "fetch_failed", ""),
			rolloutErrorEntry(name, version, code, detail),
		}}
	}

	for _, tc := range []struct {
		name  string
		extra map[string]any
		code  string
	}{
		{"unknown source", hook(map[string]any{"source": "remote"}), "declared_hook_invalid"},
		{"source in uppercase", hook(map[string]any{"source": "Rollout", "version": 1}), "declared_hook_invalid"},
		{"rollout without a version", hook(map[string]any{"source": "rollout"}), "declared_hook_invalid"},
		{"rollout with a negative version", hook(map[string]any{"source": "rollout", "version": -1}), "declared_hook_invalid"},
		{"local with a version", hook(map[string]any{"source": "local", "version": 1}), "declared_hook_invalid"},
		{"no source with a version", hook(map[string]any{"version": 2}), "declared_hook_invalid"},
		{"error name in uppercase", rolloutError("Backup", 1, "fetch_failed", ""), "hook_rollout_error_invalid"},
		{"error name with a dot", rolloutError("backup.db", 1, "fetch_failed", ""), "hook_rollout_error_invalid"},
		{"error name with a path", rolloutError("../x", 1, "fetch_failed", ""), "hook_rollout_error_invalid"},
		{"error name leading hyphen", rolloutError("-backup", 1, "fetch_failed", ""), "hook_rollout_error_invalid"},
		{"empty error name", rolloutError("", 1, "fetch_failed", ""), "hook_rollout_error_invalid"},
		{"negative error version", rolloutError("backup-db", -1, "fetch_failed", ""), "hook_rollout_error_invalid"},
		{"empty code", rolloutError("backup-db", 1, "", ""), "hook_rollout_error_invalid"},
		{"code in uppercase", rolloutError("backup-db", 1, "Collision", ""), "hook_rollout_error_invalid"},
		{"code with a hyphen", rolloutError("backup-db", 1, "fetch-failed", ""), "hook_rollout_error_invalid"},
		{"NUL in the detail", rolloutError("backup-db", 1, "fetch_failed", "a\x00b"), "hook_rollout_error_invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, ts := newTestServer(t)

			resp := doRequest(t, http.MethodPut, ts.URL+"/v1/nodes/node-1/capabilities", manifestWith(t, tc.extra))
			defer resp.Body.Close()
			assertProblem(t, resp, http.StatusBadRequest, tc.code)
			if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 0 {
				t.Errorf("capabilities_count = %d, want 0 for a refused manifest", a.CapabilitiesCount)
			}
		})
	}
}

// A control plane from before published hooks refuses each rollout member as
// an unknown key, on whatever entry it sits and whatever its value, and still
// takes the short manifest.
func TestConfigureCapabilities_RefusalSeesTheRolloutMembers(t *testing.T) {
	_, ts := newTestServer(t)
	armed := doRequest(t, http.MethodPost, ts.URL+"/test/configure-capabilities", `{"refuse_hook_metadata":true}`)
	armed.Body.Close()
	if armed.StatusCode != http.StatusNoContent {
		t.Fatalf("configure-capabilities status = %d, want %d", armed.StatusCode, http.StatusNoContent)
	}
	target := ts.URL + "/v1/nodes/node-1/capabilities"

	for _, extra := range []map[string]any{
		{"declared_hooks": []map[string]any{declaredHookEntry("short", nil), declaredHookEntry("backup-db", map[string]any{"source": "rollout", "version": 2})}},
		{"declared_hooks": []map[string]any{declaredHookEntry("backup-db", map[string]any{"source": "local"})}},
		// An older decoder stops at the key, so it never sees the value breaks
		// the rule for a version without a rollout source.
		{"declared_hooks": []map[string]any{declaredHookEntry("backup-db", map[string]any{"version": 2})}},
		{
			"declared_hooks":      []map[string]any{declaredHookEntry("short", nil)},
			"hook_rollout_errors": []map[string]any{rolloutErrorEntry("backup-db", 2, "fetch_failed", "")},
		},
		{"hook_rollout_errors": rolloutErrorEntries(65)},
	} {
		resp := doRequest(t, http.MethodPut, target, manifestWith(t, extra))
		assertProblem(t, resp, http.StatusBadRequest, "malformed_capabilities_request")
		resp.Body.Close()
	}
	if a := getAssertions(t, ts.URL); a.CapabilitiesCount != 0 {
		t.Errorf("capabilities_count = %d, want 0 for refused manifests", a.CapabilitiesCount)
	}

	short := doRequest(t, http.MethodPut, target, hookManifest(t, declaredHookEntry("backup-db", nil)))
	defer short.Body.Close()
	if short.StatusCode != http.StatusNoContent {
		t.Fatalf("short PUT status = %d, want %d", short.StatusCode, http.StatusNoContent)
	}
}

// ---------------------------------------------------------------------------
// Uplink Nodes (issue #262)
// ---------------------------------------------------------------------------

const (
	uplinkStatusPath = "/v1/nodes/" + testMockNodeID + "/uplink-status"
	testUplinkNodeID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c0"
	testUplinkKeyID  = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1"
	testUplinkSecret = "uplink-e2e-secret-0123456789abcdefghijkl"
)

// testUplinkFingerprint is a well-formed fingerprint: 32 bytes in padded
// standard base64.
var testUplinkFingerprint = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))

// runningUplinkStatus is a running report with the given addresses member.
func runningUplinkStatus(addresses string) string {
	return fmt.Sprintf(`{"state":"running","listen_port":8443,"bound_seconds":12,"fingerprint":%q,"addresses":%s}`,
		testUplinkFingerprint, addresses)
}

// The mock's default state carries the uplink block a control plane sends
// to a node without the role, and a configured block without uplinks is
// served with [].
func TestState_CarriesTheUplinkBlock(t *testing.T) {
	_, ts := newTestServer(t)

	if got := string(stateEnvelope(t, ts.URL)["uplink"]); got != `{"serve":null,"uplinks":[]}` {
		t.Errorf("default uplink = %s, want {\"serve\":null,\"uplinks\":[]}", got)
	}

	configured := stateEnvelope(t, ts.URL)
	configured["uplink"] = json.RawMessage(`{"serve":{"listen_port":8443,"allowed_sources":["10.0.0.0/8"],"access_keys":[],"destinations":[]}}`)
	configureStateEnvelope(t, ts.URL, configured)
	got := getState(t, ts.URL).Uplink
	if got == nil || got.Serve == nil || got.Serve.ListenPort != 8443 || got.Uplinks == nil || len(got.Uplinks) != 0 {
		t.Errorf("uplink after configure-state = %+v, want the serve block and uplinks []", got)
	}
}

func TestUplinkStatus_AcceptsTheFourStates(t *testing.T) {
	eight := `["192.0.2.1","192.0.2.2","192.0.2.3","192.0.2.4","192.0.2.5","192.0.2.6","192.0.2.7","2001:db8::8"]`
	for _, body := range []string{
		runningUplinkStatus(`["192.0.2.10","2001:db8::10"]`),
		runningUplinkStatus(eight),
		`{"state":"running","listen_port":65535,"bound_seconds":315360000,"fingerprint":"` + testUplinkFingerprint + `","addresses":["10.1.2.3"]}`,
		`{"state":"stopped"}`,
		`{"state":"bind_failed","listen_port":8443}`,
		`{"state":"not_consented"}`,
	} {
		t.Run(body, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := doRequest(t, http.MethodPut, ts.URL+uplinkStatusPath, body)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
			}
			var receipt api.UplinkStatusResponse
			if err := json.NewDecoder(resp.Body).Decode(&receipt); err != nil {
				t.Fatalf("decode receipt: %v", err)
			}
			if age := time.Since(receipt.AcceptedAt); receipt.AcceptedAt.IsZero() || age < 0 || age > time.Minute {
				t.Errorf("accepted_at = %v, want now", receipt.AcceptedAt)
			}
			if a := getAssertions(t, ts.URL); a.UplinkStatusCount != 1 {
				t.Errorf("uplink_status_count = %d, want 1", a.UplinkStatusCount)
			}
			if got := string(getCapturedBody(t, ts.URL, "uplink-status")); got != body {
				t.Errorf("captured body = %s, want %s", got, body)
			}
		})
	}
}

func TestUplinkStatus_Refusals(t *testing.T) {
	nine := `["192.0.2.1","192.0.2.2","192.0.2.3","192.0.2.4","192.0.2.5","192.0.2.6","192.0.2.7","192.0.2.8","192.0.2.9"]`
	fp43 := testUplinkFingerprint[:43]
	tests := []struct {
		name, path, body string
		wantStatus       int
		wantCode         string
	}{
		{"running without addresses", uplinkStatusPath,
			`{"state":"running","listen_port":8443,"bound_seconds":1,"fingerprint":"` + testUplinkFingerprint + `"}`,
			http.StatusBadRequest, "invalid_uplink_status"},
		{"running without a fingerprint", uplinkStatusPath,
			`{"state":"running","listen_port":8443,"bound_seconds":1,"addresses":["192.0.2.1"]}`,
			http.StatusBadRequest, "invalid_uplink_status"},
		{"bind_failed without listen_port", uplinkStatusPath, `{"state":"bind_failed"}`,
			http.StatusBadRequest, "invalid_uplink_status"},
		{"stopped with listen_port", uplinkStatusPath, `{"state":"stopped","listen_port":8443}`,
			http.StatusBadRequest, "invalid_uplink_status"},
		{"not_consented with a fingerprint", uplinkStatusPath, `{"state":"not_consented","fingerprint":"` + testUplinkFingerprint + `"}`,
			http.StatusBadRequest, "invalid_uplink_status"},
		{"no address", uplinkStatusPath, runningUplinkStatus(`[]`), http.StatusBadRequest, "invalid_uplink_status"},
		{"nine addresses", uplinkStatusPath, runningUplinkStatus(nine), http.StatusBadRequest, "invalid_uplink_status"},
		{"a link-local address", uplinkStatusPath, runningUplinkStatus(`["fe80::1"]`), http.StatusBadRequest, "invalid_uplink_status"},
		{"a loopback address", uplinkStatusPath, runningUplinkStatus(`["127.0.0.1"]`), http.StatusBadRequest, "invalid_uplink_status"},
		{"a mapped loopback address", uplinkStatusPath, runningUplinkStatus(`["::ffff:127.0.0.1"]`), http.StatusBadRequest, "invalid_uplink_status"},
		{"the unspecified address", uplinkStatusPath, runningUplinkStatus(`["0.0.0.0"]`), http.StatusBadRequest, "invalid_uplink_status"},
		{"a multicast address", uplinkStatusPath, runningUplinkStatus(`["224.0.0.1"]`), http.StatusBadRequest, "invalid_uplink_status"},
		{"an address with a zone", uplinkStatusPath, runningUplinkStatus(`["2001:db8::1%eth0"]`), http.StatusBadRequest, "invalid_uplink_status"},
		{"a duplicate address", uplinkStatusPath, runningUplinkStatus(`["192.0.2.1","192.0.2.1"]`), http.StatusBadRequest, "invalid_uplink_status"},
		{"an unknown member", uplinkStatusPath, `{"state":"stopped","reason":"x"}`, http.StatusBadRequest, "malformed_uplink_status"},
		{"a null member", uplinkStatusPath, `{"state":"bind_failed","listen_port":null}`, http.StatusBadRequest, "malformed_uplink_status"},
		{"a null state", uplinkStatusPath, `{"state":null}`, http.StatusBadRequest, "malformed_uplink_status"},
		{"a null body", uplinkStatusPath, `null`, http.StatusBadRequest, "malformed_uplink_status"},
		{"an empty body", uplinkStatusPath, ``, http.StatusBadRequest, "malformed_uplink_status"},
		{"data after the report", uplinkStatusPath, `{"state":"stopped"} {}`, http.StatusBadRequest, "malformed_uplink_status"},
		{"an unknown state", uplinkStatusPath, `{"state":"serving"}`, http.StatusBadRequest, "malformed_uplink_status"},
		{"listen_port 0", uplinkStatusPath, `{"state":"bind_failed","listen_port":0}`, http.StatusBadRequest, "malformed_uplink_status"},
		{"listen_port 65536", uplinkStatusPath, `{"state":"bind_failed","listen_port":65536}`, http.StatusBadRequest, "malformed_uplink_status"},
		{"a fractional listen_port", uplinkStatusPath, `{"state":"bind_failed","listen_port":1.5}`, http.StatusBadRequest, "malformed_uplink_status"},
		{"bound_seconds 315360001", uplinkStatusPath,
			`{"state":"running","listen_port":8443,"bound_seconds":315360001,"fingerprint":"` + testUplinkFingerprint + `","addresses":["192.0.2.1"]}`,
			http.StatusBadRequest, "malformed_uplink_status"},
		{"a negative bound_seconds", uplinkStatusPath,
			`{"state":"running","listen_port":8443,"bound_seconds":-1,"fingerprint":"` + testUplinkFingerprint + `","addresses":["192.0.2.1"]}`,
			http.StatusBadRequest, "malformed_uplink_status"},
		{"a 43-character fingerprint", uplinkStatusPath,
			`{"state":"running","listen_port":8443,"bound_seconds":1,"fingerprint":"` + fp43 + `","addresses":["192.0.2.1"]}`,
			http.StatusBadRequest, "malformed_uplink_status"},
		{"a fingerprint that is not base64", uplinkStatusPath,
			`{"state":"running","listen_port":8443,"bound_seconds":1,"fingerprint":"` + strings.Repeat("!", 44) + `","addresses":["192.0.2.1"]}`,
			http.StatusBadRequest, "malformed_uplink_status"},
		{"an address that is not an IP literal", uplinkStatusPath, runningUplinkStatus(`["not-an-ip"]`), http.StatusBadRequest, "malformed_uplink_status"},
		{"the shape before the state", uplinkStatusPath, `{"state":"stopped","listen_port":0}`, http.StatusBadRequest, "malformed_uplink_status"},
		{"4097 bytes", uplinkStatusPath, `{"state":"stopped"}` + strings.Repeat(" ", 4097-len(`{"state":"stopped"}`)),
			http.StatusRequestEntityTooLarge, "uplink_status_body_too_large"},
		{"another node's path", "/v1/nodes/0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff/uplink-status", `{"state":"stopped"}`,
			http.StatusForbidden, "node_id_mismatch"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := doRequest(t, http.MethodPut, ts.URL+tt.path, tt.body)
			defer resp.Body.Close()
			assertProblem(t, resp, tt.wantStatus, tt.wantCode)
			if a := getAssertions(t, ts.URL); a.UplinkStatusCount != 0 {
				t.Errorf("uplink_status_count = %d after a refusal, want 0", a.UplinkStatusCount)
			}
		})
	}
}

// The 4 KiB cap is inclusive.
func TestUplinkStatus_BodyAtTheCap(t *testing.T) {
	_, ts := newTestServer(t)
	body := `{"state":"stopped"}` + strings.Repeat(" ", 4096-len(`{"state":"stopped"}`))
	resp := doRequest(t, http.MethodPut, ts.URL+uplinkStatusPath, body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
}

func TestUplink_WrongMethod_Returns405(t *testing.T) {
	keyPath := "/v1/nodes/" + testMockNodeID + "/uplinks/" + testUplinkNodeID + "/access-keys/" + testUplinkKeyID
	for _, tt := range []struct{ method, path string }{
		{http.MethodGet, uplinkStatusPath},
		{http.MethodPost, uplinkStatusPath},
		{http.MethodDelete, uplinkStatusPath},
		{http.MethodPost, keyPath},
		{http.MethodPut, keyPath},
		{http.MethodGet, "/test/configure-uplink-keys"},
	} {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := doRequest(t, tt.method, ts.URL+tt.path, "")
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
			}
		})
	}
}

// Both node routes sit behind the bearer-envelope gate.
func TestUplink_RequiresBearer(t *testing.T) {
	srv := mockapi.New()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	configureUplinkKeys(t, ts.URL, `{"keys":[{"uplink_node_id":"`+testUplinkNodeID+`","key_id":"`+testUplinkKeyID+`","name":"site-e2e","secret":"`+testUplinkSecret+`"}]}`)

	for _, tt := range []struct{ method, path, body string }{
		{http.MethodPut, uplinkStatusPath, `{"state":"stopped"}`},
		{http.MethodGet, uplinkAccessKeyPath(testMockNodeID, testUplinkNodeID, testUplinkKeyID), ""},
	} {
		resp := doRequest(t, tt.method, ts.URL+tt.path, tt.body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s %s status = %d, want %d", tt.method, tt.path, resp.StatusCode, http.StatusUnauthorized)
		}
	}
	if a := srv.Assertions(); a.UplinkStatusCount != 0 || a.UplinkAccessKeyCount != 0 {
		t.Errorf("counters = %d, %d without the bearer envelope, want 0", a.UplinkStatusCount, a.UplinkAccessKeyCount)
	}
}

// uplinkAccessKeyPath is the access key fetch path.
func uplinkAccessKeyPath(nodeID, uplinkNodeID, keyID string) string {
	return "/v1/nodes/" + nodeID + "/uplinks/" + uplinkNodeID + "/access-keys/" + keyID
}

// configureUplinkKeys posts body to POST /test/configure-uplink-keys and
// requires a 204.
func configureUplinkKeys(t *testing.T, baseURL, body string) {
	t.Helper()
	resp := doRequest(t, http.MethodPost, baseURL+"/test/configure-uplink-keys", body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		msg, _ := io.ReadAll(resp.Body)
		t.Fatalf("configure-uplink-keys status = %d (%s), want %d", resp.StatusCode, msg, http.StatusNoContent)
	}
}

func TestUplinkAccessKey_ServesTheSealedSecret(t *testing.T) {
	srv, ts := newTestServer(t)
	configureUplinkKeys(t, ts.URL, `{"keys":[{"uplink_node_id":"`+testUplinkNodeID+`","key_id":"`+testUplinkKeyID+`","name":"site-e2e","secret":"`+testUplinkSecret+`"}]}`)

	resp := doRequest(t, http.MethodGet, ts.URL+uplinkAccessKeyPath(testMockNodeID, testUplinkNodeID, testUplinkKeyID), "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	for header, want := range map[string]string{
		"Content-Type":                        "application/octet-stream",
		"Cache-Control":                       "no-store",
		"X-Plexsphere-Uplink-Access-Key-Name": "site-e2e",
	} {
		if got := resp.Header.Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
	envelope, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if want := 12 + len(testUplinkSecret) + 16; len(envelope) != want {
		t.Fatalf("body is %d bytes, want %d", len(envelope), want)
	}
	block, err := aes.NewCipher(srv.NSK())
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte("plexsphere/tenancy/uplink-access-key/v1|" + testMockNodeID + "|" + testUplinkNodeID + "|" + testUplinkKeyID)
	plaintext, err := gcm.Open(nil, envelope[:12], envelope[12:], aad)
	if err != nil {
		t.Fatalf("the envelope does not open with the contract's AAD: %v", err)
	}
	if string(plaintext) != testUplinkSecret {
		t.Error("the envelope does not carry the configured secret")
	}
	if a := getAssertions(t, ts.URL); a.UplinkAccessKeyCount != 1 {
		t.Errorf("uplink_access_key_count = %d, want 1", a.UplinkAccessKeyCount)
	}
}

func TestUplinkAccessKey_Refusals(t *testing.T) {
	const otherKeyID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c2"
	tests := []struct {
		name, path string
		wantStatus int
		wantCode   string
	}{
		{"another node", uplinkAccessKeyPath("0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff", testUplinkNodeID, testUplinkKeyID),
			http.StatusForbidden, "node_id_mismatch"},
		{"an unknown key", uplinkAccessKeyPath(testMockNodeID, testUplinkNodeID, "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff"),
			http.StatusNotFound, "uplink_access_key_not_found"},
		{"the key of another uplink", uplinkAccessKeyPath(testMockNodeID, "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff", testUplinkKeyID),
			http.StatusNotFound, "uplink_access_key_not_found"},
		{"an unavailable key", uplinkAccessKeyPath(testMockNodeID, testUplinkNodeID, otherKeyID),
			http.StatusServiceUnavailable, "uplink_access_key_unavailable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			configureUplinkKeys(t, ts.URL, `{"keys":[`+
				`{"uplink_node_id":"`+testUplinkNodeID+`","key_id":"`+testUplinkKeyID+`","name":"site-e2e","secret":"`+testUplinkSecret+`"},`+
				`{"uplink_node_id":"`+testUplinkNodeID+`","key_id":"`+otherKeyID+`","name":"site-down","unavailable":true}]}`)
			resp := doRequest(t, http.MethodGet, ts.URL+tt.path, "")
			defer resp.Body.Close()
			assertProblem(t, resp, tt.wantStatus, tt.wantCode)
			if a := getAssertions(t, ts.URL); a.UplinkAccessKeyCount != 0 {
				t.Errorf("uplink_access_key_count = %d after a refusal, want 0", a.UplinkAccessKeyCount)
			}
		})
	}
}

// POST /test/configure-uplink-keys replaces the whole set, and refuses an
// entry the control plane could not store without changing the set.
func TestConfigureUplinkKeys(t *testing.T) {
	entry := func(uplink, key, name, secret string) string {
		return fmt.Sprintf(`{"uplink_node_id":%q,"key_id":%q,"name":%q,"secret":%q}`, uplink, key, name, secret)
	}
	good := entry(testUplinkNodeID, testUplinkKeyID, "site-e2e", testUplinkSecret)
	for _, tt := range []struct{ name, body string }{
		{"an unknown field", `{"keys":[],"extra":1}`},
		{"an uppercase id", `{"keys":[` + entry(strings.ToUpper(testUplinkNodeID), testUplinkKeyID, "site-e2e", testUplinkSecret) + `]}`},
		{"a key id that is not a UUID", `{"keys":[` + entry(testUplinkNodeID, "key-1", "site-e2e", testUplinkSecret) + `]}`},
		{"a name with a colon", `{"keys":[` + entry(testUplinkNodeID, testUplinkKeyID, "site:e2e", testUplinkSecret) + `]}`},
		{"an empty name", `{"keys":[` + entry(testUplinkNodeID, testUplinkKeyID, "", testUplinkSecret) + `]}`},
		{"a short secret", `{"keys":[` + entry(testUplinkNodeID, testUplinkKeyID, "site-e2e", strings.Repeat("a", 31)) + `]}`},
		{"a long secret", `{"keys":[` + entry(testUplinkNodeID, testUplinkKeyID, "site-e2e", strings.Repeat("a", 257)) + `]}`},
		{"a secret with a space", `{"keys":[` + entry(testUplinkNodeID, testUplinkKeyID, "site-e2e", strings.Repeat("a", 31)+" ") + `]}`},
		{"a pair twice", `{"keys":[` + good + `,` + good + `]}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			configureUplinkKeys(t, ts.URL, `{"keys":[`+good+`]}`)
			resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-uplink-keys", tt.body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
			}
			fetch := doRequest(t, http.MethodGet, ts.URL+uplinkAccessKeyPath(testMockNodeID, testUplinkNodeID, testUplinkKeyID), "")
			fetch.Body.Close()
			if fetch.StatusCode != http.StatusOK {
				t.Errorf("fetch after a refused configure = %d, want %d (the set unchanged)", fetch.StatusCode, http.StatusOK)
			}
		})
	}

	t.Run("an empty list serves none", func(t *testing.T) {
		_, ts := newTestServer(t)
		configureUplinkKeys(t, ts.URL, `{"keys":[`+good+`]}`)
		configureUplinkKeys(t, ts.URL, `{"keys":[]}`)
		resp := doRequest(t, http.MethodGet, ts.URL+uplinkAccessKeyPath(testMockNodeID, testUplinkNodeID, testUplinkKeyID), "")
		defer resp.Body.Close()
		assertProblem(t, resp, http.StatusNotFound, "uplink_access_key_not_found")
	})
}

// ---------------------------------------------------------------------------
// Agent settings (issue #266)
// ---------------------------------------------------------------------------

const (
	agentSettingsStatusPath = "/v1/nodes/" + testMockNodeID + "/agent-settings-status"
	// testSettingsRevision is the revision a control plane serves when no
	// level sets anything: the SHA-256 of agent-settings/v1|||.
	testSettingsRevision = "e48bedaa4aaf14b2303424671c6ea2b675a3e5216a2069d804600930b9dd201e"
	testProxyPasswordID  = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1"
	testProxyPassword    = "proxy-secret"
	testUplinkChoice     = testUplinkNodeID + "," + testUplinkKeyID
)

// agentSettingsStartReport is the report plexd sends at its first start: no
// revision, and eight not_delivered entries with the values in force.
const agentSettingsStartReport = `{"accepts":true,"settings":[` +
	`{"key":"log_level","source":"default","state":"not_delivered","value":"info"},` +
	`{"key":"heartbeat_interval","source":"default","state":"not_delivered","value":"30s"},` +
	`{"key":"reconcile_interval","source":"local","state":"not_delivered","value":"1m0s"},` +
	`{"key":"proxy","source":"default","state":"not_delivered"},` +
	`{"key":"uplink_choice","source":"default","state":"not_delivered"},` +
	`{"key":"discovery_enabled","source":"default","state":"not_delivered","value":"false"},` +
	`{"key":"stun_servers","source":"default","state":"not_delivered","value":"stun.l.google.com:19302,stun.cloudflare.com:3478"},` +
	`{"key":"ntp_servers","source":"default","state":"not_delivered"}]}`

// settingsReport is an agent settings report body that answers
// testSettingsRevision with accepts and the given entries.
func settingsReport(accepts bool, entries ...string) string {
	return fmt.Sprintf(`{"revision":%q,"accepts":%t,"settings":[%s]}`, testSettingsRevision, accepts, strings.Join(entries, ","))
}

// settingEntry is one report entry. extra holds more members, such as
// `"value":"debug"`, or is empty.
func settingEntry(key, source, state, extra string) string {
	e := fmt.Sprintf(`{"key":%q,"source":%q,"state":%q`, key, source, state)
	if extra != "" {
		e += "," + extra
	}
	return e + "}"
}

// settingValue returns a pointer to v, for the Value of a report entry.
func settingValue(v string) *string { return &v }

// mockAgentClient returns a real agent client of the mock that presents the
// node's bearer envelope.
func mockAgentClient(t *testing.T, srv *mockapi.Server, baseURL string) *api.ControlPlane {
	t.Helper()
	cp, err := api.NewControlPlane(api.Config{BaseURL: baseURL}, "e2e", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("NewControlPlane: %v", err)
	}
	cp.SetAuthToken(srv.BearerEnvelope())
	return cp
}

// The mock's default state serves agent_settings as null, which keeps what
// the node holds, so no suite changes behavior; a configured block is
// served back byte for byte, and a signed pull carries it raw.
func TestState_CarriesTheAgentSettingsMember(t *testing.T) {
	srv, ts := newTestServer(t)

	raw, ok := stateEnvelope(t, ts.URL)["agent_settings"]
	if !ok {
		t.Fatal("envelope missing key \"agent_settings\", want it present as null")
	}
	if string(raw) != "null" {
		t.Errorf("agent_settings = %s, want null", raw)
	}

	configured := stateEnvelope(t, ts.URL)
	want := `{"revision":"` + testSettingsRevision + `","log_level":"debug","reconcile_interval_seconds":10,` +
		`"proxy":{"url":"https://e2e@plexd-e2e-mockapi:8446","password_id":"` + testProxyPasswordID + `"}}`
	configured["agent_settings"] = json.RawMessage(want)
	configureStateEnvelope(t, ts.URL, configured)
	if raw := stateEnvelope(t, ts.URL)["agent_settings"]; string(raw) != want {
		t.Errorf("agent_settings after configure-state = %s, want %s", raw, want)
	}

	cp, _ := signedPullClient(t, srv, ts.URL)
	snap, err := cp.FetchState(context.Background(), testMockNodeID)
	if err != nil {
		t.Fatalf("FetchState: %v", err)
	}
	if string(snap.AgentSettings) != want {
		t.Errorf("signed pull agent_settings = %s, want %s", snap.AgentSettings, want)
	}
}

// The mock accepts a report in every state, through the real client: the
// report plexd sends at start, and each of not_delivered, applied, pinned,
// refused, invalid, failed, rolled_back and pending_restart.
func TestAgentSettingsStatus_Accepts(t *testing.T) {
	revision := testSettingsRevision
	tests := []struct {
		name string
		req  api.AgentSettingsStatusRequest
	}{
		{"an empty report", api.AgentSettingsStatusRequest{Accepts: true}},
		{"not_delivered", api.AgentSettingsStatusRequest{Accepts: true, Settings: []api.AgentSettingReportEntry{
			{Key: "log_level", Source: "default", State: "not_delivered", Value: settingValue("info")},
			{Key: "heartbeat_interval", Source: "local", State: "not_delivered", Value: settingValue("1m0s")},
			{Key: "reconcile_interval", Source: "default", State: "not_delivered", Value: settingValue("1m0s")},
			{Key: "proxy", Source: "local", State: "not_delivered"},
			{Key: "uplink_choice", Source: "default", State: "not_delivered"},
			{Key: "discovery_enabled", Source: "local", State: "not_delivered", Value: settingValue("true")},
			{Key: "stun_servers", Source: "local", State: "not_delivered", Value: settingValue("stun.l.google.com:19302,[2001:db8::1]:3478")},
			{Key: "ntp_servers", Source: "default", State: "not_delivered"},
		}}},
		{"applied", api.AgentSettingsStatusRequest{Revision: &revision, Accepts: true, Settings: []api.AgentSettingReportEntry{
			{Key: "log_level", Source: "control_plane", State: "applied", Value: settingValue("debug")},
			{Key: "heartbeat_interval", Source: "control_plane", State: "applied", Value: settingValue("30s")},
			{Key: "reconcile_interval", Source: "control_plane", State: "applied", Value: settingValue("10s")},
			{Key: "proxy", Source: "control_plane", State: "applied"},
			{Key: "uplink_choice", Source: "control_plane", State: "applied", Value: settingValue(testUplinkChoice)},
			{Key: "discovery_enabled", Source: "control_plane", State: "applied", Value: settingValue("false")},
			{Key: "stun_servers", Source: "control_plane", State: "applied", Value: settingValue("stun.site.example:3478,192.0.2.1:3478")},
			{Key: "ntp_servers", Source: "control_plane", State: "applied", Value: settingValue("ntp1.site.example,192.0.2.1,2001:db8::1,::ffff:192.0.2.1,169.254.169.123,localhost," + hostOfLength(253))},
		}}},
		{"pinned", api.AgentSettingsStatusRequest{Revision: &revision, Accepts: true, Settings: []api.AgentSettingReportEntry{
			{Key: "log_level", Source: "local", State: "pinned", Value: settingValue("warn")},
			{Key: "proxy", Source: "local", State: "pinned"},
		}}},
		{"refused", api.AgentSettingsStatusRequest{Revision: &revision, Accepts: false, Settings: []api.AgentSettingReportEntry{
			{Key: "log_level", Source: "local", State: "refused", Value: settingValue("info")},
			{Key: "proxy", Source: "default", State: "refused"},
			{Key: "uplink_choice", Source: "default", State: "not_delivered"},
		}}},
		{"invalid", api.AgentSettingsStatusRequest{Revision: &revision, Accepts: true, Settings: []api.AgentSettingReportEntry{
			{Key: "log_level", Source: "control_plane", State: "invalid", Value: settingValue("debug"), Detail: "not a log level"},
			{Key: "uplink_choice", Source: "default", State: "invalid", Detail: "not 1 to 16 distinct node ids"},
		}}},
		{"failed", api.AgentSettingsStatusRequest{Revision: &revision, Accepts: true, Settings: []api.AgentSettingReportEntry{
			{Key: "proxy", Source: "local", State: "failed", Detail: "proxy password not found"},
			{Key: "ntp_servers", Source: "default", State: "failed", Detail: "could not open 127.0.0.1:123: bind: address already in use"},
		}}},
		{"rolled_back", api.AgentSettingsStatusRequest{Revision: &revision, Accepts: true, Settings: []api.AgentSettingReportEntry{
			{Key: "proxy", Source: "control_plane", State: "rolled_back", Detail: "no state pull succeeded within 30s"},
			{Key: "discovery_enabled", Source: "local", State: "rolled_back", Value: settingValue("true"), Detail: "no state pull succeeded within 30s"},
		}}},
		{"pending_restart", api.AgentSettingsStatusRequest{Revision: &revision, Accepts: true, Settings: []api.AgentSettingReportEntry{
			{Key: "log_level", Source: "local", State: "pending_restart", Value: settingValue("info")},
		}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, ts := newTestServer(t)
			receipt, err := mockAgentClient(t, srv, ts.URL).ReportAgentSettingsStatus(context.Background(), testMockNodeID, tt.req)
			if err != nil {
				t.Fatalf("ReportAgentSettingsStatus: %v", err)
			}
			if age := time.Since(receipt.AcceptedAt); receipt.AcceptedAt.IsZero() || age < 0 || age > time.Minute {
				t.Errorf("accepted_at = %v, want now", receipt.AcceptedAt)
			}
			if a := getAssertions(t, ts.URL); a.AgentSettingsStatusCount != 1 {
				t.Errorf("agent_settings_status_count = %d, want 1", a.AgentSettingsStatusCount)
			}
			var captured api.AgentSettingsStatusRequest
			if err := json.Unmarshal(getCapturedBody(t, ts.URL, "agent-settings-status"), &captured); err != nil {
				t.Fatalf("decode captured body: %v", err)
			}
			want := tt.req
			if want.Settings == nil {
				want.Settings = []api.AgentSettingReportEntry{}
			}
			if !reflect.DeepEqual(captured, want) {
				t.Errorf("captured report = %+v, want %+v", captured, want)
			}
		})
	}

	t.Run("the start report answers 200 with no-store and accepted_at", func(t *testing.T) {
		_, ts := newTestServer(t)
		resp := doRequest(t, http.MethodPut, ts.URL+agentSettingsStatusPath, agentSettingsStartReport)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
		}
		if got := resp.Header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q, want no-store", got)
		}
		dec := json.NewDecoder(resp.Body)
		dec.DisallowUnknownFields()
		var receipt api.AgentSettingsStatusResponse
		if err := dec.Decode(&receipt); err != nil {
			t.Fatalf("decode receipt: %v", err)
		}
		if receipt.AcceptedAt.IsZero() {
			t.Error("accepted_at is zero, want the mock's clock")
		}
	})
}

// The report route runs the control plane's gates in its order and refuses
// with the contract's codes; a refused report counts nowhere. A refusal of
// the rules names the member and the rule, never the value.
func TestAgentSettingsStatus_Refusals(t *testing.T) {
	eightKeys := []string{
		settingEntry("log_level", "default", "not_delivered", ""),
		settingEntry("heartbeat_interval", "default", "not_delivered", ""),
		settingEntry("reconcile_interval", "default", "not_delivered", ""),
		settingEntry("proxy", "default", "not_delivered", ""),
		settingEntry("uplink_choice", "default", "not_delivered", ""),
		settingEntry("discovery_enabled", "default", "not_delivered", ""),
		settingEntry("stun_servers", "default", "not_delivered", ""),
		settingEntry("ntp_servers", "default", "not_delivered", ""),
	}
	overCap := `{"accepts":true,"settings":[]}`
	overCap += strings.Repeat(" ", 16<<10+1-len(overCap))
	const (
		malformed     = "malformed_agent_settings_status"
		invalid       = "invalid_agent_settings_status"
		decodeFailure = "request body is not a valid agent settings status report; " +
			"it is one JSON object carrying only revision, accepts and settings, " +
			"each entry carrying only key, source, state, value and detail"
	)
	type refusal struct {
		name, path, body string
		wantStatus       int
		wantCode         string
		wantDetail       string
	}
	tests := []refusal{
		{"another node's path", "/v1/nodes/0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff/agent-settings-status", agentSettingsStartReport,
			http.StatusForbidden, "node_id_mismatch", "resolved NSK Node id does not match URL path id"},
		{"a body over 16 KiB", agentSettingsStatusPath, overCap,
			http.StatusRequestEntityTooLarge, "agent_settings_status_body_too_large", "request body exceeds the 16384-byte agent settings status cap"},

		{"an empty body", agentSettingsStatusPath, ``, http.StatusBadRequest, malformed, decodeFailure},
		{"an unknown member", agentSettingsStatusPath, `{"accepts":true,"settings":[],"outcome":"applied"}`,
			http.StatusBadRequest, malformed, decodeFailure},
		{"an unknown entry member", agentSettingsStatusPath, settingsReport(true, settingEntry("proxy", "default", "not_delivered", `"reason":"x"`)),
			http.StatusBadRequest, malformed, decodeFailure},
		{"data after the report", agentSettingsStatusPath, `{"accepts":true,"settings":[]} {}`, http.StatusBadRequest, malformed, decodeFailure},
		{"accepts of another JSON type", agentSettingsStatusPath, `{"accepts":"true","settings":[]}`, http.StatusBadRequest, malformed, decodeFailure},
		{"a null body", agentSettingsStatusPath, `null`, http.StatusBadRequest, malformed, "accepts is missing"},
		{"accepts missing", agentSettingsStatusPath, `{"settings":[]}`, http.StatusBadRequest, malformed, "accepts is missing"},
		{"accepts null", agentSettingsStatusPath, `{"accepts":null,"settings":[]}`, http.StatusBadRequest, malformed, "accepts is missing"},
		{"settings missing", agentSettingsStatusPath, `{"accepts":true}`, http.StatusBadRequest, malformed, "settings is missing"},
		{"settings null", agentSettingsStatusPath, `{"accepts":true,"settings":null}`, http.StatusBadRequest, malformed, "settings is missing"},
		{"a ninth entry", agentSettingsStatusPath, settingsReport(true, append(slices.Clone(eightKeys), eightKeys[0])...),
			http.StatusBadRequest, malformed, "settings holds more than 8 entries"},
		{"a key outside the eight", agentSettingsStatusPath, settingsReport(true, eightKeys[0], settingEntry("api_base_url", "local", "not_delivered", "")),
			http.StatusBadRequest, malformed, "settings[1].key is not one of log_level, heartbeat_interval, reconcile_interval, proxy, uplink_choice, discovery_enabled, stun_servers and ntp_servers"},
		{"a missing key", agentSettingsStatusPath, settingsReport(true, `{"source":"local","state":"not_delivered"}`),
			http.StatusBadRequest, malformed, "settings[0].key is not one of log_level, heartbeat_interval, reconcile_interval, proxy, uplink_choice, discovery_enabled, stun_servers and ntp_servers"},
		{"a source outside its values", agentSettingsStatusPath, settingsReport(true, settingEntry("proxy", "host", "not_delivered", "")),
			http.StatusBadRequest, malformed, "settings[0].source is not one of default, local and control_plane"},
		{"a state outside its values", agentSettingsStatusPath, settingsReport(true, settingEntry("proxy", "local", "unknown", "")),
			http.StatusBadRequest, malformed, "settings[0].state is not one of not_delivered, applied, pending_restart, pinned, refused, invalid, failed and rolled_back"},

		{"a revision of 63 characters", agentSettingsStatusPath, `{"revision":"` + testSettingsRevision[:63] + `","accepts":true,"settings":[]}`,
			http.StatusBadRequest, invalid, "revision must be 64 lowercase hex characters"},
		{"an uppercase revision", agentSettingsStatusPath, `{"revision":"` + strings.ToUpper(testSettingsRevision) + `","accepts":true,"settings":[]}`,
			http.StatusBadRequest, invalid, "revision must be 64 lowercase hex characters"},
		{"a key listed twice", agentSettingsStatusPath, settingsReport(true, eightKeys[3], eightKeys[3]),
			http.StatusBadRequest, invalid, "settings[1].key must not be listed twice"},
		{"applied from a local source", agentSettingsStatusPath, settingsReport(true, settingEntry("log_level", "local", "applied", `"value":"debug"`)),
			http.StatusBadRequest, invalid, "settings[0].source must be control_plane for applied"},
		{"pinned from the control plane", agentSettingsStatusPath, settingsReport(true, settingEntry("proxy", "control_plane", "pinned", "")),
			http.StatusBadRequest, invalid, "settings[0].source must be local for pinned"},
		{"refused while accepts is true", agentSettingsStatusPath, settingsReport(true, settingEntry("proxy", "local", "refused", "")),
			http.StatusBadRequest, invalid, "settings[0].state must not be refused while accepts is true"},
		{"applied while accepts is false", agentSettingsStatusPath, settingsReport(false, settingEntry("proxy", "control_plane", "applied", "")),
			http.StatusBadRequest, invalid, "settings[0].state must not be applied while accepts is false"},
		{"a detail on applied", agentSettingsStatusPath, settingsReport(true, settingEntry("proxy", "control_plane", "applied", `"detail":"fine"`)),
			http.StatusBadRequest, invalid, "settings[0].detail is allowed only for invalid, failed and rolled_back"},
		{"a detail of 257 bytes", agentSettingsStatusPath, settingsReport(true, settingEntry("proxy", "local", "failed", `"detail":"`+strings.Repeat("d", 257)+`"`)),
			http.StatusBadRequest, invalid, "settings[0].detail must not exceed 256 bytes"},
		{"a detail with a newline", agentSettingsStatusPath, settingsReport(true, settingEntry("proxy", "local", "failed", `"detail":"proxy\nfailed"`)),
			http.StatusBadRequest, invalid, "settings[0].detail must not contain a control character"},
		{"a detail with DEL", agentSettingsStatusPath, settingsReport(true, settingEntry("proxy", "local", "failed", `"detail":"proxy\u007ffailed"`)),
			http.StatusBadRequest, invalid, "settings[0].detail must not contain a control character"},
		{"a value on proxy", agentSettingsStatusPath, settingsReport(true, settingEntry("proxy", "control_plane", "applied", `"value":"https://p:1"`)),
			http.StatusBadRequest, invalid, "settings[0].value must be absent for proxy"},
		{"a value of 1025 bytes", agentSettingsStatusPath, settingsReport(true, settingEntry("uplink_choice", "control_plane", "applied", `"value":"`+strings.Repeat("a", 1025)+`"`)),
			http.StatusBadRequest, invalid, "settings[0].value must not exceed 1024 bytes"},
		{"a log level outside the four", agentSettingsStatusPath, settingsReport(true, settingEntry("log_level", "control_plane", "applied", `"value":"trace"`)),
			http.StatusBadRequest, invalid, "settings[0].value must be one of debug, info, warn, error"},
		{"a fractional interval", agentSettingsStatusPath, settingsReport(true, settingEntry("heartbeat_interval", "control_plane", "applied", `"value":"1.5s"`)),
			http.StatusBadRequest, invalid, "settings[0].value must be a Go duration of whole, positive seconds"},
		{"a zero interval", agentSettingsStatusPath, settingsReport(true, settingEntry("reconcile_interval", "default", "not_delivered", `"value":"0s"`)),
			http.StatusBadRequest, invalid, "settings[0].value must be a Go duration of whole, positive seconds"},
		{"a negative interval", agentSettingsStatusPath, settingsReport(true, settingEntry("reconcile_interval", "default", "not_delivered", `"value":"-30s"`)),
			http.StatusBadRequest, invalid, "settings[0].value must be a Go duration of whole, positive seconds"},
		{"an interval without a unit", agentSettingsStatusPath, settingsReport(true, settingEntry("heartbeat_interval", "local", "not_delivered", `"value":"30"`)),
			http.StatusBadRequest, invalid, "settings[0].value must be a Go duration of whole, positive seconds"},
		{"discovery_enabled yes", agentSettingsStatusPath, settingsReport(true, settingEntry("discovery_enabled", "control_plane", "applied", `"value":"yes"`)),
			http.StatusBadRequest, invalid, "settings[0].value must be true or false"},
		{"an uplink choice that is not node ids", agentSettingsStatusPath, settingsReport(true, settingEntry("uplink_choice", "control_plane", "applied", `"value":"node-a"`)),
			http.StatusBadRequest, invalid, "settings[0].value must be Node ids joined by commas"},
		{"an uplink choice with an empty part", agentSettingsStatusPath, settingsReport(true, settingEntry("uplink_choice", "control_plane", "applied", `"value":"`+testUplinkNodeID+`,"`)),
			http.StatusBadRequest, invalid, "settings[0].value must be Node ids joined by commas"},
		{"an uppercase STUN server", agentSettingsStatusPath, settingsReport(true, eightKeys[0], settingEntry("stun_servers", "control_plane", "applied", `"value":"STUN.example:1"`)),
			http.StatusBadRequest, invalid, "settings[1].value must be host:port entries joined by commas"},
		{"a STUN server on port 0", agentSettingsStatusPath, settingsReport(true, settingEntry("stun_servers", "local", "not_delivered", `"value":"stun.example:3478,a:0"`)),
			http.StatusBadRequest, invalid, "settings[0].value must be host:port entries joined by commas"},
	}
	for _, server := range []string{
		"", "NTP1.site.example", "-ntp.site.example", "ntp1.site.example:123", " 192.0.2.1", "10.1", hostOfLength(254),
		"[2001:db8::1]", "2001:DB8::1", "0.0.0.0", "127.0.0.1", "::1", "::ffff:127.0.0.1", "224.0.1.1",
		"fe80::1", "2001:db8::1%eth0", "::ffff:169.254.169.123",
	} {
		value := fmt.Sprintf(`"value":"ntp1.site.example,%s"`, server)
		tests = append(tests, refusal{fmt.Sprintf("the NTP server %.40q", server), agentSettingsStatusPath,
			settingsReport(true, settingEntry("ntp_servers", "control_plane", "applied", value)),
			http.StatusBadRequest, invalid, "settings[0].value must be host names or IP addresses joined by commas"})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			status, code, detail := answerProblem(t, http.MethodPut, ts.URL+tt.path, tt.body)
			if status != tt.wantStatus || code != tt.wantCode {
				t.Fatalf("answer = %d %s, want %d %s", status, code, tt.wantStatus, tt.wantCode)
			}
			if detail != tt.wantDetail {
				t.Errorf("detail = %q, want %q", detail, tt.wantDetail)
			}
			if a := getAssertions(t, ts.URL); a.AgentSettingsStatusCount != 0 {
				t.Errorf("agent_settings_status_count = %d after a refusal, want 0", a.AgentSettingsStatusCount)
			}
		})
	}

	t.Run("the count grows only for accepted reports and the capture holds the last body", func(t *testing.T) {
		_, ts := newTestServer(t)
		send := func(body string, wantStatus int, wantCount int64, wantCaptured string) {
			t.Helper()
			resp := doRequest(t, http.MethodPut, ts.URL+agentSettingsStatusPath, body)
			resp.Body.Close()
			if resp.StatusCode != wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, wantStatus)
			}
			if a := getAssertions(t, ts.URL); a.AgentSettingsStatusCount != wantCount {
				t.Errorf("agent_settings_status_count = %d, want %d", a.AgentSettingsStatusCount, wantCount)
			}
			if got := string(getCapturedBody(t, ts.URL, "agent-settings-status")); got != wantCaptured {
				t.Errorf("captured body = %.80s, want %.80s", got, wantCaptured)
			}
		}
		refused := settingsReport(true, settingEntry("log_level", "local", "applied", `"value":"debug"`))
		send(agentSettingsStartReport, http.StatusOK, 1, agentSettingsStartReport)
		send(refused, http.StatusBadRequest, 1, refused)
		// A body over the cap is not captured: the capture keeps the last
		// body read whole.
		send(overCap, http.StatusRequestEntityTooLarge, 1, refused)
		send(settingsReport(true), http.StatusOK, 2, settingsReport(true))
	})
}

// The 16 KiB cap is inclusive.
func TestAgentSettingsStatus_BodyAtTheCap(t *testing.T) {
	_, ts := newTestServer(t)
	body := agentSettingsStartReport + strings.Repeat(" ", 16<<10-len(agentSettingsStartReport))
	resp := doRequest(t, http.MethodPut, ts.URL+agentSettingsStatusPath, body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
}

// The mock accepts every report a real agentsettings.Manager builds, driven
// through its exported API, in each of the seven states plexd reports:
// not_delivered, applied, pinned, refused, invalid, failed and rolled_back.
// Each report goes through a real client and is answered 200, counted and
// captured as sent. The rolled_back reports come from a trial no pull
// confirms, in a synctest bubble; the bubble only builds them, and they are
// sent after it, since real network I/O does not belong in a bubble.
func TestAgentSettingsStatus_AcceptsWhatPlexdBuilds(t *testing.T) {
	const (
		otherRevision = "5e7a0c2b9d1f4e6a8b3c5d7e9f1a2b4c6d8e0f1a3b5c7d9e1f2a4b6c8d0e2f4a"
		unservedID    = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2"
		tlsProxy      = "https://e2e@plexd-e2e-mockapi:8446"
		plainProxy    = "http://plexd-e2e-mockapi:8445"
	)
	tlsProxyMember := `"proxy":{"url":"` + tlsProxy + `","password_id":"` + testProxyPasswordID + `"}`
	choiceA := `"uplink_choice":["` + testUplinkNodeID + `"]`
	allEight := strings.Join([]string{
		`"log_level":"debug"`,
		`"heartbeat_interval_seconds":30`,
		`"reconcile_interval_seconds":10`,
		tlsProxyMember,
		`"uplink_choice":["` + testUplinkNodeID + `","` + testUplinkKeyID + `"]`,
		`"discovery_enabled":false`,
		`"stun_servers":["plexd-e2e-mockapi:3478","[2001:db8::1]:3478"]`,
		`"ntp_servers":["ntp1.site.example","2001:db8::1"]`,
	}, ",")
	ctx := context.Background()

	var reports []builtSettingsReport
	// add keeps the report m builds now and fails t unless it holds each
	// of states, so a case cannot drift away from what its name says.
	add := func(t *testing.T, name string, m *agentsettings.Manager, states ...agentsettings.State) {
		t.Helper()
		req := m.Report()
		for _, st := range states {
			if !slices.ContainsFunc(req.Settings, func(e api.AgentSettingReportEntry) bool { return e.State == string(st) }) {
				t.Errorf("%s: the report holds no %s entry: %s", name, st, settingsJSON(t, req))
			}
		}
		reports = append(reports, builtSettingsReport{name: name, req: req})
	}
	accepting := agentsettings.Config{TrialTimeout: 30 * time.Second}
	refusing := accepting
	no := false
	refusing.Accept = &no

	m := newSettingsManager(t, t.TempDir(), accepting)
	m.Restore()
	add(t, "the start report without a stored file", m, agentsettings.StateNotDelivered)
	m.Observe(ctx, settingsPull(testSettingsRevision, ""))
	add(t, "a block with only a revision", m, agentsettings.StateNotDelivered)

	stored := t.TempDir()
	m = newSettingsManager(t, stored, accepting)
	m.Restore()
	m.Observe(ctx, settingsPull(testSettingsRevision, allEight))
	m.Observe(ctx, settingsPull(testSettingsRevision, allEight))
	add(t, "every key applied, the path keys after their trial", m, agentsettings.StateApplied)
	m = newSettingsManager(t, stored, accepting)
	m.Restore()
	add(t, "every key restored from the file", m, agentsettings.StateApplied)
	m = newSettingsManager(t, stored, refusing)
	m.Restore()
	add(t, "the stored keys refused at start", m, agentsettings.StateRefused)

	pinning := accepting
	pinning.Pinned = []string{agentsettings.KeyLogLevel, agentsettings.KeyProxy}
	m = newSettingsManager(t, t.TempDir(), pinning)
	m.Restore()
	m.Observe(ctx, settingsPull(testSettingsRevision, allEight))
	m.Observe(ctx, settingsPull(testSettingsRevision, allEight))
	add(t, "log_level and proxy pinned beside applied keys", m, agentsettings.StatePinned, agentsettings.StateApplied)

	m = newSettingsManager(t, t.TempDir(), refusing)
	m.Restore()
	m.Observe(ctx, settingsPull(testSettingsRevision, `"log_level":"debug",`+tlsProxyMember+`,`+choiceA))
	add(t, "three delivered keys refused", m, agentsettings.StateRefused, agentsettings.StateNotDelivered)

	m = newSettingsManager(t, t.TempDir(), accepting)
	m.Restore()
	m.Observe(ctx, settingsPull(testSettingsRevision, `"log_level":"trace","heartbeat_interval_seconds":9,`+
		`"reconcile_interval_seconds":1201,"proxy":{"url":"socks5://p:1"},"uplink_choice":[],"discovery_enabled":"yes",`+
		`"stun_servers":["STUN.example:1"],"ntp_servers":["ntp1.site.example:123"]`))
	add(t, "every key invalid", m, agentsettings.StateInvalid)

	m = newSettingsManager(t, t.TempDir(), accepting)
	m.Restore()
	m.Observe(ctx, settingsPull(testSettingsRevision, `"log_level":"debug","heartbeat_interval_seconds":30`))
	m.Observe(ctx, settingsPull(otherRevision, `"log_level":"trace","heartbeat_interval_seconds":3601,`+
		`"proxy":{"url":"`+tlsProxy+`","password_id":"not-a-uuid"}`))
	add(t, "invalid keys keeping delivered values", m, agentsettings.StateInvalid)

	m = newSettingsManager(t, t.TempDir(), accepting)
	m.Restore()
	m.Observe(ctx, settingsPull(testSettingsRevision, `"log_level":"debug","proxy":{"url":"`+tlsProxy+`","password_id":"`+unservedID+`"}`))
	add(t, "a proxy whose password is not found", m, agentsettings.StateFailed, agentsettings.StateApplied)

	m = newSettingsManagerWith(t, t.TempDir(), accepting, errors.New("could not open 127.0.0.1:123: bind: address already in use"))
	m.Restore()
	m.Observe(ctx, settingsPull(testSettingsRevision, `"ntp_servers":["ntp1.site.example"]`))
	add(t, "NTP servers beside a held port", m, agentsettings.StateFailed)

	synctest.Test(t, func(t *testing.T) {
		// run starts m.Run in the bubble and returns the function that
		// ends it.
		run := func(m *agentsettings.Manager) (stop func()) {
			runCtx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- m.Run(runCtx) }()
			return func() {
				cancel()
				if err := <-done; err != nil {
					t.Errorf("Run() = %v, want nil", err)
				}
			}
		}

		m := newSettingsManager(t, t.TempDir(), accepting)
		m.Restore()
		stop := run(m)
		m.Observe(ctx, settingsPull(testSettingsRevision, `"log_level":"debug",`+tlsProxyMember+`,`+choiceA+`,"discovery_enabled":false`))
		time.Sleep(30 * time.Second)
		synctest.Wait()
		add(t, "a trial from the local path rolled back", m, agentsettings.StateRolledBack, agentsettings.StateApplied)
		stop()

		m = newSettingsManager(t, t.TempDir(), accepting)
		m.Restore()
		stop = run(m)
		m.Observe(ctx, settingsPull(testSettingsRevision, tlsProxyMember+`,`+choiceA))
		m.Observe(ctx, nil)
		m.Observe(ctx, settingsPull(otherRevision, `"proxy":{"url":"`+plainProxy+`"},`+
			`"uplink_choice":["`+testUplinkKeyID+`","`+testUplinkNodeID+`"]`))
		time.Sleep(30 * time.Second)
		synctest.Wait()
		add(t, "a trial from delivered values rolled back", m, agentsettings.StateRolledBack)
		stop()
	})

	srv := mockapi.New()
	gated := withBearerEnvelope(srv)
	var mu sync.Mutex
	var status int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != agentSettingsStatusPath {
			gated.ServeHTTP(w, r)
			return
		}
		gated.ServeHTTP(&statusRecorder{ResponseWriter: w, record: func(code int) {
			mu.Lock()
			defer mu.Unlock()
			status = code
		}}, r)
	}))
	t.Cleanup(ts.Close)
	cp := mockAgentClient(t, srv, ts.URL)

	covered := map[string]bool{}
	var accepted int64
	for _, b := range reports {
		t.Run(b.name, func(t *testing.T) {
			body := settingsJSON(t, b.req)
			mu.Lock()
			status = 0
			mu.Unlock()
			receipt, err := cp.ReportAgentSettingsStatus(ctx, testMockNodeID, b.req)
			mu.Lock()
			got := status
			mu.Unlock()
			if err != nil {
				var apiErr *api.APIError
				if errors.As(err, &apiErr) {
					t.Fatalf("the mock answered %d %s (%s) to the report plexd built: %s", apiErr.StatusCode, apiErr.Code, apiErr.Message, body)
				}
				t.Fatalf("ReportAgentSettingsStatus: %v; report %s", err, body)
			}
			if got != http.StatusOK {
				t.Fatalf("status = %d, want %d for %s", got, http.StatusOK, body)
			}
			accepted++
			if receipt.AcceptedAt.IsZero() {
				t.Error("accepted_at is zero, want the mock's clock")
			}
			if a := getAssertions(t, ts.URL); a.AgentSettingsStatusCount != accepted {
				t.Errorf("agent_settings_status_count = %d, want %d", a.AgentSettingsStatusCount, accepted)
			}
			var captured api.AgentSettingsStatusRequest
			if err := json.Unmarshal(getCapturedBody(t, ts.URL, "agent-settings-status"), &captured); err != nil {
				t.Fatalf("decode captured body: %v", err)
			}
			if !reflect.DeepEqual(captured, b.req) {
				t.Errorf("captured report = %s, want %s", settingsJSON(t, captured), body)
			}
			for _, e := range b.req.Settings {
				covered[e.State] = true
			}
		})
	}
	for _, st := range []agentsettings.State{
		agentsettings.StateNotDelivered, agentsettings.StateApplied, agentsettings.StatePinned, agentsettings.StateRefused,
		agentsettings.StateInvalid, agentsettings.StateFailed, agentsettings.StateRolledBack,
	} {
		if !covered[string(st)] {
			t.Errorf("no accepted report holds a %s entry", st)
		}
	}
	if covered["pending_restart"] {
		t.Error("a report plexd built holds pending_restart, which plexd never reports")
	}
}

// settingsJSON returns v as JSON, for a failure message.
func settingsJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(data)
}

// builtSettingsReport is a report a manager built and the case that built
// it.
type builtSettingsReport struct {
	name string
	req  api.AgentSettingsStatusRequest
}

// testSettingsNSK is the node secret key the managers of
// TestAgentSettingsStatus_AcceptsWhatPlexdBuilds open proxy passwords
// under.
var testSettingsNSK = bytes.Repeat([]byte{7}, 32)

// newSettingsManager returns a manager for the mock's node in dir on a host
// whose log level, heartbeat interval of 1500ms, proxy and discovery switch
// are its own, and whose reconcile interval is the default. Its Applier puts
// nothing in force, and its passwords come from settingsPasswords.
func newSettingsManager(t *testing.T, dir string, cfg agentsettings.Config) *agentsettings.Manager {
	t.Helper()
	return newSettingsManagerWith(t, dir, cfg, nil)
}

// newSettingsManagerWith is newSettingsManager with an Applier whose
// SetNTPServers returns ntpErr.
func newSettingsManagerWith(t *testing.T, dir string, cfg agentsettings.Config, ntpErr error) *agentsettings.Manager {
	t.Helper()
	client, err := api.NewControlPlane(api.Config{BaseURL: "https://cp.example"}, "test", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("NewControlPlane: %v", err)
	}
	return agentsettings.New(agentsettings.Options{
		DataDir: dir,
		NodeID:  testMockNodeID,
		NSK:     testSettingsNSK,
		Config:  cfg,
		Local: agentsettings.Local{
			LogLevel:                "warn",
			LogLevelSource:          agentsettings.SourceLocal,
			HeartbeatInterval:       1500 * time.Millisecond,
			HeartbeatIntervalSource: agentsettings.SourceLocal,
			ReconcileInterval:       time.Minute,
			ReconcileIntervalSource: agentsettings.SourceDefault,
			ProxySource:             agentsettings.SourceLocal,
			DiscoveryEnabled:        true,
			DiscoveryEnabledSource:  agentsettings.SourceLocal,
			DiscoveryPossible:       true,
			STUNServers:             []string{"stun.l.google.com:19302", "stun.cloudflare.com:3478"},
			STUNServersSource:       agentsettings.SourceDefault,
		},
		Applier:   settingsApplier{check: client.CheckProxy, ntpErr: ntpErr},
		Passwords: settingsPasswords{},
		Logger:    slog.New(slog.DiscardHandler),
	})
}

// settingsPull returns a pull whose agent_settings block has the revision
// rev and the members members, written as JSON object members without the
// braces.
func settingsPull(rev, members string) *api.NodeStateSnapshot {
	raw := `{"revision":"` + rev + `"`
	if members != "" {
		raw += "," + members
	}
	return &api.NodeStateSnapshot{AgentSettings: json.RawMessage(raw + "}")}
}

// settingsApplier is an agentsettings.Applier that puts nothing in force.
// Its CheckProxy is a real client's, so a refused proxy reports the
// client's own detail, and its SetNTPServers returns ntpErr.
type settingsApplier struct {
	check  func(api.ProxyOverride) error
	ntpErr error
}

func (settingsApplier) SetLogLevel(string)                     {}
func (settingsApplier) SetHeartbeatInterval(time.Duration)     {}
func (settingsApplier) SetReconcileInterval(time.Duration)     {}
func (a settingsApplier) CheckProxy(p api.ProxyOverride) error { return a.check(p) }
func (settingsApplier) SetProxy(*api.ProxyOverride) error      { return nil }
func (settingsApplier) SetUplinkChoice([]string)               {}
func (settingsApplier) SetDiscovery(bool)                      {}
func (settingsApplier) SetSTUNServers([]string)                {}
func (a settingsApplier) SetNTPServers([]string) error         { return a.ntpErr }

// settingsPasswords is an agentsettings.PasswordFetcher that serves the
// password of testProxyPasswordID sealed under testSettingsNSK for the
// mock's node, as the control plane seals it, and answers 404
// proxy_password_not_found for every other id.
type settingsPasswords struct{}

func (settingsPasswords) FetchProxyPassword(_ context.Context, nodeID, passwordID string) ([]byte, error) {
	if passwordID != testProxyPasswordID {
		return nil, &api.APIError{StatusCode: http.StatusNotFound, Code: "proxy_password_not_found"}
	}
	block, err := aes.NewCipher(testSettingsNSK)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	aad := []byte("plexsphere/tenancy/agent-proxy-password/v1|" + nodeID + "|" + passwordID)
	return gcm.Seal(nonce, nonce, []byte(testProxyPassword), aad), nil
}

// statusRecorder passes the status code its handler writes to record
// before any byte of the response goes out.
type statusRecorder struct {
	http.ResponseWriter
	record  func(code int)
	written bool
}

func (w *statusRecorder) WriteHeader(code int) {
	if !w.written {
		w.written = true
		w.record(code)
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusRecorder) Write(p []byte) (int, error) {
	if !w.written {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func TestAgentSettings_WrongMethod_Returns405(t *testing.T) {
	passwordPath := proxyPasswordPath(testMockNodeID, testProxyPasswordID)
	for _, tt := range []struct{ method, path string }{
		{http.MethodGet, agentSettingsStatusPath},
		{http.MethodPost, agentSettingsStatusPath},
		{http.MethodDelete, agentSettingsStatusPath},
		{http.MethodPost, passwordPath},
		{http.MethodPut, passwordPath},
		{http.MethodGet, "/test/configure-proxy-passwords"},
	} {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := doRequest(t, tt.method, ts.URL+tt.path, "")
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
			}
		})
	}
}

// Both node routes sit behind the bearer-envelope gate.
func TestAgentSettings_RequiresBearer(t *testing.T) {
	srv := mockapi.New()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	configureProxyPasswords(t, ts.URL, `{"passwords":[{"password_id":"`+testProxyPasswordID+`","password":"`+testProxyPassword+`"}]}`)

	for _, tt := range []struct{ method, path, body string }{
		{http.MethodPut, agentSettingsStatusPath, agentSettingsStartReport},
		{http.MethodGet, proxyPasswordPath(testMockNodeID, testProxyPasswordID), ""},
	} {
		resp := doRequest(t, tt.method, ts.URL+tt.path, tt.body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s %s status = %d, want %d", tt.method, tt.path, resp.StatusCode, http.StatusUnauthorized)
		}
	}
	if a := srv.Assertions(); a.AgentSettingsStatusCount != 0 || a.ProxyPasswordCount != 0 {
		t.Errorf("counters = %d, %d without the bearer envelope, want 0", a.AgentSettingsStatusCount, a.ProxyPasswordCount)
	}
}

// proxyPasswordPath is the proxy password fetch path.
func proxyPasswordPath(nodeID, passwordID string) string {
	return "/v1/nodes/" + nodeID + "/proxy-passwords/" + passwordID
}

// configureProxyPasswords posts body to POST /test/configure-proxy-passwords
// and requires a 204.
func configureProxyPasswords(t *testing.T, baseURL, body string) {
	t.Helper()
	resp := doRequest(t, http.MethodPost, baseURL+"/test/configure-proxy-passwords", body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		msg, _ := io.ReadAll(resp.Body)
		t.Fatalf("configure-proxy-passwords status = %d (%s), want %d", resp.StatusCode, msg, http.StatusNoContent)
	}
}

// openTestProxyPassword opens envelope under nsk with the contract's
// additional data for the mock node and passwordID.
func openTestProxyPassword(t *testing.T, nsk, envelope []byte, passwordID string) ([]byte, error) {
	t.Helper()
	block, err := aes.NewCipher(nsk)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte("plexsphere/tenancy/agent-proxy-password/v1|" + testMockNodeID + "|" + passwordID)
	return gcm.Open(nil, envelope[:12], envelope[12:], aad)
}

// The 200 carries the configured password sealed under the mock NSK with
// the contract's additional data, a fresh nonce first, as an octet-stream
// body with Cache-Control: no-store, and counts once.
func TestProxyPassword_ServesTheSealedPassword(t *testing.T) {
	srv, ts := newTestServer(t)
	configureProxyPasswords(t, ts.URL, `{"passwords":[{"password_id":"`+testProxyPasswordID+`","password":"`+testProxyPassword+`"}]}`)

	resp := doRequest(t, http.MethodGet, ts.URL+proxyPasswordPath(testMockNodeID, testProxyPasswordID), "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	for header, want := range map[string]string{
		"Content-Type":  "application/octet-stream",
		"Cache-Control": "no-store",
	} {
		if got := resp.Header.Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
	envelope, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if want := 12 + len(testProxyPassword) + 16; len(envelope) != want {
		t.Fatalf("body is %d bytes, want %d", len(envelope), want)
	}
	plaintext, err := openTestProxyPassword(t, srv.NSK(), envelope, testProxyPasswordID)
	if err != nil {
		t.Fatalf("the envelope does not open with the contract's additional data: %v", err)
	}
	if string(plaintext) != testProxyPassword {
		t.Error("the envelope does not carry the configured password")
	}
	again := doRequest(t, http.MethodGet, ts.URL+proxyPasswordPath(testMockNodeID, testProxyPasswordID), "")
	second, err := io.ReadAll(again.Body)
	again.Body.Close()
	if err != nil {
		t.Fatalf("read second body: %v", err)
	}
	if len(second) != len(envelope) || bytes.Equal(envelope[:12], second[:12]) {
		t.Error("the second fetch carries the first nonce or another size, want a fresh nonce per answer")
	}
	if a := getAssertions(t, ts.URL); a.ProxyPasswordCount != 2 {
		t.Errorf("proxy_password_count = %d, want 2", a.ProxyPasswordCount)
	}
}

// The real client takes the envelope of the shortest and the longest
// password the contract allows, and an uppercase id in the path is served
// under the lowercase id, as the control plane reads the path.
func TestProxyPassword_RealClientAndLowercaseID(t *testing.T) {
	const longID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2"
	long := strings.Repeat("p", 256)
	srv, ts := newTestServer(t)
	configureProxyPasswords(t, ts.URL, `{"passwords":[`+
		`{"password_id":"`+testProxyPasswordID+`","password":"x"},`+
		`{"password_id":"`+longID+`","password":"`+long+`"}]}`)
	cp := mockAgentClient(t, srv, ts.URL)
	for _, tt := range []struct{ name, pathID, aadID, want string }{
		{"a 1-byte password", testProxyPasswordID, testProxyPasswordID, "x"},
		{"a 256-byte password", longID, longID, long},
		{"an uppercase id", strings.ToUpper(testProxyPasswordID), testProxyPasswordID, "x"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			envelope, err := cp.FetchProxyPassword(context.Background(), testMockNodeID, tt.pathID)
			if err != nil {
				t.Fatalf("FetchProxyPassword: %v", err)
			}
			plaintext, err := openTestProxyPassword(t, srv.NSK(), envelope, tt.aadID)
			if err != nil {
				t.Fatalf("the envelope does not open under the lowercase id: %v", err)
			}
			if string(plaintext) != tt.want {
				t.Error("the envelope does not carry the configured password")
			}
		})
	}
}

func TestProxyPassword_Refusals(t *testing.T) {
	const unavailableID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2"
	tests := []struct {
		name, path string
		wantStatus int
		wantCode   string
	}{
		{"another node", proxyPasswordPath("0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff", testProxyPasswordID),
			http.StatusForbidden, "node_id_mismatch"},
		{"an unknown id", proxyPasswordPath(testMockNodeID, "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff"),
			http.StatusNotFound, "proxy_password_not_found"},
		{"an id that is not a UUID", proxyPasswordPath(testMockNodeID, "not-a-uuid"),
			http.StatusNotFound, "proxy_password_not_found"},
		{"an unavailable password", proxyPasswordPath(testMockNodeID, unavailableID),
			http.StatusServiceUnavailable, "proxy_password_unavailable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			configureProxyPasswords(t, ts.URL, `{"passwords":[`+
				`{"password_id":"`+testProxyPasswordID+`","password":"`+testProxyPassword+`"},`+
				`{"password_id":"`+unavailableID+`","unavailable":true}]}`)
			resp := doRequest(t, http.MethodGet, ts.URL+tt.path, "")
			defer resp.Body.Close()
			assertProblem(t, resp, tt.wantStatus, tt.wantCode)
			if a := getAssertions(t, ts.URL); a.ProxyPasswordCount != 0 {
				t.Errorf("proxy_password_count = %d after a refusal, want 0", a.ProxyPasswordCount)
			}
		})
	}
}

// POST /test/configure-proxy-passwords replaces the whole set, and refuses
// an entry plexd could not open without changing the set.
func TestConfigureProxyPasswords(t *testing.T) {
	entry := func(id, password string) string {
		return fmt.Sprintf(`{"password_id":%q,"password":%q}`, id, password)
	}
	good := entry(testProxyPasswordID, testProxyPassword)
	for _, tt := range []struct{ name, body string }{
		{"an unknown field", `{"passwords":[],"extra":1}`},
		{"an unknown entry field", `{"passwords":[{"password_id":"` + testProxyPasswordID + `","password":"x","user":"e2e"}]}`},
		{"an uppercase id", `{"passwords":[` + entry(strings.ToUpper(testProxyPasswordID), testProxyPassword) + `]}`},
		{"an id that is not a UUID", `{"passwords":[` + entry("password-1", testProxyPassword) + `]}`},
		{"an id twice", `{"passwords":[` + good + `,` + good + `]}`},
		{"an empty password", `{"passwords":[` + entry(testProxyPasswordID, "") + `]}`},
		{"a 257-byte password", `{"passwords":[` + entry(testProxyPasswordID, strings.Repeat("p", 257)) + `]}`},
		{"a body that is not JSON", `{"passwords":`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			configureProxyPasswords(t, ts.URL, `{"passwords":[`+good+`]}`)
			resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-proxy-passwords", tt.body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
			}
			fetch := doRequest(t, http.MethodGet, ts.URL+proxyPasswordPath(testMockNodeID, testProxyPasswordID), "")
			fetch.Body.Close()
			if fetch.StatusCode != http.StatusOK {
				t.Errorf("fetch after a refused configure = %d, want %d (the set unchanged)", fetch.StatusCode, http.StatusOK)
			}
		})
	}

	t.Run("an unavailable entry needs no password", func(t *testing.T) {
		_, ts := newTestServer(t)
		configureProxyPasswords(t, ts.URL, `{"passwords":[{"password_id":"`+testProxyPasswordID+`","unavailable":true}]}`)
		resp := doRequest(t, http.MethodGet, ts.URL+proxyPasswordPath(testMockNodeID, testProxyPasswordID), "")
		defer resp.Body.Close()
		assertProblem(t, resp, http.StatusServiceUnavailable, "proxy_password_unavailable")
	})

	t.Run("a second call replaces the set", func(t *testing.T) {
		const otherID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2"
		_, ts := newTestServer(t)
		configureProxyPasswords(t, ts.URL, `{"passwords":[`+good+`]}`)
		configureProxyPasswords(t, ts.URL, `{"passwords":[`+entry(otherID, "other-secret")+`]}`)
		gone := doRequest(t, http.MethodGet, ts.URL+proxyPasswordPath(testMockNodeID, testProxyPasswordID), "")
		defer gone.Body.Close()
		assertProblem(t, gone, http.StatusNotFound, "proxy_password_not_found")
		served := doRequest(t, http.MethodGet, ts.URL+proxyPasswordPath(testMockNodeID, otherID), "")
		served.Body.Close()
		if served.StatusCode != http.StatusOK {
			t.Errorf("fetch of the new id = %d, want %d", served.StatusCode, http.StatusOK)
		}
	})

	t.Run("an empty list serves none", func(t *testing.T) {
		_, ts := newTestServer(t)
		configureProxyPasswords(t, ts.URL, `{"passwords":[`+good+`]}`)
		configureProxyPasswords(t, ts.URL, `{"passwords":[]}`)
		resp := doRequest(t, http.MethodGet, ts.URL+proxyPasswordPath(testMockNodeID, testProxyPasswordID), "")
		defer resp.Body.Close()
		assertProblem(t, resp, http.StatusNotFound, "proxy_password_not_found")
	})

	t.Run("the body is captured", func(t *testing.T) {
		_, ts := newTestServer(t)
		body := `{"passwords":[` + good + `]}`
		configureProxyPasswords(t, ts.URL, body)
		if got := string(getCapturedBody(t, ts.URL, "configure_proxy_passwords")); got != body {
			t.Errorf("captured body = %s, want %s", got, body)
		}
	})
}

// ---------------------------------------------------------------------------
// Desktop sessions (issue #289)
// ---------------------------------------------------------------------------

const (
	desktopStatusPath = "/v1/nodes/" + testMockNodeID + "/desktop-status"
	// desktopStatusContractExample is the report the agent contract shows.
	desktopStatusContractExample = `{"state":"enabled","modes":["current_screen"]}`
)

func TestDesktopStatus_Accepts(t *testing.T) {
	for _, body := range []string{
		desktopStatusContractExample,
		`{"state":"enabled","modes":["new_desktop"]}`,
		`{"state":"enabled","modes":["new_desktop","current_screen"]}`,
		`{"state":"opted_out"}`,
		`{"state":"opted_out","modes":[]}`,
		`{"state":"opted_out","modes":null}`,
	} {
		t.Run(body, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := doRequest(t, http.MethodPut, ts.URL+desktopStatusPath, body)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
			}
			if got := resp.Header.Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
			var receipt api.DesktopStatusResponse
			if err := json.NewDecoder(resp.Body).Decode(&receipt); err != nil {
				t.Fatalf("decode receipt: %v", err)
			}
			if age := time.Since(receipt.AcceptedAt); receipt.AcceptedAt.IsZero() || age < 0 || age > time.Minute {
				t.Errorf("accepted_at = %v, want now", receipt.AcceptedAt)
			}
			if a := getAssertions(t, ts.URL); a.DesktopStatusCount != 1 {
				t.Errorf("desktop_status_count = %d, want 1", a.DesktopStatusCount)
			}
			if got := string(getCapturedBody(t, ts.URL, "desktop-status")); got != body {
				t.Errorf("captured body = %s, want %s", got, body)
			}
		})
	}
}

func TestDesktopStatus_Refusals(t *testing.T) {
	const (
		malformed = "malformed_desktop_status_request"
		invalid   = "invalid_desktop_status"
	)
	tests := []struct {
		name, path, body string
		wantStatus       int
		wantCode         string
	}{
		{"an empty body", desktopStatusPath, ``, http.StatusBadRequest, malformed},
		{"not json", desktopStatusPath, `enabled`, http.StatusBadRequest, malformed},
		{"a null body", desktopStatusPath, `null`, http.StatusBadRequest, malformed},
		{"an array", desktopStatusPath, `[]`, http.StatusBadRequest, malformed},
		{"an unknown member", desktopStatusPath, `{"state":"opted_out","reason":"x"}`, http.StatusBadRequest, malformed},
		{"a state of another type", desktopStatusPath, `{"state":true}`, http.StatusBadRequest, malformed},
		{"modes of another type", desktopStatusPath, `{"state":"enabled","modes":"current_screen"}`, http.StatusBadRequest, malformed},
		{"a mode of another type", desktopStatusPath, `{"state":"enabled","modes":[1]}`, http.StatusBadRequest, malformed},
		{"data after the report", desktopStatusPath, `{"state":"opted_out"} {}`, http.StatusBadRequest, malformed},
		{"no state", desktopStatusPath, `{"modes":["current_screen"]}`, http.StatusBadRequest, invalid},
		{"a null state", desktopStatusPath, `{"state":null}`, http.StatusBadRequest, invalid},
		{"an unknown state", desktopStatusPath, `{"state":"disabled"}`, http.StatusBadRequest, invalid},
		{"enabled without modes", desktopStatusPath, `{"state":"enabled"}`, http.StatusBadRequest, invalid},
		{"enabled with no mode", desktopStatusPath, `{"state":"enabled","modes":[]}`, http.StatusBadRequest, invalid},
		{"an unknown mode", desktopStatusPath, `{"state":"enabled","modes":["current_screen","second_screen"]}`, http.StatusBadRequest, invalid},
		{"a repeated mode", desktopStatusPath, `{"state":"enabled","modes":["current_screen","current_screen"]}`, http.StatusBadRequest, invalid},
		{"opted_out with a mode", desktopStatusPath, `{"state":"opted_out","modes":["current_screen"]}`, http.StatusBadRequest, invalid},
		{"4097 bytes", desktopStatusPath, `{"state":"opted_out"}` + strings.Repeat(" ", 4097-len(`{"state":"opted_out"}`)),
			http.StatusRequestEntityTooLarge, "desktop_status_body_too_large"},
		{"another node's path", "/v1/nodes/0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff/desktop-status", desktopStatusContractExample,
			http.StatusForbidden, "node_id_mismatch"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := doRequest(t, http.MethodPut, ts.URL+tt.path, tt.body)
			defer resp.Body.Close()
			assertProblem(t, resp, tt.wantStatus, tt.wantCode)
			if got := resp.Header.Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
			if a := getAssertions(t, ts.URL); a.DesktopStatusCount != 0 {
				t.Errorf("desktop_status_count = %d after a refusal, want 0", a.DesktopStatusCount)
			}
		})
	}
}

// A refusal names the member at fault and never repeats a value of the report.
func TestDesktopStatus_DetailNamesTheMember(t *testing.T) {
	for _, tt := range []struct{ name, body, want string }{
		{"state", `{"state":"secret-value"}`, "state "},
		{"modes of an enabled report", `{"state":"enabled","modes":["secret-value"]}`, "modes "},
		{"modes of an opted-out report", `{"state":"opted_out","modes":["secret-value"]}`, "modes "},
		{"a malformed report", `{"state":"enabled","modes":["current_screen"],"secret-value":1}`, "request body "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := doRequest(t, http.MethodPut, ts.URL+desktopStatusPath, tt.body)
			defer resp.Body.Close()
			var problem struct {
				Detail string `json:"detail"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			if !strings.HasPrefix(problem.Detail, tt.want) || strings.Contains(problem.Detail, "secret-value") {
				t.Errorf("detail = %q, want it to start with %q and to leave the value out", problem.Detail, tt.want)
			}
		})
	}
}

// The 4 KiB cap is inclusive.
func TestDesktopStatus_BodyAtTheCap(t *testing.T) {
	_, ts := newTestServer(t)
	body := `{"state":"opted_out"}` + strings.Repeat(" ", 4096-len(`{"state":"opted_out"}`))
	resp := doRequest(t, http.MethodPut, ts.URL+desktopStatusPath, body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
}

// The mock takes the two reports plexd sends as its own client writes them, and
// an opted-out report leaves modes out.
func TestDesktopStatus_ServesTheAgentsClient(t *testing.T) {
	srv := mockapi.New()
	gated := httptest.NewServer(srv.Handler())
	t.Cleanup(gated.Close)
	cp, err := api.NewControlPlane(api.Config{BaseURL: gated.URL}, "e2e", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("NewControlPlane: %v", err)
	}
	cp.SetAuthToken(srv.BearerEnvelope())

	for _, tt := range []struct {
		report api.DesktopStatusRequest
		want   string
	}{
		{api.DesktopStatusRequest{State: api.DesktopStateEnabled, Modes: []string{api.DesktopModeCurrentScreen}}, desktopStatusContractExample},
		{api.DesktopStatusRequest{State: api.DesktopStateOptedOut}, `{"state":"opted_out"}`},
	} {
		receipt, err := cp.ReportDesktopStatus(t.Context(), testMockNodeID, tt.report)
		if err != nil {
			t.Fatalf("ReportDesktopStatus(%+v): %v", tt.report, err)
		}
		if receipt.AcceptedAt.IsZero() {
			t.Errorf("ReportDesktopStatus(%+v): accepted_at is zero", tt.report)
		}
		if got := string(bytes.TrimSpace(getCapturedBody(t, gated.URL, "desktop-status"))); got != tt.want {
			t.Errorf("captured body = %s, want %s", got, tt.want)
		}
	}
	if a := srv.Assertions(); a.DesktopStatusCount != 2 || a.UnauthorizedCount != 0 {
		t.Errorf("desktop_status_count = %d, unauthorized_count = %d, want 2 and 0", a.DesktopStatusCount, a.UnauthorizedCount)
	}
}

func TestDesktopStatus_RequiresBearer(t *testing.T) {
	srv := mockapi.New()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	resp := doRequest(t, http.MethodPut, ts.URL+desktopStatusPath, desktopStatusContractExample)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
	}
	if a := srv.Assertions(); a.DesktopStatusCount != 0 {
		t.Errorf("desktop_status_count = %d without the bearer envelope, want 0", a.DesktopStatusCount)
	}
}

func TestDesktopRoutes_WrongMethod_Returns405(t *testing.T) {
	_, ts := newTestServer(t)
	for _, tt := range []struct{ method, path string }{
		{http.MethodGet, desktopStatusPath},
		{http.MethodPost, desktopStatusPath},
		{http.MethodDelete, desktopStatusPath},
		{http.MethodPost, "/test/session-rows/sess-desktop"},
		{http.MethodGet, "/test/configure-session-activity"},
		{http.MethodGet, desktopRelayStatusPath},
		{http.MethodPost, desktopRelayStatusPath},
		{http.MethodDelete, desktopRelayStatusPath},
		{http.MethodPost, "/v1/nodes/" + testMockNodeID + "/sessions/sess-desktop/desktop-relays"},
		{http.MethodPut, "/v1/nodes/" + testMockNodeID + "/sessions/sess-desktop/desktop-relays"},
		{http.MethodDelete, "/v1/nodes/" + testMockNodeID + "/sessions/sess-desktop/desktop-relays"},
		{http.MethodGet, "/test/configure-desktop-relays"},
		{http.MethodPut, "/test/configure-desktop-relays"},
		{http.MethodGet, "/test/desktop-relay-credential"},
		{http.MethodPut, "/test/desktop-relay-credential"},
	} {
		resp := doRequest(t, tt.method, ts.URL+tt.path, "")
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s %s status = %d, want %d", tt.method, tt.path, resp.StatusCode, http.StatusMethodNotAllowed)
		}
	}
}

// The pull carries a desktop entry as the contract writes it: user only for
// new_desktop, and approval_required, direct_path_disabled and superuser_denied
// only when they are true.
func TestState_ServesDesktopTargets(t *testing.T) {
	for _, target := range []string{
		`{"desktop":{"mode":"current_screen"}}`,
		`{"desktop":{"mode":"current_screen","approval_required":true}}`,
		`{"desktop":{"mode":"new_desktop","user":"alice","approval_required":true}}`,
		`{"desktop":{"mode":"new_desktop","user":"alice","approval_required":true,"direct_path_disabled":true}}`,
		// The contract's example of a desktop entry.
		`{"desktop":{"mode":"new_desktop","user":"alice","direct_path_disabled":true,"superuser_denied":true}}`,
	} {
		t.Run(target, func(t *testing.T) {
			_, ts := newTestServer(t)
			body := fmt.Sprintf(`{"sessions":[{"session_id":"sess-desktop","jti":"sess-desktop","kind":"desktop","target":%s,"expires_at":%q,"idle_timeout_seconds":900}]}`,
				target, time.Now().UTC().Add(time.Hour).Format(time.RFC3339))
			resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-state", body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("configure-state status = %d, want %d", resp.StatusCode, http.StatusNoContent)
			}
			var sessions []struct {
				Kind   string          `json:"kind"`
				Target json.RawMessage `json:"target"`
			}
			if err := json.Unmarshal(stateEnvelope(t, ts.URL)["sessions"], &sessions); err != nil {
				t.Fatalf("decode the sessions block: %v", err)
			}
			if len(sessions) != 1 || sessions[0].Kind != "desktop" || string(sessions[0].Target) != target {
				t.Errorf("served sessions = %+v, want one desktop entry with the target %s", sessions, target)
			}
		})
	}
}

// The pull carries the bridge.desktop_relay block a suite posts to
// /test/configure-state as the contract writes it: the contract's example with
// its acme account, a host alone without the acme member, and null for no
// relay over TLS.
func TestState_ServesDesktopRelayBlock(t *testing.T) {
	for _, block := range []string{
		`{"host":"relay.example.com","acme":{"directory_url":"https://acme-v02.api.letsencrypt.org/directory","contact_email":"ops@example.com"}}`,
		`{"host":"relay.example.com"}`,
		`null`,
	} {
		t.Run(block, func(t *testing.T) {
			_, ts := newTestServer(t)
			envelope := stateEnvelope(t, ts.URL)
			envelope["bridge"] = json.RawMessage(`{"desktop_relay":` + block + `}`)
			configureStateEnvelope(t, ts.URL, envelope)

			var bridge map[string]json.RawMessage
			if err := json.Unmarshal(stateEnvelope(t, ts.URL)["bridge"], &bridge); err != nil {
				t.Fatalf("decode the bridge block: %v", err)
			}
			if got, ok := bridge["desktop_relay"]; !ok || string(got) != block {
				t.Errorf("served bridge.desktop_relay = %s (present %t), want %s", got, ok, block)
			}
		})
	}
}

// TestSessionActivity_DesktopRows covers every row of the contract's table, with
// each of the reasons a row may name, both paths of a stream and the details of
// a no_path decline.
func TestSessionActivity_DesktopRows(t *testing.T) {
	bodies := []string{
		`{"desktop":{"phase":"session_started"}}`,
		`{"desktop":{"phase":"stream_started","path":"direct"}}`,
		`{"desktop":{"phase":"stream_started","path":"direct","relay_node_id":null}}`,
		// The contract's relay row, through either fixture peer.
		`{"desktop":{"phase":"stream_started","path":"relay","relay_node_id":"` + testFixturePeerB1 + `"}}`,
		`{"desktop":{"phase":"stream_started","path":"relay","relay_node_id":"` + testFixturePeerB2 + `"}}`,
		`{"desktop":{"phase":"stream_ended"}}`,
		`{"desktop":{"phase":"stream_ended","path":null}}`,
		`{"desktop":{"phase":"stream_ended","relay_node_id":null}}`,
		`{"desktop":{"phase":"session_ended"}}`,
		// 256 characters of two bytes each: the bound counts characters.
		`{"desktop":{"phase":"session_declined","decline_reason":"screen_unavailable","decline_detail":"` + strings.Repeat("\u00e4", 256) + `"}}`,
		`{"desktop":{"phase":"session_declined","decline_reason":"turned_off","decline_detail":""}}`,
	}
	for _, reason := range []string{
		"turned_off", "token_refused", "protocol_unsupported", "approval_refused", "approval_timed_out",
		"screen_capture_not_granted", "input_control_not_granted", "screen_unavailable", "user_unknown", "new_desktop_unavailable",
		"no_path",
	} {
		bodies = append(bodies, `{"desktop":{"phase":"session_declined","decline_reason":"`+reason+`"}}`)
	}
	for _, detail := range []string{api.DesktopNoPathNoBridgeRelays, api.DesktopNoPathOfferUnavailable, api.DesktopNoPathNoCandidatePair} {
		bodies = append(bodies, `{"desktop":{"phase":"session_declined","decline_reason":"no_path","decline_detail":"`+detail+`"}}`)
	}
	for _, reason := range []string{"ttl_expired", "idle_timeout", "plexd_close", "operator_revoke"} {
		bodies = append(bodies, `{"desktop":{"phase":"session_ended","terminated_by":"`+reason+`"}}`)
	}

	_, ts := newTestServer(t)
	configureSessions(t, ts.URL, sessionOfKind("sess-desktop", api.SessionKindDesktop))
	for _, body := range bodies {
		if status, code := postActivity(t, ts.URL, "sess-desktop", body); status != http.StatusNoContent {
			t.Errorf("row %s = %d %q, want 204", body, status, code)
		}
	}
	assertActivityCounters(t, ts.URL, int64(len(bodies)), 0)
	assertSessionActiveCount(t, ts.URL, 0)
}

// A desktop session_active row is a touch like the one of a tcp tunnel.
func TestSessionActivity_DesktopSessionActiveTouchesOnly(t *testing.T) {
	_, ts := newTestServer(t)
	configureSessions(t, ts.URL, sessionOfKind("sess-desktop", api.SessionKindDesktop))

	for i := 1; i <= 2; i++ {
		if status, code := postActivity(t, ts.URL, "sess-desktop", `{"desktop":{"phase":"session_active"}}`); status != http.StatusNoContent {
			t.Fatalf("session_active row #%d = %d %q, want 204", i, status, code)
		}
	}
	assertSessionActiveCount(t, ts.URL, 2)
	assertActivityCounters(t, ts.URL, 0, 0)
}

// On a live session a desktop row belongs to a desktop session and to no other.
func TestSessionActivity_DesktopKindMismatch(t *testing.T) {
	const desktopRow, desktopActive = `{"desktop":{"phase":"session_started"}}`, `{"desktop":{"phase":"session_active"}}`
	for _, tt := range []struct{ name, kind, body string }{
		{"desktop row on an ssh session", api.SessionKindSSH, desktopRow},
		{"desktop row on a k8s session", api.SessionKindK8s, desktopRow},
		{"desktop row on a tcp session", api.SessionKindTCP, desktopRow},
		{"desktop session_active on a tcp session", api.SessionKindTCP, desktopActive},
		{"ssh row on a desktop session", api.SessionKindDesktop, `{"ssh":{"phase":"session_started"}}`},
		{"k8s row on a desktop session", api.SessionKindDesktop, `{"k8s":{"verb":"get"}}`},
		{"tcp row on a desktop session", api.SessionKindDesktop, `{"tcp":{"phase":"session_started"}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			configureSessions(t, ts.URL, sessionOfKind("sess-kind", tt.kind))
			status, code := postActivity(t, ts.URL, "sess-kind", tt.body)
			if status != http.StatusBadRequest || code != "malformed_session_activity" {
				t.Errorf("status = %d %q, want 400 %q", status, code, "malformed_session_activity")
			}
			assertActivityCounters(t, ts.URL, 0, 0)
			assertSessionActiveCount(t, ts.URL, 0)
		})
	}
}

// Only the started and the ended row of a desktop session are lifecycle rows.
// Were one of the others recorded as one, it would hide the session_ended row
// before it, and the revoked session would record a second end.
func TestSessionActivity_DesktopStreamRowsAreNoLifecycleRows(t *testing.T) {
	const ended = `{"desktop":{"phase":"session_ended","terminated_by":"plexd_close"}}`
	for _, between := range []string{
		`{"desktop":{"phase":"session_active"}}`,
		`{"desktop":{"phase":"stream_started","path":"direct"}}`,
		`{"desktop":{"phase":"stream_ended"}}`,
		`{"desktop":{"phase":"session_declined","decline_reason":"turned_off"}}`,
	} {
		t.Run(between, func(t *testing.T) {
			_, ts := newTestServer(t)
			configureSessions(t, ts.URL, sessionOfKind("sess-desktop", api.SessionKindDesktop))
			for _, body := range []string{`{"desktop":{"phase":"session_started"}}`, ended, between} {
				if status, code := postActivity(t, ts.URL, "sess-desktop", body); status != http.StatusNoContent {
					t.Fatalf("live row %s = %d %q, want 204", body, status, code)
				}
			}
			configureSessions(t, ts.URL)

			status, code := postActivity(t, ts.URL, "sess-desktop", ended)
			if status != http.StatusConflict || code != "session_already_revoked" {
				t.Errorf("ending row after the revocation = %d %q, want 409 %q", status, code, "session_already_revoked")
			}
		})
	}
}

// postedRow is one row GET /test/session-rows/{sid} answers.
type postedRow struct {
	Status int             `json:"status"`
	Code   string          `json:"code"`
	Body   json.RawMessage `json:"body"`
}

// sessionRows reads the rows the mock holds for a session.
func sessionRows(t *testing.T, baseURL, sid string) []postedRow {
	t.Helper()
	resp := doRequest(t, http.MethodGet, baseURL+"/test/session-rows/"+sid, "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("session-rows status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	var rows []postedRow
	if err := json.NewDecoder(resp.Body).Decode(&rows); err != nil {
		t.Fatalf("decode session-rows: %v", err)
	}
	if rows == nil {
		t.Fatal("session-rows answered null, want an array")
	}
	return rows
}

// assertSessionRows compares a session's rows with want, each written as the
// status, the problem code when there is one, and the body.
func assertSessionRows(t *testing.T, baseURL, sid string, want ...string) {
	t.Helper()
	got := []string{}
	for _, row := range sessionRows(t, baseURL, sid) {
		got = append(got, strings.Join(strings.Fields(fmt.Sprintf("%d %s %s", row.Status, row.Code, row.Body)), " "))
	}
	if !slices.Equal(got, want) {
		t.Errorf("rows of %s =\n%s\nwant\n%s", sid, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestSessionRows_KeepsTheOrderOfATakeover covers what the history is for: a
// takeover shows as two stream_started rows with no stream_ended between them.
// A row of another session does not show.
func TestSessionRows_KeepsTheOrderOfATakeover(t *testing.T) {
	_, ts := newTestServer(t)
	configureSessions(t, ts.URL, sessionOfKind("sess-desktop", api.SessionKindDesktop), stateSession("sess-tcp", 22))
	assertSessionRows(t, ts.URL, "sess-desktop")

	const streamStarted = `{"desktop":{"phase":"stream_started","path":"direct"}}`
	rows := []string{
		`{"desktop":{"phase":"session_started"}}`,
		streamStarted,
		`{"desktop":{"phase":"session_active"}}`,
		streamStarted,
		`{"desktop":{"phase":"stream_ended"}}`,
	}
	var want []string
	for _, body := range rows {
		if status, code := postActivity(t, ts.URL, "sess-desktop", body); status != http.StatusNoContent {
			t.Fatalf("row %s = %d %q, want 204", body, status, code)
		}
		if status, code := postActivity(t, ts.URL, "sess-tcp", `{"tcp":{"phase":"session_active"}}`); status != http.StatusNoContent {
			t.Fatalf("tcp row = %d %q, want 204", status, code)
		}
		want = append(want, "204 "+body)
	}
	assertSessionRows(t, ts.URL, "sess-desktop", want...)
}

// TestSessionRows_HoldsRefusedRows covers a row the mock refused, with the code
// it answered, and a body that is no JSON, which shows as a string. A row for
// another node's path is nobody's row.
func TestSessionRows_HoldsRefusedRows(t *testing.T) {
	_, ts := newTestServer(t)
	configureSessions(t, ts.URL, sessionOfKind("sess-desktop", api.SessionKindDesktop))
	postActivity(t, ts.URL, "sess-desktop", `{"desktop":{"phase":"stream_started"}}`)
	postActivity(t, ts.URL, "sess-desktop", `not json`)
	resp := doRequest(t, http.MethodPost, ts.URL+"/v1/nodes/foreign-node/sessions/sess-desktop", `{"desktop":{"phase":"session_started"}}`)
	resp.Body.Close()
	configureSessions(t, ts.URL)
	postActivity(t, ts.URL, "sess-desktop", `{"desktop":{"phase":"stream_ended"}}`)
	postActivity(t, ts.URL, "sess-desktop", `{"desktop":{"phase":"session_ended","terminated_by":"operator_revoke"}}`)
	postActivity(t, ts.URL, "sess-never", `{"desktop":{"phase":"session_started"}}`)

	assertSessionRows(t, ts.URL, "sess-desktop",
		`400 malformed_session_activity {"desktop":{"phase":"stream_started"}}`,
		`400 malformed_session_activity "not json"`,
		`409 session_already_revoked {"desktop":{"phase":"stream_ended"}}`,
		`204 {"desktop":{"phase":"session_ended","terminated_by":"operator_revoke"}}`,
	)
	assertSessionRows(t, ts.URL, "sess-never", `404 session_not_found {"desktop":{"phase":"session_started"}}`)
}

// The history keeps 1024 rows over all sessions and drops the oldest first.
func TestSessionRows_IsBounded(t *testing.T) {
	_, ts := newTestServer(t)
	const maxRows = 1024
	postActivity(t, ts.URL, "sess-first", `{"tcp":{"phase":"session_started"}}`)
	for i := range maxRows {
		postActivity(t, ts.URL, "sess-rest", fmt.Sprintf(`{"n":%d}`, i))
	}
	if rows := sessionRows(t, ts.URL, "sess-first"); len(rows) != 0 {
		t.Errorf("the oldest row is still there: %+v", rows)
	}
	rows := sessionRows(t, ts.URL, "sess-rest")
	if len(rows) != maxRows {
		t.Fatalf("rows = %d, want %d", len(rows), maxRows)
	}
	if first, last := string(rows[0].Body), string(rows[maxRows-1].Body); first != `{"n":0}` || last != `{"n":1023}` {
		t.Errorf("first and last row = %s and %s, want {\"n\":0} and {\"n\":1023}", first, last)
	}
}

// configureSessionActivity posts body to POST /test/configure-session-activity
// and returns the status.
func configureSessionActivity(t *testing.T, baseURL, body string) int {
	t.Helper()
	resp := doRequest(t, http.MethodPost, baseURL+"/test/configure-session-activity", body)
	defer resp.Body.Close()
	return resp.StatusCode
}

// TestConfigureSessionActivity_AnswersOnePhase covers the configured answer: it
// reaches the desktop rows of its phase alone, records nothing of them, spares
// a malformed row its 400, and ends with {}.
func TestConfigureSessionActivity_AnswersOnePhase(t *testing.T) {
	_, ts := newTestServer(t)
	configureSessions(t, ts.URL, sessionOfKind("sess-desktop", api.SessionKindDesktop), stateSession("sess-tcp", 22))
	const (
		started       = `{"desktop":{"phase":"session_started"}}`
		streamStarted = `{"desktop":{"phase":"stream_started","path":"direct"}}`
		streamEnded   = `{"desktop":{"phase":"stream_ended"}}`
	)

	post := func(sid, body string, wantStatus int, wantCode string) {
		t.Helper()
		if status, code := postActivity(t, ts.URL, sid, body); status != wantStatus || code != wantCode {
			t.Errorf("row %s = %d %q, want %d %q", body, status, code, wantStatus, wantCode)
		}
	}
	configure := func(body string) {
		t.Helper()
		if status := configureSessionActivity(t, ts.URL, body); status != http.StatusNoContent {
			t.Fatalf("configure-session-activity %s = %d, want %d", body, status, http.StatusNoContent)
		}
	}

	configure(`{"phase":"stream_started","status":500,"code":"internal"}`)
	post("sess-desktop", started, http.StatusNoContent, "")
	post("sess-desktop", streamStarted, http.StatusInternalServerError, "internal")
	post("sess-desktop", streamStarted, http.StatusInternalServerError, "internal")
	post("sess-desktop", `{"desktop":{"phase":"stream_started"}}`, http.StatusBadRequest, "malformed_session_activity")
	post("sess-desktop", streamEnded, http.StatusNoContent, "")
	// started and stream_ended, and neither the 500s nor the 400.
	assertActivityCounters(t, ts.URL, 2, 0)

	configure(`{"phase":"session_started","status":409,"code":"session_already_revoked"}`)
	post("sess-desktop", streamStarted, http.StatusNoContent, "")
	post("sess-desktop", started, http.StatusConflict, "session_already_revoked")
	// A tcp row of the same phase name is judged as usual.
	post("sess-tcp", `{"tcp":{"phase":"session_started"}}`, http.StatusNoContent, "")

	configure(`{}`)
	post("sess-desktop", started, http.StatusNoContent, "")
	assertActivityCounters(t, ts.URL, 5, 0)

	assertSessionRows(t, ts.URL, "sess-desktop",
		"204 "+started,
		"500 internal "+streamStarted,
		"500 internal "+streamStarted,
		`400 malformed_session_activity {"desktop":{"phase":"stream_started"}}`,
		"204 "+streamEnded,
		"204 "+streamStarted,
		"409 session_already_revoked "+started,
		"204 "+started,
	)
}

func TestConfigureSessionActivity_Refusals(t *testing.T) {
	_, ts := newTestServer(t)
	configureSessions(t, ts.URL, sessionOfKind("sess-desktop", api.SessionKindDesktop))
	if status := configureSessionActivity(t, ts.URL, `{"phase":"stream_ended","status":503}`); status != http.StatusNoContent {
		t.Fatalf("configure-session-activity = %d, want %d", status, http.StatusNoContent)
	}
	for _, body := range []string{
		``,
		`not json`,
		`{"phase":"stream_ended","status":500,"surprise":true}`,
		`{"phase":"paused","status":500}`,
		`{"status":500}`,
		`{"code":"internal"}`,
		`{"phase":"stream_ended"}`,
		`{"phase":"stream_ended","status":204}`,
		`{"phase":"stream_ended","status":600}`,
	} {
		if status := configureSessionActivity(t, ts.URL, body); status != http.StatusBadRequest {
			t.Errorf("configure-session-activity %s = %d, want %d", body, status, http.StatusBadRequest)
		}
	}
	// None of them changed the configured answer.
	resp := doRequest(t, http.MethodPost, sessionURL(ts.URL, "sess-desktop"), `{"desktop":{"phase":"stream_ended"}}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("stream_ended row = %d after the refusals, want the configured %d", resp.StatusCode, http.StatusServiceUnavailable)
	}
}

// mintDesktopToken mints a token through POST /test/session-token.
func mintDesktopToken(t *testing.T, baseURL, body string) string {
	t.Helper()
	resp := mintMockSessionToken(t, baseURL, body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("session-token status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	var answer struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return answer.Token
}

// TestSessionToken_Desktop reads the claims of a desktop token, whose target
// carries user, approval_required, direct_path_disabled and superuser_denied
// only where the contract has them, and shows that the mock's key signed it and
// that it opens no ssh session: plexd's ssh check verifies the signature before
// it refuses the kind.
func TestSessionToken_Desktop(t *testing.T) {
	for _, tt := range []struct {
		name, body, wantTarget string
		want                   tunnel.DesktopTokenClaims
	}{
		{"current_screen", `{"session_id":"sess-token","kind":"desktop","mode":"current_screen","ttl_seconds":600}`,
			`{"kind":"desktop","mode":"current_screen"}`, tunnel.DesktopTokenClaims{Mode: "current_screen"}},
		{"approval_required false", `{"session_id":"sess-token","kind":"desktop","mode":"current_screen","approval_required":false,"ttl_seconds":600}`,
			`{"kind":"desktop","mode":"current_screen"}`, tunnel.DesktopTokenClaims{Mode: "current_screen"}},
		{"approval_required", `{"session_id":"sess-token","kind":"desktop","mode":"current_screen","approval_required":true,"ttl_seconds":600}`,
			`{"approval_required":true,"kind":"desktop","mode":"current_screen"}`,
			tunnel.DesktopTokenClaims{Mode: "current_screen", ApprovalRequired: true}},
		{"new_desktop", `{"session_id":"sess-token","kind":"desktop","mode":"new_desktop","user":"alice","ttl_seconds":600}`,
			`{"kind":"desktop","mode":"new_desktop","user":"alice"}`,
			tunnel.DesktopTokenClaims{Mode: "new_desktop", User: "alice"}},
		{"direct_path_disabled false", `{"session_id":"sess-token","kind":"desktop","mode":"current_screen","direct_path_disabled":false,"ttl_seconds":600}`,
			`{"kind":"desktop","mode":"current_screen"}`, tunnel.DesktopTokenClaims{Mode: "current_screen"}},
		{"direct_path_disabled", `{"session_id":"sess-token","kind":"desktop","mode":"current_screen","direct_path_disabled":true,"ttl_seconds":600}`,
			`{"direct_path_disabled":true,"kind":"desktop","mode":"current_screen"}`,
			tunnel.DesktopTokenClaims{Mode: "current_screen", DirectPathDisabled: true}},
		{"superuser_denied false", `{"session_id":"sess-token","kind":"desktop","mode":"new_desktop","user":"alice","superuser_denied":false,"ttl_seconds":600}`,
			`{"kind":"desktop","mode":"new_desktop","user":"alice"}`,
			tunnel.DesktopTokenClaims{Mode: "new_desktop", User: "alice"}},
		{"superuser_denied", `{"session_id":"sess-token","kind":"desktop","mode":"new_desktop","user":"alice","superuser_denied":true,"ttl_seconds":600}`,
			`{"kind":"desktop","mode":"new_desktop","superuser_denied":true,"user":"alice"}`,
			tunnel.DesktopTokenClaims{Mode: "new_desktop", User: "alice", SuperuserDenied: true}},
		{"every member", `{"session_id":"sess-token","kind":"desktop","mode":"new_desktop","user":"alice","approval_required":true,"direct_path_disabled":true,"superuser_denied":true,"ttl_seconds":600}`,
			`{"approval_required":true,"direct_path_disabled":true,"kind":"desktop","mode":"new_desktop","superuser_denied":true,"user":"alice"}`,
			tunnel.DesktopTokenClaims{Mode: "new_desktop", User: "alice", ApprovalRequired: true, DirectPathDisabled: true, SuperuserDenied: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			verifier := mockVerifier(t, ts.URL)
			minted := time.Now().Truncate(time.Second)
			token := mintDesktopToken(t, ts.URL, tt.body)

			now := time.Now()
			if _, err := tunnel.VerifySessionToken(token, verifier.TrustedKeys(now), "sess-token", "alice", now); !errors.Is(err, tunnel.ErrSessionTokenKind) {
				t.Errorf("VerifySessionToken() error = %v, want %v", err, tunnel.ErrSessionTokenKind)
			}
			got, err := tunnel.VerifyDesktopSessionToken(token, verifier.TrustedKeys(now), "sess-token", now)
			// The mock counts ttl_seconds from its own clock, in whole seconds.
			if exp := got.Expiry; exp.Before(minted.Add(600*time.Second)) || exp.After(now.Add(600*time.Second)) {
				t.Errorf("Expiry = %v, want 600 s after %v", exp, minted)
			}
			got.Expiry = time.Time{}
			if err != nil || got != tt.want {
				t.Errorf("VerifyDesktopSessionToken() = %+v, %v, want %+v", got, err, tt.want)
			}
			segments := strings.Split(token, ".")
			if len(segments) != 3 {
				t.Fatalf("token has %d segments, want 3", len(segments))
			}
			raw, err := base64.RawURLEncoding.DecodeString(segments[1])
			if err != nil {
				t.Fatalf("decode claims: %v", err)
			}
			var claims struct {
				JTI    string          `json:"jti"`
				Kind   string          `json:"kind"`
				Target json.RawMessage `json:"target"`
				Expiry int64           `json:"exp"`
			}
			if err := json.Unmarshal(raw, &claims); err != nil {
				t.Fatalf("decode claims: %v", err)
			}
			if claims.JTI != "sess-token" || claims.Kind != "desktop" || string(claims.Target) != tt.wantTarget {
				t.Errorf("claims = %s, want jti sess-token, kind desktop and the target %s", raw, tt.wantTarget)
			}
			if left := time.Until(time.Unix(claims.Expiry, 0)); left < 590*time.Second || left > 601*time.Second {
				t.Errorf("token expires in %v, want about ttl_seconds", left)
			}
		})
	}
}

// A kind of ssh mints the token a body without a kind does.
func TestSessionToken_ExplicitSSHKind(t *testing.T) {
	_, ts := newTestServer(t)
	verifier := mockVerifier(t, ts.URL)
	token := mintDesktopToken(t, ts.URL, `{"session_id":"sess-token","kind":"ssh","user":"root","ttl_seconds":600}`)
	now := time.Now()
	if _, err := tunnel.VerifySessionToken(token, verifier.TrustedKeys(now), "sess-token", "root", now); err != nil {
		t.Errorf("VerifySessionToken() error: %v", err)
	}
}

// An ssh token carries superuser_denied only when the body asks for it with
// true.
func TestSessionToken_SSHSuperuserDenied(t *testing.T) {
	for _, tt := range []struct {
		name, member, wantTarget string
		want                     bool
	}{
		{"true", `"superuser_denied":true,`, `{"kind":"ssh","superuser_denied":true,"user":"toor"}`, true},
		{"false", `"superuser_denied":false,`, `{"kind":"ssh","user":"toor"}`, false},
		{"absent", "", `{"kind":"ssh","user":"toor"}`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			verifier := mockVerifier(t, ts.URL)
			token := mintDesktopToken(t, ts.URL, `{"session_id":"sess-token","user":"toor",`+tt.member+`"ttl_seconds":600}`)

			now := time.Now()
			got, err := tunnel.VerifySessionToken(token, verifier.TrustedKeys(now), "sess-token", "toor", now)
			if err != nil || got.SuperuserDenied != tt.want {
				t.Errorf("VerifySessionToken() = %+v, %v, want SuperuserDenied %t", got, err, tt.want)
			}
			raw, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
			if err != nil {
				t.Fatalf("decode claims: %v", err)
			}
			var claims struct {
				Target json.RawMessage `json:"target"`
			}
			if err := json.Unmarshal(raw, &claims); err != nil {
				t.Fatalf("decode claims: %v", err)
			}
			if string(claims.Target) != tt.wantTarget {
				t.Errorf("target = %s, want %s", claims.Target, tt.wantTarget)
			}
		})
	}
}

// TestSessionConnect_CarriesADesktopNegotiation drives an attach to a desktop
// session with the agent's own client. The relay treats it as any other: the
// lines of the negotiation, the hello with its token among them, reach the
// other end unchanged.
func TestSessionConnect_CarriesADesktopNegotiation(t *testing.T) {
	verifyNoGoroutineLeak(t)
	srv, ts := newTestServer(t)
	session := sessionOfKind("sess-conn-desktop", api.SessionKindDesktop)
	configureSessions(t, ts.URL, session)
	token := mintDesktopToken(t, ts.URL, `{"session_id":"sess-conn-desktop","kind":"desktop","mode":"current_screen","ttl_seconds":600}`)

	resp := connectSSE(t, ts.URL, testMockNodeID, 30*time.Second)
	defer resp.Body.Close()
	frames := startSSEFrames(resp.Body)

	cp, err := api.NewControlPlane(api.Config{BaseURL: ts.URL}, "e2e", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("NewControlPlane: %v", err)
	}
	cp.SetAuthToken(srv.BearerEnvelope())

	cid, port := openRelay(t, ts.URL, session.SessionID)
	viewer, env := attachClient(t, port, frames)
	var req api.SessionConnectRequest
	if err := json.Unmarshal(env.Payload, &req); err != nil {
		t.Fatalf("decode the session_connect payload: %v", err)
	}
	if req.SessionID != session.SessionID || req.ConnectionID != cid {
		t.Errorf("session_connect names session %q and connection %q, want %q and %q", req.SessionID, req.ConnectionID, session.SessionID, cid)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	node, err := cp.OpenSessionConnection(ctx, testMockNodeID, session.SessionID, cid)
	if err != nil {
		t.Fatalf("OpenSessionConnection: %v", err)
	}
	t.Cleanup(func() { node.Close() })

	assertCarries(t, viewer, node, []byte(`{"type":"hello","protocol":1,"token":"`+token+`"}`+"\n"))
	assertCarries(t, node, viewer, []byte(`{"type":"ready","protocol":1,"ice_servers":[],"paths":["direct"]}`+"\n"))
	// The longest line the contract admits: 65,536 bytes with its newline.
	offer := `{"type":"offer","sdp":"` + strings.Repeat("v", 65536-len(`{"type":"offer","sdp":""}`)-1) + `"}` + "\n"
	assertCarries(t, node, viewer, []byte(offer))
	assertCarries(t, viewer, node, []byte(`{"type":"candidate","candidate":"","sdp_mid":"0","sdp_mline_index":0}`+"\n"))
	if a := srv.Assertions(); a.SessionConnectionCount != 1 {
		t.Errorf("session_connection_count = %d, want 1", a.SessionConnectionCount)
	}

	// The node may close the connection once the stream is up, and the viewer
	// sees the end of it.
	node.Close()
	if _, err := awaitHangUp(t, viewer, "the viewer after the node closed the negotiation"); err != nil {
		t.Errorf("the viewer's read ended with %v, want EOF", err)
	}
}

// ---------------------------------------------------------------------------
// Desktop relay (issue #290)
// ---------------------------------------------------------------------------

const (
	desktopRelayStatusPath = "/v1/nodes/" + testMockNodeID + "/desktop-relay-status"
	// desktopRelayStatusContractExample is the report the agent contract
	// shows first, and desktopRelayStatusTLSExample its report with a tls
	// member.
	desktopRelayStatusContractExample = `{"state":"serving","udp_port":3478}`
	desktopRelayStatusTLSExample      = `{"state":"serving","udp_port":3478,"tls":{"host":"relay.example.com","port":443,"state":"serving"}}`

	// The agent contract's credential vector: the bridge, the session and
	// the target, the expiry, and what they derive from the NSK 00..1f.
	vectorBridgeNodeID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1"
	vectorSessionID    = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2"
	vectorTargetNodeID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0"
	vectorRelayKey     = "1c8be29c8126e4c3cc907e962b23531bf007b460ae86b39454dc100281c8a2dc"
	vectorUsername     = "1:1797689600:" + vectorSessionID + ":" + vectorTargetNodeID
	vectorCredential   = "iigpBjTtX3jwsoTyo7W9QzTq+WVX46JabqXrXZQ6voI="

	// testRelaySessionID names a desktop session by a canonical lowercase
	// UUID, as a session streamed through a relay is named.
	testRelaySessionID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f3"
)

// vectorExpiry is the expiry of the contract's vector, 1797689600.
var vectorExpiry = time.Date(2026, time.December, 19, 14, 13, 20, 0, time.UTC)

// desktopRelaysURL builds GET /v1/nodes/{mockNode}/sessions/{sid}/desktop-relays.
func desktopRelaysURL(baseURL, sid string) string {
	return baseURL + "/v1/nodes/" + testMockNodeID + "/sessions/" + sid + "/desktop-relays"
}

// configureDesktopRelays posts body to POST /test/configure-desktop-relays and
// fails the test unless the mock answers 204.
func configureDesktopRelays(t *testing.T, baseURL, body string) {
	t.Helper()
	resp := doRequest(t, http.MethodPost, baseURL+"/test/configure-desktop-relays", body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("configure-desktop-relays %s = %d, want %d", body, resp.StatusCode, http.StatusNoContent)
	}
}

// wantOffer builds the offer the mock owes for the session sid that expires at
// expiresAt: one entry per configured bridge, each with the session's username
// and the credential the mock's derivation gives at that bridge.
func wantOffer(t *testing.T, srv *mockapi.Server, sid string, expiresAt time.Time, bridges ...api.DesktopRelayOffer) api.DesktopRelayOfferResponse {
	t.Helper()
	username := mockapi.DesktopRelayUsername(expiresAt, sid, testMockNodeID)
	want := api.DesktopRelayOfferResponse{Relays: []api.DesktopRelayOffer{}}
	for _, bridge := range bridges {
		credential, err := mockapi.DesktopRelayCredential(srv.NSK(), bridge.NodeID, username)
		if err != nil {
			t.Fatalf("derive the credential at %s: %v", bridge.NodeID, err)
		}
		bridge.Username, bridge.Credential = username, credential
		want.Relays = append(want.Relays, bridge)
	}
	return want
}

// hostOfLength returns a host name of n bytes made of labels of at most 63
// letters.
func hostOfLength(n int) string {
	var labels []string
	for n > 0 {
		size := min(n, 63)
		if n-size == 1 {
			// A label of its own would be empty after its dot.
			size--
		}
		labels = append(labels, strings.Repeat("a", size))
		n -= size + 1
	}
	return strings.Join(labels, ".")
}

// tlsReport returns a serving report on UDP port 3478 whose tls member is tls.
func tlsReport(tls string) string {
	return `{"state":"serving","udp_port":3478,"tls":` + tls + `}`
}

func TestDesktopRelayStatus_Accepts(t *testing.T) {
	for _, body := range []string{
		desktopRelayStatusContractExample,
		desktopRelayStatusTLSExample,
		`{"state":"bind_failed","udp_port":3478}`,
		`{"state":"serving","udp_port":1}`,
		`{"state":"serving","udp_port":65535}`,
		`{"state":"opted_out"}`,
		`{"state":"opted_out","udp_port":null,"tls":null}`,
		`{"state":"serving","udp_port":3478,"tls":null}`,
		`{"state":"bind_failed","udp_port":3478,"tls":{"host":"relay.example.com","port":443,"state":"bind_failed"}}`,
		tlsReport(`{"host":"relay.example.com","port":443,"state":"certificate_not_ready"}`),
		tlsReport(`{"host":"relay.example.com","port":443,"state":"certificate_not_ready","reason":"acme_not_issued"}`),
		tlsReport(`{"host":"relay.example.com","port":443,"state":"certificate_not_ready","reason":"` + strings.Repeat("a", 63) + `"}`),
		tlsReport(`{"host":"relay.example.com","port":443,"state":"serving","reason":null}`),
		// The control plane stores the host in lowercase, after it trimmed
		// the white space around it.
		tlsReport(`{"host":"Relay.Example.COM","port":8443,"state":"serving"}`),
		tlsReport(`{"host":" relay.example.com ","port":443,"state":"serving"}`),
		tlsReport(`{"host":"relay","port":1,"state":"serving"}`),
		tlsReport(`{"host":"r-1.example.com","port":65535,"state":"serving"}`),
		tlsReport(`{"host":"` + strings.Repeat("a", 63) + `.example.com","port":443,"state":"serving"}`),
		tlsReport(`{"host":"` + hostOfLength(253) + `","port":443,"state":"serving"}`),
	} {
		t.Run(body, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := doRequest(t, http.MethodPut, ts.URL+desktopRelayStatusPath, body)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
			}
			if got := resp.Header.Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
			var receipt api.DesktopRelayStatusResponse
			if err := json.NewDecoder(resp.Body).Decode(&receipt); err != nil {
				t.Fatalf("decode receipt: %v", err)
			}
			if age := time.Since(receipt.AcceptedAt); receipt.AcceptedAt.IsZero() || age < 0 || age > time.Minute {
				t.Errorf("accepted_at = %v, want now", receipt.AcceptedAt)
			}
			if a := getAssertions(t, ts.URL); a.DesktopRelayStatusCount != 1 {
				t.Errorf("desktop_relay_status_count = %d, want 1", a.DesktopRelayStatusCount)
			}
			if got := string(getCapturedBody(t, ts.URL, "desktop-relay-status")); got != body {
				t.Errorf("captured body = %s, want %s", got, body)
			}
		})
	}
}

func TestDesktopRelayStatus_Refusals(t *testing.T) {
	const (
		malformed = "malformed_desktop_relay_status_request"
		invalid   = "invalid_desktop_relay_status"
		// otherNodePath is the route on the path of a node other than the
		// mock's own.
		otherNodePath = "/v1/nodes/0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff/desktop-relay-status"
	)
	tests := []struct {
		name, path, body string
		wantStatus       int
		wantCode         string
	}{
		// The strict decode.
		{"an empty body", desktopRelayStatusPath, ``, http.StatusBadRequest, malformed},
		{"not json", desktopRelayStatusPath, `serving`, http.StatusBadRequest, malformed},
		{"a null body", desktopRelayStatusPath, `null`, http.StatusBadRequest, malformed},
		{"an array", desktopRelayStatusPath, `[]`, http.StatusBadRequest, malformed},
		{"a string", desktopRelayStatusPath, `"serving"`, http.StatusBadRequest, malformed},
		{"an unknown member", desktopRelayStatusPath, `{"state":"opted_out","reason":"x"}`, http.StatusBadRequest, malformed},
		{"an unknown member inside tls", desktopRelayStatusPath,
			tlsReport(`{"host":"relay.example.com","port":443,"state":"serving","since":"x"}`), http.StatusBadRequest, malformed},
		{"a state of another type", desktopRelayStatusPath, `{"state":1}`, http.StatusBadRequest, malformed},
		{"a udp_port string", desktopRelayStatusPath, `{"state":"serving","udp_port":"3478"}`, http.StatusBadRequest, malformed},
		{"a udp_port fraction", desktopRelayStatusPath, `{"state":"serving","udp_port":3478.0}`, http.StatusBadRequest, malformed},
		{"a udp_port exponent", desktopRelayStatusPath, `{"state":"serving","udp_port":3e3}`, http.StatusBadRequest, malformed},
		{"a udp_port boolean", desktopRelayStatusPath, `{"state":"serving","udp_port":true}`, http.StatusBadRequest, malformed},
		{"a udp_port object", desktopRelayStatusPath, `{"state":"serving","udp_port":{}}`, http.StatusBadRequest, malformed},
		{"a udp_port array", desktopRelayStatusPath, `{"state":"serving","udp_port":[3478]}`, http.StatusBadRequest, malformed},
		{"a tls string", desktopRelayStatusPath, tlsReport(`"relay.example.com"`), http.StatusBadRequest, malformed},
		{"a tls array", desktopRelayStatusPath, tlsReport(`[]`), http.StatusBadRequest, malformed},
		{"a tls.host of another type", desktopRelayStatusPath,
			tlsReport(`{"host":1,"port":443,"state":"serving"}`), http.StatusBadRequest, malformed},
		{"a tls.port string", desktopRelayStatusPath,
			tlsReport(`{"host":"relay.example.com","port":"443","state":"serving"}`), http.StatusBadRequest, malformed},
		{"a tls.port fraction", desktopRelayStatusPath,
			tlsReport(`{"host":"relay.example.com","port":443.5,"state":"serving"}`), http.StatusBadRequest, malformed},
		{"a tls.port exponent", desktopRelayStatusPath,
			tlsReport(`{"host":"relay.example.com","port":4.43e2,"state":"serving"}`), http.StatusBadRequest, malformed},
		{"a tls.reason of another type", desktopRelayStatusPath,
			tlsReport(`{"host":"relay.example.com","port":443,"state":"certificate_not_ready","reason":false}`), http.StatusBadRequest, malformed},
		{"data after the report", desktopRelayStatusPath, `{"state":"opted_out"} {}`, http.StatusBadRequest, malformed},

		// The rules.
		{"no member", desktopRelayStatusPath, `{}`, http.StatusBadRequest, invalid},
		{"no state", desktopRelayStatusPath, `{"udp_port":3478}`, http.StatusBadRequest, invalid},
		{"a null state", desktopRelayStatusPath, `{"state":null,"udp_port":3478}`, http.StatusBadRequest, invalid},
		{"an unknown state", desktopRelayStatusPath, `{"state":"stopped","udp_port":3478}`, http.StatusBadRequest, invalid},
		{"serving without udp_port", desktopRelayStatusPath, `{"state":"serving"}`, http.StatusBadRequest, invalid},
		{"bind_failed without udp_port", desktopRelayStatusPath, `{"state":"bind_failed"}`, http.StatusBadRequest, invalid},
		{"serving with a null udp_port", desktopRelayStatusPath, `{"state":"serving","udp_port":null}`, http.StatusBadRequest, invalid},
		{"udp_port 0", desktopRelayStatusPath, `{"state":"serving","udp_port":0}`, http.StatusBadRequest, invalid},
		{"udp_port -0", desktopRelayStatusPath, `{"state":"serving","udp_port":-0}`, http.StatusBadRequest, invalid},
		{"udp_port -1", desktopRelayStatusPath, `{"state":"serving","udp_port":-1}`, http.StatusBadRequest, invalid},
		{"udp_port 65536", desktopRelayStatusPath, `{"state":"bind_failed","udp_port":65536}`, http.StatusBadRequest, invalid},
		{"udp_port beyond int64", desktopRelayStatusPath, `{"state":"serving","udp_port":99999999999999999999}`, http.StatusBadRequest, invalid},
		{"udp_port below int64", desktopRelayStatusPath, `{"state":"serving","udp_port":-99999999999999999999}`, http.StatusBadRequest, invalid},
		{"opted_out with udp_port", desktopRelayStatusPath, `{"state":"opted_out","udp_port":3478}`, http.StatusBadRequest, invalid},
		{"opted_out with tls", desktopRelayStatusPath,
			`{"state":"opted_out","tls":{"host":"relay.example.com","port":443,"state":"serving"}}`, http.StatusBadRequest, invalid},
		{"opted_out with an empty tls", desktopRelayStatusPath, `{"state":"opted_out","tls":{}}`, http.StatusBadRequest, invalid},
		{"an empty tls", desktopRelayStatusPath, tlsReport(`{}`), http.StatusBadRequest, invalid},
		{"tls without host", desktopRelayStatusPath, tlsReport(`{"port":443,"state":"serving"}`), http.StatusBadRequest, invalid},
		{"tls with a null host", desktopRelayStatusPath, tlsReport(`{"host":null,"port":443,"state":"serving"}`), http.StatusBadRequest, invalid},
		{"tls without port", desktopRelayStatusPath, tlsReport(`{"host":"relay.example.com","state":"serving"}`), http.StatusBadRequest, invalid},
		{"tls without state", desktopRelayStatusPath, tlsReport(`{"host":"relay.example.com","port":443}`), http.StatusBadRequest, invalid},
		{"an empty host", desktopRelayStatusPath, tlsReport(`{"host":"","port":443,"state":"serving"}`), http.StatusBadRequest, invalid},
		{"a blank host", desktopRelayStatusPath, tlsReport(`{"host":"   ","port":443,"state":"serving"}`), http.StatusBadRequest, invalid},
		{"a wildcard host", desktopRelayStatusPath, tlsReport(`{"host":"*.example.com","port":443,"state":"serving"}`), http.StatusBadRequest, invalid},
		{"a bare wildcard", desktopRelayStatusPath, tlsReport(`{"host":"*","port":443,"state":"serving"}`), http.StatusBadRequest, invalid},
		{"a trailing dot", desktopRelayStatusPath, tlsReport(`{"host":"relay.example.com.","port":443,"state":"serving"}`), http.StatusBadRequest, invalid},
		{"an empty label", desktopRelayStatusPath, tlsReport(`{"host":"relay..example.com","port":443,"state":"serving"}`), http.StatusBadRequest, invalid},
		{"a label of 64 bytes", desktopRelayStatusPath,
			tlsReport(`{"host":"` + strings.Repeat("a", 64) + `.example.com","port":443,"state":"serving"}`), http.StatusBadRequest, invalid},
		{"a host of 254 bytes", desktopRelayStatusPath,
			tlsReport(`{"host":"` + hostOfLength(254) + `","port":443,"state":"serving"}`), http.StatusBadRequest, invalid},
		{"a label with a leading hyphen", desktopRelayStatusPath,
			tlsReport(`{"host":"-relay.example.com","port":443,"state":"serving"}`), http.StatusBadRequest, invalid},
		{"a label with a trailing hyphen", desktopRelayStatusPath,
			tlsReport(`{"host":"relay-.example.com","port":443,"state":"serving"}`), http.StatusBadRequest, invalid},
		{"an underscore", desktopRelayStatusPath, tlsReport(`{"host":"relay_1.example.com","port":443,"state":"serving"}`), http.StatusBadRequest, invalid},
		{"a host with a port", desktopRelayStatusPath,
			tlsReport(`{"host":"relay.example.com:443","port":443,"state":"serving"}`), http.StatusBadRequest, invalid},
		{"tls.port 0", desktopRelayStatusPath, tlsReport(`{"host":"relay.example.com","port":0,"state":"serving"}`), http.StatusBadRequest, invalid},
		{"tls.port -443", desktopRelayStatusPath, tlsReport(`{"host":"relay.example.com","port":-443,"state":"serving"}`), http.StatusBadRequest, invalid},
		{"tls.port 65536", desktopRelayStatusPath, tlsReport(`{"host":"relay.example.com","port":65536,"state":"serving"}`), http.StatusBadRequest, invalid},
		{"an unknown tls.state", desktopRelayStatusPath, tlsReport(`{"host":"relay.example.com","port":443,"state":"stopped"}`), http.StatusBadRequest, invalid},
		{"a reason beside serving", desktopRelayStatusPath,
			tlsReport(`{"host":"relay.example.com","port":443,"state":"serving","reason":"acme_not_issued"}`), http.StatusBadRequest, invalid},
		{"a reason beside bind_failed", desktopRelayStatusPath,
			tlsReport(`{"host":"relay.example.com","port":443,"state":"bind_failed","reason":"acme_not_issued"}`), http.StatusBadRequest, invalid},
		{"an empty reason", desktopRelayStatusPath,
			tlsReport(`{"host":"relay.example.com","port":443,"state":"certificate_not_ready","reason":""}`), http.StatusBadRequest, invalid},
		{"a reason in uppercase", desktopRelayStatusPath,
			tlsReport(`{"host":"relay.example.com","port":443,"state":"certificate_not_ready","reason":"Acme_Not_Issued"}`), http.StatusBadRequest, invalid},
		{"a reason that starts with a digit", desktopRelayStatusPath,
			tlsReport(`{"host":"relay.example.com","port":443,"state":"certificate_not_ready","reason":"1acme"}`), http.StatusBadRequest, invalid},
		{"a reason of 64 bytes", desktopRelayStatusPath,
			tlsReport(`{"host":"relay.example.com","port":443,"state":"certificate_not_ready","reason":"` + strings.Repeat("a", 64) + `"}`), http.StatusBadRequest, invalid},

		// The cap and the path.
		{"4097 bytes", desktopRelayStatusPath, `{"state":"opted_out"}` + strings.Repeat(" ", 4097-len(`{"state":"opted_out"}`)),
			http.StatusRequestEntityTooLarge, "desktop_relay_status_body_too_large"},
		{"another node's path", otherNodePath, desktopRelayStatusContractExample, http.StatusForbidden, "node_id_mismatch"},

		// The path is judged before the body is read: a report another
		// node's path carries is refused with 403 whatever it holds.
		{"another node's path with a malformed report", otherNodePath, `{"state":1}`, http.StatusForbidden, "node_id_mismatch"},
		{"another node's path with an invalid report", otherNodePath, `{}`, http.StatusForbidden, "node_id_mismatch"},
		{"another node's path with 4097 bytes", otherNodePath, `{"state":"opted_out"}` + strings.Repeat(" ", 4097-len(`{"state":"opted_out"}`)),
			http.StatusForbidden, "node_id_mismatch"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := doRequest(t, http.MethodPut, ts.URL+tt.path, tt.body)
			defer resp.Body.Close()
			assertProblem(t, resp, tt.wantStatus, tt.wantCode)
			if got := resp.Header.Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
			if a := getAssertions(t, ts.URL); a.DesktopRelayStatusCount != 0 {
				t.Errorf("desktop_relay_status_count = %d after a refusal, want 0", a.DesktopRelayStatusCount)
			}
			// A report the mock read whole is captured before it is judged.
			// One it refused before or while reading leaves nothing to read.
			if tt.wantStatus == http.StatusBadRequest {
				if got := string(getCapturedBody(t, ts.URL, "desktop-relay-status")); got != tt.body {
					t.Errorf("captured body = %s, want %s", got, tt.body)
				}
				return
			}
			none, err := http.Get(ts.URL + "/test/last-request/desktop-relay-status")
			if err != nil {
				t.Fatalf("GET last-request/desktop-relay-status: %v", err)
			}
			none.Body.Close()
			if none.StatusCode != http.StatusNotFound {
				t.Errorf("last-request/desktop-relay-status status = %d after a %d, want %d",
					none.StatusCode, tt.wantStatus, http.StatusNotFound)
			}
		})
	}
}

// A refusal names the member at fault and never repeats a value of the report.
func TestDesktopRelayStatus_DetailNamesTheMember(t *testing.T) {
	for _, tt := range []struct{ name, body, want, value string }{
		{"state", `{"state":"secret-value"}`, "state ", "secret-value"},
		{"udp_port", `{"state":"serving","udp_port":99999}`, "udp_port ", "99999"},
		{"udp_port before tls on opted_out", `{"state":"opted_out","udp_port":99999,"tls":{}}`, "udp_port ", "99999"},
		{"tls on opted_out", `{"state":"opted_out","tls":{"host":"secret-value"}}`, "tls ", "secret-value"},
		{"tls.host", tlsReport(`{"host":"*.secret-value","port":443,"state":"serving"}`), "tls.host ", "secret-value"},
		{"tls.port", tlsReport(`{"host":"relay.example.com","port":99999,"state":"serving"}`), "tls.port ", "99999"},
		{"tls.state", tlsReport(`{"host":"relay.example.com","port":443,"state":"secret-value"}`), "tls.state ", "secret-value"},
		{"tls.reason beside serving", tlsReport(`{"host":"relay.example.com","port":443,"state":"serving","reason":"secret_value"}`),
			"tls.reason ", "secret_value"},
		{"tls.reason's grammar", tlsReport(`{"host":"relay.example.com","port":443,"state":"certificate_not_ready","reason":"Secret_Value"}`),
			"tls.reason ", "Secret_Value"},
		{"a malformed report", `{"state":"serving","udp_port":3478,"secret-value":1}`, "request body ", "secret-value"},
		{"a malformed tls", tlsReport(`{"host":"relay.example.com","port":443,"state":"serving","secret-value":1}`), "request body ", "secret-value"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, ts := newTestServer(t)
			resp := doRequest(t, http.MethodPut, ts.URL+desktopRelayStatusPath, tt.body)
			defer resp.Body.Close()
			var problem struct {
				Detail string `json:"detail"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			if !strings.HasPrefix(problem.Detail, tt.want) || strings.Contains(problem.Detail, tt.value) {
				t.Errorf("detail = %q, want it to start with %q and to leave the value out", problem.Detail, tt.want)
			}
		})
	}
}

// The 4 KiB cap is inclusive.
func TestDesktopRelayStatus_BodyAtTheCap(t *testing.T) {
	_, ts := newTestServer(t)
	body := `{"state":"opted_out"}` + strings.Repeat(" ", 4096-len(`{"state":"opted_out"}`))
	resp := doRequest(t, http.MethodPut, ts.URL+desktopRelayStatusPath, body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
}

// The mock takes the reports a bridge sends as plexd's own client writes them.
func TestDesktopRelayStatus_ServesTheAgentsClient(t *testing.T) {
	srv := mockapi.New()
	gated := httptest.NewServer(srv.Handler())
	t.Cleanup(gated.Close)
	cp, err := api.NewControlPlane(api.Config{BaseURL: gated.URL}, "e2e", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("NewControlPlane: %v", err)
	}
	cp.SetAuthToken(srv.BearerEnvelope())

	tls := func(state, reason string) *api.DesktopRelayStatusTLS {
		return &api.DesktopRelayStatusTLS{Host: "relay.example.com", Port: 443, State: state, Reason: reason}
	}
	reports := []struct {
		report api.DesktopRelayStatusRequest
		want   string
	}{
		{api.DesktopRelayStatusRequest{State: api.DesktopRelayServing, UDPPort: 3478}, desktopRelayStatusContractExample},
		{api.DesktopRelayStatusRequest{State: api.DesktopRelayServing, UDPPort: 3478, TLS: tls(api.DesktopRelayTLSServing, "")},
			desktopRelayStatusTLSExample},
		{api.DesktopRelayStatusRequest{State: api.DesktopRelayServing, UDPPort: 3478,
			TLS: tls(api.DesktopRelayTLSCertificateNotReady, "acme_not_issued")},
			tlsReport(`{"host":"relay.example.com","port":443,"state":"certificate_not_ready","reason":"acme_not_issued"}`)},
		{api.DesktopRelayStatusRequest{State: api.DesktopRelayBindFailed, UDPPort: 3478, TLS: tls(api.DesktopRelayTLSBindFailed, "")},
			`{"state":"bind_failed","udp_port":3478,"tls":{"host":"relay.example.com","port":443,"state":"bind_failed"}}`},
		{api.DesktopRelayStatusRequest{State: api.DesktopRelayOptedOut}, `{"state":"opted_out"}`},
	}
	for _, tt := range reports {
		receipt, err := cp.ReportDesktopRelayStatus(t.Context(), testMockNodeID, tt.report)
		if err != nil {
			t.Fatalf("ReportDesktopRelayStatus(%+v): %v", tt.report, err)
		}
		if receipt.AcceptedAt.IsZero() {
			t.Errorf("ReportDesktopRelayStatus(%+v): accepted_at is zero", tt.report)
		}
		if got := string(bytes.TrimSpace(getCapturedBody(t, gated.URL, "desktop-relay-status"))); got != tt.want {
			t.Errorf("captured body = %s, want %s", got, tt.want)
		}
	}
	if a := srv.Assertions(); a.DesktopRelayStatusCount != int64(len(reports)) || a.UnauthorizedCount != 0 {
		t.Errorf("desktop_relay_status_count = %d, unauthorized_count = %d, want %d and 0",
			a.DesktopRelayStatusCount, a.UnauthorizedCount, len(reports))
	}
}

func TestDesktopRelayStatus_RequiresBearer(t *testing.T) {
	srv := mockapi.New()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	resp := doRequest(t, http.MethodPut, ts.URL+desktopRelayStatusPath, desktopRelayStatusContractExample)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
	}
	if a := srv.Assertions(); a.DesktopRelayStatusCount != 0 {
		t.Errorf("desktop_relay_status_count = %d without the bearer envelope, want 0", a.DesktopRelayStatusCount)
	}
}

// TestDesktopRelayCredential_AgentContractVector pins the mock's derivation to
// the vector of the agent contract's "The relay credential": the offer route
// and POST /test/desktop-relay-credential derive through it, from the mock's
// own NSK, which is not the vector's.
func TestDesktopRelayCredential_AgentContractVector(t *testing.T) {
	nsk := make([]byte, 32)
	for i := range nsk {
		nsk[i] = byte(i)
	}
	key, err := mockapi.DesktopRelayKey(nsk, vectorBridgeNodeID)
	if err != nil {
		t.Fatalf("DesktopRelayKey: %v", err)
	}
	if got := hex.EncodeToString(key); got != vectorRelayKey {
		t.Errorf("relay key = %s, want %s", got, vectorRelayKey)
	}
	// The expiry is whole seconds; a fraction is dropped.
	for _, expiry := range []time.Time{vectorExpiry, vectorExpiry.Add(999 * time.Millisecond)} {
		if got := mockapi.DesktopRelayUsername(expiry, vectorSessionID, vectorTargetNodeID); got != vectorUsername {
			t.Errorf("username for %v = %s, want %s", expiry, got, vectorUsername)
		}
	}
	credential, err := mockapi.DesktopRelayCredential(nsk, vectorBridgeNodeID, vectorUsername)
	if err != nil {
		t.Fatalf("DesktopRelayCredential: %v", err)
	}
	if credential != vectorCredential {
		t.Errorf("credential = %s, want %s", credential, vectorCredential)
	}
}

// The derivation refuses an NSK of another length and a bridge node id that
// is no canonical lowercase UUID, as the contract's salt is its 16 bytes.
func TestDesktopRelayKey_Refusals(t *testing.T) {
	nsk := make([]byte, 32)
	for _, tt := range []struct {
		name   string
		nsk    []byte
		bridge string
	}{
		{"an NSK of 31 bytes", nsk[:31], vectorBridgeNodeID},
		{"an NSK of 33 bytes", append(slices.Clone(nsk), 0), vectorBridgeNodeID},
		{"an empty bridge node id", nsk, ""},
		{"an uppercase bridge node id", nsk, strings.ToUpper(vectorBridgeNodeID)},
		{"a bridge node id without hyphens", nsk, strings.ReplaceAll(vectorBridgeNodeID, "-", "")},
		{"the zero UUID", nsk, "00000000-0000-0000-0000-000000000000"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := mockapi.DesktopRelayKey(tt.nsk, tt.bridge); err == nil {
				t.Error("DesktopRelayKey accepted it")
			}
			if _, err := mockapi.DesktopRelayCredential(tt.nsk, tt.bridge, vectorUsername); err == nil {
				t.Error("DesktopRelayCredential accepted it")
			}
		})
	}
}

// fetchOffer fetches the relay offer of sid and returns the response, whose
// body the caller closes.
func fetchOffer(t *testing.T, baseURL, sid string) *http.Response {
	t.Helper()
	resp := doRequest(t, http.MethodGet, desktopRelaysURL(baseURL, sid), "")
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control of the offer of %s = %q, want no-store", sid, got)
	}
	return resp
}

// decodeOffer reads a 200 offer, checks that each entry carries exactly the
// four members of the contract, and returns it.
func decodeOffer(t *testing.T, resp *http.Response) api.DesktopRelayOfferResponse {
	t.Helper()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("offer status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read offer: %v", err)
	}
	var raw struct {
		Relays []map[string]json.RawMessage `json:"relays"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("decode offer: %v", err)
	}
	if raw.Relays == nil {
		t.Fatalf("offer = %s, want relays to be an array", data)
	}
	for i, entry := range raw.Relays {
		if got := slices.Sorted(maps.Keys(entry)); !slices.Equal(got, []string{"credential", "node_id", "urls", "username"}) {
			t.Errorf("relays[%d] carries %v, want credential, node_id, urls and username", i, got)
		}
	}
	var offer api.DesktopRelayOfferResponse
	if err := json.Unmarshal(data, &offer); err != nil {
		t.Fatalf("decode offer: %v", err)
	}
	return offer
}

// TestDesktopRelays_Offer covers the offer of a live desktop session: none by
// default, as {"relays":[]}, and then every configured bridge with the
// session's username and a credential of its own, derived from the mock's NSK
// at that bridge. A session id that is no UUID is served too.
func TestDesktopRelays_Offer(t *testing.T) {
	srv, ts := newTestServer(t)
	relay := sessionOfKind(testRelaySessionID, api.SessionKindDesktop)
	legacy := sessionOfKind("desktop-x11-picture", api.SessionKindDesktop)
	configureSessions(t, ts.URL, relay, legacy)

	resp := fetchOffer(t, ts.URL, relay.SessionID)
	data, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read the default offer: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(bytes.TrimSpace(data)) != `{"relays":[]}` {
		t.Errorf("default offer = %d %s, want 200 {\"relays\":[]}", resp.StatusCode, data)
	}

	bridges := []api.DesktopRelayOffer{
		{NodeID: testFixturePeerB1, URLs: []string{
			"turn:203.0.113.50:3478?transport=udp",
			"turn:[2001:db8::50]:3478?transport=udp",
			"turns:relay.example.com:443?transport=tcp",
		}},
		{NodeID: testFixturePeerB2, URLs: []string{"turn:198.51.100.20:3478?transport=udp"}},
	}
	configureDesktopRelays(t, ts.URL, `{"relays":[`+
		`{"node_id":"`+testFixturePeerB1+`","urls":["turn:203.0.113.50:3478?transport=udp","turn:[2001:db8::50]:3478?transport=udp","turns:relay.example.com:443?transport=tcp"]},`+
		`{"node_id":"`+testFixturePeerB2+`","urls":["turn:198.51.100.20:3478?transport=udp"]}]}`)
	for _, session := range []api.NodeStateSession{relay, legacy} {
		got := decodeOffer(t, fetchOffer(t, ts.URL, session.SessionID))
		want := wantOffer(t, srv, session.SessionID, session.ExpiresAt, bridges...)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("offer of %s = %+v, want %+v", session.SessionID, got, want)
		}
		if len(got.Relays) == 2 && got.Relays[0].Credential == got.Relays[1].Credential {
			t.Errorf("both entries of the offer of %s carry one credential, want one of its own each", session.SessionID)
		}
	}
	if want := "1:" + strconv.FormatInt(relay.ExpiresAt.Unix(), 10) + ":" + testRelaySessionID + ":" + testMockNodeID; wantOffer(t, srv, relay.SessionID, relay.ExpiresAt, bridges[0]).Relays[0].Username != want {
		t.Errorf("the username names the expiry, the session and the target otherwise than %s", want)
	}
	if a := getAssertions(t, ts.URL); a.DesktopRelaysFetchCount != 3 {
		t.Errorf("desktop_relays_fetch_count = %d, want 3", a.DesktopRelaysFetchCount)
	}
}

// TestDesktopRelays_Refusals covers the answers that offer nothing, in the
// control plane's order: the path before the session id, the zero UUID before
// the session, and the session's kind before its liveness.
func TestDesktopRelays_Refusals(t *testing.T) {
	_, ts := newTestServer(t)
	expired := sessionOfKind("sess-expired", api.SessionKindDesktop)
	expired.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	expiredSSH := sessionOfKind("sess-expired-ssh", api.SessionKindSSH)
	expiredSSH.ExpiresAt = expired.ExpiresAt
	configureSessions(t, ts.URL, sessionOfKind("sess-drained", api.SessionKindDesktop), sessionOfKind("sess-drained-ssh", api.SessionKindSSH))
	configureSessions(t, ts.URL,
		expired, expiredSSH,
		sessionOfKind("sess-ssh", api.SessionKindSSH), sessionOfKind("sess-k8s", api.SessionKindK8s), stateSession("sess-tcp", 22),
		sessionOfKind("sess-live", api.SessionKindDesktop), sessionOfKind("00000000-0000-0000-0000-000000000000", api.SessionKindDesktop))
	configureDesktopRelays(t, ts.URL, `{"relays":[{"node_id":"`+testFixturePeerB1+`","urls":["turn:203.0.113.50:3478?transport=udp"]}]}`)

	tests := []struct {
		name, url  string
		wantStatus int
		wantCode   string
	}{
		{"the zero UUID", desktopRelaysURL(ts.URL, "00000000-0000-0000-0000-000000000000"), http.StatusBadRequest, "invalid_session_id"},
		{"a session never configured", desktopRelaysURL(ts.URL, "sess-never"), http.StatusNotFound, "session_not_found"},
		{"an ssh session", desktopRelaysURL(ts.URL, "sess-ssh"), http.StatusNotFound, "session_not_found"},
		{"a k8s session", desktopRelaysURL(ts.URL, "sess-k8s"), http.StatusNotFound, "session_not_found"},
		{"a tcp session", desktopRelaysURL(ts.URL, "sess-tcp"), http.StatusNotFound, "session_not_found"},
		{"a drained ssh session", desktopRelaysURL(ts.URL, "sess-drained-ssh"), http.StatusNotFound, "session_not_found"},
		{"an expired ssh session", desktopRelaysURL(ts.URL, "sess-expired-ssh"), http.StatusNotFound, "session_not_found"},
		{"an expired desktop session", desktopRelaysURL(ts.URL, "sess-expired"), http.StatusConflict, "session_already_revoked"},
		{"a drained desktop session", desktopRelaysURL(ts.URL, "sess-drained"), http.StatusConflict, "session_already_revoked"},
		{"another node's path", ts.URL + "/v1/nodes/0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff/sessions/sess-live/desktop-relays",
			http.StatusForbidden, "node_id_mismatch"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := doRequest(t, http.MethodGet, tt.url, "")
			defer resp.Body.Close()
			if got := resp.Header.Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
			assertProblem(t, resp, tt.wantStatus, tt.wantCode)
		})
	}
	// Every fetch counts, the refused ones included.
	if a := getAssertions(t, ts.URL); a.DesktopRelaysFetchCount != int64(len(tests)) {
		t.Errorf("desktop_relays_fetch_count = %d, want %d", a.DesktopRelaysFetchCount, len(tests))
	}
	// The live session still gets its offer.
	if got := decodeOffer(t, fetchOffer(t, ts.URL, "sess-live")); len(got.Relays) != 1 {
		t.Errorf("offer of the live session = %+v, want one entry", got)
	}
}

// The bearer gate refuses a fetch before the route counts it.
func TestDesktopRelays_RequiresBearer(t *testing.T) {
	srv := mockapi.New()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	configureSessions(t, ts.URL, sessionOfKind("sess-live", api.SessionKindDesktop))

	resp := doRequest(t, http.MethodGet, desktopRelaysURL(ts.URL, "sess-live"), "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
	}
	if a := srv.Assertions(); a.DesktopRelaysFetchCount != 0 || a.UnauthorizedCount != 1 {
		t.Errorf("desktop_relays_fetch_count = %d, unauthorized_count = %d, want 0 and 1", a.DesktopRelaysFetchCount, a.UnauthorizedCount)
	}
}

// The offer decodes through plexd's own client: none by default, the
// configured bridges with their credentials, and a refusal as the APIError a
// node classifies.
func TestDesktopRelays_ServesTheAgentsClient(t *testing.T) {
	srv := mockapi.New()
	gated := httptest.NewServer(srv.Handler())
	t.Cleanup(gated.Close)
	cp, err := api.NewControlPlane(api.Config{BaseURL: gated.URL}, "e2e", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("NewControlPlane: %v", err)
	}
	cp.SetAuthToken(srv.BearerEnvelope())
	session := sessionOfKind(testRelaySessionID, api.SessionKindDesktop)
	configureSessions(t, gated.URL, session)

	offer, err := cp.FetchDesktopRelays(t.Context(), testMockNodeID, testRelaySessionID)
	if err != nil {
		t.Fatalf("FetchDesktopRelays: %v", err)
	}
	if offer.Relays == nil || len(offer.Relays) != 0 {
		t.Errorf("default offer = %#v, want an empty one", offer.Relays)
	}

	bridge := api.DesktopRelayOffer{NodeID: testFixturePeerB1, URLs: []string{"turn:203.0.113.50:3478?transport=udp", "turns:relay.example.com:443?transport=tcp"}}
	configureDesktopRelays(t, gated.URL, `{"relays":[{"node_id":"`+testFixturePeerB1+
		`","urls":["turn:203.0.113.50:3478?transport=udp","turns:relay.example.com:443?transport=tcp"]}]}`)
	offer, err = cp.FetchDesktopRelays(t.Context(), testMockNodeID, testRelaySessionID)
	if err != nil {
		t.Fatalf("FetchDesktopRelays: %v", err)
	}
	// Compare the credentials apart, so a failure prints none of them.
	want := wantOffer(t, srv, testRelaySessionID, session.ExpiresAt, bridge)
	if len(offer.Relays) != 1 || offer.Relays[0].Credential != want.Relays[0].Credential {
		t.Fatalf("offer = %v, want one entry with the derived credential", offer)
	}
	if !reflect.DeepEqual(*offer, want) {
		t.Errorf("offer = %v, want %v", offer, want)
	}

	for _, tt := range []struct {
		name, configure, sid string
		wantStatus           int
		wantCode             string
	}{
		{"a session never configured", "", "sess-never", http.StatusNotFound, "session_not_found"},
		{"an armed 501", `{"status":501,"code":"desktop_relays_not_provisioned","times":1}`, testRelaySessionID,
			http.StatusNotImplemented, "desktop_relays_not_provisioned"},
		{"an armed 500", `{"status":500,"code":"internal","times":1}`, testRelaySessionID, http.StatusInternalServerError, "internal"},
	} {
		if tt.configure != "" {
			configureDesktopRelays(t, gated.URL, tt.configure)
		}
		_, err := cp.FetchDesktopRelays(t.Context(), testMockNodeID, tt.sid)
		var apiErr *api.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != tt.wantStatus || apiErr.Code != tt.wantCode {
			t.Errorf("%s: FetchDesktopRelays error = %v, want an APIError %d %s", tt.name, err, tt.wantStatus, tt.wantCode)
		}
	}
	if a := srv.Assertions(); a.DesktopRelaysFetchCount != 5 || a.UnauthorizedCount != 0 {
		t.Errorf("desktop_relays_fetch_count = %d, unauthorized_count = %d, want 5 and 0", a.DesktopRelaysFetchCount, a.UnauthorizedCount)
	}
}

// fetchAnswer fetches the relay offer at url and returns the status and, for
// a problem answer, its code.
func fetchAnswer(t *testing.T, url string) (int, string) {
	t.Helper()
	resp := doRequest(t, http.MethodGet, url, "")
	defer resp.Body.Close()
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if resp.StatusCode == http.StatusOK {
		return resp.StatusCode, ""
	}
	return resp.StatusCode, problemCode(t, resp)
}

// TestConfigureDesktopRelays_ArmedAnswer covers an armed answer: it answers in
// place of the offer for as many fetches as it was armed for, or for every
// fetch, ahead of the session checks but behind the path's, then the
// configured bridges are offered again; {} ends it and the bridges with it.
func TestConfigureDesktopRelays_ArmedAnswer(t *testing.T) {
	_, ts := newTestServer(t)
	configureSessions(t, ts.URL, sessionOfKind(testRelaySessionID, api.SessionKindDesktop))
	configureDesktopRelays(t, ts.URL, `{"relays":[{"node_id":"`+testFixturePeerB1+`","urls":["turn:203.0.113.50:3478?transport=udp"]}]}`)
	live := desktopRelaysURL(ts.URL, testRelaySessionID)
	fetches := 0
	expect := func(url string, wantStatus int, wantCode string) {
		t.Helper()
		fetches++
		if status, code := fetchAnswer(t, url); status != wantStatus || code != wantCode {
			t.Errorf("fetch #%d = %d %q, want %d %q", fetches, status, code, wantStatus, wantCode)
		}
	}

	// Twice, as the desktop suite arms it.
	configureDesktopRelays(t, ts.URL, `{"status":500,"code":"internal","times":2}`)
	expect(live, http.StatusInternalServerError, "internal")
	expect(live, http.StatusInternalServerError, "internal")
	expect(live, http.StatusOK, "")
	if got := decodeOffer(t, fetchOffer(t, ts.URL, testRelaySessionID)); len(got.Relays) != 1 {
		t.Errorf("offer after the armed answer = %+v, want the configured entry", got)
	}
	fetches++

	// Ahead of the session checks, behind the path's: another node's path
	// spends none of it.
	configureDesktopRelays(t, ts.URL, `{"status":503,"code":"unavailable","times":2}`)
	expect(ts.URL+"/v1/nodes/0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff/sessions/"+testRelaySessionID+"/desktop-relays",
		http.StatusForbidden, "node_id_mismatch")
	expect(desktopRelaysURL(ts.URL, "sess-never"), http.StatusServiceUnavailable, "unavailable")
	expect(desktopRelaysURL(ts.URL, "00000000-0000-0000-0000-000000000000"), http.StatusServiceUnavailable, "unavailable")
	expect(desktopRelaysURL(ts.URL, "sess-never"), http.StatusNotFound, "session_not_found")

	// For good, without times or with 0, until the next call replaces it.
	configureDesktopRelays(t, ts.URL, `{"status":501,"code":"desktop_relays_not_provisioned"}`)
	for range 3 {
		expect(live, http.StatusNotImplemented, "desktop_relays_not_provisioned")
	}
	configureDesktopRelays(t, ts.URL, `{"status":409,"code":"session_already_revoked","times":0}`)
	for range 3 {
		expect(live, http.StatusConflict, "session_already_revoked")
	}
	// Relays leave an armed answer armed.
	configureDesktopRelays(t, ts.URL, `{"relays":[]}`)
	expect(live, http.StatusConflict, "session_already_revoked")

	configureDesktopRelays(t, ts.URL, `{"relays":[{"node_id":"`+testFixturePeerB2+`","urls":["turn:198.51.100.20:3478?transport=udp"]}]}`)
	configureDesktopRelays(t, ts.URL, `{}`)
	resp := fetchOffer(t, ts.URL, testRelaySessionID)
	fetches++
	if got := decodeOffer(t, resp); len(got.Relays) != 0 {
		t.Errorf("offer after {} = %+v, want none", got)
	}
	if a := getAssertions(t, ts.URL); a.DesktopRelaysFetchCount != int64(fetches) {
		t.Errorf("desktop_relays_fetch_count = %d, want %d", a.DesktopRelaysFetchCount, fetches)
	}
}

func TestConfigureDesktopRelays_Refusals(t *testing.T) {
	_, ts := newTestServer(t)
	configureSessions(t, ts.URL, sessionOfKind(testRelaySessionID, api.SessionKindDesktop))
	const url = "turn:203.0.113.50:3478?transport=udp"
	entry := func(nodeID string, urls ...string) string {
		data, err := json.Marshal(map[string]any{"node_id": nodeID, "urls": urls})
		if err != nil {
			t.Fatalf("marshal entry: %v", err)
		}
		return string(data)
	}
	relays := func(entries ...string) string { return `{"relays":[` + strings.Join(entries, ",") + `]}` }
	configureDesktopRelays(t, ts.URL, relays(entry(testFixturePeerB1, url)))

	for _, body := range []string{
		``,
		`not json`,
		`null`,
		`[]`,
		`{} {}`,
		`{"surprise":true}`,
		`{"relays":null}`,
		`{"status":null}`,
		`{"relays":{}}`,
		relays(entry(testFixturePeerB1, url), entry(testFixturePeerB2, url), entry("0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1", url)),
		relays(entry("bridge-1", url)),
		relays(entry(strings.ToUpper(testFixturePeerB1), url)),
		relays(entry(strings.ReplaceAll(testFixturePeerB1, "-", ""), url)),
		relays(entry("00000000-0000-0000-0000-000000000000", url)),
		relays(entry("", url)),
		relays(entry(testMockNodeID, url)),
		relays(entry(testFixturePeerB1, url), entry(testFixturePeerB1, url)),
		relays(`{"node_id":"` + testFixturePeerB1 + `"}`),
		relays(entry(testFixturePeerB1)),
		relays(entry(testFixturePeerB1, url, url, url, url)),
		relays(entry(testFixturePeerB1, "http://203.0.113.50:3478")),
		relays(entry(testFixturePeerB1, "stun:203.0.113.50:3478")),
		relays(entry(testFixturePeerB1, "turn:")),
		relays(entry(testFixturePeerB1, "")),
		relays(`{"node_id":"` + testFixturePeerB1 + `","urls":["` + url + `"],"username":"x"}`),
		relays(`null`),
		`{"relays":[],"status":500,"code":"internal"}`,
		`{"relays":[],"times":1}`,
		`{"status":200,"code":"ok"}`,
		`{"status":399,"code":"x"}`,
		`{"status":600,"code":"x"}`,
		`{"status":500}`,
		`{"status":500,"code":""}`,
		`{"code":"internal"}`,
		`{"times":2}`,
		`{"status":500,"code":"internal","times":-1}`,
		`{"status":"500","code":"internal"}`,
		`{"status":500,"code":"internal","times":1.5}`,
	} {
		resp := doRequest(t, http.MethodPost, ts.URL+"/test/configure-desktop-relays", body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("configure-desktop-relays %s = %d, want %d", body, resp.StatusCode, http.StatusBadRequest)
		}
	}
	// None of them changed the offer or armed an answer.
	if got := decodeOffer(t, fetchOffer(t, ts.URL, testRelaySessionID)); len(got.Relays) != 1 || got.Relays[0].NodeID != testFixturePeerB1 {
		t.Errorf("offer after the refusals = %+v, want the one configured entry", got)
	}
}

// TestDesktopRelayCredential_Route covers POST /test/desktop-relay-credential:
// a username of the target and session it names, and its credential at the
// bridge it names, derived from the mock's NSK.
func TestDesktopRelayCredential_Route(t *testing.T) {
	srv, ts := newTestServer(t)
	type answer struct {
		Username   string `json:"username"`
		Credential string `json:"credential"`
	}
	post := func(body string) (*http.Response, answer) {
		t.Helper()
		resp := doRequest(t, http.MethodPost, ts.URL+"/test/desktop-relay-credential", body)
		defer resp.Body.Close()
		var got answer
		if resp.StatusCode == http.StatusOK {
			dec := json.NewDecoder(resp.Body)
			dec.DisallowUnknownFields()
			if err := dec.Decode(&got); err != nil {
				t.Fatalf("decode the answer to %s: %v", body, err)
			}
		}
		return resp, got
	}

	// The systemd suite's case: the bridge is the mock's node, the target a
	// mesh peer. A fraction of the expiry is dropped.
	for _, expiresAt := range []string{"2026-12-19T14:13:20Z", "2026-12-19T15:13:20.75+01:00"} {
		body := `{"bridge_node_id":"` + testMockNodeID + `","target_node_id":"` + testFixturePeerB1 +
			`","session_id":"` + vectorSessionID + `","expires_at":"` + expiresAt + `"}`
		resp, got := post(body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status of %s = %d, want %d", body, resp.StatusCode, http.StatusOK)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Errorf("Cache-Control = %q, want no-store", cc)
		}
		wantUsername := "1:1797689600:" + vectorSessionID + ":" + testFixturePeerB1
		wantCredential, err := mockapi.DesktopRelayCredential(srv.NSK(), testMockNodeID, wantUsername)
		if err != nil {
			t.Fatalf("DesktopRelayCredential: %v", err)
		}
		if got.Username != wantUsername || got.Credential != wantCredential {
			t.Errorf("answer to %s names username %s, want %s, and another credential than the derived one", body, got.Username, wantUsername)
		}
	}

	const valid = `"bridge_node_id":"` + testFixturePeerB1 + `","target_node_id":"` + testMockNodeID + `","session_id":"` + vectorSessionID + `"`
	for _, body := range []string{
		``,
		`not json`,
		`{` + valid + `,"expires_at":"2026-12-19T14:13:20Z","nsk":"x"}`,
		`{` + valid + `,"expires_at":"2026-12-19T14:13:20Z"} {}`,
		`{` + valid + `}`,
		`{` + valid + `,"expires_at":null}`,
		`{` + valid + `,"expires_at":"tomorrow"}`,
		`{` + valid + `,"expires_at":1797689600}`,
		`{` + valid + `,"expires_at":"1970-01-01T00:00:00Z"}`,
		`{` + valid + `,"expires_at":"1969-12-31T23:59:59Z"}`,
		`{"bridge_node_id":"bridge-1","target_node_id":"` + testMockNodeID + `","session_id":"` + vectorSessionID + `","expires_at":"2026-12-19T14:13:20Z"}`,
		`{"bridge_node_id":"` + testFixturePeerB1 + `","target_node_id":"` + strings.ToUpper(testMockNodeID) + `","session_id":"` + vectorSessionID + `","expires_at":"2026-12-19T14:13:20Z"}`,
		`{"bridge_node_id":"` + testFixturePeerB1 + `","target_node_id":"` + testMockNodeID + `","session_id":"desktop-x11-picture","expires_at":"2026-12-19T14:13:20Z"}`,
		`{"bridge_node_id":"` + testFixturePeerB1 + `","target_node_id":"` + testMockNodeID + `","session_id":"00000000-0000-0000-0000-000000000000","expires_at":"2026-12-19T14:13:20Z"}`,
		`{"target_node_id":"` + testMockNodeID + `","session_id":"` + vectorSessionID + `","expires_at":"2026-12-19T14:13:20Z"}`,
	} {
		if resp, _ := post(body); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("status of %s = %d, want %d", body, resp.StatusCode, http.StatusBadRequest)
		}
	}
}

// ---------------------------------------------------------------------------
// Time server
// ---------------------------------------------------------------------------

const (
	timeServerStatusPath = "/v1/nodes/" + testMockNodeID + "/time-server-status"
	// timeServerStatusContractExample is the report the agent contract shows.
	timeServerStatusContractExample = `{"state":"serving"}`
)

// TestStateTimeServer pins how the pull carries the time_server member: a
// fixture without one serves a node without the mark, a configured one is
// served back byte for byte, null and a mark plexd cannot decode included,
// and a signed pull hands it to plexd's client raw.
func TestStateTimeServer(t *testing.T) {
	srv, ts := newTestServer(t)
	cp, _ := signedPullClient(t, srv, ts.URL)
	served := func(t *testing.T) string {
		t.Helper()
		raw, ok := stateEnvelope(t, ts.URL)["time_server"]
		if !ok {
			t.Fatal("envelope missing key \"time_server\"")
		}
		return string(raw)
	}

	t.Run("the default state", func(t *testing.T) {
		if got := served(t); got != `{"serve":false}` {
			t.Errorf("time_server = %s, want {\"serve\":false}", got)
		}
	})
	for _, mark := range []string{`{"serve":true}`, `{"serve":false}`, `null`, `{}`, `"yes"`, `[]`} {
		t.Run("configured as "+mark, func(t *testing.T) {
			configured := stateEnvelope(t, ts.URL)
			configured["time_server"] = json.RawMessage(mark)
			configureStateEnvelope(t, ts.URL, configured)
			if got := served(t); got != mark {
				t.Errorf("time_server = %s, want %s", got, mark)
			}
			snap, err := cp.FetchState(t.Context(), testMockNodeID)
			if err != nil {
				t.Fatalf("FetchState: %v", err)
			}
			if string(snap.TimeServer) != mark {
				t.Errorf("signed pull time_server = %s, want %s", snap.TimeServer, mark)
			}
		})
	}
	t.Run("configured without the member", func(t *testing.T) {
		configured := stateEnvelope(t, ts.URL)
		delete(configured, "time_server")
		configureStateEnvelope(t, ts.URL, configured)
		if got := served(t); got != `{"serve":false}` {
			t.Errorf("time_server = %s, want {\"serve\":false}", got)
		}
	})
}

// TestTimeServerStatus pins the route of the time server status report to
// the control plane's: what it accepts, each refusal with its detail, and
// what it counts and captures.
func TestTimeServerStatus(t *testing.T) {
	const (
		otherNodePath = "/v1/nodes/0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff/time-server-status"
		malformed     = "malformed_time_server_status"
		decodeFailure = "request body is not a valid time server status report; it is one JSON object carrying only state"
		stateFailure  = "state is missing or not one of opted_out, no_ntp_servers, bind_failed, unsynchronised and serving"
	)
	// padded returns the contract's report grown to size bytes with spaces.
	padded := func(size int) string {
		return timeServerStatusContractExample + strings.Repeat(" ", size-len(timeServerStatusContractExample))
	}

	// The mock's default state marks no node, and the route takes the report
	// anyway: a report and the removal of the mark can cross.
	t.Run("accepts each state plexd's client reports", func(t *testing.T) {
		srv := mockapi.New()
		gated := httptest.NewServer(srv.Handler())
		t.Cleanup(gated.Close)
		cp := mockAgentClient(t, srv, gated.URL)
		states := []string{api.TimeServerOptedOut, api.TimeServerNoNTPServers, api.TimeServerBindFailed,
			api.TimeServerUnsynchronised, api.TimeServerServing}
		for _, state := range states {
			receipt, err := cp.ReportTimeServerStatus(t.Context(), testMockNodeID, api.TimeServerStatusRequest{State: state})
			if err != nil {
				t.Fatalf("ReportTimeServerStatus(%s): %v", state, err)
			}
			if age := time.Since(receipt.AcceptedAt); receipt.AcceptedAt.IsZero() || age < 0 || age > time.Minute {
				t.Errorf("accepted_at of %s = %v, want now", state, receipt.AcceptedAt)
			}
			if got, want := string(bytes.TrimSpace(getCapturedBody(t, gated.URL, "time-server-status"))), `{"state":"`+state+`"}`; got != want {
				t.Errorf("captured body = %s, want %s", got, want)
			}
		}
		if a := srv.Assertions(); a.TimeServerStatusCount != int64(len(states)) || a.UnauthorizedCount != 0 {
			t.Errorf("time_server_status_count = %d, unauthorized_count = %d, want %d and 0",
				a.TimeServerStatusCount, a.UnauthorizedCount, len(states))
		}
	})

	for _, tt := range []struct {
		name, path, body string
		wantStatus       int
		wantCode         string
		wantDetail       string
	}{
		{"another node's path", otherNodePath, timeServerStatusContractExample,
			http.StatusForbidden, "node_id_mismatch", "resolved NSK Node id does not match URL path id"},
		{"another node's path with a body over the cap", otherNodePath, padded(4097),
			http.StatusForbidden, "node_id_mismatch", "resolved NSK Node id does not match URL path id"},
		{"a body of 4097 bytes", timeServerStatusPath, padded(4097), http.StatusRequestEntityTooLarge,
			"time_server_status_body_too_large", "request body exceeds the 4096-byte time server status cap"},

		{"an empty body", timeServerStatusPath, ``, http.StatusBadRequest, malformed, decodeFailure},
		{"a body that is no JSON", timeServerStatusPath, `serving`, http.StatusBadRequest, malformed, decodeFailure},
		{"an array", timeServerStatusPath, `["serving"]`, http.StatusBadRequest, malformed, decodeFailure},
		{"an unknown member", timeServerStatusPath, `{"state":"serving","stratum":2}`, http.StatusBadRequest, malformed, decodeFailure},
		{"a state of another JSON type", timeServerStatusPath, `{"state":true}`, http.StatusBadRequest, malformed, decodeFailure},
		{"a second report", timeServerStatusPath, `{"state":"serving"}{"state":"serving"}`, http.StatusBadRequest, malformed, decodeFailure},
		{"a brace after the report", timeServerStatusPath, `{"state":"serving"}}`, http.StatusBadRequest, malformed, decodeFailure},

		{"a null body", timeServerStatusPath, `null`, http.StatusBadRequest, malformed, stateFailure},
		{"no state", timeServerStatusPath, `{}`, http.StatusBadRequest, malformed, stateFailure},
		{"a null state", timeServerStatusPath, `{"state":null}`, http.StatusBadRequest, malformed, stateFailure},
		{"an empty state", timeServerStatusPath, `{"state":""}`, http.StatusBadRequest, malformed, stateFailure},
		{"an unknown state", timeServerStatusPath, `{"state":"stopped"}`, http.StatusBadRequest, malformed, stateFailure},
		{"a state in another case", timeServerStatusPath, `{"state":"Serving"}`, http.StatusBadRequest, malformed, stateFailure},
	} {
		t.Run("refuses "+tt.name, func(t *testing.T) {
			srv, ts := newTestServer(t)
			resp := doRequest(t, http.MethodPut, ts.URL+tt.path, tt.body)
			defer resp.Body.Close()
			var problem struct {
				Code   string `json:"code"`
				Detail string `json:"detail"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			if resp.StatusCode != tt.wantStatus || problem.Code != tt.wantCode || problem.Detail != tt.wantDetail {
				t.Errorf("answer = %d %s %q, want %d %s %q", resp.StatusCode, problem.Code, problem.Detail,
					tt.wantStatus, tt.wantCode, tt.wantDetail)
			}
			if got := resp.Header.Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
			if a := srv.Assertions(); a.TimeServerStatusCount != 0 {
				t.Errorf("time_server_status_count = %d after a refusal, want 0", a.TimeServerStatusCount)
			}
			// A report the mock read whole is captured before it is judged.
			// One it refused before or while reading is not.
			body, captured := srv.LastRequestBody("time-server-status")
			if want := tt.wantStatus == http.StatusBadRequest; captured != want || want && string(body) != tt.body {
				t.Errorf("captured %t with the body %s, want %t with the body sent", captured, body, want)
			}
		})
	}

	t.Run("a body of 4096 bytes is accepted without caching", func(t *testing.T) {
		srv, ts := newTestServer(t)
		resp := doRequest(t, http.MethodPut, ts.URL+timeServerStatusPath, padded(4096))
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
		}
		if got := resp.Header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q, want no-store", got)
		}
		if a := srv.Assertions(); a.TimeServerStatusCount != 1 {
			t.Errorf("time_server_status_count = %d, want 1", a.TimeServerStatusCount)
		}
	})

	t.Run("requires the bearer envelope", func(t *testing.T) {
		srv := mockapi.New()
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)
		resp := doRequest(t, http.MethodPut, ts.URL+timeServerStatusPath, timeServerStatusContractExample)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
		}
		if a := srv.Assertions(); a.TimeServerStatusCount != 0 {
			t.Errorf("time_server_status_count = %d without the bearer envelope, want 0", a.TimeServerStatusCount)
		}
	})

	t.Run("answers other methods with 405", func(t *testing.T) {
		_, ts := newTestServer(t)
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
			resp := doRequest(t, method, ts.URL+timeServerStatusPath, "")
			resp.Body.Close()
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("%s status = %d, want %d", method, resp.StatusCode, http.StatusMethodNotAllowed)
			}
		}
	})
}
