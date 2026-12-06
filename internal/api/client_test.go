package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/proxytest"
	"github.com/plexsphere/plexd/internal/tlstest"
)

// newTestClient creates a ControlPlane client pointed at the given test server.
func newTestClient(t *testing.T, serverURL string) *ControlPlane {
	t.Helper()
	cfg := Config{
		BaseURL: serverURL,
	}
	c, err := NewControlPlane(cfg, "1.2.3", slog.Default())
	if err != nil {
		t.Fatalf("NewControlPlane: %v", err)
	}
	return c
}

func TestClient_AuthHeaderInjected(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL)
	c.SetAuthToken("tok123")

	if err := c.GetJSON(context.Background(), "/v1/health", nil); err != nil {
		t.Fatalf("GetJSON: %v", err)
	}
	if gotAuth != "Bearer tok123" {
		t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer tok123")
	}
}

func TestClient_UserAgentSet(t *testing.T) {
	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL)

	if err := c.GetJSON(context.Background(), "/v1/health", nil); err != nil {
		t.Fatalf("GetJSON: %v", err)
	}
	if gotUA != "plexd/1.2.3" {
		t.Errorf("User-Agent = %q, want %q", gotUA, "plexd/1.2.3")
	}
}

// Only the three observability ingest operations document a request encoding
// other than identity. Every other handler decodes the body as it arrives, so a
// compressed one is read as JSON and refused — which is how a capability
// manifest that crossed the threshold drew a 400 naming the gzip magic byte.
func TestClient_DoesNotGzipOrdinaryRequests(t *testing.T) {
	var gotEncoding string
	var gotBody []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEncoding = r.Header.Get("Content-Encoding")
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL)

	// Comfortably past gzipThreshold: the old client compressed this.
	largePayload := map[string]string{"data": strings.Repeat("x", 2048)}

	var result map[string]bool
	if err := c.PostJSON(context.Background(), "/v1/test", largePayload, &result); err != nil {
		t.Fatalf("PostJSON: %v", err)
	}

	if gotEncoding != "" {
		t.Errorf("Content-Encoding = %q, want none on an ordinary operation", gotEncoding)
	}
	// The body has to arrive as plain JSON, not as bytes that merely decompress
	// to it: the receiving handler does no inflating.
	var decoded map[string]string
	if err := json.Unmarshal(gotBody, &decoded); err != nil {
		t.Fatalf("body is not plain JSON: %v", err)
	}
	if len(decoded["data"]) != 2048 {
		t.Errorf("data length = %d, want 2048", len(decoded["data"]))
	}
}

// The ingest operations are the ones whose contract accepts gzip, and a
// telemetry batch is exactly where compression is worth having.
func TestClient_GzipsIngestRequests(t *testing.T) {
	var gotEncoding string
	var gotBody []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEncoding = r.Header.Get("Content-Encoding")
		if gotEncoding == "gzip" {
			gr, err := gzip.NewReader(r.Body)
			if err != nil {
				t.Fatalf("gzip.NewReader: %v", err)
			}
			defer gr.Close()
			gotBody, _ = io.ReadAll(gr)
		} else {
			gotBody, _ = io.ReadAll(r.Body)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"accepted_at":"2026-01-01T00:00:00Z","records":1}`))
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL)

	samples := []MetricSample{{
		Group:     "system",
		Name:      "cpu",
		Value:     1,
		Timestamp: time.Now().UTC(),
		Labels:    map[string]string{"pad": strings.Repeat("x", 2048)},
	}}
	if _, err := c.ReportMetrics(context.Background(), "n1", samples); err != nil {
		t.Fatalf("ReportMetrics: %v", err)
	}

	if gotEncoding != "gzip" {
		t.Errorf("Content-Encoding = %q, want gzip on an ingest operation", gotEncoding)
	}
	if !bytes.Contains(gotBody, []byte(`"cpu"`)) {
		t.Errorf("inflated body does not carry the sample: %s", gotBody)
	}
}

func TestClient_SmallBodyNotCompressed(t *testing.T) {
	var gotEncoding string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEncoding = r.Header.Get("Content-Encoding")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL)

	smallPayload := map[string]string{"key": "val"}

	var result map[string]bool
	if err := c.PostJSON(context.Background(), "/v1/test", smallPayload, &result); err != nil {
		t.Fatalf("PostJSON: %v", err)
	}

	if gotEncoding != "" {
		t.Errorf("Content-Encoding = %q, want empty (no compression)", gotEncoding)
	}
}

func TestClient_GzipResponseDecompression(t *testing.T) {
	type testResp struct {
		Message string `json:"message"`
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload, _ := json.Marshal(testResp{Message: "hello-gzip"})

		var buf strings.Builder
		gw := gzip.NewWriter(&buf)
		_, _ = gw.Write(payload)
		_ = gw.Close()

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, buf.String())
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL)

	var result testResp
	if err := c.GetJSON(context.Background(), "/v1/test", &result); err != nil {
		t.Fatalf("GetJSON: %v", err)
	}

	if result.Message != "hello-gzip" {
		t.Errorf("Message = %q, want %q", result.Message, "hello-gzip")
	}
}

func TestClient_ErrorPropagation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("not allowed"))
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL)

	err := c.GetJSON(context.Background(), "/v1/health", nil)
	if err == nil {
		t.Fatal("expected error, got nil")
	}

	if !errors.Is(err, ErrUnauthorized) {
		t.Errorf("errors.Is(err, ErrUnauthorized) = false; err = %v", err)
	}

	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("errors.As failed")
	}
	if apiErr.StatusCode != 401 {
		t.Errorf("StatusCode = %d, want 401", apiErr.StatusCode)
	}
}

func TestClient_NewControlPlane_ValidatesConfig(t *testing.T) {
	cfg := Config{
		BaseURL: "", // missing required field
	}
	_, err := NewControlPlane(cfg, "1.0.0", slog.Default())
	if err == nil {
		t.Fatal("expected error for empty BaseURL, got nil")
	}
	if !strings.Contains(err.Error(), "BaseURL") {
		t.Errorf("error = %q, want mention of BaseURL", err.Error())
	}
}

func TestClient_NewControlPlane_AppliesDefaults(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := Config{
		BaseURL: srv.URL,
		// Leave timeouts at zero to verify defaults are applied.
	}
	c, err := NewControlPlane(cfg, "0.1.0", slog.Default())
	if err != nil {
		t.Fatalf("NewControlPlane: %v", err)
	}

	// Verify the client works (defaults were applied so timeouts are non-zero).
	if err := c.GetJSON(context.Background(), "/v1/health", nil); err != nil {
		t.Fatalf("GetJSON with defaults: %v", err)
	}

	// Verify the httpClient timeout matches the default.
	if c.httpClient.Timeout != DefaultRequestTimeout {
		t.Errorf("httpClient.Timeout = %v, want %v", c.httpClient.Timeout, DefaultRequestTimeout)
	}
}

// Taking the request timeout off the event stream must leave it on every other
// call, including after a stream has been opened on the same client.
func TestClient_RequestTimeoutStillBoundsBodyRead(t *testing.T) {
	const requestTimeout = 300 * time.Millisecond
	c := newTimeoutTestClient(t, requestTimeout, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if r.URL.Path == "/v1/nodes/n1/events" {
			_, _ = io.WriteString(w, "data: x\n\n")
			return
		}
		_, _ = io.WriteString(w, `{"a":`)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	ctx := backstopContext(t)

	resp, err := c.ConnectSSE(ctx, "n1", "")
	if err != nil {
		t.Fatalf("ConnectSSE: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()

	start := time.Now()
	var out map[string]any
	err = c.GetJSON(ctx, "/v1/health", &out)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("GetJSON error = %v, want the request timeout", err)
	}
	if !strings.Contains(err.Error(), "Client.Timeout") {
		t.Errorf("GetJSON error = %q, want the client's request timeout, not the test's backstop", err)
	}
	if elapsed > 5*time.Second {
		t.Errorf("GetJSON returned after %v, want under 5s", elapsed)
	}
}

func TestClient_SetAuthToken_ThreadSafe(t *testing.T) {
	cfg := Config{
		BaseURL: "https://example.com",
	}
	c, err := NewControlPlane(cfg, "1.0.0", slog.Default())
	if err != nil {
		t.Fatalf("NewControlPlane: %v", err)
	}

	const goroutines = 100
	var wg sync.WaitGroup
	wg.Add(goroutines * 2)

	// Half the goroutines write, half read — run with -race to detect data races.
	for i := range goroutines {
		go func(n int) {
			defer wg.Done()
			c.SetAuthToken("token-" + strings.Repeat("x", n%10))
		}(i)
		go func() {
			defer wg.Done()
			_ = c.getAuthToken()
		}()
	}

	wg.Wait()

	// If we get here without a race detector complaint, the test passes.
	token := c.getAuthToken()
	if token == "" {
		t.Error("expected non-empty token after concurrent writes")
	}
}

// TestClient_BodylessSuccessAccepted verifies that a success status carrying no
// body is treated as success even when the caller passed a non-nil result. RFC
// 9110 makes a response body a SHOULD, not a MUST: a 202 Accepted after a
// durable enqueue and a 204 for an idempotent no-op upsert may both arrive
// empty. Decoding into result must not turn that acknowledgement into an
// "api: decode response: EOF" error that drives a retry of an already-accepted
// request.
func TestClient_BodylessSuccessAccepted(t *testing.T) {
	t.Run("202 empty body via ingest", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusAccepted) // no body
		}))
		defer srv.Close()

		c := newTestClient(t, srv.URL)
		if _, err := c.ReportMetrics(context.Background(), "node-1", []MetricSample{{Group: "g", Name: "n"}}); err != nil {
			t.Fatalf("ReportMetrics() with bodyless 202 = %v, want nil", err)
		}
	})

	t.Run("204 no content via state report", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent) // no body
		}))
		defer srv.Close()

		c := newTestClient(t, srv.URL)
		if _, err := c.PutStateReport(context.Background(), "node-1", "health", NodeStateReportRequest{Value: "{}"}); err != nil {
			t.Fatalf("PutStateReport() with bodyless 204 = %v, want nil", err)
		}
	})
}

// TestClient_TruncatedIngestReceiptAccepted verifies that the tolerance covers
// every receipt a 202 can arrive with, not just an empty one. A body cut short by
// a connection reset yields io.ErrUnexpectedEOF rather than io.EOF; treating that
// as an error would re-send a batch the platform already accepted, and ingest
// carries no idempotency key for the control plane to deduplicate it with.
func TestClient_TruncatedIngestReceiptAccepted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"accepted_at":"2026-07-2`))
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL)
	if _, err := c.ReportMetrics(context.Background(), "node-1", []MetricSample{{Group: "g", Name: "n"}}); err != nil {
		t.Fatalf("ReportMetrics() with a truncated 202 receipt = %v, want nil", err)
	}
}

// TestClient_EmptyBodyOnStateIsError verifies that the ingest tolerance for a
// bodyless 202 does not leak into the state-bearing endpoints. A gateway that
// answers GET /v1/nodes/{id}/state with 200 and Content-Length: 0 must surface
// a decode error: returning a zero-valued snapshot instead would read as
// "no peers desired" and tear down every configured WireGuard peer.
func TestClient_EmptyBodyOnStateIsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK) // no body
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL)
	snap, err := c.FetchState(context.Background(), "node-1")
	if err == nil {
		t.Fatalf("FetchState() with empty 200 body = %+v, nil; want a decode error", snap)
	}
	if !strings.Contains(err.Error(), "decode response") {
		t.Errorf("FetchState() error = %v, want a decode response error", err)
	}
}

// okJSONHandler answers every request with 200 and an empty JSON object.
func okJSONHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "{}")
	})
}

// newCATestClient creates a ControlPlane client for serverURL that trusts the
// certificates in caFile beside the system roots, or the system roots alone
// when caFile is empty.
func newCATestClient(t *testing.T, serverURL, caFile string) *ControlPlane {
	t.Helper()
	c, err := NewControlPlane(Config{BaseURL: serverURL, TLSCAFile: caFile}, "1.2.3", slog.Default())
	if err != nil {
		t.Fatalf("NewControlPlane: %v", err)
	}
	return c
}

// The server sends only a leaf the test CA signed, as a control plane behind a
// private CA does, so the handshake completes only through the file.
func TestClient_TLSCAFileTrustsItsCA(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := ca.Server(t, okJSONHandler())
	c := newCATestClient(t, srv.URL, ca.File())

	if err := c.GetJSON(context.Background(), "/v1/health", nil); err != nil {
		t.Fatalf("GetJSON against a server of the file's CA: %v", err)
	}
}

func TestClient_TLSCAFileRejectsAnotherCA(t *testing.T) {
	ca := tlstest.NewCA(t)
	other := tlstest.NewCA(t)
	srv := other.Server(t, okJSONHandler())
	c := newCATestClient(t, srv.URL, ca.File())

	err := c.GetJSON(context.Background(), "/v1/health", nil)
	if err == nil {
		t.Fatal("GetJSON against a server of another CA = nil, want a verification error")
	}
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		t.Errorf("errors.As(err, x509.UnknownAuthorityError) = false; err = %v", err)
	}
}

// Without the file the test CA is in no trust store the client reads, which
// proves that the test above trusted it through the file alone. The test
// asserts the wrapper only: with no file the macOS platform verifier decides,
// and it reports an untrusted root as a plain x509 error rather than as an
// x509.UnknownAuthorityError.
func TestClient_WithoutTLSCAFileRejectsTheCA(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := ca.Server(t, okJSONHandler())
	c := newCATestClient(t, srv.URL, "")

	err := c.GetJSON(context.Background(), "/v1/health", nil)
	if err == nil {
		t.Fatal("GetJSON without the CA file = nil, want a verification error")
	}
	var verifyErr *tls.CertificateVerificationError
	if !errors.As(err, &verifyErr) {
		t.Errorf("errors.As(err, *tls.CertificateVerificationError) = false; err = %v", err)
	}
}

// The file adds to the system roots instead of replacing them, so a control
// plane that later moves to a publicly trusted certificate keeps working
// without a configuration change.
func TestClient_TLSCAFileKeepsSystemRoots(t *testing.T) {
	caA := tlstest.NewCA(t)
	caB := tlstest.NewCA(t)
	block, _ := pem.Decode(readCAFile(t, caA))
	if block == nil {
		t.Fatal("CA A's file holds no PEM block")
	}
	certA, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse CA A: %v", err)
	}
	// x509.SystemCertPool hands out a new copy on each call and LoadRootCAs
	// appends to the pool it gets, so the stand-in must not share one either.
	stubSystemCertPool(t, func() (*x509.CertPool, error) {
		pool := x509.NewCertPool()
		pool.AddCert(certA)
		return pool, nil
	})

	servers := []struct {
		name string
		srv  *httptest.Server
	}{
		{name: "server of the system root A", srv: caA.Server(t, okJSONHandler())},
		{name: "server of the file's CA B", srv: caB.Server(t, okJSONHandler())},
	}
	for _, s := range servers {
		c := newCATestClient(t, s.srv.URL, caB.File())
		if err := c.GetJSON(context.Background(), "/v1/health", nil); err != nil {
			t.Errorf("GetJSON against the %s: %v", s.name, err)
		}
	}
}

func TestClient_NewControlPlane_MissingTLSCAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing-ca.pem")

	c, err := NewControlPlane(Config{BaseURL: "https://example.com", TLSCAFile: path}, "1.0.0", slog.Default())
	if err == nil {
		t.Fatal("NewControlPlane with a missing CA file = nil error, want one")
	}
	const wantPrefix = "api: config: tls_ca_file: read CA file:"
	if !strings.HasPrefix(err.Error(), wantPrefix) {
		t.Errorf("error = %q, want it to start with %q", err, wantPrefix)
	}
	if c != nil {
		t.Error("NewControlPlane returned a client with the error, want nil")
	}
}

func TestClient_NewControlPlane_LogsCABundle(t *testing.T) {
	const msg = "control plane CA bundle loaded"

	t.Run("file set", func(t *testing.T) {
		ca := tlstest.NewCA(t)
		logs := &logCapture{}
		if _, err := NewControlPlane(Config{BaseURL: "https://example.com", TLSCAFile: ca.File()}, "1.0.0", slog.New(logs)); err != nil {
			t.Fatalf("NewControlPlane: %v", err)
		}
		lines := logs.find(msg)
		if len(lines) != 1 {
			t.Fatalf("got %d lines %q, want 1", len(lines), msg)
		}
		if lines[0].level != slog.LevelInfo {
			t.Errorf("level = %v, want %v", lines[0].level, slog.LevelInfo)
		}
		if got := lines[0].attrs["path"]; got != ca.File() {
			t.Errorf("path = %q, want %q", got, ca.File())
		}
	})

	t.Run("file unset", func(t *testing.T) {
		logs := &logCapture{}
		if _, err := NewControlPlane(Config{BaseURL: "https://example.com"}, "1.0.0", slog.New(logs)); err != nil {
			t.Fatalf("NewControlPlane: %v", err)
		}
		if lines := logs.find(msg); len(lines) != 0 {
			t.Errorf("got %d lines %q without a CA file, want none", len(lines), msg)
		}
	})
}

// emptyInputPin is the SHA-256 of empty input in pin form, which names no
// key.
const emptyInputPin = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="

// joinedCAFile writes the certificates of cas into one CA file.
func joinedCAFile(t *testing.T, cas ...*tlstest.CA) string {
	t.Helper()
	var joined []byte
	for _, ca := range cas {
		data, err := os.ReadFile(ca.File())
		if err != nil {
			t.Fatalf("read CA file: %v", err)
		}
		joined = append(joined, data...)
	}
	path := filepath.Join(t.TempDir(), "cas.pem")
	if err := os.WriteFile(path, joined, 0o600); err != nil {
		t.Fatalf("write CA file: %v", err)
	}
	return path
}

// newPinnedClient creates a client of serverURL that trusts caFile and holds
// pins.
func newPinnedClient(t *testing.T, serverURL, caFile string, pins ...string) *ControlPlane {
	t.Helper()
	return newProxyClient(t, Config{BaseURL: serverURL, TLSCAFile: caFile, PinnedKeys: pins}, discardLogger())
}

func TestControlPlane_PinnedKeys(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := ca.Server(t, okJSONHandler())
	for name, pins := range map[string][]string{
		"the CA's pin":   {ca.Pin()},
		"the leaf's pin": {tlstest.CertPin(srv.TLS.Certificates[0])},
		"no pins":        nil,
	} {
		t.Run(name, func(t *testing.T) {
			if err := getHealth(newPinnedClient(t, srv.URL, ca.File(), pins...)); err != nil {
				t.Errorf("GetJSON = %v, want nil", err)
			}
		})
	}

	t.Run("a pin of no key", func(t *testing.T) {
		err := getHealth(newPinnedClient(t, srv.URL, ca.File(), emptyInputPin))
		if !errors.Is(err, ErrControlPlaneKeyNotPinned) {
			t.Errorf("GetJSON = %v, want ErrControlPlaneKeyNotPinned", err)
		}
	})

	// The server presents a leaf of B and A's certificate after it. A did
	// not sign the leaf, so A is in no verified chain, and its pin matches
	// nothing. B's pin is the control.
	t.Run("a pinned certificate outside the verified chain", func(t *testing.T) {
		a, b := tlstest.NewCA(t), tlstest.NewCA(t)
		srv := httptest.NewUnstartedServer(okJSONHandler())
		srv.TLS = b.ServerTLSConfigWithExtra(t, a)
		srv.StartTLS()
		t.Cleanup(srv.Close)
		caFile := joinedCAFile(t, a, b)

		err := getHealth(newPinnedClient(t, srv.URL, caFile, a.Pin()))
		if !errors.Is(err, ErrControlPlaneKeyNotPinned) {
			t.Errorf("GetJSON with A pinned = %v, want ErrControlPlaneKeyNotPinned", err)
		}
		if err := getHealth(newPinnedClient(t, srv.URL, caFile, b.Pin())); err != nil {
			t.Errorf("GetJSON with B pinned = %v, want nil", err)
		}
	})
}

// The pins hold on route 0 through a proxy, inside an uplink tunnel, on the
// event stream and on a session connection. A pin of no key fails each,
// and the CA's pin is the control.
func TestControlPlane_PinnedKeysOnEveryPath(t *testing.T) {
	ca := tlstest.NewCA(t)
	mux := http.NewServeMux()
	mux.Handle("GET /v1/health", okJSONHandler())
	mux.HandleFunc("GET /v1/nodes/n1/events", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, ": open\n\n")
	})
	mux.HandleFunc("GET /v1/nodes/n1/sessions/s1/connections/c1", func(w http.ResponseWriter, r *http.Request) {
		_ = acceptSessionConn(t, w, r)
	})
	cp := ca.Server(t, mux)

	for _, pinned := range []bool{true, false} {
		pin := ca.Pin()
		check := func(t *testing.T, what string, err error) {
			t.Helper()
			if pinned && err != nil {
				t.Errorf("%s with the CA's pin = %v, want nil", what, err)
			}
			if !pinned && !errors.Is(err, ErrControlPlaneKeyNotPinned) {
				t.Errorf("%s with a pin of no key = %v, want ErrControlPlaneKeyNotPinned", what, err)
			}
		}
		name := "the CA's pin"
		if !pinned {
			pin, name = emptyInputPin, "a pin of no key"
		}
		t.Run(name, func(t *testing.T) {
			t.Run("through a proxy", func(t *testing.T) {
				p := startProxy(t, proxytest.Options{})
				c := newProxyClient(t, Config{
					BaseURL:    cp.URL,
					TLSCAFile:  ca.File(),
					ProxyURL:   "http://" + p.Addr().String(),
					PinnedKeys: []string{pin},
				}, discardLogger())
				dialOnly(c, p.Addr().String())
				check(t, "GetJSON", getHealth(c))
				if got := p.Stats().Tunnels; got != 1 {
					t.Errorf("proxy tunnels = %d, want 1", got)
				}
			})

			t.Run("through an uplink route", func(t *testing.T) {
				rca := tlstest.NewCA(t)
				rigPin := emptyInputPin
				if pinned {
					rigPin = rca.Pin()
				}
				r := newUplinkRigOf(t, rca, Config{PinnedKeys: []string{rigPin}}, okJSONHandler())
				s := r.startStandin(t, proxytest.Options{})
				r.direct.down.Store(true)
				r.c.SetUplinks([]UplinkRoute{s.route(t, uplinkA)})
				err := getHealth(r.c)
				check(t, "GetJSON", err)
				if !pinned {
					if uerr := uplinkErrorOf(t, err); !errors.Is(uerr, ErrControlPlaneKeyNotPinned) {
						t.Errorf("the uplink route's error = %v, want ErrControlPlaneKeyNotPinned", uerr)
					}
				}
				if got := s.front.accepted.Load(); got == 0 {
					t.Error("the uplink route was never dialed")
				}
			})

			t.Run("the event stream", func(t *testing.T) {
				resp, err := newPinnedClient(t, cp.URL, ca.File(), pin).ConnectSSE(context.Background(), "n1", "")
				if err == nil {
					resp.Body.Close()
				}
				check(t, "ConnectSSE", err)
			})

			t.Run("a session connection", func(t *testing.T) {
				conn, err := newPinnedClient(t, cp.URL, ca.File(), pin).OpenSessionConnection(context.Background(), "n1", "s1", "c1")
				if err == nil {
					conn.Close()
				}
				check(t, "OpenSessionConnection", err)
			})
		})
	}
}
