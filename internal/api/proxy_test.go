package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/plexsphere/plexd/internal/proxytest"
	"github.com/plexsphere/plexd/internal/tlstest"
)

const proxyInfo = "control plane reached through an HTTP proxy"

// startProxy runs a CONNECT proxy on a loopback port until the test ends.
func startProxy(t *testing.T, opts proxytest.Options) *proxytest.Proxy {
	t.Helper()
	p, err := proxytest.Listen("127.0.0.1:0", opts)
	if err != nil {
		t.Fatalf("proxytest.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- p.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("proxy: %v", err)
		}
	})
	return p
}

// newProxyClient creates a client from cfg that logs to logger and closes its
// idle connections when the test ends.
func newProxyClient(t *testing.T, cfg Config, logger *slog.Logger) *ControlPlane {
	t.Helper()
	c, err := NewControlPlane(cfg, "1.2.3", logger)
	if err != nil {
		t.Fatalf("NewControlPlane: %v", err)
	}
	t.Cleanup(c.httpClient.CloseIdleConnections)
	return c
}

// trustOnly makes c verify the control plane against ca alone, with Go's own
// verifier. The pool tls_ca_file builds holds the system roots as well, and
// macOS and Windows hand such a pool to the system's verifier, whose cost a
// test that keeps its timeouts short cannot afford.
func trustOnly(t *testing.T, c *ControlPlane, ca *tlstest.CA) {
	t.Helper()
	data, err := os.ReadFile(ca.File())
	if err != nil {
		t.Fatalf("read CA file: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		t.Fatal("the CA file holds no certificate")
	}
	c.transport.TLSClientConfig.RootCAs = pool
}

// dialOnly makes c fail every dial of an address other than addr.
func dialOnly(c *ControlPlane, addr string) {
	dial := c.configured.dialer.dial
	c.configured.dialer.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != addr {
			return nil, fmt.Errorf("test dial: %s is not the proxy", address)
		}
		return dial(ctx, network, address)
	}
}

// getHealth sends one request through c, as GetJSON does, on a connection
// that is closed afterwards, so the next request dials. net/http would
// otherwise hand the connection back to its pool at some point after
// getHealth returned, because it reads the unread answer in the background.
func getHealth(c *ControlPlane) error {
	req, err := c.newRequest(context.Background(), http.MethodGet, "/v1/health", "", nil, false)
	if err != nil {
		return err
	}
	req.Close = true
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	return handleResponse(resp, nil)
}

// hasProxyConnectError reports whether err wraps a *net.OpError with the Op
// net/http gives a failure to reach the proxy.
func hasProxyConnectError(err error) bool {
	for ; err != nil; err = errors.Unwrap(err) {
		if opErr, ok := err.(*net.OpError); ok && opErr.Op == "proxyconnect" {
			return true
		}
	}
	return false
}

// wantNoRecordContains fails when a line of logs holds text in its message or
// in an attribute.
func wantNoRecordContains(t *testing.T, logs *logCapture, text string) {
	t.Helper()
	logs.mu.Lock()
	defer logs.mu.Unlock()
	for _, e := range logs.entries {
		if line := fmt.Sprint(e.msg, e.attrs); strings.Contains(line, text) {
			t.Errorf("logged %q, want no line that holds %q", line, text)
		}
	}
}

// The test asserts the fields, because net/http never sends a loopback target
// to a proxy from the environment: a request against a test server would pass
// with ProxyFromEnvironment too. The client dials the control plane's TLS
// session itself, so DialTLSContext is set, and a request still reaches the
// server directly.
func TestProxy_UnsetLeavesTheTransportDirect(t *testing.T) {
	ca := tlstest.NewCA(t)
	cp := ca.Server(t, okJSONHandler())
	c := newProxyClient(t, Config{BaseURL: cp.URL, TLSCAFile: ca.File()}, discardLogger())

	transport, ok := c.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is %T, want *http.Transport", c.httpClient.Transport)
	}
	if transport.Proxy != nil {
		t.Error("Proxy is set, want nil")
	}
	if transport.OnProxyConnectResponse != nil {
		t.Error("OnProxyConnectResponse is set, want nil")
	}
	if transport.DialTLSContext == nil {
		t.Error("DialTLSContext is nil, want the client's dial")
	}
	if err := getHealth(c); err != nil {
		t.Errorf("GetJSON: %v", err)
	}
	if got, want := c.Path(), (ControlPlanePath{Kind: ControlPlanePathDirect}); got != want {
		t.Errorf("Path() = %+v, want %+v", got, want)
	}
}

// TestControlPlane_Path pins the path the heartbeat reports: direct without
// a proxy, proxy with one, which names neither the proxy's host nor its
// credentials, and an uplink Node by its id alone.
func TestControlPlane_Path(t *testing.T) {
	direct := newProxyClient(t, Config{BaseURL: "https://cp.example"}, discardLogger())
	if got, want := direct.Path(), (ControlPlanePath{Kind: ControlPlanePathDirect}); got != want {
		t.Errorf("Path() without a proxy = %+v, want %+v", got, want)
	}

	proxied := newProxyClient(t, Config{
		BaseURL:  "https://cp.example",
		ProxyURL: "http://user:secret@proxy.example:3128",
	}, discardLogger())
	got := proxied.Path()
	if want := (ControlPlanePath{Kind: ControlPlanePathProxy}); got != want {
		t.Errorf("Path() with a proxy = %+v, want %+v", got, want)
	}
	data, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, leak := range []string{"proxy.example", "secret"} {
		if bytes.Contains(data, []byte(leak)) {
			t.Errorf("the marshaled path %s holds %q", data, leak)
		}
	}

	r := newUplinkRig(t, Config{})
	a := r.startStandin(t, proxytest.Options{Username: uplinkKeyName, Password: uplinkKeySecret})
	r.direct.down.Store(true)
	r.c.SetUplinks([]UplinkRoute{withKey(a.route(t, uplinkA))})
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON through the uplink: %v", err)
	}
	if data, err = json.Marshal(r.c.Path()); err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if want := `{"kind":"uplink","uplink_node_id":"` + uplinkA + `"}`; string(data) != want {
		t.Errorf("the marshaled uplink path = %s, want %s", data, want)
	}
}

func TestProxy_EveryConnectionGoesThroughTheProxy(t *testing.T) {
	ca := tlstest.NewCA(t)
	mux := http.NewServeMux()
	mux.Handle("POST /v1/register", okJSONHandler())
	mux.Handle("POST /v1/nodes/n1/heartbeat", okJSONHandler())
	mux.Handle("GET /v1/nodes/n1/state", okJSONHandler())
	mux.HandleFunc("GET /v1/nodes/n1/events", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, ": open\n\n")
	})
	mux.HandleFunc("GET /v1/nodes/n1/sessions/s1/connections/c1", func(w http.ResponseWriter, r *http.Request) {
		if ws := acceptSessionConn(t, w, r); ws != nil {
			conn := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
			_, _ = io.Copy(conn, conn)
		}
	})
	cp := ca.Server(t, mux)

	output := []byte("captured output")
	var uploaded atomic.Bool
	store := ca.Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		uploaded.Store(err == nil && r.Method == http.MethodPut && bytes.Equal(body, output))
		w.WriteHeader(http.StatusOK)
	}))

	p := startProxy(t, proxytest.Options{})
	c := newProxyClient(t, Config{
		BaseURL:   cp.URL,
		TLSCAFile: ca.File(),
		ProxyURL:  "http://" + p.Addr().String(),
	}, discardLogger())
	dialOnly(c, p.Addr().String())
	c.SetAuthToken("test-token")

	ctx := context.Background()
	if _, err := c.Register(ctx, RegisterRequest{}); err != nil {
		t.Errorf("Register: %v", err)
	}
	if _, err := c.Heartbeat(ctx, "n1", HeartbeatRequest{}); err != nil {
		t.Errorf("Heartbeat: %v", err)
	}
	if _, err := c.FetchState(ctx, "n1"); err != nil {
		t.Errorf("FetchState: %v", err)
	}
	if resp, err := c.ConnectSSE(ctx, "n1", ""); err != nil {
		t.Errorf("ConnectSSE: %v", err)
	} else {
		resp.Body.Close()
	}
	if err := c.UploadExecutionOutput(ctx, store.URL+"/output?signature=s", output); err != nil {
		t.Errorf("UploadExecutionOutput: %v", err)
	} else if !uploaded.Load() {
		t.Error("the second server did not receive the output as a PUT")
	}

	conn := openTestSessionConn(t, c)
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write to the session connection: %v", err)
	}
	echoed := make([]byte, 4)
	if _, err := io.ReadFull(conn, echoed); err != nil || string(echoed) != "ping" {
		t.Errorf("session connection returned %q (%v), want ping", echoed, err)
	}

	want := []string{cp.Listener.Addr().String(), store.Listener.Addr().String()}
	slices.Sort(want)
	if got := p.Stats().Targets; !slices.Equal(got, want) {
		t.Errorf("proxy targets = %q, want %q", got, want)
	}
}

func TestProxy_EventStreamOutlivesTheRequestTimeout(t *testing.T) {
	const event = "data: late\n"
	ca := tlstest.NewCA(t)
	cp := ca.Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-time.After(600 * time.Millisecond):
			_, _ = io.WriteString(w, event+"\n")
		case <-r.Context().Done():
		}
	}))
	p := startProxy(t, proxytest.Options{})
	// The request timeout is kept short, so the client verifies with Go's
	// own verifier on every platform (see trustOnly).
	c := newProxyClient(t, Config{
		BaseURL:        cp.URL,
		TLSCAFile:      ca.File(),
		ProxyURL:       "http://" + p.Addr().String(),
		RequestTimeout: 200 * time.Millisecond,
	}, discardLogger())
	trustOnly(t, c, ca)

	resp, err := c.ConnectSSE(context.Background(), "n1", "")
	if err != nil {
		t.Fatalf("ConnectSSE: %v", err)
	}
	defer resp.Body.Close()
	if got, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil || got != event {
		t.Errorf("read %q (%v) from the stream, want %q", got, err, event)
	}
	if got := p.Stats().Tunnels; got != 1 {
		t.Errorf("tunnels = %d, want 1", got)
	}
}

func TestProxy_SendsTheURLCredentials(t *testing.T) {
	ca := tlstest.NewCA(t)
	cp := ca.Server(t, okJSONHandler())
	p := startProxy(t, proxytest.Options{Username: "u", Password: "p"})
	c := newProxyClient(t, Config{
		BaseURL:   cp.URL,
		TLSCAFile: ca.File(),
		ProxyURL:  "http://u:p@" + p.Addr().String(),
	}, discardLogger())

	if err := getHealth(c); err != nil {
		t.Fatalf("GetJSON through the proxy: %v", err)
	}
	if got := p.Stats(); got.Tunnels != 1 || got.RefusedAuth != 0 {
		t.Errorf("stats = %+v, want 1 tunnel and no refused credentials", got)
	}
}

func TestProxy_PasswordFileReplacesTheURLPassword(t *testing.T) {
	ca := tlstest.NewCA(t)
	cp := ca.Server(t, okJSONHandler())
	p := startProxy(t, proxytest.Options{Username: "u", Password: "p"})

	for _, content := range []string{"p\n", "p\r\n"} {
		c := newProxyClient(t, Config{
			BaseURL:           cp.URL,
			TLSCAFile:         ca.File(),
			ProxyURL:          "http://u:wrong@" + p.Addr().String(),
			ProxyPasswordFile: writeCAFixture(t, "proxy-password", []byte(content)),
		}, discardLogger())
		if err := getHealth(c); err != nil {
			t.Errorf("GetJSON with the password file %q: %v", content, err)
		}
	}
	if got := p.Stats(); got.Tunnels != 2 || got.RefusedAuth != 0 {
		t.Errorf("stats = %+v, want 2 tunnels and no refused credentials", got)
	}
}

func TestProxy_NewControlPlane_MissingPasswordFile(t *testing.T) {
	_, err := NewControlPlane(Config{
		BaseURL:           "https://cp.example",
		ProxyURL:          "http://u@proxy.example",
		ProxyPasswordFile: filepath.Join(t.TempDir(), "missing"),
	}, "1.2.3", discardLogger())
	if err == nil {
		t.Fatal("NewControlPlane with a missing password file = nil error, want one")
	}
	const wantPrefix = "api: config: proxy_password_file: read password file: "
	if !strings.HasPrefix(err.Error(), wantPrefix) {
		t.Errorf("error = %q, want it to start with %q", err, wantPrefix)
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("errors.Is(err, os.ErrNotExist) = false; err = %v", err)
	}
}

func TestProxy_NewControlPlane_EmptyPasswordFile(t *testing.T) {
	path := writeCAFixture(t, "proxy-password", []byte("\n"))
	_, err := NewControlPlane(Config{
		BaseURL:           "https://cp.example",
		ProxyURL:          "http://u@proxy.example",
		ProxyPasswordFile: path,
	}, "1.2.3", discardLogger())
	if want := "api: config: proxy_password_file: " + path + " is empty"; err == nil || err.Error() != want {
		t.Errorf("error = %v, want %q", err, want)
	}
}

func TestProxy_RefusedConnectIsAProxyConnectError(t *testing.T) {
	const password = "hunter2"
	tests := []struct {
		name       string
		opts       proxytest.Options
		status     int
		statusText string
	}{
		{"wrong credentials", proxytest.Options{Username: "u", Password: "another"}, 407, "407 Proxy Authentication Required"},
		{"another target", proxytest.Options{Target: "cp.example:443"}, 403, "403 Forbidden"},
	}
	calls := []struct {
		name string
		call func(*ControlPlane) error
	}{
		{"GetJSON", getHealth},
		{"ConnectSSE", func(c *ControlPlane) error {
			resp, err := c.ConnectSSE(context.Background(), "n1", "")
			if err == nil {
				resp.Body.Close()
			}
			return err
		}},
		{"OpenSessionConnection", func(c *ControlPlane) error {
			conn, err := c.OpenSessionConnection(context.Background(), "n1", "s1", "c1")
			if err == nil {
				conn.Close()
			}
			return err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ca := tlstest.NewCA(t)
			var reached atomic.Int64
			cp := ca.Server(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
			target := cp.Listener.Addr().String()
			p := startProxy(t, tt.opts)
			addr := p.Addr().String()
			c := newProxyClient(t, Config{
				BaseURL:   cp.URL,
				TLSCAFile: ca.File(),
				ProxyURL:  "http://u:" + password + "@" + addr,
			}, discardLogger())

			for _, call := range calls {
				err := call.call(c)
				var proxyErr *ProxyConnectError
				if !errors.As(err, &proxyErr) {
					t.Errorf("%s: error = %v, want a *ProxyConnectError", call.name, err)
					continue
				}
				if want := (ProxyConnectError{Proxy: addr, Target: target, StatusCode: tt.status}); *proxyErr != want {
					t.Errorf("%s: error = %+v, want %+v", call.name, *proxyErr, want)
				}
				if want := "api: proxy " + addr + " refused CONNECT to " + target + ": " + tt.statusText; proxyErr.Error() != want {
					t.Errorf("%s: text = %q, want %q", call.name, proxyErr, want)
				}
				var apiErr *APIError
				if errors.As(err, &apiErr) {
					t.Errorf("%s: error holds the *APIError %v, want none", call.name, apiErr)
				}
				if strings.Contains(err.Error(), password) {
					t.Errorf("%s: error %q holds the password", call.name, err)
				}
			}
			if n := reached.Load(); n != 0 {
				t.Errorf("the control plane served %d requests, want none", n)
			}
		})
	}
}

func TestProxy_UnreachableProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	c := newProxyClient(t, Config{BaseURL: "https://cp.example", ProxyURL: "http://" + addr}, discardLogger())

	err = getHealth(c)
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Op != "proxyconnect" {
		t.Errorf("error = %v, want a *net.OpError with Op proxyconnect", err)
	}
}

// The proxy's leaf and the control plane's are signed by different CAs, so the
// request succeeds only when each file vouches for its own side.
func TestProxy_TLSProxyTrustsItsCAFile(t *testing.T) {
	caA, caB := tlstest.NewCA(t), tlstest.NewCA(t)
	cp := caA.Server(t, okJSONHandler())
	p := startProxy(t, proxytest.Options{TLS: caB.ServerTLSConfig(t)})
	logs := &logCapture{}
	c := newProxyClient(t, Config{
		BaseURL:     cp.URL,
		TLSCAFile:   caA.File(),
		ProxyURL:    "https://" + p.Addr().String(),
		ProxyCAFile: caB.File(),
	}, slog.New(logs))

	if err := getHealth(c); err != nil {
		t.Fatalf("GetJSON through the https proxy: %v", err)
	}
	if got := p.Stats().Tunnels; got != 1 {
		t.Errorf("tunnels = %d, want 1", got)
	}
	if lines := logs.find(proxyInfo); len(lines) != 1 || lines[0].attrs["proxy_ca_file"] != caB.File() {
		t.Errorf("lines %q = %v, want one with proxy_ca_file=%s", proxyInfo, lines, caB.File())
	}
}

func TestProxy_TLSProxyRejectsTheControlPlaneCA(t *testing.T) {
	ca := tlstest.NewCA(t)
	cp := ca.Server(t, okJSONHandler())
	p := startProxy(t, proxytest.Options{TLS: ca.ServerTLSConfig(t)})
	c := newProxyClient(t, Config{
		BaseURL:   cp.URL,
		TLSCAFile: ca.File(),
		ProxyURL:  "https://" + p.Addr().String(),
	}, discardLogger())

	err := getHealth(c)
	var verifyErr *tls.CertificateVerificationError
	if !errors.As(err, &verifyErr) {
		t.Errorf("error = %v, want a *tls.CertificateVerificationError", err)
	}
	if !hasProxyConnectError(err) {
		t.Errorf("error = %v, want a *net.OpError with Op proxyconnect", err)
	}
	if got := p.Stats().Tunnels; got != 0 {
		t.Errorf("tunnels = %d, want 0", got)
	}
}

func TestProxy_ControlPlaneRejectsTheProxyCA(t *testing.T) {
	ca := tlstest.NewCA(t)
	cp := ca.Server(t, okJSONHandler())
	p := startProxy(t, proxytest.Options{TLS: ca.ServerTLSConfig(t)})
	c := newProxyClient(t, Config{
		BaseURL:     cp.URL,
		ProxyURL:    "https://" + p.Addr().String(),
		ProxyCAFile: ca.File(),
	}, discardLogger())

	err := getHealth(c)
	var verifyErr *tls.CertificateVerificationError
	if !errors.As(err, &verifyErr) {
		t.Errorf("error = %v, want a *tls.CertificateVerificationError", err)
	}
	if hasProxyConnectError(err) {
		t.Errorf("error = %v, want none with Op proxyconnect: the proxy was trusted", err)
	}
	if got := p.Stats().Tunnels; got != 1 {
		t.Errorf("tunnels = %d, want 1", got)
	}
}

// Without verification of the control plane the proxy would hold its TLS
// session, so no client is built, and the proxy sees no request.
func TestProxy_SkipVerifyIsRefused(t *testing.T) {
	p := startProxy(t, proxytest.Options{TLS: tlstest.NewCA(t).ServerTLSConfig(t)})
	_, err := NewControlPlane(Config{
		BaseURL:               "https://cp.example",
		TLSInsecureSkipVerify: true,
		ProxyURL:              "https://" + p.Addr().String(),
	}, "1.2.3", discardLogger())
	const want = "api: config: tls_insecure_skip_verify cannot be used with proxy_url"
	if err == nil || err.Error() != want {
		t.Errorf("NewControlPlane = %v, want %q", err, want)
	}
	if got := p.Stats(); got.Tunnels+got.RefusedAuth+got.RefusedTarget+got.OtherRequests != 0 {
		t.Errorf("proxy stats = %+v, want no request", got)
	}
}

func TestProxy_NewControlPlane_MissingProxyCAFile(t *testing.T) {
	newClient := func(caFile string) error {
		_, err := NewControlPlane(Config{
			BaseURL:     "https://cp.example",
			ProxyURL:    "https://proxy.example",
			ProxyCAFile: caFile,
		}, "1.2.3", discardLogger())
		return err
	}

	err := newClient(filepath.Join(t.TempDir(), "missing.pem"))
	const wantPrefix = "api: config: proxy_ca_file: read CA file: "
	if err == nil || !strings.HasPrefix(err.Error(), wantPrefix) {
		t.Errorf("missing file: error = %v, want it to start with %q", err, wantPrefix)
	}

	path := writeCAFixture(t, "no-certificate.pem", []byte("not a certificate\n"))
	err = newClient(path)
	if want := "api: config: proxy_ca_file: no certificate found in CA file " + path; err == nil || err.Error() != want {
		t.Errorf("file without a certificate: error = %v, want %q", err, want)
	}
}

func TestProxy_LogsTheProxyWithoutItsPassword(t *testing.T) {
	logs := &logCapture{}
	c := newProxyClient(t, Config{
		BaseURL:  "https://cp.example",
		ProxyURL: "http://u:hunter2@proxy.example:3128",
	}, slog.New(logs))

	lines := logs.find(proxyInfo)
	if len(lines) != 1 {
		t.Fatalf("got %d lines %q, want 1", len(lines), proxyInfo)
	}
	if lines[0].level != slog.LevelInfo {
		t.Errorf("level = %v, want %v", lines[0].level, slog.LevelInfo)
	}
	if got, want := lines[0].attrs["proxy"], "http://u:xxxxx@proxy.example:3128"; got != want {
		t.Errorf("proxy = %q, want %q", got, want)
	}
	if got, ok := lines[0].attrs["proxy_ca_file"]; ok {
		t.Errorf("proxy_ca_file = %q without a CA file, want no such key", got)
	}

	p := startProxy(t, proxytest.Options{Username: "u", Password: "another"})
	c.configured.dialer.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, p.Addr().String())
	}
	var proxyErr *ProxyConnectError
	if err := getHealth(c); !errors.As(err, &proxyErr) {
		t.Errorf("error = %v, want a *ProxyConnectError", err)
	}
	wantNoRecordContains(t, logs, "hunter2")
}

func TestRedactProxyURL(t *testing.T) {
	tests := []struct{ raw, want string }{
		{"", ""},
		{"http://proxy.example:3128", "http://proxy.example:3128"},
		{"http://u:p@proxy.example", "http://u:xxxxx@proxy.example"},
		{"http://u:p@proxy.example:31 28", "[REDACTED]"},
	}
	for _, tt := range tests {
		if got := RedactProxyURL(tt.raw); got != tt.want {
			t.Errorf("RedactProxyURL(%q) = %q, want %q", tt.raw, got, tt.want)
		}
	}
}

// serverNames records the TLS server names that clients send to a server.
type serverNames struct {
	mu    sync.Mutex
	names []string
}

// record makes cfg add the server name of every handshake to s.
func (s *serverNames) record(cfg *tls.Config) {
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.names = append(s.names, hello.ServerName)
		return nil, nil
	}
}

// get returns the server names recorded so far.
func (s *serverNames) get() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.names)
}

// The second request reaches the proxy at its last address, once its name does
// not resolve, and the line about it names the proxy. An https proxy is dialed
// the same way, and both handshakes are for the proxy's name. The control plane
// is at an IP address, which is never sent as a server name.
func TestProxy_DialFallbackKeepsTheProxyReachable(t *testing.T) {
	tests := []struct {
		scheme, host    string
		wantServerNames []string
	}{
		{scheme: "http", host: "proxy.test"},
		{scheme: "https", host: "localhost", wantServerNames: []string{"localhost", "localhost"}},
	}
	for _, tt := range tests {
		t.Run(tt.scheme, func(t *testing.T) {
			ca := tlstest.NewCA(t)
			cp := ca.Server(t, okJSONHandler())
			var (
				opts  proxytest.Options
				names serverNames
			)
			cfg := Config{BaseURL: cp.URL, TLSCAFile: ca.File()}
			if tt.scheme == "https" {
				opts.TLS = ca.ServerTLSConfig(t)
				names.record(opts.TLS)
				cfg.ProxyCAFile = ca.File()
			}
			p := startProxy(t, opts)
			addr := p.Addr().String()
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				t.Fatal(err)
			}
			named := net.JoinHostPort(tt.host, port)
			cfg.ProxyURL = tt.scheme + "://" + named
			logs := &logCapture{}
			c := newProxyClient(t, cfg, slog.New(logs))

			var resolves atomic.Bool
			resolves.Store(true)
			c.configured.dialer.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
				switch {
				case address == named && resolves.Load(), address == addr:
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				case address == named:
					return nil, notResolving(tt.host)
				default:
					return nil, fmt.Errorf("test dial: %s is not the proxy", address)
				}
			}

			if err := getHealth(c); err != nil {
				t.Fatalf("first request: %v", err)
			}
			c.httpClient.CloseIdleConnections()
			resolves.Store(false)
			if err := getHealth(c); err != nil {
				t.Fatalf("request after the proxy's name stopped resolving: %v", err)
			}
			if got := p.Stats().Tunnels; got != 2 {
				t.Errorf("tunnels = %d, want 2", got)
			}
			if n := len(logs.find("proxy name does not resolve, dialing its last address")); n != 1 {
				t.Errorf("the fallback line about the proxy's name was logged %d times, want once", n)
			}
			if got := names.get(); !slices.Equal(got, tt.wantServerNames) {
				t.Errorf("server names sent to the proxy = %q, want %q", got, tt.wantServerNames)
			}
		})
	}
}

// net/http dials an internationalized host in its ASCII form, the one a
// certificate names, so the handshake has to ask for that form too. The
// certificate of the test does not name the host, so the request fails after
// the proxy saw the server name.
func TestProxy_TLSProxyServerNameIsASCII(t *testing.T) {
	ca := tlstest.NewCA(t)
	cfg := ca.ServerTLSConfig(t)
	var names serverNames
	names.record(cfg)
	p := startProxy(t, proxytest.Options{TLS: cfg})
	c := newProxyClient(t, Config{
		BaseURL:     "https://cp.example",
		ProxyURL:    "https://b\u00fccher.example:3128",
		ProxyCAFile: ca.File(),
	}, discardLogger())
	var dialed atomic.Value
	c.configured.dialer.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed.Store(address)
		return (&net.Dialer{}).DialContext(ctx, network, p.Addr().String())
	}

	if err := getHealth(c); !hasProxyConnectError(err) {
		t.Errorf("error = %v, want a *net.OpError with Op proxyconnect", err)
	}
	if got, want := dialed.Load(), "xn--bcher-kva.example:3128"; got != want {
		t.Errorf("dialed %v, want %s", got, want)
	}
	if got, want := names.get(), []string{"xn--bcher-kva.example"}; !slices.Equal(got, want) {
		t.Errorf("server names sent to the proxy = %q, want %q", got, want)
	}
}

// net/http detaches a dial from the request that started it, so without a
// bound of its own the handshake with a proxy that never answers would outlive
// its request and hold its connection open.
func TestProxy_TLSHandshakeEndsWithTheRequestTimeout(t *testing.T) {
	ended := make(chan error, 1)
	silent := fakeControlPlaneListener(t, func(conn net.Conn) {
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err := io.Copy(io.Discard, conn)
		ended <- err
	})
	c := newProxyClient(t, Config{
		BaseURL:        "https://cp.example",
		ProxyURL:       "https://" + strings.TrimPrefix(silent, "http://"),
		RequestTimeout: 200 * time.Millisecond,
	}, discardLogger())

	if err := getHealth(c); err == nil {
		t.Fatal("GetJSON through a proxy that never answers = nil, want an error")
	}
	select {
	case err := <-ended:
		if errors.Is(err, os.ErrDeadlineExceeded) {
			t.Error("the connection to the proxy was still open 5s later, want it closed after the request timeout")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the proxy saw no connection")
	}
}
