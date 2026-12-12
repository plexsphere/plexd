package api

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/proxytest"
	"github.com/plexsphere/plexd/internal/tlstest"
)

// releaseAsset is the body the test mirrors serve.
const releaseAsset = "plexd release asset bytes"

// releaseMirror is a TLS mirror of ca that serves releaseAsset at every
// path and records whether a request carried an Authorization header.
type releaseMirror struct {
	srv       *httptest.Server
	requests  atomic.Int64
	sawBearer atomic.Bool
}

func newReleaseMirror(t *testing.T, ca *tlstest.CA) *releaseMirror {
	t.Helper()
	m := &releaseMirror{}
	m.srv = ca.Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.requests.Add(1)
		if r.Header.Get("Authorization") != "" {
			m.sawBearer.Store(true)
		}
		_, _ = io.WriteString(w, releaseAsset)
	}))
	return m
}

// addr returns the host:port of the mirror's listener.
func (m *releaseMirror) addr() string { return m.srv.Listener.Addr().String() }

// readRelease downloads url through c and returns its body.
func readRelease(t *testing.T, c *ControlPlane, url string) (string, error) {
	t.Helper()
	body, err := c.DownloadRelease(context.Background(), url)
	if err != nil {
		return "", err
	}
	defer body.Close()
	data, err := io.ReadAll(body)
	return string(data), err
}

// trustCAs makes c verify every host against cas alone; see trustOnly.
func trustCAs(t *testing.T, c *ControlPlane, cas ...*tlstest.CA) {
	t.Helper()
	pool := x509.NewCertPool()
	for _, ca := range cas {
		data, err := os.ReadFile(ca.File())
		if err != nil {
			t.Fatalf("read CA file: %v", err)
		}
		if !pool.AppendCertsFromPEM(data) {
			t.Fatal("the CA file holds no certificate")
		}
	}
	c.transport.TLSClientConfig.RootCAs = pool
}

// A download returns the mirror's body, sends no Authorization header
// although the client holds a token, and outlasts api.request_timeout: the
// body takes 300 ms under a request timeout of 100 ms.
func TestDownloadRelease_ReturnsTheBody(t *testing.T) {
	ca := tlstest.NewCA(t)
	cp := ca.Server(t, okJSONHandler())
	var sawBearer atomic.Bool
	mirror := ca.Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			sawBearer.Store(true)
		}
		for i := range 3 {
			_, _ = io.WriteString(w, releaseAsset[i*8:(i+1)*8])
			w.(http.Flusher).Flush()
			time.Sleep(100 * time.Millisecond)
		}
		_, _ = io.WriteString(w, releaseAsset[24:])
	}))
	c := newProxyClient(t, Config{BaseURL: cp.URL, TLSCAFile: ca.File(), RequestTimeout: 100 * time.Millisecond}, discardLogger())
	c.SetAuthToken("node-token")

	got, err := readRelease(t, c, mirror.URL+"/downloads/plexd/linux-amd64")
	if err != nil {
		t.Fatalf("DownloadRelease: %v", err)
	}
	if got != releaseAsset {
		t.Errorf("body = %q, want %q", got, releaseAsset)
	}
	if sawBearer.Load() {
		t.Error("the mirror received an Authorization header")
	}
}

// A status other than 200 is the *APIError errorFromResponse builds: a 302
// is not followed, and a cold mirror's 502 and a 404 carry the problem
// document's code.
func TestDownloadRelease_Statuses(t *testing.T) {
	ca := tlstest.NewCA(t)
	cp := ca.Server(t, okJSONHandler())
	var followed atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("GET /redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	mux.HandleFunc("GET /elsewhere", func(http.ResponseWriter, *http.Request) { followed.Store(true) })
	problem := func(status int, code, detail string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, `{"type":"about:blank","title":"t","status":0,"code":"`+code+`","detail":"`+detail+`"}`)
		}
	}
	mux.Handle("GET /cold", problem(http.StatusBadGateway, "plexd_download_upstream_unavailable", "the upstream release is unavailable"))
	mux.Handle("GET /missing", problem(http.StatusNotFound, "plexd_download_not_found", "no such asset"))
	mirror := ca.Server(t, mux)
	c := newProxyClient(t, Config{BaseURL: cp.URL, TLSCAFile: ca.File()}, discardLogger())

	apiError := func(path string) *APIError {
		t.Helper()
		_, err := readRelease(t, c, mirror.URL+path)
		var apiErr *APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("DownloadRelease(%s) = %v, want an *APIError", path, err)
		}
		return apiErr
	}

	if e := apiError("/redirect"); e.StatusCode != http.StatusFound {
		t.Errorf("redirect: StatusCode = %d, want 302", e.StatusCode)
	}
	if followed.Load() {
		t.Error("the redirect's Location was requested")
	}

	cold := apiError("/cold")
	if cold.StatusCode != http.StatusBadGateway || cold.Code != "plexd_download_upstream_unavailable" {
		t.Errorf("cold mirror = %d %q, want 502 plexd_download_upstream_unavailable", cold.StatusCode, cold.Code)
	}
	if want := "api: HTTP 502 (plexd_download_upstream_unavailable): "; !strings.HasPrefix(cold.Error(), want) {
		t.Errorf("cold mirror error = %q, want it to start with %q", cold.Error(), want)
	}

	if e := apiError("/missing"); e.Code != "plexd_download_not_found" {
		t.Errorf("missing asset: Code = %q, want plexd_download_not_found", e.Code)
	}
}

// A URL that is not an absolute http or https URL with a host, or whose
// scheme is weaker than an https base URL's, is refused before any dial.
// With an http base URL an https URL is allowed.
func TestDownloadRelease_RefusesURLs(t *testing.T) {
	c := newProxyClient(t, Config{BaseURL: "https://cp.example"}, discardLogger())
	gate := gateDirect(t, c)

	_, err := c.DownloadRelease(context.Background(), "http://mirror.example/downloads/plexd/linux-amd64")
	if want := `api: release download url scheme "http" is weaker than the control plane's`; err == nil || err.Error() != want {
		t.Errorf("an http URL under an https base: error = %v, want %q", err, want)
	}
	for _, raw := range []string{"", "https:///downloads/plexd/linux-amd64", "ftp://mirror.example/downloads/plexd/linux-amd64"} {
		if _, err := c.DownloadRelease(context.Background(), raw); err == nil || !strings.HasPrefix(err.Error(), "api: release download url") {
			t.Errorf("DownloadRelease(%q) = %v, want an error starting with \"api: release download url\"", raw, err)
		}
	}
	if n := gate.dials.Load(); n != 0 {
		t.Errorf("dials = %d, want none for refused URLs", n)
	}

	ca := tlstest.NewCA(t)
	mirror := newReleaseMirror(t, ca)
	plainCP := httptest.NewServer(okJSONHandler())
	t.Cleanup(plainCP.Close)
	plain := newProxyClient(t, Config{BaseURL: plainCP.URL}, discardLogger())
	trustCAs(t, plain, ca)
	if got, err := readRelease(t, plain, mirror.srv.URL+"/downloads/plexd/linux-amd64"); err != nil || got != releaseAsset {
		t.Errorf("an https URL under an http base = %q, %v, want the asset", got, err)
	}
}

// A port that refuses the connection fails the download with the wrapped
// transport error.
func TestDownloadRelease_RefusedPort(t *testing.T) {
	c := newProxyClient(t, Config{BaseURL: "https://cp.example"}, discardLogger())
	_, err := c.DownloadRelease(context.Background(), "https://"+closedAddr(t)+"/downloads/plexd/linux-amd64")
	if err == nil || !strings.HasPrefix(err.Error(), "api: download release: ") {
		t.Errorf("DownloadRelease to a refusing port = %v, want an error starting with \"api: download release: \"", err)
	}
}

// With pinned_keys the mirror needs a pinned key too, although it is not
// the control plane's host: a mirror the CA file verifies but whose chain
// holds no pinned key is refused, and one whose chain holds one serves the
// asset. An upload to that host is still not pinned.
func TestDownloadRelease_PinsEveryHost(t *testing.T) {
	cpCA, otherCA := tlstest.NewCA(t), tlstest.NewCA(t)
	cp := cpCA.Server(t, okJSONHandler())
	unpinned := newReleaseMirror(t, otherCA)
	pinned := newReleaseMirror(t, cpCA)
	c := newProxyClient(t, Config{
		BaseURL:    cp.URL,
		TLSCAFile:  joinedCAFile(t, cpCA, otherCA),
		PinnedKeys: []string{cpCA.Pin()},
	}, discardLogger())

	if _, err := readRelease(t, c, unpinned.srv.URL+"/downloads/plexd/linux-amd64"); !errors.Is(err, ErrControlPlaneKeyNotPinned) {
		t.Errorf("a mirror without a pinned key = %v, want ErrControlPlaneKeyNotPinned", err)
	}
	if n := unpinned.requests.Load(); n != 0 {
		t.Errorf("the unpinned mirror received %d requests, want 0", n)
	}
	if got, err := readRelease(t, c, pinned.srv.URL+"/downloads/plexd/linux-amd64"); err != nil || got != releaseAsset {
		t.Errorf("a mirror with a pinned key = %q, %v, want the asset", got, err)
	}
	if err := c.UploadExecutionOutput(context.Background(), unpinned.srv.URL+"/outputs/exec1", []byte("out")); err != nil {
		t.Errorf("an upload to the unpinned host after the downloads = %v, want nil", err)
	}
}

// Through a proxy the download takes a tunnel to the mirror.
func TestDownloadRelease_ThroughTheProxy(t *testing.T) {
	ca := tlstest.NewCA(t)
	cp := ca.Server(t, okJSONHandler())
	mirror := newReleaseMirror(t, ca)
	p := startProxy(t, proxytest.Options{})
	c := newProxyClient(t, Config{
		BaseURL:   cp.URL,
		TLSCAFile: ca.File(),
		ProxyURL:  "http://" + p.Addr().String(),
	}, discardLogger())
	dialOnly(c, p.Addr().String())

	if got, err := readRelease(t, c, mirror.srv.URL+"/downloads/plexd/linux-amd64"); err != nil || got != releaseAsset {
		t.Fatalf("DownloadRelease through the proxy = %q, %v, want the asset", got, err)
	}
	if got := p.Stats().Targets; !slices.Equal(got, []string{mirror.addr()}) {
		t.Errorf("proxy targets = %q, want [%s]", got, mirror.addr())
	}
}

// Through an uplink Node the download takes a tunnel to the mirror, one of
// the uplink Node's destinations, and the control plane's key pins hold
// inside the tunnel: a mirror whose chain holds no pinned key is refused.
func TestDownloadRelease_ThroughAnUplinkNode(t *testing.T) {
	ca, otherCA := tlstest.NewCA(t), tlstest.NewCA(t)
	r := newUplinkRigOf(t, ca, Config{PinnedKeys: []string{ca.Pin()}}, okJSONHandler())
	trustCAs(t, r.c, ca, otherCA)
	pinned := newReleaseMirror(t, ca)
	unpinned := newReleaseMirror(t, otherCA)

	cfg, pin := standinTLS(t)
	p := startProxy(t, proxytest.Options{TLS: cfg, Username: uplinkKeyName, Password: uplinkKeySecret})
	host, port := splitAddr(t, p.Addr().String())
	r.direct.down.Store(true)
	r.c.SetUplinks([]UplinkRoute{withKey(UplinkRoute{NodeID: uplinkA, Addresses: []string{host}, Port: port, Priority: 100, Fingerprint: pin})})
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON through the uplink: %v", err)
	}

	if got, err := readRelease(t, r.c, pinned.srv.URL+"/downloads/plexd/linux-amd64"); err != nil || got != releaseAsset {
		t.Fatalf("DownloadRelease through the uplink = %q, %v, want the asset", got, err)
	}
	if _, err := readRelease(t, r.c, unpinned.srv.URL+"/downloads/plexd/linux-amd64"); !errors.Is(err, ErrControlPlaneKeyNotPinned) {
		t.Errorf("an unpinned mirror through the uplink = %v, want ErrControlPlaneKeyNotPinned", err)
	}
	want := []string{r.cpAddr, pinned.addr(), unpinned.addr()}
	slices.Sort(want)
	if got := p.Stats().Targets; !slices.Equal(got, want) {
		t.Errorf("uplink targets = %q, want %q", got, want)
	}
	if n := r.direct.dials.Load(); n != 1 {
		t.Errorf("direct dials = %d, want only the one before the walk", n)
	}
	if n := unpinned.requests.Load(); n != 0 {
		t.Errorf("the unpinned mirror received %d requests, want 0", n)
	}
}

// A context cancelled while the body is read makes Read return
// context.Canceled.
func TestDownloadRelease_CancelWhileReading(t *testing.T) {
	ca := tlstest.NewCA(t)
	cp := ca.Server(t, okJSONHandler())
	mirror := ca.Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	c := newProxyClient(t, Config{BaseURL: cp.URL, TLSCAFile: ca.File()}, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	body, err := c.DownloadRelease(ctx, mirror.URL+"/downloads/plexd/linux-amd64")
	if err != nil {
		t.Fatalf("DownloadRelease: %v", err)
	}
	defer body.Close()
	buf := make([]byte, 5)
	if _, err := io.ReadFull(body, buf); err != nil || string(buf) != "first" {
		t.Fatalf("first read = %q, %v, want first", buf, err)
	}
	cancel()
	if _, err := io.ReadAll(body); !errors.Is(err, context.Canceled) {
		t.Errorf("read after cancel = %v, want context.Canceled", err)
	}
}
