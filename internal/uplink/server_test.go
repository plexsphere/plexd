package uplink

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/dnssd"
	"github.com/plexsphere/plexd/internal/hostfw"
)

const (
	secretAlpha = "alpha-secret-0123456789-abcdefghijklmn"
	secretBeta  = "beta-secret-0123456789-abcdefghijklmno"
	secretLocal = "local-secret-0123456789-abcdefghijklmn"
)

// startDestination runs a TCP listener on 127.0.0.1 that hands each
// connection to serve, and returns its address. It stops when the test
// ends.
func startDestination(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	conns := map[net.Conn]bool{}
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns[conn] = true
			mu.Unlock()
			wg.Go(func() {
				defer conn.Close()
				serve(conn)
			})
		}
	})
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for conn := range conns {
			conn.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return ln.Addr().String()
}

// echo copies a connection's bytes back until EOF, then half-closes it.
func echo(conn net.Conn) {
	_, _ = io.Copy(conn, conn)
	_ = conn.(*net.TCPConn).CloseWrite()
}

// freePort returns a TCP port no listener holds now.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// recordingPorts records the input ports a server hands the host firewall.
type recordingPorts struct {
	mu    sync.Mutex
	calls []*hostfw.InputPort
}

func (p *recordingPorts) SetInputPort(in *hostfw.InputPort) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, in)
}

func (p *recordingPorts) last(t *testing.T) *hostfw.InputPort {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.calls) == 0 {
		t.Fatal("SetInputPort was never called")
	}
	return p.calls[len(p.calls)-1]
}

type testServer struct {
	*Server
	t      *testing.T
	logs   *logBuffer
	status *StatusTracker
	ports  *recordingPorts
}

// newTestServer builds a server on cfg with a data directory, logger,
// tracker and host firewall of the test, and an interface list of one
// interface eth0 with 192.0.2.10. tweak, when not nil, changes the server
// before it serves. The server stops when the test ends.
func newTestServer(t *testing.T, cfg ServerConfig, tweak func(*Server)) *testServer {
	t.Helper()
	logger, logs := newLogger()
	ts := &testServer{t: t, logs: logs, status: NewStatusTracker(), ports: &recordingPorts{}}
	if cfg.DataDir == "" {
		cfg.DataDir = t.TempDir()
	}
	cfg.Logger = logger
	cfg.Status = ts.status
	cfg.Ports = ts.ports
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.interfaces = func() ([]netInterface, error) {
		return []netInterface{{name: "eth0", flags: net.FlagUp, addrs: addrs("192.0.2.10")}}, nil
	}
	if tweak != nil {
		tweak(srv)
	}
	ts.Server = srv
	t.Cleanup(srv.Stop)
	return ts
}

// serveOn is a role on port that admits the loopback sources and names
// the pull keys of names, without destinations of its own.
func serveOn(port int, names ...string) *api.NodeStateUplinkServe {
	s := &api.NodeStateUplinkServe{ListenPort: port, AllowedSources: []string{"127.0.0.0/8", "::1/128"}}
	for i, name := range names {
		s.AccessKeys = append(s.AccessKeys, api.UplinkAccessKeyRef{ID: fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d%d", i), Name: name})
	}
	return s
}

func (ts *testServer) apply(serve *api.NodeStateUplinkServe, pullKeys map[string]string) {
	ts.t.Helper()
	if err := ts.Apply(serve, pullKeys); err != nil {
		ts.t.Fatalf("Apply: %v", err)
	}
}

func (ts *testServer) listenPort() int {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.port
}

func (ts *testServer) keyFingerprint() string {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.fingerprint
}

// dialTLS opens a TLS connection to the listener from host and checks the
// listener's key against its fingerprint, as a pinning client does.
func (ts *testServer) dialTLS(host string) (*tls.Conn, error) {
	want := ts.keyFingerprint()
	d := &net.Dialer{Timeout: 5 * time.Second}
	return tls.DialWithDialer(d, "tcp", net.JoinHostPort(host, strconv.Itoa(ts.listenPort())), &tls.Config{
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			got, err := Fingerprint(cs.PeerCertificates[0].PublicKey)
			if err != nil || got != want {
				return fmt.Errorf("listener key %s, want %s", got, want)
			}
			return nil
		},
	})
}

// testTunnel is a client's side of a CONNECT.
type testTunnel struct {
	t    *testing.T
	conn *tls.Conn
	br   *bufio.Reader
	resp *http.Response
}

// basic is the Proxy-Authorization value of user and password.
func basic(user, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}

// connect sends CONNECT target from host with the Proxy-Authorization
// value auth, none when empty, and reads the answer.
func (ts *testServer) connect(host, target, auth string) *testTunnel {
	ts.t.Helper()
	conn, err := ts.dialTLS(host)
	if err != nil {
		ts.t.Fatalf("dial the listener: %v", err)
	}
	ts.t.Cleanup(func() { conn.Close() })
	header := ""
	if auth != "" {
		header = "Proxy-Authorization: " + auth + "\r\n"
	}
	return ts.send(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n"+header+"\r\n")
}

// send writes raw on conn and reads the answer.
func (ts *testServer) send(conn *tls.Conn, raw string) *testTunnel {
	ts.t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, raw); err != nil {
		ts.t.Fatalf("write the request: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		ts.t.Fatalf("read the answer: %v", err)
	}
	_ = conn.SetDeadline(time.Time{})
	return &testTunnel{t: ts.t, conn: conn, br: br, resp: resp}
}

// status fails the test unless the answer is want.
func (tt *testTunnel) status(want int) *testTunnel {
	tt.t.Helper()
	if tt.resp.StatusCode != want {
		tt.t.Fatalf("answer %d, want %d", tt.resp.StatusCode, want)
	}
	return tt
}

// roundTrip sends msg through an echoing tunnel and reads it back.
func (tt *testTunnel) roundTrip() error {
	const msg = "ping\n"
	_ = tt.conn.SetDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = tt.conn.SetDeadline(time.Time{}) }()
	if _, err := io.WriteString(tt.conn, msg); err != nil {
		return err
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(tt.br, buf); err != nil {
		return err
	}
	if string(buf) != msg {
		return fmt.Errorf("read %q, want %q", buf, msg)
	}
	return nil
}

// ended reports whether the tunnel's far side ended: a read returns EOF or
// an error within 5 s.
func (tt *testTunnel) ended() bool {
	_ = tt.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := tt.br.ReadByte()
	var netErr net.Error
	return err != nil && (!errors.As(err, &netErr) || !netErr.Timeout())
}

// waitRecords waits up to 5 s for n records of msg and returns them.
func waitRecords(t *testing.T, logs *logBuffer, msg string, n int) []map[string]any {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		recs := logs.records(t, msg)
		if len(recs) >= n {
			return recs
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d records of %q, want %d", len(recs), msg, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// refusals returns the reasons of the refusal lines logged so far.
func refusalReasons(t *testing.T, logs *logBuffer) []string {
	var out []string
	for _, r := range logs.records(t, "uplink: connection refused") {
		out = append(out, fmt.Sprint(r["reason"]))
	}
	return out
}

func TestServer_TunnelCarriesBytesBothWays(t *testing.T) {
	dest := startDestination(t, echo)
	ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest}, nil)
	ts.apply(serveOn(freePort(t), "alpha"), map[string]string{"alpha": secretAlpha})

	tun := ts.connect("127.0.0.1", dest, basic("alpha", secretAlpha)).status(http.StatusOK)
	if err := tun.roundTrip(); err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := io.WriteString(tun.conn, "more"); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := tun.conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	_ = tun.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	rest, err := io.ReadAll(tun.br)
	if err != nil || string(rest) != "more" {
		t.Fatalf("read to EOF = %q, %v, want %q", rest, err, "more")
	}
	tun.conn.Close()

	closed := waitRecords(t, ts.logs, "uplink: tunnel closed", 1)[0]
	want := map[string]any{"source": "127.0.0.1", "destination": dest, "key": "alpha", "bytes_up": float64(9), "bytes_down": float64(9)}
	for k, v := range want {
		if closed[k] != v {
			t.Errorf("tunnel closed %s = %v, want %v", k, closed[k], v)
		}
	}
	if _, ok := closed["revoked"]; ok {
		t.Errorf("tunnel closed carries revoked: %v", closed)
	}
	if _, ok := closed["duration"].(string); !ok {
		t.Errorf("tunnel closed duration = %v, want a duration", closed["duration"])
	}

	st, _ := ts.status.Get()
	if st.State != api.UplinkStateRunning || int(st.ListenPort) != ts.listenPort() || st.Fingerprint != ts.keyFingerprint() || st.BoundAt.IsZero() {
		t.Errorf("status = %+v, want running on %d with the key's fingerprint", st, ts.listenPort())
	}
}

func TestServer_SourceOutsideTheRangesIsClosedBeforeTLS(t *testing.T) {
	dest := startDestination(t, echo)
	ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest}, nil)
	serve := serveOn(freePort(t))
	serve.AllowedSources = []string{"10.0.0.0/8"}
	ts.apply(serve, nil)

	raw, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(ts.listenPort())), 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer raw.Close()
	_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := raw.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("read = %d, %v, want EOF before any byte", n, err)
	}
	if conn, err := ts.dialTLS("127.0.0.1"); err == nil {
		conn.Close()
		t.Error("the TLS handshake succeeded from a refused source")
	}
	waitRecords(t, ts.logs, "uplink: connection refused", 1)
	if got := refusalReasons(t, ts.logs); got[0] != "source" {
		t.Errorf("refusal reasons = %v, want source", got)
	}
}

func TestEffectiveSources(t *testing.T) {
	p := func(raw ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, r := range raw {
			out = append(out, netip.MustParsePrefix(r))
		}
		return out
	}
	tests := []struct {
		name        string
		pull, local []netip.Prefix
		want        []netip.Prefix
		admits      []string
		refuses     []string
	}{
		{"a narrower local range", p("10.0.0.0/8"), p("10.1.0.0/16"), p("10.1.0.0/16"), []string{"10.1.2.3"}, []string{"10.2.0.1"}},
		{"a narrower pull range", p("10.1.0.0/16"), p("10.0.0.0/8"), p("10.1.0.0/16"), []string{"10.1.2.3", "::ffff:10.1.2.3"}, []string{"10.2.0.1"}},
		{"no local ranges", p("10.0.0.0/8"), nil, p("10.0.0.0/8"), []string{"10.2.0.1"}, []string{"192.168.0.1"}},
		{"empty local ranges", p("10.0.0.0/8"), p(), p("10.0.0.0/8"), []string{"10.2.0.1"}, nil},
		{"disjoint ranges", p("10.0.0.0/8"), p("192.168.0.0/16"), nil, nil, []string{"10.1.2.3", "192.168.0.1"}},
		{
			"several pairs, sorted and once each",
			p("2001:db8::/32", "10.0.0.0/8", "192.168.1.0/24"),
			p("10.1.0.0/16", "2001:db8:1::/48", "192.168.0.0/16", "10.1.0.0/16"),
			p("10.1.0.0/16", "192.168.1.0/24", "2001:db8:1::/48"),
			[]string{"10.1.0.1", "192.168.1.1", "2001:db8:1::1"},
			[]string{"10.2.0.1", "192.168.2.1", "2001:db8:2::1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := effectiveSources(tt.pull, tt.local)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("effectiveSources = %v, want %v", got, tt.want)
			}
			r := &role{sources: got}
			for _, a := range tt.admits {
				if !r.allowsSource(netip.MustParseAddr(a)) {
					t.Errorf("%s refused, want admitted", a)
				}
			}
			for _, a := range tt.refuses {
				if r.allowsSource(netip.MustParseAddr(a)) {
					t.Errorf("%s admitted, want refused", a)
				}
			}
		})
	}
}

func TestServer_NoSourceAllowedByBoth(t *testing.T) {
	dest := startDestination(t, echo)
	ts := newTestServer(t, ServerConfig{
		BaseURL: "https://" + dest,
		Config:  Config{Enabled: true, AllowedSources: []string{"192.168.0.0/16"}},
	}, nil)
	serve := serveOn(freePort(t))
	serve.AllowedSources = []string{"10.0.0.0/8"}
	ts.apply(serve, nil)
	if n := len(ts.logs.records(t, "uplink: no source range is allowed by both the pull and uplink.allowed_sources")); n != 1 {
		t.Errorf("warnings = %d, want 1", n)
	}
	if st, _ := ts.status.Get(); st.State != api.UplinkStateRunning {
		t.Errorf("status = %+v, want the listener running", st)
	}
	if conn, err := ts.dialTLS("127.0.0.1"); err == nil {
		conn.Close()
		t.Error("a source was admitted with no effective range")
	}
}

func TestServer_RequestsOtherThanConnect(t *testing.T) {
	dest := startDestination(t, echo)
	ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest}, func(s *Server) {
		s.handshakeTimeout = 300 * time.Millisecond
	})
	ts.apply(serveOn(freePort(t)), nil)

	conn, err := ts.dialTLS("127.0.0.1")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	got := ts.send(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n").status(http.StatusMethodNotAllowed)
	if allow := got.resp.Header.Get("Allow"); allow != "CONNECT" {
		t.Errorf("Allow = %q, want CONNECT", allow)
	}

	conn, err = ts.dialTLS("127.0.0.1")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	ts.send(conn, "this is no request line\r\n\r\n").status(http.StatusBadRequest)

	raw, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(ts.listenPort())), 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer raw.Close()
	start := time.Now()
	_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := raw.Read(make([]byte, 1))
	elapsed := time.Since(start)
	var netErr net.Error
	if n != 0 || err == nil || (errors.As(err, &netErr) && netErr.Timeout()) {
		t.Errorf("read of a silent client = %d, %v, want the connection closed", n, err)
	}
	if elapsed < 250*time.Millisecond || elapsed > 3*time.Second {
		t.Errorf("a silent client was closed after %v, want after the 300ms handshake timeout", elapsed)
	}
	waitRecords(t, ts.logs, "uplink: connection refused", 3)
	if got := refusalReasons(t, ts.logs); !reflect.DeepEqual(got, []string{"method", "request", "handshake"}) {
		t.Errorf("refusal reasons = %v, want method, request, handshake", got)
	}
}

// writeSecret writes secret to a file of the test and returns its path.
func writeSecret(t *testing.T, secret string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestServer_AccessKeys(t *testing.T) {
	dest := startDestination(t, echo)
	ts := newTestServer(t, ServerConfig{
		BaseURL: "https://" + dest,
		Config: Config{Enabled: true, AccessKeys: []AccessKeyConfig{
			{Name: "site-local", SecretFile: writeSecret(t, secretLocal+"\n")},
		}},
	}, nil)
	ts.apply(serveOn(freePort(t), "alpha"), map[string]string{"alpha": secretAlpha})

	for name, auth := range map[string]string{
		"no Proxy-Authorization": "",
		"a wrong secret":         basic("alpha", secretBeta),
		"an unknown name":        basic("gamma", secretAlpha),
		"another key's secret":   basic("alpha", secretLocal),
		"a non-Basic scheme":     "Bearer " + secretAlpha,
		"no colon":               "Basic " + base64.StdEncoding.EncodeToString([]byte("alpha"+secretAlpha)),
		"not base64":             "Basic !!!",
	} {
		got := ts.connect("127.0.0.1", dest, auth).resp
		if got.StatusCode != http.StatusProxyAuthRequired {
			t.Errorf("%s: answer %d, want 407", name, got.StatusCode)
		}
		if h := got.Header.Get("Proxy-Authenticate"); h != `Basic realm="plexd uplink"` {
			t.Errorf("%s: Proxy-Authenticate = %q", name, h)
		}
	}
	for name, auth := range map[string]string{
		"the pull key":       basic("alpha", secretAlpha),
		"the local key":      basic("site-local", secretLocal),
		"a lowercase scheme": "basic " + base64.StdEncoding.EncodeToString([]byte("alpha:"+secretAlpha)),
	} {
		tun := ts.connect("127.0.0.1", dest, auth)
		if tun.resp.StatusCode != http.StatusOK {
			t.Errorf("%s: answer %d, want 200", name, tun.resp.StatusCode)
			continue
		}
		if err := tun.roundTrip(); err != nil {
			t.Errorf("%s: round trip: %v", name, err)
		}
	}
}

func TestServer_WhenAKeyIsRequired(t *testing.T) {
	dest := startDestination(t, echo)

	t.Run("no pull key and no local key", func(t *testing.T) {
		ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest}, nil)
		ts.apply(serveOn(freePort(t)), nil)
		if err := ts.connect("127.0.0.1", dest, "").status(http.StatusOK).roundTrip(); err != nil {
			t.Errorf("round trip: %v", err)
		}
	})

	t.Run("no pull key and one local key", func(t *testing.T) {
		ts := newTestServer(t, ServerConfig{
			BaseURL: "https://" + dest,
			Config:  Config{Enabled: true, AccessKeys: []AccessKeyConfig{{Name: "site-local", SecretFile: writeSecret(t, secretLocal)}}},
		}, nil)
		serve := serveOn(freePort(t))
		serve.AccessKeys = []api.UplinkAccessKeyRef{}
		ts.apply(serve, nil)
		ts.connect("127.0.0.1", dest, "").status(http.StatusProxyAuthRequired)
	})

	t.Run("a pull key whose fetch failed", func(t *testing.T) {
		ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest}, nil)
		ts.apply(serveOn(freePort(t), "alpha"), map[string]string{})
		ts.connect("127.0.0.1", dest, "").status(http.StatusProxyAuthRequired)
		ts.connect("127.0.0.1", dest, basic("alpha", secretAlpha)).status(http.StatusProxyAuthRequired)
	})
}

// recordingDial connects every tunnel to dest and records the addresses
// it was asked for.
type recordingDial struct {
	dest string
	mu   sync.Mutex
	got  []string
}

func (d *recordingDial) dial(ctx context.Context, address string) (net.Conn, error) {
	d.mu.Lock()
	d.got = append(d.got, address)
	d.mu.Unlock()
	var nd net.Dialer
	return nd.DialContext(ctx, "tcp", d.dest)
}

func (d *recordingDial) addresses() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.got...)
}

func TestServer_Destinations(t *testing.T) {
	dest := startDestination(t, echo)
	tests := []struct {
		name         string
		baseURL      string
		destinations []api.UplinkDestination
		admit        map[string]string // target to the address dialed
		refuse       []string
	}{
		{
			name:    "the base URL's host and port, any case",
			baseURL: "https://api.example.com:8443",
			admit:   map[string]string{"API.EXAMPLE.com:8443": "api.example.com:8443", "api.example.com:08443": "api.example.com:8443"},
			refuse:  []string{"api.example.com:443", "other.example.com:8443", "api.example.com", "api.example.com:0", "api.example.com:65536"},
		},
		{
			name:    "https without a port",
			baseURL: "https://API.example.com",
			admit:   map[string]string{"api.example.com:443": "api.example.com:443"},
			refuse:  []string{"api.example.com:80"},
		},
		{
			name:    "http without a port",
			baseURL: "http://api.example.com",
			admit:   map[string]string{"api.example.com:80": "api.example.com:80"},
			refuse:  []string{"api.example.com:443"},
		},
		{
			name:         "a destination of the pull",
			baseURL:      "https://api.example.com",
			destinations: []api.UplinkDestination{{Host: "Mirror.Example.com", Port: 8444}, {Host: "2001:db8::1", Port: 443}},
			admit: map[string]string{
				"mirror.example.com:8444": "mirror.example.com:8444",
				"[2001:DB8::1]:443":       "[2001:db8::1]:443",
				"api.example.com:443":     "api.example.com:443",
			},
			refuse: []string{"mirror.example.com:443"},
		},
		{
			name:         "no destination of the pull",
			baseURL:      "https://api.example.com",
			destinations: []api.UplinkDestination{},
			admit:        map[string]string{"api.example.com:443": "api.example.com:443"},
			refuse:       []string{"mirror.example.com:8444"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &recordingDial{dest: dest}
			ts := newTestServer(t, ServerConfig{BaseURL: tt.baseURL, Dial: d.dial}, nil)
			serve := serveOn(freePort(t))
			serve.Destinations = tt.destinations
			ts.apply(serve, nil)
			for target, dialed := range tt.admit {
				if err := ts.connect("127.0.0.1", target, "").status(http.StatusOK).roundTrip(); err != nil {
					t.Errorf("%s: round trip: %v", target, err)
				}
				if got := d.addresses(); got[len(got)-1] != dialed {
					t.Errorf("%s dialed %s, want %s", target, got[len(got)-1], dialed)
				}
			}
			for _, target := range tt.refuse {
				ts.connect("127.0.0.1", target, "").status(http.StatusForbidden)
			}
			// A target ReadRequest cannot parse is a bad request.
			ts.connect("127.0.0.1", "api.example.com:+443", "").status(http.StatusBadRequest)
			if n := len(d.addresses()); n != len(tt.admit) {
				t.Errorf("%d dials, want %d: a refused target was dialed", n, len(tt.admit))
			}
			for _, r := range ts.logs.records(t, "uplink: connection refused") {
				if r["reason"] != "request" && (r["reason"] != "destination" || r["target"] == nil) {
					t.Errorf("refusal %v, want reason destination with target", r)
				}
			}
		})
	}
}

func TestServer_Capacity(t *testing.T) {
	dest := startDestination(t, echo)

	t.Run("maxTunnels", func(t *testing.T) {
		ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest}, func(s *Server) { s.maxTunnels = 2 })
		ts.apply(serveOn(freePort(t)), nil)
		first := ts.connect("127.0.0.1", dest, "").status(http.StatusOK)
		ts.connect("127.0.0.1", dest, "").status(http.StatusOK)
		ts.connect("127.0.0.1", dest, "").status(http.StatusServiceUnavailable)
		first.conn.Close()
		waitRecords(t, ts.logs, "uplink: tunnel closed", 1)
		ts.connect("127.0.0.1", dest, "").status(http.StatusOK)
	})

	t.Run("maxPending", func(t *testing.T) {
		ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest}, func(s *Server) { s.maxPending = 2 })
		ts.apply(serveOn(freePort(t)), nil)
		address := net.JoinHostPort("127.0.0.1", strconv.Itoa(ts.listenPort()))
		for range 2 {
			c, err := net.Dial("tcp", address)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer c.Close()
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			ts.mu.Lock()
			n := len(ts.pending)
			ts.mu.Unlock()
			if n == 2 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d pending connections, want 2", n)
			}
			time.Sleep(5 * time.Millisecond)
		}
		third, err := net.Dial("tcp", address)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer third.Close()
		start := time.Now()
		_ = third.SetReadDeadline(time.Now().Add(5 * time.Second))
		if n, err := third.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
			t.Errorf("third read = %d, %v, want EOF", n, err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Errorf("the third client was closed after %v, want at once", elapsed)
		}
		ts.mu.Lock()
		n := len(ts.pending)
		ts.mu.Unlock()
		if n != 2 {
			t.Errorf("%d pending connections after the third, want the first two", n)
		}
		waitRecords(t, ts.logs, "uplink: connection refused", 1)
		if got := refusalReasons(t, ts.logs); got[0] != "capacity" {
			t.Errorf("refusal reasons = %v, want capacity", got)
		}
	})
}

func TestServer_DialError(t *testing.T) {
	ts := newTestServer(t, ServerConfig{
		BaseURL: "https://api.example.com",
		Dial: func(context.Context, string) (net.Conn, error) {
			return nil, errors.New("no route to the destination")
		},
	}, nil)
	ts.apply(serveOn(freePort(t)), nil)
	ts.connect("127.0.0.1", "api.example.com:443", "").status(http.StatusBadGateway)
	r := waitRecords(t, ts.logs, "uplink: connection refused", 1)[0]
	if r["reason"] != "dial" || r["error"] != "no route to the destination" {
		t.Errorf("refusal = %v, want reason dial with the error", r)
	}
	ts.mu.Lock()
	n := len(ts.tunnels)
	ts.mu.Unlock()
	if n != 0 {
		t.Errorf("%d tunnels after a failed dial, want 0", n)
	}
}

// The dial runs under api.connect_timeout.
func TestServer_DialUnderTheConnectTimeout(t *testing.T) {
	ts := newTestServer(t, ServerConfig{
		BaseURL:        "https://api.example.com",
		ConnectTimeout: 200 * time.Millisecond,
		Dial: func(ctx context.Context, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}, nil)
	ts.apply(serveOn(freePort(t)), nil)
	ts.connect("127.0.0.1", "api.example.com:443", "").status(http.StatusBadGateway)
	if r := waitRecords(t, ts.logs, "uplink: connection refused", 1)[0]; r["error"] != context.DeadlineExceeded.Error() {
		t.Errorf("refusal = %v, want the dial's deadline", r)
	}
}

func TestServer_HalfClose(t *testing.T) {
	dest := startDestination(t, func(conn net.Conn) {
		n, _ := io.Copy(io.Discard, conn)
		_, _ = fmt.Fprintf(conn, "got %d bytes", n)
	})
	ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest}, nil)
	ts.apply(serveOn(freePort(t)), nil)
	tun := ts.connect("127.0.0.1", dest, "").status(http.StatusOK)
	if _, err := io.WriteString(tun.conn, "hello"); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := tun.conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	_ = tun.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(tun.br)
	if err != nil || string(got) != "got 5 bytes" {
		t.Errorf("read to EOF = %q, %v, want %q", got, err, "got 5 bytes")
	}
}

// Bytes a client sends right behind its CONNECT reach the destination
// first.
func TestServer_BytesBehindTheRequestGoFirst(t *testing.T) {
	dest := startDestination(t, echo)
	ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest}, nil)
	ts.apply(serveOn(freePort(t)), nil)
	conn, err := ts.dialTLS("127.0.0.1")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	tun := ts.send(conn, "CONNECT "+dest+" HTTP/1.1\r\nHost: "+dest+"\r\n\r\nearly\n").status(http.StatusOK)
	buf := make([]byte, len("early\n"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(tun.br, buf); err != nil || string(buf) != "early\n" {
		t.Errorf("echo = %q, %v, want %q", buf, err, "early\n")
	}
}

func TestServer_RefusalLinesAreLimited(t *testing.T) {
	dest := startDestination(t, echo)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	var clock sync.Mutex
	ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest}, func(s *Server) {
		s.now = func() time.Time {
			clock.Lock()
			defer clock.Unlock()
			return now
		}
	})
	ts.apply(serveOn(freePort(t), "alpha"), map[string]string{"alpha": secretAlpha})

	for range 3 {
		ts.connect("127.0.0.1", dest, basic("alpha", secretBeta)).status(http.StatusProxyAuthRequired)
	}
	ts.connect("127.0.0.1", "other.example.com:443", basic("alpha", secretAlpha)).status(http.StatusForbidden)
	clock.Lock()
	now = now.Add(9 * time.Second)
	clock.Unlock()
	ts.connect("127.0.0.1", dest, basic("alpha", secretBeta)).status(http.StatusProxyAuthRequired)
	clock.Lock()
	now = now.Add(time.Second)
	clock.Unlock()
	ts.connect("127.0.0.1", dest, "Basic "+secretAlpha).status(http.StatusProxyAuthRequired)
	if err := ts.connect("127.0.0.1", dest, basic("alpha", secretAlpha)).status(http.StatusOK).roundTrip(); err != nil {
		t.Fatalf("round trip: %v", err)
	}
	ts.Stop()

	recs := ts.logs.records(t, "uplink: connection refused")
	var auth []map[string]any
	for _, r := range recs {
		if r["reason"] == "auth" {
			auth = append(auth, r)
		}
	}
	if len(recs) != 3 || len(auth) != 2 {
		t.Fatalf("refusal lines = %v, want two of auth and one of destination", recs)
	}
	if _, ok := auth[0]["suppressed"]; ok {
		t.Errorf("the first line carries suppressed: %v", auth[0])
	}
	if auth[1]["suppressed"] != float64(3) {
		t.Errorf("the line after 10 s = %v, want suppressed=3", auth[1])
	}
	text := ts.logs.String()
	for _, secret := range []string{secretAlpha, secretBeta, basic("alpha", secretAlpha), basic("alpha", secretBeta), "Proxy-Authorization"} {
		if strings.Contains(text, secret) {
			t.Errorf("the log holds %q", secret)
		}
	}
}

func TestServer_ApplyRevokesWhatItNoLongerAllows(t *testing.T) {
	t.Run("a removed key", func(t *testing.T) {
		dest := startDestination(t, echo)
		ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest}, nil)
		port := freePort(t)
		ts.apply(serveOn(port, "alpha", "beta"), map[string]string{"alpha": secretAlpha, "beta": secretBeta})
		a := ts.connect("127.0.0.1", dest, basic("alpha", secretAlpha)).status(http.StatusOK)
		b := ts.connect("127.0.0.1", dest, basic("beta", secretBeta)).status(http.StatusOK)
		ts.apply(serveOn(port, "beta"), map[string]string{"beta": secretBeta})
		expectRevoked(t, ts, a, b, "key", "alpha")
	})

	t.Run("a secret that changed", func(t *testing.T) {
		dest := startDestination(t, echo)
		ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest}, nil)
		port := freePort(t)
		ts.apply(serveOn(port, "alpha", "beta"), map[string]string{"alpha": secretAlpha, "beta": secretBeta})
		a := ts.connect("127.0.0.1", dest, basic("alpha", secretAlpha)).status(http.StatusOK)
		b := ts.connect("127.0.0.1", dest, basic("beta", secretBeta)).status(http.StatusOK)
		ts.apply(serveOn(port, "alpha", "beta"), map[string]string{"alpha": secretLocal, "beta": secretBeta})
		expectRevoked(t, ts, a, b, "key", "alpha")
	})

	t.Run("a key that became required", func(t *testing.T) {
		dest := startDestination(t, echo)
		ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest}, nil)
		port := freePort(t)
		ts.apply(serveOn(port), nil)
		a := ts.connect("127.0.0.1", dest, "").status(http.StatusOK)
		ts.apply(serveOn(port, "alpha"), map[string]string{"alpha": secretAlpha})
		if !a.ended() {
			t.Error("a tunnel without a key stayed open once a key is required")
		}
	})

	t.Run("narrowed ranges", func(t *testing.T) {
		if ln, err := net.Listen("tcp6", "[::1]:0"); err != nil {
			t.Skipf("no IPv6 loopback: %v", err)
		} else {
			ln.Close()
		}
		dest := startDestination(t, echo)
		ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest}, nil)
		port := freePort(t)
		ts.apply(serveOn(port), nil)
		a := ts.connect("127.0.0.1", dest, "").status(http.StatusOK)
		b := ts.connect("::1", dest, "").status(http.StatusOK)
		serve := serveOn(port)
		serve.AllowedSources = []string{"::1/128"}
		ts.apply(serve, nil)
		expectRevoked(t, ts, a, b, "source", "127.0.0.1")
	})

	t.Run("a dropped destination", func(t *testing.T) {
		dest := startDestination(t, echo)
		other := startDestination(t, echo)
		host, port, _ := net.SplitHostPort(other)
		n, _ := strconv.Atoi(port)
		ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest}, nil)
		listen := freePort(t)
		serve := serveOn(listen)
		serve.Destinations = []api.UplinkDestination{{Host: host, Port: n}}
		ts.apply(serve, nil)
		a := ts.connect("127.0.0.1", other, "").status(http.StatusOK)
		b := ts.connect("127.0.0.1", dest, "").status(http.StatusOK)
		ts.apply(serveOn(listen), nil)
		expectRevoked(t, ts, a, b, "destination", other)
	})
}

// expectRevoked checks that an Apply closed revoked with revoked=true and
// the attribute attr equal to value, and kept kept carrying bytes.
func expectRevoked(t *testing.T, ts *testServer, revoked, kept *testTunnel, attr, value string) {
	t.Helper()
	if !revoked.ended() {
		t.Error("the revoked tunnel stayed open")
	}
	r := waitRecords(t, ts.logs, "uplink: tunnel closed", 1)[0]
	if r["revoked"] != true || r[attr] != value {
		t.Errorf("tunnel closed = %v, want revoked=true and %s=%s", r, attr, value)
	}
	if err := kept.roundTrip(); err != nil {
		t.Errorf("the kept tunnel: %v", err)
	}
	if n := len(ts.logs.records(t, "uplink: tunnel closed")); n != 1 {
		t.Errorf("%d tunnels closed, want 1", n)
	}
}

func TestServer_PortChange(t *testing.T) {
	dest := startDestination(t, echo)
	ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest}, nil)
	oldPort := freePort(t)
	ts.apply(serveOn(oldPort), nil)
	tun := ts.connect("127.0.0.1", dest, "").status(http.StatusOK)
	boundBefore, _ := ts.status.Get()

	newPort := freePort(t)
	ts.apply(serveOn(newPort), nil)
	if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(oldPort)), 5*time.Second); err == nil {
		c.Close()
		t.Errorf("the old port %d still accepts", oldPort)
	}
	if err := ts.connect("127.0.0.1", dest, "").status(http.StatusOK).roundTrip(); err != nil {
		t.Errorf("a tunnel on the new port: %v", err)
	}
	if err := tun.roundTrip(); err != nil {
		t.Errorf("the tunnel of the old port: %v", err)
	}
	st, _ := ts.status.Get()
	if st.State != api.UplinkStateRunning || int(st.ListenPort) != newPort || st.BoundAt.Before(boundBefore.BoundAt) {
		t.Errorf("status = %+v, want running on %d, bound anew", st, newPort)
	}
	if p := ts.ports.last(t); p == nil || int(p.Port) != newPort {
		t.Errorf("input port = %+v, want port %d", p, newPort)
	}
}

func TestServer_BindFailed(t *testing.T) {
	dest := startDestination(t, echo)
	holder, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := holder.Addr().(*net.TCPAddr).Port
	ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest}, nil)

	if err := ts.Apply(serveOn(port), nil); err == nil {
		t.Error("Apply on a held port = nil, want the bind error")
	}
	if st, _ := ts.status.Get(); st.State != api.UplinkStateBindFailed || int(st.ListenPort) != port || st.Fingerprint != "" {
		t.Errorf("status = %+v, want bind_failed on %d", st, port)
	}
	if r := waitRecords(t, ts.logs, "uplink: listener cannot bind", 1)[0]; r["port"] != float64(port) || r["level"] != "WARN" {
		t.Errorf("bind failure = %v, want a Warn with port %d", r, port)
	}
	if p := ts.ports.last(t); p != nil {
		t.Errorf("input port without a listener = %+v, want nil", p)
	}

	holder.Close()
	ts.apply(serveOn(port), nil)
	if st, _ := ts.status.Get(); st.State != api.UplinkStateRunning || int(st.ListenPort) != port {
		t.Errorf("status after the holder closed = %+v, want running on %d", st, port)
	}
	if err := ts.connect("127.0.0.1", dest, "").status(http.StatusOK).roundTrip(); err != nil {
		t.Errorf("round trip: %v", err)
	}
}

func TestServer_Stop(t *testing.T) {
	dest := startDestination(t, echo)
	ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest}, nil)
	port := freePort(t)
	ts.apply(serveOn(port), nil)
	a := ts.connect("127.0.0.1", dest, "").status(http.StatusOK)
	b := ts.connect("127.0.0.1", dest, "").status(http.StatusOK)
	pending, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer pending.Close()

	ts.Stop()
	if !a.ended() || !b.ended() {
		t.Error("a tunnel stayed open after Stop")
	}
	_ = pending.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := pending.Read(make([]byte, 1)); err == nil {
		t.Error("a pending connection stayed open after Stop")
	}
	if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 5*time.Second); err == nil {
		c.Close()
		t.Error("the port still accepts after Stop")
	}
	for _, r := range ts.logs.records(t, "uplink: tunnel closed") {
		if _, ok := r["revoked"]; ok {
			t.Errorf("a tunnel Stop closed carries revoked: %v", r)
		}
	}
	if n := len(ts.logs.records(t, "uplink: tunnel closed")); n != 2 {
		t.Errorf("%d tunnels closed, want 2", n)
	}
	if p := ts.ports.last(t); p != nil {
		t.Errorf("input port after Stop = %+v, want nil", p)
	}

	// Stop is for good, as plexd up's shutdown needs it to be while a pull
	// may still be applied.
	if err := ts.Apply(serveOn(port), nil); !errors.Is(err, ErrStopped) {
		t.Errorf("Apply after Stop = %v, want ErrStopped", err)
	}
	if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 5*time.Second); err == nil {
		c.Close()
		t.Error("an Apply after Stop bound the port")
	}
}

// A nil serve stops the role, and the next Apply serves again.
func TestServer_ApplyNilStopsTheRole(t *testing.T) {
	dest := startDestination(t, echo)
	ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest}, nil)
	port := freePort(t)
	ts.apply(serveOn(port), nil)
	tun := ts.connect("127.0.0.1", dest, "").status(http.StatusOK)
	ts.apply(nil, nil)
	if !tun.ended() {
		t.Error("a tunnel stayed open after Apply(nil)")
	}
	if p := ts.ports.last(t); p != nil {
		t.Errorf("input port after Apply(nil) = %+v, want nil", p)
	}
	ts.apply(serveOn(port), nil)
	if err := ts.connect("127.0.0.1", dest, "").status(http.StatusOK).roundTrip(); err != nil {
		t.Errorf("round trip after a new Apply: %v", err)
	}
}

func TestServer_InputPortAndAddresses(t *testing.T) {
	dest := startDestination(t, echo)
	var mu sync.Mutex
	ifaces := []netInterface{
		{name: "eth0", flags: net.FlagUp, addrs: addrs("192.0.2.10")},
		{name: "plexd0", flags: net.FlagUp, addrs: addrs("100.64.0.7")},
	}
	ts := newTestServer(t, ServerConfig{
		BaseURL:       "https://" + dest,
		Config:        Config{Enabled: true, AllowedSources: []string{"127.0.0.0/16", "::1/128"}},
		MeshInterface: "plexd0",
		MeshIP:        func() netip.Addr { return netip.MustParseAddr("192.0.2.99") },
	}, func(s *Server) {
		s.interfaces = func() ([]netInterface, error) {
			mu.Lock()
			defer mu.Unlock()
			return ifaces, nil
		}
	})
	port := freePort(t)
	ts.apply(serveOn(port), nil)
	signaled(ts.status.Changed())
	want := &hostfw.InputPort{
		Port:    uint16(port),
		Sources: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/16"), netip.MustParsePrefix("::1/128")},
		In:      []string{"eth0"},
	}
	if got := ts.ports.last(t); !reflect.DeepEqual(got, want) {
		t.Errorf("input port = %+v, want %+v", got, want)
	}
	if got := ts.RefreshAddresses(); !reflect.DeepEqual(got, addrs("192.0.2.10")) {
		t.Errorf("RefreshAddresses = %v, want [192.0.2.10]", got)
	}
	if signaled(ts.status.Changed()) {
		t.Error("an unchanged address set signaled")
	}

	mu.Lock()
	ifaces = append(ifaces, netInterface{name: "eth1", flags: net.FlagUp, addrs: addrs("198.51.100.4", "192.0.2.99")})
	mu.Unlock()
	if got := ts.RefreshAddresses(); !reflect.DeepEqual(got, addrs("192.0.2.10", "198.51.100.4")) {
		t.Errorf("RefreshAddresses = %v, want 192.0.2.10 and 198.51.100.4", got)
	}
	if !signaled(ts.status.Changed()) {
		t.Error("a changed address set did not signal")
	}
	if got := ts.ports.last(t); !reflect.DeepEqual(got.In, []string{"eth0", "eth1"}) {
		t.Errorf("input port In = %v, want eth0 and eth1", got.In)
	}

	ts.Stop()
	if p := ts.ports.last(t); p != nil {
		t.Errorf("input port after Stop = %+v, want nil", p)
	}
	ts.RefreshAddresses()
	if p := ts.ports.last(t); p != nil {
		t.Errorf("input port of a refresh without a listener = %+v, want nil", p)
	}
}

func TestNewServer_LocalSecretFiles(t *testing.T) {
	tests := []struct {
		name    string
		path    func(t *testing.T) string
		wantErr bool
	}{
		{"a missing file", func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing") }, true},
		{"31 bytes", func(t *testing.T) string { return writeSecret(t, strings.Repeat("s", 31)) }, true},
		{"257 bytes", func(t *testing.T) string { return writeSecret(t, strings.Repeat("s", 257)) }, true},
		{"a space", func(t *testing.T) string { return writeSecret(t, strings.Repeat("s", 31)+" s") }, true},
		{"32 bytes and a newline", func(t *testing.T) string { return writeSecret(t, strings.Repeat("s", 32)+"\n") }, false},
		{"256 bytes and CRLF", func(t *testing.T) string { return writeSecret(t, strings.Repeat("s", 256)+"\r\n") }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := tt.path(t)
			_, err := NewServer(ServerConfig{
				BaseURL: "https://api.example.com",
				Config:  Config{Enabled: true, AccessKeys: []AccessKeyConfig{{Name: "site-local", SecretFile: path}}},
			})
			if tt.wantErr {
				if err == nil || !strings.HasPrefix(err.Error(), "uplink: config: access_keys[0]: secret_file: ") {
					t.Errorf("NewServer = %v, want the secret_file error", err)
				}
				if err != nil && strings.Contains(err.Error(), "sssssssssssssssssssssssssssssss") {
					t.Errorf("the error holds the secret: %v", err)
				}
				return
			}
			if err != nil {
				t.Errorf("NewServer = %v, want nil", err)
			}
		})
	}

	// Without consent the files are not read.
	if _, err := NewServer(ServerConfig{
		BaseURL: "https://api.example.com",
		Config:  Config{AccessKeys: []AccessKeyConfig{{Name: "site-local", SecretFile: "/nonexistent/key"}}},
	}); err != nil {
		t.Errorf("NewServer without consent = %v, want nil", err)
	}
	if _, err := NewServer(ServerConfig{BaseURL: "not a url"}); err == nil {
		t.Error("NewServer with a base URL without a host = nil, want an error")
	}
}

// An Apply on a data directory whose key does not load serves nothing.
func TestServer_ApplyWithAnUnusableKey(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "uplink-tls.key"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	ts := newTestServer(t, ServerConfig{BaseURL: "https://api.example.com", DataDir: dir}, nil)
	port := freePort(t)
	if err := ts.Apply(serveOn(port), nil); err == nil || !strings.Contains(err.Error(), "uplink: TLS key ") {
		t.Errorf("Apply = %v, want the key error", err)
	}
	if _, known := ts.status.Get(); known {
		t.Error("an Apply that loaded no key set a status")
	}
	if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second); err == nil {
		c.Close()
		t.Error("a listener runs without a key")
	}
}

// announcedNodeID is the node id of the announcing test servers.
const announcedNodeID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1"

// recordingAnnouncer records each service a server announces, nil
// included, and checks in each call that the server does not hold its
// lock.
type recordingAnnouncer struct {
	t   *testing.T
	srv *Server

	mu    sync.Mutex
	calls []*dnssd.Service
}

func (a *recordingAnnouncer) Announce(svc *dnssd.Service) {
	free := make(chan struct{})
	go func() {
		a.srv.addresses()
		close(free)
	}()
	select {
	case <-free:
	case <-time.After(5 * time.Second):
		a.t.Error("Announce was called while the server held its lock")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, svc)
}

// take returns the calls since the last take.
func (a *recordingAnnouncer) take() []*dnssd.Service {
	a.mu.Lock()
	defer a.mu.Unlock()
	calls := a.calls
	a.calls = nil
	return calls
}

// expect checks that the calls since the last take are want, in order.
func (a *recordingAnnouncer) expect(t *testing.T, step string, want ...*dnssd.Service) {
	t.Helper()
	if got := a.take(); !reflect.DeepEqual(got, want) {
		t.Errorf("%s: announced %s, want %s", step, describeServices(got), describeServices(want))
	}
}

// describeServices prints announced services with their fields, nil as
// nil.
func describeServices(svcs []*dnssd.Service) string {
	parts := make([]string, len(svcs))
	for i, svc := range svcs {
		parts[i] = "nil"
		if svc != nil {
			parts[i] = fmt.Sprintf("%+v", *svc)
		}
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// newAnnouncingServer builds a test server of node announcedNodeID for the
// base URL https://cp.example, which announces through the returned
// recorder. ifaces, when not nil, is the interface list of every scan.
func newAnnouncingServer(t *testing.T, ifaces func() []netInterface) (*testServer, *recordingAnnouncer) {
	t.Helper()
	rec := &recordingAnnouncer{t: t}
	ts := newTestServer(t, ServerConfig{
		BaseURL:       "https://cp.example",
		NodeID:        announcedNodeID,
		Announcer:     rec,
		MeshInterface: "plexd0",
	}, func(s *Server) {
		if ifaces != nil {
			s.interfaces = func() ([]netInterface, error) { return ifaces(), nil }
		}
		rec.srv = s
	})
	return ts, rec
}

// service is what ts announces for a listener on port with addresses.
func (ts *testServer) service(port int, addresses []netip.Addr) *dnssd.Service {
	return &dnssd.Service{
		NodeID:       announcedNodeID,
		Port:         port,
		Fingerprint:  ts.keyFingerprint(),
		ControlPlane: "cp.example:443",
		Addresses:    addresses,
	}
}

func TestServer_AnnouncesTheListener(t *testing.T) {
	ts, rec := newAnnouncingServer(t, func() []netInterface {
		return []netInterface{
			{name: "eth0", flags: net.FlagUp, addrs: addrs("2001:db8::10", "192.0.2.10")},
			{name: "plexd0", flags: net.FlagUp, addrs: addrs("100.64.0.7")},
		}
	})
	rec.expect(t, "NewServer")
	port := freePort(t)
	ts.apply(serveOn(port), nil)
	if got := ts.listenPort(); got != port {
		t.Fatalf("listener on port %d, want %d", got, port)
	}
	// The listener presents the key of the fingerprint the server holds.
	conn, err := ts.dialTLS("127.0.0.1")
	if err != nil {
		t.Fatalf("dial the listener: %v", err)
	}
	conn.Close()
	if st, _ := ts.status.Get(); st.Fingerprint != ts.keyFingerprint() {
		t.Fatalf("status fingerprint %q, want %q", st.Fingerprint, ts.keyFingerprint())
	}
	rec.expect(t, "the first Apply", ts.service(port, addrs("192.0.2.10", "2001:db8::10")))

	ts.apply(serveOn(port), nil)
	rec.expect(t, "a second Apply with the same role")
	ts.RefreshAddresses()
	rec.expect(t, "a refresh of an unchanged set")
}

func TestServer_AnnouncesAMovedListener(t *testing.T) {
	ts, rec := newAnnouncingServer(t, nil)
	oldPort := freePort(t)
	ts.apply(serveOn(oldPort), nil)
	rec.expect(t, "the first Apply", ts.service(oldPort, addrs("192.0.2.10")))

	newPort := freePort(t)
	ts.apply(serveOn(newPort), nil)
	rec.expect(t, "an Apply on another port", ts.service(newPort, addrs("192.0.2.10")))
}

func TestServer_AnnouncesChangedAddresses(t *testing.T) {
	var mu sync.Mutex
	ifaces := []netInterface{{name: "eth0", flags: net.FlagUp, addrs: addrs("192.0.2.10")}}
	setInterfaces := func(list []netInterface) {
		mu.Lock()
		defer mu.Unlock()
		ifaces = list
	}
	ts, rec := newAnnouncingServer(t, func() []netInterface {
		mu.Lock()
		defer mu.Unlock()
		return ifaces
	})
	port := freePort(t)
	ts.apply(serveOn(port), nil)
	rec.expect(t, "the first Apply", ts.service(port, addrs("192.0.2.10")))

	setInterfaces([]netInterface{
		{name: "eth0", flags: net.FlagUp, addrs: addrs("192.0.2.10")},
		{name: "eth1", flags: net.FlagUp, addrs: addrs("198.51.100.4")},
	})
	if got := ts.RefreshAddresses(); !reflect.DeepEqual(got, addrs("192.0.2.10", "198.51.100.4")) {
		t.Errorf("RefreshAddresses = %v, want 192.0.2.10 and 198.51.100.4", got)
	}
	rec.expect(t, "a refresh of a changed set", ts.service(port, addrs("192.0.2.10", "198.51.100.4")))

	// Without a listener a changed set announces nothing.
	ts.apply(nil, nil)
	rec.expect(t, "serve: null", nil)
	setInterfaces([]netInterface{{name: "eth1", flags: net.FlagUp, addrs: addrs("198.51.100.4")}})
	if got := ts.RefreshAddresses(); !reflect.DeepEqual(got, addrs("198.51.100.4")) {
		t.Errorf("RefreshAddresses without a listener = %v, want 198.51.100.4", got)
	}
	rec.expect(t, "a refresh without a listener")
}

func TestServer_AnnouncesNilWhenTheListenerStops(t *testing.T) {
	t.Run("serve: null", func(t *testing.T) {
		ts, rec := newAnnouncingServer(t, nil)
		port := freePort(t)
		ts.apply(serveOn(port), nil)
		rec.expect(t, "Apply", ts.service(port, addrs("192.0.2.10")))
		ts.apply(nil, nil)
		rec.expect(t, "serve: null", nil)
		ts.apply(nil, nil)
		rec.expect(t, "a second serve: null")
		ts.RefreshAddresses()
		rec.expect(t, "a refresh after serve: null")

		// The next Apply announces again.
		ts.apply(serveOn(port), nil)
		rec.expect(t, "an Apply after serve: null", ts.service(port, addrs("192.0.2.10")))
	})
	t.Run("Stop", func(t *testing.T) {
		ts, rec := newAnnouncingServer(t, nil)
		port := freePort(t)
		ts.apply(serveOn(port), nil)
		rec.expect(t, "Apply", ts.service(port, addrs("192.0.2.10")))
		ts.Stop()
		rec.expect(t, "Stop", nil)
		ts.Stop()
		if err := ts.Apply(serveOn(port), nil); !errors.Is(err, ErrStopped) {
			t.Errorf("Apply after Stop = %v, want ErrStopped", err)
		}
		ts.RefreshAddresses()
		rec.expect(t, "a second Stop, an Apply and a refresh after Stop")
	})
	t.Run("Stop without a listener", func(t *testing.T) {
		ts, rec := newAnnouncingServer(t, nil)
		ts.Stop()
		rec.expect(t, "Stop")
	})
}

func TestServer_AnnouncesNoServiceForAPortThatDoesNotBind(t *testing.T) {
	holder, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer holder.Close()
	held := holder.Addr().(*net.TCPAddr).Port
	ts, rec := newAnnouncingServer(t, nil)

	if err := ts.Apply(serveOn(held), nil); err == nil {
		t.Fatal("Apply on a held port = nil, want the bind error")
	}
	rec.expect(t, "an Apply on a held port")

	port := freePort(t)
	ts.apply(serveOn(port), nil)
	rec.expect(t, "an Apply on a free port", ts.service(port, addrs("192.0.2.10")))
	if err := ts.Apply(serveOn(held), nil); err == nil {
		t.Fatal("Apply that moves the listener to a held port = nil, want the bind error")
	}
	rec.expect(t, "a move to a held port", nil)
	if err := ts.Apply(serveOn(held), nil); err == nil {
		t.Fatal("a second Apply on a held port = nil, want the bind error")
	}
	rec.expect(t, "a second Apply on a held port")

	holder.Close()
	ts.apply(serveOn(held), nil)
	rec.expect(t, "an Apply once the port is free", ts.service(held, addrs("192.0.2.10")))
}

// Announcements made beside each other reach the Announcer in order: no
// call repeats the one before it, and the last names the server's state.
func TestServer_AnnouncementsKeepTheirOrder(t *testing.T) {
	var mu sync.Mutex
	scans := 0
	sets := [2][]netInterface{
		{{name: "eth0", flags: net.FlagUp, addrs: addrs("192.0.2.10")}},
		{{name: "eth0", flags: net.FlagUp, addrs: addrs("192.0.2.10", "198.51.100.4")}},
	}
	ts, rec := newAnnouncingServer(t, func() []netInterface {
		mu.Lock()
		defer mu.Unlock()
		scans++
		return sets[scans%2]
	})
	port := freePort(t)
	ts.apply(serveOn(port), nil)

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 50 {
				ts.RefreshAddresses()
			}
		})
	}
	wg.Go(func() {
		for range 20 {
			if err := ts.Apply(serveOn(port), nil); err != nil {
				t.Errorf("Apply: %v", err)
				return
			}
		}
	})
	wg.Wait()

	calls := rec.take()
	if len(calls) == 0 {
		t.Fatal("nothing was announced")
	}
	for i := 1; i < len(calls); i++ {
		if reflect.DeepEqual(calls[i], calls[i-1]) {
			t.Errorf("call %d repeats call %d: %s", i, i-1, describeServices(calls[i-1:i+1]))
		}
	}
	if last, want := calls[len(calls)-1], ts.service(port, ts.addresses()); !reflect.DeepEqual(last, want) {
		t.Errorf("last call %s, want %s", describeServices(calls[len(calls)-1:]), describeServices([]*dnssd.Service{want}))
	}
}
