package api

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/proxytest"
	"github.com/plexsphere/plexd/internal/tlstest"
)

// The uplink Nodes of the tests, and the access key their stand-ins ask for.
const (
	uplinkA = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1"
	uplinkB = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2"
	uplinkC = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c3"

	uplinkKeyName   = "uplink-key-name-under-test"
	uplinkKeySecret = "uplink-secret-under-test-0123456789-abcdefgh"
)

// relay forwards every connection it accepts on a loopback port to target
// and counts the connections it accepted and those that ended. While down it
// closes each connection it accepts at once, and setDown closes the open
// ones, so a dial through it fails after its TCP connect.
type relay struct {
	ln       net.Listener
	target   string
	accepted atomic.Int64
	ended    atomic.Int64
	down     atomic.Bool

	mu    sync.Mutex
	conns map[net.Conn]struct{}
	wg    sync.WaitGroup
}

// startRelay runs a relay to target until the test ends.
func startRelay(t *testing.T, target string) *relay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("relay: listen: %v", err)
	}
	r := &relay{ln: ln, target: target, conns: map[net.Conn]struct{}{}}
	r.wg.Add(1)
	go r.serve()
	t.Cleanup(func() {
		_ = ln.Close()
		r.closeAll()
		r.wg.Wait()
	})
	return r
}

// addr is the relay's host:port.
func (r *relay) addr() string { return r.ln.Addr().String() }

// setDown takes the relay down, closing every open connection, or up.
func (r *relay) setDown(down bool) {
	r.down.Store(down)
	if down {
		r.closeAll()
	}
}

func (r *relay) closeAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for conn := range r.conns {
		_ = conn.Close()
	}
}

// track adds conn to the open connections, and reports false, closing
// conn, when the relay is down.
func (r *relay) track(conn net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.down.Load() {
		_ = conn.Close()
		return false
	}
	r.conns[conn] = struct{}{}
	return true
}

func (r *relay) untrack(conns ...net.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, conn := range conns {
		delete(r.conns, conn)
		_ = conn.Close()
	}
}

func (r *relay) serve() {
	defer r.wg.Done()
	for {
		in, err := r.ln.Accept()
		if err != nil {
			return
		}
		r.accepted.Add(1)
		r.wg.Add(1)
		go r.forward(in)
	}
}

func (r *relay) forward(in net.Conn) {
	defer r.wg.Done()
	defer r.ended.Add(1)
	if !r.track(in) {
		return
	}
	out, err := net.Dial("tcp", r.target)
	if err != nil {
		r.untrack(in)
		return
	}
	if !r.track(out) {
		r.untrack(in)
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(out, in); done <- struct{}{} }()
	go func() { _, _ = io.Copy(in, out); done <- struct{}{} }()
	<-done
	r.untrack(in, out)
	<-done
}

// closedAddr returns a loopback host:port that refuses every dial until the
// test ends: the local port of a connection the test holds, which no
// listener on port 0 is handed (see holdClosedPort in internal/bridge).
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("closed port: listen: %v", err)
	}
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}}
	conn, err := dialer.Dial("tcp", ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("closed port: dial: %v", err)
	}
	peer, err := ln.Accept()
	if err != nil {
		_ = conn.Close()
		_ = ln.Close()
		t.Fatalf("closed port: accept: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.(*net.TCPConn).SetLinger(0)
		_ = conn.Close()
		_ = peer.Close()
		_ = ln.Close()
	})
	return conn.LocalAddr().String()
}

// directGate is the direct route of a client: every dial of it is counted,
// and while down it goes to a closed loopback port, which refuses it.
type directGate struct {
	down  atomic.Bool
	dials atomic.Int64
}

// gateDirect puts a directGate in front of the direct route of c.
func gateDirect(t *testing.T, c *ControlPlane) *directGate {
	t.Helper()
	closed := closedAddr(t)
	g := &directGate{}
	dial := c.configured.dialer.dial
	c.configured.dialer.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		g.dials.Add(1)
		if g.down.Load() {
			address = closed
		}
		return dial(ctx, network, address)
	}
	return g
}

// uplinkRig is a control plane whose CA the client trusts, with a client of
// it whose direct route is gated and whose log is captured.
type uplinkRig struct {
	ca     *tlstest.CA
	cp     *httptest.Server
	cpAddr string
	logs   *logCapture
	c      *ControlPlane
	direct *directGate
}

// newUplinkRig starts a control plane that answers every request with {}
// and builds a client of it from cfg; see newUplinkRigServing.
func newUplinkRig(t *testing.T, cfg Config) *uplinkRig {
	t.Helper()
	return newUplinkRigServing(t, cfg, okJSONHandler())
}

// newUplinkRigServing starts a control plane that serves handler and builds
// a client of it from cfg, whose BaseURL it sets, and its TLSCAFile unless
// cfg skips the verification.
func newUplinkRigServing(t *testing.T, cfg Config, handler http.Handler) *uplinkRig {
	t.Helper()
	return newUplinkRigOf(t, tlstest.NewCA(t), cfg, handler)
}

// newUplinkRigOf is newUplinkRigServing with a control plane of ca, for a
// test that needs ca before it builds the client.
func newUplinkRigOf(t *testing.T, ca *tlstest.CA, cfg Config, handler http.Handler) *uplinkRig {
	t.Helper()
	r := &uplinkRig{ca: ca, logs: &logCapture{}}
	r.cp = r.ca.Server(t, handler)
	r.cpAddr = strings.TrimPrefix(r.cp.URL, "https://")
	cfg.BaseURL = r.cp.URL
	if !cfg.TLSInsecureSkipVerify {
		cfg.TLSCAFile = r.ca.File()
	}
	r.c = newProxyClient(t, cfg, slog.New(r.logs))
	r.direct = gateDirect(t, r.c)
	return r
}

// standin is a TLS CONNECT proxy in the place of an uplink Node's
// listener, whose key the test made. front is the address a route dials,
// and counts its connections; back sits between the stand-in and the
// control plane, one connection per tunnel.
type standin struct {
	proxy *proxytest.Proxy
	front *relay
	back  *relay
	pin   [32]byte
}

// standinTLS returns a TLS server configuration with a fresh key, and the
// fingerprint that pins the key.
func standinTLS(t *testing.T) (*tls.Config, [32]byte) {
	t.Helper()
	cfg := tlstest.NewCA(t).ServerTLSConfig(t)
	return cfg, sha256.Sum256(cfg.Certificates[0].Leaf.RawSubjectPublicKeyInfo)
}

// startStandin runs a stand-in that admits CONNECTs to the control plane
// only, unless opts names another Target.
func (r *uplinkRig) startStandin(t *testing.T, opts proxytest.Options) *standin {
	t.Helper()
	cfg, pin := standinTLS(t)
	back := startRelay(t, r.cpAddr)
	opts.TLS = cfg
	if opts.Target == "" {
		opts.Target = r.cpAddr
	}
	opts.Upstream = back.addr()
	p := startProxy(t, opts)
	return &standin{proxy: p, front: startRelay(t, p.Addr().String()), back: back, pin: pin}
}

// route returns an uplink route for nodeID to s, at priority 100 and
// without a key.
func (s *standin) route(t *testing.T, nodeID string) UplinkRoute {
	t.Helper()
	host, port := splitAddr(t, s.front.addr())
	return UplinkRoute{NodeID: nodeID, Addresses: []string{host}, Port: port, Priority: 100, Fingerprint: s.pin}
}

// withKey returns u holding the test's access key.
func withKey(u UplinkRoute) UplinkRoute {
	u.KeyName, u.KeySecret = uplinkKeyName, uplinkKeySecret
	return u
}

func splitAddr(t *testing.T, addr string) (string, int) {
	t.Helper()
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split %q: %v", addr, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("port of %q: %v", addr, err)
	}
	return host, port
}

// wantNoSecrets fails when the access key's secret, its name, the
// base64 credentials or a Proxy-Authorization value appear in an error or
// in a captured log line.
func wantNoSecrets(t *testing.T, logs *logCapture, errs ...error) {
	t.Helper()
	credentials := base64.StdEncoding.EncodeToString([]byte(uplinkKeyName + ":" + uplinkKeySecret))
	for _, text := range []string{uplinkKeySecret, uplinkKeyName, credentials, "Basic ", "Proxy-Authorization"} {
		for _, err := range errs {
			if err != nil && strings.Contains(err.Error(), text) {
				t.Errorf("error %q holds %q", err, text)
			}
		}
		wantNoRecordContains(t, logs, text)
	}
}

// uplinkErrorOf returns the *UplinkError err wraps, failing the test when
// there is none.
func uplinkErrorOf(t *testing.T, err error) *UplinkError {
	t.Helper()
	var uerr *UplinkError
	if !errors.As(err, &uerr) {
		t.Fatalf("error %v holds no *UplinkError", err)
	}
	return uerr
}

func TestUplinkDial_ReachesTheControlPlane(t *testing.T) {
	r := newUplinkRig(t, Config{})
	s := r.startStandin(t, proxytest.Options{Username: uplinkKeyName, Password: uplinkKeySecret})
	r.direct.down.Store(true)
	r.c.SetUplinks([]UplinkRoute{withKey(s.route(t, uplinkA))})

	err := getHealth(r.c)
	if err != nil {
		t.Fatalf("GetJSON through the uplink: %v", err)
	}
	stats := s.proxy.Stats()
	if stats.Tunnels != 1 || stats.RefusedAuth != 0 {
		t.Errorf("stand-in stats = %+v, want 1 tunnel and no 407", stats)
	}
	if len(stats.Targets) != 1 || stats.Targets[0] != r.cpAddr {
		t.Errorf("stand-in targets = %v, want [%s]", stats.Targets, r.cpAddr)
	}
	if got, want := r.c.Path(), (ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkA}); got != want {
		t.Errorf("Path() = %+v, want %+v", got, want)
	}
	wantNoSecrets(t, r.logs, err)
}

func TestUplinkDial_RefusesAWrongPin(t *testing.T) {
	r := newUplinkRig(t, Config{})
	// A TLS listener with a key the route does not pin, which counts the
	// application bytes it reads after its handshake.
	cfg, _ := standinTLS(t)
	_, otherPin := standinTLS(t)
	var read atomic.Int64
	listener := fakeControlPlaneListener(t, func(conn net.Conn) {
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		tlsConn := tls.Server(conn, cfg)
		_ = tlsConn.Handshake()
		n, _ := io.Copy(io.Discard, tlsConn)
		read.Add(n)
	})
	addr := strings.TrimPrefix(listener, "http://")
	host, port := splitAddr(t, addr)
	r.direct.down.Store(true)
	r.c.SetUplinks([]UplinkRoute{withKey(UplinkRoute{NodeID: uplinkA, Addresses: []string{host}, Port: port, Priority: 100, Fingerprint: otherPin})})

	err := getHealth(r.c)
	if !errors.Is(err, ErrUplinkPinMismatch) {
		t.Fatalf("GetJSON = %v, want ErrUplinkPinMismatch", err)
	}
	want := "api: uplink Node " + uplinkA + " at " + addr + ": the listener's key does not match the pinned fingerprint"
	if got := uplinkErrorOf(t, err).Error(); got != want {
		t.Errorf("uplink error = %q, want %q", got, want)
	}
	r.c.httpClient.CloseIdleConnections()
	time.Sleep(100 * time.Millisecond)
	if n := read.Load(); n != 0 {
		t.Errorf("the listener read %d application bytes, want 0", n)
	}
	wantNoSecrets(t, r.logs, err)
}

func TestUplinkDial_NoKeyNoAuthorization(t *testing.T) {
	r := newUplinkRig(t, Config{})
	s := r.startStandin(t, proxytest.Options{Username: uplinkKeyName, Password: uplinkKeySecret})
	r.direct.down.Store(true)
	route := s.route(t, uplinkA)
	r.c.SetUplinks([]UplinkRoute{route})

	err := getHealth(r.c)
	uerr := uplinkErrorOf(t, err)
	if uerr.StatusCode != 407 {
		t.Errorf("StatusCode = %d, want 407", uerr.StatusCode)
	}
	want := "api: uplink Node " + uplinkA + " at " + s.front.addr() + " refused CONNECT to " + r.cpAddr + ": 407 Proxy Authentication Required"
	if got := uerr.Error(); got != want {
		t.Errorf("uplink error = %q, want %q", got, want)
	}
	if got := s.proxy.Stats().RefusedAuth; got != 1 {
		t.Errorf("stand-in answered 407 %d times, want 1", got)
	}
	wantNoSecrets(t, r.logs, err)
}

// The route's addresses share its port, so the first is the IPv4 loopback
// address at a port held closed and the second the stand-in on the IPv6
// loopback address at the same port.
func TestUplinkDial_TriesAddressesInOrder(t *testing.T) {
	r := newUplinkRig(t, Config{})
	cfg, pin := standinTLS(t)
	var p *proxytest.Proxy
	var port int
	for range 5 {
		_, port = splitAddr(t, closedAddr(t))
		var err error
		if p, err = proxytest.Listen(net.JoinHostPort("::1", strconv.Itoa(port)), proxytest.Options{TLS: cfg, Target: r.cpAddr}); err == nil {
			break
		}
		t.Logf("stand-in on [::1]:%d: %v", port, err)
	}
	if p == nil {
		t.Skip("no IPv6 loopback port beside a held IPv4 one")
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- p.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-served })

	r.direct.down.Store(true)
	r.c.SetUplinks([]UplinkRoute{{NodeID: uplinkA, Addresses: []string{"127.0.0.1", "::1"}, Port: port, Priority: 100, Fingerprint: pin}})

	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON = %v, want the second address to carry it", err)
	}
	if got := p.Stats().Tunnels; got != 1 {
		t.Errorf("stand-in tunnels = %d, want 1", got)
	}
	for _, e := range r.logs.find("control plane path changed") {
		if want := net.JoinHostPort("::1", strconv.Itoa(port)); e.attrs["address"] != want {
			t.Errorf("path changed address = %q, want %q", e.attrs["address"], want)
		}
	}
}

func TestUplinkDial_VerifiesTheControlPlaneInsideTheTunnel(t *testing.T) {
	r := newUplinkRig(t, Config{})
	// A control plane the client's CA did not sign, which the stand-in
	// reaches in place of the trusted one.
	foreign := tlstest.NewCA(t).Server(t, okJSONHandler())
	cfg, pin := standinTLS(t)
	p := startProxy(t, proxytest.Options{TLS: cfg, Target: r.cpAddr, Upstream: strings.TrimPrefix(foreign.URL, "https://")})
	host, port := splitAddr(t, p.Addr().String())
	r.direct.down.Store(true)
	r.c.SetUplinks([]UplinkRoute{{NodeID: uplinkA, Addresses: []string{host}, Port: port, Priority: 100, Fingerprint: pin}})

	err := getHealth(r.c)
	uerr := uplinkErrorOf(t, err)
	var unknown x509.UnknownAuthorityError
	if !errors.As(uerr, &unknown) {
		t.Errorf("uplink error %v wraps no x509.UnknownAuthorityError", uerr)
	}
	if !strings.Contains(uerr.Error(), "x509: certificate signed by unknown authority") {
		t.Errorf("uplink error = %q, want it to name the unknown authority", uerr)
	}
	if got := p.Stats().Tunnels; got != 1 {
		t.Errorf("stand-in tunnels = %d, want 1: the pin matched", got)
	}
}

// The attempt is dialed on its own: the request's own timeout would end the
// request first and leave the dial's error unread.
func TestUplinkDial_SilentListenerEndsWithTheRequestTimeout(t *testing.T) {
	ended := make(chan error, 1)
	silent := fakeControlPlaneListener(t, func(conn net.Conn) {
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err := io.Copy(io.Discard, conn)
		ended <- err
	})
	host, port := splitAddr(t, strings.TrimPrefix(silent, "http://"))
	c := newProxyClient(t, Config{BaseURL: "https://cp.example", RequestTimeout: 300 * time.Millisecond}, discardLogger())
	_, pin := standinTLS(t)

	start := time.Now()
	_, _, err := c.dialUplink(context.Background(), &UplinkRoute{NodeID: uplinkA, Addresses: []string{host}, Port: port, Fingerprint: pin}, "cp.example:443")
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("the attempt ended after %v, want within 2s", elapsed)
	}
	_ = uplinkErrorOf(t, err)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("error %v does not wrap os.ErrDeadlineExceeded", err)
	}
	select {
	case err := <-ended:
		if errors.Is(err, os.ErrDeadlineExceeded) {
			t.Error("the connection was still open 5s later, want it closed after the request timeout")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the listener saw no connection")
	}
}

// Each test above checks its own errors and log; this one adds the refusal
// of a key the stand-in does not know, whose CONNECT carried the key.
func TestUplinkDial_KeepsSecretsOut(t *testing.T) {
	r := newUplinkRig(t, Config{})
	s := r.startStandin(t, proxytest.Options{Username: uplinkKeyName, Password: "another-secret-the-route-does-not-hold-0123"})
	r.direct.down.Store(true)
	r.c.SetUplinks([]UplinkRoute{withKey(s.route(t, uplinkA))})

	err := getHealth(r.c)
	if uerr := uplinkErrorOf(t, err); uerr.StatusCode != 407 {
		t.Fatalf("StatusCode = %d, want 407", uerr.StatusCode)
	}
	if len(r.logs.find("control plane path failed")) == 0 {
		t.Error("no path failure was logged, want the log to be checked with one")
	}
	wantNoSecrets(t, r.logs, err)
}
