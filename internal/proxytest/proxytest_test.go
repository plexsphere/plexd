package proxytest

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/plexsphere/plexd/internal/tlstest"
)

// TestMain fails the package when a test leaves a goroutine behind, which
// Serve must not: it waits for every tunnel before it returns.
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

// ioTimeout bounds every read and write of a test's connection.
const ioTimeout = 5 * time.Second

// startProxy runs a proxy on a loopback port until the test ends.
func startProxy(t *testing.T, opts Options) *Proxy {
	t.Helper()
	p, err := Listen("127.0.0.1:0", opts)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- p.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return p
}

// startEcho runs a TCP server that sends back what it reads, until the test
// ends, and returns its address.
func startEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		<-done
	})
	return ln.Addr().String()
}

// closedAddr returns a loopback address nothing listens on.
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// dialProxy opens a TCP connection to p, closed when the test ends.
func dialProxy(t *testing.T, p *Proxy) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", p.Addr().String(), ioTimeout)
	if err != nil {
		t.Fatalf("dial the proxy: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(ioTimeout)); err != nil {
		t.Fatal(err)
	}
	return conn
}

// request sends method for target over conn, with authorization as its
// Proxy-Authorization header unless it is empty, and returns the answer and
// the reader that holds what follows it.
func request(t *testing.T, conn net.Conn, method, target, authorization string) (*http.Response, *bufio.Reader) {
	t.Helper()
	head := method + " " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if authorization != "" {
		head += "Proxy-Authorization: " + authorization + "\r\n"
	}
	if _, err := io.WriteString(conn, head+"\r\n"); err != nil {
		t.Fatalf("send %s: %v", method, err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		t.Fatalf("read the answer to %s: %v", method, err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp, br
}

// wantEcho sends text over conn and expects it back from r.
func wantEcho(t *testing.T, conn net.Conn, r io.Reader, text string) {
	t.Helper()
	if _, err := io.WriteString(conn, text); err != nil {
		t.Fatalf("write through the tunnel: %v", err)
	}
	got := make([]byte, len(text))
	if _, err := io.ReadFull(r, got); err != nil {
		t.Fatalf("read through the tunnel: %v", err)
	}
	if string(got) != text {
		t.Errorf("the tunnel returned %q, want %q", got, text)
	}
}

func wantStats(t *testing.T, p *Proxy, want Stats) {
	t.Helper()
	if got := p.Stats(); !reflect.DeepEqual(got, want) {
		t.Errorf("Stats() = %+v, want %+v", got, want)
	}
}

func TestProxy_Tunnel(t *testing.T) {
	target := startEcho(t)
	p := startProxy(t, Options{})
	wantStats(t, p, Stats{})

	conn := dialProxy(t, p)
	resp, br := request(t, conn, http.MethodConnect, target, "")
	if resp.Status != "200 Connection Established" {
		t.Fatalf("status = %q, want 200 Connection Established", resp.Status)
	}
	wantEcho(t, conn, br, "ping")
	wantStats(t, p, Stats{Tunnels: 1, Targets: []string{target}})
}

// TestProxy_TunnelCarriesBytesSentWithTheConnect pins that bytes a client
// sends in one write with its CONNECT reach the target: the proxy's reader
// takes them off the connection together with the request.
func TestProxy_TunnelCarriesBytesSentWithTheConnect(t *testing.T) {
	target := startEcho(t)
	conn := dialProxy(t, startProxy(t, Options{}))

	if _, err := io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\nearly"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got := make([]byte, len("early"))
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "early" {
		t.Errorf("the tunnel returned %q (%v), want early", got, err)
	}
}

func TestProxy_RefusesWrongCredentials(t *testing.T) {
	target := startEcho(t)
	p := startProxy(t, Options{Username: "u", Password: "p"})

	basic := func(credentials string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(credentials))
	}
	for _, authorization := range []string{"", basic("u:wrong")} {
		resp, _ := request(t, dialProxy(t, p), http.MethodConnect, target, authorization)
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Errorf("Proxy-Authorization %q: status = %d, want 407", authorization, resp.StatusCode)
		}
		if got, want := resp.Header.Get("Proxy-Authenticate"), `Basic realm="plexd-test"`; got != want {
			t.Errorf("Proxy-Authorization %q: Proxy-Authenticate = %q, want %q", authorization, got, want)
		}
	}
	wantStats(t, p, Stats{RefusedAuth: 2})

	resp, _ := request(t, dialProxy(t, p), http.MethodConnect, target, basic("u:p"))
	if resp.StatusCode != http.StatusOK {
		t.Errorf("right credentials: status = %d, want 200", resp.StatusCode)
	}
	wantStats(t, p, Stats{Tunnels: 1, RefusedAuth: 2, Targets: []string{target}})
}

func TestProxy_RefusesAnotherTarget(t *testing.T) {
	target := startEcho(t)
	p := startProxy(t, Options{Target: "cp.example:443"})

	resp, _ := request(t, dialProxy(t, p), http.MethodConnect, target, "")
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", resp.StatusCode)
	}
	wantStats(t, p, Stats{RefusedTarget: 1})
}

func TestProxy_UpstreamDown(t *testing.T) {
	p := startProxy(t, Options{})

	resp, _ := request(t, dialProxy(t, p), http.MethodConnect, closedAddr(t), "")
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", resp.StatusCode)
	}
	wantStats(t, p, Stats{})
}

// The proxy has credentials, so the test also pins that a request other than
// CONNECT is refused for its method, before its credentials are looked at.
func TestProxy_NotConnect(t *testing.T) {
	p := startProxy(t, Options{Username: "u", Password: "p"})

	resp, _ := request(t, dialProxy(t, p), http.MethodGet, "http://cp.example/v1/health", "")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", resp.StatusCode)
	}
	wantStats(t, p, Stats{OtherRequests: 1})
}

// The name is under .invalid, which never resolves (RFC 6761), so the tunnel
// can only have reached the upstream.
func TestProxy_UpstreamReplacesTheTarget(t *testing.T) {
	const target = "cp.invalid:443"
	p := startProxy(t, Options{Upstream: startEcho(t)})

	conn := dialProxy(t, p)
	resp, br := request(t, conn, http.MethodConnect, target, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	wantEcho(t, conn, br, "ping")
	wantStats(t, p, Stats{Tunnels: 1, Targets: []string{target}})
}

// The client offers h2 and the configuration names it, so only a proxy that
// drops it negotiates no protocol.
func TestProxy_TLSListener(t *testing.T) {
	target := startEcho(t)
	ca := tlstest.NewCA(t)
	cfg := ca.ServerTLSConfig(t)
	cfg.NextProtos = []string{"h2", "http/1.1"}
	p := startProxy(t, Options{TLS: cfg})

	caPEM, err := os.ReadFile(ca.File())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("the CA file holds no certificate")
	}
	conn := tls.Client(dialProxy(t, p), &tls.Config{
		RootCAs:    roots,
		ServerName: "localhost",
		NextProtos: []string{"h2", "http/1.1"},
	})
	if err := conn.Handshake(); err != nil {
		t.Fatalf("handshake with the proxy: %v", err)
	}
	if got := conn.ConnectionState().NegotiatedProtocol; got != "" {
		t.Errorf("negotiated protocol = %q, want none", got)
	}
	resp, br := request(t, conn, http.MethodConnect, target, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	wantEcho(t, conn, br, "ping")
	wantStats(t, p, Stats{Tunnels: 1, Targets: []string{target}})
}

// Beside the open tunnel, the test holds a connection that never sends its
// request, which Serve must close too.
func TestProxy_ServeEndsWithContext(t *testing.T) {
	target := startEcho(t)
	p, err := Listen("127.0.0.1:0", Options{})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- p.Serve(ctx) }()

	silent := dialProxy(t, p)
	conn := dialProxy(t, p)
	resp, br := request(t, conn, http.MethodConnect, target, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	wantEcho(t, conn, br, "ping")

	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Errorf("Serve = %v, want nil", err)
		}
	case <-time.After(ioTimeout):
		t.Fatal("Serve did not return after its context ended")
	}
	for name, r := range map[string]io.Reader{"tunnel": br, "silent connection": silent} {
		_, err := r.Read(make([]byte, 1))
		if err == nil {
			t.Errorf("the %s still delivers bytes, want it closed", name)
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Errorf("the %s is still open after Serve returned", name)
		}
	}
	if late, err := net.DialTimeout("tcp", p.Addr().String(), ioTimeout); err == nil {
		late.Close()
		t.Error("the listener still accepts connections")
	}
}
