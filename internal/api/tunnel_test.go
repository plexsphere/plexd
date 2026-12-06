package api

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/proxytest"
	"github.com/plexsphere/plexd/internal/tlstest"
)

// startEcho runs a TCP listener on a loopback port that reads one line from
// each connection, answers "echo: " and the line, and closes. It returns its
// address and stops when the test ends.
func startEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer conn.Close()
				line, err := bufio.NewReader(conn).ReadString('\n')
				if err != nil {
					return
				}
				_, _ = io.WriteString(conn, "echo: "+line)
			})
		}
	})
	t.Cleanup(func() {
		ln.Close()
		wg.Wait()
	})
	return ln.Addr().String()
}

// tunnelRoundTrip sends msg and a newline through conn and reads the answer
// until the far end closes.
func tunnelRoundTrip(t *testing.T, conn net.Conn, msg string) string {
	t.Helper()
	if _, err := io.WriteString(conn, msg+"\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return strings.TrimSuffix(string(got), "\n")
}

// tunnelClient builds a client whose proxy_url is proxyURL, or none for "".
func tunnelClient(t *testing.T, proxyURL, caFile string, connectTimeout time.Duration) *ControlPlane {
	t.Helper()
	return newProxyClient(t, Config{
		BaseURL:        "https://cp.example.test",
		ProxyURL:       proxyURL,
		ProxyCAFile:    caFile,
		ConnectTimeout: connectTimeout,
	}, slog.New(slog.DiscardHandler))
}

func TestDialTunnel_WithoutProxy(t *testing.T) {
	target := startEcho(t)
	c := tunnelClient(t, "", "", 0)

	conn, err := c.DialTunnel(context.Background(), target)
	if err != nil {
		t.Fatalf("DialTunnel: %v", err)
	}
	defer conn.Close()
	if got := tunnelRoundTrip(t, conn, "ping"); got != "echo: ping" {
		t.Errorf("answer = %q, want %q", got, "echo: ping")
	}
}

// The plain proxy admits the tunnel only with its credentials and to the one
// target, so a tunnel that carries bytes sent both.
func TestDialTunnel_ThroughAPlainProxyWithCredentials(t *testing.T) {
	target := startEcho(t)
	p := startProxy(t, proxytest.Options{Username: "e2e", Password: "proxy-secret", Target: target})
	c := tunnelClient(t, "http://e2e:proxy-secret@"+p.Addr().String(), "", 0)

	conn, err := c.DialTunnel(context.Background(), target)
	if err != nil {
		t.Fatalf("DialTunnel: %v", err)
	}
	defer conn.Close()
	if got := tunnelRoundTrip(t, conn, "ping"); got != "echo: ping" {
		t.Errorf("answer = %q, want %q", got, "echo: ping")
	}
	stats := p.Stats()
	if stats.Tunnels != 1 || stats.RefusedAuth != 0 || stats.RefusedTarget != 0 {
		t.Errorf("proxy stats = %+v, want 1 tunnel and no refusal", stats)
	}
	if len(stats.Targets) != 1 || stats.Targets[0] != target {
		t.Errorf("proxy targets = %v, want [%s]", stats.Targets, target)
	}
}

// An https proxy is verified against proxy_ca_file, as the transport verifies
// it; the system roots do not hold the test CA.
func TestDialTunnel_ThroughATLSProxy(t *testing.T) {
	target := startEcho(t)
	ca := tlstest.NewCA(t)

	t.Run("with proxy_ca_file", func(t *testing.T) {
		p := startProxy(t, proxytest.Options{TLS: ca.ServerTLSConfig(t), Target: target})
		c := tunnelClient(t, "https://"+p.Addr().String(), ca.File(), 0)
		conn, err := c.DialTunnel(context.Background(), target)
		if err != nil {
			t.Fatalf("DialTunnel: %v", err)
		}
		defer conn.Close()
		if got := tunnelRoundTrip(t, conn, "ping"); got != "echo: ping" {
			t.Errorf("answer = %q, want %q", got, "echo: ping")
		}
		if got := p.Stats().Tunnels; got != 1 {
			t.Errorf("proxy tunnels = %d, want 1", got)
		}
	})

	t.Run("without proxy_ca_file", func(t *testing.T) {
		p := startProxy(t, proxytest.Options{TLS: ca.ServerTLSConfig(t), Target: target})
		c := tunnelClient(t, "https://"+p.Addr().String(), "", 0)
		conn, err := c.DialTunnel(context.Background(), target)
		if err == nil {
			conn.Close()
			t.Fatal("DialTunnel = nil, want a verification error")
		}
		var verifyErr *tls.CertificateVerificationError
		if !errors.As(err, &verifyErr) {
			t.Errorf("DialTunnel error = %v, want an x509 verification error", err)
		}
		if got := p.Stats().Tunnels; got != 0 {
			t.Errorf("proxy tunnels = %d, want 0", got)
		}
	})
}

func TestDialTunnel_Refused(t *testing.T) {
	target := startEcho(t)
	tests := []struct {
		name   string
		user   string
		target string
		want   int
	}{
		{name: "wrong credentials", user: "e2e:wrong", target: target, want: 407},
		{name: "a target the proxy refuses", user: "e2e:proxy-secret", target: "127.0.0.1:1", want: 403},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := startProxy(t, proxytest.Options{Username: "e2e", Password: "proxy-secret", Target: target})
			c := tunnelClient(t, "http://"+tt.user+"@"+p.Addr().String(), "", 0)
			conn, err := c.DialTunnel(context.Background(), tt.target)
			if err == nil {
				conn.Close()
				t.Fatal("DialTunnel = nil, want a refusal")
			}
			var connectErr *ProxyConnectError
			if !errors.As(err, &connectErr) {
				t.Fatalf("DialTunnel error = %v, want *ProxyConnectError", err)
			}
			if connectErr.StatusCode != tt.want || connectErr.Target != tt.target || connectErr.Proxy != p.Addr().String() {
				t.Errorf("ProxyConnectError = %+v, want status %d, target %s, proxy %s", connectErr, tt.want, tt.target, p.Addr())
			}
		})
	}
}

// startFakeProxy runs a listener that hands each connection to serve, and
// returns its address.
func startFakeProxy(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer conn.Close()
				serve(conn)
			})
		}
	})
	t.Cleanup(func() {
		ln.Close()
		wg.Wait()
	})
	return ln.Addr().String()
}

// A proxy that writes the first tunnel bytes in the segment of its 200 leaves
// them in the reader the answer was read with; the first Read returns them.
func TestDialTunnel_BytesBehindTheAnswerComeFirst(t *testing.T) {
	addr := startFakeProxy(t, func(conn net.Conn) {
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\nfirst bytes")
		_, _ = io.Copy(io.Discard, conn)
	})
	c := tunnelClient(t, "http://"+addr, "", 0)

	conn, err := c.DialTunnel(context.Background(), "cp.example.test:443")
	if err != nil {
		t.Fatalf("DialTunnel: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got := string(buf[:n]); got != "first bytes" {
		t.Errorf("first Read = %q, want %q", got, "first bytes")
	}
	if _, ok := conn.(interface{ CloseWrite() error }); !ok {
		t.Errorf("tunnel %T cannot half-close", conn)
	}
}

// silentProxy accepts connections and never answers, until the test ends.
func silentProxy(t *testing.T) string {
	t.Helper()
	done := make(chan struct{})
	addr := startFakeProxy(t, func(conn net.Conn) {
		go func() { _, _ = io.Copy(io.Discard, conn) }()
		<-done
	})
	// Registered after startFakeProxy's cleanup, so it runs first.
	t.Cleanup(func() { close(done) })
	return addr
}

func TestDialTunnel_ProxyThatNeverAnswers(t *testing.T) {
	t.Run("connect timeout", func(t *testing.T) {
		const timeout = 500 * time.Millisecond
		c := tunnelClient(t, "http://"+silentProxy(t), "", timeout)
		start := time.Now()
		conn, err := c.DialTunnel(context.Background(), "cp.example.test:443")
		elapsed := time.Since(start)
		if err == nil {
			conn.Close()
			t.Fatal("DialTunnel = nil, want a timeout")
		}
		if elapsed > timeout+time.Second {
			t.Errorf("DialTunnel returned after %v, want within %v", elapsed, timeout+time.Second)
		}
	})

	t.Run("canceled context", func(t *testing.T) {
		c := tunnelClient(t, "http://"+silentProxy(t), "", time.Minute)
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(100*time.Millisecond, cancel)
		conn, err := c.DialTunnel(ctx, "cp.example.test:443")
		if err == nil {
			conn.Close()
			t.Fatal("DialTunnel = nil, want the cancellation")
		}
		if !errors.Is(err, context.Canceled) {
			t.Errorf("DialTunnel error = %v, want one wrapping context.Canceled", err)
		}
	})
}

// proxyAddress gives an internationalized proxy host in the ASCII form
// certificates name, and the scheme's port when the URL names none.
func TestProxyAddress(t *testing.T) {
	for raw, want := range map[string]string{
		"http://proxy.example:3128":  "proxy.example:3128",
		"http://proxy.example":       "proxy.example:80",
		"https://proxy.example":      "proxy.example:443",
		"https://[2001:db8::1]:8443": "[2001:db8::1]:8443",
		"https://bücher.example":     "xn--bcher-kva.example:443",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse %s: %v", raw, err)
		}
		if got := proxyAddress(u); got != want {
			t.Errorf("proxyAddress(%s) = %s, want %s", raw, got, want)
		}
	}
}

// DialTunnel takes route 0 alone: its failure is returned, and the working
// uplink route the client's requests take is not tried.
func TestDialTunnel_NeverThroughAnUplink(t *testing.T) {
	r := newUplinkRig(t, Config{})
	a := r.startStandin(t, proxytest.Options{Target: "plexd-tunnel-test.invalid:443"})
	r.c.SetUplinks([]UplinkRoute{a.route(t, uplinkA)})
	before := r.c.Path()

	conn, err := r.c.DialTunnel(context.Background(), "plexd-tunnel-test.invalid:443")
	if err == nil {
		conn.Close()
		t.Fatal("DialTunnel to an unresolvable host = nil, want the direct route's error")
	}
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) {
		t.Errorf("DialTunnel = %v, want the direct route's *net.DNSError", err)
	}
	var uerr *UplinkError
	if errors.As(err, &uerr) {
		t.Errorf("DialTunnel = %v, want no uplink in it", err)
	}
	if got := a.front.accepted.Load(); got != 0 {
		t.Errorf("A was dialed %d times, want never", got)
	}
	if got := r.c.Path(); got != before {
		t.Errorf("Path() = %+v, want %+v unchanged", got, before)
	}
}
