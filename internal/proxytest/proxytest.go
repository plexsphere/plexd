// Package proxytest is an HTTP proxy that answers CONNECT and nothing else, so
// a test can show that a client reaches a server only through a proxy, and how
// the client takes a proxy that refuses it. The Go tests run it in the test
// process, and the mock control plane runs it for the e2e suites.
//
// The package imports neither testing nor internal/api: the mock is a program,
// and the tests of internal/api import this package.
package proxytest

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"sync"
)

// Options says what a Proxy asks of a client and where its tunnels lead. The
// zero value is a plain proxy that tunnels to any target.
type Options struct {
	TLS      *tls.Config // non-nil: the listener speaks TLS
	Username string      // with Password: the Basic credentials a CONNECT must carry
	Password string
	Target   string // non-empty: the only host:port a CONNECT may name
	Upstream string // non-empty: the address every admitted tunnel connects to, in place of the CONNECT target
}

// Stats counts the answers a Proxy gave. A CONNECT whose upstream could not be
// dialed, answered 502, is counted nowhere. Each answer is counted before it
// is sent, so a client that has read one finds it here.
type Stats struct {
	Tunnels       int      `json:"tunnels"`        // CONNECTs answered 200
	RefusedAuth   int      `json:"refused_auth"`   // answered 407
	RefusedTarget int      `json:"refused_target"` // answered 403
	OtherRequests int      `json:"other_requests"` // not a CONNECT, answered 405
	Targets       []string `json:"targets"`        // distinct host:port of admitted CONNECTs, sorted
}

// Proxy is a CONNECT proxy. Listen makes one, and it answers once Serve runs.
type Proxy struct {
	opts Options
	ln   net.Listener

	mu      sync.Mutex
	stats   Stats               // Targets stays nil; Stats fills it from targets
	targets map[string]struct{} // the targets of the CONNECTs answered 200
}

// Listen binds addr, a host:port as net.Listen takes it, and returns the proxy
// that Serve runs on it. A TLS listener offers no ALPN protocol, whatever
// opts.TLS names, because the proxy speaks HTTP/1.1 only.
func Listen(addr string, opts Options) (*Proxy, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("proxytest: listen %s: %w", addr, err)
	}
	if opts.TLS != nil {
		cfg := opts.TLS.Clone()
		cfg.NextProtos = nil
		ln = tls.NewListener(ln, cfg)
	}
	return &Proxy{opts: opts, ln: ln, targets: make(map[string]struct{})}, nil
}

// Addr returns the address the proxy is bound to, with the port the kernel
// chose when Listen was given port 0.
func (p *Proxy) Addr() net.Addr {
	return p.ln.Addr()
}

// Stats returns the counts so far.
func (p *Proxy) Stats() Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	stats := p.stats
	stats.Targets = slices.Sorted(maps.Keys(p.targets))
	return stats
}

// Serve accepts connections until ctx ends and returns nil then, or the error
// of a listener that failed before. Either way it has closed the listener and
// every tunnel, and waited for their goroutines, when it returns.
//
// DECISION: Serve reads the requests itself instead of running an http.Server.
// A tunnel needs the connection hijacked, and http.Server.Close neither closes
// a hijacked connection nor waits for its handler.
func (p *Proxy) Serve(ctx context.Context) error {
	var conns sync.WaitGroup
	defer conns.Wait()
	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer p.ln.Close()
	stop := context.AfterFunc(ctx, func() { p.ln.Close() })
	defer stop()

	for {
		conn, err := p.ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("proxytest: accept: %w", err)
		}
		conns.Go(func() { p.serveConn(connCtx, conn) })
	}
}

// serveConn answers the one request client sends and, when it admits a tunnel,
// copies bytes both ways until one side closes or ctx ends.
func (p *Proxy) serveConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	stopClient := context.AfterFunc(ctx, func() { client.Close() })
	defer stopClient()

	// A client may send bytes for the tunnel right behind its CONNECT. The
	// reader holds them, so the tunnel reads from it and not from client.
	fromClient := bufio.NewReader(client)
	req, err := http.ReadRequest(fromClient)
	if err != nil {
		return
	}
	if status := p.refusal(req); status != 0 {
		refuse(client, status)
		return
	}

	var dialer net.Dialer
	upstream, err := dialer.DialContext(ctx, "tcp", cmp.Or(p.opts.Upstream, req.Host))
	if err != nil {
		refuse(client, http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	stopUpstream := context.AfterFunc(ctx, func() { upstream.Close() })
	defer stopUpstream()

	p.mu.Lock()
	p.stats.Tunnels++
	p.targets[req.Host] = struct{}{}
	p.mu.Unlock()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	var copies sync.WaitGroup
	copies.Go(func() {
		_, _ = io.Copy(upstream, fromClient)
		client.Close()
		upstream.Close()
	})
	_, _ = io.Copy(client, upstream)
	client.Close()
	upstream.Close()
	copies.Wait()
}

// refusal returns the status the proxy refuses req with and counts it, or 0
// when req is a CONNECT the proxy admits.
func (p *Proxy) refusal(req *http.Request) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case req.Method != http.MethodConnect:
		p.stats.OtherRequests++
		return http.StatusMethodNotAllowed
	case !p.authorized(req):
		p.stats.RefusedAuth++
		return http.StatusProxyAuthRequired
	case p.opts.Target != "" && req.Host != p.opts.Target:
		p.stats.RefusedTarget++
		return http.StatusForbidden
	default:
		return 0
	}
}

// authorized reports whether req carries the proxy's credentials, or the proxy
// has none.
func (p *Proxy) authorized(req *http.Request) bool {
	if p.opts.Username == "" && p.opts.Password == "" {
		return true
	}
	credentials := base64.StdEncoding.EncodeToString([]byte(p.opts.Username + ":" + p.opts.Password))
	return req.Header.Get("Proxy-Authorization") == "Basic "+credentials
}

// refuse answers a request with status and no body.
func refuse(conn net.Conn, status int) {
	resp := http.Response{
		StatusCode: status,
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     make(http.Header),
		Close:      true,
	}
	if status == http.StatusProxyAuthRequired {
		resp.Header.Set("Proxy-Authenticate", `Basic realm="plexd-test"`)
	}
	_ = resp.Write(conn)
}
