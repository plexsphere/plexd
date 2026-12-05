package api

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// DialTunnel returns a byte stream to address, a host:port, on the path the
// client itself takes to the control plane. An uplink Node forwards its
// tunnels with it, so a tunnel never takes a path the node does not use.
//
// Without a proxy it dials address with the client's dialer, so a tunnel to
// the control plane's name falls back to its last address as the client's
// own connections do. With a proxy it dials the proxy, completes the TLS
// handshake with an https proxy as the transport does, and sends CONNECT
// address with the proxy URL's credentials. The exchange runs under the
// connect timeout or the earlier deadline of ctx. A refused CONNECT returns
// *ProxyConnectError, and there is no fallback to a direct connection. The
// returned connection reads the bytes the proxy sent behind its answer
// first, and carries no deadline.
func (c *ControlPlane) DialTunnel(ctx context.Context, address string) (net.Conn, error) {
	if c.proxy == nil {
		return c.dialer.DialContext(ctx, "tcp", address)
	}
	proxy := c.proxy.url

	if c.connectTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.connectTimeout)
		defer cancel()
	}
	conn, err := c.proxy.dial(ctx, "tcp", proxyAddress(proxy))
	if err != nil {
		return nil, fmt.Errorf("api: proxy %s: %w", proxy.Host, err)
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	// A canceled ctx ends a write or read the exchange is blocked in.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	fail := func(what string, err error) (net.Conn, error) {
		stop()
		conn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = ctxErr
		}
		return nil, fmt.Errorf("api: proxy %s: %s: %w", proxy.Host, what, err)
	}

	connect := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: address},
		Host:   address,
		Header: make(http.Header),
	}
	if proxy.User != nil {
		password, _ := proxy.User.Password()
		credentials := base64.StdEncoding.EncodeToString([]byte(proxy.User.Username() + ":" + password))
		connect.Header.Set("Proxy-Authorization", "Basic "+credentials)
	}
	if err := connect.Write(conn); err != nil {
		return fail("send CONNECT", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, connect)
	if err != nil {
		return fail("read CONNECT response", err)
	}
	if resp.StatusCode != http.StatusOK {
		stop()
		conn.Close()
		return nil, &ProxyConnectError{Proxy: proxy.Host, Target: address, StatusCode: resp.StatusCode}
	}
	if !stop() {
		// ctx ended after the answer arrived, and its deadline may already
		// be set: the tunnel is not handed out.
		return fail("CONNECT", errors.New("canceled"))
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &tunnelConn{Conn: conn, buffered: br}, nil
	}
	return conn, nil
}

// proxyAddress is the host:port the transport dials for proxy: the URL's
// port or the scheme's, and the host in the ASCII form a certificate names,
// as net/http's canonicalAddr has it. The TLS dial takes its server name
// from this address.
func proxyAddress(proxy *url.URL) string {
	host := proxy.Hostname()
	if strings.IndexFunc(host, func(r rune) bool { return r >= utf8.RuneSelf }) >= 0 {
		if ascii, err := idna.Lookup.ToASCII(host); err == nil {
			host = ascii
		}
	}
	port := proxy.Port()
	if port == "" {
		port = "80"
		if proxy.Scheme == "https" {
			port = "443"
		}
	}
	return net.JoinHostPort(host, port)
}

// tunnelConn is a tunnel whose proxy sent bytes behind its answer to the
// CONNECT: Read returns those bytes first.
type tunnelConn struct {
	net.Conn
	buffered *bufio.Reader
}

// Read reads the bytes the proxy sent behind its answer, then the
// connection.
func (c *tunnelConn) Read(p []byte) (int, error) {
	if c.buffered.Buffered() > 0 {
		return c.buffered.Read(p)
	}
	return c.Conn.Read(p)
}

// CloseWrite half-closes the connection beneath, as *net.TCPConn and
// *tls.Conn do.
func (c *tunnelConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("api: tunnel: connection cannot half-close")
}
