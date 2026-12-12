package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// parseProxyURL parses a proxy URL. An error of url.Parse repeats its input,
// and a proxy URL can hold a password, so that error is dropped, not wrapped.
func parseProxyURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("api: config: proxy_url is not a valid URL")
	}
	return u, nil
}

// The bounds of a delivered proxy, as the agent contract sets them.
const (
	// maxProxyURLSize is the longest URL CheckProxy accepts, in bytes.
	maxProxyURLSize = 512
	// maxProxyCABundleSize is the largest CA bundle CheckProxy accepts, in
	// bytes.
	maxProxyCABundleSize = 6144
)

// checkProxyURL applies the rules of a proxy URL to raw, for a client of
// baseURL, and returns the parsed URL. Every message starts with prefix,
// and none repeats raw, which can hold a password; the error of url.Parse
// repeats its input, so it is dropped, not wrapped.
func checkProxyURL(raw, baseURL, prefix string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New(prefix + " is not a valid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%s: scheme %q is not supported, want http or https", prefix, u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, errors.New(prefix + " has no host")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New(prefix + " must not carry a path, query or fragment")
	}
	// For a plain-HTTP target net/http sends the request itself to the proxy
	// instead of a CONNECT, which would show the proxy every request and the
	// bearer token.
	if base, err := url.Parse(baseURL); err != nil || base.Scheme != "https" {
		return nil, errors.New(prefix + " needs an https base_url")
	}
	return u, nil
}

// validateProxy checks the proxy settings. It opens no file, and no message
// repeats the proxy URL, which can hold a password.
func (c *Config) validateProxy() error {
	if c.ProxyURL == "" {
		if c.ProxyCAFile != "" {
			return errors.New("api: config: proxy_ca_file needs proxy_url")
		}
		if c.ProxyPasswordFile != "" {
			return errors.New("api: config: proxy_password_file needs proxy_url")
		}
		return nil
	}
	u, err := checkProxyURL(c.ProxyURL, c.BaseURL, "api: config: proxy_url")
	if err != nil {
		return err
	}
	if c.ProxyCAFile != "" && u.Scheme != "https" {
		return errors.New("api: config: proxy_ca_file needs an https proxy_url")
	}
	if c.ProxyPasswordFile != "" && u.User.Username() == "" {
		return errors.New("api: config: proxy_password_file needs a user name in proxy_url")
	}
	return nil
}

// proxyRoute is the HTTP proxy of api.proxy_url, route 0 of a client that
// has one: its URL, with the password of proxy_password_file in place, the
// dial of the first hop, which for an https proxy includes the TLS
// handshake with it, and the Proxy-Authorization value its CONNECTs carry,
// empty without credentials. DialTunnel takes the same route. The URL holds
// a password and is only ever logged redacted.
type proxyRoute struct {
	url           *url.URL
	dial          dialFunc
	authorization string
	// attrs name the proxy, its URL redacted, in the line that says the
	// control plane is reached through it.
	attrs []any
}

// newProxyRoute returns the route through the proxy at u, whose user
// information is final: dial makes the first hop, roots verify an https
// proxy, nil for the system roots, and bound limits each dial's steps after
// its TCP connect. Its CONNECTs carry u's credentials as Basic
// Proxy-Authorization when u names a user.
func newProxyRoute(u *url.URL, dial dialFunc, roots *x509.CertPool, bound time.Duration) *proxyRoute {
	route := &proxyRoute{url: u, dial: boundedDial(dial, bound), attrs: []any{"proxy", u.Redacted()}}
	if u.User != nil {
		password, _ := u.User.Password()
		route.authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+password))
	}
	if u.Scheme == "https" {
		route.dial = proxyTLSDial(dial, roots, bound)
	}
	return route
}

// connectError turns an error of connectThrough on the way to target into
// the error the client returns: *ProxyConnectError for a refused CONNECT,
// and otherwise the error with the proxy's host in front.
func (r *proxyRoute) connectError(target string, err error) error {
	var refused *connectRefused
	if errors.As(err, &refused) {
		return &ProxyConnectError{Proxy: r.url.Host, Target: target, StatusCode: refused.StatusCode}
	}
	return fmt.Errorf("api: proxy %s: %w", r.url.Host, err)
}

// useProxy returns the route through the proxy of cfg, a configuration that
// Validate accepted, whose first hop dial makes, and logs which proxy that
// is. The control plane's TLS session runs inside the tunnel under the
// transport's TLSClientConfig, as it does on a direct connection, so the
// proxy forwards ciphertext. The direct connection is not ranked beside the
// proxy: there is no fallback to it.
func useProxy(dial dialFunc, cfg Config, logger *slog.Logger) (*proxyRoute, error) {
	proxy, err := parseProxyURL(cfg.ProxyURL)
	if err != nil {
		return nil, err
	}
	if cfg.ProxyPasswordFile != "" {
		password, err := readPasswordFile(cfg.ProxyPasswordFile)
		if err != nil {
			return nil, fmt.Errorf("api: config: proxy_password_file: %w", err)
		}
		proxy.User = url.UserPassword(proxy.User.Username(), password)
	}
	var roots *x509.CertPool
	if proxy.Scheme == "https" {
		// The proxy is verified against proxy_ca_file and the system
		// roots, never against the control plane's settings: the control
		// plane's CA does not vouch for the proxy, and skipped verification
		// does not cover it.
		if roots, err = LoadRootCAs(cfg.ProxyCAFile, logger); err != nil {
			return nil, fmt.Errorf("api: config: proxy_ca_file: %w", err)
		}
	}
	route := newProxyRoute(proxy, dial, roots, cfg.RequestTimeout)
	if cfg.ProxyCAFile != "" {
		route.attrs = append(route.attrs, "proxy_ca_file", cfg.ProxyCAFile)
	}
	logger.Info(proxyLine, route.attrs...)
	return route, nil
}

// The lines that say how route 0 reaches the control plane.
const (
	proxyLine  = "control plane reached through an HTTP proxy"
	directLine = "control plane reached directly"
)

// CheckProxy reports why SetProxy would refuse p, and nil when it would
// take it. p.URL holds at most 512 bytes and follows the rules of
// api.proxy_url: an http or https URL with a host and without a path, a
// query or a fragment, on a client with an https base URL. It may name a
// user and never a password, and a Password needs that user. A CA bundle
// holds at most 6144 bytes and at least one certificate, and needs an https
// URL. A client that skips the verification of the control plane's
// certificate takes no proxy, which would hold the TLS session.
//
// Every message is short and neutral, and none repeats the URL or the
// password, so the caller can report it to the control plane as it is.
func (c *ControlPlane) CheckProxy(p ProxyOverride) error {
	if len(p.URL) > maxProxyURLSize {
		return fmt.Errorf("proxy url is longer than %d bytes", maxProxyURLSize)
	}
	u, err := checkProxyURL(p.URL, c.baseURL, "proxy url")
	if err != nil {
		return err
	}
	if c.paths.skipVerify {
		return errors.New("tls_insecure_skip_verify is set")
	}
	if _, set := u.User.Password(); set {
		return errors.New("proxy url carries a password")
	}
	if p.Password != "" && u.User.Username() == "" {
		return errors.New("proxy password needs a user name in the proxy url")
	}
	if len(p.CABundle) > maxProxyCABundleSize {
		return fmt.Errorf("proxy ca bundle is larger than %d bytes", maxProxyCABundleSize)
	}
	if len(p.CABundle) > 0 {
		if u.Scheme != "https" {
			return errors.New("proxy ca bundle needs an https proxy url")
		}
		if !x509.NewCertPool().AppendCertsFromPEM(p.CABundle) {
			return errors.New("proxy ca bundle holds no certificate")
		}
	}
	return nil
}

// SetProxy makes p route 0's HTTP proxy in place of the one the local
// configuration names, or of the direct connection, and nil returns route 0
// to what NewControlPlane built from the configuration, the password of
// proxy_password_file included. A p that CheckProxy refuses returns its
// error and changes nothing.
//
// The route through p is built as the configured one is: CONNECTs carry
// Basic Proxy-Authorization of the URL's user and p.Password, an https proxy
// is verified against the system roots and p.CABundle, never against the
// control plane's settings, and the bundle never verifies the control plane.
// Its dialer falls back to the proxy's last address as the configured one
// does.
//
// Route 0 stays the active route when it was, and an uplink route that is
// active stays so. The idle connections are closed, a connection on the
// replaced route 0 is not used for another request (see pathConn), and
// RunPathProbe is woken, so it tries a route 0 ranked above the active
// route. It logs which proxy route 0 now takes, or that it is direct. It is
// safe for concurrent use.
func (c *ControlPlane) SetProxy(p *ProxyOverride) error {
	z := c.configured
	if p != nil {
		if err := c.CheckProxy(*p); err != nil {
			return err
		}
		var err error
		if z, err = c.deliveredRoute(*p); err != nil {
			return err
		}
	}
	c.replaceRoute0(z)
	if z.proxy != nil {
		c.logger.Info(proxyLine, z.proxy.attrs...)
	} else {
		c.logger.Info(directLine)
	}
	return nil
}

// deliveredRoute builds route 0 through p, which CheckProxy accepted, with a
// dialer of its own.
func (c *ControlPlane) deliveredRoute(p ProxyOverride) (*zeroRoute, error) {
	u, err := url.Parse(p.URL)
	if err != nil {
		return nil, errors.New("proxy url is not a valid URL")
	}
	if p.Password != "" {
		u.User = url.UserPassword(u.User.Username(), p.Password)
	}
	var roots *x509.CertPool
	if len(p.CABundle) > 0 {
		if roots, err = rootCAsFromPEM(p.CABundle, c.logger); err != nil {
			return nil, err
		}
	}
	dialer := newFallbackDialer((&net.Dialer{Timeout: c.connectTimeout}).DialContext, "proxy", c.logger)
	return &zeroRoute{
		kind:   ControlPlanePathProxy,
		proxy:  newProxyRoute(u, dialer.DialContext, roots, c.requestTimeout),
		dialer: dialer,
	}, nil
}

// boundedDial returns a dial that connects with dial and, for a positive
// bound, sets the connection's deadline bound after the connect. The
// deadline bounds the steps that follow the connect, and the caller clears
// it once they are done.
func boundedDial(dial dialFunc, bound time.Duration) dialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		if bound > 0 {
			_ = conn.SetDeadline(time.Now().Add(bound))
		}
		return conn, nil
	}
}

// proxyTLSDial returns a dial that connects with dial and completes a TLS
// handshake with the proxy at the dialed address, verified against roots, nil
// for the system roots. A positive bound limits the handshake and the steps
// after it as a deadline on the connection, which the caller clears (see
// boundedDial).
func proxyTLSDial(dial dialFunc, roots *x509.CertPool, bound time.Duration) dialFunc {
	dial = boundedDial(dial, bound)
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		// address holds the proxy's host in the ASCII form certificates use,
		// and the URL may hold an internationalized name in Unicode.
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		// net/http detaches a dial from the request that started it, so the
		// end of the request ends the caller's wait and not this handshake. A
		// proxy that accepts connections and never answers would otherwise
		// cost one goroutine and one socket per attempt, for good.
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		tlsConn := tls.Client(conn, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: host,
			RootCAs:    roots,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, err
		}
		return tlsConn, nil
	}
}

// readPasswordFile returns the content of the file at path without trailing
// line ends. A file that is empty without them is an error: the operator named
// a password, and an empty one would fail later as refused credentials.
func readPasswordFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read password file: %w", err)
	}
	password := strings.TrimRight(string(data), "\r\n")
	if password == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return password, nil
}

// RedactProxyURL returns raw with its password replaced by xxxxx, for output
// that leaves the node. An empty string stays empty, and one that does not
// parse as a URL becomes [REDACTED] as a whole.
func RedactProxyURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "[REDACTED]"
	}
	return u.Redacted()
}
