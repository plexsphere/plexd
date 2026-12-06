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
	u, err := parseProxyURL(c.ProxyURL)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("api: config: proxy_url: scheme %q is not supported, want http or https", u.Scheme)
	}
	if u.Hostname() == "" {
		return errors.New("api: config: proxy_url has no host")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("api: config: proxy_url must not carry a path, query or fragment")
	}
	// For a plain-HTTP target net/http sends the request itself to the proxy
	// instead of a CONNECT, which would show the proxy every request and the
	// bearer token.
	if base, err := url.Parse(c.BaseURL); err != nil || base.Scheme != "https" {
		return errors.New("api: config: proxy_url needs an https base_url")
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
	route := &proxyRoute{url: proxy, dial: boundedDial(dial, cfg.RequestTimeout)}
	if proxy.User != nil {
		password, _ := proxy.User.Password()
		route.authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(proxy.User.Username()+":"+password))
	}
	if proxy.Scheme == "https" {
		// The proxy is verified against proxy_ca_file and the system
		// roots, never against the control plane's settings: the control
		// plane's CA does not vouch for the proxy, and skipped verification
		// does not cover it.
		roots, err := LoadRootCAs(cfg.ProxyCAFile, logger)
		if err != nil {
			return nil, fmt.Errorf("api: config: proxy_ca_file: %w", err)
		}
		route.dial = proxyTLSDial(dial, roots, cfg.RequestTimeout)
	}

	attrs := []any{"proxy", proxy.Redacted()}
	if cfg.ProxyCAFile != "" {
		attrs = append(attrs, "proxy_ca_file", cfg.ProxyCAFile)
	}
	logger.Info("control plane reached through an HTTP proxy", attrs...)
	return route, nil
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
