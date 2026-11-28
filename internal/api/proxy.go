package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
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

// useProxy makes every connection of transport a CONNECT tunnel through the
// proxy of cfg, a configuration that Validate accepted, and logs which proxy
// that is. The control plane's TLS session runs inside the tunnel under
// transport.TLSClientConfig, as it does on a direct connection, so the proxy
// forwards ciphertext. There is no fallback to a direct connection.
func useProxy(transport *http.Transport, cfg Config, logger *slog.Logger) error {
	proxy, err := parseProxyURL(cfg.ProxyURL)
	if err != nil {
		return err
	}
	if cfg.ProxyPasswordFile != "" {
		password, err := readPasswordFile(cfg.ProxyPasswordFile)
		if err != nil {
			return fmt.Errorf("api: config: proxy_password_file: %w", err)
		}
		proxy.User = url.UserPassword(proxy.User.Username(), password)
	}
	if proxy.Scheme == "https" {
		if err := useProxyTLS(transport, cfg, logger); err != nil {
			return err
		}
	}
	transport.Proxy = http.ProxyURL(proxy)
	transport.OnProxyConnectResponse = func(_ context.Context, proxyURL *url.URL, connect *http.Request, resp *http.Response) error {
		if resp.StatusCode == http.StatusOK {
			return nil
		}
		return &ProxyConnectError{Proxy: proxyURL.Host, Target: connect.Host, StatusCode: resp.StatusCode}
	}

	attrs := []any{"proxy", proxy.Redacted()}
	if cfg.ProxyCAFile != "" {
		attrs = append(attrs, "proxy_ca_file", cfg.ProxyCAFile)
	}
	logger.Info("control plane reached through an HTTP proxy", attrs...)
	return nil
}

// useProxyTLS gives transport a TLS dial of its own for an https proxy.
// Without one net/http would verify the proxy with TLSClientConfig, the control
// plane's settings: the control plane's CA would vouch for the proxy, and
// skipped verification would cover it. Every request has a proxy, so the proxy
// is the only TLS first hop transport dials, and this function never serves a
// direct connection.
func useProxyTLS(transport *http.Transport, cfg Config, logger *slog.Logger) error {
	roots, err := LoadRootCAs(cfg.ProxyCAFile, logger)
	if err != nil {
		return fmt.Errorf("api: config: proxy_ca_file: %w", err)
	}
	dial := transport.DialContext
	transport.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		// address holds the proxy's host in the ASCII form certificates use,
		// and the URL may hold an internationalized name in Unicode.
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		// net/http detaches a dial from the request that started it, so the
		// end of the request ends the caller's wait and not this handshake. A
		// proxy that accepts connections and never answers would otherwise
		// cost one goroutine and one socket per attempt, for good.
		if cfg.RequestTimeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, cfg.RequestTimeout)
			defer cancel()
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
	return nil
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
