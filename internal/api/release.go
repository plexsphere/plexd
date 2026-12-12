package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
)

// DownloadRelease downloads rawURL, an asset of the plexd download mirror
// the state pull's plexd_release block names, over the path the client
// reaches the control plane on: direct, through the proxy, or through an
// uplink Node, which forwards to the mirror as one of its destinations.
//
// The URL must be an absolute http or https URL with a host, and no weaker
// than api.base_url: an https control plane never downloads over http.
// Both are checked before any dial.
//
// The download runs on a transport of its own, cloned from the client's,
// so it never reuses a connection another request opened. With an https
// base URL every TLS handshake of that transport applies the control
// plane's key pins, whatever host it reaches. The request carries no
// Authorization header, because the mirror needs none and the node's
// credential must not reach a host a pull named, and follows no redirect.
// The client has no timeout: ctx bounds the download, which can outlast
// api.request_timeout.
//
// A transport error, a failed dial or handshake included, is returned as
// "api: download release: <err>", and every status but 200 as the
// *APIError errorFromResponse builds. The caller must close the body,
// whose Close also closes the transport's idle connections.
func (c *ControlPlane) DownloadRelease(ctx context.Context, rawURL string) (io.ReadCloser, error) {
	if err := c.checkReleaseURL(rawURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("api: download release: %w", err)
	}

	transport := c.transport.Clone()
	if transport.DialTLSContext != nil {
		transport.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			return c.dialControlPlane(withPinEveryHost(ctx), network, address)
		}
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		transport.CloseIdleConnections()
		return nil, fmt.Errorf("api: download release: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		defer transport.CloseIdleConnections()
		defer resp.Body.Close()
		return nil, errorFromResponse(resp)
	}
	return &releaseBody{ReadCloser: resp.Body, transport: transport}, nil
}

// checkReleaseURL refuses a release URL that is not an absolute http or
// https URL with a host, and one whose scheme is weaker than the base
// URL's.
func (c *ControlPlane) checkReleaseURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	switch {
	case err != nil:
		return fmt.Errorf("api: release download url: %w", err)
	case u.Scheme != "http" && u.Scheme != "https":
		return fmt.Errorf("api: release download url: scheme %q is not http or https", u.Scheme)
	case u.Host == "":
		return errors.New("api: release download url: no host")
	}
	if u.Scheme == "http" {
		if base, err := url.Parse(c.baseURL); err != nil || base.Scheme != "http" {
			return fmt.Errorf("api: release download url scheme %q is weaker than the control plane's", u.Scheme)
		}
	}
	return nil
}

// releaseBody is the body of a release download. Close closes the
// download's own transport's idle connections as well.
type releaseBody struct {
	io.ReadCloser
	transport *http.Transport
}

func (b *releaseBody) Close() error {
	err := b.ReadCloser.Close()
	b.transport.CloseIdleConnections()
	return err
}
