package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// gzipThreshold is the minimum body size for gzip compression.
	gzipThreshold = 1024 // 1 KiB

	// maxResponseSize is the maximum decompressed response body size (10 MiB).
	// Protects against gzip bombs in compressed responses.
	maxResponseSize = 10 * 1024 * 1024

	// userAgentPrefix is the User-Agent header prefix.
	userAgentPrefix = "plexd/"
)

// ControlPlane is the client for the Plexsphere control plane API.
type ControlPlane struct {
	httpClient *http.Client
	baseURL    string
	version    string
	logger     *slog.Logger

	// transport is httpClient's transport. For an https base URL its
	// DialTLSContext is dialControlPlane, which runs the control plane's TLS
	// handshake itself under transport.TLSClientConfig.
	transport *http.Transport

	// configured is route 0 as NewControlPlane built it from the
	// configuration, and zero the route 0 in force: configured, or the one
	// SetProxy built for a delivered proxy. dialRoute0 and DialTunnel load
	// zero once per call.
	configured *zeroRoute
	zero       atomic.Pointer[zeroRoute]

	// connectTimeout bounds a tunnel's CONNECT exchange with the proxy of
	// route 0; see DialTunnel. It also bounds the TCP connect to the proxy,
	// the control plane and an uplink listener, and requestTimeout each
	// dial's steps after its TCP connect.
	connectTimeout time.Duration
	requestTimeout time.Duration

	// cpAddress is the control plane's host:port as net/http dials it: the
	// only address whose failed dial moves the client to another path, and
	// the only one whose handshake checks pins.
	cpAddress string
	// pins are the pinned_keys, decoded. With any, a TLS session with
	// cpAddress needs a verified chain that carries one of them.
	pins [][32]byte
	// pullVerify checks the signature of every state pull; nil checks
	// nothing. SetPullVerification sets it.
	pullVerify atomic.Pointer[pullVerifier]
	// paths ranks the routes to the control plane and holds the active
	// one, and pathValue is the active route's path, which Path reads.
	paths     paths
	pathValue atomic.Pointer[ControlPlanePath]

	mu        sync.RWMutex
	authToken string

	// credentialRefused gates every request that presents the bearer; see
	// SetCredentialRefused.
	credentialRefused atomic.Bool
}

// NewControlPlane creates a new ControlPlane client with the given configuration.
func NewControlPlane(cfg Config, version string, logger *slog.Logger) (*ControlPlane, error) {
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	pool, err := LoadRootCAs(cfg.TLSCAFile, logger)
	if err != nil {
		return nil, fmt.Errorf("api: config: tls_ca_file: %w", err)
	}

	local, err := localUplinkRoutes(cfg.Uplinks)
	if err != nil {
		return nil, err
	}
	pins := make([][32]byte, 0, len(cfg.PinnedKeys))
	for i, p := range cfg.PinnedKeys {
		pin, err := ParseUplinkFingerprint(p)
		if err != nil {
			return nil, fmt.Errorf("api: config: pinned_keys[%d]: %w", i, err)
		}
		pins = append(pins, pin)
	}

	// With a proxy the client dials the proxy, and the proxy resolves the
	// control plane's name.
	dialed := "control plane"
	kind := ControlPlanePathDirect
	if cfg.ProxyURL != "" {
		dialed = "proxy"
		kind = ControlPlanePathProxy
	}
	dialer := newFallbackDialer((&net.Dialer{
		Timeout: cfg.ConnectTimeout,
	}).DialContext, dialed, logger)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: cfg.TLSInsecureSkipVerify,
			RootCAs:            pool,
		},
		DialContext:        dialer.DialContext,
		DisableCompression: true,
	}
	var proxy *proxyRoute
	if cfg.ProxyURL != "" {
		if proxy, err = useProxy(dialer.DialContext, cfg, logger); err != nil {
			return nil, err
		}
	}

	httpClient := &http.Client{
		Timeout:   cfg.RequestTimeout,
		Transport: transport,
	}

	if cfg.TLSInsecureSkipVerify {
		logger.Warn("TLS certificate verification disabled")
	}
	if cfg.TLSCAFile != "" {
		logger.Info("control plane CA bundle loaded", "path", cfg.TLSCAFile)
	}
	if len(pins) > 0 {
		logger.Info("control plane key pins loaded", "count", len(pins))
	}

	c := &ControlPlane{
		httpClient:     httpClient,
		baseURL:        strings.TrimRight(cfg.BaseURL, "/"),
		version:        version,
		logger:         logger,
		transport:      transport,
		configured:     &zeroRoute{kind: kind, proxy: proxy, dialer: dialer},
		connectTimeout: cfg.ConnectTimeout,
		requestTimeout: cfg.RequestTimeout,
		pins:           pins,
		authToken:      "",
	}
	c.zero.Store(c.configured)
	c.paths.skipVerify = cfg.TLSInsecureSkipVerify
	c.initPaths(kind, local)
	// An http base URL allows neither a proxy nor uplinks, and net/http
	// dials it with DialContext as before. For https the client dials the
	// route itself and runs the TLS handshake inside it, so the proxy and
	// an uplink Node only ever forward ciphertext.
	if base, err := url.Parse(cfg.BaseURL); err == nil && base.Scheme == "https" {
		c.cpAddress = proxyAddress(base)
		transport.DialTLSContext = c.dialControlPlane
	}
	return c, nil
}

// localUplinkRoutes returns the routes of the api.uplinks entries, which
// Validate accepted: each node id lowercased, DefaultUplinkPriority for an
// entry without a priority, and the secret read from its file.
func localUplinkRoutes(entries []UplinkConfig) ([]UplinkRoute, error) {
	routes := make([]UplinkRoute, 0, len(entries))
	for i, e := range entries {
		fp, err := ParseUplinkFingerprint(e.Fingerprint)
		if err != nil {
			return nil, fmt.Errorf("api: config: uplinks[%d]: fingerprint: %w", i, err)
		}
		r := UplinkRoute{
			NodeID:      strings.ToLower(e.NodeID),
			Addresses:   slices.Clone(e.Addresses),
			Port:        e.Port,
			Priority:    DefaultUplinkPriority,
			Fingerprint: fp,
			Local:       true,
		}
		if e.Priority != nil {
			r.Priority = *e.Priority
		}
		if e.AccessKey != nil {
			secret, err := ReadUplinkAccessKeySecretFile(e.AccessKey.SecretFile)
			if err != nil {
				return nil, fmt.Errorf("api: config: uplinks[%d]: access_key: secret_file: %w", i, err)
			}
			r.KeyName, r.KeySecret = e.AccessKey.Name, secret
		}
		routes = append(routes, r)
	}
	return routes, nil
}

// Path returns the path the client reaches the control plane on: the
// active route's. Before the first dial that is route 0,
// ControlPlanePathProxy for a client built with a ProxyURL or given a proxy
// by SetProxy, and ControlPlanePathDirect otherwise; an uplink route names
// its uplink Node.
// It never names the proxy or an address. It is safe for concurrent use.
func (c *ControlPlane) Path() ControlPlanePath {
	return *c.pathValue.Load()
}

// zeroRoute is how route 0 reaches the control plane. kind is
// ControlPlanePathDirect or ControlPlanePathProxy, proxy is the HTTP proxy,
// nil without one, and dialer makes the TCP connections, to the proxy when
// one is set and to the control plane otherwise, and falls back to the last
// address of that name when it stops resolving. A zeroRoute is never
// changed once built: SetProxy replaces it whole.
type zeroRoute struct {
	kind   string
	proxy  *proxyRoute
	dialer *fallbackDialer
}

// dialRoute0 dials address on route 0, through the proxy when one is set
// and directly otherwise, and runs the TLS handshake with address over it.
// A failure to reach the proxy returns a *net.OpError with Op
// "proxyconnect", and a refused CONNECT a *ProxyConnectError, the shapes
// net/http gave them. connect_timeout bounds the TCP connect, and
// request_timeout the steps after it.
func (c *ControlPlane) dialRoute0(ctx context.Context, address string) (net.Conn, error) {
	z := c.zero.Load()
	if z.proxy == nil {
		conn, err := boundedDial(z.dialer.DialContext, c.requestTimeout)(ctx, "tcp", address)
		if err != nil {
			return nil, err
		}
		return c.handshake(ctx, conn, address)
	}
	conn, err := z.proxy.dial(ctx, "tcp", proxyAddress(z.proxy.url))
	if err != nil {
		return nil, &net.OpError{Op: "proxyconnect", Net: "tcp", Err: err}
	}
	tunnel, err := connectThrough(ctx, conn, address, z.proxy.authorization)
	if err != nil {
		return nil, z.proxy.connectError(address, err)
	}
	return c.handshake(ctx, tunnel, address)
}

// handshake runs the TLS handshake with address over conn, whose deadline
// bounds it, under a copy of the transport's TLSClientConfig read now, with
// the host of address as the server name and no ALPN protocol, so the
// connection speaks HTTP/1.1. It clears the deadline once the handshake is
// done, and closes conn on a failure.
//
// With pins, a handshake with the control plane's own host and port also
// needs a pinned key in a chain the handshake verified; see checkPins. So
// does a handshake with any host under a dial context withPinEveryHost
// marked. Every route runs its handshake here, so the pins hold on each of
// them.
func (c *ControlPlane) handshake(ctx context.Context, conn net.Conn, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		conn.Close()
		return nil, err
	}
	cfg := c.transport.TLSClientConfig.Clone()
	cfg.ServerName = host
	cfg.NextProtos = nil
	if len(c.pins) > 0 && (address == c.cpAddress || pinsEveryHost(ctx)) {
		cfg.VerifyConnection = c.checkPins
	}
	tlsConn := tls.Client(conn, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	_ = tlsConn.SetDeadline(time.Time{})
	return tlsConn, nil
}

// pinEveryHostKey marks a dial context whose TLS handshake needs a pinned
// key whatever host it reaches.
type pinEveryHostKey struct{}

// withPinEveryHost returns a context under which handshake applies the
// control plane's key pins to every host, not only the control plane's.
func withPinEveryHost(ctx context.Context) context.Context {
	return context.WithValue(ctx, pinEveryHostKey{}, struct{}{})
}

// pinsEveryHost reports whether ctx was marked by withPinEveryHost.
func pinsEveryHost(ctx context.Context) bool {
	return ctx.Value(pinEveryHostKey{}) != nil
}

// checkPins accepts a TLS session when the SHA-256 of the
// SubjectPublicKeyInfo of a certificate in one of the verified chains equals
// a pin. It never reads cs.PeerCertificates: a CA certificate is public, so a
// server can present a pinned one beside a chain of its own, and a match
// outside the verified chain proves nothing.
func (c *ControlPlane) checkPins(cs tls.ConnectionState) error {
	for _, chain := range cs.VerifiedChains {
		for _, cert := range chain {
			if slices.Contains(c.pins, sha256.Sum256(cert.RawSubjectPublicKeyInfo)) {
				return nil
			}
		}
	}
	return ErrControlPlaneKeyNotPinned
}

// SetAuthToken sets the bearer token used for API authentication.
func (c *ControlPlane) SetAuthToken(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.authToken = token
}

// noAuthKey marks a request context that must not carry the Authorization
// header, regardless of the shared token.
type noAuthKey struct{}

// withoutAuth returns a context that suppresses the Authorization header for
// the request built from it. It scopes token suppression to a single call so
// unauthenticated endpoints (POST /v1/register is security: []) never leak the
// shared bearer token — and never have to blank it on the live client, which
// would strand every concurrent request that depends on that token.
func withoutAuth(ctx context.Context) context.Context {
	return context.WithValue(ctx, noAuthKey{}, struct{}{})
}

// authSuppressed reports whether ctx was marked by withoutAuth.
func authSuppressed(ctx context.Context) bool {
	return ctx.Value(noAuthKey{}) != nil
}

// SetCredentialRefused marks the node's credential as refused by the control
// plane, or clears that mark. While it is set, every request that would present
// the bearer fails with ErrCredentialRefused before any I/O, so a removed Node
// stops calling the control plane. Two requests are exempt: POST /v1/register,
// which carries no bearer, and the heartbeat, which is the probe that decides
// when the mark is cleared again.
func (c *ControlPlane) SetCredentialRefused(refused bool) {
	c.credentialRefused.Store(refused)
}

// CredentialRefused reports whether the credential is currently marked refused.
func (c *ControlPlane) CredentialRefused() bool {
	return c.credentialRefused.Load()
}

// credentialProbeKey marks a request context as the credential probe, which
// the refused-credential gate lets through.
type credentialProbeKey struct{}

// asCredentialProbe returns a context whose request passes the
// refused-credential gate. Only the heartbeat uses it: it is the one call that
// must keep asking the control plane whether the credential is accepted again.
func asCredentialProbe(ctx context.Context) context.Context {
	return context.WithValue(ctx, credentialProbeKey{}, struct{}{})
}

// isCredentialProbe reports whether ctx was marked by asCredentialProbe.
func isCredentialProbe(ctx context.Context) bool {
	return ctx.Value(credentialProbeKey{}) != nil
}

// refusedCredentialGate returns ErrCredentialRefused when the credential is
// marked refused and the request built from ctx is neither unauthenticated
// (withoutAuth) nor the credential probe.
func (c *ControlPlane) refusedCredentialGate(ctx context.Context) error {
	if c.credentialRefused.Load() && !authSuppressed(ctx) && !isCredentialProbe(ctx) {
		return ErrCredentialRefused
	}
	return nil
}

// getAuthToken returns the current bearer token.
func (c *ControlPlane) getAuthToken() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.authToken
}

// doRequest is the core HTTP helper that handles JSON marshaling, gzip
// compression, request execution, and response decoding.
func (c *ControlPlane) doRequest(ctx context.Context, method, path string, body any, result any) error {
	resp, err := c.sendRequest(ctx, method, path, body)
	if err != nil {
		return err
	}
	return handleResponse(resp, result)
}

// doIngest posts a caller-supplied raw body with the given content type to an
// observability ingest endpoint and decodes the response exactly as doRequest
// does. It lets the ingest endpoints send a pre-serialized JSON array or NDJSON
// payload without going through json.Marshal, while keeping identical error
// semantics. These are the three operations whose contract accepts a
// gzip-encoded request body, so they are also the only ones that compress.
// X-Plexsphere-Sent-At carries the node's wall clock at send time; ingest gate 4
// refuses a missing or unparseable value with 400 ingest_sent_at_invalid, so it
// is always stamped in RFC 3339 (nanosecond).
func (c *ControlPlane) doIngest(ctx context.Context, path, contentType string, raw []byte, result any) error {
	req, err := c.newRequest(ctx, http.MethodPost, path, contentType, raw, true)
	if err != nil {
		return err
	}
	req.Header.Set("X-Plexsphere-Sent-At", time.Now().UTC().Format(time.RFC3339Nano))

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	return handleResponseAllowEmpty(resp, result, true)
}

// handleResponse is the shared post-send tail: it maps a non-2xx status to an
// *APIError, transparently gunzips a compressed response, and decodes the body
// into result. It closes the response body. An empty body is a decode error:
// every endpoint routed through here answers with the state the caller then
// acts on, so a gateway that returns 200 with no body must fail loudly instead
// of handing the caller a zero value it would read as "the control plane knows
// of no peers".
func handleResponse(resp *http.Response, result any) error {
	return handleResponseAllowEmpty(resp, result, false)
}

// handleResponseAllowEmpty is handleResponse with an opt-in tolerance for an
// undecodable body, which only the ingest endpoints may set. Their 202 Accepted
// acknowledges a durable enqueue and carries no state, and RFC 9110 makes a
// body a SHOULD rather than a MUST there, so a body that does not decode must
// not be misread as a failure that drives a retry of an already-accepted batch.
// The tolerance covers every decode outcome, not just a bare io.EOF: a body cut
// short by a connection reset yields io.ErrUnexpectedEOF and one an intermediate
// proxy rewrote into HTML yields a *json.SyntaxError, and re-sending on either
// would duplicate records the platform already accepted — ingest carries no
// idempotency key, so it cannot deduplicate them. The receipt is left at its
// zero value, which the callers already report as a record-count mismatch.
func handleResponseAllowEmpty(resp *http.Response, result any, allowEmpty bool) error {
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return errorFromResponse(resp)
	}

	// A 204 carries no body by definition, so skip decoding it entirely.
	if result != nil && resp.StatusCode != http.StatusNoContent {
		reader, err := decodedBody(resp, maxResponseSize)
		if err != nil {
			return err
		}
		if err := json.NewDecoder(reader).Decode(result); err != nil {
			if allowEmpty {
				return nil
			}
			return fmt.Errorf("api: decode response: %w", err)
		}
	}

	return nil
}

// decodedBody returns a reader over resp.Body that transparently gunzips a
// gzip-encoded response, capping the decompressed stream at limit bytes so a
// hostile "gzip bomb" cannot expand without bound. An uncompressed body is
// returned unwrapped and unbounded: it cannot expand past the bytes the peer
// already sent, so each caller bounds it where it needs to.
func decodedBody(resp *http.Response, limit int64) (io.Reader, error) {
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		gr, err := gzip.NewReader(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("api: gzip decompress response: %w", err)
		}
		return io.LimitReader(gr, limit), nil
	}
	return resp.Body, nil
}

// doRequestRaw sends an HTTP request and returns the raw response without
// reading or closing the body. FetchSecret and FetchEdgePSK use it to read
// their envelopes, and the request timeout bounds that read too.
// The caller is responsible for closing the response body.
func (c *ControlPlane) doRequestRaw(ctx context.Context, method, path string, body any) (*http.Response, error) {
	resp, err := c.sendRequest(ctx, method, path, body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		defer resp.Body.Close()
		return nil, errorFromResponse(resp)
	}

	return resp, nil
}

// sendRequest builds and executes an HTTP request with standard headers and
// optional JSON body marshaling. The body is never compressed: only the three
// observability ingest operations document a `Content-Encoding` other than
// identity, and a handler that does not expect one reads the gzip header bytes
// as JSON and answers 400 (see newRequest).
func (c *ControlPlane) sendRequest(ctx context.Context, method, path string, body any) (*http.Response, error) {
	var raw []byte
	contentType := ""
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("api: marshal request body: %w", err)
		}
		raw = data
		contentType = "application/json"
	}
	req, err := c.newRequest(ctx, method, path, contentType, raw, false)
	if err != nil {
		return nil, err
	}
	return c.httpClient.Do(req)
}

// newRequest builds an HTTP request from a pre-serialized body, sets
// Content-Type from the parameter when there is a body, and applies the
// standard Accept, Accept-Encoding, Authorization, and User-Agent headers.
//
// It gzips the body only when allowGzip is set and the body exceeds
// gzipThreshold. Compression is per-route rather than global because the
// contract is: the metrics, logs, and audit ingest operations accept `gzip` or
// `identity` and refuse anything else with 415, while every other operation
// documents no request encoding at all and decodes the body as it arrives. A
// gzipped capabilities manifest is therefore answered with 400 — the handler
// reports the gzip magic byte as `invalid character '\x1f'` — which is what
// silently muted the capability report on every node whose manifest crossed the
// threshold.
func (c *ControlPlane) newRequest(ctx context.Context, method, path, contentType string, raw []byte, allowGzip bool) (*http.Request, error) {
	if err := c.refusedCredentialGate(ctx); err != nil {
		return nil, err
	}

	var bodyReader io.Reader
	var compressed bool

	if len(raw) > 0 {
		if allowGzip && len(raw) > gzipThreshold {
			var buf bytes.Buffer
			gw := gzip.NewWriter(&buf)
			if _, err := gw.Write(raw); err != nil {
				return nil, fmt.Errorf("api: gzip compress request: %w", err)
			}
			if err := gw.Close(); err != nil {
				return nil, fmt.Errorf("api: gzip close: %w", err)
			}
			bodyReader = &buf
			compressed = true
		} else {
			bodyReader = bytes.NewReader(raw)
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("api: create request: %w", err)
	}

	if len(raw) > 0 && contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if compressed {
		req.Header.Set("Content-Encoding", "gzip")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "gzip")
	if token := c.getAuthToken(); token != "" && !authSuppressed(ctx) {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("User-Agent", userAgentPrefix+c.version)

	return req, nil
}

// PostJSON sends a POST request with a JSON body and decodes the JSON response.
func (c *ControlPlane) PostJSON(ctx context.Context, path string, body any, result any) error {
	return c.doRequest(ctx, http.MethodPost, path, body, result)
}

// GetJSON sends a GET request and decodes the JSON response.
func (c *ControlPlane) GetJSON(ctx context.Context, path string, result any) error {
	return c.doRequest(ctx, http.MethodGet, path, nil, result)
}
