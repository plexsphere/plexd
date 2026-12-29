package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// Register sends a registration request to the control plane.
// POST /v1/register is security: [] — the bootstrap token travels in the body,
// so the request never carries the shared bearer token even if one is set.
func (c *ControlPlane) Register(ctx context.Context, req RegisterRequest) (*RegisterResponse, error) {
	var resp RegisterResponse
	if err := c.doRequest(withoutAuth(ctx), http.MethodPost, "/v1/register", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ConnectSSE opens an SSE connection to the node event stream.
// The caller is responsible for closing the response body.
//
// The request timeout bounds only the setup: the wait for the response headers
// and, on a non-2xx answer, the read of its problem body. Headers that do not
// arrive in time fail with ErrSSEConnectTimeout; a problem body that stalls
// still yields the status as an *APIError, without whatever part of the body
// did not arrive. Once the stream is open, the request timeout no longer
// applies, and SSEStream bounds a silent stream with its idle timeout.
// GET /v1/nodes/{node_id}/events
func (c *ControlPlane) ConnectSSE(ctx context.Context, nodeID, lastEventID string) (*http.Response, error) {
	// The stream builds its own request rather than going through newRequest,
	// so it checks the refused-credential gate itself.
	if err := c.refusedCredentialGate(ctx); err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/v1/nodes/%s/events", url.PathEscape(nodeID))
	connectCtx, cancel := context.WithCancel(ctx)
	req, err := http.NewRequestWithContext(connectCtx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("api: create SSE request: %w", err)
	}

	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")
	if token := c.getAuthToken(); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("User-Agent", userAgentPrefix+c.version)
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}

	// The shared client's Timeout also covers reading the body, so it would cut
	// the stream at the request timeout. The stream uses a copy without it, and
	// a timer that cancels the request bounds the setup instead. A non-positive
	// timeout means no timeout, as it does for http.Client. Whether the timer
	// fired is read from Stop, never from connectCtx, which the caller's ctx
	// ending also cancels.
	stream := *c.httpClient
	stream.Timeout = 0
	timeout := c.httpClient.Timeout
	var timer *time.Timer
	if timeout > 0 {
		timer = time.AfterFunc(timeout, cancel)
	}
	// stopTimer stops the setup timer and reports whether it had already fired.
	stopTimer := func() (fired bool) { return timer != nil && !timer.Stop() }
	connectTimeoutErr := func() error {
		return fmt.Errorf("%w: no response within %s", ErrSSEConnectTimeout, timeout)
	}

	resp, err := stream.Do(req)
	if err != nil {
		fired := stopTimer()
		cancel()
		if fired {
			return nil, connectTimeoutErr()
		}
		return nil, fmt.Errorf("api: SSE connect: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// The timer stays armed while the problem body is read, so a body that
		// stalls cannot hang the connect. The status is known either way.
		apiErr := errorFromResponse(resp)
		resp.Body.Close()
		stopTimer()
		cancel()
		return nil, apiErr
	}

	if stopTimer() {
		// The timer fired as the headers arrived; the body is already cancelled.
		resp.Body.Close()
		cancel()
		return nil, connectTimeoutErr()
	}

	resp.Body = &cancelOnCloseBody{ReadCloser: resp.Body, cancel: cancel}
	return resp, nil
}

// cancelOnCloseBody releases the stream's request context when the body is
// closed, so an ended stream does not stay registered on the caller's context.
// It holds no state of its own, so concurrent and repeated Close calls are as
// safe as they are on the wrapped body.
type cancelOnCloseBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelOnCloseBody) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}

// Heartbeat sends a heartbeat to the control plane.
// POST /v1/nodes/{node_id}/heartbeat
//
// The heartbeat is never stopped by the refused-credential gate: it is the
// probe whose acceptance clears the mark (see SetCredentialRefused).
func (c *ControlPlane) Heartbeat(ctx context.Context, nodeID string, req HeartbeatRequest) (*HeartbeatResponse, error) {
	var resp HeartbeatResponse
	path := fmt.Sprintf("/v1/nodes/%s/heartbeat", url.PathEscape(nodeID))
	if err := c.doRequest(asCredentialProbe(ctx), http.MethodPost, path, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// RotateKeys completes a pending mesh-key rotation; the server identifies the node from the NSK bearer credential.
// POST /v1/keys/rotate
func (c *ControlPlane) RotateKeys(ctx context.Context, req KeyRotateRequest) (*KeyRotateResponse, error) {
	var resp KeyRotateResponse
	if err := c.doRequest(ctx, http.MethodPost, "/v1/keys/rotate", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// UpdateCapabilities publishes the node's capability manifest.
// PUT /v1/nodes/{node_id}/capabilities
func (c *ControlPlane) UpdateCapabilities(ctx context.Context, nodeID string, caps CapabilityManifestRequest) error {
	path := fmt.Sprintf("/v1/nodes/%s/capabilities", url.PathEscape(nodeID))
	return c.doRequest(ctx, http.MethodPut, path, caps, nil)
}

// ReportEndpoint reports the node's NAT endpoint information.
// PUT /v1/nodes/{node_id}/endpoint
func (c *ControlPlane) ReportEndpoint(ctx context.Context, nodeID string, req EndpointRequest) (*EndpointResponse, error) {
	var resp EndpointResponse
	path := fmt.Sprintf("/v1/nodes/%s/endpoint", url.PathEscape(nodeID))
	if err := c.doRequest(ctx, http.MethodPut, path, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ReportEndpointCandidates reports the node's local endpoint candidates, which
// replace every candidate it reported before, and returns the control plane's
// receipt.
//
// A nil Candidates is sent as an empty array: the contract refuses a null
// candidates with 400 malformed_endpoint_candidates, while an empty array
// withdraws the earlier set. The substitution is made on a copy, so the
// caller's request is left as passed. A report over MaxEndpointCandidates is
// refused here, before any request, as ReportHandshakes refuses an oversized
// report.
// PUT /v1/nodes/{node_id}/endpoint-candidates
func (c *ControlPlane) ReportEndpointCandidates(ctx context.Context, nodeID string, req EndpointCandidatesRequest) (*EndpointCandidatesResponse, error) {
	if len(req.Candidates) > MaxEndpointCandidates {
		return nil, fmt.Errorf("api: report endpoint candidates: %d candidates: %w", len(req.Candidates), ErrEndpointCandidatesTooMany)
	}
	body := req
	if body.Candidates == nil {
		body.Candidates = []string{}
	}
	var resp EndpointCandidatesResponse
	path := fmt.Sprintf("/v1/nodes/%s/endpoint-candidates", url.PathEscape(nodeID))
	if err := c.doRequest(ctx, http.MethodPut, path, body, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ReportHandshakes reports the age of the latest WireGuard handshake with each
// mesh peer and the endpoint WireGuard used for it, and returns the control
// plane's receipt.
//
// A nil Peers is sent as an empty array: the contract answers a null peers with
// 400 malformed_handshake_report, while an empty array is a valid report that
// records nothing. The substitution is made on a copy, so the caller's request
// is left as passed.
//
// The peer ceiling is checked here rather than left to the server, as
// ReportIntegrityViolations does for its bounds: an oversized report is refused
// whole, so sending it would cost every edge it carries.
// POST /v1/nodes/{node_id}/handshakes
func (c *ControlPlane) ReportHandshakes(ctx context.Context, nodeID string, req HandshakeReportRequest) (*HandshakeReportResponse, error) {
	if len(req.Peers) > MaxHandshakeReportPeers {
		return nil, fmt.Errorf("api: report handshakes: %d peers: %w", len(req.Peers), ErrHandshakeReportTooMany)
	}
	body := req
	if body.Peers == nil {
		body.Peers = []HandshakeReportPeer{}
	}
	var resp HandshakeReportResponse
	path := fmt.Sprintf("/v1/nodes/%s/handshakes", url.PathEscape(nodeID))
	if err := c.doRequest(ctx, http.MethodPost, path, body, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ReportRelayStatus reports the state of the bridge's relay and returns the
// control plane's receipt.
//
// It validates nothing and sends the request as passed: the agent's request
// builder produces only the shapes the contract admits, and the control plane
// refuses any other with 400 invalid_relay_status or malformed_relay_status.
// PUT /v1/nodes/{node_id}/relay-status
func (c *ControlPlane) ReportRelayStatus(ctx context.Context, nodeID string, req RelayStatusRequest) (*RelayStatusResponse, error) {
	var resp RelayStatusResponse
	path := fmt.Sprintf("/v1/nodes/%s/relay-status", url.PathEscape(nodeID))
	if err := c.doRequest(ctx, http.MethodPut, path, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ReportUplinkStatus reports the state of the node's uplink listener and
// returns the control plane's receipt.
//
// It validates nothing and sends the request as passed: the uplink status
// reporter builds only the four shapes the contract admits, and the control
// plane refuses any other with 400 invalid_uplink_status or
// malformed_uplink_status.
// PUT /v1/nodes/{node_id}/uplink-status
func (c *ControlPlane) ReportUplinkStatus(ctx context.Context, nodeID string, req UplinkStatusRequest) (*UplinkStatusResponse, error) {
	var resp UplinkStatusResponse
	path := fmt.Sprintf("/v1/nodes/%s/uplink-status", url.PathEscape(nodeID))
	if err := c.doRequest(ctx, http.MethodPut, path, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ReportAgentSettingsStatus reports what the node did with the agent_settings
// block of its pull, key by key, and returns the control plane's receipt.
//
// A nil Settings is sent as an empty array: the contract's report always
// carries the member. The substitution is made on a copy, so the caller's
// request is left as passed. Otherwise it validates nothing and sends the
// request as passed, as ReportUplinkStatus does: the control plane refuses
// any other shape with 400 malformed_agent_settings_status or
// invalid_agent_settings_status.
// PUT /v1/nodes/{node_id}/agent-settings-status
func (c *ControlPlane) ReportAgentSettingsStatus(ctx context.Context, nodeID string, req AgentSettingsStatusRequest) (*AgentSettingsStatusResponse, error) {
	body := req
	if body.Settings == nil {
		body.Settings = []AgentSettingReportEntry{}
	}
	var resp AgentSettingsStatusResponse
	path := fmt.Sprintf("/v1/nodes/%s/agent-settings-status", url.PathEscape(nodeID))
	if err := c.doRequest(ctx, http.MethodPut, path, body, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ReportIngressStatus reports whether the bridge's local configuration serves
// public ingress, and the state of each ingress rule, and returns the control
// plane's receipt.
//
// It validates nothing and sends the request as passed: the ingress status
// reporter builds only the shapes the contract admits, and the control plane
// refuses any other with 400 malformed_ingress_status or
// invalid_ingress_status.
// PUT /v1/nodes/{node_id}/ingress-status
func (c *ControlPlane) ReportIngressStatus(ctx context.Context, nodeID string, req IngressStatusRequest) (*IngressStatusResponse, error) {
	var resp IngressStatusResponse
	path := fmt.Sprintf("/v1/nodes/%s/ingress-status", url.PathEscape(nodeID))
	if err := c.doRequest(ctx, http.MethodPut, path, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ReportDesktopStatus reports whether the node serves desktop sessions, and in
// which modes, and returns the control plane's receipt.
//
// It validates nothing and sends the request as passed: the desktop status
// reporter builds only the shapes the contract admits, and the control plane
// refuses any other with 400 malformed_desktop_status_request or
// invalid_desktop_status.
// PUT /v1/nodes/{node_id}/desktop-status
func (c *ControlPlane) ReportDesktopStatus(ctx context.Context, nodeID string, req DesktopStatusRequest) (*DesktopStatusResponse, error) {
	var resp DesktopStatusResponse
	path := fmt.Sprintf("/v1/nodes/%s/desktop-status", url.PathEscape(nodeID))
	if err := c.doRequest(ctx, http.MethodPut, path, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ReportDesktopRelayStatus reports whether the bridge serves the desktop
// relay, over UDP and, while its pull carries bridge.desktop_relay, over TLS,
// and returns the control plane's receipt.
//
// It validates nothing and sends the request as passed: the desktop relay
// status reporter builds only the shapes the contract admits, and the control
// plane refuses any other with 400 malformed_desktop_relay_status_request or
// invalid_desktop_relay_status. IsDesktopRelayStatusNotServed tells a control
// plane that predates the operation.
// PUT /v1/nodes/{node_id}/desktop-relay-status
func (c *ControlPlane) ReportDesktopRelayStatus(ctx context.Context, nodeID string, req DesktopRelayStatusRequest) (*DesktopRelayStatusResponse, error) {
	var resp DesktopRelayStatusResponse
	path := fmt.Sprintf("/v1/nodes/%s/desktop-relay-status", url.PathEscape(nodeID))
	if err := c.doRequest(ctx, http.MethodPut, path, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ReportTimeServerStatus reports whether a node marked as a time server
// answers time queries, or the first thing that keeps it from answering, and
// returns the control plane's receipt.
//
// It validates nothing and sends the request as passed: the control plane
// refuses a state it does not know with 400 malformed_time_server_status.
// IsTimeServerStatusNotServed tells a control plane that predates the
// operation.
// PUT /v1/nodes/{node_id}/time-server-status
func (c *ControlPlane) ReportTimeServerStatus(ctx context.Context, nodeID string, req TimeServerStatusRequest) (*TimeServerStatusResponse, error) {
	var resp TimeServerStatusResponse
	path := fmt.Sprintf("/v1/nodes/%s/time-server-status", url.PathEscape(nodeID))
	if err := c.doRequest(ctx, http.MethodPut, path, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// FetchDesktopRelays fetches the relay offer of a desktop session: the
// bridges whose relay may carry the session's stream to this node, each with
// its TURN URLs, the username and its credential. The request carries no body.
//
// The contract never sends relays as null, but a nil Relays, from a null or an
// absent member, is returned as an empty slice, so a caller reads it as an
// offer without an entry rather than as no offer. Every answer but 200 is
// returned as the error, and the caller goes on without an offer; a 500 and a
// transport error are worth one more fetch, a 501 is not, although
// errors.Is(err, ErrServer) holds for it.
//
// The credential is a bearer secret until the session's expiry, so neither
// this call nor the client logs the response body. The response and an entry
// print without it through slog and fmt, but slog's JSON handler marshals a
// bare Relays slice whole: a caller logs the response or an entry, never
// resp.Relays (see DesktopRelayOffer).
// GET /v1/nodes/{node_id}/sessions/{session_id}/desktop-relays
func (c *ControlPlane) FetchDesktopRelays(ctx context.Context, nodeID, sessionID string) (*DesktopRelayOfferResponse, error) {
	var resp DesktopRelayOfferResponse
	path := fmt.Sprintf("/v1/nodes/%s/sessions/%s/desktop-relays", url.PathEscape(nodeID), url.PathEscape(sessionID))
	if err := c.doRequest(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return nil, err
	}
	if resp.Relays == nil {
		resp.Relays = []DesktopRelayOffer{}
	}
	return &resp, nil
}

// ReportUserAccessStatus reports whether the bridge's local configuration
// serves user access, and whether each user access provider of its pull is
// up, and returns the control plane's receipt.
//
// It validates nothing and sends the request as passed: the user access
// status reporter builds only the shapes the contract admits, and the control
// plane refuses any other with 400 malformed_user_access_status or
// invalid_user_access_status.
// PUT /v1/nodes/{node_id}/user-access-status
func (c *ControlPlane) ReportUserAccessStatus(ctx context.Context, nodeID string, req UserAccessStatusRequest) (*UserAccessStatusResponse, error) {
	var resp UserAccessStatusResponse
	path := fmt.Sprintf("/v1/nodes/%s/user-access-status", url.PathEscape(nodeID))
	if err := c.doRequest(ctx, http.MethodPut, path, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ReportSiteToSiteStatus reports whether the bridge's local configuration
// serves site-to-site tunnels, and whether each tunnel of its pull is up and
// answered by its remote site, and returns the control plane's receipt.
//
// It validates nothing and sends the request as passed: the site-to-site
// status reporter builds only the shapes the contract admits, and the control
// plane refuses any other with 400 malformed_site_to_site_status or
// invalid_site_to_site_status.
// PUT /v1/nodes/{node_id}/site-to-site-status
func (c *ControlPlane) ReportSiteToSiteStatus(ctx context.Context, nodeID string, req SiteToSiteStatusRequest) (*SiteToSiteStatusResponse, error) {
	var resp SiteToSiteStatusResponse
	path := fmt.Sprintf("/v1/nodes/%s/site-to-site-status", url.PathEscape(nodeID))
	if err := c.doRequest(ctx, http.MethodPut, path, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ReportPolicyStatus reports what the node did with the policy block of its
// pulls and returns the control plane's receipt.
//
// The contract refuses a null revisions list, so a nil Revisions in Applied or
// Rejected is sent as [], on a copy: the caller's request is left as passed.
// It validates nothing else: the policy status reporter builds only the shapes
// the contract admits, and the control plane refuses any other with
// 400 invalid_policy_status or malformed_policy_status.
// PUT /v1/nodes/{node_id}/policy-status
func (c *ControlPlane) ReportPolicyStatus(ctx context.Context, nodeID string, req PolicyStatusRequest) (*PolicyStatusResponse, error) {
	body := req
	if req.Applied != nil && req.Applied.Revisions == nil {
		applied := *req.Applied
		applied.Revisions = []PolicyRevisionRef{}
		body.Applied = &applied
	}
	if req.Rejected != nil && req.Rejected.Revisions == nil {
		rejected := *req.Rejected
		rejected.Revisions = []PolicyRevisionRef{}
		body.Rejected = &rejected
	}
	var resp PolicyStatusResponse
	path := fmt.Sprintf("/v1/nodes/%s/policy-status", url.PathEscape(nodeID))
	if err := c.doRequest(ctx, http.MethodPut, path, body, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// FetchState retrieves the desired-state snapshot for a node.
// GET /v1/nodes/{node_id}/state
//
// Under SetPullVerification it sends a nonce and checks the answer's
// Plexsphere-Pull-Signature (see pullsig.go): a pull that fails a check
// returns an error wrapping ErrPullRefused, and no snapshot.
func (c *ControlPlane) FetchState(ctx context.Context, nodeID string) (*NodeStateSnapshot, error) {
	path := fmt.Sprintf("/v1/nodes/%s/state", url.PathEscape(nodeID))
	if v := c.pullVerify.Load(); v != nil {
		return c.fetchVerifiedState(ctx, path, nodeID, v)
	}
	var resp NodeStateSnapshot
	if err := c.doRequest(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// secretNamePattern is the control plane's secret-name grammar and the single
// source of truth for it: secretNameRe compiles it and ErrSecretNameInvalid
// quotes it, so the matcher and the error text can never describe different
// grammars.
const secretNamePattern = `^[a-z][a-z0-9_-]{0,62}$`

var secretNameRe = regexp.MustCompile(secretNamePattern)

// ValidSecretName reports whether name is inside the control plane's
// secret-name grammar, so it names a secret FetchSecret can ask for.
func ValidSecretName(name string) bool {
	return secretNameRe.MatchString(name)
}

// maxSecretEnvelopeSize is the contract's 1 MiB ciphertext cap plus the
// 12-byte nonce and 16-byte GCM tag.
const maxSecretEnvelopeSize = 1<<20 + 28

// FetchSecret retrieves a specific secret for the node as the raw AES-256-GCM
// envelope served by the control plane: the octet-stream body carries
// <12-byte nonce> || <ciphertext + 16-byte GCM tag>, and the version and KID
// ride in the X-Plexsphere-Secret-Version and X-Plexsphere-Secret-KID headers.
// A version > 0 selects an older version via ?version=N; version == 0 is the
// current version.
// GET /v1/nodes/{node_id}/secrets/{name}
func (c *ControlPlane) FetchSecret(ctx context.Context, nodeID, name string, version int) (*SecretEnvelope, error) {
	if !secretNameRe.MatchString(name) {
		return nil, fmt.Errorf("api: fetch secret %q: %w", name, ErrSecretNameInvalid)
	}
	if version < 0 {
		return nil, fmt.Errorf("api: fetch secret %q: version must be >= 0, got %d", name, version)
	}

	// The name is deliberately not escaped: the grammar forbids every character
	// url.PathEscape would touch.
	path := fmt.Sprintf("/v1/nodes/%s/secrets/%s", url.PathEscape(nodeID), name)
	if version > 0 {
		path += fmt.Sprintf("?version=%d", version)
	}

	resp, err := c.doRequestRaw(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	reader, err := decodedBody(resp, maxSecretEnvelopeSize+1)
	if err != nil {
		return nil, err
	}

	data, err := io.ReadAll(io.LimitReader(reader, maxSecretEnvelopeSize+1))
	if err != nil {
		return nil, fmt.Errorf("api: read secret envelope: %w", err)
	}
	if len(data) > maxSecretEnvelopeSize {
		return nil, fmt.Errorf("api: secret envelope exceeds the 1 MiB cap")
	}

	v, err := strconv.Atoi(resp.Header.Get("X-Plexsphere-Secret-Version"))
	if err != nil || v <= 0 {
		return nil, fmt.Errorf("api: secret response missing or invalid X-Plexsphere-Secret-Version header")
	}

	return &SecretEnvelope{
		Data:    data,
		Version: v,
		KID:     resp.Header.Get("X-Plexsphere-Secret-KID"),
	}, nil
}

// hookNamePattern is the control plane's published-hook name grammar and the
// single source of truth for it: hookNameRe compiles it and ErrHookNameInvalid
// quotes it. It differs from secretNamePattern in its first character, which
// may be a digit, and like it forbids a dot, so a published hook never shares a
// name with a plexd built-in action.
const hookNamePattern = `^[a-z0-9][a-z0-9_-]{0,62}$`

var hookNameRe = regexp.MustCompile(hookNamePattern)

// ValidHookName reports whether name is inside the control plane's
// published-hook name grammar, so it names a hook FetchHookVersion can ask
// for.
func ValidHookName(name string) bool {
	return hookNameRe.MatchString(name)
}

// maxHookVersionBody caps a hook version response. The control plane caps the
// publish request at 2 MiB, so 4 MiB covers the same content plus the envelope
// around it.
const maxHookVersionBody = 4 << 20

// FetchHookVersion retrieves one published hook version as the control plane
// serves it: the signed hook_version envelope and the script in standard
// base64. It refuses a name outside the grammar and a version below 1 before
// any request, and a non-2xx answer returns the *APIError the problem body
// describes, such as 404 hook_not_assigned or 503 signing_unavailable.
//
// It verifies nothing. The envelope names a key the caller has to hold, and the
// script has to match the checksum of the pull entry that listed the version,
// both of which only the caller knows, so verification is the installer's job.
// GET /v1/nodes/{node_id}/hooks/{name}/versions/{version}
func (c *ControlPlane) FetchHookVersion(ctx context.Context, nodeID, name string, version int) (*NodeHookVersion, error) {
	if !hookNameRe.MatchString(name) {
		return nil, fmt.Errorf("api: fetch hook version %q: %w", name, ErrHookNameInvalid)
	}
	if version < 1 {
		return nil, fmt.Errorf("api: fetch hook version %q: version must be >= 1, got %d", name, version)
	}

	// The name is deliberately not escaped: the grammar forbids every character
	// url.PathEscape would touch.
	path := fmt.Sprintf("/v1/nodes/%s/hooks/%s/versions/%d", url.PathEscape(nodeID), name, version)

	resp, err := c.doRequestRaw(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	reader, err := decodedBody(resp, maxHookVersionBody+1)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxHookVersionBody+1))
	if err != nil {
		return nil, fmt.Errorf("api: read hook version: %w", err)
	}
	if len(data) > maxHookVersionBody {
		return nil, errors.New("api: hook version response exceeds the 4 MiB cap")
	}

	var hv NodeHookVersion
	if err := json.Unmarshal(data, &hv); err != nil {
		return nil, fmt.Errorf("api: decode hook version: %w", err)
	}
	return &hv, nil
}

// FetchEdgePSK retrieves the pairwise WireGuard PSK for the edge between the
// node and peerNodeID as the raw envelope the control plane seals under the
// node's NSK. The body must be exactly EdgePSKEnvelopeSize bytes, and both the
// X-Plexsphere-PSK-KID and X-Plexsphere-PSK-Epoch headers must be present: the
// epoch is part of the additional authenticated data the envelope is opened
// with. A non-2xx answer returns the *APIError the problem body describes.
//
// The body is key material, so no error this returns quotes it.
// GET /v1/nodes/{node_id}/peers/{peer_node_id}/psk
func (c *ControlPlane) FetchEdgePSK(ctx context.Context, nodeID, peerNodeID string) (*EdgePSKEnvelope, error) {
	path := fmt.Sprintf("/v1/nodes/%s/peers/%s/psk", url.PathEscape(nodeID), url.PathEscape(peerNodeID))

	resp, err := c.doRequestRaw(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	reader, err := decodedBody(resp, EdgePSKEnvelopeSize+1)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(reader, EdgePSKEnvelopeSize+1))
	if err != nil {
		return nil, fmt.Errorf("api: read edge psk envelope: %w", err)
	}
	if len(data) != EdgePSKEnvelopeSize {
		return nil, fmt.Errorf("api: fetch edge psk: envelope is %d bytes, want %d", len(data), EdgePSKEnvelopeSize)
	}

	kid := resp.Header.Get("X-Plexsphere-PSK-KID")
	if kid == "" {
		return nil, errors.New("api: fetch edge psk: response missing X-Plexsphere-PSK-KID")
	}
	epoch := resp.Header.Get("X-Plexsphere-PSK-Epoch")
	if epoch == "" {
		return nil, errors.New("api: fetch edge psk: response missing X-Plexsphere-PSK-Epoch")
	}

	return &EdgePSKEnvelope{Data: data, KID: kid, Epoch: epoch}, nil
}

// FetchUplinkAccessKey retrieves the secret of the access key keyID of the
// uplink Node uplinkNodeID as the raw envelope the control plane seals under
// the node's NSK. The body must hold MinUplinkAccessKeyEnvelopeSize to
// MaxUplinkAccessKeyEnvelopeSize bytes and the X-Plexsphere-Uplink-Access-Key-Name
// header must be present; otherwise the error wraps ErrUplinkAccessKeyEnvelope.
// A non-2xx answer returns the *APIError the problem body describes.
//
// The body is key material, so no error this returns quotes it.
// GET /v1/nodes/{node_id}/uplinks/{uplink_node_id}/access-keys/{key_id}
func (c *ControlPlane) FetchUplinkAccessKey(ctx context.Context, nodeID, uplinkNodeID, keyID string) (*UplinkAccessKeyEnvelope, error) {
	path := fmt.Sprintf("/v1/nodes/%s/uplinks/%s/access-keys/%s",
		url.PathEscape(nodeID), url.PathEscape(uplinkNodeID), url.PathEscape(keyID))

	resp, err := c.doRequestRaw(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	reader, err := decodedBody(resp, MaxUplinkAccessKeyEnvelopeSize+1)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(reader, MaxUplinkAccessKeyEnvelopeSize+1))
	if err != nil {
		return nil, fmt.Errorf("api: read uplink access key envelope: %w", err)
	}
	if len(data) < MinUplinkAccessKeyEnvelopeSize || len(data) > MaxUplinkAccessKeyEnvelopeSize {
		return nil, fmt.Errorf("%w: body is not %d to %d bytes", ErrUplinkAccessKeyEnvelope,
			MinUplinkAccessKeyEnvelopeSize, MaxUplinkAccessKeyEnvelopeSize)
	}

	name := resp.Header.Get("X-Plexsphere-Uplink-Access-Key-Name")
	if name == "" {
		return nil, fmt.Errorf("%w: response missing X-Plexsphere-Uplink-Access-Key-Name", ErrUplinkAccessKeyEnvelope)
	}
	return &UplinkAccessKeyEnvelope{Data: data, Name: name}, nil
}

// FetchProxyPassword retrieves the password passwordID of the node's
// delivered proxy as the raw envelope the control plane seals under the
// node's NSK: <12-byte nonce> || <password + 16-byte GCM tag>. The body must
// hold MinProxyPasswordEnvelopeSize to MaxProxyPasswordEnvelopeSize bytes;
// otherwise the error wraps ErrProxyPasswordEnvelope. A non-2xx answer
// returns the *APIError the problem body describes.
//
// The body is key material, so no error this returns quotes it.
// GET /v1/nodes/{node_id}/proxy-passwords/{password_id}
func (c *ControlPlane) FetchProxyPassword(ctx context.Context, nodeID, passwordID string) ([]byte, error) {
	path := fmt.Sprintf("/v1/nodes/%s/proxy-passwords/%s", url.PathEscape(nodeID), url.PathEscape(passwordID))

	resp, err := c.doRequestRaw(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	reader, err := decodedBody(resp, MaxProxyPasswordEnvelopeSize+1)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(reader, MaxProxyPasswordEnvelopeSize+1))
	if err != nil {
		return nil, fmt.Errorf("api: read proxy password envelope: %w", err)
	}
	if len(data) < MinProxyPasswordEnvelopeSize || len(data) > MaxProxyPasswordEnvelopeSize {
		return nil, fmt.Errorf("%w: body is not %d to %d bytes", ErrProxyPasswordEnvelope,
			MinProxyPasswordEnvelopeSize, MaxProxyPasswordEnvelopeSize)
	}
	return data, nil
}

// ExecutionCallback posts a single execution lifecycle callback and returns the
// server's new invocation status, plus a presigned output upload URL when the
// callback declares an over-ceiling output.
// POST /v1/nodes/{node_id}/executions/{execution_id}
func (c *ControlPlane) ExecutionCallback(ctx context.Context, nodeID, executionID string, req ExecutionCallbackRequest) (*ExecutionCallbackResponse, error) {
	var resp ExecutionCallbackResponse
	path := fmt.Sprintf("/v1/nodes/%s/executions/%s", url.PathEscape(nodeID), url.PathEscape(executionID))
	if err := c.doRequest(ctx, http.MethodPost, path, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// UploadExecutionOutput PUTs an over-ceiling execution output to a presigned
// URL. Presigned URLs carry their own authentication, so this request sends
// neither the bearer token nor gzip encoding; it uploads the raw bytes with a
// Content-Type of application/octet-stream.
//
// The upload URL comes from the control plane, and captured action output
// routinely contains configuration and credentials, so the transport is pinned
// twice over: the URL may not be less secure than the configured control-plane
// base URL (an https control plane can never downgrade an upload to http), and
// redirects are not followed — a 3xx is surfaced as an error rather than
// re-sending the body to whatever host the redirect names.
func (c *ControlPlane) UploadExecutionOutput(ctx context.Context, uploadURL string, output []byte) error {
	if err := c.checkUploadScheme(uploadURL); err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, uploadURL, bytes.NewReader(output))
	if err != nil {
		return fmt.Errorf("api: create output upload request: %w", RedactURLError(err))
	}
	req.Header.Set("Content-Type", "application/octet-stream")

	noRedirect := *c.httpClient
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	resp, err := noRedirect.Do(req)
	if err != nil {
		return fmt.Errorf("api: upload execution output: %w", RedactURLError(err))
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		defer resp.Body.Close()
		return errorFromResponse(resp)
	}
	resp.Body.Close()
	return nil
}

// checkUploadScheme rejects an output upload URL whose scheme is weaker than the
// control plane's own. The error never echoes the URL: it is a bearer credential.
func (c *ControlPlane) checkUploadScheme(uploadURL string) error {
	parsed, err := url.Parse(uploadURL)
	if err != nil {
		return fmt.Errorf("api: parse output upload url: %w", RedactURLError(err))
	}
	if parsed.Scheme == "https" {
		return nil
	}
	if base, err := url.Parse(c.baseURL); err == nil && base.Scheme == parsed.Scheme {
		return nil
	}
	return fmt.Errorf("api: output upload url scheme %q is weaker than the control plane's", parsed.Scheme)
}

// ReportMetrics posts a batch of metric samples to the platform ingest
// endpoint as a JSON array and returns the 202 ingest receipt.
// POST /v1/nodes/{node_id}/metrics
func (c *ControlPlane) ReportMetrics(ctx context.Context, nodeID string, samples []MetricSample) (*IngestReceipt, error) {
	raw, err := json.Marshal(samples)
	if err != nil {
		return nil, fmt.Errorf("api: marshal metric samples: %w", err)
	}
	path := fmt.Sprintf("/v1/nodes/%s/metrics", url.PathEscape(nodeID))
	var resp IngestReceipt
	if err := c.doIngest(ctx, path, "application/json", raw, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ReportLogs posts a batch of log lines to the platform ingest endpoint as
// NDJSON (one JSON object per line) and returns the 202 ingest receipt.
// POST /v1/nodes/{node_id}/logs
func (c *ControlPlane) ReportLogs(ctx context.Context, nodeID string, lines []LogLine) (*IngestReceipt, error) {
	raw, err := marshalNDJSON(lines)
	if err != nil {
		return nil, fmt.Errorf("api: marshal log lines: %w", err)
	}
	path := fmt.Sprintf("/v1/nodes/%s/logs", url.PathEscape(nodeID))
	var resp IngestReceipt
	if err := c.doIngest(ctx, path, "application/x-ndjson", raw, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ReportAudit posts a batch of audit events to the platform ingest endpoint as
// NDJSON (one JSON object per line) and returns the 202 ingest receipt.
// POST /v1/nodes/{node_id}/audit
func (c *ControlPlane) ReportAudit(ctx context.Context, nodeID string, events []AuditEvent) (*IngestReceipt, error) {
	raw, err := marshalNDJSON(events)
	if err != nil {
		return nil, fmt.Errorf("api: marshal audit events: %w", err)
	}
	path := fmt.Sprintf("/v1/nodes/%s/audit", url.PathEscape(nodeID))
	var resp IngestReceipt
	if err := c.doIngest(ctx, path, "application/x-ndjson", raw, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// marshalNDJSON serializes items as newline-delimited JSON: each element is
// json.Marshal'ed and the encodings are joined with "\n" (no trailing newline).
func marshalNDJSON[T any](items []T) ([]byte, error) {
	var buf bytes.Buffer
	for i, item := range items {
		if i > 0 {
			buf.WriteByte('\n')
		}
		line, err := json.Marshal(item)
		if err != nil {
			return nil, err
		}
		buf.Write(line)
	}
	return buf.Bytes(), nil
}

// PutStateReport publishes a single per-key node state report and returns the
// server's acknowledgement.
// PUT /v1/nodes/{node_id}/state/reports/{key}
func (c *ControlPlane) PutStateReport(ctx context.Context, nodeID, key string, req NodeStateReportRequest) (*NodeStateReportResponse, error) {
	var resp NodeStateReportResponse
	path := fmt.Sprintf("/v1/nodes/%s/state/reports/%s", url.PathEscape(nodeID), url.PathEscape(key))
	if err := c.doRequest(ctx, http.MethodPut, path, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// DeleteStateReport removes a single per-key node state report. A 204 No
// Content returns nil; a 404 report_not_found (and any other non-2xx status)
// surfaces as an *APIError through errorFromResponse.
// DELETE /v1/nodes/{node_id}/state/reports/{key}
func (c *ControlPlane) DeleteStateReport(ctx context.Context, nodeID, key string) error {
	path := fmt.Sprintf("/v1/nodes/%s/state/reports/%s", url.PathEscape(nodeID), url.PathEscape(key))
	return c.doRequest(ctx, http.MethodDelete, path, nil, nil)
}

// ReportSessionActivity posts a one-of session activity record (ssh, k8s, tcp,
// or desktop). Success is 204 No Content.
// POST /v1/nodes/{node_id}/sessions/{session_id}
func (c *ControlPlane) ReportSessionActivity(ctx context.Context, nodeID, sessionID string, req SessionActivityRequest) error {
	path := fmt.Sprintf("/v1/nodes/%s/sessions/%s", url.PathEscape(nodeID), url.PathEscape(sessionID))
	return c.doRequest(ctx, http.MethodPost, path, req, nil)
}

// errSessionConnectionUnnamed is returned by OpenSessionConnection for a call
// that does not name the node, the session and the connection.
var errSessionConnectionUnnamed = errors.New("api: open session connection: node_id, session_id and connection_id are required")

// OpenSessionConnection opens the connection a session_connect event asked
// for: a WebSocket, authenticated with the node's bearer, whose binary messages
// carry the session's bytes in both directions: the SSH transport of an ssh
// session, or the negotiation of a desktop session. A refused upgrade comes
// back as an *APIError with the status and the problem code, such as 404
// session_connection_not_found once the request expired or 409
// session_not_active for a session that ended. ctx bounds the handshake only;
// the returned connection lives until Close. Read returns only the payload of
// binary messages: pings are answered inside it, a normal close reads as
// io.EOF, and a text message closes the connection and fails the read.
// GET /v1/nodes/{node_id}/sessions/{session_id}/connections/{connection_id}
//
// DECISION: the handshake goes over the API client's own transport, so the
// connection reaches the control plane the way every other call does, with the
// same TLS settings, connect timeout and base URL. That transport sets its own
// TLSClientConfig without ForceAttemptHTTP2 and so speaks HTTP/1.1, which the
// WebSocket upgrade needs. The handshake context does not bound the connection,
// which lives as long as a client stays attached to the session.
func (c *ControlPlane) OpenSessionConnection(ctx context.Context, nodeID, sessionID, connectionID string) (net.Conn, error) {
	// The upgrade builds its own request rather than going through newRequest,
	// so it checks the refused-credential gate itself.
	if err := c.refusedCredentialGate(ctx); err != nil {
		return nil, err
	}
	if nodeID == "" || sessionID == "" || connectionID == "" {
		return nil, errSessionConnectionUnnamed
	}
	path := fmt.Sprintf("/v1/nodes/%s/sessions/%s/connections/%s",
		url.PathEscape(nodeID), url.PathEscape(sessionID), url.PathEscape(connectionID))

	header := http.Header{}
	if token := c.getAuthToken(); token != "" {
		header.Set("Authorization", "Bearer "+token)
	}
	header.Set("User-Agent", userAgentPrefix+c.version)

	// The shared client's Timeout would bound the handshake only, as ctx does;
	// a copy without it leaves ctx the single bound.
	client := *c.httpClient
	client.Timeout = 0
	// The upgraded connection carries the session from now on, so it is kept
	// off the guard that fails a write once the path changed (see pathConn):
	// a session is not cut by a later path change. net/http names the
	// connection of each attempt, and the last one carried the upgrade.
	var upgraded *pathConn
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		upgraded, _ = info.Conn.(*pathConn)
	}}
	conn, resp, err := websocket.Dial(httptrace.WithClientTrace(ctx, trace), c.baseURL+path, &websocket.DialOptions{
		HTTPClient: &client,
		HTTPHeader: header,
	})
	if err == nil && upgraded != nil {
		upgraded.keep()
	}
	if err != nil {
		// The dialer keeps the first 1024 bytes of a refused upgrade's body,
		// enough for the problem document the code is read from.
		if resp != nil && resp.StatusCode != http.StatusSwitchingProtocols {
			return nil, fmt.Errorf("api: open session connection: %w", errorFromResponse(resp))
		}
		return nil, fmt.Errorf("api: open session connection: %w", err)
	}
	return &sessionConn{Conn: websocket.NetConn(context.Background(), conn, websocket.MessageBinary)}, nil
}

// sessionConn is the connection OpenSessionConnection returns.
//
// DECISION: Close returns at once and runs the WebSocket close on its own
// goroutine. That close writes the close frame and then waits for the peer's,
// up to 5 s each, and an ssh session closes its connections from a handler's
// defer and from its own Close, which drainTimeout bounds: a control plane that
// never answered would hold the connection's slot and the session's close for
// that long. The close cancels pending reads and writes before the handshake,
// so a blocked Read still returns promptly; cancelling a Read in flight closes
// the socket, so the peer may see it end without the close frame.
type sessionConn struct {
	net.Conn
	closeOnce sync.Once
}

// Close starts the close handshake with status 1000, once, and returns nil.
// The frame is best effort: see the DECISION above.
func (c *sessionConn) Close() error {
	c.closeOnce.Do(func() {
		go func() { _ = c.Conn.Close() }()
	})
	return nil
}

// ReportIntegrityViolations reports a batch of integrity violations to the
// control plane. The 200 response carries a commit timestamp and an echo of the
// batch size; the agent keeps no replay queue to reconcile them against, so the
// body is not decoded and a non-2xx surfaces as an *APIError.
//
// The batch bounds are checked here rather than left to the server: the two
// codes it answers with (integrity_violations_empty,
// integrity_violations_too_many) describe a caller mistake, and a refused
// request would take every violation in it down.
// POST /v1/nodes/{node_id}/integrity-violations
func (c *ControlPlane) ReportIntegrityViolations(ctx context.Context, nodeID string, req IntegrityViolationsRequest) error {
	if len(req.Violations) == 0 {
		return fmt.Errorf("api: report integrity violations: %w", ErrIntegrityViolationsEmpty)
	}
	if len(req.Violations) > MaxIntegrityViolationsPerBatch {
		return fmt.Errorf("api: report integrity violations: %d entries: %w",
			len(req.Violations), ErrIntegrityViolationsTooMany)
	}
	path := fmt.Sprintf("/v1/nodes/%s/integrity-violations", url.PathEscape(nodeID))
	return c.doRequest(ctx, http.MethodPost, path, req, nil)
}
