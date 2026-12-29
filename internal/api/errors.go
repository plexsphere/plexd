package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// APIError is the base error type for HTTP API errors.
// It supports errors.Is matching by status code and errors.As extraction.
type APIError struct {
	StatusCode int
	Message    string
	// Code carries the machine-readable code member of an RFC 9457
	// problem+json response. It is empty when the response carries no
	// code (or is not a problem+json body).
	Code string
	// CorrelationID carries the correlation_id member of an RFC 9457
	// problem+json response, falling back to the X-Correlation-Id header
	// of that same response. Both sources are read only from a response
	// that presents itself as a problem document, and that is the whole
	// of what the gate buys: a response an intermediary substituted for
	// the control plane's contributes no id. It does not authenticate the
	// header, so a tracing proxy that passes a genuine problem document
	// through and stamps its own X-Correlation-Id on it is read by the
	// fallback. It is empty when neither source carries a usable id.
	CorrelationID string
	RetryAfter    time.Duration // only set for 429
}

// Error returns the formatted error string. A non-empty CorrelationID is
// appended as a trailing " (correlation_id=...)" segment.
func (e *APIError) Error() string {
	var code, correlation string
	if e.Code != "" {
		code = " (" + e.Code + ")"
	}
	if e.CorrelationID != "" {
		correlation = " (correlation_id=" + e.CorrelationID + ")"
	}
	return fmt.Sprintf("api: HTTP %d%s: %s%s", e.StatusCode, code, e.Message, correlation)
}

// Is supports errors.Is matching by status code.
// ErrServer (500) matches any 5xx status code.
// All other sentinels require an exact status code match.
func (e *APIError) Is(target error) bool {
	t, ok := target.(*APIError)
	if !ok {
		return false
	}
	// ErrServer matches any 5xx
	if t.StatusCode == 500 && e.StatusCode >= 500 && e.StatusCode < 600 {
		return true
	}
	return e.StatusCode == t.StatusCode
}

// Sentinel errors for common HTTP error status codes.
var (
	ErrBadRequest      = &APIError{StatusCode: 400, Message: "bad request"}
	ErrUnauthorized    = &APIError{StatusCode: 401, Message: "unauthorized"}
	ErrForbidden       = &APIError{StatusCode: 403, Message: "forbidden"}
	ErrNotFound        = &APIError{StatusCode: 404, Message: "not found"}
	ErrConflict        = &APIError{StatusCode: 409, Message: "conflict"}
	ErrPayloadTooLarge = &APIError{StatusCode: 413, Message: "payload too large"}
	ErrUnprocessable   = &APIError{StatusCode: 422, Message: "unprocessable entity"}
	ErrRateLimit       = &APIError{StatusCode: 429, Message: "rate limit exceeded"}
	ErrServer          = &APIError{StatusCode: 500, Message: "server error"}
)

// ProxyConnectError reports that the HTTP proxy answered a CONNECT with a
// status other than 200. It is not an *APIError: the control plane never saw
// the request.
type ProxyConnectError struct {
	Proxy      string // the proxy URL's host, with its port when the URL names one
	Target     string // host:port the tunnel was asked for
	StatusCode int
}

// Error names the proxy, the target and the status. The status text comes from
// the code: the proxy's own status line and body are not control-plane output,
// so nothing the proxy sends is spliced into the message.
func (e *ProxyConnectError) Error() string {
	return fmt.Sprintf("api: proxy %s refused CONNECT to %s: %d %s",
		e.Proxy, e.Target, e.StatusCode, http.StatusText(e.StatusCode))
}

// ErrCredentialRefused is returned before any HTTP request by every call that
// presents the node's bearer credential while the client is marked refused
// (see ControlPlane.SetCredentialRefused). The heartbeat marks it after the
// control plane keeps answering 401, which is how a removed Node's agent stops
// calling at its usual rates. It is deliberately not an *APIError: no response
// was received, so errors.Is(err, ErrUnauthorized) stays false for it.
var ErrCredentialRefused = errors.New("api: node credential refused by the control plane, requests suspended until a heartbeat is accepted")

// ErrSecretNameInvalid is returned by FetchSecret before any HTTP request
// when the requested secret name is outside the contract's name grammar.
var ErrSecretNameInvalid = fmt.Errorf("secret name is outside the grammar %s", secretNamePattern)

// ErrHookNameInvalid is returned by FetchHookVersion before any HTTP request
// when the requested hook name is outside the contract's published-hook name
// grammar.
var ErrHookNameInvalid = fmt.Errorf("hook name is outside the grammar %s", hookNamePattern)

// ErrIntegrityViolationsEmpty and ErrIntegrityViolationsTooMany are returned by
// ReportIntegrityViolations before any HTTP request when the batch is outside
// the contract's 1..MaxIntegrityViolationsPerBatch bounds.
var (
	ErrIntegrityViolationsEmpty   = errors.New("integrity violation batch is empty")
	ErrIntegrityViolationsTooMany = fmt.Errorf("integrity violation batch exceeds %d entries", MaxIntegrityViolationsPerBatch)
)

// ErrHandshakeReportTooMany is returned by ReportHandshakes before any HTTP
// request when the report carries more than MaxHandshakeReportPeers peers.
var ErrHandshakeReportTooMany = fmt.Errorf("handshake report exceeds %d peers", MaxHandshakeReportPeers)

// ErrEndpointCandidatesTooMany is returned by ReportEndpointCandidates before
// any HTTP request when the report carries more than MaxEndpointCandidates
// candidates.
var ErrEndpointCandidatesTooMany = fmt.Errorf("endpoint candidate report exceeds %d candidates", MaxEndpointCandidates)

// ErrControlPlaneKeyNotPinned fails a TLS handshake with the control plane
// when the client holds pins and no certificate of a chain it verified
// carries a pinned key, as a TLS-inspecting proxy's chain does not.
var ErrControlPlaneKeyNotPinned = errors.New("api: no certificate in the control plane's verified chain has a pinned key")

// ErrUplinkAccessKeyEnvelope is wrapped by FetchUplinkAccessKey's error for a
// 200 whose body is outside the envelope's bounds or that lacks the key name
// header. No such error quotes the body.
var ErrUplinkAccessKeyEnvelope = errors.New("api: fetch uplink access key: malformed envelope")

// ErrProxyPasswordEnvelope is wrapped by FetchProxyPassword's error for a 200
// whose body is outside the envelope's bounds. No such error quotes the body.
var ErrProxyPasswordEnvelope = errors.New("api: fetch proxy password: malformed envelope")

// IsIngestNotProvisioned reports whether err is the control plane's refusal to
// accept observability ingest because it is not provisioned for the node: a 501
// carrying the observability_ingest_not_provisioned problem code.
func IsIngestNotProvisioned(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) &&
		apiErr.StatusCode == http.StatusNotImplemented &&
		apiErr.Code == "observability_ingest_not_provisioned"
}

// IsEventBusNotProvisioned reports whether err is the control plane's long-term
// descope of the signed event stream for the node: a 501 carrying the
// signed_event_bus_not_provisioned problem code. Unlike a transient 5xx, this is
// a durable verdict — the endpoint stays unavailable until the node is
// re-provisioned — so it is answered by switching to pull-only delivery rather
// than by retrying against a channel that is not there.
func IsEventBusNotProvisioned(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) &&
		apiErr.StatusCode == http.StatusNotImplemented &&
		apiErr.Code == "signed_event_bus_not_provisioned"
}

// IsHandshakeReportNotServed reports whether err says the control plane does
// not serve POST /v1/nodes/{node_id}/handshakes: a 404 with any code or none, or
// a 501 carrying the handshakes_not_provisioned problem code.
//
// The two statuses are one condition met on two control-plane generations. A
// control plane older than the operation has no route for it, and its router
// answers 404 with whatever body its not-found handler writes, so no code can
// be required of it. A control plane that has the route but not the recording
// service wired answers 501 handshakes_not_provisioned. Either way nothing
// stores the report until the control plane is upgraded or provisioned, so the
// reporter says so once and keeps sending on its interval instead of warning
// on every tick.
//
// Taking every 404 is safe because the operation has none of its own: the
// contract answers it with 200, 400, 401, 403, 413, 500 or 501, and an entry
// naming an unknown or deregistered peer is counted as ignored rather than
// refused. A 501 with another code is a different surface's refusal and stays a
// failure.
func IsHandshakeReportNotServed(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.StatusCode {
	case http.StatusNotFound:
		return true
	case http.StatusNotImplemented:
		return apiErr.Code == "handshakes_not_provisioned"
	default:
		return false
	}
}

// IsEdgePSKNotServed reports whether err says the control plane does not serve
// GET /v1/nodes/{node_id}/peers/{peer_node_id}/psk: a 404 with any code but
// peer_not_found, or a 501 carrying the psk_delivery_not_provisioned problem
// code.
//
// A control plane older than the operation has no route for it, and its router
// answers 404 with whatever its not-found handler writes, so no code can be
// required of it. The operation's own 404 is peer_not_found: the peer has not
// landed in the Domain yet, the post-registration lag the contract asks the
// agent to retry on its next reconcile, so it is not a missing surface.
func IsEdgePSKNotServed(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.StatusCode {
	case http.StatusNotFound:
		return apiErr.Code != "peer_not_found"
	case http.StatusNotImplemented:
		return apiErr.Code == "psk_delivery_not_provisioned"
	default:
		return false
	}
}

// IsEndpointCandidatesNotServed reports whether err says the control plane does
// not serve PUT /v1/nodes/{node_id}/endpoint-candidates: a 404 with any code but
// endpoint_peer_not_found, or a 501 carrying the
// endpoint_candidates_not_provisioned problem code.
//
// A control plane older than the operation has no route for it, and its router
// answers 404 with whatever its not-found handler writes, so no code can be
// required of it. The operation's own 404 is endpoint_peer_not_found, the
// first-report race plexsphere/plexsphere#868 documents: the node reports
// before the control plane has registered it as a peer, and a later cycle
// heals it, so it is not a missing surface.
func IsEndpointCandidatesNotServed(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.StatusCode {
	case http.StatusNotFound:
		return apiErr.Code != "endpoint_peer_not_found"
	case http.StatusNotImplemented:
		return apiErr.Code == "endpoint_candidates_not_provisioned"
	default:
		return false
	}
}

// IsRelayStatusNotServed reports whether err says the control plane does not
// serve PUT /v1/nodes/{node_id}/relay-status: a 404 with any code but
// relay_status_node_gone, or a 501 carrying the relay_status_not_provisioned
// problem code.
//
// A control plane older than the operation has no route for it, and its router
// answers 404 with whatever its not-found handler writes, so no code can be
// required of it. The operation's own 404 is relay_status_node_gone: the node
// was removed while the request ran, a verdict on the node rather than a
// missing surface.
func IsRelayStatusNotServed(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.StatusCode {
	case http.StatusNotFound:
		return apiErr.Code != "relay_status_node_gone"
	case http.StatusNotImplemented:
		return apiErr.Code == "relay_status_not_provisioned"
	default:
		return false
	}
}

// IsUplinkStatusNotServed reports whether err says the control plane does not
// serve PUT /v1/nodes/{node_id}/uplink-status: a 404 with any code but
// uplink_status_node_gone, or a 501 carrying the uplink_status_not_provisioned
// problem code. The operation's own 404 is uplink_status_node_gone, a verdict
// on the node rather than a missing surface; IsRelayStatusNotServed says why
// no code can be required of an older control plane's 404.
func IsUplinkStatusNotServed(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.StatusCode {
	case http.StatusNotFound:
		return apiErr.Code != "uplink_status_node_gone"
	case http.StatusNotImplemented:
		return apiErr.Code == "uplink_status_not_provisioned"
	default:
		return false
	}
}

// IsUplinkAccessKeyNotServed reports whether err says the control plane does
// not serve GET /v1/nodes/{node_id}/uplinks/{uplink_node_id}/access-keys/{key_id}:
// a 404 with any code but uplink_access_key_not_found, or a 501 carrying the
// uplink_access_key_not_provisioned problem code. The operation's own 404,
// uplink_access_key_not_found, says the key is not there for this node.
func IsUplinkAccessKeyNotServed(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.StatusCode {
	case http.StatusNotFound:
		return apiErr.Code != "uplink_access_key_not_found"
	case http.StatusNotImplemented:
		return apiErr.Code == "uplink_access_key_not_provisioned"
	default:
		return false
	}
}

// IsAgentSettingsStatusNotServed reports whether err says the control plane
// does not serve PUT /v1/nodes/{node_id}/agent-settings-status: a 404 with
// any code but agent_settings_status_node_gone, or a 501 carrying the
// agent_settings_status_not_provisioned problem code. The operation's own
// 404 is agent_settings_status_node_gone, a verdict on the node rather than
// a missing surface; IsIngressStatusNotServed says why no code can be
// required of an older control plane's 404.
func IsAgentSettingsStatusNotServed(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.StatusCode {
	case http.StatusNotFound:
		return apiErr.Code != "agent_settings_status_node_gone"
	case http.StatusNotImplemented:
		return apiErr.Code == "agent_settings_status_not_provisioned"
	default:
		return false
	}
}

// IsProxyPasswordNotServed reports whether err says the control plane does
// not serve GET /v1/nodes/{node_id}/proxy-passwords/{password_id}: a 404
// with any code but proxy_password_not_found, or a 501 carrying the
// proxy_password_not_provisioned problem code. The operation's own 404,
// proxy_password_not_found, says the password is not there for this node.
func IsProxyPasswordNotServed(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.StatusCode {
	case http.StatusNotFound:
		return apiErr.Code != "proxy_password_not_found"
	case http.StatusNotImplemented:
		return apiErr.Code == "proxy_password_not_provisioned"
	default:
		return false
	}
}

// IsIngressStatusNotServed reports whether err says the control plane does not
// serve PUT /v1/nodes/{node_id}/ingress-status: a 404 with any code but
// ingress_status_node_gone, or a 501 carrying the
// ingress_status_not_provisioned problem code.
//
// A control plane older than the operation has no route for it, and its router
// answers 404 with whatever its not-found handler writes, so no code can be
// required of it. The operation's own 404 is ingress_status_node_gone: the node
// was removed while the request ran, a verdict on the node rather than a
// missing surface.
func IsIngressStatusNotServed(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.StatusCode {
	case http.StatusNotFound:
		return apiErr.Code != "ingress_status_node_gone"
	case http.StatusNotImplemented:
		return apiErr.Code == "ingress_status_not_provisioned"
	default:
		return false
	}
}

// IsDesktopStatusNotServed reports whether err says the control plane has no
// route for PUT /v1/nodes/{node_id}/desktop-status: a 404 with any code but
// desktop_status_node_gone.
//
// A control plane older than the operation has no route for it, and its router
// answers 404 with whatever its not-found handler writes, so no code can be
// required of it. The operation's own 404 is desktop_status_node_gone: the node
// was removed while the report was in flight. A 501
// desktop_status_not_provisioned is not such an answer: the contract has the
// agent resend the report after it.
func IsDesktopStatusNotServed(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusNotFound && apiErr.Code != "desktop_status_node_gone"
}

// IsDesktopRelayStatusNotServed reports whether err says the control plane has
// no route for PUT /v1/nodes/{node_id}/desktop-relay-status: a 404 with any
// code but desktop_relay_status_node_gone.
//
// A control plane older than the operation has no route for it, and its router
// answers 404 with whatever its not-found handler writes, so no code can be
// required of it; such a control plane offers no relay. The operation's own
// 404 is desktop_relay_status_node_gone: the node was removed while the report
// was in flight. A 501 desktop_relay_status_not_provisioned is not such an
// answer: the deployment serves the route without wiring it, and the bridge
// keeps its cadence after it as after any other failure.
func IsDesktopRelayStatusNotServed(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusNotFound && apiErr.Code != "desktop_relay_status_node_gone"
}

// IsTimeServerStatusNotServed reports whether err says the control plane has
// no route for PUT /v1/nodes/{node_id}/time-server-status: a 404 with any code
// but time_server_status_node_gone.
//
// A control plane older than the operation has no route for it, and its router
// answers 404 with whatever its not-found handler writes, so no code can be
// required of it. The operation's own 404 is time_server_status_node_gone: the
// node was removed while the report was in flight. A 501
// time_server_status_not_provisioned is not such an answer: the deployment
// serves the route without wiring it, and the node keeps its cadence after it
// as after any other failure.
func IsTimeServerStatusNotServed(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusNotFound && apiErr.Code != "time_server_status_node_gone"
}

// IsUserAccessStatusNotServed reports whether err says the control plane does
// not serve PUT /v1/nodes/{node_id}/user-access-status: a 404 with any code
// but user_access_status_node_gone, or a 501 carrying the
// user_access_status_not_provisioned problem code.
//
// A control plane older than the operation has no route for it, and its router
// answers 404 with whatever its not-found handler writes, so no code can be
// required of it. The operation's own 404 is user_access_status_node_gone: the
// node was removed while the request ran, a verdict on the node rather than a
// missing surface.
func IsUserAccessStatusNotServed(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.StatusCode {
	case http.StatusNotFound:
		return apiErr.Code != "user_access_status_node_gone"
	case http.StatusNotImplemented:
		return apiErr.Code == "user_access_status_not_provisioned"
	default:
		return false
	}
}

// IsSiteToSiteStatusNotServed reports whether err says the control plane does
// not serve PUT /v1/nodes/{node_id}/site-to-site-status: a 404 with any code
// but site_to_site_status_node_gone, or a 501 carrying the
// site_to_site_status_not_provisioned problem code.
//
// A control plane older than the operation has no route for it, and its router
// answers 404 with whatever its not-found handler writes, so no code can be
// required of it. The operation's own 404 is site_to_site_status_node_gone:
// the node was removed while the request ran, a verdict on the node rather
// than a missing surface.
func IsSiteToSiteStatusNotServed(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.StatusCode {
	case http.StatusNotFound:
		return apiErr.Code != "site_to_site_status_node_gone"
	case http.StatusNotImplemented:
		return apiErr.Code == "site_to_site_status_not_provisioned"
	default:
		return false
	}
}

// IsPolicyStatusNotServed reports whether err says the control plane has no
// route for PUT /v1/nodes/{node_id}/policy-status: a 404 with any code but
// policy_status_node_gone.
//
// A control plane older than the operation has no route for it, and its router
// answers 404 with whatever its not-found handler writes, so no code can be
// required of it. The operation's own 404 is policy_status_node_gone: the node
// was removed while the report was in flight. The contract asks the agent to
// stop reporting until it restarts on any other 404, which is why the 501 of a
// control plane that serves the route without its recording service is a
// separate classifier, IsPolicyStatusNotProvisioned.
func IsPolicyStatusNotServed(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusNotFound && apiErr.Code != "policy_status_node_gone"
}

// IsPolicyStatusNotProvisioned reports whether err is the 501 carrying the
// policy_status_not_provisioned problem code: the control plane serves
// PUT /v1/nodes/{node_id}/policy-status, but its recording service is not
// wired, so a later report may be accepted.
func IsPolicyStatusNotProvisioned(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusNotImplemented && apiErr.Code == "policy_status_not_provisioned"
}

// IsSessionRevokedOrExpired reports whether err is the control plane's verdict
// that the session a session activity callback names has reached a terminal
// state: a 409 carrying session_already_revoked or session_expired. Like the
// not-provisioned refusals this is a durable verdict — neither state goes back
// to live, so re-sending the callback draws the identical status forever — and
// the node answers it by settling rather than by retrying.
//
// What it settles on is a drain signal, not a teardown. The answer itself never
// closes a session: the entry leaves the sessions block on a following pull, and
// the block drain, or a verified session_revoked event naming the session,
// performs the teardown.
//
// A 404 session_not_found is deliberately not classified here. It is not a
// terminal state but the sessions block and the session store disagreeing — a
// lagging read replica, a session record written after the block was rendered, a
// failover window — and the two are separate reads. The entry standing in the
// block is the control plane still asking for the session, so the callback stays
// retryable: settling on the 404 instead would strand a bound listener whose
// endpoint the control plane never learns, for the whole standing life of its
// entry.
//
// A 501 access_session_not_provisioned is not classified here either. It faults
// the callback endpoint rather than the session, and the endpoint may be
// provisioned mid-session, so it stays retryable too.
func IsSessionRevokedOrExpired(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) &&
		apiErr.StatusCode == http.StatusConflict &&
		(apiErr.Code == "session_already_revoked" || apiErr.Code == "session_expired")
}

// IsIngestPermanentlyRefused reports whether err is a refusal of an
// observability ingest batch that no retry can fix: a 400 carrying the
// ingest_batch_malformed problem code, which is a verdict on the batch bytes
// themselves. Re-sending them would draw the identical status forever, so a
// PlatformReporter drops such a batch rather than returning it for re-buffering.
//
// The sibling refusals are deliberately not permanent. A 400
// ingest_sent_at_invalid faults the X-Plexsphere-Sent-At header, which is
// re-stamped from the wall clock on every attempt, so it clears once the node's
// clock converges. A 415 faults the Content-Encoding, a transport property of
// the deployment rather than of the batch, so it clears once the gateway that
// rejects gzip is fixed. Both are returned to the caller for re-buffering. A 413
// is classified by IsIngestTooLarge and answered by splitting the batch, and a
// 501 not-provisioned refusal by IsIngestNotProvisioned.
func IsIngestPermanentlyRefused(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusBadRequest && apiErr.Code == "ingest_batch_malformed"
}

// IsIngestTooLarge reports whether err is the control plane's refusal of an
// observability ingest batch for exceeding its size limit: a 413. The batch
// content is acceptable, only its size is not, so the caller answers by
// splitting the batch and re-sending the halves rather than dropping it.
func IsIngestTooLarge(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusRequestEntityTooLarge
}

// IsSecretAccessRevoked reports whether err is the secret fetch's verdict that
// the Node may not read the secret: a 403 (no read grant, or a revoked one) or
// a 404 (no such Secret, or no value at the version read), with any problem
// code or none. The local-endpoint reporters drop their cached bearer token on
// it. Every other failure, including a 401, ErrCredentialRefused, a 429 and
// any 5xx, says nothing about the grant and is not classified here.
func IsSecretAccessRevoked(err error) bool {
	return errors.Is(err, ErrForbidden) || errors.Is(err, ErrNotFound)
}

// IsHookMetadataRefused reports whether err is a refusal of a capability
// manifest that the short form can answer: a 413 with any code or none, or a
// 400 carrying the malformed_capabilities_request, declared_hook_invalid,
// declared_hooks_too_many, hook_rollout_errors_too_many or
// hook_rollout_error_invalid problem code.
//
// A control plane refuses a manifest whole, so the reporter answers each of
// these by dropping the hook metadata, which keeps a failure of the metadata
// from costing the manifest. The metadata is every declared-hook field past
// name and checksum, a rolled-out hook's source and version among them, and
// the hook_rollout_errors list. A 400 malformed_capabilities_request comes
// from a control plane that predates the fields and refuses them as unknown
// keys. A 400 declared_hook_invalid, declared_hooks_too_many,
// hook_rollout_errors_too_many or hook_rollout_error_invalid means plexd's
// copy of the limits has drifted from the control plane's. A 413 means the
// manifest is over budget. It ignores the code because any layer on the path
// can say so, and a proxy's own 413 carries no problem code.
//
// Every other failure says nothing about the metadata and is not classified
// here. That includes a 400 with another code or none, such as
// binary_checksum_invalid, which the short entry would draw again.
func IsHookMetadataRefused(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.StatusCode {
	case http.StatusRequestEntityTooLarge:
		return true
	case http.StatusBadRequest:
		return apiErr.Code == "malformed_capabilities_request" ||
			apiErr.Code == "declared_hook_invalid" ||
			apiErr.Code == "declared_hooks_too_many" ||
			apiErr.Code == "hook_rollout_errors_too_many" ||
			apiErr.Code == "hook_rollout_error_invalid"
	default:
		return false
	}
}

// IsTokenRateLimited reports whether err is the control plane's refusal of a
// registration by the rate limit of the token's BootstrapToken policy: a 429
// carrying the token_rate_limited problem code.
//
// The answer is a verdict on the token, not on the caller: the token is valid,
// the refusal did not count as a redemption, and the same request succeeds once
// its Retry-After has passed. The per-IP limiter of the same route answers 429
// rate_limited before any token is looked up, so that 429, and one without a
// code, is false here.
func IsTokenRateLimited(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) &&
		apiErr.StatusCode == http.StatusTooManyRequests &&
		apiErr.Code == "token_rate_limited"
}

// maxErrorBody is the maximum number of bytes read from an error response body.
const maxErrorBody = 4096

// maxCorrelationID is the longest correlation id plexd is willing to render.
// The endpoint contract states no bound of its own, so this is plexd's limit on
// what it splices into an error string, not a mirror of a server-side one.
const maxCorrelationID = 256

// maxProblemCode is the longest problem code plexd is willing to render. The
// taxonomy the endpoint contract documents is far shorter than this, so the
// bound only keeps a hostile code from riding maxErrorBody bytes into every
// error string.
const maxProblemCode = 128

// problemBody is the RFC 9457 application/problem+json representation used by
// the control plane. The optional code member carries a machine-readable
// taxonomy that plexd classifies alongside the HTTP status.
type problemBody struct {
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Code   string `json:"code"`
}

// errorFromResponse creates an *APIError from an HTTP response.
// It reads up to 4KB of the response body.
func errorFromResponse(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
	msg := string(body)

	apiErr := &APIError{
		StatusCode: resp.StatusCode,
		Message:    msg,
	}

	if isProblemJSON(resp.Header.Get("Content-Type")) {
		var problem problemBody
		if err := json.Unmarshal(body, &problem); err == nil {
			apiErr.Code = sanitizeCode(problem.Code)
			switch {
			case problem.Detail != "":
				apiErr.Message = problem.Detail
			case problem.Title != "":
				apiErr.Message = problem.Title
			}
		}

		// The id is decoded on its own so that a correlation_id of an
		// unexpected JSON type — a numeric trace id, say — fails only
		// the id, not the code member plexd classifies the failure on.
		var id struct {
			CorrelationID string `json:"correlation_id"`
		}
		if err := json.Unmarshal(body, &id); err == nil {
			apiErr.CorrelationID = sanitizeCorrelationID(id.CorrelationID)
		}
		if apiErr.CorrelationID == "" {
			apiErr.CorrelationID = sanitizeCorrelationID(resp.Header.Get("X-Correlation-Id"))
		}
	}

	// Every branch above derives Message from response bytes — the problem
	// document's detail or title, or the raw body — so the sanitizer runs
	// once here rather than at each of them.
	apiErr.Message = sanitizeMessage(apiErr.Message)

	if resp.StatusCode == http.StatusTooManyRequests {
		if ra := resp.Header.Get("Retry-After"); ra != "" {
			if seconds, err := strconv.Atoi(ra); err == nil {
				apiErr.RetryAfter = time.Duration(seconds) * time.Second
			}
		}
	}

	return apiErr
}

// sanitizeCode accepts a problem document's code member only in the shape plexd
// renders and classifies on. Unlike sanitizeMessage it rejects rather than
// scrubs: Code drives the IsXxx classifiers and the switch in
// internal/actions/executor.go, so removing an unprintable rune could collapse a
// hostile "clock\x00_skew" onto the live "clock_skew" branch. Rejection cannot.
// An unsanitized code would otherwise reach APIError.Error, which cobra prints
// to stderr unescaped — the same exposure sanitizeMessage closes for the message
// and sanitizeCorrelationID for the id.
//
// It needs no ToValidUTF8 step of its own: unlike a raw body or a response
// header, the code reaches this point only through json.Unmarshal, which has
// already replaced every invalid byte with a printable U+FFFD.
func sanitizeCode(s string) string {
	if len(s) > maxProblemCode {
		return ""
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return ""
		}
	}
	return s
}

// sanitizeCorrelationID accepts a response-derived id only in the shape plexd
// is prepared to render: it trims surrounding whitespace, rejects an id longer
// than maxCorrelationID bytes outright, and drops invalid UTF-8 as well as
// every unprintable rune. An oversized id is dropped rather than truncated
// because a truncated id keys nothing in the control-plane log yet still reads
// like a quotable identifier, sending the operator after a false lead. Dropping
// unprintable runes is what stops a broken or hostile intermediary from forging
// a log line or clearing the operator's screen: APIError.Error splices the id
// into a string that cobra prints to stderr unescaped. ToValidUTF8 runs first
// because strings.Map would otherwise turn each invalid byte into U+FFFD, which
// is printable and would survive.
func sanitizeCorrelationID(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > maxCorrelationID {
		return ""
	}
	s = strings.ToValidUTF8(s, "")
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
}

// sanitizeMessage bounds a response-derived message the way
// sanitizeCorrelationID bounds an id: APIError.Error splices the message into
// the same string cobra prints to stderr unescaped, so an unprintable rune in
// the problem document's detail or title — or anywhere in a raw non-problem
// body, which is taken verbatim — would otherwise clear the operator's screen
// or forge a log line. Each unprintable rune becomes a space rather than being
// dropped, so a multi-line body renders as one readable line instead of running
// its words together. The length needs no bound of its own: the body is read
// through maxErrorBody. ToValidUTF8 runs first for the same reason it does
// there: strings.Map would otherwise turn each invalid byte into a printable
// U+FFFD that survives the map.
func sanitizeMessage(s string) string {
	s = strings.ToValidUTF8(s, "")
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, s)
}

// RedactURLError strips the request URL from a *url.Error, keeping only the
// operation and the underlying cause. url.Error.Error() renders the full URL
// including its query string, and a presigned upload URL carries its credential
// there — logging such an error verbatim would publish a live write capability
// against the object it points at. Errors of any other type pass through.
func RedactURLError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return fmt.Errorf("%s: %w", urlErr.Op, urlErr.Err)
	}
	return err
}

// isProblemJSON reports whether the given Content-Type header value denotes an
// RFC 9457 application/problem+json body. Media-type parameters such as
// "; charset=utf-8" are tolerated.
func isProblemJSON(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	return mediaType == "application/problem+json"
}
