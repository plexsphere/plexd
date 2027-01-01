// Package mockapi provides a mock Central API server for end-to-end testing.
// It returns fixture responses for each endpoint and tracks call counters
// that can be queried via the GET /test/assertions endpoint.
package mockapi

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/coder/websocket"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/dnssd"
	"github.com/plexsphere/plexd/internal/proxytest"
)

// AssertionCounters holds call counters for each tracked endpoint.
type AssertionCounters struct {
	RegisterCount           int64 `json:"registration_count"`
	HeartbeatCount          int64 `json:"heartbeat_count"`
	StateCount              int64 `json:"state_count"`
	KeyRotateCount          int64 `json:"key_rotate_count"`
	CapabilitiesCount       int64 `json:"capabilities_count"`
	EndpointCount           int64 `json:"endpoint_count"`
	EndpointCandidatesCount int64 `json:"endpoint_candidates_count"`
	SecretsCount            int64 `json:"secrets_count"`
	SecretsRateLimitedCount int64 `json:"secrets_rate_limited_count"`
	ReportPutCount          int64 `json:"report_put_count"`
	ReportDeleteCount       int64 `json:"report_delete_count"`
	ExecutionCallbackCount  int64 `json:"execution_callback_count"`
	ExecutionUploadCount    int64 `json:"execution_upload_count"`
	MetricsCount            int64 `json:"metrics_count"`
	LogsCount               int64 `json:"logs_count"`
	AuditCount              int64 `json:"audit_count"`
	SessionActivityCount    int64 `json:"session_activity_count"`
	// SessionActivityRejectedCount counts the liveness refusals (404/409) of the
	// session activity endpoint. A structural 400 counts nowhere.
	SessionActivityRejectedCount int64 `json:"session_activity_rejected_count"`
	// RegisterRateLimitedCount counts the registrations an armed token rate
	// limit refused (POST /test/configure-register).
	RegisterRateLimitedCount int64 `json:"registration_rate_limited_count"`
	// SessionActiveCount counts the accepted tcp and desktop session_active
	// rows. They count on no other counter, because the control plane records
	// them only as a last-active touch.
	SessionActiveCount int64 `json:"session_active_count"`
	// SessionConnectionCount counts the connections the session connection
	// route handed to a waiting relay.
	SessionConnectionCount int64 `json:"session_connection_count"`
	// SessionConnectionRejectedCount counts the session connection route's
	// 404, 409 and 426 answers. Its 403 for another node's path counts nowhere.
	SessionConnectionRejectedCount int64 `json:"session_connection_rejected_count"`
	// SessionConnectionTimeoutCount counts the relays that waited out their
	// expires_at without the node's connection.
	SessionConnectionTimeoutCount int64 `json:"session_connection_timeout_count"`
	IntegrityViolationCount       int64 `json:"integrity_violation_count"`
	HandshakeReportCount          int64 `json:"handshake_report_count"`
	PolicyStatusCount             int64 `json:"policy_status_count"`
	IngressStatusCount            int64 `json:"ingress_status_count"`
	UserAccessStatusCount         int64 `json:"user_access_status_count"`
	SiteToSiteStatusCount         int64 `json:"site_to_site_status_count"`
	EdgePSKCount                  int64 `json:"edge_psk_count"`
	UplinkStatusCount             int64 `json:"uplink_status_count"`
	UplinkAccessKeyCount          int64 `json:"uplink_access_key_count"`
	AgentSettingsStatusCount      int64 `json:"agent_settings_status_count"`
	DesktopStatusCount            int64 `json:"desktop_status_count"`
	ProxyPasswordCount            int64 `json:"proxy_password_count"`
	HookFetchCount                int64 `json:"hook_fetch_count"`
	InjectEventCount              int64 `json:"inject_event_count"`
	EventsRequestCount            int64 `json:"events_request_count"`
	LocalMetricsCount             int64 `json:"local_metrics_count"`
	LocalLogsCount                int64 `json:"local_logs_count"`
	LocalAuditCount               int64 `json:"local_audit_count"`
	// DesktopRelayStatusCount counts the accepted desktop relay status
	// reports.
	DesktopRelayStatusCount int64 `json:"desktop_relay_status_count"`
	// DesktopRelaysFetchCount counts every fetch of a relay offer the offer
	// route answered, its refusals and armed answers included, so a suite
	// counts the requests a node made.
	DesktopRelaysFetchCount int64 `json:"desktop_relays_fetch_count"`
	// TimeServerStatusCount counts the accepted time server status reports.
	TimeServerStatusCount int64 `json:"time_server_status_count"`
	// UnauthorizedCount counts requests refused by the bearer-envelope gate. A
	// node that presents the wrong credential drives this above zero, which is
	// exactly the defect the suite failed to catch before the gate existed.
	UnauthorizedCount int64 `json:"unauthorized_count"`
	// SignedPullCount counts the state pulls answered with a
	// Plexsphere-Pull-Signature header, and NoncedPullCount those that came
	// with a valid Plexsphere-Pull-Nonce. The suites' own reads of the state
	// send no nonce, so only the node's pulls move the second.
	SignedPullCount int64 `json:"signed_pull_count"`
	NoncedPullCount int64 `json:"nonced_pull_count"`
	// PlexdDownloadCount counts the assets GET /downloads/plexd/{asset}
	// served; a 404 counts nowhere.
	PlexdDownloadCount int64 `json:"plexd_download_count"`
}

// DefaultKeepAliveInterval is the default interval between SSE keep-alive comments.
const DefaultKeepAliveInterval = 15 * time.Second

// DefaultSessionConnectWait is how long a relay waits for the node's
// connection by default: the control plane's default
// PLEXSPHERE_ACCESS_ATTACH_DIAL_TIMEOUT.
const DefaultSessionConnectWait = 10 * time.Second

// Server is a mock Central API server that returns fixture data.
type Server struct {
	// KeepAliveInterval controls the SSE keep-alive comment interval.
	// Defaults to DefaultKeepAliveInterval (15s). Set before calling Handler().
	KeepAliveInterval time.Duration

	// SessionConnectWait is how long a relay opened through
	// POST /test/session-connect waits for the node's connection once it has
	// published session_connect, and so how far ahead the event's expires_at
	// lies. Defaults to DefaultSessionConnectWait (10s). Set before calling
	// Handler().
	SessionConnectWait time.Duration

	registerCount                  atomic.Int64
	registerRateLimitNext          atomic.Int64
	registerRetryAfterSeconds      atomic.Int64
	registerRateLimitedCount       atomic.Int64
	heartbeatCount                 atomic.Int64
	stateCount                     atomic.Int64
	signedPullCount                atomic.Int64
	noncedPullCount                atomic.Int64
	keyRotateCount                 atomic.Int64
	capabilitiesCount              atomic.Int64
	capabilitiesFailNext           atomic.Int64
	capabilitiesRefuseMetadata     atomic.Bool
	endpointCount                  atomic.Int64
	endpointCandidatesCount        atomic.Int64
	secretsCount                   atomic.Int64
	secretCurrentVersion           atomic.Int64
	secretRateLimitNext            atomic.Int64
	secretRetryAfterSeconds        atomic.Int64
	secretsRateLimitedCount        atomic.Int64
	reportPutCount                 atomic.Int64
	reportDeleteCount              atomic.Int64
	executionCallbackCount         atomic.Int64
	executionUploadCount           atomic.Int64
	metricsCount                   atomic.Int64
	logsCount                      atomic.Int64
	auditCount                     atomic.Int64
	sessionActivityCount           atomic.Int64
	sessionActivityRejectedCount   atomic.Int64
	sessionActiveCount             atomic.Int64
	sessionConnectionCount         atomic.Int64
	sessionConnectionRejectedCount atomic.Int64
	sessionConnectionTimeoutCount  atomic.Int64
	integrityViolationCount        atomic.Int64
	handshakeReportCount           atomic.Int64
	policyStatusCount              atomic.Int64
	ingressStatusCount             atomic.Int64
	userAccessStatusCount          atomic.Int64
	siteToSiteStatusCount          atomic.Int64
	edgePSKCount                   atomic.Int64
	uplinkStatusCount              atomic.Int64
	uplinkAccessKeyCount           atomic.Int64
	agentSettingsStatusCount       atomic.Int64
	desktopStatusCount             atomic.Int64
	desktopRelayStatusCount        atomic.Int64
	desktopRelaysFetchCount        atomic.Int64
	timeServerStatusCount          atomic.Int64
	proxyPasswordCount             atomic.Int64
	hookFetchCount                 atomic.Int64
	plexdDownloadCount             atomic.Int64
	injectEventCount               atomic.Int64
	eventsRequestCount             atomic.Int64
	localMetricsCount              atomic.Int64
	localLogsCount                 atomic.Int64
	localAuditCount                atomic.Int64

	// Signed event stream state (issue #25), all guarded by eventsMu. Every
	// broadcast envelope is assigned a monotonic stream sequence (the first is
	// 1), appended to a bounded ring so a reconnecting client can replay from a
	// Last-Event-ID cursor, and fanned out to the registered live clients. The
	// ring records regardless of connected clients and regardless of descoped
	// mode. eventsMode is "streaming" (default) or "descoped"; flipping to
	// descoped closes every open stream through its done channel.
	eventsMu      sync.Mutex
	eventSeq      uint64
	eventRing     []storedEvent
	eventClients  map[uint64]*sseClient
	eventClientID uint64
	eventsMode    string

	stateFixture   api.NodeStateSnapshot
	stateFixtureMu sync.RWMutex

	// sessionRegistry maps the session_id of every session ever configured
	// through SetState to the kind of the entry last configured under it,
	// guarded by stateFixtureMu. It is never pruned, so an id that has been
	// drained out of the fixture stays distinguishable from one that was never
	// configured at all, and its kind still decides whether its ending row is
	// recorded.
	sessionRegistry map[string]string

	// sessionLifecycle maps a session_id to the phase of the newest lifecycle
	// row (a tcp or desktop session_started or session_ended row, or an ssh row
	// with a phase) the mock accepted for it, the mock's stand-in for the
	// control plane's activity log. A revoked or expired session records its
	// ending row only while this is not session_ended.
	sessionLifecycleMu sync.Mutex
	sessionLifecycle   map[string]string

	// sessionRows holds the newest maxSessionRows rows of the session activity
	// route, of every session and in the order the mock judged them, for
	// GET /test/session-rows/{sid}. sessionRowsMu is held while a row is judged
	// and stored, so a suite that saw a row move a counter finds it here.
	sessionRowsMu sync.Mutex
	sessionRows   []sessionRow

	// desktopRowAnswer is what POST /test/configure-session-activity makes the
	// session activity route answer to the desktop rows of one phase, nil while
	// every row is judged as usual.
	desktopRowAnswer atomic.Pointer[desktopRowAnswer]

	// The relay offer GET /v1/nodes/{id}/sessions/{sid}/desktop-relays
	// serves, both set by POST /test/configure-desktop-relays and guarded by
	// desktopRelaysMu: the bridges it offers, none by default, and the answer
	// armed in place of the offer, nil while none is.
	desktopRelaysMu     sync.Mutex
	desktopRelays       []desktopRelayEntry
	desktopRelaysAnswer *desktopRelaysAnswer

	// pendingSessionConns maps the connection_id of every relay that has
	// published session_connect and still waits for the node to the connection
	// it awaits, guarded by pendingSessionConnsMu. The route that delivers the
	// node's connection and the relay that gives up at expires_at each remove
	// the entry under the lock before they act, so exactly one of them decides
	// the connection's outcome.
	pendingSessionConnsMu sync.Mutex
	pendingSessionConns   map[string]*pendingSessionConn

	heartbeatFixture   api.HeartbeatResponse
	heartbeatFixtureMu sync.RWMutex

	endpointTTL   time.Duration
	endpointTTLMu sync.RWMutex

	// Key-rotation state machine (issue #21), all guarded by keyRotationMu.
	// The control plane arms a pending rotation, the node submits its fresh
	// public key, and the mock answers a receipt (replaying the stored one on
	// an idempotent retry). Completion disarms.
	keyRotationMu       sync.Mutex
	nodePublicKey       string
	rotationArmed       bool
	lastRotationReceipt *api.KeyRotateResponse
	lastRotatedKey      string
	rotationCount       int

	unauthorizedCount atomic.Int64

	lastRequests   map[string][]byte
	lastRequestsMu sync.RWMutex

	// The Domain signing key, guarded by signingMu: POST /test/rotate-signing-key
	// replaces it while envelopes, session tokens, registrations and pulls read
	// it. currentSigningKey reads all three under one lock.
	signingMu           sync.RWMutex
	signingPrivateKey   ed25519.PrivateKey
	signingPublicKeyB64 string
	signingKeyID        string
	// keyChanges are the key change statements every pull carries in
	// signing_key.key_changes, oldest first and at most maxKeyChanges, also
	// guarded by signingMu: each rotation appends the outgoing key's
	// statement for the incoming one.
	keyChanges []api.Envelope

	// How the state pull is answered, guarded by pullSigMu; see
	// handleConfigurePullSignature. replays holds, per path node id, the
	// last pull answered in sign mode, and unchained* the key the
	// unchained-key mode serves and signs with.
	pullSigMu          sync.Mutex
	pullSigMode        string
	replays            map[string]signedPull
	unchainedKey       ed25519.PrivateKey
	unchainedPublicB64 string

	// The node's mesh address and the features its latest accepted heartbeat
	// declared, sorted and without duplicates, both guarded by meshMu.
	// Register and every pull hand out meshIP. POST /test/readdress moves it
	// only while features holds mesh_readdress, as the control plane moves a
	// node only then.
	meshMu   sync.RWMutex
	meshIP   string
	features []string

	nsk                 []byte // 32-byte AES-256-GCM key for secret encryption
	expectedBearerToken string // plaintext bearer token for local endpoint auth

	consumedNonces   map[string]struct{} // key: projectID+"|"+nonce, recorded only on 201
	consumedNoncesMu sync.Mutex

	// Execution callback state machine (issue #22), all guarded by execMu. The
	// node advances an execution through ack/started/terminal callbacks;
	// execStates maps an execution id to its current status (absent means
	// dispatched). A started callback that declares an over-ceiling output mints
	// a one-time presigned upload recorded in execUploads (token-keyed), and
	// execTokenCounter mints distinct upload tokens.
	execMu           sync.Mutex
	execStates       map[string]string
	execUploads      map[string]*execUpload
	execTokenCounter int

	// Published hook versions (issue #156). POST /test/configure-hook-versions
	// replaces hookVersions whole, guarded by hookVersionsMu, and the fetch
	// serves a version only while the state fixture's hooks block also lists
	// it, as the control plane serves only what a rollout assigns the node.
	// hookVersionFailNext is how many of the next fetches that get that far
	// answer 503 signing_unavailable.
	hookVersionsMu      sync.RWMutex
	hookVersions        map[hookVersionKey]publishedHookVersion
	hookVersionFailNext atomic.Int64

	// Named Secrets (issue #190). POST /test/configure-secrets replaces
	// namedSecrets whole when its body carries the secrets member, guarded by
	// namedSecretsMu. A fetch of a name in the set serves that Secret's value
	// at its own version; every other name gets the fixture answer.
	namedSecretsMu sync.RWMutex
	namedSecrets   map[string]namedSecret

	// Uplink access keys (issue #262). POST /test/configure-uplink-keys
	// replaces uplinkKeys whole, guarded by uplinkKeysMu; the fetch serves
	// only the pairs it holds.
	uplinkKeysMu sync.RWMutex
	uplinkKeys   map[uplinkKeyRef]uplinkKey

	// Proxy passwords (issue #266). POST /test/configure-proxy-passwords
	// replaces proxyPasswords whole, keyed by the lowercase password id and
	// guarded by proxyPasswordsMu; the fetch serves only the ids it holds.
	proxyPasswordsMu sync.RWMutex
	proxyPasswords   map[string]proxyPassword

	// tlsCA is the PEM of the CA that signed the TLS listeners' leaf (issue
	// #231), served by GET /test/tls-ca so a suite can trust the mock through
	// tls_ca_file instead of skipping verification. Guarded by tlsCAMu: main
	// sets it once, while a test may set it with the handler already serving.
	tlsCAMu sync.RWMutex
	tlsCA   []byte

	// plainProxy and tlsProxy are the CONNECT proxies GET /test/proxy reports
	// on (issue #260), nil for one that does not run. Guarded by proxiesMu, as
	// tlsCA is by tlsCAMu.
	proxiesMu  sync.RWMutex
	plainProxy *proxytest.Proxy
	tlsProxy   *proxytest.Proxy

	// Uplink stand-ins: TLS CONNECT proxies a suite starts and stops with
	// PUT and DELETE /test/uplink-standins/{name}, so a node can reach the
	// control plane through an uplink Node and lose it. Each name keeps its
	// key for the mock's life. SetUplinkStandins sets the context they
	// serve under and where their tunnels lead. Guarded by standinsMu.
	standinsMu       sync.Mutex
	standinsCtx      context.Context
	standinsUpstream string
	standinsTarget   string
	standins         map[string]*uplinkStandin

	// dnsStub is the DNS stub that PUT and DELETE /test/dnssd/{domain}
	// publish DNS-SD domains on and GET /test/dnssd reads the counts of
	// (issue #264), nil while the mock runs none. Guarded by dnsStubMu, as
	// tlsCA is by tlsCAMu.
	dnsStubMu sync.RWMutex
	dnsStub   *DNSStub

	// ntpStub is the NTP stub that POST /test/configure-ntp sets the answer
	// of and GET /test/ntp reads the query count of, nil while the mock runs
	// none. Guarded by ntpStubMu, as dnsStub is by dnsStubMu.
	ntpStubMu sync.RWMutex
	ntpStub   *NTPStub

	mux *http.ServeMux
}

// New creates a new mock API server with all routes registered.
func New() *Server {
	// Generate a real ed25519 key pair for event signing.
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic("mockapi: generate signing key: " + err.Error())
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	s := &Server{
		KeepAliveInterval:   DefaultKeepAliveInterval,
		SessionConnectWait:  DefaultSessionConnectWait,
		lastRequests:        make(map[string][]byte),
		mux:                 http.NewServeMux(),
		signingPrivateKey:   priv,
		signingPublicKeyB64: pubB64,
		signingKeyID:        mockSigningKeyID,
		pullSigMode:         pullSigSign,
		replays:             make(map[string]signedPull),
		meshIP:              mockMeshIP,
		// A deterministic 32-byte key that is deliberately not valid UTF-8, so
		// the suite cannot pass by accident if nsk ever regresses to being
		// emitted as a raw string instead of base64.
		nsk:                 mockNSK,
		expectedBearerToken: "e2e-local-bearer-token",
		consumedNonces:      make(map[string]struct{}),
		execStates:          make(map[string]string),
		sessionRegistry:     make(map[string]string),
		sessionLifecycle:    make(map[string]string),
		pendingSessionConns: make(map[string]*pendingSessionConn),
		execUploads:         make(map[string]*execUpload),
		eventClients:        make(map[uint64]*sseClient),
		eventsMode:          eventsModeStreaming,
		endpointTTL:         5 * time.Minute,
		heartbeatFixture: api.HeartbeatResponse{
			Reconcile:  true,
			RotateKeys: false,
		},
		stateFixture: newStateFixture(),
	}
	s.secretCurrentVersion.Store(1)
	s.secretRetryAfterSeconds.Store(1)
	s.registerRetryAfterSeconds.Store(1)
	s.registerRoutes()
	return s
}

// Handler returns the http.Handler for use with httptest or a real listener.
// Every authenticated route is served behind the bearer-envelope gate, so the
// suite exercises the credential contract rather than assuming it.
func (s *Server) Handler() http.Handler {
	return s.requireBearerEnvelope(s.mux)
}

// Assertions returns a snapshot of the current call counters.
func (s *Server) Assertions() AssertionCounters {
	return AssertionCounters{
		RegisterCount:                  s.registerCount.Load(),
		HeartbeatCount:                 s.heartbeatCount.Load(),
		StateCount:                     s.stateCount.Load(),
		KeyRotateCount:                 s.keyRotateCount.Load(),
		CapabilitiesCount:              s.capabilitiesCount.Load(),
		EndpointCount:                  s.endpointCount.Load(),
		EndpointCandidatesCount:        s.endpointCandidatesCount.Load(),
		SecretsCount:                   s.secretsCount.Load(),
		SecretsRateLimitedCount:        s.secretsRateLimitedCount.Load(),
		RegisterRateLimitedCount:       s.registerRateLimitedCount.Load(),
		ReportPutCount:                 s.reportPutCount.Load(),
		ReportDeleteCount:              s.reportDeleteCount.Load(),
		ExecutionCallbackCount:         s.executionCallbackCount.Load(),
		ExecutionUploadCount:           s.executionUploadCount.Load(),
		MetricsCount:                   s.metricsCount.Load(),
		LogsCount:                      s.logsCount.Load(),
		AuditCount:                     s.auditCount.Load(),
		SessionActivityCount:           s.sessionActivityCount.Load(),
		SessionActivityRejectedCount:   s.sessionActivityRejectedCount.Load(),
		SessionActiveCount:             s.sessionActiveCount.Load(),
		SessionConnectionCount:         s.sessionConnectionCount.Load(),
		SessionConnectionRejectedCount: s.sessionConnectionRejectedCount.Load(),
		SessionConnectionTimeoutCount:  s.sessionConnectionTimeoutCount.Load(),
		IntegrityViolationCount:        s.integrityViolationCount.Load(),
		HandshakeReportCount:           s.handshakeReportCount.Load(),
		PolicyStatusCount:              s.policyStatusCount.Load(),
		IngressStatusCount:             s.ingressStatusCount.Load(),
		UserAccessStatusCount:          s.userAccessStatusCount.Load(),
		SiteToSiteStatusCount:          s.siteToSiteStatusCount.Load(),
		EdgePSKCount:                   s.edgePSKCount.Load(),
		UplinkStatusCount:              s.uplinkStatusCount.Load(),
		UplinkAccessKeyCount:           s.uplinkAccessKeyCount.Load(),
		AgentSettingsStatusCount:       s.agentSettingsStatusCount.Load(),
		DesktopStatusCount:             s.desktopStatusCount.Load(),
		DesktopRelayStatusCount:        s.desktopRelayStatusCount.Load(),
		DesktopRelaysFetchCount:        s.desktopRelaysFetchCount.Load(),
		TimeServerStatusCount:          s.timeServerStatusCount.Load(),
		ProxyPasswordCount:             s.proxyPasswordCount.Load(),
		HookFetchCount:                 s.hookFetchCount.Load(),
		InjectEventCount:               s.injectEventCount.Load(),
		EventsRequestCount:             s.eventsRequestCount.Load(),
		LocalMetricsCount:              s.localMetricsCount.Load(),
		LocalLogsCount:                 s.localLogsCount.Load(),
		LocalAuditCount:                s.localAuditCount.Load(),
		UnauthorizedCount:              s.unauthorizedCount.Load(),
		SignedPullCount:                s.signedPullCount.Load(),
		NoncedPullCount:                s.noncedPullCount.Load(),
		PlexdDownloadCount:             s.plexdDownloadCount.Load(),
	}
}

// newStateFixture builds the desired-state NodeStateSnapshot envelope served by
// GET /v1/nodes/{id}/state. The two peers mirror fixtureRegisterPeers (node_id
// ascending, self excluded) and carry no psk/allowed_ips. Peer ...a0b1 has one
// endpoint candidate (192.0.2.10:51820) and its relay fallback but no direct
// endpoint, and peer ...a0b2 only a direct endpoint, so the agent's dial order
// meets both shapes. Peer ...a0b1's order is 192.0.2.10:51820, then its
// fallback 203.0.113.1:51820: no node holds its key, so no handshake ever
// completes, and on a device that came up the agent's endpoint selection
// switches it from the first entry to the second once the first times out. The
// Docker e2e run asserts that switch. Peer ...a0b1 also routes 10.50.0.0/16, so
// every suite's node programs one peer route through its mesh interface. The
// merged policy fingerprint is derived with policyFingerprint; the bridge subtree
// carries four child configs and serves desktop_relay as null, so no relay over
// TLS is asked for; and both state and reports mirror one another
// (the contract splits them for forward compatibility). The dns block names the
// node at the mesh IP register assigns it and each peer at the mesh IP of its
// peers entry, so every name a suite resolves points at an address of the
// agent's mesh. The failure_detection block carries 15 s, what the control
// plane serves for a Domain that never set it, so the e2e suites run the
// timing production runs. The fixture has no shared subnet, so GetState serves
// shared_subnets as [].
func newStateFixture() api.NodeStateSnapshot {
	rules := []api.PolicyRule{
		{Protocol: "any", SourceCIDR: "10.99.0.0/24", DestinationCIDR: "10.99.0.0/24"},
		{Protocol: "tcp", SourceCIDR: "10.99.0.0/24", DestinationCIDR: "0.0.0.0/0", Ports: &api.PortRange{From: 443, To: 443}, Log: true},
		{Protocol: "tcp", SourceCIDR: "fd00:99::/64", DestinationCIDR: "fd00:99::/64", Ports: &api.PortRange{From: 443, To: 443}},
	}
	block := func() *api.NodeStateBlock {
		return &api.NodeStateBlock{
			Metadata: []api.StateEntry{
				{Key: "environment", Value: "e2e-test"},
				{Key: "region", Value: "mock-region-1"},
			},
			Data: []api.StateEntry{
				{Key: "app/config", Value: `{"log_level":"info","max_conns":100}`},
				{Key: "certs/ca", Value: "-----BEGIN CERTIFICATE-----\nmock-ca-cert\n-----END CERTIFICATE-----"},
			},
			Reports: []api.StateEntry{},
		}
	}
	return api.NodeStateSnapshot{
		Peers: []api.SnapshotPeer{
			{
				NodeID:             "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
				MeshIP:             "10.99.0.2",
				PublicKey:          "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
				FallbackEndpoint:   "203.0.113.1:51820",
				EndpointCandidates: []string{"192.0.2.10:51820"},
				RoutedSubnets:      []string{"10.50.0.0/16"},
			},
			{
				NodeID:    "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2",
				MeshIP:    "10.99.0.3",
				PublicKey: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
				Endpoint:  "198.51.100.20:51820",
			},
		},
		// The mock accepts heartbeats but never evaluates them into a projection,
		// so never_reported is the honest verdict — and the one a real control
		// plane serves for a freshly enrolled node.
		Reachability: json.RawMessage(`{"state":"never_reported","changed_at":"2026-01-01T00:00:00Z"}`),
		// The block merges one compiled row, so revisions names one pair, whose
		// revision_id is the block's, as the contract has it for the first pair.
		Policy: &api.PolicySnapshot{
			RevisionID:  "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1",
			Fingerprint: policyFingerprint(rules),
			Rules:       rules,
			Revisions: []api.PolicyRevisionRef{
				{PolicyID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1", RevisionID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1"},
			},
		},
		Bridge: &api.BridgeSnapshot{
			// The relay block's one assignment is peer ...a0b1, whose
			// fallback_endpoint 203.0.113.1:51820 names the relay.
			Relay: &api.RelayConfig{
				Enabled:    true,
				ListenPort: 51820,
				Assignments: []api.RelayAssignment{
					{
						PeerNodeID:           "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
						FallbackEndpoint:     "203.0.113.1",
						FallbackEndpointPort: 51820,
					},
				},
			},
			// The block in the shape the control plane delivers: one
			// wireguard provider with one device and two device rules, and
			// one tailscale provider, whose empty list of rules allows its
			// users nothing. The pool differs from the contract's example,
			// which takes 10.99.0.0/24, the fixture's mesh.
			UserAccess: &api.UserAccessConfig{
				Enabled: true,
				Providers: []api.UserAccessProvider{
					{
						ID:          "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1",
						Slug:        "field-team",
						Kind:        api.UserAccessKindWireGuard,
						ListenPort:  51821,
						AddressPool: "10.98.0.0/24",
						MaxDevices:  64,
						Devices: []api.UserAccessDevice{
							{
								ID:        "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1",
								Slug:      "alice-laptop",
								PublicKey: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
								Address:   "10.98.0.2",
							},
						},
						Rules: []api.UserAccessRule{
							{
								DeviceID:        "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1",
								Protocol:        "tcp",
								DestinationCIDR: "10.99.0.2/32",
								Ports:           &api.PortRange{From: 443, To: 443},
								Log:             true,
							},
							{Protocol: "icmp", DestinationCIDR: "10.99.0.0/24"},
						},
					},
					{
						ID:             "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2",
						Slug:           "tailnet",
						Kind:           api.UserAccessKindTailscale,
						AuthSecretName: "ts-join",
						Rules:          []api.UserAccessRule{},
					},
				},
			},
			// The one ingress rule targets peer ...a0b1 on its mesh IP. The
			// block carries enabled, as every block the control plane sends
			// does, and the rule carries protocol and targets, as every rule
			// does: its one target and the deprecated members name the same
			// target.
			Ingress: &api.IngressConfig{
				Enabled: true,
				Rules: []api.IngressRule{
					{
						ID:         "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1",
						Slug:       "web",
						Protocol:   api.IngressProtocolTCP,
						ListenPort: 443,
						Mode:       api.IngressModePassthrough,
						SNIHost:    "web.e2e.internal",
						Targets: []api.IngressTarget{
							{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", Address: "10.99.0.2", Port: 8443},
						},
						TargetNodeID:  "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
						TargetAddress: "10.99.0.2",
						TargetPort:    8443,
					},
				},
			},
			// The block in the shape the control plane delivers, the two
			// tunnels of the contract's example: a wireguard tunnel to a
			// branch office with a preshared key and an ipsec tunnel to a
			// data center. No suite serves them: the Docker and Kubernetes
			// suites run no bridge, and the systemd suite sets site_to_site
			// to null before its node becomes one.
			SiteToSite: &api.SiteToSiteConfig{
				Enabled: true,
				Tunnels: []api.SiteToSiteTunnel{
					{
						ID:              "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1",
						Slug:            "branch-berlin",
						Kind:            api.SiteToSiteKindWireGuard,
						RemoteHost:      "vpn.branch.example.com",
						RemotePort:      51820,
						AllowedSubnets:  []string{"10.20.0.0/16"},
						ListenPort:      51830,
						RemotePublicKey: "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
						AuthSecretName:  "branch-berlin-psk",
					},
					{
						ID:             "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2",
						Slug:           "dc-east",
						Kind:           api.SiteToSiteKindIPsec,
						RemoteHost:     "203.0.113.10",
						RemotePort:     500,
						AllowedSubnets: []string{"10.30.0.0/16", "10.31.0.0/16"},
						AuthSecretName: "dc-east-ike",
					},
				},
			},
		},
		State:   block(),
		Reports: block(),
		// The search domain is the node's Project zone, and e2e.internal is
		// its Domain's default domain above it, so the agent registers
		// app.e2e.internal as its search domain and routes ~e2e.internal,
		// which covers it. The one reverse zone covers the Domain's
		// 10.99.0.0/24 and nothing wider. Hosts are ordered by fqdn, and
		// records by fqdn, then type, as the control plane serves them. The
		// records hold one of each type: two A records and an AAAA at one
		// name, an SRV and an MX whose targets are that name and a name
		// outside the mesh, a TXT of two strings, a CNAME to a peer and one
		// to a name outside the mesh. Their addresses come from the
		// documentation ranges, so nothing answers them. The forwarding
		// member holds two empty lists, as the control plane serves it for
		// a Domain and a Project without a forwarding setting, so the agent
		// forwards nothing until a suite configures a forward zone or a
		// catch-all. A block configured without the member is served
		// without it, which tells the agent to keep the forwarding it holds.
		DNS: &api.NodeStateDNS{
			SearchDomain: "app.e2e.internal",
			Zones:        []string{"app.e2e.internal", "e2e.internal"},
			Hosts: []api.NodeStateDNSHost{
				{NodeID: mockNodeID, FQDN: "node-1.app.e2e.internal", MeshIP: mockMeshIP},
				{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", FQDN: "peer-1.app.e2e.internal", MeshIP: "10.99.0.2"},
				{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", FQDN: "peer-2.app.e2e.internal", MeshIP: "10.99.0.3"},
			},
			Records: []api.NodeStateDNSRecord{
				{FQDN: "_db._tcp.app.e2e.internal", Type: "SRV", Priority: new(0), Weight: new(5), Port: new(5432), Target: "db.e2e.internal"},
				{FQDN: "alias.app.e2e.internal", Type: "CNAME", Target: "peer-2.app.e2e.internal"},
				{FQDN: "db.e2e.internal", Type: "A", Address: "192.0.2.10"},
				{FQDN: "db.e2e.internal", Type: "A", Address: "192.0.2.11"},
				{FQDN: "db.e2e.internal", Type: "AAAA", Address: "2001:db8::10"},
				{FQDN: "e2e.internal", Type: "MX", Priority: new(10), Target: "mail.example.com"},
				{FQDN: "e2e.internal", Type: "TXT", Text: []string{"v=e2e", "owner=plexd"}},
				{FQDN: "ext.e2e.internal", Type: "CNAME", Target: "ext.example.com"},
			},
			ReverseZones: []string{"0.99.10.in-addr.arpa"},
			Forwarding: &api.NodeStateDNSForwarding{
				ForwardZones: []api.NodeStateDNSForwardZone{},
				CatchAll:     []string{},
			},
		},
		FailureDetection: json.RawMessage(`{"detect_after_seconds":15}`),
	}
}

// policyFingerprint returns the 44-char base64 SHA-256 over the compact-JSON
// encoding of the rules slice. This canonicalization is MOCK-INTERNAL: plexd
// treats the fingerprint as an opaque comparison key and never re-derives it
// from the rules.
func policyFingerprint(rules []api.PolicyRule) string {
	data, err := json.Marshal(rules)
	if err != nil {
		panic("mockapi: marshal policy rules: " + err.Error())
	}
	sum := sha256.Sum256(data)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// Register contract fixtures and validators (issue #18).
const (
	mockProjectID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0"
	mockNodeID    = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3"
	// mockMeshIP is the mesh address the mock's node starts with. Register
	// hands it out and every pull carries it until POST /test/readdress moves
	// the node.
	mockMeshIP = "10.99.0.1"
	// mockDomainMeshCIDR is the mesh prefix of the mock's Domain. Register
	// hands it out, and POST /test/readdress moves the node only inside it.
	mockDomainMeshCIDR = "10.99.0.0/24"
	// maxHeartbeatFeatures is how many names a heartbeat's features list may
	// hold, as the contract bounds it.
	maxHeartbeatFeatures = 16
	// maxForwardingIfaceLen bounds the in and out interface of a heartbeat's
	// forwarding_blocked entry: a Linux interface name holds at most 15 bytes
	// (IFNAMSIZ less its NUL).
	maxForwardingIfaceLen = 15
	// maxForwardingNameLen bounds the table and chain of a heartbeat's
	// forwarding_blocked entry, as the contract bounds them.
	maxForwardingNameLen = 255
	// mockSigningKeyID is the id of the key the mock starts with: it stamps it on
	// every signed envelope and returns it from register and on every pull until
	// POST /test/rotate-signing-key replaces the key. The agent's verifier selects
	// the signing key by it.
	mockSigningKeyID = "did:web:plexsphere.com#key-e2e"
	// mockDomainID is the Domain the mock's node belongs to, the one of the
	// agent contract's worked example. Every envelope the mock signs carries
	// mockSigningScope, its wire scope.
	mockDomainID     = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1"
	mockSigningScope = "domain:" + mockDomainID
	// mockUnchainedKeyID is the key the unchained-key mode of
	// POST /test/configure-pull-signature serves: no statement leads to it.
	mockUnchainedKeyID = "did:web:plexsphere.com#key-e2e-unchained"
	// maxKeyChanges is the most statements a pull carries, as the control
	// plane's.
	maxKeyChanges = 16
	// mockAPIVersion is the value stamped in the X-Plexsphere-API-Version header
	// on the events stream, matching the /v1 route prefix the mock serves.
	mockAPIVersion = "v1"

	// eventsModeStreaming serves the event stream normally; eventsModeDescoped
	// makes the events endpoint answer the spec's 501 descope.
	eventsModeStreaming = "streaming"
	eventsModeDescoped  = "descoped"

	// eventRingCap bounds the replay ring: beyond it the oldest entry is dropped.
	eventRingCap = 64
)

var (
	// mockNSK is the fixture NodeSecretKey: 32 bytes of high-bit data that is
	// not valid UTF-8, matching the entropy a real control plane returns.
	mockNSK = []byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x80, 0x91, 0xa2, 0xb3, 0xc4, 0xd5, 0xe6, 0xf7,
		0xf8, 0xe9, 0xda, 0xcb, 0xbc, 0xad, 0x9e, 0x8f,
	}
	// pubKeyRe matches a standard-padded base64 X25519 public key (44 chars).
	pubKeyRe = regexp.MustCompile("^[A-Za-z0-9+/]{43}=$")
	// tokenRe matches a bootstrap token and captures its kind (node|bridge).
	tokenRe = regexp.MustCompile("^psb_[a-z]+_[a-z2-7]+_(node|bridge)_[a-z2-7]{20,}$")
	// uuidRe matches a canonical 8-4-4-4-12 hex UUID (any version).
	uuidRe = regexp.MustCompile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
	// sshFingerprintRe matches the capability manifest's optional host-key
	// fingerprint: the literal SHA256: prefix and a base64 body, padded or not.
	sshFingerprintRe = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]+={0,2}$`)
	// imageDigestRe matches a plexd_hooks entry's image_digest: the canonical
	// sha256:<64 lowercase hex> form and nothing looser. The mock keeps its own
	// copy rather than share the agent's, so it checks the contract, not the
	// agent's reading of it.
	imageDigestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// featureNameRe matches one name of a heartbeat's features list, the
	// grammar the contract gives it.
	featureNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	// platformTokenRe matches a heartbeat platform's os and arch. The
	// leading digit admits the GOARCH 386.
	platformTokenRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,31}$`)
	// pathKindRe matches a heartbeat control_plane_path's kind. It is a
	// grammar, not the list of known kinds, so a kind a later agent adds
	// is accepted.
	pathKindRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	// forwardingPaths, forwardingBackends and forwardingReasons are the values
	// the path, backend and reason of a heartbeat's forwarding_blocked entry
	// may take, in the order the refusal's detail lists them.
	forwardingPaths = []string{
		api.ForwardingPathAreaTransit, api.ForwardingPathBridgeAccess,
		api.ForwardingPathUserAccess, api.ForwardingPathSiteToSite,
	}
	forwardingBackends = []string{api.ForwardingBackendNftables, api.ForwardingBackendIptablesLegacy}
	forwardingReasons  = []string{
		api.ForwardingBlockedPolicyDisabled, api.ForwardingBlockedOpeningDisabled,
		api.ForwardingBlockedLegacyBackend, api.ForwardingBlockedOpenFailed,
	}
	// mockMeshPrefix is mockDomainMeshCIDR parsed.
	mockMeshPrefix = netip.MustParsePrefix(mockDomainMeshCIDR)
)

// releaseFixtures holds the plexd release binary and its Sigstore bundle served
// by GET /releases/{tag}/{asset}. They are byte-identical copies of the upgrade
// package's verification fixtures, so the e2e upgrade path fetches and verifies
// the same artifacts the unit tests do.
//
//go:embed testdata/fixture.bin testdata/fixture.sigstore.json
var releaseFixtures embed.FS

// fixtureRegisterPeers is the initial peer snapshot returned by the register
// handler. It is deliberately narrow (see api.RegisterPeer).
var fixtureRegisterPeers = []api.RegisterPeer{
	{
		NodeID:           "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
		MeshIP:           "10.99.0.2",
		PublicKey:        "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
		FallbackEndpoint: "203.0.113.1:51820",
	},
	{
		NodeID:    "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2",
		MeshIP:    "10.99.0.3",
		PublicKey: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
	},
}

// storedEvent is a broadcast envelope paired with its stream sequence, as held
// in the replay ring and delivered to live clients.
type storedEvent struct {
	seq uint64
	env api.Envelope
}

// sseClient is a registered live event stream. ch carries sequenced envelopes to
// the handler's write loop; done is closed when a descope flip tears the stream
// down.
type sseClient struct {
	ch   chan storedEvent
	done chan struct{}
}

func (s *Server) registerRoutes() {
	// Existing endpoints.
	s.mux.HandleFunc("GET /v1/health", s.handleHealth)
	s.mux.HandleFunc("POST /v1/register", s.handleRegister)
	s.mux.HandleFunc("POST /v1/nodes/{id}/heartbeat", s.handleHeartbeat)
	s.mux.HandleFunc("GET /v1/nodes/{id}/state", s.handleState)
	s.mux.HandleFunc("GET /v1/nodes/{id}/events", s.handleEvents)
	s.mux.HandleFunc("GET /test/assertions", s.handleAssertions)

	// New endpoints.
	s.mux.HandleFunc("POST /v1/keys/rotate", s.handleKeyRotate)
	s.mux.HandleFunc("PUT /v1/nodes/{id}/capabilities", s.handleCapabilities)
	s.mux.HandleFunc("PUT /v1/nodes/{id}/endpoint", s.handleEndpoint)
	s.mux.HandleFunc("PUT /v1/nodes/{id}/endpoint-candidates", s.handleEndpointCandidates)
	s.mux.HandleFunc("GET /v1/nodes/{id}/secrets/{key}", s.handleSecrets)
	s.mux.HandleFunc("PUT /v1/nodes/{id}/state/reports/{key}", s.handlePutStateReport)
	s.mux.HandleFunc("DELETE /v1/nodes/{id}/state/reports/{key}", s.handleDeleteStateReport)
	s.mux.HandleFunc("POST /v1/nodes/{id}/executions/{eid}", s.handleExecutionCallback)
	s.mux.HandleFunc("PUT /exec-output/{eid}", s.handleExecOutputUpload)
	s.mux.HandleFunc("POST /v1/nodes/{id}/metrics", s.handleMetrics)
	s.mux.HandleFunc("POST /v1/nodes/{id}/logs", s.handleLogs)
	s.mux.HandleFunc("POST /v1/nodes/{id}/audit", s.handleAudit)
	s.mux.HandleFunc("POST /v1/nodes/{id}/sessions/{sid}", s.handleSessionActivity)
	s.mux.HandleFunc("GET /v1/nodes/{id}/sessions/{sid}/connections/{cid}", s.handleSessionConnection)
	s.mux.HandleFunc("POST /v1/nodes/{id}/integrity-violations", s.handleIntegrityViolations)
	s.mux.HandleFunc("POST /v1/nodes/{id}/handshakes", s.handleHandshakes)
	s.mux.HandleFunc("PUT /v1/nodes/{id}/policy-status", s.handlePolicyStatus)
	s.mux.HandleFunc("PUT /v1/nodes/{id}/ingress-status", s.handleIngressStatus)
	s.mux.HandleFunc("PUT /v1/nodes/{id}/user-access-status", s.handleUserAccessStatus)
	s.mux.HandleFunc("PUT /v1/nodes/{id}/site-to-site-status", s.handleSiteToSiteStatus)
	s.mux.HandleFunc("GET /v1/nodes/{id}/peers/{peer_node_id}/psk", s.handleEdgePSK)
	s.mux.HandleFunc("PUT /v1/nodes/{id}/uplink-status", s.handleUplinkStatus)
	s.mux.HandleFunc("GET /v1/nodes/{id}/uplinks/{uplink_node_id}/access-keys/{key_id}", s.handleUplinkAccessKey)
	s.mux.HandleFunc("PUT /v1/nodes/{id}/agent-settings-status", s.handleAgentSettingsStatus)
	s.mux.HandleFunc("GET /v1/nodes/{id}/proxy-passwords/{password_id}", s.handleProxyPassword)
	s.mux.HandleFunc("PUT /v1/nodes/{id}/desktop-status", s.handleDesktopStatus)
	s.mux.HandleFunc("PUT /v1/nodes/{id}/desktop-relay-status", s.handleDesktopRelayStatus)
	s.mux.HandleFunc("GET /v1/nodes/{id}/sessions/{sid}/desktop-relays", s.handleDesktopRelays)
	s.mux.HandleFunc("PUT /v1/nodes/{id}/time-server-status", s.handleTimeServerStatus)
	s.mux.HandleFunc("GET /v1/nodes/{id}/hooks/{name}/versions/{version}", s.handleHookVersion)

	// Release channel fixture (outside /v1: this plays the GitHub release host,
	// not the control plane).
	s.mux.HandleFunc("GET /releases/{tag}/{asset}", s.handleReleases)

	// The control plane's plexd download mirror (outside /v1 and without a
	// bearer, as the control plane serves it).
	s.mux.HandleFunc("GET /downloads/plexd/{asset}", s.handlePlexdDownload)

	// Test control endpoints.
	s.mux.HandleFunc("PUT /test/state", s.handleSetState)
	s.mux.HandleFunc("POST /test/configure-state", s.handleSetState)
	s.mux.HandleFunc("POST /test/configure-heartbeat", s.handleConfigureHeartbeat)
	s.mux.HandleFunc("POST /test/configure-endpoint", s.handleConfigureEndpoint)
	s.mux.HandleFunc("POST /test/configure-capabilities", s.handleConfigureCapabilities)
	s.mux.HandleFunc("POST /test/configure-secrets", s.handleConfigureSecrets)
	s.mux.HandleFunc("POST /test/configure-register", s.handleConfigureRegister)
	s.mux.HandleFunc("POST /test/configure-hook-versions", s.handleConfigureHookVersions)
	s.mux.HandleFunc("POST /test/configure-uplink-keys", s.handleConfigureUplinkKeys)
	s.mux.HandleFunc("POST /test/configure-proxy-passwords", s.handleConfigureProxyPasswords)
	s.mux.HandleFunc("POST /test/configure-events", s.handleConfigureEvents)
	s.mux.HandleFunc("POST /test/inject-event", s.handleInjectEvent)
	s.mux.HandleFunc("GET /test/last-request/{endpoint}", s.handleLastRequest)
	s.mux.HandleFunc("GET /test/bearer", s.handleBearer)
	s.mux.HandleFunc("GET /test/tls-ca", s.handleTLSCA)
	s.mux.HandleFunc("GET /test/proxy", s.handleProxyStats)
	s.mux.HandleFunc("PUT /test/uplink-standins/{name}", s.handlePutUplinkStandin)
	s.mux.HandleFunc("DELETE /test/uplink-standins/{name}", s.handleDeleteUplinkStandin)
	s.mux.HandleFunc("PUT /test/dnssd/{domain}", s.handlePutDNSSD)
	s.mux.HandleFunc("DELETE /test/dnssd/{domain}", s.handleDeleteDNSSD)
	s.mux.HandleFunc("GET /test/dnssd", s.handleDNSSDQueries)
	s.mux.HandleFunc("GET /test/mdns-browse", handleMDNSBrowse)
	s.mux.HandleFunc("POST /test/configure-ntp", s.handleConfigureNTP)
	s.mux.HandleFunc("GET /test/ntp", s.handleNTPQueries)
	s.mux.HandleFunc("POST /test/session-token", s.handleSessionToken)
	s.mux.HandleFunc("POST /test/session-connect", s.handleSessionConnect)
	s.mux.HandleFunc("GET /test/session-rows/{sid}", s.handleSessionRows)
	s.mux.HandleFunc("POST /test/configure-session-activity", s.handleConfigureSessionActivity)
	s.mux.HandleFunc("POST /test/configure-desktop-relays", s.handleConfigureDesktopRelays)
	s.mux.HandleFunc("POST /test/desktop-relay-credential", s.handleDesktopRelayCredential)
	s.mux.HandleFunc("POST /test/rotate-signing-key", s.handleRotateSigningKey)
	s.mux.HandleFunc("POST /test/configure-pull-signature", s.handleConfigurePullSignature)
	s.mux.HandleFunc("POST /test/readdress", s.handleReaddress)

	// Method-not-allowed fallbacks.
	s.mux.HandleFunc("/v1/health", methodNotAllowed)
	s.mux.HandleFunc("/v1/register", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/heartbeat", methodNotAllowed)
	s.mux.HandleFunc("/v1/keys/rotate", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/capabilities", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/endpoint", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/endpoint-candidates", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/secrets/{key}", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/state/reports/{key}", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/executions/{eid}", methodNotAllowed)
	s.mux.HandleFunc("/exec-output/{eid}", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/metrics", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/logs", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/audit", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/sessions/{sid}", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/sessions/{sid}/connections/{cid}", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/integrity-violations", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/handshakes", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/policy-status", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/ingress-status", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/user-access-status", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/site-to-site-status", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/peers/{peer_node_id}/psk", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/uplink-status", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/uplinks/{uplink_node_id}/access-keys/{key_id}", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/agent-settings-status", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/proxy-passwords/{password_id}", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/desktop-status", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/desktop-relay-status", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/sessions/{sid}/desktop-relays", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/time-server-status", methodNotAllowed)
	s.mux.HandleFunc("/v1/nodes/{id}/hooks/{name}/versions/{version}", methodNotAllowed)
	s.mux.HandleFunc("/releases/{tag}/{asset}", methodNotAllowed)
	s.mux.HandleFunc("/downloads/plexd/{asset}", methodNotAllowed)
	s.mux.HandleFunc("/test/state", methodNotAllowed)
	s.mux.HandleFunc("/test/configure-state", methodNotAllowed)
	s.mux.HandleFunc("/test/configure-heartbeat", methodNotAllowed)
	s.mux.HandleFunc("/test/configure-endpoint", methodNotAllowed)
	s.mux.HandleFunc("/test/configure-capabilities", methodNotAllowed)
	s.mux.HandleFunc("/test/configure-secrets", methodNotAllowed)
	s.mux.HandleFunc("/test/configure-register", methodNotAllowed)
	s.mux.HandleFunc("/test/configure-hook-versions", methodNotAllowed)
	s.mux.HandleFunc("/test/configure-uplink-keys", methodNotAllowed)
	s.mux.HandleFunc("/test/configure-proxy-passwords", methodNotAllowed)
	s.mux.HandleFunc("/test/configure-events", methodNotAllowed)
	s.mux.HandleFunc("/test/inject-event", methodNotAllowed)
	s.mux.HandleFunc("/test/session-token", methodNotAllowed)
	s.mux.HandleFunc("/test/session-connect", methodNotAllowed)
	s.mux.HandleFunc("/test/session-rows/{sid}", methodNotAllowed)
	s.mux.HandleFunc("/test/configure-session-activity", methodNotAllowed)
	s.mux.HandleFunc("/test/configure-desktop-relays", methodNotAllowed)
	s.mux.HandleFunc("/test/desktop-relay-credential", methodNotAllowed)
	s.mux.HandleFunc("/test/uplink-standins/{name}", methodNotAllowed)
	s.mux.HandleFunc("/test/dnssd/{domain}", methodNotAllowed)
	s.mux.HandleFunc("/test/dnssd", methodNotAllowed)
	s.mux.HandleFunc("/test/mdns-browse", methodNotAllowed)
	s.mux.HandleFunc("/test/configure-ntp", methodNotAllowed)
	s.mux.HandleFunc("/test/ntp", methodNotAllowed)
	s.mux.HandleFunc("/test/rotate-signing-key", methodNotAllowed)
	s.mux.HandleFunc("/test/configure-pull-signature", methodNotAllowed)
	s.mux.HandleFunc("/test/readdress", methodNotAllowed)
}

// maxCapturedBody bounds how many bytes captureBody keeps per request. The
// mock is published on all interfaces by test/e2e/docker-compose.yml, so the
// decompressed stream must be bounded too: gzip expands arbitrarily.
const maxCapturedBody = 1 << 20

// captureBody reads the request body up to maxCapturedBody, stores the raw
// bytes in lastRequests under the given endpoint name, and returns the bytes
// for further processing. Handles gzip-compressed request bodies transparently.
func (s *Server) captureBody(endpoint string, r *http.Request) ([]byte, error) {
	return s.captureBodyLimit(endpoint, r, maxCapturedBody)
}

// captureBodyLimit is captureBody with a limit of the caller's: it keeps at
// most limit bytes of the body, counted after a gzip body is decompressed. A
// route whose cap lies above maxCapturedBody passes its cap, so a body at the
// cap is captured whole.
func (s *Server) captureBodyLimit(endpoint string, r *http.Request, limit int64) ([]byte, error) {
	var reader io.Reader = io.LimitReader(r.Body, limit)
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gr, err := gzip.NewReader(r.Body)
		if err != nil {
			return nil, err
		}
		defer gr.Close()
		reader = io.LimitReader(gr, limit)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	s.lastRequestsMu.Lock()
	s.lastRequests[endpoint] = data
	s.lastRequestsMu.Unlock()
	return data, nil
}

// decodeBody captures the request body for the given endpoint and JSON-decodes
// it into v. Returns false and writes a 400 response if either step fails.
func (s *Server) decodeBody(w http.ResponseWriter, r *http.Request, endpoint string, v any) bool {
	data, err := s.captureBody(endpoint, r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return false
	}
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return false
	}
	return true
}

// LastRequestBody returns the last captured request body for the given endpoint.
func (s *Server) LastRequestBody(endpoint string) ([]byte, bool) {
	s.lastRequestsMu.RLock()
	defer s.lastRequestsMu.RUnlock()
	data, ok := s.lastRequests[endpoint]
	return data, ok
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

// healthStatus mirrors the control-plane GET /v1/health response shape: an
// overall status plus a list of named component checks.
type healthStatus struct {
	Status string        `json:"status"`
	Checks []healthCheck `json:"checks"`
}

// healthCheck is one component entry in a healthStatus.
type healthCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// handleHealth handles GET /v1/health. It is unauthenticated (a readiness probe
// has no credentials) and answers the control-plane HealthStatus shape so the
// harness has a stable, contract-faithful liveness endpoint.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, healthStatus{
		Status: "ok",
		Checks: []healthCheck{{Name: "mock", Status: "ok", Detail: ""}},
	})
}

// handleRegister handles POST /v1/register. It enforces the full
// registration contract from issue #18: success is 201, and every denial is an
// RFC 9457 application/problem+json body mirroring the platform taxonomy. The
// bootstrap token is consumed (its nonce recorded) only on the 201 branch.
// While POST /test/configure-register has armed a token rate limit, a
// registration whose token passed the token-state checks is refused with 429
// token_rate_limited instead, as the control plane refuses one over the rate
// limit of the token's BootstrapToken policy.
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	s.registerCount.Add(1)

	// 1. Body decode (400, no code).
	r.Body = http.MaxBytesReader(w, r.Body, maxCapturedBody)
	data, err := s.captureBody("register", r)
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "", "invalid request body")
		return
	}
	var req api.RegisterRequest
	if err := json.Unmarshal(data, &req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "", "invalid request body")
		return
	}

	// 2. Invariants (422, no code).
	switch {
	case req.BootstrapToken == "":
		writeProblem(w, r, http.StatusUnprocessableEntity, "", "bootstrap_token is required")
		return
	case req.Nonce == "":
		writeProblem(w, r, http.StatusUnprocessableEntity, "", "nonce is required")
		return
	case req.ResourceHandle == "":
		writeProblem(w, r, http.StatusUnprocessableEntity, "", "resource_handle is required")
		return
	case req.ProjectID == "" || req.ProjectID == "00000000-0000-0000-0000-000000000000" || !uuidRe.MatchString(req.ProjectID):
		writeProblem(w, r, http.StatusUnprocessableEntity, "", "project_id must be a non-zero UUID")
		return
	}
	for _, f := range []string{req.ProjectID, req.ResourceHandle, req.BootstrapToken, req.Nonce, req.RequestedResourceID} {
		if len(f) > 4096 {
			writeProblem(w, r, http.StatusUnprocessableEntity, "", "field exceeds maximum length of 4096")
			return
		}
	}

	// 3. Public key (400, public_key_invalid) — shape, then reject the zero key.
	if !pubKeyRe.MatchString(req.PublicKey) {
		writeProblem(w, r, http.StatusBadRequest, "public_key_invalid", "public_key must be 44-char standard base64")
		return
	}
	if raw, err := base64.StdEncoding.DecodeString(req.PublicKey); err == nil && isAllZero(raw) {
		writeProblem(w, r, http.StatusBadRequest, "public_key_invalid", "public_key must not be the zero key")
		return
	}

	// 4. Token (403).
	m := tokenRe.FindStringSubmatch(req.BootstrapToken)
	if m == nil {
		writeProblem(w, r, http.StatusForbidden, "", "bootstrap_token is malformed")
		return
	}
	if m[1] == "bridge" {
		writeProblem(w, r, http.StatusForbidden, "kind_mismatch", "bootstrap_token kind does not match node registration")
		return
	}
	// The random segment is the trailing field after the kind. tokenRe has
	// already anchored the format to exactly four underscores, so index 4 is
	// safe. Token layout: psb_<env>_<project>_<kind>_<random>.
	random := strings.Split(req.BootstrapToken, "_")[4]
	switch {
	case strings.Contains(random, "consumed"):
		writeProblem(w, r, http.StatusForbidden, "token_consumed", "bootstrap_token already consumed")
		return
	case strings.Contains(random, "expired"):
		writeProblem(w, r, http.StatusForbidden, "token_expired", "bootstrap_token expired")
		return
	case strings.Contains(random, "revoked"):
		writeProblem(w, r, http.StatusForbidden, "token_revoked", "bootstrap_token revoked")
		return
	}

	// 5. Armed token rate limit (429). Exactly the next registerRateLimitNext
	// registrations past the token-state checks are refused, as the control
	// plane refuses a redemption over the rate limit of the token's
	// BootstrapToken policy. The CompareAndSwap decrement keeps the "exactly
	// N" guarantee under concurrent registrations, Retry-After is set before
	// writeProblem writes the status, and no nonce is recorded: the refusal
	// is not a redemption, so the same request succeeds afterwards.
	for {
		n := s.registerRateLimitNext.Load()
		if n <= 0 {
			break
		}
		if s.registerRateLimitNext.CompareAndSwap(n, n-1) {
			s.registerRateLimitedCount.Add(1)
			w.Header().Set("Retry-After", strconv.FormatInt(s.registerRetryAfterSeconds.Load(), 10))
			writeProblem(w, r, http.StatusTooManyRequests, "token_rate_limited", "bootstrap_token rate limited by its bootstrap token policy")
			return
		}
	}

	// 6. Project match (403).
	if req.ProjectID != mockProjectID {
		writeProblem(w, r, http.StatusForbidden, "project_mismatch", "project_id does not match the bootstrap token")
		return
	}

	// 7. Nonce replay (403).
	nonceKey := req.ProjectID + "|" + req.Nonce
	s.consumedNoncesMu.Lock()
	_, replayed := s.consumedNonces[nonceKey]
	s.consumedNoncesMu.Unlock()
	if replayed {
		writeProblem(w, r, http.StatusForbidden, "nonce_collision", "nonce has already been used")
		return
	}

	// 8. Resource resolution (404).
	if req.ResourceHandle == "unknown-resource" {
		writeProblem(w, r, http.StatusNotFound, "resource_not_found", "resource handle could not be resolved")
		return
	}

	// 9. Magic handles for allocator/server failures.
	switch req.ResourceHandle {
	case "exhausted-pool":
		writeProblem(w, r, http.StatusServiceUnavailable, "pool_exhausted", "address pool exhausted")
		return
	case "exhausted-subrange":
		writeProblem(w, r, http.StatusServiceUnavailable, "subrange_exhausted", "address subrange exhausted")
		return
	case "contended-allocator":
		writeProblem(w, r, http.StatusServiceUnavailable, "allocator_contention", "allocator contention, retry")
		return
	case "boom-internal":
		writeProblem(w, r, http.StatusInternalServerError, "", "internal server error")
		return
	}

	// 10. Success (201). Claim the nonce only here — the token is never consumed
	// on any error branch. Check-and-set under one lock: the read in step 7 is
	// a fast path, so two concurrent registrations sharing a nonce would
	// otherwise both observe it free and both be granted an identity.
	s.consumedNoncesMu.Lock()
	_, replayed = s.consumedNonces[nonceKey]
	if !replayed {
		s.consumedNonces[nonceKey] = struct{}{}
	}
	s.consumedNoncesMu.Unlock()
	if replayed {
		writeProblem(w, r, http.StatusForbidden, "nonce_collision", "nonce has already been used")
		return
	}

	// Record the node's public key so the keys/rotate handler can recognize an
	// unchanged-key submission (issue #21).
	s.keyRotationMu.Lock()
	s.nodePublicKey = req.PublicKey
	s.keyRotationMu.Unlock()

	signingKeyID, _, signingPublicKey := s.currentSigningKey()
	resp := api.RegisterResponse{
		NodeID:           mockNodeID,
		MeshIP:           s.currentMeshIP(),
		SigningPublicKey: signingPublicKey,
		SigningKeyID:     signingKeyID,
		// NSK is standard-padded base64 per the register contract; plexd
		// decodes it back into the 32-byte AES-256-GCM key.
		NSK:            base64.StdEncoding.EncodeToString(s.nsk),
		PeerSnapshot:   fixtureRegisterPeers,
		DomainMeshCIDR: mockDomainMeshCIDR,
		// The mock signs every pull, so the node requires the signature
		// from its first pull on.
		PullSigned: true,
	}
	writeJSON(w, http.StatusCreated, resp)
}

// handleHeartbeat handles POST /v1/nodes/{id}/heartbeat. It enforces
// the v1 heartbeat contract: strict decoding, a required nat_summary object,
// a features list of at most maxHeartbeatFeatures names in the grammar of
// featureNameRe, refused as 400 invalid_features, a forwarding_blocked list
// that forwardingBlockedRule accepts, refused as 400
// malformed_heartbeat_request, a platform that platformRule accepts,
// refused as 400 invalid_platform, a control_plane_path that
// controlPlanePathRule accepts, refused as 400 invalid_control_plane_path,
// clock-skew tolerance, and checksum/version shape. The counter increments
// only when every check passes, so invalid requests do not count and change
// nothing. An accepted heartbeat replaces the declared features, sorted and
// without duplicates, so one without the list declares none.
func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	data, err := s.captureBody("heartbeat", r)
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_heartbeat_request", "invalid request body")
		return
	}

	var req api.HeartbeatRequest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_heartbeat_request", "heartbeat body is malformed")
		return
	}

	// nat_summary is a required object: reject absent, null, or non-object. This
	// is what proves the agent sends {} rather than null when NAT discovery has
	// not produced a result yet.
	var rawFields map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawFields); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_heartbeat_request", "heartbeat body is malformed")
		return
	}
	if natRaw, ok := rawFields["nat_summary"]; !ok || !isJSONObject(natRaw) {
		writeProblem(w, r, http.StatusBadRequest, "malformed_heartbeat_request", "nat_summary must be a JSON object")
		return
	}

	// The control plane parses features right after the body and before the
	// clock-skew gate, so a body wrong in both answers invalid_features. The
	// detail states the rule, never the refused name.
	if len(req.Features) > maxHeartbeatFeatures {
		writeProblem(w, r, http.StatusBadRequest, "invalid_features", fmt.Sprintf("features holds more than %d names", maxHeartbeatFeatures))
		return
	}
	for _, name := range req.Features {
		if !featureNameRe.MatchString(name) {
			writeProblem(w, r, http.StatusBadRequest, "invalid_features", "every name in features must match "+featureNameRe.String())
			return
		}
	}

	// forwarding_blocked is checked after features and before the clock-skew
	// gate. Unlike features, which answers invalid_features, the member has
	// no code of its own, so a list that breaks a rule answers
	// malformed_heartbeat_request (#274). The detail states the rule, never
	// the refused value.
	if rule := forwardingBlockedRule(req.ForwardingBlocked); rule != "" {
		writeProblem(w, r, http.StatusBadRequest, "malformed_heartbeat_request", rule)
		return
	}

	// platform and then control_plane_path are checked last of the payload
	// members, in the control plane's order, before the clock-skew gate
	// (#261). Each detail states the rule, never the refused value.
	if rule := platformRule(req.Platform); rule != "" {
		writeProblem(w, r, http.StatusBadRequest, "invalid_platform", rule)
		return
	}
	if rule := controlPlanePathRule(req.ControlPlanePath); rule != "" {
		writeProblem(w, r, http.StatusBadRequest, "invalid_control_plane_path", rule)
		return
	}

	// Clock skew: client_now must be within 60s of server time either way.
	if skew := time.Since(req.ClientNow); skew > 60*time.Second || skew < -60*time.Second {
		writeProblem(w, r, http.StatusBadRequest, "clock_skew", "client_now is outside the accepted tolerance")
		return
	}

	if !validBinaryChecksum(req.BinaryChecksum) {
		writeProblem(w, r, http.StatusBadRequest, "binary_checksum_empty", "binary_checksum must be 64-char hex or base64 of 32 bytes")
		return
	}
	if strings.TrimSpace(req.BinaryVersion) == "" {
		writeProblem(w, r, http.StatusBadRequest, "binary_version_empty", "binary_version is required")
		return
	}

	// The declaration is stored before the count rises, so a suite that waits
	// for a fresh heartbeat sees what that heartbeat declared.
	declared := slices.Compact(slices.Sorted(slices.Values(req.Features)))
	s.meshMu.Lock()
	s.features = declared
	s.meshMu.Unlock()

	s.heartbeatCount.Add(1)

	s.heartbeatFixtureMu.RLock()
	resp := s.heartbeatFixture
	s.heartbeatFixtureMu.RUnlock()
	resp.AcceptedAt = time.Now().UTC()

	// Re-arm the rotation each time we serve rotate_keys=true, mirroring a
	// control plane that keeps signaling while the rotation is pending.
	if resp.RotateKeys {
		s.keyRotationMu.Lock()
		s.rotationArmed = true
		s.keyRotationMu.Unlock()
	}

	writeJSON(w, http.StatusOK, resp)
}

// forwardingBlockedRule returns the rule that the first refused entry of a
// heartbeat's forwarding_blocked list breaks, phrased as the refusal's
// detail, or "" when the list keeps every rule. A list holds at most
// api.MaxForwardingBlocked entries. In each entry, path, backend and reason
// take one of their constants; id is set for a user_access or site_to_site
// path and absent for the other two; in and out name an interface of 1 to 15
// bytes; table and chain hold 1 to 255 bytes. The rules are checked in that
// order, so an entry that breaks several answers the first.
func forwardingBlockedRule(entries []api.ForwardingBlocked) string {
	if len(entries) > api.MaxForwardingBlocked {
		return fmt.Sprintf("forwarding_blocked holds more than %d entries", api.MaxForwardingBlocked)
	}
	for _, e := range entries {
		switch {
		case !slices.Contains(forwardingPaths, e.Path):
			return "every path in forwarding_blocked must be one of " + strings.Join(forwardingPaths, ", ")
		case !slices.Contains(forwardingBackends, e.Backend):
			return "every backend in forwarding_blocked must be one of " + strings.Join(forwardingBackends, ", ")
		case !slices.Contains(forwardingReasons, e.Reason):
			return "every reason in forwarding_blocked must be one of " + strings.Join(forwardingReasons, ", ")
		case (e.ID != "") != (e.Path == api.ForwardingPathUserAccess || e.Path == api.ForwardingPathSiteToSite):
			return "every id in forwarding_blocked must be set for user_access and site_to_site and absent for area_transit and bridge_access"
		case !lenWithin(e.In, maxForwardingIfaceLen) || !lenWithin(e.Out, maxForwardingIfaceLen):
			return fmt.Sprintf("every in and out in forwarding_blocked must hold 1 to %d bytes", maxForwardingIfaceLen)
		case !lenWithin(e.Table, maxForwardingNameLen) || !lenWithin(e.Chain, maxForwardingNameLen):
			return fmt.Sprintf("every table and chain in forwarding_blocked must hold 1 to %d bytes", maxForwardingNameLen)
		}
	}
	return ""
}

// lenWithin reports whether s holds 1 to limit bytes.
func lenWithin(s string, limit int) bool {
	return s != "" && len(s) <= limit
}

// platformRule returns the rule a heartbeat's platform breaks first,
// phrased as the refusal's detail, or "" for a nil platform and one that
// keeps every rule: os, then arch, match platformTokenRe; a kernel, then a
// distribution, that is not empty holds 1 to api.MaxPlatformKernelBytes or
// api.MaxPlatformDistributionBytes bytes, and is UTF-8 without a rune
// below U+0020 or U+007F. An empty kernel or distribution is one the agent
// left off.
func platformRule(p *api.NodePlatform) string {
	if p == nil {
		return ""
	}
	for _, token := range []struct{ member, value string }{{"os", p.OS}, {"arch", p.Arch}} {
		if !platformTokenRe.MatchString(token.value) {
			return "platform " + token.member + " must match " + platformTokenRe.String()
		}
	}
	for _, text := range []struct {
		member, value string
		limit         int
	}{
		{"kernel", p.Kernel, api.MaxPlatformKernelBytes},
		{"distribution", p.Distribution, api.MaxPlatformDistributionBytes},
	} {
		if text.value == "" {
			continue
		}
		if len(text.value) > text.limit {
			return fmt.Sprintf("platform %s must hold 1 to %d bytes", text.member, text.limit)
		}
		if !isPlatformText(text.value) {
			return "platform " + text.member + " must be UTF-8 without control characters"
		}
	}
	return ""
}

// isPlatformText reports whether s is valid UTF-8 without a rune below
// U+0020 and without U+007F. The mock keeps its own copy of the rule
// rather than share the agent's, so it checks the contract.
func isPlatformText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// controlPlanePathRule returns the rule a heartbeat's control_plane_path
// breaks first, phrased as the refusal's detail, or "" for a nil path and
// one that keeps every rule: kind matches pathKindRe; uplink_node_id is
// absent for every kind but uplink, and for uplink present, a UUID of 36
// characters, and not mockNodeID in any letter case.
func controlPlanePathRule(p *api.ControlPlanePath) string {
	switch {
	case p == nil:
		return ""
	case !pathKindRe.MatchString(p.Kind):
		return "control_plane_path kind must match " + pathKindRe.String()
	case p.Kind != api.ControlPlanePathUplink && p.UplinkNodeID != "":
		return "control_plane_path uplink_node_id must be absent for every kind but uplink"
	case p.Kind != api.ControlPlanePathUplink:
		return ""
	case p.UplinkNodeID == "":
		return "control_plane_path uplink_node_id is required for uplink"
	case !uuidRe.MatchString(p.UplinkNodeID):
		return "control_plane_path uplink_node_id must be a UUID of 36 characters"
	case strings.EqualFold(p.UplinkNodeID, mockNodeID):
		return "control_plane_path uplink_node_id must not be the Node's own id"
	}
	return ""
}

// handleState handles GET /v1/nodes/{id}/state. The executions block
// is served through projectExecutions, so every pull reports the live callback
// status of each entry still awaiting delivery. The sessions block is served
// through projectSessions, so every pull redelivers the sessions that are still
// live. The signing_key block always carries the mock's current signing key,
// whatever the configured snapshot holds, so a pull after
// POST /test/rotate-signing-key hands the node the new key. In the same way
// mesh_ip and the node's dns.hosts entry always carry the node's current mesh
// address, so a pull after POST /test/readdress moves the node.
//
// The pull is signed as the "Signed pull" section of the agent contract says.
// A Plexsphere-Pull-Nonce given twice, or off pullNonceRe, answers 400
// invalid_pull_nonce before anything is composed; an empty one counts as
// absent. The body is encoded as writeJSON encodes, hashed, and answered with
// a Plexsphere-Pull-Signature over the path's node id, the nonce when one
// came, and the body's SHA-256, under the key the body's signing_key names.
// POST /test/configure-pull-signature changes that answer.
func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	s.stateCount.Add(1)
	nonces := r.Header.Values(api.PullNonceHeader)
	if len(nonces) > 1 || len(nonces) == 1 && nonces[0] != "" && !pullNonceRe.MatchString(nonces[0]) {
		writeProblem(w, r, http.StatusBadRequest, "invalid_pull_nonce", "Plexsphere-Pull-Nonce must be given once and match "+pullNonceRe.String())
		return
	}
	nonce := ""
	if len(nonces) == 1 && nonces[0] != "" {
		nonce = nonces[0]
		s.noncedPullCount.Add(1)
	}

	mode, signingKey, signer := s.pullSigner()
	state := s.GetState()
	state.Executions = s.projectExecutions(state.Executions)
	state.SigningKey = &signingKey
	meshIP := s.currentMeshIP()
	state.MeshIP = meshIP
	state.DNS = servedDNS(state.DNS, meshIP)
	served := s.projectSessions(*state.Sessions)
	state.Sessions = &served

	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(state); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "encode state: " + err.Error()})
		return
	}
	nodeID := r.PathValue("id")
	pull := signedPull{body: body.Bytes()}
	switch mode {
	case pullSigOmit:
		writeSignedPull(w, pull)
		return
	case pullSigReplay:
		if last, ok := s.lastSignedPull(nodeID); ok {
			s.signedPullCount.Add(1)
			writeSignedPull(w, last)
			return
		}
	}
	header, err := signPull(signer, signingKey.KeyID, nodeID, nonce, pull.body)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	pull.header = header
	switch mode {
	case pullSigSign:
		s.pullSigMu.Lock()
		s.replays[nodeID] = pull
		s.pullSigMu.Unlock()
	case pullSigWrongBody:
		// One space before the trailing newline: the same JSON, other bytes.
		pull.body = append(bytes.TrimSuffix(slices.Clone(pull.body), []byte("\n")), " \n"...)
	}
	s.signedPullCount.Add(1)
	writeSignedPull(w, pull)
}

// pullNonceRe is the pattern of a Plexsphere-Pull-Nonce: the unpadded
// base64url of 16 to 64 bytes.
var pullNonceRe = regexp.MustCompile(`^[A-Za-z0-9_-]{22,86}$`)

// The answer modes of the state pull; see handleConfigurePullSignature.
const (
	pullSigSign         = "sign"
	pullSigOmit         = "omit"
	pullSigWrongBody    = "wrong-body"
	pullSigReplay       = "replay"
	pullSigUnchainedKey = "unchained-key"
)

// signedPull is a state pull's answer: the body bytes and the
// Plexsphere-Pull-Signature value, empty for none.
type signedPull struct {
	body   []byte
	header string
}

// writeSignedPull writes pull as a 200 application/json answer.
func writeSignedPull(w http.ResponseWriter, pull signedPull) {
	w.Header().Set("Content-Type", "application/json")
	if pull.header != "" {
		w.Header().Set(api.PullSignatureHeader, pull.header)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pull.body)
}

// pullSigner returns the answer mode, the signing_key block the pull serves,
// its key_changes never nil, and the key that signs the pull: the current
// key with its statements, or in the unchained-key mode the unchained key
// without any.
func (s *Server) pullSigner() (string, api.NodeStateSigningKey, ed25519.PrivateKey) {
	s.pullSigMu.Lock()
	mode, unchained, unchainedPub := s.pullSigMode, s.unchainedKey, s.unchainedPublicB64
	s.pullSigMu.Unlock()
	if mode == pullSigUnchainedKey {
		return mode, api.NodeStateSigningKey{KeyID: mockUnchainedKeyID, PublicKey: unchainedPub, KeyChanges: []api.Envelope{}}, unchained
	}
	s.signingMu.RLock()
	defer s.signingMu.RUnlock()
	key := api.NodeStateSigningKey{KeyID: s.signingKeyID, PublicKey: s.signingPublicKeyB64, KeyChanges: append([]api.Envelope{}, s.keyChanges...)}
	return mode, key, s.signingPrivateKey
}

// lastSignedPull returns the last pull of nodeID answered in sign mode.
func (s *Server) lastSignedPull(nodeID string) (signedPull, bool) {
	s.pullSigMu.Lock()
	defer s.pullSigMu.Unlock()
	pull, ok := s.replays[nodeID]
	return pull, ok
}

// signPull returns the Plexsphere-Pull-Signature of a pull of nodeID with
// body, under keyID: the standard base64 of the compact JSON of a node_state
// envelope signed with priv. The nonce is in the payload only when one came.
func signPull(priv ed25519.PrivateKey, keyID, nodeID, nonce string, body []byte) (string, error) {
	sum := sha256.Sum256(body)
	payload, err := json.Marshal(api.NodeStatePullPayload{NodeID: nodeID, Nonce: nonce, BodySHA256: base64.StdEncoding.EncodeToString(sum[:])})
	if err != nil {
		return "", fmt.Errorf("mockapi: sign pull: %w", err)
	}
	env, err := signedWith(priv, api.Envelope{ID: newUUIDv7(), Type: api.EventTypeNodeState, Scope: mockSigningScope, KeyID: keyID, IssuedAt: time.Now().UTC(), Payload: payload})
	if err != nil {
		return "", fmt.Errorf("mockapi: sign pull: %w", err)
	}
	data, err := json.Marshal(env)
	if err != nil {
		return "", fmt.Errorf("mockapi: sign pull: %w", err)
	}
	return base64.StdEncoding.EncodeToString(data), nil
}

// signedWith returns env signed with priv as signEnvelope signs: Ed25519
// over api.SignedMessage.
func signedWith(priv ed25519.PrivateKey, env api.Envelope) (api.Envelope, error) {
	msg, err := api.SignedMessage(env)
	if err != nil {
		return api.Envelope{}, err
	}
	env.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
	return env, nil
}

// handleConfigurePullSignature handles POST /test/configure-pull-signature.
// Its strict body {"mode"} sets how every later state pull is answered:
//
//   - sign, the default, signs the pull;
//   - omit sends no Plexsphere-Pull-Signature;
//   - wrong-body signs the body and sends it with one space inserted before
//     its trailing newline;
//   - replay sends the body and the header of the last pull of the same path
//     node id answered in sign mode, whatever nonce came, and signs afresh
//     when there is none;
//   - unchained-key serves as signing_key the key mockUnchainedKeyID, which
//     the mock generates whenever the mode is set, with key_changes [], and
//     signs with it.
//
// Events and session tokens keep the real key in every mode. It answers 204,
// and 400 for an unknown mode or member.
func (s *Server) handleConfigurePullSignature(w http.ResponseWriter, r *http.Request) {
	data, err := s.captureBody("configure_pull_signature", r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	var body struct {
		Mode string `json:"mode"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if !slices.Contains([]string{pullSigSign, pullSigOmit, pullSigWrongBody, pullSigReplay, pullSigUnchainedKey}, body.Mode) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown mode " + strconv.Quote(body.Mode)})
		return
	}
	var pub ed25519.PublicKey
	var priv ed25519.PrivateKey
	if body.Mode == pullSigUnchainedKey {
		if pub, priv, err = ed25519.GenerateKey(nil); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "generate key: " + err.Error()})
			return
		}
	}
	s.pullSigMu.Lock()
	s.pullSigMode = body.Mode
	if priv != nil {
		s.unchainedKey, s.unchainedPublicB64 = priv, base64.StdEncoding.EncodeToString(pub)
	}
	s.pullSigMu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// servedDNS returns the dns block as served: a copy of the configured one
// whose host entry for mockNodeID names meshIP. The configured block is never
// rewritten in place, because GetState hands out a shallow copy of the
// fixture. A nil block stays nil, so a fixture without one still serves null.
func servedDNS(configured *api.NodeStateDNS, meshIP string) *api.NodeStateDNS {
	if configured == nil {
		return nil
	}
	served := *configured
	served.Hosts = slices.Clone(configured.Hosts)
	for i := range served.Hosts {
		if served.Hosts[i].NodeID == mockNodeID {
			served.Hosts[i].MeshIP = meshIP
		}
	}
	return &served
}

// projectExecutions returns the executions block as served: a freshly allocated
// slice — the fixture is handed out as a shallow copy, so the configured entries
// are never rewritten in place — carrying the live callback status of every entry
// still due for delivery. An entry keeps reappearing on every pull until the node
// drives it to a terminal status through the callback, at which point it drains
// out of the block; an entry whose expires_at is not in the future is no longer
// served, and an entry carrying no expires_at at all is therefore never served.
// The result is never nil, so the block serializes as [] rather than null.
//
// Each served entry is a copy of the configured one with only its status
// replaced, so cancel_requested_at is served exactly as configured, and an entry
// configured without it is served without the key. A waiting entry configured
// with it never reaches the node: SetState records it as cancelled, so it drains
// here like any other terminal entry.
func (s *Server) projectExecutions(configured []api.NodeStateExecution) []api.NodeStateExecution {
	s.execMu.Lock()
	defer s.execMu.Unlock()

	now := time.Now()
	served := make([]api.NodeStateExecution, 0, len(configured))
	for _, exec := range configured {
		if !exec.ExpiresAt.After(now) {
			continue
		}
		if live, tracked := s.execStates[exec.ExecutionID]; tracked {
			if terminalExecStatus(live) {
				continue
			}
			exec.Status = live
		}
		served = append(served, exec)
	}
	return served
}

// projectSessions returns the sessions block as served: a freshly allocated
// slice — the fixture is handed out as a shallow copy, so the configured entries
// are never rewritten in place — carrying every entry whose expires_at is still
// in the future. The block is desired state, so a live entry is redelivered on
// every pull; hard expiry drains it out, and an entry carrying no expires_at at
// all is therefore never served. Revocation is a re-posted fixture without the
// entry. Unlike executions there is no status projection — sessions have no
// callback state machine — so no lock is taken: the fixture copy is already read
// under the fixture lock in GetState and this only filters its argument. The
// result is never nil, so the block serializes as [] rather than null.
func (s *Server) projectSessions(configured []api.NodeStateSession) []api.NodeStateSession {
	now := time.Now()
	served := make([]api.NodeStateSession, 0, len(configured))
	for _, session := range configured {
		if !session.ExpiresAt.After(now) {
			continue
		}
		served = append(served, session)
	}
	return served
}

// handleEvents handles GET /v1/nodes/{id}/events, the pull-only signed
// event stream. It tails from now unless a Last-Event-ID cursor asks to replay
// the buffered envelopes with a higher sequence, keeps the stream live until the
// client disconnects, and honours the descope contract: when descoped it answers
// the spec's 501 without opening a stream. Every request is counted, including
// descoped and 400 answers.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	s.eventsRequestCount.Add(1)

	// A descoped control plane answers the spec's 501 without opening a stream,
	// ahead of any cursor parsing.
	if s.descoped() {
		writeProblem(w, r, http.StatusNotImplemented, "signed_event_bus_not_provisioned", "signed event bus not provisioned")
		return
	}

	// Parse the Last-Event-ID cursor. An empty or absent header tails from now; a
	// parseable non-negative integer replays the buffered envelopes above it;
	// anything else is a 400 with no stream.
	var cursor uint64
	hasCursor := false
	if raw := r.Header.Get("Last-Event-ID"); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			writeProblem(w, r, http.StatusBadRequest, "invalid_cursor", "Last-Event-ID must be a non-negative integer")
			return
		}
		cursor = uint64(n)
		hasCursor = true
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		return
	}

	// Snapshot the replay set and register this client under one lock acquisition
	// so no broadcast can slip between replay and live delivery. Re-check the mode
	// here so a descope that races the request never leaves a stream open.
	s.eventsMu.Lock()
	if s.eventsMode == eventsModeDescoped {
		s.eventsMu.Unlock()
		writeProblem(w, r, http.StatusNotImplemented, "signed_event_bus_not_provisioned", "signed event bus not provisioned")
		return
	}
	var replay []storedEvent
	if hasCursor {
		for _, ev := range s.eventRing {
			if ev.seq > cursor {
				replay = append(replay, ev)
			}
		}
	}
	s.eventClientID++
	clientID := s.eventClientID
	client := &sseClient{ch: make(chan storedEvent, eventRingCap), done: make(chan struct{})}
	s.eventClients[clientID] = client
	s.eventsMu.Unlock()

	defer func() {
		s.eventsMu.Lock()
		delete(s.eventClients, clientID)
		s.eventsMu.Unlock()
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Plexsphere-API-Version", mockAPIVersion)
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	for _, ev := range replay {
		writeSSEEvent(w, ev)
	}
	flusher.Flush()

	// Keep-alive comments at KeepAliveInterval; live envelopes on the client
	// channel; the stream ends on client disconnect or a descope flip.
	ticker := time.NewTicker(s.KeepAliveInterval)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-client.done:
			return
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": keep-alive\n"); err != nil {
				return
			}
			flusher.Flush()
		case ev := <-client.ch:
			writeSSEEvent(w, ev)
			flusher.Flush()
		}
	}
}

// writeSSEEvent writes one storedEvent as an SSE frame: an id line carrying the
// stream sequence, the event type, the marshaled envelope across data lines, and
// a terminating blank line. A marshal failure is logged and the frame skipped.
func writeSSEEvent(w io.Writer, ev storedEvent) {
	data, err := json.Marshal(ev.env)
	if err != nil {
		slog.Error("writeSSEEvent: marshal failed", "error", err)
		return
	}
	fmt.Fprintf(w, "id: %d\n", ev.seq)
	fmt.Fprintf(w, "event: %s\n", ev.env.Type)
	// Split data across SSE data lines if it contains newlines (it won't for
	// compact JSON, but be safe).
	for _, line := range strings.Split(string(data), "\n") {
		fmt.Fprintf(w, "data: %s\n", line)
	}
	fmt.Fprint(w, "\n")
}

// handleAssertions handles GET /test/assertions.
func (s *Server) handleAssertions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Assertions())
}

// handleKeyRotate handles POST /v1/keys/rotate. It models the v1 rotation
// receipt contract (issue #21): the control plane arms a pending rotation, the
// node submits its fresh public key, and the mock answers a receipt (or replays
// the stored receipt on an idempotent retry). The key_rotate counter advances
// only on a completing rotation — the same precedent as handleEndpoint.
func (s *Server) handleKeyRotate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	data, err := s.captureBody("key_rotate", r)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "keys_rotate_body_too_large", "keys/rotate body exceeds 4 KiB")
			return
		}
		writeProblem(w, r, http.StatusBadRequest, "malformed_keys_rotate_request", "invalid request body")
		return
	}

	var req api.KeyRotateRequest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_keys_rotate_request", "keys/rotate body is malformed")
		return
	}

	// Shape: a 44-char standard-base64 X25519 key that is not the zero key.
	raw, decErr := base64.StdEncoding.DecodeString(req.NewPublicKey)
	if !pubKeyRe.MatchString(req.NewPublicKey) || decErr != nil || isAllZero(raw) {
		writeProblem(w, r, http.StatusUnprocessableEntity, "keys_rotate_public_key_invalid", "new_public_key must be a non-zero 44-char standard base64 X25519 key")
		return
	}

	s.keyRotationMu.Lock()
	defer s.keyRotationMu.Unlock()

	switch {
	case req.NewPublicKey == s.nodePublicKey && req.NewPublicKey == s.lastRotatedKey && s.lastRotationReceipt != nil:
		// Idempotent retry: replay the stored receipt without moving the counter.
		writeJSON(w, http.StatusOK, *s.lastRotationReceipt)
	case req.NewPublicKey == s.nodePublicKey:
		writeProblem(w, r, http.StatusUnprocessableEntity, "keys_rotate_public_key_unchanged", "new_public_key matches the node's current public key")
	case !s.rotationArmed:
		writeProblem(w, r, http.StatusConflict, "keys_rotate_no_pending_rotation", "no pending rotation is armed for this node")
	default:
		s.rotationCount++
		receipt := api.KeyRotateResponse{
			RotationID:     fmt.Sprintf("e2e-rotation-%04d", s.rotationCount),
			KID:            "did:web:plexsphere.com#psk-2026-04",
			WrapKeyVersion: s.rotationCount,
		}
		s.nodePublicKey = req.NewPublicKey
		s.lastRotatedKey = req.NewPublicKey
		s.lastRotationReceipt = &receipt
		s.rotationArmed = false
		s.keyRotateCount.Add(1)
		writeJSON(w, http.StatusOK, receipt)
	}
}

// handleCapabilities handles PUT /v1/nodes/{id}/capabilities, the capability
// manifest. A body past 1 MiB is refused with 413 capabilities_body_too_large.
// Up to that cap it strict-decodes the contract's envelope and enforces its
// invariants: a non-empty binary_version, a binary_checksum that decodes to
// exactly 32 bytes, a canonical ssh_host_key_fingerprint when present,
// declared_hooks that are unique, carry a name with no NUL and a 32-byte
// digest, keep their metadata inside its limits (see
// checkDeclaredHookMetadata) and mark a rolled-out hook the way the contract's
// Published hooks section asks (see checkDeclaredHookSource), and
// hook_rollout_errors that stay inside their limits (see
// checkHookRolloutErrors), each refused with 400. The two advertised
// inventories, plexd_hooks and builtin_actions, are refused with 422 when an
// entry breaks one of theirs (see checkPlexdHooks and checkBuiltinActions).
//
// POST /test/configure-capabilities arms two exceptions: fail_next answers a
// 500 ahead of the decode, and refuse_hook_metadata answers a manifest with
// hook metadata, a rolled-out hook's source and version and the
// hook_rollout_errors list among it, as a control plane that predates those
// fields does.
//
// Strictness is the point. The fixture used to decode into whatever shape the
// agent happened to send and count it, so a manifest the real handler refuses
// — the wrong envelope, a hex checksum, or a gzip-encoded body — passed here
// and the capability report was silently dead on every deployed node.
func (s *Server) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxCapabilitiesBody)
	data, err := s.captureBody("capabilities", r)
	if err == nil && len(data) == maxCapabilitiesBody {
		// captureBody stops reading at the same 1 MiB as the cap, so a longer body
		// arrives truncated rather than refused. Draining the rest tells a body of
		// exactly 1 MiB from a longer one, as handleHandshakes does.
		_, err = io.Copy(io.Discard, r.Body)
	}
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "capabilities_body_too_large",
				fmt.Sprintf("request body exceeds the %d-byte capabilities envelope cap.", maxCapabilitiesBody))
			return
		}
		writeProblem(w, r, http.StatusBadRequest, "malformed_capabilities_request", "invalid request body")
		return
	}

	// Armed failure: exactly the next capabilitiesFailNext manifests answer a
	// 500. It sits after the capture, so a test can read what a failed PUT
	// carried, and ahead of validation, so that a manifest the mock would refuse
	// still meets the failure the test asked for. A body past the cap never gets
	// here and spends no count. The CompareAndSwap decrement keeps the "exactly N"
	// guarantee under concurrent PUTs and cannot pass zero.
	for {
		n := s.capabilitiesFailNext.Load()
		if n <= 0 {
			break
		}
		if s.capabilitiesFailNext.CompareAndSwap(n, n-1) {
			writeProblem(w, r, http.StatusInternalServerError, "internal", "failure armed by POST /test/configure-capabilities")
			return
		}
	}

	var req api.CapabilityManifestRequest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_capabilities_request",
			"request body is not a valid CapabilityManifestRequest envelope: "+err.Error())
		return
	}

	// Armed refusal: a control plane that predates the hook metadata decodes as
	// strictly as the mock and stops at the first of those keys. So this answers
	// here, ahead of every invariant below, and with the decode's own code. The
	// armed failure above still comes first, so a test can fail a wide PUT.
	if s.capabilitiesRefuseMetadata.Load() && carriesHookMetadata(req) {
		writeProblem(w, r, http.StatusBadRequest, "malformed_capabilities_request",
			"the manifest carries an unknown field")
		return
	}

	if strings.TrimSpace(req.BinaryVersion) == "" {
		writeProblem(w, r, http.StatusBadRequest, "binary_version_empty", "binary_version is required")
		return
	}
	if !isBase64Digest(req.BinaryChecksum) {
		writeProblem(w, r, http.StatusBadRequest, "binary_checksum_invalid",
			"binary_checksum must be 32 bytes, standard-padded base64")
		return
	}
	if req.SSHHostKeyFingerprint != "" && !sshFingerprintRe.MatchString(req.SSHHostKeyFingerprint) {
		writeProblem(w, r, http.StatusBadRequest, "ssh_host_key_fingerprint_invalid",
			"ssh_host_key_fingerprint must match SHA256:<base64>")
		return
	}
	if len(req.DeclaredHooks) > maxDeclaredHooks {
		writeProblem(w, r, http.StatusBadRequest, "declared_hooks_too_many",
			fmt.Sprintf("declared_hooks carries %d entries, at most %d are accepted", len(req.DeclaredHooks), maxDeclaredHooks))
		return
	}
	seen := make(map[string]struct{}, len(req.DeclaredHooks))
	for _, h := range req.DeclaredHooks {
		if strings.TrimSpace(h.Name) == "" || strings.ContainsRune(h.Name, 0) || !isBase64Digest(h.Checksum) {
			writeProblem(w, r, http.StatusBadRequest, "declared_hook_invalid",
				"each declared hook needs a name with no NUL and a 32-byte base64 checksum")
			return
		}
		if _, dup := seen[h.Name]; dup {
			writeProblem(w, r, http.StatusBadRequest, "declared_hook_duplicate",
				"declared_hooks names must be unique: "+h.Name)
			return
		}
		seen[h.Name] = struct{}{}
		// The real handler looks for a repeated name before it builds the entry,
		// so a repeated hook answers declared_hook_duplicate whatever it carries.
		if code, detail := checkDeclaredHookMetadata(h); code != "" {
			writeProblem(w, r, http.StatusBadRequest, code, detail)
			return
		}
		if detail := checkDeclaredHookSource(h); detail != "" {
			writeProblem(w, r, http.StatusBadRequest, "declared_hook_invalid", detail)
			return
		}
	}
	if code, detail := checkHookRolloutErrors(req.HookRolloutErrors); code != "" {
		writeProblem(w, r, http.StatusBadRequest, code, detail)
		return
	}

	// The two inventories fail as 422, not 400: the envelope decoded, but a
	// value in it breaks an invariant. plexd_hooks is checked first, then
	// builtin_actions, in the order the contract lists them.
	if code, detail := checkPlexdHooks(req.PlexdHooks); code != "" {
		writeProblem(w, r, http.StatusUnprocessableEntity, code, detail)
		return
	}
	if code, detail := checkBuiltinActions(req.BuiltinActions); code != "" {
		writeProblem(w, r, http.StatusUnprocessableEntity, code, detail)
		return
	}

	s.capabilitiesCount.Add(1)
	w.WriteHeader(http.StatusNoContent)
}

// maxCapabilitiesBody is the contract's 1 MiB cap on the manifest as a whole,
// however valid each field is.
const maxCapabilitiesBody = 1 << 20

// maxDeclaredHooks is the manifest's per-request declared_hooks ceiling.
const maxDeclaredHooks = 128

// The limits on a declared hook's metadata: the mock's own copy of the
// contract's numbers, so it checks the contract and not the agent's reading of
// it. The text limits count Unicode code points.
const (
	maxDeclaredHookText           = 4096
	maxDeclaredHookSandboxLevel   = 64
	maxDeclaredHookParameters     = 64
	maxDeclaredHookTimeoutSeconds = 86400
)

// The manifest's inventory ceilings: entries per inventory, and parameters per
// builtin action.
const (
	maxPlexdHooks              = 128
	maxBuiltinActions          = 128
	maxBuiltinActionParameters = 64
)

// The limits on the members a rolled-out hook adds to the manifest: the mock's
// own copy of the numbers in the contract's Published hooks section, for the
// reason the declared hook limits above are its own. The detail limit counts
// Unicode code points.
const (
	maxHookVersion            = math.MaxInt32
	maxHookRolloutErrors      = 64
	maxHookRolloutDetailChars = 1024
)

var (
	// hookNameRe is the mock's own copy of the contract's published-hook name
	// grammar. It names the hook of a hook_rollout_errors entry and of a
	// version POST /test/configure-hook-versions configures.
	hookNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	// hookRolloutCodeRe matches a hook_rollout_errors entry's code. The
	// contract takes any code inside it, not only the four it documents, so a
	// newer agent's code never costs the manifest.
	hookRolloutCodeRe = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
)

// carriesHookMetadata reports whether the manifest carries anything a control
// plane from before the hook metadata refuses as an unknown key: one of the
// six fields a short {name, checksum} entry leaves out, on any entry, or a
// hook_rollout_errors entry.
func carriesHookMetadata(req api.CapabilityManifestRequest) bool {
	for _, h := range req.DeclaredHooks {
		if h.Description != "" || len(h.Parameters) > 0 || h.TimeoutSeconds != 0 || h.SandboxLevel != "" ||
			h.Source != "" || h.Version != 0 {
			return true
		}
	}
	return len(req.HookRolloutErrors) > 0
}

// checkDeclaredHookSource enforces the contract's rules for the source and
// version members and returns the detail of a 400 declared_hook_invalid, or an
// empty string. source is absent, local or rollout. A rollout entry needs a
// version from 1 to 2147483647, and any other entry may carry none. The decode
// into plexd's own type reads an absent member as its zero value, so an
// explicit "source":"" passes as absent, and an explicit "version":0 as no
// version.
func checkDeclaredHookSource(h api.DeclaredHook) string {
	switch h.Source {
	case "", api.HookSourceLocal:
		if h.Version != 0 {
			return fmt.Sprintf("declared hook %s: version is refused on an entry whose source is not rollout", h.Name)
		}
	case api.HookSourceRollout:
		if h.Version < 1 || h.Version > maxHookVersion {
			return fmt.Sprintf("declared hook %s: a rollout entry needs a version between 1 and %d", h.Name, maxHookVersion)
		}
	default:
		return fmt.Sprintf("declared hook %s: source must be local or rollout", h.Name)
	}
	return ""
}

// checkHookRolloutErrors enforces the limits on hook_rollout_errors and returns
// the 400 problem code and detail of the first violation, or an empty code:
// hook_rollout_errors_too_many past 64 entries, and hook_rollout_error_invalid
// for an entry whose name is off the grammar, whose version is outside 1 to
// 2147483647, whose code does not match hookRolloutCodeRe, or whose detail is
// over 1024 code points or holds a NUL.
func checkHookRolloutErrors(errs []api.HookRolloutError) (code, detail string) {
	if len(errs) > maxHookRolloutErrors {
		return "hook_rollout_errors_too_many",
			fmt.Sprintf("hook_rollout_errors carries %d entries, at most %d are accepted", len(errs), maxHookRolloutErrors)
	}
	for i, e := range errs {
		if !hookNameRe.MatchString(e.Name) || e.Version < 1 || e.Version > maxHookVersion ||
			!hookRolloutCodeRe.MatchString(e.Code) || !hookTextValid(e.Detail, maxHookRolloutDetailChars) {
			return "hook_rollout_error_invalid", fmt.Sprintf("hook_rollout_errors entry %d breaks a limit: "+
				"the name must match the hook name grammar, the version must be between 1 and %d, "+
				"the code must match %s, and the detail must be at most %d characters with no NUL",
				i, maxHookVersion, hookRolloutCodeRe, maxHookRolloutDetailChars)
		}
	}
	return "", ""
}

// checkDeclaredHookMetadata enforces the limits on what a hook's sidecar
// declares and returns the 400 problem code and detail of the first violation,
// or an empty code. It runs in the real constructor's order, and the order
// shows in the code: a bad description, sandbox_level, or timeout_seconds
// answers declared_hook_invalid even on a hook with too many parameters.
// Parameter names are compared raw, so "a" and " a" are two parameters.
// Parameters that are `null` decode to none and pass.
func checkDeclaredHookMetadata(h api.DeclaredHook) (code, detail string) {
	const invalid = "declared_hook_invalid"
	if !hookTextValid(h.Description, maxDeclaredHookText) {
		return invalid, fmt.Sprintf("declared hook %s: description must be at most %d characters with no NUL", h.Name, maxDeclaredHookText)
	}
	if !hookTextValid(h.SandboxLevel, maxDeclaredHookSandboxLevel) {
		return invalid, fmt.Sprintf("declared hook %s: sandbox_level must be at most %d characters with no NUL", h.Name, maxDeclaredHookSandboxLevel)
	}
	if h.TimeoutSeconds < 0 || h.TimeoutSeconds > maxDeclaredHookTimeoutSeconds {
		return invalid, fmt.Sprintf("declared hook %s: timeout_seconds must be between 0 and %d", h.Name, maxDeclaredHookTimeoutSeconds)
	}
	if len(h.Parameters) > maxDeclaredHookParameters {
		return "declared_hooks_too_many",
			fmt.Sprintf("declared hook %s declares %d parameters, at most %d are accepted", h.Name, len(h.Parameters), maxDeclaredHookParameters)
	}
	params := make(map[string]struct{}, len(h.Parameters))
	for _, p := range h.Parameters {
		if _, dup := params[p.Name]; dup {
			return invalid, "declared hook " + h.Name + " declares a parameter name twice"
		}
		params[p.Name] = struct{}{}
		if strings.TrimSpace(p.Name) == "" {
			return invalid, "declared hook " + h.Name + " declares a parameter without a name"
		}
	}
	for _, p := range h.Parameters {
		for _, text := range []string{p.Name, p.Type, p.Default, p.Description} {
			if !hookTextValid(text, maxDeclaredHookText) {
				return invalid, fmt.Sprintf("declared hook %s: parameter text must be at most %d characters with no NUL", h.Name, maxDeclaredHookText)
			}
		}
	}
	return "", ""
}

// hookTextValid reports whether s fits a text field of a declared hook: at most
// maxChars code points, and no NUL.
func hookTextValid(s string, maxChars int) bool {
	return !strings.ContainsRune(s, 0) && utf8.RuneCountInString(s) <= maxChars
}

// checkPlexdHooks enforces the plexd_hooks invariants and returns the 422
// problem code and detail of the first violation, or an empty code.
func checkPlexdHooks(hooks []api.DiscoveredPlexdHook) (code, detail string) {
	if len(hooks) > maxPlexdHooks {
		return "plexd_hooks_too_many",
			fmt.Sprintf("plexd_hooks carries %d entries, at most %d are accepted", len(hooks), maxPlexdHooks)
	}
	seen := make(map[string]struct{}, len(hooks))
	for _, h := range hooks {
		if strings.TrimSpace(h.Name) == "" || !imageDigestRe.MatchString(h.ImageDigest) || h.TimeoutSeconds < 0 {
			return "plexd_hook_invalid",
				"each plexd hook needs a name, a sha256:<64 lowercase hex> image_digest, and a non-negative timeout_seconds"
		}
		if _, dup := seen[h.Name]; dup {
			return "plexd_hook_duplicate", "plexd_hooks names must be unique: " + h.Name
		}
		seen[h.Name] = struct{}{}
	}
	return "", ""
}

// checkBuiltinActions enforces the builtin_actions invariants and returns the
// 422 problem code and detail of the first violation, or an empty code. An
// action whose parameters are `null` decodes to none and passes.
func checkBuiltinActions(actions []api.ActionInfo) (code, detail string) {
	if len(actions) > maxBuiltinActions {
		return "builtin_actions_too_many",
			fmt.Sprintf("builtin_actions carries %d entries, at most %d are accepted", len(actions), maxBuiltinActions)
	}
	seen := make(map[string]struct{}, len(actions))
	for _, a := range actions {
		if strings.TrimSpace(a.Name) == "" {
			return "builtin_action_invalid", "each builtin action needs a name"
		}
		if len(a.Parameters) > maxBuiltinActionParameters {
			return "builtin_actions_too_many",
				fmt.Sprintf("builtin action %s declares %d parameters, at most %d are accepted", a.Name, len(a.Parameters), maxBuiltinActionParameters)
		}
		params := make(map[string]struct{}, len(a.Parameters))
		for _, p := range a.Parameters {
			if strings.TrimSpace(p.Name) == "" {
				return "builtin_action_invalid", "builtin action " + a.Name + " declares a parameter without a name"
			}
			if _, dup := params[p.Name]; dup {
				return "builtin_action_invalid", "builtin action " + a.Name + " declares parameter " + p.Name + " twice"
			}
			params[p.Name] = struct{}{}
		}
		if _, dup := seen[a.Name]; dup {
			return "builtin_action_duplicate", "builtin_actions names must be unique: " + a.Name
		}
		seen[a.Name] = struct{}{}
	}
	return "", ""
}

// isBase64Digest reports whether v is a SHA-256 digest in the wire form the
// manifest carries: exactly 32 bytes, standard-padded base64. Hex is refused —
// it decodes as base64 to 48 bytes, which is the shape that made this check
// worth having.
func isBase64Digest(v string) bool {
	raw, err := base64.StdEncoding.DecodeString(v)
	return err == nil && len(raw) == sha256.Size
}

// handleEndpoint handles PUT /v1/nodes/{id}/endpoint. It enforces the v1
// endpoint contract: a 4 KiB body cap, strict decoding, a closed nat_type enum,
// a closed port_mapping enum, clock-skew tolerance, and a routable ip:port.
// The counter increments only when every check passes.
func (s *Server) handleEndpoint(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	data, err := s.captureBody("endpoint", r)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "endpoint_body_too_large", "endpoint body exceeds 4 KiB")
			return
		}
		writeProblem(w, r, http.StatusBadRequest, "malformed_endpoint_request", "invalid request body")
		return
	}

	var req api.EndpointRequest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_endpoint_request", "endpoint body is malformed")
		return
	}

	if !validNATType(req.NATType) {
		writeProblem(w, r, http.StatusBadRequest, "malformed_endpoint_request", "nat_type is outside the accepted enum")
		return
	}

	// port_mapping is checked on its own decode: api.EndpointRequest omits an
	// empty value, so it cannot tell "" from an absent member. The contract
	// refuses "" and treats null as absent. A Decoder, like the strict decode
	// above, leaves bytes after the object alone, as the control plane does.
	var presence struct {
		PortMapping *string `json:"port_mapping"`
	}
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&presence); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_endpoint_request", "endpoint body is malformed")
		return
	}
	if presence.PortMapping != nil && !validPortMapping(*presence.PortMapping) {
		writeProblem(w, r, http.StatusBadRequest, "malformed_endpoint_request", "port_mapping is outside the accepted enum")
		return
	}

	// Clock skew: reported_at must be within 60s of server time either way.
	if skew := time.Since(req.ReportedAt); skew > 60*time.Second || skew < -60*time.Second {
		writeProblem(w, r, http.StatusBadRequest, "endpoint_clock_skew", "reported_at is outside the accepted tolerance")
		return
	}

	if !routableEndpoint(req.Endpoint) {
		writeProblem(w, r, http.StatusBadRequest, "endpoint_unparseable", "endpoint must be a routable ip:port")
		return
	}

	s.endpointCount.Add(1)

	now := time.Now().UTC()
	writeJSON(w, http.StatusOK, api.EndpointResponse{
		AcceptedAt: now,
		StaleAfter: now.Add(s.getEndpointTTL()),
	})
}

// Endpoint candidates contract bounds. maxEndpointCandidates is the mock's own
// copy of the contract's 8 rather than api.MaxEndpointCandidates, so it checks
// the contract, not the agent's reading of it.
const (
	maxEndpointCandidatesBody = 4096
	maxEndpointCandidates     = 8
)

// handleEndpointCandidates handles PUT /v1/nodes/{id}/endpoint-candidates, the
// node's report of its local interface addresses joined with its WireGuard
// listen port. It enforces the contract's gates in order: the 4 KiB body cap
// (413 endpoint_candidates_body_too_large), the strict decode and the
// structural invariants of checkEndpointCandidates (400
// malformed_endpoint_candidates), the 60-second clock window (400
// endpoint_clock_skew), and the form of each entry (400
// endpoint_candidate_unparseable, naming the entry index). An empty array is a
// valid report that withdraws every earlier candidate. The counter increments
// only on the 200, whose stale_after follows the TTL /test/configure-endpoint
// sets for the endpoint report.
//
// The decode target is mock-local rather than api.EndpointCandidatesRequest,
// for the reason handleHandshakes gives: the agent's struct turns a missing
// member into a zero value and a null array into nil, while the mock's pointers
// keep both missing, so an agent that drops a member or sends null is refused
// here as it would be by the control plane.
func (s *Server) handleEndpointCandidates(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxEndpointCandidatesBody)
	data, err := s.captureBody("endpoint-candidates", r)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "endpoint_candidates_body_too_large",
				fmt.Sprintf("request body exceeds the %d-byte endpoint candidates cap.", maxEndpointCandidatesBody))
			return
		}
		writeProblem(w, r, http.StatusBadRequest, "malformed_endpoint_candidates", "invalid request body")
		return
	}

	var req endpointCandidatesBody
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_endpoint_candidates",
			"request body is not a valid EndpointCandidatesRequest: "+err.Error())
		return
	}
	if detail := checkEndpointCandidates(req); detail != "" {
		writeProblem(w, r, http.StatusBadRequest, "malformed_endpoint_candidates", detail)
		return
	}

	// Clock skew: reported_at must be within 60s of server time either way.
	if skew := time.Since(*req.ReportedAt); skew > 60*time.Second || skew < -60*time.Second {
		writeProblem(w, r, http.StatusBadRequest, "endpoint_clock_skew",
			"reported_at is more than 60 seconds away from server time.")
		return
	}

	for i, c := range *req.Candidates {
		if !candidateEndpoint(c) {
			writeProblem(w, r, http.StatusBadRequest, "endpoint_candidate_unparseable",
				fmt.Sprintf("candidates[%d] is not a host:port pair with a non-zero port, a routable address and no zone.", i))
			return
		}
	}

	s.endpointCandidatesCount.Add(1)

	now := time.Now().UTC()
	writeJSON(w, http.StatusOK, api.EndpointCandidatesResponse{
		AcceptedAt: now,
		StaleAfter: now.Add(s.getEndpointTTL()),
	})
}

// endpointCandidatesBody is the mock's reading of an endpoint candidates
// report. Both members are pointers, so a missing or null one decodes to nil
// and is refused as missing instead of passing as a zero value.
type endpointCandidatesBody struct {
	Candidates *[]string  `json:"candidates"`
	ReportedAt *time.Time `json:"reported_at"`
}

// checkEndpointCandidates runs the contract's structural invariants over a
// decoded endpoint candidates report and returns the detail of the first one it
// breaks, or "" when the report is well formed. Every one of them answers 400
// malformed_endpoint_candidates. The entries' form is not checked here: it has
// a code of its own and is judged only after the clock. A duplicate is an entry
// spelled exactly like an earlier one.
func checkEndpointCandidates(req endpointCandidatesBody) string {
	if req.Candidates == nil {
		return "candidates is required and must be an array, not null."
	}
	if req.ReportedAt == nil || req.ReportedAt.IsZero() {
		return "reported_at is required and must not be the zero time."
	}
	candidates := *req.Candidates
	if len(candidates) > maxEndpointCandidates {
		return fmt.Sprintf("candidates carries %d entries, at most %d are accepted.", len(candidates), maxEndpointCandidates)
	}
	seen := make(map[string]struct{}, len(candidates))
	for i, c := range candidates {
		if _, dup := seen[c]; dup {
			return fmt.Sprintf("candidates[%d] repeats an earlier entry.", i)
		}
		seen[c] = struct{}{}
	}
	return ""
}

// candidateEndpoint reports whether c is an endpoint candidate the contract
// accepts: a host:port netip.ParseAddrPort reads (an IPv6 host in brackets), a
// port in 1..65535, no IPv6 zone, and a host that, once an IPv4-mapped IPv6
// address is unmapped, is not loopback, link-local unicast or multicast,
// multicast, or unspecified. Unlike reportableEndpoint it refuses loopback and
// link-local hosts, because a candidate is an address another node dials.
func candidateEndpoint(c string) bool {
	ap, err := netip.ParseAddrPort(c)
	if err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" {
		return false
	}
	addr := ap.Addr().Unmap()
	return !addr.IsLoopback() && !addr.IsLinkLocalUnicast() && !addr.IsLinkLocalMulticast() &&
		!addr.IsMulticast() && !addr.IsUnspecified()
}

// handleSecrets handles GET /v1/nodes/{id}/secrets/{key}. It validates the key
// against secretKeyRe and serves the raw AES-256-GCM envelope as an
// octet-stream body with the version and KID in response headers. A key that
// names a Secret POST /test/configure-secrets configured is served that
// Secret's value at its own version, and an optional ?version=N selector must
// equal that version. Every other key is served the fixture bearer token, and
// the selector is bounded by the current version.
func (s *Server) handleSecrets(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if !secretKeyRe.MatchString(key) {
		writeProblem(w, r, http.StatusNotFound, "secret_not_found", "no secret exists for this key")
		return
	}

	// Parse an optional ?version selector. Its grammar is validated before the
	// rate-limit gate, so a malformed selector is always a 400 rather than a 429.
	version := s.secretCurrentVersion.Load()
	var requested int64
	if raw := r.URL.Query().Get("version"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 {
			writeProblem(w, r, http.StatusBadRequest, "invalid_version", "version must be a positive integer")
			return
		}
		requested = int64(v)
	}

	// Armed rate limiting: exactly the next secretRateLimitNext fetches answer a
	// 429. The CompareAndSwap decrement keeps the "exactly N" guarantee under
	// concurrent fetches — two racing goroutines can never both claim the same
	// remaining unit. Retry-After is set before writeProblem writes the status.
	for {
		n := s.secretRateLimitNext.Load()
		if n <= 0 {
			break
		}
		if s.secretRateLimitNext.CompareAndSwap(n, n-1) {
			s.secretsRateLimitedCount.Add(1)
			w.Header().Set("Retry-After", strconv.FormatInt(s.secretRetryAfterSeconds.Load(), 10))
			writeProblem(w, r, http.StatusTooManyRequests, "per_node_rate_limited", "per-node secret fetch rate limit exceeded")
			return
		}
	}

	s.namedSecretsMu.RLock()
	secret, named := s.namedSecrets[key]
	s.namedSecretsMu.RUnlock()
	plaintext := s.expectedBearerToken
	switch {
	case named:
		// A named Secret holds exactly one version.
		if requested > 0 && requested != secret.version {
			writeProblem(w, r, http.StatusNotFound, "secret_version_not_found", "no such secret version")
			return
		}
		version, plaintext = secret.version, secret.value
	case requested > 0:
		if requested > s.secretCurrentVersion.Load() {
			writeProblem(w, r, http.StatusNotFound, "secret_version_not_found", "no such secret version")
			return
		}
		version = requested
	}

	envelope := encryptSecret(s.nsk, plaintext)
	s.secretsCount.Add(1)
	w.Header().Set("X-Plexsphere-Secret-Version", strconv.FormatInt(version, 10))
	w.Header().Set("X-Plexsphere-Secret-KID", mockSecretKID)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(envelope); err != nil {
		slog.Error("handleSecrets: write failed", "error", err)
	}
}

// handleEdgePSK handles GET /v1/nodes/{id}/peers/{peer_node_id}/psk. It serves
// the fixture peers' edge PSKs the way the control plane does: sealed under the
// node's NSK with the contract's additional authenticated data, as a 60-byte
// octet-stream body with the KID and epoch headers. A path id other than the
// registered node is 403 node_id_mismatch, and a peer that is not a fixture
// peer, or the node itself, is 404 peer_not_found. The counter increments only
// on a 200.
func (s *Server) handleEdgePSK(w http.ResponseWriter, r *http.Request) {
	nodeID, peerID := r.PathValue("id"), r.PathValue("peer_node_id")
	if nodeID != mockNodeID {
		writeProblem(w, r, http.StatusForbidden, "node_id_mismatch", "resolved NSK Node id does not match URL path id.")
		return
	}
	if peerID == nodeID || !isFixturePeer(peerID) {
		writeProblem(w, r, http.StatusNotFound, "peer_not_found", "peer node id does not resolve to a live peer of the calling Node's Domain.")
		return
	}

	envelope := sealEdgePSK(s.nsk, mockEdgePSK(peerID), []byte(edgePSKAADPrefix+nodeID+"|"+peerID+"|"+mockEdgePSKEpoch))
	s.edgePSKCount.Add(1)
	w.Header().Set("X-Plexsphere-PSK-KID", mockEdgePSKKID)
	w.Header().Set("X-Plexsphere-PSK-Epoch", mockEdgePSKEpoch)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(envelope); err != nil {
		slog.Error("handleEdgePSK: write failed", "error", err)
	}
}

// The edge-PSK fixture: the contract's AAD tag, the key id and the epoch
// served with every envelope. The epoch is fixed, so a re-fetch is never
// older than the envelope already in force.
const (
	edgePSKAADPrefix = "plexsphere/mesh/edge-psk/v1|"
	mockEdgePSKKID   = "mock-nsk-1"
	mockEdgePSKEpoch = "2026-01-01T00:00:00.000000000Z|2026-01-01T00:00:01.000000000Z"
)

// mockEdgePSK is the fixture edge PSK for peerID: SHA-256 of
// "mock-edge-psk|<peer_node_id>".
func mockEdgePSK(peerID string) []byte {
	sum := sha256.Sum256([]byte("mock-edge-psk|" + peerID))
	return sum[:]
}

// isFixturePeer reports whether peerID names one of the state fixture's peers.
func isFixturePeer(peerID string) bool {
	for _, p := range newStateFixture().Peers {
		if p.NodeID == peerID {
			return true
		}
	}
	return false
}

// maxUplinkStatusBody is the control plane's cap on an uplink status
// report, and maxUplinkBoundSeconds the largest bound_seconds it accepts.
const (
	maxUplinkStatusBody   = 4096
	maxUplinkBoundSeconds = 315360000
)

// maxUplinkAddresses is how many addresses a running report carries at
// most.
const maxUplinkAddresses = 8

// handleUplinkStatus handles PUT /v1/nodes/{id}/uplink-status, the node's
// report of its uplink listener. It enforces the control plane's gates in
// its order: the path id (403 node_id_mismatch), the 4 KiB body cap (413
// uplink_status_body_too_large), the strict decode and the rules each member
// has on its own (400 malformed_uplink_status), then the rules that tie the
// members to the state and judge the addresses (400 invalid_uplink_status).
// The 200 answer carries accepted_at. The body is captured under
// uplink-status, and the counter increments only on the 200.
//
// The decode target is mock-local, as the control plane's is: a member that
// is missing and one sent as null are told apart, so an agent that sends
// null is refused as malformed.
func (s *Server) handleUplinkStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.PathValue("id") != mockNodeID {
		writeProblem(w, r, http.StatusForbidden, "node_id_mismatch", "resolved NSK Node id does not match URL path id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUplinkStatusBody)
	data, err := s.captureBody("uplink-status", r)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "uplink_status_body_too_large",
				fmt.Sprintf("request body exceeds the %d-byte uplink status cap", maxUplinkStatusBody))
			return
		}
		writeProblem(w, r, http.StatusBadRequest, "malformed_uplink_status", "invalid request body")
		return
	}
	req, err := decodeUplinkStatus(data)
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_uplink_status",
			"request body is not a valid uplink status report: "+err.Error())
		return
	}
	if detail := checkUplinkStatusShape(req); detail != "" {
		writeProblem(w, r, http.StatusBadRequest, "malformed_uplink_status", detail)
		return
	}
	if detail := checkUplinkStatusState(req); detail != "" {
		writeProblem(w, r, http.StatusBadRequest, "invalid_uplink_status", detail)
		return
	}
	s.uplinkStatusCount.Add(1)
	writeJSON(w, http.StatusOK, api.UplinkStatusResponse{AcceptedAt: time.Now().UTC()})
}

// uplinkStatusBody is the mock's reading of an uplink status report. The
// state is a pointer, so a missing or null state reads as missing; every
// other member records whether it was sent and whether as null.
type uplinkStatusBody struct {
	State        *string                `json:"state"`
	ListenPort   uplinkMember[int64]    `json:"listen_port"`
	BoundSeconds uplinkMember[int64]    `json:"bound_seconds"`
	Fingerprint  uplinkMember[string]   `json:"fingerprint"`
	Addresses    uplinkMember[[]string] `json:"addresses"`
}

// uplinkMember is one optional member of an uplink status report: present
// records that the body sent it, null that it sent the literal null, and v
// the value otherwise.
type uplinkMember[T any] struct {
	present bool
	null    bool
	v       T
}

// UnmarshalJSON records the member as sent. Any value other than null must
// decode as a T, so a fraction for an integer fails the whole decode.
func (m *uplinkMember[T]) UnmarshalJSON(data []byte) error {
	*m = uplinkMember[T]{present: true}
	if bytes.Equal(data, []byte("null")) {
		m.null = true
		return nil
	}
	return json.Unmarshal(data, &m.v)
}

// set reports whether the member carries a value.
func (m *uplinkMember[T]) set() bool { return m.present && !m.null }

// decodeUplinkStatus decodes exactly one report object from data, refusing
// unknown members, a value of the wrong JSON type, an empty body and any
// data after the object.
func decodeUplinkStatus(data []byte) (uplinkStatusBody, error) {
	var req uplinkStatusBody
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return uplinkStatusBody{}, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return uplinkStatusBody{}, errors.New("data after the report")
	}
	return req, nil
}

// uplinkStates are the states an uplink status report may carry.
var uplinkStates = map[string]bool{"running": true, "stopped": true, "bind_failed": true, "not_consented": true}

// checkUplinkStatusShape applies the rules each member has on its own, the
// control plane's malformed_uplink_status, and returns the first violation.
func checkUplinkStatusShape(req uplinkStatusBody) string {
	if req.State == nil {
		return "state is missing"
	}
	if !uplinkStates[*req.State] {
		return "state is not one of running, stopped, bind_failed and not_consented"
	}
	if req.ListenPort.null || req.BoundSeconds.null || req.Fingerprint.null || req.Addresses.null {
		return "a member is null"
	}
	if req.ListenPort.set() && (req.ListenPort.v < 1 || req.ListenPort.v > 65535) {
		return "listen_port is outside 1..65535"
	}
	if req.BoundSeconds.set() && (req.BoundSeconds.v < 0 || req.BoundSeconds.v > maxUplinkBoundSeconds) {
		return fmt.Sprintf("bound_seconds is outside 0..%d", maxUplinkBoundSeconds)
	}
	if req.Fingerprint.set() {
		raw, err := base64.StdEncoding.Strict().DecodeString(req.Fingerprint.v)
		if len(req.Fingerprint.v) != 44 || err != nil || len(raw) != sha256.Size {
			return "fingerprint is not 44 characters of padded standard base64 of 32 bytes"
		}
	}
	for _, a := range req.Addresses.v {
		if _, err := netip.ParseAddr(a); err != nil {
			return "addresses holds an entry that is not an IP literal"
		}
	}
	return ""
}

// checkUplinkStatusState applies the rules that tie the members to the
// state, and those on a running report's addresses, the control plane's
// invalid_uplink_status, and returns the first violation. running carries
// every member, bind_failed only listen_port, and stopped and
// not_consented none. The addresses are 1 to 8 distinct addresses another
// host can dial: none unspecified, loopback, multicast or link-local, none
// with a zone. It runs after checkUplinkStatusShape, so no member is null.
func checkUplinkStatusState(req uplinkStatusBody) string {
	state := *req.State
	running := state == "running"
	for _, m := range []struct {
		name              string
		present, required bool
	}{
		{"listen_port", req.ListenPort.set(), running || state == "bind_failed"},
		{"bound_seconds", req.BoundSeconds.set(), running},
		{"fingerprint", req.Fingerprint.set(), running},
		{"addresses", req.Addresses.set(), running},
	} {
		switch {
		case m.required && !m.present:
			return fmt.Sprintf("%s is required when state is %s", m.name, state)
		case !m.required && m.present:
			return fmt.Sprintf("%s is not allowed when state is %s", m.name, state)
		}
	}
	if !running {
		return ""
	}
	if n := len(req.Addresses.v); n < 1 || n > maxUplinkAddresses {
		return fmt.Sprintf("addresses holds %d entries, want 1 to %d", n, maxUplinkAddresses)
	}
	seen := make(map[netip.Addr]bool, len(req.Addresses.v))
	for _, raw := range req.Addresses.v {
		a := netip.MustParseAddr(raw)
		u := a.Unmap()
		if a.Zone() != "" || u.IsUnspecified() || u.IsLoopback() || u.IsMulticast() || u.IsLinkLocalUnicast() {
			return "addresses holds an address another host cannot dial"
		}
		if seen[a] {
			return "addresses holds an address twice"
		}
		seen[a] = true
	}
	return ""
}

// uplinkAccessKeyAADPrefix is the contract's AAD tag of an uplink access
// key envelope: the AAD is <prefix><caller>|<uplink_node_id>|<key_id>.
const uplinkAccessKeyAADPrefix = "plexsphere/tenancy/uplink-access-key/v1|"

// uplinkKeyRef names one uplink access key: the uplink Node that serves it
// and the key's id, both lowercase.
type uplinkKeyRef struct {
	uplinkNodeID string
	keyID        string
}

// uplinkKey is one key POST /test/configure-uplink-keys configured.
type uplinkKey struct {
	name        string
	secret      string
	unavailable bool
}

// handleUplinkAccessKey handles
// GET /v1/nodes/{id}/uplinks/{uplink_node_id}/access-keys/{key_id}. It
// serves a configured key the way the control plane does: its secret sealed
// under the node's NSK with the contract's AAD, as an octet-stream body with
// the key's name in X-Plexsphere-Uplink-Access-Key-Name. A path id other
// than the registered node is 403 node_id_mismatch, a pair that
// POST /test/configure-uplink-keys did not configure is 404
// uplink_access_key_not_found, and one configured as unavailable is 503
// uplink_access_key_unavailable. The counter increments only on a 200.
func (s *Server) handleUplinkAccessKey(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	if nodeID != mockNodeID {
		writeProblem(w, r, http.StatusForbidden, "node_id_mismatch", "resolved NSK Node id does not match URL path id")
		return
	}
	ref := uplinkKeyRef{uplinkNodeID: strings.ToLower(r.PathValue("uplink_node_id")), keyID: strings.ToLower(r.PathValue("key_id"))}
	s.uplinkKeysMu.RLock()
	key, ok := s.uplinkKeys[ref]
	s.uplinkKeysMu.RUnlock()
	if !ok {
		writeProblem(w, r, http.StatusNotFound, "uplink_access_key_not_found",
			"the uplink Node serves no access key with this id to the calling Node")
		return
	}
	if key.unavailable {
		writeProblem(w, r, http.StatusServiceUnavailable, "uplink_access_key_unavailable",
			"failure armed by POST /test/configure-uplink-keys")
		return
	}
	aad := uplinkAccessKeyAADPrefix + nodeID + "|" + ref.uplinkNodeID + "|" + ref.keyID
	envelope := sealEdgePSK(s.nsk, []byte(key.secret), []byte(aad))
	s.uplinkAccessKeyCount.Add(1)
	w.Header().Set("X-Plexsphere-Uplink-Access-Key-Name", key.name)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(envelope); err != nil {
		slog.Error("handleUplinkAccessKey: write failed", "error", err)
	}
}

// uplinkKeyConfig is one entry of POST /test/configure-uplink-keys.
type uplinkKeyConfig struct {
	UplinkNodeID string `json:"uplink_node_id"`
	KeyID        string `json:"key_id"`
	Name         string `json:"name"`
	Secret       string `json:"secret"`
	Unavailable  bool   `json:"unavailable"`
}

// handleConfigureUplinkKeys handles POST /test/configure-uplink-keys. From
// {"keys":[...]} it replaces the whole set of uplink access keys the fetch
// serves, so {"keys":[]} serves none. It answers 204.
//
// Decoding is strict. An unknown field, an uplink_node_id or key_id that is
// not a lowercase UUID, a name that is empty or holds a ':', a secret that
// is not 32 to 256 bytes of 0x21 to 0x7E (unless the entry is unavailable,
// whose secret is never served), or a pair configured twice is a 400 and
// changes nothing.
func (s *Server) handleConfigureUplinkKeys(w http.ResponseWriter, r *http.Request) {
	data, err := s.captureBody("configure_uplink_keys", r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	var body struct {
		Keys []uplinkKeyConfig `json:"keys"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	keys := make(map[uplinkKeyRef]uplinkKey, len(body.Keys))
	for i, k := range body.Keys {
		if err := checkUplinkKeyConfig(k); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("keys[%d]: %v", i, err)})
			return
		}
		ref := uplinkKeyRef{uplinkNodeID: k.UplinkNodeID, keyID: k.KeyID}
		if _, dup := keys[ref]; dup {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("keys[%d]: key %s of %s is configured twice", i, k.KeyID, k.UplinkNodeID)})
			return
		}
		keys[ref] = uplinkKey{name: k.Name, secret: k.Secret, unavailable: k.Unavailable}
	}
	s.uplinkKeysMu.Lock()
	s.uplinkKeys = keys
	s.uplinkKeysMu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// checkUplinkKeyConfig checks one entry of POST /test/configure-uplink-keys
// against what the control plane stores.
func checkUplinkKeyConfig(k uplinkKeyConfig) error {
	for _, f := range [...]struct{ name, id string }{{"uplink_node_id", k.UplinkNodeID}, {"key_id", k.KeyID}} {
		if !uuidRe.MatchString(f.id) || f.id != strings.ToLower(f.id) {
			return fmt.Errorf("%s %q is not a lowercase UUID", f.name, f.id)
		}
	}
	if k.Name == "" || strings.Contains(k.Name, ":") {
		return fmt.Errorf("name %q is empty or holds a ':'", k.Name)
	}
	if k.Unavailable {
		return nil
	}
	if n := len(k.Secret); n < 32 || n > 256 {
		return fmt.Errorf("secret is %d bytes, want 32 to 256", n)
	}
	for i := range len(k.Secret) {
		if c := k.Secret[i]; c < 0x21 || c > 0x7e {
			return fmt.Errorf("secret byte %d is outside 0x21 to 0x7E", i)
		}
	}
	return nil
}

// The bounds of an agent settings report, as the control plane's
// PutNodeAgentSettingsStatus and tenancy.NewAgentSettingsReport hold them.
const (
	maxAgentSettingsStatusBody       = 16 << 10
	maxAgentSettingsReportEntries    = 8
	maxAgentSettingReportValueBytes  = 1024
	maxAgentSettingReportDetailBytes = 256
)

// agentSettingsRevisionRe matches a settings revision: the hex SHA-256 the
// control plane computes, 64 lowercase hex characters.
var agentSettingsRevisionRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// The values an agent settings report entry may name, as the control
// plane's wire schema lists them. agentSettingKeys is in catalog order.
var (
	agentSettingKeys    = []string{"log_level", "heartbeat_interval", "reconcile_interval", "proxy", "uplink_choice", "discovery_enabled", "stun_servers", "ntp_servers"}
	agentSettingSources = []string{"default", "local", "control_plane"}
	agentSettingStates  = []string{"not_delivered", "applied", "pending_restart", "pinned", "refused", "invalid", "failed", "rolled_back"}
)

// agentSettingsStatusMalformedDetail is the detail of a body that does not
// decode as one report, the control plane's sentence: it names the members
// a report may carry and never quotes what the agent sent.
const agentSettingsStatusMalformedDetail = "request body is not a valid agent settings status report; " +
	"it is one JSON object carrying only revision, accepts and settings, " +
	"each entry carrying only key, source, state, value and detail"

// agentSettingsStatusBody is the mock's reading of an agent settings
// report: the members of api.AgentSettingsStatusRequest, with accepts and
// settings as pointers, as the control plane's decode target has them, so
// a required member that is missing or sent as null reads as missing.
type agentSettingsStatusBody struct {
	Revision *string                     `json:"revision"`
	Accepts  *bool                       `json:"accepts"`
	Settings *[]agentSettingsStatusEntry `json:"settings"`
}

// agentSettingsStatusEntry is one entry of an agent settings report. A
// value or detail sent as null reads as left out, and so does an empty
// detail, as the control plane reads them.
type agentSettingsStatusEntry struct {
	Key    string  `json:"key"`
	Source string  `json:"source"`
	State  string  `json:"state"`
	Value  *string `json:"value"`
	Detail *string `json:"detail"`
}

// handleAgentSettingsStatus handles PUT /v1/nodes/{id}/agent-settings-status,
// the node's report of what it did with the agent_settings block of its
// pull. It enforces the control plane's gates in its order: the path id
// (403 node_id_mismatch), the 16 KiB body cap (413
// agent_settings_status_body_too_large), the strict decode and the shape
// of each member (400 malformed_agent_settings_status), then the rules of
// the report (400 invalid_agent_settings_status, whose detail names the
// member and the rule and never the value). The 200 answer carries
// accepted_at and Cache-Control: no-store. The body is captured under
// agent-settings-status before it is judged, and the counter increments
// only on the 200. The mock keeps no report.
func (s *Server) handleAgentSettingsStatus(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("id") != mockNodeID {
		writeProblem(w, r, http.StatusForbidden, "node_id_mismatch", "resolved NSK Node id does not match URL path id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAgentSettingsStatusBody)
	data, err := s.captureBody("agent-settings-status", r)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "agent_settings_status_body_too_large",
				fmt.Sprintf("request body exceeds the %d-byte agent settings status cap", maxAgentSettingsStatusBody))
			return
		}
		writeProblem(w, r, http.StatusBadRequest, "malformed_agent_settings_status", agentSettingsStatusMalformedDetail)
		return
	}
	req, err := decodeAgentSettingsStatus(data)
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_agent_settings_status", agentSettingsStatusMalformedDetail)
		return
	}
	if detail := checkAgentSettingsStatusShape(req); detail != "" {
		writeProblem(w, r, http.StatusBadRequest, "malformed_agent_settings_status", detail)
		return
	}
	if detail := checkAgentSettingsStatusRules(req); detail != "" {
		writeProblem(w, r, http.StatusBadRequest, "invalid_agent_settings_status", detail)
		return
	}
	s.agentSettingsStatusCount.Add(1)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, api.AgentSettingsStatusResponse{AcceptedAt: time.Now().UTC()})
}

// decodeAgentSettingsStatus decodes exactly one report from data, refusing
// unknown members, in the entries too, a value of the wrong JSON type, an
// empty body and any data after the report.
func decodeAgentSettingsStatus(data []byte) (agentSettingsStatusBody, error) {
	var req agentSettingsStatusBody
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return agentSettingsStatusBody{}, err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return agentSettingsStatusBody{}, errors.New("data after the report")
	}
	return req, nil
}

// checkAgentSettingsStatusShape applies the rules the wire schema states
// for each member on its own, the control plane's
// malformed_agent_settings_status, and returns the detail of the first
// violation: accepts or settings missing or null, more than eight entries,
// and a key, source or state outside its values.
func checkAgentSettingsStatusShape(req agentSettingsStatusBody) string {
	if req.Accepts == nil {
		return "accepts is missing"
	}
	if req.Settings == nil {
		return "settings is missing"
	}
	if len(*req.Settings) > maxAgentSettingsReportEntries {
		return fmt.Sprintf("settings holds more than %d entries", maxAgentSettingsReportEntries)
	}
	for i, e := range *req.Settings {
		switch {
		case !slices.Contains(agentSettingKeys, e.Key):
			return fmt.Sprintf("settings[%d].key is not one of log_level, heartbeat_interval, reconcile_interval, proxy, uplink_choice, discovery_enabled, stun_servers and ntp_servers", i)
		case !slices.Contains(agentSettingSources, e.Source):
			return fmt.Sprintf("settings[%d].source is not one of default, local and control_plane", i)
		case !slices.Contains(agentSettingStates, e.State):
			return fmt.Sprintf("settings[%d].state is not one of not_delivered, applied, pending_restart, pinned, refused, invalid, failed and rolled_back", i)
		}
	}
	return ""
}

// checkAgentSettingsStatusRules applies the rules of the control plane's
// tenancy.NewAgentSettingsReport, in its order, to a report that passed
// checkAgentSettingsStatusShape, and returns "<member> <rule>" for the
// first one it breaks, such as "settings[0].source must be control_plane
// for applied". The detail never quotes a value.
func checkAgentSettingsStatusRules(req agentSettingsStatusBody) string {
	if req.Revision != nil && !agentSettingsRevisionRe.MatchString(*req.Revision) {
		return "revision must be 64 lowercase hex characters"
	}
	accepts := *req.Accepts
	entries := *req.Settings
	for i, e := range entries {
		if rule := checkAgentSettingsStatusEntry(e, accepts, entries[:i]); rule != "" {
			return fmt.Sprintf("settings[%d].%s", i, rule)
		}
	}
	return ""
}

// checkAgentSettingsStatusEntry checks one entry against the rules of
// tenancy.checkAgentSettingReportEntry; before holds the entries listed
// ahead of it. It returns "<member> <rule>" with the member relative to
// the entry, or "" when the entry keeps every rule.
func checkAgentSettingsStatusEntry(e agentSettingsStatusEntry, accepts bool, before []agentSettingsStatusEntry) string {
	switch {
	case slices.ContainsFunc(before, func(b agentSettingsStatusEntry) bool { return b.Key == e.Key }):
		return "key must not be listed twice"
	case e.State == "applied" && e.Source != "control_plane":
		return "source must be control_plane for applied"
	case e.State == "pinned" && e.Source != "local":
		return "source must be local for pinned"
	case e.State == "refused" && accepts:
		return "state must not be refused while accepts is true"
	case e.State == "applied" && !accepts:
		return "state must not be applied while accepts is false"
	}
	if e.Detail != nil && *e.Detail != "" {
		detail := *e.Detail
		switch {
		case e.State != "invalid" && e.State != "failed" && e.State != "rolled_back":
			return "detail is allowed only for invalid, failed and rolled_back"
		case len(detail) > maxAgentSettingReportDetailBytes:
			return fmt.Sprintf("detail must not exceed %d bytes", maxAgentSettingReportDetailBytes)
		case strings.ContainsFunc(detail, func(r rune) bool { return r < 0x20 || r == 0x7f }):
			return "detail must not contain a control character"
		}
	}
	if e.Value != nil {
		if e.Key == "proxy" {
			return "value must be absent for proxy"
		}
		if len(*e.Value) > maxAgentSettingReportValueBytes {
			return fmt.Sprintf("value must not exceed %d bytes", maxAgentSettingReportValueBytes)
		}
		if rule := agentSettingReportValueRule(e.Key, *e.Value); rule != "" {
			return "value " + rule
		}
	}
	return ""
}

// agentSettingReportValueRule returns the rule value breaks for key, or ""
// when it parses: a log level is a level's name, an interval a Go duration
// of whole, positive seconds, discovery_enabled true or false,
// uplink_choice Node ids joined by commas, stun_servers host:port entries
// joined by commas, and ntp_servers host names or IP addresses joined by
// commas, each server in the control plane's canonical form (see
// canonicalSTUNServer and canonicalNTPServer). The control plane parses a
// Node id with uuid.Parse; the mock takes the canonical form of either
// case, the form plexd sends.
func agentSettingReportValueRule(key, value string) string {
	switch key {
	case "log_level":
		if !slices.Contains([]string{"debug", "info", "warn", "error"}, value) {
			return "must be one of debug, info, warn, error"
		}
	case "heartbeat_interval", "reconcile_interval":
		d, err := time.ParseDuration(value)
		if err != nil || d <= 0 || d%time.Second != 0 {
			return "must be a Go duration of whole, positive seconds"
		}
	case "discovery_enabled":
		if value != "true" && value != "false" {
			return "must be true or false"
		}
	case "uplink_choice":
		for part := range strings.SplitSeq(value, ",") {
			if !uuidRe.MatchString(part) {
				return "must be Node ids joined by commas"
			}
		}
	case "stun_servers":
		for part := range strings.SplitSeq(value, ",") {
			if !canonicalSTUNServer(part) {
				return "must be host:port entries joined by commas"
			}
		}
	case "ntp_servers":
		for part := range strings.SplitSeq(value, ",") {
			if !canonicalNTPServer(part) {
				return "must be host names or IP addresses joined by commas"
			}
		}
	}
	return ""
}

// serverLabelRe is one label of a STUN or NTP server's host name, the
// control plane's DNS label pattern.
var serverLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// canonicalSTUNServer reports whether s is a STUN server the control
// plane's ParseAgentStunServer returns unchanged (plexsphere
// internal/identity/tenancy/agent_settings.go at f87b3355): host:port with
// a port of digits from 1 to 65535 without a leading zero, and a host that
// canonicalServerHost accepts, an IPv6 address in brackets. The mock writes
// the rule itself rather than importing plexd's, so it checks plexd.
func canonicalSTUNServer(s string) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil || port == "" || port[0] == '0' || strings.Trim(port, "0123456789") != "" {
		return false
	}
	if n, err := strconv.Atoi(port); err != nil || n > 65535 {
		return false
	}
	return canonicalServerHost(host) && net.JoinHostPort(host, port) == s
}

// canonicalNTPServer reports whether s is an NTP server the control plane's
// ParseAgentNtpServer returns unchanged (plexsphere
// internal/identity/tenancy/agent_settings.go at b6d56881): a host that
// canonicalServerHost accepts, without a port and without brackets, or an
// IPv4 link-local address such as 169.254.169.123, Amazon's time service.
// The mock writes this rule itself too, as canonicalSTUNServer explains.
func canonicalNTPServer(s string) bool {
	if addr, err := netip.ParseAddr(s); err == nil && addr.Is4() && addr.IsLinkLocalUnicast() {
		return true
	}
	return canonicalServerHost(s)
}

// canonicalServerHost reports whether host is a STUN or NTP server's host as
// the control plane writes it: an IP address that is not unspecified,
// loopback, multicast or link-local, carries no zone and is written in its
// canonical text form, or a lowercase DNS name of at most 253 bytes whose
// last label is not all digits. An IPv4-mapped address is judged by the
// address it maps.
func canonicalServerHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		u := addr.Unmap()
		return addr.Zone() == "" && !u.IsUnspecified() && !u.IsLoopback() && !u.IsMulticast() &&
			!u.IsLinkLocalUnicast() && addr.String() == host
	}
	if len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !serverLabelRe.MatchString(label) {
			return false
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// proxyPasswordAADPrefix is the contract's additional data tag of a proxy
// password envelope: the additional data is
// <prefix><caller>|<password_id>.
const proxyPasswordAADPrefix = "plexsphere/tenancy/agent-proxy-password/v1|"

// proxyPassword is one password POST /test/configure-proxy-passwords
// configured.
type proxyPassword struct {
	password    string
	unavailable bool
}

// handleProxyPassword handles
// GET /v1/nodes/{id}/proxy-passwords/{password_id}. It serves a configured
// password the way the control plane does: sealed with AES-256-GCM under
// the node's NSK with the contract's additional data, as an octet-stream
// body with Cache-Control: no-store. A path id other than the registered
// node is 403 node_id_mismatch, an id POST /test/configure-proxy-passwords
// did not configure is 404 proxy_password_not_found, and one configured as
// unavailable is 503 proxy_password_unavailable. The counter increments
// only on a 200.
//
// The mock serves every configured id. The control plane serves only the
// password of the proxy now effective for the node, the one the pull's
// agent_settings block names, and answers every other id with the same
// 404.
func (s *Server) handleProxyPassword(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	if nodeID != mockNodeID {
		writeProblem(w, r, http.StatusForbidden, "node_id_mismatch", "resolved NSK Node id does not match URL path id")
		return
	}
	passwordID := strings.ToLower(r.PathValue("password_id"))
	s.proxyPasswordsMu.RLock()
	pw, ok := s.proxyPasswords[passwordID]
	s.proxyPasswordsMu.RUnlock()
	if !ok {
		writeProblem(w, r, http.StatusNotFound, "proxy_password_not_found",
			"the control plane serves no proxy password with this id to the calling Node")
		return
	}
	if pw.unavailable {
		writeProblem(w, r, http.StatusServiceUnavailable, "proxy_password_unavailable",
			"failure armed by POST /test/configure-proxy-passwords")
		return
	}
	aad := proxyPasswordAADPrefix + nodeID + "|" + passwordID
	envelope := sealEdgePSK(s.nsk, []byte(pw.password), []byte(aad))
	s.proxyPasswordCount.Add(1)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(envelope); err != nil {
		slog.Error("handleProxyPassword: write failed", "error", err)
	}
}

// proxyPasswordConfig is one entry of POST /test/configure-proxy-passwords.
type proxyPasswordConfig struct {
	PasswordID  string `json:"password_id"`
	Password    string `json:"password"`
	Unavailable bool   `json:"unavailable"`
}

// handleConfigureProxyPasswords handles POST /test/configure-proxy-passwords.
// From {"passwords":[...]} it replaces the whole set of proxy passwords the
// fetch serves, so {"passwords":[]} serves none. It answers 204.
//
// Decoding is strict. An unknown field, a password_id that is not a
// lowercase UUID, an id configured twice, or a password that is not 1 to
// 256 bytes (unless the entry is unavailable, whose password is never
// served) is a 400 and changes nothing.
func (s *Server) handleConfigureProxyPasswords(w http.ResponseWriter, r *http.Request) {
	data, err := s.captureBody("configure_proxy_passwords", r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	var body struct {
		Passwords []proxyPasswordConfig `json:"passwords"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	passwords := make(map[string]proxyPassword, len(body.Passwords))
	for i, p := range body.Passwords {
		if err := checkProxyPasswordConfig(p); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("passwords[%d]: %v", i, err)})
			return
		}
		if _, dup := passwords[p.PasswordID]; dup {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("passwords[%d]: password %s is configured twice", i, p.PasswordID)})
			return
		}
		passwords[p.PasswordID] = proxyPassword{password: p.Password, unavailable: p.Unavailable}
	}
	s.proxyPasswordsMu.Lock()
	s.proxyPasswords = passwords
	s.proxyPasswordsMu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// checkProxyPasswordConfig checks one entry of
// POST /test/configure-proxy-passwords against what plexd opens: an
// envelope of a 1 to 256 byte password.
func checkProxyPasswordConfig(p proxyPasswordConfig) error {
	if !uuidRe.MatchString(p.PasswordID) || p.PasswordID != strings.ToLower(p.PasswordID) {
		return fmt.Errorf("password_id %q is not a lowercase UUID", p.PasswordID)
	}
	if p.Unavailable {
		return nil
	}
	if n := len(p.Password); n < 1 || n > 256 {
		return fmt.Errorf("password is %d bytes, want 1 to 256", n)
	}
	return nil
}

// maxTimeServerStatusBody is the contract's 4 KiB cap on a time server
// status report, the mock's own copy of the number.
const maxTimeServerStatusBody = 4096

// timeServerStates are the states a time server status report may name, the
// mock's own copy of the contract's list.
var timeServerStates = []string{"opted_out", "no_ntp_servers", "bind_failed", "unsynchronised", "serving"}

// timeServerStatusDecodeDetail is the detail of a body that does not decode
// as one report, the control plane's sentence.
const timeServerStatusDecodeDetail = "request body is not a valid time server status report; " +
	"it is one JSON object carrying only state"

// handleTimeServerStatus handles PUT /v1/nodes/{id}/time-server-status, a
// marked node's report of whether it serves time. It enforces the control
// plane's gates in its order: the path id (403 node_id_mismatch), the 4 KiB
// body cap (413 time_server_status_body_too_large), the strict decode of
// decodeTimeServerStatus and then the state, both of which refuse with 400
// malformed_time_server_status. The 200 answer carries accepted_at, and
// every answer Cache-Control: no-store. The body is captured under
// time-server-status before it is judged, and the counter increments only on
// the 200. Like the control plane, the mock accepts the report of a node its
// pull does not mark.
func (s *Server) handleTimeServerStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.PathValue("id") != mockNodeID {
		writeProblem(w, r, http.StatusForbidden, "node_id_mismatch", "resolved NSK Node id does not match URL path id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTimeServerStatusBody)
	data, err := s.captureBody("time-server-status", r)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "time_server_status_body_too_large",
				fmt.Sprintf("request body exceeds the %d-byte time server status cap", maxTimeServerStatusBody))
			return
		}
		writeProblem(w, r, http.StatusBadRequest, "malformed_time_server_status", timeServerStatusDecodeDetail)
		return
	}
	state, err := decodeTimeServerStatus(data)
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_time_server_status", timeServerStatusDecodeDetail)
		return
	}
	if !slices.Contains(timeServerStates, state) {
		writeProblem(w, r, http.StatusBadRequest, "malformed_time_server_status",
			"state is missing or not one of opted_out, no_ntp_servers, bind_failed, unsynchronised and serving")
		return
	}
	s.timeServerStatusCount.Add(1)
	writeJSON(w, http.StatusOK, api.TimeServerStatusResponse{AcceptedAt: time.Now().UTC()})
}

// decodeTimeServerStatus decodes exactly one time server status report from
// data and returns its state. It refuses an unknown member, a value of the
// wrong JSON type, an empty body and any data after the report. A report
// whose state is missing or null, and a null body, give the empty state, as
// in the control plane's decode.
func decodeTimeServerStatus(data []byte) (string, error) {
	var req struct {
		State string `json:"state"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return "", err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return "", errors.New("data after the report")
	}
	return req.State, nil
}

// hookVersionKey names one published hook version: a hook name and a version
// number, the pair a hooks block entry lists and the fetch path carries.
type hookVersionKey struct {
	name    string
	version int
}

// publishedHookVersion is one version POST /test/configure-hook-versions
// configured, held the way the fetch serves it. The id and issued_at are fixed
// when the version is configured, which stands for the moment the control
// plane publishes it. The envelope is signed only when served, as the control
// plane's fetch signs a version again under the Domain's active key, so a
// fetch after POST /test/rotate-signing-key names the key the next pull hands
// out.
type publishedHookVersion struct {
	id       string
	issuedAt time.Time
	payload  json.RawMessage
	// scriptBase64 is the script as served. For tamper "script" it is one byte
	// longer than the script the payload's checksum covers.
	scriptBase64 string
	// flipSignature is set for tamper "signature": the fetch flips one bit of
	// the signature it made.
	flipSignature bool
}

// The tamper modes of a configured hook version. Each spoils one check a node
// makes before it installs a version, so a test can prove the node makes it.
const (
	hookTamperScript    = "script"
	hookTamperSignature = "signature"
)

// handleHookVersion handles GET /v1/nodes/{id}/hooks/{name}/versions/{version},
// the fetch of one published hook version, behind the NSK bearer gate every
// node route sits behind. A path id other than the registered node is 403
// node_id_mismatch. A pair that the state fixture's hooks block does not list,
// or that POST /test/configure-hook-versions did not configure, is 404
// hook_not_assigned, as is a version segment that is not the plain decimal of
// a version, because no block can list one. While the configured fail_next
// lasts, a fetch that gets past those answers is 503 signing_unavailable; the
// CompareAndSwap decrement keeps the "exactly N" guarantee under concurrent
// fetches, and a refused fetch spends no count.
//
// Otherwise the answer is the contract's NodeHookVersion: a hook_version
// envelope signed now with the mock's current key, and the script in standard
// base64. hook_fetch_count counts only that 200.
func (s *Server) handleHookVersion(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("id") != mockNodeID {
		writeProblem(w, r, http.StatusForbidden, "node_id_mismatch", "resolved NSK Node id does not match URL path id.")
		return
	}

	name, rawVersion := r.PathValue("name"), r.PathValue("version")
	version, err := strconv.Atoi(rawVersion)
	s.hookVersionsMu.RLock()
	published, configured := s.hookVersions[hookVersionKey{name: name, version: version}]
	s.hookVersionsMu.RUnlock()
	if err != nil || strconv.Itoa(version) != rawVersion || !configured || !s.hookAssigned(name, version) {
		writeProblem(w, r, http.StatusNotFound, "hook_not_assigned", "the node's desired set does not list this version of this hook.")
		return
	}

	for {
		n := s.hookVersionFailNext.Load()
		if n <= 0 {
			break
		}
		if s.hookVersionFailNext.CompareAndSwap(n, n-1) {
			writeProblem(w, r, http.StatusServiceUnavailable, "signing_unavailable", "failure armed by POST /test/configure-hook-versions")
			return
		}
	}

	envelope := api.Envelope{
		ID:       published.id,
		Type:     api.HookVersionEnvelopeType,
		IssuedAt: published.issuedAt,
		Payload:  published.payload,
	}
	if err := s.signEnvelope(&envelope); err != nil {
		writeProblem(w, r, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	if published.flipSignature {
		sig, err := base64.StdEncoding.DecodeString(envelope.Signature)
		if err != nil {
			writeProblem(w, r, http.StatusInternalServerError, "internal", "decode the mock's own signature: "+err.Error())
			return
		}
		sig[0] ^= 0x01
		envelope.Signature = base64.StdEncoding.EncodeToString(sig)
	}

	s.hookFetchCount.Add(1)
	writeJSON(w, http.StatusOK, api.NodeHookVersion{Envelope: envelope, ScriptBase64: published.scriptBase64})
}

// hookAssigned reports whether the state fixture's hooks block lists the given
// version of the hook name, the control plane's test of whether a rollout
// reaches the node. A null block lists nothing.
func (s *Server) hookAssigned(name string, version int) bool {
	s.stateFixtureMu.RLock()
	defer s.stateFixtureMu.RUnlock()
	if s.stateFixture.Hooks == nil {
		return false
	}
	for _, h := range *s.stateFixture.Hooks {
		if h.Name == name && h.Version == version {
			return true
		}
	}
	return false
}

// mockSecretKID is the fixture key id served in the X-Plexsphere-Secret-KID
// header of every secret envelope.
const mockSecretKID = "e2e-nsk-kid-1"

// secretKeyRe is a mock-local copy of the control-plane secret name grammar.
// A name outside it is a 404 secret_not_found.
var secretKeyRe = regexp.MustCompile("^[a-z][a-z0-9_-]{0,62}$")

// namedSecret is one Secret POST /test/configure-secrets configured: the one
// version the fetch serves and the plaintext it seals under the NSK.
type namedSecret struct {
	version int64
	value   string
}

// namedSecretConfig is one entry of the secrets member of
// POST /test/configure-secrets.
type namedSecretConfig struct {
	Name    string `json:"name"`
	Version int64  `json:"version"`
	Value   string `json:"value"`
}

// reportKeyRe is a mock-local copy of the control-plane per-key report grammar:
// a lowercase-leading key of 1..128 chars over [a-z0-9._-]. A key outside it is
// a 400 invalid_report.
var reportKeyRe = regexp.MustCompile("^[a-z][a-z0-9._-]{0,127}$")

// handlePutStateReport handles PUT /v1/nodes/{id}/state/reports/{key}. It
// validates the key against reportKeyRe, strict-decodes the per-key wire body,
// caps the value at 4 KiB, and upserts the entry into both mirrored reports
// buckets. Success is a 200 acknowledgement.
func (s *Server) handlePutStateReport(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if !reportKeyRe.MatchString(key) {
		writeProblem(w, r, http.StatusBadRequest, "invalid_report", "report key is outside the accepted grammar")
		return
	}

	data, err := s.captureBody("report", r)
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_report", "invalid request body")
		return
	}
	var req api.NodeStateReportRequest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_report", "report body is malformed")
		return
	}
	if len(req.Value) > 4096 {
		writeProblem(w, r, http.StatusBadRequest, "invalid_report", "report value exceeds the 4096-byte ceiling")
		return
	}

	s.upsertReport(api.StateEntry{Key: key, Value: req.Value, WorkloadTag: req.WorkloadTag})
	s.reportPutCount.Add(1)
	writeJSON(w, http.StatusOK, api.NodeStateReportResponse{AcceptedAt: time.Now().UTC(), Key: key})
}

// handleDeleteStateReport handles DELETE /v1/nodes/{id}/state/reports/{key}. It
// validates the key, removes the entry from both mirrored reports buckets, and
// responds 204; a key with no stored report is a 404 report_not_found.
func (s *Server) handleDeleteStateReport(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if !reportKeyRe.MatchString(key) {
		writeProblem(w, r, http.StatusBadRequest, "invalid_report", "report key is outside the accepted grammar")
		return
	}
	if !s.deleteReport(key) {
		writeProblem(w, r, http.StatusNotFound, "report_not_found", "no report exists for this key")
		return
	}
	s.reportDeleteCount.Add(1)
	w.WriteHeader(http.StatusNoContent)
}

// upsertReport inserts or replaces entry in both mirrored reports buckets
// (State.Reports and Reports.Reports) of the stored fixture, keeping each bucket
// sorted by key ascending. Report writes are copy-on-write — each mutated block
// is rebuilt behind a fresh pointer — so a concurrent state read (which aliases
// the previous block through GetState) never observes a half-written slice.
func (s *Server) upsertReport(entry api.StateEntry) {
	s.stateFixtureMu.Lock()
	defer s.stateFixtureMu.Unlock()
	s.stateFixture.State = upsertReportBlock(s.stateFixture.State, entry)
	s.stateFixture.Reports = upsertReportBlock(s.stateFixture.Reports, entry)
}

// upsertReportBlock returns a copy of block with entry upserted into a freshly
// allocated, key-ascending reports bucket. A nil block is initialized.
func upsertReportBlock(block *api.NodeStateBlock, entry api.StateEntry) *api.NodeStateBlock {
	nb := api.NodeStateBlock{Metadata: []api.StateEntry{}, Data: []api.StateEntry{}, Reports: []api.StateEntry{}}
	if block != nil {
		nb = *block
	}
	reports := make([]api.StateEntry, 0, len(nb.Reports)+1)
	replaced := false
	for _, e := range nb.Reports {
		if e.Key == entry.Key {
			reports = append(reports, entry)
			replaced = true
			continue
		}
		reports = append(reports, e)
	}
	if !replaced {
		reports = append(reports, entry)
	}
	sort.Slice(reports, func(i, j int) bool { return reports[i].Key < reports[j].Key })
	nb.Reports = reports
	return &nb
}

// deleteReport removes the entry under key from both mirrored reports buckets of
// the stored fixture, copy-on-write. It reports whether a matching entry existed.
func (s *Server) deleteReport(key string) bool {
	s.stateFixtureMu.Lock()
	defer s.stateFixtureMu.Unlock()
	newState, foundState := deleteReportBlock(s.stateFixture.State, key)
	newReports, foundReports := deleteReportBlock(s.stateFixture.Reports, key)
	if !foundState && !foundReports {
		return false
	}
	s.stateFixture.State = newState
	s.stateFixture.Reports = newReports
	return true
}

// deleteReportBlock returns a copy of block with the entry under key removed from
// a freshly allocated reports bucket, plus whether it existed. A nil block is
// returned unchanged.
func deleteReportBlock(block *api.NodeStateBlock, key string) (*api.NodeStateBlock, bool) {
	if block == nil {
		return block, false
	}
	nb := *block
	reports := make([]api.StateEntry, 0, len(nb.Reports))
	found := false
	for _, e := range nb.Reports {
		if e.Key == key {
			found = true
			continue
		}
		reports = append(reports, e)
	}
	nb.Reports = reports
	return &nb, found
}

// execUpload records a one-time presigned output upload minted by a declaring
// execution callback. key is the object key ("exec-output/{eid}"), declared is
// the byte ceiling the PUT accepts, received flips once the bytes land, and
// data holds the uploaded bytes for the terminal callback's sha256 check.
type execUpload struct {
	key      string
	declared int64
	received bool
	data     []byte
}

// nodeReportableStatus reports whether status is one of the five statuses a node
// may report on an execution callback.
func nodeReportableStatus(status string) bool {
	switch status {
	case api.ExecutionStatusAck, api.ExecutionStatusStarted,
		api.ExecutionStatusSucceeded, api.ExecutionStatusFailed, api.ExecutionStatusCancelled:
		return true
	default:
		return false
	}
}

// terminalExecStatus reports whether status is a terminal execution status.
func terminalExecStatus(status string) bool {
	switch status {
	case api.ExecutionStatusSucceeded, api.ExecutionStatusFailed, api.ExecutionStatusCancelled:
		return true
	default:
		return false
	}
}

// legalExecTransition reports whether advancing an execution from its current
// state (cur, with exists=false when the id has never been seen) to next is a
// legal non-terminal transition. Terminal current states are rejected by the
// caller before this is reached. The roster is closed and mirrors the control
// plane: an unseen id accepts only ack, ack advances only to started, and a
// terminal status is reachable only from started — ack→failed and ack→cancelled
// are refused. A started→started self-repeat is legal only when the callback
// declares an output size, which the node knows only once the run has finished.
func legalExecTransition(cur string, exists bool, next string, declaredBytes int64) bool {
	if !exists {
		return next == api.ExecutionStatusAck
	}
	switch cur {
	case api.ExecutionStatusAck:
		return next == api.ExecutionStatusStarted
	case api.ExecutionStatusStarted:
		switch next {
		case api.ExecutionStatusSucceeded, api.ExecutionStatusFailed, api.ExecutionStatusCancelled:
			return true
		case api.ExecutionStatusStarted:
			return declaredBytes > 0
		}
	}
	return false
}

// handleExecutionCallback handles POST /v1/nodes/{id}/executions/{eid}, the v1
// execution status callback. It enforces the node-id guard, a 64 KiB body cap,
// strict decoding to the five node-reportable statuses, the 16 KiB inline
// output ceiling, and the execution state machine — ack, then started, then one
// terminal status — with its 409 taxonomy (execution_already_terminal for a
// callback past a terminal state, invalid_state_transition for any other
// illegal jump, including a terminal that skips started). A started callback that
// declares an over-ceiling output mints a one-time presigned upload URL; a
// terminal callback carrying an object_key is verified against the uploaded
// bytes. Every 200 carries the new status so the client can decode the body.
func (s *Server) handleExecutionCallback(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("id") != mockNodeID {
		writeProblem(w, r, http.StatusForbidden, "nsk_node_mismatch", "node id does not match this node's identity")
		return
	}
	eid := r.PathValue("eid")

	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	data, err := s.captureBody("execution_callback", r)
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_execution_callback", "invalid request body")
		return
	}

	var req api.ExecutionCallbackRequest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_execution_callback", "execution callback body is malformed")
		return
	}
	if !nodeReportableStatus(req.Status) {
		writeProblem(w, r, http.StatusBadRequest, "malformed_execution_callback", "status is outside the node-reportable set")
		return
	}

	// Inline output must base64-decode and stay within the 16 KiB ceiling. This
	// precedes the state machine: an over-ceiling inline is a 413 regardless of
	// whether the transition would otherwise be legal.
	if req.Output != nil && req.Output.Inline != "" {
		decoded, decErr := base64.StdEncoding.DecodeString(req.Output.Inline)
		if decErr != nil {
			writeProblem(w, r, http.StatusBadRequest, "malformed_execution_callback", "inline output is not valid base64")
			return
		}
		if len(decoded) > 16384 {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "inline_output_too_large", "inline output exceeds the 16 KiB ceiling")
			return
		}
	}

	s.execMu.Lock()
	defer s.execMu.Unlock()

	cur, exists := s.execStates[eid]
	if exists && terminalExecStatus(cur) {
		writeProblem(w, r, http.StatusConflict, "execution_already_terminal", "execution has already reached a terminal state")
		return
	}
	if !legalExecTransition(cur, exists, req.Status, req.DeclaredOutputBytes) {
		writeProblem(w, r, http.StatusConflict, "invalid_state_transition", "illegal execution state transition")
		return
	}

	resp := api.ExecutionCallbackResponse{Status: req.Status}
	switch {
	case req.Status == api.ExecutionStatusStarted && req.DeclaredOutputBytes > 0:
		// Declaring callback: mint a one-time presigned upload. The URL path is
		// the object key, which the node echoes back on the terminal callback.
		s.execTokenCounter++
		token := fmt.Sprintf("exec-upload-%04d", s.execTokenCounter)
		s.execUploads[token] = &execUpload{key: "exec-output/" + eid, declared: req.DeclaredOutputBytes}
		resp.OutputUploadURL = "http://" + r.Host + "/exec-output/" + eid + "?token=" + token
	case req.Output != nil && req.Output.ObjectKey != "":
		// Terminal callback referencing an uploaded output: the upload must exist,
		// have been received, and hash to the declared sha256.
		up := s.findExecUpload(req.Output.ObjectKey)
		if up == nil || !up.received {
			writeProblem(w, r, http.StatusBadRequest, "malformed_execution_callback", "output object_key does not match a received upload")
			return
		}
		sum := sha256.Sum256(up.data)
		if hex.EncodeToString(sum[:]) != req.Output.SHA256 {
			writeProblem(w, r, http.StatusBadRequest, "malformed_execution_callback", "output sha256 does not match the uploaded bytes")
			return
		}
	}

	s.execStates[eid] = req.Status
	s.executionCallbackCount.Add(1)
	writeJSON(w, http.StatusOK, resp)
}

// findExecUpload returns the pending upload whose object key matches key, or nil.
// Callers must hold execMu.
func (s *Server) findExecUpload(key string) *execUpload {
	for _, up := range s.execUploads {
		if up.key == key {
			return up
		}
	}
	return nil
}

// handleExecOutputUpload handles PUT /exec-output/{eid}, the one-time presigned
// output upload minted by a declaring execution callback. The token identifies
// the upload; its recorded key must match the path, it must be unused, and the
// body must fit within the declared size.
func (s *Server) handleExecOutputUpload(w http.ResponseWriter, r *http.Request) {
	eid := r.PathValue("eid")
	token := r.URL.Query().Get("token")

	s.execMu.Lock()
	up, ok := s.execUploads[token]
	if !ok || up.key != "exec-output/"+eid {
		s.execMu.Unlock()
		writeProblem(w, r, http.StatusNotFound, "", "no presigned upload for this token")
		return
	}
	if up.received {
		s.execMu.Unlock()
		writeProblem(w, r, http.StatusConflict, "", "presigned upload URL has already been used")
		return
	}
	declared := up.declared
	s.execMu.Unlock()

	r.Body = http.MaxBytesReader(w, r.Body, declared)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "", "upload body exceeds the declared size")
			return
		}
		writeProblem(w, r, http.StatusBadRequest, "", "invalid upload body")
		return
	}

	s.execMu.Lock()
	up.data = data
	up.received = true
	s.execMu.Unlock()

	s.executionUploadCount.Add(1)
	w.WriteHeader(http.StatusOK)
}

// ingestEncodingSupported reports whether enc is a Content-Encoding the platform
// ingest endpoints accept: empty, identity, or gzip.
func ingestEncodingSupported(enc string) bool {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "", "identity", "gzip":
		return true
	default:
		return false
	}
}

// checkIngestGates enforces the two header gates shared by the metrics, logs,
// and audit ingest endpoints, in order: a supported Content-Encoding (else 415
// ingest_encoding_unsupported) and a present, RFC 3339 X-Plexsphere-Sent-At
// (else 400 ingest_sent_at_invalid). It writes the problem response and returns
// false on the first failing gate.
func (s *Server) checkIngestGates(w http.ResponseWriter, r *http.Request) bool {
	if !ingestEncodingSupported(r.Header.Get("Content-Encoding")) {
		writeProblem(w, r, http.StatusUnsupportedMediaType, "ingest_encoding_unsupported", "Content-Encoding is not supported")
		return false
	}
	sentAt := r.Header.Get("X-Plexsphere-Sent-At")
	if sentAt == "" {
		writeProblem(w, r, http.StatusBadRequest, "ingest_sent_at_invalid", "X-Plexsphere-Sent-At is required")
		return false
	}
	if _, err := time.Parse(time.RFC3339, sentAt); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "ingest_sent_at_invalid", "X-Plexsphere-Sent-At is not an RFC 3339 timestamp")
		return false
	}
	return true
}

// wireMetricGroup reports whether g is inside the closed metric-group enum.
func wireMetricGroup(g string) bool {
	switch g {
	case api.MetricGroupNodeResources, api.MetricGroupTunnelHealth,
		api.MetricGroupPeerLatency, api.MetricGroupAgentStats:
		return true
	default:
		return false
	}
}

// validLogSeverity reports whether sev is inside the closed log-severity enum.
func validLogSeverity(sev string) bool {
	switch sev {
	case "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug":
		return true
	default:
		return false
	}
}

// validAuditSource reports whether src is inside the closed audit-source enum.
// validAuditSource reports whether src is in the audit ingest contract's closed
// set. The set is exactly `auditd` and `k8s`; the fixture used to also admit
// `plexd`, which the contract has never defined, so a batch the real control
// plane refuses whole with 400 ingest_batch_malformed was accepted here.
func validAuditSource(src string) bool {
	switch src {
	case "auditd", "k8s":
		return true
	default:
		return false
	}
}

// handleMetrics handles POST /v1/nodes/{id}/metrics, the v1 metrics ingest. It
// enforces the shared ingest header gates, strict-decodes a non-empty JSON array
// of api.MetricSample, and validates each record's group, name, and timestamp.
// Success is a 202 ingest receipt whose records field is the batch length.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !s.checkIngestGates(w, r) {
		return
	}
	data, err := s.captureBody("metrics", r)
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "ingest_batch_malformed", "invalid request body")
		return
	}

	var batch []api.MetricSample
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&batch); err != nil || len(batch) == 0 {
		writeProblem(w, r, http.StatusBadRequest, "ingest_batch_malformed", "metrics batch is malformed or empty")
		return
	}
	for _, m := range batch {
		if !wireMetricGroup(m.Group) || m.Name == "" || m.Timestamp.IsZero() {
			writeProblem(w, r, http.StatusBadRequest, "ingest_batch_malformed", "metrics batch has an invalid record")
			return
		}
	}

	s.metricsCount.Add(1)
	writeJSON(w, http.StatusAccepted, api.IngestReceipt{AcceptedAt: time.Now().UTC(), Records: len(batch)})
}

// handleLogs handles POST /v1/nodes/{id}/logs, the v1 logs ingest. It enforces
// the shared ingest header gates, splits the NDJSON body on newlines skipping
// blank lines, strict-decodes each line into api.LogLine, and validates the
// severity, message, and timestamp. A batch with no non-blank lines is
// malformed. Success is a 202 receipt whose records field is the line count.
func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if !s.checkIngestGates(w, r) {
		return
	}
	data, err := s.captureBody("logs", r)
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "ingest_batch_malformed", "invalid request body")
		return
	}

	count := 0
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec api.LogLine
		dec := json.NewDecoder(strings.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rec); err != nil {
			writeProblem(w, r, http.StatusBadRequest, "ingest_batch_malformed", "logs batch has an undecodable line")
			return
		}
		if !validLogSeverity(rec.Severity) || rec.Message == "" || rec.Timestamp.IsZero() {
			writeProblem(w, r, http.StatusBadRequest, "ingest_batch_malformed", "logs batch has an invalid record")
			return
		}
		count++
	}
	if count == 0 {
		writeProblem(w, r, http.StatusBadRequest, "ingest_batch_malformed", "logs batch is empty")
		return
	}

	s.logsCount.Add(1)
	writeJSON(w, http.StatusAccepted, api.IngestReceipt{AcceptedAt: time.Now().UTC(), Records: count})
}

// handleAudit handles POST /v1/nodes/{id}/audit, the v1 audit ingest. It mirrors
// handleLogs: shared header gates, NDJSON split skipping blank lines, strict
// decode into api.AuditEvent, and validation of the source, action, outcome, and
// timestamp. Success is a 202 receipt whose records field is the line count.
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if !s.checkIngestGates(w, r) {
		return
	}
	data, err := s.captureBody("audit", r)
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "ingest_batch_malformed", "invalid request body")
		return
	}

	count := 0
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec api.AuditEvent
		dec := json.NewDecoder(strings.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rec); err != nil {
			writeProblem(w, r, http.StatusBadRequest, "ingest_batch_malformed", "audit batch has an undecodable line")
			return
		}
		if !validAuditSource(rec.Source) || rec.Action == "" || rec.Outcome == "" || rec.Timestamp.IsZero() {
			writeProblem(w, r, http.StatusBadRequest, "ingest_batch_malformed", "audit batch has an invalid record")
			return
		}
		count++
	}
	if count == 0 {
		writeProblem(w, r, http.StatusBadRequest, "ingest_batch_malformed", "audit batch is empty")
		return
	}

	s.auditCount.Add(1)
	writeJSON(w, http.StatusAccepted, api.IngestReceipt{AcceptedAt: time.Now().UTC(), Records: count})
}

// handleReleases handles GET /releases/{tag}/{asset}, playing the GitHub release
// channel the upgrade fetcher pulls from. Asset matching is arch-agnostic (CI
// runs amd64, Docker Desktop arm64): the asset must be plexd-linux-<arch> (the
// binary) or plexd-linux-<arch>.sigstore.json (the Sigstore bundle); anything
// else is a 404. Tag v9.9.9 serves the valid fixture bundle so verification
// succeeds; v9.9.8 serves a garbage non-JSON bundle so bundle parsing fails
// downstream; any other tag is a 404.
func (s *Server) handleReleases(w http.ResponseWriter, r *http.Request) {
	asset := r.PathValue("asset")
	if !strings.HasPrefix(asset, "plexd-linux-") {
		http.NotFound(w, r)
		return
	}
	isBundle := strings.HasSuffix(asset, ".sigstore.json")

	switch r.PathValue("tag") {
	case "v9.9.9":
		if isBundle {
			writeReleaseFixture(w, "testdata/fixture.sigstore.json", "application/json")
			return
		}
		writeReleaseFixture(w, "testdata/fixture.bin", "application/octet-stream")
	case "v9.9.8":
		if isBundle {
			// A garbage non-JSON bundle so the downstream Sigstore parse fails.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if _, err := w.Write([]byte("garbage not a bundle")); err != nil {
				slog.Error("handleReleases: write failed", "error", err)
			}
			return
		}
		writeReleaseFixture(w, "testdata/fixture.bin", "application/octet-stream")
	default:
		http.NotFound(w, r)
	}
}

// mirrorPlatforms are the platforms the control plane's plexd download
// mirror serves.
var mirrorPlatforms = []string{"linux-amd64", "linux-arm64", "linux-mipsle"}

// handlePlexdDownload handles GET /downloads/plexd/{asset}, playing the
// control plane's plexd download mirror that the state pull's plexd_release
// block names: fixture.bin for each platform the mirror serves, and the
// fixture's Sigstore bundle for <platform>.sigstore.json. Anything else is a
// 404 problem with code plexd_download_not_found. Each asset served counts
// on plexd_download_count.
func (s *Server) handlePlexdDownload(w http.ResponseWriter, r *http.Request) {
	asset := r.PathValue("asset")
	switch {
	case slices.Contains(mirrorPlatforms, asset):
		s.plexdDownloadCount.Add(1)
		writeReleaseFixture(w, "testdata/fixture.bin", "application/octet-stream")
	case slices.Contains(mirrorPlatforms, strings.TrimSuffix(asset, ".sigstore.json")):
		s.plexdDownloadCount.Add(1)
		writeReleaseFixture(w, "testdata/fixture.sigstore.json", "application/json")
	default:
		writeProblem(w, r, http.StatusNotFound, "plexd_download_not_found", "the mirror serves no such asset")
	}
}

// writeReleaseFixture serves an embedded release fixture with the given
// Content-Type. A read failure can only mean the embed directive drifted from
// the testdata files, so it is a 500.
func writeReleaseFixture(w http.ResponseWriter, name, contentType string) {
	data, err := releaseFixtures.ReadFile(name)
	if err != nil {
		slog.Error("handleReleases: read fixture failed", "name", name, "error", err)
		http.Error(w, "fixture unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(data); err != nil {
		slog.Error("handleReleases: write failed", "error", err)
	}
}

// maxDesktopStatusBody is the contract's 4 KiB cap on a desktop status report,
// the mock's own copy of the number.
const maxDesktopStatusBody = 4096

// handleDesktopStatus handles PUT /v1/nodes/{id}/desktop-status, the node's
// report of whether it serves desktop sessions, and in which modes. It enforces
// the control plane's gates in its order: the path id (403 node_id_mismatch),
// the 4 KiB body cap (413 desktop_status_body_too_large), the strict decode of
// decodeDesktopStatus (400 malformed_desktop_status_request) and the rules of
// checkDesktopStatus (400 invalid_desktop_status). The 200 answer carries
// accepted_at, and every answer Cache-Control: no-store. The body is captured
// under desktop-status before it is judged, and the counter increments only on
// the 200. The mock keeps no report, so it issues no session from one.
func (s *Server) handleDesktopStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.PathValue("id") != mockNodeID {
		writeProblem(w, r, http.StatusForbidden, "node_id_mismatch", "resolved NSK Node id does not match URL path id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxDesktopStatusBody)
	data, err := s.captureBody("desktop-status", r)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "desktop_status_body_too_large",
				fmt.Sprintf("request body exceeds the %d-byte desktop status cap", maxDesktopStatusBody))
			return
		}
		writeProblem(w, r, http.StatusBadRequest, "malformed_desktop_status_request", "invalid request body")
		return
	}
	req, err := decodeDesktopStatus(data)
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_desktop_status_request",
			"request body is not a valid desktop status report; it is one JSON object that carries only state and modes")
		return
	}
	if detail := checkDesktopStatus(req); detail != "" {
		writeProblem(w, r, http.StatusBadRequest, "invalid_desktop_status", detail)
		return
	}
	s.desktopStatusCount.Add(1)
	writeJSON(w, http.StatusOK, api.DesktopStatusResponse{AcceptedAt: time.Now().UTC()})
}

// desktopStatusBody is the mock's reading of a desktop status report. Both
// members are plain, as in the control plane's decode target: a missing or null
// state reads as the empty one, which checkDesktopStatus refuses, and a missing
// or null modes as no mode. So a report that leaves state out is invalid rather
// than malformed, unlike in the sibling reports.
type desktopStatusBody struct {
	State string   `json:"state"`
	Modes []string `json:"modes"`
}

// decodeDesktopStatus strict-decodes the body as exactly one desktop status
// report: a JSON object without unknown members, with nothing after it and no
// value of another JSON type.
func decodeDesktopStatus(data []byte) (*desktopStatusBody, error) {
	var req *desktopStatusBody
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, errors.New("the body is null, not a JSON object")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("the body carries data after the report")
	}
	return req, nil
}

// checkDesktopStatus applies the contract's rules to a decoded report and
// returns the detail of its refusal, which names the member at fault and never
// repeats a value, or "" when the report is valid. An enabled report lists at
// least one of the two modes, each at most once, and an opted-out one lists
// none.
func checkDesktopStatus(req *desktopStatusBody) string {
	switch req.State {
	case api.DesktopStateEnabled:
		const detail = "modes must list current_screen, new_desktop or both, each once: an enabled Node offers at least one desktop mode"
		if len(req.Modes) == 0 {
			return detail
		}
		for i, mode := range req.Modes {
			if !validDesktopMode(mode) || slices.Contains(req.Modes[:i], mode) {
				return detail
			}
		}
		return ""
	case api.DesktopStateOptedOut:
		if len(req.Modes) > 0 {
			return "modes must be empty or absent: an opted-out Node offers no desktop mode"
		}
		return ""
	default:
		return "state must be enabled or opted_out"
	}
}

// validDesktopMode reports whether mode is one of the two modes the contract
// defines for a desktop session.
func validDesktopMode(mode string) bool {
	return mode == api.DesktopModeCurrentScreen || mode == api.DesktopModeNewDesktop
}

// maxDesktopRelayStatusBody is the contract's 4 KiB cap on a desktop relay
// status report, the mock's own copy of the number.
const maxDesktopRelayStatusBody = 4096

// desktopRelayStatusDecodeDetail is the one detail of a report the strict
// decode refuses. It names no part of the body, which the decoder's own
// message can quote.
const desktopRelayStatusDecodeDetail = "request body is not a valid desktop relay status report; " +
	"it is one JSON object that carries only state, udp_port and tls, and its tls carries only host, port, state and reason"

// handleDesktopRelayStatus handles PUT /v1/nodes/{id}/desktop-relay-status,
// the bridge's report of whether it serves the desktop relay over UDP and,
// while its pull carries bridge.desktop_relay, over TLS. It enforces the
// control plane's gates in its order: the path id (403 node_id_mismatch), the
// 4 KiB body cap (413 desktop_relay_status_body_too_large), the strict decode
// of decodeDesktopRelayStatus (400 malformed_desktop_relay_status_request) and
// the rules of checkDesktopRelayStatus (400 invalid_desktop_relay_status). The
// 200 answer carries accepted_at, and every answer Cache-Control: no-store. The
// body is captured under desktop-relay-status before it is judged, and the
// counter increments only on the 200. The mock keeps no report, so no report
// changes the relay offer: that is what POST /test/configure-desktop-relays
// set.
func (s *Server) handleDesktopRelayStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.PathValue("id") != mockNodeID {
		writeProblem(w, r, http.StatusForbidden, "node_id_mismatch", "resolved NSK Node id does not match URL path id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxDesktopRelayStatusBody)
	data, err := s.captureBody("desktop-relay-status", r)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "desktop_relay_status_body_too_large",
				fmt.Sprintf("request body exceeds the %d-byte desktop relay status cap", maxDesktopRelayStatusBody))
			return
		}
		writeProblem(w, r, http.StatusBadRequest, "malformed_desktop_relay_status_request", "invalid request body")
		return
	}
	req, err := decodeDesktopRelayStatus(data)
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_desktop_relay_status_request", desktopRelayStatusDecodeDetail)
		return
	}
	if detail := checkDesktopRelayStatus(req); detail != "" {
		writeProblem(w, r, http.StatusBadRequest, "invalid_desktop_relay_status", detail)
		return
	}
	s.desktopRelayStatusCount.Add(1)
	writeJSON(w, http.StatusOK, api.DesktopRelayStatusResponse{AcceptedAt: time.Now().UTC()})
}

// desktopRelayStatusBody is the mock's reading of a desktop relay status
// report. Every member is a pointer, as in the control plane's decode target,
// so a member left out or sent as null is nil and reads as absent.
type desktopRelayStatusBody struct {
	State   *string                    `json:"state"`
	UDPPort *desktopRelayPort          `json:"udp_port"`
	TLS     *desktopRelayStatusTLSBody `json:"tls"`
}

// desktopRelayStatusTLSBody is the tls member of a desktopRelayStatusBody,
// its members pointers for the same reason.
type desktopRelayStatusTLSBody struct {
	Host   *string           `json:"host"`
	Port   *desktopRelayPort `json:"port"`
	State  *string           `json:"state"`
	Reason *string           `json:"reason"`
}

// desktopRelayPort is a port member of a desktop relay status report, decoded
// as the control plane decodes one: only a JSON integer literal decodes, so a
// string, a boolean, an object, an array, a fraction such as 3478.0 and an
// exponent such as 3e3 make the report malformed. Every integer decodes, one
// beyond the int64 range among them, and the rules refuse one outside
// 1..65535 as invalid. A member sent as null never reaches UnmarshalJSON:
// encoding/json leaves the pointer that holds it nil.
type desktopRelayPort struct {
	// inRange reports whether the integer lies in 1..65535.
	inRange bool
}

// UnmarshalJSON accepts a JSON integer literal and nothing else.
func (p *desktopRelayPort) UnmarshalJSON(data []byte) error {
	digits := strings.TrimPrefix(string(data), "-")
	if digits == "" || strings.Trim(digits, "0123456789") != "" {
		return errors.New("a port is a JSON integer literal")
	}
	n, err := strconv.ParseInt(string(data), 10, 64)
	p.inRange = err == nil && n >= 1 && n <= 65535
	return nil
}

// decodeDesktopRelayStatus strict-decodes the body as exactly one desktop
// relay status report: a JSON object without unknown members, at the top and
// inside tls, with members of the declared JSON types and nothing after it. A
// null body is refused too.
func decodeDesktopRelayStatus(data []byte) (*desktopRelayStatusBody, error) {
	var req *desktopRelayStatusBody
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, errors.New("the body is null, not a JSON object")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("the body carries data after the report")
	}
	return req, nil
}

// checkDesktopRelayStatus applies the contract's rules to a decoded report in
// the control plane's order and returns the detail of the first broken one,
// which names the member at fault and never repeats a value, or "" when the
// report is valid. A serving or bind_failed report carries a udp_port in
// 1..65535 and may carry tls; an opted-out one carries neither.
func checkDesktopRelayStatus(req *desktopRelayStatusBody) string {
	const states = "serving, bind_failed or opted_out"
	switch {
	case req.State == nil:
		return "state is required and must be " + states
	case *req.State == api.DesktopRelayOptedOut:
		switch {
		case req.UDPPort != nil:
			return "udp_port must be absent while state is opted_out"
		case req.TLS != nil:
			return "tls must be absent while state is opted_out"
		}
		return ""
	case *req.State != api.DesktopRelayServing && *req.State != api.DesktopRelayBindFailed:
		return "state must be " + states
	case req.UDPPort == nil:
		return "udp_port is required while state is serving or bind_failed"
	case !req.UDPPort.inRange:
		return "udp_port must lie in 1..65535"
	case req.TLS == nil:
		return ""
	}
	return checkDesktopRelayStatusTLS(req.TLS)
}

// checkDesktopRelayStatusTLS applies the rules of a report's tls member in
// the control plane's order: the three required members first, then the host,
// the port and the state, then the reason, which only certificate_not_ready
// carries and which is a token of the ingress status's reason grammar. It
// returns the detail of the first broken rule, or "".
func checkDesktopRelayStatusTLS(t *desktopRelayStatusTLSBody) string {
	const states = "serving, certificate_not_ready or bind_failed"
	switch {
	case t.Host == nil:
		return "tls.host is required"
	case t.Port == nil:
		return "tls.port is required"
	case t.State == nil:
		return "tls.state is required and must be " + states
	case !validDesktopRelayHost(*t.Host):
		return "tls.host must be an exact DNS host name of at most 253 bytes, without a wildcard or an empty label"
	case !t.Port.inRange:
		return "tls.port must lie in 1..65535"
	case *t.State != api.DesktopRelayTLSServing && *t.State != api.DesktopRelayTLSCertificateNotReady &&
		*t.State != api.DesktopRelayTLSBindFailed:
		return "tls.state must be " + states
	case t.Reason == nil:
		return ""
	case *t.State != api.DesktopRelayTLSCertificateNotReady:
		return "tls.reason must be absent unless tls.state is certificate_not_ready"
	case !api.ValidIngressReason(*t.Reason):
		return "tls.reason must match ^[a-z][a-z0-9_]{0,62}$"
	}
	return ""
}

// validDesktopRelayHost reports whether host is a tls.host the control plane
// takes, the mock's own copy of its rule: once surrounding white space is
// trimmed, 1 to 253 bytes of dot-separated labels of 1 to 63 letters, digits
// and hyphens, none of which starts or ends with a hyphen. So a wildcard, an
// empty label and a trailing dot are refused, while uppercase and a single
// label pass.
func validDesktopRelayHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" || len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// The relay offer's bounds, the mock's own copies of the contract's numbers:
// an offer names at most two bridges, and an entry carries at most three
// URLs.
const (
	maxDesktopRelayOffers = 2
	maxDesktopRelayURLs   = 3
)

// desktopRelayEntry is one bridge POST /test/configure-desktop-relays
// configured for the relay offer: its node id and its TURN URLs, as the offer
// hands them on.
type desktopRelayEntry struct {
	NodeID string   `json:"node_id"`
	URLs   []string `json:"urls"`
}

// desktopRelaysAnswer is an answer POST /test/configure-desktop-relays armed
// in place of the relay offer: the status and problem code, and how many more
// fetches it answers, 0 for every fetch until a configure call replaces or
// ends it.
type desktopRelaysAnswer struct {
	status    int
	code      string
	remaining int64
}

// handleDesktopRelays handles
// GET /v1/nodes/{id}/sessions/{sid}/desktop-relays, the relay offer of a
// desktop session: the bridges whose relay may carry its stream, each with its
// TURN URLs, the username and its own credential. Every answer carries
// Cache-Control: no-store, and every fetch the route answers counts on
// desktop_relays_fetch_count, so a suite counts the requests a node made.
//
// It answers in this order: a path id other than the registered node is
// 403 node_id_mismatch; an answer POST /test/configure-desktop-relays armed is
// written next and spends one of its fetches; the zero UUID is
// 400 invalid_session_id; a session id never configured, and one of a kind
// other than desktop, is 404 session_not_found, whether the session is live or
// not; a desktop session drained from the fixture or past its expires_at is
// 409 session_already_revoked. Otherwise the answer is
// {"relays":[...]}, never null, with one entry per configured bridge, none
// by default. Each entry carries the username
// "1:<expires_at>:<session id>:<the mock's node id>" and the credential
// desktopRelayCredential derives for it from the mock's NSK at that bridge, as
// the control plane derives it from the bridge's.
//
// DECISION: a session id that is no UUID is served like any other, because
// the desktop suite's existing sessions carry such ids and the session routes
// take them; only the zero UUID is refused. A bridge refuses the username of
// such a session, so a suite that streams through a relay names its session
// by a canonical lowercase UUID.
//
// The mock never logs an offer: the credential is a bearer secret until the
// session expires.
func (s *Server) handleDesktopRelays(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	s.desktopRelaysFetchCount.Add(1)
	if r.PathValue("id") != mockNodeID {
		writeProblem(w, r, http.StatusForbidden, "node_id_mismatch", "resolved NSK Node id does not match URL path id")
		return
	}
	entries, armed := s.takeDesktopRelays()
	if armed != nil {
		writeProblem(w, r, armed.status, armed.code, "POST /test/configure-desktop-relays armed this answer")
		return
	}
	sessionID := r.PathValue("sid")
	if sessionID == zeroUUID {
		writeProblem(w, r, http.StatusBadRequest, "invalid_session_id", "session id must not be the zero UUID")
		return
	}

	// An id never configured has no kind, so it fails the kind check too.
	entry, configured, _, registeredKind := s.resolveSession(sessionID)
	kind := registeredKind
	if configured {
		kind = entry.Kind
	}
	switch {
	case kind != api.SessionKindDesktop:
		writeProblem(w, r, http.StatusNotFound, "session_not_found", "no desktop session resolves for this node and session id")
		return
	case !configured || !entry.ExpiresAt.After(time.Now()):
		writeProblem(w, r, http.StatusConflict, "session_already_revoked", "the session has been revoked or has expired")
		return
	}

	username := desktopRelayUsername(entry.ExpiresAt, sessionID, mockNodeID)
	offer := api.DesktopRelayOfferResponse{Relays: make([]api.DesktopRelayOffer, 0, len(entries))}
	for _, bridge := range entries {
		credential, err := desktopRelayCredential(s.nsk, bridge.NodeID, username)
		if err != nil {
			// Unreachable: the configure route takes canonical node ids
			// alone. The error names no secret, but the detail stays fixed.
			writeProblem(w, r, http.StatusInternalServerError, "internal", "the mock could not derive a relay credential")
			return
		}
		offer.Relays = append(offer.Relays, api.DesktopRelayOffer{
			NodeID:     bridge.NodeID,
			URLs:       bridge.URLs,
			Username:   username,
			Credential: credential,
		})
	}
	writeJSON(w, http.StatusOK, offer)
}

// takeDesktopRelays returns the configured bridges and the answer armed in
// place of the offer, nil while none is, and spends one fetch of an answer
// armed for a number of them, all under one lock, so concurrent fetches draw
// exactly that many answers. The returned slice is never written again: a
// configure call replaces it whole.
func (s *Server) takeDesktopRelays() ([]desktopRelayEntry, *desktopRelaysAnswer) {
	s.desktopRelaysMu.Lock()
	defer s.desktopRelaysMu.Unlock()
	armed := s.desktopRelaysAnswer
	if armed == nil {
		return s.desktopRelays, nil
	}
	drawn := *armed
	if armed.remaining > 0 {
		armed.remaining--
		if armed.remaining == 0 {
			s.desktopRelaysAnswer = nil
		}
	}
	return s.desktopRelays, &drawn
}

// configureDesktopRelaysBody is the body of
// POST /test/configure-desktop-relays. Its members are pointers, so the
// handler tells the three bodies it takes apart.
type configureDesktopRelaysBody struct {
	Relays *[]desktopRelayEntry `json:"relays"`
	Status *int                 `json:"status"`
	Code   *string              `json:"code"`
	Times  *int64               `json:"times"`
}

// handleConfigureDesktopRelays handles POST /test/configure-desktop-relays,
// which sets what the relay offer route answers. It takes one of three
// bodies and answers 204:
//
//   - {"relays":[{"node_id","urls"}]} replaces the bridges the offer names, at
//     most two, each a canonical lowercase UUID other than the zero UUID and
//     the mock's own node, none twice, with 1 to 3 URLs that start with turn:
//     or turns:. An armed answer stays armed.
//   - {"status","code","times"?} arms an answer in place of the offer: a status
//     of 400 to 599 and a non-empty problem code, for the next times fetches,
//     or for every fetch when times is 0 or left out, until the next call. The
//     bridges stay configured and are offered again once the answer is spent.
//   - {} ends an armed answer and offers no bridge again, the default.
//
// Decoding is strict: an unknown member, a member sent as null, data after
// the body, a body that mixes relays with an armed answer, and every value
// outside the rules above are a 400 that changes nothing.
func (s *Server) handleConfigureDesktopRelays(w http.ResponseWriter, r *http.Request) {
	data, err := s.captureBody("configure_desktop_relays", r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	body, err := decodeConfigureDesktopRelays(data)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	armsAnAnswer := body.Status != nil || body.Code != nil || body.Times != nil
	switch {
	case body.Relays != nil && armsAnAnswer:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "relays and an armed answer are two bodies; send them one at a time"})
		return
	case body.Relays != nil:
		if err := checkDesktopRelayEntries(*body.Relays); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.desktopRelaysMu.Lock()
		s.desktopRelays = *body.Relays
		s.desktopRelaysMu.Unlock()
	case armsAnAnswer:
		switch {
		case body.Status == nil || *body.Status < 400 || *body.Status > 599:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "status must be between 400 and 599"})
			return
		case body.Code == nil || *body.Code == "":
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "code is required beside status"})
			return
		case body.Times != nil && *body.Times < 0:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "times must be 0, for every fetch, or more"})
			return
		}
		armed := &desktopRelaysAnswer{status: *body.Status, code: *body.Code}
		if body.Times != nil {
			armed.remaining = *body.Times
		}
		s.desktopRelaysMu.Lock()
		s.desktopRelaysAnswer = armed
		s.desktopRelaysMu.Unlock()
	default:
		s.desktopRelaysMu.Lock()
		s.desktopRelays, s.desktopRelaysAnswer = nil, nil
		s.desktopRelaysMu.Unlock()
	}
	w.WriteHeader(http.StatusNoContent)
}

// decodeConfigureDesktopRelays strict-decodes the body of
// POST /test/configure-desktop-relays: one JSON object without unknown
// members, without a member sent as null and with nothing after it.
// encoding/json reads a null member as one left out, so the members are read
// once more as raw values to refuse one.
func decodeConfigureDesktopRelays(data []byte) (*configureDesktopRelaysBody, error) {
	var body *configureDesktopRelaysBody
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || body == nil {
		return nil, errors.New("invalid request body")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("invalid request body: data after the object")
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return nil, errors.New("invalid request body")
	}
	for _, raw := range members {
		if string(raw) == "null" {
			return nil, errors.New("invalid request body: a member is null")
		}
	}
	return body, nil
}

// checkDesktopRelayEntries checks the bridges of a relays body against the
// offer the contract allows: at most two, each named by a canonical lowercase
// UUID that is not the mock's own node and that no other entry repeats, each
// with 1 to 3 TURN URLs.
func checkDesktopRelayEntries(entries []desktopRelayEntry) error {
	if len(entries) > maxDesktopRelayOffers {
		return fmt.Errorf("relays holds %d entries, want at most %d", len(entries), maxDesktopRelayOffers)
	}
	for i, e := range entries {
		switch {
		case !validLowercaseUUID(e.NodeID):
			return fmt.Errorf("relays[%d].node_id %q is not a canonical lowercase UUID other than the zero UUID", i, e.NodeID)
		case e.NodeID == mockNodeID:
			return fmt.Errorf("relays[%d].node_id names the mock's own node, which relays nothing to itself", i)
		case slices.ContainsFunc(entries[:i], func(o desktopRelayEntry) bool { return o.NodeID == e.NodeID }):
			return fmt.Errorf("relays[%d].node_id repeats the node_id of an earlier entry", i)
		case len(e.URLs) < 1 || len(e.URLs) > maxDesktopRelayURLs:
			return fmt.Errorf("relays[%d].urls holds %d URLs, want 1 to %d", i, len(e.URLs), maxDesktopRelayURLs)
		}
		for j, u := range e.URLs {
			if !validDesktopRelayURL(u) {
				return fmt.Errorf("relays[%d].urls[%d] is no turn: or turns: URL", i, j)
			}
		}
	}
	return nil
}

// validDesktopRelayURL reports whether u starts with turn: or turns: and
// carries something after the scheme. The offer hands each URL on unchanged,
// so the mock checks no more of it.
func validDesktopRelayURL(u string) bool {
	rest, ok := strings.CutPrefix(u, "turn:")
	if !ok {
		rest, ok = strings.CutPrefix(u, "turns:")
	}
	return ok && rest != ""
}

// desktopRelayCredentialBody is the body of POST /test/desktop-relay-credential.
type desktopRelayCredentialBody struct {
	BridgeNodeID string    `json:"bridge_node_id"`
	TargetNodeID string    `json:"target_node_id"`
	SessionID    string    `json:"session_id"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// handleDesktopRelayCredential handles POST /test/desktop-relay-credential.
// From {"bridge_node_id","target_node_id","session_id","expires_at"} it
// answers 200 {"username","credential"}: the username of that session and
// target, expiring at expires_at, and its credential at that bridge, derived
// from the mock's NSK as the offer route derives one. The offer always names
// the mock's own node as the target, so a suite whose plexd under test is the
// bridge takes a credential for one of its mesh peers from here, and the NSK
// never leaves the mock.
//
// Decoding is strict. An id that is no canonical lowercase UUID other than
// the zero UUID, which a bridge would refuse, and an expires_at that is
// missing or not after 1970 are a 400. The answer carries
// Cache-Control: no-store, and the mock logs neither member of it.
func (s *Server) handleDesktopRelayCredential(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	data, err := s.captureBody("desktop_relay_credential", r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	var body desktopRelayCredentialBody
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: data after the object"})
		return
	}
	for _, id := range []struct{ name, value string }{
		{"bridge_node_id", body.BridgeNodeID},
		{"target_node_id", body.TargetNodeID},
		{"session_id", body.SessionID},
	} {
		if !validLowercaseUUID(id.value) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": id.name + " must be a canonical lowercase UUID other than the zero UUID"})
			return
		}
	}
	if body.ExpiresAt.Unix() <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expires_at is required and must lie after 1970-01-01T00:00:00Z"})
		return
	}
	username := desktopRelayUsername(body.ExpiresAt, body.SessionID, body.TargetNodeID)
	credential, err := desktopRelayCredential(s.nsk, body.BridgeNodeID, username)
	if err != nil {
		// Unreachable: the bridge's node id passed the check above.
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "the mock could not derive a relay credential"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"username": username, "credential": credential})
}

// desktopRelayKeyInfo is the HKDF info of a desktop relay key.
//
// desktopRelayUsername, desktopRelayKey and desktopRelayCredential are the
// mock's own copy of the contract's "The relay credential", as the mock keeps
// its own copies of the contract's rules (see imageDigestRe): they check the
// contract rather than the bridge's reading of it, whose helpers are
// unexported anyway. Nothing here logs, and no error names the NSK, a key or a
// credential.
const desktopRelayKeyInfo = "plexsphere-desktop-relay-v1"

// desktopRelayUsername returns the username of a relay offer,
// "1:<expiry>:<session id>:<target node id>", the expiry in Unix seconds with
// the fraction dropped.
func desktopRelayUsername(expiresAt time.Time, sessionID, targetNodeID string) string {
	return "1:" + strconv.FormatInt(expiresAt.Unix(), 10) + ":" + sessionID + ":" + targetNodeID
}

// desktopRelayKey derives the relay key of the bridge bridgeNodeID from its
// node secret key nsk: HKDF-SHA256 with the 32-byte NSK as the input keying
// material, the 16 bytes of the node id as the salt and desktopRelayKeyInfo as
// the info, 32 bytes long. It refuses an NSK of another length and a node id
// that is no canonical lowercase UUID other than the zero UUID.
func desktopRelayKey(nsk []byte, bridgeNodeID string) ([]byte, error) {
	const size = 32
	if len(nsk) != size {
		return nil, fmt.Errorf("mockapi: desktop relay key: the node secret key has %d bytes, want %d", len(nsk), size)
	}
	if !validLowercaseUUID(bridgeNodeID) {
		return nil, errors.New("mockapi: desktop relay key: the bridge node id is no canonical lowercase UUID")
	}
	salt, err := hex.DecodeString(strings.ReplaceAll(bridgeNodeID, "-", ""))
	if err != nil {
		return nil, fmt.Errorf("mockapi: desktop relay key: decode the bridge node id: %w", err)
	}
	key, err := hkdf.Key(sha256.New, nsk, salt, desktopRelayKeyInfo, size)
	if err != nil {
		return nil, fmt.Errorf("mockapi: desktop relay key: %w", err)
	}
	return key, nil
}

// desktopRelayCredential returns the credential of username at the bridge
// bridgeNodeID: the standard padded base64 of the HMAC-SHA256 of the username
// under the relay key desktopRelayKey derives from nsk, 44 characters.
func desktopRelayCredential(nsk []byte, bridgeNodeID, username string) (string, error) {
	key, err := desktopRelayKey(nsk, bridgeNodeID)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	// A hash.Hash never fails a write.
	_, _ = mac.Write([]byte(username))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil
}

// validLowercaseUUID reports whether s is a UUID in canonical form, 36
// characters of lowercase hex in 8-4-4-4-12 groups, other than the zero UUID.
func validLowercaseUUID(s string) bool {
	return api.ValidIngressRuleID(s) && s == strings.ToLower(s)
}

// validTerminatedBy reports whether v is a recognized reason a tcp, ssh or
// desktop session ended for.
func validTerminatedBy(v string) bool {
	switch v {
	case api.TerminatedByTTLExpired, api.TerminatedByIdleTimeout,
		api.TerminatedByPlexdClose, api.TerminatedByOperatorRevoke:
		return true
	default:
		return false
	}
}

// sessionActivityBody is the mock's reading of one session activity row. The
// ssh, k8s and tcp members decode into the agent's own types. The desktop member
// is mock-local, because the control plane refuses one of its members on the
// wrong phase even when it is empty, which the agent's type cannot tell from one
// left out.
type sessionActivityBody struct {
	SSH     *api.SSHActivity     `json:"ssh"`
	K8s     *api.K8sActivity     `json:"k8s"`
	TCP     *api.TCPActivity     `json:"tcp"`
	Desktop *desktopActivityBody `json:"desktop"`
}

// desktopActivityBody is the desktop member of a sessionActivityBody. Every
// member beside the phase is a pointer, nil for one that is missing or null.
type desktopActivityBody struct {
	Phase         string  `json:"phase"`
	Path          *string `json:"path"`
	RelayNodeID   *string `json:"relay_node_id"`
	DeclineReason *string `json:"decline_reason"`
	DeclineDetail *string `json:"decline_detail"`
	TerminatedBy  *string `json:"terminated_by"`
}

// validSessionActivity reports whether req carries exactly one of ssh, k8s, tcp
// and desktop and that member satisfies its per-kind rules.
func validSessionActivity(req sessionActivityBody) bool {
	set := 0
	if req.SSH != nil {
		set++
	}
	if req.K8s != nil {
		set++
	}
	if req.TCP != nil {
		set++
	}
	if req.Desktop != nil {
		set++
	}
	if set != 1 {
		return false
	}

	switch {
	case req.SSH != nil:
		return validSSHActivity(req.SSH)
	case req.K8s != nil:
		return req.K8s.Verb != ""
	case req.Desktop != nil:
		return validDesktopActivity(req.Desktop)
	default:
		switch req.TCP.Phase {
		case api.TCPPhaseSessionStarted, api.TCPPhaseSessionEnded:
		case api.TCPPhaseSessionActive:
			// The control plane answers a session_active row that names a
			// listener with a 400: the endpoint belongs on session_started.
			if req.TCP.ListenerEndpoint != "" {
				return false
			}
		default:
			return false
		}
		if req.TCP.TerminatedBy != "" && !validTerminatedBy(req.TCP.TerminatedBy) {
			return false
		}
		return true
	}
}

// validSSHActivity mirrors the control plane's admission of an ssh row, which
// takes one of two shapes. A lifecycle row (phase set) carries no command
// fields: session_started without terminated_by, or session_ended without
// listener_endpoint and with a known terminated_by when it has one. A command
// row carries a command of 1 to 1024 bytes and neither lifecycle field.
func validSSHActivity(a *api.SSHActivity) bool {
	if a.Phase != "" {
		if a.Command != "" || a.ExitCode != nil || a.StartedAt != nil || a.CompletedAt != nil {
			return false
		}
		switch a.Phase {
		case api.SSHPhaseSessionStarted:
			return a.TerminatedBy == ""
		case api.SSHPhaseSessionEnded:
			return a.ListenerEndpoint == "" && (a.TerminatedBy == "" || validTerminatedBy(a.TerminatedBy))
		default:
			return false
		}
	}
	return a.Command != "" && len(a.Command) <= 1024 && a.TerminatedBy == "" && a.ListenerEndpoint == ""
}

// validDesktopActivity applies the contract's table of desktop rows. Every
// member beside the phase belongs to one phase and refuses the row on any
// other: path, direct or relay, is required on stream_started, and
// relay_node_id is required there beside relay and refused beside direct;
// decline_reason is required on session_declined, where an optional
// decline_detail holds at most api.MaxDesktopDeclineDetailChars characters and
// no control character, newline and tab included; and terminated_by is
// optional on session_ended. A relay_node_id names a bridge as
// validDesktopRelayNodeID has it.
//
// DECISION: a row that breaks these rules answers the mock's
// 400 malformed_session_activity, as every row it refuses does, the rules of
// the relayed path included. The contract answers a broken row with
// 400 invalid_session_activity, and a relay_node_id that is no UUID with
// 400 malformed_session_activity_request. That drift predates the relayed
// path, plexd posts a row once whatever the code, and it is left out of scope
// here.
func validDesktopActivity(a *desktopActivityBody) bool {
	// rest keeps what the phase does not admit, so it must end up empty.
	rest := *a
	rest.Phase = ""
	switch a.Phase {
	case api.DesktopPhaseSessionStarted, api.DesktopPhaseSessionActive, api.DesktopPhaseStreamEnded:
	case api.DesktopPhaseStreamStarted:
		switch {
		case a.Path == nil:
			return false
		case *a.Path == api.DesktopPathDirect:
			if a.RelayNodeID != nil {
				return false
			}
		case *a.Path == api.DesktopPathRelay:
			if a.RelayNodeID == nil || !validDesktopRelayNodeID(*a.RelayNodeID) {
				return false
			}
		default:
			return false
		}
		rest.Path, rest.RelayNodeID = nil, nil
	case api.DesktopPhaseSessionDeclined:
		if a.DeclineReason == nil || !validDesktopDeclineReason(*a.DeclineReason) {
			return false
		}
		if a.DeclineDetail != nil &&
			(utf8.RuneCountInString(*a.DeclineDetail) > api.MaxDesktopDeclineDetailChars ||
				strings.ContainsFunc(*a.DeclineDetail, unicode.IsControl)) {
			return false
		}
		rest.DeclineReason, rest.DeclineDetail = nil, nil
	case api.DesktopPhaseSessionEnded:
		if a.TerminatedBy != nil && !validTerminatedBy(*a.TerminatedBy) {
			return false
		}
		rest.TerminatedBy = nil
	default:
		return false
	}
	return rest == desktopActivityBody{}
}

// validDesktopDeclineReason reports whether v is one of the eleven reasons the
// contract gives a node for serving no stream.
func validDesktopDeclineReason(v string) bool {
	switch v {
	case api.DesktopDeclineTurnedOff, api.DesktopDeclineTokenRefused,
		api.DesktopDeclineProtocolUnsupported,
		api.DesktopDeclineApprovalRefused, api.DesktopDeclineApprovalTimedOut,
		api.DesktopDeclineScreenCaptureNotGranted, api.DesktopDeclineInputControlNotGranted,
		api.DesktopDeclineScreenUnavailable,
		api.DesktopDeclineUserUnknown, api.DesktopDeclineNewDesktopUnavailable,
		api.DesktopDeclineNoPath:
		return true
	default:
		return false
	}
}

// validDesktopRelayNodeID reports whether id may name the bridge of a
// relayed stream in a row's relay_node_id: a canonical lowercase UUID of a
// peer of the state fixture, the mock's stand-in for a bridge node of the
// session's Domain, and never the mock's own node. The fixture's peers are
// what a suite's stand-in bridge poses as, whatever peers a later pull lists.
func validDesktopRelayNodeID(id string) bool {
	return validLowercaseUUID(id) && id != mockNodeID && isFixturePeer(id)
}

// activityMatchesKind reports whether the row's populated member is the one the
// session's kind calls for. validSessionActivity has already established the
// one-of contract, so none of ssh, k8s and desktop set means tcp.
func activityMatchesKind(req sessionActivityBody, kind string) bool {
	switch {
	case req.SSH != nil:
		return kind == api.SessionKindSSH
	case req.K8s != nil:
		return kind == api.SessionKindK8s
	case req.Desktop != nil:
		return kind == api.SessionKindDesktop
	default:
		return kind == api.SessionKindTCP
	}
}

// resolveSession looks sessionID up in the state fixture and in the session
// registry under a single lock acquisition, so the two answers describe the same
// snapshot: read one after the other, a SetState landing between them could show
// an id as absent from the fixture and present in the registry, reading a
// session that is just being configured as a revoked one. configured reports
// whether the current fixture carries the entry, returned in entry with its
// expires_at for the caller to judge; registered reports whether the id was ever
// configured, and registeredKind is the kind it was last configured with.
func (s *Server) resolveSession(sessionID string) (entry api.NodeStateSession, configured, registered bool, registeredKind string) {
	s.stateFixtureMu.RLock()
	defer s.stateFixtureMu.RUnlock()
	if s.stateFixture.Sessions != nil {
		for _, session := range *s.stateFixture.Sessions {
			if session.SessionID == sessionID {
				entry, configured = session, true
				break
			}
		}
	}
	registeredKind, registered = s.sessionRegistry[sessionID]
	return entry, configured, registered, registeredKind
}

// sessionActiveRow reports whether req is a session_active row, which the
// node of a tcp or a desktop session posts while the session is in use.
func sessionActiveRow(req sessionActivityBody) bool {
	return req.TCP != nil && req.TCP.Phase == api.TCPPhaseSessionActive ||
		req.Desktop != nil && req.Desktop.Phase == api.DesktopPhaseSessionActive
}

// lifecyclePhase returns the phase of a lifecycle row: a tcp or desktop
// session_started or session_ended row, and an ssh row that carries a phase. It
// is empty for a session_active row, the stream_started, stream_ended and
// session_declined rows of a desktop session, an ssh command row and a k8s row,
// which are not lifecycle rows.
func lifecyclePhase(req sessionActivityBody) string {
	switch {
	case req.TCP != nil:
		if req.TCP.Phase == api.TCPPhaseSessionActive {
			return ""
		}
		return req.TCP.Phase
	case req.SSH != nil:
		return req.SSH.Phase
	case req.Desktop != nil:
		switch req.Desktop.Phase {
		case api.DesktopPhaseSessionStarted, api.DesktopPhaseSessionEnded:
			return req.Desktop.Phase
		}
		return ""
	default:
		return ""
	}
}

// admitsEndOfDeadSession mirrors the control plane's rule of the same name: a
// revoked or expired session admits only the session_ended row of an ssh or
// tcp listener or of a desktop session, reported in the member its kind calls
// for. A mislabelled row is refused like every other row on such a session.
func admitsEndOfDeadSession(req sessionActivityBody, kind string) bool {
	return lifecyclePhase(req) == api.TCPPhaseSessionEnded &&
		(kind == api.SessionKindSSH || kind == api.SessionKindTCP || kind == api.SessionKindDesktop) &&
		activityMatchesKind(req, kind)
}

// recordLifecycle stores the phase of an accepted lifecycle row as the
// session's newest; a row that is not a lifecycle row changes nothing.
func (s *Server) recordLifecycle(sessionID string, req sessionActivityBody) {
	phase := lifecyclePhase(req)
	if phase == "" {
		return
	}
	s.sessionLifecycleMu.Lock()
	defer s.sessionLifecycleMu.Unlock()
	s.sessionLifecycle[sessionID] = phase
}

// recordEndOfDeadSession records the ending row of a revoked or expired session
// and reports whether it did. Like the control plane's HasSessionEndedEvent, it
// refuses the row once the session's newest lifecycle row is already a
// session_ended, so a listener's end is recorded once while a listener bound
// again after it still gets its own. The check and the record share one lock.
func (s *Server) recordEndOfDeadSession(sessionID string) bool {
	s.sessionLifecycleMu.Lock()
	defer s.sessionLifecycleMu.Unlock()
	if s.sessionLifecycle[sessionID] == api.TCPPhaseSessionEnded {
		return false
	}
	s.sessionLifecycle[sessionID] = api.TCPPhaseSessionEnded
	return true
}

// maxSessionRows bounds the history GET /test/session-rows/{sid} reads: the
// mock keeps that many rows over all sessions, and drops the oldest beyond it.
const maxSessionRows = 1024

// sessionRow is one row of that history: the session it was posted for, the
// status and problem code the mock answered, and the body. The code is empty
// for an accepted row.
type sessionRow struct {
	sessionID string
	Status    int             `json:"status"`
	Code      string          `json:"code,omitempty"`
	Body      json.RawMessage `json:"body"`
}

// sessionActivityAnswer is the answer to one session activity row: the status,
// and the problem code and detail of a refusal.
type sessionActivityAnswer struct {
	status       int
	code, detail string
}

// handleSessionActivity handles POST /v1/nodes/{id}/sessions/{sid}, the v1
// session activity record. It enforces the node-id guard and a 16 KiB body cap,
// and answers every row it read whole as takeSessionRow decides. Success is 204
// No Content.
func (s *Server) handleSessionActivity(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("id") != mockNodeID {
		writeProblem(w, r, http.StatusForbidden, "nsk_node_mismatch", "node id does not match this node's identity")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	data, err := s.captureBody("session_activity", r)
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_session_activity", "invalid request body")
		return
	}

	answer := s.takeSessionRow(r.PathValue("sid"), data)
	if answer.status != http.StatusNoContent {
		writeProblem(w, r, answer.status, answer.code, answer.detail)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// takeSessionRow judges one session activity row, stores it with its answer for
// GET /test/session-rows/{sid}, and returns the answer. It drops the oldest row
// beyond maxSessionRows, and stores a body that is no JSON as a JSON string of
// it, so the history always encodes.
func (s *Server) takeSessionRow(sessionID string, data []byte) sessionActivityAnswer {
	s.sessionRowsMu.Lock()
	defer s.sessionRowsMu.Unlock()
	answer := s.judgeSessionActivity(sessionID, data)
	body := json.RawMessage(data)
	if !json.Valid(data) {
		// A string always marshals.
		body, _ = json.Marshal(string(data))
	}
	if len(s.sessionRows) == maxSessionRows {
		s.sessionRows = slices.Delete(s.sessionRows, 0, 1)
	}
	s.sessionRows = append(s.sessionRows, sessionRow{sessionID, answer.status, answer.code, body})
	return answer
}

// judgeSessionActivity decides the answer to one session activity row and
// counts it. It enforces strict decoding and the one-of ssh/k8s/tcp/desktop
// contract with per-kind validation.
//
// The structural gates run first, so a malformed row is a 400 whatever session
// it names. Liveness resolves next, against the configured fixture and the
// session registry: a configured entry whose expires_at has lapsed is expired,
// an id configured earlier and drained since is revoked, and an id never
// configured is a 404 session_not_found whatever member the row populates. Only
// a live session reaches the kind cross-check, where a row whose member
// disagrees with the entry's kind is a 400 (the spec folds that mismatch into
// the structural code).
//
// A revoked or expired session, like the control plane since
// plexsphere/plexsphere#931, records exactly one row: the session_ended row of
// an ssh or tcp listener or of a desktop session in the member its kind calls
// for, accepted with 204 unless the session's newest lifecycle row is already a
// session_ended. Every other row on it is a 409, session_expired or
// session_already_revoked.
//
// A tcp or desktop session_active row is a touch only: the control plane
// advances the session's last_active_at for it and writes no activity-log row.
// On a live session the mock answers it 204, counts it on sessionActiveCount
// alone and leaves the session's newest lifecycle row as it was. On a revoked
// or expired session it draws the 409 like any other row but the ending one.
//
// A desktop row of the phase POST /test/configure-session-activity names draws
// the answer configured there once it has cleared the structural gates. The
// mock then records nothing of the row, as a control plane that failed on it
// would.
//
// The liveness refusals count on sessionActivityRejectedCount, the accepted
// session_active rows on sessionActiveCount, the other accepted rows on
// sessionActivityCount, and a 400 and a configured answer on none of them.
func (s *Server) judgeSessionActivity(sessionID string, data []byte) sessionActivityAnswer {
	malformed := func(detail string) sessionActivityAnswer {
		return sessionActivityAnswer{http.StatusBadRequest, "malformed_session_activity", detail}
	}
	accepted := sessionActivityAnswer{status: http.StatusNoContent}

	var req sessionActivityBody
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return malformed("session activity body is malformed")
	}
	if !validSessionActivity(req) {
		return malformed("session activity violates the one-of contract")
	}
	if configured := s.desktopRowAnswer.Load(); configured != nil &&
		req.Desktop != nil && req.Desktop.Phase == configured.Phase {
		return sessionActivityAnswer{configured.Status, configured.Code,
			"POST /test/configure-session-activity configured this answer"}
	}

	entry, configured, registered, registeredKind := s.resolveSession(sessionID)
	switch {
	case configured && entry.ExpiresAt.After(time.Now()):
		if !activityMatchesKind(req, entry.Kind) {
			return malformed("activity variant does not match the session's kind")
		}
		if sessionActiveRow(req) {
			s.sessionActiveCount.Add(1)
			return accepted
		}
		s.recordLifecycle(sessionID, req)
	case configured:
		if !admitsEndOfDeadSession(req, entry.Kind) || !s.recordEndOfDeadSession(sessionID) {
			s.sessionActivityRejectedCount.Add(1)
			return sessionActivityAnswer{http.StatusConflict, "session_expired", "session has expired"}
		}
	case registered:
		if !admitsEndOfDeadSession(req, registeredKind) || !s.recordEndOfDeadSession(sessionID) {
			s.sessionActivityRejectedCount.Add(1)
			return sessionActivityAnswer{http.StatusConflict, "session_already_revoked", "session has been revoked"}
		}
	default:
		s.sessionActivityRejectedCount.Add(1)
		return sessionActivityAnswer{http.StatusNotFound, "session_not_found", "no session resolves for this node and session id"}
	}

	s.sessionActivityCount.Add(1)
	return accepted
}

// handleSessionRows handles GET /test/session-rows/{sid}. It answers the
// session's rows of the activity route, oldest first, as a JSON array, [] for a
// session without one. GET /test/last-request keeps one body and the counters
// no order, so this is where a suite reads that a stream was taken over: two
// stream_started rows without a stream_ended between them.
func (s *Server) handleSessionRows(w http.ResponseWriter, r *http.Request) {
	sessionID := r.PathValue("sid")
	rows := []sessionRow{}
	s.sessionRowsMu.Lock()
	for _, row := range s.sessionRows {
		if row.sessionID == sessionID {
			rows = append(rows, row)
		}
	}
	s.sessionRowsMu.Unlock()
	writeJSON(w, http.StatusOK, rows)
}

// desktopRowAnswer is the body of POST /test/configure-session-activity: the
// phase of the desktop rows it is about, and the status and problem code they
// are answered with.
type desktopRowAnswer struct {
	Phase  string `json:"phase"`
	Status int    `json:"status"`
	Code   string `json:"code"`
}

// handleConfigureSessionActivity handles POST /test/configure-session-activity.
// From {"phase","status","code"} it makes the session activity route answer
// every later desktop row of that phase with that status and problem code,
// until the next POST replaces the answer or {} ends it. A suite proves with it
// that a refused row ends no stream. Decoding is strict. A phase the contract
// does not name, a status outside 400 to 599, and a status or code without a
// phase are a 400 and change nothing.
func (s *Server) handleConfigureSessionActivity(w http.ResponseWriter, r *http.Request) {
	data, err := s.captureBody("configure_session_activity", r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	var body desktopRowAnswer
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if body == (desktopRowAnswer{}) {
		s.desktopRowAnswer.Store(nil)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	switch body.Phase {
	case api.DesktopPhaseSessionStarted, api.DesktopPhaseSessionActive,
		api.DesktopPhaseStreamStarted, api.DesktopPhaseStreamEnded,
		api.DesktopPhaseSessionDeclined, api.DesktopPhaseSessionEnded:
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "phase must be a phase of a desktop row"})
		return
	}
	if body.Status < 400 || body.Status > 599 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "status must be between 400 and 599"})
		return
	}
	s.desktopRowAnswer.Store(&body)
	w.WriteHeader(http.StatusNoContent)
}

// headerHasToken reports whether any of h's values for name lists token, one
// of its comma-separated elements, compared case-insensitively.
func headerHasToken(h http.Header, name, token string) bool {
	for _, value := range h.Values(name) {
		for _, element := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(element), token) {
				return true
			}
		}
	}
	return false
}

// pendingSessionConn is a connection a relay awaits: the session it was minted
// for, the instant the relay stops waiting, and the channel the route hands
// the node's connection over on. deliver holds one connection, so the one
// request that takes the entry never blocks on it.
type pendingSessionConn struct {
	sessionID string
	expiresAt time.Time
	deliver   chan net.Conn
}

// awaitsSessionConnection reports whether a relay still awaits connectionID
// for sessionID.
func (s *Server) awaitsSessionConnection(sessionID, connectionID string) bool {
	s.pendingSessionConnsMu.Lock()
	defer s.pendingSessionConnsMu.Unlock()
	pending, ok := s.pendingSessionConns[connectionID]
	return ok && pending.sessionID == sessionID && time.Now().Before(pending.expiresAt)
}

// deliverSessionConnection hands conn to the relay that awaits connectionID
// for sessionID and reports whether one still did. The entry leaves the
// registry, the delivery counts and the connection is buffered under one lock
// acquisition, so a relay whose deadline fires meanwhile finds the entry gone
// and the connection waiting, and a counter read after the splice carried
// bytes already shows the delivery.
func (s *Server) deliverSessionConnection(sessionID, connectionID string, conn net.Conn) bool {
	s.pendingSessionConnsMu.Lock()
	defer s.pendingSessionConnsMu.Unlock()
	pending, ok := s.pendingSessionConns[connectionID]
	if !ok || pending.sessionID != sessionID || !time.Now().Before(pending.expiresAt) {
		return false
	}
	delete(s.pendingSessionConns, connectionID)
	s.sessionConnectionCount.Add(1)
	pending.deliver <- conn
	return true
}

// withdrawSessionConnection removes pending from the registry for a relay
// that waited out its expires_at, and reports whether it was still there. A
// false answer means the route took the entry first, and its connection is
// already on pending.deliver.
func (s *Server) withdrawSessionConnection(connectionID string, pending *pendingSessionConn) bool {
	s.pendingSessionConnsMu.Lock()
	defer s.pendingSessionConnsMu.Unlock()
	if s.pendingSessionConns[connectionID] != pending {
		return false
	}
	delete(s.pendingSessionConns, connectionID)
	return true
}

// handleSessionConnection handles
// GET /v1/nodes/{id}/sessions/{sid}/connections/{cid}, where the node opens
// the connection a session_connect event asked for. It answers as the control
// plane does (plexsphere/plexsphere#928, boundary 3), in the same order: a path
// id other than this node's is a 403 nsk_node_mismatch; a connection id no
// relay awaits, one whose expires_at has passed, or one minted for another
// session is a 404 session_connection_not_found; a session the fixture does not
// configure, or whose expires_at has passed, is a 409 session_not_active; and a
// request whose Upgrade header does not name websocket, or whose Connection
// header does not name upgrade, is a 426 upgrade_required. The 404, 409 and 426 answers count on
// sessionConnectionRejectedCount.
//
// Otherwise it accepts the upgrade, takes the entry out of the registry, and
// hands the connection, carried in binary messages, to the waiting relay, so a
// second open of the same id is a 404. A relay that stopped waiting between
// the check and the handover gets nothing, and the connection is closed
// instead.
func (s *Server) handleSessionConnection(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("id") != mockNodeID {
		writeProblem(w, r, http.StatusForbidden, "nsk_node_mismatch", "node id does not match this node's identity")
		return
	}

	sessionID, connectionID := r.PathValue("sid"), r.PathValue("cid")
	if !s.awaitsSessionConnection(sessionID, connectionID) {
		s.sessionConnectionRejectedCount.Add(1)
		writeProblem(w, r, http.StatusNotFound, "session_connection_not_found",
			"no connection with this id is awaited for this session")
		return
	}
	if entry, configured, _, _ := s.resolveSession(sessionID); !configured || !entry.ExpiresAt.After(time.Now()) {
		s.sessionConnectionRejectedCount.Add(1)
		writeProblem(w, r, http.StatusConflict, "session_not_active", "session is not active")
		return
	}
	// Both headers, as websocket.Accept requires: a request missing either would
	// otherwise draw Accept's own plain-text 426, without the problem code and
	// uncounted.
	if !headerHasToken(r.Header, "Upgrade", "websocket") || !headerHasToken(r.Header, "Connection", "upgrade") {
		s.sessionConnectionRejectedCount.Add(1)
		// RFC 9110 requires a 426 to name the protocol the client must switch to.
		w.Header().Set("Upgrade", "websocket")
		writeProblem(w, r, http.StatusUpgradeRequired, "upgrade_required",
			"the session connection must be opened as a WebSocket upgrade")
		return
	}

	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		// Accept has answered the request itself.
		slog.Warn("handleSessionConnection: accept failed", "connection_id", connectionID, "error", err)
		return
	}
	// The connection outlives this request, so the request's context, which
	// the hijack leaves undefined, must not bound it.
	conn := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	if !s.deliverSessionConnection(sessionID, connectionID, conn) {
		conn.Close()
	}
}

// handleIntegrityViolations handles POST /v1/nodes/{id}/integrity-violations. It
// strict-decodes the contract's batch envelope and enforces the invariants the
// real handler runs every entry through: a 1-to-128 entry batch, closed kind and
// detected_by enums, a non-empty artifact_id, 32-byte base64 digests for the two
// checksum kinds, canonical fingerprints for the host-key kind, and the per-kind
// guard that refuses a checksum entry carrying a fingerprint or the reverse.
//
// Strictness is the point, as it is for the capability manifest. The fixture
// used to register the agent's own route and decode the agent's own shape, so
// the agent's reports agreed with the fixture and with nothing else: the real
// endpoint had never seen one. A violation never fires during an e2e run, so
// this handler is the only place the divergence can be caught.
func (s *Server) handleIntegrityViolations(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxIntegrityViolationsBody)
	data, err := s.captureBody("integrity_violations", r)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "integrity_violations_body_too_large",
				"request body exceeds the 32768-byte integrity-violations envelope cap")
			return
		}
		writeProblem(w, r, http.StatusBadRequest, "malformed_integrity_violations_request", "invalid request body")
		return
	}

	var req api.IntegrityViolationsRequest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_integrity_violations_request",
			"request body is not a valid IntegrityViolationsRequest envelope: "+err.Error())
		return
	}

	if len(req.Violations) == 0 {
		writeProblem(w, r, http.StatusBadRequest, "integrity_violations_empty",
			"the violations array is empty")
		return
	}
	if len(req.Violations) > api.MaxIntegrityViolationsPerBatch {
		writeProblem(w, r, http.StatusBadRequest, "integrity_violations_too_many",
			fmt.Sprintf("the violations array carries %d entries, at most %d are accepted",
				len(req.Violations), api.MaxIntegrityViolationsPerBatch))
		return
	}
	for _, entry := range req.Violations {
		if code, detail := checkIntegrityViolation(entry); code != "" {
			writeProblem(w, r, http.StatusBadRequest, code, detail)
			return
		}
	}

	s.integrityViolationCount.Add(1)
	writeJSON(w, http.StatusOK, api.IntegrityViolationsResponse{
		AcceptedAt:     time.Now().UTC(),
		ViolationCount: len(req.Violations),
	})
}

// maxIntegrityViolationsBody is the contract's 32 KiB cap on the batch envelope.
const maxIntegrityViolationsBody = 32 * 1024

// checkIntegrityViolation validates one batch entry against the contract's
// per-violation invariants, returning the problem code and detail of the first
// one it breaks, or an empty code when the entry is valid.
func checkIntegrityViolation(v api.IntegrityViolationReport) (code, detail string) {
	switch v.Kind {
	case api.IntegrityKindBinaryChecksum, api.IntegrityKindHookChecksum, api.IntegrityKindSSHHostKey:
	default:
		return "integrity_violation_kind_invalid",
			fmt.Sprintf("kind %q is outside {binary_checksum, hook_checksum, ssh_host_key}", v.Kind)
	}

	switch v.DetectedBy {
	case api.IntegrityDetectorStartupScan, api.IntegrityDetectorInotify, api.IntegrityDetectorPreDispatch:
	default:
		return "integrity_violation_detected_by_invalid",
			fmt.Sprintf("detected_by %q is outside {startup_scan, inotify, pre_dispatch}", v.DetectedBy)
	}

	if strings.TrimSpace(v.ArtifactID) == "" {
		return "integrity_violation_artifact_id_empty", "artifact_id is empty or whitespace-only"
	}

	if v.Kind == api.IntegrityKindSSHHostKey {
		if v.ObservedChecksum != "" || v.ExpectedChecksum != "" {
			return "integrity_violation_kind_mismatch", "an ssh_host_key entry must not carry a checksum"
		}
		if !sshFingerprintRe.MatchString(v.ObservedFingerprint) {
			return "integrity_violation_host_key_fingerprint_invalid",
				"observed_fingerprint must match SHA256:<base64>"
		}
		if v.ExpectedFingerprint != "" && !sshFingerprintRe.MatchString(v.ExpectedFingerprint) {
			return "integrity_violation_host_key_fingerprint_invalid",
				"expected_fingerprint must match SHA256:<base64>"
		}
		return "", ""
	}

	if v.ObservedFingerprint != "" || v.ExpectedFingerprint != "" {
		return "integrity_violation_kind_mismatch", "a checksum entry must not carry a fingerprint"
	}
	if !isBase64Digest(v.ObservedChecksum) {
		return "integrity_violation_checksum_invalid",
			"observed_checksum must be 32 bytes, standard-padded base64"
	}
	if v.ExpectedChecksum != "" && !isBase64Digest(v.ExpectedChecksum) {
		return "integrity_violation_checksum_invalid",
			"expected_checksum must be 32 bytes, standard-padded base64"
	}
	return "", ""
}

// handleHandshakes handles POST /v1/nodes/{id}/handshakes, the per-peer
// WireGuard handshake report the control plane derives each mesh edge's status
// from. It answers in the contract's gate order: the 1 MiB body cap (413
// handshake_report_too_large), the strict decode and the structural invariants
// of checkHandshakeReport (400 malformed_handshake_report), the 60-second clock
// window (400 handshake_clock_skew), and the endpoint form (400
// handshake_endpoint_unparseable, naming the entry index). The order is part of
// the contract: every structural check runs over the whole report before the
// clock or any endpoint is looked at, so a report breaking both is refused as
// malformed. An accepted report answers 200 with recorded counting the entries
// that name a peer of the current state fixture and ignored the rest, which is
// what the control plane does for the node itself, an unknown id or a
// deregistered peer. The counter increments only on the 200.
//
// The decode target is mock-local rather than api.HandshakeReportRequest, for
// the reason handleIntegrityViolations is strict: a fixture that reads the
// agent's own shape agrees with the agent and with nothing else. The agent's
// struct turns a missing member into a zero value; the mock's pointers keep it
// missing, so an agent that drops a field is refused here as it would be there.
func (s *Server) handleHandshakes(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxHandshakeReportBody)
	data, err := s.captureBody("handshakes", r)
	if err == nil && len(data) == maxHandshakeReportBody {
		// captureBody stops reading at maxCapturedBody, which is the same 1 MiB
		// as the cap, so the MaxBytesReader beneath it never reads the byte that
		// would trip it and a longer body arrives truncated rather than refused.
		// Draining the rest tells a body of exactly 1 MiB from a longer one; the
		// MaxBytesReader stops the drain one byte past the cap.
		_, err = io.Copy(io.Discard, r.Body)
	}
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "handshake_report_too_large",
				fmt.Sprintf("request body exceeds the %d-byte handshake report cap.", maxHandshakeReportBody))
			return
		}
		writeProblem(w, r, http.StatusBadRequest, "malformed_handshake_report", "invalid request body")
		return
	}

	var req handshakeReportBody
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_handshake_report",
			"request body is not a valid HandshakeReportRequest: "+err.Error())
		return
	}
	if detail := checkHandshakeReport(req); detail != "" {
		writeProblem(w, r, http.StatusBadRequest, "malformed_handshake_report", detail)
		return
	}

	// Clock skew: observed_at must be within 60s of server time either way.
	if skew := time.Since(*req.ObservedAt); skew > 60*time.Second || skew < -60*time.Second {
		writeProblem(w, r, http.StatusBadRequest, "handshake_clock_skew",
			"observed_at is more than 60 seconds away from server time.")
		return
	}

	peers := *req.Peers
	for i, p := range peers {
		if !reportableEndpoint(p.Endpoint) {
			writeProblem(w, r, http.StatusBadRequest, "handshake_endpoint_unparseable",
				fmt.Sprintf("peers[%d].endpoint is not a host:port pair with a non-zero port, a specified address, and no zone.", i))
			return
		}
	}

	live := s.fixturePeerIDs()
	resp := api.HandshakeReportResponse{AcceptedAt: time.Now().UTC()}
	for _, p := range peers {
		if _, ok := live[strings.ToLower(*p.PeerNodeID)]; ok {
			resp.Recorded++
		} else {
			resp.Ignored++
		}
	}

	s.handshakeReportCount.Add(1)
	writeJSON(w, http.StatusOK, resp)
}

// Handshake report contract bounds. maxHandshakeReportPeers and
// maxHandshakeSharedSubnets are the mock's own copies of the contract's 4096
// and 256 rather than api.MaxHandshakeReportPeers and
// api.MaxHandshakeSharedSubnets, so they check the contract, not the agent's
// reading of it: a client constant that drifted upwards would otherwise move
// the mock's ceiling with it.
const (
	maxHandshakeReportBody    = 1 << 20
	maxHandshakeReportPeers   = 4096
	maxHandshakeSharedSubnets = 256
)

// handshakeReportBody is the mock's reading of a handshake report. Every member
// is a pointer, so a missing or null one decodes to nil instead of passing as a
// zero value: a required member is refused as missing, the optional
// rtt_microseconds reads as no measurement, and the optional shared_subnets
// reads as none, as the contract treats both an absent member and null. The
// age and the round-trip time are int64s, so a value outside the contract's
// int32 range reaches the range check in checkHandshakeReport instead of
// failing the decode with a less telling error.
type handshakeReportBody struct {
	ObservedAt *time.Time              `json:"observed_at"`
	Peers      *[]handshakeReportEntry `json:"peers"`
}

// handshakeReportEntry is one entry of a handshakeReportBody.
type handshakeReportEntry struct {
	PeerNodeID              *string   `json:"peer_node_id"`
	LastHandshakeAgeSeconds *int64    `json:"last_handshake_age_seconds"`
	Endpoint                *string   `json:"endpoint"`
	RTTMicroseconds         *int64    `json:"rtt_microseconds"`
	SharedSubnets           *[]string `json:"shared_subnets"`
}

// checkHandshakeReport runs the contract's structural invariants over a decoded
// handshake report and returns the detail of the first one it breaks, or ""
// when the report is well formed. Every one of them answers 400
// malformed_handshake_report. The endpoint is not checked here: it has a code
// of its own and is judged only after the clock.
//
// The gates run in this order: observed_at present and not the zero time;
// peers present and not null; at most maxHandshakeReportPeers entries; then,
// entry by entry, peer_node_id present and a non-zero UUID,
// last_handshake_age_seconds present and in the int32 range, rtt_microseconds
// absent, null or in 1..2147483647, shared_subnets as checkSharedSubnets
// judges it, and peer_node_id not named by an earlier entry.
//
// A peer_node_id repeats regardless of case, since a UUID's hex digits are
// case-insensitive and two spellings of one id name the same edge.
func checkHandshakeReport(req handshakeReportBody) string {
	if req.ObservedAt == nil || req.ObservedAt.IsZero() {
		return "observed_at is required and must not be the zero time."
	}
	if req.Peers == nil {
		return "peers is required and must be an array, not null."
	}
	peers := *req.Peers
	if len(peers) > maxHandshakeReportPeers {
		return fmt.Sprintf("peers carries %d entries, at most %d are accepted.", len(peers), maxHandshakeReportPeers)
	}
	seen := make(map[string]struct{}, len(peers))
	for i, p := range peers {
		switch {
		case p.PeerNodeID == nil:
			return fmt.Sprintf("peers[%d].peer_node_id is required.", i)
		case !uuidRe.MatchString(*p.PeerNodeID) || *p.PeerNodeID == "00000000-0000-0000-0000-000000000000":
			return fmt.Sprintf("peers[%d].peer_node_id is not a non-zero UUID.", i)
		case p.LastHandshakeAgeSeconds == nil:
			return fmt.Sprintf("peers[%d].last_handshake_age_seconds is required.", i)
		case *p.LastHandshakeAgeSeconds < 0 || *p.LastHandshakeAgeSeconds > math.MaxInt32:
			return fmt.Sprintf("peers[%d].last_handshake_age_seconds is outside 0..%d.", i, math.MaxInt32)
		case p.RTTMicroseconds != nil && (*p.RTTMicroseconds < 1 || *p.RTTMicroseconds > math.MaxInt32):
			return fmt.Sprintf("peers[%d].rtt_microseconds is outside 1..%d.", i, math.MaxInt32)
		}
		if p.SharedSubnets != nil {
			if detail := checkSharedSubnets(i, *p.SharedSubnets); detail != "" {
				return detail
			}
		}
		id := strings.ToLower(*p.PeerNodeID)
		if _, dup := seen[id]; dup {
			return fmt.Sprintf("peers[%d].peer_node_id names a peer an earlier entry already named.", i)
		}
		seen[id] = struct{}{}
	}
	return ""
}

// checkSharedSubnets judges the shared_subnets of the report entry at index i
// and returns the detail of the first rule it breaks, or "" when the list is
// well formed: at most maxHandshakeSharedSubnets entries, each a CIDR that
// netip.ParsePrefix reads and that has no host bits set, none equal to an
// earlier one. The caller skips an absent member and null, and [] passes, so
// all three mean none. A detail names the entry by its index and never repeats
// its value, as the contract says it must.
//
// The mock compares no list with its state fixture, as the control plane
// compares none with its plan: a subnet the fixture's shared_subnets never
// named, or one reported on a bridge its entry does not list, passes.
func checkSharedSubnets(i int, subnets []string) string {
	if len(subnets) > maxHandshakeSharedSubnets {
		return fmt.Sprintf("peers[%d].shared_subnets carries %d entries, at most %d are accepted.",
			i, len(subnets), maxHandshakeSharedSubnets)
	}
	seen := make(map[netip.Prefix]struct{}, len(subnets))
	for j, s := range subnets {
		p, err := netip.ParsePrefix(s)
		if err != nil || p != p.Masked() {
			return fmt.Sprintf("peers[%d].shared_subnets[%d] is not a network prefix.", i, j)
		}
		if _, dup := seen[p]; dup {
			return fmt.Sprintf("peers[%d].shared_subnets[%d] repeats an earlier entry.", i, j)
		}
		seen[p] = struct{}{}
	}
	return ""
}

// reportableEndpoint reports whether a handshake report entry's endpoint is one
// the contract accepts: present, a host:port netip.ParseAddrPort reads (an IPv6
// host in brackets), a port in 1..65535, an address that is not unspecified,
// and no IPv6 zone. Unlike routableEndpoint it admits loopback and link-local
// addresses, because WireGuard may use either and the contract refuses neither.
func reportableEndpoint(endpoint *string) bool {
	if endpoint == nil {
		return false
	}
	ap, err := netip.ParseAddrPort(*endpoint)
	if err != nil {
		return false
	}
	return ap.Port() != 0 && !ap.Addr().IsUnspecified() && ap.Addr().Zone() == ""
}

// fixturePeerIDs returns the lowercased node ids of the peers the current state
// fixture lists. They stand in for the live peers of the node's Domain, the only
// ids a handshake report entry is recorded for; following the fixture rather
// than a fixed list keeps the answer true after SetState changes the peers.
func (s *Server) fixturePeerIDs() map[string]struct{} {
	s.stateFixtureMu.RLock()
	defer s.stateFixtureMu.RUnlock()
	ids := make(map[string]struct{}, len(s.stateFixture.Peers))
	for _, p := range s.stateFixture.Peers {
		ids[strings.ToLower(p.NodeID)] = struct{}{}
	}
	return ids
}

// Policy status report contract bounds. They are the mock's own copies of the
// contract's numbers, so the mock checks the contract, not the agent's reading
// of it.
const (
	maxPolicyStatusBody      = 1 << 20
	maxPolicyStatusRevisions = 4096
	maxPolicyStatusReason    = 1024
)

// The policy statuses a 200 policy status answer derives. The contract's fifth
// status, unknown, belongs to a Node read only.
const (
	nodePolicyApplied     = "applied"
	nodePolicyPending     = "pending"
	nodePolicyRejected    = "rejected"
	nodePolicyNotEnforced = "not_enforced"
)

// handlePolicyStatus handles PUT /v1/nodes/{id}/policy-status, the node's
// report of the policy it enforces. It enforces the contract's gates in order:
// the 1 MiB body cap (413 policy_status_body_too_large), the strict decode of
// decodePolicyStatus (400 malformed_policy_status), and the rules of
// checkPolicyStatus (400 invalid_policy_status, the detail naming the member).
// The 200 answer carries accepted_at and the status derivePolicyStatus derives
// against the policy block the state fixture serves at that moment. Every
// answer of the handler carries Cache-Control: no-store, as the contract asks.
// The counter increments only on the 200.
//
// The decode target is mock-local rather than api.PolicyStatusRequest, for the
// reason handleHandshakes gives: the agent's struct turns a missing member into
// a zero value and a null list into nil, while the mock's pointers keep both
// missing, so an agent that drops a required member or sends null is refused
// here as it would be by the control plane.
func (s *Server) handlePolicyStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, maxPolicyStatusBody)
	data, err := s.captureBody("policy-status", r)
	if err == nil && len(data) == maxPolicyStatusBody {
		// captureBody stops reading at maxCapturedBody, the same 1 MiB as the
		// cap, so the MaxBytesReader beneath it never reads the byte that would
		// trip it. Draining the rest tells a body of exactly 1 MiB from a longer
		// one, as in handleHandshakes.
		_, err = io.Copy(io.Discard, r.Body)
	}
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "policy_status_body_too_large",
				fmt.Sprintf("request body exceeds the %d-byte policy status cap.", maxPolicyStatusBody))
			return
		}
		writeProblem(w, r, http.StatusBadRequest, "malformed_policy_status", "invalid request body")
		return
	}

	req, err := decodePolicyStatus(data)
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_policy_status",
			"request body is not a valid NodePolicyStatusReport: "+err.Error())
		return
	}
	if detail := checkPolicyStatus(req); detail != "" {
		writeProblem(w, r, http.StatusBadRequest, "invalid_policy_status", detail)
		return
	}

	status := s.derivePolicyStatus(req)
	s.policyStatusCount.Add(1)
	writeJSON(w, http.StatusOK, api.PolicyStatusResponse{
		AcceptedAt: time.Now().UTC(),
		Status:     status,
	})
}

// policyStatusBody is the mock's reading of a policy status report. Every
// member is a pointer, so a missing or null one decodes to nil: an optional
// member reads as absent and a required one as missing, as the contract has
// it.
type policyStatusBody struct {
	Enforcement *string               `json:"enforcement"`
	Applied     *policyStatusApplied  `json:"applied"`
	Rejected    *policyStatusRejected `json:"rejected"`
	Drops       *policyStatusDrops    `json:"drops"`
}

// policyStatusApplied is the applied member of a policyStatusBody.
type policyStatusApplied struct {
	Fingerprint *string                 `json:"fingerprint"`
	Revisions   *[]policyStatusRevision `json:"revisions"`
}

// policyStatusRejected is the rejected member of a policyStatusBody.
type policyStatusRejected struct {
	Fingerprint *string                 `json:"fingerprint"`
	Revisions   *[]policyStatusRevision `json:"revisions"`
	Reason      *string                 `json:"reason"`
}

// policyStatusDrops is the drops member of a policyStatusBody. A counter
// above the int64 range fails the decode, as the contract has it.
type policyStatusDrops struct {
	Packets *int64 `json:"packets"`
	Bytes   *int64 `json:"bytes"`
}

// policyStatusRevision is one pair of a revisions list.
type policyStatusRevision struct {
	PolicyID   *policyStatusUUID `json:"policy_id"`
	RevisionID *policyStatusUUID `json:"revision_id"`
}

// policyStatusUUID is a policy_id or revision_id. The control plane decodes
// both into a UUID type, so a value that is not a UUID string fails its decode
// and answers malformed_policy_status, not invalid_policy_status. The mock
// accepts the canonical 8-4-4-4-12 form uuidRe matches, the form the pull
// serves and the agent echoes.
type policyStatusUUID string

// UnmarshalJSON refuses a value that is not a JSON string in UUID form.
func (u *policyStatusUUID) UnmarshalJSON(data []byte) error {
	var v string
	if err := json.Unmarshal(data, &v); err != nil {
		return fmt.Errorf("a policy_id or revision_id is not a string: %w", err)
	}
	if !uuidRe.MatchString(v) {
		return errors.New("a policy_id or revision_id is not a UUID")
	}
	*u = policyStatusUUID(v)
	return nil
}

// decodePolicyStatus decodes exactly one report object from data, refusing
// unknown members anywhere in it, a value of the wrong JSON type, a body that
// is empty or not one object (null included), and any data after the object.
// Each of these answers 400 malformed_policy_status.
func decodePolicyStatus(data []byte) (*policyStatusBody, error) {
	var req *policyStatusBody
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, errors.New("the body is null, not a JSON object")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("the body carries data after the report")
	}
	return req, nil
}

// checkPolicyStatus runs the contract's rules over a decoded report and
// returns the detail of the first one it breaks, naming the member, or "" when
// the report is valid. Every one of them answers 400 invalid_policy_status. The
// detail never quotes a value the agent sent.
func checkPolicyStatus(req *policyStatusBody) string {
	switch {
	case req.Enforcement == nil:
		return "enforcement is required."
	case !validPolicyEnforcement(*req.Enforcement):
		return "enforcement is not one of enforcing, disabled and unavailable."
	}
	if a := req.Applied; a != nil {
		if a.Fingerprint != nil && !isBase64Digest(*a.Fingerprint) {
			return "applied.fingerprint is not 32 bytes in standard base64 with padding."
		}
		if detail := checkPolicyStatusRevisions("applied.revisions", a.Revisions); detail != "" {
			return detail
		}
	}
	if j := req.Rejected; j != nil {
		switch {
		case j.Fingerprint == nil:
			return "rejected.fingerprint is required."
		case !isBase64Digest(*j.Fingerprint):
			return "rejected.fingerprint is not 32 bytes in standard base64 with padding."
		}
		if detail := checkPolicyStatusRevisions("rejected.revisions", j.Revisions); detail != "" {
			return detail
		}
		if detail := checkPolicyStatusReason(j.Reason); detail != "" {
			return detail
		}
	}
	if d := req.Drops; d != nil {
		for _, c := range []struct {
			name  string
			value *int64
		}{{"drops.packets", d.Packets}, {"drops.bytes", d.Bytes}} {
			switch {
			case c.value == nil:
				return c.name + " is required."
			case *c.value < 0:
				return c.name + " is negative."
			}
		}
	}
	return ""
}

// validPolicyEnforcement reports whether e is inside the closed enforcement
// enum.
func validPolicyEnforcement(e string) bool {
	switch e {
	case api.PolicyEnforcementEnforcing, api.PolicyEnforcementDisabled, api.PolicyEnforcementUnavailable:
		return true
	default:
		return false
	}
}

// zeroUUID is the all-zero UUID, which the contract refuses as a policy_id or
// revision_id, and as the session id of a relay offer.
const zeroUUID = "00000000-0000-0000-0000-000000000000"

// checkPolicyStatusRevisions checks one revisions list; field names the list
// in the detail. The list is required and holds at most 4096 pairs, each with
// a non-zero policy_id and revision_id, strictly ascending by policy_id, which
// also refuses a policy_id that repeats. The ids compare case-insensitively,
// in the byte order the control plane compares its decoded UUIDs in.
func checkPolicyStatusRevisions(field string, revisions *[]policyStatusRevision) string {
	if revisions == nil {
		return field + " is required and must be an array, not null."
	}
	list := *revisions
	if len(list) > maxPolicyStatusRevisions {
		return fmt.Sprintf("%s carries %d revisions, at most %d are accepted.", field, len(list), maxPolicyStatusRevisions)
	}
	for i, ref := range list {
		switch {
		case ref.PolicyID == nil:
			return fmt.Sprintf("%s[%d].policy_id is required.", field, i)
		case ref.RevisionID == nil:
			return fmt.Sprintf("%s[%d].revision_id is required.", field, i)
		case string(*ref.PolicyID) == zeroUUID:
			return fmt.Sprintf("%s[%d].policy_id is the zero UUID.", field, i)
		case string(*ref.RevisionID) == zeroUUID:
			return fmt.Sprintf("%s[%d].revision_id is the zero UUID.", field, i)
		case i > 0 && strings.ToLower(string(*list[i-1].PolicyID)) >= strings.ToLower(string(*ref.PolicyID)):
			return fmt.Sprintf("%s[%d].policy_id is not above the one before it; revisions must be strictly ascending by policy_id.", field, i)
		}
	}
	return ""
}

// checkPolicyStatusReason checks a rejection reason: required, 1 to 1024 bytes
// of valid UTF-8, and free of control characters (U+0000 to U+001F, U+007F).
// encoding/json turns invalid UTF-8 in a string into U+FFFD while it decodes,
// here as on the control plane, so the UTF-8 rule never refuses a reason that
// arrives over the wire; the mock checks it all the same, as the control plane
// does.
func checkPolicyStatusReason(reason *string) string {
	switch {
	case reason == nil:
		return "rejected.reason is required."
	case *reason == "":
		return "rejected.reason is empty."
	case len(*reason) > maxPolicyStatusReason:
		return fmt.Sprintf("rejected.reason is %d bytes, at most %d are accepted.", len(*reason), maxPolicyStatusReason)
	case !utf8.ValidString(*reason):
		return "rejected.reason is not valid UTF-8."
	}
	for _, c := range *reason {
		if c <= 0x1f || c == 0x7f {
			return fmt.Sprintf("rejected.reason carries the control character U+%04X.", c)
		}
	}
	return ""
}

// derivePolicyStatus derives the status of a valid report against the policy
// block the state fixture serves now, first match wins: not_enforced when
// enforcement is not enforcing; rejected when the report rejects the served
// block's fingerprint; applied when the applied fingerprint is the served one,
// or the applied member carries none and the fixture serves policy: null;
// pending otherwise. It compares the fingerprint strings the fixture holds and
// the report echoes: the mock never derives a fingerprint from the rules it
// serves.
func (s *Server) derivePolicyStatus(req *policyStatusBody) string {
	s.stateFixtureMu.RLock()
	served := s.stateFixture.Policy != nil
	var servedFingerprint string
	if served {
		servedFingerprint = s.stateFixture.Policy.Fingerprint
	}
	s.stateFixtureMu.RUnlock()

	switch {
	case *req.Enforcement != api.PolicyEnforcementEnforcing:
		return nodePolicyNotEnforced
	case req.Rejected != nil && served && *req.Rejected.Fingerprint == servedFingerprint:
		return nodePolicyRejected
	case req.Applied != nil && req.Applied.Fingerprint == nil && !served:
		return nodePolicyApplied
	case req.Applied != nil && req.Applied.Fingerprint != nil && served && *req.Applied.Fingerprint == servedFingerprint:
		return nodePolicyApplied
	default:
		return nodePolicyPending
	}
}

// maxIngressStatusBody is the contract's 2 MiB cap on an ingress status
// report, the mock's own copy of the number.
const maxIngressStatusBody = 2 << 20

// handleIngressStatus handles PUT /v1/nodes/{id}/ingress-status, the bridge's
// report of whether its local configuration serves public ingress and of the
// state of each ingress rule, of its targets and of its client certificate
// requirement: whether the bridge enforces it and the last client it refused
// per reason. It enforces the contract's gates in order: the 2 MiB body cap
// (413 ingress_status_body_too_large), the strict decode of
// decodeIngressStatus, which answers 400 malformed_ingress_status, and the
// rules of checkIngressStatus over each rule entry, its target entries, its
// client_auth_enforced and its refusal entries, which answer 400
// malformed_ingress_status or invalid_ingress_status. The 200 answer
// carries accepted_at. Every answer of the handler carries Cache-Control:
// no-store, as the contract asks. The counter increments only on the 200. As
// for policy-status, the bearer gate is the only check of the node: the path
// id is not compared with it.
//
// The decode target is mock-local rather than api.IngressStatusRequest, for the
// reason handlePolicyStatus gives: the agent's struct turns a missing or null
// state into the empty string, while the mock's pointer keeps it missing, so an
// agent that drops the member is refused with the detail the control plane
// writes for it.
func (s *Server) handleIngressStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, maxIngressStatusBody)
	// The cap lies above maxCapturedBody, so the capture keeps up to the cap
	// rather than up to maxCapturedBody, and a report at the cap is captured
	// whole.
	data, err := s.captureBodyLimit("ingress-status", r, maxIngressStatusBody)
	if err == nil && len(data) == maxIngressStatusBody {
		// captureBodyLimit stops reading at the cap, so the MaxBytesReader
		// beneath it never reads the byte that would trip it. Draining the
		// rest tells a body of exactly 2 MiB from a longer one, as in
		// handleHandshakes.
		_, err = io.Copy(io.Discard, r.Body)
	}
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "ingress_status_body_too_large",
				fmt.Sprintf("request body exceeds the %d-byte ingress status cap.", maxIngressStatusBody))
			return
		}
		writeProblem(w, r, http.StatusBadRequest, "malformed_ingress_status", "invalid request body")
		return
	}

	req, err := decodeIngressStatus(data)
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "malformed_ingress_status",
			"request body is not a valid ingress status report: "+err.Error())
		return
	}
	if code, detail := checkIngressStatus(req); code != "" {
		writeProblem(w, r, http.StatusBadRequest, code, detail)
		return
	}

	s.ingressStatusCount.Add(1)
	writeJSON(w, http.StatusOK, api.IngressStatusResponse{AcceptedAt: time.Now().UTC()})
}

// ingressStatusBody is the mock's reading of an ingress status report. State is
// a pointer, so a missing or null state decodes to nil and reads as missing, as
// the contract has it. The rule entries stay undecoded until
// checkIngressStatus decodes each one on its own, so a detail names the entry
// by its index; a null rules decodes to nil and reads as no entries.
type ingressStatusBody struct {
	State *string            `json:"state"`
	Rules *[]json.RawMessage `json:"rules"`
}

// ingressStatusRuleEntry is the mock's reading of one rule entry. Every member
// is a pointer or raw JSON, so the presence rules can tell an omitted member
// from a sent one; a member sent as null reads as omitted, as on the control
// plane.
type ingressStatusRuleEntry struct {
	ID                *string `json:"id"`
	Listener          *string `json:"listener"`
	ListenerReason    *string `json:"listener_reason"`
	Certificate       *string `json:"certificate"`
	CertificateReason *string `json:"certificate_reason"`
	Dial              *string `json:"dial"`
	DialReason        *string `json:"dial_reason"`
	DialAgeSeconds    *int64  `json:"dial_age_seconds"`
	// Targets stay undecoded until decodeIngressStatusTargets decodes each
	// target entry on its own, so a detail names the target entry by its
	// index. An absent targets, a null and [] carry no entries.
	Targets *[]json.RawMessage `json:"targets"`
	// ClientAuthEnforced and ClientRefusals stay undecoded until
	// decodeIngressStatusClientAuth decodes them, so a value of the wrong
	// JSON type earns the contract's sentence for its member and not "is not
	// a valid rule entry". An absent member holds nil and a null the bytes
	// null; both read as omitted.
	ClientAuthEnforced json.RawMessage `json:"client_auth_enforced"`
	ClientRefusals     json.RawMessage `json:"client_refusals"`
	// targets are the target entries decodeIngressStatusTargets decoded from
	// Targets, in body order; nil for an entry without target entries.
	targets []ingressStatusTargetEntry
	// clientAuthEnforced is true when ClientAuthEnforced is true. Absent,
	// null and false all read as false, as the contract has it.
	clientAuthEnforced bool
	// clientRefusals are the refusal entries decodeIngressStatusClientAuth
	// decoded from ClientRefusals, in body order; nil for an entry without
	// refusal entries.
	clientRefusals []ingressStatusRefusalEntry
}

// ingressStatusRefusalEntry is the mock's reading of one entry of a rule
// entry's client_refusals, the contract's
// IngressStatusReportRuleClientRefusal. Both members are pointers, so a
// missing or null member reads as missing, which its rule refuses: the
// contract requires both.
type ingressStatusRefusalEntry struct {
	Reason     *string `json:"reason"`
	AgeSeconds *int64  `json:"age_seconds"`
}

// ingressStatusRefusalMembers maps each member of a refusal entry onto the
// sentence that refuses its value, without the indices. A value outside the
// member's rule and a value of the wrong JSON type, a number that is no
// integer included, earn the same sentence. A name outside the map is a
// member the contract does not define.
var ingressStatusRefusalMembers = map[string]string{
	"reason":      ".reason is not a reason token",
	"age_seconds": fmt.Sprintf(".age_seconds is outside 0..%d", api.MaxIngressStatusRefusalAgeSeconds),
}

// ingressStatusTargetEntry is the mock's reading of one target entry of a
// rule entry. Every member is a pointer, for the reason
// ingressStatusRuleEntry gives.
type ingressStatusTargetEntry struct {
	NodeID         *string `json:"node_id"`
	Port           *int    `json:"port"`
	Dial           *string `json:"dial"`
	DialReason     *string `json:"dial_reason"`
	DialAgeSeconds *int64  `json:"dial_age_seconds"`
}

// decodeIngressStatus strict-decodes the body as exactly one ingress status
// report: a JSON object without unknown members and with nothing after it.
func decodeIngressStatus(data []byte) (*ingressStatusBody, error) {
	var req *ingressStatusBody
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, errors.New("the body is null, not a JSON object")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("the body carries data after the report")
	}
	return req, nil
}

// checkIngressStatus runs the contract's rules over a decoded report and
// returns the code and detail of the first breach, or two empty strings when
// the report is valid. The shape rules, over the state, over every rule entry,
// over the target entries of each and then over its client_auth_enforced and
// its refusal entries, answer malformed_ingress_status; then the consistency
// rules, an opted-out report with entries, an id that repeats an earlier
// entry, an entry that breaks the presence rules, a target entry that repeats
// an earlier one of its rule or breaks the presence rules of a target, a
// client_auth_enforced of true beside a listener of not_listening, refusal
// entries beside a client_auth_enforced that is not true, and a refusal entry
// that repeats the reason of an earlier one of its rule, answer
// invalid_ingress_status. The details are the control plane's sentences
// (plexsphere/plexsphere@8c76f19 internal/transport/http/v1/ingressstatus/handler.go),
// except that an entry that is no object, carries an unknown member or a
// member of the wrong type reads "is not a valid rule entry", and a target
// entry of that kind "is not a valid target entry". A detail never quotes an
// id or a reason of the body. The control plane judges the JSON type of
// client_auth_enforced and client_refusals while it decodes the entry, and
// checks the two members against listener and client_auth_enforced with the
// presence rows; the mock runs both checks after those of the entry's target
// entries, so a body that breaks two rules can earn another detail here. The
// mock accepts canonical ids only (api.ValidIngressRuleID and
// api.ValidIngressTargetNodeID), which is narrower than the control plane's
// parser and wide enough for what plexd sends.
func checkIngressStatus(req *ingressStatusBody) (code, detail string) {
	const malformed, invalid = "malformed_ingress_status", "invalid_ingress_status"
	switch {
	case req.State == nil:
		return malformed, "state is missing"
	case *req.State != api.IngressStateEnabled && *req.State != api.IngressStateOptedOut:
		return malformed, "state is not one of enabled and opted_out"
	case req.Rules == nil:
		return "", ""
	}
	raw := *req.Rules
	if len(raw) > api.MaxIngressStatusRules {
		return malformed, fmt.Sprintf("rules carries more than %d entries", api.MaxIngressStatusRules)
	}
	entries := make([]ingressStatusRuleEntry, len(raw))
	for i, entry := range raw {
		dec := json.NewDecoder(bytes.NewReader(entry))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&entries[i]); err != nil {
			return malformed, fmt.Sprintf("rules[%d] is not a valid rule entry", i)
		}
		if detail := checkIngressStatusRuleShape(entries[i]); detail != "" {
			return malformed, fmt.Sprintf("rules[%d]%s", i, detail)
		}
		targets, detail := decodeIngressStatusTargets(entries[i].Targets)
		if detail != "" {
			return malformed, fmt.Sprintf("rules[%d]%s", i, detail)
		}
		entries[i].targets = targets
		enforced, refusals, detail := decodeIngressStatusClientAuth(entries[i].ClientAuthEnforced, entries[i].ClientRefusals)
		if detail != "" {
			return malformed, fmt.Sprintf("rules[%d]%s", i, detail)
		}
		entries[i].clientAuthEnforced, entries[i].clientRefusals = enforced, refusals
	}

	if *req.State == api.IngressStateOptedOut && len(entries) > 0 {
		return invalid, "an opted-out bridge reports no rules"
	}
	first := make(map[string]int, len(entries))
	for i, e := range entries {
		// Two spellings of one UUID repeat each other.
		id := strings.ToLower(*e.ID)
		if j, seen := first[id]; seen {
			return invalid, fmt.Sprintf("rules[%d].id repeats rules[%d].id", i, j)
		}
		first[id] = i
		if detail := checkIngressStatusRulePresence(e); detail != "" {
			return invalid, fmt.Sprintf("rules[%d] %s", i, detail)
		}
		if detail := checkIngressStatusTargets(i, e.targets); detail != "" {
			return invalid, detail
		}
		if detail := checkIngressStatusClientAuth(i, e); detail != "" {
			return invalid, detail
		}
	}
	return "", ""
}

// checkIngressStatusRuleShape applies the member rules of one rule entry in
// the order the contract lists the members and returns the detail of the
// first broken one, without the entry's index, or "". A member the entry
// omits passes here unless the contract requires it.
func checkIngressStatusRuleShape(e ingressStatusRuleEntry) string {
	oneOf := func(v *string, values ...string) bool { return v == nil || slices.Contains(values, *v) }
	reason := func(v *string) bool { return v == nil || api.ValidIngressReason(*v) }
	switch {
	case e.ID == nil || !api.ValidIngressRuleID(*e.ID):
		return ".id is not a rule id"
	case e.Listener == nil || !oneOf(e.Listener, api.IngressListenerListening, api.IngressListenerNotListening):
		return ".listener is not one of listening and not_listening"
	case !reason(e.ListenerReason):
		return ".listener_reason is not a reason token"
	case !oneOf(e.Certificate, api.IngressCertificateNotRequired, api.IngressCertificateReady, api.IngressCertificateNotReady):
		return ".certificate is not one of not_required, ready and not_ready"
	case !reason(e.CertificateReason):
		return ".certificate_reason is not a reason token"
	case !oneOf(e.Dial, api.IngressDialNone, api.IngressDialSucceeded, api.IngressDialFailed):
		return ".dial is not one of none, succeeded and failed"
	case !reason(e.DialReason):
		return ".dial_reason is not a reason token"
	case e.DialAgeSeconds != nil && (*e.DialAgeSeconds < 0 || *e.DialAgeSeconds > api.MaxIngressStatusDialAgeSeconds):
		return fmt.Sprintf(".dial_age_seconds is outside 0..%d", api.MaxIngressStatusDialAgeSeconds)
	}
	return ""
}

// decodeIngressStatusTargets decodes the target entries of one rule entry in
// body order, each on its own with unknown members refused, applies the member
// rules of each, and returns them, or the detail of the first breach without
// the rule entry's index: more than api.MaxIngressStatusTargets entries, an
// entry that is no object, carries an unknown member or a member of the wrong
// type, or an entry checkIngressStatusTargetShape refuses. An absent targets,
// a null and [] return nil: the rule entry carries no target entries. A null
// entry decodes as an entry without members, which
// checkIngressStatusTargetShape refuses for its node_id.
func decodeIngressStatusTargets(raw *[]json.RawMessage) ([]ingressStatusTargetEntry, string) {
	if raw == nil || len(*raw) == 0 {
		return nil, ""
	}
	if len(*raw) > api.MaxIngressStatusTargets {
		return nil, fmt.Sprintf(".targets carries more than %d entries", api.MaxIngressStatusTargets)
	}
	targets := make([]ingressStatusTargetEntry, len(*raw))
	for j, entry := range *raw {
		dec := json.NewDecoder(bytes.NewReader(entry))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&targets[j]); err != nil {
			return nil, fmt.Sprintf(".targets[%d] is not a valid target entry", j)
		}
		if detail := checkIngressStatusTargetShape(targets[j]); detail != "" {
			return nil, fmt.Sprintf(".targets[%d]%s", j, detail)
		}
	}
	return targets, ""
}

// checkIngressStatusTargetShape applies the member rules of one target entry
// in the order the contract lists the members and returns the detail of the
// first broken one, without the indices, or "". node_id, port and dial are
// required; whether the entry carries dial_reason and dial_age_seconds as its
// dial asks is the question of checkIngressStatusTargets.
func checkIngressStatusTargetShape(t ingressStatusTargetEntry) string {
	switch {
	case t.NodeID == nil || !api.ValidIngressTargetNodeID(*t.NodeID):
		return ".node_id is not a Node id"
	case t.Port == nil || *t.Port < 1 || *t.Port > 65535:
		return ".port is outside 1..65535"
	case t.Dial == nil || !slices.Contains([]string{api.IngressDialNone, api.IngressDialSucceeded, api.IngressDialFailed}, *t.Dial):
		return ".dial is not one of none, succeeded and failed"
	case t.DialReason != nil && !api.ValidIngressReason(*t.DialReason):
		return ".dial_reason is not a reason token"
	case t.DialAgeSeconds != nil && (*t.DialAgeSeconds < 0 || *t.DialAgeSeconds > api.MaxIngressStatusDialAgeSeconds):
		return fmt.Sprintf(".dial_age_seconds is outside 0..%d", api.MaxIngressStatusDialAgeSeconds)
	}
	return ""
}

// decodeIngressStatusClientAuth decodes the client_auth_enforced and the
// client_refusals of one rule entry and returns whether the entry says that
// the bridge enforces the requirement and its refusal entries in body order,
// or the detail of the first breach without the rule entry's index:
// a client_auth_enforced other than true, false and null, a client_refusals
// that is no array or holds more than api.MaxIngressStatusClientRefusals
// entries, and then a refusal entry decodeIngressStatusRefusal refuses, named
// by its index. An absent member reads as null. An absent client_refusals, a
// null and [] return nil: the entry carries no refusal entries.
func decodeIngressStatusClientAuth(enforcedRaw, refusalsRaw json.RawMessage) (enforced bool, refusals []ingressStatusRefusalEntry, detail string) {
	var flag *bool
	if len(enforcedRaw) > 0 {
		if err := json.Unmarshal(enforcedRaw, &flag); err != nil {
			return false, nil, ".client_auth_enforced is not a boolean"
		}
	}
	var raw []json.RawMessage
	if len(refusalsRaw) > 0 {
		if err := json.Unmarshal(refusalsRaw, &raw); err != nil {
			return false, nil, ".client_refusals is not an array"
		}
	}
	if len(raw) > api.MaxIngressStatusClientRefusals {
		return false, nil, fmt.Sprintf(".client_refusals carries more than %d entries", api.MaxIngressStatusClientRefusals)
	}
	if len(raw) > 0 {
		refusals = make([]ingressStatusRefusalEntry, len(raw))
	}
	for j, entry := range raw {
		if refusals[j], detail = decodeIngressStatusRefusal(entry); detail != "" {
			return false, nil, fmt.Sprintf(".client_refusals[%d]%s", j, detail)
		}
	}
	return flag != nil && *flag, refusals, ""
}

// decodeIngressStatusRefusal decodes one refusal entry and applies the rules
// of its members, and returns it, or the detail naming the first breach,
// without the indices, as the control plane words it: " is not an object"
// for an entry that is no JSON object and not null; " carries the unknown
// member <name>" for a member the contract does not define whose name is a
// token of the reason grammar, and " carries a member
// IngressStatusReportRuleClientRefusal does not define" for any other
// unknown member, the first in sorted order of several, as
// decodeUserAccessStatusEntry does; then the sentence of a member of the wrong
// JSON type, the first in body order, before any value rule runs, as on the
// control plane, so {"reason":"Expired","age_seconds":"1"} earns the sentence
// of age_seconds; then the sentence of reason, for one that is missing, null
// or no reason token, and of age_seconds, for one that is missing, null or
// outside its range. Members match by their exact name. A null entry decodes as an entry without members,
// which the rule of reason refuses, as on the control plane.
func decodeIngressStatusRefusal(raw json.RawMessage) (ingressStatusRefusalEntry, string) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return ingressStatusRefusalEntry{}, " is not an object"
	}
	for _, name := range slices.Sorted(maps.Keys(members)) {
		if _, known := ingressStatusRefusalMembers[name]; known {
			continue
		}
		if api.ValidIngressReason(name) {
			return ingressStatusRefusalEntry{}, " carries the unknown member " + name
		}
		return ingressStatusRefusalEntry{}, " carries a member IngressStatusReportRuleClientRefusal does not define"
	}
	var r ingressStatusRefusalEntry
	if err := json.Unmarshal(raw, &r); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			if detail, known := ingressStatusRefusalMembers[typeErr.Field]; known {
				return ingressStatusRefusalEntry{}, detail
			}
		}
		return ingressStatusRefusalEntry{}, " is not a valid refusal entry"
	}
	switch {
	case r.Reason == nil || !api.ValidIngressReason(*r.Reason):
		return ingressStatusRefusalEntry{}, ingressStatusRefusalMembers["reason"]
	case r.AgeSeconds == nil || *r.AgeSeconds < 0 || *r.AgeSeconds > api.MaxIngressStatusRefusalAgeSeconds:
		return ingressStatusRefusalEntry{}, ingressStatusRefusalMembers["age_seconds"]
	}
	return r, ""
}

// ingressStatusPresenceRow is one row of a presence table: whether the entry
// sent member, whether the facet it depends on calls for it, and the sentence
// naming the facet value that decides the row.
type ingressStatusPresenceRow struct {
	member       string
	sent, wanted bool
	because      string
}

// firstBrokenIngressStatusRow returns the sentence naming the first row whose
// member is sent without being called for, or called for without being sent,
// or "" when every row holds.
func firstBrokenIngressStatusRow(rows []ingressStatusPresenceRow) string {
	for _, row := range rows {
		switch {
		case row.sent && !row.wanted:
			return "carries " + row.member + " while " + row.because
		case !row.sent && row.wanted:
			return "misses " + row.member + " while " + row.because
		}
	}
	return ""
}

// checkIngressStatusTargets applies the rules that tie the target entries of
// rule entry i to each other and to their own members: no entry repeats the
// node_id, compared without case, and the port of an earlier one, and each
// carries dial_reason exactly when its dial is failed and dial_age_seconds
// exactly when its dial is succeeded or failed. An entry is checked for a
// repeat before its presence rows. It returns the detail of the first breach,
// naming the entries by both indices, or "".
func checkIngressStatusTargets(i int, targets []ingressStatusTargetEntry) string {
	type targetKey struct {
		nodeID string
		port   int
	}
	first := make(map[targetKey]int, len(targets))
	for j, t := range targets {
		// Two spellings of one UUID name one Node.
		key := targetKey{nodeID: strings.ToLower(*t.NodeID), port: *t.Port}
		if k, seen := first[key]; seen {
			return fmt.Sprintf("rules[%d].targets[%d] repeats rules[%d].targets[%d]", i, j, i, k)
		}
		first[key] = j
		dialIs := "dial is " + *t.Dial
		dialled := *t.Dial == api.IngressDialSucceeded || *t.Dial == api.IngressDialFailed
		if detail := firstBrokenIngressStatusRow([]ingressStatusPresenceRow{
			{"dial_reason", t.DialReason != nil, *t.Dial == api.IngressDialFailed, dialIs},
			{"dial_age_seconds", t.DialAgeSeconds != nil, dialled, dialIs},
		}); detail != "" {
			return fmt.Sprintf("rules[%d].targets[%d] %s", i, j, detail)
		}
	}
	return ""
}

// checkIngressStatusRulePresence applies the presence table of one rule entry:
// listener_reason, certificate and dial depend on listener, certificate_reason
// on certificate, and dial_reason and dial_age_seconds on dial, each sent
// exactly when its facet holds the value that calls for it, and target entries
// stand only beside a listener that is listening. The rows run in that order
// and stop at the first broken one, so a row that depends on an omitted
// certificate or dial runs only for a rule that does not listen, and listener
// is the facet that decides it. It returns the sentence naming the member and
// the facet value that decides the row, or "".
func checkIngressStatusRulePresence(e ingressStatusRuleEntry) string {
	value := func(v *string) string {
		if v == nil {
			return ""
		}
		return *v
	}
	listenerIs := "listener is " + *e.Listener
	certificateIs, dialIs := listenerIs, listenerIs
	if e.Certificate != nil {
		certificateIs = "certificate is " + *e.Certificate
	}
	if e.Dial != nil {
		dialIs = "dial is " + *e.Dial
	}
	listening := *e.Listener == api.IngressListenerListening
	dial := value(e.Dial)
	// targets is optional beside a listening rule, so its row asks for it
	// whenever it is sent there and refuses it only where the rule does not
	// listen.
	hasTargets := len(e.targets) > 0
	return firstBrokenIngressStatusRow([]ingressStatusPresenceRow{
		{"listener_reason", e.ListenerReason != nil, !listening, listenerIs},
		{"certificate", e.Certificate != nil, listening, listenerIs},
		{"certificate_reason", e.CertificateReason != nil, value(e.Certificate) == api.IngressCertificateNotReady, certificateIs},
		{"dial", e.Dial != nil, listening, listenerIs},
		{"dial_reason", e.DialReason != nil, dial == api.IngressDialFailed, dialIs},
		{"dial_age_seconds", e.DialAgeSeconds != nil, dial == api.IngressDialSucceeded || dial == api.IngressDialFailed, dialIs},
		{"targets", hasTargets, hasTargets && listening, listenerIs},
	})
}

// checkIngressStatusClientAuth applies the rules that tie the
// client_auth_enforced and the refusal entries of rule entry i to its
// listener and to each other: client_auth_enforced is true only beside a
// listener that is listening, refusal entries stand only beside a
// client_auth_enforced that is true, and no refusal entry repeats the reason
// of an earlier one, since a bridge sends the last refusal per reason. A
// client_auth_enforced of false or null and an entry without refusal entries
// pass beside either listener. The two presence rows run before the repeat.
// It returns the detail of the first breach, naming the refusal entries by
// both indices and never their reason, or "".
func checkIngressStatusClientAuth(i int, e ingressStatusRuleEntry) string {
	listening := *e.Listener == api.IngressListenerListening
	hasRefusals := len(e.clientRefusals) > 0
	if detail := firstBrokenIngressStatusRow([]ingressStatusPresenceRow{
		{"client_auth_enforced", e.clientAuthEnforced, e.clientAuthEnforced && listening, "listener is " + *e.Listener},
		{"client_refusals", hasRefusals, hasRefusals && e.clientAuthEnforced, "client_auth_enforced is not true"},
	}); detail != "" {
		return fmt.Sprintf("rules[%d] %s", i, detail)
	}
	first := make(map[string]int, len(e.clientRefusals))
	for j, r := range e.clientRefusals {
		if k, seen := first[*r.Reason]; seen {
			return fmt.Sprintf("rules[%d].client_refusals[%d] repeats rules[%d].client_refusals[%d]", i, j, i, k)
		}
		first[*r.Reason] = j
	}
	return ""
}

// The contract's numbers for a user access status report, the mock's own
// copies: the 64 KiB body cap, at most 256 provider entries, and the range
// 0..1024 of an entry's connected_devices.
const (
	maxUserAccessStatusBody       = 64 << 10
	maxUserAccessStatusProviders  = 256
	maxUserAccessConnectedDevices = 1024
)

// The values of a user access status report's state and of an entry's
// health, the mock's own copies of the contract's strings.
const (
	userAccessStateEnabled  = "enabled"
	userAccessStateOptedOut = "opted_out"
	userAccessHealthUp      = "up"
	userAccessHealthDown    = "down"
)

// userAccessStatusDecodeDetail is the one detail of a body the JSON decoder
// refuses as a whole: one that is no JSON object, carries an unknown member
// of the report or data after it, or a providers that is no array. It is the
// control plane's sentence and names no part of the body, which the
// decoder's own message can quote.
const userAccessStatusDecodeDetail = "request body is not a valid user access status report; it carries only state and providers"

// handleUserAccessStatus handles PUT /v1/nodes/{id}/user-access-status, the
// bridge's report of whether its local configuration serves user access and
// of the health of each user access provider of its pull. It enforces the
// contract's gates in order: the 64 KiB body cap (413
// user_access_status_body_too_large), the strict decode of
// decodeUserAccessStatus, which answers 400 malformed_user_access_status,
// and the rules of checkUserAccessStatus, which answer 400
// malformed_user_access_status or invalid_user_access_status. The body is
// captured under user-access-status as it is read, before the decode and the
// rules judge it, so a refused report can be read back too; a body over the
// cap is not captured. The 200 answer carries accepted_at.
// Every answer of the handler carries Cache-Control: no-store, as the
// contract asks. The counter increments only on the 200. As for
// ingress-status, the bearer gate is the only check of the node: the path id
// is not compared with it.
//
// The decode target is mock-local rather than the agent's request type, for
// the reason handleIngressStatus gives: a pointer keeps a missing or null
// member missing, so an agent that drops one is refused with the detail the
// control plane writes for it.
func (s *Server) handleUserAccessStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, maxUserAccessStatusBody)
	// The cap lies below maxCapturedBody, so the read of captureBody reaches
	// the byte that trips the MaxBytesReader, and no drain is needed to tell a
	// body at the cap from a longer one.
	data, err := s.captureBody("user-access-status", r)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "user_access_status_body_too_large",
				fmt.Sprintf("request body exceeds the %d-byte user access status cap", maxUserAccessStatusBody))
			return
		}
		writeProblem(w, r, http.StatusBadRequest, "malformed_user_access_status", "invalid request body")
		return
	}

	req, ok := decodeUserAccessStatus(data)
	if !ok {
		writeProblem(w, r, http.StatusBadRequest, "malformed_user_access_status", userAccessStatusDecodeDetail)
		return
	}
	if code, detail := checkUserAccessStatus(req); code != "" {
		writeProblem(w, r, http.StatusBadRequest, code, detail)
		return
	}

	s.userAccessStatusCount.Add(1)
	writeJSON(w, http.StatusOK, userAccessStatusResponse{AcceptedAt: time.Now().UTC()})
}

// userAccessStatusResponse is the 200 body of
// PUT /v1/nodes/{id}/user-access-status, the mock's own copy of the
// contract's UserAccessStatusReportResponse.
type userAccessStatusResponse struct {
	AcceptedAt time.Time `json:"accepted_at"`
}

// userAccessStatusBody is the mock's reading of a user access status report.
// State is a pointer, so a missing or null state decodes to nil and reads as
// missing, as the contract has it. The provider entries stay undecoded until
// checkUserAccessStatus decodes each one on its own, so a detail names the
// entry by its index; a null providers decodes to nil and reads as no
// entries.
type userAccessStatusBody struct {
	State     *string            `json:"state"`
	Providers *[]json.RawMessage `json:"providers"`
}

// userAccessStatusEntry is the mock's reading of one provider entry. Every
// member is a pointer, so the presence rules can tell an omitted member from
// a sent one; a member sent as null reads as omitted, as on the control
// plane.
type userAccessStatusEntry struct {
	ID               *string `json:"id"`
	Health           *string `json:"health"`
	Reason           *string `json:"reason"`
	PublicKey        *string `json:"public_key"`
	ConnectedDevices *int64  `json:"connected_devices"`
}

// userAccessStatusEntryMembers maps each member of a provider entry onto the
// sentence that refuses its value, without the entry's index. A value
// outside the member's rule and a value of the wrong JSON type earn the same
// sentence. A name outside the map is a member the contract does not define.
var userAccessStatusEntryMembers = map[string]string{
	"id":                ".id is not a provider id",
	"health":            ".health is not one of up and down",
	"reason":            ".reason is not a reason token",
	"public_key":        ".public_key is not a WireGuard public key of 44 characters of standard base64",
	"connected_devices": fmt.Sprintf(".connected_devices is not between 0 and %d", maxUserAccessConnectedDevices),
}

// decodeUserAccessStatus strict-decodes the body as exactly one user access
// status report: a JSON object without unknown members and with nothing
// after it. It reports false for a body that is no such object. A null body
// decodes to a report without members, which checkUserAccessStatus refuses
// for its missing state, as the control plane does.
func decodeUserAccessStatus(data []byte) (userAccessStatusBody, bool) {
	var req userAccessStatusBody
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return userAccessStatusBody{}, false
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return userAccessStatusBody{}, false
	}
	return req, true
}

// checkUserAccessStatus runs the contract's rules over a decoded report and
// returns the code and detail of the first breach, or two empty strings when
// the report is valid. The shape rules, over the state and over every
// provider entry, the presence rules of an entry's health included, answer
// malformed_user_access_status; then the consistency rules, an opted-out
// report with entries and an id that repeats an earlier entry, answer
// invalid_user_access_status. Every entry passes the shape rules first, so a
// report that breaks both kinds answers malformed_user_access_status. The
// details are the control plane's sentences
// (plexsphere/plexsphere@4935e06 internal/transport/http/v1/useraccessstatus/handler.go),
// and a detail never quotes an id, a reason or a key of the body. The mock
// accepts canonical ids only (api.ValidIngressRuleID, the check the agent's
// provider ids pass), which is narrower than the control plane's parser and
// wide enough for what plexd sends. A reason is judged by
// api.ValidIngressReason, whose grammar, ^[a-z][a-z0-9_]{0,62}$, is the one
// the contract gives a user access reason.
func checkUserAccessStatus(req userAccessStatusBody) (code, detail string) {
	const malformed, invalid = "malformed_user_access_status", "invalid_user_access_status"
	switch {
	case req.State == nil:
		return malformed, "state is missing"
	case *req.State != userAccessStateEnabled && *req.State != userAccessStateOptedOut:
		return malformed, "state is not one of enabled and opted_out"
	case req.Providers == nil:
		return "", ""
	}
	raw := *req.Providers
	if len(raw) > maxUserAccessStatusProviders {
		return malformed, fmt.Sprintf("providers carries more than %d entries", maxUserAccessStatusProviders)
	}
	entries := make([]userAccessStatusEntry, len(raw))
	for i, entry := range raw {
		var detail string
		if entries[i], detail = decodeUserAccessStatusEntry(entry); detail == "" {
			detail = checkUserAccessStatusEntry(entries[i])
		}
		if detail != "" {
			return malformed, fmt.Sprintf("providers[%d]%s", i, detail)
		}
	}

	if *req.State == userAccessStateOptedOut && len(entries) > 0 {
		return invalid, "an opted-out bridge reports no providers"
	}
	first := make(map[string]int, len(entries))
	for i, e := range entries {
		// Two spellings of one UUID repeat each other.
		id := strings.ToLower(*e.ID)
		if j, seen := first[id]; seen {
			return invalid, fmt.Sprintf("providers[%d].id repeats providers[%d].id", i, j)
		}
		first[id] = i
	}
	return "", ""
}

// decodeUserAccessStatusEntry decodes one provider entry and returns it, or
// the detail naming what is wrong with it, without the entry's index: an
// entry that is no JSON object, a member the contract does not define, or a
// member of the wrong JSON type. Members match by their exact name. An
// unknown member is named only when its name is a token of the reason
// grammar, so nothing of the body beyond a short identifier reaches the
// detail; of several, the first in sorted order is named, so one body always
// earns one detail. A null entry decodes as an entry without members, which
// checkUserAccessStatusEntry refuses for its missing id.
func decodeUserAccessStatusEntry(raw json.RawMessage) (userAccessStatusEntry, string) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return userAccessStatusEntry{}, " is not an object"
	}
	for _, name := range slices.Sorted(maps.Keys(members)) {
		if _, known := userAccessStatusEntryMembers[name]; known {
			continue
		}
		if api.ValidIngressReason(name) {
			return userAccessStatusEntry{}, " carries the unknown member " + name
		}
		return userAccessStatusEntry{}, " carries a member UserAccessStatusReportProvider does not define"
	}
	var e userAccessStatusEntry
	if err := json.Unmarshal(raw, &e); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			if detail, known := userAccessStatusEntryMembers[typeErr.Field]; known {
				return userAccessStatusEntry{}, detail
			}
		}
		return userAccessStatusEntry{}, " is not a valid provider entry"
	}
	return e, ""
}

// checkUserAccessStatusEntry applies the member rules of one provider entry
// in the order the contract lists the members, then the presence rules of
// its health, and returns the detail of the first broken one, without the
// entry's index, or "". A down entry carries a reason and neither a
// public_key nor a connected_devices; an up entry carries no reason, and
// public_key and connected_devices are optional on it, since a vendor
// provider that is up sends neither.
func checkUserAccessStatusEntry(e userAccessStatusEntry) string {
	members := userAccessStatusEntryMembers
	switch {
	case e.ID == nil:
		return ".id is missing"
	case !api.ValidIngressRuleID(*e.ID):
		return members["id"]
	case e.Health == nil:
		return ".health is missing"
	case *e.Health != userAccessHealthUp && *e.Health != userAccessHealthDown:
		return members["health"]
	case e.Reason != nil && !api.ValidIngressReason(*e.Reason):
		return members["reason"]
	case e.PublicKey != nil && !validUserAccessPublicKey(*e.PublicKey):
		return members["public_key"]
	case e.ConnectedDevices != nil && (*e.ConnectedDevices < 0 || *e.ConnectedDevices > maxUserAccessConnectedDevices):
		return members["connected_devices"]
	}
	down := *e.Health == userAccessHealthDown
	switch {
	case down && e.Reason == nil:
		return ".reason is required while health is down"
	case down && e.PublicKey != nil:
		return ".public_key is set while health is down"
	case down && e.ConnectedDevices != nil:
		return ".connected_devices is set while health is down"
	case !down && e.Reason != nil:
		return ".reason is set while health is up"
	}
	return ""
}

// validUserAccessPublicKey reports whether s is a WireGuard public key as the
// contract spells it: 44 characters of standard base64 (pubKeyRe) that
// decode to 32 bytes. The strict decode also refuses a last character whose
// unused low bits are set, so one key has one spelling, as on the control
// plane.
func validUserAccessPublicKey(s string) bool {
	if !pubKeyRe.MatchString(s) {
		return false
	}
	key, err := base64.StdEncoding.Strict().DecodeString(s)
	return err == nil && len(key) == 32
}

// The contract's numbers for a site-to-site status report, the mock's own
// copies: the 64 KiB body cap and at most 256 tunnel entries.
const (
	maxSiteToSiteStatusBody    = 64 << 10
	maxSiteToSiteStatusTunnels = 256
)

// The values of a site-to-site status report's state and of an entry's
// health, the mock's own copies of the contract's strings.
const (
	siteToSiteStateEnabled  = "enabled"
	siteToSiteStateOptedOut = "opted_out"
	siteToSiteHealthUp      = "up"
	siteToSiteHealthDown    = "down"
)

// siteToSiteStatusDecodeDetail is the one detail of a body the JSON decoder
// refuses as a whole: one that is no JSON object, carries an unknown member
// of the report or data after it, or a tunnels that is no array. It is the
// control plane's sentence and names no part of the body, which the
// decoder's own message can quote.
const siteToSiteStatusDecodeDetail = "request body is not a valid site-to-site status report; it carries only state and tunnels"

// handleSiteToSiteStatus handles PUT /v1/nodes/{id}/site-to-site-status, the
// bridge's report of whether its local configuration serves site-to-site
// tunnels and of the health of each tunnel of its pull. It enforces the
// contract's gates in order: the 64 KiB body cap (413
// site_to_site_status_body_too_large), the strict decode of
// decodeSiteToSiteStatus, which answers 400 malformed_site_to_site_status,
// and the rules of checkSiteToSiteStatus, which answer 400
// malformed_site_to_site_status or invalid_site_to_site_status. The body is
// captured under site-to-site-status as it is read, before the decode and
// the rules judge it, so a refused report can be read back too; a body over
// the cap is not captured. The 200 answer carries accepted_at.
// Every answer of the handler carries Cache-Control: no-store, as the
// contract asks. The counter increments only on the 200. As for
// user-access-status, the bearer gate is the only check of the node: the
// path id is not compared with it.
//
// The decode target is mock-local rather than the agent's request type, for
// the reason handleIngressStatus gives: a pointer keeps a missing or null
// member missing, so an agent that drops one is refused with the detail the
// control plane writes for it.
func (s *Server) handleSiteToSiteStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, maxSiteToSiteStatusBody)
	// The cap lies below maxCapturedBody, so the read of captureBody reaches
	// the byte that trips the MaxBytesReader, and no drain is needed to tell a
	// body at the cap from a longer one.
	data, err := s.captureBody("site-to-site-status", r)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "site_to_site_status_body_too_large",
				fmt.Sprintf("request body exceeds the %d-byte site-to-site status cap", maxSiteToSiteStatusBody))
			return
		}
		writeProblem(w, r, http.StatusBadRequest, "malformed_site_to_site_status", "invalid request body")
		return
	}

	req, ok := decodeSiteToSiteStatus(data)
	if !ok {
		writeProblem(w, r, http.StatusBadRequest, "malformed_site_to_site_status", siteToSiteStatusDecodeDetail)
		return
	}
	if code, detail := checkSiteToSiteStatus(req); code != "" {
		writeProblem(w, r, http.StatusBadRequest, code, detail)
		return
	}

	s.siteToSiteStatusCount.Add(1)
	writeJSON(w, http.StatusOK, siteToSiteStatusResponse{AcceptedAt: time.Now().UTC()})
}

// siteToSiteStatusResponse is the 200 body of
// PUT /v1/nodes/{id}/site-to-site-status, the mock's own copy of the
// contract's SiteToSiteStatusReportResponse.
type siteToSiteStatusResponse struct {
	AcceptedAt time.Time `json:"accepted_at"`
}

// siteToSiteStatusBody is the mock's reading of a site-to-site status
// report. State is a pointer, so a missing or null state decodes to nil and
// reads as missing, as the contract has it. The tunnel entries stay
// undecoded until checkSiteToSiteStatus decodes each one on its own, so a
// detail names the entry by its index; a null tunnels decodes to nil and
// reads as no entries.
type siteToSiteStatusBody struct {
	State   *string            `json:"state"`
	Tunnels *[]json.RawMessage `json:"tunnels"`
}

// siteToSiteStatusEntry is the mock's reading of one tunnel entry. Every
// member is a pointer, so the presence rules can tell an omitted member from
// a sent one, an established of false included; a member sent as null reads
// as omitted, as on the control plane.
type siteToSiteStatusEntry struct {
	ID          *string `json:"id"`
	Health      *string `json:"health"`
	Reason      *string `json:"reason"`
	Established *bool   `json:"established"`
	PublicKey   *string `json:"public_key"`
}

// siteToSiteStatusEntryMembers maps each member of a tunnel entry onto the
// sentence that refuses its value, without the entry's index. A value
// outside the member's rule and a value of the wrong JSON type earn the same
// sentence. A name outside the map is a member the contract does not define.
var siteToSiteStatusEntryMembers = map[string]string{
	"id":          ".id is not a tunnel id",
	"health":      ".health is not one of up and down",
	"reason":      ".reason is not a reason token",
	"established": ".established is not a boolean",
	"public_key":  ".public_key is not a WireGuard public key of 44 characters of standard base64",
}

// decodeSiteToSiteStatus strict-decodes the body as exactly one site-to-site
// status report: a JSON object without unknown members and with nothing
// after it. It reports false for a body that is no such object. A null body
// decodes to a report without members, which checkSiteToSiteStatus refuses
// for its missing state, as the control plane does.
func decodeSiteToSiteStatus(data []byte) (siteToSiteStatusBody, bool) {
	var req siteToSiteStatusBody
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return siteToSiteStatusBody{}, false
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return siteToSiteStatusBody{}, false
	}
	return req, true
}

// checkSiteToSiteStatus runs the contract's rules over a decoded report and
// returns the code and detail of the first breach, or two empty strings when
// the report is valid. The shape rules, over the state and over every tunnel
// entry, the presence rules of an entry's health included, answer
// malformed_site_to_site_status; then the consistency rules, an opted-out
// report with entries and an id that repeats an earlier entry, answer
// invalid_site_to_site_status. Every entry passes the shape rules first, so
// a report that breaks both kinds answers malformed_site_to_site_status. The
// details are the control plane's sentences
// (plexsphere/plexsphere@4935e06 docs/reference/api/node-events.md), and a
// detail never quotes an id, a reason or a key of the body. The mock accepts
// canonical ids only (api.ValidSiteToSiteTunnelID, the check the agent's
// manager applies to a tunnel's id), which is narrower than the control
// plane's parser and wide enough for what plexd sends. A reason is judged by
// api.ValidIngressReason, whose grammar, ^[a-z][a-z0-9_]{0,62}$, is the one
// the contract gives a site-to-site reason.
func checkSiteToSiteStatus(req siteToSiteStatusBody) (code, detail string) {
	const malformed, invalid = "malformed_site_to_site_status", "invalid_site_to_site_status"
	switch {
	case req.State == nil:
		return malformed, "state is missing"
	case *req.State != siteToSiteStateEnabled && *req.State != siteToSiteStateOptedOut:
		return malformed, "state is not one of enabled and opted_out"
	case req.Tunnels == nil:
		return "", ""
	}
	raw := *req.Tunnels
	if len(raw) > maxSiteToSiteStatusTunnels {
		return malformed, fmt.Sprintf("tunnels carries more than %d entries", maxSiteToSiteStatusTunnels)
	}
	entries := make([]siteToSiteStatusEntry, len(raw))
	for i, entry := range raw {
		var detail string
		if entries[i], detail = decodeSiteToSiteStatusEntry(entry); detail == "" {
			detail = checkSiteToSiteStatusEntry(entries[i])
		}
		if detail != "" {
			return malformed, fmt.Sprintf("tunnels[%d]%s", i, detail)
		}
	}

	if *req.State == siteToSiteStateOptedOut && len(entries) > 0 {
		return invalid, "an opted-out bridge reports no tunnels"
	}
	first := make(map[string]int, len(entries))
	for i, e := range entries {
		// Two spellings of one UUID repeat each other.
		id := strings.ToLower(*e.ID)
		if j, seen := first[id]; seen {
			return invalid, fmt.Sprintf("tunnels[%d].id repeats tunnels[%d].id", i, j)
		}
		first[id] = i
	}
	return "", ""
}

// decodeSiteToSiteStatusEntry decodes one tunnel entry and returns it, or
// the detail naming what is wrong with it, without the entry's index: an
// entry that is no JSON object, a member the contract does not define, or a
// member of the wrong JSON type. Members match by their exact name. An
// unknown member is named only when its name is a token of the reason
// grammar, so nothing of the body beyond a short identifier reaches the
// detail; of several, the first in sorted order is named, so one body always
// earns one detail. A null entry decodes as an entry without members, which
// checkSiteToSiteStatusEntry refuses for its missing id.
func decodeSiteToSiteStatusEntry(raw json.RawMessage) (siteToSiteStatusEntry, string) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return siteToSiteStatusEntry{}, " is not an object"
	}
	for _, name := range slices.Sorted(maps.Keys(members)) {
		if _, known := siteToSiteStatusEntryMembers[name]; known {
			continue
		}
		if api.ValidIngressReason(name) {
			return siteToSiteStatusEntry{}, " carries the unknown member " + name
		}
		return siteToSiteStatusEntry{}, " carries a member SiteToSiteStatusReportTunnel does not define"
	}
	var e siteToSiteStatusEntry
	if err := json.Unmarshal(raw, &e); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			if detail, known := siteToSiteStatusEntryMembers[typeErr.Field]; known {
				return siteToSiteStatusEntry{}, detail
			}
		}
		return siteToSiteStatusEntry{}, " is not a valid tunnel entry"
	}
	return e, ""
}

// checkSiteToSiteStatusEntry applies the member rules of one tunnel entry
// in the order the contract lists the members, then the presence rules of
// its health, and returns the detail of the first broken one, without the
// entry's index, or "". An established of the wrong JSON type is refused by
// decodeSiteToSiteStatusEntry, so any established that reaches here is a
// boolean. A down entry carries a reason and neither an established nor a
// public_key; an up entry carries an established and no reason, and
// public_key is optional on it, since an ipsec or openvpn tunnel that is up
// sends none.
func checkSiteToSiteStatusEntry(e siteToSiteStatusEntry) string {
	members := siteToSiteStatusEntryMembers
	switch {
	case e.ID == nil:
		return ".id is missing"
	case !api.ValidSiteToSiteTunnelID(*e.ID):
		return members["id"]
	case e.Health == nil:
		return ".health is missing"
	case *e.Health != siteToSiteHealthUp && *e.Health != siteToSiteHealthDown:
		return members["health"]
	case e.Reason != nil && !api.ValidIngressReason(*e.Reason):
		return members["reason"]
	case e.PublicKey != nil && !validUserAccessPublicKey(*e.PublicKey):
		return members["public_key"]
	}
	down := *e.Health == siteToSiteHealthDown
	switch {
	case down && e.Reason == nil:
		return ".reason is required while health is down"
	case down && e.PublicKey != nil:
		return ".public_key is set while health is down"
	case down && e.Established != nil:
		return ".established is set while health is down"
	case !down && e.Reason != nil:
		return ".reason is set while health is up"
	case !down && e.Established == nil:
		return ".established is required while health is up"
	}
	return ""
}

// SetState updates the mutable state fixture returned by GET /v1/nodes/{id}/state
// and seeds the execution state machine from the configured executions block, so
// an entry configured mid-flight resumes on the callback roster: a configured
// ack or started status seeds that state, while pending seeds nothing and the
// first legal callback for it stays ack. Seeding is skip-if-present — a re-posted
// snapshot must never regress an execution the node has already advanced. The
// two locks are never held at once: execMu is taken only after stateFixtureMu is
// released.
//
// An entry carrying cancel_requested_at models the control plane's cancel of the
// Execution. The control plane ends a target that is still waiting at once, so
// when the entry's status is pending or ack the mock records it as cancelled:
// the entry drains from the next pull, and the node's late ack or started is
// answered 409 execution_already_terminal. The status checked is the tracked one
// when the mock tracks the id, otherwise the configured one, because the node may
// have advanced past what a re-posted fixture says. This is the one case in which
// SetState overwrites a tracked state. A started entry keeps its state and is
// served with the field, so the node can stop the run and report cancelled
// itself. A terminal one is left alone.
//
// Every configured session carrying a session_id is also recorded in the
// session registry, which is never pruned, so an id drained by a later snapshot
// stays distinguishable from one that was never configured.
func (s *Server) SetState(state api.NodeStateSnapshot) {
	s.stateFixtureMu.Lock()
	s.stateFixture = state
	if state.Sessions != nil {
		for _, session := range *state.Sessions {
			if session.SessionID != "" {
				s.sessionRegistry[session.SessionID] = session.Kind
			}
		}
	}
	s.stateFixtureMu.Unlock()

	s.execMu.Lock()
	defer s.execMu.Unlock()
	for _, exec := range state.Executions {
		status, tracked := s.execStates[exec.ExecutionID]
		if !tracked {
			status = exec.Status
		}
		// The cancel rule runs ahead of the skip-if-present check: a target the
		// node has already acknowledged is tracked, and a cancel ends it all the
		// same.
		if exec.CancelRequestedAt != nil &&
			(status == api.ExecutionStatusPending || status == api.ExecutionStatusAck) {
			s.execStates[exec.ExecutionID] = api.ExecutionStatusCancelled
			continue
		}
		if tracked {
			continue
		}
		switch exec.Status {
		case api.ExecutionStatusAck, api.ExecutionStatusStarted:
			s.execStates[exec.ExecutionID] = exec.Status
		}
	}
}

// GetState returns the current state fixture with the peers, executions,
// sessions, secrets, and shared_subnets slices normalized to non-nil so they
// always serialize as [] rather than null; the contract never sends null for
// shared_subnets. The bridge block's relay_peers member is served as [] when
// the configured relay block holds none, as a control plane that knows Areas
// serves it to every relaying bridge. The uplink block is served as
// {"serve":null,"uplinks":[]} when the fixture holds none, and its uplinks
// as [] when the configured block holds none, as the control plane sends the
// block to every node. The time_server member is served as {"serve":false}
// when the fixture holds none, as the control plane serves it to a node
// without the mark. One configured as null is served as null, which a node
// reads as no change, as it reads the pull of a control plane that predates
// the mark. The twenty-one envelope members carry no omitempty, so all keys
// are emitted (null for unpopulated blocks). The hooks
// block is left as configured: a fixture without one serves null, which keeps
// every hook a rollout installed. The dns block is left as configured too: a
// fixture without one serves null, which keeps the names the node holds. So
// is the failure_detection block: a fixture without one serves null, which
// keeps the failure-detection time the node holds. So is the state_freshness
// block: the default fixture has none and serves null, what a control plane
// without a maximum age sends. So is the area block: the default fixture has
// none and serves null, the state of a node the Areas do not shape. So is
// the agent_settings block: the default fixture has none and serves null,
// which keeps the settings the node holds. So is the plexd_release block:
// the default fixture has none and serves null, which pins no release.
//
// The result is a SHALLOW copy: the policy, state, reports, dns, and area
// pointers and the peers, executions, sessions, secrets, and shared_subnets
// backing arrays alias the live fixture, and so do the failure_detection,
// state_freshness, agent_settings, plexd_release and configured time_server
// bytes. The bridge pointer aliases it too unless relay_peers had to be
// filled in, which is done on a copy of the bridge and relay blocks; the
// other children of the bridge block alias the fixture either way.
// Reading is safe — SetState replaces the whole struct under the mutex, so no
// caller observes a half-written fixture — but callers must NOT mutate through
// the returned pointers or slices, which would race the state handler serving a
// concurrent request. Change the fixture with SetState instead.
func (s *Server) GetState() api.NodeStateSnapshot {
	s.stateFixtureMu.RLock()
	state := s.stateFixture
	s.stateFixtureMu.RUnlock()
	if state.Bridge != nil && state.Bridge.Relay != nil && state.Bridge.Relay.RelayPeers == nil {
		// Fill relay_peers in on copies: the fixture's bridge and relay
		// blocks are shared with every concurrent reader.
		bridge := *state.Bridge
		relay := *bridge.Relay
		relay.RelayPeers = []api.RelayPeer{}
		bridge.Relay = &relay
		state.Bridge = &bridge
	}
	if state.Peers == nil {
		state.Peers = []api.SnapshotPeer{}
	}
	if state.Executions == nil {
		state.Executions = []api.NodeStateExecution{}
	}
	if state.Sessions == nil {
		state.Sessions = &[]api.NodeStateSession{}
	}
	if state.Secrets == nil {
		state.Secrets = &[]api.NodeStateSecret{}
	}
	if state.SharedSubnets == nil {
		state.SharedSubnets = []api.NodeStateSharedSubnet{}
	}
	switch {
	case state.Uplink == nil:
		// The control plane always serves the block: serve null for a node
		// without the role, and the Area's uplinks, none here.
		state.Uplink = &api.NodeStateUplink{Uplinks: []api.NodeStateUplinkEntry{}}
	case state.Uplink.Uplinks == nil:
		uplink := *state.Uplink
		uplink.Uplinks = []api.NodeStateUplinkEntry{}
		state.Uplink = &uplink
	}
	if len(state.TimeServer) == 0 {
		state.TimeServer = json.RawMessage(`{"serve":false}`)
	}
	return state
}

// handleSetState handles PUT /test/state and POST /test/configure-state.
// Decoding is strict: a misspelled or renamed key anywhere in the envelope is a
// 400, not a 204 that silently stores a zero-valued block. Without this, a typo
// in a caller's "policy" key would leave Policy nil while the caller believes it
// configured a fingerprint.
func (s *Server) handleSetState(w http.ResponseWriter, r *http.Request) {
	data, err := s.captureBody("configure_state", r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	var state api.NodeStateSnapshot
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&state); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	s.SetState(state)
	w.WriteHeader(http.StatusNoContent)
}

// SetHeartbeatResponse updates the mutable heartbeat response fixture.
func (s *Server) SetHeartbeatResponse(resp api.HeartbeatResponse) {
	s.heartbeatFixtureMu.Lock()
	s.heartbeatFixture = resp
	s.heartbeatFixtureMu.Unlock()
}

// handleConfigureHeartbeat handles POST /test/configure-heartbeat.
func (s *Server) handleConfigureHeartbeat(w http.ResponseWriter, r *http.Request) {
	var resp api.HeartbeatResponse
	if !s.decodeBody(w, r, "configure_heartbeat", &resp) {
		return
	}
	s.SetHeartbeatResponse(resp)
	if resp.RotateKeys {
		s.keyRotationMu.Lock()
		s.rotationArmed = true
		s.keyRotationMu.Unlock()
	}
	w.WriteHeader(http.StatusNoContent)
}

// sessionTokenBody is the body of POST /test/session-token. Kind is ssh or
// desktop, and ssh when the body leaves it out.
type sessionTokenBody struct {
	SessionID          string   `json:"session_id"`
	Kind               string   `json:"kind"`
	User               string   `json:"user"`
	AllowedCommands    []string `json:"allowed_commands"`
	Mode               string   `json:"mode"`
	ApprovalRequired   bool     `json:"approval_required"`
	DirectPathDisabled bool     `json:"direct_path_disabled"`
	SuperuserDenied    bool     `json:"superuser_denied"`
	TTLSeconds         int      `json:"ttl_seconds"`
}

// sessionTokenTarget returns the target claim of the token body asks for, or
// the reason the control plane would sign no such target. An ssh target carries
// a user and may carry allowed_commands. A desktop target carries a mode, a
// user for new_desktop and for no other mode, and approval_required and
// direct_path_disabled each only when it is true, flat beside kind as the
// control plane signs them. An ssh target and a new_desktop target carry
// superuser_denied, only when it is true.
func sessionTokenTarget(body sessionTokenBody) (target map[string]any, refusal string) {
	target = map[string]any{"kind": body.Kind}
	if body.User != "" {
		target["user"] = body.User
	}
	switch body.Kind {
	case api.SessionKindSSH:
		switch {
		case body.User == "":
			return nil, "user is required for an ssh token"
		case body.Mode != "" || body.ApprovalRequired || body.DirectPathDisabled:
			return nil, "mode, approval_required and direct_path_disabled belong to a desktop token"
		}
		if len(body.AllowedCommands) > 0 {
			target["allowed_commands"] = body.AllowedCommands
		}
	case api.SessionKindDesktop:
		switch {
		case !validDesktopMode(body.Mode):
			return nil, "mode must be current_screen or new_desktop for a desktop token"
		case (body.Mode == api.DesktopModeNewDesktop) != (body.User != ""):
			return nil, "user is required for new_desktop and belongs to no other mode"
		case body.SuperuserDenied && body.Mode != api.DesktopModeNewDesktop:
			return nil, "superuser_denied belongs to an ssh or a new_desktop token"
		case len(body.AllowedCommands) > 0:
			return nil, "allowed_commands belongs to an ssh token"
		}
		target["mode"] = body.Mode
		if body.ApprovalRequired {
			target["approval_required"] = true
		}
		if body.DirectPathDisabled {
			target["direct_path_disabled"] = true
		}
	default:
		return nil, "kind must be ssh or desktop"
	}
	if body.SuperuserDenied {
		target["superuser_denied"] = true
	}
	return target, ""
}

// handleSessionToken handles POST /test/session-token. It mints the token a
// mediated ssh session logs in with, or the one the viewer of a desktop session
// sends in its hello: a compact JWS signed with the mock's current signing key,
// the way the control plane signs one with the Domain key, so plexd and its
// session helper accept it against the key registration or the last pull handed
// out. The body is
// {"session_id","kind"?,"user"?,"allowed_commands"?,"mode"?,"approval_required"?,"direct_path_disabled"?,"superuser_denied"?,"ttl_seconds"},
// strict-decoded; the answer is 200 {"token":"..."}. An empty session_id, a
// target sessionTokenTarget refuses, and a ttl_seconds outside 1 to 3600 are a
// 400.
func (s *Server) handleSessionToken(w http.ResponseWriter, r *http.Request) {
	data, err := s.captureBody("session_token", r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	body := sessionTokenBody{Kind: api.SessionKindSSH}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if body.SessionID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "session_id is required"})
		return
	}
	if body.TTLSeconds < 1 || body.TTLSeconds > 3600 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ttl_seconds must be between 1 and 3600"})
		return
	}
	target, refusal := sessionTokenTarget(body)
	if refusal != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": refusal})
		return
	}

	signingKeyID, signingKey, _ := s.currentSigningKey()
	now := time.Now().Unix()
	// Maps of strings, string slices, booleans and integers always marshal.
	header, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": "at+jwt", "kid": signingKeyID})
	claims, _ := json.Marshal(map[string]any{
		"iss":    "plexsphere://domain/e2e",
		"aud":    "resource://e2e",
		"sub":    "identity://e2e",
		"jti":    body.SessionID,
		"kind":   body.Kind,
		"target": target,
		"iat":    now,
		"nbf":    now,
		"exp":    now + int64(body.TTLSeconds),
	})
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	sig := ed25519.Sign(signingKey, []byte(signingInput))
	writeJSON(w, http.StatusOK, map[string]string{"token": signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)})
}

// sessionConnectAcceptWindow bounds how long the listener that
// POST /test/session-connect binds waits for its one client.
const sessionConnectAcceptWindow = 60 * time.Second

// handleSessionConnect handles POST /test/session-connect, the mock's stand-in
// for a browser terminal or plexctl ssh attaching to an ssh session, and for a
// viewer attaching to a desktop session. The body is {"session_id"}, and an
// empty session_id is a 400. It mints a connection_id, binds a TCP listener on
// an ephemeral port of every interface, and answers 200
// {"connection_id","port"}. relaySessionConnection then plays the control
// plane's side of the attach for the one client that connects to the port, so
// a script that runs ssh against the port logs in over a WebSocket plexd
// opened, and a viewer exchanges the lines of its negotiation over one. The
// relay reads neither, and it enforces no budget on a negotiation.
//
// DECISION: the fixture publishes session_connect for any session_id, live or
// not, where the control plane publishes it only for a session whose newest
// lifecycle row is session_started. The session connection route still judges
// the session when the node connects, and the looser fixture lets a suite
// prove that a node refuses an event for a session it no longer serves.
func (s *Server) handleSessionConnect(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SessionID string `json:"session_id"`
	}
	if !s.decodeBody(w, r, "session_connect", &body) {
		return
	}
	if body.SessionID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "session_id is required"})
		return
	}

	// Every interface, not loopback: the scripts connect from another
	// container on the suite's network.
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "listen: " + err.Error()})
		return
	}
	connectionID := newUUID()
	go s.relaySessionConnection(ln, body.SessionID, connectionID)
	writeJSON(w, http.StatusOK, map[string]any{
		"connection_id": connectionID,
		"port":          ln.Addr().(*net.TCPAddr).Port,
	})
}

// relaySessionConnection plays the control plane's side of one attach on the
// listener handleSessionConnect bound. It accepts one client within
// sessionConnectAcceptWindow and closes the listener. On that accept, as the
// control plane does when a client attaches, it registers the connection it
// awaits with an expires_at SessionConnectWait ahead, publishes the signed
// session_connect event that asks the node for it, and waits until expires_at.
// A delivered connection is spliced to the client until either side ends. A
// relay that waits out expires_at closes the client and counts on
// sessionConnectionTimeoutCount.
func (s *Server) relaySessionConnection(ln *net.TCPListener, sessionID, connectionID string) {
	var client net.Conn
	err := ln.SetDeadline(time.Now().Add(sessionConnectAcceptWindow))
	if err == nil {
		client, err = ln.Accept()
	}
	ln.Close()
	if err != nil {
		return
	}

	now := time.Now()
	pending := &pendingSessionConn{
		sessionID: sessionID,
		expiresAt: now.Add(s.SessionConnectWait),
		deliver:   make(chan net.Conn, 1),
	}
	envelope, err := s.sessionConnectEnvelope(sessionID, connectionID, now, pending.expiresAt)
	if err != nil {
		slog.Error("relaySessionConnection: build session_connect", "connection_id", connectionID, "error", err)
		client.Close()
		return
	}
	// Registered before the broadcast, so a node that answers the event at once
	// finds the entry.
	s.pendingSessionConnsMu.Lock()
	s.pendingSessionConns[connectionID] = pending
	s.pendingSessionConnsMu.Unlock()
	s.BroadcastSSE(envelope)

	timer := time.NewTimer(time.Until(pending.expiresAt))
	defer timer.Stop()
	select {
	case node := <-pending.deliver:
		spliceSessionConnection(client, node)
	case <-timer.C:
		if !s.withdrawSessionConnection(connectionID, pending) {
			// The route took the entry before the deadline, and its
			// connection is already buffered.
			spliceSessionConnection(client, <-pending.deliver)
			return
		}
		// Counted before the close, so a client that has read its end of the
		// stream already sees the timeout on the counter.
		s.sessionConnectionTimeoutCount.Add(1)
		client.Close()
	}
}

// sessionConnectEnvelope builds the signed session_connect envelope a relay
// publishes. The payload has the shape of the control plane's
// access.SessionConnectRequested event: the event_id and occurred_at header
// members, which plexd does not read, the session, the connection id, and the
// instant after which the control plane no longer accepts the connection.
// signEnvelope stamps the Domain scope and the signing key id.
func (s *Server) sessionConnectEnvelope(sessionID, connectionID string, now, expiresAt time.Time) (api.Envelope, error) {
	payload, err := json.Marshal(map[string]string{
		"event_id":      newUUID(),
		"occurred_at":   now.UTC().Format(time.RFC3339Nano),
		"session_id":    sessionID,
		"connection_id": connectionID,
		"expires_at":    expiresAt.UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		return api.Envelope{}, fmt.Errorf("mockapi: marshal session_connect payload: %w", err)
	}
	envelope := api.Envelope{
		ID:       "evt-session-connect-" + connectionID,
		Type:     api.EventSessionConnect,
		IssuedAt: now.UTC(),
		Payload:  payload,
	}
	if err := s.signEnvelope(&envelope); err != nil {
		return api.Envelope{}, err
	}
	return envelope, nil
}

// spliceSessionConnection copies bytes between an attached client and the
// node's connection in both directions, as the control plane's gateway does,
// until either direction ends. It then closes both, which ends the other
// direction too, and returns once both copies have.
func spliceSessionConnection(client, node net.Conn) {
	var closeOnce sync.Once
	closeBoth := func() {
		client.Close()
		node.Close()
	}
	toNodeDone := make(chan struct{})
	go func() {
		defer close(toNodeDone)
		_, _ = io.Copy(node, client)
		closeOnce.Do(closeBoth)
	}()
	_, _ = io.Copy(client, node)
	closeOnce.Do(closeBoth)
	<-toNodeDone
}

// newUUID returns a random (version 4) UUID in the canonical 8-4-4-4-12 form.
func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("mockapi: rand.Read uuid: " + err.Error())
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// newUUIDv7 returns a version 7 UUID: 48 bits of Unix milliseconds, then
// random bits, in the canonical form.
func newUUIDv7() string {
	var b [16]byte
	if _, err := rand.Read(b[6:]); err != nil {
		panic("mockapi: rand.Read uuid: " + err.Error())
	}
	ms := uint64(time.Now().UnixMilli())
	for i := range 6 {
		b[i] = byte(ms >> (40 - 8*i))
	}
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// handleRotateSigningKey handles POST /test/rotate-signing-key. It replaces the
// mock's Domain signing key with a fresh Ed25519 pair named the way the control
// plane names a minted Domain key, and answers 200 {"key_id","public_key"}.
// From then on envelopes, session tokens, registrations and pulls use the new
// key, and the old one is gone: like the control plane, the mock keeps no
// grace window, so a node trusts the new key only once a pull has carried it.
//
// The optional strict body {"statement": bool} says whether the outgoing key
// signs a key change statement for the incoming one; an empty body means
// true. The statement joins the end of every pull's key_changes, which keeps
// the newest maxKeyChanges. A rotation without one empties the list, as a key
// change without a statement ends the control plane's.
func (s *Server) handleRotateSigningKey(w http.ResponseWriter, r *http.Request) {
	data, err := s.captureBody("rotate_signing_key", r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	statement := true
	if len(bytes.TrimSpace(data)) > 0 {
		var body struct {
			Statement *bool `json:"statement"`
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
			return
		}
		if body.Statement != nil {
			statement = *body.Statement
		}
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "generate signing key: " + err.Error()})
		return
	}
	keyID := fmt.Sprintf("signing-domain-%s-%d", mockDomainID, time.Now().UnixNano())
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	s.signingMu.Lock()
	if statement {
		payload, _ := json.Marshal(api.SigningKeyChangePayload{KeyID: keyID, PublicKey: pubB64})
		st, err := signedWith(s.signingPrivateKey, api.Envelope{
			ID: newUUIDv7(), Type: api.EventTypeSigningKeyChange, Scope: mockSigningScope,
			KeyID: s.signingKeyID, IssuedAt: time.Now().UTC(), Payload: payload,
		})
		if err != nil {
			s.signingMu.Unlock()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "sign key change: " + err.Error()})
			return
		}
		s.keyChanges = append(s.keyChanges, st)
		if n := len(s.keyChanges); n > maxKeyChanges {
			s.keyChanges = slices.Clone(s.keyChanges[n-maxKeyChanges:])
		}
	} else {
		s.keyChanges = nil
	}
	s.signingPrivateKey = priv
	s.signingPublicKeyB64 = pubB64
	s.signingKeyID = keyID
	s.signingMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]string{"key_id": keyID, "public_key": pubB64})
}

// currentSigningKey returns the mock's signing key id, private key and base64
// public key, read together under signingMu.
func (s *Server) currentSigningKey() (keyID string, priv ed25519.PrivateKey, pubB64 string) {
	s.signingMu.RLock()
	defer s.signingMu.RUnlock()
	return s.signingKeyID, s.signingPrivateKey, s.signingPublicKeyB64
}

// handleReaddress handles POST /test/readdress, the mock's stand-in for a
// Domain admin who moves the node to another mesh address. The body is
// {"mesh_ip"}, decoded strictly, so an unknown field or a malformed body is a
// 400. A mesh_ip that is no IPv4 address inside mockDomainMeshCIDR is a 400
// invalid_mesh_ip, and while the node's latest accepted heartbeat did not
// declare mesh_readdress the move is a 409 node_cannot_readdress, as the
// control plane refuses it for an agent that cannot follow. Otherwise it
// answers 200 {"mesh_ip","previous_mesh_ip"}, and from then on register and
// every pull hand out the new address. Like the control plane, the mock
// publishes no event for a move, so the node learns it with its next pull.
func (s *Server) handleReaddress(w http.ResponseWriter, r *http.Request) {
	data, err := s.captureBody("readdress", r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	var body struct {
		MeshIP string `json:"mesh_ip"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	addr, err := netip.ParseAddr(body.MeshIP)
	if err != nil || !addr.Is4() || !mockMeshPrefix.Contains(addr) {
		writeProblem(w, r, http.StatusBadRequest, "invalid_mesh_ip", "mesh_ip must be an IPv4 address inside "+mockDomainMeshCIDR)
		return
	}

	// The declaration is read and the address replaced under one lock, so a
	// heartbeat that withdraws mesh_readdress cannot slip in between.
	s.meshMu.Lock()
	if !slices.Contains(s.features, api.FeatureMeshReaddress) {
		s.meshMu.Unlock()
		writeProblem(w, r, http.StatusConflict, "node_cannot_readdress", "the node's latest heartbeat did not declare "+api.FeatureMeshReaddress)
		return
	}
	previous := s.meshIP
	s.meshIP = addr.String()
	s.meshMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]string{"mesh_ip": addr.String(), "previous_mesh_ip": previous})
}

// currentMeshIP returns the node's mesh address, read under meshMu.
func (s *Server) currentMeshIP() string {
	s.meshMu.RLock()
	defer s.meshMu.RUnlock()
	return s.meshIP
}

// SetEndpointTTL updates the stale_after TTL applied by the endpoint handler.
func (s *Server) SetEndpointTTL(d time.Duration) {
	s.endpointTTLMu.Lock()
	s.endpointTTL = d
	s.endpointTTLMu.Unlock()
}

// getEndpointTTL returns the current stale_after TTL.
func (s *Server) getEndpointTTL() time.Duration {
	s.endpointTTLMu.RLock()
	defer s.endpointTTLMu.RUnlock()
	return s.endpointTTL
}

// handleConfigureEndpoint handles POST /test/configure-endpoint. It sets the
// endpoint stale_after TTL from {"ttl_seconds": N}; N must be positive.
func (s *Server) handleConfigureEndpoint(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TTLSeconds int `json:"ttl_seconds"`
	}
	if !s.decodeBody(w, r, "configure_endpoint", &body) {
		return
	}
	if body.TTLSeconds <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ttl_seconds must be positive"})
		return
	}
	s.SetEndpointTTL(time.Duration(body.TTLSeconds) * time.Second)
	w.WriteHeader(http.StatusNoContent)
}

// handleConfigureCapabilities handles POST /test/configure-capabilities. From
// {"fail_next": N, "refuse_hook_metadata": B} it sets how many of the next
// manifests handleCapabilities fails, and whether it refuses a manifest with
// hook metadata as an older control plane does. One POST sets both, so a field
// left out resets to its zero value: an N of 0 clears a pending count, and a
// missing B lifts the refusal. Decoding is strict: a misspelled field would
// otherwise read as its zero value and disarm what a test relies on. An unknown
// field, a malformed body, or a negative N is a 400 and changes neither setting.
func (s *Server) handleConfigureCapabilities(w http.ResponseWriter, r *http.Request) {
	data, err := s.captureBody("configure_capabilities", r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	var body struct {
		FailNext           int64 `json:"fail_next"`
		RefuseHookMetadata bool  `json:"refuse_hook_metadata"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if body.FailNext < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "fail_next must not be negative"})
		return
	}
	s.capabilitiesFailNext.Store(body.FailNext)
	s.capabilitiesRefuseMetadata.Store(body.RefuseHookMetadata)
	w.WriteHeader(http.StatusNoContent)
}

// handleConfigureRegister handles POST /test/configure-register. It arms the
// register handler's token rate limit: rate_limit_next is how many of the
// next registrations answer 429 token_rate_limited, and retry_after_seconds is
// the Retry-After those answers carry. Each field is applied only when > 0,
// so a partial body leaves the other dial untouched. Decoding is strict: an
// unknown field, a body that is not JSON, and an empty body are a 400.
func (s *Server) handleConfigureRegister(w http.ResponseWriter, r *http.Request) {
	data, err := s.captureBody("configure_register", r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	var body struct {
		RateLimitNext     int64 `json:"rate_limit_next"`
		RetryAfterSeconds int64 `json:"retry_after_seconds"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if body.RetryAfterSeconds > 0 {
		s.registerRetryAfterSeconds.Store(body.RetryAfterSeconds)
	}
	if body.RateLimitNext > 0 {
		s.registerRateLimitNext.Store(body.RateLimitNext)
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleConfigureSecrets handles POST /test/configure-secrets. It arms the
// secret handler's served version and rate-limit dials from an optional JSON
// body; each dial is applied only when > 0, so a partial body leaves the
// other dials untouched. A body that carries the secrets member replaces the
// whole set of named Secrets, so [] clears it, and a body without it (or with
// null) leaves the set alone.
//
// Decoding is strict. An unknown field, or a secrets entry with a name outside
// secretKeyRe, a version below 1 or a name listed before it, is a 400 and
// changes nothing.
func (s *Server) handleConfigureSecrets(w http.ResponseWriter, r *http.Request) {
	data, err := s.captureBody("configure_secrets", r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	var body struct {
		CurrentVersion    int64                `json:"current_version"`
		RateLimitNext     int64                `json:"rate_limit_next"`
		RetryAfterSeconds int64                `json:"retry_after_seconds"`
		Secrets           *[]namedSecretConfig `json:"secrets"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	// Every entry is checked before the set or a dial changes.
	if body.Secrets != nil {
		named := make(map[string]namedSecret, len(*body.Secrets))
		for _, c := range *body.Secrets {
			_, dup := named[c.Name]
			if !secretKeyRe.MatchString(c.Name) || c.Version < 1 || dup {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
				return
			}
			named[c.Name] = namedSecret{version: c.Version, value: c.Value}
		}
		s.namedSecretsMu.Lock()
		s.namedSecrets = named
		s.namedSecretsMu.Unlock()
	}
	if body.CurrentVersion > 0 {
		s.secretCurrentVersion.Store(body.CurrentVersion)
	}
	if body.RateLimitNext > 0 {
		s.secretRateLimitNext.Store(body.RateLimitNext)
	}
	if body.RetryAfterSeconds > 0 {
		s.secretRetryAfterSeconds.Store(body.RetryAfterSeconds)
	}
	w.WriteHeader(http.StatusNoContent)
}

// hookVersionConfig is one entry of POST /test/configure-hook-versions: a
// version to serve, the sidecar fields its signed payload declares, and the
// tamper mode that spoils it, if any.
type hookVersionConfig struct {
	Name           string            `json:"name"`
	Version        int               `json:"version"`
	ScriptBase64   string            `json:"script_base64"`
	Description    string            `json:"description"`
	Parameters     []api.ActionParam `json:"parameters"`
	TimeoutSeconds int64             `json:"timeout_seconds"`
	SandboxLevel   string            `json:"sandbox_level"`
	Tamper         string            `json:"tamper"`
}

// configuredHookVersion is one entry of the answer to
// POST /test/configure-hook-versions: the pair and the checksum a test splices
// into the hooks block.
type configuredHookVersion struct {
	Name     string `json:"name"`
	Version  int    `json:"version"`
	Checksum string `json:"checksum"`
}

// handleConfigureHookVersions handles POST /test/configure-hook-versions. From
// {"versions":[...],"fail_next":N} it replaces the whole set of published hook
// versions the fetch serves and sets how many of the next fetches answer 503
// signing_unavailable, so a field left out empties the set or clears the
// count. It answers 200 {"versions":[{"name","version","checksum"}]} in the
// order configured, the checksum being the standard-base64 SHA-256 of the
// script as configured, so a test can splice it into the hooks block.
//
// Decoding is strict. An unknown field, a name off the published-hook grammar,
// a version below 1, a pair configured twice, a script_base64 that is not
// standard base64, a tamper other than "", "script" or "signature", or a
// negative N is a 400 and changes nothing.
func (s *Server) handleConfigureHookVersions(w http.ResponseWriter, r *http.Request) {
	data, err := s.captureBody("configure_hook_versions", r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	var body struct {
		Versions []hookVersionConfig `json:"versions"`
		FailNext int64               `json:"fail_next"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if body.FailNext < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "fail_next must not be negative"})
		return
	}

	// One instant for the whole set: every version configured together reads
	// as published together.
	issuedAt := time.Now().UTC()
	versions := make(map[hookVersionKey]publishedHookVersion, len(body.Versions))
	answer := make([]configuredHookVersion, 0, len(body.Versions))
	for i, c := range body.Versions {
		published, checksum, err := newPublishedHookVersion(c, issuedAt)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("versions[%d]: %v", i, err)})
			return
		}
		key := hookVersionKey{name: c.Name, version: c.Version}
		if _, dup := versions[key]; dup {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": fmt.Sprintf("versions[%d]: version %d of %s is configured twice", i, c.Version, c.Name),
			})
			return
		}
		versions[key] = published
		answer = append(answer, configuredHookVersion{Name: c.Name, Version: c.Version, Checksum: checksum})
	}

	s.hookVersionsMu.Lock()
	s.hookVersions = versions
	s.hookVersionsMu.Unlock()
	s.hookVersionFailNext.Store(body.FailNext)
	writeJSON(w, http.StatusOK, map[string][]configuredHookVersion{"versions": answer})
}

// newPublishedHookVersion checks one configured version and builds it as the
// fetch serves it, returning it with the wire checksum of the script as
// configured. The payload is the contract's HookVersionPayload for the mock's
// Project. An empty sandbox_level is served as "none", as the control plane
// stores an absent level, so a test sets one only to send another.
func newPublishedHookVersion(c hookVersionConfig, issuedAt time.Time) (publishedHookVersion, string, error) {
	if !hookNameRe.MatchString(c.Name) {
		return publishedHookVersion{}, "", fmt.Errorf("name %q is outside the grammar %s", c.Name, hookNameRe)
	}
	if c.Version < 1 {
		return publishedHookVersion{}, "", fmt.Errorf("version must be at least 1, got %d", c.Version)
	}
	script, err := base64.StdEncoding.DecodeString(c.ScriptBase64)
	if err != nil {
		return publishedHookVersion{}, "", fmt.Errorf("script_base64 is not standard base64: %w", err)
	}
	switch c.Tamper {
	case "", hookTamperScript, hookTamperSignature:
	default:
		return publishedHookVersion{}, "", fmt.Errorf("tamper %q is not one of \"\", %q or %q", c.Tamper, hookTamperScript, hookTamperSignature)
	}

	sum := sha256.Sum256(script)
	checksum := base64.StdEncoding.EncodeToString(sum[:])
	sandboxLevel := c.SandboxLevel
	if sandboxLevel == "" {
		sandboxLevel = "none"
	}
	payload, err := json.Marshal(api.HookVersionPayload{
		ProjectID:      mockProjectID,
		Name:           c.Name,
		Version:        c.Version,
		Checksum:       checksum,
		Description:    c.Description,
		Parameters:     c.Parameters,
		TimeoutSeconds: c.TimeoutSeconds,
		SandboxLevel:   sandboxLevel,
	})
	if err != nil {
		return publishedHookVersion{}, "", fmt.Errorf("marshal payload: %w", err)
	}

	served := script
	if c.Tamper == hookTamperScript {
		served = append(bytes.Clone(script), '\n')
	}
	return publishedHookVersion{
		id:            newUUID(),
		issuedAt:      issuedAt,
		payload:       payload,
		scriptBase64:  base64.StdEncoding.EncodeToString(served),
		flipSignature: c.Tamper == hookTamperSignature,
	}, checksum, nil
}

// handleConfigureEvents handles POST /test/configure-events. It flips the event
// stream between "streaming" (default) and "descoped" from a strict {"mode":...}
// body. Descoping closes every open stream through its done channel and makes the
// events endpoint answer the spec's 501; streaming restores normal service.
// Decoding is strict and the mode is a closed enum: an unknown mode or malformed
// body is a 400.
func (s *Server) handleConfigureEvents(w http.ResponseWriter, r *http.Request) {
	data, err := s.captureBody("configure_events", r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	var body struct {
		Mode string `json:"mode"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if body.Mode != eventsModeStreaming && body.Mode != eventsModeDescoped {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mode must be streaming or descoped"})
		return
	}

	s.eventsMu.Lock()
	s.eventsMode = body.Mode
	if body.Mode == eventsModeDescoped {
		for id, c := range s.eventClients {
			close(c.done)
			delete(s.eventClients, id)
		}
	}
	s.eventsMu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// descoped reports whether the event stream is currently in descoped mode.
func (s *Server) descoped() bool {
	s.eventsMu.Lock()
	defer s.eventsMu.Unlock()
	return s.eventsMode == eventsModeDescoped
}

// BroadcastSSE assigns the next stream sequence to the envelope, records it in
// the replay ring (dropping the oldest beyond eventRingCap), and fans it out to
// every connected client non-blocking. Recording happens even with zero clients
// and while descoped, so a later reconnect can replay from a cursor. A client
// whose channel is full is skipped to avoid blocking the broadcaster.
func (s *Server) BroadcastSSE(envelope api.Envelope) {
	s.eventsMu.Lock()
	defer s.eventsMu.Unlock()

	s.eventSeq++
	ev := storedEvent{seq: s.eventSeq, env: envelope}
	if len(s.eventRing) < eventRingCap {
		s.eventRing = append(s.eventRing, ev)
	} else {
		copy(s.eventRing, s.eventRing[1:])
		s.eventRing[eventRingCap-1] = ev
	}

	for _, c := range s.eventClients {
		select {
		case c.ch <- ev:
		default:
			// Client channel full, skip to avoid blocking.
		}
	}
}

// handleInjectEvent handles POST /test/inject-event.
// It sets issued_at to the current time and the scope to the mock's Domain, and
// computes a valid ed25519 signature so the agent's verifier accepts the event.
// A payload the canonical form cannot carry, such as a number out of float64
// range, is a 400.
func (s *Server) handleInjectEvent(w http.ResponseWriter, r *http.Request) {
	var envelope api.Envelope
	if !s.decodeBody(w, r, "inject_event", &envelope) {
		return
	}
	if envelope.ID == "" || envelope.Type == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing id or type"})
		return
	}

	// Override timestamp and sign the envelope so it passes verification.
	envelope.IssuedAt = time.Now().UTC()
	if err := s.signEnvelope(&envelope); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	// A rotate_keys event arms a pending rotation (issue #21).
	if envelope.Type == api.EventRotateKeys {
		s.keyRotationMu.Lock()
		s.rotationArmed = true
		s.keyRotationMu.Unlock()
	}

	s.injectEventCount.Add(1)
	s.BroadcastSSE(envelope)
	w.WriteHeader(http.StatusNoContent)
}

// signEnvelope stamps the mock's Domain scope and current signing key id on the
// envelope, overriding whatever the injector sent, and signs it the way the
// control plane does: Ed25519 over api.SignedMessage, the SHA-512 digest of the
// shared canonical form.
func (s *Server) signEnvelope(envelope *api.Envelope) error {
	keyID, signingKey, _ := s.currentSigningKey()
	envelope.Scope = mockSigningScope
	envelope.KeyID = keyID
	msg, err := api.SignedMessage(*envelope)
	if err != nil {
		return fmt.Errorf("mockapi: sign envelope: %w", err)
	}
	sig := ed25519.Sign(signingKey, msg)
	envelope.Signature = base64.StdEncoding.EncodeToString(sig)
	return nil
}

// handleLastRequest handles GET /test/last-request/{endpoint}.
func (s *Server) handleLastRequest(w http.ResponseWriter, r *http.Request) {
	endpoint := r.PathValue("endpoint")
	s.lastRequestsMu.RLock()
	data, ok := s.lastRequests[endpoint]
	s.lastRequestsMu.RUnlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no captured request for endpoint"})
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(data); err != nil {
		slog.Error("handleLastRequest: write failed", "error", err)
	}
}

// ---------------------------------------------------------------------------
// Local Endpoint Handlers (HTTPS :8443)
// ---------------------------------------------------------------------------

// encryptSecret seals plaintext with AES-256-GCM under the given NSK using a
// fresh random 12-byte nonce, returning the raw envelope
// nonce || ciphertext+tag exactly as the control-plane octet-stream body.
// sealEdgePSK seals an edge PSK the way encryptSecret seals a secret, but with
// the edge's additional authenticated data bound into the tag.
func sealEdgePSK(nsk, key, aad []byte) []byte {
	block, err := aes.NewCipher(nsk)
	if err != nil {
		panic("mockapi: aes.NewCipher: " + err.Error())
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic("mockapi: cipher.NewGCM: " + err.Error())
	}
	nonceBytes := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonceBytes); err != nil {
		panic("mockapi: rand.Read nonce: " + err.Error())
	}
	return gcm.Seal(nonceBytes, nonceBytes, key, aad)
}

func encryptSecret(nsk []byte, plaintext string) []byte {
	block, err := aes.NewCipher(nsk)
	if err != nil {
		panic("mockapi: aes.NewCipher: " + err.Error())
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic("mockapi: cipher.NewGCM: " + err.Error())
	}
	nonceBytes := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonceBytes); err != nil {
		panic("mockapi: rand.Read nonce: " + err.Error())
	}
	return gcm.Seal(nonceBytes, nonceBytes, []byte(plaintext), nil)
}

// BearerEnvelope returns the credential every authenticated route admits, in
// the exact form a client must present it. The e2e scripts fetch it from
// GET /test/bearer so the fixture keeps one source of truth for the node id and
// the nsk, and the `<env>` segment is deliberately not the agent's `plexd`: the
// gate gets its authority from the payload, not from the tag.
func (s *Server) BearerEnvelope() string {
	return "nsk_e2e_" + base64.RawURLEncoding.EncodeToString(bearerPayload(s.nsk))
}

// bearerPayload is the 48 bytes an envelope carries: the node's UUID followed
// by the decoded node secret key.
func bearerPayload(nsk []byte) []byte {
	id, err := hex.DecodeString(strings.ReplaceAll(mockNodeID, "-", ""))
	if err != nil {
		panic("mockapi: decode mock node id: " + err.Error())
	}
	return append(id, nsk...)
}

// requiresBearer reports whether path is an authenticated control-plane route.
// POST /v1/register is `security: []` in the spec and GET /v1/health is the
// probe the compose healthcheck dials, so both are exempt; everything else
// under /v1 is a node route. The /test, /releases and /exec-output surfaces are
// fixture scaffolding and a presigned upload, none of which carry a bearer.
func requiresBearer(path string) bool {
	if !strings.HasPrefix(path, "/v1/") {
		return false
	}
	return path != "/v1/register" && path != "/v1/health"
}

// requireBearerEnvelope refuses any authenticated route whose Authorization
// header is not the NSK bearer envelope
// (`nsk_<env>_<base64url(node_id(16) || nsk(32))>`, unpadded) for this node.
//
// The mock used to admit every credential and check only the node id in the
// path, which is why the whole suite stayed green through two releases in which
// the agent presented the raw nsk and every deployed node answered 401 from the
// control plane (issues #56, #60). A fixture that accepts anything cannot fail
// on the one thing every deployed node depends on.
func (s *Server) requireBearerEnvelope(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !requiresBearer(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		if detail := s.checkBearerEnvelope(r.Header.Get("Authorization")); detail != "" {
			s.unauthorizedCount.Add(1)
			writeProblem(w, r, http.StatusUnauthorized, "unauthorized", detail)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// checkBearerEnvelope returns "" when auth carries this node's envelope, and
// otherwise the reason it was refused. The shape check mirrors the control
// plane's: three underscore-separated segments, `nsk` then a non-empty
// environment tag then an unpadded base64url payload of exactly 48 bytes, whose
// halves are the node id and the node secret key.
func (s *Server) checkBearerEnvelope(auth string) string {
	const prefix = "Bearer "
	if auth == "" {
		return "Authorization header is required"
	}
	if !strings.HasPrefix(auth, prefix) {
		return "Authorization must use the Bearer scheme"
	}
	token := strings.TrimPrefix(auth, prefix)

	// SplitN with a limit of 3, not Split: the payload is base64url, whose
	// alphabet includes the underscore, so splitting on every separator tears a
	// valid credential apart. Only the first two underscores delimit segments.
	segments := strings.SplitN(token, "_", 3)
	if len(segments) != 3 || segments[0] != "nsk" || segments[1] == "" {
		return "Authorization Bearer credential must be an NSK envelope"
	}
	payload, err := base64.RawURLEncoding.DecodeString(segments[2])
	if err != nil {
		return "Authorization Bearer credential must be an NSK envelope: payload is not unpadded base64url"
	}
	want := bearerPayload(s.nsk)
	if len(payload) != len(want) {
		return fmt.Sprintf("Authorization Bearer credential must be an NSK envelope: payload is %d bytes, want %d", len(payload), len(want))
	}
	if !bytes.Equal(payload[:16], want[:16]) {
		return "Authorization Bearer credential names an unknown node"
	}
	if !bytes.Equal(payload[16:], want[16:]) {
		return "Authorization Bearer credential does not match this node's secret key"
	}
	return ""
}

// handleBearer serves GET /test/bearer, the credential the scripts present when
// they drive an authenticated route themselves.
func (s *Server) handleBearer(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]string{"bearer": s.BearerEnvelope()}); err != nil {
		slog.Error("handleBearer: encode failed", "error", err)
	}
}

// SetTLSCA sets the CA certificate GET /test/tls-ca serves: the PEM that
// GenerateCATLSConfig returns beside its configuration. The bytes are copied,
// so the caller may reuse its slice.
func (s *Server) SetTLSCA(caPEM []byte) {
	s.tlsCAMu.Lock()
	s.tlsCA = bytes.Clone(caPEM)
	s.tlsCAMu.Unlock()
}

// handleTLSCA serves GET /test/tls-ca, the CA a client names in tls_ca_file to
// verify the mock's TLS listeners. Like every /test/ route it needs no
// credential: a suite fetches the CA before the node it configures has
// registered.
func (s *Server) handleTLSCA(w http.ResponseWriter, _ *http.Request) {
	s.tlsCAMu.RLock()
	ca := s.tlsCA
	s.tlsCAMu.RUnlock()
	if len(ca) == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no TLS CA set"})
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(ca); err != nil {
		slog.Error("handleTLSCA: write failed", "error", err)
	}
}

// SetProxies sets the CONNECT proxies GET /test/proxy reports on, the plain
// one and the TLS one. One that does not run is nil.
func (s *Server) SetProxies(plain, tls *proxytest.Proxy) {
	s.proxiesMu.Lock()
	s.plainProxy, s.tlsProxy = plain, tls
	s.proxiesMu.Unlock()
}

// handleProxyStats serves GET /test/proxy, what each CONNECT proxy counted
// since the mock started. A proxy that does not run reads as zero counts. Like
// every /test/ route it needs no credential.
func (s *Server) handleProxyStats(w http.ResponseWriter, _ *http.Request) {
	s.proxiesMu.RLock()
	plain, tls := s.plainProxy, s.tlsProxy
	s.proxiesMu.RUnlock()

	var stats struct {
		Plain          proxytest.Stats            `json:"plain"`
		TLS            proxytest.Stats            `json:"tls"`
		UplinkStandins map[string]proxytest.Stats `json:"uplink_standins"`
	}
	if plain != nil {
		stats.Plain = plain.Stats()
	}
	if tls != nil {
		stats.TLS = tls.Stats()
	}
	stats.UplinkStandins = s.uplinkStandinStats()
	writeJSON(w, http.StatusOK, stats)
}

// uplinkStandin is one name's uplink stand-in: its certificate and
// fingerprint, made at the name's first PUT, the run that serves now, nil
// while none does, and the counts of the runs a DELETE ended.
type uplinkStandin struct {
	cert        tls.Certificate
	fingerprint string
	run         *standinRun
	ended       proxytest.Stats
}

// standinRun is one run of a stand-in: its proxy, the cancel of the context
// it serves under, done, closed once Serve returned, and the responder that
// answers mDNS queries for it, nil for a run whose PUT named no announce.
type standinRun struct {
	proxy     *proxytest.Proxy
	cancel    context.CancelFunc
	done      chan struct{}
	responder standinAnnouncer
}

// standinAnnouncer answers mDNS queries for a stand-in: a *dnssd.Responder
// outside the tests. Announce with a service starts answering for it, and
// Announce(nil) stops.
type standinAnnouncer interface {
	Announce(svc *dnssd.Service)
}

// newStandinResponder returns the responder a stand-in whose PUT names
// announce answers mDNS queries through. Its lines go to the default
// logger, so a responder that cannot listen leaves its Warn in the mock's
// output. A var, so the tests replace it and never send mDNS on the host's
// links.
var newStandinResponder = func() standinAnnouncer {
	return dnssd.NewResponder(dnssd.ResponderConfig{Logger: slog.Default()})
}

// standinAddresses lists the mock's interface addresses, which
// announceAddresses picks the addresses a stand-in announces from. A var,
// so the tests replace it and never read the host's links.
var standinAddresses = net.InterfaceAddrs

// uplinkStandinRequest is the body of PUT /test/uplink-standins/{name}.
type uplinkStandinRequest struct {
	Port      int `json:"port"`
	AccessKey *struct {
		Name   string `json:"name"`
		Secret string `json:"secret"`
	} `json:"access_key"`
	// Announce makes the stand-in answer mDNS queries as the uplink Node
	// NodeID, a UUID, that forwards to the control plane at ControlPlane,
	// a host:port.
	Announce *struct {
		NodeID       string `json:"node_id"`
		ControlPlane string `json:"control_plane"`
	} `json:"announce"`
}

// valid reports whether req is a stand-in request the PUT serves: a port of
// 1 to 65535, an access key, when present, with a name and a secret, and an
// announce, when present, with a node id in UUID form and a control plane
// that validControlPlane accepts.
func (req *uplinkStandinRequest) valid() bool {
	if req.Port < 1 || req.Port > 65535 {
		return false
	}
	if req.AccessKey != nil && (req.AccessKey.Name == "" || req.AccessKey.Secret == "") {
		return false
	}
	return req.Announce == nil || (uuidRe.MatchString(req.Announce.NodeID) && validControlPlane(req.Announce.ControlPlane))
}

// validControlPlane reports whether s is a host:port with a host and a
// decimal port of 1 to 65535.
func validControlPlane(s string) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" {
		return false
	}
	p, err := strconv.Atoi(port)
	return err == nil && p >= 1 && p <= 65535
}

// SetUplinkStandins lets PUT /test/uplink-standins/{name} start stand-ins.
// They serve until ctx ends or a DELETE stops them, admit a CONNECT to
// target alone, and lead every tunnel they admit to upstream. An empty
// upstream or target leaves the stand-ins unavailable. A stand-in that
// announces answers mDNS queries until its DELETE: the end of ctx stops its
// proxy alone.
func (s *Server) SetUplinkStandins(ctx context.Context, upstream, target string) {
	s.standinsMu.Lock()
	defer s.standinsMu.Unlock()
	s.standinsCtx, s.standinsUpstream, s.standinsTarget = ctx, upstream, target
}

// handlePutUplinkStandin serves PUT /test/uplink-standins/{name}. It starts
// the stand-in name on the body's port: a TLS CONNECT proxy whose
// certificate is over an ECDSA P-256 key made at the name's first PUT and
// kept for the mock's life, and which asks for the body's access key as
// Basic credentials when it names one. It answers 200 with the key's
// fingerprint, the SHA-256 over the leaf's SubjectPublicKeyInfo in
// standard base64.
//
// With announce, once the proxy listens, the stand-in also answers mDNS
// queries through a responder from newStandinResponder, as the uplink Node
// with announce's node id, lowercased, on the body's port, with that
// fingerprint, announce's control_plane and the addresses
// announceAddresses returns. A responder that cannot listen logs its Warn
// and the PUT still answers 200.
//
// A body with an unknown member, a port out of range, an access key without
// a name or a secret, or an announce whose node_id is not a UUID or whose
// control_plane is not a host:port is 400, a name that runs is 409
// standin_running, a mock without SetUplinkStandins, an upstream or a
// target, or whose context ended, is 503 standins_unavailable, and a port
// that does not bind is 500.
func (s *Server) handlePutUplinkStandin(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req uplinkStandinRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() || !req.valid() {
		writeProblem(w, r, http.StatusBadRequest, "malformed_standin_request",
			`body must be {"port": 1-65535, "access_key": {"name": "...", "secret": "..."}, `+
				`"announce": {"node_id": "<uuid>", "control_plane": "<host>:<port>"}}, access_key and announce optional`)
		return
	}

	s.standinsMu.Lock()
	defer s.standinsMu.Unlock()
	if s.standinsCtx == nil || s.standinsCtx.Err() != nil || s.standinsUpstream == "" || s.standinsTarget == "" {
		writeProblem(w, r, http.StatusServiceUnavailable, "standins_unavailable",
			"the mock runs without -api-tls-addr or -proxy-target, or is shutting down")
		return
	}
	st := s.standins[name]
	if st != nil && st.run != nil {
		writeProblem(w, r, http.StatusConflict, "standin_running", "stand-in "+name+" already runs")
		return
	}
	if st == nil {
		cert, fingerprint, err := standinCertificate()
		if err != nil {
			writeProblem(w, r, http.StatusInternalServerError, "", err.Error())
			return
		}
		st = &uplinkStandin{cert: cert, fingerprint: fingerprint}
		if s.standins == nil {
			s.standins = map[string]*uplinkStandin{}
		}
		s.standins[name] = st
	}

	opts := proxytest.Options{
		TLS:      &tls.Config{Certificates: []tls.Certificate{st.cert}},
		Target:   s.standinsTarget,
		Upstream: s.standinsUpstream,
	}
	if req.AccessKey != nil {
		opts.Username, opts.Password = req.AccessKey.Name, req.AccessKey.Secret
	}
	proxy, err := proxytest.Listen(net.JoinHostPort("", strconv.Itoa(req.Port)), opts)
	if err != nil {
		writeProblem(w, r, http.StatusInternalServerError, "", err.Error())
		return
	}
	ctx, cancel := context.WithCancel(s.standinsCtx)
	run := &standinRun{proxy: proxy, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(run.done)
		if err := proxy.Serve(ctx); err != nil {
			slog.Error("uplink stand-in serve failed", "name", name, "error", err)
		}
	}()
	if req.Announce != nil {
		// The proxy is bound to the body's port, which is never 0, so the
		// responder names the port that already listens.
		run.responder = newStandinResponder()
		run.responder.Announce(&dnssd.Service{
			NodeID:       strings.ToLower(req.Announce.NodeID),
			Port:         req.Port,
			Fingerprint:  st.fingerprint,
			ControlPlane: req.Announce.ControlPlane,
			Addresses:    announceAddresses(),
		})
	}
	st.run = run
	writeJSON(w, http.StatusOK, map[string]string{"fingerprint": st.fingerprint})
}

// announceAddresses returns the addresses a stand-in announces: the mock's
// own unicast addresses that standinAddresses lists and that are neither
// loopback nor link-local, IPv4 before IPv6, each family in ascending
// order, and each address once. When the list cannot be read it logs a
// Warn and returns none, and the responder then answers no query.
func announceAddresses() []netip.Addr {
	listed, err := standinAddresses()
	if err != nil {
		slog.Warn("uplink stand-in: interface addresses not read", "error", err)
		return nil
	}
	var addrs []netip.Addr
	for _, a := range listed {
		var ip net.IP
		switch a := a.(type) {
		case *net.IPNet:
			ip = a.IP
		case *net.IPAddr:
			ip = a.IP
		default:
			continue
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		// IsGlobalUnicast is false for loopback, link-local, multicast
		// and unspecified addresses, and true for private ones.
		if addr = addr.Unmap(); addr.IsGlobalUnicast() {
			addrs = append(addrs, addr)
		}
	}
	// Compare sorts IPv4 before IPv6.
	slices.SortFunc(addrs, netip.Addr.Compare)
	return slices.Compact(addrs)
}

// handleDeleteUplinkStandin serves DELETE /test/uplink-standins/{name}. It
// stops the stand-in, which closes its listener and every tunnel, keeps its
// counts for GET /test/proxy, and answers 204, or 404 for a name that does
// not run. A stand-in that announces stops answering mDNS queries first,
// with Announce(nil), and its proxy stops after that, so no answer the
// stand-in gives names a port that no longer listens.
func (s *Server) handleDeleteUplinkStandin(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	s.standinsMu.Lock()
	defer s.standinsMu.Unlock()
	st := s.standins[name]
	if st == nil || st.run == nil {
		writeProblem(w, r, http.StatusNotFound, "standin_not_running", "stand-in "+name+" does not run")
		return
	}
	if st.run.responder != nil {
		st.run.responder.Announce(nil)
	}
	st.run.cancel()
	<-st.run.done
	st.ended = addProxyStats(st.ended, st.run.proxy.Stats())
	st.run = nil
	w.WriteHeader(http.StatusNoContent)
}

// uplinkStandinStats returns the counts of each stand-in name, summed over
// every run of the name.
func (s *Server) uplinkStandinStats() map[string]proxytest.Stats {
	s.standinsMu.Lock()
	defer s.standinsMu.Unlock()
	out := make(map[string]proxytest.Stats, len(s.standins))
	for name, st := range s.standins {
		stats := st.ended
		if st.run != nil {
			stats = addProxyStats(stats, st.run.proxy.Stats())
		}
		out[name] = stats
	}
	return out
}

// addProxyStats returns the sum of a and b, with the targets of both,
// sorted and each once.
func addProxyStats(a, b proxytest.Stats) proxytest.Stats {
	targets := slices.Compact(slices.Sorted(slices.Values(append(slices.Clone(a.Targets), b.Targets...))))
	return proxytest.Stats{
		Tunnels:       a.Tunnels + b.Tunnels,
		RefusedAuth:   a.RefusedAuth + b.RefusedAuth,
		RefusedTarget: a.RefusedTarget + b.RefusedTarget,
		OtherRequests: a.OtherRequests + b.OtherRequests,
		Targets:       targets,
	}
}

// standinCertificate makes a stand-in's certificate, self-signed over a
// new ECDSA P-256 key, and the fingerprint a client pins it with.
func standinCertificate() (tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("stand-in key: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mockapi uplink stand-in"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("stand-in certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("stand-in certificate: %w", err)
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, base64.StdEncoding.EncodeToString(sum[:]), nil
}

// maxDNSSDBody bounds the body of PUT /test/dnssd/{domain}. A larger body
// fails its decode and answers 400.
const maxDNSSDBody = 1 << 20

// dnssdRequestShape is the detail of 400 malformed_dnssd_request.
const dnssdRequestShape = `body must be {"instances": [{"name": "<label>", "target": "<label>", ` +
	`"address": "<IPv4>", "port": 1-65535, "priority": 0-65535, "weight": 0-65535, ` +
	`"txt": ["<at most 255 bytes>", ...]}]}, instances present and possibly empty, ` +
	`a label being 1 to 63 bytes without a dot, and the domain a name of at most 253 bytes made of labels`

// dnssdRequest is the body of PUT /test/dnssd/{domain}. Instances is nil
// for a body without the member or with null, and an empty slice for [].
type dnssdRequest struct {
	Instances []DNSSDInstance `json:"instances"`
}

// SetDNSStub sets the DNS stub that PUT and DELETE /test/dnssd/{domain}
// publish DNS-SD domains on and GET /test/dnssd reads the counts of. While
// none is set, those routes answer 503 dns_stub_unavailable.
func (s *Server) SetDNSStub(stub *DNSStub) {
	s.dnsStubMu.Lock()
	s.dnsStub = stub
	s.dnsStubMu.Unlock()
}

// dnsStubOrUnavailable returns the DNS stub SetDNSStub set or, when none
// is, answers 503 dns_stub_unavailable and returns nil.
func (s *Server) dnsStubOrUnavailable(w http.ResponseWriter, r *http.Request) *DNSStub {
	s.dnsStubMu.RLock()
	stub := s.dnsStub
	s.dnsStubMu.RUnlock()
	if stub == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "dns_stub_unavailable", "the mock runs without -dns-addr")
	}
	return stub
}

// handlePutDNSSD serves PUT /test/dnssd/{domain}. It makes the DNS stub
// publish the body's instances under the domain, in place of what it
// published there, and answers 204. A mock without a DNS stub answers
// every PUT with 503 dns_stub_unavailable, before it reads the body. A
// body that decodeDNSSDRequest refuses, or a domain that validDNSSDDomain
// refuses, is 400 malformed_dnssd_request, and leaves the stub as it was.
func (s *Server) handlePutDNSSD(w http.ResponseWriter, r *http.Request) {
	stub := s.dnsStubOrUnavailable(w, r)
	if stub == nil {
		return
	}
	domain := r.PathValue("domain")
	instances, ok := decodeDNSSDRequest(http.MaxBytesReader(w, r.Body, maxDNSSDBody))
	if !ok || !validDNSSDDomain(domain) {
		writeProblem(w, r, http.StatusBadRequest, "malformed_dnssd_request", dnssdRequestShape)
		return
	}
	stub.SetDNSSDDomain(domain, instances)
	w.WriteHeader(http.StatusNoContent)
}

// decodeDNSSDRequest decodes the body of PUT /test/dnssd/{domain} into the
// instances it publishes. It reports false for a body that is not exactly
// one object of the dnssdRequest shape: an unknown member at any level, a
// value of the wrong JSON type, data after the object, and an instances
// member that is missing or null are refused, and so is an instance that
// validDNSSDInstance refuses. An empty list of instances is valid.
func decodeDNSSDRequest(body io.Reader) ([]DNSSDInstance, bool) {
	var req dnssdRequest
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	if req.Instances == nil {
		return nil, false
	}
	for _, in := range req.Instances {
		if !validDNSSDInstance(in) {
			return nil, false
		}
	}
	return req.Instances, true
}

// validDNSSDInstance reports whether in is an instance the stub can
// publish: a name and a target that are one DNS label each, an IPv4
// address, a port of 1 to 65535, a priority and a weight of 0 to 65535,
// and TXT strings of at most 255 bytes each.
func validDNSSDInstance(in DNSSDInstance) bool {
	if !validDNSSDLabel(in.Name) || !validDNSSDLabel(in.Target) {
		return false
	}
	if addr, err := netip.ParseAddr(in.Address); err != nil || !addr.Is4() {
		return false
	}
	if in.Port < 1 || in.Port > math.MaxUint16 ||
		in.Priority < 0 || in.Priority > math.MaxUint16 ||
		in.Weight < 0 || in.Weight > math.MaxUint16 {
		return false
	}
	for _, txt := range in.TXT {
		if len(txt) > 255 {
			return false
		}
	}
	return true
}

// validDNSSDLabel reports whether s is one DNS label: 1 to 63 bytes
// without a dot.
func validDNSSDLabel(s string) bool {
	return s != "" && len(s) <= 63 && !strings.Contains(s, ".")
}

// validDNSSDDomain reports whether domain is a DNS name of at most 253
// bytes whose labels validDNSSDLabel accepts, so neither an empty label
// nor a trailing dot.
func validDNSSDDomain(domain string) bool {
	if len(domain) > 253 {
		return false
	}
	for label := range strings.SplitSeq(domain, ".") {
		if !validDNSSDLabel(label) {
			return false
		}
	}
	return true
}

// handleDeleteDNSSD serves DELETE /test/dnssd/{domain}. It makes the DNS
// stub stop publishing under the domain and answers 204, or 404
// dnssd_domain_not_set for a domain that is not set. A mock without a DNS
// stub answers 503 dns_stub_unavailable.
func (s *Server) handleDeleteDNSSD(w http.ResponseWriter, r *http.Request) {
	stub := s.dnsStubOrUnavailable(w, r)
	if stub == nil {
		return
	}
	domain := r.PathValue("domain")
	if !stub.DeleteDNSSDDomain(domain) {
		writeProblem(w, r, http.StatusNotFound, "dnssd_domain_not_set", "DNS-SD domain "+domain+" is not set")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleDNSSDQueries serves GET /test/dnssd. It answers 200 with how many
// PTR, SRV and TXT queries asked the DNS stub for a name in a set DNS-SD
// domain, as {"queries": {"PTR": n, "SRV": n, "TXT": n}} with every key
// present. A mock without a DNS stub answers 503 dns_stub_unavailable.
func (s *Server) handleDNSSDQueries(w http.ResponseWriter, r *http.Request) {
	stub := s.dnsStubOrUnavailable(w, r)
	if stub == nil {
		return
	}
	writeJSON(w, http.StatusOK, map[string]map[string]int{"queries": stub.DNSSDQueries()})
}

// maxNTPOffsetSeconds bounds the offset of POST /test/configure-ntp in both
// directions. It is 34 years, which keeps the stub's time within 1968 to
// 2104, the years an NTP timestamp can name.
const maxNTPOffsetSeconds = 1 << 30

// ntpRequestShape is the detail of 400 malformed_ntp_request.
const ntpRequestShape = `body must be {"offset_seconds": <whole seconds, at most 1073741824 in either direction>, ` +
	`"drop": <boolean>, "leap": 0-3, "stratum": 0-16}, each member optional`

// SetNTPStub sets the NTP stub that POST /test/configure-ntp sets the answer
// of and GET /test/ntp reads the query count of. While none is set, both
// answer 503 ntp_stub_unavailable.
func (s *Server) SetNTPStub(stub *NTPStub) {
	s.ntpStubMu.Lock()
	s.ntpStub = stub
	s.ntpStubMu.Unlock()
}

// ntpStubOrUnavailable returns the NTP stub SetNTPStub set or, when none is,
// answers 503 ntp_stub_unavailable and returns nil.
func (s *Server) ntpStubOrUnavailable(w http.ResponseWriter, r *http.Request) *NTPStub {
	s.ntpStubMu.RLock()
	stub := s.ntpStub
	s.ntpStubMu.RUnlock()
	if stub == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "ntp_stub_unavailable", "the mock runs without -ntp-addr")
	}
	return stub
}

// handleConfigureNTP handles POST /test/configure-ntp. It replaces the whole
// answer of the NTP stub with {"offset_seconds": n, "drop": b, "leap": n,
// "stratum": n} and answers 204. A member left out takes its default: offset
// 0, no drop, leap 0 and stratum 1, so {} gives the true time again. A mock
// without an NTP stub answers every POST with 503 ntp_stub_unavailable,
// before it reads the body. A body that decodeNTPRequest refuses is 400
// malformed_ntp_request, and leaves the answer as it was.
func (s *Server) handleConfigureNTP(w http.ResponseWriter, r *http.Request) {
	stub := s.ntpStubOrUnavailable(w, r)
	if stub == nil {
		return
	}
	data, err := s.captureBody("configure_ntp", r)
	answer, ok := decodeNTPRequest(data)
	if err != nil || !ok {
		writeProblem(w, r, http.StatusBadRequest, "malformed_ntp_request", ntpRequestShape)
		return
	}
	stub.SetAnswer(answer)
	w.WriteHeader(http.StatusNoContent)
}

// decodeNTPRequest decodes the body of POST /test/configure-ntp into the
// answer it sets. It reports false for a body that is not exactly one object
// of the ntpRequestShape: an unknown member, a value of the wrong JSON type,
// a number with a fraction or outside its bounds, and data after the object
// are refused.
func decodeNTPRequest(data []byte) (NTPAnswer, bool) {
	answer := defaultNTPAnswer
	body := &answer // a pointer, so a null body reads as nil
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		return NTPAnswer{}, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return NTPAnswer{}, false
	}
	if body == nil || body.OffsetSeconds < -maxNTPOffsetSeconds || body.OffsetSeconds > maxNTPOffsetSeconds ||
		body.Leap > 3 || body.Stratum > 16 {
		return NTPAnswer{}, false
	}
	return *body, true
}

// handleNTPQueries handles GET /test/ntp. It answers 200 with how many
// queries NTPStub.Queries counted, as {"queries": n}. A mock without an NTP
// stub answers 503 ntp_stub_unavailable.
func (s *Server) handleNTPQueries(w http.ResponseWriter, r *http.Request) {
	stub := s.ntpStubOrUnavailable(w, r)
	if stub == nil {
		return
	}
	writeJSON(w, http.StatusOK, map[string]int64{"queries": stub.Queries()})
}

// mdnsBrowseTimeout bounds the mDNS browse of GET /test/mdns-browse.
const mdnsBrowseTimeout = 2 * time.Second

// browseMDNS asks the mock's local links for uplink Nodes with mDNS, for GET
// /test/mdns-browse. A var, so the tests replace it and never send mDNS on
// the host's links.
var browseMDNS = func(ctx context.Context) []dnssd.Record {
	return dnssd.NewDiscoverer(dnssd.DiscovererConfig{}).BrowseMDNS(ctx)
}

// mdnsBrowseRecord is one record of the answer of GET /test/mdns-browse: a
// dnssd.Record with its fingerprint in padded standard base64.
type mdnsBrowseRecord struct {
	Source       string   `json:"source"`
	Instance     string   `json:"instance"`
	NodeID       string   `json:"node_id"`
	Addresses    []string `json:"addresses"`
	Port         int      `json:"port"`
	Priority     int      `json:"priority"`
	Weight       int      `json:"weight"`
	Fingerprint  string   `json:"fingerprint"`
	ControlPlane string   `json:"control_plane"`
}

// handleMDNSBrowse serves GET /test/mdns-browse. It browses the mock's
// local links with browseMDNS for at most mdnsBrowseTimeout, or until the
// request ends, and answers 200 with the records found, in the order the
// browse returned them, as a JSON array: [] when it found none. Like every
// /test/ route it needs no credential.
func handleMDNSBrowse(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), mdnsBrowseTimeout)
	defer cancel()
	records := browseMDNS(ctx)
	out := make([]mdnsBrowseRecord, 0, len(records))
	for _, rec := range records {
		addrs := rec.Addresses
		if addrs == nil {
			addrs = []string{}
		}
		out = append(out, mdnsBrowseRecord{
			Source:       rec.Source,
			Instance:     rec.Instance,
			NodeID:       rec.NodeID,
			Addresses:    addrs,
			Port:         rec.Port,
			Priority:     rec.Priority,
			Weight:       rec.Weight,
			Fingerprint:  base64.StdEncoding.EncodeToString(rec.Fingerprint[:]),
			ControlPlane: rec.ControlPlane,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// validateLocalAuth checks the Authorization header for the expected bearer token.
// Returns true if valid, false (with 401 written) if invalid.
func (s *Server) validateLocalAuth(w http.ResponseWriter, r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return false
	}
	const prefix = "Bearer "
	if !strings.HasPrefix(auth, prefix) {
		w.WriteHeader(http.StatusUnauthorized)
		return false
	}
	token := auth[len(prefix):]
	if token != s.expectedBearerToken {
		w.WriteHeader(http.StatusUnauthorized)
		return false
	}
	return true
}

// handleLocalMetrics handles POST /local/metrics on the TLS listener.
func (s *Server) handleLocalMetrics(w http.ResponseWriter, r *http.Request) {
	if !s.validateLocalAuth(w, r) {
		return
	}
	if _, err := s.captureBody("local_metrics", r); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	s.localMetricsCount.Add(1)
	w.WriteHeader(http.StatusNoContent)
}

// handleLocalLogs handles POST /local/logs on the TLS listener.
func (s *Server) handleLocalLogs(w http.ResponseWriter, r *http.Request) {
	if !s.validateLocalAuth(w, r) {
		return
	}
	if _, err := s.captureBody("local_logs", r); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	s.localLogsCount.Add(1)
	w.WriteHeader(http.StatusNoContent)
}

// handleLocalAudit handles POST /local/audit on the TLS listener.
func (s *Server) handleLocalAudit(w http.ResponseWriter, r *http.Request) {
	if !s.validateLocalAuth(w, r) {
		return
	}
	if _, err := s.captureBody("local_audit", r); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	s.localAuditCount.Add(1)
	w.WriteHeader(http.StatusNoContent)
}

// TLSHandler returns an http.Handler for the local endpoint TLS listener.
// It registers local endpoint routes plus test assertion/last-request routes.
func (s *Server) TLSHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /local/metrics", s.handleLocalMetrics)
	mux.HandleFunc("POST /local/logs", s.handleLocalLogs)
	mux.HandleFunc("POST /local/audit", s.handleLocalAudit)
	mux.HandleFunc("GET /test/assertions", s.handleAssertions)
	mux.HandleFunc("GET /test/last-request/{endpoint}", s.handleLastRequest)
	return mux
}

// GenerateCATLSConfig creates an ECDSA P-256 CA and a leaf it signed. It
// returns a TLS configuration that presents the leaf, and the CA certificate
// as PEM. The leaf is valid for "mock-api" and "plexd-e2e-mockapi", the names
// the Docker and systemd suites reach the mock by, and for "localhost". The
// Kubernetes suite's name for the mock is not among them; that suite skips
// verification. The
// configuration sends the leaf only, as a control plane behind a private CA
// does, so a client accepts it only when it trusts the CA or skips
// verification.
func GenerateCATLSConfig() (*tls.Config, []byte) {
	notBefore := time.Now().Add(-time.Hour)
	notAfter := time.Now().Add(24 * time.Hour)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic("mockapi: generate CA key: " + err.Error())
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          newCertSerialNumber(),
		Subject:               pkix.Name{Organization: []string{"plexd-e2e-mock"}, CommonName: "plexd-e2e-mock CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		panic("mockapi: create CA certificate: " + err.Error())
	}
	// The leaf is signed by the parsed CA, not by its template, so the leaf's
	// issuer and authority key id come from the certificate a client trusts.
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		panic("mockapi: parse CA certificate: " + err.Error())
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic("mockapi: generate leaf key: " + err.Error())
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: newCertSerialNumber(),
		Subject:      pkix.Name{Organization: []string{"plexd-e2e-mock"}, CommonName: "mock-api"},
		DNSNames:     []string{"mock-api", "localhost", "plexd-e2e-mockapi"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		panic("mockapi: create leaf certificate: " + err.Error())
	}

	leaf := tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return &tls.Config{Certificates: []tls.Certificate{leaf}}, caPEM
}

// newCertSerialNumber returns a random 128-bit certificate serial number.
func newCertSerialNumber() *big.Int {
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		panic("mockapi: generate serial number: " + err.Error())
	}
	return serialNumber
}

// NSK returns the server's 32-byte node secret key (for testing).
func (s *Server) NSK() []byte { return s.nsk }

// ExpectedBearerToken returns the expected bearer token (for testing).
func (s *Server) ExpectedBearerToken() string { return s.expectedBearerToken }

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Error("writeJSON: encode failed", "error", err)
	}
}

// writeProblem writes an RFC 9457 application/problem+json error response. The
// type member is a well-known problem URI when code is non-empty, else
// about:blank; the code member is omitted when code is empty. The instance
// member identifies the specific occurrence via the request path. Every problem
// response carries a freshly minted correlation_id member, echoed on the
// X-Correlation-Id header.
func writeProblem(w http.ResponseWriter, r *http.Request, status int, code, detail string) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		panic("mockapi: rand.Read correlation id: " + err.Error())
	}
	correlationID := hex.EncodeToString(id)
	problem := map[string]any{
		"type":           "about:blank",
		"title":          http.StatusText(status),
		"status":         status,
		"detail":         detail,
		"instance":       r.URL.Path,
		"correlation_id": correlationID,
	}
	if code != "" {
		problem["type"] = "https://api.plexsphere.com/problems/" + code
		problem["code"] = code
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("X-Correlation-Id", correlationID)
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(problem); err != nil {
		slog.Error("writeProblem: encode failed", "error", err)
	}
}

// isAllZero reports whether every byte in b is zero.
func isAllZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// binaryChecksumHexRe matches a 64-char lowercase hex SHA-256 digest.
var binaryChecksumHexRe = regexp.MustCompile("^[0-9a-f]{64}$")

// validBinaryChecksum accepts either a 64-char lowercase hex digest or the
// 44-char standard-padded base64 encoding of exactly 32 bytes — the two wire
// forms a real control plane tolerates for a SHA-256 binary checksum.
func validBinaryChecksum(cs string) bool {
	if binaryChecksumHexRe.MatchString(cs) {
		return true
	}
	if len(cs) == 44 {
		if raw, err := base64.StdEncoding.DecodeString(cs); err == nil && len(raw) == 32 {
			return true
		}
	}
	return false
}

// isJSONObject reports whether raw is a JSON object ({...}), rejecting null,
// arrays, strings, and numbers.
func isJSONObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '{'
}

// validNATType reports whether t is inside the closed endpoint nat_type enum.
func validNATType(t string) bool {
	switch t {
	case "full_cone", "restricted", "port_restricted", "symmetric", "unknown":
		return true
	default:
		return false
	}
}

// validPortMapping reports whether m is inside the closed endpoint port_mapping enum.
func validPortMapping(m string) bool {
	switch m {
	case "preserved", "translated":
		return true
	default:
		return false
	}
}

// routableEndpoint reports whether endpoint is a routable ip:port: a numeric
// port in 1..65535 and an IP that is not loopback, link-local (unicast or
// multicast), or unspecified.
func routableEndpoint(endpoint string) bool {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return false
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return false
	}
	return true
}

func methodNotAllowed(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
}
