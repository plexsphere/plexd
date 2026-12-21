package bridge

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/plexsphere/plexd/internal/api"
)

// lowPortHint is logged with a listen failure that a missing
// CAP_NET_BIND_SERVICE explains.
const lowPortHint = "ports below 1024 need CAP_NET_BIND_SERVICE"

// ingressHandshakeTimeout bounds the TLS handshake the bridge completes for a
// terminating rule or an ACME challenge, from its start after the ClientHello
// peek to its end. A connection deadline bounds the handshake's reads and
// writes, and the handshake's context bounds the wait for the certificate of
// an acme rule or a challenge, which autocert may spend on an issuance (see
// boundedGetCertificate). An issuance that outlasts it fails that client with
// tls_handshake_failed and continues inside autocert. The bound ends with a
// handshake that succeeded: the plaintext copy that follows has no deadline.
const ingressHandshakeTimeout = 10 * time.Second

// The reasons a connection is closed without reaching a target.
const (
	connReasonNoClientHello      = "no_client_hello"
	connReasonNoServerName       = "no_server_name"
	connReasonNoMatch            = "no_matching_rule"
	connReasonNotServed          = "rule_not_served"
	connReasonNoCertificate      = "no_certificate"
	connReasonTLSHandshakeFailed = "tls_handshake_failed"
)

// ingressListener is the one TCP listener of a listen port and the table its
// accept loop routes by.
type ingressListener struct {
	port  int
	ln    net.Listener
	table atomic.Pointer[ingressTable]
	done  chan struct{} // closed when the accept loop exits
	// http is where serveConn hands the handshaken connections of a host
	// whose rules have conditions: the queue of the manager's HTTP server.
	http *ingressConnQueue
}

// notServedKey identifies a "rule not served" line already logged. It holds
// the rule as its JSON, since a rule with header conditions is no map key.
type notServedKey struct {
	rule   string
	reason string
}

// newNotServedKey returns the key of a "rule not served" line for r.
func newNotServedKey(r api.IngressRule, reason string) notServedKey {
	data, _ := json.Marshal(r)
	return notServedKey{rule: string(data), reason: reason}
}

// IngressManager serves public ingress: one TCP listener per listen port of the
// tcp rules of the bridge.ingress block, routing each connection to a target
// of its rule, and one UDP socket per listen port of its udp rules, forwarding
// the datagrams of each client address and port on a flow of their own (see
// serveUDP). Each held rule has a balancer that takes the rule's targets by
// round robin and passes a target whose dial failed over for 30 seconds (see
// ingressBalancer). A passthrough rule's connection is forwarded unread; a
// terminate or acme rule's connection ends TLS at the bridge, and the
// plaintext goes to the target. A terminate or acme rule with client_auth
// completes the handshake only with a client whose certificate chains to one
// of the rule's client authorities (see requireClientCertificate), and keeps a
// record of the clients it refused (see handshakeFailed). On a host whose
// terminate or acme rules have request conditions, one HTTP server reads each
// request and forwards it to a target of the rule it matches (see serveHTTP).
//
// The desktop relay claims one host on the listener of one TCP port (see
// SetDesktopRelayClaim): a TLS client of that host completes its handshake
// with the certificate the ACME account of the acme rules obtains for it, and
// goes to the relay, ahead of every rule of the port with a sni_host. The
// port opens for the claim when no rule holds it, and so does port 443 for
// the CA's challenge.
//
// DECISION: bridge.desktop_relay_enabled alone governs the relay, so a node
// that opts out of public ingress builds the manager for the claim while the
// relay is on. The manager then serves no rule: Apply serves nothing, and
// IngressStatus and RuleReports read as for a manager that is not active, so
// the ingress status stays opted_out. Only the claim opens a port.
//
// IngressManager is concurrent-safe via mu.
type IngressManager struct {
	ctrl             IngressController
	cfg              Config
	logger           *slog.Logger
	dialTimeout      time.Duration
	peekTimeout      time.Duration
	handshakeTimeout time.Duration
	acme             *ACMEManager
	fetcher          CertificateSecretFetcher
	now              func() time.Time
	// dial, nil in production, replaces the dial of a rule's target in tests.
	dial func(ctx context.Context, network, address string) (net.Conn, error)
	// dialPolicy names a failed dial policy_denied; set before Setup, nil
	// without one.
	dialPolicy IngressDialPolicy
	// maxUDPFlows is the most flows one udp rule holds.
	maxUDPFlows int
	// udpUnansweredTimeout and udpAnsweredTimeout close a flow after that long
	// without a datagram in either direction, before and after the target
	// answered; tests shorten them.
	udpUnansweredTimeout time.Duration
	udpAnsweredTimeout   time.Duration
	// openUDP, nil in production, replaces openUDPFlowConn in tests.
	openUDP func(target netip.AddrPort) (udpFlowConn, error)
	// httpReadHeaderTimeout and httpIdleTimeout are the HTTP server's
	// ReadHeaderTimeout and IdleTimeout; tests shorten them before Setup.
	httpReadHeaderTimeout time.Duration
	httpIdleTimeout       time.Duration
	// rulesOff is set when the node opts out of public ingress: the manager
	// serves the desktop relay's claim and no rule.
	rulesOff bool

	// mu protects the fields below from concurrent access by the reconcile
	// loop, the connections and status readers.
	mu sync.Mutex

	active bool
	// block is the block of the last Apply, which a changed claim plans
	// again; the zero block before the first and while rulesOff.
	block api.IngressConfig
	// relay is the desktop relay's claim, its host in lowercase; nil without
	// one. relayPlan is what the last plan made of it, and relayBindErr joins
	// the bind errors of the ports it needed then, nil when each bound.
	relay        *DesktopRelayClaim
	relayPlan    desktopRelayPlan
	relayBindErr error
	// failedTCP and failedUDP hold the bind error of each port of the last
	// plan that did not bind, by protocol. A plan of a changed claim carries
	// them over rather than binding again (see applyLocked).
	failedTCP map[int]error
	failedUDP map[int]error
	// ctx is the parent of every route's context and is cancelled by
	// Teardown, which closes every connection, also one still in its peek.
	ctx       context.Context
	cancel    context.CancelFunc
	listeners map[int]*ingressListener
	udp       map[int]*udpIngressListener // the UDP socket of each udp listen port
	states    []IngressRuleState
	held      map[string]api.IngressRule // the held rules of the last Apply, by id
	heldOrder []string                   // their ids, in block order
	notServed map[notServedKey]struct{}  // the "rule not served" lines of the last Apply
	// inventory is the last secret inventory, version by Secret name; nil
	// until the first SyncSecretInventory.
	inventory map[string]int
	certs     map[string]*certEntry       // by the Secret name a held terminate rule names
	coverage  map[coverageKey]struct{}    // the hosts checked against a loaded certificate
	balancers map[string]*ingressBalancer // the balancer of each held rule, by rule id
	refusals  map[string]*clientRefusals  // the refusal record of each held rule with client_auth, by rule id
	// httpSrv reads the requests of every host whose rules have conditions,
	// from the connections serveConn pushes to httpConns; httpDone is closed
	// when its Serve returns. All three are set between Setup and Teardown.
	httpSrv   *http.Server
	httpConns *ingressConnQueue
	httpDone  chan struct{}

	// connCount counts the connections from accept to close and the udp flows
	// from open to close, across all ports.
	connCount atomic.Int64

	// changed carries ReportChanged's signal; capacity 1.
	changed chan struct{}
	// relayChanged carries DesktopRelayTLSChanged's signal; capacity 1.
	relayChanged chan struct{}
}

// NewIngressManager creates a new IngressManager. acme holds the account of
// the block's acme rules and of the desktop relay's host, and certs fetches
// the certificates of its terminate rules; neither may be nil. The manager
// registers with acme to signal ReportChanged and DesktopRelayTLSChanged when
// a host's certificate is issued or lost; acme holds one such registration,
// so the manager's signals both.
func NewIngressManager(ctrl IngressController, cfg Config, logger *slog.Logger, acme *ACMEManager, certs CertificateSecretFetcher) *IngressManager {
	m := &IngressManager{
		ctrl:             ctrl,
		cfg:              cfg,
		logger:           logger,
		dialTimeout:      cfg.IngressDialTimeout,
		peekTimeout:      sniPeekTimeout,
		handshakeTimeout: ingressHandshakeTimeout,
		acme:             acme,
		fetcher:          certs,
		now:              time.Now,
		maxUDPFlows:      cfg.MaxIngressUDPFlows,
		listeners:        make(map[int]*ingressListener),
		udp:              make(map[int]*udpIngressListener),
		certs:            make(map[string]*certEntry),
		balancers:        make(map[string]*ingressBalancer),
		refusals:         make(map[string]*clientRefusals),
		changed:          make(chan struct{}, 1),
		relayChanged:     make(chan struct{}, 1),
		rulesOff:         cfg.IngressOptedOut(),

		udpUnansweredTimeout: ingressUDPUnansweredTimeout,
		udpAnsweredTimeout:   ingressUDPAnsweredTimeout,

		httpReadHeaderTimeout: ingressHTTPReadHeaderTimeout,
		httpIdleTimeout:       ingressHTTPIdleTimeout,
	}
	acme.OnIssuedChange(func() {
		m.signalReport()
		m.signalRelayTLS()
	})
	return m
}

// Setup initializes the ingress manager and starts the HTTP server that
// reads the requests of a host whose rules have conditions. It is a no-op
// when the node opts out of both public ingress and the desktop relay. When
// it opts out of public ingress alone, the manager starts for the desktop
// relay's claim and serves no rule, and the start is logged at Debug.
func (m *IngressManager) Setup() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.cfg.IngressOptedOut() && m.cfg.DesktopRelayOptedOut() {
		return nil
	}

	m.active = true
	m.ctx, m.cancel = context.WithCancel(context.Background())
	m.httpConns = newIngressConnQueue()
	m.httpSrv = m.newHTTPServer()
	m.httpDone = make(chan struct{})
	go func(srv *http.Server, conns *ingressConnQueue, done chan<- struct{}) {
		defer close(done)
		_ = srv.Serve(conns)
	}(m.httpSrv, m.httpConns, m.httpDone)

	if m.rulesOff {
		// plexd up says at Info that the relay may open its TLS port while
		// public ingress is off; this line adds nothing for an operator.
		m.logger.Debug("ingress manager started for the desktop relay alone",
			"component", "bridge",
		)
		return nil
	}
	m.logger.Info("ingress manager started",
		"component", "bridge",
		"max_rules", m.cfg.MaxIngressRules,
		"max_udp_flows", m.maxUDPFlows,
		"dial_timeout", m.dialTimeout.String(),
	)

	return nil
}

// Teardown cancels every route and host, which closes every connection and
// every udp flow, closes every listener, the desktop relay's included, every
// UDP socket and the HTTP server, and forgets the secret inventory, every
// certificate, every rule's balancer and refusal record, and the relay's
// claim. A connection already handed to the relay is the relay's to close. It
// returns once every accept loop, read loop and reply loop has ended and the
// HTTP server's Serve has returned. Errors are aggregated; cleanup continues
// past a failed close. Idempotent: calling Teardown when inactive returns
// nil.
func (m *IngressManager) Teardown() error {
	m.mu.Lock()

	if !m.active {
		m.mu.Unlock()
		return nil
	}

	m.cancel()
	var errs []error
	closed := m.sortedListeners()
	for _, l := range closed {
		if err := m.closeListener(l); err != nil {
			errs = append(errs, fmt.Errorf("bridge: ingress: close listener %d: %w", l.port, err))
		}
	}
	closedUDP := m.sortedUDPListeners()
	for _, l := range closedUDP {
		closeUDPListener(l)
	}

	m.active = false
	m.listeners = make(map[int]*ingressListener)
	m.udp = make(map[int]*udpIngressListener)
	m.states = nil
	m.held = nil
	m.heldOrder = nil
	m.notServed = nil
	m.inventory = nil
	m.certs = make(map[string]*certEntry)
	m.coverage = nil
	m.balancers = make(map[string]*ingressBalancer)
	m.refusals = make(map[string]*clientRefusals)
	m.block = api.IngressConfig{}
	m.relay, m.relayPlan, m.relayBindErr = nil, desktopRelayPlan{}, nil
	m.failedTCP, m.failedUDP = nil, nil
	httpSrv, httpDone := m.httpSrv, m.httpDone
	m.httpSrv, m.httpConns, m.httpDone = nil, nil, nil
	m.signalReport()
	m.signalRelayTLS()
	m.mu.Unlock()

	// Close closes the queue the server accepts from and every connection it
	// tracks; an upgraded connection closes with the manager's context.
	_ = httpSrv.Close()
	<-httpDone

	// Wait for the accept loops and the read loops outside the lock, so the
	// status readers do not wait for them.
	m.awaitClosed(closed, closedUDP)

	if len(errs) == 0 {
		level := slog.LevelInfo
		if m.rulesOff {
			level = slog.LevelDebug
		}
		m.logger.Log(context.Background(), level, "ingress manager stopped",
			"component", "bridge",
		)
	}

	return errors.Join(errs...)
}

// awaitClosed waits for the accept loops of closed listeners and the read
// loops of closed UDP sockets, and logs each closed listener. The caller does
// not hold mu, so the status readers do not wait for the loops.
func (m *IngressManager) awaitClosed(closed []*ingressListener, closedUDP []*udpIngressListener) {
	for _, l := range closed {
		<-l.done
		m.logger.Info("ingress listener closed", "component", "bridge", "listen_port", l.port, "protocol", api.IngressProtocolTCP)
	}
	for _, l := range closedUDP {
		<-l.done
		m.logger.Info("ingress listener closed", "component", "bridge", "listen_port", l.port, "protocol", api.IngressProtocolUDP)
	}
}

// Apply makes the manager serve exactly the rules of block.
//
// It checks the block's acme member against bridge.acme_directory_urls,
// plans the block, and forgets the certificates of Secrets no held rule names
// any more. It then opens a listener for each TCP port in the plan that has
// none, swaps the routing table of every other port in place, and closes the
// listeners of ports the plan no longer names. It does the same for the UDP
// socket of each udp port, in ascending order, swapping the port's route in
// place. A route whose rule is unchanged keeps its context and its connections
// or flows, and a route with conditions its proxy and target connections;
// every other route of the last Apply is cancelled, which closes its
// connections, flows and requests in flight. A route whose rule names the
// same targets in the same order as after the last Apply takes over the
// rule's balancer, also when another member changed or the rule's port did
// not bind, so the round-robin position, the hold-outs and the dial records
// stay; every other route gets a new balancer, every target in and every dial
// none. A route whose rule has client_auth with the same ca_bundle text as
// after the last Apply takes over the rule's refusal record, and every other
// route with client_auth gets an empty one, so a changed bundle clears the
// refusals. A rule whose client_auth was added, removed or changed, a
// reordered bundle included, is a changed rule, so its connections close. A
// host whose rules have conditions keeps its client connections while the
// port's table holds the host under the same key with conditions, the same
// mode, the same certificate_secret_name and the same client_auth; every
// other such host is cancelled, which closes them. A failed bind marks the
// rules of that port and protocol listen_failed and is retried by the next
// Apply; the other ports, and the other protocol on the same port number, are
// served. After the binds it configures the ACME account with the hosts of
// the acme rules that have no reason, which retires it when there are none,
// so an acme rule whose port failed to bind asks the CA for nothing, and
// neither does one with client_ca_invalid. Last, it loads the certificates of
// the held terminate rules. The result joins the bind errors and is nil when
// there are none.
//
// The desktop relay's claim is planned with the block every time (see
// SetDesktopRelayClaim), so a bind of the claim's ports that failed is tried
// again too, and its error is among the result's.
//
// On a node that opts out of public ingress Apply serves nothing: it logs at
// Debug that the block is not served and returns nil. plexd up hands such a
// manager to no rule consumer, so this does not happen there.
func (m *IngressManager) Apply(ctx context.Context, block api.IngressConfig) error {
	m.mu.Lock()

	if !m.active {
		m.mu.Unlock()
		return errors.New("bridge: ingress: manager is not active")
	}
	if m.rulesOff {
		m.mu.Unlock()
		m.logger.Debug("ingress: bridge.ingress_enabled is false, the block is not served",
			"component", "bridge",
			"rules", len(block.Rules),
		)
		return nil
	}

	m.block = cloneIngressBlock(block)
	closed, closedUDP, errs := m.applyLocked(true)
	m.mu.Unlock()

	m.awaitClosed(closed, closedUDP)
	m.loadCertificates(ctx)

	return errors.Join(errs...)
}

// cloneIngressBlock returns a copy of block whose rule list and acme member a
// later change of the caller's does not reach. The rules' own members are
// shared: nobody changes a pulled rule.
func cloneIngressBlock(block api.IngressConfig) api.IngressConfig {
	block.Rules = slices.Clone(block.Rules)
	if block.ACME != nil {
		settings := *block.ACME
		block.ACME = &settings
	}
	return block
}

// applyLocked makes the manager serve the rules of m.block and the desktop
// relay's claim m.relay, as Apply describes, up to the certificate load. It
// returns the listeners and UDP sockets it closed, whose loops the caller
// waits for once it released mu, and the bind errors. It sets relayPlan and
// relayBindErr, and signals ReportChanged and DesktopRelayTLSChanged. The
// caller holds mu.
//
// With rebind false, a port of the plan whose bind failed in the last plan,
// for a rule or for the claim, keeps that failure without another bind or
// log line; a port the last plan did not name binds as always. A changed
// claim plans with rebind false in the reconcile cycle whose Apply already
// tried every port, so the cycle logs each failure once (see
// SetDesktopRelayClaim).
func (m *IngressManager) applyLocked(rebind bool) ([]*ingressListener, []*udpIngressListener, []error) {
	block := m.block
	plan := planIngress(block.Rules, m.cfg.MaxIngressRules, checkACMEDirectory(block.ACME, m.cfg.ACMEDirectoryURLs))
	relaySettings := m.relaySettingsLocked()
	relay := planDesktopRelay(&plan, m.relay, checkACMEDirectory(relaySettings, m.cfg.ACMEDirectoryURLs))

	named := make(map[string]struct{})
	for _, st := range plan.states {
		if st.held && st.Rule.Mode == api.IngressModeTerminate {
			named[st.Rule.CertificateSecretName] = struct{}{}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(m.certs)) {
		if _, ok := named[name]; ok {
			continue
		}
		if e := m.certs[name]; e.cert != nil {
			m.logger.Info("ingress certificate dropped",
				"component", "bridge",
				"secret", name,
				"version", e.version,
				"reason", certDroppedRuleRemoved,
			)
		}
		delete(m.certs, name)
	}

	// Carry the routes of unchanged rules over, with their contexts, and give
	// every other planned route a new one. The balancer goes by the targets
	// alone: a rule keeps the balancer of the last Apply whenever they are
	// unchanged, also when its port did not bind then. The refusal record goes
	// by the bundle text alone.
	current := make(map[string]*ingressRoute)
	for _, l := range m.listeners {
		for _, r := range l.table.Load().routes() {
			current[r.rule.ID] = r
		}
	}
	for _, l := range m.udp {
		r := l.route.Load()
		current[r.rule.ID] = r
	}
	carried := make(map[*ingressRoute]struct{})
	balancers := make(map[string]*ingressBalancer)
	refusals := make(map[string]*clientRefusals)
	carry := func(r *ingressRoute) {
		if lb := m.balancers[r.rule.ID]; lb != nil && lb.balances(r.rule.Targets) {
			r.lb = lb
		} else {
			r.lb = newIngressBalancer(r.rule.Targets)
		}
		balancers[r.rule.ID] = r.lb
		if r.clientAuth != nil {
			bundle := r.rule.ClientAuth.CABundle
			if rec := m.refusals[r.rule.ID]; rec != nil && rec.bundle == bundle {
				r.refusals = rec
			} else {
				r.refusals = newClientRefusals(bundle)
			}
			refusals[r.rule.ID] = r.refusals
		}
		if old, ok := current[r.rule.ID]; ok && old.rule.Equal(r.rule) {
			r.ctx, r.cancel, r.proxy = old.ctx, old.cancel, old.proxy
			carried[old] = struct{}{}
			return
		}
		r.ctx, r.cancel = context.WithCancel(m.ctx)
		if !r.rule.Conditions.IsZero() {
			r.proxy = m.newRouteProxy(r)
		}
	}
	for _, t := range plan.tables {
		for _, r := range t.routes() {
			carry(r)
		}
	}
	for _, r := range plan.udp {
		carry(r)
	}
	for _, old := range current {
		if _, ok := carried[old]; !ok {
			old.cancel()
		}
	}

	// Carry the contexts of the hosts with conditions whose TLS stays the
	// same, so their client connections stay open, and cancel the others.
	takenOver := make(map[*ingressHost]struct{})
	carryHost := func(h, old *ingressHost) {
		if !h.http {
			return
		}
		if old != nil && old.http && sameTermination(old.lead().rule, h.lead().rule) {
			h.ctx, h.cancel = old.ctx, old.cancel
			takenOver[old] = struct{}{}
			return
		}
		h.ctx, h.cancel = context.WithCancel(m.ctx)
	}
	for port, t := range plan.tables {
		cur := newIngressTable()
		if l, ok := m.listeners[port]; ok {
			cur = l.table.Load()
		}
		for k, h := range t.exact {
			carryHost(h, cur.exact[k])
		}
		for k, h := range t.wildcard {
			carryHost(h, cur.wildcard[k])
		}
	}
	for _, l := range m.listeners {
		for _, old := range l.table.Load().hosts() {
			if _, ok := takenOver[old]; old.http && !ok {
				old.cancel()
			}
		}
	}

	var errs []error
	failed := make(map[int]error) // the bind error of each TCP port that failed
	for _, port := range slices.Sorted(maps.Keys(plan.tables)) {
		t := plan.tables[port]
		if l, ok := m.listeners[port]; ok {
			l.table.Store(t)
			continue
		}
		addr := ":" + strconv.Itoa(port)
		var ln net.Listener
		err, failedBefore := m.failedTCP[port]
		if rebind || !failedBefore {
			ln, err = m.ctrl.Listen(addr, nil)
			if err != nil {
				m.logListenFailed(port, api.IngressProtocolTCP, err)
				err = fmt.Errorf("bridge: ingress: listen on %s: %w", addr, err)
			}
		}
		if err != nil {
			for _, r := range t.routes() {
				r.cancel()
			}
			for _, h := range t.hosts() {
				if h.http {
					h.cancel()
				}
			}
			failed[port] = err
			errs = append(errs, err)
			continue
		}
		l := &ingressListener{port: port, ln: ln, done: make(chan struct{}), http: m.httpConns}
		l.table.Store(t)
		m.listeners[port] = l
		go m.acceptLoop(m.ctx, l)
		m.logger.Info("ingress listener opened", "component", "bridge", "listen_port", port, "protocol", api.IngressProtocolTCP)
	}

	// The failed binds are kept per protocol: a tcp and a udp rule on one
	// port number bind sockets of their own.
	failedUDP := make(map[int]error)
	for _, port := range slices.Sorted(maps.Keys(plan.udp)) {
		route := plan.udp[port]
		if l, ok := m.udp[port]; ok {
			l.route.Store(route)
			continue
		}
		addr := ":" + strconv.Itoa(port)
		var conn *net.UDPConn
		err, failedBefore := m.failedUDP[port]
		if rebind || !failedBefore {
			conn, err = m.ctrl.ListenUDP(addr)
			if err != nil {
				m.logListenFailed(port, api.IngressProtocolUDP, err)
				err = fmt.Errorf("bridge: ingress: listen on udp %s: %w", addr, err)
			}
		}
		if err != nil {
			failedUDP[port] = err
			route.cancel()
			errs = append(errs, err)
			continue
		}
		l := newUDPIngressListener(port, conn)
		l.route.Store(route)
		m.udp[port] = l
		go m.serveUDP(l)
		m.logger.Info("ingress listener opened", "component", "bridge", "listen_port", port, "protocol", api.IngressProtocolUDP)
	}

	var closed []*ingressListener
	for _, l := range m.sortedListeners() {
		if _, ok := plan.tables[l.port]; ok {
			continue
		}
		delete(m.listeners, l.port)
		if err := m.closeListener(l); err != nil {
			m.logger.Error("bridge: ingress: close listener failed",
				"component", "bridge",
				"listen_port", l.port,
				"error", err,
			)
		}
		closed = append(closed, l)
	}
	var closedUDP []*udpIngressListener
	for _, l := range m.sortedUDPListeners() {
		if _, ok := plan.udp[l.port]; ok {
			continue
		}
		delete(m.udp, l.port)
		closeUDPListener(l)
		closedUDP = append(closedUDP, l)
	}

	for i := range plan.states {
		st := &plan.states[i]
		failedPort := false
		if st.Rule.Protocol == api.IngressProtocolUDP {
			_, failedPort = failedUDP[st.Rule.ListenPort]
		} else {
			_, failedPort = failed[st.Rule.ListenPort]
		}
		if failedPort && st.Served {
			st.Served = false
			st.Reason = IngressReasonListenFailed
		}
	}

	// A claim whose own port failed to bind reads bind_failed, and its host
	// is not asked for, as an acme rule's is not.
	var relayErrs []error
	for _, port := range relay.ports {
		if err, ok := failed[port]; ok {
			relayErrs = append(relayErrs, err)
			if port == m.relay.Port {
				relay.bindFailed = true
			}
		}
	}

	// Configured after the binds: a rule that reads listen_failed now has a
	// reason, so its host is not asked for. The relay's host joins as a
	// driven host: the relay orders its certificate on a schedule of its own.
	var acmeHosts []string
	for _, st := range plan.states {
		if st.held && st.Rule.Mode == api.IngressModeACME && st.Reason == "" {
			acmeHosts = append(acmeHosts, strings.ToLower(st.Rule.SNIHost))
		}
	}
	settings := block.ACME
	var driven []string
	if relay.order() {
		// The block's acme member when it has one, which an acme rule
		// without a reason needs, and the claim's otherwise.
		settings = relaySettings
		driven = append(driven, m.relay.Host)
	}
	m.acme.Configure(settings, acmeHosts, driven...)

	m.logRuleChanges(plan.states)
	m.states = plan.states
	// Only a held rule has a route that dials, so the balancers stay within
	// bridge.max_ingress_rules, and so do the refusal records.
	m.balancers = balancers
	m.refusals = refusals
	m.relayPlan = relay
	m.relayBindErr = errors.Join(relayErrs...)
	m.failedTCP, m.failedUDP = failed, failedUDP
	m.signalReport()
	m.signalRelayTLS()

	return closed, closedUDP, errs
}

// DesktopRelayClaim is the desktop relay's claim on the ingress listener of
// one TCP port: the TLS clients whose ClientHello names Host go to the relay.
type DesktopRelayClaim struct {
	// Host is the relay's host, an exact DNS name of two labels or more and
	// never a wildcard. It is compared without case.
	Host string
	// Port is the TCP port the relay serves TURN over TLS on, 1 to 65535.
	Port int
	// ACME holds the account settings the host's certificate is ordered
	// with when the pull's ingress block carries no acme member; nil without
	// any.
	ACME *api.IngressACME
	// Accept receives each TLS connection to Host once the bridge completed
	// the handshake with the host's certificate, on the connection's own
	// goroutine. The connection is Accept's from then on: neither the
	// manager's routes nor Teardown close it, and it leaves the connection
	// count of the ingress status.
	Accept func(net.Conn)
}

// SetDesktopRelayClaim sets the desktop relay's claim, and nil ends it. It
// refuses a claim whose host is no exact DNS name of two labels or more, as
// for an acme rule, or a wildcard, whose port is not 1 to 65535, or that has
// no Accept, and a claim on a manager that is not active; the claim before
// stays then.
//
// A claim whose host, port or acme settings differ from the one before is
// planned with the block of the last Apply (see planDesktopRelay): its port
// opens when no rule holds it, the challenge port 443 opens for a claim on
// another port when nothing holds it, and the ACME account takes the host as
// a driven host whose order is the caller's (see ACMEManager.Obtain), with
// the block's acme member when it has one and the claim's otherwise. A host
// the account cannot prove, for its acme settings or its challenge port,
// stays out of it. A changed claim replaces the one before, whose host leaves
// the account, which starts a new one; nil takes the host out of the account
// and closes the ports no rule holds. A connection the relay accepted stays
// the relay's.
//
// A failed bind of a port the claim needs is logged as every listen failure
// is, and returned; the claim stays set. Apply plans the claim with the
// block, so the next Apply binds again. While the node opts out of public
// ingress no Apply comes, so the next call with the same claim plans it
// again, and a changed claim binds every port it needs. Otherwise the same
// claim returns the error of the last plan without a plan, and a changed
// claim binds only the ports the last plan did not name: a port whose bind
// failed then, a rule's or the claim's, keeps its failure and its error
// until the next Apply. So one reconcile cycle, whose Apply runs first, logs
// each failure once. An unchanged claim takes the call's Accept.
func (m *IngressManager) SetDesktopRelayClaim(c *DesktopRelayClaim) error {
	claim, err := checkDesktopRelayClaim(c)
	if err != nil {
		return err
	}

	m.mu.Lock()
	if !m.active {
		m.mu.Unlock()
		if claim == nil {
			return nil
		}
		return errors.New("bridge: ingress: manager is not active")
	}
	if sameDesktopRelayClaim(m.relay, claim) {
		if claim != nil {
			m.relay.Accept = claim.Accept
			m.swapRelayAcceptLocked(claim.Accept)
		}
		if !m.rulesOff || m.relayBindErr == nil {
			err := m.relayBindErr
			m.mu.Unlock()
			return err
		}
	}
	m.relay = claim
	closed, closedUDP, _ := m.applyLocked(m.rulesOff)
	err = m.relayBindErr
	m.mu.Unlock()

	m.awaitClosed(closed, closedUDP)
	return err
}

// checkDesktopRelayClaim returns a copy of c with its host in lowercase and
// its own acme settings, nil for nil, or the defect that refuses it. autocert
// refuses a name of one label, so a host needs two, as an acme rule's does.
func checkDesktopRelayClaim(c *DesktopRelayClaim) (*DesktopRelayClaim, error) {
	if c == nil {
		return nil, nil
	}
	host := strings.ToLower(c.Host)
	switch {
	case host == "" || !validSNIHost(host) || strings.Contains(host, "*") || !strings.Contains(host, "."):
		return nil, fmt.Errorf("bridge: ingress: desktop relay host %q is no exact DNS name of two labels or more", c.Host)
	case c.Port < 1 || c.Port > 65535:
		return nil, fmt.Errorf("bridge: ingress: desktop relay port %d is not 1 to 65535", c.Port)
	case c.Accept == nil:
		return nil, errors.New("bridge: ingress: desktop relay claim without Accept")
	}
	claim := *c
	claim.Host = host
	if c.ACME != nil {
		settings := *c.ACME
		claim.ACME = &settings
	}
	return &claim, nil
}

// sameDesktopRelayClaim reports whether two claims, either nil, name the same
// host, port and acme settings. Accept is not compared: a func is not.
func sameDesktopRelayClaim(a, b *DesktopRelayClaim) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Host != b.Host || a.Port != b.Port || (a.ACME == nil) != (b.ACME == nil) {
		return false
	}
	return a.ACME == nil || *a.ACME == *b.ACME
}

// swapRelayAcceptLocked stores, for each listener whose table hands the relay
// host's connections to the relay, a copy of its table with accept in place.
// serveConn reads a table without a lock, so the table is replaced rather
// than changed; the copy shares the maps, which nobody changes once a table
// is stored. The caller holds mu.
func (m *IngressManager) swapRelayAcceptLocked(accept func(net.Conn)) {
	for _, l := range m.listeners {
		t := l.table.Load()
		if t.relayAccept == nil {
			continue
		}
		swapped := *t
		swapped.relayAccept = accept
		l.table.Store(&swapped)
	}
}

// relaySettingsLocked returns the acme settings the desktop relay's
// certificate is ordered with: the block's acme member when it has one, the
// claim's otherwise, and nil without either. The control plane sends both
// alike when the pull carries both. The caller holds mu.
func (m *IngressManager) relaySettingsLocked() *api.IngressACME {
	switch {
	case m.block.ACME != nil:
		return m.block.ACME
	case m.relay != nil:
		return m.relay.ACME
	}
	return nil
}

// DesktopRelayTLS returns the state of the desktop relay over TLS as the
// relay reports it, one of the api.DesktopRelayTLS* constants, and with
// certificate_not_ready the IngressReason* that keeps the certificate back.
// Without a claim both are empty.
//
//   - bind_failed: a tcp rule without sni_host holds the claim's port, or the
//     port did not bind;
//   - certificate_not_ready with acme_directory_invalid when no acme settings
//     resolve or their directory is no https URL, acme_directory_not_allowed
//     when bridge.acme_directory_urls does not list it, and
//     acme_challenge_port_taken when the claim serves on a port other than
//     443 and a tcp rule without sni_host holds 443;
//   - serving once the account holds the host's certificate;
//   - certificate_not_ready with acme_not_issued until then.
func (m *IngressManager) DesktopRelayTLS() (state, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.relay == nil {
		return "", ""
	}
	p := m.relayPlan
	switch {
	case p.bindFailed || m.listeners[m.relay.Port] == nil:
		return api.DesktopRelayTLSBindFailed, ""
	case p.reason != "":
		return api.DesktopRelayTLSCertificateNotReady, p.reason
	case m.acme.Issued(m.relay.Host):
		return api.DesktopRelayTLSServing, ""
	}
	return api.DesktopRelayTLSCertificateNotReady, IngressReasonACMENotIssued
}

// DesktopRelayTLSChanged returns the channel the manager signals, without
// blocking, when what DesktopRelayTLS returns may have changed: at the end of
// every Apply, of every SetDesktopRelayClaim that planned the claim, and of
// Teardown, and when the ACME manager reports a change of its issued hosts.
// An account that Apply rebuilt starts with no host issued, so the signal at
// the end of that Apply covers it. Several signals before the reader wakes
// collapse into one. The signals are liberal; the reader compares before it
// acts.
func (m *IngressManager) DesktopRelayTLSChanged() <-chan struct{} {
	return m.relayChanged
}

// signalRelayTLS signals DesktopRelayTLSChanged without blocking: a full
// channel already carries the signal.
func (m *IngressManager) signalRelayTLS() {
	select {
	case m.relayChanged <- struct{}{}:
	default:
	}
}

// logRuleChanges logs the held rules that were added, updated or removed
// since the last Apply, and each rule not served whose value or reason
// changed since then. The certificate state of a terminate rule is logged by
// loadCertificates. The caller holds mu.
func (m *IngressManager) logRuleChanges(states []IngressRuleState) {
	held := make(map[string]api.IngressRule)
	var order []string
	notServed := make(map[notServedKey]struct{})

	for _, st := range states {
		r := st.Rule
		if st.held {
			held[r.ID] = r
			order = append(order, r.ID)
			if old, ok := m.held[r.ID]; !ok {
				m.logRule("ingress rule added", r)
			} else if !old.Equal(r) {
				m.logRule("ingress rule updated", r)
			}
		}
		if st.Reason == "" {
			continue
		}
		key := newNotServedKey(r, st.Reason)
		notServed[key] = struct{}{}
		if _, ok := m.notServed[key]; ok {
			continue
		}
		m.logger.Warn("ingress rule not served",
			"component", "bridge",
			"rule_id", r.ID,
			"slug", r.Slug,
			"protocol", r.Protocol,
			"listen_port", r.ListenPort,
			"reason", st.Reason,
			"detail", st.Detail,
		)
	}
	for _, id := range m.heldOrder {
		if _, ok := held[id]; !ok {
			m.logRule("ingress rule removed", m.held[id])
		}
	}

	m.held = held
	m.heldOrder = order
	m.notServed = notServed
}

// logRule logs a held rule, its targets as their addresses joined by commas
// in list order. Of its header conditions it logs the names, never a value: a
// value can be a routing token.
func (m *IngressManager) logRule(msg string, r api.IngressRule) {
	addrs := make([]string, len(r.Targets))
	for i, t := range r.Targets {
		addrs[i] = net.JoinHostPort(t.Address, strconv.Itoa(t.Port))
	}
	names := make([]string, len(r.Conditions.Headers))
	for i, h := range r.Conditions.Headers {
		names[i] = h.Name
	}
	m.logger.Info(msg,
		"component", "bridge",
		"rule_id", r.ID,
		"slug", r.Slug,
		"protocol", r.Protocol,
		"listen_port", r.ListenPort,
		"mode", r.Mode,
		"sni_host", r.SNIHost,
		"targets", strings.Join(addrs, ","),
		"path_prefix", r.Conditions.PathPrefix,
		"header_names", strings.Join(names, ","),
		"strip_path_prefix", r.StripPathPrefix,
		"client_auth", r.ClientAuth != nil,
	)
}

// sameTermination reports whether two rules end TLS alike: the same mode,
// on terminate the same certificate_secret_name, and either no client_auth on
// both or the same ca_bundle text, so a changed bundle closes the host's
// client connections.
func sameTermination(a, b api.IngressRule) bool {
	if a.Mode != b.Mode || a.CertificateSecretName != b.CertificateSecretName || (a.ClientAuth == nil) != (b.ClientAuth == nil) {
		return false
	}
	return a.ClientAuth == nil || a.ClientAuth.CABundle == b.ClientAuth.CABundle
}

// logListenFailed logs a failed bind of port for protocol, tcp or udp, with
// the hint that a missing CAP_NET_BIND_SERVICE explains a permission error
// below 1024, which covers both protocols.
func (m *IngressManager) logListenFailed(port int, protocol string, err error) {
	attrs := []any{"component", "bridge", "listen_port", port, "protocol", protocol, "error", err}
	if port < 1024 && errors.Is(err, fs.ErrPermission) {
		attrs = append(attrs, "hint", lowPortHint)
	}
	m.logger.Error("bridge: ingress: listen failed", attrs...)
}

// sortedListeners returns the listeners by port. The caller holds mu.
func (m *IngressManager) sortedListeners() []*ingressListener {
	out := make([]*ingressListener, 0, len(m.listeners))
	for _, port := range slices.Sorted(maps.Keys(m.listeners)) {
		out = append(out, m.listeners[port])
	}
	return out
}

// sortedUDPListeners returns the UDP sockets by port. The caller holds mu.
func (m *IngressManager) sortedUDPListeners() []*udpIngressListener {
	out := make([]*udpIngressListener, 0, len(m.udp))
	for _, port := range slices.Sorted(maps.Keys(m.udp)) {
		out = append(out, m.udp[port])
	}
	return out
}

// closeListener closes a listener through the controller. When the controller
// fails, the listener is closed directly, so its accept loop ends and the port
// is dropped either way; the controller's error is returned.
func (m *IngressManager) closeListener(l *ingressListener) error {
	err := m.ctrl.Close(l.ln)
	if err != nil {
		_ = l.ln.Close()
	}
	return err
}

// RuleStates returns the outcome of the last Apply, one entry per rule. A held
// terminate rule reads Served exactly when its Secret's certificate is loaded.
func (m *IngressManager) RuleStates() []IngressRuleState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.overlayCertificatesLocked()
}

// acceptLoop accepts the connections of one listener until it is closed.
func (m *IngressManager) acceptLoop(ctx context.Context, l *ingressListener) {
	defer close(l.done)
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			return
		}
		m.connCount.Add(1)
		go m.serveConn(ctx, l, conn)
	}
}

// serveConn routes one connection by the table its port holds now: to the
// plain rule without reading, or by the server name of its ClientHello. The
// desktop relay's host goes to the relay ahead of every rule (see serveRelay),
// except that on port 443 the CA's TLS-ALPN-01 challenge for it is answered
// first; a table that carries the host for the challenge alone hands every
// other client to the rules. On port 443 a TLS-ALPN-01 challenge for the host
// of a served acme rule is answered in place, unless a rule of another mode
// routes the host. A passthrough rule's connection is forwarded with its
// ClientHello; a terminate or acme rule's connection completes a TLS
// handshake at the bridge, which on a rule with client_auth asks for a client
// certificate and refuses a client without one of the rule's authorities (see
// handshakeFailed). The challenge handshake is answered before and asks for
// none. Without conditions its plaintext goes to the target, and the
// handshake offers no ALPN protocol. On a host whose rules have conditions
// the handshake offers h2 and http/1.1, and the connection goes to the HTTP
// server, which closes it and counts it out of connCount from then on.
//
// A connection handed to the relay leaves connCount, and the manager's
// context no longer closes it, so the relay's Accept may keep the goroutine.
// A tcp rule without sni_host routes before the ClientHello is read, so the
// relay never shares a port with one (see planDesktopRelay).
func (m *IngressManager) serveConn(ctx context.Context, l *ingressListener, conn net.Conn) {
	owned := true // false once an ingressHTTPConn or the desktop relay owns conn
	defer func() {
		if owned {
			_ = conn.Close()
			m.connCount.Add(-1)
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	table := l.table.Load()
	if table.plain != nil {
		m.proxy(table.plain, conn, nil)
		return
	}

	hello, peeked, err := peekClientHello(conn, m.peekTimeout)
	var host *ingressHost
	var route *ingressRoute
	var reason string
	switch {
	case err != nil:
		reason = connReasonNoClientHello
	case hello.ServerName == "":
		reason = connReasonNoServerName
	default:
		if table.relayHost != "" && strings.EqualFold(hello.ServerName, table.relayHost) {
			if l.port == acmeChallengePort && slices.Equal(hello.ALPN, []string{acme.ALPNProto}) && m.acme.HasHost(hello.ServerName) {
				m.answerChallenge(ctx, conn, hello, peeked)
				return
			}
			if table.relayAccept != nil {
				tlsConn := m.serveRelay(ctx, l, conn, table.relayHost, hello, peeked)
				// stop fails once the manager's context closes conn.
				if tlsConn == nil || !stop() {
					return
				}
				owned = false
				m.connCount.Add(-1)
				table.relayAccept(tlsConn)
				return
			}
		}
		// A host's rules share their mode, Secret and served state, so its
		// lead route decides the connection.
		if host = table.match(hello.ServerName); host != nil {
			route = host.lead()
		}
		if l.port == acmeChallengePort && slices.Equal(hello.ALPN, []string{acme.ALPNProto}) &&
			(route == nil || route.rule.Mode == api.IngressModeACME) && m.acme.HasHost(hello.ServerName) {
			m.answerChallenge(ctx, conn, hello, peeked)
			return
		}
		switch {
		case route == nil:
			reason = connReasonNoMatch
		case !route.served:
			reason = connReasonNotServed
		}
	}
	if reason != "" {
		m.logClosed(l, conn, hello.ServerName, reason)
		return
	}

	var cfg *tls.Config
	switch route.rule.Mode {
	case api.IngressModePassthrough:
		m.proxy(route, conn, peeked)
		return
	case api.IngressModeTerminate:
		cert := m.certificateFor(route.rule.CertificateSecretName)
		if cert == nil {
			m.logClosed(l, conn, hello.ServerName, connReasonNoCertificate)
			return
		}
		cfg = &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12}
	default: // api.IngressModeACME
		cfg = &tls.Config{GetCertificate: boundedGetCertificate(m.acme.GetCertificate), MinVersion: tls.VersionTLS12}
	}
	presented := new(bool)
	if route.clientAuth != nil {
		// The host's rules share their authorities, so the lead route's
		// decide the handshake.
		presented = requireClientCertificate(cfg, route.clientAuth.pool)
	}
	if host.http {
		cfg.NextProtos = []string{"h2", "http/1.1"}
		hc := m.newIngressHTTPConn(ctx, host.ctx, l, conn, peeked, hello.ServerName, clientAuthKey(route.clientAuth))
		owned = false
		// net/http serves HTTP/2 only on the *tls.Conn itself.
		tlsConn, err := m.handshake(ctx, hc, cfg)
		if err != nil {
			m.handshakeFailed(l, conn, host, hello.ServerName, err, *presented)
			_ = hc.Close()
			return
		}
		l.http.push(tlsConn)
		return
	}
	// No NextProtos: the target gets plaintext, and a negotiated h2 would
	// hand it HTTP/2 frames it did not ask for.
	tlsConn, err := m.handshake(ctx, newPeekConn(conn, peeked), cfg)
	if err != nil {
		m.handshakeFailed(l, conn, host, hello.ServerName, err, *presented)
		return
	}
	m.proxy(route, tlsConn, nil)
}

// handshakeFailed logs the failed TLS handshake of a connection to host,
// presented being whether the client presented a chain that verified. When
// the failure refuses a client of a rule with client_auth (see
// clientRefusalReason), it records the refusal on every route of the host,
// because the bridge refuses before it reads a request and cannot tell the
// host's rules apart, and logs "ingress client refused" at Debug, as every
// closed connection is, since a public port draws scanners. The line names
// the certificate's issuer, expiry and SHA-256 fingerprint when the chain
// failed, never its subject, which can name a person. A refusal does not
// signal ReportChanged: it rides the next report. Any other failure logs the
// connection closed with tls_handshake_failed.
func (m *IngressManager) handshakeFailed(l *ingressListener, conn net.Conn, host *ingressHost, serverName string, err error, presented bool) {
	route := host.lead()
	var reason string
	if route.clientAuth != nil {
		reason = clientRefusalReason(err, presented)
	}
	if reason == "" {
		m.logClosed(l, conn, serverName, connReasonTLSHandshakeFailed)
		return
	}
	at := m.now()
	for _, r := range host.routes {
		if r.refusals != nil {
			r.refusals.record(reason, at)
		}
	}
	attrs := []any{
		"component", "bridge",
		"listen_port", l.port,
		"remote", conn.RemoteAddr().String(),
		"server_name", serverName,
		"rule_id", route.rule.ID,
		"slug", route.rule.Slug,
		"reason", reason,
	}
	var verifyErr *tls.CertificateVerificationError
	if errors.As(err, &verifyErr) && len(verifyErr.UnverifiedCertificates) > 0 {
		leaf := verifyErr.UnverifiedCertificates[0]
		sum := sha256.Sum256(leaf.Raw)
		attrs = append(attrs,
			"issuer", leaf.Issuer.String(),
			"not_after", leaf.NotAfter,
			"fingerprint_sha256", hex.EncodeToString(sum[:]),
		)
	}
	m.logger.Debug("ingress client refused", attrs...)
}

// serveRelay completes the TLS handshake of a client of the desktop relay's
// host, the table's lowercase relayHost, with the certificate the relay's
// Obtain got for it (see ACMEManager.issuedCertificate), within the handshake
// timeout, and returns the connection for serveConn to hand to the relay's
// Accept. A client that arrives before the account holds the certificate is
// closed with no_certificate before a handshake. Neither case asks autocert
// with the client's hello, whose key type would pick another certificate, so
// no client makes the account order: the relay orders on a schedule of its
// own. A client that cannot use the certificate's key, or that fails the
// handshake otherwise, is closed with tls_handshake_failed. Both are logged
// at Debug, as every closed connection is, and return nil; serveConn closes
// the connection.
func (m *IngressManager) serveRelay(ctx context.Context, l *ingressListener, conn net.Conn, relayHost string, hello clientHello, peeked []byte) *tls.Conn {
	if !m.acme.Issued(relayHost) {
		m.logClosed(l, conn, hello.ServerName, connReasonNoCertificate)
		return nil
	}
	// No NextProtos: a TURN client offers stun.turn (RFC 7443) or nothing,
	// and a server without protocols completes the handshake of either.
	tlsConn, err := m.handshake(ctx, newPeekConn(conn, peeked), &tls.Config{
		GetCertificate: boundedGetCertificate(func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return m.acme.issuedCertificate(relayHost)
		}),
		MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		m.logClosed(l, conn, hello.ServerName, connReasonTLSHandshakeFailed)
		return nil
	}
	return tlsConn
}

// answerChallenge completes the TLS-ALPN-01 handshake of a CA with the
// challenge certificate of the ACME account and closes the connection. It has
// its own tls.Config: a server that offers only acme-tls/1 fails the handshake
// of any other client. autocert answers a challenge hello from memory or its
// cache; the certificate wait is bounded like an acme rule's all the same.
func (m *IngressManager) answerChallenge(ctx context.Context, conn net.Conn, hello clientHello, peeked []byte) {
	tlsConn, err := m.handshake(ctx, newPeekConn(conn, peeked), &tls.Config{
		GetCertificate: boundedGetCertificate(m.acme.GetCertificate),
		NextProtos:     []string{acme.ALPNProto},
		MinVersion:     tls.VersionTLS12,
	})
	m.logger.Debug("ingress acme challenge answered",
		"component", "bridge",
		"server_name", hello.ServerName,
		"remote", conn.RemoteAddr().String(),
		"error", err,
	)
	_ = tlsConn.Close()
}

// handshake completes a TLS handshake as the server over conn, the
// connection tls.Server wraps, which replays the peeked ClientHello, within
// the handshake timeout. The connection deadline bounds the handshake's reads
// and writes. The handshake runs under a context that ends at the same
// timeout, or with ctx: crypto/tls then closes conn and hands the context to
// GetCertificate as the hello's context, which boundedGetCertificate stops
// waiting at. A handshake that succeeded clears the deadline.
func (m *IngressManager) handshake(ctx context.Context, conn net.Conn, cfg *tls.Config) (*tls.Conn, error) {
	tlsConn := tls.Server(conn, cfg)
	if err := conn.SetDeadline(time.Now().Add(m.handshakeTimeout)); err != nil {
		return tlsConn, err
	}
	hctx, cancel := context.WithTimeout(ctx, m.handshakeTimeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(hctx); err != nil {
		return tlsConn, err
	}
	return tlsConn, conn.SetDeadline(time.Time{})
}

// boundedGetCertificate wraps get, a tls.Config.GetCertificate that can block
// for a whole issuance, so that it returns when the hello's context ends,
// which is the handshake's context. get runs in a goroutine of its own and
// finishes in the background: autocert completes the issuance, so a later
// handshake gets the certificate.
func boundedGetCertificate(get func(*tls.ClientHelloInfo) (*tls.Certificate, error)) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	type result struct {
		cert *tls.Certificate
		err  error
	}
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		ctx := hello.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		done := make(chan result, 1)
		go func() {
			cert, err := get(hello)
			done <- result{cert: cert, err: err}
		}()
		select {
		case r := <-done:
			return r.cert, r.err
		case <-ctx.Done():
			return nil, fmt.Errorf("bridge: ingress: certificate not ready: %w", ctx.Err())
		}
	}
}

// logClosed logs a connection closed without reaching a target.
func (m *IngressManager) logClosed(l *ingressListener, conn net.Conn, serverName, reason string) {
	m.logger.Debug("ingress connection closed",
		"component", "bridge",
		"listen_port", l.port,
		"remote", conn.RemoteAddr().String(),
		"server_name", serverName,
		"reason", reason,
	)
}

// proxy dials a target of the route for the client (see dialUnit), replays
// the peeked bytes to it, and copies both ways until one side ends or the
// route is cancelled. When no target takes the client, the caller closes it.
func (m *IngressManager) proxy(route *ingressRoute, client net.Conn, peeked []byte) {
	target, err := m.dialUnit(route)
	if err != nil {
		return
	}

	var src io.Reader = client
	if len(peeked) > 0 {
		src = newPeekConn(client, peeked)
	}

	clientToTarget := make(chan struct{})
	go func() {
		defer close(clientToTarget)
		_, _ = io.Copy(target, src)
	}()
	targetToClient := make(chan struct{})
	go func() {
		defer close(targetToClient)
		_, _ = io.Copy(client, target)
	}()

	select {
	case <-route.ctx.Done():
	case <-clientToTarget:
	case <-targetToClient:
	}
	_ = target.Close()
	_ = client.Close()
	<-clientToTarget
	<-targetToClient
}

// logDialFailed logs a failed dial to addr, a target of route, with the
// reason recordDial gave it when it gave one.
func (m *IngressManager) logDialFailed(route *ingressRoute, addr, reason string, err error) {
	attrs := []any{
		"component", "bridge",
		"rule_id", route.rule.ID,
		"slug", route.rule.Slug,
		"protocol", route.rule.Protocol,
		"target", addr,
	}
	if reason != "" {
		attrs = append(attrs, "reason", reason)
	}
	m.logger.Error("bridge: ingress: dial target failed", append(attrs, "error", err)...)
}

// IngressStatus returns ingress status for heartbeat reporting.
// Returns nil when ingress is not active, and while the manager serves no
// rule because the node opts out of public ingress. It counts the rules
// alone: ACMEEnabled is set while the account serves an acme rule, not for
// the desktop relay's host alone, and ConnectionCount leaves out the
// connections handed to the relay.
func (m *IngressManager) IngressStatus() *api.IngressInfo {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.active || m.rulesOff {
		return nil
	}
	served := 0
	acmeRules := false
	for _, st := range m.overlayCertificatesLocked() {
		if st.Served {
			served++
		}
		// Apply configures the account with exactly these hosts.
		if st.held && st.Rule.Mode == api.IngressModeACME && st.Reason == "" {
			acmeRules = true
		}
	}
	return &api.IngressInfo{
		Enabled:         true,
		RuleCount:       served,
		ConnectionCount: int(m.connCount.Load()),
		ACMEEnabled:     acmeRules && m.acme.Active(),
	}
}

// IngressCapabilities returns a map that describes the ingress configuration.
// Registration carries no capabilities, and plexd up does not call it.
// Returns nil when the node opts out of public ingress.
func (m *IngressManager) IngressCapabilities() map[string]string {
	if m.cfg.IngressOptedOut() {
		return nil
	}
	return map[string]string{
		"ingress":           "true",
		"max_ingress_rules": strconv.Itoa(m.cfg.MaxIngressRules),
	}
}
