package tunnel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// ErrTunnelingDisabled is returned by CreateSession when tunneling is switched
// off in the node's configuration. It is a sentinel because that refusal is
// permanent for the life of the process, and a caller matching it with
// errors.Is can settle the session instead of retrying it on every pull.
var ErrTunnelingDisabled = errors.New("tunnel: tunneling is disabled")

// The refusals of ConnectSession that come before it opens anything, beside
// ErrTunnelingDisabled, ErrSSHSessionsUnsupported, ErrSSHSessionsDisabled and
// errDesktopOptOutLimit.
var (
	// ErrSessionNotLive is returned for an id no live session carries: one that
	// was never provisioned here, or one that already closed.
	ErrSessionNotLive = errors.New("tunnel: no live session with this id")
	// ErrSessionTakesNoConnection is returned for a live session that is not
	// served over connections to the control plane: a tcp session, whose
	// clients dial its listener.
	ErrSessionTakesNoConnection = errors.New("tunnel: the session takes no connection from the control plane")
	// ErrSSHConnectionLimit is returned while the session holds as many
	// connections, open or still opening, as it may.
	ErrSSHConnectionLimit = errors.New("tunnel: the ssh session is at its connection limit")
)

// errSessionClosedWhileConnecting is returned by ConnectSession when the
// session closed while its connection was being opened; the connection is
// closed again.
var errSessionClosedWhileConnecting = errors.New("tunnel: the session closed while its connection opened")

// sessionConnector is a session that serves connections the control plane asks
// for. connect opens one with dial, which a SessionConnector backs, and serves
// the session on it.
type sessionConnector interface {
	connect(connectionID string, dial func(context.Context) (net.Conn, error)) error
}

// maxIdleTimeoutSeconds bounds the idle window a session entry may carry. It is
// far above any usable window and only exists to keep the seconds-to-Duration
// multiplication from overflowing into a negative value.
const maxIdleTimeoutSeconds = 24 * 60 * 60

// managedSession is what the SessionManager needs from a session of any kind:
// a start, a close, an idle window, and the facts its expiry timer, the
// dispatcher's teardown pass and the session_ended row are built from.
// Sessions of every kind share one map, so MaxSessions and the DefaultTimeout
// cap count them together.
type managedSession interface {
	// Start starts the session and returns its listener's address: a tcp
	// session binds one, an ssh or desktop session binds none and returns "".
	// Everything the session runs hangs off a context that Close cancels. For a
	// tcp or ssh session it is a child of ctx, too.
	Start(ctx context.Context) (string, error)
	Close() error
	// setIdle arms the idle window before start; zero means none. onIdle is
	// invoked once when the window elapses without activity.
	setIdle(timeout time.Duration, onIdle func())
	// expiry is the session's capped local expiry.
	expiry() time.Time
	// started is when the session was created, the base of its duration.
	started() time.Time
	// closedInfo returns the kind-specific part of the session_ended row. It is
	// read after Close, so counters are final.
	closedInfo() ClosedSessionInfo
}

// SessionManager manages the lifecycle of tunnel sessions.
type SessionManager struct {
	cfg Config
	// meshIface is the operating system's name of the mesh interface, which
	// the manager binds every tcp session listener to. Empty binds the mesh
	// IP alone.
	meshIface string
	logger    *slog.Logger

	mu sync.Mutex
	// meshIP is the address every tcp session listener binds. SetMeshIP
	// replaces it when the node is moved to a new mesh address.
	meshIP   string
	sessions map[string]managedSession
	onClosed func(sessionID, reason string, info *ClosedSessionInfo)
	sshDeps  SSHSessionDeps
	// desktopDeps are the zero value until SetDesktopSessionDeps wires them.
	desktopDeps DesktopSessionDeps
	// activity posts the session_active rows of tcp and desktop sessions
	// created after it was set. Nil means they post none.
	activity ActivityReporter

	// optedOut answers the attaches of desktop sessions this node turned down.
	// It locks for itself.
	optedOut *desktopOptOut

	// shuttingDown is set when Shutdown begins. SweepDesktops does nothing from
	// then on.
	shuttingDown bool
}

// NewSessionManager creates a new SessionManager with default config applied.
func NewSessionManager(cfg Config, meshIP, meshIface string, logger *slog.Logger) *SessionManager {
	cfg.ApplyDefaults()
	logger = logger.With("component", "tunnel")
	return &SessionManager{
		cfg:       cfg,
		meshIP:    meshIP,
		meshIface: meshIface,
		logger:    logger,
		sessions:  make(map[string]managedSession),
		optedOut:  newDesktopOptOut(logger),
	}
}

// SetSSHSessionDeps wires what ssh sessions need. Until it is called, or while
// any member is nil, CreateSession refuses ssh entries.
func (m *SessionManager) SetSSHSessionDeps(deps SSHSessionDeps) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sshDeps = deps
}

// SetDesktopSessionDeps wires what desktop sessions need. Until it is called
// with an Opener, CreateSession refuses desktop entries as unsupported. A node
// that refuses desktop sessions needs the Reporter alone.
func (m *SessionManager) SetDesktopSessionDeps(deps DesktopSessionDeps) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.desktopDeps = deps
}

// desktopReporter returns the reporter of desktop rows, nil while none is wired.
func (m *SessionManager) desktopReporter() DesktopReporter {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.desktopDeps.Reporter
}

// SetActivityReporter wires the reporter tcp and desktop sessions post their
// session_active rows through. Until it is called they post none, and a session
// keeps the reporter it was created with.
func (m *SessionManager) SetActivityReporter(r ActivityReporter) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.activity = r
}

// CreateSession creates and starts a tunnel session for one entry of the pull's
// sessions block and returns the bound listener address. tcp entries become a
// TCP forward to their target, bound on the mesh address. ssh entries become an
// SSH session served over the connections plexd opens to the control plane on
// request (see ConnectSession), so they bind nothing and return an empty
// address, on Linux and macOS and once SetSSHSessionDeps wired it; they are
// refused with ErrSSHSessionsUnsupported elsewhere and with
// ErrSSHSessionsDisabled when the node refuses ssh sessions. desktop entries
// become a session that streams the node's screen to the viewers the control
// plane asks for the same way. They are refused with
// ErrDesktopSessionsUnsupported where plexd can serve no screen or no Opener is
// wired, and with ErrDesktopSessionsDisabled when the node refuses them, with
// tunneling switched off included. Any other kind is not provisionable: the
// session dispatcher filters the block before calling in, and the kind guard
// here keeps the manager safe to call on its own. Sessions of every kind count
// against MaxSessions together.
func (m *SessionManager) CreateSession(ctx context.Context, sess api.NodeStateSession) (string, error) {
	// A node with tunneling switched off reports its desktop sessions as opted
	// out, so a desktop entry is refused as that, below.
	if !m.cfg.Enabled && sess.Kind != api.SessionKindDesktop {
		return "", ErrTunnelingDisabled
	}

	var sshDeps SSHSessionDeps
	var desktopDeps DesktopSessionDeps
	switch sess.Kind {
	case api.SessionKindTCP:
		if sess.Target.TCP == nil {
			return "", fmt.Errorf("tunnel: session kind is not provisionable")
		}
		if sess.SessionID == "" || sess.Target.TCP.Host == "" || sess.Target.TCP.Port <= 0 || sess.Target.TCP.Port > 65535 {
			return "", fmt.Errorf("tunnel: invalid session setup: session_id, target_host, and valid target_port (1-65535) are required")
		}
	case api.SessionKindSSH:
		if sess.Target.SSH == nil {
			return "", fmt.Errorf("tunnel: session kind is not provisionable")
		}
		if !sshSessionsSupported {
			return "", ErrSSHSessionsUnsupported
		}
		if !m.cfg.SSHSessionsAllowed() {
			return "", ErrSSHSessionsDisabled
		}
		if sess.Target.SSH.User == "" {
			return "", fmt.Errorf("tunnel: invalid session setup: ssh target user is required")
		}
		m.mu.Lock()
		sshDeps = m.sshDeps
		m.mu.Unlock()
		if !sshDeps.complete() {
			return "", fmt.Errorf("tunnel: ssh sessions are not wired: host key, signing keys, command reporter and session launcher are required")
		}
		if sess.SessionID == "" {
			return "", fmt.Errorf("tunnel: invalid session setup: session_id is required")
		}
	case api.SessionKindDesktop:
		if sess.Target.Desktop == nil {
			return "", fmt.Errorf("tunnel: session kind is not provisionable")
		}
		if !desktopSessionsSupported {
			return "", ErrDesktopSessionsUnsupported
		}
		// Before the Opener: a node that refuses desktop sessions need not have
		// one, and says why it serves none.
		if !m.cfg.DesktopSessionsAllowed() {
			return "", ErrDesktopSessionsDisabled
		}
		m.mu.Lock()
		desktopDeps = m.desktopDeps
		m.mu.Unlock()
		if desktopDeps.Opener == nil {
			return "", ErrDesktopSessionsUnsupported
		}
		if !desktopDeps.complete() {
			return "", fmt.Errorf("tunnel: desktop sessions are not wired: signing keys, connect, STUN servers and reporter are required")
		}
		if sess.SessionID == "" {
			return "", fmt.Errorf("tunnel: invalid session setup: session_id is required")
		}
	default:
		return "", fmt.Errorf("tunnel: session kind is not provisionable")
	}

	// A negative idle window, or one large enough to overflow the multiplication
	// into a negative Duration, would leave idleTimeout <= 0 — indistinguishable
	// from "no idle window" and silently disabling the enforcement that closes an
	// abandoned forward.
	if sess.IdleTimeoutSeconds < 0 || sess.IdleTimeoutSeconds > maxIdleTimeoutSeconds {
		return "", fmt.Errorf("tunnel: invalid idle_timeout_seconds: %d", sess.IdleTimeoutSeconds)
	}

	now := time.Now()
	if sess.ExpiresAt.Before(now) {
		return "", fmt.Errorf("tunnel: session already expired")
	}

	// Cap ExpiresAt at DefaultTimeout from now. The cap is local policy and the
	// control plane does not learn it from the pull, so a truncation is logged:
	// the session then ends — with a ttl_expired session_ended row — while its
	// entry still stands in the block, and it is not provisioned a second time.
	maxExpiry := now.Add(m.cfg.DefaultTimeout)
	expiresAt := sess.ExpiresAt
	if expiresAt.After(maxExpiry) {
		m.logger.Warn("session expiry capped below the granted expires_at; the session will end early",
			"session_id", sess.SessionID,
			"granted_expires_at", sess.ExpiresAt,
			"capped_expires_at", maxExpiry,
			"default_timeout", m.cfg.DefaultTimeout.String(),
		)
		expiresAt = maxExpiry
	}

	// The lock is held from here until the session is in the map, so the mesh
	// address is read once: SetMeshIP either runs before, and the listener binds
	// the new address, or after, and closes the session with the others.
	m.mu.Lock()
	meshIP := m.meshIP

	// A tcp session listener carries no authentication of its own, so the mesh
	// address it binds and the mesh interface it is bound to (see
	// Session.Start) are the whole of its reachability boundary. The address is
	// copied verbatim from the control plane's registration response into
	// identity.json, so it is parsed here rather than trusted: an empty value,
	// something that is not an address at all, or an unspecified one (0.0.0.0,
	// ::) would each have net.Listen bind every unicast address on the host and
	// publish an unauthenticated forward to an internal service on the node's
	// public and LAN interfaces. A multicast one binds a group address instead
	// of the node's own, which is not a reachability boundary either. An ssh or
	// desktop session binds nothing, so it never reads the mesh address, and a
	// node without a usable one still serves it.
	//
	// The guard runs on the address net.Listen would actually bind, not on the
	// parsed one: netip.Addr.IsUnspecified matches exactly 0.0.0.0 and ::, while
	// the net package normalises 4-byte and 16-byte forms and splits the zone
	// off, so it binds the same dual-stack wildcard for "::ffff:0.0.0.0" and
	// "::%eth0". Validating the parsed form would classify those two differently
	// from the bind they produce. WithZone must precede Unmap — a zoned address
	// is never Is4In6, so Unmap alone is a no-op on "::ffff:0.0.0.0%eth0".
	if sess.Kind == api.SessionKindTCP {
		meshAddr, err := netip.ParseAddr(meshIP)
		bindAddr := meshAddr.WithZone("").Unmap()
		if err != nil || bindAddr.IsUnspecified() || bindAddr.IsMulticast() {
			m.mu.Unlock()
			return "", fmt.Errorf("tunnel: mesh IP %q is not a bindable unicast address; refusing to bind a session listener", meshIP)
		}
	}

	if _, exists := m.sessions[sess.SessionID]; exists {
		m.mu.Unlock()
		return "", fmt.Errorf("tunnel: duplicate session ID: %s", sess.SessionID)
	}
	if len(m.sessions) >= m.cfg.MaxSessions {
		m.mu.Unlock()
		return "", fmt.Errorf("tunnel: max sessions reached (%d)", m.cfg.MaxSessions)
	}

	var session managedSession
	switch sess.Kind {
	case api.SessionKindSSH:
		var err error
		session, err = newSSHSession(sshSessionParams{
			entry:     sess,
			expiresAt: expiresAt,
			deps:      sshDeps,
			logger:    m.logger,
		})
		if err != nil {
			m.mu.Unlock()
			return "", err
		}
	case api.SessionKindTCP:
		tcp := NewSession(sess.SessionID, sess.Target.TCP.Host, sess.Target.TCP.Port, meshIP, expiresAt, m.logger)
		tcp.MeshInterface = m.meshIface
		// A tcp tunnel reports its traffic, and a desktop session its viewer's
		// input: the control plane sees neither. It counts an ssh session's
		// traffic at its attach gateway. Like the idle window, the report is
		// armed before start, which launches it.
		if m.activity != nil {
			tcp.setActivityReporter(m.activity, activityReportInterval(sess.IdleTimeoutSeconds))
		}
		session = tcp
	case api.SessionKindDesktop:
		// Refused at the top already. Tested again here, where the constant lets
		// the compiler drop the only reference to the session.
		if !desktopSessionsSupported {
			m.mu.Unlock()
			return "", ErrDesktopSessionsUnsupported
		}
		desktop := newDesktopSession(sess.SessionID, expiresAt, desktopDeps, m.meshIface, m.logger)
		if m.activity != nil {
			desktop.setActivityReporter(m.activity, activityReportInterval(sess.IdleTimeoutSeconds))
		}
		session = desktop
	default:
		// The kind guard at the top let only the kinds above through.
		m.mu.Unlock()
		return "", fmt.Errorf("tunnel: session kind is not provisionable")
	}

	// The idle window is set before start because start arms the idle monitor,
	// and because a session decides per connection whether to stamp activity —
	// the first connection can arrive as soon as the listener is up. The closer
	// is bound to this session, not just to its id, for the same reason as the
	// expiry timer below: the monitor commits to the close once its window has
	// fired, so a cancellation racing that decision must not let it take down
	// the successor of the session it was watching.
	session.setIdle(time.Duration(sess.IdleTimeoutSeconds)*time.Second, func() {
		m.closeSession(sess.SessionID, reasonIdle, session)
	})

	addr, err := session.Start(ctx)
	if err != nil {
		m.mu.Unlock()
		return "", err
	}

	m.sessions[sess.SessionID] = session
	m.mu.Unlock()

	// Start expiry timer. It is armed for this session, not just for its id: the
	// dispatcher re-provisions a re-issued id by design, so a timer left over
	// from an earlier session must not close the one that took its place — that
	// close would strand a session the control plane still believes is live,
	// with no pull able to rebuild it while its entry stands.
	ttl := time.Until(expiresAt)
	if ttl > 0 {
		time.AfterFunc(ttl, func() {
			m.closeSession(sess.SessionID, reasonExpired, session)
		})
	}

	attrs := []any{"session_id", sess.SessionID, "kind", sess.Kind}
	if sess.Kind == api.SessionKindTCP {
		attrs = append(attrs, "listen_addr", addr)
	}
	m.logger.Info("session created", append(attrs, "expires_at", expiresAt.String())...)

	return addr, nil
}

// ConnectSession serves one connection of the live session sessionID, the one
// a session_connect event named connectionID: dial opens it to the control
// plane, and the session is served on it under its own limits and lifetime. An
// ssh session runs its SSH login on it, a desktop session the negotiation of one
// attach, which replaces an attach still in progress. Every refusal comes before
// dial runs: tunneling switched off (ErrTunnelingDisabled), an id no live
// session carries (ErrSessionNotLive, or ErrSSHSessionsUnsupported or
// ErrSSHSessionsDisabled on a node that serves no ssh sessions), a session of a
// kind that takes no connection (ErrSessionTakesNoConnection), or one already
// holding its connection limit (ErrSSHConnectionLimit). A failed dial is
// returned wrapped. Closing the session cancels a dial in flight.
//
// A desktop session this node turned down because its operator switched them off
// is no live session, but its attach is answered all the same: the connection is
// opened, and the viewer reads turned_off on it.
func (m *SessionManager) ConnectSession(sessionID, connectionID string, dial func(context.Context) (net.Conn, error)) error {
	// Before the check of Enabled, which is one of the two switches that turn
	// desktop sessions off.
	if m.optedOut.holds(sessionID) {
		return m.optedOut.connect(sessionID, connectionID, dial, m.desktopReporter())
	}
	if !m.cfg.Enabled {
		return ErrTunnelingDisabled
	}

	// The lookup comes before the two ssh gates, which speak for ssh sessions
	// only and must not refuse a live session of another kind. It opens nothing
	// they would have refused: CreateSession applies the same gates, so a node
	// that refuses ssh sessions never has a live one. For an id that is not live
	// they still answer first, because on such a node they are the reason.
	m.mu.Lock()
	session, ok := m.sessions[sessionID]
	m.mu.Unlock()
	if !ok {
		if !sshSessionsSupported {
			return ErrSSHSessionsUnsupported
		}
		if !m.cfg.SSHSessionsAllowed() {
			return ErrSSHSessionsDisabled
		}
		return ErrSessionNotLive
	}
	connector, ok := session.(sessionConnector)
	if !ok {
		return ErrSessionTakesNoConnection
	}
	// The dial blocks on the control plane, so it runs outside the manager's
	// lock; a session closing meanwhile refuses it through connect.
	return connector.connect(connectionID, dial)
}

// ClosedSessionInfo contains metadata about a session that was closed. Kind is
// the session's api.SessionKind* value; the target and the byte counters are
// set for tcp sessions only.
type ClosedSessionInfo struct {
	Kind       string
	Duration   time.Duration
	TargetHost string
	TargetPort int
	BytesIn    int64
	BytesOut   int64
}

// SetOnClosed registers a callback invoked after a session is successfully
// closed and removed, for every close reason including "shutdown". The callback
// carries the close reason and the session's final metadata, and is the single
// path by which a session_ended activity row — TTL expiry, operator revoke, and
// node shutdown alike — reaches the control plane. Because it is the only
// carrier of the session's byte counters, skipping it on shutdown would leave
// the control plane's audit record for every live session without bytes_in,
// bytes_out, or terminated_by.
func (m *SessionManager) SetOnClosed(fn func(sessionID, reason string, info *ClosedSessionInfo)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onClosed = fn
}

// CloseSession closes and removes a session by ID.
// Returns session metadata if the session existed, or nil if not found.
func (m *SessionManager) CloseSession(sessionID, reason string) *ClosedSessionInfo {
	return m.closeSession(sessionID, reason, nil)
}

// closeSession closes and removes a session by ID. A non-nil want closes the id
// only while it still holds exactly that session, so a caller holding a stale
// reference cannot close the successor of the session it meant to close.
func (m *SessionManager) closeSession(sessionID, reason string, want managedSession) *ClosedSessionInfo {
	session := m.removeSession(sessionID, want)
	if session == nil {
		m.logger.Debug("session not found for close", "session_id", sessionID)
		return nil
	}

	// A desktop session tells its viewer why it ends, with the reason its
	// session_ended row is made from.
	if desktop, ok := session.(*desktopSession); ok {
		desktop.closeFor(reason)
	} else {
		session.Close()
	}
	info := session.closedInfo()
	info.Duration = time.Since(session.started())
	m.logger.Info("session closed",
		"session_id", sessionID,
		"kind", info.Kind,
		"reason", reason,
		"duration", info.Duration.String(),
	)

	// Report every successful close. Read the callback under the lock but invoke
	// it outside so we never hold the lock across the callback. Double-close
	// fires nothing here because removeSession returns nil on the second call.
	m.mu.Lock()
	onClosed := m.onClosed
	m.mu.Unlock()
	if onClosed != nil {
		onClosed(sessionID, reason, &info)
	}

	return &info
}

// Shutdown closes all active sessions, reporting each one through the on-closed
// callback with reason "shutdown" so its byte counters and a plexd_close
// terminated_by reach the control plane before the node goes offline.
//
// The on-closed callback performs a blocking, bounded report, so the sessions
// are closed concurrently: total shutdown latency is then the single slowest
// report rather than their sum. Closing serially instead would let a slow or
// unreachable control plane stretch teardown to MaxSessions times the per-report
// bound, overrunning a typical orchestrator termination grace period. The
// attaches to turned-off desktop sessions end beside them. Kept new desktops
// stay with their keepers: no close for a shutdown ends one, and SweepDesktops
// does nothing from here on.
func (m *SessionManager) Shutdown() {
	m.mu.Lock()
	m.shuttingDown = true
	ids := make([]string, 0, len(m.sessions))
	for id := range m.sessions {
		ids = append(ids, id)
	}
	m.mu.Unlock()

	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			m.CloseSession(id, reasonShutdown)
		}(id)
	}
	wg.Go(m.optedOut.close)
	wg.Wait()

	m.logger.Info("all tunnel sessions closed")
}

// SweepDesktops ends the new desktops kept for sessions that are neither live
// here nor named in keep: the session ended while plexd was down, or plexd
// started without the state that named it. keep holds the ids of sessions that
// are still wanted but not live yet, such as an entry the dispatcher could not
// provision at the cap and retries on the next pull; their desktops wait for
// them. It hands the Keeper the ids of every live session, of any kind, and
// those of keep, each once, and returns the Keeper's error.
//
// It does nothing where nothing is kept, when ctx is done, and once Shutdown
// began. A shutdown leaves kept desktops to their keepers, and the reconciler
// may run one more pass after it, which finds no session live.
func (m *SessionManager) SweepDesktops(ctx context.Context, keep []string) error {
	m.mu.Lock()
	keeper, stopping := m.desktopDeps.Keeper, m.shuttingDown
	ids := slices.AppendSeq(make([]string, 0, len(m.sessions)+len(keep)), maps.Keys(m.sessions))
	m.mu.Unlock()
	if keeper == nil || stopping || ctx.Err() != nil {
		return nil
	}
	ids = append(ids, keep...)
	slices.Sort(ids)
	return keeper.Sweep(ctx, slices.Compact(ids))
}

// SetMeshIP makes meshIP the address tcp session listeners bind and closes
// every live tcp session with the reason "readdressed". The same address does
// nothing. The closes run concurrently, as in the dispatcher's teardown pass,
// because each one blocks on a bounded session_ended report.
//
// DECISION: a tcp session bound to the old address ends with terminated_by
// plexd_close and is not bound again (#248). The contract validates a
// reported listener against the node's address, and the dispatcher never
// provisions a settled session twice. A session whose started row is still
// outstanding is not settled, so the next pull binds it on the new address.
// An ssh or desktop session binds nothing and stays.
func (m *SessionManager) SetMeshIP(meshIP string) {
	m.mu.Lock()
	if meshIP == m.meshIP {
		m.mu.Unlock()
		return
	}
	m.meshIP = meshIP
	bound := make(map[string]managedSession)
	for id, session := range m.sessions {
		if _, ok := session.(*Session); ok {
			bound[id] = session
		}
	}
	m.mu.Unlock()

	// Each close names the session it read here, so a session that took over
	// the id on the new address in the meantime stays.
	var wg sync.WaitGroup
	for id, session := range bound {
		wg.Add(1)
		go func(id string, session managedSession) {
			defer wg.Done()
			m.closeSession(id, reasonReaddressed, session)
		}(id, session)
	}
	wg.Wait()
}

// removeSession removes and returns the session for the given ID, or nil if not
// found. A non-nil want also requires the live session to be exactly that one.
func (m *SessionManager) removeSession(sessionID string, want managedSession) managedSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	session, ok := m.sessions[sessionID]
	if !ok || (want != nil && session != want) {
		return nil
	}
	delete(m.sessions, sessionID)
	return session
}

// ActiveSessions returns the live sessions as session id to capped local
// expiry, in a fresh map taken under the lock. The session dispatcher's teardown
// pass consumes it: an id the pull's sessions block no longer carries is closed,
// and the expiry is what tells a revocation apart from a hard expiry — both
// reach the node as the same absence.
func (m *SessionManager) ActiveSessions() map[string]time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	active := make(map[string]time.Time, len(m.sessions))
	for id, session := range m.sessions {
		active[id] = session.expiry()
	}
	return active
}

// ActiveCount returns the number of active sessions.
func (m *SessionManager) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}
