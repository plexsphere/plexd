package tunnel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
)

// ErrDesktopSessionsUnsupported is returned by CreateSession for a desktop entry
// on a platform without a screen plexd can serve, and while no Opener is wired.
var ErrDesktopSessionsUnsupported = errors.New("tunnel: desktop sessions are not supported on this platform")

// ErrDesktopSessionsDisabled is returned by CreateSession for a desktop entry
// when the node serves none (tunnel.desktop_sessions_enabled or tunnel.enabled
// is false). It holds for the life of the process, as ErrTunnelingDisabled does,
// so the dispatcher settles the entry and tells the control plane.
var ErrDesktopSessionsDisabled = errors.New("tunnel: desktop sessions are disabled on this node")

// DesktopSessionDeps is what the SessionManager needs to serve desktop
// sessions. Reporter is needed on a node that refuses them, too: the refusal is
// a row. Without an Opener the node has no screen to serve, and a desktop entry
// is unsupported.
type DesktopSessionDeps struct {
	// Keys are the keys a viewer's session token verifies against.
	Keys SigningKeySource
	// Opener opens the screen of a current_screen attach, and starts or finds
	// the kept desktop of a new_desktop one.
	Opener desktop.Opener
	// Connect sets up the stream to a viewer; desktop.Connect is the production
	// implementation. Its context bounds the call and not the stream.
	Connect func(context.Context, *desktop.Negotiation, desktop.Source, desktop.StreamConfig) (desktop.Stream, error)
	// STUNServers returns the STUN servers in force as host:port. It is read at
	// every attach, because an agent setting can change them.
	STUNServers func() []string
	// Reporter posts the stream and decline rows.
	Reporter DesktopReporter
	// Keeper ends the new desktop kept for a session that closed, and the ones
	// kept for sessions that are neither live nor still wanted
	// (SessionManager.SweepDesktops). It is nil where nothing is kept, and a
	// node that refuses desktop sessions may have one, to end what an earlier
	// start left. It is not part of complete.
	Keeper desktop.Keeper
	// Relays fetches the relay offer of each attach: the bridges whose relay
	// may carry its stream. Nil fetches none, and the node offers no relayed
	// path. This and the three members after it are not part of complete.
	Relays DesktopRelayFetcher
	// PeerMeshAddr returns the mesh address of a peer of the last pull, which
	// is invalid for a node it does not know. Nil knows no peer.
	PeerMeshAddr func(nodeID string) netip.Addr
	// MeshAddr returns the node's own mesh address, which is invalid while it
	// has none. Nil reads as none.
	MeshAddr func() netip.Addr
	// OpenPinhole opens the mesh firewall between the relayed path's socket
	// and a bridge, as desktop.StreamConfig.OpenPinhole does. Nil opens none.
	OpenPinhole func(local netip.AddrPort, remote netip.Addr) (close func(), err error)
}

// DesktopRelayFetcher fetches the relay offer of a desktop session, the
// control plane's answer to
// GET /v1/nodes/{node_id}/sessions/{session_id}/desktop-relays. The node id is
// the caller's own, which the implementation binds, as a DesktopReporter does.
// A refusal is an *api.APIError. The offer holds credentials: neither the
// implementation nor the session logs its entries.
type DesktopRelayFetcher interface {
	FetchDesktopRelays(ctx context.Context, sessionID string) (*api.DesktopRelayOfferResponse, error)
}

// complete reports whether every member an attach needs is set.
func (d DesktopSessionDeps) complete() bool {
	return d.Keys != nil && d.Opener != nil && d.Connect != nil && d.STUNServers != nil && d.Reporter != nil
}

const (
	// desktopOpenTimeout bounds opening the screen as a whole: the 60 s the
	// question stands on the screen, and what finding the screen and starting its
	// agent takes around it. A new desktop asks nobody, and its start fits as
	// well: at most 20 s for systemd to start its unit and 30 s for GNOME Shell
	// to offer its screen, or 10 s for Xvfb and 1 s for an X session.
	desktopOpenTimeout = 75 * time.Second
	// keptDesktopEndTimeout bounds ending the new desktop kept for a session
	// that closed. Its keeper gives the desktop's agent agentStopGrace (1.5 s)
	// to stop and then kills what is left, so a keeper that takes longer is
	// stuck, and the close goes on without it.
	keptDesktopEndTimeout = 5 * time.Second
	// maxWaitingDesktopRows is how many rows of a session may wait for the one
	// being posted. An attach makes two at most, so only a control plane that
	// keeps asking for attaches and answers no row gets here.
	maxWaitingDesktopRows = 64
	// desktopRelayFetchTimeout bounds one request of the relay offer. Two
	// requests at most hold the attach up before ready, which the viewer waits
	// for.
	desktopRelayFetchTimeout = 5 * time.Second
	// desktopRelayFetchRequests is how many requests a fetch of the relay offer
	// makes at most: one, and one more after a transport error or a 5xx.
	desktopRelayFetchRequests = 2
)

// desktopOpenFailedDetail is the decline detail of a failure to open the screen
// that the contract has no reason for. The error itself is logged only.
const desktopOpenFailedDetail = "the session helper could not open the screen"

// The reasons an attach ends early, as the causes of its context.
var (
	errDesktopSessionClosed  = errors.New("tunnel: the desktop session closed")
	errDesktopAttachReplaced = errors.New("tunnel: a newer attach took the place of this one")
	errDesktopViewerLeft     = errors.New("tunnel: the viewer closed the connection")
	errDesktopOpenTimeout    = fmt.Errorf("tunnel: the screen did not open within %v", desktopOpenTimeout)
)

// errDesktopReporterUnwired stands in for the post's error while no
// DesktopReporter is wired.
var errDesktopReporterUnwired = errors.New("tunnel: no desktop reporter is wired")

// errDesktopRelaysUnwired is why an attach has no relay offer while no
// DesktopRelayFetcher is wired.
var errDesktopRelaysUnwired = errors.New("tunnel: no desktop relay fetcher is wired")

// desktopDecline is the error of an attach the node answers with declined and
// a session_declined row.
type desktopDecline struct {
	// reason is one of the api.DesktopDecline* values.
	reason string
	// detail is the free text for the operator. It never holds token content.
	detail string
	// cause is what the log says beside it. Nil for a refusal that is no fault.
	cause error
}

func (d *desktopDecline) Error() string { return "tunnel: desktop attach declined: " + d.reason }

// desktopSession serves one desktop session. It binds no listener: it waits for
// the attaches the control plane asks for, negotiates each one with its viewer,
// and runs the stream of the last one that connected.
//
// DECISION: the session does not end with the reconciler's context, as a tcp or
// ssh session does. A shutdown cancels that context before it closes the
// sessions, and the viewer would never read why its stream ended. Close is the
// only end, and every path to it passes the reason.
type desktopSession struct {
	sessionID string
	expiresAt time.Time
	startTime time.Time
	deps      DesktopSessionDeps
	// meshIface is the name of the mesh interface, whose addresses the stream
	// does not offer.
	meshIface string
	logger    *slog.Logger

	// idleTimeout and onIdle are set by the manager before start.
	idleTimeout time.Duration
	onIdle      func()
	// report posts the session_active rows, set by the manager before Start. Nil
	// unless a reporter is wired.
	report *activityReport
	// activityClock holds the start, then the last message of a viewer on the
	// input and clipboard channels. The picture and the negotiation never stamp
	// it.
	activityClock

	// ctx is the session's own context, set by Start and canceled by Close.
	ctx    context.Context
	cancel context.CancelCauseFunc

	// screen holds one token while an attach opens the screen and connects. It
	// keeps a newer attach from opening it before the one it replaced has let
	// go, so there are never two questions on the screen.
	screen chan struct{}
	// rows are the stream and decline rows to post, in order.
	rows chan api.DesktopActivity

	mu     sync.Mutex
	closed bool
	// endReason is the terminated_by value of the close, set with closed.
	endReason string
	// negotiating is the attach in progress, nil while there is none.
	negotiating *desktopAttach
	// stream is the stream the session runs, nil while there is none.
	stream desktop.Stream
	// wg tracks every goroutine of the session but the idle monitor, which
	// closes the session itself. An Add happens under mu while the session is
	// open, or on a goroutine that holds a count, so it never races Close's
	// Wait.
	wg sync.WaitGroup
}

// desktopAttach is an attach from its session_connect event to its stream.
type desktopAttach struct {
	connectionID string
	ctx          context.Context
	cancel       context.CancelCauseFunc
}

var (
	_ managedSession   = (*desktopSession)(nil)
	_ sessionConnector = (*desktopSession)(nil)
)

func newDesktopSession(sessionID string, expiresAt time.Time, deps DesktopSessionDeps, meshIface string, logger *slog.Logger) *desktopSession {
	return &desktopSession{
		sessionID: sessionID,
		expiresAt: expiresAt,
		startTime: time.Now(),
		deps:      deps,
		meshIface: meshIface,
		logger:    logger.With("session_id", sessionID),
		screen:    make(chan struct{}, 1),
		rows:      make(chan api.DesktopActivity, maxWaitingDesktopRows),
	}
}

func (s *desktopSession) setIdle(timeout time.Duration, onIdle func()) {
	s.idleTimeout = timeout
	s.onIdle = onIdle
}

// setActivityReporter arms the session's activity report before Start: viewer
// input then posts session_active rows through reporter, at most one per
// interval.
func (s *desktopSession) setActivityReporter(reporter ActivityReporter, interval time.Duration) {
	s.report = newActivityReport(reporter, s.sessionID, api.SessionKindDesktop, interval)
}

func (s *desktopSession) expiry() time.Time { return s.expiresAt }

func (s *desktopSession) started() time.Time { return s.startTime }

func (s *desktopSession) closedInfo() ClosedSessionInfo {
	return ClosedSessionInfo{Kind: api.SessionKindDesktop}
}

// Start makes the session ready to serve attaches. It binds nothing and returns
// an empty address. A ctx that is done already refuses the start: the reconciler
// can run one more cycle after the shutdown closed every session, and nothing
// would close the one it creates then.
func (s *desktopSession) Start(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.ctx, s.cancel = context.WithCancelCause(context.WithoutCancel(ctx))
	// Readiness is the first activity, as a tcp session's bind is.
	s.stamp()

	s.logger.Info("desktop session ready")

	s.wg.Go(s.postRows)
	if s.report != nil {
		s.wg.Go(func() { s.report.run(s.ctx, s.logger) })
	}
	// The monitor is not tracked in wg: it calls onIdle, which closes the
	// session and waits for wg.
	if s.idleTimeout > 0 {
		go runIdleMonitor(s.ctx, s.idleTimeout, s.idleFor, s.onIdle)
	}
	return "", nil
}

// connect opens the connection of one attach with dial and serves the attach on
// it. It takes the place of an attach still in progress at once, so a viewer
// that reloads its page does not leave a question behind. A running stream is
// not touched before the new attach connected.
func (s *desktopSession) connect(connectionID string, dial func(context.Context) (net.Conn, error)) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrSessionNotLive
	}
	if s.negotiating != nil {
		s.negotiating.cancel(errDesktopAttachReplaced)
	}
	a := &desktopAttach{connectionID: connectionID}
	a.ctx, a.cancel = context.WithCancelCause(s.ctx)
	s.negotiating = a
	s.wg.Add(1)
	s.mu.Unlock()

	raw, err := openSessionConnection(a.ctx, dial)
	if cause := context.Cause(a.ctx); cause != nil {
		// The cancel aborted the dial, or came right after it.
		if raw != nil {
			raw.Close()
		}
		if err = cause; errors.Is(cause, errDesktopSessionClosed) {
			err = errSessionClosedWhileConnecting
		}
	}
	if err != nil {
		s.finish(a)
		s.wg.Done()
		return err
	}
	go s.serve(a, raw)
	return nil
}

// openSessionConnection runs dial within sessionConnectTimeout.
func openSessionConnection(ctx context.Context, dial func(context.Context) (net.Conn, error)) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, sessionConnectTimeout)
	defer cancel()
	raw, err := dial(ctx)
	if err != nil {
		return nil, fmt.Errorf("tunnel: open session connection: %w", err)
	}
	return raw, nil
}

// finish forgets an attach that is no longer in progress.
func (s *desktopSession) finish(a *desktopAttach) {
	a.cancel(nil)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.negotiating == a {
		s.negotiating = nil
	}
}

// serve runs one attach to its end: a stream, a decline, or neither, when the
// viewer left, when a newer attach took its place or when the session closed.
// The contract has no reason for the last three, so they post no row.
func (s *desktopSession) serve(a *desktopAttach, raw net.Conn) {
	defer s.wg.Done()
	defer s.finish(a)

	n := desktop.NewNegotiation(raw)
	// Whatever the attach waits for or writes to, the cancel ends it.
	stop := context.AfterFunc(a.ctx, n.Close)
	defer stop()

	stream, step, err := s.negotiate(a, n)
	if err == nil {
		// The negotiation belongs to the stream from here on.
		stop()
		s.take(a, stream)
		<-s.screen
		return
	}

	var decline *desktopDecline
	if errors.As(err, &decline) {
		s.decline(a, n, decline)
		return
	}
	n.Close()
	if cause := context.Cause(a.ctx); cause != nil {
		err = cause
	}
	s.logger.Info("desktop attach ended without a stream",
		"connection_id", a.connectionID,
		"step", step,
		"error", err,
	)
}

// negotiate takes an attach from the viewer's hello to its connected stream. On
// success the attach still holds the screen's token, which serve gives back once
// the stream runs. On an error step names where it ended.
//
// The relay offer is fetched once the screen is open, because the person at the
// node approves the attach inside the opener and the contract places the fetch
// after the approval. It comes before Connect, which sends ready, the message
// that hands the offer on to the viewer.
func (s *desktopSession) negotiate(a *desktopAttach, n *desktop.Negotiation) (stream desktop.Stream, step string, err error) {
	hello, err := n.Hello(a.ctx)
	if err != nil {
		return nil, "hello", err
	}
	claims, err := s.admit(hello)
	if err != nil {
		return nil, "hello", err
	}

	select {
	case s.screen <- struct{}{}:
	case <-a.ctx.Done():
		return nil, "screen", context.Cause(a.ctx)
	case <-n.Gone():
		return nil, "screen", errDesktopViewerLeft
	}
	defer func() {
		if err != nil {
			<-s.screen
		}
	}()
	// The token may have come free in the same moment as the cancel.
	if cause := context.Cause(a.ctx); cause != nil {
		return nil, "screen", cause
	}

	src, err := s.openScreen(a.ctx, n, desktop.OpenRequest{
		SessionID:  s.sessionID,
		Token:      hello.Token,
		NewDesktop: claims.Mode == api.DesktopModeNewDesktop,
	})
	if err != nil {
		return nil, "screen", err
	}
	offer, err := s.fetchRelays(a, n)
	if err != nil {
		src.Close()
		return nil, "relays", err
	}
	// Without the direct path an attach needs a relay, and the viewer reads
	// declined in place of ready.
	if claims.DirectPathDisabled && len(offer.relays) == 0 {
		src.Close()
		return nil, "relays", offer.noPath()
	}
	stream, err = s.deps.Connect(a.ctx, n, src, desktop.StreamConfig{
		STUNServers:        s.deps.STUNServers(),
		MeshInterface:      s.meshIface,
		Relays:             offer.relays,
		DirectPathDisabled: claims.DirectPathDisabled,
		MeshAddr:           s.meshAddr(),
		OpenPinhole:        s.deps.OpenPinhole,
		OnInput:            s.viewerInput,
		Logger:             s.logger.With("connection_id", a.connectionID),
	})
	if err != nil {
		src.Close()
		// No candidate pair connected, though the viewer answered, or the relayed
		// path the stream depends on could not be offered. Connect left n open
		// to say so. An attach that a newer one replaced, or whose session
		// closed, has nobody left to tell.
		if errors.Is(err, desktop.ErrNoPath) && a.ctx.Err() == nil {
			return nil, "stream", &desktopDecline{
				reason: api.DesktopDeclineNoPath,
				detail: api.DesktopNoPathNoCandidatePair,
				cause:  err,
			}
		}
		return nil, "stream", err
	}
	return stream, "", nil
}

// relayOffer is what the fetch of an attach's relay offer left it with.
type relayOffer struct {
	// relays are the entries the stream offers the viewer, in the order of the
	// offer.
	relays []desktop.Relay
	// err is why the control plane did not answer with an offer, nil when it
	// did. Without an offer, relays is empty.
	err error
}

// noPath is the decline of an attach whose target turned the direct path off
// and that has no relay to offer either. Its detail tells an offer without an
// entry from none at all, as the contract has it.
func (o relayOffer) noPath() *desktopDecline {
	if o.err == nil {
		return &desktopDecline{reason: api.DesktopDeclineNoPath, detail: api.DesktopNoPathNoBridgeRelays}
	}
	return &desktopDecline{reason: api.DesktopDeclineNoPath, detail: api.DesktopNoPathOfferUnavailable, cause: o.err}
}

// fetchRelays fetches the relay offer of attach a, once, and keeps the entries
// a viewer can use. It watches the viewer, as openScreen does: one that leaves
// withdraws the fetch. The error is the cause of a withdrawal alone. A fetch
// that failed leaves the attach without an offer, and the attach goes on
// without one, as the contract says.
//
// Each request ends after desktopRelayFetchTimeout. A transport error, the
// timeout included, and a 5xx get one more request; every other answer stands
// (retryRelayFetch). No entry is logged: each holds a credential.
func (s *desktopSession) fetchRelays(a *desktopAttach, n *desktop.Negotiation) (relayOffer, error) {
	if s.deps.Relays == nil {
		return relayOffer{err: errDesktopRelaysUnwired}, nil
	}
	ctx, withdraw := context.WithCancelCause(a.ctx)
	defer withdraw(nil)
	s.wg.Go(func() {
		select {
		case <-n.Gone():
			withdraw(errDesktopViewerLeft)
		case <-ctx.Done():
		}
	})

	var (
		resp     *api.DesktopRelayOfferResponse
		err      error
		requests int
	)
	for requests < desktopRelayFetchRequests {
		requests++
		resp, err = s.fetchRelaysOnce(ctx)
		if cause := context.Cause(ctx); cause != nil {
			return relayOffer{}, cause
		}
		if err == nil || !retryRelayFetch(err) {
			break
		}
	}
	logger := s.logger.With("connection_id", a.connectionID)
	if err != nil {
		logger.Debug("desktop relay offer unavailable", "requests", requests, "error", err)
		return relayOffer{err: err}, nil
	}
	var entries []api.DesktopRelayOffer
	if resp != nil {
		entries = resp.Relays
	}
	relays := s.usableRelays(entries, logger)
	logger.Debug("desktop relay offer fetched", "requests", requests, "entries", len(entries), "kept", len(relays))
	return relayOffer{relays: relays}, nil
}

// fetchRelaysOnce makes one request of the relay offer, within
// desktopRelayFetchTimeout.
func (s *desktopSession) fetchRelaysOnce(ctx context.Context) (*api.DesktopRelayOfferResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, desktopRelayFetchTimeout)
	defer cancel()
	return s.deps.Relays.FetchDesktopRelays(ctx, s.sessionID)
}

// retryRelayFetch reports whether a failed request of the relay offer is worth
// one more: after a transport error, and after a 5xx answer but 501, which says
// that the control plane does not serve the offer, though
// errors.Is(err, api.ErrServer) holds for it.
//
// DECISION: the contract names 500 and a transport error. A 502, 503 or 504
// comes from a gateway in front of the control plane, a transport fault of its
// own, so it is tried again like a 500. api.ErrCredentialRefused is no
// transport error: the client held the request back, and holds a second one
// back as well.
func retryRelayFetch(err error) bool {
	var apiErr *api.APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode >= 500 && apiErr.StatusCode <= 599 && apiErr.StatusCode != http.StatusNotImplemented
	}
	return !errors.Is(err, api.ErrCredentialRefused)
}

// usableRelays turns the entries of an offer into the relays the stream offers,
// in their order, each with its bridge's mesh address as the last pull names
// it. An entry without urls, a username or a credential admits no viewer, and
// one without a node id names no bridge for the row, so each is dropped with a
// Warn that names the member it lacks, never its credential.
func (s *desktopSession) usableRelays(entries []api.DesktopRelayOffer, logger *slog.Logger) []desktop.Relay {
	var relays []desktop.Relay
	for _, entry := range entries {
		if missing := missingRelayMember(entry); missing != "" {
			logger.Warn("desktop relay offer entry dropped", "relay_node_id", entry.NodeID, "missing", missing)
			continue
		}
		relay := desktop.Relay{
			NodeID:     entry.NodeID,
			URLs:       entry.URLs,
			Username:   entry.Username,
			Credential: entry.Credential,
		}
		if s.deps.PeerMeshAddr != nil {
			relay.MeshAddr = s.deps.PeerMeshAddr(entry.NodeID)
		}
		relays = append(relays, relay)
	}
	return relays
}

// missingRelayMember names the first member an offer entry lacks, or returns
// the empty string for an entry that has them all.
func missingRelayMember(entry api.DesktopRelayOffer) string {
	switch {
	case entry.NodeID == "":
		return "node_id"
	case len(entry.URLs) == 0:
		return "urls"
	case entry.Username == "":
		return "username"
	case entry.Credential == "":
		return "credential"
	default:
		return ""
	}
}

// meshAddr is the node's mesh address, invalid while it has none or nothing
// reads it.
func (s *desktopSession) meshAddr() netip.Addr {
	if s.deps.MeshAddr == nil {
		return netip.Addr{}
	}
	return s.deps.MeshAddr()
}

// admit judges the viewer's hello: the protocol before the token, because
// another version may put another kind of token there, and the token before
// anything it says. It returns the token's claims, whose mode says what the
// attach opens.
func (s *desktopSession) admit(hello desktop.Hello) (DesktopTokenClaims, error) {
	if hello.Protocol != desktop.ProtocolVersion {
		return DesktopTokenClaims{}, &desktopDecline{
			reason: api.DesktopDeclineProtocolUnsupported,
			detail: fmt.Sprintf("this node speaks protocol %d", desktop.ProtocolVersion),
		}
	}
	now := time.Now()
	claims, err := VerifyDesktopSessionToken(hello.Token, s.deps.Keys.TrustedKeys(now), s.sessionID, now)
	if err != nil {
		// The error is one of the ErrSessionToken* sentinels, which say nothing
		// of the token but the check it failed.
		return DesktopTokenClaims{}, &desktopDecline{
			reason: api.DesktopDeclineTokenRefused,
			detail: strings.TrimPrefix(err.Error(), "tunnel: session token: "),
			cause:  err,
		}
	}
	switch claims.Mode {
	case api.DesktopModeCurrentScreen:
	case api.DesktopModeNewDesktop:
		// A new desktop runs as the token's user, so a token without one names
		// nobody to start it for.
		if claims.User == "" {
			return DesktopTokenClaims{}, &desktopDecline{
				reason: api.DesktopDeclineUserUnknown,
				detail: "the session token names no user",
			}
		}
	default:
		return DesktopTokenClaims{}, &desktopDecline{
			reason: api.DesktopDeclineNewDesktopUnavailable,
			detail: fmt.Sprintf("this node does not serve the mode %q", claims.Mode),
		}
	}
	return claims, nil
}

// openScreen opens the screen, or the new desktop req asks for, while it
// watches the viewer: one that leaves withdraws the question on the screen, as
// the attach's own cancel does.
//
// DECISION: a new desktop gets no onAwaiting, so its viewer never reads
// awaiting_approval, whatever the opener reports. approval_required does not
// apply to it: it shows nobody's screen, and nobody sits at it to ask.
func (s *desktopSession) openScreen(ctx context.Context, n *desktop.Negotiation, req desktop.OpenRequest) (desktop.Source, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, desktopOpenTimeout, errDesktopOpenTimeout)
	defer cancel()
	ctx, withdraw := context.WithCancelCause(ctx)
	defer withdraw(nil)
	s.wg.Go(func() {
		select {
		case <-n.Gone():
			withdraw(errDesktopViewerLeft)
		case <-ctx.Done():
		}
	})

	var onAwaiting func()
	if !req.NewDesktop {
		onAwaiting = func() {
			// A viewer that does not take the message has left, or will.
			_ = n.AwaitingApproval()
		}
	}
	src, err := s.deps.Opener.Open(ctx, req, onAwaiting)

	cause := context.Cause(ctx)
	timedOut := errors.Is(cause, errDesktopOpenTimeout)
	var refused *desktop.DeclineError
	switch {
	case cause != nil && !timedOut:
		// Withdrawn. Nobody is left to hear what the screen still answered.
		if err == nil {
			src.Close()
		}
		return nil, cause
	case err == nil:
		return src, nil
	case errors.As(err, &refused):
		return nil, &desktopDecline{reason: refused.Reason, detail: refused.Detail}
	case timedOut:
		err = cause
	}
	return nil, &desktopDecline{
		reason: api.DesktopDeclineScreenUnavailable,
		detail: desktopOpenFailedDetail,
		cause:  err,
	}
}

// decline tells the viewer and the control plane the same: that this attach gets
// no stream, and why.
func (s *desktopSession) decline(a *desktopAttach, n *desktop.Negotiation, d *desktopDecline) {
	row := declinedRow(d.reason, d.detail)
	s.mu.Lock()
	s.queueRow(row)
	s.mu.Unlock()

	attrs := []any{"connection_id", a.connectionID, "reason", row.DeclineReason, "detail", row.DeclineDetail}
	if d.cause != nil {
		s.logger.Warn("desktop attach declined", append(attrs, "error", d.cause)...)
	} else {
		s.logger.Info("desktop attach declined", attrs...)
	}
	// A viewer that left misses nothing it still waits for.
	_ = n.Decline(row.DeclineReason, row.DeclineDetail)
}

// declinedRow is the session_declined row of one decline.
func declinedRow(reason, detail string) api.DesktopActivity {
	return api.DesktopActivity{
		Phase:         api.DesktopPhaseSessionDeclined,
		DeclineReason: reason,
		DeclineDetail: desktop.CleanDetail(detail),
	}
}

// take makes stream, which just connected, the session's stream, in place of
// the one that runs. The viewer of that one reads that it was taken over, and no
// stream_ended row goes out: the session is not left without a stream.
func (s *desktopSession) take(a *desktopAttach, stream desktop.Stream) {
	s.mu.Lock()
	// The attach is over, so a newer one waits for its turn and cancels nothing.
	if s.negotiating == a {
		s.negotiating = nil
	}
	closed, reason, old := s.closed, s.endReason, s.stream
	if !closed {
		s.stream = stream
	}
	s.mu.Unlock()
	if closed {
		stream.End(reason)
		return
	}
	if old != nil {
		old.End(desktop.EndedTakenOver)
	}

	// The row names the path the stream runs over, and for a relayed one the
	// bridge that relays it.
	path, relayNodeID := stream.Path()
	s.mu.Lock()
	closed = s.closed
	s.queueRow(api.DesktopActivity{Phase: api.DesktopPhaseStreamStarted, Path: path, RelayNodeID: relayNodeID})
	s.mu.Unlock()
	if closed {
		return // Close ended the stream.
	}
	attrs := []any{"connection_id", a.connectionID, "path", path}
	if relayNodeID != "" {
		attrs = append(attrs, "relay_node_id", relayNodeID)
	}
	s.logger.Info("desktop stream started", attrs...)
	stream.Start()
	s.wg.Go(func() { s.watch(a, stream) })
}

// watch waits for a stream to end and cleans up after it. A stream that ended
// on its own leaves the session without one, and the session waits for the next
// attach.
func (s *desktopSession) watch(a *desktopAttach, stream desktop.Stream) {
	<-stream.Done()
	s.mu.Lock()
	// It is another one after a takeover, and none after a close.
	if s.stream == stream {
		s.stream = nil
		s.queueRow(api.DesktopActivity{Phase: api.DesktopPhaseStreamEnded})
	}
	s.mu.Unlock()
	s.logger.Info("desktop stream ended", "connection_id", a.connectionID, "detail", stream.Detail())
	stream.End(api.TerminatedByPlexdClose)
}

// viewerInput notes one message of the viewer, the only activity of a desktop
// session.
func (s *desktopSession) viewerInput() {
	s.stamp()
	if s.report != nil {
		s.report.observe()
	}
}

// queueRow hands a row to postRows. The caller holds mu, so the rows have the
// order of what they report, and a closed session queues none: the session_ended
// row that follows the close says all there is.
func (s *desktopSession) queueRow(row api.DesktopActivity) {
	if s.closed {
		return
	}
	select {
	case s.rows <- row:
	default:
		s.logger.Warn("desktop session row dropped; too many are waiting", "phase", row.Phase)
	}
}

// postRows posts the session's stream and decline rows one after the other until
// the session closes. Close cancels the post in flight and waits for it, so no
// row lands after the session_ended row.
func (s *desktopSession) postRows() {
	for {
		select {
		case <-s.ctx.Done():
			return
		case row := <-s.rows:
			if s.ctx.Err() != nil {
				return
			}
			postDesktopRow(s.ctx, s.deps.Reporter, s.sessionID, row, s.logger)
		}
	}
}

// postDesktopRow posts one row, once. A failure is logged and changes nothing
// else: not even the answer that the session is no longer live ends a stream,
// because the session_revoked event or the drain does.
func postDesktopRow(ctx context.Context, reporter DesktopReporter, sessionID string, row api.DesktopActivity, logger *slog.Logger) {
	err := errDesktopReporterUnwired
	if reporter != nil {
		postCtx, cancel := context.WithTimeout(ctx, sessionStartedReportTimeout)
		err = reporter.ReportDesktopActivity(postCtx, sessionID, row)
		cancel()
	}
	// A post the session's close cut off says nothing about the row.
	if err != nil && ctx.Err() == nil {
		logger.Warn("desktop session row failed; it is not posted again", "phase", row.Phase, "error", err)
	}
}

// Close ends the session as a close of plexd's own.
func (s *desktopSession) Close() error {
	s.closeFor("")
	return nil
}

// closeFor ends the session idempotently for reason, one of the close reasons
// CloseSession takes. The viewer of a running stream reads the terminated_by
// value the session_ended row will carry. The close takes as long as the stream
// takes to end, then at most drainTimeout, and then at most
// keptDesktopEndTimeout to end a kept desktop.
//
// DECISION: every reason but reasonShutdown ends the new desktop kept for the
// session, the empty reason of Close included. A shutdown leaves it to its
// keeper, so that it outlives a restart of plexd, and the restarted plexd finds
// it again or sweeps it. plexd keeps no mode per session, so the close of a
// current_screen session asks too, and finds no keeper. It asks once the
// session drained: an attach in flight has let go of its connection by then,
// and the keeper of a desktop that attach was starting ends it.
func (s *desktopSession) closeFor(reason string) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.endReason = TerminatedByFromReason(reason)
	// The expiry timer keeps the session until its TTL, and the stream holds an
	// encoder's frames.
	stream := s.stream
	s.stream = nil
	s.mu.Unlock()

	// First, so a question on the screen goes away while the stream ends.
	if s.cancel != nil {
		s.cancel(errDesktopSessionClosed)
	}
	if stream != nil {
		stream.End(s.endReason)
	}

	if !waitWithin(&s.wg, drainTimeout) {
		s.logger.Warn("timed out waiting for the desktop session to drain")
	}
	if reason != reasonShutdown && s.deps.Keeper != nil {
		s.endKeptDesktop()
	}
	s.logger.Info("desktop session closed", "duration", time.Since(s.startTime).String())
}

// endKeptDesktop ends the new desktop kept for the session, within
// keptDesktopEndTimeout. The session's own context is canceled by now.
func (s *desktopSession) endKeptDesktop() {
	ctx, cancel := context.WithTimeout(context.Background(), keptDesktopEndTimeout)
	defer cancel()
	if err := s.deps.Keeper.End(ctx, s.sessionID); err != nil {
		s.logger.Warn("kept desktop did not end", "error", err)
	}
}

// waitWithin waits for wg, at most for timeout, and reports whether wg was done.
func waitWithin(wg *sync.WaitGroup, timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}
