package tunnel

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// sessionStartedReportTimeout bounds a single session_started report. The
// dispatch context is the reconciler's own, which carries no deadline, so
// without an explicit bound the only limit on a stalled control plane is the API
// client's request timeout — long enough that one unanswered post would freeze
// the reconciler's single goroutine for the rest of the cycle.
//
// It has to stay above api.DefaultConnectTimeout, because it covers the TCP
// connect, the TLS handshake, the request and the response, while that constant
// is what the same client grants the connect phase on its own. A bound at or
// below it would make the report the one call that deterministically fails on a
// high-latency link or during a control-plane failover, while every other call
// to the same control plane still succeeds.
const sessionStartedReportTimeout = 15 * time.Second

// keptDesktopSweepTimeout bounds the sweep of kept desktops at the end of a
// pass. The sweep ends the desktops beside each other, each in about the 1.5 s
// its keeper gives the desktop's agent to stop, so the bound only cuts off
// keepers that are stuck. It runs on the reconciler's single goroutine, as the
// pass does.
const keptDesktopSweepTimeout = 10 * time.Second

// Dispatcher consumes the sessions block of the reconciliation pull and holds
// the node's mediated-access listeners level with it. The block is desired
// state, not a delivery queue like the executions block: an entry stands for as
// long as the session is valid, and its disappearance is the teardown signal.
// A revocation the control plane announces in a verified session_revoked event
// is closed first, by the handler SessionRevokedHandler returns; for every other
// revocation, and for a hard expiry, the absence is the only signal there is —
// there is no revocation callback to answer and no terminal status to report.
//
// tcp sessions are provisioned everywhere, ssh sessions on Linux and macOS, and
// desktop sessions on linux/amd64 and linux/arm64. A k8s entry, and an ssh or
// desktop entry elsewhere, is decoded and settled as unsupported: one warning,
// no listener, no activity row. A desktop entry on a node whose operator turned
// desktop sessions off is settled with one session_declined row.
//
// Handle is not safe for concurrent use. It is invoked only from the reconcile
// goroutine, one cycle at a time, so the maps only it touches need no mutex. The
// handlers SessionRevokedHandler and SessionConnectHandler return run beside
// Handle. They touch only the SessionManager, which locks for itself, with the
// set of turned-off desktop sessions it holds, the revoked set, which revokedMu
// guards, and the provisioned channel, which Handle closes once.
//
// The pass carries no dispatch budget, unlike the executions block's: it is
// bounded by the live sessions the manager caps at MaxSessions plus the length
// of the block, and its only network call is a single bounded activity post per
// session whose started row is still outstanding. It ends with the sweep of the
// new desktops kept for sessions that are neither live nor left for a retry,
// which talks to local keepers within keptDesktopSweepTimeout.
type Dispatcher struct {
	manager  *SessionManager
	reporter SessionActivityReporter
	logger   *slog.Logger

	// known is the set of session ids this dispatcher has already handled while
	// their entry stands in the block — provisioned, observed live, or
	// permanently settled (unsupported kind, mismatched target, missing or
	// lapsed expiry, tunneling or the kind disabled). A known id is a no-op on
	// every later pull until its entry drains, which is also the signal to
	// forget it again, so the map stays bounded by the size of the block.
	known map[string]struct{}

	// unreported maps the id of a provisioned session whose started row has not
	// reached the control plane to the address its listener holds. The row is
	// re-posted from that address on every later pull until it lands, rather
	// than the listener being rebuilt: a tcp session's ephemeral port is the
	// operator's only route in, so giving it up would publish a different
	// listener_endpoint per attempt and pair each one with a spurious
	// session_ended row. An ssh or desktop session binds no listener, so its
	// address is empty, and its row is re-posted the same way. It drains on the
	// first delivered row or a revoked-or-expired answer, and otherwise with the
	// entry itself.
	unreported map[string]string

	// goneStanding holds the ids the control plane answered as revoked or
	// expired while their entry still stood in the block. That answer settles
	// the row and performs no teardown, so the listener keeps forwarding to the
	// target until the block drains the entry, or a verified session_revoked
	// event naming the session closes it — the one state in which the node
	// knowingly serves access the platform has already withdrawn. Every later
	// pull that still carries such an entry re-states it as a warning, so the
	// condition stays alertable instead of ending with the single Info line that
	// settled the row.
	goneStanding map[string]struct{}

	// revoked maps the ids a verified session_revoked event named to the close
	// reason the event's revoke_reason maps to. The control plane never makes a
	// revoked session live again, so an entry carrying such an id — one a pull
	// rendered before the revocation committed can still list — is settled
	// rather than provisioned: without this, an entry whose started row was
	// still outstanding would get its listener bound again. It drains with the
	// entry, like the maps above. The event handler writes it from the SSE
	// goroutine, so unlike them it is guarded by revokedMu.
	revokedMu sync.Mutex
	revoked   map[string]string

	// provisioned is closed once Handle has provisioned a sessions block for
	// the first time. Before that no session is live here and none is known as
	// turned off, so the session_connect handler holds its attaches until then.
	provisioned     chan struct{}
	provisionedOnce sync.Once
}

// NewDispatcher creates a Dispatcher that provisions the pull's sessions block
// through manager and reports each started listener through reporter.
func NewDispatcher(manager *SessionManager, reporter SessionActivityReporter, logger *slog.Logger) *Dispatcher {
	return &Dispatcher{
		manager:      manager,
		reporter:     reporter,
		logger:       logger.With("component", "tunnel"),
		known:        make(map[string]struct{}),
		unreported:   make(map[string]string),
		goneStanding: make(map[string]struct{}),
		revoked:      make(map[string]string),
		provisioned:  make(chan struct{}),
	}
}

// markRevoked records that a verified session_revoked event named sessionID,
// with the close reason its revoke_reason maps to.
func (d *Dispatcher) markRevoked(sessionID, reason string) {
	d.revokedMu.Lock()
	defer d.revokedMu.Unlock()
	d.revoked[sessionID] = reason
}

// revokedReason reports whether a verified session_revoked event named
// sessionID while its entry has stood in the block, and the close reason the
// event mapped to.
func (d *Dispatcher) revokedReason(sessionID string) (string, bool) {
	d.revokedMu.Lock()
	defer d.revokedMu.Unlock()
	reason, ok := d.revoked[sessionID]
	return reason, ok
}

// startedSession is one listener this pass provisioned, held until the report
// pass that follows the provisioning loop. reported and gone are written by the
// goroutine posting that session's started row and read once every report has
// returned.
type startedSession struct {
	entry    api.NodeStateSession
	addr     string
	reported bool
	gone     bool
}

// Handle reconciles the snapshot's sessions block: it first tears down every
// live session the block no longer carries, then provisions the entries it does
// not yet serve, in block order, reports the listeners it brought up, and
// finally ends the new desktops kept for sessions that are neither live nor
// left for a retry. Its signature matches reconcile.DispatchHandler.
func (d *Dispatcher) Handle(ctx context.Context, desired *api.NodeStateSnapshot) {
	// A block the control plane did not populate is not an empty block. Absence
	// is destructive here — it closes every live session — so a null block, or a
	// key a control-plane build predating the block never wrote, must not be read
	// as "this node has no sessions". The pull is left to say so explicitly.
	if desired.Sessions == nil {
		d.logger.Warn("state snapshot carries no sessions block; leaving live sessions alone")
		return
	}
	entries := *desired.Sessions

	// The id set of the whole block is collected before anything is torn down:
	// absence from the block is what drives teardown, so the set has to be
	// complete before the first close.
	present := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		// An entry without an id has no identity to provision, close, or audit
		// on — every such entry would collapse onto the same session slot. It is
		// dropped, and it stays out of the present set, which holds only ids a
		// teardown or a provision can act on.
		if entry.SessionID == "" {
			d.logger.Error("session entry carries no session_id; dropping",
				"kind", entry.Kind,
			)
			continue
		}
		present[entry.SessionID] = struct{}{}
	}

	// The live sessions are snapshotted once, ahead of both passes. Their capped
	// local expiry is the only discriminator the node has for why an entry left
	// the block, and it only settles one of the two cases: an entry that leaves
	// after its expiry lapsed is self-evidently a hard expiry.
	live := d.manager.ActiveSessions()

	// Each close blocks on the session's drain and on a bounded activity post, so
	// they run concurrently: closing serially would let a slow or unreachable
	// control plane stretch a mass teardown to MaxSessions times the per-report
	// bound, and this pass runs inline on the reconciler's single goroutine,
	// ahead of the diff and every reconcile handler.
	var wg sync.WaitGroup
	for id, expiresAt := range live {
		if _, ok := present[id]; ok {
			continue
		}
		// The node cannot tell a revocation from a block the control plane failed
		// to serve; only a lapsed local expiry is self-evident. Anything else is
		// reported as a local close rather than asserted as an operator action in
		// the audit trail. A revocation announced by a verified session_revoked
		// event has normally been closed already, with its reason, by the handler
		// SessionRevokedHandler returns, so it is no longer live here.
		reason := reasonExpired
		if time.Now().Before(expiresAt) {
			reason = reasonDrained
		}
		wg.Add(1)
		go func(id, reason string) {
			defer wg.Done()
			d.manager.CloseSession(id, reason)
		}(id, reason)
	}
	wg.Wait()

	// Provisioning stays serial and in block order: it is local work, and the
	// capacity the manager caps at MaxSessions is handed out in the order the
	// block lists. Only the reports that follow it go out concurrently.
	var started []startedSession
	// turnedOff are the desktop sessions this pass turned down because the
	// operator switched them off. The report pass tells the control plane.
	var turnedOff []string
	// retried are the entries this pass could not provision and leaves for the
	// next pull. The block still wants them, so the sweep at the end keeps the
	// desktops kept for them.
	var retried []string

	for _, entry := range entries {
		// Already dropped, with its error logged, in the collection pass above.
		if entry.SessionID == "" {
			continue
		}

		if _, settled := d.known[entry.SessionID]; settled {
			// A settled entry is a no-op — except where what settled it was the
			// control plane's verdict that the session is revoked or expired.
			// The verdict tears nothing down, so a listener whose entry the
			// block never drains keeps forwarding to the target for the rest of
			// its capped life, and the operator who revoked the session is the
			// one who needs to hear about it.
			_, gone := d.goneStanding[entry.SessionID]
			_, stillLive := live[entry.SessionID]
			if gone && stillLive {
				d.logger.Warn("revoked or expired session still stands in the block; its listener keeps forwarding until the drain",
					"session_id", entry.SessionID,
				)
			}
			continue
		}

		// A verified session_revoked event named this session, so the entry can
		// only stand in a pull rendered before the revocation committed. It is
		// settled, never provisioned: the event closed the listener, and binding
		// it again would serve access the platform has withdrawn.
		if _, revoked := d.revokedReason(entry.SessionID); revoked {
			d.logger.Info("session was revoked by a signed event; not provisioning it",
				"session_id", entry.SessionID,
			)
			delete(d.unreported, entry.SessionID)
			d.known[entry.SessionID] = struct{}{}
			continue
		}

		// A live session is already provisioned, so re-observing it is not a
		// reason to set it up a second time. The teardown pass above keeps a
		// reported session live ⇒ known, so this is reachable only for one whose
		// started row is still outstanding — or, as defence in depth, if one
		// block carries the same id twice.
		if _, ok := live[entry.SessionID]; ok {
			if addr, outstanding := d.unreported[entry.SessionID]; outstanding {
				started = append(started, startedSession{entry: entry, addr: addr})
			} else {
				d.known[entry.SessionID] = struct{}{}
			}
			continue
		}

		// The session behind an outstanding row is gone — its capped expiry or
		// its idle window took it down while the entry still stood — so the
		// address it held is stale and the entry is provisioned afresh below.
		delete(d.unreported, entry.SessionID)

		// A missing expires_at decodes to the zero time, which is never after
		// now: folding it into the lapsed case below would silently discard the
		// entry instead of naming what is wrong with it.
		if entry.ExpiresAt.IsZero() {
			d.logger.Warn("session carries no expires_at; refusing to provision",
				"session_id", entry.SessionID,
				"kind", entry.Kind,
			)
			d.known[entry.SessionID] = struct{}{}
			continue
		}

		// Hard expiry is the control plane's drain to perform: the entry leaves
		// the block on its own, and until it does there is nothing to provision.
		if !entry.ExpiresAt.After(time.Now()) {
			d.logger.Info("session expired; waiting for the control plane to drain the entry",
				"session_id", entry.SessionID,
				"kind", entry.Kind,
				"expires_at", entry.ExpiresAt,
			)
			d.known[entry.SessionID] = struct{}{}
			continue
		}

		// k8s sessions are part of the contract but not of this agent's
		// mediation, ssh sessions are served on Linux and macOS only, and desktop
		// sessions on two Linux targets. All are settled rather than retried, so
		// the warning is emitted once per entry rather than once per pull.
		if entry.Kind == api.SessionKindK8s ||
			(entry.Kind == api.SessionKindSSH && !sshSessionsSupported) ||
			(entry.Kind == api.SessionKindDesktop && !desktopSessionsSupported) {
			d.settleUnsupported(entry)
			continue
		}

		// A kind outside the four the contract names is one a later control
		// plane started emitting: nothing is wrong with the entry's target, so
		// the operator is told about the kind rather than sent to inspect it.
		switch entry.Kind {
		case api.SessionKindTCP, api.SessionKindSSH, api.SessionKindDesktop:
		default:
			d.logger.Warn("unrecognised session kind; no listener provisioned",
				"session_id", entry.SessionID,
				"kind", entry.Kind,
			)
			d.known[entry.SessionID] = struct{}{}
			continue
		}

		// What is left must be a tcp, ssh or desktop session carrying exactly its
		// own target: an entry without the target of its kind, or one with a
		// second member set, describes a session this build cannot place.
		if !targetMatchesKind(entry) {
			d.logger.Warn("session target does not match kind",
				"session_id", entry.SessionID,
				"kind", entry.Kind,
			)
			d.known[entry.SessionID] = struct{}{}
			continue
		}

		addr, err := d.manager.CreateSession(ctx, entry)
		switch {
		case err == nil:
			// An event that landed after the revoked check above, while the
			// listener came up, found no live session to close. The handler
			// records the id before it closes and CreateSession made the session
			// live before it returned, so checking again here closes it in every
			// interleaving — with the event's reason, and without reporting a
			// listener the platform has withdrawn.
			if reason, revoked := d.revokedReason(entry.SessionID); revoked {
				d.logger.Info("session was revoked by a signed event while its listener came up; closing it",
					"session_id", entry.SessionID,
				)
				d.manager.CloseSession(entry.SessionID, reason)
				d.known[entry.SessionID] = struct{}{}
				break
			}
			// The entry is settled by the report pass below, not here: an entry
			// whose started row never lands stays unsettled so the next pull
			// rebuilds it.
			started = append(started, startedSession{entry: entry, addr: addr})

		case errors.Is(err, ErrTunnelingDisabled):
			// Configuration, not weather. Retrying it would warn once per pull
			// for the life of the process and never succeed.
			d.logger.Warn("tunneling is disabled; no listener provisioned",
				"session_id", entry.SessionID,
			)
			d.known[entry.SessionID] = struct{}{}

		case errors.Is(err, ErrSSHSessionsDisabled):
			// The node owner's choice, settled for the same reason.
			d.logger.Warn("ssh sessions are disabled on this node; no listener provisioned",
				"session_id", entry.SessionID,
			)
			d.known[entry.SessionID] = struct{}{}

		case errors.Is(err, ErrDesktopSessionsDisabled):
			// The node owner's choice as well, and the one the control plane
			// hears of: the contract has a decline for it. From here on an
			// attach to the session is answered with the same decline.
			d.logger.Warn("desktop sessions are disabled on this node; declining the session",
				"session_id", entry.SessionID,
			)
			d.manager.optedOut.add(entry.SessionID)
			turnedOff = append(turnedOff, entry.SessionID)
			d.known[entry.SessionID] = struct{}{}

		case errors.Is(err, ErrDesktopSessionsUnsupported):
			// This build could serve a screen, but nothing that opens one is
			// wired.
			d.settleUnsupported(entry)

		default:
			// Capacity reached, an unusable target, a listener that would not
			// bind: the entry is left unsettled so the next pull retries it —
			// a freed session slot is all the common case needs.
			d.logger.Warn("session listener setup failed",
				"session_id", entry.SessionID,
				"error", err,
			)
			retried = append(retried, entry.SessionID)
		}
	}

	// Every session of the block this node serves is live by now, and every
	// one it turned off is known as such, so the attaches the session_connect
	// handler holds can go on. They need not wait for the rows below.
	d.provisionedOnce.Do(func() { close(d.provisioned) })

	// The started rows go out concurrently and under an explicit bound, for the
	// same reason the teardown pass closes concurrently: each post blocks on the
	// control plane, and a failed one blocks again on the close's own ended row,
	// so posting them one after another would let a stalled control plane stretch
	// a single pull to MaxSessions times both bounds — on the reconciler's single
	// goroutine, with every other reconcile handler waiting behind it.
	var reportWg sync.WaitGroup
	for i := range started {
		reportWg.Add(1)
		go func(s *startedSession) {
			defer reportWg.Done()
			reportCtx, cancel := context.WithTimeout(ctx, sessionStartedReportTimeout)
			defer cancel()
			// A tcp session's started row carries the ephemeral port that is the
			// operator's only route to the listener, so an undelivered row leaves
			// a bound listener nobody can reach until it lands. The listener is
			// kept and the entry left unsettled, so the next pull re-posts the
			// same endpoint; tearing it down instead would forfeit the port, and
			// a control plane too slow to answer within the bound would then see
			// a session_ended row and a fresh listener_endpoint on every pull for
			// the whole TTL of the entry. An ssh or desktop session's row
			// carries no endpoint, and until it lands the control plane asks for
			// no connection; it is kept and re-posted the same way. The capped
			// expiry timer is what reclaims a session whose row never lands.
			if err := d.reporter.ReportSessionStarted(reportCtx, s.entry, s.addr); err != nil {
				// A revoked-or-expired verdict settles the row but never tears
				// the listener down: the entry draining from the block on a
				// later pull, or a verified session_revoked event naming the
				// session, is what closes it, never this answer. It is the only
				// answer that settles — a 404 is the block and the session store
				// disagreeing rather than a terminal state, and the entry
				// standing in the block is the control plane still asking for
				// the session, so it stays on the re-post path below.
				if api.IsSessionRevokedOrExpired(err) {
					s.gone = true
					d.logger.Info("session no longer live server-side; awaiting the drain",
						"session_id", s.entry.SessionID,
						"error", err,
					)
					return
				}
				d.logger.Warn("session started report failed; keeping the listener for the next pull to re-post it",
					"session_id", s.entry.SessionID,
					"listener_endpoint", s.addr,
					"error", err,
				)
				return
			}
			s.reported = true
		}(&started[i])
	}
	// A turned_off row goes out once. A failed one is logged and not repeated:
	// the entry is settled, and the node's desktop status says the same.
	if len(turnedOff) > 0 {
		reporter := d.manager.desktopReporter()
		for _, id := range turnedOff {
			reportWg.Go(func() {
				postDesktopRow(ctx, reporter, id, declinedRow(api.DesktopDeclineTurnedOff, ""), d.logger.With("session_id", id))
			})
		}
	}
	reportWg.Wait()

	// Settling happens back on this goroutine, once every report has returned,
	// so the dispatcher's maps keep needing no mutex.
	for _, s := range started {
		if s.reported || s.gone {
			delete(d.unreported, s.entry.SessionID)
			d.known[s.entry.SessionID] = struct{}{}
			if s.gone {
				d.goneStanding[s.entry.SessionID] = struct{}{}
			}
			continue
		}
		d.unreported[s.entry.SessionID] = s.addr
	}

	// An entry draining from the block is the garbage-collection signal: its
	// session has been torn down above and the id can only come back as a freshly
	// issued session. Pruning here bounds both maps by the size of the block.
	for id := range d.known {
		if _, ok := present[id]; !ok {
			delete(d.known, id)
		}
	}
	for id := range d.unreported {
		if _, ok := present[id]; !ok {
			delete(d.unreported, id)
		}
	}
	for id := range d.goneStanding {
		if _, ok := present[id]; !ok {
			delete(d.goneStanding, id)
		}
	}
	d.revokedMu.Lock()
	for id := range d.revoked {
		if _, ok := present[id]; !ok {
			delete(d.revoked, id)
		}
	}
	d.revokedMu.Unlock()
	d.manager.optedOut.keepOnly(present)

	// A new desktop kept for a session that is not live here ends: one that
	// was revoked or dropped while plexd was down, or that a start without
	// stored state never learned of. The live ids are read now, after this
	// pass tore down and provisioned. The desktops of the entries left for a
	// retry are kept: after a restart the first pass may find the cap taken
	// before such an entry, which the block still lists and a later pull
	// provisions. An entry settled as expired, revoked, declined or
	// unsupported keeps nothing. A block that is absent returned above and
	// sweeps nothing, as it closes nothing.
	sweepCtx, cancel := context.WithTimeout(ctx, keptDesktopSweepTimeout)
	defer cancel()
	if err := d.manager.SweepDesktops(sweepCtx, retried); err != nil {
		d.logger.Warn("kept desktops were not swept", "error", err)
	}
}

// settleUnsupported settles an entry of a kind this node cannot serve.
func (d *Dispatcher) settleUnsupported(entry api.NodeStateSession) {
	d.logger.Warn("unsupported session kind; no listener provisioned",
		"session_id", entry.SessionID,
		"kind", entry.Kind,
	)
	d.known[entry.SessionID] = struct{}{}
}

// targetMatchesKind reports whether a tcp, ssh or desktop entry carries the
// target of its kind and no other member.
func targetMatchesKind(entry api.NodeStateSession) bool {
	t := entry.Target
	switch entry.Kind {
	case api.SessionKindTCP:
		return t.TCP != nil && t.SSH == nil && t.K8s == nil && t.Desktop == nil
	case api.SessionKindSSH:
		return t.SSH != nil && t.TCP == nil && t.K8s == nil && t.Desktop == nil
	case api.SessionKindDesktop:
		return t.Desktop != nil && t.TCP == nil && t.SSH == nil && t.K8s == nil
	default:
		return false
	}
}
