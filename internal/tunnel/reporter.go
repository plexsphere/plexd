package tunnel

import (
	"context"

	"github.com/plexsphere/plexd/internal/api"
)

// SessionActivityReporter reports a session's session_started row to the
// control plane: the tcp row, which carries the target, for a tcp entry, and the
// lifecycle row of its kind for an ssh or desktop entry. The session dispatcher
// posts it once the session is up. For a tcp entry listenerEndpoint is the bound
// listener address, the operator's only route to the listener; an ssh or desktop
// session binds none, so it is empty, and the row tells the control plane the
// session is ready to serve the connections it asks for. Either way the error is
// returned rather than swallowed: a dropped row leaves a session nobody can
// reach. The matching session_ended row is emitted from the SessionManager's
// on-closed callback, not through here.
type SessionActivityReporter interface {
	ReportSessionStarted(ctx context.Context, entry api.NodeStateSession, listenerEndpoint string) error
}

// DesktopReporter posts the rows only a desktop session has: stream_started,
// stream_ended and session_declined. Its session_started, session_active and
// session_ended rows go the way they go for every kind. The error is the post's.
type DesktopReporter interface {
	ReportDesktopActivity(ctx context.Context, sessionID string, activity api.DesktopActivity) error
}

// ActivityReporter posts a session's session_active row: the session was used
// since its previous one, which for a tcp session means its tunnel forwarded
// bytes, and for a desktop session that its viewer sent input. kind is the
// session's api.SessionKind* value and selects the row. It returns the post's
// error, which decides whether the session stops reporting, warns, or retries
// the row at the end of its interval.
type ActivityReporter interface {
	ReportSessionActive(ctx context.Context, sessionID, kind string) error
}

// The close reasons handed to CloseSession. They are the sole input to
// TerminatedByFromReason, which turns them into the wire terminated_by value the
// control plane audits on, so producer and consumer share this vocabulary
// instead of matching bare string literals across files.
const (
	// reasonExpired is the session's capped local expiry lapsing.
	reasonExpired = "expired"
	// reasonDrained is the session's entry leaving the pull's sessions block
	// before its local expiry lapsed.
	reasonDrained = "drained"
	// reasonIdle is the idle window elapsing without activity.
	reasonIdle = "idle"
	// reasonShutdown is the node going down.
	reasonShutdown = "shutdown"
	// reasonRevoked is the control plane revoking the session and saying so in
	// a verified session_revoked event.
	reasonRevoked = "revoked"
	// reasonReaddressed is the node moving to a new mesh address while a tcp
	// session's listener is bound to the old one.
	reasonReaddressed = "readdressed"
)

// TerminatedByFromReason maps an internal session close reason to the wire
// terminated_by enum reported on a session_ended row, which the viewer of a
// desktop session reads as well: reasonExpired becomes ttl_expired, reasonIdle
// becomes idle_timeout, reasonRevoked becomes operator_revoke, and every other
// reason becomes plexd_close.
//
// api.TerminatedByOperatorRevoke is produced only for reasonRevoked, which only
// the session_revoked handler passes: the agent contract defines
// operator_revoke as a close caused by that event, and the event is signed and
// names the session. A drain never produces it. A revocation the node learns
// only from the pull reaches it as the absence of the entry, which is
// indistinguishable from a control plane that failed to serve the block, and
// asserting a revocation on that evidence would write a confidently wrong
// answer into the audit trail on every degraded pull.
func TerminatedByFromReason(reason string) string {
	switch reason {
	case reasonExpired:
		return api.TerminatedByTTLExpired
	case reasonIdle:
		return api.TerminatedByIdleTimeout
	case reasonRevoked:
		return api.TerminatedByOperatorRevoke
	default:
		return api.TerminatedByPlexdClose
	}
}

// closeReasonForRevocation maps a session_revoked event's revoke_reason to the
// close reason handed to CloseSession. The sweeper's two reasons keep their own
// terminated_by values: a session the control plane ended at its hard expiry or
// its idle timeout is reported as ttl_expired or idle_timeout, as the node's
// own timers would report it. The four operator-driven reasons become
// reasonRevoked. recognised is false for a value outside the six the contract
// names, the empty string included; such a value still maps to reasonRevoked,
// because the close is still caused by the event.
func closeReasonForRevocation(revokeReason string) (reason string, recognised bool) {
	switch revokeReason {
	case api.RevokeReasonTTLExpired:
		return reasonExpired, true
	case api.RevokeReasonIdleTimeout:
		return reasonIdle, true
	case api.RevokeReasonOperatorRequest, api.RevokeReasonPolicyViolation,
		api.RevokeReasonIdentityCompromise, api.RevokeReasonResourceDecommissioned:
		return reasonRevoked, true
	default:
		return reasonRevoked, false
	}
}
