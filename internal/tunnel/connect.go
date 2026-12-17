package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// sessionConnectTimeout bounds opening one connection to the control plane, for
// the same reason sessionStartedReportTimeout bounds a post: it covers the TCP
// connect, the TLS handshake and the WebSocket upgrade, and must clear the API
// client's own connect timeout.
const sessionConnectTimeout = sessionStartedReportTimeout

// SessionConnector opens the connection a session_connect event asked for, to
// the control plane, and returns it carrying the bytes of an ssh session's
// login or a desktop session's negotiation.
// api.ControlPlane.OpenSessionConnection, bound to the node's id, is the
// production implementation. It is the dialing side; the session that serves
// the connection is a sessionConnector.
type SessionConnector interface {
	OpenSessionConnection(ctx context.Context, sessionID, connectionID string) (net.Conn, error)
}

// errSessionConnectUnnamed is returned for a session_connect payload that names
// no connection to open.
var errSessionConnectUnnamed = errors.New("tunnel: session_connect payload names no connection: session_id or connection_id is empty")

// SessionConnectHandler returns the handler for the session_connect event. The
// SSE stream has verified the envelope's signature and freshness before any
// handler runs, and the payload names the session a client attached to and the
// connection the control plane waits for, so the handler opens that connection
// with connector and serves the session on it: an ssh session's login, or a
// desktop session's negotiation (SessionManager.ConnectSession).
//
// The open runs on its own goroutine, because it blocks on the control plane
// and the SSE stream dispatches its handlers one after another. It logs one
// line per event with its outcome. Nothing is opened for a session that is not
// live here, for one this node does not serve, or past the session's
// connection limit. A desktop session this node turned down is the exception:
// its connection is opened to say so.
//
// DECISION: the handler does not refuse a request by the payload's expires_at
// against the node's clock. The verifier admits envelopes up to
// DefaultStalenessWindow off, while the control plane waits seconds for the
// connection, so a node clock a few seconds ahead would drop every request.
// The control plane refuses a late connection with 404
// session_connection_not_found, which the failure line carries. A failed open
// is not retried either: the next attach asks for a new connection.
//
// DECISION: a request that comes before the first pull's sessions block has
// been provisioned waits for it, until the payload's expires_at and never
// longer than sessionConnectTimeout, which also stands in for a missing
// expires_at. Before that block no session of any kind is live here and none is
// known as turned off, so the wait changes nothing for a tcp session. It only
// turns an early ssh or desktop attach from "no live session" into a served
// one, or into the turned_off decline its viewer is owed. Such attaches happen:
// after a restart the event stream starts beside the reconciler, a restored
// state runs no dispatch, and the control plane asks for attaches to a session
// whose session_started row predates the restart. The node's clock bounds the
// wait only: a clock ahead of the control plane's ends it early, and the
// request then ends as it did without the wait.
//
// A payload that does not decode, or that names no session or no connection,
// opens nothing; the handler returns the error, which the event dispatcher
// logs. The event carries no desired state, so it never triggers a reconcile.
func (d *Dispatcher) SessionConnectHandler(connector SessionConnector) api.EventHandler {
	return func(_ context.Context, env api.Envelope) error {
		var req api.SessionConnectRequest
		if err := json.Unmarshal(env.Payload, &req); err != nil {
			return fmt.Errorf("tunnel: session_connect payload: %w", err)
		}
		if req.SessionID == "" || req.ConnectionID == "" {
			return errSessionConnectUnnamed
		}

		go func() {
			d.awaitFirstBlock(req.ExpiresAt)
			err := d.manager.ConnectSession(req.SessionID, req.ConnectionID, func(ctx context.Context) (net.Conn, error) {
				return connector.OpenSessionConnection(ctx, req.SessionID, req.ConnectionID)
			})
			attrs := []any{"session_id", req.SessionID, "connection_id", req.ConnectionID}
			switch {
			case err == nil:
				d.logger.Info("session connection opened", attrs...)
			case errors.Is(err, ErrSessionNotLive):
				// A session that closed, or drained, while its client attached.
				d.logger.Info("session_connect names no live session; not connecting", attrs...)
			case errors.Is(err, ErrTunnelingDisabled),
				errors.Is(err, ErrSSHSessionsDisabled),
				errors.Is(err, ErrSSHSessionsUnsupported),
				errors.Is(err, ErrSessionTakesNoConnection),
				errors.Is(err, ErrSSHConnectionLimit),
				errors.Is(err, errDesktopOptOutLimit):
				d.logger.Warn("session_connect cannot be served on this node; not connecting", append(attrs, "error", err)...)
			case errors.Is(err, errSessionClosedWhileConnecting):
				d.logger.Info("session closed while its connection opened; closed the connection", attrs...)
			case errors.Is(err, errDesktopAttachReplaced):
				// The viewer asked again, and the newer connection serves it.
				d.logger.Info("a newer attach replaced this one while its connection opened; closed the connection", attrs...)
			default:
				d.logger.Warn("session connection to the control plane failed", append(attrs, "error", err)...)
			}
		}()
		return nil
	}
}

// awaitFirstBlock waits until Handle has provisioned its first sessions block,
// at most until expiresAt and never longer than sessionConnectTimeout. A zero
// expiresAt waits the whole timeout.
func (d *Dispatcher) awaitFirstBlock(expiresAt time.Time) {
	select {
	case <-d.provisioned:
		return
	default:
	}
	wait := sessionConnectTimeout
	if !expiresAt.IsZero() {
		wait = min(wait, time.Until(expiresAt))
	}
	if wait <= 0 {
		return
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-d.provisioned:
	case <-timer.C:
	}
}
