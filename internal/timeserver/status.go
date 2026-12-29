package timeserver

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/pace"
)

// StatusClient sends time server status reports. *api.ControlPlane implements
// it.
type StatusClient interface {
	ReportTimeServerStatus(ctx context.Context, nodeID string, req api.TimeServerStatusRequest) (*api.TimeServerStatusResponse, error)
}

// defaultStatusInterval is agent.DefaultHeartbeatInterval, which this
// package cannot import: internal/agent imports it.
const defaultStatusInterval = 30 * time.Second

// stateSource is what a StatusReporter reads of a Server; a test replaces it.
type stateSource interface {
	State() string
	Changed() <-chan struct{}
}

// StatusReporter sends the state of a Server to
// PUT /v1/nodes/{node_id}/time-server-status: when Run starts, at once on
// every change and once per interval. While the state is empty, which it is on
// a node that is not marked as a time server, it sends nothing. The control
// plane reads a report that was not repeated within three heartbeat intervals
// as stale.
//
// DECISION: nothing is sent at shutdown. The contract has no stopped state,
// and a report ages out after three heartbeat intervals.
//
// DECISION: a failed send is never retried within its tick, and no answer
// changes the cadence: the next change or tick sends the state as it is then.
type StatusReporter struct {
	// interval is the time between two ticks. Run replaces it with each
	// value SetInterval hands over through pacer.
	interval time.Duration
	pacer    pace.Setter
	nodeID   string
	client   StatusClient
	source   stateSource
	logger   *slog.Logger

	// The fields below are owned by the Run loop and never read concurrently.

	// notServed is set from the first answer that the control plane does not
	// serve the route to the next accepted report, so the run logs one Info
	// on entry and one on exit.
	notServed bool
	// failing is set from the first send failure that logs a Warn to the next
	// accepted report, so a run of failures logs one Warn.
	failing bool
}

// NewStatusReporter creates a StatusReporter that reports the state of srv for
// nodeID through client. A non-positive interval becomes 30 s, the default
// heartbeat interval, because the report's cadence is the heartbeat interval.
func NewStatusReporter(interval time.Duration, nodeID string, client StatusClient, srv *Server, logger *slog.Logger) *StatusReporter {
	if interval <= 0 {
		interval = defaultStatusInterval
	}
	return &StatusReporter{
		interval: interval,
		nodeID:   nodeID,
		client:   client,
		source:   srv,
		logger:   logger.With("component", "timeserver"),
	}
}

// SetInterval sets the interval between two ticks to d. A d <= 0 is ignored.
// Run takes the value at its next select and ticks d after it; a value set
// before Run applies from the first tick. SetInterval is safe for concurrent
// use.
func (r *StatusReporter) SetInterval(d time.Duration) {
	r.pacer.Set(d)
}

// Run sends the state at once, on every change and on every tick of the
// interval until ctx is done, and then returns nil without a last send. No
// answer ends the loop: a control plane that does not serve the route yet is
// asked again every interval, so an upgrade is picked up without a restart. A
// new interval from SetInterval restarts the ticker.
func (r *StatusReporter) Run(ctx context.Context) error {
	select {
	case d := <-r.pacer.Changed():
		r.interval = d
	default:
	}
	r.logger.Info("time server status: reporter started", "interval", r.interval)

	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()

	// The send at start reads the latest state, so a change signalled before
	// Run is spent here.
	r.spendChange()
	r.reportOnce(ctx)
	for {
		select {
		case <-ctx.Done():
			return nil
		case d := <-r.pacer.Changed():
			r.interval = d
			ticker.Reset(d)
		case <-r.source.Changed():
			r.reportOnce(ctx)
			// The interval restarts after an on-change send, so an unchanged
			// state goes out once per interval and never twice in quick
			// succession after a change.
			ticker.Reset(r.interval)
		case <-ticker.C:
			// This send reads the latest state, so a change signal pending
			// beside the tick is spent here. Left pending, it would make the
			// next iteration send the same state again at once.
			r.spendChange()
			r.reportOnce(ctx)
		}
	}
}

// spendChange takes a pending change signal, if there is one.
func (r *StatusReporter) spendChange() {
	select {
	case <-r.source.Changed():
	default:
	}
}

// reportOnce sends the state once. It does nothing while the state is empty,
// and nothing once ctx is done: select picks at random among ready cases, so a
// change or a tick can win over a done ctx in Run, and the check keeps every
// send out of the shutdown.
func (r *StatusReporter) reportOnce(ctx context.Context) {
	state := r.source.State()
	if state == "" || ctx.Err() != nil {
		return
	}
	resp, err := r.client.ReportTimeServerStatus(ctx, r.nodeID, api.TimeServerStatusRequest{State: state})
	if err != nil {
		r.logSendError(ctx, err)
		return
	}
	if r.notServed {
		r.logger.Info("time server status: control plane accepts time server status reports")
		r.notServed = false
	}
	r.failing = false
	r.logger.Debug("time server status: accepted", "state", state, "accepted_at", resp.AcceptedAt)
}

// logSendError logs a failed send at the level its cause deserves. An error
// that arrives once ctx is done is the shutdown itself and is not logged. A
// refused credential, a 401 and a 403 are logged at Debug: the heartbeat
// names a refused node once, as it parks the agent. A control plane that does
// not serve the route is logged once, at Info, for each run of such answers:
// it is the expected state until the control plane ships the route.
// time_server_status_node_gone is a Warn on every send, since the node was
// removed and every send will say so. Every other failure, a 400, a 413, a
// 500, a 501, a 503 and a transport error, logs one Warn for each run of
// failures and Debug after it.
func (r *StatusReporter) logSendError(ctx context.Context, err error) {
	if ctx.Err() != nil {
		return
	}
	var apiErr *api.APIError
	isAPIErr := errors.As(err, &apiErr)
	switch {
	case errors.Is(err, api.ErrCredentialRefused), errors.Is(err, api.ErrUnauthorized), errors.Is(err, api.ErrForbidden):
		r.logger.Debug("time server status: send failed", "error", err)
	case api.IsTimeServerStatusNotServed(err):
		if !r.notServed {
			r.logger.Info("time server status: control plane does not accept time server status reports, retrying every interval",
				"status", apiErr.StatusCode,
				"code", apiErr.Code,
			)
			r.notServed = true
		}
	case isAPIErr && apiErr.Code == "time_server_status_node_gone":
		r.logger.Warn("time server status: rejected, this node was removed", "code", apiErr.Code)
	case !r.failing:
		r.logger.Warn("time server status: send failed", "error", err)
		r.failing = true
	default:
		r.logger.Debug("time server status: send failed", "error", err)
	}
}
