package bridge

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/pace"
)

// DesktopRelayStatusTracker holds the desktop relay's state as the
// DesktopRelayStatusReporter sends it, and signals each change. It holds two
// halves that two writers set independently: the relay over UDP, which
// DesktopRelay sets with SetUDP when it binds or fails to bind its socket, and
// the tls member, which the relay over TLS sets with SetTLS. A bridge that
// opts out of the relay sets SetOptedOut instead, once at start. It is safe
// for concurrent use.
//
// DECISION: each setter changes only its own half, under the tracker's
// mutex, so a bind retry and a TLS state change never overwrite each other.
type DesktopRelayStatusTracker struct {
	mu      sync.Mutex
	state   string                     // one of the api.DesktopRelay* states; "" before the first set
	udpPort int                        // serving and bind_failed
	tls     *api.DesktopRelayStatusTLS // nil without a relay over TLS
	changed chan struct{}              // capacity 1
}

// NewDesktopRelayStatusTracker returns a tracker that holds no state yet.
func NewDesktopRelayStatusTracker() *DesktopRelayStatusTracker {
	return &DesktopRelayStatusTracker{changed: make(chan struct{}, 1)}
}

// SetUDP records the relay over UDP: state is api.DesktopRelayServing or
// api.DesktopRelayBindFailed, and port the UDP port the relay serves or failed
// to bind. The tls member stays as it is.
func (t *DesktopRelayStatusTracker) SetUDP(state string, port int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.state == state && t.udpPort == port {
		return
	}
	t.state, t.udpPort = state, port
	t.signalLocked()
}

// SetTLS records the relay over TLS, a copy of tls; nil records that the pull
// carries no relay host, so the report carries no tls member. The UDP half
// stays as it is.
func (t *DesktopRelayStatusTracker) SetTLS(tls *api.DesktopRelayStatusTLS) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var next *api.DesktopRelayStatusTLS
	if tls != nil {
		c := *tls
		next = &c
	}
	if desktopRelayTLSEqual(t.tls, next) {
		return
	}
	t.tls = next
	t.signalLocked()
}

// SetOptedOut records that the local configuration turns the relay off,
// bridge.desktop_relay_enabled: false. The report then carries the state
// alone, whatever the other members hold.
func (t *DesktopRelayStatusTracker) SetOptedOut() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.state == api.DesktopRelayOptedOut {
		return
	}
	t.state = api.DesktopRelayOptedOut
	t.signalLocked()
}

// Request returns the report body the held state gives, as
// buildDesktopRelayStatusRequest builds it. Its State is empty while nothing
// was set, and the reporter sends nothing then.
func (t *DesktopRelayStatusTracker) Request() api.DesktopRelayStatusRequest {
	t.mu.Lock()
	defer t.mu.Unlock()
	return buildDesktopRelayStatusRequest(t.state, t.udpPort, t.tls)
}

// Changed returns the channel each change is signalled on. Several changes
// before the reader wakes collapse into one signal, and the reader then sees
// the latest state.
func (t *DesktopRelayStatusTracker) Changed() <-chan struct{} {
	return t.changed
}

// signalLocked signals Changed without blocking: a full channel already
// carries the signal. t.mu is held.
func (t *DesktopRelayStatusTracker) signalLocked() {
	select {
	case t.changed <- struct{}{}:
	default:
	}
}

// desktopRelayTLSEqual reports whether a and b are both nil or hold the same
// member.
func desktopRelayTLSEqual(a, b *api.DesktopRelayStatusTLS) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// buildDesktopRelayStatusRequest returns the report body of state, udpPort
// and tls, with the members the contract requires and refuses for state:
// opted_out carries the state alone, and serving and bind_failed carry
// udp_port and a copy of tls when it is set. The copy keeps a reason only
// beside certificate_not_ready, the one tls state the contract accepts it
// with. An empty state gives an empty body, which is never sent.
func buildDesktopRelayStatusRequest(state string, udpPort int, tls *api.DesktopRelayStatusTLS) api.DesktopRelayStatusRequest {
	req := api.DesktopRelayStatusRequest{State: state}
	switch state {
	case api.DesktopRelayServing, api.DesktopRelayBindFailed:
		req.UDPPort = udpPort
		if tls != nil {
			c := *tls
			if c.State != api.DesktopRelayTLSCertificateNotReady {
				c.Reason = ""
			}
			req.TLS = &c
		}
	}
	return req
}

// DesktopRelayStatusClient sends desktop relay status reports. *api.ControlPlane
// satisfies it.
type DesktopRelayStatusClient interface {
	ReportDesktopRelayStatus(ctx context.Context, nodeID string, req api.DesktopRelayStatusRequest) (*api.DesktopRelayStatusResponse, error)
}

// DesktopRelayStatusReporter sends the desktop relay's state, as a
// DesktopRelayStatusTracker holds it, to
// PUT /v1/nodes/{node_id}/desktop-relay-status: when Run starts, at once on
// every change of the state, the UDP port or the tls member, and once per
// interval. The control plane offers a bridge to a viewer only while its
// latest report reads serving and is younger than three heartbeat intervals.
//
// DECISION: Run sends at once when it starts. The composition root sets the
// tracker before Run, from DesktopRelay.Start or SetOptedOut, so the state is
// known without a pull, unlike the mesh relay's. The contract asks for a
// report after each start.
//
// DECISION: before each periodic send the reporter calls retryBind, which
// binds the relay's UDP socket again while its last bind failed, and only then
// spends a pending change signal. A port that was freed meanwhile reads
// serving in that same report, and the change the retry signals sends
// nothing twice. retryBind is nil on a bridge that opts out of the relay.
//
// DECISION: nothing is sent at shutdown. The contract has no stopped state,
// and a report ages out after three heartbeat intervals.
//
// DECISION: a failed send is never retried within its tick, and no answer
// changes the cadence: the next change or tick sends the state as it is then.
// A run of failures logs one Warn, a run of answers that say the control plane
// does not serve the route one Info, and a refused credential or node only
// Debug, since the heartbeat names those causes.
type DesktopRelayStatusReporter struct {
	// interval is the time between two ticks. Run replaces it with each
	// value SetInterval hands over through pacer.
	interval  time.Duration
	pacer     pace.Setter
	nodeID    string
	client    DesktopRelayStatusClient
	status    *DesktopRelayStatusTracker
	retryBind func() // nil on an opted-out bridge
	logger    *slog.Logger

	// The fields below are owned by the Run loop and never read concurrently.

	// notServed is set from the first answer that the control plane does not
	// serve the route to the next accepted report, so the run logs one Info
	// on entry and one on exit.
	notServed bool
	// failing is set from the first send failure that logs a Warn to the next
	// accepted report, so a run of failures logs one Warn.
	failing bool
}

// NewDesktopRelayStatusReporter creates a DesktopRelayStatusReporter that
// reports the state status holds for nodeID through client, and calls
// retryBind before each periodic send; retryBind may be nil. A non-positive
// interval becomes 30 s, the value of agent.DefaultHeartbeatInterval, because
// the report's cadence is the heartbeat interval.
func NewDesktopRelayStatusReporter(interval time.Duration, nodeID string, client DesktopRelayStatusClient, status *DesktopRelayStatusTracker, retryBind func(), logger *slog.Logger) *DesktopRelayStatusReporter {
	if interval <= 0 {
		interval = defaultRelayStatusInterval
	}
	return &DesktopRelayStatusReporter{
		interval:  interval,
		nodeID:    nodeID,
		client:    client,
		status:    status,
		retryBind: retryBind,
		logger:    logger.With("component", "bridge"),
	}
}

// SetInterval sets the interval between two ticks to d. A d <= 0 is ignored.
// Run takes the value at its next select and ticks d after it; a value set
// before Run applies from the first tick. SetInterval is safe for concurrent
// use.
func (r *DesktopRelayStatusReporter) SetInterval(d time.Duration) {
	r.pacer.Set(d)
}

// Run sends the held state at once, on every change and on every tick of the
// interval until ctx is done, and then returns nil without a last send. A
// tick first calls retryBind. No answer ends the loop: a control plane that
// does not serve the route yet is asked again every interval, so an upgrade
// is picked up without a restart. A new interval from SetInterval restarts
// the ticker.
func (r *DesktopRelayStatusReporter) Run(ctx context.Context) error {
	select {
	case d := <-r.pacer.Changed():
		r.interval = d
	default:
	}
	r.logger.Info("desktop relay status: reporter started", "interval", r.interval)

	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()

	// The send at start reads the latest state, so a change signalled before
	// Run, the start's own included, is spent here.
	r.spendChange()
	if ctx.Err() != nil {
		return nil
	}
	r.reportOnce(ctx)
	for {
		select {
		case <-ctx.Done():
			return nil
		case d := <-r.pacer.Changed():
			r.interval = d
			ticker.Reset(d)
		case <-r.status.Changed():
			// select picks at random among ready cases, so a change can win
			// over a done ctx; the check keeps every send out of the shutdown.
			if ctx.Err() != nil {
				return nil
			}
			r.reportOnce(ctx)
			// The interval restarts after an on-change send, so an unchanged
			// state goes out once per interval and never twice in quick
			// succession after a change.
			ticker.Reset(r.interval)
		case <-ticker.C:
			if ctx.Err() != nil {
				return nil
			}
			if r.retryBind != nil {
				r.retryBind()
			}
			// This send reads the latest state, the retry's included, so a
			// change signal pending beside the tick is spent here. Left
			// pending, it would make the next iteration send the same state
			// again at once.
			r.spendChange()
			if ctx.Err() != nil {
				return nil
			}
			r.reportOnce(ctx)
		}
	}
}

// spendChange takes a pending change signal, if there is one.
func (r *DesktopRelayStatusReporter) spendChange() {
	select {
	case <-r.status.Changed():
	default:
	}
}

// reportOnce sends the held state once. It does nothing while the tracker
// holds no state.
func (r *DesktopRelayStatusReporter) reportOnce(ctx context.Context) {
	req := r.status.Request()
	if req.State == "" {
		return
	}
	resp, err := r.client.ReportDesktopRelayStatus(ctx, r.nodeID, req)
	if err != nil {
		r.logSendError(ctx, err)
		return
	}
	if r.notServed {
		r.logger.Info("desktop relay status: control plane accepts desktop relay status reports")
		r.notServed = false
	}
	r.failing = false
	r.logger.Debug("desktop relay status: accepted", "state", req.State, "accepted_at", resp.AcceptedAt)
}

// logSendError logs a failed send at the level its cause deserves. An error
// that arrives once ctx is done is the shutdown itself and is not logged. A
// refused credential, a 401 and a 403 are logged at Debug: the heartbeat
// names a refused node once, as it parks the agent. A control plane that does
// not serve the route is logged once, at Info, for each run of such answers:
// it is the expected state until the control plane ships the route.
// desktop_relay_status_node_gone is a Warn on every send, since the node was
// removed and every send will say so. Every other failure, a 400, a 413, a
// 500, a 501 and a transport error, logs one Warn for each run of failures
// and Debug after it.
func (r *DesktopRelayStatusReporter) logSendError(ctx context.Context, err error) {
	if ctx.Err() != nil {
		return
	}
	var apiErr *api.APIError
	isAPIErr := errors.As(err, &apiErr)
	switch {
	case errors.Is(err, api.ErrCredentialRefused), errors.Is(err, api.ErrUnauthorized), errors.Is(err, api.ErrForbidden):
		r.logger.Debug("desktop relay status: send failed", "error", err)
	case api.IsDesktopRelayStatusNotServed(err):
		if !r.notServed {
			r.logger.Info("desktop relay status: control plane does not accept desktop relay status reports, retrying every interval",
				"status", apiErr.StatusCode,
				"code", apiErr.Code,
			)
			r.notServed = true
		}
	case isAPIErr && apiErr.Code == "desktop_relay_status_node_gone":
		r.logger.Warn("desktop relay status: rejected, this node was removed", "code", apiErr.Code)
	case !r.failing:
		r.logger.Warn("desktop relay status: send failed", "error", err)
		r.failing = true
	default:
		r.logger.Debug("desktop relay status: send failed", "error", err)
	}
}
