package uplink

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/pace"
)

// Status is the state of the node's uplink listener as the dispatch handler
// and the server record it: the handler writes stopped and not_consented,
// the server running and bind_failed. The reporter adds the addresses when
// it sends a report.
type Status struct {
	// State is one of the api.UplinkState* constants.
	State string
	// ListenPort is the listener's port for running and bind_failed.
	ListenPort uint16
	// BoundAt is when the running listener was bound.
	BoundAt time.Time
	// Fingerprint is the running listener's key fingerprint.
	Fingerprint string
}

func (s Status) equal(o Status) bool {
	return s.State == o.State && s.ListenPort == o.ListenPort && s.BoundAt.Equal(o.BoundAt) && s.Fingerprint == o.Fingerprint
}

// StatusTracker holds the listener's Status for the reporter, and signals
// a change of it, or of the reported addresses, on Changed.
type StatusTracker struct {
	mu      sync.Mutex
	status  Status
	known   bool
	changed chan struct{} // capacity 1
}

// NewStatusTracker returns a tracker that holds no status yet.
func NewStatusTracker() *StatusTracker {
	return &StatusTracker{changed: make(chan struct{}, 1)}
}

// Set stores s, and signals Changed when no status was held or s differs
// from the held one. Several changes before the reader wakes collapse into
// one signal, and the reader then sees the latest status.
func (t *StatusTracker) Set(s Status) {
	t.mu.Lock()
	defer t.mu.Unlock()
	changed := !t.known || !t.status.equal(s)
	t.status = s
	t.known = true
	if changed {
		t.notify()
	}
}

// Get returns the held status and whether one was ever set.
func (t *StatusTracker) Get() (Status, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.status, t.known
}

// Changed returns the channel a change is signaled on.
func (t *StatusTracker) Changed() <-chan struct{} {
	return t.changed
}

// notify signals Changed without blocking: a full channel already carries
// the signal.
func (t *StatusTracker) notify() {
	select {
	case t.changed <- struct{}{}:
	default:
	}
}

// StatusClient sends uplink status reports. *api.ControlPlane implements it.
type StatusClient interface {
	ReportUplinkStatus(ctx context.Context, nodeID string, req api.UplinkStatusRequest) (*api.UplinkStatusResponse, error)
}

// statusShutdownTimeout bounds the stopped report sent at shutdown.
const statusShutdownTimeout = 5 * time.Second

// defaultStatusInterval is agent.DefaultHeartbeatInterval, which this
// package cannot import: internal/agent imports it.
const defaultStatusInterval = 30 * time.Second

// ticker is the interval Run reports on; a test replaces it.
type ticker interface {
	C() <-chan time.Time
	Reset(d time.Duration)
	Stop()
}

type timeTicker struct{ *time.Ticker }

func (t timeTicker) C() <-chan time.Time { return t.Ticker.C }

// StatusReporter sends the listener's state to PUT
// /v1/nodes/{node_id}/uplink-status, from a goroutine of its own so a slow
// control plane never delays a pull: on every change of the status or of
// the address set, and once per interval otherwise. A failed send is not
// retried within its tick: the next one builds a fresh body, whose
// bound_seconds the control plane anchors on its receive time.
//
// It sends nothing before the dispatch handler first recorded a status. A
// node with uplink.enabled sends from then on. A node without it sends
// while the pull assigns it a role, recorded as not_consented, and one
// stopped once the role is withdrawn, then nothing. At shutdown it sends
// stopped, bounded by 5 s, when the control plane accepted a report
// before. SetInterval changes the interval while Run runs.
type StatusReporter struct {
	// interval is the time between two ticks. Run replaces it with each
	// value SetInterval hands over through pacer.
	interval time.Duration
	pacer    pace.Setter
	nodeID   string
	client   StatusClient
	status   *StatusTracker
	srv      *Server
	consent  bool
	logger   *slog.Logger

	// Seams, replaced by tests before Run starts.
	now             func() time.Time
	newTicker       func(d time.Duration) ticker
	shutdownTimeout time.Duration

	// Owned by the Run loop.
	notServed bool
	noAddress bool
	reported  bool
	last      reportedStatus
}

// reportedStatus is what a report said, without bound_seconds.
type reportedStatus struct {
	state, fingerprint string
	port               int
	addresses          string
}

func reportedOf(req api.UplinkStatusRequest) reportedStatus {
	return reportedStatus{state: req.State, fingerprint: req.Fingerprint, port: req.ListenPort, addresses: strings.Join(req.Addresses, " ")}
}

// NewStatusReporter returns a reporter of the status tracker holds for
// nodeID, with the addresses and the consent of srv. A non-positive
// interval becomes 30 s, the heartbeat's default.
func NewStatusReporter(interval time.Duration, nodeID string, client StatusClient, tracker *StatusTracker, srv *Server, logger *slog.Logger) *StatusReporter {
	if interval <= 0 {
		interval = defaultStatusInterval
	}
	return &StatusReporter{
		interval:        interval,
		nodeID:          nodeID,
		client:          client,
		status:          tracker,
		srv:             srv,
		consent:         srv.cfg.Config.Enabled,
		logger:          logger,
		now:             time.Now,
		newTicker:       func(d time.Duration) ticker { return timeTicker{time.NewTicker(d)} },
		shutdownTimeout: statusShutdownTimeout,
	}
}

// SetInterval sets the interval between two ticks to d. A d <= 0 is ignored.
// Run takes the value at its next select and ticks d after it; a value set
// before Run applies from the first tick. SetInterval is safe for concurrent
// use.
func (r *StatusReporter) SetInterval(d time.Duration) {
	r.pacer.Set(d)
}

// Run reports until ctx is done, then sends the shutdown report and
// returns nil. Every tick scans the addresses again. A new interval from
// SetInterval restarts the ticker.
func (r *StatusReporter) Run(ctx context.Context) error {
	select {
	case d := <-r.pacer.Changed():
		r.interval = d
	default:
	}
	t := r.newTicker(r.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			r.reportShutdown(ctx)
			return nil
		case d := <-r.pacer.Changed():
			r.interval = d
			t.Reset(d)
		case <-r.status.Changed():
			r.reportOnce(ctx, r.srv.addresses())
			// An unchanged status goes out once per interval, never twice
			// in quick succession after a change.
			t.Reset(r.interval)
		case <-t.C():
			addrs := r.srv.RefreshAddresses()
			// This send carries the latest status and addresses, so a
			// change signaled beside the tick, or by the scan, is spent.
			select {
			case <-r.status.Changed():
			default:
			}
			r.reportOnce(ctx, addrs)
		}
	}
}

// due reports whether s is to be sent.
func (r *StatusReporter) due(s Status) bool {
	return r.consent || s.State == api.UplinkStateNotConsented ||
		(r.reported && r.last.state == api.UplinkStateNotConsented)
}

// reportOnce sends the held status with addrs once, when one is due.
func (r *StatusReporter) reportOnce(ctx context.Context, addrs []netip.Addr) {
	s, ok := r.status.Get()
	if !ok || !r.due(s) {
		return
	}
	req := r.request(s, addrs)
	if _, err := r.client.ReportUplinkStatus(ctx, r.nodeID, req); err != nil {
		r.logSendError(ctx, err)
		return
	}
	if r.notServed {
		r.logger.Info("uplink status: control plane accepts uplink status reports")
		r.notServed = false
	}
	now := reportedOf(req)
	if !r.reported || r.last != now {
		attrs := []any{"state", req.State}
		if req.ListenPort != 0 {
			attrs = append(attrs, "listen_port", req.ListenPort)
		}
		if req.Fingerprint != "" {
			attrs = append(attrs, "fingerprint", req.Fingerprint, "addresses", req.Addresses)
		}
		r.logger.Info("uplink status: reported", attrs...)
	}
	r.reported, r.last = true, now
}

// request builds the body for s and addrs. running carries the port, the
// whole seconds since the bind, the fingerprint and the addresses; with no
// address it is sent as stopped. bind_failed carries the port, the other
// states nothing.
func (r *StatusReporter) request(s Status, addrs []netip.Addr) api.UplinkStatusRequest {
	if len(addrs) > 0 {
		r.noAddress = false
	}
	switch s.State {
	case api.UplinkStateRunning:
		if len(addrs) == 0 {
			if !r.noAddress {
				r.logger.Warn("uplink: no address to report, reporting stopped", "listen_port", s.ListenPort)
				r.noAddress = true
			}
			return api.UplinkStatusRequest{State: api.UplinkStateStopped}
		}
		secs := min(int64(max(r.now().Sub(s.BoundAt), 0)/time.Second), api.MaxRelayStatusBoundSeconds)
		req := api.UplinkStatusRequest{
			State:        s.State,
			ListenPort:   int(s.ListenPort),
			BoundSeconds: &secs,
			Fingerprint:  s.Fingerprint,
		}
		for _, a := range addrs {
			req.Addresses = append(req.Addresses, a.String())
		}
		return req
	case api.UplinkStateBindFailed:
		return api.UplinkStatusRequest{State: s.State, ListenPort: int(s.ListenPort)}
	default:
		return api.UplinkStatusRequest{State: s.State}
	}
}

// logSendError logs a failed send. An error once ctx is done is the
// shutdown and is not logged; a refused credential is the heartbeat's to
// name. A control plane that does not serve the operation is logged once,
// and a removed node on every send.
func (r *StatusReporter) logSendError(ctx context.Context, err error) {
	if ctx.Err() != nil {
		return
	}
	var apiErr *api.APIError
	isAPIErr := errors.As(err, &apiErr)
	switch {
	case errors.Is(err, api.ErrCredentialRefused):
		r.logger.Debug("uplink status: send failed", "error", err)
	case api.IsUplinkStatusNotServed(err):
		if !r.notServed {
			r.logger.Info("uplink status: control plane does not accept uplink status reports, retrying every interval",
				"status", apiErr.StatusCode, "code", apiErr.Code)
			r.notServed = true
		}
	case isAPIErr && apiErr.Code == "uplink_status_node_gone":
		r.logger.Warn("uplink status: rejected, this node was removed", "code", apiErr.Code)
	default:
		r.logger.Warn("uplink status: send failed", "error", err)
	}
}

// reportShutdown sends stopped once ctx is done, under a context of its own
// that shutdownTimeout bounds, when the control plane accepted a report
// before.
func (r *StatusReporter) reportShutdown(ctx context.Context) {
	if !r.reported || r.notServed {
		return
	}
	sendCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.shutdownTimeout)
	defer cancel()
	if _, err := r.client.ReportUplinkStatus(sendCtx, r.nodeID, api.UplinkStatusRequest{State: api.UplinkStateStopped}); err != nil {
		r.logger.Warn("uplink status: shutdown report failed", "error", err)
		return
	}
	r.logger.Info("uplink status: reported stopped at shutdown")
}
