package desktop

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

const (
	// statusRetryFirst is the wait after the first failed report. Each further
	// failure doubles it, up to statusRetryMax.
	statusRetryFirst = time.Second
	statusRetryMax   = 5 * time.Minute
	// statusRetrySpread is the largest share taken off a wait at random, so
	// that the Nodes a control plane lost all at once do not return all at once.
	statusRetrySpread = 0.2
)

// StatusClient sends desktop status reports. *api.ControlPlane satisfies it.
type StatusClient interface {
	ReportDesktopStatus(ctx context.Context, nodeID string, req api.DesktopStatusRequest) (*api.DesktopStatusResponse, error)
}

// StatusReporter tells the control plane with PUT
// /v1/nodes/{node_id}/desktop-status whether the node serves desktop sessions.
// plexd reads its configuration once per start, so one report per start covers
// every change of the setting. The control plane keeps the report and never
// ages it, so unlike the reports of a bridge it is not repeated.
type StatusReporter struct {
	client StatusClient
	nodeID string
	report api.DesktopStatusRequest
	logger *slog.Logger

	// random returns a number from 0 up to but not including 1; rand.Float64
	// outside tests.
	random func() float64
}

// NewStatusReporter creates a StatusReporter for nodeID. enabled is false when
// the node's operator turned desktop sessions off. An enabled node serves both
// modes: what it lacks to start a new desktop is a decline of the attach, with
// a detail that names it.
func NewStatusReporter(client StatusClient, nodeID string, enabled bool, logger *slog.Logger) *StatusReporter {
	report := api.DesktopStatusRequest{State: api.DesktopStateOptedOut}
	if enabled {
		report = api.DesktopStatusRequest{
			State: api.DesktopStateEnabled,
			Modes: []string{api.DesktopModeCurrentScreen, api.DesktopModeNewDesktop},
		}
	}
	return &StatusReporter{
		client: client,
		nodeID: nodeID,
		report: report,
		logger: logger.With("component", "desktop"),
		random: rand.Float64,
	}
}

// Run sends the report until the control plane answers it with a 200 or a 4xx,
// and returns then or when ctx is done. The control plane never asks for a
// report, so everything else is answered with another attempt: a 5xx, 501
// desktop_status_not_provisioned included, a request that got no answer, and a
// credential the heartbeat has parked, which can come back.
func (r *StatusReporter) Run(ctx context.Context) {
	for wait := statusRetryFirst; ; wait = min(2*wait, statusRetryMax) {
		resp, err := r.client.ReportDesktopStatus(ctx, r.nodeID, r.report)
		if err == nil {
			r.logger.Info("desktop status: reported", "state", r.report.State, "accepted_at", resp.AcceptedAt)
			return
		}
		if ctx.Err() != nil {
			return
		}
		var apiErr *api.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode >= 400 && apiErr.StatusCode < 500 {
			r.logRefusal(err, apiErr)
			return
		}

		retryIn := wait - time.Duration(r.random()*statusRetrySpread*float64(wait))
		level := slog.LevelWarn
		if errors.Is(err, api.ErrCredentialRefused) {
			// The heartbeat names the cause once when it parks the credential.
			level = slog.LevelDebug
		}
		r.logger.Log(ctx, level, "desktop status: send failed", "error", err, "retry_in", retryIn)

		timer := time.NewTimer(retryIn)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return
		}
	}
}

// logRefusal logs the 4xx that ended the report.
func (r *StatusReporter) logRefusal(err error, apiErr *api.APIError) {
	if api.IsDesktopStatusNotServed(err) {
		// The expected state until the control plane ships the operation. Such
		// a control plane issues no desktop session either.
		r.logger.Info("desktop status: control plane does not accept desktop status reports",
			"status", apiErr.StatusCode, "code", apiErr.Code)
		return
	}
	r.logger.Warn("desktop status: report refused", "error", err)
}
