package agentsettings

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// reportRetryInterval is the time from a failed send of the report to the
// next attempt, unless a Notify comes first. A var, so a test of this
// package can shorten it.
var reportRetryInterval = 30 * time.Second

// ReportSource builds the agent settings report as of the last settled
// state. The manager implements it.
type ReportSource interface {
	Report() api.AgentSettingsStatusRequest
}

// ReportClient sends the agent settings report. *api.ControlPlane implements
// it.
type ReportClient interface {
	ReportAgentSettingsStatus(ctx context.Context, nodeID string, req api.AgentSettingsStatusRequest) (*api.AgentSettingsStatusResponse, error)
}

// Reporter sends the agent settings report to PUT
// /v1/nodes/{node_id}/agent-settings-status from a goroutine of its own, so
// a slow control plane never delays a pull.
//
// Each Notify, and the retry timer while a send has failed, makes Run read
// the report from its source. Run sends it when it differs from the last
// report the control plane accepted, the revision, every value and every
// detail included. A failed send is retried at the next Notify and every
// reportRetryInterval, until a send succeeds. A report the control plane
// refuses with 400 is not sent again until the source's report changes. A
// control plane that does not serve the report is asked again only at the
// next Notify. A refused credential is retried silently: the heartbeat names
// it.
//
// No log line of the Reporter carries a value or a detail of a report
// entry. The only detail it logs is the control plane's own on a 400.
type Reporter struct {
	nodeID string
	client ReportClient
	source ReportSource
	logger *slog.Logger
	// notify carries a pending Notify. It has a capacity of one, so several
	// calls before Run wakes collapse into one, and a call before Run
	// starts waits for it.
	notify chan struct{}

	// Owned by the Run loop.

	// accepted is the last report the control plane accepted, nil before
	// the first.
	accepted *api.AgentSettingsStatusRequest
	// refused is the last report the control plane refused with 400, nil
	// once the source's report differs from it.
	refused *api.AgentSettingsStatusRequest
	// failing is set while sends fail, from the first logged failure to the
	// next success.
	failing bool
	// notServed is set from the first answer that the control plane does
	// not serve the report to the next success.
	notServed bool
}

// NewReporter returns a reporter that sends the report source builds for
// nodeID through client.
func NewReporter(nodeID string, client ReportClient, source ReportSource, logger *slog.Logger) *Reporter {
	return &Reporter{
		nodeID: nodeID,
		client: client,
		source: source,
		logger: logger,
		notify: make(chan struct{}, 1),
	}
}

// Notify asks Run to read the report and send it when it changed. It never
// blocks: a Notify Run has not taken yet already carries the request. It is
// safe for concurrent use and before Run starts.
func (r *Reporter) Notify() {
	select {
	case r.notify <- struct{}{}:
	default:
	}
}

// Run sends the report on every Notify and on the retry timer until ctx is
// done, then returns nil. Each send runs under ctx, so a send that hangs
// ends with ctx and never holds up the shutdown.
func (r *Reporter) Run(ctx context.Context) error {
	retry := time.NewTimer(reportRetryInterval)
	retry.Stop()
	defer retry.Stop()
	// retryC is the retry timer's channel while a retry is due, and nil,
	// which never delivers, otherwise.
	var retryC <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-r.notify:
		case <-retryC:
		}
		if ctx.Err() != nil {
			return nil
		}
		again := r.send(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if again {
			retry.Reset(reportRetryInterval)
			retryC = retry.C
		} else {
			retry.Stop()
			retryC = nil
		}
	}
}

// send reads the report from the source and sends it unless the control
// plane accepted it last or refused it with 400. It reports whether the
// report is to be sent again when the retry timer fires.
func (r *Reporter) send(ctx context.Context) (again bool) {
	req := r.source.Report()
	if r.refused != nil {
		if reporterEqual(req, *r.refused) {
			return false
		}
		r.refused = nil
	}
	if r.accepted != nil && reporterEqual(req, *r.accepted) {
		return false
	}
	_, err := r.client.ReportAgentSettingsStatus(ctx, r.nodeID, req)
	if err == nil {
		accepted := cloneReport(req)
		r.accepted = &accepted
		r.failing, r.notServed = false, false
		return false
	}
	if ctx.Err() != nil {
		// The shutdown ended the send. Run returns without a log line.
		return false
	}
	var apiErr *api.APIError
	isAPIErr := errors.As(err, &apiErr)
	switch {
	case errors.Is(err, api.ErrCredentialRefused):
		return true
	case api.IsAgentSettingsStatusNotServed(err):
		// Only an *api.APIError is a not-served answer, so apiErr is set.
		if !r.notServed {
			r.notServed = true
			r.logger.Info("control plane does not serve the agent settings report",
				"status", apiErr.StatusCode, "code", apiErr.Code)
		}
		return false
	case isAPIErr && apiErr.StatusCode == http.StatusBadRequest:
		refused := cloneReport(req)
		r.refused = &refused
		r.logger.Warn("agent settings report refused", "code", apiErr.Code, "detail", apiErr.Message)
		return false
	default:
		if !r.failing {
			r.failing = true
			r.logger.Warn("agent settings report not sent", "error", err)
		}
		return true
	}
}

// reporterEqual reports whether a and b say the same: the revision, the
// consent and every entry, in order. A nil and an empty Settings are equal,
// as both go on the wire as an empty array.
func reporterEqual(a, b api.AgentSettingsStatusRequest) bool {
	return reporterStringPtrEqual(a.Revision, b.Revision) &&
		a.Accepts == b.Accepts &&
		slices.EqualFunc(a.Settings, b.Settings, func(x, y api.AgentSettingReportEntry) bool {
			return x.Key == y.Key && x.Source == y.Source && x.State == y.State &&
				reporterStringPtrEqual(x.Value, y.Value) && x.Detail == y.Detail
		})
}

// reporterStringPtrEqual reports whether a and b are both nil or point to
// equal strings.
func reporterStringPtrEqual(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}
