package tunnel

// The session_active rows of tcp and desktop sessions follow the agent contract,
// as docs/reference/networking/secure-access-tunneling.md#activity-reports
// describes it. What counts as activity is a byte that crosses the tunnel of a
// tcp session, and a message a desktop session's viewer sends on the input or
// clipboard channel. A session posts at most one row per interval of
// min(60 s, idle_timeout_seconds/4), or 60 s for an entry without an idle
// window. The first row goes out as soon as there is activity after an interval
// without a row; after a row, one more goes out at the end of each interval with
// activity, and none once a whole interval passed without any. A 409
// session_already_revoked or session_expired stops the reports, a 400 is warned
// about once and not re-sent, every other failure is retried at the end of the
// interval, and no answer closes the session.

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// sessionActiveReportTimeout bounds one session_active post. Like
// sessionStartedReportTimeout it stays above api.DefaultConnectTimeout.
const sessionActiveReportTimeout = 15 * time.Second

// maxActivityReportInterval is the longest interval between two
// session_active rows of a session that stays in use.
const maxActivityReportInterval = 60 * time.Second

// activityReportInterval returns min(60 s, idle_timeout_seconds/4), or 60 s
// for an entry without an idle window. It divides the Duration rather than the
// seconds, so a window of 10 s reports every 2.5 s instead of every 2.
func activityReportInterval(idleTimeoutSeconds int) time.Duration {
	if idleTimeoutSeconds <= 0 {
		return maxActivityReportInterval
	}
	return min(maxActivityReportInterval, time.Duration(idleTimeoutSeconds)*time.Second/4)
}

// activityReport posts one session's session_active rows. kind is the session's
// api.SessionKind* value, by which the reporter picks the row.
type activityReport struct {
	reporter  ActivityReporter
	sessionID string
	kind      string
	interval  time.Duration
	active    atomic.Bool   // there was activity that no delivered row covers yet
	quiet     atomic.Bool   // no row is due at an interval's end; the next activity posts at once
	kick      chan struct{} // capacity 1; observe wakes a quiet run through it
}

// newActivityReport returns a quiet report: no row is due yet, so the first
// activity posts one at once.
func newActivityReport(reporter ActivityReporter, sessionID, kind string, interval time.Duration) *activityReport {
	a := &activityReport{
		reporter:  reporter,
		sessionID: sessionID,
		kind:      kind,
		interval:  interval,
		kick:      make(chan struct{}, 1),
	}
	a.quiet.Store(true)
	return a
}

// observe marks activity. A tunnel's forwarding path calls it for every chunk,
// and a stream for every message of its viewer, so it never blocks: it costs two
// atomic operations, and a kick only while the report is quiet. A full kick
// channel already holds the wake-up this activity needs.
func (a *activityReport) observe() {
	a.active.Store(true)
	if a.quiet.Load() {
		select {
		case a.kick <- struct{}{}:
		default:
		}
	}
}

// run posts the session's rows until ctx is done, or until the control plane
// answers that the session is no longer live. The rows are posted on the
// session's own goroutine, so a slow post delays only this session's next row.
//
// observe and run hand the activity over through active and quiet alone, and the
// order of their atomic operations is what keeps it from being lost between
// them. observe stores active before it reads quiet; run, going quiet, stores
// quiet before it reads active a second time. So activity either is seen by that
// second read, or sees quiet true and kicks.
func (a *activityReport) run(ctx context.Context, logger *slog.Logger) {
	var (
		due    <-chan time.Time // nil while quiet
		warned bool             // a 400 was already warned about
	)
	for {
		var kick <-chan struct{}
		if due == nil {
			kick = a.kick // a kick is only read while quiet, so it can never post early
		}
		select {
		case <-ctx.Done():
			return
		case <-kick:
			if !a.active.Load() {
				continue // a kick left over from an earlier quiet spell
			}
			a.quiet.Store(false)
		case <-due:
			if !a.active.Load() {
				a.quiet.Store(true)
				if !a.active.Load() { // activity that still saw quiet false did not kick
					due = nil
					continue
				}
				a.quiet.Store(false)
			}
		}
		a.active.Store(false)
		due = time.After(a.interval) // measured from the post's start
		postCtx, cancel := context.WithTimeout(ctx, sessionActiveReportTimeout)
		err := a.reporter.ReportSessionActive(postCtx, a.sessionID, a.kind)
		cancel()

		switch {
		case err == nil:
			logger.Debug("session_active row recorded")
		case ctx.Err() != nil:
			// The session closed during the post, so the error says nothing
			// about the row.
			return
		case api.IsSessionRevokedOrExpired(err):
			// quiet stays false, so observe never kicks a run that has returned.
			logger.Info("session no longer live server-side; stopping its activity reports", "error", err)
			return
		case errors.Is(err, api.ErrBadRequest):
			// The row's bytes are a constant, so re-sending them draws the same
			// 400, and active is not restored. Later activity still posts, because
			// a control plane rolled forward mid-session accepts the next row.
			if !warned {
				warned = true
				logger.Warn("control plane refused the session_active row; it revokes the session one idle timeout after it started", "error", err)
			}
		default:
			// Not recorded, so the end of the interval retries the row even if
			// the session went quiet meanwhile. A session with an idle window
			// ends the retries with its own idle close.
			a.active.Store(true)
			logger.Warn("session activity report failed; retrying at the end of the interval", "error", err)
		}
	}
}
