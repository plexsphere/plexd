package agentsettings

import (
	"log/slog"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// TestReportCadence covers the cadence of the report with the manager and
// the reporter wired as runAgent wires them: the manager's Notify is the
// reporter's, and the reporter reads the manager's report. The reporter
// sends one report after Restore, one after a pull with a new revision,
// one after a pull whose state changes under the same revision, and none
// after a pull that changes nothing, although the manager notifies after
// every pull.
//
// The state change under the same revision is a password fetch that fails
// with another answer for the same block. The revision is the hash of the
// block, so a delivered value cannot change under it, but the outcome of
// the fetch can.
func TestReportCadence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var rep *Reporter
		h := newHarness(t, func(o *Options) {
			count := o.Notify
			o.Notify = func() {
				count()
				rep.Notify()
			}
		})
		client := &reporterFakeClient{}
		logs := &reporterLogHandler{}
		rep = NewReporter(mgrNodeID, client, h.m, slog.New(logs))

		// sent checks that the reporter sent want reports so far, the last
		// one being the manager's report as it stands.
		sent := func(want int, when string) api.AgentSettingsStatusRequest {
			t.Helper()
			reporterWantCalls(t, client, want, when)
			got := client.recorded()[want-1]
			if r := h.m.Report(); !reporterEqual(got, r) {
				t.Fatalf("report sent %s:\n got %s\nwant the manager's %s", when, mustJSON(t, got), mustJSON(t, r))
			}
			return got
		}

		// The edge after Restore: runAgent restores before it starts the
		// reporter, so the Notify of Restore waits for Run.
		h.m.Restore()
		reporterStart(t, rep)
		stop := startRun(t, h.m)
		defer stop()
		first := sent(1, "after Restore")
		if first.Revision != nil {
			t.Errorf("revision after Restore without a file = %q, want none", *first.Revision)
		}
		h.wantEntry(KeyProxy, SourceDefault, StateNotDelivered, "-", "")

		// The edge of a new revision: the fetch answers 503, so the proxy
		// is failed and the log level applied.
		block := blk(revA, `"log_level":"debug",`+proxyMember(proxyOne, pwFirst))
		h.fetcher.respond = func(string) ([]byte, error) {
			return nil, &api.APIError{StatusCode: http.StatusServiceUnavailable, Code: "proxy_password_unavailable"}
		}
		h.observe(block)
		second := sent(2, "after a pull with a new revision")
		if second.Revision == nil || *second.Revision != revA {
			t.Fatalf("revision of the second report = %v, want %s", second.Revision, revA)
		}
		h.wantEntry(KeyLogLevel, SourceControlPlane, StateApplied, "debug", "")
		h.wantEntry(KeyProxy, SourceDefault, StateFailed, "-", "proxy password fetch failed")

		// The edge of a state change under the same revision: the same
		// block, and the fetch now answers 404.
		h.fetcher.respond = func(string) ([]byte, error) {
			return nil, &api.APIError{StatusCode: http.StatusNotFound, Code: "proxy_password_not_found"}
		}
		h.observe(block)
		third := sent(3, "after a pull whose state changed under the same revision")
		if third.Revision == nil || *third.Revision != revA {
			t.Fatalf("revision of the third report = %v, want the same %s", third.Revision, revA)
		}
		h.wantEntry(KeyProxy, SourceDefault, StateFailed, "-", "proxy password not found")

		// The edge of an unchanged pull: the same block with the same
		// answer, and a pull without the member. The manager notifies
		// after each, and the reporter sends nothing, neither at once nor
		// later.
		notifies := h.notifies.Load()
		h.observe(block)
		reporterWantCalls(t, client, 3, "after an unchanged pull")
		h.observe("")
		reporterWantCalls(t, client, 3, "after a pull without the agent_settings member")
		if n := h.notifies.Load() - notifies; n != 2 {
			t.Errorf("Notify calls over the two unchanged pulls = %d, want 2", n)
		}
		time.Sleep(10 * reportRetryInterval)
		reporterWantCalls(t, client, 3, "ten retry intervals after the unchanged pulls")

		h.wantFetches(pwFirst, pwFirst, pwFirst)
		if recs := logs.all(); len(recs) != 0 {
			t.Errorf("reporter log lines = %+v, want none when every report is accepted", recs)
		}
	})
}
