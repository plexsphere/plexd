package agentsettings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

var _ ReportClient = (*api.ControlPlane)(nil)

const reporterTestNodeID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1"

// reporterTestChoice is the uplink choice of reporterTestReport, a value the
// log must never carry.
const reporterTestChoice = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c2"

// reporterTestDetail is the rolled_back detail of reporterTestReport, a
// detail the log must never carry.
const reporterTestDetail = "no state pull succeeded within 2m0s"

func reporterStr(s string) *string { return &s }

// reporterTestReport returns a report with an entry for each key of the
// catalog, a value on most and a detail on one.
func reporterTestReport() api.AgentSettingsStatusRequest {
	return api.AgentSettingsStatusRequest{
		Revision: reporterStr(strings.Repeat("3f1c", 16)),
		Accepts:  true,
		Settings: []api.AgentSettingReportEntry{
			{Key: KeyLogLevel, Source: "control_plane", State: "applied", Value: reporterStr("debug")},
			{Key: KeyHeartbeatInterval, Source: "default", State: "not_delivered", Value: reporterStr("30s")},
			{Key: KeyReconcileInterval, Source: "local", State: "not_delivered", Value: reporterStr("15s")},
			{Key: KeyProxy, Source: "local", State: "rolled_back", Detail: reporterTestDetail},
			{Key: KeyUplinkChoice, Source: "control_plane", State: "applied", Value: reporterStr(reporterTestChoice)},
			{Key: KeyDiscoveryEnabled, Source: "local", State: "not_delivered", Value: reporterStr("false")},
			{Key: KeySTUNServers, Source: "default", State: "not_delivered", Value: reporterStr(builtinSTUNServers)},
			{Key: KeyNTPServers, Source: "default", State: "not_delivered"},
		},
	}
}

// reporterFakeSource is a ReportSource whose report the test sets. Report
// returns the held request itself, sharing its Settings, as a source that
// keeps one slice would.
type reporterFakeSource struct {
	mu  sync.Mutex
	req api.AgentSettingsStatusRequest
}

func (s *reporterFakeSource) Report() api.AgentSettingsStatusRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.req
}

func (s *reporterFakeSource) set(req api.AgentSettingsStatusRequest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.req = req
}

// update changes the held request in place.
func (s *reporterFakeSource) update(fn func(req *api.AgentSettingsStatusRequest)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.req)
}

// reporterFakeClient records every report as it went on the wire and
// answers each with err, a receipt when err is nil.
type reporterFakeClient struct {
	mu      sync.Mutex
	nodeIDs []string
	sent    []api.AgentSettingsStatusRequest
	err     error
	// block makes a call wait for the end of its context, as a control
	// plane that never answers does.
	block bool
	// gate, when set, holds a call open until the test closes it.
	gate chan struct{}
}

func (c *reporterFakeClient) ReportAgentSettingsStatus(ctx context.Context, nodeID string, req api.AgentSettingsStatusRequest) (*api.AgentSettingsStatusResponse, error) {
	// A round trip through JSON keeps the report as sent, whatever the
	// source changes later.
	data, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	var sent api.AgentSettingsStatusRequest
	if err := json.Unmarshal(data, &sent); err != nil {
		return nil, err
	}

	c.mu.Lock()
	c.nodeIDs = append(c.nodeIDs, nodeID)
	c.sent = append(c.sent, sent)
	answer, block, gate := c.err, c.block, c.gate
	c.mu.Unlock()

	if block {
		<-ctx.Done()
		return nil, fmt.Errorf("api: request: %w", ctx.Err())
	}
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, fmt.Errorf("api: request: %w", ctx.Err())
		}
	}
	if answer != nil {
		return nil, answer
	}
	return &api.AgentSettingsStatusResponse{AcceptedAt: time.Now()}, nil
}

func (c *reporterFakeClient) setErr(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.err = err
}

func (c *reporterFakeClient) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.sent)
}

func (c *reporterFakeClient) recorded() []api.AgentSettingsStatusRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]api.AgentSettingsStatusRequest(nil), c.sent...)
}

// reporterLogRecord is one log line: its level, message and attributes as
// text.
type reporterLogRecord struct {
	level slog.Level
	msg   string
	attrs map[string]string
}

// reporterLogHandler keeps every record the reporter logs.
type reporterLogHandler struct {
	mu      sync.Mutex
	records []reporterLogRecord
}

func (h *reporterLogHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *reporterLogHandler) Handle(_ context.Context, rec slog.Record) error {
	attrs := map[string]string{}
	rec.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.String()
		return true
	})
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, reporterLogRecord{level: rec.Level, msg: rec.Message, attrs: attrs})
	return nil
}

func (h *reporterLogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h *reporterLogHandler) WithGroup(string) slog.Handler { return h }

func (h *reporterLogHandler) all() []reporterLogRecord {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]reporterLogRecord(nil), h.records...)
}

// matching returns the records of level with message msg.
func (h *reporterLogHandler) matching(level slog.Level, msg string) []reporterLogRecord {
	var out []reporterLogRecord
	for _, rec := range h.all() {
		if rec.level == level && rec.msg == msg {
			out = append(out, rec)
		}
	}
	return out
}

// reporterAssertNoEntryData fails the test when a log line carries a value
// or a detail of an entry of one of reqs.
func reporterAssertNoEntryData(t *testing.T, logs *reporterLogHandler, reqs ...api.AgentSettingsStatusRequest) {
	t.Helper()
	var secrets []string
	for _, req := range reqs {
		for _, e := range req.Settings {
			if e.Value != nil {
				secrets = append(secrets, *e.Value)
			}
			if e.Detail != "" {
				secrets = append(secrets, e.Detail)
			}
		}
	}
	for _, rec := range logs.all() {
		texts := []string{rec.msg}
		for _, v := range rec.attrs {
			texts = append(texts, v)
		}
		for _, text := range texts {
			for _, s := range secrets {
				if strings.Contains(text, s) {
					t.Errorf("log line %q carries the entry data %q in %q", rec.msg, s, text)
				}
			}
		}
	}
}

// reporterNew returns a reporter of a source that holds
// reporterTestReport, a client that accepts every report, and the handler
// of its log.
func reporterNew() (*Reporter, *reporterFakeSource, *reporterFakeClient, *reporterLogHandler) {
	src := &reporterFakeSource{req: reporterTestReport()}
	client := &reporterFakeClient{}
	logs := &reporterLogHandler{}
	return NewReporter(reporterTestNodeID, client, src, slog.New(logs)), src, client, logs
}

// reporterStart runs r until the returned stop is called, or the test ends.
// stop cancels Run and fails the test unless Run returns nil.
func reporterStart(t *testing.T, r *Reporter) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("Run() = %v, want nil", err)
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

// reporterWantCalls waits for the bubble to settle and fails the test unless
// the client was called want times.
func reporterWantCalls(t *testing.T, client *reporterFakeClient, want int, when string) {
	t.Helper()
	synctest.Wait()
	if got := client.calls(); got != want {
		t.Fatalf("sends %s = %d, want %d", when, got, want)
	}
}

// TestReporter_NotifyBeforeRunIsNotLost covers a Notify that comes before
// Run starts, as the manager's Notify after Restore does: Run takes it and
// sends the report once, and three calls collapse into one send.
func TestReporter_NotifyBeforeRunIsNotLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, client, logs := reporterNew()
		r.Notify()
		r.Notify()
		r.Notify()
		reporterStart(t, r)
		reporterWantCalls(t, client, 1, "after three Notify calls before Run")

		if client.nodeIDs[0] != reporterTestNodeID {
			t.Errorf("node id = %q, want %q", client.nodeIDs[0], reporterTestNodeID)
		}
		if got := client.recorded()[0]; !reporterEqual(got, reporterTestReport()) {
			t.Errorf("sent %+v, want the source's report %+v", got, reporterTestReport())
		}
		if recs := logs.all(); len(recs) != 0 {
			t.Errorf("log lines = %+v, want none for an accepted report", recs)
		}
	})
}

// TestReporter_SendsNothingWithoutNotify covers the cadence's trigger: Run
// sends nothing on its own, however long it runs, and sends on the first
// Notify.
func TestReporter_SendsNothingWithoutNotify(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, client, _ := reporterNew()
		reporterStart(t, r)

		time.Sleep(10 * reportRetryInterval)
		reporterWantCalls(t, client, 0, "before any Notify")

		r.Notify()
		reporterWantCalls(t, client, 1, "after the first Notify")
	})
}

// TestReporter_UnchangedReportIsNotSentAgain covers the comparison with the
// accepted report: a Notify whose report equals it sends nothing, neither
// at once nor later.
func TestReporter_UnchangedReportIsNotSentAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, src, client, _ := reporterNew()
		reporterStart(t, r)
		r.Notify()
		reporterWantCalls(t, client, 1, "after the first Notify")

		// An equal report built anew, not the same memory, is unchanged too.
		src.set(reporterTestReport())
		r.Notify()
		reporterWantCalls(t, client, 1, "after a Notify with the accepted report")
		time.Sleep(5 * reportRetryInterval)
		r.Notify()
		reporterWantCalls(t, client, 1, "five retry intervals and another Notify later")
	})
}

// TestReporter_ChangedReportIsSent covers each part of the report the
// comparison includes: a change of any of them, under the same revision
// too, is sent on the next Notify.
func TestReporter_ChangedReportIsSent(t *testing.T) {
	tests := []struct {
		name   string
		change func(req *api.AgentSettingsStatusRequest)
	}{
		{"revision", func(req *api.AgentSettingsStatusRequest) {
			req.Revision = reporterStr(strings.Repeat("e48b", 16))
		}},
		{"revision of a first block", func(req *api.AgentSettingsStatusRequest) {
			req.Revision = nil
		}},
		{"accepts", func(req *api.AgentSettingsStatusRequest) {
			req.Accepts = false
		}},
		{"state", func(req *api.AgentSettingsStatusRequest) {
			req.Settings[0].State = "invalid"
			req.Settings[0].Detail = "not a log level"
		}},
		{"source", func(req *api.AgentSettingsStatusRequest) {
			req.Settings[1].Source = "local"
		}},
		{"value", func(req *api.AgentSettingsStatusRequest) {
			req.Settings[1].Value = reporterStr("1m0s")
		}},
		{"value left out", func(req *api.AgentSettingsStatusRequest) {
			req.Settings[4].Value = nil
		}},
		{"detail", func(req *api.AgentSettingsStatusRequest) {
			req.Settings[3].Detail = "no state pull succeeded within 30s"
		}},
		{"entry dropped", func(req *api.AgentSettingsStatusRequest) {
			req.Settings = req.Settings[:5]
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, src, client, _ := reporterNew()
				reporterStart(t, r)
				r.Notify()
				reporterWantCalls(t, client, 1, "after the first Notify")

				changed := reporterTestReport()
				tt.change(&changed)
				src.set(changed)
				r.Notify()
				reporterWantCalls(t, client, 2, "after a Notify with the changed report")
				if got := client.recorded()[1]; !reporterEqual(got, changed) {
					t.Errorf("sent %+v, want the changed report %+v", got, changed)
				}

				r.Notify()
				reporterWantCalls(t, client, 2, "after a Notify with the changed report accepted")
			})
		})
	}
}

// TestReporter_SourceChangingItsEntriesInPlaceIsSent covers a source that
// changes an entry of the slice it returned before: the reporter keeps its
// own copy of the accepted report, so the change is seen and sent.
func TestReporter_SourceChangingItsEntriesInPlaceIsSent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, src, client, _ := reporterNew()
		reporterStart(t, r)
		r.Notify()
		reporterWantCalls(t, client, 1, "after the first Notify")

		src.update(func(req *api.AgentSettingsStatusRequest) {
			req.Settings[0].State = "pinned"
			req.Settings[0].Source = "local"
			*req.Settings[1].Value = "45s"
		})
		r.Notify()
		reporterWantCalls(t, client, 2, "after an in-place change and a Notify")
		got := client.recorded()[1]
		if got.Settings[0].State != "pinned" || *got.Settings[1].Value != "45s" {
			t.Errorf("sent %+v, want the changed entries", got.Settings[:2])
		}
	})
}

// TestReporter_FailedSendIsRetried covers the errors that are neither a 400,
// a not-served answer nor a refused credential: each is retried one
// reportRetryInterval after the last attempt and at the next Notify, the
// Warn is logged once across the retries, and a success ends them. The next
// failure after a success starts a new run with a new Warn.
func TestReporter_FailedSendIsRetried(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{"network error", fmt.Errorf("api: request: %w", errors.New("dial tcp 192.0.2.1:443: connect: connection refused"))},
		{"server error", &api.APIError{StatusCode: 503, Code: "internal", Message: "datastore unavailable"}},
		{"node gone", &api.APIError{StatusCode: 404, Code: "agent_settings_status_node_gone", Message: "node removed"}},
		{"forbidden", &api.APIError{StatusCode: 403, Code: "node_id_mismatch", Message: "node id mismatch"}},
		{"deadline", fmt.Errorf("api: request: %w", context.DeadlineExceeded)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, src, client, logs := reporterNew()
				client.setErr(tt.err)
				reporterStart(t, r)

				r.Notify()
				reporterWantCalls(t, client, 1, "after the first Notify")
				time.Sleep(reportRetryInterval - time.Second)
				reporterWantCalls(t, client, 1, "a second before the retry")
				time.Sleep(time.Second)
				reporterWantCalls(t, client, 2, "one retry interval after the failure")

				time.Sleep(10 * time.Second)
				r.Notify()
				reporterWantCalls(t, client, 3, "at the next Notify")
				time.Sleep(reportRetryInterval - time.Second)
				reporterWantCalls(t, client, 3, "a second before the retry after the Notify")
				time.Sleep(time.Second)
				reporterWantCalls(t, client, 4, "one retry interval after the Notify")

				warns := logs.matching(slog.LevelWarn, "agent settings report not sent")
				if len(warns) != 1 {
					t.Fatalf("Warn lines across four failures = %d, want 1", len(warns))
				}
				if got := warns[0].attrs["error"]; got != tt.err.Error() {
					t.Errorf("Warn error = %q, want %q", got, tt.err.Error())
				}

				client.setErr(nil)
				time.Sleep(reportRetryInterval)
				reporterWantCalls(t, client, 5, "at the retry that succeeds")
				time.Sleep(5 * reportRetryInterval)
				r.Notify()
				reporterWantCalls(t, client, 5, "after the success")

				client.setErr(tt.err)
				changed := reporterTestReport()
				changed.Settings[0].Value = reporterStr("warn")
				src.set(changed)
				r.Notify()
				reporterWantCalls(t, client, 6, "after a changed report")
				if got := len(logs.matching(slog.LevelWarn, "agent settings report not sent")); got != 2 {
					t.Errorf("Warn lines after a success and a new failure = %d, want 2", got)
				}
				if got := len(logs.all()); got != 2 {
					t.Errorf("log lines = %+v, want the two Warn lines only", logs.all())
				}
				reporterAssertNoEntryData(t, logs, reporterTestReport(), changed)
			})
		})
	}
}

// TestReporter_BadRequestIsNotResentUntilTheReportChanges covers a 400: the
// Warn carries the control plane's code and detail, the refused report is
// sent neither on the retry timer nor on a Notify while it stays, and a
// different report is sent at once, the refused one again too once another
// came between.
func TestReporter_BadRequestIsNotResentUntilTheReportChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, src, client, logs := reporterNew()
		refusal := &api.APIError{StatusCode: 400, Code: "invalid_agent_settings_status", Message: "settings[3].detail"}
		client.setErr(refusal)
		reporterStart(t, r)

		r.Notify()
		reporterWantCalls(t, client, 1, "after the first Notify")
		warns := logs.matching(slog.LevelWarn, "agent settings report refused")
		if len(warns) != 1 {
			t.Fatalf("refused Warn lines = %d, want 1", len(warns))
		}
		if warns[0].attrs["code"] != "invalid_agent_settings_status" || warns[0].attrs["detail"] != "settings[3].detail" {
			t.Errorf("refused Warn attributes = %v, want the code and detail of the 400", warns[0].attrs)
		}

		time.Sleep(5 * reportRetryInterval)
		reporterWantCalls(t, client, 1, "five retry intervals after the 400")
		r.Notify()
		reporterWantCalls(t, client, 1, "at a Notify with the refused report")

		changed := reporterTestReport()
		changed.Settings[3].Detail = "no state pull succeeded within 30s"
		src.set(changed)
		r.Notify()
		reporterWantCalls(t, client, 2, "at a Notify with a changed report")
		if got := len(logs.matching(slog.LevelWarn, "agent settings report refused")); got != 2 {
			t.Errorf("refused Warn lines after a second refusal = %d, want 2", got)
		}

		client.setErr(nil)
		src.set(reporterTestReport())
		r.Notify()
		reporterWantCalls(t, client, 3, "at a Notify with the first refused report back")
		r.Notify()
		reporterWantCalls(t, client, 3, "after it was accepted")

		// The second refused report came back after an accepted one: the
		// report changed since its refusal, so it is sent.
		src.set(changed)
		r.Notify()
		reporterWantCalls(t, client, 4, "at a Notify with the second refused report back")
		if got := client.recorded()[3]; !reporterEqual(got, changed) {
			t.Errorf("fourth send = %+v, want the second refused report %+v", got, changed)
		}
		if got := len(logs.all()); got != 2 {
			t.Errorf("log lines = %+v, want the two refused Warn lines only", logs.all())
		}
		reporterAssertNoEntryData(t, logs, reporterTestReport(), changed)
	})
}

// TestReporter_NotServedLogsOnceAndRetriesOnlyOnNotify covers a control
// plane that does not serve the report: the Info line is logged once until
// a send succeeds, no timer retries the send, and each Notify does.
func TestReporter_NotServedLogsOnceAndRetriesOnlyOnNotify(t *testing.T) {
	tests := []struct {
		name string
		err  *api.APIError
	}{
		{"404 without a code", &api.APIError{StatusCode: 404, Message: "404 page not found"}},
		{"404 of another operation", &api.APIError{StatusCode: 404, Code: "route_not_found", Message: "no route"}},
		{"501 not provisioned", &api.APIError{StatusCode: 501, Code: "agent_settings_status_not_provisioned", Message: "not provisioned"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, src, client, logs := reporterNew()
				client.setErr(tt.err)
				reporterStart(t, r)

				r.Notify()
				reporterWantCalls(t, client, 1, "after the first Notify")
				infos := logs.matching(slog.LevelInfo, "control plane does not serve the agent settings report")
				if len(infos) != 1 {
					t.Fatalf("not-served Info lines = %d, want 1", len(infos))
				}
				if infos[0].attrs["status"] != fmt.Sprint(tt.err.StatusCode) || infos[0].attrs["code"] != tt.err.Code {
					t.Errorf("not-served Info attributes = %v, want status %d and code %q", infos[0].attrs, tt.err.StatusCode, tt.err.Code)
				}

				time.Sleep(5 * reportRetryInterval)
				reporterWantCalls(t, client, 1, "five retry intervals after the answer")
				r.Notify()
				reporterWantCalls(t, client, 2, "at the next Notify")
				if got := len(logs.matching(slog.LevelInfo, "control plane does not serve the agent settings report")); got != 1 {
					t.Errorf("not-served Info lines after the second answer = %d, want 1", got)
				}

				client.setErr(nil)
				r.Notify()
				reporterWantCalls(t, client, 3, "at the Notify that succeeds")

				client.setErr(tt.err)
				changed := reporterTestReport()
				changed.Accepts = false
				src.set(changed)
				r.Notify()
				reporterWantCalls(t, client, 4, "after a changed report")
				if got := len(logs.matching(slog.LevelInfo, "control plane does not serve the agent settings report")); got != 2 {
					t.Errorf("not-served Info lines after a success and a new answer = %d, want 2", got)
				}
				if got := len(logs.all()); got != 2 {
					t.Errorf("log lines = %+v, want the two Info lines only", logs.all())
				}
				reporterAssertNoEntryData(t, logs, reporterTestReport(), changed)
			})
		})
	}
}

// TestReporter_RefusalOrNotServedStopsTheRetryTimer covers a 400 or a
// not-served answer to a send while a retry is due: on the retry timer, and
// on a Notify that comes before the timer fires. The timer the failure
// armed is stopped, so the send is not repeated on it.
func TestReporter_RefusalOrNotServedStopsTheRetryTimer(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{"400", &api.APIError{StatusCode: 400, Code: "malformed_agent_settings_status", Message: "malformed"}},
		{"not served", &api.APIError{StatusCode: 404, Message: "404 page not found"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, src, client, _ := reporterNew()
				client.setErr(&api.APIError{StatusCode: 502, Message: "bad gateway"})
				reporterStart(t, r)

				r.Notify()
				reporterWantCalls(t, client, 1, "after the first Notify")
				client.setErr(tt.err)
				time.Sleep(reportRetryInterval)
				reporterWantCalls(t, client, 2, "at the retry")
				time.Sleep(5 * reportRetryInterval)
				reporterWantCalls(t, client, 2, "five retry intervals after the answer on the timer")

				changed := reporterTestReport()
				changed.Settings[0].Value = reporterStr("error")
				src.set(changed)
				client.setErr(&api.APIError{StatusCode: 502, Message: "bad gateway"})
				r.Notify()
				reporterWantCalls(t, client, 3, "after a changed report fails")
				time.Sleep(10 * time.Second)
				client.setErr(tt.err)
				r.Notify()
				reporterWantCalls(t, client, 4, "at a Notify before the retry is due")
				time.Sleep(5 * reportRetryInterval)
				reporterWantCalls(t, client, 4, "five retry intervals after the answer on a Notify")
			})
		})
	}
}

// TestReporter_CredentialRefusedIsRetriedSilently covers a refused
// credential: the send is retried on the timer and at the next Notify, and
// nothing is logged, because the heartbeat names the refusal.
func TestReporter_CredentialRefusedIsRetriedSilently(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, client, logs := reporterNew()
		client.setErr(api.ErrCredentialRefused)
		reporterStart(t, r)

		r.Notify()
		reporterWantCalls(t, client, 1, "after the first Notify")
		time.Sleep(reportRetryInterval)
		reporterWantCalls(t, client, 2, "one retry interval after the refusal")
		time.Sleep(5 * time.Second)
		r.Notify()
		reporterWantCalls(t, client, 3, "at the next Notify")
		time.Sleep(reportRetryInterval)
		reporterWantCalls(t, client, 4, "one retry interval after the Notify")

		client.setErr(nil)
		time.Sleep(reportRetryInterval)
		reporterWantCalls(t, client, 5, "at the retry that succeeds")
		time.Sleep(5 * reportRetryInterval)
		reporterWantCalls(t, client, 5, "after the success")
		if recs := logs.all(); len(recs) != 0 {
			t.Errorf("log lines = %+v, want none for a refused credential", recs)
		}
	})
}

// TestReporter_RunReturnsWhenTheContextEndsDuringABlockingSend covers the
// shutdown: a send that never gets an answer ends with Run's context, Run
// returns nil at once, and the ended send is not logged as a failure.
func TestReporter_RunReturnsWhenTheContextEndsDuringABlockingSend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, client, logs := reporterNew()
		client.block = true
		stop := reporterStart(t, r)

		r.Notify()
		reporterWantCalls(t, client, 1, "after the first Notify")
		start := time.Now()
		stop()
		if waited := time.Since(start); waited != 0 {
			t.Errorf("Run returned %s after the context ended, want at once", waited)
		}
		if recs := logs.all(); len(recs) != 0 {
			t.Errorf("log lines = %+v, want none for a send the shutdown ended", recs)
		}
	})
}

// TestReporter_NotifyDuringASendIsKept covers a Notify while a send is in
// flight: it is not lost, and Run sends the report the source holds then
// right after the first send returns.
func TestReporter_NotifyDuringASendIsKept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, src, client, _ := reporterNew()
		gate := make(chan struct{})
		client.gate = gate
		reporterStart(t, r)

		r.Notify()
		reporterWantCalls(t, client, 1, "while the first send is held")
		changed := reporterTestReport()
		changed.Settings[2].Value = reporterStr("1m0s")
		src.set(changed)
		r.Notify()
		reporterWantCalls(t, client, 1, "with the second Notify pending")

		close(gate)
		reporterWantCalls(t, client, 2, "after the first send returned")
		if got := client.recorded()[1]; !reporterEqual(got, changed) {
			t.Errorf("second send = %+v, want the report of the second Notify %+v", got, changed)
		}
	})
}

// TestReporter_Equal covers the comparison itself: equal content in other
// memory is equal, a nil and an empty Settings are equal because both go on
// the wire as an empty array, and a left-out value differs from an empty
// one.
func TestReporter_Equal(t *testing.T) {
	base := reporterTestReport()
	tests := []struct {
		name   string
		change func(req *api.AgentSettingsStatusRequest)
		want   bool
	}{
		{"same content", func(*api.AgentSettingsStatusRequest) {}, true},
		{"settings dropped", func(req *api.AgentSettingsStatusRequest) {
			req.Settings = nil
		}, false},
		{"revision left out", func(req *api.AgentSettingsStatusRequest) {
			req.Revision = nil
		}, false},
		{"empty revision", func(req *api.AgentSettingsStatusRequest) {
			req.Revision = reporterStr("")
		}, false},
		{"value left out and empty", func(req *api.AgentSettingsStatusRequest) {
			req.Settings[0].Value = reporterStr("")
		}, false},
		{"key", func(req *api.AgentSettingsStatusRequest) {
			req.Settings[0].Key = KeyHeartbeatInterval
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			changed := reporterTestReport()
			tt.change(&changed)
			if got := reporterEqual(base, changed); got != tt.want {
				t.Errorf("reporterEqual(base, changed) = %v, want %v", got, tt.want)
			}
			if got := reporterEqual(changed, base); got != tt.want {
				t.Errorf("reporterEqual(changed, base) = %v, want %v", got, tt.want)
			}
		})
	}

	empty := api.AgentSettingsStatusRequest{Settings: []api.AgentSettingReportEntry{}}
	if !reporterEqual(api.AgentSettingsStatusRequest{}, empty) {
		t.Error("reporterEqual(nil settings, empty settings) = false, want true")
	}
	if !reporterEqual(empty, api.AgentSettingsStatusRequest{}) {
		t.Error("reporterEqual(empty settings, nil settings) = false, want true")
	}
}
