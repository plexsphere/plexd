package uplink

import (
	"context"
	"encoding/json"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// signaled reports whether ch holds a signal, and takes it.
func signaled(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func TestStatusTracker(t *testing.T) {
	tr := NewStatusTracker()
	if _, known := tr.Get(); known {
		t.Error("a new tracker holds a status")
	}
	bound := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	running := Status{State: "running", ListenPort: 8443, BoundAt: bound, Fingerprint: "fp"}

	tr.Set(Status{State: "stopped"})
	if !signaled(tr.Changed()) {
		t.Error("the first Set did not signal")
	}
	tr.Set(Status{State: "stopped"})
	if signaled(tr.Changed()) {
		t.Error("an unchanged Set signaled")
	}
	tr.Set(running)
	tr.Set(Status{State: "running", ListenPort: 8443, BoundAt: bound.In(time.FixedZone("X", 3600)), Fingerprint: "fp"})
	if !signaled(tr.Changed()) || signaled(tr.Changed()) {
		t.Error("a change followed by the same instant in another zone did not signal exactly once")
	}
	if got, known := tr.Get(); !known || !got.equal(running) {
		t.Errorf("Get = %+v, %v, want %+v", got, known, running)
	}
	for _, s := range []Status{
		{State: "running", ListenPort: 9443, BoundAt: bound, Fingerprint: "fp"},
		{State: "running", ListenPort: 9443, BoundAt: bound.Add(time.Second), Fingerprint: "fp"},
		{State: "running", ListenPort: 9443, BoundAt: bound.Add(time.Second), Fingerprint: "fp2"},
		{State: "bind_failed", ListenPort: 9443},
	} {
		tr.Set(s)
		if !signaled(tr.Changed()) {
			t.Errorf("Set(%+v) did not signal", s)
		}
	}
	tr.notify()
	if !signaled(tr.Changed()) {
		t.Error("notify did not signal")
	}
}

type fakeTicker struct {
	c      chan time.Time
	mu     sync.Mutex
	resets int
}

func (f *fakeTicker) C() <-chan time.Time { return f.c }
func (f *fakeTicker) Reset(time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resets++
}
func (f *fakeTicker) Stop() {}

// sentReport is a report the fake client received.
type sentReport struct {
	req      api.UplinkStatusRequest
	deadline time.Time
}

// fakeStatusClient records each report and answers with err.
type fakeStatusClient struct {
	sent chan sentReport
	mu   sync.Mutex
	err  error
}

func (c *fakeStatusClient) ReportUplinkStatus(ctx context.Context, nodeID string, req api.UplinkStatusRequest) (*api.UplinkStatusResponse, error) {
	deadline, _ := ctx.Deadline()
	c.sent <- sentReport{req: req, deadline: deadline}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return nil, c.err
	}
	return &api.UplinkStatusResponse{}, nil
}

func (c *fakeStatusClient) setErr(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.err = err
}

type reporterHarness struct {
	t       *testing.T
	ts      *testServer
	tracker *StatusTracker
	client  *fakeStatusClient
	tick    *fakeTicker
	mu      sync.Mutex
	ifaces  []netInterface
	cancel  context.CancelFunc
	done    chan struct{}
}

var reporterNow = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

// startReporter runs a reporter for a server with consent and the
// interfaces ifaces, on a fake ticker and a clock fixed at reporterNow.
func startReporter(t *testing.T, consent bool, ifaces []netInterface) *reporterHarness {
	t.Helper()
	h := &reporterHarness{
		t:      t,
		client: &fakeStatusClient{sent: make(chan sentReport, 64)},
		tick:   &fakeTicker{c: make(chan time.Time)},
		ifaces: ifaces,
		done:   make(chan struct{}),
	}
	h.ts = newTestServer(t, ServerConfig{BaseURL: "https://api.example.com", Config: Config{Enabled: consent}}, func(s *Server) {
		s.interfaces = func() ([]netInterface, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.ifaces, nil
		}
	})
	h.tracker = h.ts.status
	h.ts.RefreshAddresses()
	signaled(h.tracker.Changed())
	r := NewStatusReporter(time.Minute, "node-1", h.client, h.tracker, h.ts.Server, h.ts.logger)
	r.now = func() time.Time { return reporterNow }
	r.newTicker = func(time.Duration) ticker { return h.tick }
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	go func() {
		defer close(h.done)
		_ = r.Run(ctx)
	}()
	t.Cleanup(h.stop)
	return h
}

func (h *reporterHarness) stop() {
	h.cancel()
	<-h.done
}

func (h *reporterHarness) setInterfaces(ifaces []netInterface) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ifaces = ifaces
}

// tickOnce delivers one tick; Run has taken it when tickOnce returns.
func (h *reporterHarness) tickOnce() {
	h.tick.c <- reporterNow
}

// expect waits for the next report and checks its body as JSON.
func (h *reporterHarness) expect(want string) sentReport {
	h.t.Helper()
	select {
	case s := <-h.client.sent:
		got, _ := json.Marshal(s.req)
		if string(got) != want {
			h.t.Errorf("report = %s, want %s", got, want)
		}
		return s
	case <-time.After(5 * time.Second):
		h.t.Fatalf("no report, want %s", want)
		return sentReport{}
	}
}

// expectNone checks that no report arrives within 100 ms.
func (h *reporterHarness) expectNone() {
	h.t.Helper()
	select {
	case s := <-h.client.sent:
		got, _ := json.Marshal(s.req)
		h.t.Errorf("report %s, want none", got)
	case <-time.After(100 * time.Millisecond):
	}
}

var eth0 = []netInterface{{name: "eth0", flags: net.FlagUp, addrs: addrs("192.0.2.10")}}

func TestStatusReporter_NothingBeforeTheHandlerRan(t *testing.T) {
	h := startReporter(t, true, eth0)
	h.tickOnce()
	h.expectNone()
	h.stop()
	h.expectNone()
}

func TestStatusReporter_NothingWithoutConsentOrRole(t *testing.T) {
	h := startReporter(t, false, eth0)
	h.tracker.Set(Status{State: api.UplinkStateStopped})
	h.expectNone()
	h.tickOnce()
	h.expectNone()
	h.stop()
	h.expectNone()
}

func TestStatusReporter_SendsOnChangeAndPerInterval(t *testing.T) {
	h := startReporter(t, true, eth0)
	bound := reporterNow.Add(-42 * time.Second)
	running := Status{State: api.UplinkStateRunning, ListenPort: 8443, BoundAt: bound, Fingerprint: "FP1"}
	h.tracker.Set(running)
	h.expect(`{"state":"running","listen_port":8443,"bound_seconds":42,"fingerprint":"FP1","addresses":["192.0.2.10"]}`)
	h.tickOnce()
	h.expect(`{"state":"running","listen_port":8443,"bound_seconds":42,"fingerprint":"FP1","addresses":["192.0.2.10"]}`)

	running.ListenPort = 9443
	h.tracker.Set(running)
	h.expect(`{"state":"running","listen_port":9443,"bound_seconds":42,"fingerprint":"FP1","addresses":["192.0.2.10"]}`)
	running.Fingerprint = "FP2"
	h.tracker.Set(running)
	h.expect(`{"state":"running","listen_port":9443,"bound_seconds":42,"fingerprint":"FP2","addresses":["192.0.2.10"]}`)

	// An address change that Apply or a refresh finds is sent at once.
	h.setInterfaces([]netInterface{{name: "eth0", flags: net.FlagUp, addrs: addrs("192.0.2.10", "2001:db8::10")}})
	h.ts.RefreshAddresses()
	h.expect(`{"state":"running","listen_port":9443,"bound_seconds":42,"fingerprint":"FP2","addresses":["192.0.2.10","2001:db8::10"]}`)
	// One a tick's own scan finds goes out with that tick, once.
	h.setInterfaces(eth0)
	h.tickOnce()
	h.expect(`{"state":"running","listen_port":9443,"bound_seconds":42,"fingerprint":"FP2","addresses":["192.0.2.10"]}`)
	h.expectNone()

	h.tracker.Set(Status{State: api.UplinkStateBindFailed, ListenPort: 9443})
	h.expect(`{"state":"bind_failed","listen_port":9443}`)
	h.tracker.Set(Status{State: api.UplinkStateStopped})
	h.expect(`{"state":"stopped"}`)
	h.tickOnce()
	h.expect(`{"state":"stopped"}`)
	h.tracker.Set(Status{State: api.UplinkStateStopped})
	h.expectNone()

	h.tick.mu.Lock()
	resets := h.tick.resets
	h.tick.mu.Unlock()
	if resets != 6 {
		t.Errorf("ticker resets = %d, want one per change", resets)
	}
	if n := len(h.ts.logs.records(t, "uplink status: reported")); n != 7 {
		t.Errorf("reported lines = %d, want one per changed body", n)
	}
}

func TestStatusReporter_RunningWithoutAnAddress(t *testing.T) {
	h := startReporter(t, true, nil)
	h.tracker.Set(Status{State: api.UplinkStateRunning, ListenPort: 8443, BoundAt: reporterNow, Fingerprint: "FP"})
	h.expect(`{"state":"stopped"}`)
	h.tickOnce()
	h.expect(`{"state":"stopped"}`)
	const msg = "uplink: no address to report, reporting stopped"
	if w := h.ts.logs.records(t, msg); len(w) != 1 || w[0]["level"] != "WARN" {
		t.Errorf("warnings = %v, want one Warn", w)
	}
	h.setInterfaces(eth0)
	h.tickOnce()
	h.expect(`{"state":"running","listen_port":8443,"bound_seconds":0,"fingerprint":"FP","addresses":["192.0.2.10"]}`)
	h.setInterfaces(nil)
	h.tickOnce()
	h.expect(`{"state":"stopped"}`)
	if n := len(h.ts.logs.records(t, msg)); n != 2 {
		t.Errorf("warnings = %d after the address came and went, want 2", n)
	}
}

func TestStatusReporter_WithdrawnWithoutConsent(t *testing.T) {
	h := startReporter(t, false, eth0)
	h.tracker.Set(Status{State: api.UplinkStateNotConsented})
	h.expect(`{"state":"not_consented"}`)
	h.tickOnce()
	h.expect(`{"state":"not_consented"}`)
	h.tracker.Set(Status{State: api.UplinkStateStopped})
	h.expect(`{"state":"stopped"}`)
	h.tickOnce()
	h.expectNone()
}

func TestStatusReporter_Refusals(t *testing.T) {
	t.Run("not served", func(t *testing.T) {
		h := startReporter(t, true, eth0)
		h.client.setErr(&api.APIError{StatusCode: 404, Code: "not_found"})
		h.tracker.Set(Status{State: api.UplinkStateStopped})
		h.expect(`{"state":"stopped"}`)
		h.tickOnce()
		h.expect(`{"state":"stopped"}`)
		const msg = "uplink status: control plane does not accept uplink status reports, retrying every interval"
		if r := h.ts.logs.records(t, msg); len(r) != 1 || r[0]["level"] != "INFO" {
			t.Errorf("records = %v, want one Info", r)
		}
		// No report was accepted, so shutdown sends nothing.
		h.stop()
		h.expectNone()
	})

	t.Run("node gone", func(t *testing.T) {
		h := startReporter(t, true, eth0)
		h.client.setErr(&api.APIError{StatusCode: 404, Code: "uplink_status_node_gone"})
		h.tracker.Set(Status{State: api.UplinkStateStopped})
		h.expect(`{"state":"stopped"}`)
		h.tickOnce()
		h.expect(`{"state":"stopped"}`)
		if r := waitRecords(t, h.ts.logs, "uplink status: rejected, this node was removed", 2); len(r) != 2 || r[0]["level"] != "WARN" {
			t.Errorf("records = %v, want a Warn per send", r)
		}
	})
}

func TestStatusReporter_Shutdown(t *testing.T) {
	h := startReporter(t, true, eth0)
	h.tracker.Set(Status{State: api.UplinkStateRunning, ListenPort: 8443, BoundAt: reporterNow, Fingerprint: "FP"})
	h.expect(`{"state":"running","listen_port":8443,"bound_seconds":0,"fingerprint":"FP","addresses":["192.0.2.10"]}`)
	h.stop()
	returned := time.Now()
	s := h.expect(`{"state":"stopped"}`)
	// The report was sent before Run returned, under a 5 s bound.
	if s.deadline.IsZero() || s.deadline.After(returned.Add(5*time.Second)) {
		t.Errorf("shutdown deadline = %v, want at most 5s after the send", s.deadline)
	}
	if r := h.ts.logs.records(t, "uplink status: reported stopped at shutdown"); len(r) != 1 {
		t.Errorf("records = %v, want one", r)
	}
}
