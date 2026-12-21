package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// The composition root hands the reporter the control-plane client; this
// assertion keeps the seam satisfiable by it.
var _ DesktopRelayStatusClient = (*api.ControlPlane)(nil)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// fakeDesktopRelayStatusClient records every report it is handed as its JSON
// body, with the time the call began, and answers the n-th with errs[n] when
// that is set, and with a receipt at testAcceptedAt otherwise.
type fakeDesktopRelayStatusClient struct {
	mu      sync.Mutex
	nodeIDs []string
	bodies  []string
	at      []time.Time
	errs    []error

	// onCall, when set, runs inside the n-th call before it answers, so a
	// test can act while a send is in flight.
	onCall func(n int)
}

func (c *fakeDesktopRelayStatusClient) ReportDesktopRelayStatus(ctx context.Context, nodeID string, req api.DesktopRelayStatusRequest) (*api.DesktopRelayStatusResponse, error) {
	body, err := jsonOf(req)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	idx := len(c.bodies)
	c.nodeIDs = append(c.nodeIDs, nodeID)
	c.bodies = append(c.bodies, body)
	c.at = append(c.at, time.Now())
	if idx < len(c.errs) {
		err = c.errs[idx]
	}
	onCall := c.onCall
	c.mu.Unlock()

	if onCall != nil {
		onCall(idx)
	}
	switch {
	case errors.Is(err, errBlockUntilDone):
		<-ctx.Done()
		return nil, ctx.Err()
	case err != nil:
		return nil, err
	}
	return &api.DesktopRelayStatusResponse{AcceptedAt: testAcceptedAt}, nil
}

// jsonOf returns the JSON of v.
func jsonOf(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

func (c *fakeDesktopRelayStatusClient) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.bodies)
}

func (c *fakeDesktopRelayStatusClient) recorded() (bodies []string, at []time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.bodies), slices.Clone(c.at)
}

// startDesktopRelayStatusReporter runs r.Run in a goroutine and returns a
// stop function that cancels it and waits for Run to return nil. The stop is
// also registered as a cleanup, so a failed assertion does not leave the
// goroutine to goleak. Inside a synctest bubble the wait takes no real time.
func startDesktopRelayStatusReporter(t *testing.T, r *DesktopRelayStatusReporter) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("Run() = %v, want nil", err)
				}
			case <-time.After(5 * time.Second):
				t.Errorf("Run did not return within 5s of the context being cancelled")
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

// counter counts the calls of a func() that a test hands over as retryBind.
type counter struct {
	mu sync.Mutex
	n  int
	do func(n int) // runs with the count of this call, from 1
}

func (c *counter) call() {
	c.mu.Lock()
	c.n++
	n := c.n
	do := c.do
	c.mu.Unlock()
	if do != nil {
		do(n)
	}
}

func (c *counter) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

// testTLSMember returns a tls member under relay.example.com on 443.
func testTLSMember(state, reason string) *api.DesktopRelayStatusTLS {
	return &api.DesktopRelayStatusTLS{Host: "relay.example.com", Port: 443, State: state, Reason: reason}
}

// takeDesktopRelaySignal consumes a pending Changed signal and reports
// whether there was one.
func takeDesktopRelaySignal(status *DesktopRelayStatusTracker) bool {
	select {
	case <-status.Changed():
		return true
	default:
		return false
	}
}

// ---------------------------------------------------------------------------
// DesktopRelayStatusTracker
// ---------------------------------------------------------------------------

func TestDesktopRelayStatusTracker_SignalsEachChange(t *testing.T) {
	status := NewDesktopRelayStatusTracker()
	if got := status.Request(); got.State != "" {
		t.Fatalf("Request before any set = %+v, want an empty state", got)
	}
	if takeDesktopRelaySignal(status) {
		t.Fatal("Changed signalled before any set")
	}

	tls := testTLSMember(api.DesktopRelayTLSCertificateNotReady, "acme_not_issued")
	steps := []struct {
		name   string
		set    func()
		signal bool
	}{
		{"the first SetUDP", func() { status.SetUDP(api.DesktopRelayServing, 3478) }, true},
		{"the same SetUDP", func() { status.SetUDP(api.DesktopRelayServing, 3478) }, false},
		{"another port", func() { status.SetUDP(api.DesktopRelayServing, 3479) }, true},
		{"another state", func() { status.SetUDP(api.DesktopRelayBindFailed, 3479) }, true},
		{"the first SetTLS", func() { status.SetTLS(tls) }, true},
		{"an equal tls member in another value", func() { status.SetTLS(testTLSMember(api.DesktopRelayTLSCertificateNotReady, "acme_not_issued")) }, false},
		{"another reason", func() { status.SetTLS(testTLSMember(api.DesktopRelayTLSCertificateNotReady, "acme_directory_invalid")) }, true},
		{"another tls state", func() { status.SetTLS(testTLSMember(api.DesktopRelayTLSServing, "")) }, true},
		{"another host", func() {
			status.SetTLS(&api.DesktopRelayStatusTLS{Host: "relay2.example.com", Port: 443, State: api.DesktopRelayTLSServing})
		}, true},
		{"another tls port", func() {
			status.SetTLS(&api.DesktopRelayStatusTLS{Host: "relay2.example.com", Port: 8443, State: api.DesktopRelayTLSServing})
		}, true},
		{"no tls member", func() { status.SetTLS(nil) }, true},
		{"no tls member again", func() { status.SetTLS(nil) }, false},
		{"opted out", func() { status.SetOptedOut() }, true},
		{"opted out again", func() { status.SetOptedOut() }, false},
	}
	for _, step := range steps {
		step.set()
		if got := takeDesktopRelaySignal(status); got != step.signal {
			t.Errorf("%s: signalled = %v, want %v", step.name, got, step.signal)
		}
	}

	// SetTLS keeps a copy, so the caller's value may change afterwards.
	status = NewDesktopRelayStatusTracker()
	status.SetUDP(api.DesktopRelayServing, 3478)
	status.SetTLS(tls)
	tls.Host = "changed.example.com"
	if got := status.Request(); got.TLS == nil || got.TLS.Host != "relay.example.com" {
		t.Errorf("Request after the caller changed its value = %+v, want the host it set", got.TLS)
	}
	// Request hands out a copy too.
	status.Request().TLS.Host = "changed.example.com"
	if got := status.Request(); got.TLS.Host != "relay.example.com" {
		t.Errorf("Request after a caller changed the returned member = %+v, want the host set", got.TLS)
	}
}

func TestDesktopRelayStatusTracker_CollapsesSignals(t *testing.T) {
	status := NewDesktopRelayStatusTracker()
	status.SetUDP(api.DesktopRelayServing, 3478)
	status.SetTLS(testTLSMember(api.DesktopRelayTLSServing, ""))
	status.SetUDP(api.DesktopRelayBindFailed, 3478)

	if !takeDesktopRelaySignal(status) {
		t.Fatal("three sets left no signal")
	}
	if takeDesktopRelaySignal(status) {
		t.Error("three sets left more than one signal")
	}
	want := `{"state":"bind_failed","udp_port":3478,"tls":{"host":"relay.example.com","port":443,"state":"serving"}}`
	if got := mustJSON(t, status.Request()); got != want {
		t.Errorf("Request = %s, want %s", got, want)
	}
}

// The UDP half and the tls member have two writers, the bind and the relay
// over TLS, and neither may overwrite the other's half.
func TestDesktopRelayStatusTracker_HalvesKeepEachOther(t *testing.T) {
	status := NewDesktopRelayStatusTracker()
	status.SetTLS(testTLSMember(api.DesktopRelayTLSServing, ""))
	status.SetUDP(api.DesktopRelayBindFailed, 3478)
	status.SetUDP(api.DesktopRelayServing, 3478)
	want := `{"state":"serving","udp_port":3478,"tls":{"host":"relay.example.com","port":443,"state":"serving"}}`
	if got := mustJSON(t, status.Request()); got != want {
		t.Errorf("after SetUDP: Request = %s, want %s", got, want)
	}
	status.SetTLS(nil)
	if got, want := mustJSON(t, status.Request()), `{"state":"serving","udp_port":3478}`; got != want {
		t.Errorf("after SetTLS(nil): Request = %s, want %s", got, want)
	}
}

// ---------------------------------------------------------------------------
// The report body
// ---------------------------------------------------------------------------

func TestBuildDesktopRelayStatusRequest(t *testing.T) {
	tests := []struct {
		name    string
		state   string
		udpPort int
		tls     *api.DesktopRelayStatusTLS
		want    string
	}{
		{
			name:    "serving",
			state:   api.DesktopRelayServing,
			udpPort: 3478,
			want:    `{"state":"serving","udp_port":3478}`,
		},
		{
			name:    "bind_failed",
			state:   api.DesktopRelayBindFailed,
			udpPort: 3478,
			want:    `{"state":"bind_failed","udp_port":3478}`,
		},
		{
			name:    "serving with a tls member that serves",
			state:   api.DesktopRelayServing,
			udpPort: 3478,
			tls:     testTLSMember(api.DesktopRelayTLSServing, ""),
			want:    `{"state":"serving","udp_port":3478,"tls":{"host":"relay.example.com","port":443,"state":"serving"}}`,
		},
		{
			name:    "a certificate that is not ready carries its reason",
			state:   api.DesktopRelayServing,
			udpPort: 3478,
			tls:     testTLSMember(api.DesktopRelayTLSCertificateNotReady, "acme_not_issued"),
			want:    `{"state":"serving","udp_port":3478,"tls":{"host":"relay.example.com","port":443,"state":"certificate_not_ready","reason":"acme_not_issued"}}`,
		},
		{
			name:    "a certificate that is not ready without a reason",
			state:   api.DesktopRelayServing,
			udpPort: 3478,
			tls:     testTLSMember(api.DesktopRelayTLSCertificateNotReady, ""),
			want:    `{"state":"serving","udp_port":3478,"tls":{"host":"relay.example.com","port":443,"state":"certificate_not_ready"}}`,
		},
		{
			// The contract refuses a reason beside any other tls state.
			name:    "a reason beside serving is dropped",
			state:   api.DesktopRelayServing,
			udpPort: 3478,
			tls:     testTLSMember(api.DesktopRelayTLSServing, "acme_not_issued"),
			want:    `{"state":"serving","udp_port":3478,"tls":{"host":"relay.example.com","port":443,"state":"serving"}}`,
		},
		{
			name:    "bind_failed with a tls member that failed to bind",
			state:   api.DesktopRelayBindFailed,
			udpPort: 3478,
			tls:     testTLSMember(api.DesktopRelayTLSBindFailed, "acme_challenge_port_taken"),
			want:    `{"state":"bind_failed","udp_port":3478,"tls":{"host":"relay.example.com","port":443,"state":"bind_failed"}}`,
		},
		{
			// The contract refuses udp_port and tls on opted_out.
			name:    "opted_out carries the state alone",
			state:   api.DesktopRelayOptedOut,
			udpPort: 3478,
			tls:     testTLSMember(api.DesktopRelayTLSServing, ""),
			want:    `{"state":"opted_out"}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := mustJSON(t, buildDesktopRelayStatusRequest(tt.state, tt.udpPort, tt.tls)); got != tt.want {
				t.Errorf("body = %s, want %s", got, tt.want)
			}

			// The tracker builds the same body from the same state.
			status := NewDesktopRelayStatusTracker()
			if tt.state == api.DesktopRelayOptedOut {
				status.SetUDP(api.DesktopRelayServing, tt.udpPort)
				status.SetTLS(tt.tls)
				status.SetOptedOut()
			} else {
				status.SetUDP(tt.state, tt.udpPort)
				status.SetTLS(tt.tls)
			}
			if got := mustJSON(t, status.Request()); got != tt.want {
				t.Errorf("tracker body = %s, want %s", got, tt.want)
			}
		})
	}

	// The builder never changes the member it copies.
	tls := testTLSMember(api.DesktopRelayTLSServing, "acme_not_issued")
	_ = buildDesktopRelayStatusRequest(api.DesktopRelayServing, 3478, tls)
	if tls.Reason != "acme_not_issued" {
		t.Errorf("the builder cleared the caller's reason: %+v", tls)
	}
}

// ---------------------------------------------------------------------------
// Construction and Run
// ---------------------------------------------------------------------------

func TestNewDesktopRelayStatusReporter_NonPositiveIntervalRunsAtDefault(t *testing.T) {
	for _, interval := range []time.Duration{0, -time.Second} {
		t.Run(interval.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client := &fakeDesktopRelayStatusClient{}
				logger, logs := newRelayLogger()
				status := NewDesktopRelayStatusTracker()
				status.SetUDP(api.DesktopRelayServing, 3478)

				r := NewDesktopRelayStatusReporter(interval, testRelayNodeID, client, status, nil, logger)
				if r.interval != 30*time.Second {
					t.Errorf("interval = %v, want 30s", r.interval)
				}
				startDesktopRelayStatusReporter(t, r)
				synctest.Wait()
				time.Sleep(30*time.Second + time.Millisecond)
				synctest.Wait()
				if got := client.calls(); got != 2 {
					t.Errorf("reports 30s after the start = %d, want 2: the start's and the first tick's", got)
				}

				line := relayLogLine(t, logs, "desktop relay status: reporter started")
				for _, want := range []string{"level=INFO", "component=bridge", "interval=30s"} {
					if !strings.Contains(line, want) {
						t.Errorf("started log = %q, want it to contain %q", line, want)
					}
				}
			})
		})
	}
}

func TestDesktopRelayStatusReporter_SendsAtStart(t *testing.T) {
	t.Run("a state set before Run", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client := &fakeDesktopRelayStatusClient{}
			status := NewDesktopRelayStatusTracker()
			status.SetUDP(api.DesktopRelayServing, 3478)
			r := NewDesktopRelayStatusReporter(time.Hour, testRelayNodeID, client, status, nil, discardLogger())

			start := time.Now()
			startDesktopRelayStatusReporter(t, r)
			synctest.Wait()

			bodies, at := client.recorded()
			if want := []string{`{"state":"serving","udp_port":3478}`}; !slices.Equal(bodies, want) {
				t.Fatalf("reports after the start = %v, want %v", bodies, want)
			}
			if d := at[0].Sub(start); d != 0 {
				t.Errorf("first report %v after the start, want at once", d)
			}
			client.mu.Lock()
			nodeIDs := slices.Clone(client.nodeIDs)
			client.mu.Unlock()
			if !slices.Equal(nodeIDs, []string{testRelayNodeID}) {
				t.Errorf("node IDs = %v, want [%s]", nodeIDs, testRelayNodeID)
			}
		})
	})

	t.Run("an opted-out bridge", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client := &fakeDesktopRelayStatusClient{}
			status := NewDesktopRelayStatusTracker()
			status.SetOptedOut()
			r := NewDesktopRelayStatusReporter(time.Hour, testRelayNodeID, client, status, nil, discardLogger())

			startDesktopRelayStatusReporter(t, r)
			synctest.Wait()
			if bodies, _ := client.recorded(); !slices.Equal(bodies, []string{`{"state":"opted_out"}`}) {
				t.Errorf("reports after the start = %v, want the opted_out report", bodies)
			}
		})
	})

	t.Run("no state", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client := &fakeDesktopRelayStatusClient{}
			r := NewDesktopRelayStatusReporter(time.Minute, testRelayNodeID, client, NewDesktopRelayStatusTracker(), nil, discardLogger())

			startDesktopRelayStatusReporter(t, r)
			time.Sleep(5 * time.Minute)
			synctest.Wait()
			if got := client.calls(); got != 0 {
				t.Errorf("reports with no state over five intervals = %d, want 0", got)
			}
		})
	})
}

func TestDesktopRelayStatusReporter_ResendsEveryTick(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const interval = time.Minute
		client := &fakeDesktopRelayStatusClient{}
		status := NewDesktopRelayStatusTracker()
		status.SetUDP(api.DesktopRelayServing, 3478)
		r := NewDesktopRelayStatusReporter(interval, testRelayNodeID, client, status, nil, discardLogger())

		start := time.Now()
		startDesktopRelayStatusReporter(t, r)
		time.Sleep(3*interval + time.Millisecond)
		synctest.Wait()

		bodies, at := client.recorded()
		if len(bodies) != 4 {
			t.Fatalf("reports over three intervals = %d, want 4: the start's and one per tick", len(bodies))
		}
		for k, body := range bodies {
			if body != `{"state":"serving","udp_port":3478}` {
				t.Errorf("report %d = %s, want the unchanged state", k, body)
			}
			if d := at[k].Sub(start); d != time.Duration(k)*interval {
				t.Errorf("report %d at %v, want at %v", k, d, time.Duration(k)*interval)
			}
		}
	})
}

// TestDesktopRelayStatusReporter_SetInterval covers the interval SetInterval
// hands over, the heartbeat interval fan-out's: one set before Run is named by
// the started line and paces the ticks, and one set while Run waits out an
// hour moves the next tick to one new interval after the change, without a
// new Run.
func TestDesktopRelayStatusReporter_SetInterval(t *testing.T) {
	t.Run("set before Run", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			status := NewDesktopRelayStatusTracker()
			status.SetUDP(api.DesktopRelayServing, 3478)
			client := &fakeDesktopRelayStatusClient{}
			logger, logs := newRelayLogger()
			r := NewDesktopRelayStatusReporter(time.Hour, testRelayNodeID, client, status, nil, logger)
			r.SetInterval(time.Minute)

			startDesktopRelayStatusReporter(t, r)
			time.Sleep(time.Minute - time.Millisecond)
			synctest.Wait()
			if got := client.calls(); got != 1 {
				t.Errorf("reports just before the new interval = %d, want 1: the start's", got)
			}
			time.Sleep(2 * time.Millisecond)
			synctest.Wait()
			if got := client.calls(); got != 2 {
				t.Errorf("reports just after the new interval = %d, want 2", got)
			}
			line := relayLogLine(t, logs, "desktop relay status: reporter started")
			if !strings.Contains(line, "interval=1m0s") {
				t.Errorf("started log = %q, want it to contain interval=1m0s", line)
			}
		})
	})

	t.Run("set during Run", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			status := NewDesktopRelayStatusTracker()
			status.SetUDP(api.DesktopRelayServing, 3478)
			client := &fakeDesktopRelayStatusClient{}
			logger, logs := newRelayLogger()
			r := NewDesktopRelayStatusReporter(time.Hour, testRelayNodeID, client, status, nil, logger)

			startDesktopRelayStatusReporter(t, r)
			time.Sleep(10 * time.Second)
			r.SetInterval(time.Minute)
			synctest.Wait()
			time.Sleep(time.Minute - time.Millisecond)
			synctest.Wait()
			if got := client.calls(); got != 1 {
				t.Errorf("reports just before one new interval after the change = %d, want 1", got)
			}
			time.Sleep(2 * time.Millisecond)
			synctest.Wait()
			if got := client.calls(); got != 2 {
				t.Errorf("reports just after one new interval after the change = %d, want 2", got)
			}
			if n := relayLogLines(logs, "desktop relay status: reporter started"); n != 1 {
				t.Errorf("started lines = %d, want 1: the change does not restart Run", n)
			}
		})
	})
}

// A change of the state, the port or the tls member is sent at once, and the
// interval restarts after it.
func TestDesktopRelayStatusReporter_ChangeSendsAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const interval = time.Minute
		client := &fakeDesktopRelayStatusClient{}
		status := NewDesktopRelayStatusTracker()
		status.SetUDP(api.DesktopRelayServing, 3478)
		r := NewDesktopRelayStatusReporter(interval, testRelayNodeID, client, status, nil, discardLogger())

		start := time.Now()
		startDesktopRelayStatusReporter(t, r)
		steps := []struct {
			set  func()
			want string
		}{
			{func() { status.SetUDP(api.DesktopRelayBindFailed, 3478) }, `{"state":"bind_failed","udp_port":3478}`},
			{func() { status.SetUDP(api.DesktopRelayBindFailed, 3479) }, `{"state":"bind_failed","udp_port":3479}`},
			{func() { status.SetTLS(testTLSMember(api.DesktopRelayTLSCertificateNotReady, "acme_not_issued")) },
				`{"state":"bind_failed","udp_port":3479,"tls":{"host":"relay.example.com","port":443,"state":"certificate_not_ready","reason":"acme_not_issued"}}`},
			{func() { status.SetTLS(testTLSMember(api.DesktopRelayTLSServing, "")) },
				`{"state":"bind_failed","udp_port":3479,"tls":{"host":"relay.example.com","port":443,"state":"serving"}}`},
			{func() { status.SetTLS(nil) }, `{"state":"bind_failed","udp_port":3479}`},
		}
		for k, step := range steps {
			// Each change lies 40 s after the one before, within the
			// interval, so only the change sends.
			time.Sleep(40 * time.Second)
			step.set()
			synctest.Wait()
			bodies, at := client.recorded()
			if len(bodies) != k+2 {
				t.Fatalf("change %d: reports = %d, want %d", k, len(bodies), k+2)
			}
			if got := bodies[k+1]; got != step.want {
				t.Errorf("change %d: sent %s, want %s", k, got, step.want)
			}
			if d, want := at[k+1].Sub(start), time.Duration(k+1)*40*time.Second; d != want {
				t.Errorf("change %d: sent at %v, want at once, %v", k, d, want)
			}
		}

		// The last change restarted the interval: the next send is one
		// interval after it.
		last := time.Now()
		time.Sleep(interval + time.Millisecond)
		synctest.Wait()
		_, at := client.recorded()
		if len(at) != len(steps)+2 {
			t.Fatalf("reports one interval after the last change = %d, want %d", len(at), len(steps)+2)
		}
		if d := at[len(at)-1].Sub(last); d != interval {
			t.Errorf("tick %v after the last change, want %v", d, interval)
		}
	})
}

// A tick and a change signal can both be ready when a send outlasts the
// interval and the state changes during it. The tick's send already carries
// the new state, so the pending signal must not make the next iteration send
// it again at once. select picks between ready cases at random, so the
// scenario runs 20 times.
func TestDesktopRelayStatusReporter_TickSpendsAPendingChange(t *testing.T) {
	const interval = time.Minute
	for i := range 20 {
		t.Run(fmt.Sprintf("run %d", i), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				status := NewDesktopRelayStatusTracker()
				status.SetUDP(api.DesktopRelayServing, 3478)
				client := &fakeDesktopRelayStatusClient{}
				// Call 0 is the send at the start and call 1 the first
				// tick's. During call 1 the state changes and the next tick
				// fires, so both are ready when it returns.
				client.onCall = func(n int) {
					if n == 1 {
						status.SetUDP(api.DesktopRelayBindFailed, 3478)
						time.Sleep(interval + time.Millisecond)
					}
				}
				r := NewDesktopRelayStatusReporter(interval, testRelayNodeID, client, status, nil, discardLogger())

				stop := startDesktopRelayStatusReporter(t, r)
				// Call 1 returns at 2m+1ms; the next regular tick is at 3m.
				time.Sleep(2*interval + interval/2)
				bodies, _ := client.recorded()
				stop()

				want := []string{
					`{"state":"serving","udp_port":3478}`,
					`{"state":"serving","udp_port":3478}`,
					`{"state":"bind_failed","udp_port":3478}`,
				}
				if !slices.Equal(bodies, want) {
					t.Errorf("reports before the next tick = %v, want %v", bodies, want)
				}
			})
		})
	}
}

// Each tick calls retryBind before it sends, so a port freed since the last
// report reads serving in the tick's own report, and the change the retry
// signals sends nothing twice. Neither the send at start nor an on-change send
// calls retryBind, and a nil retryBind, an opted-out bridge's, is never
// called.
func TestDesktopRelayStatusReporter_TickRetriesTheBindBeforeItSends(t *testing.T) {
	t.Run("retry before the tick's send", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const interval = time.Minute
			client := &fakeDesktopRelayStatusClient{}
			status := NewDesktopRelayStatusTracker()
			status.SetUDP(api.DesktopRelayBindFailed, 3478)
			retry := &counter{}
			// The port stays held at the first tick and is free at the
			// second, so the second retry binds.
			retry.do = func(n int) {
				if got := client.calls(); got != n {
					t.Errorf("retry %d ran after %d reports, want %d: the retry runs before its tick's send", n, got, n)
				}
				if n == 2 {
					status.SetUDP(api.DesktopRelayServing, 3478)
				}
			}
			r := NewDesktopRelayStatusReporter(interval, testRelayNodeID, client, status, retry.call, discardLogger())

			startDesktopRelayStatusReporter(t, r)
			synctest.Wait()
			if got := retry.count(); got != 0 {
				t.Errorf("retries after the send at start = %d, want 0", got)
			}

			time.Sleep(interval + time.Millisecond)
			synctest.Wait()
			if got := retry.count(); got != 1 {
				t.Errorf("retries after the first tick = %d, want 1", got)
			}

			time.Sleep(interval)
			synctest.Wait()
			// Half an interval later the pending signal of the retry would
			// have sent again, had the tick not spent it.
			time.Sleep(interval / 2)
			synctest.Wait()
			bodies, _ := client.recorded()
			want := []string{
				`{"state":"bind_failed","udp_port":3478}`,
				`{"state":"bind_failed","udp_port":3478}`,
				`{"state":"serving","udp_port":3478}`,
			}
			if !slices.Equal(bodies, want) {
				t.Errorf("reports = %v, want %v", bodies, want)
			}
			if got := retry.count(); got != 2 {
				t.Errorf("retries after the second tick = %d, want 2", got)
			}

			// An on-change send does not retry.
			status.SetTLS(testTLSMember(api.DesktopRelayTLSServing, ""))
			synctest.Wait()
			if got := client.calls(); got != 4 {
				t.Errorf("reports after a change = %d, want 4", got)
			}
			if got := retry.count(); got != 2 {
				t.Errorf("retries after an on-change send = %d, want 2", got)
			}
		})
	})

	t.Run("no retry on an opted-out bridge", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client := &fakeDesktopRelayStatusClient{}
			status := NewDesktopRelayStatusTracker()
			status.SetOptedOut()
			r := NewDesktopRelayStatusReporter(time.Minute, testRelayNodeID, client, status, nil, discardLogger())

			startDesktopRelayStatusReporter(t, r)
			time.Sleep(3*time.Minute + time.Millisecond)
			synctest.Wait()
			if got := client.calls(); got != 4 {
				t.Errorf("reports over three intervals = %d, want 4", got)
			}
		})
	})
}

// TestDesktopRelayStatusReporter_Answers drives one send per answer the
// contract names. Each case sends three times with the answer, once more with
// a 200 and once more with the answer, so a run that a 200 ends and a new run
// after it both show. The cadence is kept: every send is one call, never
// more, whatever the answer.
func TestDesktopRelayStatusReporter_Answers(t *testing.T) {
	const (
		sendFailed  = "desktop relay status: send failed"
		notServed   = "desktop relay status: control plane does not accept desktop relay status reports, retrying every interval"
		servedAgain = "desktop relay status: control plane accepts desktop relay status reports"
		nodeGone    = "desktop relay status: rejected, this node was removed"
		accepted    = "desktop relay status: accepted"
	)
	type lines map[string]int // "LEVEL message" to its count
	tests := []struct {
		name string
		err  error
		want lines
	}{
		{
			name: "200",
			want: lines{"DEBUG " + accepted: 5},
		},
		{
			name: "404 without a code",
			err:  &api.APIError{StatusCode: 404},
			want: lines{"INFO " + notServed: 2, "INFO " + servedAgain: 1, "DEBUG " + accepted: 1},
		},
		{
			name: "404 with another code",
			err:  &api.APIError{StatusCode: 404, Code: "not_found"},
			want: lines{"INFO " + notServed: 2, "INFO " + servedAgain: 1, "DEBUG " + accepted: 1},
		},
		{
			name: "404 desktop_relay_status_node_gone",
			err:  &api.APIError{StatusCode: 404, Code: "desktop_relay_status_node_gone"},
			want: lines{"WARN " + nodeGone: 4, "DEBUG " + accepted: 1},
		},
		{
			name: "401 unauthorized",
			err:  &api.APIError{StatusCode: 401, Code: "unauthorized"},
			want: lines{"DEBUG " + sendFailed: 4, "DEBUG " + accepted: 1},
		},
		{
			name: "401 nsk_revoked",
			err:  &api.APIError{StatusCode: 401, Code: "nsk_revoked"},
			want: lines{"DEBUG " + sendFailed: 4, "DEBUG " + accepted: 1},
		},
		{
			name: "403 node_id_mismatch",
			err:  &api.APIError{StatusCode: 403, Code: "node_id_mismatch"},
			want: lines{"DEBUG " + sendFailed: 4, "DEBUG " + accepted: 1},
		},
		{
			name: "a refused credential",
			err:  fmt.Errorf("x: %w", api.ErrCredentialRefused),
			want: lines{"DEBUG " + sendFailed: 4, "DEBUG " + accepted: 1},
		},
		{
			// A replica of the previous release refuses the tls member.
			name: "400 malformed_desktop_relay_status_request",
			err:  &api.APIError{StatusCode: 400, Code: "malformed_desktop_relay_status_request"},
			want: lines{"WARN " + sendFailed: 2, "DEBUG " + sendFailed: 2, "DEBUG " + accepted: 1},
		},
		{
			name: "400 invalid_desktop_relay_status",
			err:  &api.APIError{StatusCode: 400, Code: "invalid_desktop_relay_status"},
			want: lines{"WARN " + sendFailed: 2, "DEBUG " + sendFailed: 2, "DEBUG " + accepted: 1},
		},
		{
			name: "413 desktop_relay_status_body_too_large",
			err:  &api.APIError{StatusCode: 413, Code: "desktop_relay_status_body_too_large"},
			want: lines{"WARN " + sendFailed: 2, "DEBUG " + sendFailed: 2, "DEBUG " + accepted: 1},
		},
		{
			name: "500 internal",
			err:  &api.APIError{StatusCode: 500, Code: "internal"},
			want: lines{"WARN " + sendFailed: 2, "DEBUG " + sendFailed: 2, "DEBUG " + accepted: 1},
		},
		{
			name: "501 desktop_relay_status_not_provisioned",
			err:  &api.APIError{StatusCode: 501, Code: "desktop_relay_status_not_provisioned"},
			want: lines{"WARN " + sendFailed: 2, "DEBUG " + sendFailed: 2, "DEBUG " + accepted: 1},
		},
		{
			name: "a transport error",
			err:  errors.New("dial tcp: connection refused"),
			want: lines{"WARN " + sendFailed: 2, "DEBUG " + sendFailed: 2, "DEBUG " + accepted: 1},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &fakeDesktopRelayStatusClient{errs: []error{tt.err, tt.err, tt.err, nil, tt.err}}
			status := NewDesktopRelayStatusTracker()
			status.SetUDP(api.DesktopRelayServing, 3478)
			records := &relayRecords{}
			r := NewDesktopRelayStatusReporter(time.Hour, testRelayNodeID, client, status, nil, slog.New(records))

			for range 5 {
				r.reportOnce(context.Background())
			}
			if got := client.calls(); got != 5 {
				t.Errorf("reports = %d after five sends, want 5: no retry within a send", got)
			}

			got := lines{}
			records.mu.Lock()
			for _, rec := range records.records {
				got[rec.Level.String()+" "+rec.Message]++
			}
			records.mu.Unlock()
			if !maps.Equal(got, tt.want) {
				t.Errorf("log lines = %v, want %v", got, tt.want)
			}
		})
	}
}

// Whatever the control plane answers, the reporter keeps its cadence: one
// send at start and one per tick.
func TestDesktopRelayStatusReporter_KeepsItsCadenceWhateverTheAnswer(t *testing.T) {
	for _, err := range []error{
		&api.APIError{StatusCode: 404},
		&api.APIError{StatusCode: 404, Code: "desktop_relay_status_node_gone"},
		&api.APIError{StatusCode: 401, Code: "unauthorized"},
		&api.APIError{StatusCode: 500, Code: "internal"},
		errors.New("dial tcp: connection refused"),
	} {
		t.Run(err.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const interval = time.Minute
				client := &fakeDesktopRelayStatusClient{errs: slices.Repeat([]error{err}, 10)}
				status := NewDesktopRelayStatusTracker()
				status.SetUDP(api.DesktopRelayServing, 3478)
				r := NewDesktopRelayStatusReporter(interval, testRelayNodeID, client, status, nil, discardLogger())

				start := time.Now()
				startDesktopRelayStatusReporter(t, r)
				time.Sleep(3*interval + time.Millisecond)
				synctest.Wait()
				_, at := client.recorded()
				if len(at) != 4 {
					t.Fatalf("reports over three intervals = %d, want 4", len(at))
				}
				for k := range at {
					if d := at[k].Sub(start); d != time.Duration(k)*interval {
						t.Errorf("report %d at %v, want at %v", k, d, time.Duration(k)*interval)
					}
				}
			})
		})
	}
}

// The reporter sends nothing while plexd shuts down: not when ctx is done
// before Run starts, not for a change and not for a tick that is ready beside
// the done ctx. select picks between ready cases at random, so each case runs
// 20 times.
func TestDesktopRelayStatusReporter_NoSendAtShutdown(t *testing.T) {
	t.Run("done before Run", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client := &fakeDesktopRelayStatusClient{}
			status := NewDesktopRelayStatusTracker()
			status.SetUDP(api.DesktopRelayServing, 3478)
			r := NewDesktopRelayStatusReporter(time.Minute, testRelayNodeID, client, status, nil, discardLogger())

			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := r.Run(ctx); err != nil {
				t.Fatalf("Run() = %v, want nil", err)
			}
			if got := client.calls(); got != 0 {
				t.Errorf("reports = %d, want 0", got)
			}
		})
	})

	// In both cases the send at start outlasts the moment ctx is done, so
	// when it returns, the done ctx and the change or the tick are ready
	// together.
	const interval = time.Minute
	for i := range 20 {
		t.Run(fmt.Sprintf("a change beside the shutdown, run %d", i), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client := &fakeDesktopRelayStatusClient{}
				client.onCall = func(n int) {
					if n == 0 {
						time.Sleep(time.Second)
					}
				}
				status := NewDesktopRelayStatusTracker()
				status.SetUDP(api.DesktopRelayServing, 3478)
				logger, logs := newRelayLogger()
				r := NewDesktopRelayStatusReporter(interval, testRelayNodeID, client, status, nil, logger)

				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan error, 1)
				go func() { done <- r.Run(ctx) }()
				time.Sleep(time.Second / 2)
				status.SetUDP(api.DesktopRelayBindFailed, 3478)
				cancel()
				if err := <-done; err != nil {
					t.Fatalf("Run() = %v, want nil", err)
				}
				if got := client.calls(); got != 1 {
					t.Errorf("reports = %d, want 1: the start's alone", got)
				}
				for _, level := range []string{"level=WARN", "level=ERROR"} {
					if strings.Contains(logs.String(), level) {
						t.Errorf("logs hold %s at shutdown:\n%s", level, logs.String())
					}
				}
			})
		})
		t.Run(fmt.Sprintf("a tick beside the shutdown, run %d", i), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client := &fakeDesktopRelayStatusClient{}
				client.onCall = func(n int) {
					if n == 0 {
						time.Sleep(interval + time.Millisecond)
					}
				}
				status := NewDesktopRelayStatusTracker()
				status.SetUDP(api.DesktopRelayBindFailed, 3478)
				retry := &counter{}
				r := NewDesktopRelayStatusReporter(interval, testRelayNodeID, client, status, retry.call, discardLogger())

				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan error, 1)
				go func() { done <- r.Run(ctx) }()
				// The tick fired at one interval, while the send at start
				// still runs.
				time.Sleep(interval + time.Millisecond/2)
				cancel()
				if err := <-done; err != nil {
					t.Fatalf("Run() = %v, want nil", err)
				}
				if got := client.calls(); got != 1 {
					t.Errorf("reports = %d, want 1: the start's alone", got)
				}
				if got := retry.count(); got != 0 {
					t.Errorf("retries = %d, want 0: a tick that meets the shutdown binds nothing", got)
				}
			})
		})
	}

	t.Run("a send cut short by the shutdown is not logged", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client := &fakeDesktopRelayStatusClient{errs: []error{errBlockUntilDone}}
			status := NewDesktopRelayStatusTracker()
			status.SetUDP(api.DesktopRelayServing, 3478)
			logger, logs := newRelayLogger()
			r := NewDesktopRelayStatusReporter(time.Minute, testRelayNodeID, client, status, nil, logger)

			stop := startDesktopRelayStatusReporter(t, r)
			synctest.Wait()
			stop()
			if got := client.calls(); got != 1 {
				t.Errorf("reports = %d, want 1", got)
			}
			if n := relayLogLines(logs, "desktop relay status: send failed"); n != 0 {
				t.Errorf("send failed logged %d times for a send the shutdown ended, want 0:\n%s", n, logs.String())
			}
		})
	})
}
