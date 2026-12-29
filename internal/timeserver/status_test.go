package timeserver

import (
	"bytes"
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
var _ StatusClient = (*api.ControlPlane)(nil)

const statusNodeID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1"

// errUntilDone in a fakeStatusClient's errs makes that call wait for its ctx
// to end and return ctx.Err().
var errUntilDone = errors.New("block until ctx is done")

// fakeStatusClient records every report it is handed as its JSON body, with
// the time the call began, and answers the n-th with errs[n] when that is set.
type fakeStatusClient struct {
	mu      sync.Mutex
	nodeIDs []string
	bodies  []string
	at      []time.Time
	errs    []error

	// onCall, when set, runs inside the n-th call before it answers, so a
	// test can act while a send is in flight.
	onCall func(n int)
}

func (c *fakeStatusClient) ReportTimeServerStatus(ctx context.Context, nodeID string, req api.TimeServerStatusRequest) (*api.TimeServerStatusResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	n := len(c.bodies)
	c.nodeIDs = append(c.nodeIDs, nodeID)
	c.bodies = append(c.bodies, string(body))
	c.at = append(c.at, time.Now())
	if n < len(c.errs) {
		err = c.errs[n]
	}
	c.mu.Unlock()

	if c.onCall != nil {
		c.onCall(n)
	}
	if errors.Is(err, errUntilDone) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	return &api.TimeServerStatusResponse{AcceptedAt: time.Now()}, nil
}

func (c *fakeStatusClient) recorded() (bodies []string, at []time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.bodies), slices.Clone(c.at)
}

// wantReports fails the test unless the reports sent so far carry exactly
// states.
func (c *fakeStatusClient) wantReports(t *testing.T, when string, states ...string) {
	t.Helper()
	var want []string
	for _, state := range states {
		want = append(want, `{"state":"`+state+`"}`)
	}
	if got, _ := c.recorded(); !slices.Equal(got, want) {
		t.Errorf("reports %s = %v, want %v", when, got, want)
	}
}

// fakeState is the state of a time server a test sets. It signals a change as
// a Server does. Create it inside the synctest bubble that uses it.
type fakeState struct {
	mu      sync.Mutex
	state   string
	changed chan struct{}
}

func newFakeState(state string) *fakeState {
	return &fakeState{state: state, changed: make(chan struct{}, 1)}
}

func (s *fakeState) set(state string) {
	s.mu.Lock()
	s.state = state
	s.mu.Unlock()
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

func (s *fakeState) State() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

func (s *fakeState) Changed() <-chan struct{} { return s.changed }

// statusLog collects JSON log lines and is safe to read while a reporter logs.
type statusLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *statusLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func newStatusLogger() (*slog.Logger, *statusLog) {
	l := &statusLog{}
	return slog.New(slog.NewJSONHandler(l, &slog.HandlerOptions{Level: slog.LevelDebug})), l
}

// records returns the attributes of every line whose message is msg, or of
// every line for an empty msg.
func (l *statusLog) records(t *testing.T, msg string) []map[string]any {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []map[string]any
	for line := range strings.Lines(l.buf.String()) {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if msg == "" || m[slog.MessageKey] == msg {
			out = append(out, m)
		}
	}
	return out
}

// newTestReporter returns a reporter that reads its state from source.
func newTestReporter(interval time.Duration, client StatusClient, source stateSource) (*StatusReporter, *statusLog) {
	logger, logs := newStatusLogger()
	r := NewStatusReporter(interval, statusNodeID, client, nil, logger)
	r.source = source
	return r, logs
}

// startReporter runs r.Run in a goroutine and returns a stop function that
// cancels it and waits for Run to return nil. The stop is also a cleanup, so a
// failed assertion does not leave the goroutine to goleak.
func startReporter(t *testing.T, r *StatusReporter) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	stop = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run() = %v, want nil", err)
		}
	})
	t.Cleanup(stop)
	return stop
}

func TestStatusReporter_Sends(t *testing.T) {
	const interval = time.Minute

	t.Run("at start and once per interval", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client := &fakeStatusClient{}
			r, logs := newTestReporter(interval, client, newFakeState(api.TimeServerServing))

			start := time.Now()
			startReporter(t, r)
			time.Sleep(3*interval + time.Millisecond)
			synctest.Wait()

			client.wantReports(t, "over three intervals", "serving", "serving", "serving", "serving")
			_, at := client.recorded()
			for k := range at {
				if d := at[k].Sub(start); d != time.Duration(k)*interval {
					t.Errorf("report %d at %v, want at %v", k, d, time.Duration(k)*interval)
				}
			}
			if client.nodeIDs[0] != statusNodeID {
				t.Errorf("node ID = %q, want %q", client.nodeIDs[0], statusNodeID)
			}
			started := logs.records(t, "time server status: reporter started")
			if len(started) != 1 || started[0]["level"] != "INFO" || started[0]["component"] != "timeserver" || started[0]["interval"] != float64(interval) {
				t.Errorf("started lines = %v, want one Info of component timeserver with the interval", started)
			}
		})
	})

	// The mark a node restores before Run signals a change, which the send at
	// start spends.
	t.Run("once for a mark set before Run", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client := &fakeStatusClient{}
			logger, _ := newStatusLogger()
			srv := New(Options{Logger: logger})
			t.Cleanup(srv.Close)
			srv.SetServe(true)
			startReporter(t, NewStatusReporter(interval, statusNodeID, client, srv, logger))
			synctest.Wait()
			client.wantReports(t, "at start", api.TimeServerNoNTPServers)
		})
	})

	for _, interval := range []time.Duration{0, -time.Second} {
		t.Run(fmt.Sprintf("every 30s for an interval of %v", interval), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client := &fakeStatusClient{}
				r, _ := newTestReporter(interval, client, newFakeState(api.TimeServerServing))
				startReporter(t, r)
				time.Sleep(30*time.Second - time.Millisecond)
				synctest.Wait()
				client.wantReports(t, "just before 30s", "serving")
				time.Sleep(2 * time.Millisecond)
				synctest.Wait()
				client.wantReports(t, "just after 30s", "serving", "serving")
			})
		})
	}

	t.Run("at once on a change, which restarts the interval", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client := &fakeStatusClient{}
			source := newFakeState(api.TimeServerNoNTPServers)
			r, _ := newTestReporter(interval, client, source)

			start := time.Now()
			startReporter(t, r)
			want := []string{api.TimeServerNoNTPServers}
			for k, state := range []string{api.TimeServerBindFailed, api.TimeServerUnsynchronised, api.TimeServerServing, api.TimeServerOptedOut} {
				// Each change lies 40 s after the one before, within the
				// interval, so only the change sends.
				time.Sleep(40 * time.Second)
				source.set(state)
				synctest.Wait()
				want = append(want, state)
				client.wantReports(t, "after a change", want...)
				_, at := client.recorded()
				if d, want := at[len(at)-1].Sub(start), time.Duration(k+1)*40*time.Second; d != want {
					t.Errorf("%s sent at %v, want at once, %v", state, d, want)
				}
			}

			time.Sleep(interval - time.Millisecond)
			synctest.Wait()
			client.wantReports(t, "just before one interval after the last change", want...)
			time.Sleep(2 * time.Millisecond)
			synctest.Wait()
			client.wantReports(t, "just after one interval after the last change", append(want, api.TimeServerOptedOut)...)
		})
	})

	// A tick and a change signal are both ready when a send outlasts the
	// interval and the state changes during it. The tick's send already
	// carries the new state, so the pending signal must not send it again at
	// once. select picks between ready cases at random, so this runs 20 times.
	for i := range 20 {
		t.Run(fmt.Sprintf("a tick spends a pending change, run %d", i), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				source := newFakeState(api.TimeServerServing)
				client := &fakeStatusClient{onCall: func(n int) {
					// Call 0 is the send at the start, call 1 the first
					// tick's, which returns at 2m1ms.
					if n == 1 {
						source.set(api.TimeServerUnsynchronised)
						time.Sleep(interval + time.Millisecond)
					}
				}}
				r, _ := newTestReporter(interval, client, source)
				startReporter(t, r)
				time.Sleep(2*interval + interval/2)
				synctest.Wait()
				client.wantReports(t, "before the tick at 3m", "serving", "serving", "unsynchronised")
			})
		})
	}
}

// An interval set before Run paces the first tick, and one set while Run waits
// out an hour moves the next tick to one new interval after the change.
func TestStatusReporter_SetInterval(t *testing.T) {
	for _, tt := range []struct {
		name   string
		before time.Duration // how long Run waits before the interval is set
	}{
		{"set before Run", 0},
		{"set during Run", 10 * time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client := &fakeStatusClient{}
				r, logs := newTestReporter(time.Hour, client, newFakeState(api.TimeServerServing))
				wantInterval := time.Hour
				if tt.before == 0 {
					r.SetInterval(time.Minute)
					wantInterval = time.Minute
					startReporter(t, r)
				} else {
					startReporter(t, r)
					time.Sleep(tt.before)
					r.SetInterval(time.Minute)
				}

				synctest.Wait()
				time.Sleep(time.Minute - time.Millisecond)
				synctest.Wait()
				client.wantReports(t, "just before the new interval", "serving")
				time.Sleep(2 * time.Millisecond)
				synctest.Wait()
				client.wantReports(t, "just after the new interval", "serving", "serving")
				started := logs.records(t, "time server status: reporter started")
				if len(started) != 1 || started[0]["interval"] != float64(wantInterval) {
					t.Errorf("started lines = %v, want one with interval %v", started, wantInterval)
				}
			})
		})
	}
}

// A node without the mark has an empty state and sends nothing: not before the
// first mark and not after the mark was withdrawn.
func TestStatusReporter_NotMarked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := &fakeStatusClient{}
		source := newFakeState("")
		r, _ := newTestReporter(time.Minute, client, source)
		startReporter(t, r)
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		client.wantReports(t, "over five intervals without the mark")

		source.set(api.TimeServerServing)
		synctest.Wait()
		client.wantReports(t, "once marked", "serving")

		source.set("")
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		client.wantReports(t, "over five intervals after the mark was withdrawn", "serving")
	})
}

// The reporter sends nothing while plexd shuts down: not when ctx is done
// before Run starts, and not for a change or a tick that is ready beside the
// done ctx. select picks between ready cases at random, so each of the two
// runs 20 times.
func TestStatusReporter_NoSendAtShutdown(t *testing.T) {
	const interval = time.Minute

	t.Run("done before Run", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client := &fakeStatusClient{}
			r, _ := newTestReporter(interval, client, newFakeState(api.TimeServerServing))
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := r.Run(ctx); err != nil {
				t.Errorf("Run() = %v, want nil", err)
			}
			client.wantReports(t, "of a Run that starts at the shutdown")
		})
	})

	// The send at start outlasts the moment ctx is done, so when it returns,
	// the done ctx and the change or the tick are ready together.
	for name, tt := range map[string]struct {
		send     time.Duration // how long the send at start takes
		shutdown time.Duration // when ctx is done
		change   bool
	}{
		"a change": {send: time.Second, shutdown: time.Second / 2, change: true},
		"a tick":   {send: interval + 2*time.Millisecond, shutdown: interval + time.Millisecond},
	} {
		for i := range 20 {
			t.Run(fmt.Sprintf("%s beside the shutdown, run %d", name, i), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					client := &fakeStatusClient{onCall: func(int) { time.Sleep(tt.send) }}
					source := newFakeState(api.TimeServerServing)
					r, _ := newTestReporter(interval, client, source)
					stop := startReporter(t, r)
					time.Sleep(tt.shutdown)
					if tt.change {
						source.set(api.TimeServerUnsynchronised)
					}
					stop()
					client.wantReports(t, "after the shutdown", "serving")
				})
			})
		}
	}

	t.Run("a send cut short by the shutdown is not logged", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client := &fakeStatusClient{errs: []error{errUntilDone}}
			r, logs := newTestReporter(interval, client, newFakeState(api.TimeServerServing))
			stop := startReporter(t, r)
			synctest.Wait()
			stop()
			client.wantReports(t, "after the shutdown", "serving")
			if failed := logs.records(t, "time server status: send failed"); len(failed) != 0 {
				t.Errorf("logged %v for a send the shutdown ended, want nothing", failed)
			}
		})
	})
}

// Each case sends three times with the answer, once with a 200 and once more
// with the answer, so a run that a 200 ends and a new run after it both show.
// Every send is one call at its tick, whatever the answer.
func TestStatusReporter_Answers(t *testing.T) {
	const (
		sendFailed  = "time server status: send failed"
		notServed   = "time server status: control plane does not accept time server status reports, retrying every interval"
		servedAgain = "time server status: control plane accepts time server status reports"
		nodeGone    = "time server status: rejected, this node was removed"
		accepted    = "time server status: accepted"
	)
	type lines map[string]int // "LEVEL message" to its count
	var (
		asNotServed = lines{"INFO " + notServed: 2, "INFO " + servedAgain: 1, "DEBUG " + accepted: 1}
		asRefused   = lines{"DEBUG " + sendFailed: 4, "DEBUG " + accepted: 1}
		asFailure   = lines{"WARN " + sendFailed: 2, "DEBUG " + sendFailed: 2, "DEBUG " + accepted: 1}
	)
	tests := []struct {
		name string
		err  error
		want lines
	}{
		{"200", nil, lines{"DEBUG " + accepted: 5}},
		{"404 without a code", &api.APIError{StatusCode: 404}, asNotServed},
		{"404 with another code", &api.APIError{StatusCode: 404, Code: "not_found"}, asNotServed},
		{"404 time_server_status_node_gone", &api.APIError{StatusCode: 404, Code: "time_server_status_node_gone"},
			lines{"WARN " + nodeGone: 4, "DEBUG " + accepted: 1}},
		{"401 unauthorized", &api.APIError{StatusCode: 401, Code: "unauthorized"}, asRefused},
		{"403 node_id_mismatch", &api.APIError{StatusCode: 403, Code: "node_id_mismatch"}, asRefused},
		{"a refused credential", fmt.Errorf("x: %w", api.ErrCredentialRefused), asRefused},
		{"400 malformed_time_server_status", &api.APIError{StatusCode: 400, Code: "malformed_time_server_status"}, asFailure},
		{"413 time_server_status_body_too_large", &api.APIError{StatusCode: 413, Code: "time_server_status_body_too_large"}, asFailure},
		{"500 internal", &api.APIError{StatusCode: 500, Code: "internal"}, asFailure},
		{"501 time_server_status_not_provisioned", &api.APIError{StatusCode: 501, Code: "time_server_status_not_provisioned"}, asFailure},
		{"503 datastore_unavailable", &api.APIError{StatusCode: 503, Code: "datastore_unavailable"}, asFailure},
		{"a transport error", errors.New("dial tcp: connection refused"), asFailure},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const interval = time.Minute
				client := &fakeStatusClient{errs: []error{tt.err, tt.err, tt.err, nil, tt.err}}
				r, logs := newTestReporter(interval, client, newFakeState(api.TimeServerServing))

				start := time.Now()
				startReporter(t, r)
				time.Sleep(4*interval + time.Millisecond)
				synctest.Wait()

				_, at := client.recorded()
				if len(at) != 5 {
					t.Fatalf("reports over four intervals = %d, want 5", len(at))
				}
				for k := range at {
					if d := at[k].Sub(start); d != time.Duration(k)*interval {
						t.Errorf("report %d at %v, want at %v", k, d, time.Duration(k)*interval)
					}
				}
				got := lines{}
				for _, rec := range logs.records(t, "") {
					got[fmt.Sprintf("%s %s", rec[slog.LevelKey], rec[slog.MessageKey])]++
				}
				delete(got, "INFO time server status: reporter started")
				if !maps.Equal(got, tt.want) {
					t.Errorf("log lines = %v, want %v", got, tt.want)
				}
			})
		})
	}
}
