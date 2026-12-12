package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

// mockFetcher is a test double for StateFetcher.
type mockFetcher struct {
	mu         sync.Mutex
	fetchCount int
	fetchFunc  func(ctx context.Context, nodeID string) (*api.NodeStateSnapshot, error)
}

func (m *mockFetcher) FetchState(ctx context.Context, nodeID string) (*api.NodeStateSnapshot, error) {
	m.mu.Lock()
	m.fetchCount++
	fn := m.fetchFunc
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, nodeID)
	}
	return &api.NodeStateSnapshot{}, nil
}

func (m *mockFetcher) getFetchCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.fetchCount
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(nopWriter{}, nil))
}

type nopWriter struct{}

func (nopWriter) Write(p []byte) (int, error) { return len(p), nil }

func TestReconciler_FirstReconcileImmediate(t *testing.T) {
	fetcher := &mockFetcher{
		fetchFunc: func(_ context.Context, _ string) (*api.NodeStateSnapshot, error) {
			return &api.NodeStateSnapshot{
				Peers: []api.SnapshotPeer{{NodeID: "p1", MeshIP: "10.0.0.1"}},
			}, nil
		},
	}

	r := NewReconciler(fetcher, Config{Interval: 10 * time.Second}, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		done <- r.Run(ctx, "node-1")
	}()

	// First fetch should happen within 100ms, not after 10s interval.
	time.Sleep(100 * time.Millisecond)
	cancel()

	err := <-done
	if err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned unexpected error: %v", err)
	}

	if fetcher.getFetchCount() < 1 {
		t.Errorf("FetchState called %d times, want >= 1", fetcher.getFetchCount())
	}
}

func TestReconciler_PeriodicFetch(t *testing.T) {
	fetcher := &mockFetcher{
		fetchFunc: func(_ context.Context, _ string) (*api.NodeStateSnapshot, error) {
			return &api.NodeStateSnapshot{}, nil
		},
	}

	r := NewReconciler(fetcher, Config{Interval: 20 * time.Millisecond}, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- r.Run(ctx, "node-1")
	}()

	// Wait enough time for ~3-5 cycles (initial + 2-4 periodic).
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done

	count := fetcher.getFetchCount()
	if count < 3 {
		t.Errorf("FetchState called %d times, want >= 3 (immediate + periodic)", count)
	}
}

func TestReconciler_HandlerInvokedOnDrift(t *testing.T) {
	desired := &api.NodeStateSnapshot{
		Peers: []api.SnapshotPeer{{NodeID: "p1", MeshIP: "10.0.0.1"}},
	}
	fetcher := &mockFetcher{
		fetchFunc: func(_ context.Context, _ string) (*api.NodeStateSnapshot, error) {
			return desired, nil
		},
	}

	r := NewReconciler(fetcher, Config{Interval: time.Hour}, discardLogger())

	var handlerCalled atomic.Int64
	var gotDiff StateDiff
	var gotDesired *api.NodeStateSnapshot
	var mu sync.Mutex

	r.RegisterHandler(func(_ context.Context, d *api.NodeStateSnapshot, diff StateDiff) error {
		mu.Lock()
		gotDesired = d
		gotDiff = diff
		mu.Unlock()
		handlerCalled.Add(1)
		return nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- r.Run(ctx, "node-1")
	}()

	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done

	if handlerCalled.Load() < 1 {
		t.Fatalf("handler called %d times, want >= 1", handlerCalled.Load())
	}

	mu.Lock()
	defer mu.Unlock()

	if len(gotDiff.PeersToAdd) != 1 {
		t.Errorf("PeersToAdd = %d, want 1", len(gotDiff.PeersToAdd))
	}
	if gotDesired == nil || len(gotDesired.Peers) != 1 {
		t.Error("handler did not receive the correct desired state")
	}
}

func TestReconciler_MultipleHandlers(t *testing.T) {
	fetcher := &mockFetcher{
		fetchFunc: func(_ context.Context, _ string) (*api.NodeStateSnapshot, error) {
			return &api.NodeStateSnapshot{
				Peers: []api.SnapshotPeer{{NodeID: "p1", MeshIP: "10.0.0.1"}},
			}, nil
		},
	}

	r := NewReconciler(fetcher, Config{Interval: time.Hour}, discardLogger())

	var called1, called2 atomic.Int64

	// First handler returns error — should not prevent second handler.
	r.RegisterHandler(func(_ context.Context, _ *api.NodeStateSnapshot, _ StateDiff) error {
		called1.Add(1)
		return errors.New("handler1 error")
	})
	r.RegisterHandler(func(_ context.Context, _ *api.NodeStateSnapshot, _ StateDiff) error {
		called2.Add(1)
		return nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- r.Run(ctx, "node-1")
	}()

	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done

	if called1.Load() < 1 {
		t.Errorf("handler1 called %d times, want >= 1", called1.Load())
	}
	if called2.Load() < 1 {
		t.Errorf("handler2 called %d times, want >= 1 (should not be blocked by handler1 error)", called2.Load())
	}
}

func TestReconciler_HandlerPanicRecovered(t *testing.T) {
	fetcher := &mockFetcher{
		fetchFunc: func(_ context.Context, _ string) (*api.NodeStateSnapshot, error) {
			return &api.NodeStateSnapshot{
				Peers: []api.SnapshotPeer{{NodeID: "p1", MeshIP: "10.0.0.1"}},
			}, nil
		},
	}

	r := NewReconciler(fetcher, Config{Interval: 20 * time.Millisecond}, discardLogger())

	var panicHandlerCalls, safeHandlerCalls atomic.Int64

	r.RegisterHandler(func(_ context.Context, _ *api.NodeStateSnapshot, _ StateDiff) error {
		panicHandlerCalls.Add(1)
		panic("test panic")
	})
	r.RegisterHandler(func(_ context.Context, _ *api.NodeStateSnapshot, _ StateDiff) error {
		safeHandlerCalls.Add(1)
		return nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- r.Run(ctx, "node-1")
	}()

	// Run long enough for 2+ cycles to prove the loop continues after panic.
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done

	if panicHandlerCalls.Load() < 2 {
		t.Errorf("panicking handler called %d times, want >= 2 (loop should continue)", panicHandlerCalls.Load())
	}
	if safeHandlerCalls.Load() < 2 {
		t.Errorf("safe handler called %d times, want >= 2 (panic should not block other handlers)", safeHandlerCalls.Load())
	}
}

func TestReconciler_TriggerReconcile(t *testing.T) {
	fetcher := &mockFetcher{
		fetchFunc: func(_ context.Context, _ string) (*api.NodeStateSnapshot, error) {
			return &api.NodeStateSnapshot{}, nil
		},
	}

	r := NewReconciler(fetcher, Config{Interval: 10 * time.Second}, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- r.Run(ctx, "node-1")
	}()

	// Wait for the initial immediate cycle.
	time.Sleep(50 * time.Millisecond)
	initialCount := fetcher.getFetchCount()

	// Trigger should cause an additional fetch without waiting for the 10s interval.
	r.TriggerReconcile()
	time.Sleep(50 * time.Millisecond)

	afterTrigger := fetcher.getFetchCount()
	cancel()
	<-done

	if afterTrigger <= initialCount {
		t.Errorf("FetchState after trigger = %d, before = %d; want increase", afterTrigger, initialCount)
	}
}

func TestReconciler_TriggerCoalesced(t *testing.T) {
	var fetchCh = make(chan struct{}, 10)
	fetcher := &mockFetcher{
		fetchFunc: func(_ context.Context, _ string) (*api.NodeStateSnapshot, error) {
			fetchCh <- struct{}{}
			return &api.NodeStateSnapshot{}, nil
		},
	}

	r := NewReconciler(fetcher, Config{Interval: 10 * time.Second}, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- r.Run(ctx, "node-1")
	}()

	// Wait for the initial fetch.
	<-fetchCh

	// Send multiple triggers rapidly — they should be coalesced.
	for i := 0; i < 10; i++ {
		r.TriggerReconcile()
	}

	// Wait for triggered fetch(es).
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done

	// Should have: 1 initial + 1 coalesced trigger = 2, maybe 3 at most.
	count := fetcher.getFetchCount()
	if count > 4 {
		t.Errorf("FetchState called %d times after 10 rapid triggers, want <= 4 (coalescing)", count)
	}
}

func TestReconciler_SnapshotUpdatedOnSuccess(t *testing.T) {
	desired := &api.NodeStateSnapshot{
		Peers: []api.SnapshotPeer{{NodeID: "p1", MeshIP: "10.0.0.1"}},
	}
	fetcher := &mockFetcher{
		fetchFunc: func(_ context.Context, _ string) (*api.NodeStateSnapshot, error) {
			return desired, nil
		},
	}

	r := NewReconciler(fetcher, Config{Interval: 20 * time.Millisecond}, discardLogger())

	var handlerCalls atomic.Int64
	r.RegisterHandler(func(_ context.Context, _ *api.NodeStateSnapshot, diff StateDiff) error {
		handlerCalls.Add(1)
		return nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- r.Run(ctx, "node-1")
	}()

	// Let multiple cycles run.
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done

	// The handler should only be called once (first cycle when snapshot is empty).
	// On subsequent cycles, snapshot matches desired → empty diff → handler not called.
	calls := handlerCalls.Load()
	if calls != 1 {
		t.Errorf("handler called %d times, want 1 (snapshot should be updated after first cycle)", calls)
	}
}

func TestReconciler_SnapshotNotUpdatedOnHandlerError(t *testing.T) {
	desired := &api.NodeStateSnapshot{
		Peers: []api.SnapshotPeer{{NodeID: "p1", MeshIP: "10.0.0.1"}},
	}
	fetcher := &mockFetcher{
		fetchFunc: func(_ context.Context, _ string) (*api.NodeStateSnapshot, error) {
			return desired, nil
		},
	}

	r := NewReconciler(fetcher, Config{Interval: 20 * time.Millisecond}, discardLogger())

	var handlerCalls atomic.Int64
	r.RegisterHandler(func(_ context.Context, _ *api.NodeStateSnapshot, _ StateDiff) error {
		handlerCalls.Add(1)
		return errors.New("handler error")
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- r.Run(ctx, "node-1")
	}()

	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done

	// Because the handler always errors, snapshot is never updated,
	// so every cycle detects the same drift and calls the handler again.
	calls := handlerCalls.Load()
	if calls < 3 {
		t.Errorf("handler called %d times, want >= 3 (drift should persist across cycles)", calls)
	}
}

func TestReconciler_ContextCancellation(t *testing.T) {
	fetcher := &mockFetcher{
		fetchFunc: func(_ context.Context, _ string) (*api.NodeStateSnapshot, error) {
			return &api.NodeStateSnapshot{}, nil
		},
	}

	r := NewReconciler(fetcher, Config{Interval: time.Hour}, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- r.Run(ctx, "node-1")
	}()

	// Let the initial cycle complete, then cancel during interval wait.
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Run error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return within 2s after cancellation")
	}
}

func TestReconciler_ContextCancelDuringFetch(t *testing.T) {
	// Block FetchState until context is cancelled.
	fetcher := &mockFetcher{
		fetchFunc: func(ctx context.Context, _ string) (*api.NodeStateSnapshot, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}

	r := NewReconciler(fetcher, Config{Interval: time.Hour}, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- r.Run(ctx, "node-1")
	}()

	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Run error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return within 2s after cancellation during FetchState")
	}
}

func TestReconciler_FetchStateErrorSkipsTick(t *testing.T) {
	var fetchCalls atomic.Int64
	fetcher := &mockFetcher{
		fetchFunc: func(_ context.Context, _ string) (*api.NodeStateSnapshot, error) {
			fetchCalls.Add(1)
			return nil, errors.New("fetch error")
		},
	}

	r := NewReconciler(fetcher, Config{Interval: 20 * time.Millisecond}, discardLogger())

	var handlerCalled atomic.Int64
	r.RegisterHandler(func(_ context.Context, _ *api.NodeStateSnapshot, _ StateDiff) error {
		handlerCalled.Add(1)
		return nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- r.Run(ctx, "node-1")
	}()

	time.Sleep(100 * time.Millisecond)
	cancel()

	err := <-done
	if err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned unexpected error (should not crash): %v", err)
	}

	// FetchState should have been called multiple times (retried each tick).
	if fetchCalls.Load() < 2 {
		t.Errorf("FetchState called %d times, want >= 2 (loop should continue)", fetchCalls.Load())
	}

	// Handler should never be called since FetchState always errors.
	if handlerCalled.Load() != 0 {
		t.Errorf("handler called %d times, want 0 (no drift to process on fetch error)", handlerCalled.Load())
	}
}

func TestReconciler_DispatchHandlerRunsOnEmptyDiff(t *testing.T) {
	desired := &api.NodeStateSnapshot{
		Peers: []api.SnapshotPeer{{NodeID: "p1", MeshIP: "10.0.0.1"}},
		Executions: []api.NodeStateExecution{
			{ExecutionID: "e1", Action: "gather_info"},
		},
	}
	fetcher := &mockFetcher{
		fetchFunc: func(_ context.Context, _ string) (*api.NodeStateSnapshot, error) {
			return desired, nil
		},
	}

	r := NewReconciler(fetcher, Config{Interval: time.Hour}, discardLogger())

	var dispatched []*api.NodeStateSnapshot
	r.RegisterDispatchHandler(func(_ context.Context, d *api.NodeStateSnapshot) {
		dispatched = append(dispatched, d)
	})

	handlerCalls := 0
	r.RegisterHandler(func(_ context.Context, _ *api.NodeStateSnapshot, _ StateDiff) error {
		handlerCalls++
		return nil
	})

	// The second cycle sees the snapshot the first one stored → empty diff.
	r.runCycle(context.Background(), "node-1")
	r.runCycle(context.Background(), "node-1")

	if len(dispatched) != 2 {
		t.Fatalf("dispatch handler called %d times, want 2 (once per successful pull)", len(dispatched))
	}
	for i, d := range dispatched {
		if d != desired {
			t.Errorf("dispatch call %d received %+v, want the fetched snapshot", i, d)
		}
	}

	if handlerCalls != 1 {
		t.Errorf("reconcile handler called %d times, want 1 (second cycle has an empty diff)", handlerCalls)
	}
}

// TestReconciler_SharedSubnetsOnlyPullRunsHandlerOnce proves the Acceptance
// Criterion "serve a pull that differs only in shared_subnets and observe one
// handler call". Cycle 1 serves two bridge peers, cycle 2 the same peers plus
// a shared_subnets entry, and cycle 3 the same pull as cycle 2 again: cycle 2
// runs the handler once with a diff that names only shared_subnets, and cycle
// 3 runs it not at all.
func TestReconciler_SharedSubnetsOnlyPullRunsHandlerOnce(t *testing.T) {
	// pull returns a fresh snapshot on every call, as every pull decodes one.
	pull := func(shared bool) *api.NodeStateSnapshot {
		snap := &api.NodeStateSnapshot{
			Peers: []api.SnapshotPeer{
				{NodeID: "bridge-a", MeshIP: "10.0.0.1", RoutedSubnets: []string{"10.20.0.0/16"}},
				{NodeID: "bridge-b", MeshIP: "10.0.0.2", RoutedSubnets: []string{"10.20.0.0/16"}},
			},
		}
		if shared {
			snap.SharedSubnets = []api.NodeStateSharedSubnet{
				{Subnet: "10.20.0.0/16", Bridges: []string{"bridge-a", "bridge-b"}},
			}
		}
		return snap
	}
	var served *api.NodeStateSnapshot
	fetcher := &mockFetcher{
		fetchFunc: func(_ context.Context, _ string) (*api.NodeStateSnapshot, error) {
			return served, nil
		},
	}

	r := NewReconciler(fetcher, Config{Interval: time.Hour}, discardLogger())

	var diffs []StateDiff
	var desireds []*api.NodeStateSnapshot
	r.RegisterHandler(func(_ context.Context, d *api.NodeStateSnapshot, diff StateDiff) error {
		desireds = append(desireds, d)
		diffs = append(diffs, diff)
		return nil
	})

	served = pull(false)
	r.runCycle(context.Background(), "node-1")
	if len(diffs) != 1 {
		t.Fatalf("handler calls after cycle 1 = %d, want 1 (the peers are new)", len(diffs))
	}

	served = pull(true)
	r.runCycle(context.Background(), "node-1")
	if len(diffs) != 2 {
		t.Fatalf("handler calls after cycle 2 = %d, want 2 (one for the shared_subnets change)", len(diffs))
	}
	diff := diffs[1]
	if !diff.SharedSubnetsChanged {
		t.Error("cycle 2 diff: SharedSubnetsChanged = false, want true")
	}
	if len(diff.PeersToAdd) != 0 || len(diff.PeersToRemove) != 0 || len(diff.PeersToUpdate) != 0 {
		t.Errorf("cycle 2 diff: peers add/remove/update = %d/%d/%d, want 0/0/0",
			len(diff.PeersToAdd), len(diff.PeersToRemove), len(diff.PeersToUpdate))
	}
	if got := diff.Summary(); got != "shared_subnets" {
		t.Errorf("cycle 2 diff Summary = %q, want %q", got, "shared_subnets")
	}
	if desireds[1] != served {
		t.Error("cycle 2 handler did not receive the fetched snapshot")
	}

	served = pull(true)
	r.runCycle(context.Background(), "node-1")
	if len(diffs) != 2 {
		t.Errorf("handler calls after cycle 3 = %d, want 2 (cycle 3 serves cycle 2's pull again, an empty diff)", len(diffs))
	}
}

func TestReconciler_DispatchHandlerPanicRecovered(t *testing.T) {
	desired := &api.NodeStateSnapshot{
		Peers: []api.SnapshotPeer{{NodeID: "p1", MeshIP: "10.0.0.1"}},
	}
	fetcher := &mockFetcher{
		fetchFunc: func(_ context.Context, _ string) (*api.NodeStateSnapshot, error) {
			return desired, nil
		},
	}

	r := NewReconciler(fetcher, Config{Interval: time.Hour}, discardLogger())

	dispatchCalls := 0
	r.RegisterDispatchHandler(func(_ context.Context, _ *api.NodeStateSnapshot) {
		dispatchCalls++
		panic("test dispatch panic")
	})

	handlerCalls := 0
	r.RegisterHandler(func(_ context.Context, _ *api.NodeStateSnapshot, _ StateDiff) error {
		handlerCalls++
		return nil
	})

	r.runCycle(context.Background(), "node-1")
	r.runCycle(context.Background(), "node-1")

	if dispatchCalls != 2 {
		t.Errorf("dispatch handler called %d times, want 2 (a panic must not stop later cycles)", dispatchCalls)
	}
	// The reconcile handler running exactly once proves the snapshot was
	// updated despite the panicking dispatch handler: the second cycle sees
	// no drift.
	if handlerCalls != 1 {
		t.Errorf("reconcile handler called %d times, want 1 (dispatch panic must not block the snapshot update)", handlerCalls)
	}
}

func TestReconciler_NoDispatchOnFetchError(t *testing.T) {
	fetcher := &mockFetcher{
		fetchFunc: func(_ context.Context, _ string) (*api.NodeStateSnapshot, error) {
			return nil, errors.New("fetch error")
		},
	}

	r := NewReconciler(fetcher, Config{Interval: time.Hour}, discardLogger())

	dispatchCalls := 0
	r.RegisterDispatchHandler(func(_ context.Context, _ *api.NodeStateSnapshot) {
		dispatchCalls++
	})

	r.runCycle(context.Background(), "node-1")
	r.runCycle(context.Background(), "node-1")

	if dispatchCalls != 0 {
		t.Errorf("dispatch handler called %d times, want 0 (nothing was delivered)", dispatchCalls)
	}
	if fetcher.getFetchCount() != 2 {
		t.Errorf("FetchState called %d times, want 2", fetcher.getFetchCount())
	}
}

// While the heartbeat has parked the agent, every pull fails locally with
// api.ErrCredentialRefused. The heartbeat names the cause once, so the
// reconciler must not repeat it as a Warn on every cycle.
func TestReconciler_FetchStateFailureLogLevel(t *testing.T) {
	tests := []struct {
		name      string
		err       error
		wantLevel slog.Level
	}{
		{name: "refused credential", err: fmt.Errorf("x: %w", api.ErrCredentialRefused), wantLevel: slog.LevelDebug},
		{name: "other error", err: errors.New("boom"), wantLevel: slog.LevelWarn},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fetcher := &mockFetcher{
				fetchFunc: func(_ context.Context, _ string) (*api.NodeStateSnapshot, error) {
					return nil, tt.err
				},
			}
			logs := newRecordingHandler()
			r := NewReconciler(fetcher, Config{Interval: time.Hour}, slog.New(logs))

			r.runCycle(context.Background(), "node-1")

			if n := logs.count("FetchState failed"); n != 1 {
				t.Fatalf("FetchState failed records = %d, want 1; got %v", n, logs.all())
			}
			rec := logs.last(t, "FetchState failed")
			if rec.level != tt.wantLevel {
				t.Errorf("level = %v, want %v", rec.level, tt.wantLevel)
			}
			wantString(t, rec, "component", "reconcile")
			wantString(t, rec, "node_id", "node-1")
			wantString(t, rec, "error", tt.err.Error())
			if tt.wantLevel == slog.LevelDebug {
				for _, other := range logs.all() {
					if other.level >= slog.LevelWarn {
						t.Errorf("record %q at %v, want nothing at Warn or above for a refused credential", other.msg, other.level)
					}
				}
			}
		})
	}
}

func TestReconciler_NoGoroutineLeaks(t *testing.T) {
	defer goleak.VerifyNone(t)

	fetcher := &mockFetcher{
		fetchFunc: func(_ context.Context, _ string) (*api.NodeStateSnapshot, error) {
			return &api.NodeStateSnapshot{}, nil
		},
	}

	r := NewReconciler(fetcher, Config{Interval: 20 * time.Millisecond}, discardLogger())
	r.RegisterHandler(func(_ context.Context, _ *api.NodeStateSnapshot, _ StateDiff) error {
		return nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- r.Run(ctx, "node-1")
	}()

	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done
}

func TestReconciler_RunRejectsEmptyNodeID(t *testing.T) {
	r := NewReconciler(&mockFetcher{}, Config{Interval: time.Second}, discardLogger())
	err := r.Run(context.Background(), "")
	if err == nil {
		t.Fatal("Run() = nil, want error for empty nodeID")
	}
}

func TestReconciler_RunRejectsNilClient(t *testing.T) {
	r := NewReconciler(nil, Config{Interval: time.Second}, discardLogger())
	err := r.Run(context.Background(), "node-1")
	if err == nil {
		t.Fatal("Run() = nil, want error for nil client")
	}
}

// The cycle observer runs once at the end of every cycle whose fetch
// succeeded: with drift, without drift, and when a reconcile handler failed,
// and never after a failed fetch.
func TestReconciler_CycleObserverRunsOncePerSuccessfulFetch(t *testing.T) {
	one := &api.NodeStateSnapshot{Peers: []api.SnapshotPeer{{NodeID: "p1"}}}
	two := &api.NodeStateSnapshot{Peers: []api.SnapshotPeer{{NodeID: "p1"}, {NodeID: "p2"}}}
	tests := []struct {
		name        string
		snap        *api.NodeStateSnapshot
		err         error
		handlerErr  error
		wantObserve bool
	}{
		{name: "drift", snap: one, wantObserve: true},
		{name: "no drift", snap: one, wantObserve: true},
		{name: "failed fetch", err: errors.New("unreachable"), wantObserve: false},
		{name: "drift with a failing handler", snap: two, handlerErr: errors.New("device busy"), wantObserve: true},
	}
	var current int
	fetcher := &mockFetcher{fetchFunc: func(context.Context, string) (*api.NodeStateSnapshot, error) {
		return tests[current].snap, tests[current].err
	}}
	r := NewReconciler(fetcher, Config{Interval: time.Hour}, discardLogger())
	handlerCalls := 0
	r.RegisterHandler(func(context.Context, *api.NodeStateSnapshot, StateDiff) error {
		handlerCalls++
		return tests[current].handlerErr
	})
	var observed []*api.NodeStateSnapshot
	r.SetCycleObserver(func(_ context.Context, desired *api.NodeStateSnapshot) {
		observed = append(observed, desired)
	})

	for i, tt := range tests {
		current = i
		before := len(observed)
		r.runCycle(context.Background(), "node-1")
		got := len(observed) - before
		switch {
		case tt.wantObserve && got != 1:
			t.Errorf("%s: observer ran %d times, want once", tt.name, got)
		case tt.wantObserve && observed[len(observed)-1] != tt.snap:
			t.Errorf("%s: observer saw another snapshot than the pull's", tt.name)
		case !tt.wantObserve && got != 0:
			t.Errorf("%s: observer ran %d times, want never", tt.name, got)
		}
	}
	if handlerCalls != 2 {
		t.Errorf("reconcile handler ran %d times, want 2: the two pulls with drift", handlerCalls)
	}
}

// A panicking cycle observer is logged and does not end Run.
func TestReconciler_CycleObserverPanicRecovered(t *testing.T) {
	fetcher := &mockFetcher{}
	logs := newRecordingHandler()
	r := NewReconciler(fetcher, Config{Interval: 10 * time.Millisecond}, slog.New(logs))
	r.SetCycleObserver(func(context.Context, *api.NodeStateSnapshot) {
		panic("observer exploded")
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx, "node-1") }()

	deadline := time.Now().Add(5 * time.Second)
	for fetcher.getFetchCount() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("Run fetched %d times within 5s of a panicking observer, want at least 3", fetcher.getFetchCount())
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("Run() = %v, want context.Canceled", err)
	}
	if n := logs.count("cycle observer panicked"); n < 3 {
		t.Errorf("%q logged %d times, want at least 3", "cycle observer panicked", n)
	}
	rec := logs.last(t, "cycle observer panicked")
	if rec.level != slog.LevelError {
		t.Errorf("level = %v, want Error", rec.level)
	}
	wantString(t, rec, "component", "reconcile")
}

// fetchTimes returns a fetcher that puts the time of every fetch on the
// returned channel, which holds up to 16 of them, and answers each with an
// empty snapshot.
func fetchTimes() (*mockFetcher, <-chan time.Time) {
	fetched := make(chan time.Time, 16)
	return &mockFetcher{fetchFunc: func(context.Context, string) (*api.NodeStateSnapshot, error) {
		select {
		case fetched <- time.Now():
		default:
		}
		return &api.NodeStateSnapshot{}, nil
	}}, fetched
}

// nextTime waits up to 5 s for the next time on ch.
func nextTime(t *testing.T, ch <-chan time.Time, what string) time.Time {
	t.Helper()
	select {
	case at := <-ch:
		return at
	case <-time.After(5 * time.Second):
		t.Fatalf("no %s within 5s", what)
		return time.Time{}
	}
}

// startReconciler runs r.Run on its own goroutine and returns a stop that
// cancels it and waits for Run to return context.Canceled. The stop is also
// registered as a cleanup, so a failed assertion does not leave the
// goroutine to goleak.
func startReconciler(t *testing.T, r *Reconciler) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx, "node-1") }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("Run() = %v, want context.Canceled", err)
				}
			case <-time.After(5 * time.Second):
				t.Errorf("Run did not return within 5s of the context being cancelled")
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

// TestReconciler_SetInterval covers SetInterval on a running reconciler and
// before Run. Called from the cycle observer of a ticker-driven cycle, it
// moves the next cycle to one new interval after that cycle, where the old
// ticker would have run it much sooner. Called from a triggered cycle, the
// ticker the trigger resets runs at the new interval instead of the hour the
// reconciler was built with. Called before Run, it is the interval of the
// started line and of the ticker.
func TestReconciler_SetInterval(t *testing.T) {
	t.Run("from a ticker-driven cycle", func(t *testing.T) {
		const newInterval = 200 * time.Millisecond
		fetcher, fetched := fetchTimes()
		r := NewReconciler(fetcher, Config{Interval: 20 * time.Millisecond}, discardLogger())
		changed := make(chan time.Time, 1)
		cycles := 0 // only the reconcile goroutine touches it
		r.SetCycleObserver(func(context.Context, *api.NodeStateSnapshot) {
			cycles++
			if cycles == 2 {
				r.SetInterval(newInterval)
				changed <- time.Now()
			}
		})

		startReconciler(t, r)
		nextTime(t, fetched, "first fetch")
		nextTime(t, fetched, "second fetch, the first the ticker drives")
		set := nextTime(t, changed, "SetInterval from the second cycle")
		third := nextTime(t, fetched, "third fetch")

		if d := third.Sub(set); d < newInterval {
			t.Errorf("third fetch %v after SetInterval, want at least the new %v interval", d, newInterval)
		}
	})

	t.Run("from a triggered cycle", func(t *testing.T) {
		const newInterval = 20 * time.Millisecond
		fetcher, fetched := fetchTimes()
		r := NewReconciler(fetcher, Config{Interval: time.Hour}, discardLogger())
		changed := make(chan time.Time, 1)
		cycles := 0 // only the reconcile goroutine touches it
		r.SetCycleObserver(func(context.Context, *api.NodeStateSnapshot) {
			cycles++
			if cycles == 2 {
				r.SetInterval(newInterval)
				changed <- time.Now()
			}
		})

		startReconciler(t, r)
		nextTime(t, fetched, "first fetch")
		r.TriggerReconcile()
		nextTime(t, fetched, "second fetch, the triggered one")
		set := nextTime(t, changed, "SetInterval from the triggered cycle")
		third := nextTime(t, fetched, "third fetch, driven by the ticker")

		if d := third.Sub(set); d < newInterval {
			t.Errorf("third fetch %v after SetInterval, want at least the new %v interval", d, newInterval)
		}
	})

	t.Run("before Run", func(t *testing.T) {
		const newInterval = 20 * time.Millisecond
		fetcher, fetched := fetchTimes()
		logs := newRecordingHandler()
		r := NewReconciler(fetcher, Config{Interval: time.Hour}, slog.New(logs))
		r.SetInterval(newInterval)

		startReconciler(t, r)
		first := nextTime(t, fetched, "first fetch")
		second := nextTime(t, fetched, "second fetch, driven by the ticker")

		if d := second.Sub(first); d < newInterval {
			t.Errorf("second fetch %v after the first, want at least the new %v interval", d, newInterval)
		}
		if got := logs.last(t, "reconciler started").attrs["interval"].Duration(); got != newInterval {
			t.Errorf("started line interval = %v, want the new %v", got, newInterval)
		}
	})

	t.Run("a non-positive interval is ignored", func(t *testing.T) {
		r := NewReconciler(&mockFetcher{}, Config{Interval: time.Minute}, discardLogger())
		r.SetInterval(0)
		r.SetInterval(-time.Second)
		if got := r.currentInterval(); got != time.Minute {
			t.Errorf("interval after SetInterval(0) and SetInterval(-1s) = %v, want the configured 1m", got)
		}
	})
}
