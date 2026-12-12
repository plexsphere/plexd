package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// StateFetcher retrieves the desired-state snapshot from the control plane.
type StateFetcher interface {
	FetchState(ctx context.Context, nodeID string) (*api.NodeStateSnapshot, error)
}

// ReconcileHandler is a function invoked when drift is detected.
type ReconcileHandler func(ctx context.Context, desired *api.NodeStateSnapshot, diff StateDiff) error

// DispatchHandler is a function invoked on every successful pull. Dispatch
// handlers consume the delivery-queue blocks of the snapshot (e.g. executions),
// which are not desired state to converge on. They return nothing: a dispatch
// problem is logged where it happens and must neither block the snapshot update
// nor count as a handler failure.
type DispatchHandler func(ctx context.Context, desired *api.NodeStateSnapshot)

// Reconciler periodically compares desired state against a local snapshot
// and invokes registered handlers to correct drift.
type Reconciler struct {
	client           StateFetcher
	cfg              Config
	logger           *slog.Logger
	snapshot         *stateSnapshot
	handlers         []ReconcileHandler
	dispatchHandlers []DispatchHandler
	withdrawHandlers []WithdrawHandler
	triggerCh        chan struct{}

	// The fields below belong to the reconcile goroutine, or to the caller
	// before Run, and need no lock.

	// interval is the time between two cycles: cfg.Interval at first, then
	// the value SetInterval set last. Run's ticker and the state age floor
	// (see MaxAge) read it.
	interval time.Duration

	// now is the clock the maximum age is measured with.
	now func() time.Time
	// lastPull is when FetchState last returned without error.
	lastPull time.Time
	// maxAgeSeconds is the maximum age of the desired state as the control
	// plane set it; 0 for none.
	maxAgeSeconds int64
	// freshnessMalformed, freshnessOutOfRange and freshnessOutOfRangeRaw keep
	// takeFreshness's Warn lines to one per run.
	freshnessMalformed     bool
	freshnessOutOfRange    bool
	freshnessOutOfRangeRaw int64
	// reapply is set when a handler failed on a snapshot the reconciler
	// recorded anyway (see Restore). While it is set, a cycle with a
	// successful fetch invokes the handlers even on an empty diff and writes
	// every pulled peer again; it clears when no handler fails.
	reapply bool
	// observer runs at the end of every cycle whose fetch succeeded.
	observer DispatchHandler
	// withdrawn is set by a withdrawal and cleared by the next successful
	// fetch; while it is set, the expiry timer stays disarmed.
	withdrawn bool
	// pending is a withdrawal a handler failed on, retried on every cycle
	// whose fetch fails; nil for none.
	pending *pendingWithdrawal
}

// NewReconciler creates a new Reconciler with the given configuration.
// Config defaults are applied automatically. cfg.Interval is the interval
// until SetInterval changes it.
func NewReconciler(client StateFetcher, cfg Config, logger *slog.Logger) *Reconciler {
	cfg.ApplyDefaults()
	r := &Reconciler{
		client:    client,
		cfg:       cfg,
		logger:    logger,
		snapshot:  NewStateSnapshot(),
		triggerCh: make(chan struct{}, 1),
		now:       time.Now,
		interval:  cfg.Interval,
	}
	return r
}

// SetInterval sets the time between two cycles to d. A d <= 0 is ignored.
// Run resets its ticker after the cycle that calls it, or after the next
// cycle when it is called between two, so the cycle after that comes d
// later. The state age floor is three of the new intervals from the call on
// (see MaxAge).
//
// It is for the reconcile goroutine, a handler or the cycle observer, or for
// the caller before Run.
func (r *Reconciler) SetInterval(d time.Duration) {
	if d <= 0 {
		return
	}
	r.interval = d
}

// currentInterval returns the time between two cycles: cfg.Interval, or the
// value SetInterval set last.
func (r *Reconciler) currentInterval() time.Duration {
	return r.interval
}

// RegisterHandler adds a reconciliation handler invoked on drift detection.
// Handlers are called in registration order.
// RegisterHandler must be called before Run; it is not safe for concurrent use.
func (r *Reconciler) RegisterHandler(handler ReconcileHandler) {
	r.handlers = append(r.handlers, handler)
}

// RegisterDispatchHandler adds a dispatch handler invoked on every successful
// pull, regardless of drift.
// Handlers are called in registration order.
// RegisterDispatchHandler must be called before Run; it is not safe for
// concurrent use.
func (r *Reconciler) RegisterDispatchHandler(handler DispatchHandler) {
	r.dispatchHandlers = append(r.dispatchHandlers, handler)
}

// SetCycleObserver sets fn to run once at the end of every cycle whose fetch
// succeeded, with the pulled snapshot: after the reconcile handlers, with
// drift or without, and also when a handler failed. A panicking observer is
// logged and otherwise ignored. The state store writes from here rather than
// from a dispatch handler, so a pulled state that kills the process while it
// is applied is never stored.
// SetCycleObserver must be called before Run; it is not safe for concurrent
// use.
func (r *Reconciler) SetCycleObserver(fn DispatchHandler) {
	r.observer = fn
}

// TriggerReconcile requests an immediate reconciliation cycle.
// Multiple rapid calls are coalesced — only one extra cycle runs.
func (r *Reconciler) TriggerReconcile() {
	select {
	case r.triggerCh <- struct{}{}:
	default:
		// Already a trigger pending; coalesce.
	}
}

// Run starts the reconciliation loop. It blocks until ctx is cancelled.
// The first cycle runs immediately; subsequent cycles run at the interval
// (cfg.Interval, or the value SetInterval set last) or when TriggerReconcile
// is called. Under a maximum age (see
// SetMaxAgeSeconds), a timer armed after every cycle fires when the last
// successful pull, or the restore, grows older than MaxAge, and Run then
// withdraws the desired state.
func (r *Reconciler) Run(ctx context.Context, nodeID string) error {
	if r.client == nil {
		return errors.New("reconcile: client is nil")
	}
	if nodeID == "" {
		return errors.New("reconcile: nodeID is empty")
	}

	r.logger.Info("reconciler started",
		"component", "reconcile",
		"node_id", nodeID,
		"interval", r.currentInterval(),
	)

	// The expiry timer is armed for the time the desired state passes its
	// maximum age, and disarmed while there is none. A cycle runs between
	// two selects, so re-arming after every cycle also covers a Restore
	// before Run.
	expiry := time.NewTimer(time.Hour)
	expiry.Stop()
	defer expiry.Stop()
	var expired <-chan time.Time
	rearm := func() {
		expiry.Stop()
		expired = nil
		if d, ok := r.expiryIn(); ok {
			expiry.Reset(d)
			expired = expiry.C
		}
	}

	// First cycle runs immediately.
	r.runCycle(ctx, nodeID)
	rearm()

	// ticking is the interval the ticker runs on. A cycle after which the
	// interval differs (see SetInterval) resets the ticker to it, so the
	// next cycle comes one new interval after that cycle.
	ticking := r.currentInterval()
	ticker := time.NewTicker(ticking)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			r.logger.Info("reconciler stopped",
				"component", "reconcile",
				"node_id", nodeID,
			)
			return ctx.Err()

		case <-ticker.C:
			r.runCycle(ctx, nodeID)
			if d := r.currentInterval(); d != ticking {
				ticking = d
				ticker.Reset(ticking)
			}
			rearm()

		case <-r.triggerCh:
			r.runCycle(ctx, nodeID)
			// Reset the ticker after a triggered cycle.
			ticking = r.currentInterval()
			ticker.Reset(ticking)
			rearm()

		case <-expired:
			// The timer runs on the wall clock and the age on r.now, so the
			// age is checked again before anything is withdrawn.
			if d, ok := r.expiryIn(); ok && d <= 0 {
				r.withdraw(ctx)
			}
			rearm()
		}
	}
}

// runCycle performs a single reconciliation cycle: fetch → diff → handle → update snapshot.
// A successful fetch records the time of the pull and takes the pull's
// state_freshness block before any handler runs, and it drops a pending
// withdrawal in favour of reapply; a failed fetch retries a pending
// withdrawal.
func (r *Reconciler) runCycle(ctx context.Context, nodeID string) {
	start := time.Now()

	desired, err := r.client.FetchState(ctx, nodeID)
	if err != nil {
		// Don't log if the context was cancelled (graceful shutdown).
		if ctx.Err() == nil {
			// A refused credential is logged at Debug: the heartbeat names
			// the cause once when it parks the agent, and every cycle until
			// a probe is accepted would repeat it as a Warn.
			level := slog.LevelWarn
			if errors.Is(err, api.ErrCredentialRefused) {
				level = slog.LevelDebug
			}
			r.logger.Log(ctx, level, "FetchState failed",
				"component", "reconcile",
				"node_id", nodeID,
				"error", err,
			)
		}
		r.retryWithdrawal(ctx)
		return
	}
	r.lastPull = r.now()
	r.withdrawn = false
	if r.pending != nil {
		// The pull replaces the withdrawal: this cycle removes what the pull
		// no longer lists and writes every pulled peer again.
		r.pending = nil
		r.reapply = true
	}
	r.takeFreshness(desired.StateFreshness)

	// Delivery-queue blocks are consumed on every successful pull: an unchanged
	// snapshot must still redeliver entries, so dispatch runs before the
	// empty-diff short-circuit can skip the rest of the cycle.
	for i, handler := range r.dispatchHandlers {
		r.safeDispatch(ctx, handler, desired, i)
	}

	current := r.snapshot.Get()
	diff := ComputeDiff(desired, &current)
	if r.reapply {
		reapplyPeers(&diff, desired.Peers)
	}

	if diff.IsEmpty() && !r.reapply {
		r.logger.Debug("no drift detected",
			"component", "reconcile",
			"node_id", nodeID,
			"duration", time.Since(start),
		)
		r.observe(ctx, desired)
		return
	}

	// Invoke all handlers, tracking which had errors.
	handlerFailed := r.invokeHandlers(ctx, desired, diff)

	// Update snapshot only if no handler failed.
	if !handlerFailed {
		r.snapshot.Update(desired)
		r.reapply = false
	}

	r.logger.Info("reconciliation cycle completed",
		"component", "reconcile",
		"node_id", nodeID,
		"drift", diff.Summary(),
		"duration", time.Since(start),
		"handler_failed", handlerFailed,
	)
	r.observe(ctx, desired)
}

// invokeHandlers calls each registered handler with panic recovery.
// Returns true if any handler returned an error or panicked.
func (r *Reconciler) invokeHandlers(ctx context.Context, desired *api.NodeStateSnapshot, diff StateDiff) bool {
	anyFailed := false
	for i, handler := range r.handlers {
		if err := r.safeInvoke(ctx, handler, desired, diff); err != nil {
			r.logger.Error("handler failed",
				"component", "reconcile",
				"handler_index", i,
				"error", err,
			)
			anyFailed = true
		}
	}
	return anyFailed
}

// safeInvoke calls a handler with panic recovery.
func (r *Reconciler) safeInvoke(ctx context.Context, handler ReconcileHandler, desired *api.NodeStateSnapshot, diff StateDiff) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("handler panicked: %v\n%s", v, debug.Stack())
		}
	}()
	return handler(ctx, desired, diff)
}

// safeDispatch calls a dispatch handler with panic recovery. A panicking
// dispatch handler is logged and otherwise ignored: it never counts as a
// handler failure and never prevents the snapshot update.
func (r *Reconciler) safeDispatch(ctx context.Context, handler DispatchHandler, desired *api.NodeStateSnapshot, index int) {
	defer func() {
		if v := recover(); v != nil {
			r.logger.Error("dispatch handler panicked",
				"component", "reconcile",
				"handler_index", index,
				"error", fmt.Errorf("%v\n%s", v, debug.Stack()),
			)
		}
	}()
	handler(ctx, desired)
}

// observe calls the cycle observer with panic recovery, as safeDispatch calls
// a dispatch handler.
func (r *Reconciler) observe(ctx context.Context, desired *api.NodeStateSnapshot) {
	if r.observer == nil {
		return
	}
	defer func() {
		if v := recover(); v != nil {
			r.logger.Error("cycle observer panicked",
				"component", "reconcile",
				"error", fmt.Errorf("%v\n%s", v, debug.Stack()),
			)
		}
	}()
	r.observer(ctx, desired)
}
