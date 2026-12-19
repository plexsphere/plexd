package tunnel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
)

// countingHandler counts emitted log records by message so a test can pin log
// cadence — that a settled entry warns exactly once across repeated pulls, for
// instance, rather than once per pull. It also keeps the level each message was
// emitted at, so a test can pin that a routine outcome is not warned about, and
// the attributes it last carried.
type countingHandler struct {
	mu     sync.Mutex
	counts map[string]int
	levels map[string]slog.Level
	attrs  map[string]map[string]string
}

func newCountingHandler() *countingHandler {
	return &countingHandler{
		counts: make(map[string]int),
		levels: make(map[string]slog.Level),
		attrs:  make(map[string]map[string]string),
	}
}

func (h *countingHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *countingHandler) Handle(_ context.Context, rec slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.counts[rec.Message]++
	h.levels[rec.Message] = rec.Level
	attrs := make(map[string]string)
	rec.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.String()
		return true
	})
	h.attrs[rec.Message] = attrs
	return nil
}

func (h *countingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h *countingHandler) WithGroup(string) slog.Handler { return h }

func (h *countingHandler) count(msg string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.counts[msg]
}

// level returns the level msg was last emitted at. It is meaningful only for a
// message the caller has already pinned a count on.
func (h *countingHandler) level(msg string) slog.Level {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.levels[msg]
}

// attr returns the value of the attribute key on the last record emitted with
// msg, or "" when that record carried no such attribute.
func (h *countingHandler) attr(msg, key string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.attrs[msg][key]
}

// newTestDispatcher wires a Dispatcher onto a real SessionManager. The manager
// keeps the default logger; only the dispatcher logs into the counting handler,
// so the counts belong to the dispatch decisions alone.
func newTestDispatcher(t *testing.T, cfg Config) (*Dispatcher, *SessionManager, *mockReporter, *countingHandler) {
	t.Helper()
	mgr := newTestManager(t, cfg)
	reporter := &mockReporter{}
	logs := newCountingHandler()
	return NewDispatcher(mgr, reporter, slog.New(logs)), mgr, reporter, logs
}

// sessionsSnapshot builds the pull snapshot the dispatcher consumes. The block
// is populated even with no entries: that is the contract form of "this node has
// no live sessions", distinct from a snapshot whose block is absent.
func sessionsSnapshot(entries ...api.NodeStateSession) *api.NodeStateSnapshot {
	if entries == nil {
		entries = []api.NodeStateSession{}
	}
	return &api.NodeStateSnapshot{Sessions: &entries}
}

// echoSession builds a valid tcp entry pointing at a local echo server.
func echoSession(t *testing.T, sessionID, echoAddr string) api.NodeStateSession {
	t.Helper()
	host, portStr, _ := net.SplitHostPort(echoAddr)
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("Atoi(%q) error: %v", portStr, err)
	}
	return tcpSession(sessionID, host, port, time.Now().Add(5*time.Minute))
}

// plexdKeeperRecorder is a desktop.Keeper that records what it is asked. end
// and sweep, when set, decide what End and Sweep return.
type plexdKeeperRecorder struct {
	end   func(ctx context.Context, sessionID string) error
	sweep func(ctx context.Context) error

	mu sync.Mutex
	// ends are the ids End was asked for, and endsLeft the time each call's
	// context had left, or -1 for none.
	ends     []string
	endsLeft []time.Duration
	// sweeps are the live ids of each Sweep, sorted, and sweepsLeft the time
	// each call's context had left, or -1 for none.
	sweeps     [][]string
	sweepsLeft []time.Duration
}

func plexdTimeLeft(ctx context.Context) time.Duration {
	if deadline, ok := ctx.Deadline(); ok {
		return time.Until(deadline)
	}
	return -1
}

func (k *plexdKeeperRecorder) End(ctx context.Context, sessionID string) error {
	k.mu.Lock()
	k.ends = append(k.ends, sessionID)
	k.endsLeft = append(k.endsLeft, plexdTimeLeft(ctx))
	end := k.end
	k.mu.Unlock()
	if end != nil {
		return end(ctx, sessionID)
	}
	return nil
}

func (k *plexdKeeperRecorder) Sweep(ctx context.Context, live []string) error {
	k.mu.Lock()
	k.sweeps = append(k.sweeps, slices.Sorted(slices.Values(live)))
	k.sweepsLeft = append(k.sweepsLeft, plexdTimeLeft(ctx))
	sweep := k.sweep
	k.mu.Unlock()
	if sweep != nil {
		return sweep(ctx)
	}
	return nil
}

// recorded returns copies of what the keeper was asked so far.
func (k *plexdKeeperRecorder) recorded() (ends []string, sweeps [][]string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.ends), slices.Clone(k.sweeps)
}

// sweepDesktopEntry builds a new_desktop entry of the pull's sessions block.
// desktopEntry builds only where desktop sessions are served.
func sweepDesktopEntry(sessionID string, expiresAt time.Time) api.NodeStateSession {
	return api.NodeStateSession{
		SessionID: sessionID,
		JTI:       sessionID,
		Kind:      api.SessionKindDesktop,
		Target:    api.SessionTarget{Desktop: &api.SessionTargetDesktop{Mode: api.DesktopModeNewDesktop, User: "alice"}},
		ExpiresAt: expiresAt,
	}
}

// errSweepNoScreen is what sweepNoScreen answers an attach with.
var errSweepNoScreen = errors.New("tunnel: this test serves no screen")

// sweepNoScreen opens no screen and drops the rows of desktop sessions. It
// stands in for both where a test provisions desktop sessions and attaches no
// viewer.
type sweepNoScreen struct{}

func (sweepNoScreen) Open(context.Context, desktop.OpenRequest, func()) (desktop.Source, error) {
	return nil, errSweepNoScreen
}

func (sweepNoScreen) ReportDesktopActivity(context.Context, string, api.DesktopActivity) error {
	return nil
}

// sweepDesktopDeps are desktop session deps complete enough for the manager to
// provision a desktop session, with keeper as their Keeper.
func sweepDesktopDeps(keeper desktop.Keeper) DesktopSessionDeps {
	return DesktopSessionDeps{
		Keys:   staticKeys{},
		Opener: sweepNoScreen{},
		Connect: func(context.Context, *desktop.Negotiation, desktop.Source, desktop.StreamConfig) (desktop.Stream, error) {
			return nil, errSweepNoScreen
		},
		STUNServers: func() []string { return nil },
		Reporter:    sweepNoScreen{},
		Keeper:      keeper,
	}
}

// recordCloses registers an on-closed callback collecting every close.
func recordCloses(mgr *SessionManager) (*sync.Mutex, *[]closedRecord) {
	var (
		mu      sync.Mutex
		records []closedRecord
	)
	mgr.SetOnClosed(func(sessionID, reason string, info *ClosedSessionInfo) {
		mu.Lock()
		defer mu.Unlock()
		records = append(records, closedRecord{sessionID: sessionID, reason: reason, info: info})
	})
	return &mu, &records
}

func TestDispatcher_ProvisionsTCPEntry(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, reporter, _ := newTestDispatcher(t, Config{})

	d.Handle(context.Background(), sessionsSnapshot(echoSession(t, "sess-tcp", echoAddr)))

	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected ActiveCount()=1, got %d", mgr.ActiveCount())
	}

	reporter.mu.Lock()
	defer reporter.mu.Unlock()
	if len(reporter.startedCalls) != 1 {
		t.Fatalf("expected 1 started row, got %d", len(reporter.startedCalls))
	}
	got := reporter.startedCalls[0]
	if got.SessionID != "sess-tcp" {
		t.Errorf("started row session_id = %q, want %q", got.SessionID, "sess-tcp")
	}
	// The row's listener_endpoint is the address the listener actually bound.
	if want := sessionListenAddr(t, mgr, "sess-tcp"); got.ListenerEndpoint != want {
		t.Errorf("started row listener_endpoint = %q, want %q", got.ListenerEndpoint, want)
	}
}

func TestDispatcher_ReObservedEntryIsNotReprovisioned(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, reporter, _ := newTestDispatcher(t, Config{})

	entry := echoSession(t, "sess-repeat", echoAddr)
	snapshot := sessionsSnapshot(entry)
	d.Handle(context.Background(), snapshot)
	addr := sessionListenAddr(t, mgr, "sess-repeat")

	// The block keeps serving the entry for the life of the session; that is a
	// re-observation, not a second setup.
	d.Handle(context.Background(), snapshot)
	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 1 {
		t.Errorf("expected ActiveCount()=1, got %d", mgr.ActiveCount())
	}
	if got := sessionListenAddr(t, mgr, "sess-repeat"); got != addr {
		t.Errorf("listener address changed from %q to %q", addr, got)
	}
	reporter.mu.Lock()
	defer reporter.mu.Unlock()
	if len(reporter.startedCalls) != 1 {
		t.Errorf("expected 1 started row across three pulls, got %d", len(reporter.startedCalls))
	}
}

func TestDispatcher_DrainBeforeExpiryClosesAsDrained(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, _, _ := newTestDispatcher(t, Config{})
	mu, records := recordCloses(mgr)

	d.Handle(context.Background(), sessionsSnapshot(echoSession(t, "sess-drain", echoAddr)))

	// The entry disappears while the session still has time on it. That may be a
	// revocation or a control plane that failed to serve the entry, so the node
	// records a local close instead of asserting an operator action.
	d.Handle(context.Background(), sessionsSnapshot())

	if mgr.ActiveCount() != 0 {
		t.Errorf("expected ActiveCount()=0 after the drain, got %d", mgr.ActiveCount())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(*records) != 1 {
		t.Fatalf("expected 1 close, got %d", len(*records))
	}
	if (*records)[0].reason != reasonDrained {
		t.Errorf("close reason = %q, want %q", (*records)[0].reason, reasonDrained)
	}
	if got := TerminatedByFromReason((*records)[0].reason); got != api.TerminatedByPlexdClose {
		t.Errorf("terminated_by = %q, want %q", got, api.TerminatedByPlexdClose)
	}
}

func TestDispatcher_DrainAtExpiryClosesAsExpired(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, _, _ := newTestDispatcher(t, Config{})
	mu, records := recordCloses(mgr)

	d.Handle(context.Background(), sessionsSnapshot(echoSession(t, "sess-expire", echoAddr)))

	// Backdate the capped local expiry rather than waiting one out: a real wait
	// races the manager's own expiry timer, which would close the session first
	// and leave the teardown pass nothing to discriminate. The write is under the
	// manager's lock, the same lock ActiveSessions reads the value under.
	mgr.mu.Lock()
	mgr.sessions["sess-expire"].(*Session).expiresAt = time.Now().Add(-time.Second)
	mgr.mu.Unlock()

	d.Handle(context.Background(), sessionsSnapshot())

	mu.Lock()
	defer mu.Unlock()
	if len(*records) != 1 {
		t.Fatalf("expected 1 close, got %d", len(*records))
	}
	if (*records)[0].reason != reasonExpired {
		t.Errorf("close reason = %q, want %q", (*records)[0].reason, reasonExpired)
	}
	if got := TerminatedByFromReason((*records)[0].reason); got != api.TerminatedByTTLExpired {
		t.Errorf("terminated_by = %q, want %q", got, api.TerminatedByTTLExpired)
	}
}

func TestDispatcher_EmptyBlockTearsDownEverything(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, _, _ := newTestDispatcher(t, Config{})

	d.Handle(context.Background(), sessionsSnapshot(
		echoSession(t, "sess-a", echoAddr),
		echoSession(t, "sess-b", echoAddr),
	))
	if mgr.ActiveCount() != 2 {
		t.Fatalf("expected ActiveCount()=2, got %d", mgr.ActiveCount())
	}

	d.Handle(context.Background(), sessionsSnapshot())

	if mgr.ActiveCount() != 0 {
		t.Errorf("expected ActiveCount()=0 after the drain, got %d", mgr.ActiveCount())
	}
}

// TestDispatcher_UnpopulatedBlockLeavesSessionsAlone pins the difference between
// "no live sessions" and "no sessions block". A control plane rolled back to a
// build predating the block, or one degraded response that omits or nulls the
// key, decodes to a nil block — reading that as an empty one would kill every
// live operator forward on every node that pulls from it.
func TestDispatcher_UnpopulatedBlockLeavesSessionsAlone(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, _, logs := newTestDispatcher(t, Config{})
	mu, records := recordCloses(mgr)

	d.Handle(context.Background(), sessionsSnapshot(echoSession(t, "sess-keep", echoAddr)))
	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected ActiveCount()=1, got %d", mgr.ActiveCount())
	}

	d.Handle(context.Background(), &api.NodeStateSnapshot{})

	if mgr.ActiveCount() != 1 {
		t.Errorf("expected the session to survive a snapshot without a sessions block, ActiveCount()=%d", mgr.ActiveCount())
	}
	mu.Lock()
	if len(*records) != 0 {
		t.Errorf("expected no close, got %d", len(*records))
	}
	mu.Unlock()
	if n := logs.count("state snapshot carries no sessions block; leaving live sessions alone"); n != 1 {
		t.Errorf("missing block logged %d times, want 1", n)
	}

	// The entry is still known, so the block coming back is a re-observation
	// rather than a second setup.
	d.Handle(context.Background(), sessionsSnapshot(echoSession(t, "sess-keep", echoAddr)))
	if mgr.ActiveCount() != 1 {
		t.Errorf("expected ActiveCount()=1 once the block is served again, got %d", mgr.ActiveCount())
	}
}

func TestDispatcher_EmptySessionIDDropped(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, reporter, logs := newTestDispatcher(t, Config{})

	entry := echoSession(t, "", echoAddr)
	snapshot := sessionsSnapshot(entry)
	d.Handle(context.Background(), snapshot)
	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 0 {
		t.Errorf("expected ActiveCount()=0, got %d", mgr.ActiveCount())
	}
	// Unlike every other refusal, a malformed entry has no id to settle under, so
	// it is re-logged for as long as the control plane serves it.
	if n := logs.count("session entry carries no session_id; dropping"); n != 2 {
		t.Errorf("drop logged %d times across two pulls, want 2", n)
	}
	reporter.mu.Lock()
	defer reporter.mu.Unlock()
	if len(reporter.startedCalls) != 0 {
		t.Errorf("expected no started row, got %d", len(reporter.startedCalls))
	}
}

func TestDispatcher_ZeroExpiresAtSettled(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, _, logs := newTestDispatcher(t, Config{})

	entry := echoSession(t, "sess-no-expiry", echoAddr)
	entry.ExpiresAt = time.Time{}
	snapshot := sessionsSnapshot(entry)

	d.Handle(context.Background(), snapshot)
	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 0 {
		t.Errorf("expected ActiveCount()=0, got %d", mgr.ActiveCount())
	}
	if n := logs.count("session carries no expires_at; refusing to provision"); n != 1 {
		t.Errorf("refusal warned %d times across two pulls, want 1", n)
	}
}

func TestDispatcher_LapsedExpiresAtSettled(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, _, logs := newTestDispatcher(t, Config{})

	entry := echoSession(t, "sess-lapsed", echoAddr)
	entry.ExpiresAt = time.Now().Add(-time.Minute)
	snapshot := sessionsSnapshot(entry)

	d.Handle(context.Background(), snapshot)
	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 0 {
		t.Errorf("expected ActiveCount()=0, got %d", mgr.ActiveCount())
	}
	// A lapsed entry is the control plane's to drain, so it is noted once at
	// info and never warned about.
	if n := logs.count("session expired; waiting for the control plane to drain the entry"); n != 1 {
		t.Errorf("lapse logged %d times across two pulls, want 1", n)
	}
	if n := logs.count("session carries no expires_at; refusing to provision"); n != 0 {
		t.Errorf("a lapsed entry must not be reported as missing expires_at, got %d warnings", n)
	}
}

func TestDispatcher_UnsupportedKindsSettled(t *testing.T) {
	d, mgr, reporter, logs := newTestDispatcher(t, Config{})

	expires := time.Now().Add(5 * time.Minute)
	snapshot := sessionsSnapshot(
		api.NodeStateSession{
			SessionID: "sess-k8s",
			Kind:      api.SessionKindK8s,
			Target:    api.SessionTarget{K8s: &api.SessionTargetK8s{User: "ops"}},
			ExpiresAt: expires,
		},
	)

	d.Handle(context.Background(), snapshot)
	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 0 {
		t.Errorf("expected ActiveCount()=0, got %d", mgr.ActiveCount())
	}
	// One warning per entry, not one per entry per pull.
	if n := logs.count("unsupported session kind; no listener provisioned"); n != 1 {
		t.Errorf("unsupported-kind warned %d times, want 1 (once per entry)", n)
	}
	reporter.mu.Lock()
	defer reporter.mu.Unlock()
	if len(reporter.startedCalls) != 0 {
		t.Errorf("expected no started row, got %d", len(reporter.startedCalls))
	}
}

func TestDispatcher_TargetMismatchSettled(t *testing.T) {
	echoAddr := startEchoServer(t)
	host, portStr, _ := net.SplitHostPort(echoAddr)
	port, _ := strconv.Atoi(portStr)
	expires := time.Now().Add(5 * time.Minute)

	noTarget := tcpSession("sess-no-target", host, port, expires)
	noTarget.Target = api.SessionTarget{}

	twoTargets := tcpSession("sess-two-targets", host, port, expires)
	twoTargets.Target.SSH = &api.SessionTargetSSH{User: "ops"}

	desktopBeside := tcpSession("sess-desktop-beside", host, port, expires)
	desktopBeside.Target.Desktop = &api.SessionTargetDesktop{Mode: api.DesktopModeCurrentScreen}

	for _, tt := range []struct {
		name  string
		entry api.NodeStateSession
	}{
		{"tcp kind without tcp target", noTarget},
		{"tcp kind with a second target member", twoTargets},
		{"tcp kind with a desktop target beside it", desktopBeside},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d, mgr, reporter, logs := newTestDispatcher(t, Config{})
			snapshot := sessionsSnapshot(tt.entry)

			d.Handle(context.Background(), snapshot)
			d.Handle(context.Background(), snapshot)

			if mgr.ActiveCount() != 0 {
				t.Errorf("expected ActiveCount()=0, got %d", mgr.ActiveCount())
			}
			if n := logs.count("session target does not match kind"); n != 1 {
				t.Errorf("mismatch warned %d times across two pulls, want 1", n)
			}
			reporter.mu.Lock()
			defer reporter.mu.Unlock()
			if len(reporter.startedCalls) != 0 {
				t.Errorf("expected no started row, got %d", len(reporter.startedCalls))
			}
		})
	}
}

// TestDispatcher_UnknownKindSettled covers a kind outside the three the contract
// names — a later control plane emitting a fourth one. The target is well formed,
// so the operator is told the kind is unrecognised rather than sent to inspect a
// target that is fine.
func TestDispatcher_UnknownKindSettled(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, reporter, logs := newTestDispatcher(t, Config{})

	entry := echoSession(t, "sess-unknown-kind", echoAddr)
	entry.Kind = "vpn"
	snapshot := sessionsSnapshot(entry)

	d.Handle(context.Background(), snapshot)
	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 0 {
		t.Errorf("expected ActiveCount()=0, got %d", mgr.ActiveCount())
	}
	if n := logs.count("unrecognised session kind; no listener provisioned"); n != 1 {
		t.Errorf("unrecognised kind warned %d times across two pulls, want 1", n)
	}
	if n := logs.count("session target does not match kind"); n != 0 {
		t.Errorf("an unrecognised kind must not be reported as a target mismatch, got %d warnings", n)
	}
	reporter.mu.Lock()
	defer reporter.mu.Unlock()
	if len(reporter.startedCalls) != 0 {
		t.Errorf("expected no started row, got %d", len(reporter.startedCalls))
	}
}

func TestDispatcher_TunnelingDisabledSettledPermanently(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, _, logs := newTestDispatcher(t, Config{
		Enabled:        false,
		MaxSessions:    10,
		DefaultTimeout: 5 * time.Minute,
	})

	snapshot := sessionsSnapshot(echoSession(t, "sess-disabled", echoAddr))
	d.Handle(context.Background(), snapshot)
	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 0 {
		t.Errorf("expected ActiveCount()=0, got %d", mgr.ActiveCount())
	}
	// Disabled tunneling is a configuration decision, so it is settled once
	// rather than retried on every pull.
	if n := logs.count("tunneling is disabled; no listener provisioned"); n != 1 {
		t.Errorf("disabled warned %d times across two pulls, want 1", n)
	}
	if n := logs.count("session listener setup failed"); n != 0 {
		t.Errorf("disabled must not be reported as a setup failure, got %d warnings", n)
	}
}

func TestDispatcher_CapacityFailureIsRetried(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, reporter, logs := newTestDispatcher(t, Config{
		Enabled:        true,
		MaxSessions:    1,
		DefaultTimeout: 5 * time.Minute,
	})

	snapshot := sessionsSnapshot(
		echoSession(t, "sess-cap-1", echoAddr),
		echoSession(t, "sess-cap-2", echoAddr),
	)
	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected ActiveCount()=1 at capacity, got %d", mgr.ActiveCount())
	}
	if n := logs.count("session listener setup failed"); n != 1 {
		t.Fatalf("capacity failure warned %d times, want 1", n)
	}

	// The rejected entry was left unsettled, so a freed slot lets the next pull
	// provision it.
	mgr.CloseSession("sess-cap-1", reasonDrained)
	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 1 {
		t.Errorf("expected ActiveCount()=1 after the retry, got %d", mgr.ActiveCount())
	}
	reporter.mu.Lock()
	defer reporter.mu.Unlock()
	if len(reporter.startedCalls) != 2 {
		t.Fatalf("expected 2 started rows, got %d", len(reporter.startedCalls))
	}
	if got := reporter.startedCalls[1].SessionID; got != "sess-cap-2" {
		t.Errorf("second started row session_id = %q, want %q", got, "sess-cap-2")
	}
}

func TestDispatcher_ReissuedIDIsReprovisioned(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, reporter, _ := newTestDispatcher(t, Config{})

	snapshot := sessionsSnapshot(echoSession(t, "sess-reissued", echoAddr))
	d.Handle(context.Background(), snapshot)

	// The drain prunes the id, so the control plane may reuse it for a freshly
	// issued session.
	d.Handle(context.Background(), sessionsSnapshot())
	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 1 {
		t.Errorf("expected ActiveCount()=1 after reissue, got %d", mgr.ActiveCount())
	}
	reporter.mu.Lock()
	defer reporter.mu.Unlock()
	if len(reporter.startedCalls) != 2 {
		t.Errorf("expected 2 started rows, got %d", len(reporter.startedCalls))
	}
}

func TestDispatcher_LocallyClosedSessionIsNotReprovisioned(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, reporter, _ := newTestDispatcher(t, Config{})

	snapshot := sessionsSnapshot(echoSession(t, "sess-local-close", echoAddr))
	d.Handle(context.Background(), snapshot)

	// An idle or local-expiry close ends the session while its entry lingers in
	// the block. The entry is settled, so it must not come back up.
	mgr.CloseSession("sess-local-close", reasonIdle)
	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 0 {
		t.Errorf("expected ActiveCount()=0, got %d", mgr.ActiveCount())
	}
	reporter.mu.Lock()
	defer reporter.mu.Unlock()
	if len(reporter.startedCalls) != 1 {
		t.Errorf("expected 1 started row, got %d", len(reporter.startedCalls))
	}
}

// TestDispatcher_DoesNotReprovisionSessionClosedByReaddress covers a tcp
// session that SetMeshIP closed while its entry still stands in the block. Its
// started row was delivered, so the entry is settled, and the unchanged block
// of the next pull must not bind it again on the new address.
func TestDispatcher_DoesNotReprovisionSessionClosedByReaddress(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, reporter, _ := newTestDispatcher(t, Config{})
	mu, records := recordCloses(mgr)

	snapshot := sessionsSnapshot(echoSession(t, "sess-readdressed", echoAddr))
	d.Handle(context.Background(), snapshot)
	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected the listener to be up, ActiveCount()=%d", mgr.ActiveCount())
	}

	// The host can bind the new address, so a second provision would succeed
	// and show below rather than fail on the bind.
	mgr.SetMeshIP(secondLoopback(t))
	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 0 {
		t.Errorf("expected ActiveCount()=0, got %d", mgr.ActiveCount())
	}
	reporter.mu.Lock()
	if len(reporter.startedCalls) != 1 {
		t.Errorf("started rows = %d, want 1: the readdressed entry must not be provisioned again", len(reporter.startedCalls))
	}
	reporter.mu.Unlock()
	mu.Lock()
	defer mu.Unlock()
	if len(*records) != 1 || (*records)[0].reason != reasonReaddressed {
		t.Errorf("closes = %+v, want one with reason %q", *records, reasonReaddressed)
	}
}

// TestDispatcher_RevokedEntryIsNotReprovisioned covers the one entry the known
// set does not settle: a session whose started row is still outstanding. A pull
// rendered before the revocation committed can still carry its entry after the
// session_revoked event closed it, and without the revoked set the dispatcher
// would bind the listener of a revoked session again.
func TestDispatcher_RevokedEntryIsNotReprovisioned(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, reporter, logs := newTestDispatcher(t, Config{})
	mu, records := recordCloses(mgr)

	reporter.mu.Lock()
	reporter.startedErr = errors.New("control plane unreachable")
	reporter.mu.Unlock()

	snapshot := sessionsSnapshot(echoSession(t, "sess-revoked-outstanding", echoAddr))
	d.Handle(context.Background(), snapshot)
	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected the listener to be up, ActiveCount()=%d", mgr.ActiveCount())
	}

	trigger := newFakeTrigger()
	env := revokedEnvelope(revocationPayload(t, "sess-revoked-outstanding", api.RevokeReasonOperatorRequest))
	if err := d.SessionRevokedHandler(trigger)(context.Background(), env); err != nil {
		t.Fatalf("handler error: %v", err)
	}
	trigger.wait(t)
	if mgr.ActiveCount() != 0 {
		t.Fatalf("expected the event to close the session, ActiveCount()=%d", mgr.ActiveCount())
	}

	// The stale pull still carries the entry.
	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 0 {
		t.Errorf("expected the revoked session to stay closed, ActiveCount()=%d", mgr.ActiveCount())
	}
	if n := logs.count(revokedSettledMsg); n != 1 {
		t.Errorf("%q logged %d times, want 1", revokedSettledMsg, n)
	}
	if lvl := logs.level(revokedSettledMsg); lvl != slog.LevelInfo {
		t.Errorf("%q logged at %v, want INFO", revokedSettledMsg, lvl)
	}
	reporter.mu.Lock()
	if len(reporter.startedCalls) != 1 {
		t.Errorf("started rows = %d, want 1: the revoked entry must not be provisioned again", len(reporter.startedCalls))
	}
	reporter.mu.Unlock()
	mu.Lock()
	if len(*records) != 1 {
		t.Errorf("expected 1 close, got %d", len(*records))
	}
	mu.Unlock()

	// Once the entry drains, the revoked set forgets the id like the other maps.
	d.Handle(context.Background(), sessionsSnapshot())
	d.revokedMu.Lock()
	defer d.revokedMu.Unlock()
	if len(d.revoked) != 0 {
		t.Errorf("revoked set holds %d ids after the drain, want 0", len(d.revoked))
	}
}

// hookHandler is a slog.Handler that runs hook whenever a record with message
// msg is emitted, so a test can act at the exact point a log line marks.
type hookHandler struct {
	msg  string
	hook func()
}

func (h *hookHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *hookHandler) Handle(_ context.Context, rec slog.Record) error {
	if rec.Message == h.msg && h.hook != nil {
		h.hook()
	}
	return nil
}

func (h *hookHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h *hookHandler) WithGroup(string) slog.Handler { return h }

// TestDispatcher_RevocationDuringProvisionClosesTheSession covers an event that
// lands after the provision loop checked the revoked set but before
// CreateSession made the session live. The handler then finds no live session
// to close, so Handle must close the listener it just bound, with the event's
// reason, instead of reporting it. The event is delivered from CreateSession's
// own log line about capping the grant, which it emits before it takes its
// lock: a grant past the 30-minute default cap makes it fire.
func TestDispatcher_RevocationDuringProvisionClosesTheSession(t *testing.T) {
	echoAddr := startEchoServer(t)
	hook := &hookHandler{msg: "session expiry capped below the granted expires_at; the session will end early"}
	mgr := NewSessionManager(Config{}, "127.0.0.1", "", slog.New(hook))
	t.Cleanup(mgr.Shutdown)
	reporter := &mockReporter{}
	logs := newCountingHandler()
	d := NewDispatcher(mgr, reporter, slog.New(logs))
	mu, records := recordCloses(mgr)
	trigger := newFakeTrigger()
	handler := d.SessionRevokedHandler(trigger)

	entry := echoSession(t, "sess-revoked-midway", echoAddr)
	entry.ExpiresAt = time.Now().Add(2 * time.Hour)
	env := revokedEnvelope(revocationPayload(t, entry.SessionID, api.RevokeReasonOperatorRequest))
	delivered := false
	hook.hook = func() {
		hook.hook = nil
		delivered = true
		if err := handler(context.Background(), env); err != nil {
			t.Errorf("handler error: %v", err)
		}
		// The handler's close runs before the session is live, so it finds
		// nothing to close.
		trigger.wait(t)
	}

	snapshot := sessionsSnapshot(entry)
	d.Handle(context.Background(), snapshot)
	if !delivered {
		t.Fatal("the revocation was not delivered while CreateSession ran")
	}
	if n := logs.count(revokedNoLiveMsg); n != 1 {
		t.Fatalf("%q logged %d times, want 1: the event did not land in the window", revokedNoLiveMsg, n)
	}

	if mgr.ActiveCount() != 0 {
		t.Errorf("expected the revoked session to be closed, ActiveCount()=%d", mgr.ActiveCount())
	}
	if n := logs.count(revokedDuringProvisionMsg); n != 1 {
		t.Errorf("%q logged %d times, want 1", revokedDuringProvisionMsg, n)
	}
	if lvl := logs.level(revokedDuringProvisionMsg); lvl != slog.LevelInfo {
		t.Errorf("%q logged at %v, want INFO", revokedDuringProvisionMsg, lvl)
	}

	// A later pull that still carries the entry leaves it closed.
	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 0 {
		t.Errorf("expected the revoked session to stay closed, ActiveCount()=%d", mgr.ActiveCount())
	}
	reporter.mu.Lock()
	if len(reporter.startedCalls) != 0 {
		t.Errorf("started rows = %d, want 0: a listener the event revoked must not be reported", len(reporter.startedCalls))
	}
	reporter.mu.Unlock()
	mu.Lock()
	defer mu.Unlock()
	if len(*records) != 1 || (*records)[0].reason != reasonRevoked {
		t.Errorf("closes = %+v, want one with reason %q", *records, reasonRevoked)
	}
}

func TestDispatcher_RevokedReportedEntryStaysClosed(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, reporter, _ := newTestDispatcher(t, Config{})
	mu, records := recordCloses(mgr)

	snapshot := sessionsSnapshot(echoSession(t, "sess-revoked-reported", echoAddr))
	d.Handle(context.Background(), snapshot)

	trigger := newFakeTrigger()
	env := revokedEnvelope(revocationPayload(t, "sess-revoked-reported", api.RevokeReasonOperatorRequest))
	if err := d.SessionRevokedHandler(trigger)(context.Background(), env); err != nil {
		t.Fatalf("handler error: %v", err)
	}
	trigger.wait(t)

	d.Handle(context.Background(), snapshot)
	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 0 {
		t.Errorf("expected the revoked session to stay closed, ActiveCount()=%d", mgr.ActiveCount())
	}
	reporter.mu.Lock()
	if len(reporter.startedCalls) != 1 {
		t.Errorf("started rows = %d, want 1", len(reporter.startedCalls))
	}
	reporter.mu.Unlock()
	mu.Lock()
	defer mu.Unlock()
	if len(*records) != 1 || (*records)[0].reason != reasonRevoked {
		t.Errorf("closes = %+v, want one with reason %q", *records, reasonRevoked)
	}
}

// TestDispatcher_DrainBeforeEventReportsPlexdClose pins the race the event
// cannot win: a pull that lands between the revocation's commit and the event
// drains the entry first, and the late event finds nothing left to close.
func TestDispatcher_DrainBeforeEventReportsPlexdClose(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, _, logs := newTestDispatcher(t, Config{})
	mu, records := recordCloses(mgr)

	d.Handle(context.Background(), sessionsSnapshot(echoSession(t, "sess-drained-first", echoAddr)))
	d.Handle(context.Background(), sessionsSnapshot())

	trigger := newFakeTrigger()
	env := revokedEnvelope(revocationPayload(t, "sess-drained-first", api.RevokeReasonOperatorRequest))
	if err := d.SessionRevokedHandler(trigger)(context.Background(), env); err != nil {
		t.Fatalf("handler error: %v", err)
	}
	trigger.wait(t)

	if n := logs.count(revokedNoLiveMsg); n != 1 {
		t.Errorf("%q logged %d times, want 1", revokedNoLiveMsg, n)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(*records) != 1 {
		t.Fatalf("expected 1 close, got %d", len(*records))
	}
	if (*records)[0].reason != reasonDrained {
		t.Errorf("close reason = %q, want %q", (*records)[0].reason, reasonDrained)
	}
	if got := TerminatedByFromReason((*records)[0].reason); got != api.TerminatedByPlexdClose {
		t.Errorf("terminated_by = %q, want %q", got, api.TerminatedByPlexdClose)
	}
}

func TestDispatcher_IdleTimeoutClosesProvisionedSession(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, _, _ := newTestDispatcher(t, Config{})
	mu, records := recordCloses(mgr)

	entry := echoSession(t, "sess-idle", echoAddr)
	entry.IdleTimeoutSeconds = 1
	d.Handle(context.Background(), sessionsSnapshot(entry))

	// Nothing ever connects, so the window runs out from the listener bind.
	waitForCondition(t, 4*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(*records) == 1
	})

	mu.Lock()
	defer mu.Unlock()
	if (*records)[0].reason != reasonIdle {
		t.Errorf("close reason = %q, want %q", (*records)[0].reason, reasonIdle)
	}
	if got := TerminatedByFromReason((*records)[0].reason); got != api.TerminatedByIdleTimeout {
		t.Errorf("terminated_by = %q, want %q", got, api.TerminatedByIdleTimeout)
	}
}

// TestDispatcher_TeardownClosesConcurrently verifies the teardown pass closes
// drained sessions concurrently. Each close blocks on a bounded activity report,
// and the pass runs inline on the reconciler's single goroutine ahead of every
// reconcile handler, so closing serially would stall the whole cycle for
// MaxSessions times the per-report bound.
func TestDispatcher_TeardownClosesConcurrently(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, _, _ := newTestDispatcher(t, Config{})

	const (
		sessionCount = 8
		reportDelay  = 100 * time.Millisecond
	)

	entries := make([]api.NodeStateSession, 0, sessionCount)
	for i := 0; i < sessionCount; i++ {
		entries = append(entries, echoSession(t, "sess-teardown-"+strconv.Itoa(i), echoAddr))
	}
	d.Handle(context.Background(), sessionsSnapshot(entries...))
	if mgr.ActiveCount() != sessionCount {
		t.Fatalf("expected ActiveCount()=%d, got %d", sessionCount, mgr.ActiveCount())
	}

	var closed atomic.Int32
	mgr.SetOnClosed(func(sessionID, reason string, info *ClosedSessionInfo) {
		time.Sleep(reportDelay)
		closed.Add(1)
	})

	start := time.Now()
	d.Handle(context.Background(), sessionsSnapshot())
	elapsed := time.Since(start)

	if n := closed.Load(); int(n) != sessionCount {
		t.Fatalf("on-closed fired %d times, want %d", n, sessionCount)
	}
	// Serial closing takes sessionCount*reportDelay (800ms); concurrent closing
	// takes ~reportDelay. The midpoint (400ms) cleanly separates the two.
	if maxWant := sessionCount * reportDelay / 2; elapsed >= maxWant {
		t.Errorf("teardown took %v for %d sessions; want < %v (closes must run concurrently)", elapsed, sessionCount, maxWant)
	}
}

// TestDispatcher_DrainAndProvisionInOnePullAtCapacity pins the pass ordering:
// teardown runs before provisioning, which is the only thing that lets a node
// sitting at MaxSessions swap one session for another within a single pull.
func TestDispatcher_DrainAndProvisionInOnePullAtCapacity(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, reporter, _ := newTestDispatcher(t, Config{
		Enabled:        true,
		MaxSessions:    1,
		DefaultTimeout: 5 * time.Minute,
	})

	d.Handle(context.Background(), sessionsSnapshot(echoSession(t, "sess-out", echoAddr)))
	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected ActiveCount()=1, got %d", mgr.ActiveCount())
	}

	// One pull drains the old entry and carries a new one: the teardown has to
	// free the only slot before the provision pass needs it.
	d.Handle(context.Background(), sessionsSnapshot(echoSession(t, "sess-in", echoAddr)))

	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected ActiveCount()=1 after the swap, got %d", mgr.ActiveCount())
	}
	if _, ok := mgr.ActiveSessions()["sess-in"]; !ok {
		t.Errorf("ActiveSessions() = %v, want the newly served entry", mgr.ActiveSessions())
	}
	reporter.mu.Lock()
	defer reporter.mu.Unlock()
	if len(reporter.startedCalls) != 2 {
		t.Errorf("started rows = %d, want 2", len(reporter.startedCalls))
	}
}

// TestDispatcher_SessionLifetimeFollowsDispatchContext pins that a provisioned
// session is parented on the context Handle was called with, so the reconciler
// must hand it a long-lived one — its Run context, not a per-cycle one.
func TestDispatcher_SessionLifetimeFollowsDispatchContext(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, _, _ := newTestDispatcher(t, Config{})
	mu, records := recordCloses(mgr)

	ctx, cancel := context.WithCancel(context.Background())
	d.Handle(ctx, sessionsSnapshot(echoSession(t, "sess-ctx", echoAddr)))
	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected ActiveCount()=1, got %d", mgr.ActiveCount())
	}
	listenAddr := sessionListenAddr(t, mgr, "sess-ctx")

	// Cancelling the dispatch context closes the listener, so nothing reaches the
	// target through it any more.
	cancel()
	waitForCondition(t, 2*time.Second, func() bool {
		conn, err := net.DialTimeout("tcp", listenAddr, 200*time.Millisecond)
		if err != nil {
			return true
		}
		conn.Close()
		return false
	})

	// The manager still holds the session — nothing reported it closed — so the
	// listener died without a session_ended row.
	mu.Lock()
	defer mu.Unlock()
	if len(*records) != 0 {
		t.Errorf("expected no on-closed callback from a context cancellation, got %d", len(*records))
	}
}

// TestDispatcher_UndeliveredStartedRowKeepsListener covers the row that carries
// the ephemeral port the operator connects to: if it does not reach the control
// plane, the listener stays bound and the entry stays unsettled, so the next
// pull re-posts the row from the address that is actually bound. Tearing the
// listener down instead would forfeit the port, so a control plane too slow to
// answer within the bound would collect a session_ended row and a fresh, already
// stale listener_endpoint on every pull for the whole TTL of the entry.
func TestDispatcher_UndeliveredStartedRowKeepsListener(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, reporter, logs := newTestDispatcher(t, Config{})
	mu, records := recordCloses(mgr)

	reporter.mu.Lock()
	reporter.startedErr = errors.New("control plane unreachable")
	reporter.mu.Unlock()

	snapshot := sessionsSnapshot(echoSession(t, "sess-unreported", echoAddr))
	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected the listener to survive the dropped row, ActiveCount()=%d", mgr.ActiveCount())
	}
	listenAddr := sessionListenAddr(t, mgr, "sess-unreported")
	if n := logs.count("session started report failed; keeping the listener for the next pull to re-post it"); n != 1 {
		t.Errorf("report failure logged %d times, want 1", n)
	}
	mu.Lock()
	if len(*records) != 0 {
		t.Errorf("expected no session_ended row from a dropped started row, got %d", len(*records))
	}
	mu.Unlock()

	// A pull the report fails on again re-posts the row rather than settling the
	// entry, so the outstanding row is retried for as long as the entry stands.
	d.Handle(context.Background(), snapshot)

	// The entry was left unsettled, so the next pull re-posts it — this time with
	// a reporter that delivers.
	reporter.mu.Lock()
	reporter.startedErr = nil
	reporter.mu.Unlock()

	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 1 {
		t.Errorf("expected ActiveCount()=1 after the retry, got %d", mgr.ActiveCount())
	}
	// Once the row lands the entry is settled, so a further pull posts nothing.
	d.Handle(context.Background(), snapshot)

	reporter.mu.Lock()
	defer reporter.mu.Unlock()
	if len(reporter.startedCalls) != 3 {
		t.Fatalf("started rows = %d, want 3 (two dropped and the delivered retry)", len(reporter.startedCalls))
	}
	// Every attempt carries the endpoint the one listener holds: the operator is
	// never sent to a port that was rebound between pulls.
	for i, call := range reporter.startedCalls {
		if call.ListenerEndpoint != listenAddr {
			t.Errorf("started row %d listener_endpoint = %q, want %q", i, call.ListenerEndpoint, listenAddr)
		}
	}
}

// The two messages the started-row classification decides between, plus the one
// that keeps a settled-but-standing revoked entry visible.
const (
	goneMsg     = "session no longer live server-side; awaiting the drain"
	standingMsg = "revoked or expired session still stands in the block; its listener keeps forwarding until the drain"
)

// TestDispatcher_SessionGoneSettlesStartedRow covers the control plane answering
// the started row with its verdict that the session is no longer live. That
// verdict is durable — re-posting the row draws the identical status for as long
// as the entry stands — so the entry is settled instead of retried. It is not a
// teardown signal: the listener stays bound until the entry drains from the
// block, or a verified session_revoked event naming the session closes it.
func TestDispatcher_SessionGoneSettlesStartedRow(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, reporter, logs := newTestDispatcher(t, Config{})
	mu, records := recordCloses(mgr)

	reporter.mu.Lock()
	reporter.startedErr = fmt.Errorf("report session started: %w", &api.APIError{StatusCode: 409, Code: "session_already_revoked"})
	reporter.mu.Unlock()

	snapshot := sessionsSnapshot(echoSession(t, "sess-gone", echoAddr))
	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected the listener to survive the session-gone answer, ActiveCount()=%d", mgr.ActiveCount())
	}
	if n := logs.count(goneMsg); n != 1 {
		t.Errorf("session-gone logged %d times, want 1", n)
	}
	// The node is doing what the control plane told it, so the outcome is noted
	// rather than warned about.
	if got := logs.level(goneMsg); got != slog.LevelInfo {
		t.Errorf("session-gone logged at %v, want %v", got, slog.LevelInfo)
	}
	if n := logs.count("session started report failed; keeping the listener for the next pull to re-post it"); n != 0 {
		t.Errorf("a session-gone answer must not be reported as a delivery failure, got %d warnings", n)
	}
	mu.Lock()
	if len(*records) != 0 {
		t.Errorf("expected no close from the session-gone answer, got %d", len(*records))
	}
	mu.Unlock()

	// The row is settled, so the entry still standing in the block is a
	// re-observation and nothing is posted a second time.
	d.Handle(context.Background(), snapshot)

	reporter.mu.Lock()
	startedCalls := len(reporter.startedCalls)
	reporter.mu.Unlock()
	if startedCalls != 1 {
		t.Fatalf("started rows = %d across two pulls, want 1", startedCalls)
	}
	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected ActiveCount()=1 before the drain, got %d", mgr.ActiveCount())
	}
	// Settling ends the re-posting, not the reporting: while the block keeps
	// carrying an entry the control plane has already revoked, the listener goes
	// on forwarding to the target, and that stays warned about once per pull
	// instead of ending with the Info line that settled the row.
	if n := logs.count(standingMsg); n != 1 {
		t.Errorf("the standing revoked entry warned %d times on the second pull, want 1", n)
	}
	if got := logs.level(standingMsg); got != slog.LevelWarn {
		t.Errorf("the standing revoked entry logged at %v, want %v", got, slog.LevelWarn)
	}

	// The drain closes the session exactly as it would one whose started row
	// landed: the node never asserts the operator action behind the verdict.
	d.Handle(context.Background(), sessionsSnapshot())

	if mgr.ActiveCount() != 0 {
		t.Errorf("expected ActiveCount()=0 after the drain, got %d", mgr.ActiveCount())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(*records) != 1 {
		t.Fatalf("expected 1 close, got %d", len(*records))
	}
	if (*records)[0].reason != reasonDrained {
		t.Errorf("close reason = %q, want %q", (*records)[0].reason, reasonDrained)
	}
	if got := TerminatedByFromReason((*records)[0].reason); got != api.TerminatedByPlexdClose {
		t.Errorf("terminated_by = %q, want %q", got, api.TerminatedByPlexdClose)
	}

	// The entry drained, so the warning stops with it rather than outliving the
	// block that carried it.
	if n := logs.count(standingMsg); n != 1 {
		t.Errorf("the standing warning fired %d times in total, want 1 (the drain ends it)", n)
	}
}

// TestDispatcher_NonTerminalStartedRowRetries pins the other side of that
// classification: an answer that is not a terminal state of the session keeps
// the row on the re-post path, so the listener the control plane has no endpoint
// for is not stranded for the standing life of its entry.
func TestDispatcher_NonTerminalStartedRowRetries(t *testing.T) {
	tests := []struct {
		name string
		// why the answer is not a verdict this node may settle on.
		reason string
		err    error
	}{
		{
			name:   "501 callback not provisioned",
			reason: "it faults the callback endpoint rather than the session, and the endpoint can be provisioned while the session runs",
			err:    &api.APIError{StatusCode: 501, Code: "access_session_not_provisioned"},
		},
		{
			name:   "404 session not found",
			reason: "the block and the session store are two reads that can disagree, and the entry standing in the block is the control plane still asking for the session",
			err:    fmt.Errorf("report session started: %w", &api.APIError{StatusCode: 404, Code: "session_not_found"}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			echoAddr := startEchoServer(t)
			d, mgr, reporter, logs := newTestDispatcher(t, Config{})

			reporter.mu.Lock()
			reporter.startedErr = tt.err
			reporter.mu.Unlock()

			snapshot := sessionsSnapshot(echoSession(t, "sess-retryable", echoAddr))
			d.Handle(context.Background(), snapshot)

			if mgr.ActiveCount() != 1 {
				t.Fatalf("expected ActiveCount()=1, got %d", mgr.ActiveCount())
			}
			if n := logs.count(goneMsg); n != 0 {
				t.Errorf("%s, so it must not settle the row, got %d records", tt.reason, n)
			}

			// The entry was left unsettled, so the next pull re-posts the same row.
			d.Handle(context.Background(), snapshot)

			if mgr.ActiveCount() != 1 {
				t.Errorf("expected ActiveCount()=1 after the retry, got %d", mgr.ActiveCount())
			}
			reporter.mu.Lock()
			defer reporter.mu.Unlock()
			if len(reporter.startedCalls) != 2 {
				t.Errorf("started rows = %d across two pulls, want 2 (the refusal is retried)", len(reporter.startedCalls))
			}
		})
	}
}

// barrierReporter holds every started report until the test releases them, and
// counts how many were in flight at once.
type barrierReporter struct {
	release  chan struct{}
	inFlight atomic.Int32
}

func (r *barrierReporter) ReportSessionStarted(context.Context, api.NodeStateSession, string) error {
	r.inFlight.Add(1)
	defer r.inFlight.Add(-1)
	<-r.release
	return nil
}

// TestDispatcher_StartedRowsAreReportedConcurrently pins that the provisioning
// pass posts its started rows concurrently. Posting them one after another would
// let a stalled control plane stretch a single pull to MaxSessions times the
// per-report bound, on the reconciler's single goroutine — a control-plane
// slowdown would freeze every other reconcile handler behind it.
func TestDispatcher_StartedRowsAreReportedConcurrently(t *testing.T) {
	echoAddr := startEchoServer(t)
	mgr := newTestManager(t, Config{})
	reporter := &barrierReporter{release: make(chan struct{})}
	d := NewDispatcher(mgr, reporter, slog.Default())

	const sessionCount = 4
	entries := make([]api.NodeStateSession, 0, sessionCount)
	for i := 0; i < sessionCount; i++ {
		entries = append(entries, echoSession(t, "sess-report-"+strconv.Itoa(i), echoAddr))
	}

	handled := make(chan struct{})
	go func() {
		defer close(handled)
		d.Handle(context.Background(), sessionsSnapshot(entries...))
	}()

	// Nothing releases the reports until all of them have arrived, so a serial
	// pass never gets past the first one.
	waitForCondition(t, 2*time.Second, func() bool { return reporter.inFlight.Load() == sessionCount })
	close(reporter.release)

	select {
	case <-handled:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Handle to return")
	}
	if mgr.ActiveCount() != sessionCount {
		t.Errorf("expected ActiveCount()=%d, got %d", sessionCount, mgr.ActiveCount())
	}
}

// deadlineReporter records the time each started report had left on its context,
// or -1 for a context that carried no deadline at all.
type deadlineReporter struct {
	mu        sync.Mutex
	remaining []time.Duration
}

func (r *deadlineReporter) ReportSessionStarted(ctx context.Context, _ api.NodeStateSession, _ string) error {
	remaining := time.Duration(-1)
	if deadline, ok := ctx.Deadline(); ok {
		remaining = time.Until(deadline)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.remaining = append(r.remaining, remaining)
	return nil
}

// TestDispatcher_StartedReportIsBounded pins the explicit bound on a started
// report. The dispatch context is the reconciler's own and carries no deadline,
// so without it a control plane that accepts the connection and then stalls
// holds the reconcile goroutine for the API client's whole request timeout.
//
// The bound also has to clear the API client's own connect timeout, since it
// covers the connect, the handshake, the request and the response. Below that,
// the started row would be the one call a high-latency link fails on while every
// other call to the same control plane succeeds.
func TestDispatcher_StartedReportIsBounded(t *testing.T) {
	if sessionStartedReportTimeout <= api.DefaultConnectTimeout {
		t.Errorf("sessionStartedReportTimeout = %v, want more than the client's connect timeout %v",
			sessionStartedReportTimeout, api.DefaultConnectTimeout)
	}

	echoAddr := startEchoServer(t)
	mgr := newTestManager(t, Config{})
	reporter := &deadlineReporter{}
	d := NewDispatcher(mgr, reporter, slog.Default())

	d.Handle(context.Background(), sessionsSnapshot(echoSession(t, "sess-bounded", echoAddr)))

	reporter.mu.Lock()
	defer reporter.mu.Unlock()
	if len(reporter.remaining) != 1 {
		t.Fatalf("started rows = %d, want 1", len(reporter.remaining))
	}
	if got := reporter.remaining[0]; got <= 0 || got > sessionStartedReportTimeout {
		t.Errorf("started report deadline left %v, want a bound in (0, %v]", got, sessionStartedReportTimeout)
	}
}

// TestDispatcher_SweepsKeptDesktops pins the sweep of kept desktops at the end
// of each pass: with the ids live once the pass tore down and provisioned, an
// empty list when the block holds no session, within keptDesktopSweepTimeout,
// and with a failure warned about. A pass over an absent block, a pass whose
// context is done and every pass after the shutdown sweep nothing, because a
// shutdown leaves the kept desktops to their keepers. The ids of the entries a
// pass leaves for the next pull to retry are kept too, and those of entries it
// settles are not.
//
// The live sessions are tcp ones, since the test runs on every platform and
// only linux/amd64 and arm64 serve desktop sessions. The retried entries are
// desktop ones, and where desktop sessions are not served they are settled as
// unsupported, so nothing is kept for them.
func TestDispatcher_SweepsKeptDesktops(t *testing.T) {
	echoAddr := startEchoServer(t)
	d, mgr, _, logs := newTestDispatcher(t, Config{})
	keeper := &plexdKeeperRecorder{}
	mgr.SetDesktopSessionDeps(DesktopSessionDeps{Keeper: keeper})
	ctx := context.Background()
	requireSweeps := func(want ...[]string) {
		t.Helper()
		if _, got := keeper.recorded(); !slices.EqualFunc(got, want, slices.Equal) {
			t.Errorf("sweeps = %q, want %q", got, want)
		}
	}

	d.Handle(ctx, sessionsSnapshot(echoSession(t, "sess-a", echoAddr), echoSession(t, "sess-b", echoAddr)))
	requireSweeps([]string{"sess-a", "sess-b"})
	// sess-b drains and sess-c comes up in the same pass.
	d.Handle(ctx, sessionsSnapshot(echoSession(t, "sess-a", echoAddr), echoSession(t, "sess-c", echoAddr)))
	requireSweeps([]string{"sess-a", "sess-b"}, []string{"sess-a", "sess-c"})
	d.Handle(ctx, sessionsSnapshot())
	requireSweeps([]string{"sess-a", "sess-b"}, []string{"sess-a", "sess-c"}, []string{})
	keeper.mu.Lock()
	for i, left := range keeper.sweepsLeft {
		if left <= 0 || left > keptDesktopSweepTimeout {
			t.Errorf("sweep %d had %v left, want a bound in (0, %v]", i+1, left, keptDesktopSweepTimeout)
		}
	}
	keeper.mu.Unlock()

	d.Handle(ctx, &api.NodeStateSnapshot{})
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	d.Handle(canceled, sessionsSnapshot())
	requireSweeps([]string{"sess-a", "sess-b"}, []string{"sess-a", "sess-c"}, []string{})

	const failed = "kept desktops were not swept"
	keeper.mu.Lock()
	keeper.sweep = func(context.Context) error {
		return errors.New("tunnel: session helper: read /run/plexd-desktops: permission denied")
	}
	keeper.mu.Unlock()
	d.Handle(ctx, sessionsSnapshot())
	if logs.count(failed) != 1 || logs.level(failed) != slog.LevelWarn || !strings.Contains(logs.attr(failed, "error"), "permission denied") {
		t.Errorf("a failed sweep logged %d times at %v with %q, want one warning with the error",
			logs.count(failed), logs.level(failed), logs.attr(failed, "error"))
	}

	mgr.Shutdown()
	d.Handle(ctx, sessionsSnapshot())
	if _, got := keeper.recorded(); len(got) != 4 {
		t.Errorf("%d sweeps, want 4: none after the shutdown", len(got))
	}

	// After a restart, the first pass can find the cap taken before the entry
	// of a kept desktop: that entry stays in the block, and the pass leaves it
	// for the next pull, so its desktop must outlive the pass. The lapsed
	// entry is settled as expired and keeps nothing. sess-d2 stands twice, as
	// a block may list an entry twice, and the sweep names it once.
	t.Run("an entry left for a retry", func(t *testing.T) {
		d, mgr, _, logs := newTestDispatcher(t, Config{Enabled: true, MaxSessions: 1, DefaultTimeout: 5 * time.Minute})
		keeper := &plexdKeeperRecorder{}
		mgr.SetDesktopSessionDeps(sweepDesktopDeps(keeper))
		expiresAt := time.Now().Add(5 * time.Minute)
		snapshot := sessionsSnapshot(
			sweepDesktopEntry("sess-d1", expiresAt),
			sweepDesktopEntry("sess-d2", expiresAt),
			sweepDesktopEntry("sess-d2", expiresAt),
			sweepDesktopEntry("sess-lapsed", time.Now().Add(-time.Minute)),
		)
		kept, failures := []string{"sess-d1", "sess-d2"}, 2
		if !desktopSessionsSupported {
			kept, failures = []string{}, 0
		}

		const setupFailed = "session listener setup failed"
		// The second pass retries sess-d2 and finds the cap taken again.
		for pass := 1; pass <= 2; pass++ {
			d.Handle(ctx, snapshot)
			if got := logs.count(setupFailed); got != pass*failures {
				t.Fatalf("pass %d: %d setup failures, want %d", pass, got, pass*failures)
			}
		}
		if failures > 0 {
			if id, cause := logs.attr(setupFailed, "session_id"), logs.attr(setupFailed, "error"); id != "sess-d2" || !strings.Contains(cause, "max sessions reached (1)") {
				t.Errorf("setup of %q failed with %q, want sess-d2 at the cap", id, cause)
			}
		}
		if _, got := keeper.recorded(); !slices.EqualFunc(got, [][]string{kept, kept}, slices.Equal) {
			t.Errorf("sweeps = %q, want %q after each pass", got, kept)
		}
	})
}

// newSSHTestDispatcher is newTestDispatcher with ssh sessions wired, their
// command rows going to the same recording reporter.
func newSSHTestDispatcher(t *testing.T, cfg Config) (*Dispatcher, *SessionManager, *mockReporter, *countingHandler) {
	t.Helper()
	d, mgr, reporter, logs := newTestDispatcher(t, cfg)
	deps, _ := newSSHTestDeps(t, reporter, &fakeLauncher{})
	mgr.SetSSHSessionDeps(deps)
	return d, mgr, reporter, logs
}

func TestDispatcher_ProvisionsSSHEntry(t *testing.T) {
	requireSSHSessions(t)
	d, mgr, reporter, _ := newSSHTestDispatcher(t, Config{})

	d.Handle(context.Background(), sessionsSnapshot(sshEntry("sess-ssh", "ops", time.Now().Add(5*time.Minute))))

	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected ActiveCount()=1, got %d", mgr.ActiveCount())
	}
	reporter.mu.Lock()
	calls := append([]sessionStartedCall(nil), reporter.startedCalls...)
	reporter.mu.Unlock()
	if len(calls) != 1 {
		t.Fatalf("expected 1 started row, got %d", len(calls))
	}
	got := calls[0]
	if got.SessionID != "sess-ssh" || got.Kind != api.SessionKindSSH || got.User != "ops" {
		t.Errorf("started row = %+v, want the ssh entry for ops", got)
	}
	// An ssh session binds no listener, so its row names no endpoint: the
	// control plane asks for each connection instead.
	if got.ListenerEndpoint != "" {
		t.Errorf("listener_endpoint = %q, want none", got.ListenerEndpoint)
	}
}

// An ssh entry's undelivered started row stays on the re-post path like a tcp
// one, with no endpoint to keep stable.
func TestDispatcher_UndeliveredSSHStartedRowIsReposted(t *testing.T) {
	requireSSHSessions(t)
	d, mgr, reporter, _ := newSSHTestDispatcher(t, Config{})
	reporter.mu.Lock()
	reporter.startedErr = errors.New("control plane unreachable")
	reporter.mu.Unlock()

	snapshot := sessionsSnapshot(sshEntry("sess-ssh", "ops", time.Now().Add(5*time.Minute)))
	d.Handle(context.Background(), snapshot)
	reporter.mu.Lock()
	reporter.startedErr = nil
	reporter.mu.Unlock()
	d.Handle(context.Background(), snapshot)
	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected ActiveCount()=1, got %d", mgr.ActiveCount())
	}
	reporter.mu.Lock()
	defer reporter.mu.Unlock()
	if len(reporter.startedCalls) != 2 {
		t.Fatalf("started rows = %d, want the undelivered one and its re-post", len(reporter.startedCalls))
	}
	for i, call := range reporter.startedCalls {
		if call.SessionID != "sess-ssh" || call.ListenerEndpoint != "" {
			t.Errorf("started row %d = %+v, want sess-ssh with no endpoint", i, call)
		}
	}
}

func TestDispatcher_SSHDisabledSettled(t *testing.T) {
	requireSSHSessions(t)
	off := false
	d, mgr, reporter, logs := newSSHTestDispatcher(t, Config{
		Enabled:            true,
		MaxSessions:        10,
		DefaultTimeout:     5 * time.Minute,
		SSHSessionsEnabled: &off,
	})

	snapshot := sessionsSnapshot(sshEntry("sess-ssh-off", "ops", time.Now().Add(5*time.Minute)))
	d.Handle(context.Background(), snapshot)
	d.Handle(context.Background(), snapshot)

	if mgr.ActiveCount() != 0 {
		t.Errorf("expected ActiveCount()=0, got %d", mgr.ActiveCount())
	}
	if n := logs.count("ssh sessions are disabled on this node; no listener provisioned"); n != 1 {
		t.Errorf("disabled warned %d times across two pulls, want 1", n)
	}
	if n := logs.count("session listener setup failed"); n != 0 {
		t.Errorf("disabled must not be reported as a setup failure, got %d warnings", n)
	}
	reporter.mu.Lock()
	defer reporter.mu.Unlock()
	if len(reporter.startedCalls) != 0 {
		t.Errorf("expected no started row, got %d", len(reporter.startedCalls))
	}
}

func TestDispatcher_SSHTargetMismatchSettled(t *testing.T) {
	requireSSHSessions(t)
	expires := time.Now().Add(5 * time.Minute)

	noTarget := sshEntry("sess-ssh-no-target", "ops", expires)
	noTarget.Target = api.SessionTarget{}

	twoTargets := sshEntry("sess-ssh-two-targets", "ops", expires)
	twoTargets.Target.TCP = &api.SessionTargetTCP{Host: "127.0.0.1", Port: 22}

	desktopBeside := sshEntry("sess-ssh-desktop-beside", "ops", expires)
	desktopBeside.Target.Desktop = &api.SessionTargetDesktop{Mode: api.DesktopModeCurrentScreen}

	for _, tt := range []struct {
		name  string
		entry api.NodeStateSession
	}{
		{"ssh kind without ssh target", noTarget},
		{"ssh kind with a tcp target beside it", twoTargets},
		{"ssh kind with a desktop target beside it", desktopBeside},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d, mgr, reporter, logs := newSSHTestDispatcher(t, Config{})
			snapshot := sessionsSnapshot(tt.entry)

			d.Handle(context.Background(), snapshot)
			d.Handle(context.Background(), snapshot)

			if mgr.ActiveCount() != 0 {
				t.Errorf("expected ActiveCount()=0, got %d", mgr.ActiveCount())
			}
			if n := logs.count("session target does not match kind"); n != 1 {
				t.Errorf("mismatch warned %d times across two pulls, want 1", n)
			}
			reporter.mu.Lock()
			defer reporter.mu.Unlock()
			if len(reporter.startedCalls) != 0 {
				t.Errorf("expected no started row, got %d", len(reporter.startedCalls))
			}
		})
	}
}

// An empty user and a manager nobody wired are setup failures, not verdicts on
// the entry, so the entry stays unsettled and every pull retries it.
func TestDispatcher_SSHSetupErrorsAreRetried(t *testing.T) {
	requireSSHSessions(t)
	expires := time.Now().Add(5 * time.Minute)

	for _, tt := range []struct {
		name  string
		wired bool
		entry api.NodeStateSession
	}{
		{"empty user", true, sshEntry("sess-ssh-no-user", "", expires)},
		{"not wired", false, sshEntry("sess-ssh-unwired", "ops", expires)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d, mgr, reporter, logs := newTestDispatcher(t, Config{})
			if tt.wired {
				deps, _ := newSSHTestDeps(t, reporter, &fakeLauncher{})
				mgr.SetSSHSessionDeps(deps)
			}
			snapshot := sessionsSnapshot(tt.entry)

			d.Handle(context.Background(), snapshot)
			d.Handle(context.Background(), snapshot)

			if n := logs.count("session listener setup failed"); n != 2 {
				t.Errorf("setup failure logged %d times across two pulls, want 2", n)
			}
			if mgr.ActiveCount() != 0 {
				t.Errorf("expected ActiveCount()=0, got %d", mgr.ActiveCount())
			}
		})
	}
}

func TestDispatcher_SSHDrainClosesWithKind(t *testing.T) {
	requireSSHSessions(t)
	d, mgr, _, _ := newSSHTestDispatcher(t, Config{})
	mu, records := recordCloses(mgr)

	d.Handle(context.Background(), sessionsSnapshot(sshEntry("sess-ssh-drain", "ops", time.Now().Add(5*time.Minute))))
	d.Handle(context.Background(), sessionsSnapshot())

	mu.Lock()
	defer mu.Unlock()
	if len(*records) != 1 {
		t.Fatalf("expected 1 close, got %d", len(*records))
	}
	rec := (*records)[0]
	if rec.info.Kind != api.SessionKindSSH {
		t.Errorf("info.Kind = %q, want %q", rec.info.Kind, api.SessionKindSSH)
	}
	if got := TerminatedByFromReason(rec.reason); got != api.TerminatedByPlexdClose {
		t.Errorf("terminated_by = %q, want %q", got, api.TerminatedByPlexdClose)
	}
}
