package agentsettings

import (
	"context"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// startRun runs m.Run until the returned stop is called, which waits for
// Run to return nil.
func startRun(t *testing.T, m *Manager) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()
	return func() {
		t.Helper()
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run() = %v, want nil when the context ends", err)
		}
	}
}

// TestTrial_ConfirmedByTheNextPull covers a changed proxy: it is applied,
// stored as trial, triggers a reconcile and sends no Notify, and Report
// still returns the report before it; the next Observe confirms it, logs
// the confirmation and reports applied.
func TestTrial_ConfirmedByTheNextPull(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, `"log_level":"warn"`))
	h.applier.take()
	before := h.report()
	notifies := h.notifies.Load()

	h.observe(blk(revB, proxyMember(proxyOne, pwFirst)+`,"log_level":"debug"`))
	h.wantCalls("SetLogLevel(debug)", "SetProxy("+proxyOne+" password="+passwordOf(pwFirst)+")")
	if h.triggers.Load() != 1 {
		t.Errorf("TriggerReconcile called %d times at the trial's start, want 1", h.triggers.Load())
	}
	if h.notifies.Load() != notifies {
		t.Errorf("Notify called while the trial runs")
	}
	if got := h.report(); !reportsEqual(got, before) {
		t.Errorf("Report() changed while the trial runs:\n got %s\nwant %s", mustJSON(t, got), mustJSON(t, before))
	}
	f := readStoredFile(t, h.dir)
	if f.Trial == nil || f.Trial.Path.Proxy == nil || f.Trial.Path.Proxy.URL != proxyOne || len(f.Trial.Keys) != 1 || f.Trial.Keys[0] != KeyProxy {
		t.Errorf("stored trial = %+v, want the proxy", f.Trial)
	}
	lines := h.logs.lines("agent settings path change on trial")
	if len(lines) != 1 || !strings.Contains(lines[0], "keys=[proxy]") || !strings.Contains(lines[0], "timeout=30s") {
		t.Errorf("trial lines = %q, want one with keys and timeout", lines)
	}

	h.observe(blk(revB, proxyMember(proxyOne, pwFirst)+`,"log_level":"debug"`))
	if h.notifies.Load() != notifies+1 {
		t.Errorf("no Notify after the confirming pull")
	}
	h.wantEntry(KeyProxy, SourceControlPlane, StateApplied, "-", "")
	h.wantEntry(KeyLogLevel, SourceControlPlane, StateApplied, "debug", "")
	if r := h.report(); r.Revision == nil || *r.Revision != revB {
		t.Errorf("revision = %v, want %s", r.Revision, revB)
	}
	lines = h.logs.lines("agent settings path change confirmed")
	if len(lines) != 1 || !strings.Contains(lines[0], "keys=[proxy]") {
		t.Errorf("confirmed lines = %q, want one naming proxy", lines)
	}
	if f := readStoredFile(t, h.dir); f.Trial != nil || f.Path.Proxy == nil || f.Path.Proxy.URL != proxyOne {
		t.Errorf("stored file after the confirmation: trial %+v, path %+v, want the proxy confirmed", f.Trial, f.Path)
	}
	h.wantCalls()
}

// TestTrial_ProbesDuringTrialAndWindow covers the probe: Run triggers a
// reconcile every trialProbeInterval while a trial runs and during the
// window after its rollback, never at the deadline itself, and none once
// the window drops the rejection; a final rejection probes nothing either.
func TestTrial_ProbesDuringTrialAndWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t)
		stop := startRun(t, h.m)
		defer stop()

		h.observe(blk(revA, proxyMember(proxyOne, "")))
		synctest.Wait()
		if n := h.triggers.Load(); n != 1 {
			t.Fatalf("triggers at the trial's start = %d, want 1", n)
		}
		time.Sleep(25 * time.Second)
		synctest.Wait()
		if n := h.triggers.Load(); n != 3 {
			t.Errorf("triggers 25s into the trial = %d, want 1 + probes at 10s and 20s", n)
		}
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if n := h.triggers.Load(); n != 4 {
			t.Errorf("triggers at 35s = %d, want 4: the rollback at 30s and no probe at the deadline", n)
		}
		time.Sleep(30 * time.Second)
		synctest.Wait()
		if n := h.triggers.Load(); n != 6 {
			t.Errorf("triggers at 65s = %d, want 6: window probes at 40s and 50s, none at its end", n)
		}
		if n := h.logs.count("agent settings rollback proved nothing, the delivered value is tried again"); n != 1 {
			t.Errorf("drop lines = %d, want 1", n)
		}
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if n := h.triggers.Load(); n != 6 {
			t.Errorf("triggers after the drop = %d, want still 6", n)
		}

		// The next pull trials again; a pull in its window makes the
		// rejection final, and no probe follows.
		h.observe(blk(revA, proxyMember(proxyOne, "")))
		synctest.Wait()
		time.Sleep(31 * time.Second)
		synctest.Wait()
		base := h.triggers.Load()
		h.observe(blk(revA, proxyMember(proxyOne, "")))
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if n := h.triggers.Load(); n != base {
			t.Errorf("triggers after the rejection became final = %d, want %d", n, base)
		}
	})
}

// TestTrial_RollsBackWithoutAPull covers a trial no Observe confirms within
// trial_timeout: the Applier gets the confirmed values of exactly the
// changed keys, those keys report rolled_back with the detail and the
// source of the value now in force, the Warn names them, and a reconcile
// and a Notify follow.
func TestTrial_RollsBackWithoutAPull(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t)
		stop := startRun(t, h.m)
		defer stop()
		h.observe(blk(revA, `"uplink_choice":["`+uplinkA+`"]`))
		h.observe("")
		h.applier.take()

		h.observe(blk(revB, proxyMember(proxyOne, pwFirst)+`,"uplink_choice":["`+uplinkA+`"],"discovery_enabled":false,"log_level":"debug"`))
		h.wantCalls("SetLogLevel(debug)", "SetProxy("+proxyOne+" password="+passwordOf(pwFirst)+")", "SetDiscovery(false)")
		notifies, triggers := h.notifies.Load(), h.triggers.Load()

		time.Sleep(29 * time.Second)
		synctest.Wait()
		if h.notifies.Load() != notifies {
			t.Errorf("Notify before the deadline")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		h.wantCalls("SetProxy(nil)", "SetDiscovery(true)")
		if h.notifies.Load() != notifies+1 {
			t.Errorf("no Notify after the rollback")
		}
		if h.triggers.Load() != triggers+3 {
			t.Errorf("triggers = %d, want probes at 10s and 20s and the rollback's", h.triggers.Load()-triggers)
		}
		h.wantEntry(KeyProxy, SourceDefault, StateRolledBack, "-", "no state pull succeeded within 30s")
		h.wantEntry(KeyDiscoveryEnabled, SourceDefault, StateRolledBack, "true", "no state pull succeeded within 30s")
		h.wantEntry(KeyUplinkChoice, SourceControlPlane, StateApplied, uplinkA, "")
		h.wantEntry(KeyLogLevel, SourceControlPlane, StateApplied, "debug", "")
		if r := h.report(); r.Revision == nil || *r.Revision != revB {
			t.Errorf("revision = %v, want %s", r.Revision, revB)
		}
		lines := h.logs.lines("agent settings path change rolled back")
		if len(lines) != 1 || !strings.Contains(lines[0], "level=WARN") ||
			!strings.Contains(lines[0], "keys=\"[proxy discovery_enabled]\"") || !strings.Contains(lines[0], "timeout=30s") {
			t.Errorf("rollback lines = %q, want one Warn naming proxy and discovery_enabled", lines)
		}
		if h.m.DiscoveryEnabled() != true {
			t.Errorf("DiscoveryEnabled() = false after the rollback, want the local true")
		}
		f := readStoredFile(t, h.dir)
		if f.Rejected == nil || f.Rejected.Final || f.Trial != nil || f.Rejected.Path.Proxy == nil {
			t.Errorf("stored rejected = %+v, trial %+v, want the trial as a rejection not yet final", f.Rejected, f.Trial)
		}
	})
}

// TestTrial_RollbackReturnsToTheEarlierDeliveredProxy covers a rollback
// from a second delivered proxy: the first one is back, password included,
// with the source control_plane.
func TestTrial_RollbackReturnsToTheEarlierDeliveredProxy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t)
		stop := startRun(t, h.m)
		defer stop()
		h.observe(blk(revA, proxyMember(proxyOne, pwFirst)))
		h.observe("")
		h.observe(blk(revB, proxyMember(proxyTwo, pwSecond)))
		h.wantFetches(pwFirst, pwSecond)
		h.applier.take()

		time.Sleep(30 * time.Second)
		synctest.Wait()
		h.wantCalls("SetProxy(" + proxyOne + " password=" + passwordOf(pwFirst) + ")")
		h.wantFetches()
		h.wantEntry(KeyProxy, SourceControlPlane, StateRolledBack, "-", "no state pull succeeded within 30s")
	})
}

// TestTrial_ChoiceRollsBackToTheConfirmedChoice covers a changed
// uplink_choice no pull confirms: the earlier delivered choice is back with
// the source control_plane.
func TestTrial_ChoiceRollsBackToTheConfirmedChoice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t)
		stop := startRun(t, h.m)
		defer stop()
		h.observe(blk(revA, `"uplink_choice":["`+uplinkA+`"]`))
		h.observe("")
		h.observe(blk(revB, `"uplink_choice":["`+uplinkB+`","`+uplinkA+`"]`))
		h.wantCalls("SetUplinkChoice("+uplinkA+")", "SetUplinkChoice("+uplinkB+","+uplinkA+")")
		time.Sleep(30 * time.Second)
		synctest.Wait()
		h.wantCalls("SetUplinkChoice(" + uplinkA + ")")
		h.wantEntry(KeyUplinkChoice, SourceControlPlane, StateRolledBack, uplinkA, "no state pull succeeded within 30s")
	})
}

// TestTrial_PullInWindowMakesItFinal covers an Observe within one window
// after the rollback: the rejection becomes final, the same delivered tuple
// starts no trial across three pulls and stays rolled_back, and a changed
// tuple starts a new trial.
func TestTrial_PullInWindowMakesItFinal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t)
		stop := startRun(t, h.m)
		defer stop()
		h.observe(blk(revA, proxyMember(proxyOne, pwFirst)))
		time.Sleep(30 * time.Second)
		synctest.Wait()
		h.applier.take()
		h.fetcher.take()

		time.Sleep(20 * time.Second)
		for range 3 {
			h.observe(blk(revA, proxyMember(proxyOne, pwFirst)))
		}
		h.wantCalls()
		h.wantFetches()
		h.wantEntry(KeyProxy, SourceDefault, StateRolledBack, "-", "no state pull succeeded within 30s")
		if f := readStoredFile(t, h.dir); f.Rejected == nil || !f.Rejected.Final {
			t.Errorf("stored rejected = %+v, want final", f.Rejected)
		}
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if n := h.logs.count("agent settings rollback proved nothing, the delivered value is tried again"); n != 0 {
			t.Errorf("a final rejection was dropped")
		}

		h.observe(blk(revB, proxyMember(proxyTwo, "")))
		h.wantCalls("SetProxy(" + proxyTwo + " password=)")
		if f := readStoredFile(t, h.dir); f.Rejected != nil || f.Trial == nil {
			t.Errorf("stored rejected %+v, trial %+v, want the new trial and no rejection", f.Rejected, f.Trial)
		}
	})
}

// TestTrial_NoPullInWindowDropsTheRejection covers a window that passes
// without an Observe: the rejection is dropped with the Info line, the
// report stays rolled_back, and the next pull trials the value again.
func TestTrial_NoPullInWindowDropsTheRejection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t)
		stop := startRun(t, h.m)
		defer stop()
		h.observe(blk(revA, proxyMember(proxyOne, "")))
		time.Sleep(60 * time.Second)
		synctest.Wait()
		lines := h.logs.lines("agent settings rollback proved nothing, the delivered value is tried again")
		if len(lines) != 1 || !strings.Contains(lines[0], "level=INFO") || !strings.Contains(lines[0], "keys=[proxy]") {
			t.Errorf("drop lines = %q, want one Info naming proxy", lines)
		}
		h.wantEntry(KeyProxy, SourceDefault, StateRolledBack, "-", "no state pull succeeded within 30s")
		if f := readStoredFile(t, h.dir); f.Rejected != nil {
			t.Errorf("stored rejected = %+v after the drop, want none", f.Rejected)
		}
		h.applier.take()

		h.observe(blk(revA, proxyMember(proxyOne, "")))
		h.wantCalls("SetProxy(" + proxyOne + " password=)")
		if n := h.logs.count("agent settings path change on trial"); n != 2 {
			t.Errorf("trials = %d, want the value tried again", n)
		}
	})
}

// TestTrial_ReturnToLocalIsTrialed covers a block that stops delivering the
// proxy: the return to the local proxy is trialed, and a failed trial puts
// the delivered proxy back and reports it rolled_back with the source
// control_plane.
func TestTrial_ReturnToLocalIsTrialed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t)
		stop := startRun(t, h.m)
		defer stop()
		h.observe(blk(revA, proxyMember(proxyOne, pwFirst)))
		h.observe("")
		h.applier.take()

		h.observe(blk(revB, ""))
		h.wantCalls("SetProxy(nil)")
		if n := h.logs.count("agent settings path change on trial"); n != 2 {
			t.Errorf("trials = %d, want the return trialed", n)
		}
		time.Sleep(30 * time.Second)
		synctest.Wait()
		h.wantCalls("SetProxy(" + proxyOne + " password=" + passwordOf(pwFirst) + ")")
		h.wantEntry(KeyProxy, SourceControlPlane, StateRolledBack, "-", "no state pull succeeded within 30s")
	})
}

// TestTrial_WhichChangesAreTrialed covers the path keys and the others:
// discovery_enabled false and a changed uplink_choice are each trialed, a
// delivered discovery switch equal to the local one is taken at once with
// the source control_plane, and a block that changes only log_level starts
// no trial.
func TestTrial_WhichChangesAreTrialed(t *testing.T) {
	tests := []struct {
		name, members string
		trial         bool
	}{
		{"discovery_enabled false", `"discovery_enabled":false`, true},
		{"uplink_choice", `"uplink_choice":["` + uplinkA + `"]`, true},
		{"discovery_enabled equal to the local one", `"discovery_enabled":true`, false},
		{"log_level alone", `"log_level":"debug"`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.observe(blk(revA, tt.members))
			if got := h.m.trial != nil; got != tt.trial {
				t.Fatalf("trial running = %v, want %v", got, tt.trial)
			}
			wantTriggers, wantNotifies := int64(0), int64(1)
			if tt.trial {
				wantTriggers, wantNotifies = 1, 0
			}
			if h.triggers.Load() != wantTriggers || h.notifies.Load() != wantNotifies {
				t.Errorf("triggers %d, notifies %d, want %d and %d", h.triggers.Load(), h.notifies.Load(), wantTriggers, wantNotifies)
			}
			h.observe("")
			for _, e := range h.report().Settings {
				if e.State == string(StateApplied) && e.Source != string(SourceControlPlane) {
					t.Errorf("%s applied with source %s", e.Key, e.Source)
				}
			}
		})
	}
	h := newHarness(t)
	h.observe(blk(revA, `"discovery_enabled":true`))
	h.wantCalls()
	h.wantEntry(KeyDiscoveryEnabled, SourceControlPlane, StateApplied, "true", "")
}

// TestTrial_NoBlockConfirms covers a null block and an ignored block: each
// counts as a successful pull and confirms a running trial.
func TestTrial_NoBlockConfirms(t *testing.T) {
	for name, raw := range map[string]string{"null": "null", "ignored": `["not an object"]`, "absent": ""} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.observe(blk(revA, proxyMember(proxyOne, "")))
			h.observe(raw)
			if h.m.trial != nil {
				t.Fatalf("the trial still runs after a %s block", name)
			}
			if n := h.logs.count("agent settings path change confirmed"); n != 1 {
				t.Errorf("confirmations = %d, want 1", n)
			}
			h.wantEntry(KeyProxy, SourceControlPlane, StateApplied, "-", "")
		})
	}
}

// TestTrial_InvalidProxyBesideAValidChoice covers an invalid proxy beside a
// valid uplink_choice: the choice alone is trialed, and the confirmed proxy
// stays in force.
func TestTrial_InvalidProxyBesideAValidChoice(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, proxyMember(proxyOne, "")))
	h.observe("")
	h.applier.take()

	h.observe(blk(revB, proxyMember("socks5://p:1", "")+`,"uplink_choice":["`+uplinkB+`"]`))
	h.wantCalls("SetUplinkChoice(" + uplinkB + ")")
	if h.m.trial == nil || len(h.m.trial.keys) != 1 || h.m.trial.keys[0] != KeyUplinkChoice {
		t.Fatalf("trial = %+v, want the choice alone", h.m.trial)
	}
	h.observe("")
	h.wantEntry(KeyProxy, SourceControlPlane, StateInvalid, "-", `proxy url: scheme "socks5" is not supported, want http or https`)
	h.wantEntry(KeyUplinkChoice, SourceControlPlane, StateApplied, uplinkB, "")
}

// TestTrial_ObserveAfterRollbackRacesSafely covers an Observe landing just
// after a rollback, before the window ends: it makes the rejection final,
// the conservative side.
func TestTrial_ObserveAfterRollbackRacesSafely(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t)
		stop := startRun(t, h.m)
		defer stop()
		h.observe(blk(revA, proxyMember(proxyOne, "")))
		time.Sleep(30 * time.Second)
		synctest.Wait()
		h.observe(blk(revA, proxyMember(proxyOne, "")))
		h.m.mu.Lock()
		final := h.m.rejected != nil && h.m.rejected.final
		h.m.mu.Unlock()
		if !final {
			t.Errorf("the rejection is not final after an Observe right after the rollback")
		}
	})
}
