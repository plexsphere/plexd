package bridge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/policy"
	"github.com/plexsphere/plexd/internal/reconcile"
)

// areaRecorder is the TransitFlag and the TransitRules of the AreaForwarder
// tests. It records every call, both seams in one list, in the order made,
// and fails a call with the error set for its method.
type areaRecorder struct {
	calls                        []string
	raiseErr, restoreErr, setErr error
}

func (r *areaRecorder) ProbeTransit(iface string) (TransitProbe, error) {
	r.calls = append(r.calls, "ProbeTransit "+iface)
	return TransitWritable, nil
}

func (r *areaRecorder) RaiseTransit(iface string) error {
	r.calls = append(r.calls, "RaiseTransit "+iface)
	return r.raiseErr
}

func (r *areaRecorder) RestoreTransit(iface string) error {
	r.calls = append(r.calls, "RestoreTransit "+iface)
	return r.restoreErr
}

func (r *areaRecorder) SetTransit(iface string, mode policy.TransitMode) error {
	r.calls = append(r.calls, fmt.Sprintf("SetTransit %s %s", iface, transitModeName(mode)))
	return r.setErr
}

// take returns the calls recorded since the last take.
func (r *areaRecorder) take() []string {
	calls := r.calls
	r.calls = nil
	return calls
}

// transitModeName names a mode in the recorded calls.
func transitModeName(mode policy.TransitMode) string {
	switch mode {
	case policy.TransitUnset:
		return "unset"
	case policy.TransitForward:
		return "forward"
	case policy.TransitBlock:
		return "block"
	}
	return fmt.Sprintf("mode(%d)", int(mode))
}

// The calls each state takes, for the mesh interface plexd0 and the policy
// interface wg-os.
var (
	callsForward = []string{"SetTransit wg-os forward", "RaiseTransit plexd0"}
	callsBlock   = []string{"RestoreTransit plexd0", "SetTransit wg-os block"}
	callsUnset   = []string{"RestoreTransit plexd0", "SetTransit wg-os unset"}
)

// newTestAreaForwarder returns a forwarder over a fresh recorder, for the
// mesh interface plexd0 and the policy interface wg-os, logging into the
// returned buffer.
func newTestAreaForwarder(declared bool) (*AreaForwarder, *areaRecorder, *bytes.Buffer) {
	rec := &areaRecorder{}
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return NewAreaForwarder(rec, rec, "plexd0", "wg-os", func() bool { return declared }, logger), rec, &buf
}

// borderArea returns an area block of Area id with border set as given.
func borderArea(id string, border bool) *api.NodeStateArea {
	return &api.NodeStateArea{
		ID:     id,
		Border: border,
		Routes: []api.NodeStateAreaRoute{{AreaID: "area-z", Prefixes: []string{"10.62.0.0/16"}, Via: []string{"n1"}}},
	}
}

// applyExpect applies area and checks the calls it made and that it
// succeeded.
func applyExpect(t *testing.T, f *AreaForwarder, rec *areaRecorder, step string, area *api.NodeStateArea, want []string) {
	t.Helper()
	if err := f.Apply(area); err != nil {
		t.Fatalf("%s: Apply() error = %v", step, err)
	}
	if got := rec.take(); !slices.Equal(got, want) {
		t.Errorf("%s: calls = %q, want %q", step, got, want)
	}
}

// Apply makes the calls of each state in their order and none for the
// state the Node is in. A fresh forwarder is in the state before Areas, so
// a pull without an area block makes no call.
func TestAreaForwarder_ApplyCallsInOrder(t *testing.T) {
	f, rec, buf := newTestAreaForwarder(true)

	applyExpect(t, f, rec, "nil on a fresh forwarder", nil, nil)
	applyExpect(t, f, rec, "border", borderArea("area-a", true), callsForward)
	applyExpect(t, f, rec, "border again", borderArea("area-a", true), nil)
	applyExpect(t, f, rec, "border false", borderArea("area-a", false), callsBlock)
	applyExpect(t, f, rec, "border false again", borderArea("area-a", false), nil)
	applyExpect(t, f, rec, "nil", nil, callsUnset)
	applyExpect(t, f, rec, "nil again", nil, nil)
	applyExpect(t, f, rec, "border false from nil", borderArea("area-a", false), callsBlock)
	applyExpect(t, f, rec, "border from border false", borderArea("area-a", true), callsForward)
	applyExpect(t, f, rec, "nil from border", nil, callsUnset)

	out := buf.String()
	for _, want := range []string{
		`level=INFO msg="area forwarding enabled" component=area interface=plexd0 area_id=area-a`,
		`level=INFO msg="area forwarding disabled" component=area interface=plexd0 area_id=area-a`,
	} {
		if n := strings.Count(out, want); n != 2 {
			t.Errorf("log holds %q %d times, want twice (two entries into and two out of the forward state):\n%s", want, n, out)
		}
	}
	if strings.Contains(out, "level=WARN") {
		t.Errorf("log holds a Warn line on a declared forwarder:\n%s", out)
	}
}

// The line that leaves the forward state names the Area it was entered
// with, also when the pull that leaves it names another.
func TestAreaForwarder_DisabledNamesTheForwardedArea(t *testing.T) {
	f, rec, buf := newTestAreaForwarder(true)
	applyExpect(t, f, rec, "border of area-a", borderArea("area-a", true), callsForward)
	applyExpect(t, f, rec, "no border of area-b", borderArea("area-b", false), callsBlock)
	if want := `msg="area forwarding disabled" component=area interface=plexd0 area_id=area-a`; !strings.Contains(buf.String(), want) {
		t.Errorf("log lacks %q:\n%s", want, buf.String())
	}
}

// On a forwarder that was not declared, border true makes no border Node:
// the Node takes the block state, and the Warn line appears once per run of
// such pulls. A pull without border true ends the run.
func TestAreaForwarder_UndeclaredBorder(t *testing.T) {
	f, rec, buf := newTestAreaForwarder(false)
	const warn = `level=WARN msg="area forwarding requested but not declared" component=area interface=plexd0 area_id=area-a`

	applyExpect(t, f, rec, "border", borderArea("area-a", true), callsBlock)
	applyExpect(t, f, rec, "border again", borderArea("area-a", true), nil)
	if n := strings.Count(buf.String(), warn); n != 1 {
		t.Fatalf("after two pulls with border true the log holds %q %d times, want once:\n%s", warn, n, buf.String())
	}

	applyExpect(t, f, rec, "border false", borderArea("area-a", false), nil)
	applyExpect(t, f, rec, "border after the run ended", borderArea("area-a", true), nil)
	if n := strings.Count(buf.String(), warn); n != 2 {
		t.Errorf("a new run of pulls with border true logged %q %d times in all, want twice:\n%s", warn, n, buf.String())
	}
	applyExpect(t, f, rec, "nil", nil, callsUnset)
	if strings.Contains(buf.String(), "area forwarding enabled") {
		t.Errorf("an undeclared forwarder logged that it forwards:\n%s", buf.String())
	}
}

// The forwarder reads the declaration on every Apply: the same pull with
// border true makes no border Node while declared returns false, a border
// Node once it returns true, and none again once it returns false, each time
// with a new Warn. A nil declared counts as not declared.
func TestAreaForwarder_FollowsTheDeclaration(t *testing.T) {
	const warn = `level=WARN msg="area forwarding requested but not declared" component=area interface=plexd0 area_id=area-a`
	const enabled = `level=INFO msg="area forwarding enabled" component=area interface=plexd0 area_id=area-a`
	const disabled = `level=INFO msg="area forwarding disabled" component=area interface=plexd0 area_id=area-a`
	rec := &areaRecorder{}
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	declared := false
	f := NewAreaForwarder(rec, rec, "plexd0", "wg-os", func() bool { return declared }, logger)
	border := borderArea("area-a", true)

	applyExpect(t, f, rec, "border while not declared", border, callsBlock)
	if n := strings.Count(buf.String(), warn); n != 1 {
		t.Errorf("while not declared the log holds %q %d times, want once:\n%s", warn, n, buf.String())
	}

	declared = true
	applyExpect(t, f, rec, "border once declared", border, callsForward)
	if n := strings.Count(buf.String(), enabled); n != 1 {
		t.Errorf("once declared the log holds %q %d times, want once:\n%s", enabled, n, buf.String())
	}

	declared = false
	applyExpect(t, f, rec, "border once withdrawn", border, callsBlock)
	if n := strings.Count(buf.String(), disabled); n != 1 {
		t.Errorf("once withdrawn the log holds %q %d times, want once:\n%s", disabled, n, buf.String())
	}
	if n := strings.Count(buf.String(), warn); n != 2 {
		t.Errorf("once withdrawn the log holds %q %d times in all, want twice:\n%s", warn, n, buf.String())
	}

	rec = &areaRecorder{}
	buf.Reset()
	f = NewAreaForwarder(rec, rec, "plexd0", "wg-os", nil, logger)
	if err := f.Apply(border); err != nil {
		t.Fatalf("Apply() with a nil declared error = %v", err)
	}
	if calls := rec.take(); slices.Contains(calls, "RaiseTransit plexd0") {
		t.Errorf("with a nil declared the calls = %q, want no RaiseTransit", calls)
	}
	if n := strings.Count(buf.String(), warn); n != 1 {
		t.Errorf("with a nil declared the log holds %q %d times, want once:\n%s", warn, n, buf.String())
	}
}

// A failed step is returned behind its prefix and wraps the cause, the
// state is not recorded, and the next Apply makes the same calls again. A
// failed rule skips the raise; a failed restore does not skip the rule.
func TestAreaForwarder_FailedStep(t *testing.T) {
	cause := errors.New("injected")
	for _, tc := range []struct {
		name   string
		from   *api.NodeStateArea // the area the forwarder is brought to first
		to     *api.NodeStateArea
		fail   func(r *areaRecorder, err error)
		prefix string
		calls  []string // the calls of the failed Apply
		retry  []string // the calls of the Apply that follows it
	}{
		{
			name:   "RaiseTransit",
			to:     borderArea("area-a", true),
			fail:   func(r *areaRecorder, err error) { r.raiseErr = err },
			prefix: "area forwarding: raise forwarding: ",
			calls:  callsForward,
			retry:  callsForward,
		},
		{
			name:   "SetTransit before the raise",
			to:     borderArea("area-a", true),
			fail:   func(r *areaRecorder, err error) { r.setErr = err },
			prefix: "area forwarding: set transit rules: ",
			calls:  callsForward[:1],
			retry:  callsForward,
		},
		{
			name:   "RestoreTransit to block",
			from:   borderArea("area-a", true),
			to:     borderArea("area-a", false),
			fail:   func(r *areaRecorder, err error) { r.restoreErr = err },
			prefix: "area forwarding: restore forwarding: ",
			calls:  callsBlock,
			retry:  callsBlock,
		},
		{
			name:   "SetTransit to block",
			from:   borderArea("area-a", true),
			to:     borderArea("area-a", false),
			fail:   func(r *areaRecorder, err error) { r.setErr = err },
			prefix: "area forwarding: set transit rules: ",
			calls:  callsBlock,
			retry:  callsBlock,
		},
		{
			name:   "RestoreTransit to nil",
			from:   borderArea("area-a", true),
			fail:   func(r *areaRecorder, err error) { r.restoreErr = err },
			prefix: "area forwarding: restore forwarding: ",
			calls:  callsUnset,
			retry:  callsUnset,
		},
		{
			name:   "SetTransit to nil",
			from:   borderArea("area-a", false),
			fail:   func(r *areaRecorder, err error) { r.setErr = err },
			prefix: "area forwarding: set transit rules: ",
			calls:  callsUnset,
			retry:  callsUnset,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, rec, buf := newTestAreaForwarder(true)
			if tc.from != nil {
				if err := f.Apply(tc.from); err != nil {
					t.Fatalf("Apply(from) error = %v", err)
				}
				rec.take()
			}
			buf.Reset()

			tc.fail(rec, cause)
			err := f.Apply(tc.to)
			if err == nil || !errors.Is(err, cause) || !strings.HasPrefix(err.Error(), tc.prefix) {
				t.Fatalf("Apply() error = %v, want one starting %q and wrapping %v", err, tc.prefix, cause)
			}
			if got := rec.take(); !slices.Equal(got, tc.calls) {
				t.Errorf("failed Apply: calls = %q, want %q", got, tc.calls)
			}
			if strings.Contains(buf.String(), "area forwarding enabled") || strings.Contains(buf.String(), "area forwarding disabled") {
				t.Errorf("a failed Apply logged a change of state:\n%s", buf.String())
			}

			t.Log("the failure persists: the next Apply makes the same calls")
			if err := f.Apply(tc.to); err == nil || !strings.HasPrefix(err.Error(), tc.prefix) {
				t.Errorf("second Apply() error = %v, want one starting %q", err, tc.prefix)
			}
			if got := rec.take(); !slices.Equal(got, tc.calls) {
				t.Errorf("second failed Apply: calls = %q, want %q", got, tc.calls)
			}

			t.Log("the failure clears: the next Apply makes the calls of the state and records it")
			tc.fail(rec, nil)
			applyExpect(t, f, rec, "retry", tc.to, tc.retry)
			applyExpect(t, f, rec, "after the retry", tc.to, nil)
		})
	}
}

// The steps of a failed Apply that succeeded stay done, so a pull that goes
// back to the state recorded before the failure makes the calls of that
// state in full and logs no change of state; the Apply after it makes none.
func TestAreaForwarder_FailedStepThenTheRecordedState(t *testing.T) {
	cause := errors.New("injected")
	for _, tc := range []struct {
		name   string
		from   *api.NodeStateArea // the state recorded before the failure
		to     *api.NodeStateArea // the area of the failed Apply
		fail   func(r *areaRecorder, err error)
		repair []string // the calls of the Apply of from that follows it
	}{
		{
			// The transit accept is installed on a Node whose switch stays down.
			name:   "RaiseTransit from nil",
			to:     borderArea("area-a", true),
			fail:   func(r *areaRecorder, err error) { r.raiseErr = err },
			repair: callsUnset,
		},
		{
			name:   "SetTransit from nil",
			to:     borderArea("area-a", true),
			fail:   func(r *areaRecorder, err error) { r.setErr = err },
			repair: callsUnset,
		},
		{
			// The transit drop is installed on a border Node.
			name:   "RestoreTransit from border to block",
			from:   borderArea("area-a", true),
			to:     borderArea("area-a", false),
			fail:   func(r *areaRecorder, err error) { r.restoreErr = err },
			repair: callsForward,
		},
		{
			// The switch of a border Node is down.
			name:   "SetTransit from border to block",
			from:   borderArea("area-a", true),
			to:     borderArea("area-a", false),
			fail:   func(r *areaRecorder, err error) { r.setErr = err },
			repair: callsForward,
		},
		{
			// A border Node forwards under its compiled rules alone.
			name:   "RestoreTransit from border to nil",
			from:   borderArea("area-a", true),
			fail:   func(r *areaRecorder, err error) { r.restoreErr = err },
			repair: callsForward,
		},
		{
			name:   "SetTransit from block to nil",
			from:   borderArea("area-a", false),
			fail:   func(r *areaRecorder, err error) { r.setErr = err },
			repair: callsBlock,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, rec, buf := newTestAreaForwarder(true)
			if tc.from != nil {
				if err := f.Apply(tc.from); err != nil {
					t.Fatalf("Apply(from) error = %v", err)
				}
				rec.take()
			}
			buf.Reset()

			tc.fail(rec, cause)
			if err := f.Apply(tc.to); !errors.Is(err, cause) {
				t.Fatalf("Apply(to) error = %v, want one wrapping %v", err, cause)
			}
			rec.take()

			tc.fail(rec, nil)
			applyExpect(t, f, rec, "the recorded state after the failure", tc.from, tc.repair)
			applyExpect(t, f, rec, "the recorded state again", tc.from, nil)
			if strings.Contains(buf.String(), "area forwarding enabled") || strings.Contains(buf.String(), "area forwarding disabled") {
				t.Errorf("a failure and its repair logged a change of state:\n%s", buf.String())
			}
		})
	}
}

// A failed restore and a failed rule of one Apply are both returned.
func TestAreaForwarder_FailedRestoreAndRule(t *testing.T) {
	f, rec, _ := newTestAreaForwarder(true)
	applyExpect(t, f, rec, "border", borderArea("area-a", true), callsForward)
	restoreErr, setErr := errors.New("restore failed"), errors.New("set failed")
	rec.restoreErr, rec.setErr = restoreErr, setErr
	err := f.Apply(borderArea("area-a", false))
	if !errors.Is(err, restoreErr) || !errors.Is(err, setErr) {
		t.Fatalf("Apply() error = %v, want one wrapping both failures", err)
	}
	for _, want := range []string{"area forwarding: restore forwarding: restore failed", "area forwarding: set transit rules: set failed"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Apply() error = %q, want it to hold %q", err, want)
		}
	}
	if got := rec.take(); !slices.Equal(got, callsBlock) {
		t.Errorf("calls = %q, want %q", got, callsBlock)
	}
}

// Close puts the switch back, and an Apply after it makes no call. A failed
// restore is returned and closes the forwarder all the same.
func TestAreaForwarder_Close(t *testing.T) {
	f, rec, buf := newTestAreaForwarder(true)
	applyExpect(t, f, rec, "border", borderArea("area-a", true), callsForward)

	if err := f.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if got, want := rec.take(), []string{"RestoreTransit plexd0"}; !slices.Equal(got, want) {
		t.Errorf("Close: calls = %q, want %q", got, want)
	}
	if want := `msg="area forwarding disabled" component=area interface=plexd0 area_id=area-a`; !strings.Contains(buf.String(), want) {
		t.Errorf("log lacks %q:\n%s", want, buf.String())
	}
	for _, area := range []*api.NodeStateArea{borderArea("area-a", true), borderArea("area-a", false), nil} {
		applyExpect(t, f, rec, "after Close", area, nil)
	}

	f, rec, _ = newTestAreaForwarder(true)
	applyExpect(t, f, rec, "border", borderArea("area-a", true), callsForward)
	cause := errors.New("injected")
	rec.restoreErr = cause
	if err := f.Close(); !errors.Is(err, cause) || !strings.HasPrefix(err.Error(), "area forwarding: restore forwarding: ") {
		t.Errorf("Close() error = %v, want one starting %q and wrapping %v", err, "area forwarding: restore forwarding: ", cause)
	}
	rec.take()
	applyExpect(t, f, rec, "after a failed Close", borderArea("area-a", true), nil)
}

// The reconcile handler hands the desired snapshot's area block to Apply,
// and does nothing for a nil snapshot.
func TestAreaForwardingReconcileHandler(t *testing.T) {
	f, rec, _ := newTestAreaForwarder(true)
	handler := AreaForwardingReconcileHandler(f)
	run := func(step string, desired *api.NodeStateSnapshot, want []string) {
		t.Helper()
		if err := handler(context.Background(), desired, reconcile.StateDiff{}); err != nil {
			t.Fatalf("%s: handler error = %v", step, err)
		}
		if got := rec.take(); !slices.Equal(got, want) {
			t.Errorf("%s: calls = %q, want %q", step, got, want)
		}
	}

	run("nil snapshot", nil, nil)
	run("border", &api.NodeStateSnapshot{Area: borderArea("area-a", true)}, callsForward)
	run("nil snapshot while forwarding", nil, nil)
	run("no area", &api.NodeStateSnapshot{}, callsUnset)

	t.Log("a failed Apply is the handler's error")
	rec.raiseErr = errors.New("injected")
	err := handler(context.Background(), &api.NodeStateSnapshot{Area: borderArea("area-a", true)}, reconcile.StateDiff{})
	if err == nil || !strings.HasPrefix(err.Error(), "area forwarding: raise forwarding: ") {
		t.Errorf("handler error = %v, want the raise failure", err)
	}
}
