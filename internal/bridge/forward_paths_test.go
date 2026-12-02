package bridge

import (
	"cmp"
	"slices"
	"sync"
	"testing"

	"github.com/plexsphere/plexd/internal/hostfw"
)

// recordingForwardPaths is a hostfw.Paths that records every Add and Remove
// in order and keeps the set they leave, so a test can pin which paths a
// manager hands the host firewall guard, and when. Unlike the guard it keeps
// a path with an empty interface, so a test sees one a manager should not
// have handed over. It is safe for concurrent use, as the guard is.
type recordingForwardPaths struct {
	// snapshot, when set, is called by Add and Remove before they record
	// the call, outside mu, and its result is kept with the call. It is how
	// a test places a call among the calls of the controller doubles.
	snapshot func() []string

	mu    sync.Mutex
	calls []forwardPathsCall
	set   map[hostfw.Path]struct{}
}

var _ hostfw.Paths = (*recordingForwardPaths)(nil)

// forwardPathsCall is one call of Add or Remove.
type forwardPathsCall struct {
	op    string
	paths []hostfw.Path
	// before is what snapshot returned when the call was made; nil without
	// a snapshot.
	before []string
}

func (r *recordingForwardPaths) Add(paths ...hostfw.Path) { r.record("Add", paths) }

func (r *recordingForwardPaths) Remove(paths ...hostfw.Path) { r.record("Remove", paths) }

// record keeps the call with the snapshot taken as it was made and applies
// it to the set.
func (r *recordingForwardPaths) record(op string, paths []hostfw.Path) {
	var before []string
	if r.snapshot != nil {
		before = r.snapshot()
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, forwardPathsCall{op: op, paths: slices.Clone(paths), before: before})
	if r.set == nil {
		r.set = map[hostfw.Path]struct{}{}
	}
	for _, p := range paths {
		if op == "Add" {
			r.set[p] = struct{}{}
		} else {
			delete(r.set, p)
		}
	}
}

// recorded returns the calls received so far.
func (r *recordingForwardPaths) recorded() []forwardPathsCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.calls)
}

// held returns the paths added and not removed since, sorted by kind, id, in
// and out; nil when there are none.
func (r *recordingForwardPaths) held() []hostfw.Path {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []hostfw.Path
	for p := range r.set {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b hostfw.Path) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.ID, b.ID), cmp.Compare(a.In, b.In), cmp.Compare(a.Out, b.Out))
	})
	return out
}

// requireForwardPathCalls fails unless the calls recorded so far are want,
// by operation and paths; the snapshots are the caller's to check.
func requireForwardPathCalls(t *testing.T, r *recordingForwardPaths, want ...forwardPathsCall) {
	t.Helper()
	got := r.recorded()
	same := len(got) == len(want)
	for i := 0; same && i < len(got); i++ {
		same = got[i].op == want[i].op && slices.Equal(got[i].paths, want[i].paths)
	}
	if !same {
		t.Fatalf("forward path calls = %s, want %s", formatForwardPathCalls(got), formatForwardPathCalls(want))
	}
}

// formatForwardPathCalls renders calls without their snapshots, for a
// failure message.
func formatForwardPathCalls(calls []forwardPathsCall) string {
	out := "["
	for i, c := range calls {
		if i > 0 {
			out += " "
		}
		out += c.op + "("
		for j, p := range c.paths {
			if j > 0 {
				out += ", "
			}
			out += "{" + p.Kind + " " + p.ID + " " + p.In + " " + p.Out + "}"
		}
		out += ")"
	}
	return out + "]"
}

// meshPathsOf returns both directions of a path of kind with id between the
// mesh interface mesh and iface, in the order the managers hand them over:
// out of the mesh first.
func meshPathsOf(kind, id, mesh, iface string) []hostfw.Path {
	return []hostfw.Path{
		{Kind: kind, ID: id, In: mesh, Out: iface},
		{Kind: kind, ID: id, In: iface, Out: mesh},
	}
}
