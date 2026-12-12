package nat

import (
	"slices"
	"testing"
)

// TestServerList_CopiesInAndOut covers the copies: changing the slice
// handed to NewServerList or Store, or the one Load returned, changes
// nothing the list holds.
func TestServerList_CopiesInAndOut(t *testing.T) {
	in := []string{"stun1:3478", "stun2:3478"}
	l := NewServerList(in)
	in[0] = "changed:1"
	if got := l.Load(); !slices.Equal(got, []string{"stun1:3478", "stun2:3478"}) {
		t.Errorf("Load() = %q after the caller changed the slice NewServerList took", got)
	}

	out := l.Load()
	out[0] = "changed:2"
	if got := l.Load(); got[0] != "stun1:3478" {
		t.Errorf("Load() = %q after the caller changed the slice Load returned", got)
	}

	next := []string{"stun3:3478"}
	l.Store(next)
	next[0] = "changed:3"
	if got := l.Load(); !slices.Equal(got, []string{"stun3:3478"}) {
		t.Errorf("Load() = %q after the caller changed the slice Store took", got)
	}
}
