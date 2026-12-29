package timeserver

import (
	"testing"
	"time"
)

func TestServer_Suspend(t *testing.T) {
	t.Run("a query finds it", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.sleepHost(time.Hour) // before the list came in force
			for _, entry := range []string{entry1, entry2} {
				r.server(entry).set(func(st *stub) { st.way = 10 * time.Millisecond })
			}
			r.serve(entry1, entry2)
			r.at(5 * time.Second)
			r.wantOffset(0)

			r.sleepHost(10 * time.Millisecond)
			r.wantOffset(0)
			r.sleepHost(10*time.Millisecond + 1)
			r.wantNoTime()
			for _, entry := range []string{entry1, entry2} {
				if _, samples := r.counts(entry); samples != 0 {
					t.Errorf("%s keeps %d samples over a suspend", entry, samples)
				}
			}
			r.at(6 * time.Second)
			r.wantOffset(0)
			for _, entry := range []string{entry1, entry2} {
				r.server(entry).wantAsked(t, 0, 5*time.Second)
			}
			// The wait after a sample starts anew.
			r.at(70 * time.Second)
			r.server(entry1).wantAsked(t, 0, 5*time.Second, 69*time.Second+20*time.Millisecond)
		})
	})

	t.Run("the scan finds it", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			st := r.server(entry1)
			r.serve(entry1)
			r.at(20 * time.Second)
			r.sleepHost(time.Hour)
			r.at(30 * time.Second)
			st.wantAsked(t, 0, 30*time.Second)
		})
	})

	// The answer to a query from before the suspend arrives after it. Either
	// it finds the suspend itself, or a client's query found it before.
	for name, client := range map[string]bool{"the answer finds it": false, "a query is open": true} {
		t.Run(name, func(t *testing.T) {
			inBubble(t, func(t *testing.T, r *rig) {
				st := r.server(entry1)
				st.set(func(st *stub) { st.way = 500 * time.Millisecond })
				r.serve(entry1)
				r.at(700 * time.Millisecond)
				r.sleepHost(time.Hour)
				if client {
					r.wantNoTime()
				}
				r.at(1500 * time.Millisecond)
				r.wantNoTime()
				r.at(2 * time.Second)
				r.wantOffset(0)
				st.wantAsked(t, 0, time.Second)
			})
		})
	}

	t.Run("a waiting source keeps its misses", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.serve(entry1)
			r.at(25 * time.Second)
			r.sleepHost(time.Hour)
			r.at(30 * time.Second)
			r.server(entry1).wantAsked(t, 0, 4*time.Second, 10*time.Second, 20*time.Second, 30*time.Second)
		})
	})
}
