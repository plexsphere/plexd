package timeserver

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

// following is the log line of a server of stratum 1 that is followed.
func following(entry string) map[string]any {
	return map[string]any{"level": "INFO", "server": entry, "address": entry, "stratum": 1}
}

func TestEstimate_Follow(t *testing.T) {
	const (
		msgFollowing = "time server: following server"
		msgDisagree  = "time server: servers disagree"
	)

	t.Run("the first of three that agree", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			// The first answers last and with the longest delay.
			r.server(entry1).set(func(st *stub) { st.way = 200 * time.Millisecond })
			r.server(entry2)
			r.server(entry3).set(func(st *stub) {
				st.offset, st.rootDispersion, st.way = 10*time.Millisecond, 20*time.Millisecond, time.Millisecond
			})
			r.serve(entry1, entry2, entry3)
			r.at(10 * time.Minute)
			r.wantLogs(msgFollowing, following(entry2), following(entry1))
			r.wantLogs(msgDisagree)
		})
	})

	t.Run("the second when the first is outvoted", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1).set(func(st *stub) { st.offset, st.way = time.Hour, time.Millisecond })
			r.server(entry2)
			r.server(entry3)
			r.serve(entry1, entry2, entry3)
			r.at(10 * time.Minute)
			r.wantOffset(0)
			r.wantLogs(msgDisagree, map[string]any{"level": "WARN", "following": entry2, "outside": []string{entry1}})
		})
	})

	// The first two answers alone would name the outvoted one as followed.
	t.Run("the second when the outvoted first answers first", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1).set(func(st *stub) { st.offset = time.Hour })
			r.server(entry2).set(func(st *stub) { st.way = time.Millisecond })
			r.server(entry3).set(func(st *stub) { st.way = 2 * time.Millisecond })
			r.serve(entry1, entry2, entry3)
			r.at(10 * time.Minute)
			r.wantOffset(0)
			disagree := func() map[string]any {
				return map[string]any{"level": "WARN", "following": entry2, "outside": []string{entry1}}
			}
			r.wantLogs(msgDisagree, disagree())

			// The servers are asked anew after a suspend.
			r.sleepHost(time.Hour)
			r.at(20 * time.Minute)
			r.wantOffset(0)
			r.wantLogs(msgDisagree, disagree(), disagree())
		})
	})

	t.Run("the first of a second list that disagrees", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			const entry4, entry5 = "192.0.2.4", "192.0.2.5"
			for _, entry := range []string{entry2, entry5} {
				r.server(entry).set(func(st *stub) { st.offset, st.way = time.Hour, time.Millisecond })
			}
			r.server(entry1)
			r.server(entry4)
			r.serve(entry1, entry2)
			r.at(time.Minute)
			r.serve(entry4, entry5)
			r.at(2 * time.Minute)
			r.wantLogs(msgDisagree,
				map[string]any{"level": "WARN", "following": entry1, "outside": []string{entry2}},
				map[string]any{"level": "WARN", "following": entry4, "outside": []string{entry5}})
		})
	})

	t.Run("the first when two disagree", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1).set(func(st *stub) { st.offset = time.Hour })
			r.server(entry2).set(func(st *stub) { st.way = time.Millisecond })
			r.serve(entry1, entry2)
			r.at(10 * time.Minute)
			r.wantOffset(time.Hour)
			r.wantLogs(msgDisagree, map[string]any{"level": "WARN", "following": entry1, "outside": []string{entry2}})

			// Once they agreed, the next disagreement is a new one.
			r.server(entry1).set(func(st *stub) { st.offset = 0 })
			r.at(12 * time.Minute)
			r.wantOffset(0)
			r.server(entry2).set(func(st *stub) { st.offset = time.Minute })
			r.at(14 * time.Minute)
			if n := len(r.logs.records(t, msgDisagree)); n != 2 {
				t.Errorf("%d Warns, want 2:\n%s", n, r.logs)
			}
		})
	})

	t.Run("the second while the first is stale", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1).set(func(st *stub) { st.offset = 5 * time.Millisecond })
			r.server(entry2).set(func(st *stub) { st.way = time.Millisecond })
			r.serve(entry1, entry2)
			r.at(time.Second)
			r.wantLogs(msgFollowing, following(entry1))
			r.server(entry1).set(func(st *stub) { st.answers = false })
			// 64 s to the next query and 12 s for three misses.
			r.at(76*time.Second - 1)
			r.wantLogs(msgFollowing, following(entry1))
			r.at(76 * time.Second)
			r.wantLogs(msgFollowing, following(entry1), following(entry2))

			// It leads again when it answers again.
			r.server(entry1).set(func(st *stub) { st.answers = true })
			r.at(84 * time.Second)
			r.wantLogs(msgFollowing, following(entry1), following(entry2), following(entry1))
		})
	})

	t.Run("the fresh one against two stale ones that agree", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1)
			r.server(entry2).set(func(st *stub) { st.offset = time.Hour })
			r.server(entry3).set(func(st *stub) { st.offset = time.Hour })
			r.serve(entry1, entry2, entry3)
			r.wantOffset(time.Hour)
			r.server(entry2).set(func(st *stub) { st.answers = false })
			r.server(entry3).set(func(st *stub) { st.answers = false })
			r.at(76 * time.Second)
			r.wantOffset(0)
		})
	})

	// An entry whose own bound ran out does not hide the one after it.
	t.Run("the second when the first ran out", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1).set(func(st *stub) { st.offset, st.rootDispersion = 100*time.Millisecond, 993500*time.Microsecond })
			r.server(entry2).set(func(st *stub) { st.way = time.Millisecond })
			r.serve(entry1, entry2)
			r.server(entry1).set(func(st *stub) { st.answers = false })
			// 993.5 ms and 100 ppm of 65 s make 1 s, while the entry is not
			// stale before 76 s. The next query of a client finds it.
			r.at(64900 * time.Millisecond)
			r.wantOffset(100 * time.Millisecond)
			r.at(65100 * time.Millisecond)
			r.wantOffset(0)
			r.wantLogs(msgFollowing, following(entry1), following(entry2))
		})
	})

	t.Run("one server is one vote", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1)
			r.server(entry2).set(func(st *stub) { st.offset = time.Hour })
			r.resolves("ntp2.site.example", entry2)
			r.serve(entry1, entry2, "ntp2.site.example")
			r.at(10 * time.Minute)
			r.wantOffset(0)
			if n := len(r.logs.records(t, msgDisagree)); n != 1 {
				t.Errorf("%d Warns, want 1:\n%s", n, r.logs)
			}
		})
	})

	t.Run("chosen anew for a new list", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1)
			r.server(entry2).set(func(st *stub) { st.way = time.Millisecond })
			r.serve(entry1, entry2)
			r.at(time.Second)
			r.wantLogs(msgFollowing, following(entry1))
			r.serve(entry2, entry1)
			r.wantLogs(msgFollowing, following(entry1), following(entry2))
			r.serve(entry1)
			r.wantLogs(msgFollowing, following(entry1), following(entry2), following(entry1))
		})
	})
}

// TestGroup checks the choice on spans alone. Each candidate gives the time
// in ms ahead of the test's, its bound in ms and its server.
func TestGroup(t *testing.T) {
	type span struct{ ahead, bound, server int }
	base := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name  string
		spans []span
		want  []int
	}{
		{"none", nil, nil},
		{"one", []span{{0, 5, 1}}, []int{0}},
		{"spans that only touch", []span{{0, 5, 1}, {10, 5, 2}}, []int{0, 1}},
		{"spans that miss each other", []span{{0, 5, 1}, {11, 5, 2}}, []int{0}},
		{"a chain is no group", []span{{0, 5, 1}, {8, 5, 2}, {16, 5, 3}}, []int{0, 1}},
		{"two against one", []span{{50, 5, 1}, {0, 5, 2}, {1, 5, 3}}, []int{1, 2}},
		{"a wide span joins both sides", []span{{0, 5, 1}, {50, 5, 2}, {25, 60, 3}}, []int{0, 2}},
		// The entries 0 and 2 tie with 0 and 1.
		{"a tie on the first entry", []span{{10, 10, 1}, {25, 6, 2}, {-5, 6, 3}}, []int{0, 1}},
		{"a tie on the first entry, the other way round", []span{{10, 10, 1}, {-5, 6, 2}, {25, 6, 3}}, []int{0, 1}},
		{"one server twice against another", []span{{0, 5, 1}, {50, 5, 2}, {50, 5, 2}}, []int{0}},
		{"one server twice stays together", []span{{0, 5, 1}, {4, 5, 1}}, []int{0, 1}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var candidates []candidate
			for i, sp := range tt.spans {
				candidates = append(candidates, candidate{index: i, sample: sample{
					addr:           netip.AddrFrom4([4]byte{192, 0, 2, byte(sp.server)}),
					rootDispersion: time.Duration(sp.bound) * time.Millisecond,
					time:           base.Add(time.Duration(sp.ahead) * time.Millisecond),
				}})
			}
			var got []int
			for _, c := range group(candidates, 0) {
				got = append(got, c.index)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("group = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestEstimate_Trust(t *testing.T) {
	const msgNoTime = "time server: no trusted time"
	warn := func() map[string]any { return map[string]any{"level": "WARN"} }

	for _, tt := range []struct {
		name    string
		servers []string
	}{
		{"alone", []string{entry1}},
		{"beside an entry that never answered", []string{entry2, entry1}},
	} {
		t.Run("stale "+tt.name, func(t *testing.T) {
			inBubble(t, func(t *testing.T, r *rig) {
				st := r.server(entry1)
				st.set(func(st *stub) { st.rootDispersion = time.Second / 2 })
				r.serve(tt.servers...)
				st.set(func(st *stub) { st.answers = false })
				// 500 ms and 100 ppm of 5000 s make 1 s.
				r.at(5000 * time.Second)
				r.wantOffset(0)
				r.wantLogs(msgNoTime)
				r.at(5001 * time.Second)
				r.wantNoTime()
				r.wantLogs(msgNoTime, warn())
				r.at(3 * time.Hour)
				r.wantNoTime()
				r.wantLogs(msgNoTime, warn())
			})
		})
	}

	t.Run("without samples", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.serve(entry1)
			r.wantNoTime()
			r.at(15*time.Second - 1)
			r.wantLogs(msgNoTime)
			r.at(15 * time.Second)
			r.wantLogs(msgNoTime, warn())
			r.at(time.Hour)
			r.wantNoTime()
			r.wantLogs(msgNoTime, warn())
		})
	})

	// A list that replaces one without a time has 15 s of its own.
	t.Run("without samples in a second list", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.serve(entry1)
			r.at(20 * time.Second)
			r.wantLogs(msgNoTime, warn())
			r.serve(entry2)
			r.at(35*time.Second - 1)
			r.wantLogs(msgNoTime, warn())
			r.at(35 * time.Second)
			r.wantLogs(msgNoTime, warn(), warn())
		})
	})

	t.Run("without entries", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1)
			r.serve(entry1)
			r.wantOffset(0)
			if err := r.SetServers(nil); err != nil {
				t.Fatal(err)
			}
			r.wantNoTime()
			r.at(time.Minute)
			r.wantLogs(msgNoTime)
		})
	})

	// The estimate of a server that left the list goes with it, and the new
	// list has 15 s to give another.
	t.Run("without the entry it came from", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1)
			r.serve(entry1)
			r.at(7 * time.Second)
			r.serve(entry2)
			r.wantNoTime()
			r.at(22*time.Second - 1)
			r.wantLogs(msgNoTime)
			r.at(22 * time.Second)
			r.wantLogs(msgNoTime, warn())
		})
	})
}

func TestEstimate_Step(t *testing.T) {
	t.Run("a server that steps", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			st := r.server(entry1)
			r.serve(entry1)
			r.at(130 * time.Second)
			if _, samples := r.counts(entry1); samples != 3 {
				t.Fatalf("%d samples, want 3", samples)
			}
			// The samples before the step have the shorter delay.
			st.set(func(st *stub) { st.offset, st.way = -time.Second, 100*time.Millisecond })
			r.at(193 * time.Second)
			r.wantOffset(-time.Second)
			if _, samples := r.counts(entry1); samples != 1 {
				t.Errorf("%d samples after the step, want 1", samples)
			}
		})
	})

	t.Run("a sample that overlaps by both bounds", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			st := r.server(entry1)
			st.set(func(st *stub) { st.rootDispersion = 30 * time.Millisecond })
			r.serve(entry1)
			// 50 ms is more than either bound and less than both.
			st.set(func(st *stub) { st.offset = 50 * time.Millisecond })
			r.at(65 * time.Second)
			if _, samples := r.counts(entry1); samples != 2 {
				t.Errorf("%d samples, want 2", samples)
			}
		})
	})

	t.Run("the best of the last eight", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			st := r.server(entry1)
			r.serve(entry1)
			// The delay of the later samples outweighs the age of the first.
			st.set(func(st *stub) { st.way = 200 * time.Millisecond })
			r.at(7*65*time.Second + 10*time.Second)
			if _, samples := r.counts(entry1); samples != 8 {
				t.Fatalf("%d samples, want 8", samples)
			}
			if at := r.trusted().at; at != 0 {
				t.Errorf("follows the sample of %v, want the first", at)
			}
			r.at(8*65*time.Second + 10*time.Second)
			if _, samples := r.counts(entry1); samples != 8 {
				t.Errorf("%d samples, want 8", samples)
			}
			if at := r.trusted().at; at == 0 {
				t.Error("follows the first sample after eight newer ones")
			}
		})
	})
}
