package timeserver

import (
	"context"
	"crypto/md5"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// TestQuery checks what plexd sends to a server: one header that asks for the
// time and tells nothing about the host.
func TestQuery(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		st := r.server(entry1)
		r.serve(entry1)
		r.at(64 * time.Second)

		if len(st.queries) != 2 {
			t.Fatalf("%d queries, want 2", len(st.queries))
		}
		seen := map[timestamp]bool{0: true}
		for _, q := range st.queries {
			h, ok := parseHeader(q)
			if !ok || len(q) != headerLen {
				t.Fatalf("a query of %d bytes, want 48", len(q))
			}
			if q[0] != 0x23 {
				t.Errorf("first byte %#x, want 0x23", q[0])
			}
			for i, b := range q[1:40] {
				if b != 0 {
					t.Errorf("byte %d is %#x, want 0", i+1, b)
				}
			}
			if seen[h.transmit] {
				t.Errorf("transmit timestamp %#x is zero or was used before", h.transmit)
			}
			seen[h.transmit] = true
		}
		if got := r.dialedServers(); !slices.Equal(got, []string{"192.0.2.1:123"}) {
			t.Errorf("dialed %v, want one socket to 192.0.2.1:123", got)
		}
	})
}

func TestSource_Sample(t *testing.T) {
	t.Run("ahead", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1).set(func(st *stub) { st.offset, st.way = time.Hour, 20*time.Millisecond })
			r.serve(entry1)
			r.at(40 * time.Millisecond)
			r.wantOffset(time.Hour)
			if d := r.trusted().delay; d != 40*time.Millisecond {
				t.Errorf("measured delay %v, want 40ms", d)
			}
			// The estimate goes on without the server.
			r.at(50 * time.Second)
			r.wantOffset(time.Hour)
		})
	})

	t.Run("the server's own time is no delay", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1).set(func(st *stub) {
				st.offset, st.way, st.holds = time.Hour, 20*time.Millisecond, 300*time.Millisecond
			})
			r.serve(entry1)
			r.at(time.Second)
			r.wantOffset(time.Hour)
			if d := r.trusted().delay; d != 40*time.Millisecond {
				t.Errorf("measured delay %v, want 40ms", d)
			}
		})
	})

	// No server makes the delay negative.
	t.Run("a hold longer than the round trip", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1).set(func(st *stub) {
				st.way = 20 * time.Millisecond
				st.tweak = func(h *header) { h.receive = timestampOf(h.transmit.time().Add(-time.Second)) }
			})
			r.serve(entry1)
			r.at(time.Second)
			if est := r.trusted(); est == nil || est.delay != 0 {
				t.Errorf("estimate %+v, want a delay of 0", est)
			}
		})
	})
}

// TestSource_ForeignAnswers checks that a datagram which is no answer to the
// open query neither counts nor ends the wait.
func TestSource_ForeignAnswers(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		foreign := func(answer header) [][]byte {
			answer.transmit = timestampOf(answer.transmit.time().Add(24 * time.Hour))
			broadcast, stray := answer, answer
			broadcast.mode = 5
			stray.origin++
			a, b, c := answer.marshal(), broadcast.marshal(), stray.marshal()
			return [][]byte{a[:headerLen-1], b[:], c[:]}
		}
		st := r.server(entry1)
		st.set(func(st *stub) { st.offset, st.way, st.before = time.Hour, 900*time.Millisecond, foreign })
		r.serve(entry1)
		r.at(1800 * time.Millisecond)
		r.wantOffset(time.Hour)
		st.wantAsked(t, 0)
		if misses, samples := r.counts(entry1); misses != 0 || samples != 1 {
			t.Errorf("%d misses and %d samples, want the one right answer", misses, samples)
		}
	})

	// The wait does not start again with each datagram.
	t.Run("only foreign ones", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			st := r.server(entry1)
			st.set(func(st *stub) {
				st.way = 900 * time.Millisecond
				st.tweak = func(h *header) { h.origin++ }
			})
			r.serve(entry1)
			r.at(4 * time.Second)
			st.wantAsked(t, 0, 4*time.Second)
		})
	})
}

func TestSource_UnusableAnswers(t *testing.T) {
	const eth0v6 = "2001:db8::7"
	hash := md5.Sum(netip.MustParseAddr(eth0v6).AsSlice())
	for _, tt := range []struct {
		name  string
		tweak func(h *header)
		// reason is part of the reason in the Warn, empty for an answer that
		// is taken.
		reason string
	}{
		{"leap indicator 3", func(h *header) { h.leap = 3 }, "no time itself"},
		{"stratum 15", func(h *header) { h.stratum = 15 }, "stratum 15"},
		{"stratum 16", func(h *header) { h.stratum = 16 }, "stratum 16"},
		{"no receive timestamp", func(h *header) { h.receive = 0 }, "without the time"},
		{"no transmit timestamp", func(h *header) { h.transmit = 0 }, "without the time"},
		{"root distance of 1 s", func(h *header) {
			h.rootDelay, h.rootDispersion = shortTimeOf(time.Second), shortTimeOf(time.Second/2)
		}, "root distance 1s"},
		// The two timestamps contradict each other by an hour, and so does
		// the delay they give.
		{"receipt an hour after the answer", func(h *header) {
			h.receive = timestampOf(h.transmit.time().Add(time.Hour))
		}, "root distance 30m0s"},
		{"follows the host's IPv4 address", func(h *header) { h.stratum, h.refID = 2, [4]byte{198, 51, 100, 7} }, "follows this host"},
		{"follows the host's IPv6 address", func(h *header) { h.stratum, h.refID = 2, [4]byte(hash[:4]) }, "follows this host"},
		{"unknown kiss code", func(h *header) { h.stratum, h.leap, h.refID = 0, 3, [4]byte([]byte("INIT")) }, `kiss code "INIT"`},

		{"follows its own 127.0.0.1", func(h *header) { h.stratum, h.refID = 2, [4]byte{127, 0, 0, 1} }, ""},
		{"stratum 1 names a source", func(h *header) { h.stratum, h.refID = 1, [4]byte{198, 51, 100, 7} }, ""},
		{"stratum 14", func(h *header) { h.stratum = 14 }, ""},
		{"root distance just below 1 s", func(h *header) {
			h.rootDelay, h.rootDispersion = shortTimeOf(time.Second), shortTimeOf(499*time.Millisecond)
		}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inBubble(t, func(t *testing.T, r *rig) {
				r.setInterfaces(nil, testInterface("lo", 1, "127.0.0.1/8", "::1/128"),
					testInterface("eth0", 2, "198.51.100.7/24", eth0v6+"/64"))
				st := r.server(entry1)
				st.set(func(st *stub) { st.tweak = tt.tweak })
				r.serve(entry1)
				if tt.reason == "" {
					if misses, samples := r.counts(entry1); misses != 0 || samples != 1 {
						t.Errorf("%d misses and %d samples, want a sample", misses, samples)
					}
					return
				}
				if misses, samples := r.counts(entry1); misses != 1 || samples != 0 {
					t.Errorf("%d misses and %d samples, want a miss", misses, samples)
				}
				r.wantNoTime()
				r.at(6 * time.Second)
				st.wantAsked(t, 0, 2*time.Second, 6*time.Second)
				got := r.logs.records(t, "time server: server gives no time")
				if len(got) != 1 {
					t.Fatalf("%d Warns, want 1:\n%s", len(got), r.logs)
				}
				if reason, _ := got[0]["reason"].(string); !strings.Contains(reason, tt.reason) {
					t.Errorf("reason %q, want it to say %q", reason, tt.reason)
				}
			})
		})
	}

	// The delay measured belongs to the root distance: 499 ms of the server
	// and half of a round trip of 1004 ms.
	t.Run("root distance with the delay", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1).set(func(st *stub) {
				st.rootDispersion, st.way = 499*time.Millisecond, 502*time.Millisecond
			})
			r.serve(entry1)
			r.at(1500 * time.Millisecond)
			if misses, samples := r.counts(entry1); misses != 1 || samples != 0 {
				t.Errorf("%d misses and %d samples, want a miss", misses, samples)
			}
		})
	})
}

// TestSource_Schedule checks the waits. A query without an answer takes 2 s,
// and the wait after it follows.
func TestSource_Schedule(t *testing.T) {
	t.Run("samples", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			st := r.server(entry1)
			r.serve(entry1)
			r.at(200 * time.Second)
			st.wantAsked(t, 0, 64*time.Second, 128*time.Second, 192*time.Second)
		})
	})

	t.Run("misses", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			st := r.server(entry1)
			st.set(func(st *stub) { st.answers = false })
			r.serve(entry1)
			r.at(260 * time.Second)
			var want []time.Duration
			var at time.Duration
			for _, wait := range []time.Duration{2, 4, 8, 16, 32, 64, 64} {
				want = append(want, at)
				at += answerTimeout + wait*time.Second
			}
			st.wantAsked(t, append(want, at)...)

			// A sample starts the waits anew.
			st.set(func(st *stub) { st.answers = true })
			r.at(at + 66*time.Second)
			st.set(func(st *stub) { st.answers = false })
			r.at(at + (66+64+2+2)*time.Second)
			asked := st.asked()
			answered := at + 66*time.Second
			if want := []time.Duration{answered, answered + 64*time.Second, answered + 68*time.Second}; !slices.Equal(asked[len(asked)-3:], want) {
				t.Errorf("queries at %v, want %v at the end", asked, want)
			}
		})
	})
}

func TestSource_Errors(t *testing.T) {
	const name = "ntp1.site.example"
	for _, tt := range []struct {
		name  string
		entry string
		setup func(r *rig)
		// lasts is how long each attempt takes.
		lasts  time.Duration
		reason string
		// address is the address in the Warn.
		address string
	}{
		{
			name: "dial", entry: entry1, address: entry1,
			setup: func(r *rig) {
				r.dialErr = &net.OpError{Op: "dial", Net: "udp", Err: os.NewSyscallError("connect", syscall.ENETUNREACH)}
			},
			reason: syscall.ENETUNREACH.Error(),
		},
		{
			name: "read", entry: entry1, address: entry1,
			setup: func(r *rig) {
				dial := r.dial
				r.dial = func(ctx context.Context, server netip.AddrPort) (net.Conn, error) {
					conn, err := dial(ctx, server)
					conn.(*stubConn).readErr = &net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("read", syscall.ECONNREFUSED)}
					return conn, err
				}
			},
			reason: syscall.ECONNREFUSED.Error(),
		},
		{
			name: "no answer", entry: entry1, address: entry1,
			setup:  func(r *rig) { r.server(entry1).set(func(st *stub) { st.answers = false }) },
			lasts:  answerTimeout,
			reason: "no answer",
		},
		{
			name: "lookup", entry: name,
			setup: func(r *rig) {
				r.setLookup(name, lookupResult{err: &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}})
			},
			reason: "lookup ntp1.site.example: no such host",
		},
		{
			name: "lookup without an end", entry: name,
			setup:  func(r *rig) { r.setLookup(name, lookupResult{hangs: true}) },
			lasts:  lookupTimeout,
			reason: context.DeadlineExceeded.Error(),
		},
		{
			name: "lookup without an address", entry: name,
			setup:  func(r *rig) { r.resolves(name) },
			reason: "no address to ask",
		},
		{
			name: "multicast address", entry: name,
			setup:  func(r *rig) { r.resolves(name, "224.0.1.1") },
			reason: "no address to ask",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inBubble(t, func(t *testing.T, r *rig) {
				tt.setup(r)
				r.serve(tt.entry)
				// The third attempt ends after three attempts and the waits
				// between them.
				third := 3*tt.lasts + 6*time.Second
				r.at(third - 1)
				r.wantLogs("time server: server gives no time")
				if misses, _ := r.counts(tt.entry); misses != 2 {
					t.Errorf("%d misses before the third attempt ended, want 2", misses)
				}
				r.at(third)
				warn := map[string]any{"level": "WARN", "server": tt.entry, "address": tt.address}
				got := r.logs.records(t, "time server: server gives no time")
				if len(got) == 1 {
					warn["reason"] = got[0]["reason"]
					if reason, _ := got[0]["reason"].(string); !strings.Contains(reason, tt.reason) {
						t.Errorf("reason %q, want it to say %q", reason, tt.reason)
					}
				}
				r.at(5 * time.Minute)
				r.wantLogs("time server: server gives no time", warn)
			})
		})
	}

	t.Run("time again", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			st := r.server(entry1)
			st.set(func(st *stub) { st.answers = false })
			r.serve(entry1)
			r.at(19 * time.Second)
			st.set(func(st *stub) { st.answers = true })
			r.at(3 * time.Minute)
			r.wantLogs("time server: server gives time again",
				map[string]any{"level": "INFO", "server": entry1, "address": entry1})
		})
	})
}

func TestSource_NextAddress(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		const name = "ntp1.site.example"
		r.resolves(name, entry1, entry2, entry3)
		r.serve(name)
		// The queries leave at 0, 4, 10, 20, 38, 72, 138, 204 and 270 s.
		r.at(271 * time.Second)
		r.server(entry1).wantAsked(t, 0, 4*time.Second, 10*time.Second)
		r.server(entry2).wantAsked(t, 20*time.Second, 38*time.Second, 72*time.Second)
		r.server(entry3).wantAsked(t, 138*time.Second, 204*time.Second, 270*time.Second)
		if n := r.openConns(); n != 1 {
			t.Errorf("%d sockets open, want the one to the third address", n)
		}

		// Past the last address the name is looked up again, and an address
		// mapped into IPv6 is asked as the plain one.
		r.resolves(name, "::ffff:192.0.2.4")
		r.at(340 * time.Second)
		if got, want := r.lookupTimes(), []time.Duration{0, 336 * time.Second}; !slices.Equal(got, want) {
			t.Errorf("lookups at %v, want %v", got, want)
		}
		want := []string{"192.0.2.1:123", "192.0.2.2:123", "192.0.2.3:123", "192.0.2.4:123"}
		if got := r.dialedServers(); !slices.Equal(got, want) {
			t.Errorf("dialed %v, want %v", got, want)
		}
	})

	// The samples of an entry stand for the server it asks now.
	t.Run("samples", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			const name = "ntp1.site.example"
			r.resolves(name, entry1, entry2)
			r.server(entry1)
			r.server(entry2).set(func(st *stub) { st.way = 50 * time.Millisecond })
			r.serve(name)
			r.at(time.Second)
			r.server(entry1).set(func(st *stub) { st.answers = false })
			r.at(90 * time.Second)
			if est := r.trusted(); est == nil || est.addr.String() != entry2 {
				t.Errorf("estimate %+v, want one of %s", est, entry2)
			}
			r.wantLogs("time server: following server",
				map[string]any{"level": "INFO", "server": name, "address": entry1, "stratum": 1},
				map[string]any{"level": "INFO", "server": name, "address": entry2, "stratum": 1})
		})
	})
}

// kissing returns a tweak that turns an answer into a kiss code.
func kissing(code string) func(h *header) {
	return func(h *header) {
		h.leap, h.stratum, h.refID = 3, 0, [4]byte([]byte(code))
	}
}

func TestSource_KissCodes(t *testing.T) {
	t.Run("RATE", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			st := r.server(entry1)
			st.set(func(st *stub) { st.tweak = kissing("RATE") })
			r.serve(entry1)
			r.at(4000 * time.Second)
			// 128, 256, 512, 1024 and again 1024 s.
			st.wantAsked(t, 0, 128*time.Second, 384*time.Second, 896*time.Second, 1920*time.Second, 2944*time.Second, 3968*time.Second)

			// The wait stays with the entry after a sample.
			st.set(func(st *stub) { st.tweak = nil })
			r.at(7100 * time.Second)
			asked := st.asked()
			if want := []time.Duration{4992 * time.Second, 6016 * time.Second, 7040 * time.Second}; !slices.Equal(asked[len(asked)-3:], want) {
				t.Errorf("queries at %v, want %v at the end", asked, want)
			}
		})
	})

	t.Run("RATE once", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			st := r.server(entry1)
			st.set(func(st *stub) { st.tweak = kissing("RATE") })
			r.serve(entry1)
			st.set(func(st *stub) { st.tweak = nil })
			r.at(400 * time.Second)
			st.wantAsked(t, 0, 128*time.Second, 256*time.Second, 384*time.Second)
		})
	})

	for _, code := range []string{"DENY", "RSTR"} {
		t.Run(code, func(t *testing.T) {
			inBubble(t, func(t *testing.T, r *rig) {
				st := r.server(entry1)
				r.serve(entry1)
				st.set(func(st *stub) { st.tweak = kissing(code) })
				r.at(time.Hour)
				st.wantAsked(t, 0, 64*time.Second)
				if misses, samples := r.counts(entry1); misses < 3 || samples != 1 {
					t.Errorf("%d misses and %d samples, want a stale entry with its sample", misses, samples)
				}
				r.wantLogs("time server: server gives no time", map[string]any{
					"level": "WARN", "server": entry1, "address": "",
					"reason": `no address left to ask, 192.0.2.1 answered with kiss code "` + code + `"`,
				})
				if n := r.openConns(); n != 0 {
					t.Errorf("%d sockets open, want none", n)
				}
			})
		})

		// The next address does not wait for the third miss, and the name
		// does not lead back to the one that refused.
		t.Run(code+" with a second address", func(t *testing.T) {
			inBubble(t, func(t *testing.T, r *rig) {
				const name = "ntp1.site.example"
				r.resolves(name, entry1, entry2)
				r.server(entry1).set(func(st *stub) { st.tweak = kissing(code) })
				r.server(entry2)
				r.serve(name)
				r.at(3 * time.Second)
				r.server(entry1).wantAsked(t, 0)
				r.server(entry2).wantAsked(t, 2*time.Second)
				r.server(entry2).set(func(st *stub) { st.answers = false })
				r.at(10 * time.Minute)
				r.server(entry1).wantAsked(t, 0)
			})
		})
	}

	t.Run("not ours", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			st := r.server(entry1)
			st.set(func(st *stub) {
				st.before = func(answer header) [][]byte {
					kissing("DENY")(&answer)
					answer.origin++
					b := answer.marshal()
					return [][]byte{b[:]}
				}
			})
			r.serve(entry1)
			r.at(64 * time.Second)
			st.wantAsked(t, 0, 64*time.Second)
			if misses, samples := r.counts(entry1); misses != 0 || samples != 2 {
				t.Errorf("%d misses and %d samples, want the forged DENY ignored", misses, samples)
			}
		})
	})
}

func TestSource_OwnAddress(t *testing.T) {
	for _, tt := range []struct {
		name  string
		addrs []string
	}{
		{"an address of the host", []string{"198.51.100.7"}},
		{"127.0.0.1", []string{"127.0.0.1"}},
		{"0.0.0.0", []string{"0.0.0.0"}},
		{"mapped into IPv6", []string{"::ffff:198.51.100.7"}},
		{"both families", []string{"198.51.100.7", "::1"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inBubble(t, func(t *testing.T, r *rig) {
				const name = "ntp1.site.example"
				r.resolves(name, tt.addrs...)
				r.server(entry1)
				r.serve(name)
				r.wantLogs("time server: entry names this host, not asked", map[string]any{"level": "INFO", "server": name})
				r.at(19 * time.Second)
				if got := r.dialedServers(); len(got) != 0 {
					t.Fatalf("dialed %v", got)
				}
				if misses, _ := r.counts(name); misses != 4 {
					t.Errorf("%d misses, want 4", misses)
				}

				// The next attempt judges the entry anew.
				r.resolves(name, append(tt.addrs, entry1)...)
				r.at(30 * time.Second)
				r.server(entry1).wantAsked(t, 30*time.Second)
				r.wantOffset(0)
				r.wantLogs("time server: entry names this host, not asked", map[string]any{"level": "INFO", "server": name})
				r.wantLogs("time server: server gives no time")
				r.wantLogs("time server: server gives time again")
			})
		})
	}

	// The control plane delivers an address as the operator wrote it.
	t.Run("a mapped address in the list", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.serve("::ffff:198.51.100.7", "::ffff:192.0.2.1")
			if got := r.dialedServers(); !slices.Equal(got, []string{"192.0.2.1:123"}) {
				t.Errorf("dialed %v, want only 192.0.2.1:123", got)
			}
		})
	})

	// The mesh address becomes the host's own after the list came in force.
	t.Run("an address the host gets later", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			st := r.server(entry1)
			r.serve(entry1)
			r.setInterfaces(nil, testInterface("plexd0", 7, entry1+"/24"))
			r.at(time.Hour)
			st.wantAsked(t, 0)
			if n := r.openConns(); n != 0 {
				t.Errorf("%d sockets open, want none", n)
			}
		})
	})

	// Only the loopback addresses are known while the interfaces cannot be
	// listed.
	t.Run("without a listing", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.setInterfaces(errors.New("netlink: permission denied"))
			r.resolves("localhost", "127.0.0.1", "::1")
			r.serve("localhost", entry1)
			if got := r.dialedServers(); !slices.Equal(got, []string{"192.0.2.1:123"}) {
				t.Errorf("dialed %v, want only 192.0.2.1:123", got)
			}
		})
	})
}

// pathRecorder is a ReturnPath that notes what the sources do with it.
type pathRecorder struct {
	needed  atomic.Bool
	openErr error

	mu    sync.Mutex
	calls []string
}

func (p *pathRecorder) note(call string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, call)
}

func (p *pathRecorder) path() ReturnPath {
	return ReturnPath{
		Needed: func(local, server netip.AddrPort) bool { return p.needed.Load() },
		Open: func(local, server netip.AddrPort) (func(), error) {
			p.note("open " + local.String() + " " + server.String())
			if p.openErr != nil {
				return nil, p.openErr
			}
			return func() { p.note("close") }, nil
		},
	}
}

func (p *pathRecorder) want(t *testing.T, want ...string) {
	t.Helper()
	synctest.Wait()
	p.mu.Lock()
	defer p.mu.Unlock()
	if !slices.Equal(p.calls, want) {
		t.Fatalf("return path calls %q, want %q", p.calls, want)
	}
}

func TestSource_ReturnPath(t *testing.T) {
	const opened = "open 10.42.0.7:50001 192.0.2.1:123"
	// withLocal gives the sockets of the rig the mesh address, in the 16-byte
	// form the net package may use.
	withLocal := func(r *rig) {
		dial := r.dial
		r.dial = func(ctx context.Context, server netip.AddrPort) (net.Conn, error) {
			conn, err := dial(ctx, server)
			if err == nil {
				conn.(*stubConn).local = &net.UDPAddr{IP: net.ParseIP("10.42.0.7"), Port: 50001}
			}
			return conn, err
		}
	}

	t.Run("opens and closes", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			withLocal(r)
			st := r.server(entry1)
			r.serve(entry1)
			p := &pathRecorder{}
			// The path is set after the first query.
			r.SetReturnPath(p.path())
			r.at(64 * time.Second)
			p.want(t)
			p.needed.Store(true)
			r.at(2 * 64 * time.Second)
			p.want(t, opened)
			r.at(3 * 64 * time.Second)
			p.want(t, opened)
			p.needed.Store(false)
			r.at(4 * 64 * time.Second)
			p.want(t, opened, "close")
			p.needed.Store(true)
			r.at(5 * 64 * time.Second)
			p.want(t, opened, "close", opened)
			if err := r.SetServers(nil); err != nil {
				t.Fatal(err)
			}
			p.want(t, opened, "close", opened, "close")
			if n := len(st.asked()); n != 6 {
				t.Errorf("%d queries, want 6", n)
			}
		})
	})

	t.Run("goes with the address", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			withLocal(r)
			p := &pathRecorder{}
			p.needed.Store(true)
			r.SetReturnPath(p.path())
			r.serve(entry1)
			r.at(12 * time.Second)
			p.want(t, opened, "close")
		})
	})

	t.Run("a failure is logged once", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			withLocal(r)
			p := &pathRecorder{openErr: errors.New("pfctl: busy")}
			p.needed.Store(true)
			r.SetReturnPath(p.path())
			st := r.server(entry1)
			r.serve(entry1)
			r.at(130 * time.Second)
			p.want(t, opened, opened, opened)
			st.wantAsked(t, 0, 64*time.Second, 128*time.Second)
			r.wantLogs("time server: return path not opened",
				map[string]any{"level": "WARN", "server": entry1, "address": entry1, "error": "pfctl: busy"})
		})
	})

	t.Run("no UDP socket", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			p := &pathRecorder{}
			p.needed.Store(true)
			r.SetReturnPath(p.path())
			r.server(entry1)
			r.serve(entry1)
			r.wantOffset(0)
			p.want(t)
		})
	})
}
