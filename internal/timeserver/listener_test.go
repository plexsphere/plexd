package timeserver

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// anywhere is a client of a marked Node on another machine.
var anywhere = netip.MustParseAddrPort("192.0.2.9:40123")

func TestRespond_Trusted(t *testing.T) {
	hour := func(h header) time.Duration { return time.Until(h.transmit.time()).Round(time.Millisecond) }

	for version := uint8(1); version <= 4; version++ {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1).set(func(st *stub) {
				st.offset, st.way, st.stratum = time.Hour, 25*time.Millisecond, 3
				st.tweak = func(h *header) { h.leap, h.rootDelay = 1, shortTimeOf(100*time.Millisecond) }
				st.rootDispersion = 10 * time.Millisecond
			})
			r.serve(entry1)
			sampled := 50 * time.Millisecond
			r.at(sampled + 50*time.Second)

			query := header{version: version, mode: modeClient, poll: 6, transmit: 0xfeed}.marshal()
			// A datagram may carry extension fields and a MAC, which the
			// reply leaves out.
			long := append(query[:], make([]byte, 20)...)
			for _, q := range [][]byte{query[:], long} {
				b, ok := r.respond(q, anywhere, netip.MustParseAddr("198.51.100.7"))
				if !ok || len(b) != headerLen {
					t.Fatalf("version %d: a reply of %d bytes, %v; want 48", version, len(b), ok)
				}
				h, _ := parseHeader(b)
				if got := hour(h); got != time.Hour {
					t.Errorf("version %d: a time %v ahead, want 1h", version, got)
				}
				if got := h.reference.time(); got.Sub(r.start.Add(sampled+time.Hour)).Abs() > time.Microsecond {
					t.Errorf("version %d: reference timestamp %v, want the time of the sample", version, got)
				}
				// 10 ms of the server and 100 ppm of 50 s.
				if got := h.rootDispersion.duration(); (got - 15*time.Millisecond).Abs() > 50*time.Microsecond {
					t.Errorf("version %d: root dispersion %v, want 15ms", version, got)
				}
				want := header{
					leap: 1, version: version, mode: modeServer, stratum: 4, poll: 6, precision: -20,
					rootDelay:      shortTimeOf(shortTimeOf(100*time.Millisecond).duration() + 50*time.Millisecond),
					rootDispersion: h.rootDispersion,
					refID:          [4]byte{192, 0, 2, 1},
					reference:      h.reference,
					origin:         0xfeed,
					receive:        h.transmit, // the bubble's time stands still
					transmit:       h.transmit,
				}
				if h != want {
					t.Errorf("version %d: reply %+v\nwant %+v", version, h, want)
				}
			}
		})
	}

	t.Run("between the two timestamps", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1)
			r.serve(entry1)
			// Each reading of the clock is 1 ms later than the one before.
			var readings time.Duration
			r.Server.mu.Lock()
			clock := r.clock
			r.clock = func() (elapsed, slept time.Duration) {
				elapsed, slept = clock()
				readings += time.Millisecond
				return elapsed + readings, slept
			}
			r.Server.mu.Unlock()
			h := r.ask()
			if held := h.transmit.time().Sub(h.receive.time()); held < 900*time.Microsecond {
				t.Errorf("the reply names %v between its timestamps, want the time respond took", held)
			}
		})
	})

	t.Run("an IPv6 server", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server("2001:db8::1")
			r.serve("2001:db8::1")
			// The first four bytes of the MD5 hash of the 16-byte address.
			if got, want := r.ask().refID, refIDOf(netip.MustParseAddr("2001:db8::1")); got != want || got == [4]byte{0x20, 0x01, 0x0d, 0xb8} {
				t.Errorf("reference id % x, want % x", got, want)
			}
		})
	})
}

func TestRespond_Untrusted(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.serve(entry1)
		for version := uint8(1); version <= 4; version++ {
			query := header{version: version, mode: modeClient, poll: 10, transmit: 0xfeed}.marshal()
			b, ok := r.respond(query[:], anywhere, netip.MustParseAddr("198.51.100.7"))
			if !ok || len(b) != headerLen {
				t.Fatalf("version %d: a reply of %d bytes, %v; want 48", version, len(b), ok)
			}
			want := header{
				leap: 3, version: version, mode: modeServer, poll: 10, precision: -20,
				refID: [4]byte([]byte("INIT")), origin: 0xfeed,
			}
			if h, _ := parseHeader(b); h != want {
				t.Errorf("version %d: reply %+v\nwant %+v", version, h, want)
			}
		}
	})
}

// TestRespond_NoLongerTrusted checks the query that finds the estimate gone:
// its reply gives no time already.
func TestRespond_NoLongerTrusted(t *testing.T) {
	for _, tt := range []struct {
		name string
		lose func(r *rig)
	}{
		{"after a suspend", func(r *rig) { r.sleepHost(time.Second) }},
		{"past its bound", func(r *rig) { r.at(10001 * time.Second) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inBubble(t, func(t *testing.T, r *rig) {
				st := r.server(entry1)
				r.serve(entry1)
				st.set(func(st *stub) { st.answers = false })
				r.at(9999 * time.Second)
				if h := r.ask(); h.stratum != 2 {
					t.Fatalf("stratum %d, want 2", h.stratum)
				}
				tt.lose(r)
				if h := r.ask(); h.stratum != 0 || h.leap != leapUnknown || h.transmit != 0 {
					t.Errorf("reply %+v, want one without a time", h)
				}
			})
		})
	}
}

func TestRespond_Silent(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		st := r.server(entry1)
		r.serve(entry1)
		client := func(version, mode uint8) []byte {
			b := header{version: version, mode: mode, transmit: 0xfeed}.marshal()
			return b[:]
		}
		eth0 := netip.MustParseAddr("198.51.100.7")
		type query struct {
			name  string
			b     []byte
			src   netip.AddrPort
			local netip.Addr
		}
		queries := []query{
			{"version 0", client(0, modeClient), anywhere, eth0},
			{"version 5", client(5, modeClient), anywhere, eth0},
			{"an empty datagram", nil, anywhere, eth0},
			{"47 bytes", client(4, modeClient)[:47], anywhere, eth0},
			{"another host at 127.0.0.1", client(4, modeClient), netip.MustParseAddrPort("192.0.2.9:123"), localAddr},
		}
		for _, mode := range []uint8{0, 1, 2, 4, 5, 6, 7} {
			queries = append(queries, query{"mode " + string('0'+rune(mode)), client(4, mode), anywhere, eth0})
		}
		for _, q := range queries {
			if b, ok := r.respond(q.b, q.src, q.local); ok || b != nil {
				t.Errorf("%s: reply % x, want none", q.name, b)
			}
		}

		// The host reaches 127.0.0.1 from every address of its own.
		for _, src := range []string{"127.0.0.1:123", "127.0.0.9:123", "198.51.100.7:123", "[::ffff:198.51.100.7]:123"} {
			if _, ok := r.respond(client(4, modeClient), netip.MustParseAddrPort(src), localAddr); !ok {
				t.Errorf("no reply to %s at 127.0.0.1", src)
			}
		}

		// A query of plexd's own comes back while it waits for the answer.
		st.set(func(st *stub) { st.answers = false })
		r.at(64 * time.Second)
		own := st.queries[len(st.queries)-1]
		if _, ok := r.respond(own, anywhere, eth0); ok {
			t.Error("a reply to a query of plexd's own")
		}
		r.at(66 * time.Second)
		if _, ok := r.respond(own, anywhere, eth0); !ok {
			t.Error("the nonce of a query that nothing waits for any more is still held")
		}
	})
}

func TestServer_Addresses(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		lo := testInterface("lo", 1, "127.0.0.1/8", "::1/128")
		eth0 := testInterface("eth0", 2, "198.51.100.7/24", "fe80::1/64")
		r.setInterfaces(nil, lo, eth0)
		r.server(entry1)
		r.serve(entry1)
		r.wantOpen("127.0.0.1")
		r.at(time.Minute)
		r.wantOpen("127.0.0.1")
		r.SetServe(true)
		r.wantOpen("127.0.0.1", "::1", "198.51.100.7", "fe80::1%eth0")

		r.at(61 * time.Second)
		eth0.Prefixes = append(eth0.Prefixes[1:], netip.MustParsePrefix("198.51.100.8/24"))
		r.setInterfaces(nil, lo, eth0)
		r.at(75 * time.Second)
		r.wantOpen("127.0.0.1", "::1", "198.51.100.8", "fe80::1%eth0")

		// The interface came back under its name with another index, and the
		// name still leads to the one before.
		eth0.Index = 5
		r.host.setFail("fe80::1%eth0", &net.OpError{Op: "listen", Net: "udp6", Err: errsAddrGone[len(errsAddrGone)-1]})
		r.setInterfaces(nil, lo, eth0)
		r.at(90 * time.Second)
		r.wantOpen("127.0.0.1", "::1", "198.51.100.8", "fe80::1%5")

		// Every socket answers the address the read gave it.
		for _, tt := range []struct{ addr, from string }{
			{"198.51.100.8", "192.0.2.9:4000"},
			{"::1", "[::1]:4000"},
			{"fe80::1%5", "[fe80::2%eth0]:4000"},
			{"fe80::1%5", "[2001:db8::2]:4000"},
			{"127.0.0.1", "127.0.0.1:4000"},
		} {
			writes := r.host.socket(t, tt.addr).deliver(tt.from)
			if len(writes) == 0 || writes[len(writes)-1].to.String() != tt.from {
				t.Errorf("a query from %s at %s: replies %v, want one there", tt.from, tt.addr, writes)
			}
		}

		r.SetServe(false)
		r.wantOpen("127.0.0.1")
		r.at(2 * time.Minute)
		r.wantOpen("127.0.0.1")
	})

	// Every way to close an address beside 127.0.0.1 leaves a line.
	t.Run("logged", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			wantAddresses := func(msg string, want ...string) {
				t.Helper()
				var got []string
				for _, record := range r.logs.records(t, msg) {
					got = append(got, record["address"].(string))
				}
				slices.Sort(got)
				if !slices.Equal(got, want) {
					t.Errorf("%v: %q for %v, want %v", time.Since(r.start), msg, got, want)
				}
			}
			const opened, closed = "time server: port opened", "time server: port closed"
			r.SetServe(true)
			r.serve(entry1)
			wantAddresses(opened, "198.51.100.7", "::1")

			r.host.socket(t, "::1").failReads(10)
			synctest.Wait()
			wantAddresses(closed, "::1")
			r.at(15 * time.Second)
			wantAddresses(opened, "198.51.100.7", "::1", "::1")

			r.setInterfaces(nil, testInterface("lo", 1, "127.0.0.1/8", "::1/128"))
			r.at(30 * time.Second)
			wantAddresses(closed, "198.51.100.7", "::1")
			if err := r.SetServers(nil); err != nil {
				t.Fatal(err)
			}
			wantAddresses(closed, "198.51.100.7", "::1", "::1")
		})
	})

	t.Run("a new list on a marked Node", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.SetServe(true)
			r.wantOpen()
			r.serve(entry1)
			r.wantOpen("127.0.0.1", "::1", "198.51.100.7")
		})
	})
}

func TestServer_AddressesError(t *testing.T) {
	const msg = "time server: interfaces not listed"
	inBubble(t, func(t *testing.T, r *rig) {
		r.serve(entry1)
		r.SetServe(true)
		warn := map[string]any{"level": "WARN", "error": "netlink: busy"}
		r.setInterfaces(errors.New("netlink: busy"))
		r.at(time.Minute)
		r.wantOpen("127.0.0.1", "::1", "198.51.100.7")
		r.wantLogs(msg, warn)

		// An empty list is an answer.
		r.setInterfaces(nil)
		r.at(75 * time.Second)
		r.wantOpen("127.0.0.1")
		r.wantLogs(msg, warn)

		// The next failure is a new one.
		r.setInterfaces(errors.New("netlink: busy"))
		r.at(2 * time.Minute)
		r.wantLogs(msg, warn, warn)
	})
}

// TestServer_FullSendBuffer checks that a reply which does not fit the send
// buffer is dropped, so that the socket goes on to answer the next client.
func TestServer_FullSendBuffer(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.serve(entry1)
		sock := r.host.socket(t, "127.0.0.1")
		sock.setFull(true)
		if n := len(sock.deliver("127.0.0.1:4000")); n != 0 {
			t.Fatalf("%d replies through a full buffer", n)
		}
		r.at(time.Millisecond)
		r.wantLogs("time server: reply not sent", map[string]any{
			"level": "DEBUG", "address": "127.0.0.1", "client": "127.0.0.1:4000", "error": "i/o timeout",
		})
		sock.setFull(false)
		if n := len(sock.deliver("127.0.0.1:4001")); n != 1 {
			t.Errorf("%d replies after the buffer emptied, want 1", n)
		}
	})
}

func TestServer_ReadErrors(t *testing.T) {
	setup := func(r *rig) {
		r.server(entry1)
		r.SetServe(true)
		r.serve(entry1)
		r.at(time.Second)
	}

	for _, addr := range []string{"198.51.100.7", "127.0.0.1"} {
		t.Run(addr, func(t *testing.T) {
			inBubble(t, func(t *testing.T, r *rig) {
				setup(r)
				sock := r.host.socket(t, addr)
				others := slices.DeleteFunc(r.host.opened(), func(a string) bool { return a == addr })
				from := "198.51.100.7:4000"

				// A good read in between starts the count anew.
				sock.failReads(9)
				if n := len(sock.deliver(from)); n != 1 {
					t.Fatalf("%d replies after nine failed reads, want 1", n)
				}
				sock.failReads(9)
				if n := len(sock.deliver(from)); n != 2 {
					t.Fatalf("%d replies after nine failed reads more, want 2", n)
				}

				sock.failReads(10)
				synctest.Wait()
				r.wantOpen(others...)
				r.at(15 * time.Second)
				r.wantOpen(append(others, addr)...)
				if again := r.host.socket(t, addr); again == sock {
					t.Error("the old socket is still in use")
				} else if n := len(again.deliver(from)); n != 1 {
					t.Errorf("%d replies at the new socket, want 1", n)
				}
				// The time server never had to say that it cannot serve.
				r.wantState(api.TimeServerServing, true)
				r.at(16 * time.Second)
				r.wantState(api.TimeServerServing, false)
			})
		})
	}

	// The guard changed its mind before the scan.
	t.Run("the guard refuses", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			var refuses atomic.Bool
			r.guard = func() error {
				if refuses.Load() {
					return errors.New("another service needs the port")
				}
				return nil
			}
			setup(r)
			r.wantState(api.TimeServerServing, true)
			r.host.socket(t, "127.0.0.1").failReads(10)
			synctest.Wait()
			refuses.Store(true)
			r.at(15 * time.Second)
			r.wantOpen()
			r.wantState(api.TimeServerBindFailed, true)
			if n := r.host.attempts("127.0.0.1:123"); n != 1 {
				t.Errorf("opened 127.0.0.1 %d times, want once", n)
			}
			refuses.Store(false)
			r.serve(entry1)
			r.wantState(api.TimeServerServing, true)
		})
	})

	// Another program took the port before the scan.
	t.Run("the port is held", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			setup(r)
			r.wantState(api.TimeServerServing, true)
			r.host.socket(t, "127.0.0.1").failReads(10)
			synctest.Wait()
			r.host.setFail("127.0.0.1", errAddrInUse)
			r.at(15 * time.Second)
			r.wantOpen()
			r.wantState(api.TimeServerBindFailed, true)
			if n := r.openConns(); n != 0 {
				t.Errorf("%d sockets to servers open", n)
			}
			r.wantLogs("time server: no NTP servers in force", map[string]any{"level": "INFO"})

			// It counts as held for the next check.
			r.host.setFail("127.0.0.1", nil)
			if err := r.SetServers([]string{entry1}); err == nil || err.Error() != "could not open 127.0.0.1:123: bind: address already in use" {
				t.Errorf("SetServers = %v, want the error of the held port", err)
			}
			r.at(30 * time.Second)
			r.serve(entry1)
			r.wantState(api.TimeServerServing, true)
		})
	})
}
