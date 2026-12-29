package timeserver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/nat"
)

// wantState checks State, and that Changed signaled a change since the last
// check exactly when there was one.
func (r *rig) wantState(want string, changed bool) {
	r.t.Helper()
	synctest.Wait()
	if got := r.State(); got != want {
		r.t.Fatalf("%v: state %q, want %q", time.Since(r.start), got, want)
	}
	select {
	case <-r.Changed():
		if !changed {
			r.t.Fatalf("%v: a change signaled, want none", time.Since(r.start))
		}
	default:
		if changed {
			r.t.Fatalf("%v: no change signaled", time.Since(r.start))
		}
	}
}

func (r *rig) wantOpen(want ...string) {
	r.t.Helper()
	slices.Sort(want)
	if got := r.host.opened(); !slices.Equal(got, want) {
		r.t.Fatalf("%v: sockets open at %v, want %v", time.Since(r.start), got, want)
	}
}

// TestNew checks what New fills in, without a host behind it.
func TestNew(t *testing.T) {
	no := false
	if s := New(Options{}); s.port != 123 || !s.enabled {
		t.Errorf("port %d and enabled %v by default, want 123 and true", s.port, s.enabled)
	}
	s := New(Options{Config: Config{Enabled: &no}, Port: 20123})
	if s.port != 20123 || s.enabled {
		t.Errorf("port %d and enabled %v, want 20123 and false", s.port, s.enabled)
	}

	if addrs, err := s.lookup(t.Context(), entry1); err != nil || len(addrs) != 1 || addrs[0].Unmap().String() != entry1 {
		t.Errorf("lookup = %v, %v, want %s", addrs, err, entry1)
	}
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	conn, err := s.dial(t.Context(), server.LocalAddr().(*net.UDPAddr).AddrPort())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := conn.RemoteAddr().String(); conn.RemoteAddr().Network() != "udp" || got != server.LocalAddr().String() {
		t.Errorf("dialed %s, want %s over UDP", got, server.LocalAddr())
	}
}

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

func TestServer_PortHeld(t *testing.T) {
	const held = "could not open 127.0.0.1:123: bind: address already in use"
	wantHeld := func(t *testing.T, r *rig) {
		t.Helper()
		if err := r.SetServers([]string{entry1}); err == nil || err.Error() != held {
			t.Fatalf("%v: SetServers = %v, want %q", time.Since(r.start), err, held)
		}
		synctest.Wait()
		r.wantOpen()
		if got := r.dialedServers(); len(got) != 0 {
			t.Errorf("dialed %v without the port", got)
		}
	}

	t.Run("until two checks found it free", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1)
			r.SetServe(true)
			r.wantState(api.TimeServerNoNTPServers, true)
			r.host.setFail("127.0.0.1", errAddrInUse)
			wantHeld(t, r)
			r.wantState(api.TimeServerBindFailed, true)
			if n := len(r.host.opens); n != 1 {
				t.Errorf("tried to open %v, want 127.0.0.1 alone", r.host.opens)
			}
			r.at(30 * time.Second)
			wantHeld(t, r)

			r.host.setFail("127.0.0.1", nil)
			r.at(60 * time.Second)
			wantHeld(t, r)
			r.at(75*time.Second - 1)
			wantHeld(t, r)
			r.wantState(api.TimeServerBindFailed, false)
			r.at(75 * time.Second)
			r.serve(entry1)
			r.wantOpen("127.0.0.1", "198.51.100.7", "::1")
			r.wantState(api.TimeServerServing, true)
			r.wantOffset(0)
			r.wantLogs("time server: NTP servers in force", map[string]any{"level": "INFO", "servers": []string{entry1}})
			r.wantLogs("time server: no NTP servers in force")
		})
	})

	t.Run("taken in between", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1)
			r.host.setFail("127.0.0.1", errAddrInUse)
			wantHeld(t, r)
			r.host.setFail("127.0.0.1", nil)
			wantHeld(t, r)
			r.host.setFail("127.0.0.1", errAddrInUse)
			r.at(10 * time.Second)
			wantHeld(t, r)
			r.host.setFail("127.0.0.1", nil)
			r.at(20 * time.Second)
			wantHeld(t, r)
			r.at(30 * time.Second)
			wantHeld(t, r)
			r.at(35 * time.Second)
			r.serve(entry1)
			// Once it counts as free, the port opens at the first try.
			if err := r.SetServers(nil); err != nil {
				t.Fatal(err)
			}
			r.serve(entry1)
			r.wantOpen("127.0.0.1")
		})
	})

	// A list that was withdrawn leaves nothing behind.
	t.Run("a new list", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.host.setFail("127.0.0.1", errAddrInUse)
			wantHeld(t, r)
			r.host.setFail("127.0.0.1", nil)
			if err := r.SetServers(nil); err != nil {
				t.Fatal(err)
			}
			r.serve(entry1)
			r.wantOpen("127.0.0.1")
		})
	})

	t.Run("by a real socket", func(t *testing.T) {
		holder, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer holder.Close()
		addr := holder.LocalAddr().String()
		s := newHostServer(t, netip.MustParseAddrPort(addr).Port(), nil)
		err = s.SetServers([]string{entry1})
		if want := "could not open " + addr + ": "; err == nil || !strings.HasPrefix(err.Error(), want) || strings.Contains(err.Error(), "listen udp") {
			t.Errorf("SetServers = %v, want an error that starts with %q", err, want)
		}
	})
}

// newHostServer returns a time server on real sockets of 127.0.0.1. Its
// servers are at dial, or cannot be reached when dial is nil.
func newHostServer(t *testing.T, port uint16, dial func(ctx context.Context, server netip.AddrPort) (net.Conn, error)) *Server {
	t.Helper()
	if dial == nil {
		dial = func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, syscall.ENETUNREACH }
	}
	s := New(Options{Port: port, Dial: dial})
	s.interfaces = func() ([]nat.Interface, error) { return nil, nil }
	t.Cleanup(s.Close)
	return s
}

// freePort returns a UDP port of 127.0.0.1 that was free a moment ago.
func freePort(t *testing.T) *net.UDPAddr {
	t.Helper()
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	return probe.LocalAddr().(*net.UDPAddr)
}

// dialHourAhead starts an NTP stub on a real socket of 127.0.0.1, whose clock
// is an hour ahead, and returns the dial that reaches it as entry1.
func dialHourAhead(t *testing.T) func(ctx context.Context, server netip.AddrPort) (net.Conn, error) {
	t.Helper()
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var stubs sync.WaitGroup
	stubs.Go(func() {
		st := &stub{answers: true, stratum: 1, offset: time.Hour}
		buf := make([]byte, 1024)
		for {
			n, from, err := upstream.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			for _, b := range st.answer(buf[:n]) {
				_, _ = upstream.WriteToUDPAddrPort(b, from)
			}
		}
	})
	t.Cleanup(func() {
		upstream.Close()
		stubs.Wait()
	})
	return func(ctx context.Context, server netip.AddrPort) (net.Conn, error) {
		if server.String() != "192.0.2.1:123" {
			t.Errorf("dialed %v, want 192.0.2.1:123", server)
		}
		return (&net.Dialer{}).DialContext(ctx, "udp", upstream.LocalAddr().String())
	}
}

// wantHourAhead asks the time server at addr over a real socket until it
// gives a time, which must be an hour ahead.
func wantHourAhead(t *testing.T, addr netip.AddrPort) {
	t.Helper()
	client, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(addr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	giveUp := time.Now().Add(10 * time.Second)
	for {
		timeout := time.Now().Add(time.Second)
		if timeout.After(giveUp) {
			timeout = giveUp
		}
		if err := client.SetDeadline(timeout); err != nil {
			t.Fatal(err)
		}
		query := header{version: 3, mode: modeClient, transmit: timestampOf(time.Now())}.marshal()
		if _, err := client.Write(query[:]); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 1024)
		n, err := client.Read(reply)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			// A busy host can miss replyTimeout and drop the reply.
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		h, ok := parseHeader(reply[:n])
		if !ok || n != headerLen || h.mode != modeServer || h.version != 3 {
			t.Fatalf("%v: reply % x", addr, reply[:n])
		}
		if h.stratum == 0 {
			// The first answer of the stub is still on its way.
			time.Sleep(time.Millisecond)
			continue
		}
		if ahead := time.Until(h.transmit.time()); (ahead - time.Hour).Abs() > time.Second {
			t.Errorf("%v: a time %v ahead, want 1h", addr, ahead)
		}
		return
	}
}

// TestServer_RealSockets asks a real NTP stub, answers a real client, and
// frees the port before SetServers returns.
func TestServer_RealSockets(t *testing.T) {
	dial := dialHourAhead(t)
	addr := freePort(t)
	s := newHostServer(t, addr.AddrPort().Port(), dial)
	if err := s.SetServers([]string{entry1}); err != nil {
		t.Fatal(err)
	}
	wantHourAhead(t, addr.AddrPort())

	for range 20 {
		if err := s.SetServers(nil); err != nil {
			t.Fatal(err)
		}
		conn, err := net.ListenUDP("udp4", addr)
		if err != nil {
			t.Fatalf("the port is held after SetServers(nil): %v", err)
		}
		conn.Close()
		if err := s.SetServers([]string{entry1}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestServer_ListChange(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		for _, entry := range []string{entry1, entry2, entry3} {
			r.server(entry)
		}
		r.serve(entry1, entry2)
		r.at(65 * time.Second)

		if err := r.SetServers([]string{entry3, entry2}); err != nil {
			t.Fatal(err)
		}
		conns := map[string]*stubConn{}
		for _, c := range r.dialed() {
			conns[c.server.Addr().String()] = c
		}
		if !conns[entry1].closed.Load() {
			t.Error("the socket of the removed entry is open after SetServers returned")
		}
		if conns[entry2].closed.Load() {
			t.Error("the socket of the entry that stayed is closed")
		}
		if _, samples := r.counts(entry2); samples != 2 {
			t.Errorf("%d samples of the entry that stayed, want 2", samples)
		}
		r.at(200 * time.Second)
		r.server(entry1).wantAsked(t, 0, 64*time.Second)
		r.server(entry2).wantAsked(t, 0, 64*time.Second, 128*time.Second, 192*time.Second)
		r.server(entry3).wantAsked(t, 65*time.Second, 129*time.Second, 193*time.Second)

		// The same list again changes nothing.
		r.serve(entry3, entry2)
		if n := len(r.dialed()); n != 3 {
			t.Errorf("%d sockets dialed, want 3", n)
		}
		if n := r.host.attempts("127.0.0.1:123"); n != 1 {
			t.Errorf("opened 127.0.0.1 %d times, want once", n)
		}
		r.wantLogs("time server: NTP servers in force",
			map[string]any{"level": "INFO", "servers": []string{entry1, entry2}},
			map[string]any{"level": "INFO", "servers": []string{entry3, entry2}})

		if err := r.SetServers(nil); err != nil {
			t.Fatal(err)
		}
		r.wantOpen()
		if n := r.openConns(); n != 0 {
			t.Errorf("%d sockets to servers open after SetServers(nil) returned", n)
		}
		r.wantLogs("time server: no NTP servers in force", map[string]any{"level": "INFO"})
		if err := r.SetServers([]string{}); err != nil {
			t.Fatal(err)
		}
		r.at(time.Hour)
		r.server(entry2).wantAsked(t, 0, 64*time.Second, 128*time.Second, 192*time.Second)
		r.wantLogs("time server: no NTP servers in force", map[string]any{"level": "INFO"})
	})

	// The dial of a source that left the list ends after SetServers returned.
	t.Run("a late dial", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			dial, dialing := r.dial, make(chan struct{})
			r.dial = func(ctx context.Context, server netip.AddrPort) (net.Conn, error) {
				<-dialing
				return dial(ctx, server)
			}
			r.serve(entry1)
			if err := r.SetServers(nil); err != nil {
				t.Fatal(err)
			}
			close(dialing)
			synctest.Wait()
			if n := r.openConns(); n != 0 || len(r.dialed()) != 1 {
				t.Errorf("%d of %d sockets open, want none of 1", n, len(r.dialed()))
			}
			r.server(entry1).wantAsked(t)
		})
	})
}

// TestServer_PortGuard checks when the guard is asked and what its refusal
// does.
func TestServer_PortGuard(t *testing.T) {
	refusal := errors.New("could not open 127.0.0.1:123: another service needs it")

	t.Run("refusal", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			var refuses bool
			r.guard = func() error {
				if refuses {
					return refusal
				}
				return nil
			}
			r.server(entry1)
			r.SetServe(true)
			r.serve(entry1)
			r.wantState(api.TimeServerServing, true)

			// The recheck of the list in force asks the guard too.
			refuses = true
			if err := r.SetServers([]string{entry1}); !errors.Is(err, refusal) {
				t.Fatalf("SetServers = %v, want %v", err, refusal)
			}
			r.wantOpen()
			r.wantState(api.TimeServerBindFailed, true)
			if n := r.openConns(); n != 0 {
				t.Errorf("%d sockets to servers open", n)
			}

			// A refusal is no program that held the port, so the first check
			// without one opens it.
			refuses = false
			r.serve(entry1)
			r.wantState(api.TimeServerServing, true)
		})
	})

	t.Run("another port", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.port = 20123
			r.guard = func() error {
				t.Error("the guard was asked for another port than 123")
				return refusal
			}
			r.serve(entry1)
			r.at(time.Minute)
			if want := []string{"127.0.0.1:20123"}; !slices.Equal(r.host.opens, want) {
				t.Errorf("opened %v, want %v", r.host.opens, want)
			}
		})
	})
}

func TestServer_State(t *testing.T) {
	t.Run("in the contract's order", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.wantState("", false)
			r.SetServe(false)
			r.wantState("", false)
			r.wantLogs("time server: mark changed")
			r.SetServe(true)
			r.wantState(api.TimeServerNoNTPServers, true)
			r.host.setFail("127.0.0.1", errAddrInUse)
			if err := r.SetServers([]string{entry1}); err == nil {
				t.Fatal("SetServers returned nil for a held port")
			}
			r.wantState(api.TimeServerBindFailed, true)
			if err := r.SetServers(nil); err != nil {
				t.Fatal(err)
			}
			r.wantState(api.TimeServerNoNTPServers, true)

			r.host.setFail("127.0.0.1", nil)
			r.server(entry1).set(func(st *stub) { st.way = 100 * time.Millisecond })
			r.serve(entry1)
			r.wantState(api.TimeServerUnsynchronised, true)
			r.at(200 * time.Millisecond)
			r.wantState(api.TimeServerServing, true)

			// The end of the trust shows at the next scan: 100 ms of delay
			// and 100 ppm of 9000 s make 1 s.
			r.server(entry1).set(func(st *stub) { st.answers = false })
			r.at(9000 * time.Second)
			r.wantState(api.TimeServerServing, false)
			r.at(9015 * time.Second)
			r.wantState(api.TimeServerUnsynchronised, true)

			r.SetServe(false)
			r.wantState("", true)
			r.SetServe(true)
			r.wantState(api.TimeServerUnsynchronised, true)
			serve := func(v bool) map[string]any { return map[string]any{"level": "INFO", "serve": v} }
			r.wantLogs("time server: mark changed", serve(true), serve(false), serve(true))
		})
	})

	t.Run("opted out", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.enabled = false
			r.server(entry1)
			r.SetServe(true)
			r.wantState(api.TimeServerOptedOut, true)
			r.serve(entry1)
			r.wantOpen("127.0.0.1")
			r.wantOffset(0)
			r.SetServe(true)
			r.at(time.Minute)
			r.wantOpen("127.0.0.1")
			r.wantState(api.TimeServerOptedOut, false)
			if mark := r.Mark(); mark == nil || !*mark {
				t.Errorf("Mark() = %v, want true", mark)
			}
			r.wantLogs("time server: marked as time server, but time_server.enabled is false", map[string]any{"level": "INFO"})
		})
	})

	t.Run("one address of three", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1)
			r.host.setFail("198.51.100.7", errAddrInUse)
			r.serve(entry1)
			r.SetServe(true)
			r.wantState(api.TimeServerBindFailed, true)
			r.wantOpen("127.0.0.1", "::1")
			for addr, from := range map[string]string{"127.0.0.1": "127.0.0.1:4000", "::1": "[::1]:4000"} {
				if n := len(r.host.socket(t, addr).deliver(from)); n != 1 {
					t.Errorf("%d replies at %s, want 1", n, addr)
				}
			}
			r.at(time.Minute)
			r.wantLogs("time server: port not opened",
				map[string]any{"level": "WARN", "address": "198.51.100.7", "error": "bind: address already in use"})
			r.host.setFail("198.51.100.7", nil)
			r.at(75 * time.Second)
			r.wantState(api.TimeServerServing, true)
		})
	})

	// An address in duplicate address detection, or on an interface that is
	// gone, does not count as one that did not open.
	for _, gone := range errsAddrGone {
		t.Run(gone.Error(), func(t *testing.T) {
			inBubble(t, func(t *testing.T, r *rig) {
				r.server(entry1)
				r.host.setFail("198.51.100.7", &net.OpError{Op: "listen", Net: "udp4", Err: gone})
				r.serve(entry1)
				r.SetServe(true)
				r.wantState(api.TimeServerServing, true)
				r.wantOpen("127.0.0.1", "::1")
				r.host.setFail("198.51.100.7", nil)
				r.at(15 * time.Second)
				r.wantOpen("127.0.0.1", "::1", "198.51.100.7")
				r.wantLogs("time server: port not opened")
			})
		})
	}

	// Without a listing plexd does not know which addresses it misses.
	t.Run("interfaces never listed", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.server(entry1)
			r.serve(entry1)
			ifaces := r.ifaces
			r.setInterfaces(errors.New("netlink: busy"))
			r.SetServe(true)
			r.wantState(api.TimeServerBindFailed, true)
			r.wantOpen("127.0.0.1", "198.51.100.7", "::1")
			r.setInterfaces(nil, ifaces...)
			r.at(15 * time.Second)
			r.wantState(api.TimeServerServing, true)
			r.setInterfaces(errors.New("netlink: busy"))
			r.at(time.Minute)
			r.wantState(api.TimeServerServing, false)
		})
	})
}

func TestServer_Mark(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		if mark := r.Mark(); mark != nil {
			t.Errorf("Mark() = %v before a mark, want nil", *mark)
		}
		r.SetServe(true)
		mark := r.Mark()
		if mark == nil || !*mark {
			t.Fatalf("Mark() = %v, want true", mark)
		}
		// The copy of the caller is its own.
		*mark = false
		if again := r.Mark(); again == nil || !*again {
			t.Error("a caller changed the mark through its copy")
		}
		r.SetServe(false)
		if mark := r.Mark(); mark == nil || *mark {
			t.Errorf("Mark() = %v, want false", mark)
		}
	})
}

func TestServer_Close(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.server(entry1)
		r.SetServe(true)
		r.serve(entry1)
		r.Close()
		r.wantOpen()
		if n := r.openConns(); n != 0 {
			t.Errorf("%d sockets to servers open after Close", n)
		}
		r.guard = func() error {
			t.Error("the guard was asked after Close")
			return nil
		}
		for _, servers := range [][]string{{entry1}, {entry2}, nil} {
			if err := r.SetServers(servers); err != nil {
				t.Errorf("SetServers(%v) after Close = %v, want nil", servers, err)
			}
		}
		// A pull that is applied while plexd stops still carries the mark to
		// store.
		for _, serve := range []bool{false, true} {
			r.SetServe(serve)
			if mark := r.Mark(); mark == nil || *mark != serve {
				t.Errorf("Mark() = %v after SetServe(%v)", mark, serve)
			}
		}
		r.at(time.Minute)
		r.wantOpen()
		r.server(entry1).wantAsked(t, 0)
		r.Close()
	})

	t.Run("while a lookup runs", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.setLookup("ntp1.site.example", lookupResult{hangs: true})
			r.serve("ntp1.site.example")
			r.Close()
			if d := time.Since(r.start); d != 0 {
				t.Errorf("Close waited %v for a lookup", d)
			}
		})
	})
}

// TestServer_CallsOutWithoutItsLock lets everything the time server calls ask
// for its state, which hangs while the time server holds its lock.
func TestServer_CallsOutWithoutItsLock(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		var mu sync.Mutex
		called := map[string]bool{}
		note := func(name string) {
			r.State()
			mu.Lock()
			defer mu.Unlock()
			called[name] = true
		}
		const name = "ntp1.site.example"
		r.resolves(name, entry1)
		st := r.server(entry1)
		interfaces, lookup, dial := r.interfaces, r.lookup, r.dial
		r.guard = func() error { note("guard"); return nil }
		r.interfaces = func() ([]nat.Interface, error) { note("interfaces"); return interfaces() }
		r.lookup = func(ctx context.Context, name string) ([]netip.Addr, error) {
			note("lookup")
			return lookup(ctx, name)
		}
		r.dial = func(ctx context.Context, server netip.AddrPort) (net.Conn, error) {
			note("dial")
			conn, err := dial(ctx, server)
			conn.(*stubConn).local = &net.UDPAddr{IP: net.IPv4(10, 42, 0, 7), Port: 50001}
			return conn, err
		}
		r.SetReturnPath(ReturnPath{
			Needed: func(local, server netip.AddrPort) bool { note("needed"); return true },
			Open: func(local, server netip.AddrPort) (func(), error) {
				note("open")
				return func() { note("close") }, nil
			},
		})
		r.serve(name)
		r.SetServe(true)
		r.at(time.Minute)
		st.wantAsked(t, 0)
		r.Close()
		for _, name := range []string{"guard", "interfaces", "lookup", "dial", "needed", "open", "close"} {
			if !called[name] {
				t.Errorf("%s was not called", name)
			}
		}
	})
}

// TestServer_ConcurrentUse lets the callers of a time server run beside each
// other, for the race detector.
func TestServer_ConcurrentUse(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.server(entry1)
		r.server(entry2)
		var callers sync.WaitGroup
		for _, call := range []func(i int){
			func(i int) { _ = r.SetServers([][]string{{entry1, entry2}, {entry2}, nil}[i%3]) },
			func(i int) { _ = r.SetServers([]string{entry2, entry1}) },
			func(i int) { r.SetServe(i%2 == 0) },
			func(i int) { r.SetReturnPath(ReturnPath{}) },
			func(i int) { _, _ = r.State(), r.Mark() },
			func(i int) { r.ask() },
			func(i int) { r.sleepHost(time.Millisecond) },
			func(i int) {
				if i == 90 {
					r.Close()
				}
			},
		} {
			callers.Go(func() {
				for i := range 100 {
					call(i)
					time.Sleep(time.Second)
				}
			})
		}
		callers.Wait()
		r.wantOpen()
	})
}
