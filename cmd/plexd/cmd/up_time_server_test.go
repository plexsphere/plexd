package cmd

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/agentsettings"
	"github.com/plexsphere/plexd/internal/timeserver"
)

// stubNTPServer is the NTP server the tests deliver. useTimeServer leads the
// queries to it to a stub, so none leaves the machine.
const stubNTPServer = "192.0.2.1"

// testTimeServer is the time server plexd up builds under useTimeServer.
type testTimeServer struct {
	// port is the UDP port it answers on.
	port int
}

// useTimeServer lets plexd up build, for one test, a time server that answers
// on a free port and takes the time from a stub, which is one hour ahead of
// the host's clock, under the address stubNTPServer. It fails the test when
// another server is asked.
func useTimeServer(t *testing.T) *testTimeServer {
	t.Helper()
	stub := startNTPStub(t)
	// The time server of a marked Node answers on every address of the host,
	// so the port has to be free on all of them.
	probe, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Fatalf("reserve a UDP port: %v", err)
	}
	ts := &testTimeServer{port: probe.LocalAddr().(*net.UDPAddr).Port}
	if err := probe.Close(); err != nil {
		t.Fatalf("release the reserved UDP port: %v", err)
	}

	build := newTimeServer
	t.Cleanup(func() { newTimeServer = build })
	newTimeServer = func(o timeserver.Options) *timeserver.Server {
		o.Port = uint16(ts.port)
		o.Dial = func(ctx context.Context, server netip.AddrPort) (net.Conn, error) {
			if want := stubNTPServer + ":123"; server.String() != want {
				t.Errorf("the time server asks %v, want %s", server, want)
			}
			return (&net.Dialer{}).DialContext(ctx, "udp4", stub)
		}
		return timeserver.New(o)
	}
	return ts
}

// localAddr returns the address the programs of the host find the time server
// at.
func (ts *testTimeServer) localAddr() string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(ts.port))
}

// ask asks the time server at 127.0.0.1 for the time, as a time client does,
// and returns how far it is ahead of the host's clock. It returns false when
// no answer arrives within a second or the answer says that the server has no
// time.
func (ts *testTimeServer) ask(t *testing.T) (ahead time.Duration, ok bool) {
	t.Helper()
	conn, err := net.Dial("udp4", ts.localAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	query := make([]byte, 48)
	query[0] = 4<<3 | 3 // version 4, a client
	_, _ = rand.Read(query[40:])
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(query); err != nil {
		return 0, false
	}
	reply := make([]byte, 100)
	n, err := conn.Read(reply)
	if err != nil {
		return 0, false
	}
	if n != 48 || reply[0]&0x3f != 4<<3|4 || string(reply[24:32]) != string(query[40:]) {
		t.Fatalf("answer %x to the query %x", reply[:n], query)
	}
	const leapUnknown = 3
	if reply[0]>>6 == leapUnknown {
		return 0, false
	}
	// The stub's stratum is 1.
	if stratum := reply[1]; stratum != 2 {
		t.Errorf("stratum of the answer = %d, want 2", stratum)
	}
	return time.Until(ntpTime(reply[40:])), true
}

// waitForStubTime waits until the time server at 127.0.0.1 gives the time of
// the stub.
func (ts *testTimeServer) waitForStubTime(t *testing.T) {
	t.Helper()
	var ahead time.Duration
	waitUntil(t, "the time at "+ts.localAddr(), func() bool {
		var ok bool
		ahead, ok = ts.ask(t)
		return ok
	})
	if ahead.Round(time.Minute) != time.Hour {
		t.Errorf("the time at %s is %v ahead, want the stub's hour", ts.localAddr(), ahead)
	}
}

// startNTPStub runs an NTP server of stratum 1 that is one hour ahead of the
// host's clock, and returns its address.
func startNTPStub(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start the NTP stub: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 100)
		for {
			n, client, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n != 48 {
				t.Errorf("the NTP stub got %d bytes, want a query of 48", n)
				continue
			}
			answer := make([]byte, 48)
			answer[0] = 4<<3 | 4 // version 4, a server
			answer[1] = 1
			copy(answer[12:], "TEST")
			copy(answer[24:], buf[40:48])
			now := time.Now().Add(time.Hour)
			putNTPTime(answer[32:], now)
			putNTPTime(answer[40:], now)
			_, _ = conn.WriteTo(answer, client)
		}
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		<-done
	})
	return conn.LocalAddr().String()
}

// ntpEpoch is the start of NTP's time, 1900-01-01, in Unix time.
const ntpEpoch = -2208988800

// putNTPTime writes tm to b as an NTP timestamp.
func putNTPTime(b []byte, tm time.Time) {
	binary.BigEndian.PutUint32(b, uint32(tm.Unix()-ntpEpoch))
	binary.BigEndian.PutUint32(b[4:], uint32(int64(tm.Nanosecond())<<32/int64(time.Second)))
}

// ntpTime returns the time of the NTP timestamp in b.
func ntpTime(b []byte) time.Time {
	seconds := int64(binary.BigEndian.Uint32(b)) + ntpEpoch
	return time.Unix(seconds, int64(binary.BigEndian.Uint32(b[4:]))*int64(time.Second)>>32)
}

// deliverNTPServers lets the control plane deliver stubNTPServer beside the
// members extra, and waits for the report that says the list is in force.
func (rig *agentSettingsRig) deliverNTPServers(t *testing.T, extra string) {
	t.Helper()
	rig.cp.setState(fmt.Sprintf(`{"agent_settings":{"revision":%q,"ntp_servers":[%q]}%s}`, agentSettingsRevision, stubNTPServer, extra))
	waitUntil(t, "the report of the delivered NTP servers", func() bool {
		e, ok := rig.cp.lastEntry(t, agentsettings.KeyNTPServers)
		return ok && e.State == "applied" && e.Source == "control_plane" && e.Value != nil && *e.Value == stubNTPServer
	})
}

// TestRunUp_DeliveredNTPServers pins that a pull delivering ntp_servers
// reaches the time server plexd up runs: the next report reads the key
// applied from the control plane with the delivered list, and a time client
// of the host gets the time of the delivered server at 127.0.0.1. Before the
// delivery nothing answers there.
func TestRunUp_DeliveredNTPServers(t *testing.T) {
	ts := useTimeServer(t)
	rig := newAgentSettingsRig(t, "{}")
	shutdown := startRunUp(t)
	defer shutdown()

	rig.waitForFirstReport(t)
	held, err := net.ListenPacket("udp4", ts.localAddr())
	if err != nil {
		t.Fatalf("the port of the time server before a delivery: %v, want it free", err)
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}

	rig.deliverNTPServers(t, "")
	ts.waitForStubTime(t)
}
