package cmd

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/agentsettings"
	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/timeserver"
)

// stubNTPServer is the NTP server the tests deliver. useTimeServer leads the
// queries to it to a stub, so none leaves the machine.
const stubNTPServer = "192.0.2.1"

// testTimeServer is the time server plexd up builds under useTimeServer.
type testTimeServer struct {
	// port is the UDP port it answers on.
	port int
	// local is what its sockets to the stub name as their own address, nil
	// for the one they have. A test sets it before plexd starts.
	local net.Addr

	mu sync.Mutex
	// last is the time server built last.
	last *timeserver.Server
}

// server returns the time server plexd up built last.
func (ts *testTimeServer) server() *timeserver.Server {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.last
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
			conn, err := (&net.Dialer{}).DialContext(ctx, "udp4", stub)
			if err == nil && ts.local != nil {
				conn = localConn{Conn: conn, local: ts.local}
			}
			return conn, err
		}
		ts.mu.Lock()
		defer ts.mu.Unlock()
		ts.last = timeserver.New(o)
		return ts.last
	}
	return ts
}

// localConn is a socket that names local as its own address.
type localConn struct {
	net.Conn
	local net.Addr
}

func (c localConn) LocalAddr() net.Addr { return c.local }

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

// TestRunUp_TimeServerMark pins the way of the time server mark through plexd
// up: the pull's mark reaches the time server, and the control plane gets the
// state of it. A Node whose time_server.enabled is false says so, and the
// programs of the host still find the time at 127.0.0.1.
//
// The time server of the marked Node answers on every address of the machine
// that runs the test, on an unprivileged port and until the test ends.
func TestRunUp_TimeServerMark(t *testing.T) {
	for _, tt := range []struct{ name, config, state string }{
		{"serving", "", api.TimeServerServing},
		{"opted out", "time_server:\n  enabled: false\n", api.TimeServerOptedOut},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ts := useTimeServer(t)
			rig := newAgentSettingsRigWith(t, "{}", tt.config)
			shutdown := startRunUp(t)
			defer shutdown()

			rig.deliverNTPServers(t, `,"time_server":{"serve":true}`)
			// The mark comes into force before the list does, so other states
			// can be reported first.
			want := fmt.Sprintf(`{"state":%q}`, tt.state)
			waitUntil(t, "the time server status report "+want, func() bool {
				reports := rig.cp.timeServerStatusReports()
				return len(reports) > 0 && reports[len(reports)-1] == want
			})
			ts.waitForStubTime(t)
		})
	}
}

// TestRunUp_RestoredTimeServer pins the start of a marked Node that cannot
// reach the control plane: plexd up gives the time at 127.0.0.1 from the
// stored list and serves other machines from the stored mark, which the time
// server gets before the list. A stored state that does not decode costs the
// mark, with a Warn, and not the list, which agent-settings.json holds.
func TestRunUp_RestoredTimeServer(t *testing.T) {
	const notRead = "stored time server mark not read"
	ts := useTimeServer(t)
	rig := newAgentSettingsRig(t, "{}")
	logs := useRecordingDaemonLog(t)
	// The first run is stopped before the restarts, and by the defer when the
	// test fails before that.
	var stopOnce sync.Once
	first := startRunUp(t)
	stopFirst := func() { stopOnce.Do(first) }
	defer stopFirst()
	// The report follows the cycle that stored the mark and the list.
	rig.deliverNTPServers(t, `,"time_server":{"serve":true}`)
	stopFirst()
	if n := logs.count(slog.LevelWarn, notRead); n != 0 {
		t.Errorf("%q logged %d times by a start without a stored state, want never", notRead, n)
	}
	rig.direct.Close()

	logs = useRecordingDaemonLog(t)
	shutdown := startRunUp(t)
	// The answer comes from the time server of this start: the one before
	// closed the port.
	ts.waitForStubTime(t)
	waitUntil(t, "the state of the restored mark", func() bool { return ts.server().State() == api.TimeServerServing })
	shutdown()
	if mark, list := logIndex(logs, "time server: mark changed"), logIndex(logs, "time server: NTP servers in force"); mark < 0 || mark > list {
		t.Errorf("the mark came into force at record %d and the list at %d, want the mark first", mark, list)
	}

	seedStoredStateRaw(t, rig.dataDir, []byte("{"))
	logs = useRecordingDaemonLog(t)
	shutdown = startRunUp(t)
	defer shutdown()
	ts.waitForStubTime(t)
	if mark := ts.server().Mark(); mark != nil {
		t.Errorf("mark after a start with a stored state that does not decode = %v, want none", *mark)
	}
	if n := logs.count(slog.LevelWarn, notRead); n != 1 {
		t.Fatalf("%q logged %d times, want once", notRead, n)
	}
	if attrs := logs.attrsOf(slog.LevelWarn, notRead); attrs["component"] != "statestore" || !strings.HasPrefix(attrs["error"], "statestore: load:") {
		t.Errorf("Warn attributes = %v, want component=statestore and the error", attrs)
	}
}

// TestRunUp_TimeServerReturnPath pins the pinhole plexd up opens for a query
// it sends over the mesh where the firewall backend needs one: the Enforcer
// applies its allows while the time server asks a server the Policy admits,
// and a ruleset without them when plexd stops, before the ruleset itself goes.
func TestRunUp_TimeServerReturnPath(t *testing.T) {
	needs := timeServerReturnPath
	t.Cleanup(func() { timeServerReturnPath = needs })
	timeServerReturnPath = true
	local := netip.AddrPortFrom(wiredNodeMeshAddr, 40000)
	ts := useTimeServer(t)
	ts.local = net.UDPAddrFromAddrPort(local)
	rig := newAgentSettingsRig(t, "{}")
	t.Setenv("PLEXD_POLICY_ENABLED", "true")
	fw := &recordingFirewallController{}
	useFirewallController(t, fw)
	shutdown := startRunUpDaemon(t)
	var stopOnce sync.Once
	stop := func() { stopOnce.Do(shutdown) }
	defer stop()

	pinhole := func() bool {
		sets := fw.rulesets()
		return len(sets) > 0 && carriesPinhole(sets[len(sets)-1], local, netip.MustParseAddr(stubNTPServer))
	}
	admitted, err := json.Marshal(policyWithNTP())
	if err != nil {
		t.Fatal(err)
	}
	rig.deliverNTPServers(t, `,"policy":`+string(admitted))
	waitUntil(t, "the pinhole to the NTP server", pinhole)
	stop()
	if pinhole() {
		t.Error("the last ruleset carries the pinhole, want the time server closed before the Enforcer")
	}
}
