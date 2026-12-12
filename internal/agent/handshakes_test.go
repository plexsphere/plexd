package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/wireguard"
)

// The composition root hands the reporter the control-plane client and the
// WireGuard manager; these assertions keep the two seams satisfiable by them.
var (
	_ HandshakeReportClient = (*api.ControlPlane)(nil)
	_ MeshPeerStatsSource   = (*wireguard.Manager)(nil)
)

const (
	testHandshakeNodeID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1"
	testPeerA           = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1"
	testPeerB           = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2"
	testPeerC           = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b3"
)

var testObservedAt = time.Date(2026, 10, 21, 12, 0, 0, 0, time.UTC)

// ---------------------------------------------------------------------------
// Fakes
// ---------------------------------------------------------------------------

// fakeHandshakeClient records every report it is handed and answers the n-th
// with errs[n] when that is set, and with resp (or a receipt recording every
// entry) otherwise.
type fakeHandshakeClient struct {
	mu       sync.Mutex
	nodeIDs  []string
	requests []api.HandshakeReportRequest
	errs     []error
	resp     *api.HandshakeReportResponse
}

func (c *fakeHandshakeClient) ReportHandshakes(_ context.Context, nodeID string, req api.HandshakeReportRequest) (*api.HandshakeReportResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	idx := len(c.requests)
	// The reporter must not touch a body after sending it, but a copy keeps
	// the recorded body independent of the caller's slice either way.
	req.Peers = slices.Clone(req.Peers)
	c.nodeIDs = append(c.nodeIDs, nodeID)
	c.requests = append(c.requests, req)

	if idx < len(c.errs) && c.errs[idx] != nil {
		return nil, c.errs[idx]
	}
	if c.resp != nil {
		return c.resp, nil
	}
	return &api.HandshakeReportResponse{AcceptedAt: req.ObservedAt, Recorded: len(req.Peers)}, nil
}

func (c *fakeHandshakeClient) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.requests)
}

func (c *fakeHandshakeClient) recorded() ([]string, []api.HandshakeReportRequest) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.nodeIDs), slices.Clone(c.requests)
}

// fakeStatsSource answers the n-th read with errs[n] when that is set, and
// with a copy of stats otherwise.
type fakeStatsSource struct {
	mu    sync.Mutex
	reads int
	stats []wireguard.MeshPeerStat
	errs  []error
}

func (s *fakeStatsSource) MeshPeerStats() ([]wireguard.MeshPeerStat, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	idx := s.reads
	s.reads++
	if idx < len(s.errs) && s.errs[idx] != nil {
		return nil, s.errs[idx]
	}
	return slices.Clone(s.stats), nil
}

func (s *fakeStatsSource) readCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reads
}

// steppingClock returns next on each reading and then advances it by step, so
// every report a ticking reporter sends carries a distinct, predictable
// observed_at without the test having to synchronize with the ticks.
type steppingClock struct {
	mu   sync.Mutex
	next time.Time
	step time.Duration
}

func (c *steppingClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.next
	c.next = c.next.Add(c.step)
	return t
}

// lockedBuffer is a log sink the reporter goroutine may write while the test
// reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newDebugLogger() (*slog.Logger, *lockedBuffer) {
	buf := &lockedBuffer{}
	return slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})), buf
}

// countLogLines returns how many lines of logs carry msg as their message.
func countLogLines(logs, msg string) int {
	n := 0
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, `msg="`+msg+`"`) {
			n++
		}
	}
	return n
}

// logLine returns the line of logs carrying msg as its message, failing the
// test unless exactly one line does.
func logLine(t *testing.T, logs, msg string) string {
	t.Helper()
	var found []string
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, `msg="`+msg+`"`) {
			found = append(found, line)
		}
	}
	if len(found) != 1 {
		t.Fatalf("log lines with msg %q = %d, want 1; logs:\n%s", msg, len(found), logs)
	}
	return found[0]
}

// newFixedClockReporter builds a reporter whose clock always reads
// testObservedAt, for tests that drive reportOnce directly.
func newFixedClockReporter(client HandshakeReportClient, source MeshPeerStatsSource, logger *slog.Logger) *HandshakeReporter {
	r := NewHandshakeReporter(time.Hour, testHandshakeNodeID, client, source, logger)
	r.now = func() time.Time { return testObservedAt }
	return r
}

// startReporter runs r.Run in a goroutine and returns a stop function that
// cancels it and waits for Run to return nil. The stop is also registered as a
// cleanup, so a failed assertion does not leave the goroutine to goleak.
func startReporter(t *testing.T, r *HandshakeReporter) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("Run() = %v, want nil", err)
				}
			case <-time.After(5 * time.Second):
				t.Errorf("Run did not return within 5s of the context being cancelled")
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

func meshPeer(nodeID, endpoint string, lastHandshake time.Time) wireguard.MeshPeerStat {
	var ep netip.AddrPort
	if endpoint != "" {
		ep = netip.MustParseAddrPort(endpoint)
	}
	return wireguard.MeshPeerStat{NodeID: nodeID, Endpoint: ep, LastHandshake: lastHandshake}
}

// meshPeerRTT is meshPeer with the round-trip time the device read holds.
func meshPeerRTT(nodeID, endpoint string, lastHandshake time.Time, rtt time.Duration) wireguard.MeshPeerStat {
	s := meshPeer(nodeID, endpoint, lastHandshake)
	s.RTT = rtt
	return s
}

// meshPeerShared is meshPeer with the shared subnets the device read holds on
// the peer, nil when none are given.
func meshPeerShared(nodeID, endpoint string, lastHandshake time.Time, subnets ...string) wireguard.MeshPeerStat {
	s := meshPeer(nodeID, endpoint, lastHandshake)
	s.SharedSubnets = subnets
	return s
}

// sharedSubnetList returns n distinct /24 subnets in ascending order.
func sharedSubnetList(n int) []string {
	subnets := make([]string, 0, n)
	for i := range n {
		subnets = append(subnets, fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
	}
	return subnets
}

// entryJSON marshals one report entry as it goes on the wire.
func entryJSON(t *testing.T, p api.HandshakeReportPeer) string {
	t.Helper()
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal entry: %v", err)
	}
	return string(data)
}

// entriesJSON marshals a report's entries, for failure messages that would
// otherwise print the round-trip time as a pointer.
func entriesJSON(t *testing.T, peers []api.HandshakeReportPeer) string {
	t.Helper()
	data, err := json.Marshal(peers)
	if err != nil {
		t.Fatalf("marshal entries: %v", err)
	}
	return string(data)
}

// ---------------------------------------------------------------------------
// buildHandshakeReport
// ---------------------------------------------------------------------------

func TestBuildHandshakeReport_AgesAndEndpointsSortedByAge(t *testing.T) {
	stats := []wireguard.MeshPeerStat{
		meshPeer(testPeerB, "[2001:db8::7]:51820", testObservedAt.Add(-130*time.Second)),
		meshPeer(testPeerA, "198.51.100.7:51820", testObservedAt.Add(-5*time.Second)),
	}

	req, skipped, truncated, _ := buildHandshakeReport(testObservedAt, stats)

	if !req.ObservedAt.Equal(testObservedAt) {
		t.Errorf("ObservedAt = %v, want %v", req.ObservedAt, testObservedAt)
	}
	want := []api.HandshakeReportPeer{
		{PeerNodeID: testPeerA, LastHandshakeAgeSeconds: 5, Endpoint: "198.51.100.7:51820"},
		{PeerNodeID: testPeerB, LastHandshakeAgeSeconds: 130, Endpoint: "[2001:db8::7]:51820"},
	}
	if !reflect.DeepEqual(req.Peers, want) {
		t.Errorf("Peers = %+v, want %+v", req.Peers, want)
	}
	if skipped != 0 || truncated != 0 {
		t.Errorf("skipped, truncated = %d, %d, want 0, 0", skipped, truncated)
	}
}

func TestBuildHandshakeReport_NothingToReport(t *testing.T) {
	tests := []struct {
		name  string
		stats []wireguard.MeshPeerStat
	}{
		{name: "nil stats", stats: nil},
		{name: "empty stats", stats: []wireguard.MeshPeerStat{}},
		{
			// A peer with no handshake is left out before any other rule
			// applies, so even an id that would be skipped is not counted.
			name: "no handshake on any peer",
			stats: []wireguard.MeshPeerStat{
				meshPeer(testPeerA, "198.51.100.7:51820", time.Time{}),
				meshPeer(testPeerB, "", time.Time{}),
				meshPeer("peer-1", "198.51.100.9:51820", time.Time{}),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, skipped, truncated, _ := buildHandshakeReport(testObservedAt, tt.stats)
			if req.Peers == nil {
				t.Fatal("Peers = nil, want a non-nil empty slice")
			}
			if len(req.Peers) != 0 {
				t.Errorf("Peers = %+v, want empty", req.Peers)
			}
			if skipped != 0 || truncated != 0 {
				t.Errorf("skipped, truncated = %d, %d, want 0, 0", skipped, truncated)
			}
			data, err := json.Marshal(req)
			if err != nil {
				t.Fatalf("marshal report: %v", err)
			}
			if !strings.Contains(string(data), `"peers":[]`) {
				t.Errorf("report = %s, want \"peers\":[]", data)
			}
		})
	}
}

func TestBuildHandshakeReport_Normalization(t *testing.T) {
	tests := []struct {
		name          string
		endpoint      netip.AddrPort
		lastHandshake time.Time
		wantEndpoint  string
		wantAge       int32
	}{
		{
			name:          "IPv4-mapped IPv6 address is unmapped",
			endpoint:      netip.AddrPortFrom(netip.MustParseAddr("::ffff:198.51.100.7"), 51820),
			lastHandshake: testObservedAt.Add(-5 * time.Second),
			wantEndpoint:  "198.51.100.7:51820",
			wantAge:       5,
		},
		{
			name:          "IPv6 zone is stripped",
			endpoint:      netip.MustParseAddrPort("[fe80::1%eth0]:51820"),
			lastHandshake: testObservedAt.Add(-5 * time.Second),
			wantEndpoint:  "[fe80::1]:51820",
			wantAge:       5,
		},
		{
			name:          "age is floored to whole seconds",
			endpoint:      netip.MustParseAddrPort("198.51.100.7:51820"),
			lastHandshake: testObservedAt.Add(-4900 * time.Millisecond),
			wantEndpoint:  "198.51.100.7:51820",
			wantAge:       4,
		},
		{
			name:          "handshake after observedAt is clamped to 0",
			endpoint:      netip.MustParseAddrPort("198.51.100.7:51820"),
			lastHandshake: testObservedAt.Add(3 * time.Second),
			wantEndpoint:  "198.51.100.7:51820",
			wantAge:       0,
		},
		{
			name:          "age beyond int32 is clamped to its maximum",
			endpoint:      netip.MustParseAddrPort("198.51.100.7:51820"),
			lastHandshake: testObservedAt.AddDate(-70, 0, 0),
			wantEndpoint:  "198.51.100.7:51820",
			wantAge:       2147483647,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stats := []wireguard.MeshPeerStat{{NodeID: testPeerA, Endpoint: tt.endpoint, LastHandshake: tt.lastHandshake}}

			req, skipped, _, _ := buildHandshakeReport(testObservedAt, stats)

			want := []api.HandshakeReportPeer{{PeerNodeID: testPeerA, LastHandshakeAgeSeconds: tt.wantAge, Endpoint: tt.wantEndpoint}}
			if !reflect.DeepEqual(req.Peers, want) {
				t.Errorf("Peers = %+v, want %+v", req.Peers, want)
			}
			if skipped != 0 {
				t.Errorf("skipped = %d, want 0", skipped)
			}
		})
	}
}

func TestBuildHandshakeReport_SkipsEntriesTheContractRefuses(t *testing.T) {
	handshake := testObservedAt.Add(-7 * time.Second)
	tests := []struct {
		name string
		stat wireguard.MeshPeerStat
	}{
		{name: "invalid endpoint", stat: wireguard.MeshPeerStat{NodeID: testPeerB, LastHandshake: handshake}},
		{name: "port 0", stat: meshPeer(testPeerB, "198.51.100.8:0", handshake)},
		{name: "unspecified IPv4 address", stat: meshPeer(testPeerB, "0.0.0.0:51820", handshake)},
		{name: "unspecified IPv6 address", stat: meshPeer(testPeerB, "[::]:51820", handshake)},
		{name: "IPv4-mapped unspecified address", stat: meshPeer(testPeerB, "[::ffff:0.0.0.0]:51820", handshake)},
		{name: "node ID that is not a UUID", stat: meshPeer("peer-1", "198.51.100.8:51820", handshake)},
		{name: "empty node ID", stat: meshPeer("", "198.51.100.8:51820", handshake)},
		{name: "all-zero UUID", stat: meshPeer("00000000-0000-0000-0000-000000000000", "198.51.100.8:51820", handshake)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stats := []wireguard.MeshPeerStat{
				tt.stat,
				meshPeer(testPeerA, "198.51.100.7:51820", testObservedAt.Add(-5*time.Second)),
			}

			req, skipped, truncated, _ := buildHandshakeReport(testObservedAt, stats)

			want := []api.HandshakeReportPeer{{PeerNodeID: testPeerA, LastHandshakeAgeSeconds: 5, Endpoint: "198.51.100.7:51820"}}
			if !reflect.DeepEqual(req.Peers, want) {
				t.Errorf("Peers = %+v, want only the valid peer %+v", req.Peers, want)
			}
			if skipped != 1 {
				t.Errorf("skipped = %d, want 1", skipped)
			}
			if truncated != 0 {
				t.Errorf("truncated = %d, want 0", truncated)
			}
		})
	}
}

func TestBuildHandshakeReport_RepeatedNodeIDKeepsSmallerAge(t *testing.T) {
	older := meshPeer(testPeerA, "198.51.100.7:51820", testObservedAt.Add(-30*time.Second))
	newer := meshPeer(testPeerA, "203.0.113.9:51820", testObservedAt.Add(-10*time.Second))
	want := []api.HandshakeReportPeer{{PeerNodeID: testPeerA, LastHandshakeAgeSeconds: 10, Endpoint: "203.0.113.9:51820"}}

	tests := []struct {
		name  string
		stats []wireguard.MeshPeerStat
	}{
		{name: "older first", stats: []wireguard.MeshPeerStat{older, newer}},
		{name: "newer first", stats: []wireguard.MeshPeerStat{newer, older}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, skipped, truncated, _ := buildHandshakeReport(testObservedAt, tt.stats)
			if !reflect.DeepEqual(req.Peers, want) {
				t.Errorf("Peers = %+v, want %+v", req.Peers, want)
			}
			if skipped != 0 || truncated != 0 {
				t.Errorf("skipped, truncated = %d, %d, want 0, 0", skipped, truncated)
			}
		})
	}
}

func TestBuildHandshakeReport_EqualAgesSortByPeerNodeID(t *testing.T) {
	handshake := testObservedAt.Add(-9 * time.Second)
	stats := []wireguard.MeshPeerStat{
		meshPeer(testPeerC, "198.51.100.3:51820", handshake),
		meshPeer(testPeerA, "198.51.100.1:51820", handshake),
		meshPeer(testPeerB, "198.51.100.2:51820", handshake),
	}

	req, _, _, _ := buildHandshakeReport(testObservedAt, stats)

	got := make([]string, 0, len(req.Peers))
	for _, p := range req.Peers {
		got = append(got, p.PeerNodeID)
	}
	if want := []string{testPeerA, testPeerB, testPeerC}; !slices.Equal(got, want) {
		t.Errorf("PeerNodeID order = %v, want %v", got, want)
	}
}

func TestBuildHandshakeReport_TruncatesToTheMostRecent(t *testing.T) {
	const total = 4100
	// Oldest first, so keeping the first MaxHandshakeReportPeers entries of
	// the input would keep exactly the wrong ones.
	stats := make([]wireguard.MeshPeerStat, 0, total)
	for age := total - 1; age >= 0; age-- {
		stats = append(stats, meshPeer(
			fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-%012x", age+1),
			"198.51.100.7:51820",
			testObservedAt.Add(-time.Duration(age)*time.Second),
		))
	}

	req, skipped, truncated, _ := buildHandshakeReport(testObservedAt, stats)

	if len(req.Peers) != api.MaxHandshakeReportPeers {
		t.Fatalf("len(Peers) = %d, want %d", len(req.Peers), api.MaxHandshakeReportPeers)
	}
	if truncated != 4 {
		t.Errorf("truncated = %d, want 4", truncated)
	}
	if skipped != 0 {
		t.Errorf("skipped = %d, want 0", skipped)
	}
	for i, p := range req.Peers {
		if p.LastHandshakeAgeSeconds != int32(i) {
			t.Fatalf("Peers[%d] age = %d, want %d (the most recent handshakes, by age)", i, p.LastHandshakeAgeSeconds, i)
		}
	}
}

// The round-trip time goes on the wire in whole microseconds, truncated,
// raised to 1 below a microsecond and capped at the contract's int32 ceiling.
func TestBuildHandshakeReport_RTTInWholeMicroseconds(t *testing.T) {
	tests := []struct {
		name string
		rtt  time.Duration
		want string // the member's value on the wire
	}{
		{name: "23.4 ms", rtt: 23400 * time.Microsecond, want: "23400"},
		{name: "truncated to whole microseconds", rtt: 23400*time.Microsecond + 999*time.Nanosecond, want: "23400"},
		{name: "300 ns is raised to 1", rtt: 300 * time.Nanosecond, want: "1"},
		{name: "the int32 ceiling itself", rtt: 2147483647 * time.Microsecond, want: "2147483647"},
		{name: "3000 s is capped at the int32 ceiling", rtt: 3000 * time.Second, want: "2147483647"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stats := []wireguard.MeshPeerStat{
				meshPeerRTT(testPeerA, "198.51.100.7:51820", testObservedAt.Add(-5*time.Second), tt.rtt),
			}

			req, skipped, truncated, _ := buildHandshakeReport(testObservedAt, stats)

			if len(req.Peers) != 1 {
				t.Fatalf("Peers = %s, want one entry", entriesJSON(t, req.Peers))
			}
			want := `{"peer_node_id":"` + testPeerA + `","last_handshake_age_seconds":5,` +
				`"endpoint":"198.51.100.7:51820","rtt_microseconds":` + tt.want + `}`
			if got := entryJSON(t, req.Peers[0]); got != want {
				t.Errorf("entry = %s, want %s", got, want)
			}
			if skipped != 0 || truncated != 0 {
				t.Errorf("skipped, truncated = %d, %d, want 0, 0", skipped, truncated)
			}
		})
	}
}

// Without a value the entry is what it was before the member existed: exactly
// the three required keys and no rtt_microseconds.
func TestBuildHandshakeReport_NoRTTLeavesTheMemberOff(t *testing.T) {
	for _, rtt := range []time.Duration{0, -time.Millisecond} {
		t.Run(rtt.String(), func(t *testing.T) {
			stats := []wireguard.MeshPeerStat{
				meshPeerRTT(testPeerA, "198.51.100.7:51820", testObservedAt.Add(-5*time.Second), rtt),
			}

			req, _, _, _ := buildHandshakeReport(testObservedAt, stats)

			if len(req.Peers) != 1 {
				t.Fatalf("Peers = %s, want one entry", entriesJSON(t, req.Peers))
			}
			if p := req.Peers[0].RTTMicroseconds; p != nil {
				t.Errorf("RTTMicroseconds = %d, want nil", *p)
			}
			const want = `{"peer_node_id":"` + testPeerA + `","last_handshake_age_seconds":5,"endpoint":"198.51.100.7:51820"}`
			got := entryJSON(t, req.Peers[0])
			if got != want {
				t.Errorf("entry = %s, want %s", got, want)
			}
			var keys map[string]json.RawMessage
			if err := json.Unmarshal([]byte(got), &keys); err != nil {
				t.Fatal(err)
			}
			if _, ok := keys["rtt_microseconds"]; ok || len(keys) != 3 {
				t.Errorf("entry keys = %v, want exactly peer_node_id, last_handshake_age_seconds and endpoint", keys)
			}
		})
	}
}

// A repeated NodeID keeps the whole entry with the smaller age, its round-trip
// time or the lack of one included, and never mixes the two entries.
func TestBuildHandshakeReport_RepeatedNodeIDKeepsTheRTTOfTheKeptEntry(t *testing.T) {
	older := meshPeerRTT(testPeerA, "198.51.100.7:51820", testObservedAt.Add(-30*time.Second), 40*time.Millisecond)
	newer := meshPeerRTT(testPeerA, "203.0.113.9:51820", testObservedAt.Add(-10*time.Second), 12*time.Millisecond)
	newerWithout := meshPeer(testPeerA, "203.0.113.9:51820", testObservedAt.Add(-10*time.Second))
	const (
		wantNewer        = `{"peer_node_id":"` + testPeerA + `","last_handshake_age_seconds":10,"endpoint":"203.0.113.9:51820","rtt_microseconds":12000}`
		wantNewerWithout = `{"peer_node_id":"` + testPeerA + `","last_handshake_age_seconds":10,"endpoint":"203.0.113.9:51820"}`
	)

	tests := []struct {
		name  string
		stats []wireguard.MeshPeerStat
		want  string
	}{
		{name: "older first", stats: []wireguard.MeshPeerStat{older, newer}, want: wantNewer},
		{name: "newer first", stats: []wireguard.MeshPeerStat{newer, older}, want: wantNewer},
		{name: "newer without a value, older first", stats: []wireguard.MeshPeerStat{older, newerWithout}, want: wantNewerWithout},
		{name: "newer without a value, newer first", stats: []wireguard.MeshPeerStat{newerWithout, older}, want: wantNewerWithout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, skipped, truncated, _ := buildHandshakeReport(testObservedAt, tt.stats)
			if len(req.Peers) != 1 {
				t.Fatalf("Peers = %s, want one entry", entriesJSON(t, req.Peers))
			}
			if got := entryJSON(t, req.Peers[0]); got != tt.want {
				t.Errorf("entry = %s, want %s", got, tt.want)
			}
			if skipped != 0 || truncated != 0 {
				t.Errorf("skipped, truncated = %d, %d, want 0, 0", skipped, truncated)
			}
		})
	}
}

// "Build a report from a stat with two shared subnets and read them on that
// entry in the stat's order; read no member on an entry without any." The
// stat's order here is not sorted, so a report that sorted the list would
// fail. A nil list and an empty one both leave the entry with a nil list and
// no shared_subnets key on the wire.
func TestBuildHandshakeReport_SharedSubnetsInTheStatsOrder(t *testing.T) {
	handshake := testObservedAt.Add(-5 * time.Second)
	empty := meshPeer(testPeerC, "198.51.100.9:51820", handshake)
	empty.SharedSubnets = []string{}
	stats := []wireguard.MeshPeerStat{
		meshPeerShared(testPeerA, "198.51.100.7:51820", handshake, "10.30.0.0/16", "10.20.0.0/16"),
		meshPeer(testPeerB, "198.51.100.8:51820", handshake),
		empty,
	}

	req, skipped, truncated, sharedCut := buildHandshakeReport(testObservedAt, stats)

	if len(req.Peers) != 3 {
		t.Fatalf("Peers = %s, want three entries", entriesJSON(t, req.Peers))
	}
	if got, want := req.Peers[0].SharedSubnets, []string{"10.30.0.0/16", "10.20.0.0/16"}; !slices.Equal(got, want) {
		t.Errorf("%s SharedSubnets = %v, want %v", req.Peers[0].PeerNodeID, got, want)
	}
	const wantA = `{"peer_node_id":"` + testPeerA + `","last_handshake_age_seconds":5,` +
		`"endpoint":"198.51.100.7:51820","shared_subnets":["10.30.0.0/16","10.20.0.0/16"]}`
	if got := entryJSON(t, req.Peers[0]); got != wantA {
		t.Errorf("entry = %s, want %s", got, wantA)
	}
	for _, p := range req.Peers[1:] {
		if p.SharedSubnets != nil {
			t.Errorf("%s SharedSubnets = %#v, want nil", p.PeerNodeID, p.SharedSubnets)
		}
		got := entryJSON(t, p)
		var keys map[string]json.RawMessage
		if err := json.Unmarshal([]byte(got), &keys); err != nil {
			t.Fatal(err)
		}
		if _, ok := keys["shared_subnets"]; ok {
			t.Errorf("entry = %s, want no shared_subnets key", got)
		}
	}
	if skipped != 0 || truncated != 0 || sharedCut != 0 {
		t.Errorf("skipped, truncated, sharedCut = %d, %d, %d, want 0, 0, 0", skipped, truncated, sharedCut)
	}
}

// "Build one from a stat with 257 subnets and read 256 on the entry, sharedCut
// 1": an entry keeps the first api.MaxHandshakeSharedSubnets subnets in the
// stat's order. sharedCut sums the subnets left out over the entries, and an
// entry the peer ceiling cuts adds nothing, since its list never reaches the
// wire.
func TestBuildHandshakeReport_CutsSharedSubnetsAtTheContractCeiling(t *testing.T) {
	handshake := testObservedAt.Add(-5 * time.Second)

	// Ages 0 to 4096, one more entry than the peer ceiling. The newest holds
	// one subnet too many and is kept; the oldest holds 300 and is cut.
	beyondPeers := make([]wireguard.MeshPeerStat, 0, api.MaxHandshakeReportPeers+1)
	for age := range api.MaxHandshakeReportPeers + 1 {
		beyondPeers = append(beyondPeers, meshPeer(
			fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-%012x", age+1),
			"198.51.100.7:51820",
			testObservedAt.Add(-time.Duration(age)*time.Second),
		))
	}
	beyondPeers[0].SharedSubnets = sharedSubnetList(257)
	beyondPeers[api.MaxHandshakeReportPeers].SharedSubnets = sharedSubnetList(300)

	tests := []struct {
		name          string
		stats         []wireguard.MeshPeerStat
		wantTruncated int
		wantCut       int
	}{
		{
			name: "257 on one entry",
			stats: []wireguard.MeshPeerStat{
				meshPeerShared(testPeerA, "198.51.100.7:51820", handshake, sharedSubnetList(257)...),
			},
			wantCut: 1,
		},
		{
			name: "summed over the entries",
			stats: []wireguard.MeshPeerStat{
				meshPeerShared(testPeerA, "198.51.100.7:51820", handshake, sharedSubnetList(257)...),
				meshPeerShared(testPeerB, "198.51.100.8:51820", handshake, sharedSubnetList(258)...),
				meshPeerShared(testPeerC, "198.51.100.9:51820", handshake, sharedSubnetList(api.MaxHandshakeSharedSubnets)...),
			},
			wantCut: 3,
		},
		{name: "an entry the peer ceiling cuts adds nothing", stats: beyondPeers, wantTruncated: 1, wantCut: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			held := make(map[string][]string, len(tt.stats))
			for _, s := range tt.stats {
				held[s.NodeID] = s.SharedSubnets
			}

			req, skipped, truncated, sharedCut := buildHandshakeReport(testObservedAt, tt.stats)

			if want := len(tt.stats) - tt.wantTruncated; len(req.Peers) != want {
				t.Fatalf("len(Peers) = %d, want %d", len(req.Peers), want)
			}
			for _, p := range req.Peers {
				want := held[p.PeerNodeID]
				want = want[:min(len(want), api.MaxHandshakeSharedSubnets)]
				if !slices.Equal(p.SharedSubnets, want) {
					t.Errorf("%s carries %d shared subnets, want the first %d of the stat's %d",
						p.PeerNodeID, len(p.SharedSubnets), len(want), len(held[p.PeerNodeID]))
				}
			}
			if sharedCut != tt.wantCut {
				t.Errorf("sharedCut = %d, want %d", sharedCut, tt.wantCut)
			}
			if skipped != 0 || truncated != tt.wantTruncated {
				t.Errorf("skipped, truncated = %d, %d, want 0, %d", skipped, truncated, tt.wantTruncated)
			}
		})
	}
}

// "Build one from a repeated NodeID and read the list of the entry with the
// smaller age", in either order, and never a list of the other entry. The
// ceiling applies to the kept entry alone, so a dropped entry's long list is
// not counted in sharedCut.
func TestBuildHandshakeReport_RepeatedNodeIDKeepsTheSharedSubnetsOfTheKeptEntry(t *testing.T) {
	older := meshPeerShared(testPeerA, "198.51.100.7:51820", testObservedAt.Add(-30*time.Second), "10.20.0.0/16")
	olderOver := meshPeerShared(testPeerA, "198.51.100.7:51820", testObservedAt.Add(-30*time.Second), sharedSubnetList(257)...)
	newer := meshPeerShared(testPeerA, "203.0.113.9:51820", testObservedAt.Add(-10*time.Second), "10.30.0.0/16", "10.40.0.0/16")
	newerWithout := meshPeer(testPeerA, "203.0.113.9:51820", testObservedAt.Add(-10*time.Second))
	const (
		wantNewer = `{"peer_node_id":"` + testPeerA + `","last_handshake_age_seconds":10,` +
			`"endpoint":"203.0.113.9:51820","shared_subnets":["10.30.0.0/16","10.40.0.0/16"]}`
		wantNewerWithout = `{"peer_node_id":"` + testPeerA + `","last_handshake_age_seconds":10,"endpoint":"203.0.113.9:51820"}`
	)

	tests := []struct {
		name  string
		stats []wireguard.MeshPeerStat
		want  string
	}{
		{name: "older first", stats: []wireguard.MeshPeerStat{older, newer}, want: wantNewer},
		{name: "newer first", stats: []wireguard.MeshPeerStat{newer, older}, want: wantNewer},
		{name: "newer without any, older first", stats: []wireguard.MeshPeerStat{older, newerWithout}, want: wantNewerWithout},
		{name: "newer without any, newer first", stats: []wireguard.MeshPeerStat{newerWithout, older}, want: wantNewerWithout},
		{name: "older over the ceiling", stats: []wireguard.MeshPeerStat{olderOver, newer}, want: wantNewer},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, skipped, truncated, sharedCut := buildHandshakeReport(testObservedAt, tt.stats)
			if len(req.Peers) != 1 {
				t.Fatalf("Peers = %s, want one entry", entriesJSON(t, req.Peers))
			}
			if got := entryJSON(t, req.Peers[0]); got != tt.want {
				t.Errorf("entry = %s, want %s", got, tt.want)
			}
			if skipped != 0 || truncated != 0 || sharedCut != 0 {
				t.Errorf("skipped, truncated, sharedCut = %d, %d, %d, want 0, 0, 0", skipped, truncated, sharedCut)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Construction and Run
// ---------------------------------------------------------------------------

func TestNewHandshakeReporter_NonPositiveIntervalRunsAtDefault(t *testing.T) {
	for _, interval := range []time.Duration{0, -time.Second} {
		t.Run(interval.String(), func(t *testing.T) {
			client := &fakeHandshakeClient{}
			source := &fakeStatsSource{}
			logger, logs := newDebugLogger()

			r := NewHandshakeReporter(interval, testHandshakeNodeID, client, source, logger)
			if r.interval != 30*time.Second {
				t.Errorf("interval = %v, want 30s", r.interval)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			if err := r.Run(ctx); err != nil {
				t.Fatalf("Run() = %v, want nil", err)
			}

			line := logLine(t, logs.String(), "agent: handshake report: started")
			if !strings.Contains(line, "interval=30s") {
				t.Errorf("started log = %q, want interval=30s", line)
			}
			if got := client.calls(); got != 0 {
				t.Errorf("reports = %d, want 0", got)
			}
		})
	}
}

func TestHandshakeReporter_RunSendsNothingAtStart(t *testing.T) {
	client := &fakeHandshakeClient{}
	source := &fakeStatsSource{stats: []wireguard.MeshPeerStat{
		meshPeer(testPeerA, "198.51.100.7:51820", testObservedAt.Add(-5*time.Second)),
	}}
	logger, logs := newDebugLogger()
	r := NewHandshakeReporter(time.Hour, testHandshakeNodeID, client, source, logger)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := r.Run(ctx); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	if got := client.calls(); got != 0 {
		t.Errorf("reports = %d, want 0 before the first tick", got)
	}
	if got := source.readCount(); got != 0 {
		t.Errorf("device reads = %d, want 0 before the first tick", got)
	}
	line := logLine(t, logs.String(), "agent: handshake report: started")
	for _, want := range []string{"level=INFO", "component=handshake-report", "interval=1h0m0s"} {
		if !strings.Contains(line, want) {
			t.Errorf("started log = %q, want it to contain %q", line, want)
		}
	}
}

func TestHandshakeReporter_RunReportsEveryTickWithAFreshBody(t *testing.T) {
	// The clock reads in a non-UTC zone to prove observed_at is sent as UTC.
	start := time.Date(2026, 10, 21, 14, 0, 0, 0, time.FixedZone("CEST", 2*60*60))
	const step = 10 * time.Second
	clock := &steppingClock{next: start, step: step}

	client := &fakeHandshakeClient{}
	source := &fakeStatsSource{stats: []wireguard.MeshPeerStat{
		meshPeer(testPeerA, "198.51.100.7:51820", start.Add(-5*time.Second)),
	}}
	r := NewHandshakeReporter(10*time.Millisecond, testHandshakeNodeID, client, source, testLogger())
	r.now = clock.now

	stop := startReporter(t, r)
	waitFor(t, 5*time.Second, func() bool { return client.calls() >= 2 })
	stop()

	nodeIDs, reqs := client.recorded()
	if len(reqs) < 2 {
		t.Fatalf("reports = %d, want >= 2", len(reqs))
	}
	if reads := source.readCount(); reads != len(reqs) {
		t.Errorf("device reads = %d, reports = %d, want one report per read", reads, len(reqs))
	}
	for k, req := range reqs {
		if nodeIDs[k] != testHandshakeNodeID {
			t.Errorf("report %d nodeID = %q, want %q", k, nodeIDs[k], testHandshakeNodeID)
		}
		wantObservedAt := start.Add(time.Duration(k) * step)
		if !req.ObservedAt.Equal(wantObservedAt) {
			t.Errorf("report %d ObservedAt = %v, want the clock's reading %v", k, req.ObservedAt, wantObservedAt)
		}
		if req.ObservedAt.Location() != time.UTC {
			t.Errorf("report %d ObservedAt location = %v, want UTC", k, req.ObservedAt.Location())
		}
		want := []api.HandshakeReportPeer{{
			PeerNodeID:              testPeerA,
			LastHandshakeAgeSeconds: int32(5 + 10*k),
			Endpoint:                "198.51.100.7:51820",
		}}
		if !reflect.DeepEqual(req.Peers, want) {
			t.Errorf("report %d Peers = %+v, want %+v", k, req.Peers, want)
		}
	}
	if reqs[0].ObservedAt.Equal(reqs[1].ObservedAt) {
		t.Errorf("two ticks sent the same observed_at %v, want a fresh one per tick", reqs[0].ObservedAt)
	}
	if reqs[0].Peers[0].LastHandshakeAgeSeconds == reqs[1].Peers[0].LastHandshakeAgeSeconds {
		t.Errorf("two ticks sent the same age %d, want a fresh one per tick", reqs[0].Peers[0].LastHandshakeAgeSeconds)
	}
}

func TestHandshakeReporter_RunReturnsNilAfterCancel(t *testing.T) {
	client := &fakeHandshakeClient{}
	r := NewHandshakeReporter(time.Hour, testHandshakeNodeID, client, &fakeStatsSource{}, testLogger())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run() = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after the context was cancelled")
	}
}

// reportTimes makes r put the time of every report it builds on the returned
// channel, which holds up to 16 of them.
func reportTimes(r *HandshakeReporter) <-chan time.Time {
	built := make(chan time.Time, 16)
	r.now = func() time.Time {
		now := time.Now()
		select {
		case built <- now:
		default:
		}
		return now
	}
	return built
}

// nextReport waits up to 5 s for the next report on built.
func nextReport(t *testing.T, built <-chan time.Time) time.Time {
	t.Helper()
	select {
	case at := <-built:
		return at
	case <-time.After(5 * time.Second):
		t.Fatal("no report within 5s")
		return time.Time{}
	}
}

// TestHandshakeReporter_SetIntervalBeforeRun covers an interval set before
// Run: the started line names it, and the reports come at it rather than at
// the hour the reporter was built with.
func TestHandshakeReporter_SetIntervalBeforeRun(t *testing.T) {
	const interval = 20 * time.Millisecond
	logger, logs := newDebugLogger()
	r := NewHandshakeReporter(time.Hour, testHandshakeNodeID, &fakeHandshakeClient{}, &fakeStatsSource{}, logger)
	built := reportTimes(r)
	r.SetInterval(interval)

	start := time.Now()
	startReporter(t, r)
	first := nextReport(t, built)
	second := nextReport(t, built)

	if d := first.Sub(start); d < interval {
		t.Errorf("first report %v after the start, want at least the new %v interval", d, interval)
	}
	if d := second.Sub(start); d < 2*interval {
		t.Errorf("second report %v after the start, want at least two new %v intervals", d, interval)
	}
	line := logLine(t, logs.String(), "agent: handshake report: started")
	if !strings.Contains(line, "interval=20ms") {
		t.Errorf("started log = %q, want interval=20ms", line)
	}
}

// TestHandshakeReporter_SetIntervalDuringRun covers a change while Run waits
// out an hour: the next report comes one new interval after the change, and
// the one after it one more interval later, from the same Run.
func TestHandshakeReporter_SetIntervalDuringRun(t *testing.T) {
	const interval = 20 * time.Millisecond
	logger, logs := newDebugLogger()
	r := NewHandshakeReporter(time.Hour, testHandshakeNodeID, &fakeHandshakeClient{}, &fakeStatsSource{}, logger)
	built := reportTimes(r)

	startReporter(t, r)
	waitFor(t, 5*time.Second, func() bool { return countLogLines(logs.String(), "agent: handshake report: started") == 1 })
	set := time.Now()
	r.SetInterval(interval)
	next := nextReport(t, built)
	after := nextReport(t, built)

	if d := next.Sub(set); d < interval {
		t.Errorf("next report %v after the change, want at least the new %v interval", d, interval)
	}
	if d := after.Sub(set); d < 2*interval {
		t.Errorf("report after it %v after the change, want at least two new %v intervals", d, interval)
	}
	if n := countLogLines(logs.String(), "agent: handshake report: started"); n != 1 {
		t.Errorf("started lines = %d, want 1: the change does not restart Run", n)
	}
}

func TestHandshakeReporter_SourceErrorSkipsTheTick(t *testing.T) {
	clock := &steppingClock{next: testObservedAt, step: 10 * time.Second}
	client := &fakeHandshakeClient{}
	source := &fakeStatsSource{
		stats: []wireguard.MeshPeerStat{
			meshPeer(testPeerA, "198.51.100.7:51820", testObservedAt.Add(-5*time.Second)),
		},
		errs: []error{errors.New("netlink: device busy")},
	}
	logger, logs := newDebugLogger()
	r := NewHandshakeReporter(10*time.Millisecond, testHandshakeNodeID, client, source, logger)
	r.now = clock.now

	stop := startReporter(t, r)
	waitFor(t, 5*time.Second, func() bool { return client.calls() >= 1 })
	stop()

	// Every read but the failed first one produced exactly one report.
	_, reqs := client.recorded()
	if reads := source.readCount(); reads != len(reqs)+1 {
		t.Errorf("device reads = %d, reports = %d, want the failed read to send nothing", reads, len(reqs))
	}
	// The failed tick did not read the clock either, so the next tick's body
	// carries the first reading.
	if !reqs[0].ObservedAt.Equal(testObservedAt) {
		t.Errorf("first report ObservedAt = %v, want %v", reqs[0].ObservedAt, testObservedAt)
	}
	line := logLine(t, logs.String(), "agent: handshake report: read peer stats failed")
	for _, want := range []string{"level=WARN", `error="netlink: device busy"`} {
		if !strings.Contains(line, want) {
			t.Errorf("read failure log = %q, want it to contain %q", line, want)
		}
	}
}

// ---------------------------------------------------------------------------
// reportOnce
// ---------------------------------------------------------------------------

func TestHandshakeReporter_NotServedLoggedOnTransitions(t *testing.T) {
	const (
		notServedMsg = "agent: handshake report: control plane does not accept handshake reports, retrying every interval"
		recoveredMsg = "agent: handshake report: control plane accepts handshake reports"
	)
	tests := []struct {
		name     string
		err      *api.APIError
		wantAttr string
	}{
		{name: "404 without code", err: &api.APIError{StatusCode: 404}, wantAttr: `status=404 code=""`},
		{name: "404 with code", err: &api.APIError{StatusCode: 404, Code: "not_found"}, wantAttr: "status=404 code=not_found"},
		{
			name:     "501 handshakes_not_provisioned",
			err:      &api.APIError{StatusCode: 501, Code: "handshakes_not_provisioned"},
			wantAttr: "status=501 code=handshakes_not_provisioned",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &fakeHandshakeClient{errs: []error{tt.err, tt.err, tt.err}}
			logger, logs := newDebugLogger()
			r := newFixedClockReporter(client, &fakeStatsSource{}, logger)
			ctx := context.Background()

			for range 3 {
				r.reportOnce(ctx)
			}
			got := logs.String()
			if n := client.calls(); n != 3 {
				t.Errorf("reports = %d after three refused ticks, want 3 (one per tick)", n)
			}
			line := logLine(t, got, notServedMsg)
			for _, want := range []string{"level=INFO", tt.wantAttr} {
				if !strings.Contains(line, want) {
					t.Errorf("not-served log = %q, want it to contain %q", line, want)
				}
			}
			if n := countLogLines(got, recoveredMsg); n != 0 {
				t.Errorf("recovery logged %d times before any report was accepted, want 0", n)
			}
			if strings.Contains(got, "send failed") {
				t.Errorf("a not-served answer was logged as a send failure:\n%s", got)
			}

			r.reportOnce(ctx)
			r.reportOnce(ctx)
			got = logs.String()
			if n := countLogLines(got, notServedMsg); n != 1 {
				t.Errorf("not-served logged %d times, want 1", n)
			}
			line = logLine(t, got, recoveredMsg)
			if !strings.Contains(line, "level=INFO") {
				t.Errorf("recovery log = %q, want level=INFO", line)
			}
			if r.notServed {
				t.Error("notServed still set after an accepted report")
			}
		})
	}
}

func TestHandshakeReporter_SendErrorsAreNotRetriedWithinTheTick(t *testing.T) {
	tests := []struct {
		name      string
		err       error
		wantLevel string
		wantMsg   string
	}{
		{
			name:      "400 handshake_clock_skew",
			err:       &api.APIError{StatusCode: 400, Code: "handshake_clock_skew"},
			wantLevel: "level=ERROR",
			wantMsg:   "agent: handshake report: rejected for clock skew, synchronize the system clock via NTP",
		},
		{
			name:      "500",
			err:       &api.APIError{StatusCode: 500},
			wantLevel: "level=WARN",
			wantMsg:   "agent: handshake report: send failed",
		},
		{
			name:      "501 for another surface",
			err:       &api.APIError{StatusCode: 501, Code: "observability_ingest_not_provisioned"},
			wantLevel: "level=WARN",
			wantMsg:   "agent: handshake report: send failed",
		},
		{
			name:      "transport error",
			err:       errors.New("dial tcp: connection refused"),
			wantLevel: "level=WARN",
			wantMsg:   "agent: handshake report: send failed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &fakeHandshakeClient{errs: []error{tt.err}}
			source := &fakeStatsSource{}
			logger, logs := newDebugLogger()
			r := newFixedClockReporter(client, source, logger)

			r.reportOnce(context.Background())

			if n := client.calls(); n != 1 {
				t.Errorf("reports = %d within one tick, want 1 (no retry)", n)
			}
			if n := source.readCount(); n != 1 {
				t.Errorf("device reads = %d within one tick, want 1", n)
			}
			got := logs.String()
			line := logLine(t, got, tt.wantMsg)
			if !strings.Contains(line, tt.wantLevel) {
				t.Errorf("log = %q, want %s", line, tt.wantLevel)
			}
			if !strings.Contains(line, "error=") {
				t.Errorf("log = %q, want the error attached", line)
			}
			if strings.Contains(got, "does not accept handshake reports") {
				t.Errorf("a failure was logged as not served:\n%s", got)
			}
			if r.notServed {
				t.Error("notServed set by a failure that is not a not-served answer")
			}
		})
	}
}

// While the heartbeat has parked the agent, every send fails locally with
// api.ErrCredentialRefused. The heartbeat names the cause once, so the
// reporter logs the failure at Debug instead of a Warn per tick.
func TestHandshakeReporter_RefusedCredentialLoggedAtDebug(t *testing.T) {
	const sendFailedMsg = "agent: handshake report: send failed"
	tests := []struct {
		name      string
		err       error
		wantLevel string
	}{
		{name: "refused credential", err: fmt.Errorf("x: %w", api.ErrCredentialRefused), wantLevel: "level=DEBUG"},
		{name: "other error", err: errors.New("boom"), wantLevel: "level=WARN"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &fakeHandshakeClient{errs: []error{tt.err}}
			logger, logs := newDebugLogger()
			r := newFixedClockReporter(client, &fakeStatsSource{}, logger)

			r.reportOnce(context.Background())

			if n := client.calls(); n != 1 {
				t.Errorf("reports = %d within one tick, want 1 (no retry)", n)
			}
			got := logs.String()
			line := logLine(t, got, sendFailedMsg)
			for _, want := range []string{tt.wantLevel, "error="} {
				if !strings.Contains(line, want) {
					t.Errorf("send failed log = %q, want it to contain %q", line, want)
				}
			}
			if tt.wantLevel == "level=DEBUG" && (strings.Contains(got, "level=WARN") || strings.Contains(got, "level=ERROR")) {
				t.Errorf("logs = %s, want nothing at Warn or above for a refused credential", got)
			}
			if r.notServed {
				t.Error("notServed set by a failure that is not a not-served answer")
			}
		})
	}
}

func TestHandshakeReporter_CancelledSendIsNotLogged(t *testing.T) {
	client := &fakeHandshakeClient{errs: []error{context.Canceled}}
	logger, logs := newDebugLogger()
	r := newFixedClockReporter(client, &fakeStatsSource{}, logger)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.reportOnce(ctx)

	if got := logs.String(); got != "" {
		t.Errorf("logs = %q, want nothing for a send cut short by shutdown", got)
	}
}

func TestHandshakeReporter_AcceptedAndSkippedLoggedAtDebug(t *testing.T) {
	client := &fakeHandshakeClient{resp: &api.HandshakeReportResponse{
		AcceptedAt: testObservedAt.Add(time.Second),
		Recorded:   1,
		Ignored:    1,
	}}
	source := &fakeStatsSource{stats: []wireguard.MeshPeerStat{
		meshPeer(testPeerA, "198.51.100.7:51820", testObservedAt.Add(-5*time.Second)),
		meshPeer(testPeerB, "198.51.100.8:51820", testObservedAt.Add(-6*time.Second)),
		meshPeer("peer-1", "198.51.100.9:51820", testObservedAt.Add(-7*time.Second)),
	}}
	logger, logs := newDebugLogger()
	r := newFixedClockReporter(client, source, logger)

	r.reportOnce(context.Background())

	got := logs.String()
	skippedLine := logLine(t, got, "agent: handshake report: skipped peers")
	for _, want := range []string{"level=DEBUG", "count=1"} {
		if !strings.Contains(skippedLine, want) {
			t.Errorf("skipped log = %q, want it to contain %q", skippedLine, want)
		}
	}
	acceptedLine := logLine(t, got, "agent: handshake report: accepted")
	for _, want := range []string{"level=DEBUG", "sent=2", "with_rtt=0", "recorded=1", "ignored=1", "accepted_at=2026-10-21T12:00:01"} {
		if !strings.Contains(acceptedLine, want) {
			t.Errorf("accepted log = %q, want it to contain %q", acceptedLine, want)
		}
	}
	if strings.Contains(got, "more peers than the contract allows") {
		t.Errorf("truncation logged for a report within the limit:\n%s", got)
	}
}

func TestHandshakeReporter_TruncationLoggedAtWarn(t *testing.T) {
	const total = 4100
	stats := make([]wireguard.MeshPeerStat, 0, total)
	for i := range total {
		stats = append(stats, meshPeer(
			fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-%012x", i+1),
			"198.51.100.7:51820",
			testObservedAt.Add(-time.Duration(i)*time.Second),
		))
	}
	client := &fakeHandshakeClient{}
	logger, logs := newDebugLogger()
	r := newFixedClockReporter(client, &fakeStatsSource{stats: stats}, logger)

	r.reportOnce(context.Background())

	_, reqs := client.recorded()
	if len(reqs) != 1 {
		t.Fatalf("reports = %d, want 1", len(reqs))
	}
	if n := len(reqs[0].Peers); n != api.MaxHandshakeReportPeers {
		t.Errorf("sent %d peers, want %d", n, api.MaxHandshakeReportPeers)
	}
	got := logs.String()
	line := logLine(t, got, "agent: handshake report: more peers than the contract allows, reporting the most recent")
	for _, want := range []string{"level=WARN", "peers=4100", "max=4096"} {
		if !strings.Contains(line, want) {
			t.Errorf("truncation log = %q, want it to contain %q", line, want)
		}
	}
	if n := countLogLines(got, "agent: handshake report: skipped peers"); n != 0 {
		t.Errorf("skipped peers logged %d times with nothing skipped, want 0", n)
	}
}

// A control plane older than plexsphere/plexsphere#1145 refuses a report that
// carries rtt_microseconds as an unknown member. Per the author there is no
// fallback: the refusal is an ordinary failed send, not retried within its
// tick, and the next tick sends the member again.
func TestHandshakeReporter_OldControlPlaneRefusalIsASendFailure(t *testing.T) {
	const (
		sendFailedMsg = "agent: handshake report: send failed"
		acceptedMsg   = "agent: handshake report: accepted"
	)
	refusal := &api.APIError{StatusCode: 400, Code: "malformed_handshake_report", Message: "unknown member rtt_microseconds"}
	client := &fakeHandshakeClient{errs: []error{refusal}}
	source := &fakeStatsSource{stats: []wireguard.MeshPeerStat{
		meshPeerRTT(testPeerA, "198.51.100.7:51820", testObservedAt.Add(-5*time.Second), 23400*time.Microsecond),
	}}
	logger, logs := newDebugLogger()
	r := newFixedClockReporter(client, source, logger)
	ctx := context.Background()

	r.reportOnce(ctx)

	if n := client.calls(); n != 1 {
		t.Fatalf("reports = %d within the refused tick, want 1 (no retry)", n)
	}
	got := logs.String()
	line := logLine(t, got, sendFailedMsg)
	for _, want := range []string{
		"level=WARN",
		`error="api: HTTP 400 (malformed_handshake_report): unknown member rtt_microseconds"`,
	} {
		if !strings.Contains(line, want) {
			t.Errorf("send failed log = %q, want it to contain %q", line, want)
		}
	}
	if strings.Contains(got, "does not accept handshake reports") || r.notServed {
		t.Errorf("the refusal was taken for a control plane that does not serve the operation:\n%s", got)
	}
	if n := countLogLines(got, acceptedMsg); n != 0 {
		t.Errorf("accepted logged %d times for a refused report, want 0", n)
	}

	r.reportOnce(ctx)

	_, reqs := client.recorded()
	if len(reqs) != 2 {
		t.Fatalf("reports = %d after two ticks, want 2", len(reqs))
	}
	const wantEntry = `{"peer_node_id":"` + testPeerA + `","last_handshake_age_seconds":5,"endpoint":"198.51.100.7:51820","rtt_microseconds":23400}`
	for k, req := range reqs {
		if len(req.Peers) != 1 || entryJSON(t, req.Peers[0]) != wantEntry {
			t.Errorf("report %d Peers = %s, want [%s] (the member on every tick)", k, entriesJSON(t, req.Peers), wantEntry)
		}
	}
	got = logs.String()
	if n := countLogLines(got, sendFailedMsg); n != 1 {
		t.Errorf("send failed logged %d times, want 1 (the refused tick only)", n)
	}
	logLine(t, got, acceptedMsg)
}

// with_rtt counts the sent entries that carry rtt_microseconds. A peer whose
// read holds no value, a skipped peer, a peer without a handshake and a peer
// the truncation cuts do not count, whatever round-trip time their read holds.
func TestHandshakeReporter_AcceptedLogCountsEntriesWithRTT(t *testing.T) {
	const testPeerD = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b4"
	truncated := make([]wireguard.MeshPeerStat, 0, 4100)
	for age := range 4100 {
		// Only the newest entry, which is kept, and the four oldest, which
		// the truncation cuts, hold a value.
		var rtt time.Duration
		if age == 0 || age >= api.MaxHandshakeReportPeers {
			rtt = time.Millisecond
		}
		truncated = append(truncated, meshPeerRTT(
			fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-%012x", age+1),
			"198.51.100.7:51820",
			testObservedAt.Add(-time.Duration(age)*time.Second),
			rtt,
		))
	}

	tests := []struct {
		name        string
		stats       []wireguard.MeshPeerStat
		wantSent    int
		wantWithRTT int
	}{
		{
			name: "mixed",
			stats: []wireguard.MeshPeerStat{
				meshPeerRTT(testPeerA, "198.51.100.7:51820", testObservedAt.Add(-5*time.Second), 10*time.Millisecond),
				meshPeerRTT(testPeerB, "198.51.100.8:51820", testObservedAt.Add(-6*time.Second), 0),
				meshPeerRTT(testPeerC, "198.51.100.9:51820", testObservedAt.Add(-7*time.Second), 5*time.Millisecond),
				meshPeerRTT(testPeerD, "198.51.100.10:51820", time.Time{}, 2*time.Millisecond),
				meshPeerRTT("peer-1", "198.51.100.11:51820", testObservedAt.Add(-8*time.Second), time.Millisecond),
			},
			wantSent:    3,
			wantWithRTT: 2,
		},
		{name: "truncated", stats: truncated, wantSent: api.MaxHandshakeReportPeers, wantWithRTT: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &fakeHandshakeClient{}
			logger, logs := newDebugLogger()
			r := newFixedClockReporter(client, &fakeStatsSource{stats: tt.stats}, logger)

			r.reportOnce(context.Background())

			_, reqs := client.recorded()
			if len(reqs) != 1 {
				t.Fatalf("reports = %d, want 1", len(reqs))
			}
			carrying := 0
			for _, p := range reqs[0].Peers {
				if p.RTTMicroseconds != nil {
					carrying++
				}
			}
			if len(reqs[0].Peers) != tt.wantSent || carrying != tt.wantWithRTT {
				t.Errorf("sent %d entries, %d with rtt_microseconds, want %d and %d",
					len(reqs[0].Peers), carrying, tt.wantSent, tt.wantWithRTT)
			}
			// The trailing space keeps with_rtt=1 from matching with_rtt=10.
			line := logLine(t, logs.String(), "agent: handshake report: accepted")
			for _, want := range []string{
				"level=DEBUG",
				fmt.Sprintf("sent=%d ", tt.wantSent),
				fmt.Sprintf("with_rtt=%d ", carrying),
			} {
				if !strings.Contains(line, want) {
					t.Errorf("accepted log = %q, want it to contain %q", line, want)
				}
			}
		})
	}
}

// "Build one from a stat with 257 subnets and read 256 on the entry, sharedCut
// 1 and the Warn line": reportOnce sends the cut list and logs the subnets
// left out as count beside the contract's max.
func TestHandshakeReporter_SharedSubnetCutLoggedAtWarn(t *testing.T) {
	const sharedCutMsg = "agent: handshake report: more shared subnets than the contract allows"
	client := &fakeHandshakeClient{}
	source := &fakeStatsSource{stats: []wireguard.MeshPeerStat{
		meshPeerShared(testPeerA, "198.51.100.7:51820", testObservedAt.Add(-5*time.Second), sharedSubnetList(257)...),
	}}
	logger, logs := newDebugLogger()
	r := newFixedClockReporter(client, source, logger)

	r.reportOnce(context.Background())

	_, reqs := client.recorded()
	if len(reqs) != 1 || len(reqs[0].Peers) != 1 {
		t.Fatalf("reports = %d, want 1 with one entry", len(reqs))
	}
	if n := len(reqs[0].Peers[0].SharedSubnets); n != api.MaxHandshakeSharedSubnets {
		t.Errorf("sent %d shared subnets on the entry, want %d", n, api.MaxHandshakeSharedSubnets)
	}
	got := logs.String()
	line := logLine(t, got, sharedCutMsg)
	for _, want := range []string{"level=WARN", "component=handshake-report", "count=1 ", "max=256"} {
		if !strings.Contains(line, want) {
			t.Errorf("shared subnet cut log = %q, want it to contain %q", line, want)
		}
	}
	if n := countLogLines(got, "agent: handshake report: more peers than the contract allows, reporting the most recent"); n != 0 {
		t.Errorf("peer truncation logged %d times with nothing truncated, want 0", n)
	}
	logLine(t, got, "agent: handshake report: accepted")
}

// "Read with_shared_subnets=1 on the accepted line": it counts the sent
// entries that carry shared_subnets and follows with_rtt. An entry with an
// empty list, a skipped peer and a peer without a handshake do not count,
// whatever shared subnets their read holds.
func TestHandshakeReporter_AcceptedLogCountsEntriesWithSharedSubnets(t *testing.T) {
	const testPeerD = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b4"
	empty := meshPeer(testPeerC, "198.51.100.9:51820", testObservedAt.Add(-7*time.Second))
	empty.SharedSubnets = []string{}
	client := &fakeHandshakeClient{}
	source := &fakeStatsSource{stats: []wireguard.MeshPeerStat{
		meshPeerShared(testPeerA, "198.51.100.7:51820", testObservedAt.Add(-5*time.Second), "10.20.0.0/16", "10.30.0.0/16"),
		meshPeer(testPeerB, "198.51.100.8:51820", testObservedAt.Add(-6*time.Second)),
		empty,
		meshPeerShared(testPeerD, "198.51.100.10:51820", time.Time{}, "10.40.0.0/16"),
		meshPeerShared("peer-1", "198.51.100.11:51820", testObservedAt.Add(-8*time.Second), "10.50.0.0/16"),
	}}
	logger, logs := newDebugLogger()
	r := newFixedClockReporter(client, source, logger)

	r.reportOnce(context.Background())

	_, reqs := client.recorded()
	if len(reqs) != 1 {
		t.Fatalf("reports = %d, want 1", len(reqs))
	}
	carrying := 0
	for _, p := range reqs[0].Peers {
		if len(p.SharedSubnets) > 0 {
			carrying++
		}
	}
	if len(reqs[0].Peers) != 3 || carrying != 1 {
		t.Errorf("sent %d entries, %d with shared_subnets, want 3 and 1", len(reqs[0].Peers), carrying)
	}
	got := logs.String()
	line := logLine(t, got, "agent: handshake report: accepted")
	for _, want := range []string{"level=DEBUG", "sent=3 ", "with_rtt=0 with_shared_subnets=1 "} {
		if !strings.Contains(line, want) {
			t.Errorf("accepted log = %q, want it to contain %q", line, want)
		}
	}
	if n := countLogLines(got, "agent: handshake report: more shared subnets than the contract allows"); n != 0 {
		t.Errorf("shared subnet cut logged %d times with nothing cut, want 0", n)
	}
}
