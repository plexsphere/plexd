package dnssd

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/net/dns/dnsmessage"
)

// useRealSeams puts back the seams TestMain replaced, so the test lists the
// interfaces and binds the sockets of the network namespace or host it runs
// in, until the test ends. Only the real tests call it.
func useRealSeams(t *testing.T) {
	t.Helper()
	oldList, oldAddrs, oldOpen := listInterfaces, interfaceAddrs, openMDNS
	t.Cleanup(func() { listInterfaces, interfaceAddrs, openMDNS = oldList, oldAddrs, oldOpen })
	listInterfaces, interfaceAddrs, openMDNS = net.Interfaces, systemInterfaceAddrs, openSystemMDNS
}

// The names of testService's records, each with its trailing dot.
const (
	svcInstance = testID + "." + mdnsService
	svcHost     = testID + ".local."
)

// testService returns the service most responder tests announce: testID's
// listener on port 8443 with testFP and the hint api.example.com:443, at
// 192.0.2.7 and 2001:db8:2::7, which lie on eth0.
func testService() Service {
	return Service{
		NodeID:       testID,
		Port:         8443,
		Fingerprint:  testFP,
		ControlPlane: "api.example.com:443",
		Addresses:    []netip.Addr{netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("2001:db8:2::7")},
	}
}

// eth2 is an interface with two IPv4 prefixes, and onEth2 the arrival
// interface a read reports for it.
var (
	eth2   = upInterface(4, "eth2", "192.0.2.1/24", "198.51.100.1/24")
	onEth2 = &net.Interface{Index: 4}
)

// question returns a question for typ at name, class IN.
func question(name string, typ dnsmessage.Type) dnsmessage.Question {
	return dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}
}

// queryOf returns an mDNS query with ID id, no flag set, that asks
// questions.
func queryOf(t testing.TB, id uint16, questions ...dnsmessage.Question) []byte {
	t.Helper()
	return packMessage(t, dnsmessage.Message{Header: dnsmessage.Header{ID: id}, Questions: questions})
}

// ptrQuery returns the query a browse sends: ID 0 and one question for the
// PTR records of _plexd-uplink._tcp.local.
func ptrQuery(t testing.TB) []byte {
	t.Helper()
	return queryOf(t, 0, question(mdnsService, dnsmessage.TypePTR))
}

// unpackReply returns the message b holds, failing the test when it does
// not parse.
func unpackReply(t *testing.T, b []byte) dnsmessage.Message {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil {
		t.Fatalf("reply %x does not parse: %v", b, err)
	}
	return m
}

// rrString describes r as "<name> <TTL> <class> <type> <data>".
func rrString(r dnsmessage.Resource) string {
	var data string
	switch b := r.Body.(type) {
	case *dnsmessage.PTRResource:
		data = b.PTR.String()
	case *dnsmessage.SRVResource:
		data = fmt.Sprintf("%d %d %d %s", b.Priority, b.Weight, b.Port, b.Target)
	case *dnsmessage.TXTResource:
		data = fmt.Sprintf("%q", b.TXT)
	case *dnsmessage.AResource:
		data = netip.AddrFrom4(b.A).String()
	case *dnsmessage.AAAAResource:
		data = netip.AddrFrom16(b.AAAA).String()
	default:
		data = fmt.Sprintf("%v", b)
	}
	return fmt.Sprintf("%s %d %v %s %s", r.Header.Name, r.Header.TTL, r.Header.Class, typeName(r.Header.Type), data)
}

// rrStrings describes each record of rs as rrString does.
func rrStrings(rs []dnsmessage.Resource) []string {
	var out []string
	for _, r := range rs {
		out = append(out, rrString(r))
	}
	return out
}

// serviceRRs returns testService's records of the kinds named, "PTR",
// "SRV", "TXT", "A" and "AAAA", with ttl, as rrString describes them.
func serviceRRs(ttl int, kinds ...string) []string {
	records := map[string]string{
		"PTR":  fmt.Sprintf("%s %d ClassINET PTR %s", mdnsService, ttl, svcInstance),
		"SRV":  fmt.Sprintf("%s %d ClassINET SRV 100 0 8443 %s", svcInstance, ttl, svcHost),
		"TXT":  fmt.Sprintf(`%s %d ClassINET TXT ["id=%s" "fp=%s" "cp=api.example.com:443"]`, svcInstance, ttl, testID, testFP),
		"A":    fmt.Sprintf("%s %d ClassINET A 192.0.2.7", svcHost, ttl),
		"AAAA": fmt.Sprintf("%s %d ClassINET AAAA 2001:db8:2::7", svcHost, ttl),
	}
	var out []string
	for _, k := range kinds {
		out = append(out, records[k])
	}
	return out
}

// checkSection fails the test unless the records of a reply's section
// what, as rrString describes them, are want, in order.
func checkSection(t *testing.T, what string, got []dnsmessage.Resource, want []string) {
	t.Helper()
	if g := rrStrings(got); !slices.Equal(g, want) {
		t.Errorf("%s =\n%s\nwant\n%s", what, strings.Join(g, "\n"), strings.Join(want, "\n"))
	}
}

func TestAnswer_PTRQuery(t *testing.T) {
	svc := testService()
	unicastBit := question(mdnsService, dnsmessage.TypePTR)
	unicastBit.Class |= mdnsUnicastResponse
	for name, query := range map[string][]byte{
		"unicast-response bit clear": ptrQuery(t),
		"unicast-response bit set":   queryOf(t, 0, unicastBit),
		"service name in upper case": queryOf(t, 0, question(strings.ToUpper(mdnsService), dnsmessage.TypePTR)),
	} {
		t.Run(name, func(t *testing.T) {
			m := unpackReply(t, answer(query, svc, svc.Addresses, false))
			if m.Header != (dnsmessage.Header{Response: true, Authoritative: true}) {
				t.Errorf("header = %+v, want ID 0 with QR and AA set", m.Header)
			}
			if len(m.Questions) != 0 || len(m.Authorities) != 0 {
				t.Errorf("questions %+v, authorities %+v, want none", m.Questions, m.Authorities)
			}
			checkSection(t, "answers", m.Answers, serviceRRs(120, "PTR"))
			checkSection(t, "additionals", m.Additionals, serviceRRs(120, "SRV", "TXT", "A", "AAAA"))
		})
	}

	t.Run("no control-plane hint", func(t *testing.T) {
		svc := testService()
		svc.ControlPlane = ""
		m := unpackReply(t, answer(ptrQuery(t), svc, svc.Addresses, false))
		want := fmt.Sprintf(`%s 120 ClassINET TXT ["id=%s" "fp=%s"]`, svcInstance, testID, testFP)
		if got := rrStrings(m.Additionals); len(got) != 4 || got[1] != want {
			t.Errorf("additionals = %q, want the TXT record %s", got, want)
		}
	})
}

func TestAnswer_InstanceAndHostQueries(t *testing.T) {
	svc := testService()
	mixedInstance := strings.ToUpper(testID) + "._PLEXD-Uplink._TCP.Local."
	unicastA := question(svcHost, dnsmessage.TypeA)
	unicastA.Class |= mdnsUnicastResponse
	tests := []struct {
		name            string
		questions       []dnsmessage.Question
		wantAnswers     []string
		wantAdditionals []string
	}{
		{
			name:            "SRV of the instance in mixed case",
			questions:       []dnsmessage.Question{question(mixedInstance, dnsmessage.TypeSRV)},
			wantAnswers:     serviceRRs(120, "SRV"),
			wantAdditionals: serviceRRs(120, "A", "AAAA"),
		},
		{
			name:            "TXT of the instance",
			questions:       []dnsmessage.Question{question(svcInstance, dnsmessage.TypeTXT)},
			wantAnswers:     serviceRRs(120, "TXT"),
			wantAdditionals: serviceRRs(120, "A", "AAAA"),
		},
		{
			name:            "ANY of the instance",
			questions:       []dnsmessage.Question{question(svcInstance, dnsmessage.TypeALL)},
			wantAnswers:     serviceRRs(120, "SRV", "TXT"),
			wantAdditionals: serviceRRs(120, "A", "AAAA"),
		},
		{
			name:        "A of the host",
			questions:   []dnsmessage.Question{question(svcHost, dnsmessage.TypeA)},
			wantAnswers: serviceRRs(120, "A"),
		},
		{
			name:        "AAAA of the host in upper case",
			questions:   []dnsmessage.Question{question(strings.ToUpper(svcHost), dnsmessage.TypeAAAA)},
			wantAnswers: serviceRRs(120, "AAAA"),
		},
		{
			name:        "ANY of the host",
			questions:   []dnsmessage.Question{question(svcHost, dnsmessage.TypeALL)},
			wantAnswers: serviceRRs(120, "A", "AAAA"),
		},
		{
			name:        "A with the unicast-response bit",
			questions:   []dnsmessage.Question{unicastA},
			wantAnswers: serviceRRs(120, "A"),
		},
		{
			name:            "PTR and SRV: the SRV once, as an answer",
			questions:       []dnsmessage.Question{question(mdnsService, dnsmessage.TypePTR), question(svcInstance, dnsmessage.TypeSRV)},
			wantAnswers:     serviceRRs(120, "PTR", "SRV"),
			wantAdditionals: serviceRRs(120, "TXT", "A", "AAAA"),
		},
		{
			name:        "A and ANY of the host: each record once",
			questions:   []dnsmessage.Question{question(svcHost, dnsmessage.TypeA), question(svcHost, dnsmessage.TypeALL), question(svcHost, dnsmessage.TypeA)},
			wantAnswers: serviceRRs(120, "A", "AAAA"),
		},
		{
			name:        "another service and the host",
			questions:   []dnsmessage.Question{question("_http._tcp.local.", dnsmessage.TypePTR), question(svcHost, dnsmessage.TypeA)},
			wantAnswers: serviceRRs(120, "A"),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := unpackReply(t, answer(queryOf(t, 0, tc.questions...), svc, svc.Addresses, false))
			if m.Header != (dnsmessage.Header{Response: true, Authoritative: true}) || len(m.Questions) != 0 {
				t.Errorf("header = %+v with questions %+v, want ID 0 with QR and AA set and no question", m.Header, m.Questions)
			}
			checkSection(t, "answers", m.Answers, tc.wantAnswers)
			checkSection(t, "additionals", m.Additionals, tc.wantAdditionals)
		})
	}
}

func TestAnswer_Addresses(t *testing.T) {
	svc := testService()
	addrs := []netip.Addr{
		netip.MustParseAddr("::ffff:192.0.2.7"),
		netip.MustParseAddr("192.0.2.7"),
		netip.MustParseAddr("2001:db8:2::7%eth0"),
		{},
		netip.MustParseAddr("2001:db8:2::7"),
	}
	m := unpackReply(t, answer(queryOf(t, 0, question(svcHost, dnsmessage.TypeALL)), svc, addrs, false))
	checkSection(t, "answers", m.Answers, serviceRRs(120, "A", "AAAA"))
}

func TestAnswer_ReturnsNil(t *testing.T) {
	svc := testService()
	ptr := ptrQuery(t)
	chaos := question(svcHost, dnsmessage.TypeA)
	chaos.Class = dnsmessage.ClassCHAOS
	tests := []struct {
		name  string
		query []byte
		svc   func(*Service)
		addrs []netip.Addr
	}{
		{name: "another service", query: queryOf(t, 0, question("_http._tcp.local.", dnsmessage.TypePTR))},
		{name: "another instance", query: queryOf(t, 0, question(testID2+"."+mdnsService, dnsmessage.TypeSRV))},
		{name: "another host", query: queryOf(t, 0, question(testID2+".local.", dnsmessage.TypeA))},
		{name: "PTR of the instance", query: queryOf(t, 0, question(svcInstance, dnsmessage.TypePTR))},
		{name: "SRV of the service", query: queryOf(t, 0, question(mdnsService, dnsmessage.TypeSRV))},
		{name: "class CHAOS", query: queryOf(t, 0, chaos)},
		{name: "AAAA without an IPv6 address", query: queryOf(t, 0, question(svcHost, dnsmessage.TypeAAAA)), addrs: []netip.Addr{netip.MustParseAddr("192.0.2.7")}},
		{name: "response", query: packMessage(t, dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{question(mdnsService, dnsmessage.TypePTR)}})},
		{name: "opcode 1", query: packMessage(t, dnsmessage.Message{Header: dnsmessage.Header{OpCode: 1}, Questions: []dnsmessage.Question{question(mdnsService, dnsmessage.TypePTR)}})},
		{name: "no question", query: queryOf(t, 0)},
		{name: "empty slice", query: []byte{}},
		{name: "nil slice"},
		{name: "bytes that do not parse", query: []byte("not a DNS message")},
		{name: "query cut short", query: ptr[:len(ptr)-2]},
		{name: "empty addrs", query: ptr, addrs: []netip.Addr{}},
		{name: "node id not a UUID", query: ptr, svc: func(s *Service) { s.NodeID = "uplink-a" }},
		{name: "port 0", query: ptr, svc: func(s *Service) { s.Port = 0 }},
		{name: "port 65536", query: ptr, svc: func(s *Service) { s.Port = 65536 }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := svc
			if tc.svc != nil {
				tc.svc(&s)
			}
			addrs := s.Addresses
			if tc.addrs != nil {
				addrs = tc.addrs
			}
			if reply := answer(tc.query, s, addrs, false); reply != nil {
				t.Errorf("answer = %x, want nil", reply)
			}
			if reply := answer(tc.query, s, addrs, true); reply != nil {
				t.Errorf("legacy answer = %x, want nil", reply)
			}
		})
	}
}

func TestAnswer_Legacy(t *testing.T) {
	svc := testService()
	q := question(mdnsService, dnsmessage.TypePTR)
	m := unpackReply(t, answer(queryOf(t, 0x1234, q), svc, svc.Addresses, true))
	if m.Header != (dnsmessage.Header{ID: 0x1234, Response: true, Authoritative: true}) {
		t.Errorf("header = %+v, want ID 0x1234 with QR and AA set", m.Header)
	}
	if len(m.Questions) != 1 || m.Questions[0] != q {
		t.Errorf("questions = %+v, want the query's %+v", m.Questions, q)
	}
	checkSection(t, "answers", m.Answers, serviceRRs(10, "PTR"))
	checkSection(t, "additionals", m.Additionals, serviceRRs(10, "SRV", "TXT", "A", "AAAA"))
}

func TestLinkAddresses(t *testing.T) {
	parse := func(ss ...string) []netip.Addr {
		var out []netip.Addr
		for _, s := range ss {
			out = append(out, netip.MustParseAddr(s))
		}
		return out
	}
	prefixes := func(ss ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	tests := []struct {
		name     string
		addrs    []netip.Addr
		prefixes []netip.Prefix
		want     []netip.Addr
	}{
		{name: "one in a prefix", addrs: parse("192.0.2.7", "203.0.113.7"), prefixes: prefixes("192.0.2.1/24", "198.51.100.1/24"), want: parse("192.0.2.7")},
		{name: "both families on the link", addrs: parse("192.0.2.7", "2001:db8:2::7", "2001:db8:9::7"), prefixes: eth0.prefixes, want: parse("192.0.2.7", "2001:db8:2::7")},
		{name: "none in a prefix", addrs: parse("192.0.2.7", "203.0.113.7"), prefixes: prefixes("10.0.0.1/8"), want: parse("192.0.2.7", "203.0.113.7")},
		{name: "no interface reported", addrs: parse("192.0.2.7", "203.0.113.7"), want: parse("192.0.2.7", "203.0.113.7")},
		{name: "mapped and zoned", addrs: parse("::ffff:192.0.2.7", "fe80::7%eth0", "203.0.113.7"), prefixes: prefixes("192.0.2.1/24", "fe80::1/64"), want: parse("::ffff:192.0.2.7", "fe80::7%eth0")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := linkAddresses(tc.addrs, tc.prefixes); !slices.Equal(got, tc.want) {
				t.Errorf("linkAddresses = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestReplyAddress(t *testing.T) {
	tests := []struct {
		src     string
		arrival *net.Interface
		want    string
	}{
		{src: "192.0.2.9:40000", arrival: onEth0, want: "192.0.2.9:40000"},
		{src: "[fe80::9]:40000", arrival: onEth2, want: "[fe80::9%4]:40000"},
		{src: "[fe80::9%eth9]:40000", arrival: onEth2, want: "[fe80::9%4]:40000"},
		{src: "[fe80::9%eth9]:40000", want: "[fe80::9%eth9]:40000"},
		{src: "[2001:db8:2::9]:40000", arrival: onEth0, want: "[2001:db8:2::9]:40000"},
	}
	for _, tc := range tests {
		if got := replyAddress(netip.MustParseAddrPort(tc.src), tc.arrival); got.String() != tc.want {
			t.Errorf("replyAddress(%s, %v) = %s, want %s", tc.src, tc.arrival, got, tc.want)
		}
	}
}

// fakeClock is a clock that moves only when the test advances it.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

// Now returns the clock's time.
func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// advance moves the clock on by d.
func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// responderRig is a Responder whose mesh interface is plexd0, on the fake
// interfaces and sockets of a test, with a fake clock and its lines
// captured.
type responderRig struct {
	r     *Responder
	link  *fakeLink
	logs  *logCapture
	clock *fakeClock
}

// newResponderRig returns a responderRig on ifaces. Its Announce(nil) runs
// when the test ends.
func newResponderRig(t *testing.T, ifaces ...fakeInterface) *responderRig {
	t.Helper()
	setInterfaces(t, ifaces...)
	rig := &responderRig{link: newFakeLink(t), logs: &logCapture{}, clock: &fakeClock{now: time.Unix(1_700_000_000, 0)}}
	rig.r = NewResponder(ResponderConfig{MeshInterface: "plexd0", Logger: slog.New(rig.logs)})
	rig.r.now = rig.clock.Now
	t.Cleanup(func() { rig.r.Announce(nil) })
	return rig
}

// announce announces svc and returns the responder's udp4 and udp6
// sockets, failing the test unless it opened both on port 5353.
func (rig *responderRig) announce(t *testing.T, svc Service) (c4, c6 *fakeConn) {
	t.Helper()
	rig.r.Announce(&svc)
	c4, c6 = rig.link.socket(t, "udp4"), rig.link.socket(t, "udp6")
	for _, c := range []*fakeConn{c4, c6} {
		if c.port != mdnsPort || c.isClosed() {
			t.Fatalf("%s socket on port %d, closed %v, want an open one on 5353", c.network, c.port, c.isClosed())
		}
	}
	return c4, c6
}

// checkOnlyStarted fails the test unless the rig logged one line, Info
// "uplink: answering mDNS queries".
func (rig *responderRig) checkOnlyStarted(t *testing.T) {
	t.Helper()
	lines := rig.logs.lines()
	if len(lines) != 1 || lines[0].msg != "uplink: answering mDNS queries" {
		t.Errorf("lines = %+v, want the start line alone", lines)
	}
}

// sentinelQuery returns the legacy query responses ends with: an A
// question for testService's host.
func sentinelQuery(t testing.TB) []byte {
	t.Helper()
	return queryOf(t, 0x5e17, question(svcHost, dnsmessage.TypeA))
}

// responses delivers ds at c, then sentinelQuery from an on-link source on
// port 40001 without an arrival interface, and returns the datagrams c
// sent between the two: what ds drew from the responder. It waits for the
// sentinel's reply as waitSent does. The responder reads c's datagrams in
// order, so it has handled all of ds once that reply left.
func responses(t *testing.T, c *fakeConn, ds ...fakeDatagram) []fakeDatagram {
	t.Helper()
	sentinel := netip.MustParseAddrPort("192.0.2.9:40001")
	if c.network == "udp6" {
		sentinel = netip.MustParseAddrPort("[fe80::9]:40001")
	}
	n := len(c.sentDatagrams())
	c.deliver(append(slices.Clone(ds), fakeDatagram{data: sentinelQuery(t), peer: sentinel})...)
	for k := n + 1; ; k++ {
		sent := c.waitSent(t, k)
		if last := sent[k-1]; last.peer == sentinel && last.ifi == nil {
			return sent[n : k-1]
		}
	}
}

// sentStrings describes each datagram of ds by where it went: "<group> out
// <interface>" for a multicast answer and "<address>" for a unicast reply.
func sentStrings(ds []fakeDatagram) []string {
	var out []string
	for _, d := range ds {
		if d.ifi != nil {
			out = append(out, d.peer.String()+" out "+d.ifi.Name)
			continue
		}
		out = append(out, d.peer.String())
	}
	return out
}

// checkSent fails the test unless the datagrams ds went where want says,
// as sentStrings describes them.
func checkSent(t *testing.T, ds []fakeDatagram, want ...string) {
	t.Helper()
	if got := sentStrings(ds); !slices.Equal(got, want) {
		t.Errorf("sent %q, want %q", got, want)
	}
}

// from returns a datagram of data from src, an address and port, that
// arrived on arrival.
func from(data []byte, src string, arrival *net.Interface) fakeDatagram {
	return fakeDatagram{data: data, peer: netip.MustParseAddrPort(src), ifi: arrival}
}

// The destinations of multicast answers, as sentStrings names them.
const (
	group4 = "224.0.0.251:5353"
	group6 = "[ff02::fb]:5353"
)

func TestResponder_Starts(t *testing.T) {
	plexd0 := upInterface(6, "plexd0", "100.64.0.1/10")
	rig := newResponderRig(t, eth0, plexd0, eth1)
	svc := testService()
	c4, c6 := rig.announce(t, svc)

	if n := len(rig.link.sockets()); n != 2 {
		t.Errorf("sockets opened = %d, want 2", n)
	}
	for _, c := range []*fakeConn{c4, c6} {
		if got := c.joinedNames(); !slices.Equal(got, []string{"eth0", "eth1"}) {
			t.Errorf("%s joined %q, want eth0 and eth1", c.network, got)
		}
	}
	lines := rig.logs.lines()
	want := map[string]string{"port": "8443", "fingerprint": testFP}
	if len(lines) != 1 || lines[0].level != slog.LevelInfo || lines[0].msg != "uplink: answering mDNS queries" || !maps.Equal(lines[0].attrs, want) {
		t.Errorf("lines = %+v, want Info %q with %v", lines, "uplink: answering mDNS queries", want)
	}

	query := ptrQuery(t)
	sent := responses(t, c4, from(query, "192.0.2.9:5353", onEth0))
	checkSent(t, sent, group4+" out eth0")
	if len(sent) == 1 && !bytes.Equal(sent[0].data, answer(query, svc, svc.Addresses, false)) {
		t.Errorf("udp4 sent %x, want answer's reply to the PTR query", sent[0].data)
	}
	sent = responses(t, c6, from(query, "[fe80::9]:5353", onEth0))
	checkSent(t, sent, group6+" out eth0")
	if len(sent) == 1 && !bytes.Equal(sent[0].data, answer(query, svc, svc.Addresses, false)) {
		t.Errorf("udp6 sent %x, want answer's reply to the PTR query", sent[0].data)
	}
	rig.checkOnlyStarted(t)
}

func TestResponder_ArrivalInterfaceAddresses(t *testing.T) {
	rig := newResponderRig(t, eth2)
	svc := testService()
	svc.Addresses = []netip.Addr{netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("203.0.113.7")}
	c4, _ := rig.announce(t, svc)
	query := queryOf(t, 0, question(svcHost, dnsmessage.TypeA))

	sent := responses(t, c4, from(query, "192.0.2.9:5353", onEth2))
	checkSent(t, sent, group4+" out eth2")
	if len(sent) == 1 {
		checkSection(t, "answers on eth2", unpackReply(t, sent[0].data).Answers, []string{svcHost + " 120 ClassINET A 192.0.2.7"})
	}

	rig.clock.advance(time.Second)
	sent = responses(t, c4, from(query, "192.0.2.9:5353", nil))
	checkSent(t, sent, group4+" out eth2")
	if len(sent) == 1 {
		checkSection(t, "answers without an interface", unpackReply(t, sent[0].data).Answers, []string{
			svcHost + " 120 ClassINET A 192.0.2.7",
			svcHost + " 120 ClassINET A 203.0.113.7",
		})
	}
	rig.checkOnlyStarted(t)
}

func TestResponder_SourceCheck(t *testing.T) {
	legacyPTR := queryOf(t, 0x4242, question(mdnsService, dnsmessage.TypePTR))
	ptr := ptrQuery(t)
	padded := func(n int) []byte { return append(slices.Clone(ptr), make([]byte, n-len(ptr))...) }
	response := mdnsResponse(t, []dnsmessage.Resource{uplinkB.ptr()}, nil)
	tests := []struct {
		name    string
		network string
		data    []byte
		from    string
		arrival *net.Interface
		// want is where the answer goes, as sentStrings names it, or
		// empty when nothing is sent.
		want string
	}{
		{name: "off-link source from port 5353", network: "udp4", from: "203.0.113.9:5353", arrival: onEth2},
		{name: "off-link source from port 40000", network: "udp4", from: "203.0.113.9:40000", arrival: onEth2},
		{name: "on-link source from port 40000", network: "udp4", data: legacyPTR, from: "192.0.2.9:40000", arrival: onEth2, want: "192.0.2.9:40000"},
		{name: "on-link source from port 5353", network: "udp4", from: "198.51.100.9:5353", arrival: onEth2, want: group4 + " out eth2"},
		{name: "IPv6 link-local source from port 5353", network: "udp6", from: "[fe80::9]:5353", arrival: onEth2, want: group6 + " out eth2"},
		{name: "IPv6 link-local source from port 40000", network: "udp6", data: legacyPTR, from: "[fe80::9]:40000", arrival: onEth2, want: "[fe80::9%4]:40000"},
		{name: "IPv6 global source off the link", network: "udp6", from: "[2001:db8:2::9]:5353", arrival: onEth2},
		{name: "interface outside the snapshot", network: "udp4", from: "192.0.2.9:5353", arrival: &net.Interface{Index: 99}},
		{name: "no interface reported, off-link source", network: "udp4", from: "203.0.113.9:5353"},
		{name: "datagram of 9000 bytes", network: "udp4", data: padded(maxMDNSDatagram), from: "192.0.2.9:5353", arrival: onEth2, want: group4 + " out eth2"},
		{name: "datagram over 9000 bytes", network: "udp4", data: padded(maxMDNSDatagram + 1), from: "192.0.2.9:5353", arrival: onEth2},
		{name: "bytes that do not parse", network: "udp4", data: []byte("not a DNS message"), from: "192.0.2.9:5353", arrival: onEth2},
		{name: "response", network: "udp4", data: response, from: "192.0.2.9:5353", arrival: onEth2},
		{name: "question for another service", network: "udp4", data: queryOf(t, 0, question("_http._tcp.local.", dnsmessage.TypePTR)), from: "192.0.2.9:5353", arrival: onEth2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rig := newResponderRig(t, eth2)
			svc := testService()
			svc.Addresses = []netip.Addr{netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("203.0.113.7")}
			rig.announce(t, svc)
			c := rig.link.socket(t, tc.network)
			data := tc.data
			if data == nil {
				data = ptr
			}

			sent := responses(t, c, from(data, tc.from, tc.arrival))
			if tc.want == "" {
				checkSent(t, sent)
			} else {
				checkSent(t, sent, tc.want)
			}
			if len(sent) == 1 && sent[0].ifi == nil {
				// A legacy reply carries the query's ID and question, and
				// TTL 10.
				m := unpackReply(t, sent[0].data)
				if m.ID != 0x4242 || len(m.Questions) != 1 || m.Questions[0] != question(mdnsService, dnsmessage.TypePTR) {
					t.Errorf("legacy reply ID %#x with questions %+v, want the query's", m.ID, m.Questions)
				}
				for _, r := range slices.Concat(m.Answers, m.Additionals) {
					if r.Header.TTL != 10 {
						t.Errorf("legacy reply record %s, want TTL 10", rrString(r))
					}
				}
			}
			rig.checkOnlyStarted(t)
		})
	}
}

func TestResponder_LimitsMulticastAnswers(t *testing.T) {
	rig := newResponderRig(t, eth0, eth1)
	c4, c6 := rig.announce(t, testService())
	query := ptrQuery(t)
	multicast := from(query, "192.0.2.9:5353", onEth0)
	legacy := from(query, "192.0.2.9:40000", onEth0)

	sent := responses(t, c4, multicast, multicast, legacy, legacy)
	checkSent(t, sent, group4+" out eth0", "192.0.2.9:40000", "192.0.2.9:40000")

	// Within the same second another interface and the other family each
	// get their answer.
	checkSent(t, responses(t, c4, from(query, "198.51.100.9:5353", onEth1)), group4+" out eth1")
	checkSent(t, responses(t, c6, from(query, "[fe80::9]:5353", onEth0)), group6+" out eth0")

	rig.clock.advance(999 * time.Millisecond)
	checkSent(t, responses(t, c4, multicast, legacy), "192.0.2.9:40000")

	rig.clock.advance(time.Millisecond)
	checkSent(t, responses(t, c4, multicast, multicast), group4+" out eth0")
	rig.checkOnlyStarted(t)
}

func TestResponder_AnswerInterfaces(t *testing.T) {
	query := ptrQuery(t)

	t.Run("every eligible interface, or the arrival interface", func(t *testing.T) {
		rig := newResponderRig(t, eth0, eth1)
		c4, c6 := rig.announce(t, testService())

		checkSent(t, responses(t, c4, from(query, "192.0.2.9:5353", nil)), group4+" out eth0", group4+" out eth1")
		checkSent(t, responses(t, c6, from(query, "[fe80::9]:5353", nil)), group6+" out eth0", group6+" out eth1")

		rig.clock.advance(time.Second)
		checkSent(t, responses(t, c4, from(query, "198.51.100.9:5353", onEth1)), group4+" out eth1")
		checkSent(t, responses(t, c6, from(query, "[fe80::9]:5353", onEth0)), group6+" out eth0")
		rig.checkOnlyStarted(t)
	})

	t.Run("an interface whose join failed", func(t *testing.T) {
		rig := newResponderRig(t, eth0, eth1)
		rig.link.joinErr = func(network string, ifi *net.Interface) error {
			if network == "udp4" && ifi.Name == "eth1" {
				return errors.New("join refused")
			}
			return nil
		}
		c4, c6 := rig.announce(t, testService())
		if got := c4.joinedNames(); !slices.Equal(got, []string{"eth0"}) {
			t.Errorf("udp4 joined %q, want eth0", got)
		}
		if got := c6.joinedNames(); !slices.Equal(got, []string{"eth0", "eth1"}) {
			t.Errorf("udp6 joined %q, want eth0 and eth1", got)
		}

		checkSent(t, responses(t, c4, from(query, "192.0.2.9:5353", nil)), group4+" out eth0")
		rig.clock.advance(time.Second)
		checkSent(t, responses(t, c4, from(query, "198.51.100.9:5353", onEth1)))
		checkSent(t, responses(t, c6, from(query, "[fe80::9]:5353", onEth1)), group6+" out eth1")
		rig.checkOnlyStarted(t)
	})
}

func TestResponder_Update(t *testing.T) {
	rig := newResponderRig(t, eth0)
	svc := testService()
	c4, c6 := rig.announce(t, svc)
	// The responder keeps its own copy of the service.
	svc.Addresses[0] = netip.MustParseAddr("192.0.2.99")
	legacyA := queryOf(t, 0x0a0a, question(svcHost, dnsmessage.TypeA))
	legacySRV := queryOf(t, 0x0b0b, question(svcInstance, dnsmessage.TypeSRV))

	sent := responses(t, c4, from(legacyA, "192.0.2.9:40000", onEth0))
	checkSent(t, sent, "192.0.2.9:40000")
	if len(sent) == 1 {
		checkSection(t, "answers", unpackReply(t, sent[0].data).Answers, serviceRRs(10, "A"))
	}

	// eth1 comes up and the listener moves to port 9443.
	setInterfaces(t, eth0, eth1)
	moved := testService()
	moved.Port = 9443
	rig.r.Announce(&moved)
	if n := len(rig.link.sockets()); n != 2 {
		t.Errorf("sockets opened = %d, want the first 2 alone", n)
	}
	for _, c := range []*fakeConn{c4, c6} {
		if got := c.joinedNames(); !slices.Equal(got, []string{"eth0", "eth1"}) {
			t.Errorf("%s joined %q, want eth0 once and then eth1", c.network, got)
		}
	}
	srvPort := func(sent []fakeDatagram) int {
		t.Helper()
		if len(sent) != 1 {
			t.Fatalf("sent %q, want one reply", sentStrings(sent))
		}
		for _, r := range unpackReply(t, sent[0].data).Answers {
			if srv, ok := r.Body.(*dnsmessage.SRVResource); ok {
				return int(srv.Port)
			}
		}
		t.Fatalf("reply without an SRV record")
		return 0
	}
	if port := srvPort(responses(t, c4, from(legacySRV, "198.51.100.9:40000", onEth1))); port != 9443 {
		t.Errorf("SRV port on eth1 = %d, want 9443", port)
	}

	// When the interfaces cannot be listed the snapshot stays.
	oldList := listInterfaces
	t.Cleanup(func() { listInterfaces = oldList })
	listInterfaces = func() ([]net.Interface, error) { return nil, errors.New("interfaces not listed") }
	moved.Port = 10443
	rig.r.Announce(&moved)
	if port := srvPort(responses(t, c4, from(legacySRV, "198.51.100.9:40000", onEth1))); port != 10443 {
		t.Errorf("SRV port on eth1 = %d, want 10443", port)
	}
	rig.checkOnlyStarted(t)
}

func TestResponder_CannotListen(t *testing.T) {
	err4 := errors.New("udp4 port 5353 refused")
	err6 := errors.New("udp6 port 5353 refused")

	t.Run("neither family", func(t *testing.T) {
		rig := newResponderRig(t, eth0)
		refuse := true
		rig.link.openErr = func(network string, _ int) error {
			if !refuse {
				return nil
			}
			if network == "udp4" {
				return err4
			}
			return err6
		}
		svc := testService()
		rig.r.Announce(&svc)
		rig.r.Announce(&svc)
		warns := rig.logs.find("uplink: mDNS responder cannot listen")
		want := map[string]string{"error": errors.Join(err4, err6).Error()}
		if len(warns) != 1 || warns[0].level != slog.LevelWarn || !maps.Equal(warns[0].attrs, want) {
			t.Fatalf("lines = %+v, want one Warn %q with %v", rig.logs.lines(), "uplink: mDNS responder cannot listen", want)
		}
		if n := len(rig.link.sockets()); n != 0 {
			t.Errorf("sockets opened = %d, want none", n)
		}
		if n := len(rig.logs.lines()); n != 1 {
			t.Errorf("lines = %+v, want the Warn alone", rig.logs.lines())
		}

		refuse = false
		c4, _ := rig.announce(t, svc)
		if n := len(rig.logs.find("uplink: answering mDNS queries")); n != 1 {
			t.Errorf("start lines = %d, want 1", n)
		}
		checkSent(t, responses(t, c4, from(ptrQuery(t), "192.0.2.9:5353", onEth0)), group4+" out eth0")

		// Once it bound, the next failure warns again.
		rig.r.Announce(nil)
		refuse = true
		rig.r.Announce(&svc)
		if n := len(rig.logs.find("uplink: mDNS responder cannot listen")); n != 2 {
			t.Errorf("Warn lines = %d, want 2", n)
		}
	})

	t.Run("one family", func(t *testing.T) {
		rig := newResponderRig(t, eth0)
		rig.link.openErr = func(network string, _ int) error {
			if network == "udp6" {
				return err6
			}
			return nil
		}
		svc := testService()
		rig.r.Announce(&svc)
		if n := len(rig.link.sockets()); n != 1 {
			t.Fatalf("sockets opened = %d, want the udp4 one", n)
		}
		lines := rig.logs.lines()
		want := map[string]string{"family": "udp6", "error": err6.Error()}
		if len(lines) != 2 || lines[0].level != slog.LevelDebug || lines[0].msg != "uplink: mDNS responder family not used" || !maps.Equal(lines[0].attrs, want) || lines[1].msg != "uplink: answering mDNS queries" {
			t.Errorf("lines = %+v, want Debug %q with %v and the start line", lines, "uplink: mDNS responder family not used", want)
		}
		checkSent(t, responses(t, rig.link.socket(t, "udp4"), from(ptrQuery(t), "192.0.2.9:5353", onEth0)), group4+" out eth0")
	})

	t.Run("interfaces not listed", func(t *testing.T) {
		link := newFakeLink(t)
		logs := &logCapture{}
		r := NewResponder(ResponderConfig{MeshInterface: "plexd0", Logger: slog.New(logs)})
		svc := testService()
		// TestMain's listInterfaces fails.
		r.Announce(&svc)
		r.Announce(&svc)
		warns := logs.find("uplink: mDNS responder cannot listen")
		want := map[string]string{"error": errNoHostInTests.Error()}
		if len(warns) != 1 || warns[0].level != slog.LevelWarn || !maps.Equal(warns[0].attrs, want) || len(logs.lines()) != 1 {
			t.Errorf("lines = %+v, want one Warn with %v", logs.lines(), want)
		}
		if n := len(link.sockets()); n != 0 {
			t.Errorf("sockets opened = %d, want none", n)
		}
		r.Announce(nil)
	})
}

func TestResponder_AnnounceNil(t *testing.T) {
	rig := newResponderRig(t, eth0)
	ignore := goleak.IgnoreCurrent()
	c4, c6 := rig.announce(t, testService())
	checkSent(t, responses(t, c4, from(ptrQuery(t), "192.0.2.9:5353", onEth0)), group4+" out eth0")
	checkSent(t, responses(t, c6, from(ptrQuery(t), "[fe80::9]:5353", onEth0)), group6+" out eth0")

	rig.r.Announce(nil)
	rig.link.checkAllClosed(t)
	goleak.VerifyNone(t, ignore)
	stops := rig.logs.find("uplink: no longer answering mDNS queries")
	if len(stops) != 1 || stops[0].level != slog.LevelInfo || len(stops[0].attrs) != 0 {
		t.Errorf("lines = %+v, want one Info %q", rig.logs.lines(), "uplink: no longer answering mDNS queries")
	}

	rig.r.Announce(nil)
	if n := len(rig.logs.lines()); n != 2 {
		t.Errorf("lines = %+v, want the start and the stop alone", rig.logs.lines())
	}

	// A responder that never ran, with no logger, stops without a word.
	r := NewResponder(ResponderConfig{})
	r.Announce(nil)
	r.Announce(nil)
	svc := testService()
	r.Announce(&svc)
	if n := len(rig.link.sockets()); n != 4 {
		t.Errorf("sockets opened = %d, want 4", n)
	}
	r.Announce(nil)
	rig.link.checkAllClosed(t)
	goleak.VerifyNone(t, ignore)
}

// answerSeeds are FuzzAnswer's seeds: the browse's query, queries that ask
// for every record in several questions, a response, a query cut short, a
// name whose compression pointer points at itself, counts far beyond the
// message, and nothing.
func answerSeeds(t testing.TB) [][]byte {
	t.Helper()
	ptr := ptrQuery(t)
	header := func(flags byte, qd uint16) []byte {
		return []byte{0, 7, flags, 0, byte(qd >> 8), byte(qd), 0, 0, 0, 0, 0, 0}
	}
	loop := append(header(0, 1), 0xc0, 12, 0, 12, 0, 1)
	return [][]byte{
		ptr,
		queryOf(t, 0x1234, question(strings.ToUpper(svcInstance), dnsmessage.TypeSRV), question(svcHost, dnsmessage.TypeALL)),
		queryOf(t, 7, question(mdnsService, dnsmessage.TypePTR), question(svcInstance, dnsmessage.TypeALL), question(svcHost, dnsmessage.TypeAAAA), question(svcHost, dnsmessage.TypeA)),
		mdnsResponse(t, []dnsmessage.Resource{uplinkA.ptr()}, nil),
		ptr[:len(ptr)-3],
		loop,
		header(0, 0xffff),
		header(0x84, 1),
		{},
	}
}

func FuzzAnswer(f *testing.F) {
	for _, seed := range answerSeeds(f) {
		f.Add(seed, false)
		f.Add(seed, true)
	}
	svc := testService()
	f.Fuzz(func(t *testing.T, query []byte, legacy bool) {
		reply := answer(query, svc, svc.Addresses, legacy)
		if reply == nil {
			return
		}
		var m dnsmessage.Message
		if err := m.Unpack(reply); err != nil {
			t.Fatalf("reply %x does not parse: %v", reply, err)
		}
		ttl, id := 120, uint16(0)
		if legacy {
			// The query parsed, so it holds a header.
			ttl, id = 10, binary.BigEndian.Uint16(query)
		}
		if h := m.Header; h.ID != id || !h.Response || !h.Authoritative || h.OpCode != 0 || h.RCode != 0 || h.Truncated {
			t.Errorf("header = %+v, want ID %d with QR and AA set", h, id)
		}
		if !legacy && len(m.Questions) != 0 {
			t.Errorf("multicast answer carries questions %+v", m.Questions)
		}
		if len(m.Answers) == 0 || len(m.Authorities) != 0 {
			t.Errorf("answers %+v, authorities %+v, want answers alone", m.Answers, m.Authorities)
		}
		records := serviceRRs(ttl, "PTR", "SRV", "TXT", "A", "AAAA")
		seen := map[string]bool{}
		for _, r := range slices.Concat(m.Answers, m.Additionals) {
			s := rrString(r)
			if !slices.Contains(records, s) {
				t.Errorf("record %s is not one of the service's", s)
			}
			if seen[s] {
				t.Errorf("record %s comes twice", s)
			}
			seen[s] = true
		}
	})
}
