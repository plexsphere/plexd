package wireguard

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/policy"
)

// rwNodeX is a mesh node no device rule of the tests names.
var rwNodeX = netip.MustParseAddr("10.255.241.3")

// recordingSink is a policy.ConnSink that records every event and calls then,
// when it is set, for each.
type recordingSink struct {
	then func()

	mu     sync.Mutex
	events []policy.ConnEvent
}

func (s *recordingSink) Event(ev policy.ConnEvent) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
	if s.then != nil {
		s.then()
	}
}

func (s *recordingSink) Lost(int) {}

func (s *recordingSink) take() []policy.ConnEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	events := s.events
	s.events = nil
	return events
}

// drRule returns an allow for proto from src to dst, for tcp and udp to port.
func drRule(proto, src, dst string, port int) policy.FirewallRule {
	return policy.FirewallRule{SrcIP: src, DstIP: dst, Protocol: proto, Port: port, Action: "allow"}
}

// drLogged returns r as a logged rule with tag.
func drLogged(r policy.FirewallRule, tag string) policy.FirewallRule {
	r.LogTag = tag
	return r
}

// judge holds rules as the device rule set of iface.
func (nt *natTest) judge(t *testing.T, iface string, rules ...policy.FirewallRule) {
	t.Helper()
	m, err := policy.NewDeviceMatcher(rules)
	if err != nil {
		t.Fatalf("NewDeviceMatcher: %v", err)
	}
	if !nt.n.setDeviceRules(iface, m, rwPoolPrefix.Masked()) {
		t.Fatalf("setDeviceRules(%s) knows no such device", iface)
	}
}

// host has the host send pkt through iface.
func (nt *natTest) host(t *testing.T, iface string, pkt []byte) {
	t.Helper()
	if pass, _ := nt.n.observe(iface, pkt); !pass {
		t.Fatalf("the host's packet to %s was dropped", iface)
	}
}

// refused fails unless res drops the packet without an answer or an event.
func refused(t *testing.T, res natResult, what string) {
	t.Helper()
	dropped(t, res, what)
	if res.icmp != nil || res.out != nil || res.event != nil {
		t.Errorf("%s: a refused packet produced an answer, a packet or an event", what)
	}
}

// assertDrops fails unless exactly want packets were dropped for reason.
func (nt *natTest) assertDrops(t *testing.T, reason dropReason, want uint64) {
	t.Helper()
	if got := nt.n.dropCount(reason); got != want {
		t.Errorf("%s drops = %d, want %d", reason, got, want)
	}
}

func TestMeshRewriteRules_DeviceRules_EmptySet(t *testing.T) {
	nt := newNATTest(t)
	nt.judge(t, rwAccess)
	want := uint64(0)
	for _, dst := range []netip.Addr{rwNodeN, rwMeshAddr} {
		for _, ttl := range []uint8{64, 1} {
			for name, pkt := range map[string][]byte{
				"udp":  udpPacket(rwDeviceD, dst, 5555, 7001, []byte("query"), withTTL(ttl)),
				"tcp":  tcpPacket(rwDeviceD, dst, 5556, 7001, tcpSYN, withTTL(ttl)),
				"echo": echoPacket(rwDeviceD, dst, icmpEchoRequest, 0x1234, 1, withTTL(ttl)),
			} {
				refused(t, nt.fromAccess(t, pkt), fmt.Sprintf("%s to %s with ttl %d", name, dst, ttl))
				want++
			}
		}
	}
	refused(t, nt.fromAccess(t, udpPacket(rwDeviceD, rwNodeN, 5555, 7001, make([]byte, 1400), withDF())), "a datagram too long for the mesh device")
	want++
	nt.assertDrops(t, dropDeviceRules, want)
	nt.assertDrops(t, dropTTL, 0)
	if len(nt.n.flows) != 0 || len(nt.n.hostFlows) != 0 {
		t.Errorf("%d translated and %d host flows after refused packets, want none", len(nt.n.flows), len(nt.n.hostFlows))
	}

	for _, dst := range []string{"10.255.242.1", "10.255.242.77", "255.255.255.255", "224.0.0.251"} {
		passes(t, nt.fromAccess(t, udpPacket(rwDeviceD, netip.MustParseAddr(dst), 5555, 53, nil)), "a datagram for "+dst)
	}
}

// An interface without a rule set decides every packet as before, also beside
// one that has a set. Each test of the rows a far end's packet meets runs twice
// beside one: with D behind the provider's interface, and with the two names
// swapped, so that D is behind the tunnel's.
func TestMeshRewriteRules_DeviceRules_OtherInterfacesAsBefore(t *testing.T) {
	besideJudged = true
	t.Cleanup(func() { besideJudged = false })
	provider, tunnel := rwAccess, rwTunnel
	for _, names := range [][2]string{{provider, tunnel}, {tunnel, provider}} {
		t.Run(names[0], func(t *testing.T) {
			rwAccess, rwTunnel = names[0], names[1]
			t.Cleanup(func() { rwAccess, rwTunnel = provider, tunnel })
			for name, test := range map[string]func(*testing.T){
				"A1_NoPacketPasses":                TestMeshRewriteRules_A1_NoPacketPasses,
				"A1_PrefixesDoNotPanic":            TestMeshRewriteRules_A1_PrefixesDoNotPanic,
				"A2_ToTheHostPasses":               TestMeshRewriteRules_A2_ToTheHostPasses,
				"A3_RepliesToHostFlowsPass":        TestMeshRewriteRules_A3_RepliesToHostFlowsPass,
				"A4B3_ICMPErrorsOfTranslatedFlows": TestMeshRewriteRules_A4B3_ICMPErrorsOfTranslatedFlows,
				"A5B2_Fragments":                   TestMeshRewriteRules_A5B2_Fragments,
				"A6_UnsupportedProtocolsDrop":      TestMeshRewriteRules_A6_UnsupportedProtocolsDrop,
				"A6_CutShortHeadersDrop":           TestMeshRewriteRules_A6_CutShortHeadersDrop,
				"A7_TTLExpires":                    TestMeshRewriteRules_A7_TTLExpires,
				"A8_OversizeDrops":                 TestMeshRewriteRules_A8_OversizeDrops,
				"A9_Translates":                    TestMeshRewriteRules_A9_Translates,
			} {
				t.Run(name, test)
			}
		})
	}

	nt := newNATTest(t)
	refused(t, nt.decide(t, rwJudged, udpPacket(rwDeviceD, rwNodeN, 5555, 7001, nil)), "a datagram on the interface with the rule set")

	// An ICMP error of S goes to whichever node S sent it to.
	nt.translateUDP(t, rwTunnel, rwSiteS, 5555)
	queued(t, nt.fromTunnel(t, portUnreachable(rwSiteS, rwNodeX, udpPacket(rwNodeN, rwSiteS, 7001, 5555, nil))), nt.mesh)
	fromN := udpPacket(rwNodeN, rwSiteS, 5000, 7002, nil)
	nt.host(t, rwTunnel, fromN)
	passes(t, nt.fromTunnel(t, portUnreachable(rwSiteS, rwNodeX, fromN)), "S's ICMP error about N's datagram to another node")

	// Connections S opened to the mesh address. The host's segments mark their
	// flows as a far end's, and nothing reads the marks here: after the node
	// moved to another mesh address, a segment to the old one still answers a
	// flow, and a flow only the host sent on still ends after 120 s.
	for _, port := range []uint16{6000, 6001} {
		nt.host(t, rwTunnel, tcpPacket(rwMeshAddr, rwSiteS, 443, port, tcpSYN|tcpACK))
		nt.host(t, rwTunnel, tcpPacket(rwMeshAddr, rwSiteS, 443, port, tcpACK))
	}
	nt.n.setMeshAddr(rwMesh, netip.MustParseAddr("10.255.241.9"))
	passes(t, nt.fromTunnel(t, tcpPacket(rwSiteS, rwMeshAddr, 6000, 443, tcpACK)), "S's segment to the old mesh address")
	nt.advance(121 * time.Second)
	passes(t, nt.fromTunnel(t, tcpPacket(rwSiteS, rwMeshAddr, 6000, 443, tcpACK)), "S's segment on the flow it answered")
	queued(t, nt.fromTunnel(t, tcpPacket(rwSiteS, rwMeshAddr, 6001, 443, tcpACK)), nt.mesh)
}

func TestMeshRewriteRules_DeviceRules_NewSetAndTheFlow(t *testing.T) {
	udp := drRule("udp", "10.255.242.2/32", "10.255.241.2/32", 7001)
	nt := newNATTest(t)
	nt.judge(t, rwAccess, udp)
	port := nt.translateUDP(t, rwAccess, rwDeviceD, 5555)
	refused(t, nt.fromAccess(t, udpPacket(rwDeviceD2, rwNodeN, 5555, 7001, nil)), "a datagram of a device the rule does not name")

	// A set that still allows the flow keeps it.
	nt.judge(t, rwAccess, drRule("tcp", "", "10.255.241.0/24", 22), udp)
	if got := nt.translateUDP(t, rwAccess, rwDeviceD, 5555); got != port {
		t.Errorf("mesh port under a new set that allows the flow = %d, want %d", got, port)
	}
	big := udpPacket(rwDeviceD, rwNodeN, 5555, 7001, bytes.Repeat([]byte("x"), 64), withIPID(7))
	first, later := fragments(big, 32)
	queued(t, nt.fromAccess(t, first), nt.mesh)
	nt.judge(t, rwAccess, drRule("udp", "", "10.255.241.0/24", 7001))
	queued(t, nt.fromAccess(t, later), nt.mesh)

	// One that does not removes it at its next packet, here a later fragment.
	nt.judge(t, rwAccess, drRule("udp", "", "10.255.241.0/24", 7002))
	refused(t, nt.fromAccess(t, later), "a later fragment of a flow no rule allows")
	if len(nt.n.flows) != 0 {
		t.Errorf("flows = %d, want the refused one removed", len(nt.n.flows))
	}
	nt.assertDrops(t, dropDeviceRules, 2)
	refused(t, nt.fromAccess(t, later), "a later fragment after the removal")
	nt.assertDrops(t, dropFragment, 1)
	refused(t, nt.fromAccess(t, udpPacket(rwDeviceD, rwNodeN, 5555, 7001, nil)), "a datagram of the removed flow")
	passes(t, nt.fromMesh(t, udpPacket(rwNodeN, rwMeshAddr, 7001, port, nil)), "N's answer on the removed flow")

	// Only a packet a rule allows draws an ICMP error.
	if res := nt.fromAccess(t, udpPacket(rwDeviceD, rwNodeN, 5555, 7002, nil, withTTL(1))); res.action != natDrop || res.icmp == nil {
		t.Errorf("an allowed packet with ttl 1: action %d, answered %t, want a drop with an answer", res.action, res.icmp != nil)
	}
	refused(t, nt.fromAccess(t, udpPacket(rwDeviceD, rwNodeN, 5555, 7003, nil, withTTL(1))), "a refused packet with ttl 1")

	// A flow outlives the set that admitted it, but no later set takes it for
	// its own.
	nt = newNATTest(t)
	nt.judge(t, rwAccess, udp)
	port = nt.translateUDP(t, rwAccess, rwDeviceD, 5555)
	nt.n.keepDeviceRules(nil)
	if got := nt.translateUDP(t, rwAccess, rwDeviceD, 5555); got != port {
		t.Errorf("mesh port after the set was removed = %d, want %d", got, port)
	}
	nt.judge(t, rwAccess)
	refused(t, nt.fromAccess(t, udpPacket(rwDeviceD, rwNodeN, 5555, 7001, nil)), "a datagram of a flow a removed set admitted")
}

// A connection from the port of one that closed is a new one, with an event of
// its own, also while the closed one still has its flow.
func TestMeshRewriteRules_DeviceRules_PortOfAClosedConnection(t *testing.T) {
	for _, dst := range []netip.Addr{rwNodeN, rwMeshAddr} {
		nt := newNATTest(t)
		nt.judge(t, rwAccess, drLogged(drRule("tcp", "", "10.255.241.0/24", 443), "d1/0"))
		var opened []int
		// Each connection repeats its SYN. 0xc0 is ECE and CWR.
		for i, flags := range []uint8{tcpSYN, tcpSYN, tcpACK, tcpFIN | tcpACK, tcpACK, tcpSYN | 0xc0, tcpSYN | 0xc0, tcpACK} {
			res := nt.fromAccess(t, tcpPacket(rwDeviceD, dst, 40000, 443, flags))
			if res.action == natDrop {
				t.Errorf("segment %d to %s was dropped", i, dst)
			}
			if res.event != nil {
				opened = append(opened, i)
			}
		}
		if want := []int{0, 5}; !slices.Equal(opened, want) {
			t.Errorf("events of the connections to %s at segments %v, want %v", dst, opened, want)
		}
	}
}

// An ICMP error passes without a rule, so it has to go to the sender of the
// packet it quotes, as every real one does. Any other would carry what a device
// likes to a node no rule names.
func TestMeshRewriteRules_DeviceRules_ICMPErrors(t *testing.T) {
	nt := newNATTest(t)
	nt.judge(t, rwAccess, drRule("udp", "10.255.242.2/32", "10.255.241.2/32", 7001))
	nt.translateUDP(t, rwAccess, rwDeviceD, 5555)
	reply := udpPacket(rwNodeN, rwDeviceD, 7001, 5555, []byte("answer"))
	queued(t, nt.fromAccess(t, portUnreachable(rwDeviceD, rwNodeN, reply)), nt.mesh)
	refused(t, nt.fromAccess(t, portUnreachable(rwDeviceD, rwNodeX, reply)), "an ICMP error about N's reply to another node")
	nt.assertDrops(t, dropUnsupportedProtocol, 1)

	nt = newNATTest(t)
	nt.judge(t, rwAccess)
	ping := echoPacket(rwMeshAddr, rwDeviceD, icmpEchoRequest, 77, 1)
	fromN := udpPacket(rwNodeN, rwDeviceD, 7001, 6002, nil)
	nt.host(t, rwAccess, ping)
	nt.host(t, rwAccess, fromN)
	passes(t, nt.fromAccess(t, portUnreachable(rwDeviceD, rwMeshAddr, ping)), "an ICMP error about the host's ping")
	passes(t, nt.fromAccess(t, portUnreachable(rwDeviceD, rwNodeN, fromN)), "an ICMP error about N's datagram")
	refused(t, nt.fromAccess(t, portUnreachable(rwDeviceD, rwNodeX, ping)), "an ICMP error about the host's ping to a node")
	nt.assertDrops(t, dropUnsupportedProtocol, 1)
	refused(t, nt.fromAccess(t, portUnreachable(rwDeviceD, rwMeshAddr, fromN)), "an ICMP error about N's datagram to the mesh address")
	nt.assertDrops(t, dropDeviceRules, 1)
}

func TestMeshRewriteRules_DeviceRules_ToTheMeshAddress(t *testing.T) {
	rules := []policy.FirewallRule{
		drRule("tcp", "10.255.242.2/32", "10.255.241.1/32", 443),
		drRule("udp", "10.255.242.2/32", "10.255.241.1/32", 53),
		drRule("icmp", "10.255.242.2/32", "10.255.241.1/32", 0),
	}
	segment := tcpPacket(rwDeviceD, rwMeshAddr, 6000, 443, tcpACK)
	query := udpPacket(rwDeviceD, rwMeshAddr, 6001, 53, []byte("query"))
	answer := udpPacket(rwMeshAddr, rwDeviceD, 53, 6001, []byte("answer"))
	echo := echoPacket(rwDeviceD, rwMeshAddr, icmpEchoRequest, 0x1234, 1)
	gre := ipPacket(rwDeviceD, rwMeshAddr, 47, make([]byte, 8))

	t.Run("a revoked rule", func(t *testing.T) {
		nt := newNATTest(t)
		nt.judge(t, rwAccess, rules...)
		passes(t, nt.fromAccess(t, tcpPacket(rwDeviceD, rwMeshAddr, 6000, 443, tcpSYN)), "a SYN")
		nt.host(t, rwAccess, tcpPacket(rwMeshAddr, rwDeviceD, 443, 6000, tcpSYN|tcpACK))
		passes(t, nt.fromAccess(t, segment), "an ACK")
		passes(t, nt.fromAccess(t, query), "a datagram")
		nt.host(t, rwAccess, answer)
		passes(t, nt.fromAccess(t, query), "a second datagram")
		passes(t, nt.fromAccess(t, echo), "an echo request")
		refused(t, nt.fromAccess(t, udpPacket(rwDeviceD2, rwMeshAddr, 6001, 53, nil)), "a datagram of a device the rule does not name")

		nt.judge(t, rwAccess)
		for range 3 {
			nt.host(t, rwAccess, tcpPacket(rwMeshAddr, rwDeviceD, 443, 6000, tcpACK))
			nt.host(t, rwAccess, answer)
			refused(t, nt.fromAccess(t, segment), "a segment after the rule went")
			refused(t, nt.fromAccess(t, query), "a datagram after the rule went")
			refused(t, nt.fromAccess(t, echo), "an echo request after the rule went")
		}
		passes(t, nt.fromAccess(t, portUnreachable(rwDeviceD, rwMeshAddr, answer)), "an ICMP error about an answer")
		refused(t, nt.fromAccess(t, portUnreachable(rwDeviceD, rwMeshAddr, udpPacket(rwMeshAddr, rwDeviceD, 53, 9, nil))), "an ICMP error about no flow")

		nt.judge(t, rwAccess, rules...)
		passes(t, nt.fromAccess(t, segment), "a segment after the rule came back")
		passes(t, nt.fromAccess(t, query), "a datagram after the rule came back")
	})

	// The host's answer gives the device's flow the lifetime of an answered
	// one. Without that, an answer 60 s later would open a flow of the host.
	t.Run("a late answer", func(t *testing.T) {
		nt := newNATTest(t)
		nt.judge(t, rwAccess, rules...)
		passes(t, nt.fromAccess(t, query), "a datagram")
		nt.host(t, rwAccess, answer)
		nt.advance(60 * time.Second)
		nt.judge(t, rwAccess)
		nt.host(t, rwAccess, answer)
		refused(t, nt.fromAccess(t, query), "a datagram after a late answer")
	})

	// A device that keeps sending after its rule went keeps its flow. If the flow
	// ended, the host's next datagram would open one of the host.
	t.Run("a late answer to refused datagrams", func(t *testing.T) {
		nt := newNATTest(t)
		nt.judge(t, rwAccess, rules...)
		passes(t, nt.fromAccess(t, query), "a datagram")
		nt.host(t, rwAccess, answer)
		nt.judge(t, rwAccess)
		for range 3 {
			nt.advance(100 * time.Second)
			refused(t, nt.fromAccess(t, query), "a datagram after the rule went")
		}
		nt.host(t, rwAccess, answer)
		refused(t, nt.fromAccess(t, query), "a datagram after a late answer")
	})

	// A connection on which the host sent after its SYN-ACK keeps its flow for
	// 5 days. One the device closed, and one it did not take up after the
	// host's SYN-ACK, lose it after 120 s.
	t.Run("connections after 121 s", func(t *testing.T) {
		connect := func(nt *natTest, sport uint16, flags ...uint8) {
			t.Helper()
			passes(t, nt.fromAccess(t, tcpPacket(rwDeviceD, rwMeshAddr, sport, 443, tcpSYN)), "a SYN")
			nt.host(t, rwAccess, tcpPacket(rwMeshAddr, rwDeviceD, 443, sport, tcpSYN|tcpACK))
			for _, f := range flags {
				passes(t, nt.fromAccess(t, tcpPacket(rwDeviceD, rwMeshAddr, sport, 443, f)), fmt.Sprintf("a segment with the flags %#02x", f))
				nt.host(t, rwAccess, tcpPacket(rwMeshAddr, rwDeviceD, 443, sport, tcpACK))
			}
		}
		nt := newNATTest(t)
		nt.judge(t, rwAccess, rules...)
		connect(nt, 6000, tcpACK)
		connect(nt, 6001, tcpACK, tcpFIN|tcpACK)
		connect(nt, 6002)
		nt.advance(121 * time.Second)
		passes(t, nt.fromAccess(t, query), "a datagram") // sweeps the table
		var left []uint16
		for k := range nt.n.hostFlows {
			if k.proto == protoTCP {
				left = append(left, k.farPort)
			}
		}
		if want := []uint16{6000}; !slices.Equal(left, want) {
			t.Errorf("connections from the ports %v are left, want %v", left, want)
		}
	})

	t.Run("beyond the flow limit", func(t *testing.T) {
		nt := newNATTest(t)
		nt.judge(t, rwAccess, drLogged(rules[1], "d1/0"))
		nt.n.maxHostFlows = 1
		passes(t, nt.fromAccess(t, query), "the first flow")
		refused(t, nt.fromAccess(t, udpPacket(rwDeviceD, rwMeshAddr, 6002, 53, nil)), "a flow beyond the limit")
		nt.assertDrops(t, dropTableFull, 1)
	})

	t.Run("fragments", func(t *testing.T) {
		nt := newNATTest(t)
		nt.judge(t, rwAccess, rules...)
		first, later := fragments(udpPacket(rwDeviceD, rwMeshAddr, 6001, 53, bytes.Repeat([]byte("x"), 64), withIPID(9)), 32)
		refused(t, nt.fromAccess(t, later), "a later fragment without a record")
		nt.assertDrops(t, dropFragment, 1)
		passes(t, nt.fromAccess(t, first), "a first fragment")
		passes(t, nt.fromAccess(t, later), "its later fragment")
		nt.judge(t, rwAccess, drRule("udp", "", "10.255.241.0/24", 53))
		passes(t, nt.fromAccess(t, later), "a later fragment under another set that allows it")
		nt.judge(t, rwAccess)
		refused(t, nt.fromAccess(t, later), "a later fragment after the rule went")
		nt.assertDrops(t, dropDeviceRules, 1)
	})

	// A packet without ports is matched on its own and leaves no flow, also an
	// echo reply that answers nothing: a flow would take the place of the one
	// the host's own request with that id opens.
	t.Run("without ports", func(t *testing.T) {
		nt := newNATTest(t)
		nt.judge(t, rwAccess, drRule("", "", "10.255.241.1/32", 0))
		passes(t, nt.fromAccess(t, gre), "GRE under a rule for any protocol")
		nt.judge(t, rwAccess, rules...)
		refused(t, nt.fromAccess(t, gre), "GRE under rules for tcp, udp and icmp")
		reply := echoPacket(rwDeviceD, rwMeshAddr, icmpEchoReply, 77, 1)
		passes(t, nt.fromAccess(t, reply), "an echo reply under the icmp rule")
		nt.judge(t, rwAccess)
		refused(t, nt.fromAccess(t, reply), "an echo reply that answers nothing")
		_, later := fragments(echo, 16)
		refused(t, nt.fromAccess(t, later), "a later fragment of an echo request")
		nt.assertDrops(t, dropDeviceRules, 3)
		nt.host(t, rwAccess, echoPacket(rwMeshAddr, rwDeviceD, icmpEchoRequest, 77, 1))
		passes(t, nt.fromAccess(t, reply), "the reply to the host's echo request")
	})

	// Whatever a device sends, the rules read no byte beyond it.
	t.Run("prefixes", func(t *testing.T) {
		nt := newNATTest(t)
		nt.judge(t, rwAccess, rules...)
		for name, pkt := range map[string][]byte{
			"udp": query, "tcp": segment, "echo": echo, "gre": gre,
			"icmp error": portUnreachable(rwDeviceD, rwMeshAddr, withOptions(answer)),
		} {
			t.Run(name, func(t *testing.T) {
				for n := 20; n <= len(pkt); n++ {
					// Without spare capacity a slice beyond the bytes panics too.
					prefix := slices.Clip(bytes.Clone(pkt[:n]))
					binary.BigEndian.PutUint16(prefix[2:4], uint16(n))
					refreshHeaderSum(prefix)
					nt.fromAccess(t, prefix)
				}
			})
		}
		// The headers of 8 bytes, and TCP's of 20, that a prefix cuts short.
		nt.assertDrops(t, dropUnsupportedProtocol, 8+20+8+8)
	})
}

func TestMeshRewriteRules_DeviceRules_HostOpened(t *testing.T) {
	for _, flags := range []uint8{tcpSYN, tcpSYN | 0xc0} { // 0xc0 is ECE and CWR
		nt := newNATTest(t)
		nt.judge(t, rwAccess)
		nt.host(t, rwAccess, tcpPacket(rwMeshAddr, rwDeviceD, 5000, 22, flags))
		passes(t, nt.fromAccess(t, tcpPacket(rwDeviceD, rwMeshAddr, 22, 5000, tcpSYN|tcpACK)), "the device's SYN-ACK")
		nt.host(t, rwAccess, tcpPacket(rwMeshAddr, rwDeviceD, 5000, 22, tcpACK))
		passes(t, nt.fromAccess(t, tcpPacket(rwDeviceD, rwMeshAddr, 22, 5000, tcpACK)), "the device's ACK")
	}

	nt := newNATTest(t)
	nt.judge(t, rwAccess)
	nt.host(t, rwAccess, udpPacket(rwMeshAddr, rwDeviceD, 5001, 53, nil))
	first, later := fragments(udpPacket(rwDeviceD, rwMeshAddr, 53, 5001, make([]byte, 56), withIPID(9)), 32)
	passes(t, nt.fromAccess(t, first), "the device's answer")
	passes(t, nt.fromAccess(t, later), "the later fragment of the device's answer")
	nt.host(t, rwAccess, echoPacket(rwMeshAddr, rwDeviceD, icmpEchoRequest, 77, 1))
	passes(t, nt.fromAccess(t, echoPacket(rwDeviceD, rwMeshAddr, icmpEchoReply, 77, 1)), "the device's echo reply")

	// A segment that opens no connection says that the device opened it, on a
	// connection plexd no longer has a flow of.
	for _, flags := range []uint8{tcpACK, tcpSYN | tcpACK, tcpFlagRST, tcpFIN | tcpACK} {
		nt := newNATTest(t)
		nt.judge(t, rwAccess)
		for range 2 {
			nt.host(t, rwAccess, tcpPacket(rwMeshAddr, rwDeviceD, 443, 6000, flags))
			refused(t, nt.fromAccess(t, tcpPacket(rwDeviceD, rwMeshAddr, 6000, 443, tcpACK)), fmt.Sprintf("a segment after the host's %#02x without a flow", flags))
		}
		nt.n.setMeshAddr(rwMesh, netip.MustParseAddr("10.255.241.9"))
		refused(t, nt.fromAccess(t, tcpPacket(rwDeviceD, rwMeshAddr, 6000, 443, tcpACK)), "a segment to the old mesh address")
	}

	// A mesh node's segment says no such thing: what D opens toward N is
	// translated, and N's answers to it never come through the host, so N
	// opened this connection.
	nt.host(t, rwAccess, tcpPacket(rwNodeN, rwDeviceD, 7001, 6000, tcpACK))
	passes(t, nt.fromAccess(t, tcpPacket(rwDeviceD, rwNodeN, 6000, 7001, tcpACK)), "the device's segment on N's connection")
}

// A SYN opens a connection of its sender's own, also on the ports of one the
// other side opened.
func TestMeshRewriteRules_DeviceRules_SYNOnTheOtherSidesPorts(t *testing.T) {
	for _, far := range []netip.Addr{rwNodeN, rwMeshAddr} {
		for _, closed := range []bool{false, true} {
			t.Run(fmt.Sprintf("device to %s, closed %t", far, closed), func(t *testing.T) {
				nt := newNATTest(t)
				nt.judge(t, rwAccess)
				nt.host(t, rwAccess, tcpPacket(far, rwDeviceD, 5060, 5060, tcpSYN))
				passes(t, nt.fromAccess(t, tcpPacket(rwDeviceD, far, 5060, 5060, tcpSYN|tcpACK)), "the device's SYN-ACK")
				if closed {
					nt.host(t, rwAccess, tcpPacket(far, rwDeviceD, 5060, 5060, tcpFIN|tcpACK))
				}
				for _, flags := range []uint8{tcpSYN, tcpSYN | 0xc0} { // 0xc0 is ECE and CWR
					refused(t, nt.fromAccess(t, tcpPacket(rwDeviceD, far, 5060, 5060, flags)), "the device's SYN")
				}
				passes(t, nt.fromAccess(t, tcpPacket(rwDeviceD, far, 5060, 5060, tcpACK)), "the device's answer after its refused SYN")

				// A rule admits the SYN, as a connection of the device's own:
				// it is logged once, translated to a mesh node, and ends with
				// its rule. What the other side still sends on the old
				// connection changes none of it.
				nt.judge(t, rwAccess, drLogged(drRule("tcp", "", "10.255.241.0/24", 5060), "d1/0"))
				for i, flags := range []uint8{tcpSYN, tcpSYN, tcpACK} {
					res := nt.fromAccess(t, tcpPacket(rwDeviceD, far, 5060, 5060, flags))
					if far == rwMeshAddr {
						passes(t, res, "a segment of the device's connection")
					} else {
						queued(t, res, nt.mesh)
					}
					if (res.event != nil) != (i == 0) {
						t.Errorf("segment %d: event %+v, want one for the first SYN alone", i, res.event)
					}
					nt.host(t, rwAccess, tcpPacket(far, rwDeviceD, 5060, 5060, tcpACK))
				}
				nt.judge(t, rwAccess)
				refused(t, nt.fromAccess(t, tcpPacket(rwDeviceD, far, 5060, 5060, tcpACK)), "a segment of the device's connection without its rule")
			})
		}
	}

	// The host opens a connection where an old flow still has its ports: one
	// the device opened, and one of its own that closed.
	t.Run("host", func(t *testing.T) {
		for name, old := range map[string]func(nt *natTest){
			"the device's": func(nt *natTest) {
				nt.host(t, rwAccess, tcpPacket(rwMeshAddr, rwDeviceD, 5060, 22, tcpACK))
			},
			"its own": func(nt *natTest) {
				nt.host(t, rwAccess, tcpPacket(rwMeshAddr, rwDeviceD, 5060, 22, tcpSYN))
				nt.host(t, rwAccess, tcpPacket(rwMeshAddr, rwDeviceD, 5060, 22, tcpFIN|tcpACK))
			},
		} {
			nt := newNATTest(t)
			nt.judge(t, rwAccess)
			old(nt)
			nt.host(t, rwAccess, tcpPacket(rwMeshAddr, rwDeviceD, 5060, 22, tcpSYN))
			passes(t, nt.fromAccess(t, tcpPacket(rwDeviceD, rwMeshAddr, 22, 5060, tcpSYN|tcpACK)), "the device's SYN-ACK on the ports of a connection, "+name)
			nt.host(t, rwAccess, tcpPacket(rwMeshAddr, rwDeviceD, 5060, 22, tcpACK))
			nt.advance(121 * time.Second)
			nt.host(t, rwAccess, tcpPacket(rwMeshAddr, rwDeviceD, 5060, 22, tcpACK))
			passes(t, nt.fromAccess(t, tcpPacket(rwDeviceD, rwMeshAddr, 22, 5060, tcpACK)), "the device's answer after 121 s on the ports of a connection, "+name)
		}
	})
}

// TestMeshRewriteRules_DeviceRules_PingsWithIDZero has the other side and the
// device ping each other with the echo id 0, with which alone both requests have
// one flow key. The device's own ping leaves its replies to the other one's be.
func TestMeshRewriteRules_DeviceRules_PingsWithIDZero(t *testing.T) {
	for _, far := range []netip.Addr{rwNodeN, rwMeshAddr} {
		t.Run(far.String(), func(t *testing.T) {
			nt := newNATTest(t)
			nt.judge(t, rwAccess, drRule("icmp", "", "10.255.241.0/24", 0))
			nt.host(t, rwAccess, echoPacket(far, rwDeviceD, icmpEchoRequest, 0, 1))
			ping := nt.fromAccess(t, echoPacket(rwDeviceD, far, icmpEchoRequest, 0, 1))
			if far == rwMeshAddr {
				passes(t, ping, "the device's ping")
			} else {
				queued(t, ping, nt.mesh)
			}
			passes(t, nt.fromAccess(t, echoPacket(rwDeviceD, far, icmpEchoReply, 0, 1)), "the device's reply")
		})
	}
}

func TestMeshRewriteRules_DeviceRules_FirstSet(t *testing.T) {
	query := udpPacket(rwDeviceD, rwMeshAddr, 6001, 53, []byte("query"))
	answer := udpPacket(rwMeshAddr, rwDeviceD, 53, 6001, []byte("answer"))
	nt := newNATTest(t)
	nt.addJudged(t)
	// D's datagrams to N and to the mesh address passed unjudged, and so did D's
	// connection, which the host's answers alone show.
	nt.translateUDP(t, rwAccess, rwDeviceD, 5555)
	passes(t, nt.fromAccess(t, query), "a datagram without a rule set")
	nt.host(t, rwAccess, answer)
	nt.host(t, rwAccess, tcpPacket(rwMeshAddr, rwDeviceD, 443, 6000, tcpSYN|tcpACK))
	// N opened a flow to D, and the host a connection, a ping, and a flow to a
	// device of the other provider.
	nt.host(t, rwAccess, udpPacket(rwNodeN, rwDeviceD, 7001, 6002, nil))
	nt.host(t, rwAccess, tcpPacket(rwMeshAddr, rwDeviceD, 5000, 22, tcpSYN))
	nt.host(t, rwAccess, echoPacket(rwMeshAddr, rwDeviceD, icmpEchoRequest, 77, 1))
	nt.host(t, rwJudged, udpPacket(rwMeshAddr, rwDeviceD, 5001, 53, nil))
	// D opened a connection on the ports of one the other side had opened.
	for _, far := range []netip.Addr{rwNodeN, rwMeshAddr} {
		nt.host(t, rwAccess, tcpPacket(far, rwDeviceD, 5060, 5060, tcpSYN))
		passes(t, nt.fromAccess(t, tcpPacket(rwDeviceD, far, 5060, 5060, tcpSYN)), "the device's SYN without a rule set")
		nt.host(t, rwAccess, tcpPacket(far, rwDeviceD, 5060, 5060, tcpSYN|tcpACK))
	}

	nt.judge(t, rwAccess)
	for _, far := range []netip.Addr{rwNodeN, rwMeshAddr} {
		refused(t, nt.fromAccess(t, tcpPacket(rwDeviceD, far, 5060, 5060, tcpACK)), "a segment of the device's connection on ports of the other side's")
	}
	refused(t, nt.fromAccess(t, udpPacket(rwDeviceD, rwNodeN, 5555, 7001, nil)), "a datagram of an unjudged flow to N")
	passes(t, nt.fromAccess(t, tcpPacket(rwDeviceD, rwMeshAddr, 22, 5000, tcpSYN|tcpACK)), "the device's SYN-ACK to the host")
	passes(t, nt.fromAccess(t, echoPacket(rwDeviceD, rwMeshAddr, icmpEchoReply, 77, 1)), "the device's reply to the host's ping")
	passes(t, nt.decide(t, rwJudged, udpPacket(rwDeviceD, rwMeshAddr, 53, 5001, nil)), "the answer of the other provider's device")
	for range 2 {
		refused(t, nt.fromAccess(t, query), "a datagram of an unjudged conversation")
		refused(t, nt.fromAccess(t, tcpPacket(rwDeviceD, rwMeshAddr, 6000, 443, tcpACK)), "a segment of an unjudged connection")
		passes(t, nt.fromAccess(t, udpPacket(rwDeviceD, rwNodeN, 6002, 7001, nil)), "the device's answer to N")
		nt.host(t, rwAccess, answer) // the service goes on answering
	}

	// A rule that allows the conversation takes it up, as no new connection.
	nt.judge(t, rwAccess, drLogged(drRule("udp", "", "10.255.241.1/32", 53), "d1/0"))
	res := nt.fromAccess(t, query)
	passes(t, res, "a datagram of the conversation under a rule")
	if res.event != nil {
		t.Errorf("event of a conversation from before the rule = %+v, want none", *res.event)
	}

	// A flow the host opens under a set is its own, also under later sets.
	nt.host(t, rwAccess, udpPacket(rwMeshAddr, rwDeviceD, 5001, 53, nil))
	nt.judge(t, rwAccess)
	passes(t, nt.fromAccess(t, udpPacket(rwDeviceD, rwMeshAddr, 53, 5001, nil)), "the device's answer under a later set")

	// While no set stands, no datagram is told from an answer, so the next set
	// is a first one again.
	nt.n.keepDeviceRules(nil)
	passes(t, nt.fromAccess(t, query), "a datagram after the set was removed")
	nt.judge(t, rwAccess)
	refused(t, nt.fromAccess(t, udpPacket(rwDeviceD, rwMeshAddr, 53, 5001, nil)), "a datagram under the first set after a removal")

	// The service is silent when the set comes, and answers once later. The
	// device's datagrams alone keep the flow until then, 100 s apart.
	nt = newNATTest(t)
	passes(t, nt.fromAccess(t, query), "a datagram without a rule set")
	nt.host(t, rwAccess, answer)
	nt.judge(t, rwAccess)
	for range 3 {
		nt.advance(100 * time.Second)
		refused(t, nt.fromAccess(t, query), "a datagram while the service is silent")
	}
	nt.host(t, rwAccess, answer)
	refused(t, nt.fromAccess(t, query), "a datagram after the service's late answer")
}

func TestMeshRewriter_DeviceRules_Events(t *testing.T) {
	rt := newRewriterTest(t)
	rt.add(t, rwAccess)
	apply := func(tag string) error {
		return rt.r.ApplyDeviceRules(policy.DeviceRuleset{Interface: rwAccess, Sources: rwPoolPrefix.Masked(), Rules: []policy.FirewallRule{
			drLogged(drRule("", "", "10.255.241.0/24", 0), tag),
		}})
	}
	if err := apply("d1/0"); err != nil {
		t.Fatal(err)
	}
	query := udpPacket(rwDeviceD, rwNodeN, 5554, 7001, nil)
	writeTo(t, rt.accessDev, query) // no sink

	// The sink applies a new set for every event, so each connection after the
	// first is one of the second set.
	sink := &recordingSink{}
	sink.then = func() {
		rt.r.SetConnSink(sink)
		if err := apply("d2/0"); err != nil {
			t.Error(err)
		}
		if err := rt.r.KeepDeviceRules([]string{rwAccess}); err != nil {
			t.Error(err)
		}
	}
	rt.r.SetConnSink(sink)
	pkts := [][]byte{
		query, // a later packet of the first flow
		udpPacket(rwDeviceD, rwNodeN, 5555, 7001, nil),
		udpPacket(rwDeviceD, rwNodeN, 5555, 7001, nil),
		tcpPacket(rwDeviceD, rwMeshAddr, 5556, 443, tcpSYN),
		tcpPacket(rwDeviceD, rwMeshAddr, 5556, 443, tcpACK),
		echoPacket(rwDeviceD, rwNodeN, icmpEchoRequest, 0x1234, 1),
		udpPacket(rwDeviceD, rwNodeN, 5559, 7001, nil, withTTL(1)), // allowed, but it opens no flow
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		bufs := make([][]byte, len(pkts))
		for i, p := range pkts {
			bufs[i] = append(make([]byte, rwOffset), p...)
		}
		_, _ = rt.accessDev.Write(bufs, rwOffset)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a sink that calls the rewriter blocks Write")
	}
	want := []policy.ConnEvent{
		{Tag: "d1/0", Dir: policy.ConnForward, Src: rwDeviceD, Dst: rwNodeN, Protocol: protoUDP, SrcPort: 5555, DstPort: 7001},
		{Tag: "d2/0", Dir: policy.ConnIn, Src: rwDeviceD, Dst: rwMeshAddr, Protocol: protoTCP, SrcPort: 5556, DstPort: 443},
		{Tag: "d2/0", Dir: policy.ConnForward, Src: rwDeviceD, Dst: rwNodeN, Protocol: protoICMP},
	}
	if got := sink.take(); !reflect.DeepEqual(got, want) {
		t.Errorf("events = %+v, want %+v", got, want)
	}

	if err := apply("d3/0"); err != nil {
		t.Fatal(err)
	}
	writeTo(t, rt.accessDev, pkts[:6]...)
	if got := sink.take(); len(got) != 0 {
		t.Errorf("events of open flows under a new set = %+v, want none", got)
	}

	if err := apply(""); err != nil {
		t.Fatal(err)
	}
	writeTo(t, rt.accessDev, udpPacket(rwDeviceD, rwNodeN, 5560, 7001, nil), udpPacket(rwDeviceD, rwMeshAddr, 5560, 7001, nil))
	if got := sink.take(); len(got) != 0 {
		t.Errorf("events of new flows under a rule without a log tag = %+v, want none", got)
	}
}

func TestMeshRewriter_DeviceRules_ApplyAndKeep(t *testing.T) {
	rt := newRewriterTest(t)
	rt.add(t, rwAccess)
	apply := func(rules ...policy.FirewallRule) error {
		return rt.r.ApplyDeviceRules(policy.DeviceRuleset{Interface: rwAccess, Sources: rwPoolPrefix.Masked(), Rules: rules})
	}
	err := rt.r.ApplyDeviceRules(policy.DeviceRuleset{Interface: "wt0"})
	if want := `wireguard: apply device rules: interface "wt0" is no device of this process`; err == nil || err.Error() != want {
		t.Errorf("ApplyDeviceRules(wt0) = %v, want %s", err, want)
	}
	if err := apply(); err != nil {
		t.Fatal(err)
	}

	toNode := udpPacket(rwDeviceD, rwNodeN, 5555, 7001, nil)
	toMesh := udpPacket(rwDeviceD, rwMeshAddr, 5555, 53, nil)
	toPool := udpPacket(rwDeviceD, rwPoolAddr, 5555, 53, nil)
	toGroup := udpPacket(rwDeviceD, netip.MustParseAddr("224.0.0.251"), 5353, 5353, nil)
	toAll := udpPacket(rwDeviceD, limitedBroadcast, 68, 67, nil)
	ipv6 := make([]byte, 48)
	ipv6[0] = 0x60
	// judged sends all of them and pkts. Only the last four may reach the
	// host, and nothing the mesh.
	judged := func(what string, pkts ...[]byte) {
		t.Helper()
		access, drops := rt.access.written(), rt.r.nat.dropCount(dropDeviceRules)
		writeTo(t, rt.accessDev, append(pkts, toNode, toMesh, toPool, toGroup, toAll, ipv6)...)
		assertWritten(t, what, rt.access, append(access, toPool, toGroup, toAll, ipv6)...)
		if got := queuedFor(rt.meshDev); got != 0 {
			t.Errorf("%s: %d packets wait for the mesh, want none", what, got)
		}
		if got, want := rt.r.nat.dropCount(dropDeviceRules)-drops, uint64(len(pkts)+2); got != want {
			t.Errorf("%s: device_rules drops = %d, want %d", what, got, want)
		}
	}
	judged("under an empty set")

	err = apply(drRule("udp", "", "10.255.241.0/24", 0), drRule("tcp", "", "10.99.0.2/33", 443))
	if err == nil || !strings.HasPrefix(err.Error(), "wireguard: apply device rules: ") {
		t.Errorf("ApplyDeviceRules with a rule that does not parse = %v, want an error", err)
	}
	judged("after a set that does not parse")

	if err := rt.r.RemoveMeshSourceRewrite(rwAccess, rwMesh); err != nil {
		t.Fatal(err)
	}
	// A host behind N, which Windows would route into the mesh interface.
	beyond := udpPacket(rwDeviceD, netip.MustParseAddr("192.0.2.1"), 5555, 7001, nil)
	judged("without a rewrite", beyond)
	if err := apply(drRule("", "", "0.0.0.0/0", 0)); err != nil {
		t.Fatal(err)
	}
	judged("without a rewrite, under a rule that allows everything", beyond)
	if err := apply(); err != nil {
		t.Fatal(err)
	}

	if err := rt.accessDev.Close(); err != nil {
		t.Fatal(err)
	}
	rt.access = newFakeTUN()
	rt.accessDev = rt.r.Wrap(rwAccess, rt.access)
	judged("on a new device of the name")
	rt.add(t, rwAccess)
	judged("on a new device with a rewrite")
	if err := rt.r.KeepDeviceRules([]string{rwAccess}); err != nil {
		t.Fatal(err)
	}
	judged("after a Keep that names the interface")

	if err := rt.r.KeepDeviceRules(nil); err != nil {
		t.Fatal(err)
	}
	access := rt.access.written()
	writeTo(t, rt.accessDev, toNode, toMesh)
	assertWritten(t, "after KeepDeviceRules(nil)", rt.access, append(access, toMesh)...)
	if got := queuedFor(rt.meshDev); got != 1 {
		t.Errorf("after KeepDeviceRules(nil): %d packets wait for the mesh, want 1", got)
	}
	if err := rt.r.RemoveMeshSourceRewrite(rwAccess, rwMesh); err != nil {
		t.Fatal(err)
	}
	if rt.r.nat.involved(rwAccess) {
		t.Error("an interface without a rewrite and without a rule set is still involved")
	}
}

// The manager applies and removes rule sets and plexd up sets the sink while
// wireguard-go writes packets. Every datagram passes, whichever set stands. A
// lock that is missing shows only under the race detector.
func TestMeshRewriter_DeviceRules_Concurrent(t *testing.T) {
	const each = 2000 // datagrams of each writer
	rt := newRewriterTest(t)
	rt.add(t, rwAccess)
	rs := policy.DeviceRuleset{Interface: rwAccess, Sources: rwPoolPrefix.Masked(), Rules: []policy.FirewallRule{
		drLogged(drRule("udp", "", "10.255.241.0/24", 7001), "d1/0"),
	}}
	var writers sync.WaitGroup
	for _, first := range []uint16{10000, 20000} {
		writers.Go(func() {
			for i := range uint16(each) {
				buf := append(make([]byte, rwOffset), udpPacket(rwDeviceD, rwMeshAddr, first+i, 7001, nil)...)
				_, _ = rt.accessDev.Write([][]byte{buf}, rwOffset)
			}
		})
	}
	done := make(chan struct{})
	go func() {
		writers.Wait()
		close(done)
	}()
	for writing := true; writing; {
		if err := rt.r.ApplyDeviceRules(rs); err != nil {
			t.Error(err)
		}
		rt.r.SetConnSink(&recordingSink{})
		if err := rt.r.KeepDeviceRules(nil); err != nil {
			t.Error(err)
		}
		select {
		case <-done:
			writing = false
		default:
		}
	}
	if got := len(rt.access.written()); got != 2*each {
		t.Errorf("%d datagrams reached the host, want %d", got, 2*each)
	}
}

// The enforcer over the rewriter: an equal set is applied once, a connection a
// logged rule admits and a refused packet give their lines, and an unknown
// interface gives its error.
func TestMeshRewriter_DeviceEnforcer(t *testing.T) {
	rt := newRewriterTest(t)
	rt.add(t, rwAccess)
	connLog := policy.NewEnforcer(policy.NewPolicyEngine(rt.r.logger), nil, policy.Config{}, rt.r.logger).ConnLogger()
	rt.r.SetConnSink(connLog)
	e := policy.NewDeviceEnforcer(rt.r, connLog, rwMesh, rwMeshPrefix, rt.r.logger)

	rules := policy.ProviderRules{
		ProviderID: "ua-1", Interface: rwAccess, Pool: rwPoolPrefix,
		Devices: map[string]netip.Addr{"dev-1": rwDeviceD},
		Rules: []api.UserAccessRule{{
			DeviceID: "dev-1", Protocol: "udp", DestinationCIDR: "10.255.241.2/32",
			Ports: &api.PortRange{From: 7001, To: 7001}, Log: true,
		}},
	}
	for range 2 {
		if err := e.Apply(rules); err != nil {
			t.Fatal(err)
		}
	}
	if got := rwLogLines(rt.logs.String(), "applied device rules", "provider_id=ua-1", "count=1"); got != 1 {
		t.Errorf("applied lines = %d, want 1:\n%s", got, rt.logs)
	}
	writeTo(t, rt.accessDev, udpPacket(rwDeviceD, rwNodeN, 5555, 7001, nil), udpPacket(rwDeviceD2, rwNodeN, 5555, 7001, nil))
	if got := queuedFor(rt.meshDev); got != 1 {
		t.Errorf("%d packets wait for the mesh, want the one of the rule's device", got)
	}
	if got := rwLogLines(rt.logs.String(), "device rule allowed connection", "provider_id=ua-1", "device_id=dev-1", "rule=0",
		"direction=forward", "protocol=udp", "src=10.255.242.2", "dst=10.255.241.2", "dst_port=7001"); got != 1 {
		t.Errorf("connection lines = %d, want 1:\n%s", got, rt.logs)
	}
	if !strings.Contains(rt.logs.String(), `msg="mesh source rewrite dropped packets" component=bridge reason=device_rules count=1`) {
		t.Errorf("no line on the refused packet:\n%s", rt.logs)
	}

	rules.Interface = "wt0"
	err := e.Apply(rules)
	if want := `policy: device rules of provider "ua-1": wireguard: apply device rules: interface "wt0" is no device of this process`; err == nil || err.Error() != want {
		t.Errorf("Apply(wt0) = %v, want %s", err, want)
	}
}
