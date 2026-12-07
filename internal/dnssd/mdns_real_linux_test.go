//go:build linux

package dnssd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"

	"github.com/plexsphere/plexd/internal/nettest"
)

// The veth ends of TestMDNS_RealNetns: the responder's and the querier's.
const (
	realResponderLink = "md-resp"
	realQuerierLink   = "md-query"
)

// realWait is how long TestMDNS_RealNetns waits for a link to be ready and
// for the reply to its raw query.
const realWait = 5 * time.Second

// realNoDAD turns IPv6 duplicate address detection off for link inside n,
// so the addresses the test adds, and the link-local one the kernel adds,
// are usable at once. The kernel skips detection only when both the
// link's accept_dad and the one of all are below 1, so it writes both.
// Netns.Sysctl writes IPv4 keys alone, so the write happens here.
func realNoDAD(t *testing.T, n *nettest.Netns, link string) {
	t.Helper()
	for _, conf := range []string{"all", link} {
		path := "/proc/sys/net/ipv6/conf/" + conf + "/accept_dad"
		if err := n.Do(func() error {
			return os.WriteFile(path, []byte("0"), 0o644)
		}); err != nil {
			t.Fatalf("namespace %s: write 0 to %s: %v", n.Name, path, err)
		}
	}
}

// realWaitReady waits up to realWait until link inside n is running and
// holds an IPv6 link-local address. The kernel turns a veth's carrier on,
// activates its queue and adds the link-local address after the link was
// set up, in a work item of its own; until then it drops what the link
// sends.
func realWaitReady(t *testing.T, n *nettest.Netns, link string) {
	t.Helper()
	ready := func() (bool, error) {
		var ok bool
		err := n.Do(func() error {
			ifi, err := net.InterfaceByName(link)
			if err != nil {
				return err
			}
			if ifi.Flags&net.FlagRunning == 0 {
				return nil
			}
			addrs, err := ifi.Addrs()
			if err != nil {
				return err
			}
			ok = slices.ContainsFunc(addrPrefixes(addrs), func(p netip.Prefix) bool {
				return p.Addr().Is6() && p.Addr().IsLinkLocalUnicast()
			})
			return nil
		})
		return ok, err
	}
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	deadline := time.Now().Add(realWait)
	for {
		ok, err := ready()
		if err != nil {
			t.Fatalf("namespace %s: link %s: %v", n.Name, link, err)
		}
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("namespace %s: link %s not running with an IPv6 link-local address within %v", n.Name, link, realWait)
		}
		<-tick.C
	}
}

// realHoldPort binds port 5353 of network's wildcard address inside n as a
// foreign mDNS daemon may: with SO_REUSEADDR alone. The test's cleanup
// closes the socket.
func realHoldPort(t *testing.T, n *nettest.Netns, network string) {
	t.Helper()
	address, err := mdnsListenAddress(network, mdnsPort)
	if err != nil {
		t.Fatal(err)
	}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
		}); err != nil {
			return err
		}
		return sockErr
	}}
	var pc net.PacketConn
	if err := n.Do(func() error {
		var err error
		pc, err = lc.ListenPacket(context.Background(), network, address)
		return err
	}); err != nil {
		t.Fatalf("namespace %s: hold %s %s: %v", n.Name, network, address, err)
	}
	t.Cleanup(func() { _ = pc.Close() })
}

// realLegacyQuery sends query to 224.0.0.251:5353 out the querier's veth
// end from a UDP socket on a port the system picks inside n, and returns
// the first datagram that socket receives within realWait and its source.
func realLegacyQuery(t *testing.T, n *nettest.Netns, query []byte) ([]byte, netip.AddrPort) {
	t.Helper()
	var reply []byte
	var src netip.AddrPort
	if err := n.Do(func() error {
		ifi, err := net.InterfaceByName(realQuerierLink)
		if err != nil {
			return err
		}
		pc, err := net.ListenPacket("udp4", "0.0.0.0:0")
		if err != nil {
			return err
		}
		defer func() { _ = pc.Close() }()
		p := ipv4.NewPacketConn(pc)
		if err := p.SetMulticastInterface(ifi); err != nil {
			return fmt.Errorf("multicast interface: %w", err)
		}
		group := net.UDPAddrFromAddrPort(netip.AddrPortFrom(mdnsGroup4, mdnsPort))
		if _, err := p.WriteTo(query, nil, group); err != nil {
			return fmt.Errorf("send to %s: %w", group, err)
		}
		if err := pc.SetReadDeadline(time.Now().Add(realWait)); err != nil {
			return err
		}
		buf := make([]byte, maxMDNSDatagram+1)
		size, from, err := pc.ReadFrom(buf)
		if err != nil {
			return fmt.Errorf("read the reply from %s: %w", pc.LocalAddr(), err)
		}
		reply = buf[:size]
		src, _ = udpSource(from)
		return nil
	}); err != nil {
		t.Fatalf("namespace %s: legacy query: %v", n.Name, err)
	}
	return reply, src
}

// TestMDNS_RealNetns proves on a real kernel that a Responder answers the
// browse and a legacy query, while a foreign socket holds port 5353. It
// builds two network namespaces joined by a veth pair: the responder's
// end holds 192.0.2.1/24 and fd00:5353::1/64, the querier's 192.0.2.2/24
// and fd00:5353::2/64. A foreign UDP socket with SO_REUSEADDR alone holds
// 5353 of each family in the responder's namespace before the Responder
// binds, so the bind proves that listenMDNS shares the port.
//
// BrowseMDNS in the querier's namespace finds the service with both
// addresses, and finds it again with openMDNS refusing udp4, over IPv6
// alone. A PTR query from a port the system picks gets a legacy unicast
// reply from 192.0.2.1:5353 that carries its ID and question and TTL 10.
func TestMDNS_RealNetns(t *testing.T) {
	if os.Getenv("PLEXD_TEST_REAL_LINKS") != "1" {
		t.Skip("set PLEXD_TEST_REAL_LINKS=1 to run against real network namespaces")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root to create network namespaces")
	}
	useRealSeams(t)
	// Each browse reads for 2 s, so the second browse asks more than a
	// second after the responder's first answer to the IPv6 group; the
	// responder sends at most one multicast answer per interface and
	// family per second.
	setMDNSWait(t, 2*time.Second)

	responder := nettest.NewNetns(t, "responder")
	querier := nettest.NewNetns(t, "querier")
	nettest.Veth(t, responder, realResponderLink, querier, realQuerierLink)
	realNoDAD(t, responder, realResponderLink)
	realNoDAD(t, querier, realQuerierLink)
	responder.Addr(t, realResponderLink, "192.0.2.1/24")
	responder.Addr(t, realResponderLink, "fd00:5353::1/64")
	querier.Addr(t, realQuerierLink, "192.0.2.2/24")
	querier.Addr(t, realQuerierLink, "fd00:5353::2/64")
	responder.Up(t, "lo")
	querier.Up(t, "lo")
	realWaitReady(t, responder, realResponderLink)
	realWaitReady(t, querier, realQuerierLink)

	realHoldPort(t, responder, "udp4")
	realHoldPort(t, responder, "udp6")

	logs := &logCapture{}
	r := NewResponder(ResponderConfig{MeshInterface: "plexd0", Logger: slog.New(logs)})
	announce := func(svc *Service) {
		t.Helper()
		if err := responder.Do(func() error {
			r.Announce(svc)
			return nil
		}); err != nil {
			t.Fatalf("announce in namespace %s: %v", responder.Name, err)
		}
	}
	svc := Service{
		NodeID:       testID,
		Port:         8443,
		Fingerprint:  testFP,
		ControlPlane: "api.example.com:443",
		Addresses:    []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("fd00:5353::1")},
	}
	announce(&svc)
	t.Cleanup(func() { announce(nil) })
	lines := logs.lines()
	if len(lines) != 1 || lines[0].msg != "uplink: answering mDNS queries" {
		t.Fatalf("responder lines = %+v, want the start line alone: both families bind beside the foreign sockets", lines)
	}

	want := []Record{{
		Source: "mdns", Instance: testID + "._plexd-uplink._tcp.local", NodeID: testID,
		Addresses: []string{"192.0.2.1", "fd00:5353::1"}, Port: 8443, Priority: 100, Weight: 0,
		Fingerprint: fingerprintBytes(t, testFP), ControlPlane: "api.example.com:443",
	}}
	browse := func(what string) {
		t.Helper()
		browseLogs := &logCapture{}
		var records []Record
		if err := querier.Do(func() error {
			d := NewDiscoverer(DiscovererConfig{MeshInterface: "plexd0", Logger: slog.New(browseLogs)})
			records = d.BrowseMDNS(context.Background())
			return nil
		}); err != nil {
			t.Fatalf("browse in namespace %s: %v", querier.Name, err)
		}
		if !slices.EqualFunc(records, want, recordEqual) {
			t.Errorf("BrowseMDNS %s =\n%+v\nwant\n%+v\nbrowse lines: %+v", what, records, want, browseLogs.lines())
		}
	}
	browse("over both families")

	errRefused := errors.New("udp4 refused by the test")
	openMDNS = func(network string, port int) (mdnsConn, error) {
		if network == "udp4" {
			return nil, errRefused
		}
		return openSystemMDNS(network, port)
	}
	browse("over IPv6 alone")
	openMDNS = openSystemMDNS

	q := question(mdnsService, dnsmessage.TypePTR)
	reply, src := realLegacyQuery(t, querier, queryOf(t, 0x5a5a, q))
	if want := netip.MustParseAddrPort("192.0.2.1:5353"); src != want {
		t.Errorf("legacy reply from %s, want %s", src, want)
	}
	m := unpackReply(t, reply)
	if m.Header != (dnsmessage.Header{ID: 0x5a5a, Response: true, Authoritative: true}) {
		t.Errorf("legacy reply header = %+v, want ID 0x5a5a with QR and AA set", m.Header)
	}
	if len(m.Questions) != 1 || m.Questions[0] != q {
		t.Errorf("legacy reply questions = %+v, want the query's %+v", m.Questions, q)
	}
	wantPTR := fmt.Sprintf("%s 10 ClassINET PTR %s", mdnsService, svcInstance)
	if got := rrStrings(m.Answers); len(got) != 1 || got[0] != wantPTR {
		t.Errorf("legacy reply answers = %q, want %s", got, wantPTR)
	}
	for _, rr := range slices.Concat(m.Answers, m.Additionals) {
		if rr.Header.TTL != 10 {
			t.Errorf("legacy reply record %s, want TTL 10", rrString(rr))
		}
	}

	announce(nil)
	if stops := logs.find("uplink: no longer answering mDNS queries"); len(stops) != 1 {
		t.Errorf("responder lines = %+v, want one stop line", logs.lines())
	}
}
