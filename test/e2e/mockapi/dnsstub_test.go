package mockapi_test

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"reflect"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/plexsphere/plexd/test/e2e/mockapi"
)

// stubReplyTimeout bounds the wait for a reply the stub sends. The stub
// answers from memory at once, so the bound only keeps a broken stub from
// hanging the test.
const stubReplyTimeout = 5 * time.Second

// stubSilenceWindow is how long a test waits to see that no reply comes. The
// tests that use it first prove the stub has handled the query that gets no
// reply, by reading the reply to a query sent after it, so the window only
// catches a reply that is late on top of that.
const stubSilenceWindow = 200 * time.Millisecond

// serveDNSStub binds a stub on 127.0.0.1 with a port the kernel picks and
// serves it until the test ends, failing the test when Serve returns an
// error.
func serveDNSStub(t *testing.T) *mockapi.DNSStub {
	t.Helper()
	stub, stop := startStub(t)
	t.Cleanup(func() {
		if err := stop(); err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return stub
}

// stubQuery returns a query for name and typ with the given ID and RD bit,
// carrying an OPT record that offers 1232 bytes when edns is set.
func stubQuery(t *testing.T, id uint16, name string, typ dnsmessage.Type, rd, edns bool) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: rd})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	if edns {
		if err := b.StartAdditionals(); err != nil {
			t.Fatal(err)
		}
		var hdr dnsmessage.ResourceHeader
		if err := hdr.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
			t.Fatal(err)
		}
		if err := b.OPTResource(hdr, dnsmessage.OPTResource{}); err != nil {
			t.Fatal(err)
		}
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// dialStub opens a connection to the stub over network, "udp" or "tcp",
// closed when the test ends.
func dialStub(t *testing.T, network string, addr netip.AddrPort) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout(network, addr.String(), stubReplyTimeout)
	if err != nil {
		t.Fatalf("dial %s %s: %v", network, addr, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// sendStub writes msg to conn, framed by its two-byte length when conn is a
// TCP connection.
func sendStub(t *testing.T, conn net.Conn, msg []byte) {
	t.Helper()
	if _, ok := conn.(*net.TCPConn); ok {
		msg = append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)
	}
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
}

// readStub reads one reply from conn within d, unframing it when conn is a
// TCP connection, and returns the read error as it is.
func readStub(conn net.Conn, d time.Duration) ([]byte, error) {
	if err := conn.SetReadDeadline(time.Now().Add(d)); err != nil {
		return nil, err
	}
	if _, ok := conn.(*net.TCPConn); ok {
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return nil, err
		}
		msg := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, msg); err != nil {
			return nil, err
		}
		return msg, nil
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// unpackReply reads one reply from conn and unpacks it, failing the test when
// none comes within stubReplyTimeout or it does not parse.
func unpackReply(t *testing.T, conn net.Conn) dnsmessage.Message {
	t.Helper()
	raw, err := readStub(conn, stubReplyTimeout)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(raw); err != nil {
		t.Fatalf("unpack reply %x: %v", raw, err)
	}
	return m
}

// TestDNSStub_Answers pins what the stub answers, over UDP and over TCP: an
// A query gets DNSStubAddress, a name whose first label is nx gets NXDOMAIN
// in any case, any other type gets NOERROR without a record, and every reply
// carries the query's ID, RD bit and question with QR and RA set, and an OPT
// record exactly when the query carried one.
func TestDNSStub_Answers(t *testing.T) {
	stub := serveDNSStub(t)
	stubA := dnsmessage.AResource{A: netip.MustParseAddr(mockapi.DNSStubAddress).As4()}
	if stubA.A != [4]byte{198, 51, 100, 53} {
		t.Fatalf("DNSStubAddress = %s, want 198.51.100.53", mockapi.DNSStubAddress)
	}
	tests := []struct {
		name    string
		qname   string
		qtype   dnsmessage.Type
		rd      bool
		edns    bool
		rcode   dnsmessage.RCode
		answers bool
	}{
		{name: "A", qname: "host.fwd.e2e.test.", qtype: dnsmessage.TypeA, rd: true, rcode: dnsmessage.RCodeSuccess, answers: true},
		{name: "A without RD in mixed case", qname: "Host.Other.E2E.Test.", qtype: dnsmessage.TypeA, rcode: dnsmessage.RCodeSuccess, answers: true},
		{name: "A with OPT", qname: "db.corp.example.com.", qtype: dnsmessage.TypeA, rd: true, edns: true, rcode: dnsmessage.RCodeSuccess, answers: true},
		{name: "nx", qname: "nx.fwd.e2e.test.", qtype: dnsmessage.TypeA, rd: true, rcode: dnsmessage.RCodeNameError},
		{name: "NX AAAA with OPT", qname: "NX.example.com.", qtype: dnsmessage.TypeAAAA, rd: true, edns: true, rcode: dnsmessage.RCodeNameError},
		{name: "nx as a later label", qname: "host.nx.e2e.test.", qtype: dnsmessage.TypeA, rd: true, rcode: dnsmessage.RCodeSuccess, answers: true},
		{name: "AAAA", qname: "host.fwd.e2e.test.", qtype: dnsmessage.TypeAAAA, rd: true, rcode: dnsmessage.RCodeSuccess},
		{name: "TXT", qname: "host.fwd.e2e.test.", qtype: dnsmessage.TypeTXT, rd: true, rcode: dnsmessage.RCodeSuccess},
	}
	for _, network := range []string{"udp", "tcp"} {
		for i, tt := range tests {
			t.Run(network+"/"+tt.name, func(t *testing.T) {
				id := uint16(0x5300 + i)
				query := stubQuery(t, id, tt.qname, tt.qtype, tt.rd, tt.edns)
				conn := dialStub(t, network, stub.Addr())
				sendStub(t, conn, query)
				got := unpackReply(t, conn)

				want := dnsmessage.Header{
					ID:                 id,
					Response:           true,
					RecursionDesired:   tt.rd,
					RecursionAvailable: true,
					RCode:              tt.rcode,
				}
				if got.Header != want {
					t.Errorf("header = %+v, want %+v", got.Header, want)
				}
				wantQ := []dnsmessage.Question{{Name: dnsmessage.MustNewName(tt.qname), Type: tt.qtype, Class: dnsmessage.ClassINET}}
				if !reflect.DeepEqual(got.Questions, wantQ) {
					t.Errorf("questions = %+v, want %+v", got.Questions, wantQ)
				}
				if len(got.Authorities) != 0 {
					t.Errorf("authorities = %+v, want none", got.Authorities)
				}
				if tt.answers {
					if len(got.Answers) != 1 {
						t.Fatalf("answers = %+v, want one A record", got.Answers)
					}
					a := got.Answers[0]
					wantH := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(tt.qname), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 10, Length: 4}
					if a.Header != wantH {
						t.Errorf("answer header = %+v, want %+v", a.Header, wantH)
					}
					if body, ok := a.Body.(*dnsmessage.AResource); !ok || *body != stubA {
						t.Errorf("answer body = %+v, want %s", a.Body, mockapi.DNSStubAddress)
					}
				} else if len(got.Answers) != 0 {
					t.Errorf("answers = %+v, want none", got.Answers)
				}
				var opts int
				for _, r := range got.Additionals {
					if r.Header.Type != dnsmessage.TypeOPT {
						t.Errorf("additional %+v, want only an OPT record", r.Header)
						continue
					}
					opts++
					if size := r.Header.Class; size != 1232 {
						t.Errorf("OPT payload size = %d, want 1232", size)
					}
				}
				wantOpts := 0
				if tt.edns {
					wantOpts = 1
				}
				if opts != wantOpts {
					t.Errorf("reply carries %d OPT records, want %d", opts, wantOpts)
				}
			})
		}
	}
}

// TestDNSStub_DropGetsNoReply pins that a name whose first label is drop, in
// any case, gets no reply over UDP or TCP. The stub handles the messages of a
// socket in order, so the reply to an A query sent after the dropped one
// coming first proves no reply was sent before it, and a short wait after it
// that none comes late.
func TestDNSStub_DropGetsNoReply(t *testing.T) {
	stub := serveDNSStub(t)
	for _, network := range []string{"udp", "tcp"} {
		for _, name := range []string{"drop.fwd.e2e.test.", "DROP.example.com."} {
			t.Run(network+"/"+name, func(t *testing.T) {
				conn := dialStub(t, network, stub.Addr())
				sendStub(t, conn, stubQuery(t, 0xd0d0, name, dnsmessage.TypeA, true, false))
				sendStub(t, conn, stubQuery(t, 0xa0a0, "host.fwd.e2e.test.", dnsmessage.TypeA, true, false))
				if got := unpackReply(t, conn); got.ID != 0xa0a0 {
					t.Fatalf("first reply has ID %#04x, want the A query's 0xa0a0", got.ID)
				}
				raw, err := readStub(conn, stubSilenceWindow)
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("read after the A reply = %x, %v; want no reply until the deadline", raw, err)
				}
			})
		}
	}
}

// TestDNSStub_TCPServesSeveralQueriesOnOneConnection pins that a TCP
// connection carries one query after the other, including two sent before
// either reply is read, and gets the replies in order.
func TestDNSStub_TCPServesSeveralQueriesOnOneConnection(t *testing.T) {
	stub := serveDNSStub(t)
	conn := dialStub(t, "tcp", stub.Addr())
	sendStub(t, conn, stubQuery(t, 1, "one.fwd.e2e.test.", dnsmessage.TypeA, true, false))
	sendStub(t, conn, stubQuery(t, 2, "nx.fwd.e2e.test.", dnsmessage.TypeA, true, false))
	for _, want := range []struct {
		id    uint16
		rcode dnsmessage.RCode
	}{{1, dnsmessage.RCodeSuccess}, {2, dnsmessage.RCodeNameError}} {
		got := unpackReply(t, conn)
		if got.ID != want.id || got.RCode != want.rcode {
			t.Errorf("reply ID %d rcode %v, want ID %d rcode %v", got.ID, got.RCode, want.id, want.rcode)
		}
	}
	sendStub(t, conn, stubQuery(t, 3, "three.fwd.e2e.test.", dnsmessage.TypeAAAA, true, false))
	if got := unpackReply(t, conn); got.ID != 3 || len(got.Answers) != 0 {
		t.Errorf("third reply ID %d with %d answers, want ID 3 with none", got.ID, len(got.Answers))
	}
}

// TestDNSStub_ListenBindsOnePortForBoth pins that ListenDNS on port 0 binds
// UDP and TCP on the one port Addr reports.
func TestDNSStub_ListenBindsOnePortForBoth(t *testing.T) {
	stub := serveDNSStub(t)
	addr := stub.Addr()
	if addr.Addr() != netip.MustParseAddr("127.0.0.1") || addr.Port() == 0 {
		t.Fatalf("Addr() = %s, want 127.0.0.1 with the port the kernel chose", addr)
	}
	for _, network := range []string{"udp", "tcp"} {
		conn := dialStub(t, network, addr)
		sendStub(t, conn, stubQuery(t, 7, "host.fwd.e2e.test.", dnsmessage.TypeA, true, false))
		if got := unpackReply(t, conn); got.ID != 7 {
			t.Errorf("%s reply ID %d, want 7", network, got.ID)
		}
	}
}

// TestDNSStub_ListenFailsWhenEitherPortIsTaken pins that ListenDNS fails when
// the UDP or the TCP port is taken, and that a failed TCP bind closes the UDP
// socket that did bind.
func TestDNSStub_ListenFailsWhenEitherPortIsTaken(t *testing.T) {
	udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	if stub, err := mockapi.ListenDNS(udp.LocalAddr().String()); err == nil {
		t.Errorf("ListenDNS on a taken UDP port = %s, want an error", stub.Addr())
	}

	// The port comes from a stub, which bound it for UDP and TCP alike. A
	// port the kernel picks for TCP alone need not be free for UDP: on
	// Windows a UDP bind on one failed with WSAEACCES.
	bound, stop := startStub(t)
	taken := bound.Addr()
	if err := stop(); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	tcp, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(taken))
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	if stub, err := mockapi.ListenDNS(taken.String()); err == nil {
		t.Errorf("ListenDNS on a taken TCP port = %s, want an error", stub.Addr())
	}
	freed, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(taken))
	if err != nil {
		t.Fatalf("UDP bind of %s after the failed ListenDNS: %v, want the stub's UDP socket closed", taken, err)
	}
	_ = freed.Close()
}

// startStub binds a stub on 127.0.0.1 with a port the kernel picks and
// serves it until stop is called, as serveUntilStop does.
func startStub(t *testing.T) (stub *mockapi.DNSStub, stop func() error) {
	t.Helper()
	stub, err := mockapi.ListenDNS("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenDNS: %v", err)
	}
	return stub, serveUntilStop(t, stub.Serve)
}

// serveUntilStop runs serve, a stub's Serve, until stop is called, which
// waits for it and returns its result.
func serveUntilStop(t *testing.T, serve func(context.Context) error) (stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() { done <- serve(ctx) }()
	return func() error {
		cancel()
		// The ceiling is half the DNS stub's 10-second idle deadline, so its
		// Serve returning within it is Serve closing an open connection, not
		// the connection's deadline passing.
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			t.Fatal("Serve did not return after its context ended")
			return nil
		}
	}
}

// TestDNSStub_ServeClosesOpenConnections pins that Serve returns nil once its
// context ends, closing a TCP connection that waits for its next query
// rather than waiting for the idle deadline.
func TestDNSStub_ServeClosesOpenConnections(t *testing.T) {
	stub, stop := startStub(t)
	conn := dialStub(t, "tcp", stub.Addr())
	sendStub(t, conn, stubQuery(t, 9, "host.fwd.e2e.test.", dnsmessage.TypeA, true, false))
	if got := unpackReply(t, conn); got.ID != 9 {
		t.Fatalf("reply ID %d, want 9", got.ID)
	}

	if err := stop(); err != nil {
		t.Errorf("Serve = %v, want nil", err)
	}
	if raw, err := readStub(conn, stubReplyTimeout); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("read on the open connection after Serve = %x, %v; want the stub's close", raw, err)
	}
}

// TestDNSStub_ServeReleasesThePorts pins that both sockets are closed once
// Serve returns, so a new stub binds the same address. The stub sees UDP
// only: a TCP connection the stub closed would leave the port in TIME_WAIT,
// which says nothing about the listener.
func TestDNSStub_ServeReleasesThePorts(t *testing.T) {
	stub, stop := startStub(t)
	conn := dialStub(t, "udp", stub.Addr())
	sendStub(t, conn, stubQuery(t, 10, "host.fwd.e2e.test.", dnsmessage.TypeA, true, false))
	if got := unpackReply(t, conn); got.ID != 10 {
		t.Fatalf("reply ID %d, want 10", got.ID)
	}
	if err := stop(); err != nil {
		t.Errorf("Serve = %v, want nil", err)
	}

	again, err := mockapi.ListenDNS(stub.Addr().String())
	if err != nil {
		t.Fatalf("ListenDNS on %s after Serve returned: %v, want both ports free", stub.Addr(), err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := again.Serve(ctx); err != nil {
		t.Errorf("Serve of the stub bound again = %v, want nil", err)
	}
}

// siteInstances returns the two uplink Nodes the DNS-SD tests publish under
// site.e2e. The second one's name is in mixed case, which its PTR record
// keeps.
func siteInstances() []mockapi.DNSSDInstance {
	return []mockapi.DNSSDInstance{
		{
			Name: "node-a", Target: "host-a", Address: "192.0.2.10",
			Port: 8450, Priority: 10, Weight: 5,
			TXT: []string{"id=0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d3", "fp=fingerprint-a", "cp=mock-api:8444"},
		},
		{
			Name: "Node-B", Target: "host-b", Address: "192.0.2.11",
			Port: 8451, Priority: 20, Weight: 0,
			TXT: []string{"id=0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d4", "fp=fingerprint-b"},
		},
	}
}

// askStub sends one query for name and typ with the given ID, RD set and no
// OPT record to addr over network, "udp" or "tcp", and returns the reply.
func askStub(t *testing.T, addr netip.AddrPort, network string, id uint16, name string, typ dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	conn := dialStub(t, network, addr)
	sendStub(t, conn, stubQuery(t, id, name, typ, true, false))
	return unpackReply(t, conn)
}

// checkReply fails the test unless reply answers the query askStub sent
// with id, name and typ: the query's ID, RD bit and question with QR and RA
// set, rcode, no authority or additional record, and exactly the answers
// want, in order, each owned by name with class IN and a TTL of 10.
func checkReply(t *testing.T, reply dnsmessage.Message, id uint16, name string, typ dnsmessage.Type, rcode dnsmessage.RCode, want ...dnsmessage.ResourceBody) {
	t.Helper()
	wantH := dnsmessage.Header{ID: id, Response: true, RecursionDesired: true, RecursionAvailable: true, RCode: rcode}
	if reply.Header != wantH {
		t.Errorf("header = %+v, want %+v", reply.Header, wantH)
	}
	wantQ := []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}}
	if !reflect.DeepEqual(reply.Questions, wantQ) {
		t.Errorf("questions = %+v, want %+v", reply.Questions, wantQ)
	}
	if len(reply.Authorities) != 0 || len(reply.Additionals) != 0 {
		t.Errorf("authorities %#v and additionals %#v, want none", reply.Authorities, reply.Additionals)
	}
	got := make([]dnsmessage.Resource, len(reply.Answers))
	for i, r := range reply.Answers {
		r.Header.Length = 0
		got[i] = r
	}
	wantA := make([]dnsmessage.Resource, len(want))
	for i, body := range want {
		hdr := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET, TTL: 10}
		wantA[i] = dnsmessage.Resource{Header: hdr, Body: body}
	}
	if !reflect.DeepEqual(got, wantA) {
		t.Errorf("answers = %#v, want %#v", got, wantA)
	}
}

// ptrRecord returns the body of a PTR record that points at name.
func ptrRecord(name string) *dnsmessage.PTRResource {
	return &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(name)}
}

// srvRecord returns the body of an SRV record with the given fields.
func srvRecord(priority, weight, port uint16, target string) *dnsmessage.SRVResource {
	return &dnsmessage.SRVResource{Priority: priority, Weight: weight, Port: port, Target: dnsmessage.MustNewName(target)}
}

// txtRecord returns the body of a TXT record with the strings txt.
func txtRecord(txt ...string) *dnsmessage.TXTResource {
	return &dnsmessage.TXTResource{TXT: txt}
}

// aRecord returns the body of an A record with the IPv4 address addr.
func aRecord(addr string) *dnsmessage.AResource {
	return &dnsmessage.AResource{A: netip.MustParseAddr(addr).As4()}
}

// TestDNSStub_DNSSDAnswers pins what the stub answers, over UDP and TCP, for
// a set DNS-SD domain site.e2e with two instances: one PTR record per
// instance at the service name, the SRV and TXT records at each instance
// name, the A record at each target, NOERROR without a record for another
// type at those names, and NXDOMAIN for every other name under site.e2e,
// whatever its first label. A name outside the domain keeps the A record
// DNSStubAddress, and a name under the nested domain east.site.e2e gets that
// domain's answer. The instances are changed after SetDNSSDDomain, which
// must not reach the stub's copy.
func TestDNSStub_DNSSDAnswers(t *testing.T) {
	stub := serveDNSStub(t)
	instances := siteInstances()
	stub.SetDNSSDDomain("site.e2e", instances)
	stub.SetDNSSDDomain("east.site.e2e", []mockapi.DNSSDInstance{
		{Name: "node-e", Target: "host-e", Address: "192.0.2.20", Port: 8452, Priority: 1, Weight: 1, TXT: []string{"id=e"}},
	})
	instances[0].Name = "changed"
	instances[0].Address = "192.0.2.99"
	instances[0].TXT[0] = "changed"

	tests := []struct {
		name  string
		qname string
		qtype dnsmessage.Type
		rcode dnsmessage.RCode
		want  []dnsmessage.ResourceBody
	}{
		{name: "PTR at the service name", qname: "_plexd-uplink._tcp.site.e2e.", qtype: dnsmessage.TypePTR, want: []dnsmessage.ResourceBody{
			ptrRecord("node-a._plexd-uplink._tcp.site.e2e."),
			ptrRecord("Node-B._plexd-uplink._tcp.site.e2e."),
		}},
		{name: "SRV at node-a", qname: "node-a._plexd-uplink._tcp.site.e2e.", qtype: dnsmessage.TypeSRV, want: []dnsmessage.ResourceBody{
			srvRecord(10, 5, 8450, "host-a.site.e2e."),
		}},
		{name: "TXT at node-a", qname: "node-a._plexd-uplink._tcp.site.e2e.", qtype: dnsmessage.TypeTXT, want: []dnsmessage.ResourceBody{
			txtRecord("id=0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d3", "fp=fingerprint-a", "cp=mock-api:8444"),
		}},
		{name: "SRV at Node-B in another case", qname: "NODE-B._Plexd-Uplink._TCP.Site.E2E.", qtype: dnsmessage.TypeSRV, want: []dnsmessage.ResourceBody{
			srvRecord(20, 0, 8451, "host-b.site.e2e."),
		}},
		{name: "TXT at Node-B", qname: "node-b._plexd-uplink._tcp.site.e2e.", qtype: dnsmessage.TypeTXT, want: []dnsmessage.ResourceBody{
			txtRecord("id=0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d4", "fp=fingerprint-b"),
		}},
		{name: "A at host-a", qname: "host-a.site.e2e.", qtype: dnsmessage.TypeA, want: []dnsmessage.ResourceBody{aRecord("192.0.2.10")}},
		{name: "A at host-b", qname: "Host-B.site.e2e.", qtype: dnsmessage.TypeA, want: []dnsmessage.ResourceBody{aRecord("192.0.2.11")}},
		{name: "SRV at the service name", qname: "_plexd-uplink._tcp.site.e2e.", qtype: dnsmessage.TypeSRV},
		{name: "A at an instance name", qname: "node-a._plexd-uplink._tcp.site.e2e.", qtype: dnsmessage.TypeA},
		{name: "AAAA at a target", qname: "host-a.site.e2e.", qtype: dnsmessage.TypeAAAA},
		{name: "A at other.site.e2e", qname: "other.site.e2e.", qtype: dnsmessage.TypeA, rcode: dnsmessage.RCodeNameError},
		{name: "PTR at another service", qname: "_other._tcp.site.e2e.", qtype: dnsmessage.TypePTR, rcode: dnsmessage.RCodeNameError},
		{name: "SRV at an instance not set", qname: "node-c._plexd-uplink._tcp.site.e2e.", qtype: dnsmessage.TypeSRV, rcode: dnsmessage.RCodeNameError},
		{name: "A at the domain", qname: "site.e2e.", qtype: dnsmessage.TypeA, rcode: dnsmessage.RCodeNameError},
		{name: "drop under the domain", qname: "drop.site.e2e.", qtype: dnsmessage.TypeA, rcode: dnsmessage.RCodeNameError},
		{name: "PTR in the nested domain", qname: "_plexd-uplink._tcp.east.site.e2e.", qtype: dnsmessage.TypePTR, want: []dnsmessage.ResourceBody{
			ptrRecord("node-e._plexd-uplink._tcp.east.site.e2e."),
		}},
		{name: "A outside the domain", qname: "mock-api.", qtype: dnsmessage.TypeA, want: []dnsmessage.ResourceBody{aRecord(mockapi.DNSStubAddress)}},
	}
	for _, network := range []string{"udp", "tcp"} {
		for i, tt := range tests {
			t.Run(network+"/"+tt.name, func(t *testing.T) {
				id := uint16(0x6400 + i)
				reply := askStub(t, stub.Addr(), network, id, tt.qname, tt.qtype)
				checkReply(t, reply, id, tt.qname, tt.qtype, tt.rcode, tt.want...)
			})
		}
	}
}

// TestDNSStub_DNSSDQueriesCounts pins that DNSSDQueries has its three keys
// at 0 before any query, and counts one PTR, SRV and TXT query each, asked
// over UDP and TCP, for names in a set domain, but neither an A query in it
// nor a PTR or TXT query outside every set domain.
func TestDNSStub_DNSSDQueriesCounts(t *testing.T) {
	stub := serveDNSStub(t)
	want := map[string]int{"PTR": 0, "SRV": 0, "TXT": 0}
	if got := stub.DNSSDQueries(); !reflect.DeepEqual(got, want) {
		t.Fatalf("DNSSDQueries() before any query = %v, want %v", got, want)
	}
	stub.SetDNSSDDomain("site.e2e", siteInstances())

	for i, q := range []struct {
		network string
		name    string
		typ     dnsmessage.Type
	}{
		{"udp", "_plexd-uplink._tcp.site.e2e.", dnsmessage.TypePTR},
		{"tcp", "node-a._plexd-uplink._tcp.site.e2e.", dnsmessage.TypeSRV},
		{"udp", "Node-B._plexd-uplink._tcp.site.e2e.", dnsmessage.TypeTXT},
		{"tcp", "host-a.site.e2e.", dnsmessage.TypeA},
		{"udp", "_plexd-uplink._tcp.elsewhere.e2e.", dnsmessage.TypePTR},
		{"tcp", "host.fwd.e2e.test.", dnsmessage.TypeTXT},
	} {
		// The reply comes after the stub counted its query.
		if got := askStub(t, stub.Addr(), q.network, uint16(0x6500+i), q.name, q.typ); got.ID != uint16(0x6500+i) {
			t.Fatalf("%s %v reply ID %#04x, want %#04x", q.name, q.typ, got.ID, 0x6500+i)
		}
	}
	want = map[string]int{"PTR": 1, "SRV": 1, "TXT": 1}
	if got := stub.DNSSDQueries(); !reflect.DeepEqual(got, want) {
		t.Errorf("DNSSDQueries() = %v, want %v", got, want)
	}
}

// TestDNSStub_DeleteDNSSDDomainRestoresTheAnswers pins that once
// DeleteDNSSDDomain removed a domain, which it finds in another case and
// without the trailing dot SetDNSSDDomain got, its names get the answers of
// a name under no set domain again: the PTR at the service name NOERROR
// without a record, and an A query DNSStubAddress at a target and at a name
// that got NXDOMAIN before. The queries counted before stay counted, and
// DeleteDNSSDDomain reports false for a domain that is not set.
func TestDNSStub_DeleteDNSSDDomainRestoresTheAnswers(t *testing.T) {
	stub := serveDNSStub(t)
	stub.SetDNSSDDomain("Site.E2E.", siteInstances())
	const service = "_plexd-uplink._tcp.site.e2e."
	reply := askStub(t, stub.Addr(), "udp", 1, service, dnsmessage.TypePTR)
	checkReply(t, reply, 1, service, dnsmessage.TypePTR, dnsmessage.RCodeSuccess,
		ptrRecord("node-a._plexd-uplink._tcp.site.e2e."), ptrRecord("Node-B._plexd-uplink._tcp.site.e2e."))
	reply = askStub(t, stub.Addr(), "udp", 2, "other.site.e2e.", dnsmessage.TypeA)
	checkReply(t, reply, 2, "other.site.e2e.", dnsmessage.TypeA, dnsmessage.RCodeNameError)

	if !stub.DeleteDNSSDDomain("site.e2e") {
		t.Fatal(`DeleteDNSSDDomain("site.e2e") = false, want true for the domain set as "Site.E2E."`)
	}
	for _, network := range []string{"udp", "tcp"} {
		reply = askStub(t, stub.Addr(), network, 3, service, dnsmessage.TypePTR)
		checkReply(t, reply, 3, service, dnsmessage.TypePTR, dnsmessage.RCodeSuccess)
		reply = askStub(t, stub.Addr(), network, 4, "host-a.site.e2e.", dnsmessage.TypeA)
		checkReply(t, reply, 4, "host-a.site.e2e.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, aRecord(mockapi.DNSStubAddress))
		reply = askStub(t, stub.Addr(), network, 5, "other.site.e2e.", dnsmessage.TypeA)
		checkReply(t, reply, 5, "other.site.e2e.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, aRecord(mockapi.DNSStubAddress))
	}

	want := map[string]int{"PTR": 1, "SRV": 0, "TXT": 0}
	if got := stub.DNSSDQueries(); !reflect.DeepEqual(got, want) {
		t.Errorf("DNSSDQueries() after the delete = %v, want %v", got, want)
	}
	for _, domain := range []string{"site.e2e", "never-set.e2e"} {
		if stub.DeleteDNSSDDomain(domain) {
			t.Errorf("DeleteDNSSDDomain(%q) = true, want false for a domain that is not set", domain)
		}
	}
}

// TestDNSStub_DNSSDEdgeInstances pins the answers for an instance without
// TXT strings, which gets the empty TXT record of RFC 6763 section 6.1, for
// a target whose address is not IPv4, which is defined but has no A record,
// and for an instance whose port does not fit 16 bits, whose SRV query gets
// no reply: the reply to an A query sent after it on the same connection
// comes first, and none follows.
func TestDNSStub_DNSSDEdgeInstances(t *testing.T) {
	stub := serveDNSStub(t)
	stub.SetDNSSDDomain("site.e2e", []mockapi.DNSSDInstance{
		{Name: "bare", Target: "v6-host", Address: "2001:db8::1", Port: 8450},
		{Name: "wide", Target: "wide-host", Address: "192.0.2.12", Port: 70000},
	})
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			const bare = "bare._plexd-uplink._tcp.site.e2e."
			checkReply(t, askStub(t, stub.Addr(), network, 1, bare, dnsmessage.TypeTXT), 1, bare, dnsmessage.TypeTXT,
				dnsmessage.RCodeSuccess, txtRecord(""))
			checkReply(t, askStub(t, stub.Addr(), network, 2, "v6-host.site.e2e.", dnsmessage.TypeA), 2, "v6-host.site.e2e.",
				dnsmessage.TypeA, dnsmessage.RCodeSuccess)

			conn := dialStub(t, network, stub.Addr())
			sendStub(t, conn, stubQuery(t, 3, "wide._plexd-uplink._tcp.site.e2e.", dnsmessage.TypeSRV, true, false))
			sendStub(t, conn, stubQuery(t, 4, "wide-host.site.e2e.", dnsmessage.TypeA, true, false))
			if got := unpackReply(t, conn); got.ID != 4 {
				t.Fatalf("first reply has ID %d, want the A query's 4", got.ID)
			}
			raw, err := readStub(conn, stubSilenceWindow)
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("read after the A reply = %x, %v; want no reply until the deadline", raw, err)
			}
		})
	}
}

// TestDNSStub_ZeroValueKeepsDNSSDDomains pins that the zero DNSStub, which
// serves nothing, sets, deletes and counts DNS-SD domains.
func TestDNSStub_ZeroValueKeepsDNSSDDomains(t *testing.T) {
	var stub mockapi.DNSStub
	want := map[string]int{"PTR": 0, "SRV": 0, "TXT": 0}
	if got := stub.DNSSDQueries(); !reflect.DeepEqual(got, want) {
		t.Errorf("DNSSDQueries() = %v, want %v", got, want)
	}
	if stub.DeleteDNSSDDomain("site.e2e") {
		t.Error("DeleteDNSSDDomain before any SetDNSSDDomain = true, want false")
	}
	stub.SetDNSSDDomain("site.e2e", nil)
	if !stub.DeleteDNSSDDomain("site.e2e.") {
		t.Error("DeleteDNSSDDomain after SetDNSSDDomain = false, want true")
	}
}

// TestDNSStub_DNSSDDomainsChangeWhileServing sets and deletes a domain while
// queries for its names go to the stub over UDP and TCP, so the race
// detector sees the serving goroutines and the DNS-SD methods meet. Each
// query must get its reply, whichever answer it is.
func TestDNSStub_DNSSDDomainsChangeWhileServing(t *testing.T) {
	stub := serveDNSStub(t)
	done := make(chan struct{})
	changed := make(chan struct{})
	go func() {
		defer close(changed)
		for {
			select {
			case <-done:
				return
			default:
			}
			stub.SetDNSSDDomain("site.e2e", siteInstances())
			_ = stub.DNSSDQueries()
			_ = stub.DeleteDNSSDDomain("site.e2e")
		}
	}()
	defer func() {
		close(done)
		<-changed
	}()
	for _, network := range []string{"udp", "tcp"} {
		conn := dialStub(t, network, stub.Addr())
		for i := range 50 {
			id := uint16(0x6600 + i)
			sendStub(t, conn, stubQuery(t, id, "_plexd-uplink._tcp.site.e2e.", dnsmessage.TypePTR, true, false))
			if got := unpackReply(t, conn); got.ID != id || got.RCode != dnsmessage.RCodeSuccess {
				t.Fatalf("%s reply ID %#04x rcode %v, want ID %#04x NOERROR", network, got.ID, got.RCode, id)
			}
		}
	}
}
