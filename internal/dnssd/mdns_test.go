package dnssd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeDatagram is one datagram on a fakeLink. For a datagram that arrives
// at a socket, peer is its source and ifi the arrival interface ReadFrom
// reports, nil for none. For one a socket sent, peer is its destination,
// the family's group at port 5353 for WriteTo, and ifi the interface it
// went out, nil for WriteToAddr.
type fakeDatagram struct {
	data []byte
	peer netip.AddrPort
	ifi  *net.Interface
}

// fakeLink is an in-memory network for the mdnsConn sockets of the tests.
// Its open method is openMDNS while the test runs: it opens a fakeConn per
// call, the ones on port 0 at ports from 49152 up, and keeps every socket
// it opened. The hooks, which the test sets before the code under test
// runs, script failures and answers.
type fakeLink struct {
	// openErr, when set, returns the error openMDNS gives for network and
	// port, or nil to open the socket.
	openErr func(network string, port int) error
	// joinErr, when set, returns the error JoinGroup gives for a socket of
	// network on ifi, or nil to join.
	joinErr func(network string, ifi *net.Interface) error
	// writeErr, when set, returns the error WriteTo gives for a socket of
	// network out ifi, or nil to send.
	writeErr func(network string, ifi *net.Interface) error
	// respond, when set, is called with every datagram a socket sent, once
	// the socket recorded it, and the datagrams it returns arrive at that
	// socket.
	respond func(c *fakeConn, sent fakeDatagram) []fakeDatagram

	mu       sync.Mutex
	conns    []*fakeConn
	nextPort int
}

// newFakeLink returns a fakeLink that is openMDNS until the test ends.
func newFakeLink(t *testing.T) *fakeLink {
	t.Helper()
	l := &fakeLink{nextPort: 49152}
	old := openMDNS
	openMDNS = l.open
	t.Cleanup(func() { openMDNS = old })
	return l
}

// open is the fakeLink's openMDNS.
func (l *fakeLink) open(network string, port int) (mdnsConn, error) {
	if network != "udp4" && network != "udp6" {
		return nil, fmt.Errorf("fake mDNS: network %q", network)
	}
	if l.openErr != nil {
		if err := l.openErr(network, port); err != nil {
			return nil, err
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if port == 0 {
		port = l.nextPort
		l.nextPort++
	}
	c := &fakeConn{link: l, network: network, port: port, changed: make(chan struct{})}
	l.conns = append(l.conns, c)
	return c, nil
}

// sockets returns every socket the link opened, in order.
func (l *fakeLink) sockets() []*fakeConn {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.conns)
}

// socket returns the socket of network the link opened last, failing the
// test when there is none.
func (l *fakeLink) socket(t *testing.T, network string) *fakeConn {
	t.Helper()
	conns := l.sockets()
	for i := len(conns) - 1; i >= 0; i-- {
		if conns[i].network == network {
			return conns[i]
		}
	}
	t.Fatalf("no %s socket opened", network)
	return nil
}

// checkAllClosed fails the test unless every socket the link opened is
// closed.
func (l *fakeLink) checkAllClosed(t *testing.T) {
	t.Helper()
	for _, c := range l.sockets() {
		if !c.isClosed() {
			t.Errorf("%s socket on port %d is open", c.network, c.port)
		}
	}
}

// fakeConn is a socket on a fakeLink. Datagrams arrive in its inbox
// through deliver or the link's respond hook, ReadFrom takes them in
// order, and a read deadline and Close end a blocked ReadFrom as on a
// system socket. It records the interfaces it joined and the datagrams it
// sent.
type fakeConn struct {
	link    *fakeLink
	network string
	port    int

	mu sync.Mutex
	// changed is closed and replaced at every change of the socket's
	// state, so a blocked ReadFrom or waitSent looks again.
	changed  chan struct{}
	inbox    []fakeDatagram
	deadline time.Time
	closed   bool
	joined   []net.Interface
	sent     []fakeDatagram
}

// notifyLocked wakes everything that waits for a change of c. c.mu is
// held.
func (c *fakeConn) notifyLocked() {
	close(c.changed)
	c.changed = make(chan struct{})
}

// group returns the mDNS group of c's family at port 5353.
func (c *fakeConn) group() netip.AddrPort {
	if c.network == "udp4" {
		return netip.AddrPortFrom(mdnsGroup4, mdnsPort)
	}
	return netip.AddrPortFrom(mdnsGroup6, mdnsPort)
}

// JoinGroup records ifi, unless the link's joinErr refuses it.
func (c *fakeConn) JoinGroup(ifi *net.Interface) error {
	if c.link.joinErr != nil {
		if err := c.link.joinErr(c.network, ifi); err != nil {
			return err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	c.joined = append(c.joined, *ifi)
	c.notifyLocked()
	return nil
}

// WriteTo records b as sent to the group out ifi, unless the link's
// writeErr refuses it, and delivers what the link's respond hook returns.
func (c *fakeConn) WriteTo(b []byte, ifi *net.Interface) error {
	if c.link.writeErr != nil {
		if err := c.link.writeErr(c.network, ifi); err != nil {
			return err
		}
	}
	d := fakeDatagram{data: slices.Clone(b), peer: c.group()}
	if ifi != nil {
		out := *ifi
		d.ifi = &out
	}
	return c.send(d)
}

// WriteToAddr records b as sent to dst and delivers what the link's
// respond hook returns.
func (c *fakeConn) WriteToAddr(b []byte, dst netip.AddrPort) error {
	return c.send(fakeDatagram{data: slices.Clone(b), peer: dst})
}

// send records d and delivers the link's answers to it.
func (c *fakeConn) send(d fakeDatagram) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	c.sent = append(c.sent, d)
	c.notifyLocked()
	c.mu.Unlock()
	if c.link.respond != nil {
		c.deliver(c.link.respond(c, d)...)
	}
	return nil
}

// deliver puts ds in c's inbox, in order. A closed socket drops them.
func (c *fakeConn) deliver(ds ...fakeDatagram) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || len(ds) == 0 {
		return
	}
	for _, d := range ds {
		d.data = slices.Clone(d.data)
		c.inbox = append(c.inbox, d)
	}
	c.notifyLocked()
}

// ReadFrom takes the first datagram of the inbox, waiting for one until
// the read deadline passes or the socket closes. As on a system socket, a
// passed deadline fails the read even with datagrams waiting, and a
// datagram longer than b is cut to len(b).
func (c *fakeConn) ReadFrom(b []byte) (int, net.Addr, *net.Interface, error) {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return 0, nil, nil, net.ErrClosed
		}
		deadline := c.deadline
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			c.mu.Unlock()
			return 0, nil, nil, os.ErrDeadlineExceeded
		}
		if len(c.inbox) > 0 {
			d := c.inbox[0]
			c.inbox = c.inbox[1:]
			c.mu.Unlock()
			return copy(b, d.data), net.UDPAddrFromAddrPort(d.peer), d.ifi, nil
		}
		changed := c.changed
		c.mu.Unlock()
		if deadline.IsZero() {
			<-changed
			continue
		}
		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-changed:
		case <-timer.C:
		}
		timer.Stop()
	}
}

// SetReadDeadline sets the deadline and wakes a blocked ReadFrom.
func (c *fakeConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	c.deadline = t
	c.notifyLocked()
	return nil
}

// LocalPort returns the port the socket opened on.
func (c *fakeConn) LocalPort() int { return c.port }

// Close closes the socket and wakes a blocked ReadFrom. A second Close
// fails with net.ErrClosed.
func (c *fakeConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	c.closed = true
	c.notifyLocked()
	return nil
}

// isClosed reports whether the socket was closed.
func (c *fakeConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// joinedNames returns the names of the interfaces the socket joined, in
// order.
func (c *fakeConn) joinedNames() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var names []string
	for _, ifi := range c.joined {
		names = append(names, ifi.Name)
	}
	return names
}

// sentDatagrams returns the datagrams the socket sent so far, in order.
func (c *fakeConn) sentDatagrams() []fakeDatagram {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.sent)
}

// waitSent waits up to five seconds until the socket sent at least n
// datagrams and returns them, failing the test when it did not.
func (c *fakeConn) waitSent(t *testing.T, n int) []fakeDatagram {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		c.mu.Lock()
		if len(c.sent) >= n {
			sent := slices.Clone(c.sent)
			c.mu.Unlock()
			return sent
		}
		changed := c.changed
		c.mu.Unlock()
		select {
		case <-changed:
		case <-timer.C:
			t.Fatalf("%s socket sent %d datagrams within 5s, want %d", c.network, len(c.sentDatagrams()), n)
		}
	}
}

// sentNames returns the names of the interfaces the datagrams ds went out,
// "" for one sent to an address.
func sentNames(ds []fakeDatagram) []string {
	var names []string
	for _, d := range ds {
		name := ""
		if d.ifi != nil {
			name = d.ifi.Name
		}
		names = append(names, name)
	}
	return names
}

// fakeInterface is an interface of the fake host: what listInterfaces
// lists and the prefixes interfaceAddrs returns for it.
type fakeInterface struct {
	ifi      net.Interface
	prefixes []netip.Prefix
	// addrErr, when set, is the error interfaceAddrs returns for it.
	addrErr error
}

// upInterface returns an eligible interface: up, broadcast and multicast,
// with index, name and the prefixes, each an address with its prefix
// length.
func upInterface(index int, name string, prefixes ...string) fakeInterface {
	f := fakeInterface{ifi: net.Interface{
		Index: index, MTU: 1500, Name: name,
		Flags: net.FlagUp | net.FlagBroadcast | net.FlagMulticast | net.FlagRunning,
	}}
	for _, p := range prefixes {
		f.prefixes = append(f.prefixes, netip.MustParsePrefix(p))
	}
	return f
}

// setInterfaces makes ifaces the host's interfaces, in order, for
// listInterfaces and interfaceAddrs until the test ends.
func setInterfaces(t *testing.T, ifaces ...fakeInterface) {
	t.Helper()
	oldList, oldAddrs := listInterfaces, interfaceAddrs
	t.Cleanup(func() { listInterfaces, interfaceAddrs = oldList, oldAddrs })
	listInterfaces = func() ([]net.Interface, error) {
		var out []net.Interface
		for _, f := range ifaces {
			out = append(out, f.ifi)
		}
		return out, nil
	}
	interfaceAddrs = func(ifi *net.Interface) ([]netip.Prefix, error) {
		for _, f := range ifaces {
			if f.ifi.Index == ifi.Index {
				return slices.Clone(f.prefixes), f.addrErr
			}
		}
		return nil, fmt.Errorf("fake host: no interface %d", ifi.Index)
	}
}

// setMDNSWait sets mdnsWait to d until the test ends.
func setMDNSWait(t *testing.T, d time.Duration) {
	t.Helper()
	old := mdnsWait
	mdnsWait = d
	t.Cleanup(func() { mdnsWait = old })
}

// The interfaces most tests run on, and the addresses of a responder on
// them.
var (
	eth0 = upInterface(2, "eth0", "192.0.2.1/24", "2001:db8:2::1/64", "fe80::1/64")
	eth1 = upInterface(3, "eth1", "198.51.100.1/24")

	// onEth0 and onEth1 are the arrival interfaces a read reports.
	onEth0 = &net.Interface{Index: 2}
	onEth1 = &net.Interface{Index: 3}

	responder4   = netip.MustParseAddrPort("192.0.2.9:5353")
	responder6   = netip.MustParseAddrPort("[fe80::9]:5353")
	responderEth = netip.MustParseAddrPort("198.51.100.9:5353")
)

// packMessage returns m packed, failing the test when it does not pack.
func packMessage(t testing.TB, m dnsmessage.Message) []byte {
	t.Helper()
	b, err := m.Pack()
	if err != nil {
		t.Fatalf("pack %+v: %v", m, err)
	}
	return b
}

// mdnsResponse returns an mDNS response, ID 0 with QR and AA set, that
// carries answers and additionals.
func mdnsResponse(t testing.TB, answers, additionals []dnsmessage.Resource) []byte {
	t.Helper()
	return packMessage(t, dnsmessage.Message{
		Header:      dnsmessage.Header{Response: true, Authoritative: true},
		Answers:     answers,
		Additionals: additionals,
	})
}

// aRR returns an A record of addr, an IPv4 literal, at name.
func aRR(name, addr string) dnsmessage.Resource {
	return dnsmessage.Resource{Header: rrHeader(name, dnsmessage.TypeA), Body: &dnsmessage.AResource{A: netip.MustParseAddr(addr).As4()}}
}

// aaaaRR returns an AAAA record of addr, an IPv6 literal, at name.
func aaaaRR(name, addr string) dnsmessage.Resource {
	return dnsmessage.Resource{Header: rrHeader(name, dnsmessage.TypeAAAA), Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr(addr).As16()}}
}

// addressRR returns an A or AAAA record of addr at name, by addr's family.
func addressRR(name, addr string) dnsmessage.Resource {
	if netip.MustParseAddr(addr).Is4() {
		return aRR(name, addr)
	}
	return aaaaRR(name, addr)
}

// mdnsUplink is an uplink Node that answers in a test as a responder
// does: its instance is its id under mdnsService and its SRV target is
// its id under local.
type mdnsUplink struct {
	id    string
	port  uint16
	addrs []string
}

// instance returns the uplink's instance name with its trailing dot.
func (u mdnsUplink) instance() string { return u.id + "." + mdnsService }

// host returns the uplink's SRV target with its trailing dot.
func (u mdnsUplink) host() string { return u.id + ".local." }

func (u mdnsUplink) ptr() dnsmessage.Resource { return ptrRR(mdnsService, u.instance()) }

func (u mdnsUplink) srv() dnsmessage.Resource {
	return srvRR(u.instance(), 100, 0, u.port, u.host())
}

func (u mdnsUplink) txt() dnsmessage.Resource {
	return txtRR(u.instance(), "id="+u.id, "fp="+testFP, "cp=api.example.com:443")
}

// addresses returns the uplink's A and AAAA records, in order.
func (u mdnsUplink) addresses() []dnsmessage.Resource {
	var rs []dnsmessage.Resource
	for _, a := range u.addrs {
		rs = append(rs, addressRR(u.host(), a))
	}
	return rs
}

// response returns the response a responder gives to the browse's query:
// the PTR as an answer, and the SRV, the TXT and the address records as
// additional records.
func (u mdnsUplink) response(t testing.TB) []byte {
	t.Helper()
	return mdnsResponse(t, []dnsmessage.Resource{u.ptr()}, append([]dnsmessage.Resource{u.srv(), u.txt()}, u.addresses()...))
}

// record returns the Record the browse finds for the uplink with addrs.
func (u mdnsUplink) record(t *testing.T, addrs ...string) Record {
	t.Helper()
	return Record{
		Source: "mdns", Instance: u.id + "._plexd-uplink._tcp.local", NodeID: u.id,
		Addresses: addrs, Port: int(u.port), Priority: 100, Weight: 0,
		Fingerprint: fingerprintBytes(t, testFP), ControlPlane: "api.example.com:443",
	}
}

// The uplink Nodes the tests' responders answer for.
var (
	uplinkA = mdnsUplink{id: testID, port: 8443, addrs: []string{"192.0.2.7", "2001:db8:2::7"}}
	uplinkB = mdnsUplink{id: testID2, port: 8444, addrs: []string{"192.0.2.8"}}
)

// arriving returns datagrams of data from each source in from, arriving on
// ifi.
func arriving(data []byte, ifi *net.Interface, from ...netip.AddrPort) []fakeDatagram {
	var ds []fakeDatagram
	for _, src := range from {
		ds = append(ds, fakeDatagram{data: data, peer: src, ifi: ifi})
	}
	return ds
}

// answerOn returns a respond hook that answers the query a socket of
// network sends out the interface named ifName with ds, and nothing else.
func answerOn(network, ifName string, ds ...fakeDatagram) func(*fakeConn, fakeDatagram) []fakeDatagram {
	return func(c *fakeConn, sent fakeDatagram) []fakeDatagram {
		if c.network != network || sent.ifi == nil || sent.ifi.Name != ifName {
			return nil
		}
		return ds
	}
}

// browseMDNSFor runs browseMDNS of a discoverer whose mesh interface is
// plexd0 within a minute, and returns its records, the number of
// interfaces it browsed and the lines it logged.
func browseMDNSFor(t *testing.T) ([]Record, int, *logCapture) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	logs := &logCapture{}
	d := NewDiscoverer(DiscovererConfig{MeshInterface: "plexd0", Logger: slog.New(logs)})
	records, browsed := d.browseMDNS(ctx)
	return records, browsed, logs
}

// checkMDNSQuery fails the test unless d is the browse's query sent to its
// family's group: ID 0, no flag set, and one question for the PTR records
// of _plexd-uplink._tcp.local., class IN with the unicast-response bit
// clear, and no record.
func checkMDNSQuery(t *testing.T, network string, d fakeDatagram) {
	t.Helper()
	group := netip.AddrPortFrom(mdnsGroup4, 5353)
	if network == "udp6" {
		group = netip.AddrPortFrom(mdnsGroup6, 5353)
	}
	if d.peer != group {
		t.Errorf("%s query sent to %s, want %s", network, d.peer, group)
	}
	var m dnsmessage.Message
	if err := m.Unpack(d.data); err != nil {
		t.Fatalf("%s query does not parse: %v", network, err)
	}
	if m.Header != (dnsmessage.Header{}) {
		t.Errorf("%s query header = %+v, want ID 0 and no flag", network, m.Header)
	}
	want := dnsmessage.Question{Name: dnsmessage.MustNewName("_plexd-uplink._tcp.local."), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}
	if len(m.Questions) != 1 || m.Questions[0] != want {
		t.Errorf("%s questions = %+v, want %+v", network, m.Questions, want)
	}
	if len(m.Answers)+len(m.Authorities)+len(m.Additionals) != 0 {
		t.Errorf("%s query carries records: %+v", network, m)
	}
}

// checkNoLineAboveDebug fails the test when logs hold a line above Debug.
func checkNoLineAboveDebug(t *testing.T, logs *logCapture) {
	t.Helper()
	for _, l := range logs.lines() {
		if l.level > slog.LevelDebug {
			t.Errorf("line above Debug: %+v", l)
		}
	}
}

func TestMDNS_EligibleInterfaces(t *testing.T) {
	setMDNSWait(t, 50*time.Millisecond)
	ifaces := []fakeInterface{
		{ifi: net.Interface{Index: 1, Name: "lo", Flags: net.FlagUp | net.FlagLoopback | net.FlagMulticast | net.FlagRunning}},
		upInterface(10, "eth0", "192.0.2.1/24"),
		{ifi: net.Interface{Index: 2, Name: "down0", Flags: net.FlagBroadcast | net.FlagMulticast}},
		upInterface(11, "eth1", "198.51.100.1/24"),
		{ifi: net.Interface{Index: 3, Name: "nomcast0", Flags: net.FlagUp | net.FlagBroadcast | net.FlagRunning}},
		upInterface(12, "eth2"),
		{ifi: net.Interface{Index: 4, Name: "wg0", Flags: net.FlagUp | net.FlagPointToPoint | net.FlagMulticast | net.FlagRunning}},
		{ifi: net.Interface{Index: 5, Name: "tun0", Flags: net.FlagUp | net.FlagPointToPoint | net.FlagRunning}},
		upInterface(6, "plexd0", "100.64.0.1/10"),
	}
	var want []string
	for i := 3; i < 17; i++ {
		ifaces = append(ifaces, upInterface(10+i, "eth"+strconv.Itoa(i)))
	}
	for i := range 16 {
		want = append(want, "eth"+strconv.Itoa(i))
	}
	failing := upInterface(10, "eth0")
	failing.addrErr = errors.New("addresses not read")

	t.Run("snapshot", func(t *testing.T) {
		setInterfaces(t, ifaces...)
		links, err := eligibleLinks("plexd0")
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, l := range links {
			got = append(got, l.ifi.Name)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("eligible interfaces = %q, want %q", got, want)
		}
		if p := links[0].prefixes; !slices.Equal(p, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}) {
			t.Errorf("eth0 prefixes = %v, want 192.0.2.1/24", p)
		}
		if p := links[1].prefixes; !slices.Equal(p, []netip.Prefix{netip.MustParsePrefix("198.51.100.1/24")}) {
			t.Errorf("eth1 prefixes = %v, want 198.51.100.1/24", p)
		}
	})

	t.Run("addresses not read", func(t *testing.T) {
		setInterfaces(t, failing)
		links, err := eligibleLinks("plexd0")
		if err != nil {
			t.Fatal(err)
		}
		if len(links) != 1 || links[0].ifi.Name != "eth0" || links[0].prefixes != nil {
			t.Errorf("links = %+v, want eth0 without prefixes", links)
		}
	})

	t.Run("browse", func(t *testing.T) {
		setInterfaces(t, ifaces...)
		link := newFakeLink(t)
		records, browsed, logs := browseMDNSFor(t)
		if len(records) != 0 || browsed != 16 {
			t.Errorf("browse = %+v over %d interfaces, want no record over 16", records, browsed)
		}
		for _, network := range []string{"udp4", "udp6"} {
			c := link.socket(t, network)
			if c.port != 5353 {
				t.Errorf("%s socket on port %d, want 5353", network, c.port)
			}
			if got := c.joinedNames(); !slices.Equal(got, want) {
				t.Errorf("%s joined %q, want %q", network, got, want)
			}
			sent := c.sentDatagrams()
			if got := sentNames(sent); !slices.Equal(got, want) {
				t.Errorf("%s sent out %q, want %q", network, got, want)
			}
			for _, d := range sent {
				checkMDNSQuery(t, network, d)
			}
		}
		if n := len(link.sockets()); n != 2 {
			t.Errorf("sockets opened = %d, want 2", n)
		}
		link.checkAllClosed(t)
		if lines := logs.lines(); len(lines) != 0 {
			t.Errorf("lines = %+v, want none", lines)
		}
	})
}

func TestMDNS_InterfacesNotListed(t *testing.T) {
	// TestMain's listInterfaces fails, so the browse asks nowhere.
	link := newFakeLink(t)
	records, browsed, logs := browseMDNSFor(t)
	if len(records) != 0 || browsed != 0 {
		t.Errorf("browse = %+v over %d interfaces, want nothing", records, browsed)
	}
	if n := len(link.sockets()); n != 0 {
		t.Errorf("sockets opened = %d, want none", n)
	}
	lines := logs.find("uplink discovery: mDNS not used")
	if len(lines) != 1 || lines[0].level != slog.LevelDebug || lines[0].attrs["error"] != errNoHostInTests.Error() {
		t.Errorf("lines = %+v, want one Debug line with the error", logs.lines())
	}
}

func TestMDNS_CollectsRecords(t *testing.T) {
	setMDNSWait(t, 100*time.Millisecond)

	t.Run("one response", func(t *testing.T) {
		setInterfaces(t, eth0)
		link := newFakeLink(t)
		link.respond = answerOn("udp4", "eth0", arriving(uplinkA.response(t), onEth0, responder4)...)
		records, browsed, logs := browseMDNSFor(t)
		checkRecords(t, records, []Record{uplinkA.record(t, "192.0.2.7", "2001:db8:2::7")})
		if browsed != 1 {
			t.Errorf("browsed = %d, want 1", browsed)
		}
		link.checkAllClosed(t)
		checkNoLineAboveDebug(t, logs)
	})

	t.Run("three responses", func(t *testing.T) {
		setInterfaces(t, eth0)
		link := newFakeLink(t)
		ptr := mdnsResponse(t, []dnsmessage.Resource{uplinkA.ptr()}, nil)
		srv := mdnsResponse(t, []dnsmessage.Resource{uplinkA.srv()}, nil)
		rest := mdnsResponse(t, append([]dnsmessage.Resource{uplinkA.txt()}, uplinkA.addresses()...), nil)
		link.respond = func(c *fakeConn, sent fakeDatagram) []fakeDatagram {
			if c.network == "udp4" {
				return []fakeDatagram{{data: ptr, peer: responder4, ifi: onEth0}, {data: rest, peer: responder4, ifi: onEth0}}
			}
			return []fakeDatagram{{data: srv, peer: responder6, ifi: onEth0}}
		}
		records, _, _ := browseMDNSFor(t)
		checkRecords(t, records, []Record{uplinkA.record(t, "192.0.2.7", "2001:db8:2::7")})
		link.checkAllClosed(t)
	})

	t.Run("two uplink Nodes through BrowseMDNS", func(t *testing.T) {
		setInterfaces(t, eth0)
		link := newFakeLink(t)
		link.respond = answerOn("udp4", "eth0",
			fakeDatagram{data: uplinkB.response(t), peer: responder4, ifi: onEth0},
			fakeDatagram{data: uplinkA.response(t), peer: responder4, ifi: onEth0},
			fakeDatagram{data: uplinkB.response(t), peer: responder4, ifi: onEth0},
		)
		records := NewDiscoverer(DiscovererConfig{}).BrowseMDNS(t.Context())
		checkRecords(t, records, []Record{uplinkB.record(t, "192.0.2.8"), uplinkA.record(t, "192.0.2.7", "2001:db8:2::7")})
		link.checkAllClosed(t)
	})
}

func TestMDNS_SkipsInstances(t *testing.T) {
	setMDNSWait(t, 100*time.Millisecond)
	setInterfaces(t, eth0)
	link := newFakeLink(t)
	noTXT := uplinkA
	linkLocal := mdnsUplink{id: testID2, port: 8444, addrs: []string{"fe80::1"}}
	link.respond = answerOn("udp4", "eth0", arriving(mdnsResponse(t,
		[]dnsmessage.Resource{noTXT.ptr(), linkLocal.ptr()},
		append(append([]dnsmessage.Resource{noTXT.srv()}, noTXT.addresses()...), append([]dnsmessage.Resource{linkLocal.srv(), linkLocal.txt()}, linkLocal.addresses()...)...),
	), onEth0, responder4)...)

	records, _, logs := browseMDNSFor(t)
	if len(records) != 0 {
		t.Errorf("records = %+v, want none", records)
	}
	lines := logs.find("uplink discovery: record skipped")
	want := []map[string]string{
		{"source": "mdns", "instance": testID + "._plexd-uplink._tcp.local", "reason": "no TXT record"},
		{"source": "mdns", "instance": testID2 + "._plexd-uplink._tcp.local", "reason": "no usable address"},
	}
	if len(lines) != len(want) {
		t.Fatalf("skipped lines = %+v, want %v", lines, want)
	}
	for i, l := range lines {
		if l.level != slog.LevelDebug || !maps.Equal(l.attrs, want[i]) {
			t.Errorf("line %d = %+v, want Debug with %v", i, l, want[i])
		}
	}
	link.checkAllClosed(t)
}

func TestMDNS_Addresses(t *testing.T) {
	setMDNSWait(t, 100*time.Millisecond)
	setInterfaces(t, eth0)
	link := newFakeLink(t)
	u := mdnsUplink{id: testID, port: 8443}
	upper := testIDUpper + ".LOCAL."
	addrs := []dnsmessage.Resource{
		aaaaRR(u.host(), "2001:db8::1"),
		aRR(u.host(), "192.0.2.11"),
		aRR(u.host(), "127.0.0.1"),
		aaaaRR(upper, "2001:db8::2"),
		aRR(u.host(), "224.0.0.1"),
		aRR(upper, "192.0.2.12"),
		aRR("other.local.", "192.0.2.99"),
		aaaaRR(u.host(), "::"),
		aaaaRR(u.host(), "2001:db8::3"),
		aRR(u.host(), "192.0.2.13"),
		aRR(u.host(), "192.0.2.11"),
		aaaaRR(u.host(), "2001:db8::4"),
		aRR(u.host(), "169.254.0.7"),
		aaaaRR(u.host(), "::ffff:192.0.2.14"),
		aaaaRR(u.host(), "2001:db8::5"),
	}
	link.respond = answerOn("udp4", "eth0", arriving(mdnsResponse(t, []dnsmessage.Resource{u.ptr()}, append([]dnsmessage.Resource{u.srv(), u.txt()}, addrs...)), onEth0, responder4)...)

	records, _, _ := browseMDNSFor(t)
	checkRecords(t, records, []Record{u.record(t,
		"192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14",
		"2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4",
	)})
	link.checkAllClosed(t)
}

func TestMDNS_IgnoresOffLinkResponses(t *testing.T) {
	setMDNSWait(t, 100*time.Millisecond)
	response := uplinkB.response(t)
	oversized := append(slices.Clone(response), make([]byte, maxMDNSDatagram+1-len(response))...)
	tests := []struct {
		name     string
		network  string
		data     []byte
		from     string
		arrival  *net.Interface
		wantKept bool
	}{
		{name: "off-link source", network: "udp4", from: "203.0.113.9:5353", arrival: onEth0},
		{name: "source port 5354", network: "udp4", from: "192.0.2.9:5354", arrival: onEth0},
		{name: "on-link source from port 5353", network: "udp4", from: "192.0.2.9:5353", arrival: onEth0, wantKept: true},
		{name: "another interface's prefix", network: "udp4", from: "198.51.100.9:5353", arrival: onEth0},
		{name: "interface outside the snapshot", network: "udp4", from: "192.0.2.9:5353", arrival: &net.Interface{Index: 99}},
		{name: "no interface reported, any eligible prefix", network: "udp4", from: "198.51.100.9:5353", wantKept: true},
		{name: "no interface reported, off-link source", network: "udp4", from: "203.0.113.9:5353"},
		{name: "IPv6 link-local source", network: "udp6", from: "[fe80::9]:5353", arrival: onEth1, wantKept: true},
		{name: "IPv6 global source on its link", network: "udp6", from: "[2001:db8:2::9]:5353", arrival: onEth0, wantKept: true},
		{name: "IPv6 global source off its link", network: "udp6", from: "[2001:db8:2::9]:5353", arrival: onEth1},
		{name: "datagram of 9000 bytes", network: "udp4", data: append(slices.Clone(response), make([]byte, maxMDNSDatagram-len(response))...), from: "192.0.2.9:5353", arrival: onEth0, wantKept: true},
		{name: "datagram over 9000 bytes", network: "udp4", data: oversized, from: "192.0.2.9:5353", arrival: onEth0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setInterfaces(t, eth0, eth1)
			link := newFakeLink(t)
			data := tc.data
			if data == nil {
				data = response
			}
			link.respond = answerOn(tc.network, "eth0", arriving(data, tc.arrival, netip.MustParseAddrPort(tc.from))...)
			records, _, logs := browseMDNSFor(t)
			var want []Record
			if tc.wantKept {
				want = []Record{uplinkB.record(t, "192.0.2.8")}
			}
			checkRecords(t, records, want)
			if lines := logs.lines(); len(lines) != 0 {
				t.Errorf("lines = %+v, want none", lines)
			}
			link.checkAllClosed(t)
		})
	}
}

func TestMDNS_SourceOnLink(t *testing.T) {
	links := mdnsLinks{
		{ifi: &eth0.ifi, prefixes: eth0.prefixes},
		{ifi: &eth1.ifi, prefixes: eth1.prefixes},
	}
	tests := []struct {
		name    string
		links   mdnsLinks
		src     string
		arrival *net.Interface
		want    bool
	}{
		{name: "in the arrival interface's prefix", links: links, src: "192.0.2.9", arrival: onEth0, want: true},
		{name: "in another interface's prefix", links: links, src: "198.51.100.9", arrival: onEth0},
		{name: "off-link", links: links, src: "203.0.113.9", arrival: onEth0},
		{name: "IPv4-mapped in the prefix", links: links, src: "::ffff:192.0.2.9", arrival: onEth0, want: true},
		{name: "IPv6 link-local with a zone", links: links, src: "fe80::9%eth1", arrival: onEth1, want: true},
		{name: "IPv6 in the prefix with a zone", links: links, src: "2001:db8:2::9%2", arrival: onEth0, want: true},
		{name: "IPv4 link-local outside every prefix", links: links, src: "169.254.0.9", arrival: onEth0},
		{name: "arrival outside the snapshot", links: links, src: "fe80::9", arrival: &net.Interface{Index: 99}},
		{name: "no arrival, any prefix", links: links, src: "198.51.100.9", want: true},
		{name: "no arrival, link-local", links: links, src: "fe80::9", want: true},
		{name: "no arrival, off-link", links: links, src: "203.0.113.9"},
		{name: "empty snapshot", links: nil, src: "fe80::9"},
		{name: "no address", links: links, arrival: onEth0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var src netip.Addr
			if tc.src != "" {
				src = netip.MustParseAddr(tc.src)
			}
			if got := tc.links.sourceOnLink(src, tc.arrival); got != tc.want {
				t.Errorf("sourceOnLink(%s, %v) = %v, want %v", tc.src, tc.arrival, got, tc.want)
			}
		})
	}
}

func TestMDNS_AddrPrefixes(t *testing.T) {
	ipNet := func(ip net.IP, mask net.IPMask) *net.IPNet { return &net.IPNet{IP: ip, Mask: mask} }
	addrs := []net.Addr{
		// As Linux names an IPv4 address: 16 bytes with a 4-byte mask.
		ipNet(net.ParseIP("192.0.2.1"), net.CIDRMask(24, 32)),
		// 4 bytes with a 4-byte mask.
		ipNet(net.IPv4(198, 51, 100, 1).To4(), net.CIDRMask(25, 32)),
		// An IPv4 address with a 16-byte mask.
		ipNet(net.ParseIP("203.0.113.1"), net.CIDRMask(120, 128)),
		ipNet(net.ParseIP("2001:db8::1"), net.CIDRMask(64, 128)),
		ipNet(net.ParseIP("fe80::1"), net.CIDRMask(64, 128)),
		&net.IPAddr{IP: net.ParseIP("192.0.2.77")},
		&net.IPAddr{IP: net.ParseIP("2001:db8::77")},
		// None of these makes a prefix.
		ipNet(net.ParseIP("2001:db8::2"), net.CIDRMask(24, 32)),
		ipNet(net.ParseIP("192.0.2.2"), net.CIDRMask(64, 128)),
		ipNet(net.ParseIP("192.0.2.3"), net.IPMask{255, 0, 255, 0}),
		ipNet(net.IP{1, 2, 3}, net.CIDRMask(8, 32)),
		&net.UDPAddr{IP: net.ParseIP("192.0.2.4"), Port: 1},
	}
	var want []netip.Prefix
	for _, p := range []string{"192.0.2.1/24", "198.51.100.1/25", "203.0.113.1/24", "2001:db8::1/64", "fe80::1/64", "192.0.2.77/32", "2001:db8::77/128"} {
		want = append(want, netip.MustParsePrefix(p))
	}
	if got := addrPrefixes(addrs); !slices.Equal(got, want) {
		t.Errorf("addrPrefixes = %v, want %v", got, want)
	}
}

func TestMDNS_ListenAddress(t *testing.T) {
	tests := []struct {
		network string
		port    uint16
		want    string
	}{
		{network: "udp4", port: 5353, want: "0.0.0.0:5353"},
		{network: "udp6", port: 5353, want: "[::]:5353"},
		{network: "udp4", port: 0, want: "0.0.0.0:0"},
		{network: "udp", port: 5353},
		{network: "tcp4", port: 5353},
	}
	for _, tc := range tests {
		got, err := mdnsListenAddress(tc.network, tc.port)
		if tc.want == "" {
			if err == nil {
				t.Errorf("mdnsListenAddress(%q, %d) = %q, want an error", tc.network, tc.port, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("mdnsListenAddress(%q, %d) = %q, %v, want %q", tc.network, tc.port, got, err, tc.want)
		}
	}
}

func TestMDNS_FallsBackToPortZero(t *testing.T) {
	setMDNSWait(t, 100*time.Millisecond)
	setInterfaces(t, eth0)
	link := newFakeLink(t)
	errTaken := errors.New("port 5353 taken")
	link.openErr = func(_ string, port int) error {
		if port == mdnsPort {
			return errTaken
		}
		return nil
	}
	// A legacy unicast reply carries the query's ID and question.
	legacy := func(u mdnsUplink) []byte {
		return packMessage(t, dnsmessage.Message{
			Header:      dnsmessage.Header{Response: true, Authoritative: true},
			Questions:   []dnsmessage.Question{{Name: dnsmessage.MustNewName(mdnsService), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}},
			Answers:     []dnsmessage.Resource{u.ptr()},
			Additionals: append([]dnsmessage.Resource{u.srv(), u.txt()}, u.addresses()...),
		})
	}
	link.respond = func(c *fakeConn, sent fakeDatagram) []fakeDatagram {
		if c.network == "udp4" {
			return arriving(legacy(uplinkA), onEth0, responder4)
		}
		return arriving(legacy(uplinkB), onEth0, responder6)
	}

	records, browsed, logs := browseMDNSFor(t)
	// The two sockets are read at once, so either answer may come first.
	slices.SortFunc(records, func(a, b Record) int { return strings.Compare(a.NodeID, b.NodeID) })
	checkRecords(t, records, []Record{uplinkA.record(t, "192.0.2.7", "2001:db8:2::7"), uplinkB.record(t, "192.0.2.8")})
	if browsed != 1 {
		t.Errorf("browsed = %d, want 1", browsed)
	}
	for _, network := range []string{"udp4", "udp6"} {
		c := link.socket(t, network)
		if c.port == mdnsPort || c.port == 0 {
			t.Errorf("%s socket on port %d, want one the system picked", network, c.port)
		}
		if sent := c.sentDatagrams(); len(sent) != 1 {
			t.Errorf("%s sent %d queries, want 1", network, len(sent))
		}
	}
	lines := logs.find("uplink discovery: mDNS port 5353 taken, asking from another port")
	if len(lines) != 2 {
		t.Fatalf("lines = %+v, want two", logs.lines())
	}
	for _, l := range lines {
		if l.level != slog.LevelDebug || !maps.Equal(l.attrs, map[string]string{"error": errTaken.Error()}) {
			t.Errorf("line = %+v, want Debug with error=%q", l, errTaken)
		}
	}
	link.checkAllClosed(t)
}

func TestMDNS_NoSocket(t *testing.T) {
	setMDNSWait(t, 100*time.Millisecond)
	setInterfaces(t, eth0)
	link := newFakeLink(t)
	errRefused := errors.New("refused")
	link.openErr = func(string, int) error { return errRefused }

	records, browsed, logs := browseMDNSFor(t)
	if len(records) != 0 || browsed != 0 {
		t.Errorf("browse = %+v over %d interfaces, want nothing", records, browsed)
	}
	lines := logs.find("uplink discovery: mDNS not used")
	if len(lines) != 2 {
		t.Fatalf("lines = %+v, want two", logs.lines())
	}
	for i, network := range []string{"udp4", "udp6"} {
		want := map[string]string{"interface": "", "family": network, "error": errRefused.Error()}
		if l := lines[i]; l.level != slog.LevelDebug || !maps.Equal(l.attrs, want) {
			t.Errorf("line = %+v, want Debug with %v", l, want)
		}
	}
}

func TestMDNS_IPv6JoinFails(t *testing.T) {
	setMDNSWait(t, 100*time.Millisecond)
	setInterfaces(t, eth0)
	link := newFakeLink(t)
	errJoin := errors.New("no IPv6 on this link")
	link.joinErr = func(network string, _ *net.Interface) error {
		if network == "udp6" {
			return errJoin
		}
		return nil
	}
	link.respond = answerOn("udp4", "eth0", arriving(uplinkA.response(t), onEth0, responder4)...)

	records, browsed, logs := browseMDNSFor(t)
	checkRecords(t, records, []Record{uplinkA.record(t, "192.0.2.7", "2001:db8:2::7")})
	if browsed != 1 {
		t.Errorf("browsed = %d, want 1", browsed)
	}
	lines := logs.find("uplink discovery: mDNS not used")
	want := map[string]string{"interface": "eth0", "family": "udp6", "error": errJoin.Error()}
	if len(lines) != 1 || lines[0].level != slog.LevelDebug || !maps.Equal(lines[0].attrs, want) {
		t.Errorf("lines = %+v, want one Debug line with %v", logs.lines(), want)
	}
	if sent := link.socket(t, "udp6").sentDatagrams(); len(sent) != 0 {
		t.Errorf("udp6 sent %d datagrams, want none", len(sent))
	}
	link.checkAllClosed(t)
}

func TestMDNS_SendFails(t *testing.T) {
	setMDNSWait(t, 100*time.Millisecond)
	setInterfaces(t, eth0, eth1)
	link := newFakeLink(t)
	errSend := errors.New("send refused")
	link.writeErr = func(_ string, ifi *net.Interface) error {
		if ifi.Name == "eth0" {
			return errSend
		}
		return nil
	}
	link.respond = answerOn("udp4", "eth1", arriving(uplinkB.response(t), onEth1, responderEth)...)

	records, browsed, logs := browseMDNSFor(t)
	checkRecords(t, records, []Record{uplinkB.record(t, "192.0.2.8")})
	if browsed != 1 {
		t.Errorf("browsed = %d, want 1", browsed)
	}
	lines := logs.find("uplink discovery: mDNS not used")
	if len(lines) != 2 {
		t.Fatalf("lines = %+v, want two", logs.lines())
	}
	for i, network := range []string{"udp4", "udp6"} {
		want := map[string]string{"interface": "eth0", "family": network, "error": errSend.Error()}
		if l := lines[i]; l.level != slog.LevelDebug || !maps.Equal(l.attrs, want) {
			t.Errorf("line = %+v, want Debug with %v", l, want)
		}
	}
	link.checkAllClosed(t)
}

func TestMDNS_NothingAnswers(t *testing.T) {
	const wait = 100 * time.Millisecond
	setMDNSWait(t, wait)
	setInterfaces(t, eth0)
	link := newFakeLink(t)

	start := time.Now()
	records, browsed, logs := browseMDNSFor(t)
	took := time.Since(start)
	if len(records) != 0 || browsed != 1 {
		t.Errorf("browse = %+v over %d interfaces, want no record over 1", records, browsed)
	}
	if took < wait {
		t.Errorf("browse took %v, want at least mdnsWait, %v", took, wait)
	}
	if n := len(link.sockets()); n != 2 {
		t.Errorf("sockets opened = %d, want 2", n)
	}
	link.checkAllClosed(t)
	if lines := logs.lines(); len(lines) != 0 {
		t.Errorf("lines = %+v, want none", lines)
	}
}

func TestMDNS_EndsWithContext(t *testing.T) {
	setMDNSWait(t, time.Minute)
	setInterfaces(t, eth0)
	link := newFakeLink(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	timer := time.AfterFunc(50*time.Millisecond, cancel)
	defer timer.Stop()

	start := time.Now()
	records := NewDiscoverer(DiscovererConfig{}).BrowseMDNS(ctx)
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("browse took %v after its context ended within 50ms", took)
	}
	if len(records) != 0 {
		t.Errorf("records = %+v, want none", records)
	}
	link.checkAllClosed(t)

	// A context that has ended asks nowhere.
	ended, cancelEnded := context.WithCancel(t.Context())
	cancelEnded()
	before := len(link.sockets())
	if records := NewDiscoverer(DiscovererConfig{}).BrowseMDNS(ended); len(records) != 0 {
		t.Errorf("records = %+v, want none", records)
	}
	if after := len(link.sockets()); after != before {
		t.Errorf("sockets opened under an ended context = %d, want none", after-before)
	}
}

// TestFakeConn checks that the fake socket the mDNS tests share behaves as
// mdnsConn promises: datagrams in order with their source and interface,
// a cut to the buffer, deadlines and Close ending a blocked read, and the
// datagrams it sent with their interface or address.
func TestFakeConn(t *testing.T) {
	link := newFakeLink(t)
	link.respond = func(c *fakeConn, sent fakeDatagram) []fakeDatagram {
		if sent.ifi == nil {
			return nil
		}
		return arriving([]byte("answer"), onEth0, responder6)
	}
	conn, err := openMDNS("udp6", 0)
	if err != nil {
		t.Fatal(err)
	}
	c := link.socket(t, "udp6")
	if conn.LocalPort() != 49152 {
		t.Errorf("LocalPort = %d, want 49152", conn.LocalPort())
	}

	if err := conn.JoinGroup(&eth0.ifi); err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteTo([]byte("query"), &eth0.ifi); err != nil {
		t.Fatal(err)
	}
	dst := netip.MustParseAddrPort("[fe80::9%2]:40000")
	if err := conn.WriteToAddr([]byte("reply"), dst); err != nil {
		t.Fatal(err)
	}
	sent := c.waitSent(t, 2)
	if got := c.joinedNames(); !slices.Equal(got, []string{"eth0"}) {
		t.Errorf("joined %q, want eth0", got)
	}
	if sent[0].peer != netip.AddrPortFrom(mdnsGroup6, 5353) || sent[0].ifi.Name != "eth0" || string(sent[0].data) != "query" {
		t.Errorf("WriteTo sent %+v, want the query to the group out eth0", sent[0])
	}
	if sent[1].peer != dst || sent[1].ifi != nil || string(sent[1].data) != "reply" {
		t.Errorf("WriteToAddr sent %+v, want the reply to %s", sent[1], dst)
	}

	buf := make([]byte, 3)
	n, from, arrival, err := conn.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "ans" || from.String() != "[fe80::9]:5353" || arrival.Index != 2 {
		t.Errorf("ReadFrom = %q from %v on %v, %v, want %q from [fe80::9]:5353 on index 2", buf[:n], from, arrival, err, "ans")
	}

	c.deliver(fakeDatagram{data: []byte("late"), peer: responder6})
	if err := conn.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := conn.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("ReadFrom past the deadline = %v, want os.ErrDeadlineExceeded", err)
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, _, arrival, err := conn.ReadFrom(buf); err != nil || arrival != nil {
		t.Errorf("ReadFrom of a datagram without interface = %v, %v, want no interface", arrival, err)
	}

	if err := conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := conn.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("ReadFrom until the deadline = %v, want os.ErrDeadlineExceeded", err)
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	read := make(chan error)
	go func() {
		_, _, _, err := conn.ReadFrom(buf)
		read <- err
	}()
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-read; !errors.Is(err, net.ErrClosed) {
		t.Errorf("ReadFrom ended by Close = %v, want net.ErrClosed", err)
	}
	if err := conn.WriteTo([]byte("query"), &eth0.ifi); !errors.Is(err, net.ErrClosed) {
		t.Errorf("WriteTo after Close = %v, want net.ErrClosed", err)
	}
	link.checkAllClosed(t)
}

func TestCollectResponse(t *testing.T) {
	cacheFlush := func(r dnsmessage.Resource) dnsmessage.Resource {
		r.Header.Class |= mdnsCacheFlush
		return r
	}
	chaos := func(r dnsmessage.Resource) dnsmessage.Resource {
		r.Header.Class = dnsmessage.ClassCHAOS
		return r
	}
	ns := dnsmessage.Resource{Header: rrHeader("local.", dnsmessage.TypeNS), Body: &dnsmessage.NSResource{NS: dnsmessage.MustNewName("ns.local.")}}
	ptr, srv, txt := uplinkA.ptr(), uplinkA.srv(), uplinkA.txt()
	a, aaaa := aRR(uplinkA.host(), "192.0.2.7"), aaaaRR(uplinkA.host(), "2001:db8::7")
	response := func(h dnsmessage.Header) []byte {
		return packMessage(t, dnsmessage.Message{Header: h, Answers: []dnsmessage.Resource{ptr}})
	}
	full := packMessage(t, dnsmessage.Message{
		Header:      dnsmessage.Header{Response: true, Authoritative: true},
		Questions:   []dnsmessage.Question{{Name: dnsmessage.MustNewName(mdnsService), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}},
		Answers:     []dnsmessage.Resource{ptr, ns, cacheFlush(srv)},
		Authorities: []dnsmessage.Resource{txtRR(uplinkB.instance(), "id="+testID2)},
		Additionals: []dnsmessage.Resource{chaos(txt), txt, a, aaaa},
	})

	tests := []struct {
		name  string
		msg   []byte
		types []dnsmessage.Type
	}{
		{name: "answers and additionals of the kept types", msg: full, types: []dnsmessage.Type{dnsmessage.TypePTR, dnsmessage.TypeSRV, dnsmessage.TypeTXT, dnsmessage.TypeA, dnsmessage.TypeAAAA}},
		{name: "response", msg: response(dnsmessage.Header{Response: true}), types: []dnsmessage.Type{dnsmessage.TypePTR}},
		{name: "query", msg: response(dnsmessage.Header{})},
		{name: "opcode 1", msg: response(dnsmessage.Header{Response: true, OpCode: 1})},
		{name: "NXDOMAIN", msg: response(dnsmessage.Header{Response: true, RCode: dnsmessage.RCodeNameError})},
		{name: "truncated", msg: full[:len(full)-3]},
		{name: "empty", msg: []byte{}},
		{name: "nil"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := collectResponse(tc.msg)
			var types []dnsmessage.Type
			for _, r := range got {
				types = append(types, r.Header.Type)
				if r.Header.Class&^mdnsCacheFlush != dnsmessage.ClassINET {
					t.Errorf("kept a record of class %v", r.Header.Class)
				}
			}
			if !slices.Equal(types, tc.types) {
				t.Errorf("types = %v, want %v", types, tc.types)
			}
		})
	}
}

// fuzzSeeds are FuzzCollectResponse's seeds: a valid response, the same
// cut short, a name whose compression pointer points at itself, counts
// far beyond the message, and nothing.
func fuzzSeeds(t testing.TB) [][]byte {
	t.Helper()
	valid := uplinkA.response(t)
	header := func(an, ar uint16) []byte {
		return []byte{0, 0, 0x84, 0, 0, 0, byte(an >> 8), byte(an), 0, 0, byte(ar >> 8), byte(ar)}
	}
	loop := append(header(1, 0), 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 192, 0, 2, 7)
	huge := append(header(0xffff, 0xffff), 0xc0, 12)
	return [][]byte{valid, valid[:len(valid)/2], loop, huge, header(0xffff, 0xffff), {}}
}

func FuzzCollectResponse(f *testing.F) {
	for _, seed := range fuzzSeeds(f) {
		f.Add(seed)
	}
	logger := slog.New(slog.DiscardHandler)
	f.Fuzz(func(t *testing.T, msg []byte) {
		kept := collectResponse(msg)
		for _, r := range kept {
			switch r.Header.Type {
			case dnsmessage.TypePTR, dnsmessage.TypeSRV, dnsmessage.TypeTXT, dnsmessage.TypeA, dnsmessage.TypeAAAA:
			default:
				t.Errorf("kept a record of type %v", r.Header.Type)
			}
		}
		for _, rec := range assembleMDNS(kept, logger) {
			if len(rec.Addresses) == 0 || len(rec.Addresses) > maxMDNSAddresses {
				t.Errorf("record %+v holds %d addresses", rec, len(rec.Addresses))
			}
		}
	})
}
