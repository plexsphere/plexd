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
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// mdnsPort is the port mDNS asks and answers on (RFC 6762 §5).
const mdnsPort = 5353

// maxMDNSInterfaces is the most interfaces mDNS asks or answers on.
const maxMDNSInterfaces = 16

// maxMDNSDatagram is the largest datagram mDNS reads, the jumbo-frame
// payload RFC 6762 §17 allows. A longer datagram is dropped.
const maxMDNSDatagram = 9000

// maxMDNSAddresses is the most addresses an mdns record keeps.
const maxMDNSAddresses = 8

// mdnsCacheFlush is the top bit of a record's class in an mDNS answer, the
// cache-flush bit of RFC 6762 §10.2. The class without it is the record's
// class.
const mdnsCacheFlush dnsmessage.Class = 1 << 15

// mdnsService is the name mDNS browses for uplink Nodes, with its trailing
// dot: ServiceType under local.
const mdnsService = ServiceType + ".local."

// The mDNS groups of RFC 6762 §3, one per family.
var (
	mdnsGroup4 = netip.AddrFrom4([4]byte{224, 0, 0, 251})
	mdnsGroup6 = netip.MustParseAddr("ff02::fb")
)

// mdnsWait is how long a browse reads answers after it sent its queries.
// A var, so tests shorten it.
var mdnsWait = time.Second

// listInterfaces returns the host's interfaces. The package's tests
// replace it, so no test asks or answers on this host's links.
var listInterfaces = net.Interfaces

// interfaceAddrs returns the prefixes of the addresses of an interface.
// Tests replace it with the prefixes of their fake interfaces.
var interfaceAddrs = systemInterfaceAddrs

// openMDNS opens an mDNS socket of network, "udp4" or "udp6", on port:
// 5353 shared with the host's other mDNS sockets, or a port the system
// picks for 0. The package's tests replace it, so no test binds a socket
// on this host unless it puts openSystemMDNS back itself.
var openMDNS = openSystemMDNS

// systemInterfaceAddrs returns the prefixes of ifi's addresses as the
// system names them, converted by addrPrefixes.
func systemInterfaceAddrs(ifi *net.Interface) ([]netip.Prefix, error) {
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, err
	}
	return addrPrefixes(addrs), nil
}

// addrPrefixes returns addrs, an interface's addresses as net.Interface.Addrs
// returns them, as prefixes: each address with its prefix length, an IPv4
// address in its 4-byte form, its prefix length counted in 32 bits, and
// without an IPv6 zone. An address without a mask counts as a host prefix.
// An address or mask that makes no prefix is left out.
func addrPrefixes(addrs []net.Addr) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, a := range addrs {
		switch a := a.(type) {
		case *net.IPNet:
			addr, ok := netip.AddrFromSlice(a.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			ones, size := a.Mask.Size()
			if addr.Is4() && size == 8*net.IPv6len {
				// A 16-byte mask of an IPv4 address counts its 96-bit prefix.
				ones, size = ones-8*(net.IPv6len-net.IPv4len), 8*net.IPv4len
			}
			if size != addr.BitLen() || ones < 0 {
				continue
			}
			prefixes = append(prefixes, netip.PrefixFrom(addr, ones))
		case *net.IPAddr:
			addr, ok := netip.AddrFromSlice(a.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return prefixes
}

// mdnsLink is an interface mDNS asks or answers on, as a snapshot saw it.
type mdnsLink struct {
	// ifi is the snapshot's own copy of the interface.
	ifi *net.Interface
	// prefixes are the prefixes of the interface's addresses, none when
	// interfaceAddrs failed.
	prefixes []netip.Prefix
}

// mdnsLinks is a snapshot of the interfaces mDNS asks or answers on, in
// the system's listing order. A browse or a responder takes it in the
// goroutine that opens the sockets, and the goroutines that read them use
// the snapshot alone: a goroutine of its own may run in another network
// namespace than the one the sockets live in.
type mdnsLinks []mdnsLink

// eligibleLinks takes a snapshot of the interfaces mDNS asks and answers
// on: from listInterfaces, those that are up and multicast, neither
// loopback nor point-to-point, and not named meshInterface, at most
// maxMDNSInterfaces of them, in listing order, each with its prefixes from
// interfaceAddrs. Leaving out point-to-point interfaces leaves out every
// WireGuard, utun and tun interface, so mDNS never asks or answers inside
// the mesh. An interface whose addresses cannot be read is kept without
// prefixes. The error is listInterfaces'.
func eligibleLinks(meshInterface string) (mdnsLinks, error) {
	ifaces, err := listInterfaces()
	if err != nil {
		return nil, err
	}
	var links mdnsLinks
	for _, ifi := range ifaces {
		if !eligibleInterface(ifi, meshInterface) {
			continue
		}
		prefixes, err := interfaceAddrs(&ifi)
		if err != nil {
			prefixes = nil
		}
		links = append(links, mdnsLink{ifi: &ifi, prefixes: prefixes})
		if len(links) == maxMDNSInterfaces {
			break
		}
	}
	return links, nil
}

// eligibleInterface reports whether mDNS asks and answers on ifi: it is up
// and multicast, neither loopback nor point-to-point, and not named
// meshInterface.
func eligibleInterface(ifi net.Interface, meshInterface string) bool {
	return ifi.Flags&net.FlagUp != 0 &&
		ifi.Flags&net.FlagMulticast != 0 &&
		ifi.Flags&(net.FlagLoopback|net.FlagPointToPoint) == 0 &&
		ifi.Name != meshInterface
}

// byIndex returns the snapshot's interface with index, and whether there
// is one.
func (l mdnsLinks) byIndex(index int) (mdnsLink, bool) {
	for _, link := range l {
		if link.ifi.Index == index {
			return link, true
		}
	}
	return mdnsLink{}, false
}

// sourceOnLink is the source check of RFC 6762 §11, which the browse
// applies to responses and the responder to queries. It reports whether a
// datagram from src that arrived on arrival, as mdnsConn.ReadFrom reports
// it, counts: src is an IPv6 link-local address, or lies in a prefix of
// the snapshot's interface with arrival's index, or, when arrival is nil
// because the platform reports no interface, in a prefix of any of the
// snapshot's interfaces. A datagram that arrived on an interface outside
// the snapshot never counts, and neither does any datagram while the
// snapshot is empty. The caller drops a datagram that does not count
// without a log line, so nothing beyond the link gets an answer.
func (l mdnsLinks) sourceOnLink(src netip.Addr, arrival *net.Interface) bool {
	on := l
	if arrival != nil {
		link, ok := l.byIndex(arrival.Index)
		if !ok {
			return false
		}
		on = mdnsLinks{link}
	}
	if len(on) == 0 {
		return false
	}
	src = src.Unmap().WithZone("")
	if src.Is6() && src.IsLinkLocalUnicast() {
		return true
	}
	for _, link := range on {
		for _, p := range link.prefixes {
			if p.Contains(src) {
				return true
			}
		}
	}
	return false
}

// udpSource returns the address and port of from, the source ReadFrom
// reported, with an IPv4 address in its 4-byte form, and whether from is a
// UDP address. An IPv6 address keeps the zone the read named it with, an
// interface name as the reading goroutine's namespace knows it, so a reply
// to it takes the arrival interface's index as its zone instead.
func udpSource(from net.Addr) (netip.AddrPort, bool) {
	ua, ok := from.(*net.UDPAddr)
	if !ok || ua == nil {
		return netip.AddrPort{}, false
	}
	ap := ua.AddrPort()
	if !ap.Addr().IsValid() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

// mdnsConn is an mDNS socket of one family, IPv4 or IPv6. The browse and
// the responder use it alone, so their tests replace the system's sockets
// with fakes through openMDNS.
type mdnsConn interface {
	// JoinGroup joins the socket's family's mDNS group on ifi.
	JoinGroup(ifi *net.Interface) error
	// WriteTo sends b to the socket's family's mDNS group at port 5353,
	// out ifi. Writers on other goroutines do not interleave with it.
	WriteTo(b []byte, ifi *net.Interface) error
	// WriteToAddr sends b to dst alone, as a legacy unicast reply goes. An
	// IPv6 link-local dst names its interface by its index in decimal as
	// its zone, which means the same in every network namespace.
	WriteToAddr(b []byte, dst netip.AddrPort) error
	// ReadFrom reads one datagram into b and returns its length, its
	// source and the interface it arrived on: an *net.Interface whose
	// Index alone is set, from the packet's information, or nil where the
	// platform reports none. A datagram longer than b is cut to len(b), or
	// fails the read on a platform that reports it so.
	ReadFrom(b []byte) (int, net.Addr, *net.Interface, error)
	// SetReadDeadline sets the time a ReadFrom blocked on the socket, and
	// every later one, fails with os.ErrDeadlineExceeded.
	SetReadDeadline(t time.Time) error
	// LocalPort returns the port the socket is bound to.
	LocalPort() int
	// Close closes the socket. A ReadFrom blocked on it fails with
	// net.ErrClosed.
	Close() error
}

// listenMDNS binds port 5353 on the wildcard address of network, "udp4" or
// "udp6", with the options of reuseControl, so plexd shares the port with
// avahi-daemon, systemd-resolved, mDNSResponder and the Windows DNS
// Client, and with its own other mDNS sockets.
func listenMDNS(network string) (net.PacketConn, error) {
	address, err := mdnsListenAddress(network, mdnsPort)
	if err != nil {
		return nil, err
	}
	lc := net.ListenConfig{Control: reuseControl}
	return lc.ListenPacket(context.Background(), network, address)
}

// mdnsListenAddress returns the wildcard address of network, "udp4" or
// "udp6", at port.
func mdnsListenAddress(network string, port uint16) (string, error) {
	switch network {
	case "udp4":
		return netip.AddrPortFrom(netip.IPv4Unspecified(), port).String(), nil
	case "udp6":
		return netip.AddrPortFrom(netip.IPv6Unspecified(), port).String(), nil
	}
	return "", fmt.Errorf("dnssd: mDNS network %q is neither udp4 nor udp6", network)
}

// openSystemMDNS is the system's openMDNS. Port 5353 binds through
// listenMDNS; any other port, 0 included, binds as a plain socket without
// reuse options. The socket loops its multicast datagrams back to the
// host, sends them with a TTL or hop limit of 255 (RFC 6762 §11), and
// reports the arrival interface of each datagram where the platform
// supports that. Windows does not: there ReadFrom reports no interface.
func openSystemMDNS(network string, port int) (mdnsConn, error) {
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("dnssd: mDNS port %d out of range", port)
	}
	var pc net.PacketConn
	var err error
	if port == mdnsPort {
		pc, err = listenMDNS(network)
	} else {
		var address string
		if address, err = mdnsListenAddress(network, uint16(port)); err == nil {
			pc, err = net.ListenPacket(network, address)
		}
	}
	if err != nil {
		return nil, err
	}
	c, err := newSystemMDNSConn(network, pc)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	return c, nil
}

// systemMDNSConn is the system's mdnsConn: a UDP socket of one family,
// driven through golang.org/x/net/ipv4 or ipv6.
type systemMDNSConn struct {
	conn net.PacketConn
	// v4 is set for an IPv4 socket and v6 for an IPv6 one.
	v4 *ipv4.PacketConn
	v6 *ipv6.PacketConn
	// group is the family's mDNS group at port 5353.
	group *net.UDPAddr
	// writeMu holds the outgoing interface steady from the
	// SetMulticastInterface of one WriteTo to its write.
	writeMu sync.Mutex
}

// newSystemMDNSConn sets up pc, a socket of network, for mDNS as
// openSystemMDNS describes.
func newSystemMDNSConn(network string, pc net.PacketConn) (*systemMDNSConn, error) {
	c := &systemMDNSConn{conn: pc}
	switch network {
	case "udp4":
		p := ipv4.NewPacketConn(pc)
		if err := p.SetMulticastLoopback(true); err != nil {
			return nil, fmt.Errorf("dnssd: mDNS %s multicast loopback: %w", network, err)
		}
		if err := p.SetMulticastTTL(255); err != nil {
			return nil, fmt.Errorf("dnssd: mDNS %s multicast TTL: %w", network, err)
		}
		// Unsupported on Windows, where ReadFrom then reports no interface.
		_ = p.SetControlMessage(ipv4.FlagInterface, true)
		c.v4 = p
		c.group = net.UDPAddrFromAddrPort(netip.AddrPortFrom(mdnsGroup4, mdnsPort))
	case "udp6":
		p := ipv6.NewPacketConn(pc)
		if err := p.SetMulticastLoopback(true); err != nil {
			return nil, fmt.Errorf("dnssd: mDNS %s multicast loopback: %w", network, err)
		}
		if err := p.SetMulticastHopLimit(255); err != nil {
			return nil, fmt.Errorf("dnssd: mDNS %s multicast hop limit: %w", network, err)
		}
		// Unsupported on Windows, where ReadFrom then reports no interface.
		_ = p.SetControlMessage(ipv6.FlagInterface, true)
		c.v6 = p
		c.group = net.UDPAddrFromAddrPort(netip.AddrPortFrom(mdnsGroup6, mdnsPort))
	default:
		return nil, fmt.Errorf("dnssd: mDNS network %q is neither udp4 nor udp6", network)
	}
	return c, nil
}

// JoinGroup joins the family's mDNS group on ifi.
func (c *systemMDNSConn) JoinGroup(ifi *net.Interface) error {
	if c.v4 != nil {
		return c.v4.JoinGroup(ifi, c.group)
	}
	return c.v6.JoinGroup(ifi, c.group)
}

// WriteTo sends b to the family's mDNS group out ifi.
func (c *systemMDNSConn) WriteTo(b []byte, ifi *net.Interface) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.v4 != nil {
		if err := c.v4.SetMulticastInterface(ifi); err != nil {
			return err
		}
		_, err := c.v4.WriteTo(b, nil, c.group)
		return err
	}
	if err := c.v6.SetMulticastInterface(ifi); err != nil {
		return err
	}
	_, err := c.v6.WriteTo(b, nil, c.group)
	return err
}

// WriteToAddr sends b to dst.
func (c *systemMDNSConn) WriteToAddr(b []byte, dst netip.AddrPort) error {
	_, err := c.conn.WriteTo(b, net.UDPAddrFromAddrPort(dst))
	return err
}

// ReadFrom reads one datagram and reports its arrival interface from the
// packet's information.
func (c *systemMDNSConn) ReadFrom(b []byte) (int, net.Addr, *net.Interface, error) {
	var n, index int
	var src net.Addr
	var err error
	if c.v4 != nil {
		var cm *ipv4.ControlMessage
		n, cm, src, err = c.v4.ReadFrom(b)
		if cm != nil {
			index = cm.IfIndex
		}
	} else {
		var cm *ipv6.ControlMessage
		n, cm, src, err = c.v6.ReadFrom(b)
		if cm != nil {
			index = cm.IfIndex
		}
	}
	if err != nil {
		return n, src, nil, err
	}
	var arrival *net.Interface
	if index > 0 {
		arrival = &net.Interface{Index: index}
	}
	return n, src, arrival, nil
}

// SetReadDeadline sets the socket's read deadline.
func (c *systemMDNSConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

// LocalPort returns the socket's port.
func (c *systemMDNSConn) LocalPort() int {
	if a, ok := c.conn.LocalAddr().(*net.UDPAddr); ok {
		return a.Port
	}
	return 0
}

// Close closes the socket.
func (c *systemMDNSConn) Close() error {
	return c.conn.Close()
}

// mdnsQuery returns the query a browse sends: ID 0, no flag set, and one
// question for the PTR records of mdnsService, class IN with the
// unicast-response bit clear, so a responder answers to the group
// (RFC 6762 §5.4), or with a legacy unicast reply to a query from another
// port than 5353 (§6.7).
func mdnsQuery() ([]byte, error) {
	name, err := dnsmessage.NewName(mdnsService)
	if err != nil {
		return nil, err
	}
	msg := dnsmessage.Message{
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}},
	}
	return msg.Pack()
}

// BrowseMDNS asks for uplink Nodes on the local links with mDNS and returns
// the valid records the answers give, in the order their PTR records
// arrived. It reads answers for mdnsWait, or until ctx ends when that comes
// first, and holds no socket once it returns. The mock API calls it.
func (d *Discoverer) BrowseMDNS(ctx context.Context) []Record {
	records, _ := d.browseMDNS(ctx)
	return records
}

// browseMDNS is BrowseMDNS. It also returns how many interfaces it browsed:
// the eligible interfaces a query went out on in either family.
//
// It takes a snapshot of the eligible interfaces and opens one socket per
// family, udp4 then udp6, on port 5353, or on a port the system picks when
// 5353 cannot be bound, with Debug "uplink discovery: mDNS port 5353
// taken, asking from another port"; the answers then come as legacy
// unicast replies. The socket joins the family's group on each eligible
// interface and sends one query, mdnsQuery's, out each. A family whose
// socket does not open, and an interface whose join or send fails, logs
// Debug "uplink discovery: mDNS not used", and the browse goes on with the
// rest. All of this happens in the calling goroutine.
//
// It then reads every socket, each in its own goroutine, for mdnsWait or
// until ctx ends, keeps the records collectResponse finds in each datagram
// of at most maxMDNSDatagram bytes that comes from port 5353 and passes
// sourceOnLink, closes its sockets, and assembles the records as
// assembleMDNS does.
func (d *Discoverer) browseMDNS(ctx context.Context) ([]Record, int) {
	if ctx.Err() != nil {
		return nil, 0
	}
	links, err := eligibleLinks(d.cfg.MeshInterface)
	if err != nil {
		d.logger.Debug("uplink discovery: mDNS not used", "interface", "", "family", "", "error", err)
		return nil, 0
	}
	if len(links) == 0 {
		return nil, 0
	}
	query, err := mdnsQuery()
	if err != nil {
		d.logger.Debug("uplink discovery: mDNS not used", "interface", "", "family", "", "error", err)
		return nil, 0
	}

	var conns []mdnsConn
	asked := make([]bool, len(links))
	for _, network := range []string{"udp4", "udp6"} {
		conn := d.openFamily(network)
		if conn == nil {
			continue
		}
		sent := false
		for i, link := range links {
			if err := conn.JoinGroup(link.ifi); err != nil {
				d.logger.Debug("uplink discovery: mDNS not used", "interface", link.ifi.Name, "family", network, "error", err)
				continue
			}
			if err := conn.WriteTo(query, link.ifi); err != nil {
				d.logger.Debug("uplink discovery: mDNS not used", "interface", link.ifi.Name, "family", network, "error", err)
				continue
			}
			asked[i], sent = true, true
		}
		if !sent {
			// No answer can come to a socket that asked nowhere.
			_ = conn.Close()
			continue
		}
		conns = append(conns, conn)
	}
	if len(conns) == 0 {
		return nil, 0
	}

	kept := readResponses(ctx, conns, links)
	for _, conn := range conns {
		_ = conn.Close()
	}
	browsed := 0
	for _, ok := range asked {
		if ok {
			browsed++
		}
	}
	return assembleMDNS(kept, d.logger), browsed
}

// openFamily opens the browse's socket of network: on port 5353, or, when
// that fails, on a port the system picks, after Debug "uplink discovery:
// mDNS port 5353 taken, asking from another port". When neither opens it
// logs Debug "uplink discovery: mDNS not used" and returns nil.
func (d *Discoverer) openFamily(network string) mdnsConn {
	conn, err := openMDNS(network, mdnsPort)
	if err == nil {
		return conn
	}
	d.logger.Debug("uplink discovery: mDNS port 5353 taken, asking from another port", "error", err)
	conn, err = openMDNS(network, 0)
	if err != nil {
		d.logger.Debug("uplink discovery: mDNS not used", "interface", "", "family", network, "error", err)
		return nil
	}
	return conn
}

// readResponses reads every socket of conns, each in its own goroutine,
// until mdnsWait passes or ctx ends, and returns the records
// collectResponse finds in the datagrams readConn keeps, in the order they
// were read. It returns once every read has ended.
func readResponses(ctx context.Context, conns []mdnsConn, links mdnsLinks) []dnsmessage.Resource {
	waitCtx, cancel := context.WithTimeout(ctx, mdnsWait)
	defer cancel()
	var mu sync.Mutex
	var kept []dnsmessage.Resource
	var wg sync.WaitGroup
	for _, conn := range conns {
		wg.Go(func() {
			readConn(waitCtx, conn, links, func(rs []dnsmessage.Resource) {
				mu.Lock()
				defer mu.Unlock()
				kept = append(kept, rs...)
			})
		})
	}
	wg.Wait()
	return kept
}

// readConn reads datagrams from conn until ctx ends and passes keep the
// records collectResponse finds in each datagram of at most
// maxMDNSDatagram bytes from port 5353 whose source passes
// links.sourceOnLink. Other datagrams are dropped without a log line.
//
// The read deadline is ctx's deadline, and ctx's end sets one in the past,
// so a blocked read ends at once. readConn returns once that has
// finished, so nothing it started outlives it. A read error other than
// the deadline or a closed socket drops that read alone.
func readConn(ctx context.Context, conn mdnsConn, links mdnsLinks, keep func([]dnsmessage.Resource)) {
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetReadDeadline(deadline); err != nil {
			return
		}
	}
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(stopped)
		_ = conn.SetReadDeadline(time.Unix(1, 0))
	})
	defer func() {
		if !stop() {
			<-stopped
		}
	}()

	// One byte more than the largest datagram tells a longer one apart.
	buf := make([]byte, maxMDNSDatagram+1)
	for {
		n, from, arrival, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n > maxMDNSDatagram {
			continue
		}
		src, ok := udpSource(from)
		if !ok || src.Port() != mdnsPort || !links.sourceOnLink(src.Addr(), arrival) {
			continue
		}
		if rs := collectResponse(buf[:n]); len(rs) > 0 {
			keep(rs)
		}
	}
}

// collectResponse returns the records of msg, one datagram, that a browse
// keeps: the PTR, SRV, TXT, A and AAAA records of class IN, the cache-flush
// bit ignored, in its answer and additional sections, in their order. msg
// must be a response (QR set) with opcode 0 and RCODE 0 (RFC 6762 §18);
// any other message, and one that does not parse to its end, gives none.
func collectResponse(msg []byte) []dnsmessage.Resource {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || !h.Response || h.OpCode != 0 || h.RCode != dnsmessage.RCodeSuccess {
		return nil
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil
	}
	answers, err := p.AllAnswers()
	if err != nil {
		return nil
	}
	if err := p.SkipAllAuthorities(); err != nil {
		return nil
	}
	additionals, err := p.AllAdditionals()
	if err != nil {
		return nil
	}
	var kept []dnsmessage.Resource
	for _, r := range slices.Concat(answers, additionals) {
		if r.Header.Class&^mdnsCacheFlush != dnsmessage.ClassINET {
			continue
		}
		switch r.Header.Type {
		case dnsmessage.TypePTR, dnsmessage.TypeSRV, dnsmessage.TypeTXT, dnsmessage.TypeA, dnsmessage.TypeAAAA:
			kept = append(kept, r)
		}
	}
	return kept
}

// assembleMDNS returns the valid records of the instances that the kept
// records, in the order they arrived, name. Each PTR record at mdnsService,
// in any ASCII letter case, names an instance as instanceNames reads it:
// exactly one label in front of mdnsService, without repeats. An instance
// takes the SRV and TXT records at its name and the addresses
// mdnsAddresses finds for its SRV target, and newRecord makes its record;
// an instance that gives none logs Debug "uplink discovery: record
// skipped".
func assembleMDNS(kept []dnsmessage.Resource, logger *slog.Logger) []Record {
	var ptrs []dnsmessage.Resource
	for _, r := range kept {
		if r.Header.Type == dnsmessage.TypePTR && sameName(r.Header.Name.String(), mdnsService) {
			ptrs = append(ptrs, r)
		}
	}
	var records []Record
	for _, instance := range instanceNames(ptrs, mdnsService) {
		var srvs []dnsmessage.SRVResource
		var txts []dnsmessage.TXTResource
		for _, r := range kept {
			if r.Header.Type != dnsmessage.TypeSRV && r.Header.Type != dnsmessage.TypeTXT {
				continue
			}
			if !sameName(r.Header.Name.String(), instance) {
				continue
			}
			switch body := r.Body.(type) {
			case *dnsmessage.SRVResource:
				srvs = append(srvs, *body)
			case *dnsmessage.TXTResource:
				txts = append(txts, *body)
			}
		}
		name := strings.TrimSuffix(instance, ".")
		record, reason := newRecord(sourceMDNS, name, srvs, txts, func(target string) []string {
			return mdnsAddresses(kept, target)
		})
		if reason != "" {
			logSkipped(logger, sourceMDNS, name, reason)
			continue
		}
		records = append(records, record)
	}
	return records
}

// mdnsAddresses returns the addresses the A and AAAA records among kept
// give target, a host name without its trailing dot, compared in any ASCII
// letter case: IP literals, IPv4 before IPv6 and each family in arrival
// order, without loopback, link-local, multicast and unspecified
// addresses, each once, at most maxMDNSAddresses of them. An IPv4-mapped
// AAAA record counts as IPv4.
func mdnsAddresses(kept []dnsmessage.Resource, target string) []string {
	host := target + "."
	var v4, v6 []netip.Addr
	for _, r := range kept {
		var addr netip.Addr
		switch body := r.Body.(type) {
		case *dnsmessage.AResource:
			addr = netip.AddrFrom4(body.A)
		case *dnsmessage.AAAAResource:
			addr = netip.AddrFrom16(body.AAAA).Unmap()
		default:
			continue
		}
		if !usableAddress(addr) || !sameName(r.Header.Name.String(), host) {
			continue
		}
		// Neither family needs more than the whole list holds.
		family := &v6
		if addr.Is4() {
			family = &v4
		}
		if len(*family) < maxMDNSAddresses && !slices.Contains(*family, addr) {
			*family = append(*family, addr)
		}
	}
	var addrs []string
	for _, a := range slices.Concat(v4, v6) {
		if len(addrs) == maxMDNSAddresses {
			break
		}
		addrs = append(addrs, a.String())
	}
	return addrs
}

// usableAddress reports whether an mdns record keeps addr: it is none of
// loopback, link-local, multicast and unspecified.
func usableAddress(addr netip.Addr) bool {
	return !addr.IsLoopback() && !addr.IsLinkLocalUnicast() && !addr.IsMulticast() && !addr.IsUnspecified()
}
