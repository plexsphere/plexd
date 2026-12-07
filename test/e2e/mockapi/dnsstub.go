package mockapi

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DNSStubAddress is the address the DNS stub answers every A query with. It
// comes from TEST-NET-2, so nothing answers it, and a suite that resolves a
// name to it knows the answer came from the stub.
const DNSStubAddress = "198.51.100.53"

// dnsStubTTL is the TTL of every record the stub answers with.
const dnsStubTTL = 10

// dnssdServiceType is the DNS-SD service type of uplink Nodes, the two labels
// in front of a domain that its browse PTR record is at.
const dnssdServiceType = "_plexd-uplink._tcp"

// dnsStubIdleTimeout bounds how long a TCP connection may wait for its next
// query before the stub closes it.
const dnsStubIdleTimeout = 10 * time.Second

// dnsStubPayloadSize is the UDP payload size the stub advertises in the OPT
// record of a reply to a query that carries one.
const dnsStubPayloadSize = 1232

// dnsStubListenAttempts is how many ports ListenDNS tries on port 0: the one
// the kernel chose for UDP, then ports drawn from the dynamic ports.
const dnsStubListenAttempts = 10

// The dynamic ports of RFC 6335, 49152 to 65535, which a process binds
// without a privilege. ListenDNS draws from them once TCP refused the port
// the kernel chose for UDP.
const (
	dnsStubDynamicPortMin   = 49152
	dnsStubDynamicPortCount = 65535 - dnsStubDynamicPortMin + 1
)

// dnsStubMaxMessage is the largest DNS message UDP or the two-byte TCP length
// can carry, so a read never cuts a message short.
const dnsStubMaxMessage = 65535

// dnsStubAddr is the address DNSStubAddress names.
var dnsStubAddr = netip.MustParseAddr(DNSStubAddress)

// DNSStub is a DNS server that stands in for the resolvers a forwarding
// setting names, so the e2e suites can prove a query reaches them through the
// agent, and for a site DNS that publishes uplink Nodes with DNS-SD. It
// answers over UDP and TCP on one address, from any source.
//
// For a domain D that SetDNSSDDomain set, a name equal to or under D gets:
//
//   - at "_plexd-uplink._tcp.D.", a PTR query gets one PTR record per
//     instance, to "<Name>._plexd-uplink._tcp.D.";
//   - at "<Name>._plexd-uplink._tcp.D.", an SRV query gets the instance's
//     priority, weight and port with the target "<Target>.D.", and a TXT
//     query gets one TXT record with the instance's strings;
//   - at "<Target>.D.", an A query gets the instance's Address;
//   - any other type at one of these names gets NOERROR with no record;
//   - any other name gets NXDOMAIN.
//
// A name under two set domains is answered by the longer one. A name under
// no set domain gets:
//
//   - a name whose first label is "nx", in any case, gets NXDOMAIN;
//   - a name whose first label is "drop", in any case, gets no reply at all;
//   - any other A query gets one A record, DNSStubAddress;
//   - any other query gets NOERROR with no record.
//
// Names compare without regard to case. Every record has a TTL of 10 and
// the question's name as its owner. Every reply carries the query's ID,
// opcode, RD bit and question, with QR and RA set, and an OPT record when
// the query carried one.
type DNSStub struct {
	udp  *net.UDPConn
	tcp  *net.TCPListener
	addr netip.AddrPort

	// mu guards dnssd and dnssdQueries, which the serving goroutines and
	// the DNS-SD methods reach from different goroutines.
	mu sync.Mutex
	// dnssd holds the instances of each set DNS-SD domain, keyed by the
	// domain in lower case without a trailing dot. A stored slice is never
	// changed, only replaced, so a reader may keep using one it took under
	// mu after it lets go of mu.
	dnssd map[string][]DNSSDInstance
	// dnssdQueries counts the PTR, SRV and TXT queries for a name in a set
	// domain, by type.
	dnssdQueries map[dnsmessage.Type]int
}

// DNSSDInstance is one uplink Node a DNS-SD domain of the stub publishes:
// the PTR record that names it, its SRV and TXT records, and the A record of
// its target.
type DNSSDInstance struct {
	// Name is the instance's label, the one label in front of
	// "_plexd-uplink._tcp.<domain>." that the PTR record points at.
	Name string `json:"name"`
	// Target is the SRV target relative to the domain: the SRV record
	// names "<Target>.<domain>.", and an A query there gets Address.
	Target string `json:"target"`
	// Address is the IPv4 address of the A record at the target. One that
	// is not an IPv4 address leaves the target without an A record.
	Address string `json:"address"`
	// Port, Priority and Weight are the fields of the SRV record.
	Port     int `json:"port"`
	Priority int `json:"priority"`
	Weight   int `json:"weight"`
	// TXT holds the strings of the TXT record. Without any, the record
	// carries one empty string, the empty TXT record of RFC 6763 section
	// 6.1.
	TXT []string `json:"txt"`
}

// SetDNSSDDomain makes the stub publish instances under domain, in place of
// what it published there before, and answer every other name under domain
// with NXDOMAIN. The domain compares without regard to case, and a trailing
// dot is dropped. The stub keeps a copy of instances, so a later change to
// the slice does not reach it. An empty instances still sets the domain,
// whose PTR query then gets no record. A record that DNS cannot carry, such
// as one with a label longer than 63 bytes or a port above 65535, leaves the
// query it answers without a reply. SetDNSSDDomain is safe to call while
// the stub serves.
func (s *DNSStub) SetDNSSDDomain(domain string, instances []DNSSDInstance) {
	stored := make([]DNSSDInstance, len(instances))
	for i, in := range instances {
		in.TXT = slices.Clone(in.TXT)
		stored[i] = in
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dnssd == nil {
		s.dnssd = make(map[string][]DNSSDInstance)
	}
	s.dnssd[dnssdKey(domain)] = stored
}

// DeleteDNSSDDomain stops publishing under domain, compared as
// SetDNSSDDomain compares it, and reports whether domain was set. Its names
// then get the answers of the set domain they lie under, or those of a name
// under no set domain. DeleteDNSSDDomain is safe to call while the stub
// serves.
func (s *DNSStub) DeleteDNSSDDomain(domain string) bool {
	key := dnssdKey(domain)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.dnssd[key]; !ok {
		return false
	}
	delete(s.dnssd, key)
	return true
}

// DNSSDQueries returns how many PTR, SRV and TXT queries, over UDP and TCP,
// asked for a name in a set domain since the stub was made, keyed "PTR",
// "SRV" and "TXT". Every key is present. A query counts whatever its answer
// was, NXDOMAIN included, and stays counted when its domain is deleted.
// DNSSDQueries is safe to call while the stub serves.
func (s *DNSStub) DNSSDQueries() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]int{
		"PTR": s.dnssdQueries[dnsmessage.TypePTR],
		"SRV": s.dnssdQueries[dnsmessage.TypeSRV],
		"TXT": s.dnssdQueries[dnsmessage.TypeTXT],
	}
}

// dnssdKey returns the form the stub keys a DNS-SD domain by: lower case,
// without a trailing dot.
func dnssdKey(domain string) string {
	return strings.TrimSuffix(strings.ToLower(domain), ".")
}

// ListenDNS binds UDP and TCP on addr, a host:port as net.Listen takes it,
// and returns the stub that serves them once Serve runs. A failure of either
// bind fails ListenDNS and closes the socket that did bind. With port 0, UDP
// binds first on a port the kernel chooses and TCP takes that number. When
// TCP refuses it, each later try draws a port from the dynamic ports at
// random and binds both on it, up to ten tries in all: a fresh port from the
// kernel would be the neighbour of the refused one on Windows, which keeps
// runs of 100 and more neighbouring ports reserved for one protocol and
// still hands them out to the other on port 0.
func ListenDNS(addr string) (*DNSStub, error) {
	local, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("mockapi: listen dns %s: %w", addr, err)
	}
	attempts := 1
	if local.Port == 0 {
		attempts = dnsStubListenAttempts
	}
	for try := range attempts {
		at := local
		if try > 0 {
			at = &net.UDPAddr{IP: local.IP, Port: dnsStubDynamicPortMin + rand.IntN(dnsStubDynamicPortCount), Zone: local.Zone}
		}
		var udp *net.UDPConn
		udp, err = net.ListenUDP("udp", at)
		if err != nil {
			if try == 0 {
				return nil, fmt.Errorf("mockapi: listen dns %s: %w", addr, err)
			}
			continue
		}
		bound := udp.LocalAddr().(*net.UDPAddr).AddrPort()
		var tcp *net.TCPListener
		tcp, err = net.ListenTCP("tcp", &net.TCPAddr{IP: local.IP, Port: int(bound.Port()), Zone: local.Zone})
		if err != nil {
			_ = udp.Close()
			continue
		}
		return &DNSStub{
			udp:  udp,
			tcp:  tcp,
			addr: netip.AddrPortFrom(bound.Addr().Unmap(), bound.Port()),
		}, nil
	}
	return nil, fmt.Errorf("mockapi: listen dns %s: %w", addr, err)
}

// Addr returns the address the stub is bound to, with the port the kernel
// chose when addr named port 0. It is the same for UDP and TCP.
func (s *DNSStub) Addr() netip.AddrPort {
	return s.addr
}

// Serve answers queries until ctx ends, then closes both sockets and every
// open TCP connection, waits for the goroutine of each to finish, and returns
// nil. A UDP read or a TCP accept that fails while ctx is live stops serving
// the same way and is returned. A stub serves once: a second Serve finds the
// sockets closed and serves nothing.
func (s *DNSStub) Serve(ctx context.Context) error {
	// stop is closed before the sockets are, so a loop whose read fails
	// tells the close that Serve caused from a failure of the socket.
	stop := make(chan struct{})
	errs := make(chan error, 2)
	var conns dnsStubConns
	var wg sync.WaitGroup
	wg.Go(func() { errs <- s.serveUDP(stop) })
	wg.Go(func() { errs <- s.serveTCP(&conns, &wg, stop) })

	var err error
	select {
	case <-ctx.Done():
	case err = <-errs:
	}
	close(stop)
	_ = s.udp.Close()
	_ = s.tcp.Close()
	conns.closeAll()
	wg.Wait()
	return err
}

// serveUDP answers the datagrams of the UDP socket one after the other until
// a read fails. It returns nil when the failure is the close Serve caused.
func (s *DNSStub) serveUDP(stop <-chan struct{}) error {
	buf := make([]byte, dnsStubMaxMessage)
	for {
		n, src, err := s.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			select {
			case <-stop:
				return nil
			default:
			}
			return fmt.Errorf("mockapi: dns stub udp: %w", err)
		}
		if reply := s.reply(nil, buf[:n]); reply != nil {
			_, _ = s.udp.WriteToUDPAddrPort(reply, src)
		}
	}
}

// serveTCP accepts the connections of the TCP listener until an accept fails
// and serves each in a goroutine wg tracks. It returns nil when the failure
// is the close Serve caused.
func (s *DNSStub) serveTCP(conns *dnsStubConns, wg *sync.WaitGroup, stop <-chan struct{}) error {
	for {
		conn, err := s.tcp.Accept()
		if err != nil {
			select {
			case <-stop:
				return nil
			default:
			}
			return fmt.Errorf("mockapi: dns stub tcp: %w", err)
		}
		if !conns.add(conn) {
			_ = conn.Close()
			continue
		}
		wg.Go(func() {
			defer conns.remove(conn)
			s.serveConn(conn)
		})
	}
}

// serveConn answers the queries of one TCP connection, each framed by its
// two-byte length as RFC 7766 has it, until the client closes it, a read or
// write fails, or dnsStubIdleTimeout passes without a complete query.
func (s *DNSStub) serveConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	var size [2]byte
	for {
		if err := conn.SetDeadline(time.Now().Add(dnsStubIdleTimeout)); err != nil {
			return
		}
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return
		}
		msg := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, msg); err != nil {
			return
		}
		reply := s.reply(make([]byte, 2), msg)
		if reply == nil {
			continue
		}
		binary.BigEndian.PutUint16(reply, uint16(len(reply)-2))
		if _, err := conn.Write(reply); err != nil {
			return
		}
	}
}

// reply returns the stub's reply to the query msg appended to dst, or nil
// when msg gets none: a name under no set DNS-SD domain whose first label is
// "drop", a message that does not parse, one without a question, one with QR
// set, which is a reply itself, and one whose answer DNS cannot carry.
func (s *DNSStub) reply(dst, msg []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || h.Response {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	name := dnssdKey(q.Name.String())
	domain, instances, inDomain := s.dnssdQuery(name, q.Type)
	label, _, _ := strings.Cut(q.Name.String(), ".")
	if !inDomain && strings.EqualFold(label, "drop") {
		return nil
	}
	edns := dnsStubHasOPT(&p)

	reply := dnsmessage.Header{
		ID:                 h.ID,
		Response:           true,
		OpCode:             h.OpCode,
		RecursionDesired:   h.RecursionDesired,
		RecursionAvailable: true,
	}
	var answers []dnsmessage.ResourceBody
	switch {
	case inDomain:
		var defined bool
		answers, defined, err = dnssdAnswers(domain, instances, name, q.Type)
		if err != nil {
			return nil
		}
		if !defined {
			reply.RCode = dnsmessage.RCodeNameError
		}
	case strings.EqualFold(label, "nx"):
		reply.RCode = dnsmessage.RCodeNameError
	case q.Type == dnsmessage.TypeA:
		answers = []dnsmessage.ResourceBody{&dnsmessage.AResource{A: dnsStubAddr.As4()}}
	}
	b := dnsmessage.NewBuilder(dst, reply)
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil
	}
	if err := b.Question(q); err != nil {
		return nil
	}
	if len(answers) > 0 {
		if err := b.StartAnswers(); err != nil {
			return nil
		}
		hdr := dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: dnsStubTTL}
		for _, body := range answers {
			if err := addDNSStubAnswer(&b, hdr, body); err != nil {
				return nil
			}
		}
	}
	if edns {
		if err := b.StartAdditionals(); err != nil {
			return nil
		}
		var hdr dnsmessage.ResourceHeader
		if err := hdr.SetEDNS0(dnsStubPayloadSize, dnsmessage.RCodeSuccess, false); err != nil {
			return nil
		}
		if err := b.OPTResource(hdr, dnsmessage.OPTResource{}); err != nil {
			return nil
		}
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

// addDNSStubAnswer adds body to the answer section b builds, under hdr,
// whose type the builder sets from body.
func addDNSStubAnswer(b *dnsmessage.Builder, hdr dnsmessage.ResourceHeader, body dnsmessage.ResourceBody) error {
	switch body := body.(type) {
	case *dnsmessage.AResource:
		return b.AResource(hdr, *body)
	case *dnsmessage.PTRResource:
		return b.PTRResource(hdr, *body)
	case *dnsmessage.SRVResource:
		return b.SRVResource(hdr, *body)
	case *dnsmessage.TXTResource:
		return b.TXTResource(hdr, *body)
	default:
		return fmt.Errorf("mockapi: dns stub: no answer of type %T", body)
	}
}

// dnssdQuery returns the set DNS-SD domain that name is equal to or under,
// the longest when several are, with its instances, and counts the query
// when typ is PTR, SRV or TXT. name is in lower case without a trailing dot.
// ok is false for a name under no set domain, whose query is not counted.
func (s *DNSStub) dnssdQuery(name string, typ dnsmessage.Type) (domain string, instances []DNSSDInstance, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Try the suffixes of name, from name itself to the root, longest first.
	domain = name
	for {
		if instances, ok = s.dnssd[domain]; ok {
			break
		}
		if domain == "" {
			return "", nil, false
		}
		_, domain, _ = strings.Cut(domain, ".")
	}
	switch typ {
	case dnsmessage.TypePTR, dnsmessage.TypeSRV, dnsmessage.TypeTXT:
		if s.dnssdQueries == nil {
			s.dnssdQueries = make(map[dnsmessage.Type]int)
		}
		s.dnssdQueries[typ]++
	}
	return domain, instances, true
}

// dnssdAnswers returns the records of type typ that domain, with instances,
// holds at name, and reports whether domain holds a record of any type
// there. name and domain are in lower case without a trailing dot. A record
// that repeats an earlier one, as the A records of two instances with one
// target and address do, is left out. An SRV record whose port, priority or
// weight does not fit 16 bits, and a name longer than DNS allows, return an
// error.
func dnssdAnswers(domain string, instances []DNSSDInstance, name string, typ dnsmessage.Type) (answers []dnsmessage.ResourceBody, defined bool, err error) {
	service := dnssdJoin(dnssdServiceType, domain)
	if name == service {
		defined = true
		if typ == dnsmessage.TypePTR {
			for _, in := range instances {
				ptr, err := dnsmessage.NewName(dnssdJoin(in.Name, service) + ".")
				if err != nil {
					return nil, false, err
				}
				answers = append(answers, &dnsmessage.PTRResource{PTR: ptr})
			}
		}
	}
	for _, in := range instances {
		if name == strings.ToLower(dnssdJoin(in.Name, service)) {
			defined = true
			switch typ {
			case dnsmessage.TypeSRV:
				srv, err := dnssdSRV(in, domain)
				if err != nil {
					return nil, false, err
				}
				answers = append(answers, srv)
			case dnsmessage.TypeTXT:
				txt := in.TXT
				if len(txt) == 0 {
					txt = []string{""}
				}
				answers = append(answers, &dnsmessage.TXTResource{TXT: txt})
			}
		}
		if name == strings.ToLower(dnssdJoin(in.Target, domain)) {
			defined = true
			if addr, err := netip.ParseAddr(in.Address); err == nil && addr.Is4() && typ == dnsmessage.TypeA {
				answers = append(answers, &dnsmessage.AResource{A: addr.As4()})
			}
		}
	}
	return dnssdUnique(answers), defined, nil
}

// dnssdSRV returns the SRV record of in, whose target lies in domain, or an
// error when its port, priority or weight does not fit 16 bits or its
// target is longer than DNS allows.
func dnssdSRV(in DNSSDInstance, domain string) (*dnsmessage.SRVResource, error) {
	for _, v := range []int{in.Port, in.Priority, in.Weight} {
		if v < 0 || v > math.MaxUint16 {
			return nil, fmt.Errorf("mockapi: dns stub: SRV field %d of instance %q is outside 0 to 65535", v, in.Name)
		}
	}
	target, err := dnsmessage.NewName(dnssdJoin(in.Target, domain) + ".")
	if err != nil {
		return nil, err
	}
	return &dnsmessage.SRVResource{
		Priority: uint16(in.Priority),
		Weight:   uint16(in.Weight),
		Port:     uint16(in.Port),
		Target:   target,
	}, nil
}

// dnssdJoin joins the labels of a name, in order and leaving out the empty
// ones, into its text form without a trailing dot, so an empty Target or the
// root as a domain still makes a name that parses.
func dnssdJoin(parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		if p == "" {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.WriteString(p)
	}
	return b.String()
}

// dnssdUnique returns answers without the records that repeat an earlier
// one, keeping the order of the rest.
func dnssdUnique(answers []dnsmessage.ResourceBody) []dnsmessage.ResourceBody {
	seen := make(map[string]bool, len(answers))
	kept := answers[:0]
	for _, a := range answers {
		if key := a.GoString(); !seen[key] {
			seen[key] = true
			kept = append(kept, a)
		}
	}
	return kept
}

// dnsStubHasOPT reports whether the rest of the message p has read up to its
// first question carries an OPT record. A message whose rest does not parse
// is taken to carry none.
func dnsStubHasOPT(p *dnsmessage.Parser) bool {
	if p.SkipAllQuestions() != nil || p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil {
		return false
	}
	for {
		// ErrSectionDone ends the additionals without an OPT record, and
		// any other error is a rest that does not parse.
		h, err := p.AdditionalHeader()
		if err != nil {
			return false
		}
		if h.Type == dnsmessage.TypeOPT {
			return true
		}
		if err := p.SkipAdditional(); err != nil {
			return false
		}
	}
}

// dnsStubConns tracks the open TCP connections of one Serve call, so Serve
// can close every one when it stops.
type dnsStubConns struct {
	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
}

// add records conn and reports true, or reports false once closeAll ran, so
// a connection accepted while Serve stops is closed rather than served.
func (c *dnsStubConns) add(conn net.Conn) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	if c.conns == nil {
		c.conns = make(map[net.Conn]struct{})
	}
	c.conns[conn] = struct{}{}
	return true
}

// remove forgets conn once its goroutine is done with it.
func (c *dnsStubConns) remove(conn net.Conn) {
	c.mu.Lock()
	delete(c.conns, conn)
	c.mu.Unlock()
}

// closeAll closes every open connection, which ends the read its goroutine
// waits in, and makes add refuse any connection after it.
func (c *dnsStubConns) closeAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for conn := range c.conns {
		_ = conn.Close()
	}
}
