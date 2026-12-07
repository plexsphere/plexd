package dnssd

import (
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/plexsphere/plexd/internal/api"
)

// mdnsUnicastResponse is the top bit of a question's class in an mDNS
// query, the unicast-response bit of RFC 6762 §5.4. The class without it
// is the question's class.
const mdnsUnicastResponse dnsmessage.Class = 1 << 15

// The TTLs of the records a responder answers with: 120 s in a multicast
// answer, as RFC 6762 §10 has it for records that name a host, and 10 s
// in a legacy unicast reply (§6.7).
const (
	mdnsTTL       = 120
	mdnsLegacyTTL = 10
)

// mdnsAnswerInterval is the least time between two multicast answers that
// leave one interface in one family.
const mdnsAnswerInterval = time.Second

// ResponderConfig configures a Responder.
type ResponderConfig struct {
	// MeshInterface is the name of the mesh's WireGuard interface,
	// wireguard.interface_name. The responder never answers on it.
	MeshInterface string
	// Logger receives the responder's lines. Nil discards them.
	Logger *slog.Logger
}

// Responder answers the mDNS queries (RFC 6762) for the uplink Node that a
// serving node announces, on the node's eligible interfaces as
// eligibleLinks finds them and never inside the mesh. It answers without
// probing, announcing or goodbye packets: every name it answers derives
// from the node's id, which is unique. It holds its sockets from the
// Announce that starts it to the Announce(nil) that stops it.
type Responder struct {
	cfg    ResponderConfig
	logger *slog.Logger
	// now is the clock of the limit on multicast answers. A field, so
	// tests set it before the first Announce.
	now func() time.Time

	// announceMu serializes Announce. The fields below it change only
	// while it is held.
	announceMu sync.Mutex
	// sockets are the open sockets, one per family that bound, none while
	// the responder does not run.
	sockets []*responderSocket
	// wg counts the sockets' read goroutines.
	wg sync.WaitGroup
	// warned is set once "uplink: mDNS responder cannot listen" was logged,
	// until a later Announce binds.
	warned bool

	// mu guards what the read goroutines share with Announce: the fields
	// below and each socket's joined set.
	mu sync.Mutex
	// svc is the service the responder answers for, its own copy.
	svc Service
	// links is the snapshot of the eligible interfaces the last Announce
	// took. Announce replaces it and never changes it in place.
	links mdnsLinks
	// answered holds when the last multicast answer left each interface in
	// each family.
	answered map[answerKey]time.Time
}

// responderSocket is one of a responder's sockets.
type responderSocket struct {
	// network is the socket's family, "udp4" or "udp6".
	network string
	conn    mdnsConn
	// joined holds the indexes of the interfaces the socket joined its
	// family's group on. Only Announce changes it, under Responder.mu.
	joined map[int]bool
}

// answerKey names an interface, by its index, in a family, for the limit
// on multicast answers.
type answerKey struct {
	network string
	index   int
}

// NewResponder returns a Responder configured by cfg. It opens nothing:
// the first Announce with a service starts it.
func NewResponder(cfg ResponderConfig) *Responder {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Responder{cfg: cfg, logger: logger, now: time.Now}
}

// Announce answers for svc from now on. Nil stops answering, closes the
// sockets and returns once their goroutines have ended.
//
// A responder that does not run takes a snapshot of the eligible
// interfaces and opens a udp4 and a udp6 socket on port 5353, shared with
// the host's other mDNS sockets, all in the calling goroutine, so they
// belong to its network namespace. Each socket joins its family's group on
// every eligible interface and is read by a goroutine of its own. A family
// that does not bind logs Debug "uplink: mDNS responder family not used".
// When neither binds, or the interfaces cannot be listed, the responder
// does not run, and it logs Warn "uplink: mDNS responder cannot listen"
// once until a later call binds. A start logs Info "uplink: answering
// mDNS queries".
//
// A responder that runs answers for svc from then on and takes a new
// snapshot of the interfaces, joining its groups on those it has not
// joined yet; when the interfaces cannot be listed it keeps the snapshot
// it holds. Announce(nil) logs Info "uplink: no longer answering mDNS
// queries" when it stops a running responder and does nothing otherwise.
//
// Announce keeps its own copy of svc. Calls are serialized: one returns
// before the next starts.
func (r *Responder) Announce(svc *Service) {
	r.announceMu.Lock()
	defer r.announceMu.Unlock()
	if svc == nil {
		r.stop()
		return
	}
	s := *svc
	s.Addresses = slices.Clone(svc.Addresses)
	if len(r.sockets) > 0 {
		r.update(s)
		return
	}
	r.start(s)
}

// start starts a responder that does not run, for svc, as Announce
// describes. r.announceMu is held.
func (r *Responder) start(svc Service) {
	links, err := eligibleLinks(r.cfg.MeshInterface)
	if err != nil {
		r.cannotListen(err)
		return
	}
	var sockets []*responderSocket
	var failed []string
	var errs []error
	for _, network := range []string{"udp4", "udp6"} {
		conn, err := openMDNS(network, mdnsPort)
		if err != nil {
			failed = append(failed, network)
			errs = append(errs, err)
			continue
		}
		sockets = append(sockets, &responderSocket{network: network, conn: conn, joined: map[int]bool{}})
	}
	if len(sockets) == 0 {
		r.cannotListen(errors.Join(errs...))
		return
	}
	r.warned = false
	for i, network := range failed {
		r.logger.Debug("uplink: mDNS responder family not used", "family", network, "error", errs[i])
	}
	// No read goroutine runs yet, so the joined sets fill without r.mu.
	for _, s := range sockets {
		for _, index := range s.join(links) {
			s.joined[index] = true
		}
	}
	r.mu.Lock()
	r.svc, r.links, r.answered = svc, links, map[answerKey]time.Time{}
	r.mu.Unlock()
	r.sockets = sockets
	for _, s := range sockets {
		r.wg.Go(func() { r.serve(s) })
	}
	r.logger.Info("uplink: answering mDNS queries", "port", svc.Port, "fingerprint", svc.Fingerprint)
}

// cannotListen logs Warn "uplink: mDNS responder cannot listen" with err,
// unless it did so since the last start. r.announceMu is held.
func (r *Responder) cannotListen(err error) {
	if r.warned {
		return
	}
	r.warned = true
	r.logger.Warn("uplink: mDNS responder cannot listen", "error", err)
}

// update makes a running responder answer for svc and takes a new
// snapshot of the interfaces, as Announce describes. r.announceMu is held.
func (r *Responder) update(svc Service) {
	links, err := eligibleLinks(r.cfg.MeshInterface)
	if err != nil {
		r.mu.Lock()
		r.svc = svc
		r.mu.Unlock()
		return
	}
	// Only Announce changes the joined sets, so reading them here needs
	// no r.mu; the joins happen without it.
	joins := make([][]int, len(r.sockets))
	for i, s := range r.sockets {
		joins[i] = s.join(links)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, s := range r.sockets {
		for _, index := range joins[i] {
			s.joined[index] = true
		}
	}
	r.svc, r.links = svc, links
}

// stop stops a running responder, as Announce(nil) describes. r.announceMu
// is held.
func (r *Responder) stop() {
	if len(r.sockets) == 0 {
		return
	}
	for _, s := range r.sockets {
		_ = s.conn.Close()
	}
	r.wg.Wait()
	r.sockets = nil
	r.mu.Lock()
	r.svc, r.links, r.answered = Service{}, nil, nil
	r.mu.Unlock()
	r.logger.Info("uplink: no longer answering mDNS queries")
}

// join joins s's family's group on each interface of links that s has not
// joined yet and returns the indexes of those it joined now. An interface
// whose join fails is left out without a log line: it gets no answer from
// s's family until a later Announce joins it.
func (s *responderSocket) join(links mdnsLinks) []int {
	var joined []int
	for _, link := range links {
		if s.joined[link.ifi.Index] {
			continue
		}
		if err := s.conn.JoinGroup(link.ifi); err == nil {
			joined = append(joined, link.ifi.Index)
		}
	}
	return joined
}

// serve reads s until its socket closes and answers each datagram of at
// most maxMDNSDatagram bytes as respond does. A longer datagram is dropped
// without a log line, and a read error other than a closed socket drops
// that read alone.
func (r *Responder) serve(s *responderSocket) {
	// One byte more than the largest datagram tells a longer one apart.
	buf := make([]byte, maxMDNSDatagram+1)
	for {
		n, from, arrival, err := s.conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n > maxMDNSDatagram {
			continue
		}
		src, ok := udpSource(from)
		if !ok {
			continue
		}
		r.respond(s, buf[:n], src, arrival)
	}
}

// respond answers query, a datagram s read from src that arrived on
// arrival, nil where the platform reports no interface.
//
// The datagram counts only when arrival is an interface of the snapshot
// that s joined, or nil, and src passes the snapshot's sourceOnLink. The
// answer is answer's for the service and the service's addresses that
// linkAddresses keeps for the arrival interface; legacy when src's port is
// not 5353. A legacy reply goes to src alone. A multicast answer goes to
// s's family's group out the arrival interface, or, when the read reports
// none, out every interface of the snapshot that s joined, each only when
// mayAnswer allows it. Nothing respond drops or fails to send logs a line.
func (r *Responder) respond(s *responderSocket, query []byte, src netip.AddrPort, arrival *net.Interface) {
	r.mu.Lock()
	svc, links := r.svc, r.links
	var prefixes []netip.Prefix
	var out []*net.Interface
	if arrival != nil {
		link, ok := links.byIndex(arrival.Index)
		if !ok || !s.joined[arrival.Index] {
			r.mu.Unlock()
			return
		}
		prefixes = link.prefixes
		out = []*net.Interface{link.ifi}
	} else {
		for _, link := range links {
			if s.joined[link.ifi.Index] {
				out = append(out, link.ifi)
			}
		}
	}
	r.mu.Unlock()
	if !links.sourceOnLink(src.Addr(), arrival) {
		return
	}

	legacy := src.Port() != mdnsPort
	reply := answer(query, svc, linkAddresses(svc.Addresses, prefixes), legacy)
	if reply == nil {
		return
	}
	if legacy {
		_ = s.conn.WriteToAddr(reply, replyAddress(src, arrival))
		return
	}
	for _, ifi := range out {
		if r.mayAnswer(s.network, ifi.Index) {
			_ = s.conn.WriteTo(reply, ifi)
		}
	}
}

// mayAnswer reports whether a multicast answer may leave the interface
// with index in network's family now: no answer left it in that family
// within mdnsAnswerInterval. When it may, the answer counts from now on.
func (r *Responder) mayAnswer(network string, index int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	key := answerKey{network: network, index: index}
	if last, ok := r.answered[key]; ok && now.Sub(last) < mdnsAnswerInterval {
		return false
	}
	r.answered[key] = now
	return true
}

// replyAddress returns where a legacy unicast reply to src goes: src, with
// an IPv6 link-local address zoned by the index of arrival in decimal when
// the read reported the interface. The zone the read gave src names the
// interface as the reading goroutine's network namespace knows it, which
// need not be the socket's; the index means the same in every namespace.
func replyAddress(src netip.AddrPort, arrival *net.Interface) netip.AddrPort {
	addr := src.Addr()
	if arrival == nil || !addr.Is6() || !addr.IsLinkLocalUnicast() {
		return src
	}
	return netip.AddrPortFrom(addr.WithZone(strconv.Itoa(arrival.Index)), src.Port())
}

// linkAddresses returns the addresses of addrs that lie in one of
// prefixes, those of the interface a query arrived on, or all of addrs
// when none does, as for a query whose read reported no interface and so
// no prefixes. An IPv4-mapped address counts as IPv4, and a zone is
// ignored.
func linkAddresses(addrs []netip.Addr, prefixes []netip.Prefix) []netip.Addr {
	var on []netip.Addr
	for _, a := range addrs {
		plain := a.Unmap().WithZone("")
		for _, p := range prefixes {
			if p.Contains(plain) {
				on = append(on, a)
				break
			}
		}
	}
	if len(on) == 0 {
		return addrs
	}
	return on
}

// recordSet is a set of the records a responder answers with, one bit per
// kind.
type recordSet uint8

// The kinds of record in a recordSet. recordA stands for every A record and
// recordAAAA for every AAAA record.
const (
	recordPTR recordSet = 1 << iota
	recordSRV
	recordTXT
	recordA
	recordAAAA

	// recordAddresses is the address records of both families.
	recordAddresses = recordA | recordAAAA
)

// answer returns the reply to query, an mDNS query, for svc and addrs, the
// addresses whose A and AAAA records the reply carries, or nil when there
// is none to give. It is a pure function.
//
// query must be a query (QR clear) with opcode 0 that parses to the end of
// its additional records. Each question of class IN, the unicast-response
// bit ignored, may ask for:
//
//   - PTR of _plexd-uplink._tcp.local.: the PTR record to the instance
//     <id>._plexd-uplink._tcp.local. as an answer, with the SRV, the TXT
//     and the address records as additional records.
//   - SRV, TXT or ANY of the instance: those records, ANY standing for SRV
//     and TXT, with the address records as additional records.
//   - A, AAAA or ANY of the host <id>.local.: the address records of that
//     family, of both for ANY.
//
// Names compare in any ASCII letter case. Other questions are not
// answered, and neither is one asking for a family addrs holds no address
// of. No answered question, empty addrs, a node id that is not a UUID or
// a port outside 1 to 65535 give nil.
//
// The SRV record holds priority api.DefaultUplinkPriority, weight 0,
// svc.Port and the host; the TXT record id=, fp= and, when svc names one,
// cp=; the address records each distinct address of addrs, an IPv4-mapped
// one as IPv4. Each record comes once, in the answer section when a
// question asks for it and otherwise as an additional record, with class
// IN and TTL 120 s.
//
// The multicast answer has ID 0, QR and AA set and no question. A legacy
// reply, for legacy, carries the query's ID and its questions, QR and AA
// set, and TTL 10 s.
func answer(query []byte, svc Service, addrs []netip.Addr, legacy bool) []byte {
	if len(addrs) == 0 || svc.Port < 1 || svc.Port > 65535 {
		return nil
	}
	if _, ok := lowerUUID(svc.NodeID); !ok {
		return nil
	}
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil || h.Response || h.OpCode != 0 {
		return nil
	}
	questions, err := p.AllQuestions()
	if err != nil {
		return nil
	}
	if p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil || p.SkipAllAdditionals() != nil {
		return nil
	}

	instance := svc.NodeID + "." + mdnsService
	host := svc.NodeID + ".local."
	v4, v6 := addressFamilies(addrs)
	have := recordPTR | recordSRV | recordTXT
	if len(v4) > 0 {
		have |= recordA
	}
	if len(v6) > 0 {
		have |= recordAAAA
	}
	var answers, additionals recordSet
	for _, q := range questions {
		if q.Class&^mdnsUnicastResponse != dnsmessage.ClassINET {
			continue
		}
		ans, add := asked(q, instance, host)
		answers |= ans
		additionals |= add
	}
	answers &= have
	if answers == 0 {
		return nil
	}
	additionals &= have &^ answers

	ttl := uint32(mdnsTTL)
	if legacy {
		ttl = mdnsLegacyTTL
	}
	b := recordBuilder{svc: svc, v4: v4, v6: v6, ttl: ttl}
	answerRRs, err1 := b.records(answers, instance, host)
	additionalRRs, err2 := b.records(additionals, instance, host)
	if err1 != nil || err2 != nil {
		return nil
	}
	msg := dnsmessage.Message{
		Header:      dnsmessage.Header{Response: true, Authoritative: true},
		Answers:     answerRRs,
		Additionals: additionalRRs,
	}
	if legacy {
		msg.ID = h.ID
		msg.Questions = questions
	}
	reply, err := msg.Pack()
	if err != nil {
		return nil
	}
	return reply
}

// asked returns the records q asks for as answers, and those that come
// with them as additional records, as answer describes, for the instance
// and host names of the service, each with its trailing dot.
func asked(q dnsmessage.Question, instance, host string) (answers, additionals recordSet) {
	name := q.Name.String()
	switch {
	case sameName(name, mdnsService):
		if q.Type == dnsmessage.TypePTR {
			return recordPTR, recordSRV | recordTXT | recordAddresses
		}
	case sameName(name, instance):
		switch q.Type {
		case dnsmessage.TypeSRV:
			return recordSRV, recordAddresses
		case dnsmessage.TypeTXT:
			return recordTXT, recordAddresses
		case dnsmessage.TypeALL:
			return recordSRV | recordTXT, recordAddresses
		}
	case sameName(name, host):
		switch q.Type {
		case dnsmessage.TypeA:
			return recordA, 0
		case dnsmessage.TypeAAAA:
			return recordAAAA, 0
		case dnsmessage.TypeALL:
			return recordAddresses, 0
		}
	}
	return 0, 0
}

// addressFamilies returns the distinct addresses of addrs by family, in
// their order and without zones: IPv4, IPv4-mapped ones included, and
// IPv6. An invalid address is left out.
func addressFamilies(addrs []netip.Addr) (v4, v6 []netip.Addr) {
	for _, a := range addrs {
		a = a.Unmap().WithZone("")
		switch {
		case a.Is4():
			if !slices.Contains(v4, a) {
				v4 = append(v4, a)
			}
		case a.Is6():
			if !slices.Contains(v6, a) {
				v6 = append(v6, a)
			}
		}
	}
	return v4, v6
}

// recordBuilder builds the records of a service with one TTL.
type recordBuilder struct {
	svc    Service
	v4, v6 []netip.Addr
	ttl    uint32
}

// records returns the records of set, in the order PTR, SRV, TXT, A and
// AAAA, for the instance and host names, each with its trailing dot. The
// error is a name's that is too long.
func (b recordBuilder) records(set recordSet, instance, host string) ([]dnsmessage.Resource, error) {
	if set == 0 {
		return nil, nil
	}
	service, err := dnsmessage.NewName(mdnsService)
	if err != nil {
		return nil, err
	}
	instanceName, err := dnsmessage.NewName(instance)
	if err != nil {
		return nil, err
	}
	hostName, err := dnsmessage.NewName(host)
	if err != nil {
		return nil, err
	}
	header := func(name dnsmessage.Name, typ dnsmessage.Type) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: name, Type: typ, Class: dnsmessage.ClassINET, TTL: b.ttl}
	}
	var rs []dnsmessage.Resource
	if set&recordPTR != 0 {
		rs = append(rs, dnsmessage.Resource{
			Header: header(service, dnsmessage.TypePTR),
			Body:   &dnsmessage.PTRResource{PTR: instanceName},
		})
	}
	if set&recordSRV != 0 {
		rs = append(rs, dnsmessage.Resource{
			Header: header(instanceName, dnsmessage.TypeSRV),
			Body: &dnsmessage.SRVResource{
				Priority: api.DefaultUplinkPriority,
				Weight:   0,
				Port:     uint16(b.svc.Port),
				Target:   hostName,
			},
		})
	}
	if set&recordTXT != 0 {
		txt := []string{"id=" + b.svc.NodeID, "fp=" + b.svc.Fingerprint}
		if b.svc.ControlPlane != "" {
			txt = append(txt, "cp="+b.svc.ControlPlane)
		}
		rs = append(rs, dnsmessage.Resource{
			Header: header(instanceName, dnsmessage.TypeTXT),
			Body:   &dnsmessage.TXTResource{TXT: txt},
		})
	}
	if set&recordA != 0 {
		for _, a := range b.v4 {
			rs = append(rs, dnsmessage.Resource{Header: header(hostName, dnsmessage.TypeA), Body: &dnsmessage.AResource{A: a.As4()}})
		}
	}
	if set&recordAAAA != 0 {
		for _, a := range b.v6 {
			rs = append(rs, dnsmessage.Resource{Header: header(hostName, dnsmessage.TypeAAAA), Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
		}
	}
	return rs, nil
}
