package dnssd

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// unicastTryTimeout bounds one server's turn at one query, a TCP retry
// after a truncated reply included. A var, so tests shorten it.
var unicastTryTimeout = 2 * time.Second

// ednsPayloadSize is the UDP payload size a query advertises in its OPT
// record: the size DNS Flag Day 2020 recommends, which needs no fragments.
const ednsPayloadSize = 1232

// maxInstances is the most instances of one browse domain the browse asks
// about.
const maxInstances = 16

// maxMessageSize is the largest DNS message, so a read never cuts a reply
// short.
const maxMessageSize = 65535

// exchange asks one server for query, a DNS message, and returns its reply.
// Tests replace it.
var exchange = dnsExchange

// dnsExchange asks server for query, a DNS message, and returns the first
// reply that has QR set and carries the query's ID and question, the name
// in any ASCII letter case. It asks over a connected UDP socket, so only
// server's datagrams are read, and ignores every datagram that is no such
// reply. A reply with TC set asks the same query again over TCP, each
// message behind its two-byte length, and returns the TCP reply. UDP and
// TCP share one deadline: unicastTryTimeout from now, or ctx's deadline
// when that comes first. When ctx ends, the socket closes at once and the
// error is ctx's; dnsExchange returns only after everything it started has
// ended.
func dnsExchange(ctx context.Context, server netip.AddrPort, query []byte) ([]byte, error) {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		return nil, err
	}
	q, err := p.Question()
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(unicastTryTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	reply, truncated, err := exchangeOn(ctx, "udp", server, query, h.ID, q, deadline)
	if err != nil || !truncated {
		return reply, err
	}
	reply, _, err = exchangeOn(ctx, "tcp", server, query, h.ID, q, deadline)
	return reply, err
}

// exchangeOn sends query to server over network, "udp" or "tcp", and reads
// until a reply matches id and q, deadline passes or ctx ends. It returns
// the reply and whether its TC bit is set.
func exchangeOn(ctx context.Context, network string, server netip.AddrPort, query []byte, id uint16, q dnsmessage.Question, deadline time.Time) ([]byte, bool, error) {
	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.DialContext(ctx, network, server.String())
	if err != nil {
		return nil, false, ctxErr(ctx, err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, false, err
	}
	// A read blocked on the socket ends when the socket closes. The
	// exchange waits for a close that already started, so nothing it began
	// outlives it.
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(closed)
		_ = conn.Close()
	})
	defer func() {
		if !stop() {
			<-closed
		}
	}()

	var reply []byte
	var truncated bool
	if network == "tcp" {
		reply, truncated, err = readTCPReply(conn, query, id, q)
	} else {
		reply, truncated, err = readUDPReply(conn, query, id, q)
	}
	if err != nil {
		return nil, false, ctxErr(ctx, err)
	}
	return reply, truncated, nil
}

// ctxErr returns ctx's error once ctx has ended, which is what made a dial
// or a read fail then, and err otherwise.
func ctxErr(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	return err
}

// readUDPReply sends query on the connected UDP socket conn and reads
// datagrams until one matches id and q.
func readUDPReply(conn net.Conn, query []byte, id uint16, q dnsmessage.Question) ([]byte, bool, error) {
	if _, err := conn.Write(query); err != nil {
		return nil, false, err
	}
	buf := make([]byte, maxMessageSize)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, false, err
		}
		if h, ok := matchReply(buf[:n], id, q); ok {
			return slices.Clone(buf[:n]), h.Truncated, nil
		}
	}
}

// readTCPReply sends query on the TCP connection conn behind its two-byte
// length and reads framed messages until one matches id and q.
func readTCPReply(conn net.Conn, query []byte, id uint16, q dnsmessage.Question) ([]byte, bool, error) {
	frame := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(query)), uint16(len(query)))
	if _, err := conn.Write(append(frame, query...)); err != nil {
		return nil, false, err
	}
	var size [2]byte
	for {
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return nil, false, err
		}
		msg := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, msg); err != nil {
			return nil, false, err
		}
		if h, ok := matchReply(msg, id, q); ok {
			return msg, h.Truncated, nil
		}
	}
}

// matchReply reports whether msg answers the query with id and question q:
// it has QR set, carries id, and its first question has q's type, q's
// class and q's name in any ASCII letter case. It returns msg's header.
func matchReply(msg []byte, id uint16, q dnsmessage.Question) (dnsmessage.Header, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || !h.Response || h.ID != id {
		return h, false
	}
	rq, err := p.Question()
	if err != nil || rq.Type != q.Type || rq.Class != q.Class || !sameName(rq.Name.String(), q.Name.String()) {
		return h, false
	}
	return h, true
}

// sameName reports whether the DNS names a and b are equal in ASCII letter
// case, the only case DNS folds (RFC 4343).
func sameName(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}
	return true
}

// lowerASCII returns c in lower case when it is an ASCII upper-case letter.
func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// newQuery returns a query for name and typ: a random ID, RD set, one
// question of class IN, and an OPT record that advertises ednsPayloadSize.
func newQuery(name dnsmessage.Name, typ dnsmessage.Type) ([]byte, error) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: uint16(rand.Uint32()), RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: name, Type: typ, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, err
	}
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(ednsPayloadSize, dnsmessage.RCodeSuccess, false); err != nil {
		return nil, err
	}
	if err := b.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
		return nil, err
	}
	return b.Finish()
}

// typeName returns the mnemonic of typ, such as "PTR".
func typeName(typ dnsmessage.Type) string {
	return strings.TrimPrefix(typ.String(), "Type")
}

// rcodeName returns the mnemonic of a response code, such as "SERVFAIL".
func rcodeName(rcode dnsmessage.RCode) string {
	switch rcode {
	case dnsmessage.RCodeFormatError:
		return "FORMERR"
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeNotImplemented:
		return "NOTIMP"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	}
	return "RCODE " + strconv.Itoa(int(rcode))
}

// lookup asks servers, in order, for the records of typ at name, a name
// with its trailing dot, and returns the answer section's records of that
// name, in any ASCII letter case, and that type. A reply with NOERROR or
// NXDOMAIN ends the lookup, NXDOMAIN with no record. SERVFAIL, REFUSED, any
// other response code, a reply whose answers do not parse, no reply in
// time and a network error move on to the next server. A CNAME is not
// followed.
//
// asked is how many servers, from the first, were asked. When none
// answered, the error names the query and joins each server's error. An
// end of ctx ends the lookup at once.
func lookup(ctx context.Context, servers []netip.AddrPort, name string, typ dnsmessage.Type) (records []dnsmessage.Resource, asked int, err error) {
	n, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, 0, fmt.Errorf("dnssd: %s %s: %w", name, typeName(typ), err)
	}
	query, err := newQuery(n, typ)
	if err != nil {
		return nil, 0, fmt.Errorf("dnssd: %s %s: %w", name, typeName(typ), err)
	}
	var errs []error
	for _, server := range servers {
		if ctxErr := ctx.Err(); ctxErr != nil {
			// The server before may have failed with ctx's error already.
			if len(errs) == 0 || !errors.Is(errs[len(errs)-1], ctxErr) {
				errs = append(errs, ctxErr)
			}
			break
		}
		asked++
		found, askErr := askServer(ctx, server, query, name, typ)
		if askErr == nil {
			return found, asked, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", server, askErr))
	}
	if len(errs) == 0 {
		errs = append(errs, errors.New("no server to ask"))
	}
	return nil, asked, fmt.Errorf("dnssd: %s %s: no server answered: %w", name, typeName(typ), errors.Join(errs...))
}

// askServer sends query, which asks for the records of typ at name, to
// server and returns the records its reply gives, as answers reads them.
func askServer(ctx context.Context, server netip.AddrPort, query []byte, name string, typ dnsmessage.Type) ([]dnsmessage.Resource, error) {
	reply, err := exchange(ctx, server, query)
	if err != nil {
		return nil, err
	}
	return answers(reply, name, typ)
}

// answers returns the records of typ at name in reply's answer section for
// NOERROR, and none for NXDOMAIN. Any other response code is an error, as
// is an answer section that does not parse.
func answers(reply []byte, name string, typ dnsmessage.Type) ([]dnsmessage.Resource, error) {
	var p dnsmessage.Parser
	h, err := p.Start(reply)
	if err != nil {
		return nil, err
	}
	switch h.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		return nil, nil
	default:
		return nil, fmt.Errorf("answered %s", rcodeName(h.RCode))
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, err
	}
	all, err := p.AllAnswers()
	if err != nil {
		return nil, err
	}
	var records []dnsmessage.Resource
	for _, r := range all {
		if r.Header.Type == typ && sameName(r.Header.Name.String(), name) {
			records = append(records, r)
		}
	}
	return records, nil
}

// browseDNS browses each domain of rc, in order, for uplink Nodes in the
// site's DNS, asking rc's servers, and returns the valid records in the
// order of the domains and of their PTR records. For each domain it asks
// for the PTR records of ServiceType under it, and then for the SRV and the
// TXT record of each instance, all instances of the domain at once. A
// query that no server answered logs Debug "uplink discovery: DNS query
// failed" and an instance whose records give no valid record logs Debug
// "uplink discovery: record skipped". An end of ctx ends the browse: it
// asks nothing more and returns once every query in flight has ended.
func browseDNS(ctx context.Context, rc resolverConfig, logger *slog.Logger) []Record {
	var records []Record
	for _, domain := range rc.domains {
		if ctx.Err() != nil {
			break
		}
		records = append(records, browseDomain(ctx, rc.servers, domain, logger)...)
	}
	return records
}

// instanceRecords are the SRV and TXT records the browse found for one
// instance, and whether each query was answered. Each query's goroutine
// writes its own two fields.
type instanceRecords struct {
	srvs  []dnsmessage.SRVResource
	srvOK bool
	txts  []dnsmessage.TXTResource
	txtOK bool
}

// browseDomain browses one domain as browseDNS describes.
func browseDomain(ctx context.Context, servers []netip.AddrPort, domain string, logger *slog.Logger) []Record {
	service := ServiceType + "." + domain + "."
	ptrs, ok := ask(ctx, servers, service, dnsmessage.TypePTR, logger)
	if !ok {
		return nil
	}
	instances := instanceNames(ptrs, service)
	found := make([]instanceRecords, len(instances))
	var wg sync.WaitGroup
	for i, instance := range instances {
		wg.Go(func() {
			rs, ok := ask(ctx, servers, instance, dnsmessage.TypeSRV, logger)
			for _, r := range rs {
				if srv, isSRV := r.Body.(*dnsmessage.SRVResource); isSRV {
					found[i].srvs = append(found[i].srvs, *srv)
				}
			}
			found[i].srvOK = ok
		})
		wg.Go(func() {
			rs, ok := ask(ctx, servers, instance, dnsmessage.TypeTXT, logger)
			for _, r := range rs {
				if txt, isTXT := r.Body.(*dnsmessage.TXTResource); isTXT {
					found[i].txts = append(found[i].txts, *txt)
				}
			}
			found[i].txtOK = ok
		})
	}
	wg.Wait()

	var records []Record
	for i, instance := range instances {
		// A query no server answered has its own line already.
		if !found[i].srvOK || !found[i].txtOK {
			continue
		}
		instance = strings.TrimSuffix(instance, ".")
		record, reason := newRecord(sourceDNS, instance, found[i].srvs, found[i].txts, func(target string) []string {
			return []string{target}
		})
		if reason != "" {
			logSkipped(logger, sourceDNS, instance, reason)
			continue
		}
		records = append(records, record)
	}
	return records
}

// ask looks up the records of typ at name and reports whether a server
// answered. When none did, it logs Debug "uplink discovery: DNS query
// failed" with the servers asked, the query and the error.
func ask(ctx context.Context, servers []netip.AddrPort, name string, typ dnsmessage.Type, logger *slog.Logger) ([]dnsmessage.Resource, bool) {
	records, asked, err := lookup(ctx, servers, name, typ)
	if err != nil {
		names := make([]string, asked)
		for i, s := range servers[:asked] {
			names[i] = s.String()
		}
		logger.Debug("uplink discovery: DNS query failed",
			"server", strings.Join(names, ","),
			"name", name,
			"type", typeName(typ),
			"error", err,
		)
		return nil, false
	}
	return records, true
}

// instanceNames returns the instance names the PTR records ptrs name under
// service, with their trailing dots, in their order: each exactly one label
// in front of service, compared in any ASCII letter case, without repeats,
// and at most maxInstances of them. Other names are dropped.
func instanceNames(ptrs []dnsmessage.Resource, service string) []string {
	var names []string
	for _, r := range ptrs {
		ptr, ok := r.Body.(*dnsmessage.PTRResource)
		if !ok {
			continue
		}
		name := ptr.PTR.String()
		label, rest, ok := strings.Cut(name, ".")
		if !ok || label == "" || !sameName(rest, service) {
			continue
		}
		if slices.ContainsFunc(names, func(n string) bool { return sameName(n, name) }) {
			continue
		}
		names = append(names, name)
		if len(names) == maxInstances {
			break
		}
	}
	return names
}
