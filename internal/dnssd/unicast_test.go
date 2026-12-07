package dnssd

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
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

// fakeQuery is one query a fakeDNS received.
type fakeQuery struct {
	// network is "udp" or "tcp".
	network string
	// name is the question's name in lower case, with its trailing dot.
	name string
	typ  dnsmessage.Type
	msg  []byte
}

// fakeDNS is a DNS server on 127.0.0.1 that answers UDP and TCP on one port
// with the replies its respond function returns for each query, in order,
// and records every query. The test's cleanup closes its sockets and waits
// for its goroutines.
type fakeDNS struct {
	addr    netip.AddrPort
	udp     *net.UDPConn
	tcp     *net.TCPListener
	respond func(network string, query []byte) [][]byte
	wg      sync.WaitGroup

	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	closed  bool
	queries []fakeQuery
}

// newFakeDNS starts a fake DNS server that answers with respond. UDP binds
// first on a port the kernel chooses and TCP takes that number. When TCP
// refuses it, each later try draws a port from the dynamic ports and binds
// both on it, up to ten tries, as the mock API's DNS stub does.
func newFakeDNS(t *testing.T, respond func(network string, query []byte) [][]byte) *fakeDNS {
	t.Helper()
	f := &fakeDNS{respond: respond, conns: make(map[net.Conn]struct{})}
	loopback := netip.MustParseAddr("127.0.0.1")
	var err error
	for try := range 10 {
		at := netip.AddrPortFrom(loopback, 0)
		if try > 0 {
			at = netip.AddrPortFrom(loopback, uint16(49152+rand.IntN(65535-49152+1)))
		}
		var udp *net.UDPConn
		udp, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(at))
		if err != nil {
			continue
		}
		bound := netip.AddrPortFrom(loopback, udp.LocalAddr().(*net.UDPAddr).AddrPort().Port())
		var tcp *net.TCPListener
		tcp, err = net.ListenTCP("tcp", net.TCPAddrFromAddrPort(bound))
		if err != nil {
			_ = udp.Close()
			continue
		}
		f.udp, f.tcp, f.addr = udp, tcp, bound
		break
	}
	if f.udp == nil {
		t.Fatalf("fake DNS: no port free for UDP and TCP in 10 tries: %v", err)
	}
	f.wg.Go(f.serveUDP)
	f.wg.Go(f.serveTCP)
	t.Cleanup(f.close)
	return f
}

func (f *fakeDNS) serveUDP() {
	buf := make([]byte, maxMessageSize)
	for {
		n, src, err := f.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		for _, reply := range f.receive("udp", slices.Clone(buf[:n])) {
			_, _ = f.udp.WriteToUDPAddrPort(reply, src)
		}
	}
}

func (f *fakeDNS) serveTCP() {
	for {
		conn, err := f.tcp.Accept()
		if err != nil {
			return
		}
		f.mu.Lock()
		if f.closed {
			f.mu.Unlock()
			_ = conn.Close()
			return
		}
		f.conns[conn] = struct{}{}
		f.mu.Unlock()
		f.wg.Go(func() {
			defer func() {
				f.mu.Lock()
				delete(f.conns, conn)
				f.mu.Unlock()
				_ = conn.Close()
			}()
			var size [2]byte
			for {
				if _, err := io.ReadFull(conn, size[:]); err != nil {
					return
				}
				msg := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(conn, msg); err != nil {
					return
				}
				for _, reply := range f.receive("tcp", msg) {
					frame := binary.BigEndian.AppendUint16(nil, uint16(len(reply)))
					if _, err := conn.Write(append(frame, reply...)); err != nil {
						return
					}
				}
			}
		})
	}
}

// receive records the query msg and returns the replies to it.
func (f *fakeDNS) receive(network string, msg []byte) [][]byte {
	q := fakeQuery{network: network, msg: msg}
	var p dnsmessage.Parser
	if _, err := p.Start(msg); err == nil {
		if question, err := p.Question(); err == nil {
			q.name, q.typ = strings.ToLower(question.Name.String()), question.Type
		}
	}
	f.mu.Lock()
	f.queries = append(f.queries, q)
	f.mu.Unlock()
	return f.respond(network, msg)
}

// received returns the queries received so far.
func (f *fakeDNS) received() []fakeQuery {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.queries)
}

// close stops the fake and waits for its goroutines.
func (f *fakeDNS) close() {
	_ = f.udp.Close()
	_ = f.tcp.Close()
	f.mu.Lock()
	f.closed = true
	for conn := range f.conns {
		_ = conn.Close()
	}
	f.mu.Unlock()
	f.wg.Wait()
}

// silent is a respond function that never answers.
func silent(string, []byte) [][]byte { return nil }

// replyTo returns a reply to query: its ID, RD bit and question, with QR
// and RA set, after edit changed the message. It returns nil for a query
// that does not parse or a message that does not pack.
func replyTo(query []byte, edit func(*dnsmessage.Message)) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	m := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 h.ID,
			Response:           true,
			RecursionDesired:   h.RecursionDesired,
			RecursionAvailable: true,
		},
		Questions: []dnsmessage.Question{q},
	}
	if edit != nil {
		edit(&m)
	}
	reply, err := m.Pack()
	if err != nil {
		return nil
	}
	return reply
}

// rcodeReply is a respond function that answers every query with rcode and
// no record.
func rcodeReply(rcode dnsmessage.RCode) func(string, []byte) [][]byte {
	return func(_ string, query []byte) [][]byte {
		return [][]byte{replyTo(query, func(m *dnsmessage.Message) { m.RCode = rcode })}
	}
}

// zoneKey is a question a zone answers: its name in lower case, with the
// trailing dot, and its type.
type zoneKey struct {
	name string
	typ  dnsmessage.Type
}

// zone answers each question from a table: NOERROR with the records the
// table holds for it, none included, and NXDOMAIN for a question the table
// does not hold.
type zone map[zoneKey][]dnsmessage.Resource

// add adds the records rs to the answers of the question of their first
// record's name and type, creating it when it is new.
func (z zone) add(rs ...dnsmessage.Resource) zone {
	for _, r := range rs {
		k := zoneKey{strings.ToLower(r.Header.Name.String()), r.Header.Type}
		z[k] = append(z[k], r)
	}
	return z
}

// reply returns the zone's reply to query.
func (z zone) reply(query []byte) []byte {
	return replyTo(query, func(m *dnsmessage.Message) {
		q := m.Questions[0]
		rs, ok := z[zoneKey{strings.ToLower(q.Name.String()), q.Type}]
		if !ok {
			m.RCode = dnsmessage.RCodeNameError
			return
		}
		m.Answers = rs
	})
}

// respond is the zone as a respond function: one reply to each query.
func (z zone) respond(_ string, query []byte) [][]byte {
	return [][]byte{z.reply(query)}
}

// rrHeader returns the header of a record of typ at name, class IN.
func rrHeader(name string, typ dnsmessage.Type) dnsmessage.ResourceHeader {
	return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET, TTL: 10}
}

func ptrRR(name, target string) dnsmessage.Resource {
	return dnsmessage.Resource{Header: rrHeader(name, dnsmessage.TypePTR), Body: &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(target)}}
}

func srvRR(name string, priority, weight, port uint16, target string) dnsmessage.Resource {
	srv := srvOf(priority, weight, port, target)
	return dnsmessage.Resource{Header: rrHeader(name, dnsmessage.TypeSRV), Body: &srv}
}

func txtRR(name string, txt ...string) dnsmessage.Resource {
	return dnsmessage.Resource{Header: rrHeader(name, dnsmessage.TypeTXT), Body: &dnsmessage.TXTResource{TXT: txt}}
}

// testInstance is an instance a test zone publishes under a domain.
type testInstance struct {
	label                  string
	priority, weight, port uint16
	// target is the SRV target with its trailing dot.
	target string
	txt    []string
}

// serviceName returns the browse name of domain, with its trailing dot.
func serviceName(domain string) string {
	return ServiceType + "." + domain + "."
}

// siteZone returns a zone that publishes instances under domain: a PTR
// record for each, in order, and each one's SRV and TXT record.
func siteZone(domain string, instances ...testInstance) zone {
	z := zone{}
	service := serviceName(domain)
	z[zoneKey{service, dnsmessage.TypePTR}] = nil
	for _, in := range instances {
		name := in.label + "." + service
		z.add(ptrRR(service, name), srvRR(name, in.priority, in.weight, in.port, in.target), txtRR(name, in.txt...))
	}
	return z
}

// The two instances of site.example most tests publish, and the records
// the browse finds for them.
var (
	instanceA = testInstance{
		label: "a", priority: 10, weight: 5, port: 8443, target: "uplink-a.site.example.",
		txt: []string{"id=" + testIDUpper, "fp=" + testFP, "cp=api.example.com:443"},
	}
	instanceB = testInstance{
		label: "b", priority: 20, weight: 0, port: 8444, target: "uplink-b.site.example.",
		txt: []string{"id=" + testID2, "fp=" + testFP},
	}
)

// wantSiteRecords returns the records of instanceA and instanceB.
func wantSiteRecords(t *testing.T) []Record {
	t.Helper()
	fp := fingerprintBytes(t, testFP)
	return []Record{
		{
			Source: "dns", Instance: "a._plexd-uplink._tcp.site.example", NodeID: testID,
			Addresses: []string{"uplink-a.site.example"}, Port: 8443, Priority: 10, Weight: 5,
			Fingerprint: fp, ControlPlane: "api.example.com:443",
		},
		{
			Source: "dns", Instance: "b._plexd-uplink._tcp.site.example", NodeID: testID2,
			Addresses: []string{"uplink-b.site.example"}, Port: 8444, Priority: 20, Weight: 0,
			Fingerprint: fp,
		},
	}
}

// checkRecords fails the test unless got holds the records of want, in
// order.
func checkRecords(t *testing.T, got, want []Record) {
	t.Helper()
	if !slices.EqualFunc(got, want, recordEqual) {
		t.Errorf("records =\n%+v\nwant\n%+v", got, want)
	}
}

// setTryTimeout sets unicastTryTimeout to d until the test ends.
func setTryTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := unicastTryTimeout
	unicastTryTimeout = d
	t.Cleanup(func() { unicastTryTimeout = old })
}

// browse runs browseDNS over domains, asking servers, within a minute,
// and returns its records and the lines it logged.
func browse(t *testing.T, domains []string, servers ...*fakeDNS) ([]Record, *logCapture) {
	t.Helper()
	rc := resolverConfig{domains: domains}
	for _, s := range servers {
		rc.servers = append(rc.servers, s.addr)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	logs := &logCapture{}
	return browseDNS(ctx, rc, slog.New(logs)), logs
}

// checkQuery fails the test unless msg is a query of the browse's form: RD
// set, one question of class IN, and an OPT record with a UDP size of 1232.
// It returns the query's ID.
func checkQuery(t *testing.T, msg []byte) uint16 {
	t.Helper()
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		t.Fatalf("query does not parse: %v", err)
	}
	questions, err := p.AllQuestions()
	if err != nil {
		t.Fatalf("questions do not parse: %v", err)
	}
	if h.Response || !h.RecursionDesired || h.OpCode != 0 || len(questions) != 1 || questions[0].Class != dnsmessage.ClassINET {
		t.Errorf("query header %+v with questions %+v, want RD set and one question of class IN", h, questions)
	}
	if err := p.SkipAllAnswers(); err != nil {
		t.Fatal(err)
	}
	if err := p.SkipAllAuthorities(); err != nil {
		t.Fatal(err)
	}
	additionals, err := p.AllAdditionals()
	if err != nil {
		t.Fatal(err)
	}
	if len(additionals) != 1 || additionals[0].Header.Type != dnsmessage.TypeOPT || additionals[0].Header.Class != ednsPayloadSize {
		t.Errorf("additionals = %+v, want one OPT record with a UDP size of %d", additionals, ednsPayloadSize)
	}
	return h.ID
}

func TestBrowseDNS_FindsInstances(t *testing.T) {
	setTryTimeout(t, time.Second)
	server := newFakeDNS(t, siteZone("site.example", instanceA, instanceB).respond)

	records, logs := browse(t, []string{"site.example"}, server)

	checkRecords(t, records, wantSiteRecords(t))
	if lines := logs.lines(); len(lines) != 0 {
		t.Errorf("log lines = %+v, want none", lines)
	}
	queries := server.received()
	var asked []string
	ids := make(map[uint16]bool)
	for _, q := range queries {
		ids[checkQuery(t, q.msg)] = true
		asked = append(asked, q.network+" "+typeName(q.typ)+" "+q.name)
	}
	slices.Sort(asked)
	want := []string{
		"udp PTR _plexd-uplink._tcp.site.example.",
		"udp SRV a._plexd-uplink._tcp.site.example.",
		"udp SRV b._plexd-uplink._tcp.site.example.",
		"udp TXT a._plexd-uplink._tcp.site.example.",
		"udp TXT b._plexd-uplink._tcp.site.example.",
	}
	if !slices.Equal(asked, want) {
		t.Errorf("queries = %q, want %q", asked, want)
	}
	if len(ids) < 2 {
		t.Errorf("the %d queries carried the IDs %v, want random IDs", len(queries), slices.Collect(maps.Keys(ids)))
	}
}

func TestBrowseDNS_NoInstances(t *testing.T) {
	tests := []struct {
		name string
		zone zone
	}{
		{name: "NXDOMAIN", zone: zone{}},
		{name: "NOERROR without a record", zone: siteZone("site.example")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setTryTimeout(t, time.Second)
			server := newFakeDNS(t, tc.zone.respond)

			records, logs := browse(t, []string{"site.example"}, server)

			if len(records) != 0 {
				t.Errorf("records = %+v, want none", records)
			}
			for _, line := range logs.lines() {
				if line.level > slog.LevelDebug {
					t.Errorf("line %+v is above Debug", line)
				}
			}
			if lines := logs.find("uplink discovery: DNS query failed"); len(lines) != 0 {
				t.Errorf("failed queries = %+v, want none: the PTR query was answered", lines)
			}
			if got := len(server.received()); got != 1 {
				t.Errorf("the server got %d queries, want the PTR query alone", got)
			}
		})
	}
}

func TestBrowseDNS_TruncatedAsksOverTCP(t *testing.T) {
	setTryTimeout(t, time.Second)
	z := siteZone("site.example", instanceA, instanceB)
	server := newFakeDNS(t, func(network string, query []byte) [][]byte {
		if network == "udp" {
			return [][]byte{replyTo(query, func(m *dnsmessage.Message) { m.Truncated = true })}
		}
		return z.respond(network, query)
	})

	records, _ := browse(t, []string{"site.example"}, server)

	checkRecords(t, records, wantSiteRecords(t))
	var ptr []string
	for _, q := range server.received() {
		if q.typ == dnsmessage.TypePTR {
			ptr = append(ptr, q.network)
		}
	}
	if !slices.Equal(ptr, []string{"udp", "tcp"}) {
		t.Errorf("the PTR query went over %q, want UDP, then TCP", ptr)
	}
}

func TestBrowseDNS_NextServer(t *testing.T) {
	tests := []struct {
		name    string
		first   func(string, []byte) [][]byte
		timeout time.Duration
	}{
		{name: "SERVFAIL", first: rcodeReply(dnsmessage.RCodeServerFailure), timeout: time.Second},
		{name: "REFUSED", first: rcodeReply(dnsmessage.RCodeRefused), timeout: time.Second},
		{name: "no answer", first: silent, timeout: 200 * time.Millisecond},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setTryTimeout(t, tc.timeout)
			first := newFakeDNS(t, tc.first)
			second := newFakeDNS(t, siteZone("site.example", instanceA, instanceB).respond)

			records, logs := browse(t, []string{"site.example"}, first, second)

			checkRecords(t, records, wantSiteRecords(t))
			if got := len(first.received()); got != 5 {
				t.Errorf("the first server got %d queries, want all 5", got)
			}
			if lines := logs.find("uplink discovery: DNS query failed"); len(lines) != 0 {
				t.Errorf("failed queries = %+v, want none: the second server answered", lines)
			}
		})
	}
}

func TestBrowseDNS_AllServersFail(t *testing.T) {
	setTryTimeout(t, 200*time.Millisecond)
	servers := []*fakeDNS{
		newFakeDNS(t, rcodeReply(dnsmessage.RCodeServerFailure)),
		newFakeDNS(t, rcodeReply(dnsmessage.RCodeRefused)),
		newFakeDNS(t, silent),
	}
	var names []string
	for _, s := range servers {
		names = append(names, s.addr.String())
	}

	records, logs := browse(t, []string{"site.example", "other.example"}, servers...)

	if len(records) != 0 {
		t.Errorf("records = %+v, want none", records)
	}
	lines := logs.find("uplink discovery: DNS query failed")
	if len(lines) != 2 {
		t.Fatalf("failed queries = %+v, want one for each domain's PTR query", lines)
	}
	for i, domain := range []string{"site.example", "other.example"} {
		line := lines[i]
		name := serviceName(domain)
		prefix := "dnssd: " + name + " PTR: no server answered:"
		if line.level != slog.LevelDebug || line.attrs["server"] != strings.Join(names, ",") || line.attrs["name"] != name ||
			line.attrs["type"] != "PTR" || !strings.HasPrefix(line.attrs["error"], prefix) || len(line.attrs) != 4 {
			t.Errorf("line %+v, want Debug with server %q, name %q, type PTR and an error that starts %q",
				line, strings.Join(names, ","), name, prefix)
		}
	}

	_, asked, err := lookup(t.Context(), []netip.AddrPort{servers[0].addr, servers[1].addr}, serviceName("site.example"), dnsmessage.TypePTR)
	const prefix = "dnssd: _plexd-uplink._tcp.site.example. PTR: no server answered:"
	if err == nil || !strings.HasPrefix(err.Error(), prefix) {
		t.Fatalf("lookup error = %v, want one that starts %q", err, prefix)
	}
	for _, want := range []string{servers[0].addr.String() + ": answered SERVFAIL", servers[1].addr.String() + ": answered REFUSED"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("lookup error = %q, want it to hold %q", err, want)
		}
	}
	if asked != 2 {
		t.Errorf("lookup asked %d servers, want 2", asked)
	}
}

func TestBrowseDNS_IgnoresAnotherReply(t *testing.T) {
	setTryTimeout(t, time.Second)
	evil := testInstance{label: "evil", priority: 0, weight: 0, port: 9999, target: "evil.example.", txt: []string{"id=" + testID, "fp=" + testFP}}
	z := siteZone("site.example", instanceA, instanceB)
	z.add(srvRR("evil."+serviceName("site.example"), evil.priority, evil.weight, evil.port, evil.target), txtRR("evil."+serviceName("site.example"), evil.txt...))
	server := newFakeDNS(t, func(network string, query []byte) [][]byte {
		evilPTR := func(m *dnsmessage.Message) {
			m.Answers = []dnsmessage.Resource{ptrRR(serviceName("site.example"), "evil."+serviceName("site.example"))}
		}
		return [][]byte{
			// Another ID.
			replyTo(query, func(m *dnsmessage.Message) {
				m.ID++
				evilPTR(m)
			}),
			// Another question.
			replyTo(query, func(m *dnsmessage.Message) {
				m.Questions[0].Name = dnsmessage.MustNewName("other." + m.Questions[0].Name.String())
				evilPTR(m)
			}),
			z.reply(query),
		}
	})

	records, _ := browse(t, []string{"site.example"}, server)

	checkRecords(t, records, wantSiteRecords(t))
	for _, q := range server.received() {
		if q.network != "udp" || strings.HasPrefix(q.name, "evil.") {
			t.Errorf("query %s %s %s, want the replies before the right one ignored", q.network, typeName(q.typ), q.name)
		}
	}
}

func TestBrowseDNS_InstanceNames(t *testing.T) {
	setTryTimeout(t, time.Second)
	fp := fingerprintBytes(t, testFP)
	service := serviceName("site.example")
	z := siteZone("site.example")
	z.add(
		ptrRR(service, "x._plexd-uplink._tcp.other.example."),
		ptrRR(service, "a.b."+service),
		ptrRR(service, service),
	)
	var want []Record
	for i := range 17 {
		label := fmt.Sprintf("i%02d", i+1)
		id := fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0%02x", i+1)
		name := label + "." + service
		z.add(ptrRR(service, name), srvRR(name, 10, 0, 8443, label+".site.example."), txtRR(name, "id="+id, "fp="+testFP))
		if i == 0 {
			// A repeat in another letter case is no instance of its own.
			z.add(ptrRR(service, "I01."+service))
		}
		if i < 16 {
			want = append(want, Record{
				Source: "dns", Instance: strings.TrimSuffix(name, "."), NodeID: id,
				Addresses: []string{label + ".site.example"}, Port: 8443, Priority: 10, Fingerprint: fp,
			})
		}
	}
	server := newFakeDNS(t, z.respond)

	records, logs := browse(t, []string{"site.example"}, server)

	checkRecords(t, records, want)
	if lines := logs.find("uplink discovery: record skipped"); len(lines) != 0 {
		t.Errorf("skipped records = %+v, want none: other names are dropped without a line", lines)
	}
	var srv []string
	for _, q := range server.received() {
		if q.typ == dnsmessage.TypeSRV {
			srv = append(srv, strings.TrimSuffix(q.name, "."+service))
		}
	}
	slices.Sort(srv)
	var wantSRV []string
	for i := range 16 {
		wantSRV = append(wantSRV, fmt.Sprintf("i%02d", i+1))
	}
	if !slices.Equal(srv, wantSRV) {
		t.Errorf("SRV queries for %q, want %q", srv, wantSRV)
	}
}

func TestBrowseDNS_SkipsBadSRV(t *testing.T) {
	setTryTimeout(t, time.Second)
	txt := []string{"id=" + testID2, "fp=" + testFP}
	z := siteZone("site.example",
		testInstance{label: "p0", priority: 10, port: 0, target: "p0.site.example.", txt: txt},
		instanceA,
		testInstance{label: "dot", priority: 10, port: 8443, target: ".", txt: txt},
	)
	server := newFakeDNS(t, z.respond)

	records, logs := browse(t, []string{"site.example"}, server)

	checkRecords(t, records, wantSiteRecords(t)[:1])
	lines := logs.find("uplink discovery: record skipped")
	want := []map[string]string{
		{"source": "dns", "instance": "p0._plexd-uplink._tcp.site.example", "reason": "port 0"},
		{"source": "dns", "instance": "dot._plexd-uplink._tcp.site.example", "reason": "no target"},
	}
	if len(lines) != len(want) {
		t.Fatalf("skipped records = %+v, want %v", lines, want)
	}
	for i, line := range lines {
		if line.level != slog.LevelDebug || !maps.Equal(line.attrs, want[i]) {
			t.Errorf("line %+v, want Debug with %v", line, want[i])
		}
	}
}

func TestBrowseDNS_EndsAtDeadline(t *testing.T) {
	// The tries would outlast the deadline: the context alone ends them.
	setTryTimeout(t, 5*time.Second)
	servers := []*fakeDNS{newFakeDNS(t, silent), newFakeDNS(t, silent)}
	rc := resolverConfig{
		servers: []netip.AddrPort{servers[0].addr, servers[1].addr},
		domains: []string{"site.example", "other.example"},
	}
	ignore := goleak.IgnoreCurrent()
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	deadline, _ := ctx.Deadline()

	records := browseDNS(ctx, rc, slog.New(slog.DiscardHandler))

	if late := time.Since(deadline); late > 100*time.Millisecond {
		t.Errorf("the browse ended %v after its deadline, want at most 100ms", late)
	}
	if len(records) != 0 {
		t.Errorf("records = %+v, want none", records)
	}
	goleak.VerifyNone(t, ignore)
}

func TestBrowseDNS_EndsOnCancel(t *testing.T) {
	// Neither the tries nor the context has a deadline that comes first:
	// the cancel alone ends the browse.
	setTryTimeout(t, 5*time.Second)
	server := newFakeDNS(t, silent)
	rc := resolverConfig{servers: []netip.AddrPort{server.addr}, domains: []string{"site.example"}}
	ignore := goleak.IgnoreCurrent()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	canceled := make(chan time.Time, 1)
	timer := time.AfterFunc(200*time.Millisecond, func() {
		canceled <- time.Now()
		cancel()
	})
	defer timer.Stop()

	records := browseDNS(ctx, rc, slog.New(slog.DiscardHandler))

	select {
	case at := <-canceled:
		if late := time.Since(at); late > 100*time.Millisecond {
			t.Errorf("the browse ended %v after the cancel, want at most 100ms", late)
		}
	default:
		t.Error("the browse ended before the cancel")
	}
	if len(records) != 0 {
		t.Errorf("records = %+v, want none", records)
	}
	goleak.VerifyNone(t, ignore)
}
