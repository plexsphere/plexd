package timeserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/plexsphere/plexd/internal/nat"
)

// The servers most tests ask.
const (
	entry1 = "192.0.2.1"
	entry2 = "192.0.2.2"
	entry3 = "192.0.2.3"
)

// rig is a time server that reaches nothing of the host: its clock follows
// the clock of the synctest bubble, its servers are stubs behind net.Pipe,
// and its interfaces, names and sockets are the test's.
type rig struct {
	*Server
	t     *testing.T
	logs  *logBuffer
	start time.Time
	// slept is the time the host spent suspended.
	slept atomic.Int64

	mu     sync.Mutex
	stubs  map[string]*stub
	names  map[string]lookupResult
	ifaces []nat.Interface
	// ifacesErr fails the listing of the interfaces.
	ifacesErr error
	lookups   []time.Time
	dials     []*stubConn
	// dialErr fails the next dials.
	dialErr error
	host    *fakeHost
}

type lookupResult struct {
	addrs []netip.Addr
	err   error
	// hangs makes the lookup wait for its context.
	hangs bool
}

// inBubble runs f in a synctest bubble with a rig of its own.
func inBubble(t *testing.T, f func(t *testing.T, r *rig)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		f(t, r)
	})
}

func newRig(t *testing.T) *rig {
	t.Helper()
	logger, logs := newLogger()
	r := &rig{
		t:     t,
		logs:  logs,
		start: time.Now(),
		stubs: map[string]*stub{},
		names: map[string]lookupResult{},
		host:  &fakeHost{fail: map[string]error{}, open: map[string]*fakeSocket{}},
	}
	r.ifaces = []nat.Interface{testInterface("lo", 1, "127.0.0.1/8", "::1/128"), testInterface("eth0", 2, "198.51.100.7/24")}
	r.Server = New(Options{Logger: logger, Dial: r.dialStub})
	r.clock = func() (elapsed, slept time.Duration) {
		return time.Since(r.start), time.Duration(r.slept.Load())
	}
	r.lookup = r.lookupStub
	r.interfaces = r.listStub
	r.listen = r.host.listen
	r.guard = func() error { return nil }
	t.Cleanup(func() {
		r.Close()
		// The stubs may still be busy with a query.
		time.Sleep(time.Minute)
	})
	return r
}

// testInterface returns an interface that is up.
func testInterface(name string, index int, prefixes ...string) nat.Interface {
	iface := nat.Interface{Name: name, Index: index, Flags: net.FlagUp}
	for _, p := range prefixes {
		iface.Prefixes = append(iface.Prefixes, netip.MustParsePrefix(p))
	}
	return iface
}

// setInterfaces replaces the interfaces of the host, and err fails their
// listing.
func (r *rig) setInterfaces(err error, ifaces ...nat.Interface) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ifaces, r.ifacesErr = ifaces, err
}

func (r *rig) listStub() ([]nat.Interface, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ifacesErr != nil {
		return nil, r.ifacesErr
	}
	return r.ifaces, nil
}

// resolves makes name resolve to addrs.
func (r *rig) resolves(name string, addrs ...string) {
	res := lookupResult{}
	for _, a := range addrs {
		res.addrs = append(res.addrs, netip.MustParseAddr(a))
	}
	r.setLookup(name, res)
}

func (r *rig) setLookup(name string, res lookupResult) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.names[name] = res
}

func (r *rig) lookupStub(ctx context.Context, name string) ([]netip.Addr, error) {
	r.mu.Lock()
	res := r.names[name]
	r.lookups = append(r.lookups, time.Now())
	r.mu.Unlock()
	if res.hangs {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return res.addrs, res.err
}

// lookupTimes returns when the lookups of names began, since the start.
func (r *rig) lookupTimes() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.since(r.lookups)
}

func (r *rig) since(at []time.Time) []time.Duration {
	var out []time.Duration
	for _, a := range at {
		out = append(out, a.Sub(r.start))
	}
	return out
}

// server returns the stub at addr, a server of stratum 1 that answers at once
// with the bubble's time.
func (r *rig) server(addr string) *stub {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.stubs[addr]
	if st == nil {
		st = &stub{start: r.start, answers: true, stratum: 1}
		r.stubs[addr] = st
	}
	return st
}

// serve puts servers in force and fails the test when that fails.
func (r *rig) serve(servers ...string) {
	r.t.Helper()
	if err := r.SetServers(servers); err != nil {
		r.t.Fatalf("SetServers(%q): %v", servers, err)
	}
	synctest.Wait()
}

// at lets the bubble's time run until d after the start of the rig.
func (r *rig) at(d time.Duration) {
	r.t.Helper()
	wait := d - time.Since(r.start)
	if wait < 0 {
		r.t.Fatalf("the test is already %v after its start, past %v", time.Since(r.start), d)
	}
	time.Sleep(wait)
	synctest.Wait()
}

// sleepHost suspends the host for d. Its clock stands still, and so does the
// bubble's.
func (r *rig) sleepHost(d time.Duration) { r.slept.Add(int64(d)) }

// source returns the source of entry.
func (r *rig) source(entry string) *source {
	r.t.Helper()
	r.Server.mu.Lock()
	defer r.Server.mu.Unlock()
	for _, src := range r.sources {
		if src.entry == entry {
			return src
		}
	}
	r.t.Fatalf("no source for %s", entry)
	return nil
}

// counts returns how many misses in a row the entry has and how many samples
// it holds.
func (r *rig) counts(entry string) (misses, samples int) {
	src := r.source(entry)
	r.Server.mu.Lock()
	defer r.Server.mu.Unlock()
	return src.misses, len(src.samples)
}

// ask sends the time server a query of a client on the host and returns the
// reply.
func (r *rig) ask() header {
	r.t.Helper()
	query := header{version: 4, mode: modeClient, transmit: 0x1122334455667788}.marshal()
	b, ok := r.respond(query[:], netip.MustParseAddrPort("127.0.0.1:40123"), localAddr)
	if !ok {
		r.t.Fatal("no reply to a query from 127.0.0.1")
	}
	h, ok := parseHeader(b)
	if !ok {
		r.t.Fatalf("a reply of %d bytes", len(b))
	}
	return h
}

// wantOffset checks that the time server gives a time ahead of the bubble's
// by offset, give or take 1 ms.
func (r *rig) wantOffset(offset time.Duration) {
	r.t.Helper()
	est := r.trusted()
	if est == nil {
		r.t.Fatalf("%v: no time, want one %v ahead", time.Since(r.start), offset)
	}
	now, _ := r.clock()
	if got := time.Until(est.timeAt(now)); (got - offset).Abs() > time.Millisecond {
		r.t.Fatalf("%v: a time %v ahead, want %v", time.Since(r.start), got, offset)
	}
}

// wantNoTime checks that the time server trusts no time.
func (r *rig) wantNoTime() {
	r.t.Helper()
	if est := r.trusted(); est != nil {
		r.t.Fatalf("%v: a time of %s, want none", time.Since(r.start), est.addr)
	}
}

// wantLogs checks how often a message was logged, and with which attributes.
func (r *rig) wantLogs(msg string, want ...map[string]any) {
	r.t.Helper()
	got := r.logs.records(r.t, msg)
	if len(got) != len(want) {
		r.t.Fatalf("%q logged %d times, want %d:\n%s", msg, len(got), len(want), r.logs)
	}
	for i := range want {
		want[i]["component"] = "timeserver"
		gotJSON, _ := json.Marshal(got[i])
		wantJSON, _ := json.Marshal(want[i])
		if !bytes.Equal(gotJSON, wantJSON) {
			r.t.Errorf("%q logged with %s, want %s", msg, gotJSON, wantJSON)
		}
	}
}

// stub is an NTP server. It sees one query after the other, as fast as its
// way allows.
type stub struct {
	start time.Time

	mu sync.Mutex
	// answers says whether it answers at all.
	answers bool
	stratum uint8
	// offset is how far its clock is ahead.
	offset time.Duration
	// way is the time a datagram takes in each direction, and holds how long
	// the server takes over a query.
	way, holds time.Duration
	// rootDispersion is its own error bound.
	rootDispersion time.Duration
	// tweak changes each answer, and before returns datagrams that arrive
	// ahead of it.
	tweak  func(h *header)
	before func(answer header) [][]byte
	// queries holds what arrived, and when.
	queries [][]byte
	times   []time.Time
}

// set changes the stub.
func (st *stub) set(f func(st *stub)) {
	st.mu.Lock()
	defer st.mu.Unlock()
	f(st)
}

// asked returns when the queries arrived, since the start of the rig.
func (st *stub) asked() []time.Duration {
	st.mu.Lock()
	defer st.mu.Unlock()
	var out []time.Duration
	for _, a := range st.times {
		out = append(out, a.Sub(st.start))
	}
	return out
}

// wantAsked checks when the queries arrived.
func (st *stub) wantAsked(t *testing.T, want ...time.Duration) {
	t.Helper()
	if got := st.asked(); !slices.Equal(got, want) {
		t.Fatalf("queries at %v\nwant       %v", got, want)
	}
}

// run answers the queries that arrive at conn until it closes. The reads and
// the writes have a goroutine each, because a write to a pipe waits for its
// reader, and a query must not wait for the answer before it.
func (st *stub) run(conn net.Conn) {
	queries := make(chan []byte, 64)
	go func() {
		defer conn.Close()
		defer close(queries)
		buf := make([]byte, 1024)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			st.set(func(st *stub) {
				st.queries = append(st.queries, bytes.Clone(buf[:n]))
				st.times = append(st.times, time.Now())
			})
			queries <- bytes.Clone(buf[:n])
		}
	}()
	for query := range queries {
		for _, b := range st.answer(query) {
			if _, err := conn.Write(b); err != nil {
				break
			}
		}
	}
}

// answer returns the datagrams the server sends for query, once they have
// arrived.
func (st *stub) answer(query []byte) [][]byte {
	st.mu.Lock()
	answers, way, holds := st.answers, st.way, st.holds
	st.mu.Unlock()
	if !answers {
		return nil
	}
	time.Sleep(way)
	received := time.Now()
	time.Sleep(holds)
	st.mu.Lock()
	q, _ := parseHeader(query)
	h := header{
		version:        ntpVersion,
		mode:           modeServer,
		stratum:        st.stratum,
		rootDispersion: shortTimeOf(st.rootDispersion),
		refID:          [4]byte{203, 0, 113, 200},
		origin:         q.transmit,
		receive:        timestampOf(received.Add(st.offset)),
		transmit:       timestampOf(time.Now().Add(st.offset)),
	}
	var out [][]byte
	if st.before != nil {
		out = st.before(h)
	}
	if st.tweak != nil {
		st.tweak(&h)
	}
	b := h.marshal()
	st.mu.Unlock()
	time.Sleep(way)
	return append(out, b[:])
}

// stubConn is the time server's end of a connection to a stub.
type stubConn struct {
	net.Conn
	server netip.AddrPort
	local  net.Addr
	closed atomic.Bool

	mu sync.Mutex
	// readErr fails the reads.
	readErr error
}

func (c *stubConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	err := c.readErr
	c.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return c.Conn.Read(b)
}

func (c *stubConn) LocalAddr() net.Addr {
	if c.local != nil {
		return c.local
	}
	return c.Conn.LocalAddr()
}

func (c *stubConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// dialStub is the Dial of the rig. An address without a stub gets one that
// never answers.
func (r *rig) dialStub(ctx context.Context, server netip.AddrPort) (net.Conn, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dialErr != nil {
		return nil, r.dialErr
	}
	st := r.stubs[server.Addr().String()]
	if st == nil {
		st = &stub{start: r.start}
		r.stubs[server.Addr().String()] = st
	}
	near, far := net.Pipe()
	go st.run(far)
	conn := &stubConn{Conn: near, server: server}
	r.dials = append(r.dials, conn)
	return conn, nil
}

// dialed returns the connections dialed so far.
func (r *rig) dialed() []*stubConn {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.dials)
}

// dialedServers returns where they went.
func (r *rig) dialedServers() []string {
	var out []string
	for _, c := range r.dialed() {
		out = append(out, c.server.String())
	}
	return out
}

// openConns returns how many of them are open.
func (r *rig) openConns() int {
	n := 0
	for _, c := range r.dialed() {
		if !c.closed.Load() {
			n++
		}
	}
	return n
}

// errAddrInUse is what the net package returns for a port another program
// holds.
var errAddrInUse = &net.OpError{Op: "listen", Net: "udp4", Err: errors.New("bind: address already in use")}

// fakeHost hands out the sockets of a host without a network.
type fakeHost struct {
	mu sync.Mutex
	// fail holds the error of opening an address.
	fail  map[string]error
	open  map[string]*fakeSocket
	opens []string
}

func (h *fakeHost) listen(addr netip.AddrPort) (socket, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	key := addr.Addr().String()
	h.opens = append(h.opens, addr.String())
	if err := h.fail[key]; err != nil {
		return nil, err
	}
	if h.open[key] != nil {
		return nil, errAddrInUse
	}
	sock := &fakeSocket{host: h, addr: key, reads: make(chan fakeRead, 64), closed: make(chan struct{})}
	h.open[key] = sock
	return sock, nil
}

// setFail makes opening addr fail with err, or succeed again for nil.
func (h *fakeHost) setFail(addr string, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.fail[addr] = err
}

// opened returns the addresses of the open sockets, sorted.
func (h *fakeHost) opened() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]string, 0, len(h.open))
	for addr := range h.open {
		out = append(out, addr)
	}
	slices.Sort(out)
	return out
}

// attempts returns how often a socket at addr was asked for.
func (h *fakeHost) attempts(addr string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, a := range h.opens {
		if a == addr {
			n++
		}
	}
	return n
}

// socket returns the open socket at addr.
func (h *fakeHost) socket(t *testing.T, addr string) *fakeSocket {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	sock := h.open[addr]
	if sock == nil {
		t.Fatalf("no open socket at %s", addr)
	}
	return sock
}

// fakeSocket is a socket in memory. Its reads return what the test queued, in
// order. Close fails every read and frees the address, as a real one does.
type fakeSocket struct {
	host   *fakeHost
	addr   string
	reads  chan fakeRead
	closed chan struct{}

	mu     sync.Mutex
	writes []fakeWrite
	// full makes a write wait for its deadline, as a full send buffer does.
	full     bool
	deadline time.Time
}

type fakeRead struct {
	b    []byte
	from netip.AddrPort
	err  error
}

type fakeWrite struct {
	b  []byte
	to netip.AddrPort
}

func (c *fakeSocket) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	select {
	case r := <-c.reads:
		return copy(b, r.b), r.from, r.err
	case <-c.closed:
		return 0, netip.AddrPort{}, net.ErrClosed
	}
}

func (c *fakeSocket) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	return nil
}

// setFull fills the send buffer of the socket, or empties it.
func (c *fakeSocket) setFull(full bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.full = full
}

func (c *fakeSocket) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	c.mu.Lock()
	full, deadline := c.full, c.deadline
	c.mu.Unlock()
	if full {
		var expired <-chan time.Time
		if !deadline.IsZero() {
			expired = time.After(time.Until(deadline))
		}
		select {
		case <-expired:
		case <-c.closed:
			return 0, net.ErrClosed
		}
	}
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writes = append(c.writes, fakeWrite{b: bytes.Clone(b), to: addr})
	return len(b), nil
}

func (c *fakeSocket) Close() error {
	c.host.mu.Lock()
	defer c.host.mu.Unlock()
	if c.host.open[c.addr] != c {
		return net.ErrClosed
	}
	delete(c.host.open, c.addr)
	close(c.closed)
	return nil
}

// failReads queues n failed reads.
func (c *fakeSocket) failReads(n int) {
	for range n {
		c.reads <- fakeRead{err: syscall.EIO}
	}
}

// deliver queues a query from from and returns the datagrams the socket sent
// so far once it is handled.
func (c *fakeSocket) deliver(from string) []fakeWrite {
	query := header{version: 4, mode: modeClient, transmit: 0x1122334455667788}.marshal()
	c.reads <- fakeRead{b: query[:], from: netip.MustParseAddrPort(from)}
	synctest.Wait()
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.writes)
}

// logBuffer collects JSON log lines.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func newLogger() (*slog.Logger, *logBuffer) {
	b := &logBuffer{}
	return slog.New(slog.NewJSONHandler(b, &slog.HandlerOptions{Level: slog.LevelDebug})), b
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// String returns everything logged.
func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// records returns the attributes of every record with msg, its level
// included.
func (b *logBuffer) records(t *testing.T, msg string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range strings.Lines(b.String()) {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if m[slog.MessageKey] != msg {
			continue
		}
		delete(m, slog.TimeKey)
		delete(m, slog.MessageKey)
		out = append(out, m)
	}
	return out
}
