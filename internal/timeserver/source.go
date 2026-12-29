package timeserver

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"
)

const (
	// ntpPort is the UDP port of NTP.
	ntpPort = 123
	// The version this package asks with, and the two modes it speaks.
	ntpVersion = 4
	modeClient = 3
	modeServer = 4
	// leapUnknown is the leap indicator of a server without the time.
	leapUnknown = 3

	// lookupTimeout bounds the lookup of a name.
	lookupTimeout = 5 * time.Second
	// answerTimeout is how long an answer may take.
	answerTimeout = 2 * time.Second

	// sampleWait is the wait after a sample. Each RATE of a server doubles
	// it for the entry, up to maxSampleWait.
	sampleWait    = 64 * time.Second
	maxSampleWait = 1024 * time.Second
	// firstMissWait is the wait after a first miss. Each further miss in a
	// row doubles it, up to maxMissWait.
	firstMissWait = 2 * time.Second
	maxMissWait   = 64 * time.Second
	// missesPerAddress is how many misses in a row make plexd leave an
	// address, and an entry stale.
	missesPerAddress = 3

	// maxDistance is the root distance up to which a time is trusted, the
	// MAXDIST of RFC 5905.
	//
	// DECISION: the distance grows by 100 ppm of the time since the last
	// answer, so an estimate outlives its servers by less than 2 h 47 min.
	maxDistance = time.Second
	// maxStratum is the highest stratum of a server plexd follows. The
	// reply names the stratum after it, and 16 stands for no time.
	maxStratum = 14

	// readBufferLen holds the largest UDP payload. Windows fails a read
	// whose datagram does not fit the buffer (WSAEMSGSIZE), so a smaller
	// one would turn a long datagram into a failed read there.
	readBufferLen = 1 << 16
)

// The codes of a kiss-o'-death answer that plexd acts on (RFC 5905 section
// 7.4).
const (
	kissRate     kiss = "RATE"
	kissDeny     kiss = "DENY"
	kissRestrict kiss = "RSTR"
)

// kiss is an answer of stratum 0 by its code: the server gives no time and
// says why.
type kiss string

func (k kiss) Error() string { return fmt.Sprintf("kiss code %q", string(k)) }

var (
	errNoAnswer = errors.New("no answer")
	// errNamesHost is the miss of an entry whose addresses are the host's
	// own.
	errNamesHost = errors.New("the entry names this host")
)

// ReturnPath opens the way back for the answers of a server where the
// firewall of the mesh would drop them. Either function runs on the
// goroutine of the entry that asks the server, and gets unmapped addresses.
type ReturnPath struct {
	// Needed reports whether the answers of server to the socket at local
	// need a path of their own.
	Needed func(local, server netip.AddrPort) bool
	// Open opens the path and returns the function that closes it.
	Open func(local, server netip.AddrPort) (func(), error)
}

// source asks the server one entry of the list names, on a goroutine of its
// own.
type source struct {
	srv   *Server
	entry string
	// ctx ends when the entry leaves the list. The server cancels it with
	// its mutex held.
	ctx    context.Context
	cancel context.CancelFunc
	// wake makes the source ask at once.
	wake chan struct{}

	// These belong to the goroutine of the source.

	// addrs holds the address asked and the ones to ask after it.
	addrs []netip.Addr
	// denied holds the addresses that refused to serve this host.
	denied map[netip.Addr]error
	buf    []byte
	// closePath closes the return path of conn, nil while none is open.
	closePath func()
	// pathWarned says that the failure to open a return path is logged.
	pathWarned bool

	// These are guarded by the server's mutex. conn and misses change on the
	// goroutine of the source alone, which reads them without the mutex.

	// conn is the socket to addrs[0], nil while there is none.
	conn net.Conn
	// samples holds the last samples, the newest one last.
	samples []sample
	// misses counts the misses since the last sample.
	misses int
	// sampleWait is the wait after a sample.
	sampleWait time.Duration
	// silentLogged says that the server is logged as one that gives no time,
	// and namesHostLogged that the entry is logged as one that names the host.
	silentLogged    bool
	namesHostLogged bool
}

// newSource returns the source of entry, which does not run yet.
func (s *Server) newSource(entry string) *source {
	src := &source{
		srv:        s,
		entry:      entry,
		wake:       make(chan struct{}, 1),
		denied:     map[netip.Addr]error{},
		sampleWait: sampleWait,
	}
	src.ctx, src.cancel = context.WithCancel(context.Background())
	return src
}

// stopLocked ends the source and closes its socket, without waiting for its
// goroutine.
func (src *source) stopLocked() {
	src.cancel()
	if src.conn != nil {
		_ = src.conn.Close()
	}
}

// run asks the server until the entry leaves the list.
func (src *source) run() {
	defer src.leave()
	src.buf = make([]byte, readBufferLen)
	for src.ctx.Err() == nil {
		wait := src.attempt()
		select {
		case <-src.ctx.Done():
		case <-src.wake:
		case <-time.After(wait):
		}
	}
}

// attempt asks the server once, hands the outcome to the time server and
// returns the wait until the next attempt.
func (src *source) attempt() time.Duration {
	epoch := src.srv.currentEpoch()
	addr, err := src.address()
	var sm sample
	if err == nil {
		sm, err = src.ask(addr)
	}
	if err == nil {
		return src.srv.sampled(src, sm, epoch)
	}
	wait := src.srv.missed(src, addr, err)
	if errors.Is(err, kissDeny) || errors.Is(err, kissRestrict) {
		// The next attempt goes on to the next address.
		src.denied[addr] = err
	}
	if src.misses%missesPerAddress == 0 {
		src.next()
	}
	return wait
}

// address returns the address to ask: the one asked before, or the next one
// after it that still names another host. Past the last address it judges
// the entry anew.
func (src *source) address() (netip.Addr, error) {
	for len(src.addrs) > 0 && !src.usable(src.addrs[0]) {
		src.next()
	}
	if len(src.addrs) > 0 {
		return src.addrs[0], nil
	}

	addrs, err := src.resolve()
	if err != nil {
		return netip.Addr{}, err
	}
	src.addrs = slices.DeleteFunc(slices.Clone(addrs), func(a netip.Addr) bool { return !src.usable(a) })
	if len(src.addrs) > 0 {
		return src.addrs[0], nil
	}
	if slices.ContainsFunc(addrs, src.srv.namesHost) {
		return netip.Addr{}, errNamesHost
	}
	for _, a := range addrs {
		if refusal, ok := src.denied[a]; ok {
			return netip.Addr{}, fmt.Errorf("no address left to ask, %s answered with %v", a, refusal)
		}
	}
	return netip.Addr{}, errors.New("no address to ask")
}

// resolve returns the addresses of the entry, each unmapped: an address
// mapped into IPv6 names the same host as the plain one and compares unequal
// to it.
func (src *source) resolve() ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(src.entry); err == nil {
		return []netip.Addr{addr.Unmap()}, nil
	}
	ctx, cancel := context.WithTimeout(src.ctx, lookupTimeout)
	defer cancel()
	found, err := src.srv.lookup(ctx, src.entry)
	if err != nil {
		return nil, err
	}
	addrs := make([]netip.Addr, 0, len(found))
	for _, a := range found {
		addrs = append(addrs, a.Unmap())
	}
	return addrs, nil
}

// usable reports whether the source may ask addr.
func (src *source) usable(addr netip.Addr) bool {
	_, denied := src.denied[addr]
	return !denied && !addr.IsMulticast() && !src.srv.namesHost(addr)
}

// next closes the socket and goes on to the next address.
func (src *source) next() {
	src.leave()
	if len(src.addrs) > 0 {
		src.addrs = src.addrs[1:]
	}
}

// leave closes the socket and its return path.
func (src *source) leave() {
	src.closeReturnPath()
	if src.conn == nil {
		return
	}
	_ = src.conn.Close()
	src.srv.mu.Lock()
	src.conn = nil
	src.srv.mu.Unlock()
}

// ask sends one query to addr and returns the sample its answer gives.
//
// A failed send or read, such as ENETUNREACH or ECONNREFUSED, keeps the
// socket: the route or the server can come back, and after the third miss in
// a row the socket goes with the address.
func (src *source) ask(addr netip.Addr) (sample, error) {
	server := netip.AddrPortFrom(addr, ntpPort)
	if src.conn == nil {
		if err := src.connect(server); err != nil {
			return sample{}, err
		}
	}
	src.setReturnPath(server)

	if err := src.conn.SetDeadline(time.Now().Add(answerTimeout)); err != nil {
		return sample{}, err
	}
	nonce := src.srv.openNonce()
	defer src.srv.closeNonce(nonce)
	query := header{version: ntpVersion, mode: modeClient, transmit: nonce}.marshal()
	sent, _ := src.srv.clock()
	if _, err := src.conn.Write(query[:]); err != nil {
		return sample{}, answerError(err)
	}
	for {
		n, err := src.conn.Read(src.buf)
		at, _ := src.srv.clock()
		if err != nil {
			return sample{}, answerError(err)
		}
		h, ok := parseHeader(src.buf[:n])
		if !ok || h.mode != modeServer || h.origin != nonce {
			continue
		}
		return src.sampleOf(addr, h, at-sent, at)
	}
}

// connect opens the socket to server. It keeps none for an entry that left
// the list meanwhile.
func (src *source) connect(server netip.AddrPort) error {
	conn, err := src.srv.dial(src.ctx, server)
	if err != nil {
		return err
	}
	src.srv.mu.Lock()
	defer src.srv.mu.Unlock()
	if err := src.ctx.Err(); err != nil {
		_ = conn.Close()
		return err
	}
	src.conn = conn
	return nil
}

// answerError names the end of the wait for an answer as what it is.
func answerError(err error) error {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return errNoAnswer
	}
	return err
}

// sampleOf returns the sample the answer h of the server at addr gives. It
// arrived at the reading at of the clock, roundTrip after the query left.
func (src *source) sampleOf(addr netip.Addr, h header, roundTrip, at time.Duration) (sample, error) {
	switch {
	case h.stratum == 0:
		return sample{}, kiss(h.refID[:])
	case h.leap == leapUnknown:
		return sample{}, errors.New("the server has no time itself")
	case h.stratum > maxStratum:
		return sample{}, fmt.Errorf("stratum %d", h.stratum)
	case h.receive == 0 || h.transmit == 0:
		return sample{}, errors.New("an answer without the time")
	case h.stratum > 1 && src.srv.isHostRefID(h.refID):
		return sample{}, errors.New("the server follows this host")
	}
	held := h.transmit.time().Sub(h.receive.time())
	delay := max(roundTrip-held, 0)
	sm := sample{
		addr:           addr,
		stratum:        h.stratum,
		leap:           h.leap,
		rootDelay:      h.rootDelay.duration(),
		rootDispersion: h.rootDispersion.duration(),
		delay:          delay,
		time:           h.transmit.time().Add(delay / 2),
		at:             at,
	}
	if d := sm.bound(at); d >= maxDistance {
		return sample{}, fmt.Errorf("root distance %v", d)
	}
	return sm, nil
}

// setReturnPath opens the return path of the socket to server while it is
// needed, and closes it once it is not.
func (src *source) setReturnPath(server netip.AddrPort) {
	udp, ok := src.conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return
	}
	local := udp.AddrPort()
	local = netip.AddrPortFrom(local.Addr().Unmap(), local.Port())
	path := src.srv.currentReturnPath()
	if path.Needed == nil || !path.Needed(local, server) {
		src.closeReturnPath()
		return
	}
	if src.closePath != nil {
		return
	}
	closePath, err := path.Open(local, server)
	if err != nil {
		if !src.pathWarned {
			src.pathWarned = true
			src.srv.logger.Warn("time server: return path not opened",
				"server", src.entry, "address", server.Addr().String(), "error", err)
		}
		return
	}
	src.pathWarned = false
	src.closePath = closePath
}

// closeReturnPath closes the return path, if one is open.
func (src *source) closeReturnPath() {
	if src.closePath != nil {
		src.closePath()
		src.closePath = nil
	}
}

// newNonce returns a random timestamp that is not zero.
func newNonce() timestamp {
	for {
		var b [8]byte
		_, _ = rand.Read(b[:]) // never fails
		if n := timestamp(binary.BigEndian.Uint64(b[:])); n != 0 {
			return n
		}
	}
}

// openNonce returns the nonce of a new query and keeps it as open, so that
// the time server knows the query should it come back to this host.
func (s *Server) openNonce() timestamp {
	nonce := newNonce()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nonces[nonce] = true
	return nonce
}

// closeNonce forgets a nonce once nothing waits for its answer any more.
func (s *Server) closeNonce(nonce timestamp) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.nonces, nonce)
}

// currentEpoch returns the number of suspends found so far.
func (s *Server) currentEpoch() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.epoch
}

// currentReturnPath returns what SetReturnPath set last.
func (s *Server) currentReturnPath() ReturnPath {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.returnPath
}

// namesHost reports whether addr leads back to this host: an address of its
// interfaces, a loopback address, or the unspecified address, which a socket
// connects to the host itself.
func (s *Server) namesHost(addr netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return addr.IsUnspecified() || s.isHostAddrLocked(addr)
}

// isHostAddrLocked reports whether addr is a loopback address or an address
// of the host's interfaces.
func (s *Server) isHostAddrLocked(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	return addr.IsLoopback() || s.hostAddrs[addr]
}

// isHostRefID reports whether refID names an address of the host's
// interfaces. A loopback address does not count: a server whose own time
// client asks the plexd beside it names 127.0.0.1.
func (s *Server) isHostRefID(refID [4]byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for addr := range s.hostAddrs {
		if !addr.IsLoopback() && refIDOf(addr) == refID {
			return true
		}
	}
	return false
}

// sampled takes a sample of src and returns the wait until its next query.
// epoch is the epoch in which the query was sent: a sample from before a
// suspend counts no more, and the source is awake already to ask again.
func (s *Server) sampled(src *source, sm sample, epoch int) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if src.ctx.Err() != nil {
		return 0
	}
	src.misses = 0
	src.namesHostLogged = false
	if src.silentLogged {
		src.silentLogged = false
		s.logger.Info("time server: server gives time again", "server", src.entry, "address", sm.addr.String())
	}
	if epoch == s.epoch {
		src.samples = addSample(src.samples, sm)
	}
	s.settleLocked()
	return src.sampleWait
}

// missed takes a miss of src at addr, the zero address when there was none to
// ask, and returns the wait until its next query.
func (s *Server) missed(src *source, addr netip.Addr, reason error) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if src.ctx.Err() != nil {
		return 0
	}
	src.misses++
	wait := maxMissWait
	if src.misses <= 5 {
		wait = firstMissWait << (src.misses - 1)
	}
	if errors.Is(reason, kissRate) {
		src.sampleWait = min(2*src.sampleWait, maxSampleWait)
		wait = src.sampleWait
	}

	if errors.Is(reason, errNamesHost) {
		if !src.namesHostLogged {
			src.namesHostLogged = true
			s.logger.Info("time server: entry names this host, not asked", "server", src.entry)
		}
	} else {
		src.namesHostLogged = false
		if src.misses >= missesPerAddress && !src.silentLogged {
			src.silentLogged = true
			var address string
			if addr.IsValid() {
				address = addr.String()
			}
			s.logger.Warn("time server: server gives no time", "server", src.entry, "address", address, "reason", reason.Error())
		}
	}
	s.settleLocked()
	return wait
}
