package timeserver

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"
)

const (
	// maxReadErrors is how many reads in a row may fail before the reader
	// closes its socket. The next scan then opens it again.
	maxReadErrors = 10
	// replyTimeout is how long a reply may wait for room in the send buffer
	// of its socket. Replies to neighbors that do not resolve fill that
	// buffer for seconds, and while its goroutine waits, the socket answers
	// nobody. A late reply is of no use, since its transmit timestamp is old.
	replyTimeout = time.Millisecond
	// replyPrecision is the precision a reply names, 2^-20 s.
	replyPrecision = -20
)

// refIDInit is the reference id of a server that has no time yet.
var refIDInit = [4]byte([]byte("INIT"))

// socket is what the time server uses of a *net.UDPConn.
type socket interface {
	ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error)
	SetWriteDeadline(t time.Time) error
	Close() error
}

// listenUDP opens a UDP socket at addr. Go sets SO_REUSEADDR on a UDP socket
// for multicast alone, so the socket shares its port with no other.
func listenUDP(addr netip.AddrPort) (socket, error) {
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// openLocked opens a socket at addr on the time server's port. An error
// comes without the operation and the address the net package names, because
// the callers name the address themselves.
//
// The zone of addr is the index of an interface, but the socket opens by the
// name of that interface: for an index the net package lists every interface
// of the host, once per address and with the mutex held. It remembers the
// index of a name for up to a minute, so the name can lead to an interface
// that is gone. Then the index gets a try of its own.
func (s *Server) openLocked(addr netip.Addr) (socket, error) {
	named := addr
	for _, iface := range s.ifaces {
		if addr.Zone() == strconv.Itoa(iface.Index) {
			named = addr.WithZone(iface.Name)
		}
	}
	sock, err := s.listen(netip.AddrPortFrom(named, s.port))
	if named != addr && isAddrGone(err) {
		sock, err = s.listen(netip.AddrPortFrom(addr, s.port))
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		err = opErr.Err
	}
	return sock, err
}

// serveLocked keeps sock as the socket of addr and answers what it receives.
func (s *Server) serveLocked(addr netip.Addr, sock socket) {
	s.sockets[addr] = sock
	s.wg.Go(func() { s.serve(addr, sock) })
}

// closeLocked closes the socket of addr.
func (s *Server) closeLocked(addr netip.Addr) {
	_ = s.sockets[addr].Close()
	delete(s.sockets, addr)
	if addr != localAddr {
		s.logger.Debug("time server: port closed", "address", addr.String())
	}
}

// openLocalLocked opens localAddr unless it is open. An error means that no
// list can be in force.
//
// DECISION: once another program held the port, plexd takes it only after two
// checks at least scanInterval apart found it free. A restart of an NTP
// daemon frees the port for a moment, and a daemon that finds it taken exits.
func (s *Server) openLocalLocked() error {
	if s.sockets[localAddr] != nil {
		return nil
	}
	sock, err := s.openLocked(localAddr)
	if err != nil {
		s.heldErr = fmt.Errorf("could not open %s: %w", netip.AddrPortFrom(localAddr, s.port), err)
		s.freeSince = time.Time{}
		return s.heldErr
	}
	if s.heldErr != nil {
		now := time.Now()
		if s.freeSince.IsZero() {
			s.freeSince = now
		}
		if now.Sub(s.freeSince) < scanInterval {
			_ = sock.Close()
			return s.heldErr
		}
		s.heldErr = nil
	}
	s.serveLocked(localAddr, sock)
	return nil
}

// openAddressesLocked opens the addresses beside localAddr that the time
// server should answer on and closes the others.
//
// DECISION: one socket per address and no wildcard socket. A Node that is not
// marked answers on 127.0.0.1 alone, and behind a wildcard socket plexd would
// have to pick the source address of every reply itself.
func (s *Server) openAddressesLocked() {
	addrs := listenAddresses(s.ifaces, s.servesLocked())
	for addr := range s.sockets {
		if !slices.Contains(addrs, addr) {
			s.closeLocked(addr)
		}
	}
	maps.DeleteFunc(s.failed, func(addr netip.Addr, _ bool) bool { return !slices.Contains(addrs, addr) })
	for _, addr := range addrs {
		if addr == localAddr || s.sockets[addr] != nil {
			continue
		}
		sock, err := s.openLocked(addr)
		switch {
		case err == nil:
			delete(s.failed, addr)
			s.serveLocked(addr, sock)
			s.logger.Debug("time server: port opened", "address", addr.String())
		case isAddrGone(err):
			// The next listing knows whether the address is the host's.
			delete(s.failed, addr)
		case !s.failed[addr]:
			s.failed[addr] = true
			s.logger.Warn("time server: port not opened", "address", addr.String(), "error", err)
		}
	}
}

// serve answers the queries sock receives at local until sock is closed.
//
// No ICMP error for an earlier reply fails a read: Linux and macOS report
// none to a socket that is not connected, and Go turns SIO_UDP_CONNRESET off
// on Windows.
func (s *Server) serve(local netip.Addr, sock socket) {
	buf := make([]byte, readBufferLen)
	failed := 0
	for {
		n, src, err := sock.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			s.logger.Debug("time server: read failed", "address", local.String(), "error", err)
			failed++
			if failed >= maxReadErrors {
				s.drop(local, sock)
				return
			}
			continue
		}
		failed = 0
		reply, ok := s.respond(buf[:n], src, local)
		if !ok {
			continue
		}
		_ = sock.SetWriteDeadline(time.Now().Add(replyTimeout))
		// src names the zone of a link-local client by its interface, as
		// openLocked does.
		if _, err := sock.WriteToUDPAddrPort(reply, src); err != nil {
			s.logger.Debug("time server: reply not sent", "address", local.String(), "client", src.String(), "error", err)
		}
	}
}

// drop closes sock and forgets it. When local has another socket or none by
// now, sock is closed already.
func (s *Server) drop(local netip.Addr, sock socket) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sockets[local] == sock {
		s.closeLocked(local)
	}
}

// respond returns the reply to a datagram that arrived at local from src, and
// false when it gets none. A reply is one header, never longer than the
// query, so nobody can use the host to amplify traffic.
//
// It says that the host has no time while there is no estimate to trust.
func (s *Server) respond(query []byte, src netip.AddrPort, local netip.Addr) ([]byte, bool) {
	received, _ := s.clock()
	q, ok := parseHeader(query)
	if !ok || q.mode != modeClient || q.version < 1 || q.version > ntpVersion {
		return nil, false
	}
	if !s.admit(q.transmit, src.Addr(), local) {
		return nil, false
	}
	r := header{
		leap:      leapUnknown,
		version:   q.version,
		mode:      modeServer,
		poll:      q.poll,
		precision: replyPrecision,
		refID:     refIDInit,
		origin:    q.transmit,
	}
	if est := s.trusted(); est != nil {
		r.leap = est.leap
		r.stratum = est.stratum + 1
		r.rootDelay = shortTimeOf(est.rootDelay + est.delay)
		r.refID = refIDOf(est.addr)
		r.reference = timestampOf(est.time)
		r.receive = timestampOf(est.timeAt(received))
		now, _ := s.clock()
		r.rootDispersion = shortTimeOf(est.dispersionAt(now))
		r.transmit = timestampOf(est.timeAt(now))
	}
	b := r.marshal()
	return b[:], true
}

// admit reports whether a query with the transmit timestamp nonce, from src
// to local, gets a reply.
//
// A query of plexd's own that came back to the host gets none, because plexd
// would take its own time for a server's. On localAddr only the host itself
// gets one: a host with route_localnet lets its neighbours reach that address.
func (s *Server) admit(nonce timestamp, src, local netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.nonces[nonce] && (local != localAddr || s.isHostAddrLocked(src))
}
