package mockapi

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"net/netip"
	"sync"
	"time"
)

// ntpHeaderSize is the size of an NTP header without extensions, the whole
// packet of a query and of the stub's reply.
const ntpHeaderSize = 48

// ntpUnixOffset is how many seconds after 1900, where NTP starts to count,
// 1970 begins.
const ntpUnixOffset = 2208988800

// The NTP modes the stub knows: a client's query and a server's reply.
const (
	ntpModeClient = 3
	ntpModeServer = 4
)

// defaultNTPAnswer is what an NTPStub answers until SetAnswer replaces it:
// the true time of a primary server.
var defaultNTPAnswer = NTPAnswer{Stratum: 1}

// NTPAnswer says how an NTPStub answers a query. It is the body of POST
// /test/configure-ntp.
type NTPAnswer struct {
	// OffsetSeconds is how far the time the stub gives is ahead of the
	// host's clock.
	OffsetSeconds int64 `json:"offset_seconds"`
	// Drop leaves every query without a reply.
	Drop bool `json:"drop"`
	// Leap is the leap indicator, 0 to 3. A server without the time sends 3.
	Leap uint8 `json:"leap"`
	// Stratum is the stratum. A reply of stratum 0 is a kiss code, not a
	// time.
	Stratum uint8 `json:"stratum"`
}

// NTPStub is an NTP server that stands in for the servers ntp_servers names,
// so the e2e suites can tell the time a node took from it from the time of
// the host they share, count the queries it gets, and make it fall silent.
//
// It answers a query, a datagram of at least 48 bytes of mode 3 and version 1
// to 4, with one 48-byte header: the leap indicator and the stratum of its
// NTPAnswer, the query's version, poll value and transmit timestamp as
// origin, the precision -20, and the host's clock plus the answer's offset as
// the time. Root delay and root dispersion are zero. The reference id is
// "LOCL" for stratum 1 and "INIT" for stratum 0; for any other stratum it
// names 198.51.100.123, an address of TEST-NET-2, so no host takes it for
// its own. Every other datagram gets no reply.
type NTPStub struct {
	udp  *net.UDPConn
	addr netip.AddrPort

	// mu guards answer and queries, which the serving goroutine and the
	// other methods reach from different goroutines.
	mu      sync.Mutex
	answer  NTPAnswer
	queries int64
}

// ListenNTP binds UDP on addr, a host:port as net.ListenPacket takes it, and
// returns the stub that serves it once Serve runs. The stub gives the true
// time as a server of stratum 1 until SetAnswer changes that.
func ListenNTP(addr string) (*NTPStub, error) {
	local, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("mockapi: listen ntp %s: %w", addr, err)
	}
	udp, err := net.ListenUDP("udp", local)
	if err != nil {
		return nil, fmt.Errorf("mockapi: listen ntp %s: %w", addr, err)
	}
	bound := udp.LocalAddr().(*net.UDPAddr).AddrPort()
	return &NTPStub{
		udp:    udp,
		addr:   netip.AddrPortFrom(bound.Addr().Unmap(), bound.Port()),
		answer: defaultNTPAnswer,
	}, nil
}

// Addr returns the address the stub is bound to, with the port the kernel
// chose when addr named port 0.
func (s *NTPStub) Addr() netip.AddrPort {
	return s.addr
}

// SetAnswer makes the stub answer every query from now on as a says. It is
// safe to call while the stub serves.
func (s *NTPStub) SetAnswer(a NTPAnswer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answer = a
}

// Queries returns how many queries the stub got since it was made, those it
// dropped included. A query counts before its reply is sent, so a client that
// holds the reply finds it counted. Queries is safe to call while the stub
// serves.
func (s *NTPStub) Queries() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.queries
}

// Serve answers queries until ctx ends, then closes the socket and returns
// nil. A read that fails while ctx is live stops serving the same way and is
// returned. A stub serves once: a second Serve finds the socket closed.
func (s *NTPStub) Serve(ctx context.Context) error {
	defer func() { _ = s.udp.Close() }()
	// The end of ctx fails the read. The socket itself closes above, so the
	// port is free once Serve returns.
	stop := context.AfterFunc(ctx, func() { _ = s.udp.SetReadDeadline(time.Now()) })
	defer stop()
	buf := make([]byte, math.MaxUint16)
	for {
		n, src, err := s.udp.ReadFromUDPAddrPort(buf)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return fmt.Errorf("mockapi: ntp stub: %w", err)
		}
		if reply := s.reply(buf[:n], time.Now()); reply != nil {
			_, _ = s.udp.WriteToUDPAddrPort(reply, src)
		}
	}
}

// reply counts query, which arrived at arrived, and returns the reply to it,
// or nil when it gets none.
func (s *NTPStub) reply(query []byte, arrived time.Time) []byte {
	if len(query) < ntpHeaderSize {
		return nil
	}
	version, mode := query[0]>>3&7, query[0]&7
	if mode != ntpModeClient || version < 1 || version > 4 {
		return nil
	}
	s.mu.Lock()
	s.queries++
	answer := s.answer
	s.mu.Unlock()
	if answer.Drop {
		return nil
	}

	reply := make([]byte, ntpHeaderSize)
	reply[0] = answer.Leap<<6 | version<<3 | ntpModeServer
	reply[1] = answer.Stratum
	reply[2] = query[2]
	reply[3] = 0xec // 2^-20 s, about a microsecond
	switch answer.Stratum {
	case 0:
		copy(reply[12:16], "INIT")
	case 1:
		copy(reply[12:16], "LOCL")
	default:
		copy(reply[12:16], []byte{198, 51, 100, 123})
	}
	offset := time.Duration(answer.OffsetSeconds) * time.Second
	received := ntpTimestamp(arrived.Add(offset))
	binary.BigEndian.PutUint64(reply[16:24], received)
	copy(reply[24:32], query[40:48])
	binary.BigEndian.PutUint64(reply[32:40], received)
	binary.BigEndian.PutUint64(reply[40:48], ntpTimestamp(time.Now().Add(offset)))
	return reply
}

// ntpTimestamp returns t as an NTP timestamp: the seconds since 1900 in the
// upper 32 bits, which start again at zero in 2036, and the fraction of a
// second in the lower 32.
func ntpTimestamp(t time.Time) uint64 {
	seconds := uint32(t.Unix() + ntpUnixOffset)
	return uint64(seconds)<<32 | uint64(t.Nanosecond())<<32/uint64(time.Second)
}
