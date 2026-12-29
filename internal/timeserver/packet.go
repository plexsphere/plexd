package timeserver

import (
	"encoding/binary"
	"time"
)

// headerLen is the length of an NTP header without extension fields, the
// length of every datagram this package sends.
const headerLen = 48

// header is the header of an NTP packet (RFC 5905 section 7.3). Its fields
// hold the wire's own formats, so parsing and marshaling lose nothing.
type header struct {
	leap    uint8
	version uint8
	mode    uint8
	stratum uint8
	poll    int8
	// precision is an exponent of 2, in seconds.
	precision      int8
	rootDelay      shortTime
	rootDispersion shortTime
	refID          [4]byte
	reference      timestamp
	origin         timestamp
	receive        timestamp
	transmit       timestamp
}

// parseHeader reads the header at the start of b. It returns false for
// fewer than headerLen bytes and ignores what follows the header.
func parseHeader(b []byte) (header, bool) {
	if len(b) < headerLen {
		return header{}, false
	}
	return header{
		leap:           b[0] >> 6,
		version:        b[0] >> 3 & 7,
		mode:           b[0] & 7,
		stratum:        b[1],
		poll:           int8(b[2]),
		precision:      int8(b[3]),
		rootDelay:      shortTime(binary.BigEndian.Uint32(b[4:])),
		rootDispersion: shortTime(binary.BigEndian.Uint32(b[8:])),
		refID:          [4]byte(b[12:16]),
		reference:      timestamp(binary.BigEndian.Uint64(b[16:])),
		origin:         timestamp(binary.BigEndian.Uint64(b[24:])),
		receive:        timestamp(binary.BigEndian.Uint64(b[32:])),
		transmit:       timestamp(binary.BigEndian.Uint64(b[40:])),
	}, true
}

// marshal returns h as it goes on the wire.
func (h header) marshal() [headerLen]byte {
	var b [headerLen]byte
	b[0] = h.leap<<6 | h.version&7<<3 | h.mode&7
	b[1] = h.stratum
	b[2] = byte(h.poll)
	b[3] = byte(h.precision)
	binary.BigEndian.PutUint32(b[4:], uint32(h.rootDelay))
	binary.BigEndian.PutUint32(b[8:], uint32(h.rootDispersion))
	copy(b[12:], h.refID[:])
	binary.BigEndian.PutUint64(b[16:], uint64(h.reference))
	binary.BigEndian.PutUint64(b[24:], uint64(h.origin))
	binary.BigEndian.PutUint64(b[32:], uint64(h.receive))
	binary.BigEndian.PutUint64(b[40:], uint64(h.transmit))
	return b
}

// shortTime is a span in NTP's short format: seconds as a 16.16 fixed-point
// number.
type shortTime uint32

// shortTimeOf returns d, which is at least 0 and below 2^16 s, cut to the
// format's 15 µs.
func shortTimeOf(d time.Duration) shortTime {
	return shortTime(uint64(d) << 16 / uint64(time.Second))
}

// duration returns the span s holds.
func (s shortTime) duration() time.Duration {
	return time.Duration(uint64(s) * uint64(time.Second) >> 16)
}

// timestamp is an instant in NTP's timestamp format: the seconds of an era
// of 2^32 s as a 32.32 fixed-point number. The zero timestamp names no
// instant.
type timestamp uint64

// ntpEpoch is the start of the first era, 1900-01-01, in Unix time.
const ntpEpoch = -2208988800

// timestampOf returns t in the timestamp format, which drops its era.
func timestampOf(t time.Time) timestamp {
	seconds := uint32(t.Unix() - ntpEpoch)
	fraction := uint64(t.Nanosecond()) << 32 / uint64(time.Second)
	return timestamp(uint64(seconds)<<32 | fraction)
}

// time returns the instant ts holds. A timestamp whose top bit is set
// counts from 1900, any other from 2036 (RFC 4330 section 3), which reads
// every instant from 1968 to 2104.
func (ts timestamp) time() time.Time {
	seconds := int64(ts >> 32)
	if seconds < 1<<31 {
		seconds += 1 << 32
	}
	nanoseconds := int64(uint64(uint32(ts)) * uint64(time.Second) >> 32)
	return time.Unix(seconds+ntpEpoch, nanoseconds)
}
