package timeserver

import (
	"cmp"
	"crypto/md5"
	"net/netip"
	"slices"
	"time"
)

const (
	// maxSamples is how many samples of a server count.
	maxSamples = 8
	// driftDivisor makes the 100 ppm by which an error bound grows with the
	// time since the answer.
	driftDivisor = 10000
)

// sample is what one answer of a server says about the time.
type sample struct {
	addr           netip.Addr
	stratum        uint8
	leap           uint8
	rootDelay      time.Duration
	rootDispersion time.Duration
	// delay is the round trip without the time the server held the query.
	delay time.Duration
	// at is the reading of the clock when the answer arrived, and time the
	// time then, without a monotonic reading: the sample runs on the
	// package's own clock and on no other.
	at   time.Duration
	time time.Time
}

// timeAt returns the time at the reading now of the clock.
func (sm sample) timeAt(now time.Duration) time.Time {
	return sm.time.Add(now - sm.at)
}

// dispersionAt returns the root dispersion of the server, grown by the age
// of the sample.
func (sm sample) dispersionAt(now time.Duration) time.Duration {
	return sm.rootDispersion + (now-sm.at)/driftDivisor
}

// bound returns the most the time of the sample can be wrong at the reading
// now, the root distance of RFC 5905.
//
// It is computed in whole nanoseconds: arm64 fuses float operations, so a
// float bound would differ between the systems plexd runs on.
func (sm sample) bound(now time.Duration) time.Duration {
	return sm.rootDelay/2 + sm.delay/2 + sm.dispersionAt(now)
}

// overlaps reports whether the spans of two samples share an instant at the
// reading now. A sample spans its time plus and minus its bound.
func (sm sample) overlaps(other sample, now time.Duration) bool {
	return sm.timeAt(now).Sub(other.timeAt(now)).Abs() <= sm.bound(now)+other.bound(now)
}

// addSample adds sm, the newest sample, and drops the older ones that do not
// overlap it: the clock of the server stepped, as it does at a leap second.
// The samples of another address go too, so that the samples of an entry
// always stand for one server.
func addSample(samples []sample, sm sample) []sample {
	samples = slices.DeleteFunc(samples, func(older sample) bool {
		return older.addr != sm.addr || !sm.overlaps(older, sm.at)
	})
	samples = append(samples, sm)
	return samples[max(len(samples)-maxSamples, 0):]
}

// bestSample returns the sample with the smallest bound at the reading now,
// the newer one of two with the same.
func bestSample(samples []sample, now time.Duration) sample {
	best := samples[0]
	for _, sm := range samples[1:] {
		if sm.bound(now) <= best.bound(now) {
			best = sm
		}
	}
	return best
}

// candidate is an entry that may be followed: its place in the list and the
// sample that stands for its server.
type candidate struct {
	index  int
	sample sample
}

// group returns the largest group of candidates whose spans share an
// instant at the reading now, in list order.
//
// A span that shares an instant with others also shares the latest lower end
// among them, so the lower ends are the only instants to look at. Entries
// with the same server address count once, since one server is one witness.
// Of two groups with as many servers the one that holds the earlier entry
// wins, at the first place where the two differ.
func group(candidates []candidate, now time.Duration) []candidate {
	var best []candidate
	var bestServers int
	for _, c := range candidates {
		lower := c.sample.timeAt(now).Add(-c.sample.bound(now))
		var members []candidate
		servers := map[netip.Addr]bool{}
		for _, m := range candidates {
			if m.sample.timeAt(now).Sub(lower).Abs() <= m.sample.bound(now) {
				members = append(members, m)
				servers[m.sample.addr] = true
			}
		}
		if len(servers) > bestServers || len(servers) == bestServers && earlier(members, best) {
			best, bestServers = members, len(servers)
		}
	}
	return best
}

// earlier reports whether group a holds the earlier entry at the first place
// where a and b differ. A group that goes on where the other one ends is the
// earlier one.
func earlier(a, b []candidate) bool {
	return slices.CompareFunc(a, b, func(x, y candidate) int { return cmp.Compare(y.index, x.index) }) > 0
}

// refIDOf returns the reference id by which a server that follows addr names
// it: the IPv4 address, or the first four bytes of the MD5 hash of the IPv6
// address (RFC 5905 section 7.3).
func refIDOf(addr netip.Addr) [4]byte {
	if addr.Is4() {
		return addr.As4()
	}
	ip := addr.As16()
	sum := md5.Sum(ip[:])
	return [4]byte(sum[:4])
}

// trusted returns the sample to answer a query from, nil while no time is
// trusted. A query is what notices first that the host was suspended or that
// the estimate ran out, so both are looked at here.
func (s *Server) trusted() *sample {
	s.mu.Lock()
	defer s.mu.Unlock()
	now, suspended := s.readClockLocked()
	if suspended || s.estimate != nil && s.estimate.bound(now) > maxDistance {
		s.settleLocked()
	}
	return s.estimate
}

// readClockLocked reads the clock. After a suspend it drops every sample and
// makes every source ask at once: elapsed stood still while the time went on.
func (s *Server) readClockLocked() (now time.Duration, suspended bool) {
	now, slept := s.clock()
	if !s.sleep.suspended(slept) {
		return now, false
	}
	s.epoch++
	for _, src := range s.sources {
		src.samples = nil
		select {
		case src.wake <- struct{}{}:
		default:
		}
	}
	return now, true
}

// settleLocked chooses the entry to follow, takes its best sample as the
// estimate, and brings the state up to date. It runs after every change of
// what either depends on.
//
// DECISION: the time server follows one server and averages none, the first
// entry in the largest group of servers that agree. The order of the list
// decides between servers that agree, and one wrong server among three is
// outvoted.
//
// Only an entry whose time is trusted takes part, so that an entry which ran
// out does not hide a good one after it. An entry that missed
// missesPerAddress times in a row takes part only while no other entry does.
func (s *Server) settleLocked() {
	now, _ := s.readClockLocked()
	var candidates, stale []candidate
	for i, src := range s.sources {
		if len(src.samples) == 0 {
			continue
		}
		c := candidate{index: i, sample: bestSample(src.samples, now)}
		if c.sample.bound(now) > maxDistance {
			continue
		}
		if src.misses >= missesPerAddress {
			stale = append(stale, c)
		} else {
			candidates = append(candidates, c)
		}
	}
	if len(candidates) == 0 {
		candidates = stale
	}
	members := group(candidates, now)
	if len(members) == 0 {
		s.followNoneLocked()
	} else {
		s.followLocked(members[0])
	}
	s.logDisagreementLocked(candidates, members)

	if state := s.stateLocked(); state != s.state {
		s.state = state
		select {
		case s.changed <- struct{}{}:
		default:
		}
	}
}

// followLocked takes the sample of c as the estimate.
func (s *Server) followLocked(c candidate) {
	src := s.sources[c.index]
	same := s.followed == src && s.estimate.addr == c.sample.addr
	s.estimate, s.followed = &c.sample, src
	s.noTimeLogged = false
	if same {
		return
	}
	s.logger.Info("time server: following server",
		"server", src.entry, "address", c.sample.addr.String(), "stratum", c.sample.stratum)
}

// followNoneLocked withdraws the estimate. A new list has until the next scan
// to give one before its absence is logged.
func (s *Server) followNoneLocked() {
	s.estimate, s.followed = nil, nil
	if len(s.sources) > 0 && !s.listIsNew && !s.noTimeLogged {
		s.noTimeLogged = true
		s.logger.Warn("time server: no trusted time")
	}
}

// logDisagreementLocked logs once while a candidate is outside the group
// that is followed. The line waits until each entry answered or missed,
// because an entry that did neither can still change the choice.
func (s *Server) logDisagreementLocked(candidates, members []candidate) {
	var outside []string
	for _, c := range candidates {
		if !slices.Contains(members, c) {
			outside = append(outside, s.sources[c.index].entry)
		}
	}
	if len(outside) == 0 {
		s.disagreementLogged = false
		return
	}
	unheard := func(src *source) bool { return len(src.samples) == 0 && src.misses == 0 }
	if s.disagreementLogged || slices.ContainsFunc(s.sources, unheard) {
		return
	}
	s.disagreementLogged = true
	s.logger.Warn("time server: servers disagree", "following", s.followed.entry, "outside", outside)
}
