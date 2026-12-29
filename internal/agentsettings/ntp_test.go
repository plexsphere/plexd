package agentsettings

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// The list most NTP tests deliver: as a block member, as the report's value
// and as the Applier call.
const (
	ntpMember = `"ntp_servers":["ntp1.site.example","192.0.2.1"]`
	ntpValue  = "ntp1.site.example,192.0.2.1"
	ntpCall   = "SetNTPServers(ntp1.site.example,192.0.2.1)"
)

// The errors SetNTPServers returns in the NTP tests.
const (
	ntpPortHeld   = "could not open 127.0.0.1:123: bind: address already in use"
	ntpPortDenied = "could not open 127.0.0.1:123: bind: permission denied"
)

// The log lines of a key applied, invalid and not applied.
const (
	logApplied    = "delivered agent setting applied"
	logInvalid    = "delivered agent setting invalid"
	logNotApplied = "delivered agent setting not applied"
)

// ntpName returns a DNS name of n bytes that starts with c. n is no multiple
// of 64, where the name would end in a dot.
func ntpName(c string, n int) string {
	return c + strings.Repeat(strings.Repeat("a", 63)+".", 4)[1:n]
}

// ntpNames returns eight names that join to n bytes: seven of 126 bytes and
// one that holds the rest.
func ntpNames(n int) []string {
	var out []string
	for _, c := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		out = append(out, ntpName(c, 126))
	}
	return append(out, ntpName("h", n-7*(126+1)))
}

// TestDecodeNTPServers covers the rule of the key at its bounds: a list the
// control plane sends decodes to its entries in order, and every other
// value is refused.
func TestDecodeNTPServers(t *testing.T) {
	list := func(entries ...string) string { return mustJSON(t, entries) }
	eight := []string{"n1", "n2", "n3", "n4", "n5", "n6", "n7", "n8"}

	for _, tt := range []struct {
		name string
		want []string
	}{
		{"names and addresses", []string{"ntp1.site.example", "192.0.2.1", "2001:db8::1", "169.254.169.123", "localhost"}},
		{"a mapped IPv4 address", []string{"::ffff:192.0.2.1"}},
		{"a name of 253 bytes", []string{ntpName("a", 253)}},
		{"eight entries", eight},
		{"eight entries of 1024 bytes joined", ntpNames(1024)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := decodeNTPServers(json.RawMessage(list(tt.want...)))
			if !ok || !slices.Equal(got, tt.want) {
				t.Errorf("decodeNTPServers(%q) = %q, %v, want the list, true", tt.want, got, ok)
			}
		})
	}

	for _, tt := range []struct{ name, raw string }{
		{"an empty array", `[]`},
		{"null inside the array", `["ntp1.site.example",null]`},
		{"a string", `"ntp1.site.example"`},
		{"nine entries", list(append(slices.Clone(eight), "n9")...)},
		{"an entry listed twice", list("ntp1.site.example", "192.0.2.1", "ntp1.site.example")},
		{"an uppercase name", list("NTP1.site.example")},
		{"a name with a port", list("ntp1.site.example:123")},
		{"an address with a port", list("192.0.2.1:123")},
		{"an address in brackets", list("[2001:db8::1]")},
		{"an uppercase address", list("2001:DB8::1")},
		{"IPv4 loopback", list("127.0.0.1")},
		{"IPv6 loopback", list("::1")},
		{"mapped loopback", list("::ffff:127.0.0.1")},
		{"unspecified", list("0.0.0.0")},
		{"mapped unspecified", list("::ffff:0.0.0.0")},
		{"multicast", list("224.0.1.1")},
		{"IPv6 link-local", list("fe80::1")},
		{"IPv6 link-local with a zone", list("fe80::1%eth0")},
		{"an address with a zone", list("2001:db8::1%eth0")},
		{"mapped link-local", list("::ffff:169.254.169.123")},
		{"a short IPv4 address", list("10.1")},
		{"a name of 254 bytes", list(ntpName("a", 254))},
		{"eight entries of 1025 bytes joined", list(ntpNames(1025)...)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, ok := decodeNTPServers(json.RawMessage(tt.raw)); ok || got != nil {
				t.Errorf("decodeNTPServers(%s) = %q, %v, want nil, false", tt.raw, got, ok)
			}
		})
	}

	// The two long values are refused for their length only.
	if joined := strings.Join(ntpNames(1025), ","); len(joined) != 1025 {
		t.Errorf("the eight entries join to %d bytes, want 1025", len(joined))
	}
	for _, s := range ntpNames(1025) {
		if !canonicalNTPServer(s) {
			t.Errorf("the entry %s of the 1025 bytes is no server on its own", s)
		}
	}
}

// TestManager_NTPServersInvalid covers a value plexd cannot use while no
// list is held: nothing is handed over, and the key reports invalid with
// its detail, logged once.
func TestManager_NTPServersInvalid(t *testing.T) {
	for _, tt := range []struct{ name, member string }{
		{"an empty array", `[]`},
		{"a string", `"ntp1.site.example"`},
		{"a loopback address", `["127.0.0.1"]`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.observe(blk(revA, `"ntp_servers":`+tt.member))
			h.observe(blk(revA, `"ntp_servers":`+tt.member))
			h.wantCalls()
			h.wantEntry(KeyNTPServers, SourceDefault, StateInvalid, "-", "not 1 to 8 distinct NTP server names or addresses")
			lines := h.logs.lines(logInvalid)
			if len(lines) != 1 || !strings.Contains(lines[0], "level=WARN") || !strings.Contains(lines[0], "key=ntp_servers") {
				t.Errorf("invalid lines = %q, want one Warn naming ntp_servers", lines)
			}
		})
	}
}

// TestManager_NTPServersApplied covers a delivered list: SetNTPServers gets
// it, and the key reports applied from the control plane with the list
// joined by commas. The same list in the next pull goes to SetNTPServers
// again without a log line, and the same servers in another order are
// another value. A null block keeps the list and calls nothing.
func TestManager_NTPServersApplied(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, ntpMember))
	h.wantCalls(ntpCall)
	h.wantEntry(KeyNTPServers, SourceControlPlane, StateApplied, ntpValue, "")
	h.observe(blk(revA, ntpMember))
	h.wantCalls(ntpCall)
	lines := h.logs.lines(logApplied)
	if len(lines) != 1 || !strings.Contains(lines[0], "level=INFO") || !strings.Contains(lines[0], "key=ntp_servers") ||
		!strings.Contains(lines[0], "value="+ntpValue) {
		t.Errorf("applied lines = %q, want one Info line with the key and the list", lines)
	}

	h.observe(blk(revB, `"ntp_servers":["192.0.2.1","ntp1.site.example"]`))
	h.wantCalls("SetNTPServers(192.0.2.1,ntp1.site.example)")
	h.wantEntry(KeyNTPServers, SourceControlPlane, StateApplied, "192.0.2.1,ntp1.site.example", "")
	if n := h.logs.count(logApplied); n != 2 {
		t.Errorf("%q logged %d times after the other order, want 2", logApplied, n)
	}

	h.observe("null")
	h.wantCalls()
	h.wantEntry(KeyNTPServers, SourceControlPlane, StateApplied, "192.0.2.1,ntp1.site.example", "")
}

// TestManager_NTPServersWithdrawn covers the end of a list: a block without
// the key, or with null for it, withdraws the held list with one
// SetNTPServers(nil), whether or not it was in force. A pinned key calls
// nothing.
func TestManager_NTPServersWithdrawn(t *testing.T) {
	for _, tt := range []struct {
		name, members string
		err           error
	}{
		{"without the key", "", nil},
		{"null for the key", `"ntp_servers":null`, nil},
		{"a list that is not in force", "", errors.New(ntpPortHeld)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.applier.setNTPErr(tt.err)
			h.observe(blk(revA, ntpMember))
			h.wantCalls(ntpCall)
			h.observe(blk(revB, tt.members))
			h.wantCalls("SetNTPServers(nil)")
			h.wantEntry(KeyNTPServers, SourceDefault, StateNotDelivered, "-", "")
			h.observe(blk(revB, tt.members))
			h.wantCalls()
		})
	}
	t.Run("pinned", func(t *testing.T) {
		h := newHarness(t, pinned(KeyNTPServers))
		h.observe(blk(revA, ntpMember))
		h.wantCalls()
		h.wantEntry(KeyNTPServers, SourceLocal, StatePinned, "-", "")
	})
}

// TestManager_NTPServersRefused covers a list delivered to a host that
// refuses delivered settings: nothing is handed over.
func TestManager_NTPServersRefused(t *testing.T) {
	h := newHarness(t, refusing)
	h.observe(blk(revA, ntpMember))
	h.observe(blk(revB, ""))
	h.observe(blk(revA, ntpMember))
	h.wantCalls()
	h.wantEntry(KeyNTPServers, SourceDefault, StateRefused, "-", "")
}

// TestManager_NTPServersInvalidKeepsTheList covers an invalid list after a
// valid one: the earlier list stays in force and is the entry's value. When
// that list loses its port and gets it back, the key stays invalid, only the
// source and the value follow, and the Warn that it is not applied comes
// once per change of the failure.
func TestManager_NTPServersInvalidKeepsTheList(t *testing.T) {
	const invalid = `"ntp_servers":["127.0.0.1"]`
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t)
		stop := startRun(t, h.m)
		defer stop()
		recheck := func(err error) {
			h.applier.setNTPErr(err)
			time.Sleep(30 * time.Second)
			synctest.Wait()
		}
		wantNotApplied := func(n int, detail string) {
			t.Helper()
			lines := h.logs.lines(logNotApplied)
			if len(lines) != n || !strings.Contains(lines[n-1], "level=WARN") ||
				!strings.Contains(lines[n-1], "key=ntp_servers") || !strings.Contains(lines[n-1], detail) {
				t.Errorf("not applied lines = %q, want %d, the last a Warn with %q", lines, n, detail)
			}
		}

		h.observe(blk(revA, ntpMember))
		h.observe(blk(revB, invalid))
		h.wantCalls(ntpCall, ntpCall)
		h.wantEntry(KeyNTPServers, SourceControlPlane, StateInvalid, ntpValue, detailNTPServers)
		if n := h.logs.count(logNotApplied); n != 0 {
			t.Errorf("%q logged %d times while the list is in force, want none", logNotApplied, n)
		}

		notifies := h.notifies.Load()
		recheck(errors.New(ntpPortHeld))
		h.wantEntry(KeyNTPServers, SourceDefault, StateInvalid, "-", detailNTPServers)
		recheck(errors.New(ntpPortHeld))
		h.observe(blk(revB, invalid))
		wantNotApplied(1, ntpPortHeld)
		recheck(errors.New(ntpPortDenied))
		wantNotApplied(2, ntpPortDenied)
		h.wantEntry(KeyNTPServers, SourceDefault, StateInvalid, "-", detailNTPServers)

		recheck(nil)
		h.wantEntry(KeyNTPServers, SourceControlPlane, StateInvalid, ntpValue, detailNTPServers)
		wantNotApplied(2, ntpPortDenied)
		if n := h.notifies.Load() - notifies; n != 3 {
			t.Errorf("notifies = %d, want 3: the port lost, the pull and the port regained", n)
		}
		if n := h.logs.count(logInvalid); n != 1 {
			t.Errorf("%q logged %d times, want once", logInvalid, n)
		}

		// The pull that brings the invalid list can lose the port as well.
		h.observe(blk(revA, ntpMember))
		h.applier.setNTPErr(errors.New(ntpPortHeld))
		h.observe(blk(revB, invalid))
		h.wantEntry(KeyNTPServers, SourceDefault, StateInvalid, "-", detailNTPServers)
		wantNotApplied(3, ntpPortHeld)
	})
}

// TestManager_NTPServersPortHeld covers a list that cannot be put in force:
// the key reports failed with the error's text and no value, and five
// rechecks with the same error log and notify nothing more.
func TestManager_NTPServersPortHeld(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t)
		stop := startRun(t, h.m)
		defer stop()
		h.applier.setNTPErr(errors.New(ntpPortHeld))
		h.observe(blk(revA, ntpMember))
		h.wantCalls(ntpCall)
		h.wantEntry(KeyNTPServers, SourceDefault, StateFailed, "-", ntpPortHeld)
		notifies := h.notifies.Load()

		time.Sleep(5 * 30 * time.Second)
		synctest.Wait()
		h.wantCalls(ntpCall, ntpCall, ntpCall, ntpCall, ntpCall)
		h.wantEntry(KeyNTPServers, SourceDefault, StateFailed, "-", ntpPortHeld)
		lines := h.logs.lines(logNotApplied)
		if len(lines) != 1 || !strings.Contains(lines[0], "level=WARN") || !strings.Contains(lines[0], "key=ntp_servers") ||
			!strings.Contains(lines[0], ntpPortHeld) {
			t.Errorf("not applied lines over five rechecks = %q, want one Warn with the key and the detail", lines)
		}
		if n := h.logs.count(logApplied); n != 0 {
			t.Errorf("%q logged %d times for a list that never was in force", logApplied, n)
		}
		if n := h.notifies.Load() - notifies; n != 0 {
			t.Errorf("notifies over five equal rechecks = %d, want none", n)
		}
	})
}

// TestManager_NTPServersRecheck covers a port that is taken and freed
// between pulls: the first recheck on which SetNTPServers answers
// differently changes the state, logs it and notifies the reporter once,
// and so does another error text. No recheck asks for a pull or writes the
// file.
func TestManager_NTPServersRecheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t)
		stop := startRun(t, h.m)
		defer stop()
		h.observe(blk(revA, ntpMember))
		h.wantEntry(KeyNTPServers, SourceControlPlane, StateApplied, ntpValue, "")
		file := filepath.Join(h.dir, FileName)
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}

		notApplied, applied := 0, 1
		for _, step := range []struct {
			name  string
			err   error
			state State
		}{
			{"taken", errors.New(ntpPortHeld), StateFailed},
			{"another error", errors.New(ntpPortDenied), StateFailed},
			{"freed", nil, StateApplied},
			{"taken again", errors.New(ntpPortHeld), StateFailed},
		} {
			notifies := h.notifies.Load()
			h.applier.setNTPErr(step.err)
			time.Sleep(30 * time.Second)
			synctest.Wait()
			if step.err != nil {
				notApplied++
				h.wantEntry(KeyNTPServers, SourceDefault, step.state, "-", step.err.Error())
			} else {
				applied++
				h.wantEntry(KeyNTPServers, SourceControlPlane, step.state, ntpValue, "")
			}
			if n := h.notifies.Load() - notifies; n != 1 {
				t.Errorf("%s: notifies at the recheck = %d, want 1", step.name, n)
			}
			if n, m := h.logs.count(logNotApplied), h.logs.count(logApplied); n != notApplied || m != applied {
				t.Errorf("%s: %d not applied and %d applied lines, want %d and %d", step.name, n, m, notApplied, applied)
			}
			time.Sleep(30 * time.Second)
			synctest.Wait()
			if n := h.notifies.Load() - notifies; n != 1 {
				t.Errorf("%s: notifies after an equal recheck = %d, want still 1", step.name, n)
			}
		}

		if n := h.triggers.Load(); n != 0 {
			t.Errorf("the rechecks asked for %d state pulls, want none", n)
		}
		if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a recheck wrote the file: %v", err)
		}
	})
}

// TestManager_NTPServersRecheckDuringTrial covers a port lost while a path
// change is on trial: the change is logged at once and held back from the
// report and the reporter until the trial ends, by a pull or by the
// rollback. The probes of the trial keep their time.
func TestManager_NTPServersRecheckDuringTrial(t *testing.T) {
	for _, tt := range []struct {
		name string
		end  func(h *harness)
	}{
		{"ended by a pull", func(h *harness) { h.observe("") }},
		{"rolled back", func(*harness) { time.Sleep(90 * time.Second) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness(t, func(o *Options) { o.Config.TrialTimeout = 2 * time.Minute })
				stop := startRun(t, h.m)
				defer stop()
				h.observe(blk(revA, ntpMember))
				before, notifies := h.report(), h.notifies.Load()

				h.observe(blk(revB, ntpMember+","+proxyMember(proxyOne, "")))
				h.applier.setNTPErr(errors.New(ntpPortHeld))
				time.Sleep(30 * time.Second)
				synctest.Wait()
				if got := h.report(); !reportsEqual(got, before) {
					t.Errorf("the report changed while the trial runs:\n got %s\nwant %s", mustJSON(t, got), mustJSON(t, before))
				}
				if n := h.notifies.Load() - notifies; n != 0 {
					t.Errorf("notifies while the trial runs = %d, want none", n)
				}
				if n := h.logs.count(logNotApplied); n != 1 {
					t.Errorf("%q logged %d times, want once while the trial runs", logNotApplied, n)
				}
				if n := h.triggers.Load(); n != 4 {
					t.Errorf("triggers 30s into the trial = %d, want 4: its start and the probes at 10s, 20s and 30s", n)
				}

				tt.end(h)
				synctest.Wait()
				h.wantEntry(KeyNTPServers, SourceDefault, StateFailed, "-", ntpPortHeld)
				if n := h.notifies.Load() - notifies; n != 1 {
					t.Errorf("notifies after the trial = %d, want 1", n)
				}
			})
		})
	}
}

// TestManager_NTPServersRecheckWithoutList covers the rechecks without a
// held list, before the first block, for a pinned key and after the list
// was withdrawn: they call nothing and notify nobody.
func TestManager_NTPServersRecheckWithoutList(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(*Options)
		blocks []string
	}{
		{"no block", func(*Options) {}, nil},
		{"pinned", pinned(KeyNTPServers), []string{blk(revA, ntpMember)}},
		{"withdrawn", func(*Options) {}, []string{blk(revA, ntpMember), blk(revB, "")}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness(t, tt.mutate)
				stop := startRun(t, h.m)
				defer stop()
				for _, b := range tt.blocks {
					h.observe(b)
				}
				h.applier.take()
				notifies := h.notifies.Load()
				time.Sleep(5 * time.Minute)
				synctest.Wait()
				h.wantCalls()
				if n := h.notifies.Load() - notifies; n != 0 {
					t.Errorf("notifies = %d, want none", n)
				}
			})
		})
	}
}
