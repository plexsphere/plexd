package agentsettings

import (
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/plexsphere/plexd/internal/api"
)

// TestReport_KeysInCatalogOrder covers the frame of the report: one entry
// per key in catalog order, ntp_servers last, the revision of the block, and
// accepts true.
func TestReport_KeysInCatalogOrder(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, `"log_level":"warn"`))
	r := h.report()
	if r.Revision == nil || *r.Revision != revA || !r.Accepts {
		t.Errorf("revision %v, accepts %v, want %s and true", r.Revision, r.Accepts, revA)
	}
	for i, e := range r.Settings {
		if e.Key != Catalog[i] {
			t.Errorf("settings[%d] = %s, want %s", i, e.Key, Catalog[i])
		}
	}
	if last := r.Settings[len(r.Settings)-1].Key; len(r.Settings) != len(Catalog) || last != KeyNTPServers {
		t.Errorf("entries = %d, the last %q, want %d with ntp_servers last", len(r.Settings), last, len(Catalog))
	}
}

// TestReport_Entries covers the entries' values and sources: an applied
// heartbeat of 30 reads control_plane, applied, 30s; a local interval of
// 1500ms reads local, not_delivered and no value; proxy never carries a
// value; no choice carries none; a choice reads its ids joined by commas.
func TestReport_Entries(t *testing.T) {
	h := newHarness(t, func(o *Options) {
		o.Local.ReconcileInterval = 1500 * time.Millisecond
		o.Local.ReconcileIntervalSource = SourceLocal
		o.Local.ProxySource = SourceLocal
	})
	h.observe(blk(revA, `"heartbeat_interval_seconds":30,`+proxyMember(proxyOne, "")))
	h.observe("")
	h.wantEntry(KeyHeartbeatInterval, SourceControlPlane, StateApplied, "30s", "")
	h.wantEntry(KeyReconcileInterval, SourceLocal, StateNotDelivered, "-", "")
	h.wantEntry(KeyProxy, SourceControlPlane, StateApplied, "-", "")
	h.wantEntry(KeyUplinkChoice, SourceDefault, StateNotDelivered, "-", "")

	h.observe(blk(revA, `"uplink_choice":["`+uplinkA+`","`+uplinkB+`"]`))
	h.observe("")
	h.wantEntry(KeyUplinkChoice, SourceControlPlane, StateApplied, uplinkA+","+uplinkB, "")
	h.wantEntry(KeyProxy, SourceLocal, StateNotDelivered, "-", "")

	// The issue names the 1500ms case on heartbeat.interval itself.
	hb := newHarness(t, func(o *Options) {
		o.Local.HeartbeatInterval = 1500 * time.Millisecond
		o.Local.HeartbeatIntervalSource = SourceLocal
	})
	hb.observe(blk(revA, `"log_level":"debug"`))
	hb.wantEntry(KeyHeartbeatInterval, SourceLocal, StateNotDelivered, "-", "")
}

// TestReport_Pinned covers a pinned key: delivered, it reads local and
// pinned, also when the host sets no value of its own (source default
// locally); not delivered, it reads not_delivered.
func TestReport_Pinned(t *testing.T) {
	h := newHarness(t, pinned(KeyHeartbeatInterval, KeyUplinkChoice, KeyDiscoveryEnabled))
	h.observe(blk(revA, `"heartbeat_interval_seconds":30,"uplink_choice":["`+uplinkA+`"]`))
	h.wantEntry(KeyHeartbeatInterval, SourceLocal, StatePinned, "1m0s", "")
	h.wantEntry(KeyUplinkChoice, SourceLocal, StatePinned, "-", "")
	h.wantEntry(KeyDiscoveryEnabled, SourceDefault, StateNotDelivered, "true", "")
	h.wantCalls()
}

// TestReport_RefusedWithoutConsent covers accept false: accepts false,
// refused with the local source for each delivered key, not_delivered for
// the rest.
func TestReport_RefusedWithoutConsent(t *testing.T) {
	h := newHarness(t, refusing, func(o *Options) {
		o.Local.LogLevel = "warn"
		o.Local.LogLevelSource = SourceLocal
	})
	h.observe(blk(revA, `"log_level":"debug",`+proxyMember(proxyOne, pwFirst)))
	r := h.report()
	if r.Accepts || r.Revision == nil || *r.Revision != revA {
		t.Errorf("accepts %v, revision %v, want false and %s", r.Accepts, r.Revision, revA)
	}
	h.wantEntry(KeyLogLevel, SourceLocal, StateRefused, "warn", "")
	h.wantEntry(KeyProxy, SourceDefault, StateRefused, "-", "")
	h.wantEntry(KeyHeartbeatInterval, SourceDefault, StateNotDelivered, "1m0s", "")
	h.wantEntry(KeyUplinkChoice, SourceDefault, StateNotDelivered, "-", "")
}

// TestReport_DetailIsCut covers a detail of 300 bytes with a newline, as a
// CheckProxy error might carry: the report sends at most 256 bytes without
// a control character.
func TestReport_DetailIsCut(t *testing.T) {
	h := newHarness(t)
	long := "first line\nsecond line " + strings.Repeat("é", 140)
	h.applier.check = func(api.ProxyOverride) error { return errors.New(long) }
	h.observe(blk(revA, proxyMember(proxyOne, "")))
	e := h.entry(KeyProxy)
	if e.State != string(StateInvalid) || len(e.Detail) > 256 || len(e.Detail) < 250 {
		t.Errorf("proxy = %s with a detail of %d bytes, want invalid with 250 to 256 bytes", e.State, len(e.Detail))
	}
	if strings.ContainsAny(e.Detail, "\n\r\t") || !strings.HasPrefix(e.Detail, "first line second line") {
		t.Errorf("detail = %q, want the newline replaced by a space", e.Detail)
	}
	for _, line := range h.logs.lines("delivered agent setting invalid") {
		if strings.Contains(line, "\\n") {
			t.Errorf("the invalid line carries the newline: %s", line)
		}
	}
}

// TestSanitizeDetail covers the cut and the replacements: a multi-byte rune
// is never split, C0, DEL and C1 controls and invalid UTF-8 become spaces,
// and a short clean detail stays as it is.
func TestSanitizeDetail(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"clean", "proxy not applied", "proxy not applied"},
		{"controls", "a\tb\x7fc\u0085d\x00e", "a b c d e"},
		{"invalid UTF-8", "a\xffb", "a b"},
		{"cut at a rune boundary", strings.Repeat("a", 255) + "é", strings.Repeat("a", 255)},
		{"exactly 256", strings.Repeat("a", 254) + "é", strings.Repeat("a", 254) + "é"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sanitizeDetail(tt.in)
			if got != tt.want {
				t.Errorf("sanitizeDetail() = %q, want %q", got, tt.want)
			}
			if len(got) > 256 || !utf8.ValidString(got) {
				t.Errorf("sanitizeDetail() = %d bytes, valid %v", len(got), utf8.ValidString(got))
			}
		})
	}
}

// TestDurationValue covers the interval values: whole positive seconds read
// as a Go duration, anything else reads no value.
func TestDurationValue(t *testing.T) {
	for d, want := range map[time.Duration]string{
		30 * time.Second:        "30s",
		90 * time.Second:        "1m30s",
		time.Hour:               "1h0m0s",
		1500 * time.Millisecond: "",
		0:                       "",
		-time.Second:            "",
	} {
		got := ""
		if v := durationValue(d); v != nil {
			got = *v
		}
		if got != want {
			t.Errorf("durationValue(%s) = %q, want %q", d, got, want)
		}
	}
}

// TestReport_IsACopy covers Report's result: changing it changes nothing
// the manager holds.
func TestReport_IsACopy(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, `"log_level":"warn"`))
	r := h.m.Report()
	*r.Revision = revB
	*r.Settings[0].Value = "error"
	r.Settings[1].State = "x"
	if got := h.report(); *got.Revision != revA || *got.Settings[0].Value != "warn" || got.Settings[1].State == "x" {
		t.Errorf("Report() shares memory with the manager: %s", mustJSON(t, got))
	}
}

// TestReport_STUNServersValue covers the value of the stun_servers entry:
// the built-in list reports source default with the list joined by
// commas, and a local list the report cannot carry, one with an uppercase
// name or twenty 60-byte entries (1,219 bytes joined), reports no value.
func TestReport_STUNServersValue(t *testing.T) {
	t.Run("the built-in list", func(t *testing.T) {
		h := newHarness(t)
		h.wantEntry(KeySTUNServers, SourceDefault, StateNotDelivered, "stun.l.google.com:19302,stun.cloudflare.com:3478", "")
	})

	twenty := make([]string, 20)
	for i := range twenty {
		twenty[i] = "stun" + string(rune('a'+i)) + "0." + strings.Repeat("a", 40) + ".example:3478"
	}
	if len(twenty[0]) != 60 {
		t.Fatalf("an entry of the twenty is %d bytes, want 60", len(twenty[0]))
	}
	for _, tt := range []struct {
		name string
		list []string
	}{
		{"an uppercase name", []string{"STUN.example.com:3478"}},
		{"twenty 60-byte entries", twenty},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, func(o *Options) {
				o.Local.STUNServers = tt.list
				o.Local.STUNServersSource = SourceLocal
			})
			h.wantEntry(KeySTUNServers, SourceLocal, StateNotDelivered, "-", "")
		})
	}
}
