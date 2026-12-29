package agentsettings

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestDecodeBlock covers the block's frame: nil and null keep what is
// held, a block that is not an object or carries no valid revision is
// ignored, and a decoded block keeps the members of the catalog that are
// not null and drops every other member.
func TestDecodeBlock(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		outcome blockOutcome
		keys    []string
	}{
		{name: "nil", raw: "", outcome: blockAbsent},
		{name: "null", raw: "null", outcome: blockAbsent},
		{name: "spaced null", raw: " \n null ", outcome: blockAbsent},
		{name: "array", raw: `[]`, outcome: blockIgnored},
		{name: "string", raw: `"x"`, outcome: blockIgnored},
		{name: "no revision", raw: `{"log_level":"debug"}`, outcome: blockIgnored},
		{name: "null revision", raw: `{"revision":null}`, outcome: blockIgnored},
		{name: "63 characters", raw: `{"revision":"` + revA[:63] + `"}`, outcome: blockIgnored},
		{name: "uppercase", raw: `{"revision":"` + strings.ToUpper(revA) + `"}`, outcome: blockIgnored},
		{name: "a number", raw: `{"revision":1}`, outcome: blockIgnored},
		{name: "revision only", raw: blk(revA, ""), outcome: blockDecoded},
		{
			name:    "members",
			raw:     blk(revA, `"log_level":"debug","heartbeat_interval_seconds":null,"api_base_url":"x","heartbeat_interval":30,"reconcile_interval_seconds":"bad"`),
			outcome: blockDecoded,
			keys:    []string{KeyLogLevel, KeyReconcileInterval},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, outcome, reason := decodeBlock(json.RawMessage(tt.raw))
			if outcome != tt.outcome {
				t.Fatalf("outcome = %d, want %d", outcome, tt.outcome)
			}
			if (outcome == blockIgnored) != (reason != "") {
				t.Errorf("reason = %q for outcome %d", reason, outcome)
			}
			if outcome != blockDecoded {
				return
			}
			if b.revision != revA {
				t.Errorf("revision = %q", b.revision)
			}
			var got []string
			for _, key := range Catalog {
				if b.carries(key) {
					got = append(got, key)
				}
			}
			if strings.Join(got, ",") != strings.Join(tt.keys, ",") {
				t.Errorf("keys = %q, want %q", got, tt.keys)
			}
		})
	}
}

// TestDecodeProxy covers the proxy member's shape: an object with a string
// url and optional string ca_bundle and password_id, other members
// ignored; anything else is not a proxy object, and a password_id that is
// not a lowercase UUID has its own detail.
func TestDecodeProxy(t *testing.T) {
	tests := []struct {
		name, raw, detail string
		want              proxyValue
	}{
		{name: "url only", raw: `{"url":"http://p:1"}`, want: proxyValue{URL: "http://p:1"}},
		{
			name: "all three", raw: `{"url":"https://p:1","ca_bundle":"pem","password_id":"` + pwFirst + `"}`,
			want: proxyValue{URL: "https://p:1", CABundle: "pem", PasswordID: pwFirst},
		},
		{name: "null optionals", raw: `{"url":"http://p:1","ca_bundle":null,"password_id":null}`, want: proxyValue{URL: "http://p:1"}},
		{name: "another member", raw: `{"url":"http://p:1","password":"x"}`, want: proxyValue{URL: "http://p:1"}},
		{name: "an array", raw: `[]`, detail: detailProxyObject},
		{name: "no url", raw: `{}`, detail: detailProxyObject},
		{name: "null url", raw: `{"url":null}`, detail: detailProxyObject},
		{name: "a number url", raw: `{"url":1}`, detail: detailProxyObject},
		{name: "a number ca_bundle", raw: `{"url":"http://p:1","ca_bundle":1}`, detail: detailProxyObject},
		{name: "an object password_id", raw: `{"url":"http://p:1","password_id":{}}`, detail: detailProxyObject},
		{name: "an empty password_id", raw: `{"url":"http://p:1","password_id":""}`, detail: detailPasswordID},
		{name: "an uppercase password_id", raw: `{"url":"http://p:1","password_id":"` + strings.ToUpper(pwFirst) + `"}`, detail: detailPasswordID},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, detail := decodeProxy(json.RawMessage(tt.raw))
			if detail != tt.detail || (detail == "" && got != tt.want) {
				t.Errorf("decodeProxy() = %+v, %q, want %+v, %q", got, detail, tt.want, tt.detail)
			}
		})
	}
}

// TestDecodeSeconds covers the interval rule at its bounds: an integer from
// lo to hi parses, every other number and type does not.
func TestDecodeSeconds(t *testing.T) {
	for raw, want := range map[string]time.Duration{
		"10": 10 * time.Second, "3600": time.Hour, "9": 0, "3601": 0, "10.0": 0, "1e2": 0,
		"-10": 0, `"30"`: 0, "true": 0, "[30]": 0,
	} {
		got, ok := decodeSeconds(json.RawMessage(raw), minHeartbeatSeconds, maxHeartbeatSeconds)
		if ok != (want != 0) || got != want {
			t.Errorf("decodeSeconds(%s) = %s, %v, want %s", raw, got, ok, want)
		}
	}
}

// TestIsLowercaseUUID covers the id form of uplink_choice and password_id.
func TestIsLowercaseUUID(t *testing.T) {
	for s, want := range map[string]bool{
		uplinkA:                               true,
		strings.ToUpper(uplinkA):              false,
		uplinkA[:35]:                          false,
		uplinkA + "0":                         false,
		strings.ReplaceAll(uplinkA, "-", "_"): false,
		"":                                    false,
	} {
		if got := isLowercaseUUID(s); got != want {
			t.Errorf("isLowercaseUUID(%q) = %v, want %v", s, got, want)
		}
	}
}

// TestDecodeSTUNServers_Accepts covers lists the control plane sends: each
// decodes to its entries in order.
func TestDecodeSTUNServers_Accepts(t *testing.T) {
	eight := make([]string, 8)
	for i := range eight {
		eight[i] = fmt.Sprintf("stun%d.site.example:3478", i)
	}
	for _, want := range [][]string{
		{"stun.site.example:3478"},
		{"192.0.2.1:3478", "[2001:db8::1]:3478"},
		{"plexd-e2e-mockapi:3478"},
		eight,
	} {
		raw, err := json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := decodeSTUNServers(raw)
		if !ok || !slices.Equal(got, want) {
			t.Errorf("decodeSTUNServers(%s) = %q, %v, want %q, true", raw, got, ok, want)
		}
	}
}

// TestObserve_STUNServersInvalid covers each stun_servers member plexd
// refuses: the key reports invalid with its detail, and nothing applies.
func TestObserve_STUNServersInvalid(t *testing.T) {
	list := func(entries ...string) string {
		raw, err := json.Marshal(entries)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	nine := make([]string, 9)
	for i := range nine {
		nine[i] = fmt.Sprintf("stun%d.site.example:3478", i)
	}
	// label63 is a DNS label of 63 bytes, the longest a name holds.
	label63 := strings.Repeat("a", 63)
	// entry250 returns a canonical server of 250 bytes whose host starts
	// with c: 245 bytes of name and :3478.
	entry250 := func(c string) string {
		return c + label63[1:] + "." + label63 + "." + label63 + "." + strings.Repeat("b", 53) + ":3478"
	}
	tests := []struct{ name, member string }{
		{"the empty array", `[]`},
		{"nine entries", list(nine...)},
		{"an entry listed twice", list("stun.site.example:3478", "stun.site.example:3478")},
		{"an uppercase name", list("STUN.site.example:3478")},
		{"no port", list("stun.site.example")},
		{"a port with a leading zero", list("stun.site.example:03478")},
		{"port 0", list("stun.site.example:0")},
		{"port 65536", list("stun.site.example:65536")},
		{"a signed port", list("stun.site.example:+3478")},
		{"loopback", list("127.0.0.1:3478")},
		{"unspecified", list("0.0.0.0:3478")},
		{"multicast", list("224.0.0.1:3478")},
		{"link-local", list("[fe80::1]:3478")},
		{"a zone", list("[fe80::1%eth0]:3478")},
		{"mapped loopback", list("[::ffff:127.0.0.1]:3478")},
		{"IPv4 in brackets", list("[192.0.2.1]:3478")},
		{"IPv6 without brackets", list("2001:db8::1:3478")},
		{"uppercase IPv6", list("[2001:DB8::1]:3478")},
		{"a numeric last label", list("host.123:3478")},
		{"a label starting with a hyphen", list("-a.example:3478")},
		{"a label of 64 bytes", list(label63 + "a.example:3478")},
		{"an entry over 261 bytes", list(strings.Repeat(label63+".", 4) + "ab:3478")},
		{"1254 bytes joined", list(entry250("a"), entry250("b"), entry250("c"), entry250("d"), entry250("e"))},
		{"a string", `"stun.site.example:3478"`},
		{"a number entry", `[3478]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.observe(blk(revA, `"stun_servers":`+tt.member))
			h.wantCalls()
			h.wantEntry(KeySTUNServers, SourceDefault, StateInvalid, builtinSTUNServers, "not 1 to 8 distinct host:port servers")
		})
	}
	// Each 250-byte entry alone is a server plexd takes: the five are
	// refused for their joined length only.
	if !canonicalSTUNServer(entry250("a")) || len(entry250("a")) != 250 {
		t.Errorf("entry250 = %d bytes, canonical %v, want a canonical 250-byte server", len(entry250("a")), canonicalSTUNServer(entry250("a")))
	}
}

// TestObserve_STUNServersNull covers a stun_servers member of null: the key
// is not delivered.
func TestObserve_STUNServersNull(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, `"stun_servers":null`))
	h.wantCalls()
	h.wantEntry(KeySTUNServers, SourceDefault, StateNotDelivered, builtinSTUNServers, "")
}
