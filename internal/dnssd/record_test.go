package dnssd

import (
	"context"
	"encoding/base64"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// testFP is a valid fingerprint, the padded standard base64 of SHA-256 of
// nothing. It holds '+' and '/', so its URL-safe form differs from it.
const testFP = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="

// The node ids the tests' records carry.
const (
	testIDUpper = "0190A8B8-A0C0-7A0A-8A0A-A0A0A0A0A0D1"
	testID      = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1"
	testID2     = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d2"
)

// fingerprintBytes returns the bytes of the padded standard base64 s,
// decoded without api.ParseUplinkFingerprint so the tests check it.
func fingerprintBytes(t *testing.T, s string) [32]byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("fingerprint %q: %d bytes, %v", s, len(b), err)
	}
	return [32]byte(b)
}

func TestRecord_TXT(t *testing.T) {
	fp := fingerprintBytes(t, testFP)
	urlSafe := strings.NewReplacer("+", "-", "/", "_").Replace(testFP)
	if urlSafe == testFP {
		t.Fatalf("the URL-safe form of %q is the same", testFP)
	}

	tests := []struct {
		name       string
		txt        []string
		wantID     string
		wantCP     string
		wantReason string
	}{
		{
			name:   "id, fp and cp",
			txt:    []string{"id=" + testIDUpper, "fp=" + testFP, "cp=api.example.com:443"},
			wantID: testID,
			wantCP: "api.example.com:443",
		},
		{
			name:   "upper-case key",
			txt:    []string{"ID=" + testID2, "FP=" + testFP},
			wantID: testID2,
		},
		{
			name:   "first of two ids",
			txt:    []string{"id=" + testID, "fp=" + testFP, "id=" + testID2},
			wantID: testID,
		},
		{
			name:       "first of two ids is not a UUID",
			txt:        []string{"id=not-a-uuid", "fp=" + testFP, "id=" + testID2},
			wantReason: "id missing or not a UUID",
		},
		{
			name:   "flag and unknown key ignored",
			txt:    []string{"flag", "id=" + testID, "other=1", "fp=" + testFP},
			wantID: testID,
		},
		{
			name:   "first of two cps",
			txt:    []string{"id=" + testID, "fp=" + testFP, "CP=a.example:443", "cp=b.example:443"},
			wantID: testID,
			wantCP: "a.example:443",
		},
		{name: "nil", txt: nil, wantReason: "id missing or not a UUID"},
		{name: "empty", txt: []string{}, wantReason: "id missing or not a UUID"},
		{name: "no id", txt: []string{"fp=" + testFP}, wantReason: "id missing or not a UUID"},
		{name: "id not a UUID", txt: []string{"id=not-a-uuid", "fp=" + testFP}, wantReason: "id missing or not a UUID"},
		{name: "id without its hyphens", txt: []string{"id=" + strings.ReplaceAll(testID, "-", "") + "abcd", "fp=" + testFP}, wantReason: "id missing or not a UUID"},
		{name: "no fp", txt: []string{"id=" + testID}, wantReason: "fp missing or malformed"},
		{name: "43-character fp", txt: []string{"id=" + testID, "fp=" + testFP[:43]}, wantReason: "fp missing or malformed"},
		{name: "URL-safe fp", txt: []string{"id=" + testID, "fp=" + urlSafe}, wantReason: "fp missing or malformed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id, gotFP, cp, reason := parseTXT(tc.txt)
			if reason != tc.wantReason {
				t.Fatalf("reason = %q, want %q", reason, tc.wantReason)
			}
			if tc.wantReason != "" {
				return
			}
			if id != tc.wantID {
				t.Errorf("id = %q, want %q", id, tc.wantID)
			}
			if gotFP != fp {
				t.Errorf("fingerprint = %x, want %x", gotFP, fp)
			}
			if cp != tc.wantCP {
				t.Errorf("cp = %q, want %q", cp, tc.wantCP)
			}
		})
	}
}

func TestControlPlaneHint(t *testing.T) {
	tests := []struct {
		baseURL string
		want    string
	}{
		{"https://API.Example.com", "api.example.com:443"},
		{"http://x:8080/", "x:8080"},
		{"http://x", "x:80"},
		{"https://bücher.example", "xn--bcher-kva.example:443"},
		{"https://[2001:db8::1]:8444", "[2001:db8::1]:8444"},
		{"https://[2001:DB8::1]/v1", "[2001:db8::1]:443"},
	}
	for _, tc := range tests {
		got, err := ControlPlaneHint(tc.baseURL)
		if err != nil || got != tc.want {
			t.Errorf("ControlPlaneHint(%q) = %q, %v, want %q", tc.baseURL, got, err, tc.want)
		}
	}

	for _, baseURL := range []string{"https:///", ""} {
		got, err := ControlPlaneHint(baseURL)
		want := `dnssd: base_url "` + baseURL + `" names no host`
		if err == nil || err.Error() != want {
			t.Errorf("ControlPlaneHint(%q) = %q, %v, want the error %q", baseURL, got, err, want)
		}
	}

	if got, err := ControlPlaneHint("https://[2001:db8::1"); err == nil || !strings.HasPrefix(err.Error(), "dnssd: base_url: ") {
		t.Errorf("ControlPlaneHint of a URL that does not parse = %q, %v, want an error that starts %q", got, err, "dnssd: base_url: ")
	}
}

// srvOf returns an SRV record with the given fields; target is a name
// with its trailing dot.
func srvOf(priority, weight, port uint16, target string) dnsmessage.SRVResource {
	return dnsmessage.SRVResource{Priority: priority, Weight: weight, Port: port, Target: dnsmessage.MustNewName(target)}
}

// txtOf returns a TXT record of the given strings.
func txtOf(txt ...string) dnsmessage.TXTResource {
	return dnsmessage.TXTResource{TXT: txt}
}

func TestNewRecord(t *testing.T) {
	fp := fingerprintBytes(t, testFP)
	valid := []dnsmessage.TXTResource{txtOf("id="+testIDUpper, "fp="+testFP, "cp=api.example.com:443")}
	asTarget := func(target string) []string { return []string{target} }
	none := func(string) []string { return nil }
	const instance = "a._plexd-uplink._tcp.site.example"

	tests := []struct {
		name       string
		source     string
		srvs       []dnsmessage.SRVResource
		txts       []dnsmessage.TXTResource
		addresses  func(string) []string
		want       Record
		wantReason string
	}{
		{
			name:      "dns record",
			source:    sourceDNS,
			srvs:      []dnsmessage.SRVResource{srvOf(10, 5, 8443, "Uplink-A.Site.Example."), srvOf(1, 1, 1, "other.site.example.")},
			txts:      []dnsmessage.TXTResource{valid[0], txtOf("id="+testID2, "fp="+testFP)},
			addresses: asTarget,
			want: Record{
				Source: "dns", Instance: instance, NodeID: testID,
				Addresses: []string{"Uplink-A.Site.Example"},
				Port:      8443, Priority: 10, Weight: 5,
				Fingerprint: fp, ControlPlane: "api.example.com:443",
			},
		},
		{
			name:   "mdns record",
			source: sourceMDNS,
			srvs:   []dnsmessage.SRVResource{srvOf(100, 0, 8443, testID+".local.")},
			txts:   valid,
			addresses: func(target string) []string {
				if target != testID+".local" {
					t.Errorf("addresses asked for %q, want %q", target, testID+".local")
				}
				return []string{"192.0.2.7", "2001:db8::7"}
			},
			want: Record{
				Source: "mdns", Instance: instance, NodeID: testID,
				Addresses: []string{"192.0.2.7", "2001:db8::7"},
				Port:      8443, Priority: 100,
				Fingerprint: fp, ControlPlane: "api.example.com:443",
			},
		},
		{name: "no SRV", source: "dns", txts: valid, addresses: asTarget, wantReason: "no SRV record"},
		{name: "no TXT", source: "dns", srvs: []dnsmessage.SRVResource{srvOf(10, 0, 8443, "a.example.")}, addresses: asTarget, wantReason: "no TXT record"},
		{name: "port 0", source: "dns", srvs: []dnsmessage.SRVResource{srvOf(10, 0, 0, "a.example.")}, txts: valid, addresses: asTarget, wantReason: "port 0"},
		{name: "target dot", source: "dns", srvs: []dnsmessage.SRVResource{srvOf(10, 0, 8443, ".")}, txts: valid, addresses: asTarget, wantReason: "no target"},
		{name: "target with underscore", source: "dns", srvs: []dnsmessage.SRVResource{srvOf(10, 0, 8443, "up_link.example.")}, txts: valid, addresses: asTarget, wantReason: "target is not a host name"},
		{name: "target ending in a hyphen", source: "dns", srvs: []dnsmessage.SRVResource{srvOf(10, 0, 8443, "uplink-.")}, txts: valid, addresses: asTarget, wantReason: "target is not a host name"},
		{name: "bad id", source: "dns", srvs: []dnsmessage.SRVResource{srvOf(10, 0, 8443, "a.example.")}, txts: []dnsmessage.TXTResource{txtOf("fp=" + testFP)}, addresses: asTarget, wantReason: "id missing or not a UUID"},
		{name: "bad fp", source: "dns", srvs: []dnsmessage.SRVResource{srvOf(10, 0, 8443, "a.example.")}, txts: []dnsmessage.TXTResource{txtOf("id=" + testID)}, addresses: asTarget, wantReason: "fp missing or malformed"},
		{name: "no address", source: "mdns", srvs: []dnsmessage.SRVResource{srvOf(100, 0, 8443, testID+".local.")}, txts: valid, addresses: none, wantReason: "no usable address"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := newRecord(tc.source, instance, tc.srvs, tc.txts, tc.addresses)
			if reason != tc.wantReason {
				t.Fatalf("reason = %q, want %q", reason, tc.wantReason)
			}
			if tc.wantReason != "" {
				return
			}
			if !recordEqual(got, tc.want) {
				t.Errorf("record = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// recordEqual reports whether a and b hold the same fields.
func recordEqual(a, b Record) bool {
	return a.Source == b.Source && a.Instance == b.Instance && a.NodeID == b.NodeID &&
		slices.Equal(a.Addresses, b.Addresses) && a.Port == b.Port && a.Priority == b.Priority &&
		a.Weight == b.Weight && a.Fingerprint == b.Fingerprint && a.ControlPlane == b.ControlPlane
}

func TestLogSkipped(t *testing.T) {
	logs := &logCapture{}
	logSkipped(slog.New(logs), "dns", "a._plexd-uplink._tcp.site.example", "port 0")

	lines := logs.lines()
	if len(lines) != 1 {
		t.Fatalf("lines = %+v, want one", lines)
	}
	want := map[string]string{"source": "dns", "instance": "a._plexd-uplink._tcp.site.example", "reason": "port 0"}
	if got := lines[0]; got.level != slog.LevelDebug || got.msg != "uplink discovery: record skipped" || !maps.Equal(got.attrs, want) {
		t.Errorf("line = %+v, want Debug %q with %v", got, "uplink discovery: record skipped", want)
	}
}

// capturedLog is one line a logCapture recorded.
type capturedLog struct {
	level slog.Level
	msg   string
	attrs map[string]string
}

// logCapture is a slog.Handler that records every line, at every level,
// with its attributes as strings.
type logCapture struct {
	mu      sync.Mutex
	entries []capturedLog
}

func (c *logCapture) Enabled(context.Context, slog.Level) bool { return true }

func (c *logCapture) Handle(_ context.Context, r slog.Record) error {
	attrs := make(map[string]string, r.NumAttrs())
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Resolve().String()
		return true
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = append(c.entries, capturedLog{level: r.Level, msg: r.Message, attrs: attrs})
	return nil
}

// WithAttrs returns c unchanged: the code under test adds no attributes
// through With.
func (c *logCapture) WithAttrs([]slog.Attr) slog.Handler { return c }

// WithGroup returns c unchanged: the code under test logs no groups.
func (c *logCapture) WithGroup(string) slog.Handler { return c }

// lines returns every line recorded so far.
func (c *logCapture) lines() []capturedLog {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.entries)
}

// find returns the lines that say msg, at any level.
func (c *logCapture) find(msg string) []capturedLog {
	var out []capturedLog
	for _, e := range c.lines() {
		if e.msg == msg {
			out = append(out, e)
		}
	}
	return out
}

func TestBrowseDomains(t *testing.T) {
	long := strings.Repeat("a", 63)
	tooLongName := strings.Join([]string{long, long, long, long}, ".") // 255 bytes
	tests := []struct {
		name   string
		search []string
		want   []string
	}{
		{name: "nil", search: nil, want: nil},
		{name: "lowercased without trailing dot", search: []string{"Site.Example.", "_srv.example"}, want: []string{"site.example", "_srv.example"}},
		{name: "local and repeats dropped", search: []string{"local.", "LOCAL", "a.Local", "a.example", "A.EXAMPLE."}, want: []string{"a.example"}},
		{name: "names that are no DNS name dropped", search: []string{"", ".", "a..example", "a b", "a.example/x", strings.Repeat("a", 64) + ".example", tooLongName, "ok.example"}, want: []string{"ok.example"}},
		{name: "63-byte label kept", search: []string{long + ".example"}, want: []string{long + ".example"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := browseDomains(tc.search); !slices.Equal(got, tc.want) {
				t.Errorf("browseDomains(%q) = %q, want %q", tc.search, got, tc.want)
			}
		})
	}
}
