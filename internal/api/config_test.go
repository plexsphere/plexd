package api

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/plexsphere/plexd/internal/proxytest"
)

func TestConfig_Defaults(t *testing.T) {
	cfg := Config{BaseURL: "https://api.example.com"}
	cfg.ApplyDefaults()

	if cfg.ConnectTimeout != 10*time.Second {
		t.Errorf("ConnectTimeout = %v, want %v", cfg.ConnectTimeout, 10*time.Second)
	}
	if cfg.RequestTimeout != 30*time.Second {
		t.Errorf("RequestTimeout = %v, want %v", cfg.RequestTimeout, 30*time.Second)
	}
	if cfg.SSEIdleTimeout != 90*time.Second {
		t.Errorf("SSEIdleTimeout = %v, want %v", cfg.SSEIdleTimeout, 90*time.Second)
	}
	if cfg.TLSInsecureSkipVerify {
		t.Error("TLSInsecureSkipVerify = true, want false")
	}
}

func TestConfig_DefaultsPreserveExisting(t *testing.T) {
	cfg := Config{
		BaseURL:        "https://api.example.com",
		ConnectTimeout: 5 * time.Second,
	}
	cfg.ApplyDefaults()

	if cfg.ConnectTimeout != 5*time.Second {
		t.Errorf("ConnectTimeout = %v, want %v", cfg.ConnectTimeout, 5*time.Second)
	}
	if cfg.RequestTimeout != 30*time.Second {
		t.Errorf("RequestTimeout = %v, want %v", cfg.RequestTimeout, 30*time.Second)
	}
	if cfg.SSEIdleTimeout != 90*time.Second {
		t.Errorf("SSEIdleTimeout = %v, want %v", cfg.SSEIdleTimeout, 90*time.Second)
	}
}

func TestConfig_ValidateRequiresBaseURL(t *testing.T) {
	cfg := Config{}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() = nil, want error for empty BaseURL")
	}
	if err.Error() != "api: config: BaseURL is required" {
		t.Errorf("Validate() error = %q, want %q", err.Error(), "api: config: BaseURL is required")
	}
}

func TestConfig_ValidateAcceptsValidURL(t *testing.T) {
	cfg := Config{BaseURL: "https://api.example.com"}
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate() = %v, want nil", err)
	}
}

func TestConfig_SSEReprobeIntervalDefault(t *testing.T) {
	cfg := Config{BaseURL: "https://api.example.com"}
	cfg.ApplyDefaults()
	if cfg.SSEReprobeInterval != DefaultSSEReprobeInterval {
		t.Errorf("SSEReprobeInterval = %v, want %v", cfg.SSEReprobeInterval, DefaultSSEReprobeInterval)
	}
}

func TestConfig_ValidateSSEIdleTimeout(t *testing.T) {
	tests := []struct {
		name    string
		timeout time.Duration
		wantErr string
	}{
		{"negative", -time.Second, "api: config: SSEIdleTimeout must not be negative"},
		{"zero is valid before defaults", 0, ""},
		{"default is valid", DefaultSSEIdleTimeout, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{BaseURL: "https://api.example.com", SSEIdleTimeout: tt.timeout}
			err := cfg.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Validate() = nil, want %q", tt.wantErr)
			}
			if err.Error() != tt.wantErr {
				t.Errorf("Validate() error = %q, want %q", err.Error(), tt.wantErr)
			}
		})
	}
}

func TestConfig_ValidateSSEReprobeInterval(t *testing.T) {
	tests := []struct {
		name     string
		interval time.Duration
		wantErr  string
	}{
		{"negative", -time.Second, "api: config: SSEReprobeInterval must not be negative"},
		{"below one second", 500 * time.Millisecond, "api: config: SSEReprobeInterval must be at least 1s"},
		{"one second is valid", 5 * time.Second, ""},
		{"zero is valid before defaults", 0, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{BaseURL: "https://api.example.com", SSEReprobeInterval: tt.interval}
			err := cfg.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Validate() = nil, want %q", tt.wantErr)
			}
			if err.Error() != tt.wantErr {
				t.Errorf("Validate() error = %q, want %q", err.Error(), tt.wantErr)
			}
		})
	}
}

func TestConfig_ValidateTLSCAFileExcludesSkipVerify(t *testing.T) {
	tests := []struct {
		name       string
		caFile     string
		skipVerify bool
		wantErr    string
	}{
		{"both set", "/etc/plexd/control-plane-ca.pem", true, "api: config: tls_ca_file and tls_insecure_skip_verify are mutually exclusive"},
		{"CA file alone", "/etc/plexd/control-plane-ca.pem", false, ""},
		{"skip verify alone", "", true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{
				BaseURL:               "https://api.example.com",
				TLSCAFile:             tt.caFile,
				TLSInsecureSkipVerify: tt.skipVerify,
			}
			err := cfg.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Validate() = nil, want %q", tt.wantErr)
			}
			if err.Error() != tt.wantErr {
				t.Errorf("Validate() error = %q, want %q", err.Error(), tt.wantErr)
			}
		})
	}
}

// Without verification a proxy or an uplink Node would hold the TLS session
// with the control plane, so neither is accepted beside skip-verify.
func TestConfig_ValidateSkipVerifyBehindAnIntermediary(t *testing.T) {
	uplink := UplinkConfig{
		NodeID:      "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1",
		Addresses:   []string{"192.0.2.10"},
		Port:        8443,
		Fingerprint: uplinkFingerprint,
	}
	tests := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{"with a proxy", Config{ProxyURL: "http://proxy.example:3128"}, "api: config: tls_insecure_skip_verify cannot be used with proxy_url"},
		{"with one uplink", Config{Uplinks: []UplinkConfig{uplink}}, "api: config: tls_insecure_skip_verify cannot be used with uplinks"},
		{"alone", Config{}, ""},
		{"with an empty uplinks list", Config{Uplinks: []UplinkConfig{}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.cfg
			cfg.BaseURL = "https://api.example.com"
			cfg.TLSInsecureSkipVerify = true
			err := cfg.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || err.Error() != tt.wantErr {
				t.Errorf("Validate() = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestConfig_ValidatePinnedKeys(t *testing.T) {
	// pin returns a valid pin of 32 bytes of b.
	pin := func(b byte) string {
		return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
	}
	eight := []string{pin(1), pin(2), pin(3), pin(4), pin(5), pin(6), pin(7), pin(8)}
	notAPin := func(i int) string {
		return fmt.Sprintf("api: config: pinned_keys[%d]: not 44 characters of padded standard base64 of 32 bytes", i)
	}
	tests := []struct {
		name       string
		baseURL    string
		skipVerify bool
		pins       []string
		wantErr    string
	}{
		{name: "nil", pins: nil},
		{name: "empty", pins: []string{}},
		{name: "one", pins: []string{uplinkFingerprint}},
		{name: "eight", pins: eight},
		{name: "nine", pins: append(slices.Clone(eight), pin(9)), wantErr: "api: config: pinned_keys holds 9 entries, at most 8"},
		{name: "43 characters", pins: []string{pin(1), uplinkFingerprint[:43]}, wantErr: notAPin(1)},
		{name: "unpadded", pins: []string{base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))}, wantErr: notAPin(0)},
		{name: "URL-safe", pins: []string{pin(1), pin(2), base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, 32))}, wantErr: notAPin(2)},
		{name: "31 bytes", pins: []string{base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 31))}, wantErr: notAPin(0)},
		{name: "a duplicate", pins: []string{pin(1), pin(1)}, wantErr: "api: config: pinned_keys[1]: already pinned_keys[0]"},
		{name: "an http base URL", baseURL: "http://api.example.com", pins: []string{pin(1)}, wantErr: "api: config: pinned_keys need an https base_url"},
		{name: "skip verify", skipVerify: true, pins: []string{pin(1)}, wantErr: "api: config: pinned_keys and tls_insecure_skip_verify are mutually exclusive"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{
				BaseURL:               cmp.Or(tt.baseURL, "https://api.example.com"),
				TLSInsecureSkipVerify: tt.skipVerify,
				PinnedKeys:            tt.pins,
			}
			err := cfg.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || err.Error() != tt.wantErr {
				t.Errorf("Validate() = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestConfig_ValidateProxyURL(t *testing.T) {
	for _, proxyURL := range []string{
		"http://proxy.example:3128",
		"https://proxy.example",
		"http://user:pass@proxy.example:3128",
		"http://proxy.example:3128/",
	} {
		cfg := Config{BaseURL: "https://cp.example", ProxyURL: proxyURL}
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate() with proxy_url %q = %v, want nil", proxyURL, err)
		}
	}
}

// Each case breaks one rule of the proxy settings. A case with more than one
// broken rule pins which of them is reported.
func TestConfig_ValidateProxyRefusals(t *testing.T) {
	const (
		noHost  = "api: config: proxy_url has no host"
		hasPath = "api: config: proxy_url must not carry a path, query or fragment"
	)
	tests := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{"CA file without a URL", Config{ProxyCAFile: "/ca.pem"}, "api: config: proxy_ca_file needs proxy_url"},
		{"password file without a URL", Config{ProxyPasswordFile: "/password"}, "api: config: proxy_password_file needs proxy_url"},
		{"both files without a URL", Config{ProxyCAFile: "/ca.pem", ProxyPasswordFile: "/password"}, "api: config: proxy_ca_file needs proxy_url"},
		{"unparsable URL", Config{ProxyURL: "http://proxy.example:31 28"}, "api: config: proxy_url is not a valid URL"},
		{"SOCKS", Config{ProxyURL: "socks5://proxy.example"}, `api: config: proxy_url: scheme "socks5" is not supported, want http or https`},
		{"no scheme", Config{ProxyURL: "//proxy.example:3128"}, `api: config: proxy_url: scheme "" is not supported, want http or https`},
		{"no host", Config{ProxyURL: "http://"}, noHost},
		{"port without a host", Config{ProxyURL: "http://:3128"}, noHost},
		{"path", Config{ProxyURL: "http://proxy.example/path"}, hasPath},
		{"query", Config{ProxyURL: "http://proxy.example?q=1"}, hasPath},
		{"fragment", Config{ProxyURL: "http://proxy.example#f"}, hasPath},
		{"plain-HTTP base URL", Config{BaseURL: "http://cp.example", ProxyURL: "http://proxy.example"}, "api: config: proxy_url needs an https base_url"},
		{"CA file for an http proxy", Config{ProxyURL: "http://proxy.example", ProxyCAFile: "/ca.pem"}, "api: config: proxy_ca_file needs an https proxy_url"},
		{"password file without credentials", Config{ProxyURL: "http://proxy.example", ProxyPasswordFile: "/password"}, "api: config: proxy_password_file needs a user name in proxy_url"},
		{"password file without a user name", Config{ProxyURL: "http://:pass@proxy.example", ProxyPasswordFile: "/password"}, "api: config: proxy_password_file needs a user name in proxy_url"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.cfg
			if cfg.BaseURL == "" {
				cfg.BaseURL = "https://cp.example"
			}
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("Validate() = nil, want %q", tt.wantErr)
			}
			if err.Error() != tt.wantErr {
				t.Errorf("Validate() error = %q, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestConfig_ValidateProxyURLNeverEchoed(t *testing.T) {
	for _, proxyURL := range []string{
		"http://user:hunter2@proxy.example:31 28",
		"socks5://user:hunter2@proxy.example",
	} {
		cfg := Config{BaseURL: "https://cp.example", ProxyURL: proxyURL}
		err := cfg.Validate()
		if err == nil {
			t.Errorf("Validate() with proxy_url %q = nil, want an error", proxyURL)
			continue
		}
		for _, secret := range []string{"hunter2", "user"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("Validate() error = %q, want it without %q", err, secret)
			}
		}
	}
}

func TestConfig_ValidateProxyNeedsHTTPSBaseURL(t *testing.T) {
	cfg := Config{BaseURL: "http://cp.example", ProxyURL: "http://proxy.example:3128"}
	const want = "api: config: proxy_url needs an https base_url"
	if err := cfg.Validate(); err == nil || err.Error() != want {
		t.Errorf("Validate() = %v, want %q", err, want)
	}
}

// uplinkFingerprint is a valid fingerprint: 32 bytes of 0x2a in padded
// standard base64.
const uplinkFingerprint = "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio="

// uplinksConfig parses doc, the api section of a configuration file, as
// plexd reads it.
func uplinksConfig(t *testing.T, doc string) Config {
	t.Helper()
	var cfg Config
	if err := yaml.Unmarshal([]byte(doc), &cfg); err != nil {
		t.Fatalf("yaml: %v", err)
	}
	return cfg
}

func TestConfig_Uplinks(t *testing.T) {
	t.Run("accepted", func(t *testing.T) {
		for name, doc := range map[string]string{
			"no uplinks key":  "base_url: https://cp.example\n",
			"an empty list":   "base_url: https://cp.example\nuplinks: []\n",
			"every member":    "base_url: https://cp.example\nuplinks:\n  - node_id: 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1\n    addresses: [192.0.2.10, 2001:db8::10, uplink.example]\n    port: 8443\n    priority: 0\n    fingerprint: " + uplinkFingerprint + "\n    access_key:\n      name: site-a\n      secret_file: /etc/plexd/uplink-a.secret\n",
			"no priority":     "base_url: https://cp.example\nuplinks:\n  - {node_id: 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1, addresses: [192.0.2.10], port: 8443, fingerprint: " + uplinkFingerprint + "}\n",
			"no access_key":   "base_url: https://cp.example\nuplinks:\n  - {node_id: 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1, addresses: [192.0.2.10], port: 8443, priority: 65535, fingerprint: " + uplinkFingerprint + "}\n",
			"uppercase id":    "base_url: https://cp.example\nuplinks:\n  - {node_id: 0190A8B8-A0C0-7A0A-8A0A-A0A0A0A0A0D1, addresses: [192.0.2.10], port: 8443, fingerprint: " + uplinkFingerprint + "}\n",
			"an IPv6 literal": "base_url: https://cp.example\nuplinks:\n  - {node_id: 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1, addresses: [\"2001:db8::1\"], port: 1, fingerprint: " + uplinkFingerprint + "}\n",
			"a host name":     "base_url: https://cp.example\nuplinks:\n  - {node_id: 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1, addresses: [uplink-a.site.example], port: 65535, fingerprint: " + uplinkFingerprint + "}\n",
		} {
			cfg := uplinksConfig(t, doc)
			if err := cfg.Validate(); err != nil {
				t.Errorf("%s: Validate() = %v, want nil", name, err)
			}
		}
	})

	t.Run("refused", func(t *testing.T) {
		valid := func() UplinkConfig {
			return UplinkConfig{
				NodeID:      "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1",
				Addresses:   []string{"192.0.2.10"},
				Port:        8443,
				Fingerprint: uplinkFingerprint,
				AccessKey:   &UplinkAccessKeyConfig{Name: "site-a", SecretFile: "/etc/plexd/uplink-a.secret"},
			}
		}
		with := func(change func(*UplinkConfig)) []UplinkConfig {
			u := valid()
			change(&u)
			return []UplinkConfig{u}
		}
		seventeen := make([]UplinkConfig, 17)
		for i := range seventeen {
			seventeen[i] = valid()
			seventeen[i].NodeID = fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0%02x", i)
		}
		other := valid()
		other.NodeID = "0190A8B8-A0C0-7A0A-8A0A-A0A0A0A0A0D1"
		priority := func(p int) *int { return &p }
		// The valid fingerprint in its unpadded and URL-safe forms, and 31
		// bytes in 44 characters with == padding.
		fp := "+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/8="
		if _, err := ParseUplinkFingerprint(fp); err != nil {
			t.Fatalf("the test's fingerprint %q is not valid: %v", fp, err)
		}
		const fpMsg = "fingerprint: not 44 characters of padded standard base64 of 32 bytes"

		tests := []struct {
			name    string
			baseURL string
			uplinks []UplinkConfig
			want    string
		}{
			{"17 entries", "", seventeen, "uplinks holds 17 entries, at most 16"},
			{"http base URL", "http://cp.example", []UplinkConfig{valid()}, "uplinks need an https base_url"},
			{"no UUID", "", with(func(u *UplinkConfig) { u.NodeID = "not-a-uuid" }), `uplinks[0]: node_id "not-a-uuid" is not a UUID`},
			{"ids differ in case only", "", []UplinkConfig{valid(), other}, `uplinks[1]: node_id "0190A8B8-A0C0-7A0A-8A0A-A0A0A0A0A0D1" is already the node_id of uplinks[0]`},
			{"0 addresses", "", with(func(u *UplinkConfig) { u.Addresses = nil }), "uplinks[0]: addresses holds 0 entries, want 1 to 8"},
			{"9 addresses", "", with(func(u *UplinkConfig) { u.Addresses = make([]string, 9) }), "uplinks[0]: addresses holds 9 entries, want 1 to 8"},
			{"empty address", "", with(func(u *UplinkConfig) { u.Addresses = []string{""} }), `uplinks[0]: addresses[0]: "" is not an IP literal or a host name`},
			{"address with a port", "", with(func(u *UplinkConfig) { u.Addresses = []string{"192.0.2.1", "10.0.0.1:8443"} }), `uplinks[0]: addresses[1]: "10.0.0.1:8443" is not an IP literal or a host name`},
			{"bracketed IPv6", "", with(func(u *UplinkConfig) { u.Addresses = []string{"[2001:db8::1]"} }), `uplinks[0]: addresses[0]: "[2001:db8::1]" is not an IP literal or a host name`},
			{"zone", "", with(func(u *UplinkConfig) { u.Addresses = []string{"fe80::1%eth0"} }), `uplinks[0]: addresses[0]: "fe80::1%eth0" is not an IP literal or a host name`},
			{"space", "", with(func(u *UplinkConfig) { u.Addresses = []string{"a b"} }), `uplinks[0]: addresses[0]: "a b" is not an IP literal or a host name`},
			{"port 0", "", with(func(u *UplinkConfig) { u.Port = 0 }), "uplinks[0]: port 0 is not 1 to 65535"},
			{"port 65536", "", with(func(u *UplinkConfig) { u.Port = 65536 }), "uplinks[0]: port 65536 is not 1 to 65535"},
			{"priority -1", "", with(func(u *UplinkConfig) { u.Priority = priority(-1) }), "uplinks[0]: priority -1 is not 0 to 65535"},
			{"priority 65536", "", with(func(u *UplinkConfig) { u.Priority = priority(65536) }), "uplinks[0]: priority 65536 is not 0 to 65535"},
			{"empty fingerprint", "", with(func(u *UplinkConfig) { u.Fingerprint = "" }), "uplinks[0]: " + fpMsg},
			{"43 characters", "", with(func(u *UplinkConfig) { u.Fingerprint = uplinkFingerprint[:43] }), "uplinks[0]: " + fpMsg},
			{"31 bytes", "", with(func(u *UplinkConfig) { u.Fingerprint = "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKg==" }), "uplinks[0]: " + fpMsg},
			{"unpadded", "", with(func(u *UplinkConfig) { u.Fingerprint = strings.TrimSuffix(fp, "=") }), "uplinks[0]: " + fpMsg},
			{"URL-safe", "", with(func(u *UplinkConfig) {
				u.Fingerprint = strings.NewReplacer("+", "-", "/", "_").Replace(fp)
			}), "uplinks[0]: " + fpMsg},
			{"empty key name", "", with(func(u *UplinkConfig) { u.AccessKey.Name = "" }), "uplinks[0]: access_key: name is required"},
			{"key name with a colon", "", with(func(u *UplinkConfig) { u.AccessKey.Name = "site:a" }), `uplinks[0]: access_key: name "site:a" holds a ':'`},
			{"no secret file", "", with(func(u *UplinkConfig) { u.AccessKey.SecretFile = "" }), "uplinks[0]: access_key: secret_file is required"},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				cfg := Config{BaseURL: cmp.Or(tt.baseURL, "https://cp.example"), Uplinks: tt.uplinks}
				err := cfg.Validate()
				if want := "api: config: " + tt.want; err == nil || err.Error() != want {
					t.Errorf("Validate() = %v, want %q", err, want)
				}
			})
		}
	})

	t.Run("NewControlPlane", func(t *testing.T) {
		entry := func(id string) UplinkConfig {
			return UplinkConfig{NodeID: id, Addresses: []string{"192.0.2.10"}, Port: 8443, Fingerprint: uplinkFingerprint}
		}
		c := newProxyClient(t, Config{BaseURL: "https://cp.example", Uplinks: []UplinkConfig{entry(strings.ToUpper(uplinkA))}}, discardLogger())
		if got := c.paths.local[0]; got.Priority != DefaultUplinkPriority || got.NodeID != uplinkA {
			t.Errorf("local route = priority %d, node id %q, want %d and %q", got.Priority, got.NodeID, DefaultUplinkPriority, uplinkA)
		}

		dir := t.TempDir()
		withSecret := func(file string) Config {
			u := entry(uplinkA)
			u.AccessKey = &UplinkAccessKeyConfig{Name: "site-a", SecretFile: file}
			return Config{BaseURL: "https://cp.example", Uplinks: []UplinkConfig{u}}
		}
		_, err := NewControlPlane(withSecret(filepath.Join(dir, "missing")), "1.2.3", discardLogger())
		if prefix := "api: config: uplinks[0]: access_key: secret_file:"; err == nil || !strings.HasPrefix(err.Error(), prefix) {
			t.Errorf("NewControlPlane with a missing secret file = %v, want it to start %q", err, prefix)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("NewControlPlane with a missing secret file = %v, want it to wrap fs.ErrNotExist", err)
		}

		short := filepath.Join(dir, "short")
		if err := os.WriteFile(short, []byte(strings.Repeat("s", 31)), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = NewControlPlane(withSecret(short), "1.2.3", discardLogger())
		if suffix := "holds no secret of 32 to 256 bytes of 0x21 to 0x7E"; err == nil || !strings.HasSuffix(err.Error(), suffix) {
			t.Errorf("NewControlPlane with a 31-byte secret = %v, want it to end %q", err, suffix)
		}
	})

	// The stand-in admits the secret alone, so a line end the file holds
	// would be refused with 407.
	t.Run("secret file line end", func(t *testing.T) {
		r := newUplinkRig(t, Config{})
		s := r.startStandin(t, proxytest.Options{Username: "site-a", Password: uplinkKeySecret})
		host, port := splitAddr(t, s.front.addr())
		file := filepath.Join(t.TempDir(), "secret")
		if err := os.WriteFile(file, []byte(uplinkKeySecret+"\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		c := newProxyClient(t, Config{
			BaseURL:   r.cp.URL,
			TLSCAFile: r.ca.File(),
			Uplinks: []UplinkConfig{{
				NodeID: uplinkA, Addresses: []string{host}, Port: port,
				Fingerprint: base64.StdEncoding.EncodeToString(s.pin[:]),
				AccessKey:   &UplinkAccessKeyConfig{Name: "site-a", SecretFile: file},
			}},
		}, discardLogger())
		gateDirect(t, c).down.Store(true)

		if err := getHealth(c); err != nil {
			t.Fatalf("GetJSON through the local route: %v", err)
		}
		if stats := s.proxy.Stats(); stats.Tunnels != 1 || stats.RefusedAuth != 0 {
			t.Errorf("stand-in stats = %+v, want 1 tunnel and no 407", stats)
		}
	})
}

// Discovery is on unless the configuration turns it off, and stays inert
// where it could not run. Only an explicit enabled: true is refused there.
// Whether it could run does not depend on the key, so a delivered
// discovery_enabled: true can be refused where it could not.
func TestConfig_Discovery(t *testing.T) {
	const (
		httpsBase  = "base_url: https://cp.example\n"
		httpBase   = "base_url: http://cp.example\n"
		skipVerify = "tls_insecure_skip_verify: true\n"
	)
	tests := []struct {
		name         string
		doc          string
		wantEnabled  bool
		wantActive   bool
		wantPossible bool
		wantErr      string
	}{
		{name: "no discovery key", doc: httpsBase, wantEnabled: true, wantActive: true, wantPossible: true},
		{name: "an empty block", doc: httpsBase + "discovery: {}\n", wantEnabled: true, wantActive: true, wantPossible: true},
		{name: "enabled", doc: httpsBase + "discovery: {enabled: true}\n", wantEnabled: true, wantActive: true, wantPossible: true},
		{name: "disabled", doc: httpsBase + "discovery: {enabled: false}\n", wantPossible: true},
		{name: "an http base URL with the key unset", doc: httpBase, wantEnabled: true},
		{name: "skip verify with the key unset", doc: httpsBase + skipVerify, wantEnabled: true},
		{name: "disabled with an http base URL", doc: httpBase + "discovery: {enabled: false}\n"},
		{name: "disabled beside skip verify", doc: httpsBase + skipVerify + "discovery: {enabled: false}\n"},
		{
			name: "enabled beside skip verify", doc: httpsBase + skipVerify + "discovery: {enabled: true}\n",
			wantEnabled: true, wantErr: "api: config: tls_insecure_skip_verify cannot be used with discovery",
		},
		{
			name: "enabled with an http base URL", doc: httpBase + "discovery: {enabled: true}\n",
			wantEnabled: true, wantErr: "api: config: discovery needs an https base_url",
		},
		{
			name: "enabled beside skip verify with an http base URL", doc: httpBase + skipVerify + "discovery: {enabled: true}\n",
			wantEnabled: true, wantErr: "api: config: tls_insecure_skip_verify cannot be used with discovery",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := uplinksConfig(t, tt.doc)
			if got := cfg.Discovery.IsEnabled(); got != tt.wantEnabled {
				t.Errorf("IsEnabled() = %v, want %v", got, tt.wantEnabled)
			}
			if got := cfg.DiscoveryActive(); got != tt.wantActive {
				t.Errorf("DiscoveryActive() = %v, want %v", got, tt.wantActive)
			}
			if got := cfg.DiscoveryPossible(); got != tt.wantPossible {
				t.Errorf("DiscoveryPossible() = %v, want %v", got, tt.wantPossible)
			}
			err := cfg.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || err.Error() != tt.wantErr {
				t.Errorf("Validate() = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestValidUplinkAccessKeySecret(t *testing.T) {
	tests := []struct {
		s    string
		want bool
	}{
		{strings.Repeat("a", 31), false},
		{strings.Repeat("a", 32), true},
		{strings.Repeat("~", 256), true},
		{strings.Repeat("!", 257), false},
		{strings.Repeat("a", 31) + " ", false},
		{strings.Repeat("a", 31) + "\x7f", false},
		{strings.Repeat("a", 31) + "\n", false},
		{strings.Repeat("a", 31) + "é", false},
	}
	for _, tt := range tests {
		if got := ValidUplinkAccessKeySecret([]byte(tt.s)); got != tt.want {
			t.Errorf("ValidUplinkAccessKeySecret(%q) = %v, want %v", tt.s, got, tt.want)
		}
	}
}
