package api

import (
	"strings"
	"testing"
	"time"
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
