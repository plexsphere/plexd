package policy

import (
	"testing"

	"gopkg.in/yaml.v3"
)

// boolPtr returns a pointer to b, for setting Config.Enabled explicitly.
func boolPtr(b bool) *bool { return &b }

func TestConfig_Defaults(t *testing.T) {
	cfg := Config{}
	cfg.ApplyDefaults()

	if !cfg.IsEnabled() {
		t.Error("IsEnabled() = false, want true")
	}
	if cfg.ChainName != DefaultChainName {
		t.Errorf("ChainName = %q, want %q", cfg.ChainName, DefaultChainName)
	}
}

// An operator's explicit `enabled: false` is the only way to run a node without
// the deny-by-default baseline, so ApplyDefaults must not turn it back on — not
// even on a config that sets nothing else. ChainName used to double as the
// "explicitly constructed" marker, which made a bare `enabled: false` silently
// enabled again.
func TestConfig_DefaultsPreserveExplicitDisabled(t *testing.T) {
	cfg := Config{Enabled: boolPtr(false)}
	cfg.ApplyDefaults()

	if cfg.IsEnabled() {
		t.Error("IsEnabled() = true, want false after an explicit enabled: false")
	}
	if cfg.ChainName != DefaultChainName {
		t.Errorf("ChainName = %q, want %q (defaulted even while disabled)", cfg.ChainName, DefaultChainName)
	}
}

// The converse: naming a chain says nothing about whether enforcement is
// wanted, so a config that sets only ChainName stays enabled.
func TestConfig_DefaultsPreserveExisting(t *testing.T) {
	cfg := Config{ChainName: "CUSTOM-CHAIN"}
	cfg.ApplyDefaults()

	if cfg.ChainName != "CUSTOM-CHAIN" {
		t.Errorf("ChainName = %q, want %q", cfg.ChainName, "CUSTOM-CHAIN")
	}
	if !cfg.IsEnabled() {
		t.Error("IsEnabled() = false, want true when only ChainName was set")
	}
}

func TestConfig_IsEnabled(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want bool
	}{
		{"unset", Config{}, true},
		{"explicit true", Config{Enabled: boolPtr(true)}, true},
		{"explicit false", Config{Enabled: boolPtr(false)}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cfg.IsEnabled(); got != tt.want {
				t.Errorf("IsEnabled() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestConfig_ValidateRejectsEmptyChainName(t *testing.T) {
	cfg := Config{
		Enabled:   boolPtr(true),
		ChainName: "",
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() = nil, want error for empty ChainName")
	}
	want := "policy: config: ChainName must not be empty when enabled"
	if err.Error() != want {
		t.Errorf("Validate() error = %q, want %q", err.Error(), want)
	}
}

func TestConfig_ValidateDisabledSkipsValidation(t *testing.T) {
	cfg := Config{
		Enabled:   boolPtr(false),
		ChainName: "",
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate() = %v, want nil for disabled config", err)
	}
}

func TestConfig_ValidateAcceptsDefaults(t *testing.T) {
	cfg := Config{}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate() = %v, want nil", err)
	}
}

func TestConfig_ValidateAcceptsCustomValues(t *testing.T) {
	cfg := Config{
		Enabled:   boolPtr(true),
		ChainName: "MY-CUSTOM-CHAIN",
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate() = %v, want nil", err)
	}
}

// TestConfig_OpenHostFirewallEnabled proves that an unset open_host_firewall
// reads as enabled, and that an explicit false survives ApplyDefaults.
func TestConfig_OpenHostFirewallEnabled(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want bool
	}{
		{"unset", Config{}, true},
		{"explicit true", Config{OpenHostFirewall: boolPtr(true)}, true},
		{"explicit false", Config{OpenHostFirewall: boolPtr(false)}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.cfg.ApplyDefaults()
			if got := tt.cfg.OpenHostFirewallEnabled(); got != tt.want {
				t.Errorf("OpenHostFirewallEnabled() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestConfig_OpenHostFirewallYAML proves that the key open_host_firewall
// parses from YAML: false survives parsing and ApplyDefaults, and true and
// an absent key leave opening on.
func TestConfig_OpenHostFirewallYAML(t *testing.T) {
	for _, tt := range []struct {
		doc  string
		want bool
	}{
		{"open_host_firewall: false\n", false},
		{"open_host_firewall: true\n", true},
		{"enabled: true\n", true},
	} {
		var cfg Config
		if err := yaml.Unmarshal([]byte(tt.doc), &cfg); err != nil {
			t.Fatalf("yaml.Unmarshal(%q): %v", tt.doc, err)
		}
		cfg.ApplyDefaults()
		if got := cfg.OpenHostFirewallEnabled(); got != tt.want {
			t.Errorf("OpenHostFirewallEnabled() for %q = %v, want %v", tt.doc, got, tt.want)
		}
	}
}
