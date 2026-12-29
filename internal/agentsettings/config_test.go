package agentsettings

import (
	"slices"
	"testing"
	"time"
)

// TestCatalog pins the keys in catalog order. The report lists its
// entries in this order, and the control plane refuses a key outside it.
func TestCatalog(t *testing.T) {
	want := []string{"log_level", "heartbeat_interval", "reconcile_interval", "proxy", "uplink_choice", "discovery_enabled", "stun_servers", "ntp_servers"}
	if !slices.Equal(Catalog, want) {
		t.Errorf("Catalog = %q, want %q", Catalog, want)
	}
}

// TestConfig_ApplyDefaults covers the defaults of an omitted section: a trial
// window of 2m, consent left unset so it reads as true, and no pins. A
// trial_timeout the operator wrote stays.
func TestConfig_ApplyDefaults(t *testing.T) {
	var c Config
	c.ApplyDefaults()
	if c.TrialTimeout != DefaultTrialTimeout || DefaultTrialTimeout != 2*time.Minute {
		t.Errorf("TrialTimeout = %s, want 2m", c.TrialTimeout)
	}
	if c.Accept != nil {
		t.Errorf("Accept = %v, want nil: defaulting must not turn an omitted key into an explicit one", *c.Accept)
	}
	if c.Pinned != nil {
		t.Errorf("Pinned = %q, want nil", c.Pinned)
	}

	c = Config{TrialTimeout: 45 * time.Second}
	c.ApplyDefaults()
	if c.TrialTimeout != 45*time.Second {
		t.Errorf("TrialTimeout = %s, want the configured 45s", c.TrialTimeout)
	}
}

// TestConfig_Validate covers each rule: a pinned entry outside the catalog,
// an entry listed twice, and a trial_timeout outside 30s to 1h, each named by
// the error, and the bounds themselves, which are inside.
func TestConfig_Validate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{name: "defaults", cfg: Config{}},
		{name: "every key pinned", cfg: Config{Pinned: slices.Clone(Catalog)}},
		{name: "lower bound", cfg: Config{TrialTimeout: 30 * time.Second}},
		{name: "upper bound", cfg: Config{TrialTimeout: time.Hour}},
		{
			name:    "a key outside the catalog",
			cfg:     Config{Pinned: []string{KeyProxy, "api_base_url"}},
			wantErr: `agentsettings: config: pinned[1]: "api_base_url" is not a setting key`,
		},
		{
			name:    "an empty entry",
			cfg:     Config{Pinned: []string{KeyLogLevel, ""}},
			wantErr: `agentsettings: config: pinned[1]: "" is not a setting key`,
		},
		{
			name:    "a key in another case",
			cfg:     Config{Pinned: []string{"Proxy"}},
			wantErr: `agentsettings: config: pinned[0]: "Proxy" is not a setting key`,
		},
		{
			name:    "a key listed twice",
			cfg:     Config{Pinned: []string{KeyProxy, KeyProxy}},
			wantErr: `agentsettings: config: pinned[1]: "proxy" is listed twice`,
		},
		{
			name:    "a key listed twice apart",
			cfg:     Config{Pinned: []string{KeyUplinkChoice, KeyLogLevel, KeyUplinkChoice}},
			wantErr: `agentsettings: config: pinned[2]: "uplink_choice" is listed twice`,
		},
		{
			name:    "trial_timeout below the bound",
			cfg:     Config{TrialTimeout: 29 * time.Second},
			wantErr: "agentsettings: config: trial_timeout: 29s is outside 30s to 1h",
		},
		{
			name:    "trial_timeout above the bound",
			cfg:     Config{TrialTimeout: 61 * time.Minute},
			wantErr: "agentsettings: config: trial_timeout: 1h1m0s is outside 30s to 1h",
		},
		{
			name:    "a negative trial_timeout",
			cfg:     Config{TrialTimeout: -time.Minute},
			wantErr: "agentsettings: config: trial_timeout: -1m0s is outside 30s to 1h",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.cfg.ApplyDefaults()
			err := tt.cfg.Validate()
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("Validate() = %v, want nil", err)
			case tt.wantErr != "" && err == nil:
				t.Errorf("Validate() = nil, want %q", tt.wantErr)
			case tt.wantErr != "" && err.Error() != tt.wantErr:
				t.Errorf("Validate() = %q, want %q", err.Error(), tt.wantErr)
			}
		})
	}
}

// TestConfig_Accepts covers the consent: an unset accept reads as true, so a
// host without the section takes delivered settings, and only an explicit
// false refuses them.
func TestConfig_Accepts(t *testing.T) {
	yes, no := true, false
	tests := []struct {
		name   string
		accept *bool
		want   bool
	}{
		{name: "unset", want: true},
		{name: "true", accept: &yes, want: true},
		{name: "false", accept: &no, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Config{Accept: tt.accept}
			if got := c.Accepts(); got != tt.want {
				t.Errorf("Accepts() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestConfig_IsPinned covers the pin lookup: a listed key is pinned, any
// other key and every key of an empty list are not.
func TestConfig_IsPinned(t *testing.T) {
	c := Config{Pinned: []string{KeyLogLevel, KeyProxy}}
	for _, key := range Catalog {
		want := key == KeyLogLevel || key == KeyProxy
		if got := c.IsPinned(key); got != want {
			t.Errorf("IsPinned(%q) = %v, want %v", key, got, want)
		}
	}
	var empty Config
	for _, key := range Catalog {
		if empty.IsPinned(key) {
			t.Errorf("IsPinned(%q) = true on an empty list, want false", key)
		}
	}
}
