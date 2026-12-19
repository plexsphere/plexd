package tunnel

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestConfig_Defaults(t *testing.T) {
	cfg := Config{}
	cfg.ApplyDefaults()

	if !cfg.Enabled {
		t.Error("Enabled = false, want true")
	}
	if cfg.MaxSessions != DefaultMaxSessions {
		t.Errorf("MaxSessions = %d, want %d", cfg.MaxSessions, DefaultMaxSessions)
	}
	if cfg.DefaultTimeout != DefaultTimeout {
		t.Errorf("DefaultTimeout = %v, want %v", cfg.DefaultTimeout, DefaultTimeout)
	}
}

func TestConfig_DefaultsPreserveExplicitDisabled(t *testing.T) {
	cfg := Config{
		Enabled:     false,
		MaxSessions: 5,
	}
	cfg.ApplyDefaults()

	if cfg.Enabled {
		t.Error("Enabled = true, want false when explicitly configured with non-zero MaxSessions")
	}
}

// TestConfig_ExplicitDisabledWithoutMaxSessions pins that a file that switches
// tunneling off is obeyed whatever other key it sets: an operator who writes
// enabled: false and nothing else must not serve sessions.
func TestConfig_ExplicitDisabledWithoutMaxSessions(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want bool
	}{
		{"no tunnel block", "{}", true},
		{"empty tunnel block", "tunnel: {}", true},
		{"enabled false alone", "tunnel: {enabled: false}", false},
		{"enabled false with another key", "tunnel: {enabled: false, default_timeout: 1h}", false},
		{"enabled false with max_sessions 0", "tunnel: {enabled: false, max_sessions: 0}", false},
		{"enabled false with max_sessions", "tunnel: {enabled: false, max_sessions: 5}", false},
		{"enabled true alone", "tunnel: {enabled: true}", true},
		{"another key alone", "tunnel: {ssh_sessions_enabled: false}", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var file struct {
				Tunnel Config `yaml:"tunnel"`
			}
			if err := yaml.Unmarshal([]byte(tt.yaml), &file); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			cfg := file.Tunnel
			cfg.ApplyDefaults()
			if cfg.Enabled != tt.want {
				t.Errorf("Enabled = %v, want %v", cfg.Enabled, tt.want)
			}
			if cfg.MaxSessions == 0 || cfg.DefaultTimeout == 0 {
				t.Errorf("MaxSessions = %d, DefaultTimeout = %v, want the defaults filled in", cfg.MaxSessions, cfg.DefaultTimeout)
			}
			if err := cfg.Validate(); err != nil {
				t.Errorf("Validate: %v", err)
			}
		})
	}
}

func TestConfig_DefaultsPreserveExisting(t *testing.T) {
	cfg := Config{
		MaxSessions: 20,
	}
	cfg.ApplyDefaults()

	if cfg.MaxSessions != 20 {
		t.Errorf("MaxSessions = %d, want %d", cfg.MaxSessions, 20)
	}
}

func TestConfig_ValidateRejectsInvalidMaxSessions(t *testing.T) {
	cfg := Config{
		Enabled:        true,
		MaxSessions:    0,
		DefaultTimeout: 5 * time.Minute,
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() = nil, want error for MaxSessions 0")
	}
	want := "tunnel: config: MaxSessions must be positive when enabled"
	if err.Error() != want {
		t.Errorf("Validate() error = %q, want %q", err.Error(), want)
	}

	cfg = Config{
		Enabled:        true,
		MaxSessions:    -1,
		DefaultTimeout: 5 * time.Minute,
	}
	err = cfg.Validate()
	if err == nil {
		t.Fatal("Validate() = nil, want error for MaxSessions -1")
	}
	if err.Error() != want {
		t.Errorf("Validate() error = %q, want %q", err.Error(), want)
	}
}

func TestConfig_ValidateRejectsShortTimeout(t *testing.T) {
	cfg := Config{
		Enabled:        true,
		MaxSessions:    10,
		DefaultTimeout: 30 * time.Second,
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() = nil, want error for DefaultTimeout < 1m")
	}
	want := "tunnel: config: DefaultTimeout must be at least 1m when enabled"
	if err.Error() != want {
		t.Errorf("Validate() error = %q, want %q", err.Error(), want)
	}
}

func TestConfig_ValidateDisabledSkipsValidation(t *testing.T) {
	cfg := Config{
		Enabled:        false,
		MaxSessions:    0,
		DefaultTimeout: 0,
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
		Enabled:        true,
		MaxSessions:    50,
		DefaultTimeout: 10 * time.Minute,
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate() = %v, want nil", err)
	}
}

func TestConfig_SSHSessionsAllowed(t *testing.T) {
	for _, tc := range []struct {
		name string
		yaml string
		want bool
	}{
		{"key absent", "enabled: true\n", true},
		{"explicit true", "ssh_sessions_enabled: true\n", true},
		{"explicit false", "ssh_sessions_enabled: false\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg Config
			if err := yaml.Unmarshal([]byte(tc.yaml), &cfg); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if got := cfg.SSHSessionsAllowed(); got != tc.want {
				t.Errorf("SSHSessionsAllowed() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestConfig_DesktopSessionsAllowed(t *testing.T) {
	for _, tc := range []struct {
		name string
		yaml string
		want bool
	}{
		{"empty block", "{}", true},
		{"explicit true", "desktop_sessions_enabled: true\n", true},
		{"explicit false", "desktop_sessions_enabled: false\n", false},
		{"tunneling off", "enabled: false\n", false},
		{"tunneling off and desktop on", "enabled: false\ndesktop_sessions_enabled: true\n", false},
		{"ssh sessions off", "ssh_sessions_enabled: false\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg Config
			if err := yaml.Unmarshal([]byte(tc.yaml), &cfg); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			cfg.ApplyDefaults()
			if got := cfg.DesktopSessionsAllowed(); got != tc.want {
				t.Errorf("DesktopSessionsAllowed() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestConfig_ValidateSessionSigningPublicKey(t *testing.T) {
	valid := base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
	const prefix = "tunnel: config: session_signing_public_key: "

	for _, tc := range []struct {
		name    string
		enabled bool
		key     string
		wantErr bool
	}{
		{"empty", true, "", false},
		{"valid", true, valid, false},
		{"invalid", true, "not base64!", true},
		{"invalid under enabled: false", false, "not base64!", true},
		{"short key", true, base64.StdEncoding.EncodeToString(make([]byte, 31)), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{Enabled: tc.enabled, MaxSessions: 1, DefaultTimeout: time.Minute, SessionSigningPublicKey: tc.key}
			err := cfg.Validate()
			if !tc.wantErr {
				if err != nil {
					t.Errorf("Validate() error: %v", err)
				}
				return
			}
			if err == nil || !strings.HasPrefix(err.Error(), prefix) {
				t.Errorf("Validate() error = %v, want prefix %q", err, prefix)
			}
		})
	}
}

func TestConfig_NewDesktopSession(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		for _, doc := range []string{"{}", "new_desktop_session: \"\"\n", "enabled: false\n"} {
			var cfg Config
			if err := yaml.Unmarshal([]byte(doc), &cfg); err != nil {
				t.Fatalf("unmarshal %q: %v", doc, err)
			}
			cfg.ApplyDefaults()
			if cfg.NewDesktopSession != NewDesktopSessionAuto {
				t.Errorf("%q: NewDesktopSession = %q, want %q", doc, cfg.NewDesktopSession, NewDesktopSessionAuto)
			}
			if err := cfg.Validate(); err != nil {
				t.Errorf("%q: Validate() = %v, want nil", doc, err)
			}
		}
	})

	const want = "tunnel: config: new_desktop_session: want auto, gnome or the name of an X session"
	for _, tc := range []struct {
		name  string
		value string
		ok    bool
	}{
		{"empty", "", true},
		{"auto", "auto", true},
		{"gnome", "gnome", true},
		{"an X session", "xfce", true},
		{"dots, plus and dash", "ubuntu-xorg.2+x_y", true},
		{"64 characters", strings.Repeat("a", 64), true},
		{"a path", "../x", false},
		{"65 characters", strings.Repeat("a", 65), false},
		{"a space", "my session", false},
		{"a leading dot", ".hidden", false},
		{"a slash", "x/y", false},
	} {
		for _, enabled := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s enabled=%v", tc.name, enabled), func(t *testing.T) {
				cfg := Config{Enabled: enabled, MaxSessions: 1, DefaultTimeout: time.Minute, NewDesktopSession: tc.value}
				err := cfg.Validate()
				switch {
				case tc.ok && err != nil:
					t.Errorf("Validate() = %v, want nil", err)
				case !tc.ok && (err == nil || err.Error() != want):
					t.Errorf("Validate() = %v, want %q", err, want)
				}
			})
		}
	}
}
