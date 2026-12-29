package timeserver

import "testing"

func TestConfig_IsEnabled(t *testing.T) {
	yes, no := true, false
	for _, tt := range []struct {
		name string
		cfg  Config
		want bool
	}{
		{"absent", Config{}, true},
		{"true", Config{Enabled: &yes}, true},
		{"false", Config{Enabled: &no}, false},
	} {
		if got := tt.cfg.IsEnabled(); got != tt.want {
			t.Errorf("%s: IsEnabled() = %v, want %v", tt.name, got, tt.want)
		}
	}
}
