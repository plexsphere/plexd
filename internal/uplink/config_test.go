package uplink

import (
	"fmt"
	"reflect"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestConfig_ParsesTheExample(t *testing.T) {
	const example = `
uplink:
  enabled: false            # consent to serve a role the pull assigns
  allowed_sources: []       # upper bound on the pull's ranges; unset or [] means no local bound
  access_keys:              # keys accepted beside the pull's
    - name: site-local
      secret_file: /etc/plexd/uplink-site-local.key
`
	var doc struct {
		Uplink Config `yaml:"uplink"`
	}
	if err := yaml.Unmarshal([]byte(example), &doc); err != nil {
		t.Fatalf("yaml.Unmarshal: %v", err)
	}
	want := Config{
		AllowedSources: []string{},
		AccessKeys:     []AccessKeyConfig{{Name: "site-local", SecretFile: "/etc/plexd/uplink-site-local.key"}},
	}
	if !reflect.DeepEqual(doc.Uplink, want) {
		t.Errorf("got %+v, want %+v", doc.Uplink, want)
	}
	if err := doc.Uplink.Validate(); err != nil {
		t.Errorf("Validate() = %v, want nil", err)
	}
}

func TestConfig_AbsentSection(t *testing.T) {
	var doc struct {
		Uplink Config `yaml:"uplink"`
	}
	if err := yaml.Unmarshal([]byte("log_level: info\n"), &doc); err != nil {
		t.Fatalf("yaml.Unmarshal: %v", err)
	}
	c := doc.Uplink
	if c.Enabled || c.AllowedSources != nil || c.AccessKeys != nil {
		t.Errorf("got %+v, want Enabled false and nil AllowedSources and AccessKeys", c)
	}
	if err := c.Validate(); err != nil {
		t.Errorf("Validate() = %v, want nil", err)
	}
}

func TestConfig_Validate(t *testing.T) {
	key := func(name string) AccessKeyConfig {
		return AccessKeyConfig{Name: name, SecretFile: "/etc/plexd/" + name + ".key"}
	}
	sources := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("10.%d.0.0/16", i)
		}
		return out
	}
	keys := func(n int) []AccessKeyConfig {
		out := make([]AccessKeyConfig, n)
		for i := range out {
			out[i] = key(fmt.Sprintf("k%d", i))
		}
		return out
	}
	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{"32 sources", Config{AllowedSources: sources(32)}, ""},
		{"33 sources", Config{AllowedSources: sources(33)}, "uplink: config: allowed_sources holds 33 entries, at most 32"},
		{"host bits", Config{AllowedSources: []string{"10.0.0.0/8", "192.168.0.0/16", "10.0.0.1/8"}}, `uplink: config: allowed_sources[2]: "10.0.0.1/8" is not a prefix without host bits`},
		{"not a CIDR", Config{AllowedSources: []string{"not-a-cidr"}}, `uplink: config: allowed_sources[0]: "not-a-cidr" is not a prefix without host bits`},
		{"an address without a length", Config{AllowedSources: []string{"10.0.0.1"}}, `uplink: config: allowed_sources[0]: "10.0.0.1" is not a prefix without host bits`},
		{"IPv6", Config{AllowedSources: []string{"2001:db8::/32", "0.0.0.0/0"}}, ""},
		{"8 keys", Config{AccessKeys: keys(8)}, ""},
		{"9 keys", Config{AccessKeys: keys(9)}, "uplink: config: access_keys holds 9 entries, at most 8"},
		{"an empty name", Config{AccessKeys: []AccessKeyConfig{key("a"), {SecretFile: "/k"}}}, "uplink: config: access_keys[1]: name is required"},
		{"a name with a colon", Config{AccessKeys: []AccessKeyConfig{key("a"), key("b:c")}}, `uplink: config: access_keys[1]: name "b:c" holds a ':'`},
		{"a name used twice", Config{AccessKeys: []AccessKeyConfig{key("a"), key("a")}}, `uplink: config: access_keys[1]: name "a" is already the name of access_keys[0]`},
		{"an empty secret_file", Config{AccessKeys: []AccessKeyConfig{key("a"), {Name: "b"}}}, "uplink: config: access_keys[1]: secret_file is required"},
		// Names are checked before secret files.
		{"a bad name behind an empty secret_file", Config{AccessKeys: []AccessKeyConfig{{Name: "a"}, key("b:c")}}, `uplink: config: access_keys[1]: name "b:c" holds a ':'`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate()
			got := ""
			if err != nil {
				got = err.Error()
			}
			if got != tt.want {
				t.Errorf("Validate() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestConfig_AnnounceEnabled(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want bool
	}{
		{"no announce key", "uplink:\n  enabled: true\n", true},
		{"announce: false", "uplink:\n  enabled: true\n  announce: false\n", false},
		{"announce: true", "uplink:\n  enabled: true\n  announce: true\n", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var doc struct {
				Uplink Config `yaml:"uplink"`
			}
			if err := yaml.Unmarshal([]byte(tt.yaml), &doc); err != nil {
				t.Fatalf("yaml.Unmarshal: %v", err)
			}
			if got := doc.Uplink.AnnounceEnabled(); got != tt.want {
				t.Errorf("AnnounceEnabled() = %v, want %v", got, tt.want)
			}
			if err := doc.Uplink.Validate(); err != nil {
				t.Errorf("Validate() = %v, want nil", err)
			}
		})
	}
}
