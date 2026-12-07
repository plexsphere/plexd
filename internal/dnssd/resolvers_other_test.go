//go:build !windows

package dnssd

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// useResolvConf points resolvConfPath at a file in a fresh directory that
// holds content, or at a file that does not exist when content is nil, and
// puts the path back when the test ends.
func useResolvConf(t *testing.T, content *string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "resolv.conf")
	if content != nil {
		if err := os.WriteFile(path, []byte(*content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := resolvConfPath
	resolvConfPath = path
	t.Cleanup(func() { resolvConfPath = old })
}

func TestSystemResolvers_ResolvConf(t *testing.T) {
	tests := []struct {
		name        string
		content     string
		wantServers []string
		wantDomains []string
	}{
		{
			name: "fixture",
			content: "# generated\n" +
				"; another comment\n" +
				"nameserver 192.0.2.53\n" +
				"nameserver 2001:db8::53\n" +
				"nameserver 198.51.100.53\n" +
				"nameserver 203.0.113.53\n" +
				"domain c.example\n" +
				"search a.example B.Example. a.example local x.local bad!label\n" +
				"options edns0 trust-ad\n",
			wantServers: []string{"192.0.2.53:53", "[2001:db8::53]:53", "198.51.100.53:53"},
			wantDomains: []string{"a.example", "b.example"},
		},
		{
			name:        "seventh valid domain dropped",
			content:     "nameserver 192.0.2.53\nsearch d1.example d2.example d3.example d4.example d5.example d6.example d7.example\n",
			wantServers: []string{"192.0.2.53:53"},
			wantDomains: []string{"d1.example", "d2.example", "d3.example", "d4.example", "d5.example", "d6.example"},
		},
		{
			name:        "last domain line wins",
			content:     "search a.example b.example\ndomain C.example\n",
			wantDomains: []string{"c.example"},
		},
		{
			name:        "line without a value ignored",
			content:     "search a.example\nsearch\ndomain\n",
			wantDomains: []string{"a.example"},
		},
		{
			name: "nameservers that are no address literal skipped",
			content: "nameserver resolver.example\n" +
				"nameserver 2001:db8::1%eth0\n" +
				"nameserver 192.0.2.1%eth0\n" +
				"#nameserver 192.0.2.2\n" +
				"nameserver fe80::53%eth0\n" +
				"nameserver 192.0.2.53\n",
			wantServers: []string{"[fe80::53%eth0]:53", "192.0.2.53:53"},
		},
		{
			name:    "empty",
			content: "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			useResolvConf(t, &tc.content)
			rc, err := systemResolvers("plexd0")
			if err != nil {
				t.Fatalf("systemResolvers: %v", err)
			}
			var servers []string
			for _, s := range rc.servers {
				servers = append(servers, s.String())
			}
			if !slices.Equal(servers, tc.wantServers) {
				t.Errorf("servers = %q, want %q", servers, tc.wantServers)
			}
			if !slices.Equal(rc.domains, tc.wantDomains) {
				t.Errorf("domains = %q, want %q", rc.domains, tc.wantDomains)
			}
		})
	}

	t.Run("missing", func(t *testing.T) {
		useResolvConf(t, nil)
		rc, err := systemResolvers("plexd0")
		if err == nil || !strings.HasPrefix(err.Error(), "dnssd: resolver configuration:") || !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("systemResolvers = %+v, %v, want an error that starts %q and wraps fs.ErrNotExist", rc, err, "dnssd: resolver configuration:")
		}
	})
}
