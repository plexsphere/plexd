//go:build windows

package dnssd

import (
	"strings"
	"testing"
)

// TestSystemResolvers_Windows reads the runner's real resolver
// configuration. It calls systemResolvers itself, not the readResolvers
// seam that TestMain replaced; it only reads and needs no privilege.
func TestSystemResolvers_Windows(t *testing.T) {
	rc, err := systemResolvers("")
	if err != nil {
		t.Fatalf("systemResolvers: %v", err)
	}
	t.Logf("servers %v, domains %q", rc.servers, rc.domains)
	if len(rc.servers) == 0 || len(rc.servers) > maxResolvers {
		t.Errorf("servers = %v, want 1 to %d", rc.servers, maxResolvers)
	}
	for _, s := range rc.servers {
		if s.Port() != 53 || !s.Addr().IsValid() {
			t.Errorf("server %v, want an address at port 53", s)
		}
	}
	if len(rc.domains) > maxDomains {
		t.Errorf("domains = %q, want at most %d", rc.domains, maxDomains)
	}
	for _, d := range rc.domains {
		if !validDomain(d) || d != strings.ToLower(d) || d == "local" || strings.HasSuffix(d, ".local") {
			t.Errorf("domain %q does not pass the name check", d)
		}
	}
}
