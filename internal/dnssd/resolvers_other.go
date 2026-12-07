//go:build !windows

package dnssd

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
)

// resolvConfPath is the resolver configuration systemResolvers reads.
// Tests point it at a fixture.
var resolvConfPath = "/etc/resolv.conf"

// systemResolvers reads the resolver configuration at resolvConfPath, as
// parseResolvConf describes. The mesh interface's name it takes is not
// used: the file names servers and domains, not the interfaces they belong
// to. A file that cannot be read is an error.
func systemResolvers(string) (resolverConfig, error) {
	data, err := os.ReadFile(resolvConfPath)
	if err != nil {
		return resolverConfig{}, fmt.Errorf("dnssd: resolver configuration: %w", err)
	}
	return parseResolvConf(string(data)), nil
}

// parseResolvConf reads a resolv.conf as glibc does. A line that starts
// with '#' or ';' is a comment. The first maxResolvers "nameserver" lines
// that name an IPv4 or IPv6 literal, with a zone only on an IPv6
// link-local address, give the servers at port 53; other nameserver lines
// are skipped. The last "search" or "domain" line with a value gives the
// search domains: a search line's every field, a domain line's first.
// browseDomains then picks the domains to browse from them.
func parseResolvConf(data string) resolverConfig {
	var rc resolverConfig
	var search []string
	for line := range strings.Lines(data) {
		if line[0] == '#' || line[0] == ';' {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "nameserver":
			if len(rc.servers) == maxResolvers {
				continue
			}
			addr, err := netip.ParseAddr(fields[1])
			if err != nil || (addr.Zone() != "" && !addr.IsLinkLocalUnicast()) {
				continue
			}
			rc.servers = append(rc.servers, netip.AddrPortFrom(addr, 53))
		case "search":
			search = fields[1:]
		case "domain":
			search = fields[1:2]
		}
	}
	rc.domains = browseDomains(search)
	return rc
}
