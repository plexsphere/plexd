//go:build windows

package dnssd

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// tcpipParameters is the registry key, under HKEY_LOCAL_MACHINE, that holds
// the host's DNS search list and its primary DNS suffix.
const tcpipParameters = `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`

// siteLocalResolvers are the site-local anycast addresses Windows names as
// an adapter's IPv6 resolvers when nothing else does. Site-local anycast is
// deprecated (RFC 3879), so they answer nowhere, and Go's resolver skips
// them as well.
var siteLocalResolvers = []netip.Addr{
	netip.MustParseAddr("fec0:0:0:ffff::1"),
	netip.MustParseAddr("fec0:0:0:ffff::2"),
	netip.MustParseAddr("fec0:0:0:ffff::3"),
}

// systemResolvers reads the host's resolver configuration from its
// adapters and the registry. It reads the adapters that are up, are not the
// software loopback and are not named meshInterface. Their DNS servers, in
// adapter order and without siteLocalResolvers, give the first
// maxResolvers servers at port 53. The SearchList value of tcpipParameters,
// split at commas, gives the search domains when it is not empty; otherwise
// that key's Domain value, followed by each adapter's DNS suffix, does.
// browseDomains then picks the domains to browse from them.
func systemResolvers(meshInterface string) (resolverConfig, error) {
	// ERROR_NO_DATA means the host has no adapter.
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagSkipAnycast|winipcfg.GAAFlagSkipMulticast)
	if err != nil && !errors.Is(err, windows.ERROR_NO_DATA) {
		return resolverConfig{}, fmt.Errorf("dnssd: resolver configuration: %w", os.NewSyscallError("getadaptersaddresses", err))
	}
	var rc resolverConfig
	var suffixes []string
	for _, aa := range adapters {
		if aa.OperStatus != winipcfg.IfOperStatusUp || aa.IfType == winipcfg.IfTypeSoftwareLoopback ||
			aa.FriendlyName() == meshInterface {
			continue
		}
		for dns := aa.FirstDNSServerAddress; dns != nil && len(rc.servers) < maxResolvers; dns = dns.Next {
			if addr, ok := resolverAddr(dns.Address); ok {
				rc.servers = append(rc.servers, netip.AddrPortFrom(addr, 53))
			}
		}
		suffixes = append(suffixes, aa.DNSSuffix())
	}
	search, err := searchList(suffixes)
	if err != nil {
		return resolverConfig{}, fmt.Errorf("dnssd: resolver configuration: %w", err)
	}
	rc.domains = browseDomains(search)
	return rc, nil
}

// resolverAddr returns the IP address of a resolver the adapter names, with
// the zone of an IPv6 link-local address, and reports false for an address
// of another family and for siteLocalResolvers.
func resolverAddr(sa windows.SocketAddress) (netip.Addr, bool) {
	if sa.Sockaddr == nil {
		return netip.Addr{}, false
	}
	s, err := sa.Sockaddr.Sockaddr()
	if err != nil {
		return netip.Addr{}, false
	}
	switch s := s.(type) {
	case *syscall.SockaddrInet4:
		return netip.AddrFrom4(s.Addr), true
	case *syscall.SockaddrInet6:
		addr := netip.AddrFrom16(s.Addr)
		if slices.Contains(siteLocalResolvers, addr) {
			return netip.Addr{}, false
		}
		if addr.IsLinkLocalUnicast() && s.ZoneId != 0 {
			addr = addr.WithZone(strconv.FormatUint(uint64(s.ZoneId), 10))
		}
		return addr, true
	}
	return netip.Addr{}, false
}

// searchList returns the host's DNS search domains: the SearchList value of
// tcpipParameters, split at commas, when it is not empty, and otherwise the
// key's Domain value followed by suffixes, the DNS suffixes of the adapters
// read. A key or value that does not exist counts as empty.
func searchList(suffixes []string) ([]string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, tcpipParameters, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return suffixes, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = k.Close() }()

	list, err := stringValue(k, "SearchList")
	if err != nil {
		return nil, err
	}
	if list != "" {
		var search []string
		for d := range strings.SplitSeq(list, ",") {
			search = append(search, strings.TrimSpace(d))
		}
		return search, nil
	}
	domain, err := stringValue(k, "Domain")
	if err != nil {
		return nil, err
	}
	return append([]string{domain}, suffixes...), nil
}

// stringValue returns the string value name of k, or the empty string when
// k holds no such value.
func stringValue(k registry.Key, name string) (string, error) {
	s, _, err := k.GetStringValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return "", nil
	}
	return s, err
}
