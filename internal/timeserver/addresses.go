package timeserver

import (
	"net/netip"

	"github.com/plexsphere/plexd/internal/nat"
)

// hostAddresses returns every address of the host, of the interfaces that
// are down too, without zones.
func hostAddresses(ifaces []nat.Interface) map[netip.Addr]bool {
	addrs := map[netip.Addr]bool{}
	for _, iface := range ifaces {
		for _, p := range iface.Prefixes {
			addrs[p.Addr()] = true
		}
	}
	return addrs
}
