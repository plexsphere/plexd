package timeserver

import (
	"net"
	"net/netip"
	"slices"
	"strconv"

	"github.com/plexsphere/plexd/internal/nat"
)

// localAddr is the address the programs of the host find the time server at.
// The socket on it is the condition for everything else: while it is not
// open, no list is in force.
var localAddr = netip.AddrFrom4([4]byte{127, 0, 0, 1})

// listenAddresses returns the addresses the time server answers on: localAddr
// always, and for a marked Node every address of every interface that is up,
// each once. An IPv6 link-local address carries the index of its interface as
// its zone, because a socket cannot open without one and an index stands for
// one interface where a name can move to a new one.
func listenAddresses(ifaces []nat.Interface, marked bool) []netip.Addr {
	addrs := []netip.Addr{localAddr}
	if !marked {
		return addrs
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		for _, p := range iface.Prefixes {
			addr := p.Addr()
			if addr.Is6() && addr.IsLinkLocalUnicast() {
				addr = addr.WithZone(strconv.Itoa(iface.Index))
			}
			if !slices.Contains(addrs, addr) {
				addrs = append(addrs, addr)
			}
		}
	}
	return addrs
}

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
