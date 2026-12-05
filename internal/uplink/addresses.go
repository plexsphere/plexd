package uplink

import (
	"maps"
	"net"
	"net/netip"
	"slices"
)

// maxAddresses is the most addresses a status report carries, the
// contract's bound.
const maxAddresses = 8

// netInterface is what the address scan reads of a network interface.
type netInterface struct {
	name  string
	flags net.Flags
	addrs []netip.Addr
}

// systemInterfaces lists the host's network interfaces with their
// addresses. An interface whose addresses cannot be read is listed without
// them.
func systemInterfaces() ([]netInterface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]netInterface, 0, len(ifaces))
	for _, ifc := range ifaces {
		ni := netInterface{name: ifc.Name, flags: ifc.Flags}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if addr, ok := netip.AddrFromSlice(ip); ok {
				ni.addrs = append(ni.addrs, addr.Unmap())
			}
		}
		out = append(out, ni)
	}
	return out, nil
}

// reportableAddresses returns the addresses a status report names the
// listener reachable on, and the names of the interfaces that carry them.
// It reads the interfaces that are up, are not loopback and are not the
// mesh interface, and keeps each global unicast address other than the mesh
// IP: no loopback, link-local, multicast or unspecified address.
// Duplicates count once; IPv4 comes before IPv6, each in address order; at
// most 8 are kept.
func reportableAddresses(ifaces []netInterface, meshInterface string, meshIP netip.Addr) ([]netip.Addr, []string) {
	carriers := map[netip.Addr][]string{}
	for _, ifc := range ifaces {
		if ifc.flags&net.FlagUp == 0 || ifc.flags&net.FlagLoopback != 0 || ifc.name == meshInterface {
			continue
		}
		for _, a := range ifc.addrs {
			a = a.Unmap()
			if !a.IsGlobalUnicast() || a == meshIP {
				continue
			}
			carriers[a] = append(carriers[a], ifc.name)
		}
	}
	addrs := slices.SortedFunc(maps.Keys(carriers), netip.Addr.Compare)
	if len(addrs) > maxAddresses {
		addrs = addrs[:maxAddresses]
	}
	var names []string
	for _, a := range addrs {
		names = append(names, carriers[a]...)
	}
	slices.Sort(names)
	return addrs, slices.Compact(names)
}
