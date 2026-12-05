package uplink

import (
	"net"
	"net/netip"
	"reflect"
	"testing"
)

func addrs(raw ...string) []netip.Addr {
	var out []netip.Addr
	for _, r := range raw {
		out = append(out, netip.MustParseAddr(r))
	}
	return out
}

func TestReportableAddresses(t *testing.T) {
	up := net.FlagUp | net.FlagBroadcast
	ifaces := []netInterface{
		{name: "lo", flags: net.FlagUp | net.FlagLoopback, addrs: addrs("127.0.0.1", "::1")},
		{name: "plexd0", flags: up, addrs: addrs("100.64.0.7")},
		{name: "down0", flags: net.FlagBroadcast, addrs: addrs("198.51.100.1")},
		{name: "eth0", flags: up, addrs: addrs(
			"192.0.2.10", "fe80::1", "169.254.1.1", "224.0.0.1", "ff02::1", "0.0.0.0", "::",
			"2001:db8::10", "100.64.0.9", "::ffff:192.0.2.11",
		)},
		{name: "eth1", flags: up, addrs: addrs("192.0.2.10", "10.0.0.5")},
	}
	meshIP := netip.MustParseAddr("100.64.0.9")
	got, names := reportableAddresses(ifaces, "plexd0", meshIP)
	want := addrs("10.0.0.5", "192.0.2.10", "192.0.2.11", "2001:db8::10")
	if !reflect.DeepEqual(got, want) {
		t.Errorf("addresses = %v, want %v", got, want)
	}
	if !reflect.DeepEqual(names, []string{"eth0", "eth1"}) {
		t.Errorf("names = %v, want [eth0 eth1]", names)
	}

	// Ten addresses keep the first eight: IPv4 first, then IPv6.
	many := []netInterface{
		{name: "v6", flags: up, addrs: addrs("2001:db8::2", "2001:db8::1")},
		{name: "v4", flags: up, addrs: addrs("192.0.2.8", "192.0.2.7", "192.0.2.6", "192.0.2.5", "192.0.2.4", "192.0.2.3", "192.0.2.2", "192.0.2.1")},
	}
	got, names = reportableAddresses(many, "plexd0", netip.Addr{})
	want = addrs("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6", "192.0.2.7", "192.0.2.8")
	if !reflect.DeepEqual(got, want) {
		t.Errorf("addresses of ten = %v, want %v", got, want)
	}
	if !reflect.DeepEqual(names, []string{"v4"}) {
		t.Errorf("names of ten = %v, want [v4]: v6 carries no kept address", names)
	}

	if got, names := reportableAddresses(nil, "", netip.Addr{}); got != nil || names != nil {
		t.Errorf("no interfaces = %v, %v, want nil", got, names)
	}
}

// The host's own scan runs; what it finds depends on the host.
func TestSystemInterfaces(t *testing.T) {
	ifaces, err := systemInterfaces()
	if err != nil {
		t.Fatalf("systemInterfaces: %v", err)
	}
	for _, ifc := range ifaces {
		for _, a := range ifc.addrs {
			if a.Is4In6() {
				t.Errorf("%s holds the mapped address %v", ifc.name, a)
			}
		}
	}
}
