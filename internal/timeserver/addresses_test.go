package timeserver

import (
	"slices"
	"testing"

	"github.com/plexsphere/plexd/internal/nat"
)

func TestListenAddresses(t *testing.T) {
	down := testInterface("eth1", 3, "203.0.113.9/24")
	down.Flags = 0
	ifaces := []nat.Interface{
		testInterface("lo", 1, "127.0.0.1/8", "::1/128"),
		testInterface("eth0", 2, "198.51.100.7/24", "2001:db8::7/64", "fe80::1/64", "169.254.9.9/16"),
		down,
		testInterface("veth0", 4, "fe80::1/64", "198.51.100.7/32"),
	}
	for _, tt := range []struct {
		name   string
		ifaces []nat.Interface
		marked bool
		want   []string
	}{
		{"not marked", ifaces, false, []string{"127.0.0.1"}},
		{"marked", ifaces, true, []string{"127.0.0.1", "::1", "198.51.100.7", "2001:db8::7", "fe80::1%2", "169.254.9.9", "fe80::1%4"}},
		{"marked without interfaces", nil, true, []string{"127.0.0.1"}},
	} {
		var got []string
		for _, a := range listenAddresses(tt.ifaces, tt.marked) {
			got = append(got, a.String())
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}
