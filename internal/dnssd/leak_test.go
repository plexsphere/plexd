package dnssd

import (
	"errors"
	"net"
	"testing"

	"go.uber.org/goleak"
)

// errNoHostInTests is what the seams that reach this host return in the
// package's tests, unless a test installs a fake of its own.
var errNoHostInTests = errors.New("dnssd: the tests do not reach this host")

func TestMain(m *testing.M) {
	// The host that runs the tests may be a live Node: no test reads its
	// resolver configuration, lists its interfaces or binds a socket on
	// its links unless it installs a fake.
	readResolvers = func(string) (resolverConfig, error) {
		return resolverConfig{}, errNoHostInTests
	}
	listInterfaces = func() ([]net.Interface, error) {
		return nil, errNoHostInTests
	}
	openMDNS = func(string, int) (mdnsConn, error) {
		return nil, errNoHostInTests
	}
	goleak.VerifyTestMain(m)
}

// TestMain_KeepsTestsOffTheHost checks that TestMain replaced the seams
// that reach this host.
func TestMain_KeepsTestsOffTheHost(t *testing.T) {
	if _, err := readResolvers("plexd0"); !errors.Is(err, errNoHostInTests) {
		t.Errorf("readResolvers returned %v, want errNoHostInTests", err)
	}
	if _, err := listInterfaces(); !errors.Is(err, errNoHostInTests) {
		t.Errorf("listInterfaces returned %v, want errNoHostInTests", err)
	}
	for _, network := range []string{"udp4", "udp6"} {
		for _, port := range []int{mdnsPort, 0} {
			if conn, err := openMDNS(network, port); !errors.Is(err, errNoHostInTests) {
				if conn != nil {
					_ = conn.Close()
				}
				t.Errorf("openMDNS(%q, %d) returned %v, want errNoHostInTests", network, port, err)
			}
		}
	}
}
