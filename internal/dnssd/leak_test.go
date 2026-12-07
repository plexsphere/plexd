package dnssd

import (
	"errors"
	"testing"

	"go.uber.org/goleak"
)

// errNoHostInTests is what the seams that reach this host return in the
// package's tests, unless a test installs a fake of its own.
var errNoHostInTests = errors.New("dnssd: the tests do not reach this host")

func TestMain(m *testing.M) {
	// The host that runs the tests may be a live Node: no test reads its
	// resolver configuration unless it installs a fake.
	readResolvers = func(string) (resolverConfig, error) {
		return resolverConfig{}, errNoHostInTests
	}
	goleak.VerifyTestMain(m)
}

// TestMain_KeepsTestsOffTheHost checks that TestMain replaced the seams
// that reach this host.
func TestMain_KeepsTestsOffTheHost(t *testing.T) {
	if _, err := readResolvers("plexd0"); !errors.Is(err, errNoHostInTests) {
		t.Errorf("readResolvers returned %v, want errNoHostInTests", err)
	}
}
