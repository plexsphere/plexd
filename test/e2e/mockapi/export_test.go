package mockapi

import (
	"context"
	"net"
	"testing"

	"github.com/plexsphere/plexd/internal/dnssd"
)

// StandinAnnouncer is what a stand-in answers mDNS queries through, for the
// tests of package mockapi_test.
type StandinAnnouncer = standinAnnouncer

// DesktopRelayUsername, DesktopRelayKey and DesktopRelayCredential are the
// mock's derivation of a desktop relay credential, for the test that pins it
// to the agent contract's vector and for the route tests of package
// mockapi_test, which check an offer against it.
var (
	DesktopRelayUsername   = desktopRelayUsername
	DesktopRelayKey        = desktopRelayKey
	DesktopRelayCredential = desktopRelayCredential
)

// ReplaceNewStandinResponder makes every stand-in whose PUT names announce
// take its responder from newResponder until the test ends. The test must
// not run in parallel.
func ReplaceNewStandinResponder(t *testing.T, newResponder func() StandinAnnouncer) {
	t.Helper()
	old := newStandinResponder
	newStandinResponder = newResponder
	t.Cleanup(func() { newStandinResponder = old })
}

// ReplaceStandinAddresses makes the stand-ins that announce read their
// addresses from list in place of the host's interfaces until the test
// ends. The test must not run in parallel.
func ReplaceStandinAddresses(t *testing.T, list func() ([]net.Addr, error)) {
	t.Helper()
	old := standinAddresses
	standinAddresses = list
	t.Cleanup(func() { standinAddresses = old })
}

// ReplaceBrowseMDNS makes GET /test/mdns-browse answer what browse returns
// in place of a browse of the host's links until the test ends. The test
// must not run in parallel.
func ReplaceBrowseMDNS(t *testing.T, browse func(ctx context.Context) []dnssd.Record) {
	t.Helper()
	old := browseMDNS
	browseMDNS = browse
	t.Cleanup(func() { browseMDNS = old })
}
