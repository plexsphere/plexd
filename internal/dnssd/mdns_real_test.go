//go:build darwin || windows

package dnssd

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"
)

// realHostNodeID is the node id TestMDNS_RealHost announces, a fixed UUID
// no other test uses.
const realHostNodeID = "6f1c3b2a-5d4e-4f60-8a7b-9c0d1e2f3a4b"

// TestMDNS_RealHost proves on the host's own links that a Responder and
// BrowseMDNS share port 5353 with the host's mDNS service, mDNSResponder on
// macOS and the DNS Client on Windows, and that the browse finds the
// responder's service. The responder announces the usable unicast
// addresses of the host's eligible interfaces, and the browse, which
// reads for 2 s, must return a record with the service's node id, port
// and fingerprint. On Windows, whose reads report no arrival interface,
// it also proves that the answer reaches the querier.
//
// It asks and answers on the host's links, so it runs only with
// PLEXD_TEST_REAL_MDNS=1, which the CI step on the macOS and Windows
// runners sets.
func TestMDNS_RealHost(t *testing.T) {
	if os.Getenv("PLEXD_TEST_REAL_MDNS") != "1" {
		t.Skip("set PLEXD_TEST_REAL_MDNS=1 to answer and ask with mDNS on this host's links")
	}
	useRealSeams(t)

	links, err := eligibleLinks("plexd0")
	if err != nil {
		t.Fatalf("list the host's interfaces: %v", err)
	}
	var addrs []netip.Addr
	var names []string
	for _, link := range links {
		names = append(names, link.ifi.Name)
		for _, p := range link.prefixes {
			if a := p.Addr(); usableAddress(a) && !slices.Contains(addrs, a) {
				addrs = append(addrs, a)
			}
		}
	}
	if len(addrs) == 0 {
		t.Fatalf("no eligible interface holds a usable unicast address; eligible: %q", names)
	}
	t.Logf("eligible interfaces %q, announced addresses %v", names, addrs)

	logs := &logCapture{}
	r := NewResponder(ResponderConfig{MeshInterface: "plexd0", Logger: slog.New(logs)})
	svc := Service{
		NodeID:       realHostNodeID,
		Port:         8443,
		Fingerprint:  testFP,
		ControlPlane: "api.example.com:443",
		Addresses:    addrs,
	}
	r.Announce(&svc)
	t.Cleanup(func() { r.Announce(nil) })
	if starts := logs.find("uplink: answering mDNS queries"); len(starts) != 1 {
		t.Fatalf("responder lines = %+v, want the start line", logs.lines())
	}

	setMDNSWait(t, 2*time.Second)
	browseLogs := &logCapture{}
	d := NewDiscoverer(DiscovererConfig{MeshInterface: "plexd0", Logger: slog.New(browseLogs)})
	records := d.BrowseMDNS(context.Background())
	i := slices.IndexFunc(records, func(rec Record) bool { return rec.NodeID == realHostNodeID })
	if i < 0 {
		t.Fatalf("BrowseMDNS = %+v, want a record of node %s\nresponder lines: %+v\nbrowse lines: %+v", records, realHostNodeID, logs.lines(), browseLogs.lines())
	}
	if got := records[i]; got.Port != 8443 || got.Fingerprint != fingerprintBytes(t, testFP) {
		t.Errorf("record = %+v, want port 8443 and the fingerprint %s", got, testFP)
	}

	r.Announce(nil)
	if stops := logs.find("uplink: no longer answering mDNS queries"); len(stops) != 1 {
		t.Errorf("responder lines = %+v, want one stop line", logs.lines())
	}
}
