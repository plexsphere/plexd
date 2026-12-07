package dnssd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/plexsphere/plexd/internal/api"
)

// discoveryServer is the resolver the discoverer tests' resolver
// configuration names. Nothing listens there: setExchange answers in its
// place, so no query leaves the process.
var discoveryServer = netip.MustParseAddrPort("192.0.2.53:53")

// discoveryCP is the control plane the discoverer tests discover for. Its
// letter case differs from the cp the records name, which still equals
// it.
const discoveryCP = "API.Example.com:443"

// nodeID returns the node id of the discoverer tests' uplink Node n, a
// lowercase UUID.
func nodeID(n int) string {
	return fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-%012x", n)
}

// siteInstance returns an instance of site.example for uplink Node n: the
// label, its SRV with priority, weight, port 8000+n and the target
// <label>.site.example., and a TXT record with its id, testFP and, when
// it is not empty, cp.
func siteInstance(label string, n int, priority, weight uint16, cp string) testInstance {
	txt := []string{"id=" + nodeID(n), "fp=" + testFP}
	if cp != "" {
		txt = append(txt, "cp="+cp)
	}
	return testInstance{
		label: label, priority: priority, weight: weight, port: uint16(8000 + n),
		target: label + ".site.example.", txt: txt,
	}
}

// siteRoute returns the route Discover returns for the instance
// siteInstance made with label and n at priority.
func siteRoute(t *testing.T, label string, n, priority int) api.UplinkRoute {
	t.Helper()
	return api.UplinkRoute{
		NodeID: nodeID(n), Addresses: []string{label + ".site.example"}, Port: 8000 + n,
		Priority: priority, Fingerprint: fingerprintBytes(t, testFP), Discovered: "dns",
	}
}

// mdnsRoute returns the route Discover returns for u, whose addresses are
// usable and come IPv4 first.
func mdnsRoute(t *testing.T, u mdnsUplink) api.UplinkRoute {
	t.Helper()
	return api.UplinkRoute{
		NodeID: u.id, Addresses: slices.Clone(u.addrs), Port: int(u.port),
		Priority: 100, Fingerprint: fingerprintBytes(t, testFP), Discovered: "mdns",
	}
}

// setResolvers makes readResolvers return a configuration that names
// discoveryServer and domains until the test ends. It fails the test when
// the discoverer reads it for another mesh interface than plexd0.
func setResolvers(t *testing.T, domains ...string) {
	t.Helper()
	old := readResolvers
	t.Cleanup(func() { readResolvers = old })
	readResolvers = func(meshInterface string) (resolverConfig, error) {
		if meshInterface != "plexd0" {
			t.Errorf("readResolvers(%q), want plexd0", meshInterface)
		}
		return resolverConfig{servers: []netip.AddrPort{discoveryServer}, domains: domains}, nil
	}
}

// setExchange makes exchange answer every query to discoveryServer from
// z, in memory, until the test ends. A query to another server fails.
func setExchange(t *testing.T, z zone) {
	t.Helper()
	old := exchange
	t.Cleanup(func() { exchange = old })
	exchange = func(_ context.Context, server netip.AddrPort, query []byte) ([]byte, error) {
		if server != discoveryServer {
			return nil, fmt.Errorf("fake exchange: no server at %s", server)
		}
		reply := z.reply(query)
		if reply == nil {
			return nil, errors.New("fake exchange: query does not parse")
		}
		return reply, nil
	}
}

// newTestDiscoverer returns a discoverer whose mesh interface is plexd0,
// and the lines it logs.
func newTestDiscoverer() (*Discoverer, *logCapture) {
	logs := &logCapture{}
	return NewDiscoverer(DiscovererConfig{MeshInterface: "plexd0", Logger: slog.New(logs)}), logs
}

// discoverWithin runs d.Discover for discoveryCP within a minute.
func discoverWithin(t *testing.T, d *Discoverer) []api.UplinkRoute {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	return d.Discover(ctx, discoveryCP)
}

// routeEqual reports whether a and b hold the same fields.
func routeEqual(a, b api.UplinkRoute) bool {
	return a.NodeID == b.NodeID && slices.Equal(a.Addresses, b.Addresses) && a.Port == b.Port &&
		a.Priority == b.Priority && a.Fingerprint == b.Fingerprint && a.KeyName == b.KeyName &&
		a.KeySecret == b.KeySecret && a.Local == b.Local && a.Retained == b.Retained &&
		a.Discovered == b.Discovered
}

// formatRoutes returns routes one per line, for a test's failure message.
func formatRoutes(routes []api.UplinkRoute) string {
	var b strings.Builder
	for _, r := range routes {
		fmt.Fprintf(&b, "  %s %s %v port %d priority %d key %q local %t retained %t\n",
			r.Discovered, r.NodeID, r.Addresses, r.Port, r.Priority, r.KeyName, r.Local, r.Retained)
	}
	return b.String()
}

// checkRoutes fails the test unless got holds the routes of want, in
// order.
func checkRoutes(t *testing.T, got, want []api.UplinkRoute) {
	t.Helper()
	if !slices.EqualFunc(got, want, routeEqual) {
		t.Errorf("routes =\n%swant\n%s", formatRoutes(got), formatRoutes(want))
	}
}

// infoMessages returns the messages of the Info lines in logs, in order.
func infoMessages(logs *logCapture) []string {
	var msgs []string
	for _, l := range logs.lines() {
		if l.level == slog.LevelInfo {
			msgs = append(msgs, l.msg)
		}
	}
	return msgs
}

// The summary lines of Discover.
const (
	foundNodes = "uplink discovery found uplink Nodes"
	foundNone  = "uplink discovery found no uplink Node"
)

func TestDiscover_Order(t *testing.T) {
	setMDNSWait(t, 50*time.Millisecond)
	const cp, other = "api.example.com:443", "other.example:443"
	setResolvers(t, "site.example")
	// In the order of the site's PTR records.
	setExchange(t, siteZone("site.example",
		siteInstance("high", 0x13, 20, 50, ""),
		siteInstance("dupe", 0x21, 5, 0, ""),
		siteInstance("nocp", 0x12, 10, 0, ""),
		siteInstance("cp100", 0x3f, 100, 0, cp),
		siteInstance("low", 0x11, 10, 0, other),
		siteInstance("cp50", 0x31, 50, 0, cp),
		siteInstance("cp100w1", 0x33, 100, 1, cp),
		siteInstance("cp100w9", 0x32, 100, 9, cp),
	))
	// Both answer with priority 100, weight 0 and the cp api.example.com:443.
	m21 := mdnsUplink{id: nodeID(0x21), port: 9021, addrs: []string{"192.0.2.21"}}
	m22 := mdnsUplink{id: nodeID(0x22), port: 9022, addrs: []string{"192.0.2.22"}}
	setInterfaces(t, eth0)
	link := newFakeLink(t)
	link.respond = answerOn("udp4", "eth0", slices.Concat(
		arriving(m22.response(t), onEth0, responder4),
		arriving(m21.response(t), onEth0, responder4),
	)...)

	t.Run("control plane named", func(t *testing.T) {
		d, _ := newTestDiscoverer()
		checkRoutes(t, discoverWithin(t, d), []api.UplinkRoute{
			// A cp equal to the control plane, in any letter case, beats
			// a lower priority.
			siteRoute(t, "cp50", 0x31, 50),
			// Then the priority ascending, and the weight descending.
			siteRoute(t, "cp100w9", 0x32, 100),
			siteRoute(t, "cp100w1", 0x33, 100),
			// Then the site's DNS before mDNS, whatever the node ids.
			siteRoute(t, "cp100", 0x3f, 100),
			// Then the node id ascending. m21 is the first record of its
			// node id in this order, so the dns record "dupe" of that id
			// is dropped, although the site's DNS gave it a lower
			// priority and it came first.
			mdnsRoute(t, m21),
			mdnsRoute(t, m22),
			// Another cp, and none, come after every equal one.
			siteRoute(t, "low", 0x11, 10),
			siteRoute(t, "nocp", 0x12, 10),
			siteRoute(t, "high", 0x13, 20),
		})
	})

	t.Run("no control plane named", func(t *testing.T) {
		// A record that names no cp does not equal an empty control
		// plane, so the priority alone leads, and "dupe" is now the
		// first record of its node id.
		d, _ := newTestDiscoverer()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		checkRoutes(t, d.Discover(ctx, ""), []api.UplinkRoute{
			siteRoute(t, "dupe", 0x21, 5),
			siteRoute(t, "low", 0x11, 10),
			siteRoute(t, "nocp", 0x12, 10),
			siteRoute(t, "high", 0x13, 20),
			siteRoute(t, "cp50", 0x31, 50),
			siteRoute(t, "cp100w9", 0x32, 100),
			siteRoute(t, "cp100w1", 0x33, 100),
			siteRoute(t, "cp100", 0x3f, 100),
			mdnsRoute(t, m22),
		})
	})
	link.checkAllClosed(t)
}

func TestDiscover_AtMostMaxUplinks(t *testing.T) {
	setMDNSWait(t, 50*time.Millisecond)
	setResolvers(t, "site.example")
	var instances []testInstance
	var want []api.UplinkRoute
	sources := make(map[string]string)
	for i := range 10 {
		label := fmt.Sprintf("u%02d", i)
		instances = append(instances, siteInstance(label, 0x100+i, 100, 0, "api.example.com:443"))
		want = append(want, siteRoute(t, label, 0x100+i, 100))
		sources[nodeID(0x100+i)] = "dns"
	}
	setExchange(t, siteZone("site.example", instances...))
	setInterfaces(t, eth0)
	link := newFakeLink(t)
	var answers []fakeDatagram
	for i := range 10 {
		u := mdnsUplink{id: nodeID(0x200 + i), port: uint16(9000 + i), addrs: []string{fmt.Sprintf("192.0.2.%d", 100+i)}}
		// The highest node id answers first, so the list is cut after
		// the order, not in arrival order.
		answers = append(arriving(u.response(t), onEth0, responder4), answers...)
		sources[u.id] = "mdns"
		// Every record ties but for its source and node id: the ten dns
		// records come first, and the six lowest node ids of the ten
		// mdns records fill the list.
		if i < 6 {
			want = append(want, mdnsRoute(t, u))
		}
	}
	link.respond = answerOn("udp4", "eth0", answers...)
	d, logs := newTestDiscoverer()

	routes := discoverWithin(t, d)

	if len(routes) != api.MaxUplinks {
		t.Errorf("Discover returned %d routes of 20 valid records, want %d", len(routes), api.MaxUplinks)
	}
	checkRoutes(t, routes, want)
	for _, r := range routes {
		if r.Discovered != sources[r.NodeID] {
			t.Errorf("route %s has Discovered %q, want its source %q", r.NodeID, r.Discovered, sources[r.NodeID])
		}
	}
	lines := logs.find(foundNodes)
	if len(lines) != 1 || lines[0].attrs["dns"] != "10" || lines[0].attrs["mdns"] != "6" {
		t.Errorf("found lines = %+v, want one with dns=10 mdns=6", lines)
	}
	link.checkAllClosed(t)
}

func TestDiscover_LogsFoundNodes(t *testing.T) {
	setMDNSWait(t, 50*time.Millisecond)
	setResolvers(t, "site.example")
	setExchange(t, siteZone("site.example", siteInstance("a", 0x3f, 10, 0, "api.example.com:443")))
	m21 := mdnsUplink{id: nodeID(0x21), port: 9021, addrs: []string{"192.0.2.21"}}
	m22 := mdnsUplink{id: nodeID(0x22), port: 9022, addrs: []string{"192.0.2.22"}}
	setInterfaces(t, eth0)
	link := newFakeLink(t)
	link.respond = answerOn("udp4", "eth0", arriving(m21.response(t), onEth0, responder4)...)
	d, logs := newTestDiscoverer()

	// The dns record comes first among the routes and last among the
	// sorted ids.
	for i := range 2 {
		routes := discoverWithin(t, d)
		if len(routes) != 2 || routes[0].NodeID != nodeID(0x3f) || routes[1].NodeID != m21.id {
			t.Fatalf("call %d returned\n%swant the dns record, then m21", i+1, formatRoutes(routes))
		}
	}
	// The same uplink Nodes again, and then another set.
	link.respond = answerOn("udp4", "eth0", arriving(m22.response(t), onEth0, responder4)...)
	if routes := discoverWithin(t, d); len(routes) != 2 {
		t.Fatalf("third call returned\n%swant two routes", formatRoutes(routes))
	}

	lines := logs.find(foundNodes)
	want := []map[string]string{
		{"dns": "1", "mdns": "1", "uplink_node_ids": nodeID(0x21) + "," + nodeID(0x3f)},
		{"dns": "1", "mdns": "1", "uplink_node_ids": nodeID(0x22) + "," + nodeID(0x3f)},
	}
	if len(lines) != len(want) {
		t.Fatalf("found lines = %+v, want one for the two identical calls and one for the change: %v", lines, want)
	}
	for i, line := range lines {
		if line.level != slog.LevelInfo || !maps.Equal(line.attrs, want[i]) {
			t.Errorf("line %+v, want Info with %v", line, want[i])
		}
	}
	if got := infoMessages(logs); !slices.Equal(got, []string{foundNodes, foundNodes}) {
		t.Errorf("Info lines = %q, want the two found lines alone", got)
	}
	link.checkAllClosed(t)
}

func TestDiscover_LogsNoNode(t *testing.T) {
	setMDNSWait(t, 50*time.Millisecond)
	// Every name is NXDOMAIN under the three domains.
	setResolvers(t, "a.example", "b.example", "c.example")
	setExchange(t, zone{})
	setInterfaces(t, eth0, eth1)
	link := newFakeLink(t)
	d, logs := newTestDiscoverer()
	m := mdnsUplink{id: nodeID(0x21), port: 9021, addrs: []string{"198.51.100.21"}}

	for i := range 2 {
		if routes := discoverWithin(t, d); len(routes) != 0 {
			t.Fatalf("empty call %d returned\n%s", i+1, formatRoutes(routes))
		}
	}
	link.respond = answerOn("udp4", "eth1", arriving(m.response(t), onEth1, responderEth)...)
	if routes := discoverWithin(t, d); len(routes) != 1 {
		t.Fatalf("third call returned\n%swant m", formatRoutes(routes))
	}
	link.respond = nil
	if routes := discoverWithin(t, d); len(routes) != 0 {
		t.Fatalf("fourth call returned\n%swant none", formatRoutes(routes))
	}

	if got, want := infoMessages(logs), []string{foundNone, foundNodes, foundNone}; !slices.Equal(got, want) {
		t.Errorf("Info lines = %q, want %q", got, want)
	}
	want := map[string]string{"domains": "3", "interfaces": "2"}
	for _, line := range logs.find(foundNone) {
		if line.level != slog.LevelInfo || !maps.Equal(line.attrs, want) {
			t.Errorf("line %+v, want Info with %v", line, want)
		}
	}
	link.checkAllClosed(t)
}

func TestDiscover_BrowsesAtOnce(t *testing.T) {
	// Each browse spends delay in one seam, and mDNS then reads for
	// mdnsWait: one after the other they take more than 600 ms, at once
	// little more than 350 ms.
	const delay, wait = 300 * time.Millisecond, 50 * time.Millisecond
	setMDNSWait(t, wait)
	setResolvers(t, "site.example")
	resolvers := readResolvers
	readResolvers = func(meshInterface string) (resolverConfig, error) {
		time.Sleep(delay)
		return resolvers(meshInterface)
	}
	setExchange(t, siteZone("site.example", siteInstance("a", 0x3f, 10, 0, "api.example.com:443")))
	setInterfaces(t, eth0)
	link := newFakeLink(t)
	link.openErr = func(network string, _ int) error {
		// The udp6 socket opens at once, so the browse spends the delay
		// once.
		if network == "udp4" {
			time.Sleep(delay)
		}
		return nil
	}
	link.respond = answerOn("udp4", "eth0", arriving(uplinkA.response(t), onEth0, responder4)...)
	d, _ := newTestDiscoverer()

	start := time.Now()
	routes := discoverWithin(t, d)
	took := time.Since(start)

	if took >= 500*time.Millisecond {
		t.Errorf("Discover took %v, want under 500ms: the two browses did not run at once", took)
	}
	if took < delay+wait {
		t.Errorf("Discover took %v, want at least %v: the seams were not delayed", took, delay+wait)
	}
	checkRoutes(t, routes, []api.UplinkRoute{siteRoute(t, "a", 0x3f, 10), mdnsRoute(t, uplinkA)})
	link.checkAllClosed(t)
}

func TestDiscover_ResolversNotRead(t *testing.T) {
	setMDNSWait(t, 50*time.Millisecond)
	errNotRead := errors.New("resolver configuration unreadable")
	oldResolvers, oldExchange := readResolvers, exchange
	t.Cleanup(func() { readResolvers, exchange = oldResolvers, oldExchange })
	readResolvers = func(string) (resolverConfig, error) {
		return resolverConfig{}, errNotRead
	}
	exchange = func(_ context.Context, server netip.AddrPort, _ []byte) ([]byte, error) {
		t.Errorf("exchange asked %s, want no DNS query without a resolver configuration", server)
		return nil, errors.New("fake exchange: not expected")
	}
	setInterfaces(t, eth0)
	link := newFakeLink(t)

	t.Run("mDNS answers", func(t *testing.T) {
		link.respond = answerOn("udp4", "eth0", arriving(uplinkA.response(t), onEth0, responder4)...)
		d, logs := newTestDiscoverer()

		checkRoutes(t, discoverWithin(t, d), []api.UplinkRoute{mdnsRoute(t, uplinkA)})

		lines := logs.find("uplink discovery: resolver configuration not read")
		if len(lines) != 1 || lines[0].level != slog.LevelDebug || !maps.Equal(lines[0].attrs, map[string]string{"error": errNotRead.Error()}) {
			t.Errorf("lines = %+v, want one Debug line with the error", logs.lines())
		}
		found := logs.find(foundNodes)
		if len(found) != 1 || found[0].attrs["dns"] != "0" || found[0].attrs["mdns"] != "1" {
			t.Errorf("found lines = %+v, want one with dns=0 mdns=1", found)
		}
	})

	t.Run("nothing answers", func(t *testing.T) {
		link.respond = nil
		d, logs := newTestDiscoverer()

		if routes := discoverWithin(t, d); len(routes) != 0 {
			t.Errorf("routes =\n%swant none", formatRoutes(routes))
		}

		want := map[string]string{"domains": "0", "interfaces": "1"}
		if lines := logs.find(foundNone); len(lines) != 1 || !maps.Equal(lines[0].attrs, want) {
			t.Errorf("none lines = %+v, want one with %v", lines, want)
		}
	})
	link.checkAllClosed(t)
}

func TestDiscover_EndsWithContext(t *testing.T) {
	// Neither browse ends by itself within a minute: the cancel alone
	// ends both.
	setMDNSWait(t, time.Minute)
	setResolvers(t, "site.example")
	oldExchange := exchange
	t.Cleanup(func() { exchange = oldExchange })
	exchange = func(ctx context.Context, _ netip.AddrPort, _ []byte) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	setInterfaces(t, eth0)
	link := newFakeLink(t)
	ignore := goleak.IgnoreCurrent()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	timer := time.AfterFunc(50*time.Millisecond, cancel)
	defer timer.Stop()
	d, _ := newTestDiscoverer()

	start := time.Now()
	routes := d.Discover(ctx, discoveryCP)

	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("Discover took %v after its context ended within 50ms", took)
	}
	if len(routes) != 0 {
		t.Errorf("routes =\n%swant none", formatRoutes(routes))
	}
	link.checkAllClosed(t)
	goleak.VerifyNone(t, ignore)
}
