//go:build linux

package policy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// inTestNetns runs fn on the test's own goroutine, locked to its thread and
// that thread moved into a fresh network namespace, so whatever fn does to
// nftables lands in that namespace and goes with it rather than into the
// host's ruleset, which may hold a live plexd's tables. Running fn on the test
// goroutine keeps t.Fatal and t.Skip inside fn legal; the namespace is left
// in a deferred call, which runs on that path too. Goroutines fn starts run on
// other threads and so in the original namespace.
//
// A process that may not create a namespace, an unprivileged one, runs fn in
// place: without CAP_NET_ADMIN every nftables call fails with the permission
// error the unprivileged assertions expect. A process that holds
// CAP_NET_ADMIN but may not create a namespace would change the host's
// ruleset in place, so the test is skipped there.
func inTestNetns(t *testing.T, fn func()) {
	t.Helper()

	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("open this thread's network namespace: %v", err)
	}
	// unshare(2) rather than netns.New, which also opens the new namespace:
	// nothing needs a handle to it, and a failed open would leave the thread
	// inside it with no way to tell.
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		// The thread is still where it was.
		_ = orig.Close()
		runtime.UnlockOSThread()
		admin, capErr := holdsNetAdmin()
		if capErr != nil {
			t.Fatalf("read this thread's capabilities: %v", capErr)
		}
		if admin {
			t.Skipf("cannot create a network namespace (%v) but holds CAP_NET_ADMIN: the test would change this host's nftables ruleset", err)
		}
		fn()
		return
	}
	defer func() {
		err := netns.Set(orig)
		_ = orig.Close()
		if err != nil {
			// The goroutine stays locked, and the runtime ends a thread whose
			// goroutine exits locked, so nothing else runs in the namespace.
			t.Errorf("return to the original network namespace: %v", err)
			return
		}
		runtime.UnlockOSThread()
	}()
	fn()
}

// holdsNetAdmin reports whether the calling thread has CAP_NET_ADMIN in its
// effective set.
func holdsNetAdmin() (bool, error) {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return false, err
	}
	return data[0].Effective&(1<<unix.CAP_NET_ADMIN) != 0, nil
}

// onLockedThread runs fn on a new goroutine locked to its own thread and waits
// for its result. The goroutine never unlocks: the runtime ends the thread
// with it, so a thread fn moved into another namespace runs nothing else.
func onLockedThread(fn func() error) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		errc <- fn()
	}()
	return <-errc
}

// realNetns is a network namespace TestNftablesController_Real created. It
// goes away with its last handle, link end and socket.
type realNetns struct {
	name string
	ns   netns.NsHandle
	nl   *netlink.Handle
}

// newRealNetns creates a network namespace on a thread of its own, so no
// thread of the test runs in it afterwards, and a netlink handle bound to it.
func newRealNetns(t *testing.T, name string) *realNetns {
	t.Helper()

	n := &realNetns{name: name}
	if err := onLockedThread(func() error {
		var err error
		n.ns, err = netns.New()
		return err
	}); err != nil {
		t.Fatalf("create namespace %s: %v", name, err)
	}
	t.Cleanup(func() { _ = n.ns.Close() })

	// Links, addresses, routes and neighbours are all rtnetlink; asking for
	// the handle's other default families would need their modules too.
	h, err := netlink.NewHandleAt(n.ns, unix.NETLINK_ROUTE)
	if err != nil {
		t.Fatalf("open a netlink handle in namespace %s: %v", name, err)
	}
	n.nl = h
	t.Cleanup(h.Close)
	return n
}

// do runs fn on a thread inside the namespace: the sockets fn opens, netlink
// ones included, belong to it.
func (n *realNetns) do(fn func() error) error {
	return onLockedThread(func() error {
		if err := netns.Set(n.ns); err != nil {
			return fmt.Errorf("enter namespace %s: %w", n.name, err)
		}
		return fn()
	})
}

func (n *realNetns) link(t *testing.T, name string) netlink.Link {
	t.Helper()
	link, err := n.nl.LinkByName(name)
	if err != nil {
		t.Fatalf("namespace %s: link %s: %v", n.name, name, err)
	}
	return link
}

func (n *realNetns) up(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		if err := n.nl.LinkSetUp(n.link(t, name)); err != nil {
			t.Fatalf("namespace %s: set %s up: %v", n.name, name, err)
		}
	}
}

func (n *realNetns) addAddr(t *testing.T, name, cidr string) {
	t.Helper()
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		t.Fatalf("parse %s: %v", cidr, err)
	}
	if addr.IP.To4() == nil {
		// Duplicate address detection would hold the address back for a
		// second or more, and nothing else on the link claims it.
		addr.Flags = unix.IFA_F_NODAD
	}
	if err := n.nl.AddrAdd(n.link(t, name), addr); err != nil {
		t.Fatalf("namespace %s: add %s to %s: %v", n.name, cidr, name, err)
	}
}

func (n *realNetns) addRoute(t *testing.T, name, dst, gw string) {
	t.Helper()
	route := &netlink.Route{
		LinkIndex: n.link(t, name).Attrs().Index,
		Gw:        net.ParseIP(gw),
	}
	if dst != "" {
		_, ipNet, err := net.ParseCIDR(dst)
		if err != nil {
			t.Fatalf("parse %s: %v", dst, err)
		}
		route.Dst = ipNet
	}
	if err := n.nl.RouteAdd(route); err != nil {
		t.Fatalf("namespace %s: route %q via %s: %v", n.name, dst, gw, err)
	}
}

// addNeighbor enters a permanent IPv6 neighbour, so the address is reached
// without neighbour discovery.
func (n *realNetns) addNeighbor(t *testing.T, name, ip string, mac net.HardwareAddr) {
	t.Helper()
	if err := n.nl.NeighSet(&netlink.Neigh{
		LinkIndex:    n.link(t, name).Attrs().Index,
		Family:       netlink.FAMILY_V6,
		State:        netlink.NUD_PERMANENT,
		IP:           net.ParseIP(ip),
		HardwareAddr: mac,
	}); err != nil {
		t.Fatalf("namespace %s: neighbour %s on %s: %v", n.name, ip, name, err)
	}
}

// realListener accepts TCP connections in a namespace and hands them over.
type realListener struct {
	ln    net.Listener
	conns chan net.Conn
}

// listen opens a TCP listener inside the namespace. It accepts until the
// test ends.
func (n *realNetns) listen(t *testing.T, addr string) *realListener {
	t.Helper()

	var ln net.Listener
	if err := n.do(func() error {
		var err error
		ln, err = net.Listen("tcp", addr)
		return err
	}); err != nil {
		t.Fatalf("namespace %s: listen on %s: %v", n.name, addr, err)
	}

	l := &realListener{ln: ln, conns: make(chan net.Conn, 16)}
	go func() {
		defer close(l.conns)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			l.conns <- c
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		for c := range l.conns {
			_ = c.Close()
		}
	})
	return l
}

// accepted returns the connection l accepted from client, which dialed an
// address of l.
func (l *realListener) accepted(t *testing.T, client net.Conn) net.Conn {
	t.Helper()
	return l.acceptedAt(t, client, client.RemoteAddr().String())
}

// acceptedAt returns the connection l accepted from client at local, which is
// not what client dialed when a port translation is on the way. It compares
// both ends: Linux can give two connections to different addresses of l the
// same source port.
func (l *realListener) acceptedAt(t *testing.T, client net.Conn, local string) net.Conn {
	t.Helper()

	want := client.LocalAddr().(*net.TCPAddr)
	timeout := time.After(5 * time.Second)
	for {
		select {
		case c, ok := <-l.conns:
			if !ok {
				t.Fatalf("listener %s closed before it accepted %s", l.ln.Addr(), want)
			}
			if got := c.RemoteAddr().(*net.TCPAddr); got.IP.Equal(want.IP) && got.Port == want.Port &&
				c.LocalAddr().String() == local {
				t.Cleanup(func() { _ = c.Close() })
				return c
			}
			_ = c.Close()
		case <-timeout:
			t.Fatalf("listener %s did not accept %s within 5 s", l.ln.Addr(), want)
		}
	}
}

// dial opens a TCP connection from inside the namespace.
func (n *realNetns) dial(addr string, timeout time.Duration) (net.Conn, error) {
	var c net.Conn
	err := n.do(func() error {
		var err error
		c, err = net.DialTimeout("tcp", addr, timeout)
		return err
	})
	return c, err
}

// connects reports whether a connection from the namespace to addr comes up.
func (n *realNetns) connects(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := n.dial(addr, 5*time.Second)
	if err != nil {
		t.Errorf("%s could not connect to %s: %v", n.name, addr, err)
		return nil
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// timesOut checks that a connection from the namespace to addr, where a
// listener runs, times out: its SYN was dropped rather than refused.
func (n *realNetns) timesOut(t *testing.T, addr string) {
	t.Helper()
	c, err := n.dial(addr, 2*time.Second)
	if err == nil {
		_ = c.Close()
		t.Errorf("%s connected to %s, want the connection attempt dropped", n.name, addr)
		return
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Errorf("%s dialing %s: %v, want a timeout", n.name, addr, err)
	}
}

// blocked checks that a connection from the namespace to addr, where a
// listener runs, never comes up. A SYN the peer drops times the connection
// out. A SYN the namespace's own output chain drops times it out too, or
// fails it with EPERM. A refused connection means the SYN reached the peer,
// so it fails the check.
func (n *realNetns) blocked(t *testing.T, addr string) {
	t.Helper()
	c, err := n.dial(addr, 2*time.Second)
	if err == nil {
		_ = c.Close()
		t.Errorf("%s connected to %s, want the connection attempt dropped", n.name, addr)
		return
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return
	}
	if !errors.Is(err, syscall.EPERM) {
		t.Errorf("%s dialing %s: %v, want a timeout or EPERM", n.name, addr, err)
	}
}

// listenUDP binds a UDP socket inside the namespace. It closes when the test
// ends.
func (n *realNetns) listenUDP(t *testing.T, addr string) net.PacketConn {
	t.Helper()

	var pc net.PacketConn
	if err := n.do(func() error {
		var err error
		pc, err = net.ListenPacket("udp", addr)
		return err
	}); err != nil {
		t.Fatalf("namespace %s: listen on udp %s: %v", n.name, addr, err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return pc
}

// chainRules reads the rules of the input, forward and output chain of the
// named chain in table inet plexd inside the namespace, in that order.
func (n *realNetns) chainRules(t *testing.T, chain string) [3][]*nftables.Rule {
	t.Helper()
	var lists [3][]*nftables.Rule
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: tableName}
	inputName, forwardName, outputName := chainNames(chain)
	if err := n.do(func() error {
		conn, err := nftables.New()
		if err != nil {
			return err
		}
		for i, name := range []string{inputName, forwardName, outputName} {
			if lists[i], err = conn.GetRules(table, &nftables.Chain{Name: name, Table: table}); err != nil {
				return fmt.Errorf("chain %s: %w", name, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("namespace %s: read the rules: %v", n.name, err)
	}
	return lists
}

// sets returns the sets of table inet plexd inside the namespace.
func (n *realNetns) sets(t *testing.T) []*nftables.Set {
	t.Helper()
	var sets []*nftables.Set
	if err := n.do(func() error {
		conn, err := nftables.New()
		if err != nil {
			return err
		}
		sets, err = conn.GetSets(&nftables.Table{Family: nftables.TableFamilyINet, Name: tableName})
		return err
	}); err != nil {
		t.Fatalf("namespace %s: list the sets: %v", n.name, err)
	}
	return sets
}

// lookupElements returns, for each rule of rules that holds a lookup, the
// number of elements of the set it reads, in the order of the rules.
func (n *realNetns) lookupElements(t *testing.T, rules []*nftables.Rule) []int {
	t.Helper()
	var counts []int
	if err := n.do(func() error {
		conn, err := nftables.New()
		if err != nil {
			return err
		}
		table := &nftables.Table{Family: nftables.TableFamilyINet, Name: tableName}
		for _, rule := range rules {
			for _, e := range rule.Exprs {
				lookup, ok := e.(*expr.Lookup)
				if !ok {
					continue
				}
				elems, err := conn.GetSetElements(&nftables.Set{Table: table, Name: lookup.SetName})
				if err != nil {
					return fmt.Errorf("set %s: %w", lookup.SetName, err)
				}
				counts = append(counts, len(elems))
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("namespace %s: read the set elements: %v", n.name, err)
	}
	return counts
}

// assertGuarded checks that each of the three chains opens with the guard
// for iface alone, without a counter, and that no other rule loads an
// interface name.
func assertGuarded(t *testing.T, lists [3][]*nftables.Rule, iface string) {
	t.Helper()
	for i, rules := range lists {
		key := expr.MetaKeyIIFNAME
		if i == 2 {
			key = expr.MetaKeyOIFNAME
		}
		if len(rules) == 0 {
			t.Errorf("chain %d holds no rule, want the guard first", i)
			continue
		}
		assertExprs(t, rules[0].Exprs, []expr.Any{
			&expr.Meta{Key: key, Register: 1},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte(iface + "\x00")},
			&expr.Verdict{Kind: expr.VerdictAccept},
		})
		for j, rule := range rules[1:] {
			for _, e := range rule.Exprs {
				if meta, ok := e.(*expr.Meta); ok && (meta.Key == expr.MetaKeyIIFNAME || meta.Key == expr.MetaKeyOIFNAME) {
					t.Errorf("chain %d rule %d = %s, want no interface match behind the guard", i, j+1, formatExprs(rule.Exprs))
				}
			}
		}
	}
}

// TestNftablesController_Real drives the kernel's nf_tables and connection
// tracking. It builds three network namespaces: a peer P whose eth0 is joined
// to the node N's plexd0 by a veth pair, as a mesh peer is joined over
// WireGuard, and an external host E behind N's lan0. Every link is created
// inside those namespaces through netlink handles bound to them, never in the
// host's namespace, which may run a live plexd0, and the controller runs on
// a thread inside N.
//
// N's chains filter what arrives on plexd0, delivered to N or forwarded
// through it, and what N's own sockets send over plexd0. What N forwards out
// of plexd0, from E, is not filtered on its way out. The rule that lets P
// reach E is logged, and its NFLOG reader reports P's connection as one N
// forwards.
func TestNftablesController_Real(t *testing.T) {
	// The gate is a variable rather than the effective uid alone, as for
	// TestPFController_Real: sudo go test ./... on a developer's machine
	// should not create namespaces and load rules unasked.
	if os.Getenv("PLEXD_TEST_REAL_NFTABLES") != "1" {
		t.Skip("set PLEXD_TEST_REAL_NFTABLES=1 to load real nftables rules in test network namespaces")
	}
	if os.Geteuid() != 0 {
		t.Skip("creating network namespaces and loading nftables rules needs root; run with sudo")
	}

	p := newRealNetns(t, "P")
	n := newRealNetns(t, "N")
	e := newRealNetns(t, "E")

	// P eth0 <-> N plexd0, and N lan0 <-> E eth0. Each veth is created in N
	// with its peer end placed straight into the other namespace.
	for _, pair := range []struct {
		name, peerName string
		peer           *realNetns
	}{
		{"plexd0", "eth0", p},
		{"lan0", "eth0", e},
	} {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = pair.name
		veth := netlink.NewVeth(attrs)
		veth.PeerName = pair.peerName
		veth.PeerNamespace = netlink.NsFd(pair.peer.ns)
		if err := n.nl.LinkAdd(veth); err != nil {
			t.Fatalf("namespace N: add veth %s with peer %s in %s: %v", pair.name, pair.peerName, pair.peer.name, err)
		}
	}

	p.up(t, "lo", "eth0")
	n.up(t, "lo", "plexd0", "lan0")
	e.up(t, "lo", "eth0")

	p.addAddr(t, "eth0", "10.99.0.2/24")
	p.addAddr(t, "eth0", "fd00:99::2/64")
	n.addAddr(t, "plexd0", "10.99.0.1/24")
	n.addAddr(t, "plexd0", "fd00:99::1/64")
	n.addAddr(t, "lan0", "192.0.2.1/24")
	e.addAddr(t, "eth0", "192.0.2.2/24")

	p.addRoute(t, "eth0", "192.0.2.0/24", "10.99.0.1")
	e.addRoute(t, "eth0", "", "192.0.2.1")

	// plexd0 is a WireGuard device in production and needs no neighbour
	// discovery. The veth standing in for it does, and N's default deny would
	// drop P's neighbour solicitations and advertisements at the input hook,
	// since the kernel leaves them untracked, so both ends know each other's
	// IPv6 neighbour up front. ARP is not IP and passes the inet table.
	p.addNeighbor(t, "eth0", "fd00:99::1", n.link(t, "plexd0").Attrs().HardwareAddr)
	n.addNeighbor(t, "plexd0", "fd00:99::2", p.link(t, "eth0").Attrs().HardwareAddr)

	if err := n.do(func() error {
		return os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644)
	}); err != nil {
		t.Fatalf("namespace N: enable IPv4 forwarding: %v", err)
	}

	n7001 := n.listen(t, ":7001")
	n.listen(t, ":7002")
	e.listen(t, "192.0.2.2:8001")
	e.listen(t, "192.0.2.2:8002")
	p9001 := p.listen(t, "10.99.0.2:9001")
	p.listen(t, "10.99.0.2:9002")
	p.listen(t, "10.99.0.2:9003")
	pUDP9 := p.listenUDP(t, "10.99.0.2:9")
	pUDP10 := p.listenUDP(t, "10.99.0.2:10")
	pUDP7911 := p.listenUDP(t, "10.99.0.2:7911")
	eUDP7911 := e.listenUDP(t, "192.0.2.2:7911")

	const chain = DefaultChainName

	// A plexd before the inet table leaves table ip plexd behind when it
	// crashes, its forward chain ending in a drop of everything from plexd0.
	if err := n.do(func() error {
		conn, err := nftables.New()
		if err != nil {
			return err
		}
		table := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: tableName})
		legacy := conn.AddChain(&nftables.Chain{
			Name:     chain,
			Table:    table,
			Type:     nftables.ChainTypeFilter,
			Hooknum:  nftables.ChainHookForward,
			Priority: nftables.ChainPriorityFilter,
		})
		exprs := ifaceMatchExprs("plexd0", dirIn)
		exprs = append(exprs, &expr.Counter{}, &expr.Verdict{Kind: expr.VerdictDrop})
		conn.AddRule(&nftables.Rule{Table: table, Chain: legacy, Exprs: exprs})
		return conn.Flush()
	}); err != nil {
		t.Fatalf("namespace N: create the legacy table ip plexd: %v", err)
	}
	t.Log("the legacy table ip plexd drops what P forwards through N")
	p.timesOut(t, "192.0.2.2:8001")

	ctrl := NewNftablesController(testLogger())
	// The controller reports what allow8001 admits, which P's connections to
	// E take through N's forward chain. Its NFLOG reader opens in N, where
	// ApplyRules runs.
	sink := &nflogSink{}
	ctrl.SetConnSink(sink)
	t.Cleanup(ctrl.closeLog)
	if err := n.do(ctrl.Probe); err != nil {
		t.Fatalf("Probe() error = %v, want nil", err)
	}
	if err := n.do(func() error { return ctrl.EnsureChain(chain) }); err != nil {
		t.Fatalf("EnsureChain() error = %v, want nil", err)
	}

	t.Log("EnsureChain replaced table ip plexd with table inet plexd and its three chains")
	var ipTables []*nftables.Table
	var inetChains []*nftables.Chain
	if err := n.do(func() error {
		conn, err := nftables.New()
		if err != nil {
			return err
		}
		if ipTables, err = conn.ListTablesOfFamily(nftables.TableFamilyIPv4); err != nil {
			return err
		}
		inetChains, err = conn.ListChainsOfTableFamily(nftables.TableFamilyINet)
		return err
	}); err != nil {
		t.Fatalf("namespace N: list tables and chains: %v", err)
	}
	for _, table := range ipTables {
		if table.Name == tableName {
			t.Errorf("table ip %s is still there after EnsureChain", tableName)
		}
	}
	hooks := make(map[string]nftables.ChainHook)
	for _, ch := range inetChains {
		if ch.Table.Name == tableName && ch.Hooknum != nil {
			hooks[ch.Name] = *ch.Hooknum
		}
	}
	inputName, forwardName, outputName := chainNames(chain)
	if hook, ok := hooks[inputName]; !ok || hook != *nftables.ChainHookInput {
		t.Errorf("chain inet %s %s: hook %v, present %v; want the input hook", tableName, inputName, hook, ok)
	}
	if hook, ok := hooks[forwardName]; !ok || hook != *nftables.ChainHookForward {
		t.Errorf("chain inet %s %s: hook %v, present %v; want the forward hook", tableName, forwardName, hook, ok)
	}
	if hook, ok := hooks[outputName]; !ok || hook != *nftables.ChainHookOutput {
		t.Errorf("chain inet %s %s: hook %v, present %v; want the output hook", tableName, outputName, hook, ok)
	}

	// The ruleset the engine builds for these rules on plexd0: allows, then
	// the address-less default deny. allowOut9001 is N's own copy of a rule
	// from N to P, the one the control plane compiles for the source node.
	// allow8001 is logged, under tag 9/0.
	allow7001v4 := FirewallRule{Interface: "plexd0", SrcIP: "10.99.0.0/24", DstIP: "10.99.0.1/32", Port: 7001, Protocol: "tcp", Action: "allow"}
	allow7001v6 := FirewallRule{Interface: "plexd0", SrcIP: "fd00:99::/64", DstIP: "fd00:99::1/128", Port: 7001, Protocol: "tcp", Action: "allow"}
	allow8001 := FirewallRule{Interface: "plexd0", SrcIP: "10.99.0.2/32", DstIP: "192.0.2.0/24", Port: 8001, Protocol: "tcp", Action: "allow", LogTag: "9/0"}
	allowOut9001 := FirewallRule{Interface: "plexd0", SrcIP: "10.99.0.1/32", DstIP: "10.99.0.2/32", Port: 9001, Protocol: "tcp", Action: "allow"}
	deny := FirewallRule{Interface: "plexd0", Action: "deny"}
	apply := func(rules ...FirewallRule) {
		t.Helper()
		if err := n.do(func() error { return ctrl.ApplyRules(chain, rules) }); err != nil {
			t.Fatalf("ApplyRules() error = %v, want nil", err)
		}
	}
	apply(allow7001v4, allow7001v6, allow8001, allowOut9001, deny)

	t.Log("each chain opens with the guard for plexd0, and no rule behind it matches an interface")
	firstRules := n.chainRules(t, chain)
	assertGuarded(t, firstRules, "plexd0")

	t.Log("the unlogged allows are anonymous sets, and each chain holds a rule that looks them up")
	firstSets := n.sets(t)
	if len(firstSets) == 0 {
		t.Errorf("table inet %s holds no set after the first apply", tableName)
	}
	for _, set := range firstSets {
		if !set.Anonymous {
			t.Errorf("set %s is not anonymous", set.Name)
		}
	}
	for i, rules := range firstRules {
		if len(n.lookupElements(t, rules)) == 0 {
			t.Errorf("chain %d holds no rule with a lookup", i)
		}
	}

	t.Log("P reaches what the rules allow on N over both families, and nothing else; N's replies leave through the output chain")
	p.connects(t, "10.99.0.1:7001")
	p.connects(t, "[fd00:99::1]:7001")
	p.timesOut(t, "10.99.0.1:7002")
	p.timesOut(t, "[fd00:99::1]:7002")

	t.Log("P reaches what the rules allow on E through N, and nothing else")
	toE := p.connects(t, "192.0.2.2:8001")
	p.timesOut(t, "192.0.2.2:8002")

	t.Log("the log rule of allow8001 reports P's connection to E as forwarded")
	wantForward := ConnEvent{
		Tag:      "9/0",
		Dir:      ConnForward,
		Src:      netip.MustParseAddr("10.99.0.2"),
		Dst:      netip.MustParseAddr("192.0.2.2"),
		Protocol: 6,
		DstPort:  8001,
	}
	if toE != nil {
		wantForward.SrcPort = uint16(toE.LocalAddr().(*net.TCPAddr).Port)
	}
	if !sink.waitEvent(5*time.Second, func(ev ConnEvent) bool {
		if toE == nil {
			ev.SrcPort = 0
		}
		return ev == wantForward
	}) {
		_, events := sink.recorded()
		t.Errorf("no event %+v within 5 s; the sink recorded %+v", wantForward, events)
	}

	t.Log("N reaches what the rules allow on P, and nothing else")
	n.connects(t, "10.99.0.2:9001")
	n.blocked(t, "10.99.0.2:9003")

	t.Log("what E opens to P through N is not filtered on its way out of plexd0")
	e.connects(t, "10.99.0.2:9002")

	// Two kinds of traffic leave plexd0 from N with a source that is not
	// N's mesh address, and masquerade gives them that address only at
	// postrouting, after the output chain. kube-proxy DNATs a host-network
	// connection to a Service onto its endpoint at the output hook's nat
	// chain; N plays that with 10.96.0.10, routed via lan0, DNATed onto P's
	// 9003. IPVS sends a Pod's packet through the output hook with the Pod's
	// address as source; N plays that with a socket bound to its lan0
	// address 192.0.2.1 that connects to P's 9003 straight through plexd0.
	// No rule allows 9003, and both connections still come up.
	t.Log("connections that leave plexd0 with a foreign source and are masqueraded onto N's mesh address are not filtered")
	n.addRoute(t, "lan0", "10.96.0.0/12", "192.0.2.2")
	if err := n.do(func() error { return addServiceNAT("10.96.0.10", "10.99.0.2", 9003, "plexd0") }); err != nil {
		t.Fatalf("namespace N: add the service nat table: %v", err)
	}
	n.connects(t, "10.96.0.10:9003")
	var bound net.Conn
	if err := n.do(func() error {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("192.0.2.1")}, Timeout: 5 * time.Second}
		var err error
		bound, err = d.Dial("tcp", "10.99.0.2:9003")
		return err
	}); err != nil {
		t.Errorf("N could not connect from 192.0.2.1 to 10.99.0.2:9003 through plexd0: %v", err)
	} else {
		_ = bound.Close()
	}
	if err := n.do(func() error {
		conn, err := nftables.New()
		if err != nil {
			return err
		}
		conn.DelTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: serviceNATTable})
		return conn.Flush()
	}); err != nil {
		t.Fatalf("namespace N: delete the service nat table: %v", err)
	}

	t.Log("N sends UDP to P's port 9, the relay probe's, and to port 7911, the round-trip probe's, without a rule, and nothing to port 10")
	sendUDP := func(addr string) error {
		return n.do(func() error {
			c, err := net.Dial("udp", addr)
			if err != nil {
				return err
			}
			defer func() { _ = c.Close() }()
			_, err = c.Write([]byte("u"))
			return err
		})
	}
	dgram := make([]byte, 16)
	if err := sendUDP("10.99.0.2:9"); err != nil {
		t.Errorf("N send to udp 10.99.0.2:9: %v", err)
	}
	if err := pUDP9.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if nr, from, err := pUDP9.ReadFrom(dgram); err != nil {
		t.Errorf("P read on udp port 9: %v, want N's datagram within 2 s", err)
	} else if string(dgram[:nr]) != "u" {
		t.Errorf("P read %q from %s on udp port 9, want \"u\"", dgram[:nr], from)
	}
	if err := sendUDP("10.99.0.2:7911"); err != nil {
		t.Errorf("N send to udp 10.99.0.2:7911: %v", err)
	}
	if err := pUDP7911.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if nr, from, err := pUDP7911.ReadFrom(dgram); err != nil {
		t.Errorf("P read on udp port 7911: %v, want N's datagram within 2 s", err)
	} else if string(dgram[:nr]) != "u" {
		t.Errorf("P read %q from %s on udp port 7911, want \"u\"", dgram[:nr], from)
	}
	if err := sendUDP("10.99.0.2:10"); err != nil {
		t.Logf("N send to udp 10.99.0.2:10: %v", err)
	}
	if err := pUDP10.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if nr, from, err := pUDP10.ReadFrom(dgram); err == nil {
		t.Errorf("P read %q from %s on udp port 10, want nothing within 2 s", dgram[:nr], from)
	} else {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Errorf("P read on udp port 10: %v, want a timeout", err)
		}
	}

	t.Log("what P sends to UDP port 7911 of E is forwarded by N and meets no exemption: nothing arrives")
	if err := p.do(func() error {
		c, err := net.Dial("udp", "192.0.2.2:7911")
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		_, err = c.Write([]byte("f"))
		return err
	}); err != nil {
		t.Errorf("P send to udp 192.0.2.2:7911: %v", err)
	}
	if err := eUDP7911.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if nr, from, err := eUDP7911.ReadFrom(dgram); err == nil {
		t.Errorf("E read %q from %s on udp port 7911, want nothing within 2 s: the forward chain holds no round-trip probe exemption", dgram[:nr], from)
	} else {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Errorf("E read on udp port 7911: %v, want a timeout", err)
		}
	}

	t.Log("a revoked rule cuts an established connection at its next packet")
	client := p.connects(t, "10.99.0.1:7001")
	if client == nil {
		t.FailNow()
	}
	server := n7001.accepted(t, client)
	buf := make([]byte, 1)
	if _, err := client.Write([]byte("a")); err != nil {
		t.Fatalf("P write before the revoke: %v", err)
	}
	if err := server.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Read(buf); err != nil || buf[0] != 'a' {
		t.Fatalf("N read before the revoke: %q, %v; want \"a\"", buf, err)
	}
	apply(allow8001, deny)
	if _, err := client.Write([]byte("b")); err != nil {
		t.Fatalf("P write after the revoke: %v", err)
	}
	if err := server.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if nr, err := server.Read(buf); nr > 0 {
		t.Errorf("N read %q after the 7001 rule was revoked, want nothing within 2 s", buf[:nr])
	} else {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Errorf("N read after the revoke: %v, want a timeout", err)
		}
	}

	t.Log("a revoked rule cuts an established connection N opened at its next packet")
	apply(allow7001v4, allow7001v6, allow8001, allowOut9001, deny)
	out := n.connects(t, "10.99.0.2:9001")
	if out == nil {
		t.FailNow()
	}
	peer := p9001.accepted(t, out)
	if _, err := out.Write([]byte("a")); err != nil {
		t.Fatalf("N write before the revoke: %v", err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Read(buf); err != nil || buf[0] != 'a' {
		t.Fatalf("P read before the revoke: %q, %v; want \"a\"", buf, err)
	}
	apply(allow7001v4, allow7001v6, allow8001, deny)
	if _, err := out.Write([]byte("b")); err != nil {
		t.Logf("N write after the revoke: %v", err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if nr, err := peer.Read(buf); nr > 0 {
		t.Errorf("P read %q after the 9001 rule was revoked, want nothing within 2 s", buf[:nr])
	} else {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Errorf("P read after the revoke: %v, want a timeout", err)
		}
	}

	t.Log("a ruleset for plexd9, which N does not have, lets P's connection pass at the guards: no counter moves")
	apply(
		FirewallRule{Interface: "plexd9", SrcIP: "10.99.0.2/32", DstIP: "10.99.0.1/32", Port: 7002, Protocol: "tcp", Action: "allow"},
		FirewallRule{Interface: "plexd9", Action: "deny"},
	)
	p.connects(t, "10.99.0.1:7002")
	for i, rules := range n.chainRules(t, chain) {
		for j, rule := range rules {
			for _, e := range rule.Exprs {
				if c, ok := e.(*expr.Counter); ok && c.Packets != 0 {
					t.Errorf("chain %d rule %d counted %d packets, want 0: %s", i, j, c.Packets, formatExprs(rule.Exprs))
				}
			}
		}
	}

	t.Log("with rules on plexd0 and lan0 the guard names both, and each rule keeps its interface")
	apply(
		deny,
		FirewallRule{Interface: "lan0", SrcIP: "192.0.2.0/24", DstIP: "192.0.2.1/32", Port: 7002, Protocol: "tcp", Action: "allow"},
		FirewallRule{Interface: "lan0", Action: "deny"},
	)
	e.connects(t, "192.0.2.1:7002")
	e.timesOut(t, "192.0.2.1:7001")
	p.timesOut(t, "10.99.0.1:7002")

	t.Log("a rule for any protocol, a set of the address shape, admits P's TCP connection")
	apply(FirewallRule{Interface: "plexd0", SrcIP: "10.99.0.2/32", DstIP: "10.99.0.1/32", Action: "allow"}, deny)
	p.connects(t, "10.99.0.1:7002")

	t.Log("a udp rule without a port, a set of the protocol shape, admits the datagram the default deny alone drops")
	nUDP7050 := n.listenUDP(t, "10.99.0.1:7050")
	pSendUDP := func(payload string) {
		t.Helper()
		if err := p.do(func() error {
			c, err := net.Dial("udp", "10.99.0.1:7050")
			if err != nil {
				return err
			}
			defer func() { _ = c.Close() }()
			_, err = c.Write([]byte(payload))
			return err
		}); err != nil {
			t.Errorf("P send to udp 10.99.0.1:7050: %v", err)
		}
	}
	apply(deny)
	pSendUDP("d")
	if err := nUDP7050.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if nr, from, err := nUDP7050.ReadFrom(dgram); err == nil {
		t.Errorf("N read %q from %s on udp port 7050 under the default deny alone, want nothing within 2 s", dgram[:nr], from)
	} else {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Errorf("N read on udp port 7050: %v, want a timeout", err)
		}
	}
	apply(FirewallRule{Interface: "plexd0", SrcIP: "10.99.0.2/32", DstIP: "10.99.0.1/32", Protocol: "udp", Action: "allow"}, deny)
	pSendUDP("u")
	if err := nUDP7050.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if nr, from, err := nUDP7050.ReadFrom(dgram); err != nil {
		t.Errorf("N read on udp port 7050: %v, want P's datagram within 2 s", err)
	} else if string(dgram[:nr]) != "u" {
		t.Errorf("N read %q from %s on udp port 7050, want \"u\"", dgram[:nr], from)
	}

	// The kernel refuses an element whose first or last point lies inside an
	// element its set holds already, and fails the whole batch: crossing
	// port ranges must go into two sets, and a rule another one contains is
	// dropped. 10.99.0.0/24 7010-7020 and 10.0.0.0/8 7030 share a layer,
	// 7015-7025 crosses 7010-7020 and takes a second one, and 10.99.0.2/32
	// 7030 lies inside 10.0.0.0/8 7030.
	t.Log("crossing port ranges and a contained rule apply, are enforced, and take two sets of three elements")
	for _, addr := range []string{":7012", ":7022", ":7026", ":7030"} {
		n.listen(t, addr)
	}
	apply(
		FirewallRule{Interface: "plexd0", SrcIP: "10.99.0.0/24", DstIP: "10.99.0.1/32", Port: 7010, PortTo: 7020, Protocol: "tcp", Action: "allow"},
		FirewallRule{Interface: "plexd0", SrcIP: "10.99.0.0/24", DstIP: "10.99.0.1/32", Port: 7015, PortTo: 7025, Protocol: "tcp", Action: "allow"},
		FirewallRule{Interface: "plexd0", SrcIP: "10.0.0.0/8", DstIP: "10.99.0.1/32", Port: 7030, Protocol: "tcp", Action: "allow"},
		FirewallRule{Interface: "plexd0", SrcIP: "10.99.0.2/32", DstIP: "10.99.0.1/32", Port: 7030, Protocol: "tcp", Action: "allow"},
		deny,
	)
	p.connects(t, "10.99.0.1:7012")
	p.connects(t, "10.99.0.1:7022")
	p.connects(t, "10.99.0.1:7030")
	p.timesOut(t, "10.99.0.1:7026")
	if counts := n.lookupElements(t, n.chainRules(t, chain)[0]); len(counts) != 2 || counts[0]+counts[1] != 3 {
		t.Errorf("the input chain's set rules read sets of %v elements, want two sets of three elements together", counts)
	}

	t.Log("a controller whose kernel refused the sets writes the first ruleset as a list behind the guard, and enforces it")
	listCtrl := NewNftablesController(testLogger())
	listCtrl.listOnly = true
	if err := n.do(func() error {
		return listCtrl.ApplyRules(chain, []FirewallRule{allow7001v4, allow7001v6, allow8001, allowOut9001, deny})
	}); err != nil {
		t.Fatalf("ApplyRules() of the list-only controller error = %v, want nil", err)
	}
	listRules := n.chainRules(t, chain)
	assertGuarded(t, listRules, "plexd0")
	for i, rules := range listRules {
		for j, rule := range rules {
			if slices.ContainsFunc(rule.Exprs, func(e expr.Any) bool { _, ok := e.(*expr.Lookup); return ok }) {
				t.Errorf("chain %d rule %d = %s, want no lookup in the list", i, j, formatExprs(rule.Exprs))
			}
		}
	}
	p.connects(t, "10.99.0.1:7001")
	p.connects(t, "[fd00:99::1]:7001")
	p.timesOut(t, "10.99.0.1:7002")
	p.timesOut(t, "[fd00:99::1]:7002")
	p.connects(t, "192.0.2.2:8001")
	p.timesOut(t, "192.0.2.2:8002")
	n.connects(t, "10.99.0.2:9001")
	n.blocked(t, "10.99.0.2:9003")

	// Every rule add and every set element is echoed back on the batch's
	// netlink socket, which the default buffers cannot hold for a ruleset of
	// a few dozen rules written into three chains (applyBufferBytes).
	t.Log("a ruleset of 3000 policy rules applies in one batch, as one set of 3002 elements per chain, and is enforced")
	n.listen(t, ":7003")
	large := make([]FirewallRule, 0, 3003)
	for i := range 3000 {
		large = append(large, FirewallRule{
			Interface: "plexd0", SrcIP: fmt.Sprintf("10.98.%d.%d/32", i/250, i%250+1), DstIP: "10.99.0.1/32",
			Port: 5432, Protocol: "tcp", Action: "allow",
		})
	}
	allow7003 := FirewallRule{Interface: "plexd0", SrcIP: "10.99.0.2/32", DstIP: "10.99.0.1/32", Port: 7003, Protocol: "tcp", Action: "allow"}
	apply(append(large, allow7001v4, allow7003, deny)...)
	for i, rules := range n.chainRules(t, chain) {
		if counts := n.lookupElements(t, rules); len(counts) != 1 || counts[0] != 3002 {
			t.Errorf("chain %d's set rules read sets of %v elements, want one set of 3002", i, counts)
		}
	}
	p.connects(t, "10.99.0.1:7001")
	p.connects(t, "10.99.0.1:7003")
	p.timesOut(t, "10.99.0.1:7002")

	t.Log("N reaches its own mesh address under the default deny alone")
	apply(deny)
	n.connects(t, "10.99.0.1:7002")

	t.Log("FlushChain empties all three chains: input, forward and output traffic pass again")
	if err := n.do(func() error { return ctrl.FlushChain(chain) }); err != nil {
		t.Fatalf("FlushChain() error = %v, want nil", err)
	}
	if sets := n.sets(t); len(sets) != 0 {
		t.Errorf("table inet %s holds %d sets after FlushChain, want none", tableName, len(sets))
	}
	p.connects(t, "10.99.0.1:7002")
	p.connects(t, "192.0.2.2:8002")
	n.connects(t, "10.99.0.2:9003")

	t.Log("DeleteChain removes all three chains, and a second call is a no-op")
	apply(deny)
	p.timesOut(t, "192.0.2.2:8002")
	if err := n.do(func() error { return ctrl.DeleteChain(chain) }); err != nil {
		t.Fatalf("DeleteChain() error = %v, want nil", err)
	}
	if err := n.do(func() error {
		conn, err := nftables.New()
		if err != nil {
			return err
		}
		inetChains, err = conn.ListChainsOfTableFamily(nftables.TableFamilyINet)
		return err
	}); err != nil {
		t.Fatalf("namespace N: list chains: %v", err)
	}
	for _, ch := range inetChains {
		if ch.Table.Name == tableName && (ch.Name == inputName || ch.Name == forwardName || ch.Name == outputName) {
			t.Errorf("chain inet %s %s is still there after DeleteChain", tableName, ch.Name)
		}
	}
	p.connects(t, "10.99.0.1:7002")
	p.connects(t, "192.0.2.2:8002")
	n.connects(t, "10.99.0.2:9003")
	if err := n.do(func() error { return ctrl.DeleteChain(chain) }); err != nil {
		t.Errorf("second DeleteChain() error = %v, want nil", err)
	}

	// A plexd before the output chain left its input and forward chains
	// behind. Teardown flushes before it deletes, so FlushChain has to act on
	// the two that exist rather than fail on the missing third.
	t.Log("FlushChain and DeleteChain act on the chains that exist, and FlushChain of an unknown chain is a no-op")
	if err := n.do(func() error {
		conn, err := nftables.New()
		if err != nil {
			return err
		}
		table := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: tableName})
		input, forward, _ := baseChains(table, chain)
		conn.AddChain(input)
		conn.AddChain(forward)
		return conn.Flush()
	}); err != nil {
		t.Fatalf("namespace N: create the input and forward chains alone: %v", err)
	}
	if err := n.do(func() error { return ctrl.FlushChain(chain) }); err != nil {
		t.Errorf("FlushChain() of the input and forward chains alone error = %v, want nil", err)
	}
	if err := n.do(func() error { return ctrl.DeleteChain(chain) }); err != nil {
		t.Errorf("DeleteChain() of the input and forward chains alone error = %v, want nil", err)
	}
	if err := n.do(func() error {
		conn, err := nftables.New()
		if err != nil {
			return err
		}
		inetChains, err = conn.ListChainsOfTableFamily(nftables.TableFamilyINet)
		return err
	}); err != nil {
		t.Fatalf("namespace N: list chains: %v", err)
	}
	for _, ch := range inetChains {
		if ch.Table.Name == tableName && (ch.Name == inputName || ch.Name == forwardName) {
			t.Errorf("chain inet %s %s is still there after DeleteChain", tableName, ch.Name)
		}
	}
	if err := n.do(func() error { return ctrl.FlushChain("plexd-test-unknown") }); err != nil {
		t.Errorf("FlushChain() of an unknown chain error = %v, want nil", err)
	}
}

// serviceNATTable is the IPv4 nat table addServiceNAT creates.
const serviceNATTable = "plexd-test-service-nat"

// addServiceNAT adds what kube-proxy and a masquerading CNI do for a
// host-network connection to a Service whose endpoint sits behind the mesh:
// at the output hook, before the filter chains, TCP to service:port is DNATed
// to endpoint:port, and at postrouting what leaves through meshIface is
// masqueraded onto that interface's address.
func addServiceNAT(service, endpoint string, port uint16, meshIface string) error {
	conn, err := nftables.New()
	if err != nil {
		return err
	}
	table := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: serviceNATTable})
	out := conn.AddChain(&nftables.Chain{
		Name:     "output",
		Table:    table,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityNATDest,
	})
	conn.AddRule(&nftables.Rule{Table: table, Chain: out, Exprs: []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: net.ParseIP(service).To4()},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: portBytes(port)},
		&expr.Immediate{Register: 1, Data: net.ParseIP(endpoint).To4()},
		&expr.Immediate{Register: 2, Data: portBytes(port)},
		&expr.NAT{Type: expr.NATTypeDestNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: 1, RegProtoMin: 2},
	}})
	post := conn.AddChain(&nftables.Chain{
		Name:     "postrouting",
		Table:    table,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookPostrouting,
		Priority: nftables.ChainPriorityNATSource,
	})
	conn.AddRule(&nftables.Rule{Table: table, Chain: post, Exprs: append(ifaceMatchExprs(meshIface, dirOut), &expr.Masq{})})
	return conn.Flush()
}

// TestNftablesController_RealDeviceRules proves with traffic what the table
// inet plexd-devices lets a user access device reach. It builds four network
// namespaces like TestNftablesController_Real. Veth pairs join the bridge B to
// the devices D over wg-ua-a0a0a0e1, which stands in for a provider's
// interface, to the mesh node M over plexd0, and to the host H over lan0. D
// holds the addresses of two devices, 10.77.0.2 and 10.77.0.3. A nat table of
// another program publishes port 8001 of H on port 8080 of B's mesh address.
//
// The checks share the namespaces and build on each other, so they run in
// this order: the first one needs a kernel without device rules, and the
// policy chains stand from the fourth one on.
func TestNftablesController_RealDeviceRules(t *testing.T) {
	if os.Getenv("PLEXD_TEST_REAL_NFTABLES") != "1" {
		t.Skip("set PLEXD_TEST_REAL_NFTABLES=1 to load real nftables rules in test network namespaces")
	}
	if os.Geteuid() != 0 {
		t.Skip("creating network namespaces and loading nftables rules needs root; run with sudo")
	}

	const provider, chain = "wg-ua-a0a0a0e1", DefaultChainName

	d := newRealNetns(t, "D")
	b := newRealNetns(t, "B")
	m := newRealNetns(t, "M")
	h := newRealNetns(t, "H")
	for _, n := range []*realNetns{d, b, m, h} {
		// The policy's default deny would count the neighbour discovery of
		// IPv6 on plexd0, which comes on its own, among the refused packets.
		if err := n.do(func() error {
			return os.WriteFile("/proc/sys/net/ipv6/conf/all/disable_ipv6", []byte("1\n"), 0o644)
		}); err != nil {
			t.Fatalf("namespace %s: disable IPv6: %v", n.name, err)
		}
	}
	for _, pair := range []struct {
		name string
		peer *realNetns
	}{
		{provider, d},
		{"plexd0", m},
		{"lan0", h},
	} {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = pair.name
		veth := netlink.NewVeth(attrs)
		veth.PeerName = "eth0"
		veth.PeerNamespace = netlink.NsFd(pair.peer.ns)
		if err := b.nl.LinkAdd(veth); err != nil {
			t.Fatalf("namespace B: add veth %s with its peer in %s: %v", pair.name, pair.peer.name, err)
		}
	}
	for _, n := range []*realNetns{d, m, h} {
		n.up(t, "lo", "eth0")
	}
	b.up(t, "lo", provider, "plexd0", "lan0")

	d.addAddr(t, "eth0", "10.77.0.2/24")
	d.addAddr(t, "eth0", "10.77.0.3/24")
	b.addAddr(t, provider, "10.77.0.1/24")
	b.addAddr(t, "plexd0", "10.42.0.1/16")
	b.addAddr(t, "lan0", "192.0.2.1/24")
	m.addAddr(t, "eth0", "10.42.0.7/16")
	h.addAddr(t, "eth0", "192.0.2.2/24")
	d.addRoute(t, "eth0", "", "10.77.0.1")
	m.addRoute(t, "eth0", "10.77.0.0/24", "10.42.0.1")
	h.addRoute(t, "eth0", "", "192.0.2.1")
	if err := b.do(func() error {
		return os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644)
	}); err != nil {
		t.Fatalf("namespace B: enable IPv4 forwarding: %v", err)
	}
	if err := b.do(func() error { return publishPort("10.42.0.1", 8080, "192.0.2.2", 8001) }); err != nil {
		t.Fatalf("namespace B: publish port 8080: %v", err)
	}

	m7101 := m.listen(t, ":7101")
	m.listen(t, ":7102")
	b7103 := b.listen(t, ":7103")
	b.listen(t, ":7104")
	h8001 := h.listen(t, ":8001")
	h.listen(t, ":8002")
	d9001 := d.listen(t, ":9001")

	ctrl := NewNftablesController(tunTestLogger(t))
	sink := newTunConnSink()
	ctrl.SetConnSink(sink)
	t.Cleanup(ctrl.closeLog)

	ruleset := func(iface string, rules ...FirewallRule) DeviceRuleset {
		return DeviceRuleset{
			Interface:     iface,
			MeshInterface: "plexd0",
			MeshPrefix:    netip.MustParsePrefix("10.42.0.0/16"),
			Rules:         rules,
		}
	}
	apply := func(t *testing.T, rules ...FirewallRule) {
		t.Helper()
		if err := b.do(func() error { return ctrl.ApplyDeviceRules(ruleset(provider, rules...)) }); err != nil {
			t.Fatalf("ApplyDeviceRules() error = %v, want nil", err)
		}
	}
	// allow is a rule of the first device for one TCP port of dst.
	allow := func(dst string, port int) FirewallRule {
		return FirewallRule{SrcIP: "10.77.0.2/32", DstIP: dst, Port: port, Protocol: "tcp", Action: "allow"}
	}
	logged := func(rule FirewallRule, tag string) FirewallRule {
		rule.LogTag = tag
		return rule
	}
	send := func(t *testing.T, c net.Conn, msg string) {
		t.Helper()
		if _, err := c.Write([]byte(msg)); err != nil {
			t.Fatalf("write %q from %s: %v", msg, c.LocalAddr(), err)
		}
	}
	// read returns what arrives on c within wait, and "" when nothing does.
	read := func(t *testing.T, c net.Conn, wait time.Duration) string {
		t.Helper()
		if err := c.SetReadDeadline(time.Now().Add(wait)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 16)
		n, err := c.Read(buf)
		var netErr net.Error
		if err != nil && (!errors.As(err, &netErr) || !netErr.Timeout()) {
			t.Errorf("read on %s: %v, want data or a timeout", c.LocalAddr(), err)
		}
		return string(buf[:n])
	}
	arrives := func(t *testing.T, c net.Conn, want string) {
		t.Helper()
		if got := read(t, c, 5*time.Second); got != want {
			t.Errorf("%s read %q within 5 s, want %q", c.LocalAddr(), got, want)
		}
	}
	nothingArrives := func(t *testing.T, c net.Conn) {
		t.Helper()
		if got := read(t, c, 2*time.Second); got != "" {
			t.Errorf("%s read %q, want nothing within 2 s", c.LocalAddr(), got)
		}
	}
	// open connects the first device to addr, which ln serves, and returns
	// both ends once a byte of the device arrived.
	open := func(t *testing.T, addr string, ln *realListener) (client, server net.Conn) {
		t.Helper()
		if client = d.connects(t, addr); client == nil {
			t.FailNow()
		}
		server = ln.accepted(t, client)
		send(t, client, "a")
		arrives(t, server, "a")
		return client, server
	}
	// dialFrom opens a TCP connection from src, an address of n.
	dialFrom := func(n *realNetns, src, addr string, timeout time.Duration) (net.Conn, error) {
		var c net.Conn
		err := n.do(func() error {
			dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}, Timeout: timeout}
			var err error
			c, err = dialer.Dial("tcp", addr)
			return err
		})
		return c, err
	}

	t.Run("no rule set", func(t *testing.T) {
		d.connects(t, "10.42.0.7:7101")
		d.connects(t, "10.42.0.1:7103")
		d.connects(t, "10.42.0.1:8080")
	})

	t.Run("empty set", func(t *testing.T) {
		apply(t)
		d.timesOut(t, "10.42.0.7:7101")
		d.timesOut(t, "10.42.0.1:7103")
		d.timesOut(t, "10.42.0.1:8080")
		d.connects(t, "10.77.0.1:7103")
		d.connects(t, "192.0.2.1:7103")
		d.connects(t, "192.0.2.2:8002")
	})

	t.Run("answers under an empty set", func(t *testing.T) {
		apply(t)
		for _, from := range []struct {
			n    *realNetns
			addr string
		}{{m, "10.42.0.7"}, {b, "10.42.0.1"}} {
			client, err := dialFrom(from.n, from.addr, "10.77.0.2:9001", 5*time.Second)
			if err != nil {
				t.Errorf("%s could not connect from %s to the device: %v", from.n.name, from.addr, err)
				continue
			}
			server := d9001.accepted(t, client)
			send(t, client, "q")
			arrives(t, server, "q")
			send(t, server, "r")
			arrives(t, client, "r")
			_ = client.Close()
		}
	})

	// The policy lets M open to the device, so that nothing left of the
	// connection above counts as refused.
	if err := b.do(func() error {
		if err := ctrl.EnsureChain(chain); err != nil {
			return err
		}
		return ctrl.ApplyRules(chain, []FirewallRule{
			{Interface: "plexd0", SrcIP: "10.42.0.7/32", DstIP: "10.77.0.2/32", Port: 9001, Protocol: "tcp", Action: "allow"},
			{Interface: "plexd0", Action: "deny"},
		})
	}); err != nil {
		t.Fatalf("namespace B: install the policy chains: %v", err)
	}

	t.Run("policy drop counts", func(t *testing.T) {
		dropped := func() uint64 {
			t.Helper()
			var packets uint64
			if err := b.do(func() error {
				var err error
				packets, _, err = ctrl.DropCounts(chain)
				return err
			}); err != nil {
				t.Fatalf("DropCounts() error = %v, want nil", err)
			}
			return packets
		}
		apply(t)
		before := dropped()
		d.timesOut(t, "10.42.0.7:7101")
		d.timesOut(t, "10.42.0.1:7103")
		after := dropped()
		if after != before {
			t.Errorf("DropCounts() went from %d to %d packets over what the device rules refused, want no change", before, after)
		}
		m.timesOut(t, "10.42.0.1:7103")
		if got := dropped(); got <= after {
			t.Errorf("DropCounts() = %d packets after the policy refused M, want more than %d", got, after)
		}
	})

	t.Run("rule for one device and port", func(t *testing.T) {
		apply(t, allow("10.42.0.7/32", 7101))
		d.connects(t, "10.42.0.7:7101")
		d.timesOut(t, "10.42.0.7:7102")
		c, err := dialFrom(d, "10.77.0.3", "10.42.0.7:7101", 2*time.Second)
		var netErr net.Error
		switch {
		case err == nil:
			_ = c.Close()
			t.Error("the second device connected to 10.42.0.7:7101, want the connection attempt dropped")
		case !errors.As(err, &netErr) || !netErr.Timeout():
			t.Errorf("the second device dialing 10.42.0.7:7101: %v, want a timeout", err)
		}
	})

	// Every rule add and every set element is echoed back on the batch's
	// netlink socket, which needs buffers of the batch's size (newListConn).
	t.Run("3000 rules", func(t *testing.T) {
		rules := make([]FirewallRule, 0, 3001)
		for i := range 3000 {
			rules = append(rules, FirewallRule{
				SrcIP: fmt.Sprintf("10.77.%d.%d/32", 1+i/250, i%250+1), DstIP: "10.42.0.7/32",
				Port: 7101, Protocol: "tcp", Action: "allow",
			})
		}
		apply(t, append(rules, allow("10.42.0.7/32", 7101))...)
		d.connects(t, "10.42.0.7:7101")
		d.timesOut(t, "10.42.0.7:7102")
	})

	t.Run("mesh address and published port", func(t *testing.T) {
		t.Log("port 8001, which the packet carries after the translation, does not open port 8080")
		apply(t, allow("10.42.0.1/32", 7103), allow("10.42.0.1/32", 8001))
		d.connects(t, "10.42.0.1:7103")
		d.timesOut(t, "10.42.0.1:8080")
		apply(t, allow("10.42.0.1/32", 8080))
		d.connects(t, "10.42.0.1:8080")
		d.timesOut(t, "10.42.0.1:7103")
	})

	t.Run("logged rules", func(t *testing.T) {
		apply(t, logged(allow("10.42.0.7/32", 7101), "d1/0"), logged(allow("10.42.0.1/32", 7103), "d1/1"), allow("10.42.0.1/32", 7104))
		from := sink.mark()
		toNode, _ := open(t, "10.42.0.7:7101", m7101)
		toBridge, _ := open(t, "10.42.0.1:7103", b7103)
		d.connects(t, "10.42.0.1:7104")
		event := func(tag string, dir ConnDir, c net.Conn) ConnEvent {
			src, dst := c.LocalAddr().(*net.TCPAddr).AddrPort(), c.RemoteAddr().(*net.TCPAddr).AddrPort()
			return ConnEvent{Tag: tag, Dir: dir, Src: src.Addr().Unmap(), Dst: dst.Addr().Unmap(), Protocol: protoTCP, SrcPort: src.Port(), DstPort: dst.Port()}
		}
		sink.expectEvents(t, from, "one connection to M, one to the mesh address and one no rule logs",
			event("d1/0", ConnForward, toNode), event("d1/1", ConnIn, toBridge))
	})

	t.Run("revoked rule", func(t *testing.T) {
		apply(t, allow("10.42.0.7/32", 7101), allow("10.42.0.1/32", 7103))
		toNode, node := open(t, "10.42.0.7:7101", m7101)
		toBridge, bridge := open(t, "10.42.0.1:7103", b7103)
		apply(t)
		send(t, toNode, "b")
		nothingArrives(t, node)
		send(t, toBridge, "b")
		nothingArrives(t, bridge)
	})

	// A device that lost its rule can end the conntrack entry of its
	// connection with an RST, which the prerouting chain keeps from the
	// service. forget stands for that RST. What the service sends then belongs
	// to no connection conntrack knows: accepted, it would open a new entry
	// and make the device's segments its replies.
	t.Run("revoked connection conntrack forgot", func(t *testing.T) {
		apply(t, allow("10.42.0.1/32", 7103))
		device, service := open(t, "10.42.0.1:7103", b7103)
		apply(t)
		b.forget(t, device)
		send(t, service, "x")
		nothingArrives(t, device)
		send(t, device, "y")
		nothingArrives(t, service)

		t.Log("both ends still hold the connection: with the rule back it goes on")
		apply(t, allow("10.42.0.1/32", 7103))
		arrives(t, service, "y")
		arrives(t, device, "x")
	})

	// While no rule set stands, as when plexd restarts, nothing drops what the
	// service sends on a connection conntrack forgot. It opens an entry with
	// the service as the side that started it, whose replies every set lets
	// pass. A fresh set ends it, and leaves what a mesh node opened.
	t.Run("revoked connection the service reopened while no set stood", func(t *testing.T) {
		apply(t, allow("10.42.0.1/32", 7103), allow("10.42.0.7/32", 7101))
		device, service := open(t, "10.42.0.1:7103", b7103)
		toNode, node := open(t, "10.42.0.7:7101", m7101)
		fromNode := m.connects(t, "10.77.0.2:9001")
		if fromNode == nil {
			t.FailNow()
		}
		atDevice := d9001.accepted(t, fromNode)
		if err := b.do(func() error { return ctrl.KeepDeviceRules(nil) }); err != nil {
			t.Fatalf("KeepDeviceRules() error = %v, want nil", err)
		}
		b.forget(t, device)
		send(t, service, "x")
		arrives(t, device, "x")

		rs := ruleset(provider, allow("10.42.0.7/32", 7101))
		rs.Fresh, rs.Sources = true, netip.MustParsePrefix("10.77.0.0/24")
		if err := b.do(func() error { return ctrl.ApplyDeviceRules(rs) }); err != nil {
			t.Fatalf("ApplyDeviceRules() of a fresh set error = %v, want nil", err)
		}
		send(t, device, "y")
		nothingArrives(t, service)
		send(t, toNode, "z")
		arrives(t, node, "z")
		send(t, atDevice, "q")
		arrives(t, fromNode, "q")
	})

	// What H sends for the published port takes the forward hook, and it does
	// not come from the address the device dialed. A segment that reached the
	// device would draw an RST, which ends the read of H with an error.
	t.Run("revoked connection to a published port conntrack forgot", func(t *testing.T) {
		apply(t, allow("10.42.0.1/32", 8080))
		device := d.connects(t, "10.42.0.1:8080")
		if device == nil {
			t.FailNow()
		}
		service := h8001.acceptedAt(t, device, "192.0.2.2:8001")
		apply(t)
		b.forget(t, device)
		send(t, service, "x")
		nothingArrives(t, service)
		send(t, device, "y")
		nothingArrives(t, service)

		t.Log("both ends still hold the connection: with the rule back it goes on")
		apply(t, allow("10.42.0.1/32", 8080))
		arrives(t, service, "y")
		arrives(t, device, "x")
	})

	t.Run("connection of a mesh node conntrack forgot", func(t *testing.T) {
		apply(t)
		node := m.connects(t, "10.77.0.2:9001")
		if node == nil {
			t.FailNow()
		}
		device := d9001.accepted(t, node)
		b.forget(t, node)
		send(t, node, "x")
		arrives(t, device, "x")
		send(t, device, "y")
		arrives(t, node, "y")
	})

	// Tailscale and NetBird assign from 100.64.0.0/10, which the mesh prefix
	// may lie in. 10.42.200.5 stands for the address a vendor gave B.
	t.Run("provider address in the mesh prefix", func(t *testing.T) {
		b.addAddr(t, provider, "10.42.200.5/32")
		apply(t)
		device, service := open(t, "10.42.200.5:7103", b7103)
		d.timesOut(t, "10.42.0.1:7103")

		t.Log("what B sends from it is not judged either, also when conntrack forgot the connection")
		b.forget(t, device)
		send(t, service, "x")
		arrives(t, device, "x")
	})

	t.Run("moved mesh address", func(t *testing.T) {
		apply(t, allow("10.42.0.0/16", 7103))
		d.connects(t, "10.42.0.1:7103")
		addr, err := netlink.ParseAddr("10.42.0.1/16")
		if err != nil {
			t.Fatal(err)
		}
		if err := b.nl.AddrDel(b.link(t, "plexd0"), addr); err != nil {
			t.Fatalf("namespace B: delete %s from plexd0: %v", addr, err)
		}
		b.addAddr(t, "plexd0", "10.42.0.9/16")
		d.connects(t, "10.42.0.9:7103")
		d.timesOut(t, "10.42.0.9:7104")
	})

	t.Run("KeepDeviceRules", func(t *testing.T) {
		keep := func(ifaces ...string) {
			t.Helper()
			if err := b.do(func() error { return ctrl.KeepDeviceRules(ifaces) }); err != nil {
				t.Errorf("KeepDeviceRules(%q) error = %v, want nil", ifaces, err)
			}
		}
		apply(t, allow("10.42.0.0/16", 7103))
		if err := b.do(func() error {
			return ctrl.ApplyDeviceRules(ruleset("wg-ua-b0b0b0e2", allow("10.42.0.0/16", 7103)))
		}); err != nil {
			t.Fatalf("ApplyDeviceRules() of the second interface error = %v, want nil", err)
		}
		both := []string{
			"wg-ua-a0a0a0e1-forward", "wg-ua-a0a0a0e1-output", "wg-ua-a0a0a0e1-prerouting",
			"wg-ua-b0b0b0e2-forward", "wg-ua-b0b0b0e2-output", "wg-ua-b0b0b0e2-prerouting",
		}
		if chains, _ := b.deviceTable(t); !slices.Equal(chains, both) {
			t.Fatalf("table inet %s holds the chains %q, want %q", deviceTableName, chains, both)
		}

		keep(provider)
		if chains, _ := b.deviceTable(t); !slices.Equal(chains, both[:3]) {
			t.Errorf("table inet %s holds the chains %q after one interface was kept, want %q", deviceTableName, chains, both[:3])
		}
		d.connects(t, "10.42.0.9:7103")
		d.timesOut(t, "10.42.0.9:7104")

		keep()
		if chains, found := b.deviceTable(t); found {
			t.Errorf("table inet %s is still there with the chains %q, want it gone", deviceTableName, chains)
		}
		d.connects(t, "10.42.0.9:7104")
		keep()
	})
}

// forget deletes the conntrack entry of the TCP connection client opened.
func (n *realNetns) forget(t *testing.T, client net.Conn) {
	t.Helper()
	src, dst := client.LocalAddr().(*net.TCPAddr), client.RemoteAddr().(*net.TCPAddr)
	if err := n.do(func() error {
		filter := &netlink.ConntrackFilter{}
		if err := errors.Join(
			filter.AddProtocol(unix.IPPROTO_TCP),
			filter.AddPort(netlink.ConntrackOrigSrcPort, uint16(src.Port)),
			filter.AddIP(netlink.ConntrackOrigDstIP, dst.IP),
			filter.AddPort(netlink.ConntrackOrigDstPort, uint16(dst.Port)),
		); err != nil {
			return err
		}
		deleted, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, unix.AF_INET, filter)
		if err == nil && deleted != 1 {
			err = fmt.Errorf("deleted %d entries, want 1", deleted)
		}
		return err
	}); err != nil {
		t.Fatalf("namespace %s: delete the conntrack entry of %s to %s: %v", n.name, src, dst, err)
	}
}

// deviceTable returns the names of the chains of table inet plexd-devices
// inside the namespace, sorted, and whether the table is there.
func (n *realNetns) deviceTable(t *testing.T) (chains []string, found bool) {
	t.Helper()
	if err := n.do(func() error {
		conn, err := nftables.New()
		if err != nil {
			return err
		}
		tables, err := conn.ListTablesOfFamily(nftables.TableFamilyINet)
		if err != nil {
			return err
		}
		found = slices.ContainsFunc(tables, func(table *nftables.Table) bool { return table.Name == deviceTableName })
		all, err := conn.ListChainsOfTableFamily(nftables.TableFamilyINet)
		if err != nil {
			return err
		}
		for _, ch := range all {
			if ch.Table.Name == deviceTableName {
				chains = append(chains, ch.Name)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("namespace %s: list the device chains: %v", n.name, err)
	}
	slices.Sort(chains)
	return chains, found
}

// publishPort adds what a container runtime adds for a published port: ahead
// of the routing decision TCP to addr:port is DNATed to target:targetPort.
func publishPort(addr string, port uint16, target string, targetPort uint16) error {
	conn, err := nftables.New()
	if err != nil {
		return err
	}
	table := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: "plexd-test-publish"})
	pre := conn.AddChain(&nftables.Chain{
		Name:     "prerouting",
		Table:    table,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: nftables.ChainPriorityNATDest,
	})
	conn.AddRule(&nftables.Rule{Table: table, Chain: pre, Exprs: []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: net.ParseIP(addr).To4()},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: portBytes(port)},
		&expr.Immediate{Register: 1, Data: net.ParseIP(target).To4()},
		&expr.Immediate{Register: 2, Data: portBytes(targetPort)},
		&expr.NAT{Type: expr.NATTypeDestNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: 1, RegProtoMin: 2},
	}})
	return conn.Flush()
}
