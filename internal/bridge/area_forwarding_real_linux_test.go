//go:build linux

package bridge

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"github.com/vishvananda/netlink"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/hostfw"
	"github.com/plexsphere/plexd/internal/nettest"
	"github.com/plexsphere/plexd/internal/policy"
)

// The links, addresses and ports of TestAreaForwarding_Real. A and B are
// the neighbours of M, the border Node. M holds the Linux bridge afBridge
// with one veth to each neighbour as its ports, and two addresses on it, the
// gateways of A's and B's subnets. A packet from A to B therefore arrives
// on afBridge and leaves through it, routed by M, as a packet one peer sends
// to another arrives on the WireGuard mesh interface and leaves through it.
const (
	afBridge   = "afbr"
	afPortA    = "afma" // M's end of the veth to A, a port of afBridge
	afPortB    = "afmb" // M's end of the veth to B, a port of afBridge
	afLinkA    = "afa"  // A's end of the veth to M
	afLinkB    = "afb"  // B's end of the veth to M
	afGatewayA = "10.71.1.1"
	afGatewayB = "10.71.2.1"
	afAddrA    = "10.71.1.2"
	afAddrB    = "10.71.2.2"
	afPort     = 7301
	// afWait bounds a probe: a dial that no answer reaches within it
	// fails.
	afWait = 3 * time.Second
	// afForwardChain is the forward chain of the Enforcer's default chain
	// name, which holds the transit rules.
	afForwardChain = policy.DefaultChainName + "-forward"
)

// afLab is the topology of one case of TestAreaForwarding_Real, with the
// real NetlinkRouteController, NftablesController and Enforcer of M and an
// AreaForwarder over them.
type afLab struct {
	a, m, b  *nettest.Netns
	enforcer *policy.Enforcer
	fwd      *AreaForwarder
	logs     *bytes.Buffer
	// logger writes to logs; a host firewall guard of M logs through it
	// too.
	logger *slog.Logger
}

// newAFLab builds the namespaces and links, starts B's listener, installs
// the default deny alone in M and builds a declared AreaForwarder for
// afBridge. With raised, M's bridge forwards before the forwarder runs, as
// on a bridge whose Setup set the switch.
func newAFLab(t *testing.T, raised bool) *afLab {
	t.Helper()
	l := &afLab{
		a:    nettest.NewNetns(t, "area-a"),
		m:    nettest.NewNetns(t, "border"),
		b:    nettest.NewNetns(t, "area-b"),
		logs: &bytes.Buffer{},
	}
	nettest.Veth(t, l.a, afLinkA, l.m, afPortA)
	nettest.Veth(t, l.m, afPortB, l.b, afLinkB)

	// A new namespace takes its IPv4 settings from the host's initial one,
	// so on a host that forwards, as a container does, M would forward too.
	// Writing conf.all.forwarding sets the flag of every link and the
	// default of the links to come, so it runs before the bridge exists.
	// send_redirects of all is ORed with the bridge's own, so 1 makes the
	// kernel send a redirect for every flow it routes back out of the
	// bridge.
	l.m.Sysctl(t, "conf.all.forwarding", "0")
	l.m.Sysctl(t, "conf.all.send_redirects", "1")
	if err := l.m.Do(func() error {
		br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: afBridge}}
		if err := netlink.LinkAdd(br); err != nil {
			return fmt.Errorf("add bridge %s: %w", afBridge, err)
		}
		for _, name := range []string{afPortA, afPortB} {
			port, err := netlink.LinkByName(name)
			if err != nil {
				return err
			}
			if err := netlink.LinkSetMaster(port, br); err != nil {
				return fmt.Errorf("add %s to %s: %w", name, afBridge, err)
			}
			if err := netlink.LinkSetUp(port); err != nil {
				return fmt.Errorf("set %s up: %w", name, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("namespace %s: %v", l.m.Name, err)
	}
	l.m.Addr(t, afBridge, afGatewayA+"/24")
	l.m.Addr(t, afBridge, afGatewayB+"/24")
	l.a.Addr(t, afLinkA, afAddrA+"/24")
	l.b.Addr(t, afLinkB, afAddrB+"/24")
	l.a.Route(t, afLinkA, "10.71.2.0/24", afGatewayA)
	l.b.Route(t, afLinkB, "10.71.1.0/24", afGatewayB)
	// Go decides once per process whether a wildcard listener can be
	// dual-stack, with a probe that needs a loopback that is up.
	for _, ns := range []*nettest.Netns{l.a, l.m, l.b} {
		ns.Up(t, "lo")
	}
	if raised {
		l.m.Sysctl(t, "conf."+afBridge+".forwarding", "1")
	}

	l.listen(t)

	logger := slog.New(slog.NewTextHandler(&lockedBuffer{buf: l.logs}, &slog.HandlerOptions{Level: slog.LevelDebug}))
	l.logger = logger
	route := NewNetlinkRouteController(logger)
	nft := policy.NewNftablesController(logger)
	l.enforcer = policy.NewEnforcer(policy.NewPolicyEngine(logger), nft, policy.Config{}, logger)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("plexd log:\n%s", l.logs.String())
		}
	})
	t.Cleanup(func() { l.cleanup(t) })
	if err := l.m.Do(func() error {
		applied, err := l.enforcer.ApplyFirewallRules(nil, afBridge)
		if err == nil && !applied {
			err = errors.New("the default deny was not applied")
		}
		return err
	}); err != nil {
		t.Fatalf("namespace %s: install the default deny: %v", l.m.Name, err)
	}
	l.fwd = NewAreaForwarder(route, l.enforcer, afBridge, afBridge, func() bool { return true }, logger)
	return l
}

// lockedBuffer serialises the writes of the lab's logger, which the calls
// in M make from threads of their own.
type lockedBuffer struct {
	mu  sync.Mutex
	buf *bytes.Buffer
}

func (w *lockedBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

// listen starts B's listener on afAddrB:afPort. It answers each connection
// with the address it came from, on one line, and closes it.
func (l *afLab) listen(t *testing.T) {
	t.Helper()
	var ln net.Listener
	if err := l.b.Do(func() error {
		var err error
		ln, err = net.Listen("tcp4", net.JoinHostPort(afAddrB, strconv.Itoa(afPort)))
		return err
	}); err != nil {
		t.Fatalf("namespace %s: listen: %v", l.b.Name, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(afWait))
				if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
					return
				}
				host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
				_, _ = conn.Write([]byte(host + "\n"))
			}()
		}
	}()
}

// cleanup removes the chains and the nftables table of M and the links.
// The namespaces go with the test as well; the explicit removal leaves
// nothing behind should a handle keep one alive.
func (l *afLab) cleanup(t *testing.T) {
	t.Helper()
	if err := l.m.Do(func() error {
		var errs []error
		if err := l.enforcer.Teardown(); err != nil {
			errs = append(errs, err)
		}
		conn, err := nftables.New()
		if err != nil {
			return errors.Join(append(errs, err)...)
		}
		conn.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "plexd"})
		if err := conn.Flush(); err != nil {
			errs = append(errs, fmt.Errorf("delete table plexd: %w", err))
		}
		for _, name := range []string{afBridge, afPortA, afPortB} {
			if link, err := netlink.LinkByName(name); err == nil {
				if err := netlink.LinkDel(link); err != nil {
					errs = append(errs, fmt.Errorf("delete %s: %w", name, err))
				}
			}
		}
		return errors.Join(errs...)
	}); err != nil {
		t.Errorf("namespace %s: clean up: %v", l.m.Name, err)
	}
}

// probe dials B from A, sends one line and returns the address B saw the
// connection come from. It fails when no answer arrives within afWait.
func (l *afLab) probe() (string, error) {
	var seen string
	err := l.a.Do(func() error {
		conn, err := net.DialTimeout("tcp4", net.JoinHostPort(afAddrB, strconv.Itoa(afPort)), afWait)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		if err := conn.SetDeadline(time.Now().Add(afWait)); err != nil {
			return err
		}
		if _, err := conn.Write([]byte("probe\n")); err != nil {
			return err
		}
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			return err
		}
		seen = strings.TrimSpace(line)
		return nil
	})
	return seen, err
}

// answered checks that a probe from A reaches B with A's own address as its
// source.
func (l *afLab) answered(t *testing.T, step string) {
	t.Helper()
	seen, err := l.probe()
	if err != nil {
		t.Fatalf("%s: the probe from %s to %s got no answer: %v", step, afAddrA, afAddrB, err)
	}
	if seen != afAddrA {
		t.Errorf("%s: %s saw the probe come from %s, want %s, the sender's own address", step, afAddrB, seen, afAddrA)
	}
}

// unanswered checks that a probe from A to B gets no answer.
func (l *afLab) unanswered(t *testing.T, step string) {
	t.Helper()
	if seen, err := l.probe(); err == nil {
		t.Errorf("%s: the probe from %s to %s was answered (seen from %s), want no answer", step, afAddrA, afAddrB, seen)
	}
}

// apply hands area to the forwarder in M.
func (l *afLab) apply(t *testing.T, step string, area *api.NodeStateArea) {
	t.Helper()
	if err := l.m.Do(func() error { return l.fwd.Apply(area) }); err != nil {
		t.Fatalf("%s: Apply() error = %v", step, err)
	}
}

// close closes the forwarder in M.
func (l *afLab) close(t *testing.T) {
	t.Helper()
	if err := l.m.Do(l.fwd.Close); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

// switchReads checks the forwarding switch of afBridge in M.
func (l *afLab) switchReads(t *testing.T, step, want string) {
	t.Helper()
	var got []byte
	if err := l.m.Do(func() error {
		var err error
		got, err = os.ReadFile(forwardingPath(afBridge))
		return err
	}); err != nil {
		t.Fatalf("%s: read the forwarding switch of %s: %v", step, afBridge, err)
	}
	if strings.TrimSpace(string(got)) != want {
		t.Errorf("%s: the forwarding switch of %s reads %q, want %s", step, afBridge, strings.TrimSpace(string(got)), want)
	}
}

// inRedirects returns the ICMP redirects ns received, the InRedirects of
// its Icmp counters. /proc/thread-self/net is the namespace of the thread
// that reads it, where /proc/net would be the process's.
func inRedirects(t *testing.T, ns *nettest.Netns) uint64 {
	t.Helper()
	var n uint64
	if err := ns.Do(func() error {
		data, err := os.ReadFile("/proc/thread-self/net/snmp")
		if err != nil {
			return err
		}
		lines := strings.Split(string(data), "\n")
		for i := 0; i+1 < len(lines); i++ {
			names, values := strings.Fields(lines[i]), strings.Fields(lines[i+1])
			if len(names) == 0 || names[0] != "Icmp:" || len(values) != len(names) {
				continue
			}
			for k, name := range names {
				if name == "InRedirects" {
					n, err = strconv.ParseUint(values[k], 10, 64)
					return err
				}
			}
		}
		return errors.New("no Icmp InRedirects counter")
	}); err != nil {
		t.Fatalf("namespace %s: read the ICMP counters: %v", ns.Name, err)
	}
	return n
}

// redirects returns the redirects A and B received so far.
func (l *afLab) redirects(t *testing.T) [2]uint64 {
	t.Helper()
	return [2]uint64{inRedirects(t, l.a), inRedirects(t, l.b)}
}

// noNewRedirects checks that neither A nor B received a redirect since
// before.
func (l *afLab) noNewRedirects(t *testing.T, step string, before [2]uint64) {
	t.Helper()
	after := l.redirects(t)
	for i, name := range []string{"A, the sender", "B, the receiver"} {
		if after[i] != before[i] {
			t.Errorf("%s: %s received %d ICMP redirects, want none", step, name, after[i]-before[i])
		}
	}
}

// transitRule returns the verdict and the packet counter of the rule of the
// forward chain in M that carries the comment "plexd transit", and whether
// there is one.
func (l *afLab) transitRule(t *testing.T) (verdict expr.VerdictKind, packets uint64, found bool) {
	t.Helper()
	tag := userdata.AppendString(nil, userdata.TypeComment, "plexd transit")
	if err := l.m.Do(func() error {
		conn, err := nftables.New()
		if err != nil {
			return err
		}
		table := &nftables.Table{Family: nftables.TableFamilyINet, Name: "plexd"}
		rules, err := conn.GetRules(table, &nftables.Chain{Name: afForwardChain, Table: table})
		if err != nil {
			return err
		}
		for _, rule := range rules {
			if !bytes.Equal(rule.UserData, tag) {
				continue
			}
			found = true
			for _, e := range rule.Exprs {
				switch e := e.(type) {
				case *expr.Counter:
					packets = e.Packets
				case *expr.Verdict:
					verdict = e.Kind
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("namespace %s: list chain %s: %v", l.m.Name, afForwardChain, err)
	}
	return verdict, packets, found
}

// transitRuleCounted checks that the transit rule of the forward chain ends
// in want and counted at least one packet.
func (l *afLab) transitRuleCounted(t *testing.T, step string, want expr.VerdictKind) {
	t.Helper()
	verdict, packets, found := l.transitRule(t)
	switch {
	case !found:
		t.Errorf("%s: chain %s holds no rule with the comment %q", step, afForwardChain, "plexd transit")
	case verdict != want || packets == 0:
		t.Errorf("%s: the transit rule of %s ends in verdict %d with %d packets, want verdict %d and at least one", step, afForwardChain, verdict, packets, want)
	}
}

// foreignFilter is the table of the foreign forward chain a case adds to M,
// where Docker and iptables-nft keep their chains.
func foreignFilter() *nftables.Table {
	return &nftables.Table{Family: nftables.TableFamilyIPv4, Name: "filter"}
}

// addForeignDrop adds table ip filter to M with a FORWARD base chain whose
// policy drops what M forwards, as Docker's does, and deletes the table when
// the test ends.
func (l *afLab) addForeignDrop(t *testing.T) {
	t.Helper()
	if err := l.m.Do(func() error {
		conn, err := nftables.New()
		if err != nil {
			return err
		}
		table := conn.AddTable(foreignFilter())
		drop := nftables.ChainPolicyDrop
		conn.AddChain(&nftables.Chain{
			Name:     "FORWARD",
			Table:    table,
			Type:     nftables.ChainTypeFilter,
			Hooknum:  nftables.ChainHookForward,
			Priority: nftables.ChainPriorityFilter,
			Policy:   &drop,
		})
		return conn.Flush()
	}); err != nil {
		t.Fatalf("namespace %s: add the foreign table ip filter: %v", l.m.Name, err)
	}
	t.Cleanup(func() {
		if err := l.m.Do(func() error {
			conn, err := nftables.New()
			if err != nil {
				return err
			}
			conn.DelTable(foreignFilter())
			return conn.Flush()
		}); err != nil {
			t.Errorf("namespace %s: delete the foreign table ip filter: %v", l.m.Name, err)
		}
	})
}

// foreignAccepts returns the comments of the rules of ip filter FORWARD in
// M that carry a "plexd forward " comment: the accepts of a host firewall
// guard.
func (l *afLab) foreignAccepts(t *testing.T) []string {
	t.Helper()
	var comments []string
	if err := l.m.Do(func() error {
		conn, err := nftables.New()
		if err != nil {
			return err
		}
		table := foreignFilter()
		rules, err := conn.GetRules(table, &nftables.Chain{Name: "FORWARD", Table: table})
		if err != nil {
			return err
		}
		for _, rule := range rules {
			if comment, ok := userdata.GetString(rule.UserData, userdata.TypeComment); ok && strings.HasPrefix(comment, "plexd forward ") {
				comments = append(comments, comment)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("namespace %s: list ip filter FORWARD: %v", l.m.Name, err)
	}
	return comments
}

// TestAreaForwarding_Real runs the AreaForwarder over the real
// NetlinkRouteController, NftablesController and Enforcer in a network
// namespace whose bridge stands for the mesh interface. A border block makes
// the Node forward between its neighbours with the source unchanged and no
// ICMP redirect, ahead of the default deny; border false stops it and puts
// back the switch it raised; a switch that was raised before stays raised.
// A forward base chain of another table that drops what the Node forwards
// stops the transit despite plexd's accept, until a host firewall guard
// opens the path.
func TestAreaForwarding_Real(t *testing.T) {
	if os.Getenv("PLEXD_TEST_REAL_LINKS") != "1" {
		t.Skip("set PLEXD_TEST_REAL_LINKS=1 to forward between test network namespaces")
	}
	if os.Geteuid() != 0 {
		t.Skip("creating network namespaces, bridges and nftables rules needs root; run with sudo")
	}
	border := &api.NodeStateArea{ID: "area-a", Border: true, Routes: []api.NodeStateAreaRoute{}}
	noBorder := &api.NodeStateArea{ID: "area-a", Border: false, Routes: []api.NodeStateAreaRoute{}}

	t.Run("raise and restore", func(t *testing.T) {
		l := newAFLab(t, false)
		l.switchReads(t, "before Apply", "0")
		l.unanswered(t, "before Apply")

		redirects := l.redirects(t)
		l.apply(t, "border", border)
		l.switchReads(t, "border", "1")
		l.answered(t, "border")
		l.noNewRedirects(t, "border", redirects)
		l.transitRuleCounted(t, "border", expr.VerdictAccept)

		l.apply(t, "border false", noBorder)
		l.switchReads(t, "border false", "0")
		l.unanswered(t, "border false")

		l.apply(t, "border again", border)
		l.switchReads(t, "border again", "1")
		l.close(t)
		l.switchReads(t, "after Close", "0")
	})

	t.Run("a raised switch stays raised", func(t *testing.T) {
		l := newAFLab(t, true)
		l.switchReads(t, "before Apply", "1")
		// The kernel forwards, and the default deny drops what it forwards.
		l.unanswered(t, "before Apply")

		redirects := l.redirects(t)
		l.apply(t, "border", border)
		l.switchReads(t, "border", "1")
		l.answered(t, "border")
		l.noNewRedirects(t, "border", redirects)

		// The restore writes nothing, so the kernel still forwards, and the
		// transit drop stops what it forwards between the neighbours.
		l.apply(t, "border false", noBorder)
		l.switchReads(t, "border false", "1")
		l.unanswered(t, "border false")
		l.transitRuleCounted(t, "border false", expr.VerdictDrop)

		l.close(t)
		l.switchReads(t, "after Close", "1")
	})

	t.Run("a foreign forward drop is opened", func(t *testing.T) {
		l := newAFLab(t, false)
		l.addForeignDrop(t)
		l.apply(t, "border", border)
		l.switchReads(t, "border", "1")
		// plexd's transit accept ends only its own chain, so the foreign
		// FORWARD still drops what M forwards between the neighbours.
		l.unanswered(t, "border, before the guard")

		guard := hostfw.New(hostfw.Config{PolicyEnabled: true, Open: true, InNetns: l.m.Do}, l.logger)
		guard.Add(hostfw.Path{Kind: api.ForwardingPathAreaTransit, In: afBridge, Out: afBridge})
		ctx, cancel := context.WithCancel(context.Background())
		runErr := make(chan error, 1)
		go func() { runErr <- guard.Run(ctx) }()
		t.Cleanup(func() {
			if err := guard.Close(); err != nil {
				t.Errorf("guard Close() error = %v", err)
			}
			cancel()
		})

		// The guard's check puts its accept at the head of FORWARD.
		want := []string{"plexd forward " + afBridge + " " + afBridge}
		deadline := time.Now().Add(10 * time.Second)
		for got := l.foreignAccepts(t); !slices.Equal(got, want); got = l.foreignAccepts(t) {
			if time.Now().After(deadline) {
				t.Fatalf("ip filter FORWARD holds the plexd accepts %q 10s after the guard started, want %q", got, want)
			}
			time.Sleep(20 * time.Millisecond)
		}
		l.answered(t, "border, after the guard's check")

		if err := guard.Close(); err != nil {
			t.Fatalf("guard Close() error = %v, want nil", err)
		}
		select {
		case err := <-runErr:
			if err != nil {
				t.Errorf("guard Run() after Close = %v, want nil", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the guard's Run did not return within 10s of Close")
		}
		if got := l.foreignAccepts(t); len(got) != 0 {
			t.Errorf("ip filter FORWARD holds the plexd accepts %q after the guard's Close, want none", got)
		}
		l.unanswered(t, "border, after the guard's Close")
		l.close(t)
	})
}
