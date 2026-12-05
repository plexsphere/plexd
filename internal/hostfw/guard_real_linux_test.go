//go:build linux

package hostfw

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/nettest"
)

// The links, addresses and port of TestGuard_Real. M routes between its
// neighbours A and B, as a bridge routes between the mesh interface and its
// access interface, so a packet from A to B arrives on hfPortA and leaves
// through hfPortB, and its answer takes the reverse direction: the two
// paths the guard keeps open.
const (
	hfLinkA    = "hfa"  // A's end of the veth to M
	hfPortA    = "hfma" // M's end of the veth to A
	hfPortB    = "hfmb" // M's end of the veth to B
	hfLinkB    = "hfb"  // B's end of the veth to M
	hfGatewayA = "10.72.1.1"
	hfGatewayB = "10.72.2.1"
	hfAddrA    = "10.72.1.2"
	hfAddrB    = "10.72.2.2"
	hfPort     = 7302
	// hfWait bounds a probe: a dial that no answer reaches within it
	// fails.
	hfWait = 2 * time.Second
	// hfCheckWait bounds the wait for a check of the guard, or for the
	// state one leaves.
	hfCheckWait = 10 * time.Second
	// hfRepairWait bounds the repair of a recreated table, which the change
	// watch triggers 1 s after the first event of the burst.
	hfRepairWait = 3 * time.Second
	// hfUplinkPort is the port of M's own listener, the uplink listener of
	// the input cases, and hfUplinkSource A's network, the source the
	// guard opens it for.
	hfUplinkPort   = 7303
	hfUplinkSource = "10.72.1.0/24"
)

// hfPaths are the two directions between A and B, as Manager.Setup adds
// the access routes of a bridge.
var hfPaths = []Path{
	{Kind: api.ForwardingPathBridgeAccess, In: hfPortA, Out: hfPortB},
	{Kind: api.ForwardingPathBridgeAccess, In: hfPortB, Out: hfPortA},
}

// hfLab is the topology of one case of TestGuard_Real: the namespaces A, M
// and B, a listener in B, and the log of the guards that run in M.
type hfLab struct {
	a, m, b *nettest.Netns
	logs    *syncBuffer
	logger  *slog.Logger
}

// syncBuffer serialises the writes of the guard's logger, which the guard's
// goroutine and the test's Close make from goroutines of their own.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *syncBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *syncBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// newHFLab builds the namespaces and links, lets M forward between A and B
// and starts B's listener. M holds no table yet, so a probe passes.
func newHFLab(t *testing.T) *hfLab {
	t.Helper()
	l := &hfLab{
		a:    nettest.NewNetns(t, "hf-a"),
		m:    nettest.NewNetns(t, "hf-m"),
		b:    nettest.NewNetns(t, "hf-b"),
		logs: &syncBuffer{},
	}
	l.logger = slog.New(slog.NewTextHandler(l.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("guard log:\n%s", l.logs.String())
		}
	})
	nettest.Veth(t, l.a, hfLinkA, l.m, hfPortA)
	nettest.Veth(t, l.m, hfPortB, l.b, hfLinkB)
	// A new namespace takes its IPv4 settings from the initial one, so M
	// would forward or not depending on the host. ip_forward sets the flag
	// of every link M holds.
	l.m.Sysctl(t, "ip_forward", "1")
	l.m.Addr(t, hfPortA, hfGatewayA+"/24")
	l.m.Addr(t, hfPortB, hfGatewayB+"/24")
	l.a.Addr(t, hfLinkA, hfAddrA+"/24")
	l.b.Addr(t, hfLinkB, hfAddrB+"/24")
	l.a.Route(t, hfLinkA, "10.72.2.0/24", hfGatewayA)
	l.b.Route(t, hfLinkB, "10.72.1.0/24", hfGatewayB)
	// Go decides once per process whether a wildcard listener can be
	// dual-stack, with a probe that needs a loopback that is up.
	for _, ns := range []*nettest.Netns{l.a, l.m, l.b} {
		ns.Up(t, "lo")
	}
	l.listen(t)
	return l
}

// listen starts B's listener on hfAddrB:hfPort.
func (l *hfLab) listen(t *testing.T) {
	t.Helper()
	serve(t, l.b, net.JoinHostPort(hfAddrB, strconv.Itoa(hfPort)))
}

// serve starts a listener in ns on address until the test ends. It answers
// each line it reads with "pong" and closes the connection.
func serve(t *testing.T, ns *nettest.Netns, address string) {
	t.Helper()
	var ln net.Listener
	if err := ns.Do(func() error {
		var err error
		ln, err = net.Listen("tcp4", address)
		return err
	}); err != nil {
		t.Fatalf("namespace %s: listen: %v", ns.Name, err)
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
				_ = conn.SetDeadline(time.Now().Add(hfWait))
				if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
					return
				}
				_, _ = conn.Write([]byte("pong\n"))
			}()
		}
	}()
}

// probe dials B from A and exchanges one line. It fails when no answer
// arrives within hfWait: a connection needs both directions through M.
func (l *hfLab) probe() error {
	return l.dial(net.JoinHostPort(hfAddrB, strconv.Itoa(hfPort)))
}

// dial dials address from A and exchanges one line. It fails when no
// answer arrives within hfWait.
func (l *hfLab) dial(address string) error {
	return l.a.Do(func() error {
		conn, err := net.DialTimeout("tcp4", address, hfWait)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		if err := conn.SetDeadline(time.Now().Add(hfWait)); err != nil {
			return err
		}
		if _, err := conn.Write([]byte("ping\n")); err != nil {
			return err
		}
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			return err
		}
		if line != "pong\n" {
			return fmt.Errorf("got the answer %q, want %q", line, "pong\n")
		}
		return nil
	})
}

// answered checks that a probe from A to B is answered.
func (l *hfLab) answered(t *testing.T, step string) {
	t.Helper()
	if err := l.probe(); err != nil {
		t.Fatalf("%s: the probe from %s to %s got no answer: %v", step, hfAddrA, hfAddrB, err)
	}
}

// unanswered checks that a probe from A to B gets no answer.
func (l *hfLab) unanswered(t *testing.T, step string) {
	t.Helper()
	if err := l.probe(); err == nil {
		t.Errorf("%s: the probe from %s to %s was answered, want no answer", step, hfAddrA, hfAddrB)
	}
}

// uplinkReached checks that a probe from A to M's own listener on
// hfUplinkPort is answered when want is set, and gets no answer otherwise.
func (l *hfLab) uplinkReached(t *testing.T, step string, want bool) {
	t.Helper()
	err := l.dial(net.JoinHostPort(hfGatewayA, strconv.Itoa(hfUplinkPort)))
	switch {
	case want && err != nil:
		t.Fatalf("%s: the probe from %s to M's port %d got no answer: %v", step, hfAddrA, hfUplinkPort, err)
	case !want && err == nil:
		t.Errorf("%s: the probe from %s to M's port %d was answered, want no answer", step, hfAddrA, hfUplinkPort)
	}
}

// hfInputPort is the input port of M's listener for A's network, whose
// connections arrive on hfPortA.
func hfInputPort() *InputPort {
	return &InputPort{Port: hfUplinkPort, Sources: []netip.Prefix{netip.MustParsePrefix(hfUplinkSource)}, In: []string{hfPortA}}
}

// inputDrop queues table inet fw with a filter base chain on the input hook
// with policy drop, as a host firewall keeps one.
func inputDrop(c *nftables.Conn) {
	drop := nftables.ChainPolicyDrop
	table := c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "fw"})
	c.AddChain(&nftables.Chain{
		Name:     "input",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &drop,
	})
}

// uplinkAcceptHeads reports whether the first rule of inet fw input is
// plexd's accept for the input port.
func (l *hfLab) uplinkAcceptHeads(t *testing.T) bool {
	t.Helper()
	got := l.chainRules(t, "inet fw", "input")
	return len(got) == 1 && got[0].comment == "plexd uplink "+strconv.Itoa(hfUplinkPort)+" "+hfUplinkSource
}

// nft runs fn with a connection in M and flushes what it queued, in one
// transaction.
func (l *hfLab) nft(t *testing.T, step string, fn func(c *nftables.Conn)) {
	t.Helper()
	if err := l.m.Do(func() error {
		c, err := nftables.New()
		if err != nil {
			return err
		}
		fn(c)
		return c.Flush()
	}); err != nil {
		t.Fatalf("%s: namespace %s: %v", step, l.m.Name, err)
	}
}

// ipFilter is table ip filter, the table Docker and iptables-nft keep their
// chains in.
func ipFilter() *nftables.Table {
	return &nftables.Table{Family: nftables.TableFamilyIPv4, Name: "filter"}
}

// forwardDrop is a base chain on the forward hook with policy drop.
func forwardDrop(table *nftables.Table, name string) *nftables.Chain {
	drop := nftables.ChainPolicyDrop
	return &nftables.Chain{
		Name:     name,
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookForward,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &drop,
	}
}

// dockerFilter queues table ip filter as Docker leaves it, cut to what
// decides a forwarded packet: FORWARD, with policy drop, jumps to
// DOCKER-USER, which holds the operator's rules and ends in a return. The
// return makes the place of plexd's accept count: appended behind it, the
// accept would never be reached.
func dockerFilter(c *nftables.Conn, operator ...[]expr.Any) {
	table := c.AddTable(ipFilter())
	user := c.AddChain(&nftables.Chain{Name: dockerUserChain, Table: table})
	forward := c.AddChain(forwardDrop(table, "FORWARD"))
	for _, exprs := range operator {
		c.AddRule(&nftables.Rule{Table: table, Chain: user, Exprs: exprs})
	}
	c.AddRule(&nftables.Rule{Table: table, Chain: user, Exprs: []expr.Any{
		&expr.Verdict{Kind: expr.VerdictReturn},
	}})
	c.AddRule(&nftables.Rule{Table: table, Chain: forward, Exprs: []expr.Any{
		&expr.Counter{},
		&expr.Verdict{Kind: expr.VerdictJump, Chain: dockerUserChain},
	}})
}

// ifname is an interface name as nft writes it into a cmp: padded with
// NULs to IFNAMSIZ.
func ifname(name string) []byte {
	b := make([]byte, 16)
	copy(b, name)
	return b
}

// operatorAccept is the rule `iifname "<in>" oifname "<out>" accept` as nft
// writes it, the rule the documentation tells an operator to add.
func operatorAccept(in, out string) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(in)},
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(out)},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}

// listedRule is a rule as M's kernel lists it: where it is, its comment
// and its expressions as describeExprs prints them.
type listedRule struct {
	table, chain string
	// pos is the rule's position in its chain, from 0.
	pos     int
	comment string
	exprs   []string
}

// rules lists every rule of every chain in M, in the order of the chains
// and of the rules in each.
func (l *hfLab) rules(t *testing.T) []listedRule {
	t.Helper()
	var listed []listedRule
	if err := l.m.Do(func() error {
		c, err := nftables.New()
		if err != nil {
			return err
		}
		chains, err := c.ListChains()
		if err != nil {
			return err
		}
		for _, ch := range chains {
			rules, err := c.GetRules(ch.Table, ch)
			if err != nil {
				return fmt.Errorf("list the rules of %s: %w", ch.Name, err)
			}
			for i, r := range rules {
				comment, _ := userdata.GetString(r.UserData, userdata.TypeComment)
				listed = append(listed, listedRule{
					table:   familyName(ch.Table.Family) + " " + ch.Table.Name,
					chain:   ch.Name,
					pos:     i,
					comment: comment,
					exprs:   describeExprs(r.Exprs),
				})
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("namespace %s: list the ruleset: %v", l.m.Name, err)
	}
	return listed
}

// plexdRules lists the rules in M that carry a "plexd forward " comment.
func (l *hfLab) plexdRules(t *testing.T) []listedRule {
	t.Helper()
	var plexd []listedRule
	for _, r := range l.rules(t) {
		if strings.HasPrefix(r.comment, "plexd forward ") {
			plexd = append(plexd, r)
		}
	}
	return plexd
}

// chainRules lists the rules of one chain in M, in order.
func (l *hfLab) chainRules(t *testing.T, table, chain string) []listedRule {
	t.Helper()
	var in []listedRule
	for _, r := range l.rules(t) {
		if r.table == table && r.chain == chain {
			in = append(in, r)
		}
	}
	return in
}

// describeExprs prints a rule's expressions, one string each, with the
// fields the guard's accept sets: a counter's values are left out.
func describeExprs(exprs []expr.Any) []string {
	keys := map[expr.MetaKey]string{
		expr.MetaKeyIIFNAME: "iifname",
		expr.MetaKeyOIFNAME: "oifname",
		expr.MetaKeyNFPROTO: "nfproto",
	}
	verdicts := map[expr.VerdictKind]string{
		expr.VerdictAccept: "accept",
		expr.VerdictDrop:   "drop",
		expr.VerdictJump:   "jump",
		expr.VerdictReturn: "return",
	}
	out := make([]string, 0, len(exprs))
	for _, x := range exprs {
		switch e := x.(type) {
		case *expr.Meta:
			key, ok := keys[e.Key]
			if !ok {
				key = fmt.Sprintf("key-%d", e.Key)
			}
			out = append(out, fmt.Sprintf("meta load %s => reg %d", key, e.Register))
		case *expr.Cmp:
			op := "eq"
			if e.Op != expr.CmpOpEq {
				op = fmt.Sprintf("op-%d", e.Op)
			}
			out = append(out, fmt.Sprintf("cmp %s reg %d 0x%x", op, e.Register, e.Data))
		case *expr.Counter:
			out = append(out, "counter")
		case *expr.Verdict:
			v, ok := verdicts[e.Kind]
			if !ok {
				v = fmt.Sprintf("verdict-%d", e.Kind)
			}
			if e.Chain != "" {
				v += " " + e.Chain
			}
			out = append(out, v)
		default:
			out = append(out, fmt.Sprintf("%T", x))
		}
	}
	return out
}

// wantAccept is what M's kernel lists for plexd's accept for in to out: the
// expressions iptables-nft writes for -i <in> -o <out> -j ACCEPT, with meta
// nfproto ipv4 first in an inet table.
func wantAccept(inet bool, in, out string) []string {
	var want []string
	if inet {
		want = append(want, "meta load nfproto => reg 1", "cmp eq reg 1 0x02")
	}
	return append(want,
		"meta load iifname => reg 1",
		fmt.Sprintf("cmp eq reg 1 0x%x00", in),
		"meta load oifname => reg 1",
		fmt.Sprintf("cmp eq reg 1 0x%x00", out),
		"counter",
		"accept",
	)
}

// headsChain checks that the first two rules of chain in table are plexd's
// accepts for both directions between A and B, with the expressions
// wantAccept lists, and that the rules rest describes follow them.
func (l *hfLab) headsChain(t *testing.T, step, table, chain string, inet bool, rest ...string) {
	t.Helper()
	got := l.chainRules(t, table, chain)
	var comments []string
	for _, r := range got {
		comments = append(comments, r.comment)
	}
	if len(got) != 2+len(rest) {
		t.Fatalf("%s: %s %s holds %d rules with the comments %q, want plexd's two accepts and %d more", step, table, chain, len(got), comments, len(rest))
	}
	accepts := map[string]bool{}
	for _, r := range got[:2] {
		var in, out string
		switch r.comment {
		case "plexd forward " + hfPortA + " " + hfPortB:
			in, out = hfPortA, hfPortB
		case "plexd forward " + hfPortB + " " + hfPortA:
			in, out = hfPortB, hfPortA
		default:
			t.Errorf("%s: rule %d of %s %s carries the comment %q, want one of plexd's accepts", step, r.pos, table, chain, r.comment)
			continue
		}
		accepts[r.comment] = true
		if want := wantAccept(inet, in, out); !slices.Equal(r.exprs, want) {
			t.Errorf("%s: plexd's accept for %s to %s in %s %s is\n%s\nwant\n%s", step, in, out, table, chain,
				strings.Join(r.exprs, "\n"), strings.Join(want, "\n"))
		}
	}
	if len(accepts) != 2 {
		t.Errorf("%s: the head of %s %s holds the comments %q, want one accept for each direction", step, table, chain, comments[:2])
	}
	for i, want := range rest {
		if got := strings.Join(got[2+i].exprs, "; "); got != want {
			t.Errorf("%s: rule %d of %s %s is %q, want %q", step, 2+i, table, chain, got, want)
		}
	}
}

// noPlexdRules checks that no rule in M carries a "plexd forward " comment.
func (l *hfLab) noPlexdRules(t *testing.T, step string) {
	t.Helper()
	if got := l.plexdRules(t); len(got) != 0 {
		t.Errorf("%s: M holds %d plexd accepts (%+v), want none", step, len(got), got)
	}
}

// logged counts the lines of the guard's log with msg that hold every one
// of attrs.
func (l *hfLab) logged(msg string, attrs ...string) int {
	n := 0
	for _, line := range strings.Split(l.logs.String(), "\n") {
		if !strings.Contains(line, "msg="+strconv.Quote(msg)+" ") {
			continue
		}
		all := true
		for _, a := range attrs {
			if !strings.Contains(line, a) {
				all = false
				break
			}
		}
		if all {
			n++
		}
	}
	return n
}

// hfGuard is a guard of M that runs on its own goroutine, with the
// triggers of the checks it ran.
type hfGuard struct {
	*Guard
	// runErr receives what Run returned.
	runErr chan error

	// checksMu guards triggers, which the guard's goroutine appends to.
	checksMu sync.Mutex
	triggers []string
}

// startGuard starts a guard of M with cfg and the two paths between A and B.
// The paths are added before Run, so its start check already holds them and
// a check with trigger paths follows once the change watch is subscribed.
// The test's cleanup closes the guard.
//
// The guard keeps the kernel seams New gave it; only afterCheck is set,
// which records each check's trigger. A case waits for a check through it,
// because Blocked cannot tell: it returns nil both before the first check
// and after one that left nothing blocked.
func (l *hfLab) startGuard(t *testing.T, cfg Config) *hfGuard {
	t.Helper()
	cfg.InNetns = l.m.Do
	g := &hfGuard{Guard: New(cfg, l.logger), runErr: make(chan error, 1)}
	g.afterCheck = func(trigger string) {
		g.checksMu.Lock()
		defer g.checksMu.Unlock()
		g.triggers = append(g.triggers, trigger)
	}
	g.Add(hfPaths...)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { g.runErr <- g.Run(ctx) }()
	t.Cleanup(func() {
		if err := g.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
		cancel()
	})
	return g
}

// ran reports whether the guard ran a check with trigger.
func (g *hfGuard) ran(trigger string) bool {
	g.checksMu.Lock()
	defer g.checksMu.Unlock()
	return slices.Contains(g.triggers, trigger)
}

// waitCheck waits until the guard ran a check with trigger.
func (g *hfGuard) waitCheck(t *testing.T, step, trigger string) {
	t.Helper()
	waitFor(t, step, "check with trigger "+trigger, hfCheckWait, func() bool { return g.ran(trigger) })
}

// waitFor polls cond until it holds, and stops the test when it does not
// within d.
func waitFor(t *testing.T, step, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: no %s within %s", step, what, d)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// blockedEntry is the report entry of one direction between A and B.
func blockedEntry(in, out, backend, table, reason string) api.ForwardingBlocked {
	return api.ForwardingBlocked{
		Path:    api.ForwardingPathBridgeAccess,
		In:      in,
		Out:     out,
		Backend: backend,
		Table:   table,
		Chain:   "FORWARD",
		Reason:  reason,
	}
}

// reportIs checks the guard's last report.
func reportIs(t *testing.T, step string, g *hfGuard, want []api.ForwardingBlocked) {
	t.Helper()
	if got := g.Blocked(); !reflect.DeepEqual(got, want) {
		t.Errorf("%s: Blocked() = %+v, want %+v", step, got, want)
	}
}

// iptablesLegacy runs the iptables-legacy binary name with args in M and
// returns its output. The child starts from the thread m.Do moved into M,
// so it inherits M's network namespace. A missing binary fails the test:
// this proof must not pass by skipping.
func (l *hfLab) iptablesLegacy(t *testing.T, name string, args ...string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Fatalf("%s: %v; the legacy case needs the iptables package", name, err)
	}
	var out []byte
	if err := l.m.Do(func() error {
		var err error
		out, err = exec.Command(path, args...).CombinedOutput()
		return err
	}); err != nil {
		t.Fatalf("namespace %s: %s %s: %v\n%s", l.m.Name, name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

// legacySave is iptables-legacy-save's output for the filter table of M
// without its comment lines, which carry the time.
func (l *hfLab) legacySave(t *testing.T) string {
	t.Helper()
	var kept []string
	for _, line := range strings.Split(l.iptablesLegacy(t, "iptables-legacy-save", "-t", "filter"), "\n") {
		if !strings.HasPrefix(line, "#") {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}

// legacyTables returns the lines of M's ip_tables_names, the legacy tables
// the kernel holds for M, and whether the file exists. Without the
// ip_tables module it does not.
func (l *hfLab) legacyTables(t *testing.T) ([]string, bool) {
	t.Helper()
	var (
		data   []byte
		exists = true
	)
	if err := l.m.Do(func() error {
		var err error
		data, err = os.ReadFile("/proc/thread-self/net/ip_tables_names")
		if errors.Is(err, fs.ErrNotExist) {
			exists = false
			return nil
		}
		return err
	}); err != nil {
		t.Fatalf("namespace %s: read ip_tables_names: %v", l.m.Name, err)
	}
	return strings.Fields(string(data)), exists
}

// TestGuard_Real runs the guard against the real kernel in a network
// namespace M that routes between its neighbours A and B, with a foreign
// forward base chain in M that drops what M forwards. A probe from A to B
// shows whether the two directions pass. Each case builds a fresh lab.
func TestGuard_Real(t *testing.T) {
	if os.Getenv("PLEXD_TEST_REAL_LINKS") != "1" {
		t.Skip("set PLEXD_TEST_REAL_LINKS=1 to forward between test network namespaces")
	}
	if os.Geteuid() != 0 {
		t.Skip("creating network namespaces and nftables rules needs root; run with sudo")
	}
	// none is the report of a check that left nothing blocked.
	var none []api.ForwardingBlocked

	t.Run("a Docker FORWARD drop is opened in DOCKER-USER", func(t *testing.T) {
		l := newHFLab(t)
		l.answered(t, "before the foreign table")
		l.nft(t, "create ip filter", func(c *nftables.Conn) { dockerFilter(c) })
		l.unanswered(t, "under Docker's FORWARD drop")

		g := l.startGuard(t, Config{PolicyEnabled: true, Open: true})
		g.waitCheck(t, "start", triggerStart)
		l.headsChain(t, "after the start check", "ip filter", dockerUserChain, false, "return")
		if got := l.chainRules(t, "ip filter", "FORWARD"); len(got) != 1 || got[0].comment != "" {
			t.Errorf("after the start check: ip filter FORWARD holds %+v, want the jump to DOCKER-USER alone", got)
		}
		for _, dir := range [][2]string{{hfPortA, hfPortB}, {hfPortB, hfPortA}} {
			if n := l.logged("host firewall opened for forwarding", "path="+api.ForwardingPathBridgeAccess,
				"in="+dir[0]+" out="+dir[1], `table="ip filter" chain=DOCKER-USER trigger=start`); n != 1 {
				t.Errorf("the log holds %d lines %q for %s to %s with trigger start, want 1", n, "host firewall opened for forwarding", dir[0], dir[1])
			}
		}
		reportIs(t, "after the start check", g, none)
		l.answered(t, "after the start check")
	})

	t.Run("without DOCKER-USER the accept heads FORWARD", func(t *testing.T) {
		l := newHFLab(t)
		// An operator's accept for two other links sits in FORWARD before
		// the policy drop.
		l.nft(t, "create ip filter", func(c *nftables.Conn) {
			table := c.AddTable(ipFilter())
			forward := c.AddChain(forwardDrop(table, "FORWARD"))
			c.AddRule(&nftables.Rule{Table: table, Chain: forward, Exprs: operatorAccept("hfx0", "hfy0")})
		})
		l.unanswered(t, "under the FORWARD drop")

		g := l.startGuard(t, Config{PolicyEnabled: true, Open: true})
		g.waitCheck(t, "start", triggerStart)
		l.headsChain(t, "after the start check", "ip filter", "FORWARD", false,
			"meta load iifname => reg 1; cmp eq reg 1 0x68667830000000000000000000000000; "+
				"meta load oifname => reg 1; cmp eq reg 1 0x68667930000000000000000000000000; accept")
		reportIs(t, "after the start check", g, none)
		l.answered(t, "after the start check")
	})

	t.Run("an inet table gets the accept for IPv4", func(t *testing.T) {
		l := newHFLab(t)
		l.nft(t, "create inet fw", func(c *nftables.Conn) {
			table := c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "fw"})
			c.AddChain(forwardDrop(table, "forward"))
		})
		l.unanswered(t, "under the inet forward drop")

		g := l.startGuard(t, Config{PolicyEnabled: true, Open: true})
		g.waitCheck(t, "start", triggerStart)
		l.headsChain(t, "after the start check", "inet fw", "forward", true)
		reportIs(t, "after the start check", g, none)
		l.answered(t, "after the start check")
	})

	t.Run("a recreated table is repaired from its change events", func(t *testing.T) {
		l := newHFLab(t)
		l.nft(t, "create ip filter", func(c *nftables.Conn) { dockerFilter(c) })

		// No interval check runs within the case, so only the change watch
		// can repair the table. The check with trigger paths runs once Run
		// has subscribed to the change events.
		g := l.startGuard(t, Config{PolicyEnabled: true, Open: true, Interval: time.Hour})
		g.waitCheck(t, "start", triggerPaths)
		l.headsChain(t, "after the start check", "ip filter", dockerUserChain, false, "return")

		// One transaction deletes and recreates the table, as a firewall
		// reload does.
		l.nft(t, "recreate ip filter", func(c *nftables.Conn) {
			c.DelTable(ipFilter())
			dockerFilter(c)
		})
		recreated := time.Now()
		l.noPlexdRules(t, "right after the recreate")
		waitFor(t, "after the recreate", "accept for each direction in DOCKER-USER", hfRepairWait, func() bool {
			return len(l.plexdRules(t)) == 2
		})
		t.Logf("the guard repaired the recreated table after %s", time.Since(recreated).Round(time.Millisecond))
		l.headsChain(t, "after the repair", "ip filter", dockerUserChain, false, "return")
		if !g.ran(triggerChange) {
			t.Errorf("after the repair: the guard ran no check with trigger %s", triggerChange)
		}
		if n := l.logged("host firewall opened for forwarding", "trigger="+triggerChange); n != 2 {
			t.Errorf("the log holds %d lines %q with trigger %s, want 2", n, "host firewall opened for forwarding", triggerChange)
		}
		l.answered(t, "after the repair")
	})

	t.Run("Open false reports opening_disabled", func(t *testing.T) {
		l := newHFLab(t)
		l.nft(t, "create ip filter", func(c *nftables.Conn) { dockerFilter(c) })

		g := l.startGuard(t, Config{PolicyEnabled: true, Open: false})
		g.waitCheck(t, "start", triggerStart)
		reportIs(t, "after the start check", g, []api.ForwardingBlocked{
			blockedEntry(hfPortA, hfPortB, api.ForwardingBackendNftables, "ip filter", api.ForwardingBlockedOpeningDisabled),
			blockedEntry(hfPortB, hfPortA, api.ForwardingBackendNftables, "ip filter", api.ForwardingBlockedOpeningDisabled),
		})
		if n := l.logged("host firewall drops forwarded traffic", "reason="+api.ForwardingBlockedOpeningDisabled,
			`rule="nft insert rule ip filter DOCKER-USER iifname \"hfma\" oifname \"hfmb\" accept"`); n != 1 {
			t.Errorf("the log holds %d lines %q for %s to %s with the rule to add, want 1", n, "host firewall drops forwarded traffic", hfPortA, hfPortB)
		}
		l.noPlexdRules(t, "after the start check")
		l.unanswered(t, "after the start check")
	})

	t.Run("an operator's accept leaves nothing to open", func(t *testing.T) {
		l := newHFLab(t)
		l.nft(t, "create ip filter", func(c *nftables.Conn) {
			dockerFilter(c, operatorAccept(hfPortA, hfPortB), operatorAccept(hfPortB, hfPortA))
		})
		l.answered(t, "with the operator's accepts")

		g := l.startGuard(t, Config{PolicyEnabled: true, Open: true})
		g.waitCheck(t, "start", triggerStart)
		l.noPlexdRules(t, "after the start check")
		reportIs(t, "after the start check", g, none)
		if n := l.logged("host firewall drops forwarded traffic"); n != 0 {
			t.Errorf("the log holds %d lines %q, want none", n, "host firewall drops forwarded traffic")
		}
		l.answered(t, "after the start check")
	})

	t.Run("Close removes every accept", func(t *testing.T) {
		l := newHFLab(t)
		l.nft(t, "create ip filter", func(c *nftables.Conn) { dockerFilter(c) })

		g := l.startGuard(t, Config{PolicyEnabled: true, Open: true})
		g.waitCheck(t, "start", triggerStart)
		l.answered(t, "after the start check")

		if err := g.Close(); err != nil {
			t.Fatalf("Close() error = %v, want nil", err)
		}
		select {
		case err := <-g.runErr:
			if err != nil {
				t.Errorf("Run() after Close = %v, want nil", err)
			}
		case <-time.After(hfCheckWait):
			t.Fatalf("Run did not return within %s of Close", hfCheckWait)
		}
		l.noPlexdRules(t, "after Close")
		if n := l.logged("host firewall accept removed", `table="ip filter" chain=DOCKER-USER`); n != 2 {
			t.Errorf("the log holds %d lines %q, want 2", n, "host firewall accept removed")
		}
		l.unanswered(t, "after Close")
	})

	t.Run("a legacy FORWARD drop is reported and never written", func(t *testing.T) {
		l := newHFLab(t)
		l.iptablesLegacy(t, "iptables-legacy", "-P", "FORWARD", "DROP")
		before := l.legacySave(t)

		// Legacy iptables sends no change events: an interval check finds
		// what the operator adds.
		g := l.startGuard(t, Config{PolicyEnabled: true, Open: true, Interval: time.Second})
		g.waitCheck(t, "start", triggerStart)
		if after := l.legacySave(t); after != before {
			t.Errorf("iptables-legacy-save after the start check:\n%s\nwant it unchanged:\n%s", after, before)
		}
		reportIs(t, "after the start check", g, []api.ForwardingBlocked{
			blockedEntry(hfPortA, hfPortB, api.ForwardingBackendIptablesLegacy, "filter", api.ForwardingBlockedLegacyBackend),
			blockedEntry(hfPortB, hfPortA, api.ForwardingBackendIptablesLegacy, "filter", api.ForwardingBlockedLegacyBackend),
		})
		if n := l.logged("host firewall drops forwarded traffic", "backend="+api.ForwardingBackendIptablesLegacy,
			`rule="iptables-legacy -I FORWARD -i hfma -o hfmb -j ACCEPT"`); n != 1 {
			t.Errorf("the log holds %d lines %q for %s to %s with the rule to add, want 1", n, "host firewall drops forwarded traffic", hfPortA, hfPortB)
		}
		l.noPlexdRules(t, "after the start check")
		l.unanswered(t, "under the legacy FORWARD drop")

		// The rule the Warn names clears its direction.
		l.iptablesLegacy(t, "iptables-legacy", "-I", "FORWARD", "-i", hfPortA, "-o", hfPortB, "-j", "ACCEPT")
		onlyReverse := []api.ForwardingBlocked{
			blockedEntry(hfPortB, hfPortA, api.ForwardingBackendIptablesLegacy, "filter", api.ForwardingBlockedLegacyBackend),
		}
		waitFor(t, "after the legacy accept", "report of the reverse direction alone", hfCheckWait, func() bool {
			return reflect.DeepEqual(g.Blocked(), onlyReverse)
		})
		if n := l.logged("host firewall no longer drops forwarded traffic", "in="+hfPortA+" out="+hfPortB); n != 1 {
			t.Errorf("the log holds %d lines %q for %s to %s, want 1", n, "host firewall no longer drops forwarded traffic", hfPortA, hfPortB)
		}

		l.iptablesLegacy(t, "iptables-legacy", "-I", "FORWARD", "-i", hfPortB, "-o", hfPortA, "-j", "ACCEPT")
		waitFor(t, "after both legacy accepts", "empty report", hfCheckWait, func() bool {
			return g.Blocked() == nil
		})
		l.answered(t, "after both legacy accepts")
	})

	t.Run("a namespace without a legacy filter table keeps none", func(t *testing.T) {
		l := newHFLab(t)
		before, exists := l.legacyTables(t)
		if slices.Contains(before, "filter") {
			t.Fatalf("before the check: ip_tables_names of a fresh namespace lists %q, want no filter", before)
		}
		t.Logf("before the check: ip_tables_names exists: %t, lists %q", exists, before)

		g := l.startGuard(t, Config{PolicyEnabled: true, Open: true})
		g.waitCheck(t, "start", triggerStart)
		if after, _ := l.legacyTables(t); slices.Contains(after, "filter") {
			t.Errorf("after the check: ip_tables_names lists %q, want no filter: the guard made the kernel create the legacy table", after)
		}
		reportIs(t, "after the start check", g, none)
		l.answered(t, "after the start check")
	})

	t.Run("the input port is opened in an inet input chain", func(t *testing.T) {
		l := newHFLab(t)
		serve(t, l.m, net.JoinHostPort("0.0.0.0", strconv.Itoa(hfUplinkPort)))
		l.uplinkReached(t, "before the foreign table", true)
		l.nft(t, "create inet fw", inputDrop)

		g := l.startGuard(t, Config{PolicyEnabled: true, Open: true, Interval: time.Hour})
		g.waitCheck(t, "start", triggerStart)
		l.uplinkReached(t, "before SetInputPort", false)

		g.SetInputPort(hfInputPort())
		waitFor(t, "after SetInputPort", "uplink accept at the head of inet fw input", hfCheckWait, func() bool { return l.uplinkAcceptHeads(t) })
		l.uplinkReached(t, "after SetInputPort", true)
		if n := l.logged("host firewall opened for uplink connections", "port=7303", "source="+hfUplinkSource, `table="inet fw" chain=input`); n != 1 {
			t.Errorf("the log holds %d lines %q, want 1", n, "host firewall opened for uplink connections")
		}
		reportIs(t, "after SetInputPort", g, none)

		// One transaction deletes and recreates the table, as a firewall
		// reload does; only the change watch can repair it.
		l.nft(t, "recreate inet fw", func(c *nftables.Conn) {
			c.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "fw"})
			inputDrop(c)
		})
		recreated := time.Now()
		waitFor(t, "after the recreate", "uplink accept at the head of inet fw input", hfRepairWait, func() bool { return l.uplinkAcceptHeads(t) })
		t.Logf("the guard repaired the recreated table after %s", time.Since(recreated).Round(time.Millisecond))
		l.uplinkReached(t, "after the repair", true)

		if err := g.Close(); err != nil {
			t.Fatalf("Close() error = %v, want nil", err)
		}
		if got := l.chainRules(t, "inet fw", "input"); len(got) != 0 {
			t.Errorf("after Close: inet fw input holds %+v, want no rule", got)
		}
		l.uplinkReached(t, "after Close", false)
	})

	t.Run("Open false leaves the input port closed", func(t *testing.T) {
		l := newHFLab(t)
		serve(t, l.m, net.JoinHostPort("0.0.0.0", strconv.Itoa(hfUplinkPort)))
		l.nft(t, "create inet fw", inputDrop)

		g := l.startGuard(t, Config{PolicyEnabled: true, Open: false, Interval: time.Hour})
		g.waitCheck(t, "start", triggerStart)
		g.SetInputPort(hfInputPort())
		waitFor(t, "after SetInputPort", "Warn for the input port", hfCheckWait, func() bool {
			return l.logged("host firewall drops uplink connections", "reason="+api.ForwardingBlockedOpeningDisabled,
				`rule="nft insert rule inet fw input ip saddr 10.72.1.0/24 tcp dport 7303 accept"`) == 1
		})
		if got := l.chainRules(t, "inet fw", "input"); len(got) != 0 {
			t.Errorf("after the check: inet fw input holds %+v, want no rule", got)
		}
		l.uplinkReached(t, "with Open false", false)
	})
}
