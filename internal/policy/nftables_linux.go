//go:build linux

package policy

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// tableName is the nftables table name used by plexd for mesh policy enforcement.
const tableName = "plexd"

// netlinkBufferBase and netlinkBufferPerRule size the netlink socket of one
// batch of rules: the base plus the allowance for every rule the batch
// adds. The kernel echoes every rule add back on the socket, and the echoes
// of a batch queue there until the batch is acknowledged, so the default
// buffer of about 208 KiB overflows (ENOBUFS) once a batch adds about 110
// rules, which three chains reach at fewer than 40 policy rules. A rule add
// and its echo took about 2 KiB each on Linux 6.8; the allowance leaves
// four times that. netlinkBufferPerElement is the allowance for every set
// element: a batch of 3 × 15,003 elements failed with EMSGSIZE on 1 MiB
// buffers and passed with 1 MiB plus 256 bytes per element.
const (
	netlinkBufferBase       = 1 << 20
	netlinkBufferPerRule    = 8 << 10
	netlinkBufferPerElement = 256
)

// setElemsPerMessage bounds the elements of one netlink message. AddSet and
// SetAddElements put all elements of a call into one netlink attribute, whose
// length field has 16 bits: 1,303 elements of the IPv4 port shape arrived as
// 42 on Linux 6.8, and neither the call nor Flush returned an error. 256
// elements per message arrive whole.
const setElemsPerMessage = 256

// regConcat is NFT_REG32_00, the first of the kernel's 4-byte registers,
// which golang.org/x/sys/unix does not define. A set rule loads the fields
// of its key into consecutive 4-byte registers from there, and its lookup
// reads the concatenation back from the same register.
const regConcat = 8

// ctDirectionReply is IP_CT_DIR_REPLY, the value the kernel loads for
// "ct direction" when a packet travels against its connection's first packet.
const ctDirectionReply = 1

// nflogGroup is the NFLOG group plexd's log rules write to and its reader
// binds: 28772 is ASCII "pd".
const nflogGroup uint16 = 28772

// NftablesController implements FirewallController using the Linux nftables subsystem
// via the google/nftables netlink library. For the policy it manages the inet
// table "plexd", which matches IPv4 and IPv6 alike, and gives every configured
// chain name three base chains in it: one on the input hook for traffic
// addressed to the node, one on the forward hook for traffic it routes, and
// one on the output hook for traffic the node's own sockets send. All three
// hold the same rules. The input and forward chains match them against the
// interface a packet arrives on, and the output chain against the interface
// a packet leaves through. When every rule names an interface, each chain
// opens with a guard that accepts a packet on any other interface, so only
// traffic on the policy's interfaces meets the rules. The input chain holds
// them behind the round-trip probe exemption, and the output chain behind
// the foreign-source rule and the relay and round-trip probe exemptions.
// The unlogged allows that name an address are looked up in anonymous sets
// rather than walked as a list, unless the kernel refused the sets once
// (listOnly).
//
// A rule with a LogTag gets a log rule in front of it, which sends the first
// packet of each connection it admits to NFLOG group nflogGroup. The
// controller reads that group and hands each record to the sink SetConnSink
// set.
//
// An interface SetTransit gave a transit mode gets a rule ahead of the
// others in the forward and output chains, which decides what arrives on it
// and leaves through it (chainRuleExprs).
//
// It implements DeviceFirewall in a second inet table, "plexd-devices", whose
// chains judge what user access devices send into the mesh
// (ApplyDeviceRules). The methods that take a chain name never touch that
// table, and the device rules never touch "plexd".
type NftablesController struct {
	logger *slog.Logger

	// openLog opens the reader of the NFLOG group. It is openNflog, which
	// tests replace.
	openLog func(group uint16, sink ConnSink, logger *slog.Logger) (*nflogReader, error)

	// write writes the three lists of an apply into the kernel in one
	// batch. It is writeChains, which tests replace.
	write func(chain string, lists [3][]chainEntry) error

	// writeDevice writes the forward, prerouting and output list of a device
	// rule set into the kernel in one batch. It is writeDeviceChains, which
	// tests replace.
	writeDevice func(iface string, lists [3][]chainEntry) error

	// endFlows ends the flows toward an address in sources that may carry a
	// connection whose rule was revoked. It is endDeviceFlows, which tests
	// replace.
	endFlows func(mesh, sources netip.Prefix) (ended uint, err error)

	mu     sync.Mutex // guards sink, reader, listOnly and transit
	sink   ConnSink
	reader *nflogReader
	// listOnly is set once the kernel refused a ruleset with sets and took
	// it as a list. Every later apply, of policy and of device rules, writes
	// the list until the process ends.
	listOnly bool
	// transit holds the transit mode of every interface SetTransit gave
	// one other than TransitUnset.
	transit map[string]TransitMode
}

// ruleSetsUnavailable is the Warn line ApplyRules and ApplyDeviceRules log
// when the kernel refused the rule sets and took the rules as a list.
const ruleSetsUnavailable = "policy rule sets unavailable, rules are installed as a list"

var (
	_ ConnReporter      = (*NftablesController)(nil)
	_ DropCounter       = (*NftablesController)(nil)
	_ TransitController = (*NftablesController)(nil)
)

// NewNftablesController returns a new NftablesController.
func NewNftablesController(logger *slog.Logger) *NftablesController {
	c := &NftablesController{logger: logger, openLog: openNflog}
	c.write = c.writeChains
	c.writeDevice = c.writeDeviceChains
	c.endFlows = endDeviceFlows
	return c
}

// SetTransit records mode as the transit mode of iface, which every later
// ApplyRules renders into the forward and output lists (chainRuleExprs). It
// implements TransitController. TransitUnset forgets iface, so its lists are
// those of a plexd before Areas again. The chains in the kernel change only
// with the next ApplyRules.
func (c *NftablesController) SetTransit(iface string, mode TransitMode) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if mode == TransitUnset {
		delete(c.transit, iface)
		return
	}
	if c.transit == nil {
		c.transit = make(map[string]TransitMode)
	}
	c.transit[iface] = mode
}

// SetConnSink sets the sink the NFLOG reader hands the connections of logged
// rules to, those of the policy and of the device rules. Without a sink no
// log rule is installed. A reader opened for an earlier sink is closed, and
// the next apply with a logged rule opens one for this sink.
func (c *NftablesController) SetConnSink(sink ConnSink) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sink = sink
	c.closeReaderLocked()
}

// prepareLogging returns the rules ApplyRules and ApplyDeviceRules install.
// Rules without a log tag come back as they are. For rules with one it makes
// sure a reader of the NFLOG group runs, opening one when none does, and
// returns them as they are. Without a sink, or when the reader cannot be
// opened, it returns them without their log tags, and a failed open is logged
// at Warn.
//
// DECISION: logging never blocks enforcement (#179). A
// reader that cannot start leaves the logged rules enforced without logging,
// rather than failing the apply. Leaving the log rules out also keeps the
// records away from another process that holds plexd's NFLOG group, which
// would otherwise receive them.
func (c *NftablesController) prepareLogging(rules []FirewallRule) []FirewallRule {
	if !hasLogTags(rules) {
		return rules
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sink == nil {
		return withoutLogTags(rules)
	}
	if c.reader != nil && c.reader.running() {
		return rules
	}
	// A reader whose loop ended still holds the group: closing it lets the
	// new one bind.
	c.closeReaderLocked()
	reader, err := c.openLog(nflogGroup, c.sink, c.logger)
	if err != nil {
		c.logger.Warn(connLogUnavailable,
			"component", "policy",
			"error", err,
		)
		return withoutLogTags(rules)
	}
	c.reader = reader
	return rules
}

// closeLog closes the NFLOG reader, if one is open.
func (c *NftablesController) closeLog() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeReaderLocked()
}

// closeReaderLocked closes the NFLOG reader, if one is open. c.mu must be
// held.
func (c *NftablesController) closeReaderLocked() {
	if c.reader == nil {
		return
	}
	_ = c.reader.Close()
	c.reader = nil
}

// ifaceDir selects the interface a rule's interface match reads.
type ifaceDir int

const (
	// dirIn matches the interface a packet arrives on (meta iifname), for the
	// input and forward chains.
	dirIn ifaceDir = iota
	// dirOut matches the interface a packet leaves through (meta oifname), for
	// the output chain.
	dirOut
	// dirNone matches no interface. A list whose guard names one interface
	// builds every other rule with it: what reaches them is on that
	// interface already.
	dirNone
)

// chainHook selects the base chain a rule list is built for.
type chainHook int

const (
	// hookInput is the chain on the input hook, for what arrives for the
	// node itself.
	hookInput chainHook = iota
	// hookForward is the chain on the forward hook, for what the node routes.
	hookForward
	// hookOutput is the chain on the output hook, for what the node's own
	// sockets send.
	hookOutput
)

// dir returns the interface the chain's interface matches read: the one a
// packet arrives on for the input and forward chains, the one it leaves
// through for the output chain.
func (h chainHook) dir() ifaceDir {
	if h == hookOutput {
		return dirOut
	}
	return dirIn
}

// chainNames derives the names of the three base chains a configured chain
// name stands for.
func chainNames(chain string) (input, forward, output string) {
	return chain + "-input", chain + "-forward", chain + "-output"
}

// baseChains returns the three base chains of a configured chain name in
// table, for adding to or naming in a batch.
func baseChains(table *nftables.Table, chain string) (input, forward, output *nftables.Chain) {
	inputName, forwardName, outputName := chainNames(chain)
	policy := nftables.ChainPolicyAccept
	input = &nftables.Chain{
		Name:     inputName,
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &policy,
	}
	forward = &nftables.Chain{
		Name:     forwardName,
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookForward,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &policy,
	}
	output = &nftables.Chain{
		Name:     outputName,
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &policy,
	}
	return input, forward, output
}

// Probe reports whether the nftables backend is usable, without changing any
// kernel state. It dumps the inet table list: nfnetlink gates every message on
// CAP_NET_ADMIN, dumps included, so a dropped capability or an nf_tables
// subsystem the kernel does not offer is reported here rather than on the first
// EnsureChain — which by then has already added a table to its batch.
//
// A read is deliberate: the caller runs this before registration, so it must not
// leave a table behind on a node that goes on to fail startup for another
// reason.
func (c *NftablesController) Probe() error {
	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("policy: nftables: probe: %w", err)
	}

	if _, err := conn.ListTablesOfFamily(nftables.TableFamilyINet); err != nil {
		return fmt.Errorf("policy: nftables: probe: %w", err)
	}

	c.logger.Debug("nftables backend probed", "component", "policy")
	return nil
}

// EnsureChain creates the three base chains of the named chain in one batch if
// they do not already exist: one on the input hook, so the kernel evaluates
// its rules for traffic addressed to the node, one on the forward hook, for
// traffic the node routes, and one on the output hook, for traffic the node's
// own sockets send.
func (c *NftablesController) EnsureChain(chain string) error {
	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("policy: nftables: ensure chain: %w", err)
	}

	// A plexd before the inet table kept its chain in the IPv4 table of the
	// same name and leaves it behind when it crashes. That chain hooks
	// forward and ends in a drop, so it would still drop what the new chains
	// accept: it goes in the same batch that adds them.
	tables, err := conn.ListTablesOfFamily(nftables.TableFamilyIPv4)
	if err != nil {
		return fmt.Errorf("policy: nftables: ensure chain: list tables: %w", err)
	}
	legacy := false
	for _, t := range tables {
		if t.Name == tableName {
			conn.DelTable(t)
			legacy = true
			break
		}
	}

	table := c.ensureTable(conn)
	input, forward, output := baseChains(table, chain)
	conn.AddChain(input)
	conn.AddChain(forward)
	conn.AddChain(output)

	if err := conn.Flush(); err != nil {
		return fmt.Errorf("policy: nftables: ensure chain %q: %w", chain, err)
	}

	if legacy {
		c.logger.Info("removed the IPv4 nftables table an earlier plexd left behind",
			"component", "policy",
			"table", "ip "+tableName,
		)
	}
	c.logger.Debug("nftables chain ensured",
		"component", "policy",
		"chain", chain,
	)
	return nil
}

// ApplyRules replaces all rules in the three base chains of the named chain
// atomically. It builds one list from the rules for each base chain before it
// touches the batch (chainRuleExprs): the input and forward lists match the
// interface a packet arrives on, and the output list the interface a packet
// leaves through. When every rule names an interface, each list opens with a
// guard that accepts a packet on any interface no rule names (guardExprs),
// so traffic outside the policy's interfaces passes one rule instead of all
// of them. Behind the guard the forward and output lists hold the transit
// rules of the modes SetTransit set, which ApplyRules reads once per call:
// the accept or the drop of what arrives on an interface and leaves through
// it in the forward list, and the drop of the ICMP redirects the node sends
// for what it forwards in the output list. Each list goes on with the
// connection tracking rules of every interface the rules name. The input
// list follows them with that interface's round-trip probe rule, and the
// output list with its foreign-source rule, relay probe rule and round-trip
// probe rule; the forward list adds none, so nothing the node forwards
// passes an exemption.
// Then each list holds the rules in the order given (segmentRules): a rule
// with a LogTag, a deny, a rule without an address and a rule with a source
// port as an nftables rule with its match expressions and verdict, behind
// its log rule when it carries a LogTag, and every run of consecutive
// unlogged allows with an address, no source port and the same Interface as
// set rules, each of which looks the packet up in an anonymous set of the
// run's addresses, protocols and destination ports.
// A mesh packet so costs a fixed number of lookups instead of a walk of the
// list. It flushes the three chains, which drops the sets of their old
// rules, and writes each list and its sets into its own chain in one batch,
// so the three change together or not at all.
//
// Before it builds the lists, prepareLogging opens the NFLOG reader a logged
// rule needs, or takes the log tags off when it cannot. A host whose kernel
// cannot load nfnetlink_log fails the open, not the batch.
//
// DECISION: only packets in the reply direction of a tracked connection bypass
// the rules, in all three chains. Every packet in a connection's original
// direction is matched against the rules, so a revoked rule cuts an
// established connection at its next packet, as a stateless chain would: an
// inbound or forwarded one in the input or forward chain, and one the node's
// own sockets opened in the output chain. The replies pass without a rule of
// their own: those that arrive for a connection the node or a host behind it
// opened, and those the node sends for a connection the policy let in.
// Accepting every established packet instead would keep a revoked connection
// alive until conntrack forgets it.
//
// DECISION: the output chain filters only what the node itself sends from
// an address of the mesh interface (author, 2026-11-12): the packets of its
// own sockets, and the ICMP errors and TCP resets its kernel generates, which
// pass as related or reply traffic. A packet the node forwards into the mesh
// takes the forward hook, whose chain matches the interface the packet
// arrived on. One from a site-to-site peer, a host behind a bridge, or a
// container or Pod masqueraded onto the node's address is therefore not
// filtered on its way out. One from a user access device is judged on the
// same hook by the rule set the control plane sent for its provider
// (ApplyDeviceRules). Some packets reach the output chain with another
// source: IPVS sends a Pod's packet to a Service endpoint behind the mesh
// through the output hook with the Pod's address, and a socket can bind
// another address of the node. Masquerade gives such a packet the mesh
// address only after this hook, at postrouting, so no rule could match it;
// the foreign-source rule (foreignSourceExprs) lets it out unfiltered, as a
// site-to-site peer's packet leaves. A packet with a foreign source is
// dropped by the receiving peer's WireGuard, which accepts from a peer only
// the addresses it allows for that peer. kube-proxy's DNAT of a host-network
// connection to a Service never meets the output chain as plexd0 traffic:
// the filter chains of the output hook see the interface of the route the
// connection started on, and the DNAT reroutes it only for postrouting.
//
// The batch's netlink socket gets buffers sized to the number of rules and
// set elements it adds (applyBufferBytes), because the default ones cannot
// hold the echoes of a ruleset of a few dozen policy rules written into
// three chains.
//
// A kernel that refuses the sets gets the rule list behind the same guard.
// When a write whose lists hold a set fails, ApplyRules builds the lists
// again without sets and writes once more. When that succeeds, it sets
// listOnly, logs ruleSetsUnavailable at Warn with the first write's error,
// and returns nil; every later apply writes the list. When it fails too,
// ApplyRules returns its error, and the next apply tries the sets again. A
// failed write of lists without a set is not retried. Every write is one
// atomic batch, so a failed one leaves the chains as they were. The retry
// is not tied to an errno: interval concatenations entered mainline in
// Linux 5.6, and what an older kernel answers was not measured.
func (c *NftablesController) ApplyRules(chain string, rules []FirewallRule) error {
	rules = c.prepareLogging(rules)
	// transit is a copy of the modes SetTransit set, so both builds of one
	// call render the same modes.
	c.mu.Lock()
	transit := maps.Clone(c.transit)
	c.mu.Unlock()
	// build returns the three lists and whether they hold a set.
	build := func(sets bool) (lists [3][]chainEntry, held bool, err error) {
		segments, err := segmentRules(rules, sets)
		if err != nil {
			return lists, false, err
		}
		for i, hook := range []chainHook{hookInput, hookForward, hookOutput} {
			if lists[i], err = chainRuleExprs(segments, hook, transit); err != nil {
				return lists, false, err
			}
		}
		return lists, slices.ContainsFunc(segments, func(s segment) bool { return s.sets != nil }), nil
	}

	if err := c.writeBuilt(build, c.write, "chain", chain); err != nil {
		return err
	}

	c.logger.Debug("nftables rules applied",
		"component", "policy",
		"chain", chain,
		"count", len(rules),
	)
	return nil
}

// writeBuilt writes the lists build returns under name with write, and a second
// time without sets when the kernel refused the ones with sets, for the reasons
// given at ApplyRules. kind says on the log line what name is.
func (c *NftablesController) writeBuilt(build func(sets bool) (lists [3][]chainEntry, held bool, err error),
	write func(name string, lists [3][]chainEntry) error, kind, name string) error {
	c.mu.Lock()
	sets := !c.listOnly
	c.mu.Unlock()
	lists, held, err := build(sets)
	if err != nil {
		return err
	}
	err = write(name, lists)
	if err == nil || !held {
		return err
	}
	lists, _, buildErr := build(false)
	if buildErr != nil {
		return buildErr
	}
	if listErr := write(name, lists); listErr != nil {
		return listErr
	}
	c.mu.Lock()
	c.listOnly = true
	c.mu.Unlock()
	c.logger.Warn(ruleSetsUnavailable,
		"component", "policy",
		kind, name,
		"error", err,
	)
	return nil
}

// FlushChain removes all rules from those of the three base chains of the
// named chain that exist. A chain that does not exist is skipped, and a chain
// none of whose base chains exists returns nil, so Enforcer.Teardown reaches
// DeleteChain also where only some of them exist, such as the two chains of a
// plexd before the output chain.
func (c *NftablesController) FlushChain(chain string) error {
	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("policy: nftables: flush chain: %w", err)
	}

	chains, err := conn.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		return fmt.Errorf("policy: nftables: flush chain: list chains: %w", err)
	}

	inputName, forwardName, outputName := chainNames(chain)
	found := 0
	for _, ch := range chains {
		if ch.Table.Name == tableName && (ch.Name == inputName || ch.Name == forwardName || ch.Name == outputName) {
			conn.FlushChain(ch)
			found++
		}
	}
	if found == 0 {
		c.logger.Debug("nftables chain not found, nothing to flush",
			"component", "policy",
			"chain", chain,
			"table", tableName,
		)
		return nil
	}

	if err := conn.Flush(); err != nil {
		return fmt.Errorf("policy: nftables: flush chain %q: %w", chain, err)
	}

	c.logger.Debug("nftables chain flushed",
		"component", "policy",
		"chain", chain,
	)
	return nil
}

// DeleteChain deletes the three base chains of the named chain. It is
// idempotent: a chain that does not exist is skipped, and deleting a chain
// none of whose base chains exists returns nil. It closes the NFLOG reader
// first, also when no chain exists.
func (c *NftablesController) DeleteChain(chain string) error {
	c.closeLog()

	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("policy: nftables: delete chain: %w", err)
	}

	// List existing chains to check which of the three exist.
	chains, err := conn.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		return fmt.Errorf("policy: nftables: delete chain: list chains: %w", err)
	}

	inputName, forwardName, outputName := chainNames(chain)
	found := 0
	for _, ch := range chains {
		if ch.Table.Name == tableName && (ch.Name == inputName || ch.Name == forwardName || ch.Name == outputName) {
			conn.DelChain(ch)
			found++
		}
	}

	if found == 0 {
		// None of the three exists, which DeleteChain treats as success.
		c.logger.Debug("nftables chain not found, nothing to delete",
			"component", "policy",
			"chain", chain,
			"table", tableName,
		)
		return nil
	}

	if err := conn.Flush(); err != nil {
		return fmt.Errorf("policy: nftables: delete chain %q: %w", chain, err)
	}
	c.logger.Debug("nftables chain deleted",
		"component", "policy",
		"chain", chain,
	)
	return nil
}

// DropCounts returns the packets and bytes the drop rules in the three base
// chains of the named chain dropped, the transit rules left out. It
// implements DropCounter. buildRuleExprs ends every rule it builds in a
// counter and a verdict, the guard ends in accept without a counter, the set
// rules end in a counter and accept, the default deny is the only rule the
// engine gives a drop verdict, and the two transit rules that drop, the
// transit drop of TransitBlock and the redirect drop of TransitForward,
// carry transitComment, which sumDropCounters skips. So the sum is what the
// default deny dropped. The counters restart when ApplyRules
// replaces the chain: it flushes the three chains and adds every rule again
// with a counter at zero. It reads the counters with one rule dump per base
// chain.
func (c *NftablesController) DropCounts(chain string) (packets, bytes uint64, err error) {
	conn, err := nftables.New()
	if err != nil {
		return 0, 0, fmt.Errorf("policy: nftables: drop counts: %w", err)
	}

	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: tableName}
	inputName, forwardName, outputName := chainNames(chain)
	for _, name := range []string{inputName, forwardName, outputName} {
		rules, getErr := conn.GetRules(table, &nftables.Chain{Name: name, Table: table})
		if getErr != nil {
			return 0, 0, fmt.Errorf("policy: nftables: drop counts: chain %q: %w", name, getErr)
		}
		p, b := sumDropCounters(rules)
		packets += p
		bytes += b
	}
	return packets, bytes, nil
}

// sumDropCounters sums the counters of the rules whose last expression is a
// drop verdict, and ignores every other rule: those that accept, the guard
// and the set rules among them, the log rules, which end in their log
// expression, and the transit rules, whose user data is transitTag. A rule's
// counter is the first counter expression it holds; buildRuleExprs gives
// every rule it builds exactly one.
//
// DECISION: the transit drop and the redirect drop are not counted (#220).
// The drops member of the policy status report is, by plexsphere's agent
// contract, what the node's default deny dropped, and neither rule belongs
// to the policy: the transit drop keeps a Node that is no acting border Node
// from forwarding between peers, and the redirect drop stops the ICMP
// redirects a border Node's kernel sends for what it forwards. Counted, a
// packet the Area routes elsewhere would read as one the policy refused.
// Each transit rule carries transitComment as its rule comment, and a rule
// is told by comparing its user data with transitTag byte for byte, which
// needs no parsing of user data another program may have written.
func sumDropCounters(rules []*nftables.Rule) (packets, bytes uint64) {
	tag := transitTag()
	for _, rule := range rules {
		if len(rule.Exprs) == 0 || isTransitRule(rule, tag) {
			continue
		}
		verdict, ok := rule.Exprs[len(rule.Exprs)-1].(*expr.Verdict)
		if !ok || verdict.Kind != expr.VerdictDrop {
			continue
		}
		for _, e := range rule.Exprs {
			if counter, ok := e.(*expr.Counter); ok {
				packets += counter.Packets
				bytes += counter.Bytes
				break
			}
		}
	}
	return packets, bytes
}

// applyBufferBytes returns the netlink socket buffer size for a batch that
// adds rules rules and elements set elements across all of its chains.
func applyBufferBytes(rules, elements int) int {
	return netlinkBufferBase + rules*netlinkBufferPerRule + elements*netlinkBufferPerElement
}

// writeChains writes lists, the input, forward and output list in that
// order, into the three base chains of the named chain in one batch
// (writeLists), then one Flush.
func (c *NftablesController) writeChains(chain string, lists [3][]chainEntry) error {
	conn, err := newListConn(lists[:])
	if err != nil {
		return fmt.Errorf("policy: nftables: apply rules: %w", err)
	}
	table := c.ensureTable(conn)
	input, forward, output := baseChains(table, chain)
	if err := writeLists(conn, table, []*nftables.Chain{input, forward, output}, lists[:]); err != nil {
		return fmt.Errorf("policy: nftables: apply rules: %w", err)
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("policy: nftables: apply rules to chain %q: %w", chain, err)
	}
	return nil
}

// newListConn returns a connection for one batch that writes lists, with
// socket buffers sized to the rules and set elements they hold
// (applyBufferBytes).
func newListConn(lists [][]chainEntry) (*nftables.Conn, error) {
	rules, elements := 0, 0
	for _, list := range lists {
		rules += len(list)
		for _, entry := range list {
			if entry.set != nil {
				elements += len(entry.set.elems)
			}
		}
	}
	return nftables.New(nftables.WithSockOptions(sizeSocketBuffers(applyBufferBytes(rules, elements))))
}

// setIDMu guards the variable google/nftables v0.3.0 counts the sets of all
// connections in, which AddSet raises under the lock of its own connection
// alone. The policy rules and the device rules are applied from different
// goroutines, and a lost count would give two sets of one batch the same ID, by
// which their rules name them.
var setIDMu sync.Mutex

// writeLists adds the base chains of table and their lists, the first list for
// the first chain and so on, to the batch of conn: per chain AddChain,
// FlushChain and one AddRule per entry. Its errors carry no prefix, so each
// caller adds its own.
//
// A transit entry's rule carries the comment transitComment as its user data
// (entryUserData), every other rule none.
//
// An entry with a set gets its own anonymous, constant, interval,
// concatenated set first, so each chain holds its own copy. AddSet carries
// the first setElemsPerMessage elements, and SetAddElements every further
// chunk on a copy of the set that is not anonymous: the library refuses to
// add to an anonymous set, and the copy keeps the name, ID and table that
// address the same set inside the batch. The entry's rule gets a copy of its
// lookup that names the set.
func writeLists(conn *nftables.Conn, table *nftables.Table, chains []*nftables.Chain, lists [][]chainEntry) error {
	setIDMu.Lock()
	defer setIDMu.Unlock()
	for i, nftChain := range chains {
		conn.AddChain(nftChain)
		conn.FlushChain(nftChain)
		for _, entry := range lists[i] {
			exprs := entry.exprs
			if entry.set != nil {
				set := &nftables.Set{
					Table:         table,
					Anonymous:     true,
					Constant:      true,
					Interval:      true,
					Concatenation: true,
					KeyType:       setKeyType(entry.set.family, entry.set.shape),
				}
				chunks := elementChunks(entry.set.elems)
				var first []nftables.SetElement
				if len(chunks) > 0 {
					first, chunks = chunks[0], chunks[1:]
				}
				if err := conn.AddSet(set, first); err != nil {
					return fmt.Errorf("add set: %w", err)
				}
				named := *set
				named.Anonymous = false
				for _, chunk := range chunks {
					if err := conn.SetAddElements(&named, chunk); err != nil {
						return fmt.Errorf("add set: %w", err)
					}
				}
				exprs = slices.Clone(exprs)
				for k, e := range exprs {
					if lookup, ok := e.(*expr.Lookup); ok {
						bound := *lookup
						bound.SetName, bound.SetID = set.Name, set.ID
						exprs[k] = &bound
					}
				}
			}
			conn.AddRule(&nftables.Rule{Table: table, Chain: nftChain, Exprs: exprs, UserData: entryUserData(entry)})
		}
	}
	return nil
}

// sizeSocketBuffers returns a socket option that raises the netlink socket's
// send and receive buffers to size bytes. The FORCE variants go past the
// host's net.core.wmem_max and rmem_max, which plexd's CAP_NET_ADMIN allows.
// Without that capability it falls back to the plain variants, which the
// host caps.
//
// DECISION: the option never fails. google/nftables v0.3.0 leaves the netlink
// socket open when a socket option returns an error, and a batch that still
// does not fit fails on its own, with the kernel's ENOBUFS or EMSGSIZE in the
// error of the apply.
func sizeSocketBuffers(size int) nftables.SockOption {
	return func(conn *netlink.Conn) error {
		raw, err := conn.SyscallConn()
		if err != nil {
			return nil
		}
		_ = raw.Control(func(fd uintptr) {
			for _, opt := range [][2]int{
				{unix.SO_SNDBUFFORCE, unix.SO_SNDBUF},
				{unix.SO_RCVBUFFORCE, unix.SO_RCVBUF},
			} {
				if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, opt[0], size) != nil {
					_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, opt[1], size)
				}
			}
		})
		return nil
	}
}

// ensureTable adds the plexd inet filter table to the connection batch.
// AddTable is idempotent in nftables — adding an existing table is a no-op.
func (c *NftablesController) ensureTable(conn *nftables.Conn) *nftables.Table {
	return conn.AddTable(&nftables.Table{
		Family: nftables.TableFamilyINet,
		Name:   tableName,
	})
}

// setShape names the fields a set's key concatenates. A lookup loads only
// the fields its shape holds, so an any-protocol rule keeps matching a packet
// without a readable transport header, as its single rule does.
type setShape int

const (
	// shapeAddrs is a rule without a protocol: source . destination.
	shapeAddrs setShape = iota
	// shapeProto is a rule with a protocol and no port: source . destination
	// . protocol.
	shapeProto
	// shapePort is a rule with a destination port or port range: source .
	// destination . protocol . destination port.
	shapePort
)

// ruleSet is one set of a run: the elements of one layer of the run's rules
// of one family and shape.
type ruleSet struct {
	family addrFamily
	shape  setShape
	elems  []nftables.SetElement
}

// segment is one piece of a ruleset as its chains hold it: one rule
// (sets is nil, iface its Interface) or a run of rules written as sets (sets
// holds one ruleSet per layer, iface the run's Interface).
type segment struct {
	rule  FirewallRule
	iface string
	sets  []ruleSet
}

// segmentRules validates every rule, then cuts the rules into segments in
// order. A rule joins a run when it is an allow, has no LogTag and no
// SrcPort, and names an address family. A run is a maximal sequence of
// consecutive such rules with the same Interface. Every other rule is a
// segment of its own and ends the run before it: a log rule needs its rule's
// own match, a deny or a rule without an address has no place in an accept
// set, and a set key holds no source port, so a rule with one would lose it
// in a set and admit every source port. With sets false every rule is a
// segment of its own.
//
// Consecutive allows commute, so a run may be reordered and merged without
// changing a verdict; nothing moves across a logged rule or a deny. A run's
// rules are grouped by family and shape (boxOf), and each group is layered
// (layerBoxes) into sets in the order IPv4 shapeAddrs, shapeProto, shapePort,
// then IPv6 the same.
func segmentRules(rules []FirewallRule, sets bool) ([]segment, error) {
	for _, rule := range rules {
		if err := rule.Validate(); err != nil {
			return nil, fmt.Errorf("policy: nftables: apply rules: %w", err)
		}
	}
	joins := func(rule FirewallRule) bool {
		fam, err := rule.family()
		return sets && err == nil && fam != familyAny && rule.Action == "allow" && rule.LogTag == "" && rule.SrcPort == 0
	}

	var segments []segment
	for i := 0; i < len(rules); {
		rule := rules[i]
		if !joins(rule) {
			segments = append(segments, segment{rule: rule, iface: rule.Interface})
			i++
			continue
		}
		end := i + 1
		for end < len(rules) && joins(rules[end]) && rules[end].Interface == rule.Interface {
			end++
		}

		// groups holds the run's boxes by family, IPv4 then IPv6, and shape.
		var groups [2][3][]ruleBox
		for _, r := range rules[i:end] {
			box, fam, shape, err := boxOf(r)
			if err != nil {
				return nil, fmt.Errorf("policy: nftables: apply rules: build expressions: %w", err)
			}
			f := 0
			if fam == familyIPv6 {
				f = 1
			}
			groups[f][shape] = append(groups[f][shape], box)
		}
		run := segment{iface: rule.Interface}
		for f, fam := range []addrFamily{familyIPv4, familyIPv6} {
			for shape, boxes := range groups[f] {
				for _, layer := range layerBoxes(boxes) {
					elems := make([]nftables.SetElement, len(layer))
					for k, box := range layer {
						elems[k] = box.element(setShape(shape))
					}
					run.sets = append(run.sets, ruleSet{family: fam, shape: setShape(shape), elems: elems})
				}
			}
		}
		segments = append(segments, run)
		i = end
	}
	return segments, nil
}

// ruleBox is what an allow rule admits, as a box in the space of source,
// destination, protocol and destination port: two prefixes, a protocol
// number and an inclusive port range. A shape the box does not use leaves
// its fields 0.
type ruleBox struct {
	src, dst   netip.Prefix
	proto      byte
	port, last uint16
}

// boxOf returns the box of a rule that names an address family, with that
// family and the rule's shape. An absent address is the zero-length prefix
// of the rule's family. last is PortTo when it is above Port, otherwise
// Port. A rule with a source port has no box, since a box has no room for
// one: segmentRules keeps such a rule out of every run.
func boxOf(rule FirewallRule) (ruleBox, addrFamily, setShape, error) {
	fam, err := rule.family()
	if err != nil {
		return ruleBox{}, familyAny, shapeAddrs, err
	}
	if fam == familyAny {
		return ruleBox{}, familyAny, shapeAddrs, errors.New("a rule without an address has no box")
	}
	if rule.SrcPort != 0 {
		return ruleBox{}, familyAny, shapeAddrs, fmt.Errorf("a rule with source port %d has no box", rule.SrcPort)
	}
	prefix := func(field string) (netip.Prefix, error) {
		p, ok, err := parseRuleAddr(field)
		if err != nil || ok {
			return p, err
		}
		if fam == familyIPv4 {
			return netip.PrefixFrom(netip.IPv4Unspecified(), 0), nil
		}
		return netip.PrefixFrom(netip.IPv6Unspecified(), 0), nil
	}

	var box ruleBox
	if box.src, err = prefix(rule.SrcIP); err != nil {
		return ruleBox{}, familyAny, shapeAddrs, fmt.Errorf("source IP: %w", err)
	}
	if box.dst, err = prefix(rule.DstIP); err != nil {
		return ruleBox{}, familyAny, shapeAddrs, fmt.Errorf("destination IP: %w", err)
	}
	if rule.Protocol == "" {
		return box, fam, shapeAddrs, nil
	}
	if box.proto, err = protocolNumber(rule.Protocol, fam); err != nil {
		return ruleBox{}, familyAny, shapeAddrs, err
	}
	if rule.Port == 0 {
		return box, fam, shapeProto, nil
	}
	box.port, box.last = uint16(rule.Port), uint16(rule.Port)
	if rule.PortTo > rule.Port {
		box.last = uint16(rule.PortTo)
	}
	return box, fam, shapePort, nil
}

// contains reports whether b holds every point of o: both prefixes of o
// inside b's, the same protocol, and o's port range inside b's.
func (b ruleBox) contains(o ruleBox) bool {
	return b.src.Bits() <= o.src.Bits() && b.src.Contains(o.src.Addr()) &&
		b.dst.Bits() <= o.dst.Bits() && b.dst.Contains(o.dst.Addr()) &&
		b.proto == o.proto && b.port <= o.port && o.last <= b.last
}

// intersects reports whether b and o share a point: both address prefixes
// overlap, the protocols are equal and the port ranges overlap.
func (b ruleBox) intersects(o ruleBox) bool {
	return b.src.Overlaps(o.src) && b.dst.Overlaps(o.dst) &&
		b.proto == o.proto && b.port <= o.last && o.port <= b.last
}

// layerBoxes places the boxes of one family and shape into layers of
// pairwise disjoint boxes, each of which becomes one set. The kernel refuses
// an element whose first or last point lies inside an element its set
// already holds, and fails the whole batch with EEXIST, which disjoint boxes
// cannot do.
//
// It sorts the boxes stably by source prefix length ascending, destination
// prefix length ascending and port range width descending, so a box that
// contains another comes first. It drops a box that a box already placed
// contains, which admits nothing more, and places every other box in the
// first layer none of whose boxes it intersects, opening a new layer when
// none fits. The comparison is pairwise and so quadratic in the boxes; a
// ruleset of pairwise crossing boxes ends with one set per rule.
func layerBoxes(boxes []ruleBox) [][]ruleBox {
	sorted := slices.Clone(boxes)
	slices.SortStableFunc(sorted, func(a, b ruleBox) int {
		if c := cmp.Compare(a.src.Bits(), b.src.Bits()); c != 0 {
			return c
		}
		if c := cmp.Compare(a.dst.Bits(), b.dst.Bits()); c != 0 {
			return c
		}
		return cmp.Compare(b.last-b.port, a.last-a.port)
	})

	var layers [][]ruleBox
	for _, box := range sorted {
		contained := slices.ContainsFunc(layers, func(layer []ruleBox) bool {
			return slices.ContainsFunc(layer, func(placed ruleBox) bool { return placed.contains(box) })
		})
		if contained {
			continue
		}
		i := slices.IndexFunc(layers, func(layer []ruleBox) bool {
			return !slices.ContainsFunc(layer, box.intersects)
		})
		if i < 0 {
			layers = append(layers, nil)
			i = len(layers) - 1
		}
		layers[i] = append(layers[i], box)
	}
	return layers
}

// element returns the set element of the box for shape. Key concatenates the
// first source address, the first destination address, then for shapeProto
// and shapePort the protocol padded to 4 bytes, then for shapePort the port
// in network byte order padded to 4 bytes. KeyEnd is the same with the last
// address of each prefix and last in place of port.
func (b ruleBox) element(shape setShape) nftables.SetElement {
	key := append(b.src.Addr().AsSlice(), b.dst.Addr().AsSlice()...)
	end := append(lastAddr(b.src).AsSlice(), lastAddr(b.dst).AsSlice()...)
	if shape != shapeAddrs {
		key = append(key, b.proto, 0, 0, 0)
		end = append(end, b.proto, 0, 0, 0)
	}
	if shape == shapePort {
		key = append(key, byte(b.port>>8), byte(b.port), 0, 0)
		end = append(end, byte(b.last>>8), byte(b.last), 0, 0)
	}
	return nftables.SetElement{Key: key, KeyEnd: end}
}

// lastAddr returns the last address of a masked prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := range b {
		switch rest := p.Bits() - 8*i; {
		case rest <= 0:
			b[i] = 0xff
		case rest < 8:
			b[i] |= 0xff >> rest
		}
	}
	addr, _ := netip.AddrFromSlice(b)
	return addr
}

// setKeyType returns the key type of a set of family and shape: the address
// type twice, then the protocol and the service, as far as the shape goes.
func setKeyType(family addrFamily, shape setShape) nftables.SetDatatype {
	addr := nftables.TypeIPAddr
	if family == familyIPv6 {
		addr = nftables.TypeIP6Addr
	}
	types := []nftables.SetDatatype{addr, addr}
	if shape != shapeAddrs {
		types = append(types, nftables.TypeInetProto)
	}
	if shape == shapePort {
		types = append(types, nftables.TypeInetService)
	}
	return nftables.MustConcatSetType(types...)
}

// setLookupExprs builds a set rule: the interface match iface and dir give,
// the family match, the source address into regConcat, the destination
// address into the register after it, for shapeProto and shapePort the
// protocol into the next, for shapePort the destination port into the one
// after, then the lookup, a counter and accept. nft lists it as ip saddr . ip
// daddr . meta l4proto . th dport @set counter accept. The lookup names no
// set yet: writeLists gives each chain's copy its own.
func setLookupExprs(iface string, dir ifaceDir, family addrFamily, shape setShape) []expr.Any {
	nfproto := byte(unix.NFPROTO_IPV4)
	srcOffset, dstOffset, length := uint32(12), uint32(16), uint32(4)
	if family == familyIPv6 {
		nfproto = unix.NFPROTO_IPV6
		srcOffset, dstOffset, length = 8, 24, 16
	}
	// words is the address length in 4-byte registers.
	words := length / 4

	exprs := ifaceMatchExprs(iface, dir)
	exprs = append(exprs, nfprotoExprs(nfproto)...)
	exprs = append(exprs,
		&expr.Payload{DestRegister: regConcat, Base: expr.PayloadBaseNetworkHeader, Offset: srcOffset, Len: length},
		&expr.Payload{DestRegister: regConcat + words, Base: expr.PayloadBaseNetworkHeader, Offset: dstOffset, Len: length},
	)
	if shape != shapeAddrs {
		exprs = append(exprs, &expr.Meta{Key: expr.MetaKeyL4PROTO, Register: regConcat + 2*words})
	}
	if shape == shapePort {
		exprs = append(exprs, &expr.Payload{DestRegister: regConcat + 2*words + 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2})
	}
	return append(exprs,
		&expr.Lookup{SourceRegister: regConcat},
		&expr.Counter{},
		&expr.Verdict{Kind: expr.VerdictAccept},
	)
}

// elementChunks cuts elems into chunks of at most setElemsPerMessage, one
// netlink message each.
func elementChunks(elems []nftables.SetElement) [][]nftables.SetElement {
	return slices.Collect(slices.Chunk(elems, setElemsPerMessage))
}

// chainEntry is one rule of a list: its expressions, for a set rule the set
// its lookup reads, which set is nil for every other rule, and whether it is
// a transit rule, which writeLists marks with transitComment.
type chainEntry struct {
	exprs   []expr.Any
	set     *ruleSet
	transit bool
}

// transitComment is the rule comment of every transit rule chainRuleExprs
// builds. nft lists it as comment "plexd transit", and sumDropCounters
// leaves the rules that carry it out of the drop counts.
const transitComment = "plexd transit"

// transitTag returns transitComment as a rule's user data carries it: one
// comment TLV in the encoding of libnftnl, as nft writes a rule comment.
func transitTag() []byte {
	return userdata.AppendString(nil, userdata.TypeComment, transitComment)
}

// isTransitRule reports whether rule's user data is tag, the transitTag a
// transit rule carries.
func isTransitRule(rule *nftables.Rule, tag []byte) bool {
	return bytes.Equal(rule.UserData, tag)
}

// entryUserData returns the user data writeLists gives the rule of entry:
// transitTag for a transit rule, nil, which adds no user data attribute, for
// every other one.
func entryUserData(entry chainEntry) []byte {
	if entry.transit {
		return transitTag()
	}
	return nil
}

// icmpTypeRedirect is ICMP_REDIRECT, the ICMP type of a redirect.
const icmpTypeRedirect = 5

// chainRuleExprs translates segments into the list ApplyRules writes into the
// base chain hook selects, with every interface match reading the interface
// that chain matches (chainHook.dir). transit holds the transit mode of each
// interface SetTransit set; a nil transit, and an interface at TransitUnset,
// add nothing, so the list is the one of a plexd before Areas.
//
// The transit interfaces of a list are those whose mode gives the list a
// transit rule: in the forward list every interface at TransitForward or
// TransitBlock, in the output list every interface at TransitForward, and in
// the input list none. A list is guarded when the segments name at least one
// interface and none has an empty one. A guarded list starts with the guard
// (guardExprs), which names every interface of the segments in order of
// first appearance, then every transit interface of the list that no
// segment names, in sorted order, so the transit rule behind the guard sees
// the packets of its interface. When the guard names exactly one interface,
// every other rule of the list is built without an interface match
// (dirNone); with two or more each keeps the match of its rule or run. An
// unguarded list has no guard, and every rule carries the interface match of
// its rule or run, which is none for an empty one. Whether a list is guarded
// does not decide whether it holds sets.
//
// Directly behind the guard, or first in an unguarded list, come the transit
// rules, one per transit interface of the list in sorted order, each naming
// its interface whatever the guard named (transitExprs). In the forward list
// TransitForward gives meta nfproto ipv4 iifname "<if>" oifname "<if>"
// counter accept, and TransitBlock iifname "<if>" oifname "<if>" counter
// drop; in the output list TransitForward gives oifname "<if>" icmp type
// redirect counter drop. They stand in front of the connection tracking
// pairs: the related rule would pass a redirect, which conntrack counts as
// an error about the forwarded flow, and the reply rule would pass the
// replies of a flow forwarded before a TransitBlock.
//
// The list goes on, for every interface of the segments, once per interface
// in order of first appearance, with its two connection tracking rules. In
// the input list its round-trip probe rule follows them, and in the output
// list its foreign-source rule, its relay probe rule and its round-trip
// probe rule; the forward list holds the pair alone. Then come the entries of
// the segments (segmentEntries).
func chainRuleExprs(segments []segment, hook chainHook, transit map[string]TransitMode) ([]chainEntry, error) {
	var ifaces []string
	seen := make(map[string]bool)
	guarded := len(segments) > 0
	for _, s := range segments {
		if s.iface == "" {
			guarded = false
		}
		if !seen[s.iface] {
			seen[s.iface] = true
			ifaces = append(ifaces, s.iface)
		}
	}
	transitIfaces := transitInterfaces(transit, hook)

	dir := hook.dir()
	var list []chainEntry
	if guarded {
		guardIfaces := slices.Clone(ifaces)
		for _, iface := range transitIfaces {
			if !seen[iface] {
				guardIfaces = append(guardIfaces, iface)
			}
		}
		list = append(list, chainEntry{exprs: guardExprs(guardIfaces, dir)})
		if len(guardIfaces) == 1 {
			dir = dirNone
		}
	}
	for _, iface := range transitIfaces {
		list = append(list, chainEntry{exprs: transitExprs(iface, transit[iface], hook), transit: true})
	}

	for _, iface := range ifaces {
		for _, exprs := range connTrackExprs(iface, dir) {
			list = append(list, chainEntry{exprs: exprs})
		}
		var exempt []FirewallRule
		switch hook {
		case hookInput:
			exempt = []FirewallRule{rttProbeRule(iface)}
		case hookOutput:
			list = append(list, chainEntry{exprs: foreignSourceExprs(iface, dir)})
			exempt = []FirewallRule{relayProbeRule(iface), rttProbeRule(iface)}
		}
		for _, rule := range exempt {
			exprs, err := buildRuleExprs(rule, dir)
			if err != nil {
				return nil, fmt.Errorf("policy: nftables: apply rules: build expressions: %w", err)
			}
			list = append(list, chainEntry{exprs: exprs})
		}
	}

	entries, err := segmentEntries(segments, dir)
	if err != nil {
		return nil, fmt.Errorf("policy: nftables: apply rules: %w", err)
	}
	return append(list, entries...), nil
}

// segmentEntries builds the entries of segments in the order given: per
// segment either the rule, with the log rule of a rule that carries a LogTag
// directly in front of it, or the set rules of the run, one per set. dir
// selects the interface their interface matches read. Its errors carry no
// prefix, so each caller adds its own.
func segmentEntries(segments []segment, dir ifaceDir) ([]chainEntry, error) {
	var list []chainEntry
	for _, s := range segments {
		if s.sets != nil {
			for i := range s.sets {
				set := &s.sets[i]
				list = append(list, chainEntry{exprs: setLookupExprs(s.iface, dir, set.family, set.shape), set: set})
			}
			continue
		}
		if s.rule.LogTag != "" {
			logExprs, err := logRuleExprs(s.rule, dir)
			if err != nil {
				return nil, fmt.Errorf("build expressions: %w", err)
			}
			list = append(list, chainEntry{exprs: logExprs})
		}
		exprs, err := buildRuleExprs(s.rule, dir)
		if err != nil {
			return nil, fmt.Errorf("build expressions: %w", err)
		}
		list = append(list, chainEntry{exprs: exprs})
	}
	return list, nil
}

// guardExprs builds the guard that opens a list whose rules all name an
// interface: meta iifname (dirIn) or oifname (dirOut) != each of ifaces,
// then accept. A packet on any other interface leaves the chain at the
// guard, so the interface is tested once per packet instead of once per
// rule. An accept in a base chain ends that chain only, exactly as falling
// off its end under policy accept does, so the verdict of every packet is
// unchanged: none of the rules behind the guard matches a packet on another
// interface. The guard carries no counter, so traffic that leaves at it
// writes nothing.
func guardExprs(ifaces []string, dir ifaceDir) []expr.Any {
	key := expr.MetaKeyIIFNAME
	if dir == dirOut {
		key = expr.MetaKeyOIFNAME
	}
	exprs := []expr.Any{&expr.Meta{Key: key, Register: 1}}
	for _, iface := range ifaces {
		exprs = append(exprs, &expr.Cmp{
			Op:       expr.CmpOpNeq,
			Register: 1,
			Data:     ifaceNameBytes(iface),
		})
	}
	return append(exprs, &expr.Verdict{Kind: expr.VerdictAccept})
}

// transitInterfaces returns, in sorted order, the interfaces of transit
// whose mode gives the list hook selects a transit rule (transitExprs):
// those at TransitForward or TransitBlock for the forward list, those at
// TransitForward for the output list, none for the input list. An empty
// name names no interface and gets no rule, which would otherwise match
// every interface.
func transitInterfaces(transit map[string]TransitMode, hook chainHook) []string {
	var ifaces []string
	for iface, mode := range transit {
		if iface == "" {
			continue
		}
		switch {
		case hook == hookForward && (mode == TransitForward || mode == TransitBlock),
			hook == hookOutput && mode == TransitForward:
			ifaces = append(ifaces, iface)
		}
	}
	slices.Sort(ifaces)
	return ifaces
}

// transitExprs builds the transit rule of iface at mode for the list hook
// selects, or returns nil when that list holds none for the mode
// (transitInterfaces). Every rule names iface itself, also behind a guard
// that names iface alone, and ends in a counter and a verdict:
//
//   - forward list, TransitForward: meta nfproto ipv4 iifname "<iface>"
//     oifname "<iface>" counter accept. A border Node forwards between its
//     peers with the source unchanged and ahead of its compiled rules; the
//     mesh is IPv4.
//   - forward list, TransitBlock: iifname "<iface>" oifname "<iface>"
//     counter drop, for both families. A Node that applies Areas and is no
//     acting border Node forwards nothing between peers.
//   - output list, TransitForward: oifname "<iface>" icmp type redirect
//     counter drop, encoded as nft encodes icmp type in an inet table: meta
//     nfproto ipv4, meta l4proto icmp, and the byte at offset 0 of the
//     transport header. The kernel sends a redirect to both ends of a flow
//     that arrives on an interface and leaves through it while send_redirects
//     is 1 on all or on the interface, and the host's all is not plexd's to
//     change.
func transitExprs(iface string, mode TransitMode, hook chainHook) []expr.Any {
	both := append(ifaceMatchExprs(iface, dirIn), ifaceMatchExprs(iface, dirOut)...)
	switch {
	case hook == hookForward && mode == TransitForward:
		exprs := append(nfprotoExprs(unix.NFPROTO_IPV4), both...)
		return append(exprs, &expr.Counter{}, &expr.Verdict{Kind: expr.VerdictAccept})
	case hook == hookForward && mode == TransitBlock:
		return append(both, &expr.Counter{}, &expr.Verdict{Kind: expr.VerdictDrop})
	case hook == hookOutput && mode == TransitForward:
		exprs := append(ifaceMatchExprs(iface, dirOut), nfprotoExprs(unix.NFPROTO_IPV4)...)
		return append(exprs,
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_ICMP}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{icmpTypeRedirect}},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictDrop},
		)
	}
	return nil
}

// logRuleExprs builds the log rule of a rule that carries a LogTag: the
// rule's match expressions, a match on the conntrack state new, and a log
// expression that hands the packet to NFLOG group nflogGroup with the tag as
// its prefix. It has no verdict, so evaluation goes on to the rule's own
// accept, which follows it. The state match logs a connection's first packet;
// the later packets of a flow nothing has answered yet are new as well.
func logRuleExprs(rule FirewallRule, dir ifaceDir) ([]expr.Any, error) {
	exprs, err := buildRuleExprs(rule, dir)
	if err != nil {
		return nil, err
	}
	// buildRuleExprs ends every rule with a counter and a verdict, which the
	// log rule leaves out.
	matches := len(exprs) - 2
	exprs = append(exprs[:matches:matches], ctStateExprs(expr.CtStateBitNEW)...)
	return append(exprs, &expr.Log{
		Key:   1<<unix.NFTA_LOG_GROUP | 1<<unix.NFTA_LOG_PREFIX,
		Group: nflogGroup,
		Data:  []byte(rule.LogTag),
	}), nil
}

// foreignSourceExprs builds the rule that lets a packet leave iface without
// meeting the policy rules when its source is not an address of iface:
// oifname "<iface>" fib saddr . oif type != local counter accept. fib asks
// the routing table for the type of the source address on the outgoing
// interface, which is local only for an address assigned to that interface,
// so the node's mesh address is filtered and eth0's, a Pod's or a container's
// is not. dir is dirOut, or dirNone behind a guard that tested iface already.
// The scope DECISION is at ApplyRules.
func foreignSourceExprs(iface string, dir ifaceDir) []expr.Any {
	return append(ifaceMatchExprs(iface, dir),
		&expr.Fib{Register: 1, ResultADDRTYPE: true, FlagSADDR: true, FlagOIF: true},
		&expr.Cmp{
			Op:       expr.CmpOpNeq,
			Register: 1,
			Data:     binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL),
		},
		&expr.Counter{},
		&expr.Verdict{Kind: expr.VerdictAccept},
	)
}

// relayProbeRule returns the rule that lets the node send plexd's relay
// liveness probe out of iface ahead of the policy rules. It names no address,
// so it matches IPv4 and IPv6. The exemption's DECISION is at RelayProbePort.
func relayProbeRule(iface string) FirewallRule {
	return FirewallRule{Interface: iface, Protocol: "udp", Port: RelayProbePort, Action: "allow"}
}

// rttProbeRule returns the rule that passes plexd's round-trip probe on iface
// ahead of the policy rules. The input list holds it for what arrives for the
// node and the output list for what the node sends; the forward list does not
// hold it. It names no address, so it matches IPv4 and IPv6. The exemption's
// DECISION is at RTTProbePort.
func rttProbeRule(iface string) FirewallRule {
	return FirewallRule{Interface: iface, Protocol: "udp", Port: RTTProbePort, Action: "allow"}
}

// ifaceMatchExprs matches the name of the interface dir selects, the input
// interface for dirIn and the output interface for dirOut. It returns nil for
// an empty name, which matches every interface, and for dirNone.
func ifaceMatchExprs(iface string, dir ifaceDir) []expr.Any {
	if iface == "" || dir == dirNone {
		return nil
	}
	key := expr.MetaKeyIIFNAME
	if dir == dirOut {
		key = expr.MetaKeyOIFNAME
	}
	return []expr.Any{
		&expr.Meta{Key: key, Register: 1},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     ifaceNameBytes(iface),
		},
	}
}

// connTrackExprs builds the two rules that open every chain for an interface:
// packets on iface in the reply direction of an established connection, and
// packets related to a tracked connection. dir selects whether iface is the
// interface a packet arrives on or the one it leaves through. The second rule
// passes the ICMP errors about a tracked connection in either direction, such
// as a "fragmentation needed" for a flow the node or a host behind it opened.
// The reply-direction DECISION is at ApplyRules.
func connTrackExprs(iface string, dir ifaceDir) [][]expr.Any {
	established := ifaceMatchExprs(iface, dir)
	established = append(established, ctStateExprs(expr.CtStateBitESTABLISHED)...)
	established = append(established,
		&expr.Ct{Register: 1, Key: expr.CtKeyDIRECTION},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     []byte{ctDirectionReply},
		},
		&expr.Counter{},
		&expr.Verdict{Kind: expr.VerdictAccept},
	)

	related := ifaceMatchExprs(iface, dir)
	related = append(related, ctStateExprs(expr.CtStateBitRELATED)...)
	related = append(related,
		&expr.Counter{},
		&expr.Verdict{Kind: expr.VerdictAccept},
	)

	return [][]expr.Any{established, related}
}

// ctStateExprs matches packets whose conntrack state has the given bit set.
// The kernel loads the state as a host-order 32-bit value.
func ctStateExprs(bit uint32) []expr.Any {
	return []expr.Any{
		&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            4,
			Mask:           binaryutil.NativeEndian.PutUint32(bit),
			Xor:            binaryutil.NativeEndian.PutUint32(0),
		},
		&expr.Cmp{
			Op:       expr.CmpOpNeq,
			Register: 1,
			Data:     []byte{0, 0, 0, 0},
		},
	}
}

// buildRuleExprs converts a FirewallRule into nftables match expressions and a
// verdict. Its interface match reads the interface dir selects.
//
// The inet table sees IPv4 and IPv6 packets alike, so a rule that names an
// address family matches it with meta nfproto before it reads an address out
// of the network header, whose layout the family decides. A rule without
// addresses, the default deny, matches both families.
func buildRuleExprs(rule FirewallRule, dir ifaceDir) ([]expr.Any, error) {
	exprs := ifaceMatchExprs(rule.Interface, dir)

	fam, err := rule.family()
	if err != nil {
		return nil, err
	}
	switch fam {
	case familyIPv4:
		exprs = append(exprs, nfprotoExprs(unix.NFPROTO_IPV4)...)
	case familyIPv6:
		exprs = append(exprs, nfprotoExprs(unix.NFPROTO_IPV6)...)
	}

	src, srcOK, err := parseRuleAddr(rule.SrcIP)
	if err != nil {
		return nil, fmt.Errorf("source IP: %w", err)
	}
	if srcOK {
		exprs = append(exprs, buildIPMatchExprs(src, true)...)
	}

	dst, dstOK, err := parseRuleAddr(rule.DstIP)
	if err != nil {
		return nil, fmt.Errorf("destination IP: %w", err)
	}
	if dstOK {
		exprs = append(exprs, buildIPMatchExprs(dst, false)...)
	}

	// Match protocol if specified.
	if rule.Protocol != "" {
		proto, err := protocolNumber(rule.Protocol, fam)
		if err != nil {
			return nil, err
		}
		exprs = append(exprs,
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     []byte{proto},
			},
		)
	}

	// Match the source port if specified: udp sport or tcp sport, the first
	// two bytes of either header.
	if rule.SrcPort > 0 {
		exprs = append(exprs,
			&expr.Payload{
				DestRegister: 1,
				Base:         expr.PayloadBaseTransportHeader,
				Offset:       0, // TCP/UDP source port offset
				Len:          2,
			},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     portBytes(uint16(rule.SrcPort)),
			},
		)
	}

	// Match destination port if specified.
	if rule.Port > 0 {
		exprs = append(exprs, &expr.Payload{
			DestRegister: 1,
			Base:         expr.PayloadBaseTransportHeader,
			Offset:       2, // TCP/UDP destination port offset
			Len:          2,
		})
		if rule.PortTo > rule.Port {
			// Inclusive range match: Port <= dport <= PortTo.
			exprs = append(exprs,
				&expr.Cmp{
					Op:       expr.CmpOpGte,
					Register: 1,
					Data:     portBytes(uint16(rule.Port)),
				},
				&expr.Cmp{
					Op:       expr.CmpOpLte,
					Register: 1,
					Data:     portBytes(uint16(rule.PortTo)),
				},
			)
		} else {
			exprs = append(exprs, &expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     portBytes(uint16(rule.Port)),
			})
		}
	}

	// Append counter for observability.
	exprs = append(exprs, &expr.Counter{})

	// Append verdict.
	switch rule.Action {
	case "allow":
		exprs = append(exprs, &expr.Verdict{Kind: expr.VerdictAccept})
	case "deny":
		exprs = append(exprs, &expr.Verdict{Kind: expr.VerdictDrop})
	default:
		return nil, fmt.Errorf("unsupported action %q", rule.Action)
	}

	return exprs, nil
}

// nfprotoExprs matches packets of one address family (NFPROTO_IPV4 or
// NFPROTO_IPV6).
func nfprotoExprs(family byte) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     []byte{family},
		},
	}
}

// buildIPMatchExprs creates payload + cmp expressions that match the source
// (source true) or destination address of a packet against prefix. The
// address sits at offset 12 (source) or 16 (destination) of an IPv4 header,
// 4 bytes long, and at offset 8 or 24 of an IPv6 header, 16 bytes long. A
// full-length prefix is compared exactly, a shorter one through a bitwise
// mask. A zero-length prefix is every address of its family and yields no
// expressions: the caller's meta nfproto match is all it needs.
func buildIPMatchExprs(prefix netip.Prefix, source bool) []expr.Any {
	if prefix.Bits() == 0 {
		return nil
	}

	addr := prefix.Masked().Addr()
	var offset uint32
	switch {
	case addr.Is4() && source:
		offset = 12
	case addr.Is4():
		offset = 16
	case source:
		offset = 8
	default:
		offset = 24
	}
	data := addr.AsSlice()
	length := uint32(len(data))

	payload := &expr.Payload{
		DestRegister: 1,
		Base:         expr.PayloadBaseNetworkHeader,
		Offset:       offset,
		Len:          length,
	}

	// Exact match for a full-length prefix.
	if prefix.Bits() == addr.BitLen() {
		return []expr.Any{
			payload,
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     data,
			},
		}
	}

	// Subnet match: payload → bitwise(mask) → cmp(network address).
	return []expr.Any{
		payload,
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            length,
			Mask:           []byte(net.CIDRMask(prefix.Bits(), addr.BitLen())),
			Xor:            make([]byte, length),
		},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     data,
		},
	}
}

// protocolNumber maps a protocol string to its IP protocol number. icmp is
// ICMP under IPv4 and ICMPv6 under IPv6; a rule without addresses names
// neither, which Validate refuses before a rule gets here.
func protocolNumber(proto string, fam addrFamily) (byte, error) {
	switch proto {
	case "tcp":
		return unix.IPPROTO_TCP, nil
	case "udp":
		return unix.IPPROTO_UDP, nil
	case "icmp":
		switch fam {
		case familyIPv4:
			return unix.IPPROTO_ICMP, nil
		case familyIPv6:
			return unix.IPPROTO_ICMPV6, nil
		}
		return 0, errors.New("protocol icmp needs an address to choose between ICMP and ICMPv6")
	default:
		return 0, fmt.Errorf("unsupported protocol %q", proto)
	}
}

// portBytes encodes a port number as 2 big-endian bytes for nftables matching.
func portBytes(port uint16) []byte {
	return []byte{byte(port >> 8), byte(port)}
}

// ifaceNameBytes returns the interface name as a null-terminated byte slice
// for nftables expression matching. The name is padded to 16 bytes (IFNAMSIZ).
func ifaceNameBytes(name string) []byte {
	buf := make([]byte, 16)
	copy(buf, name)
	// Null terminator is already present since make() zero-initializes.
	return buf[:len(name)+1]
}
