//go:build linux

package policy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// deviceTableName is the inet table that holds the device rules. It is a
// table of its own because DropCounts reads the policy table alone, so it
// keeps counting what the policy dropped, and because a chain named after a
// provider's interface cannot clash there with the configured chain name.
const deviceTableName = "plexd-devices"

// maxIfaceNameLen is the length of the longest interface name Linux allows.
// ifaceNameBytes panics on a longer one.
const maxIfaceNameLen = unix.IFNAMSIZ - 1

// Compile-time check that NftablesController implements DeviceFirewall.
var _ DeviceFirewall = (*NftablesController)(nil)

// deviceChainNames derives the names of the three base chains that hold the
// device rules of iface.
func deviceChainNames(iface string) (forward, prerouting, output string) {
	return iface + "-forward", iface + "-prerouting", iface + "-output"
}

// deviceChains returns the three base chains of iface in table, for adding to
// a batch. The prerouting chain sits at priority mangle: behind conntrack,
// whose state its rules read, and ahead of the destination NAT, after which a
// packet no longer shows the address and the port the device dialed.
func deviceChains(table *nftables.Table, iface string) (forward, prerouting, output *nftables.Chain) {
	forwardName, preroutingName, outputName := deviceChainNames(iface)
	policy := nftables.ChainPolicyAccept
	forward = &nftables.Chain{
		Name:     forwardName,
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookForward,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &policy,
	}
	prerouting = &nftables.Chain{
		Name:     preroutingName,
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: nftables.ChainPriorityMangle,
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
	return forward, prerouting, output
}

// ApplyDeviceRules replaces the rules for what the devices behind
// rs.Interface send into the mesh. It implements DeviceFirewall. The rules
// live in the table inet plexd-devices, in three base chains per interface
// (deviceLists), which one batch writes, so they change together or not at
// all. The chains of other interfaces stay as they are. While a batch takes
// effect the kernel drops packets that only a rule set allows, for up to 16 ms
// with 3000 rules as measured on Linux 6.8. Nothing that is refused passes
// meanwhile.
//
// The forward chain judges what a device sends through the bridge into the
// mesh, and the prerouting chain what it sends to the bridge's own mesh
// address, for a service of the bridge or for a port a container runtime
// publishes there. Both hold the same rules and drop what none of them allows.
// What a device sends anywhere else is not judged: to the bridge's address on
// rs.Interface, to another address of the bridge, or through the bridge to a
// host outside the mesh.
//
// Without a rule only the reply direction of a tracked connection passes, and
// what is related to one, for the reason given at ApplyRules: a revoked rule
// cuts an open connection at the device's next packet, and a device still
// answers what a mesh node or the bridge opened. An ICMP error is related to
// the flow it quotes, whoever sends it. So a device without a rule can send one
// about a flow of another device or of the bridge, and the path MTU of that flow
// may fall. The chains hold no probe exemption, because a device is no mesh
// peer. Whatever arrives on rs.Interface comes from one of its devices, so no
// rule names rs.Sources.
//
// DECISION: the prerouting chain finds the bridge's mesh address by the mesh
// prefix and the type the routing table gives an address, and does not name
// it. A mesh address that moves within the prefix is judged by the rules
// already in the kernel.
//
// DECISION: a device must not revive a connection whose rule was revoked. One
// RST ends the connection's conntrack entry, and the prerouting chain, which
// runs behind conntrack, drops the RST, so the service never sees it. The
// service's next segment would then open a new entry with the service as the
// side that started it, and the device's segments would pass as its replies,
// as measured on Linux 6.8. Two chains therefore drop such a segment
// (strayTCPDropExprs): the output chain when a service of the bridge sends it
// from the mesh address, and the forward chain when it comes from another
// network behind the bridge, as from the container that serves a published
// port. What comes from the mesh needs no such rule: the source rewrite gave
// the device's packets the mesh address, a mesh node answers to that address,
// and without the entry nothing leads its segments on to the device.
//
// A connection that outlives its entry pays for that. It goes on only once the
// device sends a segment that opens a new one. By default an entry lasts five
// idle days, but 60 seconds once the device closed its sending side. A service
// that answers later than that loses its answer, unless one side sent
// keepalives meanwhile, or the answer leaves in one segment with the service's
// FIN and the device dialed no published port, whose translation goes with the
// entry. A rule that allows the connection does not let the answer through,
// because the entry the answer opens would outlive the rule. The forward chain
// cannot tell the host a published port leads to from any other host behind the
// bridge, so a device's connection to such a host pays as well, although no
// rule judges it. It stalls where only the host's segments pass the bridge,
// because then none of them has an entry.
//
// A UDP datagram does not show whether it starts a flow, so one a service sends
// on its own after the flow's entry is gone still opens the way for the
// device's answers. The same holds for SCTP and for a protocol conntrack tracks
// without ports or states, such as GRE and ESP, which only a rule for every
// protocol allows.
//
// DECISION: a fresh rule set ends the flows toward rs.Sources that may be such a
// connection. The two chains drop a stray segment only while they stand. While
// plexd restarts, while the provider is down and before its first rules, a
// segment the service sends on a revoked connection opens an entry, and the
// device's segments would pass as its replies once the rules stand, as measured
// on Linux 6.8. Such a flow comes from an address of this host in rs.MeshPrefix,
// or its source is translated, as a container runtime does it for the container
// behind a published port. The entries are deleted after the write, so no new
// one appears in between. A connection a rule allows goes on with the device's
// next segment. One that was opened toward a device from such an address looks
// the same and ends too. So does one of another network on this host with the
// same addresses, in whatever conntrack zone: leaving a zone out would leave the
// way back open where the host's own rules track the provider's traffic there.
// One to this host's own address in rs.Sources leads to no device and goes on. A
// vendor provider has no address pool to tell its users by, so for them this
// stays open. Deleting entries needs the kernel module nf_conntrack_netlink.
// Without it the rules stand all the same and a line says what may go on: an
// error would keep the provider down for good on such a host.
//
// prepareLogging and the rule sets work as in ApplyRules: a kernel that
// refuses the sets gets the rules as a list, and listOnly then holds for both
// kinds of rules. An interface name that is empty or longer than
// maxIfaceNameLen, a missing mesh prefix and an invalid rule return an error
// before any netlink call. A guard with an empty name would accept every
// packet.
func (c *NftablesController) ApplyDeviceRules(rs DeviceRuleset) error {
	if err := c.applyDeviceRules(rs); err != nil {
		return fmt.Errorf("policy: nftables: apply device rules: %w", err)
	}
	return nil
}

// applyDeviceRules does the work of ApplyDeviceRules, which adds the prefix to
// its errors.
func (c *NftablesController) applyDeviceRules(rs DeviceRuleset) error {
	for _, name := range []string{rs.Interface, rs.MeshInterface} {
		if name == "" || len(name) > maxIfaceNameLen {
			return fmt.Errorf("interface name %q is empty or longer than %d bytes", name, maxIfaceNameLen)
		}
	}
	if !rs.MeshPrefix.IsValid() {
		return errors.New("no mesh prefix")
	}
	// segmentRules validates the rules too, but its errors carry the prefix
	// of ApplyRules.
	for i := range rs.Rules {
		if err := rs.Rules[i].Validate(); err != nil {
			return err
		}
	}
	rules := c.prepareLogging(rs.Rules)
	build := func(sets bool) ([3][]chainEntry, bool, error) { return deviceLists(rs, rules, sets) }
	if err := c.writeBuilt(build, c.writeDevice, "interface", rs.Interface); err != nil {
		return err
	}

	if rs.Fresh && rs.Sources.IsValid() {
		ended, err := c.endFlows(rs.MeshPrefix, rs.Sources)
		if err != nil {
			c.logger.Warn(flowsNotEnded,
				"component", "policy",
				"interface", rs.Interface,
				"error", err,
			)
		}
		c.logger.Debug("nftables: flows toward devices ended",
			"component", "policy",
			"interface", rs.Interface,
			"count", ended,
		)
	}

	c.logger.Debug("nftables device rules applied",
		"component", "policy",
		"interface", rs.Interface,
		"count", len(rules),
	)
	return nil
}

// flowsNotEnded is the line logged when the flows a fresh rule set has to end
// could not be.
const flowsNotEnded = "nftables: flows toward devices not ended, a device may go on with a connection whose rule was revoked"

// endDeviceFlows deletes the conntrack entry of every flow that flowsToDevices
// matches on this host, and returns their number. The DECISION on ending them
// is at ApplyDeviceRules. The library holds the whole table meanwhile: about
// 100 MB for 200,000 flows, as measured.
func endDeviceFlows(mesh, sources netip.Prefix) (uint, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return 0, fmt.Errorf("list addresses: %w", err)
	}
	flows := flowsToDevices{mesh: mesh, sources: sources}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			flows.own = append(flows.own, p.Addr().Unmap())
		}
	}
	return netlink.ConntrackDeleteFilters(netlink.ConntrackTable, unix.AF_INET, flows)
}

// flowsToDevices matches the flows toward an address in sources that is none of
// own, the addresses of the host, when they come from one of own in mesh or
// their source is translated: their replies then go to another address than the
// one they come from.
type flowsToDevices struct {
	own           []netip.Addr
	mesh, sources netip.Prefix
}

// MatchConntrackFlow implements netlink.CustomConntrackFilter.
func (f flowsToDevices) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	src, _ := netip.AddrFromSlice(flow.Forward.SrcIP)
	dst, _ := netip.AddrFromSlice(flow.Forward.DstIP)
	src, dst = src.Unmap(), dst.Unmap()
	return f.sources.Contains(dst) && !slices.Contains(f.own, dst) &&
		(f.mesh.Contains(src) && slices.Contains(f.own, src) || !flow.Reverse.DstIP.Equal(flow.Forward.SrcIP))
}

// deviceLists builds the forward, the prerouting and the output list of rs, in
// that order, and reports whether they hold a set. rules are the rules of rs
// as prepareLogging returned them, and sets is false once the kernel refused
// the sets.
//
// Each list has guards, which accept every packet the chain does not judge and
// carry no counter. For the interface wg-ua-a0a0a0e1, the mesh interface plexd0
// and the mesh prefix 10.42.0.0/16 nft lists what the forward list opens with
// as follows, the first rule on one line:
//
//	oifname "wg-ua-a0a0a0e1" iifname != "wg-ua-a0a0a0e1" iifname != "plexd0"
//	    meta nfproto ipv4 ct state new tcp flags & (syn | ack) != syn counter drop
//	iifname != "wg-ua-a0a0a0e1" accept
//	oifname != "plexd0" accept
//
// the guards of the prerouting list as
//
//	iifname != "wg-ua-a0a0a0e1" accept
//	meta nfproto != ipv4 accept
//	ip daddr != 10.42.0.0/16 accept
//	fib daddr type != local accept
//	fib daddr . iif type local accept
//
// and the whole output list as
//
//	oifname != "wg-ua-a0a0a0e1" accept
//	meta nfproto != ipv4 accept
//	ip saddr != 10.42.0.0/16 accept
//	fib saddr . oif type local accept
//	ct state new tcp flags & (syn | ack) != syn counter drop
//
// The two drops of stray segments have their DECISION at ApplyDeviceRules. The
// one of the forward list leaves out what one device sends to another, and the
// address family the mesh prefix is not of: the translation of a published port
// keeps the family, and the prerouting list judges no packet of the other one.
//
// The two lines on the interface's own address, fib daddr . iif and fib saddr
// . oif, matter where the mesh prefix covers that address: Tailscale and
// NetBird assign from 100.64.0.0/10, which a mesh prefix may lie in, and what
// a vendor's users send to the bridge's address in their own network does not
// enter the mesh.
//
// Behind their guards the forward and the prerouting list hold the same
// entries: the two connection tracking rules, the segments of rules as the
// policy chains hold them, and a drop with a counter. The guards tested the
// interface, so none of these names one.
func deviceLists(rs DeviceRuleset, rules []FirewallRule, sets bool) (lists [3][]chainEntry, held bool, err error) {
	segments, err := segmentRules(rules, sets)
	if err != nil {
		return lists, false, err
	}
	entries, err := segmentEntries(segments, dirNone)
	if err != nil {
		return lists, false, err
	}
	judged := append(plainEntries(connTrackExprs("", dirNone)), entries...)
	judged = append(judged, chainEntry{exprs: []expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictDrop}}})

	// Ahead of the guards, because these segments arrive on neither interface.
	stray := append(ifaceMatchExprs(rs.Interface, dirOut),
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: ifaceNameBytes(rs.Interface)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: ifaceNameBytes(rs.MeshInterface)},
	)
	stray = append(stray, nfprotoExprs(prefixFamily(rs.MeshPrefix))...)
	forward := [][]expr.Any{
		append(stray, strayTCPDropExprs()...),
		guardExprs([]string{rs.Interface}, dirIn),
		guardExprs([]string{rs.MeshInterface}, dirOut),
	}
	prerouting := [][]expr.Any{guardExprs([]string{rs.Interface}, dirIn)}
	prerouting = append(prerouting, meshPrefixGuards(rs.MeshPrefix, false)...)
	prerouting = append(prerouting,
		addrTypeGuard(expr.Fib{FlagDADDR: true}, expr.CmpOpNeq),
		addrTypeGuard(expr.Fib{FlagDADDR: true, FlagIIF: true}, expr.CmpOpEq),
	)
	output := [][]expr.Any{guardExprs([]string{rs.Interface}, dirOut)}
	output = append(output, meshPrefixGuards(rs.MeshPrefix, true)...)
	output = append(output,
		addrTypeGuard(expr.Fib{FlagSADDR: true, FlagOIF: true}, expr.CmpOpEq),
		strayTCPDropExprs(),
	)

	lists = [3][]chainEntry{
		append(plainEntries(forward), judged...),
		append(plainEntries(prerouting), judged...),
		plainEntries(output),
	}
	return lists, slices.ContainsFunc(segments, func(s segment) bool { return s.sets != nil }), nil
}

// plainEntries returns the entries of rules that read no set.
func plainEntries(rules [][]expr.Any) []chainEntry {
	entries := make([]chainEntry, len(rules))
	for i, exprs := range rules {
		entries[i].exprs = exprs
	}
	return entries
}

// meshPrefixGuards builds the guards that accept a packet whose source (source
// true) or destination address is not in mesh: one for the other address
// family, and one for every other address of the family of mesh. A zero-length
// prefix is every address of its family and needs only the first.
func meshPrefixGuards(mesh netip.Prefix, source bool) [][]expr.Any {
	family := prefixFamily(mesh)
	accept := &expr.Verdict{Kind: expr.VerdictAccept}
	guards := [][]expr.Any{{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{family}},
		accept,
	}}
	match := buildIPMatchExprs(mesh, source)
	if len(match) == 0 {
		return guards
	}
	// The match ends in the comparison with the network address, which the
	// guard turns around.
	match[len(match)-1].(*expr.Cmp).Op = expr.CmpOpNeq
	return append(guards, append(append(nfprotoExprs(family), match...), accept))
}

// prefixFamily returns the address family of p, NFPROTO_IPV4 or NFPROTO_IPV6.
func prefixFamily(p netip.Prefix) byte {
	if p.Addr().Is4() {
		return unix.NFPROTO_IPV4
	}
	return unix.NFPROTO_IPV6
}

// addrTypeGuard builds the guard that accepts a packet when the address and
// the interface fib selects have the type local in the routing table
// (expr.CmpOpEq), or any other type (expr.CmpOpNeq). With an interface the
// type is local only for an address assigned to that interface.
func addrTypeGuard(fib expr.Fib, op expr.CmpOp) []expr.Any {
	fib.Register, fib.ResultADDRTYPE = 1, true
	return []expr.Any{
		&fib,
		&expr.Cmp{Op: op, Register: 1, Data: binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL)},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}

// strayTCPDropExprs builds the rule that drops a TCP segment conntrack would
// open an entry for although it is no SYN: ct state new tcp flags & (syn | ack)
// != syn counter drop. Such a segment has an ACK and none of SYN, FIN and RST.
// A FIN or an RST without an entry opens none and passes, also with data. The
// DECISION on the rule is at ApplyDeviceRules.
func strayTCPDropExprs() []expr.Any {
	return append(ctStateExprs(expr.CtStateBitNEW),
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		// The flags are byte 13 of the TCP header. SYN is 0x02, ACK 0x10.
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 13, Len: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{0x12}, Xor: []byte{0x00}},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0x02}},
		&expr.Counter{},
		&expr.Verdict{Kind: expr.VerdictDrop},
	)
}

// writeDeviceChains writes lists, the forward, prerouting and output list in
// that order, into the three base chains of iface in one batch, and adds the
// table inet plexd-devices when it is missing.
func (c *NftablesController) writeDeviceChains(iface string, lists [3][]chainEntry) error {
	conn, err := newListConn(lists[:])
	if err != nil {
		return err
	}
	table := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: deviceTableName})
	forward, prerouting, output := deviceChains(table, iface)
	if err := writeLists(conn, table, []*nftables.Chain{forward, prerouting, output}, lists[:]); err != nil {
		return err
	}
	return conn.Flush()
}

// KeepDeviceRules deletes the chains of every interface that is not in ifaces
// from the table inet plexd-devices, also those a killed process left behind,
// and the table when no chain stays. It implements DeviceFirewall. A table
// that is not there returns nil, so a repeated call succeeds.
func (c *NftablesController) KeepDeviceRules(ifaces []string) error {
	if err := c.keepDeviceRules(ifaces); err != nil {
		return fmt.Errorf("policy: nftables: keep device rules: %w", err)
	}
	return nil
}

// keepDeviceRules does the work of KeepDeviceRules, which adds the prefix to
// its errors. It looks the table up first, because the delete of a missing
// table fails the whole batch.
func (c *NftablesController) keepDeviceRules(ifaces []string) error {
	conn, err := nftables.New()
	if err != nil {
		return err
	}
	tables, err := conn.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return fmt.Errorf("list tables: %w", err)
	}
	i := slices.IndexFunc(tables, func(t *nftables.Table) bool { return t.Name == deviceTableName })
	if i < 0 {
		return nil
	}
	chains, err := conn.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		return fmt.Errorf("list chains: %w", err)
	}
	stale, kept := staleDeviceChains(chains, ifaces)
	if kept == 0 {
		conn.DelTable(tables[i])
	} else {
		for _, ch := range stale {
			conn.DelChain(ch)
		}
	}
	return conn.Flush()
}

// staleDeviceChains returns the chains of the device table that belong to no
// interface in ifaces, and the number of those that do. It skips the chains of
// other tables.
func staleDeviceChains(chains []*nftables.Chain, ifaces []string) (stale []*nftables.Chain, kept int) {
	keep := make(map[string]bool, 3*len(ifaces))
	for _, iface := range ifaces {
		forward, prerouting, output := deviceChainNames(iface)
		keep[forward], keep[prerouting], keep[output] = true, true, true
	}
	for _, ch := range chains {
		switch {
		case ch.Table.Name != deviceTableName:
		case keep[ch.Name]:
			kept++
		default:
			stale = append(stale, ch)
		}
	}
	return stale, kept
}
