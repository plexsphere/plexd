//go:build darwin

package policy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// pfctlPath is absolute because launchd starts the daemon with a minimal
	// environment in which pfctl is not guaranteed to be on the PATH.
	pfctlPath = "/sbin/pfctl"

	// pfAnchor is where plexd's rules live. Apple's /etc/pf.conf evaluates
	// every child of com.apple through its wildcard anchor and nat-anchor
	// lines, so a sub-anchor is reached for filter and nat rules without a
	// change to the main ruleset, which Apple's own services rewrite at will.
	pfAnchor = "com.apple/plexd"

	// pfParentAnchor is the wildcard the main ruleset has to reference for
	// pfAnchor to be evaluated at all. Probe checks it is still there.
	pfParentAnchor = `"com.apple/*"`

	// pfctlTimeout bounds one pfctl invocation.
	pfctlTimeout = 10 * time.Second

	// pfHeader opens the anchor text, so an operator reading the loaded
	// ruleset knows who owns it and that local edits do not survive.
	pfHeader = "# plexd policy anchor. Managed by plexd; edits are overwritten.\n"

	// pfDropLabel is the label every block line of a chain carries, so pfctl
	// -sl reports what the deny lines dropped under one name. DropCounts sums
	// the lines of this label.
	pfDropLabel = "plexd-default-deny"

	// pfMeshRewriteTag is the tag the filter lines of a mesh source rewrite
	// set on what arrives on its source interface, and the tag its nat line
	// matches. pf has no way to match the interface a packet arrived on in a
	// nat rule, so the tag carries that fact to the outgoing interface. On an
	// interface with a device rule set the allow lines of the set carry it.
	pfMeshRewriteTag = "plexd-mesh-rewrite"

	// pfDeviceDenyTag is the tag a device rule set puts on what arrives on its
	// interface and no allow line of the set takes. The deny lines of the set
	// match it where the mesh begins: on the way out of the mesh interface, and
	// on the way in to an address of that interface.
	pfDeviceDenyTag = "plexd-device-deny"

	// The labels of the lines of a device rule set. pfctl's optimizer neither
	// merges nor moves a labelled line, which keeps the numbers render counts.
	// None is pfDropLabel, so DropCounts counts nothing these lines drop.
	pfDeviceLabel      = "plexd-device"
	pfDeviceAllowLabel = "plexd-device-allow"
	pfDeviceDenyLabel  = "plexd-device-deny"

	// pfDeviceKillLimit is how many rules of the old set a new one may lack
	// before one pfctl -k for the pool replaces the one for each rule.
	pfDeviceKillLimit = 64
)

// pfTokenRE finds the reference token pfctl -E prints ("Token : 1397...").
var pfTokenRE = regexp.MustCompile(`Token\s*:\s*([0-9]+)`)

// pfIfaceNameRE is what a name AddMeshSourceRewrite and ApplyDeviceRules take
// looks like: the characters of a kernel interface name, at most 15 of them. A
// vendor client reports the name of its interface, and the name becomes pf rule
// text, so anything else is refused before it is rendered.
var pfIfaceNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// PFController implements FirewallController, DeviceFirewall, ConnReporter,
// DropCounter, bridge.NATController and bridge.MeshSourceRewriter on macOS with
// pfctl(8). It keeps the desired state itself and renders the whole anchor on
// every change, because pfctl -f replaces an anchor's rules wholesale: there is
// no way to add one rule to it.
type PFController struct {
	run    commandRunner
	logger *slog.Logger

	mu       sync.Mutex
	chains   map[string][]FirewallRule // chain name -> rules; a key exists once EnsureChain ran
	natIface string                    // access interface with masquerade, "" for none
	rewrites map[string]string         // mesh source rewrites: source interface -> mesh interface
	devices  map[string]pfDeviceRules  // device rule sets by the interface the devices arrive on
	token    string                    // pf enable reference from pfctl -E, "" while released
	sink     ConnSink                  // where the pflog reader reports, nil for nobody
	reader   *pflogReader              // the pflog reader opened last, nil for none

	// openLog starts a pflog reader. It is a seam: openPflog in production,
	// a fake in tests.
	openLog func() (*pflogReader, error)

	// logMu guards the tags of the logged lines, which the pflog reader looks
	// up without c.mu: pf's number of each logged line in the anchor loaded
	// last, and in the one before it.
	logMu       sync.RWMutex
	logTags     map[uint32]string
	prevLogTags map[uint32]string
}

// pfDeviceRules is one device rule set the controller holds.
type pfDeviceRules struct {
	rs DeviceRuleset
	// killFailed says that a pfctl -k failed after rs was loaded, so states
	// older than rs may still pass what rs denies. The next set of the
	// interface then ends the states a first one ends.
	killFailed bool
}

// NewPFController returns a controller driving the host's pfctl binary.
func NewPFController(logger *slog.Logger) *PFController {
	c := &PFController{
		run:      execCommand,
		logger:   logger,
		chains:   make(map[string][]FirewallRule),
		rewrites: make(map[string]string),
		devices:  make(map[string]pfDeviceRules),
	}
	c.openLog = c.openPflog
	return c
}

// SetConnSink makes the pflog reader report the connections the logged rules
// admit to sink. It implements ConnReporter. Without a sink, ApplyRules and
// ApplyDeviceRules load the logged rules without their log keyword.
func (c *PFController) SetConnSink(sink ConnSink) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sink = sink
}

// pfctl runs one pfctl invocation under a timeout and returns its combined
// output, which the caller reads even on failure because Probe inspects it.
// A failure carries the command line and pfctl's own message, because "exit
// status 1" alone says nothing an operator can act on.
func (c *PFController) pfctl(op string, stdin []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), pfctlTimeout)
	defer cancel()

	out, err := c.run(ctx, stdin, pfctlPath, args...)
	if err == nil {
		return out, nil
	}

	detail := strings.TrimSpace(string(out))

	// Every pfctl call that opens /dev/pf fails with "Permission denied" for
	// an unprivileged caller, and that message never names the remedy. The
	// line an operator reads is the one plexd prints as it aborts.
	hint := ""
	if strings.Contains(detail, "Permission denied") {
		hint = " (policy enforcement on macOS requires root)"
	}

	argv := strings.Join(append([]string{pfctlPath}, args...), " ")
	if detail != "" {
		return out, fmt.Errorf("policy: pf: %s: %s: %w: %s%s", op, argv, err, detail, hint)
	}
	return out, fmt.Errorf("policy: pf: %s: %s: %w%s", op, argv, err, hint)
}

// render builds the whole anchor text from the desired state. The nat rules
// come first because pf requires translation rules ahead of filter rules in
// a file: the bridge NAT line, then one line per mesh interface the mesh
// source rewrites name, in name order. The device rule sets follow as one block
// each, in the name order of their interfaces. Chains are rendered in name
// order so the same state always yields the same text. Each chain opens with
// the relay probe line and the two round-trip probe lines for every interface
// it mentions, in order of first appearance, and then holds the lines
// renderRule returns for each rule. A chain without rules renders as its
// comment line alone. The two filter lines of each mesh source rewrite follow
// the last chain, in the name order of their source interfaces. An interface
// with a device rule set has neither, because the block of the set stands in
// their place.
//
// A rewrite's nat line carries pass, which makes pf skip the filter rules for
// the packet it translates: the translated packet carries the mesh
// interface's own address and would otherwise meet the default deny's block
// out line, so the bridge would filter device traffic Linux lets through.
// pf cannot match in a nat rule the interface a packet arrived on, so the
// pass in line tags what arrives on the source interface and the nat line
// matches the tag. Both filter lines keep state: a reply to a connection a
// mesh node opened through the source interface returns on the state its
// first packet created and is never tagged, so its source stays its own, as
// Linux's connection tracking masquerades new connections only. Neither is
// quick, so a host's own rules for the interface still decide.
//
// The block of a device rule set decides what the devices on its interface may
// send into the mesh. What they send to another device or to a network outside
// the mesh needs no rule, and pf cannot match on the way out the interface a
// packet arrived on. The pass in line of the block therefore lets everything in
// under pfDeviceDenyTag, the allow lines behind it replace that tag with
// pfMeshRewriteTag, and two deny lines match pfDeviceDenyTag where the mesh
// begins: on the way out of the mesh interface, and on the way in to one of its
// addresses. The deny lines are quick and stand ahead of the chains, so no
// chain passes or counts what they drop. The one on the way out names no source
// interface, so the sets of one mesh interface share it. The pass lines are not
// quick, as those of a rewrite are not.
//
// The pass in line of the block keeps no state, because a state would hold the
// deny tag on a flow that a later rule set allows. The allow lines keep state.
// Without it a reply would create a state on its way out to the device, and the
// device's next packets would pass on that one whatever the rules say by then.
// The state also makes pf log a connection once, with the packet that creates
// it. The pass out line keeps state as that of a rewrite does, so a device
// answers a mesh node without a rule.
//
// pf judges an IP fragment without its state table and its nat rules, and a
// line that matches one sets no tag, so both deny lines above miss it. Two more
// match fragments alone, from the pool out of the mesh interface and in to its
// addresses. They drop a fragment also where a rule allows the packet: only the
// first one carries a port, and none is rewritten. An allow line without a port
// matches fragments too, and a logged one would report a connection for each,
// although none gets into the mesh. The last line that matches decides about the
// log, so one more pass in line, for fragments alone and without log, follows
// the allow lines.
//
// The map takes pf's number of each line that starts "pass in log " or "pass
// out log " to the tag of the rule the line came from. A pflog record carries
// that number as its subrulenr. pf numbers the filter rules of an anchor from
// 0 in the order they load, and the header, the comments and the nat lines
// load none. The filter lines of the rewrites follow every chain, so they move
// no logged line's number. The device blocks stand ahead of the chains and move
// all of theirs. pfctl loads a line holding a brace list as one rule per item,
// so an ICMP reply mirror takes four numbers, or five for ICMPv6, and every
// other line takes one. pfctl's ruleset optimizer reorders and merges rules
// only within a run of lines alike in action, log and state. A logged line of a
// chain differs in log from the lines next to it, and the Enforcer puts the
// logged rules ahead of the others, so the count of rules in front of a logged
// line stays as rendered. In a block the logged lines follow the other allow
// lines, which the optimizer could merge into one with a table. It leaves a
// labelled line as it is, so every line of a block has a label.
// TestPFController_RealConnLog proves the numbering on a real kernel, and
// TestPFController_RealDeviceRules with a block ahead of a chain.
//
// The caller holds c.mu.
func (c *PFController) render() ([]byte, map[uint32]string) {
	var b strings.Builder
	b.WriteString(pfHeader)

	tags := make(map[uint32]string)
	var nr uint32
	filter := func(line, tag string) {
		b.WriteString(line + "\n")
		if strings.HasPrefix(line, "pass in log ") || strings.HasPrefix(line, "pass out log ") {
			tags[nr] = tag
		}
		nr += pfRuleCount(line)
	}

	if c.natIface != "" {
		fmt.Fprintf(&b, "nat on %s inet from any to any -> (%s)\n", c.natIface, c.natIface)
	}
	for _, mesh := range slices.Compact(slices.Sorted(maps.Values(c.rewrites))) {
		fmt.Fprintf(&b, "nat pass on %s inet from any to any tagged %s -> (%s)\n", mesh, pfMeshRewriteTag, mesh)
	}

	var denied []string // the mesh interfaces whose deny line on the tag is written
	for _, iface := range slices.Sorted(maps.Keys(c.devices)) {
		rs := c.devices[iface].rs
		fmt.Fprintf(&b, "# device rules %s\n", iface)

		if !slices.Contains(denied, rs.MeshInterface) {
			denied = append(denied, rs.MeshInterface)
			filter(fmt.Sprintf("block out quick on %s inet all tagged %s label %q", rs.MeshInterface, pfDeviceDenyTag, pfDeviceDenyLabel), "")
		}
		filter(fmt.Sprintf("block out quick on %s inet from %s to any fragment label %q", rs.MeshInterface, rs.Sources, pfDeviceDenyLabel), "")
		filter(fmt.Sprintf("pass out on %s inet all keep state label %q", iface, pfDeviceLabel), "")
		filter(fmt.Sprintf("pass in on %s inet all no state tag %s label %q", iface, pfDeviceDenyTag, pfDeviceLabel), "")
		for _, rule := range pfDeviceOrder(rs.Rules) {
			line, err := renderDeviceRule(iface, rule)
			if err != nil {
				// Unreachable: ApplyDeviceRules renders every rule before it
				// stores one. What the missing line would allow stays denied.
				continue
			}
			filter(line, rule.LogTag)
		}
		filter(fmt.Sprintf("pass in on %s inet all fragment no state label %q", iface, pfDeviceLabel), "")
		// (<if>) follows the addresses of the mesh interface, so a mesh
		// address assigned after the load needs no reload.
		filter(fmt.Sprintf("block in quick on %s inet from any to (%s) tagged %s label %q", iface, rs.MeshInterface, pfDeviceDenyTag, pfDeviceDenyLabel), "")
		filter(fmt.Sprintf("block in quick on %s inet from any to (%s) fragment label %q", iface, rs.MeshInterface, pfDeviceDenyLabel), "")
	}

	for _, name := range slices.Sorted(maps.Keys(c.chains)) {
		fmt.Fprintf(&b, "# chain %s\n", name)

		var seen []string
		for _, rule := range c.chains[name] {
			if rule.Interface == "" || slices.Contains(seen, rule.Interface) {
				continue
			}
			seen = append(seen, rule.Interface)
			// The relay probe passes ahead of the rules, as RelayProbePort
			// records. (<if>) is the interface's own addresses as the kernel
			// tracks them, so the line matches what the node sends and not
			// what the Mac forwards out of the interface, and a mesh address
			// assigned after the load needs no reload. The line names no
			// address family, so it covers IPv4 and IPv6. It keeps no state,
			// so it lets nothing back in.
			filter(fmt.Sprintf("pass out quick on %s proto udp from (%s) to any port %d no state", rule.Interface, rule.Interface, RelayProbePort), "")
			// The round-trip probe passes ahead of the rules in both
			// directions, as RTTProbePort records: what the node sends to the
			// port and what arrives for the node on it. (<if>) keeps the
			// packets the Mac forwards out of both lines, the source of the
			// first and the destination of the second. pf keeps no state for
			// these lines, so an answer leaves a Mac only when it goes to port
			// RTTProbePort, which the answer to a plexd probe does.
			filter(fmt.Sprintf("pass out quick on %s proto udp from (%s) to any port %d no state", rule.Interface, rule.Interface, RTTProbePort), "")
			filter(fmt.Sprintf("pass in quick on %s proto udp from any to (%s) port %d no state", rule.Interface, rule.Interface, RTTProbePort), "")
		}

		for _, rule := range c.chains[name] {
			lines, err := renderRule(rule)
			if err != nil {
				// Unreachable: ApplyRules renders every rule before it stores
				// one. Dropping the rule is still safer than writing a
				// half-formed line pf would reject along with the rest.
				continue
			}
			for _, line := range lines {
				filter(line, rule.LogTag)
			}
		}
	}

	for _, from := range slices.Sorted(maps.Keys(c.rewrites)) {
		// The pass in line below would put the rewrite's tag on what the block
		// of the interface denies.
		if _, ok := c.devices[from]; ok {
			continue
		}
		fmt.Fprintf(&b, "pass out on %s inet all keep state\n", from)
		fmt.Fprintf(&b, "pass in on %s inet all keep state tag %s\n", from, pfMeshRewriteTag)
	}

	return []byte(b.String()), tags
}

// pfRuleCount returns how many rules pfctl loads for one filter line: a brace
// list loads as one rule per item, and several lists multiply.
func pfRuleCount(line string) uint32 {
	n := uint32(1)
	for rest := line; ; {
		open := strings.IndexByte(rest, '{')
		if open < 0 {
			return n
		}
		end := strings.IndexByte(rest[open:], '}')
		if end < 0 {
			return n
		}
		n *= uint32(strings.Count(rest[open:open+end], ",") + 1)
		rest = rest[open+end+1:]
	}
}

// The ICMP types a reply mirror lets the node send: the echo reply and the
// errors a host sends about a packet it received. IPv4 reports a packet too
// big for the path as a code of unreach, IPv6 as a type of its own.
const (
	pfICMPReplies  = "icmp-type { echorep, unreach, timex, paramprob }"
	pfICMP6Replies = "icmp6-type { echorep, unreach, toobig, timex, paramprob }"
)

// renderRule turns one rule into its pf filter lines. Every line is quick,
// which makes the first matching line final, the first-match semantics the
// nftables backend has.
//
// An allow renders, in this order:
//
//   - a pass in line with no state, so a new deny takes effect at once
//     instead of after the last flow expires;
//   - pass out lines for the node's own traffic: tcp with keep state, udp
//     and icmp with no state, and for a rule without a protocol the tcp line
//     and then a no state line for every protocol;
//   - reply mirrors, with source and destination swapped: tcp with flags
//     A/A for a rule naming tcp or no protocol, udp for one naming udp or no
//     protocol, and for every allow the ICMP replies and errors of its
//     family, both families for a rule without addresses.
//
// A rule's source port renders as "from <addr> port <n>" on the lines that
// carry its source as the source and, swapped with it, as the destination
// port of the tcp and udp mirrors. The ICMP mirrors carry no port.
//
// A rule with a LogTag puts log right after pass in or pass out on the lines
// that see a connection's first packet, so pf hands that packet to pflog0:
//
//   - tcp: a pass in log line with flags S/SA ahead of the unchanged pass in
//     line, so only the SYN logs, and log on the keep state line, which logs
//     only the packet that creates the state;
//   - udp and icmp: log on the pass in line and on the pass out line, which
//     keep no state, so pf logs every packet they pass;
//   - no protocol: the tcp SYN line, then an unlogged tcp pass in line, so the
//     rest of a TCP connection does not log, then the protocol-less pass in
//     line with log; log on the node's own keep state line, then an unlogged
//     tcp pass out line, so the Mac's replies to an inbound TCP connection do
//     not log, then log on the node's protocol-less pass out line.
//
// Mirrors and block lines never log.
//
// A deny renders a block in line and a block out line. The block out line
// names the interface's own addresses in place of an empty source, so the
// default deny drops what the node sends and leaves alone what the Mac
// forwards out of the interface. The engine puts the default deny last, so
// its block lines follow every pass line. Both block lines end in the label
// pfDropLabel, whose counters DropCounts reads.
//
// DECISION: the node's own TCP connections keep state, as the pass out pair
// before #178 did, and its UDP and ICMP flows do not, so #176's decision
// stands. pf consults the state table ahead of the ruleset and a state entry
// is bidirectional, so a stateful UDP or ICMP line would let a flow keep
// running after the rule that allowed it was removed: every further packet
// matches the entry instead of the rules. The implicit flags S/SA pfctl puts
// on a stateful TCP pass line means only the node's own SYN creates an
// entry, never its SYN-ACK to an inbound connection. A revoked rule
// therefore stops the Mac's established outbound TCP connection only when
// that connection ends, and its UDP and ICMP flows at their next packet.
//
// DECISION: replies to what a rule lets in leave through stateless mirror
// lines (author, 2026-11-12, #178). Inbound lines stay stateless so that a
// revoked rule cuts inbound traffic at once, which means pf can tell a reply
// from a new flow only by its shape. flags A/A keeps the Mac from opening a
// TCP connection through a mirror, and the ICMP mirrors carry only replies
// and errors. A UDP mirror, however, lets the Mac send from the rule's port,
// or from any port for a rule without ports, to a peer that may reach it.
// Linux and Windows allow no such thing. The mirrors also carry less than
// Linux's connection tracking does. A reply in a protocol other than tcp,
// udp and icmp matches no mirror, and neither does an ICMP error the Mac
// sends from its own address about traffic it forwards, such as a time
// exceeded for a traceroute through it. Both meet the default deny unless a
// rule allows them from the node's own address.
func renderRule(rule FirewallRule) ([]string, error) {
	if err := rule.Validate(); err != nil {
		return nil, err
	}
	// A pf rule without "on" applies to every interface of the host, so a
	// default deny among them would cut the Mac off its own networks.
	if rule.Interface == "" {
		return nil, errors.New("interface name is empty")
	}

	// Validate has parsed both addresses already, so these fail only on what
	// it refused.
	fam, err := rule.family()
	if err != nil {
		return nil, err
	}
	src, err := pfAddress(rule.SrcIP)
	if err != nil {
		return nil, err
	}
	dst, err := pfAddress(rule.DstIP)
	if err != nil {
		return nil, err
	}

	// on opens every line but the ICMP mirrors, which name their family
	// themselves. A rule without a family keyword matches IPv4 and IPv6,
	// which is what the address-less default deny has to cover. A wildcard
	// prefix renders as "any", so the keyword is what keeps 0.0.0.0/0 and
	// ::/0 to their own family.
	on := "quick on " + rule.Interface
	switch fam {
	case familyIPv4:
		on += " inet"
	case familyIPv6:
		on += " inet6"
	}

	proto := ""
	if rule.Protocol != "" {
		p := rule.Protocol
		// ICMP and ICMPv6 are different protocols, and an IPv6 packet never
		// carries protocol 1.
		if p == "icmp" && fam == familyIPv6 {
			p = "icmp6"
		}
		proto = " proto " + p
	}

	port := ""
	switch {
	case rule.Port > 0 && rule.PortTo > rule.Port:
		port = fmt.Sprintf(" port %d:%d", rule.Port, rule.PortTo)
	case rule.Port > 0:
		port = fmt.Sprintf(" port %d", rule.Port)
	}
	// srcPort follows the source address as port follows the destination.
	// Validate refuses it without tcp or udp, so the protocol-less lines and
	// the ICMP mirrors never carry it.
	srcPort := ""
	if rule.SrcPort > 0 {
		srcPort = fmt.Sprintf(" port %d", rule.SrcPort)
	}

	// pf's default block policy is drop, what the nftables backend expresses
	// as VerdictDrop. Every block line carries pfDropLabel, not only the
	// default deny's: the engine's only deny is the default deny, and the
	// nftables backend counts every rule with a drop verdict too.
	if rule.Action == "deny" {
		outSrc := src
		if rule.SrcIP == "" {
			outSrc = "(" + rule.Interface + ")"
		}
		label := fmt.Sprintf(" label %q", pfDropLabel)
		return []string{
			fmt.Sprintf("block in %s%s from %s%s to %s%s%s", on, proto, src, srcPort, dst, port, label),
			fmt.Sprintf("block out %s%s from %s%s to %s%s%s", on, proto, outSrc, srcPort, dst, port, label),
		}, nil
	}

	logged := rule.LogTag != ""
	in, out := "pass in", "pass out"
	if logged {
		in, out = "pass in log", "pass out log"
	}

	var lines []string
	switch rule.Protocol {
	case "tcp":
		if logged {
			lines = append(lines, fmt.Sprintf("%s %s%s from %s%s to %s%s flags S/SA no state", in, on, proto, src, srcPort, dst, port))
		}
		lines = append(lines,
			fmt.Sprintf("pass in %s%s from %s%s to %s%s no state", on, proto, src, srcPort, dst, port),
			fmt.Sprintf("%s %s proto tcp from %s%s to %s%s keep state", out, on, src, srcPort, dst, port),
		)
	case "udp", "icmp":
		lines = append(lines,
			fmt.Sprintf("%s %s%s from %s%s to %s%s no state", in, on, proto, src, srcPort, dst, port),
			fmt.Sprintf("%s %s%s from %s%s to %s%s no state", out, on, proto, src, srcPort, dst, port),
		)
	case "":
		// Validate refuses a port without a protocol, so no line has one.
		if logged {
			lines = append(lines,
				fmt.Sprintf("%s %s proto tcp from %s to %s flags S/SA no state", in, on, src, dst),
				fmt.Sprintf("pass in %s proto tcp from %s to %s no state", on, src, dst),
			)
		}
		lines = append(lines,
			fmt.Sprintf("%s %s from %s to %s no state", in, on, src, dst),
			fmt.Sprintf("%s %s proto tcp from %s to %s keep state", out, on, src, dst),
		)
		if logged {
			// The TCP packets the Mac sends that create no state, its replies
			// to an inbound connection among them, pass here unlogged, so the
			// logged line below sees the other protocols only. The line below
			// passed them before, so the verdict is the same.
			lines = append(lines, fmt.Sprintf("pass out %s proto tcp from %s to %s no state", on, src, dst))
		}
		lines = append(lines, fmt.Sprintf("%s %s from %s to %s no state", out, on, src, dst))
	}

	if rule.Protocol == "tcp" || rule.Protocol == "" {
		lines = append(lines, fmt.Sprintf("pass out %s proto tcp from %s%s to %s%s flags A/A no state", on, dst, port, src, srcPort))
	}
	if rule.Protocol == "udp" || rule.Protocol == "" {
		lines = append(lines, fmt.Sprintf("pass out %s proto udp from %s%s to %s%s no state", on, dst, port, src, srcPort))
	}
	if fam != familyIPv6 {
		lines = append(lines, fmt.Sprintf("pass out quick on %s inet proto icmp from %s to %s %s no state", rule.Interface, dst, src, pfICMPReplies))
	}
	if fam != familyIPv4 {
		lines = append(lines, fmt.Sprintf("pass out quick on %s inet6 proto icmp6 from %s to %s %s no state", rule.Interface, dst, src, pfICMP6Replies))
	}

	return lines, nil
}

// pfAddress renders one address field as a pf address. An empty field and a
// zero-length prefix, 0.0.0.0/0 or ::/0, both become "any", the match the
// nftables backend leaves out of a rule entirely; renderRule's family keyword
// keeps a wildcard prefix to its family. A prefix renders masked, and a bare
// address stays bare, as the rule wrote it. The field is parsed by
// parseRuleAddr, which every backend shares, so a rejected address reads the
// same on every platform.
func pfAddress(addr string) (string, error) {
	prefix, ok, err := parseRuleAddr(addr)
	if err != nil {
		return "", err
	}
	if !ok || prefix.Bits() == 0 {
		return "any", nil
	}
	if !strings.Contains(addr, "/") {
		return prefix.Addr().String(), nil
	}
	return prefix.String(), nil
}

// sync writes the current desired state to the kernel. It loads the rendered
// anchor and enables pf afterwards, in that order, so pf never runs with an
// empty plexd anchor in between. Once nothing is left to enforce it flushes
// the anchor and gives the enable reference back, so plexd does not keep pf
// switched on for a host that had it off. The tags of the logged lines change
// only once pf took the new anchor.
//
// The caller holds c.mu and restores the fields it changed when sync fails,
// which keeps the controller's picture at what the kernel last accepted. The
// kernel may then hold newer anchor text than the fields describe; the next
// successful sync overwrites it.
func (c *PFController) sync(op string) error {
	if len(c.chains) == 0 && c.natIface == "" && len(c.rewrites) == 0 && len(c.devices) == 0 {
		if c.token == "" {
			return nil
		}
		return c.flush(op)
	}

	text, tags := c.render()
	if _, err := c.pfctl(op, text, "-a", pfAnchor, "-f", "-"); err != nil {
		return err
	}
	c.setLogTags(tags)

	if c.token != "" {
		return nil
	}

	out, err := c.pfctl(op, nil, "-E")
	if err != nil {
		return err
	}
	m := pfTokenRE.FindSubmatch(out)
	if m == nil {
		return fmt.Errorf("policy: pf: %s: pfctl -E printed no token: %q", op, strings.TrimSpace(string(out)))
	}
	c.token = string(m[1])

	c.logger.Debug("pf enabled",
		"component", "policy",
		"anchor", pfAnchor,
		"token", c.token,
	)
	return nil
}

// flush empties the anchor and gives the enable reference back when the
// controller holds one. sync calls it once nothing is left to enforce, and
// ResetMeshSourceRewrite whatever the controller holds.
//
// The caller holds c.mu.
func (c *PFController) flush(op string) error {
	if _, err := c.pfctl(op, nil, "-a", pfAnchor, "-F", "all"); err != nil {
		return err
	}
	c.setLogTags(nil)
	if c.token == "" {
		return nil
	}
	// The reference is dropped even when -X failed: pf then keeps a leaked
	// one, which only means pf stays enabled, and a retry with the same token
	// could never release it either.
	_, err := c.pfctl(op, nil, "-X", c.token)
	c.token = ""
	if err != nil {
		return err
	}
	c.logger.Debug("pf anchor flushed and reference released",
		"component", "policy",
		"anchor", pfAnchor,
	)
	return nil
}

// setLogTags records the tags of the logged lines in the anchor pf just took.
// The tags it replaces stay for one more change, so a record pf wrote just
// before the load still finds its line. A load that changes no logged line,
// such as one for a NAT change, keeps both.
func (c *PFController) setLogTags(tags map[uint32]string) {
	c.logMu.Lock()
	defer c.logMu.Unlock()
	if maps.Equal(tags, c.logTags) {
		return
	}
	c.prevLogTags = c.logTags
	c.logTags = tags
}

// pflogTag returns the tag of the logged line pf numbers nr, in the anchor
// loaded last or in the one before it. The pflog reader calls it and takes
// logMu alone, never c.mu.
func (c *PFController) pflogTag(nr uint32) (string, bool) {
	c.logMu.RLock()
	defer c.logMu.RUnlock()
	if tag, ok := c.logTags[nr]; ok {
		return tag, true
	}
	tag, ok := c.prevLogTags[nr]
	return tag, ok
}

// Probe reports whether the pf backend is usable, without changing any kernel
// state. It reads the main ruleset, which needs the same access to /dev/pf
// every mutating call takes, and checks that the wildcard anchors Apple ships
// are still referenced: without them the kernel never evaluates pfAnchor, and
// plexd would load rules that enforce nothing.
//
// Both commands are reads, so a node that goes on to fail startup for another
// reason leaves nothing behind.
func (c *PFController) Probe() error {
	// The reference has to be recognised per line: pfctl prints a scrub-anchor
	// line for the same wildcard, which contains the filter form as a
	// substring.
	references := func(out []byte, prefix string) bool {
		for _, line := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), prefix) {
				return true
			}
		}
		return false
	}

	out, err := c.pfctl("probe", nil, "-s", "rules")
	if err != nil {
		return err
	}
	if !references(out, "anchor "+pfParentAnchor) {
		return fmt.Errorf("policy: pf: probe: the main ruleset does not reference anchor %s; restore /etc/pf.conf and run pfctl -f /etc/pf.conf", pfParentAnchor)
	}

	out, err = c.pfctl("probe", nil, "-s", "nat")
	if err != nil {
		return err
	}
	if !references(out, "nat-anchor "+pfParentAnchor) {
		return fmt.Errorf("policy: pf: probe: the main ruleset does not reference nat-anchor %s; restore /etc/pf.conf and run pfctl -f /etc/pf.conf", pfParentAnchor)
	}

	c.logger.Debug("pf backend probed",
		"component", "policy",
		"anchor", pfAnchor,
	)
	return nil
}

// EnsureChain records the named chain, so the anchor carries it even while it
// holds no rules yet. The chain is a comment in the rendered text: pf has no
// user chains, and the name is what ApplyRules, FlushChain and DeleteChain
// address.
func (c *PFController) EnsureChain(chain string) error {
	if chain == "" {
		return errors.New("policy: pf: ensure chain: chain name is empty")
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if _, ok := c.chains[chain]; ok {
		c.logger.Debug("pf chain already present",
			"component", "policy",
			"chain", chain,
		)
		return nil
	}

	c.chains[chain] = nil
	if err := c.sync("ensure chain"); err != nil {
		delete(c.chains, chain)
		return err
	}

	c.logger.Debug("pf chain ensured",
		"component", "policy",
		"chain", chain,
		"anchor", pfAnchor,
	)
	return nil
}

// ApplyRules replaces all rules of the named chain. Every rule is rendered
// before anything is stored or run, so a bad rule leaves both the kernel and
// the desired state untouched. A chain that was never ensured is created
// here, as NftablesController.ApplyRules adds its chain itself.
//
// Rules with a LogTag need a pflog reader, which the first such apply opens.
// Without a sink, or with a reader that cannot open, the rules are stored and
// loaded without their tags, so the anchor carries no log keyword and logging
// never stands in the way of enforcement. A failed open logs
// connLogUnavailable, and the next apply tries again.
func (c *PFController) ApplyRules(chain string, rules []FirewallRule) error {
	if chain == "" {
		return errors.New("policy: pf: apply rules: chain name is empty")
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	for i, rule := range rules {
		if _, err := renderRule(rule); err != nil {
			return fmt.Errorf("policy: pf: apply rules: rule %d: %w", i, err)
		}
	}

	if hasLogTags(rules) && !c.connLogReady() {
		rules = withoutLogTags(rules)
	}

	// Nil and empty both leave a chain with no rules, which renders as the
	// comment line alone, so the kernel holds no filter rule for it.
	prev, existed := c.chains[chain]
	c.chains[chain] = slices.Clone(rules)
	if err := c.sync("apply rules"); err != nil {
		if existed {
			c.chains[chain] = prev
		} else {
			delete(c.chains, chain)
		}
		return err
	}

	c.logger.Debug("pf rules applied",
		"component", "policy",
		"chain", chain,
		"count", len(rules),
	)
	return nil
}

// connLogReady reports whether a pflog reader runs to report what the logged
// lines of the next load pass, and opens one when none does. A reader whose
// loop ended has released its device already and is replaced.
//
// The caller holds c.mu.
func (c *PFController) connLogReady() bool {
	if c.sink == nil {
		return false
	}
	if c.reader != nil && c.reader.running() {
		return true
	}
	reader, err := c.openLog()
	if err != nil {
		c.logger.Warn(connLogUnavailable,
			"component", "policy",
			"error", err,
		)
		return false
	}
	c.reader = reader
	return true
}

// FlushChain drops the rules of the named chain but keeps the chain itself.
// Idempotent: flushing a chain that was never ensured returns nil.
func (c *PFController) FlushChain(chain string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	prev, ok := c.chains[chain]
	if !ok {
		c.logger.Debug("pf chain not found, nothing to flush",
			"component", "policy",
			"chain", chain,
		)
		return nil
	}

	c.chains[chain] = nil
	if err := c.sync("flush chain"); err != nil {
		c.chains[chain] = prev
		return err
	}

	c.logger.Debug("pf chain flushed",
		"component", "policy",
		"chain", chain,
	)
	return nil
}

// DeleteChain forgets the named chain. When it was the last one, neither NAT
// nor a mesh source rewrite is configured and no device rule set is held, the
// anchor is flushed and the pf reference released. Once no chain is left the
// pflog reader is closed, also when the logged lines of a device rule set
// stay: plexd deletes its chain when it shuts down, and the rule sets after it.
// Idempotent: deleting a chain that was never ensured returns nil.
func (c *PFController) DeleteChain(chain string) error {
	c.mu.Lock()
	err := c.deleteChain(chain)
	var reader *pflogReader
	if err == nil && len(c.chains) == 0 {
		reader, c.reader = c.reader, nil
	}
	c.mu.Unlock()

	// Closing waits for the reader's loop, which notices within a read
	// timeout, so it runs without c.mu.
	if reader != nil {
		reader.close()
	}
	return err
}

// deleteChain is DeleteChain without the reader. The caller holds c.mu.
func (c *PFController) deleteChain(chain string) error {
	prev, ok := c.chains[chain]
	if !ok {
		c.logger.Debug("pf chain not found, nothing to delete",
			"component", "policy",
			"chain", chain,
		)
		return nil
	}

	delete(c.chains, chain)
	if err := c.sync("delete chain"); err != nil {
		c.chains[chain] = prev
		return err
	}

	c.logger.Debug("pf chain deleted",
		"component", "policy",
		"chain", chain,
	)
	return nil
}

// DropCounts returns the packets and bytes the block lines of the anchor's
// chains dropped since pf last loaded it. It implements DropCounter. Every
// change reloads the whole anchor, which restarts the counters. pf keeps one
// anchor, so the sum covers every chain in it; plexd keeps one policy chain.
// The deny lines of a device rule set have another label and are not in the
// sum. A chain the controller does not hold is an error.
//
// It runs pfctl -a com.apple/plexd -sl, which prints one line per labelled
// rule, and sums fields 3 and 4 of the lines whose first field is
// pfDropLabel. The column layout, the label, then the evaluations, packets
// and bytes, then the packets and bytes of each direction, comes from
// pfctl(8). TestPFController_RealTraffic proves it on the macos-latest CI
// runner.
func (c *PFController) DropCounts(chain string) (packets, bytes uint64, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, ok := c.chains[chain]; !ok {
		return 0, 0, fmt.Errorf("policy: pf: drop counts: no chain %q", chain)
	}

	out, err := c.pfctl("drop counts", nil, "-a", pfAnchor, "-sl")
	if err != nil {
		return 0, 0, err
	}
	return sumPFDropLabels(out)
}

// sumPFDropLabels sums fields 3 and 4, the packets and bytes, of every line
// of pfctl -sl output whose first field is pfDropLabel. The output also holds
// pfctl's warnings, such as the ALTQ lines, and the lines of other labels,
// which it skips. A label line with fewer than four fields or a count that is
// not a number, and an output without any label line, are errors.
func sumPFDropLabels(out []byte) (uint64, uint64, error) {
	var packets, bytes uint64
	found := false
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != pfDropLabel {
			continue
		}
		if len(fields) < 4 {
			return 0, 0, fmt.Errorf("policy: pf: drop counts: line %q has %d fields, want at least 4", line, len(fields))
		}
		p, perr := strconv.ParseUint(fields[2], 10, 64)
		if perr != nil {
			return 0, 0, fmt.Errorf("policy: pf: drop counts: line %q: packets: %w", line, perr)
		}
		b, berr := strconv.ParseUint(fields[3], 10, 64)
		if berr != nil {
			return 0, 0, fmt.Errorf("policy: pf: drop counts: line %q: bytes: %w", line, berr)
		}
		packets += p
		bytes += b
		found = true
	}
	if !found {
		return 0, 0, fmt.Errorf("policy: pf: drop counts: %s -a %s -sl printed no line labelled %q", pfctlPath, pfAnchor, pfDropLabel)
	}
	return packets, bytes, nil
}

// pfDeviceOrder returns the rules of a device rule set in the order of their
// lines. No allow line is quick, so the last one that matches a packet decides
// whether pf logs it and under which number. The logged rules therefore come
// last and in reverse, so that the first logged rule that allows a connection
// names it, as ApplyFirewallRules records for the policy's rules.
func pfDeviceOrder(rules []FirewallRule) []FirewallRule {
	ordered := make([]FirewallRule, 0, len(rules))
	for _, rule := range rules {
		if rule.LogTag == "" {
			ordered = append(ordered, rule)
		}
	}
	for _, rule := range slices.Backward(rules) {
		if rule.LogTag != "" {
			ordered = append(ordered, rule)
		}
	}
	return ordered
}

// renderDeviceRule returns the allow line of one device rule for iface. It
// refuses a rule the line cannot hold, because leaving a part out would allow
// more than the rule says: a deny, a source port and an IPv6 address.
func renderDeviceRule(iface string, rule FirewallRule) (string, error) {
	if err := rule.Validate(); err != nil {
		return "", err
	}
	if rule.Action != "allow" {
		return "", fmt.Errorf("action %q is no allow", rule.Action)
	}
	if rule.SrcPort != 0 {
		return "", fmt.Errorf("source port %d cannot be matched", rule.SrcPort)
	}
	fam, err := rule.family()
	if err != nil {
		return "", err
	}
	if fam == familyIPv6 {
		return "", errors.New("a device rule names an IPv6 address")
	}
	src, err := pfDeviceAddress(rule.SrcIP)
	if err != nil {
		return "", err
	}
	dst, err := pfDeviceAddress(rule.DstIP)
	if err != nil {
		return "", err
	}

	in, proto, port := "pass in", "", ""
	if rule.LogTag != "" {
		in = "pass in log"
	}
	if rule.Protocol != "" {
		proto = " proto " + rule.Protocol
	}
	switch {
	case rule.Port > 0 && rule.PortTo > rule.Port:
		port = fmt.Sprintf(" port %d:%d", rule.Port, rule.PortTo)
	case rule.Port > 0:
		port = fmt.Sprintf(" port %d", rule.Port)
	}
	return fmt.Sprintf("%s on %s inet%s from %s to %s%s keep state tag %s label %q",
		in, iface, proto, src, dst, port, pfMeshRewriteTag, pfDeviceAllowLabel), nil
}

// pfDeviceAddress is pfAddress without the /32 of a single IPv4 address, which
// DeviceEnforcer writes for every device and host.
func pfDeviceAddress(addr string) (string, error) {
	text, err := pfAddress(addr)
	return strings.TrimSuffix(text, "/32"), err
}

// ApplyDeviceRules replaces the rule set of rs.Interface with the block render
// describes and ends the connections the new set may no longer allow. It
// implements DeviceFirewall. Names, pool and rules are checked before anything
// is stored or run. rs.MeshPrefix is not used, because the block names the mesh
// interface.
//
// Rules with a LogTag need a pflog reader, as in ApplyRules: without a sink, or
// with a reader that cannot open, the set is stored and loaded without its
// tags.
//
// pf consults its state table ahead of the ruleset, so a load alone cuts no
// open connection. pfctl -k ends the states behind it: for every rule the new
// set lacks, those from the rule's source to its destination, and for the
// first set of an interface, for one with another pool, past pfDeviceKillLimit
// rules and after a kill that failed, all from the pool. -k takes no port, so
// a device's other connections to the destination end as well. It goes by who
// opened a connection, so what a mesh node opened toward a device stays.
//
// A failed load keeps the old set. A failed kill keeps the new one and returns
// the error, and the next set of the interface ends all states from the pool.
func (c *PFController) ApplyDeviceRules(rs DeviceRuleset) error {
	const op = "apply device rules"
	for _, name := range []string{rs.Interface, rs.MeshInterface} {
		if !pfIfaceNameRE.MatchString(name) {
			return fmt.Errorf("policy: pf: %s: invalid interface name %q", op, name)
		}
	}
	// The fragment line and the kills name the pool. A vendor provider has
	// none, so a set for one is refused.
	if !rs.Sources.IsValid() || !rs.Sources.Addr().Is4() {
		return fmt.Errorf("policy: pf: %s: interface %q has no IPv4 pool", op, rs.Interface)
	}
	for i, rule := range rs.Rules {
		if _, err := renderDeviceRule(rs.Interface, rule); err != nil {
			return fmt.Errorf("policy: pf: %s: rule %d: %w", op, i, err)
		}
	}
	rs.Rules = slices.Clone(rs.Rules)

	c.mu.Lock()
	defer c.mu.Unlock()

	if hasLogTags(rs.Rules) && !c.connLogReady() {
		rs.Rules = withoutLogTags(rs.Rules)
	}

	prev, existed := c.devices[rs.Interface]
	c.devices[rs.Interface] = pfDeviceRules{rs: rs}
	if err := c.sync(op); err != nil {
		if existed {
			c.devices[rs.Interface] = prev
		} else {
			delete(c.devices, rs.Interface)
		}
		return err
	}

	for _, args := range pfDeviceKills(prev, rs) {
		if _, err := c.pfctl(op, nil, args...); err != nil {
			c.devices[rs.Interface] = pfDeviceRules{rs: rs, killFailed: true}
			return err
		}
	}

	c.logger.Debug("pf device rules applied",
		"component", "policy",
		"interface", rs.Interface,
		"count", len(rs.Rules),
	)
	return nil
}

// pfDeviceKills returns the arguments of the pfctl runs that end the states the
// set next may no longer allow, as ApplyDeviceRules records. prev is the set it
// replaces, the zero value for none. Rules are compared without their tags, so
// a changed log ends nothing, and a rule that two policies share goes with its
// last copy.
func pfDeviceKills(prev pfDeviceRules, next DeviceRuleset) [][]string {
	pool := next.Sources.String()
	// A first set differs in the pool too: prev has none then.
	if prev.killFailed || prev.rs.Sources != next.Sources {
		return [][]string{{"-k", pool}}
	}

	known := make(map[FirewallRule]bool, len(next.Rules))
	for _, rule := range withoutLogTags(next.Rules) {
		known[rule] = true
	}
	gone := slices.DeleteFunc(withoutLogTags(prev.rs.Rules), func(rule FirewallRule) bool { return known[rule] })
	if len(gone) > pfDeviceKillLimit {
		return [][]string{{"-k", pool}}
	}

	var kills [][]string
	for _, rule := range gone {
		// Both fields parsed when the set was applied. -k takes no any.
		src, _ := pfDeviceAddress(rule.SrcIP)
		if src == "any" {
			src = pool
		}
		dst, _ := pfDeviceAddress(rule.DstIP)
		if dst == "any" {
			dst = "0.0.0.0/0"
		}
		kill := []string{"-k", src, "-k", dst}
		// Two rules may differ in the port alone.
		if !slices.ContainsFunc(kills, func(k []string) bool { return slices.Equal(k, kill) }) {
			kills = append(kills, kill)
		}
	}
	return kills
}

// KeepDeviceRules removes the rule set of every interface ifaces does not name
// and loads the anchor without them; with nothing else left the anchor is
// flushed and the pf reference released. It implements DeviceFirewall. A
// failed load keeps every set.
//
// A call that removes nothing runs no pfctl. The lines of an earlier process
// are gone by then: plexd up resets the mesh source rewrites at start, and
// ResetMeshSourceRewrite writes the anchor whatever stands in it.
func (c *PFController) KeepDeviceRules(ifaces []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	prev := c.devices
	kept := maps.Clone(prev)
	maps.DeleteFunc(kept, func(iface string, _ pfDeviceRules) bool {
		return !slices.Contains(ifaces, iface)
	})
	if len(kept) == len(prev) {
		return nil
	}

	c.devices = kept
	if err := c.sync("keep device rules"); err != nil {
		c.devices = prev
		return err
	}

	c.logger.Debug("pf device rules removed",
		"component", "policy",
		"count", len(prev)-len(kept),
	)
	return nil
}

// AddNATMasquerade configures NAT for bridge egress on the given interface.
// Everything leaving it is translated, the host's own traffic included, which
// is what oifname masquerade does on Linux. The first call probes the main
// ruleset first, because an anchor the kernel never evaluates translates
// nothing while every command still succeeds. Idempotent: re-adding the same
// interface renders the same text again.
func (c *PFController) AddNATMasquerade(iface string) error {
	// pfctl would take the empty name and fail on a syntax error that never
	// names the interface as the cause.
	if iface == "" {
		return fmt.Errorf("bridge: add NAT masquerade on %q: interface name is empty", iface)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	prev := c.natIface
	if prev == "" {
		// Nothing else on the bridge path checks that the main ruleset still
		// references nat-anchor "com.apple/*". Enforcer.Preflight is the only
		// other caller of Probe and it returns early with policy.enabled:
		// false, which is exactly the configuration an operator picks who
		// wants bridge routing without enforcement. Without the reference the
		// kernel never evaluates the anchor: the nat rule loads, pfctl -E
		// succeeds, and mesh traffic still leaves the Mac untranslated.
		if err := c.Probe(); err != nil {
			return fmt.Errorf("bridge: add NAT masquerade on %q: %w", iface, err)
		}
	}

	c.natIface = iface
	if err := c.sync("add NAT masquerade"); err != nil {
		c.natIface = prev
		return fmt.Errorf("bridge: add NAT masquerade on %q: %w", iface, err)
	}

	c.logger.Debug("NAT masquerade configured",
		"component", "bridge",
		"interface", iface,
		"anchor", pfAnchor,
	)
	return nil
}

// RemoveNATMasquerade drops the NAT rule. The interface is logged, not
// compared: the controller holds one NAT rule, as the Linux backend deletes
// its whole NAT table regardless of the name it is given. Idempotent:
// removing a masquerade that is not configured returns nil.
func (c *PFController) RemoveNATMasquerade(iface string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.natIface == "" {
		c.logger.Debug("NAT masquerade not configured, idempotent success",
			"component", "bridge",
			"interface", iface,
		)
		return nil
	}

	prev := c.natIface
	c.natIface = ""
	if err := c.sync("remove NAT masquerade"); err != nil {
		c.natIface = prev
		return fmt.Errorf("bridge: remove NAT masquerade on %q: %w", iface, err)
	}

	c.logger.Debug("NAT masquerade removed",
		"component", "bridge",
		"interface", iface,
	)
	return nil
}

// AddMeshSourceRewrite rewrites the source of what arrives on fromIface and
// leaves through meshIface to the address of meshIface, the bridge's mesh
// address. It implements bridge.MeshSourceRewriter through the anchor's nat
// pass line for meshIface and the two filter lines for fromIface that render
// describes. With a device rule set on fromIface the allow lines of the set
// take the place of the filter lines, and only what they match is rewritten.
// Only IPv4 is rewritten, as on Linux.
//
// Both names are checked before anything is rendered. When the controller
// holds neither a rewrite nor the bridge NAT it probes the main ruleset
// first, for the reason AddNATMasquerade does: an anchor the kernel never
// evaluates translates nothing while every command still succeeds. A failed
// probe or load leaves the controller's rewrites as they were.
// Idempotent: a rewrite that exists for fromIface is left alone, whatever
// meshIface it names, and runs no pfctl.
func (c *PFController) AddMeshSourceRewrite(fromIface, meshIface string) error {
	for _, name := range []string{fromIface, meshIface} {
		if !pfIfaceNameRE.MatchString(name) {
			return fmt.Errorf("bridge: add mesh source rewrite: invalid interface name %q", name)
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if _, ok := c.rewrites[fromIface]; ok {
		c.logger.Debug("mesh source rewrite already present, idempotent success",
			"component", "bridge",
			"from_iface", fromIface,
			"mesh_iface", meshIface,
			"anchor", pfAnchor,
		)
		return nil
	}

	if len(c.rewrites) == 0 && c.natIface == "" {
		if err := c.Probe(); err != nil {
			return fmt.Errorf("bridge: add mesh source rewrite from %q to %q: %w", fromIface, meshIface, err)
		}
	}

	c.rewrites[fromIface] = meshIface
	if err := c.sync("add mesh source rewrite"); err != nil {
		delete(c.rewrites, fromIface)
		return fmt.Errorf("bridge: add mesh source rewrite from %q to %q: %w", fromIface, meshIface, err)
	}

	c.logger.Debug("mesh source rewrite added",
		"component", "bridge",
		"from_iface", fromIface,
		"mesh_iface", meshIface,
		"anchor", pfAnchor,
	)
	return nil
}

// RemoveMeshSourceRewrite drops the rewrite for fromIface and loads the
// anchor without its lines; with nothing else left the anchor is flushed and
// the pf reference released. meshIface is only logged. A failed load keeps
// the rewrite. Idempotent: an unknown fromIface returns nil and runs no
// pfctl.
func (c *PFController) RemoveMeshSourceRewrite(fromIface, meshIface string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	prev, ok := c.rewrites[fromIface]
	if !ok {
		c.logger.Debug("mesh source rewrite not found, idempotent success",
			"component", "bridge",
			"from_iface", fromIface,
			"mesh_iface", meshIface,
			"anchor", pfAnchor,
		)
		return nil
	}

	delete(c.rewrites, fromIface)
	if err := c.sync("remove mesh source rewrite"); err != nil {
		c.rewrites[fromIface] = prev
		return fmt.Errorf("bridge: remove mesh source rewrite from %q: %w", fromIface, err)
	}

	c.logger.Debug("mesh source rewrite removed",
		"component", "bridge",
		"from_iface", fromIface,
		"mesh_iface", meshIface,
		"anchor", pfAnchor,
	)
	return nil
}

// ResetMeshSourceRewrite forgets every rewrite and writes the anchor once,
// whatever the controller held: with a chain, the bridge NAT or a device rule
// set left it loads the rendered text, and with nothing left it flushes the
// anchor, also while it holds no pf reference, and releases the reference when
// it holds one.
//
// The write is unconditional because a pf anchor outlives the process that
// loaded it and a utun does not: the kernel hands a freed utunN to the next
// device that asks, so the lines a killed process left would tag another
// interface's traffic. plexd up resets once at start, through
// bridge.CleanupUserAccess. A failure restores the rewrites.
func (c *PFController) ResetMeshSourceRewrite() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	const op = "reset mesh source rewrite"
	prev := c.rewrites
	c.rewrites = make(map[string]string)

	var err error
	if len(c.chains) == 0 && c.natIface == "" && len(c.devices) == 0 {
		err = c.flush(op)
	} else {
		err = c.sync(op)
	}
	if err != nil {
		c.rewrites = prev
		return fmt.Errorf("bridge: reset mesh source rewrite: %w", err)
	}

	c.logger.Debug("mesh source rewrites reset",
		"component", "bridge",
		"anchor", pfAnchor,
	)
	return nil
}
