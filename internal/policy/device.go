package policy

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/plexsphere/plexd/internal/api"
)

// DeviceRuleset is what the devices of one provider may send. Interface names
// are the operating system's. Rules holds allows only; a backend drops the
// rest. The rules with a LogTag come first, and the first of them that allows
// a connection names it.
type DeviceRuleset struct {
	Interface     string
	MeshInterface string
	MeshPrefix    netip.Prefix // masked; the bridge's mesh address lies in it
	Sources       netip.Prefix // the address pool; the zero prefix for a vendor provider
	Rules         []FirewallRule
	// Fresh is whether flows toward Sources may have been opened while no
	// rule set judged what their replies carry: no set stood on Interface
	// until now, or Interface was created just now.
	Fresh bool
}

// DeviceFirewall is a backend for device rules. It holds a rule set until one
// of the two methods replaces or removes it, also past the close of the
// interface, because DeviceEnforcer skips the backend for an equal set.
type DeviceFirewall interface {
	// ApplyDeviceRules replaces the rule set of rs.Interface whole. After an
	// error the old or the new set is in force, never a mix.
	ApplyDeviceRules(rs DeviceRuleset) error
	// KeepDeviceRules removes every rule set whose interface is not in
	// ifaces. That includes the sets of an earlier process, unless the start
	// of plexd has already removed them. After an error any of those may
	// still stand. The sets of ifaces stay as they are either way.
	KeepDeviceRules(ifaces []string) error
}

// ProviderRules is one provider's rules as the user access manager serves it.
type ProviderRules struct {
	ProviderID string
	Interface  string
	Pool       netip.Prefix          // the zero prefix for a vendor provider
	Devices    map[string]netip.Addr // the served devices, by lower-case id
	Rules      []api.UserAccessRule  // nil allows nothing, as an empty list does
	Fresh      bool                  // whether Interface was created just now
}

// invalidDeviceRules is the error of a set with a rule plexd cannot
// translate. It reads as its cause alone and matches ErrInvalidRuleset.
type invalidDeviceRules struct{ cause error }

func (e invalidDeviceRules) Error() string   { return e.cause.Error() }
func (e invalidDeviceRules) Unwrap() []error { return []error{ErrInvalidRuleset, e.cause} }

// deviceRule is one translated device rule without its log tag. index, the
// position in the provider's rules, and deviceID name a logged rule on its
// connection line. Both stay zero for a rule without log, which no line
// names, so a shift of its position is no change of the set.
type deviceRule struct {
	log      bool
	index    int
	deviceID string
	rule     FirewallRule
}

// heldDeviceRules is what the backend holds for one interface. The zero value
// stands for a set plexd does not know: the last call failed, or an earlier
// process left it.
type heldDeviceRules struct {
	known      bool
	providerID string
	pool       netip.Prefix
	rules      []deviceRule
}

// same reports whether the backend can stay as it is for next: it would get an
// equal set, and a connection line would name the same provider, device and
// rule.
func (h heldDeviceRules) same(next heldDeviceRules) bool {
	return h.known && h.providerID == next.providerID && h.pool == next.pool &&
		slices.Equal(h.rules, next.rules)
}

// DeviceEnforcer applies the device rules of the user access providers. It
// remembers what the backend holds per interface, so a set that did not change
// costs no backend call. It is safe for concurrent use: the manager calls it
// from the reconciler's goroutine, and plexd up at shutdown.
type DeviceEnforcer struct {
	fw         DeviceFirewall
	connLog    *ConnLogger
	meshIface  string
	meshPrefix netip.Prefix
	logger     *slog.Logger

	// mu guards the fields below and is held across the backend calls, so
	// held always describes what the backend holds.
	mu sync.Mutex
	// generation counts the applies that reached the backend, over every
	// interface. It names an apply in the log tags.
	generation uint64
	// held is the rule set per interface.
	held map[string]heldDeviceRules
	// keepDue makes the next Keep reach the backend: until the first one of
	// the run succeeded, and after a failed one.
	keepDue bool
}

// NewDeviceEnforcer returns a DeviceEnforcer over fw. meshIface is the
// operating system's name of the mesh interface and meshPrefix the prefix it
// was set up with, the zero prefix while WireGuard did not come up. The logged
// rules' tags go to connLog.
func NewDeviceEnforcer(fw DeviceFirewall, connLog *ConnLogger, meshIface string,
	meshPrefix netip.Prefix, logger *slog.Logger) *DeviceEnforcer {
	return &DeviceEnforcer{
		fw:         fw,
		connLog:    connLog,
		meshIface:  meshIface,
		meshPrefix: meshPrefix.Masked(),
		logger:     logger.With("component", "policy"),
		held:       make(map[string]heldDeviceRules),
		keepDue:    true,
	}
}

// Apply puts the rules of p into force on p.Interface, in place of the set
// that stands there. A set with one rule plexd cannot translate is refused
// whole with an error that matches ErrInvalidRuleset, and every set is refused
// while the mesh prefix is not known; neither touches the backend. The logged
// rules go ahead of the others, each group in the order given, and carry the
// tag "d<generation>/<index>". An equal set costs no backend call, unless p is
// fresh. After a failed call the next Apply for the interface reaches the
// backend whatever its rules.
func (e *DeviceEnforcer) Apply(p ProviderRules) error {
	if err := e.apply(p); err != nil {
		return fmt.Errorf("policy: device rules of provider %q: %w", p.ProviderID, err)
	}
	return nil
}

func (e *DeviceEnforcer) apply(p ProviderRules) error {
	// The zero prefix means that WireGuard did not come up, so there is no
	// mesh to judge for. nftables also tells the bridge's mesh address from
	// its other addresses by the prefix.
	if !e.meshPrefix.IsValid() {
		return errors.New("the mesh prefix is not known")
	}
	rules, err := translateDeviceRules(p)
	if err != nil {
		return invalidDeviceRules{err}
	}
	next := heldDeviceRules{known: true, providerID: p.ProviderID, pool: p.Pool.Masked(), rules: rules}

	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.held[p.Interface]
	if !p.Fresh && cur.same(next) {
		return nil
	}

	e.generation++
	rs := DeviceRuleset{
		Interface:     p.Interface,
		MeshInterface: e.meshIface,
		MeshPrefix:    e.meshPrefix,
		Sources:       next.pool,
		Rules:         make([]FirewallRule, len(rules)),
		Fresh:         p.Fresh || !cur.known,
	}
	tagged := make(map[string]deviceConnRule)
	for i, r := range rules {
		rs.Rules[i] = r.rule
		if !r.log {
			continue
		}
		tag := fmt.Sprintf("%s%d/%d", deviceTagPrefix, e.generation, r.index)
		rs.Rules[i].LogTag = tag
		// The backend's rule for every device names no source. The ConnLogger's
		// copy names the pool, so an event from any other address, which the
		// backend attributed to the wrong rule, writes no line.
		logged := rs.Rules[i]
		if logged.SrcIP == "" && next.pool.IsValid() {
			logged.SrcIP = next.pool.String()
		}
		tagged[tag] = deviceConnRule{providerID: p.ProviderID, deviceID: r.deviceID, index: r.index, rule: logged}
	}

	// The ConnLogger learns the tags before the backend does, so an event the
	// kernel produces right after the apply finds its rule.
	e.connLog.setDeviceRules(p.Interface, tagged)
	if err := e.fw.ApplyDeviceRules(rs); err != nil {
		e.connLog.revertDeviceRules(p.Interface)
		e.held[p.Interface] = heldDeviceRules{}
		return err
	}
	e.held[p.Interface] = next
	e.logger.Info("applied device rules",
		"provider_id", p.ProviderID,
		"interface", p.Interface,
		"count", len(rs.Rules),
	)
	return nil
}

// Keep removes the rule set of every interface ifaces does not name. It reaches
// the backend on the first call of a run, which removes what an earlier process
// left, and later only when an interface that may have a rule set is missing
// from ifaces or the last call failed. It returns the backend's error as it is.
func (e *DeviceEnforcer) Keep(ifaces []string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	var gone []string
	for iface := range e.held {
		if !slices.Contains(ifaces, iface) {
			gone = append(gone, iface)
		}
	}
	if !e.keepDue && len(gone) == 0 {
		return nil
	}
	if err := e.fw.KeepDeviceRules(ifaces); err != nil {
		e.keepDue = true
		// The backend may have removed some of them, so an equal set of the
		// next Apply must reach it.
		for _, iface := range gone {
			e.held[iface] = heldDeviceRules{}
		}
		return err
	}
	e.keepDue = false
	for _, iface := range gone {
		delete(e.held, iface)
	}
	// A set an earlier process left may stand on a kept interface that no
	// Apply of this run reached. It counts as held, so a later Keep without
	// the interface removes it.
	for _, iface := range ifaces {
		if _, ok := e.held[iface]; !ok {
			e.held[iface] = heldDeviceRules{}
		}
	}
	e.connLog.keepDeviceRules(ifaces)
	return nil
}

// translateDeviceRules returns the rules of p that a packet of its devices can
// match, the logged ones first, each group in the order given. Every rule is
// checked, also one that is left out.
func translateDeviceRules(p ProviderRules) ([]deviceRule, error) {
	var logged, others []deviceRule
	for i, r := range p.Rules {
		rule, matches, err := translateDeviceRule(p, r)
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i, err)
		}
		if !matches {
			continue
		}
		if r.Log {
			logged = append(logged, deviceRule{log: true, index: i, deviceID: r.DeviceID, rule: rule})
		} else {
			others = append(others, deviceRule{rule: rule})
		}
	}
	return append(logged, others...), nil
}

// translateDeviceRule translates r, one of the rules of p. matches is false
// for a rule no packet of p's devices matches: one for a device that is not
// served, and behind a pool, which is IPv4 only, one with an IPv6 destination.
// The format carries ports exactly for tcp and udp, unlike a policy rule's,
// where absent ports mean every port.
func translateDeviceRule(p ProviderRules, r api.UserAccessRule) (rule FirewallRule, matches bool, err error) {
	proto, err := translateProtocol(r.Protocol)
	if err != nil {
		return FirewallRule{}, false, err
	}
	dst, err := validateCIDR(r.DestinationCIDR)
	if err != nil {
		return FirewallRule{}, false, fmt.Errorf("destination_cidr: %w", err)
	}
	if r.Ports == nil && (proto == "tcp" || proto == "udp") {
		return FirewallRule{}, false, fmt.Errorf("protocol %q needs ports", r.Protocol)
	}
	port, portTo, err := translatePorts(r.Protocol, r.Ports)
	if err != nil {
		return FirewallRule{}, false, err
	}

	if p.Pool.IsValid() && !dst.Addr().Is4() {
		return FirewallRule{}, false, nil
	}
	src := "" // every device
	if r.DeviceID != "" {
		addr, served := p.Devices[strings.ToLower(r.DeviceID)]
		if !served {
			return FirewallRule{}, false, nil
		}
		src = netip.PrefixFrom(addr, addr.BitLen()).String()
	}

	rule = FirewallRule{
		Interface: p.Interface,
		SrcIP:     src,
		DstIP:     dst.Masked().String(),
		Port:      port,
		PortTo:    portTo,
		Protocol:  proto,
		Action:    "allow",
	}
	if err := rule.Validate(); err != nil {
		return FirewallRule{}, false, err
	}
	return rule, true, nil
}

// DeviceMatcher finds the rule of a DeviceRuleset that allows a packet, for a
// backend that judges packets itself.
type DeviceMatcher struct {
	hosts map[netip.Addr][]deviceMatch // the rules with a single address as destination
	nets  []deviceMatch                // the others
}

// deviceMatch is one rule of a DeviceMatcher with its addresses parsed. The
// zero prefix matches every address. pos is the rule's place in the order
// Match answers by: the logged rules first, each group in the order given.
type deviceMatch struct {
	pos      int
	src, dst netip.Prefix
	rule     FirewallRule
}

// NewDeviceMatcher parses rules once. It returns an error for a rule Validate
// refuses, for an address that is no prefix, and for a rule Match cannot
// judge: a deny, or one with a source port.
func NewDeviceMatcher(rules []FirewallRule) (*DeviceMatcher, error) {
	m := &DeviceMatcher{hosts: make(map[netip.Addr][]deviceMatch)}
	for i, r := range rules {
		e, err := newDeviceMatch(r)
		if err != nil {
			return nil, fmt.Errorf("policy: device matcher: rule %d: %w", i, err)
		}
		e.pos = i
		if r.LogTag == "" {
			e.pos += len(rules)
		}
		if e.dst.IsSingleIP() {
			m.hosts[e.dst.Addr()] = append(m.hosts[e.dst.Addr()], e)
		} else {
			m.nets = append(m.nets, e)
		}
	}
	return m, nil
}

func newDeviceMatch(r FirewallRule) (deviceMatch, error) {
	if err := r.Validate(); err != nil {
		return deviceMatch{}, err
	}
	if r.Action != "allow" {
		return deviceMatch{}, fmt.Errorf("action %q is no allow", r.Action)
	}
	if r.SrcPort != 0 {
		return deviceMatch{}, fmt.Errorf("source port %d cannot be matched", r.SrcPort)
	}
	// Validate takes a bare address too, which the translation never writes:
	// a rule with one did not come from it.
	prefix := func(addr string) (netip.Prefix, error) {
		if addr == "" {
			return netip.Prefix{}, nil
		}
		return netip.ParsePrefix(addr)
	}
	src, err := prefix(r.SrcIP)
	if err != nil {
		return deviceMatch{}, err
	}
	dst, err := prefix(r.DstIP)
	if err != nil {
		return deviceMatch{}, err
	}
	return deviceMatch{src: src, dst: dst, rule: r}, nil
}

// admits is FirewallRule.admits over the parsed addresses.
func (e *deviceMatch) admits(ev ConnEvent) bool {
	return (!e.src.IsValid() || e.src.Contains(ev.Src)) &&
		(!e.dst.IsValid() || e.dst.Contains(ev.Dst)) &&
		e.rule.admitsTransport(ev)
}

// Match reports whether a rule allows the packet, and the tag of the rule that
// does: the first logged one in the order given, or "" when only rules without
// a tag allow it. src and dst are the packet's addresses as the device sent it.
// dstPort is 0 for a packet without ports, which a rule with a port does not
// match.
func (m *DeviceMatcher) Match(src, dst netip.Addr, proto uint8, dstPort uint16) (tag string, ok bool) {
	ev := ConnEvent{Src: src, Dst: dst, Protocol: proto, DstPort: dstPort}
	var first *deviceMatch
	for _, list := range [][]deviceMatch{m.hosts[dst], m.nets} {
		for i := range list {
			if e := &list[i]; (first == nil || e.pos < first.pos) && e.admits(ev) {
				first = e
			}
		}
	}
	if first == nil {
		return "", false
	}
	return first.rule.LogTag, true
}
