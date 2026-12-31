package wireguard

import (
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/plexsphere/plexd/internal/policy"
)

// The device rules of the in-process mesh source rewrite. What a far end opens
// toward the mesh is translated before Windows sees it, so no filter of the
// host can judge it. The rule set of its interface does, with the addresses
// the far end sent the packet with, and it judges what the far end opens toward
// the host's mesh address too. A far end's reply to what the host or a mesh
// node opened needs no rule, and an interface without a rule set is not judged.

var _ policy.DeviceFirewall = (*MeshRewriter)(nil)

// deviceRules is the device rule set of one source interface.
type deviceRules struct {
	// generation names the set among all sets of the process, so a flow an
	// earlier one admitted is matched again, also one of a set that was
	// removed since. No set has the generation 0.
	generation uint64
	matcher    *policy.DeviceMatcher
	// pool is the interface's own prefix, which its far ends have their
	// addresses from. withoutRewrite needs it, since the prefixes a rewrite
	// holds go with the rewrite.
	pool netip.Prefix
}

// SetConnSink sets the sink that gets one event for each connection a logged
// device rule admits. Without a sink the events are discarded. It may be called
// while the devices run.
func (r *MeshRewriter) SetConnSink(sink policy.ConnSink) {
	r.sinkMu.Lock()
	defer r.sinkMu.Unlock()
	r.sink = sink
}

// report hands ev to the sink, with no lock held.
func (r *MeshRewriter) report(ev policy.ConnEvent) {
	r.sinkMu.RLock()
	sink := r.sink
	r.sinkMu.RUnlock()
	if sink != nil {
		sink.Event(ev)
	}
}

// ApplyDeviceRules judges what the far ends behind rs.Interface send into the
// mesh and to the mesh address by rs, in place of the set before. The set
// stands until KeepDeviceRules removes it, also past the close of the device
// and past the removal of its rewrite.
func (r *MeshRewriter) ApplyDeviceRules(rs policy.DeviceRuleset) error {
	matcher, err := policy.NewDeviceMatcher(rs.Rules)
	if err != nil {
		return fmt.Errorf("wireguard: apply device rules: %w", err)
	}
	if !r.nat.setDeviceRules(rs.Interface, matcher, rs.Sources) {
		return fmt.Errorf("wireguard: apply device rules: interface %q is no device of this process", rs.Interface)
	}
	return nil
}

// KeepDeviceRules removes the device rule set of every interface that is not
// in ifaces. It never fails: nothing of a set outlives the process.
func (r *MeshRewriter) KeepDeviceRules(ifaces []string) error {
	r.nat.keepDeviceRules(ifaces)
	return nil
}

// setDeviceRules holds m as the rule set of iface, whose far ends have their
// addresses in pool. It reports false for a name no device is known under.
//
// The first set of an interface takes its UDP host flows with the mesh address
// for flows a far end opened: the host's answers to packets nothing had judged
// created them, and the far end's next packet would pass as a reply. The flows
// are marked and not removed, because the host's next answer would open a
// removed one again as its own. They count as answered, so they last for 120 s
// after the last packet of either side. TCP needs no such mark: fromHost marks a
// connection whose first segment from the host opens none or answers a SYN. That
// also takes in one the host opened whose flow ended, 120 s after the host's last
// segment: what the far end answered before the first set does not count.
func (n *meshNAT) setDeviceRules(iface string, m *policy.DeviceMatcher, pool netip.Prefix) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.devices[iface]; !ok {
		return false
	}
	if rw := n.rewrites[iface]; rw != nil && n.rules[iface] == nil {
		for k, h := range n.hostFlows {
			if k.iface == iface && k.proto == protoUDP && k.remote == rw.meshAddr {
				h.device, h.replied = true, true
			}
		}
	}
	n.ruleGeneration++
	n.rules[iface] = &deviceRules{generation: n.ruleGeneration, matcher: m, pool: pool}
	return true
}

// keepDeviceRules forgets the rule set of every interface not in keep.
func (n *meshNAT) keepDeviceRules(keep []string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for iface := range n.rules {
		if !slices.Contains(keep, iface) {
			delete(n.rules, iface)
		}
	}
}

// admitsFlow reports whether rs admits a packet of the translated flow f. A
// flow another set admitted is matched again by its key, and removed when no
// rule allows it any more.
func (n *meshNAT) admitsFlow(rs *deviceRules, f *natFlow) bool {
	if f.generation == rs.generation {
		return true
	}
	if _, ok := rs.matcher.Match(f.key.far, f.key.remote, f.key.proto, f.key.remotePort); !ok {
		n.removeFlow(f)
		return false
	}
	f.generation = rs.generation
	return true
}

// admitsDeviceFlow is admitsFlow for a flow toward the mesh address. A refused
// one stays, and the refused packet refreshes it as an admitted one does. If it
// ended while the far end goes on sending, the host's next packet would open a
// host flow of its own, on which the far end's packets would pass as replies.
func (n *meshNAT) admitsDeviceFlow(rs *deviceRules, h *hostFlow, now time.Time) bool {
	h.last = now
	if h.generation == rs.generation {
		return true
	}
	if _, ok := rs.matcher.Match(h.key.far, h.key.remote, h.key.proto, h.key.remotePort); !ok {
		return false
	}
	h.generation = rs.generation
	return true
}

// toMeshAddr judges by rs a packet the far end behind rw.from sent to the mesh
// address. What passes goes to the host unchanged.
func (n *meshNAT) toMeshAddr(res *natResult, rw *natRewrite, rs *deviceRules, p ipv4, now time.Time) {
	var t transport
	if p.off == 0 {
		var ok bool
		if t, ok = parseTransport(p.proto, p.b[p.hl:], false); !ok {
			n.drop(res, dropUnsupportedProtocol)
			return
		}
	}

	// The reply to a flow the host opened, or an ICMP error about what the
	// host sent from the mesh address, on whichever flow.
	if n.answersHostFlow(rw, p, t, true, now) {
		return
	}

	if p.off > 0 {
		if r := n.fragment(p, now); r != nil && r.host != nil && r.host.key.iface == rw.from {
			if !n.admitsDeviceFlow(rs, r.host, now) {
				n.drop(res, dropDeviceRules)
			}
			return
		}
		if p.proto == protoTCP || p.proto == protoUDP {
			n.drop(res, dropFragment)
			return
		}
	}

	// A packet without ports belongs to no flow and is matched on its own. So
	// is an echo reply that answers nothing: its flow would take the place of
	// the one the host's own request with that id opens.
	if !t.ports || p.proto == protoICMP && t.icmpType != icmpEchoRequest {
		if _, ok := rs.matcher.Match(p.src, p.dst, p.proto, 0); !ok {
			n.drop(res, dropDeviceRules)
		}
		return
	}

	key := fromFarKey(rw.from, p, t)
	h := n.hostFlow(key, now)
	if h == nil || t.opensTCP() && (h.closing || !h.device) {
		// A SYN opens a connection of the device's own, also from the port of a
		// closed one, as in fromFarEnd, or on one the host opened.
		tag, ok := rs.matcher.Match(p.src, p.dst, p.proto, t.dstPort)
		if !ok {
			n.drop(res, dropDeviceRules)
			return
		}
		if h != nil {
			n.removeHostFlow(h)
		}
		if len(n.hostFlows) >= n.maxHostFlows {
			n.drop(res, dropTableFull)
			return
		}
		h = &hostFlow{key: key, last: now, device: true, generation: rs.generation}
		n.hostFlows[key] = h
		res.event = deviceEvent(tag, policy.ConnIn, p, t)
	} else if !n.admitsDeviceFlow(rs, h, now) {
		n.drop(res, dropDeviceRules)
		return
	}
	h.closing = h.closing || t.finOrRST()
	if p.mf {
		n.leaveRecord(p, fragRecord{host: h}, now)
	}
}

// withoutRewrite judges a packet of a far end whose interface has the rule set
// rs but no rewrite, because that is not added yet or gone already. Nothing can
// translate a packet for the mesh then, and Windows would forward it with the
// far end's own source, so it drops, also where a rule allows it. One for the
// host's mesh address drops with it, because only a rewrite holds that address.
// What passes is for the interface's own prefix, for broadcast or for
// multicast, or is no readable IPv4 packet, as in row A1.
func (n *meshNAT) withoutRewrite(res *natResult, rs *deviceRules, raw []byte) {
	p, ok := parseIPv4(raw)
	if !ok || rs.pool.Contains(p.dst) || p.dst == limitedBroadcast || p.dst.IsMulticast() {
		return
	}
	n.drop(res, dropDeviceRules)
}

// deviceEvent is the connection event of the packet p that opened a flow under
// the rule with tag, nil for a rule that is not logged. It names the packet as
// the far end sent it, which is what the rule matches.
func deviceEvent(tag string, dir policy.ConnDir, p ipv4, t transport) *policy.ConnEvent {
	if tag == "" {
		return nil
	}
	ev := &policy.ConnEvent{Tag: tag, Dir: dir, Src: p.src, Dst: p.dst, Protocol: p.proto}
	if p.proto != protoICMP {
		ev.SrcPort, ev.DstPort = t.srcPort, t.dstPort
	}
	return ev
}
