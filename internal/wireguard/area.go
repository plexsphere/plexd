package wireguard

import (
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// The reasons setAreaRoutes gives for an Area route it skips, as the Warn
// "wireguard: area route not programmed" logs them, beside
// routedSubnetDuplicate for a route whose area_id an earlier route of the
// block carries.
const (
	// areaRouteNoVia: no entry of via is left once the entries that are the
	// node_id of no peer of the pull, and those that repeat an earlier one,
	// are dropped.
	areaRouteNoVia = "no_via"
	// areaRouteNoPrefix: checkAreaPrefix accepted no prefix of the route.
	areaRouteNoPrefix = "no_prefix"
)

// The reasons checkAreaPrefix gives for a prefix of an Area route it skips,
// as the Warn "wireguard: area prefix not programmed" logs them, beside
// routedSubnetInvalid, routedSubnetInsideLocalNetwork and
// routedSubnetDuplicate.
const (
	// areaPrefixWiderThanMesh: the prefix overlaps the Domain mesh prefix
	// and is shorter than it, so it holds the whole mesh and more.
	areaPrefixWiderThanMesh = "wider_than_mesh"
	// areaPrefixPeerAddress: the prefix is the host prefix of a peer of the
	// pull.
	areaPrefixPeerAddress = "peer_address"
)

// areaRoute is one Area route, an accepted entry of the routes of the pull's
// area block, keyed by its area_id. Its via entries are the entry's node IDs
// that name a peer of the pull. The holder is the one via entry whose allowed
// IPs carry every prefix of the route; the device gives an equal prefix to
// one peer only, so every other entry is a standby.
type areaRoute struct {
	prefixes []string  // canonical CIDRs, sorted with comparePrefixes
	via      []string  // node IDs of peers, in the pull's order
	holder   string    // the entry of via whose allowed IPs carry the prefixes
	since    time.Time // when holder last changed
	stuck    bool      // the no-live-border line was logged for holder
}

// setAreaRoutes replaces the Area routes m holds with the accepted routes of
// area, the area block of a pull whose peers are peers, and picks the holder
// of each. It writes nothing to the device: the reconcile handler's updates
// and adds, which take each peer's routed subnets from routedSubnets, and
// then syncSharedSubnets write the peers whose routed subnets the holders
// change. mesh and local are the prefixes the handler read for the run. A nil
// area, the wire's null and the key a control plane predating Areas never
// wrote, releases every route, and so does a block whose routes are empty.
//
// The routes are taken in their order, and a route is skipped by the first
// rule that applies, which logs wireguard: area route not programmed at Warn
// with the area_id and the reason:
//   - duplicate: an earlier route of the block, accepted or skipped, carries
//     the same area_id.
//   - no_via: no entry of via is left once the entries that are the node_id
//     of no peer of peers, and those that repeat an earlier one, are dropped.
//     Of the entries left, the first api.MaxAreaRouteVia are kept. The cap
//     counts after the drops, as for the bridges of a shared subnet.
//   - no_prefix: checkAreaPrefix accepts no prefix of the route.
//
// The prefixes of a route that passed the first two rules are checked in
// their order, and a prefix checkAreaPrefix refuses logs wireguard: area
// prefix not programmed at Warn with the area_id, the prefix as the pull
// carried it, and the reason. The duplicate rule of checkAreaPrefix reads the
// accepted shared subnets m holds, which the handler took from the same pull
// before the call, every entry of a peer's routed_subnets that parses, and
// the Area prefixes accepted earlier in the block. A prefix enters that set
// once it passes the rules, as checkRoutedSubnet enters a shared subnet; the
// prefixes of a route are checked only once the route passed duplicate and
// no_via, so a prefix that passes is accepted, and a route skipped for either
// rule leaves the set as it was. A prefix refused for a rule other than
// duplicate leaves it as it was too: those rules read the prefix alone, so
// an equal prefix of a later route is refused for the same reason.
//
// The holder of an accepted route is, by the first rule that applies:
//  1. the holder m records for the area_id, when the route's via still lists
//     it;
//  2. the first entry of via whose dial state is connected;
//  3. the first entry of via.
//
// A route m did not hold logs wireguard: area route assigned at Info with the
// holder as border and the numbers of accepted prefixes and of via entries
// kept. A recorded holder that rule 2 or 3 replaces logs wireguard: area route
// moved at Info with from, to and reason=pull. A route m held that no
// accepted route names any more logs wireguard: area route released at Info
// with its last holder as border, after the routes and in area_id order.
// since is the time of the call for a new route and a new holder; a kept
// holder keeps it and logs nothing. A route m held keeps its record, which
// the call updates in place, with the accepted prefixes sorted by address and
// then by prefix length (see comparePrefixes). areaPrefix is rebuilt from the
// accepted routes.
//
// The call restarts the bridge watch's window (see dialState.restartWatch) of
// a via entry with a dial state that the call makes a watched peer, one that
// was neither a bridge of a shared subnet nor a via entry of a route before
// the call, and of the holder of a new route and the new holder of a moved
// one, as setSharedSubnets does for the bridges of a shared subnet.
func (m *Manager) setAreaRoutes(area *api.NodeStateArea, peers []api.SnapshotPeer, mesh netip.Prefix, local []netip.Prefix) {
	known := make(map[string]struct{}, len(peers))
	hosts := make(map[netip.Prefix]struct{}, len(peers))
	taken := make(map[netip.Prefix]struct{})
	for _, p := range peers {
		known[p.NodeID] = struct{}{}
		if addr, err := netip.ParseAddr(p.MeshIP); err == nil && addr.Is4() {
			hosts[netip.PrefixFrom(addr, 32)] = struct{}{}
		}
		for _, subnet := range p.RoutedSubnets {
			if prefix, err := netip.ParsePrefix(subnet); err == nil {
				taken[prefix] = struct{}{}
			}
		}
	}
	var routes []api.NodeStateAreaRoute
	if area != nil {
		routes = area.Routes
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for subnet := range m.shared {
		// Every key is the String of a prefix setSharedSubnets accepted.
		taken[netip.MustParsePrefix(subnet)] = struct{}{}
	}

	now := m.now()
	restart := func(id string) {
		if st, ok := m.dial[id]; ok {
			st.restartWatch(now)
		}
	}
	watched := m.watchedLocked()
	for _, r := range m.area {
		for _, id := range r.via {
			watched[id] = struct{}{}
		}
	}
	next := make(map[string]*areaRoute, len(routes))
	ids := make(map[string]struct{}, len(routes))
	for _, e := range routes {
		var (
			reason   string
			via      []string
			accepted []netip.Prefix
		)
		if _, dup := ids[e.AreaID]; dup {
			reason = routedSubnetDuplicate
		}
		ids[e.AreaID] = struct{}{}
		if reason == "" {
			if via = areaVia(e.Via, known); len(via) == 0 {
				reason = areaRouteNoVia
			}
		}
		if reason == "" {
			for _, raw := range e.Prefixes {
				prefix, why := checkAreaPrefix(raw, mesh, local, hosts, taken)
				if why != "" {
					m.logger.Warn("wireguard: area prefix not programmed",
						"component", "wireguard",
						"area_id", e.AreaID,
						"prefix", raw,
						"reason", why,
					)
					continue
				}
				accepted = append(accepted, prefix)
			}
			if len(accepted) == 0 {
				reason = areaRouteNoPrefix
			}
		}
		if reason != "" {
			m.logger.Warn("wireguard: area route not programmed",
				"component", "wireguard",
				"area_id", e.AreaID,
				"reason", reason,
			)
			continue
		}

		r, held := m.area[e.AreaID]
		holder := m.areaHolderLocked(via, r)
		switch {
		case !held:
			r = &areaRoute{holder: holder, since: now}
			restart(holder)
			m.logger.Info("wireguard: area route assigned",
				"component", "wireguard",
				"area_id", e.AreaID,
				"border", holder,
				"prefixes", len(accepted),
				"via", len(via),
			)
		case holder != r.holder:
			m.logger.Info("wireguard: area route moved",
				"component", "wireguard",
				"area_id", e.AreaID,
				"from", r.holder,
				"to", holder,
				"reason", "pull",
			)
			r.holder, r.since, r.stuck = holder, now, false
			restart(holder)
		}
		slices.SortFunc(accepted, comparePrefixes)
		r.prefixes = make([]string, len(accepted))
		for i, p := range accepted {
			r.prefixes[i] = p.String()
		}
		r.via = via
		next[e.AreaID] = r
	}

	for _, r := range next {
		for _, id := range r.via {
			if _, was := watched[id]; !was {
				restart(id)
			}
		}
	}

	for _, id := range slices.Sorted(maps.Keys(m.area)) {
		if _, kept := next[id]; kept {
			continue
		}
		m.logger.Info("wireguard: area route released",
			"component", "wireguard",
			"area_id", id,
			"border", m.area[id].holder,
		)
	}
	m.area = next
	m.areaPrefix = make(map[string]string)
	for id, r := range next {
		for _, prefix := range r.prefixes {
			m.areaPrefix[prefix] = id
		}
	}
}

// areaVia returns the via entries of an Area route that are kept: ids in
// their order without those known does not hold and without repeats, at
// most api.MaxAreaRouteVia, and nil when none is left.
func areaVia(ids []string, known map[string]struct{}) []string {
	var kept []string
	for _, id := range ids {
		if len(kept) == api.MaxAreaRouteVia {
			break
		}
		if _, ok := known[id]; !ok || slices.Contains(kept, id) {
			continue
		}
		kept = append(kept, id)
	}
	return kept
}

// areaHolderLocked picks the holder of an Area route among via, by the rules
// setAreaRoutes lists. r is what m records for the route, nil for a new one.
// Callers hold m.mu and pass at least one entry.
func (m *Manager) areaHolderLocked(via []string, r *areaRoute) string {
	if r != nil && slices.Contains(via, r.holder) {
		return r.holder
	}
	for _, id := range via {
		if st, ok := m.dial[id]; ok && st.connected {
			return id
		}
	}
	return via[0]
}

// checkAreaPrefix applies the rules for one prefix of an Area route, raw as
// the pull carries it, and returns the parsed prefix with the reason of the
// first rule that applies, or with an empty reason when it accepts it:
//
//   - invalid: netip.ParsePrefix refuses it, it is not IPv4, or it has host
//     bits set.
//   - wider_than_mesh: mesh is valid, and the prefix overlaps it and is
//     shorter than it. 0.0.0.0/0 is wider than every mesh.
//   - inside_local_network: a prefix of local contains its address and is no
//     longer than it (see insideLocalNetwork), as for a routed subnet.
//   - peer_address: hosts, the host prefixes of the pull's peers, holds it.
//     The device gives an equal prefix to the peer written last, and the
//     contract keeps a peer's own address on that peer.
//   - duplicate: taken, the prefixes setAreaRoutes lists for the rule, holds
//     it.
//
// An accepted prefix is added to taken. A prefix inside the mesh prefix is
// accepted: the host prefix of a node of another Area and the address range
// of another Area are such prefixes. A range that holds a peer's address
// needs no rule, because the device matches the longest prefix and the
// peer's host prefix wins.
func checkAreaPrefix(raw string, mesh netip.Prefix, local []netip.Prefix, hosts, taken map[netip.Prefix]struct{}) (netip.Prefix, string) {
	prefix, err := netip.ParsePrefix(raw)
	switch {
	case err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked():
		return prefix, routedSubnetInvalid
	case mesh.IsValid() && prefix.Overlaps(mesh) && prefix.Bits() < mesh.Bits():
		return prefix, areaPrefixWiderThanMesh
	case insideLocalNetwork(prefix, local):
		return prefix, routedSubnetInsideLocalNetwork
	}
	if _, peer := hosts[prefix]; peer {
		return prefix, areaPrefixPeerAddress
	}
	if _, dup := taken[prefix]; dup {
		return prefix, routedSubnetDuplicate
	}
	taken[prefix] = struct{}{}
	return prefix, ""
}

// areaHeldLocked returns the prefixes of the Area routes whose holder is id,
// sorted by address and then by prefix length (see comparePrefixes) as one
// list across the routes, and nil when it holds none. Callers hold m.mu.
func (m *Manager) areaHeldLocked(id string) []string {
	var prefixes []netip.Prefix
	for _, r := range m.area {
		if r.holder != id {
			continue
		}
		for _, p := range r.prefixes {
			// Every entry is the String of a prefix checkAreaPrefix accepted.
			prefixes = append(prefixes, netip.MustParsePrefix(p))
		}
	}
	slices.SortFunc(prefixes, comparePrefixes)
	var held []string
	for _, p := range prefixes {
		held = append(held, p.String())
	}
	return held
}

// carrierLocked returns the holder of subnet, a canonical CIDR, when it is a
// shared subnet or a prefix of an Area route m holds, and false when it is
// neither. Callers hold m.mu.
func (m *Manager) carrierLocked(subnet string) (string, bool) {
	if s, ok := m.shared[subnet]; ok {
		return s.holder, true
	}
	if id, ok := m.areaPrefix[subnet]; ok {
		return m.area[id].holder, true
	}
	return "", false
}
