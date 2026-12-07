package dnssd

import (
	"cmp"
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/plexsphere/plexd/internal/api"
)

// DiscovererConfig configures a Discoverer.
type DiscovererConfig struct {
	// MeshInterface is the name of the mesh's WireGuard interface,
	// wireguard.interface_name. mDNS never asks on it, and the host's
	// resolver configuration is read without it where the platform names
	// the interfaces a resolver belongs to.
	MeshInterface string
	// Logger receives the discoverer's lines. Nil discards them.
	Logger *slog.Logger
}

// Discoverer finds uplink Nodes on the site's network: in the site's DNS
// under the host's search domains, and on the local links with mDNS. It
// holds no sockets between browses. It is safe for concurrent use.
type Discoverer struct {
	cfg    DiscovererConfig
	logger *slog.Logger

	// mu guards the summary state, which decides whether a call to
	// Discover logs its summary line.
	mu sync.Mutex
	// summarized reports whether a call to Discover has ended before.
	summarized bool
	// lastNodeIDs are the node ids the previous call returned, sorted.
	lastNodeIDs []string
}

// A Discoverer is what the control-plane client discovers uplink Nodes
// with.
var _ api.Discoverer = (*Discoverer)(nil)

// NewDiscoverer returns a Discoverer configured by cfg.
func NewDiscoverer(cfg DiscovererConfig) *Discoverer {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Discoverer{cfg: cfg, logger: logger}
}

// Discover implements api.Discoverer. It browses the site's DNS under the
// host's search domains, asking the host's resolvers, and the local links
// with mDNS, both at once and both under ctx, and returns once both
// browses have ended, so nothing it started outlives it. When the host's
// resolver configuration cannot be read it logs Debug "uplink discovery:
// resolver configuration not read", and mDNS alone runs.
//
// It returns the uplink Nodes the valid records name, in the order they
// are to be tried, as orderRecords sorts them: a record whose cp equals
// controlPlane, a host:port, first. A node id that comes a second time in
// that order is dropped, and at most api.MaxUplinks routes are returned.
// Each route carries the record's node id, a copy of its addresses, its
// port, its SRV priority and its fingerprint, and has Discovered set to
// the record's source, "dns" or "mdns".
//
// Each call ends with the summary logSummary describes.
func (d *Discoverer) Discover(ctx context.Context, controlPlane string) []api.UplinkRoute {
	var dnsRecords []Record
	var domains int
	var wg sync.WaitGroup
	// The unicast browse runs in a goroutine of its own and the mDNS
	// browse in the calling goroutine, which wg.Wait then joins.
	wg.Go(func() {
		rc, err := readResolvers(d.cfg.MeshInterface)
		if err != nil {
			d.logger.Debug("uplink discovery: resolver configuration not read", "error", err)
			return
		}
		domains = len(rc.domains)
		dnsRecords = browseDNS(ctx, rc, d.logger)
	})
	mdnsRecords, interfaces := d.browseMDNS(ctx)
	wg.Wait()

	records := slices.Concat(dnsRecords, mdnsRecords)
	orderRecords(records, controlPlane)
	routes := make([]api.UplinkRoute, 0, min(len(records), api.MaxUplinks))
	seen := make(map[string]bool, len(records))
	for _, r := range records {
		if len(routes) == api.MaxUplinks {
			break
		}
		if seen[r.NodeID] {
			continue
		}
		seen[r.NodeID] = true
		routes = append(routes, api.UplinkRoute{
			NodeID:      r.NodeID,
			Addresses:   slices.Clone(r.Addresses),
			Port:        r.Port,
			Priority:    r.Priority,
			Fingerprint: r.Fingerprint,
			Discovered:  r.Source,
		})
	}
	d.logSummary(routes, domains, interfaces)
	return routes
}

// orderRecords sorts records, stably, in the order their uplink Nodes are
// to be tried: a record whose cp equals controlPlane in any letter case
// first, then SRV priority ascending, weight descending, a record from
// the site's DNS before one from mDNS, and node id ascending. A record
// that names no cp never counts as equal.
func orderRecords(records []Record, controlPlane string) {
	matches := func(r Record) bool {
		return r.ControlPlane != "" && strings.EqualFold(r.ControlPlane, controlPlane)
	}
	slices.SortStableFunc(records, func(a, b Record) int {
		if am, bm := matches(a), matches(b); am != bm {
			if am {
				return -1
			}
			return 1
		}
		return cmp.Or(
			cmp.Compare(a.Priority, b.Priority),
			cmp.Compare(b.Weight, a.Weight),
			cmp.Compare(sourceRank(a.Source), sourceRank(b.Source)),
			strings.Compare(a.NodeID, b.NodeID),
		)
	})
}

// sourceRank returns the place of source in the order of the sources: the
// site's DNS before mDNS.
func sourceRank(source string) int {
	switch source {
	case sourceDNS:
		return 0
	case sourceMDNS:
		return 1
	}
	return 2
}

// logSummary logs the summary of a call to Discover that returned routes
// after browsing domains search domains and interfaces interfaces. When
// it returned routes whose node ids, sorted, differ from the previous
// call's, or there was no previous call, it logs Info "uplink discovery
// found uplink Nodes" with dns and mdns, the routes returned from each
// source, and uplink_node_ids, their node ids sorted and joined by
// commas. When it returned none, and the previous call returned some or
// there was none, it logs Info "uplink discovery found no uplink Node"
// with domains and interfaces. A call with the previous call's result
// logs nothing, so a run of identical calls logs one line.
func (d *Discoverer) logSummary(routes []api.UplinkRoute, domains, interfaces int) {
	nodeIDs := make([]string, 0, len(routes))
	var fromDNS, fromMDNS int
	for _, r := range routes {
		nodeIDs = append(nodeIDs, r.NodeID)
		switch r.Discovered {
		case sourceDNS:
			fromDNS++
		case sourceMDNS:
			fromMDNS++
		}
	}
	slices.Sort(nodeIDs)

	d.mu.Lock()
	defer d.mu.Unlock()
	first, previous := !d.summarized, d.lastNodeIDs
	d.summarized, d.lastNodeIDs = true, nodeIDs
	switch {
	case len(nodeIDs) > 0:
		if first || !slices.Equal(nodeIDs, previous) {
			d.logger.Info("uplink discovery found uplink Nodes",
				"dns", fromDNS,
				"mdns", fromMDNS,
				"uplink_node_ids", strings.Join(nodeIDs, ","),
			)
		}
	case first || len(previous) > 0:
		d.logger.Info("uplink discovery found no uplink Node", "domains", domains, "interfaces", interfaces)
	}
}
