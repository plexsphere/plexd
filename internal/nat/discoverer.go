package nat

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// endpointReportMargin is how far before the server-side stale_after deadline
// the node re-reports its endpoint, leaving headroom for request latency.
const endpointReportMargin = 30 * time.Second

// endpointRejectionEscalation is how many consecutive control-plane
// rejections the report loop tolerates at Warn before escalating to Error. A
// rejection means the control plane no longer holds this node's peer record,
// and re-reporting cannot clear that: the node stays unreachable for peers
// behind symmetric NAT while every other health signal remains green. A
// persistent run needs operator attention, not another quiet retry.
const endpointRejectionEscalation = 3

// DiscoveryResult holds the outcome of a STUN discovery cycle.
type DiscoveryResult struct {
	Endpoint    string // "ip:port" format
	NATType     NATType
	PortMapping PortMapping
}

// Discoverer performs STUN-based NAT traversal to discover the node's public endpoint.
//
// STUN runs on its own ephemeral UDP socket, never on the WireGuard listen
// port: the kernel WireGuard socket owns that port, and UDP port sharing
// would require SO_REUSEPORT on both sockets, which the kernel side does not
// set — a bind attempt fails with EADDRINUSE on every node whose WireGuard
// interface is up. The mapped address therefore describes the STUN socket's
// mapping, and the published endpoint carries the mapped IP with the
// advertised WireGuard listen port instead. That endpoint is exact wherever
// the NAT preserves the port; where it translates ports, the reported
// port_mapping (translated) marks the endpoint as an assumption that holds
// only where the router forwards or preserves the listen port.
type Discoverer struct {
	client STUNClient
	cfg    Config
	// advertisePort is the WireGuard listen port published in the reported
	// endpoint. It is not used as a STUN source port.
	advertisePort int
	logger        *slog.Logger
	// servers is the list Discover takes the STUN servers from, nil for
	// cfg.STUNServers. UseServerList sets it before Run.
	servers *ServerList

	mu         sync.RWMutex
	lastResult *DiscoveryResult

	// rejections counts consecutive control-plane endpoint rejections. It is
	// owned by the Run loop and never read concurrently.
	rejections int
}

// NewDiscoverer creates a new Discoverer. advertisePort is the WireGuard
// listen port carried in every published endpoint.
func NewDiscoverer(client STUNClient, cfg Config, advertisePort int, logger *slog.Logger) *Discoverer {
	return &Discoverer{
		client:        client,
		cfg:           cfg,
		advertisePort: advertisePort,
		logger:        logger,
	}
}

// UseServerList makes Discover take its STUN servers from l, which another
// goroutine may change while discovery runs. Each Discover reads l once, at
// its start. It must be called before Run; without it Discover uses
// cfg.STUNServers.
func (d *Discoverer) UseServerList(l *ServerList) {
	d.servers = l
}

// stunServers returns the STUN servers of one Discover.
func (d *Discoverer) stunServers() []string {
	if d.servers != nil {
		return d.servers.Load()
	}
	return d.cfg.STUNServers
}

// bind performs a STUN binding against server from localPort and rejects a
// mapped address that is not usable as a public endpoint. STUN responses are
// unauthenticated (see MappedAddress.Routable), so a non-routable address is
// treated exactly like a failed binding: the caller falls through to the
// next server rather than publishing it.
func (d *Discoverer) bind(ctx context.Context, server string, localPort int) (MappedAddress, int, error) {
	addr, usedPort, err := d.client.Bind(ctx, server, localPort)
	if err != nil {
		return MappedAddress{}, 0, err
	}
	if !addr.Routable() {
		return MappedAddress{}, 0, fmt.Errorf("nat: stun: non-routable mapped address %s", addr)
	}
	return addr, usedPort, nil
}

// advertisedEndpoint is the endpoint published for this node: the
// STUN-mapped IP joined with the advertised WireGuard listen port.
func (d *Discoverer) advertisedEndpoint(addr MappedAddress) string {
	return net.JoinHostPort(addr.IP.String(), strconv.Itoa(d.advertisePort))
}

// Discover performs STUN binding requests to discover the public endpoint and classify NAT type.
// It reads the STUN servers once, so a list that changes while it runs
// takes effect at the next Discover.
func (d *Discoverer) Discover(ctx context.Context) (*DiscoveryResult, error) {
	servers := d.stunServers()
	var firstAddr MappedAddress
	var firstServer string
	firstFound := false

	// stunPort is this cycle's STUN source port. The first successful
	// binding lets the OS pick it (localPort 0); the remaining bindings
	// reuse it so mapped addresses from different servers describe the same
	// local socket and can be compared for classification.
	stunPort := 0

	// Try each STUN server in order to get a first successful binding.
	remainingStart := 0
	for i, server := range servers {
		addr, usedPort, err := d.bind(ctx, server, stunPort)
		if err != nil {
			d.logger.Warn("STUN binding failed", "component", "nat", "server", server, "error", err)
			continue
		}
		firstAddr = addr
		firstServer = server
		stunPort = usedPort
		firstFound = true
		remainingStart = i + 1
		d.logger.Debug("STUN binding succeeded", "component", "nat", "server", server, "mapped_address", addr.String())
		break
	}

	if !firstFound {
		return nil, fmt.Errorf("nat: discover: all STUN servers failed")
	}

	// A mapped port equal to the source port means no port translation — no
	// NAT, and the published endpoint is what discovery observed. The first
	// binding alone settles the port mapping; a second one only classifies.
	if firstAddr.Port == stunPort {
		result := DiscoveryResult{Endpoint: d.advertisedEndpoint(firstAddr), NATType: NATNone, PortMapping: PortPreserved}
		d.updateLastResult(result, firstServer)
		return &result, nil
	}

	// Try remaining servers to get a second binding for NAT classification.
	natType := NATUnknown
	for _, server := range servers[remainingStart:] {
		secondAddr, _, err := d.bind(ctx, server, stunPort)
		if err != nil {
			d.logger.Warn("STUN binding failed", "component", "nat", "server", server, "error", err)
			continue
		}

		if firstAddr.IP.Equal(secondAddr.IP) && firstAddr.Port == secondAddr.Port {
			natType = NATFullCone
		} else {
			natType = NATSymmetric
		}
		break
	}

	if natType == NATUnknown {
		d.logger.Warn("NAT classification incomplete: no second STUN server responded", "component", "nat")
	}

	result := DiscoveryResult{Endpoint: d.advertisedEndpoint(firstAddr), NATType: natType, PortMapping: PortTranslated}
	// Warn on the way into translated only: Discover runs once per refresh,
	// and a node behind a port forward of the listen port publishes a
	// working endpoint, so a Warn every cycle would be noise.
	if prev := d.updateLastResult(result, firstServer); prev != PortTranslated {
		d.logger.Warn("NAT translates ports, the published endpoint assumes the WireGuard listen port is forwarded",
			"component", "nat",
			"endpoint", result.Endpoint,
			"nat_type", string(result.NATType),
			"stun_port", stunPort,
			"mapped_port", firstAddr.Port,
		)
	}
	return &result, nil
}

// updateLastResult stores result as the most recent discovery and returns
// the PortMapping of the result it replaced, empty before the first.
func (d *Discoverer) updateLastResult(result DiscoveryResult, stunServer string) PortMapping {
	d.mu.Lock()
	var prev PortMapping
	if d.lastResult != nil {
		prev = d.lastResult.PortMapping
	}
	d.lastResult = &result
	d.mu.Unlock()

	d.logger.Info("endpoint discovered",
		"component", "nat",
		"endpoint", result.Endpoint,
		"nat_type", string(result.NATType),
		"port_mapping", string(result.PortMapping),
		"stun_server", stunServer,
	)
	return prev
}

// reportEndpoint reports result and returns the server's stale_after
// deadline, logging any failure. Consecutive rejections are counted so a
// control plane that has forgotten this node's peer record cannot stay a
// silent per-cycle Warn forever: after endpointRejectionEscalation cycles
// the condition is logged at Error, which is alertable. A successful report
// clears the streak; a transient failure leaves it intact, since it says
// nothing about whether the peer record came back. A refused credential
// leaves it intact too and is logged at Debug: the heartbeat names the cause
// once when it parks the agent.
func (d *Discoverer) reportEndpoint(ctx context.Context, reporter EndpointReporter, nodeID string, result *DiscoveryResult) time.Time {
	staleAfter, err := report(ctx, reporter, nodeID, result)
	switch {
	case err == nil:
		d.rejections = 0
	case errors.Is(err, api.ErrCredentialRefused):
		d.logger.Debug("endpoint report failed", "component", "nat", "error", err)
	case errors.Is(err, errEndpointRejected):
		d.rejections++
		level := slog.LevelWarn
		if d.rejections >= endpointRejectionEscalation {
			level = slog.LevelError
		}
		d.logger.Log(ctx, level, "endpoint report rejected, this node is not registered as a peer",
			"component", "nat",
			"error", err,
			"consecutive_rejections", d.rejections,
		)
	default:
		d.logger.Warn("endpoint report failed", "component", "nat", "error", err)
	}
	return staleAfter
}

// LastResult returns the most recently discovered NAT info, or nil if no discovery has succeeded.
func (d *Discoverer) LastResult() *DiscoveryResult {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.lastResult
}

// Run performs initial STUN discovery, reports the endpoint, then enters a refresh loop.
// It blocks until ctx is cancelled, and then returns ctx.Err().
//
// A first discovery that fails logs Warn "initial STUN discovery failed"
// and is tried again after the refresh interval, until one succeeds: the
// servers may become reachable, or another list may take their place.
func (d *Discoverer) Run(ctx context.Context, reporter EndpointReporter, nodeID string) error {
	result, err := d.initialDiscover(ctx)
	if err != nil {
		return err
	}

	staleAfter := d.reportEndpoint(ctx, reporter, nodeID, result)

	prevEndpoint := result.Endpoint

	timer := time.NewTimer(d.nextDelay(staleAfter))
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			result, err := d.Discover(ctx)
			if err != nil {
				d.logger.Warn("STUN refresh failed", "component", "nat", "error", err)
				timer.Reset(d.nextDelay(time.Time{}))
				continue
			}

			if result.Endpoint != prevEndpoint {
				d.logger.Info("endpoint changed",
					"component", "nat",
					"old_endpoint", prevEndpoint,
					"new_endpoint", result.Endpoint,
				)
			}
			prevEndpoint = result.Endpoint

			staleAfter := d.reportEndpoint(ctx, reporter, nodeID, result)
			timer.Reset(d.nextDelay(staleAfter))
		}
	}
}

// initialDiscover runs Discover until it succeeds, waiting the refresh
// interval after each failure, and returns ctx.Err() once ctx ends.
func (d *Discoverer) initialDiscover(ctx context.Context) (*DiscoveryResult, error) {
	for {
		result, err := d.Discover(ctx)
		if err == nil {
			return result, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		d.logger.Warn("initial STUN discovery failed", "component", "nat", "error", err, "retry_in", d.cfg.RefreshInterval)
		timer := time.NewTimer(d.cfg.RefreshInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// nextDelay computes the wait before the next report cycle. A zero
// staleAfter (absent deadline or failed report) falls back to the
// configured refresh interval. Otherwise the node re-reports
// endpointReportMargin before the server-side deadline, floored at
// MinReportInterval; the refresh interval caps the delay. The floor applies
// to the deadline term only so sub-interval configurations keep working.
//
// A deadline shorter than the configured refresh interval means the control
// plane — not the operator — is setting the cadence, driving both the STUN
// queries and the endpoint PUTs above the configured rate. That is
// legitimate when the server's TTL is genuinely short, but it is also what a
// misconfigured or hostile control plane would do to the whole fleet, so
// each shortened cycle is logged and MinReportInterval bounds how far it can
// go.
func (d *Discoverer) nextDelay(staleAfter time.Time) time.Duration {
	delay := reportDelay(d.cfg, staleAfter, time.Now())
	if delay < d.cfg.RefreshInterval {
		d.logger.Warn("control plane deadline shortens the endpoint report cadence",
			"component", "nat",
			"delay", delay,
			"refresh_interval", d.cfg.RefreshInterval,
			"min_report_interval", d.cfg.MinReportInterval,
			"stale_after", staleAfter,
		)
	}
	return delay
}

// reportDelay is the arithmetic behind nextDelay, shared with the candidate
// publisher: RefreshInterval for a zero staleAfter, otherwise
// endpointReportMargin before the deadline as seen from now, floored at
// MinReportInterval and capped at RefreshInterval. It logs nothing, so each
// caller words its own Warn on a shortened cadence.
func reportDelay(cfg Config, staleAfter, now time.Time) time.Duration {
	if staleAfter.IsZero() {
		return cfg.RefreshInterval
	}
	deadlineDelay := staleAfter.Sub(now) - endpointReportMargin
	return min(cfg.RefreshInterval, max(cfg.MinReportInterval, deadlineDelay))
}
