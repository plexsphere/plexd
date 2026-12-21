package bridge

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pion/logging"
	"github.com/pion/turn/v5"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/ifbind"
	"github.com/plexsphere/plexd/internal/policy"
)

const (
	// desktopRelayMaxPerUsername is the most allocations one username holds
	// at once. A username names one desktop session, and a viewer opens one
	// allocation per candidate gathering, a handful at most.
	desktopRelayMaxPerUsername = 16

	// desktopRelayMaxAllocations is the most allocations the relay holds at
	// once, over every transport. Each one holds a socket on the mesh
	// address.
	desktopRelayMaxAllocations = 512

	// desktopRelayAllocationLifetime is the lifetime of an allocation whose
	// client asks for none, pion's default, stated here. A client asks for
	// less than an hour; Refresh extends it while its username holds.
	desktopRelayAllocationLifetime = 10 * time.Minute

	// The transports a viewer reaches the relay over, as the relay's log
	// lines name them.
	desktopRelayTransportUDP = "udp"
	desktopRelayTransportTLS = "tls"
)

// errDesktopRelayTCPAllocation refuses a TCP allocation (RFC 6062), which the
// relay does not serve; pion answers the Allocate with 508.
var errDesktopRelayTCPAllocation = errors.New("bridge: desktop relay: tcp allocations are not served")

// DesktopRelayPinholes opens the mesh firewall for one socket and one peer.
// *policy.Enforcer satisfies it.
type DesktopRelayPinholes interface {
	OpenPinhole(policy.Pinhole) (close func(), err error)
}

// DesktopRelayDeps is what a DesktopRelay needs from the node it runs on.
type DesktopRelayDeps struct {
	// NodeID is the bridge's node id, a canonical lowercase UUID; the relay
	// key is derived from it.
	NodeID string
	// NSK is the bridge's 32-byte node secret key. NewDesktopRelay derives
	// the relay key from it and keeps neither.
	NSK []byte
	// UDPPort is the port the relay serves TURN over UDP on, on every
	// address of the host.
	UDPPort int
	// MeshIP returns the bridge's current mesh address, invalid while it has
	// none. Each allocation reads it.
	MeshIP func() netip.Addr
	// MeshInterface is the mesh interface's OS name. Each relayed socket is
	// bound to it with ifbind.Control, and each pinhole names it.
	MeshInterface string
	// Pinholes opens the pinhole of each allocation; nil opens none.
	Pinholes DesktopRelayPinholes
	// Status receives the state of the relay over UDP and the tls member;
	// nil records nothing.
	Status *DesktopRelayStatusTracker
	// TLSPort is the TCP port the relay serves TURN over TLS on, under the
	// host a pull's bridge.desktop_relay block names; 1 to 65535 when
	// Ingress is set.
	TLSPort int
	// Ingress holds the listener of TLSPort, on which the relay claims its
	// host, and ACME the account that orders the host's certificate. The
	// relay serves no block over TLS without both.
	Ingress *IngressManager
	ACME    *ACMEManager
}

// DesktopRelay serves TURN (RFC 8656) for desktop streams: a viewer
// allocates a relayed address on the bridge's mesh address and reaches the
// stream's target Node through it, inside the WireGuard mesh. DTLS runs end
// to end, so the relay carries ciphertext.
//
// The relay admits a viewer by the credential the control plane issued for
// one desktop session (desktop_relay_auth.go). It relays to one address
// only, the mesh address of the session's target as the last state pull
// lists it, and opens the mesh firewall for each allocation's socket toward
// that address alone, for as long as the allocation lives. It caps the
// allocations at desktopRelayMaxPerUsername per username and
// desktopRelayMaxAllocations in all.
//
// The relay serves TURN over UDP on its UDP port, and over TLS under the host
// a pull's bridge.desktop_relay block names, on the ingress listener of its
// TLS port, with the certificate it orders for the host (see
// desktopRelayTLS).
//
// DECISION: each transport has a turn.Server of its own, built by newServer
// with one generator and one permission handler per transport over the
// relay's shared state. pion fixes a server's sockets when it builds it, so
// a UDP socket bound by a later RetryBind needs a server of its own, and
// pion's events name every allocation's protocol UDP, so the client index
// that finds an allocation from its client's address is kept per transport.
type DesktopRelay struct {
	logger    *slog.Logger
	key       []byte
	udpPort   int
	meshIP    func() netip.Addr
	meshIface string
	pinholes  DesktopRelayPinholes
	status    *DesktopRelayStatusTracker

	// Seams, replaced by tests before Start.
	now        func() time.Time
	listenUDP  func(port int) (net.PacketConn, error)
	listenMesh func(network string, addr netip.Addr) (*net.UDPConn, error)

	// tls is the relay over TLS; nil without an ingress manager and an ACME
	// account, and then a block is not served.
	tls *desktopRelayTLS

	// life serializes Start, RetryBind, Apply and Close, so a bind never
	// runs beside a Close and nothing binds after it. It guards udp,
	// udpFailed, closed, tlsUnserved and the relay over TLS's claim.
	life      sync.Mutex
	udp       *turn.Server // the server over UDP; nil while unbound
	udpFailed bool         // the last UDP bind failed and RetryBind tries again
	closed    bool
	// tlsUnserved is set while the pulls carry a block the relay cannot
	// serve without the relay over TLS, so the Warn is logged once.
	tlsUnserved bool

	// mu guards the fields below. It is never held while the relay calls
	// pion, the pinholes or a socket's Close: pion calls an allocation's
	// Close with its own lock held.
	mu sync.Mutex
	// stopped is set by Close; the generator refuses every allocation after
	// it.
	stopped bool
	// peers maps the node id of each peer of the last Apply to its mesh
	// address, unmapped, invalid when the pull carries none that parses. It
	// is nil until the first Apply.
	peers map[string]netip.Addr
	// allocs holds every allocation the generator handed to pion and that
	// has not ended.
	allocs map[*desktopRelayAlloc]struct{}
	// byRelay finds an allocation by its relayed address, for
	// onAllocationCreated.
	byRelay map[netip.AddrPort]*desktopRelayAlloc
	// byClient finds the allocations of a client address per transport, as
	// onAllocationCreated records them. The permission handler admits a
	// peer only for a key that names one allocation.
	byClient map[desktopRelayClientKey][]*desktopRelayAlloc
	// perUsername and total count the allocations per username and in all,
	// those the generator reserved and those that live.
	perUsername map[string]int
	total       int
	// totalFull is set while the last quota refusal was for the total, so
	// the Warn is logged once each time the relay fills up.
	totalFull bool

	// closers counts the pinhole closes that run on goroutines of their own
	// (desktopRelayAlloc.end); Close waits for them. It is added to under mu
	// while stopped is unset, so no Add runs beside Close's Wait.
	closers sync.WaitGroup
}

// desktopRelayClientKey names the client of an allocation: the transport it
// arrived over and its address as pion sees it.
type desktopRelayClientKey struct {
	transport string
	addr      string
}

// NewDesktopRelay returns a desktop relay that is not serving. It derives the
// relay key from deps.NSK and deps.NodeID and opens no socket; Start binds
// the UDP port, and the first pull with a block claims the TLS port. It
// refuses a node id that is no canonical lowercase UUID, an NSK that is not
// 32 bytes, a UDP port outside 1..65535, a nil MeshIP, and with an ingress
// manager a TLS port outside 1..65535.
func NewDesktopRelay(deps DesktopRelayDeps, logger *slog.Logger) (*DesktopRelay, error) {
	if deps.UDPPort < 1 || deps.UDPPort > 65535 {
		return nil, fmt.Errorf("bridge: desktop relay: udp port %d is not 1 to 65535", deps.UDPPort)
	}
	if deps.Ingress != nil && (deps.TLSPort < 1 || deps.TLSPort > 65535) {
		return nil, fmt.Errorf("bridge: desktop relay: tls port %d is not 1 to 65535", deps.TLSPort)
	}
	if deps.MeshIP == nil {
		return nil, errors.New("bridge: desktop relay: no mesh address source")
	}
	key, err := desktopRelayKey(deps.NSK, deps.NodeID)
	if err != nil {
		return nil, err
	}
	r := &DesktopRelay{
		logger:      logger.With("component", "bridge"),
		key:         key,
		udpPort:     deps.UDPPort,
		meshIP:      deps.MeshIP,
		meshIface:   deps.MeshInterface,
		pinholes:    deps.Pinholes,
		status:      deps.Status,
		now:         time.Now,
		allocs:      make(map[*desktopRelayAlloc]struct{}),
		byRelay:     make(map[netip.AddrPort]*desktopRelayAlloc),
		byClient:    make(map[desktopRelayClientKey][]*desktopRelayAlloc),
		perUsername: make(map[string]int),
	}
	r.listenUDP = func(port int) (net.PacketConn, error) {
		conn, err := r.bindUDP(nil, port)
		if err != nil {
			return nil, err
		}
		return conn, nil
	}
	r.listenMesh = func(network string, addr netip.Addr) (*net.UDPConn, error) {
		return listenDesktopRelayMesh(r.meshIface, network, addr)
	}
	// A nil *IngressManager in the interface would not be nil.
	if deps.Ingress != nil && deps.ACME != nil {
		r.tls = newDesktopRelayTLS(r, deps.Ingress, deps.ACME, deps.TLSPort)
	}
	return r, nil
}

// Start binds the UDP port on every address of the host and serves TURN on
// it. The status then reads serving on the port. A bind that fails, such as on
// a port another socket holds, logs one Error that names the port, reads
// bind_failed, and leaves plexd running: RetryBind tries again before each
// periodic report. Start after Close, or a second Start, does nothing.
func (r *DesktopRelay) Start() {
	r.life.Lock()
	defer r.life.Unlock()
	if r.closed || r.udp != nil || r.udpFailed {
		return
	}
	if err := r.serveUDPLocked(); err != nil {
		r.udpFailed = true
		r.setUDP(api.DesktopRelayBindFailed)
		r.logger.Error("desktop relay: udp bind failed", "udp_port", r.udpPort, "error", err)
		return
	}
	r.logger.Info("desktop relay: serving over udp", "udp_port", r.udpPort)
}

// RetryBind binds the UDP port again while its last bind failed, and does
// nothing otherwise or after Close. A retry that binds serves and logs Info;
// one that fails again logs only Debug, since Start logged the Error.
func (r *DesktopRelay) RetryBind() {
	r.life.Lock()
	defer r.life.Unlock()
	if r.closed || !r.udpFailed {
		return
	}
	if err := r.serveUDPLocked(); err != nil {
		r.logger.Debug("desktop relay: udp bind failed again", "udp_port", r.udpPort, "error", err)
		return
	}
	r.udpFailed = false
	r.logger.Info("desktop relay: serving over udp", "udp_port", r.udpPort)
}

// serveUDPLocked binds the UDP port and builds the server over UDP on it,
// and records serving. r.life is held.
func (r *DesktopRelay) serveUDPLocked() error {
	conn, err := r.listenUDP(r.udpPort)
	if err != nil {
		return err
	}
	srv, err := r.newServer(desktopRelayTransportUDP, &desktopRelayServerConn{PacketConn: conn, logger: r.logger}, nil)
	if err != nil {
		_ = conn.Close()
		return err
	}
	r.udp = srv
	r.setUDP(api.DesktopRelayServing)
	return nil
}

// bindUDP binds UDP port on ip, the dual-stack wildcard address when ip is
// nil, and asks for relaySocketBuffer bytes each way, as the mesh relay's
// socket does: every viewer's stream passes this one socket. No failure to
// size the buffers fails the bind.
//
// DECISION: the relay binds the wildcard address, as issue #290 lays down,
// and so answers each viewer from the address the host's route lookup picks
// toward it, which need not be the address the viewer sent to. A bridge
// with one address per family, or behind a 1:1 NAT, answers from the
// address its offer names. On a bridge with a second address of one family,
// such as a secondary IPv4 or an IPv6 temporary address preferred as a
// source, a viewer that uses the offer's URL of another address than the
// preferred source gets its answers from that source, and a browser drops
// them; pion's client does not check. Answering from the address each
// datagram arrived on (IP_PKTINFO) or one socket per address would lift the
// limit; until then such a bridge serves browsers only on its preferred
// source address of each family.
func (r *DesktopRelay) bindUDP(ip net.IP, port int) (*net.UDPConn, error) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip, Port: port})
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(relaySocketBuffer)
	_ = conn.SetWriteBuffer(relaySocketBuffer)
	_ = forceRelayBuffers(conn)
	receive, send, err := relayBufferSizes(conn)
	if err != nil {
		r.logger.Debug("desktop relay: socket buffers set", "error", err)
	} else {
		r.logger.Debug("desktop relay: socket buffers set", "receive_bytes", receive, "send_bytes", send)
	}
	return conn, nil
}

// listenDesktopRelayMesh binds a relayed socket: UDP on an ephemeral port of
// addr, the bridge's mesh address, bound to the mesh interface iface, so it
// sends and receives inside the mesh alone.
func listenDesktopRelayMesh(iface, network string, addr netip.Addr) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: ifbind.Control(iface)}
	pc, err := lc.ListenPacket(context.Background(), network, netip.AddrPortFrom(addr, 0).String())
	if err != nil {
		return nil, err
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("bridge: desktop relay: %s socket is a %T", network, pc)
	}
	return conn, nil
}

// newServer builds the turn.Server of one transport, desktopRelayTransportUDP
// or desktopRelayTransportTLS, on conn or on ln: the one set is the server's
// socket. Both transports share the credential check, the quota and every
// allocation's bookkeeping; the generator and the permission handler know
// the transport, so the client index stays apart per transport.
func (r *DesktopRelay) newServer(transport string, conn net.PacketConn, ln net.Listener) (*turn.Server, error) {
	gen := &desktopRelayGenerator{r: r, transport: transport}
	permit := r.permissionHandler(transport)
	cfg := turn.ServerConfig{
		Realm:        desktopRelayRealm,
		AuthHandler:  r.authenticate,
		QuotaHandler: r.quota,
		EventHandler: turn.EventHandler{
			OnAuth:              r.onAuth,
			OnAllocationCreated: r.onAllocationCreated(transport),
		},
		AllocationLifetime: desktopRelayAllocationLifetime,
		// An Allocate without REQUESTED-ADDRESS-FAMILY asks for IPv4, as RFC
		// 6156 says, whatever address the viewer reached the relay on.
		StrictAddressFamily: true,
		LoggerFactory:       desktopRelayPionLogs{r.logger},
	}
	if conn != nil {
		cfg.PacketConnConfigs = []turn.PacketConnConfig{{PacketConn: conn, RelayAddressGenerator: gen, PermissionHandler: permit}}
	}
	if ln != nil {
		cfg.ListenerConfigs = []turn.ListenerConfig{{Listener: ln, RelayAddressGenerator: gen, PermissionHandler: permit}}
	}
	srv, err := turn.NewServer(cfg)
	if err != nil {
		return nil, fmt.Errorf("bridge: desktop relay: %s server: %w", transport, err)
	}
	return srv, nil
}

// setUDP records state on the UDP port, when the relay has a tracker.
func (r *DesktopRelay) setUDP(state string) {
	if r.status != nil {
		r.status.SetUDP(state, r.udpPort)
	}
}

// Apply takes a state pull: block is its bridge.desktop_relay, nil when the
// pull carries none, and peers its peers. The peers are the targets the relay
// admits from now on, each at its mesh address. An allocation whose target
// left the peers, or whose target's mesh address changed, ends at once, and
// its pinhole closes with it; its viewer allocates again. Apply after Close
// does nothing.
//
// block is served over TLS (see desktopRelayTLS.apply): its host is claimed
// on the ingress listener of the TLS port and its certificate ordered at
// once, and a block of another host starts over. A pull without a block ends
// the claim, closes its connections and their allocations, and reports no tls
// member; the relay over UDP serves on. A failed bind of the claim's port is
// returned, so the reconcile cycle fails; the ingress manager's next Apply
// binds again. A relay without an ingress manager or an ACME account serves
// no block: it logs one Warn while the pulls carry one, and reports no tls
// member.
func (r *DesktopRelay) Apply(block *api.DesktopRelayConfig, peers []api.SnapshotPeer) error {
	r.life.Lock()
	defer r.life.Unlock()
	if r.closed {
		return nil
	}

	next := make(map[string]netip.Addr, len(peers))
	for _, p := range peers {
		var addr netip.Addr
		if a, err := netip.ParseAddr(p.MeshIP); err == nil {
			addr = a.Unmap()
		}
		next[strings.ToLower(p.NodeID)] = addr
	}
	type ending struct {
		a      *desktopRelayAlloc
		reason string
	}
	var ends []ending
	r.mu.Lock()
	r.peers = next
	for a := range r.allocs {
		addr, listed := next[a.targetNodeID]
		switch {
		case !listed:
			ends = append(ends, ending{a, "target_left"})
		case addr != a.target:
			ends = append(ends, ending{a, "target_moved"})
		}
	}
	r.mu.Unlock()
	// DECISION: a target that left or moved ends the whole allocation, not
	// its pinhole alone. pion keeps the permissions it granted, so an
	// allocation kept alive would still send toward the old address, which
	// may belong to another node by now. The viewer's ICE restart allocates
	// again toward the address the pull lists. Closing the socket ends the
	// allocation in pion too: its relay loop reads the close and deletes it.
	for _, e := range ends {
		e.a.close(e.reason)
	}

	if r.tls != nil {
		return r.tls.apply(block)
	}
	switch {
	case block == nil:
		r.tlsUnserved = false
	case !r.tlsUnserved:
		r.tlsUnserved = true
		r.logger.Warn("desktop relay: tls host not served, the bridge has no ingress manager or acme account",
			"host", block.Host,
		)
	}
	if r.status != nil {
		r.status.SetTLS(nil)
	}
	return nil
}

// Close stops the relay: it closes the server over UDP and its socket, ends
// the claim over TLS and the order of its certificate, closes the server over
// TLS and every connection it accepted, ends every allocation and closes
// every pinhole the relay opened. It sends no report and leaves the status as
// it is. Apply and RetryBind do nothing afterwards, and a second Close returns
// nil.
func (r *DesktopRelay) Close() error {
	r.life.Lock()
	defer r.life.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	r.mu.Lock()
	r.stopped = true
	allocs := make([]*desktopRelayAlloc, 0, len(r.allocs))
	for a := range r.allocs {
		allocs = append(allocs, a)
	}
	r.mu.Unlock()

	var errs []error
	if r.tls != nil {
		if err := r.tls.close(); err != nil {
			errs = append(errs, err)
		}
	}
	if r.udp != nil {
		if err := r.udp.Close(); err != nil {
			errs = append(errs, err)
		}
		r.udp = nil
	}
	// pion closes its allocations on a goroutine of its own once its socket
	// is closed, so the relay ends them itself, and waits for the pinholes
	// that allocations pion ended earlier close in the background: Close
	// returns with every socket and pinhole closed.
	for _, a := range allocs {
		a.close("relay_closed")
	}
	r.closers.Wait()
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("bridge: desktop relay: close: %w", err)
	}
	return nil
}

// desktopRelayAlloc is one allocation the generator handed to pion: its
// relayed socket on the mesh address, the target it may reach and the
// pinhole toward it.
type desktopRelayAlloc struct {
	r            *DesktopRelay
	conn         *net.UDPConn
	local        netip.AddrPort // the relayed address, unmapped
	target       netip.Addr     // the target's mesh address when allocated
	targetNodeID string
	sessionID    string
	username     string
	transport    string
	closePinhole func()

	// client is the key onAllocationCreated recorded, under r.mu; zero
	// before it ran.
	client desktopRelayClientKey
	once   sync.Once
	// pinholeClosed is closed once the pinhole is closed and the end logged.
	pinholeClosed chan struct{}
}

// close ends the allocation once: it closes the relayed socket, forgets the
// allocation and frees its place in the quota, then closes its pinhole
// before it returns. reason names what ended it.
func (a *desktopRelayAlloc) close(reason string) { a.end(reason, false) }

// end ends the allocation once, as close does. With background set it
// closes the pinhole on a goroutine of its own while the relay serves, and
// Close waits for that goroutine; after Close stopped the relay it closes
// the pinhole before it returns. The end of a client's last allocation over
// TLS schedules the check of its connection for an allocation again (see
// desktopRelayTLS.rearm).
//
// DECISION: no pinhole closes inside the once. pion calls the relayed
// socket's Close with its allocation lock held
// (allocation.Manager.DeleteAllocation), and a pinhole's close is a
// whole-chain apply of the mesh firewall: closed there, it would stall every
// datagram of every viewer on the transport, each of which looks its
// allocation up under that lock, and a viewer's Refresh 0 would hold the
// server's read loop itself. So an allocation that pion ends closes its
// pinhole in the background: the relayed socket closes and the quota frees
// at once, and the pinhole outlives its socket by the apply alone. An end
// without background, such as Apply's or Close's, closes the pinhole once Do
// returned: closing the socket wakes pion's relay loop, which calls Close
// under that lock, finds Do done and returns at once. A call without
// background that finds the allocation ended already waits until the
// pinhole is closed, so it too returns with the pinhole closed.
func (a *desktopRelayAlloc) end(reason string, background bool) {
	// ended is set in the call whose Do ran, and closeHere when that call
	// closes the pinhole itself.
	var ended, closeHere bool
	a.once.Do(func() {
		ended = true
		_ = a.conn.Close()
		r := a.r
		r.mu.Lock()
		delete(r.allocs, a)
		if r.byRelay[a.local] == a {
			delete(r.byRelay, a.local)
		}
		// idle is set when the client's last allocation over TLS ended, so
		// its connection is checked for an allocation again.
		var idle bool
		if a.client != (desktopRelayClientKey{}) {
			rest := slices.DeleteFunc(r.byClient[a.client], func(x *desktopRelayAlloc) bool { return x == a })
			if len(rest) == 0 {
				delete(r.byClient, a.client)
				idle = a.transport == desktopRelayTransportTLS
			} else {
				r.byClient[a.client] = rest
			}
		}
		r.releaseLocked(a.username)
		// Once Close stopped the relay it may be waiting for the closers
		// already, so no closer is added after that.
		background = background && !r.stopped
		if background {
			r.closers.Add(1)
		}
		r.mu.Unlock()
		if idle && r.tls != nil {
			r.tls.rearm(a.client)
		}
		if !background {
			closeHere = true
			return
		}
		go func() {
			defer r.closers.Done()
			a.closePinholeAndLog(reason)
		}()
	})
	switch {
	case closeHere:
		a.closePinholeAndLog(reason)
	case !ended && !background:
		<-a.pinholeClosed
	}
}

// closePinholeAndLog closes the allocation's pinhole, logs its end and then
// closes pinholeClosed.
func (a *desktopRelayAlloc) closePinholeAndLog(reason string) {
	a.closePinhole()
	a.r.logger.Debug("desktop relay: allocation ended",
		"session_id", a.sessionID,
		"target_node_id", a.targetNodeID,
		"transport", a.transport,
		"relayed_address", a.local.String(),
		"reason", reason,
	)
	close(a.pinholeClosed)
}

// releaseLocked frees one place of username in the quota. r.mu is held.
func (r *DesktopRelay) releaseLocked(username string) {
	if n := r.perUsername[username]; n > 1 {
		r.perUsername[username] = n - 1
	} else {
		delete(r.perUsername, username)
	}
	r.total--
	if r.total < desktopRelayMaxAllocations {
		r.totalFull = false
	}
}

// desktopRelayConn is the relayed socket pion reads and writes. Close ends
// the allocation, once, however often pion calls it. WriteTo sends to the
// allocation's target alone, behind pion's permission check.
type desktopRelayConn struct {
	*net.UDPConn
	a *desktopRelayAlloc
}

// Close ends the allocation and returns nil, also when called again. pion
// calls it with its allocation lock held, so the pinhole closes in the
// background while the relay serves, and a Close that finds the allocation
// ended already returns at once.
func (c *desktopRelayConn) Close() error {
	c.a.end("ended", true)
	return nil
}

// WriteTo sends p to addr when addr is the target's mesh address, and
// refuses any other address.
func (c *desktopRelayConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("bridge: desktop relay: write to a %T", addr)
	}
	if ip, ok := netip.AddrFromSlice(ua.IP); !ok || ip.Unmap() != c.a.target {
		return 0, fmt.Errorf("bridge: desktop relay: write to %s, which is not the target", ua)
	}
	return c.UDPConn.WriteTo(p, addr)
}

// desktopRelayGenerator is the turn.RelayAddressGenerator of one transport.
// It allocates a relayed socket on the bridge's mesh address for a username
// whose target is a peer of the last pull, within the quota, and opens the
// socket's pinhole toward the target.
type desktopRelayGenerator struct {
	r         *DesktopRelay
	transport string
}

// Validate implements turn.RelayAddressGenerator.
func (g *desktopRelayGenerator) Validate() error { return nil }

// AllocateListener refuses a TCP allocation, which the relay does not serve.
func (g *desktopRelayGenerator) AllocateListener(turn.AllocateListenerConfig) (net.Listener, net.Addr, error) {
	g.r.logger.Debug("desktop relay: allocation refused", "reason", "tcp", "transport", g.transport)
	return nil, nil, errDesktopRelayTCPAllocation
}

// AllocateConn refuses the peer connection of a TCP allocation.
func (g *desktopRelayGenerator) AllocateConn(turn.AllocateConnConfig) (net.Conn, error) {
	return nil, errDesktopRelayTCPAllocation
}

// AllocatePacketConn allocates a relayed socket for cfg.UserID, the username
// the credential check accepted. It refuses a username that no longer
// parses, a relay that is closed, a pull that was never applied, a target
// that is no peer or has no mesh address, a full quota, a bridge without a
// mesh address, and a network or target of another address family than the
// mesh address; pion answers each with 508. Nothing is bound before these
// checks passed. Once the socket is bound and its pinhole opened, it refuses
// the allocation again when Close stopped the relay or an Apply moved or
// dropped the target meanwhile, and ends it with its socket, its pinhole and
// its place in the quota. A pinhole that does not open logs one Warn and the
// allocation goes on, so a relay whose enforcer fails still serves a mesh
// that admits the traffic.
func (g *desktopRelayGenerator) AllocatePacketConn(cfg turn.AllocateListenerConfig) (net.PacketConn, net.Addr, error) {
	r := g.r
	u, err := parseDesktopRelayUsername(cfg.UserID, r.now())
	if err != nil {
		// pion's EVEN-PORT probe allocates without a username, too.
		return nil, nil, g.refuse("username", desktopRelayUsername{}, err)
	}
	target, err := r.reserve(cfg.UserID, u.TargetNodeID)
	if err != nil {
		return nil, nil, g.refuse("target", u, err)
	}
	// Every refusal from here on frees the place reserve took.
	release := func() {
		r.mu.Lock()
		r.releaseLocked(cfg.UserID)
		r.mu.Unlock()
	}

	mesh := r.meshIP().Unmap()
	var family string
	switch {
	case mesh.Is4():
		family = "udp4"
	case mesh.Is6():
		family = "udp6"
	default:
		release()
		return nil, nil, g.refuse("mesh_address", u, errors.New("bridge: desktop relay: the bridge has no mesh address"))
	}
	if cfg.Network != family {
		release()
		return nil, nil, g.refuse("address_family", u, fmt.Errorf("bridge: desktop relay: %s requested, the mesh address %s is %s", cfg.Network, mesh, family))
	}
	if target.Is4() != mesh.Is4() {
		release()
		return nil, nil, g.refuse("address_family", u, fmt.Errorf("bridge: desktop relay: target %s is of another family than the mesh address %s", target, mesh))
	}

	conn, err := r.listenMesh(family, mesh)
	if err != nil {
		release()
		return nil, nil, g.refuse("bind", u, err)
	}
	ua, _ := conn.LocalAddr().(*net.UDPAddr)
	local := ua.AddrPort()
	local = netip.AddrPortFrom(local.Addr().Unmap(), local.Port())

	closePinhole := func() {}
	if r.pinholes != nil {
		c, err := r.pinholes.OpenPinhole(policy.Pinhole{Interface: r.meshIface, Local: local, Remote: target})
		switch {
		case err != nil:
			r.logger.Warn("desktop relay: pinhole not opened",
				"session_id", u.SessionID,
				"remote", target.String(),
				"local", local.String(),
				"error", err,
			)
		case c != nil:
			closePinhole = c
		}
	}

	a := &desktopRelayAlloc{
		r:             r,
		conn:          conn,
		local:         local,
		target:        target,
		targetNodeID:  u.TargetNodeID,
		sessionID:     u.SessionID,
		username:      cfg.UserID,
		transport:     g.transport,
		closePinhole:  closePinhole,
		pinholeClosed: make(chan struct{}),
	}
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		// close frees the place reserve took.
		a.close("relay_closed")
		return nil, nil, g.refuse("closed", u, errors.New("bridge: desktop relay: closed"))
	}
	// An Apply since reserve that moved or dropped the target found no
	// allocation of this one's to end, so it ends here.
	if current, listed := r.peers[u.TargetNodeID]; !listed || current != target {
		r.mu.Unlock()
		if listed {
			a.close("target_moved")
			return nil, nil, g.refuse("target", u, errors.New("bridge: desktop relay: the target moved while the allocation was made"))
		}
		a.close("target_left")
		return nil, nil, g.refuse("target", u, errors.New("bridge: desktop relay: the target left the peers while the allocation was made"))
	}
	r.allocs[a] = struct{}{}
	r.byRelay[local] = a
	r.mu.Unlock()

	return &desktopRelayConn{UDPConn: conn, a: a}, net.UDPAddrFromAddrPort(local), nil
}

// reserve takes a place in the quota for username and returns the mesh
// address of its target, the node targetNodeID, as the last pull lists it.
// It refuses a closed relay, a relay that never applied a pull, a target
// that is no peer or has no valid mesh address, and a full quota: pion asks
// the quota before it allocates, but two TLS connections can ask at once, so
// the place is taken here.
func (r *DesktopRelay) reserve(username, targetNodeID string) (netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return netip.Addr{}, errors.New("bridge: desktop relay: closed")
	}
	if r.peers == nil {
		return netip.Addr{}, errors.New("bridge: desktop relay: no state pull applied yet")
	}
	target, listed := r.peers[targetNodeID]
	switch {
	case !listed:
		return netip.Addr{}, errors.New("bridge: desktop relay: the target is no peer of the last state pull")
	case !target.IsValid():
		return netip.Addr{}, errors.New("bridge: desktop relay: the target has no valid mesh address")
	case r.perUsername[username] >= desktopRelayMaxPerUsername, r.total >= desktopRelayMaxAllocations:
		return netip.Addr{}, errors.New("bridge: desktop relay: allocation quota reached")
	}
	r.perUsername[username]++
	r.total++
	return target, nil
}

// refuse logs a refused allocation at Debug and returns err for pion.
func (g *desktopRelayGenerator) refuse(reason string, u desktopRelayUsername, err error) error {
	g.r.logger.Debug("desktop relay: allocation refused",
		"reason", reason,
		"session_id", u.SessionID,
		"target_node_id", u.TargetNodeID,
		"transport", g.transport,
		"error", err,
	)
	return err
}

// quota is the turn.QuotaHandler of every transport: it admits an Allocate
// while username holds fewer than desktopRelayMaxPerUsername allocations and
// the relay fewer than desktopRelayMaxAllocations; pion answers a refusal
// with 486. pion counts nothing, so the relay counts what its generator
// reserved and what still lives.
func (r *DesktopRelay) quota(username, _ string, _ net.Addr) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.perUsername[username] >= desktopRelayMaxPerUsername:
		u, _ := parseDesktopRelayUsername(username, r.now())
		r.logger.Debug("desktop relay: allocation refused",
			"reason", "quota_per_username",
			"session_id", u.SessionID,
			"target_node_id", u.TargetNodeID,
			"limit", desktopRelayMaxPerUsername,
		)
		return false
	case r.total >= desktopRelayMaxAllocations:
		if !r.totalFull {
			r.totalFull = true
			r.logger.Warn("desktop relay: allocation quota reached", "limit", desktopRelayMaxAllocations)
		}
		u, _ := parseDesktopRelayUsername(username, r.now())
		r.logger.Debug("desktop relay: allocation refused",
			"reason", "quota_total",
			"session_id", u.SessionID,
			"target_node_id", u.TargetNodeID,
			"limit", desktopRelayMaxAllocations,
		)
		return false
	}
	return true
}

// permissionHandler returns the turn.PermissionHandler of one transport. It
// finds the allocation of clientAddr through the client index of the
// transport and admits peerIP only when it is the allocation's target at the
// mesh address the last pull lists for it. A client without exactly one
// allocation is refused. pion answers a refused CreatePermission with 403 and
// a refused ChannelBind with 401, and a Send indication without a permission
// reaches no socket.
func (r *DesktopRelay) permissionHandler(transport string) turn.PermissionHandler {
	return func(clientAddr net.Addr, peerIP net.IP) bool {
		peer, _ := netip.AddrFromSlice(peerIP)
		peer = peer.Unmap()
		key := desktopRelayClientKey{transport: transport, addr: addrString(clientAddr)}

		r.mu.Lock()
		allocs := r.byClient[key]
		var a *desktopRelayAlloc
		var current netip.Addr
		if len(allocs) == 1 {
			a = allocs[0]
			current = r.peers[a.targetNodeID]
		}
		r.mu.Unlock()

		var reason string
		switch {
		case len(allocs) == 0:
			reason = "unknown_client"
		case a == nil:
			reason = "ambiguous_client"
		case !peer.IsValid() || peer != current || peer != a.target:
			reason = "not_target"
		default:
			return true
		}
		attrs := []any{"reason", reason, "transport", transport, "peer", peer.String()}
		if a != nil {
			attrs = append(attrs, "session_id", a.sessionID, "target_node_id", a.targetNodeID)
		}
		r.logger.Debug("desktop relay: permission refused", attrs...)
		return false
	}
}

// onAllocationCreated returns the EventHandler.OnAllocationCreated of one
// transport. pion calls it once it holds the allocation the generator made,
// before it answers the Allocate: it records the allocation's client in the
// transport's client index and logs one Info line per allocation.
func (r *DesktopRelay) onAllocationCreated(transport string) func(src, dst net.Addr, protocol, userID, realm string, relayAddr net.Addr, requestedPort int) {
	return func(src, _ net.Addr, _, _, _ string, relayAddr net.Addr, _ int) {
		ua, ok := relayAddr.(*net.UDPAddr)
		if !ok {
			return
		}
		local := ua.AddrPort()
		local = netip.AddrPortFrom(local.Addr().Unmap(), local.Port())
		key := desktopRelayClientKey{transport: transport, addr: addrString(src)}

		r.mu.Lock()
		a := r.byRelay[local]
		if a == nil {
			// The allocation ended before pion reported it.
			r.mu.Unlock()
			return
		}
		a.client = key
		r.byClient[key] = append(r.byClient[key], a)
		r.mu.Unlock()

		r.logger.Info("desktop relay: allocation created",
			"session_id", a.sessionID,
			"target_node_id", a.targetNodeID,
			"transport", transport,
			"relayed_address", local.String(),
		)
	}
}

// addrString returns addr's text, "" for a nil addr.
func addrString(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return addr.String()
}

// desktopRelayServerConn is the UDP socket of the server over UDP. pion's
// read loop ends for good on any read error, so ReadFrom reads again after
// every error but a closed socket, as the mesh relay's dispatch loop does.
type desktopRelayServerConn struct {
	net.PacketConn
	logger *slog.Logger
}

// ReadFrom reads the next datagram, past every error but net.ErrClosed.
func (c *desktopRelayServerConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err == nil || errors.Is(err, net.ErrClosed) {
			return n, addr, err
		}
		c.logger.Debug("desktop relay: udp read failed", "error", err)
	}
}

// desktopRelayPionLogs hands pion's log lines to the relay's logger. It drops
// pion's Trace and Debug lines, which pion writes per packet, and passes its
// Info, Warn and Error lines on at Debug: pion calls many a thing a warning
// that a viewer causes, and the relay logs what an operator needs itself. No
// line pion writes holds a credential or a key.
type desktopRelayPionLogs struct{ log *slog.Logger }

// NewLogger implements logging.LoggerFactory.
func (f desktopRelayPionLogs) NewLogger(scope string) logging.LeveledLogger {
	return desktopRelayPionLogger{f.log.With("scope", scope)}
}

type desktopRelayPionLogger struct{ log *slog.Logger }

func (l desktopRelayPionLogger) line(severity, msg string) {
	l.log.Debug("desktop relay: pion: "+msg, "severity", severity)
}

func (l desktopRelayPionLogger) linef(severity, format string, args []any) {
	if l.log.Enabled(context.Background(), slog.LevelDebug) {
		l.line(severity, fmt.Sprintf(format, args...))
	}
}

func (l desktopRelayPionLogger) Trace(string)                      {}
func (l desktopRelayPionLogger) Tracef(string, ...any)             {}
func (l desktopRelayPionLogger) Debug(string)                      {}
func (l desktopRelayPionLogger) Debugf(string, ...any)             {}
func (l desktopRelayPionLogger) Info(msg string)                   { l.line("info", msg) }
func (l desktopRelayPionLogger) Infof(format string, args ...any)  { l.linef("info", format, args) }
func (l desktopRelayPionLogger) Warn(msg string)                   { l.line("warn", msg) }
func (l desktopRelayPionLogger) Warnf(format string, args ...any)  { l.linef("warn", format, args) }
func (l desktopRelayPionLogger) Error(msg string)                  { l.line("error", msg) }
func (l desktopRelayPionLogger) Errorf(format string, args ...any) { l.linef("error", format, args) }
