//go:build linux && (amd64 || arm64)

package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/interceptor"
	"github.com/pion/interceptor/pkg/cc"
	"github.com/pion/interceptor/pkg/gcc"
	"github.com/pion/interceptor/pkg/nack"
	"github.com/pion/interceptor/pkg/report"
	"github.com/pion/logging"
	"github.com/pion/rtcp"
	"github.com/pion/rtp"
	"github.com/pion/rtp/codecs"
	"github.com/pion/webrtc/v4"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/ifbind"
	"github.com/plexsphere/plexd/internal/nat"
)

// Only the builds that serve desktop sessions compile this file. The linker
// keeps the package initializers of pion, and the variables they fill, in every
// binary that imports it, even where nothing calls Connect.

const (
	// connectTimeout bounds Connect as a whole.
	connectTimeout = 30 * time.Second
	// lateCandidateTimeout is how long the negotiation stays open behind the
	// connected message. A viewer may still find a better path in that time.
	lateCandidateTimeout = 5 * time.Second
	// endedTimeout bounds the wait for the viewer to take the ended message.
	endedTimeout = time.Second
	// peerCloseTimeout bounds the wait for pion to let go. pion waits for its
	// callbacks, among them the one that hands a message to a source that may
	// hang, and for the name lookups of STUN servers, which it cannot cancel.
	peerCloseTimeout = 500 * time.Millisecond

	// A viewer that vanished is given up after the two timeouts together. pion's
	// own 5 s and 25 s would hold a key the viewer had pressed for half a minute.
	iceDisconnectedTimeout = 5 * time.Second
	iceFailedTimeout       = 10 * time.Second
	iceKeepaliveInterval   = 2 * time.Second

	// keyFrameInterval is the shortest time between two key frame requests. A key
	// frame is many times the size of any other.
	keyFrameInterval = 500 * time.Millisecond

	// The bitrate of the encoder, in kbit/s. The estimator's own lower bound does
	// not hold: its loss controller goes down to 100.
	startBitrate = 2000
	minBitrate   = 300
	maxBitrate   = 8000

	videoClockRate   = 90000
	videoPayloadType = 96
	// rtpPacketBytes is the size of an RTP packet, pion's own choice: it leaves
	// room for the headers below it in the smallest MTU a path is expected to
	// have.
	rtpPacketBytes = 1200

	// maxSCTPMessageBytes is the message size the offer names. pion would name 1
	// GiB, and a message past its 1 MiB receive buffer stalls all three channels.
	// Chrome names 256 KiB for itself. The contract's own, smaller limit is not
	// named here, because pion closes the channel on a message over this one
	// instead of dropping it.
	maxSCTPMessageBytes = 256 << 10
)

// The data channels, all of them ordered and reliable and created by the node.
const (
	channelControl   = "control"
	channelInput     = "input"
	channelClipboard = "clipboard"
)

var (
	errConnectTimeout = fmt.Errorf("no connection within %v", connectTimeout)
	errNoVideo        = errors.New("the viewer takes no video")
	errNoRelay        = errors.New("no bridge relays the stream")
)

// stepWaitingForICE is the step of an attach whose viewer answered and whose
// ICE has no candidate pair yet.
const stepWaitingForICE = "waiting for ICE"

// network is what ICE gathers candidates from and sends its checks to. Connect
// always uses hostNetwork; the tests alone connect over loopback.
type network struct {
	keep     func(iface string) bool
	loopback bool
	// reach reports whether the node sends checks to an address the viewer
	// named, to any address when nil. pion calls it from its own goroutine.
	reach func(net.IP) bool
	// mux, when set, holds the sockets the node gathers on, in place of one per
	// address of keep's interfaces.
	mux ice.UDPMux
	// listenMesh opens the socket of the relayed path, listenMeshSocket when
	// nil.
	listenMesh func(ctx context.Context, iface string, addr netip.Addr) (net.PacketConn, error)
	// listenHost opens the host's own sockets beside the mesh socket,
	// listenHostSockets when nil.
	listenHost func(opts ...ice.UDPMuxFromPortOption) (*ice.MultiUDPMuxDefault, error)
}

// hostNetwork is the host's network without loopback, the mesh interface, the
// virtual interfaces and the point-to-point ones. An address of a tunnel, the
// mesh's or another VPN's, is no path a viewer should take or learn.
func hostNetwork(meshInterface string) network {
	return network{
		keep: interfaceFilter(meshInterface, func(name string) (net.Flags, error) {
			iface, err := net.InterfaceByName(name)
			if err != nil {
				return 0, err
			}
			return iface.Flags, nil
		}),
		reach: func(ip net.IP) bool { return reachable(ip, routeType) },
	}
}

// limitedBroadcast is the IPv4 address that reaches every host on the network of
// the interface a packet leaves.
var limitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// reachable reports whether the node may send checks to an address a viewer
// named: only to one its kernel routes as unicast to another host. A loopback or
// unspecified address, or another of the node's own, reaches the node itself,
// and a multicast or broadcast one the hosts around it: a viewer could make the
// node send to a service that listens there for its own host or network alone.
// Go allows broadcast on every UDP socket, so the kernel would send to them. The
// kernel alone knows every broadcast address, since an interface can name one
// and older kernels take a network's first address as one too. typeOf returns
// the type of the kernel's route to an address; while it fails, no address is
// reachable.
func reachable(ip net.IP, typeOf func(net.IP) (int, error)) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr == limitedBroadcast {
		return false
	}
	routeType, err := typeOf(addr.AsSlice())
	return err == nil && routeType == unix.RTN_UNICAST
}

// routeType returns the type of the route the kernel takes to ip, as ip route
// get prints it. It asks at each call, since a network can come up while a
// viewer's candidates arrive.
func routeType(ip net.IP) (int, error) {
	routes, err := netlink.RouteGet(ip)
	if err != nil {
		return 0, err
	}
	if len(routes) == 0 {
		return 0, fmt.Errorf("the kernel names no route to %s", ip)
	}
	return routes[0].Type, nil
}

// interfaceFilter returns the filter over interface names, with flags to look up
// what pion does not hand over. pion calls it from several goroutines at once,
// so it keeps no state.
func interfaceFilter(meshInterface string, flags func(name string) (net.Flags, error)) func(string) bool {
	return func(name string) bool {
		if name == meshInterface || nat.IsVirtualInterface(name) {
			return false
		}
		f, err := flags(name)
		return err == nil && f&(net.FlagLoopback|net.FlagPointToPoint) == 0
	}
}

// Connect sets up the stream of src to the viewer behind n, whose hello was
// accepted: it sends ready and the offer, reads the answer, trickles candidates
// both ways, and sends connected once ICE and DTLS are up and the three data
// channels are open. The Stream it returns waits for its Start.
//
// With cfg.Relays it offers the relayed path as well: before ready it opens a
// socket on the node's mesh address, bound to the mesh interface, and a pinhole
// from it to each bridge whose mesh address is known. ICE gathers a host
// candidate on that socket beside the host's own, or alone with
// cfg.DirectPathDisabled. The node's own ICE never gets a TURN server: only the
// viewer uses the bridges' relays, and their relayed addresses reach the
// node's mesh socket.
//
// It gives up after 30 s, when ctx is done, and when the viewer leaves earlier.
// The error names the step it stopped at. src and n then stay the caller's to
// close, though n is closed already when the time ran out or ctx was canceled.
// An error that wraps ErrNoPath is the exception: the viewer answered and no
// candidate pair connected, because ICE failed or was still checking when the
// time ran out, or the stream had no path to offer. n is then still open, so
// the caller can decline the attach. From a successful return on both belong
// to the Stream, and ctx has no effect on it.
func Connect(ctx context.Context, n *Negotiation, src Source, cfg StreamConfig) (Stream, error) {
	return connect(ctx, n, src, cfg, hostNetwork(cfg.MeshInterface))
}

func connect(ctx context.Context, n *Negotiation, src Source, cfg StreamConfig, nw network) (Stream, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, connectTimeout, errConnectTimeout)
	defer cancel()
	// A write to a viewer that reads nothing would outlast ctx. Only the writes
	// end with ctx, so a viewer that does read can still be told why. A cut
	// that began ends before Connect returns: late, it would cut the caller's
	// decline short.
	defer whenDone(ctx, n.cutWrites)()

	urls := stunURLs(cfg.STUNServers, cfg.Logger)
	leg, relays, err := openMeshLeg(ctx, cfg, &nw)
	if err != nil {
		return nil, fmt.Errorf("%w: mesh socket: %w", ErrNoPath, err)
	}
	// The viewer learns of the STUN servers in any case, as the contract has
	// it, but a node that sends nothing to the viewer's addresses has no use
	// for its own reflexive address.
	pionURLs := urls
	if cfg.DirectPathDisabled {
		pionURLs = nil
	}
	s, err := newStream(n, src, cfg, pionURLs, nw)
	if err != nil {
		leg.close()
		return nil, fmt.Errorf("desktop: stream: create the peer connection: %w", err)
	}
	s.leg, s.relays, s.directPathDisabled = leg, relays, cfg.DirectPathDisabled
	if step, err := s.negotiate(ctx, urls); err != nil {
		ctxDone := ctx.Err() != nil
		if ctxDone {
			err = context.Cause(ctx)
		}
		// Decided before abandon, which can outlast the limit: an attach whose
		// ICE failed just before it found no path all the same.
		noPath := s.noPath(ctxDone, step, err)
		s.abandon()
		if noPath {
			return nil, fmt.Errorf("%w: %s: %w", ErrNoPath, step, err)
		}
		if ctx.Err() != nil {
			n.Close()
		}
		return nil, fmt.Errorf("desktop: stream: %s: %w", step, err)
	}
	s.workers.Go(s.trickle)
	s.workers.Go(s.watchViewer)
	return s, nil
}

// noPath reports whether an attach that ended at step with err found no path
// to its viewer: ICE failed after the answer, or the time ran out while ICE was
// still checking. ctxDone is whether the attach's ctx was done when it ended,
// and err then its cause. A viewer that left or never answered found no path
// either, but it learns nothing more, and an attach whose ctx was canceled has
// a caller that is done with it.
func (s *stream) noPath(ctxDone bool, step string, err error) bool {
	if step != stepWaitingForICE {
		return false
	}
	if ctxDone {
		return errors.Is(err, errConnectTimeout)
	}
	return s.iceFailed
}

// meshLeg is what an attach holds to offer the relayed path: the mux over the
// socket on the mesh address and, unless the direct path is off, over the
// host's own sockets, and the pinholes toward the bridges. Closing the mux
// closes every socket beneath it; pion only lets go of its part.
type meshLeg struct {
	mux      *ice.MultiUDPMuxDefault
	pinholes []func()
	log      *slog.Logger
}

// close closes the pinholes and the sockets, once. The pinholes go first, so
// none outlives the socket it opens the firewall for. A nil leg is no leg.
func (l *meshLeg) close() {
	if l == nil {
		return
	}
	for _, closePinhole := range l.pinholes {
		closePinhole()
	}
	if err := l.mux.Close(); err != nil {
		l.log.Debug("desktop: closing the sockets of the relayed path failed", "error", err)
	}
}

// openMeshLeg prepares the relayed path for cfg.Relays and changes nw to gather
// on it. It returns the relays ready offers, none when the path cannot be
// offered. That is an error only with the direct path off, which leaves the
// attach no path at all; otherwise the attach goes on as without an offer, and
// a Warn says why.
func openMeshLeg(ctx context.Context, cfg StreamConfig, nw *network) (*meshLeg, []Relay, error) {
	if len(cfg.Relays) == 0 {
		if cfg.DirectPathDisabled {
			return nil, nil, errNoRelay
		}
		return nil, nil, nil
	}
	listen := nw.listenMesh
	if listen == nil {
		listen = listenMeshSocket
	}
	socket, err := listen(ctx, cfg.MeshInterface, cfg.MeshAddr)
	if err != nil {
		if cfg.DirectPathDisabled {
			return nil, nil, err
		}
		cfg.Logger.Warn("desktop: no socket on the mesh address, the attach offers no relayed path",
			"address", cfg.MeshAddr, "interface", cfg.MeshInterface, "error", err)
		return nil, nil, nil
	}
	logs := pionLogs{cfg.Logger}
	// pion leaves out a loopback address of a mux of its own, but not of a
	// MultiUDPMuxDefault, so the mesh socket alone is wrapped in one as well.
	muxes := []ice.UDPMux{ice.NewUDPMuxDefault(ice.UDPMuxParams{Logger: logs.NewLogger("ice"), UDPConn: socket})}
	if cfg.DirectPathDisabled {
		nw.keep = func(string) bool { return false }
		nw.reach = bridgesOnly(cfg.Relays)
	} else {
		// With a mux pion takes every host candidate from it, so the host's own
		// sockets join the mux. The reflexive ones stay pion's: it opens a socket
		// of its own for each STUN server and each address keep keeps.
		opts := []ice.UDPMuxFromPortOption{
			ice.UDPMuxFromPortWithInterfaceFilter(nw.keep),
			ice.UDPMuxFromPortWithLogger(logs.NewLogger("ice")),
		}
		if nw.loopback {
			opts = append(opts, ice.UDPMuxFromPortWithLoopback())
		}
		listenHost := nw.listenHost
		if listenHost == nil {
			listenHost = listenHostSockets
		}
		host, err := listenHost(opts...)
		if err != nil {
			// pion gives up on all of them when one address refuses its bind, where
			// its own gathering leaves that address out. The direct path counts
			// for more than the relayed one.
			_ = muxes[0].Close()
			cfg.Logger.Warn("desktop: binding the host's addresses next to the mesh socket failed, the attach offers no relayed path",
				"error", err)
			return nil, nil, nil
		}
		muxes = append(muxes, host)
	}
	leg := &meshLeg{mux: ice.NewMultiUDPMuxDefault(muxes...), log: cfg.Logger}
	nw.mux = leg.mux

	local := socket.LocalAddr().(*net.UDPAddr).AddrPort()
	local = netip.AddrPortFrom(local.Addr().Unmap(), local.Port())
	for _, relay := range cfg.Relays {
		if !relay.MeshAddr.IsValid() || cfg.OpenPinhole == nil {
			continue
		}
		remote := relay.MeshAddr.Unmap()
		closePinhole, err := cfg.OpenPinhole(local, remote)
		if err != nil {
			cfg.Logger.Warn("desktop: opened no pinhole toward a bridge, the mesh policy may drop its relayed path",
				"remote", remote, "local", local, "relay_node_id", relay.NodeID, "error", err)
			continue
		}
		leg.pinholes = append(leg.pinholes, closePinhole)
	}
	return leg, cfg.Relays, nil
}

// listenMeshSocket opens the socket of the relayed path: on the node's mesh
// address, at a port the kernel picks, and bound to the mesh interface, so
// nothing of it leaves or arrives on another one.
func listenMeshSocket(ctx context.Context, iface string, addr netip.Addr) (net.PacketConn, error) {
	addr = addr.Unmap()
	network := "udp4"
	switch {
	case !addr.IsValid():
		return nil, errors.New("the node has no mesh address")
	case addr.Is6():
		network = "udp6"
	}
	lc := net.ListenConfig{Control: ifbind.Control(iface)}
	return lc.ListenPacket(ctx, network, netip.AddrPortFrom(addr, 0).String())
}

// listenHostSockets opens a socket on each address of the host that opts
// keep, at a port the kernel picks for each.
func listenHostSockets(opts ...ice.UDPMuxFromPortOption) (*ice.MultiUDPMuxDefault, error) {
	return ice.NewMultiUDPMuxFromPort(0, opts...)
}

// bridgesOnly admits the mesh addresses of the bridges that are known, and no
// other address.
func bridgesOnly(relays []Relay) func(net.IP) bool {
	var bridges []netip.Addr
	for _, relay := range relays {
		if relay.MeshAddr.IsValid() {
			bridges = append(bridges, relay.MeshAddr.Unmap())
		}
	}
	return func(ip net.IP) bool {
		addr, ok := netip.AddrFromSlice(ip)
		return ok && slices.Contains(bridges, addr.Unmap())
	}
}

// stunURLs returns the URL of each server, and leaves out with a log line what
// makes none. Entries of the local configuration were never checked, and one
// that pion refuses would otherwise end every attach.
func stunURLs(servers []string, logger *slog.Logger) []string {
	var urls []string
	for _, server := range servers {
		u, ok := stunURL(server)
		if !ok {
			logger.Warn("desktop: left out a STUN server that is not host:port", "server", server)
			continue
		}
		urls = append(urls, u)
	}
	return urls
}

func stunURL(server string) (url string, ok bool) {
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		return "", false
	}
	if p, err := strconv.ParseUint(port, 10, 16); err != nil || p == 0 {
		return "", false
	}
	if strings.Contains(host, ":") {
		// A zone means nothing to the viewer, who gets the same URL.
		if addr, err := netip.ParseAddr(host); err != nil || addr.Zone() != "" {
			return "", false
		}
	} else if host == "" || strings.ContainsFunc(host, notInHostname) {
		return "", false
	}
	return "stun:" + net.JoinHostPort(host, port), true
}

func notInHostname(r rune) bool {
	switch {
	case 'a' <= r && r <= 'z', 'A' <= r && r <= 'Z', '0' <= r && r <= '9', r == '-', r == '.', r == '_':
		return false
	}
	return true
}

// bitrateEstimator is the part of pion's bandwidth estimator a stream reads.
type bitrateEstimator interface {
	// GetTargetBitrate returns the estimate in bit/s.
	GetTargetBitrate() int
}

// stream is the Stream over one WebRTC connection.
//
// pion calls back from goroutines of its own and waits for them in its graceful
// close, so no callback ends the stream itself: each only reports over a
// channel.
type stream struct {
	src     Source
	n       *Negotiation
	log     *slog.Logger
	onInput func()

	pc        *webrtc.PeerConnection
	video     *webrtc.RTPTransceiver
	track     *webrtc.TrackLocalStaticRTP
	control   *webrtc.DataChannel
	input     *webrtc.DataChannel
	clipboard *webrtc.DataChannel
	estimator bitrateEstimator

	// pending counts what is still missing: the connection and the channels.
	pending  atomic.Int32
	up       chan struct{} // closed when nothing is missing any more
	lost     chan struct{} // closed when the viewer is gone
	lostOnce sync.Once
	lostWhy  string // set before lost is closed

	gathered chan *webrtc.ICECandidate // the node's candidates, nil after the last
	quiet    chan struct{}             // closed when nobody reads gathered any more

	// answered and early belong to the goroutine that reads n.
	answered bool
	early    []viewerMessage // candidates that came before the answer

	// leg is the relayed path's sockets and pinholes, nil without one. relays
	// are the bridges ready offers, and directPathDisabled what the target
	// says of the direct path.
	leg                *meshLeg
	relays             []Relay
	directPathDisabled bool
	// iceFailed, path and relayNodeID are set by negotiate: whether ICE failed
	// before the stream was up, and the path it runs over once it is.
	iceFailed   bool
	path        string
	relayNodeID string

	started        chan struct{} // closed by Start
	keyFrameWanted chan struct{} // capacity 1
	estimated      chan struct{} // capacity 1
	packetizer     rtp.Packetizer
	clock          rtpClock // belongs to sendEvents
	oversized      sync.Once

	mu       sync.Mutex
	received *string // the text the viewer's clipboard is known to hold
	detail   string
	done     chan struct{} // closed under mu
	closed   chan struct{} // closed when everything is closed
	workers  sync.WaitGroup
}

func newStream(n *Negotiation, src Source, cfg StreamConfig, urls []string, nw network) (*stream, error) {
	s := &stream{
		src:     src,
		n:       n,
		log:     cfg.Logger,
		onInput: cfg.OnInput,

		up:             make(chan struct{}),
		lost:           make(chan struct{}),
		gathered:       make(chan *webrtc.ICECandidate),
		quiet:          make(chan struct{}),
		started:        make(chan struct{}),
		keyFrameWanted: make(chan struct{}, 1),
		estimated:      make(chan struct{}, 1),
		packetizer: rtp.NewPacketizerWithOptions(rtpPacketBytes, &codecs.VP9Payloader{},
			rtp.NewRandomSequencer(), videoClockRate),
		done:   make(chan struct{}),
		closed: make(chan struct{}),
	}
	if s.onInput == nil {
		s.onInput = func() {}
	}
	pionAPI, err := s.newAPI(nw)
	if err != nil {
		return nil, err
	}
	var config webrtc.Configuration
	for _, u := range urls {
		config.ICEServers = append(config.ICEServers, webrtc.ICEServer{URLs: []string{u}})
	}
	if s.pc, err = pionAPI.NewPeerConnection(config); err != nil {
		return nil, err
	}
	if err := s.addMedia(); err != nil {
		s.abandon()
		return nil, err
	}
	return s, nil
}

// newAPI configures pion for one stream: the estimator belongs to a connection,
// so the configuration is not shared between two.
func (s *stream) newAPI(nw network) (*webrtc.API, error) {
	logs := pionLogs{s.log}

	var settings webrtc.SettingEngine
	settings.LoggerFactory = logs
	settings.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4, webrtc.NetworkTypeUDP6})
	settings.SetInterfaceFilter(nw.keep)
	settings.SetIncludeLoopbackCandidate(nw.loopback)
	if nw.mux != nil {
		settings.SetICEUDPMux(nw.mux)
	}
	if nw.reach != nil {
		// The filter holds for the candidates pion learns from the checks that
		// arrive as well.
		settings.SetRemoteIPFilter(func(ip net.IP) bool {
			if nw.reach(ip) {
				return true
			}
			s.log.Debug("desktop: refused a candidate of the viewer at an address the node does not send to",
				"address", ip)
			return false
		})
	}
	// A browser that hides its address behind a .local name is found through its
	// own connectivity checks, without a multicast query on the node's network.
	settings.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	settings.SetICETimeouts(iceDisconnectedTimeout, iceFailedTimeout, iceKeepaliveInterval)
	settings.SetSCTPMaxMessageSize(maxSCTPMessageBytes)

	var media webrtc.MediaEngine
	if err := media.RegisterCodec(webrtc.RTPCodecParameters{
		RTPCodecCapability: videoCodec(),
		PayloadType:        videoPayloadType,
	}, webrtc.RTPCodecTypeVideo); err != nil {
		return nil, err
	}

	// The last one registered sees a packet first. A packet, a retransmitted one
	// included, gets its transport-wide number before the estimator notes when it
	// left.
	var chain interceptor.Registry
	estimator, err := cc.NewInterceptor(func() (cc.BandwidthEstimator, error) {
		return gcc.NewSendSideBWE(
			gcc.SendSideBWEInitialBitrate(startBitrate*1000),
			gcc.SendSideBWEMinBitrate(minBitrate*1000),
			gcc.SendSideBWEMaxBitrate(maxBitrate*1000),
			// The pacer gcc has by default sends at 1.5 times the estimate, which
			// held a key frame back for 2.1 s at 2 Mbit/s. The encoder keeps the
			// bitrate, and nothing else shares the connection.
			gcc.SendSideBWEPacer(gcc.NewNoOpPacer()),
			gcc.WithLoggerFactory(logs),
		)
	})
	if err != nil {
		return nil, err
	}
	estimator.OnNewPeerConnection(func(_ string, e cc.BandwidthEstimator) {
		s.estimator = e
		e.OnTargetBitrateChange(func(int) { signal(s.estimated) })
	})
	chain.Add(estimator)
	if err := webrtc.ConfigureTWCCHeaderExtensionSender(&media, &chain); err != nil {
		return nil, err
	}
	responder, err := nack.NewResponderInterceptor(nack.WithResponderLoggerFactory(logs))
	if err != nil {
		return nil, err
	}
	chain.Add(responder)
	reports, err := report.NewSenderInterceptor(report.WithSenderLoggerFactory(logs))
	if err != nil {
		return nil, err
	}
	chain.Add(reports)

	return webrtc.NewAPI(
		webrtc.WithSettingEngine(settings),
		webrtc.WithMediaEngine(&media),
		webrtc.WithInterceptorRegistry(&chain),
	), nil
}

// videoCodec is the one codec of the offer, with the feedback the node acts on.
func videoCodec() webrtc.RTPCodecCapability {
	return webrtc.RTPCodecCapability{
		MimeType:    webrtc.MimeTypeVP9,
		ClockRate:   videoClockRate,
		SDPFmtpLine: "profile-id=0",
		RTCPFeedback: []webrtc.RTCPFeedback{
			{Type: webrtc.TypeRTCPFBNACK},
			{Type: webrtc.TypeRTCPFBNACK, Parameter: "pli"},
			{Type: webrtc.TypeRTCPFBCCM, Parameter: "fir"},
			// The header extension alone brings no feedback, and without it the
			// estimate would never move.
			{Type: webrtc.TypeRTCPFBTransportCC},
		},
	}
}

// addMedia adds the video track and the three channels, and the callbacks.
func (s *stream) addMedia() error {
	track, err := webrtc.NewTrackLocalStaticRTP(videoCodec(), "screen", "desktop")
	if err != nil {
		return err
	}
	s.track = track
	s.video, err = s.pc.AddTransceiverFromTrack(track, webrtc.RTPTransceiverInit{
		Direction: webrtc.RTPTransceiverDirectionSendonly,
	})
	if err != nil {
		return err
	}

	channels := []struct {
		label     string
		onMessage func(webrtc.DataChannelMessage)
		field     **webrtc.DataChannel
	}{
		{channelControl, nil, &s.control},
		{channelInput, s.takeInput, &s.input},
		{channelClipboard, s.takeClipboard, &s.clipboard},
	}
	s.pending.Store(int32(len(channels)) + 1)
	for _, c := range channels {
		// No options means ordered and reliable.
		channel, err := s.pc.CreateDataChannel(c.label, nil)
		if err != nil {
			return err
		}
		channel.OnOpen(s.arrived)
		channel.OnMessage(c.onMessage)
		*c.field = channel
	}

	connected := sync.OnceFunc(s.arrived)
	s.pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		switch state {
		case webrtc.PeerConnectionStateConnected:
			connected()
		case webrtc.PeerConnectionStateFailed:
			s.lose("the connection to the viewer failed")
		case webrtc.PeerConnectionStateClosed:
			s.lose("the viewer closed the stream")
		}
	})
	s.pc.OnICECandidate(func(c *webrtc.ICECandidate) {
		select {
		case s.gathered <- c:
		case <-s.quiet:
		}
	})
	return nil
}

// arrived notes that the connection or one of the channels came up.
func (s *stream) arrived() {
	if s.pending.Add(-1) == 0 {
		close(s.up)
	}
}

// lose notes that the viewer is gone.
func (s *stream) lose(why string) {
	s.lostOnce.Do(func() {
		s.lostWhy = why
		close(s.lost)
	})
}

// negotiate runs the negotiation from ready to connected. step names what it was
// at when it failed.
func (s *stream) negotiate(ctx context.Context, urls []string) (step string, err error) {
	if err := s.n.ready(urls, s.relays, readyPaths(s.relays, s.directPathDisabled)); err != nil {
		return "ready", err
	}
	if err := s.offer(); err != nil {
		return "offer", err
	}
	for {
		select {
		case <-s.up:
			s.path, s.relayNodeID = s.selectedPath()
			if err := s.n.connected(s.path); err != nil {
				return "connected", err
			}
			return "", nil
		case c := <-s.gathered:
			if err := s.sendCandidate(c); err != nil {
				return "candidate", err
			}
		case msg := <-s.n.messages:
			if err := s.take(msg); err != nil {
				return "answer", err
			}
		case <-s.n.Gone():
			return s.waitingFor(), s.n.readErr
		case <-s.lost:
			// pion sets the ICE state before it reports the connection's.
			s.iceFailed = s.pc.ICEConnectionState() == webrtc.ICEConnectionStateFailed
			return s.waitingFor(), errors.New(s.lostWhy)
		case <-ctx.Done():
			return s.waitingFor(), ctx.Err()
		}
	}
}

// selectedPath names the path of the selected candidate pair, from the remote
// candidate's address: relay with the bridge's node id at an offered bridge's
// mesh address, and direct elsewhere. A relayed remote candidate of no known
// bridge's address is the exception, which pathOf attributes.
func (s *stream) selectedPath() (path, relayNodeID string) {
	pair, err := s.pc.SCTP().Transport().ICETransport().GetSelectedCandidatePair()
	if err != nil || pair == nil || pair.Remote == nil {
		s.log.Debug("desktop: the selected candidate pair is unknown, the stream counts as direct", "error", err)
		return api.DesktopPathDirect, ""
	}
	path, relayNodeID, guessed := pathOf(*pair.Remote, s.relays)
	switch {
	case !guessed:
	case relayNodeID != "":
		s.log.Warn("desktop: the viewer's relayed candidate is at an address of no known bridge, the stream names the first bridge whose mesh address is unknown",
			"address", pair.Remote.Address, "relay_node_id", relayNodeID)
	default:
		s.log.Warn("desktop: the viewer's relayed candidate is at an address of no offered bridge, the stream counts as direct",
			"address", pair.Remote.Address)
	}
	return path, relayNodeID
}

// pathOf names the path over a selected pair whose remote candidate is remote.
// A remote at an offered bridge's mesh address is that bridge's relay, whatever
// its type: a check the bridge relayed may arrive before the viewer names the
// candidate, which makes it peer reflexive. A relayed remote at an address of
// no known bridge is relayed by a bridge whose mesh address the node does not
// know, the first of the offer, or by none the node offered when it knows them
// all. guessed is true for both: the caller says so.
func pathOf(remote webrtc.ICECandidate, relays []Relay) (path, relayNodeID string, guessed bool) {
	if addr, err := netip.ParseAddr(remote.Address); err == nil {
		for _, relay := range relays {
			if relay.MeshAddr.IsValid() && relay.MeshAddr.Unmap() == addr.Unmap() {
				return api.DesktopPathRelay, relay.NodeID, false
			}
		}
	}
	if remote.Typ != webrtc.ICECandidateTypeRelay || len(relays) == 0 {
		return api.DesktopPathDirect, "", false
	}
	for _, relay := range relays {
		if !relay.MeshAddr.IsValid() {
			return api.DesktopPathRelay, relay.NodeID, true
		}
	}
	return api.DesktopPathDirect, "", true
}

func (s *stream) offer() error {
	offer, err := s.pc.CreateOffer(nil)
	if err != nil {
		return err
	}
	if err := s.pc.SetLocalDescription(offer); err != nil {
		return err
	}
	return s.n.offer(offer.SDP)
}

// waitingFor names the part of the connection that is not up yet, for the log.
func (s *stream) waitingFor() string {
	if !s.answered {
		return "waiting for the answer"
	}
	switch s.pc.ICEConnectionState() {
	case webrtc.ICEConnectionStateConnected, webrtc.ICEConnectionStateCompleted:
	default:
		return stepWaitingForICE
	}
	if s.pc.SCTP().Transport().State() != webrtc.DTLSTransportStateConnected {
		return "waiting for DTLS"
	}
	return "waiting for the data channels"
}

// sendCandidate sends a candidate of the node, or the end of them for nil.
func (s *stream) sendCandidate(c *webrtc.ICECandidate) error {
	if c == nil {
		return s.n.candidate("", nil, nil)
	}
	init := c.ToJSON()
	return s.n.candidate(init.Candidate, init.SDPMid, init.SDPMLineIndex)
}

// take applies a message of the viewer. Only the first answer counts, and only a
// bad answer is an error: a candidate that is of no use leaves the others. An
// answer that takes no video is a bad one, so no viewer is connected to a stream
// it cannot show.
func (s *stream) take(msg viewerMessage) error {
	switch msg.Type {
	case messageAnswer:
		if s.answered {
			return nil
		}
		if err := s.pc.SetRemoteDescription(webrtc.SessionDescription{
			Type: webrtc.SDPTypeAnswer,
			SDP:  msg.SDP,
		}); err != nil {
			return err
		}
		if err := s.takesVideo(); err != nil {
			return err
		}
		s.answered = true
		for _, candidate := range s.early {
			s.addCandidate(candidate)
		}
		s.early = nil
	case messageCandidate:
		if !s.answered {
			// pion refuses a candidate before the answer.
			s.early = append(s.early, msg)
			return nil
		}
		s.addCandidate(msg)
	}
	return nil
}

// takesVideo returns an error unless the answer lets the video through. pion
// refuses an answer without VP9 only while its video section is open. A viewer
// without a codec in common rejects the section instead, and one may answer
// inactive. pion takes both and drops every frame without an error.
func (s *stream) takesVideo() error {
	answer, err := s.pc.RemoteDescription().Unmarshal()
	if err != nil {
		return err
	}
	for _, media := range answer.MediaDescriptions {
		if mid, _ := media.Attribute("mid"); mid != s.video.Mid() {
			continue
		}
		if media.MediaName.Port.Value == 0 {
			return fmt.Errorf("%w: it rejected the video section", errNoVideo)
		}
		// The direction of the section counts, then the one of the session, as
		// pion reads them. Without either it is sendrecv.
		var direction string
		for _, attribute := range slices.Concat(media.Attributes, answer.Attributes) {
			switch attribute.Key {
			case "sendrecv", "sendonly", "recvonly", "inactive":
				if direction == "" {
					direction = attribute.Key
				}
			}
		}
		switch direction {
		case "", "sendrecv", "recvonly":
			return nil
		}
		return fmt.Errorf("%w: it answered %s", errNoVideo, direction)
	}
	return fmt.Errorf("%w: its answer has no video", errNoVideo)
}

func (s *stream) addCandidate(msg viewerMessage) {
	err := s.pc.AddICECandidate(webrtc.ICECandidateInit{
		Candidate:     msg.Candidate,
		SDPMid:        &msg.SDPMid,
		SDPMLineIndex: &msg.SDPMLineIndex,
	})
	if err != nil {
		s.log.Debug("desktop: ignored a candidate of the viewer", "error", err)
	}
}

// trickle goes on with the candidates of both sides after connected, and closes
// the negotiation when the viewer does or the time for it is up.
func (s *stream) trickle() {
	defer s.n.Close()
	defer close(s.quiet)
	timeout := time.NewTimer(lateCandidateTimeout)
	defer timeout.Stop()
	for {
		select {
		case c := <-s.gathered:
			// A viewer that has gone meanwhile needs no more candidates.
			_ = s.sendCandidate(c)
		case msg := <-s.n.messages:
			_ = s.take(msg)
		case <-s.n.Gone():
			return
		case <-timeout.C:
			return
		case <-s.done:
			return
		}
	}
}

// watchViewer ends the stream when the viewer is gone.
func (s *stream) watchViewer() {
	select {
	case <-s.lost:
		s.end("", s.lostWhy)
	case <-s.done:
	}
}

// abandon closes a peer connection that never became a stream.
func (s *stream) abandon() {
	s.finish("")
	close(s.quiet)
	s.closePeer()
}

// Path implements Stream. It is set before Connect returns the stream.
func (s *stream) Path() (path, relayNodeID string) {
	return s.path, s.relayNodeID
}

// Start implements Stream.
func (s *stream) Start() {
	s.src.SetBitrate(startBitrate)
	s.src.Start()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended() {
		return
	}
	close(s.started)
	s.workers.Go(s.sendEvents)
	s.workers.Go(s.readFeedback)
	s.workers.Go(s.requestKeyFrames)
	s.workers.Go(s.followEstimate)
}

// sendEvents sends what the source yields. pion must not get a frame before the
// connection is up: it would drop the first key frame without an error.
func (s *stream) sendEvents() {
	events := s.src.Events()
	for {
		select {
		case <-s.done:
			return
		case event, ok := <-events:
			if !ok {
				s.end(api.TerminatedByPlexdClose, "the screen ended")
				return
			}
			switch event := event.(type) {
			case FrameEvent:
				s.sendFrame(event)
			case ClipboardEvent:
				s.sendClipboard(event.Text)
			case EndedEvent:
				s.end(api.TerminatedByPlexdClose, "the screen ended: "+event.Detail)
				return
			}
		}
	}
}

func (s *stream) sendFrame(frame FrameEvent) {
	// Packetize adds a frame's duration after the frame, which is not known yet,
	// so the clock moves before it.
	s.packetizer.SkipSamples(s.clock.advance(frame.CaptureTime))
	for _, packet := range s.packetizer.Packetize(frame.Data, 0) {
		// The rest of the frame goes out still: the viewer asks for what it
		// misses, or for a key frame. It learns of a lost packet from a later
		// one only, so the lost tail of the last frame of a still screen stays
		// lost. The node relies on the viewer to ask for a key frame when a
		// frame stays incomplete, as a browser does within its frame timeout.
		if err := s.track.WriteRTP(packet); err != nil {
			s.log.Debug("desktop: sending a packet failed", "error", err)
		}
	}
}

// rtpClock turns the capture times of a stream into steps of its RTP clock.
type rtpClock struct {
	running bool
	last    int64
}

// advance returns by how much the RTP clock moves up to a frame captured at t: 0
// for the first frame, and at least 1 for each one after it, since two frames
// with one timestamp would be one frame to the viewer. A step past half the range
// of the timestamp, 6.6 hours without a change, would read as a step back.
func (c *rtpClock) advance(t time.Duration) uint32 {
	// In microseconds, because nanoseconds times the rate overflow once the host
	// is up for 28 hours.
	ticks := t.Microseconds() * (videoClockRate / 1000) / 1000
	if !c.running {
		c.running, c.last = true, ticks
		return 0
	}
	step := max(ticks-c.last, 1)
	c.last += step
	return uint32(min(step, math.MaxInt32))
}

// sendClipboard sends a text that was copied on the screen, unless it is the one
// the viewer sent last: the screen's clipboard changed because of it.
func (s *stream) sendClipboard(text string) {
	data, ok := EncodeClipboard(text)
	if !ok {
		s.log.Debug("desktop: a copied text does not fit in a clipboard message", "bytes", len(text))
		return
	}
	s.mu.Lock()
	echo := s.received != nil && *s.received == text
	if !echo {
		// The viewer's clipboard holds this text from here on, so the one it sent
		// is news again when it is copied on the screen.
		s.received = nil
	}
	s.mu.Unlock()
	if echo {
		return
	}
	if err := s.clipboard.SendText(string(data)); err != nil {
		s.log.Debug("desktop: sending the clipboard failed", "error", err)
	}
}

// readFeedback reads what the viewer reports about the video. The interceptors
// see the reports only while somebody reads: the retransmissions and the estimate
// depend on this loop as well.
func (s *stream) readFeedback() {
	for {
		packets, _, err := s.video.Sender().ReadRTCP()
		switch {
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrClosedPipe):
			return
		case err != nil:
			// One report that cannot be read does not end the others.
			s.log.Debug("desktop: ignored a report of the viewer", "error", err)
			continue
		}
		for _, packet := range packets {
			switch packet.(type) {
			case *rtcp.PictureLossIndication, *rtcp.FullIntraRequest:
				signal(s.keyFrameWanted)
			}
		}
	}
}

// requestKeyFrames passes the viewer's requests on, at most one per
// keyFrameInterval. A request in between waits in the channel for the end of the
// interval: the key frame on its way may be the one the viewer lost.
func (s *stream) requestKeyFrames() {
	for {
		select {
		case <-s.keyFrameWanted:
			s.src.RequestKeyFrame()
		case <-s.done:
			return
		}
		select {
		case <-time.After(keyFrameInterval):
		case <-s.done:
			return
		}
	}
}

// followEstimate hands the estimate to the encoder when it moved by a tenth or
// reached one of its bounds. The estimator reports each change from a goroutine
// of its own, in no order, so the estimate is read here.
func (s *stream) followEstimate() {
	current := startBitrate
	for {
		select {
		case <-s.estimated:
		case <-s.done:
			return
		}
		next := min(max(s.estimator.GetTargetBitrate()/1000, minBitrate), maxBitrate)
		moved := 10*max(next-current, current-next) >= current
		if moved || next != current && (next == minBitrate || next == maxBitrate) {
			current = next
			s.src.SetBitrate(current)
		}
	}
}

func (s *stream) takeInput(msg webrtc.DataChannelMessage) {
	if !s.admit(channelInput, msg) {
		return
	}
	if input, ok := ParseInput(msg.Data); ok {
		s.src.Input(input)
	}
}

func (s *stream) takeClipboard(msg webrtc.DataChannelMessage) {
	if !s.admit(channelClipboard, msg) {
		return
	}
	text, ok := ParseClipboard(msg.Data)
	if !ok {
		return
	}
	s.mu.Lock()
	s.received = &text
	s.mu.Unlock()
	s.src.SetClipboard(text)
}

// admit counts a message of the viewer as its input and reports whether it may go
// on to the source. A message that came before Start waits for it, since the
// source is idle until then, and one that comes after the end is dropped.
func (s *stream) admit(channel string, msg webrtc.DataChannelMessage) bool {
	s.onInput()
	if len(msg.Data) > MaxChannelMessageBytes {
		s.oversized.Do(func() {
			s.log.Warn("desktop: dropped a message of the viewer over the size limit",
				"channel", channel, "bytes", len(msg.Data), "limit", MaxChannelMessageBytes)
		})
		return false
	}
	select {
	case <-s.started:
		return !s.ended()
	case <-s.done:
		return false
	}
}

// End implements Stream.
func (s *stream) End(reason string) {
	s.end(reason, "plexd ended it: "+reason)
	<-s.closed
}

// Done implements Stream.
func (s *stream) Done() <-chan struct{} { return s.done }

// Detail implements Stream.
func (s *stream) Detail() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.detail
}

func (s *stream) ended() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

// finish marks the stream as ended. It returns false when it was already.
func (s *stream) finish(detail string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended() {
		return false
	}
	s.detail = detail
	close(s.done)
	return true
}

// end ends the stream, unless it ended already, and closes everything in the
// background: the caller may be one of the goroutines that are waited for. reason
// is what the viewer is told; it is empty when the viewer is gone.
func (s *stream) end(reason, detail string) {
	if s.finish(detail) {
		go s.close(reason)
	}
}

func (s *stream) close(reason string) {
	defer close(s.closed)
	told := func() {}
	if reason != "" {
		told = s.tellEnded(reason)
	}
	// The source lets go of the viewer's keys and the screen while the viewer
	// still reads why, and both together stay within the time a session has to
	// close.
	var source sync.WaitGroup
	source.Go(func() {
		if err := s.src.Close(); err != nil {
			s.log.Warn("desktop: closing the screen failed", "error", err)
		}
	})
	told()
	s.n.Close()
	s.closePeer()
	source.Wait()
	s.workers.Wait()
}

// tellEnded sends the ended message. The function it returns waits until the
// viewer has it, because closing the connection at once would lose it.
func (s *stream) tellEnded(reason string) (wait func()) {
	drained := make(chan struct{}, 1)
	s.control.OnBufferedAmountLow(func() { signal(drained) })
	// Two strings always encode.
	message, _ := json.Marshal(struct {
		Type   string `json:"type"`
		Reason string `json:"reason"`
	}{"ended", reason})
	if err := s.control.SendText(string(message)); err != nil {
		s.log.Debug("desktop: sending the end of the stream failed", "error", err)
		return func() {}
	}
	return func() {
		select {
		case <-drained:
		case <-s.lost:
		case <-time.After(endedTimeout):
		}
	}
}

// closePeer closes the peer connection and waits for pion's goroutines, then
// the relayed path's sockets and pinholes, which pion leaves open. It must not
// run on one of pion's goroutines.
func (s *stream) closePeer() {
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		if err := s.pc.GracefulClose(); err != nil {
			s.log.Debug("desktop: closing the peer connection failed", "error", err)
		}
	}()
	select {
	case <-closed:
	case <-time.After(peerCloseTimeout):
	}
	s.leg.close()
}

// signal puts a value in a channel of capacity 1 unless it holds one.
func signal(c chan<- struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// whenDone runs f in a goroutine of its own once ctx is done, as
// context.AfterFunc does. The stop it returns waits for an f that ctx started
// already, so that after stop f has run to its end or never runs. A second stop
// returns at once.
func whenDone(ctx context.Context, f func()) (stop func()) {
	ran := make(chan struct{})
	stopRun := context.AfterFunc(ctx, func() {
		defer close(ran)
		f()
	})
	return sync.OnceFunc(func() {
		if !stopRun() {
			<-ran
		}
	})
}

// pionLogs passes pion's log lines on at Debug, whatever pion thinks of them: it
// calls many a thing an error that a viewer causes by leaving. Without it they
// would go to stderr.
type pionLogs struct{ log *slog.Logger }

// NewLogger implements logging.LoggerFactory.
func (f pionLogs) NewLogger(scope string) logging.LeveledLogger {
	return pionLogger{f.log.With("scope", scope)}
}

type pionLogger struct{ log *slog.Logger }

func (l pionLogger) line(severity, msg string) {
	l.log.Debug("desktop: pion: "+msg, "severity", severity)
}

func (l pionLogger) linef(severity, format string, args []any) {
	if l.log.Enabled(context.Background(), slog.LevelDebug) {
		l.line(severity, fmt.Sprintf(format, args...))
	}
}

// Trace lines are written per packet.
func (l pionLogger) Trace(string)          {}
func (l pionLogger) Tracef(string, ...any) {}

func (l pionLogger) Debug(msg string)                  { l.line("debug", msg) }
func (l pionLogger) Debugf(format string, args ...any) { l.linef("debug", format, args) }
func (l pionLogger) Info(msg string)                   { l.line("info", msg) }
func (l pionLogger) Infof(format string, args ...any)  { l.linef("info", format, args) }
func (l pionLogger) Warn(msg string)                   { l.line("warn", msg) }
func (l pionLogger) Warnf(format string, args ...any)  { l.linef("warn", format, args) }
func (l pionLogger) Error(msg string)                  { l.line("error", msg) }
func (l pionLogger) Errorf(format string, args ...any) { l.linef("error", format, args) }
