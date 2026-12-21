//go:build linux && (amd64 || arm64)

package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"
	"github.com/pion/turn/v5"
	"github.com/pion/webrtc/v4"

	"github.com/plexsphere/plexd/internal/api"
)

// The addresses of the relayed path's tests. Linux routes all of 127.0.0.0/8
// to lo, so each plays a host of its own.
var (
	// nodeMeshAddr is the node's mesh address, the one lo carries.
	nodeMeshAddr = netip.MustParseAddr("127.0.0.1")
	// bridgeMeshAddr and otherBridgeMeshAddr are bridges' mesh addresses.
	bridgeMeshAddr      = netip.MustParseAddr("127.0.0.2")
	otherBridgeMeshAddr = netip.MustParseAddr("127.0.0.3")
	// strangerAddr is no offered bridge's address.
	strangerAddr = netip.MustParseAddr("127.0.0.4")
)

// The node ids of the tests' bridges.
const (
	bridgeA = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1"
	bridgeB = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c2"
	bridgeC = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c3"
	bridgeD = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c4"
)

// What the tests' TURN server admits.
const (
	relayUsername   = "1:1797689600:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0"
	relayCredential = "dGVzdCBjcmVkZW50aWFsIG9mIHRoZSBicmlkZ2UgICA="
)

// relay returns an offer entry for the bridge id at mesh, an invalid address
// for one the node does not know.
func relay(id string, mesh netip.Addr) Relay {
	return Relay{
		NodeID:     id,
		MeshAddr:   mesh,
		URLs:       []string{"turn:203.0.113.50:3478?transport=udp"},
		Username:   relayUsername,
		Credential: relayCredential,
	}
}

// meshInterface returns the interface the tests bind the mesh socket to: lo,
// once a socket bound to it opened. A kernel before 5.7 asks for CAP_NET_RAW
// to bind a socket to an interface.
func meshInterface(t *testing.T) string {
	t.Helper()
	socket, err := listenMeshSocket(t.Context(), "lo", nodeMeshAddr)
	if errors.Is(err, syscall.EPERM) {
		t.Skipf("bind a socket to lo: %v; a Linux kernel before 5.7 asks for CAP_NET_RAW", err)
	}
	if err != nil {
		t.Fatalf("bind a socket to lo: %v", err)
	}
	_ = socket.Close()
	return "lo"
}

// meshSockets opens the mesh sockets of a test as plexd does, and keeps their
// addresses.
type meshSockets struct {
	mu    sync.Mutex
	local []netip.AddrPort
}

func (m *meshSockets) listen(ctx context.Context, iface string, addr netip.Addr) (net.PacketConn, error) {
	socket, err := listenMeshSocket(ctx, iface, addr)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.local = append(m.local, socket.LocalAddr().(*net.UDPAddr).AddrPort())
	return socket, nil
}

func (m *meshSockets) opened() []netip.AddrPort {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.local)
}

// one returns the one socket a test opened.
func (m *meshSockets) one(t *testing.T) netip.AddrPort {
	t.Helper()
	opened := m.opened()
	if len(opened) != 1 {
		t.Fatalf("%d mesh sockets opened, want one", len(opened))
	}
	return opened[0]
}

// memoryConn is a socket on the mesh address of a synctest bubble: it has an
// address, takes what is sent and drops it, and receives nothing until it is
// closed.
type memoryConn struct {
	addr   *net.UDPAddr
	closed chan struct{}
	once   sync.Once
}

func newMemoryConn(addr netip.AddrPort) *memoryConn {
	return &memoryConn{addr: net.UDPAddrFromAddrPort(addr), closed: make(chan struct{})}
}

func (c *memoryConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}

func (c *memoryConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
		return len(p), nil
	}
}

func (c *memoryConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *memoryConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

func (c *memoryConn) LocalAddr() net.Addr              { return c.addr }
func (c *memoryConn) SetDeadline(time.Time) error      { return nil }
func (c *memoryConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memoryConn) SetWriteDeadline(time.Time) error { return nil }

// memoryMesh is noNetwork with a memoryConn as the mesh socket.
func memoryMesh(socket *memoryConn) network {
	nw := noNetwork
	nw.listenMesh = func(context.Context, string, netip.Addr) (net.PacketConn, error) { return socket, nil }
	return nw
}

// pinholeLog records the pinholes an attach opens and how often each closes.
type pinholeLog struct {
	// fail makes the pinhole to an address fail.
	fail map[netip.Addr]error
	// onOpen runs in OpenPinhole before it records.
	onOpen func()
	// closeTakes is how long a close takes, as one that applies the rules
	// again may.
	closeTakes time.Duration

	mu     sync.Mutex
	opened []string
	closes map[string]int
}

func newPinholeLog() *pinholeLog { return &pinholeLog{closes: map[string]int{}} }

func (p *pinholeLog) open(local netip.AddrPort, remote netip.Addr) (func(), error) {
	if p.onOpen != nil {
		p.onOpen()
	}
	if err := p.fail[remote]; err != nil {
		return nil, err
	}
	key := local.String() + " -> " + remote.String()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.opened = append(p.opened, key)
	return func() {
		time.Sleep(p.closeTakes)
		p.mu.Lock()
		defer p.mu.Unlock()
		p.closes[key]++
	}, nil
}

// check fails the test unless the pinholes opened are want, each closed times
// times.
func (p *pinholeLog) check(t *testing.T, want []string, times int) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if !slices.Equal(p.opened, want) {
		t.Errorf("pinholes opened = %q, want %q", p.opened, want)
	}
	for _, key := range p.opened {
		if p.closes[key] != times {
			t.Errorf("the pinhole %s closed %d times, want %d", key, p.closes[key], times)
		}
	}
}

// stunServer answers STUN binding requests on loopback, and counts them and
// keeps the address each came from.
type stunServer struct {
	conn     net.PacketConn
	requests atomic.Int32

	mu   sync.Mutex
	from []netip.AddrPort
}

func newSTUNServer(t *testing.T) *stunServer {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &stunServer{conn: conn}
	var serving sync.WaitGroup
	serving.Go(func() {
		buf := make([]byte, 1500)
		for {
			size, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			s.requests.Add(1)
			udp := from.(*net.UDPAddr)
			source := udp.AddrPort()
			s.mu.Lock()
			s.from = append(s.from, netip.AddrPortFrom(source.Addr().Unmap(), source.Port()))
			s.mu.Unlock()
			request := &stun.Message{Raw: append([]byte{}, buf[:size]...)}
			if request.Decode() != nil || request.Type != stun.BindingRequest {
				continue
			}
			response, err := stun.Build(stun.NewTransactionIDSetter(request.TransactionID), stun.BindingSuccess,
				&stun.XORMappedAddress{IP: udp.IP, Port: udp.Port}, stun.Fingerprint)
			if err == nil {
				_, _ = conn.WriteTo(response.Raw, from)
			}
		}
	})
	t.Cleanup(func() {
		_ = conn.Close()
		serving.Wait()
	})
	return s
}

func (s *stunServer) address() string { return s.conn.LocalAddr().String() }

// sources returns the addresses the requests came from, in the order they
// came.
func (s *stunServer) sources() []netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.from)
}

// startBridge starts a TURN server on loopback that stands in for a bridge: it
// admits relayUsername with relayCredential under the realm plexsphere, and
// relays from bridgeMeshAddr. It returns the URL of its UDP port.
func startBridge(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, err := turn.NewServer(turn.ServerConfig{
		Realm:         "plexsphere",
		LoggerFactory: pionLogs{slog.New(slog.DiscardHandler)},
		AuthHandler: func(ra *turn.RequestAttributes) (string, []byte, bool) {
			if ra.Username != relayUsername {
				return "", nil, false
			}
			return relayUsername, turn.GenerateAuthKey(relayUsername, "plexsphere", relayCredential), true
		},
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn: conn,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
				RelayAddress: bridgeMeshAddr.AsSlice(),
				Address:      bridgeMeshAddr.String(),
			},
		}},
	})
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return "turn:" + conn.LocalAddr().String() + "?transport=udp"
}

// candidate is the part of a trickled candidate the tests look at. Its related
// address is not: pion names 0.0.0.0:9 for that of every reflexive candidate.
type candidate struct {
	typ     string
	address netip.Addr
	port    uint16
}

func parseCandidate(t *testing.T, line string) candidate {
	t.Helper()
	fields := strings.Fields(line)
	if len(fields) < 8 || fields[2] != "udp" || fields[6] != "typ" {
		t.Fatalf("candidate %q is no UDP candidate", line)
	}
	c := candidate{typ: fields[7], address: netip.MustParseAddr(fields[4]).Unmap()}
	port, err := strconv.ParseUint(fields[5], 10, 16)
	if err != nil {
		t.Fatalf("candidate %q: %v", line, err)
	}
	c.port = uint16(port)
	return c
}

// gathered is what a viewer that never answers learns of the node.
type gathered struct {
	ready      nodeMessage
	candidates []candidate
}

// kinds returns the candidates as their types and addresses, sorted.
func (g gathered) kinds() []string {
	var out []string
	for _, c := range g.candidates {
		out = append(out, c.typ+" "+c.address.String())
	}
	slices.Sort(out)
	return out
}

// relayGather runs an attach with cfg over nw up to the end of the node's
// candidates and returns them with the ready message.
func relayGather(t *testing.T, cfg StreamConfig, nw network) gathered {
	t.Helper()
	node, conn := net.Pipe()
	messages := deafViewer(t, conn)
	n := NewNegotiation(node)
	defer n.Close()
	logger, _ := newTestLogger()
	cfg.Logger = logger
	failed := make(chan error, 1)
	go func() {
		_, err := connect(t.Context(), n, newFakeSource(), cfg, nw)
		failed <- err
	}()
	var g gathered
	for {
		msg := receive(t, "the end of the candidates", messages)
		if msg.Type == messageReady {
			g.ready = msg
		}
		if msg.Type != messageCandidate {
			continue
		}
		if msg.Candidate == "" {
			break
		}
		g.candidates = append(g.candidates, parseCandidate(t, msg.Candidate))
	}
	_ = conn.Close()
	if err := receive(t, "connect", failed); !errors.Is(err, errViewerGone) {
		t.Errorf("connect = %v, want %v", err, errViewerGone)
	}
	return g
}

// iceServers decodes ready's ice_servers.
func iceServers(t *testing.T, ready nodeMessage) []iceServer {
	t.Helper()
	var servers []iceServer
	if err := json.Unmarshal(ready.ICEServers, &servers); err != nil {
		t.Fatalf("ice_servers: %v", err)
	}
	return servers
}

// TestPeer_RelayGathering pins the candidates of an attach with a relay offer:
// one on the mesh socket, alone or beside the host's own, and none without an
// offer.
func TestPeer_RelayGathering(t *testing.T) {
	iface := meshInterface(t)
	offer := []Relay{relay(bridgeA, bridgeMeshAddr)}

	// The node trickles one candidate, on its mesh socket, and asks no STUN
	// server, though ready names it for the viewer.
	t.Run("relay_only", func(t *testing.T) {
		server := newSTUNServer(t)
		var sockets meshSockets
		nw := loopbackNetwork
		nw.listenMesh = sockets.listen
		g := relayGather(t, StreamConfig{
			STUNServers: []string{server.address()}, MeshInterface: iface, MeshAddr: nodeMeshAddr,
			Relays: offer, DirectPathDisabled: true,
		}, nw)

		mesh := sockets.one(t)
		if len(g.candidates) != 1 || g.candidates[0] != (candidate{typ: "host", address: mesh.Addr(), port: mesh.Port()}) {
			t.Errorf("candidates = %+v, want one host candidate at the mesh socket %s", g.candidates, mesh)
		}
		if got := server.requests.Load(); got != 0 {
			t.Errorf("the STUN server got %d requests, want none", got)
		}
		if !slices.Equal(g.ready.Paths, []string{api.DesktopPathRelay}) {
			t.Errorf("paths = %q, want relay alone", g.ready.Paths)
		}
		want := []iceServer{{URLs: []string{"stun:" + server.address()}}, {URLs: offer[0].URLs, Username: relayUsername, Credential: relayCredential}}
		if got := iceServers(t, g.ready); !slices.EqualFunc(got, want, func(a, b iceServer) bool {
			return slices.Equal(a.URLs, b.URLs) && a.Username == b.Username && a.Credential == b.Credential
		}) {
			t.Errorf("ice_servers = %s, want the STUN server and then the bridge", hideCredentials(string(g.ready.ICEServers), offer))
		}
	})

	// The node trickles what it trickles without an offer, and a host
	// candidate on the mesh socket. Its reflexive candidates come from sockets
	// of pion's own, none from the mesh socket.
	t.Run("direct_and_relay", func(t *testing.T) {
		server := newSTUNServer(t)
		cfg := StreamConfig{STUNServers: []string{server.address()}, MeshInterface: iface, MeshAddr: nodeMeshAddr}
		before := relayGather(t, cfg, loopbackNetwork)
		asked := len(server.sources())

		var sockets meshSockets
		nw := loopbackNetwork
		nw.listenMesh = sockets.listen
		cfg.Relays = offer
		after := relayGather(t, cfg, nw)

		mesh := sockets.one(t)
		want := slices.Sorted(slices.Values(append(before.kinds(), "host "+mesh.Addr().String())))
		if got := after.kinds(); !slices.Equal(got, want) {
			t.Errorf("candidates = %q, want %q: those without an offer and the mesh socket", got, want)
		}
		if !slices.ContainsFunc(after.candidates, func(c candidate) bool {
			return c.typ == "host" && netip.AddrPortFrom(c.address, c.port) == mesh
		}) {
			t.Errorf("no host candidate at the mesh socket %s", mesh)
		}
		// pion names no base of a reflexive candidate, so the STUN server
		// tells which sockets asked it. Over loopback no NAT maps an address
		// either: a reflexive candidate of the mesh socket would be at it.
		withOffer := server.sources()[asked:]
		if len(withOffer) == 0 {
			t.Error("no STUN request with the offer: the check of their sources proves nothing")
		}
		for _, from := range withOffer {
			if from == mesh {
				t.Errorf("a STUN request came from the mesh socket %s", mesh)
			}
		}
		for _, c := range after.candidates {
			if c.typ == "srflx" && netip.AddrPortFrom(c.address, c.port) == mesh {
				t.Errorf("a reflexive candidate %+v is at the mesh socket", c)
			}
		}
		if !slices.ContainsFunc(before.candidates, func(c candidate) bool { return c.typ == "srflx" }) || asked == 0 {
			t.Errorf("no reflexive candidate without an offer, %d STUN requests: the comparison proves nothing", asked)
		}
		if !slices.Equal(after.ready.Paths, []string{api.DesktopPathDirect, api.DesktopPathRelay}) {
			t.Errorf("paths = %q, want direct and relay", after.ready.Paths)
		}
	})

	// Without an offer nothing opens on the mesh address.
	t.Run("no_offer", func(t *testing.T) {
		var sockets meshSockets
		nw := loopbackNetwork
		nw.listenMesh = sockets.listen
		g := relayGather(t, StreamConfig{MeshInterface: iface, MeshAddr: bridgeMeshAddr}, nw)
		if opened := sockets.opened(); len(opened) != 0 {
			t.Errorf("mesh sockets %v opened, want none", opened)
		}
		for _, c := range g.candidates {
			if c.address == bridgeMeshAddr {
				t.Errorf("a candidate %+v at the mesh address", c)
			}
		}
		if len(g.candidates) == 0 {
			t.Error("no candidate at all, want those of loopback")
		}
		if !slices.Equal(g.ready.Paths, []string{api.DesktopPathDirect}) {
			t.Errorf("paths = %q, want direct alone", g.ready.Paths)
		}
	})
}

// TestPeer_MeshSocketFails has attaches whose mesh socket does not open: the
// interface is gone, or the node has no mesh address. With the direct path the
// attach goes on without the relayed one, and without it there is no path.
func TestPeer_MeshSocketFails(t *testing.T) {
	tests := []struct {
		name     string
		iface    string
		addr     netip.Addr
		relays   []Relay
		disabled bool
	}{
		{"no such interface", "plexd-gone0", nodeMeshAddr, []Relay{relay(bridgeA, bridgeMeshAddr)}, false},
		{"no mesh address", "lo", netip.Addr{}, []Relay{relay(bridgeA, bridgeMeshAddr)}, false},
		{"no such interface and no direct path", "plexd-gone0", nodeMeshAddr, []Relay{relay(bridgeA, bridgeMeshAddr)}, true},
		{"no mesh address and no direct path", "lo", netip.Addr{}, []Relay{relay(bridgeA, bridgeMeshAddr)}, true},
		{"no relay and no direct path", "lo", nodeMeshAddr, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n, conn := viewerEnd(t)
				messages := deafViewer(t, conn)
				logger, logs := newTestLogger()
				pinholes := newPinholeLog()
				cfg := StreamConfig{MeshInterface: tt.iface, MeshAddr: tt.addr, Relays: tt.relays,
					DirectPathDisabled: tt.disabled, OpenPinhole: pinholes.open, Logger: logger}
				failed := make(chan error, 1)
				go func() {
					_, err := connect(t.Context(), n, newFakeSource(), cfg, noNetwork)
					failed <- err
				}()

				if tt.disabled {
					err := <-failed
					if !errors.Is(err, ErrNoPath) || !strings.Contains(err.Error(), ": mesh socket: ") {
						t.Errorf("connect = %v, want %v at the mesh socket", err, ErrNoPath)
					}
					synctest.Wait()
					if len(messages) != 0 {
						t.Errorf("the node sent %d messages, want none before the decline", len(messages))
					}
					if n.isClosed() {
						t.Error("the negotiation is closed, want it open for the decline")
					}
				} else {
					msg := <-messages
					if msg.Type != messageReady || !slices.Equal(msg.Paths, []string{api.DesktopPathDirect}) || string(msg.ICEServers) != "[]" {
						t.Errorf("%s with paths %q, want ready without a relay", msg.Type, msg.Paths)
					}
					for msg := range messages {
						if msg.Type == messageCandidate && msg.Candidate == "" {
							break
						}
					}
					_ = conn.Close()
					if err := <-failed; !errors.Is(err, errViewerGone) {
						t.Errorf("connect = %v, want %v", err, errViewerGone)
					}
					if got := logs.lines("level=WARN", "no socket on the mesh address"); len(got) != 1 {
						t.Errorf("warnings = %q, want one for the mesh socket", logs.lines("level=WARN"))
					}
				}
				pinholes.check(t, nil, 0)
			})
		})
	}
}

// TestPeer_HostMuxFails has an attach with the direct path whose host sockets
// do not open beside the mesh socket, as when one address refuses pion's bind.
// The attach drops the relayed offer with one Warn, closes the mesh socket,
// opens no pinhole, and goes on with the direct path alone.
func TestPeer_HostMuxFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, conn := viewerEnd(t)
		messages := deafViewer(t, conn)
		logger, logs := newTestLogger()
		pinholes := newPinholeLog()
		mesh := newMemoryConn(netip.AddrPortFrom(nodeMeshAddr, 40000))
		nw := memoryMesh(mesh)
		var listened atomic.Int32
		nw.listenHost = func(...ice.UDPMuxFromPortOption) (*ice.MultiUDPMuxDefault, error) {
			listened.Add(1)
			return nil, errors.New("listen udp6 [2001:db8::7]:0: bind: cannot assign requested address")
		}
		cfg := StreamConfig{MeshAddr: nodeMeshAddr, Relays: []Relay{relay(bridgeA, bridgeMeshAddr)},
			OpenPinhole: pinholes.open, Logger: logger}
		failed := make(chan error, 1)
		go func() {
			_, err := connect(t.Context(), n, newFakeSource(), cfg, nw)
			failed <- err
		}()

		msg := <-messages
		if msg.Type != messageReady || !slices.Equal(msg.Paths, []string{api.DesktopPathDirect}) || string(msg.ICEServers) != "[]" {
			t.Errorf("%s with paths %q and ice_servers %s, want ready without a relay",
				msg.Type, msg.Paths, hideCredentials(string(msg.ICEServers), cfg.Relays))
		}
		for msg := range messages {
			if msg.Type == messageCandidate && msg.Candidate == "" {
				break
			}
		}
		_ = conn.Close()
		if err := <-failed; !errors.Is(err, errViewerGone) {
			t.Errorf("connect = %v, want %v", err, errViewerGone)
		}
		if got := listened.Load(); got != 1 {
			t.Errorf("the host's sockets were opened %d times, want once", got)
		}
		if got := logs.lines("level=WARN"); len(got) != 1 || !strings.Contains(got[0], "binding the host's addresses next to the mesh socket failed") {
			t.Errorf("warnings = %q, want one for the host's sockets", got)
		}
		if !mesh.isClosed() {
			t.Error("the mesh socket is open, want it closed with the relayed offer")
		}
		pinholes.check(t, nil, 0)
	})
}

// isClosed reports whether Close ran.
func (n *Negotiation) isClosed() bool {
	select {
	case <-n.closed:
		return true
	default:
		return false
	}
}

// TestPeer_RelayOnlyRefusesOtherAddresses has viewers at an address that is no
// bridge's, on an attach without the direct path. The node sends nothing
// there, whether the viewer names the address or a check arrives from it.
func TestPeer_RelayOnlyRefusesOtherAddresses(t *testing.T) {
	iface := meshInterface(t)
	cfg := StreamConfig{MeshInterface: iface, MeshAddr: nodeMeshAddr, Relays: []Relay{relay(bridgeA, bridgeMeshAddr)}, DirectPathDisabled: true}

	t.Run("named", func(t *testing.T) {
		service, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer service.Close()
		node, conn := net.Pipe()
		newViewer(t, conn, viewerOptions{
			early:      []string{fmt.Sprintf("candidate:1 1 udp 2130706431 127.0.0.1 %d typ host", service.LocalAddr().(*net.UDPAddr).Port)},
			candidates: func(string) []string { return nil },
			deaf:       true,
		})
		n := NewNegotiation(node)
		defer n.Close()
		logger, logs := newTestLogger()
		cfg := cfg
		cfg.Logger = logger
		ctx, cancel := context.WithCancel(t.Context())
		failed := make(chan error, 1)
		go func() {
			_, err := connect(ctx, n, newFakeSource(), cfg, loopbackNetwork)
			failed <- err
		}()
		defer func() {
			cancel()
			if err := receive(t, "connect", failed); !errors.Is(err, context.Canceled) {
				t.Errorf("connect = %v, want %v", err, context.Canceled)
			}
		}()

		buf := make([]byte, 1500)
		for deadline := time.Now().Add(testWait); len(logs.lines("refused a candidate of the viewer", "address=127.0.0.1")) == 0; {
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for the candidate to be refused")
			}
			if err := service.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if size, from, err := service.ReadFrom(buf); err == nil {
				t.Fatalf("the node sent %d bytes from %v to the address the viewer named", size, from)
			}
		}
	})

	// The viewer names no candidate but checks the node's mesh candidate, so
	// the node learns of its address from the checks alone.
	t.Run("checked", func(t *testing.T) {
		socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		viewerSocket := &countingConn{PacketConn: socket}
		mux := webrtc.NewICEUDPMux(nil, viewerSocket)
		t.Cleanup(func() { _ = mux.Close() })
		node, conn := net.Pipe()
		newViewer(t, conn, viewerOptions{
			settings:   func(s *webrtc.SettingEngine) { s.SetICEUDPMux(mux) },
			candidates: func(string) []string { return nil },
		})
		n := NewNegotiation(node)
		defer n.Close()
		logger, logs := newTestLogger()
		cfg := cfg
		cfg.Logger = logger
		ctx, cancel := context.WithCancel(t.Context())
		failed := make(chan error, 1)
		go func() {
			_, err := connect(ctx, n, newFakeSource(), cfg, loopbackNetwork)
			failed <- err
		}()
		defer func() {
			cancel()
			if err := receive(t, "connect", failed); !errors.Is(err, context.Canceled) {
				t.Errorf("connect = %v, want %v", err, context.Canceled)
			}
		}()

		// A node that answered the first check would have done so before it
		// took the second.
		eventually(t, "two checks of the viewer to be refused", func() bool {
			return len(logs.lines("refused a candidate of the viewer", "address=127.0.0.1")) >= 2
		})
		if got := viewerSocket.received.Load(); got != 0 {
			t.Errorf("the viewer's socket received %d packets, want none from the node", got)
		}
	})
}

// countingConn is a UDP socket that counts what it receives.
type countingConn struct {
	net.PacketConn
	received atomic.Int32
}

func (c *countingConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil {
		c.received.Add(1)
	}
	return n, addr, err
}

// TestPeer_RelayedThroughABridge has a viewer that reaches the node only
// through a bridge's relay, as a browser behind a firewall that drops UDP to
// the node does. The bridge relays to the node's mesh socket from its mesh
// address, which names the bridge.
func TestPeer_RelayedThroughABridge(t *testing.T) {
	iface := meshInterface(t)
	turnURL := startBridge(t)
	server := newSTUNServer(t)
	var sockets meshSockets
	nw := loopbackNetwork
	nw.listenMesh = sockets.listen
	pinholes := newPinholeLog()
	bridge := Relay{NodeID: bridgeA, MeshAddr: bridgeMeshAddr, URLs: []string{turnURL}, Username: relayUsername, Credential: relayCredential}

	a := newAttachWith(t, viewerOptions{configuration: webrtc.Configuration{
		ICEServers:         []webrtc.ICEServer{{URLs: []string{turnURL}, Username: relayUsername, Credential: relayCredential}},
		ICETransportPolicy: webrtc.ICETransportPolicyRelay,
	}}, StreamConfig{
		STUNServers: []string{server.address()}, MeshInterface: iface, MeshAddr: nodeMeshAddr,
		Relays: []Relay{bridge}, DirectPathDisabled: true, OpenPinhole: pinholes.open,
	}, nw)

	if path, relayNodeID := a.stream.Path(); path != api.DesktopPathRelay || relayNodeID != bridgeA {
		t.Errorf("Path = %q, %q, want %q through %s", path, relayNodeID, api.DesktopPathRelay, bridgeA)
	}
	// The node's own ICE has no server at all, and asked none.
	if got := a.stream.(*stream).pc.GetConfiguration().ICEServers; len(got) != 0 {
		t.Errorf("the node's ICE has %d servers, want none", len(got))
	}
	if got := server.requests.Load(); got != 0 {
		t.Errorf("the STUN server got %d requests, want none", got)
	}
	for msg := receive(t, "connected", a.viewer.messages); ; msg = receive(t, "connected", a.viewer.messages) {
		if msg.Type == messageConnected {
			if msg.Path != api.DesktopPathRelay {
				t.Errorf("connected over %q, want %q", msg.Path, api.DesktopPathRelay)
			}
			break
		}
	}
	pair, err := a.viewer.pc.SCTP().Transport().ICETransport().GetSelectedCandidatePair()
	if err != nil || pair == nil || pair.Local.Typ != webrtc.ICECandidateTypeRelay || pair.Remote.Address != nodeMeshAddr.String() {
		t.Errorf("the viewer's pair is %v, %v, want its relay candidate and the node's mesh socket", pair, err)
	}
	if got := a.logs.lines("level=WARN"); len(got) != 0 {
		t.Errorf("warnings = %q, want none", got)
	}

	// The stream works through the bridge.
	a.stream.Start()
	a.sendText(t, channelInput, `{"type":"key","code":"KeyA","pressed":true}`)
	eventually(t, "the key", func() bool { return len(a.src.recorded("input")) == 1 })

	a.stream.End(api.TerminatedByPlexdClose)
	pinholes.check(t, []string{sockets.one(t).String() + " -> " + bridgeMeshAddr.String()}, 1)
}

// TestPeer_RelayAtAnUnknownBridge has a viewer whose only candidate is a
// relayed one at an address of no known bridge. The stream names the first
// bridge whose mesh address the node does not know, and with none it counts as
// direct; either way one Warn says so.
func TestPeer_RelayAtAnUnknownBridge(t *testing.T) {
	iface := meshInterface(t)
	tests := []struct {
		name     string
		relays   []Relay
		wantPath string
		wantID   string
		warning  string
	}{
		{"one bridge unknown", []Relay{relay(bridgeA, bridgeMeshAddr), relay(bridgeB, netip.Addr{}), relay(bridgeC, netip.Addr{})},
			api.DesktopPathRelay, bridgeB, "relay_node_id=" + bridgeB},
		{"every bridge known", []Relay{relay(bridgeA, bridgeMeshAddr), relay(bridgeD, otherBridgeMeshAddr)},
			api.DesktopPathDirect, "", "counts as direct"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The viewer sits at strangerAddr, and names itself a relayed
			// candidate there before its answer. It calls nobody itself.
			socket, err := net.ListenPacket("udp4", netip.AddrPortFrom(strangerAddr, 0).String())
			if err != nil {
				t.Fatal(err)
			}
			mux := webrtc.NewICEUDPMux(nil, socket)
			t.Cleanup(func() { _ = mux.Close() })
			port := socket.LocalAddr().(*net.UDPAddr).Port
			nw := loopbackNetwork
			var sockets meshSockets
			nw.listenMesh = sockets.listen
			a := newAttachWith(t, viewerOptions{
				settings:   func(s *webrtc.SettingEngine) { s.SetICEUDPMux(mux) },
				early:      []string{fmt.Sprintf("candidate:1 1 udp 16777215 %s %d typ relay raddr 192.0.2.1 rport 9", strangerAddr, port)},
				candidates: func(string) []string { return nil },
				deaf:       true,
			}, StreamConfig{MeshInterface: iface, MeshAddr: nodeMeshAddr, Relays: tt.relays}, nw)

			if path, relayNodeID := a.stream.Path(); path != tt.wantPath || relayNodeID != tt.wantID {
				t.Errorf("Path = %q, %q, want %q, %q", path, relayNodeID, tt.wantPath, tt.wantID)
			}
			if got := a.logs.lines("level=WARN"); len(got) != 1 || !strings.Contains(got[0], "address="+strangerAddr.String()) ||
				!strings.Contains(got[0], tt.warning) {
				t.Errorf("warnings = %q, want one that names %s and says %q", got, strangerAddr, tt.warning)
			}
		})
	}
}

func TestPathOf(t *testing.T) {
	known, unknown := relay(bridgeA, bridgeMeshAddr), relay(bridgeB, netip.Addr{})
	other := relay(bridgeD, otherBridgeMeshAddr)
	remote := func(typ webrtc.ICECandidateType, address string) webrtc.ICECandidate {
		return webrtc.ICECandidate{Typ: typ, Address: address, Port: 50000}
	}
	tests := []struct {
		name    string
		remote  webrtc.ICECandidate
		relays  []Relay
		path    string
		id      string
		guessed bool
	}{
		{"relayed at a bridge", remote(webrtc.ICECandidateTypeRelay, "127.0.0.2"), []Relay{unknown, known}, api.DesktopPathRelay, bridgeA, false},
		// A check through the bridge came before the viewer named it.
		{"reflexive at a bridge", remote(webrtc.ICECandidateTypePrflx, "127.0.0.2"), []Relay{known}, api.DesktopPathRelay, bridgeA, false},
		{"mapped at a bridge", remote(webrtc.ICECandidateTypeHost, "::ffff:127.0.0.2"), []Relay{known}, api.DesktopPathRelay, bridgeA, false},
		{"relayed elsewhere", remote(webrtc.ICECandidateTypeRelay, "198.51.100.9"), []Relay{known, unknown, relay(bridgeC, netip.Addr{})},
			api.DesktopPathRelay, bridgeB, true},
		{"relayed elsewhere, every bridge known", remote(webrtc.ICECandidateTypeRelay, "198.51.100.9"), []Relay{known, other},
			api.DesktopPathDirect, "", true},
		{"relayed without an offer", remote(webrtc.ICECandidateTypeRelay, "198.51.100.9"), nil, api.DesktopPathDirect, "", false},
		{"host elsewhere", remote(webrtc.ICECandidateTypeHost, "198.51.100.9"), []Relay{known, unknown}, api.DesktopPathDirect, "", false},
		{"reflexive elsewhere", remote(webrtc.ICECandidateTypeSrflx, "198.51.100.9"), []Relay{unknown}, api.DesktopPathDirect, "", false},
		{"a name", remote(webrtc.ICECandidateTypeHost, "x.local"), []Relay{known}, api.DesktopPathDirect, "", false},
	}
	for _, tt := range tests {
		path, id, guessed := pathOf(tt.remote, tt.relays)
		if path != tt.path || id != tt.id || guessed != tt.guessed {
			t.Errorf("%s: pathOf = %q, %q, %v, want %q, %q, %v", tt.name, path, id, guessed, tt.path, tt.id, tt.guessed)
		}
	}
}

// quietViewer is a viewer's peer connection without an address: its ICE
// checks no pair, so the node's ICE fails once its timeouts ran out.
func quietViewer(t *testing.T) *webrtc.PeerConnection {
	t.Helper()
	var settings webrtc.SettingEngine
	settings.LoggerFactory = pionLogs{slog.New(slog.DiscardHandler)}
	settings.SetInterfaceFilter(func(string) bool { return false })
	settings.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	media := &webrtc.MediaEngine{}
	if err := media.RegisterDefaultCodecs(); err != nil {
		t.Fatal(err)
	}
	pc, err := webrtc.NewAPI(webrtc.WithSettingEngine(settings), webrtc.WithMediaEngine(media)).NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.GracefulClose() })
	return pc
}

// answerer answers the node's offer on conn after delay, as pc, and reports
// when. It hands on every other message of the node.
func answerer(t *testing.T, conn net.Conn, messages <-chan nodeMessage, pc *webrtc.PeerConnection, delay time.Duration) (answered <-chan time.Time, others <-chan nodeMessage) {
	t.Helper()
	at := make(chan time.Time, 1)
	out := make(chan nodeMessage, 64)
	go func() {
		defer close(out)
		for msg := range messages {
			if msg.Type != messageOffer {
				out <- msg
				continue
			}
			time.Sleep(delay)
			if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: msg.SDP}); err != nil {
				t.Errorf("the viewer refuses the offer: %v", err)
				return
			}
			answer, err := pc.CreateAnswer(nil)
			if err == nil {
				err = pc.SetLocalDescription(answer)
			}
			if err != nil {
				t.Errorf("answer: %v", err)
				return
			}
			line, _ := json.Marshal(map[string]string{"type": messageAnswer, "sdp": answer.SDP})
			if _, err := conn.Write(append(line, '\n')); err != nil {
				t.Errorf("send the answer: %v", err)
			}
			at <- time.Now()
		}
	}()
	return at, out
}

// TestPeer_NoPath has viewers that answered and found no candidate pair with
// the node: ICE failed, or was still checking when the time ran out. Connect
// says so with ErrNoPath, leaves the negotiation open, and the decline reaches
// the viewer.
func TestPeer_NoPath(t *testing.T) {
	tests := []struct {
		name string
		// answerAfter is when the viewer answers. ICE fails 15 s after it.
		answerAfter time.Duration
		// closeTakes is how long the close of a pinhole takes.
		closeTakes time.Duration
		relayOnly  bool
		want       error
	}{
		{name: "ICE failed", relayOnly: true},
		{name: "ICE failed on the direct path", relayOnly: false},
		{name: "still checking at the limit", answerAfter: 20 * time.Second, relayOnly: true, want: errConnectTimeout},
		// ICE fails about 29.2 s in, and the limit passes while the attach
		// closes its pinhole: the attach found no path all the same.
		{name: "ICE failed, the limit passed while closing", answerAfter: 14 * time.Second, closeTakes: 2 * time.Second, relayOnly: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n, conn := viewerEnd(t)
				answered, messages := answerer(t, conn, deafViewer(t, conn), quietViewer(t), tt.answerAfter)
				logger, _ := newTestLogger()
				nw, cfg := noNetwork, StreamConfig{Logger: logger}
				mesh := newMemoryConn(netip.AddrPortFrom(nodeMeshAddr, 40000))
				pinholes := newPinholeLog()
				pinholes.closeTakes = tt.closeTakes
				if tt.relayOnly {
					nw = memoryMesh(mesh)
					cfg = StreamConfig{MeshAddr: nodeMeshAddr, Relays: []Relay{relay(bridgeA, bridgeMeshAddr)}, DirectPathDisabled: true,
						OpenPinhole: pinholes.open, Logger: logger}
				}
				start := time.Now()

				stream, err := connect(t.Context(), n, newFakeSource(), cfg, nw)

				if stream != nil || !errors.Is(err, ErrNoPath) || !strings.Contains(err.Error(), ": waiting for ICE: ") {
					t.Fatalf("connect = %v, %v, want %v while waiting for ICE", stream, err, ErrNoPath)
				}
				if tt.want != nil && !errors.Is(err, tt.want) {
					t.Errorf("connect = %v, want %v", err, tt.want)
				}
				checking := time.Since(<-answered)
				if tt.want == errConnectTimeout {
					if got := time.Since(start); got != connectTimeout {
						t.Errorf("connect returned after %v, want %v", got, connectTimeout)
					}
				} else if timeouts := iceDisconnectedTimeout + iceFailedTimeout; checking < timeouts || checking > timeouts+tt.closeTakes+time.Second {
					t.Errorf("connect returned %v after the answer, want about %v", checking, timeouts+tt.closeTakes)
				}
				if tt.closeTakes > 0 && (errors.Is(err, errConnectTimeout) || time.Since(start) <= connectTimeout) {
					t.Errorf("connect = %v after %v, want the failure of ICE and a return past the limit of %v: the row proves nothing",
						err, time.Since(start), connectTimeout)
				}
				if n.isClosed() {
					t.Fatal("the negotiation is closed, want it open for the decline")
				}
				if tt.relayOnly {
					pinholes.check(t, []string{"127.0.0.1:40000 -> " + bridgeMeshAddr.String()}, 1)
					if !mesh.isClosed() {
						t.Error("the mesh socket is open, want it closed with the attach")
					}
				}

				if err := n.Decline(api.DesktopDeclineNoPath, api.DesktopNoPathNoCandidatePair); err != nil {
					t.Errorf("Decline = %v", err)
				}
				var types []string
				for msg := range messages {
					types = append(types, msg.Type)
					if msg.Type == messageDeclined && (msg.Reason != api.DesktopDeclineNoPath || msg.Detail != api.DesktopNoPathNoCandidatePair) {
						t.Errorf("declined %q, %q, want %q, %q", msg.Reason, msg.Detail, api.DesktopDeclineNoPath, api.DesktopNoPathNoCandidatePair)
					}
				}
				if len(types) == 0 || types[len(types)-1] != messageDeclined || slices.Contains(types, messageConnected) {
					t.Errorf("messages = %v, want declined last and no connected", types)
				}
			})
		})
	}

	// A caller that is done with the attach while ICE checks gets no
	// ErrNoPath, and the negotiation closes as before.
	t.Run("canceled while checking", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n, conn := viewerEnd(t)
			answered, _ := answerer(t, conn, deafViewer(t, conn), quietViewer(t), 0)
			logger, _ := newTestLogger()
			ctx, cancel := context.WithCancelCause(t.Context())
			errStopped := errors.New("a later attach took over")
			go func() {
				<-answered
				time.Sleep(time.Second)
				cancel(errStopped)
			}()
			_, err := connect(ctx, n, newFakeSource(), StreamConfig{Logger: logger}, noNetwork)
			if !errors.Is(err, errStopped) || errors.Is(err, ErrNoPath) || !strings.Contains(err.Error(), ": waiting for ICE: ") {
				t.Errorf("connect = %v, want %v while waiting for ICE and no %v", err, errStopped, ErrNoPath)
			}
			if !n.isClosed() {
				t.Error("the negotiation is open, want it closed with ctx")
			}
		})
	})
}

// TestPeer_Pinholes pins the pinholes of an attach with a relay offer: one from
// the mesh socket to each bridge whose mesh address is known, opened before
// ready, and each closed once at every end of the attach.
func TestPeer_Pinholes(t *testing.T) {
	offer := []Relay{relay(bridgeA, bridgeMeshAddr), relay(bridgeB, netip.Addr{}), relay(bridgeD, otherBridgeMeshAddr)}
	want := []string{"127.0.0.1:40000 -> " + bridgeMeshAddr.String(), "127.0.0.1:40000 -> " + otherBridgeMeshAddr.String()}

	t.Run("opened before ready, closed when the viewer leaves", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n, conn := viewerEnd(t)
			messages := deafViewer(t, conn)
			var readyRead atomic.Bool
			go func() {
				for msg := range messages {
					if msg.Type == messageReady {
						readyRead.Store(true)
					}
					if msg.Type == messageCandidate && msg.Candidate == "" {
						_ = conn.Close()
					}
				}
			}()
			pinholes := newPinholeLog()
			pinholes.onOpen = func() {
				// Everything else of the bubble has done what it can: a ready
				// written before would have been read by now.
				synctest.Wait()
				if readyRead.Load() {
					t.Error("a pinhole opened after the viewer read ready")
				}
			}
			mesh := newMemoryConn(netip.AddrPortFrom(nodeMeshAddr, 40000))
			logger, _ := newTestLogger()

			_, err := connect(t.Context(), n, newFakeSource(), StreamConfig{
				MeshAddr: nodeMeshAddr, Relays: offer, OpenPinhole: pinholes.open, Logger: logger,
			}, memoryMesh(mesh))

			if !errors.Is(err, errViewerGone) {
				t.Errorf("connect = %v, want %v", err, errViewerGone)
			}
			if !readyRead.Load() {
				t.Error("the viewer read no ready")
			}
			pinholes.check(t, want, 1)
			if !mesh.isClosed() {
				t.Error("the mesh socket is open, want it closed with the attach")
			}
		})
	})

	// The pinhole to bridgeA fails, so its relayed path may be dropped; the
	// attach goes on, here on the direct path, and the other pinhole closes
	// with the stream.
	t.Run("closed at the end, a failed one warns", func(t *testing.T) {
		iface := meshInterface(t)
		server := newSTUNServer(t)
		var sockets meshSockets
		nw := loopbackNetwork
		nw.listenMesh = sockets.listen
		pinholes := newPinholeLog()
		pinholes.fail = map[netip.Addr]error{bridgeMeshAddr: errors.New("policy: pinhole: refused")}

		a := newAttachWith(t, viewerOptions{}, StreamConfig{
			STUNServers: []string{server.address()}, MeshInterface: iface, MeshAddr: nodeMeshAddr,
			Relays: offer, OpenPinhole: pinholes.open,
		}, nw)

		// The node's own ICE gets the STUN server alone, no bridge's relay.
		servers := a.stream.(*stream).pc.GetConfiguration().ICEServers
		if len(servers) != 1 || !slices.Equal(servers[0].URLs, []string{"stun:" + server.address()}) ||
			servers[0].Username != "" || servers[0].Credential != nil {
			t.Errorf("the node's ICE has %d servers, want the STUN server alone", len(servers))
		}

		warnings := a.logs.lines("level=WARN")
		if len(warnings) != 1 || !strings.Contains(warnings[0], "remote="+bridgeMeshAddr.String()) ||
			!strings.Contains(warnings[0], "relay_node_id="+bridgeA) {
			t.Errorf("warnings = %q, want one that names the remote address %s", warnings, bridgeMeshAddr)
		}
		mesh := sockets.one(t)
		opened := []string{mesh.String() + " -> " + otherBridgeMeshAddr.String()}
		pinholes.check(t, opened, 0)
		if path, relayNodeID := a.stream.Path(); path != api.DesktopPathDirect || relayNodeID != "" {
			t.Errorf("Path = %q, %q, want %q", path, relayNodeID, api.DesktopPathDirect)
		}
		a.stream.End(api.TerminatedByPlexdClose)
		pinholes.check(t, opened, 1)
		// The socket is closed: its port binds again.
		again, err := net.ListenPacket("udp4", mesh.String())
		if err != nil {
			t.Errorf("the mesh socket %s is still open: %v", mesh, err)
		} else {
			_ = again.Close()
		}
	})
}
