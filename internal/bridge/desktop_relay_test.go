package bridge

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/turn/v5"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/policy"
)

// The policy enforcer is the pinhole seam's production implementation.
var _ DesktopRelayPinholes = (*policy.Enforcer)(nil)

// The nodes and the session of the relay tests. The bridge is the contract
// vector's, and the relay derives its key from the vector's NSK.
const (
	testDesktopSession = desktopRelayVectorSession
	testDesktopTarget  = desktopRelayVectorTarget
	// testDesktopOther is a peer of the pull that is no session's target.
	testDesktopOther = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b0"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// fakePinholes records every pinhole a relay opens and every call of a
// returned close, so a test sees a pinhole closed twice. With err set it opens
// none and returns err. With hold set, the close of a pinhole opened
// meanwhile blocks until hold is closed, as a slow firewall apply does.
type fakePinholes struct {
	mu     sync.Mutex
	err    error
	hold   chan struct{}
	opened []policy.Pinhole
	closed []policy.Pinhole
}

func (f *fakePinholes) OpenPinhole(p policy.Pinhole) (func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	f.opened = append(f.opened, p)
	hold := f.hold
	return func() {
		if hold != nil {
			<-hold
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.closed = append(f.closed, p)
	}, nil
}

func (f *fakePinholes) state() (opened, closed []policy.Pinhole) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.opened), slices.Clone(f.closed)
}

// waitClosed waits up to 2 s for n pinholes to be closed: the pinhole of an
// allocation pion ends closes in the background.
func (f *fakePinholes) waitClosed(t *testing.T, n int) []policy.Pinhole {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, closed := f.state()
		if len(closed) >= n {
			return closed
		}
		if time.Now().After(deadline) {
			t.Fatalf("closed pinholes = %d within 2s, want %d", len(closed), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// gatedPinholes holds each OpenPinhole until release is closed, as a slow
// firewall apply does, and then opens the pinhole with fakePinholes. It sends
// on entered, when that has room, as an open starts to wait.
type gatedPinholes struct {
	*fakePinholes
	entered chan struct{}
	release chan struct{}
}

func (g *gatedPinholes) OpenPinhole(p policy.Pinhole) (func(), error) {
	select {
	case g.entered <- struct{}{}:
	default:
	}
	<-g.release
	return g.fakePinholes.OpenPinhole(p)
}

// settableMeshIP is the bridge's mesh address as a test moves it.
type settableMeshIP struct {
	mu   sync.Mutex
	addr netip.Addr
}

func (m *settableMeshIP) get() netip.Addr {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.addr
}

func (m *settableMeshIP) set(addr netip.Addr) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addr = addr
}

// loopback is the address every relay test binds.
var loopback = netip.MustParseAddr("127.0.0.1")

// desktopRelayEnv is a relay that serves TURN over UDP on 127.0.0.1, with the
// mesh address 127.0.0.1 and a settable clock at relayStart.
type desktopRelayEnv struct {
	r        *DesktopRelay
	server   *net.UDPAddr
	clock    *relayClock
	mesh     *settableMeshIP
	pinholes *fakePinholes
	status   *DesktopRelayStatusTracker
	logs     *relayLog
	// meshBinds counts the relayed sockets the relay tried to bind.
	meshBinds atomic.Int32
}

// newDesktopRelayEnv starts a relay env. tweak, when set, changes the relay
// before Start. The relay closes when the test ends.
func newDesktopRelayEnv(t *testing.T, tweak func(*desktopRelayEnv)) *desktopRelayEnv {
	t.Helper()
	return newDesktopRelayEnvWith(t, nil, tweak)
}

// newDesktopRelayEnvWith starts a relay env as newDesktopRelayEnv does, and
// deps, when set, changes the relay's deps before NewDesktopRelay.
func newDesktopRelayEnvWith(t *testing.T, deps func(*DesktopRelayDeps), tweak func(*desktopRelayEnv)) *desktopRelayEnv {
	t.Helper()
	logger, logs := newRelayLogger()
	e := &desktopRelayEnv{
		clock:    &relayClock{now: relayStart},
		mesh:     &settableMeshIP{addr: loopback},
		pinholes: &fakePinholes{},
		status:   NewDesktopRelayStatusTracker(),
		logs:     logs,
	}
	d := DesktopRelayDeps{
		NodeID:   desktopRelayVectorBridge,
		NSK:      desktopRelayVectorNSK(),
		UDPPort:  DefaultDesktopRelayUDPPort,
		MeshIP:   e.mesh.get,
		Pinholes: e.pinholes,
		Status:   e.status,
	}
	if deps != nil {
		deps(&d)
	}
	r, err := NewDesktopRelay(d, logger)
	if err != nil {
		t.Fatalf("NewDesktopRelay: %v", err)
	}
	e.r = r
	r.now = e.clock.Now
	listen := loopbackListenUDP(r)
	r.listenUDP = func(int) (net.PacketConn, error) {
		conn, err := listen(0)
		if err != nil {
			return nil, err
		}
		e.server, _ = conn.LocalAddr().(*net.UDPAddr)
		return conn, nil
	}
	r.listenMesh = func(network string, addr netip.Addr) (*net.UDPConn, error) {
		e.meshBinds.Add(1)
		return listenDesktopRelayMesh(r.meshIface, network, addr)
	}
	if tweak != nil {
		tweak(e)
	}
	r.Start()
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return e
}

// loopbackListenUDP is a listenUDP seam of r that binds the port on
// 127.0.0.1 alone, since no test binds the wildcard address.
func loopbackListenUDP(r *DesktopRelay) func(port int) (net.PacketConn, error) {
	return func(port int) (net.PacketConn, error) {
		conn, err := r.bindUDP(net.IPv4(127, 0, 0, 1), port)
		if err != nil {
			return nil, err
		}
		return conn, nil
	}
}

// apply hands the relay a pull with peers and no desktop_relay block.
func (e *desktopRelayEnv) apply(t *testing.T, peers ...api.SnapshotPeer) {
	t.Helper()
	if err := e.r.Apply(nil, peers); err != nil {
		t.Fatalf("Apply: %v", err)
	}
}

// credentials returns the username of session toward target that expires
// at expiry, and the credential the control plane issues for it on the
// relay's bridge.
func desktopRelayCredentials(t *testing.T, session, target string, expiry time.Time) (username, credential string) {
	t.Helper()
	key, err := desktopRelayKey(desktopRelayVectorNSK(), desktopRelayVectorBridge)
	if err != nil {
		t.Fatalf("desktopRelayKey: %v", err)
	}
	username = fmt.Sprintf("1:%d:%s:%s", expiry.Unix(), session, target)
	return username, desktopRelayCredential(key, username)
}

// testSession returns the n-th session id of a test, a canonical lowercase
// UUID.
func testSession(n int) string {
	return fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-%012x", 0xf000+n)
}

// targetPeer is the pull's peer entry of the session's target at mesh.
func targetPeer(mesh string) api.SnapshotPeer {
	return api.SnapshotPeer{NodeID: testDesktopTarget, MeshIP: mesh}
}

// desktopRelayCounts returns the allocations the relay counts in all and
// per username.
func desktopRelayCounts(r *DesktopRelay) (total int, perUsername map[string]int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.total, maps.Clone(r.perUsername)
}

// listenLoopbackUDP binds UDP on addr:0 and closes the socket when the test
// ends.
func listenLoopbackUDP(t *testing.T, addr netip.Addr) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, 0)))
	if err != nil {
		t.Fatalf("listen udp %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// addrPortOf returns addr as an unmapped netip.AddrPort.
func addrPortOf(t *testing.T, addr net.Addr) netip.AddrPort {
	t.Helper()
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		t.Fatalf("address %v is a %T, want a *net.UDPAddr", addr, addr)
	}
	ap := ua.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// turnClient returns a pion TURN client of e's relay over UDP with
// username and credential, on a socket of its own. It is closed when the test
// ends.
func (e *desktopRelayEnv) turnClient(t *testing.T, family turn.RequestedAddressFamily, username, credential string) *turn.Client {
	t.Helper()
	conn := listenLoopbackUDP(t, loopback)
	c, err := turn.NewClient(&turn.ClientConfig{
		TURNServerAddr:         e.server.String(),
		Conn:                   conn,
		Username:               username,
		Password:               credential,
		RequestedAddressFamily: family,
		LoggerFactory:          desktopRelayPionLogs{discardLogger()},
	})
	if err != nil {
		t.Fatalf("turn.NewClient: %v", err)
	}
	if err := c.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(c.Close)
	return c
}

// allocate allocates with a new client of username and credential and
// returns the client and its relayed socket, which is closed when the test
// ends.
func (e *desktopRelayEnv) allocate(t *testing.T, username, credential string) (*turn.Client, net.PacketConn) {
	t.Helper()
	c := e.turnClient(t, turn.RequestedAddressFamilyIPv4, username, credential)
	relayed, err := c.Allocate()
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	t.Cleanup(func() { _ = relayed.Close() })
	return c, relayed
}

// allocateRefused allocates with a new client of the family, username and
// credential and returns the error code of the refusal, failing the test
// unless the allocation is refused.
func (e *desktopRelayEnv) allocateRefused(t *testing.T, family turn.RequestedAddressFamily, username, credential string) int {
	t.Helper()
	c := e.turnClient(t, family, username, credential)
	relayed, err := c.Allocate()
	if err == nil {
		_ = relayed.Close()
		t.Fatalf("Allocate = %v, want a refusal", relayed.LocalAddr())
	}
	return turnErrorCode(t, err)
}

// turnErrorCode returns the TURN error code err carries.
func turnErrorCode(t *testing.T, err error) int {
	t.Helper()
	var te *stun.TurnError
	if !errors.As(err, &te) {
		t.Fatalf("error %v carries no TURN error code", err)
	}
	return int(te.ErrorCodeAttr.Code)
}

// stunCode returns 200 for a success response and the error code of an
// error response.
func stunCode(t *testing.T, m *stun.Message) int {
	t.Helper()
	if m.Type.Class == stun.ClassSuccessResponse {
		return 200
	}
	var code stun.ErrorCodeAttribute
	if err := code.GetFrom(m); err != nil {
		t.Fatalf("response %v: %v", m, err)
	}
	return int(code.Code)
}

// xorPeerAddress is an XOR-PEER-ADDRESS attribute.
type xorPeerAddress netip.AddrPort

func (p xorPeerAddress) AddTo(m *stun.Message) error {
	ap := netip.AddrPort(p)
	return stun.XORMappedAddress{IP: ap.Addr().AsSlice(), Port: int(ap.Port())}.AddToAs(m, stun.AttrXORPeerAddress)
}

// udpTransport is a REQUESTED-TRANSPORT of UDP.
var udpTransport = stun.RawAttribute{Type: stun.AttrRequestedTransport, Value: []byte{17, 0, 0, 0}}

// lifetimeAttr is a LIFETIME attribute of seconds.
func lifetimeAttr(seconds uint32) stun.RawAttribute {
	return stun.RawAttribute{Type: stun.AttrLifetime, Value: binary.BigEndian.AppendUint32(nil, seconds)}
}

// channelNumber is a CHANNEL-NUMBER attribute.
func channelNumber(n uint16) stun.RawAttribute {
	return stun.RawAttribute{Type: stun.AttrChannelNumber, Value: []byte{byte(n >> 8), byte(n), 0, 0}}
}

// stunTransact sends a request and returns its response.
type stunTransact func(msg *stun.Message) (*stun.Message, error)

// clientTransact performs a transaction on c's socket, so the request comes
// from the 5-tuple of c's allocation.
func clientTransact(c *turn.Client, server net.Addr) stunTransact {
	return func(msg *stun.Message) (*stun.Message, error) {
		res, err := c.PerformTransaction(msg, server, false)
		if err != nil {
			return nil, err
		}
		return res.Msg, nil
	}
}

// signedRequest sends method with attrs, first without integrity to learn a
// nonce and then signed with username and credential under realm, and returns
// the response to the signed request.
func signedRequest(transact stunTransact, method stun.Method, username, realm, credential string, attrs ...stun.Setter) (*stun.Message, error) {
	build := func(extra ...stun.Setter) (*stun.Message, error) {
		setters := []stun.Setter{stun.TransactionID, stun.NewType(method, stun.ClassRequest)}
		setters = append(setters, attrs...)
		setters = append(setters, extra...)
		setters = append(setters, stun.Fingerprint)
		return stun.Build(setters...)
	}
	unsigned, err := build()
	if err != nil {
		return nil, err
	}
	res, err := transact(unsigned)
	if err != nil {
		return nil, err
	}
	var nonce stun.Nonce
	if err := nonce.GetFrom(res); err != nil {
		return nil, fmt.Errorf("unsigned %s answered %v without a nonce", method, res)
	}
	signed, err := build(stun.NewUsername(username), stun.NewRealm(realm), nonce, stun.NewLongTermIntegrity(username, realm, credential))
	if err != nil {
		return nil, err
	}
	return transact(signed)
}

// rawTURN is a TURN client on a plain socket, for a request the pion client
// does not send: another realm, an allocation many times over.
type rawTURN struct {
	conn   *net.UDPConn
	server net.Addr
}

func dialRawTURN(t *testing.T, server net.Addr) *rawTURN {
	t.Helper()
	return &rawTURN{conn: listenLoopbackUDP(t, loopback), server: server}
}

// transact sends msg and returns the response with its transaction id,
// within 2 s.
func (c *rawTURN) transact(msg *stun.Message) (*stun.Message, error) {
	if _, err := c.conn.WriteTo(msg.Raw, c.server); err != nil {
		return nil, err
	}
	if err := c.conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return nil, err
	}
	buf := make([]byte, 1500)
	for {
		n, _, err := c.conn.ReadFrom(buf)
		if err != nil {
			return nil, err
		}
		res := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
		if res.Decode() == nil && res.TransactionID == msg.TransactionID {
			return res, nil
		}
	}
}

// allocate allocates with username and credential under the plexsphere
// realm and returns the response's code.
func (c *rawTURN) allocate(username, credential string) (int, error) {
	res, err := signedRequest(c.transact, stun.MethodAllocate, username, desktopRelayRealm, credential, udpTransport)
	if err != nil {
		return 0, err
	}
	if res.Type.Class == stun.ClassSuccessResponse {
		return 200, nil
	}
	var code stun.ErrorCodeAttribute
	if err := code.GetFrom(res); err != nil {
		return 0, err
	}
	return int(code.Code), nil
}

// release ends the allocation with a Refresh of lifetime 0 and fails the test
// unless it is answered with success.
func (c *rawTURN) release(t *testing.T, username, credential string) {
	t.Helper()
	res, err := signedRequest(c.transact, stun.MethodRefresh, username, desktopRelayRealm, credential, lifetimeAttr(0))
	if err != nil {
		t.Fatalf("Refresh 0: %v", err)
	}
	if code := stunCode(t, res); code != 200 {
		t.Fatalf("Refresh 0 = %d, want 200", code)
	}
}

// relayTo sends payload through relayed to dst and fails the test unless dst
// receives it from the relayed address.
func relayTo(t *testing.T, relayed net.PacketConn, dst *net.UDPConn, payload string) {
	t.Helper()
	if _, err := relayed.WriteTo([]byte(payload), dst.LocalAddr()); err != nil {
		t.Fatalf("WriteTo through the relay: %v", err)
	}
	got, from := readUDP(t, dst)
	if got != payload {
		t.Errorf("target read %q, want %q", got, payload)
	}
	if want := addrPortOf(t, relayed.LocalAddr()); from != want {
		t.Errorf("target read from %s, want the relayed address %s", from, want)
	}
}

// readUDP reads one datagram from conn within 2 s.
func readUDP(t *testing.T, conn *net.UDPConn) (string, netip.AddrPort) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 1500)
	n, from, err := conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("read on %s: %v", conn.LocalAddr(), err)
	}
	return string(buf[:n]), netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
}

// relayFrom sends payload from src to the relayed address and fails the test
// unless relayed reads it from src.
func relayFrom(t *testing.T, relayed net.PacketConn, src *net.UDPConn, payload string) {
	t.Helper()
	if _, err := src.WriteTo([]byte(payload), relayed.LocalAddr()); err != nil {
		t.Fatalf("WriteTo the relayed address: %v", err)
	}
	if err := relayed.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 1500)
	n, from, err := relayed.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read on the relayed socket: %v", err)
	}
	if got := string(buf[:n]); got != payload {
		t.Errorf("viewer read %q, want %q", got, payload)
	}
	if got, want := addrPortOf(t, from), addrPortOf(t, src.LocalAddr()); got != want {
		t.Errorf("viewer read from %s, want the target %s", got, want)
	}
}

// wantBindable fails the test unless addr can be bound, which proves that
// the socket that held it is closed.
func wantBindable(t *testing.T, addr netip.AddrPort) {
	t.Helper()
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		t.Errorf("bind %s = %v: the relay still holds it", addr, err)
		return
	}
	_ = conn.Close()
}

// desktopRelaySecondLoopback returns 127.0.0.2. It skips the test on darwin,
// whose loopback interface carries 127.0.0.1 alone.
func desktopRelaySecondLoopback(t *testing.T) netip.Addr {
	t.Helper()
	if runtime.GOOS == "darwin" {
		t.Skip("the loopback interface of macOS carries 127.0.0.1 alone, so nothing binds 127.0.0.2")
	}
	return netip.MustParseAddr("127.0.0.2")
}

// ---------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------

func TestNewDesktopRelay_Refuses(t *testing.T) {
	mesh := func() netip.Addr { return loopback }
	valid := DesktopRelayDeps{NodeID: desktopRelayVectorBridge, NSK: desktopRelayVectorNSK(), UDPPort: 3478, MeshIP: mesh}
	ingress := buildIngressFixture(t, &mockIngressController{}, ingressTestConfig(true))
	withIngress := func(port int) func(*DesktopRelayDeps) {
		return func(d *DesktopRelayDeps) {
			d.TLSPort, d.Ingress, d.ACME = port, ingress.mgr, ingress.acme
		}
	}
	tests := []struct {
		name   string
		change func(*DesktopRelayDeps)
		want   string
	}{
		{"port 0", func(d *DesktopRelayDeps) { d.UDPPort = 0 }, "udp port 0 is not 1 to 65535"},
		{"port 65536", func(d *DesktopRelayDeps) { d.UDPPort = 65536 }, "udp port 65536 is not 1 to 65535"},
		{"a TLS port 0 with an ingress manager", withIngress(0), "tls port 0 is not 1 to 65535"},
		{"a TLS port 65536 with an ingress manager", withIngress(65536), "tls port 65536 is not 1 to 65535"},
		{"a negative TLS port with an ingress manager", withIngress(-1), "tls port -1 is not 1 to 65535"},
		{"no mesh address source", func(d *DesktopRelayDeps) { d.MeshIP = nil }, "no mesh address source"},
		{"an NSK of 31 bytes", func(d *DesktopRelayDeps) { d.NSK = d.NSK[:31] }, "node secret key has 31 bytes"},
		{"an uppercase node id", func(d *DesktopRelayDeps) { d.NodeID = strings.ToUpper(d.NodeID) }, "no canonical lowercase UUID"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			deps := valid
			deps.NSK = desktopRelayVectorNSK()
			tt.change(&deps)
			r, err := NewDesktopRelay(deps, discardLogger())
			if err == nil {
				t.Fatalf("NewDesktopRelay = %v, want an error", r)
			}
			msg := err.Error()
			if !strings.HasPrefix(msg, "bridge: desktop relay: ") || !strings.Contains(msg, tt.want) {
				t.Errorf("error %q, want the prefix bridge: desktop relay: and %q", msg, tt.want)
			}
			if strings.Contains(msg, hex.EncodeToString(desktopRelayVectorNSK()[:31])) {
				t.Errorf("error %q holds the NSK", msg)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Admission
// ---------------------------------------------------------------------------

// A viewer that does not hold the credential the control plane issued for
// its username gets no allocation: pion answers 401 and nothing is bound.
func TestDesktopRelay_WrongCredentialGetsNoAllocation(t *testing.T) {
	username, _ := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))
	_, otherSession := desktopRelayCredentials(t, testSession(1), testDesktopTarget, relayStart.Add(time.Hour))
	otherKey, err := desktopRelayKey(desktopRelayVectorNSK(), testDesktopOther)
	if err != nil {
		t.Fatalf("desktopRelayKey: %v", err)
	}
	tests := []struct {
		name       string
		credential string
	}{
		{"a wrong credential", "not-the-credential"},
		{"another session's credential", otherSession},
		{"another bridge's credential", desktopRelayCredential(otherKey, username)},
		{"no credential", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newDesktopRelayEnv(t, nil)
			e.apply(t, targetPeer("127.0.0.1"))
			if code := e.allocateRefused(t, turn.RequestedAddressFamilyIPv4, username, tt.credential); code != 401 {
				t.Errorf("Allocate = %d, want 401", code)
			}
			if n := e.meshBinds.Load(); n != 0 {
				t.Errorf("relayed sockets bound = %d, want 0", n)
			}
			if opened, _ := e.pinholes.state(); len(opened) != 0 {
				t.Errorf("pinholes opened = %v, want none", opened)
			}
			if n := relayLogLines(e.logs, "desktop relay: allocation created"); n != 0 {
				t.Errorf("allocation created logged %d times, want 0", n)
			}
			line := relayLogLine(t, e.logs, "desktop relay: request refused")
			for _, want := range []string{"level=DEBUG", "reason=credential", "method=Allocate"} {
				if !strings.Contains(line, want) {
					t.Errorf("refusal line %q lacks %q", line, want)
				}
			}
		})
	}
}

// pion takes the realm of a request as the client sends it and never compares
// it with its own, so the relay refuses another realm itself, with 401. The
// pion client adopts the realm the server announces, so the request is built
// by hand.
func TestDesktopRelay_OtherRealmGetsNoAllocation(t *testing.T) {
	e := newDesktopRelayEnv(t, nil)
	e.apply(t, targetPeer("127.0.0.1"))
	username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))

	// The unsigned Allocate is answered with the realm the relay announces.
	c := dialRawTURN(t, e.server)
	msg, err := stun.Build(stun.TransactionID, stun.NewType(stun.MethodAllocate, stun.ClassRequest), udpTransport, stun.Fingerprint)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	res, err := c.transact(msg)
	if err != nil {
		t.Fatalf("unsigned Allocate: %v", err)
	}
	var realm stun.Realm
	if err := realm.GetFrom(res); err != nil || realm.String() != "plexsphere" || stunCode(t, res) != 401 {
		t.Errorf("unsigned Allocate = %d with realm %q (%v), want 401 with realm plexsphere", stunCode(t, res), realm, err)
	}

	for _, other := range []string{"other", "Plexsphere", "plexsphere.example"} {
		res, err := signedRequest(c.transact, stun.MethodAllocate, username, other, credential, udpTransport)
		if err != nil {
			t.Fatalf("Allocate in realm %q: %v", other, err)
		}
		if code := stunCode(t, res); code != 401 {
			t.Errorf("Allocate in realm %q = %d, want 401", other, code)
		}
	}
	if n := e.meshBinds.Load(); n != 0 {
		t.Errorf("relayed sockets bound after other realms = %d, want 0", n)
	}
	if n := e.logs.count("reason=realm"); n != 3 {
		t.Errorf("realm refusals logged = %d, want 3:\n%s", n, e.logs.String())
	}

	// The same request in the plexsphere realm allocates.
	if code, err := c.allocate(username, credential); err != nil || code != 200 {
		t.Errorf("Allocate in realm plexsphere = %d, %v, want 200", code, err)
	}
}

// A viewer with a valid credential allocates a relayed address on the
// bridge's mesh address, and datagrams pass both ways between it and the
// target. The allocation's pinhole lets the target's mesh address alone reach
// the relayed socket.
func TestDesktopRelay_AllocatesOnMeshAddressAndRelays(t *testing.T) {
	e := newDesktopRelayEnv(t, nil)
	target := listenLoopbackUDP(t, loopback)
	e.apply(t, targetPeer("127.0.0.1"))
	username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))

	_, relayed := e.allocate(t, username, credential)
	local := addrPortOf(t, relayed.LocalAddr())
	if local.Addr() != loopback {
		t.Errorf("relayed address %s, want one on the mesh address %s", local, loopback)
	}

	relayTo(t, relayed, target, "from the viewer")
	relayFrom(t, relayed, target, "from the target")

	opened, closed := e.pinholes.state()
	want := []policy.Pinhole{{Interface: "", Local: local, Remote: loopback}}
	if !slices.Equal(opened, want) || len(closed) != 0 {
		t.Errorf("pinholes opened %v, closed %v, want %v open", opened, closed, want)
	}
	if total, per := desktopRelayCounts(e.r); total != 1 || per[username] != 1 {
		t.Errorf("counts = %d, %v, want 1 in all and 1 for the username", total, per)
	}
}

// The relay admits only the target's mesh address as a peer: CreatePermission
// for any other address answers 403, ChannelBind 401, and a Send indication
// toward another address reaches no socket.
func TestDesktopRelay_PermissionAdmitsTargetOnly(t *testing.T) {
	e := newDesktopRelayEnv(t, nil)
	target := listenLoopbackUDP(t, loopback)
	e.apply(t, targetPeer("127.0.0.1"), api.SnapshotPeer{NodeID: testDesktopOther, MeshIP: "127.0.0.2"})
	username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))
	c, relayed := e.allocate(t, username, credential)

	// Another peer of the pull is no target of this session.
	other := netip.MustParseAddrPort("127.0.0.2:9")
	if err := c.CreatePermission(net.UDPAddrFromAddrPort(other)); err == nil || turnErrorCode(t, err) != 403 {
		t.Errorf("CreatePermission for %s = %v, want 403", other, err)
	}
	if err := c.CreatePermission(target.LocalAddr()); err != nil {
		t.Errorf("CreatePermission for the target = %v, want nil", err)
	}

	// The pion client binds channels of its own as it sends, and closes its
	// allocation when the relay refuses one, so ChannelBind is driven on an
	// allocation of a plain socket.
	raw := dialRawTURN(t, e.server)
	if code, err := raw.allocate(username, credential); err != nil || code != 200 {
		t.Fatalf("Allocate on a plain socket = %d, %v, want 200", code, err)
	}
	res, err := signedRequest(raw.transact, stun.MethodChannelBind, username, desktopRelayRealm, credential, channelNumber(0x4000), xorPeerAddress(other))
	if err != nil {
		t.Fatalf("ChannelBind for %s: %v", other, err)
	}
	if code := stunCode(t, res); code != 401 {
		t.Errorf("ChannelBind for %s = %d, want 401", other, code)
	}
	res, err = signedRequest(raw.transact, stun.MethodChannelBind, username, desktopRelayRealm, credential, channelNumber(0x4001), xorPeerAddress(addrPortOf(t, target.LocalAddr())))
	if err != nil {
		t.Fatalf("ChannelBind for the target: %v", err)
	}
	if code := stunCode(t, res); code != 200 {
		t.Errorf("ChannelBind for the target = %d, want 200", code)
	}
	if n := e.logs.count("reason=not_target"); n != 2 {
		t.Errorf("permission refusals logged = %d, want 2:\n%s", n, e.logs.String())
	}

	relayTo(t, relayed, target, "to the target")

	t.Run("a Send indication to another address reaches no socket", func(t *testing.T) {
		stranger := listenLoopbackUDP(t, desktopRelaySecondLoopback(t))
		send := func(to netip.AddrPort, payload string) {
			msg, err := stun.Build(stun.TransactionID, stun.NewType(stun.MethodSend, stun.ClassIndication),
				xorPeerAddress(to), stun.RawAttribute{Type: stun.AttrData, Value: []byte(payload)}, stun.Fingerprint)
			if err != nil {
				t.Fatalf("Build: %v", err)
			}
			if _, err := c.WriteTo(msg.Raw, e.server); err != nil {
				t.Fatalf("send indication: %v", err)
			}
		}
		send(addrPortOf(t, stranger.LocalAddr()), "astray")
		// pion handles the client's datagrams in order: once the target
		// reads the second, the first was handled.
		send(addrPortOf(t, target.LocalAddr()), "in order")
		if got, _ := readUDP(t, target); got != "in order" {
			t.Errorf("target read %q, want %q", got, "in order")
		}
		_ = stranger.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		buf := make([]byte, 1500)
		if n, from, err := stranger.ReadFrom(buf); err == nil {
			t.Errorf("the stranger read %q from %v", buf[:n], from)
		}
	})

	// The relayed socket itself writes to the target alone, behind pion's
	// permission check.
	t.Run("the relayed socket writes to the target alone", func(t *testing.T) {
		e.r.mu.Lock()
		a := e.r.byRelay[addrPortOf(t, relayed.LocalAddr())]
		e.r.mu.Unlock()
		if a == nil {
			t.Fatalf("the relay holds no allocation on %s", relayed.LocalAddr())
		}
		conn := &desktopRelayConn{UDPConn: a.conn, a: a}
		if _, err := conn.WriteTo([]byte("x"), net.UDPAddrFromAddrPort(other)); err == nil {
			t.Errorf("WriteTo %s = nil, want a refusal", other)
		}
		if _, err := conn.WriteTo([]byte("direct"), target.LocalAddr()); err != nil {
			t.Errorf("WriteTo the target = %v, want nil", err)
		}
		if got, _ := readUDP(t, target); got != "direct" {
			t.Errorf("target read %q, want %q", got, "direct")
		}
	})

	// The handler finds the allocation through its client's address on its
	// own transport: an unknown client and the same client on the relay over
	// TLS have none.
	t.Run("an unknown client", func(t *testing.T) {
		e.r.mu.Lock()
		var known net.Addr
		for key := range e.r.byClient {
			known, _ = net.ResolveUDPAddr("udp", key.addr)
		}
		e.r.mu.Unlock()
		if known == nil {
			t.Fatal("the relay records no client")
		}
		targetIP := net.IPv4(127, 0, 0, 1)
		if !e.r.permissionHandler(desktopRelayTransportUDP)(known, targetIP) {
			t.Errorf("permission for the viewer %s over udp = false, want true", known)
		}
		for _, tt := range []struct {
			transport string
			client    net.Addr
		}{
			{desktopRelayTransportUDP, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 50000}},
			{desktopRelayTransportTLS, known},
		} {
			if e.r.permissionHandler(tt.transport)(tt.client, targetIP) {
				t.Errorf("permission for %s over %s = true, want false", tt.client, tt.transport)
			}
		}
		if n := e.logs.count("reason=unknown_client"); n != 2 {
			t.Errorf("unknown client refusals logged = %d, want 2", n)
		}
	})
}

// A target that is no peer of the last pull, or has no valid mesh address
// in it, gets no allocation, 508, and no socket is bound for it. The pull
// that lists it admits the next allocation.
func TestDesktopRelay_TargetNoPeerRefusedUntilApply(t *testing.T) {
	e := newDesktopRelayEnv(t, nil)
	username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))
	const (
		noPeer    = "the target is no peer of the last state pull"
		noAddress = "the target has no valid mesh address"
	)
	refusals := []struct {
		name  string
		peers []api.SnapshotPeer
		cause string
	}{
		{"a pull without the target", []api.SnapshotPeer{{NodeID: testDesktopOther, MeshIP: "127.0.0.1"}}, noPeer},
		{"an empty pull", nil, noPeer},
		{"no mesh address", []api.SnapshotPeer{targetPeer("")}, noAddress},
		{"a mesh address that does not parse", []api.SnapshotPeer{targetPeer("127.0.0")}, noAddress},
	}
	for _, tt := range refusals {
		e.apply(t, tt.peers...)
		before := e.logs.count(tt.cause)
		if code := e.allocateRefused(t, turn.RequestedAddressFamilyIPv4, username, credential); code != 508 {
			t.Errorf("%s: Allocate = %d, want 508", tt.name, code)
		}
		if n := e.logs.count(tt.cause) - before; n != 1 {
			t.Errorf("%s: refusals naming %q = %d, want 1", tt.name, tt.cause, n)
		}
	}
	if n := e.meshBinds.Load(); n != 0 {
		t.Errorf("relayed sockets bound = %d, want 0", n)
	}
	if n := e.logs.count("reason=target"); n != len(refusals) {
		t.Errorf("target refusals logged = %d, want %d:\n%s", n, len(refusals), e.logs.String())
	}
	if total, per := desktopRelayCounts(e.r); total != 0 || len(per) != 0 {
		t.Errorf("counts after refusals = %d, %v, want none", total, per)
	}

	// The pull's node id is compared in lowercase.
	e.apply(t, api.SnapshotPeer{NodeID: strings.ToUpper(testDesktopTarget), MeshIP: "127.0.0.1"})
	e.allocate(t, username, credential)
}

// Before the first pull, and while the bridge has no mesh address, no
// allocation is made and no socket bound.
func TestDesktopRelay_AllocateWithoutPullOrMeshAddress(t *testing.T) {
	e := newDesktopRelayEnv(t, nil)
	username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))

	if code := e.allocateRefused(t, turn.RequestedAddressFamilyIPv4, username, credential); code != 508 {
		t.Errorf("Allocate before any pull = %d, want 508", code)
	}
	if !strings.Contains(e.logs.String(), "no state pull applied yet") {
		t.Errorf("the refusal before any pull does not name its cause:\n%s", e.logs.String())
	}

	e.apply(t, targetPeer("127.0.0.1"))
	e.mesh.set(netip.Addr{})
	if code := e.allocateRefused(t, turn.RequestedAddressFamilyIPv4, username, credential); code != 508 {
		t.Errorf("Allocate without a mesh address = %d, want 508", code)
	}
	if n := e.logs.count("reason=mesh_address"); n != 1 {
		t.Errorf("mesh address refusals logged = %d, want 1", n)
	}
	if n := e.meshBinds.Load(); n != 0 {
		t.Errorf("relayed sockets bound = %d, want 0", n)
	}
	if total, _ := desktopRelayCounts(e.r); total != 0 {
		t.Errorf("allocations counted after refusals = %d, want 0", total)
	}

	e.mesh.set(loopback)
	e.allocate(t, username, credential)
	if total, _ := desktopRelayCounts(e.r); total != 1 {
		t.Errorf("allocations counted = %d, want 1", total)
	}
}

// The relay relays over the mesh address's family alone and serves no TCP
// allocation (RFC 6062). pion answers each such Allocate with 508, and no
// socket is bound.
func TestDesktopRelay_IPv6AndTCPAllocationsRefused(t *testing.T) {
	username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))
	tests := []struct {
		name   string
		mesh   string
		family turn.RequestedAddressFamily
	}{
		{"IPv6 on an IPv4 mesh address", "127.0.0.1", turn.RequestedAddressFamilyIPv6},
		{"IPv4 on an IPv6 mesh address", "::1", turn.RequestedAddressFamilyIPv4},
		{"IPv6 toward an IPv4 target", "::1", turn.RequestedAddressFamilyIPv6},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newDesktopRelayEnv(t, nil)
			e.mesh.set(netip.MustParseAddr(tt.mesh))
			e.apply(t, targetPeer("127.0.0.1"))
			if code := e.allocateRefused(t, tt.family, username, credential); code != 508 {
				t.Errorf("Allocate = %d, want 508", code)
			}
			if n := e.meshBinds.Load(); n != 0 {
				t.Errorf("relayed sockets bound = %d, want 0", n)
			}
			if n := e.logs.count("reason=address_family"); n != 1 {
				t.Errorf("address family refusals logged = %d, want 1:\n%s", n, e.logs.String())
			}
			if total, _ := desktopRelayCounts(e.r); total != 0 {
				t.Errorf("allocations counted = %d, want 0", total)
			}
		})
	}

	t.Run("TCP", func(t *testing.T) {
		e := newDesktopRelayEnv(t, nil)
		e.apply(t, targetPeer("127.0.0.1"))
		c := e.turnClient(t, turn.RequestedAddressFamilyIPv4, username, credential)
		alloc, err := c.AllocateTCP()
		if err == nil {
			_ = alloc.Close()
			t.Fatalf("AllocateTCP = %v, want a refusal", alloc.Addr())
		}
		if code := turnErrorCode(t, err); code != 508 {
			t.Errorf("AllocateTCP = %d, want 508", code)
		}
		if n := e.meshBinds.Load(); n != 0 {
			t.Errorf("relayed sockets bound = %d, want 0", n)
		}
		if n := e.logs.count("reason=tcp"); n != 1 {
			t.Errorf("tcp refusals logged = %d, want 1", n)
		}
		g := &desktopRelayGenerator{r: e.r, transport: desktopRelayTransportUDP}
		if conn, err := g.AllocateConn(turn.AllocateConnConfig{}); err == nil {
			_ = conn.Close()
			t.Errorf("AllocateConn = nil error, want a refusal")
		}
	})
}

// ---------------------------------------------------------------------------
// Quota
// ---------------------------------------------------------------------------

// One username holds at most 16 allocations; the 17th answers 486 while
// another username still allocates, and an allocation that ends frees its
// place.
func TestDesktopRelay_QuotaPerUsername(t *testing.T) {
	e := newDesktopRelayEnv(t, nil)
	e.apply(t, targetPeer("127.0.0.1"))
	username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))

	clients := make([]*rawTURN, 16)
	for i := range clients {
		clients[i] = dialRawTURN(t, e.server)
		if code, err := clients[i].allocate(username, credential); err != nil || code != 200 {
			t.Fatalf("allocation %d = %d, %v, want 200", i+1, code, err)
		}
	}
	seventeenth := dialRawTURN(t, e.server)
	if code, err := seventeenth.allocate(username, credential); err != nil || code != 486 {
		t.Fatalf("allocation 17 = %d, %v, want 486", code, err)
	}
	if n := e.logs.count("reason=quota_per_username"); n != 1 {
		t.Errorf("per-username quota refusals logged = %d, want 1", n)
	}

	otherUsername, otherCredential := desktopRelayCredentials(t, testSession(1), testDesktopTarget, relayStart.Add(time.Hour))
	if code, err := dialRawTURN(t, e.server).allocate(otherUsername, otherCredential); err != nil || code != 200 {
		t.Errorf("another username's allocation = %d, %v, want 200", code, err)
	}

	clients[0].release(t, username, credential)
	if code, err := seventeenth.allocate(username, credential); err != nil || code != 200 {
		t.Errorf("allocation 17 after one ended = %d, %v, want 200", code, err)
	}
	if total, per := desktopRelayCounts(e.r); total != 17 || per[username] != 16 || per[otherUsername] != 1 {
		t.Errorf("counts = %d, %v, want 17 in all, 16 and 1", total, per)
	}
}

// The relay holds at most 512 allocations in all; the 513th answers 486
// and logs one Warn each time the relay fills up, and an allocation that ends
// frees its place.
func TestDesktopRelay_QuotaInAll(t *testing.T) {
	e := newDesktopRelayEnv(t, nil)
	e.apply(t, targetPeer("127.0.0.1"))

	type holder struct {
		c                    *rawTURN
		username, credential string
	}
	holders := make([]holder, 0, 512)
	for s := range 32 {
		username, credential := desktopRelayCredentials(t, testSession(s), testDesktopTarget, relayStart.Add(time.Hour))
		for range 16 {
			holders = append(holders, holder{dialRawTURN(t, e.server), username, credential})
		}
	}
	var wg sync.WaitGroup
	errs := make([]error, len(holders))
	for s := range 32 {
		wg.Go(func() {
			for i := s * 16; i < (s+1)*16; i++ {
				code, err := holders[i].c.allocate(holders[i].username, holders[i].credential)
				if err == nil && code != 200 {
					err = fmt.Errorf("answered %d", code)
				}
				errs[i] = err
			}
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("allocation %d: %v", i+1, err)
		}
	}
	if total, _ := desktopRelayCounts(e.r); total != 512 {
		t.Fatalf("allocations counted = %d, want 512", total)
	}

	username, credential := desktopRelayCredentials(t, testSession(32), testDesktopTarget, relayStart.Add(time.Hour))
	extra := dialRawTURN(t, e.server)
	for range 2 {
		if code, err := extra.allocate(username, credential); err != nil || code != 486 {
			t.Fatalf("allocation 513 = %d, %v, want 486", code, err)
		}
	}
	const warn = "desktop relay: allocation quota reached"
	if n := relayLogLines(e.logs, warn); n != 1 {
		t.Errorf("quota warnings after two refusals = %d, want 1", n)
	}
	if line := relayLogLine(t, e.logs, warn); !strings.Contains(line, "level=WARN") || !strings.Contains(line, "limit=512") {
		t.Errorf("quota warning %q, want level=WARN and limit=512", line)
	}

	holders[0].c.release(t, holders[0].username, holders[0].credential)
	if code, err := extra.allocate(username, credential); err != nil || code != 200 {
		t.Fatalf("allocation 513 after one ended = %d, %v, want 200", code, err)
	}
	if code, err := dialRawTURN(t, e.server).allocate(username, credential); err != nil || code != 486 {
		t.Fatalf("allocation 513 once full again = %d, %v, want 486", code, err)
	}
	if n := relayLogLines(e.logs, warn); n != 2 {
		t.Errorf("quota warnings after the relay filled up again = %d, want 2", n)
	}
}

// ---------------------------------------------------------------------------
// Expiry, mesh address, logs
// ---------------------------------------------------------------------------

// pion runs the auth handler for every Refresh, CreatePermission and
// ChannelBind, so a username whose expiry passed keeps nothing alive: each
// answers 401, and the allocation ends at the lifetime it last asked for,
// with its socket, its pinhole and its place in the quota.
func TestDesktopRelay_RefreshAfterExpiryRefused(t *testing.T) {
	t.Run("each request after the expiry answers 401", func(t *testing.T) {
		e := newDesktopRelayEnv(t, nil)
		target := listenLoopbackUDP(t, loopback)
		e.apply(t, targetPeer("127.0.0.1"))
		username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))
		c, _ := e.allocate(t, username, credential)
		transact := clientTransact(c, e.server)
		peer := xorPeerAddress(addrPortOf(t, target.LocalAddr()))

		res, err := signedRequest(transact, stun.MethodRefresh, username, desktopRelayRealm, credential, lifetimeAttr(600))
		if err != nil || stunCode(t, res) != 200 {
			t.Fatalf("Refresh before the expiry = %v, %v, want 200", res, err)
		}

		e.clock.Add(time.Hour)
		for _, tt := range []struct {
			method stun.Method
			attrs  []stun.Setter
		}{
			{stun.MethodRefresh, []stun.Setter{lifetimeAttr(600)}},
			{stun.MethodCreatePermission, []stun.Setter{peer}},
			{stun.MethodChannelBind, []stun.Setter{channelNumber(0x4000), peer}},
		} {
			res, err := signedRequest(transact, tt.method, username, desktopRelayRealm, credential, tt.attrs...)
			if err != nil {
				t.Fatalf("%s after the expiry: %v", tt.method, err)
			}
			if code := stunCode(t, res); code != 401 {
				t.Errorf("%s after the expiry = %d, want 401", tt.method, code)
			}
			if n := e.logs.count("reason=username method=" + tt.method.String()); n != 1 {
				t.Errorf("%s refusals logged = %d, want 1", tt.method, n)
			}
		}
	})

	t.Run("the allocation ends at its lifetime", func(t *testing.T) {
		const lifetime = 2 * time.Second
		e := newDesktopRelayEnv(t, nil)
		e.apply(t, targetPeer("127.0.0.1"))
		username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))

		// pion grants a lifetime the client asks for below an hour, and a
		// raw client refreshes nothing by itself.
		raw := dialRawTURN(t, e.server)
		res, err := signedRequest(raw.transact, stun.MethodAllocate, username, desktopRelayRealm, credential, udpTransport, lifetimeAttr(uint32(lifetime/time.Second)))
		if err != nil || stunCode(t, res) != 200 {
			t.Fatalf("Allocate with a lifetime of %s = %v, %v, want 200", lifetime, res, err)
		}
		allocated := time.Now()
		opened, _ := e.pinholes.state()
		if len(opened) != 1 {
			t.Fatalf("pinholes opened = %v, want one", opened)
		}
		relayed := opened[0].Local

		e.clock.Add(time.Hour)
		res, err = signedRequest(raw.transact, stun.MethodRefresh, username, desktopRelayRealm, credential, lifetimeAttr(600))
		if err != nil {
			t.Fatalf("Refresh after the expiry: %v", err)
		}
		if code := stunCode(t, res); code != 401 {
			t.Fatalf("Refresh after the expiry = %d, want 401", code)
		}
		// The refusal ends nothing by itself: the allocation lives on until
		// its lifetime passes.
		if _, closed := e.pinholes.state(); len(closed) != 0 && time.Since(allocated) < lifetime {
			t.Errorf("pinholes closed %v before the lifetime passed, want none", closed)
		}

		deadline := allocated.Add(lifetime + 3*time.Second)
		for {
			total, per := desktopRelayCounts(e.r)
			_, closed := e.pinholes.state()
			if total == 0 && len(per) == 0 && len(closed) == 1 {
				if closed[0] != opened[0] {
					t.Errorf("closed %v, want %v", closed[0], opened[0])
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("3s after the lifetime: counts %d, %v and pinholes closed %v, want none counted and the one closed", total, per, closed)
			}
			time.Sleep(10 * time.Millisecond)
		}
		wantBindable(t, relayed)
	})
}

// Each allocation reads the mesh address when it is made: one made after the
// address moved sits on the new address, and one made before it keeps
// relaying on the old one (plan decision 12).
func TestDesktopRelay_AllocationFollowsMeshAddress(t *testing.T) {
	second := desktopRelaySecondLoopback(t)
	e := newDesktopRelayEnv(t, nil)
	target := listenLoopbackUDP(t, loopback)
	e.apply(t, targetPeer("127.0.0.1"))

	before, beforeCredential := desktopRelayCredentials(t, testSession(1), testDesktopTarget, relayStart.Add(time.Hour))
	_, old := e.allocate(t, before, beforeCredential)
	if got := addrPortOf(t, old.LocalAddr()).Addr(); got != loopback {
		t.Fatalf("relayed address before the move on %s, want %s", got, loopback)
	}

	e.mesh.set(second)
	after, afterCredential := desktopRelayCredentials(t, testSession(2), testDesktopTarget, relayStart.Add(time.Hour))
	_, moved := e.allocate(t, after, afterCredential)
	movedLocal := addrPortOf(t, moved.LocalAddr())
	if movedLocal.Addr() != second {
		t.Errorf("relayed address after the move on %s, want %s", movedLocal.Addr(), second)
	}

	relayTo(t, old, target, "on the old address")
	relayTo(t, moved, target, "on the new address")

	opened, closed := e.pinholes.state()
	if len(opened) != 2 || opened[1] != (policy.Pinhole{Local: movedLocal, Remote: loopback}) || len(closed) != 0 {
		t.Errorf("pinholes opened %v, closed %v, want the second on %s and none closed", opened, closed, movedLocal)
	}
}

// One Info line per allocation names its session, target, transport and
// relayed address; nothing else the relay logs is Info but the start, and no
// line at any level holds a credential, the relay key, the NSK or a long-term
// key. pion's own Debug and Trace lines are dropped.
func TestDesktopRelay_LogsOneInfoPerAllocationAndNoCredential(t *testing.T) {
	e := newDesktopRelayEnv(t, nil)
	target := listenLoopbackUDP(t, loopback)
	e.apply(t, targetPeer("127.0.0.1"))
	username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))
	other, otherCredential := desktopRelayCredentials(t, testSession(1), testDesktopTarget, relayStart.Add(time.Hour))
	expired, expiredCredential := desktopRelayCredentials(t, testSession(2), testDesktopTarget, relayStart)

	e.allocateRefused(t, turn.RequestedAddressFamilyIPv4, username, otherCredential)
	e.allocateRefused(t, turn.RequestedAddressFamilyIPv4, expired, expiredCredential)
	if _, err := signedRequest(dialRawTURN(t, e.server).transact, stun.MethodAllocate, username, "other", credential, udpTransport); err != nil {
		t.Fatalf("Allocate in another realm: %v", err)
	}
	c, relayed := e.allocate(t, username, credential)
	relayTo(t, relayed, target, "out")
	relayFrom(t, relayed, target, "back")
	if err := c.CreatePermission(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 9}); err == nil {
		t.Errorf("CreatePermission for a stranger = nil, want 403")
	}
	_, second := e.allocate(t, other, otherCredential)
	_ = relayed.Close()
	e.pinholes.waitClosed(t, 1)
	e.apply(t)
	e.pinholes.waitClosed(t, 2)
	if err := e.r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	logs := e.logs.String()

	var info []string
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, "level=INFO") {
			info = append(info, line)
		}
		if strings.Contains(line, "level=WARN") || strings.Contains(line, "level=ERROR") {
			t.Errorf("unexpected line: %s", line)
		}
		if strings.Contains(line, `msg="desktop relay: pion: `) && (strings.Contains(line, "severity=debug") || strings.Contains(line, "severity=trace")) {
			t.Errorf("pion's own debug line passed: %s", line)
		}
	}
	if len(info) != 3 {
		t.Errorf("Info lines = %d, want 3, the start and one per allocation:\n%s", len(info), strings.Join(info, "\n"))
	}
	for _, tt := range []struct {
		username string
		relayed  net.PacketConn
	}{{username, relayed}, {other, second}} {
		u, err := parseDesktopRelayUsername(tt.username, relayStart)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		want := fmt.Sprintf("session_id=%s target_node_id=%s transport=udp relayed_address=%s", u.SessionID, u.TargetNodeID, addrPortOf(t, tt.relayed.LocalAddr()))
		if n := strings.Count(logs, `msg="desktop relay: allocation created" component=bridge `+want); n != 1 {
			t.Errorf("Info lines for %s = %d, want 1 with %q", u.SessionID, n, want)
		}
	}

	key, _ := desktopRelayKey(desktopRelayVectorNSK(), desktopRelayVectorBridge)
	nsk := desktopRelayVectorNSK()
	secrets := map[string]string{
		"the credential":            credential,
		"the other credential":      otherCredential,
		"the expired credential":    expiredCredential,
		"the relay key in hex":      hex.EncodeToString(key),
		"the relay key in base64":   base64.StdEncoding.EncodeToString(key),
		"the NSK in hex":            hex.EncodeToString(nsk),
		"the NSK in base64":         base64.StdEncoding.EncodeToString(nsk),
		"the long-term key in hex":  hex.EncodeToString(turn.GenerateAuthKey(username, desktopRelayRealm, credential)),
		"the long-term key escaped": fmt.Sprintf("%q", turn.GenerateAuthKey(username, desktopRelayRealm, credential)),
	}
	for name, secret := range secrets {
		if strings.Contains(logs, secret) {
			t.Errorf("the logs hold %s", name)
		}
	}
}

// pion's Trace and Debug lines are dropped; its Info, Warn and Error lines
// pass on at Debug with their severity and the logger's scope.
func TestDesktopRelayPionLogs(t *testing.T) {
	logger, logs := newRelayLogger()
	l := desktopRelayPionLogs{logger.With("component", "bridge")}.NewLogger("turn")
	l.Trace("trace")
	l.Tracef("trace %d", 1)
	l.Debug("debug")
	l.Debugf("debug %d", 1)
	l.Info("info")
	l.Infof("info %d", 1)
	l.Warn("warn")
	l.Warnf("warn %d", 1)
	l.Error("error")
	l.Errorf("error %d", 1)

	var got []string
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		// Drop the time, the one member that differs per run.
		_, rest, _ := strings.Cut(line, " ")
		got = append(got, rest)
	}
	want := []string{
		`level=DEBUG msg="desktop relay: pion: info" component=bridge scope=turn severity=info`,
		`level=DEBUG msg="desktop relay: pion: info 1" component=bridge scope=turn severity=info`,
		`level=DEBUG msg="desktop relay: pion: warn" component=bridge scope=turn severity=warn`,
		`level=DEBUG msg="desktop relay: pion: warn 1" component=bridge scope=turn severity=warn`,
		`level=DEBUG msg="desktop relay: pion: error" component=bridge scope=turn severity=error`,
		`level=DEBUG msg="desktop relay: pion: error 1" component=bridge scope=turn severity=error`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("lines =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// ---------------------------------------------------------------------------
// Bind, pinholes, Close
// ---------------------------------------------------------------------------

// A UDP port another socket holds fails the bind: one Error names the port
// and the status reads bind_failed. RetryBind binds again only while the bind
// failed, logs a retry that fails again at Debug and one that binds at Info.
func TestDesktopRelay_BindFailureAndRetry(t *testing.T) {
	holder := listenLoopbackUDP(t, loopback)
	port := addrPortOf(t, holder.LocalAddr()).Port()
	logger, logs := newRelayLogger()
	status := NewDesktopRelayStatusTracker()
	r, err := NewDesktopRelay(DesktopRelayDeps{
		NodeID:  desktopRelayVectorBridge,
		NSK:     desktopRelayVectorNSK(),
		UDPPort: int(port),
		MeshIP:  func() netip.Addr { return loopback },
		Status:  status,
	}, logger)
	if err != nil {
		t.Fatalf("NewDesktopRelay: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	binds := 0
	listen := loopbackListenUDP(r)
	r.listenUDP = func(p int) (net.PacketConn, error) {
		binds++
		return listen(p)
	}
	request := func() string { return mustJSON(t, status.Request()) }
	failed := fmt.Sprintf(`{"state":"bind_failed","udp_port":%d}`, port)
	serving := fmt.Sprintf(`{"state":"serving","udp_port":%d}`, port)

	r.Start()
	if got := request(); got != failed {
		t.Errorf("status after a failed bind = %s, want %s", got, failed)
	}
	line := relayLogLine(t, logs, "desktop relay: udp bind failed")
	if !strings.Contains(line, "level=ERROR") || !strings.Contains(line, fmt.Sprintf("udp_port=%d", port)) {
		t.Errorf("bind failure line %q, want level=ERROR and udp_port=%d", line, port)
	}

	r.RetryBind()
	if got := request(); got != failed {
		t.Errorf("status after a retry that failed = %s, want %s", got, failed)
	}
	if line := relayLogLine(t, logs, "desktop relay: udp bind failed again"); !strings.Contains(line, "level=DEBUG") {
		t.Errorf("retry failure line %q, want level=DEBUG", line)
	}
	if n := logs.count("level=ERROR"); n != 1 {
		t.Errorf("Error lines after a retry that failed = %d, want 1", n)
	}

	_ = holder.Close()
	takeDesktopRelaySignal(status)
	r.RetryBind()
	if got := request(); got != serving {
		t.Errorf("status after a retry that bound = %s, want %s", got, serving)
	}
	if !takeDesktopRelaySignal(status) {
		t.Error("a retry that bound signalled no change")
	}
	if line := relayLogLine(t, logs, "desktop relay: serving over udp"); !strings.Contains(line, "level=INFO") || !strings.Contains(line, fmt.Sprintf("udp_port=%d", port)) {
		t.Errorf("serving line %q, want level=INFO and udp_port=%d", line, port)
	}

	// The relay answers on the port: an unsigned Allocate gets its 401.
	msg, err := stun.Build(stun.TransactionID, stun.NewType(stun.MethodAllocate, stun.ClassRequest), udpTransport, stun.Fingerprint)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	res, err := dialRawTURN(t, net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, port))).transact(msg)
	if err != nil || stunCode(t, res) != 401 {
		t.Errorf("unsigned Allocate on the retried port = %v, %v, want 401", res, err)
	}

	if binds != 3 {
		t.Fatalf("binds = %d, want 3", binds)
	}
	r.RetryBind()
	r.Start()
	if binds != 3 {
		t.Errorf("binds after RetryBind and Start on a serving relay = %d, want 3", binds)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	wantBindable(t, netip.AddrPortFrom(loopback, port))
	r.RetryBind()
	if binds != 3 {
		t.Errorf("binds after Close = %d, want 3", binds)
	}
}

// Each allocation opens one pinhole, {mesh interface, relayed address,
// target}, and closes it once when the allocation ends: when the viewer ends
// it, and when a pull moves the target or drops it, which ends the
// allocation too.
func TestDesktopRelay_PinholeFollowsAllocation(t *testing.T) {
	e := newDesktopRelayEnv(t, func(e *desktopRelayEnv) {
		// A pinhole names the mesh interface; the test's sockets bind no
		// interface, since this host's mesh interface is real.
		e.r.meshIface = "mesh0"
		e.r.listenMesh = func(network string, addr netip.Addr) (*net.UDPConn, error) {
			e.meshBinds.Add(1)
			return listenDesktopRelayMesh("", network, addr)
		}
	})
	e.apply(t, targetPeer("127.0.0.1"))
	username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))
	srv := e.r.udp

	allocate := func() netip.AddrPort {
		t.Helper()
		_, relayed := e.allocate(t, username, credential)
		local := addrPortOf(t, relayed.LocalAddr())
		opened, _ := e.pinholes.state()
		if want := (policy.Pinhole{Interface: "mesh0", Local: local, Remote: loopback}); opened[len(opened)-1] != want {
			t.Errorf("pinhole opened %v, want %v", opened[len(opened)-1], want)
		}
		return local
	}

	// The viewer ends the allocation.
	_, relayed := e.allocate(t, username, credential)
	first, _ := e.pinholes.state()
	e.apply(t, targetPeer("127.0.0.1"))
	if _, closed := e.pinholes.state(); len(closed) != 0 {
		t.Errorf("a pull that keeps the target closed %v", closed)
	}
	_ = relayed.Close()
	if closed := e.pinholes.waitClosed(t, 1); closed[0] != first[0] {
		t.Errorf("closed %v, want %v", closed[0], first[0])
	}

	// A pull moves the target.
	moved := allocate()
	e.apply(t, targetPeer("127.0.0.9"))
	if _, closed := e.pinholes.state(); len(closed) != 2 || closed[1].Local != moved {
		t.Errorf("after the target moved, closed %v, want the pinhole of %s", closed, moved)
	}
	wantBindable(t, moved)
	if !strings.Contains(e.logs.String(), "reason=target_moved") {
		t.Errorf("no allocation ended with reason=target_moved:\n%s", e.logs.String())
	}

	// A pull drops the target.
	e.apply(t, targetPeer("127.0.0.1"))
	left := allocate()
	e.apply(t, api.SnapshotPeer{NodeID: testDesktopOther, MeshIP: "127.0.0.1"})
	if _, closed := e.pinholes.state(); len(closed) != 3 || closed[2].Local != left {
		t.Errorf("after the target left, closed %v, want the pinhole of %s", closed, left)
	}
	wantBindable(t, left)
	if !strings.Contains(e.logs.String(), "reason=target_left") {
		t.Errorf("no allocation ended with reason=target_left:\n%s", e.logs.String())
	}

	// pion deletes each ended allocation itself once its socket is closed;
	// no pinhole is closed twice.
	deadline := time.Now().Add(2 * time.Second)
	for srv.AllocationCount() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("pion holds %d allocations 2s after each ended, want 0", srv.AllocationCount())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, closed := e.pinholes.state(); len(closed) != 3 {
		t.Errorf("pinholes closed = %d, want 3, each once", len(closed))
	}
	if total, per := desktopRelayCounts(e.r); total != 0 || len(per) != 0 {
		t.Errorf("counts = %d, %v, want none", total, per)
	}
}

// A pinhole that does not open logs one Warn with its remote address, and the
// allocation goes on.
func TestDesktopRelay_PinholeFailureWarnsAndAllocates(t *testing.T) {
	e := newDesktopRelayEnv(t, nil)
	e.pinholes.err = errors.New("policy: pinhole: nft refused")
	target := listenLoopbackUDP(t, loopback)
	e.apply(t, targetPeer("127.0.0.1"))
	username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))

	_, relayed := e.allocate(t, username, credential)
	relayTo(t, relayed, target, "without a pinhole")

	line := relayLogLine(t, e.logs, "desktop relay: pinhole not opened")
	for _, want := range []string{"level=WARN", "remote=127.0.0.1", "session_id=" + testDesktopSession, "nft refused"} {
		if !strings.Contains(line, want) {
			t.Errorf("pinhole line %q lacks %q", line, want)
		}
	}
	_ = relayed.Close()
	deadline := time.Now().Add(2 * time.Second)
	for total, _ := desktopRelayCounts(e.r); total != 0; total, _ = desktopRelayCounts(e.r) {
		if time.Now().After(deadline) {
			t.Fatalf("allocations counted 2s after the viewer ended it = %d, want 0", total)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// pion ends an allocation with its allocation lock held, and a pinhole's
// close is a whole firewall apply. So the pinhole of an allocation pion ended
// closes in the background: while that close is held, the ending viewer's
// Refresh 0 is answered, another viewer is served and the quota is free.
// Close waits for every such close.
func TestDesktopRelay_PinholeClosesOutsidePionsLock(t *testing.T) {
	e := newDesktopRelayEnv(t, nil)
	hold := make(chan struct{})
	var release sync.Once
	releaseHold := func() { release.Do(func() { close(hold) }) }
	// Registered after the env, so it runs before the env's Close.
	t.Cleanup(releaseHold)
	e.pinholes.mu.Lock()
	e.pinholes.hold = hold
	e.pinholes.mu.Unlock()
	e.apply(t, targetPeer("127.0.0.1"))

	username, credential := desktopRelayCredentials(t, testSession(1), testDesktopTarget, relayStart.Add(time.Hour))
	otherUsername, otherCredential := desktopRelayCredentials(t, testSession(2), testDesktopTarget, relayStart.Add(time.Hour))
	ending, other := dialRawTURN(t, e.server), dialRawTURN(t, e.server)
	for _, c := range []struct {
		raw                  *rawTURN
		username, credential string
	}{{ending, username, credential}, {other, otherUsername, otherCredential}} {
		if code, err := c.raw.allocate(c.username, c.credential); err != nil || code != 200 {
			t.Fatalf("Allocate = %d, %v, want 200", code, err)
		}
	}

	// pion deletes the allocation in its read loop, under its lock, before
	// it answers the Refresh 0.
	ending.release(t, username, credential)
	res, err := signedRequest(other.transact, stun.MethodRefresh, otherUsername, desktopRelayRealm, otherCredential, lifetimeAttr(600))
	if err != nil || stunCode(t, res) != 200 {
		t.Fatalf("another viewer's Refresh while a pinhole's close is held = %v, %v, want 200", res, err)
	}
	if total, per := desktopRelayCounts(e.r); total != 1 || per[username] != 0 {
		t.Errorf("counts while the pinhole's close is held = %d, %v, want the ended allocation's place free", total, per)
	}
	if _, closed := e.pinholes.state(); len(closed) != 0 {
		t.Errorf("pinholes closed while the close is held = %v, want none", closed)
	}
	other.release(t, otherUsername, otherCredential)

	done := make(chan error, 1)
	go func() { done <- e.r.Close() }()
	select {
	case err := <-done:
		t.Fatalf("Close = %v while two pinhole closes were held, want it to wait", err)
	case <-time.After(50 * time.Millisecond):
	}
	releaseHold()
	if err := <-done; err != nil {
		t.Fatalf("Close: %v", err)
	}
	opened, closed := e.pinholes.state()
	if len(closed) != 2 {
		t.Errorf("pinholes closed when Close returned = %v, want the 2 opened", closed)
	}
	for _, p := range opened {
		if n := slicesCount(closed, p); n != 1 {
			t.Errorf("pinhole %v closed %d times, want 1", p, n)
		}
	}
}

// An allocation that an Apply ends closes its pinhole outside its once.
// Closing its socket wakes pion's relay loop, which ends the allocation too,
// with its allocation lock held, and finds the end done. So while the
// pinhole's close is held, another viewer's Refresh on the same transport is
// answered and pion forgets the ended allocation; Apply returns once the
// pinhole is closed.
func TestDesktopRelay_ApplyClosesPinholeOutsidePionsLock(t *testing.T) {
	// secondTarget is the target of the viewer whose allocation stays.
	const secondTarget = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2"
	stay := api.SnapshotPeer{NodeID: secondTarget, MeshIP: "127.0.0.1"}
	for _, tt := range []struct {
		name   string
		peers  []api.SnapshotPeer
		reason string
	}{
		{"a pull moves the target", []api.SnapshotPeer{targetPeer("127.0.0.9"), stay}, "target_moved"},
		{"a pull drops the target", []api.SnapshotPeer{stay}, "target_left"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newDesktopRelayEnv(t, nil)
			hold := make(chan struct{})
			var release sync.Once
			releaseHold := func() { release.Do(func() { close(hold) }) }
			// Registered after the env, so it runs before the env's Close.
			t.Cleanup(releaseHold)
			e.pinholes.mu.Lock()
			e.pinholes.hold = hold
			e.pinholes.mu.Unlock()
			e.apply(t, targetPeer("127.0.0.1"), stay)
			srv := e.r.udp

			username, credential := desktopRelayCredentials(t, testSession(1), testDesktopTarget, relayStart.Add(time.Hour))
			otherUsername, otherCredential := desktopRelayCredentials(t, testSession(2), secondTarget, relayStart.Add(time.Hour))
			ending, other := dialRawTURN(t, e.server), dialRawTURN(t, e.server)
			for _, c := range []struct {
				raw                  *rawTURN
				username, credential string
			}{{ending, username, credential}, {other, otherUsername, otherCredential}} {
				if code, err := c.raw.allocate(c.username, c.credential); err != nil || code != 200 {
					t.Fatalf("Allocate = %d, %v, want 200", code, err)
				}
			}
			opened, _ := e.pinholes.state()
			if len(opened) != 2 {
				t.Fatalf("pinholes opened = %v, want two", opened)
			}

			applied := make(chan error, 1)
			go func() { applied <- e.r.Apply(nil, tt.peers) }()
			// The Apply closes the socket and frees the place before it
			// closes the pinhole, whose close is held.
			deadline := time.Now().Add(2 * time.Second)
			for total, _ := desktopRelayCounts(e.r); total != 1; total, _ = desktopRelayCounts(e.r) {
				if time.Now().After(deadline) {
					t.Fatalf("allocations counted 2s after the Apply started = %d, want 1", total)
				}
				time.Sleep(5 * time.Millisecond)
			}

			res, err := signedRequest(other.transact, stun.MethodRefresh, otherUsername, desktopRelayRealm, otherCredential, lifetimeAttr(600))
			if err != nil || stunCode(t, res) != 200 {
				t.Fatalf("another viewer's Refresh while the Apply's pinhole close is held = %v, %v, want 200", res, err)
			}
			// AllocationCount takes pion's lock, so it is read on a goroutine
			// of its own.
			forgotten := make(chan struct{})
			go func() {
				for srv.AllocationCount() != 1 {
					time.Sleep(5 * time.Millisecond)
				}
				close(forgotten)
			}()
			select {
			case <-forgotten:
			case <-time.After(2 * time.Second):
				t.Fatal("pion still held the ended allocation 2s after the Apply ended it, want it forgotten")
			}
			select {
			case err := <-applied:
				t.Fatalf("Apply = %v while its pinhole's close was held, want it to wait", err)
			default:
			}
			if _, closed := e.pinholes.state(); len(closed) != 0 {
				t.Errorf("pinholes closed while the close is held = %v, want none", closed)
			}

			releaseHold()
			if err := <-applied; err != nil {
				t.Fatalf("Apply: %v", err)
			}
			if _, closed := e.pinholes.state(); len(closed) != 1 || closed[0] != opened[0] {
				t.Errorf("pinholes closed when Apply returned = %v, want %v", closed, opened[0])
			}
			if n := e.logs.count("reason=" + tt.reason); n != 1 {
				t.Errorf("allocations ended with reason=%s = %d, want 1:\n%s", tt.reason, n, e.logs.String())
			}
		})
	}
}

// A call that ends an allocation without background returns with the
// pinhole closed, also when pion ended the allocation first: in the
// background while the relay serves, and on pion's own call once Close
// stopped the relay, as when pion's read loop ends and Close ends the same
// allocation.
func TestDesktopRelay_EndWaitsForThePinholeCloseOfAnEarlierEnd(t *testing.T) {
	for _, tt := range []struct {
		name    string
		stopped bool
	}{
		{"pion ended it in the background", false},
		{"pion ended it after Close stopped the relay", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newDesktopRelayEnv(t, nil)
			hold := make(chan struct{})
			var release sync.Once
			releaseHold := func() { release.Do(func() { close(hold) }) }
			// Registered after the env, so it runs before the env's Close.
			t.Cleanup(releaseHold)
			e.pinholes.mu.Lock()
			e.pinholes.hold = hold
			e.pinholes.mu.Unlock()
			e.apply(t, targetPeer("127.0.0.1"))
			username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))
			e.allocate(t, username, credential)

			e.r.mu.Lock()
			var a *desktopRelayAlloc
			for x := range e.r.allocs {
				a = x
			}
			// As Close does first.
			e.r.stopped = tt.stopped
			e.r.mu.Unlock()
			if a == nil {
				t.Fatal("the relay holds no allocation")
			}

			// pion's end runs first; its pinhole close is held.
			go a.end("ended", true)
			deadline := time.Now().Add(2 * time.Second)
			for total, _ := desktopRelayCounts(e.r); total != 0; total, _ = desktopRelayCounts(e.r) {
				if time.Now().After(deadline) {
					t.Fatalf("allocations counted 2s after pion's end = %d, want 0", total)
				}
				time.Sleep(5 * time.Millisecond)
			}
			done := make(chan struct{})
			go func() {
				a.close("relay_closed")
				close(done)
			}()
			select {
			case <-done:
				t.Fatal("close returned while the pinhole close of pion's end was held, want it to wait")
			case <-time.After(50 * time.Millisecond):
			}
			releaseHold()
			<-done
			opened, closed := e.pinholes.state()
			if len(closed) != 1 || closed[0] != opened[0] {
				t.Errorf("pinholes closed when close returned = %v, want %v", closed, opened)
			}
			if n := e.logs.count(`msg="desktop relay: allocation ended"`); n != 1 || e.logs.count("reason=ended") != 1 {
				t.Errorf("allocation ended lines = %d, want 1 with reason=ended:\n%s", n, e.logs.String())
			}
		})
	}
}

// An Apply that moves or drops the target while the generator makes an
// allocation toward it finds no allocation to end: the generator read the
// target before it bound the socket and opened the pinhole. The generator
// checks the target again before it hands pion the socket, so the Allocate
// is refused with 508, and the allocation ends with its socket, its pinhole
// and its place in the quota.
func TestDesktopRelay_TargetChangedWhileAllocating(t *testing.T) {
	for _, tt := range []struct {
		name   string
		peers  []api.SnapshotPeer
		reason string
		err    string
	}{
		{
			"a pull moves the target", []api.SnapshotPeer{targetPeer("127.0.0.9")},
			"target_moved", "bridge: desktop relay: the target moved while the allocation was made",
		},
		{
			"a pull drops the target", []api.SnapshotPeer{{NodeID: testDesktopOther, MeshIP: "127.0.0.1"}},
			"target_left", "bridge: desktop relay: the target left the peers while the allocation was made",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			gate := &gatedPinholes{entered: make(chan struct{}, 1), release: make(chan struct{})}
			e := newDesktopRelayEnv(t, func(e *desktopRelayEnv) {
				gate.fakePinholes = e.pinholes
				e.r.pinholes = gate
			})
			var once sync.Once
			open := func() { once.Do(func() { close(gate.release) }) }
			// Registered after the env, so it runs before the env's Close.
			t.Cleanup(open)
			e.apply(t, targetPeer("127.0.0.1"))
			srv := e.r.udp
			username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))

			type result struct {
				code int
				err  error
			}
			allocated := make(chan result, 1)
			raw := dialRawTURN(t, e.server)
			go func() {
				code, err := raw.allocate(username, credential)
				allocated <- result{code, err}
			}()
			select {
			case <-gate.entered:
			case <-time.After(2 * time.Second):
				t.Fatal("the generator opened no pinhole within 2s")
			}
			e.apply(t, tt.peers...)
			open()

			if res := <-allocated; res.err != nil || res.code != 508 {
				t.Fatalf("Allocate whose target changed while its pinhole opened = %d, %v, want 508", res.code, res.err)
			}
			line := relayLogLine(t, e.logs, "desktop relay: allocation refused")
			for _, want := range []string{"reason=target ", "session_id=" + testDesktopSession, "transport=udp", tt.err} {
				if !strings.Contains(line, want) {
					t.Errorf("refusal line %q lacks %q", line, want)
				}
			}
			if n := e.logs.count("reason=" + tt.reason); n != 1 {
				t.Errorf("allocations ended with reason=%s = %d, want 1:\n%s", tt.reason, n, e.logs.String())
			}
			e.r.mu.Lock()
			allocs, byRelay := len(e.r.allocs), len(e.r.byRelay)
			e.r.mu.Unlock()
			if allocs != 0 || byRelay != 0 || srv.AllocationCount() != 0 {
				t.Errorf("allocations held = %d, by relayed address %d, by pion %d, want none", allocs, byRelay, srv.AllocationCount())
			}
			if total, per := desktopRelayCounts(e.r); total != 0 || len(per) != 0 {
				t.Errorf("counts = %d, %v, want the place free", total, per)
			}
			opened, closed := e.pinholes.state()
			if len(opened) != 1 || len(closed) != 1 || closed[0] != opened[0] {
				t.Fatalf("pinholes opened %v, closed %v, want the one opened closed", opened, closed)
			}
			wantBindable(t, opened[0].Local)
		})
	}
}

// Close closes the server's socket, every relayed socket and every pinhole,
// at once, and leaves the status as it is: the report ages out on the control
// plane. Nothing allocates, binds or applies afterwards.
func TestDesktopRelay_CloseClosesSocketsAndPinholes(t *testing.T) {
	e := newDesktopRelayEnv(t, nil)
	e.apply(t, targetPeer("127.0.0.1"))
	var relayedAddrs []netip.AddrPort
	for i := range 3 {
		username, credential := desktopRelayCredentials(t, testSession(i), testDesktopTarget, relayStart.Add(time.Hour))
		_, relayed := e.allocate(t, username, credential)
		relayedAddrs = append(relayedAddrs, addrPortOf(t, relayed.LocalAddr()))
	}
	server := addrPortOf(t, e.server)
	statusBefore := mustJSON(t, e.status.Request())
	takeDesktopRelaySignal(e.status)

	if err := e.r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	opened, closed := e.pinholes.state()
	if len(closed) != 3 {
		t.Errorf("pinholes closed = %v, want the 3 opened", closed)
	}
	for _, p := range opened {
		if n := slicesCount(closed, p); n != 1 {
			t.Errorf("pinhole %v closed %d times, want 1", p, n)
		}
	}
	for _, addr := range relayedAddrs {
		wantBindable(t, addr)
	}
	wantBindable(t, server)
	if total, per := desktopRelayCounts(e.r); total != 0 || len(per) != 0 {
		t.Errorf("counts after Close = %d, %v, want none", total, per)
	}
	if got := mustJSON(t, e.status.Request()); got != statusBefore || takeDesktopRelaySignal(e.status) {
		t.Errorf("status after Close = %s with a change signalled, want %s unchanged", got, statusBefore)
	}

	if err := e.r.Close(); err != nil {
		t.Errorf("a second Close = %v, want nil", err)
	}
	if err := e.r.Apply(nil, nil); err != nil {
		t.Errorf("Apply after Close = %v, want nil", err)
	}
	if e.r.peers == nil || len(e.r.peers) != 1 {
		t.Errorf("Apply after Close changed the peers to %v", e.r.peers)
	}
	binds := e.meshBinds.Load()
	username, _ := desktopRelayCredentials(t, testSession(9), testDesktopTarget, relayStart.Add(time.Hour))
	g := &desktopRelayGenerator{r: e.r, transport: desktopRelayTransportUDP}
	if conn, _, err := g.AllocatePacketConn(turn.AllocateListenerConfig{Network: "udp4", UserID: username, Realm: desktopRelayRealm}); err == nil {
		_ = conn.Close()
		t.Errorf("AllocatePacketConn after Close = nil error, want a refusal")
	}
	if n := e.meshBinds.Load(); n != binds {
		t.Errorf("relayed sockets bound after Close = %d, want none", n-binds)
	}
}

// slicesCount returns how many elements of s equal v.
func slicesCount[T comparable](s []T, v T) int {
	n := 0
	for _, x := range s {
		if x == v {
			n++
		}
	}
	return n
}

// The server's socket reads on past an error that is not a closed socket,
// since pion's read loop would end for good on it.
func TestDesktopRelayServerConn_ReadsPastErrors(t *testing.T) {
	inner := &desktopRelayScriptedConn{reads: []desktopRelayRead{
		{err: &net.OpError{Op: "read", Net: "udp", Err: syscall.ECONNREFUSED}},
		{err: errors.New("message too long")},
		{payload: "datagram"},
		{err: net.ErrClosed},
	}}
	logger, logs := newRelayLogger()
	conn := &desktopRelayServerConn{PacketConn: inner, logger: logger}
	buf := make([]byte, 64)
	n, _, err := conn.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "datagram" {
		t.Errorf("ReadFrom = %q, %v, want the datagram", buf[:n], err)
	}
	if _, _, err := conn.ReadFrom(buf); !errors.Is(err, net.ErrClosed) {
		t.Errorf("ReadFrom on a closed socket = %v, want net.ErrClosed", err)
	}
	if n := relayLogLines(logs, "desktop relay: udp read failed"); n != 2 {
		t.Errorf("read failures logged = %d, want 2", n)
	}
}

// The relay hands pion its server socket wrapped, so a transient read error
// does not end pion's read loop: a relay whose socket fails its first read
// still answers an unsigned Allocate with 401.
func TestDesktopRelay_ServerReadsPastATransientError(t *testing.T) {
	e := newDesktopRelayEnv(t, func(e *desktopRelayEnv) {
		listen := e.r.listenUDP
		e.r.listenUDP = func(port int) (net.PacketConn, error) {
			conn, err := listen(port)
			if err != nil {
				return nil, err
			}
			return &desktopRelayFailingConn{PacketConn: conn}, nil
		}
	})

	msg, err := stun.Build(stun.TransactionID, stun.NewType(stun.MethodAllocate, stun.ClassRequest), udpTransport, stun.Fingerprint)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	res, err := dialRawTURN(t, e.server).transact(msg)
	if err != nil {
		t.Fatalf("unsigned Allocate after a failed read: %v, want 401", err)
	}
	if code := stunCode(t, res); code != 401 {
		t.Errorf("unsigned Allocate after a failed read = %d, want 401", code)
	}
	if n := relayLogLines(e.logs, "desktop relay: udp read failed"); n != 1 {
		t.Errorf("read failures logged = %d, want 1", n)
	}
}

// desktopRelayFailingConn fails its first ReadFrom with a transient error,
// such as an ICMP error queued on the socket, and reads from the socket
// after it.
type desktopRelayFailingConn struct {
	net.PacketConn
	failed atomic.Bool
}

func (c *desktopRelayFailingConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.failed.CompareAndSwap(false, true) {
		return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: syscall.ECONNREFUSED}
	}
	return c.PacketConn.ReadFrom(p)
}

type desktopRelayRead struct {
	payload string
	err     error
}

// desktopRelayScriptedConn answers each ReadFrom with the next of reads.
type desktopRelayScriptedConn struct {
	net.PacketConn
	reads []desktopRelayRead
}

func (c *desktopRelayScriptedConn) ReadFrom(p []byte) (int, net.Addr, error) {
	next := c.reads[0]
	c.reads = c.reads[1:]
	if next.err != nil {
		return 0, nil, next.err
	}
	return copy(p, next.payload), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}, nil
}

// ---------------------------------------------------------------------------
// Reconcile handler
// ---------------------------------------------------------------------------

// The handler hands each pull's desktop_relay block and peers to the relay.
// A nil snapshot changes nothing, and an opted-out bridge, a nil relay,
// touches nothing whatever the pull carries. Each relay serves TLS through a
// fake ingress manager whose claim reads serving, so a block's host reaches
// the claim and the tls member, and a pull without one clears the member.
func TestDesktopRelayReconcileHandler(t *testing.T) {
	newRelay := func(t *testing.T) (*DesktopRelay, *DesktopRelayStatusTracker, *fakeDesktopRelayClaimer) {
		t.Helper()
		status := NewDesktopRelayStatusTracker()
		r, err := NewDesktopRelay(DesktopRelayDeps{
			NodeID:  desktopRelayVectorBridge,
			NSK:     desktopRelayVectorNSK(),
			UDPPort: DefaultDesktopRelayUDPPort,
			MeshIP:  func() netip.Addr { return loopback },
			Status:  status,
		}, discardLogger())
		if err != nil {
			t.Fatalf("NewDesktopRelay: %v", err)
		}
		claims := newFakeDesktopRelayClaimer(api.DesktopRelayTLSServing, "")
		r.tls = newDesktopRelayTLS(r, claims, &fakeDesktopRelayCertificates{}, DefaultDesktopRelayTLSPort)
		t.Cleanup(func() { _ = r.Close() })
		status.SetUDP(api.DesktopRelayServing, DefaultDesktopRelayUDPPort)
		status.SetTLS(&api.DesktopRelayStatusTLS{Host: "relay.example.com", Port: 443, State: api.DesktopRelayTLSServing})
		return r, status, claims
	}
	claimedHosts := func(claims *fakeDesktopRelayClaimer) []string {
		var hosts []string
		for _, c := range claims.recorded() {
			if c == nil {
				hosts = append(hosts, "")
				continue
			}
			hosts = append(hosts, fmt.Sprintf("%s:%d", c.Host, c.Port))
		}
		return hosts
	}
	peers := []api.SnapshotPeer{targetPeer("10.99.0.7"), {NodeID: testDesktopOther, MeshIP: "10.99.0.8"}}
	wantPeers := map[string]netip.Addr{
		testDesktopTarget: netip.MustParseAddr("10.99.0.7"),
		testDesktopOther:  netip.MustParseAddr("10.99.0.8"),
	}
	peersOf := func(r *DesktopRelay) map[string]netip.Addr {
		r.mu.Lock()
		defer r.mu.Unlock()
		return maps.Clone(r.peers)
	}
	withTLS := `{"state":"serving","udp_port":3478,"tls":{"host":"relay.example.com","port":443,"state":"serving"}}`
	withoutTLS := `{"state":"serving","udp_port":3478}`

	t.Run("a nil snapshot", func(t *testing.T) {
		r, status, claims := newRelay(t)
		if err := runHandler(t, DesktopRelayReconcileHandler(r, discardLogger()), nil); err != nil {
			t.Fatalf("handler(nil) = %v, want nil", err)
		}
		if got := peersOf(r); got != nil {
			t.Errorf("peers = %v, want none applied", got)
		}
		if got := mustJSON(t, status.Request()); got != withTLS {
			t.Errorf("status = %s, want %s", got, withTLS)
		}
		if got := claimedHosts(claims); len(got) != 0 {
			t.Errorf("claims = %q, want none", got)
		}
	})

	t.Run("an opted-out bridge", func(t *testing.T) {
		snapshot := &api.NodeStateSnapshot{Peers: peers, Bridge: &api.BridgeSnapshot{DesktopRelay: &api.DesktopRelayConfig{Host: "relay.example.com"}}}
		if err := runHandler(t, DesktopRelayReconcileHandler(nil, discardLogger()), snapshot); err != nil {
			t.Fatalf("handler = %v, want nil", err)
		}
	})

	tests := []struct {
		name     string
		snapshot *api.NodeStateSnapshot
		want     string
		claims   []string
	}{
		{"no bridge block", &api.NodeStateSnapshot{Peers: peers}, withoutTLS, nil},
		{"no desktop_relay block", &api.NodeStateSnapshot{Peers: peers, Bridge: &api.BridgeSnapshot{}}, withoutTLS, nil},
		{"a desktop_relay block", &api.NodeStateSnapshot{Peers: peers, Bridge: &api.BridgeSnapshot{DesktopRelay: &api.DesktopRelayConfig{Host: "relay.example.com"}}}, withTLS, []string{"relay.example.com:443"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, status, claims := newRelay(t)
			if err := runHandler(t, DesktopRelayReconcileHandler(r, discardLogger()), tt.snapshot); err != nil {
				t.Fatalf("handler = %v, want nil", err)
			}
			if got := peersOf(r); !maps.Equal(got, wantPeers) {
				t.Errorf("peers = %v, want %v", got, wantPeers)
			}
			if got := mustJSON(t, status.Request()); got != tt.want {
				t.Errorf("status = %s, want %s", got, tt.want)
			}
			if got := claimedHosts(claims); !slices.Equal(got, tt.claims) {
				t.Errorf("claims = %q, want %q", got, tt.claims)
			}
		})
	}
}
