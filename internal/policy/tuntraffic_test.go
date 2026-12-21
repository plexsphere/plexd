//go:build linux || darwin || windows

package policy

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// The traffic tests put node N's address on a TUN device the test owns and
// play peer P behind it: what the test writes into the device arrives at N
// from P, and what N sends to P comes out of the device for the test to read.
// The pinhole checks play a second remote Q behind the device as well, which
// no pinhole names. No other test uses this prefix.
var (
	tunNodeAddr  = netip.MustParseAddr("10.255.247.1")
	tunPeerAddr  = netip.MustParseAddr("10.255.247.2")
	tunOtherAddr = netip.MustParseAddr("10.255.247.3")
)

const (
	tunTestMTU      = 1420
	tunTrafficChain = "plexd-test"

	// tunAnswerWait bounds the wait for a packet a check expects, and
	// tunSilenceWait is how long a check watches for a packet that must
	// not come.
	tunAnswerWait  = 3 * time.Second
	tunSilenceWait = 2 * time.Second
)

// tunHarness is what a platform's traffic test hands runTunTrafficChecks.
type tunHarness struct {
	ctrl   FirewallController
	dev    tun.Device
	offset int    // room the device needs in front of each packet
	iface  string // the device's interface name, which the rules carry
	// do runs fn where N's sockets and the controller's calls belong:
	// inside N's network namespace on Linux. nil runs fn in place.
	do func(fn func() error) error
}

func (h tunHarness) run(fn func() error) error {
	if h.do == nil {
		return fn()
	}
	return h.do(fn)
}

// dropCounts reads what the default deny of the test chain dropped, where the
// controller's calls belong. It stops the test unless the controller is a
// DropCounter and the read succeeds.
func (h tunHarness) dropCounts(t *testing.T) (packets, octets uint64) {
	t.Helper()
	counter, ok := h.ctrl.(DropCounter)
	if !ok {
		t.Fatalf("%T does not implement DropCounter", h.ctrl)
	}
	if err := h.run(func() error {
		var err error
		packets, octets, err = counter.DropCounts(tunTrafficChain)
		return err
	}); err != nil {
		t.Fatalf("DropCounts(%q) error = %v, want nil", tunTrafficChain, err)
	}
	return packets, octets
}

// inject writes one packet into the device, so it arrives at N from P.
func (h tunHarness) inject(t *testing.T, pkt []byte) {
	t.Helper()
	buf := make([]byte, h.offset+len(pkt))
	copy(buf[h.offset:], pkt)
	if _, err := h.dev.Write([][]byte{buf}, h.offset); err != nil {
		t.Fatalf("write into the test device: %v", err)
	}
}

// waitForNodeAddr waits up to 10 s until a socket can bind N's address. A
// host may hold a fresh address back for a moment after it is assigned.
func (h tunHarness) waitForNodeAddr(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		err := h.run(func() error {
			c, err := net.ListenPacket("udp4", netip.AddrPortFrom(tunNodeAddr, 0).String())
			if err != nil {
				return err
			}
			return c.Close()
		})
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no socket could bind %s within 10 s: %v", tunNodeAddr, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// listenTCP opens a TCP listener on N's address. Nothing accepts: the host
// answers a SYN for a listening port on its own.
func (h tunHarness) listenTCP(t *testing.T, port uint16) {
	t.Helper()
	var ln net.Listener
	if err := h.run(func() error {
		var err error
		ln, err = net.Listen("tcp4", netip.AddrPortFrom(tunNodeAddr, port).String())
		return err
	}); err != nil {
		t.Fatalf("listen on %s:%d: %v", tunNodeAddr, port, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
}

// echoUDP sends every datagram N receives on port back to its sender.
func (h tunHarness) echoUDP(t *testing.T, port uint16) {
	t.Helper()
	var pc net.PacketConn
	if err := h.run(func() error {
		var err error
		pc, err = net.ListenPacket("udp4", netip.AddrPortFrom(tunNodeAddr, port).String())
		return err
	}); err != nil {
		t.Fatalf("listen on udp %s:%d: %v", tunNodeAddr, port, err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	t.Cleanup(func() {
		_ = pc.Close()
		<-done
	})
}

// sendToPeer sends one datagram from N to P's port. A drop may surface as the
// error it returns.
func (h tunHarness) sendToPeer(port uint16, payload []byte) error {
	return h.run(func() error {
		c, err := net.DialUDP("udp4",
			net.UDPAddrFromAddrPort(netip.AddrPortFrom(tunNodeAddr, 0)),
			net.UDPAddrFromAddrPort(netip.AddrPortFrom(tunPeerAddr, port)))
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		_, err = c.Write(payload)
		return err
	})
}

// bindUDP opens a UDP socket on N's port, which the test closes when it ends.
func (h tunHarness) bindUDP(t *testing.T, port uint16) *net.UDPConn {
	t.Helper()
	var c *net.UDPConn
	if err := h.run(func() error {
		var err error
		c, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(tunNodeAddr, port)))
		return err
	}); err != nil {
		t.Fatalf("listen on udp %s:%d: %v", tunNodeAddr, port, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// readUDP waits up to wait for a datagram on c from from that carries
// payload, skipping every other one, and reports whether one came.
func readUDP(t *testing.T, c *net.UDPConn, from netip.AddrPort, payload []byte, wait time.Duration) bool {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(wait)); err != nil {
		t.Fatalf("set a read deadline on %s: %v", c.LocalAddr(), err)
	}
	buf := make([]byte, 2048)
	for {
		n, src, err := c.ReadFromUDPAddrPort(buf)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return false
		}
		if err != nil {
			t.Fatalf("read on %s: %v", c.LocalAddr(), err)
		}
		if netip.AddrPortFrom(src.Addr().Unmap(), src.Port()) == from && bytes.Equal(buf[:n], payload) {
			return true
		}
	}
}

// expectRead fails the test unless a datagram from from that carries
// payload reaches c within tunAnswerWait.
func expectRead(t *testing.T, c *net.UDPConn, from netip.AddrPort, payload []byte) {
	t.Helper()
	if !readUDP(t, c, from, payload, tunAnswerWait) {
		t.Errorf("no datagram %q from %s reached %s within %s", payload, from, c.LocalAddr(), tunAnswerWait)
	}
}

// expectNoRead fails the test if a datagram from from that carries payload
// reaches c within tunSilenceWait.
func expectNoRead(t *testing.T, c *net.UDPConn, from netip.AddrPort, payload []byte) {
	t.Helper()
	if readUDP(t, c, from, payload, tunSilenceWait) {
		t.Errorf("the datagram %q from %s reached %s, want none within %s", payload, from, c.LocalAddr(), tunSilenceWait)
	}
}

// dialPeer starts a TCP connection from N to P's port in the background.
// Nothing behind the device answers it, and a drop may end it with an error,
// which nothing looks at. The returned function ends the attempt.
func (h tunHarness) dialPeer(port uint16) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = h.run(func() error {
			d := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(tunNodeAddr, 0))}
			c, err := d.DialContext(ctx, "tcp4", netip.AddrPortFrom(tunPeerAddr, port).String())
			if err != nil {
				return err
			}
			return c.Close()
		})
	}()
	return func() {
		cancel()
		<-done
	}
}

// tunReader hands over, parsed, every IPv4 packet the host writes into the
// device. It ignores every other packet.
type tunReader struct {
	packets chan tunPacket
	stop    chan struct{} // closed before the test closes the device
	done    chan struct{} // closed when the reader has returned
}

func startTunReader(t *testing.T, dev tun.Device, offset int) *tunReader {
	r := &tunReader{
		packets: make(chan tunPacket, 256),
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	go r.run(t, dev, offset)
	return r
}

func (r *tunReader) run(t *testing.T, dev tun.Device, offset int) {
	defer close(r.done)
	bufs := make([][]byte, dev.BatchSize())
	for i := range bufs {
		bufs[i] = make([]byte, offset+65535)
	}
	sizes := make([]int, len(bufs))
	for {
		n, err := dev.Read(bufs, sizes, offset)
		for i := range n {
			// The device reuses its buffers, and a parsed payload shares
			// the memory it was parsed from.
			p, perr := parseIPv4(bytes.Clone(bufs[i][offset : offset+sizes[i]]))
			if perr != nil {
				continue
			}
			select {
			case r.packets <- p:
			case <-r.stop:
				return
			}
		}
		if err != nil {
			select {
			case <-r.stop:
			default:
				t.Errorf("read from the test device: %v", err)
			}
			return
		}
	}
}

// nextPacket waits up to wait for a packet from the device that match
// accepts, skipping every other one.
func (r *tunReader) nextPacket(wait time.Duration, match func(tunPacket) bool) (tunPacket, bool) {
	timeout := time.NewTimer(wait)
	defer timeout.Stop()
	for {
		select {
		case p, ok := <-r.packets:
			if !ok {
				return tunPacket{}, false
			}
			if match(p) {
				return p, true
			}
		case <-timeout.C:
			return tunPacket{}, false
		}
	}
}

// expectPacket fails the test unless a packet that match accepts comes from
// the device within wait. It skips every other packet.
func (r *tunReader) expectPacket(t *testing.T, wait time.Duration, what string, match func(tunPacket) bool) {
	t.Helper()
	if _, ok := r.nextPacket(wait, match); !ok {
		t.Errorf("no %s came out of the device within %s", what, wait)
	}
}

// expectNoPacket fails the test if a packet that match accepts comes from
// the device within wait. It skips every other packet.
func (r *tunReader) expectNoPacket(t *testing.T, wait time.Duration, what string, match func(tunPacket) bool) {
	t.Helper()
	if p, ok := r.nextPacket(wait, match); ok {
		t.Errorf("%s came out of the device (%v), want none within %s", what, p, wait)
	}
}

// fromNodeTCP matches a TCP segment from N's srcPort to P's dstPort whose
// flags, masked by mask, equal want.
func fromNodeTCP(srcPort, dstPort uint16, mask, want uint8) func(tunPacket) bool {
	return func(p tunPacket) bool {
		return p.proto == protoTCP && p.src == tunNodeAddr && p.dst == tunPeerAddr &&
			(srcPort == 0 || p.srcPort == srcPort) && p.dstPort == dstPort &&
			p.tcpFlags&mask == want
	}
}

// fromNodeUDP matches a UDP datagram from N to P's dstPort that carries
// payload, from N's srcPort unless that is 0.
func fromNodeUDP(srcPort, dstPort uint16, payload []byte) func(tunPacket) bool {
	return func(p tunPacket) bool {
		return p.proto == protoUDP && p.src == tunNodeAddr && p.dst == tunPeerAddr &&
			(srcPort == 0 || p.srcPort == srcPort) && p.dstPort == dstPort &&
			bytes.Equal(p.payload, payload)
	}
}

// runTunTrafficChecks proves with traffic through h's device that the
// controller filters both directions: what P sends to N and what N sends to
// P. N's address must already be on the device. The checks first wait until
// it can be bound and check that the host answers through the device at all.
// They then install the ruleset the engine builds for these rules on the
// device:
//
//	r0 tcp  P → N port 7001
//	r1 udp  P → N port 7002
//	r2 icmp P → N
//	r3 udp  N → P port 7005
//	r4 tcp  N → P port 7006
//	r5 the default deny
//
// No rule names the relay probe port or the round-trip probe port, which pass
// all the same: N's relay probe to P, N's round-trip probe to P, and P's
// round-trip probe from its port 7911 to an echo on N's, whose answer N sends
// from port 7911 to P's.
//
// Every injected packet has a source port or ICMP id of its own, so an answer
// to one check never satisfies another. On Linux and macOS the checks also
// read DropCounts around a packet only r5 matches, and on Windows they check
// that the controller is no DropCounter. When the test ends, the device is
// closed before the chain is deleted.
func runTunTrafficChecks(t *testing.T, h tunHarness) {
	h.waitForNodeAddr(t)

	reader := startTunReader(t, h.dev, h.offset)
	chainMade := false
	t.Cleanup(func() {
		// The device goes first: closing it ends the reader, and the
		// interface is gone before its filters are.
		close(reader.stop)
		if err := h.dev.Close(); err != nil {
			t.Errorf("close the test device: %v", err)
		}
		<-reader.done
		if !chainMade {
			return
		}
		if err := h.run(func() error { return h.ctrl.DeleteChain(tunTrafficChain) }); err != nil {
			t.Errorf("cleanup DeleteChain() error = %v", err)
		}
	})
	// A device reports link events on a channel nothing else reads, and
	// one that fills up stalls the device's own listener.
	go func() {
		for range h.dev.Events() {
		}
	}()

	h.listenTCP(t, 7001)
	h.listenTCP(t, 7003)
	h.echoUDP(t, 7002)
	h.echoUDP(t, RTTProbePort)

	t.Log("control: without plexd's filters N answers a SYN from P")
	h.inject(t, buildIPv4TCPSyn(tunPeerAddr, tunNodeAddr, 40000, 7001, 1))
	if _, ok := reader.nextPacket(tunAnswerWait, fromNodeTCP(7001, 40000, tcpFlagSYN|tcpFlagACK, tcpFlagSYN|tcpFlagACK)); !ok {
		t.Fatal("the host answers nothing through the test device without plexd's filters")
	}

	// Set before the call, so a chain EnsureChain left half made goes too.
	chainMade = true
	if err := h.run(func() error { return h.ctrl.EnsureChain(tunTrafficChain) }); err != nil {
		t.Fatalf("EnsureChain() error = %v, want nil", err)
	}
	peer, node := tunPeerAddr.String()+"/32", tunNodeAddr.String()+"/32"
	rules := []FirewallRule{
		{Interface: h.iface, SrcIP: peer, DstIP: node, Port: 7001, Protocol: "tcp", Action: "allow"},
		{Interface: h.iface, SrcIP: peer, DstIP: node, Port: 7002, Protocol: "udp", Action: "allow"},
		{Interface: h.iface, SrcIP: peer, DstIP: node, Protocol: "icmp", Action: "allow"},
		{Interface: h.iface, SrcIP: node, DstIP: peer, Port: 7005, Protocol: "udp", Action: "allow"},
		{Interface: h.iface, SrcIP: node, DstIP: peer, Port: 7006, Protocol: "tcp", Action: "allow"},
		{Interface: h.iface, Action: "deny"},
	}
	if err := h.run(func() error { return h.ctrl.ApplyRules(tunTrafficChain, rules) }); err != nil {
		t.Fatalf("ApplyRules() error = %v, want nil", err)
	}

	t.Log("r0 lets P open a connection to N:7001, and N's SYN-ACK leaves")
	h.inject(t, buildIPv4TCPSyn(tunPeerAddr, tunNodeAddr, 40001, 7001, 1))
	reader.expectPacket(t, tunAnswerWait, "SYN-ACK from N:7001 to P:40001",
		fromNodeTCP(7001, 40001, tcpFlagSYN|tcpFlagACK, tcpFlagSYN|tcpFlagACK))

	// The SYN to N:7003 is a packet only the default deny matches. Linux and
	// macOS count what the default deny drops, so their counters move by at
	// least this one packet and its length in bytes. WFP keeps no per-filter
	// counters, so the Windows controller must not claim to count drops: the
	// Enforcer would report counters that never move.
	countsDrops := runtime.GOOS == "linux" || runtime.GOOS == "darwin"
	if _, ok := h.ctrl.(DropCounter); ok != countsDrops {
		t.Errorf("%T implements DropCounter = %v, want %v on %s", h.ctrl, ok, countsDrops, runtime.GOOS)
	}
	var droppedPackets, droppedBytes uint64
	if countsDrops {
		droppedPackets, droppedBytes = h.dropCounts(t)
	}

	t.Log("no rule lets P open a connection to N:7003, where N listens; a RST is accepted")
	unallowedSyn := buildIPv4TCPSyn(tunPeerAddr, tunNodeAddr, 40002, 7003, 1)
	h.inject(t, unallowedSyn)
	reader.expectNoPacket(t, tunSilenceWait, "a SYN-ACK from N:7003 to P:40002",
		fromNodeTCP(7003, 40002, tcpFlagSYN|tcpFlagACK, tcpFlagSYN|tcpFlagACK))

	if countsDrops {
		gotPackets, gotBytes := h.dropCounts(t)
		t.Logf("around the %d-byte SYN to N:7003 DropCounts went from %d packets, %d bytes to %d packets, %d bytes",
			len(unallowedSyn), droppedPackets, droppedBytes, gotPackets, gotBytes)
		if gotPackets < droppedPackets+1 || gotBytes < droppedBytes+uint64(len(unallowedSyn)) {
			t.Errorf("DropCounts() went from %d packets, %d bytes to %d packets, %d bytes, want at least 1 packet and %d bytes more",
				droppedPackets, droppedBytes, gotPackets, gotBytes, len(unallowedSyn))
		}
	}

	t.Log("r1 lets P's datagram reach N:7002, and N's echo leaves")
	h.inject(t, buildIPv4UDP(tunPeerAddr, tunNodeAddr, 40003, 7002, []byte("plexd 7002")))
	reader.expectPacket(t, tunAnswerWait, "UDP echo from N:7002 to P:40003",
		fromNodeUDP(7002, 40003, []byte("plexd 7002")))

	t.Log("r2 lets P's echo request reach N, and N's echo reply leaves")
	h.inject(t, buildIPv4EchoRequest(tunPeerAddr, tunNodeAddr, 0x7178, 1, []byte("plexd ping")))
	reader.expectPacket(t, tunAnswerWait, "ICMP echo reply from N to P with id 0x7178 and sequence 1",
		func(p tunPacket) bool {
			return p.proto == protoICMP && p.src == tunNodeAddr && p.dst == tunPeerAddr &&
				p.icmpType == icmpEchoReply && p.icmpID == 0x7178 && p.icmpSeq == 1
		})

	t.Log("r3 lets N send a datagram to P:7005")
	if err := h.sendToPeer(7005, []byte("plexd 7005")); err != nil {
		t.Errorf("send from N to P:7005: %v", err)
	}
	reader.expectPacket(t, tunAnswerWait, "datagram from N to P:7005", fromNodeUDP(0, 7005, []byte("plexd 7005")))

	t.Log("no rule lets N send a datagram to P:7007; a send error is accepted")
	_ = h.sendToPeer(7007, []byte("plexd 7007"))
	reader.expectNoPacket(t, tunSilenceWait, "a datagram from N to P:7007", fromNodeUDP(0, 7007, []byte("plexd 7007")))

	t.Log("r4 lets N open a connection to P:7006")
	stop := h.dialPeer(7006)
	reader.expectPacket(t, tunAnswerWait, "SYN from N to P:7006", fromNodeTCP(0, 7006, tcpFlagSYN|tcpFlagACK, tcpFlagSYN))
	stop()

	t.Log("no rule lets N open a connection to P:7008; a dial error is accepted")
	stop = h.dialPeer(7008)
	reader.expectNoPacket(t, tunSilenceWait, "a SYN from N to P:7008", fromNodeTCP(0, 7008, tcpFlagSYN|tcpFlagACK, tcpFlagSYN))
	stop()

	t.Logf("no rule names it, but N's relay probe to P:%d leaves", RelayProbePort)
	if err := h.sendToPeer(RelayProbePort, []byte("plexd probe")); err != nil {
		t.Errorf("send from N to P:%d: %v", RelayProbePort, err)
	}
	reader.expectPacket(t, tunAnswerWait, "relay probe from N to P:"+strconv.Itoa(RelayProbePort),
		fromNodeUDP(0, RelayProbePort, []byte("plexd probe")))

	t.Logf("no rule names it, but N's round-trip probe to P:%d leaves", RTTProbePort)
	if err := h.sendToPeer(RTTProbePort, []byte("plexd rtt probe")); err != nil {
		t.Errorf("send from N to P:%d: %v", RTTProbePort, err)
	}
	reader.expectPacket(t, tunAnswerWait, "round-trip probe from N to P:"+strconv.Itoa(RTTProbePort),
		fromNodeUDP(0, RTTProbePort, []byte("plexd rtt probe")))

	t.Logf("no rule names it, but P's round-trip probe from port %d reaches N:%d, and N's answer to P:%d leaves",
		RTTProbePort, RTTProbePort, RTTProbePort)
	h.inject(t, buildIPv4UDP(tunPeerAddr, tunNodeAddr, RTTProbePort, RTTProbePort, []byte("plexd rtt answer")))
	reader.expectPacket(t, tunAnswerWait,
		"round-trip probe answer from N:"+strconv.Itoa(RTTProbePort)+" to P:"+strconv.Itoa(RTTProbePort),
		fromNodeUDP(RTTProbePort, RTTProbePort, []byte("plexd rtt answer")))
}

// runTunPinholeChecks proves with traffic through h's device that a pinhole
// the Enforcer opens under the default deny alone passes UDP between its
// local socket S on N:7201 and P, both ways, and nothing else: not from
// another socket S2 on N:7202 to P, not from Q to S, and not from P to S2.
// After the close neither direction passes. N's address must already be on
// the device, on a prefix that holds Q's as well, so that the host takes a
// datagram from Q at all.
//
// A control step first shows, without plexd's filters, that every datagram
// a later check expects to be dropped is delivered: P's and Q's to S, P's to
// S2, and S's and S2's to P. A drop can then not pass for the wrong reason,
// such as a source check of the host.
//
// Every datagram has a port pair of its own, so the checks after the close
// use 5-tuples no earlier datagram used. On Linux connection tracking passes
// the reply direction of a flow that ran while the pinhole was open until it
// forgets the flow, as after any removed rule, which a reused tuple would
// show. pf keeps no state for UDP, and the Windows filter engine authorizes
// the live flows again after every change, but fresh tuples keep the checks
// the same on all three. When the test ends, the device is closed before
// the Enforcer tears the chain down.
func runTunPinholeChecks(t *testing.T, h tunHarness) {
	h.waitForNodeAddr(t)

	reader := startTunReader(t, h.dev, h.offset)
	var enf *Enforcer
	t.Cleanup(func() {
		// The device goes first: closing it ends the reader, and the
		// interface is gone before its filters are.
		close(reader.stop)
		if err := h.dev.Close(); err != nil {
			t.Errorf("close the test device: %v", err)
		}
		<-reader.done
		if enf == nil {
			return
		}
		if err := h.run(enf.Teardown); err != nil {
			t.Errorf("cleanup Teardown() error = %v", err)
		}
	})
	// A device reports link events on a channel nothing else reads, and
	// one that fills up stalls the device's own listener.
	go func() {
		for range h.dev.Events() {
		}
	}()

	s := h.bindUDP(t, 7201)
	s2 := h.bindUDP(t, 7202)
	peer := func(port uint16) netip.AddrPort { return netip.AddrPortFrom(tunPeerAddr, port) }
	other := func(port uint16) netip.AddrPort { return netip.AddrPortFrom(tunOtherAddr, port) }
	// fromRemote writes a datagram into the device from src to N's port.
	fromRemote := func(src netip.AddrPort, dstPort uint16, payload string) {
		h.inject(t, buildIPv4UDP(src.Addr(), tunNodeAddr, src.Port(), dstPort, []byte(payload)))
	}
	// toPeer sends a datagram from c to P's port. A drop may surface as the
	// error it returns, which the caller decides about.
	toPeer := func(c *net.UDPConn, port uint16, payload string) error {
		_, err := c.WriteToUDPAddrPort([]byte(payload), peer(port))
		return err
	}

	t.Log("control: without plexd's filters P's and Q's datagrams reach S, P's reaches S2, and S's and S2's leave for P")
	fromRemote(peer(40201), 7201, "pinhole control P to S")
	if !readUDP(t, s, peer(40201), []byte("pinhole control P to S"), tunAnswerWait) {
		t.Fatal("P's datagram does not reach S without plexd's filters")
	}
	fromRemote(other(40202), 7201, "pinhole control Q to S")
	if !readUDP(t, s, other(40202), []byte("pinhole control Q to S"), tunAnswerWait) {
		t.Fatal("Q's datagram does not reach S without plexd's filters, so the check that the pinhole drops it would prove nothing")
	}
	fromRemote(peer(40203), 7202, "pinhole control P to S2")
	if !readUDP(t, s2, peer(40203), []byte("pinhole control P to S2"), tunAnswerWait) {
		t.Fatal("P's datagram does not reach S2 without plexd's filters")
	}
	if err := toPeer(s, 40204, "pinhole control S to P"); err != nil {
		t.Fatalf("send from S to P:40204 without plexd's filters: %v", err)
	}
	if _, ok := reader.nextPacket(tunAnswerWait, fromNodeUDP(7201, 40204, []byte("pinhole control S to P"))); !ok {
		t.Fatal("S's datagram to P does not leave without plexd's filters")
	}
	if err := toPeer(s2, 40205, "pinhole control S2 to P"); err != nil {
		t.Fatalf("send from S2 to P:40205 without plexd's filters: %v", err)
	}
	if _, ok := reader.nextPacket(tunAnswerWait, fromNodeUDP(7202, 40205, []byte("pinhole control S2 to P"))); !ok {
		t.Fatal("S2's datagram to P does not leave without plexd's filters")
	}

	logger := tunTestLogger(t)
	enf = NewEnforcer(NewPolicyEngine(logger), h.ctrl, Config{ChainName: tunTrafficChain}, logger)
	if err := h.run(func() error {
		_, err := enf.ApplyFirewallRules(nil, h.iface)
		return err
	}); err != nil {
		t.Fatalf("ApplyFirewallRules(nil) error = %v, want nil", err)
	}

	t.Log("under the default deny alone S's datagram to P does not leave, and P's does not reach S; a send error is accepted")
	_ = toPeer(s, 40206, "deny S to P")
	reader.expectNoPacket(t, tunSilenceWait, "a datagram from S to P:40206", fromNodeUDP(7201, 40206, []byte("deny S to P")))
	fromRemote(peer(40207), 7201, "deny P to S")
	expectNoRead(t, s, peer(40207), []byte("deny P to S"))

	var closePinhole func()
	if err := h.run(func() error {
		var err error
		closePinhole, err = enf.OpenPinhole(Pinhole{Interface: h.iface, Local: netip.AddrPortFrom(tunNodeAddr, 7201), Remote: tunPeerAddr})
		return err
	}); err != nil {
		t.Fatalf("OpenPinhole() error = %v, want nil", err)
	}

	t.Log("the pinhole lets S's datagram leave for P")
	if err := toPeer(s, 40208, "open S to P"); err != nil {
		t.Errorf("send from S to P:40208: %v", err)
	}
	reader.expectPacket(t, tunAnswerWait, "datagram from S to P:40208", fromNodeUDP(7201, 40208, []byte("open S to P")))

	t.Log("the pinhole lets P's datagram reach S")
	fromRemote(peer(40209), 7201, "open P to S")
	expectRead(t, s, peer(40209), []byte("open P to S"))

	t.Log("the pinhole lets nothing from S2 leave for P; a send error is accepted")
	_ = toPeer(s2, 40210, "open S2 to P")
	reader.expectNoPacket(t, tunSilenceWait, "a datagram from S2 to P:40210", fromNodeUDP(7202, 40210, []byte("open S2 to P")))

	t.Log("the pinhole lets nothing from Q reach S")
	fromRemote(other(40211), 7201, "open Q to S")
	expectNoRead(t, s, other(40211), []byte("open Q to S"))

	t.Log("the pinhole lets nothing from P reach S2")
	fromRemote(peer(40212), 7202, "open P to S2")
	expectNoRead(t, s2, peer(40212), []byte("open P to S2"))

	if err := h.run(func() error {
		closePinhole()
		return nil
	}); err != nil {
		t.Fatalf("close the pinhole: %v", err)
	}

	t.Log("after the close S's datagram to P does not leave, on a 5-tuple no earlier datagram used; a send error is accepted")
	_ = toPeer(s, 40213, "closed S to P")
	reader.expectNoPacket(t, tunSilenceWait, "a datagram from S to P:40213", fromNodeUDP(7201, 40213, []byte("closed S to P")))

	t.Log("after the close P's datagram does not reach S")
	fromRemote(peer(40214), 7201, "closed P to S")
	expectNoRead(t, s, peer(40214), []byte("closed P to S"))

	t.Log("a second close leaves the default deny alone in place")
	if err := h.run(func() error {
		closePinhole()
		return nil
	}); err != nil {
		t.Fatalf("close the pinhole again: %v", err)
	}
	fromRemote(peer(40215), 7201, "closed twice P to S")
	expectNoRead(t, s, peer(40215), []byte("closed twice P to S"))
}
