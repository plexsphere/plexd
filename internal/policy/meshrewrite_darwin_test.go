//go:build darwin

package policy

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// The devices of TestPFController_RealMeshSourceRewrite and the far ends the
// test plays behind them. M is the mesh interface, with mesh node N behind
// it. P is a user access provider's interface, with device D behind it. T is
// a site-to-site tunnel's link, which carries the mesh address as a /32, as
// plexd up's tunnel controller assigns it, with site host S behind it.
//
// TestPFController_RealDeviceRules plays the same ones and a second device D2
// behind P. Its T has an address of its own, so only M holds the mesh address.
// No other test uses these prefixes.
var (
	rewriteMeshAddr    = netip.MustParseAddr("10.255.245.1") // M's address, the bridge's mesh address
	rewriteNode        = netip.MustParseAddr("10.255.245.2") // N
	rewriteDevice      = netip.MustParseAddr("10.255.246.2") // D
	rewriteOtherDevice = netip.MustParseAddr("10.255.246.3") // D2
	rewriteSite        = netip.MustParseAddr("10.255.244.2") // S
)

// rewriteNodePort is the port of N the far ends send to.
const rewriteNodePort = 7001

// rewriteUTUN is a utun the test owns, addressed and routed the way the
// controllers do it, with a reader for what the host writes into it.
type rewriteUTUN struct {
	tunHarness
	reader *tunReader
}

// newRewriteUTUN creates a utun that carries cidr and routes route over it,
// with the commands DarwinController and DarwinRouteController run:
// ifconfig <utun> inet <cidr> <address> alias, route -n add -inet <route>
// -interface <utun>, ifconfig <utun> up. The device is closed when the test
// ends, which takes its address and route with it.
func newRewriteUTUN(t *testing.T, cidr, route string) *rewriteUTUN {
	t.Helper()

	// "utun" asks for the next free unit.
	dev, err := tun.CreateTUN("utun", tunTestMTU)
	if err != nil {
		t.Fatalf("create a utun: %v", err)
	}
	name, err := dev.Name()
	if err != nil {
		_ = dev.Close()
		t.Fatalf("name of the utun: %v", err)
	}

	// wireguard-go's utun writes the address family in front of each packet,
	// so a buffer needs room for it.
	reader := startTunReader(t, dev, 4)
	t.Cleanup(func() {
		close(reader.stop)
		if err := dev.Close(); err != nil {
			t.Errorf("close %s: %v", name, err)
		}
		<-reader.done
	})
	// A device reports link events on a channel nothing else reads, and one
	// that fills up stalls the device's own listener.
	go func() {
		for range dev.Events() {
		}
	}()

	prefix := netip.MustParsePrefix(cidr)
	runRewriteTool(t, "/sbin/ifconfig", name, "inet", prefix.String(), prefix.Addr().String(), "alias")
	runRewriteTool(t, "/sbin/route", "-n", "add", "-inet", route, "-interface", name)
	runRewriteTool(t, "/sbin/ifconfig", name, "up")

	return &rewriteUTUN{tunHarness: tunHarness{dev: dev, offset: 4, iface: name}, reader: reader}
}

// runRewriteTool runs one host command and stops the test when it fails.
func runRewriteTool(t *testing.T, name string, args ...string) string {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := execCommand(ctx, nil, name, args...)
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

// forwardIPv4 switches IPv4 forwarding on until the test ends. macOS has one
// knob for the whole host.
func forwardIPv4(t *testing.T) {
	t.Helper()

	before := strings.TrimSpace(runRewriteTool(t, "/usr/sbin/sysctl", "-n", "net.inet.ip.forwarding"))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if out, err := execCommand(ctx, nil, "/usr/sbin/sysctl", "-w", "net.inet.ip.forwarding="+before); err != nil {
			t.Errorf("restore net.inet.ip.forwarding to %s: %v\n%s", before, err, out)
		}
	})
	runRewriteTool(t, "/usr/sbin/sysctl", "-w", "net.inet.ip.forwarding=1")
}

// buildIPv4TCPSegment returns a TCP segment without options.
func buildIPv4TCPSegment(src, dst netip.Addr, srcPort, dstPort uint16, seq, ack uint32, flags uint8, payload []byte) []byte {
	seg := make([]byte, tcpHeaderLen+len(payload))
	binary.BigEndian.PutUint16(seg[0:], srcPort)
	binary.BigEndian.PutUint16(seg[2:], dstPort)
	binary.BigEndian.PutUint32(seg[4:], seq)
	binary.BigEndian.PutUint32(seg[8:], ack)
	seg[12] = tcpHeaderLen / 4 << 4 // data offset
	seg[13] = flags
	binary.BigEndian.PutUint16(seg[14:], 65535) // window
	copy(seg[tcpHeaderLen:], payload)
	binary.BigEndian.PutUint16(seg[16:], transportChecksum(src, dst, protoTCP, seg))
	return buildIPv4(src, dst, protoTCP, seg)
}

// buildIPv4TCPSynAck returns a TCP SYN-ACK without options that acknowledges
// ack.
func buildIPv4TCPSynAck(src, dst netip.Addr, srcPort, dstPort uint16, seq, ack uint32) []byte {
	return buildIPv4TCPSegment(src, dst, srcPort, dstPort, seq, ack, tcpFlagSYN|tcpFlagACK, nil)
}

// fragmentIPv4 returns pkt, a packet without IPv4 options, as two fragments.
// The first carries size bytes behind the header, a multiple of 8, and the
// second the rest.
func fragmentIPv4(pkt []byte, size int) [2][]byte {
	const moreFragments = 0x2000
	fragment := func(data []byte, flagsAndOffset uint16) []byte {
		frag := slices.Concat(pkt[:ipv4HeaderLen], data)
		binary.BigEndian.PutUint16(frag[2:], uint16(len(frag)))
		binary.BigEndian.PutUint16(frag[6:], flagsAndOffset)
		binary.BigEndian.PutUint16(frag[10:], 0)
		binary.BigEndian.PutUint16(frag[10:], ^onesComplementSum(frag[:ipv4HeaderLen], 0))
		return frag
	}
	data := pkt[ipv4HeaderLen:]
	return [2][]byte{fragment(data[:size], moreFragments), fragment(data[size:], uint16(size/8))}
}

// udpTo matches a UDP datagram to dst's port that carries payload.
func udpTo(dst netip.Addr, port uint16, payload []byte) func(tunPacket) bool {
	return func(p tunPacket) bool {
		return p.proto == protoUDP && p.dst == dst && p.dstPort == port && bytes.Equal(p.payload, payload)
	}
}

// tcpTo matches a TCP segment to dst's port whose flags, masked by mask, equal
// want.
func tcpTo(dst netip.Addr, port uint16, mask, want uint8) func(tunPacket) bool {
	return func(p tunPacket) bool {
		return p.proto == protoTCP && p.dst == dst && p.dstPort == port && p.tcpFlags&mask == want
	}
}

// TestPFController_RealMeshSourceRewrite proves the pf lines of a mesh source
// rewrite with packets through utuns the test owns: what a provider's
// interface or a tunnel's link forwards into the mesh leaves the mesh
// interface with the bridge's mesh address as its source, its reply finds the
// way back, the bridge's own traffic still meets the default deny, a mesh
// node reaches the far end only under a rule and keeps its source, and the
// far end's reply to it keeps the far end's. The fake-based tests pin which
// lines the controller renders; this is the only test that proves pf
// translates and filters them as plexd needs.
//
// It runs the checks once with P and D and once with T and S. A packet
// enters a device when the test writes it into the device and leaves when
// the test reads it from the device. Every check uses ports of its own, so
// none meets a pf state an earlier check left.
//
// CI runs it in the privileged macOS step, which fails unless it passed.
func TestPFController_RealMeshSourceRewrite(t *testing.T) {
	// Gated like TestPFController_Real: sudo go test ./... on a developer's
	// Mac should not enable pf and load an anchor unasked.
	if os.Getenv("PLEXD_TEST_REAL_PF") != "1" {
		t.Skip("set PLEXD_TEST_REAL_PF=1 to load a real pf anchor")
	}
	if os.Geteuid() != 0 {
		t.Skip("creating a utun, forwarding and loading a pf anchor need root; run with sudo")
	}
	forwardIPv4(t)

	// Registered before any device, so it runs after every device is closed:
	// the interfaces are gone before their lines are.
	ctrl := NewPFController(tunTestLogger(t))
	chainMade := false
	t.Cleanup(func() {
		if err := ctrl.ResetMeshSourceRewrite(); err != nil {
			t.Errorf("cleanup ResetMeshSourceRewrite() error = %v", err)
		}
		if !chainMade {
			return
		}
		if err := ctrl.DeleteChain(tunTrafficChain); err != nil {
			t.Errorf("cleanup DeleteChain() error = %v", err)
		}
	})

	mesh := newRewriteUTUN(t, "10.255.245.1/24", "10.255.245.0/24")
	waitForAddr(t, rewriteMeshAddr)

	// Set before the call, so a chain EnsureChain left half made goes too.
	chainMade = true
	if err := ctrl.EnsureChain(tunTrafficChain); err != nil {
		t.Fatalf("EnsureChain() error = %v, want nil", err)
	}

	t.Run("provider", func(t *testing.T) {
		provider := newRewriteUTUN(t, "10.255.246.1/24", "10.255.246.0/24")
		runMeshRewriteChecks(t, ctrl, mesh, provider, rewriteDevice, 41000)
	})
	t.Run("tunnel", func(t *testing.T) {
		tunnel := newRewriteUTUN(t, "10.255.245.1/32", "10.255.244.0/24")
		runMeshRewriteChecks(t, ctrl, mesh, tunnel, rewriteSite, 42000)
	})
}

// waitForAddr waits up to 10 s until a socket can bind addr. A host may hold
// a fresh address back for a moment after it is assigned.
func waitForAddr(t *testing.T, addr netip.Addr) {
	t.Helper()

	deadline := time.Now().Add(10 * time.Second)
	for {
		c, err := net.ListenPacket("udp4", netip.AddrPortFrom(addr, 0).String())
		if err == nil {
			_ = c.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no socket could bind %s within 10 s: %v", addr, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// runMeshRewriteChecks runs the checks for one shape: src is the provider's
// interface or the tunnel's link, far the host behind it, and the ports of
// the far end start above base. The chain on mesh holds the default deny
// alone until the fifth check adds its rules.
func runMeshRewriteChecks(t *testing.T, ctrl *PFController, mesh, src *rewriteUTUN, far netip.Addr, base uint16) {
	deny := FirewallRule{Interface: mesh.iface, Action: "deny"}
	if err := ctrl.ApplyRules(tunTrafficChain, []FirewallRule{deny}); err != nil {
		t.Fatalf("ApplyRules(the default deny) error = %v, want nil", err)
	}
	if err := ctrl.AddMeshSourceRewrite(src.iface, mesh.iface); err != nil {
		t.Fatalf("AddMeshSourceRewrite(%q, %q) error = %v, want nil", src.iface, mesh.iface, err)
	}
	rewritten := true
	t.Cleanup(func() {
		if !rewritten {
			return
		}
		if err := ctrl.RemoveMeshSourceRewrite(src.iface, mesh.iface); err != nil {
			t.Errorf("cleanup RemoveMeshSourceRewrite() error = %v", err)
		}
	})

	t.Logf("1. a datagram from %s to N:%d enters %s and leaves %s from the bridge's mesh address", far, rewriteNodePort, src.iface, mesh.iface)
	payload := []byte("plexd rewrite 1")
	src.inject(t, buildIPv4UDP(far, rewriteNode, base+1, rewriteNodePort, payload))
	out, ok := mesh.reader.nextPacket(tunAnswerWait, udpTo(rewriteNode, rewriteNodePort, payload))
	if !ok {
		t.Fatalf("no datagram to N:%d left %s within %s", rewriteNodePort, mesh.iface, tunAnswerWait)
	}
	if out.src != rewriteMeshAddr {
		t.Errorf("the datagram left %s from %s:%d, want the source %s", mesh.iface, out.src, out.srcPort, rewriteMeshAddr)
	}

	t.Logf("2. N's reply to %s:%d enters %s and leaves %s to %s:%d from N", out.src, out.srcPort, mesh.iface, src.iface, far, base+1)
	reply := []byte("plexd rewrite 2")
	mesh.inject(t, buildIPv4UDP(rewriteNode, out.src, rewriteNodePort, out.srcPort, reply))
	back, ok := src.reader.nextPacket(tunAnswerWait, udpTo(far, base+1, reply))
	if !ok {
		t.Errorf("no reply to %s:%d left %s within %s", far, base+1, src.iface, tunAnswerWait)
	} else if back.src != rewriteNode || back.srcPort != rewriteNodePort {
		t.Errorf("the reply left %s from %s:%d, want N:%d", src.iface, back.src, back.srcPort, rewriteNodePort)
	}

	t.Logf("3. the bridge's own datagram from %s to N meets the default deny", rewriteMeshAddr)
	droppedPackets, _, err := ctrl.DropCounts(tunTrafficChain)
	if err != nil {
		t.Fatalf("DropCounts() error = %v, want nil", err)
	}
	own := []byte("plexd rewrite 3")
	// A drop may surface as the error of the dial or the write.
	if c, err := net.DialUDP("udp4",
		net.UDPAddrFromAddrPort(netip.AddrPortFrom(rewriteMeshAddr, 0)),
		net.UDPAddrFromAddrPort(netip.AddrPortFrom(rewriteNode, base+3))); err == nil {
		_, _ = c.Write(own)
		_ = c.Close()
	}
	mesh.reader.expectNoPacket(t, tunSilenceWait, "the bridge's own datagram to N", udpTo(rewriteNode, base+3, own))
	gotPackets, _, err := ctrl.DropCounts(tunTrafficChain)
	if err != nil {
		t.Fatalf("DropCounts() error = %v, want nil", err)
	}
	if gotPackets <= droppedPackets {
		t.Errorf("DropCounts() went from %d to %d packets, want more", droppedPackets, gotPackets)
	}

	t.Logf("4. under the default deny alone, N's datagram to %s does not leave %s", far, src.iface)
	toFar := buildIPv4UDP(rewriteNode, far, base+4, base+5, []byte("plexd rewrite 4"))
	mesh.inject(t, toFar)
	src.reader.expectNoPacket(t, tunSilenceWait, "N's datagram to the far end", udpTo(far, base+5, []byte("plexd rewrite 4")))

	t.Logf("5. a rule lets N's datagram to %s through with N's source, and the far end's reply keeps its own", far)
	node, farHost := rewriteNode.String()+"/32", far.String()+"/32"
	rules := []FirewallRule{
		{Interface: mesh.iface, SrcIP: node, DstIP: farHost, Protocol: "udp", Action: "allow"},
		{Interface: mesh.iface, SrcIP: node, DstIP: farHost, Protocol: "tcp", Action: "allow"},
		deny,
	}
	if err := ctrl.ApplyRules(tunTrafficChain, rules); err != nil {
		t.Fatalf("ApplyRules(the allow rules) error = %v, want nil", err)
	}
	mesh.inject(t, toFar)
	got, ok := src.reader.nextPacket(tunAnswerWait, udpTo(far, base+5, []byte("plexd rewrite 4")))
	if !ok {
		t.Errorf("N's datagram to %s:%d did not leave %s within %s", far, base+5, src.iface, tunAnswerWait)
	} else if got.src != rewriteNode {
		t.Errorf("N's datagram left %s from %s, want N", src.iface, got.src)
	}
	farReply := []byte("plexd rewrite 5")
	src.inject(t, buildIPv4UDP(far, rewriteNode, base+5, base+4, farReply))
	got, ok = mesh.reader.nextPacket(tunAnswerWait, udpTo(rewriteNode, base+4, farReply))
	if !ok {
		t.Errorf("the far end's reply to N:%d did not leave %s within %s", base+4, mesh.iface, tunAnswerWait)
	} else if got.src != far {
		t.Errorf("the far end's reply left %s from %s, want %s, not the bridge's mesh address", mesh.iface, got.src, far)
	}

	t.Logf("6. the same holds for N's SYN to %s and its SYN-ACK", far)
	mesh.inject(t, buildIPv4TCPSyn(rewriteNode, far, base+6, base+7, 1))
	got, ok = src.reader.nextPacket(tunAnswerWait, tcpTo(far, base+7, tcpFlagSYN|tcpFlagACK, tcpFlagSYN))
	if !ok {
		t.Errorf("N's SYN to %s:%d did not leave %s within %s", far, base+7, src.iface, tunAnswerWait)
	} else if got.src != rewriteNode {
		t.Errorf("N's SYN left %s from %s, want N", src.iface, got.src)
	}
	src.inject(t, buildIPv4TCPSynAck(far, rewriteNode, base+7, base+6, 5000, 2))
	got, ok = mesh.reader.nextPacket(tunAnswerWait, tcpTo(rewriteNode, base+6, tcpFlagSYN|tcpFlagACK, tcpFlagSYN|tcpFlagACK))
	if !ok {
		t.Errorf("the far end's SYN-ACK to N:%d did not leave %s within %s", base+6, mesh.iface, tunAnswerWait)
	} else if got.src != far {
		t.Errorf("the far end's SYN-ACK left %s from %s, want %s, not the bridge's mesh address", mesh.iface, got.src, far)
	}

	t.Logf("7. without the rewrite, a new datagram from %s leaves %s with its own source", far, mesh.iface)
	if err := ctrl.RemoveMeshSourceRewrite(src.iface, mesh.iface); err != nil {
		t.Fatalf("RemoveMeshSourceRewrite() error = %v, want nil", err)
	}
	rewritten = false
	plain := []byte("plexd rewrite 7")
	src.inject(t, buildIPv4UDP(far, rewriteNode, base+8, rewriteNodePort, plain))
	got, ok = mesh.reader.nextPacket(tunAnswerWait, udpTo(rewriteNode, rewriteNodePort, plain))
	if !ok {
		t.Errorf("the datagram to N:%d did not leave %s within %s", rewriteNodePort, mesh.iface, tunAnswerWait)
	} else if got.src != far {
		t.Errorf("the datagram left %s from %s, want %s", mesh.iface, got.src, far)
	}

	t.Log("8. a reset on a controller that holds nothing removes the lines another one loaded")
	if err := ctrl.AddMeshSourceRewrite(src.iface, mesh.iface); err != nil {
		t.Fatalf("AddMeshSourceRewrite() again error = %v, want nil", err)
	}
	rewritten = true
	if lines := anchorRewriteLines(t, "nat"); len(lines) == 0 {
		t.Fatal("pfctl -s nat shows no plexd-mesh-rewrite line after AddMeshSourceRewrite")
	}
	if err := NewPFController(tunTestLogger(t)).ResetMeshSourceRewrite(); err != nil {
		t.Fatalf("ResetMeshSourceRewrite() on a second controller error = %v, want nil", err)
	}
	for _, what := range []string{"nat", "rules"} {
		if lines := anchorRewriteLines(t, what); len(lines) != 0 {
			t.Errorf("pfctl -a %s -s %s still shows %q", pfAnchor, what, lines)
		}
	}
}

// anchorRewriteLines returns the lines of pfctl -a com.apple/plexd -s what
// that carry the rewrite's tag.
func anchorRewriteLines(t *testing.T, what string) []string {
	t.Helper()

	out := runRewriteTool(t, pfctlPath, "-a", pfAnchor, "-s", what)
	var lines []string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, pfMeshRewriteTag) {
			lines = append(lines, line)
		}
	}
	return lines
}

// TestPFController_RealDeviceRules proves the block of a device rule set with
// packets through utuns the test owns: N behind M, the devices D and D2 behind
// P, and S behind T. The fake-based tests pin which lines the controller
// renders and which states it kills. This is the only test that proves that a
// tagged line reads the tag an earlier line of the same evaluation set, that
// the fragment lines catch what those lines miss, and that pfctl -k ends a
// rewritten connection, by the pool it came from and by its two ends.
//
// Checks 5 and 6 go on with the flow and the connection of check 1, and check 8
// repeats the fragments of the control, which leave no pf state. Every other
// check uses ports of its own, so it meets no state an earlier one left.
//
// CI runs it in the privileged macOS step, which fails unless it passed.
func TestPFController_RealDeviceRules(t *testing.T) {
	// Gated like TestPFController_Real: sudo go test ./... on a developer's
	// Mac should not enable pf and load an anchor unasked.
	if os.Getenv("PLEXD_TEST_REAL_PF") != "1" {
		t.Skip("set PLEXD_TEST_REAL_PF=1 to load a real pf anchor")
	}
	if os.Geteuid() != 0 {
		t.Skip("creating a utun, forwarding and loading a pf anchor need root; run with sudo")
	}
	forwardIPv4(t)

	// Registered before any device, so it runs after every device is closed.
	ctrl := NewPFController(tunTestLogger(t))
	sink := newTunConnSink()
	ctrl.SetConnSink(sink)
	chainMade := false
	t.Cleanup(func() {
		if err := ctrl.KeepDeviceRules(nil); err != nil {
			t.Errorf("cleanup KeepDeviceRules(nil) error = %v", err)
		}
		if err := ctrl.ResetMeshSourceRewrite(); err != nil {
			t.Errorf("cleanup ResetMeshSourceRewrite() error = %v", err)
		}
		if !chainMade {
			return
		}
		if err := ctrl.DeleteChain(tunTrafficChain); err != nil {
			t.Errorf("cleanup DeleteChain() error = %v", err)
		}
	})

	mesh := newRewriteUTUN(t, "10.255.245.1/24", "10.255.245.0/24")
	waitForAddr(t, rewriteMeshAddr)
	provider := newRewriteUTUN(t, "10.255.246.1/24", "10.255.246.0/24")
	site := newRewriteUTUN(t, "10.255.244.1/24", "10.255.244.0/24")
	sock, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(rewriteMeshAddr, 7004)))
	if err != nil {
		t.Fatalf("listen on %s:7004: %v", rewriteMeshAddr, err)
	}
	t.Cleanup(func() { _ = sock.Close() })

	device, node := rewriteDevice, rewriteNode
	deviceIP, nodeIP, meshIP := device.String()+"/32", node.String()+"/32", rewriteMeshAddr.String()+"/32"

	// The chain lets N open UDP flows to D and logs them, and denies the rest.
	const chainTag = "3/0"
	chainMade = true
	if err := ctrl.ApplyRules(tunTrafficChain, []FirewallRule{
		{Interface: mesh.iface, SrcIP: nodeIP, DstIP: deviceIP, Protocol: "udp", Action: "allow", LogTag: chainTag},
		{Interface: mesh.iface, Action: "deny"},
	}); err != nil {
		t.Fatalf("ApplyRules() error = %v, want nil", err)
	}

	// allow is a rule for D, and apply puts rules in force for P.
	allow := func(proto, dst string, port int, tag string) FirewallRule {
		return FirewallRule{SrcIP: deviceIP, DstIP: dst, Port: port, Protocol: proto, Action: "allow", LogTag: tag}
	}
	apply := func(rules ...FirewallRule) {
		t.Helper()
		if err := ctrl.ApplyDeviceRules(DeviceRuleset{
			Interface:     provider.iface,
			MeshInterface: mesh.iface,
			MeshPrefix:    netip.MustParsePrefix("10.255.245.0/24"),
			Sources:       netip.MustParsePrefix("10.255.246.0/24"),
			Rules:         rules,
		}); err != nil {
			t.Fatalf("ApplyDeviceRules(%+v) error = %v, want nil", rules, err)
		}
	}
	// passes sends a datagram from D to N and expects it out of M from the
	// bridge's mesh address. It returns the source port the rewrite gave it.
	passes := func(srcPort, dstPort uint16, payload string) uint16 {
		t.Helper()
		provider.inject(t, buildIPv4UDP(device, node, srcPort, dstPort, []byte(payload)))
		out, ok := mesh.reader.nextPacket(tunAnswerWait, udpTo(node, dstPort, []byte(payload)))
		if !ok {
			t.Fatalf("no datagram %q to N:%d left %s within %s", payload, dstPort, mesh.iface, tunAnswerWait)
		}
		if out.src != rewriteMeshAddr {
			t.Errorf("the datagram %q left %s from %s, want the source %s", payload, mesh.iface, out.src, rewriteMeshAddr)
		}
		return out.srcPort
	}
	// stops sends a datagram from D to N and expects it out of M from no source.
	stops := func(srcPort, dstPort uint16, payload string) {
		t.Helper()
		provider.inject(t, buildIPv4UDP(device, node, srcPort, dstPort, []byte(payload)))
		mesh.reader.expectNoPacket(t, tunSilenceWait, "D's datagram to N", udpTo(node, dstPort, []byte(payload)))
	}
	drops := func() uint64 {
		t.Helper()
		packets, _, err := ctrl.DropCounts(tunTrafficChain)
		if err != nil {
			t.Fatalf("DropCounts() error = %v, want nil", err)
		}
		return packets
	}
	// inFragments sends an echo request from D to N and a datagram from
	// fragmentFrom to the socket, each in two fragments. N gets an echo request
	// because parseIPv4 refuses the fragments of a datagram.
	fragmentFrom := netip.AddrPortFrom(device, 43000)
	inFragments := func(payload []byte) {
		t.Helper()
		echo := fragmentIPv4(buildIPv4EchoRequest(device, node, 8, 1, make([]byte, 24)), 16)
		datagram := fragmentIPv4(buildIPv4UDP(device, rewriteMeshAddr, fragmentFrom.Port(), 7004, payload), 16)
		for _, fragment := range slices.Concat(echo[:], datagram[:]) {
			provider.inject(t, fragment)
		}
	}
	echoToN := func(p tunPacket) bool { return p.proto == protoICMP && p.dst == node }

	t.Log("control: without a rule set, what D sends in fragments reaches N and the mesh address")
	whole := []byte("plexd device control")
	inFragments(whole)
	for range 2 {
		mesh.reader.expectPacket(t, tunAnswerWait, "fragment of D's echo request", echoToN)
	}
	expectRead(t, sock, fragmentFrom, whole)

	t.Log("control: without a rule set, a datagram from D to N passes, and the first set ends its flow")
	if err := ctrl.AddMeshSourceRewrite(provider.iface, mesh.iface); err != nil {
		t.Fatalf("AddMeshSourceRewrite() error = %v, want nil", err)
	}
	passes(43013, 7001, "plexd device, unjudged")
	apply()
	stops(43013, 7001, "plexd device, judged")
	if err := ctrl.RemoveMeshSourceRewrite(provider.iface, mesh.iface); err != nil {
		t.Fatalf("RemoveMeshSourceRewrite() error = %v, want nil", err)
	}

	// The order in which plexd brings a provider up: its rules stand before
	// anything it forwards is rewritten.
	udp, tcp := allow("udp", nodeIP, 7001, ""), allow("tcp", nodeIP, 7001, "")
	apply(udp, tcp)
	if err := ctrl.AddMeshSourceRewrite(provider.iface, mesh.iface); err != nil {
		t.Fatalf("AddMeshSourceRewrite() error = %v, want nil", err)
	}

	t.Log("1. what a rule allows leaves M from the mesh address, and the reply reaches D")
	natPort := passes(43001, 7001, "plexd device 1")
	reply := []byte("plexd device 1, reply")
	mesh.inject(t, buildIPv4UDP(node, rewriteMeshAddr, 7001, natPort, reply))
	if back, ok := provider.reader.nextPacket(tunAnswerWait, udpTo(device, 43001, reply)); !ok || back.src != node {
		t.Errorf("the reply to D:43001 = %v, %t, want one from N", back, ok)
	}
	provider.inject(t, buildIPv4TCPSyn(device, node, 43002, 7001, 1))
	syn, ok := mesh.reader.nextPacket(tunAnswerWait, tcpTo(node, 7001, tcpFlagSYN|tcpFlagACK, tcpFlagSYN))
	if !ok || syn.src != rewriteMeshAddr {
		t.Fatalf("D's SYN to N:7001 = %v, %t, want one from %s", syn, ok, rewriteMeshAddr)
	}
	mesh.inject(t, buildIPv4TCPSynAck(node, rewriteMeshAddr, 7001, syn.srcPort, 5000, 2))
	if back, ok := provider.reader.nextPacket(tunAnswerWait, tcpTo(device, 43002, tcpFlagSYN|tcpFlagACK, tcpFlagSYN|tcpFlagACK)); !ok || back.src != node {
		t.Errorf("the SYN-ACK to D:43002 = %v, %t, want one from N", back, ok)
	}
	// Checks 5 and 6 send further segments of this connection.
	segment := func(seq uint32, payload string) []byte {
		return buildIPv4TCPSegment(device, node, 43002, 7001, seq, 5001, tcpFlagACK, []byte(payload))
	}
	carries := func(payload string) func(tunPacket) bool {
		return func(p tunPacket) bool {
			return p.proto == protoTCP && p.dst == node && string(p.payload) == payload
		}
	}
	provider.inject(t, segment(2, "first"))
	if data, ok := mesh.reader.nextPacket(tunAnswerWait, carries("first")); !ok || data.src != rewriteMeshAddr {
		t.Fatalf("D's segment on the open connection = %v, %t, want one from %s", data, ok, rewriteMeshAddr)
	}

	t.Log("2. what no rule allows leaves M from no source, and the chain does not count it")
	before := drops()
	stops(43003, 7002, "plexd device 2")
	if after := drops(); after != before {
		t.Errorf("DropCounts() went from %d to %d packets, want no change", before, after)
	}

	t.Log("3. a datagram to another device and one to a network behind T need no rule")
	provider.inject(t, buildIPv4UDP(device, rewriteOtherDevice, 43004, 7003, []byte("plexd device 3a")))
	if got, ok := provider.reader.nextPacket(tunAnswerWait, udpTo(rewriteOtherDevice, 7003, []byte("plexd device 3a"))); !ok || got.src != device {
		t.Errorf("D's datagram to D2 = %v, %t, want one from D", got, ok)
	}
	provider.inject(t, buildIPv4UDP(device, rewriteSite, 43005, 7003, []byte("plexd device 3b")))
	if got, ok := site.reader.nextPacket(tunAnswerWait, udpTo(rewriteSite, 7003, []byte("plexd device 3b"))); !ok || got.src != device {
		t.Errorf("D's datagram to S = %v, %t, want one from D", got, ok)
	}

	t.Log("4. a socket on the mesh address hears D only under a rule for that address")
	from := netip.AddrPortFrom(device, 43006)
	provider.inject(t, buildIPv4UDP(device, rewriteMeshAddr, 43006, 7004, []byte("plexd device 4a")))
	expectNoRead(t, sock, from, []byte("plexd device 4a"))
	toMesh := allow("udp", meshIP, 7004, "")
	apply(udp, tcp, toMesh)
	provider.inject(t, buildIPv4UDP(device, rewriteMeshAddr, 43006, 7004, []byte("plexd device 4b")))
	expectRead(t, sock, from, []byte("plexd device 4b"))

	t.Log("5. the added rule cut neither the flow nor the connection of check 1")
	if port := passes(43001, 7001, "plexd device 5"); port != natPort {
		t.Errorf("the flow left %s from port %d, want %d as before", mesh.iface, port, natPort)
	}
	provider.inject(t, segment(7, "second"))
	if _, ok := mesh.reader.nextPacket(tunAnswerWait, carries("second")); !ok {
		t.Errorf("D's next segment did not leave %s within %s", mesh.iface, tunAnswerWait)
	}

	t.Log("6. revoked rules stop both at the next packet, and a rule granted again lets the next datagram pass")
	apply()
	provider.inject(t, segment(13, "third"))
	mesh.reader.expectNoPacket(t, tunSilenceWait, "D's segment under no rule", carries("third"))
	stops(43001, 7001, "plexd device 6a")
	apply(udp)
	passes(43001, 7001, "plexd device 6b")

	t.Log("7. under an empty set D's reply to N passes with its own source")
	apply()
	mesh.inject(t, buildIPv4UDP(node, device, 43007, 43008, []byte("plexd device 7a")))
	provider.reader.expectPacket(t, tunAnswerWait, "datagram from N to D", udpTo(device, 43008, []byte("plexd device 7a")))
	provider.inject(t, buildIPv4UDP(device, node, 43008, 43007, []byte("plexd device 7b")))
	if got, ok := mesh.reader.nextPacket(tunAnswerWait, udpTo(node, 43007, []byte("plexd device 7b"))); !ok || got.src != device {
		t.Errorf("D's reply to N = %v, %t, want one from D", got, ok)
	}

	t.Log("8. what D sends in fragments reaches neither N nor the mesh address, with and without a rule for it, and a logged rule reports none of it")
	for _, rules := range [][]FirewallRule{nil, {allow("icmp", nodeIP, 0, "d8/0"), toMesh}} {
		apply(rules...)
		payload := fmt.Appendf(nil, "plexd device 8, under %d rules", len(rules))
		inFragments(payload)
		mesh.reader.expectNoPacket(t, tunSilenceWait, "a fragment of D's echo request", echoToN)
		expectNoRead(t, sock, fragmentFrom, payload)
	}
	// No rule for D was logged before this check, and the two waits left an event
	// time to arrive.
	events, _ := sink.since(0)
	if i := slices.IndexFunc(events, func(ev ConnEvent) bool { return ev.Src == device }); i >= 0 {
		t.Errorf("a fragment of D's was reported as %+v, want no event", events[i])
	}

	t.Log("9. a logged rule reports a connection once under its tag, and the chain's logged rule keeps its own")
	rules := []FirewallRule{allow("udp", nodeIP, 7005, "d9/0")}
	for i := range 8 {
		rules = append(rules, allow("udp", fmt.Sprintf("10.255.245.%d/32", 11+i), 7005, ""))
	}
	apply(rules...)
	mark := sink.mark()
	passes(43009, 7005, "plexd device 9a")
	passes(43009, 7005, "plexd device 9b")
	sink.expectEvents(t, mark, "D's flow to N:7005",
		ConnEvent{Tag: "d9/0", Dir: ConnForward, Src: device, Dst: node, Protocol: protoUDP, SrcPort: 43009, DstPort: 7005})
	mark = sink.mark()
	provider.inject(t, buildIPv4UDP(device, netip.MustParseAddr("10.255.245.11"), 43010, 7005, []byte("plexd device 9c")))
	sink.expectEvents(t, mark, "D's datagram under an unlogged rule")
	mark = sink.mark()
	mesh.inject(t, buildIPv4UDP(node, device, 43011, 43012, []byte("plexd device 9d")))
	sink.expectEvents(t, mark, "N's datagram to D",
		ConnEvent{Tag: chainTag, Dir: ConnForward, Src: node, Dst: device, Protocol: protoUDP, SrcPort: 43011, DstPort: 43012})
}
