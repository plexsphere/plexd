//go:build linux

package policy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	vnetlink "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Prefixes of the errors the device side returns.
const (
	applyDevicePrefix = "policy: nftables: apply device rules: "
	keepDevicePrefix  = "policy: nftables: keep device rules: "
)

// deviceRuleset is the rule set of the provider interface wg-ua-a0a0a0e1
// beside the mesh interface plexd0, with the mesh prefix 10.42.0.0/16.
func deviceRuleset(rules ...FirewallRule) DeviceRuleset {
	return DeviceRuleset{
		Interface:     "wg-ua-a0a0a0e1",
		MeshInterface: "plexd0",
		MeshPrefix:    netip.MustParsePrefix("10.42.0.0/16"),
		Sources:       netip.MustParsePrefix("10.99.0.0/24"),
		Rules:         rules,
	}
}

// Two device rules: TCP to port 443 of a mesh node, logged under "d1/0", and
// TCP to port 22 of every mesh address from the whole pool.
var (
	deviceLogged   = FirewallRule{Interface: "wg-ua-a0a0a0e1", SrcIP: "10.99.0.2/32", DstIP: "10.42.0.7/32", Port: 443, Protocol: "tcp", Action: "allow", LogTag: "d1/0"}
	deviceUnlogged = FirewallRule{Interface: "wg-ua-a0a0a0e1", SrcIP: "10.99.0.0/24", DstIP: "10.42.0.0/16", Port: 22, Protocol: "tcp", Action: "allow"}
)

// pinnedFamilyGuard is the guard that accepts every packet of another family
// than family: meta nfproto != <family> accept.
func pinnedFamilyGuard(family byte) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{family}},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}

// pinnedMeshGuard is the guard that accepts every packet of family whose
// address at offset of the network header, cut by mask, is not network.
func pinnedMeshGuard(family byte, offset uint32, mask, network []byte) []expr.Any {
	length := uint32(len(network))
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: length, Mask: mask, Xor: make([]byte, length)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: network},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}

// pinnedTypeGuard is a guard on the type fib reads from the routing table,
// compared with RTN_LOCAL, which is 2 in host byte order.
func pinnedTypeGuard(fib *expr.Fib, op expr.CmpOp) []expr.Any {
	return []expr.Any{
		fib,
		&expr.Cmp{Op: op, Register: 1, Data: binaryutil.NativeEndian.PutUint32(2)},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}

// pinnedStrayDrop is the rule that drops a stray TCP segment match selects:
// ct state new tcp flags & (syn | ack) != syn counter drop.
func pinnedStrayDrop(match ...expr.Any) []expr.Any {
	return append(match,
		&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitNEW), Xor: []byte{0, 0, 0, 0}},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0, 0, 0, 0}},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{6}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 13, Len: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{0x12}, Xor: []byte{0}},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0x02}},
		&expr.Counter{},
		&expr.Verdict{Kind: expr.VerdictDrop},
	)
}

// pinnedDeviceLists writes out by hand the three lists of wg-ua-a0a0a0e1 for a
// mesh prefix of family. toMesh and fromMesh are the guards on the mesh prefix
// as destination and as source, and rules is what stands between the
// connection tracking rules and the drop.
func pinnedDeviceLists(family byte, toMesh, fromMesh []expr.Any, rules [][]expr.Any) [3][][]expr.Any {
	judged := pinnedConnTrackExprs("", expr.MetaKeyIIFNAME)
	judged = append(judged, rules...)
	judged = append(judged, []expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictDrop}})

	return [3][][]expr.Any{
		// The stray drop behind oifname "wg-ua-a0a0a0e1" iifname !=
		// "wg-ua-a0a0a0e1" iifname != "plexd0" and the family, then iifname !=
		// "wg-ua-a0a0a0e1" accept, oifname != "plexd0" accept.
		slices.Concat([][]expr.Any{
			pinnedStrayDrop(
				&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte("wg-ua-a0a0a0e1\x00")},
				&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
				&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte("wg-ua-a0a0a0e1\x00")},
				&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte("plexd0\x00")},
				&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family}},
			),
			pinnedGuard(expr.MetaKeyIIFNAME, "wg-ua-a0a0a0e1"),
			pinnedGuard(expr.MetaKeyOIFNAME, "plexd0"),
		}, judged),
		// fib daddr type != local accept, fib daddr . iif type local accept.
		slices.Concat([][]expr.Any{
			pinnedGuard(expr.MetaKeyIIFNAME, "wg-ua-a0a0a0e1"),
			pinnedFamilyGuard(family),
			toMesh,
			pinnedTypeGuard(&expr.Fib{Register: 1, ResultADDRTYPE: true, FlagDADDR: true}, expr.CmpOpNeq),
			pinnedTypeGuard(&expr.Fib{Register: 1, ResultADDRTYPE: true, FlagDADDR: true, FlagIIF: true}, expr.CmpOpEq),
		}, judged),
		// fib saddr . oif type local accept, then the stray drop.
		{
			pinnedGuard(expr.MetaKeyOIFNAME, "wg-ua-a0a0a0e1"),
			pinnedFamilyGuard(family),
			fromMesh,
			pinnedTypeGuard(&expr.Fib{Register: 1, ResultADDRTYPE: true, FlagSADDR: true, FlagOIF: true}, expr.CmpOpEq),
			pinnedStrayDrop(),
		},
	}
}

// The forward list judges what goes on into the mesh, and the prerouting list
// what is for the mesh address, by the same rules. Whatever the rules are, the
// forward and the output list each drop the stray TCP segments they see on
// their way to a device. A logged rule is written as its log rule followed by
// its accept. An unlogged one is looked up in a set, or written as a rule where
// the kernel takes no sets.
func TestDeviceLists(t *testing.T) {
	mask16 := []byte{0xff, 0xff, 0, 0}
	toMesh := pinnedMeshGuard(2, 16, mask16, []byte{10, 42, 0, 0})
	fromMesh := pinnedMeshGuard(2, 12, mask16, []byte{10, 42, 0, 0})

	// fd00:42::/64, at offset 24 of the IPv6 header as destination and at
	// offset 8 as source.
	mask64 := append(bytes.Repeat([]byte{0xff}, 8), make([]byte, 8)...)
	network6 := append([]byte{0xfd, 0, 0, 0x42}, make([]byte, 12)...)
	allow6 := FirewallRule{SrcIP: "fd00:99::2/128", DstIP: "fd00:42::7/128", Port: 443, Protocol: "tcp", Action: "allow"}

	logExprs := func(rule FirewallRule) []expr.Any {
		exprs, err := logRuleExprs(rule, dirNone)
		if err != nil {
			t.Fatal(err)
		}
		return exprs
	}
	built := builtRules(t, []FirewallRule{deviceLogged, deviceUnlogged}, dirNone)

	for _, tc := range []struct {
		name  string
		mesh  string // empty for 10.42.0.0/16
		sets  bool
		held  bool // the forward and the prerouting list hold one set each
		rules []FirewallRule
		want  [3][][]expr.Any
	}{
		{
			name: "empty set",
			sets: true,
			want: pinnedDeviceLists(2, toMesh, fromMesh, nil),
		},
		{
			name:  "logged and unlogged rule",
			sets:  true,
			held:  true,
			rules: []FirewallRule{deviceLogged, deviceUnlogged},
			want: pinnedDeviceLists(2, toMesh, fromMesh, [][]expr.Any{
				logExprs(deviceLogged), built[0], pinnedSetLookup(familyIPv4, shapePort),
			}),
		},
		{
			name:  "list fallback",
			rules: []FirewallRule{deviceLogged, deviceUnlogged},
			want: pinnedDeviceLists(2, toMesh, fromMesh, [][]expr.Any{
				logExprs(deviceLogged), built[0], built[1],
			}),
		},
		{
			name:  "IPv6 mesh prefix",
			mesh:  "fd00:42::/64",
			sets:  true,
			held:  true,
			rules: []FirewallRule{allow6},
			want: pinnedDeviceLists(10,
				pinnedMeshGuard(10, 24, mask64, network6),
				pinnedMeshGuard(10, 8, mask64, network6),
				[][]expr.Any{pinnedSetLookup(familyIPv6, shapePort)}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs := deviceRuleset(tc.rules...)
			if tc.mesh != "" {
				rs.MeshPrefix = netip.MustParsePrefix(tc.mesh)
			}
			lists, held, err := deviceLists(rs, rs.Rules, tc.sets)
			if err != nil {
				t.Fatalf("deviceLists() error = %v", err)
			}
			if held != tc.held {
				t.Errorf("deviceLists() reports held sets %v, want %v", held, tc.held)
			}
			for i, name := range []string{"forward", "prerouting", "output"} {
				t.Logf("the %s list", name)
				assertNftRuleLists(t, entryExprs(lists[i]), tc.want[i])
			}
			for i, list := range lists {
				var sets []ruleSet
				for _, entry := range list {
					if entry.set != nil {
						sets = append(sets, *entry.set)
					}
				}
				if !tc.held || i == 2 {
					if len(sets) != 0 {
						t.Errorf("list %d holds the sets %+v, want none", i, sets)
					}
					continue
				}
				last := tc.rules[len(tc.rules)-1]
				if len(sets) != 1 || !reflect.DeepEqual(sets[0].elems, []nftables.SetElement{setElem(t, last)}) {
					t.Errorf("list %d holds the sets %+v, want one with the element of %+v", i, sets, last)
				}
			}
		})
	}
}

// A prefix of one address is compared without a mask, and one that is every
// address of its family leaves the family guard alone.
func TestMeshPrefixGuards(t *testing.T) {
	assertNftRuleLists(t, meshPrefixGuards(netip.MustParsePrefix("10.42.0.1/32"), false), [][]expr.Any{
		pinnedFamilyGuard(2),
		{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{2}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{10, 42, 0, 1}},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})
	assertNftRuleLists(t, meshPrefixGuards(netip.MustParsePrefix("0.0.0.0/0"), true), [][]expr.Any{pinnedFamilyGuard(2)})
}

// An empty interface name would open the chains, since a guard with it accepts
// every packet, and one beyond 15 bytes cannot be matched. Both are refused
// ahead of any write, for either interface.
func TestNftablesController_DeviceNames(t *testing.T) {
	for _, tc := range []struct {
		label, iface, mesh string
		ok                 bool
	}{
		{"both names", "wg-ua-a0a0a0e1", "plexd0", true},
		{"15 bytes", "wg-ua-012345678", "plexd0123456789", true},
		{"no interface", "", "plexd0", false},
		{"no mesh interface", "wg-ua-a0a0a0e1", "", false},
		{"interface of 16 bytes", "wg-ua-0123456789", "plexd0", false},
		{"mesh interface of 16 bytes", "wg-ua-a0a0a0e1", "plexd0123456789a", false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			ctrl := NewNftablesController(discardLoggerNft())
			var written []string
			ctrl.writeDevice = func(iface string, _ [3][]chainEntry) error {
				written = append(written, iface)
				return nil
			}
			rs := deviceRuleset(deviceUnlogged)
			rs.Interface, rs.MeshInterface = tc.iface, tc.mesh

			err := ctrl.ApplyDeviceRules(rs)
			if tc.ok {
				if err != nil {
					t.Errorf("ApplyDeviceRules() error = %v, want nil", err)
				}
				if !slices.Equal(written, []string{tc.iface}) {
					t.Errorf("wrote the rules of %q, want those of %q once", written, tc.iface)
				}
				return
			}
			if err == nil || !strings.HasPrefix(err.Error(), applyDevicePrefix) {
				t.Errorf("ApplyDeviceRules() error = %v, want one starting %q", err, applyDevicePrefix)
			}
			if len(written) != 0 {
				t.Errorf("wrote the rules of %q, want no write", written)
			}
		})
	}
}

// An invalid rule and a missing mesh prefix are refused ahead of any write,
// with the prefix of the device rules alone.
func TestNftablesController_DeviceRulesInvalid(t *testing.T) {
	noPrefix := deviceRuleset(deviceUnlogged)
	noPrefix.MeshPrefix = netip.Prefix{}
	badRule := deviceUnlogged
	badRule.SrcIP = "not-an-ip"

	for label, rs := range map[string]DeviceRuleset{
		"no mesh prefix":  noPrefix,
		"an invalid rule": deviceRuleset(deviceUnlogged, badRule),
	} {
		t.Run(label, func(t *testing.T) {
			ctrl := NewNftablesController(discardLoggerNft())
			ctrl.writeDevice = func(string, [3][]chainEntry) error {
				t.Error("the rules were written")
				return nil
			}
			err := ctrl.ApplyDeviceRules(rs)
			if err == nil {
				t.Fatal("ApplyDeviceRules() returned nil, want an error")
			}
			cause, ok := strings.CutPrefix(err.Error(), applyDevicePrefix)
			if !ok || strings.Contains(cause, "nftables") {
				t.Errorf("ApplyDeviceRules() error = %q, want the prefix %q once", err, applyDevicePrefix)
			}
		})
	}
}

// A kernel that refuses the sets of a device rule set gets it once more as a
// list, and every later apply writes lists, one of the policy rules as well.
func TestNftablesController_DeviceSetsUnavailable(t *testing.T) {
	var buf bytes.Buffer
	ctrl := NewNftablesController(captureLogger(&buf))
	w := &recordingWrite{fail: func(held bool) error {
		if held {
			return unix.EOPNOTSUPP
		}
		return nil
	}}
	ctrl.write, ctrl.writeDevice = w.write, w.write

	if err := ctrl.ApplyDeviceRules(deviceRuleset(deviceUnlogged)); err != nil {
		t.Fatalf("ApplyDeviceRules() error = %v, want nil", err)
	}
	if !slices.Equal(w.held, []bool{true, false}) {
		t.Errorf("writes held sets %v, want [true false]: the sets, then the list", w.held)
	}
	out := buf.String()
	if n := strings.Count(out, ruleSetsUnavailable); n != 1 {
		t.Errorf("logged %q %d times, want once:\n%s", ruleSetsUnavailable, n, out)
	}
	for _, want := range []string{
		"level=WARN",
		"component=policy",
		"interface=wg-ua-a0a0a0e1",
		`error="operation not supported"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("log %q lacks %q", out, want)
		}
	}

	t.Log("the next applies write the list once each, and log no second Warn line")
	buf.Reset()
	if err := ctrl.ApplyDeviceRules(deviceRuleset(deviceUnlogged)); err != nil {
		t.Fatalf("second ApplyDeviceRules() error = %v, want nil", err)
	}
	if err := ctrl.ApplyRules("plexd-mesh", setsRuleset()); err != nil {
		t.Fatalf("ApplyRules() error = %v, want nil", err)
	}
	if !slices.Equal(w.held, []bool{true, false, false, false}) {
		t.Errorf("writes held sets %v, want [true false false false]", w.held)
	}
	if strings.Contains(buf.String(), ruleSetsUnavailable) {
		t.Errorf("a later apply logged %q:\n%s", ruleSetsUnavailable, buf.String())
	}
}

// TestNftablesController_DeviceFlowsEnded checks when the flows toward the
// devices end, after the write, and that a set stands although they could not be
// ended. What ends them in the kernel is TestNftablesController_RealDeviceRules.
func TestNftablesController_DeviceFlowsEnded(t *testing.T) {
	errBoom := errors.New("boom")
	fresh, vendor := deviceRuleset(deviceUnlogged), deviceRuleset(deviceUnlogged)
	fresh.Fresh = true
	vendor.Fresh, vendor.Sources = true, netip.Prefix{}
	for name, tc := range map[string]struct {
		rs       DeviceRuleset
		writeErr error
		endErr   error
		want     []string
	}{
		"a fresh interface":                    {fresh, nil, nil, []string{"write", "end 10.42.0.0/16 10.99.0.0/24"}},
		"flows that could not be ended":        {fresh, nil, errBoom, []string{"write", "end 10.42.0.0/16 10.99.0.0/24"}},
		"an interface a set judged until now":  {deviceRuleset(deviceUnlogged), nil, nil, []string{"write"}},
		"a vendor provider, which has no pool": {vendor, nil, nil, []string{"write"}},
		"a fresh interface whose write failed": {fresh, errBoom, nil, []string{"write", "write"}},
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			ctrl := NewNftablesController(captureLogger(&buf))
			var calls []string
			ctrl.writeDevice = func(string, [3][]chainEntry) error {
				calls = append(calls, "write")
				return tc.writeErr
			}
			ctrl.endFlows = func(mesh, sources netip.Prefix) (uint, error) {
				calls = append(calls, fmt.Sprintf("end %s %s", mesh, sources))
				return 0, tc.endErr
			}
			if err := ctrl.ApplyDeviceRules(tc.rs); !errors.Is(err, tc.writeErr) {
				t.Errorf("ApplyDeviceRules() error = %v, want %v", err, tc.writeErr)
			}
			if !slices.Equal(calls, tc.want) {
				t.Errorf("calls = %q, want %q", calls, tc.want)
			}
			want := 0
			if tc.endErr != nil {
				want = 1
			}
			if got := strings.Count(buf.String(), flowsNotEnded); got != want {
				t.Errorf("logged %q %d times, want %d:\n%s", flowsNotEnded, got, want, buf.String())
			}
		})
	}
}

// TestFlowsToDevices checks which flows a fresh rule set ends: those that a
// connection of a device may have turned into, and no other ones.
func TestFlowsToDevices(t *testing.T) {
	flows := flowsToDevices{
		own:     []netip.Addr{netip.MustParseAddr("10.42.0.1"), netip.MustParseAddr("10.99.0.1")},
		mesh:    netip.MustParsePrefix("10.42.0.0/16"),
		sources: netip.MustParsePrefix("10.99.0.0/24"),
	}
	for name, tc := range map[string]struct {
		src, dst, repliesTo string
		want                bool
	}{
		"from the bridge's mesh address":                                      {"10.42.0.1", "10.99.0.2", "10.42.0.1", true},
		"from a container, whose source is translated":                        {"172.17.0.2", "10.99.0.2", "10.99.0.1", true},
		"from a mesh node":                                                    {"10.42.0.7", "10.99.0.2", "10.42.0.7", false},
		"from a host behind the bridge":                                       {"192.0.2.2", "10.99.0.2", "192.0.2.2", false},
		"from the bridge's address in the pool, which no rule judges":         {"10.99.0.1", "10.99.0.2", "10.99.0.1", false},
		"of a device, whose source the bridge rewrites":                       {"10.99.0.2", "10.42.0.7", "10.42.0.1", false},
		"of a device to a port published on the bridge's address in the pool": {"10.99.0.2", "10.99.0.1", "172.17.0.1", false},
		"from the bridge's mesh address to a mesh node":                       {"10.42.0.1", "10.42.0.7", "10.42.0.1", false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := flows.MatchConntrackFlow(&vnetlink.ConntrackFlow{
				Forward: vnetlink.IPTuple{SrcIP: net.ParseIP(tc.src), DstIP: net.ParseIP(tc.dst)},
				Reverse: vnetlink.IPTuple{SrcIP: net.ParseIP(tc.dst), DstIP: net.ParseIP(tc.repliesTo)},
			}); got != tc.want {
				t.Errorf("MatchConntrackFlow() = %t, want %t", got, tc.want)
			}
		})
	}
}

// When the list fails too, ApplyDeviceRules returns the error of the list with
// its prefix once, logs no Warn line, and the next apply tries the sets again.
// A failed write without a set is not retried.
func TestNftablesController_DeviceSetsAndListFail(t *testing.T) {
	var buf bytes.Buffer
	ctrl := NewNftablesController(captureLogger(&buf))
	w := &recordingWrite{fail: func(held bool) error {
		if held {
			return unix.EOPNOTSUPP
		}
		return unix.EPERM
	}}
	ctrl.writeDevice = w.write

	for range 2 {
		err := ctrl.ApplyDeviceRules(deviceRuleset(deviceUnlogged))
		if !errors.Is(err, unix.EPERM) {
			t.Fatalf("ApplyDeviceRules() error = %v, want one wrapping EPERM", err)
		}
		if want := applyDevicePrefix + "operation not permitted"; err.Error() != want {
			t.Errorf("ApplyDeviceRules() error = %q, want %q", err, want)
		}
	}
	if err := ctrl.ApplyDeviceRules(deviceRuleset()); !errors.Is(err, unix.EPERM) {
		t.Errorf("ApplyDeviceRules() of an empty set error = %v, want one wrapping EPERM", err)
	}
	if want := []bool{true, false, true, false, false}; !slices.Equal(w.held, want) {
		t.Errorf("writes held sets %v, want %v: the sets and the list twice, then the empty set once", w.held, want)
	}
	if strings.Contains(buf.String(), "level=WARN") {
		t.Errorf("logged %q, want no Warn line", buf.String())
	}
}

// Without a sink nothing reads the NFLOG group, so a logged device rule is
// written without its log rule, also into the lists that take the place of
// refused sets. With one the forward and the prerouting chain each hold it.
func TestNftablesController_DeviceRulesWithoutSink(t *testing.T) {
	for _, tc := range []struct {
		name   string
		sets   error // what a write that holds a set returns
		writes int   // the first apply writes the lists this often
	}{
		{"sets", nil, 1},
		{"list fallback", unix.EOPNOTSUPP, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := NewNftablesController(discardLoggerNft())
			f := &fakeNflog{}
			ctrl.openLog = f.open
			t.Cleanup(ctrl.closeLog)
			w := &listsWrite{}
			ctrl.writeDevice = func(iface string, lists [3][]chainEntry) error {
				_ = w.write(iface, lists)
				return refuseSets(tc.sets)(iface, lists)
			}

			logRules := func() (counts [3]int) {
				t.Helper()
				if err := ctrl.ApplyDeviceRules(deviceRuleset(deviceLogged, deviceUnlogged)); err != nil {
					t.Fatalf("ApplyDeviceRules() error = %v, want nil", err)
				}
				for i, list := range w.lists[len(w.lists)-1] {
					counts[i] = nftLogRuleCount(entryExprs(list))
				}
				return counts
			}
			if got := logRules(); got != [3]int{} {
				t.Errorf("without a sink the lists hold %v log rules, want none", got)
			}
			if len(w.lists) != tc.writes {
				t.Errorf("the first apply wrote %d times, want %d", len(w.lists), tc.writes)
			}
			if n := f.opened(); n != 0 {
				t.Errorf("opened %d NFLOG readers without a sink, want none", n)
			}
			ctrl.SetConnSink(&nflogSink{})
			if got := logRules(); got != [3]int{1, 1, 0} {
				t.Errorf("with a sink the lists hold %v log rules, want one in the forward and one in the prerouting list", got)
			}
		})
	}
}

// refuseSets returns a stand-in for writeChains and writeDeviceChains that
// answers a write that holds a set with err, and nil to every other one. Unlike
// recordingWrite it keeps nothing, so two goroutines can write at once.
func refuseSets(err error) func(string, [3][]chainEntry) error {
	return func(_ string, lists [3][]chainEntry) error {
		if slices.ContainsFunc(slices.Concat(lists[:]...), func(e chainEntry) bool { return e.set != nil }) {
			return err
		}
		return nil
	}
}

// The policy rules and the device rules are applied from different goroutines,
// which share whether the kernel takes sets and, for logged rules, the sink and
// its reader. The race detector reports a use of either without the lock. Each
// has a case of its own, because the lock logged rules take for the sink orders
// the goroutines and would hide a missing one for the sets.
func TestNftablesController_DeviceRulesBesidePolicyRules(t *testing.T) {
	for _, tc := range []struct {
		name           string
		policy, device []FirewallRule
		readers        int
	}{
		{"unlogged rules", setsRuleset(), []FirewallRule{deviceUnlogged}, 0},
		{"logged rules", slices.Insert(setsRuleset(), 0, nftLoggedRules()[0]), []FirewallRule{deviceLogged, deviceUnlogged}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := NewNftablesController(discardLoggerNft())
			f := &fakeNflog{}
			ctrl.openLog = f.open
			t.Cleanup(ctrl.closeLog)
			ctrl.SetConnSink(&nflogSink{})
			ctrl.write, ctrl.writeDevice = refuseSets(unix.EOPNOTSUPP), refuseSets(unix.EOPNOTSUPP)

			var wg sync.WaitGroup
			wg.Go(func() {
				for range 50 {
					if err := ctrl.ApplyRules("plexd-mesh", tc.policy); err != nil {
						t.Errorf("ApplyRules() error = %v, want nil", err)
					}
				}
			})
			wg.Go(func() {
				for range 50 {
					if err := ctrl.ApplyDeviceRules(deviceRuleset(tc.device...)); err != nil {
						t.Errorf("ApplyDeviceRules() error = %v, want nil", err)
					}
				}
			})
			wg.Wait()
			if n := f.opened(); n != tc.readers {
				t.Errorf("opened %d NFLOG readers, want %d", n, tc.readers)
			}
		})
	}
}

// Without CAP_NET_ADMIN the kernel refuses both methods, and each says so with
// the prefix of its own. With it both succeed.
func TestNftablesController_DeviceRulesRequirePrivileges(t *testing.T) {
	inTestNetns(t, func() {
		admin, err := holdsNetAdmin()
		if err != nil {
			t.Fatalf("read this thread's capabilities: %v", err)
		}
		ctrl := NewNftablesController(discardLoggerNft())
		for _, call := range []struct {
			name, prefix string
			err          error
		}{
			{"ApplyDeviceRules()", applyDevicePrefix, ctrl.ApplyDeviceRules(deviceRuleset(deviceUnlogged))},
			{"KeepDeviceRules()", keepDevicePrefix, ctrl.KeepDeviceRules(nil)},
		} {
			switch {
			case admin && call.err != nil:
				t.Errorf("%s error = %v, want nil with CAP_NET_ADMIN", call.name, call.err)
			case !admin && (!errors.Is(call.err, unix.EPERM) || !strings.HasPrefix(call.err.Error(), call.prefix)):
				t.Errorf("%s error = %v, want one starting %q and wrapping EPERM", call.name, call.err, call.prefix)
			}
		}
	})
}

// staleDeviceChains tells the chains of kept interfaces from the others by
// their whole name, and leaves the chains of other tables out.
func TestStaleDeviceChains(t *testing.T) {
	devices := &nftables.Table{Name: "plexd-devices"}
	policy := &nftables.Table{Name: "plexd"}
	chain := func(table *nftables.Table, name string) *nftables.Chain {
		return &nftables.Chain{Name: name, Table: table}
	}
	kept := []*nftables.Chain{chain(devices, "wg-ua-1-forward"), chain(devices, "wg-ua-1-prerouting"), chain(devices, "wg-ua-1-output")}
	gone := []*nftables.Chain{chain(devices, "wg-ua-10-forward"), chain(devices, "wg-ua-10-prerouting"), chain(devices, "wg-ua-10-output")}
	other := []*nftables.Chain{chain(policy, "plexd-mesh-forward"), chain(policy, "wg-ua-10-forward")}
	all := slices.Concat(kept, gone, other)

	for _, tc := range []struct {
		name   string
		chains []*nftables.Chain
		ifaces []string
		stale  []*nftables.Chain
		kept   int
	}{
		{"one of two interfaces", all, []string{"wg-ua-1"}, gone, 3},
		{"both interfaces", all, []string{"wg-ua-10", "wg-ua-1"}, nil, 6},
		{"no interface", all, nil, slices.Concat(kept, gone), 0},
		{"an interface without chains", kept, []string{"tailscale0"}, kept, 0},
	} {
		stale, n := staleDeviceChains(tc.chains, tc.ifaces)
		if !slices.Equal(stale, tc.stale) || n != tc.kept {
			t.Errorf("%s: %d stale chains and %d kept, want %d and %d", tc.name, len(stale), n, len(tc.stale), tc.kept)
		}
	}
}

// The library counts the sets of every connection in one variable. Two applies
// at once raise it from two goroutines: without setIDMu the race detector
// reports them, and a lost count gives two sets one ID.
func TestWriteListsConcurrently(t *testing.T) {
	list := ruleEntries(t, setsRuleset(), true, hookForward)
	const writers, writes = 2, 200
	var ids [writers][]uint32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			<-start
			conn, err := nftables.New(nftables.WithTestDial(func(msgs []netlink.Message) ([]netlink.Message, error) {
				ids[i] = append(ids[i], addedSetIDs(msgs)...)
				return msgs, nil
			}))
			if err != nil {
				t.Errorf("nftables.New() error = %v", err)
				return
			}
			table := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "plexd-test"})
			chain := &nftables.Chain{Name: "forward", Table: table}
			for range writes {
				if err := writeLists(conn, table, []*nftables.Chain{chain}, [][]chainEntry{list}); err != nil {
					t.Errorf("writeLists() error = %v", err)
					return
				}
			}
			if err := conn.Flush(); err != nil {
				t.Errorf("Flush() error = %v", err)
			}
		})
	}
	close(start)
	wg.Wait()

	seen := make(map[uint32]bool)
	for _, id := range slices.Concat(ids[:]...) {
		if seen[id] {
			t.Errorf("two sets have the ID %d", id)
		}
		seen[id] = true
	}
	if len(seen) != writers*writes {
		t.Errorf("the batches add sets under %d IDs, want %d", len(seen), writers*writes)
	}
}

// addedSetIDs returns the IDs of the sets the messages of a batch add.
func addedSetIDs(msgs []netlink.Message) []uint32 {
	var ids []uint32
	for _, msg := range msgs {
		if msg.Header.Type != netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWSET) {
			continue
		}
		ad, err := netlink.NewAttributeDecoder(msg.Data[nfgenmsgLen:])
		if err != nil {
			continue
		}
		ad.ByteOrder = binary.BigEndian
		for ad.Next() {
			if ad.Type() == unix.NFTA_SET_ID {
				ids = append(ids, ad.Uint32())
			}
		}
	}
	return ids
}
