//go:build linux

package hostfw

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// The fixtures of this file lay out the legacy filter table the way
// iptables-legacy compiles it with libiptc and the kernel returns it from
// IPT_SO_GET_ENTRIES: INPUT, FORWARD and OUTPUT, each its rules and then its
// policy entry; then every user chain, headed by an ERROR entry that names it
// and ended by an unconditional RETURN; then the ERROR entry named ERROR that
// ends the table.
//
// DECISION: the offsets and sizes are written out here from
// linux/netfilter_ipv4/ip_tables.h and linux/netfilter/x_tables.h, checked
// with offsetof and sizeof on amd64, instead of taken from legacy_linux.go.
// A wrong offset in the reader then fails these tests rather than being
// mirrored by the fixtures.
const (
	// struct ipt_entry, 112 bytes without its matches and target.
	iptEntryLen     = 112
	iptSrc          = 0
	iptDst          = 4
	iptSmsk         = 8
	iptDmsk         = 12
	iptIniface      = 16
	iptOutiface     = 32
	iptIniMask      = 48
	iptOutMask      = 64
	iptProto        = 80
	iptFlags        = 82
	iptInvflags     = 83
	iptTargetOffset = 88
	iptNextOffset   = 90
	iptCounters     = 96

	// struct xt_entry_match and struct xt_entry_target: the size at 0, the
	// name at 2 and the data at 32.
	iptExtName = 2
	iptExtData = 32

	// The XT_ALIGNed sizes of the standard and ERROR targets and of the
	// comment match.
	iptStandardLen = 40
	iptErrorLen    = 64
	iptCommentLen  = 288

	// struct ipt_getinfo and the header of struct ipt_get_entries.
	iptInfoLen       = 84
	iptInfoHooks     = 32
	iptInfoEntry     = 36
	iptInfoUnderflow = 56
	iptInfoNum       = 76
	iptInfoSize      = 80
	iptEntriesHeader = 40
	iptEntriesSize   = 32

	// IPT_SO_GET_INFO and IPT_SO_GET_ENTRIES.
	iptGetInfo    = 64
	iptGetEntries = 65

	// NF_INET_LOCAL_IN, NF_INET_FORWARD and NF_INET_LOCAL_OUT.
	iptHookIn      = 1
	iptHookForward = 2
	iptHookOut     = 3

	// IPT_F_FRAG, IPT_F_GOTO, IPT_INV_VIA_IN, IPT_INV_VIA_OUT and
	// IPT_INV_SRCIP.
	iptFlagFrag = 0x01
	iptFlagGoto = 0x02
	iptInvIn    = 0x01
	iptInvOut   = 0x02
	iptInvSrcIP = 0x08
)

// iptVerdicts holds the standard target's verdict for each built-in target.
var iptVerdicts = map[string]int32{"DROP": -1, "ACCEPT": -2, "RETURN": -5}

// iptTargetLens holds the XT_ALIGNed size of each named target the fixtures
// use: ipt_reject_info, ipt_log_info, xt_nflog_info and xt_NFQ_info_v3 behind
// the 32-byte xt_entry_target.
var iptTargetLens = map[string]int{"REJECT": 40, "LOG": 64, "NFLOG": 112, "NFQUEUE": 40}

// iptRule is one rule of a fixture chain, laid out as iptables-legacy
// compiles its command line into an entry.
type iptRule struct {
	// in and out are -i and -o, where a trailing "+" is a wildcard; notIn
	// and notOut are their "!".
	in, out       string
	notIn, notOut bool
	// src, smsk, dst and dmsk are -s and -d with their masks.
	src, smsk, dst, dmsk [4]byte
	// proto is -p.
	proto uint16
	// flags and invflags are set beside IPT_F_GOTO and the interface
	// inversions the other fields set.
	flags, invflags uint8
	// match is the xt match the entry carries, "comment" or none.
	match string
	// target is -j: ACCEPT, DROP or RETURN, a user chain of the table, or a
	// named target such as REJECT; empty is a rule without -j. goTo turns a
	// jump into a user chain into -g.
	target string
	goTo   bool
}

// iptChain is a user chain of a fixture.
type iptChain struct {
	name  string
	rules []iptRule
}

// iptTable is a fixture of the filter table. INPUT and OUTPUT have policy
// ACCEPT; the user chains are laid out in their order, which libiptc keeps
// sorted by name.
type iptTable struct {
	input, forward, output []iptRule
	// forwardPolicy is ACCEPT or DROP.
	forwardPolicy string
	user          []iptChain
}

// chain returns the user chain called name.
func (tb *iptTable) chain(t *testing.T, name string) *iptChain {
	t.Helper()
	for i := range tb.user {
		if tb.user[i].name == name {
			return &tb.user[i]
		}
	}
	t.Fatalf("the fixture has no user chain %s", name)
	return nil
}

// iptDockerTable returns the filter table Docker leaves on a host that runs
// iptables-legacy, cut down to what a forwarded path walks: FORWARD at
// policy DROP jumps unconditionally into DOCKER-USER, empty but for its
// RETURN, and then into DOCKER-FORWARD, which accepts only what arrives on
// docker0. INPUT accepts what arrives on plexd0 and OUTPUT what leaves
// through it, so a reader that let their entries into FORWARD or a user
// chain would accept plexd0 to plexd0.
func iptDockerTable() iptTable {
	return iptTable{
		input:         []iptRule{{in: "plexd0", target: "ACCEPT"}},
		forward:       []iptRule{{target: "DOCKER-USER"}, {target: "DOCKER-FORWARD"}},
		forwardPolicy: "DROP",
		output:        []iptRule{{out: "plexd0", target: "ACCEPT"}},
		user: []iptChain{
			{name: "DOCKER-FORWARD", rules: []iptRule{{in: "docker0", target: "ACCEPT"}}},
			{name: "DOCKER-USER"},
		},
	}
}

// iptBlob is a fixture compiled as the kernel returns it.
type iptBlob struct {
	// info is the struct ipt_getinfo IPT_SO_GET_INFO fills.
	info []byte
	// entries is the table IPT_SO_GET_ENTRIES fills after its header.
	entries []byte
	// at holds the offsets of each chain's entries: its rules, then its
	// policy entry or its RETURN. "ERROR" holds the entry that ends the
	// table.
	at map[string][]int
}

// compile lays out tb as libiptc does: offsets in a first pass, so a jump
// can name the first entry of a user chain that follows it, and the entries
// in a second.
func (tb iptTable) compile(t *testing.T) *iptBlob {
	t.Helper()
	type slot struct {
		// chain is the chain the entry belongs to, empty for the ERROR
		// entry that heads a user chain.
		chain string
		rule  iptRule
		// errorName is the data of an ERROR target: the user chain it
		// heads, or ERROR.
		errorName            string
		off, targetOff, size int
	}
	userChains := map[string]bool{}
	for _, c := range tb.user {
		userChains[c.name] = true
	}
	targetLen := func(s slot) int {
		if s.errorName != "" {
			return iptErrorLen
		}
		if _, ok := iptVerdicts[s.rule.target]; ok || s.rule.target == "" || userChains[s.rule.target] {
			return iptStandardLen
		}
		if n, ok := iptTargetLens[s.rule.target]; ok {
			return n
		}
		t.Fatalf("fixture target %q is no verdict, user chain or known target", s.rule.target)
		return 0
	}

	var slots []slot
	off := 0
	place := func(s slot) {
		s.off = off
		s.targetOff = iptEntryLen
		if s.rule.match != "" {
			s.targetOff += iptCommentLen
		}
		s.size = s.targetOff + targetLen(s)
		off += s.size
		slots = append(slots, s)
	}
	var hookEntry, underflow [5]uint32
	for h := range hookEntry {
		// The kernel reports a hook the table does not use as 0xFFFFFFFF.
		hookEntry[h], underflow[h] = 0xFFFFFFFF, 0xFFFFFFFF
	}
	builtins := []struct {
		hook   int
		name   string
		rules  []iptRule
		policy string
	}{
		{iptHookIn, "INPUT", tb.input, "ACCEPT"},
		{iptHookForward, "FORWARD", tb.forward, tb.forwardPolicy},
		{iptHookOut, "OUTPUT", tb.output, "ACCEPT"},
	}
	for _, b := range builtins {
		hookEntry[b.hook] = uint32(off)
		for _, r := range b.rules {
			place(slot{chain: b.name, rule: r})
		}
		underflow[b.hook] = uint32(off)
		place(slot{chain: b.name, rule: iptRule{target: b.policy}})
	}
	starts := map[string]int{}
	for _, c := range tb.user {
		place(slot{errorName: c.name})
		starts[c.name] = off
		for _, r := range c.rules {
			place(slot{chain: c.name, rule: r})
		}
		place(slot{chain: c.name, rule: iptRule{target: "RETURN"}})
	}
	place(slot{chain: "ERROR", errorName: "ERROR"})

	ne := binary.NativeEndian
	b := &iptBlob{entries: make([]byte, off), at: map[string][]int{}}
	for _, s := range slots {
		if s.chain != "" {
			b.at[s.chain] = append(b.at[s.chain], s.off)
		}
		e := b.entries[s.off : s.off+s.size]
		r := s.rule
		copy(e[iptSrc:], r.src[:])
		copy(e[iptDst:], r.dst[:])
		copy(e[iptSmsk:], r.smsk[:])
		copy(e[iptDmsk:], r.dmsk[:])
		iptIface(e[iptIniface:iptIniface+16], e[iptIniMask:iptIniMask+16], r.in)
		iptIface(e[iptOutiface:iptOutiface+16], e[iptOutMask:iptOutMask+16], r.out)
		ne.PutUint16(e[iptProto:], r.proto)
		e[iptFlags] = r.flags
		if r.goTo {
			e[iptFlags] |= iptFlagGoto
		}
		e[iptInvflags] = r.invflags
		if r.notIn {
			e[iptInvflags] |= iptInvIn
		}
		if r.notOut {
			e[iptInvflags] |= iptInvOut
		}
		ne.PutUint16(e[iptTargetOffset:], uint16(s.targetOff))
		ne.PutUint16(e[iptNextOffset:], uint16(s.size))
		// Packet and byte counters, which the reader ignores.
		ne.PutUint64(e[iptCounters:], 3)
		ne.PutUint64(e[iptCounters+8:], 252)
		if r.match != "" {
			m := e[iptEntryLen:s.targetOff]
			ne.PutUint16(m, uint16(len(m)))
			copy(m[iptExtName:], r.match)
			copy(m[iptExtData:], "kept by the operator")
		}

		target := e[s.targetOff:]
		ne.PutUint16(target, uint16(len(target)))
		verdict, std := iptVerdicts[r.target]
		switch {
		case s.errorName != "":
			copy(target[iptExtName:], "ERROR")
			copy(target[iptExtData:], s.errorName)
		case std:
			ne.PutUint32(target[iptExtData:], uint32(verdict))
		case r.target == "":
			// libiptc points a rule without -j at the entry after it.
			ne.PutUint32(target[iptExtData:], uint32(s.off+s.size))
		case userChains[r.target]:
			ne.PutUint32(target[iptExtData:], uint32(starts[r.target]))
		default:
			copy(target[iptExtName:], r.target)
		}
	}

	b.info = make([]byte, iptInfoLen)
	copy(b.info, "filter")
	ne.PutUint32(b.info[iptInfoHooks:], 1<<iptHookIn|1<<iptHookForward|1<<iptHookOut)
	for h := range hookEntry {
		ne.PutUint32(b.info[iptInfoEntry+4*h:], hookEntry[h])
		ne.PutUint32(b.info[iptInfoUnderflow+4*h:], underflow[h])
	}
	ne.PutUint32(b.info[iptInfoNum:], uint32(len(slots)))
	ne.PutUint32(b.info[iptInfoSize:], uint32(len(b.entries)))
	return b
}

// iptIface sets the name and the mask of an interface condition as
// xtables_parse_interface does: the mask covers the name and its NUL, or for
// a name that ends in "+" the bytes before the "+".
func iptIface(name, mask []byte, iface string) {
	if iface == "" {
		return
	}
	copy(name, iface)
	n := len(iface) + 1
	if strings.HasSuffix(iface, "+") {
		n = len(iface) - 1
	}
	for i := range n {
		mask[i] = 0xff
	}
}

// last returns the offset of the last entry of chain: its policy entry or
// its RETURN.
func (b *iptBlob) last(chain string) int {
	return b.at[chain][len(b.at[chain])-1]
}

// setInfo sets the u32 of the ipt_getinfo at off.
func (b *iptBlob) setInfo(off int, v uint32) {
	binary.NativeEndian.PutUint32(b.info[off:], v)
}

// infoU32 returns the u32 of the ipt_getinfo at off.
func (b *iptBlob) infoU32(off int) uint32 {
	return binary.NativeEndian.Uint32(b.info[off:])
}

// setEntry16 sets the u16 at field of the entry at entry.
func (b *iptBlob) setEntry16(entry, field int, v uint16) {
	binary.NativeEndian.PutUint16(b.entries[entry+field:], v)
}

// setVerdict sets the standard target's verdict of the entry at entry.
func (b *iptBlob) setVerdict(entry int, v int32) {
	targetOff := int(binary.NativeEndian.Uint16(b.entries[entry+iptTargetOffset:]))
	binary.NativeEndian.PutUint32(b.entries[entry+targetOff+iptExtData:], uint32(v))
}

// cut ends the table after n bytes, and makes ipt_getinfo report that size.
func (b *iptBlob) cut(n int) {
	b.entries = b.entries[:n]
	b.setInfo(iptInfoSize, uint32(n))
}

// iptKernel stands in for getsockopt(SOL_IP) on a raw IPv4 socket. It
// answers for the filter table blob holds, checks the buffer it is handed
// as the kernel does, and records every option it is called with.
type iptKernel struct {
	blob *iptBlob
	opts []int
	// infoErr and entriesErr fail IPT_SO_GET_INFO and IPT_SO_GET_ENTRIES
	// before anything else, as the kernel's capability check does.
	infoErr, entriesErr error
}

func (k *iptKernel) getsockopt(opt int, buf []byte) error {
	k.opts = append(k.opts, opt)
	switch opt {
	case iptGetInfo:
		if k.infoErr != nil {
			return k.infoErr
		}
		if len(buf) != iptInfoLen {
			return unix.EINVAL
		}
		if iptTableName(buf) != "filter" {
			return unix.ENOENT
		}
		copy(buf, k.blob.info)
		return nil
	case iptGetEntries:
		if k.entriesErr != nil {
			return k.entriesErr
		}
		if len(buf) < iptEntriesHeader {
			return unix.EINVAL
		}
		size := int(binary.NativeEndian.Uint32(buf[iptEntriesSize:]))
		if len(buf) != iptEntriesHeader+size {
			return unix.EINVAL
		}
		if iptTableName(buf) != "filter" {
			return unix.ENOENT
		}
		if size != len(k.blob.entries) {
			// The table changed size since IPT_SO_GET_INFO.
			return unix.EAGAIN
		}
		copy(buf[iptEntriesHeader:], k.blob.entries)
		return nil
	}
	return unix.ENOPROTOOPT
}

// iptTableName returns the table name at the head of an ipt_getinfo or an
// ipt_get_entries.
func iptTableName(buf []byte) string {
	name, _, _ := bytes.Cut(buf[:32], []byte{0})
	return string(name)
}

// iptReader returns a legacyReader that asks k, with an ip_tables_names that
// lists filter after nat, as in a namespace that loaded iptable_nat first.
func iptReader(t *testing.T, k *iptKernel) *legacyReader {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ip_tables_names")
	if err := os.WriteFile(path, []byte("nat\nfilter\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &legacyReader{names: path, getsockopt: k.getsockopt}
}

// iptVerdictName names v in failure messages.
func iptVerdictName(v verdict) string {
	names := map[verdict]string{
		verdictNone: "none", verdictAccept: "accept", verdictDrop: "drop", verdictJump: "jump",
		verdictGoto: "goto", verdictReturn: "return", verdictContinue: "continue", verdictUnknown: "unknown",
	}
	if name, ok := names[v]; ok {
		return name
	}
	return fmt.Sprintf("verdict(%d)", int(v))
}

func TestLegacyReadReturnsNoChains(t *testing.T) {
	tests := []struct {
		name string
		// names is the content of ip_tables_names; missing leaves the file
		// out.
		names   string
		missing bool
		// patch changes the table the kernel holds.
		patch    func(b *iptBlob)
		wantOpts []int
	}{
		{name: "a missing ip_tables_names makes no call", missing: true},
		{name: "an empty ip_tables_names makes no call", names: ""},
		{name: "an ip_tables_names without a filter line makes no call", names: "nat\nmangle\nraw\n"},
		{
			name:     "a filter table without the FORWARD hook ends after the info",
			names:    "filter\n",
			patch:    func(b *iptBlob) { b.setInfo(iptInfoHooks, 1<<iptHookIn|1<<iptHookOut) },
			wantOpts: []int{iptGetInfo},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := iptDockerTable().compile(t)
			if tt.patch != nil {
				tt.patch(b)
			}
			k := &iptKernel{blob: b}
			path := filepath.Join(t.TempDir(), "ip_tables_names")
			if !tt.missing {
				if err := os.WriteFile(path, []byte(tt.names), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			r := &legacyReader{names: path, getsockopt: k.getsockopt}

			chains, err := r.read()
			if err != nil {
				t.Fatalf("read: got error %v, want none", err)
			}
			if chains != nil {
				t.Errorf("read: got chains %v, want none", slices.Sorted(maps.Keys(chains)))
			}
			if !slices.Equal(k.opts, tt.wantOpts) {
				t.Errorf("getsockopt: got %d calls %v, want %d calls %v", len(k.opts), k.opts, len(tt.wantOpts), tt.wantOpts)
			}
		})
	}
}

func TestLegacyReadGetsockoptErrors(t *testing.T) {
	tests := []struct {
		name string
		// fail makes k fail one of its calls.
		fail     func(k *iptKernel)
		want     string
		wantIs   error
		wantOpts []int
	}{
		{
			name:     "EPERM on IPT_SO_GET_INFO",
			fail:     func(k *iptKernel) { k.infoErr = unix.EPERM },
			want:     "hostfw: legacy: get info: operation not permitted",
			wantIs:   unix.EPERM,
			wantOpts: []int{iptGetInfo},
		},
		{
			name:     "EPERM on IPT_SO_GET_ENTRIES",
			fail:     func(k *iptKernel) { k.entriesErr = unix.EPERM },
			want:     "hostfw: legacy: get entries: operation not permitted",
			wantIs:   unix.EPERM,
			wantOpts: []int{iptGetInfo, iptGetEntries},
		},
		{
			name: "a table that changed size between the two calls",
			fail: func(k *iptKernel) {
				k.blob.setInfo(iptInfoSize, k.blob.infoU32(iptInfoSize)-iptStandardLen)
			},
			want:     "hostfw: legacy: get entries: resource temporarily unavailable",
			wantIs:   unix.EAGAIN,
			wantOpts: []int{iptGetInfo, iptGetEntries},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k := &iptKernel{blob: iptDockerTable().compile(t)}
			tt.fail(k)

			chains, err := iptReader(t, k).read()
			if err == nil || err.Error() != tt.want {
				t.Fatalf("read: got error %v, want %q", err, tt.want)
			}
			if !errors.Is(err, tt.wantIs) {
				t.Errorf("read: got error %v, want one wrapping %v", err, tt.wantIs)
			}
			if chains != nil {
				t.Errorf("read: got chains %v, want none", slices.Sorted(maps.Keys(chains)))
			}
			if !slices.Equal(k.opts, tt.wantOpts) {
				t.Errorf("getsockopt: got calls %v, want %v", k.opts, tt.wantOpts)
			}
		})
	}
}

func TestLegacyReadUnreadableNamesFile(t *testing.T) {
	k := &iptKernel{blob: iptDockerTable().compile(t)}
	// A directory in place of ip_tables_names fails the read with EISDIR.
	r := &legacyReader{names: t.TempDir(), getsockopt: k.getsockopt}

	chains, err := r.read()
	if err == nil || !strings.HasPrefix(err.Error(), "hostfw: legacy: ") || !errors.Is(err, syscall.EISDIR) {
		t.Fatalf("read: got error %v, want one that starts with %q and wraps EISDIR", err, "hostfw: legacy: ")
	}
	if chains != nil {
		t.Errorf("read: got chains %v, want none", slices.Sorted(maps.Keys(chains)))
	}
	if len(k.opts) != 0 {
		t.Errorf("getsockopt: got calls %v, want none", k.opts)
	}
}

func TestLegacyReadMalformed(t *testing.T) {
	tests := []struct {
		name  string
		patch func(b *iptBlob)
		// want is part of the message after the ErrLegacyMalformed text.
		want string
		// wantOpts is nil for both calls.
		wantOpts []int
	}{
		{
			name:  "a blob cut inside the header of an entry",
			patch: func(b *iptBlob) { b.cut(b.last("ERROR") + 50) },
			want:  "ends past the table",
		},
		{
			name:  "a blob cut inside the target of an entry",
			patch: func(b *iptBlob) { b.cut(b.last("ERROR") + iptEntryLen + 8) },
			want:  "ends past the table",
		},
		{
			name:  "a blob cut inside the FORWARD policy entry",
			patch: func(b *iptBlob) { b.cut(b.last("FORWARD") + iptEntryLen + 8) },
			want:  "ends past the table",
		},
		{
			name:  "a next_offset past the end of the blob",
			patch: func(b *iptBlob) { b.setEntry16(b.last("ERROR"), iptNextOffset, 0xfff8) },
			want:  "ends past the table",
		},
		{
			name:  "a target_offset inside the entry header",
			patch: func(b *iptBlob) { b.setEntry16(b.last("FORWARD"), iptTargetOffset, 100) },
			want:  "points outside it",
		},
		{
			name:  "a next_offset that ends before the target header",
			patch: func(b *iptBlob) { b.setEntry16(b.last("FORWARD"), iptNextOffset, iptEntryLen+16) },
			want:  "points outside it",
		},
		{
			name: "an ERROR target cut short of its chain name",
			patch: func(b *iptBlob) {
				b.setEntry16(b.last("ERROR"), iptNextOffset, iptEntryLen+iptExtData+8)
				b.cut(b.last("ERROR") + iptEntryLen + iptExtData + 8)
			},
			want: "the ERROR target at",
		},
		{
			name:  "a standard target cut short of its verdict",
			patch: func(b *iptBlob) { b.setEntry16(b.last("FORWARD"), iptNextOffset, iptEntryLen+iptExtData) },
			want:  "the standard target at",
		},
		{
			name: "a FORWARD hook entry outside the blob",
			patch: func(b *iptBlob) {
				b.setInfo(iptInfoEntry+4*iptHookForward, uint32(len(b.entries)+iptEntryLen+iptStandardLen))
			},
			want: "FORWARD at",
		},
		{
			name:  "a FORWARD underflow outside the blob",
			patch: func(b *iptBlob) { b.setInfo(iptInfoUnderflow+4*iptHookForward, uint32(len(b.entries))) },
			want:  "FORWARD at",
		},
		{
			name: "a FORWARD underflow inside an entry",
			patch: func(b *iptBlob) {
				b.setInfo(iptInfoUnderflow+4*iptHookForward, uint32(b.last("FORWARD")+8))
			},
			want: "FORWARD at",
		},
		{
			name:     "a table size above 256 MiB",
			patch:    func(b *iptBlob) { b.setInfo(iptInfoSize, 256<<20+1) },
			want:     "size 268435457",
			wantOpts: []int{iptGetInfo},
		},
	}
	prefix := "hostfw: legacy: " + ErrLegacyMalformed.Error() + ": "
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := iptDockerTable().compile(t)
			tt.patch(b)
			k := &iptKernel{blob: b}

			chains, err := iptReader(t, k).read()
			if !errors.Is(err, ErrLegacyMalformed) {
				t.Fatalf("read: got error %v, want one wrapping ErrLegacyMalformed", err)
			}
			if msg := err.Error(); !strings.HasPrefix(msg, prefix) || !strings.Contains(msg[len(prefix):], tt.want) {
				t.Errorf("read: got error %q, want %q followed by a message holding %q", msg, prefix, tt.want)
			}
			if chains != nil {
				t.Errorf("read: got chains %v, want none", slices.Sorted(maps.Keys(chains)))
			}
			wantOpts := tt.wantOpts
			if wantOpts == nil {
				wantOpts = []int{iptGetInfo, iptGetEntries}
			}
			if !slices.Equal(k.opts, wantOpts) {
				t.Errorf("getsockopt: got calls %v, want %v", k.opts, wantOpts)
			}
		})
	}
}

func TestLegacyReadChains(t *testing.T) {
	k := &iptKernel{blob: iptDockerTable().compile(t)}

	chains, err := iptReader(t, k).read()
	if err != nil {
		t.Fatalf("read: got error %v, want none", err)
	}
	if want := []int{iptGetInfo, iptGetEntries}; !slices.Equal(k.opts, want) {
		t.Errorf("getsockopt: got calls %v, want %v", k.opts, want)
	}
	// INPUT and OUTPUT are left out: only FORWARD and the user chains are
	// read.
	if got, want := slices.Sorted(maps.Keys(chains)), []string{"DOCKER-FORWARD", "DOCKER-USER", "FORWARD"}; !slices.Equal(got, want) {
		t.Fatalf("read: got chains %v, want %v", got, want)
	}

	tests := []struct {
		chain  string
		base   bool
		policy verdict
		// rules holds the last expression of each rule: its verdict and,
		// for a jump, the chain it enters.
		rules []string
	}{
		{chain: "FORWARD", base: true, policy: verdictDrop, rules: []string{"jump DOCKER-USER", "jump DOCKER-FORWARD"}},
		{chain: "DOCKER-FORWARD", rules: []string{"accept", "return"}},
		{chain: "DOCKER-USER", rules: []string{"return"}},
	}
	for _, tt := range tests {
		c := chains[tt.chain]
		if c.Name != tt.chain || c.Base != tt.base || c.Policy != tt.policy {
			t.Errorf("%s: got name %q, base %t, policy %s, want %q, %t, %s",
				tt.chain, c.Name, c.Base, iptVerdictName(c.Policy), tt.chain, tt.base, iptVerdictName(tt.policy))
		}
		var rules []string
		for _, r := range c.Rules {
			x := r.Exprs[len(r.Exprs)-1]
			s := "not a verdict"
			if x.kind == exprVerdict {
				s = strings.TrimSpace(iptVerdictName(x.verdict) + " " + x.chain)
			}
			rules = append(rules, s)
		}
		if !slices.Equal(rules, tt.rules) {
			t.Errorf("%s: got rules %q, want %q", tt.chain, rules, tt.rules)
		}
	}
}

func TestLegacyReadEvaluate(t *testing.T) {
	plexd := func(target string) iptRule { return iptRule{in: "plexd0", out: "plexd0", target: target} }
	jumpDockerUser := iptRule{target: "DOCKER-USER"}

	tests := []struct {
		name string
		// policy and forward replace FORWARD's policy and rules when set,
		// and dockerUser are the rules of DOCKER-USER.
		policy     string
		forward    []iptRule
		dockerUser []iptRule
		// patch changes the compiled table.
		patch func(b *iptBlob)
		// in and out are the direction; empty reads as plexd0.
		in, out    string
		want       verdict
		wantTarget string
	}{
		{
			name: "FORWARD at policy DROP drops in DOCKER-USER after an unconditional jump into it",
			want: verdictDrop, wantTarget: "DOCKER-USER",
		},
		{
			name:       "-i plexd0 -o plexd0 -j ACCEPT in DOCKER-USER accepts",
			dockerUser: []iptRule{plexd("ACCEPT")},
			want:       verdictAccept,
		},
		{
			name:       "the accept does not match another out interface",
			dockerUser: []iptRule{plexd("ACCEPT")},
			out:        "eth0",
			want:       verdictDrop, wantTarget: "DOCKER-USER",
		},
		{
			name:       "the accept masks the NUL after plexd0, so plexd01 does not match",
			dockerUser: []iptRule{plexd("ACCEPT")},
			in:         "plexd01",
			want:       verdictDrop, wantTarget: "DOCKER-USER",
		},
		{
			name:       "an entry with a non-zero smsk never matches",
			dockerUser: []iptRule{{in: "plexd0", out: "plexd0", src: [4]byte{10}, smsk: [4]byte{255}, target: "ACCEPT"}},
			want:       verdictDrop, wantTarget: "DOCKER-USER",
		},
		{
			name:       "an entry with a non-zero dmsk never matches",
			dockerUser: []iptRule{{in: "plexd0", out: "plexd0", dst: [4]byte{10}, dmsk: [4]byte{255}, target: "ACCEPT"}},
			want:       verdictDrop, wantTarget: "DOCKER-USER",
		},
		{
			name:       "! -s 0.0.0.0/0, IPT_INV_SRCIP with a zero smsk, never matches",
			dockerUser: []iptRule{{in: "plexd0", out: "plexd0", invflags: iptInvSrcIP, target: "ACCEPT"}},
			want:       verdictDrop, wantTarget: "DOCKER-USER",
		},
		{
			name:       "a non-zero proto never matches",
			dockerUser: []iptRule{{in: "plexd0", out: "plexd0", proto: unix.IPPROTO_TCP, target: "ACCEPT"}},
			want:       verdictDrop, wantTarget: "DOCKER-USER",
		},
		{
			name:       "-f, IPT_F_FRAG, never matches",
			dockerUser: []iptRule{{in: "plexd0", out: "plexd0", flags: iptFlagFrag, target: "ACCEPT"}},
			want:       verdictDrop, wantTarget: "DOCKER-USER",
		},
		{
			name:       "an entry with a match never matches",
			dockerUser: []iptRule{{in: "plexd0", out: "plexd0", match: "comment", target: "ACCEPT"}},
			want:       verdictDrop, wantTarget: "DOCKER-USER",
		},
		{
			name:       "IPT_INV_VIA_IN inverts: ! -i plexd0 does not match plexd0",
			dockerUser: []iptRule{{in: "plexd0", notIn: true, out: "plexd0", target: "ACCEPT"}},
			want:       verdictDrop, wantTarget: "DOCKER-USER",
		},
		{
			name:       "IPT_INV_VIA_IN inverts: ! -i eth0 matches plexd0",
			dockerUser: []iptRule{{in: "eth0", notIn: true, out: "plexd0", target: "ACCEPT"}},
			want:       verdictAccept,
		},
		{
			name:       "IPT_INV_VIA_OUT inverts: ! -o plexd0 does not match plexd0",
			dockerUser: []iptRule{{in: "plexd0", out: "plexd0", notOut: true, target: "ACCEPT"}},
			want:       verdictDrop, wantTarget: "DOCKER-USER",
		},
		{
			name:       "IPT_INV_VIA_OUT inverts: ! -o eth0 matches plexd0",
			dockerUser: []iptRule{{in: "plexd0", out: "eth0", notOut: true, target: "ACCEPT"}},
			want:       verdictAccept,
		},
		{
			name:       "-i eth+, a mask over 3 bytes, matches eth0",
			dockerUser: []iptRule{{in: "eth+", out: "plexd0", target: "ACCEPT"}},
			in:         "eth0",
			want:       verdictAccept,
		},
		{
			name:       "-i eth+ does not match plexd0",
			dockerUser: []iptRule{{in: "eth+", out: "plexd0", target: "ACCEPT"}},
			want:       verdictDrop, wantTarget: "DOCKER-USER",
		},
		{
			name:    "a jump returns to the FORWARD rule after it",
			forward: []iptRule{jumpDockerUser, plexd("ACCEPT")},
			want:    verdictAccept,
		},
		{
			name:    "a goto, IPT_F_GOTO, ends DOCKER-USER at the FORWARD policy",
			forward: []iptRule{{target: "DOCKER-USER", goTo: true}, plexd("ACCEPT")},
			want:    verdictDrop, wantTarget: "DOCKER-USER",
		},
		{
			name:       "a RETURN ends DOCKER-USER before the accept after it",
			dockerUser: []iptRule{{target: "RETURN"}, plexd("ACCEPT")},
			want:       verdictDrop, wantTarget: "DOCKER-USER",
		},
		{
			// A rule without -j that matches neither accepts nor drops: the
			// rule after it decides, one case for each verdict.
			name:       "a rule without -j falls through to the ACCEPT after it",
			dockerUser: []iptRule{plexd(""), plexd("ACCEPT")},
			want:       verdictAccept,
		},
		{
			name:       "a rule without -j falls through to the DROP after it",
			policy:     "ACCEPT",
			dockerUser: []iptRule{plexd(""), plexd("DROP")},
			want:       verdictDrop, wantTarget: "DOCKER-USER",
		},
		{
			name:       "REJECT drops",
			policy:     "ACCEPT",
			dockerUser: []iptRule{plexd("REJECT")},
			want:       verdictDrop, wantTarget: "DOCKER-USER",
		},
		{
			name:       "LOG and NFLOG continue to the next rule",
			policy:     "ACCEPT",
			dockerUser: []iptRule{plexd("LOG"), plexd("NFLOG"), plexd("DROP")},
			want:       verdictDrop, wantTarget: "DOCKER-USER",
		},
		{
			name:       "another target never matches",
			dockerUser: []iptRule{plexd("NFQUEUE")},
			want:       verdictDrop, wantTarget: "DOCKER-USER",
		},
		{
			name:   "FORWARD at policy ACCEPT accepts",
			policy: "ACCEPT",
			want:   verdictAccept,
		},
		{
			name:    "a DROP in FORWARD before the jump drops in FORWARD",
			policy:  "ACCEPT",
			forward: []iptRule{plexd("DROP"), jumpDockerUser},
			want:    verdictDrop, wantTarget: "FORWARD",
		},
		{
			// The jump enters INPUT's -i plexd0 -j ACCEPT, which starts no
			// user chain: it never matches, so the walk goes on into
			// DOCKER-FORWARD and ends at the FORWARD policy.
			name:  "a jump to an entry that starts no user chain never matches",
			patch: func(b *iptBlob) { b.setVerdict(b.at["FORWARD"][0], int32(b.at["INPUT"][0])) },
			want:  verdictDrop, wantTarget: "FORWARD",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tb := iptDockerTable()
			if tt.policy != "" {
				tb.forwardPolicy = tt.policy
			}
			if tt.forward != nil {
				tb.forward = tt.forward
			}
			tb.chain(t, "DOCKER-USER").rules = tt.dockerUser
			b := tb.compile(t)
			if tt.patch != nil {
				tt.patch(b)
			}
			in, out := tt.in, tt.out
			if in == "" {
				in = "plexd0"
			}
			if out == "" {
				out = "plexd0"
			}

			chains, err := iptReader(t, &iptKernel{blob: b}).read()
			if err != nil {
				t.Fatalf("read: got error %v, want none", err)
			}
			got, target := evaluate(chains, chains["FORWARD"], in, out, nil)
			if got != tt.want || target != tt.wantTarget {
				t.Errorf("evaluate %s to %s: got %s in %q, want %s in %q",
					in, out, iptVerdictName(got), target, iptVerdictName(tt.want), tt.wantTarget)
			}
		})
	}
}
