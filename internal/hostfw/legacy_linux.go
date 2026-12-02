//go:build linux

package hostfw

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The legacy iptables filter table is read through the kernel, never
// through the iptables binaries, and never written.
//
// DECISION: plexd reads the legacy table with getsockopt and only reports
// what it drops, with reason legacy_backend and the iptables-legacy command
// to run (per the author, #274). A legacy write replaces the whole table
// (IPT_SO_SET_REPLACE) and races its owner.
//
// The layouts below are those of linux/netfilter_ipv4/ip_tables.h and
// linux/netfilter/x_tables.h. The blob is decoded with explicit offsets and
// binary.NativeEndian, never with Go struct mirrors: the C ABIs of amd64,
// arm64 and mipsle align the u64 counters of ipt_entry to 8, while Go
// aligns a uint64 to 4 on mipsle.
const (
	// iptSoGetInfo and iptSoGetEntries are IPT_SO_GET_INFO and
	// IPT_SO_GET_ENTRIES, at level SOL_IP.
	iptSoGetInfo    = 64
	iptSoGetEntries = 65

	// getInfoSize is sizeof(struct ipt_getinfo): name[32], valid_hooks,
	// hook_entry[5], underflow[5], num_entries, size.
	getInfoSize       = 84
	getInfoValidHooks = 32
	getInfoHookEntry  = 36
	getInfoUnderflow  = 56
	getInfoSizeOff    = 80
	// getEntriesHeader is the header of struct ipt_get_entries: name[32],
	// size and 4 bytes of padding. The entries start after it.
	getEntriesHeader = 40
	getEntriesSize   = 32

	// The offsets of struct ipt_entry, 112 bytes without its matches and
	// target.
	entrySize         = 112
	entrySmsk         = 8
	entryDmsk         = 12
	entryIniface      = 16
	entryOutiface     = 32
	entryIniMask      = 48
	entryOutMask      = 64
	entryProto        = 80
	entryFlags        = 82
	entryInvflags     = 83
	entryTargetOffset = 88
	entryNextOffset   = 90

	// targetHeader is sizeof(struct xt_entry_target): target_size, name[29]
	// at 2 and the revision; the target's data follows at 32.
	targetHeader  = 32
	targetName    = 2
	targetNameLen = 29
	// errorNameLen is XT_FUNCTION_MAXNAMELEN, the size of the chain name
	// an ERROR target carries.
	errorNameLen = 30

	hookForward = unix.NF_INET_FORWARD

	iptFGoto     = 0x02 // IPT_F_GOTO
	iptInvViaIn  = 0x01 // IPT_INV_VIA_IN
	iptInvViaOut = 0x02 // IPT_INV_VIA_OUT

	// The standard target's verdicts: -NF_DROP-1, -NF_ACCEPT-1 and
	// XT_RETURN.
	stdDrop   = -1
	stdAccept = -2
	stdReturn = -5

	// maxLegacySize bounds the table a check reads, far above any real
	// table, so a corrupt size cannot make plexd allocate without limit.
	maxLegacySize = 256 << 20
)

// legacyForward is the name of the base chain the legacy blockers are
// reported in.
const legacyForward = "FORWARD"

// ErrLegacyMalformed is wrapped by the error of a legacy filter table the
// guard cannot decode: a blob that ends inside an entry, or an offset that
// points outside it.
var ErrLegacyMalformed = errors.New("malformed table")

// legacyReader reads the legacy iptables filter table of the calling
// thread's network namespace.
type legacyReader struct {
	// names is the file that lists the namespace's legacy tables.
	names string
	// getsockopt runs getsockopt(SOL_IP, opt) on a raw IPv4 socket with buf
	// as the option value, which it fills.
	getsockopt func(opt int, buf []byte) error
}

func newLegacyReader() *legacyReader {
	return &legacyReader{
		names:      "/proc/thread-self/net/ip_tables_names",
		getsockopt: rawGetsockopt,
	}
}

// read returns FORWARD and the user chains of the legacy filter table, or
// nil when the namespace holds none.
//
// It reads the table only when the namespace's ip_tables_names lists
// filter: a getsockopt for a table the namespace does not hold makes the
// kernel load iptable_filter and register the legacy hooks. A missing file
// means no legacy tables, with no error.
func (r *legacyReader) read() (map[string]*fwChain, error) {
	names, err := os.ReadFile(r.names)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("hostfw: legacy: %w", err)
	}
	if !slices.Contains(strings.Split(string(names), "\n"), "filter") {
		return nil, nil
	}

	info := make([]byte, getInfoSize)
	copy(info, "filter")
	if err := r.getsockopt(iptSoGetInfo, info); err != nil {
		return nil, fmt.Errorf("hostfw: legacy: get info: %w", err)
	}
	ne := binary.NativeEndian
	validHooks := ne.Uint32(info[getInfoValidHooks:])
	if validHooks&(1<<hookForward) == 0 {
		return nil, nil
	}
	var hooks legacyHooks
	for h := range hooks.entry {
		hooks.entry[h] = ne.Uint32(info[getInfoHookEntry+4*h:])
		hooks.underflow[h] = ne.Uint32(info[getInfoUnderflow+4*h:])
		hooks.valid[h] = validHooks&(1<<h) != 0
	}
	size := ne.Uint32(info[getInfoSizeOff:])
	if size > maxLegacySize {
		return nil, fmt.Errorf("hostfw: legacy: %w: size %d", ErrLegacyMalformed, size)
	}

	buf := make([]byte, getEntriesHeader+int(size))
	copy(buf, "filter")
	ne.PutUint32(buf[getEntriesSize:], size)
	if err := r.getsockopt(iptSoGetEntries, buf); err != nil {
		return nil, fmt.Errorf("hostfw: legacy: get entries: %w", err)
	}
	return parseLegacy(buf[getEntriesHeader:], hooks)
}

// rawGetsockopt runs getsockopt(SOL_IP, opt) on a new AF_INET/SOCK_RAW/
// IPPROTO_RAW socket, which needs CAP_NET_RAW. x/sys/unix has no wrapper
// for an option value of arbitrary size, so it makes the raw call.
func rawGetsockopt(opt int, buf []byte) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	size := uint32(len(buf))
	_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), uintptr(unix.SOL_IP), uintptr(opt),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// legacyHooks are the hook offsets of ipt_getinfo, by hook number.
type legacyHooks struct {
	entry     [5]uint32
	underflow [5]uint32
	valid     [5]bool
}

// builtin reports whether the entry at off belongs to a built-in chain:
// it lies between a valid hook's first entry and its policy.
func (h legacyHooks) builtin(off int) bool {
	for i := range h.entry {
		if h.valid[i] && off >= int(h.entry[i]) && off <= int(h.underflow[i]) {
			return true
		}
	}
	return false
}

// legacyEntry is one decoded entry of the blob.
type legacyEntry struct {
	off  int
	next int
	// rule is the entry in the model; a jump's or a goto's chain is filled
	// in once every chain's first offset is known.
	rule fwRule
	// jump is the offset a jump or a goto enters, and -1 for any other
	// entry.
	jump int
	// errorName is the chain name of an ERROR target, which heads a user
	// chain, or "ERROR", which ends the table.
	errorName string
	// std is the standard target's verdict, for the policy of FORWARD.
	std   int32
	isStd bool
}

// parseLegacy converts the entries of the filter table into the model:
// FORWARD, a base chain whose policy is the verdict of the entry at its
// underflow, and every user chain. The entries of INPUT and OUTPUT are left
// out.
func parseLegacy(blob []byte, hooks legacyHooks) (map[string]*fwChain, error) {
	ne := binary.NativeEndian
	malformed := func(format string, args ...any) error {
		return fmt.Errorf("hostfw: legacy: %w: %s", ErrLegacyMalformed, fmt.Sprintf(format, args...))
	}

	var entries []legacyEntry
	byOffset := map[int]int{}
	for off := 0; off < len(blob); {
		if len(blob)-off < entrySize {
			return nil, malformed("entry at %d ends past the table", off)
		}
		e := blob[off:]
		targetOff := int(ne.Uint16(e[entryTargetOffset:]))
		next := int(ne.Uint16(e[entryNextOffset:]))
		if targetOff < entrySize || next < targetOff+targetHeader {
			return nil, malformed("entry at %d points outside it", off)
		}
		if next > len(e) {
			return nil, malformed("entry at %d ends past the table", off)
		}
		le, err := decodeEntry(e[:next], off, targetOff)
		if err != nil {
			return nil, malformed("%v", err)
		}
		byOffset[off] = len(entries)
		entries = append(entries, le)
		off += next
	}

	start, end := int(hooks.entry[hookForward]), int(hooks.underflow[hookForward])
	policyIndex, ok := byOffset[end]
	if _, startOK := byOffset[start]; !ok || !startOK || start > end {
		return nil, malformed("FORWARD at %d to %d holds no entry", start, end)
	}

	forward := &fwChain{Name: legacyForward, Base: true}
	switch p := entries[policyIndex]; {
	case p.isStd && p.std == stdDrop:
		forward.Policy = verdictDrop
	case p.isStd && p.std == stdAccept:
		forward.Policy = verdictAccept
	}
	chains := map[string]*fwChain{legacyForward: forward}

	// A user chain begins after an ERROR target that names it. Name the
	// chain each jump and goto enters: an offset that starts no user chain
	// is a chain that does not exist, which never matches.
	starts := map[int]string{}
	for i, le := range entries {
		if le.errorName != "" && le.errorName != "ERROR" && i+1 < len(entries) {
			starts[entries[i+1].off] = le.errorName
		}
	}
	for i := range entries {
		if exprs := entries[i].rule.Exprs; entries[i].jump >= 0 {
			exprs[len(exprs)-1].chain = starts[entries[i].jump]
		}
	}

	// A user chain holds the entries up to the next ERROR target, its last
	// one the RETURN that ends it.
	var current *fwChain
	for _, le := range entries {
		switch {
		case le.errorName != "":
			current = nil
			if name, ok := starts[le.next]; ok && name == le.errorName {
				current = &fwChain{Name: le.errorName}
				chains[le.errorName] = current
			}
		case le.off >= start && le.off < end:
			forward.Rules = append(forward.Rules, le.rule)
		case current != nil && !hooks.builtin(le.off):
			current.Rules = append(current.Rules, le.rule)
		}
	}
	return chains, nil
}

// decodeEntry decodes the entry e at off, whose target starts at
// targetOff, into the model.
//
// The rule never matches when it carries a condition the evaluator does
// not understand: a source or destination mask, a protocol, an invflags bit
// other than the two interface ones, a flags bit other than IPT_F_GOTO, or
// a match (a target_offset above 112). The interface conditions match when,
// for every byte, (name[i] ^ iface[i]) & mask[i] == 0, inverted by
// IPT_INV_VIA_IN and IPT_INV_VIA_OUT.
func decodeEntry(e []byte, off, targetOff int) (legacyEntry, error) {
	ne := binary.NativeEndian
	le := legacyEntry{off: off, next: off + len(e), jump: -1}
	target := e[targetOff:]
	name := unix.ByteSliceToString(target[targetName : targetName+targetNameLen])
	data := target[targetHeader:]

	if name == "ERROR" {
		if len(data) < errorNameLen {
			return le, fmt.Errorf("the ERROR target at %d ends past its entry", off)
		}
		le.errorName = unix.ByteSliceToString(data[:errorNameLen])
		return le, nil
	}

	var terminal fwExpr
	switch name {
	case "":
		if len(data) < 4 {
			return le, fmt.Errorf("the standard target at %d ends past its entry", off)
		}
		v := int32(ne.Uint32(data))
		le.std, le.isStd = v, true
		switch {
		case v == stdDrop:
			terminal = fwExpr{kind: exprVerdict, verdict: verdictDrop}
		case v == stdAccept:
			terminal = fwExpr{kind: exprVerdict, verdict: verdictAccept}
		case v == stdReturn:
			terminal = fwExpr{kind: exprVerdict, verdict: verdictReturn}
		case v >= 0 && int(v) == le.next:
			// A rule without -j falls through to the next entry.
			terminal = fwExpr{kind: exprVerdict, verdict: verdictContinue}
		case v >= 0:
			kind := verdictJump
			if e[entryFlags]&iptFGoto != 0 {
				kind = verdictGoto
			}
			le.jump = int(v)
			terminal = fwExpr{kind: exprVerdict, verdict: kind}
		default:
			terminal = fwExpr{kind: exprOther}
		}
	default:
		// The evaluator reads a target by its name, as it reads an xt
		// target of iptables-nft.
		terminal = fwExpr{kind: exprTarget, name: name}
	}

	invflags := e[entryInvflags]
	if ne.Uint32(e[entrySmsk:]) != 0 || ne.Uint32(e[entryDmsk:]) != 0 ||
		ne.Uint16(e[entryProto:]) != 0 ||
		invflags&^(iptInvViaIn|iptInvViaOut) != 0 ||
		e[entryFlags]&^iptFGoto != 0 ||
		targetOff > entrySize {
		le.rule = fwRule{Exprs: []fwExpr{{kind: exprOther}}}
		return le, nil
	}
	le.rule = fwRule{Exprs: []fwExpr{
		{kind: exprIface, key: metaIIFName, data: e[entryIniface : entryIniface+16], mask: e[entryIniMask : entryIniMask+16], neq: invflags&iptInvViaIn != 0},
		{kind: exprIface, key: metaOIFName, data: e[entryOutiface : entryOutiface+16], mask: e[entryOutMask : entryOutMask+16], neq: invflags&iptInvViaOut != 0},
		terminal,
	}}
	return le, nil
}
