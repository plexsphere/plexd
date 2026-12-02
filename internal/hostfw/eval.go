package hostfw

import (
	"bytes"
	"encoding/binary"
	"strings"
)

// This file is the evaluator: one small rule model, filled from nftables
// (nftables_linux.go) and from the legacy iptables filter table
// (legacy_linux.go), and the walk that decides whether a base chain drops
// one direction of a path. It is pure and built on every platform; the
// model mirrors the nftables expressions the guard reads, because
// github.com/google/nftables does not build outside Linux.
//
// DECISION: the guard recognizes rules that match on interfaces alone
// (#274). A rule holding any expression it does not understand never
// matches, so the walk only enters a chain, accepts or drops through a rule
// whose conditions certainly hold for the direction. Such a rule makes the
// guard add a redundant accept, or report a block the operator already
// handled with a rule the guard cannot read, and a drop behind such a
// condition goes unseen: the guard neither opens nor reports what it drops.

// verdict is what a rule or a chain does with a packet.
type verdict int

const (
	// verdictNone is no verdict: a rule without one lets the walk go on
	// with the next rule, and a base chain without a policy accepts.
	verdictNone verdict = iota
	verdictAccept
	verdictDrop
	verdictJump
	verdictGoto
	verdictReturn
	verdictContinue
	// verdictUnknown is evaluate's answer for a walk that nests deeper than
	// the kernel's jump stack. It counts as not blocked.
	verdictUnknown
)

// exprKind is the kind of an expression of the model.
type exprKind int

const (
	// exprOther is an expression the evaluator does not understand: the
	// rule that holds it never matches.
	exprOther exprKind = iota
	// exprMeta loads a meta key into a register.
	exprMeta
	// exprCmp compares a register with data, equal or not equal.
	exprCmp
	// exprCounter and exprLog add no condition.
	exprCounter
	exprLog
	// exprMatch is an xt match: comment adds no condition, any other
	// never matches.
	exprMatch
	// exprTarget is an xt target: REJECT drops, LOG and NFLOG continue, any
	// other never matches.
	exprTarget
	// exprReject drops.
	exprReject
	// exprVerdict is a native verdict.
	exprVerdict
	// exprIface is a legacy iptables interface condition: the interface
	// name compared under a mask, as ipt_entry carries it.
	exprIface
)

// metaKey is the meta key an exprMeta loads, or the interface an exprIface
// compares.
type metaKey int

const (
	metaOther metaKey = iota
	metaIIFName
	metaOIFName
	metaIIF
	metaOIF
	metaNFProto
)

// nfprotoIPv4 is NFPROTO_IPV4, the value of meta nfproto for the IPv4
// every path carries.
const nfprotoIPv4 = 2

// maxJumpDepth is NFT_JUMP_STACK_SIZE, the kernel's jump stack: a walk that
// nests deeper gives verdictUnknown.
const maxJumpDepth = 16

// dockerUserChain is the chain Docker leaves to its operator: an accept
// for a direction a chain walk dropped after entering it goes to its head.
const dockerUserChain = "DOCKER-USER"

// plexdCommentPrefix starts the comment of every accept the guard writes,
// "plexd forward <in> <out>". The walk skips the rules that carry it, so
// plexd's own accept never hides the block it opened.
const plexdCommentPrefix = "plexd forward "

// fwExpr is one expression of a rule.
type fwExpr struct {
	kind exprKind
	// key is the meta key of an exprMeta, and metaIIFName or metaOIFName
	// for an exprIface.
	key metaKey
	// reg is the register an exprMeta loads and an exprCmp compares.
	reg uint32
	// neq is cmp neq for an exprCmp, and the inversion flag for an
	// exprIface.
	neq bool
	// data is the operand of an exprCmp, and the 16-byte interface name of
	// an exprIface.
	data []byte
	// mask is the 16-byte mask of an exprIface.
	mask []byte
	// name is the xt extension of an exprMatch or an exprTarget.
	name string
	// verdict and chain are an exprVerdict's verdict and, for a jump or a
	// goto, the chain it enters.
	verdict verdict
	chain   string
}

// fwRule is one rule: its expressions in order and its comment.
type fwRule struct {
	Exprs   []fwExpr
	Comment string
}

// fwChain is one chain of a table. A base chain has a policy; the zero
// policy, verdictNone, reads as accept.
type fwChain struct {
	Name   string
	Base   bool
	Policy verdict
	Rules  []fwRule
}

// evaluate walks base, a base chain of the table whose chains are chains,
// for one direction: packets that arrive on in and leave through out. It
// returns verdictDrop, verdictAccept or verdictUnknown, and for a drop the
// chain an accept for the direction goes to: the first chain named
// DOCKER-USER the walk entered before the dropping verdict, otherwise base.
// ifindex holds the index of each interface by name; a name it lacks is an
// interface that does not exist.
//
// The walk follows the kernel's: the end of a regular chain returns to the
// rule after the jump into it, a goto returns to the frame below the one
// that jumped, the end of a base chain and a return in it apply its policy,
// and a jump to a chain that does not exist never matches. The walk skips
// plexd's own accepts, so the accept the guard wrote never hides the block
// it opened.
func evaluate(chains map[string]*fwChain, base *fwChain, in, out string, ifindex map[string]int) (verdict, string) {
	return walkChains(chains, base, in, out, ifindex, false)
}

// reached reports whether the kernel lets the direction pass base with
// plexd's own accepts in place: false when a rule the walk reaches before
// them drops it.
func reached(chains map[string]*fwChain, base *fwChain, in, out string, ifindex map[string]int) bool {
	v, _ := walkChains(chains, base, in, out, ifindex, true)
	return v != verdictDrop
}

// walkChains is evaluate, with plexd's own accepts taken as any other rule when
// plexdAccepts is set.
func walkChains(chains map[string]*fwChain, base *fwChain, in, out string, ifindex map[string]int, plexdAccepts bool) (verdict, string) {
	type frame struct {
		chain *fwChain
		next  int
		// level counts the jumps and gotos that led to the frame, as the
		// kernel's validation of a ruleset does.
		level int
	}
	e := direction{in: in, out: out, ifindex: ifindex}
	stack := []frame{{chain: base}}
	enteredDockerUser := false
	drop := func() (verdict, string) {
		if enteredDockerUser {
			return verdictDrop, dockerUserChain
		}
		return verdictDrop, base.Name
	}
	policy := func() (verdict, string) {
		if base.Policy == verdictDrop {
			return drop()
		}
		return verdictAccept, ""
	}
	for {
		top := &stack[len(stack)-1]
		if top.next >= len(top.chain.Rules) {
			if len(stack) == 1 {
				return policy()
			}
			stack = stack[:len(stack)-1]
			continue
		}
		rule := top.chain.Rules[top.next]
		top.next++
		if !plexdAccepts && strings.HasPrefix(rule.Comment, plexdCommentPrefix) {
			continue
		}
		v, target, ok := e.match(rule)
		if !ok {
			continue
		}
		switch v {
		case verdictAccept:
			return verdictAccept, ""
		case verdictDrop:
			return drop()
		case verdictReturn:
			if len(stack) == 1 {
				return policy()
			}
			stack = stack[:len(stack)-1]
		case verdictJump, verdictGoto:
			c, found := chains[target]
			if !found || c.Base {
				// A jump to a chain that does not exist never matches; the
				// kernel refuses a jump to a base chain.
				continue
			}
			level := top.level + 1
			if level > maxJumpDepth {
				return verdictUnknown, ""
			}
			if c.Name == dockerUserChain {
				enteredDockerUser = true
			}
			next := frame{chain: c, level: level}
			if v == verdictGoto {
				*top = next
			} else {
				stack = append(stack, next)
			}
		}
	}
}

// direction is the direction a walk evaluates conditions for.
type direction struct {
	in, out string
	ifindex map[string]int
}

// match reports whether every expression of rule before its first terminal
// one is a condition the evaluator understands and that holds for d, and
// returns the rule's verdict and, for a jump or a goto, its chain. A rule
// that matches without a verdict returns verdictNone.
func (d direction) match(rule fwRule) (verdict, string, bool) {
	loaded := map[uint32]metaKey{}
	for _, x := range rule.Exprs {
		switch x.kind {
		case exprMeta:
			if x.key == metaOther {
				return verdictNone, "", false
			}
			loaded[x.reg] = x.key
		case exprCmp:
			key, ok := loaded[x.reg]
			if !ok || !d.holds(key, x.data, x.neq) {
				return verdictNone, "", false
			}
		case exprIface:
			if !d.ifaceHolds(x) {
				return verdictNone, "", false
			}
		case exprCounter, exprLog:
		case exprMatch:
			if x.name != "comment" {
				return verdictNone, "", false
			}
		case exprTarget:
			switch x.name {
			case "REJECT":
				return verdictDrop, "", true
			case "LOG", "NFLOG":
			default:
				return verdictNone, "", false
			}
		case exprReject:
			return verdictDrop, "", true
		case exprVerdict:
			return x.verdict, x.chain, true
		default:
			return verdictNone, "", false
		}
	}
	return verdictNone, "", true
}

// holds reports whether the meta key compared with data holds for d, or
// does not hold when neq is set. An interface index condition for an
// interface that does not exist, and an operand of the wrong size, are
// false either way.
func (d direction) holds(key metaKey, data []byte, neq bool) bool {
	var eq bool
	switch key {
	case metaIIFName:
		eq = nameMatches(data, d.in)
	case metaOIFName:
		eq = nameMatches(data, d.out)
	case metaIIF, metaOIF:
		name := d.in
		if key == metaOIF {
			name = d.out
		}
		index, ok := d.ifindex[name]
		if !ok || len(data) != 4 {
			return false
		}
		eq = binary.NativeEndian.Uint32(data) == uint32(index)
	case metaNFProto:
		if len(data) != 1 {
			return false
		}
		eq = data[0] == nfprotoIPv4
	default:
		return false
	}
	return eq != neq
}

// nameMatches compares the operand of an interface name condition with
// name. Data that holds a NUL compares exactly: without its trailing NULs it
// equals name, which never holds a NUL. iptables-nft sends the name and one
// NUL, and nft pads it to 16 bytes. Data without a NUL is a prefix, as
// "eth+" and "eth*" are.
func nameMatches(data []byte, name string) bool {
	if bytes.IndexByte(data, 0) < 0 {
		return strings.HasPrefix(name, string(data))
	}
	return string(bytes.TrimRight(data, "\x00")) == name
}

// ifaceHolds reports whether a legacy interface condition holds for d:
// for every byte, (name[i] ^ iface[i]) & mask[i] == 0, with the name
// NUL-padded to 16 bytes, inverted when neq is set.
func (d direction) ifaceHolds(x fwExpr) bool {
	if len(x.data) != 16 || len(x.mask) != 16 {
		return false
	}
	name := d.in
	if x.key == metaOIFName {
		name = d.out
	}
	var padded [16]byte
	copy(padded[:], name)
	eq := true
	for i := range padded {
		if (padded[i]^x.data[i])&x.mask[i] != 0 {
			eq = false
			break
		}
	}
	return eq != x.neq
}
