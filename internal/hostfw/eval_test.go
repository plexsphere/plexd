package hostfw

import (
	"encoding/binary"
	"fmt"
	"slices"
	"testing"
)

// The evaluator tests build the rule model directly, so they run on every
// platform: github.com/google/nftables, which fills the model on a host,
// builds only on Linux. Every expression builder returns a slice, so
// ruleOf joins a condition of two expressions and a single verdict alike.

// xMetaCmp is a condition as nft and iptables-nft write one: a meta load
// of key into register 1, then a cmp of register 1 with data, eq or, with
// neq set, neq.
func xMetaCmp(key metaKey, neq bool, data []byte) []fwExpr {
	return []fwExpr{
		{kind: exprMeta, key: key, reg: 1},
		{kind: exprCmp, reg: 1, neq: neq, data: data},
	}
}

// xIIFName and xOIFName are the conditions iptables-nft writes for -i and
// -o: the name and one NUL.
func xIIFName(name string) []fwExpr { return xMetaCmp(metaIIFName, false, nameNUL(name)) }
func xOIFName(name string) []fwExpr { return xMetaCmp(metaOIFName, false, nameNUL(name)) }

// xNotIIFName and xNotOIFName are the conditions iptables-nft writes for
// ! -i and ! -o.
func xNotIIFName(name string) []fwExpr { return xMetaCmp(metaIIFName, true, nameNUL(name)) }
func xNotOIFName(name string) []fwExpr { return xMetaCmp(metaOIFName, true, nameNUL(name)) }

// xIIFName16 and xOIFName16 are the conditions nft writes for iifname and
// oifname: the name NUL-padded to 16 bytes.
func xIIFName16(name string) []fwExpr { return xMetaCmp(metaIIFName, false, namePadded(name)) }
func xOIFName16(name string) []fwExpr { return xMetaCmp(metaOIFName, false, namePadded(name)) }

// nameNUL is an interface name and one NUL: 7 bytes for plexd0.
func nameNUL(name string) []byte { return append([]byte(name), 0) }

// namePadded is an interface name NUL-padded to IFNAMSIZ, 16 bytes.
func namePadded(name string) []byte {
	data := make([]byte, 16)
	copy(data, name)
	return data
}

// index4 is an interface index as meta iif and oif compare it: 4 bytes in
// native byte order.
func index4(index uint32) []byte { return binary.NativeEndian.AppendUint32(nil, index) }

// The expressions that stand alone: statements, xt extensions by name and
// verdicts.
func xCounter() []fwExpr           { return []fwExpr{{kind: exprCounter}} }
func xLog() []fwExpr               { return []fwExpr{{kind: exprLog}} }
func xMatch(name string) []fwExpr  { return []fwExpr{{kind: exprMatch, name: name}} }
func xTarget(name string) []fwExpr { return []fwExpr{{kind: exprTarget, name: name}} }
func xReject() []fwExpr            { return []fwExpr{{kind: exprReject}} }
func xAccept() []fwExpr            { return xVerdict(verdictAccept, "") }
func xDrop() []fwExpr              { return xVerdict(verdictDrop, "") }
func xReturn() []fwExpr            { return xVerdict(verdictReturn, "") }
func xContinue() []fwExpr          { return xVerdict(verdictContinue, "") }
func xJump(chain string) []fwExpr  { return xVerdict(verdictJump, chain) }
func xGoto(chain string) []fwExpr  { return xVerdict(verdictGoto, chain) }

// xVerdict is a native verdict, and chain the chain a jump or a goto
// enters.
func xVerdict(v verdict, chain string) []fwExpr {
	return []fwExpr{{kind: exprVerdict, verdict: v, chain: chain}}
}

// xOther is an expression the evaluator does not understand. convertExpr
// turns payload, ct, lookup, bitwise, range, limit and every other
// expression it does not know into exprOther, so one xOther stands for
// any of them; the cases name the one they stand for.
func xOther() []fwExpr { return []fwExpr{{kind: exprOther}} }

// ruleOf joins parts into one rule.
func ruleOf(parts ...[]fwExpr) fwRule { return fwRule{Exprs: slices.Concat(parts...)} }

// commented is r with its user data comment set to comment.
func commented(comment string, r fwRule) fwRule {
	r.Comment = comment
	return r
}

// baseChain is a base chain on the forward hook with policy, and
// regularChain a chain that only a jump or a goto enters.
func baseChain(name string, policy verdict, rules ...fwRule) *fwChain {
	return &fwChain{Name: name, Base: true, Policy: policy, Rules: rules}
}

func regularChain(name string, rules ...fwRule) *fwChain {
	return &fwChain{Name: name, Rules: rules}
}

// walk evaluates a table that holds chains, from its first chain, the base
// chain, for the direction in to out. An empty in or out is plexd0, so a
// case walks an Area's transit unless it names other interfaces.
func walk(t *testing.T, chains []*fwChain, in, out string, ifindex map[string]int) (verdict, string) {
	t.Helper()
	table := make(map[string]*fwChain, len(chains))
	for _, c := range chains {
		if _, dup := table[c.Name]; dup {
			t.Fatalf("the fixture holds two chains named %s", c.Name)
		}
		table[c.Name] = c
	}
	if in == "" {
		in = "plexd0"
	}
	if out == "" {
		out = "plexd0"
	}
	return evaluate(table, chains[0], in, out, ifindex)
}

// verdictName names a verdict in a failure.
func verdictName(v verdict) string {
	switch v {
	case verdictNone:
		return "none"
	case verdictAccept:
		return "accept"
	case verdictDrop:
		return "drop"
	case verdictJump:
		return "jump"
	case verdictGoto:
		return "goto"
	case verdictReturn:
		return "return"
	case verdictContinue:
		return "continue"
	case verdictUnknown:
		return "unknown"
	}
	return fmt.Sprintf("verdict(%d)", int(v))
}

// evalCase is one walk and its outcome: the verdict, and for a drop the
// chain an accept goes to.
type evalCase struct {
	name    string
	chains  []*fwChain
	in, out string
	ifindex map[string]int
	want    verdict
	target  string
}

// runEvalCases walks each case in a subtest of its own.
func runEvalCases(t *testing.T, cases []evalCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, target := walk(t, tc.chains, tc.in, tc.out, tc.ifindex)
			if got != tc.want || target != tc.target {
				t.Errorf("got %s %q, want %s %q", verdictName(got), target, verdictName(tc.want), tc.target)
			}
		})
	}
}

// dockerChains is the ip filter table in the shape Docker writes through
// iptables-nft for its default bridge docker0, with user as the rules of
// DOCKER-USER, the chain Docker leaves to its operator. iptables-nft puts a
// counter before every verdict, and the related,established accept keeps
// its xt conntrack match.
func dockerChains(user ...fwRule) []*fwChain {
	return []*fwChain{
		baseChain("FORWARD", verdictDrop,
			ruleOf(xCounter(), xJump("DOCKER-USER")),
			ruleOf(xCounter(), xJump("DOCKER-FORWARD")),
		),
		regularChain("DOCKER-USER", user...),
		regularChain("DOCKER-FORWARD",
			ruleOf(xCounter(), xJump("DOCKER-ISOLATION-STAGE-1")),
			ruleOf(xOIFName("docker0"), xMatch("conntrack"), xCounter(), xAccept()),
			ruleOf(xOIFName("docker0"), xCounter(), xJump("DOCKER")),
			ruleOf(xIIFName("docker0"), xNotOIFName("docker0"), xCounter(), xAccept()),
			ruleOf(xIIFName("docker0"), xOIFName("docker0"), xCounter(), xAccept()),
		),
		regularChain("DOCKER",
			ruleOf(xNotIIFName("docker0"), xOIFName("docker0"), xCounter(), xDrop()),
		),
		regularChain("DOCKER-ISOLATION-STAGE-1",
			ruleOf(xIIFName("docker0"), xNotOIFName("docker0"), xCounter(), xJump("DOCKER-ISOLATION-STAGE-2")),
		),
		regularChain("DOCKER-ISOLATION-STAGE-2",
			ruleOf(xOIFName("docker0"), xCounter(), xDrop()),
		),
	}
}

// firewalldChains is the forward base chain of firewalld's inet firewalld
// table in its shape: policy accept, the conntrack accepts, a loopback
// accept, a drop of invalid packets, the dispatch into the zones and a
// condition-free reject as its tail. nft writes its names padded.
func firewalldChains() []*fwChain {
	return []*fwChain{
		baseChain("filter_FORWARD", verdictAccept,
			ruleOf(xOther(), xAccept()), // ct state established,related accept
			ruleOf(xOther(), xAccept()), // ct status dnat accept
			ruleOf(xIIFName16("lo"), xAccept()),
			ruleOf(xOther(), xDrop()), // ct state invalid drop
			ruleOf(xJump("filter_FORWARD_POLICIES")),
			ruleOf(xReject()),
		),
		regularChain("filter_FORWARD_POLICIES",
			ruleOf(xIIFName16("eth0"), xOIFName16("eth0"), xJump("filter_FWD_public")),
		),
		regularChain("filter_FWD_public"),
	}
}

func TestEvaluate_EmptyBaseChainAppliesItsPolicy(t *testing.T) {
	runEvalCases(t, []evalCase{
		{
			name:   "policy drop",
			chains: []*fwChain{baseChain("FORWARD", verdictDrop)},
			want:   verdictDrop,
			target: "FORWARD",
		},
		{
			name:   "policy accept",
			chains: []*fwChain{baseChain("FORWARD", verdictAccept)},
			want:   verdictAccept,
		},
		{
			name:   "no policy reads as accept",
			chains: []*fwChain{baseChain("FORWARD", verdictNone)},
			want:   verdictAccept,
		},
	})
}

func TestEvaluate_DockerChainSet(t *testing.T) {
	runEvalCases(t, []evalCase{
		{
			name:   "an empty DOCKER-USER leaves plexd0 to plexd0 to the policy drop",
			chains: dockerChains(),
			want:   verdictDrop,
			target: "DOCKER-USER",
		},
		{
			name: "an operator's accept in the name and NUL encoding",
			chains: dockerChains(
				ruleOf(xIIFName("plexd0"), xOIFName("plexd0"), xCounter(), xAccept()),
			),
			want: verdictAccept,
		},
		{
			name: "an operator's accept in the 16-byte encoding",
			chains: dockerChains(
				ruleOf(xIIFName16("plexd0"), xOIFName16("plexd0"), xAccept()),
			),
			want: verdictAccept,
		},
		{
			// Many Docker releases end DOCKER-USER in a return.
			name:   "a DOCKER-USER that ends in a return",
			chains: dockerChains(ruleOf(xCounter(), xReturn())),
			want:   verdictDrop,
			target: "DOCKER-USER",
		},
		{
			name: "an accept for another direction",
			chains: dockerChains(
				ruleOf(xIIFName("plexd0"), xOIFName("eth0"), xCounter(), xAccept()),
			),
			want:   verdictDrop,
			target: "DOCKER-USER",
		},
		{
			// The walk enters both isolation stages and returns from them
			// before DOCKER-FORWARD accepts the bridge's outbound traffic.
			name:   "docker0 to eth0 is Docker's own accept",
			chains: dockerChains(),
			in:     "docker0",
			out:    "eth0",
			want:   verdictAccept,
		},
		{
			// The conntrack accept never matches, and the drop in DOCKER
			// comes after the walk entered DOCKER-USER, so the accept goes
			// to DOCKER-USER, which runs first.
			name:   "eth0 to docker0 is dropped in DOCKER",
			chains: dockerChains(),
			in:     "eth0",
			out:    "docker0",
			want:   verdictDrop,
			target: "DOCKER-USER",
		},
	})
}

func TestEvaluate_Conditions(t *testing.T) {
	cases := []struct {
		name    string
		cond    []fwExpr
		in, out string
		ifindex map[string]int
		holds   bool
	}{
		{name: "iifname, name and NUL", cond: xIIFName("plexd0"), holds: true},
		{name: "iifname, 16 bytes", cond: xIIFName16("plexd0"), holds: true},
		{name: "iifname of another interface", cond: xIIFName("plexd1")},
		{name: "iifname of a prefix with a NUL compares exactly", cond: xIIFName("plexd")},
		{name: "iifname of a longer name", cond: xIIFName("plexd01")},
		{
			name: "iifname with a byte after the NUL",
			cond: xMetaCmp(metaIIFName, false, []byte("plexd0\x00x")),
		},
		{
			name:  "a NUL-free plexd prefix matches plexd0",
			cond:  xMetaCmp(metaIIFName, false, []byte("plexd")),
			holds: true,
		},
		{
			name:  "a NUL-free whole name is its own prefix",
			cond:  xMetaCmp(metaIIFName, false, []byte("plexd0")),
			holds: true,
		},
		{name: "a NUL-free prefix of another interface", cond: xMetaCmp(metaIIFName, false, []byte("eth"))},
		{name: "oifname compares the out interface", cond: xOIFName("eth0"), out: "eth0", holds: true},
		{name: "oifname does not compare the in interface", cond: xOIFName("plexd0"), out: "eth0"},
		{name: "neq inverts an iifname that holds", cond: xNotIIFName("plexd0")},
		{name: "neq inverts an iifname that does not hold", cond: xNotIIFName("eth0"), holds: true},
		{name: "neq inverts a prefix", cond: xMetaCmp(metaIIFName, true, []byte("plexd"))},
		{
			name:    "iif, the interface's index",
			cond:    xMetaCmp(metaIIF, false, index4(7)),
			ifindex: map[string]int{"plexd0": 7},
			holds:   true,
		},
		{
			name:    "iif, another interface's index",
			cond:    xMetaCmp(metaIIF, false, index4(8)),
			ifindex: map[string]int{"plexd0": 7, "eth0": 8},
		},
		{
			name:    "neq inverts an iif",
			cond:    xMetaCmp(metaIIF, true, index4(8)),
			ifindex: map[string]int{"plexd0": 7},
			holds:   true,
		},
		{
			name:    "iif does not compare the out interface's index",
			cond:    xMetaCmp(metaIIF, false, index4(2)),
			out:     "eth0",
			ifindex: map[string]int{"plexd0": 7, "eth0": 2},
		},
		{
			name:    "oif compares the out interface's index",
			cond:    xMetaCmp(metaOIF, false, index4(2)),
			out:     "eth0",
			ifindex: map[string]int{"plexd0": 7, "eth0": 2},
			holds:   true,
		},
		{
			name:    "iif of an interface that does not exist",
			cond:    xMetaCmp(metaIIF, false, index4(7)),
			ifindex: map[string]int{"eth0": 7},
		},
		{
			name:    "neq iif of an interface that does not exist",
			cond:    xMetaCmp(metaIIF, true, index4(7)),
			ifindex: map[string]int{"eth0": 7},
		},
		{
			name:    "iif with 2 bytes",
			cond:    xMetaCmp(metaIIF, false, []byte{7, 0}),
			ifindex: map[string]int{"plexd0": 7},
		},
		{name: "meta nfproto ipv4", cond: xMetaCmp(metaNFProto, false, []byte{2}), holds: true},
		{name: "meta nfproto ipv6", cond: xMetaCmp(metaNFProto, false, []byte{10})},
		{name: "neq meta nfproto ipv6", cond: xMetaCmp(metaNFProto, true, []byte{10}), holds: true},
		{name: "meta nfproto with 2 bytes", cond: xMetaCmp(metaNFProto, false, []byte{2, 0})},
		{
			name: "a meta key the evaluator does not know, such as mark",
			cond: xMetaCmp(metaOther, false, index4(1)),
		},
		{
			// The load alone makes the rule unreadable, even when no cmp
			// reads its register.
			name: "a meta key the evaluator does not know, loaded and never compared",
			cond: slices.Concat(
				[]fwExpr{{kind: exprMeta, key: metaOther, reg: 2}},
				xIIFName("plexd0"),
			),
		},
		{
			name:  "two conditions that hold",
			cond:  slices.Concat(xIIFName("plexd0"), xOIFName("eth0")),
			out:   "eth0",
			holds: true,
		},
		{
			name: "the second condition does not hold",
			cond: slices.Concat(xIIFName("plexd0"), xOIFName("eth0")),
		},
		{
			name: "a cmp on a register no meta loaded",
			cond: []fwExpr{
				{kind: exprMeta, key: metaIIFName, reg: 1},
				{kind: exprCmp, reg: 2, data: nameNUL("plexd0")},
			},
		},
		{
			name: "a cmp without a meta",
			cond: []fwExpr{{kind: exprCmp, reg: 1, data: nameNUL("plexd0")}},
		},
		{
			// The second load replaces the first, so the cmp compares the
			// out interface.
			name: "a later meta into the same register",
			cond: []fwExpr{
				{kind: exprMeta, key: metaIIFName, reg: 1},
				{kind: exprMeta, key: metaOIFName, reg: 1},
				{kind: exprCmp, reg: 1, data: nameNUL("eth0")},
			},
			out:   "eth0",
			holds: true,
		},
		{name: "counter and log add no condition", cond: slices.Concat(xIIFName("plexd0"), xCounter(), xLog()), holds: true},
		{name: "a comment match adds no condition", cond: slices.Concat(xMatch("comment"), xIIFName("plexd0")), holds: true},
		{name: "no condition", holds: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chains := []*fwChain{
				baseChain("FORWARD", verdictDrop, ruleOf(tc.cond, xAccept())),
			}
			got, target := walk(t, chains, tc.in, tc.out, tc.ifindex)
			want, wantTarget := verdictDrop, "FORWARD"
			if tc.holds {
				want, wantTarget = verdictAccept, ""
			}
			if got != want || target != wantTarget {
				t.Errorf("got %s %q, want %s %q", verdictName(got), target, verdictName(want), wantTarget)
			}
		})
	}
}

func TestEvaluate_ExpressionsItCannotReadNeverMatch(t *testing.T) {
	// Each rule would accept plexd0 to plexd0 without the expression the
	// case names, and FORWARD drops what no rule accepts.
	acceptWith := func(x []fwExpr) []*fwChain {
		return []*fwChain{
			baseChain("FORWARD", verdictDrop,
				ruleOf(xIIFName("plexd0"), x, xOIFName("plexd0"), xCounter(), xAccept()),
			),
		}
	}
	blocked := func(name string, x []fwExpr) evalCase {
		return evalCase{name: name, chains: acceptWith(x), want: verdictDrop, target: "FORWARD"}
	}
	runEvalCases(t, []evalCase{
		{name: "the rule without one", chains: acceptWith(nil), want: verdictAccept},
		blocked("ct state established", xOther()),
		blocked("payload ip saddr 10.0.0.0/8", xOther()),
		blocked("lookup ip daddr @allowed", xOther()),
		blocked("limit rate 10/second", xOther()),
		blocked("xt match conntrack", xMatch("conntrack")),
		blocked("xt match mark", xMatch("mark")),
		{
			name: "ct state established as the first expression",
			chains: []*fwChain{
				baseChain("FORWARD", verdictDrop,
					ruleOf(xOther(), xIIFName("plexd0"), xOIFName("plexd0"), xAccept()),
				),
			},
			want:   verdictDrop,
			target: "FORWARD",
		},
		{
			// An unreadable condition in front of a drop does not block
			// either.
			name: "ct state invalid drop",
			chains: []*fwChain{
				baseChain("FORWARD", verdictAccept, ruleOf(xOther(), xDrop())),
			},
			want: verdictAccept,
		},
	})
}

func TestEvaluate_RejectDropsAndLogContinues(t *testing.T) {
	// plexdAccept follows a rule that must let the walk go on.
	plexdAccept := ruleOf(xIIFName("plexd0"), xOIFName("plexd0"), xCounter(), xAccept())
	runEvalCases(t, []evalCase{
		{
			name:   "firewalld's condition-free reject",
			chains: firewalldChains(),
			want:   verdictDrop,
			target: "filter_FORWARD",
		},
		{
			name:   "firewalld accepts its own loopback",
			chains: firewalldChains(),
			in:     "lo",
			want:   verdictAccept,
		},
		{
			name: "an xt REJECT target",
			chains: []*fwChain{
				baseChain("FORWARD", verdictAccept, ruleOf(xCounter(), xTarget("REJECT"))),
			},
			want:   verdictDrop,
			target: "FORWARD",
		},
		{
			name: "a reject behind a condition that does not hold",
			chains: []*fwChain{
				baseChain("FORWARD", verdictAccept, ruleOf(xIIFName("eth0"), xReject())),
			},
			want: verdictAccept,
		},
		{
			name: "an xt LOG target continues",
			chains: []*fwChain{
				baseChain("FORWARD", verdictDrop, ruleOf(xCounter(), xTarget("LOG")), plexdAccept),
			},
			want: verdictAccept,
		},
		{
			name: "an xt NFLOG target continues",
			chains: []*fwChain{
				baseChain("FORWARD", verdictDrop, ruleOf(xCounter(), xTarget("NFLOG")), plexdAccept),
			},
			want: verdictAccept,
		},
		{
			name: "a native log continues",
			chains: []*fwChain{
				baseChain("FORWARD", verdictDrop, ruleOf(xLog()), plexdAccept),
			},
			want: verdictAccept,
		},
		{
			// iptables-nft ends a rule with its target, so only a verdict
			// after it tells a target that adds no condition from one that
			// never matches.
			name: "an xt LOG target adds no condition to its rule",
			chains: []*fwChain{
				baseChain("FORWARD", verdictDrop, ruleOf(xTarget("LOG"), xAccept())),
			},
			want: verdictAccept,
		},
		{
			name: "another xt target never matches",
			chains: []*fwChain{
				baseChain("FORWARD", verdictDrop, ruleOf(xTarget("MARK"), xAccept())),
			},
			want:   verdictDrop,
			target: "FORWARD",
		},
	})
}

func TestEvaluate_Walk(t *testing.T) {
	runEvalCases(t, []evalCase{
		{
			name: "the end of a regular chain returns to the rule after the jump",
			chains: []*fwChain{
				baseChain("FORWARD", verdictDrop, ruleOf(xJump("A")), ruleOf(xAccept())),
				regularChain("A", ruleOf(xIIFName("eth0"), xDrop())),
			},
			want: verdictAccept,
		},
		{
			// B's end returns to FORWARD, past A's accept.
			name: "goto returns past its caller",
			chains: []*fwChain{
				baseChain("FORWARD", verdictAccept, ruleOf(xJump("A")), ruleOf(xDrop())),
				regularChain("A", ruleOf(xGoto("B")), ruleOf(xAccept())),
				regularChain("B"),
			},
			want:   verdictDrop,
			target: "FORWARD",
		},
		{
			name: "a jump in its place returns to its caller",
			chains: []*fwChain{
				baseChain("FORWARD", verdictAccept, ruleOf(xJump("A")), ruleOf(xDrop())),
				regularChain("A", ruleOf(xJump("B")), ruleOf(xAccept())),
				regularChain("B"),
			},
			want: verdictAccept,
		},
		{
			name: "a goto from the base chain ends in its policy drop",
			chains: []*fwChain{
				baseChain("FORWARD", verdictDrop, ruleOf(xGoto("A")), ruleOf(xAccept())),
				regularChain("A"),
			},
			want:   verdictDrop,
			target: "FORWARD",
		},
		{
			name: "a goto from the base chain ends in its policy accept",
			chains: []*fwChain{
				baseChain("FORWARD", verdictAccept, ruleOf(xGoto("A")), ruleOf(xDrop())),
				regularChain("A"),
			},
			want: verdictAccept,
		},
		{
			name: "return in the base chain applies its policy drop",
			chains: []*fwChain{
				baseChain("FORWARD", verdictDrop, ruleOf(xReturn()), ruleOf(xAccept())),
			},
			want:   verdictDrop,
			target: "FORWARD",
		},
		{
			name: "return in the base chain applies its policy accept",
			chains: []*fwChain{
				baseChain("FORWARD", verdictAccept, ruleOf(xReturn()), ruleOf(xDrop())),
			},
			want: verdictAccept,
		},
		{
			name: "return in the base chain without a policy accepts",
			chains: []*fwChain{
				baseChain("FORWARD", verdictNone, ruleOf(xReturn()), ruleOf(xDrop())),
			},
			want: verdictAccept,
		},
		{
			name: "return in a regular chain goes back to its caller",
			chains: []*fwChain{
				baseChain("FORWARD", verdictDrop, ruleOf(xJump("A")), ruleOf(xAccept())),
				regularChain("A", ruleOf(xReturn()), ruleOf(xDrop())),
			},
			want: verdictAccept,
		},
		{
			name: "a return behind a condition that does not hold",
			chains: []*fwChain{
				baseChain("FORWARD", verdictAccept, ruleOf(xJump("A"))),
				regularChain("A", ruleOf(xIIFName("eth0"), xReturn()), ruleOf(xDrop())),
			},
			want:   verdictDrop,
			target: "FORWARD",
		},
		{
			name: "continue goes on with the next rule",
			chains: []*fwChain{
				baseChain("FORWARD", verdictAccept, ruleOf(xIIFName("plexd0"), xContinue()), ruleOf(xDrop())),
			},
			want:   verdictDrop,
			target: "FORWARD",
		},
		{
			name: "a rule without a verdict goes on with the next rule",
			chains: []*fwChain{
				baseChain("FORWARD", verdictAccept, ruleOf(xIIFName("plexd0"), xCounter()), ruleOf(xDrop())),
			},
			want:   verdictDrop,
			target: "FORWARD",
		},
		{
			// The walk never enters the missing DOCKER-USER, so it is not
			// the target.
			name: "a jump to a missing chain never matches",
			chains: []*fwChain{
				baseChain("FORWARD", verdictDrop, ruleOf(xCounter(), xJump("DOCKER-USER"))),
			},
			want:   verdictDrop,
			target: "FORWARD",
		},
		{
			// A goto into an empty chain would return to FORWARD past A's
			// drop.
			name: "a goto to a missing chain never matches",
			chains: []*fwChain{
				baseChain("FORWARD", verdictAccept, ruleOf(xJump("A"))),
				regularChain("A", ruleOf(xGoto("MISSING")), ruleOf(xDrop())),
			},
			want:   verdictDrop,
			target: "FORWARD",
		},
		{
			name: "a jump to a base chain never matches",
			chains: []*fwChain{
				baseChain("FORWARD", verdictAccept, ruleOf(xJump("INPUT"))),
				baseChain("INPUT", verdictDrop, ruleOf(xDrop())),
			},
			want: verdictAccept,
		},
		{
			name: "a DOCKER-USER behind a condition that does not hold is not the target",
			chains: []*fwChain{
				baseChain("FORWARD", verdictDrop, ruleOf(xIIFName("eth0"), xJump("DOCKER-USER"))),
				regularChain("DOCKER-USER"),
			},
			want:   verdictDrop,
			target: "FORWARD",
		},
		{
			name: "a drop inside DOCKER-USER",
			chains: []*fwChain{
				baseChain("FORWARD", verdictAccept, ruleOf(xJump("DOCKER-USER"))),
				regularChain("DOCKER-USER", ruleOf(xIIFName("plexd0"), xDrop())),
			},
			want:   verdictDrop,
			target: "DOCKER-USER",
		},
		{
			name: "a DOCKER-USER entered by goto",
			chains: []*fwChain{
				baseChain("FORWARD", verdictDrop, ruleOf(xGoto("DOCKER-USER"))),
				regularChain("DOCKER-USER"),
			},
			want:   verdictDrop,
			target: "DOCKER-USER",
		},
	})
}

// nestedChains is FORWARD, policy accept, and the regular chains N1 to
// Ndepth: FORWARD enters N1 and each chain the next with how, a jump or a
// goto, and Ndepth drops. The drop sits at nesting level depth, so a walk
// that reaches it gives drop.
func nestedChains(depth int, how verdict) []*fwChain {
	chains := []*fwChain{baseChain("FORWARD", verdictAccept, ruleOf(xVerdict(how, "N1")))}
	for i := 1; i < depth; i++ {
		chains = append(chains, regularChain(fmt.Sprintf("N%d", i), ruleOf(xVerdict(how, fmt.Sprintf("N%d", i+1)))))
	}
	return append(chains, regularChain(fmt.Sprintf("N%d", depth), ruleOf(xDrop())))
}

func TestEvaluate_JumpDepth(t *testing.T) {
	// twice walks FORWARD into a nest 16 deep whose end returns, twice,
	// and then drops: the depth counts nesting, not the jumps taken.
	twice := nestedChains(maxJumpDepth, verdictJump)
	twice[len(twice)-1].Rules = []fwRule{ruleOf(xReturn())}
	twice[0].Rules = append(twice[0].Rules, ruleOf(xJump("N1")), ruleOf(xDrop()))

	runEvalCases(t, []evalCase{
		{
			name:   "16 nested jumps resolve",
			chains: nestedChains(maxJumpDepth, verdictJump),
			want:   verdictDrop,
			target: "FORWARD",
		},
		{
			name:   "17 nested jumps give unknown",
			chains: nestedChains(maxJumpDepth+1, verdictJump),
			want:   verdictUnknown,
		},
		{
			name:   "16 nested gotos resolve",
			chains: nestedChains(maxJumpDepth, verdictGoto),
			want:   verdictDrop,
			target: "FORWARD",
		},
		{
			name:   "17 nested gotos give unknown",
			chains: nestedChains(maxJumpDepth+1, verdictGoto),
			want:   verdictUnknown,
		},
		{
			name:   "two walks 16 deep in a row resolve",
			chains: twice,
			want:   verdictDrop,
			target: "FORWARD",
		},
		{
			name: "a jump loop ends at the depth bound",
			chains: []*fwChain{
				baseChain("FORWARD", verdictDrop, ruleOf(xJump("L"))),
				regularChain("L", ruleOf(xJump("L"))),
			},
			want: verdictUnknown,
		},
		{
			name: "a goto loop ends at the depth bound",
			chains: []*fwChain{
				baseChain("FORWARD", verdictDrop, ruleOf(xGoto("L"))),
				regularChain("L", ruleOf(xGoto("L"))),
			},
			want: verdictUnknown,
		},
	})
}

func TestEvaluate_SkipsPlexdAccepts(t *testing.T) {
	accept := ruleOf(xIIFName("plexd0"), xOIFName("plexd0"), xCounter(), xAccept())
	runEvalCases(t, []evalCase{
		{
			name:   "plexd's accept in DOCKER-USER",
			chains: dockerChains(commented("plexd forward plexd0 plexd0", accept)),
			want:   verdictDrop,
			target: "DOCKER-USER",
		},
		{
			name: "plexd's accept at the head of the base chain",
			chains: []*fwChain{
				baseChain("FORWARD", verdictDrop, commented("plexd forward plexd0 plexd0", accept)),
			},
			want:   verdictDrop,
			target: "FORWARD",
		},
		{
			name: "a rule with plexd's comment is skipped whatever its verdict",
			chains: []*fwChain{
				baseChain("FORWARD", verdictAccept, commented("plexd forward plexd0 eth0", ruleOf(xDrop()))),
			},
			want: verdictAccept,
		},
		{
			name:   "an accept commented plexd forwarding is not plexd's",
			chains: dockerChains(commented("plexd forwarding", accept)),
			want:   verdictAccept,
		},
		{
			name:   "an operator's comment",
			chains: dockerChains(commented("allow the plexd mesh", accept)),
			want:   verdictAccept,
		},
	})
}

// reached walks with plexd's own accepts in place, as the kernel does: the
// guard asks it whether an accept it keeps still opens its direction.
func TestEvaluate_ReachedCountsPlexdAccepts(t *testing.T) {
	accept := commented("plexd forward plexd0 plexd0", ruleOf(xIIFName("plexd0"), xOIFName("plexd0"), xCounter(), xAccept()))
	drop := ruleOf(xIIFName16("plexd0"), xOIFName16("plexd0"), xDrop())
	tests := []struct {
		name   string
		chains []*fwChain
		want   bool
	}{
		{
			name:   "plexd's accept at the head of DOCKER-USER",
			chains: dockerChains(accept),
			want:   true,
		},
		{
			name:   "an operator's drop above plexd's accept",
			chains: dockerChains(drop, accept),
		},
		{
			name:   "an operator's drop below plexd's accept",
			chains: dockerChains(accept, drop),
			want:   true,
		},
		{
			name:   "no accept of plexd's",
			chains: dockerChains(),
		},
		{
			name: "plexd's accept for another direction",
			chains: dockerChains(commented("plexd forward plexd0 eth0",
				ruleOf(xIIFName("plexd0"), xOIFName("eth0"), xCounter(), xAccept()))),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			table := make(map[string]*fwChain, len(tt.chains))
			for _, c := range tt.chains {
				table[c.Name] = c
			}
			if got := reached(table, tt.chains[0], "plexd0", "plexd0", nil); got != tt.want {
				t.Errorf("reached: got %v, want %v", got, tt.want)
			}
			// evaluate skips plexd's accepts whatever reached says.
			if v, target := evaluate(table, tt.chains[0], "plexd0", "plexd0", nil); v != verdictDrop || target != "DOCKER-USER" {
				t.Errorf("evaluate: got %s %q, want drop DOCKER-USER", verdictName(v), target)
			}
		})
	}
}
