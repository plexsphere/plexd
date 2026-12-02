//go:build linux

package hostfw

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"golang.org/x/sys/unix"
)

// nftConn is the part of *nftables.Conn a check uses. The guard's tests put
// an in-memory ruleset behind it.
type nftConn interface {
	ListChains() ([]*nftables.Chain, error)
	GetRules(t *nftables.Table, c *nftables.Chain) ([]*nftables.Rule, error)
	InsertRule(r *nftables.Rule) *nftables.Rule
	DelRule(r *nftables.Rule) error
	Flush() error
}

var _ nftConn = (*nftables.Conn)(nil)

// ownTable reports whether name is a table plexd owns: inet plexd, ip
// plexd-nat, ip plexd-mesh-nat and ip plexd-mss. Its chains are never
// foreign, and its events never trigger a check.
func ownTable(name string) bool {
	return name == "plexd" || strings.HasPrefix(name, "plexd-")
}

// foreignFamily reports whether a table of family f sees the IPv4 the paths
// carry: ip and inet. ip6 and the other families never do.
func foreignFamily(f nftables.TableFamily) bool {
	return f == nftables.TableFamilyIPv4 || f == nftables.TableFamilyINet
}

// familyName is a foreign family as nft prints it.
func familyName(f nftables.TableFamily) string {
	switch f {
	case nftables.TableFamilyINet:
		return "inet"
	case nftables.TableFamilyIPv4:
		return "ip"
	}
	return fmt.Sprintf("family-%d", f)
}

// tableName is a table as nft prints it, "<family> <name>": the Table of a
// report entry.
func tableName(t *nftables.Table) string {
	return familyName(t.Family) + " " + t.Name
}

// isForwardBase reports whether c is a base chain on the forward hook.
func isForwardBase(c *nftables.Chain) bool {
	return c.Hooknum != nil && *c.Hooknum == *nftables.ChainHookForward
}

// nftTable is a foreign table: a table of family ip or inet, not plexd's
// own, that holds a base chain on the forward hook.
type nftTable struct {
	table *nftables.Table
	// chains are its forward base chains and its regular chains in the
	// evaluator's model, by name. Base chains on other hooks are left out:
	// no walk from the forward hook reaches them.
	chains map[string]*fwChain
	// nft holds the same chains as nftables lists them, for writes.
	nft map[string]*nftables.Chain
	// bases are the names of its forward base chains, sorted.
	bases []string
	// plexd are the rules of its chains that carry a "plexd forward "
	// comment, in the order they were listed.
	plexd []*nftables.Rule
}

// listForeign lists the foreign tables with their chains and rules, sorted
// by family and name: one ListChains, and one GetRules per forward base
// chain and regular chain of each foreign table.
func listForeign(conn nftConn) ([]*nftTable, error) {
	chains, err := conn.ListChains()
	if err != nil {
		return nil, fmt.Errorf("hostfw: list chains: %w", err)
	}
	type key struct {
		family nftables.TableFamily
		name   string
	}
	byTable := map[key]*nftTable{}
	var keys []key
	for _, c := range chains {
		if c.Table == nil || !foreignFamily(c.Table.Family) || ownTable(c.Table.Name) {
			continue
		}
		k := key{c.Table.Family, c.Table.Name}
		t, ok := byTable[k]
		if !ok {
			t = &nftTable{table: c.Table, chains: map[string]*fwChain{}, nft: map[string]*nftables.Chain{}}
			byTable[k] = t
			keys = append(keys, k)
		}
		if c.Hooknum != nil && !isForwardBase(c) {
			continue
		}
		t.nft[c.Name] = c
		if isForwardBase(c) {
			t.bases = append(t.bases, c.Name)
		}
	}
	slices.SortFunc(keys, func(a, b key) int {
		return cmp.Or(cmp.Compare(familyName(a.family), familyName(b.family)), cmp.Compare(a.name, b.name))
	})

	var tables []*nftTable
	for _, k := range keys {
		t := byTable[k]
		if len(t.bases) == 0 {
			continue
		}
		slices.Sort(t.bases)
		for _, name := range slices.Sorted(maps.Keys(t.nft)) {
			c := t.nft[name]
			rules, err := conn.GetRules(t.table, c)
			if err != nil {
				return nil, fmt.Errorf("hostfw: list rules of %s %s: %w", tableName(t.table), c.Name, err)
			}
			fc := &fwChain{Name: c.Name, Base: c.Hooknum != nil}
			if fc.Base && c.Policy != nil {
				fc.Policy = verdictAccept
				if *c.Policy == nftables.ChainPolicyDrop {
					fc.Policy = verdictDrop
				}
			}
			for _, r := range rules {
				comment := ruleComment(r.UserData)
				if strings.HasPrefix(comment, plexdCommentPrefix) {
					r.Table, r.Chain = t.table, c
					t.plexd = append(t.plexd, r)
				}
				fc.Rules = append(fc.Rules, fwRule{Exprs: convertExprs(r.Exprs), Comment: comment})
			}
			t.chains[c.Name] = fc
		}
		tables = append(tables, t)
	}
	return tables, nil
}

// ruleComment returns the comment a rule's user data carries, or "" when it
// carries none or its user data is not a list of TLVs.
//
// DECISION: the guard parses the comment itself, with a bound on every
// length, rather than call userdata.GetString (#274). The user data of a
// foreign rule is whatever its writer put there: NetBird, for one, writes
// bare strings such as "frwacceptiif" into forward chains, and
// github.com/google/nftables v0.3.0 slices a TLV's value before it checks
// that the value fits, so GetString panics on such data.
func ruleComment(udata []byte) string {
	for len(udata) >= 2 {
		typ, n := userdata.Type(udata[0]), int(udata[1])
		if len(udata) < 2+n {
			return ""
		}
		if typ == userdata.TypeComment {
			// libnftnl ends the comment with a NUL.
			return strings.TrimSuffix(string(udata[2:2+n]), "\x00")
		}
		udata = udata[2+n:]
	}
	return ""
}

// convertExprs converts a rule's nftables expressions into the model's.
func convertExprs(exprs []expr.Any) []fwExpr {
	out := make([]fwExpr, 0, len(exprs))
	for _, x := range exprs {
		out = append(out, convertExpr(x))
	}
	return out
}

// convertExpr converts one expression. Anything the evaluator does not
// understand becomes exprOther: payload, ct, lookup, bitwise, range,
// limit, any other meta key, a meta set, a cmp other than eq or neq, an
// immediate into a data register, or a verdict other than accept, drop,
// jump, goto, return and continue.
func convertExpr(x expr.Any) fwExpr {
	switch e := x.(type) {
	case *expr.Meta:
		if e.SourceRegister {
			return fwExpr{kind: exprOther}
		}
		return fwExpr{kind: exprMeta, key: metaKeyOf(e.Key), reg: e.Register}
	case *expr.Cmp:
		switch e.Op {
		case expr.CmpOpEq:
			return fwExpr{kind: exprCmp, reg: e.Register, data: e.Data}
		case expr.CmpOpNeq:
			return fwExpr{kind: exprCmp, reg: e.Register, neq: true, data: e.Data}
		}
	case *expr.Counter:
		return fwExpr{kind: exprCounter}
	case *expr.Log:
		return fwExpr{kind: exprLog}
	case *expr.Match:
		return fwExpr{kind: exprMatch, name: e.Name}
	case *expr.Target:
		return fwExpr{kind: exprTarget, name: e.Name}
	case *expr.Reject:
		return fwExpr{kind: exprReject}
	case *expr.Verdict:
		if v, ok := verdictOf(e.Kind); ok {
			return fwExpr{kind: exprVerdict, verdict: v, chain: e.Chain}
		}
	}
	return fwExpr{kind: exprOther}
}

// metaKeyOf maps the meta keys the evaluator understands.
func metaKeyOf(k expr.MetaKey) metaKey {
	switch k {
	case expr.MetaKeyIIFNAME:
		return metaIIFName
	case expr.MetaKeyOIFNAME:
		return metaOIFName
	case expr.MetaKeyIIF:
		return metaIIF
	case expr.MetaKeyOIF:
		return metaOIF
	case expr.MetaKeyNFPROTO:
		return metaNFProto
	}
	return metaOther
}

// verdictOf maps the native verdicts the evaluator understands.
func verdictOf(k expr.VerdictKind) (verdict, bool) {
	switch k {
	case expr.VerdictAccept:
		return verdictAccept, true
	case expr.VerdictDrop:
		return verdictDrop, true
	case expr.VerdictJump:
		return verdictJump, true
	case expr.VerdictGoto:
		return verdictGoto, true
	case expr.VerdictReturn:
		return verdictReturn, true
	case expr.VerdictContinue:
		return verdictContinue, true
	}
	return verdictNone, false
}

// forwardComment is the comment of plexd's accept for in to out.
func forwardComment(in, out string) string {
	return plexdCommentPrefix + in + " " + out
}

// forwardTag is forwardComment as a rule's user data carries it: one
// comment TLV in the encoding of libnftnl, as transitTag in
// internal/policy encodes "plexd transit".
func forwardTag(in, out string) []byte {
	return userdata.AppendString(nil, userdata.TypeComment, forwardComment(in, out))
}

// acceptRule is plexd's accept for in to out in chain of table. In an ip
// table it is exactly what iptables-nft writes for -i <in> -o <out> -j
// ACCEPT, so the chain holds no expression iptables-nft does not write
// itself; an inet table, which also sees IPv6, gets meta nfproto ipv4
// first.
func acceptRule(table *nftables.Table, chain *nftables.Chain, in, out string) *nftables.Rule {
	var exprs []expr.Any
	if table.Family == nftables.TableFamilyINet {
		exprs = append(exprs,
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
		)
	}
	exprs = append(exprs,
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: append([]byte(in), 0)},
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: append([]byte(out), 0)},
		&expr.Counter{},
		&expr.Verdict{Kind: expr.VerdictAccept},
	)
	return &nftables.Rule{Table: table, Chain: chain, Exprs: exprs, UserData: forwardTag(in, out)}
}

// nftCommand is the nft command that adds plexd's accept for in to out at
// the head of chain in table by hand, the rule a Warn names.
func nftCommand(table *nftables.Table, chain, in, out string) string {
	nfproto := ""
	if table.Family == nftables.TableFamilyINet {
		nfproto = "meta nfproto ipv4 "
	}
	return fmt.Sprintf("nft insert rule %s %s %s %siifname %q oifname %q accept", familyName(table.Family), table.Name, chain, nfproto, in, out)
}

// insertAccept inserts plexd's accept for in to out at the head of chain,
// in a batch of its own, so a chain that refuses it fails only its own
// path.
func insertAccept(conn nftConn, table *nftables.Table, chain *nftables.Chain, in, out string) error {
	conn.InsertRule(acceptRule(table, chain, in, out))
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("hostfw: insert into %s %s: %w", tableName(table), chain.Name, err)
	}
	return nil
}

// deleteRule deletes r by its handle, in a batch of its own.
func deleteRule(conn nftConn, r *nftables.Rule) error {
	err := conn.DelRule(r)
	if err == nil {
		err = conn.Flush()
	}
	if err != nil {
		return fmt.Errorf("hostfw: delete from %s %s: %w", tableName(r.Table), r.Chain.Name, err)
	}
	return nil
}

// forwardInterfaces returns the interfaces a plexd rule's comment names.
func forwardInterfaces(r *nftables.Rule) (in, out string) {
	fields := strings.Fields(strings.TrimPrefix(ruleComment(r.UserData), plexdCommentPrefix))
	if len(fields) == 2 {
		return fields[0], fields[1]
	}
	return "", ""
}
