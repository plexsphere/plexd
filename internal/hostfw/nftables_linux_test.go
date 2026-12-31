//go:build linux

package hostfw

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"golang.org/x/sys/unix"
)

// ---------------------------------------------------------------------------
// The in-memory ruleset behind nftConn
// ---------------------------------------------------------------------------

// nftFake is an in-memory ruleset behind nftConn: chains of tables with
// their hook, policy and rules, each rule with a handle. InsertRule and
// DelRule queue an operation that Flush applies, as a netlink batch does:
// all of it, or none of it when one operation fails. The guard's tests in
// guard_linux_test.go use it too.
type nftFake struct {
	mu         sync.Mutex
	chains     []*nftFakeChain
	nextHandle uint64
	queued     []nftFakeOp

	// listErr fails ListChains. rulesErr fails GetRules of a chain, and
	// flushErr a Flush that holds an operation on a chain; both are keyed
	// by nftFakeKey.
	listErr  error
	rulesErr map[string]error
	flushErr map[string]error

	counts nftFakeCounts
}

// nftFakeCounts counts the calls of ListChains, GetRules, InsertRule and
// DelRule.
type nftFakeCounts struct {
	list, rules, inserts, deletes int
}

// nftFakeChain is one chain of the fake. A regular chain has neither hook
// nor policy nor type.
type nftFakeChain struct {
	family nftables.TableFamily
	table  string
	name   string
	hook   *nftables.ChainHook
	typ    nftables.ChainType
	policy *nftables.ChainPolicy
	rules  []*nftables.Rule
}

// nftFakeOp is a queued insert at the head of a chain, or a queued delete
// of the rule with handle.
type nftFakeOp struct {
	insert bool
	family nftables.TableFamily
	table  string
	chain  string
	handle uint64
	rule   *nftables.Rule
}

func newNftFake() *nftFake {
	return &nftFake{rulesErr: map[string]error{}, flushErr: map[string]error{}}
}

// nftFakeKey names a chain as nft prints it: "ip filter DOCKER-USER".
func nftFakeKey(family nftables.TableFamily, table, chain string) string {
	return familyName(family) + " " + table + " " + chain
}

func nftPolicy(p nftables.ChainPolicy) *nftables.ChainPolicy { return &p }

func nftJump(chain string) *expr.Verdict {
	return &expr.Verdict{Kind: expr.VerdictJump, Chain: chain}
}

// nftIfaces is an operator's rule iifname "<in>" oifname "<out>" <v>, as
// nft encodes it: each name padded with NUL to 16 bytes.
func nftIfaces(in, out string, v expr.VerdictKind) []expr.Any {
	pad := func(name string) []byte {
		b := make([]byte, 16)
		copy(b, name)
		return b
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: pad(in)},
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: pad(out)},
		&expr.Verdict{Kind: v},
	}
}

// addChain adds a chain; a base chain, one with a hook, is of type filter.
func (f *nftFake) addChain(family nftables.TableFamily, table, name string, hook *nftables.ChainHook, policy *nftables.ChainPolicy) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := &nftFakeChain{family: family, table: table, name: name, hook: hook, policy: policy}
	if hook != nil {
		c.typ = nftables.ChainTypeFilter
	}
	f.chains = append(f.chains, c)
}

// setChainType sets the type of a chain.
func (f *nftFake) setChainType(family nftables.TableFamily, table, name string, typ nftables.ChainType) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.find(family, table, name).typ = typ
}

// addRule appends a rule to a chain and returns its handle.
func (f *nftFake) addRule(family nftables.TableFamily, table, chain string, userData []byte, exprs ...expr.Any) uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.find(family, table, chain)
	if c == nil {
		panic("nftFake: no chain " + nftFakeKey(family, table, chain))
	}
	f.nextHandle++
	c.rules = append(c.rules, &nftables.Rule{Handle: f.nextHandle, Exprs: exprs, UserData: userData})
	return f.nextHandle
}

// addPlexdRule appends plexd's accept for in to out to a chain, as a run
// that was killed leaves it, and returns its handle.
func (f *nftFake) addPlexdRule(family nftables.TableFamily, table, chain, in, out string) uint64 {
	r := acceptRule(&nftables.Table{Name: table, Family: family}, &nftables.Chain{Name: chain}, in, out)
	return f.addRule(family, table, chain, r.UserData, r.Exprs...)
}

func (f *nftFake) setListErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listErr = err
}

func (f *nftFake) setRulesErr(key string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rulesErr[key] = err
}

func (f *nftFake) setFlushErr(key string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.flushErr[key] = err
}

func (f *nftFake) calls() nftFakeCounts {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.counts
}

// rules returns a copy of a chain's rules in order.
func (f *nftFake) rules(family nftables.TableFamily, table, chain string) []*nftables.Rule {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.find(family, table, chain)
	if c == nil {
		return nil
	}
	out := make([]*nftables.Rule, 0, len(c.rules))
	for _, r := range c.rules {
		out = append(out, &nftables.Rule{Handle: r.Handle, Exprs: r.Exprs, UserData: r.UserData})
	}
	return out
}

// find returns a chain; the caller holds mu.
func (f *nftFake) find(family nftables.TableFamily, table, name string) *nftFakeChain {
	for _, c := range f.chains {
		if c.family == family && c.table == table && c.name == name {
			return c
		}
	}
	return nil
}

// ListChains returns every chain, each with a table of its own, as the
// kernel's dump decodes into.
func (f *nftFake) ListChains() ([]*nftables.Chain, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.counts.list++
	if f.listErr != nil {
		return nil, f.listErr
	}
	out := make([]*nftables.Chain, 0, len(f.chains))
	for _, c := range f.chains {
		out = append(out, &nftables.Chain{
			Name:    c.name,
			Table:   &nftables.Table{Name: c.table, Family: c.family},
			Hooknum: c.hook,
			Type:    c.typ,
			Policy:  c.policy,
		})
	}
	return out, nil
}

// GetRules returns copies of a chain's rules, with a table and a chain that
// carry only their names, as the kernel's dump decodes into.
func (f *nftFake) GetRules(t *nftables.Table, c *nftables.Chain) ([]*nftables.Rule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.counts.rules++
	key := nftFakeKey(t.Family, t.Name, c.Name)
	if err := f.rulesErr[key]; err != nil {
		return nil, err
	}
	fc := f.find(t.Family, t.Name, c.Name)
	if fc == nil {
		return nil, unix.ENOENT
	}
	out := make([]*nftables.Rule, 0, len(fc.rules))
	for _, r := range fc.rules {
		out = append(out, &nftables.Rule{
			Table:    &nftables.Table{Name: t.Name, Family: t.Family},
			Chain:    &nftables.Chain{Name: c.Name},
			Handle:   r.Handle,
			Exprs:    r.Exprs,
			UserData: r.UserData,
		})
	}
	return out, nil
}

// InsertRule queues an insert at the head of the rule's chain.
func (f *nftFake) InsertRule(r *nftables.Rule) *nftables.Rule {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.counts.inserts++
	f.queued = append(f.queued, nftFakeOp{
		insert: true,
		family: r.Table.Family, table: r.Table.Name, chain: r.Chain.Name,
		rule: &nftables.Rule{Exprs: r.Exprs, UserData: r.UserData},
	})
	return r
}

// DelRule queues the delete of a rule by its handle and refuses a handle of
// 0, as *nftables.Conn does.
func (f *nftFake) DelRule(r *nftables.Rule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.counts.deletes++
	if r.Handle == 0 {
		return errors.New("rule's handle cannot be 0")
	}
	f.queued = append(f.queued, nftFakeOp{
		family: r.Table.Family, table: r.Table.Name, chain: r.Chain.Name,
		handle: r.Handle,
	})
	return nil
}

// Flush applies the queued operations, or none of them when an error is
// injected for one's chain, its chain does not exist (ENOENT) or a delete
// names a handle the chain does not hold (ENOENT).
func (f *nftFake) Flush() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	ops := f.queued
	f.queued = nil
	for _, op := range ops {
		if err := f.flushErr[nftFakeKey(op.family, op.table, op.chain)]; err != nil {
			return err
		}
		c := f.find(op.family, op.table, op.chain)
		if c == nil {
			return unix.ENOENT
		}
		if !op.insert && !slices.ContainsFunc(c.rules, func(r *nftables.Rule) bool { return r.Handle == op.handle }) {
			return unix.ENOENT
		}
	}
	for _, op := range ops {
		c := f.find(op.family, op.table, op.chain)
		if op.insert {
			f.nextHandle++
			op.rule.Handle = f.nextHandle
			c.rules = slices.Insert(c.rules, 0, op.rule)
			continue
		}
		c.rules = slices.DeleteFunc(c.rules, func(r *nftables.Rule) bool { return r.Handle == op.handle })
	}
	return nil
}

var _ nftConn = (*nftFake)(nil)

// ---------------------------------------------------------------------------
// plexd's accept
// ---------------------------------------------------------------------------

func TestAcceptRule(t *testing.T) {
	ifaces := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte("plexd0\x00")},
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte("eth0\x00")},
		&expr.Counter{},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
	tests := []struct {
		name   string
		family nftables.TableFamily
		want   []expr.Any
	}{
		{
			// Exactly what iptables-nft writes for -i plexd0 -o eth0 -j ACCEPT.
			name:   "ip table",
			family: nftables.TableFamilyIPv4,
			want:   ifaces,
		},
		{
			name:   "inet table",
			family: nftables.TableFamilyINet,
			want: append([]expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
			}, ifaces...),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			table := &nftables.Table{Name: "filter", Family: tt.family}
			chain := &nftables.Chain{Name: "DOCKER-USER", Table: table}
			r := acceptRule(table, chain, "plexd0", "eth0")

			if !reflect.DeepEqual(r.Exprs, tt.want) {
				t.Errorf("exprs: got %s, want %s", nftDescribe(r.Exprs), nftDescribe(tt.want))
			}
			wantUserData := userdata.AppendString(nil, userdata.TypeComment, "plexd forward plexd0 eth0")
			if !reflect.DeepEqual(r.UserData, wantUserData) {
				t.Errorf("user data: got %q, want %q", r.UserData, wantUserData)
			}
			if r.Table != table || r.Chain != chain {
				t.Errorf("table and chain: got %v %v, want %v %v", r.Table, r.Chain, table, chain)
			}
			// Without a position the kernel inserts at the head of the chain,
			// and without a handle InsertRule inserts rather than replaces.
			if r.Position != 0 || r.Handle != 0 || r.Flags != 0 {
				t.Errorf("position, handle and flags: got %d %d %d, want 0 0 0", r.Position, r.Handle, r.Flags)
			}
			if in, out := forwardInterfaces(r); in != "plexd0" || out != "eth0" {
				t.Errorf("forwardInterfaces: got %q %q, want %q %q", in, out, "plexd0", "eth0")
			}
		})
	}
}

// TestAcceptRule_OpensOnlyItsDirection evaluates plexd's accept as an
// operator's rule without plexd's comment: it accepts its own direction and
// no other, so the rule the Warn names is one the guard honors.
func TestAcceptRule_OpensOnlyItsDirection(t *testing.T) {
	tests := []struct {
		in, out string
		want    verdict
	}{
		{"plexd0", "eth0", verdictAccept},
		{"eth0", "plexd0", verdictDrop},
		{"plexd0", "eth01", verdictDrop},
		{"plexd01", "eth0", verdictDrop},
	}
	for _, family := range []nftables.TableFamily{nftables.TableFamilyIPv4, nftables.TableFamilyINet} {
		table := &nftables.Table{Name: "filter", Family: family}
		r := acceptRule(table, &nftables.Chain{Name: "FORWARD"}, "plexd0", "eth0")
		forward := &fwChain{Name: "FORWARD", Base: true, Policy: verdictDrop, Rules: []fwRule{{Exprs: convertExprs(r.Exprs)}}}
		chains := map[string]*fwChain{"FORWARD": forward}
		for _, tt := range tests {
			got, _ := evaluate(chains, forward, tt.in, tt.out, nil)
			if got != tt.want {
				t.Errorf("%s %s to %s: got verdict %d, want %d", familyName(family), tt.in, tt.out, got, tt.want)
			}
		}
	}
}

func TestAcceptRule_CommentNamesTheInterfaces(t *testing.T) {
	tests := []struct {
		name            string
		userData        []byte
		wantIn, wantOut string
	}{
		{"plexd forward", forwardTag("wg-ua-1", "plexd0"), "wg-ua-1", "plexd0"},
		{"one interface", userdata.AppendString(nil, userdata.TypeComment, "plexd forward plexd0"), "", ""},
		{"no user data", nil, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in, out := forwardInterfaces(&nftables.Rule{UserData: tt.userData})
			if in != tt.wantIn || out != tt.wantOut {
				t.Errorf("got %q %q, want %q %q", in, out, tt.wantIn, tt.wantOut)
			}
		})
	}
}

func TestOwnTable(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"plexd", true},
		{"plexd-devices", true},
		{"plexd-mss", true},
		{"plexd-mesh-nat", true},
		{"plexd-nat", true},
		{"plexdx", false},
		{"filter", false},
		{"xplexd", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := ownTable(tt.name); got != tt.want {
			t.Errorf("ownTable(%q): got %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestNftCommand(t *testing.T) {
	tests := []struct {
		name  string
		table *nftables.Table
		chain string
		want  string
	}{
		{
			name:  "ip",
			table: &nftables.Table{Name: "filter", Family: nftables.TableFamilyIPv4},
			chain: "DOCKER-USER",
			want:  `nft insert rule ip filter DOCKER-USER iifname "plexd0" oifname "plexd0" accept`,
		},
		{
			name:  "inet",
			table: &nftables.Table{Name: "firewalld", Family: nftables.TableFamilyINet},
			chain: "filter_FORWARD",
			want:  `nft insert rule inet firewalld filter_FORWARD meta nfproto ipv4 iifname "plexd0" oifname "plexd0" accept`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := nftCommand(tt.table, tt.chain, "plexd0", "plexd0"); got != tt.want {
				t.Errorf("got %s, want %s", got, tt.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// plexd's accept for the input port
// ---------------------------------------------------------------------------

// nftPayload is a payload load of len bytes at offset of base into
// register 1.
func nftPayload(base expr.PayloadBase, offset, length uint32) *expr.Payload {
	return &expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 1, Base: base, Offset: offset, Len: length}
}

func TestInputAcceptRule(t *testing.T) {
	tcp8443 := []expr.Any{
		nftPayload(expr.PayloadBaseTransportHeader, 2, 2),
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0x20, 0xfb}},
		&expr.Counter{},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
	l4tcp := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
	}
	nfproto := func(v byte) []expr.Any {
		return []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{v}},
		}
	}
	tests := []struct {
		name   string
		family nftables.TableFamily
		source string
		want   []expr.Any
	}{
		{
			name:   "inet, IPv4",
			family: nftables.TableFamilyINet,
			source: "10.0.0.0/8",
			want: slices.Concat(nfproto(unix.NFPROTO_IPV4), l4tcp, []expr.Any{
				nftPayload(expr.PayloadBaseNetworkHeader, 12, 4),
				&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: []byte{0xff, 0, 0, 0}, Xor: []byte{0, 0, 0, 0}},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{10, 0, 0, 0}},
			}, tcp8443),
		},
		{
			name:   "inet, IPv6",
			family: nftables.TableFamilyINet,
			source: "2001:db8::/32",
			want: slices.Concat(nfproto(unix.NFPROTO_IPV6), l4tcp, []expr.Any{
				nftPayload(expr.PayloadBaseNetworkHeader, 8, 16),
				&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 16, Mask: netip.MustParsePrefix("ffff:ffff::/128").Addr().AsSlice(), Xor: make([]byte, 16)},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: netip.MustParseAddr("2001:db8::").AsSlice()},
			}, tcp8443),
		},
		{
			// No nfproto in an ip table, and no mask for one address.
			name:   "ip, one address",
			family: nftables.TableFamilyIPv4,
			source: "192.0.2.7/32",
			want: slices.Concat(l4tcp, []expr.Any{
				nftPayload(expr.PayloadBaseNetworkHeader, 12, 4),
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{192, 0, 2, 7}},
			}, tcp8443),
		},
		{
			name:   "ip6",
			family: nftables.TableFamilyIPv6,
			source: "2001:db8::/32",
			want: slices.Concat(l4tcp, []expr.Any{
				nftPayload(expr.PayloadBaseNetworkHeader, 8, 16),
				&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 16, Mask: netip.MustParsePrefix("ffff:ffff::/128").Addr().AsSlice(), Xor: make([]byte, 16)},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: netip.MustParseAddr("2001:db8::").AsSlice()},
			}, tcp8443),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			table := &nftables.Table{Name: "filter", Family: tt.family}
			chain := &nftables.Chain{Name: "input", Table: table}
			source := netip.MustParsePrefix(tt.source)
			r := inputAcceptRule(table, chain, 8443, source)
			if !reflect.DeepEqual(r.Exprs, tt.want) {
				t.Errorf("exprs: got %s, want %s", nftDescribe(r.Exprs), nftDescribe(tt.want))
			}
			wantComment := "plexd uplink 8443 " + tt.source
			if got := ruleComment(r.UserData); got != wantComment {
				t.Errorf("comment: got %q, want %q", got, wantComment)
			}
			if r.Table != table || r.Chain != chain || r.Position != 0 || r.Handle != 0 {
				t.Errorf("table, chain, position and handle: got %v %v %d %d, want the table and chain, 0 and 0", r.Table, r.Chain, r.Position, r.Handle)
			}
			if port, got, ok := uplinkTarget(r); !ok || port != 8443 || got != source {
				t.Errorf("uplinkTarget: got %d %s %v, want 8443 %s true", port, got, ok, source)
			}
		})
	}
}

// TestInputAcceptRule_OpensOnlyItsSourceAndPort evaluates plexd's accept as
// an operator's rule without plexd's comment: it accepts connections from
// within its prefix to its port, and no other.
func TestInputAcceptRule_OpensOnlyItsSourceAndPort(t *testing.T) {
	table := &nftables.Table{Name: "filter", Family: nftables.TableFamilyINet}
	tests := []struct {
		rule, source string
		port         uint16
		want         verdict
	}{
		{"10.0.0.0/8", "10.0.0.0/8", 8443, verdictAccept},
		{"10.0.0.0/8", "10.1.0.0/16", 8443, verdictAccept},
		{"10.0.0.0/8", "10.0.0.0/7", 8443, verdictDrop},
		{"10.0.0.0/8", "10.0.0.0/8", 9443, verdictDrop},
		{"10.0.0.0/8", "2001:db8::/32", 8443, verdictDrop},
		{"2001:db8::/32", "2001:db8::/32", 8443, verdictAccept},
		{"2001:db8::/32", "10.0.0.0/8", 8443, verdictDrop},
		{"192.0.2.7/32", "192.0.2.7/32", 8443, verdictAccept},
		{"192.0.2.7/32", "192.0.2.0/24", 8443, verdictDrop},
	}
	for _, tt := range tests {
		r := inputAcceptRule(table, &nftables.Chain{Name: "input"}, 8443, netip.MustParsePrefix(tt.rule))
		input := &fwChain{Name: "input", Base: true, Policy: verdictDrop, Rules: []fwRule{{Exprs: convertExprs(r.Exprs)}}}
		d := inputDirection(netip.MustParsePrefix(tt.source), tt.port, "eth0", nil)
		if got, _ := evaluateInput(map[string]*fwChain{"input": input}, input, d); got != tt.want {
			t.Errorf("accept for %s, a SYN from %s to %d: got verdict %d, want %d", tt.rule, tt.source, tt.port, got, tt.want)
		}
	}
}

func TestInputCommand(t *testing.T) {
	tests := []struct {
		family nftables.TableFamily
		source string
		want   string
	}{
		{nftables.TableFamilyINet, "10.0.0.0/8", "nft insert rule inet filter input ip saddr 10.0.0.0/8 tcp dport 8443 accept"},
		{nftables.TableFamilyINet, "2001:db8::/32", "nft insert rule inet filter input ip6 saddr 2001:db8::/32 tcp dport 8443 accept"},
		{nftables.TableFamilyIPv4, "10.0.0.0/8", "nft insert rule ip filter input ip saddr 10.0.0.0/8 tcp dport 8443 accept"},
		{nftables.TableFamilyIPv6, "2001:db8::/32", "nft insert rule ip6 filter input ip6 saddr 2001:db8::/32 tcp dport 8443 accept"},
	}
	for _, tt := range tests {
		table := &nftables.Table{Name: "filter", Family: tt.family}
		if got := inputCommand(table, "input", 8443, netip.MustParsePrefix(tt.source)); got != tt.want {
			t.Errorf("got %s, want %s", got, tt.want)
		}
	}
}

func TestUplinkTarget(t *testing.T) {
	comment := func(c string) []byte { return userdata.AppendString(nil, userdata.TypeComment, c) }
	tests := []struct {
		name     string
		userData []byte
		port     uint16
		source   string
		ok       bool
	}{
		{"IPv4", comment("plexd uplink 8443 10.0.0.0/8"), 8443, "10.0.0.0/8", true},
		{"IPv6", comment("plexd uplink 443 2001:db8::/32"), 443, "2001:db8::/32", true},
		{"a port out of range", comment("plexd uplink 65536 10.0.0.0/8"), 0, "", false},
		{"no prefix", comment("plexd uplink 8443 10.0.0.1"), 0, "", false},
		{"one field", comment("plexd uplink 8443"), 0, "", false},
		{"a forward accept", forwardTag("plexd0", "eth0"), 0, "", false},
		{"no user data", nil, 0, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port, source, ok := uplinkTarget(&nftables.Rule{UserData: tt.userData})
			var want netip.Prefix
			if tt.source != "" {
				want = netip.MustParsePrefix(tt.source)
			}
			if port != tt.port || source != want || ok != tt.ok {
				t.Errorf("got %d %s %v, want %d %s %v", port, source, ok, tt.port, want, tt.ok)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Conversion into the evaluator's model
// ---------------------------------------------------------------------------

func TestConvertExpr(t *testing.T) {
	other := fwExpr{kind: exprOther}
	tests := []struct {
		name string
		in   expr.Any
		want fwExpr
	}{
		{"meta iifname", &expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1}, fwExpr{kind: exprMeta, key: metaIIFName, reg: 1}},
		{"meta oifname", &expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 2}, fwExpr{kind: exprMeta, key: metaOIFName, reg: 2}},
		{"meta iif", &expr.Meta{Key: expr.MetaKeyIIF, Register: 1}, fwExpr{kind: exprMeta, key: metaIIF, reg: 1}},
		{"meta oif", &expr.Meta{Key: expr.MetaKeyOIF, Register: 1}, fwExpr{kind: exprMeta, key: metaOIF, reg: 1}},
		{"meta nfproto", &expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1}, fwExpr{kind: exprMeta, key: metaNFProto, reg: 1}},
		{"meta l4proto", &expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1}, fwExpr{kind: exprMeta, key: metaL4Proto, reg: 1}},
		{"meta mark", &expr.Meta{Key: expr.MetaKeyMARK, Register: 1}, fwExpr{kind: exprMeta, key: metaOther, reg: 1}},
		{"meta set", &expr.Meta{Key: expr.MetaKeyMARK, SourceRegister: true, Register: 1}, other},
		{"cmp eq", &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte("plexd0\x00")}, fwExpr{kind: exprCmp, reg: 1, data: []byte("plexd0\x00")}},
		{"cmp neq", &expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte("eth")}, fwExpr{kind: exprCmp, reg: 1, neq: true, data: []byte("eth")}},
		{"cmp gt", &expr.Cmp{Op: expr.CmpOpGt, Register: 1, Data: []byte{1}}, other},
		{"counter", &expr.Counter{}, fwExpr{kind: exprCounter}},
		{"log", &expr.Log{}, fwExpr{kind: exprLog}},
		{"xt match", &expr.Match{Name: "comment"}, fwExpr{kind: exprMatch, name: "comment"}},
		{"xt target", &expr.Target{Name: "REJECT"}, fwExpr{kind: exprTarget, name: "REJECT"}},
		{"reject", &expr.Reject{}, fwExpr{kind: exprReject}},
		{"accept", &expr.Verdict{Kind: expr.VerdictAccept}, fwExpr{kind: exprVerdict, verdict: verdictAccept}},
		{"drop", &expr.Verdict{Kind: expr.VerdictDrop}, fwExpr{kind: exprVerdict, verdict: verdictDrop}},
		{"jump", nftJump("DOCKER-USER"), fwExpr{kind: exprVerdict, verdict: verdictJump, chain: "DOCKER-USER"}},
		{"goto", &expr.Verdict{Kind: expr.VerdictGoto, Chain: "x"}, fwExpr{kind: exprVerdict, verdict: verdictGoto, chain: "x"}},
		{"return", &expr.Verdict{Kind: expr.VerdictReturn}, fwExpr{kind: exprVerdict, verdict: verdictReturn}},
		{"continue", &expr.Verdict{Kind: expr.VerdictContinue}, fwExpr{kind: exprVerdict, verdict: verdictContinue}},
		{"break", &expr.Verdict{Kind: expr.VerdictBreak}, other},
		{"payload", &expr.Payload{}, other},
		{"payload ip saddr", nftPayload(expr.PayloadBaseNetworkHeader, 12, 4), fwExpr{kind: exprPayload, field: payloadSaddr4, size: 4, reg: 1}},
		{"payload ip saddr, its first byte", nftPayload(expr.PayloadBaseNetworkHeader, 12, 1), fwExpr{kind: exprPayload, field: payloadSaddr4, size: 1, reg: 1}},
		{"payload ip6 saddr", nftPayload(expr.PayloadBaseNetworkHeader, 8, 16), fwExpr{kind: exprPayload, field: payloadSaddr6, size: 16, reg: 1}},
		{"payload th dport", nftPayload(expr.PayloadBaseTransportHeader, 2, 2), fwExpr{kind: exprPayload, field: payloadDport, size: 2, reg: 1}},
		{"payload ip daddr", nftPayload(expr.PayloadBaseNetworkHeader, 16, 4), other},
		{"payload past ip saddr", nftPayload(expr.PayloadBaseNetworkHeader, 12, 5), other},
		{"payload th sport", nftPayload(expr.PayloadBaseTransportHeader, 0, 2), other},
		{"payload write", &expr.Payload{OperationType: expr.PayloadWrite, SourceRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}, other},
		{"ct", &expr.Ct{}, other},
		{"lookup", &expr.Lookup{SetName: "allowed"}, other},
		{"bitwise", &expr.Bitwise{}, other},
		{
			"bitwise mask",
			&expr.Bitwise{SourceRegister: 1, DestRegister: 2, Len: 4, Mask: []byte{0xff, 0, 0, 0}, Xor: []byte{0, 0, 0, 0}},
			fwExpr{kind: exprBitwise, src: 1, reg: 2, size: 4, mask: []byte{0xff, 0, 0, 0}},
		},
		{"bitwise with an xor", &expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: []byte{0xff, 0, 0, 0}, Xor: []byte{0, 0, 0, 1}}, other},
		{"bitwise without a mask", &expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4}, other},
		{"range", &expr.Range{}, other},
		{"limit", &expr.Limit{}, other},
		{"immediate", &expr.Immediate{Register: 1, Data: []byte{1}}, other},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := convertExpr(tt.in); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Listing the foreign chains
// ---------------------------------------------------------------------------

func TestListForeign(t *testing.T) {
	const ip, inet = nftables.TableFamilyIPv4, nftables.TableFamilyINet
	nft := newNftFake()
	// Docker's ip filter: FORWARD jumps to DOCKER-USER, which holds a plexd
	// accept and an operator's rule. INPUT is a filter base chain on the
	// input hook.
	nft.addChain(ip, "filter", "FORWARD", nftables.ChainHookForward, nftPolicy(nftables.ChainPolicyDrop))
	nft.addChain(ip, "filter", "DOCKER-USER", nil, nil)
	nft.addChain(ip, "filter", "INPUT", nftables.ChainHookInput, nftPolicy(nftables.ChainPolicyAccept))
	nft.addRule(ip, "filter", "FORWARD", nil, nftJump("DOCKER-USER"))
	plexdHandle := nft.addPlexdRule(ip, "filter", "DOCKER-USER", "plexd0", "plexd0")
	nft.addRule(ip, "filter", "DOCKER-USER", nil, nftIfaces("docker0", "docker0", expr.VerdictAccept)...)
	nft.addRule(ip, "filter", "INPUT", nil, &expr.Verdict{Kind: expr.VerdictAccept})
	// An inet table whose forward chain has no policy, and one whose policy
	// accepts.
	nft.addChain(inet, "fw", "forward", nftables.ChainHookForward, nil)
	nft.addRule(inet, "fw", "forward", nil, &expr.Counter{})
	nft.addChain(inet, "zz", "fwd", nftables.ChainHookForward, nftPolicy(nftables.ChainPolicyAccept))
	nft.addRule(inet, "zz", "fwd", nil, &expr.Counter{})
	// Tables that are never foreign: plexd's own, other families, a table
	// without a forward or an input filter base chain, and an ip6 table
	// with only a forward base chain, which no path reaches.
	nft.addChain(inet, "plexd", "forward", nftables.ChainHookForward, nftPolicy(nftables.ChainPolicyDrop))
	nft.addChain(ip, "plexd-mss", "forward", nftables.ChainHookForward, nil)
	nft.addChain(nftables.TableFamilyIPv6, "filter", "FORWARD", nftables.ChainHookForward, nftPolicy(nftables.ChainPolicyDrop))
	nft.addChain(nftables.TableFamilyBridge, "filter", "forward", nftables.ChainHookForward, nftPolicy(nftables.ChainPolicyDrop))
	nft.addChain(ip, "nat", "POSTROUTING", nftables.ChainHookPostrouting, nftPolicy(nftables.ChainPolicyAccept))
	nft.addChain(ip, "nat", "INPUT", nftables.ChainHookInput, nftPolicy(nftables.ChainPolicyAccept))
	nft.setChainType(ip, "nat", "INPUT", nftables.ChainTypeNAT)
	nft.addChain(ip, "nat", "DOCKER", nil, nil)

	tables, err := listForeign(nft)
	if err != nil {
		t.Fatalf("listForeign: %v", err)
	}

	var names []string
	for _, tb := range tables {
		names = append(names, tableName(tb.table))
	}
	if want := []string{"inet fw", "inet zz", "ip filter"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("tables: got %q, want %q", names, want)
	}
	// One ListChains, and one GetRules per forward base chain, input base
	// chain and regular chain of the foreign tables: fw forward, zz fwd,
	// DOCKER-USER, FORWARD and INPUT, never a chain of a table that is not
	// foreign.
	if got, want := nft.calls(), (nftFakeCounts{list: 1, rules: 5}); got != want {
		t.Errorf("calls: got %+v, want %+v", got, want)
	}

	fw, zz, filter := tables[0], tables[1], tables[2]
	if want := (&fwChain{Name: "forward", Base: true, Rules: []fwRule{{Exprs: []fwExpr{{kind: exprCounter}}}}}); !reflect.DeepEqual(fw.chains["forward"], want) {
		t.Errorf("inet fw forward: got %+v, want %+v (a nil policy reads as accept)", fw.chains["forward"], want)
	}
	if got := zz.chains["fwd"].Policy; got != verdictAccept {
		t.Errorf("inet zz fwd policy: got %d, want %d", got, verdictAccept)
	}

	if want := []string{"FORWARD"}; !reflect.DeepEqual(filter.bases, want) {
		t.Errorf("ip filter bases: got %q, want %q", filter.bases, want)
	}
	if want := []string{"INPUT"}; !reflect.DeepEqual(filter.inputs, want) {
		t.Errorf("ip filter inputs: got %q, want %q", filter.inputs, want)
	}
	if c := filter.chains["INPUT"]; c == nil || !c.Base || c.Policy != verdictAccept {
		t.Errorf("ip filter INPUT: got %+v, want a base chain with policy accept", c)
	}
	if len(fw.inputs) != 0 || len(zz.inputs) != 0 {
		t.Errorf("inet inputs: got %q and %q, want none", fw.inputs, zz.inputs)
	}
	wantForward := &fwChain{Name: "FORWARD", Base: true, Policy: verdictDrop, Rules: []fwRule{
		{Exprs: []fwExpr{{kind: exprVerdict, verdict: verdictJump, chain: "DOCKER-USER"}}},
	}}
	if !reflect.DeepEqual(filter.chains["FORWARD"], wantForward) {
		t.Errorf("ip filter FORWARD: got %+v, want %+v", filter.chains["FORWARD"], wantForward)
	}
	dockerUser := filter.chains["DOCKER-USER"]
	if dockerUser == nil || dockerUser.Base || len(dockerUser.Rules) != 2 {
		t.Fatalf("ip filter DOCKER-USER: got %+v, want a regular chain with 2 rules", dockerUser)
	}
	if got, want := dockerUser.Rules[0].Comment, "plexd forward plexd0 plexd0"; got != want {
		t.Errorf("DOCKER-USER rule 0 comment: got %q, want %q", got, want)
	}
	if filter.nft["DOCKER-USER"] == nil || filter.nft["FORWARD"] == nil {
		t.Errorf("ip filter nft chains: got %v, want DOCKER-USER and FORWARD", filter.nft)
	}

	if len(filter.plexd) != 1 {
		t.Fatalf("ip filter plexd rules: got %d, want 1", len(filter.plexd))
	}
	r := filter.plexd[0]
	if r.Handle != plexdHandle || r.Table != filter.table || r.Chain != filter.nft["DOCKER-USER"] {
		t.Errorf("plexd rule: got handle %d in %v %v, want handle %d in the listed ip filter DOCKER-USER", r.Handle, r.Table, r.Chain, plexdHandle)
	}
	if len(fw.plexd) != 0 || len(zz.plexd) != 0 {
		t.Errorf("inet plexd rules: got %d and %d, want none", len(fw.plexd), len(zz.plexd))
	}
}

// TestListForeign_InputChains lists the filter base chains on the input hook
// of ip, ip6 and inet tables beside the forward ones, and the rules of
// plexd's accepts for the input port among plexd's rules.
func TestListForeign_InputChains(t *testing.T) {
	const ip6, inet = nftables.TableFamilyIPv6, nftables.TableFamilyINet
	nft := newNftFake()
	nft.addChain(inet, "filter", "input", nftables.ChainHookInput, nftPolicy(nftables.ChainPolicyDrop))
	nft.addChain(inet, "filter", "forward", nftables.ChainHookForward, nftPolicy(nftables.ChainPolicyDrop))
	nft.addChain(inet, "filter", "output", nftables.ChainHookOutput, nftPolicy(nftables.ChainPolicyAccept))
	nft.addChain(ip6, "filter", "INPUT", nftables.ChainHookInput, nftPolicy(nftables.ChainPolicyDrop))
	nft.addChain(ip6, "filter", "FORWARD", nftables.ChainHookForward, nftPolicy(nftables.ChainPolicyDrop))
	nft.addChain(ip6, "filter", "ufw6-user-input", nil, nil)
	r := inputAcceptRule(&nftables.Table{Name: "filter", Family: ip6}, &nftables.Chain{Name: "INPUT"}, 8443, netip.MustParsePrefix("2001:db8::/32"))
	handle := nft.addRule(ip6, "filter", "INPUT", r.UserData, r.Exprs...)
	nft.addRule(ip6, "filter", "INPUT", nil, nftJump("ufw6-user-input"))

	tables, err := listForeign(nft)
	if err != nil {
		t.Fatalf("listForeign: %v", err)
	}
	var names []string
	for _, tb := range tables {
		names = append(names, tableName(tb.table))
	}
	if want := []string{"inet filter", "ip6 filter"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("tables: got %q, want %q", names, want)
	}
	inetFilter, ip6Filter := tables[0], tables[1]
	if !reflect.DeepEqual(inetFilter.bases, []string{"forward"}) || !reflect.DeepEqual(inetFilter.inputs, []string{"input"}) {
		t.Errorf("inet filter: got bases %q and inputs %q, want [forward] and [input]", inetFilter.bases, inetFilter.inputs)
	}
	if _, ok := inetFilter.chains["output"]; ok {
		t.Error("inet filter: got output among the chains, want only forward and input base chains and regular chains")
	}
	// An ip6 table never sees a path: its FORWARD is not a base the guard
	// walks, and is not listed.
	if len(ip6Filter.bases) != 0 || !reflect.DeepEqual(ip6Filter.inputs, []string{"INPUT"}) {
		t.Errorf("ip6 filter: got bases %q and inputs %q, want none and [INPUT]", ip6Filter.bases, ip6Filter.inputs)
	}
	if _, ok := ip6Filter.chains["FORWARD"]; ok {
		t.Error("ip6 filter: got FORWARD among the chains")
	}
	if c := ip6Filter.chains["ufw6-user-input"]; c == nil || c.Base {
		t.Errorf("ip6 filter ufw6-user-input: got %+v, want a regular chain", c)
	}
	if len(ip6Filter.plexd) != 1 || ip6Filter.plexd[0].Handle != handle || ip6Filter.plexd[0].Chain != ip6Filter.nft["INPUT"] {
		t.Errorf("ip6 filter plexd rules: got %v, want the uplink accept with handle %d in INPUT", ip6Filter.plexd, handle)
	}
	if got := ip6Filter.chains["INPUT"].Rules[0].Comment; got != "plexd uplink 8443 2001:db8::/32" {
		t.Errorf("ip6 filter INPUT rule 0 comment: got %q", got)
	}
}

func TestListForeign_Errors(t *testing.T) {
	tests := []struct {
		name    string
		inject  func(*nftFake)
		wantErr string
	}{
		{
			name:    "list chains",
			inject:  func(f *nftFake) { f.setListErr(syscall.EPERM) },
			wantErr: "hostfw: list chains: operation not permitted",
		},
		{
			name:    "list rules",
			inject:  func(f *nftFake) { f.setRulesErr("ip filter DOCKER-USER", syscall.EPERM) },
			wantErr: "hostfw: list rules of ip filter DOCKER-USER: operation not permitted",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nft := newNftFake()
			nft.addChain(nftables.TableFamilyIPv4, "filter", "FORWARD", nftables.ChainHookForward, nftPolicy(nftables.ChainPolicyDrop))
			nft.addChain(nftables.TableFamilyIPv4, "filter", "DOCKER-USER", nil, nil)
			tt.inject(nft)
			tables, err := listForeign(nft)
			if err == nil || err.Error() != tt.wantErr {
				t.Fatalf("error: got %v, want %s", err, tt.wantErr)
			}
			if !errors.Is(err, syscall.EPERM) {
				t.Errorf("error %v: got no EPERM in its chain, want it wrapped", err)
			}
			if tables != nil {
				t.Errorf("tables: got %d, want nil", len(tables))
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Writes
// ---------------------------------------------------------------------------

func TestInsertAccept(t *testing.T) {
	const ip = nftables.TableFamilyIPv4
	nft := newNftFake()
	nft.addChain(ip, "filter", "DOCKER-USER", nil, nil)
	returnHandle := nft.addRule(ip, "filter", "DOCKER-USER", nil, &expr.Verdict{Kind: expr.VerdictReturn})
	table := &nftables.Table{Name: "filter", Family: ip}
	chain := &nftables.Chain{Name: "DOCKER-USER", Table: table}

	if err := insertAccept(nft, table, chain, "plexd0", "eth0"); err != nil {
		t.Fatalf("insertAccept: %v", err)
	}
	rules := nft.rules(ip, "filter", "DOCKER-USER")
	if len(rules) != 2 || rules[1].Handle != returnHandle {
		t.Fatalf("DOCKER-USER: got %d rules, want plexd's accept ahead of the return", len(rules))
	}
	if want := acceptRule(table, chain, "plexd0", "eth0"); !reflect.DeepEqual(rules[0].Exprs, want.Exprs) || !reflect.DeepEqual(rules[0].UserData, want.UserData) {
		t.Errorf("head of DOCKER-USER: got %s, want plexd's accept", nftDescribe(rules[0].Exprs))
	}

	// A refused insert names its chain and leaves the chain as it was.
	nft.setFlushErr("ip filter DOCKER-USER", unix.ENOENT)
	err := insertAccept(nft, table, chain, "eth0", "plexd0")
	if want := "hostfw: insert into ip filter DOCKER-USER: no such file or directory"; err == nil || err.Error() != want {
		t.Fatalf("refused insert: got %v, want %s", err, want)
	}
	if got := len(nft.rules(ip, "filter", "DOCKER-USER")); got != 2 {
		t.Errorf("DOCKER-USER after a refused insert: got %d rules, want 2", got)
	}
}

func TestDeleteRule(t *testing.T) {
	const ip = nftables.TableFamilyIPv4
	nft := newNftFake()
	nft.addChain(ip, "filter", "FORWARD", nftables.ChainHookForward, nftPolicy(nftables.ChainPolicyDrop))
	keep := nft.addRule(ip, "filter", "FORWARD", nil, nftJump("DOCKER-USER"))
	handle := nft.addPlexdRule(ip, "filter", "FORWARD", "plexd0", "plexd0")
	table := &nftables.Table{Name: "filter", Family: ip}
	chain := &nftables.Chain{Name: "FORWARD", Table: table}

	if err := deleteRule(nft, &nftables.Rule{Table: table, Chain: chain, Handle: handle}); err != nil {
		t.Fatalf("deleteRule: %v", err)
	}
	if rules := nft.rules(ip, "filter", "FORWARD"); len(rules) != 1 || rules[0].Handle != keep {
		t.Fatalf("FORWARD: got %d rules, want only the jump", len(rules))
	}

	// A rule that is gone already fails with its chain named.
	err := deleteRule(nft, &nftables.Rule{Table: table, Chain: chain, Handle: handle})
	if want := "hostfw: delete from ip filter FORWARD: no such file or directory"; err == nil || err.Error() != want {
		t.Errorf("second delete: got %v, want %s", err, want)
	}
}

// nftDescribe prints expressions for a failure message.
func nftDescribe(exprs []expr.Any) string {
	parts := make([]string, 0, len(exprs))
	for _, x := range exprs {
		parts = append(parts, fmt.Sprintf("%T%+v", x, x))
	}
	return "[" + strings.Join(parts, " ") + "]"
}

// ruleComment reads the comment TLV of a rule's user data and bounds every
// length: a foreign rule's user data is whatever its writer put there.
func TestRuleComment(t *testing.T) {
	comment := userdata.AppendString(nil, userdata.TypeComment, "plexd forward plexd0 eth0")
	tests := []struct {
		name  string
		udata []byte
		want  string
	}{
		{name: "no user data"},
		{name: "a comment", udata: comment, want: "plexd forward plexd0 eth0"},
		{
			name:  "a comment after another TLV",
			udata: append(userdata.AppendUint32(nil, userdata.TypeEbtablesPolicy, 1), comment...),
			want:  "plexd forward plexd0 eth0",
		},
		{name: "only another TLV", udata: userdata.AppendUint32(nil, userdata.TypeEbtablesPolicy, 1)},
		// NetBird writes bare strings into forward chains: 'r' reads as a
		// length of 114 that ends far past the 12 bytes.
		{name: "NetBird's bare tag", udata: []byte("frwacceptiif")},
		{name: "a comment cut inside its value", udata: comment[:5]},
		{name: "a lone type byte", udata: []byte{byte(userdata.TypeComment)}},
		{name: "a TLV cut before the comment", udata: append([]byte{byte(userdata.TypeEbtablesPolicy), 9, 1}, comment...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// An exact-length copy, as GetRules hands user data over, so a
			// read past its end panics instead of reading spare capacity.
			udata := slices.Clone(tt.udata)
			if got := ruleComment(udata); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// A foreign rule whose user data is not a TLV, as NetBird writes, is listed
// as a rule without a comment, and the listing goes on.
func TestListForeign_UserDataThatIsNotATLV(t *testing.T) {
	const ip = nftables.TableFamilyIPv4
	nft := newNftFake()
	nft.addChain(ip, "filter", "FORWARD", nftables.ChainHookForward, nftPolicy(nftables.ChainPolicyDrop))
	nft.addRule(ip, "filter", "FORWARD", []byte("frwacceptiif"), nftIfaces("wt0", "eth0", expr.VerdictAccept)...)
	nft.addPlexdRule(ip, "filter", "FORWARD", "plexd0", "plexd0")

	tables, err := listForeign(nft)
	if err != nil {
		t.Fatalf("listForeign: %v", err)
	}
	if len(tables) != 1 {
		t.Fatalf("tables: got %d, want ip filter", len(tables))
	}
	rules := tables[0].chains["FORWARD"].Rules
	if len(rules) != 2 || rules[0].Comment != "" || rules[1].Comment != "plexd forward plexd0 plexd0" {
		t.Fatalf("FORWARD: got %+v, want NetBird's rule without a comment, then plexd's accept", rules)
	}
	if got := len(tables[0].plexd); got != 1 {
		t.Errorf("plexd rules: got %d, want 1", got)
	}
}
