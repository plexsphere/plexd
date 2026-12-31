package policy

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/plexsphere/plexd/internal/api"
)

// mockDeviceFirewall records what a DeviceEnforcer hands its backend.
type mockDeviceFirewall struct {
	applied           []DeviceRuleset
	kept              [][]string
	applyErr, keepErr error
	onApply           func(rs DeviceRuleset) // when set, runs inside ApplyDeviceRules
	onKeep            func()                 // when set, runs inside KeepDeviceRules
}

func (m *mockDeviceFirewall) ApplyDeviceRules(rs DeviceRuleset) error {
	m.applied = append(m.applied, rs)
	if m.onApply != nil {
		m.onApply(rs)
	}
	return m.applyErr
}

func (m *mockDeviceFirewall) KeepDeviceRules(ifaces []string) error {
	m.kept = append(m.kept, slices.Clone(ifaces))
	if m.onKeep != nil {
		m.onKeep()
	}
	return m.keepErr
}

// untouched fails the test when a method of the backend was called.
func (m *mockDeviceFirewall) untouched(t *testing.T) {
	t.Helper()
	if len(m.applied) != 0 || len(m.kept) != 0 {
		t.Errorf("the backend got the sets %+v and the lists %v, want no call", m.applied, m.kept)
	}
}

// The provider field-team of the agent contract's example and its devices.
const (
	fieldTeam   = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1"
	aliceLaptop = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1"
	bobPhone    = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d2"
	fieldIface  = "wg-ua-a0a0a0e1"
)

// fieldTeamRules is field-team with rules.
func fieldTeamRules(rules ...api.UserAccessRule) ProviderRules {
	return ProviderRules{
		ProviderID: fieldTeam,
		Interface:  fieldIface,
		Pool:       netip.MustParsePrefix("10.99.0.0/24"),
		Devices: map[string]netip.Addr{
			aliceLaptop: netip.MustParseAddr("10.99.0.2"),
			bobPhone:    netip.MustParseAddr("10.99.0.3"),
		},
		Rules: rules,
	}
}

// contractRules are the two rules of the contract's example.
func contractRules() []api.UserAccessRule {
	return []api.UserAccessRule{
		{DeviceID: aliceLaptop, Protocol: "tcp", DestinationCIDR: "10.42.0.7/32", Ports: &api.PortRange{From: 443, To: 443}, Log: true},
		{Protocol: "icmp", DestinationCIDR: "10.42.0.0/16"},
	}
}

// newDeviceEnforcer returns an enforcer over fw whose lines land in buf, and
// the ConnLogger it hands the tags to.
func newDeviceEnforcer(fw DeviceFirewall, buf *bytes.Buffer) (*DeviceEnforcer, *ConnLogger) {
	logger := debugLogger(buf)
	c := NewConnLogger(logger)
	return NewDeviceEnforcer(fw, c, "plexd0", netip.MustParsePrefix("10.42.0.1/16"), logger), c
}

// https443 is a SYN of the device at src to 10.42.0.7:443.
func https443(tag, src string) ConnEvent {
	return ConnEvent{Tag: tag, Dir: ConnForward, Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr("10.42.0.7"), Protocol: ipProtoTCP, SrcPort: 40000, DstPort: 443}
}

func TestDeviceEnforcer_TranslatesRules(t *testing.T) {
	var buf bytes.Buffer
	fw := &mockDeviceFirewall{}
	e, c := newDeviceEnforcer(fw, &buf)
	// The kernel may report a connection before the backend's call returns, so
	// the ConnLogger has to know the tags by then.
	fw.onApply = func(rs DeviceRuleset) { c.Event(https443(rs.Rules[0].LogTag, "10.99.0.2")) }

	p := fieldTeamRules(append(contractRules(),
		api.UserAccessRule{DeviceID: strings.ToUpper(bobPhone), Protocol: "any", DestinationCIDR: "10.42.0.9/32", Log: true},
		api.UserAccessRule{Protocol: "udp", DestinationCIDR: "10.42.3.4/24", Ports: &api.PortRange{From: 1, To: 65535}},
		contractRules()[1], // two Policies may share a rule
	)...)
	p.Pool = netip.MustParsePrefix("10.99.0.1/24")
	if err := e.Apply(p); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if len(fw.applied) != 1 {
		t.Fatalf("ApplyDeviceRules was called %d times, want once", len(fw.applied))
	}
	got := fw.applied[0]
	if got.Interface != fieldIface || got.MeshInterface != "plexd0" || got.MeshPrefix != netip.MustParsePrefix("10.42.0.0/16") || got.Sources != netip.MustParsePrefix("10.99.0.0/24") {
		t.Errorf("ruleset = %+v, want field-team's interface, plexd0, and the mesh prefix and the pool masked", got)
	}
	want := []FirewallRule{
		{Interface: fieldIface, SrcIP: "10.99.0.2/32", DstIP: "10.42.0.7/32", Port: 443, Protocol: "tcp", Action: "allow", LogTag: "d1/0"},
		{Interface: fieldIface, SrcIP: "10.99.0.3/32", DstIP: "10.42.0.9/32", Action: "allow", LogTag: "d1/2"},
		{Interface: fieldIface, DstIP: "10.42.0.0/16", Protocol: "icmp", Action: "allow"},
		{Interface: fieldIface, DstIP: "10.42.3.0/24", Port: 1, PortTo: 65535, Protocol: "udp", Action: "allow"},
		{Interface: fieldIface, DstIP: "10.42.0.0/16", Protocol: "icmp", Action: "allow"},
	}
	if !slices.Equal(got.Rules, want) {
		t.Errorf("rules = %+v\nwant %+v", got.Rules, want)
	}
	line := `level=INFO msg="applied device rules" component=policy provider_id=` + fieldTeam + ` interface=` + fieldIface + ` count=5`
	if countLines(buf.String(), line) != 1 {
		t.Errorf("log = %q, want one line %q", buf.String(), line)
	}
	if countLines(buf.String(), deviceConnLine) != 1 {
		t.Errorf("log = %q, want a line for the connection reported during the apply", buf.String())
	}

	// The ConnLogger drops an event the rule behind its tag cannot have let
	// through.
	t.Run("the ConnLogger gets the rule behind a tag", func(t *testing.T) {
		var buf bytes.Buffer
		fw := &mockDeviceFirewall{}
		e, c := newDeviceEnforcer(fw, &buf)
		ofAlice := contractRules()[0]
		ofAll := ofAlice
		ofAll.DeviceID = ""
		vendor := ProviderRules{ProviderID: "tailnet", Interface: "tailscale0", Rules: []api.UserAccessRule{ofAll}}
		for _, p := range []ProviderRules{fieldTeamRules(ofAlice, ofAll), vendor} {
			if err := e.Apply(p); err != nil {
				t.Fatalf("Apply(%+v) error = %v", p, err)
			}
		}
		if r := fw.applied[0].Rules[1]; r.LogTag != "d1/1" || r.SrcIP != "" {
			t.Errorf("the backend got %+v for the rule of every device, want the tag d1/1 and no source", r)
		}
		for _, tt := range []struct {
			name, tag, src string
			logged         bool
		}{
			{"the device the rule names", "d1/0", "10.99.0.2", true},
			{"another device", "d1/0", "10.99.0.3", false},
			{"a device under the rule of every device", "d1/1", "10.99.0.3", true},
			{"an address outside the pool", "d1/1", "10.42.0.20", false},
			{"a vendor's user, whose addresses plexd does not know", "d2/0", "100.64.0.7", true},
		} {
			buf.Reset()
			c.Event(https443(tt.tag, tt.src))
			if got := countLines(buf.String(), deviceConnLine) == 1; got != tt.logged {
				t.Errorf("%s: log = %q, want a connection line: %v", tt.name, buf.String(), tt.logged)
			}
		}
	})
}

func TestDeviceEnforcer_EmptyAndNilRules(t *testing.T) {
	for name, p := range map[string]ProviderRules{
		"nil":   fieldTeamRules(),
		"empty": fieldTeamRules([]api.UserAccessRule{}...),
		// Every member a record compares is zero here, as in the record of an
		// interface whose set is not known.
		"without a provider": {Interface: fieldIface},
	} {
		t.Run(name, func(t *testing.T) {
			fw := &mockDeviceFirewall{}
			e, _ := newDeviceEnforcer(fw, &bytes.Buffer{})
			if err := e.Apply(p); err != nil {
				t.Fatalf("Apply() error = %v", err)
			}
			if len(fw.applied) != 1 || fw.applied[0].Interface != fieldIface || len(fw.applied[0].Rules) != 0 {
				t.Errorf("applied %+v, want one set without a rule", fw.applied)
			}
		})
	}
}

func TestDeviceEnforcer_LeavesRulesOut(t *testing.T) {
	gone := api.UserAccessRule{DeviceID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff", Protocol: "any", DestinationCIDR: "10.42.9.0/24", Log: true}
	ipv6 := api.UserAccessRule{Protocol: "any", DestinationCIDR: "fd00::/64"}
	ipv6OfAlice := api.UserAccessRule{DeviceID: aliceLaptop, Protocol: "any", DestinationCIDR: "fd00::/64"}
	icmp := contractRules()[1]
	for _, tt := range []struct {
		name string
		p    ProviderRules
		want []string // the destinations that stay
	}{
		{"a device that is not served", fieldTeamRules(gone, icmp), []string{"10.42.0.0/16"}},
		{"IPv6 behind a pool", fieldTeamRules(ipv6, ipv6OfAlice, icmp), []string{"10.42.0.0/16"}},
		{"every rule", fieldTeamRules(gone, ipv6), nil},
		{"a vendor provider keeps IPv6", ProviderRules{ProviderID: "tailnet", Interface: "tailscale0", Rules: []api.UserAccessRule{gone, ipv6, icmp}}, []string{"fd00::/64", "10.42.0.0/16"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			fw := &mockDeviceFirewall{}
			e, _ := newDeviceEnforcer(fw, &buf)
			if err := e.Apply(tt.p); err != nil || len(fw.applied) != 1 {
				t.Fatalf("Apply() error = %v after %d backend calls, want nil after one", err, len(fw.applied))
			}
			var got []string
			for _, r := range fw.applied[0].Rules {
				got = append(got, r.DstIP)
			}
			if !slices.Equal(got, tt.want) || fw.applied[0].Sources != tt.p.Pool {
				t.Errorf("ruleset = %+v, want the pool %v and the destinations %v", fw.applied[0], tt.p.Pool, tt.want)
			}
			// The line counts what the backend got.
			if line := fmt.Sprintf(" interface=%s count=%d\n", tt.p.Interface, len(tt.want)); !strings.Contains(buf.String(), line) {
				t.Errorf("log = %q, want a line ending in %q", buf.String(), line)
			}
		})
	}
}

func TestDeviceEnforcer_RefusesTheWholeSet(t *testing.T) {
	ports := func(from, to int) *api.PortRange { return &api.PortRange{From: from, To: to} }
	for _, tt := range []struct {
		name string
		rule api.UserAccessRule
		want string
	}{
		{"sctp", api.UserAccessRule{Protocol: "sctp", DestinationCIDR: "10.42.0.0/16"}, `unsupported protocol "sctp"`},
		{"no protocol", api.UserAccessRule{DestinationCIDR: "10.42.0.0/16"}, `unsupported protocol ""`},
		{"no destination", api.UserAccessRule{Protocol: "any"}, "destination_cidr: policy: firewall rule: address is empty"},
		{"a bare address", api.UserAccessRule{Protocol: "any", DestinationCIDR: "10.42.0.0"}, `destination_cidr: policy: firewall rule: invalid address "10.42.0.0"`},
		{"a mapped prefix", api.UserAccessRule{Protocol: "any", DestinationCIDR: "::ffff:10.42.0.0/112"}, `destination_cidr: policy: firewall rule: IPv4-mapped IPv6 address "::ffff:10.42.0.0/112"`},
		{"tcp without ports", api.UserAccessRule{Protocol: "tcp", DestinationCIDR: "10.42.0.0/16"}, `protocol "tcp" needs ports`},
		{"udp without ports", api.UserAccessRule{Protocol: "udp", DestinationCIDR: "10.42.0.0/16"}, `protocol "udp" needs ports`},
		{"icmp with ports", api.UserAccessRule{Protocol: "icmp", DestinationCIDR: "10.42.0.0/16", Ports: ports(1, 2)}, `ports set on portless protocol "icmp"`},
		{"any with ports", api.UserAccessRule{Protocol: "any", DestinationCIDR: "10.42.0.0/16", Ports: ports(1, 2)}, `ports set on portless protocol "any"`},
		{"0 to 5", api.UserAccessRule{Protocol: "tcp", DestinationCIDR: "10.42.0.0/16", Ports: ports(0, 5)}, "port range 0-5 out of bounds"},
		{"5 to 4", api.UserAccessRule{Protocol: "udp", DestinationCIDR: "10.42.0.0/16", Ports: ports(5, 4)}, "port range 5-4 out of bounds"},
		{"1 to 65536", api.UserAccessRule{Protocol: "tcp", DestinationCIDR: "10.42.0.0/16", Ports: ports(1, 65536)}, "port range 1-65536 out of bounds"},
		// A rule that would be left out is checked all the same.
		{"of a device that is not served", api.UserAccessRule{DeviceID: "gone", Protocol: "sctp", DestinationCIDR: "10.42.0.0/16"}, `unsupported protocol "sctp"`},
		{"IPv6 behind the pool", api.UserAccessRule{Protocol: "tcp", DestinationCIDR: "fd00::/64"}, `protocol "tcp" needs ports`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fw := &mockDeviceFirewall{}
			e, _ := newDeviceEnforcer(fw, &bytes.Buffer{})
			// The position counts a rule that is left out as well.
			gone := api.UserAccessRule{DeviceID: "gone", Protocol: "any", DestinationCIDR: "10.42.0.0/16"}
			err := e.Apply(fieldTeamRules(gone, contractRules()[1], tt.rule))
			if !errors.Is(err, ErrInvalidRuleset) {
				t.Fatalf("Apply() error = %v, want one that matches ErrInvalidRuleset", err)
			}
			// Only the cause of the prefix parser follows the text.
			if want := `policy: device rules of provider "` + fieldTeam + `": rule 2: ` + tt.want; err.Error() != want && !strings.HasPrefix(err.Error(), want+": netip.") {
				t.Errorf("error = %q, want %q", err, want)
			}
			fw.untouched(t)
		})
	}

	t.Run("a device without an address", func(t *testing.T) {
		fw := &mockDeviceFirewall{}
		e, _ := newDeviceEnforcer(fw, &bytes.Buffer{})
		p := fieldTeamRules(contractRules()...)
		p.Devices = map[string]netip.Addr{aliceLaptop: {}}
		if err := e.Apply(p); !errors.Is(err, ErrInvalidRuleset) || !strings.Contains(err.Error(), ": rule 0: ") {
			t.Errorf("Apply() error = %v, want one that matches ErrInvalidRuleset and names rule 0", err)
		}
		fw.untouched(t)
	})

	// A refusal leaves the record and the tags of the set in force alone. After
	// one the manager closes the interface of a vendor client with a call
	// without rules, which therefore reaches the backend.
	t.Run("beside a set in force", func(t *testing.T) {
		var buf bytes.Buffer
		fw := &mockDeviceFirewall{}
		e, c := newDeviceEnforcer(fw, &buf)
		good := contractRules()
		bad := append(contractRules(), api.UserAccessRule{Protocol: "sctp", DestinationCIDR: "10.42.0.0/16"})
		for _, step := range []struct {
			name  string
			rules []api.UserAccessRule
			err   error
			calls int // of the backend so far
		}{
			{"the first set", good, nil, 1},
			{"a refused one", bad, ErrInvalidRuleset, 1},
			{"the first set again", good, nil, 1},
			{"the refused one again", bad, ErrInvalidRuleset, 1},
			{"no rules", nil, nil, 2},
		} {
			if err := e.Apply(fieldTeamRules(step.rules...)); !errors.Is(err, step.err) {
				t.Errorf("%s: Apply() error = %v, want %v", step.name, err, step.err)
			}
			if len(fw.applied) != step.calls {
				t.Errorf("%s: %d backend calls so far, want %d", step.name, len(fw.applied), step.calls)
			}
			buf.Reset()
			c.Event(https443("d1/0", "10.99.0.2"))
			if countLines(buf.String(), deviceConnLine) != 1 {
				t.Errorf("%s: log = %q, want a line for a connection under the first set", step.name, buf.String())
			}
		}
	})
}

func TestDeviceEnforcer_UnknownMeshPrefix(t *testing.T) {
	fw := &mockDeviceFirewall{}
	e := NewDeviceEnforcer(fw, NewConnLogger(testLogger()), "plexd0", netip.Prefix{}, testLogger())
	err := e.Apply(fieldTeamRules(contractRules()...))
	if want := `policy: device rules of provider "` + fieldTeam + `": the mesh prefix is not known`; err == nil || err.Error() != want {
		t.Errorf("Apply() error = %v, want %q", err, want)
	}
	if errors.Is(err, ErrInvalidRuleset) {
		t.Errorf("Apply() error = %v matches ErrInvalidRuleset, but nothing is wrong with the rules", err)
	}
	fw.untouched(t)
}

func TestDeviceEnforcer_BackendError(t *testing.T) {
	var buf bytes.Buffer
	fw := &mockDeviceFirewall{}
	e, c := newDeviceEnforcer(fw, &buf)
	logs := func(tag string) bool {
		buf.Reset()
		c.Event(https443(tag, "10.99.0.2"))
		return strings.Contains(buf.String(), deviceConnLine)
	}
	cause := errors.New("boom")

	// The first set of the interface fails: none of its tags stays.
	fw.applyErr = cause
	err := e.Apply(fieldTeamRules(contractRules()...))
	if want := `policy: device rules of provider "` + fieldTeam + `": boom`; !errors.Is(err, cause) || errors.Is(err, ErrInvalidRuleset) || err.Error() != want {
		t.Fatalf("Apply() error = %v, want %q, matching the cause alone", err, want)
	}
	if strings.Contains(buf.String(), "applied device rules") {
		t.Errorf("log = %q, want no line for a set the backend did not take", buf.String())
	}
	if logs("d1/0") {
		t.Error("a tag of the failed first set is logged")
	}

	fw.applyErr = nil
	if err := e.Apply(fieldTeamRules(contractRules()...)); err != nil || len(fw.applied) != 2 {
		t.Fatalf("Apply() after a failure: error = %v, %d backend calls, want nil and 2", err, len(fw.applied))
	}

	// Two failures in a row leave the tags of the set before them.
	changed := contractRules()
	changed[1].DestinationCIDR = "10.42.1.0/24"
	fw.applyErr = cause
	for range 2 {
		if err := e.Apply(fieldTeamRules(changed...)); !errors.Is(err, cause) {
			t.Fatalf("Apply() error = %v, want the cause", err)
		}
	}
	if len(fw.applied) != 4 {
		t.Errorf("%d backend calls, want 4: equal rules after a failure reach the backend", len(fw.applied))
	}
	if !logs("d2/0") || logs("d3/0") || logs("d4/0") {
		t.Error("want the tag of the set before the failures logged, and no tag of a failed one")
	}

	// The rules of the set before the failures reach the backend as well.
	fw.applyErr = nil
	if err := e.Apply(fieldTeamRules(contractRules()...)); err != nil || len(fw.applied) != 5 {
		t.Errorf("Apply() error = %v, %d backend calls, want nil and 5", err, len(fw.applied))
	}
	if !logs("d5/0") || !logs("d2/0") {
		t.Error("want the tags of the current and of the previous set logged")
	}
}

func TestDeviceEnforcer_SkipsAnEqualSet(t *testing.T) {
	var buf bytes.Buffer
	fw := &mockDeviceFirewall{}
	e, c := newDeviceEnforcer(fw, &buf)
	apply := func(name string, p ProviderRules, reaches bool) {
		t.Helper()
		calls := len(fw.applied)
		buf.Reset()
		if err := e.Apply(p); err != nil {
			t.Fatalf("%s: Apply() error = %v", name, err)
		}
		if got := len(fw.applied) > calls; got != reaches {
			t.Errorf("%s: reached the backend: %v, want %v", name, got, reaches)
		}
		if got := countLines(buf.String(), "applied device rules") == 1; got != reaches {
			t.Errorf("%s: log = %q, want one line per set the backend took", name, buf.String())
		}
	}
	// names logs a connection from 10.99.0.9 under the current tag and checks
	// who the line names.
	names := func(name, want string) {
		t.Helper()
		buf.Reset()
		c.Event(https443(fw.applied[len(fw.applied)-1].Rules[0].LogTag, "10.99.0.9"))
		if !strings.Contains(buf.String(), want) {
			t.Errorf("%s: log = %q, want %q", name, buf.String(), want)
		}
	}

	// One rule alone, which names no device: a changed log moves no rule, and
	// the flag is all the two records differ in.
	https := contractRules()[0]
	https.DeviceID, https.Log = "", false
	apply("the first set", fieldTeamRules(https), true)
	apply("equal rules", fieldTeamRules(https), false)
	https.Ports = &api.PortRange{From: 443, To: 444}
	apply("a changed rule", fieldTeamRules(https), true)
	logged := https
	logged.Log = true
	apply("a changed log", fieldTeamRules(logged), true)
	apply("equal logged rules", fieldTeamRules(logged), false)
	apply("a log that is turned off", fieldTeamRules(https), true)
	apply("and on again", fieldTeamRules(logged), true)

	https.DeviceID, logged.DeviceID = aliceLaptop, aliceLaptop
	apply("the rule of one device", fieldTeamRules(logged), true)
	moved := fieldTeamRules(logged)
	moved.Devices = map[string]netip.Addr{aliceLaptop: netip.MustParseAddr("10.99.0.9")}
	apply("a changed device address", moved, true)
	pool := moved
	pool.Pool = netip.MustParsePrefix("10.99.0.0/23")
	apply("a changed pool", pool, true)

	// The backend would get an equal set, but the line would name another
	// position, device or provider.
	gone := api.UserAccessRule{DeviceID: "gone", Protocol: "any", DestinationCIDR: "10.42.0.0/16"}
	shifted := pool
	shifted.Rules = []api.UserAccessRule{gone, logged}
	apply("a shifted logged rule", shifted, true)
	names("a shifted logged rule", "device_id="+aliceLaptop+" rule=1 ")

	reissued := shifted
	reissued.Devices = map[string]netip.Addr{bobPhone: netip.MustParseAddr("10.99.0.9")}
	loggedOfBob := logged
	loggedOfBob.DeviceID = bobPhone
	reissued.Rules = []api.UserAccessRule{gone, loggedOfBob}
	apply("the address under another device", reissued, true)
	names("the address under another device", "device_id="+bobPhone+" rule=1 ")

	other := reissued
	other.ProviderID = "another"
	apply("another provider on the interface", other, true)
	names("another provider on the interface", "provider_id=another device_id="+bobPhone)

	// No line names a rule without log, so neither its position nor its device
	// counts.
	plain := pool
	plain.Rules = []api.UserAccessRule{https}
	apply("the rule without log", plain, true)
	plain.Rules = []api.UserAccessRule{gone, https}
	apply("a shifted rule without log", plain, false)
	httpsOfBob := https
	httpsOfBob.DeviceID = bobPhone
	plain.Devices = reissued.Devices
	plain.Rules = []api.UserAccessRule{httpsOfBob}
	apply("the address under another device without log", plain, false)

	// Another interface has a record of its own, and no tag comes twice: an
	// event does not say on which interface its connection came in.
	second := fieldTeamRules(logged)
	second.ProviderID, second.Interface = "second", "wg-ua-2"
	apply("a second provider", second, true)
	apply("the first provider beside it", plain, false)
	apply("the second provider again", second, false)
	seen := make(map[string]bool)
	for _, rs := range fw.applied {
		for _, r := range rs.Rules {
			if r.LogTag != "" && seen[r.LogTag] {
				t.Errorf("the tag %s names two rules", r.LogTag)
			}
			seen[r.LogTag] = true
		}
	}
}

// TestDeviceEnforcer_Fresh checks when the backend learns that a flow may have
// been opened on an interface while no set stood there: with the first set of the
// run, one after a Keep that removed the set or after a call that failed, and
// each one for an interface created just now, also one equal to the set before.
func TestDeviceEnforcer_Fresh(t *testing.T) {
	var buf bytes.Buffer
	fw := &mockDeviceFirewall{}
	e, _ := newDeviceEnforcer(fw, &buf)
	allow, created := contractRules(), true
	for _, step := range []struct {
		name   string
		before func() error
		rules  []api.UserAccessRule
		fresh  bool
		want   bool
	}{
		{"the first set", nil, allow, false, true},
		{"other rules", nil, allow[:1], false, false},
		{"an equal set for an interface created just now", nil, allow[:1], created, true},
		{"other rules for it", nil, allow, false, false},
		{"a set after a Keep without the interface", func() error { return e.Keep(nil) }, allow, false, true},
		{"a set after a failed call", func() error {
			fw.applyErr = errors.New("boom")
			_ = e.Apply(fieldTeamRules(allow[:1]...))
			fw.applyErr = nil
			return nil
		}, allow, false, true},
	} {
		if step.before != nil {
			if err := step.before(); err != nil {
				t.Fatalf("%s: %v", step.name, err)
			}
		}
		fw.applied = nil
		p := fieldTeamRules(step.rules...)
		p.Fresh = step.fresh
		if err := e.Apply(p); err != nil {
			t.Fatalf("%s: Apply() error = %v", step.name, err)
		}
		if len(fw.applied) != 1 || fw.applied[0].Fresh != step.want {
			t.Errorf("%s: the backend got %+v, want one set with Fresh %t", step.name, fw.applied, step.want)
		}
	}
}

func TestDeviceEnforcer_Keep(t *testing.T) {
	var buf bytes.Buffer
	var fw *mockDeviceFirewall
	var e *DeviceEnforcer
	var c *ConnLogger
	fresh := func() {
		buf.Reset()
		fw = &mockDeviceFirewall{}
		e, c = newDeviceEnforcer(fw, &buf)
	}
	keep := func(t *testing.T, name string, reaches bool, ifaces ...string) {
		t.Helper()
		calls := len(fw.kept)
		err := e.Keep(ifaces)
		if got := len(fw.kept) > calls; got != reaches {
			t.Errorf("%s: Keep(%v) reached the backend: %v, want %v", name, ifaces, got, reaches)
		} else if got && !slices.Equal(fw.kept[calls], ifaces) {
			t.Errorf("%s: the backend got %v, want %v", name, fw.kept[calls], ifaces)
		}
		// The backend's error comes back as it is.
		if want := fw.keepErr; err != want {
			t.Errorf("%s: Keep(%v) error = %v, want %v", name, ifaces, err, want)
		}
	}
	applyOn := func(t *testing.T, iface, name string, reaches bool) {
		t.Helper()
		p := fieldTeamRules(contractRules()...)
		p.Interface = iface
		calls := len(fw.applied)
		if err := e.Apply(p); !errors.Is(err, fw.applyErr) {
			t.Errorf("%s: Apply() error = %v, want %v", name, err, fw.applyErr)
		}
		if got := len(fw.applied) > calls; got != reaches {
			t.Errorf("%s: Apply() reached the backend: %v, want %v", name, got, reaches)
		}
	}
	apply := func(t *testing.T, name string, reaches bool) {
		t.Helper()
		applyOn(t, fieldIface, name, reaches)
	}
	cause := errors.New("boom")

	t.Run("reaches the backend when it has to", func(t *testing.T) {
		fresh()
		keep(t, "the first call, nothing held", true)
		keep(t, "an equal second call", false)
		apply(t, "the first set", true)
		keep(t, "the held interface named", false, fieldIface)
		keep(t, "the held interface missing", true)
		keep(t, "nothing held any more", false)
		apply(t, "an equal set after the removal", true)
	})

	t.Run("makes a failed call again", func(t *testing.T) {
		fresh()
		fw.keepErr = cause
		keep(t, "the first call, failing", true)
		fw.keepErr = nil
		keep(t, "the call after it", true)
		keep(t, "an equal call", false)

		apply(t, "the first set", true)
		fw.keepErr = cause
		keep(t, "the held interface missing, failing", true)
		// The backend may have removed the set before it failed.
		apply(t, "an equal set after the failed removal", true)
		keep(t, "the held interface named, failing", true, fieldIface)
		// It leaves the set of an interface it is to keep alone.
		apply(t, "an equal set after a failed call that named it", false)
		fw.keepErr = nil
		keep(t, "the call after the failures", true, fieldIface)
		apply(t, "an equal set after a call that named it", false)
		keep(t, "the same list again", false, fieldIface)
	})

	t.Run("counts an interface with an unknown set as held", func(t *testing.T) {
		fresh()
		// An earlier process may have left a set on an interface no Apply of
		// this run reached.
		keep(t, "the first call names it", true, "wt0")
		keep(t, "the same list", false, "wt0")
		keep(t, "without it", true)

		// A failed first Apply may have left one too.
		fw.applyErr = cause
		apply(t, "the first set, failing", true)
		keep(t, "its interface missing", true)
	})

	t.Run("keeps the records of two interfaces apart", func(t *testing.T) {
		fresh()
		const other = "wg-ua-2"
		applyOn(t, other, "the set of the other interface", true)
		fw.applyErr = cause
		apply(t, "the first set, failing", true)
		fw.applyErr = nil
		applyOn(t, other, "an equal set beside the failed one", false)
		apply(t, "the first set again", true)

		// The backend may have removed either set before it failed.
		fw.keepErr = cause
		keep(t, "both interfaces missing, failing", true)
		apply(t, "an equal set after the failed removal", true)
		applyOn(t, other, "one of the other interface", true)
	})

	t.Run("forgets the tags of a removed set", func(t *testing.T) {
		fresh()
		apply(t, "the first set", true)
		logs := func() bool {
			buf.Reset()
			c.Event(https443("d1/0", "10.99.0.2"))
			return strings.Contains(buf.String(), deviceConnLine)
		}
		fw.keepErr = cause
		keep(t, "failing", true)
		if !logs() {
			t.Error("a failed call forgot a tag, but the set may still stand")
		}
		fw.keepErr = nil
		keep(t, "succeeding", true)
		if logs() {
			t.Error("a tag of a removed set is logged")
		}
	})

	// A backend may list what it holds and delete it in a second step. A set
	// applied in between would go, while the record says that it stands.
	t.Run("holds the lock across the backend's call, as Apply does", func(t *testing.T) {
		fresh()
		locked := func() {
			if e.mu.TryLock() {
				e.mu.Unlock()
				t.Error("the backend runs without the lock")
			}
		}
		fw.onApply = func(DeviceRuleset) { locked() }
		fw.onKeep = locked
		apply(t, "the first set", true)
		keep(t, "its interface missing", true)
	})

	// The manager applies while plexd up shuts down.
	t.Run("runs beside an Apply", func(t *testing.T) {
		fresh()
		var wg sync.WaitGroup
		wg.Go(func() {
			for range 100 {
				if err := e.Apply(fieldTeamRules(contractRules()...)); err != nil {
					t.Errorf("Apply() error = %v", err)
				}
			}
		})
		for range 100 {
			if err := e.Keep(nil); err != nil {
				t.Errorf("Keep() error = %v", err)
			}
		}
		wg.Wait()
	})
}

func TestDeviceMatcher(t *testing.T) {
	const alice, bob = "10.99.0.2", "10.99.0.3"
	matcher := func(t *testing.T, rules ...FirewallRule) *DeviceMatcher {
		t.Helper()
		m, err := NewDeviceMatcher(rules)
		if err != nil {
			t.Fatalf("NewDeviceMatcher(%+v) error = %v", rules, err)
		}
		return m
	}

	t.Run("matches", func(t *testing.T) {
		m := matcher(t,
			FirewallRule{SrcIP: alice + "/32", DstIP: "10.42.0.7/32", Port: 443, Protocol: "tcp", Action: "allow"},
			FirewallRule{DstIP: "10.42.0.0/16", Port: 400, PortTo: 500, Protocol: "tcp", Action: "allow", LogTag: "d1/1"},
			FirewallRule{DstIP: "10.42.0.7/32", Port: 443, Protocol: "tcp", Action: "allow", LogTag: "d1/2"},
			FirewallRule{SrcIP: bob + "/32", DstIP: "10.42.0.9/32", Action: "allow"},
			FirewallRule{DstIP: "10.42.1.0/24", Protocol: "icmp", Action: "allow"},
			FirewallRule{DstIP: "fd00::/64", Protocol: "icmp", Action: "allow"},
			FirewallRule{SrcIP: "10.99.0.4/32", DstIP: "0.0.0.0/0", Protocol: "udp", Port: 53, Action: "allow"},
			FirewallRule{SrcIP: "10.99.0.5/32", Action: "allow"},
		)
		for _, tt := range []struct {
			name, src, dst string
			proto          uint8
			port           uint16
			tag            string
			ok             bool
		}{
			{"a logged wide rule wins over an unlogged host rule", bob, "10.42.0.9", ipProtoTCP, 450, "d1/1", true},
			{"the first of two logged rules wins", alice, "10.42.0.7", ipProtoTCP, 443, "d1/1", true},
			{"the range's first port", alice, "10.42.0.8", ipProtoTCP, 400, "d1/1", true},
			{"the range's last port", alice, "10.42.0.8", ipProtoTCP, 500, "d1/1", true},
			{"a port below the range", alice, "10.42.0.8", ipProtoTCP, 399, "", false},
			{"a port above the range", alice, "10.42.0.8", ipProtoTCP, 501, "", false},
			{"no port, as a later fragment", alice, "10.42.0.8", ipProtoTCP, 0, "", false},
			{"another protocol", alice, "10.42.0.8", ipProtoUDP, 443, "", false},
			{"every protocol", bob, "10.42.0.9", 47, 0, "", true},
			{"another source", alice, "10.42.0.9", 47, 0, "", false},
			{"icmp is ICMP for IPv4", alice, "10.42.1.1", ipProtoICMP, 0, "", true},
			{"icmp is not ICMPv6 for IPv4", alice, "10.42.1.1", ipProtoICMPv6, 0, "", false},
			{"icmp is ICMPv6 for IPv6", "fd01::2", "fd00::1", ipProtoICMPv6, 0, "", true},
			{"icmp is not ICMP for IPv6", "fd01::2", "fd00::1", ipProtoICMP, 0, "", false},
			{"a zero-length prefix is its family", "10.99.0.4", "192.0.2.1", ipProtoUDP, 53, "", true},
			{"and no other", "10.99.0.4", "fd00::1", ipProtoUDP, 53, "", false},
			{"no destination is every address", "10.99.0.5", "192.0.2.1", 47, 0, "", true},
		} {
			if tag, ok := m.Match(netip.MustParseAddr(tt.src), netip.MustParseAddr(tt.dst), tt.proto, tt.port); tag != tt.tag || ok != tt.ok {
				t.Errorf("%s: Match() = %q, %v; want %q, %v", tt.name, tag, ok, tt.tag, tt.ok)
			}
		}
	})

	t.Run("an empty list matches nothing", func(t *testing.T) {
		if tag, ok := matcher(t).Match(netip.MustParseAddr(alice), netip.MustParseAddr("10.42.0.7"), ipProtoTCP, 443); tag != "" || ok {
			t.Errorf("Match() = %q, %v; want no match", tag, ok)
		}
	})

	t.Run("refuses what it cannot judge", func(t *testing.T) {
		good := FirewallRule{DstIP: "10.42.0.7/32", Action: "allow"}
		for want, r := range map[string]FirewallRule{
			`action "deny" is no allow`:                                    {DstIP: "10.42.0.7/32", Action: "deny"},
			`source port 53 cannot be matched`:                             {DstIP: "10.42.0.7/32", Protocol: "udp", SrcPort: 53, Action: "allow"},
			`policy: firewall rule: port 443 requires protocol tcp or udp`: {DstIP: "10.42.0.7/32", Port: 443, Action: "allow"},
		} {
			if _, err := NewDeviceMatcher([]FirewallRule{good, r}); err == nil || err.Error() != "policy: device matcher: rule 1: "+want {
				t.Errorf("NewDeviceMatcher(%+v) error = %v, want %q", r, err, want)
			}
		}
	})

	// The reference is a walk of the rules with FirewallRule.admits. The first
	// logged rule that allows a packet names it, as under nftables and pf.
	t.Run("agrees with a walk of the rules", func(t *testing.T) {
		rng := rand.New(rand.NewPCG(1, 2))
		pick := func(s ...string) string { return s[rng.IntN(len(s))] }
		for range 2000 {
			var rules []FirewallRule
			for i := range rng.IntN(6) {
				r := FirewallRule{
					SrcIP:    pick("", "10.99.0.2/32", "10.99.0.0/24", "0.0.0.0/0"),
					DstIP:    pick("10.42.0.7/32", "10.42.0.8/32", "10.42.0.0/24", "10.42.0.0/16", "0.0.0.0/0"),
					Protocol: pick("", "tcp", "udp", "icmp"), Action: "allow",
				}
				if r.SrcIP == "" {
					r.DstIP = pick(r.DstIP, "::/0", "fd00::1/128")
				}
				if r.Protocol == "tcp" || r.Protocol == "udp" {
					r.Port = 79 + rng.IntN(4)
					if rng.IntN(2) == 0 {
						r.PortTo = r.Port + 1 + rng.IntN(3)
					}
				}
				if rng.IntN(3) == 0 {
					r.LogTag = fmt.Sprintf("d1/%d", i)
				}
				rules = append(rules, r)
			}
			m := matcher(t, rules...)
			for range 20 {
				ev := ConnEvent{
					Src:      netip.MustParseAddr(pick("10.99.0.2", "10.99.0.3", "192.0.2.1", "fd01::2")),
					Dst:      netip.MustParseAddr(pick("10.42.0.7", "10.42.0.8", "10.42.1.1", "192.0.2.9", "fd00::1", "fd00::2")),
					Protocol: []uint8{ipProtoICMP, ipProtoTCP, ipProtoUDP, 47, ipProtoICMPv6}[rng.IntN(5)],
					DstPort:  uint16(78 + rng.IntN(8)),
				}
				wantTag, wantOK := "", false
				for _, r := range slices.Backward(rules) {
					if r.admits(ev) {
						wantTag, wantOK = cmp.Or(r.LogTag, wantTag), true
					}
				}
				if tag, ok := m.Match(ev.Src, ev.Dst, ev.Protocol, ev.DstPort); tag != wantTag || ok != wantOK {
					t.Fatalf("Match(%+v) = %q, %v over %+v; want %q, %v", ev, tag, ok, rules, wantTag, wantOK)
				}
			}
		}
	})
}

func TestNewDeviceMatcher_AddressIsNoPrefix(t *testing.T) {
	for _, addr := range []string{"mesh", "10.99.0.2/33", "10.99.0.2"} {
		for _, r := range []FirewallRule{
			{SrcIP: addr, DstIP: "10.42.0.7/32", Action: "allow"},
			{DstIP: addr, Action: "allow"},
		} {
			if m, err := NewDeviceMatcher([]FirewallRule{r}); err == nil || m != nil {
				t.Errorf("NewDeviceMatcher(%+v) = %v, %v, want an error", r, m, err)
			}
		}
	}
}

// The texts docs/reference/networking/network-policy.md publishes and no other
// test pins.
func TestBuildFirewallRules_ErrorTexts(t *testing.T) {
	ports := func(from, to int) *api.PortRange { return &api.PortRange{From: from, To: to} }
	good := api.PolicyRule{Protocol: "any", SourceCIDR: "10.0.0.0/24", DestinationCIDR: "10.0.0.7/32"}
	for want, r := range map[string]api.PolicyRule{
		`policy: rule 1: unsupported protocol "sctp"`:           {Protocol: "sctp"},
		`policy: rule 1: ports set on portless protocol "any"`:  {Protocol: "any", Ports: ports(80, 80)},
		`policy: rule 1: ports set on portless protocol "icmp"`: {Protocol: "icmp", Ports: ports(80, 80)},
		`policy: rule 1: port range 1000-80 out of bounds`:      {Protocol: "tcp", Ports: ports(1000, 80)},
	} {
		r.SourceCIDR, r.DestinationCIDR = good.SourceCIDR, good.DestinationCIDR
		if _, err := NewPolicyEngine(testLogger()).BuildFirewallRules([]api.PolicyRule{good, r}, "plexd0"); err == nil || err.Error() != want {
			t.Errorf("BuildFirewallRules(%+v) error = %v, want %q", r, err, want)
		}
	}
}
