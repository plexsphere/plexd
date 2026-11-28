package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/plexsphere/plexd/internal/api"
)

// mockFirewallController records method calls and returns configurable errors.
type mockFirewallController struct {
	probeCalls       int
	ensureChainCalls []string
	applyRulesCalls  []struct {
		Chain string
		Rules []FirewallRule
	}
	flushChainCalls  []string
	deleteChainCalls []string

	probeErr       error
	ensureChainErr error
	applyRulesErr  error
	flushChainErr  error
	deleteChainErr error
}

func (m *mockFirewallController) Probe() error {
	m.probeCalls++
	return m.probeErr
}

func (m *mockFirewallController) EnsureChain(chain string) error {
	m.ensureChainCalls = append(m.ensureChainCalls, chain)
	return m.ensureChainErr
}

func (m *mockFirewallController) ApplyRules(chain string, rules []FirewallRule) error {
	m.applyRulesCalls = append(m.applyRulesCalls, struct {
		Chain string
		Rules []FirewallRule
	}{chain, rules})
	return m.applyRulesErr
}

func (m *mockFirewallController) FlushChain(chain string) error {
	m.flushChainCalls = append(m.flushChainCalls, chain)
	return m.flushChainErr
}

func (m *mockFirewallController) DeleteChain(chain string) error {
	m.deleteChainCalls = append(m.deleteChainCalls, chain)
	return m.deleteChainErr
}

func TestEnforcer_ApplyFirewallRulesDisabled(t *testing.T) {
	eng := NewPolicyEngine(testLogger())
	mock := &mockFirewallController{}
	cfg := Config{Enabled: boolPtr(false), ChainName: "TEST"}
	enf := NewEnforcer(eng, mock, cfg, testLogger())

	applied, err := enf.ApplyFirewallRules(nil, "wg0")
	if err != nil {
		t.Fatalf("ApplyFirewallRules() error = %v, want nil", err)
	}
	if applied {
		t.Error("ApplyFirewallRules() applied = true, want false (enforcement disabled)")
	}
	if len(mock.ensureChainCalls) != 0 {
		t.Errorf("EnsureChain called %d times, want 0 (disabled)", len(mock.ensureChainCalls))
	}
}

func TestEnforcer_ApplyFirewallRulesNilFirewall(t *testing.T) {
	eng := NewPolicyEngine(testLogger())
	cfg := Config{Enabled: boolPtr(true), ChainName: "TEST"}
	enf := NewEnforcer(eng, nil, cfg, testLogger())

	applied, err := enf.ApplyFirewallRules(nil, "wg0")
	if err != nil {
		t.Fatalf("ApplyFirewallRules() error = %v, want nil", err)
	}
	if applied {
		t.Error("ApplyFirewallRules() applied = true, want false (no firewall backend)")
	}
}

func TestEnforcer_ApplyFirewallRulesNilPolicyDefaultDeny(t *testing.T) {
	eng := NewPolicyEngine(testLogger())
	mock := &mockFirewallController{}
	cfg := Config{Enabled: boolPtr(true), ChainName: "TEST-CHAIN"}
	enf := NewEnforcer(eng, mock, cfg, testLogger())

	// A nil policy yields the default-deny-only ruleset.
	applied, err := enf.ApplyFirewallRules(nil, "wg0")
	if err != nil {
		t.Fatalf("ApplyFirewallRules() error = %v, want nil", err)
	}
	if !applied {
		t.Error("ApplyFirewallRules() applied = false, want true")
	}
	if len(mock.applyRulesCalls) != 1 {
		t.Fatalf("ApplyRules called %d times, want 1", len(mock.applyRulesCalls))
	}
	rules := mock.applyRulesCalls[0].Rules
	if len(rules) != 1 || rules[0].Action != "deny" {
		t.Errorf("nil policy should apply default-deny only, got %+v", rules)
	}
}

func TestEnforcer_ApplyFirewallRulesSuccess(t *testing.T) {
	eng := NewPolicyEngine(testLogger())
	mock := &mockFirewallController{}
	cfg := Config{Enabled: boolPtr(true), ChainName: "TEST-CHAIN"}
	enf := NewEnforcer(eng, mock, cfg, testLogger())

	policy := &api.PolicySnapshot{
		RevisionID:  "rev-1",
		Fingerprint: "fp-1",
		Rules: []api.PolicyRule{
			{Protocol: "tcp", SourceCIDR: "10.0.0.0/24", DestinationCIDR: "0.0.0.0/0", Ports: &api.PortRange{From: 443, To: 443}},
		},
	}

	applied, err := enf.ApplyFirewallRules(policy, "wg0")
	if err != nil {
		t.Fatalf("ApplyFirewallRules() error = %v, want nil", err)
	}
	if !applied {
		t.Error("ApplyFirewallRules() applied = false, want true")
	}

	if len(mock.ensureChainCalls) != 1 {
		t.Fatalf("EnsureChain called %d times, want 1", len(mock.ensureChainCalls))
	}
	if mock.ensureChainCalls[0] != "TEST-CHAIN" {
		t.Errorf("EnsureChain chain = %q, want %q", mock.ensureChainCalls[0], "TEST-CHAIN")
	}

	if len(mock.applyRulesCalls) != 1 {
		t.Fatalf("ApplyRules called %d times, want 1", len(mock.applyRulesCalls))
	}
	if mock.applyRulesCalls[0].Chain != "TEST-CHAIN" {
		t.Errorf("ApplyRules chain = %q, want %q", mock.applyRulesCalls[0].Chain, "TEST-CHAIN")
	}
	// 1 policy rule + 1 default-deny = 2.
	if len(mock.applyRulesCalls[0].Rules) != 2 {
		t.Errorf("ApplyRules rules count = %d, want 2", len(mock.applyRulesCalls[0].Rules))
	}
}

func TestEnforcer_ApplyFirewallRulesEnsureChainError(t *testing.T) {
	eng := NewPolicyEngine(testLogger())
	mock := &mockFirewallController{
		ensureChainErr: errors.New("chain creation failed"),
	}
	cfg := Config{Enabled: boolPtr(true), ChainName: "TEST"}
	enf := NewEnforcer(eng, mock, cfg, testLogger())

	_, err := enf.ApplyFirewallRules(nil, "wg0")
	if err == nil {
		t.Fatal("ApplyFirewallRules() error = nil, want error")
	}
	if !errors.Is(err, mock.ensureChainErr) {
		t.Errorf("error does not wrap original: %v", err)
	}
	want := "policy: enforce: chain creation failed"
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
}

func TestEnforcer_ApplyFirewallRulesApplyRulesError(t *testing.T) {
	eng := NewPolicyEngine(testLogger())
	mock := &mockFirewallController{
		applyRulesErr: errors.New("apply failed"),
	}
	cfg := Config{Enabled: boolPtr(true), ChainName: "TEST"}
	enf := NewEnforcer(eng, mock, cfg, testLogger())

	_, err := enf.ApplyFirewallRules(nil, "wg0")
	if err == nil {
		t.Fatal("ApplyFirewallRules() error = nil, want error")
	}
	if !errors.Is(err, mock.applyRulesErr) {
		t.Errorf("error does not wrap original: %v", err)
	}
	want := "policy: enforce: apply failed"
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
}

// A revision the engine rejects never reaches the backend: neither EnsureChain,
// which on Linux rewrites the table, nor ApplyRules runs. Every action but
// allow, from the format before plexsphere/plexsphere#1058, is such a revision.
func TestEnforcer_ApplyFirewallRulesInvalidRuleset(t *testing.T) {
	for _, action := range []string{"deny", "log", "", "ALLOW", "quarantine"} {
		t.Run(action, func(t *testing.T) {
			eng := NewPolicyEngine(testLogger())
			mock := &mockFirewallController{}
			cfg := Config{Enabled: boolPtr(true), ChainName: "TEST"}
			enf := NewEnforcer(eng, mock, cfg, testLogger())

			policy := &api.PolicySnapshot{
				RevisionID:  "rev-bad",
				Fingerprint: "fp-bad",
				Rules: []api.PolicyRule{
					{LegacyAction: legacyAction(action), Protocol: "tcp", SourceCIDR: "10.0.0.0/24", DestinationCIDR: "0.0.0.0/0"},
				},
			}

			applied, err := enf.ApplyFirewallRules(policy, "wg0")
			if err == nil {
				t.Fatal("ApplyFirewallRules() error = nil, want error")
			}
			if applied {
				t.Error("ApplyFirewallRules() applied = true, want false")
			}
			if !errors.Is(err, ErrInvalidRuleset) {
				t.Errorf("error does not wrap ErrInvalidRuleset: %v", err)
			}
			if !strings.Contains(err.Error(), "unsupported action") {
				t.Errorf("error = %v, want one naming the unsupported action", err)
			}
			// The previously installed chain must be left untouched — a revision
			// that does not translate never reaches the backend.
			if len(mock.ensureChainCalls) != 0 {
				t.Errorf("EnsureChain called %d times, want 0", len(mock.ensureChainCalls))
			}
			if len(mock.applyRulesCalls) != 0 {
				t.Errorf("ApplyRules called %d times, want 0", len(mock.applyRulesCalls))
			}
		})
	}
}

func TestEnforcer_TeardownNilFirewall(t *testing.T) {
	eng := NewPolicyEngine(testLogger())
	cfg := Config{Enabled: boolPtr(true), ChainName: "TEST"}
	enf := NewEnforcer(eng, nil, cfg, testLogger())

	err := enf.Teardown()
	if err != nil {
		t.Fatalf("Teardown() error = %v, want nil", err)
	}
}

func TestEnforcer_TeardownSuccess(t *testing.T) {
	eng := NewPolicyEngine(testLogger())
	mock := &mockFirewallController{}
	cfg := Config{Enabled: boolPtr(true), ChainName: "TEST-CHAIN"}
	enf := NewEnforcer(eng, mock, cfg, testLogger())

	err := enf.Teardown()
	if err != nil {
		t.Fatalf("Teardown() error = %v, want nil", err)
	}

	if len(mock.flushChainCalls) != 1 {
		t.Fatalf("FlushChain called %d times, want 1", len(mock.flushChainCalls))
	}
	if mock.flushChainCalls[0] != "TEST-CHAIN" {
		t.Errorf("FlushChain chain = %q, want %q", mock.flushChainCalls[0], "TEST-CHAIN")
	}

	if len(mock.deleteChainCalls) != 1 {
		t.Fatalf("DeleteChain called %d times, want 1", len(mock.deleteChainCalls))
	}
	if mock.deleteChainCalls[0] != "TEST-CHAIN" {
		t.Errorf("DeleteChain chain = %q, want %q", mock.deleteChainCalls[0], "TEST-CHAIN")
	}
}

func TestEnforcer_TeardownFlushError(t *testing.T) {
	eng := NewPolicyEngine(testLogger())
	mock := &mockFirewallController{
		flushChainErr: errors.New("flush failed"),
	}
	cfg := Config{Enabled: boolPtr(true), ChainName: "TEST"}
	enf := NewEnforcer(eng, mock, cfg, testLogger())

	err := enf.Teardown()
	if err == nil {
		t.Fatal("Teardown() error = nil, want error")
	}
	if !errors.Is(err, mock.flushChainErr) {
		t.Errorf("error does not wrap original: %v", err)
	}
	want := "policy: teardown: flush failed"
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
	// DeleteChain should NOT be called if FlushChain fails.
	if len(mock.deleteChainCalls) != 0 {
		t.Errorf("DeleteChain called %d times, want 0 (should not be called after flush error)", len(mock.deleteChainCalls))
	}
}

func TestEnforcer_PreflightDisabled(t *testing.T) {
	eng := NewPolicyEngine(testLogger())
	mock := &mockFirewallController{probeErr: errors.New("operation not permitted")}
	cfg := Config{Enabled: boolPtr(false), ChainName: "TEST"}
	enf := NewEnforcer(eng, mock, cfg, testLogger())

	if err := enf.Preflight(); err != nil {
		t.Fatalf("Preflight() error = %v, want nil (enforcement disabled)", err)
	}
	// A node that was told not to enforce must start on a host that could not
	// enforce anyway, so the backend is never asked.
	if mock.probeCalls != 0 {
		t.Errorf("Probe called %d times, want 0 (disabled)", mock.probeCalls)
	}
}

func TestEnforcer_PreflightNilFirewall(t *testing.T) {
	eng := NewPolicyEngine(testLogger())
	cfg := Config{Enabled: boolPtr(true), ChainName: "TEST"}
	enf := NewEnforcer(eng, nil, cfg, testLogger())

	if err := enf.Preflight(); err != nil {
		t.Fatalf("Preflight() error = %v, want nil (no firewall backend)", err)
	}
}

func TestEnforcer_PreflightProbeSucceeds(t *testing.T) {
	eng := NewPolicyEngine(testLogger())
	mock := &mockFirewallController{}
	cfg := Config{Enabled: boolPtr(true), ChainName: "TEST"}
	enf := NewEnforcer(eng, mock, cfg, testLogger())

	if err := enf.Preflight(); err != nil {
		t.Fatalf("Preflight() error = %v, want nil", err)
	}
	if mock.probeCalls != 1 {
		t.Errorf("Probe called %d times, want 1", mock.probeCalls)
	}
	// The probe must not change kernel state: no chain, no rules.
	if len(mock.ensureChainCalls) != 0 || len(mock.applyRulesCalls) != 0 {
		t.Errorf("Preflight mutated the firewall: %d EnsureChain, %d ApplyRules calls",
			len(mock.ensureChainCalls), len(mock.applyRulesCalls))
	}
}

func TestEnforcer_PreflightProbeError(t *testing.T) {
	eng := NewPolicyEngine(testLogger())
	mock := &mockFirewallController{
		probeErr: errors.New("policy: nftables: probe: operation not permitted"),
	}
	cfg := Config{Enabled: boolPtr(true), ChainName: "TEST"}
	enf := NewEnforcer(eng, mock, cfg, testLogger())

	err := enf.Preflight()
	if err == nil {
		t.Fatal("Preflight() error = nil, want error")
	}
	if !errors.Is(err, mock.probeErr) {
		t.Errorf("error does not wrap the backend error: %v", err)
	}
	want := "policy: preflight: policy: nftables: probe: operation not permitted"
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
}

// reportingFirewall is a mockFirewallController that can report connections.
// It records the sink it is given and, at each ApplyRules, the tags the sink
// already knows.
type reportingFirewall struct {
	mockFirewallController
	sinks          []ConnSink
	tagsAtApply    [][]string
	revisionAtTags []string
}

func (f *reportingFirewall) SetConnSink(sink ConnSink) {
	f.sinks = append(f.sinks, sink)
}

func (f *reportingFirewall) ApplyRules(chain string, rules []FirewallRule) error {
	var tags []string
	revision := ""
	if len(f.sinks) > 0 {
		if cl, ok := f.sinks[len(f.sinks)-1].(*ConnLogger); ok {
			cl.mu.Lock()
			for tag, entry := range cl.current {
				tags = append(tags, tag)
				revision = entry.revisionID
			}
			cl.mu.Unlock()
		}
	}
	slices.Sort(tags)
	f.tagsAtApply = append(f.tagsAtApply, tags)
	f.revisionAtTags = append(f.revisionAtTags, revision)
	return f.mockFirewallController.ApplyRules(chain, rules)
}

// fourRules is a policy whose rules 1 and 3 carry log: true.
func fourRules(revision string) *api.PolicySnapshot {
	return &api.PolicySnapshot{
		RevisionID: revision,
		Rules: []api.PolicyRule{
			{Protocol: "tcp", SourceCIDR: "10.99.0.0/24", DestinationCIDR: "10.99.0.1/32", Ports: &api.PortRange{From: 22, To: 22}},
			{Protocol: "tcp", SourceCIDR: "10.99.0.0/24", DestinationCIDR: "10.99.0.1/32", Ports: &api.PortRange{From: 443, To: 443}, Log: true},
			{Protocol: "udp", SourceCIDR: "10.99.0.0/24", DestinationCIDR: "10.99.0.1/32", Ports: &api.PortRange{From: 53, To: 53}},
			{Protocol: "any", SourceCIDR: "10.99.0.3/32", DestinationCIDR: "10.99.0.1/32", Log: true},
		},
	}
}

func TestEnforcer_TagsLoggedRulesAndAppliesThemFirst(t *testing.T) {
	fw := &reportingFirewall{}
	e := NewEnforcer(NewPolicyEngine(testLogger()), fw, Config{}, testLogger())

	for gen := 1; gen <= 2; gen++ {
		if _, err := e.ApplyFirewallRules(fourRules("R"), "plexd0"); err != nil {
			t.Fatalf("apply %d: ApplyFirewallRules() error = %v", gen, err)
		}
		got := fw.applyRulesCalls[gen-1].Rules
		if len(got) != 5 {
			t.Fatalf("apply %d handed the firewall %d rules, want 5: %+v", gen, len(got), got)
		}
		want := []struct {
			port int
			tag  string
		}{
			{443, fmt.Sprintf("%d/1", gen)},
			{0, fmt.Sprintf("%d/3", gen)},
			{22, ""},
			{53, ""},
		}
		for i, w := range want {
			if got[i].Port != w.port || got[i].LogTag != w.tag || got[i].Action != "allow" {
				t.Errorf("apply %d rule %d = %+v, want port %d and tag %q", gen, i, got[i], w.port, w.tag)
			}
		}
		if got[4].Action != "deny" || got[4].LogTag != "" || got[4].SrcIP != "" {
			t.Errorf("apply %d rule 4 = %+v, want the untagged default deny", gen, got[4])
		}
	}
}

func TestEnforcer_HandsItsConnLoggerTheTagsBeforeTheApply(t *testing.T) {
	fw := &reportingFirewall{}
	e := NewEnforcer(NewPolicyEngine(testLogger()), fw, Config{}, testLogger())

	if len(fw.sinks) != 1 || fw.sinks[0] != ConnSink(e.ConnLogger()) {
		t.Fatalf("NewEnforcer() set the sinks %v, want once the Enforcer's ConnLogger", fw.sinks)
	}
	if _, err := e.ApplyFirewallRules(fourRules("R"), "plexd0"); err != nil {
		t.Fatalf("ApplyFirewallRules() error = %v", err)
	}
	if got := fw.tagsAtApply[0]; !slices.Equal(got, []string{"1/1", "1/3"}) || fw.revisionAtTags[0] != "R" {
		t.Errorf("at ApplyRules the logger knew the tags %v of revision %q, want [1/1 1/3] of R", got, fw.revisionAtTags[0])
	}
	if len(fw.sinks) != 1 {
		t.Errorf("SetConnSink was called %d times, want once", len(fw.sinks))
	}

	// A firewall that cannot report is left alone.
	plain := &mockFirewallController{}
	if NewEnforcer(NewPolicyEngine(testLogger()), plain, Config{}, testLogger()).ConnLogger() == nil {
		t.Error("ConnLogger() = nil for a firewall that cannot report")
	}
}

func TestEnforcer_NoLoggedRulesAppliesUntagged(t *testing.T) {
	for name, policy := range map[string]*api.PolicySnapshot{
		"a nil policy": nil,
		"empty rules":  {RevisionID: "R", Rules: []api.PolicyRule{}},
	} {
		t.Run(name, func(t *testing.T) {
			fw := &reportingFirewall{}
			e := NewEnforcer(NewPolicyEngine(testLogger()), fw, Config{}, testLogger())
			if _, err := e.ApplyFirewallRules(policy, "plexd0"); err != nil {
				t.Fatalf("ApplyFirewallRules() error = %v", err)
			}
			got := fw.applyRulesCalls[0].Rules
			if len(got) != 1 || got[0].Action != "deny" || got[0].LogTag != "" {
				t.Errorf("ApplyRules got %+v, want only the untagged default deny", got)
			}
			if len(fw.tagsAtApply[0]) != 0 {
				t.Errorf("the logger knew the tags %v, want none", fw.tagsAtApply[0])
			}
		})
	}
}

func TestEnforcer_NoGenerationWithoutEnforcement(t *testing.T) {
	disabled := false
	off := NewEnforcer(NewPolicyEngine(testLogger()), &reportingFirewall{}, Config{Enabled: &disabled}, testLogger())
	none := NewEnforcer(NewPolicyEngine(testLogger()), nil, Config{}, testLogger())
	for name, e := range map[string]*Enforcer{"disabled": off, "no firewall": none} {
		if _, err := e.ApplyFirewallRules(fourRules("R"), "plexd0"); err != nil {
			t.Fatalf("%s: ApplyFirewallRules() error = %v", name, err)
		}
		if e.generation != 0 {
			t.Errorf("%s: generation = %d, want 0", name, e.generation)
		}
	}
}

func TestEnforcer_RevertsTheConnLoggerWhenTheApplyFails(t *testing.T) {
	for name, fail := range map[string]func(fw *reportingFirewall){
		"EnsureChain": func(fw *reportingFirewall) { fw.ensureChainErr = errors.New("netlink: busy") },
		"ApplyRules":  func(fw *reportingFirewall) { fw.applyRulesErr = errors.New("netlink: busy") },
	} {
		t.Run(name, func(t *testing.T) {
			fw := &reportingFirewall{}
			e := NewEnforcer(NewPolicyEngine(testLogger()), fw, Config{}, testLogger())
			if _, err := e.ApplyFirewallRules(fourRules("R1"), "plexd0"); err != nil {
				t.Fatalf("first ApplyFirewallRules() error = %v", err)
			}

			fail(fw)
			for i := 0; i < 2; i++ {
				if _, err := e.ApplyFirewallRules(fourRules("R2"), "plexd0"); err == nil {
					t.Fatal("ApplyFirewallRules() error = nil, want the injected failure")
				}
			}

			cl := e.ConnLogger()
			cl.mu.Lock()
			_, installed := cl.current["1/1"]
			_, failed := cl.current["3/1"]
			cl.mu.Unlock()
			if !installed || failed {
				t.Errorf("after two failed applies the logger holds tag 1/1: %v and tag 3/1: %v, want true and false", installed, failed)
			}
		})
	}

	// A successful apply keeps its tags.
	fw := &reportingFirewall{}
	e := NewEnforcer(NewPolicyEngine(testLogger()), fw, Config{}, testLogger())
	for range 2 {
		if _, err := e.ApplyFirewallRules(fourRules("R"), "plexd0"); err != nil {
			t.Fatalf("ApplyFirewallRules() error = %v", err)
		}
	}
	cl := e.ConnLogger()
	cl.mu.Lock()
	_, current := cl.current["2/1"]
	_, previous := cl.previous["1/1"]
	cl.mu.Unlock()
	if !current || !previous {
		t.Errorf("after two successful applies the logger holds 2/1: %v and previously 1/1: %v, want both", current, previous)
	}
}

func TestEnforcer_AdmitsTCPDialWithoutEnforcement(t *testing.T) {
	src := netip.MustParseAddr("10.99.0.1")
	dst := netip.MustParseAddrPort("10.99.0.2:9022")
	enforcing := Config{Enabled: boolPtr(true), ChainName: "TEST-CHAIN"}

	disabled := NewEnforcer(NewPolicyEngine(testLogger()), &mockFirewallController{}, Config{Enabled: boolPtr(false), ChainName: "TEST-CHAIN"}, testLogger())
	_, _ = disabled.ApplyFirewallRules(nil, "wg0")
	noBackend := NewEnforcer(NewPolicyEngine(testLogger()), nil, enforcing, testLogger())
	_, _ = noBackend.ApplyFirewallRules(nil, "wg0")
	beforeApply := NewEnforcer(NewPolicyEngine(testLogger()), &mockFirewallController{}, enforcing, testLogger())
	tornDown := NewEnforcer(NewPolicyEngine(testLogger()), &mockFirewallController{}, enforcing, testLogger())
	if _, err := tornDown.ApplyFirewallRules(nil, "wg0"); err != nil {
		t.Fatalf("ApplyFirewallRules: %v", err)
	}
	if err := tornDown.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	for name, enf := range map[string]*Enforcer{
		"enforcement disabled": disabled,
		"nil firewall":         noBackend,
		"before any apply":     beforeApply,
		"after Teardown":       tornDown,
	} {
		if admitted, enforced := enf.AdmitsTCPDial(src, dst); !admitted || enforced {
			t.Errorf("%s: AdmitsTCPDial = (%v, %v), want (true, false)", name, admitted, enforced)
		}
		if admitted, enforced := enf.AdmitsUDPDial(src, dst); !admitted || enforced {
			t.Errorf("%s: AdmitsUDPDial = (%v, %v), want (true, false)", name, admitted, enforced)
		}
	}
}

func TestEnforcer_AdmitsTCPDialDefaultDenyAdmitsNothing(t *testing.T) {
	enf := NewEnforcer(NewPolicyEngine(testLogger()), &mockFirewallController{}, Config{Enabled: boolPtr(true), ChainName: "TEST-CHAIN"}, testLogger())
	if _, err := enf.ApplyFirewallRules(nil, "wg0"); err != nil {
		t.Fatalf("ApplyFirewallRules: %v", err)
	}
	if admitted, enforced := enf.AdmitsTCPDial(netip.MustParseAddr("10.99.0.1"), netip.MustParseAddrPort("10.99.0.2:9022")); admitted || !enforced {
		t.Errorf("AdmitsTCPDial = (%v, %v) under the default deny alone, want (false, true)", admitted, enforced)
	}
}

func TestEnforcer_AdmitsTCPDialMatchesTheInstalledRules(t *testing.T) {
	mock := &mockFirewallController{}
	enf := NewEnforcer(NewPolicyEngine(testLogger()), mock, Config{Enabled: boolPtr(true), ChainName: "TEST-CHAIN"}, testLogger())
	allow := &api.PolicySnapshot{
		RevisionID:  "rev-1",
		Fingerprint: "fp-1",
		Rules: []api.PolicyRule{
			{Protocol: "tcp", SourceCIDR: "10.99.0.0/24", DestinationCIDR: "10.99.0.0/24", Ports: &api.PortRange{From: 9000, To: 9100}},
		},
	}
	if _, err := enf.ApplyFirewallRules(allow, "wg0"); err != nil {
		t.Fatalf("ApplyFirewallRules: %v", err)
	}

	src := netip.MustParseAddr("10.99.0.1")
	tests := []struct {
		dst          string
		wantAdmitted bool
	}{
		{"10.99.0.2:9022", true},
		{"10.99.0.2:22", false},
		{"[fd00:99::2]:9022", false},
	}
	for _, tt := range tests {
		if admitted, enforced := enf.AdmitsTCPDial(src, netip.MustParseAddrPort(tt.dst)); admitted != tt.wantAdmitted || !enforced {
			t.Errorf("AdmitsTCPDial(%s, %s) = (%v, %v), want (%v, true)", src, tt.dst, admitted, enforced, tt.wantAdmitted)
		}
	}

	// A ruleset the backend refuses leaves the one installed before in force,
	// and so in the answer.
	mock.applyRulesErr = errors.New("netlink: refused")
	if _, err := enf.ApplyFirewallRules(nil, "wg0"); err == nil {
		t.Fatal("ApplyFirewallRules with a refusing backend: nil error, want the refusal")
	}
	if admitted, enforced := enf.AdmitsTCPDial(src, netip.MustParseAddrPort("10.99.0.2:9022")); !admitted || !enforced {
		t.Errorf("AdmitsTCPDial after a refused apply = (%v, %v), want (true, true) from the ruleset still installed", admitted, enforced)
	}
}

// A UDP dial matches the allow rules for udp and for every protocol, never a
// tcp rule's; the protocol "any" of a policy rule compiles to a FirewallRule
// without a protocol.
func TestEnforcer_AdmitsUDPDialMatchesTheInstalledRules(t *testing.T) {
	src := netip.MustParseAddr("10.99.0.1")
	dst := netip.MustParseAddrPort("10.99.0.2:9053")
	ports := &api.PortRange{From: 9000, To: 9100}
	snapshot := func(rule api.PolicyRule) *api.PolicySnapshot {
		return &api.PolicySnapshot{RevisionID: "rev-1", Fingerprint: "fp-1", Rules: []api.PolicyRule{rule}}
	}
	for _, tc := range []struct {
		name             string
		policy           *api.PolicySnapshot // nil installs the default deny alone
		proto            string              // the Protocol of the compiled allow rule
		wantUDP, wantTCP bool
	}{
		{"a udp allow rule", snapshot(api.PolicyRule{Protocol: "udp", SourceCIDR: "10.99.0.0/24", DestinationCIDR: "10.99.0.0/24", Ports: ports}), "udp", true, false},
		{"a tcp allow rule", snapshot(api.PolicyRule{Protocol: "tcp", SourceCIDR: "10.99.0.0/24", DestinationCIDR: "10.99.0.0/24", Ports: ports}), "tcp", false, true},
		{"a rule without a protocol", snapshot(api.PolicyRule{Protocol: "any", SourceCIDR: "10.99.0.0/24", DestinationCIDR: "10.99.0.0/24"}), "", true, true},
		{"the default deny alone", nil, "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enf := NewEnforcer(NewPolicyEngine(testLogger()), &mockFirewallController{}, Config{Enabled: boolPtr(true), ChainName: "TEST-CHAIN"}, testLogger())
			if _, err := enf.ApplyFirewallRules(tc.policy, "wg0"); err != nil {
				t.Fatalf("ApplyFirewallRules: %v", err)
			}
			if tc.policy != nil {
				if got := enf.installedRules[0]; got.Action != "allow" || got.Protocol != tc.proto {
					t.Fatalf("installed rule = %+v, want an allow rule with Protocol %q", got, tc.proto)
				}
			}
			if admitted, enforced := enf.AdmitsUDPDial(src, dst); admitted != tc.wantUDP || !enforced {
				t.Errorf("AdmitsUDPDial(%s, %s) = (%v, %v), want (%v, true)", src, dst, admitted, enforced, tc.wantUDP)
			}
			if admitted, enforced := enf.AdmitsTCPDial(src, dst); admitted != tc.wantTCP || !enforced {
				t.Errorf("AdmitsTCPDial(%s, %s) = (%v, %v), want (%v, true)", src, dst, admitted, enforced, tc.wantTCP)
			}
		})
	}

	// A udp rule admits a UDP dial only to its ports and its addresses.
	enf := NewEnforcer(NewPolicyEngine(testLogger()), &mockFirewallController{}, Config{Enabled: boolPtr(true), ChainName: "TEST-CHAIN"}, testLogger())
	if _, err := enf.ApplyFirewallRules(snapshot(api.PolicyRule{Protocol: "udp", SourceCIDR: "10.99.0.0/24", DestinationCIDR: "10.99.0.0/24", Ports: ports}), "wg0"); err != nil {
		t.Fatalf("ApplyFirewallRules: %v", err)
	}
	for _, tt := range []struct {
		dst          string
		wantAdmitted bool
	}{
		{"10.99.0.2:9053", true},
		{"10.99.0.2:53", false},
		{"[fd00:99::2]:9053", false},
	} {
		if admitted, enforced := enf.AdmitsUDPDial(src, netip.MustParseAddrPort(tt.dst)); admitted != tt.wantAdmitted || !enforced {
			t.Errorf("AdmitsUDPDial(%s, %s) = (%v, %v), want (%v, true)", src, tt.dst, admitted, enforced, tt.wantAdmitted)
		}
	}
}

// transitFirewall is a mockFirewallController that implements
// TransitController. It records every SetTransit call, keeps the modes as a
// backend does, and records at each ApplyRules the modes it held then.
type transitFirewall struct {
	mockFirewallController
	transitCalls []transitCall
	modes        map[string]TransitMode
	modesAtApply []map[string]TransitMode
}

// transitCall is one SetTransit call.
type transitCall struct {
	iface string
	mode  TransitMode
}

func (f *transitFirewall) SetTransit(iface string, mode TransitMode) {
	f.transitCalls = append(f.transitCalls, transitCall{iface, mode})
	if f.modes == nil {
		f.modes = make(map[string]TransitMode)
	}
	if mode == TransitUnset {
		delete(f.modes, iface)
		return
	}
	f.modes[iface] = mode
}

func (f *transitFirewall) ApplyRules(chain string, rules []FirewallRule) error {
	modes := make(map[string]TransitMode, len(f.modes))
	for iface, mode := range f.modes {
		modes[iface] = mode
	}
	f.modesAtApply = append(f.modesAtApply, modes)
	return f.mockFirewallController.ApplyRules(chain, rules)
}

// transitPolicy is a policy with one rule and a fingerprint.
func transitPolicy(fingerprint string) *api.PolicySnapshot {
	return &api.PolicySnapshot{
		RevisionID:  "rev-" + fingerprint,
		Fingerprint: fingerprint,
		Rules: []api.PolicyRule{
			{Protocol: "tcp", SourceCIDR: "10.99.0.0/24", DestinationCIDR: "10.99.0.1/32", Ports: &api.PortRange{From: 22, To: 22}},
		},
	}
}

// heldTransit returns the mode the Enforcer holds for iface.
func heldTransit(e *Enforcer, iface string) TransitMode {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.transit[iface]
}

// The mode the Enforcer holds makes no backend call; a new one goes to the
// backend and the installed ruleset is applied again, the same rules with
// the new mode.
func TestEnforcer_SetTransitAppliesTheInstalledRulesetAgain(t *testing.T) {
	fw := &transitFirewall{}
	e := NewEnforcer(NewPolicyEngine(testLogger()), fw, Config{}, testLogger())
	e.Sync(transitPolicy("fp-1"), "plexd0")
	before := e.Status()

	if err := e.SetTransit("plexd0", TransitUnset); err != nil {
		t.Fatalf("SetTransit(TransitUnset) error = %v", err)
	}
	if len(fw.transitCalls) != 0 || len(fw.applyRulesCalls) != 1 {
		t.Fatalf("SetTransit of the held mode: %d SetTransit and %d ApplyRules calls, want none beyond the Sync's apply", len(fw.transitCalls), len(fw.applyRulesCalls))
	}

	if err := e.SetTransit("plexd0", TransitForward); err != nil {
		t.Fatalf("SetTransit(TransitForward) error = %v", err)
	}
	if want := []transitCall{{"plexd0", TransitForward}}; !slices.Equal(fw.transitCalls, want) {
		t.Errorf("SetTransit calls = %v, want %v", fw.transitCalls, want)
	}
	if len(fw.applyRulesCalls) != 2 {
		t.Fatalf("ApplyRules called %d times, want 2: the Sync's and SetTransit's", len(fw.applyRulesCalls))
	}
	if got, want := fw.applyRulesCalls[1], fw.applyRulesCalls[0]; got.Chain != want.Chain || !slices.Equal(got.Rules, want.Rules) {
		t.Errorf("SetTransit applied %+v, want the installed ruleset %+v", got, want)
	}
	if got := fw.modesAtApply[1]; len(got) != 1 || got["plexd0"] != TransitForward {
		t.Errorf("the apply carried the modes %v, want plexd0 at TransitForward", got)
	}
	if got := heldTransit(e, "plexd0"); got != TransitForward {
		t.Errorf("held mode = %d, want TransitForward", got)
	}
	if after := e.Status(); !after.sameReportedState(before) || after.Received.Fingerprint != "fp-1" {
		t.Errorf("Status changed from %+v to %+v", before, after)
	}

	if err := e.SetTransit("plexd0", TransitForward); err != nil {
		t.Fatalf("second SetTransit(TransitForward) error = %v", err)
	}
	if len(fw.transitCalls) != 1 || len(fw.applyRulesCalls) != 2 {
		t.Errorf("SetTransit of the held mode: %d SetTransit and %d ApplyRules calls, want 1 and 2", len(fw.transitCalls), len(fw.applyRulesCalls))
	}

	t.Log("TransitUnset goes to the backend and applies the ruleset again as well")
	if err := e.SetTransit("plexd0", TransitUnset); err != nil {
		t.Fatalf("SetTransit(TransitUnset) error = %v", err)
	}
	if len(fw.applyRulesCalls) != 3 || len(fw.modesAtApply[2]) != 0 {
		t.Errorf("after TransitUnset: %d ApplyRules calls, modes %v; want 3 and none", len(fw.applyRulesCalls), fw.modesAtApply[len(fw.modesAtApply)-1])
	}
}

// Without an installed ruleset the backend learns the mode and the next
// apply carries it.
func TestEnforcer_SetTransitBeforeAnyApply(t *testing.T) {
	fw := &transitFirewall{}
	e := NewEnforcer(NewPolicyEngine(testLogger()), fw, Config{}, testLogger())

	if err := e.SetTransit("plexd0", TransitBlock); err != nil {
		t.Fatalf("SetTransit(TransitBlock) error = %v", err)
	}
	if len(fw.transitCalls) != 1 || len(fw.applyRulesCalls) != 0 || len(fw.ensureChainCalls) != 0 {
		t.Fatalf("SetTransit: %d SetTransit, %d EnsureChain and %d ApplyRules calls, want 1, 0 and 0", len(fw.transitCalls), len(fw.ensureChainCalls), len(fw.applyRulesCalls))
	}
	if _, err := e.ApplyFirewallRules(nil, "plexd0"); err != nil {
		t.Fatalf("ApplyFirewallRules() error = %v", err)
	}
	if got := fw.modesAtApply[0]; got["plexd0"] != TransitBlock {
		t.Errorf("the first apply carried the modes %v, want plexd0 at TransitBlock", got)
	}
}

// A failed apply hands the backend the old mode back, keeps the held mode
// and returns the error behind "policy: transit:"; the next call with the
// new mode applies again.
func TestEnforcer_SetTransitFailedApplyKeepsTheOldMode(t *testing.T) {
	fw := &transitFirewall{}
	e := NewEnforcer(NewPolicyEngine(testLogger()), fw, Config{}, testLogger())
	if _, err := e.ApplyFirewallRules(nil, "plexd0"); err != nil {
		t.Fatalf("ApplyFirewallRules() error = %v", err)
	}

	fw.applyRulesErr = errors.New("netlink: busy")
	err := e.SetTransit("plexd0", TransitForward)
	if err == nil || !errors.Is(err, fw.applyRulesErr) {
		t.Fatalf("SetTransit() error = %v, want one wrapping %v", err, fw.applyRulesErr)
	}
	if want := "policy: transit: policy: enforce: netlink: busy"; err.Error() != want {
		t.Errorf("SetTransit() error = %q, want %q", err.Error(), want)
	}
	if want := []transitCall{{"plexd0", TransitForward}, {"plexd0", TransitUnset}}; !slices.Equal(fw.transitCalls, want) {
		t.Errorf("SetTransit calls = %v, want %v: the new mode, then the old one back", fw.transitCalls, want)
	}
	if len(fw.modes) != 0 {
		t.Errorf("the backend holds the modes %v, want none", fw.modes)
	}
	if got := heldTransit(e, "plexd0"); got != TransitUnset {
		t.Errorf("held mode = %d, want TransitUnset", got)
	}

	fw.applyRulesErr = nil
	if err := e.SetTransit("plexd0", TransitForward); err != nil {
		t.Fatalf("SetTransit() after the failure error = %v", err)
	}
	if n := len(fw.applyRulesCalls); n != 3 || fw.modesAtApply[n-1]["plexd0"] != TransitForward {
		t.Errorf("after the retry: %d ApplyRules calls, last modes %v; want 3 and plexd0 at TransitForward", n, fw.modesAtApply[n-1])
	}
	if got := heldTransit(e, "plexd0"); got != TransitForward {
		t.Errorf("held mode = %d, want TransitForward", got)
	}
}

// A closed Enforcer, one with enforcement disabled and one whose backend is
// no TransitController return nil without a backend call; the latter two
// and one without a backend record the mode.
func TestEnforcer_SetTransitWithoutABackendCall(t *testing.T) {
	closedFW := &transitFirewall{}
	closed := NewEnforcer(NewPolicyEngine(testLogger()), closedFW, Config{}, testLogger())
	if _, err := closed.ApplyFirewallRules(nil, "plexd0"); err != nil {
		t.Fatalf("ApplyFirewallRules() error = %v", err)
	}
	if err := closed.Teardown(); err != nil {
		t.Fatalf("Teardown() error = %v", err)
	}
	if err := closed.SetTransit("plexd0", TransitForward); err != nil {
		t.Errorf("closed: SetTransit() error = %v, want nil", err)
	}
	if len(closedFW.transitCalls) != 0 || len(closedFW.applyRulesCalls) != 1 {
		t.Errorf("closed: %d SetTransit and %d ApplyRules calls, want 0 and 1", len(closedFW.transitCalls), len(closedFW.applyRulesCalls))
	}

	disabledFW := &transitFirewall{}
	disabled := NewEnforcer(NewPolicyEngine(testLogger()), disabledFW, Config{Enabled: boolPtr(false)}, testLogger())
	plain := &mockFirewallController{}
	noTransit := NewEnforcer(NewPolicyEngine(testLogger()), plain, Config{}, testLogger())
	if _, err := noTransit.ApplyFirewallRules(nil, "plexd0"); err != nil {
		t.Fatalf("ApplyFirewallRules() error = %v", err)
	}
	noBackend := NewEnforcer(NewPolicyEngine(testLogger()), nil, Config{}, testLogger())

	for name, e := range map[string]*Enforcer{
		"enforcement disabled": disabled,
		"no TransitController": noTransit,
		"no backend":           noBackend,
	} {
		if err := e.SetTransit("plexd0", TransitForward); err != nil {
			t.Errorf("%s: SetTransit() error = %v, want nil", name, err)
		}
		if got := heldTransit(e, "plexd0"); got != TransitForward {
			t.Errorf("%s: held mode = %d, want TransitForward", name, got)
		}
	}
	if len(disabledFW.transitCalls) != 0 || len(disabledFW.ensureChainCalls) != 0 || len(disabledFW.applyRulesCalls) != 0 {
		t.Errorf("enforcement disabled: %d SetTransit, %d EnsureChain and %d ApplyRules calls, want none", len(disabledFW.transitCalls), len(disabledFW.ensureChainCalls), len(disabledFW.applyRulesCalls))
	}
	if len(plain.ensureChainCalls) != 1 || len(plain.applyRulesCalls) != 1 {
		t.Errorf("no TransitController: %d EnsureChain and %d ApplyRules calls, want only the first apply's", len(plain.ensureChainCalls), len(plain.applyRulesCalls))
	}
}

// The backend keeps the mode, so Withdraw's apply and that of a later Sync
// carry the transit rules of the mode held.
func TestEnforcer_WithdrawAndSyncKeepTheTransitMode(t *testing.T) {
	fw := &transitFirewall{}
	e := NewEnforcer(NewPolicyEngine(testLogger()), fw, Config{}, testLogger())
	e.Sync(transitPolicy("fp-1"), "plexd0")
	if err := e.SetTransit("plexd0", TransitForward); err != nil {
		t.Fatalf("SetTransit() error = %v", err)
	}

	if err := e.Withdraw("plexd0"); err != nil {
		t.Fatalf("Withdraw() error = %v", err)
	}
	e.Sync(transitPolicy("fp-2"), "plexd0")

	if len(fw.applyRulesCalls) != 4 {
		t.Fatalf("ApplyRules called %d times, want 4: Sync, SetTransit, Withdraw, Sync", len(fw.applyRulesCalls))
	}
	if rules := fw.applyRulesCalls[2].Rules; len(rules) != 1 || rules[0].Action != "deny" {
		t.Errorf("Withdraw applied %+v, want the default deny alone", rules)
	}
	for i, name := range map[int]string{2: "Withdraw", 3: "the later Sync"} {
		if got := fw.modesAtApply[i]; len(got) != 1 || got["plexd0"] != TransitForward {
			t.Errorf("%s's apply carried the modes %v, want plexd0 at TransitForward", name, got)
		}
	}
	if len(fw.transitCalls) != 1 {
		t.Errorf("SetTransit called %d times on the backend, want once", len(fw.transitCalls))
	}
	if got := heldTransit(e, "plexd0"); got != TransitForward {
		t.Errorf("held mode = %d, want TransitForward", got)
	}
}
