//go:build darwin

package policy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

// PFController is the macOS FirewallController the enforcer is handed, it
// judges what the devices of a provider send, it reports what its logged rules
// admit, and it counts what the block lines of its chains drop.
var (
	_ FirewallController = (*PFController)(nil)
	_ DeviceFirewall     = (*PFController)(nil)
	_ ConnReporter       = (*PFController)(nil)
	_ DropCounter        = (*PFController)(nil)
)

// natController mirrors bridge.NATController. The contract is checked against
// a local copy because internal/policy must not import internal/bridge: the
// bridge package already depends on this one.
type natController interface {
	AddNATMasquerade(string) error
	RemoveNATMasquerade(string) error
}

var _ natController = (*PFController)(nil)

// meshSourceRewriter mirrors bridge.MeshSourceRewriter, checked against a
// local copy for the reason natController is.
type meshSourceRewriter interface {
	AddMeshSourceRewrite(fromIface, meshIface string) error
	RemoveMeshSourceRewrite(fromIface, meshIface string) error
	ResetMeshSourceRewrite() error
}

var _ meshSourceRewriter = (*PFController)(nil)

// newTestPFController returns a controller whose pfctl invocations are
// recorded instead of run.
func newTestPFController(t *testing.T) (*PFController, *recordingRunner) {
	t.Helper()

	runner := newRecordingRunner()
	ctrl := NewPFController(testLogger())
	ctrl.run = runner.Run
	return ctrl, runner
}

// pfKey builds the answer-map key for a pfctl invocation.
func pfKey(args ...string) string {
	return commandKey(pfctlPath, args...)
}

var (
	loadKey   = pfKey("-a", pfAnchor, "-f", "-")
	enableKey = pfKey("-E")
	flushKey  = pfKey("-a", pfAnchor, "-F", "all")
)

const (
	// okRules and okNAT are what pfctl prints for Apple's stock /etc/pf.conf.
	// The scrub-anchor line carries the filter form as a substring, which is
	// why Probe matches per line.
	okRules = "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n"
	okNAT   = "nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all\n"

	// tokenOut is what pfctl -E prints on a Mac without ALTQ support.
	tokenOut = "No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : 13971906727590307623\n"
)

// sixRules covers every field combination renderRule handles for IPv4: both
// actions, each protocol and none, a prefix and a bare address on either side,
// a single port and a range, and the wildcard prefix on both sides.
var sixRules = []FirewallRule{
	{Interface: "utun4", SrcIP: "10.0.0.0/24", DstIP: "10.1.0.5", Port: 443, Protocol: "tcp", Action: "allow"},
	{Interface: "utun4", SrcIP: "10.0.0.0/24", DstIP: "10.1.0.0/24", Port: 53, PortTo: 60, Protocol: "udp", Action: "allow"},
	{Interface: "utun4", SrcIP: "10.0.0.0/24", DstIP: "10.1.0.0/24", Protocol: "icmp", Action: "allow"},
	{Interface: "utun4", SrcIP: "10.0.0.9", DstIP: "10.1.0.0/24", Action: "allow"},
	{Interface: "utun4", SrcIP: "10.0.0.9/32", DstIP: "0.0.0.0/0", Action: "deny"},
	{Interface: "utun4", SrcIP: "0.0.0.0/0", DstIP: "0.0.0.0/0", Action: "deny"},
}

// sixRulesText is the anchor sixRules renders to in chain plexd-mesh: the
// relay probe line and the two round-trip probe lines for utun4, then every
// line of each rule in order.
const sixRulesText = pfHeader +
	"# chain plexd-mesh\n" +
	"pass out quick on utun4 proto udp from (utun4) to any port 9 no state\n" +
	"pass out quick on utun4 proto udp from (utun4) to any port 7911 no state\n" +
	"pass in quick on utun4 proto udp from any to (utun4) port 7911 no state\n" +
	// tcp 443
	"pass in quick on utun4 inet proto tcp from 10.0.0.0/24 to 10.1.0.5 port 443 no state\n" +
	"pass out quick on utun4 inet proto tcp from 10.0.0.0/24 to 10.1.0.5 port 443 keep state\n" +
	"pass out quick on utun4 inet proto tcp from 10.1.0.5 port 443 to 10.0.0.0/24 flags A/A no state\n" +
	"pass out quick on utun4 inet proto icmp from 10.1.0.5 to 10.0.0.0/24 icmp-type { echorep, unreach, timex, paramprob } no state\n" +
	// udp 53-60
	"pass in quick on utun4 inet proto udp from 10.0.0.0/24 to 10.1.0.0/24 port 53:60 no state\n" +
	"pass out quick on utun4 inet proto udp from 10.0.0.0/24 to 10.1.0.0/24 port 53:60 no state\n" +
	"pass out quick on utun4 inet proto udp from 10.1.0.0/24 port 53:60 to 10.0.0.0/24 no state\n" +
	"pass out quick on utun4 inet proto icmp from 10.1.0.0/24 to 10.0.0.0/24 icmp-type { echorep, unreach, timex, paramprob } no state\n" +
	// icmp
	"pass in quick on utun4 inet proto icmp from 10.0.0.0/24 to 10.1.0.0/24 no state\n" +
	"pass out quick on utun4 inet proto icmp from 10.0.0.0/24 to 10.1.0.0/24 no state\n" +
	"pass out quick on utun4 inet proto icmp from 10.1.0.0/24 to 10.0.0.0/24 icmp-type { echorep, unreach, timex, paramprob } no state\n" +
	// any protocol
	"pass in quick on utun4 inet from 10.0.0.9 to 10.1.0.0/24 no state\n" +
	"pass out quick on utun4 inet proto tcp from 10.0.0.9 to 10.1.0.0/24 keep state\n" +
	"pass out quick on utun4 inet from 10.0.0.9 to 10.1.0.0/24 no state\n" +
	"pass out quick on utun4 inet proto tcp from 10.1.0.0/24 to 10.0.0.9 flags A/A no state\n" +
	"pass out quick on utun4 inet proto udp from 10.1.0.0/24 to 10.0.0.9 no state\n" +
	"pass out quick on utun4 inet proto icmp from 10.1.0.0/24 to 10.0.0.9 icmp-type { echorep, unreach, timex, paramprob } no state\n" +
	// the deny from 10.0.0.9/32
	"block in quick on utun4 inet from 10.0.0.9/32 to any label \"plexd-default-deny\"\n" +
	"block out quick on utun4 inet from 10.0.0.9/32 to any label \"plexd-default-deny\"\n" +
	// the IPv4 wildcard deny, whose source is not empty
	"block in quick on utun4 inet from any to any label \"plexd-default-deny\"\n" +
	"block out quick on utun4 inet from any to any label \"plexd-default-deny\"\n"

// checkCalls asserts that exactly the wanted pfctl invocations ran, in order,
// with the wanted arguments and stdin. Every test pins the whole list: a
// spurious call would reload the anchor or take another pf reference.
func checkCalls(t *testing.T, runner *recordingRunner, want ...runnerCall) {
	t.Helper()

	got := runner.callsFor(pfctlPath)
	if len(got) != len(want) {
		t.Fatalf("pfctl calls = %d, want %d: %+v", len(got), len(want), got)
	}
	for i := range got {
		if !slices.Equal(got[i].Args, want[i].Args) {
			t.Errorf("call %d args = %v, want %v", i, got[i].Args, want[i].Args)
		}
		if got[i].Stdin != want[i].Stdin {
			t.Errorf("call %d stdin =\n%q\nwant\n%q", i, got[i].Stdin, want[i].Stdin)
		}
	}
}

// seedProbe answers the two reads Probe runs with what pfctl prints for
// Apple's stock /etc/pf.conf. AddNATMasquerade probes before its first load,
// so every test that configures NAT needs them.
func seedProbe(runner *recordingRunner) {
	runner.outputs[pfKey("-s", "rules")] = []byte(okRules)
	runner.outputs[pfKey("-s", "nat")] = []byte(okNAT)
}

// probeCalls are those two reads, in the order Probe runs them.
var probeCalls = []runnerCall{
	{Args: []string{"-s", "rules"}},
	{Args: []string{"-s", "nat"}},
}

func TestPFController_Probe_OK(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[pfKey("-s", "rules")] = []byte(okRules)
	runner.outputs[pfKey("-s", "nat")] = []byte(okNAT)

	if err := ctrl.Probe(); err != nil {
		t.Fatalf("Probe() error = %v, want nil", err)
	}

	checkCalls(t, runner,
		runnerCall{Args: []string{"-s", "rules"}},
		runnerCall{Args: []string{"-s", "nat"}},
	)
}

func TestPFController_Probe_NotRoot(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[pfKey("-s", "rules")] = []byte("pfctl: /dev/pf: Permission denied")
	runner.errs[pfKey("-s", "rules")] = errors.New("exit status 1")

	err := ctrl.Probe()
	want := `policy: pf: probe: /sbin/pfctl -s rules: exit status 1: pfctl: /dev/pf: Permission denied (policy enforcement on macOS requires root)`
	if err == nil || err.Error() != want {
		t.Fatalf("Probe() error = %v, want %q", err, want)
	}

	checkCalls(t, runner, runnerCall{Args: []string{"-s", "rules"}})
}

func TestPFController_Probe_MissingFilterAnchor(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[pfKey("-s", "rules")] = []byte("scrub-anchor \"com.apple/*\" all fragment reassemble\n")

	err := ctrl.Probe()
	want := `policy: pf: probe: the main ruleset does not reference anchor "com.apple/*"; restore /etc/pf.conf and run pfctl -f /etc/pf.conf`
	if err == nil || err.Error() != want {
		t.Fatalf("Probe() error = %v, want %q", err, want)
	}
}

func TestPFController_Probe_MissingNATAnchor(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[pfKey("-s", "rules")] = []byte(okRules)
	runner.outputs[pfKey("-s", "nat")] = []byte("rdr-anchor \"com.apple/*\" all\n")

	err := ctrl.Probe()
	want := `policy: pf: probe: the main ruleset does not reference nat-anchor "com.apple/*"; restore /etc/pf.conf and run pfctl -f /etc/pf.conf`
	if err == nil || err.Error() != want {
		t.Fatalf("Probe() error = %v, want %q", err, want)
	}
}

func TestPFController_Probe_EmptyOutput(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[pfKey("-s", "rules")] = []byte("")
	runner.outputs[pfKey("-s", "nat")] = []byte("")

	err := ctrl.Probe()
	want := `policy: pf: probe: the main ruleset does not reference anchor "com.apple/*"; restore /etc/pf.conf and run pfctl -f /etc/pf.conf`
	if err == nil || err.Error() != want {
		t.Fatalf("Probe() error = %v, want %q", err, want)
	}
}

func TestPFController_EnsureChain_LoadsAndEnables(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)

	if err := ctrl.EnsureChain("plexd-mesh"); err != nil {
		t.Fatalf("EnsureChain() error = %v, want nil", err)
	}

	checkCalls(t, runner,
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "# chain plexd-mesh\n"},
		runnerCall{Args: []string{"-E"}},
	)
	if ctrl.token != "13971906727590307623" {
		t.Errorf("token = %q, want %q", ctrl.token, "13971906727590307623")
	}
}

func TestPFController_EnsureChain_Repeat(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)

	if err := ctrl.EnsureChain("plexd-mesh"); err != nil {
		t.Fatalf("EnsureChain() error = %v, want nil", err)
	}
	if err := ctrl.EnsureChain("plexd-mesh"); err != nil {
		t.Fatalf("EnsureChain() repeat error = %v, want nil", err)
	}

	checkCalls(t, runner,
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "# chain plexd-mesh\n"},
		runnerCall{Args: []string{"-E"}},
	)
}

func TestPFController_EnsureChain_EmptyName(t *testing.T) {
	ctrl, runner := newTestPFController(t)

	err := ctrl.EnsureChain("")
	want := "policy: pf: ensure chain: chain name is empty"
	if err == nil || err.Error() != want {
		t.Fatalf("EnsureChain() error = %v, want %q", err, want)
	}

	checkCalls(t, runner)
}

func TestPFController_EnsureChain_LoadFails(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[loadKey] = []byte("pfctl: /dev/pf: Permission denied")
	runner.errs[loadKey] = errors.New("exit status 1")

	err := ctrl.EnsureChain("plexd-mesh")
	want := `policy: pf: ensure chain: /sbin/pfctl -a com.apple/plexd -f -: exit status 1: pfctl: /dev/pf: Permission denied (policy enforcement on macOS requires root)`
	if err == nil || err.Error() != want {
		t.Fatalf("EnsureChain() error = %v, want %q", err, want)
	}

	checkCalls(t, runner,
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "# chain plexd-mesh\n"},
	)

	// The failed chain was rolled back, so tearing it down is a no-op.
	if err := ctrl.DeleteChain("plexd-mesh"); err != nil {
		t.Fatalf("DeleteChain() error = %v, want nil", err)
	}
	checkCalls(t, runner,
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "# chain plexd-mesh\n"},
	)
}

func TestPFController_EnsureChain_NoToken(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte("pf enabled\n")

	err := ctrl.EnsureChain("plexd-mesh")
	want := `policy: pf: ensure chain: pfctl -E printed no token: "pf enabled"`
	if err == nil || err.Error() != want {
		t.Fatalf("EnsureChain() error = %v, want %q", err, want)
	}
	if _, ok := ctrl.chains["plexd-mesh"]; ok {
		t.Error("chain plexd-mesh is still known after a failed EnsureChain")
	}
}

func TestPFController_ApplyRules_Render(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)

	if err := ctrl.EnsureChain("plexd-mesh"); err != nil {
		t.Fatalf("EnsureChain() error = %v, want nil", err)
	}
	if err := ctrl.ApplyRules("plexd-mesh", sixRules); err != nil {
		t.Fatalf("ApplyRules() error = %v, want nil", err)
	}

	checkCalls(t, runner,
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "# chain plexd-mesh\n"},
		runnerCall{Args: []string{"-E"}},
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: sixRulesText},
	)
}

func TestPFController_ApplyRules_ImplicitChain(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)

	if err := ctrl.ApplyRules("plexd-mesh", sixRules); err != nil {
		t.Fatalf("ApplyRules() error = %v, want nil", err)
	}

	checkCalls(t, runner,
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: sixRulesText},
		runnerCall{Args: []string{"-E"}},
	)
}

func TestPFController_ApplyRules_TwoInterfaces(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)

	rules := []FirewallRule{
		{Interface: "utun4", SrcIP: "10.0.0.0/24", Action: "allow"},
		{Interface: "utun5", SrcIP: "10.0.0.0/24", Action: "allow"},
		{Interface: "utun4", SrcIP: "10.0.0.9", Action: "deny"},
	}
	if err := ctrl.ApplyRules("plexd-mesh", rules); err != nil {
		t.Fatalf("ApplyRules() error = %v, want nil", err)
	}

	want := pfHeader +
		"# chain plexd-mesh\n" +
		"pass out quick on utun4 proto udp from (utun4) to any port 9 no state\n" +
		"pass out quick on utun4 proto udp from (utun4) to any port 7911 no state\n" +
		"pass in quick on utun4 proto udp from any to (utun4) port 7911 no state\n" +
		"pass out quick on utun5 proto udp from (utun5) to any port 9 no state\n" +
		"pass out quick on utun5 proto udp from (utun5) to any port 7911 no state\n" +
		"pass in quick on utun5 proto udp from any to (utun5) port 7911 no state\n" +
		"pass in quick on utun4 inet from 10.0.0.0/24 to any no state\n" +
		"pass out quick on utun4 inet proto tcp from 10.0.0.0/24 to any keep state\n" +
		"pass out quick on utun4 inet from 10.0.0.0/24 to any no state\n" +
		"pass out quick on utun4 inet proto tcp from any to 10.0.0.0/24 flags A/A no state\n" +
		"pass out quick on utun4 inet proto udp from any to 10.0.0.0/24 no state\n" +
		"pass out quick on utun4 inet proto icmp from any to 10.0.0.0/24 icmp-type { echorep, unreach, timex, paramprob } no state\n" +
		"pass in quick on utun5 inet from 10.0.0.0/24 to any no state\n" +
		"pass out quick on utun5 inet proto tcp from 10.0.0.0/24 to any keep state\n" +
		"pass out quick on utun5 inet from 10.0.0.0/24 to any no state\n" +
		"pass out quick on utun5 inet proto tcp from any to 10.0.0.0/24 flags A/A no state\n" +
		"pass out quick on utun5 inet proto udp from any to 10.0.0.0/24 no state\n" +
		"pass out quick on utun5 inet proto icmp from any to 10.0.0.0/24 icmp-type { echorep, unreach, timex, paramprob } no state\n" +
		"block in quick on utun4 inet from 10.0.0.9 to any label \"plexd-default-deny\"\n" +
		"block out quick on utun4 inet from 10.0.0.9 to any label \"plexd-default-deny\"\n"
	checkCalls(t, runner,
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: want},
		runnerCall{Args: []string{"-E"}},
	)
}

func TestPFController_ApplyRules_Empty(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)

	if err := ctrl.ApplyRules("plexd-mesh", sixRules); err != nil {
		t.Fatalf("ApplyRules() error = %v, want nil", err)
	}
	if err := ctrl.ApplyRules("plexd-mesh", []FirewallRule{}); err != nil {
		t.Fatalf("ApplyRules() empty error = %v, want nil", err)
	}

	checkCalls(t, runner,
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: sixRulesText},
		runnerCall{Args: []string{"-E"}},
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "# chain plexd-mesh\n"},
	)
}

func TestPFController_ApplyRules_Nil(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)

	if err := ctrl.ApplyRules("plexd-mesh", sixRules); err != nil {
		t.Fatalf("ApplyRules() error = %v, want nil", err)
	}
	if err := ctrl.ApplyRules("plexd-mesh", nil); err != nil {
		t.Fatalf("ApplyRules() nil error = %v, want nil", err)
	}

	checkCalls(t, runner,
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: sixRulesText},
		runnerCall{Args: []string{"-E"}},
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "# chain plexd-mesh\n"},
	)
}

func TestPFController_ApplyRules_InvalidRule(t *testing.T) {
	ctrl, runner := newTestPFController(t)

	err := ctrl.ApplyRules("plexd-mesh", []FirewallRule{{Interface: "utun4", Action: "drop"}})
	want := `policy: pf: apply rules: rule 0: policy: firewall rule: invalid action "drop"`
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("ApplyRules() error = %v, want prefix %q", err, want)
	}

	checkCalls(t, runner)
}

func TestPFController_ApplyRules_EmptyInterface(t *testing.T) {
	ctrl, runner := newTestPFController(t)

	err := ctrl.ApplyRules("plexd-mesh", []FirewallRule{{Action: "allow"}})
	want := "policy: pf: apply rules: rule 0: interface name is empty"
	if err == nil || err.Error() != want {
		t.Fatalf("ApplyRules() error = %v, want %q", err, want)
	}

	checkCalls(t, runner)
}

// An IPv6 rule is loaded under inet6, which keeps it to IPv6 packets as inet
// keeps an IPv4 rule to IPv4 ones.
func TestPFController_ApplyRules_IPv6Address(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)

	if err := ctrl.ApplyRules("plexd-mesh", []FirewallRule{{Interface: "utun4", SrcIP: "fd00::/64", Action: "allow"}}); err != nil {
		t.Fatalf("ApplyRules() error = %v, want nil", err)
	}

	want := pfHeader +
		"# chain plexd-mesh\n" +
		"pass out quick on utun4 proto udp from (utun4) to any port 9 no state\n" +
		"pass out quick on utun4 proto udp from (utun4) to any port 7911 no state\n" +
		"pass in quick on utun4 proto udp from any to (utun4) port 7911 no state\n" +
		"pass in quick on utun4 inet6 from fd00::/64 to any no state\n" +
		"pass out quick on utun4 inet6 proto tcp from fd00::/64 to any keep state\n" +
		"pass out quick on utun4 inet6 from fd00::/64 to any no state\n" +
		"pass out quick on utun4 inet6 proto tcp from any to fd00::/64 flags A/A no state\n" +
		"pass out quick on utun4 inet6 proto udp from any to fd00::/64 no state\n" +
		"pass out quick on utun4 inet6 proto icmp6 from any to fd00::/64 icmp6-type { echorep, unreach, toobig, timex, paramprob } no state\n"
	checkCalls(t, runner,
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: want},
		runnerCall{Args: []string{"-E"}},
	)
}

// A rule naming two families matches no packet. It is refused before anything
// reaches pfctl, with the text every backend uses.
func TestPFController_ApplyRules_MixedFamily(t *testing.T) {
	ctrl, runner := newTestPFController(t)

	err := ctrl.ApplyRules("plexd-mesh", []FirewallRule{{Interface: "utun4", SrcIP: "fd00::/64", DstIP: "10.1.0.5", Action: "allow"}})
	want := `policy: pf: apply rules: rule 0: policy: firewall rule: source "fd00::/64" and destination "10.1.0.5" differ in address family`
	if err == nil || err.Error() != want {
		t.Fatalf("ApplyRules() error = %v, want %q", err, want)
	}

	checkCalls(t, runner)
}

// checkRenderRule asserts that renderRule returns exactly the wanted lines,
// in order.
func checkRenderRule(t *testing.T, rule FirewallRule, want []string) {
	t.Helper()

	got, err := renderRule(rule)
	if err != nil {
		t.Fatalf("renderRule() error = %v, want nil", err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("renderRule() =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// renderRule writes the family keyword the rule's addresses select on every
// line it returns. The pass in lines of the IPv4 rules are the ones
// sixRulesText pinned before IPv6 was rendered, so an IPv4 rule still lets
// in what it did.
func TestPFController_RenderRuleFamilies(t *testing.T) {
	tests := []struct {
		name string
		rule FirewallRule
		want []string
	}{
		{
			name: "ipv4 rule",
			rule: FirewallRule{Interface: "utun4", SrcIP: "10.0.0.0/24", DstIP: "10.1.0.5", Port: 443, Protocol: "tcp", Action: "allow"},
			want: []string{
				"pass in quick on utun4 inet proto tcp from 10.0.0.0/24 to 10.1.0.5 port 443 no state",
				"pass out quick on utun4 inet proto tcp from 10.0.0.0/24 to 10.1.0.5 port 443 keep state",
				"pass out quick on utun4 inet proto tcp from 10.1.0.5 port 443 to 10.0.0.0/24 flags A/A no state",
				"pass out quick on utun4 inet proto icmp from 10.1.0.5 to 10.0.0.0/24 icmp-type { echorep, unreach, timex, paramprob } no state",
			},
		},
		{
			name: "ipv4 icmp",
			rule: FirewallRule{Interface: "utun4", SrcIP: "10.0.0.0/24", DstIP: "10.1.0.0/24", Protocol: "icmp", Action: "allow"},
			want: []string{
				"pass in quick on utun4 inet proto icmp from 10.0.0.0/24 to 10.1.0.0/24 no state",
				"pass out quick on utun4 inet proto icmp from 10.0.0.0/24 to 10.1.0.0/24 no state",
				"pass out quick on utun4 inet proto icmp from 10.1.0.0/24 to 10.0.0.0/24 icmp-type { echorep, unreach, timex, paramprob } no state",
			},
		},
		{
			name: "ipv4 wildcard keeps inet",
			rule: FirewallRule{Interface: "utun4", SrcIP: "0.0.0.0/0", DstIP: "0.0.0.0/0", Action: "deny"},
			want: []string{
				"block in quick on utun4 inet from any to any label \"plexd-default-deny\"",
				"block out quick on utun4 inet from any to any label \"plexd-default-deny\"",
			},
		},
		{
			name: "ipv6 rule",
			rule: FirewallRule{Interface: "utun4", SrcIP: "fd00::/64", DstIP: "fd00::1", Port: 443, Protocol: "tcp", Action: "allow"},
			want: []string{
				"pass in quick on utun4 inet6 proto tcp from fd00::/64 to fd00::1 port 443 no state",
				"pass out quick on utun4 inet6 proto tcp from fd00::/64 to fd00::1 port 443 keep state",
				"pass out quick on utun4 inet6 proto tcp from fd00::1 port 443 to fd00::/64 flags A/A no state",
				"pass out quick on utun4 inet6 proto icmp6 from fd00::1 to fd00::/64 icmp6-type { echorep, unreach, toobig, timex, paramprob } no state",
			},
		},
		{
			name: "ipv6 icmp is icmp6",
			rule: FirewallRule{Interface: "utun4", SrcIP: "fd00::/64", DstIP: "fd00::1", Protocol: "icmp", Action: "allow"},
			want: []string{
				"pass in quick on utun4 inet6 proto icmp6 from fd00::/64 to fd00::1 no state",
				"pass out quick on utun4 inet6 proto icmp6 from fd00::/64 to fd00::1 no state",
				"pass out quick on utun4 inet6 proto icmp6 from fd00::1 to fd00::/64 icmp6-type { echorep, unreach, toobig, timex, paramprob } no state",
			},
		},
		{
			name: "ipv6 host prefix and port range",
			rule: FirewallRule{Interface: "utun4", SrcIP: "fd00::5/128", DstIP: "fd00::/64", Port: 53, PortTo: 60, Protocol: "udp", Action: "allow"},
			want: []string{
				"pass in quick on utun4 inet6 proto udp from fd00::5/128 to fd00::/64 port 53:60 no state",
				"pass out quick on utun4 inet6 proto udp from fd00::5/128 to fd00::/64 port 53:60 no state",
				"pass out quick on utun4 inet6 proto udp from fd00::/64 port 53:60 to fd00::5/128 no state",
				"pass out quick on utun4 inet6 proto icmp6 from fd00::/64 to fd00::5/128 icmp6-type { echorep, unreach, toobig, timex, paramprob } no state",
			},
		},
		{
			name: "ipv6 prefix is masked",
			rule: FirewallRule{Interface: "utun4", SrcIP: "fd00::7/64", Action: "allow"},
			want: []string{
				"pass in quick on utun4 inet6 from fd00::/64 to any no state",
				"pass out quick on utun4 inet6 proto tcp from fd00::/64 to any keep state",
				"pass out quick on utun4 inet6 from fd00::/64 to any no state",
				"pass out quick on utun4 inet6 proto tcp from any to fd00::/64 flags A/A no state",
				"pass out quick on utun4 inet6 proto udp from any to fd00::/64 no state",
				"pass out quick on utun4 inet6 proto icmp6 from any to fd00::/64 icmp6-type { echorep, unreach, toobig, timex, paramprob } no state",
			},
		},
		{
			name: "ipv6 wildcard keeps inet6",
			rule: FirewallRule{Interface: "utun4", SrcIP: "::/0", DstIP: "fd00::1", Action: "allow"},
			want: []string{
				"pass in quick on utun4 inet6 from any to fd00::1 no state",
				"pass out quick on utun4 inet6 proto tcp from any to fd00::1 keep state",
				"pass out quick on utun4 inet6 from any to fd00::1 no state",
				"pass out quick on utun4 inet6 proto tcp from fd00::1 to any flags A/A no state",
				"pass out quick on utun4 inet6 proto udp from fd00::1 to any no state",
				"pass out quick on utun4 inet6 proto icmp6 from fd00::1 to any icmp6-type { echorep, unreach, toobig, timex, paramprob } no state",
			},
		},
		{
			// The block out line names the interface's own addresses, so a
			// packet the Mac forwards out of the interface is left alone.
			name: "default deny covers both families",
			rule: FirewallRule{Interface: "utun4", Action: "deny"},
			want: []string{
				"block in quick on utun4 from any to any label \"plexd-default-deny\"",
				"block out quick on utun4 from (utun4) to any label \"plexd-default-deny\"",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkRenderRule(t, tt.rule, tt.want)
		})
	}
}

// An allow renders its pass in line, the node's own traffic and the reply
// mirrors; a deny renders a block line for each direction, which ends in the
// drop label. The tcp 443, ICMPv6 and default deny examples of #178 are cases
// of TestPFController_RenderRuleFamilies; these are the others.
func TestPFController_RenderRuleLines(t *testing.T) {
	tests := []struct {
		name string
		rule FirewallRule
		want []string
	}{
		{
			// UDP keeps no state in either direction, and no tcp line appears.
			name: "udp port range",
			rule: FirewallRule{Interface: "utun4", SrcIP: "10.0.0.0/24", DstIP: "10.1.0.0/24", Port: 53, PortTo: 60, Protocol: "udp", Action: "allow"},
			want: []string{
				"pass in quick on utun4 inet proto udp from 10.0.0.0/24 to 10.1.0.0/24 port 53:60 no state",
				"pass out quick on utun4 inet proto udp from 10.0.0.0/24 to 10.1.0.0/24 port 53:60 no state",
				"pass out quick on utun4 inet proto udp from 10.1.0.0/24 port 53:60 to 10.0.0.0/24 no state",
				"pass out quick on utun4 inet proto icmp from 10.1.0.0/24 to 10.0.0.0/24 icmp-type { echorep, unreach, timex, paramprob } no state",
			},
		},
		{
			// A rule without a protocol keeps state for the node's own TCP
			// only, and mirrors TCP, UDP and ICMPv6.
			name: "ipv6 any protocol",
			rule: FirewallRule{Interface: "utun4", SrcIP: "fd00::/64", DstIP: "fd00::1", Action: "allow"},
			want: []string{
				"pass in quick on utun4 inet6 from fd00::/64 to fd00::1 no state",
				"pass out quick on utun4 inet6 proto tcp from fd00::/64 to fd00::1 keep state",
				"pass out quick on utun4 inet6 from fd00::/64 to fd00::1 no state",
				"pass out quick on utun4 inet6 proto tcp from fd00::1 to fd00::/64 flags A/A no state",
				"pass out quick on utun4 inet6 proto udp from fd00::1 to fd00::/64 no state",
				"pass out quick on utun4 inet6 proto icmp6 from fd00::1 to fd00::/64 icmp6-type { echorep, unreach, toobig, timex, paramprob } no state",
			},
		},
		{
			// A rule without addresses names no family, so it gets the ICMP
			// mirror of each.
			name: "allow without addresses",
			rule: FirewallRule{Interface: "utun4", Action: "allow"},
			want: []string{
				"pass in quick on utun4 from any to any no state",
				"pass out quick on utun4 proto tcp from any to any keep state",
				"pass out quick on utun4 from any to any no state",
				"pass out quick on utun4 proto tcp from any to any flags A/A no state",
				"pass out quick on utun4 proto udp from any to any no state",
				"pass out quick on utun4 inet proto icmp from any to any icmp-type { echorep, unreach, timex, paramprob } no state",
				"pass out quick on utun4 inet6 proto icmp6 from any to any icmp6-type { echorep, unreach, toobig, timex, paramprob } no state",
			},
		},
		{
			// A deny keeps its protocol in both lines, and only an empty
			// source becomes the interface's own addresses.
			name: "deny without source",
			rule: FirewallRule{Interface: "utun4", DstIP: "fd00::1", Protocol: "icmp", Action: "deny"},
			want: []string{
				"block in quick on utun4 inet6 proto icmp6 from any to fd00::1 label \"plexd-default-deny\"",
				"block out quick on utun4 inet6 proto icmp6 from (utun4) to fd00::1 label \"plexd-default-deny\"",
			},
		},
		{
			// A source that names an address stays the source of the block
			// out line, and the port range stays on both lines.
			name: "deny with port range",
			rule: FirewallRule{Interface: "utun4", SrcIP: "10.0.0.9", DstIP: "10.1.0.0/24", Port: 8000, PortTo: 8080, Protocol: "tcp", Action: "deny"},
			want: []string{
				"block in quick on utun4 inet proto tcp from 10.0.0.9 to 10.1.0.0/24 port 8000:8080 label \"plexd-default-deny\"",
				"block out quick on utun4 inet proto tcp from 10.0.0.9 to 10.1.0.0/24 port 8000:8080 label \"plexd-default-deny\"",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkRenderRule(t, tt.rule, tt.want)
		})
	}

	// DropCounts sums every line of the label, so a pass line that carried
	// it would count what it passed as dropped.
	t.Run("only block lines carry the label", func(t *testing.T) {
		suffix := ` label "` + pfDropLabel + `"`
		for _, tt := range tests {
			lines, err := renderRule(tt.rule)
			if err != nil {
				t.Fatalf("%s: renderRule() error = %v, want nil", tt.name, err)
			}
			for _, line := range lines {
				block := strings.HasPrefix(line, "block in ") || strings.HasPrefix(line, "block out ")
				switch {
				case block && !strings.HasSuffix(line, suffix):
					t.Errorf("%s: block line %q does not end in %q", tt.name, line, suffix)
				case !block && strings.Contains(line, " label "):
					t.Errorf("%s: pass line %q carries a label", tt.name, line)
				}
			}
		}
	})
}

// A source port follows the source address, "from <addr> port <n>", on every
// line that carries the rule's source as the source, and a reply mirror,
// which swaps source and destination, carries it as the destination port.
// The ICMP mirror carries no port.
func TestPFController_RenderRuleSrcPort(t *testing.T) {
	tests := []struct {
		name string
		rule FirewallRule
		want []string
	}{
		{
			name: "udp with a source port",
			rule: FirewallRule{Interface: "utun4", SrcIP: "10.99.0.1", DstIP: "10.99.0.2", SrcPort: 7201, Protocol: "udp", Action: "allow"},
			want: []string{
				"pass in quick on utun4 inet proto udp from 10.99.0.1 port 7201 to 10.99.0.2 no state",
				"pass out quick on utun4 inet proto udp from 10.99.0.1 port 7201 to 10.99.0.2 no state",
				"pass out quick on utun4 inet proto udp from 10.99.0.2 to 10.99.0.1 port 7201 no state",
				"pass out quick on utun4 inet proto icmp from 10.99.0.2 to 10.99.0.1 icmp-type { echorep, unreach, timex, paramprob } no state",
			},
		},
		{
			name: "tcp with both ports",
			rule: FirewallRule{Interface: "utun4", SrcIP: "10.99.0.1", DstIP: "10.99.0.2", SrcPort: 7201, Port: 443, Protocol: "tcp", Action: "allow"},
			want: []string{
				"pass in quick on utun4 inet proto tcp from 10.99.0.1 port 7201 to 10.99.0.2 port 443 no state",
				"pass out quick on utun4 inet proto tcp from 10.99.0.1 port 7201 to 10.99.0.2 port 443 keep state",
				"pass out quick on utun4 inet proto tcp from 10.99.0.2 port 443 to 10.99.0.1 port 7201 flags A/A no state",
				"pass out quick on utun4 inet proto icmp from 10.99.0.2 to 10.99.0.1 icmp-type { echorep, unreach, timex, paramprob } no state",
			},
		},
		{
			name: "logged tcp",
			rule: FirewallRule{Interface: "utun4", SrcIP: "fd00::1", DstIP: "fd00::2", SrcPort: 7201, Port: 443, Protocol: "tcp", Action: "allow", LogTag: "1/0"},
			want: []string{
				"pass in log quick on utun4 inet6 proto tcp from fd00::1 port 7201 to fd00::2 port 443 flags S/SA no state",
				"pass in quick on utun4 inet6 proto tcp from fd00::1 port 7201 to fd00::2 port 443 no state",
				"pass out log quick on utun4 inet6 proto tcp from fd00::1 port 7201 to fd00::2 port 443 keep state",
				"pass out quick on utun4 inet6 proto tcp from fd00::2 port 443 to fd00::1 port 7201 flags A/A no state",
				"pass out quick on utun4 inet6 proto icmp6 from fd00::2 to fd00::1 icmp6-type { echorep, unreach, toobig, timex, paramprob } no state",
			},
		},
		{
			name: "deny",
			rule: FirewallRule{Interface: "utun4", DstIP: "10.99.0.2", SrcPort: 7201, Protocol: "udp", Action: "deny"},
			want: []string{
				"block in quick on utun4 inet proto udp from any port 7201 to 10.99.0.2 label \"plexd-default-deny\"",
				"block out quick on utun4 inet proto udp from (utun4) port 7201 to 10.99.0.2 label \"plexd-default-deny\"",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkRenderRule(t, tt.rule, tt.want)
		})
	}
}

// The relay probe line and the two round-trip probe lines open a chain once
// per interface, in the order the rules first name each one, the round-trip
// probe lines right after that interface's relay probe line. They are the
// only pass lines that name an interface's own addresses, the pass out lines
// as source and the pass in line as destination: the node's own traffic is
// matched by the rules, not by an interface-wide pass.
func TestPFController_RenderProbeLines(t *testing.T) {
	ctrl := NewPFController(testLogger())
	ctrl.chains["plexd-mesh"] = []FirewallRule{
		{Interface: "utun4", SrcIP: "10.0.0.0/24", DstIP: "10.1.0.5", Port: 443, Protocol: "tcp", Action: "allow"},
		{Interface: "utun5", Action: "allow"},
		{Interface: "utun4", SrcIP: "fd00::/64", Action: "allow"},
		{Interface: "utun5", Action: "deny"},
		{Interface: "utun4", Action: "deny"},
	}

	text, _ := ctrl.render()
	lines := strings.Split(string(text), "\n")
	var got []string
	for _, line := range lines {
		if (strings.HasPrefix(line, "pass out ") && strings.Contains(line, " from (")) ||
			(strings.HasPrefix(line, "pass in ") && strings.Contains(line, " to (")) {
			got = append(got, line)
		}
	}
	want := []string{
		"pass out quick on utun4 proto udp from (utun4) to any port 9 no state",
		"pass out quick on utun4 proto udp from (utun4) to any port 7911 no state",
		"pass in quick on utun4 proto udp from any to (utun4) port 7911 no state",
		"pass out quick on utun5 proto udp from (utun5) to any port 9 no state",
		"pass out quick on utun5 proto udp from (utun5) to any port 7911 no state",
		"pass in quick on utun5 proto udp from any to (utun5) port 7911 no state",
	}
	if !slices.Equal(got, want) {
		t.Errorf("pass lines that name an interface's own addresses =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// They are the chain's first filter lines, ahead of every rule.
	open := slices.Index(lines, "# chain plexd-mesh")
	if open < 0 || len(lines) < open+1+len(want) {
		t.Fatalf("render() has no chain plexd-mesh with %d lines:\n%s", len(want), text)
	}
	if first := lines[open+1 : open+1+len(want)]; !slices.Equal(first, want) {
		t.Errorf("chain plexd-mesh opens with\n%s\nwant\n%s", strings.Join(first, "\n"), strings.Join(want, "\n"))
	}
}

// A chain without rules renders as its comment line alone, whether it was
// ensured, applied empty or nil, or flushed, so pf holds no filter line for
// it: no probe line and no block line.
func TestPFController_RenderEmptyChain(t *testing.T) {
	const want = pfHeader + "# chain plexd-mesh\n"

	for _, tt := range []struct {
		name  string
		rules []FirewallRule
	}{
		{name: "nil", rules: nil},
		{name: "empty", rules: []FirewallRule{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := NewPFController(testLogger())
			ctrl.chains["plexd-mesh"] = tt.rules
			if text, _ := ctrl.render(); string(text) != want {
				t.Errorf("render() =\n%q\nwant\n%q", text, want)
			}
		})
	}

	t.Run("flushed", func(t *testing.T) {
		ctrl, runner := newTestPFController(t)
		runner.outputs[enableKey] = []byte(tokenOut)

		if err := ctrl.ApplyRules("plexd-mesh", sixRules); err != nil {
			t.Fatalf("ApplyRules() error = %v, want nil", err)
		}
		if err := ctrl.FlushChain("plexd-mesh"); err != nil {
			t.Fatalf("FlushChain() error = %v, want nil", err)
		}
		if text, _ := ctrl.render(); string(text) != want {
			t.Errorf("render() =\n%q\nwant\n%q", text, want)
		}
	})
}

// A logged rule puts log on the lines that see a connection's first packet: a
// SYN line ahead of the tcp pass in line, the node's own pass out lines, and
// for udp, icmp or no protocol the pass in line too. Mirrors never log.
func TestPFController_RenderRuleLogged(t *testing.T) {
	tcp443 := FirewallRule{Interface: "utun4", SrcIP: "10.0.0.0/24", DstIP: "10.1.0.5", Port: 443, Protocol: "tcp", Action: "allow"}
	logged443 := tcp443
	logged443.LogTag = "3/0"
	loggedAny := FirewallRule{Interface: "utun4", SrcIP: "10.0.0.9", DstIP: "10.1.0.0/24", Action: "allow", LogTag: "3/3"}

	tests := []struct {
		name string
		rule FirewallRule
		want []string
	}{
		{
			name: "tcp",
			rule: logged443,
			want: []string{
				"pass in log quick on utun4 inet proto tcp from 10.0.0.0/24 to 10.1.0.5 port 443 flags S/SA no state",
				"pass in quick on utun4 inet proto tcp from 10.0.0.0/24 to 10.1.0.5 port 443 no state",
				"pass out log quick on utun4 inet proto tcp from 10.0.0.0/24 to 10.1.0.5 port 443 keep state",
				"pass out quick on utun4 inet proto tcp from 10.1.0.5 port 443 to 10.0.0.0/24 flags A/A no state",
				"pass out quick on utun4 inet proto icmp from 10.1.0.5 to 10.0.0.0/24 icmp-type { echorep, unreach, timex, paramprob } no state",
			},
		},
		{
			// The same rule without a tag renders exactly as it did before
			// logging existed.
			name: "tcp untagged",
			rule: tcp443,
			want: []string{
				"pass in quick on utun4 inet proto tcp from 10.0.0.0/24 to 10.1.0.5 port 443 no state",
				"pass out quick on utun4 inet proto tcp from 10.0.0.0/24 to 10.1.0.5 port 443 keep state",
				"pass out quick on utun4 inet proto tcp from 10.1.0.5 port 443 to 10.0.0.0/24 flags A/A no state",
				"pass out quick on utun4 inet proto icmp from 10.1.0.5 to 10.0.0.0/24 icmp-type { echorep, unreach, timex, paramprob } no state",
			},
		},
		{
			// Neither udp line keeps state, so both log every packet they
			// pass. The mirrors do not log.
			name: "udp",
			rule: FirewallRule{Interface: "utun4", SrcIP: "10.0.0.0/24", DstIP: "10.1.0.0/24", Port: 53, Protocol: "udp", Action: "allow", LogTag: "3/1"},
			want: []string{
				"pass in log quick on utun4 inet proto udp from 10.0.0.0/24 to 10.1.0.0/24 port 53 no state",
				"pass out log quick on utun4 inet proto udp from 10.0.0.0/24 to 10.1.0.0/24 port 53 no state",
				"pass out quick on utun4 inet proto udp from 10.1.0.0/24 port 53 to 10.0.0.0/24 no state",
				"pass out quick on utun4 inet proto icmp from 10.1.0.0/24 to 10.0.0.0/24 icmp-type { echorep, unreach, timex, paramprob } no state",
			},
		},
		{
			name: "ipv6 icmp",
			rule: FirewallRule{Interface: "utun4", SrcIP: "fd00::/64", DstIP: "fd00::1", Protocol: "icmp", Action: "allow", LogTag: "3/2"},
			want: []string{
				"pass in log quick on utun4 inet6 proto icmp6 from fd00::/64 to fd00::1 no state",
				"pass out log quick on utun4 inet6 proto icmp6 from fd00::/64 to fd00::1 no state",
				"pass out quick on utun4 inet6 proto icmp6 from fd00::1 to fd00::/64 icmp6-type { echorep, unreach, toobig, timex, paramprob } no state",
			},
		},
		{
			// The unlogged tcp lines keep the rest of a TCP connection, and
			// the Mac's replies to an inbound one, from reaching the logged
			// protocol-less lines.
			name: "no protocol",
			rule: loggedAny,
			want: []string{
				"pass in log quick on utun4 inet proto tcp from 10.0.0.9 to 10.1.0.0/24 flags S/SA no state",
				"pass in quick on utun4 inet proto tcp from 10.0.0.9 to 10.1.0.0/24 no state",
				"pass in log quick on utun4 inet from 10.0.0.9 to 10.1.0.0/24 no state",
				"pass out log quick on utun4 inet proto tcp from 10.0.0.9 to 10.1.0.0/24 keep state",
				"pass out quick on utun4 inet proto tcp from 10.0.0.9 to 10.1.0.0/24 no state",
				"pass out log quick on utun4 inet from 10.0.0.9 to 10.1.0.0/24 no state",
				"pass out quick on utun4 inet proto tcp from 10.1.0.0/24 to 10.0.0.9 flags A/A no state",
				"pass out quick on utun4 inet proto udp from 10.1.0.0/24 to 10.0.0.9 no state",
				"pass out quick on utun4 inet proto icmp from 10.1.0.0/24 to 10.0.0.9 icmp-type { echorep, unreach, timex, paramprob } no state",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkRenderRule(t, tt.rule, tt.want)
		})
	}

	// The default deny behind logged rules renders its block lines without
	// log.
	t.Run("block lines", func(t *testing.T) {
		ctrl := NewPFController(testLogger())
		ctrl.chains["plexd-mesh"] = []FirewallRule{logged443, loggedAny, {Interface: "utun4", Action: "deny"}}
		text, _ := ctrl.render()

		var got []string
		for _, line := range strings.Split(string(text), "\n") {
			if strings.HasPrefix(line, "block ") {
				got = append(got, line)
			}
		}
		want := []string{
			"block in quick on utun4 from any to any label \"plexd-default-deny\"",
			"block out quick on utun4 from (utun4) to any label \"plexd-default-deny\"",
		}
		if !slices.Equal(got, want) {
			t.Errorf("block lines =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	})
}

// render maps each logged line to its rule's tag under the number pf gives
// it, which counts the rules pfctl loads from the first filter line on. In
// the chain below the relay probe line is filter line 0, the two round-trip
// probe lines are 1 and 2, and the untagged rule's lines are 3 to 6, so the
// logged rule's pass in log line is filter line 7 and its pass out log line
// 9. pfctl loads the untagged rule's ICMP mirror as four rules, one per
// icmp-type, so pf numbers those two lines 10 and 12.
func TestPFController_RenderLogTags(t *testing.T) {
	filterLines := func(text []byte) []string {
		var lines []string
		for _, line := range strings.Split(string(text), "\n") {
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "nat ") {
				continue
			}
			lines = append(lines, line)
		}
		return lines
	}

	t.Run("after an untagged rule", func(t *testing.T) {
		ctrl := NewPFController(testLogger())
		ctrl.chains["plexd-mesh"] = []FirewallRule{
			{Interface: "utun4", SrcIP: "10.0.0.0/24", DstIP: "10.1.0.5", Port: 443, Protocol: "tcp", Action: "allow"},
			{Interface: "utun4", SrcIP: "10.0.0.0/24", DstIP: "10.1.0.6", Port: 8443, Protocol: "tcp", Action: "allow", LogTag: "1/1"},
			{Interface: "utun4", Action: "deny"},
		}
		text, tags := ctrl.render()

		lines := filterLines(text)
		if len(lines) != 14 {
			t.Fatalf("filter lines = %d, want 14:\n%s", len(lines), text)
		}
		for i, want := range []string{
			"pass out quick on utun4 proto udp from (utun4) to any port 9 no state",
			"pass out quick on utun4 proto udp from (utun4) to any port 7911 no state",
			"pass in quick on utun4 proto udp from any to (utun4) port 7911 no state",
		} {
			if lines[i] != want {
				t.Errorf("filter line %d = %q, want %q", i, lines[i], want)
			}
		}
		if want := "pass in log quick on utun4 inet proto tcp from 10.0.0.0/24 to 10.1.0.6 port 8443 flags S/SA no state"; lines[7] != want {
			t.Errorf("filter line 7 = %q, want %q", lines[7], want)
		}
		if want := "pass out log quick on utun4 inet proto tcp from 10.0.0.0/24 to 10.1.0.6 port 8443 keep state"; lines[9] != want {
			t.Errorf("filter line 9 = %q, want %q", lines[9], want)
		}
		if want := map[uint32]string{10: "1/1", 12: "1/1"}; !maps.Equal(tags, want) {
			t.Errorf("render() tags = %v, want %v", tags, want)
		}
	})

	// A rule without addresses has an ICMP mirror for each family, four and
	// five rules, so the logged rule behind it starts at 20.
	t.Run("after both icmp mirrors", func(t *testing.T) {
		ctrl := NewPFController(testLogger())
		ctrl.chains["plexd-mesh"] = []FirewallRule{
			{Interface: "utun4", Action: "allow", LogTag: "2/0"},
			{Interface: "utun4", SrcIP: "10.0.0.0/24", DstIP: "10.1.0.5", Port: 443, Protocol: "tcp", Action: "allow", LogTag: "2/1"},
			{Interface: "utun4", Action: "deny"},
		}
		_, tags := ctrl.render()

		want := map[uint32]string{3: "2/0", 5: "2/0", 6: "2/0", 8: "2/0", 20: "2/1", 22: "2/1"}
		if !maps.Equal(tags, want) {
			t.Errorf("render() tags = %v, want %v", tags, want)
		}
	})

	t.Run("untagged", func(t *testing.T) {
		ctrl := NewPFController(testLogger())
		ctrl.chains["plexd-mesh"] = sixRules
		if _, tags := ctrl.render(); tags == nil || len(tags) != 0 {
			t.Errorf("render() tags = %v, want an empty map", tags)
		}
	})

	// The filter lines of a mesh source rewrite follow every chain, so the
	// logged lines keep their numbers.
	t.Run("with a mesh source rewrite", func(t *testing.T) {
		ctrl := NewPFController(testLogger())
		ctrl.chains["plexd-mesh"] = []FirewallRule{
			{Interface: "utun4", SrcIP: "10.0.0.0/24", DstIP: "10.1.0.6", Port: 8443, Protocol: "tcp", Action: "allow", LogTag: "1/1"},
			{Interface: "utun4", Action: "allow", LogTag: "1/2"},
			{Interface: "utun4", Action: "deny"},
		}
		_, without := ctrl.render()

		ctrl.rewrites["utun7"] = "utun4"
		text, with := ctrl.render()

		if !strings.Contains(string(text), utun7FilterText) {
			t.Fatalf("render() carries no rewrite lines:\n%s", text)
		}
		if len(without) == 0 || !maps.Equal(with, without) {
			t.Errorf("render() tags with a rewrite = %v, want %v as without", with, without)
		}
	})
}

// tcp443Rules is a logged tcp rule and the default deny, the ruleset the
// connection logging tests apply.
func tcp443Rules(tag string) []FirewallRule {
	return []FirewallRule{
		{Interface: "utun4", SrcIP: "10.0.0.0/24", DstIP: "10.1.0.5", Port: 443, Protocol: "tcp", Action: "allow", LogTag: tag},
		{Interface: "utun4", Action: "deny"},
	}
}

// The anchor tcp443Rules renders to with its tag and without it.
const (
	tcp443LoggedText = pfHeader +
		"# chain plexd-mesh\n" +
		"pass out quick on utun4 proto udp from (utun4) to any port 9 no state\n" +
		"pass out quick on utun4 proto udp from (utun4) to any port 7911 no state\n" +
		"pass in quick on utun4 proto udp from any to (utun4) port 7911 no state\n" +
		"pass in log quick on utun4 inet proto tcp from 10.0.0.0/24 to 10.1.0.5 port 443 flags S/SA no state\n" +
		"pass in quick on utun4 inet proto tcp from 10.0.0.0/24 to 10.1.0.5 port 443 no state\n" +
		"pass out log quick on utun4 inet proto tcp from 10.0.0.0/24 to 10.1.0.5 port 443 keep state\n" +
		"pass out quick on utun4 inet proto tcp from 10.1.0.5 port 443 to 10.0.0.0/24 flags A/A no state\n" +
		"pass out quick on utun4 inet proto icmp from 10.1.0.5 to 10.0.0.0/24 icmp-type { echorep, unreach, timex, paramprob } no state\n" +
		"block in quick on utun4 from any to any label \"plexd-default-deny\"\n" +
		"block out quick on utun4 from (utun4) to any label \"plexd-default-deny\"\n"

	tcp443UnloggedText = pfHeader +
		"# chain plexd-mesh\n" +
		"pass out quick on utun4 proto udp from (utun4) to any port 9 no state\n" +
		"pass out quick on utun4 proto udp from (utun4) to any port 7911 no state\n" +
		"pass in quick on utun4 proto udp from any to (utun4) port 7911 no state\n" +
		"pass in quick on utun4 inet proto tcp from 10.0.0.0/24 to 10.1.0.5 port 443 no state\n" +
		"pass out quick on utun4 inet proto tcp from 10.0.0.0/24 to 10.1.0.5 port 443 keep state\n" +
		"pass out quick on utun4 inet proto tcp from 10.1.0.5 port 443 to 10.0.0.0/24 flags A/A no state\n" +
		"pass out quick on utun4 inet proto icmp from 10.1.0.5 to 10.0.0.0/24 icmp-type { echorep, unreach, timex, paramprob } no state\n" +
		"block in quick on utun4 from any to any label \"plexd-default-deny\"\n" +
		"block out quick on utun4 from (utun4) to any label \"plexd-default-deny\"\n"
)

// A logged apply opens a reader once and loads the log lines. The tags change
// only when pf took the anchor, the ones they replace stay one more load, and
// deleting the last chain closes the reader.
func TestPFController_ApplyRules_ConnLog(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	ctrl.SetConnSink(&pflogTestSink{})
	reader, released := idlePflogReader()
	opens := 0
	ctrl.openLog = func() (*pflogReader, error) {
		opens++
		return reader, nil
	}

	if err := ctrl.ApplyRules("plexd-mesh", tcp443Rules("1/0")); err != nil {
		t.Fatalf("ApplyRules() error = %v, want nil", err)
	}
	checkCalls(t, runner,
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: tcp443LoggedText},
		runnerCall{Args: []string{"-E"}},
	)
	if want := map[uint32]string{3: "1/0", 5: "1/0"}; !maps.Equal(ctrl.logTags, want) {
		t.Errorf("logTags = %v, want %v", ctrl.logTags, want)
	}

	if err := ctrl.ApplyRules("plexd-mesh", tcp443Rules("2/0")); err != nil {
		t.Fatalf("ApplyRules() second error = %v, want nil", err)
	}
	if opens != 1 {
		t.Errorf("openLog calls = %d, want 1", opens)
	}
	if tag, ok := ctrl.pflogTag(5); !ok || tag != "2/0" {
		t.Errorf("pflogTag(5) = %q, %v, want %q, true", tag, ok, "2/0")
	}
	if want := map[uint32]string{3: "1/0", 5: "1/0"}; !maps.Equal(ctrl.prevLogTags, want) {
		t.Errorf("prevLogTags = %v, want %v", ctrl.prevLogTags, want)
	}

	// A load pf refuses changes no tag.
	runner.outputs[loadKey] = []byte("stdin:3: syntax error")
	runner.errs[loadKey] = errors.New("exit status 1")
	if err := ctrl.ApplyRules("plexd-mesh", tcp443Rules("3/0")); err == nil {
		t.Fatal("ApplyRules() error = nil, want the load error")
	}
	if want := map[uint32]string{3: "2/0", 5: "2/0"}; !maps.Equal(ctrl.logTags, want) {
		t.Errorf("logTags after a refused load = %v, want %v", ctrl.logTags, want)
	}
	delete(runner.outputs, loadKey)
	delete(runner.errs, loadKey)

	// Deleting the last chain flushes the anchor and closes the reader. A
	// record pf wrote before the flush still finds its line.
	if err := ctrl.DeleteChain("plexd-mesh"); err != nil {
		t.Fatalf("DeleteChain() error = %v, want nil", err)
	}
	if reader.running() || !released.Load() {
		t.Error("the reader still runs after the last chain was deleted")
	}
	if ctrl.reader != nil {
		t.Error("the controller still holds the closed reader")
	}
	if len(ctrl.logTags) != 0 {
		t.Errorf("logTags after the flush = %v, want none", ctrl.logTags)
	}
	if tag, ok := ctrl.pflogTag(3); !ok || tag != "2/0" {
		t.Errorf("pflogTag(3) after the flush = %q, %v, want %q, true", tag, ok, "2/0")
	}
}

// When the reader cannot open, the logged rules are stored and loaded without
// their tags, so pf enforces them without log, and every such apply logs the
// shared Warn line with the error.
func TestPFController_ApplyRules_ConnLogUnavailable(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	var buf bytes.Buffer
	ctrl.logger = captureLogger(&buf)
	ctrl.SetConnSink(&pflogTestSink{})
	ctrl.openLog = func() (*pflogReader, error) {
		return nil, errors.New("policy: pf: pflog: no free bpf device")
	}

	if err := ctrl.ApplyRules("plexd-mesh", tcp443Rules("1/0")); err != nil {
		t.Fatalf("ApplyRules() error = %v, want nil", err)
	}
	checkCalls(t, runner,
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: tcp443UnloggedText},
		runnerCall{Args: []string{"-E"}},
	)

	out := buf.String()
	if got := countLines(out, `level=WARN msg="`+connLogUnavailable+`"`); got != 1 {
		t.Errorf("Warn lines %q = %d, want 1:\n%s", connLogUnavailable, got, out)
	}
	if !strings.Contains(out, `error="policy: pf: pflog: no free bpf device"`) {
		t.Errorf("Warn line misses the error:\n%s", out)
	}
	if len(ctrl.logTags) != 0 {
		t.Errorf("logTags = %v, want none", ctrl.logTags)
	}
	// The stored rules carry no tag, so a reload for another reason adds no
	// log keyword either.
	if tag := ctrl.chains["plexd-mesh"][0].LogTag; tag != "" {
		t.Errorf("stored rule 0 LogTag = %q, want empty", tag)
	}

	if err := ctrl.ApplyRules("plexd-mesh", tcp443Rules("2/0")); err != nil {
		t.Fatalf("ApplyRules() second error = %v, want nil", err)
	}
	if got := countLines(buf.String(), `msg="`+connLogUnavailable+`"`); got != 2 {
		t.Errorf("Warn lines after a second apply = %d, want 2", got)
	}
}

// Without a sink nobody reads what pf would log, so no reader opens, the
// rules load without log, and nothing is logged at Warn.
func TestPFController_ApplyRules_ConnLogNoSink(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	var buf bytes.Buffer
	ctrl.logger = captureLogger(&buf)
	ctrl.openLog = func() (*pflogReader, error) {
		t.Error("openLog called without a sink")
		return nil, errors.New("no sink")
	}

	if err := ctrl.ApplyRules("plexd-mesh", tcp443Rules("1/0")); err != nil {
		t.Fatalf("ApplyRules() error = %v, want nil", err)
	}
	checkCalls(t, runner,
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: tcp443UnloggedText},
		runnerCall{Args: []string{"-E"}},
	)
	if strings.Contains(buf.String(), "level=WARN") {
		t.Errorf("logged at Warn without a sink:\n%s", buf.String())
	}
}

// A reader whose loop ended, as a read error ends it, is replaced at the next
// logged apply.
func TestPFController_ApplyRules_ConnLogReopens(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	ctrl.SetConnSink(&pflogTestSink{})
	var readers []*pflogReader
	ctrl.openLog = func() (*pflogReader, error) {
		r, _ := idlePflogReader()
		readers = append(readers, r)
		return r, nil
	}

	if err := ctrl.ApplyRules("plexd-mesh", tcp443Rules("1/0")); err != nil {
		t.Fatalf("ApplyRules() error = %v, want nil", err)
	}
	readers[0].close()

	if err := ctrl.ApplyRules("plexd-mesh", tcp443Rules("2/0")); err != nil {
		t.Fatalf("ApplyRules() second error = %v, want nil", err)
	}
	if len(readers) != 2 {
		t.Fatalf("openLog calls = %d, want 2", len(readers))
	}
	if ctrl.reader != readers[1] {
		t.Error("the controller does not hold the new reader")
	}

	if err := ctrl.DeleteChain("plexd-mesh"); err != nil {
		t.Fatalf("DeleteChain() error = %v, want nil", err)
	}
	if readers[1].running() {
		t.Error("the new reader still runs after the last chain was deleted")
	}
}

// A rule whose source does not parse is refused before anything reaches
// pfctl, so the kernel keeps the rules it held.
func TestPFController_ApplyRules_InvalidSource(t *testing.T) {
	ctrl, runner := newTestPFController(t)

	err := ctrl.ApplyRules("plexd-mesh", []FirewallRule{{Interface: "utun4", SrcIP: "not-an-ip", Action: "allow"}})
	want := "policy: pf: apply rules: rule 0:"
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("ApplyRules() error = %v, want prefix %q", err, want)
	}

	checkCalls(t, runner)
}

func TestPFController_ApplyRules_InvalidAddress(t *testing.T) {
	ctrl, _ := newTestPFController(t)

	err := ctrl.ApplyRules("plexd-mesh", []FirewallRule{{Interface: "utun4", DstIP: "bogus", Action: "allow"}})
	want := `policy: pf: apply rules: rule 0: policy: firewall rule: invalid IP address "bogus"`
	if err == nil || err.Error() != want {
		t.Fatalf("ApplyRules() error = %v, want %q", err, want)
	}
}

func TestPFController_ApplyRules_EmptyChain(t *testing.T) {
	ctrl, runner := newTestPFController(t)

	err := ctrl.ApplyRules("", sixRules)
	want := "policy: pf: apply rules: chain name is empty"
	if err == nil || err.Error() != want {
		t.Fatalf("ApplyRules() error = %v, want %q", err, want)
	}

	checkCalls(t, runner)
}

func TestPFController_ApplyRules_LoadFails(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	seedProbe(runner)

	if err := ctrl.ApplyRules("plexd-mesh", sixRules); err != nil {
		t.Fatalf("ApplyRules() error = %v, want nil", err)
	}

	runner.outputs[loadKey] = []byte("stdin:3: syntax error")
	runner.errs[loadKey] = errors.New("exit status 1")

	err := ctrl.ApplyRules("plexd-mesh", []FirewallRule{{Interface: "utun4", SrcIP: "10.2.0.0/24", Action: "allow"}})
	want := `policy: pf: apply rules: /sbin/pfctl -a com.apple/plexd -f -: exit status 1: stdin:3: syntax error`
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("ApplyRules() error = %v, want prefix %q", err, want)
	}

	// The rejected rules were rolled back, so the next load carries the ones
	// the kernel accepted before.
	delete(runner.outputs, loadKey)
	delete(runner.errs, loadKey)
	if err := ctrl.AddNATMasquerade("en1"); err != nil {
		t.Fatalf("AddNATMasquerade() error = %v, want nil", err)
	}

	calls := runner.callsFor(pfctlPath)
	got := calls[len(calls)-1].Stdin
	want = pfHeader + "nat on en1 inet from any to any -> (en1)\n" + sixRulesText[len(pfHeader):]
	if got != want {
		t.Errorf("stdin =\n%q\nwant\n%q", got, want)
	}
}

func TestPFController_RenderParses(t *testing.T) {
	ctrl := NewPFController(testLogger())
	ctrl.natIface = "en1"
	// sixRules yields the relay probe line, the two round-trip probe lines,
	// the keep state and no state pass out lines, the flags A/A mirror, a udp
	// mirror with a port range, the ICMP mirror and the inet block out lines.
	ctrl.chains["plexd-mesh"] = sixRules
	// The second chain carries the lines sixRules cannot produce: inet6,
	// icmp6 and the ICMPv6 mirror, the IPv6 wildcard, a flags A/A mirror with
	// a port range, the lines of an allow without a family, and the default
	// deny with its labelled block out line from (utun5).
	ctrl.chains["plexd-v6"] = []FirewallRule{
		{Interface: "utun5", SrcIP: "fd00::/64", DstIP: "fd00::1", Port: 443, Protocol: "tcp", Action: "allow"},
		{Interface: "utun5", SrcIP: "fd00::/64", DstIP: "fd00::1/128", Protocol: "icmp", Action: "allow"},
		{Interface: "utun5", SrcIP: "::/0", DstIP: "fd00::/64", Port: 53, PortTo: 60, Protocol: "udp", Action: "allow"},
		{Interface: "utun5", SrcIP: "fd00::/64", DstIP: "fd00::1", Port: 8000, PortTo: 8080, Protocol: "tcp", Action: "allow"},
		{Interface: "utun5", Action: "allow"},
		{Interface: "utun5", Action: "deny"},
	}
	// The third chain carries the logged lines: the tcp SYN line with flags
	// S/SA, the logged keep state line, logged udp and icmp6 lines without
	// state, and the protocol-less logged pass in line.
	ctrl.chains["plexd-log"] = []FirewallRule{
		{Interface: "utun6", SrcIP: "10.2.0.0/24", DstIP: "10.3.0.5", Port: 443, Protocol: "tcp", Action: "allow", LogTag: "1/0"},
		{Interface: "utun6", SrcIP: "10.2.0.0/24", DstIP: "10.3.0.0/24", Port: 53, Protocol: "udp", Action: "allow", LogTag: "1/1"},
		{Interface: "utun6", SrcIP: "10.2.0.9", DstIP: "10.3.0.0/24", Action: "allow", LogTag: "1/2"},
		{Interface: "utun6", SrcIP: "fd00:3::/64", DstIP: "fd00:3::1", Protocol: "icmp", Action: "allow", LogTag: "1/3"},
		{Interface: "utun6", Action: "deny"},
	}
	// The fourth chain carries the source port forms: after the source
	// address of the pass lines and the block lines, and as the destination
	// port of the udp and the flags A/A mirrors.
	ctrl.chains["plexd-srcport"] = []FirewallRule{
		{Interface: "utun8", SrcIP: "10.4.0.1", DstIP: "10.4.0.2", SrcPort: 7201, Protocol: "udp", Action: "allow"},
		{Interface: "utun8", SrcIP: "10.4.0.1", DstIP: "10.4.0.2", SrcPort: 7202, Port: 443, Protocol: "tcp", Action: "allow"},
		{Interface: "utun8", DstIP: "10.4.0.2", SrcPort: 7203, Protocol: "udp", Action: "deny"},
		{Interface: "utun8", Action: "deny"},
	}

	// A mesh source rewrite adds a nat pass line with tagged and the two
	// filter lines that keep state, one of them with tag.
	ctrl.rewrites["utun7"] = "utun4"

	// A device rule set stands in for those two filter lines with a block of
	// its own: deny lines with tagged and with fragment, a pass in line with
	// tag and one with fragment, both without state, and an allow line for each
	// rule, all of them labelled.
	ctrl.rewrites["utun9"] = "utun4"
	ctrl.devices["utun9"] = pfDeviceRules{rs: DeviceRuleset{
		Interface:     "utun9",
		MeshInterface: "utun4",
		Sources:       netip.MustParsePrefix("10.9.0.0/24"),
		Rules: []FirewallRule{
			{SrcIP: "10.9.0.2/32", DstIP: "10.5.0.7/32", Port: 443, Protocol: "tcp", Action: "allow", LogTag: "d1/0"},
			{DstIP: "10.5.0.0/16", Protocol: "icmp", Action: "allow"},
			{SrcIP: "10.9.0.2/32", DstIP: "10.5.0.0/16", Port: 53, PortTo: 60, Protocol: "udp", Action: "allow"},
			{SrcIP: "10.9.0.3/32", DstIP: "0.0.0.0/0", Action: "allow"},
		},
	}}

	text, _ := ctrl.render()

	// The anchor has to hold every line form, or pfctl would pass without
	// having seen one.
	lines := strings.Split(string(text), "\n")
	for _, form := range []string{
		"nat pass on utun4 inet from any to any tagged plexd-mesh-rewrite -> (utun4)",
		"pass out on utun7 inet all keep state",
		"pass in on utun7 inet all keep state tag plexd-mesh-rewrite",
		"pass out quick on utun4 proto udp from (utun4) to any port 9 no state",
		"pass out quick on utun5 proto udp from (utun5) to any port 9 no state",
		"pass out quick on utun4 proto udp from (utun4) to any port 7911 no state",
		"pass in quick on utun4 proto udp from any to (utun4) port 7911 no state",
		"pass out quick on utun5 proto udp from (utun5) to any port 7911 no state",
		"pass in quick on utun5 proto udp from any to (utun5) port 7911 no state",
		"pass out quick on utun4 inet proto tcp from 10.0.0.0/24 to 10.1.0.5 port 443 keep state",
		"pass out quick on utun4 inet proto udp from 10.0.0.0/24 to 10.1.0.0/24 port 53:60 no state",
		"pass out quick on utun5 inet6 proto tcp from fd00::1 port 8000:8080 to fd00::/64 flags A/A no state",
		"pass out quick on utun4 inet proto icmp from 10.1.0.5 to 10.0.0.0/24 icmp-type { echorep, unreach, timex, paramprob } no state",
		"pass out quick on utun5 inet6 proto icmp6 from fd00::1 to fd00::/64 icmp6-type { echorep, unreach, toobig, timex, paramprob } no state",
		"block out quick on utun5 from (utun5) to any label \"plexd-default-deny\"",
		"pass in log quick on utun6 inet proto tcp from 10.2.0.0/24 to 10.3.0.5 port 443 flags S/SA no state",
		"pass out log quick on utun6 inet proto tcp from 10.2.0.0/24 to 10.3.0.5 port 443 keep state",
		"pass in log quick on utun6 inet proto udp from 10.2.0.0/24 to 10.3.0.0/24 port 53 no state",
		"pass out log quick on utun6 inet proto udp from 10.2.0.0/24 to 10.3.0.0/24 port 53 no state",
		"pass in log quick on utun6 inet proto tcp from 10.2.0.9 to 10.3.0.0/24 flags S/SA no state",
		"pass in log quick on utun6 inet from 10.2.0.9 to 10.3.0.0/24 no state",
		"pass out log quick on utun6 inet from 10.2.0.9 to 10.3.0.0/24 no state",
		"pass in log quick on utun6 inet6 proto icmp6 from fd00:3::/64 to fd00:3::1 no state",
		"pass in quick on utun8 inet proto udp from 10.4.0.1 port 7201 to 10.4.0.2 no state",
		"pass out quick on utun8 inet proto udp from 10.4.0.2 to 10.4.0.1 port 7201 no state",
		"pass out quick on utun8 inet proto tcp from 10.4.0.1 port 7202 to 10.4.0.2 port 443 keep state",
		"pass out quick on utun8 inet proto tcp from 10.4.0.2 port 443 to 10.4.0.1 port 7202 flags A/A no state",
		"block out quick on utun8 inet proto udp from (utun8) port 7203 to 10.4.0.2 label \"plexd-default-deny\"",
		"block out quick on utun4 inet all tagged plexd-device-deny label \"plexd-device-deny\"",
		"block out quick on utun4 inet from 10.9.0.0/24 to any fragment label \"plexd-device-deny\"",
		"pass out on utun9 inet all keep state label \"plexd-device\"",
		"pass in on utun9 inet all no state tag plexd-device-deny label \"plexd-device\"",
		"pass in on utun9 inet proto icmp from any to 10.5.0.0/16 keep state tag plexd-mesh-rewrite label \"plexd-device-allow\"",
		"pass in on utun9 inet proto udp from 10.9.0.2 to 10.5.0.0/16 port 53:60 keep state tag plexd-mesh-rewrite label \"plexd-device-allow\"",
		"pass in on utun9 inet from 10.9.0.3 to any keep state tag plexd-mesh-rewrite label \"plexd-device-allow\"",
		"pass in log on utun9 inet proto tcp from 10.9.0.2 to 10.5.0.7 port 443 keep state tag plexd-mesh-rewrite label \"plexd-device-allow\"",
		"pass in on utun9 inet all fragment no state label \"plexd-device\"",
		"block in quick on utun9 inet from any to (utun4) tagged plexd-device-deny label \"plexd-device-deny\"",
		"block in quick on utun9 inet from any to (utun4) fragment label \"plexd-device-deny\"",
	} {
		if !slices.Contains(lines, form) {
			t.Errorf("rendered anchor misses %q:\n%s", form, text)
		}
	}

	// pfctl -n only parses the anchor, which needs no access to /dev/pf, so
	// this runs unprivileged and still proves the rendered syntax is pf's.
	ctx, cancel := context.WithTimeout(context.Background(), pfctlTimeout)
	defer cancel()
	out, err := execCommand(ctx, text, pfctlPath, "-n", "-q", "-a", pfAnchor, "-f", "-")
	if err != nil {
		t.Fatalf("pfctl rejected the rendered anchor: %v\n%s\n%s", err, text, out)
	}
}

func TestPFController_FlushChain(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)

	if err := ctrl.ApplyRules("plexd-mesh", sixRules); err != nil {
		t.Fatalf("ApplyRules() error = %v, want nil", err)
	}
	if err := ctrl.FlushChain("plexd-mesh"); err != nil {
		t.Fatalf("FlushChain() error = %v, want nil", err)
	}

	checkCalls(t, runner,
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: sixRulesText},
		runnerCall{Args: []string{"-E"}},
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "# chain plexd-mesh\n"},
	)
}

func TestPFController_FlushChain_Unknown(t *testing.T) {
	ctrl, runner := newTestPFController(t)

	if err := ctrl.FlushChain("plexd-mesh"); err != nil {
		t.Fatalf("FlushChain() error = %v, want nil", err)
	}

	checkCalls(t, runner)
}

// A reload pfctl rejects has to leave the controller's picture at what the
// kernel still enforces. Without the restore the chain would read as empty
// while its rules are loaded, and the next apply would render an anchor
// without them: the operator would see rules vanish with nothing logged.
func TestPFController_FlushChain_LoadFails(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	seedProbe(runner)

	if err := ctrl.ApplyRules("plexd-mesh", sixRules); err != nil {
		t.Fatalf("ApplyRules() error = %v, want nil", err)
	}

	runner.outputs[loadKey] = []byte("pfctl: /dev/pf: Permission denied")
	runner.errs[loadKey] = errors.New("exit status 1")

	err := ctrl.FlushChain("plexd-mesh")
	want := `policy: pf: flush chain: /sbin/pfctl -a com.apple/plexd -f -: exit status 1:`
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("FlushChain() error = %v, want prefix %q", err, want)
	}

	// The rules the kernel still holds were restored, so the next load carries
	// them again.
	delete(runner.outputs, loadKey)
	delete(runner.errs, loadKey)
	if err := ctrl.AddNATMasquerade("en1"); err != nil {
		t.Fatalf("AddNATMasquerade() error = %v, want nil", err)
	}

	calls := runner.callsFor(pfctlPath)
	got := calls[len(calls)-1].Stdin
	wantText := pfHeader + "nat on en1 inet from any to any -> (en1)\n" + sixRulesText[len(pfHeader):]
	if got != wantText {
		t.Errorf("stdin =\n%q\nwant\n%q", got, wantText)
	}
}

func TestPFController_DeleteChain_LastReleases(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)

	if err := ctrl.EnsureChain("plexd-mesh"); err != nil {
		t.Fatalf("EnsureChain() error = %v, want nil", err)
	}
	if err := ctrl.DeleteChain("plexd-mesh"); err != nil {
		t.Fatalf("DeleteChain() error = %v, want nil", err)
	}

	checkCalls(t, runner,
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "# chain plexd-mesh\n"},
		runnerCall{Args: []string{"-E"}},
		runnerCall{Args: []string{"-a", pfAnchor, "-F", "all"}},
		runnerCall{Args: []string{"-X", "13971906727590307623"}},
	)
	if ctrl.token != "" {
		t.Errorf("token = %q, want empty", ctrl.token)
	}
}

func TestPFController_DeleteChain_KeepsNAT(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	seedProbe(runner)

	if err := ctrl.EnsureChain("plexd-mesh"); err != nil {
		t.Fatalf("EnsureChain() error = %v, want nil", err)
	}
	if err := ctrl.AddNATMasquerade("en1"); err != nil {
		t.Fatalf("AddNATMasquerade() error = %v, want nil", err)
	}
	if err := ctrl.DeleteChain("plexd-mesh"); err != nil {
		t.Fatalf("DeleteChain() error = %v, want nil", err)
	}

	checkCalls(t, runner,
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "# chain plexd-mesh\n"},
		runnerCall{Args: []string{"-E"}},
		probeCalls[0], probeCalls[1],
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "nat on en1 inet from any to any -> (en1)\n# chain plexd-mesh\n"},
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "nat on en1 inet from any to any -> (en1)\n"},
	)
}

func TestPFController_DeleteChain_Unknown(t *testing.T) {
	ctrl, runner := newTestPFController(t)

	if err := ctrl.DeleteChain("plexd-mesh"); err != nil {
		t.Fatalf("DeleteChain() error = %v, want nil", err)
	}

	checkCalls(t, runner)
}

func TestPFController_DeleteChain_FlushFails(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)

	if err := ctrl.EnsureChain("plexd-mesh"); err != nil {
		t.Fatalf("EnsureChain() error = %v, want nil", err)
	}
	runner.errs[flushKey] = errors.New("exit status 1")

	err := ctrl.DeleteChain("plexd-mesh")
	want := "policy: pf: delete chain: /sbin/pfctl -a com.apple/plexd -F all: exit status 1"
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("DeleteChain() error = %v, want prefix %q", err, want)
	}

	// The chain is still known, so a retry flushes again.
	if err := ctrl.DeleteChain("plexd-mesh"); err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("DeleteChain() retry error = %v, want prefix %q", err, want)
	}
	calls := runner.callsFor(pfctlPath)
	if got := len(calls); got != 4 {
		t.Fatalf("pfctl calls = %d, want 4: %+v", got, calls)
	}
}

func TestPFController_DeleteChain_ReleaseFails(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)

	if err := ctrl.EnsureChain("plexd-mesh"); err != nil {
		t.Fatalf("EnsureChain() error = %v, want nil", err)
	}
	runner.errs[pfKey("-X", "13971906727590307623")] = errors.New("exit status 1")

	err := ctrl.DeleteChain("plexd-mesh")
	want := "policy: pf: delete chain: /sbin/pfctl -X 13971906727590307623: exit status 1"
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("DeleteChain() error = %v, want prefix %q", err, want)
	}
	// A leaked reference cannot be given back with the same token, so the
	// controller drops it and the retry runs nothing.
	if ctrl.token != "" {
		t.Errorf("token = %q, want empty", ctrl.token)
	}

	before := len(runner.callsFor(pfctlPath))
	if err := ctrl.DeleteChain("plexd-mesh"); err != nil {
		t.Fatalf("DeleteChain() retry error = %v, want nil", err)
	}
	if got := len(runner.callsFor(pfctlPath)); got != before {
		t.Errorf("pfctl calls = %d, want %d", got, before)
	}
}

func TestPFController_AddNATMasquerade(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	seedProbe(runner)

	if err := ctrl.EnsureChain("plexd-mesh"); err != nil {
		t.Fatalf("EnsureChain() error = %v, want nil", err)
	}
	if err := ctrl.ApplyRules("plexd-mesh", sixRules); err != nil {
		t.Fatalf("ApplyRules() error = %v, want nil", err)
	}
	if err := ctrl.AddNATMasquerade("en1"); err != nil {
		t.Fatalf("AddNATMasquerade() error = %v, want nil", err)
	}

	checkCalls(t, runner,
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "# chain plexd-mesh\n"},
		runnerCall{Args: []string{"-E"}},
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: sixRulesText},
		probeCalls[0], probeCalls[1],
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "nat on en1 inet from any to any -> (en1)\n" + sixRulesText[len(pfHeader):]},
	)
}

func TestPFController_AddNATMasquerade_Alone(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	seedProbe(runner)

	if err := ctrl.AddNATMasquerade("en1"); err != nil {
		t.Fatalf("AddNATMasquerade() error = %v, want nil", err)
	}

	checkCalls(t, runner,
		probeCalls[0], probeCalls[1],
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "nat on en1 inet from any to any -> (en1)\n"},
		runnerCall{Args: []string{"-E"}},
	)
}

func TestPFController_AddNATMasquerade_Repeat(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	seedProbe(runner)

	if err := ctrl.AddNATMasquerade("en1"); err != nil {
		t.Fatalf("AddNATMasquerade() error = %v, want nil", err)
	}
	if err := ctrl.AddNATMasquerade("en1"); err != nil {
		t.Fatalf("AddNATMasquerade() repeat error = %v, want nil", err)
	}

	// Only the first call probes: the anchor reference cannot go away while
	// plexd holds a rule in it, and the reconciler repeats this call.
	natText := pfHeader + "nat on en1 inet from any to any -> (en1)\n"
	checkCalls(t, runner,
		probeCalls[0], probeCalls[1],
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: natText},
		runnerCall{Args: []string{"-E"}},
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: natText},
	)
}

func TestPFController_AddNATMasquerade_EmptyInterface(t *testing.T) {
	ctrl, runner := newTestPFController(t)

	err := ctrl.AddNATMasquerade("")
	want := `bridge: add NAT masquerade on "": interface name is empty`
	if err == nil || err.Error() != want {
		t.Fatalf("AddNATMasquerade() error = %v, want %q", err, want)
	}

	checkCalls(t, runner)
}

func TestPFController_AddNATMasquerade_LoadFails(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	seedProbe(runner)
	runner.outputs[loadKey] = []byte("pfctl: /dev/pf: Permission denied")
	runner.errs[loadKey] = errors.New("exit status 1")

	err := ctrl.AddNATMasquerade("en1")
	want := `bridge: add NAT masquerade on "en1": policy: pf: add NAT masquerade: /sbin/pfctl -a com.apple/plexd -f -: exit status 1:`
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("AddNATMasquerade() error = %v, want prefix %q", err, want)
	}
	if !strings.Contains(err.Error(), "(policy enforcement on macOS requires root)") {
		t.Errorf("AddNATMasquerade() error = %v, want the root hint", err)
	}
	if ctrl.natIface != "" {
		t.Errorf("natIface = %q, want empty", ctrl.natIface)
	}
}

// The bridge path is the only caller left once policy enforcement is off, and
// an anchor the main ruleset no longer references translates nothing while
// every pfctl call still succeeds. The first AddNATMasquerade therefore probes,
// and nothing may reach the kernel when that probe fails.
func TestPFController_AddNATMasquerade_ProbeFails(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[pfKey("-s", "rules")] = []byte(okRules)
	runner.outputs[pfKey("-s", "nat")] = []byte("rdr-anchor \"com.apple/*\" all\n")

	err := ctrl.AddNATMasquerade("en1")
	want := `bridge: add NAT masquerade on "en1": policy: pf: probe: the main ruleset does not reference nat-anchor "com.apple/*"`
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("AddNATMasquerade() error = %v, want prefix %q", err, want)
	}
	if ctrl.natIface != "" {
		t.Errorf("natIface = %q, want empty", ctrl.natIface)
	}

	checkCalls(t, runner, probeCalls[0], probeCalls[1])
}

func TestPFController_RemoveNATMasquerade(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	seedProbe(runner)

	if err := ctrl.EnsureChain("plexd-mesh"); err != nil {
		t.Fatalf("EnsureChain() error = %v, want nil", err)
	}
	if err := ctrl.AddNATMasquerade("en1"); err != nil {
		t.Fatalf("AddNATMasquerade() error = %v, want nil", err)
	}
	if err := ctrl.RemoveNATMasquerade("en1"); err != nil {
		t.Fatalf("RemoveNATMasquerade() error = %v, want nil", err)
	}

	checkCalls(t, runner,
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "# chain plexd-mesh\n"},
		runnerCall{Args: []string{"-E"}},
		probeCalls[0], probeCalls[1],
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "nat on en1 inet from any to any -> (en1)\n# chain plexd-mesh\n"},
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "# chain plexd-mesh\n"},
	)
}

func TestPFController_RemoveNATMasquerade_Alone(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	seedProbe(runner)

	if err := ctrl.AddNATMasquerade("en1"); err != nil {
		t.Fatalf("AddNATMasquerade() error = %v, want nil", err)
	}
	if err := ctrl.RemoveNATMasquerade("en1"); err != nil {
		t.Fatalf("RemoveNATMasquerade() error = %v, want nil", err)
	}

	checkCalls(t, runner,
		probeCalls[0], probeCalls[1],
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "nat on en1 inet from any to any -> (en1)\n"},
		runnerCall{Args: []string{"-E"}},
		runnerCall{Args: []string{"-a", pfAnchor, "-F", "all"}},
		runnerCall{Args: []string{"-X", "13971906727590307623"}},
	)
}

func TestPFController_RemoveNATMasquerade_NotConfigured(t *testing.T) {
	ctrl, runner := newTestPFController(t)

	if err := ctrl.RemoveNATMasquerade("en1"); err != nil {
		t.Fatalf("RemoveNATMasquerade() error = %v, want nil", err)
	}

	checkCalls(t, runner)
}

func TestPFController_RemoveNATMasquerade_LoadFails(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	seedProbe(runner)

	if err := ctrl.EnsureChain("plexd-mesh"); err != nil {
		t.Fatalf("EnsureChain() error = %v, want nil", err)
	}
	if err := ctrl.AddNATMasquerade("en1"); err != nil {
		t.Fatalf("AddNATMasquerade() error = %v, want nil", err)
	}
	runner.errs[loadKey] = errors.New("exit status 1")

	err := ctrl.RemoveNATMasquerade("en1")
	want := `bridge: remove NAT masquerade on "en1": policy: pf: remove NAT masquerade:`
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("RemoveNATMasquerade() error = %v, want prefix %q", err, want)
	}
	if ctrl.natIface != "en1" {
		t.Errorf("natIface = %q, want %q", ctrl.natIface, "en1")
	}
}

// The lines a mesh source rewrite from utun7 onto utun4 adds to the anchor:
// the nat line ahead of every chain, the two filter lines behind them.
const (
	utun7NATLine    = "nat pass on utun4 inet from any to any tagged plexd-mesh-rewrite -> (utun4)\n"
	utun7FilterText = "pass out on utun7 inet all keep state\n" +
		"pass in on utun7 inet all keep state tag plexd-mesh-rewrite\n"
)

func TestPFController_AddMeshSourceRewrite(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	seedProbe(runner)

	if err := ctrl.EnsureChain("plexd-mesh"); err != nil {
		t.Fatalf("EnsureChain() error = %v, want nil", err)
	}
	if err := ctrl.ApplyRules("plexd-mesh", sixRules); err != nil {
		t.Fatalf("ApplyRules() error = %v, want nil", err)
	}
	if err := ctrl.AddMeshSourceRewrite("utun7", "utun4"); err != nil {
		t.Fatalf("AddMeshSourceRewrite() error = %v, want nil", err)
	}

	checkCalls(t, runner,
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + "# chain plexd-mesh\n"},
		runnerCall{Args: []string{"-E"}},
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: sixRulesText},
		probeCalls[0], probeCalls[1],
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + utun7NATLine + sixRulesText[len(pfHeader):] + utun7FilterText},
	)
}

// Rewrites onto one mesh interface share its nat line. The nat lines follow
// the mesh interfaces' names, the filter lines the source interfaces'.
func TestPFController_AddMeshSourceRewrite_OneNATLinePerMeshInterface(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	seedProbe(runner)

	for _, r := range [][2]string{{"utun9", "utun4"}, {"utun7", "utun4"}, {"utun8", "utun3"}} {
		if err := ctrl.AddMeshSourceRewrite(r[0], r[1]); err != nil {
			t.Fatalf("AddMeshSourceRewrite(%q, %q) error = %v, want nil", r[0], r[1], err)
		}
	}

	calls := runner.callsFor(pfctlPath)
	want := pfHeader +
		"nat pass on utun3 inet from any to any tagged plexd-mesh-rewrite -> (utun3)\n" +
		utun7NATLine +
		utun7FilterText +
		"pass out on utun8 inet all keep state\n" +
		"pass in on utun8 inet all keep state tag plexd-mesh-rewrite\n" +
		"pass out on utun9 inet all keep state\n" +
		"pass in on utun9 inet all keep state tag plexd-mesh-rewrite\n"
	if got := calls[len(calls)-1]; !slices.Equal(got.Args, []string{"-a", pfAnchor, "-f", "-"}) || got.Stdin != want {
		t.Errorf("last call = %v with stdin\n%q\nwant a load of\n%q", got.Args, got.Stdin, want)
	}
}

// The first rewrite probes the main ruleset unless the bridge NAT already
// did, because nothing else on the bridge path checks that the kernel still
// evaluates the anchor.
func TestPFController_AddMeshSourceRewrite_Probe(t *testing.T) {
	t.Run("without NAT", func(t *testing.T) {
		ctrl, runner := newTestPFController(t)
		runner.outputs[enableKey] = []byte(tokenOut)
		seedProbe(runner)

		if err := ctrl.AddMeshSourceRewrite("utun7", "utun4"); err != nil {
			t.Fatalf("AddMeshSourceRewrite() error = %v, want nil", err)
		}

		checkCalls(t, runner,
			probeCalls[0], probeCalls[1],
			runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + utun7NATLine + utun7FilterText},
			runnerCall{Args: []string{"-E"}},
		)
	})

	t.Run("with NAT", func(t *testing.T) {
		ctrl, runner := newTestPFController(t)
		runner.outputs[enableKey] = []byte(tokenOut)
		seedProbe(runner)

		if err := ctrl.AddNATMasquerade("en1"); err != nil {
			t.Fatalf("AddNATMasquerade() error = %v, want nil", err)
		}
		if err := ctrl.AddMeshSourceRewrite("utun7", "utun4"); err != nil {
			t.Fatalf("AddMeshSourceRewrite() error = %v, want nil", err)
		}

		natLine := "nat on en1 inet from any to any -> (en1)\n"
		checkCalls(t, runner,
			probeCalls[0], probeCalls[1],
			runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + natLine},
			runnerCall{Args: []string{"-E"}},
			runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + natLine + utun7NATLine + utun7FilterText},
		)
	})
}

func TestPFController_AddMeshSourceRewrite_Repeat(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	seedProbe(runner)

	if err := ctrl.AddMeshSourceRewrite("utun7", "utun4"); err != nil {
		t.Fatalf("AddMeshSourceRewrite() error = %v, want nil", err)
	}
	// The second call names another mesh interface: the rewrite that exists
	// for utun7 is left alone, as on Linux.
	if err := ctrl.AddMeshSourceRewrite("utun7", "utun5"); err != nil {
		t.Fatalf("AddMeshSourceRewrite() repeat error = %v, want nil", err)
	}

	checkCalls(t, runner,
		probeCalls[0], probeCalls[1],
		runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + utun7NATLine + utun7FilterText},
		runnerCall{Args: []string{"-E"}},
	)
}

// A vendor client reports the name of its interface, and the name becomes pf
// rule text, so a name that is no kernel interface name is refused before
// anything reaches pfctl.
func TestPFController_AddMeshSourceRewrite_InvalidName(t *testing.T) {
	for _, name := range []string{"", "utun012345678901", "utun7\npass all"} {
		for _, args := range [][2]string{{name, "utun4"}, {"utun7", name}} {
			ctrl, runner := newTestPFController(t)

			err := ctrl.AddMeshSourceRewrite(args[0], args[1])
			want := fmt.Sprintf("bridge: add mesh source rewrite: invalid interface name %q", name)
			if err == nil || err.Error() != want {
				t.Errorf("AddMeshSourceRewrite(%q, %q) error = %v, want %q", args[0], args[1], err, want)
			}
			if calls := runner.callsFor(pfctlPath); len(calls) != 0 {
				t.Errorf("AddMeshSourceRewrite(%q, %q) ran pfctl: %+v", args[0], args[1], calls)
			}
			if len(ctrl.rewrites) != 0 {
				t.Errorf("rewrites = %v, want none", ctrl.rewrites)
			}
		}
	}

	// 15 characters, the kernel's limit, pass the check.
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	seedProbe(runner)
	if err := ctrl.AddMeshSourceRewrite("wg-s2s-a0a0a0e1", "utun4"); err != nil {
		t.Errorf("AddMeshSourceRewrite() of a 15-character name error = %v, want nil", err)
	}
}

func TestPFController_AddMeshSourceRewrite_ProbeFails(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	runner.outputs[pfKey("-s", "rules")] = []byte(okRules)
	runner.outputs[pfKey("-s", "nat")] = []byte("rdr-anchor \"com.apple/*\" all\n")

	err := ctrl.AddMeshSourceRewrite("utun7", "utun4")
	want := `bridge: add mesh source rewrite from "utun7" to "utun4": policy: pf: probe: the main ruleset does not reference nat-anchor "com.apple/*"`
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("AddMeshSourceRewrite() error = %v, want prefix %q", err, want)
	}
	checkCalls(t, runner, probeCalls[0], probeCalls[1])

	seedProbe(runner)
	if err := ctrl.AddMeshSourceRewrite("utun8", "utun4"); err != nil {
		t.Fatalf("AddMeshSourceRewrite() after the probe passes error = %v, want nil", err)
	}
	if text := lastLoad(t, runner); strings.Contains(text, "utun7") {
		t.Errorf("the next load carries a line for utun7:\n%s", text)
	}
}

func TestPFController_AddMeshSourceRewrite_LoadFails(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	seedProbe(runner)
	loadErr := errors.New("exit status 1")
	runner.errs[loadKey] = loadErr

	err := ctrl.AddMeshSourceRewrite("utun7", "utun4")
	want := `bridge: add mesh source rewrite from "utun7" to "utun4": policy: pf: add mesh source rewrite: /sbin/pfctl -a com.apple/plexd -f -:`
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("AddMeshSourceRewrite() error = %v, want prefix %q", err, want)
	}
	if !errors.Is(err, loadErr) {
		t.Errorf("errors.Is(err, the runner's error) = false, want true: %v", err)
	}
	if len(ctrl.rewrites) != 0 {
		t.Errorf("rewrites = %v, want none", ctrl.rewrites)
	}

	delete(runner.errs, loadKey)
	if err := ctrl.EnsureChain("plexd-mesh"); err != nil {
		t.Fatalf("EnsureChain() error = %v, want nil", err)
	}
	if text := lastLoad(t, runner); strings.Contains(text, "utun7") {
		t.Errorf("the next load carries a line for utun7:\n%s", text)
	}
}

// lastLoad returns the stdin of the last pfctl load and fails the test when
// pfctl loaded nothing.
func lastLoad(t *testing.T, runner *recordingRunner) string {
	t.Helper()

	calls := runner.callsFor(pfctlPath)
	for _, c := range slices.Backward(calls) {
		if slices.Equal(c.Args, []string{"-a", pfAnchor, "-f", "-"}) {
			return c.Stdin
		}
	}
	t.Fatalf("pfctl loaded nothing: %+v", calls)
	return ""
}

func TestPFController_RemoveMeshSourceRewrite(t *testing.T) {
	t.Run("the last one flushes and releases", func(t *testing.T) {
		ctrl, runner := newTestPFController(t)
		runner.outputs[enableKey] = []byte(tokenOut)
		seedProbe(runner)

		if err := ctrl.AddMeshSourceRewrite("utun7", "utun4"); err != nil {
			t.Fatalf("AddMeshSourceRewrite() error = %v, want nil", err)
		}
		if err := ctrl.RemoveMeshSourceRewrite("utun7", "utun4"); err != nil {
			t.Fatalf("RemoveMeshSourceRewrite() error = %v, want nil", err)
		}

		checkCalls(t, runner,
			probeCalls[0], probeCalls[1],
			runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + utun7NATLine + utun7FilterText},
			runnerCall{Args: []string{"-E"}},
			runnerCall{Args: []string{"-a", pfAnchor, "-F", "all"}},
			runnerCall{Args: []string{"-X", "13971906727590307623"}},
		)
	})

	t.Run("an unknown interface", func(t *testing.T) {
		ctrl, runner := newTestPFController(t)

		if err := ctrl.RemoveMeshSourceRewrite("utun7", "utun4"); err != nil {
			t.Fatalf("RemoveMeshSourceRewrite() error = %v, want nil", err)
		}
		checkCalls(t, runner)
	})

	t.Run("the load fails", func(t *testing.T) {
		ctrl, runner := newTestPFController(t)
		runner.outputs[enableKey] = []byte(tokenOut)
		seedProbe(runner)

		if err := ctrl.EnsureChain("plexd-mesh"); err != nil {
			t.Fatalf("EnsureChain() error = %v, want nil", err)
		}
		if err := ctrl.AddMeshSourceRewrite("utun7", "utun4"); err != nil {
			t.Fatalf("AddMeshSourceRewrite() error = %v, want nil", err)
		}
		loadErr := errors.New("exit status 1")
		runner.errs[loadKey] = loadErr

		err := ctrl.RemoveMeshSourceRewrite("utun7", "utun4")
		want := `bridge: remove mesh source rewrite from "utun7":`
		if err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Fatalf("RemoveMeshSourceRewrite() error = %v, want prefix %q", err, want)
		}
		if !errors.Is(err, loadErr) {
			t.Errorf("errors.Is(err, the runner's error) = false, want true: %v", err)
		}

		delete(runner.errs, loadKey)
		if err := ctrl.EnsureChain("plexd-other"); err != nil {
			t.Fatalf("EnsureChain() error = %v, want nil", err)
		}
		if text := lastLoad(t, runner); !strings.Contains(text, utun7NATLine) || !strings.Contains(text, utun7FilterText) {
			t.Errorf("the next load lost the rewrite of utun7:\n%s", text)
		}
	})
}

func TestPFController_ResetMeshSourceRewrite(t *testing.T) {
	t.Run("with a chain and two rewrites", func(t *testing.T) {
		ctrl, runner := newTestPFController(t)
		runner.outputs[enableKey] = []byte(tokenOut)
		seedProbe(runner)

		if err := ctrl.ApplyRules("plexd-mesh", sixRules); err != nil {
			t.Fatalf("ApplyRules() error = %v, want nil", err)
		}
		for _, from := range []string{"utun7", "utun8"} {
			if err := ctrl.AddMeshSourceRewrite(from, "utun4"); err != nil {
				t.Fatalf("AddMeshSourceRewrite(%q) error = %v, want nil", from, err)
			}
		}
		if err := ctrl.ResetMeshSourceRewrite(); err != nil {
			t.Fatalf("ResetMeshSourceRewrite() error = %v, want nil", err)
		}

		if text := lastLoad(t, runner); text != sixRulesText {
			t.Errorf("the reset loaded\n%q\nwant the chain alone\n%q", text, sixRulesText)
		}
		if len(ctrl.rewrites) != 0 {
			t.Errorf("rewrites = %v, want none", ctrl.rewrites)
		}
	})

	// A start resets before it holds anything, and the lines a killed
	// process left sit in an anchor this process never loaded.
	t.Run("on a new controller", func(t *testing.T) {
		ctrl, runner := newTestPFController(t)

		if err := ctrl.ResetMeshSourceRewrite(); err != nil {
			t.Fatalf("ResetMeshSourceRewrite() error = %v, want nil", err)
		}
		checkCalls(t, runner, runnerCall{Args: []string{"-a", pfAnchor, "-F", "all"}})
	})

	t.Run("with rewrites alone", func(t *testing.T) {
		ctrl, runner := newTestPFController(t)
		runner.outputs[enableKey] = []byte(tokenOut)
		seedProbe(runner)

		if err := ctrl.AddMeshSourceRewrite("utun7", "utun4"); err != nil {
			t.Fatalf("AddMeshSourceRewrite() error = %v, want nil", err)
		}
		if err := ctrl.ResetMeshSourceRewrite(); err != nil {
			t.Fatalf("ResetMeshSourceRewrite() error = %v, want nil", err)
		}

		checkCalls(t, runner,
			probeCalls[0], probeCalls[1],
			runnerCall{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: pfHeader + utun7NATLine + utun7FilterText},
			runnerCall{Args: []string{"-E"}},
			runnerCall{Args: []string{"-a", pfAnchor, "-F", "all"}},
			runnerCall{Args: []string{"-X", "13971906727590307623"}},
		)
	})

	t.Run("pfctl fails", func(t *testing.T) {
		ctrl, runner := newTestPFController(t)
		runner.outputs[enableKey] = []byte(tokenOut)
		seedProbe(runner)

		if err := ctrl.AddMeshSourceRewrite("utun7", "utun4"); err != nil {
			t.Fatalf("AddMeshSourceRewrite() error = %v, want nil", err)
		}
		flushErr := errors.New("exit status 1")
		runner.errs[flushKey] = flushErr

		err := ctrl.ResetMeshSourceRewrite()
		want := "bridge: reset mesh source rewrite: policy: pf: reset mesh source rewrite: /sbin/pfctl -a com.apple/plexd -F all:"
		if err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Fatalf("ResetMeshSourceRewrite() error = %v, want prefix %q", err, want)
		}
		if !errors.Is(err, flushErr) {
			t.Errorf("errors.Is(err, the runner's error) = false, want true: %v", err)
		}
		if got := ctrl.rewrites["utun7"]; got != "utun4" {
			t.Errorf("rewrites = %v, want the rewrite of utun7 restored", ctrl.rewrites)
		}
	})
}

// labelsKey is the answer-map key of the pfctl call DropCounts runs.
var labelsKey = pfKey("-a", pfAnchor, "-sl")

// DropCounts sums fields 3 and 4, packets and bytes, of the pfctl -sl lines of
// the drop label and skips every other line. A label line it cannot read, an
// output without one, a failed pfctl and a chain the controller does not hold
// are errors. It reads the counters and never reloads the anchor.
func TestPFController_DropCounts(t *testing.T) {
	// applied returns a controller that loaded sixRules into chain
	// plexd-mesh and whose pfctl -sl prints out and fails with runErr.
	applied := func(t *testing.T, out string, runErr error) (*PFController, *recordingRunner) {
		t.Helper()
		ctrl, runner := newTestPFController(t)
		runner.outputs[enableKey] = []byte(tokenOut)
		if err := ctrl.ApplyRules("plexd-mesh", sixRules); err != nil {
			t.Fatalf("ApplyRules() error = %v, want nil", err)
		}
		runner.outputs[labelsKey] = []byte(out)
		if runErr != nil {
			runner.errs[labelsKey] = runErr
		}
		return ctrl, runner
	}
	loadCalls := []runnerCall{
		{Args: []string{"-a", pfAnchor, "-f", "-"}, Stdin: sixRulesText},
		{Args: []string{"-E"}},
	}
	labelsCall := runnerCall{Args: []string{"-a", pfAnchor, "-sl"}}

	for _, tt := range []struct {
		name        string
		out         string
		wantPackets uint64
		wantBytes   uint64
	}{
		{
			// The default deny's block in and block out lines.
			name: "two label lines summed",
			out: "plexd-default-deny 12 3 120 3 120 0 0\n" +
				"plexd-default-deny 7 2 96 0 0 2 96\n",
			wantPackets: 5,
			wantBytes:   216,
		},
		{
			// pfctl writes its ALTQ warnings into the same output.
			name: "another label ignored",
			out: "No ALTQ support in kernel\nALTQ related functions disabled\n" +
				"plexd-other 50 40 4000 20 2000 20 2000\n" +
				"plexd-default-deny 12 3 120 3 120 0 0\n" +
				"plexd-default-deny-extra 9 9 900 9 900 0 0\n",
			wantPackets: 3,
			wantBytes:   120,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctrl, runner := applied(t, tt.out, nil)

			gotPackets, gotBytes, err := ctrl.DropCounts("plexd-mesh")
			if err != nil {
				t.Fatalf("DropCounts() error = %v, want nil", err)
			}
			if gotPackets != tt.wantPackets || gotBytes != tt.wantBytes {
				t.Errorf("DropCounts() = %d, %d, want %d, %d", gotPackets, gotBytes, tt.wantPackets, tt.wantBytes)
			}
			checkCalls(t, runner, append(loadCalls, labelsCall)...)
		})
	}

	for _, tt := range []struct {
		name   string
		out    string
		runErr error
		chain  string
		want   string // a part of the error after the prefix
	}{
		{
			name: "label line with three fields",
			out:  "plexd-default-deny 12 3\n",
			want: `line "plexd-default-deny 12 3" has 3 fields, want at least 4`,
		},
		{
			name: "non-numeric count",
			out:  "plexd-default-deny 12 3 many 3 120 0 0\n",
			want: `bytes: strconv.ParseUint: parsing "many": invalid syntax`,
		},
		{
			name: "no label line",
			out:  "No ALTQ support in kernel\nALTQ related functions disabled\n",
			want: `/sbin/pfctl -a com.apple/plexd -sl printed no line labelled "plexd-default-deny"`,
		},
		{
			name:   "pfctl exit status 1",
			out:    "pfctl: /dev/pf: Permission denied",
			runErr: errors.New("exit status 1"),
			want:   "/sbin/pfctl -a com.apple/plexd -sl: exit status 1: pfctl: /dev/pf: Permission denied",
		},
		{
			name:  "chain the controller does not hold",
			out:   "plexd-default-deny 12 3 120 3 120 0 0\n",
			chain: "plexd-other",
			want:  `no chain "plexd-other"`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctrl, runner := applied(t, tt.out, tt.runErr)
			chain := tt.chain
			if chain == "" {
				chain = "plexd-mesh"
			}

			gotPackets, gotBytes, err := ctrl.DropCounts(chain)
			const prefix = "policy: pf: drop counts: "
			if err == nil || !strings.HasPrefix(err.Error(), prefix) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("DropCounts() error = %v, want %q followed by %q", err, prefix, tt.want)
			}
			if gotPackets != 0 || gotBytes != 0 {
				t.Errorf("DropCounts() = %d, %d with an error, want 0, 0", gotPackets, gotBytes)
			}
			if tt.chain != "" {
				// A chain it does not hold never reaches pfctl.
				checkCalls(t, runner, loadCalls...)
				return
			}
			checkCalls(t, runner, append(loadCalls, labelsCall)...)
		})
	}
}

func TestPFController_CommandsCarryDeadline(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[pfKey("-s", "rules")] = []byte(okRules)
	runner.outputs[pfKey("-s", "nat")] = []byte(okNAT)
	runner.outputs[enableKey] = []byte(tokenOut)
	runner.outputs[labelsKey] = []byte("plexd-default-deny 0 0 0 0 0 0 0\n")

	if err := ctrl.Probe(); err != nil {
		t.Fatalf("Probe() error = %v, want nil", err)
	}
	if err := ctrl.EnsureChain("plexd-mesh"); err != nil {
		t.Fatalf("EnsureChain() error = %v, want nil", err)
	}
	if _, _, err := ctrl.DropCounts("plexd-mesh"); err != nil {
		t.Fatalf("DropCounts() error = %v, want nil", err)
	}
	if err := ctrl.DeleteChain("plexd-mesh"); err != nil {
		t.Fatalf("DeleteChain() error = %v, want nil", err)
	}

	if len(runner.deadlines) == 0 {
		t.Fatal("no command ran")
	}
	for i, hasDeadline := range runner.deadlines {
		if !hasDeadline {
			t.Errorf("call %d ran without a deadline", i)
		}
	}
}

// TestPFController_Real drives the host's pf. It loads rules on plexd99, a
// name pf accepts and no interface carries, so nothing on the machine running
// the test is filtered or translated.
func TestPFController_Real(t *testing.T) {
	// The gate is a variable rather than the effective uid alone: sudo go test
	// ./... on a developer's Mac would otherwise enable pf on their host and
	// load a real anchor, and a panic between the load and the cleanup leaks
	// the pf reference. The Windows real tests gate the same way.
	if os.Getenv("PLEXD_TEST_REAL_PF") != "1" {
		t.Skip("set PLEXD_TEST_REAL_PF=1 to load a real pf anchor")
	}
	if os.Geteuid() != 0 {
		t.Skip("loading a pf anchor needs root; run with sudo")
	}

	pfctlOut := func(args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), pfctlTimeout)
		defer cancel()
		out, err := execCommand(ctx, nil, pfctlPath, args...)
		if err != nil {
			t.Fatalf("pfctl %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}

	// pf is left as it was found: plexd only releases its own reference, and
	// on a host that had pf enabled another one keeps it on.
	wasEnabled := strings.Contains(pfctlOut("-s", "info"), "Status: Enabled")

	ctrl := NewPFController(testLogger())
	if err := ctrl.Probe(); err != nil {
		t.Fatalf("Probe() error = %v, want nil", err)
	}

	t.Cleanup(func() {
		if err := ctrl.RemoveNATMasquerade("plexd99"); err != nil {
			t.Errorf("cleanup RemoveNATMasquerade() error = %v", err)
		}
		if err := ctrl.DeleteChain("plexd-test"); err != nil {
			t.Errorf("cleanup DeleteChain() error = %v", err)
		}
	})

	if err := ctrl.EnsureChain("plexd-test"); err != nil {
		t.Fatalf("EnsureChain() error = %v, want nil", err)
	}
	rules := []FirewallRule{
		{Interface: "plexd99", SrcIP: "10.255.252.0/30", DstIP: "10.255.252.4/30", Port: 443, Protocol: "tcp", Action: "allow"},
		{Interface: "plexd99", SrcIP: "10.255.252.8/30", DstIP: "0.0.0.0/0", Action: "deny"},
		{Interface: "plexd99", SrcIP: "fd00:99::/64", DstIP: "fd00:99::1/128", Port: 44301, Protocol: "tcp", Action: "allow"},
		{Interface: "plexd99", Action: "deny"},
	}
	if err := ctrl.ApplyRules("plexd-test", rules); err != nil {
		t.Fatalf("ApplyRules() error = %v, want nil", err)
	}
	if err := ctrl.AddNATMasquerade("plexd99"); err != nil {
		t.Fatalf("AddNATMasquerade() error = %v, want nil", err)
	}

	// pfctl prints its own normalised form: block becomes "block drop", a
	// single port "port = 443", a pass rule with state carries "flags S/SA",
	// a dynamic pool a trailing "round-robin", and a label comes last, in
	// quotes, as the anchor text writes it. The two inet lines that
	// pass and block inbound are the ones this test asserted before IPv6 was
	// rendered. The other lines are read off pfctl's printer, which drops a
	// host mask (fd00:99::1/128 prints as fd00:99::1), prints "all" for from
	// any to any without ports, names a protocol as /etc/protocols does (58
	// is ipv6-icmp), and loads an icmp-type or icmp6-type list as one rule
	// per type. The IPv6 rule's port has no /etc/services name, so its lines
	// read the same whether pfctl prints a port by number or by service
	// name. The relay probe's port has one, discard, so the probe line is
	// accepted in either spelling. The round-trip probe's port 7911 has none,
	// as the IPv6 rule's. These normalised forms are what macos-latest must
	// confirm; where it prints another form, that form is the one to assert.
	loaded := pfctlOut("-a", pfAnchor, "-s", "rules")
	wants := []string{
		"pass in quick on plexd99 inet proto tcp from 10.255.252.0/30 to 10.255.252.4/30",
		"block drop in quick on plexd99 inet from 10.255.252.8/30 to any label \"plexd-default-deny\"",
		"block drop out quick on plexd99 inet from 10.255.252.8/30 to any label \"plexd-default-deny\"",
		"pass in quick on plexd99 inet6 proto tcp from fd00:99::/64 to fd00:99::1 port = 44301",
		"pass out quick on plexd99 inet6 proto tcp from fd00:99::/64 to fd00:99::1 port = 44301 flags S/SA keep state",
		"pass out quick on plexd99 inet6 proto tcp from fd00:99::1 port = 44301 to fd00:99::/64 flags A/A no state",
		"block drop in quick on plexd99 all label \"plexd-default-deny\"",
		"block drop out quick on plexd99 from (plexd99) to any label \"plexd-default-deny\"",
	}
	for _, typ := range []string{"echorep", "unreach", "timex", "paramprob"} {
		wants = append(wants, "pass out quick on plexd99 inet proto icmp from 10.255.252.4/30 to 10.255.252.0/30 icmp-type "+typ+" no state")
	}
	for _, typ := range []string{"echorep", "unreach", "toobig", "timex", "paramprob"} {
		wants = append(wants, "pass out quick on plexd99 inet6 proto ipv6-icmp from fd00:99::1 to fd00:99::/64 icmp6-type "+typ+" no state")
	}
	for _, want := range wants {
		if !strings.Contains(loaded, want) {
			t.Errorf("loaded rules miss %q:\n%s", want, loaded)
		}
	}

	// The probe lines are the only pass lines that name the interface's own
	// addresses: the relay probe line and the round-trip probe's pass out
	// line as source, the round-trip probe's pass in line as destination.
	// The pass out pair the anchor opened with before #178 is gone.
	probes := []struct {
		name  string
		forms []string
		count int
	}{
		{name: "relay probe", forms: []string{
			"pass out quick on plexd99 proto udp from (plexd99) to any port = discard no state",
			"pass out quick on plexd99 proto udp from (plexd99) to any port = 9 no state",
		}},
		{name: "round-trip probe pass out", forms: []string{
			"pass out quick on plexd99 proto udp from (plexd99) to any port = 7911 no state",
		}},
		{name: "round-trip probe pass in", forms: []string{
			"pass in quick on plexd99 proto udp from any to (plexd99) port = 7911 no state",
		}},
	}
	for _, line := range strings.Split(loaded, "\n") {
		line = strings.TrimSpace(line)
		own := (strings.HasPrefix(line, "pass out ") && strings.Contains(line, "from (plexd99)")) ||
			(strings.HasPrefix(line, "pass in ") && strings.Contains(line, "to (plexd99)"))
		if !own {
			continue
		}
		found := false
		for i := range probes {
			if slices.Contains(probes[i].forms, line) {
				probes[i].count++
				found = true
				break
			}
		}
		if !found {
			t.Errorf("loaded rules pass %q, want only the probe lines to and from (plexd99)", line)
		}
	}
	for _, probe := range probes {
		if probe.count != 1 {
			t.Errorf("loaded rules hold %d %s lines, want 1, in one of %q:\n%s", probe.count, probe.name, probe.forms, loaded)
		}
	}
	if nat := pfctlOut("-a", pfAnchor, "-s", "nat"); !strings.Contains(nat, "nat on plexd99 inet all -> (plexd99)") {
		t.Errorf("loaded nat misses the masquerade rule:\n%s", nat)
	}
	if info := pfctlOut("-s", "info"); !strings.Contains(info, "Status: Enabled") {
		t.Errorf("pf is not enabled:\n%s", info)
	}

	if err := ctrl.RemoveNATMasquerade("plexd99"); err != nil {
		t.Fatalf("RemoveNATMasquerade() error = %v, want nil", err)
	}
	if err := ctrl.DeleteChain("plexd-test"); err != nil {
		t.Fatalf("DeleteChain() error = %v, want nil", err)
	}

	if loaded := pfctlOut("-a", pfAnchor, "-s", "rules"); strings.Contains(loaded, "plexd99") {
		t.Errorf("anchor still holds filter rules:\n%s", loaded)
	}
	if nat := pfctlOut("-a", pfAnchor, "-s", "nat"); strings.Contains(nat, "plexd99") {
		t.Errorf("anchor still holds nat rules:\n%s", nat)
	}
	if ctrl.token != "" {
		t.Errorf("token = %q, want empty", ctrl.token)
	}
	if !wasEnabled {
		if info := pfctlOut("-s", "info"); !strings.Contains(info, "Status: Disabled") {
			t.Errorf("pf was left enabled on a host that had it off:\n%s", info)
		}
	}
}

// pfDeviceSet is a rule set of a provider on iface with the pool 10.99.0.0/24,
// in front of the mesh 10.42.0.0/16 on utun5.
func pfDeviceSet(iface string, rules ...FirewallRule) DeviceRuleset {
	return DeviceRuleset{
		Interface:     iface,
		MeshInterface: "utun5",
		MeshPrefix:    netip.MustParsePrefix("10.42.0.0/16"),
		Sources:       netip.MustParsePrefix("10.99.0.0/24"),
		Rules:         rules,
	}
}

// pfDeviceAllow is a rule for the device 10.99.0.2 and one TCP port, spelled as
// the DeviceEnforcer spells it. It names no Interface, which the pf lines take
// from the set.
func pfDeviceAllow(dst string, port int, tag string) FirewallRule {
	return FirewallRule{SrcIP: "10.99.0.2/32", DstIP: dst, Port: port, Protocol: "tcp", Action: "allow", LogTag: tag}
}

// pfDeviceICMP is a rule without a device.
var pfDeviceICMP = FirewallRule{DstIP: "10.42.0.0/16", Protocol: "icmp", Action: "allow"}

// The lines of a rule set on utun6, in the order of its block. utun6LoggedBlock
// holds pfDeviceICMP and a logged allow of 10.42.0.7 port 443.
const (
	utun6TaggedOutLine = "block out quick on utun5 inet all tagged plexd-device-deny label \"plexd-device-deny\"\n"
	utun6FragOutLine   = "block out quick on utun5 inet from 10.99.0.0/24 to any fragment label \"plexd-device-deny\"\n"
	utun6PassLines     = "pass out on utun6 inet all keep state label \"plexd-device\"\n" +
		"pass in on utun6 inet all no state tag plexd-device-deny label \"plexd-device\"\n"
	utun6ICMPLine   = "pass in on utun6 inet proto icmp from any to 10.42.0.0/16 keep state tag plexd-mesh-rewrite label \"plexd-device-allow\"\n"
	utun6LoggedLine = "pass in log on utun6 inet proto tcp from 10.99.0.2 to 10.42.0.7 port 443 keep state tag plexd-mesh-rewrite label \"plexd-device-allow\"\n"
	utun6BlockTail  = "pass in on utun6 inet all fragment no state label \"plexd-device\"\n" +
		"block in quick on utun6 inet from any to (utun5) tagged plexd-device-deny label \"plexd-device-deny\"\n" +
		"block in quick on utun6 inet from any to (utun5) fragment label \"plexd-device-deny\"\n"

	utun6BlockHead   = "# device rules utun6\n" + utun6TaggedOutLine + utun6FragOutLine + utun6PassLines
	utun6EmptyBlock  = utun6BlockHead + utun6BlockTail
	utun6LoggedBlock = utun6BlockHead + utun6ICMPLine + utun6LoggedLine + utun6BlockTail
)

// newDevicePFController returns a controller that holds the empty chain
// plexd-mesh and the pf reference, and whose pflog reader opens.
func newDevicePFController(t *testing.T) (*PFController, *recordingRunner) {
	t.Helper()

	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	seedProbe(runner)
	reader, _ := idlePflogReader()
	t.Cleanup(reader.close)
	ctrl.SetConnSink(&pflogTestSink{})
	ctrl.openLog = func() (*pflogReader, error) { return reader, nil }
	if err := ctrl.EnsureChain("plexd-mesh"); err != nil {
		t.Fatalf("EnsureChain() error = %v, want nil", err)
	}
	return ctrl, runner
}

// applyPFDevices applies rs and returns the pfctl calls that took.
func applyPFDevices(t *testing.T, ctrl *PFController, runner *recordingRunner, rs DeviceRuleset) []runnerCall {
	t.Helper()

	before := len(runner.callsFor(pfctlPath))
	if err := ctrl.ApplyDeviceRules(rs); err != nil {
		t.Fatalf("ApplyDeviceRules() error = %v, want nil", err)
	}
	return runner.callsFor(pfctlPath)[before:]
}

// pfKillArgs returns the arguments of each pfctl -k among calls.
func pfKillArgs(calls []runnerCall) []string {
	var kills []string
	for _, c := range calls {
		if len(c.Args) > 0 && c.Args[0] == "-k" {
			kills = append(kills, strings.Join(c.Args, " "))
		}
	}
	return kills
}

// The block of a rule set stands between the nat lines and the first chain, in
// place of the two filter lines of the interface's rewrite.
func TestPFController_ApplyDeviceRules_Render(t *testing.T) {
	const chain = "# chain plexd-mesh\n"

	t.Run("in place of the rewrite's filter lines", func(t *testing.T) {
		const (
			natLine     = "nat pass on utun5 inet from any to any tagged plexd-mesh-rewrite -> (utun5)\n"
			filterLines = "pass out on utun6 inet all keep state\n" +
				"pass in on utun6 inet all keep state tag plexd-mesh-rewrite\n"
		)
		ctrl, runner := newDevicePFController(t)

		// The DeviceEnforcer hands the logged rules over first.
		applyPFDevices(t, ctrl, runner, pfDeviceSet("utun6", pfDeviceAllow("10.42.0.7/32", 443, "d1/0"), pfDeviceICMP))
		if got, want := lastLoad(t, runner), pfHeader+utun6LoggedBlock+chain; got != want {
			t.Errorf("before the rewrite pfctl loaded\n%s\nwant\n%s", got, want)
		}
		if err := ctrl.AddMeshSourceRewrite("utun6", "utun5"); err != nil {
			t.Fatalf("AddMeshSourceRewrite() error = %v, want nil", err)
		}
		if got, want := lastLoad(t, runner), pfHeader+natLine+utun6LoggedBlock+chain; got != want {
			t.Errorf("with the rewrite pfctl loaded\n%s\nwant\n%s", got, want)
		}
		if err := ctrl.KeepDeviceRules(nil); err != nil {
			t.Fatalf("KeepDeviceRules(nil) error = %v, want nil", err)
		}
		if got, want := lastLoad(t, runner), pfHeader+natLine+chain+filterLines; got != want {
			t.Errorf("without the set pfctl loaded\n%s\nwant\n%s", got, want)
		}
	})

	t.Run("an empty set", func(t *testing.T) {
		ctrl, runner := newDevicePFController(t)
		applyPFDevices(t, ctrl, runner, pfDeviceSet("utun6"))
		if got, want := lastLoad(t, runner), pfHeader+utun6EmptyBlock+chain; got != want {
			t.Errorf("pfctl loaded\n%s\nwant\n%s", got, want)
		}
	})

	// The deny line on the tag names no provider, so one is enough.
	t.Run("two providers on one mesh interface", func(t *testing.T) {
		ctrl, runner := newDevicePFController(t)
		applyPFDevices(t, ctrl, runner, pfDeviceSet("utun7"))
		applyPFDevices(t, ctrl, runner, pfDeviceSet("utun6"))
		utun7Block := strings.ReplaceAll("# device rules utun6\n"+utun6FragOutLine+utun6PassLines+utun6BlockTail, "utun6", "utun7")
		if got, want := lastLoad(t, runner), pfHeader+utun6EmptyBlock+utun7Block+chain; got != want {
			t.Errorf("pfctl loaded\n%s\nwant\n%s", got, want)
		}
	})

	t.Run("any address and a port range", func(t *testing.T) {
		ctrl, runner := newDevicePFController(t)
		applyPFDevices(t, ctrl, runner, pfDeviceSet("utun6",
			FirewallRule{SrcIP: "10.99.0.3/32", DstIP: "0.0.0.0/0", Action: "allow"},
			FirewallRule{DstIP: "10.42.0.0/16", Port: 53, PortTo: 60, Protocol: "udp", Action: "allow"},
		))
		want := pfHeader + utun6BlockHead +
			"pass in on utun6 inet from 10.99.0.3 to any keep state tag plexd-mesh-rewrite label \"plexd-device-allow\"\n" +
			"pass in on utun6 inet proto udp from any to 10.42.0.0/16 port 53:60 keep state tag plexd-mesh-rewrite label \"plexd-device-allow\"\n" +
			utun6BlockTail + chain
		if got := lastLoad(t, runner); got != want {
			t.Errorf("pfctl loaded\n%s\nwant\n%s", got, want)
		}
	})
}

// A logged rule loses its log keyword, not its line, when nobody can report
// what it admits.
func TestPFController_ApplyDeviceRules_ConnLog(t *testing.T) {
	set := pfDeviceSet("utun6", pfDeviceAllow("10.42.0.7/32", 443, "d1/0"))
	unlogged := pfHeader + utun6BlockHead +
		strings.Replace(utun6LoggedLine, "pass in log ", "pass in ", 1) + utun6BlockTail

	t.Run("no sink", func(t *testing.T) {
		ctrl, runner := newTestPFController(t)
		runner.outputs[enableKey] = []byte(tokenOut)
		ctrl.openLog = func() (*pflogReader, error) {
			t.Error("openLog called without a sink")
			return nil, errors.New("no sink")
		}
		applyPFDevices(t, ctrl, runner, set)
		if got := lastLoad(t, runner); got != unlogged {
			t.Errorf("pfctl loaded\n%s\nwant\n%s", got, unlogged)
		}
	})

	t.Run("no reader", func(t *testing.T) {
		ctrl, runner := newTestPFController(t)
		runner.outputs[enableKey] = []byte(tokenOut)
		var buf bytes.Buffer
		ctrl.logger = captureLogger(&buf)
		ctrl.SetConnSink(&pflogTestSink{})
		ctrl.openLog = func() (*pflogReader, error) { return nil, errors.New("policy: pf: pflog: no free bpf device") }
		applyPFDevices(t, ctrl, runner, set)
		if got := lastLoad(t, runner); got != unlogged {
			t.Errorf("pfctl loaded\n%s\nwant\n%s", got, unlogged)
		}
		if got := countLines(buf.String(), `level=WARN msg="`+connLogUnavailable+`"`); got != 1 {
			t.Errorf("Warn lines = %d, want 1:\n%s", got, buf.String())
		}
	})

	// The last matching line names a connection, so the first logged rule has
	// to be the last line.
	t.Run("two logged rules", func(t *testing.T) {
		ctrl, runner := newDevicePFController(t)
		applyPFDevices(t, ctrl, runner, pfDeviceSet("utun6",
			pfDeviceAllow("10.42.0.7/32", 443, "d1/0"),
			pfDeviceAllow("10.42.0.0/16", 443, "d1/2"),
			pfDeviceICMP,
		))
		want := map[uint32]string{5: "d1/2", 6: "d1/0"}
		if !maps.Equal(ctrl.logTags, want) {
			t.Errorf("logTags = %v, want %v:\n%s", ctrl.logTags, want, lastLoad(t, runner))
		}
	})
}

// pf passes an open connection on its state, whatever the rules say, so every
// load ends the states the new set may no longer allow.
func TestPFController_ApplyDeviceRules_KillsStates(t *testing.T) {
	many := func(n int) []FirewallRule {
		var rules []FirewallRule
		for i := range n {
			rules = append(rules, pfDeviceAllow(fmt.Sprintf("10.42.1.%d/32", i+1), 443, ""))
		}
		return rules
	}
	a, b := pfDeviceAllow("10.42.0.7/32", 443, ""), pfDeviceAllow("10.42.0.8/32", 22, "")
	aOtherPort := pfDeviceAllow("10.42.0.7/32", 8443, "")
	otherPool := pfDeviceSet("utun6", a)
	otherPool.Sources = netip.MustParsePrefix("10.98.0.0/24")

	for _, tc := range []struct {
		name  string
		first []FirewallRule
		next  DeviceRuleset
		want  []string
	}{
		{"another pool", []FirewallRule{a}, otherPool, []string{"-k 10.98.0.0/24"}},
		{"rules that went", []FirewallRule{a, b, pfDeviceICMP}, pfDeviceSet("utun6", a), []string{
			"-k 10.99.0.2 -k 10.42.0.8", "-k 10.99.0.0/24 -k 10.42.0.0/16",
		}},
		{"a rule that allowed every destination", []FirewallRule{{DstIP: "0.0.0.0/0", Action: "allow"}}, pfDeviceSet("utun6"),
			[]string{"-k 10.99.0.0/24 -k 0.0.0.0/0"}},
		{"another port", []FirewallRule{a}, pfDeviceSet("utun6", aOtherPort), []string{"-k 10.99.0.2 -k 10.42.0.7"}},
		{"two ports of one destination", []FirewallRule{a, aOtherPort}, pfDeviceSet("utun6"), []string{"-k 10.99.0.2 -k 10.42.0.7"}},
		{"an added rule", []FirewallRule{a}, pfDeviceSet("utun6", a, b), nil},
		{"a changed log", []FirewallRule{a}, pfDeviceSet("utun6", pfDeviceAllow("10.42.0.7/32", 443, "d2/0")), nil},
		{"the tag of the next apply", []FirewallRule{pfDeviceAllow("10.42.0.7/32", 443, "d1/0")},
			pfDeviceSet("utun6", pfDeviceAllow("10.42.0.7/32", 443, "d2/0")), nil},
		{"one of two copies", []FirewallRule{a, a}, pfDeviceSet("utun6", a), nil},
		{"65 rules", many(65), pfDeviceSet("utun6"), []string{"-k 10.99.0.0/24"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctrl, runner := newDevicePFController(t)

			calls := applyPFDevices(t, ctrl, runner, pfDeviceSet("utun6", tc.first...))
			if got, want := pfKillArgs(calls), []string{"-k 10.99.0.0/24"}; !slices.Equal(got, want) {
				t.Errorf("kills of the first set = %q, want %q", got, want)
			}
			calls = applyPFDevices(t, ctrl, runner, tc.next)
			if len(calls) == 0 || !slices.Equal(calls[0].Args, []string{"-a", pfAnchor, "-f", "-"}) {
				t.Errorf("calls = %+v, want the load first", calls)
			}
			if got := pfKillArgs(calls); !slices.Equal(got, tc.want) {
				t.Errorf("kills = %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("64 rules", func(t *testing.T) {
		ctrl, runner := newDevicePFController(t)
		applyPFDevices(t, ctrl, runner, pfDeviceSet("utun6", many(64)...))
		got := pfKillArgs(applyPFDevices(t, ctrl, runner, pfDeviceSet("utun6")))
		if len(got) != 64 || got[0] != "-k 10.99.0.2 -k 10.42.1.1" {
			t.Errorf("kills = %q, want 64, one for each rule", got)
		}
	})
}

func TestPFController_ApplyDeviceRules_Fails(t *testing.T) {
	const prefix = "policy: pf: apply device rules: "
	a, b := pfDeviceAllow("10.42.0.7/32", 443, ""), pfDeviceAllow("10.42.0.8/32", 443, "")

	t.Run("the load", func(t *testing.T) {
		ctrl, runner := newDevicePFController(t)
		applyPFDevices(t, ctrl, runner, pfDeviceSet("utun6", a))
		old := lastLoad(t, runner)

		loadErr := errors.New("exit status 1")
		runner.errs[loadKey] = loadErr
		before := len(runner.callsFor(pfctlPath))
		// utun6 has a rule set already, utun7 has none.
		for _, iface := range []string{"utun6", "utun7"} {
			err := ctrl.ApplyDeviceRules(pfDeviceSet(iface, b))
			if want := prefix + "/sbin/pfctl -a com.apple/plexd -f -:"; err == nil || !strings.HasPrefix(err.Error(), want) || !errors.Is(err, loadErr) {
				t.Fatalf("ApplyDeviceRules() on %s error = %v, want prefix %q and the runner's error", iface, err, want)
			}
		}
		if got := pfKillArgs(runner.callsFor(pfctlPath)[before:]); len(got) != 0 {
			t.Errorf("kills after a refused load = %q, want none", got)
		}

		delete(runner.errs, loadKey)
		if err := ctrl.EnsureChain("plexd-other"); err != nil {
			t.Fatalf("EnsureChain() error = %v, want nil", err)
		}
		if got, want := lastLoad(t, runner), old+"# chain plexd-other\n"; got != want {
			t.Errorf("the next load is\n%s\nwant the old block\n%s", got, want)
		}
		// The next set is compared with the old one, not with the refused one.
		if got, want := pfKillArgs(applyPFDevices(t, ctrl, runner, pfDeviceSet("utun6", b))), []string{"-k 10.99.0.2 -k 10.42.0.7"}; !slices.Equal(got, want) {
			t.Errorf("kills = %q, want %q", got, want)
		}
	})

	t.Run("a kill", func(t *testing.T) {
		ctrl, runner := newDevicePFController(t)
		applyPFDevices(t, ctrl, runner, pfDeviceSet("utun6", a, b))

		killErr := errors.New("exit status 1")
		runner.errs[pfKey("-k", "10.99.0.2", "-k", "10.42.0.8")] = killErr
		err := ctrl.ApplyDeviceRules(pfDeviceSet("utun6", a))
		if want := prefix + "/sbin/pfctl -k 10.99.0.2 -k 10.42.0.8:"; err == nil || !strings.HasPrefix(err.Error(), want) || !errors.Is(err, killErr) {
			t.Fatalf("ApplyDeviceRules() error = %v, want prefix %q and the runner's error", err, want)
		}

		// The new set stands: the next load has its block, whatever asks for it.
		loaded := lastLoad(t, runner)
		if err := ctrl.EnsureChain("plexd-other"); err != nil {
			t.Fatalf("EnsureChain() error = %v, want nil", err)
		}
		if got, want := lastLoad(t, runner), loaded+"# chain plexd-other\n"; got != want {
			t.Errorf("the next load is\n%s\nwant the new block\n%s", got, want)
		}
		// A refused load in between does not make up for the failed kill.
		runner.errs[loadKey] = errors.New("exit status 1")
		if err := ctrl.ApplyDeviceRules(pfDeviceSet("utun6", a)); err == nil {
			t.Fatal("ApplyDeviceRules() error = nil, want the runner's")
		}
		delete(runner.errs, loadKey)

		// An equal set kills nothing after a kill that worked.
		if got, want := pfKillArgs(applyPFDevices(t, ctrl, runner, pfDeviceSet("utun6", a))), []string{"-k 10.99.0.0/24"}; !slices.Equal(got, want) {
			t.Errorf("kills of the next set = %q, want %q", got, want)
		}
		if got := pfKillArgs(applyPFDevices(t, ctrl, runner, pfDeviceSet("utun6", a))); len(got) != 0 {
			t.Errorf("kills of the set after it = %q, want none", got)
		}
	})

	// The pool of the next set is that of the first one, so only the failed kill
	// tells that states older than both are left.
	t.Run("the kill of a first set", func(t *testing.T) {
		ctrl, runner := newDevicePFController(t)
		poolKill := pfKey("-k", "10.99.0.0/24")
		runner.errs[poolKill] = errors.New("exit status 1")
		if err := ctrl.ApplyDeviceRules(pfDeviceSet("utun6", a)); err == nil {
			t.Fatal("ApplyDeviceRules() error = nil, want the runner's")
		}

		delete(runner.errs, poolKill)
		if got, want := pfKillArgs(applyPFDevices(t, ctrl, runner, pfDeviceSet("utun6", a))), []string{"-k 10.99.0.0/24"}; !slices.Equal(got, want) {
			t.Errorf("kills of the next set = %q, want %q", got, want)
		}
	})

	t.Run("before pfctl", func(t *testing.T) {
		with := func(change func(*DeviceRuleset)) DeviceRuleset {
			rs := pfDeviceSet("utun6", a)
			change(&rs)
			return rs
		}
		for _, tc := range []struct {
			rs   DeviceRuleset
			want string
		}{
			{with(func(rs *DeviceRuleset) { rs.Interface = "utun6\npass all" }), `invalid interface name "utun6\npass all"`},
			{with(func(rs *DeviceRuleset) { rs.MeshInterface = "" }), `invalid interface name ""`},
			{with(func(rs *DeviceRuleset) { rs.Sources = netip.Prefix{} }), `interface "utun6" has no IPv4 pool`},
			{with(func(rs *DeviceRuleset) { rs.Sources = netip.MustParsePrefix("fd00::/64") }), `interface "utun6" has no IPv4 pool`},
			{pfDeviceSet("utun6", a, FirewallRule{DstIP: "fd00::/64", Action: "allow"}),
				"rule 1: a device rule names an IPv6 address"},
			{pfDeviceSet("utun6", FirewallRule{DstIP: "10.42.0.7/32", Action: "deny"}),
				`rule 0: action "deny" is no allow`},
			{pfDeviceSet("utun6", FirewallRule{DstIP: "10.42.0.7/32", Protocol: "udp", SrcPort: 53, Action: "allow"}),
				"rule 0: source port 53 cannot be matched"},
			{pfDeviceSet("utun6", FirewallRule{DstIP: "10.42.0.7/32", Port: 443, Action: "allow"}),
				"rule 0: policy: firewall rule: port 443 requires protocol tcp or udp"},
		} {
			ctrl, runner := newTestPFController(t)
			if err := ctrl.ApplyDeviceRules(tc.rs); err == nil || err.Error() != prefix+tc.want {
				t.Errorf("ApplyDeviceRules() error = %v, want %q", err, prefix+tc.want)
			}
			checkCalls(t, runner)
			if len(ctrl.devices) != 0 {
				t.Errorf("devices = %v, want none", ctrl.devices)
			}
		}
	})
}

func TestPFController_KeepDeviceRules(t *testing.T) {
	t.Run("nothing to remove", func(t *testing.T) {
		ctrl, runner := newTestPFController(t)
		if err := ctrl.KeepDeviceRules(nil); err != nil {
			t.Fatalf("KeepDeviceRules(nil) error = %v, want nil", err)
		}
		checkCalls(t, runner)

		runner.outputs[enableKey] = []byte(tokenOut)
		applyPFDevices(t, ctrl, runner, pfDeviceSet("utun6"))
		before := len(runner.callsFor(pfctlPath))
		if err := ctrl.KeepDeviceRules([]string{"utun9", "utun6"}); err != nil {
			t.Fatalf("KeepDeviceRules() error = %v, want nil", err)
		}
		if got := runner.callsFor(pfctlPath)[before:]; len(got) != 0 {
			t.Errorf("calls = %+v, want none", got)
		}
	})

	t.Run("one of two", func(t *testing.T) {
		ctrl, runner := newDevicePFController(t)
		applyPFDevices(t, ctrl, runner, pfDeviceSet("utun6"))
		applyPFDevices(t, ctrl, runner, pfDeviceSet("utun7"))

		loadErr := errors.New("exit status 1")
		runner.errs[loadKey] = loadErr
		err := ctrl.KeepDeviceRules([]string{"utun6"})
		if want := "policy: pf: keep device rules:"; err == nil || !strings.HasPrefix(err.Error(), want) || !errors.Is(err, loadErr) {
			t.Fatalf("KeepDeviceRules() error = %v, want prefix %q and the runner's error", err, want)
		}
		if len(ctrl.devices) != 2 {
			t.Errorf("devices = %v, want both sets restored", ctrl.devices)
		}

		delete(runner.errs, loadKey)
		if err := ctrl.KeepDeviceRules([]string{"utun6"}); err != nil {
			t.Fatalf("KeepDeviceRules() error = %v, want nil", err)
		}
		if got, want := lastLoad(t, runner), pfHeader+utun6EmptyBlock+"# chain plexd-mesh\n"; got != want {
			t.Errorf("pfctl loaded\n%s\nwant\n%s", got, want)
		}
		// The set of utun7 is forgotten, so the next one is a first one.
		if got, want := pfKillArgs(applyPFDevices(t, ctrl, runner, pfDeviceSet("utun7"))), []string{"-k 10.99.0.0/24"}; !slices.Equal(got, want) {
			t.Errorf("kills = %q, want %q", got, want)
		}
	})

	// plexd deletes its chain when it shuts down, and the rule sets once the
	// mesh interface is gone.
	t.Run("after the last chain", func(t *testing.T) {
		ctrl, runner := newDevicePFController(t)
		applyPFDevices(t, ctrl, runner, pfDeviceSet("utun6", pfDeviceAllow("10.42.0.7/32", 443, "d1/0"), pfDeviceICMP))
		reader := ctrl.reader

		if err := ctrl.DeleteChain("plexd-mesh"); err != nil {
			t.Fatalf("DeleteChain() error = %v, want nil", err)
		}
		if got, want := lastLoad(t, runner), pfHeader+utun6LoggedBlock; got != want {
			t.Errorf("DeleteChain() loaded\n%s\nwant the block alone\n%s", got, want)
		}
		if reader.running() || ctrl.reader != nil {
			t.Error("the pflog reader still runs without a chain")
		}
		if ctrl.token == "" {
			t.Error("the pf reference went with the last chain")
		}

		before := len(runner.callsFor(pfctlPath))
		if err := ctrl.KeepDeviceRules(nil); err != nil {
			t.Fatalf("KeepDeviceRules(nil) error = %v, want nil", err)
		}
		want := []runnerCall{
			{Args: []string{"-a", pfAnchor, "-F", "all"}},
			{Args: []string{"-X", "13971906727590307623"}},
		}
		if got := runner.callsFor(pfctlPath)[before:]; !slices.EqualFunc(got, want, func(a, b runnerCall) bool { return slices.Equal(a.Args, b.Args) }) {
			t.Errorf("KeepDeviceRules(nil) ran %+v, want %+v", got, want)
		}
	})
}

// A reset that finds nothing but a device rule set loads its block instead of
// flushing the anchor.
func TestPFController_ResetMeshSourceRewrite_KeepsDeviceRules(t *testing.T) {
	ctrl, runner := newTestPFController(t)
	runner.outputs[enableKey] = []byte(tokenOut)
	seedProbe(runner)
	applyPFDevices(t, ctrl, runner, pfDeviceSet("utun6"))
	if err := ctrl.AddMeshSourceRewrite("utun6", "utun5"); err != nil {
		t.Fatalf("AddMeshSourceRewrite() error = %v, want nil", err)
	}
	if err := ctrl.ResetMeshSourceRewrite(); err != nil {
		t.Fatalf("ResetMeshSourceRewrite() error = %v, want nil", err)
	}

	calls := runner.callsFor(pfctlPath)
	last := calls[len(calls)-1]
	if want := pfHeader + utun6EmptyBlock; !slices.Equal(last.Args, []string{"-a", pfAnchor, "-f", "-"}) || last.Stdin != want {
		t.Errorf("the reset ran %v with\n%s\nwant a load of\n%s", last.Args, last.Stdin, want)
	}
}

// The block of a device rule set stands ahead of the chains, so its lines move
// the numbers of a chain's logged lines by their count.
func TestPFController_RenderLogTags_DeviceBlock(t *testing.T) {
	ctrl := NewPFController(testLogger())
	ctrl.chains["plexd-mesh"] = []FirewallRule{
		{Interface: "utun5", SrcIP: "10.0.0.0/24", DstIP: "10.1.0.6", Port: 8443, Protocol: "tcp", Action: "allow", LogTag: "1/1"},
		{Interface: "utun5", Action: "deny"},
	}

	check := func(name string, want map[uint32]string) {
		t.Helper()
		text, tags := ctrl.render()
		if !maps.Equal(tags, want) {
			t.Errorf("%s: render() tags = %v, want %v:\n%s", name, tags, want, text)
		}
		// No line ahead of a logged one holds a brace list here, so the number
		// of a tag is the index of its line.
		var lines []string
		for line := range strings.Lines(string(text)) {
			if !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "nat ") {
				lines = append(lines, line)
			}
		}
		for nr, tag := range tags {
			if int(nr) >= len(lines) || !strings.Contains(lines[nr], " log ") {
				t.Errorf("%s: number %d of tag %s is no logged line:\n%s", name, nr, tag, text)
			}
		}
	}

	check("without a block", map[uint32]string{3: "1/1", 5: "1/1"})
	ctrl.devices["utun6"] = pfDeviceRules{rs: pfDeviceSet("utun6", pfDeviceAllow("10.42.0.7/32", 443, "d1/0"), pfDeviceICMP)}
	check("with a block", map[uint32]string{5: "d1/0", 12: "1/1", 14: "1/1"})
}
