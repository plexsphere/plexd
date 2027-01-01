package bridge

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/policy"
)

// uaRule returns a device rule for tcp to port of cidr, for every device of
// the provider when deviceID is empty.
func uaRule(deviceID, cidr string, port int) api.UserAccessRule {
	return api.UserAccessRule{DeviceID: deviceID, Protocol: "tcp", DestinationCIDR: cidr, Ports: &api.PortRange{From: port, To: port}}
}

// withRules returns entry with rules; without an argument they are an empty
// list, which allows nothing, and not an absent one.
func withRules(entry api.UserAccessProvider, rules ...api.UserAccessRule) api.UserAccessProvider {
	entry.Rules = append([]api.UserAccessRule{}, rules...)
	return entry
}

// newRulesFixture returns the fixture of a bridge that applies device rules and
// whose vendor clients' traffic arrives on their interfaces, as on Linux. Each
// call of the rules double keeps the controller calls made before it.
func newRulesFixture(t *testing.T, adjust func(*UserAccessDeps)) (*uaFixture, *mockDeviceRules) {
	t.Helper()
	rules := &mockDeviceRules{}
	fx := newUAFixture(t, func(d *UserAccessDeps) {
		d.DeviceRules = rules
		d.VendorTrafficOnInterface = true
		if adjust != nil {
			adjust(d)
		}
	})
	rules.snapshot = fx.calls
	return fx, rules
}

// requireLastKeep fails unless the last Keep named exactly want.
func requireLastKeep(t *testing.T, rules *mockDeviceRules, want ...string) {
	t.Helper()
	keeps := rules.keeps()
	if len(keeps) == 0 {
		t.Fatalf("no Keep call, want one naming %q", want)
	}
	if got := keeps[len(keeps)-1].keep; !slices.Equal(got, want) {
		t.Fatalf("the last Keep named %q, want %q", got, want)
	}
}

// requireNotApplied fails unless the report of the provider with id reads down
// with policy_not_applied.
func requireNotApplied(t *testing.T, mgr *UserAccessManager, id string) {
	t.Helper()
	for _, r := range mgr.ProviderReports() {
		if r.ProviderID == id {
			if r.Health != api.UserAccessHealthDown || r.Reason != "policy_not_applied" {
				t.Fatalf("report of %s = %+v, want down with policy_not_applied", id, r)
			}
			return
		}
	}
	t.Fatalf("no report for %s", id)
}

// TestUserAccessManager_RulesStandBeforeAnythingPasses checks the order of a
// wireguard bring-up with device rules, and what the rules are applied for:
// the kernel's name of the interface, the pool, and the served devices.
func TestUserAccessManager_RulesStandBeforeAnythingPasses(t *testing.T) {
	paths := &recordingForwardPaths{}
	fx, rules := newRulesFixture(t, func(d *UserAccessDeps) {
		d.Access = &namerAccessController{
			mockAccessController: d.Access.(*mockAccessController),
			names:                map[string]string{uaIface1: "utun7"},
		}
		d.ForwardPaths = paths
	})
	paths.snapshot = fx.calls

	upper := uaDevice("tablet", 4, "10.99.0.5")
	upper.ID = "DEV-TABLET"
	entry := withRules(wgProvider(uaID1, "field-team", 51821, "10.99.0.0/24",
		alice, uaDevice("outside", 5, "10.98.0.7"), upper), uaRule(alice.ID, "10.42.0.7/32", 443))
	fx.mgr.Apply(t.Context(), uaBlock(entry))

	applies := rules.applies()
	if len(applies) != 1 {
		t.Fatalf("Apply calls = %d, want 1", len(applies))
	}
	want := policy.ProviderRules{
		ProviderID: uaID1,
		Interface:  "utun7",
		Pool:       netip.MustParsePrefix("10.99.0.0/24"),
		Devices: map[string]netip.Addr{
			"dev-alice-laptop": netip.MustParseAddr("10.99.0.2"),
			"dev-tablet":       netip.MustParseAddr("10.99.0.5"),
		},
		Rules: entry.Rules,
		Fresh: true,
	}
	if got := *applies[0].apply; !reflect.DeepEqual(got, want) {
		t.Errorf("Apply(%+v), want %+v", got, want)
	}
	if got := applies[0].before; !slices.Equal(got, []string{"access.CreateInterface"}) {
		t.Errorf("calls before the rules = %q, want the interface alone", got)
	}
	added := paths.recorded()
	if len(added) != 1 || !slices.Equal(added[0].before,
		[]string{"access.CreateInterface", "routes.EnableForwarding", "rewriter.AddMeshSourceRewrite"}) {
		t.Errorf("guard path calls = %+v, want one after forwarding and the rewrite and ahead of the peers", added)
	}
	if got := len(fx.access.accessCallsFor("ConfigurePeer")); got != 2 {
		t.Errorf("ConfigurePeer calls = %d, want the two served devices", got)
	}
	requireUp(t, fx.mgr, uaID1)
	requireLastKeep(t, rules, "utun7")
}

// TestUserAccessManager_RulesAndChangedDevices checks that with rules the peers
// that vanished or moved go ahead of the new rules and the new ones come after
// them, what a peer that cannot be removed does, and which of two devices with
// one id a rule is for.
func TestUserAccessManager_RulesAndChangedDevices(t *testing.T) {
	entry := func(devices ...api.UserAccessDevice) api.UserAccessProvider {
		return withRules(wgProvider(uaID1, "field-team", 51821, "10.99.0.0/24", devices...), uaRule("", "10.42.0.0/16", 443))
	}
	addr := netip.MustParseAddr
	dave := uaDevice("dave-laptop", 4, bob.Address)
	moved := uaDevice("alice-laptop", 1, "10.99.0.20")

	for _, tc := range []struct {
		name        string
		next        []api.UserAccessDevice
		wantRemoved []string // public keys whose peer goes ahead of the rules
		wantDevices map[string]netip.Addr
		wantAdded   []api.UserAccessDevice // configured after the rules
	}{
		{"one removed", []api.UserAccessDevice{alice}, []string{bob.PublicKey},
			map[string]netip.Addr{alice.ID: addr("10.99.0.2")}, nil},
		{"one added", []api.UserAccessDevice{alice, bob, carol}, nil,
			map[string]netip.Addr{alice.ID: addr("10.99.0.2"), bob.ID: addr("10.99.0.3"), carol.ID: addr("10.99.0.4")}, []api.UserAccessDevice{carol}},
		{"one added at the address of a removed one", []api.UserAccessDevice{alice, dave}, []string{bob.PublicKey},
			map[string]netip.Addr{alice.ID: addr("10.99.0.2"), dave.ID: addr("10.99.0.3")}, []api.UserAccessDevice{dave}},
		{"one moved", []api.UserAccessDevice{moved, bob}, []string{alice.PublicKey},
			map[string]netip.Addr{alice.ID: addr("10.99.0.20"), bob.ID: addr("10.99.0.3")}, []api.UserAccessDevice{moved}},
		{"two that swap addresses", []api.UserAccessDevice{uaDevice("alice-laptop", 1, bob.Address), uaDevice("bob-phone", 2, alice.Address)},
			[]string{alice.PublicKey, bob.PublicKey},
			map[string]netip.Addr{alice.ID: addr("10.99.0.3"), bob.ID: addr("10.99.0.2")},
			[]api.UserAccessDevice{uaDevice("alice-laptop", 1, bob.Address), uaDevice("bob-phone", 2, alice.Address)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx, rules := newRulesFixture(t, nil)
			fx.mgr.Apply(t.Context(), uaBlock(entry(alice, bob)))
			fx.reset()
			rules.reset()

			fx.mgr.Apply(t.Context(), uaBlock(entry(tc.next...)))
			applies := rules.applies()
			if len(applies) != 1 || !reflect.DeepEqual(applies[0].apply.Devices, tc.wantDevices) {
				t.Fatalf("Apply calls = %+v, want one for %v", applies, tc.wantDevices)
			}
			var removed []string
			for _, c := range fx.access.accessCallsFor("RemovePeer") {
				removed = append(removed, c.Args[1].(string))
			}
			slices.Sort(removed)
			slices.Sort(tc.wantRemoved)
			if !slices.Equal(removed, tc.wantRemoved) {
				t.Errorf("RemovePeer calls for %q, want %q", removed, tc.wantRemoved)
			}
			if got, want := applies[0].before, slices.Repeat([]string{"access.RemovePeer"}, len(tc.wantRemoved)); !slices.Equal(got, want) {
				t.Errorf("calls before the rules = %q, want %q", got, want)
			}
			var added []string
			for _, d := range tc.wantAdded {
				added = append(added, uaIface1+" "+d.PublicKey+" ["+d.Address+`/32] ""`)
			}
			if got := configuredPeers(fx.access); !slices.Equal(got, added) {
				t.Errorf("ConfigurePeer calls = %q, want %q", got, added)
			}
			if p := requireUp(t, fx.mgr, uaID1); p.Devices != len(tc.next) {
				t.Errorf("devices = %d, want %d", p.Devices, len(tc.next))
			}
		})
	}

	t.Run("a peer that stays at the address of another device", func(t *testing.T) {
		fx, rules := newRulesFixture(t, nil)
		fx.mgr.Apply(t.Context(), uaBlock(entry(alice, bob)))
		fx.access.removePeerErrFor = map[string]error{bob.PublicKey: errors.New("netlink: boom")}
		fx.reset()
		rules.reset()

		fx.mgr.Apply(t.Context(), uaBlock(entry(alice, dave)))
		requireNotApplied(t, fx.mgr, uaID1)
		if got := rules.applies(); len(got) != 0 {
			t.Errorf("Apply calls = %+v, want none while bob holds dave's address", got)
		}
		if got := fx.calls(); !slices.Equal(got, []string{"access.RemovePeer", "access.RemoveInterface", "rewriter.RemoveMeshSourceRewrite"}) {
			t.Errorf("calls = %q, want the provider stopped and no peer configured", got)
		}
		if got := logLines(fx.logs, "level=WARN", `msg="user access provider down"`, "reason=policy_not_applied",
			`error="device dev-bob-phone still holds the address 10.99.0.3 of device dev-dave-laptop"`); got != 1 {
			t.Errorf("%d down lines with the cause, want 1:\n%s", got, fx.logs.String())
		}

		// The new interface has no peer of the old one.
		fx.clock.Add(5 * time.Second)
		fx.mgr.Retry(t.Context())
		requireUp(t, fx.mgr, uaID1)
	})

	t.Run("a peer that stays at an address of no other device", func(t *testing.T) {
		fx, rules := newRulesFixture(t, nil)
		fx.mgr.Apply(t.Context(), uaBlock(entry(alice, bob)))
		fx.access.removePeerErrFor = map[string]error{alice.PublicKey: errors.New("netlink: boom"), bob.PublicKey: errors.New("netlink: boom")}
		fx.reset()
		rules.reset()

		// bob vanished and alice moved: alice's old allowed IP is replaced.
		fx.mgr.Apply(t.Context(), uaBlock(entry(moved)))
		requireUp(t, fx.mgr, uaID1)
		if got := rules.applies(); len(got) != 1 || !reflect.DeepEqual(got[0].apply.Devices, map[string]netip.Addr{alice.ID: addr("10.99.0.20")}) {
			t.Errorf("Apply calls = %+v, want one for alice alone", got)
		}
		if got := configuredPeers(fx.access); len(got) != 1 || !strings.Contains(got[0], "10.99.0.20/32") {
			t.Errorf("ConfigurePeer calls = %q, want alice at her new address", got)
		}
	})

	// A rule for the id judges the first device, in every pass.
	t.Run("two devices with one id", func(t *testing.T) {
		fx, fw := newEnforcedFixture(t, nil)
		twin := uaDevice("alice-laptop", 9, "10.99.0.9")
		twin.ID = strings.ToUpper(alice.ID)
		block := uaBlock(withRules(wgProvider(uaID1, "field-team", 51821, "10.99.0.0/24", alice, twin), uaRule(alice.ID, "10.42.0.7/32", 443)))
		for range 20 {
			fx.mgr.Apply(t.Context(), block)
		}
		requireUp(t, fx.mgr, uaID1)
		if set := fw.sets[uaIface1]; len(fw.taken) != 1 || len(set.Rules) != 1 || set.Rules[0].SrcIP != alice.Address+"/32" {
			t.Errorf("%d sets taken, the last with the rules %+v, want one set with a rule for %s", len(fw.taken), set.Rules, alice.Address)
		}
	})
}

// TestUserAccessManager_PolicyNotApplied checks that rules that cannot be put
// in force leave nothing of the provider, at its bring-up and while it is up,
// and that another provider stays up.
func TestUserAccessManager_PolicyNotApplied(t *testing.T) {
	errBoom := errors.New("boom")
	field := withRules(fieldTeam)
	ops := withRules(wgProvider(uaID2, "ops", 51822, "10.98.0.0/24"))
	fixture := func(t *testing.T) (*uaFixture, *mockDeviceRules, *recordingForwardPaths) {
		paths := &recordingForwardPaths{}
		fx, rules := newRulesFixture(t, func(d *UserAccessDeps) {
			d.ForwardPaths = paths
			d.ReleaseForwarding = true
		})
		return fx, rules, paths
	}
	requireOpsAlone := func(t *testing.T, fx *uaFixture, rules *mockDeviceRules, paths *recordingForwardPaths) {
		t.Helper()
		requireNotApplied(t, fx.mgr, uaID1)
		requireUp(t, fx.mgr, uaID2)
		if got, want := paths.held(), meshPathsOf(api.ForwardingPathUserAccess, uaID2, uaMesh, uaIface2); !slices.Equal(got, want) {
			t.Errorf("held paths = %+v, want ops' %+v", got, want)
		}
		if c := fx.access.accessCallsFor("RemoveInterface"); len(c) != 1 || c[0].Args[0] != uaIface1 {
			t.Errorf("RemoveInterface calls = %+v, want one for %s", c, uaIface1)
		}
		if got := logLines(fx.logs, "level=WARN", `msg="user access provider down"`, "provider_id="+uaID1, "reason=policy_not_applied", "error=boom"); got != 1 {
			t.Errorf("%d down lines, want 1:\n%s", got, fx.logs.String())
		}
		requireLastKeep(t, rules, uaIface2)
	}

	t.Run("at the bring-up", func(t *testing.T) {
		fx, rules, paths := fixture(t)
		rules.applyErrFor = map[string]error{uaIface1: errBoom}
		fx.mgr.Apply(t.Context(), uaBlock(field, ops))
		requireOpsAlone(t, fx, rules, paths)
		if got := routeCalls(fx.routes, "EnableForwarding"); !slices.Equal(got, []string{uaMesh + " " + uaIface2}) {
			t.Errorf("EnableForwarding calls = %q, want ops' alone", got)
		}
		if c := fx.rewriter.callsFor("AddMeshSourceRewrite"); len(c) != 1 || c[0].Args[0] != uaIface2 {
			t.Errorf("AddMeshSourceRewrite calls = %+v, want ops' alone", c)
		}
		if got := configuredPeers(fx.access); len(got) != 0 {
			t.Errorf("ConfigurePeer calls = %q, want none", got)
		}
		if p := providerInfo(t, fx.mgr, uaID1); p.Interface != "" || p.Devices != 0 {
			t.Errorf("provider = %+v, want no interface and no devices while down", p)
		}
	})

	t.Run("while the provider is up", func(t *testing.T) {
		fx, rules, paths := fixture(t)
		fx.mgr.Apply(t.Context(), uaBlock(field, ops))
		requireUp(t, fx.mgr, uaID1)
		rules.set(func(m *mockDeviceRules) { m.applyErrFor = map[string]error{uaIface1: errBoom} })
		fx.reset()

		fx.mgr.Apply(t.Context(), uaBlock(withRules(fieldTeam, uaRule("", "10.42.0.0/16", 443)), ops))
		requireOpsAlone(t, fx, rules, paths)
		if got := routeCalls(fx.routes, "DisableForwarding"); !slices.Equal(got, []string{uaMesh + " " + uaIface1}) {
			t.Errorf("DisableForwarding calls = %q, want (%s, %s)", got, uaMesh, uaIface1)
		}
		if c := fx.rewriter.callsFor("RemoveMeshSourceRewrite"); len(c) != 1 || c[0].Args[0] != uaIface1 {
			t.Errorf("RemoveMeshSourceRewrite calls = %+v, want one for %s", c, uaIface1)
		}
		if got := logLines(fx.logs, `msg="user access provider removed"`); got != 0 {
			t.Errorf("%d removed lines for a listed provider, want none", got)
		}
	})
}

// TestUserAccessManager_PolicyNotAppliedIsTriedAgain checks when a provider
// down with policy_not_applied is tried again: with changed rules in the same
// Apply, with the same ones by Retry once the delay has passed. Each rule set
// that is refused is logged with its own cause.
func TestUserAccessManager_PolicyNotAppliedIsTriedAgain(t *testing.T) {
	bad := withRules(fieldTeam, api.UserAccessRule{Protocol: "sctp", DestinationCIDR: "10.42.0.0/16"})
	down := func(t *testing.T) (*uaFixture, *mockDeviceRules) {
		fx, rules := newRulesFixture(t, nil)
		rules.applyErr = errors.New("boom")
		fx.mgr.Apply(t.Context(), uaBlock(bad))
		requireNotApplied(t, fx.mgr, uaID1)
		rules.set(func(m *mockDeviceRules) { m.applyErr = nil })
		return fx, rules
	}

	for name, repaired := range map[string]api.UserAccessProvider{
		"another rule":   withRules(fieldTeam, uaRule("", "10.42.0.0/16", 443)),
		"an empty list":  withRules(fieldTeam),
		"an absent list": fieldTeam,
	} {
		t.Run(name, func(t *testing.T) {
			fx, _ := down(t)
			fx.mgr.Apply(t.Context(), uaBlock(repaired))
			requireUp(t, fx.mgr, uaID1)
		})
	}

	t.Run("the same rules", func(t *testing.T) {
		fx, _ := down(t)
		fx.mgr.Apply(t.Context(), uaBlock(bad))
		requireNotApplied(t, fx.mgr, uaID1)
		fx.clock.Add(4 * time.Second)
		fx.mgr.Retry(t.Context())
		requireNotApplied(t, fx.mgr, uaID1)
		if got := len(fx.access.accessCallsFor("CreateInterface")); got != 1 {
			t.Fatalf("CreateInterface calls = %d before the delay, want 1", got)
		}
		fx.clock.Add(time.Second)
		fx.mgr.Retry(t.Context())
		requireUp(t, fx.mgr, uaID1)
	})

	for _, entry := range []api.UserAccessProvider{fieldTeam, tailnet} {
		t.Run("other rules that are refused too, "+entry.Kind, func(t *testing.T) {
			fx, _ := newEnforcedFixture(t, nil)
			requireLines := func(first, second int) {
				t.Helper()
				requireNotApplied(t, fx.mgr, entry.ID)
				for cause, want := range map[string]int{": rule 0: ": first, ": rule 1: ": second} {
					if got := logLines(fx.logs, `msg="user access provider down"`, "reason=policy_not_applied", cause); got != want {
						t.Fatalf("%d down lines with %q, want %d:\n%s", got, cause, want, fx.logs.String())
					}
				}
			}
			fx.mgr.Apply(t.Context(), uaBlock(withRules(entry, untranslatable)))
			requireLines(1, 0)
			next := uaBlock(withRules(entry, ruleTo7, untranslatable))
			pullUserAccess(t, fx.mgr, next)
			fx.mgr.Apply(t.Context(), next)
			requireLines(1, 1)
			// The same rules again say nothing new.
			fx.clock.Add(time.Minute)
			fx.mgr.Retry(t.Context())
			requireLines(1, 1)
		})
	}
}

// TestUserAccessManager_VendorRules checks that the rules of a vendor provider
// stand on its client's interface before the client starts and before anything
// is forwarded, under the default name first and under the reported one when
// that differs, and that they follow the block without another join.
func TestUserAccessManager_VendorRules(t *testing.T) {
	one, two := uaRule("", "10.42.0.7/32", 443), uaRule("", "10.42.0.8/32", 443)
	entry := func(kind string, rules ...api.UserAccessRule) api.UserAccessProvider {
		return withRules(vendorProvider(uaID2, "vendor", kind, "join"), rules...)
	}
	fixture := func(t *testing.T, adjust func(*UserAccessDeps)) (*uaFixture, *mockDeviceRules) {
		fx, rules := newRulesFixture(t, adjust)
		fx.secrets.set("join", 1, "join-key")
		fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
		return fx, rules
	}

	for _, tc := range []struct {
		kind, iface string
		client      func(*uaFixture) *mockUserAccessClient
	}{
		{api.UserAccessKindTailscale, "tailscale0", func(fx *uaFixture) *mockUserAccessClient { return fx.tailscale }},
		{api.UserAccessKindNetbird, "wt0", func(fx *uaFixture) *mockUserAccessClient { return fx.netbird }},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			fx, rules := fixture(t, nil)
			client := tc.client(fx)
			atStart := -1
			client.startHook = func() { atStart = len(rules.applies()) }
			fx.mgr.Apply(t.Context(), uaBlock(entry(tc.kind, one)))
			requireUp(t, fx.mgr, uaID2)
			applies := rules.applies()
			want := policy.ProviderRules{ProviderID: uaID2, Interface: tc.iface, Devices: map[string]netip.Addr{}, Rules: []api.UserAccessRule{one}}
			if atStart != 1 || len(applies) != 1 || !reflect.DeepEqual(*applies[0].apply, want) {
				t.Fatalf("Apply calls = %+v, %d of them before Start, want %+v alone and before it", applies, atStart, want)
			}

			fx.reset()
			fx.mgr.Apply(t.Context(), uaBlock(entry(tc.kind, two)))
			requireUp(t, fx.mgr, uaID2)
			if applies = rules.applies(); len(applies) != 2 || applies[1].apply.Interface != tc.iface || !reflect.DeepEqual(applies[1].apply.Rules, []api.UserAccessRule{two}) {
				t.Errorf("Apply calls = %+v, want a second with the changed rule", applies)
			}
			fx.requireNoCalls(t, "a changed rule")
			if len(client.startCalls()) != 1 || client.stopCalls() != 0 {
				t.Errorf("starts, stops = %d, %d after a changed rule, want 1, 0", len(client.startCalls()), client.stopCalls())
			}
			requireLastKeep(t, rules, tc.iface)
		})
	}

	t.Run("another interface than the default", func(t *testing.T) {
		fx, rules := fixture(t, nil)
		fx.tailscale.iface = "tailscale1"
		fx.mgr.Apply(t.Context(), uaBlock(entry(api.UserAccessKindTailscale, one)))
		requireUp(t, fx.mgr, uaID2)
		applies := rules.applies()
		if len(applies) != 2 || applies[0].apply.Interface != "tailscale0" || applies[1].apply.Interface != "tailscale1" {
			t.Fatalf("Apply calls = %+v, want tailscale0, then tailscale1", applies)
		}
		if got := applies[1].before; len(got) != 0 {
			t.Errorf("calls before the rules of tailscale1 = %q, want no forwarding", got)
		}
		requireLastKeep(t, rules, "tailscale1")
	})

	t.Run("rules that arrive on another interface than the default", func(t *testing.T) {
		fx, rules := fixture(t, nil)
		fx.tailscale.iface = "tailscale1"
		fx.mgr.Apply(t.Context(), uaBlock(vendorProvider(uaID2, "vendor", api.UserAccessKindTailscale, "join")))
		requireUp(t, fx.mgr, uaID2)
		fx.mgr.Apply(t.Context(), uaBlock(entry(api.UserAccessKindTailscale, one)))
		requireUp(t, fx.mgr, uaID2)
		if applies := rules.applies(); len(applies) != 1 || applies[0].apply.Interface != "tailscale1" {
			t.Errorf("Apply calls = %+v, want one for tailscale1", applies)
		}
		requireLastKeep(t, rules, "tailscale1")
	})

	t.Run("another interface whose rules fail", func(t *testing.T) {
		fx, rules := fixture(t, nil)
		fx.tailscale.iface = "tailscale1"
		rules.applyErrFor = map[string]error{"tailscale1": errors.New("boom")}
		fx.mgr.Apply(t.Context(), uaBlock(entry(api.UserAccessKindTailscale, one)))
		requireNotApplied(t, fx.mgr, uaID2)
		fx.requireNoCalls(t, "a join whose rules fail")
		if len(fx.tailscale.startCalls()) != 1 || fx.tailscale.stopCalls() != 1 {
			t.Errorf("starts, stops = %d, %d, want 1, 1", len(fx.tailscale.startCalls()), fx.tailscale.stopCalls())
		}
		requireLastKeep(t, rules, "tailscale1")
	})

	t.Run("rules that fail for the default interface", func(t *testing.T) {
		fx, rules := fixture(t, nil)
		rules.applyErr = errors.New("boom")
		fx.mgr.Apply(t.Context(), uaBlock(entry(api.UserAccessKindNetbird, one)))
		requireNotApplied(t, fx.mgr, uaID2)
		if len(fx.secrets.fetches()) != 0 || len(fx.netbird.startCalls()) != 0 {
			t.Error("the Secret was fetched or the client started without its rules")
		}
		// What a killed process put in force for wt0 stays.
		requireLastKeep(t, rules, "wt0")
	})

	t.Run("an entry changed otherwise", func(t *testing.T) {
		fx, rules := fixture(t, nil)
		fx.tailscale.iface = "tailscale1"
		fx.mgr.Apply(t.Context(), uaBlock(entry(api.UserAccessKindTailscale, one)))
		requireUp(t, fx.mgr, uaID2)
		rules.reset()

		other := entry(api.UserAccessKindTailscale, one)
		other.AuthSecretName = "other"
		fx.mgr.Apply(t.Context(), uaBlock(other))
		requireDown(t, fx.mgr, uaID2, UserAccessReasonAuthSecretNotListed)
		if applies := rules.applies(); len(applies) != 1 || applies[0].apply.Interface != "tailscale1" {
			t.Errorf("Apply calls = %+v, want one for the interface the client had", applies)
		}
		requireLastKeep(t, rules, "tailscale1")
	})

	t.Run("rules that arrive with another Secret", func(t *testing.T) {
		fx, rules := fixture(t, nil)
		fx.tailscale.iface = "tailscale1"
		fx.mgr.Apply(t.Context(), uaBlock(vendorProvider(uaID2, "vendor", api.UserAccessKindTailscale, "join")))
		requireUp(t, fx.mgr, uaID2)

		other := entry(api.UserAccessKindTailscale, one)
		other.AuthSecretName = "other"
		fx.mgr.Apply(t.Context(), uaBlock(other))
		requireDown(t, fx.mgr, uaID2, UserAccessReasonAuthSecretNotListed)
		if applies := rules.applies(); len(applies) != 1 || applies[0].apply.Interface != "tailscale1" {
			t.Errorf("Apply calls = %+v, want one for the interface the client had without rules", applies)
		}
	})

	t.Run("while the inventory lacks the Secret", func(t *testing.T) {
		fx, rules := newRulesFixture(t, nil)
		fx.mgr.Apply(t.Context(), uaBlock(entry(api.UserAccessKindNetbird, one)))
		requireDown(t, fx.mgr, uaID2, UserAccessReasonAuthSecretNotListed)
		// Changed rules do not wait for the next attempt.
		fx.mgr.Apply(t.Context(), uaBlock(entry(api.UserAccessKindNetbird, two)))
		requireDown(t, fx.mgr, uaID2, UserAccessReasonAuthSecretNotListed)
		applies := rules.applies()
		if len(applies) != 2 || applies[0].apply.Interface != "wt0" || applies[1].apply.Interface != "wt0" || !reflect.DeepEqual(applies[1].apply.Rules, []api.UserAccessRule{two}) {
			t.Errorf("Apply calls = %+v, want one per rule set for wt0", applies)
		}
		if len(fx.netbird.startCalls()) != 0 {
			t.Error("the client started without its Secret")
		}
		// The same rules change nothing, and do not push the next attempt out.
		fx.mgr.Apply(t.Context(), uaBlock(entry(api.UserAccessKindNetbird, two)))
		if got := rules.applies(); len(got) != 2 {
			t.Errorf("Apply calls = %d after the same block, want 2", len(got))
		}
	})

	t.Run("without a mesh CIDR", func(t *testing.T) {
		fx, rules := fixture(t, func(d *UserAccessDeps) { d.MeshCIDR = "" })
		fx.mgr.Apply(t.Context(), uaBlock(entry(api.UserAccessKindTailscale, one)))
		requireDown(t, fx.mgr, uaID2, UserAccessReasonSetupFailed)
		if applies := rules.applies(); len(applies) != 1 || applies[0].apply.Interface != "tailscale0" {
			t.Errorf("Apply calls = %+v, want one for tailscale0", applies)
		}
	})
}

// TestUserAccessManager_VendorTrafficNotJudged checks a platform on which the
// traffic of a vendor client's users does not arrive on its interface: with
// rules, an empty list included, the client does not run, and without any the
// provider is served.
func TestUserAccessManager_VendorTrafficNotJudged(t *testing.T) {
	fixture := func(t *testing.T) (*uaFixture, *mockDeviceRules) {
		fx, rules := newRulesFixture(t, func(d *UserAccessDeps) { d.VendorTrafficOnInterface = false })
		fx.secrets.set("join", 1, "join-key")
		fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
		return fx, rules
	}
	plain := vendorProvider(uaID2, "vendor", api.UserAccessKindNetbird, "join")

	for name, entry := range map[string]api.UserAccessProvider{
		"a rule":        withRules(plain, uaRule("", "10.42.0.0/16", 443)),
		"an empty list": withRules(plain),
	} {
		t.Run(name, func(t *testing.T) {
			fx, rules := fixture(t)
			fx.mgr.Apply(t.Context(), uaBlock(entry))
			requireNotApplied(t, fx.mgr, uaID2)
			fx.requireNoCalls(t, "a provider that cannot be judged")
			if len(fx.secrets.fetches()) != 0 || len(fx.netbird.startCalls()) != 0 || len(rules.applies()) != 0 {
				t.Error("the Secret was fetched, the client started or rules applied")
			}
			if got := logLines(fx.logs, `msg="user access provider down"`, "reason=policy_not_applied",
				`error="this platform cannot judge the traffic of a netbird client, so plexd disconnects it"`); got != 1 {
				t.Errorf("%d down lines with the cause, want 1:\n%s", got, fx.logs.String())
			}
			requireLastKeep(t, rules)

			// Without rules again, it joins in the same Apply.
			fx.mgr.Apply(t.Context(), uaBlock(plain))
			requireUp(t, fx.mgr, uaID2)
		})
	}

	t.Run("rules that arrive while it is up", func(t *testing.T) {
		fx, _ := fixture(t)
		fx.mgr.Apply(t.Context(), uaBlock(plain))
		requireUp(t, fx.mgr, uaID2)
		// NetBird's client keeps running when netbird down fails.
		fx.netbird.set(func(c *mockUserAccessClient) { c.stopErr = errors.New("netbird down: boom") })
		fx.reset()

		fx.mgr.Apply(t.Context(), uaBlock(withRules(plain)))
		requireNotApplied(t, fx.mgr, uaID2)
		if len(fx.netbird.startCalls()) != 1 || fx.netbird.stopCalls() != 1 {
			t.Errorf("starts, stops = %d, %d, want 1, 1", len(fx.netbird.startCalls()), fx.netbird.stopCalls())
		}
		if got := fx.calls(); !slices.Equal(got, []string{"rewriter.RemoveMeshSourceRewrite"}) {
			t.Errorf("calls = %q, want the rewrite removed", got)
		}

		// Nothing judges a client that did not stop, so it is stopped again.
		fx.clock.Add(5 * time.Second)
		fx.mgr.Retry(t.Context())
		requireNotApplied(t, fx.mgr, uaID2)
		if len(fx.netbird.startCalls()) != 1 || fx.netbird.stopCalls() != 2 {
			t.Errorf("starts, stops = %d, %d after the retry, want 1, 2", len(fx.netbird.startCalls()), fx.netbird.stopCalls())
		}
	})

	t.Run("rules that arrive after a failed stop", func(t *testing.T) {
		fx, _ := fixture(t)
		fx.mgr.Apply(t.Context(), uaBlock(plain))
		requireUp(t, fx.mgr, uaID2)
		fx.netbird.set(func(c *mockUserAccessClient) { c.stopErr = errors.New("netbird down: boom") })
		other := vendorProvider(uaID2, "vendor", api.UserAccessKindNetbird, "other")
		fx.mgr.Apply(t.Context(), uaBlock(other))
		requireDown(t, fx.mgr, uaID2, UserAccessReasonAuthSecretNotListed)

		// The client is stopped again at once, not at the next attempt.
		fx.mgr.Apply(t.Context(), uaBlock(withRules(other)))
		requireNotApplied(t, fx.mgr, uaID2)
		if got := fx.netbird.stopCalls(); got != 2 {
			t.Errorf("client stops = %d, want one per Apply that found it running", got)
		}
	})

	// The interface the client had is nothing plexd judges, and its name can
	// be another program's by now.
	t.Run("rules that arrive with another Secret", func(t *testing.T) {
		fx, rules := fixture(t)
		fx.mgr.Apply(t.Context(), uaBlock(plain))
		requireUp(t, fx.mgr, uaID2)
		fx.mgr.Apply(t.Context(), uaBlock(withRules(vendorProvider(uaID2, "vendor", api.UserAccessKindNetbird, "other"))))
		requireNotApplied(t, fx.mgr, uaID2)
		requireLastKeep(t, rules)
		fx.mgr.Apply(t.Context(), uaBlock())
		requireLastKeep(t, rules)
		if got := rules.applies(); len(got) != 0 {
			t.Errorf("Apply calls = %+v, want none", got)
		}
	})
}

// TestUserAccessManager_AbsentRules checks that rules that go absent open the
// provider without taking it down, with one line while that lasts, and that a
// bridge that applies no device rules serves a provider with some as before.
func TestUserAccessManager_AbsentRules(t *testing.T) {
	const line = `msg="user access provider has no device rules, its traffic is forwarded unfiltered"`
	vendor := vendorProvider(uaID2, "vendor", api.UserAccessKindNetbird, "join")
	for _, tc := range []struct {
		name  string
		entry api.UserAccessProvider
		iface string
	}{
		{"wireguard", fieldTeam, uaIface1},
		{"netbird", vendor, "wt0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx, rules := newRulesFixture(t, nil)
			fx.secrets.set("join", 1, "join-key")
			fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
			fx.mgr.Apply(t.Context(), uaBlock(withRules(tc.entry)))
			requireUp(t, fx.mgr, tc.entry.ID)
			requireLastKeep(t, rules, tc.iface)
			if got := logLines(fx.logs, line); got != 0 {
				t.Fatalf("%d lines on unfiltered traffic with an empty list, want none", got)
			}
			fx.reset()
			rules.reset()

			for range 2 {
				fx.mgr.Apply(t.Context(), uaBlock(tc.entry))
				requireLastKeep(t, rules)
			}
			if got := rules.applies(); len(got) != 0 {
				t.Errorf("Apply calls = %+v without rules, want none", got)
			}
			fx.requireNoCalls(t, "rules that went absent")
			requireUp(t, fx.mgr, tc.entry.ID)
			if got := logLines(fx.logs, "level=INFO", line, "component=bridge", "provider_id="+tc.entry.ID, "slug="+tc.entry.Slug, "kind="+tc.entry.Kind); got != 1 {
				t.Errorf("%d lines on unfiltered traffic, want 1:\n%s", got, fx.logs.String())
			}

			// It is written again after rules came and went.
			fx.mgr.Apply(t.Context(), uaBlock(withRules(tc.entry)))
			requireLastKeep(t, rules, tc.iface)
			fx.mgr.Apply(t.Context(), uaBlock(tc.entry))
			if got := logLines(fx.logs, line); got != 2 {
				t.Errorf("%d lines on unfiltered traffic, want 2:\n%s", got, fx.logs.String())
			}
		})
	}

	t.Run("a provider that is rebuilt", func(t *testing.T) {
		fx, _ := newRulesFixture(t, nil)
		moved := wgProvider(uaID1, "field-team", 51900, "10.99.0.0/24", alice)
		fx.mgr.Apply(t.Context(), uaBlock(fieldTeam))
		fx.mgr.Apply(t.Context(), uaBlock(moved))
		requireUp(t, fx.mgr, uaID1)
		if got := logLines(fx.logs, line); got != 1 {
			t.Errorf("%d lines on unfiltered traffic after another port, want 1:\n%s", got, fx.logs.String())
		}

		// Rules came and went, although the provider was never up under them.
		fx.access.createInterfaceErr = ErrListenPortInUse
		fx.mgr.Apply(t.Context(), uaBlock(withRules(fieldTeam)))
		requireDown(t, fx.mgr, uaID1, UserAccessReasonBindFailed)
		fx.access.createInterfaceErr = nil
		fx.mgr.Apply(t.Context(), uaBlock(moved))
		requireUp(t, fx.mgr, uaID1)
		if got := logLines(fx.logs, line); got != 2 {
			t.Errorf("%d lines on unfiltered traffic after rules in between, want 2:\n%s", got, fx.logs.String())
		}
	})

	t.Run("no DeviceRules", func(t *testing.T) {
		fx := newUAFixture(t, nil)
		fx.secrets.set("join", 1, "join-key")
		fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
		fx.mgr.Apply(t.Context(), uaBlock(withRules(fieldTeam), withRules(vendor)))
		requireUp(t, fx.mgr, uaID1)
		requireUp(t, fx.mgr, uaID2)
		if got := logLines(fx.logs, line); got != 0 {
			t.Errorf("%d lines on unfiltered traffic, want none:\n%s", got, fx.logs.String())
		}
	})
}

// TestUserAccessManager_KeepEndsEachPass checks which passes call Keep, when,
// and how often.
func TestUserAccessManager_KeepEndsEachPass(t *testing.T) {
	entry := withRules(vendorProvider(uaID2, "tailnet", api.UserAccessKindTailscale, "join"))

	t.Run("one per pass after the first Apply", func(t *testing.T) {
		fx, rules := newRulesFixture(t, nil)
		fx.secrets.set("join", 1, "join-key")
		requireKeeps := func(n int, after string) {
			t.Helper()
			if got := len(rules.keeps()); got != n {
				t.Fatalf("%d Keep calls after %s, want %d", got, after, n)
			}
		}
		fx.mgr.Retry(t.Context())
		fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
		requireKeeps(0, "passes ahead of the first Apply")

		fx.mgr.Apply(t.Context(), uaBlock(entry))
		requireKeeps(1, "the first Apply")
		if got := rules.keeps()[0].before; !slices.Contains(got, "rewriter.AddMeshSourceRewrite") {
			t.Errorf("calls before Keep = %q, want those of the join among them", got)
		}
		fx.mgr.Retry(t.Context())
		requireKeeps(2, "a Retry with nothing due")
		fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
		requireKeeps(3, "a new inventory")

		const failed = `msg="bridge: user access: remove device rules failed"`
		rules.set(func(m *mockDeviceRules) { m.keepErr = errors.New("nft: boom") })
		for n := 1; n <= 2; n++ {
			fx.mgr.Retry(t.Context())
			requireKeeps(3+n, "a pass whose Keep fails")
			if got := logLines(fx.logs, "level=ERROR", failed, "component=bridge", `error="nft: boom"`); got != n {
				t.Errorf("%d lines on a failed Keep, want %d:\n%s", got, n, fx.logs.String())
			}
		}
		requireLastKeep(t, rules, "tailscale0")

		if err := fx.mgr.Teardown(); err != nil {
			t.Fatalf("Teardown: %v", err)
		}
		fx.mgr.Apply(t.Context(), uaBlock(entry))
		fx.mgr.Retry(t.Context())
		requireKeeps(5, "Teardown and passes of the inactive manager")

		// A new run starts without a Keep again.
		if err := fx.mgr.Setup(); err != nil {
			t.Fatalf("Setup: %v", err)
		}
		fx.mgr.Retry(t.Context())
		requireKeeps(5, "a Retry ahead of the first Apply of the new run")
	})

	t.Run("after the joins of a Retry", func(t *testing.T) {
		fx, rules := newRulesFixture(t, nil)
		fx.secrets.set("join", 1, "join-key")
		fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
		fx.tailscale.startErr = errors.New("boom")
		fx.mgr.Apply(t.Context(), uaBlock(entry))
		requireDown(t, fx.mgr, uaID2, UserAccessReasonJoinFailed)
		fx.tailscale.set(func(c *mockUserAccessClient) { c.startErr = nil })
		fx.clock.Add(5 * time.Second)
		rules.reset()

		fx.mgr.Retry(t.Context())
		requireUp(t, fx.mgr, uaID2)
		if keeps := rules.keeps(); len(keeps) != 1 || !slices.Contains(keeps[0].before, "rewriter.AddMeshSourceRewrite") {
			t.Errorf("Keep calls = %+v, want one after the calls of the join", keeps)
		}
	})

	t.Run("none by a pass that ends after Teardown", func(t *testing.T) {
		fx, rules := newRulesFixture(t, nil)
		fx.secrets.set("join", 1, "join-key")
		fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
		started, release := make(chan struct{}), make(chan struct{})
		fx.tailscale.startHook = func() {
			close(started)
			<-release
		}
		fx.tailscale.iface = "tailscale1"
		fx.tailscale.stopErr = errors.New("tailscale down: boom")
		done := make(chan struct{})
		go func() {
			defer close(done)
			fx.mgr.Apply(context.Background(), uaBlock(entry))
		}()
		<-started
		if err := fx.mgr.Teardown(); err != nil {
			t.Fatalf("Teardown: %v", err)
		}
		close(release)
		<-done
		if got := rules.keeps(); len(got) != 0 {
			t.Errorf("Keep calls = %+v, want none", got)
		}
		if got := rules.applies(); len(got) != 1 {
			t.Errorf("Apply calls = %+v, want the one ahead of Start", got)
		}
		if got := fx.tailscale.stopCalls(); got != 1 {
			t.Errorf("client stops = %d, want 1", got)
		}
	})
}

// TestUserAccessManager_KeepNamesWhatMayStillSend checks which interfaces of
// providers that are down or gone stay judged.
func TestUserAccessManager_KeepNamesWhatMayStillSend(t *testing.T) {
	errBoom := errors.New("boom")
	field := withRules(fieldTeam)
	netbird := withRules(vendorProvider(uaID3, "netbird", api.UserAccessKindNetbird, "join"))
	fixture := func(t *testing.T) (*uaFixture, *mockDeviceRules) {
		fx, rules := newRulesFixture(t, nil)
		fx.secrets.set("join", 1, "join-key")
		fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
		return fx, rules
	}
	// requireStays checks that the interface is named in every later pass, and
	// no more once a provider came up on it and went in good order.
	requireStays := func(t *testing.T, fx *uaFixture, rules *mockDeviceRules, entry api.UserAccessProvider, iface string) {
		t.Helper()
		requireLastKeep(t, rules, iface)
		fx.mgr.Retry(t.Context())
		requireLastKeep(t, rules, iface)
		fx.mgr.Apply(t.Context(), uaBlock())
		requireLastKeep(t, rules, iface)

		fx.access.removeInterfaceErr = nil
		fx.netbird.set(func(c *mockUserAccessClient) { c.startErr, c.stopErr = nil, nil })
		fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
		fx.mgr.Apply(t.Context(), uaBlock(entry))
		requireUp(t, fx.mgr, entry.ID)
		requireLastKeep(t, rules, iface)
		fx.mgr.Apply(t.Context(), uaBlock())
		requireLastKeep(t, rules)
	}

	t.Run("a client that does not stop", func(t *testing.T) {
		fx, rules := fixture(t)
		fx.mgr.Apply(t.Context(), uaBlock(netbird))
		requireUp(t, fx.mgr, uaID3)
		fx.netbird.set(func(c *mockUserAccessClient) { c.stopErr = errBoom })
		fx.mgr.Apply(t.Context(), uaBlock())
		requireStays(t, fx, rules, netbird, "wt0")
	})

	t.Run("a tailscaled of the host that does not go down", func(t *testing.T) {
		runner, _ := newTailscaleRunner()
		client := NewTailscaleProvider(runner, discardLogger())
		client.ifaceByAddr = func(string) string { return "tailscale0" }
		fx, rules := newRulesFixture(t, func(d *UserAccessDeps) { d.Clients[api.UserAccessKindTailscale] = client })
		fx.secrets.set("join", 1, "join-key")
		fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
		fx.mgr.Apply(t.Context(), uaBlock(withRules(vendorProvider(uaID2, "tailnet", api.UserAccessKindTailscale, "join"))))
		requireUp(t, fx.mgr, uaID2)

		runner.runErrors[commandKey("tailscale", "down")] = errBoom
		fx.mgr.Apply(t.Context(), uaBlock())
		requireLastKeep(t, rules, "tailscale0")
		fx.mgr.Retry(t.Context())
		requireLastKeep(t, rules, "tailscale0")
	})

	t.Run("a client that does not stop after a failed join", func(t *testing.T) {
		fx, rules := fixture(t)
		fx.routes.enableForwardingErr = errBoom
		fx.netbird.stopErr = errBoom
		fx.mgr.Apply(t.Context(), uaBlock(netbird))
		requireDown(t, fx.mgr, uaID3, UserAccessReasonSetupFailed)
		fx.routes.enableForwardingErr = nil
		fx.mgr.Apply(t.Context(), uaBlock())
		requireStays(t, fx, rules, netbird, "wt0")
	})

	t.Run("an interface that is not removed", func(t *testing.T) {
		fx, rules := fixture(t)
		fx.mgr.Apply(t.Context(), uaBlock(field))
		requireUp(t, fx.mgr, uaID1)
		fx.access.removeInterfaceErr = errBoom
		fx.mgr.Apply(t.Context(), uaBlock())
		requireStays(t, fx, rules, field, uaIface1)
	})

	t.Run("an interface that is not removed after rules failed", func(t *testing.T) {
		fx, rules := fixture(t)
		rules.applyErr = errBoom
		fx.access.removeInterfaceErr = errBoom
		fx.mgr.Apply(t.Context(), uaBlock(field))
		requireNotApplied(t, fx.mgr, uaID1)
		if got := logLines(fx.logs, "level=ERROR", `msg="bridge: user access: remove interface failed"`, "component=bridge",
			"provider_id="+uaID1, "interface="+uaIface1, "error=boom"); got != 1 {
			t.Errorf("%d lines on the interface that stays, want 1:\n%s", got, fx.logs.String())
		}
		rules.set(func(m *mockDeviceRules) { m.applyErr = nil })
		fx.mgr.Apply(t.Context(), uaBlock())
		requireStays(t, fx, rules, field, uaIface1)
	})

	t.Run("a vendor provider that leaves with join_failed", func(t *testing.T) {
		fx, rules := fixture(t)
		fx.netbird.startErr = errBoom
		fx.mgr.Apply(t.Context(), uaBlock(netbird))
		requireDown(t, fx.mgr, uaID3, UserAccessReasonJoinFailed)
		requireLastKeep(t, rules, "wt0")
		fx.mgr.Apply(t.Context(), uaBlock())
		requireStays(t, fx, rules, netbird, "wt0")
	})

	t.Run("a vendor provider that leaves with another reason after a failed join", func(t *testing.T) {
		fx, rules := fixture(t)
		fx.netbird.startErr = errBoom
		fx.mgr.Apply(t.Context(), uaBlock(netbird))
		requireDown(t, fx.mgr, uaID3, UserAccessReasonJoinFailed)
		fx.clock.Add(5 * time.Second)
		fx.mgr.SyncSecretInventory(t.Context(), nil)
		requireDown(t, fx.mgr, uaID3, UserAccessReasonAuthSecretNotListed)
		fx.mgr.Apply(t.Context(), uaBlock())
		requireStays(t, fx, rules, netbird, "wt0")
	})

	t.Run("nothing after a clean stop", func(t *testing.T) {
		fx, rules := fixture(t)
		fx.mgr.Apply(t.Context(), uaBlock(field, netbird))
		requireLastKeep(t, rules, uaIface1, "wt0")
		fx.mgr.Apply(t.Context(), uaBlock())
		requireLastKeep(t, rules)
	})

	// Its name can be another device's by then, a utunN on macOS.
	for name, next := range map[string]api.UserAccessProvider{"": field, " without rules": fieldTeam} {
		t.Run("nothing once the next bring-up"+name+" removed what stayed", func(t *testing.T) {
			fx, rules := newRulesFixture(t, func(d *UserAccessDeps) {
				d.Access = &namerAccessController{
					mockAccessController: d.Access.(*mockAccessController),
					names:                map[string]string{uaIface1: "utun7"},
				}
			})
			fx.mgr.Apply(t.Context(), uaBlock(field))
			fx.access.removeInterfaceErr = errBoom
			fx.mgr.Apply(t.Context(), uaBlock())
			requireLastKeep(t, rules, "utun7")
			fx.access.removeInterfaceErr = nil
			fx.access.createInterfaceErr = os.ErrExist
			fx.mgr.Apply(t.Context(), uaBlock(next))
			requireDown(t, fx.mgr, uaID1, UserAccessReasonSetupFailed)
			requireLastKeep(t, rules)
		})
	}

	t.Run("nothing of the run before", func(t *testing.T) {
		fx, rules := fixture(t)
		fx.mgr.Apply(t.Context(), uaBlock(netbird))
		fx.netbird.set(func(c *mockUserAccessClient) { c.stopErr = errBoom })
		fx.mgr.Apply(t.Context(), uaBlock())
		requireLastKeep(t, rules, "wt0")
		if err := fx.mgr.Teardown(); err != nil {
			t.Fatalf("Teardown: %v", err)
		}
		if err := fx.mgr.Setup(); err != nil {
			t.Fatalf("Setup: %v", err)
		}
		fx.mgr.Apply(t.Context(), uaBlock())
		requireLastKeep(t, rules)
	})

	t.Run("nothing when the rewrite alone stays", func(t *testing.T) {
		fx, rules := fixture(t)
		fx.mgr.Apply(t.Context(), uaBlock(field, netbird))
		fx.rewriter.removeMeshSourceRewriteErr = errBoom
		fx.mgr.Apply(t.Context(), uaBlock())
		requireLastKeep(t, rules)
		if got := logLines(fx.logs, "level=ERROR", `msg="bridge: user access: tear down provider failed"`, "error="); got != 2 {
			t.Errorf("%d lines on a failed stop, want one per provider:\n%s", got, fx.logs.String())
		}
	})

	// A freed utunN goes to the next device, so a provider that is down names
	// none, and one that comes up judges the name it gets.
	t.Run("a freed utunN", func(t *testing.T) {
		var namer *namerAccessController
		fx, rules := newRulesFixture(t, func(d *UserAccessDeps) {
			namer = &namerAccessController{
				mockAccessController: d.Access.(*mockAccessController),
				names:                map[string]string{uaIface1: "utun7", uaIface2: "utun7"},
			}
			d.Access = namer
		})
		fx.mgr.Apply(t.Context(), uaBlock(field))
		requireLastKeep(t, rules, "utun7")
		rules.set(func(m *mockDeviceRules) { m.applyErr = errBoom })
		fx.mgr.Apply(t.Context(), uaBlock(field))
		requireNotApplied(t, fx.mgr, uaID1)
		requireLastKeep(t, rules)
		// The port changes, so another entry takes its place, and cannot come
		// up either.
		fx.access.createInterfaceErr = ErrListenPortInUse
		moved := withRules(wgProvider(uaID1, "field-team", 51900, "10.99.0.0/24", alice))
		fx.mgr.Apply(t.Context(), uaBlock(moved))
		requireDown(t, fx.mgr, uaID1, UserAccessReasonBindFailed)
		requireLastKeep(t, rules)

		fx.access.createInterfaceErr = nil
		rules.set(func(m *mockDeviceRules) { m.applyErr = nil })
		ops := withRules(wgProvider(uaID2, "ops", 51822, "10.98.0.0/24"))
		fx.mgr.Apply(t.Context(), uaBlock(moved, ops))
		requireUp(t, fx.mgr, uaID2)
		requireLastKeep(t, rules, "utun7")
	})

	t.Run("an up provider rebuilt under another port", func(t *testing.T) {
		fx, rules := fixture(t)
		fx.mgr.Apply(t.Context(), uaBlock(field))
		fx.access.createInterfaceErr = ErrListenPortInUse
		fx.mgr.Apply(t.Context(), uaBlock(withRules(wgProvider(uaID1, "field-team", 51900, "10.99.0.0/24", alice))))
		requireDown(t, fx.mgr, uaID1, UserAccessReasonBindFailed)
		requireLastKeep(t, rules)
	})
}

// deviceRulesFirewall is a policy.DeviceFirewall that holds a rule set per
// interface as a backend does, so that a test can ask what an interface lets
// through.
type deviceRulesFirewall struct {
	sets map[string]policy.DeviceRuleset
	// taken lists the sets taken so far, each as its interface and what the
	// interface let through from then on.
	taken []string
	// fail, when set, is asked before a set is taken. After an error the set
	// before stays in force.
	fail func(policy.DeviceRuleset) error
}

func (f *deviceRulesFirewall) ApplyDeviceRules(rs policy.DeviceRuleset) error {
	if f.fail != nil {
		if err := f.fail(rs); err != nil {
			return err
		}
	}
	f.sets[rs.Interface] = rs
	f.taken = append(f.taken, rs.Interface+" "+f.passes(rs.Interface))
	return nil
}

func (f *deviceRulesFirewall) KeepDeviceRules(ifaces []string) error {
	maps.DeleteFunc(f.sets, func(iface string, _ policy.DeviceRuleset) bool { return !slices.Contains(ifaces, iface) })
	return nil
}

// passes returns what iface lets through: "anything" without a set, "nothing"
// under one without a rule, else the destinations of its rules.
func (f *deviceRulesFirewall) passes(iface string) string {
	rs, ok := f.sets[iface]
	switch {
	case !ok:
		return "anything"
	case len(rs.Rules) == 0:
		return "nothing"
	}
	var dst []string
	for _, r := range rs.Rules {
		dst = append(dst, r.DstIP)
	}
	return strings.Join(dst, " ")
}

// requirePasses fails unless iface lets exactly want through; passes names what
// want can be.
func requirePasses(t *testing.T, fw *deviceRulesFirewall, iface, want string) {
	t.Helper()
	if got := fw.passes(iface); got != want {
		t.Fatalf("%s lets %s through, want %s", iface, got, want)
	}
}

// newEnforcedFixture returns a rules fixture over the real enforcer and the
// firewall it writes to. The inventory lists the Secret "join".
func newEnforcedFixture(t *testing.T, adjust func(*UserAccessDeps)) (*uaFixture, *deviceRulesFirewall) {
	t.Helper()
	fw := &deviceRulesFirewall{sets: make(map[string]policy.DeviceRuleset)}
	logger := slog.New(slog.DiscardHandler)
	connLog := policy.NewEnforcer(policy.NewPolicyEngine(logger), nil, policy.Config{}, logger).ConnLogger()
	fx, _ := newRulesFixture(t, func(d *UserAccessDeps) {
		d.DeviceRules = policy.NewDeviceEnforcer(fw, connLog, uaMesh, netip.MustParsePrefix("10.42.0.0/16"), logger)
		if adjust != nil {
			adjust(d)
		}
	})
	fx.secrets.set("join", 1, "join-key")
	fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
	return fx, fw
}

// stopHookClient is a mockUserAccessClient that runs hook ahead of each Stop and
// each Leave.
type stopHookClient struct {
	*mockUserAccessClient
	hook func()
}

func (c *stopHookClient) Stop() error {
	c.hook()
	return c.mockUserAccessClient.Stop()
}

func (c *stopHookClient) Leave() error { return c.Stop() }

// hookTailscaleStop has the fixture's Tailscale client run hook ahead of each
// Stop and each Leave.
func hookTailscaleStop(d *UserAccessDeps, hook func()) {
	d.Clients[api.UserAccessKindTailscale] = &stopHookClient{d.Clients[api.UserAccessKindTailscale].(*mockUserAccessClient), hook}
}

var (
	// ruleTo7 and ruleTo8 allow one mesh address each, and untranslatable is
	// a rule the enforcer refuses, and with it every set that holds it.
	ruleTo7        = uaRule("", "10.42.0.7/32", 443)
	ruleTo8        = uaRule("", "10.42.0.8/32", 443)
	untranslatable = api.UserAccessRule{Protocol: "sctp", DestinationCIDR: "10.42.0.0/16"}

	tailnet = vendorProvider(uaID2, "tailnet", api.UserAccessKindTailscale, "join")
)

// TestUserAccessManager_WithdrawsADeviceAheadOfAClientsStop checks Apply on a
// bridge without device rules, where no TakeRules brings the devices in line
// first: the peer of a withdrawn device goes before a vendor client is stopped,
// which can take long.
func TestUserAccessManager_WithdrawsADeviceAheadOfAClientsStop(t *testing.T) {
	var fx *uaFixture
	var atStop []int
	fx, _ = newEnforcedFixture(t, func(d *UserAccessDeps) {
		d.DeviceRules = nil
		hookTailscaleStop(d, func() { atStop = append(atStop, len(fx.access.accessCallsFor("RemovePeer"))) })
	})
	fx.mgr.Apply(t.Context(), uaBlock(wgProvider(uaID1, "field-team", 51821, "10.99.0.0/24", alice, bob), tailnet))
	requireUp(t, fx.mgr, uaID1)
	requireUp(t, fx.mgr, uaID2)

	fx.mgr.Apply(t.Context(), uaBlock(wgProvider(uaID1, "field-team", 51821, "10.99.0.0/24", alice)))
	if !slices.Equal(atStop, []int{1}) {
		t.Errorf("peers removed at each Stop = %v, want one Stop after bob's peer went", atStop)
	}
}

// TestUserAccessManager_ARefusedSetClosesTheInterface checks that an interface
// that may still send passes nothing once the rules for it cannot be applied:
// that of a vendor client, which may run although plexd did not start it, and
// that of a client or a WireGuard interface that did not go.
func TestUserAccessManager_ARefusedSetClosesTheInterface(t *testing.T) {
	errBoom := errors.New("boom")
	// emptySetsAlone fails every set with a rule, as a backend does that
	// cannot take the rules but can close an interface.
	emptySetsAlone := func(rs policy.DeviceRuleset) error {
		if len(rs.Rules) > 0 {
			return errBoom
		}
		return nil
	}

	for _, tc := range []struct {
		name  string
		rules []api.UserAccessRule
		fail  func(policy.DeviceRuleset) error
		cause string
	}{
		{"the first set of a vendor provider", []api.UserAccessRule{ruleTo7, untranslatable}, nil, ": rule 1: "},
		{"the first set of a vendor provider, which the firewall does not take", []api.UserAccessRule{ruleTo7}, emptySetsAlone, ": boom"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx, fw := newEnforcedFixture(t, nil)
			fw.fail = tc.fail
			fx.mgr.Apply(t.Context(), uaBlock(withRules(tailnet, tc.rules...)))
			requireNotApplied(t, fx.mgr, uaID2)
			requirePasses(t, fw, "tailscale0", "nothing")
			if got := logLines(fx.logs, `msg="user access provider down"`, "reason=policy_not_applied", tc.cause); got != 1 {
				t.Errorf("%d down lines with the cause, want 1:\n%s", got, fx.logs.String())
			}
		})
	}

	t.Run("a vendor provider that is up", func(t *testing.T) {
		var fw *deviceRulesFirewall
		var atStop []string
		fx, fw := newEnforcedFixture(t, func(d *UserAccessDeps) {
			hookTailscaleStop(d, func() { atStop = append(atStop, fw.passes("tailscale0")) })
		})
		fx.mgr.Apply(t.Context(), uaBlock(withRules(tailnet, ruleTo7)))
		requireUp(t, fx.mgr, uaID2)
		requirePasses(t, fw, "tailscale0", "10.42.0.7/32")

		// The interface is closed before the client is stopped, which can
		// take long.
		fx.mgr.Apply(t.Context(), uaBlock(withRules(tailnet, untranslatable)))
		requireNotApplied(t, fx.mgr, uaID2)
		if !slices.Equal(atStop, []string{"nothing"}) {
			t.Errorf("at each Stop tailscale0 let through %q, want one Stop with nothing", atStop)
		}
		requirePasses(t, fw, "tailscale0", "nothing")
	})

	t.Run("a vendor provider that is down for another reason", func(t *testing.T) {
		fx, fw := newEnforcedFixture(t, nil)
		fx.mgr.SyncSecretInventory(t.Context(), nil)
		fx.mgr.Apply(t.Context(), uaBlock(withRules(tailnet, ruleTo7)))
		requireDown(t, fx.mgr, uaID2, UserAccessReasonAuthSecretNotListed)
		requirePasses(t, fw, "tailscale0", "10.42.0.7/32")

		fx.mgr.Apply(t.Context(), uaBlock(withRules(tailnet, untranslatable)))
		requireNotApplied(t, fx.mgr, uaID2)
		requirePasses(t, fw, "tailscale0", "nothing")

		// Repaired rules open it again, and a later pass does not close it.
		fx.mgr.Apply(t.Context(), uaBlock(withRules(tailnet, ruleTo8)))
		requireDown(t, fx.mgr, uaID2, UserAccessReasonAuthSecretNotListed)
		fx.mgr.Retry(t.Context())
		requirePasses(t, fw, "tailscale0", "10.42.0.8/32")
	})

	t.Run("a set the firewall does not take while the provider is down", func(t *testing.T) {
		fx, fw := newEnforcedFixture(t, nil)
		fx.mgr.SyncSecretInventory(t.Context(), nil)
		fx.mgr.Apply(t.Context(), uaBlock(withRules(tailnet, ruleTo7)))
		fw.fail = emptySetsAlone
		fx.mgr.Apply(t.Context(), uaBlock(withRules(tailnet, ruleTo8)))
		requireNotApplied(t, fx.mgr, uaID2)
		requirePasses(t, fw, "tailscale0", "nothing")
	})

	t.Run("a vendor provider whose interface is not closed at first either", func(t *testing.T) {
		fx, fw := newEnforcedFixture(t, nil)
		fw.fail = func(policy.DeviceRuleset) error { return errBoom }
		fx.mgr.Apply(t.Context(), uaBlock(withRules(tailnet, ruleTo7)))
		requireNotApplied(t, fx.mgr, uaID2)
		requirePasses(t, fw, "tailscale0", "anything")

		// The next pass closes it, although no attempt is due.
		fw.fail = emptySetsAlone
		fx.mgr.Retry(t.Context())
		requirePasses(t, fw, "tailscale0", "nothing")
	})

	// The client may carry the users of the provider before, which the rules of
	// this one must not judge, so its start waits for the closing.
	t.Run("a vendor provider that replaces another while the firewall takes no set", func(t *testing.T) {
		fx, fw := newEnforcedFixture(t, nil)
		fw.fail = func(policy.DeviceRuleset) error { return errBoom }
		fx.mgr.Apply(t.Context(), uaBlock(withRules(tailnet, ruleTo7)))
		requireNotApplied(t, fx.mgr, uaID2)
		next := withRules(vendorProvider(uaID3, "tailnet-2", api.UserAccessKindTailscale, "join"), ruleTo7)
		for range 2 {
			fx.mgr.Apply(t.Context(), uaBlock(next))
			fx.clock.Add(time.Minute)
			fx.mgr.Retry(t.Context())
			requireNotApplied(t, fx.mgr, uaID3)
			requirePasses(t, fw, "tailscale0", "anything")
		}
		if got := len(fx.tailscale.starts); got != 0 {
			t.Errorf("the client was started %d times while its interface let everything through, want none", got)
		}

		fw.fail = nil
		fx.clock.Add(time.Minute)
		fx.mgr.Retry(t.Context())
		requireUp(t, fx.mgr, uaID3)
		requirePasses(t, fw, "tailscale0", "10.42.0.7/32")
	})

	t.Run("a wireguard interface that goes", func(t *testing.T) {
		fx, fw := newEnforcedFixture(t, nil)
		fx.mgr.Apply(t.Context(), uaBlock(withRules(fieldTeam, ruleTo7)))
		fx.mgr.Apply(t.Context(), uaBlock(withRules(fieldTeam, untranslatable)))
		requireNotApplied(t, fx.mgr, uaID1)
		if want := []string{uaIface1 + " 10.42.0.7/32"}; !slices.Equal(fw.taken, want) {
			t.Errorf("sets taken = %q, want %q: nothing is left to close", fw.taken, want)
		}
		requirePasses(t, fw, uaIface1, "anything")
	})

	// What stays behind is closed whether a set was refused or the provider
	// left the block, until a provider is up on it.
	for _, tc := range []struct {
		name  string
		entry api.UserAccessProvider
		iface string
		stuck func(fx *uaFixture, err error) // the step that fails with err
	}{
		{"a wireguard interface that stays", fieldTeam, uaIface1, func(fx *uaFixture, err error) { fx.access.removeInterfaceErr = err }},
		{"a vendor client that does not stop", tailnet, "tailscale0", func(fx *uaFixture, err error) {
			fx.tailscale.set(func(c *mockUserAccessClient) { c.stopErr = err })
		}},
	} {
		for how, block := range map[string]api.UserAccessConfig{
			"after a refused set": uaBlock(withRules(tc.entry, untranslatable)),
			"when it left":        uaBlock(),
		} {
			t.Run(tc.name+" "+how, func(t *testing.T) {
				fx, fw := newEnforcedFixture(t, nil)
				fx.mgr.Apply(t.Context(), uaBlock(withRules(tc.entry, ruleTo7)))
				requirePasses(t, fw, tc.iface, "10.42.0.7/32")
				tc.stuck(fx, errBoom)
				fx.mgr.Apply(t.Context(), block)
				requirePasses(t, fw, tc.iface, "nothing")
				fx.mgr.Retry(t.Context())
				requirePasses(t, fw, tc.iface, "nothing")

				tc.stuck(fx, nil)
				fx.mgr.Apply(t.Context(), uaBlock(withRules(tc.entry, ruleTo8)))
				requireUp(t, fx.mgr, tc.entry.ID)
				fx.mgr.Retry(t.Context())
				requirePasses(t, fw, tc.iface, "10.42.0.8/32")
			})
		}

		t.Run(tc.name+" and is served without rules again", func(t *testing.T) {
			fx, fw := newEnforcedFixture(t, nil)
			fx.mgr.Apply(t.Context(), uaBlock(withRules(tc.entry, ruleTo7)))
			tc.stuck(fx, errBoom)
			fx.mgr.Apply(t.Context(), uaBlock())
			tc.stuck(fx, nil)
			fx.mgr.Apply(t.Context(), uaBlock(tc.entry))
			requireUp(t, fx.mgr, tc.entry.ID)
			requirePasses(t, fw, tc.iface, "anything")
		})

		// Without rules nothing was judged, so nothing is.
		t.Run(tc.name+" without rules", func(t *testing.T) {
			fx, fw := newEnforcedFixture(t, nil)
			fx.mgr.Apply(t.Context(), uaBlock(tc.entry))
			tc.stuck(fx, errBoom)
			fx.mgr.Apply(t.Context(), uaBlock())
			if len(fw.taken) != 0 {
				t.Errorf("sets taken = %q, want none", fw.taken)
			}
		})

		t.Run(tc.name+" and is not closed at first", func(t *testing.T) {
			fx, fw := newEnforcedFixture(t, nil)
			fx.mgr.Apply(t.Context(), uaBlock(withRules(tc.entry, ruleTo7)))
			tc.stuck(fx, errBoom)
			fw.fail = func(policy.DeviceRuleset) error { return errBoom }
			fx.mgr.Apply(t.Context(), uaBlock())
			requirePasses(t, fw, tc.iface, "10.42.0.7/32")
			if got := logLines(fx.logs, "level=ERROR", `msg="bridge: user access: close interface failed"`, "component=bridge",
				"provider_id="+tc.entry.ID, "interface="+tc.iface, "boom"); got == 0 {
				t.Errorf("no line on the failed call:\n%s", fx.logs.String())
			}
			fw.fail = nil
			fx.mgr.Retry(t.Context())
			requirePasses(t, fw, tc.iface, "nothing")
		})
	}

	// The controllers create no interface over one that exists, so its provider
	// stays down when it comes back, and the interface closed.
	for name, back := range map[string]api.UserAccessProvider{"with rules": withRules(fieldTeam, ruleTo8), "without rules": fieldTeam} {
		t.Run("a wireguard interface that stays in the way of its provider "+name, func(t *testing.T) {
			fx, fw := newEnforcedFixture(t, nil)
			fx.mgr.Apply(t.Context(), uaBlock(withRules(fieldTeam, ruleTo7)))
			fx.access.removeInterfaceErr = errBoom
			fx.mgr.Apply(t.Context(), uaBlock())
			fx.access.createInterfaceErr = os.ErrExist
			fx.mgr.Apply(t.Context(), uaBlock(back))
			requireDown(t, fx.mgr, uaID1, UserAccessReasonSetupFailed)
			requirePasses(t, fw, uaIface1, "nothing")
		})
	}

	// Nothing judges an interface while its provider carries no rules. One that
	// cannot be removed is closed once the block carries rules for it.
	pool := "10.99.0.0/24"
	for name, tc := range map[string]struct {
		blocks []api.UserAccessConfig // the last one carries the rules
		reason string
	}{
		"in place, beside a peer that stays too": {
			[]api.UserAccessConfig{uaBlock(withRules(wgProvider(uaID1, "field-team", 51821, pool, uaDevice("dave-laptop", 4, alice.Address)), ruleTo7))},
			UserAccessReasonPolicyNotApplied,
		},
		"with another port": {
			[]api.UserAccessConfig{uaBlock(withRules(wgProvider(uaID1, "field-team", 51900, pool), ruleTo7))},
			UserAccessReasonSetupFailed,
		},
		"with a pool that is none": {
			[]api.UserAccessConfig{uaBlock(withRules(wgProvider(uaID1, "field-team", 51821, "10.99.0.0/31"), ruleTo7))},
			UserAccessReasonInvalidProvider,
		},
		"after the provider had left": {
			[]api.UserAccessConfig{uaBlock(), uaBlock(withRules(fieldTeam, ruleTo7))},
			UserAccessReasonSetupFailed,
		},
	} {
		for _, pulled := range []bool{false, true} {
			t.Run(fmt.Sprintf("a wireguard interface without rules that stays when rules arrive %s, pulled first: %v", name, pulled), func(t *testing.T) {
				fx, fw := newEnforcedFixture(t, nil)
				fx.mgr.Apply(t.Context(), uaBlock(fieldTeam))
				requirePasses(t, fw, uaIface1, "anything")
				fx.access.removePeerErr, fx.access.removeInterfaceErr = errBoom, errBoom
				fx.access.createInterfaceErr = os.ErrExist
				for _, block := range tc.blocks {
					if pulled {
						pullUserAccess(t, fx.mgr, block)
					}
					fx.mgr.Apply(t.Context(), block)
				}
				requireDown(t, fx.mgr, uaID1, tc.reason)
				requirePasses(t, fw, uaIface1, "nothing")
				fx.clock.Add(time.Minute)
				fx.mgr.Retry(t.Context())
				requirePasses(t, fw, uaIface1, "nothing")
			})
		}
	}

	// A packet filter refuses a set for a wireguard interface without a pool.
	t.Run("the set that closes a wireguard interface names the pool", func(t *testing.T) {
		fx, rules := newRulesFixture(t, nil)
		none := policy.ProviderRules{ProviderID: uaID1, Interface: uaIface1, Pool: netip.MustParsePrefix(pool)}
		requireClosed := func(what string) {
			t.Helper()
			applies := rules.applies()
			if len(applies) == 0 {
				t.Fatalf("no Apply call for %s", what)
			}
			for _, a := range applies {
				if !reflect.DeepEqual(*a.apply, none) {
					t.Errorf("Apply(%+v) for %s, want %+v", *a.apply, what, none)
				}
			}
			rules.reset()
		}
		fx.access.removeInterfaceErr = errBoom
		fx.access.createInterfaceErr = os.ErrExist
		fx.mgr.Apply(t.Context(), uaBlock(withRules(fieldTeam, ruleTo7)))
		requireDown(t, fx.mgr, uaID1, UserAccessReasonSetupFailed)
		requireClosed("an interface in the way of the first attempt")

		fx.access.createInterfaceErr = nil
		fx.clock.Add(5 * time.Second)
		fx.mgr.Retry(t.Context())
		requireUp(t, fx.mgr, uaID1)
		rules.reset()
		fx.mgr.TakeRules(uaBlock())
		requireClosed("a provider the pull drops")
		fx.mgr.Apply(t.Context(), uaBlock())
		requireClosed("an interface that is not removed")
	})

	t.Run("a vendor client that does not stop while no set is taken", func(t *testing.T) {
		fx, fw := newEnforcedFixture(t, nil)
		fx.mgr.Apply(t.Context(), uaBlock(withRules(tailnet, ruleTo7)))
		fx.tailscale.set(func(c *mockUserAccessClient) { c.stopErr = errBoom })
		fw.fail = func(policy.DeviceRuleset) error { return errBoom }
		fx.mgr.Apply(t.Context(), uaBlock(withRules(tailnet, ruleTo8)))
		fx.clock.Add(5 * time.Second)
		fx.mgr.Retry(t.Context())
		requireNotApplied(t, fx.mgr, uaID2)
		requirePasses(t, fw, "tailscale0", "10.42.0.7/32")

		// The next pass closes the interface, ahead of the next attempt.
		fw.fail = nil
		fx.mgr.Retry(t.Context())
		requireNotApplied(t, fx.mgr, uaID2)
		requirePasses(t, fw, "tailscale0", "nothing")
	})

	t.Run("a vendor client that does not stop on an interface of another name", func(t *testing.T) {
		fx, fw := newEnforcedFixture(t, nil)
		fx.tailscale.iface = "tailscale1"
		fx.tailscale.stopErr = errBoom
		fw.fail = func(rs policy.DeviceRuleset) error {
			if rs.Interface == "tailscale1" {
				return emptySetsAlone(rs)
			}
			return nil
		}
		fx.mgr.Apply(t.Context(), uaBlock(withRules(tailnet, ruleTo7)))
		requireNotApplied(t, fx.mgr, uaID2)
		fx.mgr.Retry(t.Context())
		requirePasses(t, fw, "tailscale1", "nothing")
	})

	t.Run("a vendor client that does not stop after a failed join", func(t *testing.T) {
		fx, fw := newEnforcedFixture(t, nil)
		fx.routes.enableForwardingErr = errBoom
		fx.tailscale.stopErr = errBoom
		fx.mgr.Apply(t.Context(), uaBlock(withRules(tailnet, ruleTo7)))
		requireDown(t, fx.mgr, uaID2, UserAccessReasonSetupFailed)
		requirePasses(t, fw, "tailscale0", "nothing")

		fx.routes.enableForwardingErr = nil
		fx.clock.Add(5 * time.Second)
		fx.mgr.Retry(t.Context())
		requireUp(t, fx.mgr, uaID2)
		requirePasses(t, fw, "tailscale0", "10.42.0.7/32")
	})
}

// TestUserAccessManager_AVendorProviderThatLeavesStaysJudged checks that the
// interface of a vendor provider that leaves the block while it is down passes
// nothing until a provider is up on it again: its client may run although plexd
// did not start it, and carry its users into the rules of the next provider.
func TestUserAccessManager_AVendorProviderThatLeavesStaysJudged(t *testing.T) {
	errBoom := errors.New("boom")
	netbird := vendorProvider(uaID3, "netbird", api.UserAccessKindNetbird, "join")
	invalid := netbird
	invalid.AuthSecretName = ""
	ways := map[string]api.UserAccessConfig{
		"removed":               uaBlock(),
		"user access off":       {Providers: []api.UserAccessProvider{withRules(netbird, ruleTo7)}},
		"of another kind":       uaBlock(withRules(vendorProvider(uaID3, "netbird", api.UserAccessKindTailscale, "join"), ruleTo7)),
		"with an invalid entry": uaBlock(withRules(invalid, ruleTo7)),
	}

	for _, tc := range []struct {
		reason string
		cause  func(fx *uaFixture, fw *deviceRulesFirewall, err error) // fails with err, or no more
	}{
		{UserAccessReasonAuthSecretNotListed, func(fx *uaFixture, _ *deviceRulesFirewall, err error) {
			inventory := inventoryOf("join", 1)
			if err != nil {
				inventory = nil
			}
			fx.mgr.SyncSecretInventory(context.Background(), inventory)
		}},
		{UserAccessReasonAuthSecretUnreadable, func(fx *uaFixture, _ *deviceRulesFirewall, err error) { fx.secrets.setErr(err) }},
		{UserAccessReasonSetupFailed, func(fx *uaFixture, _ *deviceRulesFirewall, err error) { fx.routes.enableForwardingErr = err }},
		{UserAccessReasonPolicyNotApplied, func(_ *uaFixture, fw *deviceRulesFirewall, err error) {
			fw.fail = func(policy.DeviceRuleset) error { return err }
		}},
		{UserAccessReasonJoinFailed, func(fx *uaFixture, _ *deviceRulesFirewall, err error) {
			fx.netbird.set(func(c *mockUserAccessClient) { c.startErr = err })
		}},
		{UserAccessReasonClientMissing, func(fx *uaFixture, _ *deviceRulesFirewall, err error) {
			if err != nil {
				err = exec.ErrNotFound
			}
			fx.netbird.set(func(c *mockUserAccessClient) { c.startErr = err })
		}},
	} {
		for way, block := range ways {
			t.Run(tc.reason+" "+way, func(t *testing.T) {
				fx, fw := newEnforcedFixture(t, nil)
				tc.cause(fx, fw, errBoom)
				fx.mgr.Apply(t.Context(), uaBlock(withRules(netbird, ruleTo7)))
				requireDown(t, fx.mgr, uaID3, tc.reason)
				tc.cause(fx, fw, nil)

				fx.mgr.Apply(t.Context(), block)
				requirePasses(t, fw, "wt0", "nothing")
				fx.mgr.Retry(t.Context())
				requirePasses(t, fw, "wt0", "nothing")

				// The provider comes back, and then goes in good order.
				fx.mgr.Apply(t.Context(), uaBlock(withRules(netbird, ruleTo8)))
				requireUp(t, fx.mgr, uaID3)
				requirePasses(t, fw, "wt0", "10.42.0.8/32")
				fx.mgr.Apply(t.Context(), uaBlock())
				requirePasses(t, fw, "wt0", "anything")
			})
		}
	}

	other := withRules(vendorProvider(uaID2, "other", api.UserAccessKindNetbird, "join"), ruleTo8)
	t.Run("another provider takes the interface over", func(t *testing.T) {
		fx, fw := newEnforcedFixture(t, nil)
		fx.mgr.SyncSecretInventory(t.Context(), nil)
		fx.mgr.Apply(t.Context(), uaBlock(withRules(netbird, ruleTo7)))
		requirePasses(t, fw, "wt0", "10.42.0.7/32")
		fx.mgr.Apply(t.Context(), uaBlock(other))
		requireDown(t, fx.mgr, uaID2, UserAccessReasonAuthSecretNotListed)
		requirePasses(t, fw, "wt0", "nothing")
		fx.mgr.Retry(t.Context())
		requirePasses(t, fw, "wt0", "nothing")

		fx.clock.Add(5 * time.Second)
		fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
		requireUp(t, fx.mgr, uaID2)
		requirePasses(t, fw, "wt0", "10.42.0.8/32")
	})

	// A start that fails may have joined the network of its provider or left
	// the client in the one before, so the rules of neither open the interface.
	for name, blocks := range map[string][]api.UserAccessConfig{
		"in the same block": {uaBlock(other)},
		"in a later block":  {uaBlock(), uaBlock(other)},
	} {
		t.Run("another provider takes over a client that did not stop "+name, func(t *testing.T) {
			fx, fw := newEnforcedFixture(t, nil)
			var atStart []string
			fx.netbird.startHook = func() { atStart = append(atStart, fw.passes("wt0")) }
			fx.mgr.Apply(t.Context(), uaBlock(withRules(netbird, ruleTo7)))
			requireUp(t, fx.mgr, uaID3)

			fx.netbird.set(func(c *mockUserAccessClient) { c.startErr, c.stopErr = errBoom, errBoom })
			for _, block := range blocks {
				pullUserAccess(t, fx.mgr, block)
				requirePasses(t, fw, "wt0", "nothing")
				fx.mgr.Apply(t.Context(), block)
				requirePasses(t, fw, "wt0", "nothing")
			}
			fx.clock.Add(5 * time.Second)
			fx.mgr.Retry(t.Context())
			requireDown(t, fx.mgr, uaID2, UserAccessReasonJoinFailed)
			requirePasses(t, fw, "wt0", "nothing")

			// The first provider comes back, and its client starts at last.
			fx.netbird.set(func(c *mockUserAccessClient) { c.startErr, c.stopErr = nil, nil })
			fx.mgr.Apply(t.Context(), uaBlock(withRules(netbird, ruleTo7)))
			requireUp(t, fx.mgr, uaID3)
			requirePasses(t, fw, "wt0", "10.42.0.7/32")
			if want := []string{"10.42.0.7/32", "nothing", "nothing", "nothing"}; !slices.Equal(atStart, want) {
				t.Errorf("at each start wt0 let through %q, want %q", atStart, want)
			}
		})
	}

	// Nothing judged the client of a provider without rules. It keeps the name
	// of its interface, and, when it does not stop, the provider's users.
	for name, stopErr := range map[string]error{"stopped": nil, "did not stop": errBoom} {
		t.Run("another provider takes over a client without rules that "+name, func(t *testing.T) {
			fx, fw := newEnforcedFixture(t, nil)
			var atStart []string
			fx.netbird.iface = "wt1"
			fx.netbird.startHook = func() { atStart = append(atStart, fw.passes("wt1")) }
			fx.netbird.stopErr = stopErr
			fx.mgr.Apply(t.Context(), uaBlock(netbird))
			requireUp(t, fx.mgr, uaID3)
			fx.mgr.Apply(t.Context(), uaBlock(other))
			requireUp(t, fx.mgr, uaID2)
			requirePasses(t, fw, "wt1", "10.42.0.8/32")
			if want := []string{"anything", "nothing"}; !slices.Equal(atStart, want) {
				t.Errorf("at each start wt1 let through %q, want %q", atStart, want)
			}
		})
	}

	// NetBird's client runs when netbird status fails after netbird up.
	t.Run("another provider takes over after a start without rules that failed", func(t *testing.T) {
		fx, fw := newEnforcedFixture(t, nil)
		fx.netbird.startErr = errBoom
		fx.mgr.Apply(t.Context(), uaBlock(netbird))
		requireDown(t, fx.mgr, uaID3, UserAccessReasonJoinFailed)
		fx.mgr.Apply(t.Context(), uaBlock(other))
		requireDown(t, fx.mgr, uaID2, UserAccessReasonJoinFailed)
		requirePasses(t, fw, "wt0", "nothing")
	})

	// A second provider of the kind ahead of it makes an entry invalid. When
	// that entry leaves, the interface is the other provider's.
	t.Run("another provider of the kind stays", func(t *testing.T) {
		fx, fw := newEnforcedFixture(t, nil)
		fx.mgr.Apply(t.Context(), uaBlock(withRules(netbird, ruleTo7)))
		fx.mgr.Apply(t.Context(), uaBlock(other, withRules(netbird, ruleTo7)))
		requireUp(t, fx.mgr, uaID2)
		requireDown(t, fx.mgr, uaID3, UserAccessReasonInvalidProvider)
		requirePasses(t, fw, "wt0", "10.42.0.8/32")

		fw.taken = nil
		pullUserAccess(t, fx.mgr, uaBlock(other))
		fx.mgr.Apply(t.Context(), uaBlock(other))
		requireUp(t, fx.mgr, uaID2)
		requirePasses(t, fw, "wt0", "10.42.0.8/32")
		if len(fw.taken) != 0 {
			t.Errorf("sets taken = %q when the invalid entry left, want none", fw.taken)
		}
	})
}

// pullUserAccess hands a pull with block, and without a secrets block, to the
// pull handler.
func pullUserAccess(t *testing.T, mgr *UserAccessManager, block api.UserAccessConfig) {
	t.Helper()
	UserAccessPullHandler(mgr)(t.Context(), &api.NodeStateSnapshot{Bridge: &api.BridgeSnapshot{UserAccess: &block}})
}

// TestUserAccessPullHandler_RulesBeforeRetry checks what the pull handler does
// ahead of the Apply of the same cycle: the pulled rules judge what runs before
// a provider comes up, and no provider comes up as an earlier block had it.
func TestUserAccessPullHandler_RulesBeforeRetry(t *testing.T) {
	errBoom := errors.New("boom")
	field := func(rules ...api.UserAccessRule) api.UserAccessProvider { return withRules(fieldTeam, rules...) }
	// downAndDue applies block, in which field-team cannot bind its port, and
	// lets the port go and the time to the next attempt pass.
	downAndDue := func(t *testing.T, fx *uaFixture, block api.UserAccessConfig) {
		t.Helper()
		fx.access.createInterfaceErr = ErrListenPortInUse
		fx.mgr.Apply(t.Context(), block)
		requireDown(t, fx.mgr, uaID1, UserAccessReasonBindFailed)
		fx.access.createInterfaceErr = nil
		fx.clock.Add(5 * time.Second)
		fx.reset()
	}

	t.Run("a provider that was down does not come up under the block before", func(t *testing.T) {
		for name, before := range map[string]api.UserAccessProvider{
			"with other rules": field(ruleTo7, ruleTo8),
			"without rules":    fieldTeam,
		} {
			t.Run(name, func(t *testing.T) {
				fx, fw := newEnforcedFixture(t, nil)
				downAndDue(t, fx, uaBlock(before))
				pullUserAccess(t, fx.mgr, uaBlock(withRules(wgProvider(uaID1, "field-team", 51821, "10.99.0.0/24", alice), ruleTo7)))
				requireUp(t, fx.mgr, uaID1)
				if want := []string{uaIface1 + " 10.42.0.7/32"}; !slices.Equal(fw.taken, want) {
					t.Errorf("sets taken = %q, want %q", fw.taken, want)
				}
				if got := configuredPeers(fx.access); len(got) != 1 || !strings.Contains(got[0], alice.PublicKey) {
					t.Errorf("ConfigurePeer calls = %q, want alice, whom the pull lists, alone", got)
				}
			})
		}

		t.Run("a vendor client nothing judges", func(t *testing.T) {
			fx, _ := newEnforcedFixture(t, func(d *UserAccessDeps) { d.VendorTrafficOnInterface = false })
			fx.tailscale.startErr = errBoom
			fx.mgr.Apply(t.Context(), uaBlock(tailnet))
			requireDown(t, fx.mgr, uaID2, UserAccessReasonJoinFailed)
			fx.clock.Add(5 * time.Second)
			pullUserAccess(t, fx.mgr, uaBlock(withRules(tailnet)))
			requireNotApplied(t, fx.mgr, uaID2)
			if got := len(fx.tailscale.startCalls()); got != 1 {
				t.Errorf("client starts = %d, want the one without rules", got)
			}
		})
	})

	t.Run("a revocation reaches the backend before another provider joins", func(t *testing.T) {
		aliceAlone := func(slug string, port int, rule api.UserAccessRule) []api.UserAccessProvider {
			return []api.UserAccessProvider{withRules(wgProvider(uaID1, slug, port, "10.99.0.0/24", alice), rule), tailnet}
		}
		for name, tc := range map[string]struct {
			pulled []api.UserAccessProvider
			during string // what field-team lets through while tailnet joins, and for how many peers
		}{
			"a rule":                   {[]api.UserAccessProvider{field(ruleTo8), tailnet}, "10.42.0.8/32 for 2"},
			"every rule":               {[]api.UserAccessProvider{field(), tailnet}, "nothing for 2"},
			"a device":                 {aliceAlone("field-team", 51821, ruleTo7), "10.42.0.7/32 for 1"},
			"a rule under a new slug":  {aliceAlone("field", 51821, ruleTo8), "10.42.0.8/32 for 1"},
			"a rule with another port": {aliceAlone("field-team", 51900, ruleTo8), "nothing for 2"},
			"the provider":             {[]api.UserAccessProvider{tailnet}, "nothing for 2"},
		} {
			t.Run(name, func(t *testing.T) {
				fx, fw := newEnforcedFixture(t, nil)
				var during []string
				fx.tailscale.startErr = errBoom
				fx.tailscale.startHook = func() {
					during = append(during, fmt.Sprintf("%s for %d", fw.passes(uaIface1), providerInfo(t, fx.mgr, uaID1).Devices))
				}
				fx.mgr.Apply(t.Context(), uaBlock(field(ruleTo7), tailnet))
				requireUp(t, fx.mgr, uaID1)
				requireDown(t, fx.mgr, uaID2, UserAccessReasonJoinFailed)
				fx.clock.Add(5 * time.Second)

				pullUserAccess(t, fx.mgr, uaBlock(tc.pulled...))
				if want := []string{"10.42.0.7/32 for 2", tc.during}; !slices.Equal(during, want) {
					t.Errorf("at each join field-team let through %q, want %q", during, want)
				}
			})
		}

		for name, tc := range map[string]struct {
			before, pulled api.UserAccessProvider // beside tailnet; without an id none
			iface, first   string                 // first is what iface lets through under before
		}{
			"a vendor provider that is down": {
				before: withRules(vendorProvider(uaID3, "netbird", api.UserAccessKindNetbird, "other"), ruleTo7),
				iface:  "wt0",
				first:  "10.42.0.7/32",
			},
			"refused rules on an interface that stays": {
				before: field(ruleTo7),
				pulled: field(untranslatable),
				iface:  uaIface1,
				first:  "10.42.0.7/32",
			},
			"the first rules, with another port": {
				before: fieldTeam,
				pulled: withRules(wgProvider(uaID1, "field-team", 51900, "10.99.0.0/24", alice), ruleTo8),
				iface:  uaIface1,
				first:  "anything",
			},
			"the first rules, with another Secret": {
				before: vendorProvider(uaID3, "netbird", api.UserAccessKindNetbird, "join"),
				pulled: withRules(vendorProvider(uaID3, "netbird", api.UserAccessKindNetbird, "other"), ruleTo8),
				iface:  "wt0",
				first:  "anything",
			},
		} {
			t.Run(name, func(t *testing.T) {
				fx, fw := newEnforcedFixture(t, nil)
				var during []string
				fx.tailscale.startErr = errBoom
				fx.tailscale.startHook = func() { during = append(during, fw.passes(tc.iface)) }
				fx.mgr.Apply(t.Context(), uaBlock(tc.before, tailnet))
				fx.access.removeInterfaceErr = errBoom
				fx.clock.Add(5 * time.Second)

				pulled := uaBlock(tailnet)
				if tc.pulled.ID != "" {
					pulled = uaBlock(tc.pulled, tailnet)
				}
				pullUserAccess(t, fx.mgr, pulled)
				if want := []string{tc.first, "nothing"}; !slices.Equal(during, want) {
					t.Errorf("at each join %s let through %q, want %q", tc.iface, during, want)
				}
			})
		}

		t.Run("an interface that could not be closed before", func(t *testing.T) {
			fx, fw := newEnforcedFixture(t, nil)
			var during []string
			fx.tailscale.startErr = errBoom
			fx.tailscale.startHook = func() { during = append(during, fw.passes(uaIface1)) }
			fx.mgr.Apply(t.Context(), uaBlock(field(ruleTo7), tailnet))
			fx.access.removeInterfaceErr = errBoom
			fw.fail = func(policy.DeviceRuleset) error { return errBoom }
			fx.mgr.Apply(t.Context(), uaBlock(tailnet))
			requirePasses(t, fw, uaIface1, "10.42.0.7/32")

			fw.fail = nil
			fx.clock.Add(5 * time.Second)
			pullUserAccess(t, fx.mgr, uaBlock(tailnet))
			if want := []string{"10.42.0.7/32", "nothing"}; !slices.Equal(during, want) {
				t.Errorf("at each join %s let through %q, want %q", uaIface1, during, want)
			}
		})

		// An interface that cannot be closed goes, although the block of the
		// cycle is not applied yet.
		t.Run("a provider the pull rebuilds, whose interface cannot be closed", func(t *testing.T) {
			fx, fw := newEnforcedFixture(t, nil)
			var during []string
			fx.tailscale.startErr = errBoom
			fx.tailscale.startHook = func() { during = fx.calls() }
			fx.mgr.Apply(t.Context(), uaBlock(field(ruleTo7), tailnet))
			fx.clock.Add(5 * time.Second)
			fx.reset()
			fw.fail = func(policy.DeviceRuleset) error { return errBoom }
			pullUserAccess(t, fx.mgr, uaBlock(withRules(wgProvider(uaID1, "field-team", 51900, "10.99.0.0/24", alice), ruleTo7), tailnet))
			if want := []string{"access.RemoveInterface", "rewriter.RemoveMeshSourceRewrite"}; !slices.Equal(during, want) {
				t.Errorf("calls ahead of the join = %q, want %q", during, want)
			}
			requireNotApplied(t, fx.mgr, uaID1)
		})
	})

	t.Run("a provider the pull drops is not brought up", func(t *testing.T) {
		old := uaBlock(field(ruleTo7))
		off := old
		off.Enabled = false
		moved := uaBlock(withRules(wgProvider(uaID1, "field-team", 51900, "10.99.0.0/24", alice), ruleTo7))
		for name, pulled := range map[string]*api.UserAccessConfig{
			"another provider": {Enabled: true, Providers: []api.UserAccessProvider{withRules(wgProvider(uaID2, "ops", 51822, "10.98.0.0/24"))}},
			"user access off":  &off,
			"no block":         nil,
			"another port":     &moved,
		} {
			t.Run(name, func(t *testing.T) {
				fx, _ := newEnforcedFixture(t, nil)
				downAndDue(t, fx, old)
				var bridge *api.BridgeSnapshot
				var block api.UserAccessConfig
				if pulled != nil {
					bridge, block = &api.BridgeSnapshot{UserAccess: pulled}, *pulled
				}
				UserAccessPullHandler(fx.mgr)(t.Context(), &api.NodeStateSnapshot{Bridge: bridge})
				fx.requireNoCalls(t, "a pull that no longer lists the provider as it was")
				requireDown(t, fx.mgr, uaID1, UserAccessReasonBindFailed)

				fx.mgr.Apply(t.Context(), block)
				if pulled == &moved {
					if p := requireUp(t, fx.mgr, uaID1); p.ListenPort != 51900 {
						t.Errorf("provider = %+v, want the pulled port", p)
					}
				} else if got := providerIDs(fx.mgr); slices.Contains(got, uaID1) {
					t.Errorf("providers = %q after Apply, want none of field-team", got)
				}
			})
		}

		t.Run("until a pull lists it again", func(t *testing.T) {
			fx, _ := newEnforcedFixture(t, nil)
			downAndDue(t, fx, old)
			pullUserAccess(t, fx.mgr, uaBlock())
			fx.requireNoCalls(t, "a pull without the provider")
			pullUserAccess(t, fx.mgr, old)
			requireUp(t, fx.mgr, uaID1)
		})
	})

	// The reconciler runs no Apply for a pull that equals the last state all
	// handlers took, so rules an Apply since put in force go here.
	t.Run("rules that go back to an earlier block", func(t *testing.T) {
		fx, fw := newEnforcedFixture(t, nil)
		fx.mgr.Apply(t.Context(), uaBlock(field()))
		fx.mgr.Apply(t.Context(), uaBlock(field(ruleTo7), withRules(wgProvider(uaID2, "ops", 51822, "10.98.0.0/24"), ruleTo7)))
		pullUserAccess(t, fx.mgr, uaBlock(field()))
		requirePasses(t, fw, uaIface1, "nothing")
		requirePasses(t, fw, uaIface2, "nothing")
	})

	t.Run("repaired rules are tried at once", func(t *testing.T) {
		for want, repaired := range map[string][]api.UserAccessRule{"10.42.0.7/32": {ruleTo7}, "nothing": {}, "anything": nil} {
			t.Run(want+" passes", func(t *testing.T) {
				fx, fw := newEnforcedFixture(t, nil)
				down := uaBlock(field(untranslatable), withRules(tailnet, untranslatable))
				fx.mgr.Apply(t.Context(), down)
				fx.reset()
				pullUserAccess(t, fx.mgr, down)
				fx.requireNoCalls(t, "a pull with the same rules ahead of the next attempt")
				requireNotApplied(t, fx.mgr, uaID1)
				requireNotApplied(t, fx.mgr, uaID2)

				first, second := fieldTeam, tailnet
				first.Rules, second.Rules = repaired, repaired
				pullUserAccess(t, fx.mgr, uaBlock(first, second))
				requireUp(t, fx.mgr, uaID1)
				requireUp(t, fx.mgr, uaID2)
				requirePasses(t, fw, uaIface1, want)
				requirePasses(t, fw, "tailscale0", want)
			})
		}
	})

	t.Run("rules that cannot be put in force", func(t *testing.T) {
		fx, fw := newEnforcedFixture(t, nil)
		fx.mgr.Apply(t.Context(), uaBlock(field(ruleTo7)))
		fw.fail = func(policy.DeviceRuleset) error { return errBoom }
		fx.reset()
		pulled := uaBlock(field(ruleTo8))
		pullUserAccess(t, fx.mgr, pulled)
		requireNotApplied(t, fx.mgr, uaID1)
		if got := fx.calls(); !slices.Equal(got, []string{"access.RemoveInterface", "rewriter.RemoveMeshSourceRewrite"}) {
			t.Errorf("calls = %q, want the provider stopped", got)
		}

		// The Apply of the cycle makes no second attempt.
		fx.reset()
		fx.mgr.Apply(t.Context(), pulled)
		fx.requireNoCalls(t, "the Apply of the same cycle")
	})

	t.Run("a client that takes long to stop holds up no other provider's rules", func(t *testing.T) {
		var fw *deviceRulesFirewall
		var atStop []string
		fx, fw := newEnforcedFixture(t, func(d *UserAccessDeps) {
			hookTailscaleStop(d, func() { atStop = append(atStop, fw.passes(uaIface1)) })
		})
		fx.mgr.Apply(t.Context(), uaBlock(withRules(tailnet, ruleTo7), field(ruleTo7)))
		requireUp(t, fx.mgr, uaID2)
		pullUserAccess(t, fx.mgr, uaBlock(withRules(tailnet, untranslatable), field()))
		requireNotApplied(t, fx.mgr, uaID2)
		requireUp(t, fx.mgr, uaID1)
		if !slices.Equal(atStop, []string{"nothing"}) {
			t.Errorf("at each Stop %s let through %q, want one Stop with nothing", uaIface1, atStop)
		}
	})

	// Until its interface is gone, a wireguard provider whose rules were
	// refused forwards under the ones before.
	for name, block := range map[string]api.UserAccessConfig{
		"tailnet first":    uaBlock(withRules(tailnet, untranslatable), field(untranslatable)),
		"field-team first": uaBlock(field(untranslatable), withRules(tailnet, untranslatable)),
	} {
		for _, pulled := range []bool{true, false} {
			t.Run(fmt.Sprintf("a wireguard interface goes before a vendor client is stopped, %s, ahead of Apply %t", name, pulled), func(t *testing.T) {
				var fx *uaFixture
				var gone []bool
				fx, _ = newEnforcedFixture(t, func(d *UserAccessDeps) {
					hookTailscaleStop(d, func() { gone = append(gone, slices.Contains(fx.calls(), "access.RemoveInterface")) })
				})
				fx.mgr.Apply(t.Context(), uaBlock(withRules(tailnet, ruleTo7), field(ruleTo7)))
				requireUp(t, fx.mgr, uaID1)
				requireUp(t, fx.mgr, uaID2)
				if pulled {
					pullUserAccess(t, fx.mgr, block)
				} else {
					fx.mgr.Apply(t.Context(), block)
				}
				requireNotApplied(t, fx.mgr, uaID1)
				requireNotApplied(t, fx.mgr, uaID2)
				if !slices.Equal(gone, []bool{true}) {
					t.Errorf("at each Stop %s was gone: %v, want one Stop after it went", uaIface1, gone)
				}
			})
		}
	}
	t.Run("a wireguard interface goes before a client nothing judges is disconnected", func(t *testing.T) {
		var fx *uaFixture
		var gone []bool
		fx, _ = newEnforcedFixture(t, func(d *UserAccessDeps) {
			d.VendorTrafficOnInterface = false
			hookTailscaleStop(d, func() { gone = append(gone, slices.Contains(fx.calls(), "access.RemoveInterface")) })
		})
		fx.mgr.Apply(t.Context(), uaBlock(field(ruleTo7)))
		pullUserAccess(t, fx.mgr, uaBlock(withRules(tailnet, ruleTo7), field(untranslatable)))
		requireNotApplied(t, fx.mgr, uaID1)
		if !slices.Equal(gone, []bool{true}) {
			t.Errorf("at each disconnect %s was gone: %v, want one after it went", uaIface1, gone)
		}
	})

	t.Run("a client nothing judges", func(t *testing.T) {
		var fw *deviceRulesFirewall
		var atStop []string
		offLinux := func(d *UserAccessDeps) {
			d.VendorTrafficOnInterface = false
			hookTailscaleStop(d, func() { atStop = append(atStop, fw.passes(uaIface1)) })
		}

		t.Run("is stopped again after the rules of the others", func(t *testing.T) {
			var fx *uaFixture
			fx, fw = newEnforcedFixture(t, offLinux)
			atStop = nil
			fx.tailscale.stopErr = errBoom
			fx.mgr.Apply(t.Context(), uaBlock(tailnet, field(ruleTo7)))
			requireUp(t, fx.mgr, uaID2)
			pullUserAccess(t, fx.mgr, uaBlock(withRules(tailnet, ruleTo7), field(ruleTo7)))
			pullUserAccess(t, fx.mgr, uaBlock(withRules(tailnet, ruleTo8), field(ruleTo8)))
			requireNotApplied(t, fx.mgr, uaID2)
			if want := []string{"10.42.0.7/32", "10.42.0.8/32"}; !slices.Equal(atStop, want) {
				t.Errorf("at each Stop %s let through %q, want %q", uaIface1, atStop, want)
			}
		})

		t.Run("is stopped when its first rules come with another Secret", func(t *testing.T) {
			var fx *uaFixture
			fx, fw = newEnforcedFixture(t, offLinux)
			atStop = nil
			fx.mgr.Apply(t.Context(), uaBlock(tailnet))
			requireUp(t, fx.mgr, uaID2)
			pullUserAccess(t, fx.mgr, uaBlock(withRules(vendorProvider(uaID2, "tailnet", api.UserAccessKindTailscale, "other"), ruleTo7)))
			requireNotApplied(t, fx.mgr, uaID2)
			if len(atStop) != 1 || len(fw.taken) != 0 {
				t.Errorf("%d stops and the sets %q, want one stop and no set", len(atStop), fw.taken)
			}
		})
	})

	t.Run("a provider the pull rebuilds reads down until Apply", func(t *testing.T) {
		moved := uaBlock(withRules(wgProvider(uaID1, "field-team", 51900, "10.99.0.0/24", alice, bob), ruleTo8))
		for name, before := range map[string]api.UserAccessProvider{"with rules": field(ruleTo7), "without rules": fieldTeam} {
			t.Run(name, func(t *testing.T) {
				fx, fw := newEnforcedFixture(t, nil)
				fx.access.peerHandshakes = map[string]map[string]time.Time{uaIface1: {alice.PublicKey: relayStart}}
				fx.mgr.Apply(t.Context(), uaBlock(before))
				passed, up := fw.passes(uaIface1), fx.mgr.ProviderReports()
				if len(up) != 1 || up[0].Health != api.UserAccessHealthUp || up[0].PublicKey == "" || up[0].ConnectedDevices != 1 {
					t.Fatalf("reports = %+v, want the provider up with its key and one device", up)
				}

				pullUserAccess(t, fx.mgr, moved)
				requirePasses(t, fw, uaIface1, "nothing")
				down := []UserAccessProviderReport{{ProviderID: uaID1, Kind: api.UserAccessKindWireGuard, Health: api.UserAccessHealthDown, Reason: UserAccessReasonPolicyNotApplied}}
				if got := fx.mgr.ProviderReports(); !slices.Equal(got, down) {
					t.Errorf("reports = %+v, want %+v", got, down)
				}
				requireDown(t, fx.mgr, uaID1, UserAccessReasonPolicyNotApplied)
				if p := providerInfo(t, fx.mgr, uaID1); p.ConnectedDevices != 0 || p.Interface != uaIface1 || p.Devices != 2 {
					t.Errorf("status = %+v, want the interface and its devices, none of them connected", p)
				}

				// A pull that lists it as before serves it again.
				pullUserAccess(t, fx.mgr, uaBlock(before))
				requirePasses(t, fw, uaIface1, passed)
				if got := fx.mgr.ProviderReports(); !slices.Equal(got, up) {
					t.Errorf("reports = %+v, want %+v", got, up)
				}

				pullUserAccess(t, fx.mgr, moved)
				fx.mgr.Apply(t.Context(), moved)
				requireUp(t, fx.mgr, uaID1)
				requirePasses(t, fw, uaIface1, "10.42.0.8/32")
			})
		}

		t.Run("but not one without rules that the pull drops", func(t *testing.T) {
			fx, fw := newEnforcedFixture(t, nil)
			fx.mgr.Apply(t.Context(), uaBlock(fieldTeam))
			pullUserAccess(t, fx.mgr, uaBlock())
			requireUp(t, fx.mgr, uaID1)
			requirePasses(t, fw, uaIface1, "anything")
		})
	})

	// The interface and the client of the kind are another provider's, or
	// there is no client.
	for _, onInterface := range []bool{true, false} {
		t.Run(fmt.Sprintf("changed rules of providers that are not served, vendor traffic on its interface: %v", onInterface), func(t *testing.T) {
			fx, fw := newEnforcedFixture(t, func(d *UserAccessDeps) {
				d.VendorTrafficOnInterface = onInterface
				delete(d.Clients, api.UserAccessKindNetbird)
			})
			block := func(r api.UserAccessRule) api.UserAccessConfig {
				return uaBlock(tailnet, withRules(vendorProvider(uaID3, "second", api.UserAccessKindTailscale, "join"), r),
					withRules(vendorProvider(uaID1, "netbird", api.UserAccessKindNetbird, "join"), r))
			}
			fx.mgr.Apply(t.Context(), block(ruleTo7))
			pullUserAccess(t, fx.mgr, block(ruleTo8))
			fx.mgr.Apply(t.Context(), block(ruleTo8))
			requireUp(t, fx.mgr, uaID2)
			requireDown(t, fx.mgr, uaID3, UserAccessReasonInvalidProvider)
			requireDown(t, fx.mgr, uaID1, UserAccessReasonKindNotServed)
			if len(fw.taken) != 0 || fx.tailscale.stopCalls() != 0 {
				t.Errorf("sets taken = %q and %d stops, want none", fw.taken, fx.tailscale.stopCalls())
			}
		})
	}

	t.Run("nothing happens without DeviceRules", func(t *testing.T) {
		fx := newUAFixture(t, nil)
		ops := func(devices ...api.UserAccessDevice) api.UserAccessProvider {
			return withRules(wgProvider(uaID2, "ops", 51822, "10.98.0.0/24", devices...), ruleTo7)
		}
		eve := uaDevice("eve-laptop", 5, "10.98.0.2")
		fx.mgr.Apply(t.Context(), uaBlock(ops(eve)))
		downAndDue(t, fx, uaBlock(ops(eve), field(ruleTo7)))

		// The pull lists neither eve nor field-team. Both wait for Apply, as
		// on a bridge that knows no device rules.
		pullUserAccess(t, fx.mgr, uaBlock(ops()))
		if p := requireUp(t, fx.mgr, uaID2); p.Devices != 1 || len(fx.access.accessCallsFor("RemovePeer")) != 0 {
			t.Errorf("ops = %+v, want it with eve until Apply", p)
		}
		requireUp(t, fx.mgr, uaID1)
	})
}

// TestUserAccessManager_TakeRulesBringsNothingUp checks TakeRules without the
// Retry that follows it in the pull handler: it applies changed rules, and
// brings no provider up, joins no network and calls no Keep.
func TestUserAccessManager_TakeRulesBringsNothingUp(t *testing.T) {
	fx, rules := newRulesFixture(t, nil)
	block := func(r api.UserAccessRule) api.UserAccessConfig {
		return uaBlock(withRules(fieldTeam, r), withRules(tailnet, r))
	}
	fx.mgr.TakeRules(block(ruleTo7))
	if got := providerIDs(fx.mgr); len(got) != 0 {
		t.Fatalf("providers = %q ahead of the first Apply, want none", got)
	}

	fx.access.createInterfaceErr = ErrListenPortInUse
	fx.mgr.Apply(t.Context(), block(ruleTo7))
	requireDown(t, fx.mgr, uaID1, UserAccessReasonBindFailed)
	requireDown(t, fx.mgr, uaID2, UserAccessReasonAuthSecretNotListed)
	fx.access.createInterfaceErr = nil
	fx.secrets.set("join", 1, "join-key")
	fx.clock.Add(time.Hour)
	fx.reset()
	rules.reset()
	drain(fx.mgr.ReportChanged())

	fx.mgr.TakeRules(block(ruleTo8))
	fx.requireNoCalls(t, "TakeRules")
	if n := len(fx.secrets.fetches()) + len(fx.tailscale.startCalls()); n != 0 {
		t.Errorf("%d fetches and starts, want none", n)
	}
	if got := rules.applies(); len(got) != 1 || got[0].apply.Interface != "tailscale0" || !reflect.DeepEqual(got[0].apply.Rules, []api.UserAccessRule{ruleTo8}) {
		t.Errorf("Apply calls = %+v, want one for tailscale0 with the changed rule", got)
	}
	if got := rules.keeps(); len(got) != 0 {
		t.Errorf("Keep calls = %+v, want none", got)
	}
	requireDown(t, fx.mgr, uaID2, UserAccessReasonAuthSecretNotListed)
	select {
	case <-fx.mgr.ReportChanged():
	default:
		t.Error("TakeRules did not signal ReportChanged")
	}

	if err := fx.mgr.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	rules.reset()
	fx.mgr.TakeRules(block(ruleTo7))
	if got := rules.applies(); len(got) != 0 {
		t.Errorf("Apply calls = %+v of an inactive manager, want none", got)
	}
}

// Leave is a client's down command, as Stop is, so the double counts both.
func (c *mockUserAccessClient) Leave() error { return c.Stop() }

// vendorClients builds the client of each vendor kind, whose name is that of
// its CLI.
var vendorClients = map[string]func(CommandExecutor) UserAccessClient{
	api.UserAccessKindTailscale: func(e CommandExecutor) UserAccessClient {
		p := NewTailscaleProvider(e, discardLogger())
		p.ifaceByAddr = func(string) string { return tailscaleInterface }
		return p
	},
	api.UserAccessKindNetbird: func(e CommandExecutor) UserAccessClient {
		return NewNetbirdProvider(e, discardLogger())
	},
}

// newVendorRunner returns a runner under which the client of either kind joins
// with the key join-key.
func newVendorRunner() *mockCommandExecutor {
	runner, _ := newTailscaleRunner()
	maps.Copy(runner.runOutputs, newNetbirdRunner("join-key").runOutputs)
	return runner
}

// TestVendorClients_Leave checks that Leave disconnects a client this process
// did not connect, under a timeout, what it makes of an error, and that a
// client a failed Stop left connected does not count as running afterwards.
func TestVendorClients_Leave(t *testing.T) {
	errBoom := errors.New("boom")
	failed := map[string]string{
		api.UserAccessKindTailscale: "bridge: tailscale: tailscale down: ",
		api.UserAccessKindNetbird:   "bridge: netbird: down failed: ",
	}
	for kind, newClient := range vendorClients {
		down := commandKey(kind, "down")
		notFound := &exec.Error{Name: kind, Err: exec.ErrNotFound}
		for name, tc := range map[string]struct {
			downErr error
			want    string
		}{
			"the host runs":            {nil, ""},
			"that stays connected":     {errBoom, failed[kind] + "boom"},
			"that plexd does not find": {notFound, failed[kind] + notFound.Error()},
		} {
			t.Run(kind+" "+name, func(t *testing.T) {
				runner := newVendorRunner()
				runner.runErrors[down] = tc.downErr
				err := newClient(runner).Leave()
				if errText(err) != tc.want || tc.want != "" && !errors.Is(err, tc.downErr) {
					t.Errorf("Leave = %v, want %q", err, tc.want)
				}
				calls := runner.allCalls()
				if got, want := callLines(calls), [][]string{{"Run", kind, "down"}}; !reflect.DeepEqual(got, want) {
					t.Fatalf("commands = %q, want %q", got, want)
				}
				assertCallDeadline(t, calls[0], vendorLeaveTimeout-5*time.Second, vendorLeaveTimeout)
			})
		}

		t.Run(kind+" a failed Stop left connected", func(t *testing.T) {
			runner := newVendorRunner()
			client := newClient(runner)
			if err := client.Start(t.Context(), "join-key", testMeshCIDR); err != nil {
				t.Fatalf("Start: %v", err)
			}
			runner.runErrors[down] = errBoom
			for what, disconnect := range map[string]func() error{"Stop": client.Stop, "Leave": client.Leave} {
				if err := disconnect(); !errors.Is(err, errBoom) || !client.Status().Running {
					t.Fatalf("%s = %v, running %t, want boom and a client that counts as running", what, err, client.Status().Running)
				}
			}
			delete(runner.runErrors, down)
			if err := client.Leave(); err != nil {
				t.Errorf("Leave = %v", err)
			}
			if got := client.Status(); got != (ProviderStatus{}) {
				t.Errorf("Status = %+v after Leave, want the zero status", got)
			}
		})
	}
}

// waitingExecutor is a mockCommandExecutor whose up command, once started is
// set, closes it and runs until its context ends or release is closed.
type waitingExecutor struct {
	*mockCommandExecutor
	started, release chan struct{}
}

func (e *waitingExecutor) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := e.mockCommandExecutor.Run(ctx, name, args...)
	if args[0] != "up" || e.started == nil {
		return out, err
	}
	close(e.started)
	select {
	case <-ctx.Done():
	case <-e.release:
	}
	return nil, errors.New("signal: killed")
}

// TestUserAccessManager_DisconnectsAClientNothingJudges runs the real vendor
// clients over recorded commands. On a platform where nothing judges the
// traffic of a client's users, each attempt at a provider with rules
// disconnects the client, whoever connected it, and starts none.
func TestUserAccessManager_DisconnectsAClientNothingJudges(t *testing.T) {
	for kind, newClient := range vendorClients {
		plain := vendorProvider(uaID2, "vendor", kind, "join")
		down := []string{"Run", kind, "down"}
		fixture := func(t *testing.T, adjust func(*UserAccessDeps)) (*uaFixture, *mockCommandExecutor) {
			t.Helper()
			runner := newVendorRunner()
			fx, _ := newRulesFixture(t, func(d *UserAccessDeps) {
				d.VendorTrafficOnInterface = false
				d.Clients = map[string]UserAccessClient{kind: newClient(runner)}
				if adjust != nil {
					adjust(d)
				}
			})
			fx.secrets.set("join", 1, "join-key")
			return fx, runner
		}
		requireCommands := func(t *testing.T, runner *mockCommandExecutor, want ...[]string) {
			t.Helper()
			if got := callLines(runner.allCalls()); !slices.EqualFunc(got, want, slices.Equal[[]string]) {
				t.Errorf("commands = %q, want %q", got, want)
			}
		}

		t.Run(kind, func(t *testing.T) {
			fx, runner := fixture(t, nil)
			runner.runErrors[commandKey(kind, "down")] = errors.New("boom")
			fx.mgr.Apply(t.Context(), uaBlock(withRules(plain)))
			requireNotApplied(t, fx.mgr, uaID2)
			requireCommands(t, runner, down)
			if got := logLines(fx.logs, `msg="user access provider down"`, "reason=policy_not_applied",
				`client, so plexd disconnects it\nbridge: `+kind+`: `, `boom"`); got != 1 {
				t.Errorf("%d down lines with the cause and the failed command, want 1:\n%s", got, fx.logs.String())
			}

			// A client that stayed connected is disconnected again, and so is
			// one of the host that connected again since.
			delete(runner.runErrors, commandKey(kind, "down"))
			for i, delay := range []time.Duration{5 * time.Second, 10 * time.Second} {
				fx.mgr.Retry(t.Context())
				requireCommands(t, runner, slices.Repeat([][]string{down}, i+1)...)
				fx.clock.Add(delay)
				fx.mgr.Retry(t.Context())
				requireNotApplied(t, fx.mgr, uaID2)
				requireCommands(t, runner, slices.Repeat([][]string{down}, i+2)...)
			}
		})

		// The log names a down command that fails after one that worked, once
		// while it lasts.
		t.Run(kind+" that connects again and stays connected", func(t *testing.T) {
			fx, runner := fixture(t, nil)
			fx.mgr.Apply(t.Context(), uaBlock(withRules(plain)))
			runner.runErrors[commandKey(kind, "down")] = errors.New("boom")
			for range 3 {
				fx.clock.Add(time.Minute)
				fx.mgr.Retry(t.Context())
			}
			requireCommands(t, runner, slices.Repeat([][]string{down}, 4)...)
			for cause, want := range map[string]int{"": 2, `boom"`: 1} {
				if got := logLines(fx.logs, `msg="user access provider down"`, "reason=policy_not_applied", cause); got != want {
					t.Errorf("%d down lines with %q, want %d:\n%s", got, cause, want, fx.logs.String())
				}
			}
		})

		// The client of a provider that goes does not outlive it, while one the
		// host connected again after plexd disconnected it does.
		for end, leave := range map[string]func(*testing.T, *UserAccessManager){
			"the block drops it": func(t *testing.T, mgr *UserAccessManager) { mgr.Apply(t.Context(), uaBlock()) },
			"the block is disabled": func(t *testing.T, mgr *UserAccessManager) {
				mgr.Apply(t.Context(), api.UserAccessConfig{Providers: []api.UserAccessProvider{withRules(plain)}})
			},
			"plexd stops": func(t *testing.T, mgr *UserAccessManager) {
				if err := mgr.Teardown(); err != nil {
					t.Errorf("Teardown: %v", err)
				}
			},
		} {
			for _, rulesGo := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s left connected until %s, its rules gone: %t", kind, end, rulesGo), func(t *testing.T) {
					fx, runner := fixture(t, nil)
					fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
					fx.mgr.Apply(t.Context(), uaBlock(plain))
					requireUp(t, fx.mgr, uaID2)
					runner.runErrors[commandKey(kind, "down")] = errors.New("boom")
					fx.mgr.Apply(t.Context(), uaBlock(withRules(plain)))
					requireNotApplied(t, fx.mgr, uaID2)
					if rulesGo {
						fx.mgr.SyncSecretInventory(t.Context(), nil)
						fx.mgr.Apply(t.Context(), uaBlock(plain))
						requireDown(t, fx.mgr, uaID2, UserAccessReasonAuthSecretNotListed)
					}
					delete(runner.runErrors, commandKey(kind, "down"))
					n := len(runner.allCalls())
					leave(t, fx.mgr)
					if got := callLines(runner.allCalls()[n:]); !reflect.DeepEqual(got, [][]string{down}) {
						t.Errorf("commands = %q when %s, want %q", got, end, [][]string{down})
					}
				})
			}
			// On Linux no command runs: there the client's interface is judged,
			// once its provider carries rules.
			for _, onInterface := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s left connected by its join until %s, judged on its interface: %t", kind, end, onInterface), func(t *testing.T) {
					fx, runner := fixture(t, func(d *UserAccessDeps) { d.VendorTrafficOnInterface = onInterface })
					fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
					fx.routes.enableForwardingErr = errors.New("boom")
					runner.runErrors[commandKey(kind, "down")] = errors.New("boom")
					fx.mgr.Apply(t.Context(), uaBlock(plain))
					requireDown(t, fx.mgr, uaID2, UserAccessReasonSetupFailed)
					delete(runner.runErrors, commandKey(kind, "down"))
					n := len(runner.allCalls())
					leave(t, fx.mgr)
					var want [][]string
					if !onInterface {
						want = [][]string{down}
					}
					if got := callLines(runner.allCalls()[n:]); !slices.EqualFunc(got, want, slices.Equal[[]string]) {
						t.Errorf("commands = %q when %s, want %q", got, end, want)
					}
				})
			}
			t.Run(kind+" of the host until "+end, func(t *testing.T) {
				fx, runner := fixture(t, nil)
				fx.mgr.Apply(t.Context(), uaBlock(withRules(plain)))
				leave(t, fx.mgr)
				requireCommands(t, runner, down)
			})
		}

		t.Run(kind+" stays connected when a second provider of its kind goes", func(t *testing.T) {
			fx, runner := fixture(t, nil)
			fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
			fx.mgr.Apply(t.Context(), uaBlock(plain, vendorProvider(uaID3, "second", kind, "join")))
			requireUp(t, fx.mgr, uaID2)
			requireDown(t, fx.mgr, uaID3, UserAccessReasonInvalidProvider)
			n := len(runner.allCalls())
			fx.mgr.Apply(t.Context(), uaBlock(plain))
			requireUp(t, fx.mgr, uaID2)
			if got := callLines(runner.allCalls()[n:]); len(got) != 0 {
				t.Errorf("commands = %q, want none", got)
			}
		})

		// Teardown does not wait for a join to end by itself, and disconnects
		// what an earlier one connected all the same.
		t.Run(kind+" left connected until plexd stops in the next join", func(t *testing.T) {
			runner := &waitingExecutor{mockCommandExecutor: newVendorRunner(), release: make(chan struct{})}
			fx, _ := fixture(t, func(d *UserAccessDeps) { d.Clients[kind] = newClient(runner) })
			fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
			fx.mgr.Apply(t.Context(), uaBlock(plain))
			requireUp(t, fx.mgr, uaID2)
			runner.runErrors[commandKey(kind, "down")] = errors.New("boom")
			fx.mgr.Apply(t.Context(), uaBlock(withRules(plain)))
			requireNotApplied(t, fx.mgr, uaID2)
			delete(runner.runErrors, commandKey(kind, "down"))

			runner.started = make(chan struct{})
			joined, stopped := make(chan struct{}), make(chan error, 1)
			go func() {
				defer close(joined)
				fx.mgr.Apply(context.Background(), uaBlock(plain))
			}()
			<-runner.started
			n := len(runner.allCalls())
			go func() { stopped <- fx.mgr.Teardown() }()
			select {
			case err := <-stopped:
				if err != nil {
					t.Errorf("Teardown: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Error("Teardown waits for the join")
			}
			close(runner.release)
			<-joined
			if got := callLines(runner.allCalls()[n:]); !slices.EqualFunc(got, [][]string{down}, slices.Equal[[]string]) {
				t.Errorf("commands = %q when plexd stops, want %q", got, [][]string{down})
			}
		})

		// It runs the command once per client, also when the command fails.
		t.Run(kind+" that stays connected when plexd stops", func(t *testing.T) {
			fx, runner := fixture(t, nil)
			fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
			fx.mgr.Apply(t.Context(), uaBlock(plain))
			requireUp(t, fx.mgr, uaID2)
			errBoom := errors.New("boom")
			runner.runErrors[commandKey(kind, "down")] = errBoom
			n := len(runner.allCalls())
			if err := fx.mgr.Teardown(); !errors.Is(err, errBoom) {
				t.Errorf("Teardown = %v, want it to wrap %v", err, errBoom)
			}
			if got := callLines(runner.allCalls()[n:]); !slices.EqualFunc(got, [][]string{down}, slices.Equal[[]string]) {
				t.Errorf("commands = %q when plexd stops, want %q", got, [][]string{down})
			}
		})

		t.Run(kind+" plexd connected", func(t *testing.T) {
			fx, runner := fixture(t, nil)
			fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
			fx.mgr.Apply(t.Context(), uaBlock(plain))
			requireUp(t, fx.mgr, uaID2)
			joined := callLines(runner.allCalls())
			fx.mgr.Apply(t.Context(), uaBlock(withRules(plain)))
			requireNotApplied(t, fx.mgr, uaID2)
			requireCommands(t, runner, append(joined, down)...)
		})

		for name, tc := range map[string]struct {
			adjust func(*UserAccessDeps)
			entry  api.UserAccessProvider
			reason string
		}{
			"without rules":        {nil, plain, UserAccessReasonAuthSecretNotListed},
			"of an invalid entry":  {nil, withRules(vendorProvider(uaID2, "vendor", kind, "")), UserAccessReasonInvalidProvider},
			"without device rules": {func(d *UserAccessDeps) { d.DeviceRules = nil }, withRules(plain), UserAccessReasonAuthSecretNotListed},
			"on Linux":             {func(d *UserAccessDeps) { d.VendorTrafficOnInterface = true }, withRules(plain), UserAccessReasonAuthSecretNotListed},
			"on Linux under refused rules": {func(d *UserAccessDeps) {
				d.VendorTrafficOnInterface = true
				d.DeviceRules = &mockDeviceRules{applyErr: errors.New("boom")}
			}, withRules(plain), UserAccessReasonPolicyNotApplied},
		} {
			t.Run(kind+" left alone "+name, func(t *testing.T) {
				fx, runner := fixture(t, tc.adjust)
				fx.mgr.Apply(t.Context(), uaBlock(tc.entry))
				fx.clock.Add(5 * time.Second)
				fx.mgr.Retry(t.Context())
				requireDown(t, fx.mgr, uaID2, tc.reason)
				requireCommands(t, runner)
			})
		}
	}
}

// TestUserAccessManager_TeardownStopsAClientAheadOfTheCancel checks that the
// client of a provider that is up stops before the context its daemon runs
// under ends, because without the daemon it cannot disconnect.
func TestUserAccessManager_TeardownStopsAClientAheadOfTheCancel(t *testing.T) {
	var fx *uaFixture
	var atStop []error
	fx, _ = newRulesFixture(t, func(d *UserAccessDeps) {
		hookTailscaleStop(d, func() { atStop = append(atStop, fx.tailscale.startCalls()[0].ctx.Err()) })
	})
	fx.secrets.set("join", 1, "join-key")
	fx.mgr.SyncSecretInventory(t.Context(), inventoryOf("join", 1))
	fx.mgr.Apply(t.Context(), uaBlock(tailnet))
	requireUp(t, fx.mgr, uaID2)
	if err := fx.mgr.Teardown(); err != nil {
		t.Errorf("Teardown: %v", err)
	}
	if !slices.Equal(atStop, []error{nil}) {
		t.Errorf("the client's context at each of its stops: %v, want one stop, ahead of the cancel", atStop)
	}
}

// TestUserAccessManager_TakeRulesShutsAClientNoProviderJudges checks that a
// vendor client, which may run although plexd did not start it, is out of the
// mesh from the pull that first lists rules for it, and not only from the Apply
// that judges it, which the joins of other providers hold back.
func TestUserAccessManager_TakeRulesShutsAClientNoProviderJudges(t *testing.T) {
	for kind, newClient := range vendorClients {
		iface := map[string]string{api.UserAccessKindTailscale: "tailscale0", api.UserAccessKindNetbird: "wt0"}[kind]
		vendor := func(secret string, rules ...api.UserAccessRule) api.UserAccessProvider {
			return withRules(vendorProvider(uaID2, "vendor", kind, secret), rules...)
		}
		plain := vendorProvider(uaID2, "vendor", kind, "join")
		for name, tc := range map[string]struct {
			held   *api.UserAccessConfig // applied before the pull, when it is set
			pulled api.UserAccessProvider
			passes string // what iface lets through on Linux after the pull
			left   int    // the down commands the pull ran elsewhere
		}{
			"at the start":                                           {nil, vendor("join", ruleTo7), "nothing", 1},
			"of a provider that is new":                              {&api.UserAccessConfig{Enabled: true}, vendor("join", ruleTo7), "nothing", 1},
			"whose first rules come with another Secret":             {new(uaBlock(vendorProvider(uaID2, "vendor", kind, "lost"))), vendor("join", ruleTo7), "nothing", 1},
			"under the id of a wireguard provider":                   {new(uaBlock(withRules(wgProvider(uaID2, "vendor", 51822, "10.98.0.0/24"), ruleTo7))), vendor("join", ruleTo7), "nothing", 1},
			"another provider is up on without rules":                {new(uaBlock(vendorProvider(uaID3, "before", kind, "join"))), vendor("join", ruleTo7), "anything", 0},
			"without rules":                                          {nil, plain, "anything", 0},
			"of an entry that fails its checks":                      {nil, vendor("", ruleTo7), "anything", 0},
			"of a provider that stays, is down and gets other rules": {new(uaBlock(vendor("lost", ruleTo7))), vendor("lost", ruleTo8), "10.42.0.8/32", 1},
		} {
			for _, onInterface := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s %s, judged on its interface %t", kind, name, onInterface), func(t *testing.T) {
					runner := newVendorRunner()
					fx, fw := newEnforcedFixture(t, func(d *UserAccessDeps) {
						d.VendorTrafficOnInterface = onInterface
						d.Clients = map[string]UserAccessClient{kind: newClient(runner)}
					})
					if tc.held != nil {
						fx.mgr.Apply(t.Context(), *tc.held)
					}
					before := len(runner.allCalls())
					fx.mgr.TakeRules(uaBlock(tc.pulled))
					got := callLines(runner.allCalls()[before:])
					if want := slices.Repeat([][]string{{"Run", kind, "down"}}, tc.left); onInterface {
						requirePasses(t, fw, iface, tc.passes)
						if len(got) != 0 {
							t.Errorf("commands = %q, want none", got)
						}
					} else if !slices.EqualFunc(got, want, slices.Equal[[]string]) {
						t.Errorf("commands = %q, want %q", got, want)
					}
				})
			}
		}
	}
}

// TestUserAccessPullHandler_ABlockNoApplyFollowed checks a pull that brings back
// the state every reconcile handler applied last, after a cycle that changed
// the providers and in which another handler failed. The reconciler sees no
// drift then and calls no reconcile handler, so the providers that pull
// superseded would stay down: the next one applies the block.
func TestUserAccessPullHandler_ABlockNoApplyFollowed(t *testing.T) {
	first := withRules(wgProvider(uaID1, "field-team", 51821, "10.99.0.0/24", alice), ruleTo7)
	moved := first
	moved.ListenPort = 51900
	second := withRules(wgProvider(uaID2, "second", 51822, "10.98.0.0/24"), ruleTo7)

	for name, tc := range map[string]struct {
		last, failed api.UserAccessConfig // the block every handler applied, and that of the failed cycle
		waiting      []string             // the providers while no Apply followed the pull of last
	}{
		"a provider the failed cycle rebuilt": {uaBlock(first), uaBlock(moved), []string{"field-team on 51900 down"}},
		"a provider the failed cycle removed": {uaBlock(first, second), uaBlock(first), []string{"field-team on 51821 up"}},
		"a provider the failed cycle added":   {uaBlock(first), uaBlock(first, second), []string{"field-team on 51821 up", "second on 51822 down"}},
		"a block the failed cycle disabled":   {uaBlock(first), api.UserAccessConfig{}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			fx, _ := newEnforcedFixture(t, nil)
			requireProviders := func(want []string) {
				t.Helper()
				var got []string
				for _, p := range fx.mgr.UserAccessStatus().Providers {
					got = append(got, fmt.Sprintf("%s on %d %s", p.Slug, p.ListenPort, p.Health))
				}
				if !slices.Equal(got, want) {
					t.Errorf("providers = %q, want %q", got, want)
				}
			}
			requireServed := func(block api.UserAccessConfig) {
				t.Helper()
				var want []string
				for _, p := range block.Providers {
					want = append(want, fmt.Sprintf("%s on %d up", p.Slug, p.ListenPort))
				}
				requireProviders(want)
			}
			for _, block := range []api.UserAccessConfig{tc.last, tc.failed} {
				pullUserAccess(t, fx.mgr, block)
				fx.mgr.Apply(t.Context(), block)
				requireServed(block)
			}

			fx.reset()
			pullUserAccess(t, fx.mgr, tc.last)
			fx.requireNoCalls(t, "the first pull of the block, which an Apply may still follow")
			requireProviders(tc.waiting)
			pullUserAccess(t, fx.mgr, tc.last)
			requireServed(tc.last)

			fx.reset()
			for range 2 {
				pullUserAccess(t, fx.mgr, tc.last)
			}
			fx.requireNoCalls(t, "a pull of the block that is served")
		})
	}

	// The cycle applies what its own pull changed.
	t.Run("a block an Apply followed", func(t *testing.T) {
		fx, _ := newEnforcedFixture(t, nil)
		for _, block := range []api.UserAccessConfig{uaBlock(first), uaBlock(moved), uaBlock(first, second), uaBlock(second)} {
			pullUserAccess(t, fx.mgr, block)
			if got := fx.access.accessCallsFor("CreateInterface"); len(got) != 0 {
				t.Errorf("CreateInterface calls = %+v in the pull handler, want none", got)
			}
			fx.mgr.Apply(t.Context(), block)
			fx.reset()
		}
	})
}
