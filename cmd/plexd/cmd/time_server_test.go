package cmd

import (
	"net/netip"
	"runtime"
	"testing"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/policy"
)

// policyWithNTP is a policy that lets every machine reach UDP port 123 of every
// other, and nothing else.
func policyWithNTP() *api.PolicySnapshot {
	return &api.PolicySnapshot{
		RevisionID:  "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f3",
		Fingerprint: "bnRwLXBvbGljeS1maW5nZXJwcmludA==",
		Rules: []api.PolicyRule{{
			Protocol:        "udp",
			SourceCIDR:      "0.0.0.0/0",
			DestinationCIDR: "0.0.0.0/0",
			Ports:           &api.PortRange{From: 123, To: 123},
		}},
	}
}

// TestTimeServerReturnPath pins for which query the time server opens a way
// back, which it asks before each one, and that the way is a pinhole of the
// Enforcer.
func TestTimeServerReturnPath(t *testing.T) {
	const meshIface = "utun7"
	var (
		mesh   = netip.AddrPortFrom(wiredNodeMeshAddr, 40000)
		server = netip.AddrPortFrom(wiredBridgeMeshAddr, 123)
	)
	newEnforcer := func(enabled bool) (*policy.Enforcer, *recordingFirewallController) {
		fw := &recordingFirewallController{}
		return policy.NewEnforcer(policy.NewPolicyEngine(discardLogger()), fw, policy.Config{Enabled: &enabled}, discardLogger()), fw
	}
	install := func(t *testing.T, enforcer *policy.Enforcer, snapshot *api.PolicySnapshot) {
		t.Helper()
		if _, err := enforcer.ApplyFirewallRules(snapshot, meshIface); err != nil {
			t.Fatalf("ApplyFirewallRules: %v", err)
		}
	}

	for _, tt := range []struct {
		name string
		// enabled is policy.enabled.
		enabled bool
		// policy is the policy in force, nil for the default deny alone.
		policy *api.PolicySnapshot
		meshIP string
		local  netip.AddrPort
		want   bool
	}{
		{"a query the Policy admits", true, policyWithNTP(), "100.64.0.7", mesh, true},
		{"a Policy without UDP port 123", true, storedPolicy(), "100.64.0.7", mesh, false},
		{"the default deny alone", true, nil, "100.64.0.7", mesh, false},
		{"an enforcement that is off", false, policyWithNTP(), "100.64.0.7", mesh, false},
		{"a query from another address of the host", true, policyWithNTP(), "100.64.0.7", netip.MustParseAddrPort("192.168.1.7:40000"), false},
		{"no mesh address", true, policyWithNTP(), "", mesh, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			enforcer, _ := newEnforcer(tt.enabled)
			install(t, enforcer, tt.policy)
			path := newTimeServerReturnPath(enforcer, newOwnMeshIP(tt.meshIP), nil)
			if got := path.Needed(tt.local, server); got != tt.want {
				t.Errorf("Needed(%v, %v) = %t, want %t", tt.local, server, got, tt.want)
			}
		})
	}

	t.Run("the pinhole does not outlive the Policy", func(t *testing.T) {
		enforcer, fw := newEnforcer(true)
		path := newTimeServerReturnPath(enforcer, newOwnMeshIP("100.64.0.7"), func(local netip.AddrPort, remote netip.Addr) (func(), error) {
			return enforcer.OpenPinhole(policy.Pinhole{Interface: meshIface, Local: local, Remote: remote})
		})
		if path.Needed(mesh, server) {
			t.Error("Needed() = true before a ruleset is installed, want false")
		}
		install(t, enforcer, policyWithNTP())
		checkWiredPinhole(t, "return path", func(local netip.AddrPort, remote netip.Addr) (func(), error) {
			return path.Open(local, netip.AddrPortFrom(remote, 123))
		}, fw)

		closePath, err := path.Open(mesh, server)
		if err != nil {
			t.Fatalf("Open() error = %v", err)
		}
		defer closePath()
		if !path.Needed(mesh, server) {
			t.Error("Needed() = false with the pinhole open, want true while the Policy admits the query")
		}
		install(t, enforcer, nil)
		if path.Needed(mesh, server) {
			t.Error("Needed() = true with the pinhole open, want false once the Policy admits the query no more")
		}
	})

	t.Run("the mesh address moves", func(t *testing.T) {
		enforcer, _ := newEnforcer(true)
		install(t, enforcer, policyWithNTP())
		own := newOwnMeshIP("100.64.0.7")
		path := newTimeServerReturnPath(enforcer, own, nil)
		moved := netip.MustParseAddrPort("100.64.0.8:40000")
		own.Set(moved.Addr())
		if path.Needed(mesh, server) {
			t.Error("Needed() = true from the address the node left, want false")
		}
		if !path.Needed(moved, server) {
			t.Error("Needed() = false from the new mesh address, want true")
		}
	})

	t.Run("on macOS alone", func(t *testing.T) {
		if want := runtime.GOOS == "darwin"; timeServerNeedsReturnPath != want {
			t.Errorf("timeServerNeedsReturnPath = %t on %s, want %t", timeServerNeedsReturnPath, runtime.GOOS, want)
		}
	})
}
