package bridge

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"testing"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/hostfw"
)

func TestManager_Setup_Enabled(t *testing.T) {
	ctrl := &mockRouteController{}
	cfg := Config{
		Enabled:         true,
		AccessInterface: "eth1",
		AccessSubnets:   []string{"10.0.0.0/24", "192.168.1.0/24"},
		EnableNAT:       BoolPtr(true),
	}
	mgr := NewManager(ctrl, cfg, discardLogger())

	if err := mgr.Setup("wg0"); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	// Verify EnableForwarding called.
	fwdCalls := ctrl.callsFor("EnableForwarding")
	if len(fwdCalls) != 1 {
		t.Fatalf("expected 1 EnableForwarding call, got %d", len(fwdCalls))
	}
	if fwdCalls[0].Args[0] != "wg0" || fwdCalls[0].Args[1] != "eth1" {
		t.Errorf("EnableForwarding args = %v, want [wg0 eth1]", fwdCalls[0].Args)
	}

	// Verify AddRoute called for each subnet.
	routeCalls := ctrl.callsFor("AddRoute")
	if len(routeCalls) != 2 {
		t.Fatalf("expected 2 AddRoute calls, got %d", len(routeCalls))
	}
	if routeCalls[0].Args[0] != "10.0.0.0/24" {
		t.Errorf("AddRoute[0] subnet = %v, want 10.0.0.0/24", routeCalls[0].Args[0])
	}
	if routeCalls[1].Args[0] != "192.168.1.0/24" {
		t.Errorf("AddRoute[1] subnet = %v, want 192.168.1.0/24", routeCalls[1].Args[0])
	}

	// Verify AddNATMasquerade called.
	natCalls := ctrl.callsFor("AddNATMasquerade")
	if len(natCalls) != 1 {
		t.Fatalf("expected 1 AddNATMasquerade call, got %d", len(natCalls))
	}
	if natCalls[0].Args[0] != "eth1" {
		t.Errorf("AddNATMasquerade iface = %v, want eth1", natCalls[0].Args[0])
	}
}

func TestManager_Setup_Disabled(t *testing.T) {
	ctrl := &mockRouteController{}
	cfg := Config{
		Enabled: false,
	}
	mgr := NewManager(ctrl, cfg, discardLogger())

	if err := mgr.Setup("wg0"); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	// No calls should have been made.
	if len(ctrl.callsFor("EnableForwarding")) != 0 {
		t.Error("EnableForwarding should not be called when disabled")
	}
	if len(ctrl.callsFor("AddRoute")) != 0 {
		t.Error("AddRoute should not be called when disabled")
	}
	if len(ctrl.callsFor("AddNATMasquerade")) != 0 {
		t.Error("AddNATMasquerade should not be called when disabled")
	}
}

func TestManager_Setup_RollbackOnRouteFailure(t *testing.T) {
	ctrl := &mockRouteController{
		addRouteErrFor: map[string]error{
			"192.168.1.0/24": fmt.Errorf("injected error"),
		},
	}
	cfg := Config{
		Enabled:         true,
		AccessInterface: "eth1",
		AccessSubnets:   []string{"10.0.0.0/24", "192.168.1.0/24", "172.16.0.0/16"},
		EnableNAT:       BoolPtr(true),
	}
	mgr := NewManager(ctrl, cfg, discardLogger())

	err := mgr.Setup("wg0")
	if err == nil {
		t.Fatal("Setup should return error")
	}

	// Verify rollback: RemoveRoute called for the first subnet.
	removeCalls := ctrl.callsFor("RemoveRoute")
	if len(removeCalls) != 1 {
		t.Fatalf("expected 1 RemoveRoute rollback call, got %d", len(removeCalls))
	}
	if removeCalls[0].Args[0] != "10.0.0.0/24" {
		t.Errorf("rollback subnet = %v, want 10.0.0.0/24", removeCalls[0].Args[0])
	}

	// Verify DisableForwarding called (rollback).
	disableCalls := ctrl.callsFor("DisableForwarding")
	if len(disableCalls) != 1 {
		t.Fatalf("expected 1 DisableForwarding call, got %d", len(disableCalls))
	}

	// Bridge should NOT be active.
	if mgr.BridgeStatus() != nil {
		t.Error("BridgeStatus should be nil after failed setup")
	}
}

func TestManager_Setup_WithoutNAT(t *testing.T) {
	ctrl := &mockRouteController{}
	cfg := Config{
		Enabled:         true,
		AccessInterface: "eth1",
		AccessSubnets:   []string{"10.0.0.0/24"},
		EnableNAT:       BoolPtr(false),
	}
	mgr := NewManager(ctrl, cfg, discardLogger())

	if err := mgr.Setup("wg0"); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	// Verify AddNATMasquerade was NOT called.
	natCalls := ctrl.callsFor("AddNATMasquerade")
	if len(natCalls) != 0 {
		t.Errorf("expected 0 AddNATMasquerade calls, got %d", len(natCalls))
	}

	// Verify routes were still added.
	routeCalls := ctrl.callsFor("AddRoute")
	if len(routeCalls) != 1 {
		t.Fatalf("expected 1 AddRoute call, got %d", len(routeCalls))
	}
}

func TestManager_Setup_NATDefaultTrue(t *testing.T) {
	ctrl := &mockRouteController{}
	cfg := Config{
		Enabled:         true,
		AccessInterface: "eth1",
		AccessSubnets:   []string{"10.0.0.0/24"},
		// EnableNAT is nil — should default to true.
	}
	mgr := NewManager(ctrl, cfg, discardLogger())

	if err := mgr.Setup("wg0"); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	// Verify AddNATMasquerade WAS called (default behavior).
	natCalls := ctrl.callsFor("AddNATMasquerade")
	if len(natCalls) != 1 {
		t.Fatalf("expected 1 AddNATMasquerade call with nil EnableNAT, got %d", len(natCalls))
	}
}

func TestManager_Setup_RollbackOnNATFailure(t *testing.T) {
	ctrl := &mockRouteController{
		addNATMasqueradeErr: fmt.Errorf("injected NAT error"),
	}
	cfg := Config{
		Enabled:         true,
		AccessInterface: "eth1",
		AccessSubnets:   []string{"10.0.0.0/24", "192.168.1.0/24"},
		EnableNAT:       BoolPtr(true),
	}
	mgr := NewManager(ctrl, cfg, discardLogger())

	err := mgr.Setup("wg0")
	if err == nil {
		t.Fatal("Setup should return error on NAT failure")
	}

	// Verify routes were rolled back.
	removeCalls := ctrl.callsFor("RemoveRoute")
	if len(removeCalls) != 2 {
		t.Fatalf("expected 2 RemoveRoute rollback calls, got %d", len(removeCalls))
	}

	// Verify forwarding was disabled (rollback).
	disableCalls := ctrl.callsFor("DisableForwarding")
	if len(disableCalls) != 1 {
		t.Fatalf("expected 1 DisableForwarding call, got %d", len(disableCalls))
	}

	// Bridge should NOT be active.
	if mgr.BridgeStatus() != nil {
		t.Error("BridgeStatus should be nil after failed setup")
	}

	// activeRoutes should be empty.
	if len(mgr.activeRoutes) != 0 {
		t.Errorf("activeRoutes should be empty, got %d entries", len(mgr.activeRoutes))
	}

	// Subsequent Teardown should be safe (idempotent).
	ctrl.reset()
	if err := mgr.Teardown(); err != nil {
		t.Fatalf("Teardown after failed setup: %v", err)
	}
	// Teardown should be a no-op since active=false.
	if len(ctrl.callsFor("RemoveRoute")) != 0 {
		t.Error("Teardown should be no-op after failed setup")
	}
}

func TestManager_Teardown(t *testing.T) {
	ctrl := &mockRouteController{}
	cfg := Config{
		Enabled:         true,
		AccessInterface: "eth1",
		AccessSubnets:   []string{"10.0.0.0/24", "192.168.1.0/24"},
		EnableNAT:       BoolPtr(true),
	}
	mgr := NewManager(ctrl, cfg, discardLogger())

	if err := mgr.Setup("wg0"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	ctrl.reset()

	if err := mgr.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	// Verify RemoveRoute called for all subnets.
	removeCalls := ctrl.callsFor("RemoveRoute")
	if len(removeCalls) != 2 {
		t.Fatalf("expected 2 RemoveRoute calls, got %d", len(removeCalls))
	}

	// Verify RemoveNATMasquerade called.
	natCalls := ctrl.callsFor("RemoveNATMasquerade")
	if len(natCalls) != 1 {
		t.Fatalf("expected 1 RemoveNATMasquerade call, got %d", len(natCalls))
	}

	// Verify DisableForwarding called.
	disableCalls := ctrl.callsFor("DisableForwarding")
	if len(disableCalls) != 1 {
		t.Fatalf("expected 1 DisableForwarding call, got %d", len(disableCalls))
	}
}

// TestManager_ForwardPaths checks that Setup hands both directions of the
// access routes to the host firewall guard once forwarding is on, and that a
// Setup that rolls back and Teardown hand them back before forwarding goes
// off, so the guard holds nothing for a bridge that forwards nothing.
func TestManager_ForwardPaths(t *testing.T) {
	errBoom := errors.New("boom")
	access := []hostfw.Path{
		{Kind: api.ForwardingPathBridgeAccess, In: "wg0", Out: "eth1"},
		{Kind: api.ForwardingPathBridgeAccess, In: "eth1", Out: "wg0"},
	}
	tests := []struct {
		name     string
		ctrl     *mockRouteController
		nat      bool
		teardown bool
		wantErr  bool
		// wantRemoved is what the route controller was called with when the
		// paths were handed back, nil when they stay added.
		wantRemoved []string
	}{
		{
			name: "Setup adds both directions once forwarding is on",
			ctrl: &mockRouteController{},
		},
		{
			name:        "a failing route removes them",
			ctrl:        &mockRouteController{addRouteErrFor: map[string]error{"192.168.1.0/24": errBoom}},
			wantErr:     true,
			wantRemoved: []string{"EnableForwarding", "AddRoute", "AddRoute", "RemoveRoute"},
		},
		{
			name:        "a failing NAT masquerade removes them",
			ctrl:        &mockRouteController{addNATMasqueradeErr: errBoom},
			nat:         true,
			wantErr:     true,
			wantRemoved: []string{"EnableForwarding", "AddRoute", "AddRoute", "AddNATMasquerade", "RemoveRoute", "RemoveRoute"},
		},
		{
			name:        "Teardown removes them",
			ctrl:        &mockRouteController{},
			nat:         true,
			teardown:    true,
			wantRemoved: []string{"EnableForwarding", "AddRoute", "AddRoute", "AddNATMasquerade", "RemoveRoute", "RemoveRoute", "RemoveNATMasquerade"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr := NewManager(tt.ctrl, Config{
				Enabled:         true,
				AccessInterface: "eth1",
				AccessSubnets:   []string{"10.0.0.0/24", "192.168.1.0/24"},
				EnableNAT:       BoolPtr(tt.nat),
			}, discardLogger())
			paths := &recordingForwardPaths{snapshot: tt.ctrl.methods}
			mgr.SetForwardPaths(paths)

			if err := mgr.Setup("wg0"); (err != nil) != tt.wantErr {
				t.Fatalf("Setup() error = %v, want an error: %v", err, tt.wantErr)
			}
			if tt.teardown {
				if err := mgr.Teardown(); err != nil {
					t.Fatalf("Teardown() error = %v, want nil", err)
				}
			}

			if tt.wantRemoved == nil {
				requireForwardPathCalls(t, paths, forwardPathsCall{op: "Add", paths: access})
				if got := paths.held(); len(got) != 2 {
					t.Errorf("held paths = %+v, want both directions", got)
				}
			} else {
				requireForwardPathCalls(t, paths,
					forwardPathsCall{op: "Add", paths: access},
					forwardPathsCall{op: "Remove", paths: access})
				if got := paths.recorded()[1].before; !slices.Equal(got, tt.wantRemoved) {
					t.Errorf("route calls before the paths were removed = %q, want %q", got, tt.wantRemoved)
				}
				// Forwarding goes off right after the paths were handed back.
				if got, want := tt.ctrl.methods(), append(slices.Clone(tt.wantRemoved), "DisableForwarding"); !slices.Equal(got, want) {
					t.Errorf("route calls = %q, want %q", got, want)
				}
				if got := paths.held(); got != nil {
					t.Errorf("held paths = %+v, want none", got)
				}
			}
			if got := paths.recorded()[0].before; !slices.Equal(got, []string{"EnableForwarding"}) {
				t.Errorf("route calls before the paths were added = %q, want [EnableForwarding]", got)
			}
		})
	}

	// Without a guard, as off Linux, Setup, its rollback and Teardown run as
	// they did before there was one.
	t.Run("a nil ForwardPaths does nothing", func(t *testing.T) {
		for _, ctrl := range []*mockRouteController{
			{},
			{addRouteErrFor: map[string]error{"192.168.1.0/24": errBoom}},
		} {
			mgr := NewManager(ctrl, Config{
				Enabled:         true,
				AccessInterface: "eth1",
				AccessSubnets:   []string{"10.0.0.0/24", "192.168.1.0/24"},
				EnableNAT:       BoolPtr(false),
			}, discardLogger())
			mgr.SetForwardPaths(nil)
			setupErr := mgr.Setup("wg0")
			if err := mgr.Teardown(); err != nil {
				t.Errorf("Teardown() error = %v, want nil", err)
			}
			if got := ctrl.callsFor("DisableForwarding"); len(got) != 1 {
				t.Errorf("DisableForwarding calls = %d after Setup() = %v, want 1", len(got), setupErr)
			}
		}
	})
}

func TestManager_Teardown_Idempotent(t *testing.T) {
	ctrl := &mockRouteController{}
	cfg := Config{
		Enabled: false,
	}
	mgr := NewManager(ctrl, cfg, discardLogger())

	// Teardown when not active should return nil.
	if err := mgr.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	// No calls should have been made.
	if len(ctrl.callsFor("RemoveRoute")) != 0 {
		t.Error("RemoveRoute should not be called when not active")
	}
	if len(ctrl.callsFor("RemoveNATMasquerade")) != 0 {
		t.Error("RemoveNATMasquerade should not be called when not active")
	}
	if len(ctrl.callsFor("DisableForwarding")) != 0 {
		t.Error("DisableForwarding should not be called when not active")
	}
}

func TestManager_Teardown_PartialFailure(t *testing.T) {
	ctrl := &mockRouteController{}
	cfg := Config{
		Enabled:         true,
		AccessInterface: "eth1",
		AccessSubnets:   []string{"10.0.0.0/24", "192.168.1.0/24"},
		EnableNAT:       BoolPtr(true),
	}
	mgr := NewManager(ctrl, cfg, discardLogger())

	if err := mgr.Setup("wg0"); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	// Inject error for one subnet removal.
	ctrl.reset()
	ctrl.removeRouteErrFor = map[string]error{
		"10.0.0.0/24": fmt.Errorf("injected remove error"),
	}

	err := mgr.Teardown()
	if err == nil {
		t.Fatal("Teardown should return error on partial failure")
	}

	// Verify teardown continued despite the error: DisableForwarding should still be called.
	disableCalls := ctrl.callsFor("DisableForwarding")
	if len(disableCalls) != 1 {
		t.Fatalf("expected 1 DisableForwarding call, got %d", len(disableCalls))
	}

	// Bridge should be inactive after teardown.
	if mgr.BridgeStatus() != nil {
		t.Error("BridgeStatus should be nil after teardown")
	}
}

func TestManager_BridgeStatus_Active(t *testing.T) {
	ctrl := &mockRouteController{}
	cfg := Config{
		Enabled:         true,
		AccessInterface: "eth1",
		AccessSubnets:   []string{"10.0.0.0/24", "192.168.1.0/24"},
		EnableNAT:       BoolPtr(true),
	}
	mgr := NewManager(ctrl, cfg, discardLogger())

	if err := mgr.Setup("wg0"); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	info := mgr.BridgeStatus()
	if info == nil {
		t.Fatal("BridgeStatus should not be nil when active")
	}
	if !info.Enabled {
		t.Error("BridgeInfo.Enabled should be true")
	}
	if info.AccessInterface != "eth1" {
		t.Errorf("BridgeInfo.AccessInterface = %q, want %q", info.AccessInterface, "eth1")
	}
	if info.ActiveRoutes != 2 {
		t.Errorf("BridgeInfo.ActiveRoutes = %d, want 2", info.ActiveRoutes)
	}
}

func TestManager_BridgeStatus_Disabled(t *testing.T) {
	ctrl := &mockRouteController{}
	cfg := Config{
		Enabled: false,
	}
	mgr := NewManager(ctrl, cfg, discardLogger())

	if info := mgr.BridgeStatus(); info != nil {
		t.Errorf("BridgeStatus should be nil when not active, got %+v", info)
	}
}

// plexd up tears the manager down while the status report publisher samples it
// from a goroutine of its own. The race detector fails this test when the two
// share the manager's state without a lock.
func TestManager_BridgeStatus_DuringTeardown(t *testing.T) {
	cfg := Config{
		Enabled:         true,
		AccessInterface: "eth1",
		AccessSubnets:   []string{"10.0.0.0/24"},
	}
	mgr := NewManager(&mockRouteController{}, cfg, discardLogger())
	if err := mgr.Setup("wg0"); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for mgr.BridgeStatus() != nil {
			runtime.Gosched()
		}
	}()
	if err := mgr.Teardown(); err != nil {
		t.Errorf("Teardown: %v", err)
	}
	<-done
}

func TestManager_BridgeCapabilities(t *testing.T) {
	ctrl := &mockRouteController{}

	// Enabled case.
	cfg := Config{
		Enabled:         true,
		AccessInterface: "eth1",
		AccessSubnets:   []string{"10.0.0.0/24", "192.168.1.0/24"},
		EnableNAT:       BoolPtr(true),
	}
	mgr := NewManager(ctrl, cfg, discardLogger())

	caps := mgr.BridgeCapabilities()
	if caps == nil {
		t.Fatal("BridgeCapabilities should not be nil when enabled")
	}
	if caps["bridge"] != "true" {
		t.Errorf("caps[bridge] = %q, want %q", caps["bridge"], "true")
	}
	if caps["access_interface"] != "eth1" {
		t.Errorf("caps[access_interface] = %q, want %q", caps["access_interface"], "eth1")
	}
	if caps["access_subnet_0"] != "10.0.0.0/24" {
		t.Errorf("caps[access_subnet_0] = %q, want %q", caps["access_subnet_0"], "10.0.0.0/24")
	}
	if caps["access_subnet_1"] != "192.168.1.0/24" {
		t.Errorf("caps[access_subnet_1] = %q, want %q", caps["access_subnet_1"], "192.168.1.0/24")
	}

	// Disabled case.
	cfgDisabled := Config{Enabled: false}
	mgrDisabled := NewManager(ctrl, cfgDisabled, discardLogger())
	if caps := mgrDisabled.BridgeCapabilities(); caps != nil {
		t.Errorf("BridgeCapabilities should be nil when disabled, got %v", caps)
	}
}

func TestManager_NewManager_WithRelay(t *testing.T) {
	ctrl := &mockRouteController{}
	cfg := Config{
		Enabled:         true,
		AccessInterface: "eth1",
		AccessSubnets:   []string{"10.0.0.0/24"},
		RelayEnabled:    true,
	}
	mgr := NewManager(ctrl, cfg, discardLogger())

	if mgr.Relay() == nil {
		t.Fatal("Relay() should not be nil when RelayEnabled is true")
	}
}

func TestManager_EnableRelayKernelForwarding(t *testing.T) {
	ctrl := &mockRouteController{}
	cfg := Config{
		Enabled:         true,
		AccessInterface: "eth1",
		AccessSubnets:   []string{"10.0.0.0/24"},
		RelayEnabled:    true,
	}
	mgr := NewManager(ctrl, cfg, discardLogger())
	if err := mgr.Setup("plexd0"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	relay := mgr.Relay()
	if relay.newKernel != nil {
		t.Fatal("newKernel is set after Setup, want nil until EnableRelayKernelForwarding")
	}

	// Configure is not called, so nothing is loaded into the kernel.
	mgr.EnableRelayKernelForwarding()
	if relay.meshIface != "plexd0" {
		t.Errorf("meshIface = %q, want %q", relay.meshIface, "plexd0")
	}
	if wantKernel := runtime.GOOS == "linux"; (relay.newKernel != nil) != wantKernel {
		t.Errorf("newKernel set = %t on %s, want %t", relay.newKernel != nil, runtime.GOOS, wantKernel)
	}

	// Without local relay consent there is no relay to enable.
	cfg.RelayEnabled = false
	noRelay := NewManager(ctrl, cfg, discardLogger())
	if err := noRelay.Setup("plexd0"); err != nil {
		t.Fatalf("Setup without relay consent: %v", err)
	}
	noRelay.EnableRelayKernelForwarding()
	if noRelay.Relay() != nil {
		t.Error("Relay() is set after EnableRelayKernelForwarding without relay consent, want nil")
	}
}

func TestManager_NewManager_WithoutRelay(t *testing.T) {
	ctrl := &mockRouteController{}
	cfg := Config{
		Enabled:         true,
		AccessInterface: "eth1",
		AccessSubnets:   []string{"10.0.0.0/24"},
		RelayEnabled:    false,
	}
	mgr := NewManager(ctrl, cfg, discardLogger())

	if mgr.Relay() != nil {
		t.Fatal("Relay() should be nil when RelayEnabled is false")
	}
}

func TestManager_Teardown_WithRelay(t *testing.T) {
	ctrl := &mockRouteController{}
	cfg := Config{
		Enabled:         true,
		AccessInterface: "eth1",
		AccessSubnets:   []string{"10.0.0.0/24"},
		EnableNAT:       BoolPtr(false),
		RelayEnabled:    true,
	}
	mgr := NewManager(ctrl, cfg, discardLogger())

	if err := mgr.Setup("wg0"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	relay := mgr.Relay()
	relay.listen = loopbackRelayListen
	if err := relay.Configure(51821, nil); err != nil {
		t.Fatalf("Configure: %v", err)
	}

	if err := mgr.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	if relay.Running() {
		t.Error("relay still running after Teardown")
	}
	if mgr.BridgeStatus() != nil {
		t.Error("BridgeStatus should be nil after teardown")
	}
}

func TestManager_BridgeStatus_WithRelay(t *testing.T) {
	ctrl := &mockRouteController{}
	cfg := Config{
		Enabled:         true,
		AccessInterface: "eth1",
		AccessSubnets:   []string{"10.0.0.0/24"},
		EnableNAT:       BoolPtr(false),
		RelayEnabled:    true,
	}
	mgr := NewManager(ctrl, cfg, discardLogger())

	if err := mgr.Setup("wg0"); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	info := mgr.BridgeStatus()
	if info == nil {
		t.Fatal("BridgeStatus should not be nil when active")
	}
	if info.RelayEnabled {
		t.Error("BridgeInfo.RelayEnabled = true before the state pull configured the relay")
	}

	relay := mgr.Relay()
	relay.listen = loopbackRelayListen
	if err := relay.Configure(51821, nil); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	t.Cleanup(func() { _ = relay.Stop() })

	info = mgr.BridgeStatus()
	if !info.RelayEnabled {
		t.Error("BridgeInfo.RelayEnabled = false with the relay listening")
	}
	if info.ActiveRelaySessions != 0 {
		t.Errorf("BridgeInfo.ActiveRelaySessions = %d, want 0", info.ActiveRelaySessions)
	}
}

func TestManager_BridgeCapabilities_WithRelay(t *testing.T) {
	ctrl := &mockRouteController{}
	cfg := Config{
		Enabled:         true,
		AccessInterface: "eth1",
		AccessSubnets:   []string{"10.0.0.0/24"},
		RelayEnabled:    true,
	}
	mgr := NewManager(ctrl, cfg, discardLogger())

	caps := mgr.BridgeCapabilities()
	if caps == nil {
		t.Fatal("BridgeCapabilities should not be nil when enabled")
	}
	if caps["relay"] != "true" {
		t.Errorf("caps[relay] = %q, want %q", caps["relay"], "true")
	}
	if port, ok := caps["relay_listen_port"]; ok {
		t.Errorf("caps[relay_listen_port] = %q, want no such key: the port comes from the state pull", port)
	}
}

func TestManager_BridgeCapabilities_WithoutRelay(t *testing.T) {
	ctrl := &mockRouteController{}
	cfg := Config{
		Enabled:         true,
		AccessInterface: "eth1",
		AccessSubnets:   []string{"10.0.0.0/24"},
		RelayEnabled:    false,
	}
	mgr := NewManager(ctrl, cfg, discardLogger())

	caps := mgr.BridgeCapabilities()
	if caps == nil {
		t.Fatal("BridgeCapabilities should not be nil when enabled")
	}
	if caps["relay"] != "" {
		t.Errorf("caps[relay] = %q, want empty", caps["relay"])
	}
	if caps["relay_listen_port"] != "" {
		t.Errorf("caps[relay_listen_port] = %q, want empty", caps["relay_listen_port"])
	}
}

func TestManager_RelayStatusTracker(t *testing.T) {
	tests := []struct {
		relayEnabled bool
		want         RelayStatus
	}{
		{relayEnabled: true, want: RelayStatus{State: api.RelayStateRunning, ListenPort: 51821}},
		{relayEnabled: false, want: RelayStatus{State: api.RelayStateNotConsented}},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("RelayEnabled=%v", tt.relayEnabled), func(t *testing.T) {
			ctrl := &mockRouteController{}
			cfg := Config{
				Enabled:         true,
				AccessInterface: "eth1",
				AccessSubnets:   []string{"10.0.0.0/24"},
				EnableNAT:       BoolPtr(false),
				RelayEnabled:    tt.relayEnabled,
			}
			mgr := NewManager(ctrl, cfg, discardLogger())

			status := mgr.RelayStatusTracker()
			if status == nil {
				t.Fatal("RelayStatusTracker() = nil, want a tracker")
			}
			if mgr.RelayStatusTracker() != status {
				t.Error("RelayStatusTracker() returned another tracker on the second call")
			}

			if err := mgr.Setup("wg0"); err != nil {
				t.Fatalf("Setup: %v", err)
			}
			if relay := mgr.Relay(); relay != nil {
				relay.listen = loopbackRelayListen
				t.Cleanup(func() { _ = relay.Stop() })
			}
			h := RelayReconcileHandler(mgr.Relay(), status, discardLogger())
			if err := runHandler(t, h, relaySnapshot(&api.RelayConfig{Enabled: true, ListenPort: 51821})); err != nil {
				t.Fatalf("handler: %v", err)
			}
			before, ok := status.Get()
			if !ok || before.State != tt.want.State || before.ListenPort != tt.want.ListenPort {
				t.Fatalf("status = %+v (known %v), want state %s on port %d", before, ok, tt.want.State, tt.want.ListenPort)
			}
			takeSignal(status)

			if err := mgr.Teardown(); err != nil {
				t.Fatalf("Teardown: %v", err)
			}
			wantRelayStatus(t, status, before)
			if takeSignal(status) {
				t.Error("Teardown signalled a status change")
			}
		})
	}
}

func TestManager_UpdateRoutes(t *testing.T) {
	ctrl := &mockRouteController{}
	cfg := Config{
		Enabled:         true,
		AccessInterface: "eth1",
		AccessSubnets:   []string{"10.0.0.0/24", "192.168.1.0/24"},
		EnableNAT:       BoolPtr(true),
	}
	mgr := NewManager(ctrl, cfg, discardLogger())

	if err := mgr.Setup("wg0"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	ctrl.reset()

	// Update: keep 10.0.0.0/24, remove 192.168.1.0/24, add 172.16.0.0/16.
	newSubnets := []string{"10.0.0.0/24", "172.16.0.0/16"}
	if err := mgr.UpdateRoutes(newSubnets); err != nil {
		t.Fatalf("UpdateRoutes: %v", err)
	}

	// Verify stale route removed.
	removeCalls := ctrl.callsFor("RemoveRoute")
	if len(removeCalls) != 1 {
		t.Fatalf("expected 1 RemoveRoute call, got %d", len(removeCalls))
	}
	if removeCalls[0].Args[0] != "192.168.1.0/24" {
		t.Errorf("RemoveRoute subnet = %v, want 192.168.1.0/24", removeCalls[0].Args[0])
	}

	// Verify new route added.
	addCalls := ctrl.callsFor("AddRoute")
	if len(addCalls) != 1 {
		t.Fatalf("expected 1 AddRoute call, got %d", len(addCalls))
	}
	if addCalls[0].Args[0] != "172.16.0.0/16" {
		t.Errorf("AddRoute subnet = %v, want 172.16.0.0/16", addCalls[0].Args[0])
	}

	// Verify status reflects updated routes.
	info := mgr.BridgeStatus()
	if info == nil {
		t.Fatal("BridgeStatus should not be nil")
	}
	if info.ActiveRoutes != 2 {
		t.Errorf("ActiveRoutes = %d, want 2", info.ActiveRoutes)
	}
}
