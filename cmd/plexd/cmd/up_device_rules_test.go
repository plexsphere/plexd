package cmd

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/bridge"
	"github.com/plexsphere/plexd/internal/policy"
	"github.com/plexsphere/plexd/internal/wireguard"
)

const (
	// deviceRulesProvider is the JSON of a wireguard provider with one
	// device, as a pull and the stored state carry it, up to its rules
	// member: the caller adds one or none, and closes the object.
	deviceRulesProvider = `{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","slug":"field-team","kind":"wireguard",` +
		`"listen_port":51821,"address_pool":"10.98.0.0/24","max_devices":64,` +
		`"devices":[{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1","slug":"alice-laptop",` +
		`"public_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","address":"10.98.0.2"}]`
	// deviceRulesIface is the interface of that provider.
	deviceRulesIface = "wg-ua-a0a0a0e1"
	// deviceRulesMeshIface is what the operating system of a bridgeRig names
	// the mesh interface, which the config calls readdressTestInterface.
	deviceRulesMeshIface = "utuntest1"

	userAccessUpMsg = "user access provider up"
	// userAccessOptOut is the line of the bridge block that opts out.
	userAccessOptOut = "  user_access_enabled: false\n"

	// removeInterfacesCall and resetRewritesCall are the clean-up of a start
	// in the callLog of a bridgeRig.
	removeInterfacesCall = "RemoveInterfaces " + bridge.UserAccessInterfacePrefix
	resetRewritesCall    = "ResetMeshSourceRewrite"
)

// recordingDeviceFirewall is a device firewall that takes every rule set. It
// adds each call to order, with the interfaces the call names, and
// KeepDeviceRules returns keepErr. sink is where a backend reports the
// connections of the logged rules.
type recordingDeviceFirewall struct {
	order   *callLog
	keepErr error
	sink    policy.ConnSink

	mu      sync.Mutex
	applied []policy.DeviceRuleset
}

func (f *recordingDeviceFirewall) ApplyDeviceRules(rs policy.DeviceRuleset) error {
	f.order.add("ApplyDeviceRules " + rs.Interface)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied = append(f.applied, rs)
	return nil
}

func (f *recordingDeviceFirewall) KeepDeviceRules(ifaces []string) error {
	f.order.add(strings.Join(append([]string{"KeepDeviceRules"}, ifaces...), " "))
	return f.keepErr
}

func (f *recordingDeviceFirewall) rulesets() []policy.DeviceRuleset {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.applied)
}

// recordingBridgeKernel is a fakeBridgeKernel that records in order the
// clean-up of a start and the calls that bring up a wireguard provider, each
// with its interface. RemoveInterfaces returns removeErr.
type recordingBridgeKernel struct {
	fakeBridgeKernel
	order     *callLog
	removeErr error
}

func (k *recordingBridgeKernel) RemoveInterfaces(prefix string) error {
	k.order.add("RemoveInterfaces " + prefix)
	return k.removeErr
}

func (k *recordingBridgeKernel) ResetMeshSourceRewrite() error {
	k.order.add(resetRewritesCall)
	return nil
}

func (k *recordingBridgeKernel) CreateInterface(name string, _ []byte, _ int, _ string) error {
	k.order.add("CreateInterface " + name)
	return nil
}

// EnableForwarding leaves out the pair bridge mode itself switches on, the
// mesh interface and bridge.access_interface.
func (k *recordingBridgeKernel) EnableForwarding(_, iface string) error {
	if strings.HasPrefix(iface, bridge.UserAccessInterfacePrefix) {
		k.order.add("EnableForwarding " + iface)
	}
	return nil
}

func (k *recordingBridgeKernel) AddMeshSourceRewrite(iface, _ string) error {
	k.order.add("AddMeshSourceRewrite " + iface)
	return nil
}

func (k *recordingBridgeKernel) ConfigurePeer(iface, _ string, _ []string, _ string) error {
	k.order.add("ConfigurePeer " + iface)
	return nil
}

// osNamedWGController is a teardownRecordingWGController on an operating
// system that names the mesh interface itself, as macOS does.
type osNamedWGController struct{ *teardownRecordingWGController }

func (osNamedWGController) OSInterfaceName(string) (string, bool) { return deviceRulesMeshIface, true }

// bridgeRig is a bridge that serves user access and nothing else, over doubles
// that add their calls to one callLog: the WireGuard controller, the kernel the
// user access manager programs and the device firewall. Its log is recorded, and
// order also gets "shutting down", the line the shutdown begins with. A test
// that sets fw to nil before the start runs on a platform without a backend.
type bridgeRig struct {
	dataDir string
	order   *callLog
	ctrl    *teardownRecordingWGController
	kernel  *recordingBridgeKernel
	fw      *recordingDeviceFirewall
	logs    *recordingHandler
}

// newBridgeRig writes the config of a bridge, with yaml as further top-level
// blocks and bridgeYAML as further lines of the bridge block, and seeds its
// identity. No route, forwarding switch, interface or vendor client of the host
// is touched.
func newBridgeRig(t *testing.T, apiBase, yaml, bridgeYAML string) *bridgeRig {
	t.Helper()
	// Outside a cluster no PlexdHook list runs; an ambient
	// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	// The vendor clients are no seam. With an empty PATH a tailscale or netbird
	// provider in the pull finds none, and does not start and stop the host's.
	t.Setenv("PATH", t.TempDir())
	order := &callLog{}
	rig := &bridgeRig{
		order:  order,
		ctrl:   &teardownRecordingWGController{order: order},
		kernel: &recordingBridgeKernel{order: order},
		fw:     &recordingDeviceFirewall{order: order},
		logs:   useRecordingDaemonLog(t),
	}
	rig.logs.mirrorTo(order, "shutting down")
	useWGController(t, osNamedWGController{rig.ctrl})
	useFirewallController(t, &recordingFirewallController{})
	useRouteController(t, rig.kernel)
	useAreaForwardingFlag(t, nil)
	oldAccess, oldRewriter, oldFirewall := accessController, meshSourceRewriter, deviceFirewall
	t.Cleanup(func() { accessController, meshSourceRewriter, deviceFirewall = oldAccess, oldRewriter, oldFirewall })
	accessController = func(*slog.Logger, *wireguard.MeshRewriter) bridge.AccessController { return rig.kernel }
	meshSourceRewriter = func(bridge.RouteController, policy.FirewallController, *wireguard.MeshRewriter) bridge.MeshSourceRewriter {
		return rig.kernel
	}
	deviceFirewall = func(_ policy.FirewallController, _ *wireguard.MeshRewriter, sink policy.ConnSink) policy.DeviceFirewall {
		if rig.fw == nil {
			return nil
		}
		rig.fw.sink = sink
		return rig.fw
	}
	rig.dataDir = writeUpConfig(t, apiBase, yaml+
		"wireguard:\n  interface_name: "+readdressTestInterface+"\n  mtu: 1420\n"+
		"bridge:\n  enabled: true\n  access_interface: eth9\n  access_subnets: [\"192.0.2.0/24\"]\n"+
		"  ingress_enabled: false\n  desktop_relay_enabled: false\n  site_to_site_enabled: false\n"+bridgeYAML)
	mode = "bridge" // over the file's mode: node, as --mode sets it
	seedIdentity(t, rig.dataDir, upTestNodeID, upTestNSK)
	return rig
}

// The heartbeat declares user_access_policy when the node applies device rules:
// it is a bridge that serves user access, policy enforcement is on and the
// platform has a backend. The feature follows desktop_relay and precedes
// area_forwarding, and a bridge whose WireGuard setup failed declares it all
// the same, because every provider with rules is down there.
func TestRunUp_DeclaresUserAccessPolicy(t *testing.T) {
	withDesktop := `["mesh_readdress","area_routes","user_access_policy","area_forwarding"]`
	if desktopSessionsServed {
		withDesktop = `["mesh_readdress","area_routes","desktop_relay","user_access_policy","area_forwarding"]`
	}
	const without = `["mesh_readdress","area_routes","area_forwarding"]`
	for _, tc := range []struct {
		name       string
		yaml       func(*testing.T) string
		bridgeYAML string
		mode       string
		noBackend  bool
		wgFails    bool
		want       string
	}{
		{name: "a bridge that serves user access", yaml: storedStateYAML,
			want: `["mesh_readdress","area_routes","user_access_policy","area_forwarding"]`},
		// The tunnel block is left at its defaults, which serve desktop
		// sessions and bind no listener.
		{name: "desktop sessions allowed", want: withDesktop, yaml: func(t *testing.T) string {
			return "policy:\n  enabled: true\nnode_api:\n  socket_path: " + shortSocketPath(t) + "\n"
		}},
		{name: "WireGuard setup fails", yaml: storedStateYAML, wgFails: true, want: `["user_access_policy"]`},
		{name: "mode: node", yaml: storedStateYAML, mode: "node", want: without},
		{name: "opted out of user access", yaml: storedStateYAML, bridgeYAML: userAccessOptOut, want: without},
		{name: "policy.enabled: false", yaml: upDaemonYAML, want: without},
		{name: "a platform without a backend", yaml: storedStateYAML, noBackend: true, want: without},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Not under systemd, so a missing session helper socket is not
			// warned about.
			t.Setenv("INVOCATION_ID", "")
			cp, apiBase := newHeartbeatCapture(t)
			rig := newBridgeRig(t, apiBase, tc.yaml(t), tc.bridgeYAML)
			useAreaForwardingFlag(t, &recordingTransitFlag{})
			if tc.mode != "" {
				mode = tc.mode
			}
			if tc.noBackend {
				rig.fw = nil
			}
			if tc.wgFails {
				useWGController(t, setupRefusingReplacerWGController{})
			}
			shutdown := startRunUpDaemon(t)
			defer shutdown()

			body := cp.firstHeartbeat(t)
			var keys map[string]json.RawMessage
			if err := json.Unmarshal(body, &keys); err != nil {
				t.Fatalf("decode heartbeat: %v (body: %s)", err, body)
			}
			if got := string(keys["features"]); got != tc.want {
				t.Errorf("features = %s, want %s", got, tc.want)
			}
		})
	}
}

// A bridge that applies no device rules, because it opts out of user access or
// runs with policy.enabled: false, removes the rule sets an earlier run left
// once at start. It does so after the clean-up, and not when the clean-up
// failed: an interface it left may still forward, and its rules are what
// judges it. On a bridge that opts out neither failure stops the start; one
// that serves user access does not start after a failed clean-up. A bridge
// without policy enforcement says that it forwards device traffic unfiltered. A
// node that is no bridge removes nothing.
func TestRunUp_RemovesDeviceRulesAtStart(t *testing.T) {
	const (
		cleanUpMsg    = "bridge: user access: clean up failed"
		removeMsg     = "bridge: user access: remove device rules failed"
		unfilteredMsg = "user access: policy enforcement is off, device traffic is forwarded unfiltered"
	)
	errKeep, errCleanUp := errors.New("netlink: keep refused"), errors.New("netlink: removal refused")
	for _, tc := range []struct {
		name               string
		yaml               func(*testing.T) string
		bridgeYAML         string
		mode               string
		noBackend          bool
		keepErr, removeErr error
		calls              []string // of the whole run
		errMsg             string   // the Error line that carries keepErr or removeErr
		unfiltered         int
	}{
		{name: "opted out of user access", yaml: storedStateYAML, bridgeYAML: userAccessOptOut,
			calls: []string{removeInterfacesCall, resetRewritesCall, "KeepDeviceRules", "shutting down", "DeleteInterface"}},
		{name: "opted out, the removal fails", yaml: storedStateYAML, bridgeYAML: userAccessOptOut, keepErr: errKeep,
			calls: []string{removeInterfacesCall, resetRewritesCall, "KeepDeviceRules", "shutting down", "DeleteInterface"}, errMsg: removeMsg},
		{name: "opted out, the clean-up fails", yaml: storedStateYAML, bridgeYAML: userAccessOptOut, removeErr: errCleanUp,
			calls: []string{removeInterfacesCall, resetRewritesCall, "shutting down", "DeleteInterface"}, errMsg: cleanUpMsg},
		{name: "policy.enabled: false", yaml: upDaemonYAML,
			calls: []string{removeInterfacesCall, resetRewritesCall, "KeepDeviceRules", "shutting down", "DeleteInterface"}, unfiltered: 1},
		{name: "policy.enabled: false, the removal fails", yaml: upDaemonYAML, keepErr: errKeep,
			calls: []string{removeInterfacesCall, resetRewritesCall, "KeepDeviceRules", "shutting down", "DeleteInterface"}, errMsg: removeMsg, unfiltered: 1},
		{name: "opted out with policy.enabled: false", yaml: upDaemonYAML, bridgeYAML: userAccessOptOut,
			calls: []string{removeInterfacesCall, resetRewritesCall, "KeepDeviceRules", "shutting down", "DeleteInterface"}},
		{name: "opted out on a platform without a backend", yaml: storedStateYAML, bridgeYAML: userAccessOptOut, noBackend: true,
			calls: []string{removeInterfacesCall, resetRewritesCall, "shutting down", "DeleteInterface"}},
		{name: "mode: node", yaml: upDaemonYAML, mode: "node",
			calls: []string{"shutting down", "DeleteInterface"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp, apiBase := newHeartbeatCapture(t)
			rig := newBridgeRig(t, apiBase, tc.yaml(t), tc.bridgeYAML)
			rig.fw.keepErr, rig.kernel.removeErr = tc.keepErr, tc.removeErr
			if tc.mode != "" {
				mode = tc.mode
			}
			if tc.noBackend {
				rig.fw = nil
			}
			shutdown := startRunUpDaemon(t)
			// The heartbeat shows that the start went on.
			cp.firstHeartbeat(t)
			shutdown()

			if got := rig.order.snapshot(); !slices.Equal(got, tc.calls) {
				t.Errorf("calls = %q, want %q", got, tc.calls)
			}
			for _, msg := range []string{cleanUpMsg, removeMsg} {
				want := 0
				if msg == tc.errMsg {
					want = 1
				}
				if got := rig.logs.count(slog.LevelError, msg); got != want {
					t.Errorf("%q logged %d times at Error, want %d", msg, got, want)
				}
			}
			if cause := errors.Join(tc.keepErr, tc.removeErr); cause != nil {
				if got := rig.logs.attrsOf(slog.LevelError, tc.errMsg)["error"]; got != cause.Error() {
					t.Errorf("%q carries error = %q, want %q", tc.errMsg, got, cause)
				}
			}
			if got := rig.logs.count(slog.LevelInfo, unfilteredMsg); got != tc.unfiltered {
				t.Errorf("%q logged %d times, want %d", unfilteredMsg, got, tc.unfiltered)
			}
		})
	}
}

// With policy.enabled: false a failed clean-up ends the start, and the rule sets
// an earlier run left stay.
func TestRunUp_KeepsDeviceRulesAfterAFailedCleanUp(t *testing.T) {
	_, apiBase := newHeartbeatCapture(t)
	rig := newBridgeRig(t, apiBase, upDaemonYAML(t), "")
	rig.kernel.removeErr = errors.New("netlink: removal refused")

	if err := runUp(upCmd, nil); !errors.Is(err, rig.kernel.removeErr) {
		t.Errorf("runUp() = %v, want %v", err, rig.kernel.removeErr)
	}
	if got, want := rig.order.snapshot(), []string{removeInterfacesCall, resetRewritesCall}; !slices.Equal(got, want) {
		t.Errorf("calls = %q, want %q", got, want)
	}
}

// With policy enforcement on, the rules a pull carries reach the backend, and a
// connection the backend reports for a logged one is written to plexd's log:
// the backend has the sink that knows the rule's tag. With
// policy.enabled: false the same provider comes up and no rule set reaches the
// backend.
func TestRunUp_AppliesDeviceRulesUnderPolicyEnforcement(t *testing.T) {
	for _, tc := range []struct {
		name string
		yaml func(*testing.T) string
		sets int
	}{
		{"policy.enabled: true", storedStateYAML, 1},
		{"policy.enabled: false", upDaemonYAML, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, apiBase := newHeartbeatCaptureServing(t, `{"bridge":{"user_access":{"enabled":true,"providers":[`+deviceRulesProvider+
				`,"rules":[{"protocol":"tcp","destination_cidr":"100.64.0.9/32","ports":{"from":443,"to":443},"log":true}]}]}}}`)
			rig := newBridgeRig(t, apiBase, tc.yaml(t), "")
			shutdown := startRunUpDaemon(t)
			defer shutdown()

			waitUntil(t, "the provider to come up", func() bool {
				return rig.logs.count(slog.LevelInfo, userAccessUpMsg) == 1
			})
			sets := rig.fw.rulesets()
			if len(sets) != tc.sets {
				t.Fatalf("rule sets applied = %+v, want %d", sets, tc.sets)
			}
			for _, set := range sets {
				if len(set.Rules) != 1 {
					t.Fatalf("the rule set holds %d rules, want the logged one", len(set.Rules))
				}
				rig.fw.sink.Event(policy.ConnEvent{
					Tag: set.Rules[0].LogTag, Dir: policy.ConnForward, Protocol: 6,
					Src: netip.MustParseAddr("10.98.0.2"), SrcPort: 40000,
					Dst: netip.MustParseAddr("100.64.0.9"), DstPort: 443,
				})
			}
			if got := rig.logs.count(slog.LevelInfo, "device rule allowed connection"); got != tc.sets {
				t.Errorf("%d connections of a logged device rule were logged, want %d", got, tc.sets)
			}
		})
	}
}

// A tailscale or netbird provider with rules is judged on the interface of its
// client where the traffic of the client's users arrives there, which is Linux.
// On macOS and Windows no rule set is applied and the provider stays down. The
// inventory lists no Secret for it, so no client is started either way.
func TestRunUp_JudgesVendorProvidersOnLinuxAlone(t *testing.T) {
	const downMsg = "user access provider down"
	for kind, iface := range map[string]string{
		api.UserAccessKindTailscale: "tailscale0",
		api.UserAccessKindNetbird:   "wt0",
	} {
		t.Run(kind, func(t *testing.T) {
			_, apiBase := newHeartbeatCaptureServing(t, `{"bridge":{"user_access":{"enabled":true,"providers":[{`+
				`"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2","slug":"tailnet","kind":"`+kind+`","auth_secret_name":"ts-join","rules":[]}]}}}`)
			rig := newBridgeRig(t, apiBase, storedStateYAML(t), "")
			shutdown := startRunUpDaemon(t)
			defer shutdown()

			waitUntil(t, "the provider to be refused", func() bool {
				return rig.logs.count(slog.LevelWarn, downMsg) == 1
			})
			wantReason, wantIfaces := bridge.UserAccessReasonPolicyNotApplied, []string(nil)
			if runtime.GOOS == "linux" {
				wantReason, wantIfaces = bridge.UserAccessReasonAuthSecretNotListed, []string{iface}
			}
			if got := rig.logs.attrsOf(slog.LevelWarn, downMsg)["reason"]; got != wantReason {
				t.Errorf("the provider is down for %q, want %q", got, wantReason)
			}
			var ifaces []string
			for _, set := range rig.fw.rulesets() {
				ifaces = append(ifaces, set.Interface)
			}
			if !slices.Equal(ifaces, wantIfaces) {
				t.Errorf("rule sets on %q, want %q", ifaces, wantIfaces)
			}
		})
	}
}

// At shutdown the device rules go after the mesh interface, because until then
// a device may still send into the mesh, and they stay when the interface
// could not be deleted. No failure keeps runUp from returning nil. The pulls
// carry no user access block, so nothing calls KeepDeviceRules before the
// shutdown does.
func TestRunUp_RemovesDeviceRulesAfterTheMeshInterface(t *testing.T) {
	for _, tc := range []struct {
		name               string
		deleteErr, keepErr error
		calls              []string
		errMsg             string
	}{
		{name: "the interface is gone",
			calls: []string{removeInterfacesCall, resetRewritesCall, "shutting down", "DeleteInterface", "KeepDeviceRules"}},
		{name: "the interface stays", deleteErr: errors.New("netlink: device or resource busy"),
			calls:  []string{removeInterfacesCall, resetRewritesCall, "shutting down", "DeleteInterface"},
			errMsg: "wireguard teardown error"},
		{name: "the rule sets stay", keepErr: errors.New("netlink: keep refused"),
			calls:  []string{removeInterfacesCall, resetRewritesCall, "shutting down", "DeleteInterface", "KeepDeviceRules"},
			errMsg: "device rules teardown error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp, apiBase := newHeartbeatCapture(t)
			rig := newBridgeRig(t, apiBase, storedStateYAML(t), "")
			rig.ctrl.err, rig.fw.keepErr = tc.deleteErr, tc.keepErr
			shutdown := startRunUpDaemon(t)
			cp.firstHeartbeat(t)
			shutdown()

			if got := rig.order.snapshot(); !slices.Equal(got, tc.calls) {
				t.Errorf("calls = %q, want %q", got, tc.calls)
			}
			for _, msg := range []string{"wireguard teardown error", "device rules teardown error"} {
				want := 0
				if msg == tc.errMsg {
					want = 1
				}
				if got := rig.logs.count(slog.LevelError, msg); got != want {
					t.Errorf("%q logged %d times at Error, want %d", msg, got, want)
				}
			}
		})
	}
}
