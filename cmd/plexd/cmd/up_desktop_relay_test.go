package cmd

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/bridge"
	"github.com/plexsphere/plexd/internal/policy"
	"github.com/plexsphere/plexd/internal/tunnel"
	"github.com/plexsphere/plexd/internal/wireguard"
)

// The start lines of a bridge that opts out of public ingress, pinned
// verbatim: operators and the systemd suite match them.
const (
	publicIngressOptedOutMsg      = "public ingress: opted out by bridge.ingress_enabled, no public listener is opened"
	publicIngressOptedOutRelayMsg = "public ingress: opted out by bridge.ingress_enabled, no ingress rule is served, the desktop relay may open its TLS port"
)

// A bridge that opts out of public ingress says so in one Info line at
// start. With the desktop relay off as well, no public listener opens, as
// before the relay. With the relay on, the line says that no ingress rule is
// served but that the relay may open its TLS port, and names the port. A
// bridge that serves public ingress says nothing here, whatever the relay's
// switch says.
func TestLogPublicIngressOptOut(t *testing.T) {
	off, on := false, true
	tests := []struct {
		name         string
		cfg          bridge.Config
		want         string
		wantTLSPort  string
		wantNoTLSKey bool
	}{
		{
			name: "ingress and the relay on",
			cfg:  bridge.Config{DesktopRelayTLSPort: 443},
		},
		{
			name: "ingress on, the relay off",
			cfg:  bridge.Config{IngressEnabled: &on, DesktopRelayEnabled: &off, DesktopRelayTLSPort: 443},
		},
		{
			name:         "ingress and the relay off",
			cfg:          bridge.Config{IngressEnabled: &off, DesktopRelayEnabled: &off, DesktopRelayTLSPort: 443},
			want:         publicIngressOptedOutMsg,
			wantNoTLSKey: true,
		},
		{
			name:        "ingress off, the relay unset",
			cfg:         bridge.Config{IngressEnabled: &off, DesktopRelayTLSPort: 443},
			want:        publicIngressOptedOutRelayMsg,
			wantTLSPort: "443",
		},
		{
			name:        "ingress off, the relay on another TLS port",
			cfg:         bridge.Config{IngressEnabled: &off, DesktopRelayEnabled: &on, DesktopRelayTLSPort: 8443},
			want:        publicIngressOptedOutRelayMsg,
			wantTLSPort: "8443",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := newRecordingHandler()
			logPublicIngressOptOut(slog.New(logs), tt.cfg)

			if tt.want == "" {
				if n := len(logs.messagesContaining("")); n != 0 {
					t.Fatalf("logged %d lines, want none: %q", n, logs.messagesContaining(""))
				}
				return
			}
			if n := logs.countAt(slog.LevelInfo); n != 1 {
				t.Fatalf("logged %d Info lines, want 1: %q", n, logs.messagesContaining(""))
			}
			if n := logs.count(slog.LevelInfo, tt.want); n != 1 {
				t.Fatalf("Info %q logged %d times, want 1; got %q", tt.want, n, logs.messagesContaining(""))
			}
			attrs := logs.attrsOf(slog.LevelInfo, tt.want)
			if attrs["component"] != "bridge" {
				t.Errorf("component = %q, want bridge", attrs["component"])
			}
			port, ok := attrs["tls_port"]
			switch {
			case tt.wantNoTLSKey && ok:
				t.Errorf("tls_port = %q, want no tls_port key", port)
			case !tt.wantNoTLSKey && port != tt.wantTLSPort:
				t.Errorf("tls_port = %q, want %s", port, tt.wantTLSPort)
			}
		})
	}
}

// bridge.desktop_relay_enabled: true outside bridge mode stops plexd up at
// its configuration check, with an error that names the key, before it
// registers: registration spends a redemption of the bootstrap token.
func TestRunUp_RefusesDesktopRelayOutsideBridgeMode(t *testing.T) {
	apiBase, requests := countingControlPlane(t)
	useFirewallController(t, nil)
	writeUpConfig(t, apiBase, upDaemonYAML(t)+"bridge:\n  desktop_relay_enabled: true\n")

	err := runUpUntilError(t)
	if err == nil {
		t.Fatal("runUp() = nil, want the configuration refused")
	}
	if !strings.Contains(err.Error(), "desktop_relay_enabled") {
		t.Errorf("runUp() error = %v, want it to name desktop_relay_enabled", err)
	}
	if got := requests.Load(); got != 0 {
		t.Errorf("control plane received %d requests, want 0: the refusal comes before registration", got)
	}
}

// A node outside bridge mode sends no desktop relay status report: only a
// bridge serves the relay or opts out of it. Its reporter would send at
// once when it starts, and the reconciler's first pull comes later, so
// three pulls on none has arrived.
func TestRunUp_SendsNoDesktopRelayStatusOutsideBridgeMode(t *testing.T) {
	rig := newAgentSettingsRig(t, "{}")
	logs := useRecordingDaemonLog(t)
	shutdown := startRunUp(t)
	defer shutdown()

	rig.waitForFirstReport(t)
	pulls := rig.cp.pullsVia(viaDirect)
	waitUntil(t, "three more state pulls", func() bool { return rig.cp.pullsVia(viaDirect) >= pulls+3 })
	if got := rig.cp.desktopRelayStatusReports(); len(got) != 0 {
		t.Errorf("desktop relay status reports = %q, want none", got)
	}
	if got := logs.messagesContaining("desktop relay"); len(got) != 0 {
		t.Errorf("logged %q, want no desktop relay line outside bridge mode", got)
	}
}

// The mesh addresses the relay wiring of the desktopSessionDeps tests
// answers: the node's own, and that of the one bridge its peers know. The
// node's own is the one seedIdentity gives a node, so plexd up's wiring
// answers it too.
var (
	wiredNodeMeshAddr   = netip.MustParseAddr("100.64.0.7")
	wiredBridgeMeshAddr = netip.MustParseAddr("100.64.0.9")
)

// wiredBridgeID is the one peer the relay wiring of the desktopSessionDeps
// tests knows.
const wiredBridgeID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1"

// testDesktopRelayWiring returns a relay wiring whose members answer fixed
// values, with relays as the fetcher, so a test can tell the members a deps
// value holds apart by calling them, and the pinholes opened through it so
// far, each as "local>remote".
func testDesktopRelayWiring(relays tunnel.DesktopRelayFetcher) (desktopRelayWiring, func() []string) {
	var (
		mu       sync.Mutex
		pinholes []string
	)
	wiring := desktopRelayWiring{
		Relays: relays,
		PeerMeshAddr: func(nodeID string) netip.Addr {
			if nodeID == wiredBridgeID {
				return wiredBridgeMeshAddr
			}
			return netip.Addr{}
		},
		MeshAddr: func() netip.Addr { return wiredNodeMeshAddr },
		OpenPinhole: func(local netip.AddrPort, remote netip.Addr) (func(), error) {
			mu.Lock()
			defer mu.Unlock()
			pinholes = append(pinholes, local.String()+">"+remote.String())
			return func() {}, nil
		},
	}
	opened := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(pinholes)
	}
	return wiring, opened
}

// The peer snapshot answers a peer's mesh address as the last pull lists it,
// unmapped, which is what desktop sessions compare a candidate's address
// with. A node the pull does not list, and one whose mesh_ip does not parse,
// get an invalid address, and a later pull replaces what an earlier one
// said.
func TestPeerSnapshot_MeshAddr(t *testing.T) {
	ps := &peerSnapshot{mesh: netip.MustParsePrefix("100.64.0.0/10")}
	if got := ps.MeshAddr(wiredBridgeID); got.IsValid() {
		t.Errorf("MeshAddr before a pull = %v, want an invalid address", got)
	}

	ps.update([]api.SnapshotPeer{
		{NodeID: wiredBridgeID, MeshIP: "100.64.0.9"},
		{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", MeshIP: "not-an-address"},
		{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b3", MeshIP: "::ffff:100.64.0.11"},
		{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b4", MeshIP: "fd00::4"},
	})
	for _, tc := range []struct {
		name, nodeID string
		want         netip.Addr
	}{
		{"known", wiredBridgeID, netip.MustParseAddr("100.64.0.9")},
		{"unparsable mesh_ip", "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", netip.Addr{}},
		{"v4-mapped mesh_ip", "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b3", netip.MustParseAddr("100.64.0.11")},
		{"IPv6 mesh_ip", "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b4", netip.MustParseAddr("fd00::4")},
		{"unknown", "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b5", netip.Addr{}},
		{"empty id", "", netip.Addr{}},
	} {
		if got := ps.MeshAddr(tc.nodeID); got != tc.want {
			t.Errorf("%s: MeshAddr(%q) = %v, want %v", tc.name, tc.nodeID, got, tc.want)
		}
	}
	if got := ps.MeshAddr("0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b3"); !got.Is4() {
		t.Errorf("MeshAddr of a v4-mapped mesh_ip = %v, want it unmapped to IPv4", got)
	}

	ps.update([]api.SnapshotPeer{{NodeID: wiredBridgeID, MeshIP: "100.64.0.10"}})
	if got, want := ps.MeshAddr(wiredBridgeID), netip.MustParseAddr("100.64.0.10"); got != want {
		t.Errorf("MeshAddr after a move = %v, want %v", got, want)
	}
	if got := ps.MeshAddr("0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b3"); got.IsValid() {
		t.Errorf("MeshAddr of a peer the last pull left out = %v, want an invalid address", got)
	}
}

// The session reporter fetches a desktop session's relay offer on the route
// of this node's id, the one it binds, and hands on the decoded offer, or the
// control plane's refusal as an *api.APIError, whose status decides whether
// the session asks again. It is the session manager's DesktopRelayFetcher.
func TestControlPlaneSessionReporter_FetchDesktopRelays(t *testing.T) {
	const (
		sessionID  = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2"
		username   = "1:1797689600:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2:" + upTestNodeID
		credential = "dGVzdC1jcmVkZW50aWFsLW5vdC1hLXNlY3JldA=="
	)
	offer := `{"relays":[{"node_id":"` + wiredBridgeID + `",` +
		`"urls":["turn:203.0.113.5:3478?transport=udp","turns:relay.example.com:443?transport=tcp"],` +
		`"username":"` + username + `","credential":"` + credential + `","priority":1}]}`

	for _, tc := range []struct {
		name   string
		status int
		body   string
		// wantStatus is the status of the *api.APIError, 0 for an offer.
		wantStatus int
		wantCode   string
	}{
		{name: "an offer", status: http.StatusOK, body: offer},
		{name: "session not found", status: http.StatusNotFound, body: `{"title":"Not Found","code":"session_not_found"}`, wantStatus: http.StatusNotFound, wantCode: "session_not_found"},
		{name: "not provisioned", status: http.StatusNotImplemented, body: `{"title":"Not Implemented","code":"desktop_relays_not_provisioned"}`, wantStatus: http.StatusNotImplemented, wantCode: "desktop_relays_not_provisioned"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := make(chan string, 4)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				requests <- r.Method + " " + r.URL.Path + " " + string(body)
				if tc.status == http.StatusOK {
					w.Header().Set("Content-Type", "application/json")
				} else {
					w.Header().Set("Content-Type", "application/problem+json")
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			t.Cleanup(srv.Close)
			client, err := api.NewControlPlane(api.Config{BaseURL: srv.URL}, "1.0.0-test", discardLogger())
			if err != nil {
				t.Fatalf("create client: %v", err)
			}
			client.SetAuthToken("test-token")
			var fetcher tunnel.DesktopRelayFetcher = &controlPlaneSessionReporter{cp: client, nodeID: upTestNodeID}

			resp, err := fetcher.FetchDesktopRelays(t.Context(), sessionID)
			select {
			case got := <-requests:
				if want := "GET /v1/nodes/" + upTestNodeID + "/sessions/" + sessionID + "/desktop-relays "; got != want {
					t.Errorf("request = %q, want %q", got, want)
				}
			default:
				t.Fatal("the control plane received no request")
			}
			if n := len(requests); n != 0 {
				t.Errorf("%d more requests, want one: the reporter asks once, the session decides on another", n)
			}

			if tc.wantStatus != 0 {
				var apiErr *api.APIError
				if !errors.As(err, &apiErr) || apiErr.StatusCode != tc.wantStatus || apiErr.Code != tc.wantCode {
					t.Fatalf("FetchDesktopRelays() = %v, %v; want an *api.APIError %d %s", resp, err, tc.wantStatus, tc.wantCode)
				}
				return
			}
			if err != nil {
				t.Fatalf("FetchDesktopRelays() error = %v", err)
			}
			if len(resp.Relays) != 1 {
				t.Fatalf("relays = %d entries, want 1", len(resp.Relays))
			}
			got := resp.Relays[0]
			wantURLs := []string{"turn:203.0.113.5:3478?transport=udp", "turns:relay.example.com:443?transport=tcp"}
			if got.NodeID != wiredBridgeID || !slices.Equal(got.URLs, wantURLs) || got.Username != username {
				t.Errorf("entry = node %q, urls %q, username %q; want %q, %q, %q", got.NodeID, got.URLs, got.Username, wiredBridgeID, wantURLs, username)
			}
			// The credential is compared, never printed.
			if got.Credential != credential {
				t.Error("the entry's credential differs from the one the control plane sent")
			}
		})
	}
}

// The heartbeat declares desktop_relay where plexd offers the relayed path of
// desktop sessions: a build that serves desktop sessions (Linux on amd64 and
// arm64), a node that allows them, and WireGuard up, so that the relayed path
// has the mesh address it gathers on. tunnel.desktop_sessions_enabled: false,
// tunnel.enabled: false and a failed WireGuard setup leave it out, and so does
// every other build: there the case that allows everything declares nothing
// either.
//
// The route controller and the forwarding switch are left out, so the table
// runs the same on Linux, macOS and Windows and touches no route or switch
// of the host.
func TestRunUp_DeclaresDesktopRelay(t *testing.T) {
	for _, tc := range []struct {
		name, tunnel string
		ctrl         wireguard.WGController
		want         bool
	}{
		{"desktop sessions allowed", "", &statsWGController{}, desktopSessionsServed},
		{"desktop_sessions_enabled false", "tunnel:\n  desktop_sessions_enabled: false\n", &statsWGController{}, false},
		{"tunnel enabled false", "tunnel:\n  enabled: false\n", &statsWGController{}, false},
		{"WireGuard setup fails", "", setupRefusingWGController{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Outside a cluster no PlexdHook list runs; an ambient
			// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
			t.Setenv("KUBERNETES_SERVICE_HOST", "")
			// Not under systemd, so a missing session helper socket is not
			// warned about.
			t.Setenv("INVOCATION_ID", "")
			cp, apiBase := newHeartbeatCapture(t)
			useWGController(t, tc.ctrl)
			useRouteController(t, nil)
			useAreaForwardingFlag(t, nil)
			dataDir := writeUpConfig(t, apiBase, upDaemonYAMLWithTunnel(t, tc.tunnel)+
				"wireguard:\n  interface_name: "+readdressTestInterface+"\n  mtu: 1420\n")
			seedIdentity(t, dataDir, upResumedNodeID, upResumedNSK)
			shutdown := startRunUp(t)
			defer shutdown()

			body := cp.firstHeartbeat(t)
			var hb api.HeartbeatRequest
			if err := json.Unmarshal(body, &hb); err != nil {
				t.Fatalf("decode heartbeat: %v (body: %s)", err, body)
			}
			if got := slices.Contains(hb.Features, api.FeatureDesktopRelay); got != tc.want {
				t.Errorf("features = %q: desktop_relay declared %v, want %v", hb.Features, got, tc.want)
			}
		})
	}
}

// plexd up hands desktop sessions what offers the relayed path once WireGuard
// came up, on every build: the session reporter, which fetches relay offers
// under this node's id; the peer snapshot, which answers a bridge's mesh
// address as the last pull lists it; the WireGuard manager's current mesh
// address; and the Enforcer's pinholes, under the interface name the policy
// is applied for. A build that serves desktop sessions wires all four into
// the session manager, and the other builds leave them out.
//
// Policy enforcement is on against a recording firewall, so a pinhole's two
// allows show in the ruleset the Enforcer applies when it opens, and are gone
// from the one it applies when it closes. The route controller and the
// forwarding switch are left out, so the run touches no route or switch of
// the host.
func TestRunUp_WiresDesktopRelayPath(t *testing.T) {
	// Outside a cluster no PlexdHook list runs; an ambient
	// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	// Not under systemd, so a missing session helper socket is not warned
	// about.
	t.Setenv("INVOCATION_ID", "")
	desktopDeps := useDesktopSessionDeps(t)
	cp := newAgentSettingsControlPlane("{}")
	srv := httptest.NewServer(cp.handler(viaDirect))
	t.Cleanup(srv.Close)
	useWGController(t, &statsWGController{})
	useRouteController(t, nil)
	useAreaForwardingFlag(t, nil)
	fw := &recordingFirewallController{}
	useFirewallController(t, fw)
	// The tunnel block is left at its defaults, which serve desktop
	// sessions and bind no listener.
	dataDir := writeUpConfig(t, srv.URL, "policy:\n  enabled: true\n"+
		"node_api:\n  socket_path: "+shortSocketPath(t)+"\n"+
		"reconcile:\n  interval: 1s\n"+
		"wireguard:\n  interface_name: "+readdressTestInterface+"\n  mtu: 1420\n")
	// seedIdentity gives the node the mesh address wiredNodeMeshAddr.
	seedIdentity(t, dataDir, upResumedNodeID, upResumedNSK)
	shutdown := startRunUpDaemon(t)
	defer shutdown()

	relay := desktopDeps.wiredRelay(t)
	reporter, ok := relay.Relays.(*controlPlaneSessionReporter)
	if !ok || reporter == nil {
		t.Fatalf("relay offers are fetched through %T, want the *controlPlaneSessionReporter", relay.Relays)
	}
	if reporter.nodeID != upResumedNodeID {
		t.Errorf("relay offers are fetched under node id %q, want %q", reporter.nodeID, upResumedNodeID)
	}
	if relay.PeerMeshAddr == nil || relay.MeshAddr == nil || relay.OpenPinhole == nil {
		t.Fatalf("relay wiring: PeerMeshAddr, MeshAddr, OpenPinhole set = %t, %t, %t; want all three",
			relay.PeerMeshAddr != nil, relay.MeshAddr != nil, relay.OpenPinhole != nil)
	}
	if got := relay.MeshAddr(); got != wiredNodeMeshAddr {
		t.Errorf("the node's mesh address = %v, want %v", got, wiredNodeMeshAddr)
	}
	if got := relay.PeerMeshAddr(wiredBridgeID); got.IsValid() {
		t.Errorf("the bridge's mesh address before a pull lists it = %v, want an invalid address", got)
	}
	cp.setState(`{"peers":[{"node_id":"` + wiredBridgeID + `","mesh_ip":"` + wiredBridgeMeshAddr.String() +
		`","public_key":"` + upPSKPeerKey + `"}]}`)
	waitUntil(t, "the bridge's mesh address from the pull", func() bool {
		return relay.PeerMeshAddr(wiredBridgeID) == wiredBridgeMeshAddr
	})
	checkWiredPinhole(t, "relay wiring", relay.OpenPinhole, fw)

	deps := desktopDeps.wired(t)
	if !desktopSessionsServed {
		if deps.Relays != nil || deps.PeerMeshAddr != nil || deps.MeshAddr != nil || deps.OpenPinhole != nil {
			t.Error("a build that serves no desktop sessions wired their relayed path")
		}
		return
	}
	if deps.Relays != relay.Relays {
		t.Errorf("desktop sessions fetch relay offers through %T, want the session reporter", deps.Relays)
	}
	if deps.PeerMeshAddr == nil || deps.MeshAddr == nil || deps.OpenPinhole == nil {
		t.Fatalf("desktop session deps: PeerMeshAddr, MeshAddr, OpenPinhole set = %t, %t, %t; want all three",
			deps.PeerMeshAddr != nil, deps.MeshAddr != nil, deps.OpenPinhole != nil)
	}
	if got := deps.MeshAddr(); got != wiredNodeMeshAddr {
		t.Errorf("desktop sessions gather on %v, want the node's mesh address %v", got, wiredNodeMeshAddr)
	}
	if got := deps.PeerMeshAddr(wiredBridgeID); got != wiredBridgeMeshAddr {
		t.Errorf("desktop sessions find the bridge at %v, want %v", got, wiredBridgeMeshAddr)
	}
	checkWiredPinhole(t, "desktop session deps", deps.OpenPinhole, fw)
}

// carriesPinhole reports whether rules hold both allows of the pinhole between
// local and remote, for the interface the default deny names.
func carriesPinhole(rules []policy.FirewallRule, local netip.AddrPort, remote netip.Addr) bool {
	iface := rules[len(rules)-1].Interface
	in := slices.ContainsFunc(rules, func(r policy.FirewallRule) bool {
		return r.Interface == iface && r.Action == "allow" && r.Protocol == "udp" &&
			r.SrcIP == remote.String() && r.DstIP == local.Addr().String() && r.Port == int(local.Port())
	})
	out := slices.ContainsFunc(rules, func(r policy.FirewallRule) bool {
		return r.Interface == iface && r.Action == "allow" && r.Protocol == "udp" &&
			r.SrcIP == local.Addr().String() && r.DstIP == remote.String() && r.SrcPort == int(local.Port())
	})
	return in && out
}

// checkWiredPinhole opens a pinhole from the node's mesh socket to the bridge
// through open, and checks that the Enforcer applied the pinhole's two allows
// for the interface its default deny names, and applied a ruleset without
// them once the pinhole closed.
func checkWiredPinhole(t *testing.T, name string, open func(netip.AddrPort, netip.Addr) (func(), error), fw *recordingFirewallController) {
	t.Helper()
	local := netip.AddrPortFrom(wiredNodeMeshAddr, 40000)
	carries := func(rules []policy.FirewallRule) bool { return carriesPinhole(rules, local, wiredBridgeMeshAddr) }
	last := func() []policy.FirewallRule {
		sets := fw.rulesets()
		if len(sets) == 0 {
			t.Fatalf("%s: the Enforcer applied no ruleset", name)
		}
		return sets[len(sets)-1]
	}

	closePinhole, err := open(local, wiredBridgeMeshAddr)
	if err != nil {
		t.Fatalf("%s: OpenPinhole(%v, %v) error = %v", name, local, wiredBridgeMeshAddr, err)
	}
	if closePinhole == nil {
		t.Fatalf("%s: OpenPinhole returned a nil close", name)
	}
	if rules := last(); !carries(rules) {
		t.Errorf("%s: the ruleset applied after the pinhole opened = %+v, want both of its allows", name, rules)
	}
	closePinhole()
	if rules := last(); carries(rules) {
		t.Errorf("%s: the ruleset applied after the pinhole closed = %+v, want neither of its allows", name, rules)
	}
}

// A node whose WireGuard setup failed does not declare desktop_relay, and
// plexd up wires it no relayed path either, on every build: its desktop
// sessions fetch no relay offer, look up no bridge's mesh address, read no
// mesh address of their own and open no pinhole. A build that serves desktop
// sessions still serves them, on the direct path alone.
//
// The route controller and the forwarding switch are left out, so the run
// touches no route or switch of the host.
func TestRunUp_WiresNoDesktopRelayPathWithoutWireGuard(t *testing.T) {
	// Outside a cluster no PlexdHook list runs; an ambient
	// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	// Not under systemd, so a missing session helper socket is not warned
	// about.
	t.Setenv("INVOCATION_ID", "")
	desktopDeps := useDesktopSessionDeps(t)
	_, apiBase := newHeartbeatCapture(t)
	useWGController(t, setupRefusingWGController{})
	useRouteController(t, nil)
	useAreaForwardingFlag(t, nil)
	// The tunnel block is left at its defaults, which serve desktop sessions
	// and bind no listener.
	dataDir := writeUpConfig(t, apiBase, upDaemonYAMLWithTunnel(t, "")+
		"wireguard:\n  interface_name: "+readdressTestInterface+"\n  mtu: 1420\n")
	seedIdentity(t, dataDir, upResumedNodeID, upResumedNSK)
	shutdown := startRunUp(t)
	defer shutdown()

	relay := desktopDeps.wiredRelay(t)
	if relay.Relays != nil || relay.PeerMeshAddr != nil || relay.MeshAddr != nil || relay.OpenPinhole != nil {
		t.Errorf("relay wiring: Relays, PeerMeshAddr, MeshAddr, OpenPinhole set = %t, %t, %t, %t; want none",
			relay.Relays != nil, relay.PeerMeshAddr != nil, relay.MeshAddr != nil, relay.OpenPinhole != nil)
	}
	deps := desktopDeps.wired(t)
	if deps.Relays != nil || deps.PeerMeshAddr != nil || deps.MeshAddr != nil || deps.OpenPinhole != nil {
		t.Errorf("desktop session deps: Relays, PeerMeshAddr, MeshAddr, OpenPinhole set = %t, %t, %t, %t; want none",
			deps.Relays != nil, deps.PeerMeshAddr != nil, deps.MeshAddr != nil, deps.OpenPinhole != nil)
	}
	if desktopSessionsServed && (deps.Opener == nil || deps.Connect == nil) {
		t.Errorf("desktop session deps: Opener, Connect set = %t, %t; want both, the direct path is served",
			deps.Opener != nil, deps.Connect != nil)
	}
}
