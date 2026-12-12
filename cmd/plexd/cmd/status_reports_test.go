package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/bridge"
)

// publishedReport records a single PublishReport call.
type publishedReport struct {
	key         string
	contentType string
	payload     []byte
}

// fakeReportPublisher stands in for the node API report store: it records every
// PublishReport call, keeps the resulting per-key payload so ReportPayload can
// serve it back, and can be told to fail for a single key. Failed calls are
// still recorded so a test can assert the key was attempted, but they leave the
// stored payload untouched.
type fakeReportPublisher struct {
	calls   []publishedReport
	stored  map[string][]byte
	failKey string
}

func (f *fakeReportPublisher) PublishReport(key, contentType string, payload json.RawMessage) error {
	f.calls = append(f.calls, publishedReport{
		key:         key,
		contentType: contentType,
		payload:     append([]byte(nil), payload...),
	})
	if key == f.failKey {
		return fmt.Errorf("publish %s failed", key)
	}
	if f.stored == nil {
		f.stored = make(map[string][]byte)
	}
	f.stored[key] = append([]byte(nil), payload...)
	return nil
}

func (f *fakeReportPublisher) ReportPayload(key string) (json.RawMessage, bool) {
	payload, ok := f.stored[key]
	return payload, ok
}

// keys returns the report keys of the recorded calls in order.
func (f *fakeReportPublisher) keys() []string {
	ks := make([]string, len(f.calls))
	for i, c := range f.calls {
		ks[i] = c.key
	}
	return ks
}

// newTestPublisher builds a publisher with nil bridge managers (so every bridge
// block falls back to its disabled payload) and a discard logger.
func newTestPublisher(pub reportPublisher, peerCount func() int) *statusReportPublisher {
	return &statusReportPublisher{
		publisher:  pub,
		peerCount:  peerCount,
		ifaceName:  "plexd0",
		listenPort: 51820,
		interval:   time.Hour,
		logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

func TestStatusReportPublisher_FirstPublishAllKeys(t *testing.T) {
	fake := &fakeReportPublisher{}
	p := newTestPublisher(fake, func() int { return 3 })

	p.publishOnce()

	wantKeys := map[string]bool{
		statusMeshKey:       false,
		statusBridgeKey:     false,
		statusUserAccessKey: false,
		statusIngressKey:    false,
		statusSiteToSiteKey: false,
	}
	if len(fake.calls) != len(wantKeys) {
		t.Fatalf("got %d publishes, want %d: %v", len(fake.calls), len(wantKeys), fake.keys())
	}
	for _, c := range fake.calls {
		seen, known := wantKeys[c.key]
		if !known {
			t.Errorf("unexpected report key %q", c.key)
			continue
		}
		if seen {
			t.Errorf("report key %q published twice", c.key)
		}
		wantKeys[c.key] = true
		if c.contentType != "application/json" {
			t.Errorf("key %q content_type = %q, want application/json", c.key, c.contentType)
		}
	}

	// The mesh payload carries the injected fields.
	mesh := findPayload(t, fake, statusMeshKey)
	if !strings.Contains(string(mesh), `"interface":"plexd0"`) ||
		!strings.Contains(string(mesh), `"peer_count":3`) ||
		!strings.Contains(string(mesh), `"listen_port":51820`) {
		t.Errorf("status.mesh payload = %s, want interface/peer_count/listen_port fields", mesh)
	}
}

func TestStatusReportPublisher_UnchangedPublishesNothing(t *testing.T) {
	fake := &fakeReportPublisher{}
	p := newTestPublisher(fake, func() int { return 3 })

	p.publishOnce()
	fake.calls = nil

	p.publishOnce()

	if len(fake.calls) != 0 {
		t.Fatalf("second publishOnce published %v, want nothing", fake.keys())
	}
}

func TestStatusReportPublisher_ChangedFieldRepublishesOnlyThatKey(t *testing.T) {
	fake := &fakeReportPublisher{}
	count := 3
	p := newTestPublisher(fake, func() int { return count })

	p.publishOnce()
	fake.calls = nil

	// Only the peer count changes: just status.mesh should republish.
	count = 7
	p.publishOnce()

	if got := fake.keys(); len(got) != 1 || got[0] != statusMeshKey {
		t.Fatalf("republished %v, want only %q", got, statusMeshKey)
	}
	if payload := fake.calls[0].payload; !strings.Contains(string(payload), `"peer_count":7`) {
		t.Errorf("republished mesh payload = %s, want peer_count 7", payload)
	}
}

func TestStatusReportPublisher_NilBridgeManagersDisabled(t *testing.T) {
	fake := &fakeReportPublisher{}
	p := newTestPublisher(fake, func() int { return 0 })

	p.publishOnce()

	for _, key := range []string{statusBridgeKey, statusUserAccessKey, statusIngressKey, statusSiteToSiteKey} {
		payload := findPayload(t, fake, key)
		if !strings.Contains(string(payload), `"enabled":false`) {
			t.Errorf("key %q payload = %s, want \"enabled\":false", key, payload)
		}
	}
}

// fakeBridgeKernel stands in for the kernel a user access or site-to-site
// manager programs: it is the access controller, the VPN controller, the
// route controller and the mesh source rewriter at once, and every call
// succeeds. PeerHandshakes answers handshakes for every interface;
// TunnelPeerHandshake answers the zero time, a remote site that never
// answered.
type fakeBridgeKernel struct {
	handshakes map[string]time.Time
}

var (
	_ bridge.AccessController   = fakeBridgeKernel{}
	_ bridge.VPNController      = fakeBridgeKernel{}
	_ bridge.RouteController    = fakeBridgeKernel{}
	_ bridge.MeshSourceRewriter = fakeBridgeKernel{}
)

func (fakeBridgeKernel) CreateInterface(string, []byte, int, string) error    { return nil }
func (fakeBridgeKernel) RemoveInterface(string) error                         { return nil }
func (fakeBridgeKernel) RemoveInterfaces(string) error                        { return nil }
func (fakeBridgeKernel) ConfigurePeer(string, string, []string, string) error { return nil }
func (fakeBridgeKernel) RemovePeer(string, string) error                      { return nil }
func (k fakeBridgeKernel) PeerHandshakes(string) (map[string]time.Time, error) {
	return maps.Clone(k.handshakes), nil
}
func (fakeBridgeKernel) CreateTunnelInterface(string, []byte, int) error { return nil }
func (fakeBridgeKernel) CreateXfrmInterface(string, uint32) error        { return nil }
func (fakeBridgeKernel) CreateTunInterface(string) error                 { return nil }
func (fakeBridgeKernel) RemoveTunnelInterface(string) error              { return nil }
func (fakeBridgeKernel) RemoveTunnelInterfaces([]string) error           { return nil }
func (fakeBridgeKernel) ConfigureTunnelPeer(string, string, []string, string, string) error {
	return nil
}
func (fakeBridgeKernel) RemoveTunnelPeer(string, string) error { return nil }
func (fakeBridgeKernel) TunnelPeerHandshake(string, string) (time.Time, error) {
	return time.Time{}, nil
}
func (fakeBridgeKernel) EnableForwarding(string, string) error        { return nil }
func (fakeBridgeKernel) DisableForwarding(string, string) error       { return nil }
func (fakeBridgeKernel) AddRoute(string, string) error                { return nil }
func (fakeBridgeKernel) RemoveRoute(string, string) error             { return nil }
func (fakeBridgeKernel) AddNATMasquerade(string) error                { return nil }
func (fakeBridgeKernel) RemoveNATMasquerade(string) error             { return nil }
func (fakeBridgeKernel) AddMeshSourceRewrite(string, string) error    { return nil }
func (fakeBridgeKernel) RemoveMeshSourceRewrite(string, string) error { return nil }
func (fakeBridgeKernel) ResetMeshSourceRewrite() error                { return nil }

// TestStatusReportPublisher_UserAccess publishes status.user-access with one
// entry per provider a real user access manager holds, its connected devices
// counted from the interface's handshakes, and {"enabled":false} without a
// manager and once the manager is torn down.
func TestStatusReportPublisher_UserAccess(t *testing.T) {
	fake := &fakeReportPublisher{}
	p := newTestPublisher(fake, func() int { return 0 })
	p.publishOnce()
	if got := string(findPayload(t, fake, statusUserAccessKey)); got != `{"enabled":false}` {
		t.Errorf("status.user-access without a manager = %s, want {\"enabled\":false}", got)
	}

	const aliceKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	mgr := bridge.NewUserAccessManager(bridge.UserAccessDeps{
		// alice completed a handshake a minute ago, well inside the 180 s
		// that count a device as connected on the manager's wall clock.
		Access:        fakeBridgeKernel{handshakes: map[string]time.Time{aliceKey: time.Now().Add(-time.Minute)}},
		Routes:        fakeBridgeKernel{},
		Rewriter:      fakeBridgeKernel{},
		Keys:          bridge.NewInterfaceKeyStore(t.TempDir()),
		MeshInterface: "plexd0",
		MeshCIDR:      "10.99.0.0/24",
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err := mgr.Setup(); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Teardown() })
	mgr.Apply(t.Context(), api.UserAccessConfig{Enabled: true, Providers: []api.UserAccessProvider{
		{
			ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", Slug: "field-team", Kind: api.UserAccessKindWireGuard,
			ListenPort: 51821, AddressPool: "10.98.0.0/24", MaxDevices: 64,
			Devices: []api.UserAccessDevice{{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1", Slug: "alice-laptop", PublicKey: aliceKey, Address: "10.98.0.2"}},
		},
		// No tailscale client is built in, so the provider is not served.
		{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2", Slug: "tailnet", Kind: api.UserAccessKindTailscale, AuthSecretName: "ts-join"},
	}})

	p.userAccessMgr = mgr
	fake.calls = nil
	p.publishOnce()
	const want = `{"enabled":true,"providers":[` +
		`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","slug":"field-team","kind":"wireguard","interface":"wg-ua-a0a0a0e1","health":"up","listen_port":51821,"devices":1,"connected_devices":1},` +
		`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2","slug":"tailnet","kind":"tailscale","health":"down","reason":"kind_not_served","devices":0,"connected_devices":0}]}`
	if got := string(findPayload(t, fake, statusUserAccessKey)); got != want {
		t.Errorf("status.user-access =\n  %s\nwant\n  %s", got, want)
	}

	if err := mgr.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	fake.calls = nil
	p.publishOnce()
	if got := string(findPayload(t, fake, statusUserAccessKey)); got != `{"enabled":false}` {
		t.Errorf("status.user-access after Teardown = %s, want {\"enabled\":false}", got)
	}
}

// TestStatusReportPublisher_SiteToSite publishes status.site-to-site with one
// entry per tunnel a real site-to-site manager holds, with its health and
// established, and {"enabled":false} without a manager and once the manager
// is torn down.
func TestStatusReportPublisher_SiteToSite(t *testing.T) {
	fake := &fakeReportPublisher{}
	p := newTestPublisher(fake, func() int { return 0 })
	p.publishOnce()
	if got := string(findPayload(t, fake, statusSiteToSiteKey)); got != `{"enabled":false}` {
		t.Errorf("status.site-to-site without a manager = %s, want {\"enabled\":false}", got)
	}

	mgr := bridge.NewSiteToSiteManager(bridge.SiteToSiteDeps{
		VPN:           fakeBridgeKernel{},
		Routes:        fakeBridgeKernel{},
		Rewriter:      fakeBridgeKernel{},
		Keys:          bridge.NewInterfaceKeyStore(t.TempDir()),
		MeshInterface: "plexd0",
		MeshCIDR:      "10.99.0.0/24",
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err := mgr.Setup(); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Teardown() })
	mgr.Apply(t.Context(), api.SiteToSiteConfig{Enabled: true, Tunnels: []api.SiteToSiteTunnel{
		{
			ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", Slug: "branch-berlin", Kind: api.SiteToSiteKindWireGuard,
			RemoteHost: "198.51.100.1", RemotePort: 51820, AllowedSubnets: []string{"10.20.0.0/16"},
			ListenPort: 51830, RemotePublicKey: "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
		},
		// No ipsec provider is built in, so the tunnel is not served.
		{
			ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2", Slug: "dc-east", Kind: api.SiteToSiteKindIPsec,
			RemoteHost: "203.0.113.10", RemotePort: 500, AllowedSubnets: []string{"10.30.0.0/16", "10.31.0.0/16"},
			AuthSecretName: "dc-east-ike",
		},
	}})

	p.s2sMgr = mgr
	fake.calls = nil
	p.publishOnce()
	const want = `{"enabled":true,"tunnels":[` +
		`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","slug":"branch-berlin","kind":"wireguard","interface":"wg-s2s-a0a0a0e1","health":"up","established":false,"listen_port":51830,"remote_host":"198.51.100.1","remote_port":51820,"allowed_subnets":["10.20.0.0/16"]},` +
		`{"id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2","slug":"dc-east","kind":"ipsec","health":"down","reason":"kind_not_served","established":false,"remote_host":"203.0.113.10","remote_port":500,"allowed_subnets":["10.30.0.0/16","10.31.0.0/16"]}]}`
	if got := string(findPayload(t, fake, statusSiteToSiteKey)); got != want {
		t.Errorf("status.site-to-site =\n  %s\nwant\n  %s", got, want)
	}

	if err := mgr.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	fake.calls = nil
	p.publishOnce()
	if got := string(findPayload(t, fake, statusSiteToSiteKey)); got != `{"enabled":false}` {
		t.Errorf("status.site-to-site after Teardown = %s, want {\"enabled\":false}", got)
	}
}

func TestStatusReportPublisher_PublishErrorRetriesOnlyThatKey(t *testing.T) {
	fake := &fakeReportPublisher{failKey: statusIngressKey}
	p := newTestPublisher(fake, func() int { return 1 })

	// First pass: all five attempted, ingress fails so its last value is not
	// recorded; the other four succeed and are recorded.
	p.publishOnce()
	if !contains(fake.keys(), statusIngressKey) {
		t.Fatalf("first publishOnce did not attempt %q: %v", statusIngressKey, fake.keys())
	}

	// Ingress recovers; nothing else changed, so only ingress republishes.
	fake.failKey = ""
	fake.calls = nil
	p.publishOnce()

	if got := fake.keys(); len(got) != 1 || got[0] != statusIngressKey {
		t.Fatalf("retry published %v, want only %q", got, statusIngressKey)
	}
}

func TestStatusReportPublisher_ForgedReportIsReasserted(t *testing.T) {
	fake := &fakeReportPublisher{}
	p := newTestPublisher(fake, func() int { return 3 })

	p.publishOnce()
	published := findPayload(t, fake, statusMeshKey)
	fake.calls = nil

	// A local caller overwrites the mesh status with a forged value. Nothing the
	// publisher samples has changed, so only a read-back of the stored payload
	// can detect it.
	fake.stored[statusMeshKey] = []byte(`{"interface":"evil0","peer_count":0,"listen_port":0}`)

	p.publishOnce()

	if got := fake.keys(); len(got) != 1 || got[0] != statusMeshKey {
		t.Fatalf("republished %v, want only %q", got, statusMeshKey)
	}
	if got := fake.stored[statusMeshKey]; !bytes.Equal(got, published) {
		t.Errorf("stored payload = %s, want the sampled status %s", got, published)
	}
}

func TestStatusReportPublisher_DeletedReportIsRecreated(t *testing.T) {
	fake := &fakeReportPublisher{}
	p := newTestPublisher(fake, func() int { return 3 })

	p.publishOnce()
	published := findPayload(t, fake, statusBridgeKey)
	fake.calls = nil

	// A local caller deletes the bridge status report.
	delete(fake.stored, statusBridgeKey)

	p.publishOnce()

	if got := fake.keys(); len(got) != 1 || got[0] != statusBridgeKey {
		t.Fatalf("republished %v, want only %q", got, statusBridgeKey)
	}
	if got := fake.stored[statusBridgeKey]; !bytes.Equal(got, published) {
		t.Errorf("stored payload = %s, want the sampled status %s", got, published)
	}
}

// sampleTimes makes p put the time of every sample it takes on the returned
// channel, which holds up to 16 of them. samples reads the peer count once
// per publishOnce.
func sampleTimes(p *statusReportPublisher) <-chan time.Time {
	sampled := make(chan time.Time, 16)
	p.peerCount = func() int {
		select {
		case sampled <- time.Now():
		default:
		}
		return 3
	}
	return sampled
}

// nextSample waits up to 5 s for the next sample on sampled.
func nextSample(t *testing.T, sampled <-chan time.Time) time.Time {
	t.Helper()
	select {
	case at := <-sampled:
		return at
	case <-time.After(5 * time.Second):
		t.Fatal("no sample within 5s")
		return time.Time{}
	}
}

// startPublisher runs p.run on its own goroutine and returns a stop that
// cancels it and waits for run to return. The stop is also registered as a
// cleanup.
func startPublisher(t *testing.T, p *statusReportPublisher) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.run(ctx)
	}()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Errorf("run did not return within 5s of the context being cancelled")
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

// TestStatusReportPublisher_SetIntervalBeforeRun covers an interval set on a
// publisher built as a literal before run: the sample after the immediate one
// comes at the new interval rather than at the hour the literal names.
func TestStatusReportPublisher_SetIntervalBeforeRun(t *testing.T) {
	const interval = 20 * time.Millisecond
	p := newTestPublisher(&fakeReportPublisher{}, nil)
	sampled := sampleTimes(p)
	p.SetInterval(interval)

	start := time.Now()
	startPublisher(t, p)
	nextSample(t, sampled) // the immediate sample
	first := nextSample(t, sampled)
	second := nextSample(t, sampled)

	if d := first.Sub(start); d < interval {
		t.Errorf("first tick's sample %v after the start, want at least the new %v interval", d, interval)
	}
	if d := second.Sub(start); d < 2*interval {
		t.Errorf("second tick's sample %v after the start, want at least two new %v intervals", d, interval)
	}
}

// TestStatusReportPublisher_SetIntervalDuringRun covers a change while run
// waits out an hour: the next sample comes one new interval after the
// change, and the one after it one more interval later, from the same run.
func TestStatusReportPublisher_SetIntervalDuringRun(t *testing.T) {
	const interval = 20 * time.Millisecond
	p := newTestPublisher(&fakeReportPublisher{}, nil)
	sampled := sampleTimes(p)

	startPublisher(t, p)
	nextSample(t, sampled) // the immediate sample
	set := time.Now()
	p.SetInterval(interval)
	next := nextSample(t, sampled)
	after := nextSample(t, sampled)

	if d := next.Sub(set); d < interval {
		t.Errorf("next sample %v after the change, want at least the new %v interval", d, interval)
	}
	if d := after.Sub(set); d < 2*interval {
		t.Errorf("sample after it %v after the change, want at least two new %v intervals", d, interval)
	}
}

// findPayload returns the payload of the first recorded call for key.
func findPayload(t *testing.T, f *fakeReportPublisher, key string) []byte {
	t.Helper()
	for _, c := range f.calls {
		if c.key == key {
			return c.payload
		}
	}
	t.Fatalf("no publish recorded for key %q", key)
	return nil
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}
