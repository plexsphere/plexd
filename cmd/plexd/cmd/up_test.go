package cmd

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/plexsphere/plexd/internal/actions"
	"github.com/plexsphere/plexd/internal/agent"
	"github.com/plexsphere/plexd/internal/agentsettings"
	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/auditfwd"
	"github.com/plexsphere/plexd/internal/bridge"
	"github.com/plexsphere/plexd/internal/health"
	"github.com/plexsphere/plexd/internal/hostfw"
	"github.com/plexsphere/plexd/internal/integrity"
	"github.com/plexsphere/plexd/internal/kubernetes"
	"github.com/plexsphere/plexd/internal/logfwd"
	"github.com/plexsphere/plexd/internal/meshdns"
	"github.com/plexsphere/plexd/internal/metrics"
	"github.com/plexsphere/plexd/internal/nat"
	"github.com/plexsphere/plexd/internal/nodeapi"
	"github.com/plexsphere/plexd/internal/policy"
	"github.com/plexsphere/plexd/internal/registration"
	"github.com/plexsphere/plexd/internal/tlstest"
	"github.com/plexsphere/plexd/internal/tunnel"
	"github.com/plexsphere/plexd/internal/wireguard"
)

// TestRedactSensitiveLine_SecretKey verifies that the existing redaction logic
// automatically covers the secret_key YAML key used by LocalEndpointConfig.
func TestRedactSensitiveLine_SecretKey(t *testing.T) {
	tests := []struct {
		name string
		line string
		want string
	}{
		{
			name: "secret_key with value is redacted",
			line: "    secret_key: my-secret-token",
			want: "    secret_key: '[REDACTED]'",
		},
		{
			name: "secret_key with empty value is unchanged",
			line: "    secret_key: ",
			want: "    secret_key: ",
		},
		{
			name: "secret_key with quoted empty is unchanged",
			line: `    secret_key: ""`,
			want: `    secret_key: ""`,
		},
		{
			name: "url is not redacted",
			line: "    url: https://metrics.local:9090/ingest",
			want: "    url: https://metrics.local:9090/ingest",
		},
		{
			name: "tls_insecure_skip_verify is not redacted",
			line: "    tls_insecure_skip_verify: false",
			want: "    tls_insecure_skip_verify: false",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := redactSensitiveLine(tt.line)
			if got != tt.want {
				t.Errorf("redactSensitiveLine(%q) = %q, want %q", tt.line, got, tt.want)
			}
		})
	}
}

// TestDumpConfig_RedactsProxyPassword pins that config.dump, whose output
// leaves the node, carries the proxy URL without its password. No sensitive
// keyword matches the key proxy_url, so the line rule does not cover it. The
// agent runs on the configuration DumpConfig is given, which must keep the
// password.
func TestDumpConfig_RedactsProxyPassword(t *testing.T) {
	const proxyURL = "http://u:hunter2@proxy.example:3128"
	cfg := &agent.AgentConfig{API: api.Config{ProxyURL: proxyURL}}

	dump := (&agentConfigProvider{cfg: cfg}).DumpConfig()
	if want := "proxy_url: http://u:xxxxx@proxy.example:3128\n"; !strings.Contains(dump, want) {
		t.Errorf("dump lacks %q:\n%s", want, dump)
	}
	if strings.Contains(dump, "hunter2") {
		t.Errorf("dump holds the proxy's password:\n%s", dump)
	}
	if cfg.API.ProxyURL != proxyURL {
		t.Errorf("API.ProxyURL after the dump = %q, want %q unchanged", cfg.API.ProxyURL, proxyURL)
	}

	dump = (&agentConfigProvider{cfg: &agent.AgentConfig{}}).DumpConfig()
	if want := "proxy_url: \"\"\n"; !strings.Contains(dump, want) {
		t.Errorf("dump without a proxy lacks %q:\n%s", want, dump)
	}
}

// TestDumpConfig_AgentSettings pins that config.dump prints the local
// configuration while a delivered setting applies: the agent_settings
// section, and the local log_level while the level variable of the process
// logger holds a delivered debug. The record of which keys the local
// configuration set is not part of the dump.
func TestDumpConfig_AgentSettings(t *testing.T) {
	accept := false
	cfg := &agent.AgentConfig{
		LogLevel: "warn",
		AgentSettings: agentsettings.Config{
			Accept:       &accept,
			Pinned:       []string{agentsettings.KeyProxy, agentsettings.KeyLogLevel},
			TrialTimeout: 90 * time.Second,
		},
		Explicit: agent.ExplicitKeys{LogLevel: true},
	}
	// runAgent builds the applier over the configuration config.dump
	// prints, so a SetLogLevel that wrote it would show in the dump.
	applier := newTestApplier(t)
	applier.cfg = cfg
	applier.levelVar.Set(parseLogLevel(cfg.LogLevel))
	applier.SetLogLevel("debug")
	if got := applier.levelVar.Level(); got != slog.LevelDebug {
		t.Fatalf("level after the delivered debug = %v, want %v", got, slog.LevelDebug)
	}

	dump := (&agentConfigProvider{cfg: cfg}).DumpConfig()
	for _, want := range []string{
		"log_level: warn\n",
		"agent_settings:\n",
		"    accept: false\n",
		"    pinned:\n        - proxy\n        - log_level\n",
		"    trial_timeout: 1m30s\n",
	} {
		if !strings.Contains(dump, want) {
			t.Errorf("dump lacks %q:\n%s", want, dump)
		}
	}
	if strings.Contains(dump, "log_level: debug") {
		t.Errorf("dump holds the delivered log level, want the local one:\n%s", dump)
	}
	if strings.Contains(strings.ToLower(dump), "explicit") {
		t.Errorf("dump holds the record of explicit keys:\n%s", dump)
	}
}

// TestLoadMergedConfig_AbsentFile exercises the loader runUp calls: an absent
// config file is not fatal, the CLI flags are merged on top of the defaults,
// and the result is what validation then runs against. Without the flag the
// merged config has no base URL; with it, the file-less run validates.
func TestLoadMergedConfig_AbsentFile(t *testing.T) {
	oldAPIURL := apiURL
	t.Cleanup(func() { apiURL = oldAPIURL })

	apiURL = ""
	cfg, found, err := loadMergedConfig("/nonexistent/path/config.yaml")
	if err != nil {
		t.Fatalf("loadMergedConfig for an absent file should not fail, got: %v", err)
	}
	if found {
		t.Error("found = true, want false for an absent config file")
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() = nil, want an error for a missing base URL")
	} else if err.Error() != "api: config: BaseURL is required" {
		t.Errorf("Validate() error = %q, want %q", err.Error(), "api: config: BaseURL is required")
	}

	apiURL = "https://api.example.com"
	cfg, _, err = loadMergedConfig("/nonexistent/path/config.yaml")
	if err != nil {
		t.Fatalf("loadMergedConfig: %v", err)
	}
	if cfg.API.BaseURL != apiURL {
		t.Errorf("API.BaseURL = %q, want the --api value %q", cfg.API.BaseURL, apiURL)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate() = %v, want nil for a config-less run with --api", err)
	}
}

func TestMeshMTUProbe(t *testing.T) {
	if probe := meshMTUProbe(nat.Config{Enabled: false}, nat.NewServerList([]string{"127.0.0.1:1"})); probe != nil {
		t.Error("meshMTUProbe(nat.enabled false) returned a probe, want nil")
	}

	servers := nat.NewServerList([]string{"127.0.0.1:1"})
	probe := meshMTUProbe(nat.Config{Enabled: true}, servers)
	if probe == nil {
		t.Fatal("meshMTUProbe(nat.enabled true) = nil, want a probe")
	}
	// A cancelled context ends the round before anything is sent. Its error
	// comes back only when the closure hands its context to the probe.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := probe(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("probe(cancelled ctx) error = %v, want context.Canceled", err)
	}

	// With a live context the round goes to the configured server, and the
	// error names it. Nothing listens on port 1, so loopback refuses the
	// probes at once; on Windows, where Go turns UDP's connection resets
	// off, the round runs out its timeout instead.
	want := nat.ErrMTUProbeInconclusive.Error() + ": 127.0.0.1:1: "
	if _, err := probe(context.Background()); !errors.Is(err, nat.ErrMTUProbeInconclusive) {
		t.Errorf("probe() error = %v, want nat.ErrMTUProbeInconclusive", err)
	} else if !strings.HasPrefix(err.Error(), want) {
		t.Errorf("probe() error = %q, want it to start with %q", err, want)
	}

	// The probe reads the list at the start of each round: a list stored
	// after the probe was built is the one the next round asks.
	servers.Store([]string{"127.0.0.1:2"})
	want = nat.ErrMTUProbeInconclusive.Error() + ": 127.0.0.1:2: "
	if _, err := probe(context.Background()); !errors.Is(err, nat.ErrMTUProbeInconclusive) {
		t.Errorf("probe() after Store error = %v, want nat.ErrMTUProbeInconclusive", err)
	} else if !strings.HasPrefix(err.Error(), want) {
		t.Errorf("probe() after Store error = %q, want it to start with %q", err, want)
	}

	// A server that never answers holds every probe until the round's
	// timeout ends it, which must be nat.MTUProbeTimeout. The context runs
	// out after that plus a 2s margin, so a closure that gave the round a
	// longer timeout fails here at the margin rather than when its own
	// timeout ends.
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	addr := silent.LocalAddr().String()

	probe = meshMTUProbe(nat.Config{Enabled: true}, nat.NewServerList([]string{addr}))
	bound := nat.MTUProbeTimeout + 2*time.Second
	ctx, cancel = context.WithTimeout(context.Background(), bound)
	defer cancel()
	start := time.Now()
	_, err = probe(ctx)
	if elapsed := time.Since(start); elapsed >= bound {
		t.Errorf("probe(silent server) took %v, want under %v (nat.MTUProbeTimeout plus a 2s margin)", elapsed, bound)
	}
	want = nat.ErrMTUProbeInconclusive.Error() + ": " + addr + ": "
	if !errors.Is(err, nat.ErrMTUProbeInconclusive) {
		t.Errorf("probe(silent server) error = %v, want nat.ErrMTUProbeInconclusive", err)
	} else if !strings.HasPrefix(err.Error(), want) {
		t.Errorf("probe(silent server) error = %q, want it to start with %q", err, want)
	}
}

func TestBuildHeartbeatRequest(t *testing.T) {
	platform := api.NodePlatform{OS: "linux", Arch: "amd64"}
	direct := api.ControlPlanePath{Kind: api.ControlPlanePathDirect}

	t.Run("nil NAT info yields empty non-nil summary", func(t *testing.T) {
		req := buildHeartbeatRequest("checksum-abc", "1.2.3", nil, nil, nil, platform, direct)

		if req.NATSummary == nil {
			t.Fatal("NATSummary = nil, want non-nil empty map")
		}
		if len(req.NATSummary) != 0 {
			t.Errorf("NATSummary = %v, want empty", req.NATSummary)
		}

		data, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if !strings.Contains(string(data), `"nat_summary":{}`) {
			t.Errorf("marshaled request should contain nat_summary as {}, got: %s", data)
		}
		if strings.Contains(string(data), `"nat_summary":null`) {
			t.Errorf("marshaled request must not contain nat_summary as null, got: %s", data)
		}

		if req.ClientNow.IsZero() {
			t.Error("ClientNow is zero, want a fresh timestamp")
		}
		if req.ClientNow.Location() != time.UTC {
			t.Errorf("ClientNow location = %v, want UTC", req.ClientNow.Location())
		}
		if req.BinaryChecksum != "checksum-abc" {
			t.Errorf("BinaryChecksum = %q, want %q", req.BinaryChecksum, "checksum-abc")
		}
		if req.BinaryVersion != "1.2.3" {
			t.Errorf("BinaryVersion = %q, want %q", req.BinaryVersion, "1.2.3")
		}
	})

	t.Run("populated NAT info maps through Wire", func(t *testing.T) {
		req := buildHeartbeatRequest("checksum-abc", "1.2.3", &nat.DiscoveryResult{
			Endpoint: "203.0.113.9:51820",
			NATType:  nat.NATNone,
		}, nil, nil, platform, direct)

		if got := req.NATSummary["endpoint"]; got != "203.0.113.9:51820" {
			t.Errorf("summary endpoint = %v, want %q", got, "203.0.113.9:51820")
		}
		// NATNone maps through Wire() to the full_cone traversal posture.
		if got := req.NATSummary["nat_type"]; got != "full_cone" {
			t.Errorf("summary nat_type = %v, want %q", got, "full_cone")
		}
	})

	// A node that declares a feature sends the list; one that declares none
	// sends the four required members with platform and control_plane_path.
	t.Run("features are declared, and nil leaves the member off", func(t *testing.T) {
		declared := buildHeartbeatRequest("checksum-abc", "1.2.3", nil, []string{api.FeatureMeshReaddress}, nil, platform, direct)
		data, err := json.Marshal(declared)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		var keys map[string]json.RawMessage
		if err := json.Unmarshal(data, &keys); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if got := string(keys["features"]); got != `["mesh_readdress"]` {
			t.Errorf("features = %s, want [\"mesh_readdress\"] (body: %s)", got, data)
		}

		none := buildHeartbeatRequest("checksum-abc", "1.2.3", nil, nil, nil, platform, direct)
		data, err = json.Marshal(none)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		keys = nil
		if err := json.Unmarshal(data, &keys); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if _, ok := keys["features"]; ok {
			t.Errorf("a request without features carries the key: %s", data)
		}
		if len(keys) != 6 {
			t.Errorf("a request without features has %d keys, want the four required members with platform and control_plane_path: %s", len(keys), data)
		}
	})

	// A guard's report is the forwarding_blocked member as the guard sorted
	// it. Without a guard, as off Linux, or while nothing is blocked, the
	// request carries the four required members with platform and
	// control_plane_path, and no forwarding_blocked.
	t.Run("forwarding_blocked carries the guard's report, and a nil guard leaves the member off", func(t *testing.T) {
		guard := &recordingHostFirewallGuard{blocked: []api.ForwardingBlocked{
			{
				Path: api.ForwardingPathAreaTransit, In: "plexd0", Out: "plexd0",
				Backend: api.ForwardingBackendNftables, Table: "ip filter", Chain: "FORWARD",
				Reason: api.ForwardingBlockedOpeningDisabled,
			},
			{
				Path: api.ForwardingPathUserAccess, ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", In: "plexd0", Out: "wg-ua-a0a0a0e1",
				Backend: api.ForwardingBackendIptablesLegacy, Table: "filter", Chain: "FORWARD",
				Reason: api.ForwardingBlockedLegacyBackend,
			},
		}}
		req := buildHeartbeatRequest("checksum-abc", "1.2.3", nil, nil, blockedOf(guard), platform, direct)
		if !reflect.DeepEqual(req.ForwardingBlocked, guard.blocked) {
			t.Errorf("ForwardingBlocked = %+v, want the guard's %+v", req.ForwardingBlocked, guard.blocked)
		}
		data, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		var keys map[string]json.RawMessage
		if err := json.Unmarshal(data, &keys); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		want := `[{"path":"area_transit","in":"plexd0","out":"plexd0","backend":"nftables","table":"ip filter","chain":"FORWARD","reason":"opening_disabled"},` +
			`{"path":"user_access","id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1","in":"plexd0","out":"wg-ua-a0a0a0e1","backend":"iptables_legacy","table":"filter","chain":"FORWARD","reason":"legacy_backend"}]`
		if got := string(keys["forwarding_blocked"]); got != want {
			t.Errorf("forwarding_blocked = %s, want %s", got, want)
		}

		for name, guard := range map[string]hostFirewallGuard{
			"no guard":        nil,
			"nothing blocked": &recordingHostFirewallGuard{},
		} {
			req := buildHeartbeatRequest("checksum-abc", "1.2.3", nil, nil, blockedOf(guard), platform, direct)
			data, err := json.Marshal(req)
			if err != nil {
				t.Fatalf("%s: marshal: %v", name, err)
			}
			keys = nil
			if err := json.Unmarshal(data, &keys); err != nil {
				t.Fatalf("%s: unmarshal: %v", name, err)
			}
			if _, ok := keys["forwarding_blocked"]; ok || len(keys) != 6 {
				t.Errorf("%s: request = %s, want the six members without forwarding_blocked", name, data)
			}
		}
	})

	// The platform read at start and the client's path go out as passed, on
	// every request.
	t.Run("platform and control_plane_path are set as passed", func(t *testing.T) {
		arm := api.NodePlatform{OS: "linux", Arch: "arm64"}
		proxy := api.ControlPlanePath{Kind: api.ControlPlanePathProxy}
		req := buildHeartbeatRequest("checksum-abc", "1.2.3", nil, nil, nil, arm, proxy)
		if req.Platform == nil || *req.Platform != arm {
			t.Errorf("Platform = %+v, want %+v", req.Platform, arm)
		}
		if req.ControlPlanePath == nil || *req.ControlPlanePath != proxy {
			t.Errorf("ControlPlanePath = %+v, want %+v", req.ControlPlanePath, proxy)
		}
	})
}

// signRotationEnvelope builds an envelope signed the way the control plane
// signs one, over the SHA-512 digest of its canonical bytes, with the given key
// and key id, used to prove which key the verifier accepts.
func signRotationEnvelope(t *testing.T, priv ed25519.PrivateKey, keyID string) api.Envelope {
	t.Helper()
	env := api.Envelope{
		ID:       "evt-rot-1",
		Type:     api.EventPolicyUpdated,
		Scope:    "domain:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1",
		KeyID:    keyID,
		IssuedAt: time.Now().UTC(),
		Payload:  json.RawMessage(`{}`),
	}
	msg, err := api.SignedMessage(env)
	if err != nil {
		t.Fatalf("signed message: %v", err)
	}
	env.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
	return env
}

func TestSigningKeyRotatedHandler(t *testing.T) {
	oldPub, oldPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("valid rotation installs new key id", func(t *testing.T) {
		verifier := api.NewEd25519Verifier("kid-old", oldPub)
		newPub, newPriv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		rot := api.SigningKeyRotation{
			KeyID:     "kid-new",
			PublicKey: base64.StdEncoding.EncodeToString(newPub),
		}
		payload, err := json.Marshal(rot)
		if err != nil {
			t.Fatal(err)
		}
		if err := signingKeyRotatedHandler(verifier, logger)(context.Background(), api.Envelope{Payload: payload}); err != nil {
			t.Fatalf("handler returned error: %v", err)
		}
		if err := verifier.Verify(context.Background(), signRotationEnvelope(t, newPriv, "kid-new")); err != nil {
			t.Errorf("envelope under new kid failed to verify: %v", err)
		}
	})

	t.Run("malformed payload leaves keys unchanged", func(t *testing.T) {
		verifier := api.NewEd25519Verifier("kid-old", oldPub)
		err := signingKeyRotatedHandler(verifier, logger)(context.Background(), api.Envelope{Payload: json.RawMessage(`not-json`)})
		if err == nil {
			t.Fatal("expected wrapped error for malformed payload, got nil")
		}
		if err := verifier.Verify(context.Background(), signRotationEnvelope(t, oldPriv, "kid-old")); err != nil {
			t.Errorf("envelope under old kid failed to verify after malformed rotation: %v", err)
		}
	})
}

// signingKeyFixture is a verifier seeded the way plexd up seeds it, from the
// identity seedIdentity writes, plus the handler under test over dataDir.
type signingKeyFixture struct {
	verifier *api.Ed25519Verifier
	rec      *recordingHandler
	handle   func(*api.NodeStateSigningKey)
}

func newSigningKeyFixture(t *testing.T, dataDir string) signingKeyFixture {
	t.Helper()
	pub, err := base64.StdEncoding.DecodeString(upTestSigningKey)
	if err != nil {
		t.Fatal(err)
	}
	verifier := api.NewEd25519Verifier(upTestSigningKID, ed25519.PublicKey(pub))
	rec := newRecordingHandler()
	handler := signingKeyDispatchHandler(verifier, dataDir, api.NodeStateSigningKey{
		KeyID:     upTestSigningKID,
		PublicKey: upTestSigningKey,
	}, slog.New(rec))
	return signingKeyFixture{
		verifier: verifier,
		rec:      rec,
		handle: func(key *api.NodeStateSigningKey) {
			handler(context.Background(), &api.NodeStateSnapshot{SigningKey: key})
		},
	}
}

func TestSigningKeyDispatchHandler(t *testing.T) {
	newPub, newPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	newKey := &api.NodeStateSigningKey{KeyID: "kid-new", PublicKey: base64.StdEncoding.EncodeToString(newPub)}
	const (
		installed = "installed signing key from state pull"
		rejected  = "signing key from state pull rejected"
		retrying  = "signing key not persisted; retrying on the next pull"
	)

	t.Run("a null block changes nothing", func(t *testing.T) {
		dataDir := t.TempDir()
		seedIdentity(t, dataDir, upTestNodeID, upTestNSK)
		before, err := os.ReadFile(filepath.Join(dataDir, "identity.json"))
		if err != nil {
			t.Fatal(err)
		}
		f := newSigningKeyFixture(t, dataDir)

		f.handle(nil)

		if got := f.verifier.TrustedKeys(time.Now()); len(got) != 1 || base64.StdEncoding.EncodeToString(got[0]) != upTestSigningKey {
			t.Errorf("TrustedKeys = %v, want only the registration key", got)
		}
		after, err := os.ReadFile(filepath.Join(dataDir, "identity.json"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Error("identity.json changed on a null block")
		}
		if n := f.rec.countAt(slog.LevelInfo) + f.rec.countAt(slog.LevelWarn); n != 0 {
			t.Errorf("logged %d Info or Warn records, want none", n)
		}
	})

	t.Run("a new key is installed and persisted once", func(t *testing.T) {
		dataDir := t.TempDir()
		seedIdentity(t, dataDir, upTestNodeID, upTestNSK)
		f := newSigningKeyFixture(t, dataDir)

		f.handle(newKey)

		attrs := f.rec.attrsOf(slog.LevelInfo, installed)
		if attrs == nil || attrs["key_id"] != "kid-new" || attrs["public_key"] != newKey.PublicKey {
			t.Errorf("Info %q attrs = %v, want key_id kid-new and the base64 public_key", installed, attrs)
		}
		if err := f.verifier.Verify(context.Background(), signRotationEnvelope(t, newPriv, "kid-new")); err != nil {
			t.Errorf("envelope under the installed key: %v", err)
		}
		err := f.verifier.Verify(context.Background(), signRotationEnvelope(t, otherPriv, upTestSigningKID))
		if err == nil || err.Error() != "api: verifier: unknown signing key id" {
			t.Errorf("envelope under the registration key id: error = %v, want unknown signing key id", err)
		}
		id, err := registration.LoadIdentity(dataDir)
		if err != nil {
			t.Fatalf("LoadIdentity: %v", err)
		}
		if id.SigningKeyID != "kid-new" || id.SigningPublicKey != newKey.PublicKey {
			t.Errorf("persisted pair = (%q, %q), want the installed key", id.SigningKeyID, id.SigningPublicKey)
		}

		f.handle(newKey)
		if n := f.rec.count(slog.LevelInfo, installed); n != 1 {
			t.Errorf("Info %q logged %d times over two identical pulls, want 1", installed, n)
		}
	})

	t.Run("an invalid key is refused and logged once per value", func(t *testing.T) {
		dataDir := t.TempDir()
		seedIdentity(t, dataDir, upTestNodeID, upTestNSK)
		f := newSigningKeyFixture(t, dataDir)
		bad := &api.NodeStateSigningKey{KeyID: "kid-bad", PublicKey: "AAAA"}

		f.handle(bad)
		f.handle(bad)
		if n := f.rec.count(slog.LevelWarn, rejected); n != 1 {
			t.Errorf("Warn %q logged %d times over two identical pulls, want 1", rejected, n)
		}
		if got := f.verifier.TrustedKeys(time.Now()); len(got) != 1 || base64.StdEncoding.EncodeToString(got[0]) != upTestSigningKey {
			t.Errorf("TrustedKeys = %v, want the registration key untouched", got)
		}

		f.handle(&api.NodeStateSigningKey{KeyID: "kid-bad", PublicKey: "BBBB"})
		if n := f.rec.count(slog.LevelWarn, rejected); n != 2 {
			t.Errorf("Warn %q logged %d times after a different invalid key, want 2", rejected, n)
		}
	})

	t.Run("a failed persist is retried on every pull", func(t *testing.T) {
		dataDir := t.TempDir() // no identity yet, so the commit fails
		f := newSigningKeyFixture(t, dataDir)

		f.handle(newKey)
		if n := f.rec.count(slog.LevelInfo, installed); n != 1 {
			t.Fatalf("Info %q logged %d times, want 1: the key installs even when it cannot be persisted", installed, n)
		}
		if n := f.rec.count(slog.LevelWarn, retrying); n != 1 {
			t.Fatalf("Warn %q logged %d times, want 1", retrying, n)
		}

		f.handle(newKey)
		if n := f.rec.count(slog.LevelWarn, retrying); n != 2 {
			t.Errorf("Warn %q logged %d times after a second pull, want 2", retrying, n)
		}
		if n := f.rec.count(slog.LevelInfo, installed); n != 1 {
			t.Errorf("Info %q logged %d times after a second pull, want still 1", installed, n)
		}

		seedIdentity(t, dataDir, upTestNodeID, upTestNSK)
		f.handle(newKey)
		if n := f.rec.count(slog.LevelWarn, retrying); n != 2 {
			t.Errorf("Warn %q logged %d times after the identity appeared, want still 2", retrying, n)
		}
		if n := f.rec.count(slog.LevelInfo, installed); n != 1 {
			t.Errorf("Info %q logged %d times after the identity appeared, want still 1", installed, n)
		}
		id, err := registration.LoadIdentity(dataDir)
		if err != nil {
			t.Fatalf("LoadIdentity: %v", err)
		}
		if id.SigningKeyID != "kid-new" {
			t.Errorf("persisted key id = %q, want kid-new", id.SigningKeyID)
		}
	})
}

// A pull that carries the persisted key with the statements that lead to it
// neither commits nor logs: key_changes prove a key, they are not part of
// it. A rejected key is logged once whatever statements come with it.
func TestSigningKeyDispatchHandler_KeyChangesDoNotCount(t *testing.T) {
	const rejected = "signing key from state pull rejected"
	statement := func(id string) api.Envelope {
		return api.Envelope{ID: id, Type: api.EventTypeSigningKeyChange, KeyID: "kid-older", Payload: json.RawMessage(`{}`), Signature: "AAAA"}
	}
	dataDir := t.TempDir()
	seedIdentity(t, dataDir, upTestNodeID, upTestNSK)
	path := filepath.Join(dataDir, "identity.json")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	f := newSigningKeyFixture(t, dataDir)

	f.handle(&api.NodeStateSigningKey{KeyID: upTestSigningKID, PublicKey: upTestSigningKey, KeyChanges: []api.Envelope{statement("st-1")}})
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Error("identity.json was written again for the persisted key")
	}
	if n := f.rec.countAt(slog.LevelInfo) + f.rec.countAt(slog.LevelWarn); n != 0 {
		t.Errorf("logged %d Info or Warn records, want none", n)
	}

	f.handle(&api.NodeStateSigningKey{KeyID: "kid-bad", PublicKey: "AAAA", KeyChanges: []api.Envelope{statement("st-1")}})
	f.handle(&api.NodeStateSigningKey{KeyID: "kid-bad", PublicKey: "AAAA", KeyChanges: []api.Envelope{statement("st-1"), statement("st-2")}})
	if n := f.rec.count(slog.LevelWarn, rejected); n != 1 {
		t.Errorf("Warn %q logged %d times for one key with other statements, want 1", rejected, n)
	}
}

// TestDeliveryModePublisher verifies the publisher surfaces the delivery mode as
// the delivery_mode metadata key, that a later transition overwrites it, and
// that it is held apart from the snapshot-owned metadata map so a reconcile that
// rewrites that map cannot drop it.
func TestDeliveryModePublisher(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cache := nodeapi.NewStateCache(t.TempDir(), logger)

	// Seed an unrelated metadata key the publisher must preserve.
	cache.UpdateMetadata(map[string]string{"region": "eu-central"})

	publish := deliveryModePublisher(cache, logger)

	publish(api.DeliveryModePullOnly)
	if got, _ := cache.GetMetadataKey("delivery_mode"); got != "pull_only" {
		t.Errorf("delivery_mode = %q, want pull_only", got)
	}
	if got := cache.GetMetadata()["region"]; got != "eu-central" {
		t.Errorf("pre-existing region key = %q, want eu-central (must survive)", got)
	}

	// A reconcile that rewrites the snapshot metadata must not drop delivery_mode.
	cache.UpdateMetadata(map[string]string{"env": "prod"})
	if got, _ := cache.GetMetadataKey("delivery_mode"); got != "pull_only" {
		t.Errorf("delivery_mode after metadata rewrite = %q, want pull_only", got)
	}

	publish(api.DeliveryModeStreaming)
	if got, _ := cache.GetMetadataKey("delivery_mode"); got != "streaming" {
		t.Errorf("delivery_mode after update = %q, want streaming", got)
	}
}

// TestCredentialRefusedPublisher verifies the heartbeat's credential-refused
// callback gates the shared client, surfaces the refusal as the
// control_plane_credential metadata key and as its own readiness reason, and
// that an accepted credential lifts all three again. Without a health listener
// the client and the cache still follow.
func TestCredentialRefusedPublisher(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	newClient := func(t *testing.T) *api.ControlPlane {
		t.Helper()
		client, err := api.NewControlPlane(api.Config{BaseURL: "https://api.example.com"}, "test", discardLogger())
		if err != nil {
			t.Fatalf("create client: %v", err)
		}
		return client
	}
	assertMark := func(t *testing.T, client *api.ControlPlane, cache *nodeapi.StateCache, refused bool) {
		t.Helper()
		if got := client.CredentialRefused(); got != refused {
			t.Errorf("client.CredentialRefused() = %v, want %v", got, refused)
		}
		got, ok := cache.GetMetadataKey("control_plane_credential")
		if refused && (got != "refused" || !ok) {
			t.Errorf("control_plane_credential = (%q, %v), want (refused, true)", got, ok)
		}
		if !refused && ok {
			t.Errorf("control_plane_credential = %q, want the key absent", got)
		}
	}

	t.Run("with a health listener", func(t *testing.T) {
		client := newClient(t)
		cache := nodeapi.NewStateCache(t.TempDir(), logger)
		healthSrv := health.NewServer(health.Config{}, logger)
		// Every condition readiness checks ahead of the credential holds, so
		// the refusal is the only reason it can fail.
		healthSrv.SetRegistered()
		healthSrv.SetDataPlaneReady()
		readyz := func() (int, string) {
			rec := httptest.NewRecorder()
			healthSrv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			return rec.Code, rec.Body.String()
		}

		publish := credentialRefusedPublisher(client, cache, healthSrv)

		publish(true)
		assertMark(t, client, cache, true)
		if code, body := readyz(); code != http.StatusServiceUnavailable || body != "not ready: node credential refused\n" {
			t.Errorf("/readyz = %d %q, want 503 %q", code, body, "not ready: node credential refused\n")
		}

		publish(false)
		assertMark(t, client, cache, false)
		if code, body := readyz(); code != http.StatusOK {
			t.Errorf("/readyz = %d %q after the credential was accepted again, want 200", code, body)
		}
	})

	t.Run("without a health listener", func(t *testing.T) {
		client := newClient(t)
		cache := nodeapi.NewStateCache(t.TempDir(), logger)

		publish := credentialRefusedPublisher(client, cache, nil)

		publish(true)
		assertMark(t, client, cache, true)
		publish(false)
		assertMark(t, client, cache, false)
	})
}

// stubSystemReader stands in for a platform reader so systemCollectors can be
// exercised on every operating system.
type stubSystemReader struct{}

func (stubSystemReader) ReadStats(context.Context) (*metrics.SystemStats, error) {
	return &metrics.SystemStats{}, nil
}

// TestSystemCollectors covers both platform shapes. A node with a reader gets
// the node_resources collector; a node without one (up_other.go) gets no
// collector at all, because a collector built around a nil reader would
// dereference it on every cycle.
func TestSystemCollectors(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	if got := systemCollectors(nil, logger); got != nil {
		t.Errorf("systemCollectors(nil) = %v, want no collector", got)
	}

	got := systemCollectors(stubSystemReader{}, logger)
	if len(got) != 1 {
		t.Fatalf("systemCollectors(reader) returned %d collectors, want 1", len(got))
	}
	if _, ok := got[0].(*metrics.SystemCollector); !ok {
		t.Errorf("systemCollectors(reader)[0] = %T, want *metrics.SystemCollector", got[0])
	}
}

// Node IDs for the tunnel stats tests, chosen so that sorting by node ID puts
// handshakePeerID first.
const (
	handshakePeerID   = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1"
	noHandshakePeerID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2"
)

// newIndexedWGManager returns a Manager over ctrl whose peer index maps
// handshakePeerID to keyA and noHandshakePeerID to keyB, the way the reconcile
// handler leaves it after adding both peers.
func newIndexedWGManager(t *testing.T, ctrl wireguard.WGController, keyA, keyB [32]byte) *wireguard.Manager {
	t.Helper()
	mgr := wireguard.NewManager(ctrl, wireguard.Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for _, peer := range []api.Peer{
		{ID: handshakePeerID, PublicKey: base64.StdEncoding.EncodeToString(keyA[:])},
		{ID: noHandshakePeerID, PublicKey: base64.StdEncoding.EncodeToString(keyB[:])},
	} {
		if err := mgr.AddPeer(peer); err != nil {
			t.Fatalf("AddPeer(%s): %v", peer.ID, err)
		}
	}
	return mgr
}

// The tunnel_health group is fed from the device read the handshake reporter
// also uses. A peer that never completed a handshake is kept and reported as
// not succeeded, because that is the peer an operator is looking for; packet
// loss is reported as the "no measurement" value, because plexd measures none.
func TestWGTunnelStatsReader_ReadTunnelStats(t *testing.T) {
	keyA := [32]byte(bytes.Repeat([]byte{0xa1}, 32))
	keyB := [32]byte(bytes.Repeat([]byte{0xb2}, 32))

	t.Run("maps each mesh peer", func(t *testing.T) {
		handshake := time.Date(2026, 10, 21, 9, 30, 0, 0, time.UTC)
		ctrl := &statsWGController{peers: []wireguard.PeerStat{
			// No handshake yet: the device has only sent initiations.
			{PublicKey: keyB, TxBytes: 148},
			{
				PublicKey:     keyA,
				Endpoint:      netip.MustParseAddrPort("198.51.100.7:51820"),
				LastHandshake: handshake,
				RxBytes:       4096,
				TxBytes:       2048,
			},
		}}
		reader := &wgTunnelStatsReader{mgr: newIndexedWGManager(t, ctrl, keyA, keyB)}

		got, err := reader.ReadTunnelStats(context.Background())
		if err != nil {
			t.Fatalf("ReadTunnelStats() error = %v", err)
		}
		want := []metrics.TunnelStats{
			{
				PeerID:             handshakePeerID,
				LastHandshakeTime:  handshake,
				RxBytes:            4096,
				TxBytes:            2048,
				HandshakeSucceeded: true,
				PacketLossPercent:  -1,
			},
			{
				PeerID:             noHandshakePeerID,
				TxBytes:            148,
				HandshakeSucceeded: false,
				PacketLossPercent:  -1,
			},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("ReadTunnelStats() = %+v, want %+v", got, want)
		}
		if !got[1].LastHandshakeTime.IsZero() {
			t.Errorf("LastHandshakeTime of a peer without a handshake = %v, want the zero time", got[1].LastHandshakeTime)
		}
	})

	t.Run("empty device", func(t *testing.T) {
		reader := &wgTunnelStatsReader{mgr: newIndexedWGManager(t, &statsWGController{}, keyA, keyB)}

		got, err := reader.ReadTunnelStats(context.Background())
		if err != nil {
			t.Fatalf("ReadTunnelStats() error = %v", err)
		}
		if got == nil || len(got) != 0 {
			t.Errorf("ReadTunnelStats() = %#v, want an empty slice", got)
		}
	})

	t.Run("read error is wrapped", func(t *testing.T) {
		readErr := errors.New("netlink dump interrupted")
		mgr := newIndexedWGManager(t, &statsWGController{err: readErr}, keyA, keyB)
		_, cause := mgr.MeshPeerStats()
		if cause == nil {
			t.Fatal("MeshPeerStats() error = nil, want the read error")
		}
		reader := &wgTunnelStatsReader{mgr: mgr}

		got, err := reader.ReadTunnelStats(context.Background())
		if err == nil {
			t.Fatalf("ReadTunnelStats() = %+v, want an error", got)
		}
		if want := "plexd up: tunnel stats: " + cause.Error(); err.Error() != want {
			t.Errorf("ReadTunnelStats() error = %q, want %q", err, want)
		}
		if !errors.Is(err, readErr) {
			t.Errorf("ReadTunnelStats() error = %v, want it to wrap %v", err, readErr)
		}
	})

	t.Run("controller without a stats reader", func(t *testing.T) {
		reader := &wgTunnelStatsReader{mgr: newIndexedWGManager(t, setupRefusingWGController{}, keyA, keyB)}

		_, err := reader.ReadTunnelStats(context.Background())
		if !errors.Is(err, wireguard.ErrPeerStatsUnsupported) {
			t.Errorf("ReadTunnelStats() error = %v, want it to wrap %v", err, wireguard.ErrPeerStatsUnsupported)
		}
		if err != nil && !strings.HasPrefix(err.Error(), "plexd up: tunnel stats: ") {
			t.Errorf("ReadTunnelStats() error = %q, want the plexd up: tunnel stats: prefix", err)
		}
	})
}

// stubTunnelReader answers with a fixed set of peers and counts its reads, so
// the collector order can be pinned without a WireGuard device.
type stubTunnelReader struct {
	stats []metrics.TunnelStats
	reads int
}

func (r *stubTunnelReader) ReadTunnelStats(context.Context) ([]metrics.TunnelStats, error) {
	r.reads++
	return r.stats, nil
}

// TestBuildMetricsCollectors pins which collectors a node runs and in which
// order: the tunnel collector only when WireGuard came up, the node_resources
// collector only on a platform with a system reader, and the agent stats
// collector always, last.
func TestBuildMetricsCollectors(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	tests := []struct {
		name         string
		tunnelReader metrics.TunnelStatsReader
		sysReader    metrics.SystemReader
		want         []string
	}{
		{
			name:         "tunnel and system readers",
			tunnelReader: &stubTunnelReader{},
			sysReader:    stubSystemReader{},
			want:         []string{"*metrics.TunnelCollector", "*metrics.SystemCollector", "*metrics.AgentStatsCollector"},
		},
		{
			name:      "no tunnel reader",
			sysReader: stubSystemReader{},
			want:      []string{"*metrics.SystemCollector", "*metrics.AgentStatsCollector"},
		},
		{
			name: "neither reader",
			want: []string{"*metrics.AgentStatsCollector"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildMetricsCollectors(tt.tunnelReader, tt.sysReader, time.Now(), logger)
			types := make([]string, len(got))
			for i, c := range got {
				types[i] = fmt.Sprintf("%T", c)
			}
			if !reflect.DeepEqual(types, tt.want) {
				t.Errorf("buildMetricsCollectors() = %v, want %v", types, tt.want)
			}
		})
	}
}

// groupRecordingReporter records the group of every point the metrics manager
// reports, in the order it reports them.
type groupRecordingReporter struct{ groups []string }

func (r *groupRecordingReporter) ReportMetrics(_ context.Context, _ string, batch api.MetricBatch) error {
	for _, p := range batch {
		r.groups = append(r.groups, p.Group)
	}
	return nil
}

// cancelingCollector collects nothing and cancels the context the metrics
// manager runs under. Appended after the collectors under test, it ends Run
// after exactly one collect cycle: the manager then flushes on ctx.Done.
type cancelingCollector struct{ cancel context.CancelFunc }

func (c cancelingCollector) Collect(context.Context) ([]api.MetricPoint, error) {
	c.cancel()
	return nil, nil
}

// A node with more peers than the metrics buffer holds per report window has
// to lose tunnel points, not its node_resources and agent_stats points. With a
// batch size of 1 the buffer keeps two points, so one collect cycle over five
// peers overflows it and the flush on shutdown shows which two survived.
//
// The context is cancelled at the end of the first cycle rather than before
// Run: AgentStatsCollector refuses a cancelled context, so an already-cancelled
// one would drop the agent point for a reason that has nothing to do with the
// trim, and the flush would show the last tunnel point beside the system one.
// The trailing collector adds no point, so the buffer it leaves is the one the
// collectors under test built.
func TestBuildMetricsCollectors_TrimDropsTunnelPointsFirst(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	peers := make([]metrics.TunnelStats, 5)
	for i := range peers {
		peers[i] = metrics.TunnelStats{PeerID: fmt.Sprintf("peer-%d", i), PacketLossPercent: -1}
	}
	tunnelReader := &stubTunnelReader{stats: peers}
	reporter := &groupRecordingReporter{}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := metrics.Config{Enabled: true, CollectInterval: time.Hour, ReportInterval: time.Hour, BatchSize: 1}
	collectors := buildMetricsCollectors(tunnelReader, stubSystemReader{}, time.Now(), logger)
	collectors = append(collectors, cancelingCollector{cancel: cancel})
	mgr := metrics.NewManager(cfg, collectors, reporter, "node", logger)
	if err := mgr.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() = %v, want context.Canceled", err)
	}

	if tunnelReader.reads != 1 {
		t.Fatalf("tunnel reader read %d times, want once: the cycle must collect the tunnel points it then trims", tunnelReader.reads)
	}
	if want := []string{metrics.GroupSystem, metrics.GroupAgent}; !reflect.DeepEqual(reporter.groups, want) {
		t.Errorf("reported groups = %v, want %v", reporter.groups, want)
	}
}

// TestApplyEnvOverrides_NodeAPI locks down the node-API branches of
// applyEnvOverrides: the three working overrides (socket, http_enabled,
// http_listen) and a regression guard proving the removed
// PLEXD_NODE_API_ENABLED variable is no longer read. Every subtest pins all
// four variables via t.Setenv so ambient CI values cannot leak in; t.Setenv
// restores the environment on cleanup and forbids t.Parallel, so none is used.
func TestApplyEnvOverrides_NodeAPI(t *testing.T) {
	t.Run("happy path", func(t *testing.T) {
		t.Setenv("PLEXD_NODE_API_ENABLED", "")
		t.Setenv("PLEXD_NODE_API_SOCKET", "/tmp/x.sock")
		t.Setenv("PLEXD_NODE_API_HTTP_ENABLED", "1")
		t.Setenv("PLEXD_NODE_API_HTTP_LISTEN", "127.0.0.1:9999")

		cfg := agent.AgentConfig{}
		applyEnvOverrides(&cfg)

		if cfg.NodeAPI.SocketPath != "/tmp/x.sock" {
			t.Errorf("SocketPath = %q, want %q", cfg.NodeAPI.SocketPath, "/tmp/x.sock")
		}
		if cfg.NodeAPI.HTTPEnabled != true {
			t.Errorf("HTTPEnabled = %v, want true", cfg.NodeAPI.HTTPEnabled)
		}
		if cfg.NodeAPI.HTTPListen != "127.0.0.1:9999" {
			t.Errorf("HTTPListen = %q, want %q", cfg.NodeAPI.HTTPListen, "127.0.0.1:9999")
		}
	})

	t.Run("http_enabled coercion", func(t *testing.T) {
		tests := []struct {
			value string
			want  bool
		}{
			{"true", true},
			{"1", true},
			{"false", false},
			{"0", false},
			{"yes", false},
		}
		for _, tt := range tests {
			t.Run(tt.value, func(t *testing.T) {
				t.Setenv("PLEXD_NODE_API_ENABLED", "")
				t.Setenv("PLEXD_NODE_API_SOCKET", "")
				t.Setenv("PLEXD_NODE_API_HTTP_ENABLED", tt.value)
				t.Setenv("PLEXD_NODE_API_HTTP_LISTEN", "")

				cfg := agent.AgentConfig{}
				applyEnvOverrides(&cfg)

				if cfg.NodeAPI.HTTPEnabled != tt.want {
					t.Errorf("HTTPEnabled for %q = %v, want %v", tt.value, cfg.NodeAPI.HTTPEnabled, tt.want)
				}
			})
		}
	})

	t.Run("empty values leave zero config", func(t *testing.T) {
		t.Setenv("PLEXD_NODE_API_ENABLED", "")
		t.Setenv("PLEXD_NODE_API_SOCKET", "")
		t.Setenv("PLEXD_NODE_API_HTTP_ENABLED", "")
		t.Setenv("PLEXD_NODE_API_HTTP_LISTEN", "")

		cfg := agent.AgentConfig{}
		applyEnvOverrides(&cfg)

		if cfg.NodeAPI != (nodeapi.Config{}) {
			t.Errorf("NodeAPI = %+v, want zero value", cfg.NodeAPI)
		}
	})

	t.Run("removed PLEXD_NODE_API_ENABLED is inert", func(t *testing.T) {
		t.Setenv("PLEXD_NODE_API_ENABLED", "false")
		t.Setenv("PLEXD_NODE_API_SOCKET", "")
		t.Setenv("PLEXD_NODE_API_HTTP_ENABLED", "")
		t.Setenv("PLEXD_NODE_API_HTTP_LISTEN", "")

		cfg := agent.AgentConfig{}
		applyEnvOverrides(&cfg)

		if cfg.NodeAPI != (nodeapi.Config{}) {
			t.Errorf("NodeAPI = %+v, want zero value (PLEXD_NODE_API_ENABLED must be ignored)", cfg.NodeAPI)
		}
	})
}

// TestApplyEnvOverrides_ActionsEnabled covers the one override that can turn
// action execution back on where nothing else can: on the file-less path
// ParseConfig comes up with an explicit false, so a value this handler
// misreads leaves the whole fleet without remote diagnostics or upgrades. A
// spelling ParseBool accepts must not be read as a disable, and a value it does
// not accept must leave the setting alone rather than silently disable it.
func TestApplyEnvOverrides_ActionsEnabled(t *testing.T) {
	tests := []struct {
		name  string
		value string
		// want is the effective setting after the override is applied on top of
		// an explicit enabled: false, as the file-less path produces it.
		want bool
	}{
		{"true", "true", true},
		{"True", "True", true},
		{"TRUE", "TRUE", true},
		{"1", "1", true},
		{"t", "t", true},
		{"false", "false", false},
		{"False", "False", false},
		{"0", "0", false},
		// Not a bool: the config file's value stands, and the operator gets a
		// warning rather than a silent disable.
		{"yes", "yes", false},
		{"on", "on", false},
		{"empty value is inert", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PLEXD_ACTIONS_ENABLED", tt.value)

			disabled := false
			cfg := agent.AgentConfig{}
			cfg.Actions.Enabled = &disabled
			applyEnvOverrides(&cfg)

			if got := cfg.Actions.IsEnabled(); got != tt.want {
				t.Errorf("Actions.IsEnabled() for %q = %v, want %v", tt.value, got, tt.want)
			}
		})
	}

	// The mirror case: an unparseable value must not undo a config file that
	// enabled execution either.
	t.Run("unparseable leaves an enabled config alone", func(t *testing.T) {
		t.Setenv("PLEXD_ACTIONS_ENABLED", "yes")

		enabled := true
		cfg := agent.AgentConfig{}
		cfg.Actions.Enabled = &enabled
		applyEnvOverrides(&cfg)

		if !cfg.Actions.IsEnabled() {
			t.Error("Actions.IsEnabled() = false, want true: an unparseable value must not disable execution")
		}
	})
}

// TestApplyEnvOverrides_RolloutsEnabled covers the node owner's veto on
// rolled-out hooks from the environment. A spelling ParseBool accepts as false
// is a refusal of delivered scripts and must not read as consent, and a value
// it does not accept must leave the setting alone, with a warning, rather than
// flip it either way. The variable must not reach actions.enabled.
//
// The unparseable case swaps the process-global default logger, which
// applyEnvOverrides logs through; t.Setenv already forbids t.Parallel.
func TestApplyEnvOverrides_RolloutsEnabled(t *testing.T) {
	tests := []struct {
		name  string
		value string
		// want is the effective setting after the override is applied on top of
		// a zero-valued actions block, where nil already reads as enabled.
		want bool
	}{
		{"true", "true", true},
		{"True", "True", true},
		{"1", "1", true},
		{"false", "false", false},
		{"False", "False", false},
		{"FALSE", "FALSE", false},
		{"0", "0", false},
		{"f", "f", false},
		// Not a bool: the default stands, and the operator gets a warning.
		{"maybe", "maybe", true},
		{"no", "no", true},
		{"empty value is inert", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PLEXD_ACTIONS_ROLLOUTS_ENABLED", tt.value)
			t.Setenv("PLEXD_ACTIONS_ENABLED", "")

			cfg := agent.AgentConfig{}
			applyEnvOverrides(&cfg)

			if got := cfg.Actions.IsRolloutsEnabled(); got != tt.want {
				t.Errorf("Actions.IsRolloutsEnabled() for %q = %v, want %v", tt.value, got, tt.want)
			}
			if cfg.Actions.Enabled != nil {
				t.Errorf("Actions.Enabled = %v, want nil: the rollouts override must not touch actions.enabled", *cfg.Actions.Enabled)
			}
		})
	}

	// The mirror case of the table: an unparseable value must not undo a file
	// that refused rollouts either, and it says why the value was ignored.
	t.Run("unparseable leaves a disabled config alone and warns", func(t *testing.T) {
		t.Setenv("PLEXD_ACTIONS_ROLLOUTS_ENABLED", "maybe")

		logs := newRecordingHandler()
		prev := slog.Default()
		slog.SetDefault(slog.New(logs))
		defer slog.SetDefault(prev)

		disabled := false
		cfg := agent.AgentConfig{}
		cfg.Actions.RolloutsEnabled = &disabled
		applyEnvOverrides(&cfg)

		if cfg.Actions.IsRolloutsEnabled() {
			t.Error("Actions.IsRolloutsEnabled() = true, want false: an unparseable value must not enable rollouts")
		}
		const msg = "invalid PLEXD_ACTIONS_ROLLOUTS_ENABLED, leaving actions.rollouts_enabled unchanged"
		if n := logs.count(slog.LevelWarn, msg); n != 1 {
			t.Fatalf("warnings %q = %d, want 1", msg, n)
		}
		if got := logs.attrsOf(slog.LevelWarn, msg)["value"]; got != "maybe" {
			t.Errorf("warning value = %q, want %q", got, "maybe")
		}
	})
}

// TestApplyEnvOverrides_AgentSettings covers the host owner's say over
// delivered settings from the environment. PLEXD_AGENT_SETTINGS_ACCEPT is
// parsed like PLEXD_ACTIONS_ENABLED: a spelling ParseBool reads as false
// refuses, and a value it does not read leaves the file's setting alone with
// a warning. PLEXD_AGENT_SETTINGS_PINNED replaces the file's pin list as
// PLEXD_API_PINNED_KEYS replaces pinned_keys, and keeps an empty entry for
// Validate to refuse by its index.
//
// The unparseable case swaps the process-global default logger, which
// applyEnvOverrides logs through; t.Setenv already forbids t.Parallel.
func TestApplyEnvOverrides_AgentSettings(t *testing.T) {
	no := false
	accept := []struct {
		name  string
		value string
		file  *bool
		want  bool
	}{
		{name: "False refuses", value: "False", want: false},
		{name: "0 refuses", value: "0", want: false},
		{name: "true over a refusing file", value: "true", file: &no, want: true},
		{name: "empty value is inert", value: "", file: &no, want: false},
		{name: "unset file and no value accepts", value: "", want: true},
	}
	for _, tt := range accept {
		t.Run("accept "+tt.name, func(t *testing.T) {
			t.Setenv("PLEXD_AGENT_SETTINGS_ACCEPT", tt.value)
			t.Setenv("PLEXD_AGENT_SETTINGS_PINNED", "")

			cfg := agent.AgentConfig{}
			cfg.AgentSettings.Accept = tt.file
			applyEnvOverrides(&cfg)

			if got := cfg.AgentSettings.Accepts(); got != tt.want {
				t.Errorf("AgentSettings.Accepts() with PLEXD_AGENT_SETTINGS_ACCEPT=%q = %v, want %v", tt.value, got, tt.want)
			}
		})
	}

	t.Run("accept unparseable leaves the file's value and warns", func(t *testing.T) {
		t.Setenv("PLEXD_AGENT_SETTINGS_ACCEPT", "maybe")
		t.Setenv("PLEXD_AGENT_SETTINGS_PINNED", "")

		logs := newRecordingHandler()
		prev := slog.Default()
		slog.SetDefault(slog.New(logs))
		defer slog.SetDefault(prev)

		cfg := agent.AgentConfig{}
		cfg.AgentSettings.Accept = &no
		applyEnvOverrides(&cfg)

		if cfg.AgentSettings.Accept != &no {
			t.Error("AgentSettings.Accept was replaced, want the file's value: an unparseable value must not change it")
		}
		if cfg.AgentSettings.Accepts() {
			t.Error("AgentSettings.Accepts() = true, want the file's false")
		}
		const msg = "invalid PLEXD_AGENT_SETTINGS_ACCEPT, leaving agent_settings.accept unchanged"
		if n := logs.count(slog.LevelWarn, msg); n != 1 {
			t.Fatalf("warnings %q = %d, want 1", msg, n)
		}
		if got := logs.attrsOf(slog.LevelWarn, msg)["value"]; got != "maybe" {
			t.Errorf("warning value = %q, want %q", got, "maybe")
		}
	})

	file := []string{"uplink_choice"}
	pinned := []struct {
		name  string
		unset bool
		value string
		want  []string
	}{
		{name: "two entries replace the file's list", value: " proxy , log_level ", want: []string{"proxy", "log_level"}},
		{name: "unset", unset: true, want: file},
		{name: "empty", value: "", want: file},
		{name: "blank", value: "  ", want: file},
		{name: "a trailing comma", value: "proxy,", want: []string{"proxy", ""}},
	}
	for _, tt := range pinned {
		t.Run("pinned "+tt.name, func(t *testing.T) {
			t.Setenv("PLEXD_AGENT_SETTINGS_ACCEPT", "")
			t.Setenv("PLEXD_AGENT_SETTINGS_PINNED", tt.value)
			if tt.unset {
				os.Unsetenv("PLEXD_AGENT_SETTINGS_PINNED")
			}

			cfg := agent.AgentConfig{}
			cfg.AgentSettings.Pinned = slices.Clone(file)
			applyEnvOverrides(&cfg)

			if !slices.Equal(cfg.AgentSettings.Pinned, tt.want) {
				t.Errorf("AgentSettings.Pinned = %q, want %q", cfg.AgentSettings.Pinned, tt.want)
			}
		})
	}

	t.Run("pinned validation names the empty entry", func(t *testing.T) {
		t.Setenv("PLEXD_AGENT_SETTINGS_ACCEPT", "")
		t.Setenv("PLEXD_AGENT_SETTINGS_PINNED", "proxy,")

		cfg := agent.AgentConfig{}
		applyEnvOverrides(&cfg)
		cfg.AgentSettings.ApplyDefaults()

		const want = `agentsettings: config: pinned[1]: "" is not a setting key`
		if err := cfg.AgentSettings.Validate(); err == nil || err.Error() != want {
			t.Errorf("Validate() = %v, want %q", err, want)
		}
	})
}

// TestApplyEnvOverrides_IntegrityWatchEnabled covers PLEXD_HOOKS_ENABLED, the
// switch for the integrity verifier's hooks-directory watcher. It keeps its
// comparison: "true" and "1" enable, any other non-empty value disables, and
// an empty value leaves the config file's setting alone. The result is a
// pointer, so the explicit false survives defaulting, and the variable must
// not reach integrity.enabled.
func TestApplyEnvOverrides_IntegrityWatchEnabled(t *testing.T) {
	tests := []struct {
		name  string
		value string
		// file is the config file's watch_enabled, nil for an omitted key.
		file *bool
		want bool
	}{
		{"true over a disabled file", "true", boolPtr(false), true},
		{"1 over a disabled file", "1", boolPtr(false), true},
		{"false over an enabled file", "false", boolPtr(true), false},
		{"0 over an enabled file", "0", boolPtr(true), false},
		{"false over an omitted key", "false", nil, false},
		// Only the two spellings enable; anything else disables.
		{"True disables", "True", boolPtr(true), false},
		{"yes disables", "yes", nil, false},
		// Unset: the file's value stands.
		{"unset keeps a disabled file", "", boolPtr(false), false},
		{"unset keeps an enabled file", "", boolPtr(true), true},
		{"unset keeps an omitted key", "", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PLEXD_HOOKS_ENABLED", tt.value)
			t.Setenv("PLEXD_HOOKS_DIR", "")

			cfg := agent.AgentConfig{}
			cfg.Integrity.WatchEnabled = tt.file
			applyEnvOverrides(&cfg)
			cfg.Integrity.ApplyDefaults()

			if got := cfg.Integrity.IsWatchEnabled(); got != tt.want {
				t.Errorf("Integrity.IsWatchEnabled() for %q = %v, want %v", tt.value, got, tt.want)
			}
			if cfg.Integrity.Enabled != nil {
				t.Errorf("Integrity.Enabled = %v, want nil: PLEXD_HOOKS_ENABLED must not touch integrity.enabled", *cfg.Integrity.Enabled)
			}
		})
	}
}

// TestApplyEnvOverrides_PolicyEnabled covers the override that lets a container
// which cannot program nftables start at all: with enforcement on, `plexd up`
// aborts on the firewall pre-flight, and without a config file this variable is
// the only way to reach the opt-out. The stakes run both ways — a value misread
// as a disable drops the deny-by-default posture on a node that could enforce,
// and a value misread as an enable strands a node that cannot.
func TestApplyEnvOverrides_PolicyEnabled(t *testing.T) {
	tests := []struct {
		name  string
		value string
		// want is the effective setting after the override is applied on top of
		// a zero-valued policy block, where nil already reads as enabled.
		want bool
	}{
		{"true", "true", true},
		{"True", "True", true},
		{"TRUE", "TRUE", true},
		{"1", "1", true},
		{"t", "t", true},
		{"false", "false", false},
		{"False", "False", false},
		{"FALSE", "FALSE", false},
		{"0", "0", false},
		{"f", "f", false},
		// Not a bool: the default stands, and the operator gets a warning
		// rather than a silently unenforced node.
		{"yes", "yes", true},
		{"off", "off", true},
		{"empty value is inert", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PLEXD_POLICY_ENABLED", tt.value)

			cfg := agent.AgentConfig{}
			applyEnvOverrides(&cfg)

			if got := cfg.Policy.IsEnabled(); got != tt.want {
				t.Errorf("Policy.IsEnabled() for %q = %v, want %v", tt.value, got, tt.want)
			}
		})
	}

	// The mirror case, and the one that costs a node its startup: an
	// unparseable value must not re-enable enforcement on a config that turned
	// it off, because that node fails the pre-flight and never comes up.
	t.Run("unparseable leaves a disabled config alone", func(t *testing.T) {
		t.Setenv("PLEXD_POLICY_ENABLED", "yes")

		disabled := false
		cfg := agent.AgentConfig{}
		cfg.Policy.Enabled = &disabled
		applyEnvOverrides(&cfg)

		if cfg.Policy.IsEnabled() {
			t.Error("Policy.IsEnabled() = true, want false: an unparseable value must not re-enable enforcement")
		}
	})

	t.Run("unset leaves the config untouched", func(t *testing.T) {
		t.Setenv("PLEXD_POLICY_ENABLED", "")

		cfg := agent.AgentConfig{}
		applyEnvOverrides(&cfg)

		if cfg.Policy != (policy.Config{}) {
			t.Errorf("Policy = %+v, want zero value", cfg.Policy)
		}
	})
}

// TestApplyEnvOverrides_Health covers the two health overrides. health.listen
// is the one a Pod-network deployment needs: the kubelet dials the Pod IP, and
// the loopback default answers nothing there, so without this variable a
// file-less Deployment cannot be probed at all.
func TestApplyEnvOverrides_Health(t *testing.T) {
	t.Run("listen is applied verbatim", func(t *testing.T) {
		t.Setenv("PLEXD_HEALTH_ENABLED", "")
		t.Setenv("PLEXD_HEALTH_LISTEN", "0.0.0.0:9101")

		cfg := agent.AgentConfig{}
		applyEnvOverrides(&cfg)

		if cfg.Health.Listen != "0.0.0.0:9101" {
			t.Errorf("Health.Listen = %q, want %q", cfg.Health.Listen, "0.0.0.0:9101")
		}
	})

	// No syntax check runs here on purpose: an address the kernel refuses has
	// to reach the bind error in runUp, which names the address and the port
	// collision that is the likely cause on a host-networked node.
	t.Run("an unbindable listen value is passed through", func(t *testing.T) {
		t.Setenv("PLEXD_HEALTH_ENABLED", "")
		t.Setenv("PLEXD_HEALTH_LISTEN", "not-an-address")

		cfg := agent.AgentConfig{}
		applyEnvOverrides(&cfg)

		if cfg.Health.Listen != "not-an-address" {
			t.Errorf("Health.Listen = %q, want the value passed through unvalidated", cfg.Health.Listen)
		}
		if err := cfg.Health.Validate(); err != nil {
			t.Errorf("Health.Validate() = %v, want nil: the address is checked at bind time, not here", err)
		}
	})

	t.Run("enabled coercion", func(t *testing.T) {
		tests := []struct {
			name  string
			value string
			want  bool
		}{
			{"true", "true", true},
			{"1", "1", true},
			{"false", "false", false},
			{"False", "False", false},
			{"0", "0", false},
			// Not a bool: the listener stays on. Disabling it on a typo would
			// unbind the probe target, and the kubelet answers an unbound
			// probe target with a restart loop that tears down the data plane
			// on every pass.
			{"yes", "yes", true},
			{"empty value is inert", "", true},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Setenv("PLEXD_HEALTH_ENABLED", tt.value)
				t.Setenv("PLEXD_HEALTH_LISTEN", "")

				cfg := agent.AgentConfig{}
				applyEnvOverrides(&cfg)

				if got := cfg.Health.IsEnabled(); got != tt.want {
					t.Errorf("Health.IsEnabled() for %q = %v, want %v", tt.value, got, tt.want)
				}
			})
		}
	})

	t.Run("unparseable leaves a disabled config alone", func(t *testing.T) {
		t.Setenv("PLEXD_HEALTH_ENABLED", "yes")
		t.Setenv("PLEXD_HEALTH_LISTEN", "")

		disabled := false
		cfg := agent.AgentConfig{}
		cfg.Health.Enabled = &disabled
		applyEnvOverrides(&cfg)

		if cfg.Health.IsEnabled() {
			t.Error("Health.IsEnabled() = true, want false: an unparseable value must not re-enable the listener")
		}
	})

	t.Run("unset leaves the config untouched", func(t *testing.T) {
		t.Setenv("PLEXD_HEALTH_ENABLED", "")
		t.Setenv("PLEXD_HEALTH_LISTEN", "")

		cfg := agent.AgentConfig{}
		applyEnvOverrides(&cfg)

		if cfg.Health != (health.Config{}) {
			t.Errorf("Health = %+v, want zero value", cfg.Health)
		}
	})
}

// TestApplyEnvOverrides_DNSEnabled covers the mesh DNS switch from the
// environment, applied over what the config file says. A spelling ParseBool
// accepts must win over the file either way, and a value it does not accept
// must leave the file's setting alone, with a warning, rather than turn the
// resolver on or off.
//
// The test swaps the process-global default logger, which applyEnvOverrides
// logs through; t.Setenv already forbids t.Parallel.
func TestApplyEnvOverrides_DNSEnabled(t *testing.T) {
	const (
		fileEnables  = "dns:\n  enabled: true\n"
		fileDisables = "dns:\n  enabled: false\n"
		warning      = "invalid PLEXD_DNS_ENABLED, leaving dns.enabled unchanged"
	)
	tests := []struct {
		name  string
		file  string
		value string
		want  bool
		// warns is whether the value is reported as unparseable.
		warns bool
	}{
		{name: "false over a file that enables", file: fileEnables, value: "false", want: false},
		{name: "True over a file that disables", file: fileDisables, value: "True", want: true},
		{name: "0 over a file without a dns key", file: "mode: node\n", value: "0", want: false},
		{name: "maybe keeps a file that enables", file: fileEnables, value: "maybe", want: true, warns: true},
		{name: "maybe keeps a file that disables", file: fileDisables, value: "maybe", want: false, warns: true},
		{name: "empty value is inert", file: fileDisables, value: "", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PLEXD_DNS_ENABLED", tt.value)
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(tt.file), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}

			logs := newRecordingHandler()
			prev := slog.Default()
			slog.SetDefault(slog.New(logs))
			defer slog.SetDefault(prev)

			cfg, _, err := loadMergedConfig(path)
			if err != nil {
				t.Fatalf("loadMergedConfig: %v", err)
			}
			if got := cfg.DNS.IsEnabled(); got != tt.want {
				t.Errorf("DNS.IsEnabled() for %q = %v, want %v", tt.value, got, tt.want)
			}
			wantWarnings := 0
			if tt.warns {
				wantWarnings = 1
			}
			if n := logs.count(slog.LevelWarn, warning); n != wantWarnings {
				t.Fatalf("warnings %q = %d, want %d", warning, n, wantWarnings)
			}
			if tt.warns {
				if got := logs.attrsOf(slog.LevelWarn, warning)["value"]; got != tt.value {
					t.Errorf("warning value = %q, want %q", got, tt.value)
				}
			}
		})
	}
}

// TestApplyEnvOverrides_TimeServerEnabled covers the switch of the time server
// from the environment, applied over what the config file says. A spelling
// ParseBool accepts wins over the file either way. An empty value and one
// ParseBool does not accept leave the file's setting alone, the latter with a
// warning.
//
// The test swaps the process-global default logger, which applyEnvOverrides
// logs through; t.Setenv already forbids t.Parallel.
func TestApplyEnvOverrides_TimeServerEnabled(t *testing.T) {
	const (
		fileEnables  = "time_server:\n  enabled: true\n"
		fileDisables = "time_server:\n  enabled: false\n"
		warning      = "invalid PLEXD_TIME_SERVER_ENABLED, leaving time_server.enabled unchanged"
	)
	tests := []struct {
		name  string
		file  string
		value string
		want  bool
		// warns is whether the value is reported as unparseable.
		warns bool
	}{
		{name: "False over a file that enables", file: fileEnables, value: "False", want: false},
		{name: "true over a file that disables", file: fileDisables, value: "true", want: true},
		{name: "False over a file without the section", file: "mode: node\n", value: "False", want: false},
		{name: "maybe keeps a file that enables", file: fileEnables, value: "maybe", want: true, warns: true},
		{name: "maybe keeps a file that disables", file: fileDisables, value: "maybe", want: false, warns: true},
		{name: "maybe keeps the default", file: "mode: node\n", value: "maybe", want: true, warns: true},
		{name: "empty value is inert", file: fileDisables, value: "", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PLEXD_TIME_SERVER_ENABLED", tt.value)
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(tt.file), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}

			logs := newRecordingHandler()
			prev := slog.Default()
			slog.SetDefault(slog.New(logs))
			defer slog.SetDefault(prev)

			cfg, _, err := loadMergedConfig(path)
			if err != nil {
				t.Fatalf("loadMergedConfig: %v", err)
			}
			if got := cfg.TimeServer.IsEnabled(); got != tt.want {
				t.Errorf("TimeServer.IsEnabled() for %q = %v, want %v", tt.value, got, tt.want)
			}
			wantWarnings := 0
			if tt.warns {
				wantWarnings = 1
			}
			if n := logs.count(slog.LevelWarn, warning); n != wantWarnings {
				t.Fatalf("warnings %q = %d, want %d", warning, n, wantWarnings)
			}
			if tt.warns {
				if got := logs.attrsOf(slog.LevelWarn, warning)["value"]; got != tt.value {
					t.Errorf("warning value = %q, want %q", got, tt.value)
				}
			}
		})
	}
}

// TestLoadMergedConfig_TLSCAFileFromEnv covers the control plane CA bundle
// from the environment, merged over the path the config file names. The
// variable outranks the file like every other PLEXD_* override, and an empty
// one is no setting at all: it must leave the file's path in place rather
// than clear it and fall back to the system roots alone.
func TestLoadMergedConfig_TLSCAFileFromEnv(t *testing.T) {
	const fileCA = "/etc/plexd/file-ca.pem"
	tests := []struct {
		name  string
		value string
		want  string
	}{
		{name: "variable over a different file value", value: "/etc/plexd/env-ca.pem", want: "/etc/plexd/env-ca.pem"},
		{name: "empty variable keeps the file value", value: "", want: fileCA},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PLEXD_API_TLS_CA_FILE", tt.value)
			path := filepath.Join(t.TempDir(), "config.yaml")
			file := "api:\n  base_url: https://cp.example.com\n  tls_ca_file: " + fileCA + "\n"
			if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}

			cfg, _, err := loadMergedConfig(path)
			if err != nil {
				t.Fatalf("loadMergedConfig: %v", err)
			}
			if got := cfg.API.TLSCAFile; got != tt.want {
				t.Errorf("API.TLSCAFile with PLEXD_API_TLS_CA_FILE=%q = %q, want %q", tt.value, got, tt.want)
			}
		})
	}
}

// TestLoadMergedConfig_ProxyURLPrecedence covers the order of the three places
// that name the proxy: --api-proxy, PLEXD_API_PROXY and the config file. An
// empty one is no setting at all and leaves the next.
func TestLoadMergedConfig_ProxyURLPrecedence(t *testing.T) {
	const (
		fileURL = "http://file.example:3128"
		envURL  = "http://env.example:3128"
		flagURL = "http://flag.example:3128"
	)
	oldAPIProxy := apiProxy
	t.Cleanup(func() { apiProxy = oldAPIProxy })

	tests := []struct {
		name            string
		env, flag, want string
	}{
		{name: "file alone", want: fileURL},
		{name: "variable over the file", env: envURL, want: envURL},
		{name: "flag over the file", flag: flagURL, want: flagURL},
		{name: "flag over the variable and the file", env: envURL, flag: flagURL, want: flagURL},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PLEXD_API_PROXY", tt.env)
			if err := rootCmd.PersistentFlags().Set("api-proxy", tt.flag); err != nil {
				t.Fatalf("set --api-proxy: %v", err)
			}
			path := filepath.Join(t.TempDir(), "config.yaml")
			file := "api:\n  base_url: https://cp.example.com\n  proxy_url: " + fileURL + "\n"
			if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}

			cfg, _, err := loadMergedConfig(path)
			if err != nil {
				t.Fatalf("loadMergedConfig: %v", err)
			}
			if got := cfg.API.ProxyURL; got != tt.want {
				t.Errorf("API.ProxyURL with PLEXD_API_PROXY=%q and --api-proxy %q = %q, want %q", tt.env, tt.flag, got, tt.want)
			}
		})
	}
}

// TestLoadMergedConfig_LogLevelPrecedence covers the order of the places that
// name the log level: --log-level, PLEXD_LOG_LEVEL, the config file, and info
// when none of them does. A run without the flag takes the flag's default,
// which must not hide the file's log_level, and every place that names a
// level marks it explicit, so a delivered level reports the local source.
func TestLoadMergedConfig_LogLevelPrecedence(t *testing.T) {
	flag := rootCmd.PersistentFlags().Lookup("log-level")
	if flag == nil {
		t.Fatal("rootCmd has no --log-level flag")
	}
	oldLogLevel := logLevel
	t.Cleanup(func() { logLevel = oldLogLevel })

	tests := []struct {
		name            string
		file, env, flag string
		want            string
		wantExplicit    bool
	}{
		{name: "file alone", file: "debug", want: "debug", wantExplicit: true},
		{name: "variable over the file", file: "debug", env: "warn", want: "warn", wantExplicit: true},
		{name: "variable without a file key", env: "warn", want: "warn", wantExplicit: true},
		{name: "flag over the variable and the file", file: "debug", env: "warn", flag: "error", want: "error", wantExplicit: true},
		{name: "nothing set", want: "info", wantExplicit: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PLEXD_LOG_LEVEL", tt.env)
			// Without a flag on the command line the variable holds the
			// flag's default.
			value := tt.flag
			if value == "" {
				value = flag.DefValue
			}
			if err := rootCmd.PersistentFlags().Set("log-level", value); err != nil {
				t.Fatalf("set --log-level: %v", err)
			}
			path := filepath.Join(t.TempDir(), "config.yaml")
			file := "api:\n  base_url: https://cp.example.com\n"
			if tt.file != "" {
				file += "log_level: " + tt.file + "\n"
			}
			if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}

			cfg, _, err := loadMergedConfig(path)
			if err != nil {
				t.Fatalf("loadMergedConfig: %v", err)
			}
			if cfg.LogLevel != tt.want {
				t.Errorf("LogLevel with log_level %q, PLEXD_LOG_LEVEL=%q and --log-level %q = %q, want %q", tt.file, tt.env, tt.flag, cfg.LogLevel, tt.want)
			}
			if cfg.Explicit.LogLevel != tt.wantExplicit {
				t.Errorf("Explicit.LogLevel = %v, want %v", cfg.Explicit.LogLevel, tt.wantExplicit)
			}
			if got := parseLogLevel(cfg.LogLevel); got.String() != strings.ToUpper(tt.want) {
				t.Errorf("parseLogLevel(%q) = %v, want %s", cfg.LogLevel, got, strings.ToUpper(tt.want))
			}
		})
	}
}

// TestLoadMergedConfig_ProxyFilesFromEnv covers the proxy's CA file and
// password file from the environment, each merged over the path the config
// file names.
func TestLoadMergedConfig_ProxyFilesFromEnv(t *testing.T) {
	const (
		fileCA       = "/etc/plexd/file-proxy-ca.pem"
		filePassword = "/etc/plexd/file-proxy-password"
	)
	tests := []struct {
		name                     string
		caEnv, passwordEnv       string
		wantCAFile, wantPassFile string
	}{
		{"both variables", "/env/ca.pem", "/env/password", "/env/ca.pem", "/env/password"},
		{"CA file variable alone", "/env/ca.pem", "", "/env/ca.pem", filePassword},
		{"password file variable alone", "", "/env/password", fileCA, "/env/password"},
		{"both variables empty", "", "", fileCA, filePassword},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PLEXD_API_PROXY_CA_FILE", tt.caEnv)
			t.Setenv("PLEXD_API_PROXY_PASSWORD_FILE", tt.passwordEnv)
			path := filepath.Join(t.TempDir(), "config.yaml")
			file := "api:\n  proxy_ca_file: " + fileCA + "\n  proxy_password_file: " + filePassword + "\n"
			if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}

			cfg, _, err := loadMergedConfig(path)
			if err != nil {
				t.Fatalf("loadMergedConfig: %v", err)
			}
			if got := cfg.API.ProxyCAFile; got != tt.wantCAFile {
				t.Errorf("API.ProxyCAFile = %q, want %q", got, tt.wantCAFile)
			}
			if got := cfg.API.ProxyPasswordFile; got != tt.wantPassFile {
				t.Errorf("API.ProxyPasswordFile = %q, want %q", got, tt.wantPassFile)
			}
		})
	}
}

// failingFirewallController fails its pre-flight probe. Every other method
// panics: a failed pre-flight must abort startup before anything reaches the
// firewall, and a node running with enforcement disabled must not touch it
// either.
type failingFirewallController struct{ err error }

func (f *failingFirewallController) Probe() error { return f.err }

func (f *failingFirewallController) EnsureChain(string) error {
	panic("EnsureChain called without a passing pre-flight probe")
}

func (f *failingFirewallController) ApplyRules(string, []policy.FirewallRule) error {
	panic("ApplyRules called without a passing pre-flight probe")
}

func (f *failingFirewallController) FlushChain(string) error {
	panic("FlushChain called without a passing pre-flight probe")
}

func (f *failingFirewallController) DeleteChain(string) error {
	panic("DeleteChain called without a passing pre-flight probe")
}

// passingFirewallController clears the pre-flight probe and records that it
// ran, so a test whose start stops later can show that the firewall check was
// not what stopped it. Probe is called on runAgent's own goroutine, before
// anything that could share the controller starts, so the flag needs no lock.
type passingFirewallController struct{ probed bool }

func (f *passingFirewallController) Probe() error {
	f.probed = true
	return nil
}

func (*passingFirewallController) EnsureChain(string) error                       { return nil }
func (*passingFirewallController) ApplyRules(string, []policy.FirewallRule) error { return nil }
func (*passingFirewallController) FlushChain(string) error                        { return nil }
func (*passingFirewallController) DeleteChain(string) error                       { return nil }

// countingControlPlane starts a control plane that records every request it
// receives and rejects each one permanently, so a registration attempt fails on
// its first try instead of retrying into the test's deadline.
func countingControlPlane(t *testing.T) (baseURL string, requests *atomic.Int32) {
	t.Helper()
	requests = &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, requests
}

// writeUpConfig writes a config file that validates and points at apiBase,
// with extraYAML appended verbatim as further top-level blocks, and makes runUp
// read it. The health listener is off so the test does not bind the node's
// health port. It returns the data_dir the config names, which is where a test
// that needs runUp to resume an identity seeds one.
func writeUpConfig(t *testing.T, apiBase, extraYAML string) string {
	t.Helper()
	return writeUpConfigWithAPI(t, apiBase, "", extraYAML)
}

// writeUpConfigWithAPI is writeUpConfig with apiYAML appended verbatim to the
// api block, indented by the caller. A test that sets an api key besides
// base_url needs it, because the file may hold the api key only once and
// extraYAML cannot carry a second one.
func writeUpConfigWithAPI(t *testing.T, apiBase, apiYAML, extraYAML string) string {
	t.Helper()

	// The blocks this helper pins in the file are also reachable from the
	// environment, so an ambient PLEXD_POLICY_ENABLED, PLEXD_HEALTH_*,
	// PLEXD_API_TLS_CA_FILE, PLEXD_API_PROXY*, PLEXD_AGENT_SETTINGS_*,
	// PLEXD_TIME_SERVER_ENABLED or PLEXD_LOG_LEVEL would override what the
	// config says and quietly change what the test exercises; the API ones
	// would stop every runUp test at validation or client creation, before
	// the step it is about. A caller that wants one of them sets it after
	// this call: t.Setenv cleanup is LIFO, so the later value wins and both
	// are still restored.
	t.Setenv("PLEXD_LOG_LEVEL", "")
	t.Setenv("PLEXD_POLICY_ENABLED", "")
	t.Setenv("PLEXD_HEALTH_ENABLED", "")
	t.Setenv("PLEXD_HEALTH_LISTEN", "")
	t.Setenv("PLEXD_API_TLS_CA_FILE", "")
	t.Setenv("PLEXD_API_PROXY", "")
	t.Setenv("PLEXD_API_PROXY_CA_FILE", "")
	t.Setenv("PLEXD_API_PROXY_PASSWORD_FILE", "")
	t.Setenv("PLEXD_AGENT_SETTINGS_ACCEPT", "")
	t.Setenv("PLEXD_AGENT_SETTINGS_PINNED", "")
	t.Setenv("PLEXD_TIME_SERVER_ENABLED", "")

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := fmt.Sprintf(`mode: node
data_dir: %s
log_level: error
api:
  base_url: %s
%sregistration:
  project_id: 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0
  resource_handle: preflight-test
  token_value: psb_test_preflight_token
  max_retry_duration: 1s
health:
  enabled: false
%s`, dir, apiBase, apiYAML, extraYAML)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	oldCfgFile, oldAPIURL, oldAPIProxy, oldMode, oldLogLevel := cfgFile, apiURL, apiProxy, mode, logLevel
	oldProject, oldHandle, oldResourceID := projectID, resourceHandle, requestedResourceID
	t.Cleanup(func() {
		cfgFile, apiURL, apiProxy, mode, logLevel = oldCfgFile, oldAPIURL, oldAPIProxy, oldMode, oldLogLevel
		projectID, resourceHandle, requestedResourceID = oldProject, oldHandle, oldResourceID
	})
	cfgFile, apiURL, apiProxy, mode, logLevel = path, "", "", "", ""
	projectID, resourceHandle, requestedResourceID = "", "", ""
	return dir
}

// useFirewallController points runUp's platform seam at ctrl for one test and
// returns the mesh interface name the constructor was handed. That string is
// what WFPController reads the WinNAT source prefix from, and nothing else
// observes it: on macOS and Linux the constructor discards it.
func useFirewallController(t *testing.T, ctrl policy.FirewallController) *string {
	t.Helper()
	old := firewallController
	t.Cleanup(func() { firewallController = old })
	var got string
	firewallController = func(_ *slog.Logger, meshIface string) policy.FirewallController {
		got = meshIface
		return ctrl
	}
	return &got
}

// A node that cannot install the deny-by-default baseline has to fail before it
// registers: registration spends a redemption of the bootstrap token and
// creates an upstream identity, and where data_dir is ephemeral the restart
// loses the local identity — leaving a node the control plane knows about, a
// token that may be gone or at its redemption limit, and a container
// crash-looping on the same fatal step.
func TestRunUp_PolicyPreflightAbortsBeforeRegistration(t *testing.T) {
	apiBase, requests := countingControlPlane(t)
	probeErr := errors.New("operation not permitted")
	meshIface := useFirewallController(t, &failingFirewallController{err: probeErr})
	writeUpConfig(t, apiBase, "policy:\n  chain_name: plexd-mesh\n")

	err := runUp(upCmd, nil)
	if err == nil {
		t.Fatal("runUp() = nil, want the pre-flight failure")
	}
	// The constructor takes the configured WireGuard interface, not the
	// bridge's and not the kernel name resolved later: on Windows an empty or
	// wrong name leaves every bridge node failing to resolve its NAT prefix.
	if want := wireguard.DefaultInterfaceName; *meshIface != want {
		t.Errorf("firewall controller built for interface %q, want %q", *meshIface, want)
	}
	if got := requests.Load(); got != 0 {
		t.Errorf("control plane received %d requests, want 0 (nothing may be spent before the check)", got)
	}
	if !errors.Is(err, probeErr) {
		t.Errorf("error does not wrap the probe failure: %v", err)
	}
	// The backend names neither what the node is missing nor the way out, so
	// the message has to. Both halves are what the operator reading this line
	// acts on.
	for _, want := range []string{policyCapabilityHint, "policy.enabled: false", "operation not permitted"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err.Error(), want)
		}
	}
}

// stateDirFirewallController is a failingFirewallController that also takes
// a state directory, as the Windows controller does, and records the order of
// the calls it gets.
type stateDirFirewallController struct {
	failingFirewallController
	calls []string
}

func (f *stateDirFirewallController) SetStateDir(dir string) {
	f.calls = append(f.calls, "SetStateDir "+dir)
}

func (f *stateDirFirewallController) Probe() error {
	f.calls = append(f.calls, "Probe")
	return f.err
}

// The Windows controller restores the host's WFP allow-event setting from a
// record under data_dir at start, so plexd up hands a controller that takes a
// state directory the configured data_dir before the pre-flight probe. A
// controller without SetStateDir is started as before, which
// TestRunUp_PolicyPreflightAbortsBeforeRegistration shows.
func TestRunUp_HandsFirewallControllerDataDir(t *testing.T) {
	apiBase, _ := countingControlPlane(t)
	ctrl := &stateDirFirewallController{failingFirewallController: failingFirewallController{err: errors.New("operation not permitted")}}
	useFirewallController(t, ctrl)
	dataDir := writeUpConfig(t, apiBase, "policy:\n  chain_name: plexd-mesh\n")

	if err := runUp(upCmd, nil); err == nil {
		t.Fatal("runUp() = nil, want the pre-flight failure")
	}
	if want := []string{"SetStateDir " + dataDir, "Probe"}; !reflect.DeepEqual(ctrl.calls, want) {
		t.Errorf("firewall controller calls = %q, want %q", ctrl.calls, want)
	}
}

// policy.enabled: false is the opt-out the pre-flight failure points at, so it
// has to survive the config merge and leave the check a no-op — including on a
// host whose backend would fail the probe.
func TestRunUp_PolicyDisabledSkipsPreflight(t *testing.T) {
	apiBase, requests := countingControlPlane(t)
	useFirewallController(t, &failingFirewallController{err: errors.New("operation not permitted")})
	writeUpConfig(t, apiBase, "policy:\n  enabled: false\n")

	err := runUp(upCmd, nil)
	if err == nil {
		t.Fatal("runUp() = nil, want the registration failure")
	}
	if strings.Contains(err.Error(), "pre-flight") {
		t.Fatalf("runUp() error = %v, want startup to proceed past the pre-flight", err)
	}
	if !strings.Contains(err.Error(), "registration") {
		t.Fatalf("runUp() error = %v, want the registration failure", err)
	}
	if requests.Load() == 0 {
		t.Error("control plane received no requests, want the registration attempt")
	}
}

// The same opt-out, reached from the environment instead of the file. This is
// the path a restricted container takes: the ConfigMap is mounted optional and
// absent, so the policy block defaults to enabled and the pre-flight is fatal
// — PLEXD_POLICY_ENABLED=false is the only thing standing between that node and
// a crash loop. Proven through runUp rather than applyEnvOverrides alone,
// because the override has to survive the merge and land in the config the
// enforcer is built from.
func TestRunUp_PolicyDisabledFromEnvSkipsPreflight(t *testing.T) {
	apiBase, requests := countingControlPlane(t)
	useFirewallController(t, &failingFirewallController{err: errors.New("operation not permitted")})
	// No policy block: the file leaves enforcement at its default of on, so the
	// environment is what turns it off.
	writeUpConfig(t, apiBase, "")
	t.Setenv("PLEXD_POLICY_ENABLED", "false")

	err := runUp(upCmd, nil)
	if err == nil {
		t.Fatal("runUp() = nil, want the registration failure")
	}
	if strings.Contains(err.Error(), "pre-flight") {
		t.Fatalf("runUp() error = %v, want PLEXD_POLICY_ENABLED=false to make the pre-flight a no-op", err)
	}
	if !strings.Contains(err.Error(), "registration") {
		t.Fatalf("runUp() error = %v, want the registration failure", err)
	}
	if requests.Load() == 0 {
		t.Error("control plane received no requests, want the registration attempt")
	}
}

// The control case for the test above: without the variable, the identical
// file-and-backend combination aborts on the pre-flight. Without this, a bug
// that disabled enforcement unconditionally would leave both tests green.
func TestRunUp_PolicyEnvUnsetKeepsPreflightFatal(t *testing.T) {
	apiBase, requests := countingControlPlane(t)
	probeErr := errors.New("operation not permitted")
	useFirewallController(t, &failingFirewallController{err: probeErr})
	writeUpConfig(t, apiBase, "")

	err := runUp(upCmd, nil)
	if err == nil {
		t.Fatal("runUp() = nil, want the pre-flight failure")
	}
	if !errors.Is(err, probeErr) {
		t.Errorf("error does not wrap the probe failure: %v", err)
	}
	if got := requests.Load(); got != 0 {
		t.Errorf("control plane received %d requests, want 0 (the pre-flight must abort first)", got)
	}
}

// A file that says one thing and an environment that says the other: the
// environment wins, in both directions. The precedence is what the shipped
// DaemonSet depends on staying predictable — its ConfigMap keeps working
// because nothing sets these variables, not because the file outranks them.
func TestRunUp_PolicyEnvOverridesFile(t *testing.T) {
	t.Run("env false beats file true", func(t *testing.T) {
		apiBase, requests := countingControlPlane(t)
		useFirewallController(t, &failingFirewallController{err: errors.New("operation not permitted")})
		writeUpConfig(t, apiBase, "policy:\n  enabled: true\n")
		t.Setenv("PLEXD_POLICY_ENABLED", "false")

		err := runUp(upCmd, nil)
		if err == nil || strings.Contains(err.Error(), "pre-flight") {
			t.Fatalf("runUp() error = %v, want the environment's false to win over the file's true", err)
		}
		if requests.Load() == 0 {
			t.Error("control plane received no requests, want the registration attempt")
		}
	})

	t.Run("env true beats file false", func(t *testing.T) {
		apiBase, _ := countingControlPlane(t)
		probeErr := errors.New("operation not permitted")
		useFirewallController(t, &failingFirewallController{err: probeErr})
		writeUpConfig(t, apiBase, "policy:\n  enabled: false\n")
		t.Setenv("PLEXD_POLICY_ENABLED", "true")

		err := runUp(upCmd, nil)
		if err == nil || !errors.Is(err, probeErr) {
			t.Fatalf("runUp() error = %v, want the environment's true to win and the pre-flight to run", err)
		}
	})
}

// A control plane CA bundle that cannot be read has to stop plexd up before
// registration, with the key and the path in the error, rather than leave the
// start retrying a TLS failure that does not say what to configure. The
// firewall controller passes its probe, so the start gets past that pre-flight
// and the CA file is what stops it.
func TestRunUp_MissingAPICAFileStopsBeforeRegistration(t *testing.T) {
	apiBase, requests := countingControlPlane(t)
	fw := &passingFirewallController{}
	useFirewallController(t, fw)
	caFile := filepath.Join(t.TempDir(), "missing-ca.pem")
	writeUpConfigWithAPI(t, apiBase, "  tls_ca_file: "+caFile+"\n", "")

	err := runUp(upCmd, nil)
	if err == nil {
		t.Fatal("runUp() = nil, want the CA file failure")
	}
	for _, want := range []string{"plexd up: create client: api: config: tls_ca_file:", caFile} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("runUp() error = %q, want it to contain %q", err.Error(), want)
		}
	}
	if !fw.probed {
		t.Error("firewall pre-flight did not run, want the start to stop after it")
	}
	if got := requests.Load(); got != 0 {
		t.Errorf("control plane received %d requests, want 0 (the CA file must stop the start first)", got)
	}
}

// PLEXD_API_TLS_CA_FILE is merged before validation, so the rule against a CA
// file with tls_insecure_skip_verify sees it although the file names no CA.
// Validated before the merge, this start would register with verification off
// and the operator's CA silently ignored.
func TestRunUp_CAFileEnvWithSkipVerifyStopsBeforeRegistration(t *testing.T) {
	apiBase, requests := countingControlPlane(t)
	useFirewallController(t, &passingFirewallController{})
	writeUpConfigWithAPI(t, apiBase, "  tls_insecure_skip_verify: true\n", "")
	// A readable bundle, so the combination is the only thing wrong.
	t.Setenv("PLEXD_API_TLS_CA_FILE", tlstest.NewCA(t).File())

	err := runUp(upCmd, nil)
	if err == nil {
		t.Fatal("runUp() = nil, want the mutual-exclusion failure")
	}
	if want := "api: config: tls_ca_file and tls_insecure_skip_verify are mutually exclusive"; !strings.Contains(err.Error(), want) {
		t.Errorf("runUp() error = %q, want it to contain %q", err.Error(), want)
	}
	if got := requests.Load(); got != 0 {
		t.Errorf("control plane received %d requests, want 0 (validation must stop the start first)", got)
	}
}

// The local endpoints' reporters are built after registration, so a CA file
// one of them cannot load is checked by the pre-flight and stops plexd up
// before anything reaches the control plane, with the section in the error.
func TestRunUp_MissingLocalEndpointCAFileStopsBeforeRegistration(t *testing.T) {
	for _, section := range []string{"metrics", "log_fwd", "audit_fwd"} {
		t.Run(section, func(t *testing.T) {
			apiBase, requests := countingControlPlane(t)
			fw := &passingFirewallController{}
			useFirewallController(t, fw)
			caFile := filepath.Join(t.TempDir(), "missing-ca.pem")
			writeUpConfig(t, apiBase, fmt.Sprintf(`%s:
  local_endpoint:
    url: https://127.0.0.1:1/x
    secret_key: local-secret
    tls_ca_file: %s
`, section, caFile))

			err := runUp(upCmd, nil)
			if err == nil {
				t.Fatal("runUp() = nil, want the CA file failure")
			}
			for _, want := range []string{"plexd up: " + section + ".local_endpoint: tls_ca_file: read CA file:", caFile} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("runUp() error = %q, want it to contain %q", err.Error(), want)
				}
			}
			if !fw.probed {
				t.Error("firewall pre-flight did not run, want the start to stop after it")
			}
			if got := requests.Load(); got != 0 {
				t.Errorf("control plane received %d requests, want 0 (the pre-flight must stop the start first)", got)
			}
		})
	}
}

// TestPreflightLocalEndpointTLS pins which endpoints the pre-flight checks and
// how it names the one that fails. An endpoint without a URL gets no reporter,
// so a broken CA file on it must not stop the start; one with a URL must, and
// the error has to say which of the three sections to fix.
func TestPreflightLocalEndpointTLS(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing-ca.pem")
	validCA := tlstest.NewCA(t).File()
	endpoint := func(caFile string) api.LocalEndpointConfig {
		return api.LocalEndpointConfig{URL: "https://127.0.0.1:1/x", SecretKey: "local-secret", TLSCAFile: caFile}
	}
	tests := []struct {
		name string
		cfg  agent.AgentConfig
		// wantErr is a substring of the error, or empty for nil.
		wantErr string
	}{
		{
			name: "endpoints without a URL are skipped",
			cfg: agent.AgentConfig{
				Metrics:  metrics.Config{LocalEndpoint: api.LocalEndpointConfig{TLSCAFile: missing}},
				LogFwd:   logfwd.Config{LocalEndpoint: api.LocalEndpointConfig{TLSCAFile: missing}},
				AuditFwd: auditfwd.Config{LocalEndpoint: api.LocalEndpointConfig{TLSCAFile: missing}},
			},
		},
		{
			name: "no TLS option",
			cfg: agent.AgentConfig{
				Metrics:  metrics.Config{LocalEndpoint: endpoint("")},
				LogFwd:   logfwd.Config{LocalEndpoint: endpoint("")},
				AuditFwd: auditfwd.Config{LocalEndpoint: endpoint("")},
			},
		},
		{
			name:    "metrics with a missing file",
			cfg:     agent.AgentConfig{Metrics: metrics.Config{LocalEndpoint: endpoint(missing)}},
			wantErr: "plexd up: metrics.local_endpoint: tls_ca_file: read CA file:",
		},
		{
			name:    "log_fwd with a missing file",
			cfg:     agent.AgentConfig{LogFwd: logfwd.Config{LocalEndpoint: endpoint(missing)}},
			wantErr: "plexd up: log_fwd.local_endpoint: tls_ca_file: read CA file:",
		},
		{
			name:    "audit_fwd with a missing file",
			cfg:     agent.AgentConfig{AuditFwd: auditfwd.Config{LocalEndpoint: endpoint(missing)}},
			wantErr: "plexd up: audit_fwd.local_endpoint: tls_ca_file: read CA file:",
		},
		{
			name: "a valid CA file",
			cfg: agent.AgentConfig{
				Metrics:  metrics.Config{LocalEndpoint: endpoint(validCA)},
				LogFwd:   logfwd.Config{LocalEndpoint: endpoint(validCA)},
				AuditFwd: auditfwd.Config{LocalEndpoint: endpoint(validCA)},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := preflightLocalEndpointTLS(&tt.cfg, discardLogger())
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("preflightLocalEndpointTLS() = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("preflightLocalEndpointTLS() = nil, want an error containing %q", tt.wantErr)
			}
			for _, want := range []string{tt.wantErr, missing} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("preflightLocalEndpointTLS() = %q, want it to contain %q", err.Error(), want)
				}
			}
		})
	}
}

// baselineRefusingFirewallController clears the pre-flight probe and refuses
// the chain, which is the state the baseline abort exists for: the capability
// was lost between the two calls, or the backend refused the chain itself.
type baselineRefusingFirewallController struct {
	err     error
	applies atomic.Int32
}

func (f *baselineRefusingFirewallController) Probe() error             { return nil }
func (f *baselineRefusingFirewallController) EnsureChain(string) error { return nil }

func (f *baselineRefusingFirewallController) ApplyRules(string, []policy.FirewallRule) error {
	f.applies.Add(1)
	return f.err
}

func (f *baselineRefusingFirewallController) FlushChain(string) error  { return nil }
func (f *baselineRefusingFirewallController) DeleteChain(string) error { return nil }

// setupRefusingWGController is a WGController whose CreateInterface fails, the
// way the Linux controller's does when the device is already there. The
// baseline tests need Setup to fail without creating anything: whether the
// real controller fails depends on privilege, and the Windows runner is
// elevated, so there Wintun would create a second adapter under the
// loopback's name — one that carries the seeded mesh address and outlives a
// runUp that returns early, which is what TestMeshInterfaceOwned then finds.
type setupRefusingWGController struct{}

func (setupRefusingWGController) CreateInterface(name string, _ []byte, _ int) error {
	return fmt.Errorf("device %q already exists", name)
}

func (setupRefusingWGController) DeleteInterface(string) error               { return nil }
func (setupRefusingWGController) ConfigureAddress(string, string) error      { return nil }
func (setupRefusingWGController) SetInterfaceUp(string) error                { return nil }
func (setupRefusingWGController) SetMTU(string, int) error                   { return nil }
func (setupRefusingWGController) AddPeer(string, wireguard.PeerConfig) error { return nil }
func (setupRefusingWGController) RemovePeer(string, []byte) error            { return nil }
func (setupRefusingWGController) SetPrivateKey(string, []byte) error         { return nil }

// statsWGController is a WGController that also reads peer stats and replaces
// the interface's address. Every method that would touch the operating system
// succeeds without doing so, so Manager.Setup brings the interface "up" on any
// host, without privilege, and runUp starts what it gates on wgReady.
// PeerStats answers with peers and err; the zero value is a device with no
// peers. ReplaceAddress records each call.
//
// peers and err are set before the controller is handed over and only read
// afterwards, so the daemon's goroutines share them without a lock. mu guards
// replaced, which ReplaceAddress appends to on the reconcile goroutine while
// the test reads it.
type statsWGController struct {
	peers []wireguard.PeerStat
	err   error

	mu       sync.Mutex
	replaced []addressReplacement
}

// addressReplacement is one ReplaceAddress call a statsWGController received.
type addressReplacement struct {
	name, oldAddress, newAddress string
}

var (
	_ wireguard.PeerStatsReader = (*statsWGController)(nil)
	_ wireguard.AddressReplacer = (*statsWGController)(nil)
)

func (c *statsWGController) ReplaceAddress(name, oldAddress, newAddress string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.replaced = append(c.replaced, addressReplacement{name: name, oldAddress: oldAddress, newAddress: newAddress})
	return nil
}

// replacements returns the ReplaceAddress calls received so far.
func (c *statsWGController) replacements() []addressReplacement {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]addressReplacement(nil), c.replaced...)
}

func (*statsWGController) CreateInterface(string, []byte, int) error        { return nil }
func (*statsWGController) DeleteInterface(string) error                     { return nil }
func (*statsWGController) ConfigureAddress(string, string) error            { return nil }
func (*statsWGController) SetInterfaceUp(string) error                      { return nil }
func (*statsWGController) SetMTU(string, int) error                         { return nil }
func (*statsWGController) AddPeer(string, wireguard.PeerConfig) error       { return nil }
func (*statsWGController) RemovePeer(string, []byte) error                  { return nil }
func (*statsWGController) SetPrivateKey(string, []byte) error               { return nil }
func (c *statsWGController) PeerStats(string) ([]wireguard.PeerStat, error) { return c.peers, c.err }

// statsReadingSetupRefusingWGController refuses Setup exactly as
// setupRefusingWGController does, yet can read peer stats from a device with
// no peers. A test that wants to prove runUp gates the device readers on
// wgReady needs both halves: over setupRefusingWGController alone a reader
// that ran anyway would only get ErrPeerStatsUnsupported and send nothing, so
// the test could not tell a missing gate from a present one.
type statsReadingSetupRefusingWGController struct{ setupRefusingWGController }

var _ wireguard.PeerStatsReader = statsReadingSetupRefusingWGController{}

func (statsReadingSetupRefusingWGController) PeerStats(string) ([]wireguard.PeerStat, error) {
	return nil, nil
}

// setupRefusingReplacerWGController refuses Setup exactly as
// setupRefusingWGController does, yet can replace an address. A node over it
// differs from one over statsWGController only in its failed setup, so a test
// of the mesh_readdress declaration sees no features key for that reason
// alone and not because the controller cannot replace an address.
type setupRefusingReplacerWGController struct{ setupRefusingWGController }

var _ wireguard.AddressReplacer = setupRefusingReplacerWGController{}

func (setupRefusingReplacerWGController) ReplaceAddress(string, string, string) error {
	return nil
}

func useWGController(t *testing.T, ctrl wireguard.WGController) {
	t.Helper()
	old := wgController
	t.Cleanup(func() { wgController = old })
	wgController = func(*slog.Logger) wireguard.WGController { return ctrl }
}

// useRouteController makes runUp take routes as its route controller, which
// the WireGuard manager routes with and bridge mode drives. A nil routes is a
// platform without one, so the manager gets no peer router.
func useRouteController(t *testing.T, routes bridge.RouteController) {
	t.Helper()
	old := routeController
	t.Cleanup(func() { routeController = old })
	routeController = func(*slog.Logger, policy.FirewallController) bridge.RouteController { return routes }
}

// useAreaForwardingFlag makes runUp take flag as the forwarding switch of the
// mesh interface, whatever route controller it built. A nil flag is a
// platform without one, as macOS and Windows are.
func useAreaForwardingFlag(t *testing.T, flag bridge.TransitFlag) {
	t.Helper()
	old := areaForwardingFlag
	t.Cleanup(func() { areaForwardingFlag = old })
	areaForwardingFlag = func(bridge.RouteController) bridge.TransitFlag { return flag }
}

// useHostFirewallGuard makes runUp take guard as its host firewall guard, in
// place of the nil TestMain installs for every test of the package. A nil
// guard is a platform without one, as macOS and Windows are.
func useHostFirewallGuard(t *testing.T, guard hostFirewallGuard) {
	t.Helper()
	old := buildHostFirewallGuard
	t.Cleanup(func() { buildHostFirewallGuard = old })
	buildHostFirewallGuard = func(*agent.AgentConfig, *slog.Logger) hostFirewallGuard { return guard }
}

// recordingHostFirewallGuard is a host firewall guard that touches no
// firewall. It records the paths and input ports it is handed, the intervals
// SetInterval is handed, whether Run started and returned and how often Close
// was called, and Blocked answers blocked.
// blocked is set before the guard is handed over and only read afterwards;
// mu guards the rest, which the daemon's goroutines write while the test
// reads it.
type recordingHostFirewallGuard struct {
	blocked []api.ForwardingBlocked

	mu         sync.Mutex
	added      []hostfw.Path
	removed    []hostfw.Path
	inputPorts []*hostfw.InputPort
	intervals  []time.Duration
	runs       int
	returned   int
	closes     int
}

var _ hostFirewallGuard = (*recordingHostFirewallGuard)(nil)

func (g *recordingHostFirewallGuard) Add(paths ...hostfw.Path) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.added = append(g.added, paths...)
}

func (g *recordingHostFirewallGuard) Remove(paths ...hostfw.Path) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.removed = append(g.removed, paths...)
}

func (g *recordingHostFirewallGuard) SetInputPort(p *hostfw.InputPort) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.inputPorts = append(g.inputPorts, p)
}

// lastInputPort returns the input port handed last, and whether one was.
func (g *recordingHostFirewallGuard) lastInputPort() (*hostfw.InputPort, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.inputPorts) == 0 {
		return nil, false
	}
	return g.inputPorts[len(g.inputPorts)-1], true
}

// Run blocks until ctx ends, as the real guard's Run does in the daemon,
// whose drain cancels ctx before it calls Close.
func (g *recordingHostFirewallGuard) Run(ctx context.Context) error {
	g.mu.Lock()
	g.runs++
	g.mu.Unlock()
	<-ctx.Done()
	g.mu.Lock()
	g.returned++
	g.mu.Unlock()
	return ctx.Err()
}

func (g *recordingHostFirewallGuard) SetInterval(d time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.intervals = append(g.intervals, d)
}

// recordedIntervals returns the intervals SetInterval was handed, in order.
func (g *recordingHostFirewallGuard) recordedIntervals() []time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.intervals)
}

func (g *recordingHostFirewallGuard) Blocked() []api.ForwardingBlocked {
	return slices.Clone(g.blocked)
}

func (g *recordingHostFirewallGuard) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closes++
	return nil
}

// recordedPaths returns the paths added and removed so far.
func (g *recordingHostFirewallGuard) recordedPaths() (added, removed []hostfw.Path) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.added), slices.Clone(g.removed)
}

// lifecycle returns how often Run started and returned and Close was called.
func (g *recordingHostFirewallGuard) lifecycle() (runs, returned, closes int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.runs, g.returned, g.closes
}

// recordingTransitFlag is a forwarding switch that touches no sysctl.
// ProbeTransit answers probe and probeErr: a zero probe with a nil error
// answers bridge.TransitWritable, so a flag built without either is a switch
// plexd can write. Every call is recorded as its method's name and the
// interface it named. mu guards the answer, which a test may change with set
// while the daemon runs, and calls, which the daemon's goroutines append to
// while the test reads them.
type recordingTransitFlag struct {
	mu       sync.Mutex
	probe    bridge.TransitProbe
	probeErr error
	calls    []string
}

var _ bridge.TransitFlag = (*recordingTransitFlag)(nil)

func (f *recordingTransitFlag) record(method, iface string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, method+" "+iface)
}

// set changes what ProbeTransit answers from its next call on.
func (f *recordingTransitFlag) set(probe bridge.TransitProbe, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.probe, f.probeErr = probe, err
}

func (f *recordingTransitFlag) ProbeTransit(iface string) (bridge.TransitProbe, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "ProbeTransit "+iface)
	switch {
	case f.probeErr != nil:
		return 0, f.probeErr
	case f.probe == 0:
		return bridge.TransitWritable, nil
	}
	return f.probe, nil
}

func (f *recordingTransitFlag) RaiseTransit(iface string) error {
	f.record("RaiseTransit", iface)
	return nil
}

func (f *recordingTransitFlag) RestoreTransit(iface string) error {
	f.record("RestoreTransit", iface)
	return nil
}

// recorded returns the calls received so far.
func (f *recordingTransitFlag) recorded() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// loopbackInterface returns the loopback's name and one IPv4 address it
// carries. The baseline gate resolves the mesh name in the host's interface
// table and then asks whether that device answers to the node's mesh address,
// so a test needs both halves — and the loopback is the one interface every
// platform running these tests has, with an address this process can point an
// identity at without creating a device.
func loopbackInterface(t *testing.T) (string, string) {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("list interfaces: %v", err)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			t.Fatalf("read the addresses of %s: %v", iface.Name, err)
		}
		for _, addr := range addrs {
			if ipNet, ok := addr.(*net.IPNet); ok && ipNet.IP.To4() != nil {
				return iface.Name, ipNet.IP.String()
			}
		}
	}
	t.Skip("host carries no loopback interface with an IPv4 address for the mesh name to resolve to")
	return "", ""
}

// runUpUntilError runs the daemon against a context the test owns and returns
// the error it stops with. A daemon that keeps running is itself the failure
// this reports: the caller expects a startup step to abort.
func runUpUntilError(t *testing.T) error {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	previous := upCmd.Context()
	upCmd.SetContext(ctx)
	t.Cleanup(func() {
		cancel()
		upCmd.SetContext(previous)
	})

	errCh := make(chan error, 1)
	go func() { errCh <- runUp(upCmd, nil) }()

	select {
	case err := <-errCh:
		return err
	case <-time.After(30 * time.Second):
		t.Fatal("runUp did not return, want the baseline failure to abort startup")
		return nil
	}
}

// A failed WireGuard setup does not mean the device is gone: Manager.Setup
// creates the interface before any of the steps that can fail and rolls none of
// them back, and on Linux it usually fails because the device is already there.
// That node peers and forwards, so its baseline has to be installed and its
// refusal has to abort startup — gating the baseline on a successful setup
// instead leaves a node that registers, reports healthy and carries mesh
// traffic on a live interface with no chain at all, which nothing installs
// later because the reconcile handler short-circuits on an unchanged revision.
//
// Setup is refused by the controller double, and the mesh name is the
// loopback's while the seeded identity holds the address that loopback carries
// — a device this process did not create that answers to the node's mesh
// address, which is exactly the shape a leftover device from a previous run
// has.
func TestRunUp_BaselineRunsOnAnInterfaceWireGuardDidNotCreate(t *testing.T) {
	iface, meshIP := loopbackInterface(t)
	_, apiBase := newAuthRecordingControlPlane(t)
	applyErr := errors.New("chain refused")
	fw := &baselineRefusingFirewallController{err: applyErr}
	useFirewallController(t, fw)
	useWGController(t, setupRefusingWGController{})
	dataDir := writeUpConfig(t, apiBase, fmt.Sprintf(`policy:
  chain_name: plexd-mesh
tunnel:
  enabled: false
node_api:
  socket_path: %s
wireguard:
  interface_name: %q
`, shortSocketPath(t), iface))
	seedIdentityWithMeshIP(t, dataDir, upResumedNodeID, upResumedNSK, meshIP)

	err := runUpUntilError(t)
	if err == nil {
		t.Fatal("runUp() = nil, want the baseline failure")
	}
	if !errors.Is(err, applyErr) {
		t.Errorf("runUp() error = %v, want it to wrap the refused chain", err)
	}
	if !strings.Contains(err.Error(), "deny-by-default firewall baseline") {
		t.Errorf("runUp() error = %v, want it to name the baseline", err)
	}
	if got := fw.applies.Load(); got != 1 {
		t.Errorf("ApplyRules ran %d times, want 1: the baseline was skipped although %q carries the mesh address", got, iface)
	}
}

// The name alone does not make the device plexd's: wireguard.Config never asks
// whether the configured interface name is free, so a copy-pasted eth0 or a
// name a VPN already holds resolves in the interface table exactly as a
// leftover plexd0 does. Installing this baseline there points deny-by-default
// at the node's own uplink — on a Kubernetes node that drops every forwarded
// packet, all pod ingress and all routed transit — while the daemon keeps
// running and reports registered, and recovery needs an operator to find and
// delete the chain by hand. The mesh address is what tells the two apart, so a
// device that does not answer to it is skipped and startup continues.
func TestRunUp_BaselineSkipsADeviceThatIsNotTheMeshInterface(t *testing.T) {
	iface, _ := loopbackInterface(t)
	cp, apiBase := newAuthRecordingControlPlane(t)
	fw := &baselineRefusingFirewallController{err: errors.New("chain refused")}
	useFirewallController(t, fw)
	useWGController(t, setupRefusingWGController{})
	// The seeded mesh address is the one the control plane assigned this node,
	// which no loopback carries.
	dataDir := writeUpConfig(t, apiBase, fmt.Sprintf(`policy:
  chain_name: plexd-mesh
tunnel:
  enabled: false
node_api:
  socket_path: %s
wireguard:
  interface_name: %q
`, shortSocketPath(t), iface))
	seedIdentity(t, dataDir, upResumedNodeID, upResumedNSK)

	shutdown := startRunUpDaemon(t)
	// A resumed identity contacts no one to load itself, so the first
	// authenticated call comes from the steady-state loops — which start after
	// the baseline, making it the signal that startup ran past it.
	cp.waitForAuthenticatedCall(t)
	shutdown()

	if got := fw.applies.Load(); got != 0 {
		t.Errorf("ApplyRules ran %d times, want 0: the baseline was installed on %q, which does not carry this node's mesh address", got, iface)
	}
}

// meshInterfaceOwned answers three questions the baseline gate has to keep
// apart: the device is this node's, the name is carried by something else or by
// nothing, and the interface table could not be read at all. net.InterfaceByName
// reports the last two identically, and reading a failed table read as an
// absent interface is what leaves a node forwarding with no chain installed.
func TestMeshInterfaceOwned(t *testing.T) {
	iface, meshIP := loopbackInterface(t)

	tests := []struct {
		name    string
		iface   string
		meshIP  string
		want    bool
		wantErr bool
	}{
		{name: "device carries the mesh address", iface: iface, meshIP: meshIP, want: true},
		{name: "device carries another address", iface: iface, meshIP: "100.64.0.7"},
		{name: "no interface carries the name", iface: "plexd-absent0", meshIP: meshIP},
		{name: "mesh address is not an address", iface: iface, meshIP: "", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := meshInterfaceOwned(tc.iface, tc.meshIP)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("meshInterfaceOwned(%q, %q) = %v, nil, want an error", tc.iface, tc.meshIP, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("meshInterfaceOwned(%q, %q) error = %v, want none: only an unreadable table is a failure", tc.iface, tc.meshIP, err)
			}
			if got != tc.want {
				t.Errorf("meshInterfaceOwned(%q, %q) = %v, want %v", tc.iface, tc.meshIP, got, tc.want)
			}
		})
	}
}

// freePort returns a port nothing is listening on, by taking one from the
// kernel and handing it straight back. A test that needs to reach the health
// listener has to know its address in advance, and health.Listen offers no way
// to report the port it settled on.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve a port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatalf("release the reserved port: %v", err)
	}
	return port
}

// PLEXD_HEALTH_LISTEN has to reach the socket that actually binds, not just the
// config struct — the point of the variable is that a probe can reach the
// listener, and only a served response proves that. The file here says the
// listener is off, so a 200 also proves PLEXD_HEALTH_ENABLED turned it back on:
// the two variables together are the whole file-less arrangement.
//
// The address is a loopback port rather than the 0.0.0.0 a Pod-network
// Deployment would use — a wildcard bind in a test claims a port on every
// interface of whatever machine runs it. What that costs is coverage of the
// wildcard itself, which is a kernel behaviour, not a plexd one; what is under
// test is that the address plexd binds is the one the environment named.
func TestRunUp_HealthListenFromEnvIsServed(t *testing.T) {
	// A control plane that holds its first request open, so registration is
	// still in flight while the probe runs. The health listener starts before
	// registration precisely so a probe during a slow one gets an answer, and
	// that is the window this test occupies.
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	useFirewallController(t, &failingFirewallController{err: errors.New("operation not permitted")})
	writeUpConfig(t, srv.URL, "policy:\n  enabled: false\n")
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	t.Setenv("PLEXD_HEALTH_ENABLED", "true")
	t.Setenv("PLEXD_HEALTH_LISTEN", addr)

	upErr := make(chan error, 1)
	go func() { upErr <- runUp(upCmd, nil) }()
	// Whatever the probe finds, registration has to be let go or runUp never
	// returns and the goroutine outlives the test.
	defer func() {
		close(release)
		if err := <-upErr; err == nil {
			t.Error("runUp() = nil, want the registration failure")
		} else if strings.Contains(err.Error(), "health listener cannot bind") {
			t.Errorf("runUp() error = %v, want %s to bind", err, addr)
		}
	}()

	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := http.Get("http://" + addr + "/healthz")
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET %s/healthz = %d, want 200", addr, resp.StatusCode)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET %s/healthz never succeeded: %v", addr, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// While registration waits out a 429 token_rate_limited answer, /readyz names
// the wait instead of "registration pending", so an operator probing a booting
// Node can tell a rate-limited enrolment from a broken one. writeUpConfig's 1s
// max_retry_duration is shorter than the 2s hint, so the second request coming
// at least 2s after the first also proves the retry budget no longer cuts the
// wait short in the running daemon.
func TestRunUp_ReadyzNamesARateLimitedRegistration(t *testing.T) {
	var requests atomic.Int32
	var arrivedMu sync.Mutex
	var arrived []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		arrivedMu.Lock()
		arrived = append(arrived, time.Now())
		arrivedMu.Unlock()
		if requests.Add(1) == 1 {
			w.Header().Set("Content-Type", "application/problem+json")
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"type":"about:blank","title":"BootstrapToken Rate Limited","status":429,"code":"token_rate_limited","detail":"POST /v1/register: retry after the interval in the Retry-After header."}`))
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	useFirewallController(t, &failingFirewallController{err: errors.New("operation not permitted")})
	writeUpConfig(t, srv.URL, "policy:\n  enabled: false\n")
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	t.Setenv("PLEXD_HEALTH_ENABLED", "true")
	t.Setenv("PLEXD_HEALTH_LISTEN", addr)

	upErr := make(chan error, 1)
	go func() { upErr <- runUp(upCmd, nil) }()

	const want = "not ready: registration rate limited\n"
	client := &http.Client{Timeout: time.Second}
	var bodies []string
	deadline := time.Now().Add(10 * time.Second)
	seen := false
	for !seen && time.Now().Before(deadline) {
		resp, err := client.Get("http://" + addr + "/readyz")
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			body := string(b)
			if body == want {
				seen = true
				break
			}
			if len(bodies) == 0 || bodies[len(bodies)-1] != body {
				bodies = append(bodies, body)
			}
		}
		select {
		case err := <-upErr:
			// runUp ended before the probe saw the reason; put the result
			// back for the assertions below.
			upErr <- err
			deadline = time.Now()
		case <-time.After(10 * time.Millisecond):
		}
	}
	if !seen {
		t.Errorf("GET %s/readyz never answered %q within 10s; bodies seen: %q", addr, want, bodies)
	}

	select {
	case err := <-upErr:
		if err == nil || !strings.Contains(err.Error(), "registration") {
			t.Errorf("runUp() error = %v, want the registration failure of the second attempt", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("runUp did not return after the second registration attempt")
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("control plane received %d register requests, want 2 (the 429, then the 400)", got)
	}
	arrivedMu.Lock()
	gap := arrived[1].Sub(arrived[0])
	arrivedMu.Unlock()
	if gap < 2*time.Second {
		t.Errorf("second register request came %v after the first, want at least the 2s Retry-After (the 1s budget must not cut the wait)", gap)
	}
}

// The failure mode the variable is verbatim for: an address the kernel refuses
// surfaces through the bind error, which names the address, rather than
// through a validation path that would have to guess at the cause.
func TestRunUp_HealthListenFromEnvSurfacesBindError(t *testing.T) {
	apiBase, requests := countingControlPlane(t)
	useFirewallController(t, &failingFirewallController{err: errors.New("operation not permitted")})
	writeUpConfig(t, apiBase, "policy:\n  enabled: false\n")
	t.Setenv("PLEXD_HEALTH_ENABLED", "true")
	t.Setenv("PLEXD_HEALTH_LISTEN", "not-an-address")

	err := runUp(upCmd, nil)
	if err == nil {
		t.Fatal("runUp() = nil, want the bind failure")
	}
	if !strings.Contains(err.Error(), "health listener cannot bind") {
		t.Fatalf("runUp() error = %v, want the bind error", err)
	}
	if !strings.Contains(err.Error(), "not-an-address") {
		t.Errorf("error %q does not name the rejected address", err.Error())
	}
	// The listener starts before registration, so a bad address must not have
	// spent the bootstrap token on the way to failing.
	if got := requests.Load(); got != 0 {
		t.Errorf("control plane received %d requests, want 0", got)
	}
}

// The node id and secret the fixture control plane hands back, and the values a
// seeded on-disk identity carries. The two differ so a test can tell which of
// the two registrar paths produced the credential the daemon then presents.
const (
	upTestNodeID     = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3"
	upResumedNodeID  = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b7"
	upTestSigningKID = "did:web:plexsphere.com#key-2026-04"
)

var (
	// The nsk travels and is stored as standard-padded base64 of 32 bytes; the
	// bearer envelope carries those bytes decoded.
	upTestNSKBytes    = bytes.Repeat([]byte{0x2a}, 32)
	upTestNSK         = base64.StdEncoding.EncodeToString(upTestNSKBytes)
	upResumedNSKBytes = bytes.Repeat([]byte{0x5b}, 32)
	upResumedNSK      = base64.StdEncoding.EncodeToString(upResumedNSKBytes)
	upTestSigningKey  = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, ed25519.PublicKeySize))
)

// wantBearerEnvelope spells out the credential the control plane admits —
// nsk_plexd_<base64url(node_id_bytes || nsk_bytes)>, unpadded — from the raw
// material rather than by calling NodeIdentity.BearerToken, so the assertion
// pins the wire format itself instead of agreeing with whatever the producer
// currently emits.
func wantBearerEnvelope(t *testing.T, nodeID string, nsk []byte) string {
	t.Helper()
	idBytes, err := hex.DecodeString(strings.ReplaceAll(nodeID, "-", ""))
	if err != nil {
		t.Fatalf("decode node id %q: %v", nodeID, err)
	}
	payload := make([]byte, 0, len(idBytes)+len(nsk))
	payload = append(payload, idBytes...)
	payload = append(payload, nsk...)
	return "Bearer nsk_plexd_" + base64.RawURLEncoding.EncodeToString(payload)
}

// authRecordingControlPlane admits registrations and records the Authorization
// header of every request that follows one. Every non-register route answers
// 200 with an empty JSON object: what the daemon makes of those responses is
// not under test, only the credential it presents while asking.
type authRecordingControlPlane struct {
	mu            sync.Mutex
	registrations int
	paths         []string
	auth          map[string]string
}

func newAuthRecordingControlPlane(t *testing.T) (*authRecordingControlPlane, string) {
	t.Helper()
	cp := &authRecordingControlPlane{auth: make(map[string]string)}
	srv := httptest.NewServer(http.HandlerFunc(cp.serve))
	t.Cleanup(srv.Close)
	return cp, srv.URL
}

func (cp *authRecordingControlPlane) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if r.Method == http.MethodPost && r.URL.Path == "/v1/register" {
		cp.mu.Lock()
		cp.registrations++
		cp.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(api.RegisterResponse{
			NodeID:           upTestNodeID,
			MeshIP:           "100.64.0.1",
			SigningPublicKey: upTestSigningKey,
			SigningKeyID:     upTestSigningKID,
			NSK:              upTestNSK,
			DomainMeshCIDR:   "100.64.0.0/10",
			PeerSnapshot:     []api.RegisterPeer{},
		})
		return
	}

	cp.mu.Lock()
	if _, seen := cp.auth[r.URL.Path]; !seen {
		cp.paths = append(cp.paths, r.URL.Path)
	}
	cp.auth[r.URL.Path] = r.Header.Get("Authorization")
	cp.mu.Unlock()
	_, _ = w.Write([]byte("{}"))
}

func (cp *authRecordingControlPlane) registerCount() int {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.registrations
}

// allAuth returns the Authorization header last seen on each path.
func (cp *authRecordingControlPlane) allAuth() map[string]string {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	out := make(map[string]string, len(cp.auth))
	for path, auth := range cp.auth {
		out[path] = auth
	}
	return out
}

// waitForAuthenticatedCall blocks until the daemon issues a request that is not
// the registration itself. Which route arrives first is not fixed —
// capabilities, heartbeat, the reconcile pull and the event stream all start
// within moments of each other — so the test waits for any of them rather than
// for a named one.
func (cp *authRecordingControlPlane) waitForAuthenticatedCall(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		cp.mu.Lock()
		seen := len(cp.paths)
		cp.mu.Unlock()
		if seen > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no authenticated request reached the control plane after registration")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// assertEveryCallPresentsEnvelope checks the credential on every
// post-registration request recorded so far. POST /v1/register is the only
// route that sends no bearer, so everything else the daemon asks for must carry
// the envelope — they all go through the one client, and which routes have run
// by now is a matter of scheduling.
func assertEveryCallPresentsEnvelope(t *testing.T, cp *authRecordingControlPlane, want, rawNSK string) {
	t.Helper()
	for path, got := range cp.allAuth() {
		switch got {
		case want:
		case "Bearer " + rawNSK:
			t.Errorf("Authorization on %s is the raw nsk, which the control plane refuses with 401: %q", path, got)
		default:
			t.Errorf("Authorization on %s = %q, want the bearer envelope %q", path, got, want)
		}
	}
}

// refusingControlPlane stands in for a control plane that removed this Node: it
// answers 401 nsk_invalid on every route but POST /v1/register until accept is
// called, and 200 with an empty JSON object from then on. Registration carries
// no credential, so it answers 403 token_consumed instead, as the control plane
// does for the spent token of a removed Node. It counts the requests on every
// path.
//
// Once accepted, the event stream is answered as a real control plane answers
// it: 200 text/event-stream, held open until the agent hangs up. An empty JSON
// object would end each stream at once, and the reconnect engine dials again
// without a wait after a clean close, so the fixture would draw a tight loop.
type refusingControlPlane struct {
	mu       sync.Mutex
	accepted bool
	requests map[string]int
}

func newRefusingControlPlane(t *testing.T) (*refusingControlPlane, string) {
	t.Helper()
	cp := &refusingControlPlane{requests: make(map[string]int)}
	srv := httptest.NewServer(http.HandlerFunc(cp.serve))
	t.Cleanup(srv.Close)
	return cp, srv.URL
}

func (cp *refusingControlPlane) serve(w http.ResponseWriter, r *http.Request) {
	cp.mu.Lock()
	cp.requests[r.URL.Path]++
	accepted := cp.accepted
	cp.mu.Unlock()

	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/register":
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"title":"Forbidden","code":"token_consumed"}`)
	case accepted && r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/events"):
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, ": ok\n\n")
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
	case accepted:
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	default:
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"title":"Unauthorized","code":"nsk_invalid"}`)
	}
}

// accept makes the control plane admit the node credential again.
func (cp *refusingControlPlane) accept() {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.accepted = true
}

// counts returns the number of requests seen so far on each path.
func (cp *refusingControlPlane) counts() map[string]int {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	out := make(map[string]int, len(cp.requests))
	for path, n := range cp.requests {
		out[path] = n
	}
	return out
}

// upDaemonYAML is the extra config a test needs to run the whole daemon rather
// than stop at registration: no firewall enforcement, no tunnel listener, and a
// node-API socket short enough to bind on every platform.
func upDaemonYAML(t *testing.T) string {
	t.Helper()
	return upDaemonYAMLWithTunnel(t, "tunnel:\n  enabled: false\n")
}

// upDaemonYAMLWithTunnel is upDaemonYAML with tunnelYAML in place of its
// tunnel block. An empty one leaves the tunnel at its defaults, which serve
// sessions and bind no listener.
func upDaemonYAMLWithTunnel(t *testing.T, tunnelYAML string) string {
	t.Helper()
	return fmt.Sprintf(`policy:
  enabled: false
%snode_api:
  socket_path: %s
`, tunnelYAML, shortSocketPath(t))
}

// startRunUp runs the daemon against a context the test owns and returns the
// shutdown func, which cancels that context and waits for runUp to return.
func startRunUp(t *testing.T) func() {
	t.Helper()
	// The firewall seam is nil rather than a controller: with enforcement off
	// nothing should reach a backend, and a nil one turns a call that does into
	// a skipped no-op instead of a panic in a daemon goroutine.
	useFirewallController(t, nil)
	return startRunUpDaemon(t)
}

// startRunUpDaemon is startRunUp for a test that points the firewall seam
// somewhere itself, which startRunUp otherwise decides.
func startRunUpDaemon(t *testing.T) func() {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	previous := upCmd.Context()
	upCmd.SetContext(ctx)

	errCh := make(chan error, 1)
	go func() { errCh <- runUp(upCmd, nil) }()

	return func() {
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("runUp() = %v, want a clean shutdown", err)
			}
		case <-time.After(drainTimeout + 30*time.Second):
			t.Error("runUp did not return after its context was cancelled")
		}
		upCmd.SetContext(previous)
	}
}

// seedIdentity writes the identity files LoadIdentity reads, so the next runUp
// resumes this node instead of registering a new one.
func seedIdentity(t *testing.T, dataDir, nodeID, nsk string) {
	t.Helper()
	seedIdentityWithMeshIP(t, dataDir, nodeID, nsk, "100.64.0.7")
}

// seedIdentityWithMeshIP is seedIdentity for a test that cares which address
// the node holds — the firewall baseline resolves its interface by it.
func seedIdentityWithMeshIP(t *testing.T, dataDir, nodeID, nsk, meshIP string) {
	t.Helper()
	err := registration.SaveIdentity(dataDir, &registration.NodeIdentity{
		NodeID:           nodeID,
		MeshIP:           meshIP,
		SigningPublicKey: upTestSigningKey,
		SigningKeyID:     upTestSigningKID,
		DomainMeshCIDR:   "100.64.0.0/10",
		PrivateKey:       bytes.Repeat([]byte{0x33}, 32),
		NodeSecretKey:    nsk,
	})
	if err != nil {
		t.Fatalf("seed identity in %s: %v", dataDir, err)
	}
}

// The credential runUp leaves on the shared control-plane client is the one
// every later call presents: heartbeat, reconcile pull, state reports,
// capability updates, metrics and audit ingest all go through that single
// client. Only the bearer envelope the registrar assembles is admitted, so a
// raw nsk left here answers 401 on all of them at once while the node still
// logs a successful registration and holds a mesh address — the failure this
// pins is a node that looks healthy and reports nothing.
//
// Both registrar paths are covered, because both arm the client and either one
// can be undone by a later assignment.
func TestRunUp_PresentsBearerEnvelopeAfterRegistration(t *testing.T) {
	t.Run("fresh registration", func(t *testing.T) {
		cp, apiBase := newAuthRecordingControlPlane(t)
		writeUpConfig(t, apiBase, upDaemonYAML(t))

		shutdown := startRunUp(t)
		defer shutdown()

		cp.waitForAuthenticatedCall(t)
		assertEveryCallPresentsEnvelope(t, cp, wantBearerEnvelope(t, upTestNodeID, upTestNSKBytes), upTestNSK)
		if n := cp.registerCount(); n != 1 {
			t.Errorf("control plane saw %d registrations, want 1", n)
		}
	})

	t.Run("resumed identity", func(t *testing.T) {
		cp, apiBase := newAuthRecordingControlPlane(t)
		dataDir := writeUpConfig(t, apiBase, upDaemonYAML(t))
		seedIdentity(t, dataDir, upResumedNodeID, upResumedNSK)

		shutdown := startRunUp(t)
		defer shutdown()

		cp.waitForAuthenticatedCall(t)
		assertEveryCallPresentsEnvelope(t, cp, wantBearerEnvelope(t, upResumedNodeID, upResumedNSKBytes), upResumedNSK)
		// A resumed identity contacts no one to load itself, so a registration
		// here would mean the daemon spent a bootstrap token it did not need.
		if n := cp.registerCount(); n != 0 {
			t.Errorf("control plane saw %d registrations, want 0 for a resumed identity", n)
		}
	})
}

// signingControlPlane registers a node with a Domain key it holds, without
// pull_signed, and signs every state pull with that key. Every other route
// answers 200 with an empty JSON object.
type signingControlPlane struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newSigningControlPlane(t *testing.T) string {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cp := &signingControlPlane{pub: pub, priv: priv}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { cp.serve(t, w, r) }))
	t.Cleanup(srv.Close)
	return srv.URL
}

func (cp *signingControlPlane) serve(t *testing.T, w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	key := api.NodeStateSigningKey{KeyID: "kid-signing", PublicKey: base64.StdEncoding.EncodeToString(cp.pub), KeyChanges: []api.Envelope{}}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/register":
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(api.RegisterResponse{
			NodeID: upTestNodeID, MeshIP: "100.64.0.1", SigningPublicKey: key.PublicKey, SigningKeyID: key.KeyID,
			NSK: upTestNSK, DomainMeshCIDR: "100.64.0.0/10", PeerSnapshot: []api.RegisterPeer{},
		})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/nodes/"+upTestNodeID+"/state":
		var body bytes.Buffer
		_ = json.NewEncoder(&body).Encode(map[string]any{"signing_key": key})
		sum := sha256.Sum256(body.Bytes())
		payload, _ := json.Marshal(api.NodeStatePullPayload{NodeID: upTestNodeID, Nonce: r.Header.Get(api.PullNonceHeader), BodySHA256: base64.StdEncoding.EncodeToString(sum[:])})
		env := api.Envelope{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1", Type: api.EventTypeNodeState, Scope: "domain:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1",
			KeyID: key.KeyID, IssuedAt: time.Now().UTC(), Payload: payload}
		msg, err := api.SignedMessage(env)
		if err != nil {
			t.Errorf("SignedMessage: %v", err)
		}
		env.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(cp.priv, msg))
		header, _ := json.Marshal(env)
		w.Header().Set(api.PullSignatureHeader, base64.StdEncoding.EncodeToString(header))
		_, _ = w.Write(body.Bytes())
	default:
		_, _ = w.Write([]byte("{}"))
	}
}

// A node registered without pull_signed keeps the requirement in
// identity.json once a pull verified, so a restart refuses unsigned pulls.
func TestRunUp_PersistsThePullSignatureRequirement(t *testing.T) {
	apiBase := newSigningControlPlane(t)
	dataDir := writeUpConfig(t, apiBase, upDaemonYAML(t))

	shutdown := startRunUp(t)
	defer shutdown()

	deadline := time.Now().Add(30 * time.Second)
	for {
		id, err := registration.LoadIdentity(dataDir)
		if err == nil && id.PullSignatureRequired {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("identity.json never held pull_signature_required after a verified pull (last load error: %v)", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A Node the control plane removed has every call that carries its credential
// answered 401, and every loop of the daemon used to keep calling at its usual
// rate for as long as the machine ran. Once the heartbeat parks on three refused
// heartbeats, the whole daemon has to fall silent toward the control plane, with
// the heartbeat's backed-off probe as the only call left, and plexd status has
// to say why. An accepted probe resumes the loops on their next cycle, without a
// restart. The event stream, refused at startup, comes back too: it used to stop
// on its first 401 for the life of the process.
func TestRunUp_ParksOnARefusedCredentialAndResumes(t *testing.T) {
	// Outside a cluster no PlexdHook list runs; an ambient
	// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")

	cp, apiBase := newRefusingControlPlane(t)
	// upDaemonYAML, with the socket path kept so the test reads what plexd
	// status reads. The third heartbeat parks 200ms in, and the probes then
	// follow 200ms, 400ms, 800ms and 1.6s apart.
	socketPath := shortSocketPath(t)
	dataDir := writeUpConfig(t, apiBase, fmt.Sprintf(`policy:
  enabled: false
tunnel:
  enabled: false
node_api:
  socket_path: %s
heartbeat:
  interval: 100ms
reconcile:
  interval: 1s
`, socketPath))
	seedIdentity(t, dataDir, upResumedNodeID, upResumedNSK)

	shutdown := startRunUp(t)
	defer shutdown()

	// One client for every poll, so the polls share a connection.
	nodeAPI := newSocketClient(socketPath)
	defer nodeAPI.CloseIdleConnections()
	// credential reads the control_plane_credential metadata key the way plexd
	// status does. It fails while the node API is not serving yet.
	credential := func() (value string, present bool, err error) {
		resp, err := nodeAPI.Get(socketURL("/v1/state"))
		if err != nil {
			return "", false, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", false, fmt.Errorf("GET /v1/state: %s", resp.Status)
		}
		var summary nodeapi.StateSummary
		if err := json.NewDecoder(resp.Body).Decode(&summary); err != nil {
			return "", false, err
		}
		value, present = summary.Metadata["control_plane_credential"]
		return value, present, nil
	}

	heartbeatPath := "/v1/nodes/" + upResumedNodeID + "/heartbeat"
	statePath := "/v1/nodes/" + upResumedNodeID + "/state"

	deadline := time.Now().Add(30 * time.Second)
	for {
		if value, _, err := credential(); err == nil && value == "refused" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("control_plane_credential never read refused: the heartbeat did not park, or nothing published it")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Parked: the gate stops every loop before it sends, the event stream's
	// backed-off retries included, so nothing but the heartbeat's probe
	// reaches the control plane. The window spans two
	// reconcile cycles, and with the probes backing off from 200ms at most three
	// of them fall into it.
	before := cp.counts()
	quiet := time.Now().Add(2 * time.Second)
	for time.Now().Before(quiet) {
		for path, n := range cp.counts() {
			if path != heartbeatPath && n != before[path] {
				t.Fatalf("%d requests on %s while parked, want none: only the heartbeat probes", n-before[path], path)
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	parked := cp.counts()
	if n := parked[heartbeatPath] - before[heartbeatPath]; n > 3 {
		t.Errorf("%d heartbeats in 2s while parked, want at most 3 backed-off probes", n)
	}

	// The next probe is accepted, which lifts the mark, and the reconciler's
	// next cycle pulls state again.
	cp.accept()
	acceptedAt := time.Now()
	deadline = acceptedAt.Add(5 * time.Second)
	for {
		_, present, err := credential()
		cleared := err == nil && !present
		pulls := cp.counts()[statePath] - parked[statePath]
		if cleared && pulls > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("5s after the control plane accepted the credential: control_plane_credential cleared = %v and %d state pulls, want it cleared and a pull", cleared, pulls)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// The event stream backs off from 1s and retries behind the gate, so it
	// reconnects at its first attempt after the probe lifted the mark. The
	// fixture holds an accepted stream open: further dials in a short window
	// would mean the stream ends and the agent re-dials it in a loop.
	eventsPath := "/v1/nodes/" + upResumedNodeID + "/events"
	deadline = acceptedAt.Add(20 * time.Second)
	for cp.counts()[eventsPath] == parked[eventsPath] {
		if time.Now().After(deadline) {
			t.Fatal("20s after the control plane accepted the credential, no event stream was dialled: the stream did not come back")
		}
		time.Sleep(10 * time.Millisecond)
	}
	streamed := cp.counts()[eventsPath]
	time.Sleep(2 * time.Second)
	if n := cp.counts()[eventsPath] - streamed; n > 2 {
		t.Errorf("%d more event stream dials in the 2s after it reconnected, want at most 2: the accepted stream is held open", n)
	}
}

// The one rule that keeps the two layers from drifting apart again: the
// registrar owns the client's bearer, and nothing else assigns it. The
// production code is the subject: a test may still arm a client to set a
// scenario up.
func TestNoProductionCodeOutsideRegistrationSetsTheBearer(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	// Where the credential is legitimately owned or defined.
	allowed := map[string]bool{
		filepath.Join("internal", "registration", "registrar.go"): true,
		filepath.Join("internal", "api", "client.go"):             true,
	}

	var offenders []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "vendor" {
				return filepath.SkipDir
			}
			// tools/ is build and docs tooling, not code plexd ships:
			// the docs figure generator names SetAuthToken in labels.
			if path == filepath.Join(root, "tools") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !strings.Contains(string(src), "SetAuthToken(") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if !allowed[rel] {
			offenders = append(offenders, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk the tree: %v", err)
	}
	for _, file := range offenders {
		t.Errorf("%s sets the control-plane bearer: Register arms the client with the envelope on every path, so an assignment here can only replace it with something the control plane refuses", file)
	}
}

// ---------------------------------------------------------------------------
// Capability manifest and the digest that travels with it
// ---------------------------------------------------------------------------

// declaredHooks re-encodes each hook's digest into the manifest's wire form and
// drops what it cannot convert. Dropping matters more than converting: the
// manifest is validated as a whole, so one unusable entry would cost the binary
// version and digest of the entire report.
func TestDeclaredHooks(t *testing.T) {
	sum := sha256.Sum256([]byte("hook payload"))
	hexDigest := hex.EncodeToString(sum[:])
	wantChecksum := base64.StdEncoding.EncodeToString(sum[:])

	got := declaredHooks([]api.HookInfo{
		{Name: "post-install", Checksum: hexDigest},
		{Name: "no-checksum"},
		{Name: "not-a-digest", Checksum: "zzzz"},
		{Name: "nightly", Checksum: hexDigest},
	}, discardLogger())

	want := []api.DeclaredHook{
		{Name: "post-install", Checksum: wantChecksum},
		{Name: "nightly", Checksum: wantChecksum},
	}
	if len(got) != len(want) {
		t.Fatalf("declaredHooks returned %d entries (%+v), want %d", len(got), got, len(want))
	}
	for i := range want {
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Errorf("entry %d = %+v, want %+v", i, got[i], want[i])
		}
	}

	// Nil rather than an empty slice: the field is omitempty, and `null` where
	// the contract expects an array is a decode failure upstream.
	if got := declaredHooks(nil, discardLogger()); got != nil {
		t.Errorf("declaredHooks(nil) = %+v, want nil", got)
	}
	if got := declaredHooks([]api.HookInfo{{Name: "bad", Checksum: "zzzz"}}, discardLogger()); got != nil {
		t.Errorf("declaredHooks with no convertible entry = %+v, want nil", got)
	}

	// Past the contract's cap the control plane refuses the whole manifest with
	// 400 declared_hooks_too_many. The watcher sorts by name, so the input here
	// is sorted and the lowest names are the ones kept.
	hooksNamed := func(n int) []api.HookInfo {
		hooks := make([]api.HookInfo, 0, n)
		for i := range n {
			hooks = append(hooks, api.HookInfo{Name: fmt.Sprintf("hook-%03d", i), Checksum: hexDigest})
		}
		return hooks
	}
	t.Run("past the cap", func(t *testing.T) {
		rec := newRecordingHandler()
		got := declaredHooks(hooksNamed(129), slog.New(rec))
		if len(got) != 128 {
			t.Fatalf("declaredHooks returned %d entries, want 128", len(got))
		}
		if first, last := got[0].Name, got[len(got)-1].Name; first != "hook-000" || last != "hook-127" {
			t.Errorf("kept %s..%s, want hook-000..hook-127", first, last)
		}
		if n := rec.count(slog.LevelWarn, declaredHooksCappedMsg); n != 1 {
			t.Fatalf("cap warnings = %d, want 1", n)
		}
		if attrs := rec.attrsOf(slog.LevelWarn, declaredHooksCappedMsg); attrs["cap"] != "128" || attrs["dropped"] != "1" {
			t.Errorf("cap warning attrs = %v, want cap=128 dropped=1", attrs)
		}
	})
	// The cap cuts entries, not what they carry, so the entries it keeps must
	// still hold their metadata.
	t.Run("past the cap with metadata", func(t *testing.T) {
		rec := newRecordingHandler()
		params := []api.ActionParam{{Name: "region", Type: "string", Required: true, Description: "Target region"}}
		hooks := hooksNamed(129)
		for i := range hooks {
			hooks[i].Description = "Runs " + hooks[i].Name
			hooks[i].Parameters = params
			hooks[i].Timeout = "30s"
			hooks[i].Sandbox = "none"
		}
		got := declaredHooks(hooks, slog.New(rec))
		if len(got) != 128 {
			t.Fatalf("declaredHooks returned %d entries, want 128", len(got))
		}
		if n := rec.count(slog.LevelWarn, declaredHooksCappedMsg); n != 1 {
			t.Fatalf("cap warnings = %d, want 1", n)
		}
		if attrs := rec.attrsOf(slog.LevelWarn, declaredHooksCappedMsg); attrs["cap"] != "128" || attrs["dropped"] != "1" {
			t.Errorf("cap warning attrs = %v, want cap=128 dropped=1", attrs)
		}
		for i := range 128 {
			want := api.DeclaredHook{
				Name:           fmt.Sprintf("hook-%03d", i),
				Checksum:       wantChecksum,
				Description:    fmt.Sprintf("Runs hook-%03d", i),
				Parameters:     params,
				TimeoutSeconds: 30,
				SandboxLevel:   "none",
			}
			if !reflect.DeepEqual(got[i], want) {
				t.Errorf("entry %d = %+v, want %+v", i, got[i], want)
			}
		}
	})
	t.Run("at the cap", func(t *testing.T) {
		rec := newRecordingHandler()
		if got := declaredHooks(hooksNamed(128), slog.New(rec)); len(got) != 128 {
			t.Errorf("declaredHooks returned %d entries, want 128", len(got))
		}
		if n := rec.count(slog.LevelWarn, declaredHooksCappedMsg); n != 0 {
			t.Errorf("cap warnings = %d, want 0", n)
		}
	})
	// An entry dropped as unconvertible does not count: the cap is on what goes
	// out, so this list fits and nothing is lost to it.
	t.Run("an unconvertible entry does not count", func(t *testing.T) {
		rec := newRecordingHandler()
		hooks := append([]api.HookInfo{{Name: "bad", Checksum: "zzzz"}}, hooksNamed(128)...)
		if got := declaredHooks(hooks, slog.New(rec)); len(got) != 128 {
			t.Errorf("declaredHooks returned %d entries, want 128", len(got))
		}
		if n := rec.count(slog.LevelWarn, declaredHooksCappedMsg); n != 0 {
			t.Errorf("cap warnings = %d, want 0", n)
		}
	})
	// A blank name is refused with 400 declared_hook_invalid. JSON turns invalid
	// UTF-8 into U+FFFD, so the last two arrive as one name, which is refused
	// with 400 declared_hook_duplicate. Either would cost the whole manifest.
	t.Run("a name the contract cannot carry", func(t *testing.T) {
		rec := newRecordingHandler()
		got := declaredHooks([]api.HookInfo{
			{Name: " ", Checksum: hexDigest},
			{Name: "\t", Checksum: hexDigest},
			{Name: " ", Checksum: hexDigest},
			{Name: "a\xfe", Checksum: hexDigest},
			{Name: "a\xff", Checksum: hexDigest},
			{Name: "deploy", Checksum: hexDigest},
		}, slog.New(rec))
		if want := (api.DeclaredHook{Name: "deploy", Checksum: wantChecksum}); len(got) != 1 || !reflect.DeepEqual(got[0], want) {
			t.Errorf("declaredHooks = %+v, want only %+v", got, want)
		}
		if n := rec.count(slog.LevelWarn, declaredHookOmittedMsg); n != 5 {
			t.Errorf("omission warnings = %d, want 5", n)
		}
	})
}

const (
	declaredHookOmittedMsg    = "hook omitted from the capability manifest"
	declaredHooksCappedMsg    = "hooks beyond the capability manifest cap omitted"
	hookMetadataOmittedMsg    = "hook metadata omitted from the capability manifest"
	plexdHookOmittedMsg       = "plexd hook omitted from the capability manifest"
	plexdHookParamRepeatedMsg = "plexd hook parameter repeated; the later value is reported"
	plexdHooksCappedMsg       = "plexd hooks beyond the capability manifest cap omitted"
)

// metadataHook returns a hook that declares all four fields, and the entry it
// converts to. Each test below breaks one field and compares the rest against
// this entry, because a hook keeps what it can carry.
func metadataHook() (api.HookInfo, api.DeclaredHook) {
	sum := sha256.Sum256([]byte("hook payload"))
	// Built twice, so a test that edits the hook's list leaves the entry's alone.
	params := func() []api.ActionParam {
		return []api.ActionParam{
			{Name: "region", Type: "string", Required: true, Description: "Target region"},
			{Name: "dry_run", Type: "bool", Default: "false", Description: "Report without changing anything"},
		}
	}
	hook := api.HookInfo{
		Name:        "deploy",
		Description: "Rolls the deployment forward",
		Checksum:    hex.EncodeToString(sum[:]),
		Parameters:  params(),
		Timeout:     "30s",
		Sandbox:     "none",
	}
	entry := api.DeclaredHook{
		Name:           "deploy",
		Checksum:       base64.StdEncoding.EncodeToString(sum[:]),
		Description:    "Rolls the deployment forward",
		Parameters:     params(),
		TimeoutSeconds: 30,
		SandboxLevel:   "none",
	}
	return hook, entry
}

// declareOne converts one hook through declaredHooks and returns its entry with
// a log of its own, because attrsOf reads the first matching record. It fails the
// test when the hook is gone: broken metadata costs a field, never the hook.
func declareOne(t *testing.T, h api.HookInfo) (api.DeclaredHook, *recordingHandler) {
	t.Helper()
	rec := newRecordingHandler()
	got := declaredHooks([]api.HookInfo{h}, slog.New(rec))
	if len(got) != 1 {
		t.Fatalf("declaredHooks returned %d entries (%+v), want the hook kept", len(got), got)
	}
	return got[0], rec
}

// assertOmitted pins the one warning a left-off field logs. wantErr is a part of
// the error attribute.
func assertOmitted(t *testing.T, rec *recordingHandler, field, wantErr string) {
	t.Helper()
	if n := rec.count(slog.LevelWarn, hookMetadataOmittedMsg); n != 1 {
		t.Fatalf("omission warnings = %d, want 1", n)
	}
	attrs := rec.attrsOf(slog.LevelWarn, hookMetadataOmittedMsg)
	if attrs["hook"] != "deploy" || attrs["field"] != field {
		t.Errorf("omission attrs = %v, want hook=deploy field=%s", attrs, field)
	}
	if !strings.Contains(attrs["error"], wantErr) {
		t.Errorf("omission error = %q, want it to contain %q", attrs["error"], wantErr)
	}
}

// assertNotOmitted pins that nothing was left off.
func assertNotOmitted(t *testing.T, rec *recordingHandler) {
	t.Helper()
	if n := rec.countAt(slog.LevelWarn); n != 0 {
		t.Errorf("warnings = %d, want 0", n)
	}
}

// assertEntry compares a converted entry with the one wanted.
func assertEntry(t *testing.T, got, want api.DeclaredHook) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("entry = %+v, want %+v", got, want)
	}
}

func TestDeclaredHooks_CarriesSidecarMetadata(t *testing.T) {
	hook, want := metadataHook()
	got, rec := declareOne(t, hook)
	assertEntry(t, got, want)
	assertNotOmitted(t, rec)
}

// A hook with no sidecar goes on the wire as it did before the entry grew, which
// is what a control plane that predates the contract accepts.
func TestDeclaredHooks_NoMetadataMarshalsToTheShortEntry(t *testing.T) {
	hook, entry := metadataHook()
	got, rec := declareOne(t, api.HookInfo{Name: hook.Name, Checksum: hook.Checksum})
	assertNotOmitted(t, rec)

	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal entry: %v", err)
	}
	if want := `{"name":"deploy","checksum":"` + entry.Checksum + `"}`; string(raw) != want {
		t.Errorf("marshaled entry = %s, want %s", raw, want)
	}
}

// A sidecar's "parameters": [] must compare equal to a sidecar without the key,
// or the reporter sees a change where the wire shows none.
func TestDeclaredHooks_EmptyParametersStayOffTheWire(t *testing.T) {
	for name, params := range map[string][]api.ActionParam{
		"nil":   nil,
		"empty": {},
	} {
		t.Run(name, func(t *testing.T) {
			hook, _ := metadataHook()
			hook.Parameters = params
			got, rec := declareOne(t, hook)
			if got.Parameters != nil {
				t.Errorf("Parameters = %#v, want nil", got.Parameters)
			}
			assertNotOmitted(t, rec)

			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatalf("marshal entry: %v", err)
			}
			if strings.Contains(string(raw), `"parameters"`) {
				t.Errorf("marshaled entry carries parameters: %s", raw)
			}
		})
	}
}

func TestDeclaredHooks_NoTimeoutDeclared(t *testing.T) {
	for _, timeout := range []string{"", "0s"} {
		t.Run("timeout "+timeout, func(t *testing.T) {
			hook, want := metadataHook()
			hook.Timeout = timeout
			want.TimeoutSeconds = 0
			got, rec := declareOne(t, hook)
			assertEntry(t, got, want)
			assertNotOmitted(t, rec)

			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatalf("marshal entry: %v", err)
			}
			if strings.Contains(string(raw), `"timeout_seconds"`) {
				t.Errorf("marshaled entry carries timeout_seconds: %s", raw)
			}
		})
	}
}

// The rounding goes up because a sub-second timeout must not read as none
// declared, and the top of the table sits on the contract's 86400.
func TestHookTimeoutSeconds_RoundsUp(t *testing.T) {
	tests := []struct {
		timeout string
		want    int64
	}{
		{"", 0},
		{"0s", 0},
		{"1ns", 1},
		{"500ms", 1},
		{"1s", 1},
		{"1001ms", 2},
		{"1500ms", 2},
		{"30s", 30},
		{"23h59m59.5s", 86400},
		{"24h", 86400},
	}
	for _, tt := range tests {
		t.Run("timeout "+tt.timeout, func(t *testing.T) {
			got, err := hookTimeoutSeconds(tt.timeout)
			if err != nil {
				t.Fatalf("hookTimeoutSeconds(%q): %v", tt.timeout, err)
			}
			if got != tt.want {
				t.Errorf("hookTimeoutSeconds(%q) = %d, want %d", tt.timeout, got, tt.want)
			}

			hook, want := metadataHook()
			hook.Timeout = tt.timeout
			want.TimeoutSeconds = tt.want
			entry, rec := declareOne(t, hook)
			assertEntry(t, entry, want)
			assertNotOmitted(t, rec)
		})
	}
}

func TestDeclaredHooks_BadTimeoutKeepsTheOtherFields(t *testing.T) {
	tests := []struct {
		name    string
		timeout string
		wantErr string
	}{
		{"past the bound", "24h0m1s", "0 to 24h0m0s"},
		{"one nanosecond past the bound", "24h0m0.000000001s", "0 to 24h0m0s"},
		// Rounded first, this one wraps past zero. The bound has to see it raw.
		{"the largest duration", "2562047h47m16.854775807s", "0 to 24h0m0s"},
		{"negative", "-5s", "0 to 24h0m0s"},
		// Rounded first, this one reads 0, which means none declared.
		{"negative by less than a second", "-500ms", "0 to 24h0m0s"},
		{"no unit", "30", "missing unit"},
		{"not a duration", "soon", "invalid duration"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hook, want := metadataHook()
			hook.Timeout = tt.timeout
			want.TimeoutSeconds = 0
			got, rec := declareOne(t, hook)
			assertEntry(t, got, want)
			assertOmitted(t, rec, "timeout", tt.wantErr)
		})
	}
}

// Characters are code points, so the fixture is multi-byte: a limit counted in
// bytes fails at the limit, not past it.
func TestDeclaredHooks_DescriptionLimit(t *testing.T) {
	t.Run("at the limit", func(t *testing.T) {
		hook, want := metadataHook()
		hook.Description = strings.Repeat("é", 4096)
		want.Description = hook.Description
		got, rec := declareOne(t, hook)
		assertEntry(t, got, want)
		assertNotOmitted(t, rec)
	})
	t.Run("past the limit", func(t *testing.T) {
		hook, want := metadataHook()
		hook.Description = strings.Repeat("é", 4097)
		want.Description = ""
		got, rec := declareOne(t, hook)
		assertEntry(t, got, want)
		assertOmitted(t, rec, "description", "4096")
	})
	// The count covers the string as written, as the control plane's does.
	t.Run("past the limit by a trailing newline", func(t *testing.T) {
		hook, want := metadataHook()
		hook.Description = strings.Repeat("é", 4096) + "\n"
		want.Description = ""
		got, rec := declareOne(t, hook)
		assertEntry(t, got, want)
		assertOmitted(t, rec, "description", "4096")
	})
}

func TestDeclaredHooks_SandboxLimit(t *testing.T) {
	t.Run("at the limit", func(t *testing.T) {
		hook, want := metadataHook()
		hook.Sandbox = strings.Repeat("é", 64)
		want.SandboxLevel = hook.Sandbox
		got, rec := declareOne(t, hook)
		assertEntry(t, got, want)
		assertNotOmitted(t, rec)
	})
	t.Run("past the limit", func(t *testing.T) {
		hook, want := metadataHook()
		hook.Sandbox = strings.Repeat("é", 65)
		want.SandboxLevel = ""
		got, rec := declareOne(t, hook)
		assertEntry(t, got, want)
		assertOmitted(t, rec, "sandbox", "64")
	})
}

func TestDeclaredHooks_ParameterCountLimit(t *testing.T) {
	paramsNamed := func(n int) []api.ActionParam {
		params := make([]api.ActionParam, 0, n)
		for i := range n {
			params = append(params, api.ActionParam{Name: fmt.Sprintf("param-%02d", i), Type: "string"})
		}
		return params
	}
	t.Run("at the limit", func(t *testing.T) {
		hook, want := metadataHook()
		hook.Parameters = paramsNamed(64)
		want.Parameters = paramsNamed(64)
		got, rec := declareOne(t, hook)
		assertEntry(t, got, want)
		assertNotOmitted(t, rec)
	})
	t.Run("past the limit", func(t *testing.T) {
		hook, want := metadataHook()
		hook.Parameters = paramsNamed(65)
		want.Parameters = nil
		got, rec := declareOne(t, hook)
		assertEntry(t, got, want)
		assertOmitted(t, rec, "parameters", "65 parameters")
	})
}

// One bad name takes the whole list: a form with a required parameter missing
// misleads.
func TestDeclaredHooks_ParameterNameRules(t *testing.T) {
	good := api.ActionParam{Name: "region", Type: "string", Required: true}
	tests := []struct {
		name    string
		params  []api.ActionParam
		wantErr string
	}{
		{"empty", []api.ActionParam{good, {Name: ""}}, "blank name"},
		{"whitespace only", []api.ActionParam{good, {Name: " \t"}}, "blank name"},
		{"declared twice", []api.ActionParam{good, {Name: "region"}}, "declared twice"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hook, want := metadataHook()
			hook.Parameters = tt.params
			want.Parameters = nil
			got, rec := declareOne(t, hook)
			assertEntry(t, got, want)
			assertOmitted(t, rec, "parameters", tt.wantErr)
		})
	}

	// The control plane compares names raw, so these two are distinct there.
	t.Run("names that differ only in whitespace", func(t *testing.T) {
		params := []api.ActionParam{good, {Name: " region"}}
		hook, want := metadataHook()
		hook.Parameters = params
		want.Parameters = params
		got, rec := declareOne(t, hook)
		assertEntry(t, got, want)
		assertNotOmitted(t, rec)
	})
}

// parameterTextFields sets each text field of a parameter, so a limit test can
// walk them all.
var parameterTextFields = map[string]func(p *api.ActionParam, s string){
	"name":        func(p *api.ActionParam, s string) { p.Name = s },
	"type":        func(p *api.ActionParam, s string) { p.Type = s },
	"default":     func(p *api.ActionParam, s string) { p.Default = s },
	"description": func(p *api.ActionParam, s string) { p.Description = s },
}

func TestDeclaredHooks_ParameterTextLimits(t *testing.T) {
	for field, set := range parameterTextFields {
		t.Run(field+" at the limit", func(t *testing.T) {
			hook, want := metadataHook()
			set(&hook.Parameters[1], strings.Repeat("é", 4096))
			set(&want.Parameters[1], strings.Repeat("é", 4096))
			got, rec := declareOne(t, hook)
			assertEntry(t, got, want)
			assertNotOmitted(t, rec)
		})
		t.Run(field+" past the limit", func(t *testing.T) {
			hook, want := metadataHook()
			set(&hook.Parameters[1], strings.Repeat("é", 4097))
			want.Parameters = nil
			got, rec := declareOne(t, hook)
			assertEntry(t, got, want)
			assertOmitted(t, rec, "parameters", field+" has more than 4096 characters")
		})
	}
}

// The contract refuses a NUL in any of these strings, so one costs the whole
// manifest however short the string is.
func TestDeclaredHooks_NULIsLeftOff(t *testing.T) {
	const withNUL = "a\x00b"
	t.Run("description", func(t *testing.T) {
		hook, want := metadataHook()
		hook.Description = withNUL
		want.Description = ""
		got, rec := declareOne(t, hook)
		assertEntry(t, got, want)
		assertOmitted(t, rec, "description", "NUL")
	})
	t.Run("sandbox", func(t *testing.T) {
		hook, want := metadataHook()
		hook.Sandbox = withNUL
		want.SandboxLevel = ""
		got, rec := declareOne(t, hook)
		assertEntry(t, got, want)
		assertOmitted(t, rec, "sandbox", "NUL")
	})
	for field, set := range parameterTextFields {
		t.Run("parameter "+field, func(t *testing.T) {
			hook, want := metadataHook()
			set(&hook.Parameters[1], withNUL)
			want.Parameters = nil
			got, rec := declareOne(t, hook)
			assertEntry(t, got, want)
			assertOmitted(t, rec, "parameters", field+" has more than 4096 characters or a NUL")
		})
	}
}

// Each field fails on its own, so a hook with all four broken still reports
// with its name and digest, and the log names every field.
func TestDeclaredHooks_EveryFieldBrokenKeepsTheHook(t *testing.T) {
	hook, entry := metadataHook()
	hook.Description = "a\x00b"
	hook.Parameters = []api.ActionParam{{Name: ""}}
	hook.Timeout = "soon"
	hook.Sandbox = "a\x00b"
	got, rec := declareOne(t, hook)
	assertEntry(t, got, api.DeclaredHook{Name: entry.Name, Checksum: entry.Checksum})
	if n := rec.count(slog.LevelWarn, hookMetadataOmittedMsg); n != 4 {
		t.Errorf("omission warnings = %d, want 4", n)
	}
}

// A rolled-out hook goes on the wire with source rollout and the version it was
// installed from, which the control plane needs to take the published checksum
// as the hook's baseline.
func TestDeclaredHooks_RolloutEntryCarriesSourceAndVersion(t *testing.T) {
	hook, want := metadataHook()
	hook.Source = api.HookSourceRollout
	hook.Version = 2
	want.Source = api.HookSourceRollout
	want.Version = 2
	got, rec := declareOne(t, hook)
	assertEntry(t, got, want)
	assertNotOmitted(t, rec)

	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal entry: %v", err)
	}
	if !bytes.Contains(raw, []byte(`"source":"rollout","version":2`)) {
		t.Errorf("marshaled entry = %s, want it to carry \"source\":\"rollout\",\"version\":2", raw)
	}
}

// The contract reads an absent source as local, so a hand-placed hook is sent
// with no source key and no version, whatever its HookInfo carries.
func TestDeclaredHooks_LocalEntryHasNoSourceKey(t *testing.T) {
	for _, source := range []string{api.HookSourceLocal, ""} {
		t.Run("source "+strconv.Quote(source), func(t *testing.T) {
			hook, want := metadataHook()
			hook.Source = source
			hook.Version = 7
			got, rec := declareOne(t, hook)
			assertEntry(t, got, want)
			assertNotOmitted(t, rec)

			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatalf("marshal entry: %v", err)
			}
			for _, key := range []string{`"source"`, `"version"`} {
				if bytes.Contains(raw, []byte(key)) {
					t.Errorf("marshaled entry carries %s: %s", key, raw)
				}
			}
		})
	}
}

// A Node with no rolled-out hook must send the bytes it sent before rollouts
// existed, or a control plane that predates them would refuse its manifest.
// The literal is what declaredHooks produced for these hooks before Source and
// Version reached the entry; the hooks carry the Source discovery stamps on a
// hand-placed hook.
func TestDeclaredHooks_LocalHooksMarshalAsBefore(t *testing.T) {
	hook, _ := metadataHook()
	hook.Source = api.HookSourceLocal
	bare := api.HookInfo{Name: "nightly", Source: api.HookSourceLocal, Checksum: hook.Checksum, Parameters: []api.ActionParam{}}

	got := declaredHooks([]api.HookInfo{hook, bare}, discardLogger())

	raw, err := json.Marshal(api.CapabilityManifestRequest{
		BinaryVersion:  "v1.2.3",
		BinaryChecksum: "oRgzMYbPq/PeONcfPaVDlPGsFA3to6DcRfl1j0SYLuI=",
		DeclaredHooks:  got,
	})
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	const golden = `{"binary_version":"v1.2.3",` +
		`"binary_checksum":"oRgzMYbPq/PeONcfPaVDlPGsFA3to6DcRfl1j0SYLuI=",` +
		`"declared_hooks":[` +
		`{"name":"deploy","checksum":"oRgzMYbPq/PeONcfPaVDlPGsFA3to6DcRfl1j0SYLuI=",` +
		`"description":"Rolls the deployment forward",` +
		`"parameters":[` +
		`{"name":"region","type":"string","required":true,"description":"Target region"},` +
		`{"name":"dry_run","type":"bool","required":false,"default":"false","description":"Report without changing anything"}],` +
		`"timeout_seconds":30,"sandbox_level":"none"},` +
		`{"name":"nightly","checksum":"oRgzMYbPq/PeONcfPaVDlPGsFA3to6DcRfl1j0SYLuI="}]}`
	if string(raw) != golden {
		t.Errorf("manifest =\n%s\nwant\n%s", raw, golden)
	}
}

// The error reaches an operator through the log, so it has to name both the
// violation and the parameter.
func TestHookParametersError(t *testing.T) {
	tests := []struct {
		name    string
		params  []api.ActionParam
		wantErr []string
	}{
		{name: "nil"},
		{name: "empty", params: []api.ActionParam{}},
		{
			name:    "too many",
			params:  make([]api.ActionParam, 65),
			wantErr: []string{"65 parameters", "at most 64"},
		},
		{
			name:    "blank name",
			params:  []api.ActionParam{{Name: "region"}, {Name: "  "}, {Name: "zone"}},
			wantErr: []string{"parameter 2 of 3", "blank name"},
		},
		{
			name:    "declared twice",
			params:  []api.ActionParam{{Name: "region"}, {Name: "region"}},
			wantErr: []string{`"region"`, "declared twice"},
		},
		{
			name:    "text past the limit",
			params:  []api.ActionParam{{Name: "region", Type: strings.Repeat("x", 4097)}},
			wantErr: []string{`"region"`, "type", "4096"},
		},
		{
			name:    "a NUL in the name",
			params:  []api.ActionParam{{Name: "a\x00b"}},
			wantErr: []string{`"a\x00b"`, "name", "NUL"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := hookParametersError(tt.params)
			if len(tt.wantErr) == 0 {
				if err != nil {
					t.Fatalf("hookParametersError = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatal("hookParametersError = nil, want an error")
			}
			for _, want := range tt.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("hookParametersError = %q, want it to contain %q", err, want)
				}
			}
		})
	}
}

// discoveredPlexdHooks turns listed PlexdHook resources into plexd_hooks
// entries. It follows declaredHooks: an entry the control plane would refuse
// costs the whole manifest, so what cannot be reported is dropped with a
// warning instead of sent.
func TestDiscoveredPlexdHooks(t *testing.T) {
	const digest = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	upperDigest := "sha256:" + strings.ToUpper(strings.TrimPrefix(digest, "sha256:"))
	template := func(image string) *kubernetes.PlexdHookJobTemplate {
		return &kubernetes.PlexdHookJobTemplate{Image: image}
	}

	rec := newRecordingHandler()
	got := discoveredPlexdHooks([]kubernetes.PlexdHook{
		{Name: "nightly-backup", Spec: kubernetes.PlexdHookSpec{
			JobTemplate: template("registry.example/backup:1.4@" + digest),
			Parameters: []kubernetes.PlexdHookParam{
				{Name: "retention", Value: "7d"},
				{Name: "target", Value: "/var/backups"},
				{Name: "retention", Value: "30d"},
			},
		}},
		{Name: "tag-pinned", Spec: kubernetes.PlexdHookSpec{JobTemplate: template("alpine:3.19")}},
		{Name: "no-template"},
		{Name: "uppercase-digest", Spec: kubernetes.PlexdHookSpec{JobTemplate: template("busybox@" + upperDigest)}},
		{Name: "disk-check", Spec: kubernetes.PlexdHookSpec{JobTemplate: template("busybox@" + digest), Privileged: true}},
	}, slog.New(rec))

	// Sorted by name. The privileged hook is not sandboxed and, having no
	// parameters, carries no map.
	want := []api.DiscoveredPlexdHook{
		{Name: "disk-check", ImageDigest: digest},
		{
			Name:        "nightly-backup",
			ImageDigest: digest,
			Parameters:  map[string]string{"retention": "30d", "target": "/var/backups"},
			Sandbox:     true,
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discoveredPlexdHooks = %+v\nwant %+v", got, want)
	}

	// Each dropped entry is named with the image it would have run, including
	// the busybox:latest default a hook without a job template gets.
	omitted := map[string]string{}
	rec.mu.Lock()
	for _, r := range rec.records {
		if r.level == slog.LevelWarn && r.msg == plexdHookOmittedMsg {
			omitted[r.attrs["hook"]] = r.attrs["image"]
		}
	}
	rec.mu.Unlock()
	wantOmitted := map[string]string{
		"tag-pinned":       "alpine:3.19",
		"no-template":      "busybox:latest",
		"uppercase-digest": "busybox@" + upperDigest,
	}
	if !reflect.DeepEqual(omitted, wantOmitted) {
		t.Errorf("omitted hooks = %v, want %v", omitted, wantOmitted)
	}
	if n := rec.count(slog.LevelWarn, plexdHookParamRepeatedMsg); n != 1 {
		t.Errorf("repeated-parameter warnings = %d, want 1", n)
	}
	if attrs := rec.attrsOf(slog.LevelWarn, plexdHookParamRepeatedMsg); attrs["hook"] != "nightly-backup" || attrs["parameter"] != "retention" {
		t.Errorf("repeated-parameter warning attrs = %v, want hook=nightly-backup parameter=retention", attrs)
	}

	// No timeout on the wire: the CRD has nothing to fill it from.
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"timeout_seconds"`)) {
		t.Errorf("entries carry timeout_seconds: %s", raw)
	}

	// Nil rather than empty, so the omitempty field leaves the key off.
	if got := discoveredPlexdHooks(nil, discardLogger()); got != nil {
		t.Errorf("discoveredPlexdHooks(nil) = %+v, want nil", got)
	}
	if got := discoveredPlexdHooks([]kubernetes.PlexdHook{}, discardLogger()); got != nil {
		t.Errorf("discoveredPlexdHooks(empty) = %+v, want nil", got)
	}
	tagOnly := []kubernetes.PlexdHook{{Name: "tag-pinned", Spec: kubernetes.PlexdHookSpec{JobTemplate: template("alpine:3.19")}}}
	if got := discoveredPlexdHooks(tagOnly, discardLogger()); got != nil {
		t.Errorf("discoveredPlexdHooks with nothing reportable = %+v, want nil", got)
	}
}

// The CRD lets a NUL through, and the control plane's jsonb column cannot store
// one, so a single such parameter would make every PUT fail with a 500 for as long
// as the resource exists. Both a value and a name do that.
func TestDiscoveredPlexdHooks_DropsANULParameter(t *testing.T) {
	const digest = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	spec := func(p kubernetes.PlexdHookParam) kubernetes.PlexdHookSpec {
		return kubernetes.PlexdHookSpec{
			JobTemplate: &kubernetes.PlexdHookJobTemplate{Image: "busybox@" + digest},
			Parameters:  []kubernetes.PlexdHookParam{{Name: "ok", Value: "1"}, p},
		}
	}

	rec := newRecordingHandler()
	got := discoveredPlexdHooks([]kubernetes.PlexdHook{
		{Name: "nul-in-value", Spec: spec(kubernetes.PlexdHookParam{Name: "target", Value: "a\x00b"})},
		{Name: "nul-in-name", Spec: spec(kubernetes.PlexdHookParam{Name: "tar\x00get", Value: "b"})},
		{Name: "clean", Spec: spec(kubernetes.PlexdHookParam{Name: "target", Value: "b"})},
	}, slog.New(rec))

	want := []api.DiscoveredPlexdHook{{
		Name:        "clean",
		ImageDigest: digest,
		Parameters:  map[string]string{"ok": "1", "target": "b"},
		Sandbox:     true,
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("discoveredPlexdHooks = %+v, want %+v", got, want)
	}
	if n := rec.count(slog.LevelWarn, plexdHookOmittedMsg); n != 2 {
		t.Errorf("omission warnings = %d, want 2", n)
	}
}

// Past the contract's cap the manifest would be refused whole, so the first
// entries by name go out and the rest are counted in a warning.
func TestDiscoveredPlexdHooks_CapsAtContractLimit(t *testing.T) {
	const digest = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	hooks := make([]kubernetes.PlexdHook, 0, maxPlexdHooks+1)
	for i := maxPlexdHooks; i >= 0; i-- { // reversed, so the sort decides which stay
		hooks = append(hooks, kubernetes.PlexdHook{
			Name: fmt.Sprintf("hook-%03d", i),
			Spec: kubernetes.PlexdHookSpec{JobTemplate: &kubernetes.PlexdHookJobTemplate{Image: "busybox@" + digest}},
		})
	}

	rec := newRecordingHandler()
	got := discoveredPlexdHooks(hooks, slog.New(rec))
	if len(got) != maxPlexdHooks {
		t.Fatalf("discoveredPlexdHooks returned %d entries, want %d", len(got), maxPlexdHooks)
	}
	if first, last := got[0].Name, got[len(got)-1].Name; first != "hook-000" || last != "hook-127" {
		t.Errorf("kept %s..%s, want hook-000..hook-127", first, last)
	}
	if attrs := rec.attrsOf(slog.LevelWarn, plexdHooksCappedMsg); attrs["dropped"] != "1" {
		t.Errorf("cap warning attrs = %v, want dropped=1", attrs)
	}
}

// What the daemon actually puts on the wire for the two operations that carry
// the binary digest. Both were refused by the control plane before: the
// heartbeat sent hex where the field is `format: byte`, and the manifest nested
// a `builtin_actions` list inside a `binary` object the handler rejects as an
// unknown field — gzip-compressed on top, which the handler read as JSON. The
// action inventory now travels where the contract puts it, at the top level.
func TestRunUp_CapabilityManifestAndHeartbeatAreContractShaped(t *testing.T) {
	// Outside a cluster no PlexdHook list runs; an ambient
	// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")

	type capture struct {
		body     []byte
		encoding string
	}
	var (
		mu    sync.Mutex
		calls = map[string]capture{}
	)
	record := func(name string, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls[name] = capture{body: raw, encoding: r.Header.Get("Content-Encoding")}
		mu.Unlock()
	}
	get := func(name string) (capture, bool) {
		mu.Lock()
		defer mu.Unlock()
		c, ok := calls[name]
		return c, ok
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/register":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(api.RegisterResponse{
				NodeID:           upTestNodeID,
				MeshIP:           "100.64.0.1",
				SigningPublicKey: upTestSigningKey,
				SigningKeyID:     upTestSigningKID,
				NSK:              upTestNSK,
				DomainMeshCIDR:   "100.64.0.0/10",
				PeerSnapshot:     []api.RegisterPeer{},
			})
			return
		case strings.HasSuffix(r.URL.Path, "/capabilities"):
			record("capabilities", r)
			w.WriteHeader(http.StatusNoContent)
			return
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			record("heartbeat", r)
		}
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)

	writeUpConfig(t, srv.URL, upDaemonYAML(t))
	shutdown := startRunUp(t)
	defer shutdown()

	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, ok := get("capabilities"); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the daemon never reported its capability manifest")
		}
		time.Sleep(10 * time.Millisecond)
	}

	caps, _ := get("capabilities")
	// Not compressed: only the three ingest operations accept an encoding.
	if caps.encoding != "" {
		t.Errorf("capabilities Content-Encoding = %q, want none", caps.encoding)
	}
	// Strict decoding, as the handler does — an unknown field fails here.
	var manifest api.CapabilityManifestRequest
	dec := json.NewDecoder(bytes.NewReader(caps.body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		t.Fatalf("manifest is not contract-shaped: %v (body: %s)", err, caps.body)
	}
	if strings.TrimSpace(manifest.BinaryVersion) == "" {
		t.Error("binary_version is empty, which the handler refuses")
	}
	assertWireDigest(t, "binary_checksum", manifest.BinaryChecksum)
	if fp := manifest.SSHHostKeyFingerprint; fp != "" && !strings.HasPrefix(fp, "SHA256:") {
		t.Errorf("ssh_host_key_fingerprint = %q, want the SHA256:<base64> form", fp)
	}

	// The action inventory: every builtin runUp registers, sorted by name and
	// described, with its parameters in registration order.
	wantActions := []string{
		"config.dump", "diagnostics.collect", "diagnostics.ping_peer", "diagnostics.traceroute_peer",
		"health.check", "logs.snapshot", "mesh.reconnect", "service.reload_config",
		"service.restart", "service.upgrade", "system.info",
	}
	gotActions := make([]string, len(manifest.BuiltinActions))
	for i, a := range manifest.BuiltinActions {
		gotActions[i] = a.Name
		if a.Description == "" {
			t.Errorf("builtin %q has no description", a.Name)
		}
		if a.Name == "service.upgrade" {
			// The checksum may be left out on the platforms the control
			// plane's mirror serves, so the macOS and Windows jobs want it.
			checksumRequired := runtime.GOOS != "linux" ||
				(runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" && runtime.GOARCH != "mipsle")
			var params []string
			for _, p := range a.Parameters {
				params = append(params, fmt.Sprintf("%s:%t", p.Name, p.Required))
			}
			if want := []string{"version:true", fmt.Sprintf("checksum:%t", checksumRequired)}; !reflect.DeepEqual(params, want) {
				t.Errorf("service.upgrade parameters = %v, want %v", params, want)
			}
			const wantDescription = "Expected SHA-256 checksum; may be left out when the state pull's plexd_release names the version and this platform"
			if len(a.Parameters) == 2 && a.Parameters[1].Description != wantDescription {
				t.Errorf("service.upgrade checksum description = %q, want %q", a.Parameters[1].Description, wantDescription)
			}
		}
	}
	if !reflect.DeepEqual(gotActions, wantActions) {
		t.Errorf("builtin_actions = %v, want %v", gotActions, wantActions)
	}
	// Not in a cluster, so no PlexdHook list ran and the key stays off.
	if bytes.Contains(caps.body, []byte(`"plexd_hooks"`)) {
		t.Errorf("manifest carries plexd_hooks outside a cluster: %s", caps.body)
	}

	// The heartbeat carries the same digest and must carry it the same way.
	for {
		if _, ok := get("heartbeat"); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the daemon never sent a heartbeat")
		}
		time.Sleep(10 * time.Millisecond)
	}
	hb, _ := get("heartbeat")
	var beat api.HeartbeatRequest
	dec = json.NewDecoder(bytes.NewReader(hb.body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&beat); err != nil {
		t.Fatalf("heartbeat is not contract-shaped: %v (body: %s)", err, hb.body)
	}
	assertWireDigest(t, "heartbeat binary_checksum", beat.BinaryChecksum)

	// Every heartbeat reports the platform the binary runs on and, without
	// a proxy, the direct path.
	if beat.Platform == nil || beat.Platform.OS != runtime.GOOS || beat.Platform.Arch != runtime.GOARCH {
		t.Errorf("heartbeat platform = %+v, want os %q and arch %q (body: %s)", beat.Platform, runtime.GOOS, runtime.GOARCH, hb.body)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(hb.body, &members); err != nil {
		t.Fatalf("decode heartbeat members: %v", err)
	}
	if got := string(members["control_plane_path"]); got != `{"kind":"direct"}` {
		t.Errorf("heartbeat control_plane_path = %s, want {\"kind\":\"direct\"}", got)
	}
}

// assertWireDigest checks a checksum field is the form the contract's
// `format: byte` declares: 32 bytes, standard-padded base64. Hex is the shape
// that was refused, and it decodes as base64 to 48 bytes — so the length check
// is what separates the two.
func assertWireDigest(t *testing.T, field, value string) {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		t.Errorf("%s = %q, which is not standard base64: %v", field, value, err)
		return
	}
	if len(raw) != sha256.Size {
		t.Errorf("%s = %q decodes to %d bytes, want %d (a hex digest decodes to 48)", field, value, len(raw), sha256.Size)
	}
}

// capabilityCapture is a control plane that admits a registration, answers 204
// to every PUT of the capability manifest and keeps each body in arrival order,
// because which PUT carries a hook is what the boot manifest tests are about. It
// counts heartbeats too, which is how they see the daemon still running.
//
// A state pull answers what setState stored, and {} until then. A hook version
// fetch is counted and answered {}, which no installer accepts. An integrity
// violation report is kept with its path and answered 200 {}, which the client
// accepts without decoding.
type capabilityCapture struct {
	mu          sync.Mutex
	bodies      [][]byte
	heartbeats  int
	state       []byte
	hookFetches int
	integrity   []integrityRequest
}

// integrityRequest is one POST of integrity violations the capture received.
type integrityRequest struct {
	path string
	body []byte
}

// integrityRequests returns every integrity violation report received so far.
func (cp *capabilityCapture) integrityRequests() []integrityRequest {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return append([]integrityRequest(nil), cp.integrity...)
}

// setState makes every later state pull answer body.
func (cp *capabilityCapture) setState(body string) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.state = []byte(body)
}

// fetchesOfHookVersions returns how many hook version fetches arrived.
func (cp *capabilityCapture) fetchesOfHookVersions() int {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.hookFetches
}

func newCapabilityCapture(t *testing.T) (*capabilityCapture, string) {
	t.Helper()
	cp := &capabilityCapture{}
	srv := httptest.NewServer(http.HandlerFunc(cp.serve))
	t.Cleanup(srv.Close)
	return cp, srv.URL
}

func (cp *capabilityCapture) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/register":
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(api.RegisterResponse{
			NodeID:           upTestNodeID,
			MeshIP:           "100.64.0.1",
			SigningPublicKey: upTestSigningKey,
			SigningKeyID:     upTestSigningKID,
			NSK:              upTestNSK,
			DomainMeshCIDR:   "100.64.0.0/10",
			PeerSnapshot:     []api.RegisterPeer{},
		})
		return
	case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/capabilities"):
		raw, _ := io.ReadAll(r.Body)
		cp.mu.Lock()
		cp.bodies = append(cp.bodies, raw)
		cp.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	case strings.HasSuffix(r.URL.Path, "/heartbeat"):
		cp.mu.Lock()
		cp.heartbeats++
		cp.mu.Unlock()
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/state"):
		cp.mu.Lock()
		state := cp.state
		cp.mu.Unlock()
		if state != nil {
			_, _ = w.Write(state)
			return
		}
	case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/hooks/"):
		cp.mu.Lock()
		cp.hookFetches++
		cp.mu.Unlock()
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/integrity-violations"):
		raw, _ := io.ReadAll(r.Body)
		cp.mu.Lock()
		cp.integrity = append(cp.integrity, integrityRequest{path: r.URL.Path, body: raw})
		cp.mu.Unlock()
	}
	_, _ = w.Write([]byte("{}"))
}

// firstBody blocks until the first PUT arrives and returns its body.
func (cp *capabilityCapture) firstBody(t *testing.T) []byte {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		cp.mu.Lock()
		var first []byte
		if len(cp.bodies) > 0 {
			first = cp.bodies[0]
		}
		cp.mu.Unlock()
		if first != nil {
			return first
		}
		if time.Now().After(deadline) {
			t.Fatal("the daemon never reported its capability manifest")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// allBodies returns every PUT body received so far.
func (cp *capabilityCapture) allBodies() [][]byte {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return append([][]byte(nil), cp.bodies...)
}

// waitForNextHeartbeat blocks until a heartbeat arrives after this call, which
// shows the daemon past the point the caller is interested in and still running.
func (cp *capabilityCapture) waitForNextHeartbeat(t *testing.T) {
	t.Helper()
	cp.mu.Lock()
	seen := cp.heartbeats
	cp.mu.Unlock()
	deadline := time.Now().Add(30 * time.Second)
	for {
		cp.mu.Lock()
		now := cp.heartbeats
		cp.mu.Unlock()
		if now > seen {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the daemon sent no further heartbeat")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// useRecordingDaemonLog sends the daemon's log to a recording handler for one
// test. The handler takes every record, whatever level the config sets.
func useRecordingDaemonLog(t *testing.T) *recordingHandler {
	t.Helper()
	rec := newRecordingHandler()
	old := newLogHandler
	t.Cleanup(func() { newLogHandler = old })
	newLogHandler = func(slog.Leveler) slog.Handler { return rec }
	return rec
}

// seedIntegrityBaselines writes checksums.json into dataDir with two baselines
// the daemon will not match: a digest the test binary does not have under
// integrity.SelfPath(), and under the host key path the fingerprint of a
// throwaway key, since runUp generates a fresh one. It returns the self path
// and the two seeded values.
func seedIntegrityBaselines(t *testing.T, dataDir string) (selfPath, seededDigest, seededFingerprint string) {
	t.Helper()
	selfPath, err := integrity.SelfPath()
	if err != nil {
		t.Fatalf("integrity.SelfPath(): %v", err)
	}
	throwaway, err := tunnel.GenerateHostKey()
	if err != nil {
		t.Fatalf("generate throwaway host key: %v", err)
	}
	seededDigest = strings.Repeat("ab", sha256.Size)
	seededFingerprint = ssh.FingerprintSHA256(throwaway.PublicKey())

	store, err := integrity.NewStore(dataDir)
	if err != nil {
		t.Fatalf("open integrity store: %v", err)
	}
	if err := store.Set(selfPath, seededDigest); err != nil {
		t.Fatalf("seed binary baseline: %v", err)
	}
	if err := store.Set(tunnel.HostKeyPath(dataDir), seededFingerprint); err != nil {
		t.Fatalf("seed host key baseline: %v", err)
	}
	return selfPath, seededDigest, seededFingerprint
}

// plexd up runs the integrity verifier after registration: its startup pass
// compares the running binary and the host key the daemon generated against
// the seeded baselines, reports both divergences on the wire, and adopts the
// observed values once the control plane accepted them.
func TestRunUp_ReportsBaselineMismatchesAtStartup(t *testing.T) {
	// Outside a cluster no PlexdHook list runs; an ambient
	// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("PLEXD_HOOKS_DIR", t.TempDir())

	cp, apiBase := newCapabilityCapture(t)
	dataDir := writeUpConfig(t, apiBase, upDaemonYAML(t))
	selfPath, seededDigest, seededFingerprint := seedIntegrityBaselines(t, dataDir)
	hostKeyPath := tunnel.HostKeyPath(dataDir)

	observedDigest, err := integrity.HashFile(selfPath)
	if err != nil {
		t.Fatalf("hash the test binary: %v", err)
	}

	rec := useRecordingDaemonLog(t)
	shutdown := startRunUp(t)
	var once sync.Once
	stop := func() { once.Do(shutdown) }
	defer stop()

	received := func() []api.IntegrityViolationReport {
		var out []api.IntegrityViolationReport
		for _, req := range cp.integrityRequests() {
			var body api.IntegrityViolationsRequest
			if err := json.Unmarshal(req.body, &body); err != nil {
				t.Fatalf("decode integrity violations: %v (body: %s)", err, req.body)
			}
			out = append(out, body.Violations...)
		}
		return out
	}
	deadline := time.Now().Add(30 * time.Second)
	for len(received()) < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("integrity violations received = %+v, want the binary and the host key", received())
		}
		time.Sleep(10 * time.Millisecond)
	}

	// The key runUp generated is on disk by now: the host key violation
	// carries its fingerprint.
	keyPEM, err := os.ReadFile(hostKeyPath)
	if err != nil {
		t.Fatalf("read the generated host key: %v", err)
	}
	signer, err := ssh.ParsePrivateKey(keyPEM)
	if err != nil {
		t.Fatalf("parse the generated host key: %v", err)
	}
	observedFingerprint := ssh.FingerprintSHA256(signer.PublicKey())

	// Adoption follows the accepted response, so wait for it on disk before
	// cancelling: a cancel while the response is in flight would fail the
	// report and keep the old baseline.
	for {
		store, err := integrity.NewStore(dataDir)
		if err == nil && store.Get(selfPath) == observedDigest && store.Get(hostKeyPath) == observedFingerprint {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("checksums.json never adopted the observed values (last error %v)", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()

	// runUp returns nil after a drain timeout too, so only the warning shows
	// that the verifier's goroutine kept the drain waiting.
	if n := rec.count(slog.LevelWarn, "drain timeout exceeded, forcing exit"); n != 0 {
		t.Errorf("the drain timed out: the integrity verifier did not return when its context ended")
	}

	wire := func(hexDigest string) string {
		t.Helper()
		w, err := integrity.WireChecksum(hexDigest)
		if err != nil {
			t.Fatalf("WireChecksum(%q): %v", hexDigest, err)
		}
		return w
	}
	want := []api.IntegrityViolationReport{
		{
			Kind:             api.IntegrityKindBinaryChecksum,
			DetectedBy:       api.IntegrityDetectorStartupScan,
			ArtifactID:       selfPath,
			ObservedChecksum: wire(observedDigest),
			ExpectedChecksum: wire(seededDigest),
		},
		{
			Kind:                api.IntegrityKindSSHHostKey,
			DetectedBy:          api.IntegrityDetectorStartupScan,
			ArtifactID:          hostKeyPath,
			ObservedFingerprint: observedFingerprint,
			ExpectedFingerprint: seededFingerprint,
		},
	}
	if got := received(); !reflect.DeepEqual(got, want) {
		t.Errorf("integrity violations =\n  %+v\nwant\n  %+v", got, want)
	}
	wantPath := "/v1/nodes/" + upTestNodeID + "/integrity-violations"
	for _, req := range cp.integrityRequests() {
		if req.path != wantPath {
			t.Errorf("integrity violations posted to %q, want %q", req.path, wantPath)
		}
	}

	store, err := integrity.NewStore(dataDir)
	if err != nil {
		t.Fatalf("reopen integrity store: %v", err)
	}
	if got := store.Get(selfPath); got != observedDigest {
		t.Errorf("binary baseline after shutdown = %q, want the observed %q", got, observedDigest)
	}
	if got := store.Get(hostKeyPath); got != observedFingerprint {
		t.Errorf("host key baseline after shutdown = %q, want the observed %q", got, observedFingerprint)
	}
}

// integrity.enabled: false holds through defaulting, so plexd up runs no
// baseline check: nothing is reported and checksums.json is left as it was.
// The disabled message shows Run was started and returned, so the wait does
// not depend on how long a check would have taken.
func TestRunUp_IntegrityDisabledRunsNoChecks(t *testing.T) {
	// Outside a cluster no PlexdHook list runs; an ambient
	// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("PLEXD_HOOKS_DIR", t.TempDir())

	cp, apiBase := newCapabilityCapture(t)
	dataDir := writeUpConfig(t, apiBase, upDaemonYAML(t)+"heartbeat:\n  interval: 100ms\nintegrity:\n  enabled: false\n")
	seedIntegrityBaselines(t, dataDir)
	storePath := filepath.Join(dataDir, "checksums.json")
	before, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatalf("read seeded checksums.json: %v", err)
	}

	rec := useRecordingDaemonLog(t)
	shutdown := startRunUp(t)
	var once sync.Once
	stop := func() { once.Do(shutdown) }
	defer stop()

	cp.firstBody(t)
	cp.waitForNextHeartbeat(t)
	deadline := time.Now().Add(30 * time.Second)
	for rec.count(slog.LevelInfo, "integrity verification disabled") == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the integrity verifier never reported itself disabled")
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()

	if n := rec.count(slog.LevelWarn, "drain timeout exceeded, forcing exit"); n != 0 {
		t.Errorf("the drain timed out: a goroutine did not return when its context ended")
	}
	if reqs := cp.integrityRequests(); len(reqs) != 0 {
		t.Errorf("integrity violation reports = %d, want none (first: %s)", len(reqs), reqs[0].body)
	}
	after, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatalf("read checksums.json after shutdown: %v", err)
	}
	if !bytes.Equal(after, before) {
		t.Errorf("checksums.json changed:\n  before %s\n  after  %s", before, after)
	}
}

// The boot manifest is the first thing the control plane learns about a node's
// hooks, and a hook missing from it is refused with action_not_declared. A later
// send would not show up here: the assertion reads the first PUT, not the newest.
func TestRunUp_BootManifestCarriesHooksOnDisk(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hook scripts need the executable bit and /bin/sh, which windows lacks")
	}
	// Outside a cluster no PlexdHook list runs; an ambient
	// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")

	payload := []byte("#!/bin/sh\nexit 0\n")
	hooksDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(hooksDir, "deploy"), payload, 0o755); err != nil {
		t.Fatalf("write hook: %v", err)
	}
	t.Setenv("PLEXD_HOOKS_DIR", hooksDir)

	cp, apiBase := newCapabilityCapture(t)
	writeUpConfig(t, apiBase, upDaemonYAML(t))
	shutdown := startRunUp(t)
	defer shutdown()

	first := cp.firstBody(t)
	var manifest api.CapabilityManifestRequest
	if err := json.Unmarshal(first, &manifest); err != nil {
		t.Fatalf("decode manifest: %v (body: %s)", err, first)
	}
	sum := sha256.Sum256(payload)
	want := []api.DeclaredHook{{Name: "deploy", Checksum: base64.StdEncoding.EncodeToString(sum[:])}}
	if !reflect.DeepEqual(manifest.DeclaredHooks, want) {
		t.Errorf("first manifest declared_hooks = %+v, want %+v (body: %s)", manifest.DeclaredHooks, want, first)
	}
}

// The boot scan reads each sidecar, so the first manifest already tells the
// control plane what a hook does. No sidecar edit or later send is involved: the
// assertion reads the first PUT.
func TestRunUp_BootManifestCarriesSidecarMetadata(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hook scripts need the executable bit and /bin/sh, which windows lacks")
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "")

	payload := []byte("#!/bin/sh\nexit 0\n")
	hooksDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(hooksDir, "deploy"), payload, 0o755); err != nil {
		t.Fatalf("write hook: %v", err)
	}
	sidecar := []byte(`{
		"description": "Rolls the deployment forward",
		"parameters": [
			{"name": "region", "type": "string", "required": true, "description": "Target region"},
			{"name": "dry_run", "type": "bool", "default": "false", "description": "Report without changing anything"}
		],
		"timeout": "1500ms",
		"sandbox": "none"
	}`)
	if err := os.WriteFile(filepath.Join(hooksDir, "deploy.json"), sidecar, 0o644); err != nil {
		t.Fatalf("write sidecar: %v", err)
	}
	t.Setenv("PLEXD_HOOKS_DIR", hooksDir)

	cp, apiBase := newCapabilityCapture(t)
	writeUpConfig(t, apiBase, upDaemonYAML(t))
	shutdown := startRunUp(t)
	defer shutdown()

	first := cp.firstBody(t)
	var manifest api.CapabilityManifestRequest
	if err := json.Unmarshal(first, &manifest); err != nil {
		t.Fatalf("decode manifest: %v (body: %s)", err, first)
	}
	sum := sha256.Sum256(payload)
	want := []api.DeclaredHook{{
		Name:        "deploy",
		Checksum:    base64.StdEncoding.EncodeToString(sum[:]),
		Description: "Rolls the deployment forward",
		Parameters: []api.ActionParam{
			{Name: "region", Type: "string", Required: true, Description: "Target region"},
			{Name: "dry_run", Type: "bool", Default: "false", Description: "Report without changing anything"},
		},
		TimeoutSeconds: 2,
		SandboxLevel:   "none",
	}}
	if !reflect.DeepEqual(manifest.DeclaredHooks, want) {
		t.Errorf("first manifest declared_hooks = %+v, want %+v (body: %s)", manifest.DeclaredHooks, want, first)
	}
}

// TestRunUp_BootManifestCarriesHooksOnDisk can pass with the scan in the wrong
// place, because a small hook hashes faster than the reporter starts. Holding the
// scan open takes the speed out of it: nothing may reach the control plane until
// the scan is done, and that order is what puts the hooks in the boot manifest.
func TestRunUp_NoManifestGoesOutDuringTheBootScan(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hook scripts need the executable bit and /bin/sh, which windows lacks")
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "")

	hooksDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(hooksDir, "deploy"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write hook: %v", err)
	}
	t.Setenv("PLEXD_HOOKS_DIR", hooksDir)

	entered := make(chan struct{})
	release := make(chan struct{})
	scan := bootHookScan
	t.Cleanup(func() { bootHookScan = scan })
	bootHookScan = func(ctx context.Context, reload func() ([]api.HookInfo, error), timeout time.Duration, logger *slog.Logger) {
		close(entered)
		// ctx ends the hold too, so a failed assertion cannot wedge the shutdown.
		select {
		case <-release:
		case <-ctx.Done():
		}
		scan(ctx, reload, timeout, logger)
	}

	cp, apiBase := newCapabilityCapture(t)
	writeUpConfig(t, apiBase, upDaemonYAML(t))
	shutdown := startRunUp(t)
	defer shutdown()

	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("runAgent never ran the boot scan")
	}

	// A correct build sends nothing however long this takes, so a slow host can
	// only hide a wrong order, never fail a right one.
	time.Sleep(300 * time.Millisecond)
	if got := cp.allBodies(); len(got) != 0 {
		t.Errorf("%d manifest(s) sent while the boot scan was running", len(got))
	}
	close(release)

	first := cp.firstBody(t)
	var manifest api.CapabilityManifestRequest
	if err := json.Unmarshal(first, &manifest); err != nil {
		t.Fatalf("decode manifest: %v (body: %s)", err, first)
	}
	if len(manifest.DeclaredHooks) != 1 || manifest.DeclaredHooks[0].Name != "deploy" {
		t.Errorf("first manifest declared_hooks = %+v, want deploy (body: %s)", manifest.DeclaredHooks, first)
	}
}

// An absent key means "none" at the control plane, so nothing to report leaves the
// key off, and no state of hooks_dir stops the daemon. A regular file in place of
// the directory is a real scan failure: the daemon logs it and reports without
// hooks. That case needs the Windows guard above all, because there ENOTDIR matches
// fs.ErrNotExist and the scan would succeed.
func TestRunUp_BootManifestOmitsDeclaredHooks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hook scripts need the executable bit and /bin/sh, which windows lacks")
	}

	for _, tc := range []struct {
		name     string
		hooksDir func(t *testing.T) string
		wantScan string
	}{
		{name: "empty directory", hooksDir: func(t *testing.T) string { return t.TempDir() }},
		{
			name: "no executable file",
			hooksDir: func(t *testing.T) string {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("not a hook"), 0o644); err != nil {
					t.Fatalf("write file: %v", err)
				}
				return dir
			},
		},
		{name: "missing directory", hooksDir: func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing") }},
		{
			name: "regular file in place of the directory",
			hooksDir: func(t *testing.T) string {
				path := filepath.Join(t.TempDir(), "hooks")
				if err := os.WriteFile(path, []byte("not a directory"), 0o644); err != nil {
					t.Fatalf("write file: %v", err)
				}
				return path
			},
			wantScan: "not a directory",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Outside a cluster no PlexdHook list runs; an ambient
			// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
			t.Setenv("KUBERNETES_SERVICE_HOST", "")
			t.Setenv("PLEXD_HOOKS_DIR", tc.hooksDir(t))

			cp, apiBase := newCapabilityCapture(t)
			writeUpConfig(t, apiBase, upDaemonYAML(t)+"heartbeat:\n  interval: 100ms\n")
			rec := useRecordingDaemonLog(t)
			shutdown := startRunUp(t)
			defer shutdown()

			// A manifest with the rest of its content, or the absent key below
			// would prove nothing.
			first := cp.firstBody(t)
			if !bytes.Contains(first, []byte(`"builtin_actions"`)) {
				t.Fatalf("first body is not a manifest: %s", first)
			}

			cp.waitForNextHeartbeat(t)

			for _, body := range cp.allBodies() {
				if bytes.Contains(body, []byte(`"declared_hooks"`)) {
					t.Errorf("manifest carries declared_hooks: %s", body)
				}
			}
			n := rec.count(slog.LevelWarn, bootHookScanFailedMsg)
			if tc.wantScan == "" {
				if n != 0 {
					t.Errorf("scan warnings = %d, want 0", n)
				}
				return
			}
			if n != 1 {
				t.Fatalf("scan warnings = %d, want 1", n)
			}
			if got := rec.attrsOf(slog.LevelWarn, bootHookScanFailedMsg)["error"]; !strings.Contains(got, tc.wantScan) {
				t.Errorf("scan warning error = %q, want it to contain %q", got, tc.wantScan)
			}
		})
	}
}

// A hook change reaches the control plane through the watcher's onChange, which
// has to feed the executor's list and wake the reporter. The change here goes
// through the reload route rather than an inotify event, so the test holds on a
// host with no inotify instances to spare.
func TestRunUp_ReportsAHookFoundAfterBoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hook scripts need the executable bit and /bin/sh, which windows lacks")
	}
	// Outside a cluster no PlexdHook list runs; an ambient
	// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	hooksDir := t.TempDir()
	t.Setenv("PLEXD_HOOKS_DIR", hooksDir)

	socketPath := shortSocketPath(t)
	cp, apiBase := newCapabilityCapture(t)
	writeUpConfig(t, apiBase, fmt.Sprintf(`policy:
  enabled: false
tunnel:
  enabled: false
node_api:
  socket_path: %s
`, socketPath))
	shutdown := startRunUp(t)
	defer shutdown()

	if first := cp.firstBody(t); bytes.Contains(first, []byte(`"declared_hooks"`)) {
		t.Fatalf("first manifest carries declared_hooks before any hook exists: %s", first)
	}

	if err := os.WriteFile(filepath.Join(hooksDir, "deploy"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write hook: %v", err)
	}
	nodeAPI := newSocketClient(socketPath)
	defer nodeAPI.CloseIdleConnections()
	deadline := time.Now().Add(30 * time.Second)
	for {
		resp, err := nodeAPI.Post(socketURL("/v1/hooks/reload"), "application/json", nil)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("reload never answered 200: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	for {
		for _, body := range cp.allBodies() {
			if bytes.Contains(body, []byte(`"deploy"`)) {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("no manifest reported the hook the reload found")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A rolled-out hook survives a restart. Load pins what the record vouches for
// ahead of the boot scan, which covers the rollout directory, so the boot
// manifest reports the hook as rollout at its recorded version, and the pull's
// absent hooks block keeps it.
func TestRunUp_BootManifestCarriesARecordedRolledOutHook(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hook scripts need the executable bit and /bin/sh, which windows lacks")
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("PLEXD_HOOKS_DIR", t.TempDir())
	t.Setenv("PLEXD_ACTIONS_ROLLOUTS_ENABLED", "")

	cp, apiBase := newCapabilityCapture(t)
	dataDir := writeUpConfig(t, apiBase, upDaemonYAML(t))
	sum := recordRolledOutHook(t, dataDir, "backup-db", 2, []byte("#!/bin/sh\necho backup\n"))

	shutdown := startRunUp(t)
	defer shutdown()

	first := cp.firstBody(t)
	var manifest api.CapabilityManifestRequest
	if err := json.Unmarshal(first, &manifest); err != nil {
		t.Fatalf("decode manifest: %v (body: %s)", err, first)
	}
	want := []api.DeclaredHook{{
		Name:     "backup-db",
		Checksum: base64.StdEncoding.EncodeToString(sum[:]),
		Source:   api.HookSourceRollout,
		Version:  2,
	}}
	if !reflect.DeepEqual(manifest.DeclaredHooks, want) {
		t.Errorf("first manifest declared_hooks = %+v, want %+v (body: %s)", manifest.DeclaredHooks, want, first)
	}
	if manifest.HookRolloutErrors != nil {
		t.Errorf("first manifest hook_rollout_errors = %+v, want none", manifest.HookRolloutErrors)
	}
}

// recordRolledOutHook leaves what an earlier run's installer leaves behind for a
// rolled-out hook: the script in the rollout directory under dataDir, and a
// record that vouches for it at version. It returns the script's digest.
func recordRolledOutHook(t *testing.T, dataDir, name string, version int, script []byte) [sha256.Size]byte {
	t.Helper()
	sum := sha256.Sum256(script)
	rolloutDir := filepath.Join(dataDir, "hooks")
	if err := os.Mkdir(rolloutDir, 0o755); err != nil {
		t.Fatalf("create rollout directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(rolloutDir, name), script, 0o755); err != nil {
		t.Fatalf("write rolled-out hook: %v", err)
	}
	record := fmt.Sprintf(`{"hooks":[{"name":%q,"version":%d,"checksum":%q}]}`, name, version, hex.EncodeToString(sum[:]))
	if err := os.WriteFile(filepath.Join(dataDir, "hook_rollouts.json"), []byte(record), 0o600); err != nil {
		t.Fatalf("write record: %v", err)
	}
	return sum
}

// POST /v1/hooks/reload answers with what runUp wires to it, which rescans
// hooks_dir and the rollout directory and answers the executor's merged list. A
// hook written into hooks_dir just before the call is in the answer, and so is
// the rolled-out hook the record restored, with its source and version. The
// hooks_dir watcher on its own would answer the first and not the second.
func TestRunUp_HookReloadListsBothDirectories(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hook scripts need the executable bit and /bin/sh, which windows lacks")
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	hooksDir := t.TempDir()
	t.Setenv("PLEXD_HOOKS_DIR", hooksDir)
	t.Setenv("PLEXD_ACTIONS_ROLLOUTS_ENABLED", "")

	socketPath := shortSocketPath(t)
	cp, apiBase := newCapabilityCapture(t)
	dataDir := writeUpConfig(t, apiBase, fmt.Sprintf(`policy:
  enabled: false
tunnel:
  enabled: false
node_api:
  socket_path: %s
`, socketPath))
	rolledOut := recordRolledOutHook(t, dataDir, "backup-db", 2, []byte("#!/bin/sh\necho backup\n"))

	shutdown := startRunUp(t)
	defer shutdown()

	// The boot manifest names the restored hook, so the boot scan is done and a
	// reload that misses the hook is the route's doing.
	if first := cp.firstBody(t); !bytes.Contains(first, []byte(`"backup-db"`)) {
		t.Fatalf("first manifest does not carry the rolled-out hook: %s", first)
	}

	local := []byte("#!/bin/sh\necho deploy\n")
	localSum := sha256.Sum256(local)
	if err := os.WriteFile(filepath.Join(hooksDir, "deploy"), local, 0o755); err != nil {
		t.Fatalf("write hook: %v", err)
	}

	nodeAPI := newSocketClient(socketPath)
	defer nodeAPI.CloseIdleConnections()
	var answer struct {
		Hooks []api.HookInfo `json:"hooks"`
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		resp, err := nodeAPI.Post(socketURL("/v1/hooks/reload"), "application/json", nil)
		if err == nil {
			body, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				if readErr != nil {
					t.Fatalf("read reload answer: %v", readErr)
				}
				if err := json.Unmarshal(body, &answer); err != nil {
					t.Fatalf("decode reload answer: %v (body: %s)", err, body)
				}
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("reload never answered 200: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	type entry struct {
		name, source, checksum string
		version                int
	}
	got := make([]entry, 0, len(answer.Hooks))
	for _, h := range answer.Hooks {
		got = append(got, entry{name: h.Name, source: h.Source, checksum: h.Checksum, version: h.Version})
	}
	want := []entry{
		{name: "backup-db", source: api.HookSourceRollout, checksum: hex.EncodeToString(rolledOut[:]), version: 2},
		{name: "deploy", source: api.HookSourceLocal, checksum: hex.EncodeToString(localSum[:])},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("reload answered %+v, want %+v", got, want)
	}
}

// What the installer could not install reaches the control plane in
// hook_rollout_errors. With rollouts refused by the node owner, every version
// the pull lists becomes an install_failed error with no fetch.
//
// The errors change after boot, and only the installer's onChange tells the
// reporter: such a pass writes no file, the hooks_dir watcher has nothing to
// report, and no rollout watcher runs while rollouts are refused. So the pull
// lists the hook only once the boot manifest was accepted and the reporter has
// settled what boot queued, and a later PUT has to carry the errors. A
// reconcile interval of one second brings that pull.
func TestRunUp_ManifestCarriesRolloutErrors(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("PLEXD_HOOKS_DIR", t.TempDir())
	t.Setenv("PLEXD_ACTIONS_ROLLOUTS_ENABLED", "")

	cp, apiBase := newCapabilityCapture(t)
	writeUpConfig(t, apiBase, upDaemonYAML(t)+"actions:\n  rollouts_enabled: false\nreconcile:\n  interval: 1s\n")
	shutdown := startRunUp(t)
	defer shutdown()

	if first := cp.firstBody(t); bytes.Contains(first, []byte(`"hook_rollout_errors"`)) {
		t.Fatalf("boot manifest carries hook_rollout_errors before a pull listed a hook: %s", first)
	}

	// The boot scan and the hooks_dir watch's first scan notify the reporter
	// around the boot manifest, and the reporter builds again one quiet period,
	// a second, after the last of them. That build matches the boot manifest
	// and sends nothing. Waiting two seconds puts the pass after it, where a
	// build that carries the errors needs the installer's onChange. A slow host
	// can only hide a missing onChange this way, never fail a working one.
	time.Sleep(2 * time.Second)
	sent := len(cp.allBodies())
	cp.setState(`{"hooks":[{"name":"backup-db","version":2,"checksum":"oRgzMYbPq/PeONcfPaVDlPGsFA3to6DcRfl1j0SYLuI="}]}`)

	var body []byte
	deadline := time.Now().Add(30 * time.Second)
	for body == nil {
		for _, b := range cp.allBodies()[sent:] {
			if bytes.Contains(b, []byte(`"hook_rollout_errors"`)) {
				body = b
				break
			}
		}
		if body != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no manifest carried hook_rollout_errors; bodies: %q", cp.allBodies())
		}
		time.Sleep(10 * time.Millisecond)
	}

	var manifest api.CapabilityManifestRequest
	if err := json.Unmarshal(body, &manifest); err != nil {
		t.Fatalf("decode manifest: %v (body: %s)", err, body)
	}
	detail := "rolled-out hooks are disabled on this node"
	if runtime.GOOS == "windows" {
		detail = "script hooks are not supported on Windows"
	}
	want := []api.HookRolloutError{{
		Name:    "backup-db",
		Version: 2,
		Code:    api.HookRolloutCodeInstallFailed,
		Detail:  detail,
	}}
	if !reflect.DeepEqual(manifest.HookRolloutErrors, want) {
		t.Errorf("hook_rollout_errors = %+v, want %+v (body: %s)", manifest.HookRolloutErrors, want, body)
	}
	if n := cp.fetchesOfHookVersions(); n != 0 {
		t.Errorf("hook version fetches = %d, want 0 with rollouts refused", n)
	}
}

// The startup record is where an operator confirms whether this node installs
// the scripts the control plane delivers, whichever layer set the switch.
func TestRunUp_StartupRecordCarriesRolloutsEnabled(t *testing.T) {
	const startingMsg = "starting plexd"
	for _, tc := range []struct {
		name string
		yaml string
		env  string
		want string
	}{
		{name: "unset", want: "true"},
		{name: "file refuses", yaml: "actions:\n  rollouts_enabled: false\n", want: "false"},
		{name: "environment refuses", env: "false", want: "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KUBERNETES_SERVICE_HOST", "")
			t.Setenv("PLEXD_HOOKS_DIR", t.TempDir())
			t.Setenv("PLEXD_ACTIONS_ROLLOUTS_ENABLED", tc.env)

			cp, apiBase := newCapabilityCapture(t)
			writeUpConfig(t, apiBase, upDaemonYAML(t)+tc.yaml)
			rec := useRecordingDaemonLog(t)
			shutdown := startRunUp(t)
			defer shutdown()

			// The record goes out before registration, so the boot manifest
			// shows it written.
			cp.firstBody(t)
			if n := rec.count(slog.LevelInfo, startingMsg); n != 1 {
				t.Fatalf("records %q = %d, want 1", startingMsg, n)
			}
			if got := rec.attrsOf(slog.LevelInfo, startingMsg)["rollouts_enabled"]; got != tc.want {
				t.Errorf("rollouts_enabled = %q, want %q", got, tc.want)
			}
		})
	}
}

// The startup record is where an operator confirms whether this node takes
// the settings the control plane delivers, and which keys it keeps its own
// value for, whichever layer set them.
func TestRunUp_StartupRecordCarriesAgentSettings(t *testing.T) {
	const startingMsg = "starting plexd"
	for _, tc := range []struct {
		name         string
		yaml         string
		accept       string
		pinned       string
		wantAccepted string
		wantPinned   string
	}{
		{name: "unset", wantAccepted: "true", wantPinned: "[]"},
		{
			name:         "file refuses and pins",
			yaml:         "agent_settings:\n  accept: false\n  pinned: [proxy, log_level]\n",
			wantAccepted: "false",
			wantPinned:   "[proxy log_level]",
		},
		{
			name:         "environment refuses and pins over the file",
			yaml:         "agent_settings:\n  accept: true\n  pinned: [proxy]\n",
			accept:       "false",
			pinned:       " uplink_choice , discovery_enabled ",
			wantAccepted: "false",
			wantPinned:   "[uplink_choice discovery_enabled]",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KUBERNETES_SERVICE_HOST", "")
			t.Setenv("PLEXD_HOOKS_DIR", t.TempDir())

			cp, apiBase := newCapabilityCapture(t)
			writeUpConfig(t, apiBase, upDaemonYAML(t)+tc.yaml)
			// writeUpConfig clears both variables; a later Setenv wins.
			t.Setenv("PLEXD_AGENT_SETTINGS_ACCEPT", tc.accept)
			t.Setenv("PLEXD_AGENT_SETTINGS_PINNED", tc.pinned)
			rec := useRecordingDaemonLog(t)
			shutdown := startRunUp(t)
			defer shutdown()

			// The record goes out before registration, so the boot manifest
			// shows it written.
			cp.firstBody(t)
			if n := rec.count(slog.LevelInfo, startingMsg); n != 1 {
				t.Fatalf("records %q = %d, want 1", startingMsg, n)
			}
			attrs := rec.attrsOf(slog.LevelInfo, startingMsg)
			if got := attrs["agent_settings_accepted"]; got != tc.wantAccepted {
				t.Errorf("agent_settings_accepted = %q, want %q", got, tc.wantAccepted)
			}
			if got := attrs["agent_settings_pinned"]; got != tc.wantPinned {
				t.Errorf("agent_settings_pinned = %q, want %q", got, tc.wantPinned)
			}
		})
	}
}

// An installer that cannot be built or cannot restore its directory costs the
// rolled-out hooks, not the agent: the failure is logged at ERROR and the node
// keeps reporting.
func TestRunUp_RolloutFailureLeavesTheAgentRunning(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, dataDir string)
		msg     string
		wantErr string
	}{
		{
			// The installer removes every file it did not write from its
			// directory, which here would be the operator's hooks.
			name: "rollout directory is hooks_dir",
			prepare: func(t *testing.T, dataDir string) {
				t.Setenv("PLEXD_HOOKS_DIR", filepath.Join(dataDir, "hooks"))
			},
			msg:     "rolled-out hooks disabled",
			wantErr: "is hooks_dir",
		},
		{
			name: "rollout directory cannot be created",
			prepare: func(t *testing.T, dataDir string) {
				if runtime.GOOS == "windows" {
					t.Skip("Load does nothing on windows, where script hooks do not run")
				}
				t.Setenv("PLEXD_HOOKS_DIR", t.TempDir())
				if err := os.WriteFile(filepath.Join(dataDir, "hooks"), []byte("not a directory"), 0o644); err != nil {
					t.Fatalf("write file: %v", err)
				}
			},
			msg:     "actions: rollout: load failed",
			wantErr: "not a directory",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KUBERNETES_SERVICE_HOST", "")
			t.Setenv("PLEXD_ACTIONS_ROLLOUTS_ENABLED", "")

			cp, apiBase := newCapabilityCapture(t)
			dataDir := writeUpConfig(t, apiBase, upDaemonYAML(t))
			tc.prepare(t, dataDir)
			rec := useRecordingDaemonLog(t)
			shutdown := startRunUp(t)
			defer shutdown()

			if first := cp.firstBody(t); !bytes.Contains(first, []byte(`"builtin_actions"`)) {
				t.Fatalf("first body is not a manifest: %s", first)
			}
			if n := rec.count(slog.LevelError, tc.msg); n != 1 {
				t.Fatalf("errors %q = %d, want 1", tc.msg, n)
			}
			if got := rec.attrsOf(slog.LevelError, tc.msg)["error"]; !strings.Contains(got, tc.wantErr) {
				t.Errorf("error attr = %q, want it to contain %q", got, tc.wantErr)
			}
		})
	}
}

// The boot scan and POST /v1/hooks/reload read both directories plexd runs
// script hooks from. A hook written into either just before the call is in the
// answer, which is the executor's merged list: a rolled-out hook appears with
// the version the installer pinned when it wrote the file.
func TestHookDirsReloader_ReturnsAHookWrittenIntoEitherDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hook scripts need the executable bit and /bin/sh, which windows lacks")
	}
	type entry struct {
		name, source, checksum string
		version                int
	}
	entries := func(hooks []api.HookInfo) []entry {
		out := make([]entry, 0, len(hooks))
		for _, h := range hooks {
			out = append(out, entry{name: h.Name, source: h.Source, checksum: h.Checksum, version: h.Version})
		}
		return out
	}
	script := []byte("#!/bin/sh\nexit 0\n")
	sum := sha256.Sum256(script)
	digest := hex.EncodeToString(sum[:])

	hooksDir, rolloutDir := t.TempDir(), t.TempDir()
	executor := actions.NewExecutor(actions.Config{HooksDir: hooksDir, RolloutHooksDir: rolloutDir},
		noopActionReporter{}, noopHookVerifier{}, discardLogger())
	reloader := &hookDirsReloader{
		local:    actions.NewHookWatcher(hooksDir, executor.SetHooks, nil, discardLogger()),
		rollout:  actions.NewRolloutHookWatcher(rolloutDir, executor.SetRolloutHooks, nil, discardLogger()),
		executor: executor,
	}

	if hooks, err := reloader.Reload(); err != nil || len(hooks) != 0 {
		t.Fatalf("Reload() of empty directories = %+v, %v; want no hooks", hooks, err)
	}

	if err := os.WriteFile(filepath.Join(hooksDir, "deploy"), script, 0o755); err != nil {
		t.Fatalf("write hook: %v", err)
	}
	hooks, err := reloader.Reload()
	if err != nil {
		t.Fatalf("Reload() = %v", err)
	}
	want := []entry{{name: "deploy", source: api.HookSourceLocal, checksum: digest}}
	if got := entries(hooks); !reflect.DeepEqual(got, want) {
		t.Errorf("Reload() after a write into hooks_dir = %+v, want %+v", got, want)
	}

	// The installer writes inside SwapRolloutHook, which pins the delivered
	// version once the write succeeded.
	if err := executor.SwapRolloutHook("backup-db", 2, digest, func() error {
		return os.WriteFile(filepath.Join(rolloutDir, "backup-db"), script, 0o755)
	}); err != nil {
		t.Fatalf("SwapRolloutHook() = %v", err)
	}
	hooks, err = reloader.Reload()
	if err != nil {
		t.Fatalf("Reload() = %v", err)
	}
	want = []entry{
		{name: "backup-db", source: api.HookSourceRollout, checksum: digest, version: 2},
		{name: "deploy", source: api.HookSourceLocal, checksum: digest},
	}
	if got := entries(hooks); !reflect.DeepEqual(got, want) {
		t.Errorf("Reload() after a write into the rollout directory = %+v, want %+v", got, want)
	}
}

// With rolled-out hooks off no rollout watcher exists, and the reload reads
// hooks_dir alone.
func TestHookDirsReloader_WithoutARolloutWatcher(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hook scripts need the executable bit and /bin/sh, which windows lacks")
	}
	hooksDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(hooksDir, "deploy"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write hook: %v", err)
	}
	executor := actions.NewExecutor(actions.Config{HooksDir: hooksDir}, noopActionReporter{}, noopHookVerifier{}, discardLogger())
	reloader := &hookDirsReloader{
		local:    actions.NewHookWatcher(hooksDir, executor.SetHooks, nil, discardLogger()),
		executor: executor,
	}

	hooks, err := reloader.Reload()
	if err != nil {
		t.Fatalf("Reload() = %v", err)
	}
	if len(hooks) != 1 || hooks[0].Name != "deploy" || hooks[0].Source != api.HookSourceLocal {
		t.Errorf("Reload() = %+v, want the local deploy hook alone", hooks)
	}
}

// One directory that cannot be read fails the reload, and the other is still
// rescanned, so its hooks reach the executor.
func TestHookDirsReloader_OneFailingDirectoryKeepsTheOther(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hook scripts need the executable bit and /bin/sh, which windows lacks")
	}
	script := []byte("#!/bin/sh\nexit 0\n")
	sum := sha256.Sum256(script)
	digest := hex.EncodeToString(sum[:])

	hooksDir := filepath.Join(t.TempDir(), "hooks")
	if err := os.WriteFile(hooksDir, []byte("not a directory"), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	rolloutDir := t.TempDir()
	executor := actions.NewExecutor(actions.Config{HooksDir: hooksDir, RolloutHooksDir: rolloutDir},
		noopActionReporter{}, noopHookVerifier{}, discardLogger())
	reloader := &hookDirsReloader{
		local:    actions.NewHookWatcher(hooksDir, executor.SetHooks, nil, discardLogger()),
		rollout:  actions.NewRolloutHookWatcher(rolloutDir, executor.SetRolloutHooks, nil, discardLogger()),
		executor: executor,
	}
	if err := executor.SwapRolloutHook("backup-db", 2, digest, func() error {
		return os.WriteFile(filepath.Join(rolloutDir, "backup-db"), script, 0o755)
	}); err != nil {
		t.Fatalf("SwapRolloutHook() = %v", err)
	}

	hooks, err := reloader.Reload()
	if err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("Reload() = %+v, %v; want the hooks_dir error", hooks, err)
	}
	_, merged := executor.Capabilities()
	if len(merged) != 1 || merged[0].Name != "backup-db" || merged[0].Version != 2 {
		t.Errorf("executor hooks = %+v, want backup-db at version 2", merged)
	}
}

const (
	bootHookScanFailedMsg   = "boot hook scan failed"
	bootHookScanTimedOutMsg = "boot hook scan timed out; hooks are reported when it finishes"
)

// The scan runs before heartbeats start, so whatever it does it must not keep boot
// from going on. Each case calls awaitBootHookScan on a goroutine of its own, so
// one that blocks fails the test instead of hanging it.
func TestAwaitBootHookScan(t *testing.T) {
	const testWait = 10 * time.Second
	if bootHookScanTimeout != 10*time.Second {
		t.Errorf("bootHookScanTimeout = %v, want 10s", bootHookScanTimeout)
	}

	await := func(t *testing.T, ctx context.Context, scan func() ([]api.HookInfo, error), timeout time.Duration, rec *recordingHandler) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			defer close(done)
			awaitBootHookScan(ctx, scan, timeout, slog.New(rec))
		}()
		select {
		case <-done:
		case <-time.After(testWait):
			t.Fatal("awaitBootHookScan did not return")
		}
	}

	t.Run("a scan that finishes", func(t *testing.T) {
		rec := newRecordingHandler()
		scans := 0
		await(t, context.Background(), func() ([]api.HookInfo, error) {
			scans++
			return nil, nil
		}, time.Hour, rec)
		if scans != 1 {
			t.Errorf("scans = %d, want 1", scans)
		}
		if n := rec.countAt(slog.LevelWarn); n != 0 {
			t.Errorf("warnings = %d, want 0", n)
		}
	})

	t.Run("a scan that blocks", func(t *testing.T) {
		rec := newRecordingHandler()
		release := make(chan struct{})
		defer close(release)
		await(t, context.Background(), func() ([]api.HookInfo, error) {
			<-release
			return nil, nil
		}, 10*time.Millisecond, rec)
		if n := rec.count(slog.LevelWarn, bootHookScanTimedOutMsg); n != 1 {
			t.Errorf("timeout warnings = %d, want 1", n)
		}
	})

	t.Run("a scan that fails", func(t *testing.T) {
		rec := newRecordingHandler()
		scanErr := errors.New("actions: watcher: scan /hooks: not a directory")
		await(t, context.Background(), func() ([]api.HookInfo, error) {
			return nil, scanErr
		}, time.Hour, rec)
		if got := rec.attrsOf(slog.LevelWarn, bootHookScanFailedMsg)["error"]; got != scanErr.Error() {
			t.Errorf("scan warning error = %q, want %q", got, scanErr)
		}
		if n := rec.count(slog.LevelWarn, bootHookScanTimedOutMsg); n != 0 {
			t.Errorf("timeout warnings = %d, want 0", n)
		}
	})

	// The wait is over by then, and nothing else would report the failure.
	t.Run("a scan that fails after the timeout", func(t *testing.T) {
		rec := newRecordingHandler()
		release := make(chan struct{})
		await(t, context.Background(), func() ([]api.HookInfo, error) {
			<-release
			return nil, errors.New("scan failed late")
		}, 10*time.Millisecond, rec)
		if n := rec.count(slog.LevelWarn, bootHookScanFailedMsg); n != 0 {
			t.Fatalf("scan warnings = %d before the scan ended, want 0", n)
		}
		close(release)
		deadline := time.Now().Add(testWait)
		for rec.count(slog.LevelWarn, bootHookScanFailedMsg) != 1 {
			if time.Now().After(deadline) {
				t.Fatal("the late scan error was not logged")
			}
			time.Sleep(time.Millisecond)
		}
	})

	t.Run("a cancelled context", func(t *testing.T) {
		rec := newRecordingHandler()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		release := make(chan struct{})
		defer close(release)
		await(t, ctx, func() ([]api.HookInfo, error) {
			<-release
			return nil, nil
		}, time.Hour, rec)
		if n := rec.countAt(slog.LevelWarn); n != 0 {
			t.Errorf("warnings = %d, want 0", n)
		}
	})
}

// handshakeReport is one request the handshake control plane received on a
// path ending in /handshakes, stamped with the test's clock on arrival.
type handshakeReport struct {
	method   string
	path     string
	body     []byte
	received time.Time
}

// handshakeControlPlane registers the node, counts heartbeats, records every
// handshake report and answers everything else with an empty JSON object.
type handshakeControlPlane struct {
	mu         sync.Mutex
	heartbeats int
	reports    []handshakeReport
}

func newHandshakeControlPlane(t *testing.T) (*handshakeControlPlane, string) {
	t.Helper()
	cp := &handshakeControlPlane{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/register":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(api.RegisterResponse{
				NodeID:           upTestNodeID,
				MeshIP:           "100.64.0.1",
				SigningPublicKey: upTestSigningKey,
				SigningKeyID:     upTestSigningKID,
				NSK:              upTestNSK,
				DomainMeshCIDR:   "100.64.0.0/10",
				PeerSnapshot:     []api.RegisterPeer{},
			})
			return
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			cp.mu.Lock()
			cp.heartbeats++
			cp.mu.Unlock()
		case strings.HasSuffix(r.URL.Path, "/handshakes"):
			raw, _ := io.ReadAll(r.Body)
			cp.mu.Lock()
			cp.reports = append(cp.reports, handshakeReport{
				method:   r.Method,
				path:     r.URL.Path,
				body:     raw,
				received: time.Now(),
			})
			cp.mu.Unlock()
			_ = json.NewEncoder(w).Encode(api.HandshakeReportResponse{AcceptedAt: time.Now().UTC()})
			return
		}
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)
	return cp, srv.URL
}

func (cp *handshakeControlPlane) counts() (heartbeats, reports int) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.heartbeats, len(cp.reports)
}

// waitForFirstHeartbeat blocks until the daemon has sent a heartbeat and
// returns how many it has sent by then. The heartbeat and the handshake
// reporter start together, after registration and every subsystem before
// them, so the first heartbeat is where a window over the reporter's cadence
// opens; how long startup takes is not what these tests pin.
func (cp *handshakeControlPlane) waitForFirstHeartbeat(t *testing.T) int {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if heartbeats, _ := cp.counts(); heartbeats > 0 {
			return heartbeats
		}
		if time.Now().After(deadline) {
			t.Fatal("the daemon never sent a heartbeat")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// With the interface up, the daemon reports handshakes once per heartbeat
// interval. The fake device holds no peers, which is exactly the report a
// freshly started node sends: an empty peers array, never null, which the
// control plane refuses with 400 malformed_handshake_report.
func TestRunUp_ReportsHandshakesEveryHeartbeatInterval(t *testing.T) {
	// Outside a cluster no PlexdHook list runs; an ambient
	// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")

	cp, apiBase := newHandshakeControlPlane(t)
	useWGController(t, &statsWGController{})
	writeUpConfig(t, apiBase, upDaemonYAML(t)+"heartbeat:\n  interval: 1s\n")
	shutdown := startRunUp(t)
	defer shutdown()

	cp.waitForFirstHeartbeat(t)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, reports := cp.counts(); reports > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no handshake report within 5s of the first heartbeat, with a 1s heartbeat interval")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cp.mu.Lock()
	report := cp.reports[0]
	cp.mu.Unlock()

	if report.method != http.MethodPost {
		t.Errorf("handshake report method = %s, want POST", report.method)
	}
	if want := "/v1/nodes/" + upTestNodeID + "/handshakes"; report.path != want {
		t.Errorf("handshake report path = %s, want %s", report.path, want)
	}

	// Strict decoding, as the handler does: an unknown field fails here.
	var req api.HandshakeReportRequest
	dec := json.NewDecoder(bytes.NewReader(report.body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		t.Fatalf("handshake report is not contract-shaped: %v (body: %s)", err, report.body)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(report.body, &fields); err != nil {
		t.Fatalf("decode handshake report fields: %v (body: %s)", err, report.body)
	}
	if got := string(fields["peers"]); got != "[]" {
		t.Errorf(`handshake report "peers" = %s, want [] (body: %s)`, got, report.body)
	}
	if skew := report.received.Sub(req.ObservedAt); skew < -5*time.Second || skew > 5*time.Second {
		t.Errorf("observed_at = %v is %v away from the test clock at arrival (%v), want within 5s", req.ObservedAt, skew, report.received)
	}
}

// Without the interface there is no device to read, so the daemon sends no
// handshake report at all, while its heartbeats show it is otherwise running
// at the same 1s interval the reporter would have ticked at. The controller
// refuses setup but can read stats, so only the wgReady gate keeps the report
// off the wire (see statsReadingSetupRefusingWGController).
func TestRunUp_SkipsHandshakeReportsWithoutWireGuard(t *testing.T) {
	// Outside a cluster no PlexdHook list runs; an ambient
	// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")

	cp, apiBase := newHandshakeControlPlane(t)
	useWGController(t, statsReadingSetupRefusingWGController{})
	writeUpConfig(t, apiBase, upDaemonYAML(t)+"heartbeat:\n  interval: 1s\n")
	shutdown := startRunUp(t)
	defer shutdown()

	first := cp.waitForFirstHeartbeat(t)
	window := time.Now().Add(3 * time.Second)
	for time.Now().Before(window) {
		if _, reports := cp.counts(); reports > 0 {
			t.Fatalf("the daemon sent %d handshake report(s) although WireGuard did not come up", reports)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if heartbeats, _ := cp.counts(); heartbeats < first+2 {
		t.Errorf("heartbeats = %d after a 3s window that opened at %d, want at least two more at a 1s interval", heartbeats, first)
	}
}

// ---------------------------------------------------------------------------
// Endpoint candidates
// ---------------------------------------------------------------------------

// candidateReport is one request the candidate control plane received on a
// path ending in /endpoint-candidates.
type candidateReport struct {
	method string
	path   string
	body   []byte
}

// candidateControlPlane registers the node with upTestMeshPrefix as its Domain
// mesh prefix, counts heartbeats, records every endpoint candidate report and
// answers everything else with an empty JSON object.
type candidateControlPlane struct {
	mu         sync.Mutex
	heartbeats int
	reports    []candidateReport
}

// upTestMeshPrefix is the Domain mesh prefix the candidate control plane
// registers the node into.
var upTestMeshPrefix = netip.MustParsePrefix("100.64.0.0/10")

func newCandidateControlPlane(t *testing.T) (*candidateControlPlane, string) {
	t.Helper()
	cp := &candidateControlPlane{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/register":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(api.RegisterResponse{
				NodeID:           upTestNodeID,
				MeshIP:           "100.64.0.1",
				SigningPublicKey: upTestSigningKey,
				SigningKeyID:     upTestSigningKID,
				NSK:              upTestNSK,
				DomainMeshCIDR:   upTestMeshPrefix.String(),
				PeerSnapshot:     []api.RegisterPeer{},
			})
			return
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			cp.mu.Lock()
			cp.heartbeats++
			cp.mu.Unlock()
		case strings.HasSuffix(r.URL.Path, "/endpoint-candidates"):
			raw, _ := io.ReadAll(r.Body)
			cp.mu.Lock()
			cp.reports = append(cp.reports, candidateReport{method: r.Method, path: r.URL.Path, body: raw})
			cp.mu.Unlock()
			now := time.Now().UTC()
			_ = json.NewEncoder(w).Encode(api.EndpointCandidatesResponse{AcceptedAt: now, StaleAfter: now.Add(5 * time.Minute)})
			return
		}
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)
	return cp, srv.URL
}

func (cp *candidateControlPlane) counts() (heartbeats, reports int) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.heartbeats, len(cp.reports)
}

// waitForFirstHeartbeat blocks until the daemon has sent a heartbeat and
// returns how many it has sent by then. The heartbeat starts after
// registration and every subsystem before it, so the window over the
// publisher opens there; how long startup takes is not what these tests pin.
func (cp *candidateControlPlane) waitForFirstHeartbeat(t *testing.T) int {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if heartbeats, _ := cp.counts(); heartbeats > 0 {
			return heartbeats
		}
		if time.Now().After(deadline) {
			t.Fatal("the daemon never sent a heartbeat")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// With the interface up, the daemon publishes this host's interface addresses
// joined with its listen port, leaving out every address of the mesh prefix.
// The host's own interfaces decide how many entries there are, so an empty
// report is accepted as well; its shape is what this test pins.
func TestRunUp_PublishesEndpointCandidates(t *testing.T) {
	// Outside a cluster no PlexdHook list runs; an ambient
	// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")

	const listenPort = 51999
	cp, apiBase := newCandidateControlPlane(t)
	useWGController(t, &statsWGController{})
	writeUpConfig(t, apiBase, upDaemonYAML(t)+"heartbeat:\n  interval: 1s\nwireguard:\n  listen_port: 51999\n")
	shutdown := startRunUp(t)
	defer shutdown()

	cp.waitForFirstHeartbeat(t)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, reports := cp.counts(); reports > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no endpoint candidate report within 5s of the first heartbeat")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cp.mu.Lock()
	report := cp.reports[0]
	cp.mu.Unlock()

	if report.method != http.MethodPut {
		t.Errorf("candidate report method = %s, want PUT", report.method)
	}
	if want := "/v1/nodes/" + upTestNodeID + "/endpoint-candidates"; report.path != want {
		t.Errorf("candidate report path = %s, want %s", report.path, want)
	}

	// Strict decoding, as the handler does: an unknown field fails here.
	var req api.EndpointCandidatesRequest
	dec := json.NewDecoder(bytes.NewReader(report.body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		t.Fatalf("candidate report is not contract-shaped: %v (body: %s)", err, report.body)
	}
	if req.Candidates == nil {
		t.Errorf("candidates is null, want an array (body: %s)", report.body)
	}
	if len(req.Candidates) > api.MaxEndpointCandidates {
		t.Errorf("%d candidates, want at most %d (body: %s)", len(req.Candidates), api.MaxEndpointCandidates, report.body)
	}
	for _, c := range req.Candidates {
		ap, err := netip.ParseAddrPort(c)
		if err != nil {
			t.Errorf("candidate %q is not host:port: %v", c, err)
			continue
		}
		if ap.Port() != listenPort {
			t.Errorf("candidate %q does not end in :%d", c, listenPort)
		}
		if upTestMeshPrefix.Contains(ap.Addr()) {
			t.Errorf("candidate %q lies inside the mesh prefix %s", c, upTestMeshPrefix)
		}
	}
}

// The publisher is off with nat.local_candidates: false, and without the
// interface, since a node without it accepts no tunnel. Heartbeats show the
// daemon is otherwise running through the same window.
func TestRunUp_SkipsEndpointCandidates(t *testing.T) {
	tests := []struct {
		name  string
		ctrl  wireguard.WGController
		extra string
	}{
		{"local_candidates false", &statsWGController{}, "nat:\n  local_candidates: false\n"},
		{"WireGuard did not come up", setupRefusingWGController{}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Outside a cluster no PlexdHook list runs; an ambient
			// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
			t.Setenv("KUBERNETES_SERVICE_HOST", "")

			cp, apiBase := newCandidateControlPlane(t)
			useWGController(t, tt.ctrl)
			writeUpConfig(t, apiBase, upDaemonYAML(t)+"heartbeat:\n  interval: 1s\n"+tt.extra)
			shutdown := startRunUp(t)
			defer shutdown()

			first := cp.waitForFirstHeartbeat(t)
			window := time.Now().Add(3 * time.Second)
			for time.Now().Before(window) {
				if _, reports := cp.counts(); reports > 0 {
					t.Fatalf("the daemon sent %d endpoint candidate report(s)", reports)
				}
				time.Sleep(10 * time.Millisecond)
			}
			if heartbeats, _ := cp.counts(); heartbeats < first+2 {
				t.Errorf("heartbeats = %d after a 3s window that opened at %d, want at least two more at a 1s interval", heartbeats, first)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Session activity rows
// ---------------------------------------------------------------------------

// loggedRecord is the part of a log record these tests pin: what was said, how
// loudly, and what it carried.
type loggedRecord struct {
	level slog.Level
	msg   string
	attrs map[string]string
}

// recordingHandler keeps every record emitted through it, so a test can pin
// both the message and the level it carried.
type recordingHandler struct {
	mu      sync.Mutex
	records []loggedRecord
	// mirror receives the message of every record whose message is in
	// mirrored; mirrorTo sets both.
	mirror   *callLog
	mirrored map[string]bool
}

func newRecordingHandler() *recordingHandler { return &recordingHandler{} }

func (h *recordingHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *recordingHandler) Handle(_ context.Context, rec slog.Record) error {
	attrs := make(map[string]string, rec.NumAttrs())
	rec.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.String()
		return true
	})
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, loggedRecord{level: rec.Level, msg: rec.Message, attrs: attrs})
	if h.mirrored[rec.Message] {
		h.mirror.add(rec.Message)
	}
	return nil
}

func (h *recordingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h *recordingHandler) WithGroup(string) slog.Handler { return h }

// mirrorTo adds the message of every later record that says one of msgs to
// order, so a test can place those log lines among the calls other doubles
// add to the same callLog.
func (h *recordingHandler) mirrorTo(order *callLog, msgs ...string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.mirror = order
	h.mirrored = make(map[string]bool, len(msgs))
	for _, msg := range msgs {
		h.mirrored[msg] = true
	}
}

// count returns how many records carry exactly this level and message.
func (h *recordingHandler) count(level slog.Level, msg string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, rec := range h.records {
		if rec.level == level && rec.msg == msg {
			n++
		}
	}
	return n
}

// attrsOf returns the attributes of the first record carrying exactly this level
// and message, or nil when no record does.
func (h *recordingHandler) attrsOf(level slog.Level, msg string) map[string]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, rec := range h.records {
		if rec.level == level && rec.msg == msg {
			return rec.attrs
		}
	}
	return nil
}

// countAt returns how many records were emitted at the given level, whatever
// they said.
func (h *recordingHandler) countAt(level slog.Level) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, rec := range h.records {
		if rec.level == level {
			n++
		}
	}
	return n
}

// messagesContaining returns every message that contains sub, whatever its
// level, so a test can pin that a whole family of lines stayed silent.
func (h *recordingHandler) messagesContaining(sub string) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var msgs []string
	for _, rec := range h.records {
		if strings.Contains(rec.msg, sub) {
			msgs = append(msgs, rec.msg)
		}
	}
	return msgs
}

const (
	endedRefusedMsg        = "tunnel session ended row refused; its counters are recorded only here"
	sshEndedRefusedMsg     = "ssh session ended row refused; its terminating reason is recorded only here"
	desktopEndedRefusedMsg = "desktop session ended row refused; its terminating reason is recorded only here"
	endedFailedMsg         = "tunnel session ended report failed"
	endedNoRowMsg          = "session kind has no ended row; the session's end is not reported"
)

// The ended row of a teardown caused by a drain or a session_revoked event
// reaches a control plane that already holds the session as revoked or expired.
// A control plane since plexsphere/plexsphere#931 records that row once, so a
// refusal means the listener's end is already recorded, or that the control
// plane predates the change and refuses every row on a dead session. Neither is
// a failure of this node — but the row is fire-once and is the sole carrier of
// the transfer volumes and the terminating reason, so the refusal loses audit
// data for exactly the sessions an operator cut. The line is therefore a
// warning and carries the row's payload, which makes it the only surviving
// record of it. Any other error keeps the Error level.
//
// The test swaps the process-global default logger, so it must not run in
// parallel.
func TestControlPlaneSessionReporter_RefusedEndedRowKeepsCounters(t *testing.T) {
	// reportEnded posts one ended row against a control plane answering the
	// session-activity POST with the given status and problem body, and returns
	// what the reporter logged while doing it.
	tcpInfo := &tunnel.ClosedSessionInfo{
		Kind:       api.SessionKindTCP,
		TargetHost: "10.0.0.5",
		TargetPort: 22,
		BytesIn:    4096,
		BytesOut:   8192,
	}
	reportEnded := func(t *testing.T, status int, body string, info *tunnel.ClosedSessionInfo) *recordingHandler {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(srv.Close)

		client, err := api.NewControlPlane(api.Config{BaseURL: srv.URL}, "1.0.0-test", discardLogger())
		if err != nil {
			t.Fatalf("create client: %v", err)
		}
		client.SetAuthToken("test-token")

		logs := newRecordingHandler()
		prev := slog.Default()
		slog.SetDefault(slog.New(logs))
		defer slog.SetDefault(prev)

		reporter := &controlPlaneSessionReporter{cp: client, nodeID: upTestNodeID}
		reporter.ReportSessionEnded(context.Background(), "sess-drained", info, api.TerminatedByPlexdClose)
		return logs
	}

	t.Run("session revoked", func(t *testing.T) {
		logs := reportEnded(t, http.StatusConflict, `{"code":"session_already_revoked"}`, tcpInfo)

		if n := logs.count(slog.LevelWarn, endedRefusedMsg); n != 1 {
			t.Errorf("the refused row was warned about %d times, want 1", n)
		}
		if n := logs.countAt(slog.LevelError); n != 0 {
			t.Errorf("the expected answer of a revocation produced %d error records, want 0", n)
		}
		// Nothing re-posts the row, so a line without the counters would drop
		// them for good.
		attrs := logs.attrsOf(slog.LevelWarn, endedRefusedMsg)
		for _, want := range []struct{ key, value string }{
			{"session_id", "sess-drained"},
			{"bytes_in", "4096"},
			{"bytes_out", "8192"},
			{"terminated_by", api.TerminatedByPlexdClose},
		} {
			if got := attrs[want.key]; got != want.value {
				t.Errorf("%s = %q, want %q", want.key, got, want.value)
			}
		}
	})

	// An ssh or desktop session counts no bytes, so its line must not suggest it
	// moved none.
	for _, tt := range []struct{ kind, msg string }{
		{api.SessionKindSSH, sshEndedRefusedMsg},
		{api.SessionKindDesktop, desktopEndedRefusedMsg},
	} {
		t.Run(tt.kind+" session revoked", func(t *testing.T) {
			logs := reportEnded(t, http.StatusConflict, `{"code":"session_already_revoked"}`, &tunnel.ClosedSessionInfo{Kind: tt.kind})

			if n := logs.count(slog.LevelWarn, tt.msg); n != 1 {
				t.Errorf("the refused row was warned about %d times, want 1", n)
			}
			attrs := logs.attrsOf(slog.LevelWarn, tt.msg)
			if attrs["kind"] != tt.kind || attrs["terminated_by"] != api.TerminatedByPlexdClose {
				t.Errorf("attrs = %v, want kind %s and terminated_by %s", attrs, tt.kind, api.TerminatedByPlexdClose)
			}
			for _, key := range []string{"bytes_in", "bytes_out"} {
				if _, ok := attrs[key]; ok {
					t.Errorf("the %s line carries %s", tt.kind, key)
				}
			}
		})
	}

	t.Run("other error", func(t *testing.T) {
		logs := reportEnded(t, http.StatusInternalServerError, `{"title":"boom"}`, tcpInfo)

		if n := logs.count(slog.LevelError, endedFailedMsg); n != 1 {
			t.Errorf("the 500 was reported as a failure %d times, want 1", n)
		}
		if n := logs.countAt(slog.LevelWarn); n != 0 {
			t.Errorf("a 500 is no verdict on the session, but %d warn records were emitted", n)
		}
	})
}

// captureSessionRows serves the session-activity callback and records each
// body it receives, answering with status.
func captureSessionRows(t *testing.T, status int, body string) (*controlPlaneSessionReporter, func() []string) {
	t.Helper()
	var (
		mu   sync.Mutex
		rows []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		rows = append(rows, strings.TrimSpace(string(data)))
		mu.Unlock()
		if status == http.StatusNoContent {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)

	client, err := api.NewControlPlane(api.Config{BaseURL: srv.URL}, "1.0.0-test", discardLogger())
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	client.SetAuthToken("test-token")
	return &controlPlaneSessionReporter{cp: client, nodeID: upTestNodeID}, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), rows...)
	}
}

// The connector opens the connection a session_connect event asked for on the
// node connection route of this node's id.
func TestControlPlaneSessionConnector_OpensTheNodeConnectionRoute(t *testing.T) {
	paths := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths <- r.URL.Path
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Errorf("accept: %v", err)
			return
		}
		_ = c.Close(websocket.StatusNormalClosure, "")
	}))
	t.Cleanup(srv.Close)
	client, err := api.NewControlPlane(api.Config{BaseURL: srv.URL}, "1.0.0-test", discardLogger())
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	client.SetAuthToken("test-token")

	connector := &controlPlaneSessionConnector{cp: client, nodeID: upTestNodeID}
	conn, err := connector.OpenSessionConnection(context.Background(), "sess-ssh", "conn-1")
	if err != nil {
		t.Fatalf("OpenSessionConnection() error: %v", err)
	}
	defer conn.Close()
	if path, want := <-paths, "/v1/nodes/"+upTestNodeID+"/sessions/sess-ssh/connections/conn-1"; path != want {
		t.Errorf("path = %q, want %q", path, want)
	}
}

func TestControlPlaneSessionReporter_PostsActivityRows(t *testing.T) {
	reporter, rows := captureSessionRows(t, http.StatusNoContent, "")
	ctx := context.Background()
	// A non-UTC instant: the rows carry UTC.
	started := time.Date(2026, 9, 24, 10, 0, 0, 0, time.FixedZone("CEST", 2*60*60))
	completed := started.Add(3 * time.Second)

	sshEntry := api.NodeStateSession{
		SessionID: "sess-ssh",
		Kind:      api.SessionKindSSH,
		Target:    api.SessionTarget{SSH: &api.SessionTargetSSH{User: "ubuntu"}},
	}
	tcpEntry := api.NodeStateSession{
		SessionID: "sess-tcp",
		Kind:      api.SessionKindTCP,
		Target:    api.SessionTarget{TCP: &api.SessionTargetTCP{Host: "10.0.0.5", Port: 22}},
	}
	desktopEntry := api.NodeStateSession{
		SessionID: "sess-desktop",
		Kind:      api.SessionKindDesktop,
		Target:    api.SessionTarget{Desktop: &api.SessionTargetDesktop{Mode: api.DesktopModeCurrentScreen}},
	}

	// An ssh or desktop session binds no listener; an endpoint handed in anyway
	// is not reported.
	if err := reporter.ReportSessionStarted(ctx, sshEntry, "10.99.0.1:40000"); err != nil {
		t.Fatalf("ReportSessionStarted(ssh) error: %v", err)
	}
	reporter.ReportSessionEnded(ctx, "sess-ssh", &tunnel.ClosedSessionInfo{Kind: api.SessionKindSSH}, api.TerminatedByIdleTimeout)
	if err := reporter.ReportSSHCommandStarted(ctx, "sess-ssh", "uptime", started); err != nil {
		t.Fatalf("ReportSSHCommandStarted() error: %v", err)
	}
	if err := reporter.ReportSSHCommandExited(ctx, "sess-ssh", "uptime", 0, started, completed); err != nil {
		t.Fatalf("ReportSSHCommandExited() error: %v", err)
	}
	if err := reporter.ReportSessionStarted(ctx, tcpEntry, "10.99.0.1:40001"); err != nil {
		t.Fatalf("ReportSessionStarted(tcp) error: %v", err)
	}
	if err := reporter.ReportSessionActive(ctx, "sess-tcp", api.SessionKindTCP); err != nil {
		t.Fatalf("ReportSessionActive(tcp) error: %v", err)
	}
	reporter.ReportSessionEnded(ctx, "sess-tcp", &tunnel.ClosedSessionInfo{
		Kind: api.SessionKindTCP, TargetHost: "10.0.0.5", TargetPort: 22, BytesIn: 4096, BytesOut: 8192,
	}, api.TerminatedByPlexdClose)
	if err := reporter.ReportSessionStarted(ctx, desktopEntry, "10.99.0.1:40002"); err != nil {
		t.Fatalf("ReportSessionStarted(desktop) error: %v", err)
	}
	if err := reporter.ReportSessionActive(ctx, "sess-desktop", api.SessionKindDesktop); err != nil {
		t.Fatalf("ReportSessionActive(desktop) error: %v", err)
	}
	for _, activity := range []api.DesktopActivity{
		{Phase: api.DesktopPhaseStreamStarted, Path: api.DesktopPathDirect},
		{Phase: api.DesktopPhaseStreamEnded},
		{Phase: api.DesktopPhaseSessionDeclined, DeclineReason: api.DesktopDeclineApprovalRefused},
		{Phase: api.DesktopPhaseSessionDeclined, DeclineReason: api.DesktopDeclineScreenUnavailable, DeclineDetail: "no session is active on seat0"},
	} {
		if err := reporter.ReportDesktopActivity(ctx, "sess-desktop", activity); err != nil {
			t.Fatalf("ReportDesktopActivity(%s) error: %v", activity.Phase, err)
		}
	}
	reporter.ReportSessionEnded(ctx, "sess-desktop", &tunnel.ClosedSessionInfo{Kind: api.SessionKindDesktop}, api.TerminatedByTTLExpired)

	want := []string{
		`{"ssh":{"phase":"session_started"}}`,
		`{"ssh":{"phase":"session_ended","terminated_by":"idle_timeout"}}`,
		`{"ssh":{"command":"uptime","started_at":"2026-09-24T08:00:00Z"}}`,
		`{"ssh":{"command":"uptime","exit_code":0,"started_at":"2026-09-24T08:00:00Z","completed_at":"2026-09-24T08:00:03Z"}}`,
		`{"tcp":{"phase":"session_started","target_host":"10.0.0.5","target_port":22,"listener_endpoint":"10.99.0.1:40001"}}`,
		`{"tcp":{"phase":"session_active"}}`,
		`{"tcp":{"phase":"session_ended","target_host":"10.0.0.5","target_port":22,"bytes_in":4096,"bytes_out":8192,"terminated_by":"plexd_close"}}`,
		`{"desktop":{"phase":"session_started"}}`,
		`{"desktop":{"phase":"session_active"}}`,
		`{"desktop":{"phase":"stream_started","path":"direct"}}`,
		`{"desktop":{"phase":"stream_ended"}}`,
		`{"desktop":{"phase":"session_declined","decline_reason":"approval_refused"}}`,
		`{"desktop":{"phase":"session_declined","decline_reason":"screen_unavailable","decline_detail":"no session is active on seat0"}}`,
		`{"desktop":{"phase":"session_ended","terminated_by":"ttl_expired"}}`,
	}
	got := rows()
	if len(got) != len(want) {
		t.Fatalf("posted %d rows, want %d: %q", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d = %s, want %s", i, got[i], want[i])
		}
	}
}

// A kind a method has no row for is refused on the node: nothing is posted, so
// no session is ever reported under the row of another kind.
//
// The test swaps the process-global default logger, so it must not run in
// parallel.
func TestControlPlaneSessionReporter_KindWithoutARowPostsNothing(t *testing.T) {
	reporter, rows := captureSessionRows(t, http.StatusNoContent, "")
	ctx := context.Background()

	logs := newRecordingHandler()
	prev := slog.Default()
	slog.SetDefault(slog.New(logs))
	defer slog.SetDefault(prev)

	if err := reporter.ReportSessionStarted(ctx, api.NodeStateSession{SessionID: "sess-k8s", Kind: api.SessionKindK8s}, ""); err == nil {
		t.Error("ReportSessionStarted(k8s) returned no error")
	}
	for _, kind := range []string{api.SessionKindK8s, api.SessionKindSSH} {
		if err := reporter.ReportSessionActive(ctx, "sess-"+kind, kind); err == nil {
			t.Errorf("ReportSessionActive(%s) returned no error", kind)
		}
	}
	reporter.ReportSessionEnded(ctx, "sess-k8s", &tunnel.ClosedSessionInfo{Kind: api.SessionKindK8s}, api.TerminatedByPlexdClose)
	if n := logs.count(slog.LevelError, endedNoRowMsg); n != 1 {
		t.Errorf("the missing ended row was logged %d times, want 1", n)
	}

	if got := rows(); len(got) != 0 {
		t.Errorf("posted %q, want nothing", got)
	}
}

// The listener runs a command only once its started row was accepted, so the
// refusal has to reach it intact for the revoked-session check.
func TestControlPlaneSessionReporter_SSHCommandStartedReturnsConflict(t *testing.T) {
	reporter, _ := captureSessionRows(t, http.StatusConflict, `{"code":"session_already_revoked"}`)

	err := reporter.ReportSSHCommandStarted(context.Background(), "sess-ssh", "uptime", time.Now())
	var apiErr *api.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict {
		t.Fatalf("error = %v, want the 409 APIError", err)
	}
	if !api.IsSessionRevokedOrExpired(err) {
		t.Errorf("error = %v, want it classified as revoked", err)
	}
}

// A tunnel stops its session_active rows on a 409 that the session is no longer
// live, so the refusal has to reach it intact.
func TestControlPlaneSessionReporter_SessionActiveReturnsConflict(t *testing.T) {
	reporter, _ := captureSessionRows(t, http.StatusConflict, `{"code":"session_already_revoked"}`)

	err := reporter.ReportSessionActive(context.Background(), "sess-tcp", api.SessionKindTCP)
	var apiErr *api.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict {
		t.Fatalf("error = %v, want the 409 APIError", err)
	}
	if !api.IsSessionRevokedOrExpired(err) {
		t.Errorf("error = %v, want it classified as revoked", err)
	}
}

// ---------------------------------------------------------------------------
// Edge PSKs and direct endpoints
// ---------------------------------------------------------------------------

const (
	upPSKPeerID     = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1"
	upPSKPeerKey    = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
	upPSKPeerDirect = "198.51.100.7:51820"
	upPSKEpoch      = "2026-01-01T00:00:00.000000000Z|2026-01-01T00:00:01.000000000Z"
)

// upPSKKey is the edge PSK the PSK control plane serves for upPSKPeerID.
var upPSKKey = bytes.Repeat([]byte{0x77}, 32)

// sealUpEdgePSK seals key for the edge self→peer the way the control plane
// does: AES-256-GCM under nsk, with the contract's additional authenticated
// data spelled out here rather than taken from the wireguard package.
func sealUpEdgePSK(t *testing.T, nsk, key []byte, self, peer, epoch string) []byte {
	t.Helper()
	block, err := aes.NewCipher(nsk)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	aad := "plexsphere/mesh/edge-psk/v1|" + self + "|" + peer + "|" + epoch
	return gcm.Seal(nonce, nonce, key, []byte(aad))
}

// pskControlPlane registers the node, serves a state pull with one peer that
// carries a direct endpoint, and serves that peer's edge PSK sealed under the
// node's NSK. It counts state pulls and PSK requests. The pull carries policy
// when a test set one.
type pskControlPlane struct {
	mu          sync.Mutex
	statePulls  int
	pskRequests []string
	policy      *api.PolicySnapshot
	uplink      *api.NodeStateUplink
}

func newPSKControlPlane(t *testing.T) (*pskControlPlane, string) {
	t.Helper()
	cp := &pskControlPlane{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/register":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(api.RegisterResponse{
				NodeID:           upTestNodeID,
				MeshIP:           "100.64.0.1",
				SigningPublicKey: upTestSigningKey,
				SigningKeyID:     upTestSigningKID,
				NSK:              upTestNSK,
				DomainMeshCIDR:   "100.64.0.0/10",
				PeerSnapshot:     []api.RegisterPeer{},
			})
			return
		case strings.HasSuffix(r.URL.Path, "/state"):
			cp.mu.Lock()
			cp.statePulls++
			policy, uplinkBlock := cp.policy, cp.uplink
			cp.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(api.NodeStateSnapshot{
				Peers: []api.SnapshotPeer{{
					NodeID:           upPSKPeerID,
					MeshIP:           "100.64.0.2",
					PublicKey:        upPSKPeerKey,
					Endpoint:         upPSKPeerDirect,
					FallbackEndpoint: "203.0.113.1:51820",
				}},
				Policy: policy,
				Uplink: uplinkBlock,
			})
			return
		case strings.HasSuffix(r.URL.Path, "/psk"):
			cp.mu.Lock()
			cp.pskRequests = append(cp.pskRequests, r.URL.Path)
			cp.mu.Unlock()
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("X-Plexsphere-PSK-KID", "nsk-kid-1")
			w.Header().Set("X-Plexsphere-PSK-Epoch", upPSKEpoch)
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(sealUpEdgePSK(t, upTestNSKBytes, upPSKKey, upTestNodeID, upPSKPeerID, upPSKEpoch))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)
	return cp, srv.URL
}

// servePolicy makes every later state pull carry policy.
func (cp *pskControlPlane) servePolicy(policy *api.PolicySnapshot) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.policy = policy
}

// serveUplink makes every later state pull carry the uplink block u.
func (cp *pskControlPlane) serveUplink(u *api.NodeStateUplink) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.uplink = u
}

func (cp *pskControlPlane) counts() (statePulls, pskRequests int) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.statePulls, len(cp.pskRequests)
}

// recordingWGController is a WGController that brings the interface up and
// records every peer configuration it is asked to write.
type recordingWGController struct {
	statsWGController
	mu      sync.Mutex
	written []wireguard.PeerConfig
}

func (c *recordingWGController) AddPeer(_ string, cfg wireguard.PeerConfig) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.written = append(c.written, cfg)
	return nil
}

func (c *recordingWGController) writes() []wireguard.PeerConfig {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]wireguard.PeerConfig(nil), c.written...)
}

// With the interface up, the first pull's peer is programmed with its direct
// endpoint and the edge PSK fetched for it: the PSK dispatch handler runs
// before the WireGuard handler adds the peer.
func TestRunUp_ProgramsEdgePSKAndDirectEndpoint(t *testing.T) {
	// Outside a cluster no PlexdHook list runs; an ambient
	// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")

	cp, apiBase := newPSKControlPlane(t)
	ctrl := &recordingWGController{}
	useWGController(t, ctrl)
	writeUpConfig(t, apiBase, upDaemonYAML(t))
	shutdown := startRunUp(t)
	defer shutdown()

	deadline := time.Now().Add(30 * time.Second)
	for {
		if pulls, _ := cp.counts(); pulls > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the daemon never pulled its state")
		}
		time.Sleep(10 * time.Millisecond)
	}

	deadline = time.Now().Add(5 * time.Second)
	for {
		var programmed *wireguard.PeerConfig
		for _, cfg := range ctrl.writes() {
			if base64.StdEncoding.EncodeToString(cfg.PublicKey) == upPSKPeerKey {
				programmed = &cfg
			}
		}
		if programmed != nil && bytes.Equal(programmed.PSK, upPSKKey) {
			if programmed.Endpoint != upPSKPeerDirect {
				t.Errorf("peer endpoint = %q, want the direct endpoint %q", programmed.Endpoint, upPSKPeerDirect)
			}
			break
		}
		if time.Now().After(deadline) {
			_, requests := cp.counts()
			t.Fatalf("the peer was not programmed with its edge PSK within 5s of the first pull (PSK requests: %d)", requests)
		}
		time.Sleep(10 * time.Millisecond)
	}

	cp.mu.Lock()
	path := cp.pskRequests[0]
	cp.mu.Unlock()
	if want := "/v1/nodes/" + upTestNodeID + "/peers/" + upPSKPeerID + "/psk"; path != want {
		t.Errorf("PSK request path = %s, want %s", path, want)
	}
}

// With edge PSKs off, or without the interface, the daemon fetches no PSK
// while its state pulls keep arriving at a 1s reconcile interval.
func TestRunUp_SkipsEdgePSKs(t *testing.T) {
	tests := []struct {
		name  string
		ctrl  wireguard.WGController
		extra string
	}{
		{"edge_psk false", &statsWGController{}, "wireguard:\n  edge_psk: false\n"},
		{"no wireguard", statsReadingSetupRefusingWGController{}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Outside a cluster no PlexdHook list runs; an ambient
			// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
			t.Setenv("KUBERNETES_SERVICE_HOST", "")

			cp, apiBase := newPSKControlPlane(t)
			useWGController(t, tt.ctrl)
			writeUpConfig(t, apiBase, upDaemonYAML(t)+"reconcile:\n  interval: 1s\n"+tt.extra)
			shutdown := startRunUp(t)
			defer shutdown()

			deadline := time.Now().Add(30 * time.Second)
			var first int
			for first == 0 {
				if time.Now().After(deadline) {
					t.Fatal("the daemon never pulled its state")
				}
				first, _ = cp.counts()
				time.Sleep(10 * time.Millisecond)
			}
			window := time.Now().Add(3 * time.Second)
			for time.Now().Before(window) {
				if _, requests := cp.counts(); requests > 0 {
					t.Fatalf("the daemon sent %d PSK request(s), want none", requests)
				}
				time.Sleep(10 * time.Millisecond)
			}
			if pulls, _ := cp.counts(); pulls < first+2 {
				t.Errorf("state pulls = %d after a 3s window that opened at %d, want at least two more at a 1s interval", pulls, first)
			}
		})
	}
}

// countingTrigger is an agent.ReconcileTrigger that runs onTrigger each time.
type countingTrigger struct {
	calls     int
	onTrigger func()
}

func (c *countingTrigger) TriggerReconcile() {
	c.calls++
	if c.onTrigger != nil {
		c.onTrigger()
	}
}

// fixedEdgePSKFetcher serves the same sealed PSK for every request and counts
// them.
type fixedEdgePSKFetcher struct {
	t        *testing.T
	requests int
}

func (f *fixedEdgePSKFetcher) FetchEdgePSK(_ context.Context, nodeID, peerNodeID string) (*api.EdgePSKEnvelope, error) {
	f.requests++
	return &api.EdgePSKEnvelope{
		Data:  sealUpEdgePSK(f.t, upTestNSKBytes, upPSKKey, nodeID, peerNodeID, upPSKEpoch),
		KID:   "nsk-kid-1",
		Epoch: upPSKEpoch,
	}, nil
}

type nopPSKInstaller struct{}

func (nopPSKInstaller) SetPeerPSK(string, string, []byte) error { return nil }

func TestRotationReconcileTrigger_InvalidatesBeforeTriggering(t *testing.T) {
	fetcher := &fixedEdgePSKFetcher{t: t}
	psks := wireguard.NewEdgePSKs(fetcher, upTestNodeID, upTestNSKBytes, nopPSKInstaller{}, slog.New(slog.DiscardHandler))
	peers := []api.SnapshotPeer{{NodeID: upPSKPeerID, MeshIP: "100.64.0.2", PublicKey: upPSKPeerKey}}
	psks.Sync(context.Background(), peers)
	if fetcher.requests != 1 {
		t.Fatalf("requests after the first Sync = %d, want 1", fetcher.requests)
	}

	// The wrapped trigger syncs when it fires: a PSK already stale by then is
	// fetched again inside it.
	var requestsAtTrigger int
	inner := &countingTrigger{onTrigger: func() {
		psks.Sync(context.Background(), peers)
		requestsAtTrigger = fetcher.requests
	}}
	rotationReconcileTrigger{rt: inner, psks: psks}.TriggerReconcile()

	if inner.calls != 1 {
		t.Errorf("wrapped trigger calls = %d, want 1", inner.calls)
	}
	if requestsAtTrigger != 2 {
		t.Errorf("requests when the wrapped trigger fired = %d, want 2: the PSKs were not stale yet", requestsAtTrigger)
	}
}

func TestPeerSnapshot_UpdateReportsProgrammedEndpoint(t *testing.T) {
	ps := &peerSnapshot{mesh: netip.MustParsePrefix("10.99.0.0/24")}
	ps.update([]api.SnapshotPeer{
		{NodeID: "direct", Endpoint: "198.51.100.7:51820", FallbackEndpoint: "203.0.113.1:51820"},
		{NodeID: "in-mesh", Endpoint: "10.99.0.4:51820", FallbackEndpoint: "203.0.113.1:51820"},
		{NodeID: "no-endpoint", FallbackEndpoint: "203.0.113.1:51820"},
	})

	want := map[string]string{
		"direct":      "198.51.100.7:51820",
		"in-mesh":     "203.0.113.1:51820",
		"no-endpoint": "203.0.113.1:51820",
	}
	for _, status := range ps.PeerStatuses() {
		if status.Endpoint != want[status.ID] {
			t.Errorf("peer %s Endpoint = %q, want %q", status.ID, status.Endpoint, want[status.ID])
		}
	}
}

// fakePolicyStatusSource serves a fixed policy.Status to policyView.
type fakePolicyStatusSource struct {
	status policy.Status
}

func (f fakePolicyStatusSource) Status() policy.Status { return f.status }

// The Enforcer is the source plexd up wires into policyView.
var _ policyStatusSource = (*policy.Enforcer)(nil)

func TestPolicyView(t *testing.T) {
	blockA := func() *api.PolicySnapshot {
		return &api.PolicySnapshot{
			RevisionID:  "rev-a",
			Fingerprint: "fp-a",
			Rules: []api.PolicyRule{
				{Protocol: "tcp", SourceCIDR: "10.99.0.2/32", DestinationCIDR: "10.99.0.1/32", Ports: &api.PortRange{From: 5432, To: 5432}},
			},
			Revisions: []api.PolicyRevisionRef{{PolicyID: "pol-1", RevisionID: "rev-a"}},
		}
	}
	blockB := func() *api.PolicySnapshot {
		return &api.PolicySnapshot{
			RevisionID:  "rev-b",
			Fingerprint: "fp-b",
			Rules: []api.PolicyRule{
				{Protocol: "tcp", SourceCIDR: "10.99.0.2/32", DestinationCIDR: "10.99.0.1/32", Ports: &api.PortRange{From: 22, To: 22}},
			},
			Revisions: []api.PolicyRevisionRef{{PolicyID: "pol-1", RevisionID: "rev-b"}},
		}
	}
	unfingerprinted := func() *api.PolicySnapshot {
		b := blockA()
		b.Fingerprint = ""
		return b
	}
	receivedA := &nodeapi.PolicyViewReceived{
		RevisionID:  "rev-a",
		Fingerprint: "fp-a",
		Revisions:   []api.PolicyRevisionRef{{PolicyID: "pol-1", RevisionID: "rev-a"}},
	}
	receivedB := &nodeapi.PolicyViewReceived{
		RevisionID:  "rev-b",
		Fingerprint: "fp-b",
		Revisions:   []api.PolicyRevisionRef{{PolicyID: "pol-1", RevisionID: "rev-b"}},
	}
	// viewOfA is the view of block A applied, before the state members.
	viewOfA := func() nodeapi.PolicyView {
		a := blockA()
		return nodeapi.PolicyView{
			RevisionID:  a.RevisionID,
			Fingerprint: a.Fingerprint,
			Rules:       a.Rules,
			Revisions:   a.Revisions,
		}
	}
	const reason = `policy: invalid ruleset: rule 0: unsupported action "deny"`

	tests := []struct {
		name   string
		status policy.Status
		want   func() nodeapi.PolicyView
	}{
		{
			name: "applied block is the received one",
			status: policy.Status{
				Enforcement: api.PolicyEnforcementEnforcing,
				Synced:      true,
				HasApplied:  true,
				Applied:     blockA(),
				Received:    blockA(),
			},
			want: func() nodeapi.PolicyView {
				v := viewOfA()
				v.Enforcement = api.PolicyEnforcementEnforcing
				v.Applied, v.InSync = true, true
				v.Received = receivedA
				return v
			},
		},
		{
			name: "rejected block leaves the previous one applied",
			status: policy.Status{
				Enforcement: api.PolicyEnforcementEnforcing,
				Synced:      true,
				HasApplied:  true,
				Applied:     blockA(),
				Received:    blockB(),
				Rejected:    blockB(),
				Reason:      reason,
				Attempts:    3,
			},
			want: func() nodeapi.PolicyView {
				v := viewOfA()
				v.Enforcement = api.PolicyEnforcementEnforcing
				v.Applied = true
				v.Received = receivedB
				v.Rejected = &nodeapi.PolicyViewRejected{
					RevisionID:  "rev-b",
					Fingerprint: "fp-b",
					Reason:      reason,
					Attempts:    3,
				}
				return v
			},
		},
		{
			name: "applied null pull",
			status: policy.Status{
				Enforcement: api.PolicyEnforcementEnforcing,
				Synced:      true,
				HasApplied:  true,
			},
			want: func() nodeapi.PolicyView {
				return nodeapi.PolicyView{
					Enforcement: api.PolicyEnforcementEnforcing,
					Applied:     true,
					InSync:      true,
				}
			},
		},
		{
			name: "null pull received over an applied block",
			status: policy.Status{
				Enforcement: api.PolicyEnforcementEnforcing,
				Synced:      true,
				HasApplied:  true,
				Applied:     blockA(),
			},
			want: func() nodeapi.PolicyView {
				v := viewOfA()
				v.Enforcement = api.PolicyEnforcementEnforcing
				v.Applied = true
				return v
			},
		},
		{
			name: "applied block without a fingerprint is never in sync",
			status: policy.Status{
				Enforcement: api.PolicyEnforcementEnforcing,
				Synced:      true,
				HasApplied:  true,
				Applied:     unfingerprinted(),
				Received:    unfingerprinted(),
			},
			want: func() nodeapi.PolicyView {
				v := viewOfA()
				v.Fingerprint = ""
				v.Enforcement = api.PolicyEnforcementEnforcing
				v.Applied = true
				v.Received = &nodeapi.PolicyViewReceived{
					RevisionID: "rev-a",
					Revisions:  []api.PolicyRevisionRef{{PolicyID: "pol-1", RevisionID: "rev-a"}},
				}
				return v
			},
		},
		{
			name: "enforcement disabled",
			status: policy.Status{
				Enforcement: api.PolicyEnforcementDisabled,
				Synced:      true,
				Received:    blockA(),
			},
			want: func() nodeapi.PolicyView {
				return nodeapi.PolicyView{
					Enforcement: api.PolicyEnforcementDisabled,
					Received:    receivedA,
				}
			},
		},
		{
			name:   "before the first pull",
			status: policy.Status{},
			want:   func() nodeapi.PolicyView { return nodeapi.PolicyView{} },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := policyView{source: fakePolicyStatusSource{status: tt.status}}.PolicyView()
			if want := tt.want(); !reflect.DeepEqual(got, want) {
				gotJSON, _ := json.Marshal(got)
				wantJSON, _ := json.Marshal(want)
				t.Errorf("PolicyView() =\n%s\nwant\n%s", gotJSON, wantJSON)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Mesh DNS
// ---------------------------------------------------------------------------

// meshDNSTestInterface is the mesh interface name the mesh DNS wiring tests
// configure. The WireGuard doubles create nothing under it, and a registrar
// call that names it is told apart from one that names the default plexd0,
// which may be a live mesh interface on the machine running the tests.
const meshDNSTestInterface = "plexdtest0"

// meshDNSZone is the zone the test control plane's dns block names the node
// under, and meshDNSHost the node's own name in it.
const (
	meshDNSZone = "app.test.internal"
	meshDNSHost = "node-1.app.test.internal"
)

// useMeshDNSRegistrar points runUp's mesh DNS seam at r for one test, in place
// of the nil TestMain installs for every test of the package.
func useMeshDNSRegistrar(t *testing.T, r meshdns.Registrar) {
	t.Helper()
	old := meshDNSRegistrar
	t.Cleanup(func() { meshDNSRegistrar = old })
	meshDNSRegistrar = func(*slog.Logger) meshdns.Registrar { return r }
}

// useMeshDNSRevertAtStart pins, for one test, whether a start whose resolver
// listens reverts first, whatever the platform's default is.
func useMeshDNSRevertAtStart(t *testing.T, revert bool) {
	t.Helper()
	old := meshDNSRevertAtStart
	t.Cleanup(func() { meshDNSRevertAtStart = old })
	meshDNSRevertAtStart = revert
}

// callLog is an ordered record of calls that several doubles share, so a test
// can pin the order between calls that reach different seams.
type callLog struct {
	mu    sync.Mutex
	calls []string
}

func (l *callLog) add(call string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, call)
}

func (l *callLog) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.calls...)
}

// meshDNSCall is one call a recordingMeshDNSRegistrar received.
type meshDNSCall struct {
	method string
	// reg is what Apply was asked to register.
	reg meshdns.Registration
	// iface is the interface Revert was asked to clear.
	iface string
	// ctxErr is the error of the call's context when the call came in, and
	// budget is how long that context had left then, or 0 without a deadline.
	ctxErr error
	budget time.Duration
}

// recordingMeshDNSRegistrar is a meshdns.Registrar that succeeds without
// touching the host. It keeps every call, and adds each method name to a
// callLog it may share with other doubles.
type recordingMeshDNSRegistrar struct {
	order *callLog

	mu    sync.Mutex
	calls []meshDNSCall
}

var _ meshdns.Registrar = (*recordingMeshDNSRegistrar)(nil)

func newRecordingMeshDNSRegistrar(order *callLog) *recordingMeshDNSRegistrar {
	return &recordingMeshDNSRegistrar{order: order}
}

func (r *recordingMeshDNSRegistrar) Apply(ctx context.Context, reg meshdns.Registration) error {
	r.record(ctx, meshDNSCall{method: "Apply", reg: reg})
	return nil
}

func (r *recordingMeshDNSRegistrar) Revert(ctx context.Context, iface string) error {
	r.record(ctx, meshDNSCall{method: "Revert", iface: iface})
	return nil
}

func (r *recordingMeshDNSRegistrar) Name() string { return "fake" }

func (r *recordingMeshDNSRegistrar) record(ctx context.Context, call meshDNSCall) {
	call.ctxErr = ctx.Err()
	if deadline, ok := ctx.Deadline(); ok {
		call.budget = time.Until(deadline)
	}
	r.mu.Lock()
	r.calls = append(r.calls, call)
	r.mu.Unlock()
	r.order.add(call.method)
}

// callsOf returns the calls of one method, in the order they came in.
func (r *recordingMeshDNSRegistrar) callsOf(method string) []meshDNSCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	var calls []meshDNSCall
	for _, call := range r.calls {
		if call.method == method {
			calls = append(calls, call)
		}
	}
	return calls
}

// teardownRecordingWGController brings the interface "up" as statsWGController
// does, and adds DeleteInterface to a callLog it shares with a recording
// registrar, so a test can pin the drain's order between the two.
type teardownRecordingWGController struct {
	statsWGController
	order *callLog
	err   error // what DeleteInterface returns
}

func (c *teardownRecordingWGController) DeleteInterface(string) error {
	c.order.add("DeleteInterface")
	return c.err
}

// meshDNSControlPlane answers every state pull with a dns block that names the
// node under one zone, and counts state pulls and heartbeats, which is how a
// test sees the daemon reach steady state past the mesh DNS step. Every other
// route answers an empty JSON object.
type meshDNSControlPlane struct {
	state []byte

	mu         sync.Mutex
	statePulls int
	heartbeats int
}

func newMeshDNSControlPlane(t *testing.T, meshIP string) (*meshDNSControlPlane, string) {
	t.Helper()
	state, err := json.Marshal(api.NodeStateSnapshot{DNS: &api.NodeStateDNS{
		SearchDomain: meshDNSZone,
		Zones:        []string{meshDNSZone},
		Hosts:        []api.NodeStateDNSHost{{NodeID: upResumedNodeID, FQDN: meshDNSHost, MeshIP: meshIP}},
		ReverseZones: []string{},
	}})
	if err != nil {
		t.Fatalf("encode the state pull: %v", err)
	}
	cp := &meshDNSControlPlane{state: state}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/state"):
			cp.mu.Lock()
			cp.statePulls++
			cp.mu.Unlock()
			_, _ = w.Write(cp.state)
			return
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			cp.mu.Lock()
			cp.heartbeats++
			cp.mu.Unlock()
		}
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)
	return cp, srv.URL
}

// waitForSteadyState blocks until the daemon has sent a heartbeat and pulled
// its state twice. Pulls run one cycle at a time, so the second pull also
// shows that every dispatch handler of the first one has returned.
func (cp *meshDNSControlPlane) waitForSteadyState(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		cp.mu.Lock()
		pulls, heartbeats := cp.statePulls, cp.heartbeats
		cp.mu.Unlock()
		if pulls >= 2 && heartbeats >= 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the daemon did not reach steady state: %d state pulls and %d heartbeats within 30s, want at least 2 and 1", pulls, heartbeats)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// meshDNSDaemon is a daemon run a mesh DNS wiring test observes.
type meshDNSDaemon struct {
	cp   *meshDNSControlPlane
	logs *recordingHandler
	// stop cancels the run and waits for the drain. It runs once, whether the
	// test calls it to look at what the drain did or the cleanup does.
	stop func()
}

// startMeshDNSDaemon runs the whole daemon with ctrl as its WireGuard
// controller and dnsBlock appended to its config. The node resumes an identity
// whose mesh IP is meshIP, usually an IPv4 address of the loopback, so the
// resolver binds an address this process may use without creating a device;
// on macOS and Windows it binds 127.0.0.1 whatever meshIP is
// (meshDNSListensOnLoopback). Pulls and heartbeats run every second, and the MTU is pinned so WireGuard setup sends
// no STUN probe. The caller installs the registrar, or leaves TestMain's nil.
func startMeshDNSDaemon(t *testing.T, meshIP string, ctrl wireguard.WGController, dnsBlock string) *meshDNSDaemon {
	t.Helper()
	// Outside a cluster no PlexdHook list runs; an ambient
	// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")

	cp, apiBase := newMeshDNSControlPlane(t, meshIP)
	useWGController(t, ctrl)
	logs := useRecordingDaemonLog(t)
	dataDir := writeUpConfig(t, apiBase, upDaemonYAML(t)+
		"reconcile:\n  interval: 1s\n"+
		"heartbeat:\n  interval: 1s\n"+
		"wireguard:\n  interface_name: "+meshDNSTestInterface+"\n  mtu: 1420\n"+
		dnsBlock)
	// The file decides what the mesh DNS step does; an ambient
	// PLEXD_DNS_ENABLED must not.
	t.Setenv("PLEXD_DNS_ENABLED", "")
	seedIdentityWithMeshIP(t, dataDir, upResumedNodeID, upResumedNSK, meshIP)

	var once sync.Once
	shutdown := startRunUp(t)
	stop := func() { once.Do(shutdown) }
	t.Cleanup(stop)
	return &meshDNSDaemon{cp: cp, logs: logs, stop: stop}
}

// assertNothingListens fails the test when a UDP or a TCP socket holds addr.
// The probe binds exactly what the resolver would have, so a free address
// shows that runUp bound no resolver there.
func assertNothingListens(t *testing.T, addr string) {
	t.Helper()
	udp, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Errorf("bind udp %s: %v, want the address free: a resolver listens there", addr, err)
	} else {
		_ = udp.Close()
	}
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		t.Errorf("bind tcp %s: %v, want the address free: a resolver listens there", addr, err)
	} else {
		_ = tcp.Close()
	}
}

// assertBoundedRevert checks that a Revert named the configured mesh interface
// and came in under a live context that ends within 5 seconds, so a system bus
// that hangs cannot hold up startup or the drain.
func assertBoundedRevert(t *testing.T, call meshDNSCall) {
	t.Helper()
	if call.iface != meshDNSTestInterface {
		t.Errorf("Revert interface = %q, want %q", call.iface, meshDNSTestInterface)
	}
	if call.ctxErr != nil {
		t.Errorf("Revert context error = %v, want a live context", call.ctxErr)
	}
	if call.budget <= 0 || call.budget > 5*time.Second {
		t.Errorf("Revert context deadline in %v, want one within 5s", call.budget)
	}
}

// lookupMeshA asks the resolver at addr for the A records of name over UDP and
// returns the addresses it answered with.
func lookupMeshA(t *testing.T, addr, name string) []netip.Addr {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x6d64, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatalf("build the query: %v", err)
	}
	if err := b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(name + "."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		t.Fatalf("build the query: %v", err)
	}
	query, err := b.Finish()
	if err != nil {
		t.Fatalf("build the query: %v", err)
	}

	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatalf("dial the resolver at %s: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set the query deadline: %v", err)
	}
	if _, err := conn.Write(query); err != nil {
		t.Fatalf("send the query to %s: %v", addr, err)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read the answer from %s: %v", addr, err)
	}

	var p dnsmessage.Parser
	if _, err := p.Start(buf[:n]); err != nil {
		t.Fatalf("parse the answer header: %v", err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatalf("parse the answer's question: %v", err)
	}
	answers, err := p.AllAnswers()
	if err != nil {
		t.Fatalf("parse the answers: %v", err)
	}
	var addrs []netip.Addr
	for _, answer := range answers {
		if a, ok := answer.Body.(*dnsmessage.AResource); ok {
			addrs = append(addrs, netip.AddrFrom4(a.A))
		}
	}
	return addrs
}

// Linux, macOS and Windows have a registrar. Every other build returns nil,
// which keeps the resolver off there (see
// TestRunUp_MeshDNSNilRegistrarStartsNothing). Building any of them opens no
// connection, runs no command and writes no registry key, so this test stays
// off the host's resolver. The types are named as strings because the
// constructors exist in their own builds only.
func TestNewMeshDNSRegistrar(t *testing.T) {
	r := newMeshDNSRegistrar(slog.Default())
	want := map[string]string{
		"linux":   "*meshdns.ResolvedRegistrar",
		"darwin":  "*meshdns.ScutilRegistrar",
		"windows": "*meshdns.NRPTRegistrar",
	}[runtime.GOOS]
	if want == "" {
		if r != nil {
			t.Errorf("newMeshDNSRegistrar() = %T, want nil on %s", r, runtime.GOOS)
		}
		return
	}
	if got := fmt.Sprintf("%T", r); got != want {
		t.Errorf("newMeshDNSRegistrar() = %s, want %s on %s", got, want, runtime.GOOS)
	}
}

// dns.enabled: false is the Node operator's way out, so the run binds nothing
// and registers nothing. It still reverts the mesh interface once, under a
// bounded context, because a registration a killed run left behind would keep
// sending the mesh zones to a port nothing listens on.
func TestRunUp_MeshDNSDisabledRevertsAndBindsNothing(t *testing.T) {
	_, meshIP := loopbackInterface(t)
	port := freePort(t)
	reg := newRecordingMeshDNSRegistrar(&callLog{})
	useMeshDNSRegistrar(t, reg)
	d := startMeshDNSDaemon(t, meshIP, &statsWGController{},
		fmt.Sprintf("dns:\n  enabled: false\n  listen_port: %d\n", port))

	d.cp.waitForSteadyState(t)
	assertNothingListens(t, net.JoinHostPort(meshIP, strconv.Itoa(port)))
	d.stop()

	const msg = "mesh dns disabled by dns.enabled"
	if n := d.logs.count(slog.LevelInfo, msg); n != 1 {
		t.Errorf("info %q = %d, want 1", msg, n)
	}
	if n := d.logs.count(slog.LevelInfo, "mesh dns listening"); n != 0 {
		t.Errorf("info %q = %d, want 0 for a disabled resolver", "mesh dns listening", n)
	}
	if applies := reg.callsOf("Apply"); len(applies) != 0 {
		t.Errorf("Apply calls = %d, want 0 for a disabled resolver", len(applies))
	}
	reverts := reg.callsOf("Revert")
	if len(reverts) != 1 {
		t.Fatalf("Revert calls = %d, want 1 over the whole run", len(reverts))
	}
	assertBoundedRevert(t, reverts[0])
}

// The resolver starts only once WireGuard is up: on Linux it listens on the
// mesh IP, which exists only then, and every platform needs the mesh for the
// names to mean anything. So a run whose WireGuard setup fails starts no
// resolver and registers nothing. It says why and still reaches steady state: the node keeps its
// control plane loops without the mesh names. It reverts the mesh interface
// once at startup, under a bounded context: a killed run leaves plexd0 behind
// with its registration, and that device is what fails this run's setup, so
// without the revert the host would send the mesh zones to a port nothing
// listens on for the whole run.
func TestRunUp_MeshDNSWithoutWireGuard(t *testing.T) {
	_, meshIP := loopbackInterface(t)
	port := freePort(t)
	reg := newRecordingMeshDNSRegistrar(&callLog{})
	useMeshDNSRegistrar(t, reg)
	d := startMeshDNSDaemon(t, meshIP, setupRefusingWGController{},
		fmt.Sprintf("dns:\n  listen_port: %d\n", port))

	d.cp.waitForSteadyState(t)
	assertNothingListens(t, net.JoinHostPort(meshIP, strconv.Itoa(port)))
	if n := len(reg.callsOf("Revert")); n != 1 {
		t.Errorf("Revert calls before the drain = %d, want 1: the start itself must revert", n)
	}
	d.stop()

	const msg = "wireguard unavailable, mesh dns not started"
	if n := d.logs.count(slog.LevelWarn, msg); n != 1 {
		t.Errorf("warnings %q = %d, want 1", msg, n)
	}
	if applies := reg.callsOf("Apply"); len(applies) != 0 {
		t.Errorf("Apply calls = %d, want 0 without WireGuard", len(applies))
	}
	reverts := reg.callsOf("Revert")
	if len(reverts) != 1 {
		t.Fatalf("Revert calls = %d, want 1 over the whole run", len(reverts))
	}
	assertBoundedRevert(t, reverts[0])
}

// A mesh IP that does not parse starts no resolver, even with WireGuard up, so
// the run registers nothing: on Linux it is the address to bind, and every
// platform checks it before the resolver starts. Like
// every start that runs no resolver, it reverts the mesh interface once at
// startup, so a registration an earlier run left behind does not keep sending
// the mesh zones to a port nothing listens on.
func TestRunUp_MeshDNSUnparsableMeshIPReverts(t *testing.T) {
	const meshIP = "not-an-ip"
	reg := newRecordingMeshDNSRegistrar(&callLog{})
	useMeshDNSRegistrar(t, reg)
	d := startMeshDNSDaemon(t, meshIP, &statsWGController{},
		fmt.Sprintf("dns:\n  listen_port: %d\n", freePort(t)))

	d.cp.waitForSteadyState(t)
	if n := len(reg.callsOf("Revert")); n != 1 {
		t.Errorf("Revert calls before the drain = %d, want 1: the start itself must revert", n)
	}
	d.stop()

	// WireGuard came up, so the run reached the mesh IP check and not the
	// branch for a missing interface.
	if n := d.logs.count(slog.LevelWarn, "wireguard unavailable, mesh dns not started"); n != 0 {
		t.Errorf("warnings %q = %d, want 0: WireGuard setup must succeed here", "wireguard unavailable, mesh dns not started", n)
	}
	const msg = "mesh dns not started, the mesh ip does not parse"
	if n := d.logs.count(slog.LevelWarn, msg); n != 1 {
		t.Fatalf("warnings %q = %d, want 1", msg, n)
	}
	if got := d.logs.attrsOf(slog.LevelWarn, msg)["mesh_ip"]; got != meshIP {
		t.Errorf("warning mesh_ip = %q, want %q", got, meshIP)
	}
	if n := d.logs.count(slog.LevelInfo, "mesh dns listening"); n != 0 {
		t.Errorf("info %q = %d, want 0 for a resolver without an address", "mesh dns listening", n)
	}
	if applies := reg.callsOf("Apply"); len(applies) != 0 {
		t.Errorf("Apply calls = %d, want 0 for a resolver without an address", len(applies))
	}
	reverts := reg.callsOf("Revert")
	if len(reverts) != 1 {
		t.Fatalf("Revert calls = %d, want 1 over the whole run", len(reverts))
	}
	assertBoundedRevert(t, reverts[0])
}

// A build other than Linux, macOS and Windows has no registrar and hands
// runUp a nil one, as TestMain does here. That skips the whole subsystem
// without a word: no listener, no dispatch handler and no log line about
// mesh DNS, even with WireGuard up and a dns block in every pull.
func TestRunUp_MeshDNSNilRegistrarStartsNothing(t *testing.T) {
	if r := meshDNSRegistrar(slog.Default()); r != nil {
		t.Fatalf("meshDNSRegistrar() = %T, want the nil TestMain installs", r)
	}
	_, meshIP := loopbackInterface(t)
	port := freePort(t)
	d := startMeshDNSDaemon(t, meshIP, &statsWGController{},
		fmt.Sprintf("dns:\n  listen_port: %d\n", port))

	d.cp.waitForSteadyState(t)
	assertNothingListens(t, net.JoinHostPort(meshIP, strconv.Itoa(port)))
	d.stop()

	if msgs := d.logs.messagesContaining("mesh dns"); len(msgs) != 0 {
		t.Errorf("log lines about mesh dns = %q, want none with a nil registrar", msgs)
	}
}

// A port another program holds must not cost the node its startup. The run
// names the address it could not bind and how to fix it, reverts what an
// earlier run may have registered, and goes on without the resolver. No pull
// registers a server then, because nothing would answer it.
func TestRunUp_MeshDNSListenPortOccupied(t *testing.T) {
	_, meshIP := loopbackInterface(t)
	holder, err := net.ListenPacket("udp", net.JoinHostPort(meshIP, "0"))
	if err != nil {
		t.Fatalf("occupy a udp port on %s: %v", meshIP, err)
	}
	defer func() { _ = holder.Close() }()
	port := holder.LocalAddr().(*net.UDPAddr).Port
	listen := net.JoinHostPort(meshIP, strconv.Itoa(port))

	reg := newRecordingMeshDNSRegistrar(&callLog{})
	useMeshDNSRegistrar(t, reg)
	d := startMeshDNSDaemon(t, meshIP, &statsWGController{},
		fmt.Sprintf("dns:\n  listen_port: %d\n", port))

	d.cp.waitForSteadyState(t)
	d.stop()

	const msg = "mesh dns listener cannot bind, mesh names are not answered"
	if n := d.logs.count(slog.LevelWarn, msg); n != 1 {
		t.Fatalf("warnings %q = %d, want 1", msg, n)
	}
	attrs := d.logs.attrsOf(slog.LevelWarn, msg)
	if attrs["listen"] != listen {
		t.Errorf("warning listen = %q, want %q", attrs["listen"], listen)
	}
	if attrs["hint"] != meshDNSBindHint {
		t.Errorf("warning hint = %q, want %q", attrs["hint"], meshDNSBindHint)
	}
	if !strings.Contains(attrs["error"], listen) {
		t.Errorf("warning error = %q, want it to name %s", attrs["error"], listen)
	}
	if n := d.logs.count(slog.LevelInfo, "mesh dns listening"); n != 0 {
		t.Errorf("info %q = %d, want 0 for a resolver that could not bind", "mesh dns listening", n)
	}
	if applies := reg.callsOf("Apply"); len(applies) != 0 {
		t.Errorf("Apply calls = %d, want 0: no pull may register a resolver that does not listen", len(applies))
	}
	reverts := reg.callsOf("Revert")
	if len(reverts) != 1 {
		t.Fatalf("Revert calls = %d, want 1 over the whole run", len(reverts))
	}
	assertBoundedRevert(t, reverts[0])
}

// A run that registered reverts the registration first in the drain, under a
// context of its own, because the run's context is done by then. The resolver
// stops answering the moment that context ends, so the revert comes before the
// other subsystems stop (the mesh server's shutdown line stands for them), and
// with that before WireGuard deletes the mesh interface. Before the drain, the
// resolver answers the node's own name from the pull's dns block on the
// address it logged.
func TestRunUp_MeshDNSRevertsBeforeWireGuardTeardown(t *testing.T) {
	_, meshIP := loopbackInterface(t)
	port := freePort(t)
	listen := net.JoinHostPort(meshIP, strconv.Itoa(port))
	order := &callLog{}
	reg := newRecordingMeshDNSRegistrar(order)
	useMeshDNSRegistrar(t, reg)
	// The Linux start: the interface WireGuard just created holds nothing, so
	// the run reverts in the drain only.
	useMeshDNSRevertAtStart(t, false)
	d := startMeshDNSDaemon(t, meshIP, &teardownRecordingWGController{order: order},
		fmt.Sprintf("dns:\n  listen_port: %d\n", port))
	const drainStart, meshServerStopped = "shutting down", "mesh server shutdown complete"
	d.logs.mirrorTo(order, drainStart, meshServerStopped)

	d.cp.waitForSteadyState(t)
	if got := d.logs.attrsOf(slog.LevelInfo, "mesh dns listening")["listen"]; got != listen {
		t.Errorf("info %q listen = %q, want %q", "mesh dns listening", got, listen)
	}
	if got := lookupMeshA(t, listen, meshDNSHost); len(got) != 1 || got[0].String() != meshIP {
		t.Errorf("A %s at %s = %v, want [%s]", meshDNSHost, listen, got, meshIP)
	}
	d.stop()

	want := []string{"Apply", drainStart, "Revert", meshServerStopped, "DeleteInterface"}
	if got := order.snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls = %q, want %q: the drain must revert the registration first, before the other subsystems stop and WireGuard deletes the interface", got, want)
	}
	apply := reg.callsOf("Apply")[0]
	if apply.reg.Interface != meshDNSTestInterface {
		t.Errorf("Apply interface = %q, want %q", apply.reg.Interface, meshDNSTestInterface)
	}
	if got := apply.reg.Server.String(); got != listen {
		t.Errorf("Apply server = %q, want %q", got, listen)
	}
	if apply.reg.SearchDomain != meshDNSZone {
		t.Errorf("Apply search domain = %q, want %q", apply.reg.SearchDomain, meshDNSZone)
	}
	assertBoundedRevert(t, reg.callsOf("Revert")[0])
}

// Where the registration outlives a killed run, as configd's keys do on
// macOS, a start whose resolver listens reverts once before its first pull,
// so a killed run's catch-all entry cannot hold the control plane's own name
// while this run's resolver still refuses every name. The first Apply comes
// with the first pull, so the order of the two calls shows it.
func TestRunUp_MeshDNSRevertsLeftoversAtStart(t *testing.T) {
	_, meshIP := loopbackInterface(t)
	port := freePort(t)
	listen := net.JoinHostPort(meshIP, strconv.Itoa(port))
	order := &callLog{}
	reg := newRecordingMeshDNSRegistrar(order)
	useMeshDNSRegistrar(t, reg)
	useMeshDNSRevertAtStart(t, true)
	d := startMeshDNSDaemon(t, meshIP, &teardownRecordingWGController{order: order},
		fmt.Sprintf("dns:\n  listen_port: %d\n", port))
	const drainStart, meshServerStopped = "shutting down", "mesh server shutdown complete"
	d.logs.mirrorTo(order, drainStart, meshServerStopped)

	d.cp.waitForSteadyState(t)
	if got := lookupMeshA(t, listen, meshDNSHost); len(got) != 1 || got[0].String() != meshIP {
		t.Errorf("A %s at %s = %v, want [%s]", meshDNSHost, listen, got, meshIP)
	}
	d.stop()

	want := []string{"Revert", "Apply", drainStart, "Revert", meshServerStopped, "DeleteInterface"}
	if got := order.snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls = %q, want %q: the start must revert before the first pull applies", got, want)
	}
	reverts := reg.callsOf("Revert")
	assertBoundedRevert(t, reverts[0])
	assertBoundedRevert(t, reverts[1])
	if n := d.logs.count(slog.LevelWarn, "mesh dns revert failed"); n != 0 {
		t.Errorf("%d lines say %q, want none", n, "mesh dns revert failed")
	}
}

// plexd up hands the resolver the address the platform's resolver reaches:
// 127.0.0.1 where meshDNSListensOnLoopback holds, the mesh IP elsewhere. A
// mesh IP that no interface carries tells the two apart. On macOS and Windows
// the resolver listens on loopback, answers there and registers that address;
// elsewhere its bind on the mesh IP fails and names that address.
func TestRunUp_MeshDNSListenAddress(t *testing.T) {
	const meshIP = "192.0.2.1"
	port := freePort(t)
	reg := newRecordingMeshDNSRegistrar(&callLog{})
	useMeshDNSRegistrar(t, reg)
	d := startMeshDNSDaemon(t, meshIP, &statsWGController{},
		fmt.Sprintf("dns:\n  listen_port: %d\n", port))
	d.cp.waitForSteadyState(t)

	if !meshDNSListensOnLoopback {
		want := net.JoinHostPort(meshIP, strconv.Itoa(port))
		if got := d.logs.attrsOf(slog.LevelWarn, "mesh dns listener cannot bind, mesh names are not answered")["listen"]; got != want {
			t.Errorf("warn %q listen = %q, want %q", "mesh dns listener cannot bind, mesh names are not answered", got, want)
		}
		return
	}
	listen := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	if got := d.logs.attrsOf(slog.LevelInfo, "mesh dns listening")["listen"]; got != listen {
		t.Errorf("info %q listen = %q, want %q", "mesh dns listening", got, listen)
	}
	if got := lookupMeshA(t, listen, meshDNSHost); len(got) != 1 || got[0].String() != meshIP {
		t.Errorf("A %s at %s = %v, want [%s]", meshDNSHost, listen, got, meshIP)
	}
	d.stop()
	applies := reg.callsOf("Apply")
	if len(applies) == 0 {
		t.Fatal("no Apply call, want the first pull to register")
	}
	if got := applies[0].reg.Server.String(); got != listen {
		t.Errorf("Apply server = %q, want %q", got, listen)
	}
}

const (
	// readdressTestInterface is the mesh name the re-addressing tests
	// configure. Their controller creates nothing under it.
	readdressTestInterface = "plexdtest1"
	// readdressExecutionID is the system.info execution the moving pull
	// dispatches.
	readdressExecutionID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1"
)

// readdressControlPlane answers the first state pull with the address
// seedIdentity writes and every later one with movedMeshIP, the way a control
// plane that moved the node does. While the system.info execution has no
// terminal callback, a later pull also dispatches it. The control plane
// accepts every execution callback and keeps the terminal one. Every other
// route answers an empty JSON object.
type readdressControlPlane struct {
	first, moving, moved []byte

	mu         sync.Mutex
	statePulls int
	terminal   *api.ExecutionCallbackRequest
}

func newReaddressControlPlane(t *testing.T) (*readdressControlPlane, string) {
	t.Helper()
	encode := func(snap api.NodeStateSnapshot) []byte {
		t.Helper()
		body, err := json.Marshal(snap)
		if err != nil {
			t.Fatalf("encode the state pull: %v", err)
		}
		return body
	}
	now := time.Now().UTC()
	cp := &readdressControlPlane{
		first: encode(api.NodeStateSnapshot{MeshIP: startMeshIP}),
		moving: encode(api.NodeStateSnapshot{MeshIP: movedMeshIP, Executions: []api.NodeStateExecution{{
			ExecutionID: readdressExecutionID,
			Action:      "system.info",
			Type:        api.ActionKindBuiltin,
			Status:      api.ExecutionStatusPending,
			RequestedAt: now,
			ExpiresAt:   now.Add(10 * time.Minute),
		}}}),
		moved: encode(api.NodeStateSnapshot{MeshIP: movedMeshIP}),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/state"):
			cp.mu.Lock()
			cp.statePulls++
			body := cp.moved
			switch {
			case cp.statePulls == 1:
				body = cp.first
			case cp.terminal == nil:
				body = cp.moving
			}
			cp.mu.Unlock()
			_, _ = w.Write(body)
			return
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/executions/"+readdressExecutionID):
			var cb api.ExecutionCallbackRequest
			if err := json.NewDecoder(r.Body).Decode(&cb); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if cb.Status == api.ExecutionStatusSucceeded || cb.Status == api.ExecutionStatusFailed {
				cp.mu.Lock()
				cp.terminal = &cb
				cp.mu.Unlock()
			}
			_ = json.NewEncoder(w).Encode(api.ExecutionCallbackResponse{Status: cb.Status})
			return
		}
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)
	return cp, srv.URL
}

// waitForTerminal blocks until the system.info execution's terminal callback
// arrives and returns it.
func (cp *readdressControlPlane) waitForTerminal(t *testing.T) api.ExecutionCallbackRequest {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		cp.mu.Lock()
		terminal, pulls := cp.terminal, cp.statePulls
		cp.mu.Unlock()
		if terminal != nil {
			return *terminal
		}
		if time.Now().After(deadline) {
			t.Fatalf("no terminal callback of system.info within 30s, after %d state pulls", pulls)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A pull that carries another mesh_ip moves a running node: the WireGuard
// controller replaces the interface's address, identity.json keeps the new
// one for the next start, and the system.info action, which the same pull
// dispatches after the mesh address handler ran, reports it.
func TestRunUp_ReaddressesFromTheStatePull(t *testing.T) {
	// Outside a cluster no PlexdHook list runs; an ambient
	// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")

	cp, apiBase := newReaddressControlPlane(t)
	ctrl := &statsWGController{}
	useWGController(t, ctrl)
	logs := useRecordingDaemonLog(t)
	dataDir := writeUpConfig(t, apiBase, upDaemonYAML(t)+
		"reconcile:\n  interval: 1s\n"+
		"heartbeat:\n  interval: 1s\n"+
		"wireguard:\n  interface_name: "+readdressTestInterface+"\n  mtu: 1420\n")
	seedIdentity(t, dataDir, upResumedNodeID, upResumedNSK)

	shutdown := startRunUp(t)
	defer shutdown()

	terminal := cp.waitForTerminal(t)

	want := []addressReplacement{{name: readdressTestInterface, oldAddress: startMeshIP + "/10", newAddress: movedMeshIP + "/10"}}
	if got := ctrl.replacements(); !reflect.DeepEqual(got, want) {
		t.Errorf("ReplaceAddress calls = %+v, want %+v", got, want)
	}
	id, err := registration.LoadIdentity(dataDir)
	if err != nil {
		t.Fatalf("LoadIdentity: %v", err)
	}
	if id.MeshIP != movedMeshIP {
		t.Errorf("identity.json mesh_ip = %q, want %q", id.MeshIP, movedMeshIP)
	}
	attrs := logs.attrsOf(slog.LevelInfo, "mesh address changed from state pull")
	if attrs == nil || attrs["previous_mesh_ip"] != startMeshIP || attrs["mesh_ip"] != movedMeshIP {
		t.Errorf("Info %q attrs = %v, want previous_mesh_ip %s and mesh_ip %s", "mesh address changed from state pull", attrs, startMeshIP, movedMeshIP)
	}

	if terminal.Status != api.ExecutionStatusSucceeded || terminal.Output == nil {
		t.Fatalf("system.info terminal callback = %+v, want succeeded with its output", terminal)
	}
	raw, err := base64.StdEncoding.DecodeString(terminal.Output.Inline)
	if err != nil {
		t.Fatalf("decode the inline output: %v", err)
	}
	var info struct {
		MeshIP string `json:"mesh_ip"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatalf("system.info output is not JSON: %v (%s)", err, raw)
	}
	if info.MeshIP != movedMeshIP {
		t.Errorf("system.info mesh_ip = %q, want %q", info.MeshIP, movedMeshIP)
	}
}

// heartbeatCapture is a control plane that keeps the body of every heartbeat
// and answers every route with an empty JSON object.
type heartbeatCapture struct {
	mu     sync.Mutex
	bodies [][]byte
}

func newHeartbeatCapture(t *testing.T) (*heartbeatCapture, string) {
	t.Helper()
	return newHeartbeatCaptureServing(t, "")
}

// newHeartbeatCaptureServing is newHeartbeatCapture answering every state
// pull with state, a node state in JSON, unless state is empty.
func newHeartbeatCaptureServing(t *testing.T, state string) (*heartbeatCapture, string) {
	t.Helper()
	cp := &heartbeatCapture{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/heartbeat") {
			raw, _ := io.ReadAll(r.Body)
			cp.mu.Lock()
			cp.bodies = append(cp.bodies, raw)
			cp.mu.Unlock()
		}
		if state != "" && r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/state") {
			_, _ = w.Write([]byte(state))
			return
		}
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)
	return cp, srv.URL
}

// firstHeartbeat blocks until a heartbeat arrives and returns its body.
func (cp *heartbeatCapture) firstHeartbeat(t *testing.T) []byte {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		cp.mu.Lock()
		var first []byte
		if len(cp.bodies) > 0 {
			first = cp.bodies[0]
		}
		cp.mu.Unlock()
		if first != nil {
			return first
		}
		if time.Now().After(deadline) {
			t.Fatal("the daemon sent no heartbeat within 30s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// heartbeatMatching blocks until a heartbeat at index from or later arrives
// whose request match accepts, and returns its index. It fails the test,
// naming what it waited for, when none does within d.
func (cp *heartbeatCapture) heartbeatMatching(t *testing.T, from int, d time.Duration, what string, match func(api.HeartbeatRequest) bool) int {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		cp.mu.Lock()
		bodies := slices.Clone(cp.bodies)
		cp.mu.Unlock()
		for i := from; i < len(bodies); i++ {
			var hb api.HeartbeatRequest
			if err := json.Unmarshal(bodies[i], &hb); err != nil {
				t.Fatalf("decoding heartbeat %d: %v (body: %s)", i, err, bodies[i])
			}
			if match(hb) {
				return i
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no heartbeat from index %d on was %s within %s; %d arrived in all", from, what, d, len(bodies))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

const (
	// areaForwardingOffMsg is the Info line of a Linux node whose
	// wireguard.area_forwarding is false.
	areaForwardingOffMsg = "area forwarding disabled by wireguard.area_forwarding"
	// areaForwardingUnavailableMsg is the Info line of a Linux node whose
	// first check of the forwarding switch does not declare area_forwarding.
	areaForwardingUnavailableMsg = "area forwarding unavailable, the forwarding switch of the mesh interface cannot be written"
	// areaForwardingDeclaredMsg is the Info line of a check that declares
	// area_forwarding, first or after one that did not.
	areaForwardingDeclaredMsg = "area forwarding declared"
	// areaForwardingWithdrawnMsg is the Warn line of a check that does not
	// declare area_forwarding after one that did.
	areaForwardingWithdrawnMsg = "area forwarding withdrawn, the forwarding switch of the mesh interface cannot be written"
)

// The heartbeat declares, in this order, mesh_readdress when the node can
// follow a move (WireGuard came up on a controller that replaces an address,
// and the interface carries the Domain mesh CIDR), area_routes when WireGuard
// came up with a peer router, and area_forwarding when area_routes is
// declared, wireguard.area_forwarding is not false, the platform has a
// forwarding switch and the switch of the mesh interface can be written or
// already reads a value other than 0. The node logs "area forwarding
// declared" with the switch it found, or an Info line that says why a node
// with a switch that declares area_routes does not declare area_forwarding,
// and a node without a switch logs nothing. Only a node that may declare
// area_forwarding probes its switch, once at start and once per heartbeat,
// and the opt-out wins over a switch that is on. A node whose WireGuard
// setup failed declares nothing and sends no features key. A node whose
// identity has no domain_mesh_cidr, so that its interface carries the host
// /32, cannot follow a move but routes Areas.
//
// The route controller and the forwarding switch are doubles, so the table
// runs the same on Linux, macOS and Windows.
func TestRunUp_DeclaresMeshReaddress(t *testing.T) {
	errUnwritable := errors.New("bridge: transit forwarding: open /proc/sys/net/ipv4/conf/" + readdressTestInterface + "/forwarding: read-only file system")
	const probed = "ProbeTransit " + readdressTestInterface
	tests := []struct {
		name       string
		ctrl       wireguard.WGController
		domainCIDR string
		// routes is the route controller, nil for none; flag is the
		// forwarding switch, nil for a platform without one.
		routes bridge.RouteController
		flag   *recordingTransitFlag
		// wireguardYAML is appended to the wireguard block.
		wireguardYAML string
		// want is the features member, empty for no features key.
		want string
		// wantInfo is the Info line that says why area_forwarding is not
		// declared, empty for neither, and wantInfoError its error.
		wantInfo      string
		wantInfoError string
		// wantSwitch is the switch key of the one "area forwarding
		// declared" line, empty for no such line.
		wantSwitch string
		// wantProbe is whether the switch of the mesh interface was probed.
		wantProbe bool
	}{
		{
			name:       "a node that can do all three",
			ctrl:       &statsWGController{},
			domainCIDR: "100.64.0.0/10",
			routes:     fakeBridgeKernel{},
			flag:       &recordingTransitFlag{},
			want:       `["mesh_readdress","area_routes","area_forwarding"]`,
			wantSwitch: "writable",
			wantProbe:  true,
		},
		{
			// A container on a forwarding host: the switch reads 1 and
			// cannot be written, so plexd declares the feature anyway.
			name:       "a forwarding switch that is on and cannot be written",
			ctrl:       &statsWGController{},
			domainCIDR: "100.64.0.0/10",
			routes:     fakeBridgeKernel{},
			flag:       &recordingTransitFlag{probe: bridge.TransitAlreadyOn},
			want:       `["mesh_readdress","area_routes","area_forwarding"]`,
			wantSwitch: "on",
			wantProbe:  true,
		},
		{
			// The opt-out wins over a switch that is on.
			name:          "wireguard.area_forwarding: false",
			ctrl:          &statsWGController{},
			domainCIDR:    "100.64.0.0/10",
			routes:        fakeBridgeKernel{},
			flag:          &recordingTransitFlag{probe: bridge.TransitAlreadyOn},
			wireguardYAML: "  area_forwarding: false\n",
			want:          `["mesh_readdress","area_routes"]`,
			wantInfo:      areaForwardingOffMsg,
		},
		{
			name:       "a platform without a forwarding switch",
			ctrl:       &statsWGController{},
			domainCIDR: "100.64.0.0/10",
			routes:     fakeBridgeKernel{},
			want:       `["mesh_readdress","area_routes"]`,
		},
		{
			name:          "a forwarding switch that cannot be written",
			ctrl:          &statsWGController{},
			domainCIDR:    "100.64.0.0/10",
			routes:        fakeBridgeKernel{},
			flag:          &recordingTransitFlag{probeErr: errUnwritable},
			want:          `["mesh_readdress","area_routes"]`,
			wantInfo:      areaForwardingUnavailableMsg,
			wantInfoError: errUnwritable.Error(),
			wantProbe:     true,
		},
		{
			// Without area_routes there is nothing to forward for, so the
			// switch is not probed and nothing is logged about it.
			name:       "no peer router",
			ctrl:       &statsWGController{},
			domainCIDR: "100.64.0.0/10",
			flag:       &recordingTransitFlag{},
			want:       `["mesh_readdress"]`,
		},
		{
			name:       "WireGuard setup fails",
			ctrl:       setupRefusingReplacerWGController{},
			domainCIDR: "100.64.0.0/10",
			routes:     fakeBridgeKernel{},
			flag:       &recordingTransitFlag{},
		},
		{
			// The host /32 fallback declared nothing before #220. It routes
			// Areas, because its address routes no other address into the
			// mesh interface, so it now declares area_routes, and with a
			// writable switch area_forwarding.
			name:       "an identity without domain_mesh_cidr",
			ctrl:       &statsWGController{},
			routes:     fakeBridgeKernel{},
			flag:       &recordingTransitFlag{},
			want:       `["area_routes","area_forwarding"]`,
			wantSwitch: "writable",
			wantProbe:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Outside a cluster no PlexdHook list runs; an ambient
			// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
			t.Setenv("KUBERNETES_SERVICE_HOST", "")

			cp, apiBase := newHeartbeatCapture(t)
			useWGController(t, tt.ctrl)
			useRouteController(t, tt.routes)
			// A nil *recordingTransitFlag must reach runUp as an untyped
			// nil, the platform without a switch.
			var flag bridge.TransitFlag
			if tt.flag != nil {
				flag = tt.flag
			}
			useAreaForwardingFlag(t, flag)
			logs := useRecordingDaemonLog(t)
			dataDir := writeUpConfig(t, apiBase, upDaemonYAML(t)+
				"heartbeat:\n  interval: 1s\n"+
				"wireguard:\n  interface_name: "+readdressTestInterface+"\n  mtu: 1420\n"+tt.wireguardYAML)
			err := registration.SaveIdentity(dataDir, &registration.NodeIdentity{
				NodeID:           upResumedNodeID,
				MeshIP:           startMeshIP,
				SigningPublicKey: upTestSigningKey,
				SigningKeyID:     upTestSigningKID,
				DomainMeshCIDR:   tt.domainCIDR,
				PrivateKey:       bytes.Repeat([]byte{0x33}, 32),
				NodeSecretKey:    upResumedNSK,
			})
			if err != nil {
				t.Fatalf("seed identity: %v", err)
			}

			shutdown := startRunUp(t)
			defer shutdown()

			body := cp.firstHeartbeat(t)
			var keys map[string]json.RawMessage
			if err := json.Unmarshal(body, &keys); err != nil {
				t.Fatalf("decode heartbeat: %v (body: %s)", err, body)
			}
			got, ok := keys["features"]
			switch {
			case tt.want == "" && ok:
				t.Errorf("heartbeat carries features %s, want no features key (body: %s)", got, body)
			case tt.want != "" && string(got) != tt.want:
				t.Errorf("heartbeat features = %s, want %s (body: %s)", got, tt.want, body)
			}

			// The first check runs before the heartbeat starts, so every
			// line is logged, or not, by the time it arrives, and later
			// checks find the same switch and log nothing.
			for _, msg := range []string{areaForwardingOffMsg, areaForwardingUnavailableMsg} {
				want := 0
				if msg == tt.wantInfo {
					want = 1
				}
				if n := logs.count(slog.LevelInfo, msg); n != want {
					t.Errorf("Info %q logged %d times, want %d", msg, n, want)
				}
			}
			if tt.wantInfoError != "" {
				if attrs := logs.attrsOf(slog.LevelInfo, tt.wantInfo); attrs["error"] != tt.wantInfoError {
					t.Errorf("Info %q attrs = %v, want error %q", tt.wantInfo, attrs, tt.wantInfoError)
				}
			}
			wantDeclared := 0
			if tt.wantSwitch != "" {
				wantDeclared = 1
			}
			if n := logs.count(slog.LevelInfo, areaForwardingDeclaredMsg); n != wantDeclared {
				t.Errorf("Info %q logged %d times, want %d", areaForwardingDeclaredMsg, n, wantDeclared)
			}
			if tt.wantSwitch != "" {
				if attrs := logs.attrsOf(slog.LevelInfo, areaForwardingDeclaredMsg); attrs["interface"] != readdressTestInterface || attrs["switch"] != tt.wantSwitch {
					t.Errorf("Info %q attrs = %v, want interface %s and switch %s", areaForwardingDeclaredMsg, attrs, readdressTestInterface, tt.wantSwitch)
				}
			}
			if tt.flag != nil {
				// The pulls carry no area block, so the forwarder makes no
				// call while the daemon runs; only the probes of the start
				// and of each heartbeat can be here.
				got := tt.flag.recorded()
				switch {
				case tt.wantProbe && len(got) == 0:
					t.Errorf("forwarding switch calls = none, want at least one %q", probed)
				case !tt.wantProbe && len(got) != 0:
					t.Errorf("forwarding switch calls = %q, want none", got)
				}
				for _, call := range got {
					if call != probed {
						t.Errorf("forwarding switch calls = %q, want only %q", got, probed)
						break
					}
				}
			}
		})
	}
}

// The area forwarder follows the area block of the pull and the drain: a
// node with a forwarding switch that declared area_forwarding raises the
// switch of the configured mesh interface for a pull that makes it a border
// Node, and the drain puts the switch back. A node whose
// wireguard.area_forwarding is false raises nothing for the same pull, never
// probes the switch, and warns that the control plane asked for a border
// Node it did not declare. The declared node probes the switch at start and
// for each heartbeat, at times of the heartbeat's own, so the calls of the
// forwarder are compared without the probes. The switch is a double, so the
// test runs the same on every platform.
func TestRunUp_AreaForwarderFollowsThePull(t *testing.T) {
	const areaID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1"
	state := `{"area":{"id":"` + areaID + `","border":true,"routes":[]}}`
	tests := []struct {
		name          string
		wireguardYAML string
		// wantRunning are the switch calls other than the probes once the
		// pull was applied, and wantDrained those calls after the drain.
		wantRunning []string
		wantDrained []string
		wantEnabled bool
	}{
		{
			name:        "declared",
			wantRunning: []string{"RaiseTransit " + readdressTestInterface},
			wantDrained: []string{
				"RaiseTransit " + readdressTestInterface,
				"RestoreTransit " + readdressTestInterface,
			},
			wantEnabled: true,
		},
		{
			// A node that applies Areas and is no acting border Node puts
			// the switch back, which changes nothing on a switch it never
			// raised, and drops what passes between its peers. The drain
			// puts it back once more.
			name:          "wireguard.area_forwarding: false",
			wireguardYAML: "  area_forwarding: false\n",
			wantRunning:   []string{"RestoreTransit " + readdressTestInterface},
			wantDrained: []string{
				"RestoreTransit " + readdressTestInterface,
				"RestoreTransit " + readdressTestInterface,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Outside a cluster no PlexdHook list runs; an ambient
			// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
			t.Setenv("KUBERNETES_SERVICE_HOST", "")

			_, apiBase := newHeartbeatCaptureServing(t, state)
			useWGController(t, &statsWGController{})
			useRouteController(t, fakeBridgeKernel{})
			flag := &recordingTransitFlag{}
			useAreaForwardingFlag(t, flag)
			logs := useRecordingDaemonLog(t)
			dataDir := writeUpConfig(t, apiBase, upDaemonYAML(t)+
				"wireguard:\n  interface_name: "+readdressTestInterface+"\n  mtu: 1420\n"+tt.wireguardYAML)
			seedIdentity(t, dataDir, upResumedNodeID, upResumedNSK)

			probe := "ProbeTransit " + readdressTestInterface
			withoutProbes := func(calls []string) []string {
				return slices.DeleteFunc(calls, func(call string) bool { return call == probe })
			}
			shutdown := startRunUp(t)
			waitUntil(t, "the first pull's area block to reach the forwarder", func() bool {
				return len(withoutProbes(flag.recorded())) >= len(tt.wantRunning)
			})
			if got := withoutProbes(flag.recorded()); !reflect.DeepEqual(got, tt.wantRunning) {
				t.Errorf("forwarding switch calls other than %q while running = %q, want %q", probe, got, tt.wantRunning)
			}
			shutdown()

			calls := flag.recorded()
			if got := withoutProbes(slices.Clone(calls)); !reflect.DeepEqual(got, tt.wantDrained) {
				t.Errorf("forwarding switch calls other than %q after the drain = %q, want %q", probe, got, tt.wantDrained)
			}
			if probed := slices.Contains(calls, probe); probed != tt.wantEnabled {
				t.Errorf("forwarding switch calls = %q, probed %t, want %t: only a node that may declare area_forwarding probes", calls, probed, tt.wantEnabled)
			}
			enabled := logs.attrsOf(slog.LevelInfo, "area forwarding enabled")
			switch {
			case tt.wantEnabled && (enabled["interface"] != readdressTestInterface || enabled["area_id"] != areaID):
				t.Errorf("Info %q attrs = %v, want interface %s and area_id %s", "area forwarding enabled", enabled, readdressTestInterface, areaID)
			case !tt.wantEnabled && enabled != nil:
				t.Errorf("Info %q logged with %v, want none", "area forwarding enabled", enabled)
			}
			wantWarn := 0
			if !tt.wantEnabled {
				wantWarn = 1
			}
			if n := logs.count(slog.LevelWarn, "area forwarding requested but not declared"); n != wantWarn {
				t.Errorf("Warn %q logged %d times, want %d", "area forwarding requested but not declared", n, wantWarn)
			}
		})
	}
}

// A node that declares area_forwarding hands its host firewall guard the
// area transit, from the configured mesh interface back into it, before the
// heartbeat starts and again with each heartbeat that declares it, whatever
// border says, and never takes it back: the drain's Close sweeps it. The
// real guard's set ignores a path it holds, so the paths handed over are
// compared without repeats. A switch that is on and cannot be written
// declares the feature as a writable one does. A node that does not declare
// area_forwarding hands over nothing. The guard runs beside the heartbeat
// and closes in the drain. The guard, the route controller and the
// forwarding switch are doubles, so the table runs the same on Linux, macOS
// and Windows.
func TestRunUp_HostFirewallGuardHoldsTheAreaTransit(t *testing.T) {
	errUnwritable := errors.New("bridge: transit forwarding: open /proc/sys/net/ipv4/conf/" + readdressTestInterface + "/forwarding: read-only file system")
	transit := []hostfw.Path{{Kind: api.ForwardingPathAreaTransit, In: readdressTestInterface, Out: readdressTestInterface}}
	tests := []struct {
		name string
		// flag is the forwarding switch, nil for a platform without one.
		flag          *recordingTransitFlag
		wireguardYAML string
		want          []hostfw.Path
	}{
		{name: "a node that declares area_forwarding", flag: &recordingTransitFlag{}, want: transit},
		{name: "a forwarding switch that is on and cannot be written", flag: &recordingTransitFlag{probe: bridge.TransitAlreadyOn}, want: transit},
		{name: "wireguard.area_forwarding: false", flag: &recordingTransitFlag{}, wireguardYAML: "  area_forwarding: false\n"},
		{name: "a forwarding switch that cannot be written", flag: &recordingTransitFlag{probeErr: errUnwritable}},
		{name: "a platform without a forwarding switch"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Outside a cluster no PlexdHook list runs; an ambient
			// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
			t.Setenv("KUBERNETES_SERVICE_HOST", "")

			cp, apiBase := newHeartbeatCapture(t)
			useWGController(t, &statsWGController{})
			useRouteController(t, fakeBridgeKernel{})
			// A nil *recordingTransitFlag must reach runUp as an untyped
			// nil, the platform without a switch.
			var flag bridge.TransitFlag
			if tt.flag != nil {
				flag = tt.flag
			}
			useAreaForwardingFlag(t, flag)
			// The guard's report reaches the heartbeat through blockedOf.
			blocked := []api.ForwardingBlocked{{
				Path: api.ForwardingPathAreaTransit, In: readdressTestInterface, Out: readdressTestInterface,
				Backend: api.ForwardingBackendNftables, Table: "ip filter", Chain: "FORWARD",
				Reason: api.ForwardingBlockedOpeningDisabled,
			}}
			guard := &recordingHostFirewallGuard{blocked: blocked}
			useHostFirewallGuard(t, guard)
			dataDir := writeUpConfig(t, apiBase, upDaemonYAML(t)+
				"heartbeat:\n  interval: 1s\n"+
				"wireguard:\n  interface_name: "+readdressTestInterface+"\n  mtu: 1420\n"+tt.wireguardYAML)
			seedIdentity(t, dataDir, upResumedNodeID, upResumedNSK)

			shutdown := startRunUp(t)
			var once sync.Once
			stop := func() { once.Do(shutdown) }
			defer stop()

			// The features, and with them the area transit, are settled
			// before the heartbeat starts.
			var hb api.HeartbeatRequest
			if err := json.Unmarshal(cp.firstHeartbeat(t), &hb); err != nil {
				t.Fatalf("decoding the first heartbeat: %v", err)
			}
			if !reflect.DeepEqual(hb.ForwardingBlocked, blocked) {
				t.Errorf("the first heartbeat's forwarding_blocked = %+v, want the guard's report %+v", hb.ForwardingBlocked, blocked)
			}
			if added, _ := guard.recordedPaths(); !reflect.DeepEqual(slices.Compact(added), tt.want) {
				t.Errorf("paths added to the guard = %+v, want %+v without repeats", added, tt.want)
			}
			waitUntil(t, "the guard's Run to start", func() bool {
				runs, _, _ := guard.lifecycle()
				return runs == 1
			})
			stop()

			added, removed := guard.recordedPaths()
			if !reflect.DeepEqual(slices.Compact(added), tt.want) {
				t.Errorf("paths added to the guard after the drain = %+v, want %+v without repeats", added, tt.want)
			}
			if removed != nil {
				t.Errorf("paths removed from the guard = %+v, want none: Close sweeps them", removed)
			}
			if runs, returned, closes := guard.lifecycle(); runs != 1 || returned != 1 || closes != 1 {
				t.Errorf("guard Run started %d, returned %d, Close called %d times, want 1, 1, 1", runs, returned, closes)
			}
		})
	}
}

// A node that may declare area_forwarding checks the forwarding switch on
// every heartbeat. A switch that is on and cannot be written, as in a
// container on a forwarding host, declares the feature; once it reads 0 the
// next heartbeat withdraws it with one Warn, and once it is on again the
// next heartbeat declares it again with a second Info. The host firewall
// guard keeps the area transit through the withdrawal, and a node that
// starts on a switch it cannot use gets the path with its first heartbeat
// that declares the feature. The heartbeat runs every second; the guard,
// the route controller and the forwarding switch are doubles, so the test
// runs the same on Linux, macOS and Windows.
func TestRunUp_AreaForwardingFollowsTheSwitch(t *testing.T) {
	errLowered := errors.New("bridge: transit forwarding: open /proc/sys/net/ipv4/conf/" + readdressTestInterface + "/forwarding: read-only file system, and the switch reads 0")
	transit := []hostfw.Path{{Kind: api.ForwardingPathAreaTransit, In: readdressTestInterface, Out: readdressTestInterface}}
	declares := func(hb api.HeartbeatRequest) bool { return slices.Contains(hb.Features, api.FeatureAreaForwarding) }
	withdraws := func(hb api.HeartbeatRequest) bool { return !declares(hb) }
	anyHeartbeat := func(api.HeartbeatRequest) bool { return true }

	// start runs the daemon over flag with a recording guard and log.
	start := func(t *testing.T, flag *recordingTransitFlag) (*heartbeatCapture, *recordingHostFirewallGuard, *recordingHandler) {
		t.Helper()
		// Outside a cluster no PlexdHook list runs; an ambient
		// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
		t.Setenv("KUBERNETES_SERVICE_HOST", "")

		cp, apiBase := newHeartbeatCapture(t)
		useWGController(t, &statsWGController{})
		useRouteController(t, fakeBridgeKernel{})
		useAreaForwardingFlag(t, flag)
		guard := &recordingHostFirewallGuard{}
		useHostFirewallGuard(t, guard)
		logs := useRecordingDaemonLog(t)
		dataDir := writeUpConfig(t, apiBase, upDaemonYAML(t)+
			"heartbeat:\n  interval: 1s\n"+
			"wireguard:\n  interface_name: "+readdressTestInterface+"\n  mtu: 1420\n")
		seedIdentity(t, dataDir, upResumedNodeID, upResumedNSK)
		t.Cleanup(startRunUp(t))
		return cp, guard, logs
	}

	// holdsTransit fails the test unless the guard holds the area transit
	// and never had a path removed.
	holdsTransit := func(t *testing.T, guard *recordingHostFirewallGuard) {
		t.Helper()
		added, removed := guard.recordedPaths()
		if !reflect.DeepEqual(slices.Compact(added), transit) {
			t.Errorf("paths added to the guard = %+v, want %+v without repeats", added, transit)
		}
		if removed != nil {
			t.Errorf("paths removed from the guard = %+v, want none: a withdrawal keeps the area transit", removed)
		}
	}

	t.Run("a switch that is on, lowered and raised again", func(t *testing.T) {
		flag := &recordingTransitFlag{probe: bridge.TransitAlreadyOn}
		cp, guard, logs := start(t, flag)

		i := cp.heartbeatMatching(t, 0, 10*time.Second, "declaring area_forwarding", declares)
		flag.set(0, errLowered)
		i = cp.heartbeatMatching(t, i+1, 10*time.Second, "without area_forwarding once the switch read 0", withdraws)
		i = cp.heartbeatMatching(t, i+1, 10*time.Second, "the first after the withdrawal", anyHeartbeat)
		i = cp.heartbeatMatching(t, i+1, 10*time.Second, "the second after the withdrawal", anyHeartbeat)
		if n := logs.count(slog.LevelWarn, areaForwardingWithdrawnMsg); n != 1 {
			t.Errorf("Warn %q logged %d times over three heartbeats with the switch at 0, want once", areaForwardingWithdrawnMsg, n)
		}
		if attrs := logs.attrsOf(slog.LevelWarn, areaForwardingWithdrawnMsg); attrs["interface"] != readdressTestInterface || attrs["error"] != errLowered.Error() {
			t.Errorf("Warn %q attrs = %v, want interface %s and error %q", areaForwardingWithdrawnMsg, attrs, readdressTestInterface, errLowered)
		}

		flag.set(bridge.TransitAlreadyOn, nil)
		cp.heartbeatMatching(t, i+1, 10*time.Second, "declaring area_forwarding again once the switch read 1", declares)
		if n := logs.count(slog.LevelInfo, areaForwardingDeclaredMsg); n != 2 {
			t.Errorf("Info %q logged %d times, want twice: at start and once declared again", areaForwardingDeclaredMsg, n)
		}
		if n := logs.count(slog.LevelInfo, areaForwardingUnavailableMsg); n != 0 {
			t.Errorf("Info %q logged %d times, want none: the first check declared", areaForwardingUnavailableMsg, n)
		}
		holdsTransit(t, guard)
	})

	t.Run("a switch that reads 0 at start and is raised", func(t *testing.T) {
		flag := &recordingTransitFlag{probeErr: errLowered}
		cp, guard, logs := start(t, flag)

		var first api.HeartbeatRequest
		if err := json.Unmarshal(cp.firstHeartbeat(t), &first); err != nil {
			t.Fatalf("decoding the first heartbeat: %v", err)
		}
		if declares(first) {
			t.Errorf("the first heartbeat declares %q, want no area_forwarding while the switch reads 0", first.Features)
		}
		if added, _ := guard.recordedPaths(); added != nil {
			t.Errorf("paths added to the guard before the switch is on = %+v, want none", added)
		}
		if n := logs.count(slog.LevelInfo, areaForwardingUnavailableMsg); n != 1 {
			t.Errorf("Info %q logged %d times, want once", areaForwardingUnavailableMsg, n)
		}

		flag.set(bridge.TransitAlreadyOn, nil)
		cp.heartbeatMatching(t, 1, 10*time.Second, "declaring area_forwarding once the switch read 1", declares)
		holdsTransit(t, guard)
		if attrs := logs.attrsOf(slog.LevelInfo, areaForwardingDeclaredMsg); attrs["interface"] != readdressTestInterface || attrs["switch"] != "on" {
			t.Errorf("Info %q attrs = %v, want interface %s and switch on", areaForwardingDeclaredMsg, attrs, readdressTestInterface)
		}
		if n := logs.count(slog.LevelWarn, areaForwardingWithdrawnMsg); n != 0 {
			t.Errorf("Warn %q logged %d times, want none: nothing was declared before", areaForwardingWithdrawnMsg, n)
		}
	})
}

// Only Linux builds a host firewall guard; macOS, Windows and every other
// platform build none, so their heartbeat never carries forwarding_blocked.
// The test builds the platform's guard without running or closing it, so it
// reads and writes no firewall.
func TestNewHostFirewallGuard_LinuxOnly(t *testing.T) {
	guard := newHostFirewallGuard(&agent.AgentConfig{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if runtime.GOOS != "linux" {
		if guard != nil {
			t.Errorf("newHostFirewallGuard() = %T on %s, want nil", guard, runtime.GOOS)
		}
		return
	}
	if got := fmt.Sprintf("%T", guard); got != "*hostfw.Guard" {
		t.Fatalf("newHostFirewallGuard() = %s on linux, want *hostfw.Guard", got)
	}
	if got := blockedOf(guard); got != nil {
		t.Errorf("blockedOf(a guard that never checked) = %+v, want nil", got)
	}
}

// policy.open_host_firewall: false makes plexd up log once, at start, that it
// opens nothing in the host firewall. A node that leaves the key out, or sets
// it to true, logs nothing about it.
func TestRunUp_HostFirewallOpeningDisabledIsLogged(t *testing.T) {
	const msg = "host firewall opening disabled by policy.open_host_firewall"
	for _, tt := range []struct {
		name string
		// policyYAML is appended to the policy block.
		policyYAML string
		want       int
	}{
		{"open_host_firewall: false", "  open_host_firewall: false\n", 1},
		{"open_host_firewall: true", "  open_host_firewall: true\n", 0},
		{"open_host_firewall left out", "", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Outside a cluster no PlexdHook list runs; an ambient
			// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
			t.Setenv("KUBERNETES_SERVICE_HOST", "")

			cp, apiBase := newHeartbeatCapture(t)
			useWGController(t, &statsWGController{})
			useHostFirewallGuard(t, &recordingHostFirewallGuard{})
			logs := useRecordingDaemonLog(t)
			const policyBlock = "policy:\n  enabled: false\n"
			daemonYAML := upDaemonYAML(t)
			if !strings.HasPrefix(daemonYAML, policyBlock) {
				t.Fatalf("upDaemonYAML() = %q, want it to start with %q", daemonYAML, policyBlock)
			}
			daemonYAML = policyBlock + tt.policyYAML + strings.TrimPrefix(daemonYAML, policyBlock)
			dataDir := writeUpConfig(t, apiBase, daemonYAML+
				"wireguard:\n  interface_name: "+readdressTestInterface+"\n  mtu: 1420\n")
			seedIdentity(t, dataDir, upResumedNodeID, upResumedNSK)

			shutdown := startRunUp(t)
			defer shutdown()

			// The line is logged before the heartbeat starts.
			cp.firstHeartbeat(t)
			if n := logs.count(slog.LevelInfo, msg); n != tt.want {
				t.Errorf("Info %q logged %d times, want %d", msg, n, tt.want)
			}
		})
	}
}

// A tailscale provider advertises the Domain mesh CIDR the WireGuard manager
// set up, masked; an invalid prefix and the single-address fallback give none.
func TestUserAccessMeshCIDR(t *testing.T) {
	for _, tc := range []struct {
		name   string
		prefix netip.Prefix
		want   string
	}{
		{"the Domain mesh prefix", netip.MustParsePrefix("10.99.0.0/24"), "10.99.0.0/24"},
		{"a prefix around the mesh IP", netip.MustParsePrefix("10.99.0.5/16"), "10.99.0.0/16"},
		{"the zero prefix before Setup", netip.Prefix{}, ""},
		{"the /32 fallback without a domain_mesh_cidr", netip.MustParsePrefix("10.99.0.5/32"), ""},
		{"an IPv6 /128", netip.MustParsePrefix("fd00::5/128"), ""},
		{"an IPv6 prefix", netip.MustParsePrefix("fd00::5/64"), "fd00::/64"},
	} {
		if got := userAccessMeshCIDR(tc.prefix); got != tc.want {
			t.Errorf("%s: userAccessMeshCIDR(%v) = %q, want %q", tc.name, tc.prefix, got, tc.want)
		}
	}
}

// macOS and Windows listen on loopback: a Mac cannot reach its own utun mesh
// IP, and on Windows no plexd packet filter can match a query to 127.0.0.1.
// Every other platform listens on the mesh IP.
func TestMeshDNSListenIP(t *testing.T) {
	meshIP := netip.MustParseAddr("10.99.0.1")
	if got := meshDNSListenIP(meshIP, false); got != meshIP {
		t.Errorf("meshDNSListenIP(%v, false) = %v, want the mesh IP", meshIP, got)
	}
	if got := meshDNSListenIP(meshIP, true); got != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("meshDNSListenIP(%v, true) = %v, want 127.0.0.1", meshIP, got)
	}
	if want := runtime.GOOS == "darwin" || runtime.GOOS == "windows"; meshDNSListensOnLoopback != want {
		t.Errorf("meshDNSListensOnLoopback = %t on %s, want %t", meshDNSListensOnLoopback, runtime.GOOS, want)
	}
}

// macOS and Windows keep a killed run's registration past its interface, so
// only a start whose resolver listens on one of them reverts first.
func TestMeshDNSRevertAtStart_PerPlatform(t *testing.T) {
	want := runtime.GOOS == "darwin" || runtime.GOOS == "windows"
	if meshDNSLeftoversOutliveTheRun != want {
		t.Errorf("meshDNSLeftoversOutliveTheRun = %t on %s, want %t", meshDNSLeftoversOutliveTheRun, runtime.GOOS, want)
	}
	if meshDNSRevertAtStart != want {
		t.Errorf("meshDNSRevertAtStart = %t on %s, want %t", meshDNSRevertAtStart, runtime.GOOS, want)
	}
}

// macOS alone has one forwarding knob for the whole host, so only there do
// the user access and site-to-site managers give back the forwarding pairs
// they claim.
func TestForwardingKnobIsShared_PerPlatform(t *testing.T) {
	if want := runtime.GOOS == "darwin"; forwardingKnobIsShared != want {
		t.Errorf("forwardingKnobIsShared = %t on %s, want %t", forwardingKnobIsShared, runtime.GOOS, want)
	}
}

// Only Linux forwards as a border Node of an Area: its route controller is
// the forwarding switch, and every other platform's yields none. No route
// controller yields none anywhere.
func TestNewAreaForwardingFlag_PerPlatform(t *testing.T) {
	routes := newRouteController(discardLogger(), nil)
	got := newAreaForwardingFlag(routes)
	if runtime.GOOS == "linux" {
		if got == nil || any(got) != any(routes) {
			t.Errorf("newAreaForwardingFlag(%T) = %#v on linux, want the route controller itself", routes, got)
		}
	} else if got != nil {
		t.Errorf("newAreaForwardingFlag(%T) = %#v on %s, want nil", routes, got, runtime.GOOS)
	}
	if got := newAreaForwardingFlag(nil); got != nil {
		t.Errorf("newAreaForwardingFlag(nil) = %#v, want nil", got)
	}
}

// The bind failure names the way out. On Windows the port is fixed at 53,
// because the Name Resolution Policy Table sends nowhere else, so the hint
// says to free it or turn the resolver off; every other platform takes any
// port.
func TestMeshDNSBindHint_PerPlatform(t *testing.T) {
	want := "set dns.listen_port to a free port"
	if runtime.GOOS == "windows" {
		want = "free port 53 on 127.0.0.1, the only port the Name Resolution Policy Table sends to, or set dns.enabled: false"
	}
	if meshDNSBindHint != want {
		t.Errorf("meshDNSBindHint = %q on %s, want %q", meshDNSBindHint, runtime.GOOS, want)
	}
}

// serveMeshDNSTestIP is the mesh IP of the managers the serveMeshDNS tests
// build. They never start the manager, so nothing binds it.
var serveMeshDNSTestIP = netip.MustParseAddr("127.0.0.1")

// newStoppedMeshDNSManager returns a manager for meshDNSTestInterface that
// registers with reg and logs to the returned handler. It is never started,
// so its Run fails at once with "meshdns: serve: not listening", as it would
// after a socket failure while the run is live.
func newStoppedMeshDNSManager(reg meshdns.Registrar) (*meshdns.Manager, *recordingHandler, *slog.Logger) {
	logs := newRecordingHandler()
	logger := slog.New(logs)
	return meshdns.NewManager(meshdns.Config{}, meshDNSTestInterface, serveMeshDNSTestIP, reg, logger), logs, logger
}

// meshDNSBlockSnapshot is a state pull whose dns block names the node under
// meshDNSZone, which an open manager registers with an Apply.
func meshDNSBlockSnapshot() *api.NodeStateSnapshot {
	return &api.NodeStateSnapshot{DNS: &api.NodeStateDNS{
		SearchDomain: meshDNSZone,
		Zones:        []string{meshDNSZone},
		Hosts:        []api.NodeStateDNSHost{{NodeID: upResumedNodeID, FQDN: meshDNSHost, MeshIP: serveMeshDNSTestIP.String()}},
		ReverseZones: []string{},
	}}
}

// revertRefusingMeshDNSRegistrar records every call as the recording double
// does and fails every Revert with err.
type revertRefusingMeshDNSRegistrar struct {
	*recordingMeshDNSRegistrar
	err error
}

func (r *revertRefusingMeshDNSRegistrar) Revert(ctx context.Context, iface string) error {
	_ = r.recordingMeshDNSRegistrar.Revert(ctx, iface)
	return r.err
}

// A resolver that stops while the run is live answers no name for the rest of
// it. serveMeshDNS reverts the link at once, under a bounded context of its
// own, and does not leave the registration to the drain: with a catch-all the
// registration would fail every lookup of the host until the run ends. The
// revert closes the manager, so a later pull registers nothing.
func TestServeMeshDNS_RevertsWhenTheResolverStops(t *testing.T) {
	reg := newRecordingMeshDNSRegistrar(&callLog{})
	mgr, logs, logger := newStoppedMeshDNSManager(reg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	serveMeshDNS(ctx, mgr, logger)

	const msg = "mesh dns stopped"
	if n := logs.count(slog.LevelError, msg); n != 1 {
		t.Fatalf("errors %q = %d, want 1", msg, n)
	}
	if got, want := logs.attrsOf(slog.LevelError, msg)["error"], "meshdns: serve: not listening"; got != want {
		t.Errorf("error %q error = %q, want %q", msg, got, want)
	}
	reverts := reg.callsOf("Revert")
	if len(reverts) != 1 {
		t.Fatalf("Revert calls while the run is live = %d, want 1: the link must be reverted when the resolver stops", len(reverts))
	}
	assertBoundedRevert(t, reverts[0])
	if n := logs.count(slog.LevelError, "mesh dns shutdown error"); n != 0 {
		t.Errorf("errors %q = %d, want 0 for a revert that succeeded", "mesh dns shutdown error", n)
	}

	mgr.Handle(ctx, meshDNSBlockSnapshot())
	if applies := reg.callsOf("Apply"); len(applies) != 0 {
		t.Errorf("Apply calls after the resolver stopped = %d, want 0: a pull must not register a resolver that does not answer", len(applies))
	}
}

// A revert that fails is logged as the drain logs its own, and the manager is
// closed all the same, so a later pull registers nothing. The drain's Shutdown
// tries the revert again.
func TestServeMeshDNS_LogsAFailedRevert(t *testing.T) {
	revertErr := errors.New("bus unreachable")
	reg := &revertRefusingMeshDNSRegistrar{recordingMeshDNSRegistrar: newRecordingMeshDNSRegistrar(&callLog{}), err: revertErr}
	mgr, logs, logger := newStoppedMeshDNSManager(reg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	serveMeshDNS(ctx, mgr, logger)

	if n := logs.count(slog.LevelError, "mesh dns stopped"); n != 1 {
		t.Errorf("errors %q = %d, want 1", "mesh dns stopped", n)
	}
	const msg = "mesh dns shutdown error"
	if n := logs.count(slog.LevelError, msg); n != 1 {
		t.Fatalf("errors %q = %d, want 1", msg, n)
	}
	if got := logs.attrsOf(slog.LevelError, msg)["error"]; !strings.Contains(got, revertErr.Error()) {
		t.Errorf("error %q error = %q, want it to carry %q", msg, got, revertErr.Error())
	}
	reverts := reg.callsOf("Revert")
	if len(reverts) != 1 {
		t.Fatalf("Revert calls = %d, want 1", len(reverts))
	}
	assertBoundedRevert(t, reverts[0])

	mgr.Handle(ctx, meshDNSBlockSnapshot())
	if applies := reg.callsOf("Apply"); len(applies) != 0 {
		t.Errorf("Apply calls after the resolver stopped = %d, want 0 even though the revert failed", len(applies))
	}
}

// An error that comes after the run's context ended belongs to the drain,
// which reverts the link itself. serveMeshDNS neither logs it nor reverts, and
// leaves the manager open: the same pull that a stopped resolver ignores is
// registered here.
func TestServeMeshDNS_LeavesAnEndedRunToTheDrain(t *testing.T) {
	reg := newRecordingMeshDNSRegistrar(&callLog{})
	mgr, logs, logger := newStoppedMeshDNSManager(reg)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	serveMeshDNS(ctx, mgr, logger)

	if n := logs.count(slog.LevelError, "mesh dns stopped"); n != 0 {
		t.Errorf("errors %q = %d, want 0 once the run's context ended", "mesh dns stopped", n)
	}
	if reverts := reg.callsOf("Revert"); len(reverts) != 0 {
		t.Errorf("Revert calls = %d, want 0: the drain reverts an ended run", len(reverts))
	}

	mgr.Handle(context.Background(), meshDNSBlockSnapshot())
	if applies := reg.callsOf("Apply"); len(applies) != 1 {
		t.Errorf("Apply calls = %d, want 1: the manager must stay open for the drain", len(applies))
	}
}
