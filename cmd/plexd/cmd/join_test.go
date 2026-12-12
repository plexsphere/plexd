package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/plexsphere/plexd/internal/agent"
	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/proxytest"
	"github.com/plexsphere/plexd/internal/tlstest"
)

func TestJoinCommand_Help(t *testing.T) {
	output := executeHelp(t, "join", "--help")
	if !strings.Contains(output, "join") {
		t.Errorf("help should contain 'join', got: %s", output)
	}
	if !strings.Contains(output, "control plane") {
		t.Errorf("help should mention 'control plane', got: %s", output)
	}
	for _, flag := range []string{"--project-id", "--resource-handle", "--requested-resource-id"} {
		if !strings.Contains(output, flag) {
			t.Errorf("join help should contain global flag %q, got: %s", flag, output)
		}
	}
}

func TestJoinCommand_TokenFileFlag(t *testing.T) {
	f := joinCmd.Flags().Lookup("token-file")
	if f == nil {
		t.Fatal("expected --token-file flag to exist")
	}
	if f.DefValue != "" {
		t.Errorf("expected --token-file default to be empty, got %q", f.DefValue)
	}
	if !strings.Contains(f.Usage, "bootstrap token") {
		t.Errorf("--token-file usage should mention 'bootstrap token', got: %q", f.Usage)
	}
}

// TestJoinCommand_AbsentConfigMissingBaseURL pins that an absent config file is
// no longer the failure: join continues with defaults, and it is the base URL
// missing from the merged config that aborts the command. The explicit empty
// --api keeps the test hermetic against an ambient PLEXD_API, which feeds the
// flag default at package init.
func TestJoinCommand_AbsentConfigMissingBaseURL(t *testing.T) {
	oldCfgFile := cfgFile
	oldAPIURL := apiURL
	t.Cleanup(func() {
		cfgFile = oldCfgFile
		apiURL = oldAPIURL
	})

	_, err := executeCmd(t, "join", "--config", "/nonexistent/path/config.yaml", "--api=")

	rootCmd.SetOut(nil)
	rootCmd.SetErr(nil)

	if err == nil {
		t.Fatal("expected error for a merged config without a base URL")
	}
	want := "plexd join: api: config: BaseURL is required"
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error should contain %q, got: %v", want, err)
	}
}

// TestJoinCommand_CAFileFromEnvMissing pins that plexd join reads
// PLEXD_API_TLS_CA_FILE, which it does not get through loadMergedConfig as
// plexd up does, and that a bundle it cannot read stops the command at client
// creation with the path in the error, before the registration that would
// spend the token. There is no config file, so the variable is the only source
// of the path.
func TestJoinCommand_CAFileFromEnvMissing(t *testing.T) {
	oldCfgFile := cfgFile
	oldAPIURL := apiURL
	t.Cleanup(func() {
		cfgFile = oldCfgFile
		apiURL = oldAPIURL
	})

	caFile := filepath.Join(t.TempDir(), "missing-ca.pem")
	t.Setenv("PLEXD_API_TLS_CA_FILE", caFile)

	_, err := executeCmd(t, "join", "--config", "/nonexistent/path/config.yaml", "--api=https://127.0.0.1:1")

	rootCmd.SetOut(nil)
	rootCmd.SetErr(nil)

	if err == nil {
		t.Fatal("expected error for a CA file that does not exist")
	}
	for _, want := range []string{"plexd join: create client: api: config: tls_ca_file:", caFile} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should contain %q, got: %v", want, err)
		}
	}
}

// TestJoinCommand_ProxyFromEnvIsValidated pins that plexd join reads
// PLEXD_API_PROXY and validates the merged configuration: a plain-HTTP base URL
// cannot be combined with a proxy. The error lacks the "create client" of a
// constructor's error, so the command stopped before it built one.
func TestJoinCommand_ProxyFromEnvIsValidated(t *testing.T) {
	oldCfgFile := cfgFile
	oldAPIURL := apiURL
	t.Cleanup(func() {
		cfgFile = oldCfgFile
		apiURL = oldAPIURL
	})

	t.Setenv("PLEXD_API_PROXY", "http://proxy.example:3128")

	_, err := executeCmd(t, "join", "--config", "/nonexistent/path/config.yaml", "--api=http://cp.example")

	rootCmd.SetOut(nil)
	rootCmd.SetErr(nil)

	const want = "plexd join: api: config: proxy_url needs an https base_url"
	if err == nil || err.Error() != want {
		t.Errorf("error = %v, want %q", err, want)
	}
}

// TestJoinCommand_UplinksNeedAnHTTPSBaseURL pins that plexd join validates
// api.uplinks with the merged configuration: uplinks cannot be combined
// with a plain-HTTP base URL. As with the proxy, the error lacks the
// "create client" of a constructor's error, because the validation runs
// before the client is built.
func TestJoinCommand_UplinksNeedAnHTTPSBaseURL(t *testing.T) {
	oldCfgFile := cfgFile
	oldAPIURL := apiURL
	t.Cleanup(func() {
		cfgFile = oldCfgFile
		apiURL = oldAPIURL
	})

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfg := "api:\n  uplinks:\n    - node_id: 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1\n      addresses: [192.0.2.10]\n      port: 8443\n      fingerprint: KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	_, err := executeCmd(t, "join", "--config", cfgPath, "--api=http://cp.example")

	rootCmd.SetOut(nil)
	rootCmd.SetErr(nil)

	const want = "plexd join: api: config: uplinks need an https base_url"
	if err == nil || err.Error() != want {
		t.Errorf("error = %v, want %q", err, want)
	}
}

// TestJoinCommand_MalformedConfig pins that an unparsable config file stays a
// hard error at command level and names the offending path.
func TestJoinCommand_MalformedConfig(t *testing.T) {
	oldCfgFile := cfgFile
	oldAPIURL := apiURL
	t.Cleanup(func() {
		cfgFile = oldCfgFile
		apiURL = oldAPIURL
	})

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("{{invalid yaml"), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	_, err := executeCmd(t, "join", "--config", cfgPath, "--api=")

	rootCmd.SetOut(nil)
	rootCmd.SetErr(nil)

	if err == nil {
		t.Fatal("expected error for a malformed config")
	}
	for _, want := range []string{"plexd join:", "agent: config: parse", cfgPath} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should contain %q, got: %v", want, err)
		}
	}
}

func TestJoinCommand_IsRegistered(t *testing.T) {
	found := false
	for _, cmd := range rootCmd.Commands() {
		if cmd.Use == "join" {
			found = true
			break
		}
	}
	if !found {
		t.Error("join should be registered as a subcommand of root")
	}
}

func TestJoinCommand_LongDescription(t *testing.T) {
	if joinCmd.Long == "" {
		t.Error("join command should have a long description")
	}
	if !strings.Contains(joinCmd.Long, "agent daemon") {
		t.Errorf("long description should mention 'agent daemon', got: %s", joinCmd.Long)
	}
}

// joinDiscoveredNodeID is the uplink Node the fake discoverer of
// TestJoinCommand_JoinsThroughADiscoveredUplink finds.
const joinDiscoveredNodeID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d3"

// recordingDiscoverer is an api.Discoverer that returns its routes and
// records the controlPlane argument of every call.
type recordingDiscoverer struct {
	routes []api.UplinkRoute

	mu    sync.Mutex
	calls []string
}

func (d *recordingDiscoverer) Discover(_ context.Context, controlPlane string) []api.UplinkRoute {
	d.mu.Lock()
	d.calls = append(d.calls, controlPlane)
	d.mu.Unlock()
	return slices.Clone(d.routes)
}

// recorded returns the controlPlane arguments of the calls so far.
func (d *recordingDiscoverer) recorded() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.calls)
}

// useUplinkDiscoverer makes plexd up and plexd join take d as their
// discoverer, in place of the nil TestMain installs, until the test ends.
func useUplinkDiscoverer(t *testing.T, d api.Discoverer) {
	t.Helper()
	old := newUplinkDiscoverer
	t.Cleanup(func() { newUplinkDiscoverer = old })
	newUplinkDiscoverer = func(*agent.AgentConfig, bool, *slog.Logger) api.Discoverer { return d }
}

// closedLoopbackAddr returns a loopback host:port that refuses every dial
// until the test ends: the local port of a connection the test holds,
// which no listener on port 0 is handed. A port that a listener has
// released could go to the next listener on port 0 instead (see
// holdClosedPort in internal/bridge). The dialer binds the local port
// before it connects, so the port belongs to this socket alone.
func closedLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("closed port: listen: %v", err)
	}
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}}
	conn, err := dialer.Dial("tcp", ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("closed port: dial: %v", err)
	}
	peer, err := ln.Accept()
	if err != nil {
		_ = conn.Close()
		_ = ln.Close()
		t.Fatalf("closed port: accept: %v", err)
	}
	t.Cleanup(func() {
		// Close with a reset, which frees the port at once and leaves no
		// TIME_WAIT behind.
		_ = conn.(*net.TCPConn).SetLinger(0)
		_ = conn.Close()
		_ = peer.Close()
		_ = ln.Close()
	})
	return conn.LocalAddr().String()
}

// startStandinProxy runs a proxytest proxy on a loopback port until the
// test ends, and fails the test when its Serve fails.
func startStandinProxy(t *testing.T, opts proxytest.Options) *proxytest.Proxy {
	t.Helper()
	p, err := proxytest.Listen("127.0.0.1:0", opts)
	if err != nil {
		t.Fatalf("proxytest.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- p.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("stand-in: %v", err)
		}
	})
	return p
}

// redirectStderr points os.Stderr at a file until the test ends, which is
// where plexd join's logger writes, and returns a function that reads what
// was written so far.
func redirectStderr(t *testing.T) func() string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stderr")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create stderr file: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	old := os.Stderr
	os.Stderr = f
	t.Cleanup(func() { os.Stderr = old })
	return func() string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read stderr file: %v", err)
		}
		return string(data)
	}
}

// TestJoinCommand_JoinsThroughADiscoveredUplink pins that plexd join hands
// its client the discoverer. The base URL names a closed loopback port, so
// the direct route fails, and the registration reaches the control plane
// through the uplink Node the discoverer finds: a proxytest stand-in in
// the place of that Node's listener, which admits a CONNECT to the base
// URL's host:port only and carries it to the fake control plane. The
// client pins the stand-in's key by its fingerprint and verifies the
// control plane's certificate with tls_ca_file, as on the direct route.
func TestJoinCommand_JoinsThroughADiscoveredUplink(t *testing.T) {
	oldCfgFile, oldAPIURL, oldAPIProxy, oldTokenFile := cfgFile, apiURL, apiProxy, joinTokenFile
	oldProject, oldHandle, oldResourceID := projectID, resourceHandle, requestedResourceID
	t.Cleanup(func() {
		cfgFile, apiURL, apiProxy, joinTokenFile = oldCfgFile, oldAPIURL, oldAPIProxy, oldTokenFile
		projectID, resourceHandle, requestedResourceID = oldProject, oldHandle, oldResourceID
	})
	apiProxy = ""
	projectID, resourceHandle, requestedResourceID = "", "", ""
	// An ambient variable of these would outrank the file's api block.
	for _, name := range []string{
		"PLEXD_API_TLS_CA_FILE", "PLEXD_API_PROXY", "PLEXD_API_PROXY_CA_FILE",
		"PLEXD_API_PROXY_PASSWORD_FILE", "PLEXD_API_PINNED_KEYS",
	} {
		t.Setenv(name, "")
	}

	var registrations atomic.Int32
	ca := tlstest.NewCA(t)
	cp := ca.Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/register" {
			http.NotFound(w, r)
			return
		}
		registrations.Add(1)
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
	}))

	target := closedLoopbackAddr(t)
	standinTLS := tlstest.NewCA(t).ServerTLSConfig(t)
	standin := startStandinProxy(t, proxytest.Options{
		TLS:      standinTLS,
		Target:   target,
		Upstream: cp.Listener.Addr().String(),
	})
	d := &recordingDiscoverer{routes: []api.UplinkRoute{{
		NodeID:      joinDiscoveredNodeID,
		Addresses:   []string{"127.0.0.1"},
		Port:        standin.Addr().(*net.TCPAddr).Port,
		Priority:    100,
		Fingerprint: sha256.Sum256(standinTLS.Certificates[0].Leaf.RawSubjectPublicKeyInfo),
		Discovered:  "dns",
	}}}
	useUplinkDiscoverer(t, d)

	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "bootstrap-token")
	if err := os.WriteFile(tokenPath, []byte("psb_test_join_discovery_token\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := "data_dir: " + dir + "\n" +
		"api:\n" +
		"  base_url: https://" + target + "\n" +
		"  tls_ca_file: " + ca.File() + "\n" +
		"registration:\n" +
		"  project_id: 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0\n" +
		"  resource_handle: join-discovery-test\n" +
		"  max_retry_duration: 1s\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	stderr := redirectStderr(t)

	// The explicit empty --api keeps an ambient PLEXD_API, which feeds the
	// flag default at package init, from replacing the file's base URL.
	out, err := executeCmd(t, "join", "--config", cfgPath, "--token-file", tokenPath, "--api=")

	rootCmd.SetOut(nil)
	rootCmd.SetErr(nil)

	logs := stderr()
	if err != nil {
		t.Fatalf("plexd join: %v\nstderr:\n%s", err, logs)
	}
	if want := "node_id: " + upTestNodeID; !strings.Contains(out, want) {
		t.Errorf("output = %q, want it to hold %q", out, want)
	}
	if n := registrations.Load(); n != 1 {
		t.Errorf("registrations = %d, want 1", n)
	}
	if calls := d.recorded(); len(calls) != 1 || calls[0] != target {
		t.Errorf("Discover calls = %q, want one with the base URL's %q", calls, target)
	}
	if stats := standin.Stats(); stats.Tunnels < 1 || !slices.Equal(stats.Targets, []string{target}) {
		t.Errorf("stand-in stats = %+v, want a tunnel to %q", stats, target)
	}
	var changed string
	for line := range strings.Lines(logs) {
		if strings.Contains(line, `msg="control plane path changed"`) {
			changed = line
			break
		}
	}
	for _, want := range []string{"to_discovered=dns", "to_uplink_node_id=" + joinDiscoveredNodeID} {
		if !strings.Contains(changed, want) {
			t.Errorf("control plane path changed line = %q, want it to hold %s; stderr:\n%s", changed, want, logs)
		}
	}
}
