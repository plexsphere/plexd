package actions

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/hostinfo"
	"github.com/plexsphere/plexd/internal/metrics"
	"github.com/plexsphere/plexd/internal/upgrade"
)

type mockNodeInfo struct {
	nodeID    string
	meshIP    string
	peerCount int
}

func (m *mockNodeInfo) NodeID() string { return m.nodeID }
func (m *mockNodeInfo) MeshIP() string { return m.meshIP }
func (m *mockNodeInfo) PeerCount() int { return m.peerCount }

type mockHealthProvider struct {
	tunnelCount    int
	connectedPeers int
	uptime         time.Duration
	lastHeartbeat  time.Time
	lastReconcile  time.Time
}

func (m *mockHealthProvider) TunnelCount() int        { return m.tunnelCount }
func (m *mockHealthProvider) ConnectedPeers() int     { return m.connectedPeers }
func (m *mockHealthProvider) Uptime() time.Duration   { return m.uptime }
func (m *mockHealthProvider) LastHeartbeat() time.Time { return m.lastHeartbeat }
func (m *mockHealthProvider) LastReconcile() time.Time { return m.lastReconcile }

type mockMeshReconnector struct {
	err error
}

func (m *mockMeshReconnector) Reconnect(_ context.Context) error { return m.err }

type mockConfigProvider struct {
	config string
}

func (m *mockConfigProvider) DumpConfig() string { return m.config }

type mockLogProvider struct {
	lines []string
}

func (m *mockLogProvider) RecentLines(n int) []string {
	if n >= len(m.lines) {
		return m.lines
	}
	return m.lines[:n]
}

func TestBuiltinGatherInfo(t *testing.T) {
	info := &mockNodeInfo{
		nodeID:    "node-abc-123",
		meshIP:    "10.99.0.1",
		peerCount: 3,
	}

	fn := GatherInfo(info)
	stdout, stderr, exitCode, err := fn(context.Background(), nil)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", exitCode)
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr, got %q", stderr)
	}

	var result map[string]any
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
	}

	expectedKeys := []string{"hostname", "os", "arch", "go_version", "mesh_ip", "peer_count", "node_id"}
	for _, key := range expectedKeys {
		if _, ok := result[key]; !ok {
			t.Errorf("missing key %q in JSON output", key)
		}
	}

	if result["os"] != runtime.GOOS {
		t.Errorf("expected os=%q, got %q", runtime.GOOS, result["os"])
	}
	if result["arch"] != runtime.GOARCH {
		t.Errorf("expected arch=%q, got %q", runtime.GOARCH, result["arch"])
	}
	if result["go_version"] != runtime.Version() {
		t.Errorf("expected go_version=%q, got %q", runtime.Version(), result["go_version"])
	}
	if result["mesh_ip"] != "10.99.0.1" {
		t.Errorf("expected mesh_ip=%q, got %q", "10.99.0.1", result["mesh_ip"])
	}
	if int(result["peer_count"].(float64)) != 3 {
		t.Errorf("expected peer_count=3, got %v", result["peer_count"])
	}
	if result["node_id"] != "node-abc-123" {
		t.Errorf("expected node_id=%q, got %q", "node-abc-123", result["node_id"])
	}
}

func TestBuiltinPingPeer_MissingPeerID(t *testing.T) {
	info := &mockNodeInfo{
		nodeID:    "node-1",
		meshIP:    "10.99.0.1",
		peerCount: 1,
	}

	fn := PingPeer(info)
	_, _, exitCode, err := fn(context.Background(), map[string]string{})

	if err == nil {
		t.Fatal("expected error for missing peer_id")
	}
	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}
	if err.Error() != "missing required parameter: peer_id" {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestBuiltinPingPeer_InvalidPeerID(t *testing.T) {
	info := &mockNodeInfo{
		nodeID:    "node-1",
		meshIP:    "10.99.0.1",
		peerCount: 1,
	}

	fn := PingPeer(info)
	_, stderr, exitCode, err := fn(context.Background(), map[string]string{"peer_id": "not-an-ip"})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}
	if stderr == "" || !strings.Contains(stderr, "invalid peer_id") {
		t.Errorf("expected stderr to contain 'invalid peer_id', got %q", stderr)
	}
}

func TestBuiltinPingPeer_ValidTarget(t *testing.T) {
	// Only Linux answers an ICMP echo to the loopback address unconditionally:
	// the macOS firewall drops echo requests in stealth mode, so a red run
	// there would say nothing about PingPeer. The binary and the flags
	// pingCommand picks per platform are pinned by TestPlatformCommandsOnDarwin
	// and TestPlatformCommandsOnWindows instead.
	if runtime.GOOS != "linux" {
		t.Skip("a loopback echo reply is only guaranteed on Linux")
	}
	if _, err := exec.LookPath("ping"); err != nil {
		t.Skip("ping not available")
	}

	info := &mockNodeInfo{
		nodeID:    "node-1",
		meshIP:    "10.99.0.1",
		peerCount: 1,
	}

	fn := PingPeer(info)
	stdout, _, exitCode, err := fn(context.Background(), map[string]string{"peer_id": "127.0.0.1"})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 0 {
		t.Errorf("expected exit code 0 for localhost ping, got %d", exitCode)
	}
	if stdout == "" {
		t.Error("expected non-empty stdout")
	}
}

func TestBuiltinDiagnosticsCollect(t *testing.T) {
	fn := DiagnosticsCollect(nil)
	stdout, stderr, exitCode, err := fn(context.Background(), nil)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", exitCode)
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr, got %q", stderr)
	}

	var result map[string]any
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
	}

	expectedKeys := []string{"hostname", "os", "arch", "cpu_count", "memory_total", "disk_total", "load_avg", "kernel_version"}
	for _, key := range expectedKeys {
		if _, ok := result[key]; !ok {
			t.Errorf("missing key %q in JSON output", key)
		}
	}

	if result["os"] != runtime.GOOS {
		t.Errorf("expected os=%q, got %q", runtime.GOOS, result["os"])
	}
	if result["arch"] != runtime.GOARCH {
		t.Errorf("expected arch=%q, got %q", runtime.GOARCH, result["arch"])
	}
	if int(result["cpu_count"].(float64)) != runtime.NumCPU() {
		t.Errorf("expected cpu_count=%d, got %v", runtime.NumCPU(), result["cpu_count"])
	}
	if want, err := hostinfo.KernelRelease(); err != nil || result["kernel_version"] != want {
		t.Errorf("expected kernel_version=%q (error %v), got %q", want, err, result["kernel_version"])
	}
}

// stubSystemReader is a metrics.SystemReader with a canned answer.
type stubSystemReader struct {
	stats *metrics.SystemStats
	err   error
}

func (s *stubSystemReader) ReadStats(context.Context) (*metrics.SystemStats, error) {
	return s.stats, s.err
}

func TestBuiltinDiagnosticsCollect_ReaderFillsGaps(t *testing.T) {
	reader := &stubSystemReader{stats: &metrics.SystemStats{
		MemoryTotalBytes: 4096,
		LoadAvg1:         1.5,
		LoadAvg5:         2,
		LoadAvg15:        2.5,
	}}

	fn := DiagnosticsCollect(reader)
	stdout, _, exitCode, err := fn(context.Background(), nil)
	if err != nil {
		t.Fatalf("DiagnosticsCollect() err = %v, want nil", err)
	}
	if exitCode != 0 {
		t.Fatalf("DiagnosticsCollect() exit code = %d, want 0", exitCode)
	}

	var result struct {
		MemoryTotal uint64 `json:"memory_total"`
		LoadAvg     string `json:"load_avg"`
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
	}

	switch runtime.GOOS {
	case "linux":
		if result.MemoryTotal == 4096 {
			t.Errorf("memory_total = %d, want the /proc/meminfo value", result.MemoryTotal)
		}
		if got := len(strings.Fields(result.LoadAvg)); got != 5 {
			t.Errorf("load_avg = %q has %d fields, want the 5 fields of /proc/loadavg", result.LoadAvg, got)
		}
	case "darwin":
		if result.MemoryTotal != 4096 {
			t.Errorf("memory_total = %d, want 4096", result.MemoryTotal)
		}
		if result.LoadAvg != "1.50 2.00 2.50" {
			t.Errorf("load_avg = %q, want %q", result.LoadAvg, "1.50 2.00 2.50")
		}
	case "windows":
		if result.MemoryTotal != 4096 {
			t.Errorf("memory_total = %d, want 4096", result.MemoryTotal)
		}
		if result.LoadAvg != "" {
			t.Errorf("load_avg = %q, want the empty string because Windows has no load average", result.LoadAvg)
		}
	default:
		t.Skipf("no expectation for GOOS %q", runtime.GOOS)
	}
}

// TestBuiltinDiagnosticsCollect_ReaderDegradedLoad pins the macOS reader's
// soft-fail shape: a source it could not read leaves its fields at zero and
// still returns a nil error, so a load of zero is a missing reading and must
// not be formatted into a "0.00 0.00 0.00" that claims the machine is idle.
func TestBuiltinDiagnosticsCollect_ReaderDegradedLoad(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("/proc/loadavg fills load_avg before the reader is consulted")
	}

	reader := &stubSystemReader{stats: &metrics.SystemStats{MemoryTotalBytes: 4096}}

	fn := DiagnosticsCollect(reader)
	stdout, _, exitCode, err := fn(context.Background(), nil)
	if err != nil {
		t.Fatalf("DiagnosticsCollect() err = %v, want nil", err)
	}
	if exitCode != 0 {
		t.Fatalf("DiagnosticsCollect() exit code = %d, want 0", exitCode)
	}

	var result struct {
		MemoryTotal uint64 `json:"memory_total"`
		LoadAvg     string `json:"load_avg"`
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
	}
	if result.MemoryTotal != 4096 {
		t.Errorf("memory_total = %d, want 4096 from the source that did read", result.MemoryTotal)
	}
	if result.LoadAvg != "" {
		t.Errorf("load_avg = %q, want the empty string for a load the reader could not read", result.LoadAvg)
	}
}

func TestBuiltinDiagnosticsCollect_ReaderError(t *testing.T) {
	reader := &stubSystemReader{err: errors.New("no stats")}

	fn := DiagnosticsCollect(reader)
	stdout, _, exitCode, err := fn(context.Background(), nil)
	if err != nil {
		t.Fatalf("DiagnosticsCollect() err = %v, want nil", err)
	}
	if exitCode != 0 {
		t.Fatalf("DiagnosticsCollect() exit code = %d, want 0", exitCode)
	}

	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		return
	}

	var result struct {
		MemoryTotal uint64 `json:"memory_total"`
		LoadAvg     string `json:"load_avg"`
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
	}
	if result.MemoryTotal != 0 {
		t.Errorf("memory_total = %d, want 0 after a reader error", result.MemoryTotal)
	}
	if result.LoadAvg != "" {
		t.Errorf("load_avg = %q, want the empty string after a reader error", result.LoadAvg)
	}
}

func TestBuiltinDiagnosticsCollect_Listings(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("ip and ps are not guaranteed in the Linux test container")
	}

	fn := DiagnosticsCollect(nil)
	stdout, _, exitCode, err := fn(context.Background(), nil)
	if err != nil {
		t.Fatalf("DiagnosticsCollect() err = %v, want nil", err)
	}
	if exitCode != 0 {
		t.Fatalf("DiagnosticsCollect() exit code = %d, want 0", exitCode)
	}

	var result map[string]any
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
	}

	for _, key := range []string{"network_interfaces", "processes"} {
		value, ok := result[key]
		if !ok {
			t.Errorf("key %q is missing, want the command output", key)
			continue
		}
		text, ok := value.(string)
		if !ok {
			t.Errorf("key %q is %T, want string", key, value)
			continue
		}
		if text == "" {
			t.Errorf("key %q is empty, want the command output", key)
		}
	}
}

func TestBuiltinDiagnosticsCollect_ListingsDisabled(t *testing.T) {
	fn := DiagnosticsCollect(nil)
	stdout, _, exitCode, err := fn(context.Background(), map[string]string{
		"include_network":   "false",
		"include_processes": "false",
	})
	if err != nil {
		t.Fatalf("DiagnosticsCollect() err = %v, want nil", err)
	}
	if exitCode != 0 {
		t.Fatalf("DiagnosticsCollect() exit code = %d, want 0", exitCode)
	}

	var result map[string]any
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
	}

	for _, key := range []string{"network_interfaces", "processes"} {
		if _, ok := result[key]; ok {
			t.Errorf("key %q is present, want it omitted", key)
		}
	}
}

func TestDiskTotalBytes(t *testing.T) {
	if got := diskTotalBytes(t.TempDir()); got == 0 {
		t.Error("diskTotalBytes(t.TempDir()) = 0, want a non-zero capacity")
	}
	if got := diskTotalBytes(diskRootPath()); got == 0 {
		t.Errorf("diskTotalBytes(%q) = 0, want a non-zero capacity", diskRootPath())
	}
	missing := filepath.Join(t.TempDir(), "missing")
	if got := diskTotalBytes(missing); got != 0 {
		t.Errorf("diskTotalBytes(%q) = %d, want 0", missing, got)
	}
}

func TestBuiltinTraceroutePeer_MissingPeerID(t *testing.T) {
	info := &mockNodeInfo{
		nodeID:    "node-1",
		meshIP:    "10.99.0.1",
		peerCount: 1,
	}

	fn := DiagnosticsTraceroutePeer(info)
	_, _, exitCode, err := fn(context.Background(), map[string]string{})

	if err == nil {
		t.Fatal("expected error for missing peer_id")
	}
	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}
	if err.Error() != "missing required parameter: peer_id" {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestBuiltinTraceroutePeer_InvalidPeerID(t *testing.T) {
	info := &mockNodeInfo{
		nodeID:    "node-1",
		meshIP:    "10.99.0.1",
		peerCount: 1,
	}

	fn := DiagnosticsTraceroutePeer(info)
	_, stderr, exitCode, err := fn(context.Background(), map[string]string{"peer_id": "not-an-ip"})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}
	if stderr == "" || !strings.Contains(stderr, "invalid peer_id") {
		t.Errorf("expected stderr to contain 'invalid peer_id', got %q", stderr)
	}
}

func TestBuiltinServiceUpgrade_MissingVersion(t *testing.T) {
	fn := ServiceUpgrade(nil, nil, nil, nil, nil)
	_, _, exitCode, err := fn(context.Background(), nil)

	if err == nil {
		t.Fatal("expected error for missing version parameter")
	}
	if exitCode != 1 {
		t.Fatalf("expected exit code 1, got %d", exitCode)
	}
}

func TestBuiltinServiceUpgrade_MissingChecksum(t *testing.T) {
	fn := ServiceUpgrade(nil, nil, nil, nil, nil)
	params := map[string]string{"version": "1.5.0"}
	_, _, exitCode, err := fn(context.Background(), params)

	if err == nil {
		t.Fatal("expected error for missing checksum parameter")
	}
	if exitCode != 1 {
		t.Fatalf("expected exit code 1, got %d", exitCode)
	}
}

// fakeReleaseFetcher is a configurable ReleaseFetcher for upgrade tests. It
// serves fixed binary/bundle bytes or errors and records whether FetchBinary
// and FetchBundle were called.
type fakeReleaseFetcher struct {
	binary       []byte
	binaryReader io.Reader
	binaryErr    error
	binaryCalled bool
	bundle       []byte
	bundleErr    error
	bundleCalled bool
}

func (f *fakeReleaseFetcher) FetchBinary(_ context.Context, _ string) (io.ReadCloser, error) {
	f.binaryCalled = true
	if f.binaryErr != nil {
		return nil, f.binaryErr
	}
	if f.binaryReader != nil {
		return io.NopCloser(f.binaryReader), nil
	}
	return io.NopCloser(bytes.NewReader(f.binary)), nil
}

func (f *fakeReleaseFetcher) FetchBundle(_ context.Context, _ string) ([]byte, error) {
	f.bundleCalled = true
	if f.bundleErr != nil {
		return nil, f.bundleErr
	}
	return f.bundle, nil
}

// fakeBundleVerifier is a configurable BundleVerifier for upgrade tests. It
// returns a fixed error and records how many times Verify was called.
type fakeBundleVerifier struct {
	err    error
	calls  int
	gotHex string
}

func (v *fakeBundleVerifier) Verify(_ []byte, sha256Hex string) error {
	v.calls++
	v.gotHex = sha256Hex
	return v.err
}

// upgradeSeamFile creates a stand-in binary in a temp dir and points the
// resolveExecutable seam at it, restoring the seam on cleanup. It returns the
// file's path.
func upgradeSeamFile(t *testing.T, content []byte) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "plexd")
	if err := os.WriteFile(path, content, 0o755); err != nil {
		t.Fatalf("write seam binary: %v", err)
	}
	orig := resolveExecutable
	resolveExecutable = func() (string, error) { return path, nil }
	t.Cleanup(func() { resolveExecutable = orig })
	return path
}

// assertNoUpgradeTempFiles fails if any .plexd-upgrade-* temp file survives in dir.
func assertNoUpgradeTempFiles(t *testing.T, dir string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, ".plexd-upgrade-*"))
	if err != nil {
		t.Fatalf("glob temp files: %v", err)
	}
	if len(matches) != 0 {
		t.Errorf("expected no leftover temp files, found %v", matches)
	}
}

// TestBuiltinServiceUpgrade_HappyPath covers the swap itself, with a service
// manager that cannot be driven. It used to skip wherever systemctl existed;
// the controller is injected now, so the case runs everywhere.
func TestBuiltinServiceUpgrade_HappyPath(t *testing.T) {
	newBinary := []byte("brand-new-plexd-binary-bytes")
	sum := sha256.Sum256(newBinary)
	checksum := hex.EncodeToString(sum[:])

	path := upgradeSeamFile(t, []byte("old binary"))
	fetcher := &fakeReleaseFetcher{binary: newBinary, bundle: []byte(`{"bundle":true}`)}
	verifier := &fakeBundleVerifier{}

	fn := ServiceUpgrade(fetcher, nil, verifier, &fakeServiceController{available: false}, nil)
	stdout, _, exitCode, err := fn(context.Background(), map[string]string{
		"version":  "1.5.0",
		"checksum": "sha256:" + checksum,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", exitCode)
	}

	var result map[string]any
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
	}
	if result["status"] != "upgraded_restart_pending" {
		t.Errorf("expected status='upgraded_restart_pending', got %q", result["status"])
	}

	// The binary at the seam path is replaced with the fetched content.
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read replaced binary: %v", err)
	}
	if !bytes.Equal(got, newBinary) {
		t.Errorf("binary content = %q, want %q", got, newBinary)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat replaced binary: %v", err)
	}
	// Windows reports 0666/0777, never POSIX bits.
	if runtime.GOOS != "windows" {
		if fi.Mode().Perm() != 0o755 {
			t.Errorf("binary mode = %o, want 0755", fi.Mode().Perm())
		}
	}
	if verifier.calls != 1 {
		t.Errorf("verifier called %d times, want 1", verifier.calls)
	}
	if verifier.gotHex != checksum {
		t.Errorf("verifier digest = %q, want %q", verifier.gotHex, checksum)
	}
}

func TestBuiltinServiceUpgrade_SweepsOrphanedTempFiles(t *testing.T) {
	newBinary := []byte("brand-new-plexd-binary-bytes")
	sum := sha256.Sum256(newBinary)
	checksum := hex.EncodeToString(sum[:])

	path := upgradeSeamFile(t, []byte("old binary"))
	dir := filepath.Dir(path)

	// Simulate a temp file left behind by an earlier upgrade that was killed
	// (SIGKILL, OOM, power loss) before its deferred cleanup could run.
	orphan := filepath.Join(dir, ".plexd-upgrade-orphaned")
	if err := os.WriteFile(orphan, []byte("partial download"), 0o600); err != nil {
		t.Fatalf("write orphan temp file: %v", err)
	}

	fetcher := &fakeReleaseFetcher{binary: newBinary, bundle: []byte(`{"bundle":true}`)}
	verifier := &fakeBundleVerifier{}

	fn := ServiceUpgrade(fetcher, nil, verifier, &fakeServiceController{available: true}, nil)
	if _, _, _, err := fn(context.Background(), map[string]string{
		"version":  "1.5.0",
		"checksum": checksum,
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Errorf("orphaned temp file survived the upgrade: stat err = %v", err)
	}
	assertNoUpgradeTempFiles(t, dir)
}

// blockingReader emits its data on the first Read, then closes parked and blocks
// on release before returning EOF. It lets a test hold one ServiceUpgrade in the
// middle of streaming its temp file while a second upgrade is attempted.
type blockingReader struct {
	data    []byte
	parked  chan struct{}
	release chan struct{}
	sent    bool
}

func (r *blockingReader) Read(p []byte) (int, error) {
	if !r.sent {
		r.sent = true
		return copy(p, r.data), nil
	}
	close(r.parked)
	<-r.release
	return 0, io.EOF
}

// TestBuiltinServiceUpgrade_SerializesConcurrentUpgrades checks that a second
// upgrade cannot delete the temp file a first, still-streaming upgrade is
// downloading into. The executor admits concurrent actions with distinct
// execution IDs, so two service.upgrade requests can overlap; the orphan sweep
// must not treat a peer's in-flight download as an orphan. Before the upgrade
// mutex, the second upgrade's sweep unlinked the first's temp file and the first
// then failed to chmod/rename it.
func TestBuiltinServiceUpgrade_SerializesConcurrentUpgrades(t *testing.T) {
	newBinary := []byte("brand-new-plexd-binary-bytes")
	sum := sha256.Sum256(newBinary)
	checksum := hex.EncodeToString(sum[:])

	upgradeSeamFile(t, []byte("old binary"))
	params := map[string]string{"version": "1.5.0", "checksum": checksum}

	// The first upgrade writes its temp file, then parks mid-download.
	parked := make(chan struct{})
	release := make(chan struct{})
	first := ServiceUpgrade(&fakeReleaseFetcher{
		binaryReader: &blockingReader{data: newBinary, parked: parked, release: release},
		bundle:       []byte(`{"bundle":true}`),
	}, nil, &fakeBundleVerifier{}, &fakeServiceController{available: true}, nil)
	second := ServiceUpgrade(&fakeReleaseFetcher{
		binary: newBinary,
		bundle: []byte(`{"bundle":true}`),
	}, nil, &fakeBundleVerifier{}, &fakeServiceController{available: true}, nil)

	var wg sync.WaitGroup
	var errFirst, errSecond error

	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _, _, errFirst = first(context.Background(), params)
	}()

	// Wait until the first upgrade has written its temp file and is parked.
	<-parked

	bDone := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _, _, errSecond = second(context.Background(), params)
		close(bDone)
	}()

	// Give the second upgrade time to run its orphan sweep. With the mutex it
	// blocks until the first upgrade finishes and cannot touch the first's temp
	// file; without it, the sweep unlinks that file before we release the first.
	select {
	case <-bDone:
	case <-time.After(200 * time.Millisecond):
	}

	close(release)
	wg.Wait()

	if errFirst != nil {
		t.Errorf("first upgrade failed under a concurrent upgrade: %v", errFirst)
	}
	if errSecond != nil {
		t.Errorf("second upgrade failed under a concurrent upgrade: %v", errSecond)
	}
}

func TestBuiltinServiceUpgrade_ChecksumMismatch(t *testing.T) {
	original := []byte("original binary content")
	path := upgradeSeamFile(t, original)
	dir := filepath.Dir(path)

	// A zero-byte download can never match a non-empty expected checksum.
	fetcher := &fakeReleaseFetcher{binary: []byte{}}
	verifier := &fakeBundleVerifier{}

	fn := ServiceUpgrade(fetcher, nil, verifier, &fakeServiceController{available: true}, nil)
	stdout, _, exitCode, err := fn(context.Background(), map[string]string{
		"version":  "1.5.0",
		"checksum": strings.Repeat("ab", 32),
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 1 {
		t.Fatalf("expected exit code 1, got %d", exitCode)
	}

	var result map[string]any
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
	}
	if result["status"] != "checksum_mismatch" {
		t.Errorf("expected status='checksum_mismatch', got %q", result["status"])
	}
	if fetcher.bundleCalled {
		t.Error("FetchBundle must not be called on a checksum mismatch")
	}
	if verifier.calls != 0 {
		t.Errorf("verifier called %d times, want 0", verifier.calls)
	}
	assertNoUpgradeTempFiles(t, dir)

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read binary: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Errorf("binary was modified: got %q, want %q", got, original)
	}
}

func TestBuiltinServiceUpgrade_BundleVerificationFailed(t *testing.T) {
	original := []byte("original binary content")
	path := upgradeSeamFile(t, original)
	dir := filepath.Dir(path)

	newBinary := []byte("candidate binary")
	sum := sha256.Sum256(newBinary)
	checksum := hex.EncodeToString(sum[:])

	fetcher := &fakeReleaseFetcher{binary: newBinary, bundle: []byte(`{"bundle":true}`)}
	verifier := &fakeBundleVerifier{err: fmt.Errorf("upgrade: verify bundle: untrusted signer")}

	fn := ServiceUpgrade(fetcher, nil, verifier, &fakeServiceController{available: true}, nil)
	stdout, _, exitCode, err := fn(context.Background(), map[string]string{
		"version":  "1.5.0",
		"checksum": checksum,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 1 {
		t.Fatalf("expected exit code 1, got %d", exitCode)
	}

	var result map[string]any
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
	}
	if result["status"] != "bundle_verification_failed" {
		t.Errorf("expected status='bundle_verification_failed', got %q", result["status"])
	}
	if result["message"] != "upgrade: verify bundle: untrusted signer" {
		t.Errorf("unexpected message: %q", result["message"])
	}
	if verifier.calls != 1 {
		t.Errorf("verifier called %d times, want 1", verifier.calls)
	}
	assertNoUpgradeTempFiles(t, dir)

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read binary: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Errorf("binary was modified: got %q, want %q", got, original)
	}
}

func TestBuiltinServiceUpgrade_BundleFetchError(t *testing.T) {
	original := []byte("original binary content")
	path := upgradeSeamFile(t, original)
	dir := filepath.Dir(path)

	newBinary := []byte("candidate binary")
	sum := sha256.Sum256(newBinary)
	checksum := hex.EncodeToString(sum[:])

	fetcher := &fakeReleaseFetcher{binary: newBinary, bundleErr: fmt.Errorf("unexpected status 404")}
	verifier := &fakeBundleVerifier{}

	fn := ServiceUpgrade(fetcher, nil, verifier, &fakeServiceController{available: true}, nil)
	_, _, exitCode, err := fn(context.Background(), map[string]string{
		"version":  "1.5.0",
		"checksum": checksum,
	})
	if err == nil {
		t.Fatal("expected error when the bundle fetch fails")
	}
	if !strings.Contains(err.Error(), "download bundle:") {
		t.Errorf("error = %q, want it to wrap 'download bundle:'", err.Error())
	}
	if exitCode != 1 {
		t.Fatalf("expected exit code 1, got %d", exitCode)
	}
	if verifier.calls != 0 {
		t.Errorf("verifier called %d times, want 0", verifier.calls)
	}
	assertNoUpgradeTempFiles(t, dir)

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read binary: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Errorf("binary was modified: got %q, want %q", got, original)
	}
}

func TestBuiltinHealthCheck(t *testing.T) {
	now := time.Now().UTC()
	health := &mockHealthProvider{
		tunnelCount:    2,
		connectedPeers: 5,
		uptime:         10 * time.Minute,
		lastHeartbeat:  now,
		lastReconcile:  now.Add(-1 * time.Minute),
	}

	fn := HealthCheck(health)
	stdout, stderr, exitCode, err := fn(context.Background(), nil)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", exitCode)
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr, got %q", stderr)
	}

	var result map[string]any
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
	}

	expectedKeys := []string{"tunnel_count", "connected_peers", "uptime", "last_heartbeat", "last_reconcile", "status"}
	for _, key := range expectedKeys {
		if _, ok := result[key]; !ok {
			t.Errorf("missing key %q in JSON output", key)
		}
	}

	if result["status"] != "healthy" {
		t.Errorf("expected status='healthy', got %q", result["status"])
	}
	if int(result["tunnel_count"].(float64)) != 2 {
		t.Errorf("expected tunnel_count=2, got %v", result["tunnel_count"])
	}
	if int(result["connected_peers"].(float64)) != 5 {
		t.Errorf("expected connected_peers=5, got %v", result["connected_peers"])
	}
}

func TestBuiltinHealthCheck_Degraded(t *testing.T) {
	now := time.Now().UTC()
	health := &mockHealthProvider{
		tunnelCount:    0,
		connectedPeers: 0,
		uptime:         5 * time.Second,
		lastHeartbeat:  now,
		lastReconcile:  now,
	}

	fn := HealthCheck(health)
	stdout, _, exitCode, err := fn(context.Background(), nil)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", exitCode)
	}

	var result map[string]any
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
	}

	if result["status"] != "degraded" {
		t.Errorf("expected status='degraded', got %q", result["status"])
	}
}

func TestBuiltinMeshReconnect_Success(t *testing.T) {
	reconnector := &mockMeshReconnector{err: nil}

	fn := MeshReconnect(reconnector)
	stdout, stderr, exitCode, err := fn(context.Background(), nil)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", exitCode)
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr, got %q", stderr)
	}

	var result map[string]any
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
	}

	if result["status"] != "reconnected" {
		t.Errorf("expected status='reconnected', got %q", result["status"])
	}
}

func TestBuiltinMeshReconnect_Failure(t *testing.T) {
	reconnector := &mockMeshReconnector{err: fmt.Errorf("connection refused")}

	fn := MeshReconnect(reconnector)
	stdout, _, exitCode, err := fn(context.Background(), nil)

	if err != nil {
		t.Fatalf("unexpected system error: %v", err)
	}
	if exitCode != 1 {
		t.Fatalf("expected exit code 1, got %d", exitCode)
	}

	var result map[string]any
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
	}

	if result["status"] != "failed" {
		t.Errorf("expected status='failed', got %q", result["status"])
	}
	if result["error"] != "connection refused" {
		t.Errorf("expected error='connection refused', got %q", result["error"])
	}
}

func TestBuiltinConfigDump(t *testing.T) {
	provider := &mockConfigProvider{config: "listen_addr: 0.0.0.0:8080\nlog_level: info\n"}

	fn := ConfigDump(provider)
	stdout, stderr, exitCode, err := fn(context.Background(), nil)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", exitCode)
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr, got %q", stderr)
	}
	if stdout != "listen_addr: 0.0.0.0:8080\nlog_level: info\n" {
		t.Errorf("expected config output, got %q", stdout)
	}
}

func TestBuiltinLogsSnapshot(t *testing.T) {
	provider := &mockLogProvider{
		lines: []string{"line1", "line2", "line3"},
	}

	fn := LogsSnapshot(provider)
	stdout, stderr, exitCode, err := fn(context.Background(), nil)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", exitCode)
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr, got %q", stderr)
	}
	if !strings.Contains(stdout, "line1") || !strings.Contains(stdout, "line2") || !strings.Contains(stdout, "line3") {
		t.Errorf("expected stdout to contain all lines, got %q", stdout)
	}
}

func TestBuiltinLogsSnapshot_CustomLineCount(t *testing.T) {
	provider := &mockLogProvider{
		lines: []string{"line1", "line2", "line3", "line4", "line5"},
	}

	fn := LogsSnapshot(provider)
	stdout, _, exitCode, err := fn(context.Background(), map[string]string{"lines": "2"})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", exitCode)
	}

	outputLines := strings.Split(stdout, "\n")
	if len(outputLines) != 2 {
		t.Errorf("expected 2 lines, got %d: %q", len(outputLines), stdout)
	}
}

func TestBuiltinLogsSnapshot_BoundaryValues(t *testing.T) {
	provider := &mockLogProvider{
		lines: []string{"line1", "line2", "line3"},
	}

	tests := []struct {
		name      string
		lines     string
		wantCount int
	}{
		{"zero uses default 100", "0", 3},         // parsed > 0 is false, uses default 100
		{"negative uses default 100", "-1", 3},     // parsed > 0 is false, uses default 100
		{"max_int capped", "999999999", 3},         // capped to MaxSnapshotLines, but provider only has 3
		{"over_max capped", "20000", 3},            // capped to MaxSnapshotLines
		{"invalid string uses default", "abc", 3},  // parse error, uses default 100
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn := LogsSnapshot(provider)
			stdout, _, exitCode, err := fn(context.Background(), map[string]string{"lines": tt.lines})

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if exitCode != 0 {
				t.Fatalf("expected exit code 0, got %d", exitCode)
			}

			if stdout == "" {
				if tt.wantCount != 0 {
					t.Errorf("expected non-empty stdout")
				}
				return
			}
			outputLines := strings.Split(stdout, "\n")
			if len(outputLines) != tt.wantCount {
				t.Errorf("expected %d lines, got %d: %q", tt.wantCount, len(outputLines), stdout)
			}
		})
	}
}

func TestBuiltinLogsSnapshot_MaxCap(t *testing.T) {
	// Verify the cap is applied at MaxSnapshotLines.
	requested := 0
	fn := LogsSnapshot(&capturingLogProvider{requestedN: &requested})
	_, _, _, err := fn(context.Background(), map[string]string{"lines": "50000"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if requested != MaxSnapshotLines {
		t.Errorf("expected lines capped to %d, got %d", MaxSnapshotLines, requested)
	}
}

// capturingLogProvider records what n was passed to RecentLines.
type capturingLogProvider struct {
	requestedN *int
}

func (c *capturingLogProvider) RecentLines(n int) []string {
	*c.requestedN = n
	return nil
}

// --- service.restart and the upgrade's restart leg ---

// fakeServiceController stands in for packaging.Service, so the two actions are
// testable without a service manager on the host.
type fakeServiceController struct {
	available bool
	err       error
	calls     int
}

func (f *fakeServiceController) Available() bool { return f.available }

func (f *fakeServiceController) Restart(_ context.Context) error {
	f.calls++
	return f.err
}

func TestBuiltinServiceRestart_Unavailable(t *testing.T) {
	ctl := &fakeServiceController{available: false}
	fn := ServiceRestart(ctl)

	stdout, stderr, exitCode, err := fn(context.Background(), nil)

	if err == nil {
		t.Fatal("expected an error when the service manager is unavailable")
	}
	if want := "service manager not available"; err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
	if exitCode != 1 {
		t.Errorf("exit code = %d, want 1", exitCode)
	}
	if stdout != "" || stderr != "" {
		t.Errorf("stdout = %q, stderr = %q, want both empty", stdout, stderr)
	}
	if ctl.calls != 0 {
		t.Errorf("Restart called %d times, want 0", ctl.calls)
	}
}

func TestBuiltinServiceRestart_Success(t *testing.T) {
	ctl := &fakeServiceController{available: true}
	fn := ServiceRestart(ctl)

	stdout, stderr, exitCode, err := fn(context.Background(), nil)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 0 {
		t.Errorf("exit code = %d, want 0", exitCode)
	}
	// A quiet systemctl restart printed nothing either.
	if stdout != "" || stderr != "" {
		t.Errorf("stdout = %q, stderr = %q, want both empty", stdout, stderr)
	}
	if ctl.calls != 1 {
		t.Errorf("Restart called %d times, want 1", ctl.calls)
	}
}

// A restart the manager refuses is the action's own failure, not the executor's:
// it reports the reason on stderr with exit 1 and returns no error, so the
// execution ends as failed rather than as a transport problem.
func TestBuiltinServiceRestart_Error(t *testing.T) {
	ctl := &fakeServiceController{available: true, err: errors.New("packaging: systemctl restart: Unit plexd.service not found: exit status 5")}
	fn := ServiceRestart(ctl)

	stdout, stderr, exitCode, err := fn(context.Background(), nil)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 1 {
		t.Errorf("exit code = %d, want 1", exitCode)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty", stdout)
	}
	if stderr != ctl.err.Error() {
		t.Errorf("stderr = %q, want %q", stderr, ctl.err.Error())
	}
	if ctl.calls != 1 {
		t.Errorf("Restart called %d times, want 1", ctl.calls)
	}
}

func TestBuiltinServiceUpgrade_Restarts(t *testing.T) {
	newBinary := []byte("brand-new-plexd-binary-bytes")
	sum := sha256.Sum256(newBinary)
	checksum := hex.EncodeToString(sum[:])

	path := upgradeSeamFile(t, []byte("old binary"))
	ctl := &fakeServiceController{available: true}
	fn := ServiceUpgrade(
		&fakeReleaseFetcher{binary: newBinary, bundle: []byte(`{"bundle":true}`)},
		nil,
		&fakeBundleVerifier{},
		ctl,
		nil,
	)

	stdout, _, exitCode, err := fn(context.Background(), map[string]string{
		"version":  "1.5.0",
		"checksum": checksum,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exit code = %d, want 0", exitCode)
	}

	var result map[string]any
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
	}
	if result["status"] != "upgraded" {
		t.Errorf("status = %q, want %q", result["status"], "upgraded")
	}
	if ctl.calls != 1 {
		t.Errorf("Restart called %d times, want 1", ctl.calls)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read replaced binary: %v", err)
	}
	if !bytes.Equal(got, newBinary) {
		t.Errorf("binary content = %q, want %q", got, newBinary)
	}
}

// A failed restart still leaves the new binary in place: the node is upgraded,
// and an operator restarting it by hand gets the new version.
func TestBuiltinServiceUpgrade_RestartFails(t *testing.T) {
	newBinary := []byte("brand-new-plexd-binary-bytes")
	sum := sha256.Sum256(newBinary)
	checksum := hex.EncodeToString(sum[:])

	path := upgradeSeamFile(t, []byte("old binary"))
	ctl := &fakeServiceController{available: true, err: errors.New("packaging: launchctl kickstart: Could not find service: exit status 113")}
	fn := ServiceUpgrade(
		&fakeReleaseFetcher{binary: newBinary, bundle: []byte(`{"bundle":true}`)},
		nil,
		&fakeBundleVerifier{},
		ctl,
		nil,
	)

	stdout, _, exitCode, err := fn(context.Background(), map[string]string{
		"version":  "1.5.0",
		"checksum": checksum,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 1 {
		t.Fatalf("exit code = %d, want 1", exitCode)
	}

	var result map[string]any
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
	}
	if result["status"] != "upgraded_restart_failed" {
		t.Errorf("status = %q, want %q", result["status"], "upgraded_restart_failed")
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read replaced binary: %v", err)
	}
	if !bytes.Equal(got, newBinary) {
		t.Errorf("binary content = %q, want the new bytes despite the failed restart", got)
	}
}

// --- built-ins that report a stop ---

// TestBuiltins_Cancelled calls every built-in that passes its context on with a
// context a cancel has ended. Each used to fold the stop into an exit code or a
// success, so the executor saw no error and reported a cancelled run as failed,
// or as succeeded.
func TestBuiltins_Cancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	testBuiltinsStopped(t, ctx, context.Canceled)
}

// TestBuiltins_DeadlineExceeded repeats TestBuiltins_Cancelled with a context
// its deadline has ended, which the executor reports as a timed-out run.
func TestBuiltins_DeadlineExceeded(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	testBuiltinsStopped(t, ctx, context.DeadlineExceeded)
}

// testBuiltinsStopped runs each built-in that passes its context on under ctx,
// which has already ended with stop. Each must return an error that wraps stop
// under its own prefix, next to the output and exit code it returned before.
func testBuiltinsStopped(t *testing.T, ctx context.Context, stop error) {
	if !errors.Is(ctx.Err(), stop) {
		t.Fatalf("ctx.Err() = %v, want %v", ctx.Err(), stop)
	}
	info := &mockNodeInfo{nodeID: "node-1", meshIP: "10.99.0.1", peerCount: 1}

	tests := []struct {
		name   string
		prefix string
		// call runs the built-in, checks its output and exit code, and
		// returns its error.
		call func(t *testing.T) error
	}{
		{
			name:   "diagnostics.ping_peer",
			prefix: "ping 127.0.0.1: ",
			call: func(t *testing.T) error {
				// The context ended before the command could start, so there is
				// no output and no exit status of its own.
				stdout, stderr, exitCode, err := PingPeer(info)(ctx, map[string]string{"peer_id": "127.0.0.1"})
				if stdout != "" || stderr != "" {
					t.Errorf("stdout = %q, stderr = %q, want both empty", stdout, stderr)
				}
				if exitCode != 1 {
					t.Errorf("exit code = %d, want 1", exitCode)
				}
				return err
			},
		},
		{
			name:   "diagnostics.traceroute_peer",
			prefix: "traceroute 127.0.0.1: ",
			call: func(t *testing.T) error {
				if _, _, err := tracerouteCommand("15", "127.0.0.1"); err != nil {
					t.Skipf("traceroute not available: %v", err)
				}
				stdout, stderr, exitCode, err := DiagnosticsTraceroutePeer(info)(ctx, map[string]string{"peer_id": "127.0.0.1"})
				if stdout != "" || stderr != "" {
					t.Errorf("stdout = %q, stderr = %q, want both empty", stdout, stderr)
				}
				if exitCode != 1 {
					t.Errorf("exit code = %d, want 1", exitCode)
				}
				return err
			},
		},
		{
			name:   "service.restart",
			prefix: "service restart: ",
			call: func(t *testing.T) error {
				ctl := &fakeServiceController{available: true, err: errors.New("packaging: systemctl restart: signal: killed")}
				stdout, stderr, exitCode, err := ServiceRestart(ctl)(ctx, nil)
				if stdout != "" {
					t.Errorf("stdout = %q, want empty", stdout)
				}
				if stderr != ctl.err.Error() {
					t.Errorf("stderr = %q, want %q", stderr, ctl.err.Error())
				}
				if exitCode != 1 {
					t.Errorf("exit code = %d, want 1", exitCode)
				}
				return err
			},
		},
		{
			name:   "mesh.reconnect",
			prefix: "mesh reconnect: ",
			call: func(t *testing.T) error {
				// A reconnector that watches its context fails with its error.
				stdout, _, exitCode, err := MeshReconnect(&mockMeshReconnector{err: stop})(ctx, nil)
				if exitCode != 1 {
					t.Errorf("exit code = %d, want 1", exitCode)
				}
				var result meshReconnectResult
				if err := json.Unmarshal([]byte(stdout), &result); err != nil {
					t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
				}
				if result.Status != "failed" || result.Error != stop.Error() {
					t.Errorf("result = %+v, want status failed with error %q", result, stop.Error())
				}
				return err
			},
		},
		{
			name:   "diagnostics.collect",
			prefix: "diagnostics collect: ",
			call: func(t *testing.T) error {
				// The listings cannot start under the ended context, so the
				// collection holds everything but them.
				stdout, stderr, exitCode, err := DiagnosticsCollect(nil)(ctx, nil)
				if stderr != "" {
					t.Errorf("stderr = %q, want empty", stderr)
				}
				if exitCode != 1 {
					t.Errorf("exit code = %d, want 1", exitCode)
				}
				var result map[string]any
				if err := json.Unmarshal([]byte(stdout), &result); err != nil {
					t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
				}
				for _, key := range []string{"hostname", "os", "arch", "cpu_count", "kernel_version"} {
					if _, ok := result[key]; !ok {
						t.Errorf("key %q is missing, want the partial collection", key)
					}
				}
				for _, key := range []string{"network_interfaces", "processes"} {
					if _, ok := result[key]; ok {
						t.Errorf("key %q is present, want it left out by the stop", key)
					}
				}
				return err
			},
		},
		{
			name:   "service.upgrade",
			prefix: "service upgrade: restart: ",
			call: func(t *testing.T) error {
				newBinary := []byte("brand-new-plexd-binary-bytes")
				sum := sha256.Sum256(newBinary)
				path := upgradeSeamFile(t, []byte("old binary"))
				ctl := &fakeServiceController{available: true, err: errors.New("packaging: systemctl restart: signal: killed")}
				fn := ServiceUpgrade(
					&fakeReleaseFetcher{binary: newBinary, bundle: []byte(`{"bundle":true}`)},
					nil,
					&fakeBundleVerifier{},
					ctl,
					nil,
				)

				stdout, _, exitCode, err := fn(ctx, map[string]string{
					"version":  "1.5.0",
					"checksum": hex.EncodeToString(sum[:]),
				})
				if exitCode != 1 {
					t.Errorf("exit code = %d, want 1", exitCode)
				}
				var result serviceUpgradeResult
				if err := json.Unmarshal([]byte(stdout), &result); err != nil {
					t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
				}
				if result.Status != "upgraded_restart_failed" {
					t.Errorf("status = %q, want %q", result.Status, "upgraded_restart_failed")
				}
				if want := "binary replaced, restart failed: " + ctl.err.Error(); result.Message != want {
					t.Errorf("message = %q, want %q", result.Message, want)
				}
				// The steps ahead of the restart do not watch the context, so the
				// binary is replaced before the stop is noticed.
				if got, readErr := os.ReadFile(path); readErr != nil || !bytes.Equal(got, newBinary) {
					t.Errorf("binary = %q (%v), want the new bytes", got, readErr)
				}
				return err
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call(t)
			if !errors.Is(err, stop) {
				t.Fatalf("err = %v, want one wrapping %v", err, stop)
			}
			if want := tc.prefix + stop.Error(); err.Error() != want {
				t.Errorf("err = %q, want %q", err.Error(), want)
			}
		})
	}
}

// A stop that cuts no call short leaves a complete collection, so it is
// reported as one: with both listings off and no reader, nothing in the run
// takes the context.
func TestBuiltinDiagnosticsCollect_CancelledWithNothingCutShort(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	stdout, _, exitCode, err := DiagnosticsCollect(nil)(ctx, map[string]string{
		"include_network":   "false",
		"include_processes": "false",
	})
	if err != nil {
		t.Fatalf("DiagnosticsCollect() err = %v, want nil", err)
	}
	if exitCode != 0 {
		t.Fatalf("DiagnosticsCollect() exit code = %d, want 0", exitCode)
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
	}
}

// TestBuiltinDiagnosticsCollect_ReaderCutShort covers the third source a stop
// can cut short, the platform reader, with both listings off so the reader is
// the only call that takes the context.
func TestBuiltinDiagnosticsCollect_ReaderCutShort(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("/proc fills memory_total and load_avg before the reader is consulted")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reader := &stubSystemReader{err: fmt.Errorf("metrics: system: %w", context.Canceled)}

	stdout, _, exitCode, err := DiagnosticsCollect(reader)(ctx, map[string]string{
		"include_network":   "false",
		"include_processes": "false",
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("DiagnosticsCollect() err = %v, want one wrapping context.Canceled", err)
	}
	if got, want := err.Error(), "diagnostics collect: context canceled"; got != want {
		t.Errorf("DiagnosticsCollect() err = %q, want %q", got, want)
	}
	if exitCode != 1 {
		t.Errorf("DiagnosticsCollect() exit code = %d, want 1", exitCode)
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not the partial JSON: %v\nstdout: %s", err, stdout)
	}
}

// fakePinnedReleases pins version to fetcher and sha256, and no other
// version.
type fakePinnedReleases struct {
	version string
	fetcher ReleaseFetcher
	sha256  string
}

func (p *fakePinnedReleases) Pinned(version string) (ReleaseFetcher, string, bool) {
	if version != p.version {
		return nil, "", false
	}
	return p.fetcher, p.sha256, true
}

// pinnedUpgrade is a service.upgrade of version 9.9.7, which the state pull
// pins to the mirror fetcher, beside a channel fetcher that must not be
// used.
type pinnedUpgrade struct {
	newBinary []byte
	sum       string
	path      string
	channel   *fakeReleaseFetcher
	mirror    *fakeReleaseFetcher
	verifier  *fakeBundleVerifier
	fn        BuiltinFunc
}

func newPinnedUpgrade(t *testing.T) *pinnedUpgrade {
	t.Helper()
	u := &pinnedUpgrade{newBinary: []byte("pinned-plexd-binary-bytes")}
	digest := sha256.Sum256(u.newBinary)
	u.sum = hex.EncodeToString(digest[:])
	u.path = upgradeSeamFile(t, []byte("old binary"))
	u.channel = &fakeReleaseFetcher{binaryErr: errors.New("the channel must not be used"), bundleErr: errors.New("the channel must not be used")}
	u.mirror = &fakeReleaseFetcher{binary: u.newBinary, bundle: []byte(`{"bundle":"pinned"}`)}
	u.verifier = &fakeBundleVerifier{}
	u.fn = ServiceUpgrade(u.channel, &fakePinnedReleases{version: "9.9.7", fetcher: u.mirror, sha256: u.sum},
		u.verifier, &fakeServiceController{available: false}, nil)
	return u
}

// run dispatches the upgrade with params and decodes its result.
func (u *pinnedUpgrade) run(t *testing.T, params map[string]string) (serviceUpgradeResult, int, error) {
	t.Helper()
	stdout, _, exitCode, err := u.fn(context.Background(), params)
	var result serviceUpgradeResult
	if err == nil {
		if jerr := json.Unmarshal([]byte(stdout), &result); jerr != nil {
			t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", jerr, stdout)
		}
	}
	return result, exitCode, err
}

// wantBinary fails t unless the binary at the seam path holds want.
func (u *pinnedUpgrade) wantBinary(t *testing.T, want []byte) {
	t.Helper()
	got, err := os.ReadFile(u.path)
	if err != nil {
		t.Fatalf("read binary: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("binary = %q, want %q", got, want)
	}
}

// A dispatch of only the version the pull pins takes the binary and the
// bundle from the mirror, verifies the bundle against the pinned SHA-256,
// never touches the channel, and replaces the binary.
func TestBuiltinServiceUpgrade_PinnedVersionOnly(t *testing.T) {
	u := newPinnedUpgrade(t)
	result, exitCode, err := u.run(t, map[string]string{"version": "9.9.7"})
	if err != nil || exitCode != 0 || result.Status != "upgraded_restart_pending" {
		t.Fatalf("upgrade = %+v, exit %d, %v, want upgraded_restart_pending, exit 0", result, exitCode, err)
	}
	if !u.mirror.binaryCalled || !u.mirror.bundleCalled {
		t.Errorf("mirror calls: binary %v, bundle %v, want both", u.mirror.binaryCalled, u.mirror.bundleCalled)
	}
	if u.channel.binaryCalled || u.channel.bundleCalled {
		t.Errorf("channel calls: binary %v, bundle %v, want none", u.channel.binaryCalled, u.channel.bundleCalled)
	}
	if u.verifier.gotHex != u.sum {
		t.Errorf("verifier digest = %q, want the pinned %q", u.verifier.gotHex, u.sum)
	}
	u.wantBinary(t, u.newBinary)
}

// A dispatched checksum equal to the pinned SHA-256 upgrades, with and
// without the sha256: prefix.
func TestBuiltinServiceUpgrade_PinnedWithTheSameChecksum(t *testing.T) {
	for name, prefix := range map[string]string{"bare": "", "with sha256:": "sha256:"} {
		t.Run(name, func(t *testing.T) {
			u := newPinnedUpgrade(t)
			result, exitCode, err := u.run(t, map[string]string{"version": "9.9.7", "checksum": prefix + u.sum})
			if err != nil || exitCode != 0 || result.Status != "upgraded_restart_pending" {
				t.Fatalf("upgrade = %+v, exit %d, %v, want upgraded_restart_pending, exit 0", result, exitCode, err)
			}
			u.wantBinary(t, u.newBinary)
		})
	}
}

// A dispatched checksum that differs from the pinned SHA-256 returns
// checksum_mismatch before the executable is resolved or anything is
// downloaded.
func TestBuiltinServiceUpgrade_PinnedChecksumDiffers(t *testing.T) {
	u := newPinnedUpgrade(t)
	resolved := false
	seam := resolveExecutable
	resolveExecutable = func() (string, error) {
		resolved = true
		return seam()
	}
	t.Cleanup(func() { resolveExecutable = seam })

	other := strings.Repeat("0", 64)
	result, exitCode, err := u.run(t, map[string]string{"version": "9.9.7", "checksum": "sha256:" + other})
	if err != nil || exitCode != 1 || result.Status != "checksum_mismatch" {
		t.Fatalf("upgrade = %+v, exit %d, %v, want checksum_mismatch, exit 1", result, exitCode, err)
	}
	if want := "dispatched checksum " + other + " differs from the pinned release's " + u.sum; result.Message != want {
		t.Errorf("message = %q, want %q", result.Message, want)
	}
	if resolved {
		t.Error("the executable was resolved before the checksums were compared")
	}
	if u.mirror.binaryCalled || u.mirror.bundleCalled || u.channel.binaryCalled || u.channel.bundleCalled {
		t.Error("a fetcher was called for a checksum that differs from the pinned one")
	}
	assertNoUpgradeTempFiles(t, filepath.Dir(u.path))
	u.wantBinary(t, []byte("old binary"))
}

// A mirror binary whose digest differs from the pinned SHA-256 returns
// checksum_mismatch and leaves the binary untouched.
func TestBuiltinServiceUpgrade_PinnedBinaryDigestDiffers(t *testing.T) {
	u := newPinnedUpgrade(t)
	u.mirror.binary = []byte("a tampered binary")
	digest := sha256.Sum256(u.mirror.binary)
	result, exitCode, err := u.run(t, map[string]string{"version": "9.9.7"})
	if err != nil || exitCode != 1 || result.Status != "checksum_mismatch" {
		t.Fatalf("upgrade = %+v, exit %d, %v, want checksum_mismatch, exit 1", result, exitCode, err)
	}
	if want := "expected " + u.sum + ", got " + hex.EncodeToString(digest[:]); result.Message != want {
		t.Errorf("message = %q, want %q", result.Message, want)
	}
	if u.mirror.bundleCalled {
		t.Error("the bundle was fetched for a binary whose digest differs")
	}
	assertNoUpgradeTempFiles(t, filepath.Dir(u.path))
	u.wantBinary(t, []byte("old binary"))
}

// A mirror bundle that fails verification returns
// bundle_verification_failed.
func TestBuiltinServiceUpgrade_PinnedBundleFailsVerification(t *testing.T) {
	u := newPinnedUpgrade(t)
	u.verifier.err = errors.New("upgrade: verify bundle: certificate identity mismatch")
	result, exitCode, err := u.run(t, map[string]string{"version": "9.9.7"})
	if err != nil || exitCode != 1 || result.Status != "bundle_verification_failed" {
		t.Fatalf("upgrade = %+v, exit %d, %v, want bundle_verification_failed, exit 1", result, exitCode, err)
	}
	u.wantBinary(t, []byte("old binary"))
}

// A cold mirror's 502 fails the run with the *api.APIError inside
// "download binary: ", and leaves the binary untouched.
func TestBuiltinServiceUpgrade_PinnedMirrorUnavailable(t *testing.T) {
	u := newPinnedUpgrade(t)
	cold := &api.APIError{StatusCode: 502, Code: "plexd_download_upstream_unavailable", Message: "the upstream release is unavailable"}
	u.mirror.binaryErr = cold
	_, exitCode, err := u.run(t, map[string]string{"version": "9.9.7"})
	if err == nil || exitCode != 1 || !strings.HasPrefix(err.Error(), "download binary: ") {
		t.Fatalf("upgrade = exit %d, %v, want exit 1 and an error starting with \"download binary: \"", exitCode, err)
	}
	var apiErr *api.APIError
	if !errors.As(err, &apiErr) || apiErr != cold {
		t.Errorf("errors.As(err) = %v, want the mirror's *api.APIError", apiErr)
	}
	u.wantBinary(t, []byte("old binary"))
}

// Without a pinned release, from a lookup that pins another version or
// without a lookup at all, the checksum stays required.
func TestBuiltinServiceUpgrade_NotPinnedNeedsTheChecksum(t *testing.T) {
	for name, pinned := range map[string]PinnedReleases{
		"another version pinned": &fakePinnedReleases{version: "9.9.6"},
		"no lookup":              nil,
	} {
		t.Run(name, func(t *testing.T) {
			fn := ServiceUpgrade(nil, pinned, nil, nil, nil)
			_, _, exitCode, err := fn(context.Background(), map[string]string{"version": "9.9.7"})
			if exitCode != 1 || err == nil || err.Error() != "missing required parameter: checksum" {
				t.Errorf("upgrade = exit %d, %v, want exit 1 and \"missing required parameter: checksum\"", exitCode, err)
			}
		})
	}
}

// fakeUpgradeHelper is an UpgradeHelper over a stage directory of the test's
// own. Install records what the stage holds at that moment and returns err.
type fakeUpgradeHelper struct {
	available bool
	stageDir  string
	err       error

	installCalls int
	stagedBinary []byte
	stagedBundle []byte
	stagedNames  []string
}

func (h *fakeUpgradeHelper) Available() bool  { return h.available }
func (h *fakeUpgradeHelper) StageDir() string { return h.stageDir }

func (h *fakeUpgradeHelper) Install() error {
	h.installCalls++
	h.stagedBinary, _ = os.ReadFile(filepath.Join(h.stageDir, upgrade.StagedBinaryName))
	h.stagedBundle, _ = os.ReadFile(filepath.Join(h.stageDir, upgrade.StagedBundleName))
	entries, _ := os.ReadDir(h.stageDir)
	for _, entry := range entries {
		h.stagedNames = append(h.stagedNames, entry.Name())
	}
	return h.err
}

// nilSafeUpgradeHelper answers Available false on a nil receiver, as the nil
// *packaging.UpgradeHelper of macOS and Windows does. Install would panic on
// a nil receiver, so a call to it fails the test.
type nilSafeUpgradeHelper struct{ installCalls int }

func (h *nilSafeUpgradeHelper) Available() bool  { return h != nil }
func (h *nilSafeUpgradeHelper) StageDir() string { return "" }

func (h *nilSafeUpgradeHelper) Install() error {
	h.installCalls++
	return nil
}

// newStagedHelper returns an available helper whose stage directory does not
// exist yet, so ServiceUpgrade has to create it.
func newStagedHelper(t *testing.T) *fakeUpgradeHelper {
	t.Helper()
	return &fakeUpgradeHelper{available: true, stageDir: filepath.Join(t.TempDir(), "upgrade")}
}

// assertStageEmpty fails unless the stage directory has no entry.
func assertStageEmpty(t *testing.T, stageDir string) {
	t.Helper()
	entries, err := os.ReadDir(stageDir)
	if err != nil {
		t.Fatalf("read stage directory: %v", err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Errorf("stage directory holds %v, want it empty", names)
	}
}

// assertBinaryUnchanged fails unless the file at path still holds want.
func assertBinaryUnchanged(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read binary at the seam: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("binary at the seam = %q, want it untouched (%q)", got, want)
	}
}

// decodeUpgradeResult decodes a ServiceUpgrade stdout.
func decodeUpgradeResult(t *testing.T, stdout string) serviceUpgradeResult {
	t.Helper()
	var result serviceUpgradeResult
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout)
	}
	return result
}

func TestBuiltinServiceUpgrade_StagedInstallsThroughTheHelper(t *testing.T) {
	newBinary := []byte("staged-plexd-binary-bytes")
	bundle := []byte(`{"bundle":"staged"}`)
	sum := sha256.Sum256(newBinary)
	checksum := hex.EncodeToString(sum[:])

	for _, tc := range []struct {
		name         string
		ctl          *fakeServiceController
		wantStatus   string
		wantRestarts int
	}{
		{"service manager unavailable", &fakeServiceController{available: false}, "upgraded_restart_pending", 0},
		{"restart succeeds", &fakeServiceController{available: true}, "upgraded", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := upgradeSeamFile(t, []byte("old binary"))
			helper := newStagedHelper(t)
			verifier := &fakeBundleVerifier{}
			fn := ServiceUpgrade(&fakeReleaseFetcher{binary: newBinary, bundle: bundle}, nil, verifier, tc.ctl, helper)

			stdout, _, exitCode, err := fn(context.Background(), map[string]string{"version": "1.5.0", "checksum": checksum})
			if err != nil || exitCode != 0 {
				t.Fatalf("upgrade = exit %d, %v, want exit 0 and no error", exitCode, err)
			}
			if got := decodeUpgradeResult(t, stdout).Status; got != tc.wantStatus {
				t.Errorf("status = %q, want %q", got, tc.wantStatus)
			}
			if helper.installCalls != 1 {
				t.Fatalf("Install called %d times, want 1", helper.installCalls)
			}
			if !bytes.Equal(helper.stagedBinary, newBinary) {
				t.Errorf("staged binary at Install = %q, want the fetched bytes %q", helper.stagedBinary, newBinary)
			}
			if !bytes.Equal(helper.stagedBundle, bundle) {
				t.Errorf("staged bundle at Install = %q, want the fetched bundle %q", helper.stagedBundle, bundle)
			}
			if verifier.calls != 1 || verifier.gotHex != checksum {
				t.Errorf("verifier saw %d calls with %q, want 1 with %q", verifier.calls, verifier.gotHex, checksum)
			}
			if tc.ctl.calls != tc.wantRestarts {
				t.Errorf("Restart called %d times, want %d", tc.ctl.calls, tc.wantRestarts)
			}
			assertBinaryUnchanged(t, path, []byte("old binary"))
			assertStageEmpty(t, helper.stageDir)
			if runtime.GOOS != "windows" {
				info, err := os.Stat(helper.stageDir)
				if err != nil {
					t.Fatalf("stat stage directory: %v", err)
				}
				if info.Mode().Perm() != 0o700 {
					t.Errorf("stage directory mode = %o, want 0700", info.Mode().Perm())
				}
			}
		})
	}
}

func TestBuiltinServiceUpgrade_StagedHelperFails(t *testing.T) {
	newBinary := []byte("staged-plexd-binary-bytes")
	sum := sha256.Sum256(newBinary)
	path := upgradeSeamFile(t, []byte("old binary"))
	helper := newStagedHelper(t)
	helper.err = errors.New("packaging: systemctl start: Job for plexd-upgrade-helper.service failed because the control process exited with error code.\n" +
		`See "systemctl status plexd-upgrade-helper.service" and "journalctl -xeu plexd-upgrade-helper.service" for details.: exit status 1`)
	ctl := &fakeServiceController{available: true}
	fn := ServiceUpgrade(&fakeReleaseFetcher{binary: newBinary, bundle: []byte(`{"bundle":true}`)}, nil, &fakeBundleVerifier{}, ctl, helper)

	_, _, exitCode, err := fn(context.Background(), map[string]string{"version": "1.5.0", "checksum": hex.EncodeToString(sum[:])})
	if exitCode != 1 {
		t.Errorf("exit code = %d, want 1", exitCode)
	}
	if err == nil || !strings.HasPrefix(err.Error(), "replace binary: upgrade helper:") {
		t.Fatalf("error = %v, want one that starts with 'replace binary: upgrade helper:'", err)
	}
	if !errors.Is(err, helper.err) {
		t.Errorf("error = %v, want it to wrap the helper's", err)
	}
	if ctl.calls != 0 {
		t.Errorf("Restart called %d times, want 0", ctl.calls)
	}
	assertBinaryUnchanged(t, path, []byte("old binary"))
	assertStageEmpty(t, helper.stageDir)
}

func TestBuiltinServiceUpgrade_StagedChecksumMismatch(t *testing.T) {
	path := upgradeSeamFile(t, []byte("old binary"))
	helper := newStagedHelper(t)
	fetcher := &fakeReleaseFetcher{binary: []byte{}}
	fn := ServiceUpgrade(fetcher, nil, &fakeBundleVerifier{}, &fakeServiceController{available: true}, helper)

	stdout, _, exitCode, err := fn(context.Background(), map[string]string{"version": "1.5.0", "checksum": strings.Repeat("ab", 32)})
	if err != nil || exitCode != 1 {
		t.Fatalf("upgrade = exit %d, %v, want exit 1 and no error", exitCode, err)
	}
	if got := decodeUpgradeResult(t, stdout).Status; got != "checksum_mismatch" {
		t.Errorf("status = %q, want checksum_mismatch", got)
	}
	if helper.installCalls != 0 {
		t.Errorf("Install called %d times, want 0", helper.installCalls)
	}
	if fetcher.bundleCalled {
		t.Error("FetchBundle must not be called on a checksum mismatch")
	}
	assertBinaryUnchanged(t, path, []byte("old binary"))
	assertStageEmpty(t, helper.stageDir)
}

func TestBuiltinServiceUpgrade_StagedBundleVerificationFailed(t *testing.T) {
	newBinary := []byte("candidate binary")
	sum := sha256.Sum256(newBinary)
	path := upgradeSeamFile(t, []byte("old binary"))
	helper := newStagedHelper(t)
	verifier := &fakeBundleVerifier{err: errors.New("upgrade: verify bundle: untrusted signer")}
	fn := ServiceUpgrade(&fakeReleaseFetcher{binary: newBinary, bundle: []byte(`{"bundle":true}`)}, nil, verifier, &fakeServiceController{available: true}, helper)

	stdout, _, exitCode, err := fn(context.Background(), map[string]string{"version": "1.5.0", "checksum": hex.EncodeToString(sum[:])})
	if err != nil || exitCode != 1 {
		t.Fatalf("upgrade = exit %d, %v, want exit 1 and no error", exitCode, err)
	}
	if got := decodeUpgradeResult(t, stdout).Status; got != "bundle_verification_failed" {
		t.Errorf("status = %q, want bundle_verification_failed", got)
	}
	if helper.installCalls != 0 {
		t.Errorf("Install called %d times, want 0", helper.installCalls)
	}
	assertBinaryUnchanged(t, path, []byte("old binary"))
	assertStageEmpty(t, helper.stageDir)
}

func TestBuiltinServiceUpgrade_StagedSweepsTheStageDirectory(t *testing.T) {
	newBinary := []byte("staged-plexd-binary-bytes")
	sum := sha256.Sum256(newBinary)
	upgradeSeamFile(t, []byte("old binary"))
	helper := newStagedHelper(t)

	// What a killed upgrade left: a partial download, a stale stage and a
	// directory.
	if err := os.MkdirAll(filepath.Join(helper.stageDir, "leftover", "nested"), 0o700); err != nil {
		t.Fatalf("create leftover directory: %v", err)
	}
	for name, content := range map[string]string{
		".plexd-upgrade-orphaned":      "partial download",
		upgrade.StagedBinaryName:       "stale staged binary",
		upgrade.StagedBundleName:       "stale staged bundle",
		filepath.Join("leftover", "x"): "leftover file",
	} {
		if err := os.WriteFile(filepath.Join(helper.stageDir, name), []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	fn := ServiceUpgrade(&fakeReleaseFetcher{binary: newBinary, bundle: []byte(`{"bundle":true}`)}, nil, &fakeBundleVerifier{}, &fakeServiceController{available: false}, helper)

	if _, _, exitCode, err := fn(context.Background(), map[string]string{"version": "1.5.0", "checksum": hex.EncodeToString(sum[:])}); err != nil || exitCode != 0 {
		t.Fatalf("upgrade = exit %d, %v, want exit 0 and no error", exitCode, err)
	}
	want := []string{upgrade.StagedBinaryName, upgrade.StagedBundleName}
	if fmt.Sprint(helper.stagedNames) != fmt.Sprint(want) {
		t.Errorf("stage directory at Install holds %v, want %v", helper.stagedNames, want)
	}
	if !bytes.Equal(helper.stagedBinary, newBinary) {
		t.Errorf("staged binary at Install = %q, want the fetched bytes", helper.stagedBinary)
	}
}

func TestBuiltinServiceUpgrade_StageDirCannotBeCreated(t *testing.T) {
	path := upgradeSeamFile(t, []byte("old binary"))
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("a regular file"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	helper := &fakeUpgradeHelper{available: true, stageDir: filepath.Join(file, "upgrade")}
	fetcher := &fakeReleaseFetcher{binary: []byte("unused"), bundle: []byte(`{"bundle":true}`)}
	fn := ServiceUpgrade(fetcher, nil, &fakeBundleVerifier{}, &fakeServiceController{available: true}, helper)

	_, _, exitCode, err := fn(context.Background(), map[string]string{"version": "1.5.0", "checksum": strings.Repeat("ab", 32)})
	if exitCode != 1 {
		t.Errorf("exit code = %d, want 1", exitCode)
	}
	if err == nil || !strings.HasPrefix(err.Error(), "create stage directory:") {
		t.Fatalf("error = %v, want one that starts with 'create stage directory:'", err)
	}
	if fetcher.binaryCalled || fetcher.bundleCalled {
		t.Error("the fetcher must not be called when the stage directory cannot be created")
	}
	if helper.installCalls != 0 {
		t.Errorf("Install called %d times, want 0", helper.installCalls)
	}
	assertBinaryUnchanged(t, path, []byte("old binary"))
}

func TestBuiltinServiceUpgrade_HelperUnavailableReplacesInPlace(t *testing.T) {
	newBinary := []byte("brand-new-plexd-binary-bytes")
	sum := sha256.Sum256(newBinary)
	checksum := hex.EncodeToString(sum[:])

	unavailable := &fakeUpgradeHelper{available: false}
	var nilHelper *nilSafeUpgradeHelper
	for _, tc := range []struct {
		name   string
		helper UpgradeHelper
	}{
		{"Available is false", unavailable},
		{"nil pointer whose Available answers false", nilHelper},
	} {
		t.Run(tc.name, func(t *testing.T) {
			unavailable.stageDir = filepath.Join(t.TempDir(), "upgrade")
			path := upgradeSeamFile(t, []byte("old binary"))
			fn := ServiceUpgrade(&fakeReleaseFetcher{binary: newBinary, bundle: []byte(`{"bundle":true}`)}, nil, &fakeBundleVerifier{}, &fakeServiceController{available: false}, tc.helper)

			stdout, _, exitCode, err := fn(context.Background(), map[string]string{"version": "1.5.0", "checksum": checksum})
			if err != nil || exitCode != 0 {
				t.Fatalf("upgrade = exit %d, %v, want exit 0 and no error", exitCode, err)
			}
			if got := decodeUpgradeResult(t, stdout).Status; got != "upgraded_restart_pending" {
				t.Errorf("status = %q, want upgraded_restart_pending", got)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read replaced binary: %v", err)
			}
			if !bytes.Equal(got, newBinary) {
				t.Errorf("binary at the seam = %q, want it replaced in place with %q", got, newBinary)
			}
			assertNoUpgradeTempFiles(t, filepath.Dir(path))
			if unavailable.installCalls != 0 {
				t.Errorf("Install called %d times, want 0", unavailable.installCalls)
			}
			if _, err := os.Stat(unavailable.stageDir); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("stage directory was created: Stat error = %v", err)
			}
		})
	}
}
