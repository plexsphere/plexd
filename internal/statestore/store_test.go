package statestore

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/uplink"
	"github.com/plexsphere/plexd/internal/wireguard"
)

const testNodeID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3"

// syncBuffer is a log sink safe for the test to read.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// newTestStore returns a Store for testNodeID under dir with a clock the test
// moves and a log it reads.
func newTestStore(dir string) (*Store, *syncBuffer, *time.Time) {
	logs := &syncBuffer{}
	s := New(dir, testNodeID, slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	clock := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }
	return s, logs, &clock
}

// fullPull returns a pull with every block the store keeps.
func fullPull() *api.NodeStateSnapshot {
	return &api.NodeStateSnapshot{
		Peers: []api.SnapshotPeer{
			{NodeID: "peer-a", MeshIP: "10.99.0.2", PublicKey: "pk-a", Endpoint: "198.51.100.7:51820", RoutedSubnets: []string{"10.50.0.0/16"}},
			{NodeID: "peer-b", MeshIP: "10.99.0.3", PublicKey: "pk-b"},
		},
		Policy: &api.PolicySnapshot{
			RevisionID:  "rev-1",
			Fingerprint: "fp-1",
			Rules:       []api.PolicyRule{{Protocol: "tcp", SourceCIDR: "10.99.0.0/24", DestinationCIDR: "10.99.0.0/24", Ports: &api.PortRange{From: 22, To: 22}}},
		},
		Bridge: &api.BridgeSnapshot{
			UserAccess: &api.UserAccessConfig{Enabled: true, Providers: []api.UserAccessProvider{{ID: "ua-1"}}},
		},
		Secrets:          &[]api.NodeStateSecret{{Name: "s2s-psk", Version: 3}},
		SharedSubnets:    []api.NodeStateSharedSubnet{{Subnet: "10.20.0.0/16", Bridges: []string{"peer-a", "peer-b"}}},
		FailureDetection: json.RawMessage(`{"detect_after_seconds":20}`),
		Area:             testArea(),
		DNS:              &api.NodeStateDNS{SearchDomain: "app.internal"},
		Executions:       []api.NodeStateExecution{{ExecutionID: "exec-1"}},
	}
}

// testArea returns an area block with one route through peer-a, then peer-b.
func testArea() *api.NodeStateArea {
	return &api.NodeStateArea{
		ID:     "area-a",
		Border: true,
		Routes: []api.NodeStateAreaRoute{
			{AreaID: "area-b", Prefixes: []string{"10.61.0.0/16", "10.99.0.9/32"}, Via: []string{"peer-a", "peer-b"}},
		},
	}
}

// twoSealed returns two sealed PSKs.
func twoSealed() []wireguard.SealedEdgePSK {
	return []wireguard.SealedEdgePSK{
		{PeerNodeID: "peer-a", PublicKey: "pk-a", Epoch: "e1", Envelope: bytes.Repeat([]byte{0xa1}, api.EdgePSKEnvelopeSize)},
		{PeerNodeID: "peer-b", PublicKey: "pk-b", Epoch: "e2", Envelope: bytes.Repeat([]byte{0xb2}, api.EdgePSKEnvelopeSize)},
	}
}

func readFile(t *testing.T, dir string) File {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatalf("read the stored state: %v", err)
	}
	var f File
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("decode the stored state: %v", err)
	}
	return f
}

func writeRaw(t *testing.T, dir, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A pull with every stored block and two sealed PSKs goes through the
// observer and comes back from Load, in a file of mode 0600.
func TestStore_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, _, clock := newTestStore(dir)
	pull := fullPull()

	s.Observer(twoSealed, nil, nil, func() int64 { return 3600 })(context.Background(), pull)

	got, err := New(dir, testNodeID, slog.New(slog.DiscardHandler)).Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	want := &File{
		Version:          Version,
		NodeID:           testNodeID,
		SavedAt:          *clock,
		MaxAgeSeconds:    3600,
		Peers:            pull.Peers,
		Policy:           pull.Policy,
		Bridge:           pull.Bridge,
		DeviceRules:      true,
		Secrets:          pull.Secrets,
		SharedSubnets:    pull.SharedSubnets,
		FailureDetection: pull.FailureDetection,
		EdgePSKs:         twoSealed(),
		Area:             pull.Area,
	}
	if !reflect.DeepEqual(got, want) {
		gotJSON, _ := json.Marshal(got)
		wantJSON, _ := json.Marshal(want)
		t.Errorf("Load() =\n%s\nwant\n%s", gotJSON, wantJSON)
	}
	raw, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	for _, block := range []string{`"dns"`, `"executions"`, `"sessions"`, `"state"`, `"reports"`} {
		if bytes.Contains(raw, []byte(block)) {
			t.Errorf("the stored state carries %s, a block the store does not keep", block)
		}
	}

	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("file mode = %o, want 600", mode)
	}
}

// Load names a missing file, another node's file, and a file it cannot read,
// and removes none of them.
func TestStore_LoadErrors(t *testing.T) {
	tests := []struct {
		name    string
		content *string
		want    error
		wrapped bool
	}{
		{name: "missing", want: ErrNoState},
		{name: "another node", content: new(`{"version":1,"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff","saved_at":"2026-11-28T12:00:00Z","peers":[],"policy":null,"bridge":null,"shared_subnets":null}`), want: ErrForeign},
		{name: "truncated", content: new(`{"version":1,"node_id":"` + testNodeID + `","peers":[`), wrapped: true},
		{name: "empty", content: new(""), wrapped: true},
		{name: "not JSON", content: new("not json"), wrapped: true},
		{name: "version 2", content: new(`{"version":2,"node_id":"` + testNodeID + `","peers":[]}`), wrapped: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if tt.content != nil {
				writeRaw(t, dir, *tt.content)
			}
			s, _, _ := newTestStore(dir)

			f, err := s.Load()
			if f != nil {
				t.Errorf("Load() file = %+v, want nil", f)
			}
			switch {
			case tt.wrapped:
				if err == nil || !strings.HasPrefix(err.Error(), "statestore: load: ") {
					t.Errorf("Load() error = %v, want one wrapped as statestore: load: ...", err)
				}
				for _, sentinel := range []error{ErrNoState, ErrForeign, ErrInterrupted} {
					if errors.Is(err, sentinel) {
						t.Errorf("Load() error = %v, want none of the sentinels", err)
					}
				}
			case !errors.Is(err, tt.want):
				t.Errorf("Load() error = %v, want %v", err, tt.want)
			}
			if tt.content != nil {
				if _, err := os.Stat(filepath.Join(dir, FileName)); err != nil {
					t.Errorf("the stored state is gone after Load: %v", err)
				}
			}
		})
	}
}

// The restore marker makes Load return ErrInterrupted and remove both files.
func TestStore_LoadAfterAnInterruptedRestore(t *testing.T) {
	dir := t.TempDir()
	s, _, _ := newTestStore(dir)
	s.Observer(nil, nil, nil, nil)(context.Background(), fullPull())
	if err := s.BeginRestore(); err != nil {
		t.Fatalf("BeginRestore() error = %v", err)
	}

	_, err := New(dir, testNodeID, slog.New(slog.DiscardHandler)).Load()
	if !errors.Is(err, ErrInterrupted) {
		t.Fatalf("Load() error = %v, want ErrInterrupted", err)
	}
	for _, name := range []string{FileName, MarkerName} {
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s after Load: %v, want it removed", name, err)
		}
	}
}

// EndRestore removes the marker, so the next Load reads the file again.
func TestStore_EndRestore(t *testing.T) {
	dir := t.TempDir()
	s, _, _ := newTestStore(dir)
	s.Observer(nil, nil, nil, nil)(context.Background(), fullPull())
	if err := s.BeginRestore(); err != nil {
		t.Fatal(err)
	}
	if err := s.EndRestore(); err != nil {
		t.Fatalf("EndRestore() error = %v", err)
	}
	if err := s.EndRestore(); err != nil {
		t.Errorf("EndRestore() without a marker = %v, want nil", err)
	}
	if _, err := New(dir, testNodeID, slog.New(slog.DiscardHandler)).Load(); err != nil {
		t.Errorf("Load() after EndRestore = %v, want the file", err)
	}
}

// Without a limit two equal pulls write once; under a limit each pull
// rewrites the file with a later saved_at; and a pull with no peers and a
// null policy is stored as such.
func TestStore_WritesOnChangeOrUnderALimit(t *testing.T) {
	dir := t.TempDir()
	s, _, clock := newTestStore(dir)
	limit := int64(0)
	observe := s.Observer(nil, nil, nil, func() int64 { return limit })
	path := filepath.Join(dir, FileName)

	observe(context.Background(), fullPull())
	first := readFile(t, dir)
	*clock = clock.Add(time.Minute)
	if err := os.Chtimes(path, time.Unix(1, 0), time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	observe(context.Background(), fullPull())
	if got := readFile(t, dir); !got.SavedAt.Equal(first.SavedAt) {
		t.Errorf("saved_at after an equal pull without a limit = %v, want the first write's %v", got.SavedAt, first.SavedAt)
	}
	if info, err := os.Stat(path); err != nil || !info.ModTime().Equal(time.Unix(1, 0)) {
		t.Errorf("an equal pull without a limit rewrote the file (%v, %v)", info.ModTime(), err)
	}

	limit = 180
	for i := range 2 {
		*clock = clock.Add(time.Minute)
		observe(context.Background(), fullPull())
		got := readFile(t, dir)
		if !got.SavedAt.Equal(*clock) {
			t.Errorf("pull %d under a limit: saved_at = %v, want %v", i, got.SavedAt, *clock)
		}
		if got.MaxAgeSeconds != 180 {
			t.Errorf("pull %d under a limit: max_age_seconds = %d, want 180", i, got.MaxAgeSeconds)
		}
	}

	limit = 0
	observe(context.Background(), &api.NodeStateSnapshot{})
	got := readFile(t, dir)
	if len(got.Peers) != 0 || got.Policy != nil || got.Bridge != nil {
		t.Errorf("stored state after an empty pull = %+v, want no peers, no policy and no bridge", got)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"policy":null`)) || !bytes.Contains(raw, []byte(`"peers":null`)) {
		t.Errorf("stored state after an empty pull = %s, want peers and policy null", raw)
	}
}

// A pull without failure_detection keeps the stored block, also one Load
// read, and so does a pull with a null secrets block; a nil sealed callback
// stores no edge_psks.
func TestStore_CarriesFailureDetectionOver(t *testing.T) {
	dir := t.TempDir()
	s, _, _ := newTestStore(dir)
	s.Observer(nil, nil, nil, nil)(context.Background(), fullPull())

	restarted, _, _ := newTestStore(dir)
	if _, err := restarted.Load(); err != nil {
		t.Fatal(err)
	}
	observe := restarted.Observer(nil, nil, nil, nil)
	for _, raw := range []json.RawMessage{nil, json.RawMessage("null")} {
		pull := fullPull()
		pull.Peers = pull.Peers[:1]
		pull.FailureDetection = raw
		pull.Secrets = nil
		observe(context.Background(), pull)
		got := readFile(t, dir)
		if len(got.Peers) != 1 {
			t.Fatalf("failure_detection %q: the pull was not written (%d peers)", raw, len(got.Peers))
		}
		if string(got.FailureDetection) != `{"detect_after_seconds":20}` {
			t.Errorf("failure_detection %q: stored block = %s, want the earlier {\"detect_after_seconds\":20}", raw, got.FailureDetection)
		}
		if got.Secrets == nil || len(*got.Secrets) != 1 || (*got.Secrets)[0] != (api.NodeStateSecret{Name: "s2s-psk", Version: 3}) {
			t.Errorf("secrets after a pull with a null block = %v, want the earlier inventory [s2s-psk 3]", got.Secrets)
		}
		pull.Peers = nil
		observe(context.Background(), pull)
	}

	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(`"edge_psks"`)) {
		t.Errorf("a nil sealed callback stored edge_psks: %s", data)
	}
}

// The observer writes the area block a pull carries, and a pull with a nil
// block leaves the member out, also after a pull that carried one and after a
// restart whose Load read one: null is a state, so nothing carries over.
func TestStore_StoresTheAreaAsPulled(t *testing.T) {
	dir := t.TempDir()
	s, _, _ := newTestStore(dir)
	observe := s.Observer(nil, nil, nil, nil)
	path := filepath.Join(dir, FileName)
	rawFile := func() []byte {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	wantArea := `"area":{"id":"area-a","border":true,"routes":[{"area_id":"area-b","prefixes":["10.61.0.0/16","10.99.0.9/32"],"via":["peer-a","peer-b"]}]}`

	observe(context.Background(), fullPull())
	if raw := rawFile(); !bytes.Contains(raw, []byte(wantArea)) {
		t.Errorf("stored state after a pull with an area block = %s, want %s", raw, wantArea)
	}
	if got := readFile(t, dir); !reflect.DeepEqual(got.Area, testArea()) {
		t.Errorf("stored Area = %+v, want %+v", got.Area, testArea())
	}

	pull := fullPull()
	pull.Area = nil
	observe(context.Background(), pull)
	if raw := rawFile(); bytes.Contains(raw, []byte(`"area"`)) {
		t.Errorf("stored state after a pull with a nil area block = %s, want no area member", raw)
	}

	// A restarted store whose Load read an area block carries none over
	// either.
	observe(context.Background(), fullPull())
	restarted, _, _ := newTestStore(dir)
	loaded, err := restarted.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loaded.Area, testArea()) {
		t.Fatalf("Load() Area = %+v, want %+v", loaded.Area, testArea())
	}
	restarted.Observer(nil, nil, nil, nil)(context.Background(), pull)
	if raw := rawFile(); bytes.Contains(raw, []byte(`"area"`)) {
		t.Errorf("stored state after a restart and a pull with a nil area block = %s, want no area member", raw)
	}
}

// A file without the area member, such as one an earlier release wrote,
// loads with a nil Area.
func TestStore_LoadWithoutAnAreaMember(t *testing.T) {
	dir := t.TempDir()
	writeRaw(t, dir, `{"version":1,"node_id":"`+testNodeID+`","saved_at":"2026-11-28T12:00:00Z","peers":[{"node_id":"peer-a","mesh_ip":"10.99.0.2","public_key":"pk-a"}],"policy":null,"bridge":null,"shared_subnets":null}`)
	s, _, _ := newTestStore(dir)

	f, err := s.Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if f.Area != nil {
		t.Errorf("Load() Area = %+v, want nil", f.Area)
	}
	if len(f.Peers) != 1 {
		t.Errorf("Load() Peers = %+v, want the one stored peer", f.Peers)
	}
}

// A provider's device rules come back from Load as the pull carried them, an
// absent list as absent and an empty one as empty, and the file says that the
// release that wrote it knew the rules.
func TestStore_KeepsTheDeviceRulesAsPulled(t *testing.T) {
	dir := t.TempDir()
	s, _, _ := newTestStore(dir)
	pull := fullPull()
	pull.Bridge.UserAccess.Providers = []api.UserAccessProvider{
		{ID: "ua-absent", Slug: "contractors", Kind: api.UserAccessKindWireGuard},
		{ID: "ua-empty", Slug: "tailnet", Kind: api.UserAccessKindTailscale, Rules: []api.UserAccessRule{}},
		{ID: "ua-filled", Slug: "field-team", Kind: api.UserAccessKindWireGuard, Rules: []api.UserAccessRule{
			{DeviceID: "dev-1", Protocol: "tcp", DestinationCIDR: "10.42.0.7/32", Ports: &api.PortRange{From: 443, To: 443}, Log: true},
		}},
	}
	s.Observer(nil, nil, nil, nil)(context.Background(), pull)

	restarted, _, _ := newTestStore(dir)
	f, err := restarted.Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !reflect.DeepEqual(f.Bridge, pull.Bridge) {
		gotJSON, _ := json.Marshal(f.Bridge)
		wantJSON, _ := json.Marshal(pull.Bridge)
		t.Errorf("Load() Bridge =\n%s\nwant\n%s", gotJSON, wantJSON)
	}
	raw, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"device_rules":true`,
		`{"id":"ua-absent","slug":"contractors","kind":"wireguard"}`,
		`{"id":"ua-empty","slug":"tailnet","kind":"tailscale","rules":[]}`,
		`"rules":[{"device_id":"dev-1","protocol":"tcp","destination_cidr":"10.42.0.7/32","ports":{"from":443,"to":443},"log":true}]`,
	} {
		if !bytes.Contains(raw, []byte(want)) {
			t.Errorf("the stored state holds no %s: %s", want, raw)
		}
	}
}

// A file without device_rules comes from a release that dropped the rules, so
// it cannot say whether the pull carried any: Load gives each provider without
// rules an empty list, which allows nothing, whatever its kind. A file without
// a provider to close loads as it is.
func TestStore_LoadClosesTheProvidersOfAnEarlierRelease(t *testing.T) {
	tests := []struct {
		name string
		// bridge is the file's bridge member and the comma after it.
		bridge string
		want   *api.BridgeSnapshot
	}{
		{
			name:   "providers without rules",
			bridge: `"bridge":{"relay":null,"user_access":{"enabled":true,"providers":[{"id":"ua-1","slug":"field-team","kind":"wireguard","listen_port":51821},{"id":"ua-2","slug":"tailnet","kind":"tailscale","auth_secret_name":"ts-join"}]},"ingress":null,"site_to_site":null,"desktop_relay":null},`,
			want: &api.BridgeSnapshot{UserAccess: &api.UserAccessConfig{Enabled: true, Providers: []api.UserAccessProvider{
				{ID: "ua-1", Slug: "field-team", Kind: api.UserAccessKindWireGuard, ListenPort: 51821, Rules: []api.UserAccessRule{}},
				{ID: "ua-2", Slug: "tailnet", Kind: api.UserAccessKindTailscale, AuthSecretName: "ts-join", Rules: []api.UserAccessRule{}},
			}}},
		},
		{
			name:   "a provider with rules keeps them",
			bridge: `"bridge":{"user_access":{"enabled":true,"providers":[{"id":"ua-1","slug":"field-team","kind":"wireguard","rules":[{"protocol":"icmp","destination_cidr":"10.42.0.0/16"}]}]}},`,
			want: &api.BridgeSnapshot{UserAccess: &api.UserAccessConfig{Enabled: true, Providers: []api.UserAccessProvider{
				{ID: "ua-1", Slug: "field-team", Kind: api.UserAccessKindWireGuard, Rules: []api.UserAccessRule{{Protocol: "icmp", DestinationCIDR: "10.42.0.0/16"}}},
			}}},
		},
		{
			name:   "providers null",
			bridge: `"bridge":{"user_access":{"enabled":true,"providers":null}},`,
			want:   &api.BridgeSnapshot{UserAccess: &api.UserAccessConfig{Enabled: true}},
		},
		{name: "user_access null", bridge: `"bridge":{"relay":null,"user_access":null},`, want: &api.BridgeSnapshot{}},
		{name: "no user_access", bridge: `"bridge":{"relay":null},`, want: &api.BridgeSnapshot{}},
		{name: "bridge null", bridge: `"bridge":null,`},
		{name: "no bridge"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeRaw(t, dir, `{"version":1,"node_id":"`+testNodeID+`","saved_at":"2026-11-28T12:00:00Z","peers":[],"policy":null,`+tt.bridge+`"shared_subnets":null}`)
			s, _, _ := newTestStore(dir)

			f, err := s.Load()
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if !reflect.DeepEqual(f.Bridge, tt.want) {
				gotJSON, _ := json.Marshal(f.Bridge)
				wantJSON, _ := json.Marshal(tt.want)
				t.Errorf("Load() Bridge =\n%s\nwant\n%s", gotJSON, wantJSON)
			}
		})
	}
}

// The first pull after an upgrade writes the earlier release's file anew with
// device_rules, also when it carries the state the file holds. An equal pull
// after it writes nothing.
func TestStore_TheNextPullMarksAnEarlierReleasesFile(t *testing.T) {
	dir := t.TempDir()
	// The pull has no bridge block, so the member is the only difference
	// between it and the file.
	pull := fullPull()
	pull.Bridge = nil
	s, _, _ := newTestStore(dir)
	s.Observer(nil, nil, nil, nil)(context.Background(), pull)
	raw, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	const member = `"device_rules":true,`
	if !bytes.Contains(raw, []byte(member)) {
		t.Fatalf("the stored state holds no %s: %s", member, raw)
	}
	writeRaw(t, dir, strings.Replace(string(raw), member, "", 1))

	restarted, _, clock := newTestStore(dir)
	if _, err := restarted.Load(); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	observe := restarted.Observer(nil, nil, nil, nil)
	*clock = clock.Add(time.Minute)
	observe(context.Background(), pull)
	marked := readFile(t, dir)
	if !marked.DeviceRules || !marked.SavedAt.Equal(*clock) {
		t.Errorf("stored state after the first pull: device_rules %t and saved_at %v, want true and %v", marked.DeviceRules, marked.SavedAt, *clock)
	}

	*clock = clock.Add(time.Minute)
	observe(context.Background(), pull)
	if got := readFile(t, dir).SavedAt; !got.Equal(marked.SavedAt) {
		t.Errorf("saved_at after an equal pull = %v, want %v", got, marked.SavedAt)
	}
}

// A data dir that is a regular file fails every write: the Warn is logged
// once across three pulls, and a later write that succeeds says so.
func TestStore_FailedWriteLogsOnce(t *testing.T) {
	dir := t.TempDir()
	notADir := filepath.Join(dir, "data")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, logs, _ := newTestStore(notADir)
	observe := s.Observer(twoSealed, nil, nil, nil)

	for range 3 {
		observe(context.Background(), fullPull())
	}
	if n := strings.Count(logs.String(), `msg="stored state not written"`); n != 1 {
		t.Errorf("'stored state not written' logged %d times over three pulls, want once:\n%s", n, logs.String())
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "component=statestore") {
		t.Errorf("the failure is not a Warn of component=statestore:\n%s", logs.String())
	}

	s.dataDir = dir
	observe(context.Background(), fullPull())
	if n := strings.Count(logs.String(), `msg="stored state written again"`); n != 1 {
		t.Errorf("'stored state written again' logged %d times, want once:\n%s", n, logs.String())
	}
	if _, err := os.Stat(filepath.Join(dir, FileName)); err != nil {
		t.Errorf("no stored state after the write that succeeded: %v", err)
	}
}

// A pull with an empty secret inventory stores it as such: [] says the node
// may read nothing, which is not the null that keeps the stored inventory.
func TestStore_StoresAnEmptyInventory(t *testing.T) {
	dir := t.TempDir()
	s, _, _ := newTestStore(dir)
	observe := s.Observer(nil, nil, nil, nil)
	observe(context.Background(), fullPull())

	pull := fullPull()
	pull.Secrets = &[]api.NodeStateSecret{}
	observe(context.Background(), pull)

	raw, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"secrets":[]`)) {
		t.Errorf("stored state after a pull with an empty inventory = %s, want \"secrets\":[]", raw)
	}
}

// The uplink Node a test stores, and the secret of its access key, which
// the store only ever holds sealed.
const (
	testUplinkNodeID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b4"
	testUplinkKeyID  = "0190a8b8-a0c0-7a0a-8a0a-00000000b401"
	testUplinkSecret = "uplink-secret-the-store-never-holds-0123"
)

// testUplinks returns one uplink entry and its access key, sealed with
// AES-256-GCM as the control plane seals it.
func testUplinks(t *testing.T) (*[]api.NodeStateUplinkEntry, []uplink.SealedAccessKey) {
	t.Helper()
	block, err := aes.NewCipher(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{0x07}, gcm.NonceSize())
	envelope := gcm.Seal(nonce, nonce, []byte(testUplinkSecret), nil)
	entries := []api.NodeStateUplinkEntry{{
		NodeID:      testUplinkNodeID,
		Addresses:   []string{"192.0.2.10", "uplink-b.example"},
		Port:        8443,
		Priority:    10,
		Fingerprint: "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=",
		AccessKey:   &api.UplinkAccessKeyRef{ID: testUplinkKeyID, Name: "site-b"},
	}}
	return &entries, []uplink.SealedAccessKey{{UplinkNodeID: testUplinkNodeID, KeyID: testUplinkKeyID, Name: "site-b", Envelope: envelope}}
}

// The observer stores what its uplinks callback returns, the envelopes in
// base64 and never the secret, and ReadUplinks returns it.
func TestStore_UplinkMembers(t *testing.T) {
	dir := t.TempDir()
	s, _, _ := newTestStore(dir)
	entries, keys := testUplinks(t)

	s.Observer(nil, func() (*[]api.NodeStateUplinkEntry, []uplink.SealedAccessKey) { return entries, keys }, nil, nil)(context.Background(), fullPull())

	raw, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if want := `"envelope":"` + base64.StdEncoding.EncodeToString(keys[0].Envelope) + `"`; !bytes.Contains(raw, []byte(want)) {
		t.Errorf("the stored state holds no %s", want)
	}
	for _, secret := range []string{testUplinkSecret, base64.StdEncoding.EncodeToString([]byte(testUplinkSecret))} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Errorf("the stored state holds the secret as %q", secret)
		}
	}
	gotEntries, gotKeys, err := ReadUplinks(dir, testNodeID)
	if err != nil {
		t.Fatalf("ReadUplinks() error = %v", err)
	}
	if !reflect.DeepEqual(gotEntries, entries) || !reflect.DeepEqual(gotKeys, keys) {
		t.Errorf("ReadUplinks() = %+v, %+v, want %+v, %+v", *gotEntries, gotKeys, *entries, keys)
	}

	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("file mode = %o, want 600", mode)
	}
}

func TestStore_UplinkMembersAbsentOrEmpty(t *testing.T) {
	empty := []api.NodeStateUplinkEntry{}
	tests := []struct {
		name    string
		uplinks func() (*[]api.NodeStateUplinkEntry, []uplink.SealedAccessKey)
		want    []string
		wantNot []string
	}{
		{"nil callback", nil, nil, []string{`"uplinks"`, `"uplink_access_keys"`}},
		{"nil list", func() (*[]api.NodeStateUplinkEntry, []uplink.SealedAccessKey) { return nil, nil }, nil, []string{`"uplinks"`, `"uplink_access_keys"`}},
		{"empty list", func() (*[]api.NodeStateUplinkEntry, []uplink.SealedAccessKey) { return &empty, nil }, []string{`"uplinks":[]`}, []string{`"uplink_access_keys"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			s, _, _ := newTestStore(dir)
			s.Observer(nil, tt.uplinks, nil, nil)(context.Background(), fullPull())
			raw, err := os.ReadFile(filepath.Join(dir, FileName))
			if err != nil {
				t.Fatal(err)
			}
			for _, member := range tt.want {
				if !bytes.Contains(raw, []byte(member)) {
					t.Errorf("the stored state holds no %s", member)
				}
			}
			for _, member := range tt.wantNot {
				if bytes.Contains(raw, []byte(member)) {
					t.Errorf("the stored state holds %s", member)
				}
			}
		})
	}
}

// A change of the uplink members alone is written; a pull that changes
// nothing is not.
func TestStore_WritesWhenOnlyTheUplinksChanged(t *testing.T) {
	dir := t.TempDir()
	s, _, clock := newTestStore(dir)
	entries, keys := testUplinks(t)
	current := entries
	observe := s.Observer(nil, func() (*[]api.NodeStateUplinkEntry, []uplink.SealedAccessKey) { return current, keys }, nil, nil)

	observe(context.Background(), fullPull())
	first := readFile(t, dir).SavedAt

	*clock = clock.Add(time.Minute)
	observe(context.Background(), fullPull())
	if got := readFile(t, dir).SavedAt; !got.Equal(first) {
		t.Errorf("saved_at = %v after a pull that changed nothing, want %v", got, first)
	}

	changed := slices.Clone(*entries)
	changed[0].Priority = 20
	current = &changed
	observe(context.Background(), fullPull())
	f := readFile(t, dir)
	if !f.SavedAt.Equal(*clock) || (*f.Uplinks)[0].Priority != 20 {
		t.Errorf("saved_at = %v, priority %d after the uplinks changed, want %v and 20", f.SavedAt, (*f.Uplinks)[0].Priority, *clock)
	}
}

// ReadUplinks reads the members while the restore marker exists and past
// the maximum age, and removes nothing.
func TestReadUplinks_IgnoresTheMarkerAndTheAge(t *testing.T) {
	dir := t.TempDir()
	s, _, _ := newTestStore(dir)
	entries, keys := testUplinks(t)
	s.Observer(nil, func() (*[]api.NodeStateUplinkEntry, []uplink.SealedAccessKey) { return entries, keys }, nil, func() int64 { return 60 })(context.Background(), fullPull())
	// The store's clock wrote the file in 2026; its maximum age is a minute.
	if err := s.BeginRestore(); err != nil {
		t.Fatal(err)
	}

	gotEntries, gotKeys, err := ReadUplinks(dir, testNodeID)
	if err != nil {
		t.Fatalf("ReadUplinks() error = %v", err)
	}
	if !reflect.DeepEqual(gotEntries, entries) || !reflect.DeepEqual(gotKeys, keys) {
		t.Errorf("ReadUplinks() = %+v, %+v, want the stored members", gotEntries, gotKeys)
	}
	for _, name := range []string{FileName, MarkerName} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s: %v, want it left in place", name, err)
		}
	}
}

func TestReadUplinks_Errors(t *testing.T) {
	t.Run("no file", func(t *testing.T) {
		if _, _, err := ReadUplinks(t.TempDir(), testNodeID); !errors.Is(err, ErrNoState) {
			t.Errorf("ReadUplinks() error = %v, want ErrNoState", err)
		}
	})
	t.Run("another node", func(t *testing.T) {
		dir := t.TempDir()
		writeRaw(t, dir, `{"version":1,"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff","uplinks":[]}`)
		if _, _, err := ReadUplinks(dir, testNodeID); !errors.Is(err, ErrForeign) {
			t.Errorf("ReadUplinks() error = %v, want ErrForeign", err)
		}
	})
	for name, content := range map[string]string{
		"version 2": `{"version":2,"node_id":"` + testNodeID + `","uplinks":[]}`,
		"not JSON":  `not json`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeRaw(t, dir, content)
			if _, _, err := ReadUplinks(dir, testNodeID); err == nil || !strings.HasPrefix(err.Error(), "statestore: load:") {
				t.Errorf("ReadUplinks() error = %v, want one that starts statestore: load:", err)
			}
		})
	}
	t.Run("an earlier release's file", func(t *testing.T) {
		dir := t.TempDir()
		writeRaw(t, dir, `{"version":1,"node_id":"`+testNodeID+`","peers":[]}`)
		entries, keys, err := ReadUplinks(dir, testNodeID)
		if entries != nil || keys != nil || err != nil {
			t.Errorf("ReadUplinks() = %v, %v, %v, want nil, nil, nil", entries, keys, err)
		}
	})
}

// The observer stores the mark the time server holds, whatever the pull's own
// member says: a pull without the member keeps the stored mark, and a mark
// that changed alone is written.
func TestObserver_TimeServer(t *testing.T) {
	t.Run("the mark held is stored", func(t *testing.T) {
		dir := t.TempDir()
		s, _, clock := newTestStore(dir)
		held := new(true)
		observe := s.Observer(nil, nil, func() *bool { return held }, nil)

		pull := fullPull()
		pull.TimeServer = json.RawMessage(`{"serve":true}`)
		observe(context.Background(), pull)
		first := readFile(t, dir)
		if first.TimeServer == nil || first.TimeServer.Serve == nil || !*first.TimeServer.Serve {
			t.Fatalf("time_server = %+v after a marked pull, want serve true", first.TimeServer)
		}

		// A pull without the member that differs elsewhere writes the file
		// anew, with the mark still in it.
		*clock = clock.Add(time.Minute)
		pull = fullPull()
		pull.Peers = pull.Peers[:1]
		observe(context.Background(), pull)
		kept := readFile(t, dir)
		if !kept.SavedAt.Equal(*clock) {
			t.Fatalf("saved_at = %v after the peers changed, want %v", kept.SavedAt, *clock)
		}
		if kept.TimeServer == nil || kept.TimeServer.Serve == nil || !*kept.TimeServer.Serve {
			t.Errorf("time_server = %+v after a pull without the member, want serve true kept", kept.TimeServer)
		}

		*clock = clock.Add(time.Minute)
		held = new(false)
		observe(context.Background(), pull)
		raw, err := os.ReadFile(filepath.Join(dir, FileName))
		if err != nil {
			t.Fatal(err)
		}
		if want := `"time_server":{"serve":false}`; !bytes.Contains(raw, []byte(want)) {
			t.Errorf("the stored state holds no %s after the mark alone changed: %s", want, raw)
		}
	})

	for name, timeServer := range map[string]func() *bool{
		"nil callback": nil,
		"no mark held": func() *bool { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			s, _, _ := newTestStore(dir)
			s.Observer(nil, nil, timeServer, nil)(context.Background(), fullPull())
			raw, err := os.ReadFile(filepath.Join(dir, FileName))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(raw, []byte(`"time_server"`)) {
				t.Errorf("the stored state holds time_server: %s", raw)
			}
		})
	}
}

func TestReadTimeServer(t *testing.T) {
	for _, serve := range []bool{true, false} {
		t.Run(fmt.Sprintf("serve %t past the marker and the age", serve), func(t *testing.T) {
			dir := t.TempDir()
			s, _, _ := newTestStore(dir)
			// The store's clock wrote the file in 2026; its maximum age is a
			// minute.
			s.Observer(nil, nil, func() *bool { return &serve }, func() int64 { return 60 })(context.Background(), fullPull())
			if err := s.BeginRestore(); err != nil {
				t.Fatal(err)
			}

			got, err := ReadTimeServer(dir, testNodeID)
			if err != nil {
				t.Fatalf("ReadTimeServer() error = %v", err)
			}
			if got == nil || *got != serve {
				t.Errorf("ReadTimeServer() = %v, want %t", got, serve)
			}
			for _, name := range []string{FileName, MarkerName} {
				if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
					t.Errorf("%s: %v, want it left in place", name, err)
				}
			}
		})
	}

	t.Run("no file", func(t *testing.T) {
		if serve, err := ReadTimeServer(t.TempDir(), testNodeID); serve != nil || !errors.Is(err, ErrNoState) {
			t.Errorf("ReadTimeServer() = %v, %v, want nil, ErrNoState", serve, err)
		}
	})
	t.Run("a file without the member", func(t *testing.T) {
		dir := t.TempDir()
		writeRaw(t, dir, `{"version":1,"node_id":"`+testNodeID+`","peers":[]}`)
		if serve, err := ReadTimeServer(dir, testNodeID); serve != nil || err != nil {
			t.Errorf("ReadTimeServer() = %v, %v, want nil, nil", serve, err)
		}
	})
	t.Run("another node", func(t *testing.T) {
		dir := t.TempDir()
		writeRaw(t, dir, `{"version":1,"node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff","time_server":{"serve":true}}`)
		if serve, err := ReadTimeServer(dir, testNodeID); serve != nil || !errors.Is(err, ErrForeign) {
			t.Errorf("ReadTimeServer() = %v, %v, want nil, ErrForeign", serve, err)
		}
	})
	for name, content := range map[string]string{
		"version 2": `{"version":2,"node_id":"` + testNodeID + `","time_server":{"serve":true}}`,
		"truncated": `{"version":1,"node_id":"` + testNodeID + `","time_server":{"serve":true`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeRaw(t, dir, content)
			serve, err := ReadTimeServer(dir, testNodeID)
			if serve != nil || err == nil || !strings.HasPrefix(err.Error(), "statestore: load:") {
				t.Errorf("ReadTimeServer() = %v, %v, want nil and an error that starts statestore: load:", serve, err)
			}
		})
	}
}
