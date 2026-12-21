package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/bridge"
	"github.com/plexsphere/plexd/test/e2e/mockapi"
)

// envelope returns an NSK bearer envelope of env around payload, encoded as
// the mock and plexd encode it.
func envelope(env string, payload []byte) string {
	return "nsk_" + env + "_" + base64.RawURLEncoding.EncodeToString(payload)
}

func TestNSKFromEnvelope(t *testing.T) {
	t.Run("the mock's envelope", func(t *testing.T) {
		srv := mockapi.New()
		nsk, err := nskFromEnvelope(srv.BearerEnvelope())
		if err != nil {
			t.Fatalf("nskFromEnvelope(the mock's envelope): %v", err)
		}
		// Neither NSK is printed: a failure message is a log line too.
		if !bytes.Equal(nsk, srv.NSK()) {
			t.Fatalf("the NSK taken from the mock's envelope (%d bytes) is not the mock's NSK (%d bytes)", len(nsk), len(srv.NSK()))
		}
	})

	t.Run("a payload that holds underscores", func(t *testing.T) {
		// 0xff encodes to "_" in base64url, so the whole payload is
		// underscores, which must not count as separators.
		payload := bytes.Repeat([]byte{0xff}, 48)
		nsk, err := nskFromEnvelope(envelope("e2e", payload))
		if err != nil {
			t.Fatalf("nskFromEnvelope: %v", err)
		}
		if !bytes.Equal(nsk, payload[16:]) {
			t.Fatal("the NSK is not the last 32 bytes of the payload")
		}
	})

	valid := bytes.Repeat([]byte{0xa5}, 48)
	validPayload := base64.RawURLEncoding.EncodeToString(valid)
	for _, tc := range []struct {
		name     string
		envelope string
		want     string
	}{
		{"empty", "", "not an envelope of the form nsk_<env>_<payload>"},
		{"no payload", "nsk_e2e", "not an envelope of the form nsk_<env>_<payload>"},
		{"empty payload", "nsk_e2e_", "not an envelope of the form nsk_<env>_<payload>"},
		{"empty env", "nsk__" + validPayload, "not an envelope of the form nsk_<env>_<payload>"},
		{"other scheme", "psk_e2e_" + validPayload, "not an envelope of the form nsk_<env>_<payload>"},
		{"padded", envelope("e2e", valid[:47]) + "=", "not unpadded base64url"},
		{"standard alphabet", "nsk_e2e_" + base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, 48)), "not unpadded base64url"},
		{"not base64", "nsk_e2e_" + strings.Repeat("!", 64), "not unpadded base64url"},
		{"short", envelope("e2e", valid[:47]), "the payload holds 47 bytes, want 48"},
		{"long", envelope("e2e", append(slices.Clone(valid), 0)), "the payload holds 49 bytes, want 48"},
		{"node id alone", envelope("e2e", valid[:16]), "the payload holds 16 bytes, want 48"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nsk, err := nskFromEnvelope(tc.envelope)
			if err == nil {
				t.Fatalf("nskFromEnvelope returned %d bytes and no error, want %q", len(nsk), tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got error %q, want one with %q", err, tc.want)
			}
			_, payload, _ := strings.Cut(strings.TrimPrefix(tc.envelope, "nsk_"), "_")
			if len(payload) >= 8 && strings.Contains(err.Error(), payload[:8]) {
				t.Fatalf("the error %q repeats a part of the envelope", err)
			}
		})
	}
}

func TestParseFlags_Peers(t *testing.T) {
	bearer := mockapi.New().BearerEnvelope()
	for _, tc := range []struct {
		name string
		args []string
		want []api.SnapshotPeer
	}{
		{
			name: "default is the suite's node",
			want: []api.SnapshotPeer{{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3", MeshIP: "10.99.0.1"}},
		},
		{
			name: "one peer replaces the default",
			args: []string{"-peer", "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2=10.99.0.3"},
			want: []api.SnapshotPeer{{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", MeshIP: "10.99.0.3"}},
		},
		{
			name: "peers in the order given",
			args: []string{
				"-peer", "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3=10.99.0.1",
				"-peer", "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2=fd00:99::3",
			},
			want: []api.SnapshotPeer{
				{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3", MeshIP: "10.99.0.1"},
				{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", MeshIP: "fd00:99::3"},
			},
		},
		{
			name: "a mapped address is unmapped",
			args: []string{"-peer", "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3=::ffff:10.99.0.1"},
			want: []api.SnapshotPeer{{NodeID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3", MeshIP: "10.99.0.1"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			opts, err := parseFlags(append([]string{"-bearer", bearer}, tc.args...), &stderr)
			if err != nil {
				t.Fatalf("parseFlags: %v\n%s", err, stderr.String())
			}
			same := func(a, b api.SnapshotPeer) bool { return a.NodeID == b.NodeID && a.MeshIP == b.MeshIP }
			if !slices.EqualFunc(opts.peers, tc.want, same) {
				t.Fatalf("got the peers %v, want %v", opts.peers, tc.want)
			}
		})
	}

	for _, tc := range []struct {
		name string
		peer string
		want string
	}{
		{"no equals sign", "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3", "want <node id>=<mesh ip>"},
		{"no node id", "=10.99.0.1", "is no canonical lowercase UUID"},
		{"uppercase node id", "0190A8B8-A0C0-7A0A-8A0A-A0A0A0A0A0A3=10.99.0.1", "is no canonical lowercase UUID"},
		{"node id without hyphens", "0190a8b8a0c07a0a8a0aa0a0a0a0a0a3=10.99.0.1", "is no canonical lowercase UUID"},
		{"no mesh ip", "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3=", "mesh ip:"},
		{"mesh name", "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3=node.mesh", "mesh ip:"},
		{"mesh prefix", "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3=10.99.0.1/32", "mesh ip:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			_, err := parseFlags([]string{"-bearer", bearer, "-peer", tc.peer}, &stderr)
			if err == nil {
				t.Fatalf("parseFlags took -peer %q", tc.peer)
			}
			if !strings.Contains(stderr.String(), tc.want) || !strings.Contains(stderr.String(), "usage: relaybridge") {
				t.Fatalf("stderr is %q, want the usage and %q", stderr.String(), tc.want)
			}
		})
	}
}

func TestParseFlags(t *testing.T) {
	bearer := mockapi.New().BearerEnvelope()
	t.Run("defaults", func(t *testing.T) {
		var stderr bytes.Buffer
		opts, err := parseFlags([]string{"-bearer", bearer}, &stderr)
		if err != nil {
			t.Fatalf("parseFlags: %v\n%s", err, stderr.String())
		}
		if opts.nodeID != "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1" || opts.meshIface != "wg0" ||
			opts.meshAddr != netipAddr(t, "10.99.0.2") || opts.udpPort != 3478 || len(opts.nsk) != 32 {
			t.Fatalf("got node id %q, interface %q, mesh address %s, port %d and %d bytes of NSK, want the fixture's ...a0b1, wg0, 10.99.0.2, 3478 and 32",
				opts.nodeID, opts.meshIface, opts.meshAddr, opts.udpPort, len(opts.nsk))
		}
	})

	t.Run("help", func(t *testing.T) {
		var stderr bytes.Buffer
		if _, err := parseFlags([]string{"-h"}, &stderr); !errors.Is(err, flag.ErrHelp) {
			t.Fatalf("parseFlags(-h) returned %v, want flag.ErrHelp", err)
		}
		if !strings.Contains(stderr.String(), "usage: relaybridge") {
			t.Fatalf("stderr is %q, want the usage", stderr.String())
		}
	})

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no bearer", nil, "-bearer is required"},
		{"bad bearer", []string{"-bearer", "nsk_e2e_c2VjcmV0LWJlYXJlcg"}, "-bearer: the payload holds 13 bytes, want 48"},
		{"bad mesh address", []string{"-bearer", bearer, "-mesh-addr", "mesh"}, "-mesh-addr:"},
		{"bad port", []string{"-bearer", bearer, "-udp-port", "relay"}, "invalid value"},
		{"argument", []string{"-bearer", bearer, "extra"}, `unexpected argument "extra"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			if _, err := parseFlags(tc.args, &stderr); err == nil {
				t.Fatalf("parseFlags(%q) returned no error", tc.args)
			}
			if !strings.Contains(stderr.String(), tc.want) || !strings.Contains(stderr.String(), "usage: relaybridge") {
				t.Fatalf("stderr is %q, want the usage and %q", stderr.String(), tc.want)
			}
			for _, arg := range tc.args {
				if payload, ok := strings.CutPrefix(arg, "nsk_e2e_"); ok && strings.Contains(stderr.String(), payload) {
					t.Fatal("stderr repeats the bearer's payload")
				}
			}
		})
	}
}

// TestServe_RefusesAConfiguration runs serve with what the relay refuses
// before it binds anything, so no port is taken.
func TestServe_RefusesAConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*options)
		want   string
	}{
		{"port 0", func(o *options) { o.udpPort = 0 }, "udp port 0 is not 1 to 65535"},
		{"port too large", func(o *options) { o.udpPort = 65536 }, "udp port 65536 is not 1 to 65535"},
		{"uppercase node id", func(o *options) { o.nodeID = strings.ToUpper(defaultNodeID) }, "relaybridge: bridge: desktop relay"},
		{"short NSK", func(o *options) { o.nsk = o.nsk[:31] }, "relaybridge: bridge: desktop relay"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			opts, err := parseFlags([]string{"-bearer", mockapi.New().BearerEnvelope()}, &stderr)
			if err != nil {
				t.Fatalf("parseFlags: %v\n%s", err, stderr.String())
			}
			tc.change(&opts)
			var logs bytes.Buffer
			err = serve(t.Context(), opts, slog.New(slog.NewTextHandler(&logs, nil)), newDesktopRelay)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("serve returned %v, want an error with %q", err, tc.want)
			}
			if !slices.Equal(opts.nsk, make([]byte, len(opts.nsk))) {
				t.Fatal("serve left the NSK in memory")
			}
			if strings.Contains(logs.String(), "relaybridge serving") {
				t.Fatalf("serve logged that it serves:\n%s", logs.String())
			}
		})
	}
}

// syncBuffer is a buffer serve's logger writes into while the test reads it.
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

// line returns the first line of the buffer that holds msg, or "".
func (b *syncBuffer) line(msg string) string {
	for line := range strings.Lines(b.String()) {
		if strings.Contains(line, msg) {
			return line
		}
	}
	return ""
}

// fakeRelay stands in for the relay's UDP socket, which Start binds on every
// address of the host. It hands Apply and Close to a bridge.DesktopRelay built
// from the same dependencies, which binds nothing before Start. Its Start
// records serving on the port, or nothing when serves is unset, so the relay
// reads as not serving, as after a failed bind.
type fakeRelay struct {
	relay    *bridge.DesktopRelay
	status   *bridge.DesktopRelayStatusTracker
	port     int
	serves   bool
	applyErr error

	mu    sync.Mutex
	calls []string
	block *api.DesktopRelayConfig
	peers []api.SnapshotPeer
}

func (f *fakeRelay) Apply(block *api.DesktopRelayConfig, peers []api.SnapshotPeer) error {
	f.record("apply")
	f.mu.Lock()
	f.block, f.peers = block, slices.Clone(peers)
	f.mu.Unlock()
	if f.applyErr != nil {
		return f.applyErr
	}
	return f.relay.Apply(block, peers)
}

func (f *fakeRelay) Start() {
	f.record("start")
	if f.serves {
		f.status.SetUDP(api.DesktopRelayServing, f.port)
	}
}

func (f *fakeRelay) Close() error {
	f.record("close")
	return f.relay.Close()
}

func (f *fakeRelay) record(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fakeRelay) seen() (calls []string, block *api.DesktopRelayConfig, peers []api.SnapshotPeer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls), f.block, slices.Clone(f.peers)
}

// built is what a fake relayBuilder was given and built.
type built struct {
	mu    sync.Mutex
	deps  bridge.DesktopRelayDeps
	nsk   []byte // a copy of deps.NSK as the builder got it
	relay *fakeRelay
}

// fakeBuilder returns a relayBuilder that builds a fakeRelay with serves and
// applyErr, and records into b what it was given.
func fakeBuilder(b *built, serves bool, applyErr error) relayBuilder {
	return func(deps bridge.DesktopRelayDeps, logger *slog.Logger) (desktopRelay, error) {
		relay, err := bridge.NewDesktopRelay(deps, logger)
		if err != nil {
			return nil, err
		}
		f := &fakeRelay{relay: relay, status: deps.Status, port: deps.UDPPort, serves: serves, applyErr: applyErr}
		b.mu.Lock()
		defer b.mu.Unlock()
		b.deps, b.nsk, b.relay = deps, slices.Clone(deps.NSK), f
		return f, nil
	}
}

// TestServe_Serves runs serve until its context ends, with a fake relay in
// place of the socket: the relay gets the dependencies the flags name and the
// peers before Start, serve logs that it serves with the port and the count
// of peers, and on cancel it closes the relay, logs that it stopped and
// returns nil.
func TestServe_Serves(t *testing.T) {
	srv := mockapi.New()
	var stderr bytes.Buffer
	opts, err := parseFlags([]string{
		"-bearer", srv.BearerEnvelope(), "-udp-port", "3479",
		"-peer", "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3=10.99.0.1",
		"-peer", "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2=fd00:99::3",
	}, &stderr)
	if err != nil {
		t.Fatalf("parseFlags: %v\n%s", err, stderr.String())
	}
	wantPeers := slices.Clone(opts.peers)

	var b built
	var logs syncBuffer
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	done := make(chan error, 1)
	go func() { done <- serve(ctx, opts, logger, fakeBuilder(&b, true, nil)) }()

	deadline := time.Now().Add(10 * time.Second)
	for logs.line(`msg="relaybridge serving"`) == "" {
		select {
		case err := <-done:
			t.Fatalf("serve returned %v before it logged that it serves:\n%s", err, logs.String())
		case <-time.After(10 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("serve logged no relaybridge serving within 10s:\n%s", logs.String())
		}
	}
	serving := logs.line(`msg="relaybridge serving"`)
	for _, want := range []string{
		"component=relaybridge", "node_id=0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", "udp_port=3479",
		"mesh_address=10.99.0.2", "mesh_interface=wg0", "peers=2",
	} {
		if !strings.Contains(serving, want) {
			t.Errorf("the serving line %q lacks %q", serving, want)
		}
	}

	b.mu.Lock()
	deps, nsk, relay := b.deps, b.nsk, b.relay
	b.mu.Unlock()
	if deps.NodeID != defaultNodeID || deps.UDPPort != 3479 || deps.MeshInterface != "wg0" ||
		deps.MeshIP == nil || deps.MeshIP() != netipAddr(t, "10.99.0.2") {
		t.Errorf("the relay got node id %q, udp port %d and mesh interface %q, want %q, 3479 and wg0, and 10.99.0.2 as its mesh address",
			deps.NodeID, deps.UDPPort, deps.MeshInterface, defaultNodeID)
	}
	// Neither NSK is printed: a failure message is a log line too.
	if !bytes.Equal(nsk, srv.NSK()) {
		t.Errorf("the relay got an NSK of %d bytes that is not the mock's", len(nsk))
	}
	if deps.Status == nil || deps.Pinholes == nil || deps.Ingress != nil || deps.ACME != nil {
		t.Errorf("the relay got status %v, pinholes %v, ingress %v and acme %v, want a tracker, the no-op pinholes and no ingress or acme",
			deps.Status != nil, deps.Pinholes != nil, deps.Ingress != nil, deps.ACME != nil)
	}
	if !slices.Equal(opts.nsk, make([]byte, len(opts.nsk))) {
		t.Error("serve left the NSK in memory")
	}
	calls, block, peers := relay.seen()
	if !slices.Equal(calls, []string{"apply", "start"}) {
		t.Errorf("serve called %v on the relay before it served, want apply, then start", calls)
	}
	same := func(a, b api.SnapshotPeer) bool { return a.NodeID == b.NodeID && a.MeshIP == b.MeshIP }
	if block != nil || !slices.EqualFunc(peers, wantPeers, same) {
		t.Errorf("serve applied the block %v and the peers %v, want no block and %v", block, peers, wantPeers)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned %v after its context ended, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not return within 10s after its context ended")
	}
	if logs.line(`msg="relaybridge stopped"`) == "" {
		t.Errorf("serve logged no relaybridge stopped:\n%s", logs.String())
	}
	if calls, _, _ := relay.seen(); !slices.Equal(calls, []string{"apply", "start", "close"}) {
		t.Errorf("serve called %v on the relay, want apply, start and close", calls)
	}
	for _, encoded := range []string{
		base64.StdEncoding.EncodeToString(srv.NSK()), base64.RawURLEncoding.EncodeToString(srv.NSK()),
		hex.EncodeToString(srv.NSK()), strings.TrimPrefix(srv.BearerEnvelope(), "nsk_e2e_"),
	} {
		if strings.Contains(logs.String(), encoded) {
			t.Fatal("a log line holds the NSK")
		}
	}
}

// TestServe_StopsWhenTheRelayDoesNotServe runs serve with a fake relay that
// refuses the peers or does not serve its port: serve returns the error and
// closes the relay, and logs no serving line.
func TestServe_StopsWhenTheRelayDoesNotServe(t *testing.T) {
	for _, tc := range []struct {
		name      string
		serves    bool
		applyErr  error
		wantErr   string
		wantCalls []string
	}{
		{
			name:      "peers refused",
			serves:    true,
			applyErr:  errors.New("no peers"),
			wantErr:   "relaybridge: apply the peers: no peers",
			wantCalls: []string{"apply", "close"},
		},
		{
			name:      "port not served",
			wantErr:   `relaybridge: the relay is "" on udp port 3478, want "serving"`,
			wantCalls: []string{"apply", "start", "close"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			opts, err := parseFlags([]string{"-bearer", mockapi.New().BearerEnvelope()}, &stderr)
			if err != nil {
				t.Fatalf("parseFlags: %v\n%s", err, stderr.String())
			}
			var b built
			var logs syncBuffer
			// A serve that serves after all returns once the context ends.
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			err = serve(ctx, opts, slog.New(slog.NewTextHandler(&logs, nil)), fakeBuilder(&b, tc.serves, tc.applyErr))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("serve returned %v, want an error with %q", err, tc.wantErr)
			}
			if calls, _, _ := b.relay.seen(); !slices.Equal(calls, tc.wantCalls) {
				t.Errorf("serve called %v on the relay, want %v", calls, tc.wantCalls)
			}
			if logs.line("relaybridge serving") != "" {
				t.Errorf("serve logged that it serves:\n%s", logs.String())
			}
		})
	}
}

func netipAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	addr, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}
