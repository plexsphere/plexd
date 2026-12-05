package uplink

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

func TestValidateServe(t *testing.T) {
	valid := func() *api.NodeStateUplinkServe {
		return &api.NodeStateUplinkServe{
			ListenPort:     8443,
			AllowedSources: []string{"10.0.0.0/8", "2001:db8::/32"},
			AccessKeys:     []api.UplinkAccessKeyRef{{ID: keyID1, Name: "site-a"}},
			Destinations:   []api.UplinkDestination{{Host: "mirror.example.com", Port: 443}},
		}
	}
	if err := ValidateServe(valid()); err != nil {
		t.Fatalf("ValidateServe(valid) = %v", err)
	}
	minimal := &api.NodeStateUplinkServe{ListenPort: 65535, AllowedSources: []string{"0.0.0.0/0"}}
	if err := ValidateServe(minimal); err != nil {
		t.Errorf("ValidateServe(minimal) = %v", err)
	}
	many := make([]string, 33)
	for i := range many {
		many[i] = fmt.Sprintf("10.%d.0.0/16", i)
	}
	nineKeys := make([]api.UplinkAccessKeyRef, 9)
	for i := range nineKeys {
		nineKeys[i] = api.UplinkAccessKeyRef{ID: fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e%d", i), Name: "k" + strconv.Itoa(i)}
	}
	tests := []struct {
		name   string
		change func(s *api.NodeStateUplinkServe)
		want   string
	}{
		{"port 0", func(s *api.NodeStateUplinkServe) { s.ListenPort = 0 }, "uplink: serve: listen_port 0 is not 1 to 65535"},
		{"port 65536", func(s *api.NodeStateUplinkServe) { s.ListenPort = 65536 }, "uplink: serve: listen_port 65536 is not 1 to 65535"},
		{"no sources", func(s *api.NodeStateUplinkServe) { s.AllowedSources = nil }, "uplink: serve: allowed_sources holds 0 entries, want 1 to 32"},
		{"33 sources", func(s *api.NodeStateUplinkServe) { s.AllowedSources = many }, "uplink: serve: allowed_sources holds 33 entries, want 1 to 32"},
		{"host bits", func(s *api.NodeStateUplinkServe) { s.AllowedSources[1] = "10.0.0.1/8" }, `uplink: serve: allowed_sources[1]: "10.0.0.1/8" is not a prefix without host bits`},
		{"not a prefix", func(s *api.NodeStateUplinkServe) { s.AllowedSources[0] = "10.0.0.0" }, `uplink: serve: allowed_sources[0]: "10.0.0.0" is not a prefix without host bits`},
		{"9 keys", func(s *api.NodeStateUplinkServe) { s.AccessKeys = nineKeys }, "uplink: serve: access_keys holds 9 entries, at most 8"},
		{"an uppercase id", func(s *api.NodeStateUplinkServe) { s.AccessKeys[0].ID = strings.ToUpper(keyID1) }, "uplink: serve: access_keys[0]: id " + strconv.Quote(strings.ToUpper(keyID1)) + " is not a lowercase UUID"},
		{"an id without hyphens", func(s *api.NodeStateUplinkServe) { s.AccessKeys[0].ID = strings.ReplaceAll(keyID1, "-", "0") }, "is not a lowercase UUID"},
		{"a name with ':'", func(s *api.NodeStateUplinkServe) { s.AccessKeys[0].Name = "a:b" }, `uplink: serve: access_keys[0]: name "a:b" is empty or holds a ':'`},
		{"an empty name", func(s *api.NodeStateUplinkServe) { s.AccessKeys[0].Name = "" }, `uplink: serve: access_keys[0]: name "" is empty or holds a ':'`},
		{"an empty host", func(s *api.NodeStateUplinkServe) { s.Destinations[0].Host = "" }, "uplink: serve: destinations[0]: host is empty"},
		{"destination port 0", func(s *api.NodeStateUplinkServe) { s.Destinations[0].Port = 0 }, "uplink: serve: destinations[0]: port 0 is not 1 to 65535"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := valid()
			tt.change(s)
			err := ValidateServe(s)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("ValidateServe = %v, want %q", err, tt.want)
			}
		})
	}
}

// handlerHarness runs the dispatch handler on a server of the test.
type handlerHarness struct {
	ts      *testServer
	keys    *Keys
	fetcher *fakeFetcher
	handle  func(*api.NodeStateSnapshot)
}

func newHandlerHarness(t *testing.T, consent bool, dataDir string) *handlerHarness {
	t.Helper()
	dest := startDestination(t, echo)
	ts := newTestServer(t, ServerConfig{BaseURL: "https://" + dest, DataDir: dataDir, Config: Config{Enabled: consent}}, nil)
	keys, f, _ := newTestKeys(t)
	h := DispatchHandler(ts.Server, keys, consent, ts.logger)
	return &handlerHarness{ts: ts, keys: keys, fetcher: f, handle: func(s *api.NodeStateSnapshot) { h(context.Background(), s) }}
}

func pull(serve *api.NodeStateUplinkServe) *api.NodeStateSnapshot {
	return &api.NodeStateSnapshot{Uplink: &api.NodeStateUplink{Serve: serve}}
}

func (h *handlerHarness) listening() bool {
	h.ts.mu.Lock()
	defer h.ts.mu.Unlock()
	return h.ts.ln != nil
}

func TestDispatchHandler(t *testing.T) {
	t.Run("absent and null change nothing", func(t *testing.T) {
		h := newHandlerHarness(t, true, "")
		h.handle(nil)
		h.handle(&api.NodeStateSnapshot{})
		if _, known := h.ts.status.Get(); known || h.listening() {
			t.Fatal("a pull without the block changed the role")
		}
		port := freePort(t)
		h.handle(pull(serveOn(port)))
		h.handle(&api.NodeStateSnapshot{})
		if st, _ := h.ts.status.Get(); st.State != api.UplinkStateRunning || !h.listening() {
			t.Errorf("status = %+v after a pull without the block, want the role kept", st)
		}
	})

	t.Run("an invalid serve changes nothing", func(t *testing.T) {
		h := newHandlerHarness(t, true, "")
		port := freePort(t)
		h.handle(pull(serveOn(port)))
		for _, change := range []func(s *api.NodeStateUplinkServe){
			func(s *api.NodeStateUplinkServe) { s.ListenPort = 0 },
			func(s *api.NodeStateUplinkServe) {
				s.AllowedSources = make([]string, 33)
				for i := range s.AllowedSources {
					s.AllowedSources[i] = fmt.Sprintf("10.%d.0.0/16", i)
				}
			},
			func(s *api.NodeStateUplinkServe) { s.AllowedSources = []string{"10.0.0.1/8"} },
			func(s *api.NodeStateUplinkServe) {
				s.AccessKeys = []api.UplinkAccessKeyRef{{ID: keyID1, Name: "a:b"}}
			},
		} {
			serve := serveOn(freePort(t))
			change(serve)
			h.handle(pull(serve))
		}
		warned := h.ts.logs.records(t, "uplink: invalid uplink block, keeping the role held")
		if len(warned) != 4 || warned[0]["level"] != "WARN" || warned[0]["error"] == nil {
			t.Errorf("warnings = %v, want four with the error", warned)
		}
		if st, _ := h.ts.status.Get(); st.State != api.UplinkStateRunning || int(st.ListenPort) != port {
			t.Errorf("status = %+v, want running on %d kept", st, port)
		}
		if n := len(h.fetcher.keyIDs()); n != 0 {
			t.Errorf("%d key fetches for invalid blocks, want 0", n)
		}
	})

	t.Run("serve null stops", func(t *testing.T) {
		h := newHandlerHarness(t, true, "")
		port := freePort(t)
		h.handle(pull(serveOn(port)))
		h.handle(pull(nil))
		if st, _ := h.ts.status.Get(); st.State != api.UplinkStateStopped || h.listening() {
			t.Errorf("status = %+v, listening %v, want stopped", st, h.listening())
		}
		if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second); err == nil {
			c.Close()
			t.Error("the port still accepts after serve null")
		}
		h.handle(pull(serveOn(port)))
		if st, _ := h.ts.status.Get(); st.State != api.UplinkStateRunning || !h.listening() {
			t.Errorf("status = %+v after the role came back, want running", st)
		}
	})

	t.Run("without consent", func(t *testing.T) {
		h := newHandlerHarness(t, false, "")
		port := freePort(t)
		h.handle(pull(serveOn(port, "alpha")))
		h.handle(pull(serveOn(port, "alpha")))
		if st, _ := h.ts.status.Get(); st.State != api.UplinkStateNotConsented || h.listening() {
			t.Errorf("status = %+v, listening %v, want not_consented and no listener", st, h.listening())
		}
		const msg = "uplink: the control plane assigns the uplink role, but uplink.enabled is false"
		if w := h.ts.logs.records(t, msg); len(w) != 1 || w[0]["listen_port"] != float64(port) {
			t.Errorf("warnings = %v, want one with listen_port %d", w, port)
		}
		h.handle(pull(nil))
		h.handle(pull(serveOn(port)))
		if n := len(h.ts.logs.records(t, msg)); n != 2 {
			t.Errorf("warnings = %d after the status changed twice more, want 2", n)
		}
		if n := len(h.fetcher.keyIDs()); n != 0 {
			t.Errorf("%d key fetches without consent, want 0", n)
		}
		dir := h.ts.cfg.DataDir
		if _, err := os.Stat(filepath.Join(dir, "uplink-tls.key")); err == nil {
			t.Error("a node without consent wrote a TLS key")
		}
	})

	t.Run("with consent", func(t *testing.T) {
		h := newHandlerHarness(t, true, "")
		port := freePort(t)
		h.handle(pull(serveOn(port, "alpha")))
		st, _ := h.ts.status.Get()
		if st.State != api.UplinkStateRunning || int(st.ListenPort) != port || len(st.Fingerprint) != 44 {
			t.Errorf("status = %+v, want running on %d with a fingerprint", st, port)
		}
		if ids := h.fetcher.keyIDs(); len(ids) != 1 {
			t.Errorf("fetched %v, want the pull's key", ids)
		}
		dest := h.ts.baseDest
		if err := h.ts.connect("127.0.0.1", dest, basic("alpha", secretOf("0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d0"))).status(200).roundTrip(); err != nil {
			t.Errorf("round trip with the fetched key: %v", err)
		}
		h.handle(pull(nil))
		if n := len(h.keys.held); n != 0 {
			t.Errorf("%d access keys held after serve null, want 0", n)
		}
	})

	t.Run("an unusable TLS key", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "uplink-tls.key")
		if err := os.WriteFile(path, []byte("garbage"), 0o600); err != nil {
			t.Fatal(err)
		}
		h := newHandlerHarness(t, true, dir)
		h.handle(pull(serveOn(freePort(t), "alpha")))
		if st, _ := h.ts.status.Get(); st.State != api.UplinkStateStopped || h.listening() {
			t.Errorf("status = %+v, listening %v, want stopped and no listener", st, h.listening())
		}
		e := h.ts.logs.records(t, "uplink: TLS key unusable")
		if len(e) != 1 || e[0]["level"] != "ERROR" || e[0]["path"] != path || !strings.Contains(fmt.Sprint(e[0]["error"]), path) {
			t.Errorf("errors = %v, want one Error with path %s", e, path)
		}
		if n := len(h.fetcher.keyIDs()); n != 0 {
			t.Errorf("%d key fetches with an unusable TLS key, want 0", n)
		}
	})
}
