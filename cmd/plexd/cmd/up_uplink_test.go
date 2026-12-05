package cmd

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// uplinkControlPlane is a control plane whose state pull answers the state
// a test sets, and which records the path of every request and the body of
// every uplink status report. Every other route answers an empty object.
type uplinkControlPlane struct {
	state atomic.Pointer[string]

	mu       sync.Mutex
	paths    []string
	statuses []string
}

func newUplinkControlPlane(t *testing.T, state string) (*uplinkControlPlane, string) {
	t.Helper()
	cp := &uplinkControlPlane{}
	cp.setState(state)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		cp.mu.Lock()
		cp.paths = append(cp.paths, r.Method+" "+r.URL.Path)
		if strings.HasSuffix(r.URL.Path, "/uplink-status") {
			cp.statuses = append(cp.statuses, string(body))
		}
		cp.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/state") {
			_, _ = w.Write([]byte(*cp.state.Load()))
			return
		}
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)
	return cp, srv.URL
}

func (cp *uplinkControlPlane) setState(state string) { cp.state.Store(&state) }

func (cp *uplinkControlPlane) requests() []string {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return append([]string(nil), cp.paths...)
}

func (cp *uplinkControlPlane) lastStatus() string {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if len(cp.statuses) == 0 {
		return ""
	}
	return cp.statuses[len(cp.statuses)-1]
}

// A pull that assigns the role to a node with uplink.enabled makes plexd up
// bind the listener and hand the guard its port and sources; serve null
// hands it nil. The guard is a double, so the test runs the same on every
// platform.
func TestRunUp_HandsTheGuardTheUplinkPort(t *testing.T) {
	// Outside a cluster no PlexdHook list runs; an ambient
	// KUBERNETES_SERVICE_HOST must not turn this into a cluster test.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")

	port := freePort(t)
	cp, apiBase := newUplinkControlPlane(t, fmt.Sprintf(
		`{"uplink":{"serve":{"listen_port":%d,"allowed_sources":["10.0.0.0/8"],"access_keys":[],"destinations":[]},"uplinks":[]}}`, port))
	useWGController(t, &statsWGController{})
	guard := &recordingHostFirewallGuard{}
	useHostFirewallGuard(t, guard)
	dataDir := writeUpConfig(t, apiBase, upDaemonYAML(t)+
		"reconcile:\n  interval: 1s\n"+
		"uplink:\n  enabled: true\n"+
		"wireguard:\n  interface_name: "+readdressTestInterface+"\n  mtu: 1420\n")
	seedIdentity(t, dataDir, upResumedNodeID, upResumedNSK)
	shutdown := startRunUp(t)

	waitUntil(t, "the guard to get the uplink port", func() bool {
		p, ok := guard.lastInputPort()
		return ok && p != nil
	})
	p, _ := guard.lastInputPort()
	if int(p.Port) != port || !reflect.DeepEqual(p.Sources, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}) {
		t.Errorf("input port = %+v, want port %d and sources 10.0.0.0/8", p, port)
	}
	waitUntil(t, "an uplink status report", func() bool { return cp.lastStatus() != "" })
	info, err := os.Stat(filepath.Join(dataDir, "uplink-tls.key"))
	if err != nil {
		t.Fatalf("the listener's key: %v", err)
	}
	if mode := info.Mode().Perm(); runtime.GOOS != "windows" && mode != 0o600 {
		t.Errorf("uplink-tls.key mode = %04o, want 0600", mode)
	}

	if p, _ := guard.lastInputPort(); p == nil {
		t.Fatal("the guard got nil before serve null")
	}
	cp.setState(`{"uplink":{"serve":null,"uplinks":[]}}`)
	waitUntil(t, "the guard to get nil after serve null", func() bool {
		p, ok := guard.lastInputPort()
		return ok && p == nil
	})
	waitUntil(t, "a stopped report", func() bool { return cp.lastStatus() == `{"state":"stopped"}` })
	shutdown()
	if _, _, closes := guard.lifecycle(); closes != 1 {
		t.Errorf("guard closes = %d, want 1", closes)
	}
}

// An invalid uplink section stops plexd up before it reaches the control
// plane, and a local key file it cannot use stops it before the reconciler
// starts.
func TestRunUp_UplinkConfigErrors(t *testing.T) {
	t.Run("a key name with a colon", func(t *testing.T) {
		apiBase, requests := countingControlPlane(t)
		writeUpConfig(t, apiBase, upDaemonYAML(t)+
			"uplink:\n  enabled: true\n  access_keys:\n    - name: site:local\n      secret_file: /etc/plexd/uplink.key\n")
		err := runUp(upCmd, nil)
		if err == nil || !strings.Contains(err.Error(), "uplink: config: access_keys[0]: name") {
			t.Fatalf("runUp() = %v, want the uplink name error", err)
		}
		if n := requests.Load(); n != 0 {
			t.Errorf("control plane requests = %d, want none", n)
		}
	})

	t.Run("a missing secret file", func(t *testing.T) {
		t.Setenv("KUBERNETES_SERVICE_HOST", "")
		cp, apiBase := newUplinkControlPlane(t, "{}")
		useWGController(t, &statsWGController{})
		useHostFirewallGuard(t, &recordingHostFirewallGuard{})
		useFirewallController(t, nil)
		missing := filepath.Join(t.TempDir(), "uplink-local.key")
		dataDir := writeUpConfig(t, apiBase, upDaemonYAML(t)+
			"uplink:\n  enabled: true\n  access_keys:\n    - name: site-local\n      secret_file: "+missing+"\n"+
			"wireguard:\n  interface_name: "+readdressTestInterface+"\n  mtu: 1420\n")
		seedIdentity(t, dataDir, upResumedNodeID, upResumedNSK)
		err := runUp(upCmd, nil)
		if err == nil || !strings.Contains(err.Error(), "uplink: config: access_keys[0]: secret_file: ") {
			t.Fatalf("runUp() = %v, want the secret_file error", err)
		}
		for _, r := range cp.requests() {
			if strings.HasSuffix(r, "/state") {
				t.Errorf("request %q: the reconciler pulled before the error", r)
			}
		}
	})
}
