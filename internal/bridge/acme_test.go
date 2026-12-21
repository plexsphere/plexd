package bridge

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/plexsphere/plexd/internal/api"
)

// ---------------------------------------------------------------------------
// ACMEManager tests
// ---------------------------------------------------------------------------

// newTestACMEManager returns an ACMEManager over a temporary cache whose
// requests go to a recording transport that answers none. It is torn down
// when the test ends.
func newTestACMEManager(t *testing.T) (*ACMEManager, *acmeTestTransport, *relayLog) {
	t.Helper()
	logger, logs := newRelayLogger()
	transport := &acmeTestTransport{}
	mgr := NewACMEManager(ACMEConfig{CacheDir: t.TempDir(), HTTPTransport: transport}, logger)
	t.Cleanup(func() { _ = mgr.Teardown() })
	return mgr, transport, logs
}

// activeAccount returns the account the manager uses now, or nil.
func activeAccount(m *ACMEManager) *acmeAccount {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.account
}

func TestACMEManager_InactiveWithoutAccount(t *testing.T) {
	mgr, transport, _ := newTestACMEManager(t)
	settings := &api.IngressACME{DirectoryURL: "https://ca.example/dir"}

	for _, tc := range []struct {
		name      string
		configure func()
	}{
		{name: "new"},
		{name: "nil settings and no hosts", configure: func() { mgr.Configure(nil, nil) }},
		{name: "settings and no hosts", configure: func() { mgr.Configure(settings, nil) }},
		{name: "nil settings and a host", configure: func() { mgr.Configure(nil, []string{"api.example.com"}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.configure != nil {
				tc.configure()
			}
			if mgr.Active() {
				t.Error("Active = true, want false")
			}
			_, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "api.example.com"})
			if err == nil || err.Error() != "bridge: acme: no account is configured" {
				t.Errorf("GetCertificate = %v, want %q", err, "bridge: acme: no account is configured")
			}
			for _, name := range []string{"api.example.com", "API.example.com", "", "x"} {
				if mgr.HasHost(name) {
					t.Errorf("HasHost(%q) = true, want false", name)
				}
			}
		})
	}
	if got := transport.requests(); len(got) != 0 {
		t.Errorf("requests = %v, want none", got)
	}
}

func TestACMEManager_ConfigureNoHostsRetiresTheAccount(t *testing.T) {
	mgr, _, _ := newTestACMEManager(t)
	settings := &api.IngressACME{DirectoryURL: "https://ca.example/dir"}
	mgr.Configure(settings, []string{"api.example.com"})
	acct := activeAccount(mgr)
	if !mgr.Active() || acct == nil {
		t.Fatal("Active = false after Configure with a host, want true")
	}

	mgr.Configure(settings, nil)
	if mgr.Active() || mgr.HasHost("api.example.com") {
		t.Error("the account is still active without hosts")
	}
	if !acct.gate.retired() {
		t.Error("the replaced account's gate is open, want it retired")
	}
}

func TestACMEManager_HostPolicy(t *testing.T) {
	mgr, _, _ := newTestACMEManager(t)
	mgr.Configure(&api.IngressACME{DirectoryURL: "https://ca.example/dir"}, []string{"api.example.com"})
	policy := activeAccount(mgr).manager.HostPolicy

	if err := policy(t.Context(), "API.Example.COM"); err != nil {
		t.Errorf("HostPolicy(API.Example.COM) = %v, want nil", err)
	}
	const want = `bridge: acme: "x.example.com" is not the sni_host of an acme rule`
	if err := policy(t.Context(), "x.example.com"); err == nil || err.Error() != want {
		t.Errorf("HostPolicy(x.example.com) = %v, want %q", err, want)
	}
	// autocert returns the policy's error unchanged and asks no CA.
	if _, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "x.example.com"}); err == nil || err.Error() != want {
		t.Errorf("GetCertificate(x.example.com) = %v, want %q", err, want)
	}
	if !mgr.HasHost("API.example.com") || mgr.HasHost("x.example.com") {
		t.Errorf("HasHost(API.example.com), HasHost(x.example.com) = %v, %v, want true, false",
			mgr.HasHost("API.example.com"), mgr.HasHost("x.example.com"))
	}
}

func TestACMEManager_ConfigureReplacesTheManager(t *testing.T) {
	mgr, _, logs := newTestACMEManager(t)
	const configured = `msg="acme account configured"`
	settings := api.IngressACME{DirectoryURL: "https://ca.example/dir", ContactEmail: "ops@example.com"}
	mgr.Configure(&settings, []string{"a.example.com"})
	first := activeAccount(mgr)
	if got := logLines(logs, configured, "directory_url=https://ca.example/dir", "contact=true", "hosts=1"); got != 1 {
		t.Fatalf("%d 'acme account configured' lines, want 1:\n%s", got, logs.String())
	}

	mgr.Configure(&settings, []string{"a.example.com", "b.example.com"})
	if activeAccount(mgr) != first {
		t.Fatal("a joining host replaced the manager, want it kept")
	}
	if got := logLines(logs, configured); got != 1 {
		t.Errorf("%d 'acme account configured' lines after a joining host, want 1", got)
	}

	prev := first
	for i, tc := range []struct {
		name     string
		settings api.IngressACME
		hosts    []string
	}{
		{name: "changed directory_url", settings: api.IngressACME{DirectoryURL: "https://other.example/dir", ContactEmail: "ops@example.com"}, hosts: []string{"a.example.com", "b.example.com"}},
		{name: "changed contact_email", settings: api.IngressACME{DirectoryURL: "https://other.example/dir", ContactEmail: "admin@example.com"}, hosts: []string{"a.example.com", "b.example.com"}},
		{name: "removed host", settings: api.IngressACME{DirectoryURL: "https://other.example/dir", ContactEmail: "admin@example.com"}, hosts: []string{"a.example.com"}},
	} {
		mgr.Configure(&tc.settings, tc.hosts)
		cur := activeAccount(mgr)
		if cur == nil || cur == prev {
			t.Fatalf("%s kept the manager, want it replaced", tc.name)
		}
		if !prev.gate.retired() {
			t.Errorf("%s: the replaced manager's gate is open, want it retired", tc.name)
		}
		if got := logLines(logs, configured, "contact=true"); got != i+2 {
			t.Errorf("%s: %d 'acme account configured' lines with contact=true, want %d:\n%s", tc.name, got, i+2, logs.String())
		}
		prev = cur
	}
	if s := logs.String(); strings.Contains(s, "ops@example.com") || strings.Contains(s, "admin@example.com") {
		t.Errorf("the log carries a contact address:\n%s", s)
	}
}

func TestACMEManager_RetiredManagerIsCutOff(t *testing.T) {
	mgr, transport, logs := newTestACMEManager(t)
	const failed = `msg="bridge: acme: obtain certificate failed"`
	const one, two = "https://one.example/dir", "https://two.example/dir"
	countOf := func(url string) int {
		n := 0
		for _, u := range transport.requests() {
			if u == url {
				n++
			}
		}
		return n
	}

	mgr.Configure(&api.IngressACME{DirectoryURL: one}, []string{"a.example.com"})
	logs.waitFor(t, failed, 1)
	if got := transport.requests(); len(got) == 0 || got[0] != one {
		t.Fatalf("requests = %v, want the first to the directory %s", got, one)
	}
	old := activeAccount(mgr)

	mgr.Configure(&api.IngressACME{DirectoryURL: two}, []string{"a.example.com"})
	logs.waitFor(t, failed, 2)
	before := countOf(one)

	_, err := old.client.Discover(t.Context())
	if !errors.Is(err, errACMERetired) {
		t.Errorf("Discover through the retired manager's client = %v, want errACMERetired", err)
	}
	if _, err := old.client.HTTPClient.Get(one); !errors.Is(err, errACMERetired) {
		t.Errorf("GET through the retired manager's client = %v, want errACMERetired", err)
	}
	if got := countOf(one); got != before {
		t.Errorf("%d requests reached the transport for %s, want still %d", got, one, before)
	}
	for _, u := range transport.requests() {
		if u != one {
			if u != two {
				t.Errorf("the active manager's first request went to %s, want %s", u, two)
			}
			break
		}
	}
	if countOf(two) == 0 {
		t.Errorf("no request reached %s, the active manager's directory", two)
	}
}

func TestACMEManager_ObtainFailureIsLogged(t *testing.T) {
	mgr, _, logs := newTestACMEManager(t)
	const failed = `msg="bridge: acme: obtain certificate failed"`
	settings := &api.IngressACME{DirectoryURL: "https://ca.example/dir"}
	failedFor := func(host string) int {
		return logLines(logs, `level=ERROR`, failed, "sni_host="+host, errNoNetwork.Error())
	}

	mgr.Configure(settings, []string{"a.example.com", "b.example.com"})
	logs.waitFor(t, failed, 2)
	mgr.Configure(settings, []string{"a.example.com", "b.example.com"})
	mgr.Configure(settings, []string{"a.example.com", "b.example.com", "c.example.com"})
	logs.waitFor(t, failed, 3)
	if err := mgr.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	for _, host := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		if got := failedFor(host); got != 1 {
			t.Errorf("%d 'obtain certificate failed' lines for %s, want 1:\n%s", got, host, logs.String())
		}
	}

	mgr.Configure(settings, []string{"a.example.com"})
	logs.waitFor(t, failed, 4)
	if got := failedFor("a.example.com"); got != 2 {
		t.Errorf("%d 'obtain certificate failed' lines for a.example.com after a new Configure, want 2", got)
	}
	if err := mgr.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if err := mgr.Teardown(); err != nil {
		t.Fatalf("second Teardown: %v", err)
	}
}

func TestACMEManager_CacheDir(t *testing.T) {
	dir := t.TempDir()
	settings := &api.IngressACME{DirectoryURL: "https://ca.example/dir"}
	for _, tc := range []struct {
		name string
		dir  string
		want autocert.Cache
	}{
		{name: "a directory", dir: dir, want: autocert.DirCache(dir)},
		{name: "memory only", dir: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr := NewACMEManager(ACMEConfig{CacheDir: tc.dir, HTTPTransport: &acmeTestTransport{}}, discardLogger())
			t.Cleanup(func() { _ = mgr.Teardown() })
			mgr.getCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				return nil, errNoNetwork
			}
			mgr.Configure(settings, []string{"a.example.com"})
			if got := activeAccount(mgr).manager.Cache; got != tc.want {
				t.Errorf("Cache = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestACMEManager_Teardown_Idempotent(t *testing.T) {
	mgr, _, _ := newTestACMEManager(t)
	if err := mgr.Teardown(); err != nil {
		t.Fatalf("first Teardown: %v", err)
	}
	if err := mgr.Teardown(); err != nil {
		t.Fatalf("second Teardown: %v", err)
	}
}

func TestACMERetryBackoff(t *testing.T) {
	gate := newACMEGate(&acmeTestTransport{})
	t.Cleanup(gate.retire)
	backoff := acmeRetryBackoff(gate)
	req := httptest.NewRequest(http.MethodGet, "https://ca.example/dir", nil)
	answer := func(retryAfter string) *http.Response {
		resp := &http.Response{StatusCode: http.StatusServiceUnavailable, Header: make(http.Header)}
		if retryAfter != "" {
			resp.Header.Set("Retry-After", retryAfter)
		}
		return resp
	}

	for _, tc := range []struct {
		name       string
		n          int
		retryAfter string
		want       time.Duration
	}{
		{name: "Retry-After 3600", n: 1, retryAfter: "3600", want: -1},
		{name: "an HTTP date an hour ahead", n: 1, retryAfter: time.Now().Add(time.Hour).UTC().Format(http.TimeFormat), want: -1},
		{name: "Retry-After 3", n: 1, retryAfter: "3", want: 3 * time.Second},
		{name: "Retry-After 3 on the fifth retry", n: 5, retryAfter: "3", want: 3 * time.Second},
		{name: "Retry-After 0 counts as absent", n: 2, retryAfter: "0", want: 2 * time.Second},
		{name: "a Retry-After that does not parse counts as absent", n: 3, retryAfter: "soon", want: 4 * time.Second},
	} {
		if got := backoff(tc.n, req, answer(tc.retryAfter)); got != tc.want {
			t.Errorf("%s: backoff(%d) = %v, want %v", tc.name, tc.n, got, tc.want)
		}
	}
	for i, want := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 10 * time.Second, 10 * time.Second} {
		if got := backoff(i+1, req, answer("")); got != want {
			t.Errorf("without Retry-After: backoff(%d) = %v, want %v", i+1, got, want)
		}
	}

	gate.retire()
	for _, retryAfter := range []string{"", "3"} {
		if got := backoff(1, req, answer(retryAfter)); got != -1 {
			t.Errorf("after retire, Retry-After %q: backoff(1) = %v, want -1", retryAfter, got)
		}
	}
}

// acmeUnavailableTransport answers every request 503 with Retry-After: 3600
// and a problem document, counts the requests, and closes first on the first.
type acmeUnavailableTransport struct {
	first    chan struct{}
	once     sync.Once
	requests atomic.Int64
}

func (t *acmeUnavailableTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
	t.requests.Add(1)
	t.once.Do(func() { close(t.first) })
	const body = `{"type":"urn:ietf:params:acme:error:serverInternal","detail":"come back in an hour"}`
	return &http.Response{
		Status:        "503 Service Unavailable",
		StatusCode:    http.StatusServiceUnavailable,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"application/problem+json"}, "Retry-After": {"3600"}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}, nil
}

// TestACMEManager_TeardownDoesNotWaitOutRetryAfter has the CA answer 503 with
// a Retry-After of an hour: the account does not sleep it out, so Teardown
// returns at once and the CA was asked once.
func TestACMEManager_TeardownDoesNotWaitOutRetryAfter(t *testing.T) {
	logger, logs := newRelayLogger()
	transport := &acmeUnavailableTransport{first: make(chan struct{})}
	mgr := NewACMEManager(ACMEConfig{CacheDir: t.TempDir(), HTTPTransport: transport}, logger)
	t.Cleanup(func() { _ = mgr.Teardown() })

	mgr.Configure(&api.IngressACME{DirectoryURL: "https://ca.example/dir"}, []string{"a.example.com"})
	select {
	case <-transport.first:
	case <-time.After(2 * time.Second):
		t.Fatal("no request reached the transport within 2s")
	}

	start := time.Now()
	if err := mgr.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("Teardown returned after %v, want within 1s", elapsed)
	}
	if n := transport.requests.Load(); n != 1 {
		t.Errorf("the transport saw %d requests, want 1", n)
	}
	if got := logLines(logs, "still running after teardown"); got != 0 {
		t.Errorf("Teardown logged that requests are still running:\n%s", logs.String())
	}
}

// TestACMEManager_TeardownWaitIsBounded holds an obtaining goroutine past the
// teardown wait: Teardown returns at the bound, logs a warning and stays
// idempotent.
func TestACMEManager_TeardownWaitIsBounded(t *testing.T) {
	mgr, _, logs := newTestACMEManager(t)
	const wait = 100 * time.Millisecond
	mgr.teardownWait = wait
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	mgr.getCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		once.Do(func() { close(entered) })
		<-release
		return nil, errNoNetwork
	}
	// Registered after newTestACMEManager, so it runs before its Teardown.
	t.Cleanup(func() { close(release) })

	mgr.Configure(&api.IngressACME{DirectoryURL: "https://ca.example/dir"}, []string{"a.example.com"})
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the certificate was not asked for within 2s")
	}

	start := time.Now()
	if err := mgr.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if elapsed := time.Since(start); elapsed < wait || elapsed > time.Second {
		t.Errorf("Teardown returned after %v, want at the %v bound", elapsed, wait)
	}
	const warning = `level=WARN msg="bridge: acme: certificate requests still running after teardown" component=bridge`
	if got := logLines(logs, warning); got != 1 {
		t.Errorf("%d warnings that requests are still running, want 1:\n%s", got, logs.String())
	}
	if err := mgr.Teardown(); err != nil {
		t.Fatalf("second Teardown: %v", err)
	}
	if mgr.Active() {
		t.Error("Active = true after Teardown, want false")
	}
}

// requestedHosts is a getCertificate hook that records the server name of
// every hello and answers each with err.
type requestedHosts struct {
	mu    sync.Mutex
	names []string
	err   error
}

func (r *requestedHosts) get(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.names = append(r.names, hello.ServerName)
	return nil, r.err
}

// count returns how many hellos named host.
func (r *requestedHosts) count(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, name := range r.names {
		if name == host {
			n++
		}
	}
	return n
}

// waitObtained waits up to 2 s until no obtain goroutine and no Obtain call of
// the manager runs. Configure counts its goroutines before it returns, so the
// wait covers every goroutine the calls before it started.
func waitObtained(t *testing.T, m *ACMEManager) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		m.mu.Lock()
		n := m.obtaining
		m.mu.Unlock()
		if n == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d certificate requests still running after 2s", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestACMEManager_ConfigureDrivenHost configures the desktop relay's host as a
// driven host: the account admits it as it admits an acme rule's host, but
// obtains no certificate for it ahead of the first client. A host in both
// lists is driven, and obtained once it stays among the hosts alone. A driven
// host that leaves the set leaves the account, as an acme rule's host does.
func TestACMEManager_ConfigureDrivenHost(t *testing.T) {
	mgr, transport, logs := newTestACMEManager(t)
	hook := &requestedHosts{err: errNoNetwork}
	mgr.getCertificate = hook.get
	settings := &api.IngressACME{DirectoryURL: "https://ca.example/dir"}
	const relay, rule = "relay.example.com", "a.example.com"

	mgr.Configure(settings, nil, "Relay.example.com")
	waitObtained(t, mgr)
	if !mgr.Active() || !mgr.HasHost(relay) {
		t.Fatalf("Active, HasHost(%s) = %v, %v with a driven host alone, want true, true", relay, mgr.Active(), mgr.HasHost(relay))
	}
	if err := activeAccount(mgr).manager.HostPolicy(t.Context(), "RELAY.example.com"); err != nil {
		t.Errorf("HostPolicy(RELAY.example.com) = %v, want nil", err)
	}
	if n := hook.count(relay); n != 0 {
		t.Errorf("%d certificate requests for the driven host, want none", n)
	}
	first := activeAccount(mgr)

	mgr.Configure(settings, []string{rule}, relay)
	waitObtained(t, mgr)
	if activeAccount(mgr) != first {
		t.Error("a joining acme rule host replaced the account, want it kept")
	}
	if hook.count(rule) != 1 || hook.count(relay) != 0 {
		t.Errorf("certificate requests for %s, %s = %d, %d, want 1, 0", rule, relay, hook.count(rule), hook.count(relay))
	}

	// The relay's host also names an acme rule: it stays driven.
	mgr.Configure(settings, []string{rule, relay}, relay)
	waitObtained(t, mgr)
	if activeAccount(mgr) != first || hook.count(relay) != 0 {
		t.Errorf("account kept, requests for %s = %v, %d, want true, 0", relay, activeAccount(mgr) == first, hook.count(relay))
	}

	// The claim ends and the acme rule keeps the host: the account obtains it.
	mgr.Configure(settings, []string{rule, relay})
	waitObtained(t, mgr)
	if activeAccount(mgr) != first || hook.count(relay) != 1 || hook.count(rule) != 1 {
		t.Errorf("account kept, requests for %s, %s = %v, %d, %d, want true, 1, 1",
			relay, rule, activeAccount(mgr) == first, hook.count(relay), hook.count(rule))
	}

	// The relay's host leaves: a new account, without it.
	mgr.Configure(settings, []string{rule}, relay)
	waitObtained(t, mgr)
	mgr.Configure(settings, []string{rule})
	waitObtained(t, mgr)
	if cur := activeAccount(mgr); cur == nil || cur == first {
		t.Fatal("the driven host left and the account was kept, want it replaced")
	}
	if !first.gate.retired() {
		t.Error("the replaced account's gate is open, want it retired")
	}
	if mgr.HasHost(relay) || !mgr.HasHost(rule) {
		t.Errorf("HasHost(%s), HasHost(%s) = %v, %v, want false, true", relay, rule, mgr.HasHost(relay), mgr.HasHost(rule))
	}
	if err := activeAccount(mgr).manager.HostPolicy(t.Context(), relay); err == nil {
		t.Errorf("HostPolicy(%s) after it left = nil, want an error", relay)
	}

	// nil settings retire the account, also with a driven host.
	mgr.Configure(nil, nil, relay)
	if mgr.Active() || mgr.HasHost(relay) {
		t.Error("the account is active with nil settings, want it retired")
	}
	if err := mgr.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if n := hook.count(relay); n != 1 {
		t.Errorf("%d certificate requests for %s in all, want the 1 after the claim ended", n, relay)
	}
	if got := transport.requests(); len(got) != 0 {
		t.Errorf("requests = %v, want none past the hook", got)
	}
	if got := logLines(logs, `msg="bridge: acme: obtain certificate failed"`, "sni_host="+relay); got != 1 {
		t.Errorf("%d 'obtain certificate failed' lines for %s, want 1:\n%s", got, relay, logs.String())
	}
}

// TestACMEManager_Obtain orders a driven host's certificate on demand: each
// call makes one attempt and returns its error without a log line, a success
// marks the host issued and signals the change, a host the account does not
// hold and a manager without an account are refused, a retired account's
// result reads errACMERetired, and the call counts as a request Teardown
// waits for.
func TestACMEManager_Obtain(t *testing.T) {
	const relay, rule = "relay.example.com", "a.example.com"
	settings := &api.IngressACME{DirectoryURL: "https://ca.example/dir"}

	t.Run("one attempt per call", func(t *testing.T) {
		mgr, _, logs := newTestACMEManager(t)
		cert := selfSignedCert(t, relay)
		orderErr := errors.New("acme: order failed")
		var calls atomic.Int64
		var fail atomic.Bool
		fail.Store(true)
		mgr.getCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			calls.Add(1)
			if fail.Load() {
				return nil, orderErr
			}
			return &cert, nil
		}
		changed := make(chan struct{}, 8)
		mgr.OnIssuedChange(func() { changed <- struct{}{} })

		const want = "bridge: acme: no account is configured"
		if err := mgr.Obtain(relay); err == nil || err.Error() != want {
			t.Errorf("Obtain without an account = %v, want %q", err, want)
		}

		mgr.Configure(settings, []string{rule}, relay)
		waitObtained(t, mgr)
		before := calls.Load()
		if err := mgr.Obtain(relay); !errors.Is(err, orderErr) {
			t.Errorf("Obtain = %v, want the order's error", err)
		}
		if n := calls.Load() - before; n != 1 {
			t.Errorf("Obtain asked %d times, want 1", n)
		}
		if mgr.Issued(relay) {
			t.Error("Issued after a failed Obtain = true, want false")
		}

		fail.Store(false)
		if err := mgr.Obtain("RELAY.example.com"); err != nil {
			t.Fatalf("Obtain: %v", err)
		}
		requireSignal(t, changed, "Obtain succeeded")
		if !mgr.Issued(relay) {
			t.Error("Issued after Obtain succeeded = false, want true")
		}
		// An acme rule's host is a host of the account too.
		if err := mgr.Obtain(rule); err != nil {
			t.Errorf("Obtain(%s) = %v, want nil", rule, err)
		}

		before = calls.Load()
		const unknown = `bridge: acme: "x.example.com" is not a host of the account`
		if err := mgr.Obtain("x.example.com"); err == nil || err.Error() != unknown {
			t.Errorf("Obtain(x.example.com) = %v, want %q", err, unknown)
		}
		if err := mgr.Obtain(""); err == nil {
			t.Error("Obtain(\"\") = nil, want an error")
		}
		if n := calls.Load() - before; n != 0 {
			t.Errorf("a refused Obtain asked %d times, want none", n)
		}
		if got := logLines(logs, "level=ERROR"); got != 1 {
			t.Errorf("%d Error lines, want only the obtain of %s ahead of the first client:\n%s", got, rule, logs.String())
		}
	})

	t.Run("through autocert", func(t *testing.T) {
		mgr, transport, logs := newTestACMEManager(t)
		mgr.Configure(settings, nil, relay)
		err := mgr.Obtain(relay)
		if err == nil || !strings.Contains(err.Error(), errNoNetwork.Error()) {
			t.Fatalf("Obtain = %v, want the transport's error", err)
		}
		if got := transport.requests(); len(got) == 0 || got[0] != settings.DirectoryURL {
			t.Errorf("requests = %v, want the first to the directory %s", got, settings.DirectoryURL)
		}
		if got := logLines(logs, `msg="bridge: acme: obtain certificate failed"`); got != 0 {
			t.Errorf("Obtain logged %d 'obtain certificate failed' lines, want none:\n%s", got, logs.String())
		}
	})

	t.Run("retired while it runs", func(t *testing.T) {
		mgr, _, _ := newTestACMEManager(t)
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		mgr.getCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			once.Do(func() { close(entered) })
			<-release
			return nil, errNoNetwork
		}
		mgr.Configure(settings, nil, relay)
		done := make(chan error, 1)
		go func() { done <- mgr.Obtain(relay) }()
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("Obtain did not ask for the certificate within 2s")
		}
		mgr.mu.Lock()
		n := mgr.obtaining
		mgr.mu.Unlock()
		if n != 1 {
			t.Errorf("%d requests counted while Obtain runs, want 1, so Teardown waits for it", n)
		}

		mgr.Configure(&api.IngressACME{DirectoryURL: "https://other.example/dir"}, nil, relay)
		close(release)
		select {
		case err := <-done:
			if !errors.Is(err, errACMERetired) {
				t.Errorf("Obtain on a replaced account = %v, want errACMERetired", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Obtain did not return within 2s")
		}
		waitObtained(t, mgr)
	})
}

// cacheCertificate writes a certificate for host and its ECDSA key into dir
// as autocert.DirCache keeps an ECDSA certificate, so an account over dir
// finds it without a CA, and returns it.
func cacheCertificate(t *testing.T, dir, host string) *tls.Certificate {
	t.Helper()
	cert := selfSignedCert(t, host)
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})...)
	if err := os.WriteFile(filepath.Join(dir, host), data, 0o600); err != nil {
		t.Fatalf("write the cached certificate: %v", err)
	}
	return &cert
}

// rsaOnlyHello is the hello of a client that offers no ECDSA, for which
// autocert looks up, and orders, an RSA certificate.
func rsaOnlyHello(host string) *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{
		ServerName:   host,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	}
}

// TestACMEManager_DrivenHostIssuedByObtainAlone marks a driven host issued or
// not by Obtain alone: a client's request, failed or not, leaves the mark, a
// host that becomes driven forgets a client's mark, and one that stops being
// driven is marked by its clients again. issuedCertificate hands out the
// certificate Obtain got, whatever a client offers, without a request to the
// CA, and refuses a host that is not driven or not issued.
func TestACMEManager_DrivenHostIssuedByObtainAlone(t *testing.T) {
	const relay = "relay.example.com"
	settings := &api.IngressACME{DirectoryURL: "https://ca.example/dir"}

	t.Run("through autocert", func(t *testing.T) {
		mgr, transport, _ := newTestACMEManager(t)
		changed := make(chan struct{}, 8)
		mgr.OnIssuedChange(func() { changed <- struct{}{} })
		mgr.Configure(settings, nil, relay)
		if _, err := mgr.issuedCertificate(relay); err == nil {
			t.Error("issuedCertificate before Obtain = nil error, want one")
		}

		cert := cacheCertificate(t, mgr.cfg.CacheDir, relay)
		if err := mgr.Obtain(relay); err != nil {
			t.Fatalf("Obtain from the cache: %v", err)
		}
		requireSignal(t, changed, "Obtain succeeded")
		if got := transport.requests(); len(got) != 0 {
			t.Fatalf("requests = %v after Obtain from the cache, want none", got)
		}

		// A client that offers no ECDSA asks autocert for an RSA certificate,
		// which it orders and fails to get.
		if _, err := mgr.GetCertificate(rsaOnlyHello(relay)); err == nil {
			t.Fatal("GetCertificate for an RSA-only hello = nil error, want the failed order's")
		}
		ordered := len(transport.requests())
		if ordered == 0 {
			t.Fatal("the RSA-only hello made no request, want autocert's order")
		}
		if !mgr.Issued(relay) {
			t.Error("Issued after a client's failed request = false, want true: Obtain alone marks a driven host")
		}
		requireNoSignal(t, changed, "a client's failed request")

		for _, host := range []string{relay, "RELAY.example.com"} {
			got, err := mgr.issuedCertificate(host)
			if err != nil {
				t.Fatalf("issuedCertificate(%s): %v", host, err)
			}
			if !bytes.Equal(got.Certificate[0], cert.Certificate[0]) {
				t.Errorf("issuedCertificate(%s) returned a certificate other than the one Obtain got", host)
			}
		}
		if got := len(transport.requests()); got != ordered {
			t.Errorf("issuedCertificate made %d requests, want none", got-ordered)
		}
	})

	t.Run("a host that becomes driven", func(t *testing.T) {
		mgr, _, _ := newTestACMEManager(t)
		cert := selfSignedCert(t, relay)
		var fail atomic.Bool
		mgr.getCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if fail.Load() {
				return nil, errNoNetwork
			}
			return &cert, nil
		}
		client := func(wantIssued bool, what string) {
			t.Helper()
			_, _ = mgr.GetCertificate(rsaOnlyHello(relay))
			if got := mgr.Issued(relay); got != wantIssued {
				t.Errorf("Issued after %s = %v, want %v", what, got, wantIssued)
			}
		}

		mgr.Configure(settings, []string{relay})
		waitObtained(t, mgr)
		if !mgr.Issued(relay) {
			t.Fatal("Issued after the obtain of an acme rule's host = false, want true")
		}
		if _, err := mgr.issuedCertificate(relay); err == nil {
			t.Error("issuedCertificate for a host that is not driven = nil error, want one")
		}
		acct := activeAccount(mgr)

		mgr.Configure(settings, []string{relay}, relay)
		if activeAccount(mgr) != acct {
			t.Fatal("a host that became driven replaced the account, want it kept")
		}
		if mgr.Issued(relay) {
			t.Error("Issued once the host became driven = true, want false until Obtain")
		}
		client(false, "a client's successful request")
		if err := mgr.Obtain(relay); err != nil {
			t.Fatalf("Obtain: %v", err)
		}
		fail.Store(true)
		client(true, "a client's failed request")

		// The claim ends and the acme rule keeps the host: its clients mark it
		// again.
		mgr.Configure(settings, []string{relay})
		waitObtained(t, mgr)
		client(false, "a client's failed request once the host is not driven")
	})
}

// TestACMEManager_Issued records the outcome of every certificate request
// that is no TLS-ALPN-01 challenge: a success marks the host issued, a later
// failure unmarks it, and a challenge hello changes nothing. Without an
// account, and after Teardown, no host is issued.
func TestACMEManager_Issued(t *testing.T) {
	mgr, _, _ := newTestACMEManager(t)
	settings := &api.IngressACME{DirectoryURL: "https://ca.example/dir"}
	if mgr.Issued("a.example.com") {
		t.Error("Issued without an account = true, want false")
	}

	cert := selfSignedCert(t, "a.example.com")
	var failA atomic.Bool
	mgr.getCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		switch {
		case slices.Contains(hello.SupportedProtos, acme.ALPNProto):
			return &cert, nil
		case hello.ServerName == "b.example.com", failA.Load():
			return nil, errors.New("acme: order failed")
		}
		return &cert, nil
	}
	changed := make(chan struct{}, 8)
	mgr.OnIssuedChange(func() { changed <- struct{}{} })

	mgr.Configure(settings, []string{"a.example.com", "b.example.com"})
	requireSignal(t, changed, "the obtain of a.example.com succeeded")
	if !mgr.Issued("A.example.com") {
		t.Error("Issued(A.example.com) after its obtain succeeded = false, want true")
	}

	// b.example.com's obtain fails, and its only successful hello offers
	// acme-tls/1.
	if _, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "b.example.com", SupportedProtos: []string{acme.ALPNProto}}); err != nil {
		t.Fatalf("GetCertificate for the challenge hello: %v", err)
	}
	if mgr.Issued("b.example.com") {
		t.Error("Issued(b.example.com) after a failed obtain and a successful challenge hello = true, want false")
	}

	failA.Store(true)
	if _, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "a.example.com"}); err == nil {
		t.Fatal("GetCertificate for a.example.com: nil error, want the order failure")
	}
	requireSignal(t, changed, "a.example.com's request failed")
	if mgr.Issued("a.example.com") {
		t.Error("Issued(a.example.com) after a failed request = true, want false")
	}

	failA.Store(false)
	if _, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "a.example.com"}); err != nil {
		t.Fatalf("GetCertificate for a.example.com: %v", err)
	}
	requireSignal(t, changed, "a.example.com's request succeeded again")
	if err := mgr.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if mgr.Issued("a.example.com") {
		t.Error("Issued(a.example.com) after Teardown = true, want false")
	}
	requireNoSignal(t, changed, "Teardown")
}
