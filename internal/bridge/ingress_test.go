package bridge

import (
	"crypto/tls"
	"errors"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/reconcile"
)

// ---------------------------------------------------------------------------
// IngressManager tests
// ---------------------------------------------------------------------------

// ingressTestConfig returns a bridge config whose ingress_enabled is set to
// enabled, so ingressTestConfig(false) is the opted-out bridge.
func ingressTestConfig(enabled bool) Config {
	cfg := Config{
		Enabled:         true,
		AccessInterface: "eth1",
		AccessSubnets:   []string{"10.0.0.0/24"},
		IngressEnabled:  BoolPtr(enabled),
	}
	cfg.ApplyDefaults()
	return cfg
}

// newActiveIngressManager returns a set-up manager whose teardown runs when the
// test ends. Its ACME account and certificate fetch never leave the test.
func newActiveIngressManager(t *testing.T, ctrl IngressController) (*IngressManager, *relayLog) {
	t.Helper()
	fx := newIngressFixture(t, ctrl)
	return fx.mgr, fx.logs
}

// rulesBlock returns a block of rules without an acme member.
func rulesBlock(rules ...api.IngressRule) api.IngressConfig {
	return api.IngressConfig{Rules: rules}
}

// testACME is the acme member of the tests' blocks.
var testACME = &api.IngressACME{DirectoryURL: "https://ca.example/dir", ContactEmail: "ops@example.com"}

// terminateRule returns a terminate rule for host that names the Secret
// secret.
func terminateRule(slug string, port int, host, secret string, targetPort int) api.IngressRule {
	r := ingressRule(slug, port, host, targetPort)
	r.Mode = api.IngressModeTerminate
	r.CertificateSecretName = secret
	return r
}

// acmeRule returns an acme rule for host.
func acmeRule(slug string, port int, host string, targetPort int) api.IngressRule {
	r := ingressRule(slug, port, host, targetPort)
	r.Mode = api.IngressModeACME
	return r
}

// ingressRule returns a passthrough rule to 127.0.0.1 on targetPort.
func ingressRule(slug string, port int, host string, targetPort int) api.IngressRule {
	return api.IngressRule{
		ID:            "id-" + slug,
		Slug:          slug,
		ListenPort:    port,
		Mode:          api.IngressModePassthrough,
		SNIHost:       host,
		TargetNodeID:  "node-" + slug,
		TargetAddress: "127.0.0.1",
		TargetPort:    targetPort,
	}
}

// fourRules returns three SNI rules on 443 and a plain rule on 7022.
func fourRules() []api.IngressRule {
	return []api.IngressRule{
		ingressRule("a", 443, "a.example.com", 9441),
		ingressRule("b", 443, "b.example.com", 9442),
		ingressRule("wild", 443, "*.apps.example.com", 9443),
		ingressRule("plain", 7022, "", 9022),
	}
}

// logLines counts the log lines that carry every needle.
func logLines(logs *relayLog, needles ...string) int {
	n := 0
	for _, line := range strings.Split(logs.String(), "\n") {
		ok := true
		for _, needle := range needles {
			if !strings.Contains(line, needle) {
				ok = false
				break
			}
		}
		if ok && line != "" {
			n++
		}
	}
	return n
}

// bothOptedOutConfig returns the config of a bridge that opts out of public
// ingress and of the desktop relay.
func bothOptedOutConfig() Config {
	cfg := ingressTestConfig(false)
	cfg.DesktopRelayEnabled = BoolPtr(false)
	return cfg
}

// testRelayHost is the desktop relay's host in the tests.
const testRelayHost = "relay.example.com"

// relayClaim returns a claim of testRelayHost on port with the tests' acme
// settings, handing its connections to accept.
func relayClaim(port int, accept func(net.Conn)) *DesktopRelayClaim {
	return &DesktopRelayClaim{Host: testRelayHost, Port: port, ACME: testACME, Accept: accept}
}

// discardRelayConn is an Accept that closes every connection.
func discardRelayConn(conn net.Conn) { _ = conn.Close() }

// relayAccepts is a claim's Accept that records each connection it receives
// and echoes on it on the goroutine Accept runs on, until the test ends and
// closes it.
type relayAccepts struct {
	conns chan net.Conn
	wg    sync.WaitGroup
	mu    sync.Mutex
	open  []net.Conn
}

func newRelayAccepts(t *testing.T) *relayAccepts {
	t.Helper()
	a := &relayAccepts{conns: make(chan net.Conn, 16)}
	t.Cleanup(func() {
		a.mu.Lock()
		for _, conn := range a.open {
			_ = conn.Close()
		}
		a.mu.Unlock()
		a.wg.Wait()
	})
	return a
}

func (a *relayAccepts) accept(conn net.Conn) {
	a.wg.Add(1)
	defer a.wg.Done()
	a.mu.Lock()
	a.open = append(a.open, conn)
	a.mu.Unlock()
	select {
	case a.conns <- conn:
	default:
	}
	echo(conn)
}

// next returns the next connection Accept received, waiting up to 2 s.
func (a *relayAccepts) next(t *testing.T) net.Conn {
	t.Helper()
	select {
	case conn := <-a.conns:
		return conn
	case <-time.After(2 * time.Second):
		t.Fatal("the relay's Accept received no connection within 2s")
		return nil
	}
}

// none fails the test if Accept received a connection not yet read.
func (a *relayAccepts) none(t *testing.T) {
	t.Helper()
	select {
	case conn := <-a.conns:
		t.Errorf("the relay's Accept received a connection from %s, want none", conn.RemoteAddr())
	default:
	}
}

// tableOf returns the table the listener of port holds, or nil without one.
func tableOf(m *IngressManager, port int) *ingressTable {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l := m.listeners[port]; l != nil {
		return l.table.Load()
	}
	return nil
}

// issueRelayCertificate makes the fixture's ACME account answer every
// certificate request with a certificate for testRelayHost, and obtains it,
// so the account holds it.
func issueRelayCertificate(t *testing.T, fx *ingressFixture) *tls.Certificate {
	t.Helper()
	cert, _ := hookCertificate(t, fx.acme, testRelayHost)
	if err := fx.acme.Obtain(testRelayHost); err != nil {
		t.Fatalf("Obtain(%s): %v", testRelayHost, err)
	}
	return cert
}

// requireRelayTLS fails the test unless DesktopRelayTLS reads state and
// reason.
func requireRelayTLS(t *testing.T, m *IngressManager, state, reason string) {
	t.Helper()
	if s, r := m.DesktopRelayTLS(); s != state || r != reason {
		t.Errorf("DesktopRelayTLS = %q, %q, want %q, %q", s, r, state, reason)
	}
}

// stateOf returns the state of the rule with the given slug.
func stateOf(t *testing.T, mgr *IngressManager, slug string) IngressRuleState {
	t.Helper()
	for _, st := range mgr.RuleStates() {
		if st.Rule.Slug == slug {
			return st
		}
	}
	t.Fatalf("no state for rule %s in %+v", slug, mgr.RuleStates())
	return IngressRuleState{}
}

func TestIngressManager_Setup_Disabled(t *testing.T) {
	mgr := buildIngressFixture(t, &mockIngressController{}, ingressTestConfig(false)).mgr

	if err := mgr.Setup(); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if mgr.IngressStatus() != nil {
		t.Error("IngressStatus should be nil when disabled")
	}
}

func TestIngressManager_Setup_Enabled(t *testing.T) {
	mgr, logs := newActiveIngressManager(t, &mockIngressController{})

	status := mgr.IngressStatus()
	if status == nil {
		t.Fatal("IngressStatus should not be nil when active")
	}
	if !status.Enabled || status.RuleCount != 0 || status.ConnectionCount != 0 {
		t.Errorf("IngressStatus = %+v, want enabled with no rules and no connections", status)
	}
	if got := logLines(logs, `msg="ingress manager started"`, "max_udp_flows=1024"); got != 1 {
		t.Errorf("%d 'ingress manager started' lines with max_udp_flows=1024, want 1:\n%s", got, logs.String())
	}
}

func TestIngressManager_Apply_OneListenerPerPort(t *testing.T) {
	ctrl := newLoopbackIngressController(t)
	mgr, _ := newActiveIngressManager(t, ctrl)

	if err := mgr.Apply(t.Context(), rulesBlock(fourRules()...)); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	calls := ctrl.ingressCallsFor("Listen")
	if got := ctrl.listenAddrs(); len(got) != 2 || got[0] != ":443" || got[1] != ":7022" {
		t.Fatalf("Listen addresses = %v, want [:443 :7022]", got)
	}
	for _, c := range calls {
		if cfg, _ := c.Args[1].(*tls.Config); cfg != nil {
			t.Errorf("Listen(%v) got a tls.Config, want nil", c.Args[0])
		}
	}
	if got := mgr.IngressStatus().RuleCount; got != 4 {
		t.Errorf("RuleCount = %d, want 4", got)
	}

	rules := fourRules()
	rules[1].Mode = api.IngressModeTerminate
	rules[1].CertificateSecretName = "tls-b"
	if err := mgr.Apply(t.Context(), rulesBlock(rules...)); err != nil {
		t.Fatalf("Apply with a terminate rule: %v", err)
	}
	if got := mgr.IngressStatus().RuleCount; got != 3 {
		t.Errorf("RuleCount with a terminate rule without a certificate = %d, want 3", got)
	}
	if got := len(ctrl.ingressCallsFor("Listen")); got != 2 {
		t.Errorf("Listen calls = %d, want still 2", got)
	}
}

func TestIngressManager_Apply_Idempotent(t *testing.T) {
	ctrl := newLoopbackIngressController(t)
	mgr, logs := newActiveIngressManager(t, ctrl)

	rules := fourRules()
	rules[1].Mode = api.IngressModeTerminate
	rules[1].CertificateSecretName = "tls-b"
	invalid := ingressRule("bad", 443, "bad.example.com", 9444)
	invalid.Mode = "tcp"
	rules = append(rules, invalid)
	if err := mgr.Apply(t.Context(), rulesBlock(rules...)); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := mgr.Apply(t.Context(), rulesBlock(rules...)); err != nil {
		t.Fatalf("second Apply: %v", err)
	}

	if got := len(ctrl.ingressCallsFor("Listen")); got != 2 {
		t.Errorf("Listen calls = %d, want 2", got)
	}
	if got := len(ctrl.ingressCallsFor("Close")); got != 0 {
		t.Errorf("Close calls = %d, want 0", got)
	}
	if got := logLines(logs, `msg="ingress rule not served"`); got != 1 {
		t.Errorf("%d 'ingress rule not served' lines, want 1:\n%s", got, logs.String())
	}
	if got := logLines(logs, `msg="ingress certificate not loaded"`, "secret=tls-b", "reason=certificate_secret_not_listed"); got != 1 {
		t.Errorf("%d 'ingress certificate not loaded' lines, want 1:\n%s", got, logs.String())
	}
	if got := logLines(logs, `msg="ingress rule added"`); got != 4 {
		t.Errorf("%d 'ingress rule added' lines, want 4:\n%s", got, logs.String())
	}

	// Rules that share a host by their conditions, applied twice, keep their
	// routes, contexts and proxies and log nothing the second time. They
	// carry client_auth, and the second time the same bundle text sits
	// behind new pointers.
	bundle := newTestCA(t, "integ-idempotent-ca", nil).pem
	api1 := terminateRule("shop-api", 8443, "shop.example.com", "tls-shop", 9081)
	api1.Conditions = api.IngressConditions{PathPrefix: "/api", Headers: []api.IngressHeaderCondition{{Name: "x-tenant", Value: "tenant-7f3a"}, {Name: "x-version", Value: "v-91c2"}}}
	api1.StripPathPrefix = true
	api1.ClientAuth = &api.IngressClientAuth{CABundle: bundle}
	web := terminateRule("shop-web", 8443, "shop.example.com", "tls-shop", 9082)
	web.Conditions.PathPrefix = "/"
	web.ClientAuth = &api.IngressClientAuth{CABundle: bundle}
	shared := append(slices.Clone(rules), api1, web)
	if err := mgr.Apply(t.Context(), rulesBlock(shared...)); err != nil {
		t.Fatalf("Apply with the shared host: %v", err)
	}
	host := mgr.listeners[8443].table.Load().exact["shop.example.com"]
	if host == nil || !host.http || len(host.routes) != 2 {
		t.Fatalf("host = %+v, want an http host with two routes", host)
	}
	lines := strings.Count(logs.String(), "\n")
	same := slices.Clone(shared)
	for i := range same {
		if same[i].ClientAuth != nil {
			same[i].ClientAuth = &api.IngressClientAuth{CABundle: same[i].ClientAuth.CABundle}
		}
	}
	if err := mgr.Apply(t.Context(), rulesBlock(same...)); err != nil {
		t.Fatalf("second Apply with the shared host: %v", err)
	}
	if got := strings.Count(logs.String(), "\n"); got != lines {
		t.Errorf("the second Apply logged %d lines, want none:\n%s", got-lines, logs.String())
	}
	again := mgr.listeners[8443].table.Load().exact["shop.example.com"]
	if again.ctx != host.ctx {
		t.Error("the second Apply gave the host a new context, want the carried one")
	}
	for i, r := range again.routes {
		if r.ctx != host.routes[i].ctx || r.proxy != host.routes[i].proxy || r.proxy == nil {
			t.Errorf("route %s: the second Apply gave it a new context or proxy, want the carried ones", r.rule.Slug)
		}
	}
	if got := logLines(logs, `msg="ingress rule added"`, "slug=shop-api", "path_prefix=/api", "header_names=x-tenant,x-version", "strip_path_prefix=true", "client_auth=true"); got != 1 {
		t.Errorf("%d 'ingress rule added' lines for shop-api with the condition keys and client_auth=true, want 1:\n%s", got, logs.String())
	}
	if got := logLines(logs, `msg="ingress rule added"`, "slug=a ", `path_prefix=""`, `header_names=""`, "strip_path_prefix=false", "client_auth=false"); got != 1 {
		t.Errorf("%d 'ingress rule added' lines for a with empty condition keys and client_auth=false, want 1:\n%s", got, logs.String())
	}
	for _, value := range []string{"tenant-7f3a", "v-91c2"} {
		if strings.Contains(logs.String(), value) {
			t.Errorf("the log carries the header value %s:\n%s", value, logs.String())
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(bundle), "\n") {
		if !strings.HasPrefix(line, "-----") && strings.Contains(logs.String(), line) {
			t.Errorf("the log carries the bundle's line %q:\n%s", line, logs.String())
		}
	}
}

func TestIngressManager_Apply_EmptyClosesEverything(t *testing.T) {
	for name, empty := range map[string][]api.IngressRule{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			ctrl := newLoopbackIngressController(t)
			mgr, logs := newActiveIngressManager(t, ctrl)

			if err := mgr.Apply(t.Context(), rulesBlock(fourRules()...)); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			addr := ctrl.addr(443)
			if err := mgr.Apply(t.Context(), rulesBlock(empty...)); err != nil {
				t.Fatalf("Apply(%s): %v", name, err)
			}

			if got := len(ctrl.ingressCallsFor("Close")); got != 2 {
				t.Errorf("Close calls = %d, want 2", got)
			}
			if states := mgr.RuleStates(); len(states) != 0 {
				t.Errorf("RuleStates = %+v, want empty", states)
			}
			if got := mgr.IngressStatus().RuleCount; got != 0 {
				t.Errorf("RuleCount = %d, want 0", got)
			}
			if conn, err := net.Dial("tcp", addr); err == nil {
				_ = conn.Close()
				t.Errorf("dial %s succeeded after the listener closed", addr)
			}
			if got := logLines(logs, `msg="ingress rule removed"`); got != 4 {
				t.Errorf("%d 'ingress rule removed' lines, want 4:\n%s", got, logs.String())
			}
			for _, port := range []string{"443", "7022"} {
				if got := logLines(logs, `msg="ingress listener closed"`, "listen_port="+port); got != 1 {
					t.Errorf("%d 'ingress listener closed' lines for %s, want 1", got, port)
				}
			}
		})
	}
}

func TestIngressManager_Apply_NotActive(t *testing.T) {
	mgr := buildIngressFixture(t, newLoopbackIngressController(t), ingressTestConfig(true)).mgr

	const want = "bridge: ingress: manager is not active"
	if err := mgr.Apply(t.Context(), rulesBlock(fourRules()...)); err == nil || err.Error() != want {
		t.Errorf("Apply before Setup = %v, want %q", err, want)
	}
	if err := mgr.Setup(); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if err := mgr.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if err := mgr.Apply(t.Context(), rulesBlock(fourRules()...)); err == nil || err.Error() != want {
		t.Errorf("Apply after Teardown = %v, want %q", err, want)
	}

	// A manager of a bridge that opts out of public ingress and the desktop
	// relay opens no UDP socket either. TestIngressManager_DesktopRelayClaim-
	// WithIngressOptedOut covers a bridge that serves the relay alone.
	ctrl := newLoopbackIngressController(t)
	optedOut := buildIngressFixture(t, ctrl, bothOptedOutConfig()).mgr
	if err := optedOut.Setup(); err != nil {
		t.Fatalf("Setup of the opted-out manager: %v", err)
	}
	if err := optedOut.Apply(t.Context(), rulesBlock(udpIngressRule("dns", 7053, 9053))); err == nil || err.Error() != want {
		t.Errorf("Apply of a udp rule on an opted-out manager = %v, want %q", err, want)
	}
	if calls := ctrl.ingressCallsFor("ListenUDP"); len(calls) != 0 {
		t.Errorf("ListenUDP calls = %+v, want none", calls)
	}
}

func TestIngressManager_Apply_ListenFailureIsRetried(t *testing.T) {
	ctrl := newLoopbackIngressController(t)
	ctrl.failListen(443, syscall.EADDRINUSE)
	mgr, logs := newActiveIngressManager(t, ctrl)

	err := mgr.Apply(t.Context(), rulesBlock(fourRules()...))
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("Apply = %v, want an error that wraps EADDRINUSE", err)
	}
	if !strings.HasPrefix(err.Error(), "bridge: ingress: listen on :443:") {
		t.Errorf("Apply = %q, want the prefix %q", err, "bridge: ingress: listen on :443:")
	}
	for _, slug := range []string{"a", "b", "wild"} {
		if st := stateOf(t, mgr, slug); st.Served || st.Reason != IngressReasonListenFailed {
			t.Errorf("rule %s: served, reason = %v, %q, want false, %q", slug, st.Served, st.Reason, IngressReasonListenFailed)
		}
	}
	if st := stateOf(t, mgr, "plain"); !st.Served {
		t.Errorf("rule plain = %+v, want served", st)
	}
	if got := logLines(logs, `msg="bridge: ingress: listen failed"`, "listen_port=443"); got != 1 {
		t.Errorf("%d 'listen failed' lines for 443, want 1:\n%s", got, logs.String())
	}

	ctrl.failListen(443, nil)
	if err := mgr.Apply(t.Context(), rulesBlock(fourRules()...)); err != nil {
		t.Fatalf("Apply after the port freed up: %v", err)
	}
	if got := ctrl.listenAddrs(); len(got) != 3 || got[2] != ":443" {
		t.Errorf("Listen addresses = %v, want a third call for :443", got)
	}
	for _, slug := range []string{"a", "b", "wild", "plain"} {
		if st := stateOf(t, mgr, slug); !st.Served {
			t.Errorf("rule %s = %+v, want served", slug, st)
		}
	}
}

func TestIngressManager_Apply_ListenPermissionHint(t *testing.T) {
	permErr := &net.OpError{Op: "listen", Net: "tcp", Err: os.NewSyscallError("bind", syscall.EACCES)}
	for _, tc := range []struct {
		port     int
		wantHint bool
	}{
		{port: 443, wantHint: true},
		{port: 8443, wantHint: false},
	} {
		t.Run(strconv.Itoa(tc.port), func(t *testing.T) {
			ctrl := newLoopbackIngressController(t)
			ctrl.failListen(tc.port, permErr)
			mgr, logs := newActiveIngressManager(t, ctrl)

			if err := mgr.Apply(t.Context(), rulesBlock(ingressRule("web", tc.port, "", 9000))); err == nil {
				t.Fatal("Apply = nil, want the listen error")
			}
			port := "listen_port=" + strconv.Itoa(tc.port)
			if got := logLines(logs, `msg="bridge: ingress: listen failed"`, port); got != 1 {
				t.Fatalf("%d 'listen failed' lines, want 1:\n%s", got, logs.String())
			}
			hint := logLines(logs, `msg="bridge: ingress: listen failed"`, port, `hint="ports below 1024 need CAP_NET_BIND_SERVICE"`)
			if (hint == 1) != tc.wantHint {
				t.Errorf("hint on the line = %v, want %v:\n%s", hint == 1, tc.wantHint, logs.String())
			}
		})
	}
}

func TestIngressManager_CloseErrorDropsThePort(t *testing.T) {
	closeErr := errors.New("close failed")

	t.Run("Apply", func(t *testing.T) {
		ctrl := newLoopbackIngressController(t)
		mgr, logs := newActiveIngressManager(t, ctrl)
		if err := mgr.Apply(t.Context(), rulesBlock(ingressRule("web", 443, "", 9000))); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		addr := ctrl.addr(443)

		ctrl.setCloseErr(closeErr)
		if err := mgr.Apply(t.Context(), api.IngressConfig{}); err != nil {
			t.Fatalf("Apply(nil): %v", err)
		}
		if got := logLines(logs, `msg="bridge: ingress: close listener failed"`, "listen_port=443", "error="); got != 1 {
			t.Errorf("%d 'close listener failed' lines, want 1:\n%s", got, logs.String())
		}
		if conn, err := net.Dial("tcp", addr); err == nil {
			_ = conn.Close()
			t.Errorf("dial %s succeeded, want the port dropped", addr)
		}
		ctrl.setCloseErr(nil)
		if err := mgr.Apply(t.Context(), rulesBlock(ingressRule("web", 443, "", 9000))); err != nil {
			t.Fatalf("Apply again: %v", err)
		}
		if got := len(ctrl.ingressCallsFor("Listen")); got != 2 {
			t.Errorf("Listen calls = %d, want 2: the dropped port binds again", got)
		}
	})

	t.Run("Teardown", func(t *testing.T) {
		ctrl := newLoopbackIngressController(t)
		mgr, _ := newActiveIngressManager(t, ctrl)
		if err := mgr.Apply(t.Context(), rulesBlock(ingressRule("web", 443, "", 9000))); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		ctrl.setCloseErr(closeErr)

		err := mgr.Teardown()
		if !errors.Is(err, closeErr) {
			t.Fatalf("Teardown = %v, want it to wrap the close error", err)
		}
		if !strings.HasPrefix(err.Error(), "bridge: ingress: close listener 443:") {
			t.Errorf("Teardown = %q, want the prefix %q", err, "bridge: ingress: close listener 443:")
		}
		if mgr.IngressStatus() != nil {
			t.Error("IngressStatus should be nil after Teardown")
		}
	})
}

func TestIngressManager_Apply_PlainToSNIAndBack(t *testing.T) {
	ctrl := newLoopbackIngressController(t)
	mgr, _ := newActiveIngressManager(t, ctrl)

	plain := []api.IngressRule{ingressRule("plain", 443, "", 9000)}
	sni := []api.IngressRule{
		ingressRule("a", 443, "a.example.com", 9441),
		ingressRule("b", 443, "b.example.com", 9442),
	}
	for i, rules := range [][]api.IngressRule{plain, sni, plain} {
		if err := mgr.Apply(t.Context(), rulesBlock(rules...)); err != nil {
			t.Fatalf("Apply %d: %v", i, err)
		}
	}
	if got := len(ctrl.ingressCallsFor("Listen")); got != 1 {
		t.Errorf("Listen calls = %d, want 1", got)
	}
	if got := len(ctrl.ingressCallsFor("Close")); got != 0 {
		t.Errorf("Close calls = %d, want 0", got)
	}
	if st := stateOf(t, mgr, "plain"); !st.Served {
		t.Errorf("rule plain = %+v, want served", st)
	}
}

func TestIngressManager_Teardown_Idempotent(t *testing.T) {
	mgr, _ := newActiveIngressManager(t, newLoopbackIngressController(t))
	if err := mgr.Apply(t.Context(), rulesBlock(fourRules()...)); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := mgr.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if err := mgr.Teardown(); err != nil {
		t.Fatalf("second Teardown: %v", err)
	}
}

func TestIngressManager_IngressStatus_Inactive(t *testing.T) {
	mgr := buildIngressFixture(t, &mockIngressController{}, ingressTestConfig(false)).mgr

	if status := mgr.IngressStatus(); status != nil {
		t.Errorf("IngressStatus should be nil when not active, got %+v", status)
	}
}

func TestIngressManager_IngressCapabilities(t *testing.T) {
	t.Run("enabled", func(t *testing.T) {
		mgr := buildIngressFixture(t, &mockIngressController{}, ingressTestConfig(true)).mgr

		caps := mgr.IngressCapabilities()
		if caps == nil {
			t.Fatal("IngressCapabilities should not be nil when enabled")
		}
		if caps["ingress"] != "true" {
			t.Errorf("ingress = %q, want %q", caps["ingress"], "true")
		}
		if caps["max_ingress_rules"] != "20" {
			t.Errorf("max_ingress_rules = %q, want %q", caps["max_ingress_rules"], "20")
		}
	})

	// A bridge that sets no ingress_enabled serves public ingress.
	t.Run("unset", func(t *testing.T) {
		cfg := ingressTestConfig(true)
		cfg.IngressEnabled = nil
		mgr := buildIngressFixture(t, &mockIngressController{}, cfg).mgr

		caps := mgr.IngressCapabilities()
		if caps["ingress"] != "true" {
			t.Errorf("ingress = %q with ingress_enabled unset, want %q", caps["ingress"], "true")
		}
	})

	t.Run("disabled", func(t *testing.T) {
		mgr := buildIngressFixture(t, &mockIngressController{}, ingressTestConfig(false)).mgr

		if caps := mgr.IngressCapabilities(); caps != nil {
			t.Errorf("IngressCapabilities should be nil when disabled, got %v", caps)
		}
	})
}

// ---------------------------------------------------------------------------
// IngressReconcileHandler tests
// ---------------------------------------------------------------------------

func TestIngressReconcileHandler(t *testing.T) {
	withRules := &api.NodeStateSnapshot{Bridge: &api.BridgeSnapshot{Ingress: &api.IngressConfig{Enabled: true, Rules: fourRules()}}}

	t.Run("nil snapshot", func(t *testing.T) {
		ctrl := newLoopbackIngressController(t)
		mgr, _ := newActiveIngressManager(t, ctrl)
		handler := IngressReconcileHandler(mgr, discardLogger())
		if err := handler(t.Context(), withRules, reconcile.StateDiff{}); err != nil {
			t.Fatalf("handler: %v", err)
		}
		if err := handler(t.Context(), nil, reconcile.StateDiff{}); err != nil {
			t.Fatalf("handler(nil) = %v, want nil", err)
		}
		if got := len(mgr.RuleStates()); got != 4 {
			t.Errorf("%d rule states after a nil snapshot, want the 4 kept", got)
		}
	})

	withACME := &api.NodeStateSnapshot{Bridge: &api.BridgeSnapshot{Ingress: &api.IngressConfig{
		Enabled: true,
		Rules:   append(fourRules(), acmeRule("acme", 8443, "acme.example.com", 9445)),
		ACME:    testACME,
	}}}
	for name, desired := range map[string]*api.NodeStateSnapshot{
		"nil Bridge":  {},
		"nil Ingress": {Bridge: &api.BridgeSnapshot{}},
	} {
		t.Run(name, func(t *testing.T) {
			ctrl := newLoopbackIngressController(t)
			fx := newIngressFixture(t, ctrl)
			handler := IngressReconcileHandler(fx.mgr, discardLogger())
			if err := handler(t.Context(), withACME, reconcile.StateDiff{}); err != nil {
				t.Fatalf("handler: %v", err)
			}
			if err := handler(t.Context(), desired, reconcile.StateDiff{}); err != nil {
				t.Fatalf("handler(%s): %v", name, err)
			}
			if got := len(fx.mgr.RuleStates()); got != 0 {
				t.Errorf("%d rule states, want none", got)
			}
			if got := len(ctrl.ingressCallsFor("Close")); got != 3 {
				t.Errorf("Close calls = %d, want 3", got)
			}
			if fx.acme.Active() {
				t.Error("the ACME account is active after the zero block, want it retired")
			}
		})
	}

	t.Run("acme member", func(t *testing.T) {
		ctrl := newLoopbackIngressController(t)
		fx := newIngressFixture(t, ctrl)
		handler := IngressReconcileHandler(fx.mgr, discardLogger())

		invalid := &api.NodeStateSnapshot{Bridge: &api.BridgeSnapshot{Ingress: &api.IngressConfig{
			Enabled: true,
			Rules:   withACME.Bridge.Ingress.Rules,
			ACME:    &api.IngressACME{DirectoryURL: "http://ca.example/dir"},
		}}}
		if err := handler(t.Context(), invalid, reconcile.StateDiff{}); err != nil {
			t.Fatalf("handler: %v", err)
		}
		if st := stateOf(t, fx.mgr, "acme"); st.Reason != IngressReasonACMEDirectoryInvalid || st.Detail != "http://ca.example/dir" {
			t.Errorf("acme rule with an http directory = %+v, want %q with the URL", st, IngressReasonACMEDirectoryInvalid)
		}

		if err := handler(t.Context(), withACME, reconcile.StateDiff{}); err != nil {
			t.Fatalf("handler: %v", err)
		}
		if st := stateOf(t, fx.mgr, "acme"); !st.Served {
			t.Errorf("acme rule = %+v, want served", st)
		}
		if !fx.acme.Active() || !fx.acme.HasHost("acme.example.com") {
			t.Errorf("ACME account active, has the host = %v, %v, want true, true", fx.acme.Active(), fx.acme.HasHost("acme.example.com"))
		}
	})

	t.Run("failed bind", func(t *testing.T) {
		ctrl := newLoopbackIngressController(t)
		ctrl.failListen(443, syscall.EADDRINUSE)
		mgr, _ := newActiveIngressManager(t, ctrl)
		logger, logs := newRelayLogger()
		handler := IngressReconcileHandler(mgr, logger)

		if err := handler(t.Context(), withRules, reconcile.StateDiff{}); !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("handler = %v, want the bind error", err)
		}
		if got := logLines(logs, `msg="ingress reconcile: apply failed"`); got != 1 {
			t.Errorf("%d 'apply failed' lines, want 1:\n%s", got, logs.String())
		}
	})

	notEnabled := &api.NodeStateSnapshot{Bridge: &api.BridgeSnapshot{Ingress: &api.IngressConfig{Rules: fourRules()}}}
	bridgeChanged := reconcile.StateDiff{BridgeChanged: true}

	t.Run("not enabled", func(t *testing.T) {
		const warn = `msg="ingress: the state pull carries rules but does not enable public ingress, closing every listener"`
		ctrl := newLoopbackIngressController(t)
		mgr, _ := newActiveIngressManager(t, ctrl)
		logger, logs := newRelayLogger()
		handler := IngressReconcileHandler(mgr, logger)

		if err := handler(t.Context(), withRules, bridgeChanged); err != nil {
			t.Fatalf("handler: %v", err)
		}
		if got := len(mgr.RuleStates()); got != 4 {
			t.Fatalf("%d rule states after the enabled block, want 4", got)
		}
		addrs := []string{ctrl.addr(443), ctrl.addr(7022)}

		if err := handler(t.Context(), notEnabled, bridgeChanged); err != nil {
			t.Fatalf("handler(not enabled): %v", err)
		}
		if got := len(mgr.RuleStates()); got != 0 {
			t.Errorf("%d rule states after the block that does not enable ingress, want 0", got)
		}
		if got := len(ctrl.ingressCallsFor("Close")); got != 2 {
			t.Errorf("Close calls = %d, want 2", got)
		}
		for _, addr := range addrs {
			if conn, err := net.Dial("tcp", addr); err == nil {
				_ = conn.Close()
				t.Errorf("dial %s succeeded after the block that does not enable ingress", addr)
			}
		}
		if got := logLines(logs, "level=WARN", warn, "component=bridge", "rules=4"); got != 1 {
			t.Errorf("%d not-enabled Warn lines with rules=4, want 1:\n%s", got, logs.String())
		}

		// A cycle without bridge drift, run for a peer or policy change,
		// applies the block again without another Warn.
		if err := handler(t.Context(), notEnabled, reconcile.StateDiff{}); err != nil {
			t.Fatalf("handler(not enabled, no bridge drift): %v", err)
		}
		if got := logLines(logs, warn); got != 1 {
			t.Errorf("%d not-enabled Warn lines after a cycle without bridge drift, want still 1:\n%s", got, logs.String())
		}
	})

	t.Run("not enabled, no rules", func(t *testing.T) {
		ctrl := newLoopbackIngressController(t)
		mgr, _ := newActiveIngressManager(t, ctrl)
		logger, logs := newRelayLogger()
		handler := IngressReconcileHandler(mgr, logger)

		if err := handler(t.Context(), withRules, bridgeChanged); err != nil {
			t.Fatalf("handler: %v", err)
		}
		empty := &api.NodeStateSnapshot{Bridge: &api.BridgeSnapshot{Ingress: &api.IngressConfig{Rules: []api.IngressRule{}}}}
		if err := handler(t.Context(), empty, bridgeChanged); err != nil {
			t.Fatalf("handler(not enabled, no rules): %v", err)
		}
		if got := len(mgr.RuleStates()); got != 0 {
			t.Errorf("%d rule states, want none", got)
		}
		if got := len(ctrl.ingressCallsFor("Close")); got != 2 {
			t.Errorf("Close calls = %d, want 2: the zero block closes every listener", got)
		}
		if got := logLines(logs, "level=WARN"); got != 0 {
			t.Errorf("%d Warn lines for a block without rules, want 0:\n%s", got, logs.String())
		}
	})

	t.Run("opted out", func(t *testing.T) {
		logger, logs := newRelayLogger()
		handler := IngressReconcileHandler(nil, logger)

		if err := handler(t.Context(), withRules, bridgeChanged); err != nil {
			t.Fatalf("handler = %v, want nil", err)
		}
		const warn = `msg="ingress: the control plane enables public ingress, but bridge.ingress_enabled is false"`
		if got := logLines(logs, "level=WARN", warn, "component=bridge", "rules=4"); got != 1 {
			t.Errorf("%d opted-out Warn lines with rules=4, want 1:\n%s", got, logs.String())
		}
		if got := logLines(logs); got != 1 {
			t.Errorf("%d log lines, want only the Warn:\n%s", got, logs.String())
		}

		udpLogger, udpLogs := newRelayLogger()
		withUDPRule := &api.NodeStateSnapshot{Bridge: &api.BridgeSnapshot{Ingress: &api.IngressConfig{
			Enabled: true,
			Rules:   []api.IngressRule{udpIngressRule("dns", 7053, 9053)},
		}}}
		if err := IngressReconcileHandler(nil, udpLogger)(t.Context(), withUDPRule, bridgeChanged); err != nil {
			t.Fatalf("handler with one udp rule = %v, want nil", err)
		}
		if got := logLines(udpLogs, "level=WARN", warn, "component=bridge", "rules=1"); got != 1 {
			t.Errorf("%d opted-out Warn lines with rules=1 for one udp rule, want 1:\n%s", got, udpLogs.String())
		}

		for _, tc := range []struct {
			name    string
			desired *api.NodeStateSnapshot
			diff    reconcile.StateDiff
		}{
			{"nil snapshot", nil, bridgeChanged},
			{"nil Bridge", &api.NodeStateSnapshot{}, bridgeChanged},
			{"nil Ingress", &api.NodeStateSnapshot{Bridge: &api.BridgeSnapshot{}}, bridgeChanged},
			{"not enabled with rules", notEnabled, bridgeChanged},
			{"enabled without rules", &api.NodeStateSnapshot{Bridge: &api.BridgeSnapshot{Ingress: &api.IngressConfig{Enabled: true}}}, bridgeChanged},
			{"enabled with rules, no bridge drift", withRules, reconcile.StateDiff{}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				logger, logs := newRelayLogger()
				handler := IngressReconcileHandler(nil, logger)
				if err := handler(t.Context(), tc.desired, tc.diff); err != nil {
					t.Errorf("handler = %v, want nil", err)
				}
				if got := logs.String(); got != "" {
					t.Errorf("logs = %q, want none", got)
				}
			})
		}
	})
}

// TestIngressManager_Apply_ChallengePortListenFailure fails the bind of the
// challenge-only port 443: Apply returns the bind error, the acme rule on
// 8443 stays served, and the next Apply binds 443 again.
func TestIngressManager_Apply_ChallengePortListenFailure(t *testing.T) {
	ctrl := newLoopbackIngressController(t)
	ctrl.failListen(443, syscall.EADDRINUSE)
	fx := newIngressFixture(t, ctrl)
	block := api.IngressConfig{Rules: []api.IngressRule{acmeRule("acme", 8443, "acme.example.com", 9445)}, ACME: testACME}

	err := fx.mgr.Apply(t.Context(), block)
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("Apply = %v, want an error that wraps EADDRINUSE", err)
	}
	if !strings.HasPrefix(err.Error(), "bridge: ingress: listen on :443:") {
		t.Errorf("Apply = %q, want the prefix %q", err, "bridge: ingress: listen on :443:")
	}
	if st := stateOf(t, fx.mgr, "acme"); !st.Served || st.Reason != "" {
		t.Errorf("acme rule on 8443 = %+v, want served", st)
	}
	if got := ctrl.listenAddrs(); len(got) != 2 || got[0] != ":443" || got[1] != ":8443" {
		t.Fatalf("Listen addresses = %v, want [:443 :8443]", got)
	}

	ctrl.failListen(443, nil)
	if err := fx.mgr.Apply(t.Context(), block); err != nil {
		t.Fatalf("Apply after the port freed up: %v", err)
	}
	if got := ctrl.listenAddrs(); len(got) != 3 || got[2] != ":443" {
		t.Errorf("Listen addresses = %v, want a third call for :443", got)
	}
}

// TestIngressManager_Apply_ACMERuleListenFailure fails the bind of an acme
// rule's own port: the rule reads listen_failed and the account stays
// inactive, so the CA is not asked for its host. Once the port binds, the next
// Apply serves the rule and configures the account.
func TestIngressManager_Apply_ACMERuleListenFailure(t *testing.T) {
	ctrl := newLoopbackIngressController(t)
	ctrl.failListen(8443, syscall.EADDRINUSE)
	fx := newIngressFixture(t, ctrl)
	block := api.IngressConfig{Rules: []api.IngressRule{acmeRule("acme", 8443, "acme.example.com", 9445)}, ACME: testACME}

	if err := fx.mgr.Apply(t.Context(), block); !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("Apply = %v, want an error that wraps EADDRINUSE", err)
	}
	if st := stateOf(t, fx.mgr, "acme"); st.Served || st.Reason != IngressReasonListenFailed {
		t.Errorf("acme rule on 8443 = %+v, want %q", st, IngressReasonListenFailed)
	}
	if s := fx.mgr.IngressStatus(); s.ACMEEnabled {
		t.Errorf("IngressStatus = %+v, want ACMEEnabled false", s)
	}
	if fx.acme.Active() || fx.acme.HasHost("acme.example.com") {
		t.Errorf("ACME account active, has the host = %v, %v, want false, false", fx.acme.Active(), fx.acme.HasHost("acme.example.com"))
	}

	ctrl.failListen(8443, nil)
	if err := fx.mgr.Apply(t.Context(), block); err != nil {
		t.Fatalf("Apply after the port freed up: %v", err)
	}
	if st := stateOf(t, fx.mgr, "acme"); !st.Served || st.Reason != "" {
		t.Errorf("acme rule on 8443 = %+v, want served", st)
	}
	if !fx.acme.Active() || !fx.acme.HasHost("acme.example.com") {
		t.Errorf("ACME account active, has the host = %v, %v, want true, true", fx.acme.Active(), fx.acme.HasHost("acme.example.com"))
	}
	if s := fx.mgr.IngressStatus(); !s.ACMEEnabled {
		t.Errorf("IngressStatus = %+v, want ACMEEnabled", s)
	}
}

// TestIngressManager_IngressStatus_CertificatesAndACME counts a terminate rule
// only while its certificate is loaded, and reads ACMEEnabled exactly while
// the last block held an acme rule without a reason.
func TestIngressManager_IngressStatus_CertificatesAndACME(t *testing.T) {
	ctrl := newLoopbackIngressController(t)
	fx := newIngressFixture(t, ctrl)
	fx.certs.set("tls", 1, certPEM(t, "t.example.com", "v1"))
	pass := ingressRule("pass", 443, "p.example.com", 9441)
	term := terminateRule("term", 443, "t.example.com", "tls", 9442)
	acme := acmeRule("acme", 8443, "acme.example.com", 9443)

	status := func() *api.IngressInfo {
		t.Helper()
		s := fx.mgr.IngressStatus()
		if s == nil {
			t.Fatal("IngressStatus = nil, want the status of an active manager")
		}
		return s
	}

	if err := fx.mgr.Apply(t.Context(), rulesBlock(pass, term)); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if s := status(); s.RuleCount != 1 || s.ACMEEnabled {
		t.Errorf("without a certificate: RuleCount, ACMEEnabled = %d, %v, want 1, false", s.RuleCount, s.ACMEEnabled)
	}

	fx.mgr.SyncSecretInventory(t.Context(), []api.NodeStateSecret{{Name: "tls", Version: 1}})
	if s := status(); s.RuleCount != 2 {
		t.Errorf("with the certificate: RuleCount = %d, want 2", s.RuleCount)
	}

	if err := fx.mgr.Apply(t.Context(), api.IngressConfig{Rules: []api.IngressRule{pass, term, acme}, ACME: testACME}); err != nil {
		t.Fatalf("Apply with an acme rule: %v", err)
	}
	if s := status(); s.RuleCount != 3 || !s.ACMEEnabled {
		t.Errorf("with an acme rule: RuleCount, ACMEEnabled = %d, %v, want 3, true", s.RuleCount, s.ACMEEnabled)
	}

	if err := fx.mgr.Apply(t.Context(), api.IngressConfig{Rules: []api.IngressRule{pass, term, acme}}); err != nil {
		t.Fatalf("Apply without the acme member: %v", err)
	}
	if s := status(); s.RuleCount != 2 || s.ACMEEnabled {
		t.Errorf("with an acme rule that has a reason: RuleCount, ACMEEnabled = %d, %v, want 2, false", s.RuleCount, s.ACMEEnabled)
	}

	fx.mgr.SyncSecretInventory(t.Context(), []api.NodeStateSecret{})
	if s := status(); s.RuleCount != 1 {
		t.Errorf("after the Secret left the inventory: RuleCount = %d, want 1", s.RuleCount)
	}
}

// ---------------------------------------------------------------------------
// Desktop relay claim tests
// ---------------------------------------------------------------------------

// listenCalls counts the Listen calls for addr.
func listenCalls(ctrl *loopbackIngressController, addr string) int {
	n := 0
	for _, a := range ctrl.listenAddrs() {
		if a == addr {
			n++
		}
	}
	return n
}

// TestIngressManager_DesktopRelayTLSReasons reads the state of the relay over
// TLS for each case the report names: no claim, each reason that keeps the
// certificate back, bind_failed for a tcp rule without sni_host on the claim's
// port and for a listen error, acme_not_issued until the account holds the
// certificate, and serving after.
func TestIngressManager_DesktopRelayTLSReasons(t *testing.T) {
	const notReady, bindFailed = api.DesktopRelayTLSCertificateNotReady, api.DesktopRelayTLSBindFailed

	t.Run("no claim", func(t *testing.T) {
		fx := newIngressFixture(t, newLoopbackIngressController(t))
		requireRelayTLS(t, fx.mgr, "", "")
		if err := fx.mgr.SetDesktopRelayClaim(nil); err != nil {
			t.Fatalf("SetDesktopRelayClaim(nil): %v", err)
		}
		requireRelayTLS(t, fx.mgr, "", "")
	})

	withACME := func(settings *api.IngressACME) *DesktopRelayClaim {
		c := relayClaim(8443, discardRelayConn)
		c.ACME = settings
		return c
	}
	for _, tc := range []struct {
		name       string
		allowed    []string
		rules      []api.IngressRule
		claim      *DesktopRelayClaim
		wantState  string
		wantReason string
		wantListen []string // the Listen addresses, in order
		wantHost   bool     // the account holds the relay's host
	}{
		{
			name: "no acme settings", claim: withACME(nil),
			wantState: notReady, wantReason: IngressReasonACMEDirectoryInvalid,
			wantListen: []string{":8443"},
		},
		{
			name: "an http directory", claim: withACME(&api.IngressACME{DirectoryURL: "http://ca.example/dir"}),
			wantState: notReady, wantReason: IngressReasonACMEDirectoryInvalid,
			wantListen: []string{":8443"},
		},
		{
			name: "a directory outside bridge.acme_directory_urls", allowed: []string{"https://other.example/dir"},
			claim:     relayClaim(8443, discardRelayConn),
			wantState: notReady, wantReason: IngressReasonACMEDirectoryNotAllowed,
			wantListen: []string{":8443"},
		},
		{
			name: "a tcp rule without sni_host on 443", rules: []api.IngressRule{ingressRule("plain", 443, "", 9000)},
			claim:     relayClaim(8443, discardRelayConn),
			wantState: notReady, wantReason: IngressReasonACMEChallengePortTaken,
			wantListen: []string{":443", ":8443"},
		},
		{
			name: "a tcp rule without sni_host on the claim's port", rules: []api.IngressRule{ingressRule("plain", 8443, "", 9000)},
			claim:      relayClaim(8443, discardRelayConn),
			wantState:  bindFailed,
			wantListen: []string{":8443"},
		},
		{
			name: "not issued", claim: relayClaim(8443, discardRelayConn),
			wantState: notReady, wantReason: IngressReasonACMENotIssued,
			wantListen: []string{":443", ":8443"}, wantHost: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := newLoopbackIngressController(t)
			cfg := ingressTestConfig(true)
			cfg.ACMEDirectoryURLs = tc.allowed
			fx := buildIngressFixture(t, ctrl, cfg)
			if err := fx.mgr.Setup(); err != nil {
				t.Fatalf("Setup: %v", err)
			}
			if err := fx.mgr.Apply(t.Context(), rulesBlock(tc.rules...)); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			drain(fx.mgr.DesktopRelayTLSChanged())
			if err := fx.mgr.SetDesktopRelayClaim(tc.claim); err != nil {
				t.Fatalf("SetDesktopRelayClaim: %v", err)
			}
			requireSignal(t, fx.mgr.DesktopRelayTLSChanged(), "SetDesktopRelayClaim")
			requireRelayTLS(t, fx.mgr, tc.wantState, tc.wantReason)
			if got := ctrl.listenAddrs(); !slices.Equal(got, tc.wantListen) {
				t.Errorf("Listen addresses = %v, want %v", got, tc.wantListen)
			}
			if got := fx.acme.HasHost(testRelayHost); got != tc.wantHost {
				t.Errorf("HasHost(%s) = %v, want %v", testRelayHost, got, tc.wantHost)
			}
			for _, r := range tc.rules {
				if st := stateOf(t, fx.mgr, r.Slug); !st.Served {
					t.Errorf("rule %s = %+v, want served", r.Slug, st)
				}
			}
			if s := fx.mgr.IngressStatus(); s.ACMEEnabled {
				t.Errorf("IngressStatus = %+v, want ACMEEnabled false: no acme rule", s)
			}
		})
	}

	t.Run("the ingress block's acme member first", func(t *testing.T) {
		cfg := ingressTestConfig(true)
		cfg.ACMEDirectoryURLs = []string{testACME.DirectoryURL}
		fx := buildIngressFixture(t, newLoopbackIngressController(t), cfg)
		if err := fx.mgr.Setup(); err != nil {
			t.Fatalf("Setup: %v", err)
		}
		other := &api.IngressACME{DirectoryURL: "https://other.example/dir"}
		if err := fx.mgr.Apply(t.Context(), api.IngressConfig{ACME: other}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if err := fx.mgr.SetDesktopRelayClaim(relayClaim(443, discardRelayConn)); err != nil {
			t.Fatalf("SetDesktopRelayClaim: %v", err)
		}
		requireRelayTLS(t, fx.mgr, notReady, IngressReasonACMEDirectoryNotAllowed)
		if fx.acme.Active() {
			t.Error("the account is active for a directory outside bridge.acme_directory_urls")
		}

		// Without the block's member the claim's settings order.
		if err := fx.mgr.Apply(t.Context(), api.IngressConfig{}); err != nil {
			t.Fatalf("Apply without the acme member: %v", err)
		}
		requireRelayTLS(t, fx.mgr, notReady, IngressReasonACMENotIssued)
		if acct := activeAccount(fx.acme); acct == nil || acct.settings != *testACME {
			t.Errorf("account = %+v, want one with the claim's settings", acct)
		}
	})

	t.Run("a listen error", func(t *testing.T) {
		ctrl := newLoopbackIngressController(t)
		ctrl.failListen(8443, syscall.EADDRINUSE)
		fx := newIngressFixture(t, ctrl)
		err := fx.mgr.SetDesktopRelayClaim(relayClaim(8443, discardRelayConn))
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("SetDesktopRelayClaim = %v, want an error that wraps EADDRINUSE", err)
		}
		if !strings.HasPrefix(err.Error(), "bridge: ingress: listen on :8443:") {
			t.Errorf("SetDesktopRelayClaim = %q, want the prefix %q", err, "bridge: ingress: listen on :8443:")
		}
		requireRelayTLS(t, fx.mgr, bindFailed, "")
		if got := logLines(fx.logs, "level=ERROR", `msg="bridge: ingress: listen failed"`, "listen_port=8443", "protocol=tcp"); got != 1 {
			t.Errorf("%d 'listen failed' lines for 8443, want 1:\n%s", got, fx.logs.String())
		}
		if fx.acme.HasHost(testRelayHost) {
			t.Error("the account holds the host of a claim whose port did not bind")
		}
	})

	t.Run("serving", func(t *testing.T) {
		fx := newIngressFixture(t, newLoopbackIngressController(t))
		if err := fx.mgr.SetDesktopRelayClaim(relayClaim(443, discardRelayConn)); err != nil {
			t.Fatalf("SetDesktopRelayClaim: %v", err)
		}
		requireRelayTLS(t, fx.mgr, notReady, IngressReasonACMENotIssued)
		drain(fx.mgr.DesktopRelayTLSChanged())
		drain(fx.mgr.ReportChanged())

		issueRelayCertificate(t, fx)
		requireRelayTLS(t, fx.mgr, api.DesktopRelayTLSServing, "")
		// The account signals one function; the manager's signals both.
		requireSignal(t, fx.mgr.DesktopRelayTLSChanged(), "the certificate was issued")
		requireSignal(t, fx.mgr.ReportChanged(), "the certificate was issued")
	})
}

// TestIngressManager_CertificateLoadKeepsTheRelayClaim drops the certificate
// of a terminate rule that shares 443 with the relay's claim: the table the
// drop renews still carries the relay's host, and the relay's client still
// reaches the relay.
func TestIngressManager_CertificateLoadKeepsTheRelayClaim(t *testing.T) {
	ctrl := newLoopbackIngressController(t)
	fx := newIngressFixture(t, ctrl)
	accepts := newRelayAccepts(t)
	fx.certs.set("tls", 1, certPEM(t, "t.example.com", "v1"))
	if err := fx.mgr.Apply(t.Context(), rulesBlock(terminateRule("term", 443, "t.example.com", "tls", 9442))); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	fx.mgr.SyncSecretInventory(t.Context(), []api.NodeStateSecret{{Name: "tls", Version: 1}})
	if st := stateOf(t, fx.mgr, "term"); !st.Served {
		t.Fatalf("terminate rule = %+v, want served", st)
	}
	if err := fx.mgr.SetDesktopRelayClaim(relayClaim(443, accepts.accept)); err != nil {
		t.Fatalf("SetDesktopRelayClaim: %v", err)
	}
	before := tableOf(fx.mgr, 443)

	fx.mgr.SyncSecretInventory(t.Context(), []api.NodeStateSecret{})
	if got := logLines(fx.logs, `msg="ingress certificate dropped"`, "secret=tls"); got != 1 {
		t.Fatalf("%d 'ingress certificate dropped' lines, want 1:\n%s", got, fx.logs.String())
	}
	after := tableOf(fx.mgr, 443)
	if after == nil || after == before {
		t.Fatal("the drop kept the table of 443, want it renewed")
	}
	if after.relayHost != testRelayHost || after.relayAccept == nil {
		t.Errorf("renewed table carries the relay host %q and an Accept %v, want %q and one", after.relayHost, after.relayAccept != nil, testRelayHost)
	}

	issueRelayCertificate(t, fx)
	conn, _ := dialTLS(t, ctrl.addr(443), testRelayHost)
	accepts.next(t)
	requireEcho(t, conn, "to the relay after the drop")
}

// TestIngressManager_DesktopRelayClaimEnds ends the claim: alone on its
// ports, both close, the host leaves the account and a connection the relay
// accepted stays open; on a port the rules hold, the listener stays and
// serves them, and the account keeps the acme rule's host.
func TestIngressManager_DesktopRelayClaimEnds(t *testing.T) {
	t.Run("alone on its ports", func(t *testing.T) {
		ctrl := newLoopbackIngressController(t)
		fx := newIngressFixture(t, ctrl)
		accepts := newRelayAccepts(t)
		if err := fx.mgr.SetDesktopRelayClaim(relayClaim(8443, accepts.accept)); err != nil {
			t.Fatalf("SetDesktopRelayClaim: %v", err)
		}
		if got := ctrl.listenAddrs(); !slices.Equal(got, []string{":443", ":8443"}) {
			t.Fatalf("Listen addresses = %v, want [:443 :8443]", got)
		}
		if !fx.acme.HasHost(testRelayHost) {
			t.Fatal("the account does not hold the relay's host")
		}
		issueRelayCertificate(t, fx)
		conn, _ := dialTLS(t, ctrl.addr(8443), testRelayHost)
		accepts.next(t)
		addrs := []string{ctrl.addr(443), ctrl.addr(8443)}
		drain(fx.mgr.DesktopRelayTLSChanged())

		if err := fx.mgr.SetDesktopRelayClaim(nil); err != nil {
			t.Fatalf("SetDesktopRelayClaim(nil): %v", err)
		}
		requireSignal(t, fx.mgr.DesktopRelayTLSChanged(), "the claim ended")
		requireRelayTLS(t, fx.mgr, "", "")
		if got := len(ctrl.ingressCallsFor("Close")); got != 2 {
			t.Errorf("Close calls = %d, want 2", got)
		}
		for _, addr := range addrs {
			if c, err := net.Dial("tcp", addr); err == nil {
				_ = c.Close()
				t.Errorf("dial %s succeeded after the claim ended", addr)
			}
		}
		for _, port := range []string{"443", "8443"} {
			if got := logLines(fx.logs, `msg="ingress listener closed"`, "listen_port="+port); got != 1 {
				t.Errorf("%d 'ingress listener closed' lines for %s, want 1", got, port)
			}
		}
		if fx.acme.HasHost(testRelayHost) || fx.acme.Active() {
			t.Errorf("HasHost, Active = %v, %v after the claim ended, want false, false", fx.acme.HasHost(testRelayHost), fx.acme.Active())
		}
		// The relay closes what it accepted, not the manager.
		requireEcho(t, conn, "still the relay's")
	})

	t.Run("on a port the rules hold", func(t *testing.T) {
		a := startTLSBackend(t, "a.example.com")
		ctrl := newLoopbackIngressController(t)
		fx := newIngressFixture(t, ctrl)
		block := api.IngressConfig{
			Rules: []api.IngressRule{backendRule(t, "a", 443, "a.example.com", a), acmeRule("acme", 8443, "acme.example.com", 9445)},
			ACME:  testACME,
		}
		if err := fx.mgr.Apply(t.Context(), block); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if err := fx.mgr.SetDesktopRelayClaim(relayClaim(443, discardRelayConn)); err != nil {
			t.Fatalf("SetDesktopRelayClaim: %v", err)
		}
		acct := activeAccount(fx.acme)
		if !fx.acme.HasHost(testRelayHost) || !fx.acme.HasHost("acme.example.com") {
			t.Fatal("the account does not hold both hosts")
		}

		if err := fx.mgr.SetDesktopRelayClaim(nil); err != nil {
			t.Fatalf("SetDesktopRelayClaim(nil): %v", err)
		}
		if got := len(ctrl.ingressCallsFor("Close")); got != 0 {
			t.Errorf("Close calls = %d, want 0: the rules hold both ports", got)
		}
		if tbl := tableOf(fx.mgr, 443); tbl == nil || tbl.relayHost != "" || tbl.relayAccept != nil {
			t.Errorf("table of 443 = %+v, want one without the relay host", tbl)
		}
		if fx.acme.HasHost(testRelayHost) || !fx.acme.HasHost("acme.example.com") {
			t.Errorf("HasHost(relay), HasHost(acme) = %v, %v, want false, true", fx.acme.HasHost(testRelayHost), fx.acme.HasHost("acme.example.com"))
		}
		if cur := activeAccount(fx.acme); cur == acct || !acct.gate.retired() {
			t.Error("the relay's host left and the account was kept, want a new one")
		}
		conn, cn := dialTLS(t, ctrl.addr(443), "a.example.com")
		if cn != "a.example.com" {
			t.Errorf("a.example.com got the certificate of %s", cn)
		}
		requireEcho(t, conn, "to the rule")
	})
}

// TestIngressManager_DesktopRelayHostChange replaces the claim's host and
// then its port: the old host leaves the account, which starts a new one for
// the new host, the table names the new host, and a moved claim leaves 443
// to the challenge and closes the port it left.
func TestIngressManager_DesktopRelayHostChange(t *testing.T) {
	const oldHost, newHost = "old.example.com", "new.example.com"
	ctrl := newLoopbackIngressController(t)
	fx := newIngressFixture(t, ctrl)
	claim := func(host string, port int) *DesktopRelayClaim {
		return &DesktopRelayClaim{Host: host, Port: port, ACME: testACME, Accept: discardRelayConn}
	}
	hookCertificate(t, fx.acme, oldHost)

	if err := fx.mgr.SetDesktopRelayClaim(claim(oldHost, 443)); err != nil {
		t.Fatalf("SetDesktopRelayClaim: %v", err)
	}
	if err := fx.acme.Obtain(oldHost); err != nil {
		t.Fatalf("Obtain(%s): %v", oldHost, err)
	}
	requireRelayTLS(t, fx.mgr, api.DesktopRelayTLSServing, "")
	acct := activeAccount(fx.acme)
	drain(fx.mgr.DesktopRelayTLSChanged())

	if err := fx.mgr.SetDesktopRelayClaim(claim("NEW.example.com", 443)); err != nil {
		t.Fatalf("SetDesktopRelayClaim with a new host: %v", err)
	}
	requireSignal(t, fx.mgr.DesktopRelayTLSChanged(), "the host changed")
	requireRelayTLS(t, fx.mgr, api.DesktopRelayTLSCertificateNotReady, IngressReasonACMENotIssued)
	if fx.acme.HasHost(oldHost) || !fx.acme.HasHost(newHost) {
		t.Errorf("HasHost(old), HasHost(new) = %v, %v, want false, true", fx.acme.HasHost(oldHost), fx.acme.HasHost(newHost))
	}
	if cur := activeAccount(fx.acme); cur == nil || cur == acct || !acct.gate.retired() {
		t.Error("the old host left and the account was kept, want a new one")
	}
	if tbl := tableOf(fx.mgr, 443); tbl == nil || tbl.relayHost != newHost {
		t.Errorf("table of 443 = %+v, want the relay host %s", tbl, newHost)
	}
	if got := ctrl.listenAddrs(); !slices.Equal(got, []string{":443"}) {
		t.Errorf("Listen addresses = %v, want [:443]: the port stays", got)
	}
	if _, err := dialALPN(ctrl.addr(443), oldHost); err == nil {
		t.Error("a client of the old host completed a handshake, want it closed")
	}
	fx.logs.waitFor(t, "server_name="+oldHost+" reason=no_matching_rule", 1)

	// The claim moves to 8443: 443 keeps the host for the challenge.
	if err := fx.mgr.SetDesktopRelayClaim(claim(newHost, 8443)); err != nil {
		t.Fatalf("SetDesktopRelayClaim on 8443: %v", err)
	}
	if tbl := tableOf(fx.mgr, 443); tbl == nil || tbl.relayHost != newHost || tbl.relayAccept != nil {
		t.Errorf("table of 443 = %+v, want the relay host for the challenge alone", tbl)
	}
	if tbl := tableOf(fx.mgr, 8443); tbl == nil || tbl.relayHost != newHost || tbl.relayAccept == nil {
		t.Errorf("table of 8443 = %+v, want the relay host and its Accept", tbl)
	}
	addr := ctrl.addr(8443)
	if err := fx.mgr.SetDesktopRelayClaim(claim(newHost, 9443)); err != nil {
		t.Fatalf("SetDesktopRelayClaim on 9443: %v", err)
	}
	if got := ctrl.listenAddrs(); !slices.Equal(got, []string{":443", ":8443", ":9443"}) {
		t.Errorf("Listen addresses = %v, want [:443 :8443 :9443]", got)
	}
	if c, err := net.Dial("tcp", addr); err == nil {
		_ = c.Close()
		t.Errorf("dial %s succeeded after the claim left 8443", addr)
	}
	if got := len(ctrl.ingressCallsFor("Close")); got != 1 {
		t.Errorf("Close calls = %d, want 1", got)
	}
}

// TestIngressManager_DesktopRelayClaimWithIngressOptedOut builds the manager
// of a bridge that opts out of public ingress and serves the relay: it serves
// no rule and reads as opted out in the ingress status, while the claim opens
// its port and reaches the relay. A bridge that opts out of both starts no
// manager, and refuses the claim.
func TestIngressManager_DesktopRelayClaimWithIngressOptedOut(t *testing.T) {
	ctrl := newLoopbackIngressController(t)
	fx := buildIngressFixture(t, ctrl, ingressTestConfig(false))
	accepts := newRelayAccepts(t)
	if err := fx.mgr.Setup(); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if got := logLines(fx.logs, `msg="ingress manager started"`); got != 0 {
		t.Errorf("%d 'ingress manager started' lines, want none:\n%s", got, fx.logs.String())
	}
	if got := logLines(fx.logs, "level=DEBUG", `msg="ingress manager started for the desktop relay alone"`, "component=bridge"); got != 1 {
		t.Errorf("%d Debug lines that the manager started for the relay, want 1:\n%s", got, fx.logs.String())
	}

	block := api.IngressConfig{Enabled: true, Rules: fourRules(), ACME: testACME}
	if err := fx.mgr.Apply(t.Context(), block); err != nil {
		t.Fatalf("Apply = %v, want nil", err)
	}
	if got := logLines(fx.logs, "level=DEBUG", `msg="ingress: bridge.ingress_enabled is false, the block is not served"`, "rules=4"); got != 1 {
		t.Errorf("%d Debug lines that the block is not served, want 1:\n%s", got, fx.logs.String())
	}
	if got := ctrl.listenAddrs(); len(got) != 0 {
		t.Errorf("Listen addresses = %v, want none", got)
	}
	if states := fx.mgr.RuleStates(); len(states) != 0 {
		t.Errorf("RuleStates = %+v, want none", states)
	}

	if err := fx.mgr.SetDesktopRelayClaim(relayClaim(443, accepts.accept)); err != nil {
		t.Fatalf("SetDesktopRelayClaim: %v", err)
	}
	if got := ctrl.listenAddrs(); !slices.Equal(got, []string{":443"}) {
		t.Fatalf("Listen addresses = %v, want [:443]", got)
	}
	requireRelayTLS(t, fx.mgr, api.DesktopRelayTLSCertificateNotReady, IngressReasonACMENotIssued)
	issueRelayCertificate(t, fx)
	requireRelayTLS(t, fx.mgr, api.DesktopRelayTLSServing, "")
	conn, _ := dialTLS(t, ctrl.addr(443), testRelayHost)
	accepts.next(t)
	requireEcho(t, conn, "to the relay of an opted-out bridge")
	if _, err := dialALPN(ctrl.addr(443), "a.example.com"); err == nil {
		t.Error("a client of a rule's host completed a handshake, want it closed")
	}
	fx.logs.waitFor(t, "server_name=a.example.com reason=no_matching_rule", 1)

	if err := fx.mgr.Apply(t.Context(), block); err != nil {
		t.Fatalf("second Apply = %v, want nil", err)
	}
	if got := ctrl.listenAddrs(); !slices.Equal(got, []string{":443"}) {
		t.Errorf("Listen addresses after another Apply = %v, want still [:443]", got)
	}
	if s := fx.mgr.IngressStatus(); s != nil {
		t.Errorf("IngressStatus = %+v, want nil: the ingress status stays opted_out", s)
	}
	if r := fx.mgr.RuleReports(); r != nil {
		t.Errorf("RuleReports = %+v, want nil", r)
	}

	addr := ctrl.addr(443)
	if err := fx.mgr.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	// Accept still runs on the connection's goroutine; the connection is
	// the relay's to close.
	requireEcho(t, conn, "still the relay's after Teardown")
	if got := len(ctrl.ingressCallsFor("Close")); got != 1 {
		t.Errorf("Close calls = %d, want 1: Teardown closes the claim's listener", got)
	}
	if c, err := net.Dial("tcp", addr); err == nil {
		_ = c.Close()
		t.Errorf("dial %s succeeded after Teardown", addr)
	}
	requireRelayTLS(t, fx.mgr, "", "")
	if got := logLines(fx.logs, "level=DEBUG", `msg="ingress manager stopped"`); got != 1 {
		t.Errorf("%d Debug 'ingress manager stopped' lines, want 1:\n%s", got, fx.logs.String())
	}

	t.Run("both opted out", func(t *testing.T) {
		ctrl := newLoopbackIngressController(t)
		fx := buildIngressFixture(t, ctrl, bothOptedOutConfig())
		if err := fx.mgr.Setup(); err != nil {
			t.Fatalf("Setup: %v", err)
		}
		const want = "bridge: ingress: manager is not active"
		if err := fx.mgr.SetDesktopRelayClaim(relayClaim(443, discardRelayConn)); err == nil || err.Error() != want {
			t.Errorf("SetDesktopRelayClaim = %v, want %q", err, want)
		}
		if err := fx.mgr.SetDesktopRelayClaim(nil); err != nil {
			t.Errorf("SetDesktopRelayClaim(nil) = %v, want nil", err)
		}
		requireRelayTLS(t, fx.mgr, "", "")
		if got := ctrl.listenAddrs(); len(got) != 0 {
			t.Errorf("Listen addresses = %v, want none", got)
		}
		if got := fx.logs.String(); got != "" {
			t.Errorf("logs = %q, want none", got)
		}
	})
}

// TestIngressManager_DesktopRelayBindFailedRetries fails the bind of the
// claim's port: the claim stays and reads bind_failed, and its port binds
// again. With public ingress off no Apply comes, so the same claim binds
// again; with it on the same claim returns the last error without a bind,
// and the next Apply binds again.
func TestIngressManager_DesktopRelayBindFailedRetries(t *testing.T) {
	const failedLine = `msg="bridge: ingress: listen failed"`

	t.Run("ingress opted out", func(t *testing.T) {
		ctrl := newLoopbackIngressController(t)
		ctrl.failListen(8443, syscall.EADDRINUSE)
		fx := buildIngressFixture(t, ctrl, ingressTestConfig(false))
		if err := fx.mgr.Setup(); err != nil {
			t.Fatalf("Setup: %v", err)
		}
		for i := 1; i <= 2; i++ {
			if err := fx.mgr.SetDesktopRelayClaim(relayClaim(8443, discardRelayConn)); !errors.Is(err, syscall.EADDRINUSE) {
				t.Fatalf("SetDesktopRelayClaim %d = %v, want an error that wraps EADDRINUSE", i, err)
			}
			requireRelayTLS(t, fx.mgr, api.DesktopRelayTLSBindFailed, "")
			if got := listenCalls(ctrl, ":8443"); got != i {
				t.Errorf("after call %d: %d Listen calls for :8443, want %d", i, got, i)
			}
			if got := logLines(fx.logs, failedLine, "listen_port=8443"); got != i {
				t.Errorf("after call %d: %d 'listen failed' lines, want %d:\n%s", i, got, i, fx.logs.String())
			}
		}
		if fx.acme.HasHost(testRelayHost) {
			t.Error("the account holds the host of a claim whose port did not bind")
		}

		ctrl.failListen(8443, nil)
		if err := fx.mgr.SetDesktopRelayClaim(relayClaim(8443, discardRelayConn)); err != nil {
			t.Fatalf("SetDesktopRelayClaim after the port freed up: %v", err)
		}
		requireRelayTLS(t, fx.mgr, api.DesktopRelayTLSCertificateNotReady, IngressReasonACMENotIssued)
		if !fx.acme.HasHost(testRelayHost) {
			t.Error("the account does not hold the relay's host once its port bound")
		}
		if err := fx.mgr.SetDesktopRelayClaim(relayClaim(8443, discardRelayConn)); err != nil {
			t.Fatalf("SetDesktopRelayClaim once bound: %v", err)
		}
		if got := listenCalls(ctrl, ":8443"); got != 3 {
			t.Errorf("%d Listen calls for :8443, want 3: a bound claim binds no more", got)
		}
	})

	t.Run("ingress on", func(t *testing.T) {
		ctrl := newLoopbackIngressController(t)
		ctrl.failListen(8443, syscall.EADDRINUSE)
		fx := newIngressFixture(t, ctrl)
		for i := 1; i <= 2; i++ {
			if err := fx.mgr.SetDesktopRelayClaim(relayClaim(8443, discardRelayConn)); !errors.Is(err, syscall.EADDRINUSE) {
				t.Fatalf("SetDesktopRelayClaim %d = %v, want an error that wraps EADDRINUSE", i, err)
			}
		}
		if got := listenCalls(ctrl, ":8443"); got != 1 {
			t.Errorf("%d Listen calls for :8443, want 1: the same claim waits for the next Apply", got)
		}
		if got := logLines(fx.logs, failedLine, "listen_port=8443"); got != 1 {
			t.Errorf("%d 'listen failed' lines, want 1:\n%s", got, fx.logs.String())
		}

		if err := fx.mgr.Apply(t.Context(), api.IngressConfig{}); !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("Apply = %v, want the claim's bind error", err)
		}
		if got := listenCalls(ctrl, ":8443"); got != 2 {
			t.Errorf("%d Listen calls for :8443 after Apply, want 2", got)
		}
		ctrl.failListen(8443, nil)
		if err := fx.mgr.Apply(t.Context(), api.IngressConfig{}); err != nil {
			t.Fatalf("Apply after the port freed up: %v", err)
		}
		if err := fx.mgr.SetDesktopRelayClaim(relayClaim(8443, discardRelayConn)); err != nil {
			t.Fatalf("SetDesktopRelayClaim after the Apply bound the port: %v", err)
		}
		requireRelayTLS(t, fx.mgr, api.DesktopRelayTLSCertificateNotReady, IngressReasonACMENotIssued)
	})

	// A reconcile cycle runs Apply first: a changed claim after it keeps the
	// failures of the ports Apply tried, the claim's shared port and a tcp
	// and a udp rule's own, so each is logged once per cycle, and binds a
	// port it newly needs.
	t.Run("a changed claim after Apply", func(t *testing.T) {
		ctrl := newLoopbackIngressController(t)
		ctrl.failListen(443, syscall.EADDRINUSE)
		ctrl.failListen(8080, syscall.EADDRINUSE)
		ctrl.failListenUDP(7053, syscall.EADDRINUSE)
		fx := newIngressFixture(t, ctrl)
		block := rulesBlock(
			ingressRule("a", 443, "a.example.com", 9000),
			ingressRule("b", 8080, "b.example.com", 9001),
			udpIngressRule("dns", 7053, 9053),
		)
		requireOnce := func(cycle int, what string) {
			t.Helper()
			for _, port := range []string{"443", "8080"} {
				if got := listenCalls(ctrl, ":"+port); got != cycle {
					t.Errorf("%s: %d Listen calls for :%s, want %d", what, got, port, cycle)
				}
				if got := logLines(fx.logs, failedLine, "listen_port="+port, "protocol=tcp"); got != cycle {
					t.Errorf("%s: %d 'listen failed' lines for %s, want %d:\n%s", what, got, port, cycle, fx.logs.String())
				}
			}
			if got := len(ctrl.listenUDPAddrs()); got != cycle {
				t.Errorf("%s: %d ListenUDP calls, want %d", what, got, cycle)
			}
			if got := logLines(fx.logs, failedLine, "listen_port=7053", "protocol=udp"); got != cycle {
				t.Errorf("%s: %d 'listen failed' lines for udp 7053, want %d:\n%s", what, got, cycle, fx.logs.String())
			}
		}

		if err := fx.mgr.Apply(t.Context(), block); !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("Apply = %v, want an error that wraps EADDRINUSE", err)
		}
		err := fx.mgr.SetDesktopRelayClaim(relayClaim(443, discardRelayConn))
		if !errors.Is(err, syscall.EADDRINUSE) || !strings.HasPrefix(err.Error(), "bridge: ingress: listen on :443:") {
			t.Fatalf("SetDesktopRelayClaim = %v, want the error of :443", err)
		}
		requireRelayTLS(t, fx.mgr, api.DesktopRelayTLSBindFailed, "")
		requireOnce(1, "a new claim on the shared port")

		// The claim moves to 9443, which binds; 443 keeps the host for the
		// challenge and its failure.
		err = fx.mgr.SetDesktopRelayClaim(relayClaim(9443, discardRelayConn))
		if err == nil || !strings.HasPrefix(err.Error(), "bridge: ingress: listen on :443:") {
			t.Errorf("SetDesktopRelayClaim on 9443 = %v, want the error of the challenge port :443", err)
		}
		if got := listenCalls(ctrl, ":9443"); got != 1 {
			t.Errorf("%d Listen calls for :9443, want 1", got)
		}
		requireOnce(1, "a claim moved to a port of its own")
		for _, slug := range []string{"a", "b", "dns"} {
			if st := stateOf(t, fx.mgr, slug); st.Served || st.Reason != IngressReasonListenFailed {
				t.Errorf("rule %s = %+v, want listen_failed", slug, st)
			}
		}

		// The next cycle's Apply binds again.
		if err := fx.mgr.Apply(t.Context(), block); !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("second Apply = %v, want an error that wraps EADDRINUSE", err)
		}
		requireOnce(2, "the next Apply")
	})
}

// TestIngressManager_SetDesktopRelayClaimRefuses refuses a claim the manager
// cannot serve, and keeps the claim before.
func TestIngressManager_SetDesktopRelayClaimRefuses(t *testing.T) {
	ctrl := newLoopbackIngressController(t)
	fx := newIngressFixture(t, ctrl)
	if err := fx.mgr.SetDesktopRelayClaim(relayClaim(443, discardRelayConn)); err != nil {
		t.Fatalf("SetDesktopRelayClaim: %v", err)
	}
	edit := func(f func(*DesktopRelayClaim)) *DesktopRelayClaim {
		c := relayClaim(443, discardRelayConn)
		f(c)
		return c
	}
	for _, tc := range []struct {
		name  string
		claim *DesktopRelayClaim
		want  string
	}{
		{"no host", edit(func(c *DesktopRelayClaim) { c.Host = "" }), `bridge: ingress: desktop relay host "" is no exact DNS name of two labels or more`},
		{"a wildcard", edit(func(c *DesktopRelayClaim) { c.Host = "*.example.com" }), `bridge: ingress: desktop relay host "*.example.com" is no exact DNS name of two labels or more`},
		{"one label", edit(func(c *DesktopRelayClaim) { c.Host = "relay" }), `bridge: ingress: desktop relay host "relay" is no exact DNS name of two labels or more`},
		{"an empty label", edit(func(c *DesktopRelayClaim) { c.Host = "relay..example.com" }), `bridge: ingress: desktop relay host "relay..example.com" is no exact DNS name of two labels or more`},
		{"too long", edit(func(c *DesktopRelayClaim) { c.Host = hostOfLen(254) }), `bridge: ingress: desktop relay host "` + hostOfLen(254) + `" is no exact DNS name of two labels or more`},
		{"port 0", edit(func(c *DesktopRelayClaim) { c.Port = 0 }), "bridge: ingress: desktop relay port 0 is not 1 to 65535"},
		{"port 65536", edit(func(c *DesktopRelayClaim) { c.Port = 65536 }), "bridge: ingress: desktop relay port 65536 is not 1 to 65535"},
		{"no Accept", edit(func(c *DesktopRelayClaim) { c.Accept = nil }), "bridge: ingress: desktop relay claim without Accept"},
	} {
		if err := fx.mgr.SetDesktopRelayClaim(tc.claim); err == nil || err.Error() != tc.want {
			t.Errorf("%s: SetDesktopRelayClaim = %v, want %q", tc.name, err, tc.want)
		}
	}
	if tbl := tableOf(fx.mgr, 443); tbl == nil || tbl.relayHost != testRelayHost {
		t.Errorf("table of 443 = %+v, want the claim before", tbl)
	}
	if got := ctrl.listenAddrs(); !slices.Equal(got, []string{":443"}) {
		t.Errorf("Listen addresses = %v, want [:443]", got)
	}
}
