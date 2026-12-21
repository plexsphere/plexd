package bridge

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/turn/v5"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/policy"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// The production types satisfy the seams of the relay over TLS.
var (
	_ desktopRelayClaimer      = (*IngressManager)(nil)
	_ desktopRelayCertificates = (*ACMEManager)(nil)
)

// desktopRelayTLSEnv is a relay env whose relay serves TLS on port 443 of a
// set-up ingress manager on loopback, whose ACME account never leaves the
// test.
type desktopRelayTLSEnv struct {
	*desktopRelayEnv
	ctrl *loopbackIngressController
	fx   *ingressFixture
}

// newDesktopRelayTLSEnv starts a relay env with an ingress manager. tweak,
// when set, changes the relay before Start. The relay closes when the test
// ends, before the ingress manager and the ACME manager are torn down.
func newDesktopRelayTLSEnv(t *testing.T, tweak func(*desktopRelayEnv)) *desktopRelayTLSEnv {
	t.Helper()
	ctrl := newLoopbackIngressController(t)
	fx := newIngressFixture(t, ctrl)
	e := newDesktopRelayEnvWith(t, func(d *DesktopRelayDeps) {
		d.TLSPort = DefaultDesktopRelayTLSPort
		d.Ingress = fx.mgr
		d.ACME = fx.acme
	}, tweak)
	return &desktopRelayTLSEnv{desktopRelayEnv: e, ctrl: ctrl, fx: fx}
}

// relayBlock is a pull's bridge.desktop_relay block of host with the tests'
// acme settings.
func relayBlock(host string) *api.DesktopRelayConfig {
	return &api.DesktopRelayConfig{Host: host, ACME: testACME}
}

// applyBlock hands the relay a pull with block and peers.
func (e *desktopRelayTLSEnv) applyBlock(t *testing.T, block *api.DesktopRelayConfig, peers ...api.SnapshotPeer) {
	t.Helper()
	if err := e.r.Apply(block, peers); err != nil {
		t.Fatalf("Apply: %v", err)
	}
}

// waitTLS waits up to 2 s for the status's tls member to read want, nil for
// none.
func waitTLS(t *testing.T, status *DesktopRelayStatusTracker, want *api.DesktopRelayStatusTLS) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		got := status.Request().TLS
		if desktopRelayTLSEqual(got, want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("tls member = %s within 2s, want %s", mustJSON(t, got), mustJSON(t, want))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// tlsMember returns the tls member of host on 443.
func tlsMember(host, state, reason string) *api.DesktopRelayStatusTLS {
	return &api.DesktopRelayStatusTLS{Host: host, Port: DefaultDesktopRelayTLSPort, State: state, Reason: reason}
}

// dialRelayTLS completes a TLS handshake with the relay's port as host,
// without verifying the certificate, and closes the connection when the test
// ends.
func (e *desktopRelayTLSEnv) dialRelayTLS(t *testing.T, host string) *tls.Conn {
	t.Helper()
	conn, err := dialALPN(e.ctrl.addr(DefaultDesktopRelayTLSPort), host)
	if err != nil {
		t.Fatalf("tls dial as %s: %v", host, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// turnClientTLS returns a pion TURN client of the relay over TLS as host
// with username and credential, and the TLS connection it reads, both closed
// when the test ends.
func (e *desktopRelayTLSEnv) turnClientTLS(t *testing.T, host, username, credential string) (*turn.Client, *tls.Conn) {
	t.Helper()
	conn := e.dialRelayTLS(t, host)
	c, err := turn.NewClient(&turn.ClientConfig{
		TURNServerAddr: conn.RemoteAddr().String(),
		Conn:           turn.NewSTUNConn(conn),
		Username:       username,
		Password:       credential,
		LoggerFactory:  desktopRelayPionLogs{discardLogger()},
	})
	if err != nil {
		t.Fatalf("turn.NewClient: %v", err)
	}
	if err := c.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(c.Close)
	return c, conn
}

// allocateTLS allocates over TLS as host with a new client of username and
// credential and returns the client's connection and its relayed socket,
// which is closed when the test ends.
func (e *desktopRelayTLSEnv) allocateTLS(t *testing.T, host, username, credential string) (*tls.Conn, net.PacketConn) {
	t.Helper()
	c, conn := e.turnClientTLS(t, host, username, credential)
	relayed, err := c.Allocate()
	if err != nil {
		t.Fatalf("Allocate over TLS: %v", err)
	}
	t.Cleanup(func() { _ = relayed.Close() })
	return conn, relayed
}

// tlsConns returns how many connections the relay over TLS holds.
func tlsConns(r *DesktopRelay) int {
	r.tls.mu.Lock()
	defer r.tls.mu.Unlock()
	return len(r.tls.conns)
}

// fakeDesktopRelayClaimer is the ingress manager of the synctest tests: it
// records each claim, and DesktopRelayTLS reads state and reason while a claim
// is set.
type fakeDesktopRelayClaimer struct {
	mu            sync.Mutex
	claims        []*DesktopRelayClaim
	current       *DesktopRelayClaim
	state, reason string
	changed       chan struct{}
}

func newFakeDesktopRelayClaimer(state, reason string) *fakeDesktopRelayClaimer {
	return &fakeDesktopRelayClaimer{state: state, reason: reason, changed: make(chan struct{}, 1)}
}

func (f *fakeDesktopRelayClaimer) SetDesktopRelayClaim(c *DesktopRelayClaim) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.claims = append(f.claims, c)
	f.current = c
	return nil
}

func (f *fakeDesktopRelayClaimer) DesktopRelayTLS() (string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.current == nil {
		return "", ""
	}
	return f.state, f.reason
}

func (f *fakeDesktopRelayClaimer) DesktopRelayTLSChanged() <-chan struct{} { return f.changed }

// set makes DesktopRelayTLS read state and reason, and signals the change.
func (f *fakeDesktopRelayClaimer) set(state, reason string) {
	f.mu.Lock()
	f.state, f.reason = state, reason
	f.mu.Unlock()
	select {
	case f.changed <- struct{}{}:
	default:
	}
}

func (f *fakeDesktopRelayClaimer) recorded() []*DesktopRelayClaim {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*DesktopRelayClaim(nil), f.claims...)
}

// fakeDesktopRelayCertificates records the time and host of each order and
// answers the first orders with errs in turn, every later one with err.
type fakeDesktopRelayCertificates struct {
	mu    sync.Mutex
	errs  []error
	err   error
	at    []time.Time
	hosts []string
}

func (f *fakeDesktopRelayCertificates) Obtain(host string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.at = append(f.at, time.Now())
	f.hosts = append(f.hosts, host)
	if len(f.errs) > 0 {
		err := f.errs[0]
		f.errs = f.errs[1:]
		return err
	}
	return f.err
}

func (f *fakeDesktopRelayCertificates) attempts() []time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]time.Time(nil), f.at...)
}

// newFakeTLSRelay returns a relay that is not started, with the relay over
// TLS on 443 of claims and certs, logging to logs. Its status reads serving
// over UDP, as if it had bound, so the report carries the tls member. It
// closes when the test ends.
func newFakeTLSRelay(t *testing.T, claims desktopRelayClaimer, certs desktopRelayCertificates) (*DesktopRelay, *DesktopRelayStatusTracker, *relayLog) {
	t.Helper()
	logger, logs := newRelayLogger()
	status := NewDesktopRelayStatusTracker()
	status.SetUDP(api.DesktopRelayServing, DefaultDesktopRelayUDPPort)
	r, err := NewDesktopRelay(DesktopRelayDeps{
		NodeID:  desktopRelayVectorBridge,
		NSK:     desktopRelayVectorNSK(),
		UDPPort: DefaultDesktopRelayUDPPort,
		MeshIP:  func() netip.Addr { return loopback },
		Status:  status,
	}, logger)
	if err != nil {
		t.Fatalf("NewDesktopRelay: %v", err)
	}
	r.tls = newDesktopRelayTLS(r, claims, certs, DefaultDesktopRelayTLSPort)
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return r, status, logs
}

// ---------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------

// A relay serves TLS with an ingress manager and an ACME account; without
// either it serves UDP alone, and its TLS port is not checked.
func TestNewDesktopRelay_TLS(t *testing.T) {
	fx := buildIngressFixture(t, &mockIngressController{}, ingressTestConfig(true))
	base := DesktopRelayDeps{NodeID: desktopRelayVectorBridge, UDPPort: 3478, MeshIP: func() netip.Addr { return loopback }}
	tests := []struct {
		name    string
		change  func(*DesktopRelayDeps)
		wantTLS bool
	}{
		{"an ingress manager and an ACME account", func(d *DesktopRelayDeps) { d.TLSPort, d.Ingress, d.ACME = 443, fx.mgr, fx.acme }, true},
		{"no ingress manager, no TLS port", func(d *DesktopRelayDeps) { d.ACME = fx.acme }, false},
		{"an ingress manager without an ACME account", func(d *DesktopRelayDeps) { d.TLSPort, d.Ingress = 8443, fx.mgr }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			deps := base
			deps.NSK = desktopRelayVectorNSK()
			tt.change(&deps)
			r, err := NewDesktopRelay(deps, discardLogger())
			if err != nil {
				t.Fatalf("NewDesktopRelay: %v", err)
			}
			t.Cleanup(func() { _ = r.Close() })
			if got := r.tls != nil; got != tt.wantTLS {
				t.Fatalf("serves TLS = %v, want %v", got, tt.wantTLS)
			}
			if tt.wantTLS && (r.tls.port != 443 || r.tls.idle != desktopRelayTLSIdle) {
				t.Errorf("TLS port %d, idle %s, want 443 and %s", r.tls.port, r.tls.idle, desktopRelayTLSIdle)
			}
		})
	}
}

// A relay without an ingress manager serves no block over TLS: one Warn while
// the pulls carry a block, and no tls member. The relay over UDP serves on.
func TestDesktopRelay_TLSBlockWithoutIngress(t *testing.T) {
	e := newDesktopRelayEnv(t, nil)
	e.status.SetTLS(tlsMember(testRelayHost, api.DesktopRelayTLSServing, ""))
	const warn = "desktop relay: tls host not served, the bridge has no ingress manager or acme account"
	without := fmt.Sprintf(`{"state":"serving","udp_port":%d}`, DefaultDesktopRelayUDPPort)

	for i, step := range []struct {
		block *api.DesktopRelayConfig
		warns int
	}{
		{relayBlock(testRelayHost), 1},
		{relayBlock(testRelayHost), 1},
		{relayBlock("relay2.example.com"), 1},
		{nil, 1},
		{relayBlock(testRelayHost), 2},
	} {
		if err := e.r.Apply(step.block, []api.SnapshotPeer{targetPeer("127.0.0.1")}); err != nil {
			t.Fatalf("pull %d: Apply = %v, want nil", i, err)
		}
		if got := mustJSON(t, e.status.Request()); got != without {
			t.Errorf("pull %d: status = %s, want %s", i, got, without)
		}
		if n := relayLogLines(e.logs, warn); n != step.warns {
			t.Errorf("pull %d: Warn lines = %d, want %d", i, n, step.warns)
		}
	}
	if n := logLines(e.logs, "level=WARN", warn, "host="+testRelayHost); n != 2 {
		t.Errorf("Warn lines naming the host = %d, want 2:\n%s", n, e.logs.String())
	}

	username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))
	e.allocate(t, username, credential)
}

// ---------------------------------------------------------------------------
// The order of the host's certificate
// ---------------------------------------------------------------------------

// The wait after the n-th failed order in a row: 30 s, doubling, at most an
// hour.
func TestDesktopRelayOrderDelay(t *testing.T) {
	tests := []struct {
		n    int
		want time.Duration
	}{
		{0, 30 * time.Second},
		{1, 30 * time.Second},
		{2, time.Minute},
		{3, 2 * time.Minute},
		{4, 4 * time.Minute},
		{5, 8 * time.Minute},
		{6, 16 * time.Minute},
		{7, 32 * time.Minute},
		{8, time.Hour},
		{9, time.Hour},
		{64, time.Hour},
		{1 << 30, time.Hour},
	}
	for _, tt := range tests {
		if got := desktopRelayOrderDelay(tt.n); got != tt.want {
			t.Errorf("desktopRelayOrderDelay(%d) = %s, want %s", tt.n, got, tt.want)
		}
	}
}

// A pull with a block orders the host's certificate at once, before any
// client connects: the account asks the CA's directory, and the failure is
// logged at Error with the host. The tls member reads certificate_not_ready
// with acme_not_issued.
func TestDesktopRelayTLS_OrderStartsWithoutAClient(t *testing.T) {
	e := newDesktopRelayTLSEnv(t, nil)
	e.applyBlock(t, relayBlock(testRelayHost), targetPeer("127.0.0.1"))

	e.logs.waitFor(t, `msg="desktop relay: certificate order failed"`, 1)
	line := relayLogLine(t, e.logs, "desktop relay: certificate order failed")
	for _, want := range []string{"level=ERROR", "host=" + testRelayHost, "retry_in=30s", errNoNetwork.Error()} {
		if !strings.Contains(line, want) {
			t.Errorf("order line %q lacks %q", line, want)
		}
	}
	if got := e.fx.transport.requests(); len(got) == 0 || got[0] != testACME.DirectoryURL {
		t.Errorf("ACME requests = %v, want the directory %s first", got, testACME.DirectoryURL)
	}
	if got := e.ctrl.listenAddrs(); len(got) != 1 || got[0] != ":443" {
		t.Errorf("Listen addresses = %v, want [:443] for the claim", got)
	}
	if !e.fx.acme.HasHost(testRelayHost) {
		t.Errorf("the ACME account does not hold %s", testRelayHost)
	}
	if n := tlsConns(e.r); n != 0 {
		t.Errorf("connections = %d, want none: no client connected", n)
	}
	waitTLS(t, e.status, tlsMember(testRelayHost, api.DesktopRelayTLSCertificateNotReady, IngressReasonACMENotIssued))
	if n := relayLogLines(e.logs, "desktop relay: tls host claimed"); n != 1 {
		t.Errorf("claim lines = %d, want 1", n)
	}
}

// The tls member reads certificate_not_ready with acme_not_issued while the
// order fails, and serving once the retry obtained the certificate.
func TestDesktopRelayTLS_ReportFollowsIssuance(t *testing.T) {
	retries := make(chan time.Time)
	var mu sync.Mutex
	var waits []time.Duration
	e := newDesktopRelayTLSEnv(t, func(e *desktopRelayEnv) {
		e.r.tls.after = func(d time.Duration) <-chan time.Time {
			mu.Lock()
			defer mu.Unlock()
			waits = append(waits, d)
			return retries
		}
	})
	cert := selfSignedCert(t, testRelayHost)
	orderErr := errors.New("acme: the CA refused the order")
	var fail sync.Mutex
	failing := true
	e.fx.acme.getCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		fail.Lock()
		defer fail.Unlock()
		if failing {
			return nil, orderErr
		}
		return &cert, nil
	}

	e.applyBlock(t, relayBlock(testRelayHost), targetPeer("127.0.0.1"))
	e.logs.waitFor(t, `msg="desktop relay: certificate order failed"`, 1)
	notReady := fmt.Sprintf(`{"state":"serving","udp_port":%d,"tls":{"host":"%s","port":443,"state":"certificate_not_ready","reason":"acme_not_issued"}}`, DefaultDesktopRelayUDPPort, testRelayHost)
	if got := mustJSON(t, e.status.Request()); got != notReady {
		t.Errorf("status while the order fails = %s, want %s", got, notReady)
	}
	takeDesktopRelaySignal(e.status)

	fail.Lock()
	failing = false
	fail.Unlock()
	select {
	case retries <- time.Now():
	case <-time.After(2 * time.Second):
		t.Fatal("the order waits for no retry")
	}
	waitTLS(t, e.status, tlsMember(testRelayHost, api.DesktopRelayTLSServing, ""))
	serving := fmt.Sprintf(`{"state":"serving","udp_port":%d,"tls":{"host":"%s","port":443,"state":"serving"}}`, DefaultDesktopRelayUDPPort, testRelayHost)
	if got := mustJSON(t, e.status.Request()); got != serving {
		t.Errorf("status once issued = %s, want %s", got, serving)
	}
	if !takeDesktopRelaySignal(e.status) {
		t.Error("the issuance signalled no change of the status")
	}
	mu.Lock()
	if len(waits) != 1 || waits[0] != 30*time.Second {
		t.Errorf("retry waits = %v, want [30s]", waits)
	}
	mu.Unlock()
	// The issuance turns the tls member to serving before the order
	// returns, and the loop logs the result once it took it.
	e.logs.waitFor(t, `msg="desktop relay: certificate obtained"`, 1)
	if line := relayLogLine(t, e.logs, "desktop relay: certificate obtained"); !strings.Contains(line, "level=INFO") || !strings.Contains(line, "host="+testRelayHost) {
		t.Errorf("obtained line %q, want level=INFO and the host", line)
	}
	if n := relayLogLines(e.logs, "desktop relay: certificate order failed"); n != 1 {
		t.Errorf("order failures logged = %d, want 1", n)
	}
}

// A failed order is tried again after 30 s, then after twice the wait before,
// at most an hour, each failure logged once at Error with the host. An order
// that succeeds resets the waits, and one that is lost again starts over at
// once. Once the claim ends no order follows.
func TestDesktopRelayTLS_RetriesAFailedOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		claims := newFakeDesktopRelayClaimer(api.DesktopRelayTLSCertificateNotReady, IngressReasonACMENotIssued)
		certs := &fakeDesktopRelayCertificates{err: errors.New("acme: the CA refused the order")}
		r, status, logs := newFakeTLSRelay(t, claims, certs)

		start := time.Now()
		if err := r.Apply(relayBlock(testRelayHost), nil); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		synctest.Wait()
		if got := certs.attempts(); len(got) != 1 || !got[0].Equal(start) {
			t.Fatalf("orders = %v, want one at once", got)
		}
		waits := []time.Duration{
			30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute,
			16 * time.Minute, 32 * time.Minute, time.Hour, time.Hour,
		}
		for i, wait := range waits {
			time.Sleep(wait - time.Second)
			synctest.Wait()
			if n := len(certs.attempts()); n != i+1 {
				t.Fatalf("orders %s after failure %d = %d, want %d", wait-time.Second, i+1, n, i+1)
			}
			time.Sleep(time.Second)
			synctest.Wait()
			got := certs.attempts()
			if len(got) != i+2 {
				t.Fatalf("orders %s after failure %d = %d, want %d", wait, i+1, len(got), i+2)
			}
			if d := got[i+1].Sub(got[i]); d != wait {
				t.Errorf("wait after failure %d = %s, want %s", i+1, d, wait)
			}
		}
		failures := len(waits) + 1
		if n := logLines(logs, "level=ERROR", `msg="desktop relay: certificate order failed"`, "host="+testRelayHost, "acme: the CA refused the order"); n != failures {
			t.Errorf("Error lines with the host = %d, want %d, one per failure", n, failures)
		}
		if n := logs.count("level=ERROR"); n != failures {
			t.Errorf("Error lines = %d, want %d", n, failures)
		}

		// An order that succeeds resets the waits; a certificate lost again
		// is ordered at once.
		certs.mu.Lock()
		certs.err = nil
		certs.mu.Unlock()
		time.Sleep(time.Hour)
		synctest.Wait()
		ordered := len(certs.attempts())
		claims.set(api.DesktopRelayTLSServing, "")
		synctest.Wait()
		if got := status.Request().TLS; !desktopRelayTLSEqual(got, tlsMember(testRelayHost, api.DesktopRelayTLSServing, "")) {
			t.Errorf("tls member once issued = %s, want serving", mustJSON(t, got))
		}
		claims.set(api.DesktopRelayTLSCertificateNotReady, IngressReasonACMENotIssued)
		synctest.Wait()
		if n := len(certs.attempts()); n != ordered+1 {
			t.Errorf("orders after the certificate was lost = %d, want %d, one at once", n, ordered+1)
		}

		// The claim ends: the order loop returns, and no order follows.
		certs.mu.Lock()
		certs.err = errors.New("acme: the CA refused the order")
		certs.mu.Unlock()
		claims.set(api.DesktopRelayTLSCertificateNotReady, IngressReasonACMENotIssued)
		synctest.Wait()
		r.life.Lock()
		order := r.tls.order
		r.life.Unlock()
		if order == nil {
			t.Fatal("no order runs while the claim holds")
		}
		if err := r.Apply(nil, nil); err != nil {
			t.Fatalf("Apply without the block: %v", err)
		}
		select {
		case <-order.done:
		default:
			t.Error("the order loop runs on after the claim ended")
		}
		r.life.Lock()
		running := r.tls.order != nil
		r.life.Unlock()
		if running {
			t.Error("the relay holds an order after the claim ended")
		}
		ended := len(certs.attempts())
		time.Sleep(3 * time.Hour)
		synctest.Wait()
		if n := len(certs.attempts()); n != ended {
			t.Errorf("orders after the claim ended = %d, want none", n-ended)
		}
		if got := claims.recorded(); len(got) != 2 || got[0].Host != testRelayHost || got[0].Port != 443 || got[0].ACME == nil || *got[0].ACME != *testACME || got[1] != nil {
			t.Errorf("claims = %v, want the host's on 443 and then nil", got)
		}
		if got := status.Request().TLS; got != nil {
			t.Errorf("tls member after the claim ended = %s, want none", mustJSON(t, got))
		}
	})
}

// An order cut off because the account was replaced meanwhile is no failure:
// no Error and no wait, one Debug line with the host, and the next order
// asks the new account at once.
func TestDesktopRelayTLS_OrderCutOffByARebuildOrdersAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		claims := newFakeDesktopRelayClaimer(api.DesktopRelayTLSCertificateNotReady, IngressReasonACMENotIssued)
		certs := &fakeDesktopRelayCertificates{errs: []error{errACMERetired}}
		r, _, logs := newFakeTLSRelay(t, claims, certs)
		var mu sync.Mutex
		var waits []time.Duration
		r.tls.after = func(d time.Duration) <-chan time.Time {
			mu.Lock()
			defer mu.Unlock()
			waits = append(waits, d)
			return time.After(d)
		}

		start := time.Now()
		if err := r.Apply(relayBlock(testRelayHost), nil); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		synctest.Wait()
		got := certs.attempts()
		if len(got) != 2 || !got[0].Equal(start) || !got[1].Equal(start) {
			t.Fatalf("orders = %v, want two at once", got)
		}
		const cutOff = "desktop relay: certificate order cut off, the account was replaced"
		if n := logLines(logs, "level=DEBUG", `msg="`+cutOff+`"`, "host="+testRelayHost); n != 1 {
			t.Errorf("Debug lines of the cut-off order with the host = %d, want 1:\n%s", n, logs.String())
		}
		if n := logs.count("level=ERROR"); n != 0 {
			t.Errorf("Error lines = %d, want none:\n%s", n, logs.String())
		}
		mu.Lock()
		if len(waits) != 0 {
			t.Errorf("retry waits = %v, want none", waits)
		}
		mu.Unlock()
		if n := relayLogLines(logs, "desktop relay: certificate obtained"); n != 1 {
			t.Errorf("orders obtained = %d, want 1", n)
		}

		time.Sleep(2 * time.Hour)
		synctest.Wait()
		if n := len(certs.attempts()); n != 2 {
			t.Errorf("orders after the certificate was obtained = %d, want 2", n)
		}
	})
}

// lostDuringOrder is the account of an order that issues the host's
// certificate and loses it again before it returns, as a rebuild of the
// account right after Obtain's check for a replaced account does: both
// changes are signalled, the second into the pending first. The first order
// returns nil once release is closed; each later one issues the certificate
// and returns nil.
type lostDuringOrder struct {
	claims  *fakeDesktopRelayClaimer
	release chan struct{}

	mu     sync.Mutex
	orders int
}

func (f *lostDuringOrder) Obtain(string) error {
	f.mu.Lock()
	f.orders++
	first := f.orders == 1
	f.mu.Unlock()
	f.claims.set(api.DesktopRelayTLSServing, "")
	if first {
		f.claims.set(api.DesktopRelayTLSCertificateNotReady, IngressReasonACMENotIssued)
		<-f.release
	}
	return nil
}

func (f *lostDuringOrder) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.orders
}

// An order that succeeded although the certificate was lost again before it
// returned, the change signals taken before its result, orders again at once:
// the loop does not wait for a change that already came.
func TestDesktopRelayTLS_OrdersAgainACertificateLostDuringTheOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		claims := newFakeDesktopRelayClaimer(api.DesktopRelayTLSCertificateNotReady, IngressReasonACMENotIssued)
		certs := &lostDuringOrder{claims: claims, release: make(chan struct{})}
		r, status, _ := newFakeTLSRelay(t, claims, certs)

		if err := r.Apply(relayBlock(testRelayHost), nil); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		// The loop takes every change signal while the first order runs.
		synctest.Wait()
		if got := status.Request().TLS; !desktopRelayTLSEqual(got, tlsMember(testRelayHost, api.DesktopRelayTLSCertificateNotReady, IngressReasonACMENotIssued)) {
			t.Errorf("tls member while the first order runs = %s, want acme_not_issued", mustJSON(t, got))
		}
		close(certs.release)
		synctest.Wait()
		if n := certs.count(); n != 2 {
			t.Fatalf("orders once the first returned = %d, want 2", n)
		}
		if got := status.Request().TLS; !desktopRelayTLSEqual(got, tlsMember(testRelayHost, api.DesktopRelayTLSServing, "")) {
			t.Errorf("tls member after the second order = %s, want serving", mustJSON(t, got))
		}
		time.Sleep(2 * time.Hour)
		synctest.Wait()
		if n := certs.count(); n != 2 {
			t.Errorf("orders while the certificate is issued = %d, want 2", n)
		}
	})
}

// While the account may not order, for its acme settings, its challenge port
// or a failed bind, the relay orders nothing and waits for a change of the
// claim's state; the tls member follows each.
func TestDesktopRelayTLS_OrdersOnlyWhatTheAccountMayOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		claims := newFakeDesktopRelayClaimer(api.DesktopRelayTLSCertificateNotReady, IngressReasonACMEDirectoryInvalid)
		certs := &fakeDesktopRelayCertificates{}
		r, status, _ := newFakeTLSRelay(t, claims, certs)

		if err := r.Apply(&api.DesktopRelayConfig{Host: testRelayHost}, nil); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		for _, st := range []struct{ state, reason string }{
			{api.DesktopRelayTLSCertificateNotReady, IngressReasonACMEDirectoryInvalid},
			{api.DesktopRelayTLSCertificateNotReady, IngressReasonACMEDirectoryNotAllowed},
			{api.DesktopRelayTLSCertificateNotReady, IngressReasonACMEChallengePortTaken},
			{api.DesktopRelayTLSBindFailed, ""},
		} {
			claims.set(st.state, st.reason)
			time.Sleep(2 * time.Hour)
			synctest.Wait()
			if n := len(certs.attempts()); n != 0 {
				t.Fatalf("orders while the claim reads %s/%s = %d, want 0", st.state, st.reason, n)
			}
			if got := status.Request().TLS; !desktopRelayTLSEqual(got, tlsMember(testRelayHost, st.state, st.reason)) {
				t.Errorf("tls member = %s, want %s/%s", mustJSON(t, got), st.state, st.reason)
			}
		}
		claims.set(api.DesktopRelayTLSCertificateNotReady, IngressReasonACMENotIssued)
		synctest.Wait()
		if n := len(certs.attempts()); n != 1 {
			t.Errorf("orders once the account may order = %d, want 1", n)
		}
	})
}

// A host the claim refuses is not claimed and orders nothing, and is logged
// once at Warn while it stays. A wildcard and an empty host count as no
// block, with no tls member. A host of one label, which the contract takes,
// keeps a tls member that names it in lowercase and reads
// certificate_not_ready with acme_not_issued for as long as the block
// carries it. A change to a host the claim takes reports what the ingress
// manager reads, and a change back reports the host of one label again.
func TestDesktopRelayTLS_RefusedHostIsNoBlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		claims := newFakeDesktopRelayClaimer(api.DesktopRelayTLSCertificateNotReady, IngressReasonACMENotIssued)
		certs := &fakeDesktopRelayCertificates{err: errors.New("acme: refused")}
		r, status, logs := newFakeTLSRelay(t, claims, certs)

		const warn = "desktop relay: tls host refused, the relay serves udp alone"
		notIssued := func(host string) *api.DesktopRelayStatusTLS {
			return tlsMember(host, api.DesktopRelayTLSCertificateNotReady, IngressReasonACMENotIssued)
		}
		for i, step := range []struct {
			host string
			// serving makes the ingress manager read serving before the
			// pull, so the member of a claimed host shows where it came
			// from.
			serving bool
			tls     *api.DesktopRelayStatusTLS
			claimed bool // the pull claims its host
			warns   int  // Warn lines so far
			claims  int  // claims recorded so far, the ends of a claim included
		}{
			{host: testRelayHost, tls: notIssued(testRelayHost), claimed: true, warns: 0, claims: 1},
			{host: "relay", tls: notIssued("relay"), warns: 1, claims: 2},
			{host: "relay", tls: notIssued("relay"), warns: 1, claims: 2},
			{host: "RELAY", tls: notIssued("relay"), warns: 1, claims: 2},
			{host: "*.example.com", tls: nil, warns: 2, claims: 2},
			{host: "", tls: nil, warns: 3, claims: 2},
			{host: "relay", tls: notIssued("relay"), warns: 4, claims: 2},
			{host: testRelayHost, serving: true, tls: tlsMember(testRelayHost, api.DesktopRelayTLSServing, ""), claimed: true, warns: 4, claims: 3},
			{host: "relay", tls: notIssued("relay"), warns: 5, claims: 4},
			{host: "*", tls: nil, warns: 6, claims: 4},
			{host: "relay_1", tls: nil, warns: 7, claims: 4},
		} {
			if step.serving {
				claims.set(api.DesktopRelayTLSServing, "")
			}
			if err := r.Apply(&api.DesktopRelayConfig{Host: step.host, ACME: testACME}, nil); err != nil {
				t.Fatalf("pull %d, host %q: Apply = %v, want nil", i, step.host, err)
			}
			synctest.Wait()
			if got := status.Request().TLS; !desktopRelayTLSEqual(got, step.tls) {
				t.Errorf("pull %d: tls member for host %q = %s, want %s", i, step.host, mustJSON(t, got), mustJSON(t, step.tls))
			}
			if n := relayLogLines(logs, warn); n != step.warns {
				t.Errorf("pull %d: Warn lines after host %q = %d, want %d", i, step.host, n, step.warns)
			}
			got := claims.recorded()
			if len(got) != step.claims || (got[len(got)-1] == nil) == step.claimed {
				t.Errorf("pull %d: claims after host %q = %v, want %d, the last nil = %v", i, step.host, got, step.claims, !step.claimed)
			}
			if step.claimed {
				continue
			}
			ordered := len(certs.attempts())
			time.Sleep(2 * time.Hour)
			synctest.Wait()
			if n := len(certs.attempts()); n != ordered {
				t.Errorf("pull %d: orders after host %q was refused = %d, want none", i, step.host, n-ordered)
			}
			if got := status.Request().TLS; !desktopRelayTLSEqual(got, step.tls) {
				t.Errorf("pull %d: tls member for host %q 2h later = %s, want %s", i, step.host, mustJSON(t, got), mustJSON(t, step.tls))
			}
		}
		if n := logLines(logs, "level=WARN", warn, "host=RELAY"); n != 0 {
			t.Errorf("Warn lines naming RELAY = %d, want none: its lowercase host was logged before", n)
		}
		if n := logLines(logs, "level=WARN", warn, "host=relay "); n != 3 {
			t.Errorf("Warn lines naming relay = %d, want 3:\n%s", n, logs.String())
		}
	})
}

// A host of one label is one the claim refuses only for having no dot.
func TestOneLabelHost(t *testing.T) {
	tests := []struct {
		host string
		want bool
	}{
		{"relay", true},
		{"relay-1", true},
		{"1relay", true},
		{strings.Repeat("a", 63), true},
		{strings.Repeat("a", 64), false},
		{strings.Repeat("a", maxHostLen), false},
		{"-relay", false},
		{"relay-", false},
		{"relay_1", false},
		{"re lay", false},
		{"RELAY", false},
		{"", false},
		{"*", false},
		{"re*lay", false},
		{"*.example.com", false},
		{"relay.", false},
		{".relay", false},
		{testRelayHost, false},
	}
	for _, tt := range tests {
		if got := oneLabelHost(tt.host); got != tt.want {
			t.Errorf("oneLabelHost(%q) = %v, want %v", tt.host, got, tt.want)
		}
		if !tt.want {
			continue
		}
		if _, err := checkDesktopRelayClaim(&DesktopRelayClaim{Host: tt.host, Port: 443, Accept: discardRelayConn}); err == nil {
			t.Errorf("the claim takes %q, a host of one label", tt.host)
		}
		if two := tt.host + ".example"; len(two) <= maxHostLen {
			if _, err := checkDesktopRelayClaim(&DesktopRelayClaim{Host: two, Port: 443, Accept: discardRelayConn}); err != nil {
				t.Errorf("the claim refuses %q, the host with a second label: %v", two, err)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// The relay over TLS
// ---------------------------------------------------------------------------

// Once the account holds the host's certificate, a TURN client over TLS
// under the host allocates with the username and credential that allocate
// over UDP, and relays both ways. The allocation's Info line names tls.
func TestDesktopRelayTLS_AllocatesOverTLS(t *testing.T) {
	e := newDesktopRelayTLSEnv(t, nil)
	cert, _ := hookCertificate(t, e.fx.acme, testRelayHost)
	target := listenLoopbackUDP(t, loopback)
	e.applyBlock(t, relayBlock(testRelayHost), targetPeer("127.0.0.1"))
	waitTLS(t, e.status, tlsMember(testRelayHost, api.DesktopRelayTLSServing, ""))
	username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))

	_, overUDP := e.allocate(t, username, credential)
	conn, overTLS := e.allocateTLS(t, testRelayHost, username, credential)
	if !bytes.Equal(conn.ConnectionState().PeerCertificates[0].Raw, cert.Certificate[0]) {
		t.Error("the relay over TLS presented a certificate other than the account's")
	}
	local := addrPortOf(t, overTLS.LocalAddr())
	if local.Addr() != loopback {
		t.Errorf("relayed address over TLS %s, want one on the mesh address %s", local, loopback)
	}
	relayTo(t, overTLS, target, "over tls")
	relayFrom(t, overTLS, target, "back over tls")
	if total, per := desktopRelayCounts(e.r); total != 2 || per[username] != 2 {
		t.Errorf("counts = %d, %v, want both transports counted under one username", total, per)
	}

	for transport, relayed := range map[string]net.PacketConn{"udp": overUDP, "tls": overTLS} {
		want := fmt.Sprintf(`msg="desktop relay: allocation created" component=bridge session_id=%s target_node_id=%s transport=%s relayed_address=%s`,
			testDesktopSession, testDesktopTarget, transport, addrPortOf(t, relayed.LocalAddr()))
		if n := e.logs.count(want); n != 1 {
			t.Errorf("Info lines of the allocation over %s = %d, want 1 with %q", transport, n, want)
		}
	}
	if strings.Contains(e.logs.String(), credential) || strings.Contains(e.fx.logs.String(), credential) {
		t.Error("the logs hold the credential")
	}
}

// A connection the relay accepted that holds no allocation when the check
// runs, 30 s after its handshake, is closed with a Debug line; one that
// allocated stays and relays on. Once its allocation ended, the check runs
// again 30 s later and closes it.
func TestDesktopRelayTLS_ClosesAConnectionWithoutAnAllocation(t *testing.T) {
	type check struct {
		wait time.Duration
		run  func()
	}
	var mu sync.Mutex
	var checks []check
	e := newDesktopRelayTLSEnv(t, func(e *desktopRelayEnv) {
		e.r.tls.afterFunc = func(d time.Duration, f func()) func() bool {
			mu.Lock()
			defer mu.Unlock()
			checks = append(checks, check{d, f})
			return func() bool { return true }
		}
	})
	scheduled := func(n int) []check {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			mu.Lock()
			got := append([]check(nil), checks...)
			mu.Unlock()
			if len(got) >= n {
				return got
			}
			if time.Now().After(deadline) {
				t.Fatalf("checks scheduled = %d within 2s, want %d", len(got), n)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	hookCertificate(t, e.fx.acme, testRelayHost)
	target := listenLoopbackUDP(t, loopback)
	e.applyBlock(t, relayBlock(testRelayHost), targetPeer("127.0.0.1"))
	waitTLS(t, e.status, tlsMember(testRelayHost, api.DesktopRelayTLSServing, ""))
	username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))

	allocating, relayed := e.allocateTLS(t, testRelayHost, username, credential)
	scheduled(1)
	idle := e.dialRelayTLS(t, testRelayHost)
	got := scheduled(2)
	for i, c := range got {
		if c.wait != 30*time.Second {
			t.Errorf("check %d waits %s, want 30s", i, c.wait)
		}
	}

	got[1].run()
	requireClosed(t, idle)
	line := relayLogLine(t, e.logs, "desktop relay: tls connection closed without an allocation")
	for _, want := range []string{"level=DEBUG", "host=" + testRelayHost, "remote=" + idle.LocalAddr().String()} {
		if !strings.Contains(line, want) {
			t.Errorf("idle line %q lacks %q", line, want)
		}
	}

	got[0].run()
	relayTo(t, relayed, target, "after the check")
	relayFrom(t, relayed, target, "back after the check")
	if n := relayLogLines(e.logs, "desktop relay: tls connection closed without an allocation"); n != 1 {
		t.Errorf("idle closes = %d, want 1", n)
	}
	if n := tlsConns(e.r); n != 1 {
		t.Errorf("connections = %d, want the allocating one", n)
	}

	// The client's Refresh of 0 ends the allocation, and pion leaves the
	// connection open: the check runs again, 30 s later, and closes it.
	if err := relayed.Close(); err != nil {
		t.Fatalf("close the relayed socket: %v", err)
	}
	got = scheduled(3)
	if got[2].wait != 30*time.Second {
		t.Errorf("check after the allocation ended waits %s, want 30s", got[2].wait)
	}
	if total, _ := desktopRelayCounts(e.r); total != 0 {
		t.Errorf("allocations = %d, want none once the check is scheduled again", total)
	}
	got[2].run()
	requireClosed(t, allocating)
	if n := logLines(e.logs, "level=DEBUG", `msg="desktop relay: tls connection closed without an allocation"`, "remote="+allocating.LocalAddr().String()); n != 1 {
		t.Errorf("idle closes of the connection whose allocation ended = %d, want 1:\n%s", n, e.logs.String())
	}
	waitTLSConns(t, e.r, 0)
}

// tlsPair returns both ends of a TLS connection over loopback TCP whose
// client sent serverName, each closed when the test ends.
func tlsPair(t *testing.T, serverName string) (server, client *tls.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	cert := selfSignedCert(t, serverName)
	accepted := make(chan *tls.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			accepted <- nil
			return
		}
		s := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		_ = s.SetDeadline(time.Now().Add(2 * time.Second))
		if err := s.Handshake(); err != nil {
			_ = s.Close()
			accepted <- nil
			return
		}
		_ = s.SetDeadline(time.Time{})
		accepted <- s
	}()
	client, err = tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", ln.Addr().String(), &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server = <-accepted
	if server == nil {
		t.Fatal("the server's side of the handshake failed")
	}
	t.Cleanup(func() { _ = server.Close() })
	return server, client
}

// accept closes a connection whose server name is not the claimed host, such
// as one the claim of the host before handed over late, and every connection
// once the claim ended or the relay closed. None reaches the server.
func TestDesktopRelayTLS_AcceptRefusesAnUnclaimedHost(t *testing.T) {
	e := newDesktopRelayTLSEnv(t, nil)
	hookCertificate(t, e.fx.acme, testRelayHost)
	e.applyBlock(t, relayBlock(testRelayHost), targetPeer("127.0.0.1"))
	waitTLS(t, e.status, tlsMember(testRelayHost, api.DesktopRelayTLSServing, ""))
	const refused = "desktop relay: tls connection refused, its host is not claimed"

	server, client := tlsPair(t, "relay2.example.com")
	e.r.tls.accept(server)
	requireClosed(t, client)
	line := relayLogLine(t, e.logs, refused)
	for _, want := range []string{"level=DEBUG", "server_name=relay2.example.com", "host=" + testRelayHost} {
		if !strings.Contains(line, want) {
			t.Errorf("refusal line %q lacks %q", line, want)
		}
	}

	e.applyBlock(t, nil, targetPeer("127.0.0.1"))
	server, client = tlsPair(t, testRelayHost)
	e.r.tls.accept(server)
	requireClosed(t, client)

	if err := e.r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	server, client = tlsPair(t, testRelayHost)
	e.r.tls.accept(server)
	requireClosed(t, client)

	if n := relayLogLines(e.logs, refused); n != 3 {
		t.Errorf("refusals logged = %d, want 3", n)
	}
	if n := tlsConns(e.r); n != 0 {
		t.Errorf("connections = %d, want none", n)
	}
}

// servingTLSEnv returns a relay env with an ingress manager whose account
// answers every order with a certificate, and whose relay serves block of
// testRelayHost to the target on loopback, which it returns.
func servingTLSEnv(t *testing.T) (*desktopRelayTLSEnv, *net.UDPConn) {
	t.Helper()
	e := newDesktopRelayTLSEnv(t, nil)
	hookCertificate(t, e.fx.acme, testRelayHost)
	target := listenLoopbackUDP(t, loopback)
	e.applyBlock(t, relayBlock(testRelayHost), targetPeer("127.0.0.1"))
	waitTLS(t, e.status, tlsMember(testRelayHost, api.DesktopRelayTLSServing, ""))
	return e, target
}

// waitTLSConns waits up to 2 s for the relay over TLS to hold n
// connections: a client completes its handshake before the bridge hands the
// connection over.
func waitTLSConns(t *testing.T, r *DesktopRelay, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for tlsConns(r) != n {
		if time.Now().After(deadline) {
			t.Fatalf("connections = %d within 2s, want %d", tlsConns(r), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// pinholeOf returns the pinhole opened for the relayed address relayed.
func pinholeOf(t *testing.T, pinholes *fakePinholes, relayed net.PacketConn) policy.Pinhole {
	t.Helper()
	want := addrPortOf(t, relayed.LocalAddr())
	opened, _ := pinholes.state()
	for _, p := range opened {
		if p.Local == want {
			return p
		}
	}
	t.Fatalf("no pinhole opened for %s in %+v", want, opened)
	return policy.Pinhole{}
}

// waitPinholeClosed waits up to 2 s for p to be closed.
func waitPinholeClosed(t *testing.T, pinholes *fakePinholes, p policy.Pinhole) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, closed := pinholes.state()
		if slices.Contains(closed, p) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("pinhole %+v not closed within 2s", p)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// requireRefused fails the test unless a TCP connect to addr is refused.
func requireRefused(t *testing.T, addr string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("a connect to %s succeeded, want it refused", addr)
	}
}

// A pull without the block, whether it has no bridge.desktop_relay, a null
// one, or a null bridge, ends the claim: its connections and their
// allocations close, the port closes since no rule holds it, the host leaves
// the ACME account, and the report carries no tls member. The relay over UDP
// serves on.
func TestDesktopRelay_TLSClaimEndsWithTheBlock(t *testing.T) {
	for _, tc := range []struct {
		name   string
		bridge string
	}{
		{"no desktop_relay", `{}`},
		{"a null desktop_relay", `{"desktop_relay":null}`},
		{"a null bridge", `null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, target := servingTLSEnv(t)
			username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))
			_, overUDP := e.allocate(t, username, credential)
			_, overTLS := e.allocateTLS(t, testRelayHost, username, credential)
			idle := e.dialRelayTLS(t, testRelayHost)
			waitTLSConns(t, e.r, 2)
			hole := pinholeOf(t, e.pinholes, overTLS)
			port := e.ctrl.addr(DefaultDesktopRelayTLSPort)
			closes := len(e.ctrl.ingressCallsFor("Close"))

			var desired api.NodeStateSnapshot
			raw := fmt.Sprintf(`{"peers":%s,"bridge":%s}`, mustJSON(t, []api.SnapshotPeer{targetPeer("127.0.0.1")}), tc.bridge)
			if err := json.Unmarshal([]byte(raw), &desired); err != nil {
				t.Fatalf("decode %s: %v", raw, err)
			}
			if err := runHandler(t, DesktopRelayReconcileHandler(e.r, discardLogger()), &desired); err != nil {
				t.Fatalf("handler = %v, want nil", err)
			}

			requireClosed(t, idle)
			waitTLSConns(t, e.r, 0)
			waitPinholeClosed(t, e.pinholes, hole)
			wantBindable(t, addrPortOf(t, overTLS.LocalAddr()))
			if got := len(e.ctrl.ingressCallsFor("Close")); got != closes+1 {
				t.Errorf("listener closes = %d, want %d: no rule holds 443", got, closes+1)
			}
			requireRefused(t, port)
			if e.fx.acme.HasHost(testRelayHost) {
				t.Errorf("the ACME account still holds %s", testRelayHost)
			}
			requireRelayTLS(t, e.fx.mgr, "", "")
			want := fmt.Sprintf(`{"state":"serving","udp_port":%d}`, DefaultDesktopRelayUDPPort)
			if got := mustJSON(t, e.status.Request()); got != want {
				t.Errorf("status = %s, want %s", got, want)
			}
			if n := logLines(e.logs, `msg="desktop relay: allocation ended"`, "transport=tls", "reason=claim_ended"); n != 1 {
				t.Errorf("TLS allocation ends for claim_ended = %d, want 1:\n%s", n, e.logs.String())
			}
			if n := logLines(e.logs, "level=INFO", `msg="desktop relay: tls host released"`, "host="+testRelayHost, "reason=claim_ended"); n != 1 {
				t.Errorf("release lines = %d, want 1", n)
			}

			relayTo(t, overUDP, target, "over udp after the claim")
			relayFrom(t, overUDP, target, "back over udp after the claim")
			if total, per := desktopRelayCounts(e.r); total != 1 || per[username] != 1 {
				t.Errorf("counts = %d, %v, want the allocation over UDP alone", total, per)
			}
		})
	}
}

// A block of another host starts over: the connections of the old host and
// their allocations close, the old host leaves the ACME account, the new
// host is claimed and ordered at once, and a client of the new host
// allocates. The tls member names the new host.
func TestDesktopRelay_TLSHostChangeStartsOver(t *testing.T) {
	const next = "relay2.example.com"
	e := newDesktopRelayTLSEnv(t, nil)
	cert := selfSignedCert(t, testRelayHost)
	var mu sync.Mutex
	var ordered []string
	e.fx.acme.getCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		ordered = append(ordered, hello.ServerName)
		mu.Unlock()
		return &cert, nil
	}
	orders := func(host string) int {
		mu.Lock()
		defer mu.Unlock()
		return slicesCount(ordered, host)
	}
	target := listenLoopbackUDP(t, loopback)
	e.applyBlock(t, relayBlock(testRelayHost), targetPeer("127.0.0.1"))
	waitTLS(t, e.status, tlsMember(testRelayHost, api.DesktopRelayTLSServing, ""))
	username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))
	_, old := e.allocateTLS(t, testRelayHost, username, credential)
	idle := e.dialRelayTLS(t, testRelayHost)
	waitTLSConns(t, e.r, 2)
	hole := pinholeOf(t, e.pinholes, old)
	before := orders(next)

	e.applyBlock(t, relayBlock(next), targetPeer("127.0.0.1"))
	// The report names the new host from its next send on: the Apply set it
	// before it returned, whatever the order has reached by now.
	if got := e.status.Request().TLS; got == nil || got.Host != next || got.Port != DefaultDesktopRelayTLSPort {
		t.Errorf("tls member right after the Apply = %s, want host %s on port %d", mustJSON(t, got), next, DefaultDesktopRelayTLSPort)
	}
	requireClosed(t, idle)
	waitPinholeClosed(t, e.pinholes, hole)
	if n := logLines(e.logs, `msg="desktop relay: allocation ended"`, "transport=tls", "reason=host_changed"); n != 1 {
		t.Errorf("TLS allocation ends for host_changed = %d, want 1:\n%s", n, e.logs.String())
	}
	waitTLS(t, e.status, tlsMember(next, api.DesktopRelayTLSServing, ""))
	if before != 0 || orders(next) == 0 {
		t.Errorf("orders of %s = %d before the change and %d after, want 0 and some", next, before, orders(next))
	}
	if e.fx.acme.HasHost(testRelayHost) || !e.fx.acme.HasHost(next) {
		t.Errorf("the ACME account holds %s, %s = %v, %v, want false, true",
			testRelayHost, next, e.fx.acme.HasHost(testRelayHost), e.fx.acme.HasHost(next))
	}
	if n := logLines(e.logs, `msg="desktop relay: tls host claimed"`, "host="+next, "tls_port=443"); n != 1 {
		t.Errorf("claim lines for %s = %d, want 1", next, n)
	}

	_, relayed := e.allocateTLS(t, next, username, credential)
	relayTo(t, relayed, target, "over tls to the new host")
	relayFrom(t, relayed, target, "back over tls from the new host")
	if total, _ := desktopRelayCounts(e.r); total != 1 {
		t.Errorf("allocations = %d, want the new host's alone", total)
	}
}

// The same block again keeps the claim, the order and the connections; a
// change of its acme settings alone starts the order over and keeps the
// connections.
func TestDesktopRelayTLS_SameBlockKeepsTheClaim(t *testing.T) {
	e, _ := servingTLSEnv(t)
	username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))
	e.allocateTLS(t, testRelayHost, username, credential)
	waitTLSConns(t, e.r, 1)
	listens := len(e.ctrl.listenAddrs())

	e.applyBlock(t, &api.DesktopRelayConfig{Host: strings.ToUpper(testRelayHost), ACME: testACME}, targetPeer("127.0.0.1"))
	if n := tlsConns(e.r); n != 1 {
		t.Errorf("connections after the same block = %d, want 1", n)
	}
	other := &api.IngressACME{DirectoryURL: "https://ca2.example/dir", ContactEmail: testACME.ContactEmail}
	e.applyBlock(t, &api.DesktopRelayConfig{Host: testRelayHost, ACME: other}, targetPeer("127.0.0.1"))
	waitTLS(t, e.status, tlsMember(testRelayHost, api.DesktopRelayTLSServing, ""))
	if n := tlsConns(e.r); n != 1 {
		t.Errorf("connections after new acme settings = %d, want 1", n)
	}
	if total, _ := desktopRelayCounts(e.r); total != 1 {
		t.Errorf("allocations = %d, want 1", total)
	}
	if got := len(e.ctrl.listenAddrs()); got != listens {
		t.Errorf("Listen calls = %d, want %d: 443 stays bound", got, listens)
	}
	if n := relayLogLines(e.logs, "desktop relay: tls host claimed"); n != 1 {
		t.Errorf("claim lines = %d, want 1", n)
	}
}

// A failed bind of the TLS port fails the pull's Apply, so the reconcile
// cycle fails, and the tls member reads bind_failed; the account orders
// nothing. Once the ingress manager's next Apply binds the port, the next
// pull succeeds and the host is ordered.
func TestDesktopRelayTLS_FailedBindFailsTheCycle(t *testing.T) {
	e := newDesktopRelayTLSEnv(t, nil)
	hookCertificate(t, e.fx.acme, testRelayHost)
	e.ctrl.failListen(DefaultDesktopRelayTLSPort, syscall.EADDRINUSE)

	err := e.r.Apply(relayBlock(testRelayHost), []api.SnapshotPeer{targetPeer("127.0.0.1")})
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("Apply = %v, want an error that wraps EADDRINUSE", err)
	}
	waitTLS(t, e.status, tlsMember(testRelayHost, api.DesktopRelayTLSBindFailed, ""))
	if e.fx.acme.HasHost(testRelayHost) {
		t.Errorf("the ACME account holds %s while its port is not bound", testRelayHost)
	}
	if err := e.r.Apply(relayBlock(testRelayHost), nil); !errors.Is(err, syscall.EADDRINUSE) {
		t.Errorf("the next pull's Apply = %v, want the bind error again", err)
	}

	e.ctrl.failListen(DefaultDesktopRelayTLSPort, nil)
	if err := e.fx.mgr.Apply(t.Context(), api.IngressConfig{}); err != nil {
		t.Fatalf("ingress Apply after the port freed up: %v", err)
	}
	e.applyBlock(t, relayBlock(testRelayHost))
	waitTLS(t, e.status, tlsMember(testRelayHost, api.DesktopRelayTLSServing, ""))
	// The loop logs the order's result after the issuance turned the tls
	// member to serving.
	e.logs.waitFor(t, `msg="desktop relay: certificate obtained"`, 1)
	if n := relayLogLines(e.logs, "desktop relay: certificate obtained"); n != 1 {
		t.Errorf("orders obtained = %d, want 1", n)
	}
}

// Close ends the claim and the order, closes every connection it accepted
// and their allocations, and sends no report: the status stays as it was.
func TestDesktopRelayTLS_CloseEndsTheClaim(t *testing.T) {
	e, _ := servingTLSEnv(t)
	username, credential := desktopRelayCredentials(t, testDesktopSession, testDesktopTarget, relayStart.Add(time.Hour))
	_, overTLS := e.allocateTLS(t, testRelayHost, username, credential)
	idle := e.dialRelayTLS(t, testRelayHost)
	waitTLSConns(t, e.r, 2)
	hole := pinholeOf(t, e.pinholes, overTLS)
	before := mustJSON(t, e.status.Request())
	takeDesktopRelaySignal(e.status)

	if err := e.r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	requireClosed(t, idle)
	waitPinholeClosed(t, e.pinholes, hole)
	if n := tlsConns(e.r); n != 0 {
		t.Errorf("connections after Close = %d, want 0", n)
	}
	requireRelayTLS(t, e.fx.mgr, "", "")
	if e.fx.acme.HasHost(testRelayHost) {
		t.Errorf("the ACME account still holds %s", testRelayHost)
	}
	if got := mustJSON(t, e.status.Request()); got != before {
		t.Errorf("status after Close = %s, want it unchanged, %s", got, before)
	}
	if takeDesktopRelaySignal(e.status) {
		t.Error("Close signalled a change of the status")
	}
	if err := e.r.Apply(relayBlock(testRelayHost), nil); err != nil {
		t.Errorf("Apply after Close = %v, want nil", err)
	}
	if e.fx.acme.HasHost(testRelayHost) {
		t.Error("Apply after Close claimed the host again")
	}
}
