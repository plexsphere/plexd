package bridge

import (
	"context"
	"crypto/tls"
	"errors"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pion/turn/v5"

	"github.com/plexsphere/plexd/internal/api"
)

const (
	// desktopRelayTLSIdle is how long a connection the relay over TLS
	// accepted may hold no allocation, after its handshake and after its
	// allocation ended: the relay checks then, and closes a connection that
	// holds none.
	desktopRelayTLSIdle = 30 * time.Second

	// desktopRelayOrderFirstRetry is the wait after the first failed order of
	// the relay host's certificate. Each further failure in a row doubles it,
	// up to desktopRelayOrderMaxRetry.
	desktopRelayOrderFirstRetry = 30 * time.Second
	desktopRelayOrderMaxRetry   = time.Hour
)

// desktopRelayClaimer is the part of the IngressManager the relay over TLS
// claims its host through. *IngressManager satisfies it.
type desktopRelayClaimer interface {
	SetDesktopRelayClaim(*DesktopRelayClaim) error
	DesktopRelayTLS() (state, reason string)
	DesktopRelayTLSChanged() <-chan struct{}
}

// desktopRelayCertificates orders the certificate of the relay host, one
// attempt per call. *ACMEManager satisfies it.
type desktopRelayCertificates interface {
	Obtain(host string) error
}

// desktopRelayTLS is the desktop relay over TLS: the claim of the pull's
// relay host on the ingress listener of the TLS port, the order of the host's
// certificate, and the TURN server that reads the connections the claim
// hands over.
//
// A pull's bridge.desktop_relay block claims its host (see apply). The
// IngressManager completes each client's handshake with the certificate the
// ACME account obtained for the host and hands the connection to accept,
// which feeds it to the server's listener. The server shares the credential
// check, the quota and the allocations' bookkeeping with the relay over UDP
// (see DesktopRelay.newServer). A connection that holds no allocation
// desktopRelayTLSIdle after its handshake, or after its allocation ended, is
// closed.
//
// The order of the host's certificate runs on a goroutine of its own from
// the claim on, without a client (see runOrder). The tls member of the
// status follows DesktopRelayTLS of the ingress manager: whenever its change
// signal fires, and whenever the claim changes. A host of one label, which
// the claim refuses, is reported by apply alone.
//
// DECISION: the server is built at the first claim and serves until Close.
// pion fixes a server's listener when it builds it, so one feed serves every
// claim: a claim's end closes the connections it accepted and their
// allocations, accept refuses every connection until the next claim, and the
// next claim's connections reach the same server.
type desktopRelayTLS struct {
	r       *DesktopRelay
	ingress desktopRelayClaimer
	certs   desktopRelayCertificates
	port    int
	// feed is the server's listener: Accept returns the connections accept
	// takes over from the ingress listener.
	feed *ingressConnQueue

	// Seams, replaced by tests before the first apply. idle is the wait of
	// the check for an allocation, after starts the wait after a failed
	// order, and afterFunc schedules each connection's check and returns
	// the function that cancels it.
	idle      time.Duration
	after     func(time.Duration) <-chan time.Time
	afterFunc func(time.Duration, func()) (stop func() bool)

	// The fields below are guarded by r.life: apply and close run under it.

	// server reads the connections of feed; nil until the first claim.
	server *turn.Server
	// acme is the claim's acme settings, a copy; nil without them.
	acme *api.IngressACME
	// order is the running order of the claimed host's certificate; nil
	// without a claim.
	order *desktopRelayOrder
	// refused is the host of the last block whose host the claim refuses,
	// so its Warn is logged once; "" once a block claims or none comes.
	refused string

	// reportMu serializes report, so each change of the tls member reads
	// the ingress manager after the one before it.
	reportMu sync.Mutex

	// mu guards the fields below: accept reads them on the ingress
	// manager's goroutines. host is written under r.life and mu, so apply
	// reads it under r.life alone.
	mu sync.Mutex
	// host is the claimed host in lowercase, "" without a claim. accept
	// takes the connections whose server name is host.
	host string
	// conns holds every connection accept took over that is not closed.
	conns map[*desktopRelayTLSConn]struct{}
}

// desktopRelayOrder is the running order of one claimed host's certificate:
// cancel ends runOrder, which closes done when it returned.
type desktopRelayOrder struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// newDesktopRelayTLS returns the relay over TLS of r on port, which claims
// its host through ingress and orders its certificate through certs. It
// claims nothing and builds no server until the first apply.
func newDesktopRelayTLS(r *DesktopRelay, ingress desktopRelayClaimer, certs desktopRelayCertificates, port int) *desktopRelayTLS {
	return &desktopRelayTLS{
		r:       r,
		ingress: ingress,
		certs:   certs,
		port:    port,
		feed:    newIngressConnQueue(),
		idle:    desktopRelayTLSIdle,
		after:   time.After,
		afterFunc: func(d time.Duration, f func()) func() bool {
			return time.AfterFunc(d, f).Stop
		},
		conns: make(map[*desktopRelayTLSConn]struct{}),
	}
}

// desktopRelayOrderDelay returns the wait after the n-th failed order of the
// relay host's certificate in a row, n from 1: 30 s, then twice the wait
// before for each further failure, at most an hour.
func desktopRelayOrderDelay(n int) time.Duration {
	d := desktopRelayOrderFirstRetry
	for i := 1; i < n && d < desktopRelayOrderMaxRetry; i++ {
		d *= 2
	}
	return min(d, desktopRelayOrderMaxRetry)
}

// apply serves block, a pull's bridge.desktop_relay, over TLS; nil ends the
// relay over TLS. r.life is held.
//
// A block claims its host on the ingress listener of the TLS port, with the
// block's acme settings, and starts the order of the host's certificate at
// once, without a client. The same block again sets the same claim, which
// keeps the order and the connections. A block of another host starts over:
// the connections of the old host and their allocations close, the old
// order stops, the new host is claimed and its order starts. A block whose
// acme settings changed sets the changed claim and starts its order over.
// nil ends the claim and the order, closes every connection the claim
// accepted and their allocations, and clears the tls member; the relay over
// UDP serves on.
//
// A block whose host the claim refuses, one that is no exact DNS name of two
// labels or more, is not claimed and orders nothing, and is logged once at
// Warn: a refused claim would fail every reconcile cycle. A host of one label
// that the contract's host rule admits is a host the control plane sends, so
// the tls member names it, in lowercase, and reads certificate_not_ready with
// acme_not_issued for as long as the block carries it (see oneLabelHost). Any
// other refused host, a wildcard, an empty one or a label the rule refuses,
// which the control plane never sends and would refuse in the tls member,
// counts as no block. A failed bind of the claim's port is returned, so the
// reconcile cycle fails; the claim stays, the tls member reads bind_failed,
// and the ingress manager's next Apply binds again.
func (t *desktopRelayTLS) apply(block *api.DesktopRelayConfig) error {
	host, settings, claim := t.hostOf(block)
	if !claim {
		err := t.end()
		if host == "" {
			t.report("")
		} else {
			t.reportUnclaimed(host)
		}
		return err
	}
	if err := t.serveLocked(); err != nil {
		return err
	}

	current := t.host
	if host == current && sameIngressACME(settings, t.acme) {
		err := t.ingress.SetDesktopRelayClaim(t.claim(host, settings))
		t.report(host)
		return err
	}
	t.stopOrder()
	if host != current {
		conns := t.setHost(host)
		if current != "" {
			t.drop(current, conns, "host_changed")
		}
		t.r.logger.Info("desktop relay: tls host claimed", "host", host, "tls_port", t.port)
	}
	t.acme = settings
	err := t.ingress.SetDesktopRelayClaim(t.claim(host, settings))
	t.report(host)
	t.startOrder(host)
	return err
}

// hostOf returns the lowercase host of block, a copy of its acme settings,
// and whether the block claims the host. A block whose host the claim
// refuses claims nothing, and is logged once per host at Warn: its host is
// returned when it is of one label (see oneLabelHost), and "" otherwise. A
// nil block returns "". r.life is held.
func (t *desktopRelayTLS) hostOf(block *api.DesktopRelayConfig) (host string, settings *api.IngressACME, claim bool) {
	if block == nil {
		t.refused = ""
		return "", nil, false
	}
	host = strings.ToLower(block.Host)
	if _, err := checkDesktopRelayClaim(t.claim(host, nil)); err != nil {
		if host != t.refused {
			t.refused = host
			t.r.logger.Warn("desktop relay: tls host refused, the relay serves udp alone",
				"host", block.Host,
				"error", err,
			)
		}
		if oneLabelHost(host) {
			return host, nil, false
		}
		return "", nil, false
	}
	t.refused = ""
	if block.ACME != nil {
		s := *block.ACME
		settings = &s
	}
	return host, settings, true
}

// oneLabelHost reports whether host, in lowercase, is a DNS name of one
// label that the contract's host rule admits: 1 to 63 letters, digits and
// hyphens, with no hyphen at either end. checkDesktopRelayClaim refuses
// such a name only because it has no dot. The contract takes it in the tls
// member, unlike a wildcard, an empty host or a label the rule refuses,
// which the control plane would answer with 400.
func oneLabelHost(host string) bool {
	if host == "" || len(host) > 63 || host[0] == '-' || host[len(host)-1] == '-' {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// claim returns the claim of host on the TLS port with settings, whose
// connections go to accept.
func (t *desktopRelayTLS) claim(host string, settings *api.IngressACME) *DesktopRelayClaim {
	return &DesktopRelayClaim{Host: host, Port: t.port, ACME: settings, Accept: t.accept}
}

// sameIngressACME reports whether a and b, either nil, hold the same acme
// settings.
func sameIngressACME(a, b *api.IngressACME) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// serveLocked builds the server over TLS on feed, once. r.life is held.
func (t *desktopRelayTLS) serveLocked() error {
	if t.server != nil {
		return nil
	}
	srv, err := t.r.newServer(desktopRelayTransportTLS, nil, t.feed)
	if err != nil {
		return err
	}
	t.server = srv
	return nil
}

// setHost makes host the host accept takes connections of, and returns the
// connections taken over under the host before, which the caller closes.
// r.life is held.
func (t *desktopRelayTLS) setHost(host string) []*desktopRelayTLSConn {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.host = host
	conns := slices.Collect(maps.Keys(t.conns))
	clear(t.conns)
	return conns
}

// end ends the claim: it stops the order, ends the claim on the ingress
// listener, which closes its port when no rule holds it and takes the host
// out of the ACME account, and closes the connections the claim accepted
// and their allocations. It returns the error of ending the claim; without a
// claim it only stops the order. r.life is held.
func (t *desktopRelayTLS) end() error {
	t.stopOrder()
	t.acme = nil
	host := t.host
	if host == "" {
		return nil
	}
	conns := t.setHost("")
	err := t.ingress.SetDesktopRelayClaim(nil)
	t.drop(host, conns, "claim_ended")
	t.r.logger.Info("desktop relay: tls host released", "host", host, "reason", "claim_ended")
	return err
}

// drop ends every allocation over TLS, which conns made, and closes conns,
// the connections taken over under host, reason naming why. The allocations
// end before drop returns, their pinholes closed.
//
// DECISION: the allocations end first. pion ends a connection's allocation
// once it reads the connection's close, and the first end names the reason;
// ending them first logs the claim's reason and not pion's. r.life is held.
func (t *desktopRelayTLS) drop(host string, conns []*desktopRelayTLSConn, reason string) {
	r := t.r
	r.mu.Lock()
	var allocs []*desktopRelayAlloc
	for a := range r.allocs {
		if a.transport == desktopRelayTransportTLS {
			allocs = append(allocs, a)
		}
	}
	r.mu.Unlock()
	for _, a := range allocs {
		a.close(reason)
	}
	for _, c := range conns {
		_ = c.Close()
	}
	if len(conns) > 0 {
		r.logger.Debug("desktop relay: tls connections closed",
			"host", host,
			"connections", len(conns),
			"reason", reason,
		)
	}
}

// close stops the relay over TLS for good: it stops the order, ends the
// claim, closes the server's listener and every connection the claim
// accepted. The allocations over TLS are the caller's to end, and the status
// stays as it is. r.life is held.
func (t *desktopRelayTLS) close() error {
	t.stopOrder()
	host := t.host
	conns := t.setHost("")

	var errs []error
	if host != "" {
		if err := t.ingress.SetDesktopRelayClaim(nil); err != nil {
			errs = append(errs, err)
		}
	}
	if t.server != nil {
		if err := t.server.Close(); err != nil {
			errs = append(errs, err)
		}
		t.server = nil
	}
	_ = t.feed.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	return errors.Join(errs...)
}

// report sets the status's tls member: for host, what DesktopRelayTLS of the
// ingress manager reads, on the TLS port; nil without a host, and while the
// manager holds no claim, which it refused while it was not active.
func (t *desktopRelayTLS) report(host string) {
	status := t.r.status
	if status == nil {
		return
	}
	t.reportMu.Lock()
	defer t.reportMu.Unlock()
	if host == "" {
		status.SetTLS(nil)
		return
	}
	state, reason := t.ingress.DesktopRelayTLS()
	if state == "" {
		status.SetTLS(nil)
		return
	}
	status.SetTLS(&api.DesktopRelayStatusTLS{Host: host, Port: t.port, State: state, Reason: reason})
}

// reportUnclaimed sets the status's tls member for host, a host of one label
// the claim refuses: certificate_not_ready with acme_not_issued on the TLS
// port, since no certificate is ordered for it. No order runs then, so
// nothing reports for the host but apply.
func (t *desktopRelayTLS) reportUnclaimed(host string) {
	status := t.r.status
	if status == nil {
		return
	}
	t.reportMu.Lock()
	defer t.reportMu.Unlock()
	status.SetTLS(&api.DesktopRelayStatusTLS{
		Host:   host,
		Port:   t.port,
		State:  api.DesktopRelayTLSCertificateNotReady,
		Reason: IngressReasonACMENotIssued,
	})
}

// startOrder starts the order of host's certificate on a goroutine of its
// own. r.life is held.
func (t *desktopRelayTLS) startOrder(host string) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.order = &desktopRelayOrder{cancel: cancel, done: done}
	go t.runOrder(ctx, host, done)
}

// stopOrder stops the running order, if there is one, and returns once it
// returned. An attempt in flight runs on, and its result is dropped. r.life
// is held.
func (t *desktopRelayTLS) stopOrder() {
	if t.order == nil {
		return
	}
	t.order.cancel()
	<-t.order.done
	t.order = nil
}

// runOrder orders the certificate of host, the claimed host, until ctx is
// done, and closes done when it returns. It reports each change of the
// claim's state to the status (see report).
//
// It orders whenever the account may and the host is not issued, that is
// while DesktopRelayTLS reads certificate_not_ready with acme_not_issued:
// at once when the claim starts, without a client. A failed order logs one
// Error with the host and is tried again after desktopRelayOrderDelay of the
// failures in a row: 30 s, 60 s and so on, at most an hour. An order that
// succeeds resets the count and waits for the next change of the claim's
// state; when the host's certificate is lost again, such as when an account
// rebuild starts with nothing issued, the order starts over at once. While
// the account may not order, for its acme settings, its challenge port or a
// failed bind, it waits for a change. An order cut off because the account
// was replaced meanwhile is not a failure: the next one asks the new
// account.
//
// DECISION: an order that succeeds waits for the next change only when no
// change came while it ran. The issuance signals a change before Obtain
// returns, and a rebuild of the account right after it signals one more,
// which the pending signal of the issuance absorbs. Had the loop taken that
// signal before the result, waiting for the next change would wait for a
// signal that never comes, with the certificate lost; it reads the claim's
// state again instead, and orders at once while it reads acme_not_issued.
//
// DECISION: each attempt runs on a goroutine of its own and the loop does
// not wait for it once ctx is done. autocert bounds an order by five minutes
// of its own, which no caller can cancel; ending the claim retires the host's
// account, which ends the attempt's requests, and ACMEManager.Teardown waits
// for it.
//
// DECISION: the retry waits 30 s first, as the issue lays down, although
// autocert keeps the state of a failed order for a minute and answers every
// request for the host from it meanwhile. The first retry is answered from
// that state without a request to the CA, and logs its Error all the same;
// the second, 60 s later, reaches the CA again. A failed order is retried
// within 90 s that way, and the CA is asked at most once a minute.
func (t *desktopRelayTLS) runOrder(ctx context.Context, host string, done chan<- struct{}) {
	defer close(done)
	changed := t.ingress.DesktopRelayTLSChanged()
	var (
		failures int
		result   chan error       // set while an attempt runs
		retry    <-chan time.Time // set while a failed order waits
		// obtained is set from an order that succeeded until the next
		// change, which the issuance itself signals; an account that read
		// acme_not_issued meanwhile is not asked again and again.
		obtained bool
		// changes counts the change signals taken, and ordered is its count
		// when the running attempt started.
		changes, ordered uint64
	)
	for {
		if result == nil && retry == nil && !obtained && t.orderable() {
			result = make(chan error, 1)
			ordered = changes
			go func(result chan<- error) { result <- t.certs.Obtain(host) }(result)
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
			changes++
			obtained = false
			t.report(host)
		case err := <-result:
			result = nil
			if ctx.Err() != nil {
				return
			}
			switch {
			case err == nil:
				failures = 0
				obtained = changes == ordered
				t.r.logger.Info("desktop relay: certificate obtained", "host", host)
			case errors.Is(err, errACMERetired):
				t.r.logger.Debug("desktop relay: certificate order cut off, the account was replaced", "host", host)
			default:
				failures++
				wait := desktopRelayOrderDelay(failures)
				t.r.logger.Error("desktop relay: certificate order failed",
					"host", host,
					"retry_in", wait,
					"error", err,
				)
				retry = t.after(wait)
			}
		case <-retry:
			retry = nil
		}
	}
}

// orderable reports whether the account may order the claimed host's
// certificate and holds none: DesktopRelayTLS reads certificate_not_ready
// with acme_not_issued.
func (t *desktopRelayTLS) orderable() bool {
	state, reason := t.ingress.DesktopRelayTLS()
	return state == api.DesktopRelayTLSCertificateNotReady && reason == IngressReasonACMENotIssued
}

// accept is the claim's Accept: it takes over conn, a client of the claimed
// host whose handshake the ingress manager completed, and feeds it to the
// server. It closes a connection whose server name is not the claimed host,
// which the claim of a host before handed over late, and every connection
// once the claim ended or the relay closed. It schedules the check for an
// allocation desktopRelayTLSIdle after the handshake. It runs on the
// connection's own goroutine and returns once the server took the
// connection.
func (t *desktopRelayTLS) accept(conn net.Conn) {
	var serverName string
	if tc, ok := conn.(*tls.Conn); ok {
		serverName = tc.ConnectionState().ServerName
	}
	remote := addrString(conn.RemoteAddr())
	t.mu.Lock()
	host := t.host
	if host == "" || !strings.EqualFold(serverName, host) {
		t.mu.Unlock()
		_ = conn.Close()
		t.r.logger.Debug("desktop relay: tls connection refused, its host is not claimed",
			"server_name", serverName,
			"host", host,
			"remote", remote,
		)
		return
	}
	c := &desktopRelayTLSConn{
		Conn:   conn,
		t:      t,
		client: desktopRelayClientKey{transport: desktopRelayTransportTLS, addr: remote},
	}
	c.stopIdle = t.afterFunc(t.idle, func() { t.closeIfIdle(c, host) })
	t.conns[c] = struct{}{}
	t.mu.Unlock()
	t.feed.push(c)
}

// closeIfIdle closes c, a connection taken over under host, unless it holds
// an allocation, as the client index over TLS records it. It runs
// desktopRelayTLSIdle after the connection's handshake, and again as long
// after each end of its allocation (see rearm).
//
// DECISION: the check runs after the handshake and after each end of the
// connection's allocation, and not in between. pion ends an allocation when
// its lifetime passes without a Refresh, or at a Refresh of 0, and leaves
// the client's connection open with a read goroutine of its own: checked
// after the handshake alone, a client could hold any number of connections
// past the quota, which an ended allocation no longer counts against. A
// connection holds a socket of the bridge without an allocation for
// desktopRelayTLSIdle at most at a time: after its handshake, and after
// each allocation it made.
func (t *desktopRelayTLS) closeIfIdle(c *desktopRelayTLSConn, host string) {
	r := t.r
	r.mu.Lock()
	allocated := len(r.byClient[c.client]) > 0
	r.mu.Unlock()
	if allocated {
		return
	}
	if closed, _ := c.close(); closed {
		r.logger.Debug("desktop relay: tls connection closed without an allocation",
			"host", host,
			"remote", c.client.addr,
			"after", t.idle,
		)
	}
}

// rearm schedules the check for an allocation again for the connections of
// client, whose last allocation over TLS ended: each is closed
// desktopRelayTLSIdle later unless it allocated again. It cancels the check
// scheduled before. A connection that is closed or taken over under another
// host is not found.
func (t *desktopRelayTLS) rearm(client desktopRelayClientKey) {
	t.mu.Lock()
	defer t.mu.Unlock()
	host := t.host
	for c := range t.conns {
		if c.client != client {
			continue
		}
		if c.stopIdle != nil {
			c.stopIdle()
		}
		c.stopIdle = t.afterFunc(t.idle, func() { t.closeIfIdle(c, host) })
	}
}

// forget drops c from the connections taken over and cancels its check.
func (t *desktopRelayTLS) forget(c *desktopRelayTLSConn) {
	t.mu.Lock()
	delete(t.conns, c)
	stop := c.stopIdle
	t.mu.Unlock()
	if stop != nil {
		stop()
	}
}

// desktopRelayTLSConn is a connection the relay over TLS took over, as the
// server reads it. Close closes it once and forgets it, whoever calls it:
// pion when the client left, the check for an allocation, or the end of the
// claim.
type desktopRelayTLSConn struct {
	net.Conn
	t *desktopRelayTLS
	// client is the key of the connection's allocations in the client index
	// over TLS: pion names an allocation's client by the connection's remote
	// address.
	client desktopRelayClientKey
	// stopIdle cancels the check for an allocation; set under t.mu.
	stopIdle func() bool
	once     sync.Once
}

// Close closes the connection and returns net.ErrClosed when it was closed
// before.
func (c *desktopRelayTLSConn) Close() error {
	closed, err := c.close()
	if !closed {
		return net.ErrClosed
	}
	return err
}

// close closes the connection once, and reports whether this call closed it.
func (c *desktopRelayTLSConn) close() (closed bool, err error) {
	c.once.Do(func() {
		closed = true
		err = c.Conn.Close()
		c.t.forget(c)
	})
	return closed, err
}
