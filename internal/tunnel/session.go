package tunnel

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/ifbind"
)

// Session represents an active tunnel session with a local TCP listener
// that forwards connections to a target host through the mesh.
type Session struct {
	SessionID  string
	TargetHost string
	TargetPort int
	MeshIP     string
	// MeshInterface is the interface the listener is bound to, set before
	// Start. Empty binds the address alone.
	MeshInterface string

	listener  net.Listener
	cancel    context.CancelFunc
	startTime time.Time
	expiresAt time.Time

	mu     sync.Mutex
	conn   net.Conn // active connection (at most one)
	closed bool
	// copyDone is closed once the forwarding goroutines for the active
	// connection have returned and added their byte counts. It is nil while no
	// connection is being forwarded.
	copyDone chan struct{}

	bytesIn  atomic.Int64 // bytes forwarded client -> target (operator -> target)
	bytesOut atomic.Int64 // bytes forwarded target -> client (target -> operator)

	// idleTimeout is the idle window for this session, set by the manager before
	// Start. Zero means the session has no idle window.
	idleTimeout time.Duration
	// onIdle is invoked once by the idle monitor when the window elapses without
	// byte flow, set by the manager before Start alongside idleTimeout.
	onIdle func()
	// report posts the session's session_active rows while its tunnel forwards
	// bytes, set by the manager before Start. It is nil unless a reporter is
	// wired.
	report *activityReport
	// activityClock holds the last observed activity: the listener bind, then
	// every forwarded chunk while an idle window or an activity report is armed.
	activityClock

	logger *slog.Logger
}

// processStart is the epoch every activity stamp is measured against. It carries
// a monotonic reading, so time.Since against it is immune to wall-clock steps —
// an NTP correction or a VM snapshot resume must not stretch or collapse an idle
// window, which is the access-control boundary that caps how long an unattended
// forward to an internal host stays open.
var processStart = time.Now()

// activityClock is a session's last activity, stamped as a duration since
// processStart so that its idle window follows the monotonic clock.
type activityClock struct {
	lastActive atomic.Int64
}

// stamp records activity now.
func (c *activityClock) stamp() {
	c.lastActive.Store(int64(time.Since(processStart)))
}

// idleFor returns how long ago the last stamp was.
func (c *activityClock) idleFor() time.Duration {
	return time.Since(processStart) - time.Duration(c.lastActive.Load())
}

// activityReader wraps a forwarding source so that every chunk it yields stamps
// the session's last-activity timestamp and, with an activity report armed,
// marks the bytes for its next row. Only used while an idle window or an
// activity report is armed; see the fast-path note in forward.
type activityReader struct {
	src     io.Reader
	session *Session
}

func (r *activityReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	if n > 0 {
		r.session.stamp()
		if r.session.report != nil {
			r.session.report.observe()
		}
	}
	return n, err
}

// drainTimeout bounds how long Close waits for the forwarding goroutines to
// finish after the connections are torn down. They return as soon as the closed
// sockets surface an error, so this only guards against a wedged conn.
const drainTimeout = 2 * time.Second

// NewSession creates a Session with the given parameters.
func NewSession(sessionID, targetHost string, targetPort int, meshIP string, expiresAt time.Time, logger *slog.Logger) *Session {
	return &Session{
		SessionID:  sessionID,
		TargetHost: targetHost,
		TargetPort: targetPort,
		MeshIP:     meshIP,
		expiresAt:  expiresAt,
		startTime:  time.Now(),
		logger:     logger.With("session_id", sessionID),
	}
}

// Start opens a TCP listener bound to the mesh IP and, when MeshInterface is
// set, to that interface, and begins accepting connections. Everything the
// session runs hangs off the child context Start derives here, which Close
// cancels: the accept loop, the idle monitor when an idle window is armed, and
// the activity report when a reporter is wired. Nothing outlives the session.
//
// DECISION: the listener is bound to the mesh interface as well as to the mesh
// IP (author, 2026-11-23, #245). Linux delivers a segment for the mesh IP on
// whichever interface it arrives, so a host on a LAN that routes the mesh IP
// through the node reached the unauthenticated forward. With SO_BINDTODEVICE
// the kernel refuses that host with a reset, and a client on the node that
// dials the mesh IP from its default source still connects. A client on the
// node that sends from 127.0.0.1 or another local address no longer connects,
// because the answer leaves through the mesh interface. On macOS IP_BOUND_IF
// confines what the listener sends to the mesh utun: a client on another
// network gets no answer, and one that forges a mesh source completes a
// handshake only if it can read the SYN-ACK the node sends into the mesh.
// Windows receives on the strong host model and binds nothing.
func (s *Session) Start(ctx context.Context) (string, error) {
	ctx, s.cancel = context.WithCancel(ctx)

	addr := net.JoinHostPort(s.MeshIP, "0")
	lc := net.ListenConfig{Control: ifbind.Control(s.MeshInterface)}
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		s.cancel()
		return "", fmt.Errorf("tunnel: listen on %s: %w", addr, err)
	}
	s.listener = ln
	// The bind is the session's first activity, so a listener no connection ever
	// reaches still has a well-defined activity epoch to age against.
	s.stamp()

	s.logger.Info("session started",
		"listen_addr", ln.Addr().String(),
		"target", net.JoinHostPort(s.TargetHost, strconv.Itoa(s.TargetPort)),
	)

	go s.acceptLoop(ctx)

	// The monitor runs on Start's own child context, the one Close cancels, so
	// it cannot outlive the session it watches.
	if s.idleTimeout > 0 {
		go s.idleMonitor(ctx)
	}

	// The activity report runs on the same child context, so it cannot outlive
	// the session either.
	if s.report != nil {
		go s.report.run(ctx, s.logger)
	}

	return ln.Addr().String(), nil
}

// idleMonitor calls onIdle once the idle window has passed without byte flow.
// Byte flow re-arms the window: every forwarded chunk stamps the session's last
// activity. The listener bind counts as the first activity, so a listener no
// connection ever reaches idles out one window after Start.
func (s *Session) idleMonitor(ctx context.Context) {
	runIdleMonitor(ctx, s.idleTimeout, s.IdleFor, s.onIdle)
}

// runIdleMonitor calls onIdle once timeout has passed without activity, as
// idleFor measures it, and returns; it also returns when ctx is done. Each
// firing re-reads idleFor and either gives up the session or waits out the
// remaining window, so activity re-arms the window without the monitor being
// told about it.
func runIdleMonitor(ctx context.Context, timeout time.Duration, idleFor func() time.Duration, onIdle func()) {
	timer := time.NewTimer(timeout - idleFor())
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			remaining := timeout - idleFor()
			if remaining <= 0 {
				onIdle()
				return
			}
			timer.Reset(remaining)
		}
	}
}

func (s *Session) acceptLoop(ctx context.Context) {
	go func() {
		<-ctx.Done()
		s.listener.Close()
	}()

	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return // Listener was closed.
		}

		if !s.tryAccept(conn) {
			continue
		}

		s.forward(ctx, conn)
	}
}

// tryAccept checks whether a new connection can be accepted (only one active
// connection at a time). Returns true if accepted, false if rejected (conn is
// closed on rejection).
func (s *Session) tryAccept(conn net.Conn) bool {
	s.mu.Lock()
	busy := s.conn != nil
	s.mu.Unlock()

	if busy {
		conn.Close()
		s.logger.Debug("rejected connection: session already has active connection")
		return false
	}
	return true
}

func (s *Session) forward(ctx context.Context, clientConn net.Conn) {
	targetAddr := net.JoinHostPort(s.TargetHost, strconv.Itoa(s.TargetPort))
	var d net.Dialer
	targetConn, err := d.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		clientConn.Close()
		s.logger.Error("failed to dial target", "target", targetAddr, "error", err)
		return
	}

	// copyDone lets Close wait for the final counter updates before a caller
	// reads Counters().
	done := make(chan struct{})
	s.mu.Lock()
	s.conn = clientConn
	s.copyDone = done
	s.mu.Unlock()

	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			clientConn.Close()
			targetConn.Close()
			s.mu.Lock()
			s.conn = nil
			s.mu.Unlock()
		})
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// io.Copy already returns the forwarded byte count, so the counters are
	// settled from its result rather than from a wrapper around the destination.
	// A wrapper would hide the *net.TCPConn destination from TCPConn.WriteTo and
	// cost the connection its splice(2) fast path, adding a userspace copy and a
	// syscall pair per 32 KiB chunk in both directions. Sessions with an idle
	// window are the exception: there the sources are wrapped so every chunk
	// stamps activity, deliberately trading the fast path for the byte-flow
	// observation the idle window needs. A session with an activity report is
	// the second exception, because the report needs the same observation: it
	// learns from it that bytes crossed and a session_active row is due.
	clientSrc, targetSrc := io.Reader(clientConn), io.Reader(targetConn)
	if s.idleTimeout > 0 || s.report != nil {
		clientSrc = &activityReader{src: clientConn, session: s}
		targetSrc = &activityReader{src: targetConn, session: s}
	}

	go func() {
		defer wg.Done()
		n, _ := io.Copy(targetConn, clientSrc)
		s.bytesIn.Add(n)
		cleanup()
	}()

	go func() {
		defer wg.Done()
		n, _ := io.Copy(clientConn, targetSrc)
		s.bytesOut.Add(n)
		cleanup()
	}()

	wg.Wait()

	s.mu.Lock()
	s.copyDone = nil
	s.mu.Unlock()
	close(done)
}

// Close shuts down the session idempotently.
func (s *Session) Close() error {
	conn, done, alreadyClosed := s.markClosed()
	if alreadyClosed {
		return nil
	}

	if s.cancel != nil {
		s.cancel()
	}
	if s.listener != nil {
		s.listener.Close()
	}
	if conn != nil {
		conn.Close()
	}

	// Wait for the forwarding goroutines to add their final byte counts, so a
	// Counters() read after Close reflects everything that was forwarded.
	if done != nil {
		select {
		case <-done:
		case <-time.After(drainTimeout):
			s.logger.Warn("timed out waiting for forwarding to drain; byte counters may be short")
		}
	}

	s.logger.Info("session closed", "duration", time.Since(s.startTime).String())
	return nil
}

// markClosed atomically marks the session as closed and returns the active
// connection and its forwarding-done channel (both nil when nothing is being
// forwarded) along with whether the session was already closed.
func (s *Session) markClosed() (activeConn net.Conn, copyDone chan struct{}, alreadyClosed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, nil, true
	}
	s.closed = true
	return s.conn, s.copyDone, false
}

// Counters returns the bytes forwarded in each direction: in is client -> target
// (operator to target), out is target -> client (target to operator).
func (s *Session) Counters() (in, out int64) {
	return s.bytesIn.Load(), s.bytesOut.Load()
}

// IdleFor returns how long the session has gone without observed byte flow. The
// listener bind counts as the first activity, so a started session never reports
// the whole time since the process began.
func (s *Session) IdleFor() time.Duration {
	return s.idleFor()
}

// ListenAddr returns the listener address or empty string if not started.
func (s *Session) ListenAddr() string {
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

var _ managedSession = (*Session)(nil)

func (s *Session) setIdle(timeout time.Duration, onIdle func()) {
	s.idleTimeout = timeout
	s.onIdle = onIdle
}

// setActivityReporter arms the session's activity report before Start: its
// tunnel then posts session_active rows through reporter, at most one per
// interval.
func (s *Session) setActivityReporter(reporter ActivityReporter, interval time.Duration) {
	s.report = newActivityReport(reporter, s.SessionID, api.SessionKindTCP, interval)
}

func (s *Session) expiry() time.Time { return s.expiresAt }

func (s *Session) started() time.Time { return s.startTime }

func (s *Session) closedInfo() ClosedSessionInfo {
	bytesIn, bytesOut := s.Counters()
	return ClosedSessionInfo{
		Kind:       api.SessionKindTCP,
		TargetHost: s.TargetHost,
		TargetPort: s.TargetPort,
		BytesIn:    bytesIn,
		BytesOut:   bytesOut,
	}
}
