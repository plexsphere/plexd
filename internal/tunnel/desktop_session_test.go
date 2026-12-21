//go:build linux && (amd64 || arm64)

package tunnel

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/ifbind"
)

const desktopTestID = "sess-desktop"

// desktopEntry builds a desktop-kind entry of the pull's sessions block.
func desktopEntry(sessionID string, expiresAt time.Time) api.NodeStateSession {
	return api.NodeStateSession{
		SessionID: sessionID,
		JTI:       sessionID,
		Kind:      api.SessionKindDesktop,
		Target:    api.SessionTarget{Desktop: &api.SessionTargetDesktop{Mode: api.DesktopModeCurrentScreen}},
		ExpiresAt: expiresAt,
	}
}

// journal records in order what the parts around a desktop session saw: the
// rows posted, the screens opened and closed, and what each stream was told.
type journal struct {
	mu    sync.Mutex
	lines []string
}

func (j *journal) add(format string, args ...any) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.lines = append(j.lines, fmt.Sprintf(format, args...))
}

// with returns the recorded lines that start with prefix.
func (j *journal) with(prefix string) []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	var lines []string
	for _, l := range j.lines {
		if strings.HasPrefix(l, prefix) {
			lines = append(lines, l)
		}
	}
	return lines
}

// desktopRows records every row of the sessions, whichever way it goes, as
// "row <phase> ...". answer, when set, is the result of a desktop row's post,
// and answerStarted the result of a session_started row's.
type desktopRows struct {
	journal       *journal
	answer        func(ctx context.Context, row api.DesktopActivity) error
	answerStarted func(ctx context.Context) error
}

func (r *desktopRows) ReportDesktopActivity(ctx context.Context, sessionID string, row api.DesktopActivity) error {
	line := "row " + row.Phase
	switch {
	case row.Phase == api.DesktopPhaseStreamStarted:
		line += " " + row.Path
	case row.DeclineReason != "":
		line += " " + row.DeclineReason
		if row.DeclineDetail != "" {
			line += ": " + row.DeclineDetail
		}
	}
	if row.RelayNodeID != "" {
		line += " via " + row.RelayNodeID
	}
	if sessionID != desktopTestID {
		line += " of " + sessionID
	}
	r.journal.add("%s", line)
	if r.answer != nil {
		return r.answer(ctx, row)
	}
	return nil
}

func (r *desktopRows) ReportSessionStarted(ctx context.Context, entry api.NodeStateSession, endpoint string) error {
	r.journal.add("row session_started %s%s", entry.Kind, endpoint)
	if r.answerStarted != nil {
		return r.answerStarted(ctx)
	}
	return nil
}

func (r *desktopRows) ReportSessionActive(_ context.Context, _, kind string) error {
	r.journal.add("row session_active %s", kind)
	return nil
}

// fakeScreen is an Opener whose sources do nothing. open, when set, runs first
// and decides what Open returns.
type fakeScreen struct {
	journal *journal
	open    func(ctx context.Context, onAwaiting func()) error

	mu    sync.Mutex
	calls int
	// opening counts the Opens running, and most the highest it was.
	opening, most int
	// requests are what each Open was asked, in order.
	requests []desktop.OpenRequest
	sources  []*fakeSource
}

func (f *fakeScreen) Open(ctx context.Context, req desktop.OpenRequest, onAwaiting func()) (desktop.Source, error) {
	f.mu.Lock()
	f.calls++
	f.opening++
	f.most = max(f.most, f.opening)
	f.requests = append(f.requests, req)
	open := f.open
	f.mu.Unlock()

	var err error
	if open != nil {
		err = open(ctx, onAwaiting)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	f.opening--
	if err != nil {
		return nil, err
	}
	src := &fakeSource{events: make(chan desktop.Event), closed: make(chan struct{})}
	f.sources = append(f.sources, src)
	return src, nil
}

// requireClosed fails the test for every source still open but the last keep.
func (f *fakeScreen) requireClosed(t *testing.T, keep int) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, src := range f.sources {
		open := i >= len(f.sources)-keep
		select {
		case <-src.closed:
			if open {
				t.Errorf("source %d is closed while its stream runs", i+1)
			}
		default:
			if !open {
				t.Errorf("source %d was never closed", i+1)
			}
		}
	}
}

type fakeSource struct {
	events chan desktop.Event
	once   sync.Once
	closed chan struct{}
}

func (s *fakeSource) Events() <-chan desktop.Event { return s.events }
func (s *fakeSource) Start()                       {}
func (s *fakeSource) RequestKeyFrame()             {}
func (s *fakeSource) SetBitrate(int)               {}
func (s *fakeSource) Input(desktop.InputMessage)   {}
func (s *fakeSource) SetClipboard(string)          {}
func (s *fakeSource) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

// fakePeer stands in for desktop.Connect. connect, when set, runs first and
// decides what Connect returns. endTakes is how long the End of a stream takes.
// path and relayNodeID are the path its streams run over, the direct one when
// path is empty.
type fakePeer struct {
	journal           *journal
	connect           func(ctx context.Context, n *desktop.Negotiation) error
	endTakes          time.Duration
	path, relayNodeID string

	mu      sync.Mutex
	configs []desktop.StreamConfig
	streams []*fakeStream
}

func (p *fakePeer) Connect(ctx context.Context, n *desktop.Negotiation, src desktop.Source, cfg desktop.StreamConfig) (desktop.Stream, error) {
	p.mu.Lock()
	p.configs = append(p.configs, cfg)
	connect := p.connect
	p.mu.Unlock()
	if connect != nil {
		if err := connect(ctx, n); err != nil {
			return nil, err
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	st := &fakeStream{
		journal:     p.journal,
		name:        fmt.Sprintf("stream %d", len(p.streams)+1),
		n:           n,
		src:         src,
		cfg:         cfg,
		takes:       p.endTakes,
		path:        p.path,
		relayNodeID: p.relayNodeID,
		done:        make(chan struct{}),
		closed:      make(chan struct{}),
	}
	p.streams = append(p.streams, st)
	return st, nil
}

// stream returns the i-th stream that connected, counted from 1.
func (p *fakePeer) stream(t *testing.T, i int) *fakeStream {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.streams) < i {
		t.Fatalf("%d streams connected, want %d", len(p.streams), i)
	}
	return p.streams[i-1]
}

// fakeStream is a connected stream that reads its source's events once started,
// as the real one does.
type fakeStream struct {
	journal           *journal
	name              string
	n                 *desktop.Negotiation
	src               desktop.Source
	cfg               desktop.StreamConfig
	takes             time.Duration
	path, relayNodeID string

	mu     sync.Mutex
	ended  bool
	detail string
	done   chan struct{}

	closing atomic.Bool
	closed  chan struct{}
}

func (s *fakeStream) Start() {
	s.journal.add("%s started", s.name)
	s.src.Start()
	go func() {
		for {
			select {
			case <-s.src.Events():
			case <-s.done:
				return
			}
		}
	}()
}

// finish ends the stream with detail, once.
func (s *fakeStream) finish(detail string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return false
	}
	s.ended = true
	s.detail = detail
	close(s.done)
	return true
}

func (s *fakeStream) End(reason string) {
	if s.finish("plexd ended it: " + reason) {
		s.journal.add("%s told %s", s.name, reason)
	}
	// Not a sync.Once: a second caller would wait for a mutex, which holds the
	// clock of a synctest bubble.
	if s.closing.CompareAndSwap(false, true) {
		time.Sleep(s.takes)
		s.src.Close()
		s.n.Close()
		close(s.closed)
	}
	<-s.closed
}

func (s *fakeStream) Done() <-chan struct{} { return s.done }

// Path reports the path its peer set, the direct one unless a test set another.
func (s *fakeStream) Path() (string, string) {
	if s.path == "" {
		return api.DesktopPathDirect, ""
	}
	return s.path, s.relayNodeID
}

func (s *fakeStream) Detail() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.detail
}

// desktopHarness is a manager and a dispatcher wired for desktop sessions, with
// everything around them faked. Build it inside a synctest bubble.
type desktopHarness struct {
	mgr     *SessionManager
	d       *Dispatcher
	journal *journal
	rows    *desktopRows
	screen  *fakeScreen
	peer    *fakePeer
	stun    []string
	logs    *syncBuffer
	priv    ed25519.PrivateKey
}

func newDesktopHarness(t *testing.T, cfg Config) *desktopHarness {
	t.Helper()
	j := &journal{}
	pub, priv := newSigningKey(t)
	h := &desktopHarness{
		journal: j,
		rows:    &desktopRows{journal: j},
		screen:  &fakeScreen{journal: j},
		peer:    &fakePeer{journal: j},
		logs:    &syncBuffer{},
		priv:    priv,
	}
	logger := slog.New(slog.NewTextHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h.mgr = NewSessionManager(cfg, "127.0.0.1", "plexd0", logger)
	h.mgr.SetActivityReporter(h.rows)
	h.mgr.SetOnClosed(func(_, reason string, info *ClosedSessionInfo) {
		j.add("row session_ended %s %s", info.Kind, TerminatedByFromReason(reason))
	})
	h.mgr.SetDesktopSessionDeps(DesktopSessionDeps{
		Keys:        staticKeys{pub},
		Opener:      h.screen,
		Connect:     h.peer.Connect,
		STUNServers: func() []string { return h.stun },
		Reporter:    h.rows,
	})
	h.d = NewDispatcher(h.mgr, h.rows, logger)
	t.Cleanup(h.mgr.Shutdown)
	return h
}

// startDesktopHarness provisions one live desktop session, desktopTestID.
func startDesktopHarness(t *testing.T, setup func(*api.NodeStateSession)) *desktopHarness {
	t.Helper()
	h := newDesktopHarness(t, Config{})
	entry := desktopEntry(desktopTestID, time.Now().Add(20*time.Minute))
	if setup != nil {
		setup(&entry)
	}
	h.d.Handle(context.Background(), sessionsSnapshot(entry))
	if h.mgr.ActiveCount() != 1 {
		t.Fatalf("ActiveCount() = %d, want 1\n%s", h.mgr.ActiveCount(), h.logs)
	}
	return h
}

// session returns the live session.
func (h *desktopHarness) session(t *testing.T) *desktopSession {
	t.Helper()
	h.mgr.mu.Lock()
	defer h.mgr.mu.Unlock()
	s, ok := h.mgr.sessions[desktopTestID].(*desktopSession)
	if !ok {
		t.Fatalf("no live desktop session")
	}
	return s
}

// token mints a valid token for the session, with target's members in place of
// the usual ones where it is non-nil.
func (h *desktopHarness) token(t *testing.T, target map[string]any) string {
	t.Helper()
	claims := validDesktopClaims(desktopTestID, time.Now())
	if target != nil {
		claims["target"] = target
	}
	return mintSessionToken(t, h.priv, sessionTokenHeaderFields(), claims)
}

// desktopViewer is the viewer's end of one attach.
type desktopViewer struct {
	conn  net.Conn
	lines chan string // what the node sent, closed with the connection
}

func newDesktopViewer(t *testing.T, conn net.Conn) *desktopViewer {
	t.Helper()
	v := &desktopViewer{conn: conn, lines: make(chan string, 16)}
	go func() {
		defer close(v.lines)
		r := bufio.NewReader(conn)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			v.lines <- strings.TrimSuffix(line, "\n")
		}
	}()
	t.Cleanup(func() { conn.Close() })
	return v
}

// attach connects a viewer to the session the way a session_connect event does,
// with a pipe in place of the WebSocket.
func (h *desktopHarness) attach(t *testing.T, connectionID string) *desktopViewer {
	t.Helper()
	node, viewer := net.Pipe()
	err := h.mgr.ConnectSession(desktopTestID, connectionID, func(context.Context) (net.Conn, error) { return node, nil })
	if err != nil {
		t.Fatalf("ConnectSession(%s): %v", connectionID, err)
	}
	return newDesktopViewer(t, viewer)
}

// stream attaches a viewer whose stream comes up.
func (h *desktopHarness) stream(t *testing.T, connectionID string) *desktopViewer {
	t.Helper()
	v := h.attach(t, connectionID)
	v.hello(t, desktop.ProtocolVersion, h.token(t, nil))
	synctest.Wait()
	return v
}

func (v *desktopViewer) send(t *testing.T, text string) {
	t.Helper()
	if _, err := io.WriteString(v.conn, text); err != nil {
		t.Errorf("the node did not take the viewer's message: %v", err)
	}
}

func (v *desktopViewer) hello(t *testing.T, protocol int, token string) {
	t.Helper()
	line, err := json.Marshal(map[string]any{"type": "hello", "protocol": protocol, "token": token})
	if err != nil {
		t.Fatal(err)
	}
	v.send(t, string(line)+"\n")
}

// requireRead fails the test unless the node sent want next.
func (v *desktopViewer) requireRead(t *testing.T, want string) {
	t.Helper()
	select {
	case got, ok := <-v.lines:
		if !ok {
			t.Errorf("the node closed the connection, want %s", want)
		} else if got != want {
			t.Errorf("the viewer read %s, want %s", got, want)
		}
	case <-time.After(3 * time.Minute):
		t.Errorf("the node sent nothing, want %s", want)
	}
}

// requireClosed fails the test unless the node closes the connection without
// another message.
func (v *desktopViewer) requireClosed(t *testing.T) {
	t.Helper()
	select {
	case got, ok := <-v.lines:
		if ok {
			t.Errorf("the viewer read %s, want the connection closed", got)
		}
	case <-time.After(3 * time.Minute):
		t.Error("the node left the connection open")
	}
}

// requireQuiet fails the test when the node sent a message or closed.
func (v *desktopViewer) requireQuiet(t *testing.T) {
	t.Helper()
	synctest.Wait()
	select {
	case got, ok := <-v.lines:
		t.Errorf("the viewer read %q (open %v), want nothing", got, ok)
	default:
	}
}

func declinedMessage(reason, detail string) string {
	if detail == "" {
		return fmt.Sprintf(`{"type":"declined","reason":%q}`, reason)
	}
	return fmt.Sprintf(`{"type":"declined","reason":%q,"detail":%q}`, reason, detail)
}

// requireRows fails the test unless the rows since the session_started one are
// want.
func (h *desktopHarness) requireRows(t *testing.T, want ...string) {
	t.Helper()
	synctest.Wait()
	if got := h.journal.rows(); !slices.Equal(got, want) {
		t.Errorf("rows = %q, want %q", got, want)
	}
}

// rows returns the rows recorded so far, without their prefix and without the
// session_started row in front.
func (j *journal) rows() []string {
	rows := j.with("row ")
	for i := range rows {
		rows[i] = strings.TrimPrefix(rows[i], "row ")
	}
	if len(rows) > 0 && rows[0] == "session_started desktop" {
		rows = rows[1:]
	}
	return rows
}

// logged counts the log lines that carry msg.
func (h *desktopHarness) logged(msg string) int {
	return strings.Count(h.logs.String(), fmt.Sprintf("msg=%q", msg))
}

func TestDesktopSession_Declines(t *testing.T) {
	expired := func(c map[string]any, now time.Time) { c["exp"] = now.Add(-time.Second).Unix() }
	tokenFor := func(change func(c map[string]any, now time.Time)) func(*testing.T, *desktopHarness) string {
		return func(t *testing.T, h *desktopHarness) string {
			now := time.Now()
			claims := validDesktopClaims(desktopTestID, now)
			change(claims, now)
			return mintSessionToken(t, h.priv, sessionTokenHeaderFields(), claims)
		}
	}
	valid := func(t *testing.T, h *desktopHarness) string { return h.token(t, nil) }
	dirty := "a\x00b\nc\u0085" + strings.Repeat("é", 300)

	for _, tt := range []struct {
		name     string
		protocol int
		token    func(*testing.T, *desktopHarness) string
		open     func(context.Context, func()) error
		reason   string
		detail   string
		// opens says that the screen was asked, and after how long it answered.
		opens bool
		after time.Duration
		// logs is what the log line carries beside the reason.
		logs string
	}{
		{name: "protocol 2", protocol: 2, token: valid,
			reason: api.DesktopDeclineProtocolUnsupported, detail: "this node speaks protocol 1"},
		{name: "protocol 2 with a token that does not verify", protocol: 2,
			token:  func(*testing.T, *desktopHarness) string { return "not-a-token" },
			reason: api.DesktopDeclineProtocolUnsupported, detail: "this node speaks protocol 1"},
		{name: "no token", protocol: 1, token: func(*testing.T, *desktopHarness) string { return "" },
			reason: api.DesktopDeclineTokenRefused, detail: "malformed", logs: ErrSessionTokenMalformed.Error()},
		{name: "a token of another session", protocol: 1,
			token:  tokenFor(func(c map[string]any, _ time.Time) { c["jti"] = "sess-other" }),
			reason: api.DesktopDeclineTokenRefused, detail: "issued for another session", logs: ErrSessionTokenSession.Error()},
		{name: "an ssh token", protocol: 1,
			token: func(t *testing.T, h *desktopHarness) string {
				return sessionToken(t, h.priv, desktopTestID, "ops", nil)
			},
			reason: api.DesktopDeclineTokenRefused, detail: "issued for another kind of session", logs: ErrSessionTokenKind.Error()},
		{name: "an expired token", protocol: 1, token: tokenFor(expired),
			reason: api.DesktopDeclineTokenRefused, detail: "expired", logs: ErrSessionTokenExpired.Error()},
		{name: "a token signed by another key", protocol: 1,
			token: func(t *testing.T, h *desktopHarness) string {
				_, other := newSigningKey(t)
				return mintSessionToken(t, other, sessionTokenHeaderFields(), validDesktopClaims(desktopTestID, time.Now()))
			},
			reason: api.DesktopDeclineTokenRefused, detail: "signature does not verify against a trusted key",
			logs: ErrSessionTokenSignature.Error()},
		{name: "a refused token for a new desktop", protocol: 1,
			token: tokenFor(func(c map[string]any, now time.Time) {
				c["target"] = map[string]any{"kind": "desktop", "mode": "new_desktop", "user": "alice"}
				expired(c, now)
			}),
			reason: api.DesktopDeclineTokenRefused, detail: "expired"},
		{name: "a new desktop without a user", protocol: 1,
			token: func(t *testing.T, h *desktopHarness) string {
				return h.token(t, map[string]any{"kind": "desktop", "mode": "new_desktop"})
			},
			reason: api.DesktopDeclineUserUnknown, detail: "the session token names no user"},
		{name: "a mode plexd does not know", protocol: 1,
			token: func(t *testing.T, h *desktopHarness) string {
				return h.token(t, map[string]any{"kind": "desktop", "mode": "other"})
			},
			reason: api.DesktopDeclineNewDesktopUnavailable, detail: `this node does not serve the mode "other"`},
		{name: "no screen", protocol: 1, token: valid, opens: true,
			open: func(context.Context, func()) error {
				return fmt.Errorf("open: %w", &desktop.DeclineError{Reason: api.DesktopDeclineScreenUnavailable, Detail: "no session is active on seat0"})
			},
			reason: api.DesktopDeclineScreenUnavailable, detail: "no session is active on seat0"},
		{name: "a detail the contract does not take", protocol: 1, token: valid, opens: true,
			open: func(context.Context, func()) error {
				return &desktop.DeclineError{Reason: api.DesktopDeclineTokenRefused, Detail: dirty}
			},
			reason: api.DesktopDeclineTokenRefused, detail: "abc" + strings.Repeat("é", 253)},
		{name: "a failure without a reason", protocol: 1, token: valid, opens: true,
			open:   func(context.Context, func()) error { return errors.New("dial /run/helper.sock: refused") },
			reason: api.DesktopDeclineScreenUnavailable, detail: "the session helper could not open the screen",
			logs: "dial /run/helper.sock: refused"},
		{name: "a screen that never opens", protocol: 1, token: valid, opens: true, after: 75 * time.Second,
			open:   func(ctx context.Context, _ func()) error { <-ctx.Done(); return ctx.Err() },
			reason: api.DesktopDeclineScreenUnavailable, detail: "the session helper could not open the screen",
			logs: "the screen did not open within 1m15s"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := startDesktopHarness(t, nil)
				h.screen.open = tt.open
				token := tt.token(t, h)
				start := time.Now()
				v := h.attach(t, "conn-1")
				v.hello(t, tt.protocol, token)

				v.requireRead(t, declinedMessage(tt.reason, tt.detail))
				if got := time.Since(start); got != tt.after {
					t.Errorf("declined after %v, want %v", got, tt.after)
				}
				v.requireClosed(t)
				h.requireRows(t, "session_declined "+tt.reason+": "+tt.detail)

				if want := map[bool]int{true: 1}[tt.opens]; h.screen.calls != want {
					t.Errorf("the screen was asked %d times, want %d", h.screen.calls, want)
				}
				if h.mgr.ActiveCount() != 1 {
					t.Error("the decline ended the session")
				}
				logs := h.logs.String()
				if h.logged("desktop attach declined") != 1 || !strings.Contains(logs, "reason="+tt.reason) || !strings.Contains(logs, tt.logs) {
					t.Errorf("the log does not tell the decline %q once:\n%s", tt.logs, logs)
				}
				if token != "" && strings.Contains(logs, token) {
					t.Error("the log holds the token")
				}

				// The session serves the next attach.
				h.screen.open = nil
				h.stream(t, "conn-2")
				h.requireRows(t, "session_declined "+tt.reason+": "+tt.detail, "stream_started direct")
			})
		})
	}
}

// A viewer that does not speak the contract's hello gets no answer and no row.
func TestDesktopSession_HelloErrorsPostNoRow(t *testing.T) {
	for _, tt := range []struct {
		name  string
		sends string
		after time.Duration
	}{
		{"a line over the limit", `{"type":"hello","pad":"` + strings.Repeat("x", desktop.MaxLineBytes), 0},
		{"invalid JSON", "{\n", 0},
		{"another first message", `{"type":"answer","sdp":""}` + "\n", 0},
		{"silence", "", 10 * time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := startDesktopHarness(t, nil)
				start := time.Now()
				v := h.attach(t, "conn-1")
				go func() { _, _ = io.WriteString(v.conn, tt.sends) }()
				v.requireClosed(t)
				if got := time.Since(start); got != tt.after {
					t.Errorf("closed after %v, want %v", got, tt.after)
				}
				h.requireRows(t)
				if h.logged("desktop attach ended without a stream") != 1 || !strings.Contains(h.logs.String(), "step=hello") {
					t.Errorf("the log does not name the step once:\n%s", h.logs)
				}
				if h.screen.calls != 0 {
					t.Error("the screen was asked")
				}
			})
		})
	}
}

// asking returns an open that shows a question and takes its answer from
// answers. A withdrawn question takes leaves to go. It tells onAwaiting of the
// question when plexd passed one.
func asking(answers <-chan error, leaves time.Duration) func(context.Context, func()) error {
	return func(ctx context.Context, onAwaiting func()) error {
		if onAwaiting != nil {
			onAwaiting()
		}
		select {
		case err := <-answers:
			return err
		case <-ctx.Done():
			time.Sleep(leaves)
			return ctx.Err()
		}
	}
}

func TestDesktopSession_Approval(t *testing.T) {
	const awaiting = `{"type":"awaiting_approval"}`

	t.Run("allowed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := startDesktopHarness(t, nil)
			answers := make(chan error)
			h.screen.open = asking(answers, 0)
			v := h.attach(t, "conn-1")
			v.hello(t, 1, h.token(t, nil))
			v.requireRead(t, awaiting)

			time.Sleep(59 * time.Second)
			v.requireQuiet(t)
			if len(h.peer.configs) != 0 {
				t.Error("the connection was set up before the approval")
			}
			h.requireRows(t)

			answers <- nil
			h.requireRows(t, "stream_started direct")
		})
	})

	for _, tt := range []struct{ name, reason, detail string }{
		{"refused", api.DesktopDeclineApprovalRefused, ""},
		{"not answered", api.DesktopDeclineApprovalTimedOut, "nobody is signed in to approve the session"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := startDesktopHarness(t, nil)
				answers := make(chan error, 1)
				h.screen.open = asking(answers, 0)
				v := h.attach(t, "conn-1")
				v.hello(t, 1, h.token(t, nil))
				v.requireRead(t, awaiting)
				answers <- &desktop.DeclineError{Reason: tt.reason, Detail: tt.detail}
				v.requireRead(t, declinedMessage(tt.reason, tt.detail))
				v.requireClosed(t)
				row := "session_declined " + tt.reason
				if tt.detail != "" {
					row += ": " + tt.detail
				}
				h.requireRows(t, row)
			})
		})
	}

	t.Run("withdrawn when the viewer leaves", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := startDesktopHarness(t, nil)
			h.screen.open = asking(nil, 0)
			v := h.attach(t, "conn-1")
			v.hello(t, 1, h.token(t, nil))
			v.requireRead(t, awaiting)
			v.conn.Close()
			synctest.Wait()
			if h.screen.opening != 0 {
				t.Error("the question stands without a viewer")
			}
			h.requireRows(t)
			if h.logged("desktop attach ended without a stream") != 1 || !strings.Contains(h.logs.String(), errDesktopViewerLeft.Error()) {
				t.Errorf("the log does not say that the viewer left:\n%s", h.logs)
			}
		})
	})

	// A page reloaded twice leaves one question on the screen, though the first
	// one takes a moment to go.
	t.Run("withdrawn by a newer attach", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := startDesktopHarness(t, nil)
			answers := make(chan error)
			h.screen.open = asking(answers, time.Second)
			first := h.attach(t, "conn-1")
			first.hello(t, 1, h.token(t, nil))
			first.requireRead(t, awaiting)

			second := h.attach(t, "conn-2")
			first.requireClosed(t)
			second.hello(t, 1, h.token(t, nil))
			second.requireQuiet(t)
			third := h.attach(t, "conn-3")
			second.requireClosed(t)
			third.hello(t, 1, h.token(t, nil))
			third.requireQuiet(t)

			time.Sleep(time.Second)
			third.requireRead(t, awaiting)
			answers <- nil
			h.requireRows(t, "stream_started direct")
			if h.screen.most != 1 || h.screen.calls != 2 {
				t.Errorf("%d questions stood at once and %d in all, want 1 and 2", h.screen.most, h.screen.calls)
			}
		})
	})

	// What the screen answers after the question was withdrawn counts for
	// nothing, and a source it still opened is closed.
	t.Run("answered too late", func(t *testing.T) {
		for _, answer := range []error{nil, &desktop.DeclineError{Reason: api.DesktopDeclineApprovalRefused}} {
			synctest.Test(t, func(t *testing.T) {
				h := startDesktopHarness(t, nil)
				h.screen.open = func(ctx context.Context, _ func()) error { <-ctx.Done(); return answer }
				v := h.attach(t, "conn-1")
				v.hello(t, 1, h.token(t, nil))
				synctest.Wait()
				v.conn.Close()
				h.requireRows(t)
				h.screen.requireClosed(t, 0)
			})
		}
	})
}

// The token's mode says what the opener opens: a new desktop for a new_desktop
// token, the node's screen for a current_screen one.
func TestDesktopSession_NewDesktopOpensWithTheMode(t *testing.T) {
	for _, tt := range []struct {
		name       string
		target     map[string]any
		newDesktop bool
	}{
		{"new_desktop", map[string]any{"kind": "desktop", "mode": "new_desktop", "user": "alice"}, true},
		{"current_screen", map[string]any{"kind": "desktop", "mode": "current_screen"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := startDesktopHarness(t, nil)
				token := h.token(t, tt.target)
				h.attach(t, "conn-1").hello(t, 1, token)
				h.requireRows(t, "stream_started direct")

				h.screen.mu.Lock()
				defer h.screen.mu.Unlock()
				want := []desktop.OpenRequest{{SessionID: desktopTestID, Token: token, NewDesktop: tt.newDesktop}}
				if !slices.Equal(h.screen.requests, want) {
					t.Errorf("the opener was asked %+v, want %+v", h.screen.requests, want)
				}
			})
		})
	}
}

// A new desktop asks nobody, though its token says approval_required: its
// viewer reads no awaiting_approval, even from an opener that reports a
// question, and its stream starts. The same opener's question reaches the
// viewer of the current screen.
func TestDesktopSession_NewDesktopAsksNobody(t *testing.T) {
	const awaiting = `{"type":"awaiting_approval"}`
	for _, tt := range []struct {
		name   string
		target map[string]any
		asks   bool
	}{
		{"new_desktop", map[string]any{"kind": "desktop", "mode": "new_desktop", "user": "alice", "approval_required": true}, false},
		{"current_screen", map[string]any{"kind": "desktop", "mode": "current_screen", "approval_required": true}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := startDesktopHarness(t, nil)
				answers := make(chan error)
				h.screen.open = asking(answers, 0)
				v := h.attach(t, "conn-1")
				v.hello(t, 1, h.token(t, tt.target))
				synctest.Wait()
				if tt.asks {
					v.requireRead(t, awaiting)
				}
				v.requireQuiet(t)

				answers <- nil
				h.requireRows(t, "stream_started direct")
				v.requireQuiet(t)
				if got := h.journal.with("stream 1 started"); len(got) != 1 {
					t.Errorf("the stream was started %d times, want once", len(got))
				}
			})
		})
	}
}

func TestDesktopSession_StreamStartedOnlyWhenConnected(t *testing.T) {
	t.Run("connects", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := startDesktopHarness(t, nil)
			h.stun = []string{"stun.example.net:3478"}
			connected := make(chan struct{})
			h.peer.connect = func(context.Context, *desktop.Negotiation) error { <-connected; return nil }
			h.stream(t, "conn-1")
			time.Sleep(29 * time.Second)
			h.requireRows(t)

			close(connected)
			h.requireRows(t, "stream_started direct")
			if got := h.journal.with("stream 1 started"); len(got) != 1 {
				t.Errorf("the stream was started %d times, want once", len(got))
			}
			h.screen.requireClosed(t, 1)

			cfg := h.peer.configs[0]
			if !slices.Equal(cfg.STUNServers, h.stun) || cfg.MeshInterface != "plexd0" || cfg.OnInput == nil || cfg.Logger == nil {
				t.Errorf("the stream was built from %+v", cfg)
			}
		})
	})

	// The STUN servers are read at every attach.
	t.Run("with the servers in force", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := startDesktopHarness(t, nil)
			h.stream(t, "conn-1")
			h.stun = []string{"stun.example.org:3478"}
			h.stream(t, "conn-2")
			if len(h.peer.configs[0].STUNServers) != 0 || !slices.Equal(h.peer.configs[1].STUNServers, h.stun) {
				t.Errorf("the attaches got %v and %v", h.peer.configs[0].STUNServers, h.peer.configs[1].STUNServers)
			}
		})
	})

	for _, tt := range []struct {
		name    string
		connect func(context.Context, *desktop.Negotiation) error
		leave   bool
		logs    string
	}{
		{"gives up", func(context.Context, *desktop.Negotiation) error {
			time.Sleep(30 * time.Second)
			return errors.New("desktop: stream: wait for the answer: no connection within 30s")
		}, false, "wait for the answer"},
		{"viewer leaves", func(_ context.Context, n *desktop.Negotiation) error {
			<-n.Gone()
			return errors.New("desktop: stream: wait for ICE: the viewer closed the connection")
		}, true, "wait for ICE"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := startDesktopHarness(t, nil)
				h.peer.connect = tt.connect
				v := h.stream(t, "conn-1")
				if tt.leave {
					v.conn.Close()
				}
				v.requireClosed(t)
				h.requireRows(t)
				h.screen.requireClosed(t, 0)
				logs := h.logs.String()
				if h.logged("desktop attach ended without a stream") != 1 || !strings.Contains(logs, "step=stream") || !strings.Contains(logs, tt.logs) {
					t.Errorf("the log does not name the step once:\n%s", logs)
				}
			})
		})
	}
}

// rotatingKeys is a SigningKeySource whose keys change.
type rotatingKeys struct{ keys staticKeys }

func (k *rotatingKeys) TrustedKeys(now time.Time) []ed25519.PublicKey { return k.keys.TrustedKeys(now) }

// A token is judged by the keys the node trusts when the hello arrives.
func TestDesktopSession_VerifiesWithTheKeysInForce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newDesktopHarness(t, Config{})
		deps := h.mgr.desktopDeps
		keys := &rotatingKeys{keys: deps.Keys.(staticKeys)}
		deps.Keys = keys
		h.mgr.SetDesktopSessionDeps(deps)
		h.d.Handle(context.Background(), sessionsSnapshot(desktopEntry(desktopTestID, time.Now().Add(5*time.Minute))))
		old := h.token(t, nil)

		pub, priv := newSigningKey(t)
		keys.keys, h.priv = staticKeys{pub}, priv
		h.attach(t, "conn-1").hello(t, 1, old)
		refused := "session_declined token_refused: signature does not verify against a trusted key"
		h.requireRows(t, refused)
		h.stream(t, "conn-2")
		h.requireRows(t, refused, "stream_started direct")
	})
}

func TestDesktopSession_Takeover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := startDesktopHarness(t, nil)
		h.stream(t, "conn-1")
		h.requireRows(t, "stream_started direct")

		// An attach that fails leaves the running stream alone, at every step.
		h.attach(t, "conn-2").hello(t, 2, h.token(t, nil))
		synctest.Wait()
		h.screen.open = func(context.Context, func()) error { return errors.New("no screen") }
		h.stream(t, "conn-3")
		h.screen.open = nil
		h.peer.connect = func(context.Context, *desktop.Negotiation) error { return errors.New("no connection") }
		h.stream(t, "conn-4")
		if told := h.journal.with("stream 1 told"); len(told) != 0 {
			t.Fatalf("a failed attach ended the running stream: %q", told)
		}

		// One that connects takes it over, and not a moment earlier.
		connected := make(chan struct{})
		h.peer.connect = func(context.Context, *desktop.Negotiation) error { <-connected; return nil }
		h.stream(t, "conn-5")
		time.Sleep(20 * time.Second)
		synctest.Wait()
		if told := h.journal.with("stream 1 told"); len(told) != 0 {
			t.Fatalf("the running stream ended before the newer attach connected: %q", told)
		}
		close(connected)
		h.requireRows(t,
			"stream_started direct",
			"session_declined protocol_unsupported: this node speaks protocol 1",
			"session_declined screen_unavailable: the session helper could not open the screen",
			"stream_started direct",
		)
		if got, want := h.journal.with("stream "), []string{"stream 1 started", "stream 1 told taken_over", "stream 2 started"}; !slices.Equal(got, want) {
			t.Errorf("streams = %q, want %q", got, want)
		}
		h.screen.requireClosed(t, 1)
		if h.session(t).stream != h.peer.stream(t, 2) {
			t.Error("the session does not run the newer stream")
		}
	})
}

// A stream that ends on its own leaves the session up and without a stream, and
// the next attach gets one.
func TestDesktopSession_StreamEndsAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := startDesktopHarness(t, nil)
		h.stream(t, "conn-1")
		h.peer.stream(t, 1).finish("the viewer is gone")
		h.requireRows(t, "stream_started direct", "stream_ended")
		h.screen.requireClosed(t, 0)
		if logs := h.logs.String(); h.logged("desktop stream ended") != 1 || !strings.Contains(logs, "the viewer is gone") {
			t.Errorf("the log does not say why the stream ended:\n%s", logs)
		}

		h.stream(t, "conn-2")
		h.requireRows(t, "stream_started direct", "stream_ended", "stream_started direct")
		h.screen.requireClosed(t, 1)
	})
}

// The viewer reads the same reason the session_ended row carries, for each way a
// session ends, and no stream_ended row goes out.
func TestDesktopSession_EndsWithReason(t *testing.T) {
	for _, tt := range []struct {
		name  string
		setup func(*api.NodeStateSession)
		end   func(t *testing.T, h *desktopHarness)
		want  string
	}{
		{"idle timeout", func(e *api.NodeStateSession) { e.IdleTimeoutSeconds = 300 },
			func(*testing.T, *desktopHarness) { time.Sleep(5 * time.Minute) }, api.TerminatedByIdleTimeout},
		{"hard expiry", nil,
			func(*testing.T, *desktopHarness) { time.Sleep(20 * time.Minute) }, api.TerminatedByTTLExpired},
		{"session_revoked event", nil,
			func(t *testing.T, h *desktopHarness) {
				payload := revocationPayload(t, desktopTestID, api.RevokeReasonOperatorRequest)
				if err := h.d.SessionRevokedHandler(newFakeTrigger())(t.Context(), revokedEnvelope(payload)); err != nil {
					t.Fatal(err)
				}
			}, api.TerminatedByOperatorRevoke},
		{"drained entry", nil,
			func(_ *testing.T, h *desktopHarness) { h.d.Handle(context.Background(), sessionsSnapshot()) }, api.TerminatedByPlexdClose},
		{"shutdown", nil,
			func(_ *testing.T, h *desktopHarness) { h.mgr.Shutdown() }, api.TerminatedByPlexdClose},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newDesktopHarness(t, Config{})
				entry := desktopEntry(desktopTestID, time.Now().Add(20*time.Minute))
				if tt.setup != nil {
					tt.setup(&entry)
				}
				// A shutdown cancels the reconciler's context before it closes the
				// sessions. The stream has to outlive that.
				ctx, cancel := context.WithCancel(context.Background())
				h.d.Handle(ctx, sessionsSnapshot(entry))
				h.stream(t, "conn-1")
				cancel()
				synctest.Wait()
				if told := h.journal.with("stream 1 told"); len(told) != 0 {
					t.Fatalf("the stream ended with the reconciler's context: %q", told)
				}

				tt.end(t, h)
				synctest.Wait()
				if h.mgr.ActiveCount() != 0 {
					t.Fatal("the session is still live")
				}
				if got, want := h.journal.with(""), []string{
					"row session_started desktop",
					"stream 1 started",
					"row stream_started direct",
					"stream 1 told " + tt.want,
					"row session_ended desktop " + tt.want,
				}; !equalButForTheRow(got, want) {
					t.Errorf("journal = %q, want %q", got, want)
				}
				h.screen.requireClosed(t, 0)
			})
		})
	}
}

// plexdKeptDesktopHarness is a desktop harness with keeper as its Keeper and one
// live session, desktopTestID. keeper's ends go to the journal.
func plexdKeptDesktopHarness(t *testing.T, keeper *plexdKeeperRecorder) *desktopHarness {
	t.Helper()
	h := newDesktopHarness(t, Config{})
	if keeper.end == nil {
		keeper.end = func(_ context.Context, sessionID string) error {
			h.journal.add("kept desktop of %s ended", sessionID)
			return nil
		}
	}
	deps := h.mgr.desktopDeps
	deps.Keeper = keeper
	h.mgr.SetDesktopSessionDeps(deps)
	h.d.Handle(context.Background(), sessionsSnapshot(desktopEntry(desktopTestID, time.Now().Add(20*time.Minute))))
	if h.mgr.ActiveCount() != 1 {
		t.Fatalf("ActiveCount() = %d, want 1\n%s", h.mgr.ActiveCount(), h.logs)
	}
	return h
}

// A session that closes ends its kept desktop once, within
// keptDesktopEndTimeout, after its stream ended and an attach in flight let go,
// and before its session_ended row, for every reason but a shutdown: the
// desktop outlives a restart of plexd, and the restarted plexd finds it again.
func TestDesktopSession_CloseEndsTheKeptDesktop(t *testing.T) {
	const ended = "kept desktop of " + desktopTestID + " ended"
	byManager := func(reason string) func(*testing.T, *desktopHarness) {
		return func(_ *testing.T, h *desktopHarness) { h.mgr.CloseSession(desktopTestID, reason) }
	}
	for _, tt := range []struct {
		name  string
		close func(*testing.T, *desktopHarness)
		// told is what the stream is told, ends whether the kept desktop ends,
		// and row whether the manager posts a session_ended row.
		told      string
		ends, row bool
	}{
		{"expired", byManager(reasonExpired), api.TerminatedByTTLExpired, true, true},
		{"drained", byManager(reasonDrained), api.TerminatedByPlexdClose, true, true},
		{"idle", byManager(reasonIdle), api.TerminatedByIdleTimeout, true, true},
		{"revoked", byManager(reasonRevoked), api.TerminatedByOperatorRevoke, true, true},
		{"readdressed", byManager(reasonReaddressed), api.TerminatedByPlexdClose, true, true},
		{"the empty reason of Close", func(t *testing.T, h *desktopHarness) { _ = h.session(t).Close() },
			api.TerminatedByPlexdClose, true, false},
		{"shutdown", func(_ *testing.T, h *desktopHarness) { h.mgr.Shutdown() }, api.TerminatedByPlexdClose, false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				keeper := &plexdKeeperRecorder{}
				h := plexdKeptDesktopHarness(t, keeper)
				h.stream(t, "conn-1")
				sess := h.session(t)

				tt.close(t, h)
				synctest.Wait()
				want := []string{"row session_started desktop", "stream 1 started", "row stream_started direct", "stream 1 told " + tt.told}
				if tt.ends {
					want = append(want, ended)
				}
				if tt.row {
					want = append(want, "row session_ended desktop "+tt.told)
				}
				if got := h.journal.with(""); !equalButForTheRow(got, want) {
					t.Errorf("journal = %q, want %q", got, want)
				}

				// A second close is no second end.
				_ = sess.Close()
				h.mgr.CloseSession(desktopTestID, reasonExpired)
				h.mgr.Shutdown()
				synctest.Wait()
				keeper.mu.Lock()
				defer keeper.mu.Unlock()
				wantEnds := []string(nil)
				if tt.ends {
					wantEnds = []string{desktopTestID}
				}
				if !slices.Equal(keeper.ends, wantEnds) {
					t.Errorf("End was asked for %q, want %q", keeper.ends, wantEnds)
				}
				for _, left := range keeper.endsLeft {
					if left != keptDesktopEndTimeout {
						t.Errorf("End had %v left, want %v", left, keptDesktopEndTimeout)
					}
				}
			})
		})
	}

	// An attach that is still opening its new desktop lets go of its
	// connection to the keeper only a while after the cancel: OpenFramed waits
	// for the keeper to close it. End comes after that, once the session
	// drained, so the keeper ends the desktop with no attach left on it.
	t.Run("an attach still opening", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := plexdKeptDesktopHarness(t, &plexdKeeperRecorder{})
			h.screen.open = func(ctx context.Context, _ func()) error {
				<-ctx.Done()
				// Within drainTimeout, the longest the close waits for the drain.
				time.Sleep(drainTimeout / 2)
				h.journal.add("the attach let go of the keeper")
				return ctx.Err()
			}
			h.attach(t, "conn-1").hello(t, 1, h.token(t, map[string]any{"kind": "desktop", "mode": "new_desktop", "user": "alice"}))
			synctest.Wait()

			h.mgr.CloseSession(desktopTestID, reasonRevoked)
			synctest.Wait()
			if got, want := h.journal.with(""), []string{
				"row session_started desktop",
				"the attach let go of the keeper",
				ended,
				"row session_ended desktop " + api.TerminatedByOperatorRevoke,
			}; !slices.Equal(got, want) {
				t.Errorf("journal = %q, want %q", got, want)
			}
			if h.logged("timed out waiting for the desktop session to drain") != 0 {
				t.Errorf("the close did not wait for the drain:\n%s", h.logs)
			}
		})
	})

	t.Run("no keeper", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := startDesktopHarness(t, nil)
			h.stream(t, "conn-1")
			h.mgr.CloseSession(desktopTestID, reasonExpired)
			h.requireRows(t, "stream_started direct", "session_ended desktop ttl_expired")
		})
	})
}

// A keeper that does not end the desktop costs the close keptDesktopEndTimeout
// and a warning, and the close finishes all the same.
func TestDesktopSession_KeeperEndError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := plexdKeptDesktopHarness(t, &plexdKeeperRecorder{
			end: func(ctx context.Context, _ string) error {
				<-ctx.Done()
				return ctx.Err()
			},
		})
		start := time.Now()
		h.mgr.CloseSession(desktopTestID, reasonRevoked)
		if got := time.Since(start); got != keptDesktopEndTimeout {
			t.Errorf("CloseSession took %v, want %v", got, keptDesktopEndTimeout)
		}
		h.requireRows(t, "session_ended desktop operator_revoke")
		if h.mgr.ActiveCount() != 0 {
			t.Error("the session is still live")
		}
		logs := h.logs.String()
		if h.logged("kept desktop did not end") != 1 || !strings.Contains(logs, `level=WARN msg="kept desktop did not end"`) ||
			!strings.Contains(logs, context.DeadlineExceeded.Error()) {
			t.Errorf("the log does not warn once that the kept desktop did not end:\n%s", logs)
		}
		if h.logged("desktop session closed") != 1 {
			t.Errorf("the close did not finish:\n%s", logs)
		}
	})
}

// equalButForTheRow compares two journals. The second and the third line come
// from two goroutines, so they may have changed places.
func equalButForTheRow(got, want []string) bool {
	if len(got) == len(want) && len(got) > 2 && got[1] == want[2] {
		got[1], got[2] = got[2], got[1]
	}
	return slices.Equal(got, want)
}

func TestDesktopSession_RowFailuresKeepTheStream(t *testing.T) {
	for _, tt := range []struct {
		name   string
		answer func(ctx context.Context) error
		after  time.Duration
	}{
		{"500", func(context.Context) error { return &api.APIError{StatusCode: 500, Code: "internal"} }, 0},
		{"409", func(context.Context) error { return &api.APIError{StatusCode: 409, Code: "session_already_revoked"} }, 0},
		{"no answer", func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }, 15 * time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := startDesktopHarness(t, nil)
				h.rows.answer = func(ctx context.Context, row api.DesktopActivity) error {
					if row.Phase == api.DesktopPhaseStreamStarted {
						return tt.answer(ctx)
					}
					return nil
				}
				h.stream(t, "conn-1")
				// The row in trouble holds up the next one, not the stream.
				h.attach(t, "conn-2").hello(t, 2, "")
				if tt.after > 0 {
					// The journal takes a row when its post begins, so until the
					// post in trouble gives up it holds that row alone.
					time.Sleep(tt.after - time.Second)
					h.requireRows(t, "stream_started direct")
					time.Sleep(time.Second)
				}

				h.requireRows(t, "stream_started direct", "session_declined protocol_unsupported: this node speaks protocol 1")
				if got := h.journal.with("stream 1"); !slices.Equal(got, []string{"stream 1 started"}) {
					t.Errorf("stream = %q, want it running", got)
				}
				const failed = "desktop session row failed; it is not posted again"
				if n := h.logged(failed); n != 1 || !strings.Contains(h.logs.String(), "phase=stream_started") {
					t.Errorf("the failure was logged %d times, want once:\n%s", n, h.logs)
				}
			})
		})
	}
}

// session_active rows follow the viewer's messages: one at the first after a
// quiet interval, then one per interval with input.
func TestDesktopSession_ActivityFollowsViewerInput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := startDesktopHarness(t, func(e *api.NodeStateSession) { e.IdleTimeoutSeconds = 240 })
		h.stream(t, "conn-1")
		st := h.peer.stream(t, 1)
		active := func() int { return len(h.journal.with("row session_active desktop")) }

		// Neither the attach nor the picture is activity.
		for range 90 {
			st.src.(*fakeSource).events <- desktop.FrameEvent{}
			time.Sleep(time.Second)
		}
		synctest.Wait()
		if n := active(); n != 0 {
			t.Fatalf("%d session_active rows before any input", n)
		}

		st.cfg.OnInput()
		synctest.Wait()
		if n := active(); n != 1 {
			t.Fatalf("%d session_active rows after the first input, want 1", n)
		}
		// Input all through three intervals, then none.
		for range 179 {
			time.Sleep(time.Second)
			st.cfg.OnInput()
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if n := active(); n != 4 {
			t.Errorf("%d session_active rows after three intervals of input, want 4", n)
		}
		time.Sleep(200 * time.Second)
		synctest.Wait()
		if n := active(); n != 4 {
			t.Errorf("%d session_active rows after the input ended, want 4", n)
		}
		if h.mgr.ActiveCount() != 1 {
			t.Error("the session idled out before its window passed")
		}
	})
}

// A picture that keeps changing does not hold a session open that nobody works
// in.
func TestDesktopSession_IdlesWhilePictureChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := startDesktopHarness(t, func(e *api.NodeStateSession) { e.IdleTimeoutSeconds = 60 })
		h.stream(t, "conn-1")
		st := h.peer.stream(t, 1)
		var picture sync.WaitGroup
		defer picture.Wait()
		picture.Go(func() {
			for {
				select {
				case st.src.(*fakeSource).events <- desktop.FrameEvent{}:
					time.Sleep(100 * time.Millisecond)
				case <-st.done:
					return
				}
			}
		})
		start := time.Now()
		time.Sleep(30 * time.Second)
		st.cfg.OnInput()
		<-st.done
		if got := time.Since(start); got != 90*time.Second {
			t.Errorf("the session idled out after %v, want 90s: the window runs from the last input", got)
		}
		h.requireRows(t, "stream_started direct", "session_active desktop", "session_ended desktop idle_timeout")
	})
}

// A session that closes ends an attach at whatever step it is, within the
// manager's bound, and no row follows the session_ended one.
func TestDesktopSession_ClosesDuringEachStep(t *testing.T) {
	block := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	for _, tt := range []struct {
		name  string
		setup func(h *desktopHarness)
		hello bool
		rows  []string
	}{
		{name: "hello", setup: func(*desktopHarness) {}},
		{name: "screen", hello: true, setup: func(h *desktopHarness) {
			h.screen.open = func(ctx context.Context, onAwaiting func()) error { onAwaiting(); return block(ctx) }
		}},
		{name: "a screen that opens all the same", hello: true, setup: func(h *desktopHarness) {
			h.screen.open = func(ctx context.Context, _ func()) error { _ = block(ctx); return nil }
		}},
		{name: "stream", hello: true, setup: func(h *desktopHarness) {
			h.peer.connect = func(ctx context.Context, _ *desktop.Negotiation) error { return block(ctx) }
		}},
		{name: "a stream that connects all the same", hello: true, setup: func(h *desktopHarness) {
			h.peer.connect = func(ctx context.Context, _ *desktop.Negotiation) error { _ = block(ctx); return nil }
		}},
		{name: "decline", hello: true, setup: func(h *desktopHarness) {
			h.screen.open = func(context.Context, func()) error { return errors.New("no screen") }
		}, rows: []string{"session_declined screen_unavailable: the session helper could not open the screen"}},
		{name: "the row of a stream", hello: true, setup: func(h *desktopHarness) {
			h.rows.answer = func(ctx context.Context, _ api.DesktopActivity) error { return block(ctx) }
		}, rows: []string{"stream_started direct"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := startDesktopHarness(t, nil)
				tt.setup(h)
				v := h.attach(t, "conn-1")
				if tt.hello {
					v.hello(t, 1, h.token(t, nil))
				}
				synctest.Wait()
				sess := h.session(t)
				h.mgr.CloseSession(desktopTestID, reasonRevoked)
				h.requireRows(t, append(tt.rows, "session_ended desktop operator_revoke")...)
				h.screen.requireClosed(t, 0)
				for range v.lines { // ends once the node closed the connection
				}
				if h.logged("timed out waiting for the desktop session to drain") != 0 || h.logged("desktop session row failed; it is not posted again") != 0 {
					t.Errorf("the close is logged as a failure:\n%s", h.logs)
				}
				for i := range h.peer.streams {
					st := h.peer.stream(t, i+1)
					if want := fmt.Sprintf("%s told operator_revoke", st.name); !slices.Contains(h.journal.with(st.name), want) {
						t.Errorf("%s = %q, want %q", st.name, h.journal.with(st.name), want)
					}
				}

				// The session is gone for good: from the map, and for a caller that
				// still holds it.
				dial := func(context.Context) (net.Conn, error) {
					t.Error("a late attach dialed")
					return nil, errors.New("dialed")
				}
				if err := h.mgr.ConnectSession(desktopTestID, "late", dial); !errors.Is(err, ErrSessionNotLive) {
					t.Errorf("ConnectSession after the close = %v, want %v", err, ErrSessionNotLive)
				}
				if err := sess.connect("late", dial); !errors.Is(err, ErrSessionNotLive) {
					t.Errorf("connect after the close = %v, want %v", err, ErrSessionNotLive)
				}
			})
		})
	}

	t.Run("dial", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := startDesktopHarness(t, nil)
			node, viewer := net.Pipe()
			returned := make(chan error, 1)
			go func() {
				returned <- h.mgr.ConnectSession(desktopTestID, "conn-1", func(ctx context.Context) (net.Conn, error) {
					<-ctx.Done()
					return node, nil
				})
			}()
			synctest.Wait()
			h.mgr.CloseSession(desktopTestID, reasonDrained)
			if err := <-returned; !errors.Is(err, errSessionClosedWhileConnecting) {
				t.Errorf("ConnectSession = %v, want %v", err, errSessionClosedWhileConnecting)
			}
			if _, err := viewer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Errorf("read from the late connection = %v, want io.EOF", err)
			}
		})
	})

	// A takeover in progress is past the step that could fail, so the stream it
	// brings in is told why the session ends.
	t.Run("takeover", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := startDesktopHarness(t, nil)
			h.peer.endTakes = time.Second
			h.stream(t, "conn-1")
			h.stream(t, "conn-2")
			h.mgr.CloseSession(desktopTestID, reasonExpired)
			h.requireRows(t, "stream_started direct", "session_ended desktop ttl_expired")
			if got, want := h.journal.with("stream "), []string{
				"stream 1 started", "stream 1 told taken_over", "stream 2 told ttl_expired",
			}; !slices.Equal(got, want) {
				t.Errorf("streams = %q, want %q", got, want)
			}
			h.screen.requireClosed(t, 0)
		})
	})
}

// A dial the control plane refuses, and one a newer attach replaced.
func TestDesktopSession_DialFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := startDesktopHarness(t, nil)
		refusal := errors.New("404 session_connection_not_found")
		err := h.mgr.ConnectSession(desktopTestID, "conn-1", func(context.Context) (net.Conn, error) { return nil, refusal })
		if !errors.Is(err, refusal) {
			t.Errorf("ConnectSession = %v, want it to wrap %v", err, refusal)
		}

		replaced := make(chan error, 1)
		go func() {
			replaced <- h.mgr.ConnectSession(desktopTestID, "conn-2", func(ctx context.Context) (net.Conn, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			})
		}()
		synctest.Wait()
		h.stream(t, "conn-3")
		if err := <-replaced; !errors.Is(err, errDesktopAttachReplaced) {
			t.Errorf("the replaced attach = %v, want %v", err, errDesktopAttachReplaced)
		}
		h.requireRows(t, "stream_started direct")

		start := time.Now()
		err = h.mgr.ConnectSession(desktopTestID, "conn-4", func(ctx context.Context) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		if got := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || got != sessionConnectTimeout {
			t.Errorf("a silent control plane = %v after %v, want %v after %v", err, got, context.DeadlineExceeded, sessionConnectTimeout)
		}
	})
}

// Sessions close beside each other, so their streams' goodbyes do not add up.
func TestDesktopSession_ShutdownClosesTogether(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newDesktopHarness(t, Config{})
		h.peer.endTakes = time.Second
		const sessions = 5
		var entries []api.NodeStateSession
		for i := range sessions {
			entries = append(entries, desktopEntry(fmt.Sprintf("sess-%d", i), time.Now().Add(20*time.Minute)))
		}
		h.d.Handle(context.Background(), sessionsSnapshot(entries...))
		for _, e := range entries {
			node, viewer := net.Pipe()
			if err := h.mgr.ConnectSession(e.SessionID, "conn", func(context.Context) (net.Conn, error) { return node, nil }); err != nil {
				t.Fatal(err)
			}
			claims := validDesktopClaims(e.SessionID, time.Now())
			newDesktopViewer(t, viewer).hello(t, 1, mintSessionToken(t, h.priv, sessionTokenHeaderFields(), claims))
		}
		synctest.Wait()
		h.peer.stream(t, sessions)

		start := time.Now()
		h.mgr.Shutdown()
		if got := time.Since(start); got != time.Second {
			t.Errorf("Shutdown took %v, want the second one stream takes", got)
		}
		if n := len(h.journal.with("row session_ended desktop plexd_close")); n != sessions {
			t.Errorf("%d session_ended rows, want %d", n, sessions)
		}
	})
}

// A screen that ignores the cancel costs a close drainTimeout and no more.
func TestDesktopSession_CloseIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := startDesktopHarness(t, nil)
		h.screen.open = func(ctx context.Context, _ func()) error { <-ctx.Done(); time.Sleep(time.Minute); return ctx.Err() }
		h.stream(t, "conn-1")
		start := time.Now()
		h.mgr.CloseSession(desktopTestID, reasonIdle)
		if got := time.Since(start); got != drainTimeout {
			t.Errorf("CloseSession took %v, want %v", got, drainTimeout)
		}
		if h.logged("timed out waiting for the desktop session to drain") != 1 {
			t.Error("the timeout is not logged")
		}
		time.Sleep(time.Minute) // until the screen returns
	})
}

// The node's choice about ssh sessions says nothing about desktop ones.
func TestDesktopSession_ServedWithoutSSHSessions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		off := false
		h := newDesktopHarness(t, Config{SSHSessionsEnabled: &off})
		h.d.Handle(context.Background(), sessionsSnapshot(desktopEntry(desktopTestID, time.Now().Add(5*time.Minute))))
		h.stream(t, "conn-1")
		h.requireRows(t, "stream_started direct")
	})
}

func TestSessionManager_DesktopRefusals(t *testing.T) {
	off := false
	live := func() api.NodeStateSession { return desktopEntry(desktopTestID, time.Now().Add(5*time.Minute)) }
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tt := range []struct {
		name  string
		cfg   Config
		ctx   context.Context
		deps  func(*DesktopSessionDeps)
		entry func(*api.NodeStateSession)
		is    error
		text  string
	}{
		{name: "no target", entry: func(e *api.NodeStateSession) { e.Target = api.SessionTarget{} }, text: "session kind is not provisionable"},
		{name: "no id", entry: func(e *api.NodeStateSession) { e.SessionID = "" }, text: "session_id is required"},
		{name: "no opener", deps: func(d *DesktopSessionDeps) { d.Opener = nil }, is: ErrDesktopSessionsUnsupported},
		{name: "nothing wired", deps: func(d *DesktopSessionDeps) { *d = DesktopSessionDeps{} }, is: ErrDesktopSessionsUnsupported},
		{name: "no connect", deps: func(d *DesktopSessionDeps) { d.Connect = nil }, text: "desktop sessions are not wired"},
		{name: "turned off", cfg: Config{DesktopSessionsEnabled: &off}, is: ErrDesktopSessionsDisabled},
		{name: "turned off without an opener", cfg: Config{DesktopSessionsEnabled: &off},
			deps: func(d *DesktopSessionDeps) { d.Opener = nil }, is: ErrDesktopSessionsDisabled},
		{name: "tunneling off", cfg: Config{Enabled: false, MaxSessions: 10}, is: ErrDesktopSessionsDisabled},
		{name: "expired", entry: func(e *api.NodeStateSession) { e.ExpiresAt = time.Now().Add(-time.Second) }, text: "already expired"},
		// The reconciler may run one more cycle after the shutdown.
		{name: "a context that is done", ctx: canceled, is: context.Canceled},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newDesktopHarness(t, tt.cfg)
			if tt.deps != nil {
				deps := h.mgr.desktopDeps
				tt.deps(&deps)
				h.mgr.SetDesktopSessionDeps(deps)
			}
			entry := live()
			if tt.entry != nil {
				tt.entry(&entry)
			}
			ctx := tt.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			_, err := h.mgr.CreateSession(ctx, entry)
			if err == nil || (tt.is != nil && !errors.Is(err, tt.is)) || !strings.Contains(err.Error(), tt.text) {
				t.Errorf("CreateSession = %v, want %v %q", err, tt.is, tt.text)
			}
			if h.mgr.ActiveCount() != 0 {
				t.Error("a refused session is live")
			}
		})
	}
}

// Desktop sessions count against MaxSessions with the others, end at the node's
// own cap, and free their slot when they close.
func TestSessionManager_DesktopSessionsCountAndExpire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newDesktopHarness(t, Config{Enabled: true, MaxSessions: 2, DefaultTimeout: 10 * time.Minute})
		far := time.Now().Add(time.Hour)
		snapshot := sessionsSnapshot(desktopEntry("sess-1", far), desktopEntry("sess-2", far), desktopEntry("sess-3", far))
		h.d.Handle(context.Background(), snapshot)
		if h.mgr.ActiveCount() != 2 {
			t.Fatalf("ActiveCount() = %d, want MaxSessions", h.mgr.ActiveCount())
		}
		if _, err := h.mgr.CreateSession(context.Background(), desktopEntry("sess-1", far)); err == nil || !strings.Contains(err.Error(), "duplicate session ID") {
			t.Errorf("a second session of one id = %v", err)
		}

		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if n := len(h.journal.with("row session_ended desktop ttl_expired")); n != 2 || h.mgr.ActiveCount() != 0 {
			t.Errorf("%d sessions expired and %d are live, want 2 and 0", n, h.mgr.ActiveCount())
		}
		h.d.Handle(context.Background(), snapshot)
		if active := h.mgr.ActiveSessions(); len(active) != 1 || active["sess-3"].IsZero() {
			t.Errorf("live sessions = %v, want sess-3 in the freed slot", active)
		}
	})
}

// The negotiation over the connection plexd opens to the control plane: the
// viewer's hello arrives in three WebSocket messages, the node's messages one by
// one, and the socket closes with the stream.
func TestDesktopSession_OverWebSocket(t *testing.T) {
	h := newDesktopHarness(t, Config{})
	h.d.Handle(context.Background(), sessionsSnapshot(desktopEntry(desktopTestID, time.Now().Add(5*time.Minute))))
	answers := make(chan error)
	h.screen.open = asking(answers, 0)

	attach := func(connectionID string, parts ...string) <-chan string {
		read := make(chan string, 8)
		cp := wsControlPlane(t, func(ctx context.Context, c *websocket.Conn) {
			defer close(read)
			for _, part := range parts {
				if err := c.Write(ctx, websocket.MessageBinary, []byte(part)); err != nil {
					t.Errorf("write %q: %v", part, err)
					return
				}
			}
			for {
				kind, data, err := c.Read(ctx)
				if err != nil {
					return
				}
				read <- fmt.Sprintf("%v %s", kind, data)
			}
		})
		err := h.mgr.ConnectSession(desktopTestID, connectionID, func(ctx context.Context) (net.Conn, error) {
			return cp.OpenSessionConnection(ctx, "node-1", desktopTestID, connectionID)
		})
		if err != nil {
			t.Fatalf("ConnectSession(%s): %v", connectionID, err)
		}
		return read
	}
	next := func(read <-chan string) string {
		t.Helper()
		select {
		case msg, ok := <-read:
			if !ok {
				return "closed"
			}
			return msg
		case <-time.After(5 * time.Second):
			t.Fatal("the viewer read nothing for 5s")
			return ""
		}
	}

	hello := fmt.Sprintf(`{"type":"hello","protocol":1,"token":%q}`, h.token(t, nil)) + "\n"
	viewer := attach("conn-1", `{"type":"later"}`+"\n"+hello[:9], hello[9:60], hello[60:])
	if got, want := next(viewer), `MessageBinary {"type":"awaiting_approval"}`+"\n"; got != want {
		t.Fatalf("the viewer read %q, want %q", got, want)
	}
	answers <- nil
	waitForCondition(t, 5*time.Second, func() bool { return slices.Equal(h.journal.rows(), []string{"stream_started direct"}) })

	refused := attach("conn-2", `{"type":"hello","protocol":2,"token":""}`+"\n")
	want := "MessageBinary " + declinedMessage(api.DesktopDeclineProtocolUnsupported, "this node speaks protocol 1") + "\n"
	if got := next(refused); got != want {
		t.Errorf("the second viewer read %q, want %q", got, want)
	}
	if got := next(refused); got != "closed" {
		t.Errorf("after the decline the viewer read %q, want the socket closed", got)
	}

	h.mgr.CloseSession(desktopTestID, reasonRevoked)
	if got := next(viewer); got != "closed" {
		t.Errorf("after the session the viewer read %q, want the socket closed", got)
	}
	if got := h.journal.with("stream 1 told"); !slices.Equal(got, []string{"stream 1 told operator_revoke"}) {
		t.Errorf("stream = %q, want it told operator_revoke", got)
	}
	if strings.Contains(h.logs.String(), hello[40:80]) {
		t.Error("the log holds a part of the token")
	}
}

func TestDispatcher_DesktopTargetMismatch(t *testing.T) {
	expires := time.Now().Add(5 * time.Minute)
	entry := func(target api.SessionTarget) api.NodeStateSession {
		e := desktopEntry(desktopTestID, expires)
		e.Target = target
		return e
	}
	screen := &api.SessionTargetDesktop{Mode: api.DesktopModeCurrentScreen}

	for _, tt := range []struct {
		name  string
		entry api.NodeStateSession
	}{
		{"no target", entry(api.SessionTarget{})},
		{"a tcp target alone", entry(api.SessionTarget{TCP: &api.SessionTargetTCP{Host: "127.0.0.1", Port: 22}})},
		{"a tcp target beside it", entry(api.SessionTarget{Desktop: screen, TCP: &api.SessionTargetTCP{Host: "127.0.0.1", Port: 22}})},
		{"an ssh target beside it", entry(api.SessionTarget{Desktop: screen, SSH: &api.SessionTargetSSH{User: "ops"}})},
		{"a k8s target beside it", entry(api.SessionTarget{Desktop: screen, K8s: &api.SessionTargetK8s{User: "ops"}})},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newDesktopHarness(t, Config{})
			snapshot := sessionsSnapshot(tt.entry)
			h.d.Handle(context.Background(), snapshot)
			h.d.Handle(context.Background(), snapshot)
			if h.mgr.ActiveCount() != 0 {
				t.Error("a session was started")
			}
			if n := h.logged("session target does not match kind"); n != 1 {
				t.Errorf("mismatch warned %d times across two pulls, want 1", n)
			}
			if rows := h.journal.rows(); len(rows) != 0 {
				t.Errorf("rows = %q, want none", rows)
			}
		})
	}
}

// A node whose build could serve a screen but has nothing to open one settles
// the entry as a build that cannot.
func TestDispatcher_DesktopWithoutAnOpener(t *testing.T) {
	h := newDesktopHarness(t, Config{})
	h.mgr.SetDesktopSessionDeps(DesktopSessionDeps{Reporter: h.rows})
	snapshot := sessionsSnapshot(desktopEntry(desktopTestID, time.Now().Add(5*time.Minute)))
	h.d.Handle(context.Background(), snapshot)
	h.d.Handle(context.Background(), snapshot)
	if h.mgr.ActiveCount() != 0 {
		t.Error("a session was started")
	}
	if n := h.logged("unsupported session kind; no listener provisioned"); n != 1 {
		t.Errorf("unsupported kind warned %d times across two pulls, want 1", n)
	}
	if rows := h.journal.rows(); len(rows) != 0 {
		t.Errorf("rows = %q, want none", rows)
	}
}

// The relay offers of the tests below name bridges by these ids. The pull knows
// the mesh address of relayBridgeA alone.
const (
	relayBridgeA  = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1"
	relayBridgeB  = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c2"
	relayUsername = "1:1797689600:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0"
	// relayCredentialMark starts every credential of these tests, so that one
	// check finds any of them in a log or a message.
	relayCredentialMark = "secret-"
)

var (
	// relayNodeMeshAddr is the node's mesh address, relayBridgeAMeshAddr the one
	// the pull names for relayBridgeA.
	relayNodeMeshAddr    = netip.MustParseAddr("10.99.0.1")
	relayBridgeAMeshAddr = netip.MustParseAddr("10.99.0.2")
	relayURLs            = []string{"turn:203.0.113.50:3478?transport=udp", "turns:relay.example.com:443?transport=tcp"}
	relayCredentials     = regexp.MustCompile(relayCredentialMark + `[0-9a-f-]*`)
)

// relayCredential is the credential of the entry for the bridge nodeID.
func relayCredential(nodeID string) string { return relayCredentialMark + nodeID }

// redacted is text with every credential of these tests hidden. A failure
// message prints a log through it, because no message may print a credential.
func redacted(text string) string { return relayCredentials.ReplaceAllString(text, "[credential]") }

// relayEntry is a complete entry of a relay offer for the bridge nodeID.
func relayEntry(nodeID string) api.DesktopRelayOffer {
	return api.DesktopRelayOffer{NodeID: nodeID, URLs: relayURLs, Username: relayUsername, Credential: relayCredential(nodeID)}
}

// relayAnswer is what a fake fetch answers, given the number of the request
// counted from 1.
type relayAnswer func(ctx context.Context, request int) (*api.DesktopRelayOfferResponse, error)

// relayOfferOf answers with an offer of entries.
func relayOfferOf(entries ...api.DesktopRelayOffer) relayAnswer {
	return func(context.Context, int) (*api.DesktopRelayOfferResponse, error) {
		return &api.DesktopRelayOfferResponse{Relays: append([]api.DesktopRelayOffer{}, entries...)}, nil
	}
}

// relayRefusal answers with the control plane's refusal status and code.
func relayRefusal(status int, code string) relayAnswer {
	return func(context.Context, int) (*api.DesktopRelayOfferResponse, error) {
		return nil, &api.APIError{StatusCode: status, Code: code, Message: http.StatusText(status)}
	}
}

// relayTransportError answers as a control plane that cannot be reached.
func relayTransportError(context.Context, int) (*api.DesktopRelayOfferResponse, error) {
	return nil, errors.New("dial tcp 192.0.2.10:443: connect: connection refused")
}

// relaySilence answers nothing until the request ends.
func relaySilence(ctx context.Context, _ int) (*api.DesktopRelayOfferResponse, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// relayFirstThen answers the first request with first and every later one
// with then.
func relayFirstThen(first, then relayAnswer) relayAnswer {
	return func(ctx context.Context, request int) (*api.DesktopRelayOfferResponse, error) {
		if request == 1 {
			return first(ctx, request)
		}
		return then(ctx, request)
	}
}

// fakeRelays is a DesktopRelayFetcher. It answers with answer, or with an offer
// without an entry when answer is nil, and journals each request as "relays
// fetched".
type fakeRelays struct {
	journal *journal
	answer  relayAnswer

	mu       sync.Mutex
	sessions []string
	// left is how long each request had when it began, and took how long it
	// took.
	left, took []time.Duration
}

func (f *fakeRelays) FetchDesktopRelays(ctx context.Context, sessionID string) (*api.DesktopRelayOfferResponse, error) {
	start := time.Now()
	f.mu.Lock()
	f.sessions = append(f.sessions, sessionID)
	request := len(f.sessions)
	answer := f.answer
	if deadline, ok := ctx.Deadline(); ok {
		f.left = append(f.left, deadline.Sub(start))
	} else {
		f.left = append(f.left, -1)
	}
	f.mu.Unlock()
	f.journal.add("relays fetched")

	if answer == nil {
		answer = relayOfferOf()
	}
	resp, err := answer(ctx, request)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.took = append(f.took, time.Since(start))
	return resp, err
}

// requests returns the sessions of the requests made, in their order.
func (f *fakeRelays) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.sessions)
}

// times returns left and took of each request.
func (f *fakeRelays) times() (left, took []time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.left), slices.Clone(f.took)
}

// pinholeRecorder is an OpenPinhole that records each pinhole as
// "local -> remote" and counts its closes. fail refuses each one instead.
type pinholeRecorder struct {
	fail error

	mu     sync.Mutex
	asked  int
	opened []string
	locals []netip.AddrPort
	closes map[string]int
}

func (p *pinholeRecorder) open(local netip.AddrPort, remote netip.Addr) (func(), error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked++
	if p.fail != nil {
		return nil, p.fail
	}
	key := local.String() + " -> " + remote.String()
	p.opened = append(p.opened, key)
	p.locals = append(p.locals, local)
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.closes == nil {
			p.closes = map[string]int{}
		}
		p.closes[key]++
	}, nil
}

// state returns the pinholes opened, how often each closed, and the local
// addresses they opened from.
func (p *pinholeRecorder) state() (opened []string, closes []int, locals []netip.AddrPort) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, key := range p.opened {
		closes = append(closes, p.closes[key])
	}
	return slices.Clone(p.opened), closes, slices.Clone(p.locals)
}

// only returns the recorded lines that are one of lines, in their order.
func (j *journal) only(lines ...string) []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	var got []string
	for _, l := range j.lines {
		if slices.Contains(lines, l) {
			got = append(got, l)
		}
	}
	return got
}

// logLines returns the log lines that carry msg.
func (h *desktopHarness) logLines(msg string) []string {
	var lines []string
	for line := range strings.SplitSeq(h.logs.String(), "\n") {
		if strings.Contains(line, fmt.Sprintf("msg=%q", msg)) {
			lines = append(lines, line)
		}
	}
	return lines
}

// relayOnlyTarget is the target of a token whose Domain turned the direct path
// off.
func relayOnlyTarget() map[string]any {
	return map[string]any{"kind": "desktop", "mode": "current_screen", "direct_path_disabled": true}
}

// relayNodeIDs returns the node ids of relays.
func relayNodeIDs(relays []desktop.Relay) []string {
	var ids []string
	for _, r := range relays {
		ids = append(ids, r.NodeID)
	}
	return ids
}

// startRelayHarness is startDesktopHarness with relays as the fetcher of the
// relay offer, none when it is nil, the pull knowing relayBridgeA's mesh
// address alone, and the node at relayNodeMeshAddr. change, when set, changes
// the deps last.
func startRelayHarness(t *testing.T, relays *fakeRelays, change func(*DesktopSessionDeps)) *desktopHarness {
	t.Helper()
	h := newDesktopHarness(t, Config{})
	deps := h.mgr.desktopDeps
	if relays != nil {
		relays.journal = h.journal
		deps.Relays = relays
	}
	deps.PeerMeshAddr = func(nodeID string) netip.Addr {
		if nodeID == relayBridgeA {
			return relayBridgeAMeshAddr
		}
		return netip.Addr{}
	}
	deps.MeshAddr = func() netip.Addr { return relayNodeMeshAddr }
	if change != nil {
		change(&deps)
	}
	h.mgr.SetDesktopSessionDeps(deps)
	h.d.Handle(context.Background(), sessionsSnapshot(desktopEntry(desktopTestID, time.Now().Add(20*time.Minute))))
	if h.mgr.ActiveCount() != 1 {
		t.Fatalf("ActiveCount() = %d, want 1\n%s", h.mgr.ActiveCount(), redacted(h.logs.String()))
	}
	return h
}

// The relay offer is fetched once per attach: after the token of hello was
// accepted and the person at the node approved, and before Connect, which
// sends ready. An attach declined before then fetches nothing.
func TestDesktopSession_FetchesRelaysOnce(t *testing.T) {
	t.Run("after the approval and before ready", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			relays := &fakeRelays{}
			h := startRelayHarness(t, relays, nil)
			answers := make(chan error)
			ask := asking(answers, 0)
			h.screen.open = func(ctx context.Context, onAwaiting func()) error {
				err := ask(ctx, onAwaiting)
				h.journal.add("approved")
				return err
			}
			h.peer.connect = func(context.Context, *desktop.Negotiation) error {
				h.journal.add("ready")
				return nil
			}
			v := h.attach(t, "conn-1")
			v.hello(t, 1, h.token(t, map[string]any{"kind": "desktop", "mode": "current_screen", "approval_required": true}))
			v.requireRead(t, `{"type":"awaiting_approval"}`)
			time.Sleep(time.Minute)
			synctest.Wait()
			if got := relays.requests(); len(got) != 0 {
				t.Errorf("the offer was fetched %d times before the approval, want none", len(got))
			}

			answers <- nil
			h.requireRows(t, "stream_started direct")
			if got, want := h.journal.only("approved", "relays fetched", "ready"), []string{"approved", "relays fetched", "ready"}; !slices.Equal(got, want) {
				t.Errorf("journal = %q, want %q", got, want)
			}
			if got := relays.requests(); !slices.Equal(got, []string{desktopTestID}) {
				t.Errorf("the offer was fetched for %q, want %q once", got, desktopTestID)
			}

			// The next attach fetches its own offer, once.
			h.screen.open = nil
			h.stream(t, "conn-2")
			h.requireRows(t, "stream_started direct", "stream_started direct")
			if got := relays.requests(); len(got) != 2 {
				t.Errorf("two attaches fetched %d times, want 2", len(got))
			}
		})
	})

	expired := func(t *testing.T, h *desktopHarness) string {
		now := time.Now()
		claims := validDesktopClaims(desktopTestID, now)
		claims["exp"] = now.Add(-time.Second).Unix()
		return mintSessionToken(t, h.priv, sessionTokenHeaderFields(), claims)
	}
	valid := func(t *testing.T, h *desktopHarness) string { return h.token(t, relayOnlyTarget()) }
	for _, tt := range []struct {
		name     string
		protocol int
		token    func(*testing.T, *desktopHarness) string
		open     func(context.Context, func()) error
		row      string
	}{
		{name: "protocol 2", protocol: 2, token: valid,
			row: "session_declined protocol_unsupported: this node speaks protocol 1"},
		{name: "an expired token", protocol: 1, token: expired, row: "session_declined token_refused: expired"},
		{name: "a new desktop without a user", protocol: 1,
			token: func(t *testing.T, h *desktopHarness) string {
				return h.token(t, map[string]any{"kind": "desktop", "mode": "new_desktop", "direct_path_disabled": true})
			},
			row: "session_declined user_unknown: the session token names no user"},
		{name: "approval refused", protocol: 1, token: valid,
			open: func(context.Context, func()) error {
				return &desktop.DeclineError{Reason: api.DesktopDeclineApprovalRefused}
			},
			row: "session_declined approval_refused"},
		{name: "no screen", protocol: 1, token: valid,
			open: func(context.Context, func()) error { return errors.New("no screen") },
			row:  "session_declined screen_unavailable: the session helper could not open the screen"},
	} {
		t.Run("not for "+tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				relays := &fakeRelays{}
				h := startRelayHarness(t, relays, nil)
				h.screen.open = tt.open
				h.attach(t, "conn-1").hello(t, tt.protocol, tt.token(t, h))
				h.requireRows(t, tt.row)
				if got := relays.requests(); len(got) != 0 {
					t.Errorf("an attach declined earlier fetched the offer %d times, want none", len(got))
				}
			})
		})
	}

	// A viewer that leaves while the question stands withdraws it, and the
	// attach fetches nothing.
	t.Run("not after the viewer left", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			relays := &fakeRelays{}
			h := startRelayHarness(t, relays, nil)
			h.screen.open = asking(nil, 0)
			v := h.attach(t, "conn-1")
			v.hello(t, 1, h.token(t, nil))
			v.requireRead(t, `{"type":"awaiting_approval"}`)
			v.conn.Close()
			h.requireRows(t)
			if got := relays.requests(); len(got) != 0 {
				t.Errorf("an attach whose viewer left fetched the offer %d times, want none", len(got))
			}
		})
	})
}

// A fetch of the relay offer that is withdrawn before an answer came, because
// the viewer left, a newer attach took the place of its attach or the session
// closed, ends the attach without a stream and without a row of its own. It
// makes no second request, and the screen the attach opened is closed.
func TestDesktopSession_RelayFetchWithdrawn(t *testing.T) {
	// The first request, the withdrawn attach's, gets no answer; a later one, a
	// newer attach's, gets an offer.
	answer := relayFirstThen(relaySilence, relayOfferOf(relayEntry(relayBridgeA)))
	for _, tt := range []struct {
		name     string
		withdraw func(t *testing.T, h *desktopHarness, v *desktopViewer)
		// rows are the rows after the withdrawal, none of them the withdrawn
		// attach's.
		rows []string
		// requests is how many requests were made in all, and keep how many
		// sources still run a stream.
		requests, keep int
		cause          error
	}{
		{name: "the viewer leaves",
			withdraw: func(_ *testing.T, _ *desktopHarness, v *desktopViewer) { v.conn.Close() },
			requests: 1, cause: errDesktopViewerLeft},
		{name: "a newer attach",
			withdraw: func(t *testing.T, h *desktopHarness, _ *desktopViewer) {
				h.attach(t, "conn-2").hello(t, 1, h.token(t, relayOnlyTarget()))
			},
			rows: []string{"stream_started direct"}, requests: 2, keep: 1, cause: errDesktopAttachReplaced},
		{name: "the session closes",
			withdraw: func(_ *testing.T, h *desktopHarness, _ *desktopViewer) {
				h.mgr.CloseSession(desktopTestID, reasonRevoked)
			},
			rows: []string{"session_ended desktop operator_revoke"}, requests: 1, cause: errDesktopSessionClosed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				relays := &fakeRelays{answer: answer}
				h := startRelayHarness(t, relays, nil)
				v := h.attach(t, "conn-1")
				v.hello(t, 1, h.token(t, relayOnlyTarget()))
				synctest.Wait()
				if got := relays.requests(); len(got) != 1 {
					t.Fatalf("%d requests in flight, want 1", len(got))
				}

				tt.withdraw(t, h, v)
				h.requireRows(t, tt.rows...)
				v.requireClosed(t)
				h.screen.requireClosed(t, tt.keep)
				if got := relays.requests(); len(got) != tt.requests {
					t.Errorf("%d requests, want %d", len(got), tt.requests)
				}
				// In a bubble the clock stands while the test runs, so a request
				// that ended at its timeout took desktopRelayFetchTimeout.
				if _, took := relays.times(); len(took) == 0 || took[0] != 0 {
					t.Errorf("the withdrawn request took %v, want it to end at the withdrawal", took)
				}

				logs := redacted(h.logs.String())
				ended := h.logLines("desktop attach ended without a stream")
				if len(ended) != 1 || !strings.Contains(ended[0], "connection_id=conn-1 step=relays") ||
					!strings.Contains(ended[0], fmt.Sprintf("error=%q", tt.cause.Error())) {
					t.Errorf("the log does not tell once that conn-1 ended at step relays for %q:\n%s", tt.cause, logs)
				}
				for _, msg := range []string{"desktop relay offer fetched", "desktop relay offer unavailable"} {
					for _, line := range h.logLines(msg) {
						if strings.Contains(line, "connection_id=conn-1 ") {
							t.Errorf("the withdrawn fetch logs an outcome:\n%s", logs)
						}
					}
				}
			})
		})
	}
}

// What the attach does with each answer of the fetch: an offer hands its
// entries on, and every refusal leaves the attach without one after a single
// request, but for a 5xx other than 501 and a transport error, which get exactly
// one more. Each request ends after 5 s at the latest.
func TestDesktopSession_RelayFetchAnswers(t *testing.T) {
	offer := relayOfferOf(relayEntry(relayBridgeA), relayEntry(relayBridgeB))
	both := []string{relayBridgeA, relayBridgeB}
	for _, tt := range []struct {
		name     string
		answer   relayAnswer
		requests int
		// relays are the bridges Connect gets, and offered whether the attach
		// had an offer, though one without an entry.
		relays  []string
		offered bool
		// after is how long after the hello Connect began.
		after time.Duration
	}{
		{name: "200", answer: offer, requests: 1, relays: both, offered: true},
		{name: "relays []", answer: relayOfferOf(), requests: 1, offered: true},
		{name: "400 invalid_session_id", answer: relayRefusal(400, "invalid_session_id"), requests: 1},
		{name: "401 unauthorized", answer: relayRefusal(401, "unauthorized"), requests: 1},
		{name: "403 node_id_mismatch", answer: relayRefusal(403, "node_id_mismatch"), requests: 1},
		{name: "404 session_not_found", answer: relayRefusal(404, "session_not_found"), requests: 1},
		{name: "404 with another code", answer: relayRefusal(404, "not_found"), requests: 1},
		{name: "404 without a code", answer: relayRefusal(404, ""), requests: 1},
		{name: "409 session_already_revoked", answer: relayRefusal(409, "session_already_revoked"), requests: 1},
		{name: "501 desktop_relays_not_provisioned", answer: relayRefusal(501, "desktop_relays_not_provisioned"), requests: 1},
		{name: "the credential refused before a request",
			answer: func(context.Context, int) (*api.DesktopRelayOfferResponse, error) {
				return nil, api.ErrCredentialRefused
			}, requests: 1},
		{name: "500 internal", answer: relayRefusal(500, "internal"), requests: 2},
		{name: "503 from a gateway", answer: relayRefusal(503, ""), requests: 2},
		{name: "a transport error", answer: relayTransportError, requests: 2},
		{name: "500, then an offer", answer: relayFirstThen(relayRefusal(500, "internal"), offer), requests: 2, relays: both, offered: true},
		{name: "a transport error, then 404", answer: relayFirstThen(relayTransportError, relayRefusal(404, "session_not_found")), requests: 2},
		{name: "no answer", answer: relaySilence, requests: 2, after: 2 * desktopRelayFetchTimeout},
		{name: "no answer, then an offer", answer: relayFirstThen(relaySilence, offer), requests: 2, relays: both, offered: true,
			after: desktopRelayFetchTimeout},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				relays := &fakeRelays{answer: tt.answer}
				h := startRelayHarness(t, relays, nil)
				start := time.Now()
				var began atomic.Int64
				h.peer.connect = func(context.Context, *desktop.Negotiation) error {
					began.Store(int64(time.Since(start)))
					return nil
				}
				h.stream(t, "conn-1")
				// A request that gets no answer holds the attach up until it ends.
				time.Sleep(tt.after)
				h.requireRows(t, "stream_started direct")

				if got := relays.requests(); len(got) != tt.requests {
					t.Errorf("%d requests, want %d", len(got), tt.requests)
				}
				left, took := relays.times()
				if len(left) != len(took) {
					t.Fatalf("%d requests began and %d ended", len(left), len(took))
				}
				for i := range left {
					if left[i] != desktopRelayFetchTimeout || took[i] > desktopRelayFetchTimeout {
						t.Errorf("request %d had %v and took %v, want at most %v", i+1, left[i], took[i], desktopRelayFetchTimeout)
					}
				}
				if got := time.Duration(began.Load()); got != tt.after {
					t.Errorf("Connect began %v after the hello, want %v", got, tt.after)
				}
				if got := relayNodeIDs(h.peer.configs[0].Relays); !slices.Equal(got, tt.relays) {
					t.Errorf("Connect got the relays of %q, want %q", got, tt.relays)
				}

				logs := h.logs.String()
				msg := "desktop relay offer unavailable"
				if tt.offered {
					msg = "desktop relay offer fetched"
				}
				if lines := h.logLines(msg); len(lines) != 1 || !strings.Contains(lines[0], "level=DEBUG") ||
					!strings.Contains(lines[0], fmt.Sprintf("requests=%d", tt.requests)) {
					t.Errorf("the log does not tell the outcome once at Debug with requests=%d:\n%s", tt.requests, redacted(logs))
				}
				if strings.Contains(logs, relayCredentialMark) {
					t.Errorf("the log holds a credential:\n%s", redacted(logs))
				}
			})
		})
	}
}

// An attach whose token turned the direct path off and that has no relay to
// offer either is declined with no_path before ready: "no bridge relays" when
// the control plane offered no entry, "relay offer unavailable" when the node
// has no offer. The screen it opened is closed, and one row tells it.
func TestDesktopSession_DirectPathDisabledWithoutRelays(t *testing.T) {
	for _, tt := range []struct {
		name string
		// relays is the fetcher, none when nil.
		relays   *fakeRelays
		detail   string
		requests int
		// cause is what the Warn of the decline names, empty for an Info line.
		cause string
	}{
		{name: "an offer without an entry", relays: &fakeRelays{answer: relayOfferOf()},
			detail: api.DesktopNoPathNoBridgeRelays, requests: 1},
		{name: "500 twice", relays: &fakeRelays{answer: relayRefusal(500, "internal")},
			detail: api.DesktopNoPathOfferUnavailable, requests: 2, cause: "HTTP 500 (internal)"},
		{name: "404 session_not_found", relays: &fakeRelays{answer: relayRefusal(404, "session_not_found")},
			detail: api.DesktopNoPathOfferUnavailable, requests: 1, cause: "HTTP 404 (session_not_found)"},
		{name: "a transport error twice", relays: &fakeRelays{answer: relayTransportError},
			detail: api.DesktopNoPathOfferUnavailable, requests: 2, cause: "connection refused"},
		{name: "no fetcher", detail: api.DesktopNoPathOfferUnavailable, cause: errDesktopRelaysUnwired.Error()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := startRelayHarness(t, tt.relays, nil)
				v := h.attach(t, "conn-1")
				v.hello(t, 1, h.token(t, relayOnlyTarget()))

				// declined is the first message: no ready came before it.
				v.requireRead(t, declinedMessage(api.DesktopDeclineNoPath, tt.detail))
				v.requireClosed(t)
				row := "session_declined no_path: " + tt.detail
				h.requireRows(t, row)
				if len(h.peer.configs) != 0 {
					t.Error("Connect was called, which sends ready")
				}
				if h.screen.calls != 1 {
					t.Errorf("the screen was opened %d times, want once", h.screen.calls)
				}
				h.screen.requireClosed(t, 0)
				if tt.relays != nil {
					if got := tt.relays.requests(); len(got) != tt.requests {
						t.Errorf("%d requests, want %d", len(got), tt.requests)
					}
				}

				lines := h.logLines("desktop attach declined")
				level := "level=INFO"
				if tt.cause != "" {
					level = "level=WARN"
				}
				if len(lines) != 1 || !strings.Contains(lines[0], level) || !strings.Contains(lines[0], "reason=no_path") ||
					!strings.Contains(lines[0], tt.cause) {
					t.Errorf("the log does not tell the decline once at %s with %q:\n%s", level, tt.cause, redacted(h.logs.String()))
				}

				// A token that allows the direct path gets a stream.
				h.stream(t, "conn-2")
				h.requireRows(t, row, "stream_started direct")
			})
		})
	}
}

// An offer entry without urls, a username or a credential admits no viewer,
// and one without a node id names no bridge: each is dropped with one Warn that
// names what it lacks and holds no credential. An offer left without an entry
// counts as one the control plane sent without.
func TestDesktopSession_RelayEntries(t *testing.T) {
	lacking := func(nodeID string, drop func(*api.DesktopRelayOffer)) api.DesktopRelayOffer {
		e := relayEntry(nodeID)
		drop(&e)
		return e
	}
	dropped := []api.DesktopRelayOffer{
		lacking("0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c3", func(e *api.DesktopRelayOffer) { e.URLs = nil }),
		lacking("0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c4", func(e *api.DesktopRelayOffer) { e.URLs = []string{} }),
		lacking("0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c5", func(e *api.DesktopRelayOffer) { e.Username = "" }),
		lacking("0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c6", func(e *api.DesktopRelayOffer) { e.Credential = "" }),
		lacking("", func(*api.DesktopRelayOffer) {}),
	}
	missing := []string{
		"relay_node_id=0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c3 missing=urls",
		"relay_node_id=0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c4 missing=urls",
		"relay_node_id=0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c5 missing=username",
		"relay_node_id=0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c6 missing=credential",
		`relay_node_id="" missing=node_id`,
	}
	const droppedMsg = "desktop relay offer entry dropped"

	t.Run("dropped with a Warn each", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			entries := slices.Concat([]api.DesktopRelayOffer{relayEntry(relayBridgeA)}, dropped, []api.DesktopRelayOffer{relayEntry(relayBridgeB)})
			h := startRelayHarness(t, &fakeRelays{answer: relayOfferOf(entries...)}, nil)
			h.stream(t, "conn-1")
			h.requireRows(t, "stream_started direct")

			if got := relayNodeIDs(h.peer.configs[0].Relays); !slices.Equal(got, []string{relayBridgeA, relayBridgeB}) {
				t.Errorf("Connect got the relays of %q, want %q", got, []string{relayBridgeA, relayBridgeB})
			}
			logs := h.logs.String()
			lines := h.logLines(droppedMsg)
			if len(lines) != len(missing) {
				t.Fatalf("%d entries were dropped with a Warn, want %d:\n%s", len(lines), len(missing), redacted(logs))
			}
			for i, line := range lines {
				if !strings.Contains(line, "level=WARN") || !strings.Contains(line, missing[i]) {
					t.Errorf("Warn %d = %s, want one with %s", i+1, redacted(line), missing[i])
				}
			}
			if lines := h.logLines("desktop relay offer fetched"); len(lines) != 1 || !strings.Contains(lines[0], "entries=7 kept=2") {
				t.Errorf("the log does not count the entries kept:\n%s", redacted(logs))
			}
			if strings.Contains(logs, relayCredentialMark) {
				t.Errorf("the log holds a credential:\n%s", redacted(logs))
			}
		})
	})

	for _, tt := range []struct {
		name   string
		target map[string]any
		rows   []string
	}{
		{"every entry dropped, the direct path on", nil, []string{"stream_started direct"}},
		{"every entry dropped, the direct path off", relayOnlyTarget(), []string{"session_declined no_path: " + api.DesktopNoPathNoBridgeRelays}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := startRelayHarness(t, &fakeRelays{answer: relayOfferOf(dropped...)}, nil)
				h.attach(t, "conn-1").hello(t, 1, h.token(t, tt.target))
				h.requireRows(t, tt.rows...)
				for _, cfg := range h.peer.configs {
					if len(cfg.Relays) != 0 {
						t.Errorf("Connect got the relays of %q, want none", relayNodeIDs(cfg.Relays))
					}
				}
				if n := len(h.logLines(droppedMsg)); n != len(dropped) {
					t.Errorf("%d entries were dropped with a Warn, want %d", n, len(dropped))
				}
				if strings.Contains(h.logs.String(), relayCredentialMark) {
					t.Errorf("the log holds a credential:\n%s", redacted(h.logs.String()))
				}
			})
		})
	}
}

// Connect gets what the relayed path takes: the relays in the offer's order
// with the mesh addresses the pull names, whether the direct path is off, the
// node's mesh address and the deps' OpenPinhole itself.
func TestDesktopSession_PassesRelaysToConnect(t *testing.T) {
	offer := relayOfferOf(relayEntry(relayBridgeA), relayEntry(relayBridgeB))
	for _, tt := range []struct {
		name               string
		target             map[string]any
		directPathDisabled bool
	}{
		{"the direct path off", relayOnlyTarget(), true},
		{"the direct path on", nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pinholes := &pinholeRecorder{}
				h := startRelayHarness(t, &fakeRelays{answer: offer}, func(d *DesktopSessionDeps) { d.OpenPinhole = pinholes.open })
				h.stun = []string{"stun.example.net:3478"}
				h.attach(t, "conn-1").hello(t, 1, h.token(t, tt.target))
				h.requireRows(t, "stream_started direct")

				cfg := h.peer.configs[0]
				want := []desktop.Relay{
					{NodeID: relayBridgeA, MeshAddr: relayBridgeAMeshAddr, URLs: relayURLs, Username: relayUsername, Credential: relayCredential(relayBridgeA)},
					{NodeID: relayBridgeB, URLs: relayURLs, Username: relayUsername, Credential: relayCredential(relayBridgeB)},
				}
				if !relaysEqual(cfg.Relays, want) {
					// desktop.Relay prints without its credential.
					t.Errorf("Connect got the relays %v, want %v, or a credential differs", cfg.Relays, want)
				}
				if cfg.DirectPathDisabled != tt.directPathDisabled || cfg.MeshAddr != relayNodeMeshAddr ||
					cfg.MeshInterface != "plexd0" || !slices.Equal(cfg.STUNServers, h.stun) {
					t.Errorf("Connect got DirectPathDisabled %v, MeshAddr %v, MeshInterface %q and the STUN servers %q, want %v, %v, plexd0 and %q",
						cfg.DirectPathDisabled, cfg.MeshAddr, cfg.MeshInterface, cfg.STUNServers, tt.directPathDisabled, relayNodeMeshAddr, h.stun)
				}

				// The OpenPinhole Connect got is the deps' own.
				if cfg.OpenPinhole == nil {
					t.Fatal("Connect got no OpenPinhole")
				}
				closePinhole, err := cfg.OpenPinhole(netip.MustParseAddrPort("10.99.0.1:40000"), relayBridgeAMeshAddr)
				if err != nil {
					t.Fatalf("OpenPinhole = %v", err)
				}
				closePinhole()
				if opened, closes, _ := pinholes.state(); !slices.Equal(opened, []string{"10.99.0.1:40000 -> 10.99.0.2"}) || !slices.Equal(closes, []int{1}) {
					t.Errorf("the deps' OpenPinhole opened %q and closed them %v times, want the one Connect asked for, closed once", opened, closes)
				}
			})
		})
	}

	// Without the lookups the relays have no mesh address, and neither has the
	// node: the stream offers no pinhole and, with the direct path on, no
	// relayed path either.
	t.Run("without the lookups", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := startRelayHarness(t, &fakeRelays{answer: offer}, func(d *DesktopSessionDeps) {
				d.PeerMeshAddr, d.MeshAddr, d.OpenPinhole = nil, nil, nil
			})
			h.stream(t, "conn-1")
			h.requireRows(t, "stream_started direct")
			cfg := h.peer.configs[0]
			if got := relayNodeIDs(cfg.Relays); !slices.Equal(got, []string{relayBridgeA, relayBridgeB}) {
				t.Errorf("Connect got the relays of %q, want both", got)
			}
			for _, r := range cfg.Relays {
				if r.MeshAddr.IsValid() {
					t.Errorf("the relay of %s has the mesh address %v, want none", r.NodeID, r.MeshAddr)
				}
			}
			if cfg.MeshAddr.IsValid() || cfg.OpenPinhole != nil {
				t.Errorf("Connect got MeshAddr %v and an OpenPinhole %v, want neither", cfg.MeshAddr, cfg.OpenPinhole != nil)
			}
		})
	})
}

// relaysEqual reports whether got and want hold the same relays, credentials
// included, without printing a credential.
func relaysEqual(got, want []desktop.Relay) bool {
	return slices.EqualFunc(got, want, func(a, b desktop.Relay) bool {
		return a.NodeID == b.NodeID && a.MeshAddr == b.MeshAddr && slices.Equal(a.URLs, b.URLs) &&
			a.Username == b.Username && a.Credential == b.Credential
	})
}

// The stream_started row names the path the stream runs over: relay with the
// bridge's node id, direct without one.
func TestDesktopSession_StreamStartedNamesThePath(t *testing.T) {
	for _, tt := range []struct {
		name, path, relayNodeID string
		row, logs               string
	}{
		{"relay", api.DesktopPathRelay, relayBridgeA, "stream_started relay via " + relayBridgeA, "path=relay relay_node_id=" + relayBridgeA},
		{"direct", api.DesktopPathDirect, "", "stream_started direct", "path=direct"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := startDesktopHarness(t, nil)
				h.peer.path, h.peer.relayNodeID = tt.path, tt.relayNodeID
				h.stream(t, "conn-1")
				h.requireRows(t, tt.row)
				lines := h.logLines("desktop stream started")
				if len(lines) != 1 || !strings.Contains(lines[0], tt.logs) ||
					(tt.relayNodeID == "" && strings.Contains(lines[0], "relay_node_id")) {
					t.Errorf("the log does not name the path as %q:\n%s", tt.logs, h.logs)
				}
			})
		})
	}
}

// An attach whose stream found no path, because ICE failed after the answer or
// was still checking at the limit, or because the relayed path it depends on
// could not be offered, is declined with no_path and one row. One that ended
// meanwhile posts no row, as a viewer that left or never answered does not.
func TestDesktopSession_NoPath(t *testing.T) {
	failed := func(after time.Duration, step string, cause error) func(context.Context, *desktop.Negotiation) error {
		return func(context.Context, *desktop.Negotiation) error {
			time.Sleep(after)
			return fmt.Errorf("%w: %s: %w", desktop.ErrNoPath, step, cause)
		}
	}
	for _, tt := range []struct {
		name    string
		connect func(context.Context, *desktop.Negotiation) error
		after   time.Duration
		step    string
	}{
		{"ICE failed", failed(15*time.Second, "waiting for ICE", errors.New("the connection to the viewer failed")),
			15 * time.Second, "waiting for ICE"},
		{"still checking at the limit", failed(30*time.Second, "waiting for ICE", errors.New("no connection within 30s")),
			30 * time.Second, "waiting for ICE"},
		{"no mesh socket", failed(0, "mesh socket", errors.New("the node has no mesh address")), 0, "mesh socket"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := startDesktopHarness(t, nil)
				h.peer.connect = tt.connect
				start := time.Now()
				v := h.attach(t, "conn-1")
				v.hello(t, 1, h.token(t, nil))

				v.requireRead(t, declinedMessage(api.DesktopDeclineNoPath, api.DesktopNoPathNoCandidatePair))
				if got := time.Since(start); got != tt.after {
					t.Errorf("declined after %v, want %v", got, tt.after)
				}
				v.requireClosed(t)
				row := "session_declined no_path: " + api.DesktopNoPathNoCandidatePair
				h.requireRows(t, row)
				h.screen.requireClosed(t, 0)
				lines := h.logLines("desktop attach declined")
				if len(lines) != 1 || !strings.Contains(lines[0], "level=WARN") || !strings.Contains(lines[0], "reason=no_path") ||
					!strings.Contains(lines[0], tt.step) || h.logged("desktop attach ended without a stream") != 0 {
					t.Errorf("the log does not tell the decline once with its step %q:\n%s", tt.step, h.logs)
				}

				// The session serves the next attach.
				h.peer.connect = nil
				h.stream(t, "conn-2")
				h.requireRows(t, row, "stream_started direct")
			})
		})
	}

	noPath := fmt.Errorf("%w: waiting for ICE: %w", desktop.ErrNoPath, context.Canceled)
	t.Run("the session closed meanwhile", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := startDesktopHarness(t, nil)
			h.peer.connect = func(ctx context.Context, _ *desktop.Negotiation) error { <-ctx.Done(); return noPath }
			v := h.stream(t, "conn-1")
			h.mgr.CloseSession(desktopTestID, reasonRevoked)
			h.requireRows(t, "session_ended desktop operator_revoke")
			for line := range v.lines {
				t.Errorf("the viewer of a closed session read %s", line)
			}
		})
	})
	t.Run("a newer attach took its place", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := startDesktopHarness(t, nil)
			var calls atomic.Int32
			h.peer.connect = func(ctx context.Context, _ *desktop.Negotiation) error {
				if calls.Add(1) == 1 {
					<-ctx.Done()
					return noPath
				}
				return nil
			}
			first := h.stream(t, "conn-1")
			h.stream(t, "conn-2")
			h.requireRows(t, "stream_started direct")
			for line := range first.lines {
				t.Errorf("the viewer of the replaced attach read %s", line)
			}
			if h.logged("desktop attach declined") != 0 {
				t.Errorf("the replaced attach was declined:\n%s", h.logs)
			}
		})
	})
}

// A no_path row the control plane refuses is logged once and not posted
// again, whether the attach was declined before ready or after it.
func TestDesktopSession_NoPathRowRefused(t *testing.T) {
	for _, tt := range []struct {
		name   string
		detail string
		setup  func(t *testing.T) (*desktopHarness, map[string]any)
	}{
		{"after ready", api.DesktopNoPathNoCandidatePair, func(t *testing.T) (*desktopHarness, map[string]any) {
			h := startDesktopHarness(t, nil)
			h.peer.connect = func(context.Context, *desktop.Negotiation) error {
				return fmt.Errorf("%w: waiting for ICE: the connection to the viewer failed", desktop.ErrNoPath)
			}
			return h, nil
		}},
		{"before ready", api.DesktopNoPathNoBridgeRelays, func(t *testing.T) (*desktopHarness, map[string]any) {
			return startRelayHarness(t, &fakeRelays{answer: relayOfferOf()}, nil), relayOnlyTarget()
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h, target := tt.setup(t)
				h.rows.answer = func(_ context.Context, row api.DesktopActivity) error {
					if row.Phase == api.DesktopPhaseSessionDeclined {
						return &api.APIError{StatusCode: 400, Code: "invalid_session_activity", Message: "decline_reason is not one of the reasons"}
					}
					return nil
				}
				v := h.attach(t, "conn-1")
				v.hello(t, 1, h.token(t, target))
				v.requireRead(t, declinedMessage(api.DesktopDeclineNoPath, tt.detail))
				row := "session_declined no_path: " + tt.detail
				h.requireRows(t, row)
				time.Sleep(time.Minute)
				h.requireRows(t, row)

				const failed = "desktop session row failed; it is not posted again"
				lines := h.logLines(failed)
				if len(lines) != 1 || !strings.Contains(lines[0], "level=WARN") || !strings.Contains(lines[0], "phase=session_declined") ||
					!strings.Contains(lines[0], "invalid_session_activity") {
					t.Errorf("the refusal is not logged once at Warn:\n%s", redacted(h.logs.String()))
				}
				if h.mgr.ActiveCount() != 1 {
					t.Error("the refused row ended the session")
				}
			})
		})
	}
}

// loopbackMeshInterface returns lo once a socket bound to it opened, as the
// mesh socket of the relayed path is bound to the mesh interface. A Linux
// kernel before 5.7 asks for CAP_NET_RAW for that, and the test is skipped.
func loopbackMeshInterface(t *testing.T) string {
	t.Helper()
	lc := net.ListenConfig{Control: ifbind.Control("lo")}
	socket, err := lc.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if errors.Is(err, syscall.EPERM) {
		t.Skipf("bind a socket to lo: %v; a Linux kernel before 5.7 asks for CAP_NET_RAW", err)
	}
	if err != nil {
		t.Fatalf("bind a socket to lo: %v", err)
	}
	_ = socket.Close()
	return "lo"
}

// realConnectHarness is a desktop harness whose streams desktop.Connect sets
// up, with lo as the mesh interface and meshAddr as the node's mesh address. Its
// relay offer names relayBridgeA at 127.0.0.2, and pinholes opens the pinholes.
// It runs in real time: pion's sockets never leave a synctest bubble idle.
func realConnectHarness(t *testing.T, pinholes *pinholeRecorder, meshAddr netip.Addr) *desktopHarness {
	t.Helper()
	iface := loopbackMeshInterface(t)
	h := newDesktopHarness(t, Config{})
	h.mgr.meshIface = iface
	deps := h.mgr.desktopDeps
	deps.Connect = desktop.Connect
	deps.Relays = &fakeRelays{journal: h.journal, answer: relayOfferOf(relayEntry(relayBridgeA))}
	deps.PeerMeshAddr = func(nodeID string) netip.Addr {
		if nodeID == relayBridgeA {
			return netip.MustParseAddr("127.0.0.2")
		}
		return netip.Addr{}
	}
	deps.MeshAddr = func() netip.Addr { return meshAddr }
	deps.OpenPinhole = pinholes.open
	h.mgr.SetDesktopSessionDeps(deps)
	h.d.Handle(context.Background(), sessionsSnapshot(desktopEntry(desktopTestID, time.Now().Add(20*time.Minute))))
	if h.mgr.ActiveCount() != 1 {
		t.Fatalf("ActiveCount() = %d, want 1\n%s", h.mgr.ActiveCount(), redacted(h.logs.String()))
	}
	return h
}

// next returns the next message the node sent, and its type, "closed" when the
// node closed the connection. It prints neither: a ready holds the credentials
// of the relay offer.
func (v *desktopViewer) next(t *testing.T) (typ, line string) {
	t.Helper()
	select {
	case line, ok := <-v.lines:
		if !ok {
			return "closed", ""
		}
		var msg struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal([]byte(line), &msg); err != nil {
			t.Fatalf("the node sent a line that is no message: %v", err)
		}
		return msg.Type, line
	case <-time.After(30 * time.Second):
		t.Fatal("the node sent nothing for 30s")
		return "", ""
	}
}

// requireReadyOfRelay fails the test unless line is the ready of the real
// harness's offer: the relayed path alone, through relayBridgeA's TURN server.
// It prints no credential.
func requireReadyOfRelay(t *testing.T, line string) {
	t.Helper()
	var ready struct {
		ICEServers []struct {
			URLs       []string `json:"urls"`
			Username   string   `json:"username"`
			Credential string   `json:"credential"`
		} `json:"ice_servers"`
		Paths []string `json:"paths"`
	}
	if err := json.Unmarshal([]byte(line), &ready); err != nil {
		t.Fatalf("decode ready: %v", err)
	}
	if !slices.Equal(ready.Paths, []string{api.DesktopPathRelay}) {
		t.Errorf("ready offers the paths %q, want %q", ready.Paths, []string{api.DesktopPathRelay})
	}
	if len(ready.ICEServers) != 1 || !slices.Equal(ready.ICEServers[0].URLs, relayURLs) ||
		ready.ICEServers[0].Username != relayUsername || ready.ICEServers[0].Credential != relayCredential(relayBridgeA) {
		t.Errorf("ready names %d ICE servers, want relayBridgeA's TURN server alone with its username and credential", len(ready.ICEServers))
	}
}

// The pinholes of the relayed path, with the real desktop.Connect: the one
// toward the offered bridge is open before the viewer reads ready, and closed
// when the attach ends without a stream. The decline of an attach that found no
// path leaves none open. desktop's TestPeer_Pinholes and TestPeer_NoPath pin
// the closes at the end of a stream and before a no_path decline after ready,
// which need a viewer that answers.
func TestDesktopSession_PinholesOpenBeforeReadyAndCloseAtEveryEnd(t *testing.T) {
	nodeAddr := netip.MustParseAddr("127.0.0.1")

	// requireOpenAtReady reads ready and fails the test unless exactly one
	// pinhole, toward the bridge, was open by then.
	requireOpenAtReady := func(t *testing.T, h *desktopHarness, v *desktopViewer, pinholes *pinholeRecorder) {
		t.Helper()
		typ, line := v.next(t)
		opened, closes, _ := pinholes.state()
		if typ != "ready" {
			t.Fatalf("the viewer read %s first, want ready:\n%s", typ, redacted(h.logs.String()))
		}
		if len(opened) != 1 || !strings.HasSuffix(opened[0], " -> 127.0.0.2") || closes[0] != 0 {
			t.Fatalf("pinholes when the viewer read ready = %q, closed %v times, want one open toward 127.0.0.2", opened, closes)
		}
		requireReadyOfRelay(t, line)
	}
	// requireClosedOnce fails the test unless the one pinhole closed once, and
	// its socket with it.
	requireClosedOnce := func(t *testing.T, pinholes *pinholeRecorder) {
		t.Helper()
		opened, closes, locals := pinholes.state()
		if len(opened) != 1 || closes[0] != 1 {
			t.Fatalf("pinholes = %q, closed %v times, want one, closed once", opened, closes)
		}
		// The mesh socket closed with the pinhole: its port binds again.
		again, err := net.ListenPacket("udp4", locals[0].String())
		if err != nil {
			t.Errorf("the mesh socket %s is still open: %v", locals[0], err)
			return
		}
		_ = again.Close()
	}

	t.Run("opened before ready, closed when the viewer leaves", func(t *testing.T) {
		pinholes := &pinholeRecorder{}
		h := realConnectHarness(t, pinholes, nodeAddr)
		v := h.attach(t, "conn-1")
		v.hello(t, 1, h.token(t, relayOnlyTarget()))
		requireOpenAtReady(t, h, v, pinholes)

		v.conn.Close()
		waitForCondition(t, 30*time.Second, func() bool { return h.logged("desktop attach ended without a stream") == 1 })
		requireClosedOnce(t, pinholes)
		if rows := h.journal.rows(); len(rows) != 0 {
			t.Errorf("rows = %q, want none", rows)
		}
		h.screen.requireClosed(t, 0)
		if strings.Contains(h.logs.String(), relayCredentialMark) {
			t.Errorf("the log holds a credential:\n%s", redacted(h.logs.String()))
		}
	})

	t.Run("opened before ready, closed when the session closes", func(t *testing.T) {
		pinholes := &pinholeRecorder{}
		h := realConnectHarness(t, pinholes, nodeAddr)
		v := h.attach(t, "conn-1")
		v.hello(t, 1, h.token(t, relayOnlyTarget()))
		requireOpenAtReady(t, h, v, pinholes)

		// The close waits for the attach, which let go of its pinhole first.
		h.mgr.CloseSession(desktopTestID, reasonRevoked)
		requireClosedOnce(t, pinholes)
		if rows := h.journal.rows(); !slices.Equal(rows, []string{"session_ended desktop operator_revoke"}) {
			t.Errorf("rows = %q, want the session_ended one alone", rows)
		}
		h.screen.requireClosed(t, 0)
	})

	// Without a mesh address the relay-only attach has no socket to offer: it
	// is declined before ready, and no pinhole was ever opened.
	t.Run("none when declined for want of a mesh socket", func(t *testing.T) {
		pinholes := &pinholeRecorder{}
		h := realConnectHarness(t, pinholes, netip.Addr{})
		v := h.attach(t, "conn-1")
		v.hello(t, 1, h.token(t, relayOnlyTarget()))
		if typ, line := v.next(t); line != declinedMessage(api.DesktopDeclineNoPath, api.DesktopNoPathNoCandidatePair) {
			t.Errorf("the viewer read a %s first, want the no_path decline", typ)
		}
		if typ, _ := v.next(t); typ != "closed" {
			t.Errorf("after the decline the viewer read a %s, want the connection closed", typ)
		}
		row := "session_declined no_path: " + api.DesktopNoPathNoCandidatePair
		waitForCondition(t, 30*time.Second, func() bool { return slices.Equal(h.journal.rows(), []string{row}) })
		if opened, _, _ := pinholes.state(); pinholes.asked != 0 || len(opened) != 0 {
			t.Errorf("pinholes = %q, want none", opened)
		}
		h.screen.requireClosed(t, 0)
	})
}

// A pinhole the firewall refuses costs a Warn that names the bridge's address,
// and the attach goes on to ready all the same.
func TestDesktopSession_FailedPinholeWarnsAndGoesOn(t *testing.T) {
	pinholes := &pinholeRecorder{fail: errors.New("policy: pinhole: the backend refused the rules")}
	h := realConnectHarness(t, pinholes, netip.MustParseAddr("127.0.0.1"))
	v := h.attach(t, "conn-1")
	v.hello(t, 1, h.token(t, relayOnlyTarget()))
	typ, line := v.next(t)
	if typ != "ready" {
		t.Fatalf("the viewer read %s first, want ready:\n%s", typ, redacted(h.logs.String()))
	}
	requireReadyOfRelay(t, line)

	var warnings []string
	for l := range strings.SplitSeq(h.logs.String(), "\n") {
		if strings.Contains(l, "level=WARN") {
			warnings = append(warnings, l)
		}
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "opened no pinhole toward a bridge") ||
		!strings.Contains(warnings[0], "remote=127.0.0.2") || !strings.Contains(warnings[0], "the backend refused the rules") {
		t.Errorf("warnings = %q, want one that names the remote address 127.0.0.2", redacted(strings.Join(warnings, "\n")))
	}
	v.conn.Close()
	waitForCondition(t, 30*time.Second, func() bool { return h.logged("desktop attach ended without a stream") == 1 })
}
