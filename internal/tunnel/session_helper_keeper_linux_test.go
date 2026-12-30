//go:build linux && (amd64 || arm64)

package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/frame"
)

// keeperWait bounds every wait of these tests for something the keeper does.
const keeperWait = 5 * time.Second

// keeperUnitCommand is the command line the keeper tests configure for the
// unit.
var keeperUnitCommand = []string{"/usr/local/bin/plexd", "desktop-agent", "--new-desktop"}

// keeperRig runs a desktopKeeper with the seams of a test: a passwd fixture with
// alice, bob and toor, a second name of user id 0, a keeper directory under
// /tmp, a peer that is root, signals from a channel, and a start that hands the
// test the agent's end of the unit's standard input as a keeperFakeAgent.
type keeperRig struct {
	t       *testing.T
	priv    ed25519.PrivateKey
	keys    []ed25519.PublicKey
	k       *desktopKeeper
	parent  string
	dir     string
	logs    *syncBuffer
	signals chan os.Signal
	agents  chan *keeperFakeAgent
	peer    atomic.Uint32
	done    chan error

	mu       sync.Mutex
	specs    []desktopUnitSpec
	started  []*keeperFakeAgent
	finished bool
	// startErr is what the start returns, after the agent ran; startHolds
	// makes it wait for its context instead.
	startErr   error
	startHolds bool
	// beforeReturn plays the agent before the start returns, as an agent can
	// speak before systemd reports its job done.
	beforeReturn func(a *keeperFakeAgent)
	// killGate holds the unit's Kill until it is closed.
	killGate chan struct{}
}

func newKeeperRig(t *testing.T) *keeperRig {
	t.Helper()
	pub, priv := newSigningKey(t)
	parent, err := os.MkdirTemp("/tmp", "plexd-k")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// A test may have taken the rights away.
		_ = os.Chmod(parent, 0o700)
		os.RemoveAll(parent)
	})
	passwd := filepath.Join(parent, "passwd")
	entries := "root:x:0:0:root:/root:/bin/sh\nalice:x:2001:2001:alice:/home/alice:/bin/sh\nbob:x:2002:2002:bob:/home/bob:/bin/sh\ntoor:x:0:0:toor:/root:/bin/sh\n"
	if err := os.WriteFile(passwd, []byte(entries), 0o644); err != nil {
		t.Fatal(err)
	}
	r := &keeperRig{
		t:       t,
		priv:    priv,
		keys:    []ed25519.PublicKey{pub},
		parent:  parent,
		dir:     filepath.Join(parent, "desktops"),
		logs:    &syncBuffer{},
		signals: make(chan os.Signal, 1),
		agents:  make(chan *keeperFakeAgent, 4),
		done:    make(chan error, 1),
	}
	cfg := HelperDesktopConfig{Allowed: true, NewDesktopSession: NewDesktopSessionGNOME, DesktopUnitCommand: keeperUnitCommand}
	k := newDesktopKeeper(r.keys, cfg, slog.New(slog.NewTextHandler(r.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	k.lookup = passwdFixtureLookup(passwd)
	k.start = r.start
	k.dir = r.dir
	k.peerUID = func(*net.UnixConn) (uint32, error) { return r.peer.Load(), nil }
	k.signals = r.signals
	r.k = k
	return r
}

// token returns a desktop token of session sessionID for mode and user, which
// expires at exp, or in ten minutes when exp is zero.
func (r *keeperRig) token(sessionID, mode, user string, exp time.Time) string {
	r.t.Helper()
	claims := desktopClaims(sessionID)
	claims["target"] = map[string]any{"kind": "desktop", "mode": mode, "user": user}
	if !exp.IsZero() {
		claims["exp"] = exp.Unix()
	}
	return desktopToken(r.t, r.priv, claims)
}

// aliceToken is a token for alice's new desktop of session sess-1.
func (r *keeperRig) aliceToken() string {
	return r.token("sess-1", api.DesktopModeNewDesktop, "alice", time.Time{})
}

// superuserDeniedToken is a token for user's new desktop of session sess-1 that
// denies the superuser.
func (r *keeperRig) superuserDeniedToken(user string) string {
	r.t.Helper()
	claims := desktopClaims("sess-1")
	claims["target"] = map[string]any{"kind": "desktop", "mode": api.DesktopModeNewDesktop, "user": user, "superuser_denied": true}
	return desktopToken(r.t, r.priv, claims)
}

// socket is the path of the keeper socket of sess-1.
func (r *keeperRig) socket() string { return desktopKeeperSocket(r.dir, "sess-1") }

// run starts the keeper on the first attach of sess-1 with token, which
// runDesktopHelper verified, and behind, the messages that came with the
// request. It returns plexd's end of the first attach.
func (r *keeperRig) run(token string, behind ...keeperFrame) *keeperPlexd {
	r.t.Helper()
	claims, err := VerifyDesktopSessionToken(token, r.keys, "sess-1", time.Now())
	if err != nil {
		r.t.Fatal(err)
	}
	plexdEnd, helperEnd := keeperConnPair(r.t)
	req := decodedLaunchRequest{
		LaunchRequest: LaunchRequest{Version: launchRequestVersion, SessionID: "sess-1", Token: token, Mode: LaunchModeDesktop},
		rest:          keeperEncode(r.t, behind...),
	}
	go func() {
		err := r.k.run(helperEnd, req, claims)
		// RunSessionHelper's caller closes the connection, as the helper
		// process ends.
		helperEnd.Close()
		r.done <- err
	}()
	r.t.Cleanup(r.stop)
	return newKeeperPlexd(r.t, plexdEnd)
}

// stop ends a keeper the test left running, and closes every agent.
func (r *keeperRig) stop() {
	r.mu.Lock()
	finished := r.finished
	r.mu.Unlock()
	if !finished {
		select {
		case r.signals <- syscall.SIGTERM:
		default:
		}
		select {
		case <-r.done:
		case <-time.After(keeperWait + r.k.stopGrace):
			r.t.Error("the keeper did not end after SIGTERM")
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range r.started {
		a.close()
	}
}

// wait waits for run to return, and returns its error.
func (r *keeperRig) wait() error {
	r.t.Helper()
	select {
	case err := <-r.done:
		r.mu.Lock()
		r.finished = true
		r.mu.Unlock()
		return err
	case <-time.After(keeperWait + r.k.stopGrace):
		r.t.Fatal("the keeper did not end")
		return nil
	}
}

// start is the keeper's start seam.
func (r *keeperRig) start(ctx context.Context, spec desktopUnitSpec) (*desktopUnit, error) {
	r.mu.Lock()
	r.specs = append(r.specs, spec)
	startErr, holds, before, gate := r.startErr, r.startHolds, r.beforeReturn, r.killGate
	r.mu.Unlock()
	if holds {
		<-ctx.Done()
		return nil, fmt.Errorf("tunnel: desktop unit: %w", ctx.Err())
	}
	fc, err := net.FileConn(spec.Stdin)
	if err != nil {
		return nil, err
	}
	a := newKeeperFakeAgent(fc.(*net.UnixConn))
	a.t, a.gate = r.t, gate
	r.mu.Lock()
	r.started = append(r.started, a)
	r.mu.Unlock()
	if before != nil {
		before(a)
	}
	if startErr != nil {
		a.leave()
		return nil, startErr
	}
	r.agents <- a
	return &desktopUnit{Name: "plexd-desktop-7.service", PID: 4242, Session: "c7", Scope: "session-c7.scope", kill: a.kill, exited: a.exited}, nil
}

// startSpecs returns the specs the keeper started units with.
func (r *keeperRig) startSpecs() []desktopUnitSpec {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]desktopUnitSpec(nil), r.specs...)
}

// agent returns the agent of the unit the keeper started.
func (r *keeperRig) agent() *keeperFakeAgent {
	r.t.Helper()
	select {
	case a := <-r.agents:
		return a
	case <-time.After(keeperWait):
		r.t.Fatal("the keeper started no unit")
		return nil
	}
}

// open starts the keeper for alice, has the agent open the desktop and makes
// the first attach current. It returns the first attach and the agent, which
// read Opened and Start.
func (r *keeperRig) open() (*keeperPlexd, *keeperFakeAgent) {
	r.t.Helper()
	first := r.run(r.aliceToken(), keeperFrame{typ: frame.Start})
	a := r.agent()
	a.open()
	first.want(frame.Opened)
	a.want(frame.Start)
	return first, a
}

// attach attaches to the keeper socket with token, sending behind with the
// request, and returns plexd's end once Opened arrived.
func (r *keeperRig) attach(token string, behind ...keeperFrame) *keeperPlexd {
	r.t.Helper()
	p := r.dial(LaunchRequest{Version: launchRequestVersion, SessionID: "sess-1", Token: token, Mode: LaunchModeDesktop}, behind...)
	p.want(frame.Opened)
	return p
}

// dial sends req and behind to the keeper socket and returns plexd's end.
func (r *keeperRig) dial(req LaunchRequest, behind ...keeperFrame) *keeperPlexd {
	r.t.Helper()
	conn := r.request(req, behind...)
	return newKeeperPlexd(r.t, conn)
}

// request sends req and behind to the keeper socket in one write.
func (r *keeperRig) request(req LaunchRequest, behind ...keeperFrame) *net.UnixConn {
	r.t.Helper()
	line, err := json.Marshal(req)
	if err != nil {
		r.t.Fatal(err)
	}
	return r.requestLine(append(append(line, '\n'), keeperEncode(r.t, behind...)...))
}

// requestLine sends raw to the keeper socket.
func (r *keeperRig) requestLine(raw []byte) *net.UnixConn {
	r.t.Helper()
	c, err := net.Dial("unix", r.socket())
	if err != nil {
		r.t.Fatal(err)
	}
	conn := c.(*net.UnixConn)
	r.t.Cleanup(func() { conn.Close() })
	if _, err := conn.Write(raw); err != nil {
		r.t.Fatal(err)
	}
	return conn
}

// answer reads what the keeper answers on conn until it closes the connection.
func (r *keeperRig) answer(conn *net.UnixConn) []byte {
	r.t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(keeperWait))
	raw, err := io.ReadAll(conn)
	if err != nil {
		r.t.Fatalf("read the answer: %v (read %q)", err, raw)
	}
	return raw
}

// refusal returns the refusal of a request.
func (r *keeperRig) refusal(req LaunchRequest) string {
	r.t.Helper()
	return keeperRefusalOf(r.t, r.answer(r.request(req)))
}

// decline returns the only message of the answer to a request, an Ended.
func (r *keeperRig) decline(req LaunchRequest) frame.End {
	r.t.Helper()
	raw := r.answer(r.request(req))
	t, payload, err := frame.Read(bytes.NewReader(raw))
	if err != nil || t != frame.Ended {
		r.t.Fatalf("answer = %q, want an Ended message", raw)
	}
	var end frame.End
	if err := json.Unmarshal(payload, &end); err != nil {
		r.t.Fatal(err)
	}
	if rest := raw[5+len(payload):]; len(rest) != 0 {
		r.t.Errorf("the answer goes on after its Ended: %q", rest)
	}
	return end
}

// end sends an end request, of no session, and returns its connection.
func (r *keeperRig) end() *net.UnixConn {
	r.t.Helper()
	return r.request(LaunchRequest{Version: launchRequestVersion, Mode: LaunchModeDesktopEnd})
}

// wantGone checks that the keeper took its socket away.
func (r *keeperRig) wantGone() {
	r.t.Helper()
	if _, err := os.Lstat(r.socket()); !errors.Is(err, os.ErrNotExist) {
		r.t.Errorf("the keeper socket is still there: %v", err)
	}
}

func keeperRefusalOf(t *testing.T, raw []byte) string {
	t.Helper()
	var resp helperResponse
	if err := json.Unmarshal(bytes.TrimSuffix(raw, []byte("\n")), &resp); err != nil {
		t.Fatalf("answer = %q, want a refusal line", raw)
	}
	return resp.Error
}

// keeperFrame is one message.
type keeperFrame struct {
	typ     frame.Type
	payload []byte
}

func keeperEncode(t *testing.T, msgs ...keeperFrame) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := frame.NewWriter(&buf)
	for _, m := range msgs {
		if err := w.Write(m.typ, m.payload); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func keeperKeyFrame(data string) keeperFrame {
	return keeperFrame{typ: frame.Frame, payload: frame.EncodeFrame(true, time.Second, []byte(data))}
}

func keeperDeltaFrame(data string) keeperFrame {
	return keeperFrame{typ: frame.Frame, payload: frame.EncodeFrame(false, time.Second, []byte(data))}
}

func keeperBitrate(kbps int) keeperFrame {
	return keeperFrame{typ: frame.Bitrate, payload: frame.EncodeBitrate(kbps)}
}

func keeperEndFrame(t *testing.T, end frame.End) keeperFrame {
	t.Helper()
	payload, err := json.Marshal(end)
	if err != nil {
		t.Fatal(err)
	}
	return keeperFrame{typ: frame.Ended, payload: payload}
}

// keeperConnPair returns the two ends of a fresh connection.
func keeperConnPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	local, remote, err := newSocketpair()
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	defer remote.Close()
	a, err := net.FileConn(local)
	if err != nil {
		t.Fatal(err)
	}
	b, err := net.FileConn(remote)
	if err != nil {
		a.Close()
		t.Fatal(err)
	}
	return a.(*net.UnixConn), b.(*net.UnixConn)
}

// keeperReader hands over the messages read from a connection, and closes msgs
// once the connection ended; err says how.
type keeperReader struct {
	t    *testing.T
	name string
	msgs chan keeperFrame
	mu   sync.Mutex
	err  error
	quit chan struct{}
}

func newKeeperReader(t *testing.T, name string, conn net.Conn) *keeperReader {
	rd := &keeperReader{t: t, name: name, msgs: make(chan keeperFrame, 64), quit: make(chan struct{})}
	go func() {
		defer close(rd.msgs)
		br := bufio.NewReader(conn)
		for {
			typ, payload, err := frame.Read(br)
			if err != nil {
				rd.mu.Lock()
				rd.err = err
				rd.mu.Unlock()
				return
			}
			select {
			case rd.msgs <- keeperFrame{typ: typ, payload: payload}:
			case <-rd.quit:
				return
			}
		}
	}()
	return rd
}

// next returns the next message.
func (rd *keeperReader) next() keeperFrame {
	rd.t.Helper()
	select {
	case m, ok := <-rd.msgs:
		if !ok {
			rd.mu.Lock()
			err := rd.err
			rd.mu.Unlock()
			rd.t.Fatalf("%s: the connection ended (%v), want another message", rd.name, err)
		}
		return m
	case <-time.After(keeperWait):
		rd.t.Fatalf("%s: no message within %s", rd.name, keeperWait)
		return keeperFrame{}
	}
}

// want returns the payload of the next message, which must be of type typ.
func (rd *keeperReader) want(typ frame.Type) []byte {
	rd.t.Helper()
	m := rd.next()
	if m.typ != typ {
		rd.t.Fatalf("%s: read %q (%q), want %q", rd.name, rune(m.typ), m.payload, rune(typ))
	}
	return m.payload
}

// wantMessage checks that the next message is m.
func (rd *keeperReader) wantMessage(m keeperFrame) {
	rd.t.Helper()
	if got := rd.next(); got.typ != m.typ || !bytes.Equal(got.payload, m.payload) {
		rd.t.Fatalf("%s: read %q (%q), want %q (%q)", rd.name, rune(got.typ), got.payload, rune(m.typ), m.payload)
	}
}

// wantEOF checks that the connection ends cleanly before another message.
func (rd *keeperReader) wantEOF() {
	rd.t.Helper()
	select {
	case m, ok := <-rd.msgs:
		if ok {
			rd.t.Fatalf("%s: read %q (%q), want the end of the connection", rd.name, rune(m.typ), m.payload)
		}
		rd.mu.Lock()
		err := rd.err
		rd.mu.Unlock()
		if !errors.Is(err, io.EOF) {
			rd.t.Errorf("%s: the connection ended with %v, want EOF", rd.name, err)
		}
	case <-time.After(keeperWait):
		rd.t.Fatalf("%s: the connection did not end within %s", rd.name, keeperWait)
	}
}

// wantEnd checks that the next message is the Ended of want, and the last.
func (rd *keeperReader) wantEnd(want *frame.End) {
	rd.t.Helper()
	var got frame.End
	if err := json.Unmarshal(rd.want(frame.Ended), &got); err != nil {
		rd.t.Fatal(err)
	}
	if got != *want {
		rd.t.Errorf("%s: ended with %+v, want %+v", rd.name, got, *want)
	}
	rd.wantEOF()
}

// keeperPlexd is plexd's end of an attach.
type keeperPlexd struct {
	*keeperReader
	conn *net.UnixConn
}

func newKeeperPlexd(t *testing.T, conn *net.UnixConn) *keeperPlexd {
	p := &keeperPlexd{keeperReader: newKeeperReader(t, "plexd", conn), conn: conn}
	t.Cleanup(func() {
		conn.Close()
		close(p.quit)
	})
	return p
}

func (p *keeperPlexd) send(msgs ...keeperFrame) {
	p.t.Helper()
	_ = p.conn.SetWriteDeadline(time.Now().Add(keeperWait))
	if _, err := p.conn.Write(keeperEncode(p.t, msgs...)); err != nil {
		p.t.Fatal(err)
	}
}

// detach is plexd's end of a stream: it half-closes the connection.
func (p *keeperPlexd) detach() {
	p.t.Helper()
	if err := p.conn.CloseWrite(); err != nil {
		p.t.Fatal(err)
	}
}

// keeperFakeAgent plays the desktop's agent on the unit's standard input. It
// leaves when the keeper half-closes its connection, unless it is stubborn.
type keeperFakeAgent struct {
	*keeperReader
	conn     *net.UnixConn
	stubborn atomic.Bool
	exited   chan struct{}
	killed   chan struct{}
	// gate, when set, holds kill until it is closed.
	gate     chan struct{}
	exitOnce sync.Once
	killOnce sync.Once
	quitOnce sync.Once
}

func newKeeperFakeAgent(conn *net.UnixConn) *keeperFakeAgent {
	a := &keeperFakeAgent{conn: conn, exited: make(chan struct{}), killed: make(chan struct{})}
	a.keeperReader = &keeperReader{name: "agent", msgs: make(chan keeperFrame, 64), quit: make(chan struct{})}
	go func() {
		defer close(a.msgs)
		br := bufio.NewReader(conn)
		for {
			typ, payload, err := frame.Read(br)
			if err != nil {
				a.mu.Lock()
				a.err = err
				a.mu.Unlock()
				if errors.Is(err, io.EOF) && !a.stubborn.Load() {
					a.leave()
				}
				return
			}
			select {
			case a.msgs <- keeperFrame{typ: typ, payload: payload}:
			case <-a.quit:
				return
			}
		}
	}()
	return a
}

func (a *keeperFakeAgent) send(msgs ...keeperFrame) {
	a.t.Helper()
	_ = a.conn.SetWriteDeadline(time.Now().Add(keeperWait))
	if _, err := a.conn.Write(keeperEncode(a.t, msgs...)); err != nil {
		a.t.Fatal(err)
	}
}

// open reads the setup and answers Opened. It returns the setup.
func (a *keeperFakeAgent) open() []byte {
	a.t.Helper()
	setup := a.want(frame.Setup)
	a.send(keeperFrame{typ: frame.Opened})
	return setup
}

// exit is the end of the agent's process. The connection stays open, as when
// systemd holds the unit's copy of it.
func (a *keeperFakeAgent) exit() { a.exitOnce.Do(func() { close(a.exited) }) }

// leave is the end of the agent: its process and its connection.
func (a *keeperFakeAgent) leave() {
	a.conn.Close()
	a.exit()
}

// hangUp is the end of the agent's connection alone, of an agent whose process
// the unit cannot watch (no pidfd): Exited stays open until the kill, so only
// the end of the connection tells the keeper.
func (a *keeperFakeAgent) hangUp() { a.conn.Close() }

// kill is the unit's Kill. killed closes as it begins.
func (a *keeperFakeAgent) kill() {
	a.killOnce.Do(func() { close(a.killed) })
	if a.gate != nil {
		<-a.gate
	}
	a.leave()
}

func (a *keeperFakeAgent) wasKilled() bool {
	select {
	case <-a.killed:
		return true
	default:
		return false
	}
}

func (a *keeperFakeAgent) close() {
	a.leave()
	a.quitOnce.Do(func() { close(a.quit) })
}

func (r *keeperRig) wantLog(parts ...string) {
	r.t.Helper()
	for line := range strings.SplitSeq(r.logs.String(), "\n") {
		found := true
		for _, p := range parts {
			if !strings.Contains(line, p) {
				found = false
				break
			}
		}
		if found {
			return
		}
	}
	r.t.Errorf("no log line holds %q:\n%s", parts, r.logs)
}

// The test binary doubles as a session helper that keeps a new desktop: with
// PLEXD_TEST_SESSION_HELPER_KEEPER_CHILD=<role>:<dir> it serves fd 3 as the
// child helper does, with the unit keeperChildStart plays for role and the
// keeper sockets under dir.
func init() {
	spec := os.Getenv("PLEXD_TEST_SESSION_HELPER_KEEPER_CHILD")
	if spec == "" {
		return
	}
	role, dir, _ := strings.Cut(spec, ":")
	keeperSocketDir = filepath.Join(dir, "desktops")
	keeperStartUnit = keeperChildStart(role, dir)
	os.Exit(runTestSessionHelperChild(HelperDesktopConfig{Allowed: true, NewDesktopSession: NewDesktopSessionGNOME, DesktopUnitCommand: keeperUnitCommand}))
}

// The roles of a keeper child's unit.
const (
	keeperChildOpens = "opens" // its agent opens the desktop and leaves once told to stop
	keeperChildHolds = "holds" // its start waits for its context, as a start PAM holds up
)

// keeperChildStart is the unit start of a keeper child of role. It leaves marks
// in dir: "starting" as the start begins, "called off" once the start's context
// ended, and "killed" once the unit was killed.
func keeperChildStart(role, dir string) func(context.Context, desktopUnitSpec) (*desktopUnit, error) {
	mark := func(name string) { _ = os.WriteFile(filepath.Join(dir, name), nil, 0o600) }
	return func(ctx context.Context, spec desktopUnitSpec) (*desktopUnit, error) {
		mark("starting")
		if role == keeperChildHolds {
			<-ctx.Done()
			mark("called off")
			return nil, fmt.Errorf("tunnel: desktop unit: %w", ctx.Err())
		}
		fc, err := net.FileConn(spec.Stdin)
		if err != nil {
			return nil, err
		}
		conn := fc.(*net.UnixConn)
		exited := make(chan struct{})
		go func() {
			defer close(exited)
			defer conn.Close()
			r := bufio.NewReader(conn)
			if t, _, err := frame.Read(r); err != nil || t != frame.Setup {
				return
			}
			w := frame.NewWriter(conn)
			_ = w.Write(frame.Opened, nil)
			for {
				if _, _, err := frame.Read(r); err != nil {
					break
				}
			}
			_ = w.WriteJSON(frame.Ended, closedEnd("the X session gnome ended (status 0)"))
		}()
		kill := func() {
			mark("killed")
			conn.Close()
			<-exited
		}
		return &desktopUnit{Name: "plexd-desktop-7.service", PID: 4242, kill: kill, exited: exited}, nil
	}
}

// keeperSignalChild runs a keeper child of role for the first attach of alice's
// new desktop, and sends it sig once the desktop is open, or once its unit
// starts with keeperChildHolds. The keeper must take the signal itself: the
// attach reads its end within agentStopGrace and the kill, the socket is gone,
// the start is called off or the unit killed, and the process ends content.
func keeperSignalChild(t *testing.T, sig syscall.Signal, role string) {
	t.Helper()
	pub, priv := newSigningKey(t)
	dir, err := os.MkdirTemp("/tmp", "plexd-k")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	passwd := filepath.Join(dir, "passwd")
	if err := os.WriteFile(passwd, []byte("alice:x:2001:2001:alice:/home/alice:/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	local, remote, err := newSocketpair()
	if err != nil {
		t.Fatal(err)
	}
	fc, err := net.FileConn(local)
	local.Close()
	if err != nil {
		remote.Close()
		t.Fatal(err)
	}
	plexd := newKeeperPlexd(t, fc.(*net.UnixConn))
	logs := &syncBuffer{}
	child := exec.Command(os.Args[0])
	child.Env = append(os.Environ(),
		"PLEXD_TEST_SESSION_HELPER_KEEPER_CHILD="+role+":"+dir,
		"PLEXD_TEST_SESSION_HELPER_KEY="+base64.StdEncoding.EncodeToString(pub),
		"PLEXD_TEST_SESSION_HELPER_PASSWD="+passwd,
		"PLEXD_TEST_SESSION_HELPER_CHILD=",
		"PLEXD_TEST_SESSION_HELPER_DESKTOP_CHILD=",
	)
	child.ExtraFiles = []*os.File{remote}
	child.Stderr = logs
	err = child.Start()
	remote.Close()
	if err != nil {
		t.Fatal(err)
	}
	var waitErr error
	waited := make(chan struct{})
	go func() {
		waitErr = child.Wait()
		close(waited)
	}()
	t.Cleanup(func() {
		_ = child.Process.Kill()
		<-waited
	})

	claims := desktopClaims("sess-1")
	claims["target"] = map[string]any{"kind": "desktop", "mode": api.DesktopModeNewDesktop, "user": "alice"}
	line, err := json.Marshal(LaunchRequest{Version: launchRequestVersion, SessionID: "sess-1", Token: desktopToken(t, priv, claims), Mode: LaunchModeDesktop})
	if err != nil {
		t.Fatal(err)
	}
	_ = plexd.conn.SetWriteDeadline(time.Now().Add(keeperWait))
	if _, err := plexd.conn.Write(append(append(line, '\n'), keeperEncode(t, keeperFrame{typ: frame.Start})...)); err != nil {
		t.Fatal(err)
	}

	want, gone := closedEnd("the session helper that kept the desktop was stopped"), "killed"
	if role == keeperChildHolds {
		waitForCondition(t, keeperWait, func() bool {
			_, err := os.Stat(filepath.Join(dir, "starting"))
			return err == nil
		})
		want, gone = declinedEnd(api.DesktopDeclineNewDesktopUnavailable, "the desktop of this session just ended; attach again"), "called off"
	} else {
		plexd.want(frame.Opened)
	}

	sent := time.Now()
	if err := child.Process.Signal(sig); err != nil {
		t.Fatal(err)
	}
	var got frame.End
	if err := json.Unmarshal(plexd.want(frame.Ended), &got); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(sent); took > agentStopGrace+time.Second {
		t.Errorf("the keeper took %s to end, want at most agentStopGrace and the kill", took)
	}
	if got != *want {
		t.Errorf("ended with %+v, want %+v", got, *want)
	}
	plexd.wantEOF()
	select {
	case <-waited:
	case <-time.After(keeperWait):
		t.Fatal("the helper process still runs")
	}
	if waitErr != nil {
		t.Errorf("the helper process ended with %v, want it content; its log:\n%s", waitErr, logs)
	}
	if !strings.Contains(logs.String(), fmt.Sprintf(`msg="desktop ended" session_id=sess-1 reason="signal %s"`, sig)) {
		t.Errorf("the desktop did not end for the signal %s; the log:\n%s", sig, logs)
	}
	if _, err := os.Lstat(desktopKeeperSocket(filepath.Join(dir, "desktops"), "sess-1")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the keeper socket is still there: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, gone)); err != nil {
		t.Errorf("the unit was not %s: %v", gone, err)
	}
}

// The first attach's user decides what the keeper may start, and a user it
// cannot find, a passwd file it cannot read, or no command for the unit,
// declines before anything starts. Only a user the file does not list is
// user_unknown.
func TestDesktopKeeper_UnknownUser(t *testing.T) {
	unreadable := declinedEnd(api.DesktopDeclineNewDesktopUnavailable, "the session helper cannot read the users of this Node")
	refused := func(string) (loginUser, error) {
		return loginUser{}, fmt.Errorf("read /etc/passwd: %w", &fs.PathError{Op: "open", Path: "/etc/passwd", Err: syscall.EACCES})
	}
	for _, tt := range []struct {
		name   string
		user   string
		lookup func(string) (loginUser, error)
		// unreadable takes the read right of the passwd fixture away, and denied
		// says that the lookup's error holds fs.ErrPermission.
		unreadable, denied bool
		// superuserDenied has the token deny the superuser, which changes none
		// of these answers.
		superuserDenied bool
		cfg             func(*HelperDesktopConfig)
		want            *frame.End
	}{
		{name: "not in passwd", user: "nosuch", want: declinedEnd(api.DesktopDeclineUserUnknown, `user "nosuch" does not exist on this node`)},
		{name: "not in passwd, not as the superuser", user: "nosuch", superuserDenied: true, want: declinedEnd(api.DesktopDeclineUserUnknown, `user "nosuch" does not exist on this node`)},
		{name: "passwd not readable", user: "alice", unreadable: true, denied: true, want: unreadable},
		{name: "passwd refused", user: "nosuch", denied: true, lookup: refused, want: unreadable},
		{name: "passwd refused, not as the superuser", user: "alice", denied: true, superuserDenied: true, lookup: refused, want: unreadable},
		{name: "passwd read fails", user: "alice", lookup: func(string) (loginUser, error) {
			return loginUser{}, errors.New("read /etc/passwd: input/output error")
		}, want: unreadable},
		{name: "no user in the token", user: "", want: declinedEnd(api.DesktopDeclineUserUnknown, "the session token names no user")},
		{name: "no unit command", user: "alice", cfg: func(c *HelperDesktopConfig) { c.DesktopUnitCommand = nil }, want: declinedEnd(api.DesktopDeclineNewDesktopUnavailable, desktopHelperMissing)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.unreadable && os.Geteuid() == 0 {
				t.Skip("root reads a passwd file without the read right")
			}
			r := newKeeperRig(t)
			if tt.lookup != nil {
				r.k.lookup = tt.lookup
			}
			if tt.unreadable {
				if err := os.Chmod(filepath.Join(r.parent, "passwd"), 0); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := r.k.lookup(tt.user); tt.denied && !errors.Is(err, fs.ErrPermission) {
				t.Fatalf("lookup(%q) = %v, want fs.ErrPermission in the chain", tt.user, err)
			}
			if tt.cfg != nil {
				tt.cfg(&r.k.cfg)
			}
			token := r.token("sess-1", api.DesktopModeNewDesktop, tt.user, time.Time{})
			if tt.superuserDenied {
				token = r.superuserDeniedToken(tt.user)
			}
			first := r.run(token)
			first.wantEnd(tt.want)
			if err := r.wait(); err != nil {
				t.Errorf("run() = %v", err)
			}
			if specs := r.startSpecs(); len(specs) != 0 {
				t.Errorf("the keeper started %d units", len(specs))
			}
			if _, err := os.Stat(r.dir); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the keeper made its directory: %v", err)
			}
		})
	}
}

// A token that denies the superuser gets no desktop of an account with user id
// 0, whatever its name: neither a new one nor the one another token started.
func TestDesktopKeeper_SuperuserDenied(t *testing.T) {
	want := declinedEnd(api.DesktopDeclineNewDesktopUnavailable, `the session may not run as the superuser: user "toor" has user id 0`)

	t.Run("first attach", func(t *testing.T) {
		r := newKeeperRig(t)
		first := r.run(r.superuserDeniedToken("toor"))
		first.wantEnd(want)
		if err := r.wait(); err != nil {
			t.Errorf("run() = %v", err)
		}
		if specs := r.startSpecs(); len(specs) != 0 {
			t.Errorf("the keeper started %d units", len(specs))
		}
		if _, err := os.Stat(r.dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the keeper made its directory: %v", err)
		}
		r.wantLog("level=WARN", "session helper declined a request", "reason=new_desktop_unavailable")
	})

	t.Run("another user id", func(t *testing.T) {
		r := newKeeperRig(t)
		first := r.run(r.superuserDeniedToken("alice"), keeperFrame{typ: frame.Start})
		r.agent().open()
		first.want(frame.Opened)
		if specs := r.startSpecs(); len(specs) != 1 || specs[0].User != "alice" {
			t.Errorf("started %+v, want one unit for alice", specs)
		}
	})

	t.Run("later attaches", func(t *testing.T) {
		r := newKeeperRig(t)
		token := r.token("sess-1", api.DesktopModeNewDesktop, "toor", time.Time{})
		first := r.run(token, keeperFrame{typ: frame.Start})
		a := r.agent()
		a.open()
		first.want(frame.Opened)
		a.want(frame.Start)

		denied := LaunchRequest{Version: launchRequestVersion, SessionID: "sess-1", Token: r.superuserDeniedToken("toor"), Mode: LaunchModeDesktop}
		if got := r.decline(denied); got != *want {
			t.Errorf("the later attach read %+v, want %+v", got, *want)
		}
		// The declined attach took nothing from the first one.
		key := keeperKeyFrame("picture")
		a.send(key)
		first.wantMessage(key)

		second := r.attach(token, keeperFrame{typ: frame.Start})
		first.wantEnd(closedEnd("a later attach took the desktop"))
		a.want(frame.Pause)
		a.want(frame.Start)
		a.send(key)
		second.wantMessage(key)
		if specs := r.startSpecs(); len(specs) != 1 || specs[0].User != "toor" {
			t.Errorf("started %+v, want one unit for toor", specs)
		}
	})
}

// The first attach starts the unit once, with the setup of a new desktop; later
// attaches reach the same desktop on the keeper socket, which only root may
// use.
func TestDesktopKeeper_StartsOnceAndKeeps(t *testing.T) {
	r := newKeeperRig(t)
	claims := desktopClaims("sess-1")
	claims["target"] = map[string]any{"kind": "desktop", "mode": "new_desktop", "user": "alice", "approval_required": true}
	firstToken := desktopToken(t, r.priv, claims)
	first := r.run(firstToken, keeperBitrate(800), keeperFrame{typ: frame.Start})
	a := r.agent()

	specs := r.startSpecs()
	if len(specs) != 1 || specs[0].User != "alice" || !reflect.DeepEqual(specs[0].Command, keeperUnitCommand) || specs[0].Stdin == nil {
		t.Fatalf("started %+v, want one unit for alice with %q", specs, keeperUnitCommand)
	}
	if setup := a.open(); string(setup) != `{"display":"new","session":"gnome"}` {
		t.Errorf("setup = %s, want a new GNOME desktop that asks nobody", setup)
	}
	first.want(frame.Opened)
	a.wantMessage(keeperBitrate(800))
	a.want(frame.Start)

	for path, want := range map[string]os.FileMode{r.dir: os.ModeDir | 0o700, r.socket(): os.ModeSocket | 0o600} {
		if fi, err := os.Lstat(path); err != nil || fi.Mode() != want {
			t.Errorf("%s: %v, %v; want mode %v", path, fi.Mode(), err, want)
		}
	}

	key := keeperKeyFrame("picture")
	a.send(key, keeperFrame{typ: frame.Clipboard, payload: []byte("copied")})
	first.wantMessage(key)
	first.wantMessage(keeperFrame{typ: frame.Clipboard, payload: []byte("copied")})
	input := keeperFrame{typ: frame.Input, payload: []byte(`{"type":"key"}`)}
	first.send(input, keeperFrame{typ: frame.KeyFrame}, keeperFrame{typ: frame.Clipboard, payload: []byte("pasted")})
	a.wantMessage(input)
	a.want(frame.KeyFrame)
	a.wantMessage(keeperFrame{typ: frame.Clipboard, payload: []byte("pasted")})

	first.detach()
	first.wantEOF()
	a.want(frame.Pause)

	secondToken := r.aliceToken()
	second := r.attach(secondToken, keeperFrame{typ: frame.Start})
	a.want(frame.Start)
	if n := len(r.startSpecs()); n != 1 {
		t.Errorf("the keeper started %d units, want 1", n)
	}
	a.send(key)
	second.wantMessage(key)

	end := r.end()
	second.wantEnd(closedEnd("the desktop of this session was ended"))
	if raw := r.answer(end); len(raw) != 0 {
		t.Errorf("the end request read %q, want nothing", raw)
	}
	if err := r.wait(); err != nil {
		t.Errorf("run() = %v", err)
	}
	r.wantGone()
	r.wantLog("desktop started", "session_id=sess-1", "user=alice", "unit=plexd-desktop-7.service", "logind_session=c7")
	r.wantLog("approval_required=true")
	r.wantLog("desktop attached")
	r.wantLog("desktop detached")
	r.wantLog("desktop ended", "reason=")
	for _, token := range []string{firstToken, secondToken} {
		if strings.Contains(r.logs.String(), token) {
			t.Errorf("the log holds a token:\n%s", r.logs)
		}
	}
}

// A connection that closes never ends the desktop; the current one pauses the
// agent, and a viewer that comes later gets no frame before a key frame.
func TestDesktopKeeper_DetachPauses(t *testing.T) {
	r := newKeeperRig(t)
	first, a := r.open()

	first.detach()
	first.wantEOF()
	a.want(frame.Pause)

	// An attach that never became current leaves without a pause.
	second := r.attach(r.aliceToken())
	second.detach()
	second.wantEOF()

	third := r.attach(r.aliceToken(), keeperFrame{typ: frame.Start})
	a.want(frame.Start)
	a.send(keeperDeltaFrame("from before the pause"), keeperKeyFrame("fresh"), keeperDeltaFrame("next"))
	third.wantMessage(keeperKeyFrame("fresh"))
	third.wantMessage(keeperDeltaFrame("next"))

	third.conn.Close()
	a.want(frame.Pause)

	r.signals <- syscall.SIGTERM
	a.wantEOF()
	if err := r.wait(); err != nil {
		t.Errorf("run() = %v", err)
	}
}

// A later attach takes the desktop at its Start: the attach before it ends, and
// the agent pauses and takes the later attach's last bitrate before the start.
func TestDesktopKeeper_TakeoverAtStart(t *testing.T) {
	r := newKeeperRig(t)
	first, a := r.open()
	first.send(keeperBitrate(500))
	a.wantMessage(keeperBitrate(500))

	second := r.attach(r.aliceToken(), keeperBitrate(1000))
	second.send(keeperBitrate(2000), keeperFrame{typ: frame.Input, payload: []byte(`{"type":"pointer"}`)}, keeperFrame{typ: frame.Start})
	first.wantEnd(closedEnd("a later attach took the desktop"))
	a.want(frame.Pause)
	a.wantMessage(keeperBitrate(2000))
	a.want(frame.Start)

	key := keeperKeyFrame("for the second")
	a.send(key)
	second.wantMessage(key)

	r.signals <- syscall.SIGTERM
	second.wantEnd(closedEnd("the session helper that kept the desktop was stopped"))
	a.wantEOF()
	if err := r.wait(); err != nil {
		t.Errorf("run() = %v", err)
	}
}

// An end request ends the desktop, also one that is still starting, and its
// connection closes only once the unit is killed.
func TestDesktopKeeper_EndRequest(t *testing.T) {
	t.Run("open", func(t *testing.T) {
		r := newKeeperRig(t)
		gate := make(chan struct{})
		r.killGate = gate
		first, a := r.open()
		other := r.attach(r.aliceToken())

		end := r.end()
		a.wantEOF()
		select {
		case <-a.killed:
		case <-time.After(keeperWait):
			t.Fatal("the keeper did not kill the unit")
		}
		// While the kill runs, the end request's connection stays open.
		_ = end.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if n, err := end.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("the end request read %d bytes, %v, while the unit was being killed; want nothing yet", n, err)
		}
		close(gate)
		if raw := r.answer(end); len(raw) != 0 {
			t.Errorf("the end request read %q, want nothing", raw)
		}
		first.wantEnd(closedEnd("the desktop of this session was ended"))
		other.wantEnd(closedEnd("the desktop of this session was ended"))
		if err := r.wait(); err != nil {
			t.Errorf("run() = %v", err)
		}
		r.wantGone()
		if _, err := net.Dial("unix", r.socket()); err == nil {
			t.Error("an attach reached the keeper after the end")
		}
	})
	t.Run("before the desktop opened", func(t *testing.T) {
		r := newKeeperRig(t)
		first := r.run(r.aliceToken())
		a := r.agent()
		a.want(frame.Setup)

		end := r.end()
		first.wantEnd(declinedEnd(api.DesktopDeclineNewDesktopUnavailable, "the desktop of this session just ended; attach again"))
		a.wantEOF()
		if raw := r.answer(end); len(raw) != 0 {
			t.Errorf("the end request read %q, want nothing", raw)
		}
		if !a.wasKilled() {
			t.Error("the end request's connection closed before the unit was killed")
		}
		if err := r.wait(); err != nil {
			t.Errorf("run() = %v", err)
		}
	})
}

// The desktop ends at the latest expiry of the tokens the keeper admitted.
func TestDesktopKeeper_Expiry(t *testing.T) {
	t.Run("one token", func(t *testing.T) {
		r := newKeeperRig(t)
		first := r.run(r.token("sess-1", api.DesktopModeNewDesktop, "alice", time.Now().Add(2*time.Second)), keeperFrame{typ: frame.Start})
		a := r.agent()
		a.open()
		first.want(frame.Opened)
		a.want(frame.Start)
		first.wantEnd(closedEnd(tokenExpired))
		a.wantEOF()
		if err := r.wait(); err != nil {
			t.Errorf("run() = %v", err)
		}
	})
	t.Run("a later token", func(t *testing.T) {
		r := newKeeperRig(t)
		firstExp := time.Now().Add(2 * time.Second).Truncate(time.Second)
		first := r.run(r.token("sess-1", api.DesktopModeNewDesktop, "alice", firstExp), keeperFrame{typ: frame.Start})
		a := r.agent()
		a.open()
		first.want(frame.Opened)
		a.want(frame.Start)

		laterExp := firstExp.Add(2 * time.Second)
		second := r.attach(r.token("sess-1", api.DesktopModeNewDesktop, "alice", laterExp), keeperFrame{typ: frame.Start})
		first.wantEnd(closedEnd("a later attach took the desktop"))
		a.want(frame.Pause)
		a.want(frame.Start)

		// Past the first token's expiry the desktop still streams.
		time.Sleep(time.Until(firstExp.Add(300 * time.Millisecond)))
		key := keeperKeyFrame("still here")
		a.send(key)
		second.wantMessage(key)

		second.wantEnd(closedEnd(tokenExpired))
		if now := time.Now(); now.Before(laterExp) {
			t.Errorf("the desktop ended %s before the later token's expiry", laterExp.Sub(now))
		}
		a.wantEOF()
		if err := r.wait(); err != nil {
			t.Errorf("run() = %v", err)
		}
	})
}

// SIGTERM, SIGINT and SIGHUP end the desktop: the agent gets agentStopGrace,
// and what is left is killed.
func TestDesktopKeeper_StopSignal(t *testing.T) {
	for _, tt := range []struct {
		sig      os.Signal
		stubborn bool
	}{
		{syscall.SIGTERM, true},
		{syscall.SIGINT, false},
		{syscall.SIGHUP, false},
	} {
		t.Run(tt.sig.String(), func(t *testing.T) {
			r := newKeeperRig(t)
			first, a := r.open()
			a.stubborn.Store(tt.stubborn)

			sent := time.Now()
			r.signals <- tt.sig
			first.wantEnd(closedEnd("the session helper that kept the desktop was stopped"))
			a.wantEOF()
			if err := r.wait(); err != nil {
				t.Errorf("run() = %v", err)
			}
			took := time.Since(sent)
			if took > agentStopGrace+time.Second {
				t.Errorf("the keeper took %s to end, want at most agentStopGrace and the kill", took)
			}
			if tt.stubborn && took < agentStopGrace {
				t.Errorf("the keeper ended after %s, before agentStopGrace ran out for an agent that stays", took)
			}
			if !a.wasKilled() {
				t.Error("the unit was not killed")
			}
			r.wantGone()
		})
	}

	// A helper process takes the signals itself, from before the start of the
	// unit on, and not Go's default, which would end it with the unit running
	// and the socket left behind.
	t.Run("a helper process", func(t *testing.T) {
		for _, tt := range []struct {
			name string
			sig  syscall.Signal
			role string
		}{
			{"SIGTERM while the desktop is open", syscall.SIGTERM, keeperChildOpens},
			{"SIGINT while the desktop is open", syscall.SIGINT, keeperChildOpens},
			{"SIGHUP while the desktop is open", syscall.SIGHUP, keeperChildOpens},
			{"SIGTERM while the unit starts", syscall.SIGTERM, keeperChildHolds},
		} {
			t.Run(tt.name, func(t *testing.T) { keeperSignalChild(t, tt.sig, tt.role) })
		}
	})
}

// The agent's decline reaches every attach that waits when its reason is the
// agent's own; any other end before Opened is a decline of the keeper's.
func TestDesktopKeeper_AgentDeclines(t *testing.T) {
	unstartable := declinedEnd(api.DesktopDeclineNewDesktopUnavailable, "the session helper could not start the desktop")
	for _, tt := range []struct {
		name  string
		agent func(t *testing.T, a *keeperFakeAgent)
		want  *frame.End
	}{
		{"new desktop unavailable", func(t *testing.T, a *keeperFakeAgent) {
			a.send(keeperEndFrame(t, frame.End{Kind: frame.EndDeclined, Reason: api.DesktopDeclineNewDesktopUnavailable, Detail: "Xvfb did not\x07 start"}))
		}, declinedEnd(api.DesktopDeclineNewDesktopUnavailable, "Xvfb did not start")},
		{"without a detail", func(t *testing.T, a *keeperFakeAgent) {
			a.send(keeperEndFrame(t, frame.End{Kind: frame.EndDeclined, Reason: api.DesktopDeclineNewDesktopUnavailable}))
		}, unstartable},
		{"a reason that is not the agent's", func(t *testing.T, a *keeperFakeAgent) {
			a.send(keeperEndFrame(t, frame.End{Kind: frame.EndDeclined, Reason: api.DesktopDeclineApprovalRefused, Detail: "no"}))
		}, unstartable},
		{"closed before it opened", func(t *testing.T, a *keeperFakeAgent) {
			a.send(keeperEndFrame(t, frame.End{Kind: frame.EndClosed, Detail: "gone"}))
		}, unstartable},
		{"agent left", func(_ *testing.T, a *keeperFakeAgent) { a.leave() }, unstartable},
		{"connection broke", func(_ *testing.T, a *keeperFakeAgent) { a.hangUp() }, unstartable},
		{"process ended", func(_ *testing.T, a *keeperFakeAgent) { a.exit() }, unstartable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newKeeperRig(t)
			r.k.stopGrace = 200 * time.Millisecond
			first := r.run(r.aliceToken(), keeperFrame{typ: frame.Start})
			a := r.agent()
			a.want(frame.Setup)
			waiting := r.dial(LaunchRequest{Version: launchRequestVersion, SessionID: "sess-1", Token: r.aliceToken(), Mode: LaunchModeDesktop})
			waitForCondition(t, keeperWait, func() bool { return strings.Count(r.logs.String(), "desktop attach admitted") == 2 })

			tt.agent(t, a)
			first.wantEnd(tt.want)
			waiting.wantEnd(tt.want)
			if err := r.wait(); err != nil {
				t.Errorf("run() = %v", err)
			}
			if !a.wasKilled() {
				t.Error("the unit was not killed")
			}
			r.wantGone()
		})
	}
}

// A unit that does not start declines with what the start said, or with the
// keeper's own detail.
func TestDesktopKeeper_UnitDoesNotStart(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		want *frame.End
	}{
		{"declined", &desktop.DeclineError{Reason: api.DesktopDeclineNewDesktopUnavailable, Detail: `PAM's login service refused a session for user "alice"`},
			declinedEnd(api.DesktopDeclineNewDesktopUnavailable, `PAM's login service refused a session for user "alice"`)},
		{"failed", errors.New("tunnel: desktop unit: something else"),
			declinedEnd(api.DesktopDeclineNewDesktopUnavailable, "the session helper could not start the desktop")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newKeeperRig(t)
			r.startErr = tt.err
			// What the agent said before the unit failed does not count.
			r.beforeReturn = func(a *keeperFakeAgent) { a.send(keeperFrame{typ: frame.Opened}) }
			first := r.run(r.aliceToken())
			first.wantEnd(tt.want)
			if err := r.wait(); err != nil {
				t.Errorf("run() = %v", err)
			}
			r.wantGone()
		})
	}
}

// An agent may open the desktop before systemd reports the start of its unit;
// the keeper takes the Opened once the unit is known, after its setup.
func TestDesktopKeeper_AgentBeforeTheStartEnded(t *testing.T) {
	r := newKeeperRig(t)
	r.beforeReturn = func(a *keeperFakeAgent) { a.send(keeperFrame{typ: frame.Opened}) }
	first := r.run(r.aliceToken(), keeperFrame{typ: frame.Start})
	a := r.agent()
	a.want(frame.Setup)
	first.want(frame.Opened)
	a.want(frame.Start)
	key := keeperKeyFrame("early")
	a.send(key)
	first.wantMessage(key)

	r.signals <- syscall.SIGTERM
	first.wantEnd(closedEnd("the session helper that kept the desktop was stopped"))
	if err := r.wait(); err != nil {
		t.Errorf("run() = %v", err)
	}
}

// An agent that ends on its own ends the desktop, and the current attach reads
// the agent's last word, or that it ended unexpectedly.
func TestDesktopKeeper_DesktopEndedOnItsOwn(t *testing.T) {
	for _, tt := range []struct {
		name  string
		agent func(t *testing.T, a *keeperFakeAgent)
		want  *frame.End
	}{
		{"last word", func(t *testing.T, a *keeperFakeAgent) {
			a.send(keeperEndFrame(t, frame.End{Kind: frame.EndClosed, Detail: "the desktop session\n ended"}))
			a.leave()
		}, closedEnd("the desktop session ended")},
		{"agent left", func(_ *testing.T, a *keeperFakeAgent) { a.leave() }, closedEnd("the desktop's agent ended unexpectedly")},
		{"connection broke", func(_ *testing.T, a *keeperFakeAgent) { a.hangUp() }, closedEnd("the desktop's agent ended unexpectedly")},
		{"process ended", func(_ *testing.T, a *keeperFakeAgent) { a.exit() }, closedEnd("the desktop's agent ended unexpectedly")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newKeeperRig(t)
			r.k.stopGrace = 200 * time.Millisecond
			first, a := r.open()
			other := r.attach(r.aliceToken())

			tt.agent(t, a)
			first.wantEnd(tt.want)
			other.wantEnd(tt.want)
			if err := r.wait(); err != nil {
				t.Errorf("run() = %v", err)
			}
			if !a.wasKilled() {
				t.Error("the unit was not killed")
			}
			r.wantGone()
		})
	}
}

// The first attach leaving before the desktop is open ends the half-started
// desktop at once; an attach that waits reads that it just ended.
func TestDesktopKeeper_FirstAttachLeaves(t *testing.T) {
	t.Run("while the unit starts", func(t *testing.T) {
		r := newKeeperRig(t)
		r.startHolds = true
		first := r.run(r.aliceToken())
		waitForCondition(t, keeperWait, func() bool { return len(r.startSpecs()) == 1 })
		first.conn.Close()
		if err := r.wait(); err != nil {
			t.Errorf("run() = %v", err)
		}
		r.wantGone()
	})
	t.Run("before the agent opened", func(t *testing.T) {
		r := newKeeperRig(t)
		first := r.run(r.aliceToken())
		a := r.agent()
		a.want(frame.Setup)
		waiting := r.dial(LaunchRequest{Version: launchRequestVersion, SessionID: "sess-1", Token: r.aliceToken(), Mode: LaunchModeDesktop})
		waitForCondition(t, keeperWait, func() bool { return strings.Count(r.logs.String(), "desktop attach admitted") == 2 })

		first.detach()
		waiting.wantEnd(declinedEnd(api.DesktopDeclineNewDesktopUnavailable, "the desktop of this session just ended; attach again"))
		a.wantEOF()
		if err := r.wait(); err != nil {
			t.Errorf("run() = %v", err)
		}
		if !a.wasKilled() {
			t.Error("the unit was not killed")
		}
		r.wantGone()
	})
}

// The keeper serves root alone, attaches of its own session's desktop alone,
// and no shell or command; a connection that takes nothing in time counts as
// closed. Each refusal leaves the desktop as it was.
func TestDesktopKeeper_RefusesStrangers(t *testing.T) {
	r := newKeeperRig(t)
	r.k.ioTimeout = 300 * time.Millisecond
	first, a := r.open()
	valid := r.aliceToken()
	attachOf := func(token string) LaunchRequest {
		return LaunchRequest{Version: launchRequestVersion, SessionID: "sess-1", Token: token, Mode: LaunchModeDesktop}
	}

	// Not root: the connection closes before the keeper reads the request, so
	// the kernel may report the unread request as a reset.
	r.peer.Store(1000)
	stranger := r.request(attachOf(valid))
	_ = stranger.SetReadDeadline(time.Now().Add(keeperWait))
	if raw, err := io.ReadAll(stranger); len(raw) != 0 || (err != nil && !errors.Is(err, syscall.ECONNRESET)) {
		t.Errorf("a stranger read %q, %v; want a closed connection", raw, err)
	}
	r.peer.Store(0)

	ssh := sessionToken(t, r.priv, "sess-1", "alice", nil)
	for _, req := range []LaunchRequest{
		{Version: launchRequestVersion, SessionID: "sess-1", Token: ssh, User: "alice", Mode: LaunchModeShell},
		{Version: launchRequestVersion, SessionID: "sess-1", Token: ssh, User: "alice", Mode: LaunchModeExec, Command: "id"},
	} {
		if got, want := r.refusal(req), fmt.Sprintf("unknown mode %q", req.Mode); got != want {
			t.Errorf("%s: refused with %q, want %q", req.Mode, got, want)
		}
	}

	for _, line := range []string{"not json\n", `{"version":9,"mode":"desktop"}` + "\n"} {
		got := keeperRefusalOf(t, r.answer(r.requestLine([]byte(line))))
		want := sendRawLineTo(t, r.keys, r.k.cfg, []byte(line), 0).Error
		if got == "" || got != want {
			t.Errorf("%q: refused with %q, want %q as RunSessionHelper refuses it", line, got, want)
		}
	}

	other := r.token("sess-2", api.DesktopModeNewDesktop, "alice", time.Time{})
	_, verr := VerifyDesktopSessionToken(other, r.keys, "sess-1", time.Now())
	if verr == nil {
		t.Fatal("the token of sess-2 is valid for sess-1")
	}
	for _, id := range []string{"sess-1", "sess-2"} {
		req := attachOf(other)
		req.SessionID = id
		if got, want := r.refusal(req), refusalTokenPrefix+verr.Error(); got != want {
			t.Errorf("request of %s with the token of sess-2: refused with %q, want %q", id, got, want)
		}
	}

	named := attachOf(valid)
	named.User = "root"
	if got, want := r.refusal(named), "desktop request names a user, a command or a terminal"; got != want {
		t.Errorf("request that names a user: refused with %q, want %q", got, want)
	}

	for _, token := range []string{
		r.token("sess-1", api.DesktopModeNewDesktop, "bob", time.Time{}),
		r.token("sess-1", api.DesktopModeCurrentScreen, "", time.Time{}),
	} {
		if got, want := r.decline(attachOf(token)), *declinedEnd(api.DesktopDeclineNewDesktopUnavailable, `the desktop of this session runs for user "alice"`); got != want {
			t.Errorf("declined with %+v, want %+v", got, want)
		}
	}

	// An attach that reads Opened and then nothing more: a frame larger than
	// the socket's buffer stops the keeper's write.
	stuck := r.request(attachOf(valid), keeperFrame{typ: frame.Start})
	var opened [5]byte
	_ = stuck.SetReadDeadline(time.Now().Add(keeperWait))
	if _, err := io.ReadFull(stuck, opened[:]); err != nil || frame.Type(opened[0]) != frame.Opened {
		t.Fatalf("the stuck attach read %q, %v; want Opened", opened, err)
	}
	first.wantEnd(closedEnd("a later attach took the desktop"))
	a.want(frame.Pause)
	a.want(frame.Start)
	a.send(keeperKeyFrame(strings.Repeat("x", 4<<20)))
	a.want(frame.Pause)

	// The desktop is still there.
	later := r.attach(valid, keeperFrame{typ: frame.Start})
	a.want(frame.Start)
	key := keeperKeyFrame("after all that")
	a.send(key)
	later.wantMessage(key)
	later.detach()
	later.wantEOF()
	a.want(frame.Pause)

	end := r.end()
	a.wantEOF()
	r.answer(end)
	if err := r.wait(); err != nil {
		t.Errorf("run() = %v", err)
	}
}

// keeperReloads plays the node's configuration as a keeper reads it again for
// each later attach. What it answers can change while the desktop runs.
type keeperReloads struct {
	mu      sync.Mutex
	allowed bool
	keys    []ed25519.PublicKey
	err     error
	calls   int
}

func (l *keeperReloads) set(allowed bool, keys []ed25519.PublicKey, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.allowed, l.keys, l.err = allowed, keys, err
}

// reload is the keeper's Reload.
func (l *keeperReloads) reload() (bool, []ed25519.PublicKey, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls++
	return l.allowed, l.keys, l.err
}

func (l *keeperReloads) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.calls
}

// A keeper reads the node's configuration again for each later attach, as a
// fresh helper reads it for every other request: an opt-out or a new pinned key
// after the start reaches the kept desktop, and a configuration it cannot read
// refuses the attach. The first attach was checked with what the helper read at
// its start, and no refusal ends the desktop.
func TestDesktopKeeper_RereadsTheConfiguration(t *testing.T) {
	attachOf := func(token string) LaunchRequest {
		return LaunchRequest{Version: launchRequestVersion, SessionID: "sess-1", Token: token, Mode: LaunchModeDesktop}
	}
	// open opens alice's desktop with a keeper that reads reloads, and checks
	// that the first attach did not read it.
	open := func(t *testing.T) (*keeperRig, *keeperReloads, *keeperPlexd, *keeperFakeAgent) {
		t.Helper()
		r := newKeeperRig(t)
		reloads := &keeperReloads{allowed: true, keys: r.keys}
		r.k.cfg.Reload = reloads.reload
		first, a := r.open()
		if n := reloads.count(); n != 0 {
			t.Errorf("the first attach read the configuration %d times, want it checked with the start's", n)
		}
		return r, reloads, first, a
	}
	// stillThere checks that the desktop still streams to the attach first.
	stillThere := func(t *testing.T, first *keeperPlexd, a *keeperFakeAgent, data string) {
		t.Helper()
		key := keeperKeyFrame(data)
		a.send(key)
		first.wantMessage(key)
	}
	// end ends the desktop with an end request.
	end := func(t *testing.T, r *keeperRig, first *keeperPlexd) {
		t.Helper()
		c := r.end()
		first.wantEnd(closedEnd("the desktop of this session was ended"))
		r.answer(c)
		if err := r.wait(); err != nil {
			t.Errorf("run() = %v", err)
		}
	}

	t.Run("opt-out after the start", func(t *testing.T) {
		r, reloads, first, a := open(t)
		reloads.set(false, r.keys, nil)
		req := attachOf(r.aliceToken())
		refusal := r.refusal(req)
		line, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		if want := sendRawLineTo(t, r.keys, HelperDesktopConfig{}, append(line, '\n'), 0).Error; refusal != want {
			t.Errorf("refused with %q, want %q as the helper refuses it with the opt-out", refusal, want)
		}
		want := desktop.DeclineError{Reason: api.DesktopDeclineTurnedOff, Detail: "desktop sessions are disabled on this node"}
		if got := declineOfRefusal(refusal); *got != want {
			t.Errorf("plexd reads the refusal %q as %+v, want %+v", refusal, *got, want)
		}
		stillThere(t, first, a, "after the opt-out")

		// Turned on again, the desktop takes the next attach.
		reloads.set(true, r.keys, nil)
		later := r.attach(r.aliceToken())
		later.detach()
		later.wantEOF()
		if n := reloads.count(); n != 2 {
			t.Errorf("the configuration was read %d times, want once for each later attach", n)
		}
		end(t, r, first)
	})

	t.Run("a new pinned key", func(t *testing.T) {
		r, reloads, first, a := open(t)
		pub, priv := newSigningKey(t)
		reloads.set(true, []ed25519.PublicKey{pub}, nil)
		old := r.aliceToken()
		_, verr := VerifyDesktopSessionToken(old, []ed25519.PublicKey{pub}, "sess-1", time.Now())
		if verr == nil {
			t.Fatal("the token of the old key is valid for the new one")
		}
		if got, want := r.refusal(attachOf(old)), refusalTokenPrefix+verr.Error(); got != want {
			t.Errorf("the token of the old key: refused with %q, want %q", got, want)
		}
		stillThere(t, first, a, "after the new key")

		claims := desktopClaims("sess-1")
		claims["target"] = map[string]any{"kind": "desktop", "mode": api.DesktopModeNewDesktop, "user": "alice"}
		later := r.attach(desktopToken(t, priv, claims))
		later.detach()
		later.wantEOF()
		end(t, r, first)
	})

	t.Run("a configuration it cannot read", func(t *testing.T) {
		r, reloads, first, a := open(t)
		reloads.set(true, r.keys, errors.New("agent: config: parse /etc/plexd/config.yaml: yaml: did not find expected node content"))
		token := r.aliceToken()
		refusal := r.refusal(attachOf(token))
		if want := "the session helper cannot read the node's configuration"; refusal != want {
			t.Errorf("refused with %q, want %q", refusal, want)
		}
		// plexd declines it as it declines a fresh helper that cannot read the
		// configuration and leaves without an answer.
		want := desktop.DeclineError{Reason: api.DesktopDeclineScreenUnavailable, Detail: "the session helper could not open the screen"}
		if got := declineOfRefusal(refusal); *got != want {
			t.Errorf("plexd reads the refusal %q as %+v, want %+v", refusal, *got, want)
		}
		stillThere(t, first, a, "after the failed read")
		r.wantLog("level=WARN", "cannot read the node's configuration", "did not find expected node content")
		if strings.Contains(r.logs.String(), token) {
			t.Errorf("the log holds the token:\n%s", r.logs)
		}
		end(t, r, first)
	})
}

// peerUIDOf reads the uid of the process at the other end.
func TestDesktopKeeper_PeerUID(t *testing.T) {
	plexdEnd, helperEnd := keeperConnPair(t)
	defer plexdEnd.Close()
	defer helperEnd.Close()
	uid, err := peerUIDOf(helperEnd)
	if err != nil || uid != uint32(os.Getuid()) {
		t.Errorf("peerUIDOf() = %d, %v; want %d", uid, err, os.Getuid())
	}
}

// The keeper takes its socket under the directory's lock, in place of one
// nobody answers on, and leaves one that answers, or that it cannot dial, alone.
func TestDesktopKeeper_TakesTheSocket(t *testing.T) {
	t.Run("stale", func(t *testing.T) {
		r := newKeeperRig(t)
		if err := os.Mkdir(r.dir, 0o700); err != nil {
			t.Fatal(err)
		}
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: r.socket(), Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		ln.SetUnlinkOnClose(false)
		ln.Close()

		// The keeper waits for the lock that plexd holds while it sweeps.
		lock, err := lockDesktopKeeperDir(r.dir)
		if err != nil {
			t.Fatal(err)
		}
		first := r.run(r.aliceToken(), keeperFrame{typ: frame.Start})
		time.Sleep(100 * time.Millisecond)
		if n := len(r.startSpecs()); n != 0 {
			t.Errorf("the keeper started a unit while plexd held the lock")
		}
		lock.Close()

		a := r.agent()
		a.open()
		first.want(frame.Opened)
		a.want(frame.Start)
		if fi, err := os.Lstat(r.socket()); err != nil || fi.Mode() != os.ModeSocket|0o600 {
			t.Errorf("socket: %v, %v; want a socket with mode 0600", fi.Mode(), err)
		}
		second := r.attach(r.aliceToken())
		second.detach()
		second.wantEOF()
	})
	t.Run("answering", func(t *testing.T) {
		r := newKeeperRig(t)
		if err := os.Mkdir(r.dir, 0o700); err != nil {
			t.Fatal(err)
		}
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: r.socket(), Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		first := r.run(r.aliceToken())
		first.wantEnd(declinedEnd(api.DesktopDeclineNewDesktopUnavailable, "the desktop of this session is already kept; attach again"))
		if err := r.wait(); err != nil {
			t.Errorf("run() = %v", err)
		}
		if len(r.startSpecs()) != 0 {
			t.Error("the keeper started a unit")
		}
		c, err := net.Dial("unix", r.socket())
		if err != nil {
			t.Fatalf("the other keeper's socket went away: %v", err)
		}
		c.Close()
	})
	t.Run("not dialable", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root dials a socket without the write right")
		}
		r := newKeeperRig(t)
		if err := os.Mkdir(r.dir, 0o700); err != nil {
			t.Fatal(err)
		}
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: r.socket(), Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		if err := os.Chmod(r.socket(), 0o000); err != nil {
			t.Fatal(err)
		}
		first := r.run(r.aliceToken())
		first.wantEnd(declinedEnd(api.DesktopDeclineNewDesktopUnavailable, fmt.Sprintf("the session helper cannot keep a desktop: dial unix %s: connect: permission denied", r.socket())))
		if err := r.wait(); err != nil {
			t.Errorf("run() = %v", err)
		}
		if _, err := os.Lstat(r.socket()); err != nil {
			t.Errorf("the keeper removed a socket it could not dial: %v", err)
		}
	})
}

// A directory the keeper cannot create declines the desktop.
func TestDesktopKeeper_NoDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root creates the directory anyway")
	}
	r := newKeeperRig(t)
	if err := os.Chmod(r.parent, 0o500); err != nil {
		t.Fatal(err)
	}
	first := r.run(r.aliceToken())
	first.wantEnd(declinedEnd(api.DesktopDeclineNewDesktopUnavailable, fmt.Sprintf("the session helper cannot keep a desktop: mkdir %s: permission denied", r.dir)))
	if err := r.wait(); err != nil {
		t.Errorf("run() = %v", err)
	}
	if len(r.startSpecs()) != 0 {
		t.Error("the keeper started a unit")
	}
}
