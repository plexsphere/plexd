//go:build linux && (amd64 || arm64)

package tunnel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop/frame"
	"github.com/plexsphere/plexd/internal/desktop/seat"
)

// The states of the seat the tests drive the helper with.
var (
	testCookie = []byte("a-secret-x-cookie")

	noSessionState   = seat.State{Unavailable: "no session is active on seat0"}
	textConsoleState = seat.State{Unavailable: "the active session on seat0 is a text console", SessionID: "tty", UID: 1000}
	aliceState       = seat.State{SessionID: "c2", UID: 1000, GID: 1001, Display: frame.DisplayX11, XDisplay: 7, XCookie: testCookie, Desktop: "XFCE", RuntimeDir: "/run/user/1000"}
	aliceWayland     = seat.State{SessionID: "c3", UID: 1000, GID: 1001, Display: frame.DisplayWayland, Desktop: "ubuntu:GNOME", RuntimeDir: "/run/user/1000"}
	bobState         = seat.State{SessionID: "c4", UID: 1002, GID: 1002, Display: frame.DisplayX11, XDisplay: 8, RuntimeDir: "/run/user/1002"}
	greeterState     = seat.State{SessionID: "c1", UID: 120, GID: 120, NobodySignedIn: true, Display: frame.DisplayX11, RuntimeDir: "/run/user/120"}
	waylandGreeter   = seat.State{Unavailable: "nobody is signed in", SessionID: "c1", UID: 120, GID: 120, NobodySignedIn: true, Display: frame.DisplayWayland}
)

func lockedState(st seat.State) seat.State {
	st.Locked, st.Unavailable = true, "the screen is locked"
	return st
}

func refusedState(st seat.State) seat.State {
	st.Unavailable = "the X server of display :8 refused the connection"
	return st
}

// fakeSeat is a seat the test sets.
type fakeSeat struct {
	mu      sync.Mutex
	state   seat.State
	hang    bool // State waits until its context ends
	changed chan struct{}
	closed  atomic.Bool
}

func newFakeSeat(st seat.State) *fakeSeat {
	return &fakeSeat{state: st, changed: make(chan struct{}, 1)}
}

func (s *fakeSeat) State(ctx context.Context) seat.State {
	s.mu.Lock()
	st, hang := s.state, s.hang
	s.mu.Unlock()
	if hang {
		<-ctx.Done()
		return seat.State{Unavailable: logindSilent}
	}
	return st
}

func (s *fakeSeat) Changed() <-chan struct{} { return s.changed }
func (s *fakeSeat) Close() error             { s.closed.Store(true); return nil }

// become changes the state without a word, as a starting X server does.
func (s *fakeSeat) become(st seat.State) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = st
}

// change changes the state and announces it.
func (s *fakeSeat) change(st seat.State) {
	s.become(st)
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

// pipeConn is one end of a connection that has deadlines and can be closed for
// writing alone. Unlike a socket it lets a synctest bubble tell that its readers
// wait.
type pipeConn struct{ in, out net.Conn }

func pipeConns() (pipeConn, pipeConn) {
	r1, w1 := net.Pipe()
	r2, w2 := net.Pipe()
	return pipeConn{in: r1, out: w2}, pipeConn{in: r2, out: w1}
}

func (c pipeConn) Read(p []byte) (int, error)         { return c.in.Read(p) }
func (c pipeConn) Write(p []byte) (int, error)        { return c.out.Write(p) }
func (c pipeConn) SetReadDeadline(t time.Time) error  { return c.in.SetReadDeadline(t) }
func (c pipeConn) SetWriteDeadline(t time.Time) error { return c.out.SetWriteDeadline(t) }
func (c pipeConn) CloseWrite() error                  { return c.out.Close() }
func (c pipeConn) Close() error {
	c.out.Close()
	return c.in.Close()
}

// fakeAgent is a screen agent without a process, played by the test.
type fakeAgent struct {
	t      *testing.T
	launch agentLaunch
	setup  frame.SetupMessage
	conn   pipeConn
	out    *frame.Writer
	got    chan helperMessage // what the helper sent after the setup

	once   sync.Once
	exited chan struct{}
	killed atomic.Bool
}

func (a *fakeAgent) exit() {
	a.once.Do(func() {
		a.conn.Close()
		close(a.exited)
	})
}

// read takes what the helper sends until the helper hangs up, and leaves then
// unless the agent is a stubborn one.
func (a *fakeAgent) read(setup chan<- helperMessage, stubborn bool) {
	first := true
	for {
		typ, payload, err := frame.Read(a.conn)
		if err != nil {
			if !stubborn {
				a.exit()
			}
			return
		}
		if first {
			first = false
			setup <- helperMessage{typ, payload}
			continue
		}
		select {
		case a.got <- helperMessage{typ, payload}:
		case <-a.exited:
			return
		}
	}
}

func (a *fakeAgent) send(t frame.Type, payload string) {
	a.t.Helper()
	if err := a.out.Write(t, []byte(payload)); err != nil {
		a.t.Errorf("agent %s: write %q: %v", a.setup.Display, byte(t), err)
	}
}

func (a *fakeAgent) end(end frame.End) {
	a.t.Helper()
	if err := a.out.WriteJSON(frame.Ended, end); err != nil {
		a.t.Errorf("agent: write the last message: %v", err)
	}
}

// received returns what the helper has sent so far, after the setup.
func (a *fakeAgent) received() string {
	var got []string
	for {
		synctest.Wait()
		select {
		case m := <-a.got:
			got = append(got, strings.TrimSpace(fmt.Sprintf("%c %s", m.typ, m.payload)))
		default:
			return strings.Join(got, ", ")
		}
	}
}

func (a *fakeAgent) gone() bool {
	synctest.Wait()
	select {
	case <-a.exited:
		return true
	default:
		return false
	}
}

// desktopRig runs a desktopHelper on a fake seat, with fake agents, and plays
// plexd.
type desktopRig struct {
	t        *testing.T
	seat     *fakeSeat
	plexd    pipeConn
	out      *frame.Writer
	launched chan *fakeAgent
	stubborn bool  // agents ignore the end of their connection
	deaf     bool  // agents read no message the test does not ask for
	startErr error // every start fails
	expiry   time.Time
	signals  chan os.Signal
	done     chan struct{}
	logs     *syncBuffer
}

func newDesktopRig(t *testing.T, st seat.State) *desktopRig {
	return &desktopRig{
		t: t, seat: newFakeSeat(st),
		launched: make(chan *fakeAgent, 64),
		signals:  make(chan os.Signal, 1),
		done:     make(chan struct{}),
		logs:     &syncBuffer{},
	}
}

// start runs the helper. The caller is inside a synctest bubble.
func (r *desktopRig) start(approval bool) *desktopRig {
	r.t.Helper()
	plexd, helper := pipeConns()
	r.plexd, r.out = plexd, frame.NewWriter(plexd)
	h := newDesktopHelper(helper, approval, slog.New(slog.NewTextHandler(r.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	h.expiry, h.signals = r.expiry, r.signals
	h.watch = func(context.Context, *slog.Logger) (desktopSeat, error) {
		if r.seat == nil {
			return nil, errors.New("no system bus")
		}
		return r.seat, nil
	}
	pid, mailbox := 0, 1024
	if r.deaf {
		mailbox = 0
	}
	h.launch = func(launch agentLaunch) (*agentProcess, error) {
		if r.startErr != nil {
			return nil, r.startErr
		}
		pid++
		helperEnd, agentEnd := pipeConns()
		a := &fakeAgent{
			t: r.t, launch: launch, conn: agentEnd, out: frame.NewWriter(agentEnd),
			got: make(chan helperMessage, mailbox), exited: make(chan struct{}),
		}
		setup := make(chan helperMessage, 1)
		go a.read(setup, r.stubborn)
		go func() {
			select {
			case m := <-setup:
				if err := json.Unmarshal(m.payload, &a.setup); m.typ != frame.Setup || err != nil {
					r.t.Errorf("first message to the agent = %q %s (%v), want the setup", byte(m.typ), m.payload, err)
				}
				r.launched <- a
			case <-a.exited:
			}
		}()
		return &agentProcess{
			conn: helperEnd, pid: pid, exited: a.exited,
			kill:   func() { a.killed.Store(true); a.exit() },
			status: func() string { return "test" },
		}, nil
	}
	go func() {
		defer close(r.done)
		defer helper.Close()
		h.run(helper)
	}()
	return r
}

// agent returns the next agent the helper starts.
func (r *desktopRig) agent() *fakeAgent { return <-r.launched }

// open plays a first agent that opens its screen, and a plexd that started the
// stream.
func (r *desktopRig) open(approval bool) *fakeAgent {
	r.t.Helper()
	a := r.agent()
	if approval {
		a.send(frame.Approval, "")
		r.want("A")
		a.send(frame.Allowed, "")
	}
	a.send(frame.Opened, "")
	r.want("O")
	r.send(frame.Bitrate, string(frame.EncodeBitrate(1500)))
	r.send(frame.Start, "")
	if got := a.received(); got != "B \x00\x00\x05\xdc, S" {
		r.t.Errorf("the agent received %q, want the bitrate and the start", got)
	}
	return a
}

func (r *desktopRig) send(t frame.Type, payload string) {
	r.t.Helper()
	if err := r.out.Write(t, []byte(payload)); err != nil {
		r.t.Errorf("plexd: write %q: %v", byte(t), err)
	}
}

// want reads the helper's next message and compares it with "<type> <payload>".
func (r *desktopRig) want(want string) {
	r.t.Helper()
	typ, payload, err := frame.Read(r.plexd)
	if got := strings.TrimSpace(fmt.Sprintf("%c %s", typ, payload)); err != nil || got != want {
		r.t.Errorf("plexd read %q, %v; want %q", got, err, want)
	}
}

// wantEnd reads the helper's last message, and that it hangs up after it.
func (r *desktopRig) wantEnd(want frame.End) {
	r.t.Helper()
	typ, payload, err := frame.Read(r.plexd)
	var got frame.End
	if err != nil || typ != frame.Ended || json.Unmarshal(payload, &got) != nil || got != want {
		r.t.Errorf("plexd read %q %s, %v; want the end %+v", byte(typ), payload, err, want)
	}
	if typ, payload, err := frame.Read(r.plexd); err == nil {
		r.t.Errorf("plexd read %q %s after the last message", byte(typ), payload)
	}
	r.finished()
}

// wantEndBy is wantEnd for an end that comes by the given time. plexd hangs up
// then, so a helper that waits on does not keep the test.
func (r *desktopRig) wantEndBy(by time.Time, want frame.End) {
	r.t.Helper()
	defer time.AfterFunc(time.Until(by), func() { _ = r.plexd.CloseWrite() }).Stop()
	r.wantEnd(want)
}

// quiet lets d pass and wants nothing from the helper meanwhile.
func (r *desktopRig) quiet(d time.Duration) {
	r.t.Helper()
	_ = r.plexd.SetReadDeadline(time.Now().Add(d))
	typ, payload, err := frame.Read(r.plexd)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		r.t.Errorf("plexd read %q %s, %v; want nothing for %v", byte(typ), payload, err, d)
	}
	_ = r.plexd.SetReadDeadline(time.Time{})
}

// noAgent wants that no agent was started that agent did not return.
func (r *desktopRig) noAgent() {
	r.t.Helper()
	synctest.Wait()
	select {
	case a := <-r.launched:
		r.t.Errorf("an agent was started for %+v", a.setup)
	default:
	}
}

// hangUp plays a plexd that stops the stream, and returns how long the helper
// took to be gone.
func (r *desktopRig) hangUp() time.Duration {
	r.t.Helper()
	start := time.Now()
	_ = r.plexd.CloseWrite()
	<-r.done
	took := time.Since(start)
	r.finished()
	return took
}

// finished waits for the helper and checks what holds after every stream.
func (r *desktopRig) finished() {
	r.t.Helper()
	<-r.done
	if r.seat != nil && !r.seat.closed.Load() {
		r.t.Error("the seat watcher was not closed")
	}
	for _, secret := range []string{string(testCookie), base64.StdEncoding.EncodeToString(testCookie)} {
		if strings.Contains(r.logs.String(), secret) {
			r.t.Errorf("the log holds the X cookie:\n%s", r.logs)
		}
	}
	r.plexd.Close()
}

func TestDesktopHelper_Declines(t *testing.T) {
	unavailable := func(detail string) frame.End {
		return frame.End{Kind: frame.EndDeclined, Reason: api.DesktopDeclineScreenUnavailable, Detail: detail}
	}
	nobody := frame.End{Kind: frame.EndDeclined, Reason: api.DesktopDeclineApprovalTimedOut, Detail: "nobody is signed in to approve the session"}

	for _, tt := range []struct {
		name     string
		state    seat.State
		approval bool
		want     frame.End
	}{
		{"no session", noSessionState, false, unavailable(noSessionState.Unavailable)},
		{"no session, with approval", noSessionState, true, unavailable(noSessionState.Unavailable)},
		{"text console, with approval", textConsoleState, true, unavailable(textConsoleState.Unavailable)},
		{"text console of a sign-in, with approval", seat.State{Unavailable: "text console", SessionID: "c1", NobodySignedIn: true}, true, unavailable("text console")},
		{"locked, with approval", lockedState(aliceWayland), true, unavailable("the screen is locked")},
		{"sign-in screen that cannot be read", waylandGreeter, false, unavailable("nobody is signed in")},
		{"sign-in screen that cannot be read, with approval", waylandGreeter, true, nobody},
		{"sign-in screen on X11, with approval", greeterState, true, nobody},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				r := newDesktopRig(t, tt.state).start(tt.approval)
				r.wantEndBy(start.Add(time.Millisecond), tt.want)
				r.noAgent()
				if took := time.Since(start); took != 0 {
					t.Errorf("declined after %v, want at once", took)
				}
			})
		})
	}

	t.Run("no logind", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			r := newDesktopRig(t, seat.State{})
			r.seat = nil
			r.start(true).wantEndBy(start.Add(time.Millisecond), unavailable("logind does not answer on this Node"))
		})
	})
	t.Run("agent does not start", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceState)
			r.startErr = errors.New("exec format error")
			r.start(false).wantEnd(unavailable("the session helper could not open the screen"))
		})
	})

	refused := frame.End{Kind: frame.EndDeclined, Reason: api.DesktopDeclineApprovalRefused}
	declines := func(reason string) func(*fakeAgent) {
		return func(a *fakeAgent) { a.end(frame.End{Kind: frame.EndDeclined, Reason: reason, Detail: "why"}) }
	}
	for _, tt := range []struct {
		name   string
		answer func(*fakeAgent)
		want   frame.End
	}{
		{"agent declines", func(a *fakeAgent) { a.end(refused) }, refused},
		{"agent declines without a reason", func(a *fakeAgent) { a.end(frame.End{Kind: frame.EndDeclined, Detail: "why"}) }, unavailable("why")},
		{"agent finds nobody to answer", declines(api.DesktopDeclineApprovalTimedOut), frame.End{Kind: frame.EndDeclined, Reason: api.DesktopDeclineApprovalTimedOut, Detail: "why"}},
		{"agent finds the screen unavailable", declines(api.DesktopDeclineScreenUnavailable), unavailable("why")},
		// An agent speaks for the screen, and not for the token or the node.
		{"agent refuses the token", declines(api.DesktopDeclineTokenRefused), unavailable("the session helper could not open the screen")},
		{"agent turns desktop sessions off", declines(api.DesktopDeclineTurnedOff), unavailable("the session helper could not open the screen")},
		{"agent declines for a reason the contract does not know", declines("not_a_contract_reason"), unavailable("the session helper could not open the screen")},
		{"screen closes before it is open", func(a *fakeAgent) { a.end(frame.End{Kind: frame.EndClosed, Detail: "lost"}) }, unavailable("the session helper could not open the screen")},
		{"agent dies", (*fakeAgent).exit, unavailable("the session helper could not open the screen")},
		{"agent says something over its limit", func(a *fakeAgent) { _, _ = a.conn.Write([]byte{byte(frame.Opened), 0, 1, 0, 1}) }, unavailable("the session helper could not open the screen")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newDesktopRig(t, aliceState).start(false)
				a := r.agent()
				tt.answer(a)
				r.wantEnd(tt.want)
				if !a.gone() {
					t.Error("the agent was left behind")
				}
			})
		})
	}
}

// TestDesktopHelper_OpensForNewSession pins that a session that takes the screen
// while the first agent opens it is opened in its place, and asked again.
func TestDesktopHelper_OpensForNewSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newDesktopRig(t, aliceState).start(true)
		alice := r.agent()
		alice.send(frame.Approval, "")
		r.want("A")
		r.seat.change(noSessionState)
		r.quiet(time.Second)
		r.seat.change(bobState)
		bob := r.agent()
		if !bob.setup.ApprovalRequired || bob.launch.uid != bobState.UID {
			t.Errorf("second agent: %+v for uid %d, want one that asks bob", bob.setup, bob.launch.uid)
		}
		if !alice.gone() {
			t.Error("the question is still on the first screen")
		}
		bob.send(frame.Allowed, "")
		bob.send(frame.Opened, "")
		r.want("O")
		r.hangUp()
	})
}

// TestDesktopHelper_WaitsForTheXServer pins that an attach gives the X server of
// a session the time a stream gives it: logind announces the session, and not
// when its X server begins to listen, so the helper asks the seat again.
func TestDesktopHelper_WaitsForTheXServer(t *testing.T) {
	t.Run("the X server starts", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, refusedState(bobState)).start(true)
			r.quiet(3 * time.Second)
			r.noAgent()
			r.seat.become(bobState)
			start := time.Now()
			bob := r.agent()
			if took := time.Since(start); took > screenPollInterval {
				t.Errorf("the screen was noticed after %v", took)
			}
			if !bob.setup.ApprovalRequired || bob.launch.uid != bobState.UID {
				t.Errorf("agent %+v for uid %d, want one that asks bob", bob.setup, bob.launch.uid)
			}
			bob.send(frame.Approval, "")
			r.want("A")
			bob.send(frame.Allowed, "")
			bob.send(frame.Opened, "")
			r.want("O")
			r.hangUp()
		})
	})
	t.Run("the X server does not start", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			r := newDesktopRig(t, refusedState(bobState)).start(false)
			r.wantEndBy(start.Add(screenSwitchGrace+screenPollInterval), frame.End{Kind: frame.EndDeclined, Reason: api.DesktopDeclineScreenUnavailable, Detail: refusedState(bobState).Unavailable})
			if took := time.Since(start); took < screenSwitchGrace || took > screenSwitchGrace+screenPollInterval {
				t.Errorf("declined after %v, want after about %v", took, screenSwitchGrace)
			}
			r.noAgent()
		})
	})
	// A session that takes the seat meanwhile has its own time.
	t.Run("another session", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, refusedState(aliceState)).start(false)
			r.quiet(8 * time.Second)
			r.seat.change(refusedState(bobState))
			r.quiet(screenSwitchGrace - time.Second)
			r.noAgent()
			r.seat.become(bobState)
			bob := r.agent()
			bob.send(frame.Opened, "")
			r.want("O")
			r.hangUp()
		})
	})
}

// The helper finds the screen through package seat, on the system bus.
func TestWatchSeat_WithoutASystemBus(t *testing.T) {
	absent := filepath.Join(t.TempDir(), "absent")
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path="+absent)
	w, err := watchSeat(t.Context(), discardLogger())
	if err == nil {
		w.Close()
		t.Fatal("watchSeat() found a seat without a system bus")
	}
	if !strings.Contains(err.Error(), absent) {
		t.Errorf("watchSeat() error = %v, want the one of a dial to %s", err, absent)
	}
}

// TestDesktopHelper_EndsAtTheTokensExpiry pins that a stream ends when its token
// expires, whether plexd hangs up or not.
func TestDesktopHelper_EndsAtTheTokensExpiry(t *testing.T) {
	expired := frame.End{Kind: frame.EndClosed, Detail: "the session token expired"}

	t.Run("while it streams", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceState)
			r.expiry = time.Now().Add(time.Hour)
			a := r.start(false).open(false)
			a.send(frame.Frame, "picture")
			r.want("F picture")
			r.quiet(time.Until(r.expiry) - time.Millisecond)
			r.wantEnd(expired)
			if !time.Now().Equal(r.expiry) {
				t.Errorf("the stream ended %v after the expiry", time.Since(r.expiry))
			}
			if !a.gone() || a.killed.Load() {
				t.Error("the agent was not told to stop")
			}
		})
	})
	t.Run("while the question is up", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceState)
			r.expiry = time.Now().Add(30 * time.Second)
			r.start(true)
			a := r.agent()
			a.send(frame.Approval, "")
			r.want("A")
			r.wantEnd(expired)
			if !a.gone() {
				t.Error("the question is still on the screen")
			}
		})
	})
	t.Run("after a switch of the screen", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceState)
			r.expiry = time.Now().Add(time.Minute)
			r.start(false).open(false)
			r.seat.change(bobState)
			bob := r.agent()
			bob.send(frame.Opened, "")
			r.wantEnd(expired)
			r.noAgent()
		})
	})
}

// TestDesktopHelper_StopsOnASignal pins that a stop signal ends the stream the
// way plexd hanging up does: the agent is told to stop and has its grace, and
// nothing waits for plexd.
func TestDesktopHelper_StopsOnASignal(t *testing.T) {
	for _, tt := range []struct {
		name               string
		stubborn, unforced bool
	}{
		{"agent leaves", false, false},
		{"agent hangs", true, false},
		{"with a frame plexd does not take", false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newDesktopRig(t, aliceState)
				r.stubborn = tt.stubborn
				a := r.start(false).open(false)
				if tt.unforced {
					a.send(frame.Frame, "picture")
					synctest.Wait()
				}
				start := time.Now()
				r.signals <- syscall.SIGTERM
				<-r.done
				if took := time.Since(start); took > agentStopGrace {
					t.Errorf("the helper took %v to stop, want at most %v", took, agentStopGrace)
				}
				if !a.gone() || a.killed.Load() != tt.stubborn {
					t.Errorf("agent gone %v, killed %v", a.gone(), a.killed.Load())
				}
				if !strings.Contains(r.logs.String(), `msg="desktop stream stopped by a signal" signal=terminated`) {
					t.Errorf("the log does not say why the stream stopped:\n%s", r.logs)
				}
				if !tt.unforced {
					if typ, payload, err := frame.Read(r.plexd); err == nil {
						t.Errorf("plexd read %q %s, want the end of the connection", byte(typ), payload)
					}
				}
				r.finished()
			})
		})
	}
}

// TestDesktopHelper_HoldsFramesBeforeApproval pins that plexd cannot have a
// picture, or reach the screen, before the person there agreed: the helper takes
// the need for it from the token, and neither an early start nor an agent that
// captures too soon gets around it.
func TestDesktopHelper_HoldsFramesBeforeApproval(t *testing.T) {
	t.Run("held until allowed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceState).start(true)
			a := r.agent()
			if !a.setup.ApprovalRequired {
				t.Error("the agent was not told to ask")
			}
			r.send(frame.Start, "")
			r.send(frame.Bitrate, string(frame.EncodeBitrate(900)))
			r.send(frame.KeyFrame, "")
			r.send(frame.Input, `{"type":"key","code":"Enter","pressed":true}`)
			r.send(frame.Clipboard, "text")
			if got := a.received(); got != "" {
				t.Errorf("the agent received %q before the approval", got)
			}
			a.send(frame.Frame, "too soon")
			a.send(frame.Approval, "")
			r.want("A")
			a.send(frame.Frame, "still too soon")
			a.send(frame.Clipboard, "too soon as well")
			r.quiet(time.Minute - time.Second)
			a.send(frame.Allowed, "")
			a.send(frame.Frame, "not open yet")
			r.quiet(time.Second)
			a.send(frame.Opened, "")
			r.want("O")
			if got := a.received(); got != "B \x00\x00\x03\x84, S" {
				t.Errorf("the agent received %q, want the bitrate and the start", got)
			}
			a.send(frame.Frame, "picture")
			r.want("F picture")
			r.send(frame.Input, "key")
			if got := a.received(); got != "I key" {
				t.Errorf("the agent received %q, want the input", got)
			}
			r.hangUp()
		})
	})
	t.Run("opened without an answer", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceState).start(true)
			a := r.agent()
			a.send(frame.Approval, "")
			r.want("A")
			a.send(frame.Opened, "")
			r.wantEnd(frame.End{Kind: frame.EndDeclined, Reason: api.DesktopDeclineScreenUnavailable, Detail: "the session helper could not open the screen"})
			if !a.gone() {
				t.Error("the agent was left behind")
			}
		})
	})
}

// TestDesktopHelper_Messages pins what passes in either direction: unknown types
// are skipped, the types of one side are not taken from the other, and a message
// over its limit ends the stream.
func TestDesktopHelper_Messages(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newDesktopRig(t, aliceState).start(false)
		a := r.open(false)

		r.send(frame.Type('?'), "newer")
		r.send(frame.Setup, `{"display":"x11","x_display":99}`)
		r.send(frame.Start, "")
		r.send(frame.KeyFrame, "")
		r.send(frame.Input, "in")
		r.send(frame.Clipboard, "Grüße")
		if got, want := a.received(), "K, I in, C Grüße"; got != want {
			t.Errorf("the agent received %q, want %q", got, want)
		}

		a.send(frame.Type('?'), "newer")
		a.send(frame.Approval, "")
		a.send(frame.Allowed, "")
		a.send(frame.Opened, "")
		a.send(frame.Frame, strings.Repeat("x", frame.MaxFrameBytes))
		r.want("F " + strings.Repeat("x", frame.MaxFrameBytes))
		a.send(frame.Clipboard, "copied")
		r.want("C copied")

		// The header of a clipboard one byte over its limit.
		_, _ = a.conn.Write([]byte{byte(frame.Clipboard), 0, 1, 0, 1})
		r.wantEnd(frame.End{Kind: frame.EndClosed, Detail: "the screen agent ended unexpectedly"})
		if !a.gone() {
			t.Error("the agent was left behind")
		}
	})
	// Nothing of the viewer reaches the screen before plexd started the stream.
	t.Run("before the start", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceState).start(false)
			a := r.agent()
			a.send(frame.Opened, "")
			r.want("O")
			r.send(frame.KeyFrame, "")
			r.send(frame.Input, "in")
			r.send(frame.Clipboard, "text")
			r.send(frame.Start, "")
			r.send(frame.Input, "in")
			if got, want := a.received(), "S, I in"; got != want {
				t.Errorf("the agent received %q, want %q", got, want)
			}
			r.hangUp()
		})
	})
	t.Run("plexd over the limit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceState).start(false)
			a := r.open(false)
			_, _ = r.plexd.Write([]byte{byte(frame.Input), 0, 1, 0, 1})
			<-r.done
			if !a.gone() || a.killed.Load() {
				t.Error("the agent was not told to stop")
			}
			r.finished()
		})
	})
}

func TestDesktopHelper_FollowsSeat(t *testing.T) {
	t.Run("sign-in screen to a user", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, greeterState).start(false)
			greeter := r.open(false)
			greeter.send(frame.Frame, "sign-in")
			r.want("F sign-in")

			// The login passes through a moment without a session, and the new X
			// server takes three seconds that logind says nothing about.
			r.seat.change(noSessionState)
			r.quiet(2 * time.Second)
			if greeter.gone() {
				t.Error("the last picture was given up in a moment without a session")
			}
			r.seat.change(refusedState(bobState))
			r.quiet(3 * time.Second)
			if !greeter.gone() {
				t.Error("the agent of the last session still runs")
			}
			r.noAgent()
			r.seat.become(bobState)
			start := time.Now()
			bob := r.agent()
			if took := time.Since(start); took > screenPollInterval {
				t.Errorf("the new screen was noticed after %v", took)
			}
			want := frame.SetupMessage{Display: frame.DisplayX11, XDisplay: 8}
			if !reflect.DeepEqual(bob.setup, want) || bob.launch != (agentLaunch{uid: 1002, gid: 1002, runtimeDir: "/run/user/1002"}) {
				t.Errorf("the new agent has %+v as %+v, want %+v as bob", bob.setup, bob.launch, want)
			}
			bob.send(frame.Approval, "")
			bob.send(frame.Allowed, "")
			bob.send(frame.Opened, "")
			if got := bob.received(); got != "B \x00\x00\x05\xdc, S" {
				t.Errorf("the new agent received %q, want the last bitrate and the start", got)
			}
			bob.send(frame.Frame, "key frame")
			r.want("F key frame")
			r.quiet(time.Hour)
			r.noAgent()
			r.hangUp()
		})
	})

	t.Run("card for a screen that cannot be read", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceState).start(false)
			alice := r.open(false)
			r.seat.change(textConsoleState)
			start := time.Now()
			r.quiet(screenSwitchGrace - time.Millisecond)
			r.noAgent()
			if !alice.gone() {
				t.Error("the agent of the hidden session still runs")
			}
			card := r.agent()
			if took := time.Since(start); took > screenSwitchGrace+screenPollInterval {
				t.Errorf("the card came after %v", took)
			}
			want := frame.SetupMessage{Display: frame.DisplayCard, Card: textConsoleState.Unavailable}
			if !reflect.DeepEqual(card.setup, want) || card.launch != (agentLaunch{uid: 65534, gid: 65534, card: true}) {
				t.Errorf("the card is %+v as %+v, want %+v as nobody", card.setup, card.launch, want)
			}
			card.send(frame.Opened, "")
			if got := card.received(); got != "B \x00\x00\x05\xdc, S" {
				t.Errorf("the card received %q, want the last bitrate and the start", got)
			}
			card.send(frame.Frame, "card")
			r.want("F card")
			r.quiet(time.Hour)
			r.noAgent()

			// Another sentence replaces the card, once the new state had its time.
			r.seat.change(noSessionState)
			r.quiet(screenSwitchGrace - time.Millisecond)
			r.noAgent()
			second := r.agent()
			if second.setup.Card != noSessionState.Unavailable || card.gone() {
				t.Errorf("second card says %q, first card gone: %v", second.setup.Card, card.gone())
			}
			second.send(frame.Opened, "")
			if !card.gone() {
				t.Error("two cards run")
			}

			// Back again. The card stays until the screen is open.
			r.seat.change(aliceState)
			alice = r.agent()
			if second.gone() {
				t.Error("the card was given up before the screen was open")
			}
			alice.send(frame.Opened, "")
			alice.send(frame.Frame, "alice")
			r.want("F alice")
			if !second.gone() {
				t.Error("the card still runs")
			}
			r.hangUp()
		})
	})

	t.Run("lock and unlock", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceWayland).start(false)
			alice := r.open(false)
			start := time.Now()
			r.seat.change(lockedState(aliceWayland))
			card := r.agent()
			if took := time.Since(start); took != 0 || card.setup.Card != "the screen is locked" {
				t.Errorf("card %q after %v, want the locked screen at once", card.setup.Card, took)
			}
			card.send(frame.Opened, "")
			if !alice.gone() {
				t.Error("the agent of the locked session still runs")
			}
			r.quiet(time.Minute)
			start = time.Now()
			r.seat.change(aliceWayland)
			alice = r.agent()
			if took := time.Since(start); took != 0 || alice.setup.Display != frame.DisplayWayland {
				t.Errorf("agent %+v after %v, want the unlocked screen at once", alice.setup, took)
			}
			alice.send(frame.Opened, "")
			if !card.gone() {
				t.Error("the card still runs")
			}
			r.hangUp()
		})
	})

	// The seat cannot tell which compositor runs; the agent finds out.
	t.Run("screen the agent cannot open", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, greeterState).start(false)
			r.open(false)
			kde := aliceWayland
			kde.Desktop = "KDE"
			start := time.Now()
			r.seat.change(kde)
			const detail = "the Wayland compositor of this session (KDE) is not supported"
			var card *fakeAgent
			tries := 0
			for card == nil {
				a := r.agent()
				if a.launch.card {
					card = a
					break
				}
				tries++
				if a.setup.Desktop != "KDE" {
					t.Fatalf("agent started for %+v", a.setup)
				}
				a.end(frame.End{Kind: frame.EndDeclined, Reason: api.DesktopDeclineScreenUnavailable, Detail: detail})
			}
			if took := time.Since(start); took < screenSwitchGrace || took > screenSwitchGrace+screenPollInterval {
				t.Errorf("the card came after %v, want about %v", took, screenSwitchGrace)
			}
			if card.setup.Card != detail || tries < 2 {
				t.Errorf("card says %q after %d tries", card.setup.Card, tries)
			}
			card.send(frame.Opened, "")
			// It is tried again in case the compositor was only late, and an
			// attempt that hangs is given up in time.
			start = time.Now()
			hung := r.agent()
			if took := time.Since(start); took > cardPollInterval {
				t.Errorf("the next attempt came after %v", took)
			}
			start = time.Now()
			late := r.agent()
			if took := time.Since(start); !hung.gone() || took > screenSwitchGrace+cardPollInterval {
				t.Errorf("the next attempt came after %v, the hung one gone: %v", took, hung.gone())
			}
			late.send(frame.Opened, "")
			if !card.gone() {
				t.Error("the card still runs")
			}
			r.hangUp()
		})
	})

	// A card that says why the last session could not be opened leaves the next
	// session its full time.
	t.Run("new session after a card", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceState).start(false)
			r.open(false)
			r.seat.change(bobState)
			broken := frame.End{Kind: frame.EndDeclined, Reason: api.DesktopDeclineScreenUnavailable, Detail: "broken"}
			for {
				a := r.agent()
				if a.launch.card {
					a.send(frame.Opened, "")
					break
				}
				a.end(broken)
			}
			// The card is up, and the session is tried once more.
			r.agent().end(broken)
			r.seat.change(refusedState(aliceState))
			r.quiet(screenSwitchGrace - time.Millisecond)
			r.noAgent()
			if card := r.agent(); card.setup.Card != refusedState(aliceState).Unavailable {
				t.Errorf("agent %+v, want the card of the new session", card.setup)
			}
			r.hangUp()
		})
	})

	// An agent that hangs does not keep the last picture up for ever.
	t.Run("agent that never opens", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, greeterState).start(false)
			r.open(false)
			start := time.Now()
			r.seat.change(bobState)
			hung := r.agent()
			card := r.agent()
			if took := time.Since(start); !card.launch.card || took > screenSwitchGrace+screenPollInterval {
				t.Errorf("agent %+v after %v, want a card", card.setup, took)
			}
			if card.setup.Card != "the session helper could not open the screen" || !hung.gone() {
				t.Errorf("card says %q, the hung agent is gone: %v", card.setup.Card, hung.gone())
			}
			r.hangUp()
		})
	})

	// The X server has no room for the watcher's look, but the agent streams.
	t.Run("agent knows better than the seat", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceState).start(false)
			alice := r.open(false)
			r.seat.change(refusedState(aliceState))
			r.quiet(time.Minute)
			r.noAgent()
			if alice.gone() {
				t.Error("a working stream was given up")
			}
			r.hangUp()
		})
	})

	t.Run("card that does not start", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceWayland).start(false)
			r.open(false)
			r.seat.change(lockedState(aliceWayland))
			r.agent().exit()
			r.wantEnd(frame.End{Kind: frame.EndClosed, Detail: "the screen is locked"})
		})
	})
}

func TestDesktopHelper_ApprovedStreamEndsOnUserSwitch(t *testing.T) {
	otherUser := frame.End{Kind: frame.EndClosed, Detail: "the screen changed to another user than the one who approved the session"}

	for _, tt := range []struct {
		name string
		to   seat.State
	}{
		{"another user", bobState},
		{"another user's locked screen", lockedState(bobState)},
		{"another user's text console", seat.State{Unavailable: "text console", SessionID: "c9", UID: 0}},
		{"sign-in screen", waylandGreeter},
		{"sign-in screen under the same uid", func() seat.State { st := greeterState; st.UID = aliceState.UID; return st }()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newDesktopRig(t, aliceState).start(true)
				alice := r.open(true)
				r.seat.change(tt.to)
				r.wantEnd(otherUser)
				r.noAgent()
				if !alice.gone() {
					t.Error("the agent was left behind")
				}
			})
		})
	}

	t.Run("a moment without a session", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceState).start(true)
			alice := r.open(true)
			r.seat.change(noSessionState)
			r.quiet(5 * time.Second)
			r.seat.change(aliceState)
			alice.send(frame.Frame, "picture")
			r.want("F picture")
			r.noAgent()
			r.hangUp()
		})
	})

	// The person who agreed is still the one at the screen, and is not asked
	// twice.
	t.Run("another session of the same user", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceState).start(true)
			r.open(true)
			r.seat.change(aliceWayland)
			second := r.agent()
			if second.setup.ApprovalRequired {
				t.Error("the second agent asks again")
			}
			// plexd hears of no second question, whatever the agent says.
			second.send(frame.Approval, "")
			second.send(frame.Allowed, "")
			second.send(frame.Opened, "")
			second.send(frame.Frame, "picture")
			r.want("F picture")
			r.hangUp()
		})
	})

	t.Run("without approval the stream goes on", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceState).start(false)
			r.open(false)
			r.seat.change(bobState)
			bob := r.agent()
			bob.send(frame.Opened, "")
			bob.send(frame.Frame, "picture")
			r.want("F picture")
			r.hangUp()
		})
	})
}

// TestDesktopHelper_CaptureClosed pins how the helper tells the lock of a screen
// from the person who pressed the compositor's stop button: the compositor
// closes the capture in both cases.
func TestDesktopHelper_CaptureClosed(t *testing.T) {
	captureClosed := frame.End{Kind: frame.EndClosed, Reason: frame.EndCaptureClosed}

	t.Run("the screen locks", func(t *testing.T) {
		for _, after := range []time.Duration{0, 1900 * time.Millisecond} {
			synctest.Test(t, func(t *testing.T) {
				r := newDesktopRig(t, aliceWayland).start(false)
				alice := r.open(false)
				alice.end(captureClosed)
				r.quiet(after)
				r.noAgent()
				r.seat.change(lockedState(aliceWayland))
				card := r.agent()
				if card.setup.Card != "the screen is locked" {
					t.Errorf("after %v: agent %+v, want the card", after, card.setup)
				}
				card.send(frame.Opened, "")
				card.send(frame.Frame, "card")
				r.want("F card")
				r.hangUp()
			})
		}
	})

	t.Run("the person stops it", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceWayland).start(false)
			r.open(false).end(captureClosed)
			start := time.Now()
			r.wantEnd(frame.End{Kind: frame.EndClosed, Detail: "the sharing was stopped at the screen"})
			if took := time.Since(start); took != screenClosedGrace {
				t.Errorf("the stream ended after %v, want %v", took, screenClosedGrace)
			}
			r.noAgent()
		})
	})

	t.Run("the session ends", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceWayland).start(false)
			r.open(false).end(captureClosed)
			r.quiet(time.Second)
			r.seat.change(greeterState)
			greeter := r.agent()
			greeter.send(frame.Opened, "")
			greeter.send(frame.Frame, "sign-in")
			r.want("F sign-in")
			r.hangUp()
		})
	})

	// The X server goes first at a logout, and logind follows.
	t.Run("the display server goes away", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceState).start(false)
			alice := r.open(false)
			r.seat.become(refusedState(aliceState))
			alice.end(frame.End{Kind: frame.EndClosed, Detail: "the X server closed the connection"})
			r.quiet(5 * time.Second)
			r.noAgent()
			r.seat.change(greeterState)
			greeter := r.agent()
			greeter.send(frame.Opened, "")
			greeter.send(frame.Frame, "sign-in")
			r.want("F sign-in")
			r.hangUp()
		})
	})

	t.Run("the capture breaks", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceWayland).start(false)
			r.open(false).end(frame.End{Kind: frame.EndClosed, Detail: "the connection to PipeWire broke"})
			r.wantEnd(frame.End{Kind: frame.EndClosed, Detail: "the connection to PipeWire broke"})
			r.noAgent()
		})
	})
}

// TestDesktopHelper_AgentDies pins that an agent that dies in the middle of a
// frame leaves no damaged one behind: plexd reads whole messages only, and then
// that the stream ended.
func TestDesktopHelper_AgentDies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newDesktopRig(t, aliceState).start(false)
		a := r.open(false)
		a.send(frame.Frame, "whole")
		r.want("F whole")
		if _, err := a.conn.Write([]byte{byte(frame.Frame), 0, 0, 0, 20, 1, 2, 3}); err != nil {
			t.Fatal(err)
		}
		r.quiet(time.Second)
		a.exit()
		r.wantEnd(frame.End{Kind: frame.EndClosed, Detail: "the screen agent ended unexpectedly"})
		r.noAgent()
	})
}

// TestDesktopHelper_HoldsAgentBack pins that a frame plexd does not take holds
// the agent back instead of piling up, and that the rest of the helper goes on
// meanwhile.
func TestDesktopHelper_HoldsAgentBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newDesktopRig(t, aliceState).start(false)
		a := r.open(false)
		var sent atomic.Int32
		go func() {
			for i := range 20 {
				if a.out.Write(frame.Frame, fmt.Appendf(nil, "%d", i)) != nil {
					return
				}
				sent.Add(1)
			}
		}()
		synctest.Wait()
		// One is on its way to plexd, one pending, and one in the hands of the
		// agent's reader.
		if got := sent.Load(); got > 3 {
			t.Errorf("the agent could send %d frames nobody took", got)
		}
		r.send(frame.Input, "key")
		if got := a.received(); got != "I key" {
			t.Errorf("the agent received %q, want the input", got)
		}
		for i := range 20 {
			r.want(fmt.Sprintf("F %d", i))
		}
		r.hangUp()
	})
}

// TestDesktopHelper_StopsWithinBounds pins that everything is gone within the two
// seconds plexd waits for the helper, whatever it waits for itself.
func TestDesktopHelper_StopsWithinBounds(t *testing.T) {
	for _, tt := range []struct {
		name  string
		setup func(*desktopRig)
		busy  func(*testing.T, *desktopRig) []*fakeAgent
		want  time.Duration
	}{
		{"agent leaves", nil, func(t *testing.T, r *desktopRig) []*fakeAgent {
			return []*fakeAgent{r.open(false)}
		}, 0},
		{"agent hangs", func(r *desktopRig) { r.stubborn = true }, func(t *testing.T, r *desktopRig) []*fakeAgent {
			return []*fakeAgent{r.open(false)}
		}, agentStopGrace},
		{"while the screen opens", func(r *desktopRig) { r.stubborn = true }, func(t *testing.T, r *desktopRig) []*fakeAgent {
			return []*fakeAgent{r.agent()}
		}, agentStopGrace},
		{"with a frame nobody takes", nil, func(t *testing.T, r *desktopRig) []*fakeAgent {
			a := r.open(false)
			go func() {
				for a.out.Write(frame.Frame, []byte("picture")) == nil {
				}
			}()
			synctest.Wait()
			return []*fakeAgent{a}
		}, 0},
		{"while logind hangs", nil, func(t *testing.T, r *desktopRig) []*fakeAgent {
			a := r.open(false)
			r.seat.mu.Lock()
			r.seat.hang = true
			r.seat.mu.Unlock()
			r.seat.change(aliceState)
			synctest.Wait()
			return []*fakeAgent{a}
		}, 0},
		{"while logind hangs at first", func(r *desktopRig) { r.seat.hang = true }, func(*testing.T, *desktopRig) []*fakeAgent {
			synctest.Wait()
			return nil
		}, 0},
		{"between two screens", func(r *desktopRig) { r.stubborn = true }, func(t *testing.T, r *desktopRig) []*fakeAgent {
			first := r.open(false)
			r.seat.change(bobState)
			return []*fakeAgent{first, r.agent()}
		}, agentStopGrace},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newDesktopRig(t, aliceState)
				if tt.setup != nil {
					tt.setup(r)
				}
				r.start(false)
				agents := tt.busy(t, r)
				if took := r.hangUp(); took > tt.want {
					t.Errorf("the helper took %v to stop, want %v", took, tt.want)
				}
				for i, a := range agents {
					if !a.gone() || a.killed.Load() != r.stubborn {
						t.Errorf("agent %d: gone %v, killed %v", i, a.gone(), a.killed.Load())
					}
				}
			})
		})
	}

	// An agent that reads nothing must not hold up plexd's stop signal behind
	// the input that waits for it.
	t.Run("agent takes no input", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceState)
			r.deaf = true
			a := r.start(false).open(false)
			for range 1000 {
				r.send(frame.Input, "key")
			}
			if took := r.hangUp(); took != agentStopGrace || !a.killed.Load() {
				t.Errorf("the helper took %v to stop, want %v", took, agentStopGrace)
			}
		})
	})
	t.Run("agent takes no input for too long", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDesktopRig(t, aliceState)
			r.deaf = true
			r.start(false).open(false)
			wrote := make(chan struct{})
			go func() {
				defer close(wrote)
				big := make([]byte, frame.MaxMessageBytes)
				for r.out.Write(frame.Clipboard, big) == nil {
					time.Sleep(time.Millisecond) // lets the bubble's clock run
				}
			}()
			r.wantEnd(frame.End{Kind: frame.EndClosed, Detail: "the screen agent stopped taking input"})
			<-wrote
		})
	})
}
