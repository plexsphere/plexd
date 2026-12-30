//go:build linux && (amd64 || arm64)

package tunnel

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/frame"
)

// The details of a new desktop that the keeper gives itself. The others come
// from superuserRefusal, from the unit and from the agent.
const (
	keeperNoUser          = "the session token names no user"
	keeperUsersUnreadable = "the session helper cannot read the users of this Node"
	keeperCannotKeep      = "the session helper cannot keep a desktop: "
	keeperKeptElsewhere   = "the desktop of this session is already kept; attach again"
	keeperUnstartable     = "the session helper could not start the desktop"
	keeperJustEnded       = "the desktop of this session just ended; attach again"
	keeperTakenOver       = "a later attach took the desktop"
	keeperAgentLost       = "the desktop's agent ended unexpectedly"
	keeperAgentEnded      = "the desktop ended"
	keeperAgentStuck      = "the desktop's agent stopped taking input"
	keeperEndRequested    = "the desktop of this session was ended"
	keeperStopped         = "the session helper that kept the desktop was stopped"
)

// keeperConfigUnreadable is the refusal of a later attach when the keeper cannot
// read the node's configuration again. plexd declines it as it declines a fresh
// helper that cannot read the configuration and leaves without an answer.
const keeperConfigUnreadable = "the session helper cannot read the node's configuration"

const (
	// keeperAttachQueue is the room for what waits for one attach: Opened, one
	// message of the agent's, and the last message. No more is ever queued.
	keeperAttachQueue = 4
	// keeperAcceptRetry is the wait after an accept that failed, for one, when
	// the helper ran out of descriptors.
	keeperAcceptRetry = 100 * time.Millisecond
)

// keeperStartUnit starts the unit of a new desktop, and keeperSocketDir holds
// the sockets of the keepers. They are variables so a test can run a whole
// helper process, its stop signals included, with a unit and a directory of
// its own.
var (
	keeperStartUnit = startDesktopUnit
	keeperSocketDir = DefaultDesktopKeeperDir
)

// runDesktopKeeper serves the first attach of a new desktop, the request on
// conn, which runDesktopHelper checked: it starts the desktop's unit for the
// user the token names and keeps the desktop on a socket of its own for the
// session's later attaches. It returns once the desktop ended, so the helper
// process lives that long.
func runDesktopKeeper(conn *net.UnixConn, req decodedLaunchRequest, claims DesktopTokenClaims, keys []ed25519.PublicKey, cfg HelperDesktopConfig, logger *slog.Logger) error {
	k := newDesktopKeeper(keys, cfg, logger)
	// DECISION: the stop signals count from before the start of the unit. Go's
	// default would end the helper in the middle of the start, and leave the
	// unit running and the socket behind.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, desktopStopSignals...)
	defer signal.Stop(signals)
	k.signals = signals
	return k.run(conn, req, claims)
}

// desktopKeeper keeps the new desktop of one session between the attaches of
// that session. One goroutine, that of loop, owns the state of the desktop and
// of its attaches. It never waits for plexd, the agent or systemd: each
// connection has a goroutine that reads and one that writes, and the unit
// starts in a goroutine of its own.
//
// One attach at a time is current: its messages reach the agent, and the
// agent's reach it. An attach becomes current at its Start, and the attach that
// was current ends there. Between two current attaches the agent is paused.
type desktopKeeper struct {
	logger *slog.Logger
	keys   []ed25519.PublicKey
	cfg    HelperDesktopConfig

	// The seams to the machine, which tests replace: how the user is looked up
	// and the unit started, where the socket goes, who is at the other end of
	// a connection, and the signals that end the desktop.
	lookup  func(name string) (loginUser, error)
	start   func(ctx context.Context, spec desktopUnitSpec) (*desktopUnit, error)
	dir     string
	peerUID func(conn *net.UnixConn) (uint32, error)
	signals <-chan os.Signal
	// ioTimeout bounds every write to plexd, and stopGrace how long the agent
	// has to leave once told to.
	ioTimeout, stopGrace time.Duration

	// sessionID and account are the first attach's, which every later one is
	// checked against. The desktop runs as account.
	sessionID string
	account   loginUser

	// The ways to the goroutine of loop.
	attaches  chan *keeperAttach
	ends      chan *net.UnixConn
	fromPlexd chan keeperMessage
	taken     chan *keeperAttach
	fromAgent chan keeperAgentMessage
	// quit is closed once loop takes nothing more, agentQuit once nothing the
	// agent says counts, and gone once the desktop is gone.
	quit, agentQuit, gone chan struct{}
	routines              sync.WaitGroup

	// What the goroutine of loop owns.
	agent    *keeperAgent
	unit     *desktopUnit
	opened   bool
	attached []*keeperAttach // in the order they came, the dropped ones removed
	current  *keeperAttach
	// pending is a message of the agent's the current attach has not taken
	// yet. While there is one, no message of the agent's is read.
	pending *helperMessage
	// expiry is the latest exp of the tokens the keeper admitted.
	expiry      time.Time
	expiryTimer *time.Timer
	// ending holds the connections of end requests, which close once the
	// desktop is gone.
	ending []*net.UnixConn
	// lastWord is the agent's last message, and agentGone is true once its
	// connection ended.
	lastWord  *frame.End
	agentGone bool
	attachIDs int
}

// keeperAttach is one connection of plexd that attaches to the desktop.
type keeperAttach struct {
	id     int
	first  bool // the connection the helper was started with
	conn   *net.UnixConn
	in     io.Reader
	expiry time.Time
	// out is what its writer sends; closing it ends the connection once all of
	// it is written.
	out chan helperMessage

	// What the goroutine of loop owns. answered is true once it read Opened or
	// a decline, started once it sent Start, keyed once it was passed a key
	// frame since it became current, and busy while a message of the agent's
	// is on its way to it. bitrate is the last one it sent.
	answered, started, keyed, busy, dropped bool
	bitrate                                 []byte
}

// keeperMessage is what an attach sent, or the error that ended its
// connection.
type keeperMessage struct {
	a *keeperAttach
	helperMessage
	err error
}

// keeperAgentMessage is what the agent sent, or the error that ended its
// connection.
type keeperAgentMessage struct {
	helperMessage
	err error
}

// keeperStart is how the start of the unit went.
type keeperStart struct {
	unit *desktopUnit
	err  error
}

// keeperEnd is why the desktop ends.
type keeperEnd struct {
	reason string
	// last is what the attaches that read Opened read last; nil stands for the
	// agent's own last word. decline is what those that did not read Opened yet
	// read; nil stands for keeperJustEnded.
	last, decline *frame.End
}

func newDesktopKeeper(keys []ed25519.PublicKey, cfg HelperDesktopConfig, logger *slog.Logger) *desktopKeeper {
	return &desktopKeeper{
		logger:    logger,
		keys:      keys,
		cfg:       cfg,
		lookup:    loginUserLookup,
		start:     keeperStartUnit,
		dir:       keeperSocketDir,
		peerUID:   peerUIDOf,
		ioTimeout: sessionHelperIOTimeout,
		stopGrace: agentStopGrace,
	}
}

// run serves the first attach, conn with req and its token's claims, and keeps
// the desktop until it ends. It returns an error only when it could not answer
// the first attach.
func (k *desktopKeeper) run(conn *net.UnixConn, req decodedLaunchRequest, claims DesktopTokenClaims) error {
	k.sessionID = req.SessionID
	k.logger = k.logger.With("session_id", req.SessionID)
	k.logger.Info("session helper keeps a new desktop, which asks nobody for approval", "user", claims.User, "approval_required", claims.ApprovalRequired)

	if len(k.cfg.DesktopUnitCommand) == 0 {
		return writeDecline(conn, declinedEnd(api.DesktopDeclineNewDesktopUnavailable, desktopHelperMissing), k.logger)
	}
	if claims.User == "" {
		return writeDecline(conn, declinedEnd(api.DesktopDeclineUserUnknown, keeperNoUser), k.logger)
	}
	account, err := k.lookup(claims.User)
	switch {
	case errors.Is(err, errLoginUserUnknown):
		return writeDecline(conn, declinedEnd(api.DesktopDeclineUserUnknown, fmt.Sprintf("user %q does not exist on this node", claims.User)), k.logger)
	case err != nil:
		k.logger.Warn("session helper cannot read the users", "error", err)
		return writeDecline(conn, declinedEnd(api.DesktopDeclineNewDesktopUnavailable, keeperUsersUnreadable), k.logger)
	}
	if reason := superuserRefusal(claims.SuperuserDenied, account); reason != "" {
		return writeDecline(conn, declinedEnd(api.DesktopDeclineNewDesktopUnavailable, reason), k.logger)
	}
	k.account = account

	ln, err := k.listen()
	if errors.Is(err, errKeptElsewhere) {
		return writeDecline(conn, declinedEnd(api.DesktopDeclineNewDesktopUnavailable, keeperKeptElsewhere), k.logger)
	}
	if err != nil {
		return writeDecline(conn, declinedEnd(api.DesktopDeclineNewDesktopUnavailable, keeperCannotKeep+err.Error()), k.logger)
	}
	k.serve(ln, conn, req.rest, claims.Expiry)
	return nil
}

// errKeptElsewhere means that a keeper answers on the socket of the session.
var errKeptElsewhere = errors.New("session helper: another keeper answers")

// listen takes the keeper socket of the session: in dir, under the
// directory's lock, in place of a socket nobody answers on, and for root alone.
//
// DECISION: only a dial refused (ECONNREFUSED) or a path that does not exist
// (ENOENT) leaves the path to this keeper. A live keeper whose backlog is full
// refuses a dial with EAGAIN, and its socket must stay.
func (k *desktopKeeper) listen() (*net.UnixListener, error) {
	if err := os.Mkdir(k.dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	lock, err := lockDesktopKeeperDir(k.dir)
	if err != nil {
		return nil, err
	}
	// The lock is the keeper's while it takes the socket, and plexd's while it
	// removes one nobody answers on.
	defer lock.Close()

	path := desktopKeeperSocket(k.dir, k.sessionID)
	c, err := net.Dial("unix", path)
	switch {
	case err == nil:
		c.Close()
		return nil, errKeptElsewhere
	case errors.Is(err, syscall.ECONNREFUSED):
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	// The directory lets nobody but root in, so the socket needs no umask to
	// be root's alone from the start; the mode says so all the same.
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// serve keeps the desktop: it starts the unit, takes attaches on ln and the
// first attach on first, whose request was followed by rest, and returns once
// the desktop ended and everything it started is gone.
func (k *desktopKeeper) serve(ln *net.UnixListener, first *net.UnixConn, rest []byte, expiry time.Time) {
	k.attaches = make(chan *keeperAttach)
	k.ends = make(chan *net.UnixConn)
	k.fromPlexd = make(chan keeperMessage)
	k.taken = make(chan *keeperAttach)
	k.fromAgent = make(chan keeperAgentMessage)
	k.quit = make(chan struct{})
	k.agentQuit = make(chan struct{})
	k.gone = make(chan struct{})
	k.expiryTimer = time.NewTimer(time.Hour)
	k.expiryTimer.Stop()
	defer k.expiryTimer.Stop()

	k.routines.Go(func() { k.accept(ln) })
	k.admit(&keeperAttach{first: true, conn: first, in: io.MultiReader(bytes.NewReader(rest), first), expiry: expiry})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := k.launch(ctx)
	end, starting := k.loop(started)
	if !starting {
		started = nil
	}
	k.finish(ln, end, cancel, started)
}

// launch starts the unit, with the agent's end of a new socketpair as its
// standard input, and yields how that went.
func (k *desktopKeeper) launch(ctx context.Context) <-chan keeperStart {
	started := make(chan keeperStart, 1)
	local, remote, err := newSocketpair()
	if err != nil {
		started <- keeperStart{err: err}
		return started
	}
	fc, err := net.FileConn(local)
	local.Close()
	if err != nil {
		remote.Close()
		started <- keeperStart{err: fmt.Errorf("session helper: wrap the socketpair: %w", err)}
		return started
	}
	k.agent = newKeeperAgent(fc.(*net.UnixConn))
	k.routines.Go(k.readAgent)
	k.routines.Go(k.agent.write)
	k.routines.Go(func() {
		unit, err := k.start(ctx, desktopUnitSpec{User: k.account.name, Command: k.cfg.DesktopUnitCommand, Stdin: remote})
		// The unit has its own copy now. The keeper's would keep the agent's
		// connection open past the agent's end.
		remote.Close()
		started <- keeperStart{unit: unit, err: err}
	})
	return started
}

// loop serves the desktop until it ends, and says why. starting is true while
// the start of the unit still runs.
func (k *desktopKeeper) loop(started <-chan keeperStart) (end keeperEnd, starting bool) {
	starting = true
	var exited <-chan struct{}
	for {
		var e *keeperEnd
		// What the agent says counts once the unit is known to have started.
		fromAgent := k.fromAgent
		if k.pending != nil || starting {
			fromAgent = nil
		}
		waitStart := started
		if !starting {
			waitStart = nil
		}
		select {
		case r := <-waitStart:
			starting = false
			if e = k.started(r); e == nil {
				exited = k.unit.Exited()
			}
		case a := <-k.attaches:
			k.admit(a)
		case c := <-k.ends:
			k.ending = append(k.ending, c)
			e = &keeperEnd{reason: "an end request", last: closedEnd(keeperEndRequested)}
		case m := <-k.fromPlexd:
			e = k.plexdSaid(m)
		case a := <-k.taken:
			k.tookMessage(a)
		case m := <-fromAgent:
			e = k.agentSaid(m)
		case <-exited:
			// The unit's main process, the shell that runs the agent, exits
			// with the agent, and the agent with it. What the agent wrote
			// before it ended is still to be read. Its connection may stay
			// open past the agent: systemd may hold the unit's copy.
			exited = nil
			k.logger.Info("desktop's agent exited", "pid", k.unit.PID)
			_ = k.agent.conn.SetReadDeadline(time.Now().Add(k.stopGrace))
		case <-k.expiryTimer.C:
			e = &keeperEnd{reason: "the session token expired", last: closedEnd(tokenExpired)}
		case sig := <-k.signals:
			e = &keeperEnd{reason: "signal " + sig.String(), last: closedEnd(keeperStopped)}
		}
		if e != nil {
			return *e, starting
		}
	}
}

// started takes in the start of the unit, and tells the agent what to start.
func (k *desktopKeeper) started(r keeperStart) *keeperEnd {
	if r.err != nil {
		var decline *desktop.DeclineError
		if !errors.As(r.err, &decline) {
			k.logger.Error("session helper could not start the desktop unit", "error", r.err)
			decline = &desktop.DeclineError{Reason: api.DesktopDeclineNewDesktopUnavailable, Detail: keeperUnstartable}
		}
		return &keeperEnd{reason: "the desktop unit did not start", decline: declinedEnd(decline.Reason, decline.Detail)}
	}
	k.unit = r.unit
	k.logger.Info("desktop started", "user", k.account.name, "unit", r.unit.Name, "pid", r.unit.PID, "logind_session", r.unit.Session)
	// A new desktop has nobody to ask, so ApprovalRequired is never set.
	payload, err := json.Marshal(frame.SetupMessage{Display: frame.DisplayNew, Session: k.cfg.NewDesktopSession})
	if err != nil {
		return &keeperEnd{reason: "the setup did not encode", decline: declinedEnd(api.DesktopDeclineNewDesktopUnavailable, keeperUnstartable)}
	}
	k.agent.send(frame.Setup, payload)
	return nil
}

// admit takes a on as an attach, and answers it at once when the desktop is
// open.
func (k *desktopKeeper) admit(a *keeperAttach) {
	k.attachIDs++
	a.id = k.attachIDs
	a.out = make(chan helperMessage, keeperAttachQueue)
	k.attached = append(k.attached, a)
	k.logger.Debug("desktop attach admitted", "attach", a.id, "first", a.first)
	if a.expiry.After(k.expiry) {
		k.expiry = a.expiry
		k.expiryTimer.Reset(time.Until(a.expiry))
	}
	k.routines.Go(func() { k.readPlexd(a) })
	k.routines.Go(func() { k.writePlexd(a) })
	if k.opened {
		k.answer(a)
	}
}

func (k *desktopKeeper) answer(a *keeperAttach) {
	a.answered = true
	k.queue(a, helperMessage{typ: frame.Opened})
}

// plexdSaid handles what an attach sent. Nothing but the start and the bitrate
// counts before it is current.
func (k *desktopKeeper) plexdSaid(m keeperMessage) *keeperEnd {
	a := m.a
	switch {
	case a.dropped:
		return nil
	case m.err != nil:
		return k.hungUp(a, m.err)
	}
	switch m.typ {
	case frame.Start:
		if a.started {
			return nil
		}
		a.started = true
		if a.answered {
			return k.makeCurrent(a)
		}
	case frame.Bitrate:
		a.bitrate = m.payload
		if a == k.current {
			return k.tell(m.helperMessage)
		}
	default:
		if a == k.current {
			return k.tell(m.helperMessage)
		}
	}
	return nil
}

// hungUp handles an attach whose connection ended, or that took no message in
// time. That never ends the desktop, but for the attach that asked for it
// before it was open.
func (k *desktopKeeper) hungUp(a *keeperAttach, err error) *keeperEnd {
	if a.first && !k.opened {
		return &keeperEnd{reason: "the first attach left before the desktop was open"}
	}
	k.drop(a, nil)
	if a != k.current {
		return nil
	}
	why := "plexd hung up"
	if !errors.Is(err, io.EOF) {
		why = err.Error()
	}
	k.logger.Info("desktop detached", "attach", a.id, "reason", why)
	k.current, k.pending = nil, nil
	return k.tell(helperMessage{typ: frame.Pause})
}

// makeCurrent makes a the attach that streams the desktop, and ends the one
// that did.
func (k *desktopKeeper) makeCurrent(a *keeperAttach) *keeperEnd {
	if old := k.current; old != nil {
		k.drop(old, closedEnd(keeperTakenOver))
		k.logger.Info("desktop detached", "attach", old.id, "reason", keeperTakenOver)
		if e := k.tell(helperMessage{typ: frame.Pause}); e != nil {
			return e
		}
	}
	k.current, k.pending = a, nil
	a.keyed = false
	k.logger.Info("desktop attached", "attach", a.id)
	if a.bitrate != nil {
		if e := k.tell(helperMessage{typ: frame.Bitrate, payload: a.bitrate}); e != nil {
			return e
		}
	}
	return k.tell(helperMessage{typ: frame.Start})
}

// tell sends the agent m, and ends the desktop when the agent takes nothing any
// more.
func (k *desktopKeeper) tell(m helperMessage) *keeperEnd {
	if k.agent.send(m.typ, m.payload) {
		return nil
	}
	return &keeperEnd{reason: "the desktop's agent stopped taking input", last: closedEnd(keeperAgentStuck)}
}

// agentSaid handles what the agent sent. Only whole messages arrive here.
func (k *desktopKeeper) agentSaid(m keeperAgentMessage) *keeperEnd {
	if m.err != nil {
		k.agentGone = true
		if !errors.Is(m.err, io.EOF) && !errors.Is(m.err, os.ErrDeadlineExceeded) {
			k.logger.Warn("connection to the desktop's agent broke", "error", m.err)
		}
		return k.agentEnded()
	}
	switch m.typ {
	case frame.Opened:
		return k.desktopOpened()
	case frame.Frame, frame.Clipboard:
		k.toCurrent(m.helperMessage)
	case frame.Ended:
		var end frame.End
		if err := json.Unmarshal(m.payload, &end); err != nil {
			k.logger.Warn("the desktop's agent sent a last message that is not valid", "error", err)
			return k.agentEnded()
		}
		k.lastWord = &end
		return k.agentEnded()
	}
	// Approval and Allowed above all: a new desktop asks nobody.
	return nil
}

// desktopOpened answers every attach that waits, and makes current those that
// started already.
func (k *desktopKeeper) desktopOpened() *keeperEnd {
	if k.opened {
		return nil
	}
	k.opened = true
	k.logger.Info("desktop opened", "unit", k.unit.Name)
	for _, a := range slices.Clone(k.attached) {
		k.answer(a)
		if a.started {
			if e := k.makeCurrent(a); e != nil {
				return e
			}
		}
	}
	return nil
}

// toCurrent passes m, a frame or a text of the agent's, to the current attach,
// or drops it without one.
//
// DECISION: an attach that became current gets no frame before a key frame.
// What the agent encoded before its pause may still be on its way, and the
// viewer of the new attach could not decode it.
func (k *desktopKeeper) toCurrent(m helperMessage) {
	a := k.current
	if !k.opened || a == nil {
		return
	}
	if m.typ == frame.Frame && !a.keyed {
		key, _, _, err := frame.DecodeFrame(m.payload)
		if err != nil || !key {
			return
		}
		a.keyed = true
	}
	if a.busy {
		k.pending = &m
		return
	}
	a.busy = true
	k.queue(a, m)
}

// tookMessage hands the current attach what is pending, once it took the
// message before.
func (k *desktopKeeper) tookMessage(a *keeperAttach) {
	if a != k.current {
		return
	}
	a.busy = false
	if k.pending != nil {
		m := *k.pending
		k.pending = nil
		a.busy = true
		k.queue(a, m)
	}
}

// agentEnded is the end of a desktop whose agent ended. Before the desktop was
// open that is a decline: the agent's, when it declined for a reason that is
// its own, and keeperUnstartable otherwise.
func (k *desktopKeeper) agentEnded() *keeperEnd {
	if k.opened {
		return &keeperEnd{reason: "the desktop's agent ended"}
	}
	w := k.lastWord
	if w != nil && w.Kind == frame.EndDeclined && w.Reason == api.DesktopDeclineNewDesktopUnavailable {
		return &keeperEnd{reason: "the desktop's agent declined", decline: declinedEnd(w.Reason, cmp.Or(desktop.CleanDetail(w.Detail), keeperUnstartable))}
	}
	if w != nil {
		k.logger.Warn("the desktop's agent declined for a reason that is not its own", "kind", w.Kind, "reason", w.Reason, "detail", desktop.CleanDetail(w.Detail))
	}
	return &keeperEnd{reason: "the desktop's agent did not open the desktop", decline: declinedEnd(api.DesktopDeclineNewDesktopUnavailable, keeperUnstartable)}
}

// queue hands m to the writer of a. It never waits: keeperAttachQueue has room
// for everything loop queues for one attach.
func (k *desktopKeeper) queue(a *keeperAttach, m helperMessage) {
	select {
	case a.out <- m:
	default:
		k.logger.Error("session helper dropped a message to plexd", "attach", a.id, "type", string(rune(m.typ)))
	}
}

// drop ends the attach a after last, when there is one.
func (k *desktopKeeper) drop(a *keeperAttach, last *frame.End) {
	if a.dropped {
		return
	}
	a.dropped = true
	if last != nil {
		if payload, err := json.Marshal(last); err == nil {
			k.queue(a, helperMessage{typ: frame.Ended, payload: payload})
		}
	}
	close(a.out)
	k.attached = slices.DeleteFunc(k.attached, func(b *keeperAttach) bool { return b == a })
}

// finish ends the desktop for end: it stops listening and removes the socket
// first, answers the attaches that wait, tells the agent to stop and gives it
// stopGrace, kills what is left of the unit, and only then closes the
// connections of end requests and gives the attaches their last message.
// cancel calls the start of the unit off, and started yields the start of the
// unit while it still runs, and is nil after.
func (k *desktopKeeper) finish(ln *net.UnixListener, end keeperEnd, cancel context.CancelFunc, started <-chan keeperStart) {
	close(k.quit)
	_ = ln.Close()
	decline := cmp.Or(end.decline, declinedEnd(api.DesktopDeclineNewDesktopUnavailable, keeperJustEnded))
	for _, a := range slices.Clone(k.attached) {
		if !a.answered {
			k.drop(a, decline)
		}
	}

	cancel()
	if started != nil {
		if r := <-started; r.err == nil {
			// The start won the race with the end.
			k.unit = r.unit
			k.logger.Info("desktop started", "user", k.account.name, "unit", r.unit.Name, "pid", r.unit.PID, "logind_session", r.unit.Session)
		}
	}
	k.stopAgent()
	if k.unit != nil {
		k.unit.Kill()
	}
	close(k.gone)
	for _, c := range k.ending {
		c.Close()
	}

	last := end.last
	switch {
	case last != nil:
	case k.lastWord != nil:
		last = closedEnd(cmp.Or(desktop.CleanDetail(k.lastWord.Detail), keeperAgentEnded))
	default:
		last = closedEnd(keeperAgentLost)
	}
	for _, a := range slices.Clone(k.attached) {
		k.drop(a, last)
	}
	k.logger.Info("desktop ended", "reason", end.reason)
	if k.agent != nil {
		k.agent.conn.Close()
	}
	k.routines.Wait()
}

// stopAgent half-closes the agent's connection, which tells it to stop, and
// waits stopGrace at most for its end: the end of its connection, or the end of
// the unit's main process, the shell that exits with the agent. What it says
// meanwhile may be its last word.
func (k *desktopKeeper) stopAgent() {
	defer close(k.agentQuit)
	if k.agent == nil {
		return
	}
	k.agent.stop()
	if k.agentGone || k.unit == nil {
		// Without a unit no agent runs.
		return
	}
	exited := k.unit.Exited()
	grace := time.NewTimer(k.stopGrace)
	defer grace.Stop()
	for {
		select {
		case m := <-k.fromAgent:
			if m.err != nil {
				return
			}
			var end frame.End
			if m.typ == frame.Ended && k.lastWord == nil && json.Unmarshal(m.payload, &end) == nil {
				k.lastWord = &end
			}
		case <-exited:
			return
		case <-grace.C:
			return
		}
	}
}

// accept takes the connections to the socket until it is closed.
func (k *desktopKeeper) accept(ln *net.UnixListener) {
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			k.logger.Warn("session helper could not take a connection", "error", err)
			select {
			case <-k.quit:
				return
			case <-time.After(keeperAcceptRetry):
			}
			continue
		}
		k.routines.Go(func() { k.handshake(conn) })
	}
}

// handshake reads the request on a connection to the socket and hands it to
// loop. A connection of anybody but root closes at once, and a request the
// keeper does not serve is refused as RunSessionHelper refuses it.
func (k *desktopKeeper) handshake(conn *net.UnixConn) {
	uid, err := k.peerUID(conn)
	if err != nil || uid != 0 {
		k.logger.Warn("session helper closed a connection that is not root's", "uid", uid, "error", err)
		conn.Close()
		return
	}
	// readLaunchRequest waits sessionHelperIOTimeout at most, so finish never
	// waits longer for a request still on its way, which then reads that the
	// desktop ended.
	req, files, err := readLaunchRequest(conn)
	// Neither request the keeper serves takes a descriptor.
	closeFiles(files)
	if err != nil {
		k.logger.Warn("session helper could not read a request", "error", err)
		conn.Close()
		return
	}
	refuse := func(reason string) {
		k.logger.Warn("session helper refused a request", "reason", reason)
		_ = writeHelperResponse(conn, helperResponse{Error: reason})
		conn.Close()
	}
	switch {
	case req.malformed != "":
		refuse(req.malformed)
		return
	case req.Mode != LaunchModeDesktop && req.Mode != LaunchModeDesktopEnd:
		// A keeper runs no shell and no command.
		refuse(fmt.Sprintf("unknown mode %q", req.Mode))
		return
	case len(files) != req.fileCount():
		refuse(fmt.Sprintf("expected %d file descriptors, got %d", req.fileCount(), len(files)))
		return
	}

	if req.Mode == LaunchModeDesktopEnd {
		// DECISION: an end request carries no session id the keeper checks.
		// plexd's sweep knows the socket's name only, and root alone gets here.
		k.logger.Info("session helper was asked to end the desktop")
		select {
		case k.ends <- conn:
		case <-k.quit:
			<-k.gone
			conn.Close()
		}
		return
	}

	a, refusal, decline := k.check(conn, req)
	switch {
	case refusal != "":
		refuse(refusal)
		return
	case decline != nil:
		_ = writeDecline(conn, decline, k.logger)
		conn.Close()
		return
	}
	select {
	case k.attaches <- a:
	case <-k.quit:
		_ = writeDecline(conn, declinedEnd(api.DesktopDeclineNewDesktopUnavailable, keeperJustEnded), k.logger)
		conn.Close()
	}
}

// check checks a later attach as runDesktopHelper checks the first: the
// configuration, the token, and what the request names. The token must be one
// of the keeper's own session, whatever session the request names, for the
// mode new_desktop and the desktop's user, and must not deny the superuser when
// the desktop runs as user id 0. check returns the attach, or the refusal or
// the decline the connection reads instead.
//
// DECISION: the configuration is read again for each later attach (Reload), so
// an opt-out or a new pinned key reaches a kept desktop as it reaches a fresh
// helper. A refused attach leaves the desktop running: the end of a session is
// plexd's to say, and plexd ends kept desktops when it restarts with desktop
// sessions turned off.
func (k *desktopKeeper) check(conn *net.UnixConn, req decodedLaunchRequest) (*keeperAttach, string, *frame.End) {
	allowed, keys := k.cfg.Allowed, k.keys
	if k.cfg.Reload != nil {
		var err error
		if allowed, keys, err = k.cfg.Reload(); err != nil {
			k.logger.Warn("session helper cannot read the node's configuration, so it refuses the attach", "error", err)
			return nil, keeperConfigUnreadable, nil
		}
	}
	if !allowed {
		return nil, refusalDesktopDisabled, nil
	}
	claims, err := VerifyDesktopSessionToken(req.Token, keys, k.sessionID, time.Now())
	if err != nil {
		return nil, refusalTokenPrefix + err.Error(), nil
	}
	if req.User != "" || req.Command != "" || req.Term != "" || req.PTY {
		return nil, "desktop request names a user, a command or a terminal", nil
	}
	if claims.Mode != api.DesktopModeNewDesktop || claims.User != k.account.name {
		return nil, "", declinedEnd(api.DesktopDeclineNewDesktopUnavailable, fmt.Sprintf("the desktop of this session runs for user %q", k.account.name))
	}
	if reason := superuserRefusal(claims.SuperuserDenied, k.account); reason != "" {
		return nil, "", declinedEnd(api.DesktopDeclineNewDesktopUnavailable, reason)
	}
	return &keeperAttach{conn: conn, in: io.MultiReader(bytes.NewReader(req.rest), conn), expiry: claims.Expiry}, "", nil
}

// readPlexd hands loop what an attach sends, until its connection ends. A
// half-close is the end of the attach, never of the desktop.
func (k *desktopKeeper) readPlexd(a *keeperAttach) {
	r := bufio.NewReaderSize(a.in, frame.MaxMessageBytes)
	for {
		t, payload, err := frame.Read(r)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				k.logger.Warn("connection to plexd broke", "attach", a.id, "error", err)
			}
			k.toLoop(keeperMessage{a: a, err: err})
			return
		}
		switch t {
		case frame.Start, frame.KeyFrame, frame.Bitrate, frame.Input, frame.Clipboard:
		default:
			// One a newer plexd knows, or one that is not plexd's to send.
			continue
		}
		if !k.toLoop(keeperMessage{a: a, helperMessage: helperMessage{typ: t, payload: payload}}) {
			return
		}
	}
}

// writePlexd sends an attach what loop queues for it, each message within
// ioTimeout, and closes the connection once loop dropped the attach. A message
// it could not send ends the attach as a hang-up does.
func (k *desktopKeeper) writePlexd(a *keeperAttach) {
	defer a.conn.Close()
	w := frame.NewWriter(a.conn)
	broken := false
	for m := range a.out {
		if broken {
			continue
		}
		_ = a.conn.SetWriteDeadline(time.Now().Add(k.ioTimeout))
		if err := w.Write(m.typ, m.payload); err != nil {
			broken = true
			k.toLoop(keeperMessage{a: a, err: err})
			continue
		}
		if m.typ == frame.Frame || m.typ == frame.Clipboard {
			select {
			case k.taken <- a:
			case <-k.quit:
			}
		}
	}
}

// toLoop hands m to loop, and reports false once loop takes nothing more.
func (k *desktopKeeper) toLoop(m keeperMessage) bool {
	select {
	case k.fromPlexd <- m:
		return true
	case <-k.quit:
		return false
	}
}

// readAgent hands loop, and stopAgent after it, what the agent sends. An agent
// waits with its next message until the last was taken.
func (k *desktopKeeper) readAgent() {
	r := bufio.NewReaderSize(k.agent.conn, frame.MaxMessageBytes)
	for {
		t, payload, err := frame.Read(r)
		select {
		case k.fromAgent <- keeperAgentMessage{helperMessage: helperMessage{typ: t, payload: payload}, err: err}:
		case <-k.agentQuit:
			err = errAgentStopped
		}
		if err != nil {
			// An agent that still writes must not wait for a reader that left.
			_, _ = io.Copy(io.Discard, r)
			return
		}
	}
}

// keeperAgent is the keeper's end of the connection to the desktop's agent,
// which is the unit's fd 0. What the keeper sends waits in a backlog, so loop
// never waits for the agent.
type keeperAgent struct {
	conn    *net.UnixConn
	stopped chan struct{}
	wake    chan struct{}

	mu      sync.Mutex
	backlog []helperMessage
	waiting int // the bytes in backlog
}

func newKeeperAgent(conn *net.UnixConn) *keeperAgent {
	return &keeperAgent{conn: conn, stopped: make(chan struct{}), wake: make(chan struct{}, 1)}
}

// send queues a message for the agent. It never waits, and returns false when
// too much is waiting already.
func (a *keeperAgent) send(t frame.Type, payload []byte) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.waiting+len(payload) > maxAgentBacklog {
		return false
	}
	a.backlog = append(a.backlog, helperMessage{typ: t, payload: payload})
	a.waiting += len(payload) + 1
	select {
	case a.wake <- struct{}{}:
	default:
	}
	return true
}

// write sends what waits for the agent until it is told to stop. A write that
// fails says that the agent is gone, which the reader finds out as well.
func (a *keeperAgent) write() {
	w := frame.NewWriter(a.conn)
	for {
		select {
		case <-a.wake:
		case <-a.stopped:
			return
		}
		a.mu.Lock()
		backlog := a.backlog
		a.backlog, a.waiting = nil, 0
		a.mu.Unlock()
		for _, m := range backlog {
			if w.Write(m.typ, m.payload) != nil {
				return
			}
		}
	}
}

// stop tells the agent to leave: it reads the end of its connection as that.
func (a *keeperAgent) stop() {
	close(a.stopped)
	_ = a.conn.CloseWrite()
}

// peerUIDOf returns the uid of the process at the other end of conn.
func peerUIDOf(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, fmt.Errorf("getsockopt SO_PEERCRED: %w", credErr)
	}
	return cred.Uid, nil
}
