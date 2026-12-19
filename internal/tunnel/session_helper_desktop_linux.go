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
	"log/slog"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/frame"
	"github.com/plexsphere/plexd/internal/desktop/seat"
)

const (
	// screenSwitchGrace is how long the last picture stands in for a screen that
	// cannot be opened yet, before a card says why. A login switches through a
	// moment without an active session, and an X server takes a while to start.
	screenSwitchGrace = 10 * time.Second
	// screenClosedGrace is how long logind may take to say why a screen closed:
	// GNOME closes a capture when the screen locks and when the person presses
	// its stop button, and only the first sets LockedHint.
	screenClosedGrace = 2 * time.Second
	// screenPollInterval is the wait between two looks at the seat while the
	// screen is on its way. logind announces a session, not the X server or the
	// compositor in it.
	screenPollInterval = 500 * time.Millisecond
	// cardPollInterval is that wait once a card stands in.
	cardPollInterval = 5 * time.Second
)

// The details of an end that the helper gives itself. The others come from the
// seat and from the agent.
const (
	logindSilent    = seat.NoLogind
	nobodyToApprove = "nobody is signed in to approve the session"
	tokenExpired    = "the session token expired"
)

// desktopStopSignals stop a stream the way plexd hanging up does. A stop of the
// helper's unit sends SIGTERM.
var desktopStopSignals = []os.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP}

// desktopSeat follows the screen of the node. *seat.Watcher is one.
type desktopSeat interface {
	// State looks up the screen, and never takes longer than a few seconds.
	State(ctx context.Context) seat.State
	// Changed yields a value when State may have changed.
	Changed() <-chan struct{}
	Close() error
}

// watchSeat follows seat0 until ctx ends. An error means that logind does not
// answer. It is a variable so tests can bring a seat of their own.
var watchSeat = func(ctx context.Context, logger *slog.Logger) (desktopSeat, error) {
	w, err := seat.Watch(ctx, logger)
	if err != nil {
		return nil, err
	}
	return w, nil
}

// runDesktopHelper serves a request for a desktop session: it checks the
// node's configuration, the token and the token's mode. For the node's screen
// it then runs the screen agents of the stream until plexd hangs up or the
// screen ends; for a new desktop it becomes the desktop's keeper
// (runDesktopKeeper). What the session may do comes from the token, and the
// request only names the session.
func runDesktopHelper(conn *net.UnixConn, req decodedLaunchRequest, keys []ed25519.PublicKey, cfg HelperDesktopConfig, refuse func(string) error, logger *slog.Logger) error {
	if !cfg.Allowed {
		return refuse(refusalDesktopDisabled)
	}
	claims, err := VerifyDesktopSessionToken(req.Token, keys, req.SessionID, time.Now())
	if err != nil {
		return refuse(refusalTokenPrefix + err.Error())
	}
	if req.User != "" || req.Command != "" || req.Term != "" || req.PTY {
		return refuse("desktop request names a user, a command or a terminal")
	}
	switch claims.Mode {
	case api.DesktopModeCurrentScreen:
	case api.DesktopModeNewDesktop:
		return runDesktopKeeper(conn, req, claims, keys, cfg, logger)
	default:
		end := declinedEnd(api.DesktopDeclineNewDesktopUnavailable, fmt.Sprintf("this Node does not serve the mode %q", claims.Mode))
		return writeDecline(conn, end, logger.With("session_id", req.SessionID))
	}

	logger = logger.With("session_id", req.SessionID)
	logger.Info("session helper opens the screen", "approval_required", claims.ApprovalRequired)
	h := newDesktopHelper(conn, claims.ApprovalRequired, logger)
	h.watch = watchSeat
	h.launch = func(launch agentLaunch) (*agentProcess, error) {
		return startAgentProcess(agentCommand(cfg.AgentCommand(launch.card), launch, os.Geteuid()))
	}
	// The token was only checked as the stream began, and plexd may keep the
	// stream open for as long as it likes.
	h.expiry = claims.Expiry

	// DECISION: the helper takes a stop signal as plexd hanging up. A stop of
	// its unit (KillMode=control-group) signals the helper and the agents at
	// once; Go's default would end the helper there, and the parent-death
	// signal would kill each agent before it let go of what the viewer holds
	// down. This way an agent has agentStopGrace for that.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, desktopStopSignals...)
	defer signal.Stop(signals)
	h.signals = signals

	h.run(io.MultiReader(bytes.NewReader(req.rest), conn))
	return nil
}

// helperConn is what desktopHelper needs of the connection to plexd. The
// deadlines end a read or write that waits for plexd.
type helperConn interface {
	io.ReadWriter
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// desktopHelper runs the stream of one desktop request. It follows the seat,
// runs the agent that fits the screen, and passes messages between that agent
// and plexd.
//
// One agent's messages pass at a time, the one in cur. Its successor runs beside
// it in next until it says that its screen is open, so the viewer keeps the last
// picture meanwhile. All of that belongs to the goroutine of loop. It never
// waits for plexd, an agent or logind, so plexd can stop it at any time.
type desktopHelper struct {
	logger *slog.Logger
	conn   helperConn
	watch  func(context.Context, *slog.Logger) (desktopSeat, error)
	launch func(agentLaunch) (*agentProcess, error)
	// approval is true when the person at the screen has to agree first.
	approval bool
	// expiry is when the session token expires, or zero for never.
	expiry time.Time
	// signals yields a signal that stops the stream.
	signals <-chan os.Signal

	// ctx ends when plexd hung up, when it took no message for too long, or when
	// the helper is done.
	ctx    context.Context
	cancel context.CancelFunc
	agents sync.WaitGroup

	requests chan helperMessage // from plexd
	answers  chan helperMessage // to plexd
	messages chan agentMessage  // from the agents
	states   chan seat.State
	look     chan struct{} // asks for a state
	ending   chan struct{} // closed once nothing plexd says counts

	// pending is a message plexd has not taken yet. While there is one, no
	// agent's message is read.
	pending *helperMessage
	// expired yields once the session token expired, and signaled is the
	// signal that stopped the stream.
	expired  <-chan time.Time
	signaled os.Signal

	state     seat.State
	cur, next *screenAgent
	opened    bool // whether plexd was told that the screen is open
	// owner is the user whose screen was opened first, and session the last
	// session whose screen was open.
	owner   uint32
	session string
	// startMsg is true once plexd sent Start. bitrate is the last one it set.
	// Both are told to every new agent.
	startMsg bool
	bitrate  []byte

	// astray is since when cur does not show what is on the seat, or zero.
	astray time.Time
	// waiting is since when the attach waits for the X server of session
	// waitingFor, or zero.
	waiting    time.Time
	waitingFor string
	// failure is why the last agent could not open the screen of the active
	// session.
	failure string
	// closed is when the screen of cur closed on its own, or zero, and
	// closedDetail what its agent said about it.
	closed       time.Time
	closedDetail string

	ticker *time.Ticker
	pace   time.Duration // the ticker's interval, zero while it stands
}

func newDesktopHelper(conn helperConn, approval bool, logger *slog.Logger) *desktopHelper {
	h := &desktopHelper{
		logger:   logger,
		conn:     conn,
		approval: approval,
		requests: make(chan helperMessage),
		answers:  make(chan helperMessage),
		messages: make(chan agentMessage),
		states:   make(chan seat.State),
		look:     make(chan struct{}, 1),
		ending:   make(chan struct{}),
		ticker:   time.NewTicker(time.Hour),
	}
	h.ticker.Stop()
	h.ctx, h.cancel = context.WithCancel(context.Background())
	return h
}

// run serves the stream. in is what plexd sends. Everything run started is gone
// when it returns, which it does within agentStopGrace of plexd hanging up or of
// a stop signal.
func (h *desktopHelper) run(in io.Reader) {
	defer h.ticker.Stop()
	past := time.Unix(1, 0)
	defer context.AfterFunc(h.ctx, func() { _ = h.conn.SetWriteDeadline(past) })()
	if !h.expiry.IsZero() {
		expiry := time.NewTimer(time.Until(h.expiry))
		defer expiry.Stop()
		h.expired = expiry.C
	}

	var written, routines sync.WaitGroup
	written.Go(h.writePlexd)
	routines.Go(func() { h.readPlexd(in) })
	routines.Go(h.followSeat)

	end := h.loop()
	close(h.ending)
	for _, a := range []*screenAgent{h.cur, h.next} {
		if a != nil {
			a.stop()
		}
	}
	switch {
	case end != nil:
		h.logger.Info("desktop stream ended by the session helper", "kind", end.Kind, "reason", end.Reason, "detail", end.Detail)
		// plexd has that long to take the last messages.
		defer time.AfterFunc(sessionHelperIOTimeout, h.cancel).Stop()
		h.sayLast(*end)
	case h.signaled != nil:
		h.logger.Info("desktop stream stopped by a signal", "signal", h.signaled.String())
	default:
		h.logger.Info("desktop stream ended by plexd")
	}
	close(h.answers)
	written.Wait()
	h.cancel()
	h.agents.Wait()
	_ = h.conn.SetReadDeadline(past)
	routines.Wait()
}

// sayLast sends plexd what is pending and the last message.
func (h *desktopHelper) sayLast(end frame.End) {
	payload, err := json.Marshal(end)
	if err != nil {
		return
	}
	last := []helperMessage{{typ: frame.Ended, payload: payload}}
	if h.pending != nil {
		last = append([]helperMessage{*h.pending}, last...)
	}
	for _, m := range last {
		select {
		case h.answers <- m:
		case <-h.ctx.Done():
			return
		}
	}
}

// readPlexd takes plexd's messages until plexd hangs up. A half-close, a reset
// and a message that breaks the framing all mean the same: stop.
func (h *desktopHelper) readPlexd(in io.Reader) {
	defer h.cancel()
	r := bufio.NewReaderSize(in, frame.MaxMessageBytes)
	for {
		t, payload, err := frame.Read(r)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, os.ErrDeadlineExceeded) {
				h.logger.Warn("connection to plexd broke", "error", err)
			}
			return
		}
		switch t {
		case frame.Start, frame.KeyFrame, frame.Bitrate, frame.Input, frame.Clipboard:
		default:
			// One a newer plexd knows, or one that is not plexd's to send.
			continue
		}
		select {
		case h.requests <- helperMessage{typ: t, payload: payload}:
		case <-h.ending:
		}
	}
}

// writePlexd sends plexd what loop has for it.
func (h *desktopHelper) writePlexd() {
	w := frame.NewWriter(h.conn)
	for m := range h.answers {
		if err := w.Write(m.typ, m.payload); err != nil {
			h.cancel()
			for range h.answers {
				// loop may be about to hand over one more.
			}
			return
		}
	}
}

// followSeat reports the screen of the node at first, after each change, and
// when loop asks.
func (h *desktopHelper) followSeat() {
	report := func(st seat.State) {
		select {
		case h.states <- st:
		case <-h.ending:
		}
	}
	watcher, err := h.watch(h.ctx, h.logger)
	if err != nil {
		h.logger.Warn("logind does not answer", "error", err)
		report(seat.State{Unavailable: logindSilent})
		return
	}
	defer watcher.Close()
	for {
		report(watcher.State(h.ctx))
		select {
		case <-watcher.Changed():
		case <-h.look:
		case <-h.ending:
			return
		case <-h.ctx.Done():
			return
		}
	}
}

// askSeat has followSeat look again.
func (h *desktopHelper) askSeat() {
	select {
	case h.look <- struct{}{}:
	default:
	}
}

// loop serves the stream and returns how it ended, or nil when plexd hung up.
func (h *desktopHelper) loop() *frame.End {
	for {
		var end *frame.End
		messages, answers, pending := h.messages, (chan helperMessage)(nil), helperMessage{}
		if h.pending != nil {
			messages, answers, pending = nil, h.answers, *h.pending
		}
		select {
		case <-h.ctx.Done():
			return nil
		case answers <- pending:
			h.pending = nil
		case m := <-h.requests:
			end = h.fromPlexd(m)
		case m := <-messages:
			end = h.fromAgent(m)
		case st := <-h.states:
			end = h.seatChanged(st)
		case <-h.ticker.C:
			h.askSeat()
		case <-h.expired:
			end = closedEnd(tokenExpired)
		case sig := <-h.signals:
			// The same stop as plexd hanging up, so nothing waits for plexd.
			h.signaled = sig
			h.cancel()
			return nil
		}
		if end != nil {
			return end
		}
		h.setPace()
	}
}

// setPace sets how often the seat is looked at although nothing changed: not at
// all while the screen on it is the one that streams.
func (h *desktopHelper) setPace() {
	var pace time.Duration
	switch {
	case !h.opened && !h.waiting.IsZero():
		pace = screenPollInterval
	case !h.opened || h.cur.card == "" && h.fits():
	case h.fits() || !h.astray.IsZero() && time.Since(h.astray) >= screenSwitchGrace:
		pace = cardPollInterval
	default:
		pace = screenPollInterval
	}
	if pace == h.pace {
		return
	}
	h.pace = pace
	if pace == 0 {
		h.ticker.Stop()
	} else {
		h.ticker.Reset(pace)
	}
}

// fromPlexd handles one message of plexd. Nothing but the start and the bitrate
// counts before the screen is open and started, input above all.
func (h *desktopHelper) fromPlexd(m helperMessage) *frame.End {
	switch m.typ {
	case frame.Start:
		if h.startMsg {
			return nil
		}
		h.startMsg = true
	case frame.Bitrate:
		h.bitrate = m.payload
	default:
		if !h.startMsg {
			return nil
		}
	}
	if !h.opened || h.cur.over {
		return nil
	}
	return h.tell(h.cur, m)
}

// tell sends a an message, and ends the stream when a takes none any more.
func (h *desktopHelper) tell(a *screenAgent, m helperMessage) *frame.End {
	if a.send(m.typ, m.payload) {
		return nil
	}
	return closedEnd("the screen agent stopped taking input")
}

// fromAgent handles one message of an agent. Only whole messages arrive here, so
// an agent that dies in the middle of a frame leaves no damaged one behind.
func (h *desktopHelper) fromAgent(m agentMessage) *frame.End {
	a := m.from
	if a.over {
		return nil
	}
	if m.err != nil {
		return h.agentLost(a, m.err)
	}
	switch m.typ {
	case frame.Approval:
		// Nobody is asked again once the screen was open.
		if h.approval && !h.opened {
			h.pending = &helperMessage{typ: frame.Approval}
		}
	case frame.Allowed:
		a.allowed = true
	case frame.Opened:
		if a == h.next {
			return h.promote()
		}
	case frame.Frame, frame.Clipboard:
		// DECISION: nothing of a screen passes before its agent was promoted,
		// whatever plexd sent, and promote wants the approval. What an agent
		// sends before that is dropped here and not only in the agent, which
		// runs as the user of the screen.
		if a == h.cur {
			h.pending = &m.helperMessage
		}
	case frame.Ended:
		var end frame.End
		if err := json.Unmarshal(m.payload, &end); err != nil {
			return h.agentLost(a, fmt.Errorf("its last message is not valid: %w", err))
		}
		return h.agentEnded(a, end)
	}
	return nil
}

// promote makes next the agent whose messages pass.
func (h *desktopHelper) promote() *frame.End {
	a := h.next
	if h.approval && !h.opened && !a.allowed {
		h.logger.Error("screen agent opened the screen without an approval", "uid", a.launch.uid, "pid", a.proc.pid)
		return declinedEnd(api.DesktopDeclineScreenUnavailable, desktopUnopenable)
	}
	if h.cur != nil {
		h.cur.stop()
	}
	h.cur, h.next = a, nil
	if a.card == "" {
		h.session = a.session
	}
	if !h.opened {
		h.opened, h.owner = true, a.launch.uid
		h.pending = &helperMessage{typ: frame.Opened}
	}
	h.logger.Info("screen agent opened its screen", "uid", a.launch.uid, "pid", a.proc.pid, "card", a.launch.card)
	if h.bitrate != nil {
		a.send(frame.Bitrate, h.bitrate)
	}
	if h.startMsg {
		a.send(frame.Start, nil)
	}
	return h.follow()
}

// agentLost handles an agent that left without a last message.
func (h *desktopHelper) agentLost(a *screenAgent, err error) *frame.End {
	h.logger.Warn("screen agent lost", "uid", a.launch.uid, "pid", a.proc.pid, "error", err)
	if a == h.next {
		return h.attemptFailed(a, desktopUnopenable)
	}
	// DECISION: a crash ends the stream instead of starting another agent. What
	// made this one crash may be in the next message as well, and the person at
	// the screen can end the sharing by killing the process.
	a.stop()
	return closedEnd("the screen agent ended unexpectedly")
}

// agentEnded handles an agent's last message.
func (h *desktopHelper) agentEnded(a *screenAgent, end frame.End) *frame.End {
	detail := desktop.CleanDetail(end.Detail)
	switch {
	case a == h.next && h.opened:
		h.logger.Debug("screen agent could not open the screen", "uid", a.launch.uid, "pid", a.proc.pid, "detail", detail)
		return h.attemptFailed(a, cmp.Or(detail, desktopUnopenable))
	case a == h.next && end.Kind == frame.EndDeclined:
		reason := cmp.Or(end.Reason, api.DesktopDeclineScreenUnavailable)
		if !agentMayDecline(reason) {
			h.logger.Warn("screen agent declined for a reason that is not its own", "uid", a.launch.uid, "pid", a.proc.pid, "reason", end.Reason, "detail", detail)
			return declinedEnd(api.DesktopDeclineScreenUnavailable, desktopUnopenable)
		}
		return declinedEnd(reason, detail)
	case a == h.next:
		h.logger.Warn("screen ended before it was open", "uid", a.launch.uid, "pid", a.proc.pid, "reason", end.Reason, "detail", detail)
		return declinedEnd(api.DesktopDeclineScreenUnavailable, desktopUnopenable)
	case a.card != "":
		return closedEnd(cmp.Or(detail, a.card))
	}
	// The seat knows better than the agent what closed the screen: a lock, a
	// logout, or the person who sits there.
	a.stop()
	h.closed = time.Now()
	h.closedDetail = detail
	if end.Reason == frame.EndCaptureClosed {
		h.closedDetail = cmp.Or(detail, "the sharing was stopped at the screen")
	}
	h.logger.Info("screen closed", "uid", a.launch.uid, "pid", a.proc.pid, "reason", end.Reason, "detail", detail)
	h.askSeat()
	return nil
}

// agentMayDecline reports whether an agent may decline an attach for reason. An
// agent runs as the user of the screen, so it speaks for the screen and for the
// person at it, and not for the token or the node's configuration.
func agentMayDecline(reason string) bool {
	switch reason {
	case api.DesktopDeclineScreenUnavailable, api.DesktopDeclineApprovalRefused, api.DesktopDeclineApprovalTimedOut:
		return true
	}
	return false
}

// attemptFailed gives a up, which did not open its screen. follow tries again at
// the next look at the seat.
func (h *desktopHelper) attemptFailed(a *screenAgent, detail string) *frame.End {
	h.dropNext()
	switch {
	case !h.opened:
		return declinedEnd(api.DesktopDeclineScreenUnavailable, detail)
	case a.card != "":
		return closedEnd(a.card)
	}
	if detail != h.failure {
		h.logger.Info("screen of the active session cannot be opened yet", "uid", a.launch.uid, "detail", detail)
	}
	h.failure = detail
	return nil
}

func (h *desktopHelper) dropNext() {
	if h.next != nil {
		h.next.stop()
		h.next = nil
	}
}

// seatChanged takes a look at the seat into account.
func (h *desktopHelper) seatChanged(st seat.State) *frame.End {
	before := h.state
	h.state = st
	if !h.opened {
		// A moment without an active session says nothing about the screen that
		// is being opened.
		if h.next != nil && (st.SessionID == "" || st.SessionID == h.next.session && st.Unavailable == "") {
			return nil
		}
		return h.begin()
	}
	if st.SessionID != before.SessionID {
		h.failure = ""
		if h.cur.card != "" {
			// A card gets no older, so the new session has its full time.
			h.astray = time.Time{}
		}
	}
	return h.follow()
}

// begin opens the screen for the attach, declines it, or waits for the X server
// of the active session.
func (h *desktopHelper) begin() *frame.End {
	h.dropNext()
	st, now := h.state, time.Now()
	waiting := h.waiting
	h.waiting = time.Time{}
	switch {
	case h.approval && st.NobodySignedIn && st.Display != "":
		// Whoever could agree is not there, whether the sign-in screen can be
		// read or not.
		return declinedEnd(api.DesktopDeclineApprovalTimedOut, nobodyToApprove)
	case st.Display == frame.DisplayX11 && st.Unavailable != "":
		// logind announces a session as it starts, and not when its X server
		// begins to listen, so the attach asks again for as long as a stream
		// keeps the last picture.
		if waiting.IsZero() || st.SessionID != h.waitingFor {
			waiting, h.waitingFor = now, st.SessionID
		}
		if now.Sub(waiting) < screenSwitchGrace {
			h.waiting = waiting
			return nil
		}
		return declinedEnd(api.DesktopDeclineScreenUnavailable, st.Unavailable)
	case st.Unavailable != "":
		return declinedEnd(api.DesktopDeclineScreenUnavailable, st.Unavailable)
	}
	return h.openScreen(h.approval)
}

// fits reports whether cur shows what is on the seat. The agent of a session
// knows better than the seat whether its screen can be read, except for a lock:
// GNOME may be about to close the capture.
func (h *desktopHelper) fits() bool {
	switch {
	case h.cur.over:
		return false
	case h.cur.card != "":
		return h.cur.card == h.state.Unavailable
	}
	return h.cur.session == h.state.SessionID && !h.state.Locked
}

// follow brings the stream in line with the seat after the screen is open.
func (h *desktopHelper) follow() *frame.End {
	st, now := h.state, time.Now()
	if h.approval && st.SessionID != "" && (st.UID != h.owner || st.NobodySignedIn) {
		return closedEnd("the screen changed to another user than the one who approved the session")
	}
	if h.fits() {
		h.astray, h.closed, h.failure = time.Time{}, time.Time{}, ""
		h.dropNext()
		return nil
	}
	if h.cur.card == "" && st.SessionID != "" && st.SessionID != h.cur.session {
		// Nobody at the node sees that screen any more.
		h.cur.stop()
	}

	if !h.closed.IsZero() {
		if st.Unavailable == "" && st.SessionID == h.cur.session {
			if now.Sub(h.closed) >= screenClosedGrace {
				return closedEnd(h.closedDetail)
			}
			return nil
		}
		h.closed = time.Time{}
	}

	if h.astray.IsZero() {
		h.astray = now
	}
	if h.next != nil && now.Sub(h.next.started) >= screenSwitchGrace {
		h.logger.Warn("screen agent does not open the screen", "uid", h.next.launch.uid, "pid", h.next.proc.pid)
		if end := h.attemptFailed(h.next, desktopUnopenable); end != nil {
			return end
		}
	}

	card := st.Unavailable
	due := now.Sub(h.astray) >= screenSwitchGrace
	if card == "" {
		card = cmp.Or(h.failure, desktopUnopenable)
	} else if st.Locked && st.SessionID == h.session {
		due = true
	}
	switch {
	case due && (h.cur.over || h.cur.card != card):
		if h.next != nil && h.next.card == card {
			return nil
		}
		return h.openCard(card)
	case st.Unavailable != "":
		h.dropNext()
		return nil
	case h.next != nil && h.next.session == st.SessionID:
		return nil
	}
	return h.openScreen(false)
}

// openScreen starts an agent for the active session.
func (h *desktopHelper) openScreen(approval bool) *frame.End {
	st := h.state
	return h.open(&screenAgent{
		launch:  agentLaunch{uid: st.UID, gid: st.GID, runtimeDir: st.RuntimeDir},
		session: st.SessionID,
	}, frame.SetupMessage{
		Display:          st.Display,
		XDisplay:         st.XDisplay,
		XCookie:          st.XCookie,
		Desktop:          st.Desktop,
		ApprovalRequired: approval,
	})
}

// openCard starts an agent that shows text.
func (h *desktopHelper) openCard(text string) *frame.End {
	return h.open(&screenAgent{
		launch: agentLaunch{uid: nobodyID, gid: nobodyID, card: true},
		card:   text,
	}, frame.SetupMessage{Display: frame.DisplayCard, Card: text})
}

// open starts a as next.
func (h *desktopHelper) open(a *screenAgent, setup frame.SetupMessage) *frame.End {
	h.dropNext()
	payload, err := json.Marshal(setup)
	if err == nil {
		a.proc, err = h.launch(a.launch)
	}
	if err != nil {
		h.logger.Error("screen agent did not start", "uid", a.launch.uid, "card", a.launch.card, "error", err)
		return h.attemptFailed(a, desktopUnopenable)
	}
	a.started = time.Now()
	a.stopped = make(chan struct{})
	a.wake = make(chan struct{}, 1)
	a.send(frame.Setup, payload)
	a.run(h.messages, &h.agents, h.logger)
	h.next = a
	h.logger.Info("screen agent started", "uid", a.launch.uid, "pid", a.proc.pid, "card", a.launch.card)
	return nil
}

// writeDecline answers a desktop request with end, a decline, as its only
// message. logger names the session.
func writeDecline(conn *net.UnixConn, end *frame.End, logger *slog.Logger) error {
	logger.Warn("session helper declined a request", "reason", end.Reason, "detail", end.Detail)
	_ = conn.SetWriteDeadline(time.Now().Add(sessionHelperIOTimeout))
	if err := frame.NewWriter(conn).WriteJSON(frame.Ended, end); err != nil {
		return fmt.Errorf("session helper: write response: %w", err)
	}
	return nil
}

// declinedEnd is the end of a stream whose screen did not open. reason is one of
// the contract's.
func declinedEnd(reason, detail string) *frame.End {
	return &frame.End{Kind: frame.EndDeclined, Reason: reason, Detail: detail}
}

// closedEnd is the end of a stream that was open.
func closedEnd(detail string) *frame.End {
	return &frame.End{Kind: frame.EndClosed, Detail: detail}
}
