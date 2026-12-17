//go:build linux

package seat

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/plexsphere/plexd/internal/desktop/frame"
)

const (
	// answerTimeout bounds one lookup and one attempt to reach logind. Both
	// take milliseconds on a working node.
	answerTimeout = 5 * time.Second
	// retryInterval is the wait between two attempts to reach a logind that
	// stopped answering.
	retryInterval = time.Second
)

// The sentences of State.Unavailable. They are the detail of the decline an
// operator reads, and the text of the card a running stream shows.
const (
	noSession    = "no session is active on seat0"
	textConsole  = "the active session on seat0 is a text console"
	signInScreen = "nobody is signed in, and this Node's sign-in screen does not let another program read it"
	lockedScreen = "the screen is locked, and GNOME lets no other program read a locked screen"
	// refusedFormat takes the number of the X display.
	refusedFormat = "the X server of display :%d refused the connection"
	// unopenable stands for every cause without a sentence of its own. The
	// cause itself is in the log.
	unopenable = "the session helper could not open the screen"
)

// Watcher follows the screen of seat0. Its methods may be called from several
// goroutines.
type Watcher struct {
	logger  *slog.Logger
	connect func(ctx context.Context) (bus, error)
	servers xServers

	// ctx ends with Close, and the connection to logind with it.
	ctx     context.Context
	cancel  context.CancelFunc
	stopped chan struct{}
	changed chan struct{}

	// reading lets one State run at a time, because a State moves the
	// subscription to the session it finds.
	reading sync.Mutex
	// reported is the last problem logged, guarded by reading.
	reported problem

	mu   sync.Mutex
	link *link // nil while logind does not answer
}

// problem is a cause that report logged, and the session it met.
type problem struct {
	session string
	text    string
}

// link is one connection to logind.
type link struct {
	bus
	cancel context.CancelFunc
	// session is the one whose changes are followed, guarded by
	// Watcher.reading.
	session dbus.ObjectPath
}

// Watch connects to logind on the system bus and follows seat0 until Close, or
// until ctx ends. An error means that logind does not answer.
func Watch(ctx context.Context, logger *slog.Logger) (*Watcher, error) {
	return watch(ctx, logger, connectSystemBus, newXServers())
}

func watch(ctx context.Context, logger *slog.Logger, connect func(context.Context) (bus, error), servers xServers) (*Watcher, error) {
	if logger == nil {
		logger = slog.Default()
	}
	w := &Watcher{
		logger:  logger.With("component", "desktop"),
		connect: connect,
		servers: servers,
		stopped: make(chan struct{}),
		changed: make(chan struct{}, 1),
	}
	w.ctx, w.cancel = context.WithCancel(ctx)
	first, err := w.open()
	if err != nil {
		w.cancel()
		return nil, fmt.Errorf("desktop: seat: logind does not answer: %w", err)
	}
	w.link = first
	go w.run(first)
	return w, nil
}

// Changed yields a value when the screen may have become another one: another
// session is active, the session locked or unlocked, or logind went away or
// came back. Several changes make one value. It is never closed.
//
// No change is announced when the X server of a new session starts to listen,
// or a compositor is ready, because logind does not know. A caller that waits
// for such a screen asks State again.
func (w *Watcher) Changed() <-chan struct{} { return w.changed }

// Close ends the connection to logind. A State after it finds no logind.
func (w *Watcher) Close() error {
	w.cancel()
	<-w.stopped
	return nil
}

// State looks up the screen. It never fails: whatever stands in the way is the
// sentence in Unavailable, with its cause in the log.
func (w *Watcher) State(ctx context.Context) State {
	w.reading.Lock()
	defer w.reading.Unlock()

	w.mu.Lock()
	l := w.link
	w.mu.Unlock()
	if l == nil {
		return State{Unavailable: NoLogind}
	}

	readCtx, cancel := context.WithTimeout(ctx, answerTimeout)
	defer cancel()
	s, err := l.activeSession(readCtx)
	switch {
	case err == nil:
		return w.screenOf(readCtx, s)
	case errors.Is(err, errNoSession):
		return State{Unavailable: noSession}
	case unreadable(err):
		// logind answered, and another connection gets the same answer, so
		// this one stays. A change of the seat or of the session it follows
		// may make the next answer readable.
		w.report(session{}, "logind gave an answer that cannot be used", err)
		return State{Unavailable: unopenable}
	}
	// A caller that gave up, or a Watcher that was closed, says nothing about
	// logind. Otherwise the connection is given up with it, and run tries
	// until one works again.
	if ctx.Err() == nil && w.ctx.Err() == nil {
		w.report(session{}, "logind does not answer", err)
		w.drop(l)
	}
	return State{Unavailable: NoLogind}
}

// activeSession reads the active session of seat0 and follows its changes from
// before the read, so that none is missed.
func (l *link) activeSession(ctx context.Context) (session, error) {
	// A session that ended between two reads is looked up again: seat0 has
	// another one by then, or none.
	for range 3 {
		path, err := activeSessionPath(ctx, l.bus)
		if err != nil {
			return session{}, err
		}
		if path != l.session {
			if err := l.follow(ctx, path, sessionInterface); err != nil {
				return session{}, fmt.Errorf("follow session %s: %w", path, err)
			}
			old := l.session
			l.session = path
			if old != "" {
				if err := l.unfollow(ctx, old, sessionInterface); err != nil {
					return session{}, fmt.Errorf("leave session %s: %w", old, err)
				}
			}
		}
		s, err := readSession(ctx, l.bus, path)
		if !isUnknownObject(err) {
			return s, err
		}
	}
	return session{}, errNoSession
}

// screenOf says what the screen of s is.
func (w *Watcher) screenOf(ctx context.Context, s session) State {
	// The login behind a closing session is over, and its X server is on the
	// way out with it.
	if s.state == stateClosing {
		return State{Unavailable: noSession}
	}
	st := State{
		SessionID:      s.id,
		UID:            s.uid,
		GID:            s.gid,
		NobodySignedIn: s.class == classGreeter || s.class == classLockScreen,
		Desktop:        s.desktop,
		RuntimeDir:     s.runtimeDir,
	}
	switch s.kind {
	case typeTTY:
		st.Unavailable = textConsole
	case typeWayland:
		st.Display = frame.DisplayWayland
		switch {
		case st.NobodySignedIn:
			st.Unavailable = signInScreen
		case s.locked:
			st.Locked = true
			st.Unavailable = lockedScreen
		}
	case typeX11:
		st.Display = frame.DisplayX11
		screen, err := w.servers.find(ctx, s)
		var refused *refusedError
		switch {
		case errors.As(err, &refused):
			st.XDisplay = refused.display
			st.Unavailable = fmt.Sprintf(refusedFormat, refused.display)
			w.report(s, "X server does not answer", err)
			return st
		case err != nil:
			st.Unavailable = unopenable
			w.report(s, "no X server found for the active session", err)
			return st
		}
		st.XDisplay, st.XCookie = screen.display, screen.cookie
		if screen.noCookie != nil {
			w.report(s, "no X cookie found, connecting without one", screen.noCookie)
			return st
		}
	default:
		st.Unavailable = unopenable
		w.report(s, "active session has no display", fmt.Errorf("session type %q", s.kind))
		return st
	}
	w.reported = problem{}
	return st
}

// report logs a problem of s once and not again for every State that meets it:
// a caller that waits for a screen asks several times a second. The same cause
// in another session is another problem, and its line names that session. s
// is empty for a problem of logind. The caller holds reading. err names files
// and processes, and never a cookie.
func (w *Watcher) report(s session, msg string, err error) {
	p := problem{session: s.id, text: msg + ": " + err.Error()}
	if p == w.reported {
		return
	}
	w.reported = p
	if s.id == "" {
		w.logger.Warn(msg, "error", err)
		return
	}
	w.logger.Warn(msg, "session", s.id, "user", s.name, "error", err)
}

// run passes the changes of one connection on until it ends, then announces
// that and connects again, until the Watcher is closed.
func (w *Watcher) run(l *link) {
	defer close(w.stopped)
	for {
		w.relay(l)
		w.drop(l)
		if w.ctx.Err() != nil {
			return
		}
		w.logger.Info("connection to logind lost, connecting again")
		w.announce()
		if l = w.reopen(); l == nil {
			return
		}
		w.mu.Lock()
		w.link = l
		w.mu.Unlock()
		w.logger.Info("connected to logind again")
		w.announce()
	}
}

// relay announces the changes that arrive on l until l or the Watcher ends.
func (w *Watcher) relay(l *link) {
	for {
		select {
		case <-w.ctx.Done():
			return
		case <-l.done():
			return
		case sig, ok := <-l.signals():
			if !ok {
				return
			}
			if concernsScreen(sig) {
				w.announce()
			}
		}
	}
}

func (w *Watcher) announce() {
	select {
	case w.changed <- struct{}{}:
	default:
	}
}

// drop gives l up. relay ends with the connection, so run takes over.
func (w *Watcher) drop(l *link) {
	w.mu.Lock()
	if w.link == l {
		w.link = nil
	}
	w.mu.Unlock()
	_ = l.close()
	l.cancel()
}

// reopen tries until logind answers, and returns nil when the Watcher is
// closed before that.
func (w *Watcher) reopen() *link {
	ticker := time.NewTicker(retryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-w.ctx.Done():
			return nil
		case <-ticker.C:
		}
		l, err := w.open()
		if err == nil {
			return l
		}
		w.logger.Debug("logind does not answer", "error", err)
	}
}

// open connects, follows seat0, and reads it once to prove that logind
// answers. The connection lives as long as the Watcher, and the attempt as long
// as answerTimeout.
func (w *Watcher) open() (*link, error) {
	ctx, cancel := context.WithCancel(w.ctx)
	timer := time.AfterFunc(answerTimeout, cancel)
	b, err := w.connect(ctx)
	if err == nil {
		err = b.follow(ctx, seatPath, seatInterface)
		if err == nil {
			if _, err = activeSessionPath(ctx, b); errors.Is(err, errNoSession) {
				err = nil
			}
		}
		if err != nil {
			_ = b.close()
		}
	}
	if !timer.Stop() && w.ctx.Err() == nil {
		if err == nil {
			_ = b.close()
		}
		err = fmt.Errorf("no answer within %v", answerTimeout)
	}
	if err != nil {
		cancel()
		return nil, err
	}
	return &link{bus: b, cancel: cancel}, nil
}
