package tunnel

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
)

// maxOptedOutAttaches is how many attaches to turned-off sessions are answered
// at once. Each one lasts a moment.
const maxOptedOutAttaches = 4

// errDesktopOptOutLimit is returned by ConnectSession while this node answers as
// many attaches to turned-off sessions as it does at once.
var errDesktopOptOutLimit = errors.New("tunnel: too many attaches to turned-off desktop sessions at once")

// desktopOptOut answers the attaches of the desktop sessions this node turned
// down because its operator switched them off. Such a session is never created,
// but the control plane may still ask for an attach to it: when its
// session_started row predates the restart that switched them off, for example.
// The viewer then reads turned_off instead of waiting for a node that stays
// silent.
type desktopOptOut struct {
	logger *slog.Logger
	// ctx is canceled by close.
	ctx    context.Context
	cancel context.CancelFunc

	mu sync.Mutex
	// ids are the turned-down sessions whose entries stand in the pull. The
	// dispatcher keeps them level with it, while session_connect events read
	// them.
	ids map[string]struct{}
	// open counts the attaches being answered.
	open   int
	closed bool
	// wg tracks the attaches. An Add happens under mu while closed is false.
	wg sync.WaitGroup
}

func newDesktopOptOut(logger *slog.Logger) *desktopOptOut {
	ctx, cancel := context.WithCancel(context.Background())
	return &desktopOptOut{logger: logger, ctx: ctx, cancel: cancel, ids: make(map[string]struct{})}
}

// add records that the session was turned down.
func (o *desktopOptOut) add(sessionID string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.ids[sessionID] = struct{}{}
}

// holds reports whether the session was turned down.
func (o *desktopOptOut) holds(sessionID string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	_, ok := o.ids[sessionID]
	return ok
}

// keepOnly forgets every session whose entry left the pull.
func (o *desktopOptOut) keepOnly(present map[string]struct{}) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for id := range o.ids {
		if _, ok := present[id]; !ok {
			delete(o.ids, id)
		}
	}
}

// connect opens the connection of one attach with dial, waits for the viewer's
// hello and declines it with turned_off, and posts the row. It judges nothing
// the hello says: no hello would change the answer.
func (o *desktopOptOut) connect(sessionID, connectionID string, dial func(context.Context) (net.Conn, error), reporter DesktopReporter) error {
	o.mu.Lock()
	switch {
	case o.closed:
		o.mu.Unlock()
		return ErrSessionNotLive
	case o.open >= maxOptedOutAttaches:
		o.mu.Unlock()
		return errDesktopOptOutLimit
	}
	o.open++
	o.wg.Add(1)
	o.mu.Unlock()

	raw, err := openSessionConnection(o.ctx, dial)
	if err != nil {
		o.release()
		if o.ctx.Err() != nil {
			return errSessionClosedWhileConnecting
		}
		return err
	}
	go func() {
		defer o.release()
		o.decline(sessionID, connectionID, raw, reporter)
	}()
	return nil
}

func (o *desktopOptOut) release() {
	o.mu.Lock()
	o.open--
	o.mu.Unlock()
	o.wg.Done()
}

func (o *desktopOptOut) decline(sessionID, connectionID string, raw net.Conn, reporter DesktopReporter) {
	logger := o.logger.With("session_id", sessionID)
	n := desktop.NewNegotiation(raw)
	defer n.Close()
	defer context.AfterFunc(o.ctx, n.Close)()

	if _, err := n.Hello(o.ctx); err != nil {
		logger.Info("desktop attach ended without a stream", "connection_id", connectionID, "step", "hello", "error", err)
		return
	}
	row := declinedRow(api.DesktopDeclineTurnedOff, "")
	logger.Info("desktop attach declined", "connection_id", connectionID, "reason", row.DeclineReason, "detail", row.DeclineDetail)
	// A viewer that left misses nothing it still waits for.
	_ = n.Decline(row.DeclineReason, row.DeclineDetail)
	postDesktopRow(o.ctx, reporter, sessionID, row, logger)
}

// close ends every attach being answered and refuses later ones. It waits at
// most drainTimeout.
func (o *desktopOptOut) close() {
	o.mu.Lock()
	o.closed = true
	o.mu.Unlock()
	o.cancel()
	if !waitWithin(&o.wg, drainTimeout) {
		o.logger.Warn("timed out waiting for the attaches to turned-off desktop sessions to drain")
	}
}
