package screen

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
)

// The notification service of a desktop, as the Desktop Notifications
// Specification names it.
const (
	notifyBusName   = "org.freedesktop.Notifications"
	notifyPath      = dbus.ObjectPath("/org/freedesktop/Notifications")
	notifyInterface = "org.freedesktop.Notifications"

	signalActionInvoked      = notifyInterface + ".ActionInvoked"
	signalNotificationClosed = notifyInterface + ".NotificationClosed"
)

const (
	// notifyTimeout bounds the connection to the bus and each call to the
	// service. The first call may have to start it.
	notifyTimeout = 5 * time.Second
	// withdrawTimeout bounds the wait for the answer when a notification is
	// taken away. The call has left by then, and nothing depends on its answer.
	withdrawTimeout = 300 * time.Millisecond

	notifyApp   = "plexd"
	actionAllow = "allow"
	// actionRefuse is only named for the service: every answer but actionAllow
	// is a refusal.
	actionRefuse = "refuse"

	urgencyNormal   = byte(1)
	urgencyCritical = byte(2)
	// neverExpires asks the service to keep the notification until it is
	// answered or closed.
	neverExpires = int32(0)
)

// Notifier shows the notice and asks for approval through the notification
// service of the user's desktop.
type Notifier struct {
	logger *slog.Logger
	conn   *dbus.Conn
	// actions and body say what the service can show.
	actions, body bool

	mu     sync.Mutex
	notice uint32
	closed bool
}

// NewNotifier connects to the session bus at busAddress and asks its
// notification service what it can do. It fails on a bus without one. ctx bounds
// the connecting only: the notice has to be withdrawn after ctx ended.
func NewNotifier(ctx context.Context, busAddress string, logger *slog.Logger) (*Notifier, error) {
	return newNotifier(ctx, func(opts ...dbus.ConnOption) (*dbus.Conn, error) {
		return dbus.Connect(busAddress, opts...)
	}, logger)
}

func newNotifier(ctx context.Context, connect func(...dbus.ConnOption) (*dbus.Conn, error), logger *slog.Logger) (*Notifier, error) {
	ctx, cancel := context.WithTimeout(ctx, notifyTimeout)
	defer cancel()
	// godbus sends Hello without a context, so only the end of the connection
	// stops the wait for a bus that never answers it.
	lifetime, hangUp := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, hangUp)
	conn, err := connect(
		dbus.WithContext(lifetime),
		// The answer is whichever of two signals comes first, and godbus keeps
		// their order only with this handler.
		dbus.WithSignalHandler(dbus.NewSequentialSignalHandler()),
	)
	if !stop() && err == nil {
		err = context.Cause(ctx)
	}
	if err != nil {
		hangUp()
		return nil, fmt.Errorf("desktop: screen: connect to the session bus: %w", err)
	}
	n := &Notifier{logger: logger, conn: conn}
	var capabilities []string
	if err := n.call(ctx, "GetCapabilities").Store(&capabilities); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("desktop: screen: ask the notification service what it can do: %w", err)
	}
	n.actions = slices.Contains(capabilities, "actions")
	n.body = slices.Contains(capabilities, "body")
	return n, nil
}

func (n *Notifier) call(ctx context.Context, method string, args ...any) *dbus.Call {
	return n.conn.Object(notifyBusName, notifyPath).CallWithContext(ctx, notifyInterface+"."+method, 0, args...)
}

// CanAsk reports whether the service shows buttons, without which nobody could
// answer.
func (n *Notifier) CanAsk() bool { return n.actions }

// Ask shows the approval question and waits for the answer, as Backend.Ask
// describes it. Only the button Allow allows; the other one, any other action
// and closing the notification refuse.
func (n *Notifier) Ask(ctx context.Context, shown func()) (bool, error) {
	if !n.actions {
		return false, ErrCannotAsk
	}
	signals := make(chan *dbus.Signal, 16)
	n.conn.Signal(signals)
	defer n.conn.RemoveSignal(signals)
	// The rule stays until Close, because an agent asks once.
	if err := n.conn.AddMatchSignalContext(ctx, dbus.WithMatchSender(notifyBusName), dbus.WithMatchInterface(notifyInterface)); err != nil {
		return false, fmt.Errorf("desktop: screen: listen for the answer: %w", err)
	}

	id, err := n.notify(ctx, 0, ApprovalText, []string{actionAllow, AllowLabel, actionRefuse, RefuseLabel}, map[string]dbus.Variant{
		"urgency": dbus.MakeVariant(urgencyCritical),
	})
	if err != nil {
		return false, fmt.Errorf("desktop: screen: show the question: %w", err)
	}
	// A service need not close a notification that was answered.
	defer n.withdraw(id)
	// The match rule does not hold back a signal that another program on the bus
	// sends to this connection directly, so the sender is compared, too.
	var service string
	if err := n.conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, notifyBusName).Store(&service); err != nil {
		return false, fmt.Errorf("desktop: screen: find the notification service: %w", err)
	}
	shown()

	for {
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case sig, ok := <-signals:
			if !ok {
				return false, errors.New("desktop: screen: the session bus closed the connection while the question was shown")
			}
			if sig.Sender != service || len(sig.Body) < 2 || sig.Body[0] != id {
				continue
			}
			switch sig.Name {
			case signalActionInvoked:
				return sig.Body[1] == actionAllow, nil
			case signalNotificationClosed:
				return false, nil
			}
		}
	}
}

// ShowNotice shows the notice that the screen is shared, until Close.
func (n *Notifier) ShowNotice() error {
	n.mu.Lock()
	shown := n.notice
	n.mu.Unlock()
	id, err := n.notify(context.Background(), shown, NoticeText, nil, map[string]dbus.Variant{
		"urgency":  dbus.MakeVariant(urgencyNormal),
		"resident": dbus.MakeVariant(true),
	})
	if err != nil {
		return fmt.Errorf("desktop: screen: show the notice: %w", err)
	}
	n.mu.Lock()
	n.notice = id
	late := n.closed
	n.mu.Unlock()
	if late {
		n.withdraw(id)
	}
	return nil
}

// notify shows text, in place of the notification replaces unless it is 0.
//
// It does not end with ctx: a notification that was asked for and whose number
// is not known yet could not be taken away.
func (n *Notifier) notify(ctx context.Context, replaces uint32, text string, actions []string, hints map[string]dbus.Variant) (id uint32, err error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), notifyTimeout)
	defer cancel()
	// The summary is a heading of one line where there is a body, and all there
	// is where there is none.
	summary, body := notifyApp, text
	if !n.body {
		summary, body = text, ""
	}
	err = n.call(ctx, "Notify", notifyApp, replaces, "", summary, body, actions, hints, neverExpires).Store(&id)
	return id, err
}

// withdraw takes a notification away. One that is gone already is fine.
func (n *Notifier) withdraw(id uint32) {
	ctx, cancel := context.WithTimeout(context.Background(), withdrawTimeout)
	defer cancel()
	if err := n.call(ctx, "CloseNotification", id).Err; err != nil {
		n.logger.Debug("take a notification away", "error", err)
	}
}

// Close withdraws the notice and ends the connection to the bus. It may be
// called more than once.
func (n *Notifier) Close() error {
	n.mu.Lock()
	notice, again := n.notice, n.closed
	n.closed = true
	n.mu.Unlock()
	if again {
		return nil
	}
	if notice != 0 {
		n.withdraw(notice)
	}
	if err := n.conn.Close(); err != nil {
		return fmt.Errorf("desktop: screen: close the connection to the session bus: %w", err)
	}
	return nil
}
