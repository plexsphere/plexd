package screen

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/plexsphere/plexd/internal/desktop/frame"
)

// The unique names on the fake bus.
const (
	fakeClient  = ":1.7"
	fakeService = ":1.42"
	fakeOther   = ":1.99"
)

// fakeBus is a session bus with a notification service, at the other end of a
// pipe. It speaks the wire protocol, so the notifier runs on a real connection.
type fakeBus struct {
	t            *testing.T
	capabilities []string
	// silent are the methods that get no answer.
	silent map[string]bool
	// noService lets the bus answer for a service nobody runs.
	noService bool

	mu     sync.Mutex
	conn   net.Conn
	calls  []busCall
	nextID uint32
	// shown are the notifications on the screen.
	shown map[uint32]bool
	// onShown runs when a notification with buttons appears, if it is set.
	onShown func(id uint32)
}

type busCall struct {
	method string
	args   []any
}

func newFakeBus(t *testing.T, capabilities ...string) *fakeBus {
	return &fakeBus{t: t, capabilities: capabilities, nextID: 100, shown: make(map[uint32]bool)}
}

// connect stands in for dbus.Connect.
func (b *fakeBus) connect(opts ...dbus.ConnOption) (*dbus.Conn, error) {
	client, server := net.Pipe()
	b.mu.Lock()
	b.conn = server
	b.mu.Unlock()
	go b.serve(server)
	conn, err := dbus.NewConn(client, opts...)
	if err != nil {
		return nil, err
	}
	// The method is named: by default godbus offers only DBUS_COOKIE_SHA1 on
	// Windows, which the fake bus does not speak.
	if err := conn.Auth([]dbus.Auth{dbus.AuthExternal("1000")}); err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	if err := conn.Hello(); err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	return conn, nil
}

func (b *fakeBus) notifier() *Notifier {
	b.t.Helper()
	n, err := newNotifier(b.t.Context(), b.connect, slog.New(slog.DiscardHandler))
	if err != nil {
		b.t.Fatal(err)
	}
	b.t.Cleanup(func() { _ = n.Close() })
	return n
}

func (b *fakeBus) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	in := bufio.NewReader(conn)
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		answer := "REJECTED EXTERNAL\r\n"
		switch {
		case strings.HasPrefix(line, "AUTH EXTERNAL"):
			answer = "OK 0123456789abcdef0123456789abcdef\r\n"
		case strings.HasPrefix(line, "BEGIN"):
			b.answer(conn, in)
			return
		}
		if _, err := io.WriteString(conn, answer); err != nil {
			return
		}
	}
}

func (b *fakeBus) answer(conn net.Conn, in io.Reader) {
	for {
		msg, err := dbus.DecodeMessage(in)
		if err != nil {
			return
		}
		method, _ := msg.Headers[dbus.FieldMember].Value().(string)
		reply, failure := b.handle(method, msg.Body)
		if b.silent[method] {
			continue
		}
		answer := &dbus.Message{Type: dbus.TypeMethodReply, Headers: map[dbus.HeaderField]dbus.Variant{
			dbus.FieldReplySerial: dbus.MakeVariant(msg.Serial()),
			dbus.FieldDestination: dbus.MakeVariant(fakeClient),
		}, Body: reply}
		if failure != "" {
			answer.Type = dbus.TypeError
			answer.Headers[dbus.FieldErrorName] = dbus.MakeVariant(failure)
		}
		if err := b.write(conn, answer); err != nil {
			return
		}
	}
}

func (b *fakeBus) write(conn net.Conn, msg *dbus.Message) error {
	if len(msg.Body) > 0 {
		msg.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(msg.Body...))
	}
	return msg.EncodeTo(conn, binary.LittleEndian)
}

func (b *fakeBus) handle(method string, args []any) (reply []any, failure string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, busCall{method, args})
	service := method == "GetCapabilities" || method == "Notify" || method == "CloseNotification"
	if b.noService && service {
		return nil, "org.freedesktop.DBus.Error.ServiceUnknown"
	}
	switch method {
	case "Hello":
		return []any{fakeClient}, ""
	case "GetNameOwner":
		return []any{fakeService}, ""
	case "GetCapabilities":
		return []any{b.capabilities}, ""
	case "Notify":
		id, _ := args[1].(uint32)
		if id == 0 {
			b.nextID++
			id = b.nextID
		}
		b.shown[id] = true
		if b.onShown != nil {
			go b.onShown(id)
		}
		return []any{id}, ""
	case "CloseNotification":
		id, _ := args[0].(uint32)
		if !b.shown[id] {
			return nil, "org.freedesktop.DBus.Error.InvalidArgs"
		}
		delete(b.shown, id)
		return nil, ""
	}
	return nil, ""
}

// emit sends a signal of the notification interface as sender.
func (b *fakeBus) emit(sender, member string, args ...any) {
	b.mu.Lock()
	conn := b.conn
	b.mu.Unlock()
	err := b.write(conn, &dbus.Message{Type: dbus.TypeSignal, Headers: map[dbus.HeaderField]dbus.Variant{
		dbus.FieldPath:      dbus.MakeVariant(notifyPath),
		dbus.FieldInterface: dbus.MakeVariant(notifyInterface),
		dbus.FieldMember:    dbus.MakeVariant(member),
		dbus.FieldSender:    dbus.MakeVariant(sender),
	}, Body: args})
	if err != nil {
		b.t.Errorf("emit %s: %v", member, err)
	}
}

// onScreen returns the numbers of the notifications that are shown.
func (b *fakeBus) onScreen() []uint32 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Sorted(maps.Keys(b.shown))
}

func (b *fakeBus) called(method string) []busCall {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(b.calls), func(c busCall) bool { return c.method != method })
}

func TestApproval(t *testing.T) {
	const closedByUser = uint32(2)
	for _, tt := range []struct {
		name         string
		capabilities []string
		// answer is what the person or the service does once the question shows.
		answer func(b *fakeBus, id uint32)
		// after is how long the answer takes, and sent what the agent says then.
		after time.Duration
		sent  string
		want  frame.End
	}{
		{
			name: "allow", capabilities: []string{"body", "actions"}, sent: "AYO",
			answer: func(b *fakeBus, id uint32) { b.emit(fakeService, "ActionInvoked", id, "allow") },
		},
		{
			name: "refuse", capabilities: []string{"body", "actions"}, sent: "AE",
			answer: func(b *fakeBus, id uint32) { b.emit(fakeService, "ActionInvoked", id, "refuse") },
			want:   frame.End{Kind: "declined", Reason: "approval_refused"},
		},
		{
			name: "close the notification", capabilities: []string{"body", "actions"}, sent: "AE",
			answer: func(b *fakeBus, id uint32) { b.emit(fakeService, "NotificationClosed", id, closedByUser) },
			want:   frame.End{Kind: "declined", Reason: "approval_refused"},
		},
		{
			name: "click beside the buttons", capabilities: []string{"actions"}, sent: "AE",
			answer: func(b *fakeBus, id uint32) { b.emit(fakeService, "ActionInvoked", id, "default") },
			want:   frame.End{Kind: "declined", Reason: "approval_refused"},
		},
		{
			name: "the button comes before the close it causes", capabilities: []string{"actions"}, sent: "AYO",
			answer: func(b *fakeBus, id uint32) {
				b.emit(fakeService, "ActionInvoked", id, "allow")
				b.emit(fakeService, "NotificationClosed", id, closedByUser)
			},
		},
		{
			name: "a button after the close counts for nothing", capabilities: []string{"actions"}, sent: "AE",
			answer: func(b *fakeBus, id uint32) {
				b.emit(fakeService, "NotificationClosed", id, closedByUser)
				b.emit(fakeService, "ActionInvoked", id, "allow")
			},
			want: frame.End{Kind: "declined", Reason: "approval_refused"},
		},
		{
			name: "no answer", capabilities: []string{"actions"}, after: time.Minute, sent: "AE",
			answer: func(*fakeBus, uint32) {},
			want:   frame.End{Kind: "declined", Reason: "approval_timed_out"},
		},
		{
			name: "answers to other questions, and from others", capabilities: []string{"actions"}, after: time.Minute, sent: "AE",
			answer: func(b *fakeBus, id uint32) {
				b.emit(fakeService, "ActionInvoked", id+1, "allow")
				b.emit(fakeService, "NotificationClosed", id+1, closedByUser)
				b.emit(fakeOther, "ActionInvoked", id, "allow")
				b.emit(fakeService, "ActivationToken", id, "allow")
				b.emit(fakeService, "ActionInvoked")
			},
			want: frame.End{Kind: "declined", Reason: "approval_timed_out"},
		},
		{
			name: "a service without buttons", capabilities: []string{"body"}, sent: "E",
			want: frame.End{Kind: "declined", Reason: "approval_timed_out", Detail: "this session offers no way to ask for approval"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				bus := newFakeBus(t, tt.capabilities...)
				bus.onShown = func(id uint32) {
					time.Sleep(time.Second)
					tt.answer(bus, id)
				}
				notifier := bus.notifier()
				backend := newFakeBackend()
				backend.ask = notifier.Ask
				h := startAgent(t, backend, options{setup: frame.SetupMessage{ApprovalRequired: true}})
				h.settle()
				if notifier.CanAsk() {
					time.Sleep(time.Second)
				}
				if tt.after > 0 {
					time.Sleep(tt.after - 2*time.Second)
					h.settle()
					if got := bus.onScreen(); len(got) != 1 {
						t.Errorf("a second before the limit %d questions are shown, want one", len(got))
					}
					time.Sleep(time.Second)
				}
				msgs := h.expect(tt.sent)
				if tt.want != (frame.End{}) {
					if err := h.wait(0); err != nil {
						t.Errorf("Run = %v, want nil", err)
					}
					if got := endMessage(t, msgs[len(msgs)-1]); got != tt.want {
						t.Errorf("the last message is %+v, want %+v", got, tt.want)
					}
					if slices.Contains(backend.take(), "open") {
						t.Error("the screen was opened without an approval")
					}
					_ = h.conn.Close()
				} else {
					h.stop()
				}
				if got := bus.onScreen(); len(got) != 0 {
					t.Errorf("%d questions are still shown", len(got))
				}
			})
		})
	}
}

// The viewer is gone before the person answered: the question goes as well.
func TestApproval_Withdrawn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bus := newFakeBus(t, "actions")
		backend := newFakeBackend()
		backend.ask = bus.notifier().Ask
		h := startAgent(t, backend, options{setup: frame.SetupMessage{ApprovalRequired: true}})
		h.expect("A")
		if got := bus.onScreen(); len(got) != 1 {
			t.Fatalf("%d questions are shown, want one", len(got))
		}
		h.stop()
		h.expect("")
		if got := bus.onScreen(); len(got) != 0 {
			t.Error("the question is still shown")
		}
	})
}

func TestNotifier_Question(t *testing.T) {
	for _, tt := range []struct {
		capabilities  []string
		summary, body string
	}{
		{[]string{"actions", "body"}, "plexd", ApprovalText},
		{[]string{"actions"}, ApprovalText, ""},
	} {
		synctest.Test(t, func(t *testing.T) {
			bus := newFakeBus(t, tt.capabilities...)
			bus.onShown = func(id uint32) { bus.emit(fakeService, "ActionInvoked", id, "allow") }
			allowed, err := bus.notifier().Ask(t.Context(), func() {})
			if err != nil || !allowed {
				t.Fatalf("Ask = %v, %v", allowed, err)
			}
			want := []any{"plexd", uint32(0), "", tt.summary, tt.body, []string{"allow", "Allow", "refuse", "Refuse"},
				map[string]dbus.Variant{"urgency": dbus.MakeVariant(byte(2))}, int32(0)}
			if got := bus.called("Notify"); len(got) != 1 || !reflect.DeepEqual(got[0].args, want) {
				t.Errorf("Notify was called with %v, want %v", got, want)
			}
		})
	}
}

func TestNotifier_Notice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bus := newFakeBus(t, "body", "actions")
		n := bus.notifier()
		for range 2 {
			if err := n.ShowNotice(); err != nil {
				t.Fatal(err)
			}
		}
		calls := bus.called("Notify")
		want := []any{"plexd", uint32(0), "", "plexd", NoticeText, []string{},
			map[string]dbus.Variant{"urgency": dbus.MakeVariant(byte(1)), "resident": dbus.MakeVariant(true)}, int32(0)}
		if !reflect.DeepEqual(calls[0].args, want) {
			t.Errorf("Notify was called with %v, want %v", calls[0].args, want)
		}
		if got := bus.onScreen(); len(got) != 1 {
			t.Errorf("%d notices are shown, want one", len(got))
		}
		for range 2 {
			if err := n.Close(); err != nil {
				t.Error(err)
			}
		}
		if got := bus.onScreen(); len(got) != 0 {
			t.Error("the notice is still shown after Close")
		}
	})
}

func TestNotifier_Errors(t *testing.T) {
	t.Run("a bus without a notification service", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			bus := newFakeBus(t)
			bus.noService = true
			if _, err := newNotifier(t.Context(), bus.connect, slog.New(slog.DiscardHandler)); err == nil {
				t.Error("newNotifier succeeded")
			}
		})
	})
	t.Run("nothing at the address", func(t *testing.T) {
		if _, err := NewNotifier(t.Context(), "unix:path="+t.TempDir()+"/bus", slog.New(slog.DiscardHandler)); err == nil {
			t.Error("NewNotifier succeeded")
		}
	})
	for _, method := range []string{"Hello", "GetCapabilities"} {
		t.Run("no answer to "+method, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				bus := newFakeBus(t)
				bus.silent = map[string]bool{method: true}
				started := time.Now()
				if _, err := newNotifier(t.Context(), bus.connect, slog.New(slog.DiscardHandler)); err == nil {
					t.Error("newNotifier succeeded")
				}
				if took := time.Since(started); took != notifyTimeout {
					t.Errorf("it took %v, want %v", took, notifyTimeout)
				}
			})
		})
	}
	t.Run("the bus goes away while the question is shown", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			bus := newFakeBus(t, "actions")
			bus.onShown = func(uint32) {
				time.Sleep(time.Second)
				_ = bus.conn.Close()
			}
			if allowed, err := bus.notifier().Ask(t.Context(), func() {}); err == nil || allowed {
				t.Errorf("Ask = %v, %v, want an error", allowed, err)
			}
		})
	})
	t.Run("a service that does not take the notice back holds Close up for a moment only", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			bus := newFakeBus(t)
			n := bus.notifier()
			if err := n.ShowNotice(); err != nil {
				t.Fatal(err)
			}
			bus.silent = map[string]bool{"CloseNotification": true}
			started := time.Now()
			if err := n.Close(); err != nil {
				t.Error(err)
			}
			if took := time.Since(started); took != withdrawTimeout {
				t.Errorf("Close took %v, want %v", took, withdrawTimeout)
			}
			if len(bus.called("CloseNotification")) != 1 {
				t.Error("the notice was not withdrawn")
			}
		})
	})
}

// The context of NewNotifier is the agent's, which is over when the notice has
// to go.
func TestNotifier_OutlivesItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bus := newFakeBus(t)
		ctx, cancel := context.WithCancel(t.Context())
		n, err := newNotifier(ctx, bus.connect, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		if err := n.ShowNotice(); err != nil {
			t.Fatal(err)
		}
		cancel()
		synctest.Wait()
		if err := n.Close(); err != nil {
			t.Error(err)
		}
		if got := bus.onScreen(); len(got) != 0 {
			t.Error("the notice is still shown")
		}
	})
}
