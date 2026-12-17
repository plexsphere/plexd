//go:build linux

package seat

import (
	"context"
	"maps"
	"os"
	"slices"
	"sync"
	"testing"

	"github.com/godbus/dbus/v5"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	if socket := os.Getenv(xServerChildEnv); socket != "" {
		runXServerChild(socket)
		return
	}
	goleak.VerifyTestMain(m)
}

const (
	userPath  = dbus.ObjectPath("/org/freedesktop/login1/user/_1000")
	greetPath = dbus.ObjectPath("/org/freedesktop/login1/user/_42")
)

func sessionPath(id string) dbus.ObjectPath {
	return dbus.ObjectPath("/org/freedesktop/login1/session/" + id)
}

// fakeLogind is a logind whose seat0, sessions and users a test sets.
type fakeLogind struct {
	mu      sync.Mutex
	objects map[dbus.ObjectPath]map[string]dbus.Variant
	// fail is the answer to every call and hang keeps every call waiting.
	fail error
	hang bool
	// refuse is the answer to a connection attempt.
	refuse   error
	attempts int
	buses    []*fakeBus
}

// newFakeLogind returns a logind with the user alice, the user of a display
// manager, and no session on seat0.
func newFakeLogind() *fakeLogind {
	return &fakeLogind{objects: map[dbus.ObjectPath]map[string]dbus.Variant{
		seatPath: {"ActiveSession": dbus.MakeVariant([]any{"", dbus.ObjectPath("/")})},
		userPath: {
			"GID":         dbus.MakeVariant(uint32(1001)),
			"RuntimePath": dbus.MakeVariant("/run/user/1000"),
		},
		greetPath: {
			"GID":         dbus.MakeVariant(uint32(43)),
			"RuntimePath": dbus.MakeVariant("/run/user/42"),
		},
	}}
}

// addSession adds the session id of alice, a GNOME session on Wayland unless
// props says otherwise.
func (l *fakeLogind) addSession(id string, props map[string]any) {
	session := map[string]dbus.Variant{
		"Id":         dbus.MakeVariant(id),
		"User":       dbus.MakeVariant([]any{uint32(1000), userPath}),
		"Name":       dbus.MakeVariant("alice"),
		"Type":       dbus.MakeVariant("wayland"),
		"Class":      dbus.MakeVariant("user"),
		"State":      dbus.MakeVariant("active"),
		"Desktop":    dbus.MakeVariant("ubuntu:GNOME"),
		"Display":    dbus.MakeVariant(""),
		"Scope":      dbus.MakeVariant("session-" + id + ".scope"),
		"VTNr":       dbus.MakeVariant(uint32(2)),
		"LockedHint": dbus.MakeVariant(false),
	}
	for name, value := range props {
		session[name] = dbus.MakeVariant(value)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.objects[sessionPath(id)] = session
}

// activate makes id the active session of seat0, or none when id is empty.
func (l *fakeLogind) activate(id string) {
	path := dbus.ObjectPath("/")
	if id != "" {
		path = sessionPath(id)
	}
	l.set(seatPath, seatInterface, "ActiveSession", []any{id, path})
}

// set changes a property and tells every connection that follows the object.
func (l *fakeLogind) set(path dbus.ObjectPath, iface, name string, value any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	v := dbus.MakeVariant(value)
	l.objects[path][name] = v
	for _, b := range l.buses {
		if b.followed[path] {
			b.sigs <- &dbus.Signal{Path: path, Name: signalChanged, Body: []any{
				iface, map[string]dbus.Variant{name: v}, []string{},
			}}
		}
	}
}

func (l *fakeLogind) configure(change func(*fakeLogind)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	change(l)
}

// bus returns the connection opened last.
func (l *fakeLogind) bus() *fakeBus {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buses[len(l.buses)-1]
}

func (l *fakeLogind) connect(ctx context.Context) (bus, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.attempts++
	if l.refuse != nil {
		return nil, l.refuse
	}
	b := &fakeBus{
		logind:   l,
		followed: map[dbus.ObjectPath]bool{},
		sigs:     make(chan *dbus.Signal, 16),
		ended:    make(chan struct{}),
	}
	context.AfterFunc(ctx, func() { _ = b.close() })
	l.buses = append(l.buses, b)
	return b, nil
}

// fakeBus is one connection to a fakeLogind.
type fakeBus struct {
	logind    *fakeLogind
	followed  map[dbus.ObjectPath]bool // guarded by logind.mu
	sigs      chan *dbus.Signal
	ended     chan struct{}
	closeOnce sync.Once
	// asked are the objects whose properties were asked for, in order,
	// guarded by logind.mu.
	asked []dbus.ObjectPath
}

// call waits or fails as logind is set to.
func (b *fakeBus) call(ctx context.Context) error {
	b.logind.mu.Lock()
	fail, hang := b.logind.fail, b.logind.hang
	b.logind.mu.Unlock()
	if hang {
		select {
		case <-ctx.Done():
		case <-b.ended:
		}
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-b.ended:
		return dbus.ErrClosed
	default:
		return fail
	}
}

func (b *fakeBus) properties(ctx context.Context, path dbus.ObjectPath, _ string) (map[string]dbus.Variant, error) {
	b.logind.mu.Lock()
	b.asked = append(b.asked, path)
	b.logind.mu.Unlock()
	if err := b.call(ctx); err != nil {
		return nil, err
	}
	b.logind.mu.Lock()
	defer b.logind.mu.Unlock()
	props, ok := b.logind.objects[path]
	if !ok {
		return nil, dbus.Error{Name: dbusErrUnknownObject}
	}
	return maps.Clone(props), nil
}

func (b *fakeBus) follow(ctx context.Context, path dbus.ObjectPath, _ string) error {
	if err := b.call(ctx); err != nil {
		return err
	}
	b.logind.mu.Lock()
	defer b.logind.mu.Unlock()
	b.followed[path] = true
	return nil
}

func (b *fakeBus) unfollow(ctx context.Context, path dbus.ObjectPath, _ string) error {
	if err := b.call(ctx); err != nil {
		return err
	}
	b.logind.mu.Lock()
	defer b.logind.mu.Unlock()
	delete(b.followed, path)
	return nil
}

// takeAsked returns the objects asked for since the last call.
func (b *fakeBus) takeAsked() []dbus.ObjectPath {
	b.logind.mu.Lock()
	defer b.logind.mu.Unlock()
	asked := b.asked
	b.asked = nil
	return asked
}

func (b *fakeBus) follows() []dbus.ObjectPath {
	b.logind.mu.Lock()
	defer b.logind.mu.Unlock()
	return slices.Sorted(maps.Keys(b.followed))
}

func (b *fakeBus) signals() <-chan *dbus.Signal { return b.sigs }
func (b *fakeBus) done() <-chan struct{}        { return b.ended }

func (b *fakeBus) close() error {
	b.closeOnce.Do(func() { close(b.ended) })
	return nil
}

// TestReadSession_RefusesUnreadableOwner proves that a session whose user was
// not understood is an error and not a session of root, and that the error is
// an answer of logind and not a logind that is gone.
func TestReadSession_RefusesUnreadableOwner(t *testing.T) {
	owners := map[string]any{
		"a string":   "1000",
		"a uid":      uint32(1000),
		"one member": []any{uint32(1000)},
		"signed uid": []any{int32(1000), userPath},
		"no path":    []any{uint32(1000), "alice"},
	}
	for name, owner := range owners {
		t.Run(name, func(t *testing.T) {
			logind := newFakeLogind()
			logind.addSession("2", nil)
			logind.objects[sessionPath("2")]["User"] = dbus.MakeVariant(owner)
			b, err := logind.connect(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if s, err := readSession(t.Context(), b, sessionPath("2")); !unreadable(err) {
				t.Errorf("readSession = %+v, %v, want an answer it cannot read", s, err)
			}
		})
	}
	for _, name := range []string{"User", "Type", "VTNr", "LockedHint"} {
		t.Run("without "+name, func(t *testing.T) {
			logind := newFakeLogind()
			logind.addSession("2", nil)
			delete(logind.objects[sessionPath("2")], name)
			b, err := logind.connect(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if s, err := readSession(t.Context(), b, sessionPath("2")); !unreadable(err) {
				t.Errorf("readSession = %+v, %v, want an answer it cannot read", s, err)
			}
		})
	}
}

func TestConcernsScreen(t *testing.T) {
	changed := func(iface string, invalidated []string, names ...string) *dbus.Signal {
		props := map[string]dbus.Variant{}
		for _, name := range names {
			props[name] = dbus.MakeVariant(true)
		}
		return &dbus.Signal{Name: signalChanged, Body: []any{iface, props, invalidated}}
	}
	tests := []struct {
		name string
		sig  *dbus.Signal
		want bool
	}{
		{"another active session", changed(seatInterface, nil, "ActiveSession"), true},
		{"seat idle", changed(seatInterface, nil, "IdleHint", "IdleSinceHint"), false},
		{"session locked", changed(sessionInterface, nil, "IdleHint", "LockedHint"), true},
		{"session type", changed(sessionInterface, nil, "Type"), true},
		{"session class", changed(sessionInterface, nil, "Class"), true},
		{"session state", changed(sessionInterface, nil, "State"), true},
		{"session display", changed(sessionInterface, nil, "Display"), true},
		{"session idle", changed(sessionInterface, nil, "IdleHint"), false},
		{"changed without a value", changed(sessionInterface, []string{"LockedHint"}), true},
		{"another interface", changed(userInterface, nil, "State"), false},
		{"logind restarted", &dbus.Signal{Name: signalOwnerChanged, Body: []any{logindBusName, "", ":1.5"}}, true},
		{"another signal", &dbus.Signal{Name: "org.freedesktop.login1.Session.Lock"}, false},
		{"empty body", &dbus.Signal{Name: signalChanged}, false},
		{"body of other types", &dbus.Signal{Name: signalChanged, Body: []any{1, 2, 3}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := concernsScreen(tt.sig); got != tt.want {
				t.Errorf("concernsScreen = %v, want %v", got, tt.want)
			}
		})
	}
}
