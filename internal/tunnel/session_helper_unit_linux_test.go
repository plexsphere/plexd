//go:build linux && (amd64 || arm64)

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
)

// unitFakeSystemd plays systemd and logind on the system bus for
// desktopUnits. It answers every connection alike, and records the calls of
// all of them in one list, and in on the connection of each, counted from 1.
type unitFakeSystemd struct {
	mu    sync.Mutex
	calls []string
	on    []int
	// start holds the arguments of StartTransientUnit.
	start []any
	// connects counts the connections, and closed those that were closed.
	connects, closed int

	// What the fake answers.
	connectErr error
	fail       map[string]error // by method, without its interface
	result     string           // of the start job; "" sends no JobRemoved
	status     int32            // ExecMainStatus
	mainPID    uint32
	noSession  bool
	onKill     func(unit string)
	// scopeStates are the answers about the session's scope, one for each
	// look at it, the last one again for every look after: an ActiveState,
	// or "gone" for a scope systemd no longer knows. Without any the scope is
	// gone. scopeNow is the answer of the last look.
	scopeStates []string
	scopeLooks  int
	scopeNow    string
}

const (
	unitFakeJob   = dbus.ObjectPath("/org/freedesktop/systemd1/job/42")
	unitFakeUnit  = dbus.ObjectPath("/org/freedesktop/systemd1/unit/plexd_2ddesktop_2d7_2eservice")
	unitFakeScope = dbus.ObjectPath("/org/freedesktop/systemd1/unit/session_2dc7_2escope")
	unitFakeLogin = dbus.ObjectPath("/org/freedesktop/login1/session/c7")
)

// lookAtScope returns the next answer about the session's scope.
func (f *unitFakeSystemd) lookAtScope() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scopeNow = "gone"
	if n := len(f.scopeStates); n > 0 {
		f.scopeNow = f.scopeStates[min(f.scopeLooks, n-1)]
	}
	f.scopeLooks++
	return f.scopeNow
}

func (f *unitFakeSystemd) connect(context.Context) (unitBus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.connectErr != nil {
		return nil, f.connectErr
	}
	f.connects++
	return &unitFakeConn{f: f, id: f.connects, removed: make(chan *dbus.Signal, 4)}, nil
}

func (f *unitFakeSystemd) record(conn int, call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
	f.on = append(f.on, conn)
}

// recorded returns the calls so far, and whether every connection was closed.
func (f *unitFakeSystemd) recorded() ([]string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...), f.connects == f.closed
}

// connectionOf returns the connection of the i-th call.
func (f *unitFakeSystemd) connectionOf(i int) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.on[i]
}

type unitFakeConn struct {
	f       *unitFakeSystemd
	id      int
	removed chan *dbus.Signal
	once    sync.Once
}

func (c *unitFakeConn) call(ctx context.Context, dest string, path dbus.ObjectPath, method string, args []any, ret ...any) error {
	f := c.f
	member := method[strings.LastIndex(method, ".")+1:]
	desc := member
	for _, a := range args {
		if _, ok := a.([]transientProperty); ok {
			break
		}
		desc += " " + fmt.Sprint(a)
	}
	if method == propertiesGet {
		desc = "Get " + fmt.Sprint(args[1])
	}
	f.record(c.id, desc)
	if err := f.fail[member]; err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	switch member {
	case "StartTransientUnit":
		f.mu.Lock()
		f.start = args
		f.mu.Unlock()
		*ret[0].(*dbus.ObjectPath) = unitFakeJob
		if f.result != "" {
			// Another job's end comes first, and both before the reply.
			c.removed <- &dbus.Signal{Name: systemdManager + ".JobRemoved", Path: systemdPath, Body: []any{uint32(41), dbus.ObjectPath("/org/freedesktop/systemd1/job/41"), "other.service", "failed"}}
			c.removed <- &dbus.Signal{Name: systemdManager + ".JobRemoved", Path: systemdPath, Body: []any{uint32(42), unitFakeJob, args[0], f.result}}
		}
	case "GetUnit":
		if args[0] != "session-c7.scope" {
			*ret[0].(*dbus.ObjectPath) = unitFakeUnit
			break
		}
		if f.lookAtScope() == "gone" {
			return dbus.Error{Name: dbusErrNoSuchUnit}
		}
		*ret[0].(*dbus.ObjectPath) = unitFakeScope
	case "GetSessionByPID":
		if f.noSession {
			return dbus.Error{Name: dbusErrNoSessionForPID}
		}
		*ret[0].(*dbus.ObjectPath) = unitFakeLogin
	case "KillUnit":
		if f.onKill != nil {
			f.onKill(args[0].(string))
		}
	case "Get":
		values := map[string]any{
			"MainPID":        f.mainPID,
			"ExecMainStatus": f.status,
			"ActiveState":    "failed",
			"Id":             "c7",
			"Scope":          "session-c7.scope",
		}
		if path == unitFakeScope {
			f.mu.Lock()
			values["ActiveState"] = f.scopeNow
			f.mu.Unlock()
		}
		*ret[0].(*dbus.Variant) = dbus.MakeVariant(values[args[1].(string)])
	}
	return nil
}

func (c *unitFakeConn) watchJobs(context.Context) error {
	c.f.record(c.id, "watchJobs")
	return c.f.fail["watchJobs"]
}

func (c *unitFakeConn) jobs() <-chan *dbus.Signal { return c.removed }

func (c *unitFakeConn) close() error {
	c.once.Do(func() {
		c.f.mu.Lock()
		c.f.closed++
		c.f.mu.Unlock()
	})
	return nil
}

// unitFakeUnits starts units through f, with bounds short enough for tests.
func unitFakeUnits(f *unitFakeSystemd) desktopUnits {
	return desktopUnits{connect: f.connect, pid: 7, startTimeout: 5 * time.Second, killTimeout: 5 * time.Second, poll: time.Millisecond, scopeGrace: time.Second}
}

// unitFakeSpec is the spec of a unit for alice, with one end of a socketpair as
// its standard input. The other end is closed when the test ends.
func unitFakeSpec(t *testing.T) desktopUnitSpec {
	t.Helper()
	local, remote, err := newSocketpair()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		local.Close()
		remote.Close()
	})
	return desktopUnitSpec{User: "alice", Command: []string{"/usr/local/bin/plexd", "desktop-agent", "--new-desktop"}, Stdin: remote}
}

// unitFakeMainProcess starts a process that stands in for the unit's main
// process, which the fake's KillUnit of the unit kills.
func unitFakeMainProcess(t *testing.T, f *unitFakeSystemd) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	f.mainPID = uint32(cmd.Process.Pid)
	f.onKill = func(unit string) {
		if unit == "plexd-desktop-7.service" {
			_ = cmd.Process.Kill()
		}
	}
	return cmd
}

// wantUnitExited wants Exited closed within the given time.
func wantUnitExited(t *testing.T, u *desktopUnit, within time.Duration) {
	t.Helper()
	select {
	case <-u.Exited():
		return
	default:
	}
	select {
	case <-u.Exited():
	case <-time.After(within):
		t.Errorf("Exited is still open %v after the main process was killed", within)
	}
}

// TestStartDesktopUnit_Properties pins what the unit of a new desktop is: the
// call that starts it, exactly its properties, and the calls that find its
// session and end it.
func TestStartDesktopUnit_Properties(t *testing.T) {
	f := &unitFakeSystemd{result: "done"}
	unitFakeMainProcess(t, f)
	spec := unitFakeSpec(t)
	u, err := unitFakeUnits(f).start(t.Context(), spec)
	if err != nil {
		t.Fatalf("start() error: %v", err)
	}
	if u.Name != "plexd-desktop-7.service" || u.PID != f.mainPID || u.Session != "c7" || u.Scope != "session-c7.scope" {
		t.Errorf("unit = %+v, want plexd-desktop-7.service with pid %d in session c7 and session-c7.scope", u, f.mainPID)
	}

	want := []transientProperty{
		{"Description", dbus.MakeVariant("plexd desktop for alice")},
		{"Type", dbus.MakeVariant("exec")},
		{"User", dbus.MakeVariant("alice")},
		{"PAMName", dbus.MakeVariant("login")},
		{"WorkingDirectory", dbus.MakeVariant("-~")},
		{"Environment", dbus.MakeVariant([]string{"XDG_SESSION_CLASS=user"})},
		{"StandardInputFileDescriptor", dbus.MakeVariant(dbus.UnixFD(spec.Stdin.Fd()))},
		{"StandardOutput", dbus.MakeVariant("journal")},
		{"StandardError", dbus.MakeVariant("journal")},
		{"SyslogIdentifier", dbus.MakeVariant("plexd-desktop")},
		{"ExecStart", dbus.MakeVariant([]transientExec{{Path: "/usr/local/bin/plexd", Args: []string{"/usr/local/bin/plexd", "desktop-agent", "--new-desktop"}}})},
		{"CollectMode", dbus.MakeVariant("inactive-or-failed")},
		{"AddRef", dbus.MakeVariant(true)},
	}
	f.mu.Lock()
	args := f.start
	f.mu.Unlock()
	if len(args) != 4 || args[0] != "plexd-desktop-7.service" || args[1] != "fail" {
		t.Fatalf("StartTransientUnit(%v), want the unit's name, fail, the properties and no auxiliary unit", args)
	}
	if got := args[2].([]transientProperty); !reflect.DeepEqual(got, want) {
		t.Errorf("properties = %v,\nwant %v", got, want)
	}
	if aux := args[3].([]transientAux); len(aux) != 0 {
		t.Errorf("auxiliary units = %v, want none", aux)
	}
	// The types systemd reads the properties with, and the call's signature.
	types := map[string]string{
		"Description": "s", "Type": "s", "User": "s", "PAMName": "s", "WorkingDirectory": "s",
		"Environment": "as", "StandardInputFileDescriptor": "h", "StandardOutput": "s",
		"StandardError": "s", "SyslogIdentifier": "s", "ExecStart": "a(sasb)",
		"CollectMode": "s", "AddRef": "b",
	}
	for _, p := range args[2].([]transientProperty) {
		if got := p.Value.Signature().String(); got != types[p.Name] {
			t.Errorf("%s has the type %s, want %s", p.Name, got, types[p.Name])
		}
	}
	if got := dbus.SignatureOf(args...).String(); got != "ssa(sv)a(sa(sv))" {
		t.Errorf("StartTransientUnit has the signature %s", got)
	}
	if text := fmt.Sprint(args[2]); strings.Contains(text, "XDG_SEAT") || strings.Contains(text, "XDG_SESSION_TYPE") {
		t.Errorf("the unit names a seat or a session type: %s", text)
	}

	select {
	case <-u.Exited():
		t.Fatal("Exited was closed while the main process ran")
	default:
	}
	u.Kill()
	wantUnitExited(t, u, 0)
	calls, closed := f.recorded()
	wantCalls := []string{
		"ResetFailedUnit plexd-desktop-7.service",
		"watchJobs",
		"Subscribe",
		"StartTransientUnit plexd-desktop-7.service fail",
		"GetUnit plexd-desktop-7.service",
		"Get MainPID",
		"GetSessionByPID " + strconv.Itoa(int(f.mainPID)),
		"Get Id",
		"Get Scope",
		"KillUnit plexd-desktop-7.service all 9",
		"GetUnit session-c7.scope",
		"GetUnit plexd-desktop-7.service",
		"Get ActiveState",
		"ResetFailedUnit plexd-desktop-7.service",
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Errorf("calls:\n%s\nwant:\n%s", strings.Join(calls, "\n"), strings.Join(wantCalls, "\n"))
	}
	if !closed {
		t.Error("a connection to the bus was left open")
	}
}

// TestStartDesktopUnit_Failures pins the detail of each way a unit does not
// start, and that systemd forgets the unit after each.
func TestStartDesktopUnit_Failures(t *testing.T) {
	serviceUnknown := dbus.Error{Name: "org.freedesktop.DBus.Error.ServiceUnknown"}
	for _, tt := range []struct {
		name   string
		fake   *unitFakeSystemd
		detail string
	}{
		{"PAM refused", &unitFakeSystemd{result: "failed", status: 224}, `PAM's login service refused a session for user "alice"`},
		{"unknown user", &unitFakeSystemd{result: "failed", status: 217}, `systemd does not know user "alice"`},
		{"not executable", &unitFakeSystemd{result: "failed", status: 203}, `user "alice" cannot run /usr/local/bin/plexd`},
		{"another status", &unitFakeSystemd{result: "failed", status: 1}, "systemd could not start the desktop unit (status 1)"},
		{"job without an end", &unitFakeSystemd{}, "systemd did not start the desktop unit in time"},
		{"systemd not on the bus", &unitFakeSystemd{fail: map[string]error{
			"ResetFailedUnit": serviceUnknown, "watchJobs": serviceUnknown, "Subscribe": serviceUnknown,
			"StartTransientUnit": serviceUnknown, "KillUnit": serviceUnknown, "GetUnit": serviceUnknown,
		}}, "systemd does not answer on this Node"},
		{"start refused", &unitFakeSystemd{fail: map[string]error{
			"StartTransientUnit": dbus.NewError("org.freedesktop.DBus.Error.AccessDenied", nil),
		}}, "systemd refused the desktop unit (org.freedesktop.DBus.Error.AccessDenied)"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := tt.fake
			units := unitFakeUnits(f)
			units.startTimeout = 100 * time.Millisecond
			u, err := units.start(t.Context(), unitFakeSpec(t))
			if u != nil {
				t.Errorf("start() = %+v, want no unit", u)
			}
			wantDecline(t, err, api.DesktopDeclineNewDesktopUnavailable, tt.detail)
			calls, closed := f.recorded()
			if len(calls) == 0 || calls[len(calls)-1] != "ResetFailedUnit plexd-desktop-7.service" {
				t.Errorf("calls:\n%s\nwant the reset of the unit last", strings.Join(calls, "\n"))
			}
			if tt.fake.result == "failed" && !strings.Contains(strings.Join(calls, "\n"), "Get ExecMainStatus\n") {
				t.Errorf("calls:\n%s\nwant the status read", strings.Join(calls, "\n"))
			}
			// The unit is the start connection's (AddRef), and systemd forgets
			// a failed one (CollectMode) once that connection lets it go: the
			// status is read there before, and the unit let go of after.
			if read, unref := slices.Index(calls, "Get ExecMainStatus"), slices.Index(calls, "UnrefUnit plexd-desktop-7.service"); tt.fake.result == "failed" &&
				(read < 0 || unref < read || f.connectionOf(read) != 1 || f.connectionOf(unref) != 1) {
				t.Errorf("calls:\n%s\nwant the status read and then the unit let go of, both on the start's connection", strings.Join(calls, "\n"))
			}
			if tt.fake.result == "" && tt.fake.fail == nil && !strings.Contains(strings.Join(calls, "\n"), "\nKillUnit plexd-desktop-7.service all 9\n") {
				t.Errorf("calls:\n%s\nwant the unit killed", strings.Join(calls, "\n"))
			}
			if !closed {
				t.Error("a connection to the bus was left open")
			}
		})
	}

	// A Node gives systemd 20 s for the start, from the connection to the bus
	// on, well inside the 75 s plexd waits for the desktop to open, and the
	// cleanup after a start that failed 5 s on a connection of its own.
	t.Run("the bounds of a Node", func(t *testing.T) {
		f := &unitFakeSystemd{fail: map[string]error{
			"StartTransientUnit": dbus.NewError("org.freedesktop.DBus.Error.AccessDenied", nil),
		}}
		units := systemDesktopUnits()
		if units.pid != os.Getpid() {
			t.Errorf("the unit is named after pid %d, want the helper's %d", units.pid, os.Getpid())
		}
		var mu sync.Mutex
		var bounds []time.Duration
		units.connect = func(ctx context.Context) (unitBus, error) {
			bound := time.Duration(-1)
			if deadline, ok := ctx.Deadline(); ok {
				bound = time.Until(deadline)
			}
			mu.Lock()
			bounds = append(bounds, bound)
			mu.Unlock()
			return f.connect(ctx)
		}
		_, err := units.start(t.Context(), unitFakeSpec(t))
		wantDecline(t, err, api.DesktopDeclineNewDesktopUnavailable, "systemd refused the desktop unit (org.freedesktop.DBus.Error.AccessDenied)")
		mu.Lock()
		defer mu.Unlock()
		want := []time.Duration{20 * time.Second, 5 * time.Second}
		if len(bounds) != len(want) {
			t.Fatalf("connections with the bounds %v, want %v", bounds, want)
		}
		for i, bound := range bounds {
			if bound > want[i] || bound < want[i]-time.Second {
				t.Errorf("connection %d is bounded at %v, want %v", i, bound, want[i])
			}
		}
		if want[0] >= desktopOpenTimeout {
			t.Errorf("the start's bound %v is not inside plexd's %v", want[0], desktopOpenTimeout)
		}
	})

	t.Run("no system bus", func(t *testing.T) {
		f := &unitFakeSystemd{connectErr: &os.SyscallError{Syscall: "connect", Err: syscall.ENOENT}}
		_, err := unitFakeUnits(f).start(t.Context(), unitFakeSpec(t))
		wantDecline(t, err, api.DesktopDeclineNewDesktopUnavailable, "systemd does not answer on this Node")
	})

	t.Run("the keeper calls it off", func(t *testing.T) {
		f := &unitFakeSystemd{}
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(50*time.Millisecond, cancel)
		_, err := unitFakeUnits(f).start(ctx, unitFakeSpec(t))
		var decline *desktop.DeclineError
		if !errors.Is(err, context.Canceled) || errors.As(err, &decline) {
			t.Errorf("start() error = %v, want the context's", err)
		}
		if calls, _ := f.recorded(); calls[len(calls)-1] != "ResetFailedUnit plexd-desktop-7.service" {
			t.Errorf("calls:\n%s\nwant the reset of the unit last", strings.Join(calls, "\n"))
		}
	})
}

// TestStartDesktopUnit_NoLogindSession pins a unit whose PAM session opened no
// logind session: it has no scope, and Kill ends it by its name alone.
func TestStartDesktopUnit_NoLogindSession(t *testing.T) {
	f := &unitFakeSystemd{result: "done", noSession: true}
	unitFakeMainProcess(t, f)
	u, err := unitFakeUnits(f).start(t.Context(), unitFakeSpec(t))
	if err != nil {
		t.Fatalf("start() error: %v", err)
	}
	if u.Scope != "" || u.Session != "" {
		t.Errorf("unit = %+v, want no session and no scope", u)
	}
	u.Kill()
	wantUnitExited(t, u, 0)
	calls, _ := f.recorded()
	kills := 0
	for _, c := range calls {
		if strings.HasPrefix(c, "KillUnit ") {
			kills++
			if c != "KillUnit plexd-desktop-7.service all 9" {
				t.Errorf("Kill called %q", c)
			}
		}
	}
	if kills != 1 || calls[len(calls)-1] != "ResetFailedUnit plexd-desktop-7.service" {
		t.Errorf("calls:\n%s\nwant one kill of the unit by name and the reset last", strings.Join(calls, "\n"))
	}
}

// TestStartDesktopUnit_KillGivesTheScopeAGrace pins the end of a unit with a
// session scope: Kill kills the unit first, gives the scope scopeGrace to
// empty, as it does once (sd-pam) closed the PAM session after the agent ended,
// and kills the scope only when it did not. Kill stays bounded.
func TestStartDesktopUnit_KillGivesTheScopeAGrace(t *testing.T) {
	const grace = 300 * time.Millisecond
	if got := systemDesktopUnits().scopeGrace; got != 2*time.Second {
		t.Errorf("a Node gives the scope %v, want 2s", got)
	}
	for _, tt := range []struct {
		name   string
		states []string
		killed bool
	}{
		{name: "gone at once", states: []string{"gone"}},
		{name: "inactive within the grace", states: []string{"active", "active", "deactivating", "inactive"}},
		{name: "gone within the grace", states: []string{"active", "active", "gone"}},
		{name: "failed within the grace", states: []string{"active", "failed"}},
		{name: "never empties", states: []string{"active"}, killed: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &unitFakeSystemd{result: "done", scopeStates: tt.states}
			unitFakeMainProcess(t, f)
			var mu sync.Mutex
			var scopeKilled time.Time
			killMain := f.onKill
			f.onKill = func(unit string) {
				if unit == "session-c7.scope" {
					mu.Lock()
					scopeKilled = time.Now()
					mu.Unlock()
				}
				killMain(unit)
			}
			units := unitFakeUnits(f)
			units.scopeGrace = grace
			u, err := units.start(t.Context(), unitFakeSpec(t))
			if err != nil {
				t.Fatalf("start() error: %v", err)
			}
			began := time.Now()
			u.Kill()
			took := time.Since(began)
			wantUnitExited(t, u, 0)

			calls, closed := f.recorded()
			index := func(call string) int { return slices.Index(calls, call) }
			unitKill, scopeLook, scopeKill := index("KillUnit plexd-desktop-7.service all 9"), index("GetUnit session-c7.scope"), index("KillUnit session-c7.scope all 9")
			if unitKill < 0 || scopeLook < 0 || unitKill > scopeLook {
				t.Errorf("calls:\n%s\nwant the unit killed before the first look at the scope", strings.Join(calls, "\n"))
			}
			if calls[len(calls)-1] != "ResetFailedUnit plexd-desktop-7.service" || !closed {
				t.Errorf("calls:\n%s\nwant the reset of the unit last, and every connection closed (%v)", strings.Join(calls, "\n"), closed)
			}
			mu.Lock()
			killedAfter := scopeKilled.Sub(began)
			mu.Unlock()
			switch {
			case tt.killed && (scopeKill < scopeLook || killedAfter < grace):
				t.Errorf("the scope was killed %v after Kill began, at call %d:\n%s\nwant it killed once the grace of %v passed", killedAfter, scopeKill, strings.Join(calls, "\n"), grace)
			case tt.killed && took > grace+time.Second:
				t.Errorf("Kill took %v, want the grace of %v and little more", took, grace)
			case !tt.killed && scopeKill >= 0:
				t.Errorf("calls:\n%s\nwant no kill of a scope that emptied within the grace", strings.Join(calls, "\n"))
			case !tt.killed && took >= grace:
				t.Errorf("Kill took %v, want it done once the scope emptied, before the grace of %v", took, grace)
			}
		})
	}
}

// TestWatchProcess pins the watch of a process that is no child of the
// watcher's: it closes when the process ends, at once for one that is gone, and
// never without a process.
func TestWatchProcess(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited, stop, watched := watchProcess(uint32(cmd.Process.Pid))
	defer stop()
	if !watched {
		t.Fatal("the process is not watched")
	}
	select {
	case <-exited:
		t.Fatal("closed while the process runs")
	case <-time.After(50 * time.Millisecond):
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("not closed after the process ended")
	}

	gone, _, watched := watchProcess(uint32(cmd.Process.Pid))
	select {
	case <-gone:
	default:
		t.Errorf("not closed for a process that is gone (watched %v)", watched)
	}
	if _, _, watched := watchProcess(0); watched {
		t.Error("pid 0 is watched")
	}

	// stop ends a watch of a process that runs on.
	other := exec.Command("sleep", "60")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = other.Process.Kill()
		_ = other.Wait()
	}()
	_, stopOther, _ := watchProcess(uint32(other.Process.Pid))
	stopOther()
}

// TestStartDesktopUnit_Real starts a unit for bob through the host's systemd,
// which takes root. It runs in the end-to-end test's container, never on a
// node.
func TestStartDesktopUnit_Real(t *testing.T) {
	if os.Getenv("PLEXD_TEST_REAL_DESKTOP") != "1" {
		t.Skip("set PLEXD_TEST_REAL_DESKTOP=1 to start a desktop unit through systemd, as root in a container")
	}
	if os.Geteuid() != 0 {
		t.Fatal("PLEXD_TEST_REAL_DESKTOP=1 needs root")
	}
	bob, err := user.Lookup("bob")
	if err != nil {
		t.Fatal(err)
	}
	local, remote, err := newSocketpair()
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	var stdin unix.Stat_t
	if err := unix.Fstat(int(remote.Fd()), &stdin); err != nil {
		t.Fatal(err)
	}
	u, err := startDesktopUnit(t.Context(), desktopUnitSpec{
		User:    "bob",
		Command: []string{"/bin/sh", "-c", "sleep 300 & exec sleep 300"},
		Stdin:   remote,
	})
	remote.Close()
	if err != nil {
		t.Fatalf("startDesktopUnit() error: %v", err)
	}
	killed := false
	defer func() {
		if !killed {
			u.Kill()
		}
	}()
	if u.PID == 0 || u.Session == "" || u.Scope == "" {
		t.Fatalf("unit = %+v, want a main process in a logind session with a scope", u)
	}

	// The main process runs as bob in the session's scope, on the socket.
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", u.PID))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(status), "\nUid:\t"+bob.Uid+"\t") {
		t.Errorf("the main process does not run as bob (%s):\n%s", bob.Uid, status)
	}
	if link, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/0", u.PID)); err != nil || link != fmt.Sprintf("socket:[%d]", stdin.Ino) {
		t.Errorf("fd 0 of the main process is %q (%v), want socket:[%d]", link, err, stdin.Ino)
	}
	cgroupProcs, procs := unitRealProcs(t, u.PID, u.Scope)
	if len(procs) < 2 {
		t.Errorf("the scope %s holds %v, want both sleeps", u.Scope, procs)
	}
	select {
	case <-u.Exited():
		t.Fatal("Exited was closed while the main process ran")
	default:
	}

	u.Kill()
	killed = true
	wantUnitExited(t, u, 5*time.Second)
	waitForCondition(t, 5*time.Second, func() bool {
		data, err := os.ReadFile(cgroupProcs)
		return err != nil || strings.TrimSpace(string(data)) == ""
	})
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	gone := func(dest string, path dbus.ObjectPath, method, arg, errName string) func() bool {
		return func() bool {
			call := conn.Object(dest, path).Call(method, 0, arg)
			return dbusErrorName(call.Err) == errName
		}
	}
	waitForCondition(t, 5*time.Second, gone(logindBusName, logindPath, logindManager+".GetSession", u.Session, "org.freedesktop.login1.NoSuchSession"))
	waitForCondition(t, 5*time.Second, gone(systemdBusName, systemdPath, systemdManager+".GetUnit", u.Name, dbusErrNoSuchUnit))

	t.Run("a user systemd does not know", func(t *testing.T) {
		local, remote, err := newSocketpair()
		if err != nil {
			t.Fatal(err)
		}
		defer local.Close()
		u, err := startDesktopUnit(t.Context(), desktopUnitSpec{User: "plexd-nosuch", Command: []string{"/bin/true"}, Stdin: remote})
		remote.Close()
		if u != nil {
			u.Kill()
		}
		wantDecline(t, err, api.DesktopDeclineNewDesktopUnavailable, `systemd does not know user "plexd-nosuch"`)
		call := conn.Object(systemdBusName, systemdPath).Call(systemdManager+".GetUnit", 0, fmt.Sprintf("plexd-desktop-%d.service", os.Getpid()))
		if name := dbusErrorName(call.Err); name != dbusErrNoSuchUnit {
			t.Errorf("GetUnit of the unit that failed: %v, want it forgotten", call.Err)
		}
	})
}

// unitRealProcs returns the cgroup.procs file of the scope pid runs in, and the
// processes in it.
func unitRealProcs(t *testing.T, pid uint32, scope string) (string, []string) {
	t.Helper()
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		t.Fatal(err)
	}
	path, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "0::")
	if !ok || !strings.HasSuffix(path, "/"+scope) {
		t.Fatalf("process %d is in the cgroup %q, want the scope %s", pid, data, scope)
	}
	file := "/sys/fs/cgroup" + path + "/cgroup.procs"
	procs, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return file, strings.Fields(string(procs))
}
