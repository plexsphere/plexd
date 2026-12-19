//go:build linux && (amd64 || arm64)

package tunnel

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/frame"
	"github.com/plexsphere/plexd/internal/desktop/seat"
)

// The test binary doubles as the screen agent, and as a child session helper
// that serves the screen. The agent is told apart by its command line, because
// the helper gives it an environment of its own.
func init() {
	if len(os.Args) > 2 && os.Args[1] == "desktop-agent" {
		// os.Exit of a binary built with -race sleeps for a second, which is most
		// of what the helper gives an agent.
		syscall.Exit(runTestAgent(os.Args[2]))
	}
	if role := os.Getenv("PLEXD_TEST_SESSION_HELPER_DESKTOP_CHILD"); role != "" {
		watchSeat = func(context.Context, *slog.Logger) (desktopSeat, error) { return newFakeSeat(ownScreen()), nil }
		os.Exit(runTestSessionHelperChild(testAgentConfig(role)))
	}
}

// testAgentConfig starts the test binary as an agent of the given role.
func testAgentConfig(role string) HelperDesktopConfig {
	return HelperDesktopConfig{Allowed: true, AgentCommand: func(card bool) *exec.Cmd {
		args := []string{"desktop-agent", role}
		if card {
			args = append(args, "--card")
		}
		return exec.Command("/proc/self/exe", args...)
	}}
}

// ownScreen is an X11 session of the user the tests run as.
func ownScreen() seat.State {
	st := aliceState
	st.UID, st.GID = uint32(os.Getuid()), uint32(os.Getgid())
	return st
}

// agentReport is what the agent sees of itself.
type agentReport struct {
	PID, PPID, Session int
	Args, Env          []string
	Dir, Stdin, Stdout string
	Status             map[string]string
	Setup              frame.SetupMessage
}

// The roles of the test agent. Each sends what it is about as a clipboard text.
const (
	agentReports  = "reports"  // sends an agentReport
	agentDies     = "dies"     // sends its pid, and kills itself in the middle of its second frame
	agentHangs    = "hangs"    // sends its pid and frames, and cannot be told to stop
	agentLeaves   = "leaves"   // starts a process in its process group that holds fd 3, and sends its pid
	agentDetaches = "detaches" // the same, with the process in a session of its own
	// agentReleases is followed by ":" and a path. The agent sends its pid, and
	// once it was told to stop or got SIGTERM, it takes 300 ms, as a real one
	// takes to release held keys, and then writes "released" to the path.
	agentReleases = "releases"
)

func runTestAgent(role string) int {
	role, arg, _ := strings.Cut(role, ":")
	fd3 := os.NewFile(3, "agent")
	fc, err := net.FileConn(fd3)
	if err != nil {
		return 1
	}
	conn := fc.(*net.UnixConn)
	typ, payload, err := frame.Read(conn)
	var setup frame.SetupMessage
	if err != nil || typ != frame.Setup || json.Unmarshal(payload, &setup) != nil {
		return 1
	}
	out := frame.NewWriter(conn)
	_ = out.Write(frame.Opened, nil)
	for typ != frame.Start {
		if typ, _, err = frame.Read(conn); err != nil {
			return 1
		}
	}
	switch role {
	case agentReports:
		_ = out.WriteJSON(frame.Clipboard, reportOfAgent(setup))
	case agentDies:
		_ = out.Write(frame.Clipboard, []byte(strconv.Itoa(os.Getpid())))
		_ = out.Write(frame.Frame, frame.EncodeFrame(true, time.Second, []byte("whole")))
		_, _ = conn.Write([]byte{byte(frame.Frame), 0, 0, 0, 200, 1, 2, 3})
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
	case agentHangs:
		signal.Ignore(syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT)
		_ = out.Write(frame.Clipboard, []byte(strconv.Itoa(os.Getpid())))
		picture := frame.EncodeFrame(true, time.Second, make([]byte, 1<<20))
		for {
			_ = out.Write(frame.Frame, picture)
			time.Sleep(time.Millisecond)
		}
	case agentLeaves, agentDetaches:
		left := exec.Command("sleep", "60")
		left.ExtraFiles = []*os.File{fd3}
		left.SysProcAttr = &syscall.SysProcAttr{Setsid: role == agentDetaches}
		if left.Start() != nil {
			return 1
		}
		_ = out.Write(frame.Clipboard, []byte(strconv.Itoa(left.Process.Pid)))
	case agentReleases:
		terminated := make(chan os.Signal, 1)
		signal.Notify(terminated, syscall.SIGTERM)
		told := make(chan struct{})
		go func() {
			_, _ = io.Copy(io.Discard, conn)
			close(told)
		}()
		_ = out.Write(frame.Clipboard, []byte(strconv.Itoa(os.Getpid())))
		select {
		case <-terminated:
		case <-told:
		}
		time.Sleep(300 * time.Millisecond)
		if os.WriteFile(arg, []byte("released"), 0o600) != nil {
			return 1
		}
		return 0
	}
	_, _ = io.Copy(io.Discard, conn)
	return 0
}

func reportOfAgent(setup frame.SetupMessage) agentReport {
	split := func(path string) []string {
		data, _ := os.ReadFile(path)
		return strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00")
	}
	r := agentReport{
		PID: os.Getpid(), PPID: os.Getppid(),
		Args: split("/proc/self/cmdline"), Env: split("/proc/self/environ"),
		Status: map[string]string{}, Setup: setup,
	}
	r.Session, _ = unix.Getsid(0)
	r.Dir, _ = os.Getwd()
	r.Stdin, _ = os.Readlink("/proc/self/fd/0")
	r.Stdout, _ = os.Readlink("/proc/self/fd/1")
	status, _ := os.ReadFile("/proc/self/status")
	for line := range strings.Lines(string(status)) {
		if name, value, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
			r.Status[name] = strings.TrimSpace(value)
		}
	}
	return r
}

// desktopClaims are the claims of a token for one desktop session, valid like
// those of validSSHClaims.
func desktopClaims(sessionID string) map[string]any {
	claims := validSSHClaims(sessionID, "", time.Now())
	claims["kind"] = "desktop"
	claims["target"] = map[string]any{"kind": "desktop", "mode": "current_screen"}
	return claims
}

func desktopToken(t testing.TB, priv ed25519.PrivateKey, claims map[string]any) string {
	t.Helper()
	return mintSessionToken(t, priv, sessionTokenHeaderFields(), claims)
}

// useSeat has the helper find st on the seat until the test ends.
func useSeat(t *testing.T, st seat.State) {
	t.Helper()
	prev := watchSeat
	watchSeat = func(context.Context, *slog.Logger) (desktopSeat, error) { return newFakeSeat(st), nil }
	t.Cleanup(func() { watchSeat = prev })
}

// desktopSocket serves RunSessionHelper with cfg on a socket, and returns a
// client for it and the helper's log.
func desktopSocket(t *testing.T, pub ed25519.PublicKey, cfg HelperDesktopConfig) (*SessionHelperClient, *syncBuffer) {
	t.Helper()
	logs := &syncBuffer{}
	path := serveHelperSocket(t, nil, func(c *net.UnixConn) {
		_ = RunSessionHelper(c, []ed25519.PublicKey{pub}, cfg, slog.New(slog.NewTextHandler(logs, nil)))
	})
	return NewSessionHelperClient(path, nil, staticKeys{pub}, discardLogger()), logs
}

// clipboardOf returns the next text src yields.
func clipboardOf(t *testing.T, src desktop.Source) string {
	t.Helper()
	select {
	case e := <-src.Events():
		if c, ok := e.(desktop.ClipboardEvent); ok {
			return c.Text
		}
		t.Fatalf("event = %#v, want a text", e)
	case <-time.After(10 * time.Second):
		t.Fatal("the agent sent nothing")
	}
	return ""
}

// The helper checks the token again, against keys plexd cannot write. Each fault
// is refused before anything asks for the screen, and no refusal says more of
// the token than what is wrong with it.
func TestDesktopHelper_RefusesTokens(t *testing.T) {
	pub, priv := newSigningKey(t)
	_, foreign := newSigningKey(t)
	prev := watchSeat
	watchSeat = func(context.Context, *slog.Logger) (desktopSeat, error) {
		t.Error("the helper looked for the screen")
		return nil, errors.New("not now")
	}
	t.Cleanup(func() { watchSeat = prev })
	client, logs := desktopSocket(t, pub, testAgentConfig(agentReports))

	with := func(name string, value any) map[string]any {
		claims := desktopClaims("sess-1")
		claims[name] = value
		return claims
	}
	valid := desktopToken(t, priv, desktopClaims("sess-1"))
	for _, tt := range []struct {
		name, token, detail string
	}{
		{"empty", "", "the session helper refused the token: malformed"},
		{"not a token", "a.b.c", "the session helper refused the token: malformed"},
		{"ssh token", sessionToken(t, priv, "sess-1", helperUser, nil), "the session helper refused the token: issued for another kind of session"},
		{"another session's", desktopToken(t, priv, desktopClaims("sess-2")), "the session helper refused the token: issued for another session"},
		{"expired", desktopToken(t, priv, with("exp", time.Now().Add(-time.Second).Unix())), "the session helper refused the token: expired"},
		{"not yet valid", desktopToken(t, priv, with("nbf", time.Now().Add(time.Minute).Unix())), "the session helper refused the token: not yet valid"},
		{"another key's", desktopToken(t, foreign, desktopClaims("sess-1")), "the session helper does not trust the key that signed the token"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "sess-1", Token: tt.token}, nil)
			wantDecline(t, err, api.DesktopDeclineTokenRefused, tt.detail)
			if tt.token != "" && strings.Contains(logs.String(), tt.token) {
				t.Errorf("the log holds the token:\n%s", logs)
			}
		})
	}

	// The mode picks the check, so neither kind of token opens what the other
	// one is for.
	t.Run("desktop token for a command", func(t *testing.T) {
		line, _ := json.Marshal(LaunchRequest{Version: 1, SessionID: "sess-1", Token: valid, Mode: LaunchModeExec, Command: "id"})
		resp := sendRawLineTo(t, []ed25519.PublicKey{pub}, testAgentConfig(agentReports), append(line, '\n'), 3)
		if want := "token refused: " + ErrSessionTokenKind.Error(); resp.Error != want {
			t.Errorf("answer = %+v, want %q", resp, want)
		}
	})
	t.Run("valid token of a request that names a user", func(t *testing.T) {
		line, _ := json.Marshal(LaunchRequest{Version: 1, SessionID: "sess-1", User: "root", Token: valid, Mode: LaunchModeDesktop})
		resp := sendRawLineTo(t, []ed25519.PublicKey{pub}, testAgentConfig(agentReports), append(line, '\n'), 0)
		if want := "desktop request names a user, a command or a terminal"; resp.Error != want {
			t.Errorf("answer = %+v, want %q", resp, want)
		}
	})
	t.Run("token of a mode the Node does not know", func(t *testing.T) {
		token := desktopToken(t, priv, with("target", map[string]any{"kind": "desktop", "mode": "other"}))
		_, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "sess-1", Token: token}, nil)
		wantDecline(t, err, api.DesktopDeclineNewDesktopUnavailable, `this Node does not serve the mode "other"`)
	})
	// A helper that was given no command for the unit of a new desktop, as a
	// child of plexd is not, declines one before it looks for a user, a
	// directory or systemd.
	t.Run("new desktop without a unit command", func(t *testing.T) {
		token := desktopToken(t, priv, with("target", map[string]any{"kind": "desktop", "mode": "new_desktop", "user": "alice"}))
		_, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "sess-1", Token: token}, nil)
		wantDecline(t, err, api.DesktopDeclineNewDesktopUnavailable, desktopHelperMissing)
	})
}

// The operator's opt-out holds in the helper too, where a compromised plexd has
// no say: a valid token opens no screen, and neither does an invalid one get
// looked at.
func TestDesktopHelper_RefusesOptedOut(t *testing.T) {
	pub, priv := newSigningKey(t)
	prev := watchSeat
	watchSeat = func(context.Context, *slog.Logger) (desktopSeat, error) {
		t.Error("the helper looked for the screen")
		return nil, errors.New("not now")
	}
	t.Cleanup(func() { watchSeat = prev })
	cfg := testAgentConfig(agentReports)
	cfg.Allowed = false
	client, _ := desktopSocket(t, pub, cfg)
	for _, token := range []string{desktopToken(t, priv, desktopClaims("sess-1")), "garbage"} {
		_, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "sess-1", Token: token}, nil)
		wantDecline(t, err, api.DesktopDeclineTurnedOff, "desktop sessions are disabled on this node")
	}
}

// The need for an approval comes from the signed token.
func TestDesktopHelper_ApprovalFromToken(t *testing.T) {
	pub, priv := newSigningKey(t)
	useSeat(t, greeterState)
	client, _ := desktopSocket(t, pub, testAgentConfig(agentReports))
	claims := desktopClaims("sess-1")
	claims["target"] = map[string]any{"kind": "desktop", "mode": "current_screen", "approval_required": true}
	_, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "sess-1", Token: desktopToken(t, priv, claims)}, nil)
	wantDecline(t, err, api.DesktopDeclineApprovalTimedOut, "nobody is signed in to approve the session")
}

// Messages that arrive in one segment with the request line are not lost.
func TestDesktopHelper_MessagesBehindTheRequest(t *testing.T) {
	pub, priv := newSigningKey(t)
	useSeat(t, ownScreen())
	cfg := testAgentConfig(agentReports)
	path := serveHelperSocket(t, nil, func(c *net.UnixConn) {
		_ = RunSessionHelper(c, []ed25519.PublicKey{pub}, cfg, discardLogger())
	})
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	line, _ := json.Marshal(LaunchRequest{Version: 1, SessionID: "sess-1", Token: desktopToken(t, priv, desktopClaims("sess-1")), Mode: LaunchModeDesktop})
	if _, err := conn.Write(append(line, '\n', byte(frame.Start), 0, 0, 0, 0)); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	for _, want := range []frame.Type{frame.Opened, frame.Clipboard} {
		if got, payload, err := frame.Read(conn); err != nil || got != want {
			t.Fatalf("read %q %s, %v; want %q", byte(got), payload, err, byte(want))
		}
	}
}

// TestDesktopAgentCommand pins who the agent runs as and what it can tell about
// the session: exactly its command line, four variables, the user of the screen
// and no group beside the user's own.
func TestDesktopAgentCommand(t *testing.T) {
	const root, plain = 0, 1000
	alice := agentLaunch{uid: 1000, gid: 1001, runtimeDir: "/run/user/1000"}
	card := agentLaunch{uid: 65534, gid: 65534, card: true}
	cardEnv := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"GOMAXPROCS=2",
	}
	aliceEnv := append(cardEnv[:2:2], "XDG_RUNTIME_DIR=/run/user/1000", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus")

	for _, tt := range []struct {
		name       string
		launch     agentLaunch
		euid       int
		env        []string
		credential *syscall.Credential
	}{
		{"root for a user", alice, root, aliceEnv, &syscall.Credential{Uid: 1000, Gid: 1001, Groups: []uint32{}}},
		{"root for root's own screen", agentLaunch{}, root, cardEnv, &syscall.Credential{Groups: []uint32{}}},
		{"root for a card", card, root, cardEnv, &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}},
		{"a user for itself", alice, plain, aliceEnv, nil},
		{"a user for another", agentLaunch{uid: 1002, gid: 1002}, plain, cardEnv, &syscall.Credential{Uid: 1002, Gid: 1002, Groups: []uint32{}}},
		{"a user for a card", card, plain, cardEnv, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cmd := agentCommand(exec.Command("/proc/self/exe", "desktop-agent"), tt.launch, tt.euid)
			want := &syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGKILL, Credential: tt.credential}
			if !reflect.DeepEqual(cmd.SysProcAttr, want) {
				t.Errorf("SysProcAttr = %+v with %+v, want %+v with %+v", cmd.SysProcAttr, cmd.SysProcAttr.Credential, want, want.Credential)
			}
			if !reflect.DeepEqual(cmd.Env, tt.env) {
				t.Errorf("Env = %q, want %q", cmd.Env, tt.env)
			}
			if cmd.Path != "/proc/self/exe" || cmd.Dir != "/" || cmd.Stdin != nil || cmd.Stdout != nil || cmd.Stderr != os.Stderr {
				t.Errorf("command = %+v", cmd)
			}
		})
	}

	// The same of a real process, as it sees itself.
	t.Run("as the process sees itself", func(t *testing.T) {
		got := reportedAgent(t, ownScreen())
		if want := []string{"/proc/self/exe", "desktop-agent", agentReports}; !reflect.DeepEqual(got.Args, want) {
			t.Errorf("args = %q, want %q", got.Args, want)
		}
		if !reflect.DeepEqual(got.Env, aliceEnv) {
			t.Errorf("environment = %q, want %q", got.Env, aliceEnv)
		}
		if got.Dir != "/" || got.Stdin != os.DevNull || got.Stdout != os.DevNull || got.Session != got.PID || got.PPID != os.Getpid() {
			t.Errorf("agent = %+v, want a session leader of this process in / on /dev/null", got)
		}
		want := frame.SetupMessage{Display: frame.DisplayX11, XDisplay: 7, XCookie: testCookie, Desktop: "XFCE"}
		if !reflect.DeepEqual(got.Setup, want) {
			t.Errorf("setup = %+v, want %+v", got.Setup, want)
		}
	})
}

// reportedAgent opens st with a real agent and returns what the agent reports of
// itself. The agent is gone when it returns.
func reportedAgent(t *testing.T, st seat.State) agentReport {
	t.Helper()
	pub, priv := newSigningKey(t)
	useSeat(t, st)
	client, logs := desktopSocket(t, pub, testAgentConfig(agentReports))
	src, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "sess-1", Token: desktopToken(t, priv, desktopClaims("sess-1"))}, nil)
	if err != nil {
		t.Fatalf("OpenDesktop() error: %v\n%s", err, logs)
	}
	src.Start()
	var r agentReport
	if err := json.Unmarshal([]byte(clipboardOf(t, src)), &r); err != nil {
		t.Fatal(err)
	}
	src.Close()
	if err := syscall.Kill(r.PID, 0); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("the agent was still there after the stream was closed (kill -0: %v)", err)
	}
	if want := fmt.Sprintf("session_id=sess-1 uid=%d pid=%d", st.UID, r.PID); !strings.Contains(logs.String(), want) {
		t.Errorf("the log does not name the agent with %q:\n%s", want, logs)
	}
	return r
}

// TestDesktopAgentCommand_Real starts agents as other users, which takes root. It
// runs in a container of its own, never on a node.
func TestDesktopAgentCommand_Real(t *testing.T) {
	if os.Getenv("PLEXD_TEST_REAL_DESKTOP") != "1" {
		t.Skip("set PLEXD_TEST_REAL_DESKTOP=1 to start screen agents as other users, as root in a container")
	}
	if os.Geteuid() != 0 {
		t.Fatal("PLEXD_TEST_REAL_DESKTOP=1 needs root")
	}
	before, err := syscall.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setgroups([]int{0, 27, 44}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Setgroups(before) })

	for _, id := range []struct{ uid, gid uint32 }{{1000, 1001}, {0, 0}, {nobodyID, nobodyID}} {
		t.Run(strconv.Itoa(int(id.uid)), func(t *testing.T) {
			st := aliceState
			st.UID, st.GID = id.uid, id.gid
			got := reportedAgent(t, st).Status
			four := func(v uint32) string { return fmt.Sprintf("%d\t%d\t%d\t%d", v, v, v, v) }
			if got["Uid"] != four(id.uid) || got["Gid"] != four(id.gid) || got["Groups"] != "" {
				t.Errorf("Uid %q, Gid %q, Groups %q; want %d, %d and none", got["Uid"], got["Gid"], got["Groups"], id.uid, id.gid)
			}
			if id.uid != 0 && strings.Trim(got["CapEff"]+got["CapPrm"], "0") != "" {
				t.Errorf("CapEff %s, CapPrm %s; want none", got["CapEff"], got["CapPrm"])
			}
		})
	}
}

// TestDesktopHelper_AgentDiesForReal is TestDesktopHelper_AgentDies with a
// process and a socket: what a killed agent left behind in the socket does not
// reach plexd.
func TestDesktopHelper_AgentDiesForReal(t *testing.T) {
	pub, priv := newSigningKey(t)
	useSeat(t, ownScreen())
	client, logs := desktopSocket(t, pub, testAgentConfig(agentDies))
	src, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "sess-1", Token: desktopToken(t, priv, desktopClaims("sess-1"))}, nil)
	if err != nil {
		t.Fatalf("OpenDesktop() error: %v", err)
	}
	src.Start()
	_ = clipboardOf(t, src)
	var got []desktop.Event
	for e := range src.Events() {
		got = append(got, e)
	}
	want := []desktop.Event{
		desktop.FrameEvent{KeyFrame: true, CaptureTime: time.Second, Data: []byte("whole")},
		desktop.EndedEvent{Detail: "the screen agent ended unexpectedly"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("events = %+v, want %+v", got, want)
	}
	// The helper is done once it closed the connection, which Close waits for.
	src.Close()
	if !strings.Contains(logs.String(), `status="signal: killed"`) {
		t.Errorf("the log does not say how the agent ended:\n%s", logs)
	}
}

// TestDesktopHelper_KillsAgent pins that nothing is left of a stream whose agent
// cannot be told to stop, within the two seconds desktop.OpenFramed allows, and
// although plexd takes none of its frames.
func TestDesktopHelper_KillsAgent(t *testing.T) {
	pub, priv := newSigningKey(t)
	useSeat(t, ownScreen())
	client, _ := desktopSocket(t, pub, testAgentConfig(agentHangs))
	src, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "sess-1", Token: desktopToken(t, priv, desktopClaims("sess-1"))}, nil)
	if err != nil {
		t.Fatalf("OpenDesktop() error: %v", err)
	}
	src.Start()
	pid, err := strconv.Atoi(clipboardOf(t, src))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	time.Sleep(200 * time.Millisecond) // the sockets fill up with frames

	start := time.Now()
	src.Close()
	// The agent's own steps on its way out are counted against 1.5 s.
	if took := time.Since(start); took < 1500*time.Millisecond || took >= 2*time.Second {
		t.Errorf("Close took %v, want from 1.5 s to less than 2 s", took)
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("the agent was still there when Close returned (kill -0: %v)", err)
	}
}

// TestDesktopHelper_AgentLeavesProcesses pins that what an agent leaves behind
// neither outlives the stream in the agent's group nor keeps the helper from
// its end, although it holds the agent's connection.
func TestDesktopHelper_AgentLeavesProcesses(t *testing.T) {
	for _, role := range []string{agentLeaves, agentDetaches} {
		t.Run(role, func(t *testing.T) {
			pub, priv := newSigningKey(t)
			useSeat(t, ownScreen())
			returned := make(chan struct{})
			path := serveHelperSocket(t, nil, func(c *net.UnixConn) {
				defer close(returned)
				_ = RunSessionHelper(c, []ed25519.PublicKey{pub}, testAgentConfig(role), discardLogger())
			})
			client := NewSessionHelperClient(path, nil, staticKeys{pub}, discardLogger())
			src, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "sess-1", Token: desktopToken(t, priv, desktopClaims("sess-1"))}, nil)
			if err != nil {
				t.Fatalf("OpenDesktop() error: %v", err)
			}
			src.Start()
			left, err := strconv.Atoi(clipboardOf(t, src))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = syscall.Kill(left, syscall.SIGKILL) })

			start := time.Now()
			src.Close()
			select {
			case <-returned:
			case <-time.After(2*time.Second - time.Since(start)):
				t.Fatal("the helper still ran 2 s after plexd hung up")
			}
			// A process in a session of its own is out of the helper's reach;
			// systemd ends it with the helper's unit.
			if role == agentLeaves {
				waitGone(t, left, time.Second)
			}
		})
	}
}

// TestDesktopHelper_StopsOnASignalForReal pins that a helper that is told to stop
// by a signal gives its agent the time to let go, as a stop of its unit does
// when it signals both at once.
func TestDesktopHelper_StopsOnASignalForReal(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			released := filepath.Join(t.TempDir(), "released")
			client, token, started := newDesktopChild(t, agentReleases+":"+released)
			src, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "sess-1", Token: token}, nil)
			if err != nil {
				t.Fatalf("OpenDesktop() error: %v", err)
			}
			child := <-started
			src.Start()
			pid, err := strconv.Atoi(clipboardOf(t, src))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })

			if err := child.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			if sig == syscall.SIGTERM {
				_ = syscall.Kill(pid, sig)
			}
			for range src.Events() {
			}
			src.Close()
			if child.ProcessState == nil || !child.ProcessState.Success() {
				t.Errorf("the child helper ended with %v, want it gone and content", child.ProcessState)
			}
			if data, err := os.ReadFile(released); string(data) != "released" {
				t.Errorf("the agent did not let go (%q, %v)", data, err)
			}
			waitGone(t, pid, time.Second)
		})
	}
}

// The helper ends a stream at the expiry of the token that opened it.
func TestDesktopHelper_EndsAtTheTokensExpiryForReal(t *testing.T) {
	pub, priv := newSigningKey(t)
	useSeat(t, ownScreen())
	client, _ := desktopSocket(t, pub, testAgentConfig(agentReports))
	claims := desktopClaims("sess-1")
	expiry := time.Unix(time.Now().Add(2*time.Second).Unix(), 0)
	claims["exp"] = expiry.Unix()
	src, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "sess-1", Token: desktopToken(t, priv, claims)}, nil)
	if err != nil {
		t.Fatalf("OpenDesktop() error: %v", err)
	}
	defer src.Close()
	src.Start()
	_ = clipboardOf(t, src)
	select {
	case e := <-src.Events():
		if want := (desktop.EndedEvent{Detail: "the session token expired"}); e != want {
			t.Errorf("event = %#v, want %#v", e, want)
		}
	case <-time.After(time.Until(expiry) + 5*time.Second):
		t.Fatal("the stream outlived its token")
	}
	if time.Now().Before(expiry) {
		t.Errorf("the stream ended %v before the token expired", time.Until(expiry))
	}
}

// newDesktopChild returns a client without a socket, whose child helper serves
// the screen with an agent of the given role. started yields the child.
func newDesktopChild(t *testing.T, role string) (client *SessionHelperClient, token string, started <-chan *exec.Cmd) {
	t.Helper()
	answerCanSwitchUsers(t, true)
	pub, priv := newSigningKey(t)
	children := make(chan *exec.Cmd, 1)
	client = NewSessionHelperClient(filepath.Join(t.TempDir(), "absent.sock"), func(keys []ed25519.PublicKey) *exec.Cmd {
		cmd := testHelperChild("")(keys)
		cmd.Env = append(cmd.Env, "PLEXD_TEST_SESSION_HELPER_DESKTOP_CHILD="+role, "PLEXD_TEST_SESSION_HELPER_CHILD=")
		children <- cmd
		return cmd
	}, staticKeys{pub}, discardLogger())
	return client, desktopToken(t, priv, desktopClaims("sess-1")), children
}

// A plexd that can switch users opens the screen through a child helper where
// there is no socket. Close returns once the child and its agent are gone.
func TestOpenDesktop_ChildHelper(t *testing.T) {
	client, token, started := newDesktopChild(t, agentReports)
	src, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "sess-1", Token: token}, nil)
	if err != nil {
		t.Fatalf("OpenDesktop() error: %v", err)
	}
	child := <-started
	src.Start()
	var agent agentReport
	if err := json.Unmarshal([]byte(clipboardOf(t, src)), &agent); err != nil {
		t.Fatal(err)
	}
	if agent.PPID != child.Process.Pid {
		t.Errorf("the agent's parent is %d, want the child helper %d", agent.PPID, child.Process.Pid)
	}
	src.Close()
	if child.ProcessState == nil || !child.ProcessState.Success() {
		t.Errorf("the child helper ended with %v, want it gone and content", child.ProcessState)
	}
	for _, pid := range []int{child.Process.Pid, agent.PID} {
		if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
			t.Errorf("process %d was still there when Close returned (kill -0: %v)", pid, err)
		}
	}

	t.Run("that refuses", func(t *testing.T) {
		client, _, started := newDesktopChild(t, agentReports)
		_, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "sess-1", Token: token}, nil)
		wantDecline(t, err, api.DesktopDeclineTokenRefused, "the session helper does not trust the key that signed the token")
		if child := <-started; child.ProcessState == nil {
			t.Error("the child helper was left behind")
		}
	})
}

// A helper that is killed takes its agent along, even one that does not care that
// its connection ended.
func TestDesktopHelper_AgentDiesWithTheHelper(t *testing.T) {
	client, token, started := newDesktopChild(t, agentHangs)
	src, err := client.OpenDesktop(t.Context(), desktop.OpenRequest{SessionID: "sess-1", Token: token}, nil)
	if err != nil {
		t.Fatalf("OpenDesktop() error: %v", err)
	}
	child := <-started
	src.Start()
	pid, err := strconv.Atoi(clipboardOf(t, src))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	waitGone(t, pid, 3*time.Second)
	src.Close()
}
