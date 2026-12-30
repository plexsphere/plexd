//go:build linux || darwin

package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The test binary doubles as the child session helper: with
// PLEXD_TEST_SESSION_HELPER_CHILD=1 it serves fd 3 the way
// `plexd session-helper --child` does, trusting the key in
// PLEXD_TEST_SESSION_HELPER_KEY and resolving users from the passwd file in
// PLEXD_TEST_SESSION_HELPER_PASSWD.
func init() {
	if os.Getenv("PLEXD_TEST_SESSION_HELPER_CHILD") != "1" {
		return
	}
	os.Exit(runTestSessionHelperChild(HelperDesktopConfig{}))
}

func runTestSessionHelperChild(cfg HelperDesktopConfig) int {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	key, err := ParseSessionSigningPublicKey(os.Getenv("PLEXD_TEST_SESSION_HELPER_KEY"))
	if err != nil {
		logger.Error("child helper key", "error", err)
		return 1
	}
	if p := os.Getenv("PLEXD_TEST_SESSION_HELPER_PASSWD"); p != "" {
		loginUserLookup = passwdFixtureLookup(p)
	}
	fc, err := net.FileConn(os.NewFile(3, "plexd-session-helper"))
	if err != nil {
		logger.Error("child helper fd 3", "error", err)
		return 1
	}
	if err := RunSessionHelper(fc.(*net.UnixConn), []ed25519.PublicKey{key}, cfg, logger); err != nil {
		logger.Error("child helper", "error", err)
		return 1
	}
	return 0
}

// helperUser is the login name the passwd fixture maps to the current uid, so
// the helper starts processes as the user running the tests without having to
// switch.
const helperUser = "plexd-helper-test"

// passwdFixtureLookup resolves login users from the passwd file at path, on
// every platform, in place of the platform's own lookup.
func passwdFixtureLookup(path string) func(string) (loginUser, error) {
	return func(name string) (loginUser, error) { return lookupPasswdUser(path, name) }
}

// useLoginUserLookup points the user lookup of the helper and of the ssh login
// at the passwd file at path until the test ends.
func useLoginUserLookup(t *testing.T, path string) {
	t.Helper()
	prev := loginUserLookup
	loginUserLookup = passwdFixtureLookup(path)
	t.Cleanup(func() { loginUserLookup = prev })
}

// usePasswdFixture points the helper's user lookup at a file holding one entry
// for helperUser with the current uid and gid, a fresh home and shell. It
// returns the fixture's path.
func usePasswdFixture(t *testing.T, shell string) string {
	t.Helper()
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "passwd")
	entry := fmt.Sprintf("root:x:0:0:root:/root:/bin/sh\n%s:x:%d:%d:test:%s:%s\n", helperUser, os.Getuid(), os.Getgid(), home, shell)
	if err := os.WriteFile(path, []byte(entry), 0o644); err != nil {
		t.Fatal(err)
	}
	useLoginUserLookup(t, path)
	return path
}

// shortTempDir returns a directory whose socket paths stay under the 108-byte
// limit of sun_path, which t.TempDir can exceed.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "plexd-sh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// serveHelperSocket listens on a fresh socket and serves every connection with
// RunSessionHelper, or with serve when it is set. It returns the socket path.
func serveHelperSocket(t *testing.T, keys []ed25519.PublicKey, serve func(*net.UnixConn)) string {
	t.Helper()
	path := filepath.Join(shortTempDir(t), "helper.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if serve == nil {
		serve = func(c *net.UnixConn) { _ = RunSessionHelper(c, keys, HelperDesktopConfig{}, discardLogger()) }
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				serve(c)
			}()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		wg.Wait()
	})
	return path
}

// testHelperChild starts the test binary as the child helper, handing it the
// first trusted key and passwd.
func testHelperChild(passwd string) func([]ed25519.PublicKey) *exec.Cmd {
	return func(keys []ed25519.PublicKey) *exec.Cmd {
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(),
			"PLEXD_TEST_SESSION_HELPER_CHILD=1",
			"PLEXD_TEST_SESSION_HELPER_KEY="+base64.StdEncoding.EncodeToString(keys[0]),
			"PLEXD_TEST_SESSION_HELPER_PASSWD="+passwd,
		)
		return cmd
	}
}

// helperFixture is a signing key, a passwd fixture and a client for them.
type helperFixture struct {
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	passwd string
	client *SessionHelperClient
}

// newSocketHelper serves RunSessionHelper on a socket and returns a client
// dialing it.
func newSocketHelper(t *testing.T, shell string) *helperFixture {
	t.Helper()
	pub, priv := newSigningKey(t)
	passwd := usePasswdFixture(t, shell)
	path := serveHelperSocket(t, []ed25519.PublicKey{pub}, nil)
	return &helperFixture{
		pub: pub, priv: priv, passwd: passwd,
		client: NewSessionHelperClient(path, nil, staticKeys{pub}, discardLogger()),
	}
}

func (f *helperFixture) request(t *testing.T, mode, command string, allowed []string) LaunchRequest {
	t.Helper()
	return LaunchRequest{
		Version:   1,
		SessionID: "sess-helper",
		User:      helperUser,
		Token:     sessionToken(t, f.priv, "sess-helper", helperUser, allowed),
		Mode:      mode,
		Command:   command,
	}
}

// execResult is what one process without a pty produced.
type execResult struct {
	status         int
	err            error
	stdout, stderr string
}

// launchPiped runs req through client with three pipes and an empty stdin,
// and collects the output.
func launchPiped(ctx context.Context, t *testing.T, client *SessionHelperClient, req LaunchRequest, onStdout func(line string)) execResult {
	t.Helper()
	stdinR, stdinW, _ := os.Pipe()
	stdoutR, stdoutW, _ := os.Pipe()
	stderrR, stderrW, _ := os.Pipe()
	stdinW.Close()
	defer stdoutR.Close()
	defer stderrR.Close()

	var wg sync.WaitGroup
	var stdout, stderr strings.Builder
	wg.Add(2)
	go func() {
		defer wg.Done()
		r := bufio.NewReader(stdoutR)
		for {
			line, err := r.ReadString('\n')
			stdout.WriteString(line)
			if line != "" && onStdout != nil {
				onStdout(line)
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&stderr, stderrR)
	}()

	status, err := client.Launch(ctx, req, []*os.File{stdinR, stdoutW, stderrW})
	wg.Wait()
	return execResult{status: status, err: err, stdout: stdout.String(), stderr: stderr.String()}
}

func TestSessionHelper_ExecExitStatuses(t *testing.T) {
	f := newSocketHelper(t, "/bin/sh")

	for _, tc := range []struct {
		command    string
		wantStatus int
		wantOut    string
	}{
		{"echo hi", 0, "hi\n"},
		{"exit 3", 3, ""},
		{"kill -9 $$", 137, ""},
	} {
		t.Run(tc.command, func(t *testing.T) {
			res := launchPiped(context.Background(), t, f.client, f.request(t, LaunchModeExec, tc.command, nil), nil)
			if res.err != nil {
				t.Fatalf("Launch() error: %v (stderr %q)", res.err, res.stderr)
			}
			if res.status != tc.wantStatus {
				t.Errorf("status = %d, want %d", res.status, tc.wantStatus)
			}
			if res.stdout != tc.wantOut {
				t.Errorf("stdout = %q, want %q", res.stdout, tc.wantOut)
			}
		})
	}
}

func TestSessionHelper_PTYShell(t *testing.T) {
	f := newSocketHelper(t, "/bin/sh")
	master, slave, err := openPTY()
	if err != nil {
		t.Skipf("no pty on this host: %v", err)
	}
	defer master.Close()

	output := make(chan string, 1)
	go func() {
		var out strings.Builder
		_, _ = io.Copy(&out, master)
		output <- out.String()
	}()
	if _, err := master.Write([]byte("tty; echo $((6*7)); exit 5\n")); err != nil {
		t.Fatalf("write the master: %v", err)
	}

	req := f.request(t, LaunchModeShell, "", nil)
	req.PTY, req.Term = true, "xterm-256color"
	status, err := f.client.Launch(context.Background(), req, []*os.File{slave})
	if err != nil {
		t.Fatalf("Launch() error: %v", err)
	}
	if status != 5 {
		t.Errorf("status = %d, want 5", status)
	}
	select {
	case out := <-output:
		if !strings.Contains(out, ptySlavePrefix) || !strings.Contains(out, "42") {
			t.Errorf("pty output = %q, want the tty name and 42", out)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the pty never reached EOF")
	}
}

// newSocketHelperAs is newSocketHelper with helperUser mapped to uid. For any
// uid but the current one the helper has to switch users, which needs root.
func newSocketHelperAs(t *testing.T, uid int) *helperFixture {
	t.Helper()
	passwd := filepath.Join(t.TempDir(), "passwd")
	entry := fmt.Sprintf("%s:x:%d:%d:test:/:/bin/sh\n", helperUser, uid, uid)
	if err := os.WriteFile(passwd, []byte(entry), 0o644); err != nil {
		t.Fatal(err)
	}
	useLoginUserLookup(t, passwd)

	pub, priv := newSigningKey(t)
	return &helperFixture{
		pub: pub, priv: priv, passwd: passwd,
		client: NewSessionHelperClient(serveHelperSocket(t, []ed25519.PublicKey{pub}, nil), nil, staticKeys{pub}, discardLogger()),
	}
}

// The helper hands the pty to the login user, as sshd does, so programs that
// open the terminal by name can. Switching to another user needs root.
func TestSessionHelper_PTYBelongsToLoginUser(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("switching to another user needs root")
	}
	const uid = 65534
	f := newSocketHelperAs(t, uid)
	master, slave, err := openPTY()
	if err != nil {
		t.Skipf("no pty on this host: %v", err)
	}
	defer master.Close()

	output := make(chan string, 1)
	go func() {
		var out strings.Builder
		_, _ = io.Copy(&out, master)
		output <- out.String()
	}()
	if _, err := master.Write([]byte(ttyOwnerCommand + " \"$(tty)\"; exit\n")); err != nil {
		t.Fatalf("write the master: %v", err)
	}

	req := f.request(t, LaunchModeShell, "", nil)
	req.PTY, req.Term = true, "xterm"
	if status, err := f.client.Launch(context.Background(), req, []*os.File{slave}); err != nil || status != 0 {
		t.Fatalf("Launch() = %d, %v; want 0", status, err)
	}
	select {
	case out := <-output:
		if !strings.Contains(out, strconv.Itoa(uid)) {
			t.Errorf("pty output = %q, want the pty owned by uid %d", out, uid)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the pty never reached EOF")
	}
}

// A pty request carries a pty slave. The helper hands the pty to the login
// user, so it refuses any other descriptor before it starts anything.
func TestSessionHelper_RefusesPTYRequestWithoutAPTY(t *testing.T) {
	f := newSocketHelper(t, "/bin/sh")

	for _, tc := range []struct{ name, path string }{
		{"regular file", filepath.Join(t.TempDir(), "run.sh")},
		{"character device outside devpts", os.DevNull},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file, err := os.OpenFile(tc.path, os.O_RDWR|os.O_CREATE, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			req := f.request(t, LaunchModeShell, "", nil)
			req.PTY, req.Term = true, "xterm"
			_, err = f.client.Launch(context.Background(), req, []*os.File{file})
			if !errors.Is(err, ErrSessionHelperRefused) || !strings.HasSuffix(err.Error(), "the pty descriptor is not a pseudo-terminal slave") {
				t.Errorf("Launch() error = %v, want the descriptor refused", err)
			}
		})
	}
}

// A refused pty request leaves the owner of its descriptor alone: a file that
// is no pty, and a pty another session holds, such as a root login's terminal
// that plexd opened. Switching to another user needs root.
func TestSessionHelper_RefusedPTYKeepsItsOwner(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("switching to another user needs root")
	}
	f := newSocketHelperAs(t, 65534)
	launch := func(t *testing.T, file *os.File) {
		t.Helper()
		owner := func() uint32 {
			info, err := os.Stat(file.Name())
			if err != nil {
				t.Fatal(err)
			}
			return info.Sys().(*syscall.Stat_t).Uid
		}
		before := owner()
		req := f.request(t, LaunchModeShell, "", nil)
		req.PTY, req.Term = true, "xterm"
		if _, err := f.client.Launch(context.Background(), req, []*os.File{file}); !errors.Is(err, ErrSessionHelperRefused) {
			t.Errorf("Launch() error = %v, want a refusal", err)
		}
		if after := owner(); after != before {
			t.Errorf("%s changed owner from uid %d to %d", file.Name(), before, after)
		}
	}

	t.Run("a file that is no pty", func(t *testing.T) {
		file, err := os.Create(filepath.Join(t.TempDir(), "run.sh"))
		if err != nil {
			t.Fatal(err)
		}
		launch(t, file)
	})

	t.Run("a pty another session holds", func(t *testing.T) {
		master, slave, err := openPTY()
		if err != nil {
			t.Skipf("no pty on this host: %v", err)
		}
		defer master.Close()
		holder := exec.Command("sleep", "30")
		holder.Stdin = slave
		holder.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		if err := holder.Start(); err != nil {
			t.Fatalf("start the session that holds the pty: %v", err)
		}
		t.Cleanup(func() {
			_ = holder.Process.Kill()
			_ = holder.Wait()
		})
		launch(t, slave)
	})
}

func TestSessionHelper_ScrubbedEnvironment(t *testing.T) {
	f := newSocketHelper(t, "/bin/sh")

	// env shows the five with their values; anything else is a variable the
	// shell maintains itself.
	res := launchPiped(context.Background(), t, f.client, f.request(t, LaunchModeExec, "env", nil), nil)
	if res.err != nil || res.status != 0 {
		t.Fatalf("Launch() = %d, %v (stderr %q)", res.status, res.err, res.stderr)
	}
	want := map[string]string{
		"USER":    helperUser,
		"LOGNAME": helperUser,
		"SHELL":   "/bin/sh",
		"PATH":    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(res.stdout), "\n") {
		name, value, _ := strings.Cut(line, "=")
		switch name {
		case "PWD", "OLDPWD", "SHLVL", "_":
			continue
		case "HOME":
			if !strings.HasSuffix(value, "/home") {
				t.Errorf("HOME = %q, want the fixture's home", value)
			}
		default:
			if w, ok := want[name]; !ok || w != value {
				t.Errorf("env carries %s=%q, want only HOME, USER, LOGNAME, SHELL and PATH", name, value)
			}
		}
		seen[name] = true
	}
	for _, name := range []string{"HOME", "USER", "LOGNAME", "SHELL", "PATH"} {
		if !seen[name] {
			t.Errorf("env lacks %s", name)
		}
	}
}

// A process gets at most maxSupplementaryGroups groups, the primary group
// first: setgroups(2) refuses more, and the process would not start.
func TestBuildSessionCommand_CapsGroups(t *testing.T) {
	groups := make([]uint32, 20)
	for i := range groups {
		groups[i] = uint32(1000 + i)
	}
	u := loginUser{name: helperUser, uid: uint32(os.Getuid() + 1), gid: 1000, home: "/", shell: "/bin/sh", groups: groups}
	cmd := buildSessionCommand(LaunchRequest{Mode: LaunchModeExec, Command: "id"}, u, make([]*os.File, 3))

	cred := cmd.SysProcAttr.Credential
	if cred == nil {
		t.Fatal("no credential for a user other than the current one")
	}
	if want := min(len(groups), maxSupplementaryGroups); len(cred.Groups) != want {
		t.Errorf("%d supplementary groups, want %d", len(cred.Groups), want)
	}
	if len(cred.Groups) == 0 || cred.Groups[0] != groups[0] {
		t.Errorf("groups = %v, want the primary group %d first", cred.Groups, groups[0])
	}
}

func TestSessionHelper_RefusesUnauthorized(t *testing.T) {
	f := newSocketHelper(t, "/bin/sh")
	marker := filepath.Join(t.TempDir(), "marker")
	_, otherPriv := newSigningKey(t)

	foreign := f.request(t, LaunchModeExec, "touch "+marker, nil)
	foreign.Token = sessionToken(t, otherPriv, "sess-helper", helperUser, nil)

	for _, tc := range []struct {
		name   string
		req    LaunchRequest
		reason string
	}{
		{"token signed by another key", foreign, "token refused: " + ErrSessionTokenSignature.Error()},
		{"shell under an allowed-command list", f.request(t, LaunchModeShell, "", []string{"uptime"}), "interactive shell is not allowed for this session"},
		{"exec outside the allowed-command list", f.request(t, LaunchModeExec, "touch "+marker, []string{"uptime"}), "command is not in this session's allowed-command list"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := launchPiped(context.Background(), t, f.client, tc.req, nil)
			if !errors.Is(res.err, ErrSessionHelperRefused) {
				t.Fatalf("Launch() error = %v, want ErrSessionHelperRefused", res.err)
			}
			if !strings.HasSuffix(res.err.Error(), ": "+tc.reason) {
				t.Errorf("Launch() error = %q, want the reason %q", res.err, tc.reason)
			}
		})
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused exec left %s behind (stat error %v)", marker, err)
	}
}

func TestSessionHelper_RefusesBadModes(t *testing.T) {
	f := newSocketHelper(t, "/bin/sh")

	for _, tc := range []struct {
		name   string
		req    LaunchRequest
		reason string
	}{
		{"exec without a command", f.request(t, LaunchModeExec, "", nil), "exec request carries no command"},
		{"exec with 1025 bytes", f.request(t, LaunchModeExec, strings.Repeat("x", 1025), nil), "command exceeds 1024 bytes"},
		{"shell with a command", f.request(t, LaunchModeShell, "id", nil), "shell request carries a command"},
		{"unknown mode", f.request(t, "subsystem", "sftp", nil), `unknown mode "subsystem"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := launchPiped(context.Background(), t, f.client, tc.req, nil)
			if !errors.Is(res.err, ErrSessionHelperRefused) || !strings.HasSuffix(res.err.Error(), ": "+tc.reason) {
				t.Errorf("Launch() error = %v, want the refusal %q", res.err, tc.reason)
			}
		})
	}
}

func TestSessionHelper_RefusesUnknownUserAndBadShell(t *testing.T) {
	t.Run("unknown user", func(t *testing.T) {
		f := newSocketHelper(t, "/bin/sh")
		req := f.request(t, LaunchModeExec, "id", nil)
		req.User = "ghost"
		req.Token = sessionToken(t, f.priv, "sess-helper", "ghost", nil)
		res := launchPiped(context.Background(), t, f.client, req, nil)
		if !errors.Is(res.err, ErrSessionHelperRefused) || !strings.HasSuffix(res.err.Error(), `: user "ghost" does not exist on this node`) {
			t.Errorf("Launch() error = %v, want the unknown user refused", res.err)
		}
	})

	t.Run("shell that does not exist", func(t *testing.T) {
		f := newSocketHelper(t, "/nonexistent/sh")
		res := launchPiped(context.Background(), t, f.client, f.request(t, LaunchModeExec, "id", nil), nil)
		want := ": start /nonexistent/sh as " + helperUser + ": "
		if !errors.Is(res.err, ErrSessionHelperRefused) || !strings.Contains(res.err.Error(), want) {
			t.Errorf("Launch() error = %v, want %q", res.err, want)
		}
	})
}

// The helper judges the account it resolved, whatever plexd checked before: a
// token that denies the superuser starts nothing as user id 0, under any name.
func TestSessionHelper_SuperuserDenied(t *testing.T) {
	// request is f's request with a token for user, which denies the superuser
	// when denied is true.
	request := func(t *testing.T, f *helperFixture, user, mode, command string, denied bool) LaunchRequest {
		t.Helper()
		target := map[string]any{"kind": "ssh", "user": user}
		if denied {
			target["superuser_denied"] = true
		}
		claims := validSSHClaims("sess-helper", user, time.Now())
		claims["target"] = target
		req := f.request(t, mode, command, nil)
		req.User = user
		req.Token = mintSessionToken(t, f.priv, sessionTokenHeaderFields(), claims)
		return req
	}
	const superuser = `the session may not run as the superuser: user "` + helperUser + `" has user id 0`

	t.Run("user id 0", func(t *testing.T) {
		f := newSocketHelperAs(t, 0)
		marker := filepath.Join(t.TempDir(), "marker")
		for _, req := range []LaunchRequest{
			request(t, f, helperUser, LaunchModeShell, "", true),
			request(t, f, helperUser, LaunchModeExec, "touch "+marker, true),
		} {
			res := launchPiped(context.Background(), t, f.client, req, nil)
			if !errors.Is(res.err, ErrSessionHelperRefused) || !strings.HasSuffix(res.err.Error(), ": "+superuser) {
				t.Errorf("%s: Launch() error = %v, want the refusal %q", req.Mode, res.err, superuser)
			}
		}
		if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a refused exec left %s behind (stat error %v)", marker, err)
		}
	})

	// Without root the kernel refuses the switch to user id 0, which shows that
	// the helper got that far.
	t.Run("user id 0 without the member", func(t *testing.T) {
		f := newSocketHelperAs(t, 0)
		res := launchPiped(context.Background(), t, f.client, request(t, f, helperUser, LaunchModeExec, "id -u", false), nil)
		if os.Getuid() == 0 {
			if res.err != nil || res.status != 0 || res.stdout != "0\n" {
				t.Errorf("Launch() = %+v, want id -u to print 0", res)
			}
			return
		}
		want := ": start /bin/sh as " + helperUser + ": "
		if !errors.Is(res.err, ErrSessionHelperRefused) || !strings.Contains(res.err.Error(), want) {
			t.Errorf("Launch() error = %v, want %q", res.err, want)
		}
	})

	t.Run("another user id", func(t *testing.T) {
		uid := os.Getuid()
		if uid == 0 {
			uid = 65534
		}
		f := newSocketHelperAs(t, uid)
		res := launchPiped(context.Background(), t, f.client, request(t, f, helperUser, LaunchModeExec, "id -u", true), nil)
		if want := fmt.Sprintf("%d\n", uid); res.err != nil || res.status != 0 || res.stdout != want {
			t.Errorf("Launch() = %+v, want id -u to print %q", res, want)
		}
	})

	t.Run("unknown user", func(t *testing.T) {
		f := newSocketHelperAs(t, 0)
		res := launchPiped(context.Background(), t, f.client, request(t, f, "ghost", LaunchModeExec, "id", true), nil)
		if !errors.Is(res.err, ErrSessionHelperRefused) || !strings.HasSuffix(res.err.Error(), `: user "ghost" does not exist on this node`) {
			t.Errorf("Launch() error = %v, want the unknown user refused", res.err)
		}
	})
}

// sendRawRequest hands RunSessionHelper a request with n descriptors over a
// socketpair, bypassing the client's own count check, and returns the answer.
func sendRawRequest(t *testing.T, req LaunchRequest, n int) helperResponse {
	t.Helper()
	line, _ := json.Marshal(req)
	return sendRawLine(t, append(line, '\n'), n)
}

// sendRawLine is sendRawRequest for a request line given as bytes.
func sendRawLine(t *testing.T, line []byte, n int) helperResponse {
	t.Helper()
	return sendRawLineTo(t, nil, HelperDesktopConfig{}, line, n)
}

// sendRawLineTo is sendRawLine to a helper that has keys and cfg.
func sendRawLineTo(t *testing.T, keys []ed25519.PublicKey, cfg HelperDesktopConfig, line []byte, n int) helperResponse {
	t.Helper()
	local, remote, err := newSocketpair()
	if err != nil {
		t.Fatal(err)
	}
	unixConn := func(f *os.File) *net.UnixConn {
		defer f.Close()
		c, err := net.FileConn(f)
		if err != nil {
			t.Fatal(err)
		}
		return c.(*net.UnixConn)
	}
	client, server := unixConn(local), unixConn(remote)
	defer client.Close()
	defer server.Close()

	done := make(chan error, 1)
	go func() { done <- RunSessionHelper(server, keys, cfg, discardLogger()) }()

	var files []*os.File
	defer func() { closeFiles(files) }()
	var fds []int
	for i := 0; i < n; i++ {
		f, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
		fds = append(fds, int(f.Fd()))
	}
	sent, _, err := client.WriteMsgUnix(line, syscall.UnixRights(fds...), nil)
	if err == nil && sent < len(line) {
		// macOS takes at most 8176 bytes per sendmsg.
		_, err = client.Write(line[sent:])
	}
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	answer, err := bufio.NewReader(client).ReadBytes('\n')
	if err != nil {
		t.Fatalf("read the answer: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("RunSessionHelper() error: %v", err)
	}
	var resp helperResponse
	if err := json.Unmarshal(answer, &resp); err != nil {
		t.Fatalf("decode %q: %v", answer, err)
	}
	return resp
}

// wrongFDCountCases are requests whose descriptor count the helper refuses,
// with the refusal it answers.
var wrongFDCountCases = []struct {
	name string
	mode string
	pty  bool
	n    int
	want string
}{
	{"zero descriptors", LaunchModeExec, false, 0, "expected 3 file descriptors, got 0"},
	{"two descriptors without a pty", LaunchModeExec, false, 2, "expected 3 file descriptors, got 2"},
	{"three descriptors with a pty", LaunchModeExec, true, 3, "expected 1 file descriptors, got 3"},
	{"more descriptors than the helper takes", LaunchModeExec, false, sessionHelperMaxFDs + 1, "request carries too many file descriptors"},
	{"three descriptors for the screen", LaunchModeDesktop, false, 3, "expected 0 file descriptors, got 3"},
	{"one descriptor for the screen with a pty", LaunchModeDesktop, true, 1, "expected 0 file descriptors, got 1"},
}

// wrongFDCountRequest is the request each of wrongFDCountCases sends.
func wrongFDCountRequest(mode string, pty bool) LaunchRequest {
	return LaunchRequest{Version: 1, SessionID: "sess-helper", User: helperUser, Mode: mode, Command: "id", PTY: pty}
}

func TestSessionHelper_RefusesWrongFDCounts(t *testing.T) {
	for _, tc := range wrongFDCountCases {
		t.Run(tc.name, func(t *testing.T) {
			if resp := sendRawRequest(t, wrongFDCountRequest(tc.mode, tc.pty), tc.n); resp.Error != tc.want {
				t.Errorf("answer = %+v, want the refusal %q", resp, tc.want)
			}
		})
	}

	t.Run("malformed requests", func(t *testing.T) {
		old := wrongFDCountRequest(LaunchModeExec, false)
		old.Version = 2
		if resp := sendRawRequest(t, old, 3); resp.Error != "unsupported request version 2" {
			t.Errorf("answer = %+v, want the version refused", resp)
		}
		for _, tc := range []struct {
			name string
			line []byte
			want string
		}{
			{"a line without a newline past the cap", bytes.Repeat([]byte("x"), maxLaunchRequestBytes+1), "request exceeds 16384 bytes"},
			{"a line that is not JSON", []byte("{not json}\n"), "request is not valid JSON"},
		} {
			if resp := sendRawLine(t, tc.line, 3); resp.Error != tc.want {
				t.Errorf("%s: answer = %+v, want the refusal %q", tc.name, resp, tc.want)
			}
		}
	})
}

// FuzzParseLaunchRequestLine holds the decoder of the first bytes a request
// brings into the root helper to its contract: it never panics, and a request
// it accepts carries the one version there is.
func FuzzParseLaunchRequestLine(f *testing.F) {
	valid, _ := json.Marshal(LaunchRequest{Version: 1, SessionID: "s", User: "u", Token: "t", Mode: LaunchModeExec, Command: "id"})
	f.Add(append(valid, '\n'))
	f.Add(valid)
	f.Add([]byte(`{"v":1,"session_id":"s","user":"","token":"t","mode":"desktop","pty":false}` + "\nS\x00\x00\x00\x00"))
	f.Add([]byte("{not json}\n"))
	f.Add([]byte(`{"v":2}` + "\n"))
	f.Add([]byte("null\n"))
	f.Add([]byte("\n"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, line []byte) {
		req, reason := parseLaunchRequestLine(line)
		if reason == "" && req.Version != launchRequestVersion {
			t.Fatalf("accepted a request of version %d", req.Version)
		}
	})
}

func TestSessionHelper_CancelKillsProcessGroup(t *testing.T) {
	f := newSocketHelper(t, "/bin/sh")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pids := make(chan int, 1)
	res := launchPiped(ctx, t, f.client, f.request(t, LaunchModeExec, "echo $$; sleep 30", nil), func(line string) {
		if pid, err := strconv.Atoi(strings.TrimSpace(line)); err == nil {
			pids <- pid
			cancel()
		}
	})
	if res.err != nil || res.status != 129 {
		t.Fatalf("Launch() = %d, %v; want 129, the death by SIGHUP", res.status, res.err)
	}
	waitGone(t, <-pids, 3*time.Second)
}

// A cancelled launch returns the status the helper answered with, so a process
// that handles SIGHUP and exits cleanly is recorded with its own exit code. The
// trap waits on a background sleep: a trapped signal interrupts wait, but not a
// foreground command.
func TestSessionHelperClient_CancelKeepsTheProcessStatus(t *testing.T) {
	f := newSocketHelper(t, "/bin/sh")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	res := launchPiped(ctx, t, f.client, f.request(t, LaunchModeExec, "trap 'exit 0' HUP; echo ready; sleep 30 & wait", nil), func(string) { cancel() })
	if res.err != nil || res.status != 0 {
		t.Fatalf("Launch() = %d, %v; want 0 from the trap", res.status, res.err)
	}
}

// A process that ignores SIGHUP is killed with SIGKILL once the grace passed.
func TestSessionHelper_CancelEscalatesToSIGKILL(t *testing.T) {
	f := newSocketHelper(t, "/bin/sh")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pids := make(chan int, 1)
	start := time.Now()
	res := launchPiped(ctx, t, f.client, f.request(t, LaunchModeExec, "trap '' HUP; echo $$; sleep 30", nil), func(line string) {
		if pid, err := strconv.Atoi(strings.TrimSpace(line)); err == nil {
			pids <- pid
			cancel()
		}
	})
	if res.err != nil || res.status != 137 {
		t.Fatalf("Launch() = %d, %v; want 137, the death by SIGKILL", res.status, res.err)
	}
	// The output reaches EOF only once the group is gone.
	if took, bound := time.Since(start), sessionHelperKillGrace+drainTimeout+time.Second; took > bound {
		t.Errorf("the launch took %v to end, want at most %v", took, bound)
	}
	waitGone(t, <-pids, sessionHelperKillGrace+3*time.Second)
}

// A cancelled launch returns only once the helper stopped the process, so the
// channel slot it held is never free while its helper still runs. The process
// ignores SIGHUP and lets go of its output, so only the helper's answer can
// hold the launch.
func TestSessionHelperClient_CancelWaitsForTheHelper(t *testing.T) {
	f := newSocketHelper(t, "/bin/sh")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var pid int
	res := launchPiped(ctx, t, f.client, f.request(t, LaunchModeExec, "trap '' HUP; echo $$; exec >/dev/null 2>&1; sleep 30", nil), func(line string) {
		if p, err := strconv.Atoi(strings.TrimSpace(line)); err == nil {
			pid = p
			cancel()
		}
	})
	if res.err != nil || res.status != 137 {
		t.Fatalf("Launch() = %d, %v; want 137, the death by SIGKILL", res.status, res.err)
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("the process was still there when the launch returned (kill -0: %v)", err)
	}
}

func TestSessionHelper_KillsLeftoverProcesses(t *testing.T) {
	f := newSocketHelper(t, "/bin/sh")

	res := launchPiped(context.Background(), t, f.client, f.request(t, LaunchModeExec, "sleep 30 & echo $!", nil), nil)
	if res.err != nil || res.status != 0 {
		t.Fatalf("Launch() = %d, %v", res.status, res.err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(res.stdout))
	if err != nil {
		t.Fatalf("stdout %q carries no pid", res.stdout)
	}
	waitGone(t, pid, 3*time.Second)
}

func TestSessionHelperClient_SocketAndChildModes(t *testing.T) {
	pub, priv := newSigningKey(t)
	passwd := usePasswdFixture(t, "/bin/sh")
	req := LaunchRequest{
		Version: 1, SessionID: "sess-helper", User: helperUser, Mode: LaunchModeExec, Command: "echo hi",
		Token: sessionToken(t, priv, "sess-helper", helperUser, nil),
	}

	t.Run("socket", func(t *testing.T) {
		path := serveHelperSocket(t, []ed25519.PublicKey{pub}, nil)
		childStarted := false
		client := NewSessionHelperClient(path, func([]ed25519.PublicKey) *exec.Cmd {
			childStarted = true
			return exec.Command("/bin/false")
		}, staticKeys{pub}, discardLogger())
		res := launchPiped(context.Background(), t, client, req, nil)
		if res.err != nil || res.status != 0 || res.stdout != "hi\n" {
			t.Errorf("Launch() = %d, %v, stdout %q; want 0 and hi", res.status, res.err, res.stdout)
		}
		if childStarted {
			t.Error("a child helper was started although the socket listens")
		}
	})

	t.Run("child", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "absent.sock")
		client := NewSessionHelperClient(missing, testHelperChild(passwd), staticKeys{pub}, discardLogger())
		res := launchPiped(context.Background(), t, client, req, nil)
		if res.err != nil || res.status != 0 || res.stdout != "hi\n" {
			t.Errorf("Launch() = %d, %v, stdout %q; want 0 and hi", res.status, res.err, res.stdout)
		}
	})

	t.Run("child is killed with the process group on cancel", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "absent.sock")
		client := NewSessionHelperClient(missing, testHelperChild(passwd), staticKeys{pub}, discardLogger())
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		sleeper := req
		sleeper.Command = "echo $$; sleep 30"
		pids := make(chan int, 1)
		res := launchPiped(ctx, t, client, sleeper, func(line string) {
			if pid, err := strconv.Atoi(strings.TrimSpace(line)); err == nil {
				pids <- pid
				cancel()
			}
		})
		if res.err != nil || res.status != 129 {
			t.Fatalf("Launch() = %d, %v; want 129, the death by SIGHUP", res.status, res.err)
		}
		waitGone(t, <-pids, 3*time.Second)
	})
}

func TestSessionHelperClient_DialFailureDoesNotFallBack(t *testing.T) {
	pub, priv := newSigningKey(t)
	path := filepath.Join(shortTempDir(t), "dead.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	ln.Close()

	childStarted := false
	client := NewSessionHelperClient(path, func([]ed25519.PublicKey) *exec.Cmd {
		childStarted = true
		return exec.Command("/bin/false")
	}, staticKeys{pub}, discardLogger())
	req := LaunchRequest{Version: 1, SessionID: "s", User: helperUser, Mode: LaunchModeExec, Command: "id", Token: sessionToken(t, priv, "s", helperUser, nil)}

	res := launchPiped(context.Background(), t, client, req, nil)
	if res.err == nil || !strings.HasPrefix(res.err.Error(), "tunnel: session helper: dial "+path+": ") {
		t.Errorf("Launch() error = %v, want the dial failure", res.err)
	}
	if childStarted {
		t.Error("the client fell back to a child helper although the socket exists")
	}
}

// Only a missing socket path starts the child helper. A path whose state
// cannot be read is an error, for the same reason a refused dial is; a path
// holding something other than a socket is no helper socket.
func TestSessionHelperClient_SocketPathStates(t *testing.T) {
	pub, priv := newSigningKey(t)
	req := LaunchRequest{Version: 1, SessionID: "s", User: helperUser, Mode: LaunchModeExec, Command: "id", Token: sessionToken(t, priv, "s", helperUser, nil)}
	launch := func(t *testing.T, path string) (execResult, bool) {
		t.Helper()
		childStarted := false
		client := NewSessionHelperClient(path, func([]ed25519.PublicKey) *exec.Cmd {
			childStarted = true
			return exec.Command("/bin/false")
		}, staticKeys{pub}, discardLogger())
		res := launchPiped(context.Background(), t, client, req, nil)
		return res, childStarted
	}

	t.Run("stat failure does not fall back", func(t *testing.T) {
		// ENOTDIR, which root gets as well.
		const path = "/dev/null/helper.sock"
		res, childStarted := launch(t, path)
		if res.err == nil || !strings.HasPrefix(res.err.Error(), "tunnel: session helper: stat "+path+": ") {
			t.Errorf("Launch() error = %v, want the stat failure", res.err)
		}
		if childStarted {
			t.Error("the client fell back to a child helper although the socket path could not be read")
		}
	})

	t.Run("regular file falls back to the child", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "helper.sock")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, childStarted := launch(t, path); !childStarted {
			t.Error("no child helper was started for a path that holds no socket")
		}
	})

	// macOS has no helper socket and passes an empty path: the child runs,
	// and nothing is stat'ed.
	t.Run("empty path starts the child", func(t *testing.T) {
		passwd := usePasswdFixture(t, "/bin/sh")
		echo := req
		echo.Command = "echo hi"
		client := NewSessionHelperClient("", testHelperChild(passwd), staticKeys{pub}, discardLogger())
		res := launchPiped(context.Background(), t, client, echo, nil)
		if res.err != nil || res.status != 0 || res.stdout != "hi\n" {
			t.Errorf("Launch() = %d, %v, stdout %q; want 0 and hi", res.status, res.err, res.stdout)
		}
	})
}

// The child helper writes its log lines where the child func points its
// stderr, so plexd on macOS can route them through its daemon log writer; a
// child func that sets none leaves the child on plexd's own stderr.
func TestSessionHelperClient_ChildStderr(t *testing.T) {
	pub, priv := newSigningKey(t)
	passwd := usePasswdFixture(t, "/bin/sh")
	req := LaunchRequest{
		Version: 1, SessionID: "sess-helper", User: helperUser, Mode: LaunchModeExec, Command: "echo hi",
		Token: sessionToken(t, priv, "sess-helper", helperUser, nil),
	}
	newChild := testHelperChild(passwd)

	t.Run("set by the child func", func(t *testing.T) {
		var stderr bytes.Buffer
		client := NewSessionHelperClient("", func(keys []ed25519.PublicKey) *exec.Cmd {
			cmd := newChild(keys)
			cmd.Stderr = &stderr
			return cmd
		}, staticKeys{pub}, discardLogger())
		if res := launchPiped(context.Background(), t, client, req, nil); res.err != nil || res.status != 0 {
			t.Fatalf("Launch() = %d, %v", res.status, res.err)
		}
		if !strings.Contains(stderr.String(), "session helper started process") {
			t.Errorf("child stderr = %q, want the helper's log lines", stderr.String())
		}
	})

	t.Run("left unset", func(t *testing.T) {
		var cmd *exec.Cmd
		client := NewSessionHelperClient("", func(keys []ed25519.PublicKey) *exec.Cmd {
			cmd = newChild(keys)
			return cmd
		}, staticKeys{pub}, discardLogger())
		if res := launchPiped(context.Background(), t, client, req, nil); res.err != nil || res.status != 0 {
			t.Fatalf("Launch() = %d, %v", res.status, res.err)
		}
		if cmd.Stderr != os.Stderr {
			t.Errorf("child stderr = %v, want plexd's own stderr", cmd.Stderr)
		}
	})
}

// Both ends of the socketpair are closed on exec, so a process the helper or
// another goroutine starts never inherits one.
func TestNewSocketpair_CloseOnExec(t *testing.T) {
	local, remote, err := newSocketpair()
	if err != nil {
		t.Fatalf("newSocketpair() error: %v", err)
	}
	defer local.Close()
	defer remote.Close()
	for _, f := range []*os.File{local, remote} {
		flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFD, 0)
		if err != nil {
			t.Fatalf("F_GETFD on %s: %v", f.Name(), err)
		}
		if flags&unix.FD_CLOEXEC == 0 {
			t.Errorf("%s is not closed on exec", f.Name())
		}
	}
}

func TestSessionHelperClient_ResponseErrors(t *testing.T) {
	pub, _ := newSigningKey(t)
	req := LaunchRequest{Version: 1, SessionID: "s", User: helperUser, Mode: LaunchModeExec, Command: "id"}

	// answering reads the request, as a helper does, then answers with reply.
	answering := func(reply string) func(*net.UnixConn) {
		return func(c *net.UnixConn) {
			_, files, _ := readLaunchRequest(c)
			closeFiles(files)
			if reply != "" {
				_, _ = c.Write([]byte(reply))
			}
		}
	}

	for _, tc := range []struct {
		name       string
		serve      func(*net.UnixConn)
		wantPrefix string
	}{
		{"closed without an answer", answering(""), "tunnel: session helper: no response: EOF"},
		{"not json", answering("not json\n"), "tunnel: session helper: malformed response: "},
		{"neither member", answering("{}\n"), "tunnel: session helper: malformed response: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := serveHelperSocket(t, nil, tc.serve)
			client := NewSessionHelperClient(path, nil, staticKeys{pub}, discardLogger())
			res := launchPiped(context.Background(), t, client, req, nil)
			if res.err == nil || !strings.HasPrefix(res.err.Error(), tc.wantPrefix) {
				t.Errorf("Launch() error = %v, want prefix %q", res.err, tc.wantPrefix)
			}
		})
	}

	t.Run("child that does not exist", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "absent.sock")
		client := NewSessionHelperClient(missing, func([]ed25519.PublicKey) *exec.Cmd {
			return exec.Command("/nonexistent/plexd", "session-helper", "--child")
		}, staticKeys{pub}, discardLogger())
		res := launchPiped(context.Background(), t, client, req, nil)
		if res.err == nil || !strings.HasPrefix(res.err.Error(), "tunnel: session helper: start child: ") {
			t.Errorf("Launch() error = %v, want the start failure", res.err)
		}
	})
}

// A request longer than one sendmsg carries still reaches the helper whole.
// macOS takes at most 8176 bytes with the descriptors, and a token may be up to
// 8192 bytes long.
func TestSessionHelperClient_LongRequest(t *testing.T) {
	f := newSocketHelper(t, "/bin/sh")
	allowed := []string{"echo hi"}
	var req LaunchRequest
	for {
		req = f.request(t, LaunchModeExec, "echo hi", allowed)
		if len(req.Token) > 8150 {
			break
		}
		allowed = append(allowed, fmt.Sprintf("filler-%04d", len(allowed)))
	}
	if len(req.Token) > 8192 {
		t.Fatalf("token is %d bytes, over the 8192 VerifySessionToken accepts", len(req.Token))
	}
	if line, _ := json.Marshal(req); len(line) <= 8176 {
		t.Fatalf("request line is %d bytes, want more than one macOS sendmsg carries", len(line))
	}

	res := launchPiped(context.Background(), t, f.client, req, nil)
	if res.err != nil || res.status != 0 || res.stdout != "hi\n" {
		t.Errorf("Launch() = %d, %v, stdout %q; want 0 and hi", res.status, res.err, res.stdout)
	}
}

func TestSessionHelperClient_ClosesFilesOnSendFailure(t *testing.T) {
	pub, _ := newSigningKey(t)
	path := serveHelperSocket(t, nil, func(c *net.UnixConn) { _, _ = io.Copy(io.Discard, c) })
	client := NewSessionHelperClient(path, nil, staticKeys{pub}, discardLogger())

	var files []*os.File
	for i := 0; i < 3; i++ {
		f, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	// A descriptor that is already gone makes the sendmsg fail.
	files[1].Close()

	_, err := client.Launch(context.Background(), LaunchRequest{Version: 1, Mode: LaunchModeExec, Command: "id"}, files)
	if err == nil || !strings.HasPrefix(err.Error(), "tunnel: session helper: send request: ") {
		t.Fatalf("Launch() error = %v, want the send failure", err)
	}
	for _, i := range []int{0, 2} {
		if err := files[i].Close(); !errors.Is(err, os.ErrClosed) {
			t.Errorf("file %d was left open after the failed send (Close error %v)", i, err)
		}
	}
}
