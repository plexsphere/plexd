//go:build linux || darwin

package tunnel

import (
	"bufio"
	"bytes"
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
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
)

// ErrSessionHelperRefused wraps the reason the session helper gave for not
// starting a process.
var ErrSessionHelperRefused = errors.New("tunnel: session helper refused")

// The size caps of the helper protocol. A request is one JSON line with a
// token of at most 8 KiB and a command of at most 1 KiB; a response is one
// short JSON line.
const (
	maxLaunchRequestBytes  = 16 << 10
	maxLaunchResponseBytes = 4 << 10
)

// What the helper answers instead of opening the screen, as far as OpenDesktop
// tells the refusals apart.
const (
	refusalTokenPrefix     = "token refused: "
	refusalDesktopDisabled = "desktop sessions are disabled on this node"
)

// The details of a declined attach that come from the way to the screen and not
// from the screen.
const (
	desktopHelperMissing   = "the session helper is not installed; run plexd install and restart plexd"
	desktopTokenKeyUnknown = "the session helper does not trust the key that signed the token"
	// desktopUnopenable stands for every cause without a sentence of its own.
	// The cause itself is in the log.
	desktopUnopenable = "the session helper could not open the screen"
)

// SessionHelperClient is the SessionLauncher plexd starts ssh processes
// through, and opens the screen of a desktop session through (OpenDesktop). It
// reaches the root session helper through its socket, or runs the helper as its
// own child where no socket exists.
//
// The protocol is one request and one response per connection. plexd writes
// the LaunchRequest as one JSON line, in a single sendmsg that carries the
// process's file descriptors as SCM_RIGHTS: the pty slave alone with a pty,
// else stdin, stdout and stderr. The helper answers with one JSON line,
// {"exit_status":N} or {"error":"<reason>"}, and closes. plexd shutting down
// its sending side before the answer means "stop the process"; the answer
// follows once the process is gone.
//
// A request in the mode "desktop" carries no descriptors, and the messages of
// package frame follow it in both directions. A request the helper refuses
// before it looks for the screen still draws the JSON line, which no message
// can be mistaken for: no type of message is '{'. plexd shutting down its
// sending side means "stop" here too, and the helper closes the connection once
// the screen is let go.
//
// A helper that started a new desktop stays as its keeper and listens on a
// socket of its own in the keeper directory (desktopKeeperSocket). A later
// attach of the session sends the same request there, and the end of the
// session sends LaunchModeDesktopEnd (EndDesktop, SweepDesktops).
type SessionHelperClient struct {
	socketPath string
	// keeperDir is where the keepers of new desktops listen.
	keeperDir string
	child     func(keys []ed25519.PublicKey) *exec.Cmd
	keys      SigningKeySource
	logger    *slog.Logger
}

var _ SessionLauncher = (*SessionHelperClient)(nil)

// NewSessionHelperClient returns a client that dials socketPath when it is a
// Unix socket, and otherwise starts child(keys) with one end of a socketpair as
// its fd 3. An empty socketPath always starts the child: macOS has no helper
// socket. The child's stderr is plexd's own unless child set one. The keepers
// of new desktops are looked for in DefaultDesktopKeeperDir until
// SetDesktopKeeperDir names another directory.
func NewSessionHelperClient(socketPath string, child func(keys []ed25519.PublicKey) *exec.Cmd, keys SigningKeySource, logger *slog.Logger) *SessionHelperClient {
	return &SessionHelperClient{
		socketPath: socketPath,
		keeperDir:  DefaultDesktopKeeperDir,
		child:      child,
		keys:       keys,
		logger:     logger.With("component", "tunnel"),
	}
}

// SetDesktopKeeperDir makes dir the directory the client looks for the keepers
// of new desktops in. Tests point it away from the host's. It is called before
// the client is first used.
func (c *SessionHelperClient) SetDesktopKeeperDir(dir string) {
	c.keeperDir = dir
}

// fileCount is how many descriptors travel with r: none for the screen and for
// the end of a kept desktop, the pty slave alone with a pty, else stdin, stdout
// and stderr.
func (r LaunchRequest) fileCount() int {
	switch {
	case r.Mode == LaunchModeDesktop, r.Mode == LaunchModeDesktopEnd:
		return 0
	case r.PTY:
		return 1
	}
	return 3
}

// line returns r as the line the helper reads.
func (r LaunchRequest) line() ([]byte, error) {
	line, err := json.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("tunnel: session helper: encode request: %w", err)
	}
	line = append(line, '\n')
	if len(line) > maxLaunchRequestBytes {
		return nil, fmt.Errorf("tunnel: session helper: request exceeds %d bytes", maxLaunchRequestBytes)
	}
	return line, nil
}

// helperResponse is the helper's answer: exactly one member is set.
type helperResponse struct {
	ExitStatus *int   `json:"exit_status,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Launch sends req and files to the session helper and waits for its answer.
// Every file in files is closed before Launch returns, and right after the
// send on the path that reaches it.
func (c *SessionHelperClient) Launch(ctx context.Context, req LaunchRequest, files []*os.File) (int, error) {
	defer closeFiles(files)

	if want := req.fileCount(); len(files) != want {
		return 0, fmt.Errorf("tunnel: session helper: %d files for a request that takes %d", len(files), want)
	}
	line, err := req.line()
	if err != nil {
		return 0, err
	}

	conn, waitChild, err := c.connect()
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	fds := make([]int, len(files))
	for i, f := range files {
		fds[i] = int(f.Fd())
	}
	oob := syscall.UnixRights(fds...)
	n, oobn, err := conn.WriteMsgUnix(line, oob, nil)
	// The helper holds its own copies now, so the process's streams reach EOF
	// once it and its descendants are done with them.
	closeFiles(files)
	if err == nil && oobn != len(oob) {
		err = io.ErrShortWrite
	}
	// One sendmsg takes at most what the socket buffer holds, 8176 bytes on
	// macOS, and a token alone may be 8192. The descriptors went with the
	// first part; the helper reads on until the newline.
	if err == nil && n < len(line) {
		_, err = conn.Write(line[n:])
	}
	if err != nil {
		conn.Close()
		waitChild(drainTimeout)
		return 0, fmt.Errorf("tunnel: session helper: send request: %w", err)
	}

	stop := context.AfterFunc(ctx, func() {
		// A half-close is the stop signal: the helper reads EOF and stops the
		// process, and its answer still arrives. Waiting for it keeps the
		// channel's slot taken while the helper runs, so plexd's own limits
		// bound the helpers as well.
		_ = conn.CloseWrite()
		_ = conn.SetReadDeadline(time.Now().Add(sessionHelperKillGrace + drainTimeout))
	})
	defer stop()

	resp, err := bufio.NewReader(io.LimitReader(conn, maxLaunchResponseBytes)).ReadBytes('\n')
	if ctx.Err() != nil {
		// The helper escalates from SIGHUP to SIGKILL after
		// sessionHelperKillGrace; the child is given that long to finish.
		waitChild(sessionHelperKillGrace + drainTimeout)
		// The helper answers once the process is gone; its status (a trap's
		// own, 129 after SIGHUP, 137 after SIGKILL) is what the exit row
		// records.
		var answer helperResponse
		if err == nil && json.Unmarshal(resp, &answer) == nil && answer.ExitStatus != nil {
			return *answer.ExitStatus, nil
		}
		return 0, fmt.Errorf("tunnel: session helper: %w", ctx.Err())
	}
	waitChild(drainTimeout)
	if len(resp) == 0 {
		return 0, fmt.Errorf("tunnel: session helper: no response: %w", err)
	}

	var answer helperResponse
	if err := json.Unmarshal(resp, &answer); err != nil {
		return 0, fmt.Errorf("tunnel: session helper: malformed response: %w", err)
	}
	switch {
	case answer.Error != "":
		return 0, fmt.Errorf("%w: %s", ErrSessionHelperRefused, answer.Error)
	case answer.ExitStatus != nil:
		return *answer.ExitStatus, nil
	default:
		return 0, fmt.Errorf("tunnel: session helper: malformed response: %w", errors.New("neither exit_status nor error"))
	}
}

// OpenDesktop asks the session helper for the node's screen, or for the new
// desktop req asks for, and returns it once it is open. onAwaiting is called
// before the person at the screen is asked. The screen is opened as
// desktop.Opener describes it: a refusal is a *desktop.DeclineError, and
// canceling ctx, which is the only bound on the wait, withdraws the question.
//
// A new desktop goes to the keeper of the session first, the helper that keeps
// the desktop an earlier attach started, and to the helper's socket only where
// no keeper listens. A request for the current screen never looks for a
// keeper.
//
// DECISION: without the helper's socket the child helper is started only when
// plexd can switch users. Inside plexd's own sandbox it could neither read the
// user's display nor become that user, and the attach would end with a detail
// that names neither the cause nor the remedy. A new desktop is declined there
// even when plexd could switch users: startChild kills a child once its
// connection closes, and a child of plexd ends with plexd, so a child cannot
// keep a desktop between attaches or across a restart.
func (c *SessionHelperClient) OpenDesktop(ctx context.Context, req desktop.OpenRequest, onAwaiting func()) (desktop.Source, error) {
	line, err := LaunchRequest{
		Version:   launchRequestVersion,
		SessionID: req.SessionID,
		Token:     req.Token,
		Mode:      LaunchModeDesktop,
	}.line()
	if err != nil {
		return nil, err
	}

	if req.NewDesktop {
		conn, err := dialDesktopKeeper(ctx, desktopKeeperSocket(c.keeperDir, req.SessionID))
		switch {
		case err == nil:
			return c.openDesktopOn(ctx, req, &desktopConn{conn: conn, waitChild: func(time.Duration) {}}, line, onAwaiting)
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case !noDesktopKeeper(err):
			// The helper sorts it out: it declines the attach while a keeper
			// answers on the socket, and starts the desktop where none does.
			c.logger.Warn("cannot reach the keeper of the session's desktop; asking the session helper",
				"session_id", req.SessionID,
				"error", err,
			)
		}
	}

	conn, err := c.dialSocket()
	if err != nil {
		return nil, err
	}
	waitChild := func(time.Duration) {}
	if conn == nil {
		switch {
		case req.NewDesktop:
			return nil, &desktop.DeclineError{Reason: api.DesktopDeclineNewDesktopUnavailable, Detail: desktopHelperMissing}
		case !canSwitchUsers():
			return nil, &desktop.DeclineError{Reason: api.DesktopDeclineScreenUnavailable, Detail: desktopHelperMissing}
		}
		if conn, waitChild, err = c.startChild(); err != nil {
			return nil, err
		}
	}
	return c.openDesktopOn(ctx, req, &desktopConn{conn: conn, waitChild: waitChild}, line, onAwaiting)
}

// openDesktopOn sends line, the request of req, on dc and reads the answer of
// the helper or keeper behind it.
func (c *SessionHelperClient) openDesktopOn(ctx context.Context, req desktop.OpenRequest, dc *desktopConn, line []byte, onAwaiting func()) (desktop.Source, error) {
	_, err := dc.conn.Write(line)
	if err != nil {
		dc.Close()
	} else {
		var src desktop.Source
		if src, err = desktop.OpenFramed(ctx, dc, onAwaiting); err == nil {
			return src, nil
		}
	}
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case dc.refusal != "":
		c.logger.Warn("session helper refused to open the screen", "session_id", req.SessionID, "reason", dc.refusal)
		return nil, declineOfRefusal(dc.refusal)
	case !dc.answered:
		// A helper that finds no signing key, or is not the one this plexd
		// speaks with, leaves without a word.
		c.logger.Warn("session helper gave no answer", "session_id", req.SessionID, "error", err)
		return nil, &desktop.DeclineError{Reason: api.DesktopDeclineScreenUnavailable, Detail: desktopUnopenable}
	}
	return nil, err
}

// declineOfRefusal says which decline a refusal of the helper is. The helper's
// key is its own and does not follow the control plane's rotations, so a token
// plexd accepted may be signed by a key only plexd trusts.
func declineOfRefusal(refusal string) *desktop.DeclineError {
	cause, ofToken := strings.CutPrefix(refusal, refusalTokenPrefix)
	switch {
	case ofToken && cause == ErrSessionTokenSignature.Error():
		return &desktop.DeclineError{Reason: api.DesktopDeclineTokenRefused, Detail: desktopTokenKeyUnknown}
	case ofToken:
		return &desktop.DeclineError{
			Reason: api.DesktopDeclineTokenRefused,
			Detail: "the session helper refused the token: " + strings.TrimPrefix(cause, "tunnel: session token: "),
		}
	case refusal == refusalDesktopDisabled:
		return &desktop.DeclineError{Reason: api.DesktopDeclineTurnedOff, Detail: refusal}
	}
	// "unknown mode", for one, or the descriptors a helper from before desktop
	// sessions misses.
	return &desktop.DeclineError{Reason: api.DesktopDeclineScreenUnavailable, Detail: desktopUnopenable}
}

// desktopConn is the connection of a desktop request as desktop.OpenFramed
// takes it: it keeps a refusal apart from the messages, and takes a child helper
// along when it closes.
type desktopConn struct {
	conn      *net.UnixConn
	waitChild func(time.Duration)
	closeOnce sync.Once

	// answered is true once the helper sent anything, and refusal holds the
	// reason when that was a refusal.
	answered bool
	refusal  string
}

var _ desktop.FramedConn = (*desktopConn)(nil)

// errDesktopRefused ends the reading of a connection on which the helper
// refused the request.
var errDesktopRefused = errors.New("tunnel: session helper: refused the request")

func (c *desktopConn) Read(p []byte) (int, error) {
	n, err := c.conn.Read(p)
	if c.answered || n == 0 {
		return n, err
	}
	c.answered = true
	if p[0] != '{' {
		return n, err
	}
	rest := io.LimitReader(io.MultiReader(bytes.NewReader(p[:n]), c.conn), maxLaunchResponseBytes)
	line, _ := bufio.NewReader(rest).ReadBytes('\n')
	var answer helperResponse
	if json.Unmarshal(line, &answer) != nil || answer.Error == "" {
		answer.Error = "malformed response"
	}
	c.refusal = answer.Error
	return 0, errDesktopRefused
}

func (c *desktopConn) Write(p []byte) (int, error) { return c.conn.Write(p) }
func (c *desktopConn) CloseWrite() error           { return c.conn.CloseWrite() }

// Close closes the connection and waits for a child helper to exit. The helper
// closed its own end before that, or had its time to stop.
func (c *desktopConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.conn.Close()
		c.waitChild(drainTimeout)
	})
	return err
}

// canSwitchUsers reports whether a child of plexd can become another user. It is
// a variable so tests can answer for a plexd they do not run as.
var canSwitchUsers = func() bool {
	status, err := os.ReadFile("/proc/self/status")
	return err == nil && capableOfSwitchingUsers(status)
}

// The bits of the two capabilities that takes.
const (
	capSetGID = 6
	capSetUID = 7
)

// capableOfSwitchingUsers reads the effective capabilities in status, the
// content of /proc/self/status. The uid says nothing: plexd's unit runs it as
// root without either capability.
func capableOfSwitchingUsers(status []byte) bool {
	for line := range strings.Lines(string(status)) {
		mask, ok := strings.CutPrefix(line, "CapEff:")
		if !ok {
			continue
		}
		caps, err := strconv.ParseUint(strings.TrimSpace(mask), 16, 64)
		const want = 1<<capSetGID | 1<<capSetUID
		return err == nil && caps&want == want
	}
	return false
}

// connect reaches the helper. waitChild waits at most the given time for a
// child helper to exit, and kills it after that; it does nothing for the
// socket.
//
// DECISION: plexd uses plexd-session-helper.socket whenever that socket exists,
// and a dial it refuses is an error, never a reason to fall back to the child:
// the child runs inside plexd's own sandbox, so falling back would silently
// start shells that cannot switch users. A path whose state cannot be read is
// an error for the same reason. Without the socket (OpenWrt, containers, a host
// installed before the helper units, and macOS, which passes an empty path)
// the child helper runs with plexd's own privileges, which is no boundary; it
// trusts the keys plexd passes it and pins nothing.
func (c *SessionHelperClient) connect() (*net.UnixConn, func(time.Duration), error) {
	conn, err := c.dialSocket()
	switch {
	case err != nil:
		return nil, nil, err
	case conn != nil:
		return conn, func(time.Duration) {}, nil
	}
	return c.startChild()
}

// dialSocket connects to the helper's socket, and returns nil without an error
// where there is none.
func (c *SessionHelperClient) dialSocket() (*net.UnixConn, error) {
	if c.socketPath == "" {
		return nil, nil
	}
	info, err := os.Stat(c.socketPath)
	switch {
	case err == nil && info.Mode()&os.ModeSocket != 0:
		conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: c.socketPath, Net: "unix"})
		if err != nil {
			return nil, fmt.Errorf("tunnel: session helper: dial %s: %w", c.socketPath, err)
		}
		return conn, nil
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("tunnel: session helper: stat %s: %w", c.socketPath, err)
	}
	return nil, nil
}

// startChild runs the helper as plexd's child, on one end of a socketpair.
func (c *SessionHelperClient) startChild() (*net.UnixConn, func(time.Duration), error) {
	local, remote, err := newSocketpair()
	if err != nil {
		return nil, nil, err
	}

	cmd := c.child(c.keys.TrustedKeys(time.Now()))
	cmd.ExtraFiles = []*os.File{remote}
	if cmd.Stderr == nil {
		cmd.Stderr = os.Stderr
	}
	err = cmd.Start()
	remote.Close()
	if err != nil {
		local.Close()
		return nil, nil, fmt.Errorf("tunnel: session helper: start child: %w", err)
	}
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	waitChild := func(grace time.Duration) {
		select {
		case <-exited:
		case <-time.After(grace):
			c.logger.Warn("session helper child did not exit; killing it", "pid", cmd.Process.Pid)
			_ = cmd.Process.Kill()
			<-exited
		}
	}

	fc, err := net.FileConn(local)
	local.Close()
	if err != nil {
		_ = cmd.Process.Kill()
		<-exited
		return nil, nil, fmt.Errorf("tunnel: session helper: wrap the socketpair: %w", err)
	}
	return fc.(*net.UnixConn), waitChild, nil
}

// newSocketpair returns both ends of a connected Unix stream socketpair, each
// closed on exec. macOS has no SOCK_CLOEXEC, so the flag is set after the pair
// exists, under syscall.ForkLock the way the net package does there: a child
// another goroutine forks meanwhile cannot inherit either end.
func newSocketpair() (local, remote *os.File, err error) {
	syscall.ForkLock.RLock()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err == nil {
		unix.CloseOnExec(pair[0])
		unix.CloseOnExec(pair[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, fmt.Errorf("tunnel: session helper: socketpair: %w", err)
	}
	return os.NewFile(uintptr(pair[0]), "plexd-session-helper"), os.NewFile(uintptr(pair[1]), "plexd-session-helper-child"), nil
}

// EndDesktop ends the new desktop the keeper of sessionID holds, and returns
// once the keeper closed the connection, which it does when the desktop is
// gone. Where no keeper listens there is nothing to end, and it returns nil:
// the socket is missing, or a file nobody listens on is left behind. A keeper
// that has not closed when ctx ends is an error that wraps ctx's.
func (c *SessionHelperClient) EndDesktop(ctx context.Context, sessionID string) error {
	conn, err := dialDesktopKeeper(ctx, desktopKeeperSocket(c.keeperDir, sessionID))
	switch {
	case err == nil:
		err = endDesktopKeeper(ctx, conn, sessionID)
	case noDesktopKeeper(err):
		return nil
	}
	if err != nil && ctx.Err() != nil {
		return fmt.Errorf("tunnel: session helper: the desktop of session %s did not end: %w", sessionID, ctx.Err())
	}
	return err
}

// SweepDesktops ends every new desktop whose keeper belongs to none of the
// sessions in live, the sessions plexd still wants, and removes each keeper
// socket nobody listens on. It is how plexd ends the desktop of a session that
// ended while plexd was down, or that it never learned of. A directory that
// does not exist keeps nothing.
//
// The desktops end beside each other, and SweepDesktops returns once every one
// ended or failed to; ctx bounds them all. A desktop that does not end is
// logged, and the others go on. The end request carries no session id: the
// sweep knows a keeper by its socket's name alone.
func (c *SessionHelperClient) SweepDesktops(ctx context.Context, live []string) error {
	entries, err := os.ReadDir(c.keeperDir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("tunnel: session helper: read %s: %w", c.keeperDir, err)
	}
	keep := make(map[string]struct{}, len(live))
	for _, id := range live {
		keep[desktopKeeperSocket(c.keeperDir, id)] = struct{}{}
	}
	var wg sync.WaitGroup
	for _, entry := range entries {
		path := filepath.Join(c.keeperDir, entry.Name())
		if _, ok := keep[path]; ok || entry.Type()&os.ModeSocket == 0 || !strings.HasSuffix(entry.Name(), ".sock") {
			continue
		}
		wg.Go(func() { c.sweepDesktopKeeper(ctx, path) })
	}
	wg.Wait()
	return nil
}

// sweepDesktopKeeper ends the desktop of the keeper that listens at path, or
// removes the socket when nobody does.
func (c *SessionHelperClient) sweepDesktopKeeper(ctx context.Context, path string) {
	conn, err := dialDesktopKeeper(ctx, path)
	switch {
	case err == nil:
		err = endDesktopKeeper(ctx, conn, "")
	case errors.Is(err, syscall.ECONNREFUSED):
		var removed bool
		if removed, err = removeStaleDesktopKeeper(ctx, c.keeperDir, path); err == nil && !removed {
			return
		}
	case errors.Is(err, syscall.ENOENT):
		// The keeper ended its desktop meanwhile and took its socket along.
		return
	}
	if err != nil {
		if ctx.Err() != nil {
			err = fmt.Errorf("tunnel: session helper: the desktop of %s did not end: %w", path, ctx.Err())
		}
		c.logger.Warn("a kept desktop without a live session did not end", "socket", path, "error", err)
		return
	}
	c.logger.Info("ended a kept desktop without a live session", "socket", path)
}

// removeStaleDesktopKeeper removes the keeper socket at path, which refused a
// dial. It holds the lock of dir while it dials again and removes, so a keeper
// that took the socket in the meantime keeps it, and it removes nothing after
// ctx ended. removed is false when a keeper listens there now or the socket is
// gone.
func removeStaleDesktopKeeper(ctx context.Context, dir, path string) (removed bool, err error) {
	lock, err := lockDesktopKeeperDir(dir)
	if err != nil {
		return false, err
	}
	defer lock.Close()

	conn, err := dialDesktopKeeper(ctx, path)
	switch {
	case err == nil:
		conn.Close()
		return false, nil
	case errors.Is(err, syscall.ENOENT):
		return false, nil
	case !errors.Is(err, syscall.ECONNREFUSED):
		return false, err
	case ctx.Err() != nil:
		return false, ctx.Err()
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("tunnel: session helper: remove %s: %w", path, err)
	}
	return true, nil
}

// endDesktopKeeper sends the keeper behind conn a LaunchModeDesktopEnd request
// and reads until the keeper closes the connection, which it does once the
// desktop is gone. A keeper writes nothing then, so anything it writes is a
// refusal. ctx bounds the exchange, and conn is closed when it returns.
func endDesktopKeeper(ctx context.Context, conn *net.UnixConn, sessionID string) error {
	defer conn.Close()
	line, err := LaunchRequest{Version: launchRequestVersion, SessionID: sessionID, Mode: LaunchModeDesktopEnd}.line()
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if _, err := conn.Write(line); err != nil {
		return fmt.Errorf("tunnel: session helper: send the end of a kept desktop: %w", err)
	}
	answer, err := io.ReadAll(io.LimitReader(conn, maxLaunchResponseBytes))
	switch {
	case err != nil:
		return fmt.Errorf("tunnel: session helper: wait for the end of a kept desktop: %w", err)
	case len(answer) == 0:
		return nil
	}
	var refusal helperResponse
	if json.Unmarshal(answer, &refusal) != nil || refusal.Error == "" {
		refusal.Error = "malformed response"
	}
	return fmt.Errorf("%w to end a kept desktop: %s", ErrSessionHelperRefused, refusal.Error)
}

// dialDesktopKeeper connects to the keeper socket at path.
func dialDesktopKeeper(ctx context.Context, path string) (*net.UnixConn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("tunnel: session helper: dial %s: %w", path, err)
	}
	return conn.(*net.UnixConn), nil
}

// noDesktopKeeper reports whether err, a dial of a keeper socket that failed,
// says that no keeper listens there: the socket is missing (ENOENT), or a file
// nobody listens on is left behind (ECONNREFUSED).
func noDesktopKeeper(err error) bool {
	return errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED)
}

// lockDesktopKeeperDir takes the exclusive flock of dir, the directory of the
// keeper sockets. A keeper holds it while it takes its socket, and plexd while
// it removes a socket nobody listens on, so neither unlinks a socket the other
// just bound. Closing the returned file lets go of the lock.
func lockDesktopKeeperDir(dir string) (*os.File, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, fmt.Errorf("tunnel: session helper: open %s: %w", dir, err)
	}
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("tunnel: session helper: lock %s: %w", dir, err)
	}
	return f, nil
}

func closeFiles(files []*os.File) {
	for _, f := range files {
		f.Close()
	}
}
