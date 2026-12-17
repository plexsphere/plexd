//go:build linux && (amd64 || arm64)

package tunnel

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/frame"
)

const (
	// agentStopGrace is how long a screen agent that was told to stop has to
	// release what the viewer holds down and to leave, before it is killed. The
	// half second left of the two that desktop.OpenFramed waits for the helper
	// is for the kill and for the helper's own end.
	agentStopGrace = 1500 * time.Millisecond
	// maxAgentBacklog bounds the messages that wait for an agent. An agent takes
	// input as it comes, so one this far behind hangs.
	maxAgentBacklog = 1 << 20
	// nobodyID is the uid and gid of the card, which shows no screen and so
	// needs nobody's rights.
	nobodyID = 65534
)

// agentLaunch is who a screen agent runs as.
type agentLaunch struct {
	uid, gid uint32
	// runtimeDir is the user's XDG_RUNTIME_DIR.
	runtimeDir string
	// card marks the agent that shows a sentence instead of a screen.
	card bool
}

// agentProcess is a running screen agent and the helper's end of the connection
// on its fd 3.
type agentProcess struct {
	conn desktop.FramedConn
	pid  int
	kill func()
	// exited is closed once the process is gone and was waited for, and status
	// says how it ended from then on.
	exited <-chan struct{}
	status func() string
}

// agentCommand completes cmd, the command line of a screen agent, for launch:
// the user and nothing else of root's rights, an environment of its own, and no
// way to outlive the helper. Neither the session token nor the X cookie is part
// of it, since any user of the node can read a command line.
//
// euid is the helper's own. A helper that is not root can start an agent for its
// own user only, and has no groups or rights to take away.
func agentCommand(cmd *exec.Cmd, launch agentLaunch, euid int) *exec.Cmd {
	cmd.Env = []string{sessionHelperPath, "GOMAXPROCS=2"}
	if launch.runtimeDir != "" {
		cmd.Env = append(cmd.Env,
			"XDG_RUNTIME_DIR="+launch.runtimeDir,
			"DBUS_SESSION_BUS_ADDRESS=unix:path="+launch.runtimeDir+"/bus",
		)
	}
	cmd.Dir = "/"
	// Without a Stdin or Stdout the process gets /dev/null.
	if cmd.Stderr == nil {
		cmd.Stderr = os.Stderr
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGKILL}
	if euid == 0 || !launch.card && int(launch.uid) != euid {
		// The empty list takes root's own groups away.
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: launch.uid, Gid: launch.gid, Groups: []uint32{}}
	}
	return cmd
}

// startAgentProcess starts cmd with one end of a socketpair as its fd 3.
//
// DECISION: the goroutine that starts the process keeps its thread until the
// process is gone. The kernel sends the parent-death signal when the thread that
// created the process ends, and the Go runtime ends threads while the helper
// lives on.
func startAgentProcess(cmd *exec.Cmd) (*agentProcess, error) {
	local, remote, err := newSocketpair()
	if err != nil {
		return nil, err
	}
	conn, err := net.FileConn(local)
	local.Close()
	if err != nil {
		remote.Close()
		return nil, fmt.Errorf("session helper: wrap the socketpair: %w", err)
	}
	cmd.ExtraFiles = []*os.File{remote}

	started := make(chan error, 1)
	exited := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		err := cmd.Start()
		started <- err
		if err != nil {
			return
		}
		_ = cmd.Wait()
		// Anything the process left behind in its group goes with it.
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		close(exited)
	}()
	err = <-started
	remote.Close()
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("session helper: start the screen agent: %w", err)
	}
	return &agentProcess{
		conn:   conn.(*net.UnixConn),
		pid:    cmd.Process.Pid,
		kill:   func() { _ = cmd.Process.Kill() },
		exited: exited,
		status: func() string { return cmd.ProcessState.String() },
	}, nil
}

// helperMessage is one message of package frame on its way through the helper.
type helperMessage struct {
	typ     frame.Type
	payload []byte
}

// agentMessage is what an agent sent: a message, or the error that ended its
// connection.
type agentMessage struct {
	from *screenAgent
	helperMessage
	err error
}

// screenAgent is one agent as the helper runs it. The goroutine of
// desktopHelper.loop owns the plain members.
type screenAgent struct {
	launch agentLaunch
	// session is logind's id of the session on the screen, and card the sentence
	// of a card, which has no session.
	session, card string

	proc    *agentProcess
	started time.Time
	// allowed is true once the person at the screen agreed.
	allowed bool
	// over is true once the agent was told to stop.
	over bool

	stopped chan struct{}
	killer  *time.Timer // set before stopped is closed

	mu      sync.Mutex
	backlog []helperMessage
	waiting int // the bytes in backlog
	wake    chan struct{}
}

// run starts the goroutines of a that end with it.
func (a *screenAgent) run(messages chan<- agentMessage, agents *sync.WaitGroup, logger *slog.Logger) {
	var conn sync.WaitGroup
	conn.Go(func() { a.read(messages) })
	conn.Go(a.write)
	agents.Go(func() {
		<-a.proc.exited
		logger.Info("screen agent exited", "uid", a.launch.uid, "pid", a.proc.pid, "status", a.proc.status())
		// What the agent said last is still to be read, until the helper gives
		// it up.
		<-a.stopped
		a.killer.Stop()
		// A process the agent left outside its group may hold the other end
		// still, and must not keep the helper: closing this end ends the reads
		// and writes that wait for it.
		a.proc.conn.Close()
		conn.Wait()
	})
}

// read hands the agent's messages over, whole ones only. An agent waits with its
// next one until the last was taken: a frame plexd does not take holds it back.
func (a *screenAgent) read(messages chan<- agentMessage) {
	r := bufio.NewReaderSize(a.proc.conn, frame.MaxMessageBytes)
	for {
		t, payload, err := frame.Read(r)
		select {
		case messages <- agentMessage{from: a, helperMessage: helperMessage{typ: t, payload: payload}, err: err}:
		case <-a.stopped:
			err = errAgentStopped
		}
		if err != nil {
			// An agent that still writes must not wait for a reader that left.
			_, _ = io.Copy(io.Discard, r)
			return
		}
	}
}

var errAgentStopped = errors.New("session helper: the screen agent was told to stop")

// write sends what waits for the agent. A write that fails says that the agent
// is gone, which read finds out as well.
func (a *screenAgent) write() {
	w := frame.NewWriter(a.proc.conn)
	for {
		select {
		case <-a.wake:
		case <-a.stopped:
			return
		}
		a.mu.Lock()
		backlog := a.backlog
		a.backlog, a.waiting = nil, 0
		a.mu.Unlock()
		for _, m := range backlog {
			if w.Write(m.typ, m.payload) != nil {
				return
			}
		}
	}
}

// send queues a message for the agent. It never waits, and returns false when
// too much is waiting already.
func (a *screenAgent) send(t frame.Type, payload []byte) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.waiting+len(payload) > maxAgentBacklog {
		return false
	}
	a.backlog = append(a.backlog, helperMessage{typ: t, payload: payload})
	a.waiting += len(payload) + 1
	select {
	case a.wake <- struct{}{}:
	default:
	}
	return true
}

// stop tells the agent to leave and kills it when it does not. It does not wait.
func (a *screenAgent) stop() {
	if a.over {
		return
	}
	a.over = true
	a.killer = time.AfterFunc(agentStopGrace, a.proc.kill)
	close(a.stopped)
	// The agent reads the end of its connection as the stop signal.
	_ = a.proc.conn.CloseWrite()
}
