//go:build unix

package main

import (
	"errors"
	"os/exec"
	"syscall"
	"time"
)

// processTree is a browser's process group: Chrome forks helpers, and
// killing the group kills them with it.
type processTree struct{ pgid int }

// prepareTree makes the process the leader of a new process group.
func prepareTree(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func attachTree(cmd *exec.Cmd) *processTree {
	return &processTree{pgid: cmd.Process.Pid}
}

// kill sends SIGKILL to every process of the group.
func (t *processTree) kill() error {
	if err := syscall.Kill(-t.pgid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return nil
}

// wait waits, at most d, until no process of the group is left.
func (t *processTree) wait(d time.Duration) {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(-t.pgid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (t *processTree) release() {}
