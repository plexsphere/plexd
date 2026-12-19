//go:build linux

package newdesktop

import (
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// startSleepers starts n stand-ins that wait to be killed: the programs a
// desktop's session started in turn. The test reaps them.
func startSleepers(t *testing.T, s *standIns, n int) []*exec.Cmd {
	t.Helper()
	var sleepers []*exec.Cmd
	for range n {
		cmd := exec.Command(s.path(standInSleeper))
		cmd.Env = s.environ()
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})
		sleepers = append(sleepers, cmd)
	}
	return sleepers
}

// expectKilled waits for the sleeper to end and fails unless SIGKILL ended it.
func expectKilled(t *testing.T, sleeper *exec.Cmd) {
	t.Helper()
	waited := make(chan struct{})
	go func() {
		defer close(waited)
		_ = sleeper.Wait()
	}()
	select {
	case <-waited:
	case <-time.After(time.Minute):
		_ = sleeper.Process.Kill()
		<-waited
		t.Fatalf("the process %d of the cgroup outlived Close", sleeper.Process.Pid)
	}
	if ws, ok := sleeper.ProcessState.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
		t.Errorf("the process %d of the cgroup ended with %v, want SIGKILL", sleeper.Process.Pid, sleeper.ProcessState)
	}
}

// The parents of the stand-in for (sd-pam) in TestDesktop_CloseKillsTheCgroup.
const (
	// sdPamOfTheAgent is a child of the test process, the agent, as systemd
	// forks (sd-pam) from the process that becomes the unit's main process.
	sdPamOfTheAgent = "the agent"
	// sdPamOfTheShell is a child of the agent's parent, the shell that is the
	// unit's main process and runs the agent.
	sdPamOfTheShell = "the shell"
	// sdPamOfAnother is a child of another process, as a program of the
	// desktop that calls itself (sd-pam) would be.
	sdPamOfAnother = "another process"
)

// startSdPam starts the stand-in for (sd-pam) as a child of parent, one of
// sdPamOfTheAgent, sdPamOfTheShell and sdPamOfAnother, and returns its process
// id once it calls itself (sd-pam). The command it returns is the stand-in's,
// or that of its parent, which exits as the stand-in ended and takes it along
// when killed.
func startSdPam(t *testing.T, s *standIns, parent string) (*exec.Cmd, int) {
	t.Helper()
	name := standInSdPamParent
	if parent == sdPamOfTheAgent {
		name = standInSdPam
	}
	cmd := exec.Command(s.path(name))
	cmd.Env = s.environ()
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	pid := s.await(t, standInSdPam).PID
	if comm, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm")); err != nil || string(comm) != sdPamName+"\n" {
		t.Fatalf("the stand-in for (sd-pam) calls itself %q, %v; want %s", comm, err, sdPamName)
	}
	return cmd, pid
}

// expectSdPamKilled waits for the parent of a stand-in for (sd-pam) and fails
// unless SIGKILL ended the stand-in.
func expectSdPamKilled(t *testing.T, parent *exec.Cmd) {
	t.Helper()
	waited := make(chan struct{})
	go func() {
		defer close(waited)
		_ = parent.Wait()
	}()
	select {
	case <-waited:
	case <-time.After(time.Minute):
		_ = parent.Process.Kill()
		<-waited
		t.Fatal("the (sd-pam) of another process outlived Close")
	}
	if code := parent.ProcessState.ExitCode(); code != 128+int(syscall.SIGKILL) {
		t.Errorf("the parent of the (sd-pam) of another process ended with %v, want status %d for SIGKILL", parent.ProcessState, 128+int(syscall.SIGKILL))
	}
}

// Close kills every process of the agent's cgroup but the agent, the shell that
// runs it and their (sd-pam), whether the desktop still runs or ended on its
// own, whether its programs take SIGTERM or not, and wherever the host mounts
// the cgroup2 hierarchy. (sd-pam) closes the PAM session of the unit after the
// unit's main process exited; one that another process started is killed.
func TestDesktop_CloseKillsTheCgroup(t *testing.T) {
	for _, tc := range []struct {
		name string
		// session is what the stand-in for the session's program does.
		session string
		// endFirst ends the session's program before Close.
		endFirst bool
		// layout is the host's, cgroup v2 alone when it is empty.
		layout cgroupLayout
		// sdPam is the parent of a process of the cgroup that calls itself
		// (sd-pam), none when it is empty.
		sdPam string
	}{
		{name: "the desktop runs", session: "stay"},
		{name: "the desktop ended on its own", session: "stay", endFirst: true},
		{name: "the session's program ignores SIGTERM", session: "deaf"},
		{name: "a host in systemd's hybrid mode", session: "stay", layout: cgroupHybrid},
		{name: "the agent's (sd-pam) is spared", session: "stay", sdPam: sdPamOfTheAgent},
		{name: "the shell and its (sd-pam) are spared", session: "stay", sdPam: sdPamOfTheShell},
		{name: "a (sd-pam) of another process is killed", session: "stay", sdPam: sdPamOfAnother},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newXFixture(t, "display", tc.session)
			f.opt.stopGrace = 500 * time.Millisecond
			// The agent's parent is the test's own unless a stand-in plays the
			// shell.
			shell := os.Getppid()
			f.opt.parent = func() int { return shell }
			sleepers := startSleepers(t, f.standIns, 2)
			d, err := start(t.Context(), "plexdtest", slog.New(slog.DiscardHandler), f.opt)
			if err != nil {
				t.Fatal(err)
			}
			// The stand-ins record themselves once they took their signals.
			session := f.standIns.await(t, standInSession)
			f.standIns.await(t, standInXvfb)
			// The test process is the agent of the cgroup. The desktop's own
			// programs are left out: Close reaps them, and the kill must not
			// meet a process id that was given out again.
			layout := tc.layout
			if layout.mountinfo == "" {
				layout = cgroupV2Alone
			}
			pids := []int{sleepers[0].Process.Pid, os.Getpid(), sleepers[1].Process.Pid}
			var sdPam *exec.Cmd
			var shellSdPam int
			if tc.sdPam != "" {
				var pid int
				sdPam, pid = startSdPam(t, f.standIns, tc.sdPam)
				pids = append(pids, pid)
				if tc.sdPam == sdPamOfTheShell {
					// The stand-in's parent plays the shell.
					shell, shellSdPam = sdPam.Process.Pid, pid
					pids = append(pids, shell)
				}
			}
			writeCgroupLayout(t, f.opt, layout, pids...)

			if tc.endFirst {
				if err := syscall.Kill(session.PID, syscall.SIGTERM); err != nil {
					t.Fatal(err)
				}
				expectDone(t, d, "the X session plexdtest ended (status 0)")
			}
			if err := d.Close(); err != nil {
				t.Errorf("Close = %v", err)
			}
			for _, sleeper := range sleepers {
				expectKilled(t, sleeper)
			}
			switch tc.sdPam {
			case sdPamOfTheAgent:
				// The kernel sends the real one SIGTERM once the agent exited.
				_ = sdPam.Process.Signal(syscall.SIGTERM)
				_ = sdPam.Wait()
				if ws, ok := sdPam.ProcessState.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
					t.Errorf("the agent's (sd-pam) ended with %v, want the SIGTERM the test sent after Close", sdPam.ProcessState)
				}
			case sdPamOfTheShell:
				// The kernel sends (sd-pam) SIGTERM once the shell exited, and
				// the shell exits after the agent.
				for _, pid := range []int{shell, shellSdPam} {
					if err := syscall.Kill(pid, 0); err != nil {
						t.Errorf("Close killed the process %d of the shell: kill 0 = %v", pid, err)
					}
				}
			case sdPamOfAnother:
				expectSdPamKilled(t, sdPam)
			}
			f.standIns.expectGone(t, standInXvfb)
			f.standIns.expectGone(t, standInSession)
			if files := f.authorityFiles(t); len(files) != 0 {
				t.Errorf("after Close the runtime directory holds %q, want nothing", files)
			}
		})
	}
}

// A cgroup that is not the agent's own scope is not killed: the root cgroup
// holds what no unit holds, and a cgroup the agent cannot find under a mount of
// the cgroup2 hierarchy is not known to be its own. The desktop ends all the
// same.
func TestDesktop_CloseKillsNoCgroupItCannotTell(t *testing.T) {
	scope := "0::" + testScope + "\n"
	for _, tc := range []struct {
		name, cgroup string
		// mountinfo replaces that of a host of cgroup v2 alone when it is
		// set, with %[1]s for testCgroupMount.
		mountinfo string
	}{
		{name: "the root cgroup", cgroup: "0::/\n"},
		{name: "no cgroup2 hierarchy", cgroup: "1:name=systemd:/user.slice\n"},
		// The cgroup lies outside the agent's cgroup namespace, which the
		// mount shows; the path leads out of the mount.
		{name: "a cgroup outside the namespace", cgroup: "0::/.." + testScope + "\n"},
		{name: "no cgroup2 mount", cgroup: scope,
			mountinfo: "25 24 0:22 / %[1]s ro,nosuid,nodev,noexec shared:9 - tmpfs tmpfs ro,mode=755\n" +
				"27 25 0:24 / %[1]s/systemd rw,nosuid,nodev,noexec,relatime shared:11 - cgroup cgroup rw,xattr,name=systemd\n"},
		{name: "a cgroup2 mount of another part of the hierarchy", cgroup: scope,
			mountinfo: "34 24 0:29 /system.slice %[1]s rw,nosuid,nodev,noexec,relatime shared:10 - cgroup2 cgroup2 rw,nsdelegate\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newXFixture(t, "display", "stay")
			sleepers := startSleepers(t, f.standIns, 1)
			pid := []byte(strconv.Itoa(sleepers[0].Process.Pid) + "\n")
			// The scope's cgroup.procs lists the sleeper, the root's does
			// too, and so does the scope's path above the mount, where the
			// path of a cgroup outside the namespace leads. A kill of any of
			// them would end it.
			writeCgroup(t, f.opt, sleepers[0].Process.Pid)
			outside := filepath.Join(testCgroupMount(f.opt), "..", testScope)
			if err := os.MkdirAll(outside, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, dir := range []string{testCgroupMount(f.opt), outside} {
				if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), pid, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(f.opt.procRoot, "self", "cgroup"), []byte(tc.cgroup), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.mountinfo != "" {
				mountinfo := fmt.Sprintf(tc.mountinfo, escapeMountinfo(testCgroupMount(f.opt)))
				if err := os.WriteFile(filepath.Join(f.opt.procRoot, "self", "mountinfo"), []byte(mountinfo), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			d, err := start(t.Context(), "plexdtest", slog.New(slog.DiscardHandler), f.opt)
			if err != nil {
				t.Fatal(err)
			}
			f.standIns.await(t, standInSession)
			if err := d.Close(); err == nil {
				t.Error("Close = nil, want the error of the cgroup")
			}
			if err := syscall.Kill(sleepers[0].Process.Pid, 0); err != nil {
				t.Errorf("a process outside the desktop's cgroup was killed: kill 0 = %v", err)
			}
			select {
			case <-d.Done():
			default:
				t.Error("after Close the desktop has not ended")
			}
			f.standIns.expectGone(t, standInXvfb)
			f.standIns.expectGone(t, standInSession)
			if files := f.authorityFiles(t); len(files) != 0 {
				t.Errorf("after Close the runtime directory holds %q, want nothing", files)
			}
		})
	}
}

// The bounds are those of the issue, and the seams point at the host.
func TestDefaultOptions(t *testing.T) {
	opt := defaultOptions()
	for _, tc := range []struct {
		name      string
		got, want time.Duration
	}{
		{"the wait for Xvfb's display", opt.displayWait, 10 * time.Second},
		{"the run of the session's program", opt.sessionSettle, time.Second},
		{"the wait for GNOME Shell", opt.shellWait, 30 * time.Second},
		{"the wait after SIGTERM", opt.stopGrace, time.Second},
	} {
		if tc.got != tc.want {
			t.Errorf("%s is %v, want %v", tc.name, tc.got, tc.want)
		}
	}
	if opt.procRoot != "/proc" {
		t.Errorf("the cgroup is found through %s, want /proc", opt.procRoot)
	}
	if opt.lookPath == nil || opt.userName == nil || opt.parent == nil || opt.shellPoll <= 0 || opt.killPause <= 0 {
		t.Errorf("defaultOptions = %+v, want every seam set", opt)
	}
}
