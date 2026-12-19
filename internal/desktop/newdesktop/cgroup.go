//go:build linux

package newdesktop

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// killPasses bounds the passes of the kill of the cgroup. A process that forks
// while it is killed leaves a child the next pass finds.
const killPasses = 3

// sdPam is the name of the process systemd forks from a unit's main process
// for the unit's PAM session.
const sdPam = "(sd-pam)"

// killCgroup sends SIGKILL to every process of the agent's cgroup but the
// agent, its parent and their (sd-pam). The agent runs in the scope of its
// logind session, which holds the unit's main process, the shell that runs the
// agent, the (sd-pam) systemd forked from the shell, what the desktop started,
// and what that started in turn.
//
// (sd-pam) calls pam_close_session once the shell exited, when the kernel sends
// it SIGTERM as its parent's death signal, and the shell exits after the agent.
// Killed with the desktop, either would leave the PAM session open: no close in
// the journal and the audit log, no close step of a session module such as
// pam_mount. The end of (sd-pam) also ends the logind session, and on a host
// with KillUserProcesses=yes logind then stops the scope, the agent included,
// before the agent sent its last message. Only a process of that name whose
// parent is the shell or the agent is spared: a program of the desktop may call
// itself (sd-pam) too. The keeper's kill of the unit ends whatever is left
// after the agent exited.
func (d *Desktop) killCgroup() error {
	procs, err := d.cgroupProcs()
	if err != nil {
		return err
	}
	self, parent := os.Getpid(), d.opt.parent()
	for pass := range killPasses {
		if pass > 0 {
			time.Sleep(d.opt.killPause)
		}
		pids, err := readPIDs(procs)
		if err != nil {
			return err
		}
		killed := 0
		for _, pid := range pids {
			if pid == self || pid == parent || d.isSdPam(pid, self) || d.isSdPam(pid, parent) {
				continue
			}
			// A process that ended since the read is gone already.
			_ = syscall.Kill(pid, syscall.SIGKILL)
			killed++
		}
		if killed == 0 {
			return nil
		}
	}
	return nil
}

// isSdPam reports whether the process pid is called (sd-pam) and is a child of
// the process of. A process whose stat cannot be read is not.
func (d *Desktop) isSdPam(pid, of int) bool {
	data, err := os.ReadFile(filepath.Join(d.opt.procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return false
	}
	name, parent, ok := parseStat(data)
	return ok && name == sdPam && parent == of
}

// parseStat returns the name of a process and its parent's process id from its
// stat in proc: the process id, the name in parentheses, the state and the
// parent's id lead the line. The name may hold parentheses and spaces itself,
// so it ends at the last closing parenthesis.
func parseStat(data []byte) (name string, parent int, ok bool) {
	s := string(data)
	open, end := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if open < 0 || end < open {
		return "", 0, false
	}
	fields := strings.Fields(s[end+1:])
	if len(fields) < 2 {
		return "", 0, false
	}
	parent, err := strconv.Atoi(fields[1])
	if err != nil {
		return "", 0, false
	}
	return s[open+1 : end], parent, true
}

// cgroupProcs returns the path of the cgroup.procs file of the agent's own
// cgroup. Its path in the cgroup2 hierarchy is the line of that hierarchy in
// proc's self/cgroup, and proc's self/mountinfo says where the hierarchy is
// mounted: at /sys/fs/cgroup on a host of cgroup v2 alone, at
// /sys/fs/cgroup/unified on one in systemd's hybrid mode.
func (d *Desktop) cgroupProcs() (string, error) {
	self := filepath.Join(d.opt.procRoot, "self")
	data, err := os.ReadFile(filepath.Join(self, "cgroup"))
	if err != nil {
		return "", fmt.Errorf("desktop: new desktop: find the agent's cgroup: %w", err)
	}
	path, err := ownCgroup(data)
	if err != nil {
		return "", err
	}
	mountinfo, err := os.ReadFile(filepath.Join(self, "mountinfo"))
	if err != nil {
		return "", fmt.Errorf("desktop: new desktop: find the cgroup2 hierarchy: %w", err)
	}
	dir, ok := cgroup2Dir(mountinfo, path)
	if !ok {
		return "", fmt.Errorf("desktop: new desktop: no cgroup2 mount holds the agent's cgroup %q", path)
	}
	return filepath.Join(dir, "cgroup.procs"), nil
}

// ownCgroup returns the path of the agent's cgroup in the cgroup2 hierarchy
// from proc's self/cgroup.
func ownCgroup(data []byte) (string, error) {
	for line := range strings.Lines(string(data)) {
		path, ok := strings.CutPrefix(strings.TrimSpace(line), "0::")
		if !ok {
			continue
		}
		// The root cgroup holds what no unit holds, not a desktop. A path
		// that is not clean, with .. in it, names a cgroup outside the
		// agent's cgroup namespace.
		if !strings.HasPrefix(path, "/") || path == "/" || filepath.Clean(path) != path {
			return "", fmt.Errorf("desktop: new desktop: the agent runs in the cgroup %q, which is no session's", path)
		}
		return path, nil
	}
	return "", errors.New("desktop: new desktop: find the agent's cgroup: no cgroup2 hierarchy")
}

// cgroup2Dir returns the directory of the cgroup path under the first mount of
// the cgroup2 hierarchy in mountinfo whose root holds it, and whether there is
// one. A line of mountinfo holds the mount's id, its parent's, the device, the
// root, the mount point, the options, optional fields and a lone "-", then the
// type of the file system, its source and its options.
func cgroup2Dir(mountinfo []byte, path string) (string, bool) {
	for line := range strings.Lines(string(mountinfo)) {
		fields := strings.Fields(line)
		if len(fields) < 7 {
			continue
		}
		// The separator comes after the six fields every line has, and three
		// follow it.
		sep := 6 + slices.Index(fields[6:], "-")
		if sep < 6 || len(fields) < sep+4 || fields[sep+1] != "cgroup2" {
			continue
		}
		root, mountPoint := unescapeMountinfo(fields[3]), unescapeMountinfo(fields[4])
		if !filepath.IsAbs(mountPoint) {
			continue
		}
		if rel, ok := cgroupBelow(root, path); ok {
			return filepath.Join(mountPoint, rel), true
		}
	}
	return "", false
}

// cgroupBelow returns the path of the cgroup path relative to root, the cgroup
// a mount of the hierarchy shows at its mount point, and whether root holds it.
func cgroupBelow(root, path string) (string, bool) {
	switch root {
	case "/":
		return path, true
	case path:
		return "/", true
	}
	rest, ok := strings.CutPrefix(path, root+"/")
	return "/" + rest, ok
}

// unescapeMountinfo undoes the escapes of a path in mountinfo: the kernel
// writes a space, a tab, a newline and a backslash as a backslash and three
// octal digits.
func unescapeMountinfo(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// readPIDs reads the process ids of a cgroup.procs file.
func readPIDs(path string) ([]int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("desktop: new desktop: read the agent's cgroup: %w", err)
	}
	var pids []int
	lines := bufio.NewScanner(bytes.NewReader(data))
	for lines.Scan() {
		if pid, err := strconv.Atoi(strings.TrimSpace(lines.Text())); err == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}
