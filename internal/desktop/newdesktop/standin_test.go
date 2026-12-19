//go:build linux

package newdesktop

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

// The variables that make a copy of the test binary a stand-in for a program
// of a desktop. Which program it stands in for is the name it was started
// under, a link to the test binary; what it does is in the variable of that
// program.
const (
	standInEnv = "PLEXD_TEST_NEWDESKTOP_STANDIN"
	// recordEnv is the directory a stand-in writes its record into.
	recordEnv  = "PLEXD_TEST_NEWDESKTOP_RECORD"
	xvfbEnv    = "PLEXD_TEST_NEWDESKTOP_XVFB"
	sessionEnv = "PLEXD_TEST_NEWDESKTOP_SESSION"
	shellEnv   = "PLEXD_TEST_NEWDESKTOP_SHELL"
)

// The names of the stand-ins.
const (
	standInXvfb    = "Xvfb"
	standInSession = "plexd-test-session"
	standInShell   = "gnome-shell"
	standInSleeper = "plexd-test-sleeper"
	// standInSdPam calls itself (sd-pam), as the process systemd forks for
	// a unit's PAM session does, and waits to be killed.
	standInSdPam = "plexd-test-sd-pam"
	// standInSdPamParent starts standInSdPam and exits as it ended: with its
	// status, or with 128 and the number of the signal that killed it.
	standInSdPamParent = "plexd-test-sd-pam-parent"
)

// sdPamName is the name systemd gives the process that closes a unit's PAM
// session.
const sdPamName = "(sd-pam)"

// init names the stand-in for (sd-pam) as systemd does, with prctl's
// PR_SET_NAME. That names the calling thread, and proc's comm shows the name
// of the main thread, on which only init is sure to run.
func init() {
	if os.Getenv(standInEnv) == "" || filepath.Base(os.Args[0]) != standInSdPam {
		return
	}
	name := []byte(sdPamName + "\x00")
	if err := unix.Prctl(unix.PR_SET_NAME, uintptr(unsafe.Pointer(&name[0])), 0, 0, 0); err != nil {
		standInFail(fmt.Errorf("prctl(PR_SET_NAME): %w", err))
	}
	runtime.KeepAlive(name)
}

// standInDisplay is the display the stand-in for Xvfb offers.
const standInDisplay = 42

// standInRecord is what a stand-in writes down about itself once it is ready
// for a signal.
type standInRecord struct {
	Args []string `json:"args"`
	// Env holds those of recordedEnv that are set.
	Env   map[string]string `json:"env"`
	PID   int               `json:"pid"`
	Stdin string            `json:"stdin"`
}

var recordedEnv = []string{
	"DISPLAY", "XAUTHORITY", "XDG_SESSION_TYPE", "XDG_SESSION_DESKTOP",
	"DESKTOP_SESSION", "XDG_CURRENT_DESKTOP", "DBUS_SESSION_BUS_ADDRESS",
}

// runStandIn is the stand-in a copy of the test binary was started as. It
// exits with syscall.Exit, which skips the second the race detector sleeps at
// an exit.
func runStandIn() {
	switch role := filepath.Base(os.Args[0]); role {
	case standInXvfb:
		standInXServer(os.Getenv(xvfbEnv))
	case standInSession:
		standInProgram(os.Getenv(sessionEnv))
	case standInShell:
		standInGNOMEShell(os.Getenv(shellEnv))
	case standInSleeper:
		standInSleep()
	case standInSdPam:
		standInRecordSelf(standInSdPam)
		standInSleep()
	case standInSdPamParent:
		standInParent()
	}
	standInFail(fmt.Errorf("no stand-in for %q with %v", os.Args[0], os.Environ()))
}

// standInParent starts the stand-in for (sd-pam) as its own child, and exits as
// that ended. The child gets SIGKILL when the parent is killed first.
func standInParent() {
	cmd := exec.Command(filepath.Join(filepath.Dir(os.Args[0]), standInSdPam))
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		standInFail(err)
	}
	_ = cmd.Wait()
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		syscall.Exit(128 + int(ws.Signal()))
	}
	syscall.Exit(cmd.ProcessState.ExitCode())
}

// standInXServer stands in for Xvfb. "display" offers standInDisplay on fd 3,
// "x" writes x there, "silent" writes nothing, and "exit" ends at once with
// status 1. Each but "exit" ends with status 1 on SIGTERM.
func standInXServer(behavior string) {
	term := standInTerm()
	standInRecordSelf(standInXvfb)
	switch behavior {
	case "display":
		standInWriteFD3(strconv.Itoa(standInDisplay) + "\n")
	case "x":
		standInWriteFD3("x\n")
	case "silent":
	case "exit":
		syscall.Exit(1)
	default:
		standInFail(fmt.Errorf("the stand-in for Xvfb: unknown behavior %q", behavior))
	}
	<-term
	syscall.Exit(1)
}

func standInWriteFD3(s string) {
	fd3 := os.NewFile(3, "displayfd")
	if _, err := fd3.WriteString(s); err != nil {
		standInFail(err)
	}
	_ = fd3.Close()
}

// standInProgram stands in for the program of an X session. "stay" runs until
// SIGTERM and ends with status 0, "exit" ends at once with status 3, and
// "deaf" ignores SIGTERM.
func standInProgram(behavior string) {
	switch behavior {
	case "stay":
		term := standInTerm()
		standInRecordSelf(standInSession)
		<-term
		syscall.Exit(0)
	case "exit":
		standInRecordSelf(standInSession)
		syscall.Exit(3)
	case "deaf":
		signal.Ignore(syscall.SIGTERM)
		standInRecordSelf(standInSession)
		standInSleep()
	}
	standInFail(fmt.Errorf("the stand-in for a session: unknown behavior %q", behavior))
}

// standInGNOMEShell stands in for GNOME Shell. "own" owns org.gnome.Shell and
// both names of Mutter on the session bus, "half" the name of RemoteDesktop
// only, "silent" none, and "exit" ends at once with status 1. Each but "exit"
// ends with status 1 on SIGTERM.
func standInGNOMEShell(behavior string) {
	term := standInTerm()
	var names []string
	switch behavior {
	case "own":
		names = []string{shellName, screenCastName, remoteDesktopName}
	case "half":
		names = []string{remoteDesktopName}
	case "silent":
	case "exit":
		standInRecordSelf(standInShell)
		syscall.Exit(1)
	default:
		standInFail(fmt.Errorf("the stand-in for gnome-shell: unknown behavior %q", behavior))
	}
	if len(names) > 0 {
		bus, err := dbus.Connect(os.Getenv("DBUS_SESSION_BUS_ADDRESS"))
		if err != nil {
			standInFail(err)
		}
		for _, name := range names {
			if reply, err := bus.RequestName(name, dbus.NameFlagDoNotQueue); err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
				standInFail(fmt.Errorf("RequestName(%s) = %v, %v", name, reply, err))
			}
		}
	}
	standInRecordSelf(standInShell)
	<-term
	syscall.Exit(1)
}

func standInSleep() {
	for {
		time.Sleep(time.Hour)
	}
}

func standInTerm() <-chan os.Signal {
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM)
	return term
}

// standInRecordSelf writes the record of the stand-in name. A rename makes it
// appear whole.
func standInRecordSelf(name string) {
	record := standInRecord{Args: os.Args[1:], Env: map[string]string{}, PID: os.Getpid()}
	for _, key := range recordedEnv {
		if value, ok := os.LookupEnv(key); ok {
			record.Env[key] = value
		}
	}
	record.Stdin, _ = os.Readlink("/proc/self/fd/0")
	data, err := json.Marshal(record)
	if err != nil {
		standInFail(err)
	}
	dir := os.Getenv(recordEnv)
	tmp := filepath.Join(dir, "."+name)
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		standInFail(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		standInFail(err)
	}
}

func standInFail(err error) {
	fmt.Fprintln(os.Stderr, "stand-in:", err)
	syscall.Exit(2)
}

// standIns are the stand-ins of one test: links to the test binary under the
// names of the programs they stand in for, and the records they write.
type standIns struct {
	bin, records, home string
}

func newStandIns(t *testing.T) *standIns {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The session bus of TestStartGNOME_Guards listens in here, and a socket
	// path holds 107 bytes at most, which t.TempDir can exceed.
	dir, err := os.MkdirTemp("", "nd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	s := &standIns{bin: filepath.Join(dir, "bin"), records: filepath.Join(dir, "records"), home: filepath.Join(dir, "home")}
	for _, d := range []string{s.bin, s.records, s.home} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{standInXvfb, standInSession, standInShell, standInSleeper, standInSdPam, standInSdPamParent} {
		if err := os.Symlink(exe, s.path(name)); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func (s *standIns) path(name string) string { return filepath.Join(s.bin, name) }

// environ returns the environment of an agent whose desktop's programs are the
// stand-ins, with vars added. HOME points away from the user's own profile,
// which the login shell would read.
func (s *standIns) environ(vars ...string) []string {
	return append([]string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + s.home,
		standInEnv + "=1",
		recordEnv + "=" + s.records,
	}, vars...)
}

// recorded returns the record of the stand-in name, and false while it wrote
// none.
func (s *standIns) recorded(t *testing.T, name string) (standInRecord, bool) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(s.records, name))
	if errors.Is(err, fs.ErrNotExist) {
		return standInRecord{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	var record standInRecord
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	return record, true
}

// await waits for the record of the stand-in name.
func (s *standIns) await(t *testing.T, name string) standInRecord {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		if record, ok := s.recorded(t, name); ok {
			return record
		}
		if time.Now().After(deadline) {
			t.Fatalf("the stand-in %s wrote no record", name)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// expectGone fails unless the stand-in name, when it wrote a record, has
// ended and was reaped.
func (s *standIns) expectGone(t *testing.T, name string) {
	t.Helper()
	record, ok := s.recorded(t, name)
	if !ok {
		return
	}
	if err := syscall.Kill(record.PID, 0); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("the stand-in %s (pid %d) is still there: kill 0 = %v", name, record.PID, err)
	}
}

// testOptions returns the options of a start in a test: the agent's
// environment is environ, the programs on its PATH are programs, its user is
// alice, its cgroup a file with the test process alone, and the bounds are
// long enough for a loaded host where a test waits for them to end, and
// short where it waits for them to pass.
func testOptions(t *testing.T, environ []string, programs map[string]string) options {
	t.Helper()
	root := t.TempDir()
	opt := options{
		environ: environ,
		lookPath: func(file string) (string, error) {
			if path, ok := programs[file]; ok {
				return path, nil
			}
			return "", &exec.Error{Name: file, Err: exec.ErrNotFound}
		},
		userName:      func() string { return "alice" },
		procRoot:      filepath.Join(root, "proc"),
		parent:        os.Getppid,
		displayWait:   time.Minute,
		sessionSettle: 100 * time.Millisecond,
		shellWait:     time.Minute,
		shellPoll:     10 * time.Millisecond,
		stopGrace:     10 * time.Second,
		killPause:     time.Millisecond,
	}
	writeCgroup(t, opt, os.Getpid())
	return opt
}

// testScope is the cgroup of the agent in a test.
const testScope = "/user.slice/user-1000.slice/session-7.scope"

// testCgroupMount is where the cgroup hierarchies of a test are mounted: beside
// its proc.
func testCgroupMount(opt options) string {
	return filepath.Join(filepath.Dir(opt.procRoot), "cgroup")
}

// cgroupLayout is how a host mounts its cgroup hierarchies.
type cgroupLayout struct {
	// mountinfo is proc's self/mountinfo, with %[1]s for testCgroupMount
	// written as the kernel escapes it.
	mountinfo string
	// unified is the directory of the cgroup2 hierarchy below
	// testCgroupMount, "" for testCgroupMount itself.
	unified string
	// v1 are the lines of the v1 hierarchies in proc's self/cgroup.
	v1 string
}

var (
	// cgroupV2Alone is a host of cgroup v2 alone; the line of the cgroup2
	// mount is that of an Ubuntu 24.04 host.
	cgroupV2Alone = cgroupLayout{
		mountinfo: "22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n" +
			"24 22 0:22 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw\n" +
			"34 24 0:29 / %[1]s rw,nosuid,nodev,noexec,relatime shared:10 - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot\n",
	}
	// cgroupHybrid is a host in systemd's hybrid mode: a tmpfs holds the v1
	// hierarchies, and the cgroup2 hierarchy is mounted at unified in it.
	cgroupHybrid = cgroupLayout{
		mountinfo: "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n" +
			"25 24 0:22 / %[1]s ro,nosuid,nodev,noexec shared:9 - tmpfs tmpfs ro,mode=755\n" +
			"26 25 0:23 / %[1]s/unified rw,nosuid,nodev,noexec,relatime shared:10 - cgroup2 cgroup2 rw,nsdelegate\n" +
			"27 25 0:24 / %[1]s/systemd rw,nosuid,nodev,noexec,relatime shared:11 - cgroup cgroup rw,xattr,name=systemd\n" +
			"30 25 0:27 / %[1]s/memory rw,nosuid,nodev,noexec,relatime shared:14 - cgroup cgroup rw,memory\n",
		unified: "unified",
		v1:      "12:memory:" + testScope + "\n1:name=systemd:" + testScope + "\n",
	}
)

// escapeMountinfo escapes a path as the kernel writes it in mountinfo.
var escapeMountinfo = strings.NewReplacer(`\`, `\134`, " ", `\040`, "\t", `\011`, "\n", `\012`).Replace

// writeCgroup makes pids the processes of the agent's cgroup, on a host of
// cgroup v2 alone.
func writeCgroup(t *testing.T, opt options, pids ...int) {
	t.Helper()
	writeCgroupLayout(t, opt, cgroupV2Alone, pids...)
}

// writeCgroupLayout makes pids the processes of the agent's cgroup, on a host
// whose hierarchies layout describes. The directory of each in the test's proc
// is a link to its own in the real one, where the kill reads its name and its
// parent. It replaces what an earlier call wrote.
func writeCgroupLayout(t *testing.T, opt options, layout cgroupLayout, pids ...int) {
	t.Helper()
	self := filepath.Join(opt.procRoot, "self")
	mount := testCgroupMount(opt)
	if err := os.RemoveAll(mount); err != nil {
		t.Fatal(err)
	}
	scope := filepath.Join(mount, layout.unified, testScope)
	for _, dir := range []string{self, scope} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(self, "cgroup"), []byte(layout.v1+"0::"+testScope+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mountinfo := fmt.Sprintf(layout.mountinfo, escapeMountinfo(mount))
	if err := os.WriteFile(filepath.Join(self, "mountinfo"), []byte(mountinfo), 0o600); err != nil {
		t.Fatal(err)
	}
	var procs []byte
	for _, pid := range pids {
		procs = strconv.AppendInt(procs, int64(pid), 10)
		procs = append(procs, '\n')
		link := filepath.Join(opt.procRoot, strconv.Itoa(pid))
		if err := os.Remove(link); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("/proc", strconv.Itoa(pid)), link); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(scope, "cgroup.procs"), procs, 0o600); err != nil {
		t.Fatal(err)
	}
}

// writeXSession writes the desktop entry of the X session name into the
// xsessions directory of dataDir.
func writeXSession(t *testing.T, dataDir, name, entry string) {
	t.Helper()
	dir := filepath.Join(dataDir, "xsessions")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".desktop"), []byte(entry), 0o600); err != nil {
		t.Fatal(err)
	}
}
