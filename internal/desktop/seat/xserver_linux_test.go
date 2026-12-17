//go:build linux

package seat

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// fakeHost is a machine with the X servers and authority files a test sets.
// The uids are made up, since a test can give no file away.
type fakeHost struct {
	t      *testing.T
	dir    string
	peers  map[string]*unix.Ucred
	owners map[string]uint32 // by the name of the authority file
}

func newFakeHost(t *testing.T) *fakeHost {
	t.Helper()
	h := &fakeHost{t: t, dir: t.TempDir(), peers: map[string]*unix.Ucred{}, owners: map[string]uint32{}}
	for _, dir := range []string{"sockets", "proc", "auth"} {
		if err := os.Mkdir(filepath.Join(h.dir, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func (h *fakeHost) servers() xServers {
	return xServers{
		sockets: filepath.Join(h.dir, "sockets"),
		proc:    filepath.Join(h.dir, "proc"),
		peer: func(_ context.Context, socket string) (*unix.Ucred, error) {
			if cred, ok := h.peers[filepath.Base(socket)]; ok {
				return cred, nil
			}
			return nil, &net.OpError{Op: "dial", Net: "unix", Err: unix.ECONNREFUSED}
		},
		owner: func(info fs.FileInfo) uint32 { return h.owners[info.Name()] },
	}
}

func (h *fakeHost) write(name, data string) string {
	h.t.Helper()
	file := filepath.Join(h.dir, name)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
		h.t.Fatal(err)
	}
	return file
}

// authority writes the authority file name of owner with one entry for every
// display.
func (h *fakeHost) authority(name string, owner uint32, cookie []byte) string {
	h.t.Helper()
	h.owners[name] = owner
	return h.write("auth/"+name, string(authorityEntry(familyLocal, "node1", "", cookieProtocol, cookie)))
}

// fakeXServer is an X server of a fakeHost.
type fakeXServer struct {
	socket string // such as "X0"
	uid    uint32 // effective, which the socket reports
	// ruid is the real uid when it is another one.
	ruid   *uint32
	vt     uint32 // of the controlling terminal
	cgroup string
	args   []string
}

func (h *fakeHost) run(servers ...fakeXServer) {
	h.t.Helper()
	for _, s := range servers {
		pid := 100 + len(h.peers)
		h.write("sockets/"+s.socket, "")
		h.peers[s.socket] = &unix.Ucred{Pid: int32(pid), Uid: s.uid, Gid: s.uid}
		ruid := s.uid
		if s.ruid != nil {
			ruid = *s.ruid
		}
		tty := 0
		if s.vt != 0 {
			tty = 4<<8 | int(s.vt)
		}
		dir := fmt.Sprintf("proc/%d/", pid)
		h.write(dir+"status", fmt.Sprintf("Name:\tXorg\nPid:\t%d\nUid:\t%d\t%d\t%d\t%d\nGid:\t0\t0\t0\t0\n", pid, ruid, s.uid, s.uid, s.uid))
		h.write(dir+"stat", fmt.Sprintf("%d (X) 4 (org) S 1 %d %d %d -1 4194560 0 0\n", pid, pid, pid, tty))
		h.write(dir+"cgroup", "0::"+s.cgroup+"\n")
		h.write(dir+"cmdline", strings.Join(append([]string{"/usr/lib/xorg/Xorg"}, s.args...), "\x00")+"\x00")
	}
}

// aliceOnVT2 is an X session as GDM opens it, whose display logind does not
// know.
func aliceOnVT2() session {
	return session{id: "2", uid: 1000, gid: 1001, name: "alice", kind: typeX11, class: "user",
		state: "active", scope: "session-2.scope", vt: 2}
}

func TestXServers_Find(t *testing.T) {
	const (
		lightdm  = "/system.slice/lightdm.service"
		ofAlice  = "/user.slice/user-1000.slice/session-2.scope"
		ofBob    = "/user.slice/user-1001.slice/session-3.scope"
		inApp    = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-xephyr.scope"
		nothing  = -1
		aliceUID = 1000
		bobUID   = 1001
	)
	alice, bob := uint32(aliceUID), uint32(bobUID)
	tests := []struct {
		name    string
		display string // logind's
		noVT    bool   // the seat has no virtual terminals
		setup   func(h *fakeHost)
		want    int
		cookie  []byte
	}{
		{"known display of root", ":0", false, func(h *fakeHost) {
			h.run(fakeXServer{socket: "X0", cgroup: lightdm, args: []string{":0", "-auth", h.authority("root", 0, cookieOf('r')), "vt2"}})
		}, 0, cookieOf('r')},
		{"known display with a screen", ":12.0", false, func(h *fakeHost) {
			h.run(fakeXServer{socket: "X12", uid: alice, args: []string{"-auth", h.authority("a", alice, cookieOf('a'))}})
		}, 12, cookieOf('a')},
		{"known display, last -auth", "unix:0", false, func(h *fakeHost) {
			h.run(fakeXServer{socket: "X0", uid: alice, args: []string{"-auth", h.authority("old", alice, cookieOf('o')), "-auth", h.authority("new", alice, cookieOf('n'))}})
		}, 0, cookieOf('n')},
		{"known display without -auth", ":0", false, func(h *fakeHost) {
			h.run(fakeXServer{socket: "X0", uid: alice, args: []string{":0", "-auth"}})
		}, 0, nil},
		{"known display, third user's authority file", ":0", false, func(h *fakeHost) {
			h.run(fakeXServer{socket: "X0", uid: alice, args: []string{"-auth", h.authority("b", bob, cookieOf('b'))}})
		}, 0, nil},
		// alice can have logind name the display of bob's session.
		{"known display of another session", ":1", false, func(h *fakeHost) {
			h.run(fakeXServer{socket: "X1", cgroup: lightdm, args: []string{":1", "-auth", h.authority("root", 0, cookieOf('r')), "vt3"}})
		}, 1, nil},
		// alice started it, and names a file only root can read.
		{"setuid server with root's authority file", ":5", false, func(h *fakeHost) {
			h.run(fakeXServer{socket: "X5", ruid: &alice, cgroup: ofAlice, args: []string{":5", "-auth", h.authority("root", 0, cookieOf('r'))}})
		}, 5, nil},
		{"known display, listener of a third user", ":0", false, func(h *fakeHost) {
			h.run(fakeXServer{socket: "X0", uid: bob, args: []string{"vt2"}})
		}, nothing, nil},
		{"known display, setuid server of a third user", ":0", false, func(h *fakeHost) {
			h.run(fakeXServer{socket: "X0", ruid: &bob, args: []string{"vt2"}})
		}, nothing, nil},
		{"known display without a server", ":0", false, func(*fakeHost) {}, nothing, nil},

		{"by scope", "", false, func(h *fakeHost) {
			h.run(
				fakeXServer{socket: "X0", cgroup: ofBob, args: []string{"vt3"}},
				fakeXServer{socket: "X10", uid: alice, cgroup: ofAlice, args: []string{"-displayfd", "3", "-auth", h.authority("a", alice, cookieOf('a'))}})
		}, 10, cookieOf('a')},
		{"by controlling terminal", "", false, func(h *fakeHost) {
			h.run(
				fakeXServer{socket: "X0", cgroup: lightdm, vt: 3},
				fakeXServer{socket: "X1", cgroup: lightdm, vt: 2, args: []string{"-auth", h.authority("root", 0, cookieOf('r'))}})
		}, 1, cookieOf('r')},
		{"by terminal argument", "", false, func(h *fakeHost) {
			h.run(
				fakeXServer{socket: "X0", cgroup: lightdm, args: []string{"vt22"}},
				fakeXServer{socket: "X1", cgroup: lightdm, args: []string{"vt02"}})
		}, 1, nil},
		{"terminal before scope", "", false, func(h *fakeHost) {
			h.run(
				fakeXServer{socket: "X0", uid: alice, cgroup: ofAlice},
				fakeXServer{socket: "X1", uid: alice, cgroup: ofAlice, args: []string{"vt2"}})
		}, 1, nil},
		{"remote display name", "localhost:10.0", false, func(h *fakeHost) {
			h.run(
				fakeXServer{socket: "X0", uid: alice, cgroup: ofAlice},
				fakeXServer{socket: "X10", uid: alice, cgroup: inApp})
		}, 0, nil},
		{"a seat without terminals", "", true, func(h *fakeHost) {
			h.run(
				fakeXServer{socket: "X0", cgroup: lightdm},
				fakeXServer{socket: "X1", uid: alice, cgroup: ofAlice})
		}, 1, nil},
		{"numeric order", "", false, func(h *fakeHost) {
			h.run(
				fakeXServer{socket: "X10", uid: alice, cgroup: ofAlice},
				fakeXServer{socket: "X9", uid: alice, cgroup: ofAlice})
		}, 9, nil},
		{"none of this session", "", false, func(h *fakeHost) {
			h.run(
				fakeXServer{socket: "X0", cgroup: ofBob, args: []string{"vt3"}},
				fakeXServer{socket: "X1", uid: alice, cgroup: inApp},
				// bob claims the terminal of alice.
				fakeXServer{socket: "X2", uid: bob, cgroup: ofBob, args: []string{"vt2"}},
				fakeXServer{socket: "X3", ruid: &bob, cgroup: ofBob, args: []string{"vt2"}},
				fakeXServer{socket: "X04", uid: alice, cgroup: ofAlice},
				fakeXServer{socket: "X-1", uid: alice, cgroup: ofAlice})
			h.write("sockets/X7", "") // left behind
		}, nothing, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newFakeHost(t)
			tt.setup(h)
			s := aliceOnVT2()
			s.display = tt.display
			if tt.noVT {
				s.vt = 0
			}
			got, err := h.servers().find(t.Context(), s)
			if tt.want == nothing {
				if err == nil {
					t.Fatalf("find = :%d, want an error", got.display)
				}
				return
			}
			if err != nil {
				t.Fatalf("find: %v", err)
			}
			if got.display != tt.want || !bytes.Equal(got.cookie, tt.cookie) {
				t.Errorf("find = :%d with cookie %q (%v), want :%d with %q", got.display, got.cookie, got.noCookie, tt.want, tt.cookie)
			}
			if (got.noCookie == nil) != (got.cookie != nil) {
				t.Errorf("cookie %q with reason %v", got.cookie, got.noCookie)
			}
		})
	}
}

// TestXServers_UnreadableProcess covers a server in another pid namespace and
// one that ended: the display stays known, and its cookie is not.
func TestXServers_UnreadableProcess(t *testing.T) {
	for _, pid := range []int32{0, 4711} {
		h := newFakeHost(t)
		h.peers["X0"] = &unix.Ucred{Pid: pid, Uid: 1000}
		h.write("sockets/X0", "")

		s := aliceOnVT2()
		s.display = ":0"
		got, err := h.servers().find(t.Context(), s)
		if err != nil || got.display != 0 || got.cookie != nil || got.noCookie == nil {
			t.Errorf("pid %d: find = %+v, %v, want display 0 without a cookie", pid, got, err)
		}
		s.display = ""
		if _, err := h.servers().find(t.Context(), s); !errors.Is(err, errNoXServer) {
			t.Errorf("pid %d: find without logind's display = %v, want errNoXServer", pid, err)
		}

		h.peers["X0"].Uid = 1001
		s.display = ":0"
		if got, err := h.servers().find(t.Context(), s); err == nil {
			t.Errorf("pid %d: find with a third user's listener = %+v, want an error", pid, got)
		}
	}
}

func TestXServers_NoSocketDirectory(t *testing.T) {
	x := newFakeHost(t).servers()
	x.sockets = filepath.Join(x.sockets, "missing")
	if _, err := x.find(t.Context(), aliceOnVT2()); !errors.Is(err, errNoXServer) {
		t.Errorf("find = %v, want errNoXServer", err)
	}
}

func TestLocalDisplay(t *testing.T) {
	tests := map[string]int{
		":0": 0, ":0.0": 0, ":10": 10, ":10.1": 10, "unix:0": 0, "unix:3.0": 3,
		"": -1, ":": -1, "0": -1, "unix": -1, ":x": -1, ":-1": -1, ":+1": -1, ":00": -1, ":0.": -1, ":0.x": -1,
		":99999999999": -1, "localhost:10.0": -1, "node1/unix:0": -1, "192.0.2.1:0": -1, "wayland-0": -1,
	}
	for name, want := range tests {
		got, ok := localDisplay(name)
		if !ok {
			got = -1
		}
		if got != want {
			t.Errorf("localDisplay(%q) = %d, want %d", name, got, want)
		}
	}
}

func TestProcess_ParseStat(t *testing.T) {
	tests := []struct {
		name string
		stat string
		vt   uint32
		ok   bool
	}{
		{"on tty2", "7 (Xorg) S 1 7 7 1026 -1", 2, true},
		{"on tty63", "7 (Xorg) S 1 7 7 1087 -1", 63, true},
		{"on ttyS0", "7 (Xorg) S 1 7 7 1088 -1", 0, true},
		{"on pts/2", "7 (Xorg) S 1 7 7 34818 -1", 0, true},
		{"no terminal", "7 (Xorg) S 1 7 7 0 -1", 0, true},
		// tty_nr is printed as a signed number.
		{"large device number", "7 (Xorg) S 1 7 7 -1 -1", 0, true},
		{"name with a parenthesis", "7 (a) S 1 7 7 1027) S 1 7 7 1026 -1", 2, true},
		{"torn", "7 (Xorg) S 1", 0, false},
		{"empty", "", 0, false},
		{"no number", "7 (Xorg) S 1 7 7 tty2 -1", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var p process
			if err := p.parseStat(tt.stat); (err == nil) != tt.ok || p.vt != tt.vt {
				t.Errorf("vt = %d, %v, want %d", p.vt, err, tt.vt)
			}
		})
	}
}

func TestProcess_InScope(t *testing.T) {
	s := aliceOnVT2()
	tests := map[string]bool{
		"0::/user.slice/user-1000.slice/session-2.scope\n":                                    true,
		"0::/user.slice/user-1000.slice/session-2.scope/nested\n":                             true,
		"12:pids:/a\n1:name=systemd:/user.slice/user-1000.slice/session-2.scope\n0::/a:b\n":   true,
		"0::/user.slice/user-1000.slice/session-22.scope\n":                                   false,
		"0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-session-2.scope.d/\n": false,
		"0::/\n":               false,
		"session-2.scope":      false,
		"0:session-2.scope:/x": false,
		"":                     false,
	}
	for cgroup, want := range tests {
		var p process
		if err := p.parseCgroup(cgroup); err != nil {
			t.Fatal(err)
		}
		if got := p.inScope(s); got != want {
			t.Errorf("inScope with %q = %v, want %v", cgroup, got, want)
		}
	}
	p := process{cgroups: []string{"/"}}
	if p.inScope(session{}) {
		t.Error("a session without a scope has a process in it")
	}
}

// xServerChildEnv makes the test binary listen on the socket it names, in
// place of an X server, until its standard input ends.
const xServerChildEnv = "PLEXD_TEST_SEAT_XSERVER_CHILD"

func runXServerChild(socket string) {
	l, err := net.Listen("unix", socket)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("listening")
	_, _ = io.Copy(io.Discard, os.Stdin)
	_ = l.Close()
}

// startXServerChild runs a process with an X server's command line that
// listens on the socket of display n in the returned directory.
func startXServerChild(t *testing.T, n int, args ...string) (sockets string) {
	t.Helper()
	// A socket path holds at most 107 bytes, and t.TempDir can be longer.
	sockets, err := os.MkdirTemp("", "x11")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockets) })
	cmd := exec.Command(os.Args[0])
	cmd.Args = append([]string{"/usr/lib/xorg/Xorg"}, args...)
	cmd.Env = append(os.Environ(), xServerChildEnv+"="+filepath.Join(sockets, "X"+strconv.Itoa(n)))
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		if err := cmd.Wait(); err != nil {
			t.Errorf("X server child: %v", err)
		}
	})
	if line, err := io.ReadAll(io.LimitReader(stdout, int64(len("listening\n")))); err != nil || string(line) != "listening\n" {
		t.Fatalf("X server child said %q, %v", line, err)
	}
	return sockets
}

// TestXServers_RunningProcess finds the cookie of a real process through its
// socket, the kernel's credentials and the host's procfs.
func TestXServers_RunningProcess(t *testing.T) {
	file := writeAuthority(t, "7", cookieOf('a'))
	x := newXServers()
	x.sockets = startXServerChild(t, 7, ":7", "-auth", file, "vt2")

	s := aliceOnVT2()
	s.uid = uint32(os.Getuid())
	for _, display := range []string{":7", ""} {
		s.display = display
		got, err := x.find(t.Context(), s)
		if err != nil || got.display != 7 || !bytes.Equal(got.cookie, cookieOf('a')) {
			t.Errorf("find with display %q = %+v, %v, want display 7 with its cookie", display, got, err)
		}
	}

	// A root process may serve every session, so the last check is for a
	// listener with another uid.
	if os.Getuid() == 0 {
		return
	}
	s.uid++
	if got, err := x.find(t.Context(), s); err == nil {
		t.Errorf("find for another user = %+v, want an error", got)
	}
}
