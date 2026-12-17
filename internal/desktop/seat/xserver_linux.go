//go:build linux

package seat

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// errNoXServer reports that no X server belongs to the session.
var errNoXServer = errors.New("no X server runs on the session's terminal or in its scope")

// refusedError reports that the X server of a known display did not take a
// connection.
type refusedError struct {
	display int
	err     error
}

func (e *refusedError) Error() string { return fmt.Sprintf("display :%d: %v", e.display, e.err) }
func (e *refusedError) Unwrap() error { return e.err }

// xServers finds the X server of a session and the cookie that opens it. Its
// members are the seam to the machine, so unit tests need neither an X server
// nor another user's files.
type xServers struct {
	// sockets is the directory of the sockets X servers listen on, and proc
	// is where procfs is mounted.
	sockets string
	proc    string
	// peer connects to a socket and returns who listens on it.
	peer func(ctx context.Context, socket string) (*unix.Ucred, error)
	// owner returns the uid a file belongs to.
	owner func(fs.FileInfo) uint32
}

func newXServers() xServers {
	return xServers{sockets: "/tmp/.X11-unix", proc: "/proc", peer: listenerOf, owner: ownerOf}
}

// listenerOf connects to socket and returns the credentials of the process
// that listens on it. It sends nothing, so the X server never counts the
// connection as a client.
func listenerOf(ctx context.Context, socket string) (*unix.Ucred, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	raw, err := conn.(*net.UnixConn).SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	if credErr != nil {
		return nil, fmt.Errorf("getsockopt SO_PEERCRED: %w", credErr)
	}
	return cred, nil
}

func ownerOf(info fs.FileInfo) uint32 {
	// os.File.Stat fills Sys with it on Linux.
	return info.Sys().(*syscall.Stat_t).Uid
}

// xScreen is the display of a session.
type xScreen struct {
	display int
	// cookie is a secret. Without one, noCookie says why.
	cookie   []byte
	noCookie error
}

// xServer is a running X server.
type xServer struct {
	display int
	process process
	// unknown says why the process could not be read.
	unknown error
}

// find returns the X display of s. logind knows its number when the display
// manager said it. GDM does not, so without one find goes through the sockets
// of the X servers and takes the one that runs for s.
func (x xServers) find(ctx context.Context, s session) (xScreen, error) {
	if n, ok := localDisplay(s.display); ok {
		srv, err := x.server(ctx, n, s.uid)
		if err != nil {
			return xScreen{}, err
		}
		return x.screen(srv, s), nil
	}

	displays, err := x.displays()
	if err != nil {
		return xScreen{}, err
	}
	var inScope *xServer
	for _, n := range displays {
		// A socket left behind, another user's server and one that ended
		// meanwhile are all not the one looked for.
		srv, err := x.server(ctx, n, s.uid)
		if err != nil || srv.unknown != nil {
			continue
		}
		// The terminal decides, because a nested server such as Xephyr is in
		// the scope as well.
		if srv.process.onTerminal(s) {
			return x.screen(srv, s), nil
		}
		if inScope == nil && srv.process.inScope(s) {
			inScope = &srv
		}
	}
	if inScope == nil {
		return xScreen{}, errNoXServer
	}
	return x.screen(*inScope, s), nil
}

// localDisplay returns the number of a display name that stands for a local
// socket, such as ":0", ":0.0" or "unix:0".
func localDisplay(name string) (int, bool) {
	number, ok := strings.CutPrefix(strings.TrimPrefix(name, "unix"), ":")
	if !ok {
		return 0, false
	}
	number, screen, hasScreen := strings.Cut(number, ".")
	if _, err := strconv.ParseUint(screen, 10, 16); hasScreen && err != nil {
		return 0, false
	}
	return displayNumber(number)
}

// displayNumber parses the decimal number of a display without a sign or a
// leading zero, the one way an X server writes it.
func displayNumber(s string) (int, bool) {
	n, err := strconv.ParseUint(s, 10, 31)
	if err != nil || strconv.FormatUint(n, 10) != s {
		return 0, false
	}
	return int(n), true
}

// displays returns the numbers of the displays that have a socket, in order.
func (x xServers) displays() ([]int, error) {
	entries, err := os.ReadDir(x.sockets)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	var displays []int
	for _, entry := range entries {
		number, ok := strings.CutPrefix(entry.Name(), "X")
		if !ok {
			continue
		}
		if n, ok := displayNumber(number); ok {
			displays = append(displays, n)
		}
	}
	slices.Sort(displays)
	return displays, nil
}

// server returns the X server of display n. Any local user can put a socket
// there, so only a server of root or of the session's user counts: the viewer
// would type into whatever another one shows.
func (x xServers) server(ctx context.Context, n int, uid uint32) (xServer, error) {
	cred, err := x.peer(ctx, filepath.Join(x.sockets, "X"+strconv.Itoa(n)))
	if err != nil {
		return xServer{}, &refusedError{display: n, err: err}
	}
	if cred.Uid != 0 && cred.Uid != uid {
		return xServer{}, fmt.Errorf("display :%d: uid %d listens on its socket", n, cred.Uid)
	}
	srv := xServer{display: n}
	srv.process, srv.unknown = x.process(cred.Pid)
	if started := srv.process.uid; srv.unknown == nil && started != 0 && started != uid {
		return xServer{}, fmt.Errorf("display :%d: uid %d started its server", n, started)
	}
	return srv, nil
}

func (x xServers) screen(srv xServer, s session) xScreen {
	cookie, err := x.cookie(srv, s)
	if err != nil {
		err = fmt.Errorf("display :%d: %w", srv.display, err)
	}
	return xScreen{display: srv.display, cookie: cookie, noCookie: err}
}

// cookie returns the cookie that opens srv. It ends up in a process of the
// session's user, who can read that process, so it must be one this user may
// have.
//
// DECISION: the cookie of a server root runs is read only when the server is on
// the session's terminal or in its scope, also where logind names the display.
// logind lets a session's user set that name, and another session's X server
// runs as root too under most display managers.
func (x xServers) cookie(srv xServer, s session) ([]byte, error) {
	p := srv.process
	if srv.unknown != nil {
		return nil, srv.unknown
	}
	if p.uid != s.uid && !p.onTerminal(s) && !p.inScope(s) {
		return nil, errors.New("the X server runs as root and not for this session")
	}
	file, ok := p.authority()
	if !ok {
		return nil, errors.New("the X server's command line names no authority file")
	}
	cookie, err := x.readAuthority(file, srv.display, p.uid, s.uid)
	if err != nil {
		return nil, fmt.Errorf("authority file: %w", err)
	}
	return cookie, nil
}

// process is what procfs says of an X server.
type process struct {
	// uid is the real one. A setuid Xorg runs as root with the command line
	// its user chose, so its effective uid says nothing about that line.
	uid  uint32
	args []string
	// vt is the number of the virtual terminal that controls it, or 0.
	vt uint32
	// cgroups holds its path in each cgroup hierarchy.
	cgroups []string
}

// maxProcFile bounds a read from procfs, where a command line can be several
// megabytes long.
const maxProcFile = 128 << 10

// process reads the process pid. It opens the directory once, so that every
// answer is about one process even when the kernel gives its pid away.
func (x xServers) process(pid int32) (process, error) {
	if pid <= 0 {
		return process{}, errors.New("the X server runs in another pid namespace")
	}
	dir, err := os.OpenRoot(filepath.Join(x.proc, strconv.Itoa(int(pid))))
	if err != nil {
		return process{}, err
	}
	defer func() { _ = dir.Close() }()

	var p process
	for _, file := range []struct {
		name  string
		parse func(string) error
	}{
		{"status", p.parseStatus},
		{"stat", p.parseStat},
		{"cgroup", p.parseCgroup},
		{"cmdline", p.parseCmdline},
	} {
		data, err := readProcFile(dir, file.name)
		if err != nil {
			return process{}, fmt.Errorf("process %d: %w", pid, err)
		}
		if err := file.parse(string(data)); err != nil {
			return process{}, fmt.Errorf("process %d: %s: %w", pid, file.name, err)
		}
	}
	return p, nil
}

func readProcFile(dir *os.Root, name string) ([]byte, error) {
	f, err := dir.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, maxProcFile))
}

func (p *process) parseStatus(data string) error {
	for line := range strings.Lines(data) {
		rest, ok := strings.CutPrefix(line, "Uid:")
		if !ok {
			continue
		}
		// Real, effective, saved and file system uid.
		fields := strings.Fields(rest)
		if len(fields) != 4 {
			break
		}
		uid, err := strconv.ParseUint(fields[0], 10, 32)
		if err != nil {
			return err
		}
		p.uid = uint32(uid)
		return nil
	}
	return errors.New("no uid")
}

// ttyMajor is the major device number of the virtual terminals. Minor 0 is
// whichever is in front, and minors from 64 on are serial ports.
const (
	ttyMajor = 4
	maxVT    = 63
)

func (p *process) parseStat(data string) error {
	// The second field is the name of the program in parentheses and can hold
	// any character. Behind it come state, parent, group, session, terminal.
	fields := strings.Fields(data[strings.LastIndexByte(data, ')')+1:])
	if len(fields) < 5 {
		return errors.New("no terminal")
	}
	number, err := strconv.ParseInt(fields[4], 10, 64)
	if err != nil {
		return err
	}
	device := uint64(uint32(number))
	if minor := unix.Minor(device); unix.Major(device) == ttyMajor && minor <= maxVT {
		p.vt = minor
	}
	return nil
}

func (p *process) parseCgroup(data string) error {
	for line := range strings.Lines(data) {
		// hierarchy:controllers:path
		if fields := strings.SplitN(strings.TrimSuffix(line, "\n"), ":", 3); len(fields) == 3 {
			p.cgroups = append(p.cgroups, fields[2])
		}
	}
	return nil
}

func (p *process) parseCmdline(data string) error {
	p.args = strings.Split(strings.TrimSuffix(data, "\x00"), "\x00")
	return nil
}

// onTerminal reports whether the process runs on the virtual terminal of s:
// the one that controls it, or the one its command line names, as Xorg leaves
// its terminal unless it was told to keep it.
func (p process) onTerminal(s session) bool {
	if s.vt == 0 {
		return false
	}
	if p.vt == s.vt {
		return true
	}
	for _, arg := range p.args {
		if number, ok := strings.CutPrefix(arg, "vt"); ok {
			if n, err := strconv.ParseUint(number, 10, 32); err == nil && uint32(n) == s.vt {
				return true
			}
		}
	}
	return false
}

// inScope reports whether the process is in the systemd scope of s.
func (p process) inScope(s session) bool {
	if s.scope == "" {
		return false
	}
	for _, cgroup := range p.cgroups {
		if slices.Contains(strings.Split(path.Clean(cgroup), "/"), s.scope) {
			return true
		}
	}
	return false
}

// authority returns the path behind the last -auth of the command line, which
// is the one an X server uses.
func (p process) authority() (string, bool) {
	for i := len(p.args) - 2; i > 0; i-- {
		if p.args[i] == "-auth" {
			return p.args[i+1], true
		}
	}
	return "", false
}
