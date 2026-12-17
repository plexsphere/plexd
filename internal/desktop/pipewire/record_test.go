//go:build linux

package pipewire

import (
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

// A recorded exchange is a text file with one message per line: who sent it,
// the object, the opcode, the descriptors that came with it, and the arguments
// in hexadecimal digits. A line name=value gives a number the exchange
// depends on, such as the source node, and a line that starts with # is a
// comment. TestPipeWire_Real writes one, and TestPipeWire plays it back.

const (
	fromDaemon = "daemon"
	fromClient = "client"
)

type recordedMessage struct {
	from        string
	object      uint32
	opcode      uint8
	descriptors []string
	payload     []byte
}

func (m recordedMessage) String() string {
	descriptors := "-"
	if len(m.descriptors) > 0 {
		descriptors = strings.Join(m.descriptors, ",")
	}
	return fmt.Sprintf("%s %d %d %s %s", m.from, m.object, m.opcode, descriptors, hex.EncodeToString(m.payload))
}

// readRecording returns the messages of a recorded exchange, and the values
// its header lines give.
func readRecording(t testing.TB, path string) ([]recordedMessage, map[string]uint32) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var messages []recordedMessage
	header := make(map[string]uint32)
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if name, number, ok := strings.Cut(line, "="); ok {
			var v uint32
			if _, err := fmt.Sscan(number, &v); err != nil {
				t.Fatalf("%s: %q: %v", path, line, err)
			}
			header[name] = v
			continue
		}
		var m recordedMessage
		var descriptors, payload string
		if _, err := fmt.Sscan(line, &m.from, &m.object, &m.opcode, &descriptors, &payload); err != nil {
			t.Fatalf("%s: %.80q: %v", path, line, err)
		}
		if descriptors != "-" {
			m.descriptors = strings.Split(descriptors, ",")
		}
		if m.payload, err = hex.DecodeString(payload); err != nil {
			t.Fatalf("%s: %.80q: %v", path, line, err)
		}
		messages = append(messages, m)
	}
	return messages, header
}

// sendWithDescriptors writes one message as the daemon does.
func sendWithDescriptors(socket *net.UnixConn, object uint32, opcode uint8, payload []byte, fds ...int) error {
	b := appendWords(nil, object, uint32(opcode)<<24|uint32(len(payload)), 0, uint32(len(fds)))
	var rights []byte
	if len(fds) > 0 {
		rights = unix.UnixRights(fds...)
	}
	_, _, err := socket.WriteMsgUnix(append(b, payload...), rights, nil)
	return err
}

// socketPair returns the two ends of a connected Unix socket.
func socketPair(t *testing.T) (a, b *net.UnixConn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	var ends [2]*net.UnixConn
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "socketpair")
		c, err := net.FileConn(f)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		ends[i] = c.(*net.UnixConn)
		t.Cleanup(func() { _ = c.Close() })
	}
	return ends[0], ends[1]
}

// recorder passes messages between a client and a daemon and writes them down
// in the order in which one caused the other.
type recorder struct {
	passing sync.WaitGroup
	mu      sync.Mutex
	lines   []string
}

// between returns a socket for the client that leads to daemon.
func (r *recorder) between(t *testing.T, daemon *net.UnixConn) *net.UnixConn {
	t.Helper()
	client, middle := socketPair(t)
	r.passing.Go(func() { r.pass(fromClient, newConn(middle), daemon) })
	r.passing.Go(func() { r.pass(fromDaemon, newConn(daemon), middle) })
	return client
}

func (r *recorder) pass(from string, source *conn, target *net.UnixConn) {
	defer func() { _ = target.Close() }()
	defer source.close()
	for {
		m, err := source.read()
		if err != nil {
			return
		}
		r.write(recordedMessage{from: from, object: m.object, opcode: m.opcode, descriptors: describe(m.fds), payload: m.payload}.String())
		err = sendWithDescriptors(target, m.object, m.opcode, m.payload, m.fds...)
		m.release()
		if err != nil {
			return
		}
	}
}

func (r *recorder) write(line string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, line)
}

func (r *recorder) save(path string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	_, err = io.WriteString(f, strings.Join(r.lines, "\n")+"\n")
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

// describe says what each descriptor is, which is all a recording keeps of it:
// an eventfd, or a file in memory with its size.
func describe(fds []int) []string {
	var kinds []string
	for _, fd := range fds {
		var st unix.Stat_t
		target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
		switch {
		case err != nil || unix.Fstat(fd, &st) != nil:
			kinds = append(kinds, "unknown")
		case strings.Contains(target, "eventfd"):
			kinds = append(kinds, "eventfd")
		default:
			kinds = append(kinds, fmt.Sprintf("memfd:%d", st.Size))
		}
	}
	return kinds
}
