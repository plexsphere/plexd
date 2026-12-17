//go:build linux

package pipewire

import (
	"errors"
	"fmt"
	"io"
	"net"

	"golang.org/x/sys/unix"
)

const (
	messageHeaderBytes = 16
	// maxPayloadBytes bounds one message. Those of this client's two objects
	// stay far below it; the header could announce 16 MiB.
	maxPayloadBytes = 1 << 20
	// maxDescriptors is the most the kernel passes in one read, and more than
	// the daemon ever has on the way.
	maxDescriptors = 253
)

var (
	errTooLarge          = errors.New("message exceeds its size limit")
	errMissingDescriptor = errors.New("a descriptor is missing")
)

// message is one message: the object it is for, or from, what it asks of it,
// and its arguments.
type message struct {
	object  uint32
	opcode  uint8
	payload []byte
	// fds are the descriptors that came with it, -1 where one was taken.
	fds []int
}

// take hands out the descriptor with the index the message names. The caller
// owns it. Arguments name descriptors by index because they arrive in an order
// of their own.
func (m *message) take(index int64) (int, error) {
	if index < 0 || index >= int64(len(m.fds)) || m.fds[index] < 0 {
		return -1, fmt.Errorf("%w: number %d of %d", errMissingDescriptor, index, len(m.fds))
	}
	fd := m.fds[index]
	m.fds[index] = -1
	return fd, nil
}

// release closes the descriptors nobody took.
func (m *message) release() {
	closeAll(m.fds)
	m.fds = nil
}

func closeAll(fds []int) {
	for _, fd := range fds {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}
}

// conn frames messages on the daemon's socket. One goroutine reads and writes;
// closing the socket from another unblocks it.
type conn struct {
	socket *net.UnixConn
	// sequence numbers the messages sent.
	sequence uint32
	// data and fds arrived and belong to no message yet.
	data []byte
	fds  []int

	buffer  []byte
	control []byte
}

func newConn(socket *net.UnixConn) *conn {
	return &conn{
		socket:  socket,
		buffer:  make([]byte, 32<<10),
		control: make([]byte, unix.CmsgSpace(4*maxDescriptors)),
	}
}

// read returns the next message. The caller releases it.
func (c *conn) read() (*message, error) {
	for {
		m, err := c.parse()
		if m != nil || err != nil {
			return m, err
		}
		if err := c.fill(); err != nil {
			// The kernel reports a reset when the daemon closed with a message
			// of this client unread.
			if !errors.Is(err, io.EOF) && !errors.Is(err, unix.ECONNRESET) {
				return nil, fmt.Errorf("read: %w", err)
			}
			if len(c.data) > 0 {
				return nil, fmt.Errorf("the daemon closed the connection inside a message: %w", io.ErrUnexpectedEOF)
			}
			return nil, fmt.Errorf("the daemon closed the connection: %w", io.EOF)
		}
	}
}

// parse takes one message off the data that arrived, or returns nil when it is
// not complete.
func (c *conn) parse() (*message, error) {
	if len(c.data) < messageHeaderBytes {
		return nil, nil
	}
	size, count := order.Uint32(c.data[4:])&0xffffff, order.Uint32(c.data[12:])
	if size > maxPayloadBytes {
		return nil, fmt.Errorf("%w: %d bytes", errTooLarge, size)
	}
	end := messageHeaderBytes + int(size)
	if len(c.data) < end {
		return nil, nil
	}
	// The kernel delivers descriptors with the first byte of the write they
	// were sent with, so a complete message has all of its own.
	if uint64(count) > uint64(len(c.fds)) {
		return nil, fmt.Errorf("%w: the message has %d and %d arrived", errMissingDescriptor, count, len(c.fds))
	}
	m := &message{
		object:  order.Uint32(c.data),
		opcode:  uint8(order.Uint32(c.data[4:]) >> 24),
		payload: c.data[messageHeaderBytes:end],
		fds:     c.fds[:count],
	}
	// What arrives next is appended behind the message, never over it.
	c.data, c.fds = c.data[end:], c.fds[count:]
	return m, nil
}

func (c *conn) fill() error {
	n, controlBytes, flags, _, err := c.socket.ReadMsgUnix(c.buffer, c.control)
	if err != nil {
		return err
	}
	// Go receives descriptors close-on-exec.
	received, err := parseRights(c.control[:controlBytes])
	c.fds = append(c.fds, received...)
	if err != nil {
		return err
	}
	if flags&unix.MSG_CTRUNC != 0 {
		return fmt.Errorf("%w: the kernel could not pass all of them", errMissingDescriptor)
	}
	if len(c.fds) > maxDescriptors {
		return fmt.Errorf("%d descriptors wait for a message", len(c.fds))
	}
	if n == 0 {
		return io.EOF
	}
	c.data = append(c.data, c.buffer[:n]...)
	return nil
}

// parseRights returns every descriptor it finds, also with an error, so that
// none is lost open.
func parseRights(control []byte) ([]int, error) {
	if len(control) == 0 {
		return nil, nil
	}
	messages, err := unix.ParseSocketControlMessage(control)
	if err != nil {
		return nil, fmt.Errorf("control message: %w", err)
	}
	var fds []int
	for i := range messages {
		if messages[i].Header.Level != unix.SOL_SOCKET || messages[i].Header.Type != unix.SCM_RIGHTS {
			continue
		}
		rights, err := unix.ParseUnixRights(&messages[i])
		if err != nil {
			return fds, fmt.Errorf("control message: %w", err)
		}
		fds = append(fds, rights...)
	}
	return fds, nil
}

func (c *conn) write(object uint32, opcode uint8, payload []byte) error {
	b := appendWords(nil, object, uint32(opcode)<<24|uint32(len(payload)), c.sequence, 0)
	c.sequence++
	// A daemon that hung up may have said why before. The next read finds that,
	// and the end of the connection behind it.
	if _, err := c.socket.Write(append(b, payload...)); err != nil && !errors.Is(err, unix.EPIPE) {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}

// close closes the socket and the descriptors no message claimed.
func (c *conn) close() {
	_ = c.socket.Close()
	closeAll(c.fds)
	c.fds = nil
}
