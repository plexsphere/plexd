//go:build linux

package gnome

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/godbus/dbus/v5"
)

// testBus is a message bus in the test process. It knows what the package and
// its fake compositor use of a bus daemon: names and their owners, signals by
// the interface and member of a match rule, unicast messages and descriptors.
// TestGNOME_Real runs the same tests on a real dbus-daemon.
type testBus struct {
	listener *net.UnixListener
	address  string

	mu     sync.Mutex
	next   int
	conns  map[string]*testBusConn
	owners map[string]string
}

type testBusConn struct {
	name  string
	conn  *net.UnixConn
	write sync.Mutex
	rules []map[string]string
}

// newTestBus starts a bus that ends with the test and returns its address.
func newTestBus(t *testing.T) string {
	t.Helper()
	return startTestBus(t).address
}

func startTestBus(t *testing.T) *testBus {
	t.Helper()
	// t.TempDir can pass the length a socket's path may have.
	dir, err := os.MkdirTemp("", "plexd-bus")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "bus")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	b := &testBus{
		listener: listener,
		address:  "unix:path=" + path,
		conns:    map[string]*testBusConn{},
		owners:   map[string]string{},
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			wg.Go(func() { b.serve(conn) })
		}
	})
	t.Cleanup(func() {
		b.stop()
		wg.Wait()
		_ = os.RemoveAll(dir)
	})
	return b
}

// stop ends the bus and every connection to it.
func (b *testBus) stop() {
	_ = b.listener.Close()
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.conns {
		_ = c.conn.Close()
	}
}

func (b *testBus) serve(conn *net.UnixConn) {
	defer conn.Close()
	if err := serveAuth(conn); err != nil {
		return
	}
	b.mu.Lock()
	b.next++
	c := &testBusConn{name: ":1." + strconv.Itoa(b.next), conn: conn}
	b.conns[c.name] = c
	b.mu.Unlock()
	for {
		p, err := readPacket(conn)
		if err != nil {
			break
		}
		p.msg.Headers[dbus.FieldSender] = dbus.MakeVariant(c.name)
		b.route(c, p)
		for _, fd := range p.fds {
			_ = syscall.Close(fd)
		}
	}
	b.mu.Lock()
	delete(b.conns, c.name)
	var lost []string
	for name, owner := range b.owners {
		if owner == c.name {
			delete(b.owners, name)
			lost = append(lost, name)
		}
	}
	b.mu.Unlock()
	for _, name := range lost {
		b.ownerChanged(name, c.name, "")
	}
}

// serveAuth lets in whoever offers EXTERNAL, as the daemon does for a process
// of its own user.
func serveAuth(conn *net.UnixConn) error {
	var line []byte
	one := make([]byte, 1)
	for {
		if _, err := io.ReadFull(conn, one); err != nil {
			return err
		}
		if one[0] != '\n' {
			line = append(line, one[0])
			continue
		}
		words := strings.Fields(strings.Trim(string(line), "\x00\r"))
		line = line[:0]
		answer := "ERROR"
		switch {
		case len(words) == 1 && words[0] == "BEGIN":
			return nil
		case len(words) == 1 && words[0] == "AUTH":
			answer = "REJECTED EXTERNAL"
		case len(words) == 2 && words[0] == "AUTH" && words[1] == "EXTERNAL":
			answer = "DATA"
		case len(words) == 1 && words[0] == "DATA":
			answer = "OK 0123456789abcdef0123456789abcdef"
		case len(words) == 1 && words[0] == "NEGOTIATE_UNIX_FD":
			answer = "AGREE_UNIX_FD"
		}
		if _, err := conn.Write([]byte(answer + "\r\n")); err != nil {
			return err
		}
	}
}

// oobReader collects the descriptors that arrive with the bytes.
type oobReader struct {
	conn *net.UnixConn
	fds  []int
}

func (r *oobReader) Read(p []byte) (int, error) {
	oob := make([]byte, 1024)
	n, oobn, _, _, err := r.conn.ReadMsgUnix(p, oob)
	if err == nil && n == 0 && len(p) > 0 {
		err = io.EOF
	}
	messages, _ := syscall.ParseSocketControlMessage(oob[:oobn])
	for _, m := range messages {
		fds, _ := syscall.ParseUnixRights(&m)
		r.fds = append(r.fds, fds...)
	}
	return n, err
}

// packet is a message on its way through the bus. The body passes as it came:
// godbus does not encode a decoded struct the way it was.
type packet struct {
	msg  *dbus.Message
	body []byte
	fds  []int
}

func readPacket(conn *net.UnixConn) (packet, error) {
	r := &oobReader{conn: conn}
	head := make([]byte, 16)
	if _, err := io.ReadFull(r, head); err != nil {
		return packet{}, err
	}
	var order binary.ByteOrder = binary.LittleEndian
	if head[0] == 'B' {
		order = binary.BigEndian
	}
	fields := (order.Uint32(head[12:]) + 7) / 8 * 8
	rest := make([]byte, fields+order.Uint32(head[4:]))
	if _, err := io.ReadFull(r, rest); err != nil {
		return packet{}, err
	}
	msg, err := dbus.DecodeMessageWithFDs(bytes.NewReader(slices.Concat(head, rest)), r.fds)
	return packet{msg: msg, body: rest[fields:], fds: r.fds}, err
}

func (c *testBusConn) send(p packet) {
	header := *p.msg
	header.Body = nil
	var buf bytes.Buffer
	if err := header.EncodeTo(&buf, binary.LittleEndian); err != nil {
		panic(fmt.Sprintf("test bus: encode %v: %v", p.msg, err))
	}
	data := append(buf.Bytes(), p.body...)
	binary.LittleEndian.PutUint32(data[4:], uint32(len(p.body)))
	var oob []byte
	if len(p.fds) > 0 {
		oob = syscall.UnixRights(p.fds...)
	}
	c.write.Lock()
	defer c.write.Unlock()
	// A receiver that is gone is the business of its own goroutine.
	_, _, _ = c.conn.WriteMsgUnix(data, oob, nil)
}

// busMessage is a message of the bus itself, whose arguments are strings or
// one number.
func busMessage(kind dbus.Type, headers map[dbus.HeaderField]dbus.Variant, args ...any) packet {
	msg := &dbus.Message{Type: kind, Headers: headers, Body: args}
	headers[dbus.FieldSender] = dbus.MakeVariant(busName)
	if len(args) > 0 {
		headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(args...))
	}
	var buf bytes.Buffer
	if err := msg.EncodeTo(&buf, binary.LittleEndian); err != nil {
		panic(fmt.Sprintf("test bus: encode %v: %v", msg, err))
	}
	size := int(binary.LittleEndian.Uint32(buf.Bytes()[4:]))
	return packet{msg: msg, body: buf.Bytes()[buf.Len()-size:]}
}

func busReply(msg *dbus.Message, args ...any) packet {
	return busMessage(dbus.TypeMethodReply, map[dbus.HeaderField]dbus.Variant{
		dbus.FieldReplySerial: dbus.MakeVariant(msg.Serial()),
	}, args...)
}

func busError(msg *dbus.Message, name string) packet {
	return busMessage(dbus.TypeError, map[dbus.HeaderField]dbus.Variant{
		dbus.FieldReplySerial: dbus.MakeVariant(msg.Serial()),
		dbus.FieldErrorName:   dbus.MakeVariant(name),
	}, "refused by the test bus")
}

func headerString(msg *dbus.Message, field dbus.HeaderField) string {
	s, _ := msg.Headers[field].Value().(string)
	return s
}

func (b *testBus) route(from *testBusConn, p packet) {
	destination := headerString(p.msg, dbus.FieldDestination)
	switch {
	case destination == busName:
		b.answer(from, p.msg)
	case destination != "":
		b.mu.Lock()
		if owner, ok := b.owners[destination]; ok {
			destination = owner
		}
		to := b.conns[destination]
		b.mu.Unlock()
		if to != nil {
			to.send(p)
		} else if p.msg.Type == dbus.TypeMethodCall && p.msg.Flags&dbus.FlagNoReplyExpected == 0 {
			from.send(busError(p.msg, "org.freedesktop.DBus.Error.ServiceUnknown"))
		}
	case p.msg.Type == dbus.TypeSignal:
		b.broadcast(p)
	}
}

func (b *testBus) broadcast(p packet) {
	b.mu.Lock()
	var to []*testBusConn
	for _, c := range b.conns {
		for _, rule := range c.rules {
			if rule["interface"] == headerString(p.msg, dbus.FieldInterface) &&
				(rule["member"] == "" || rule["member"] == headerString(p.msg, dbus.FieldMember)) {
				to = append(to, c)
				break
			}
		}
	}
	b.mu.Unlock()
	for _, c := range to {
		c.send(p)
	}
}

func (b *testBus) ownerChanged(name, before, after string) {
	b.broadcast(busMessage(dbus.TypeSignal, map[dbus.HeaderField]dbus.Variant{
		dbus.FieldPath:      dbus.MakeVariant(dbus.ObjectPath("/org/freedesktop/DBus")),
		dbus.FieldInterface: dbus.MakeVariant(busName),
		dbus.FieldMember:    dbus.MakeVariant("NameOwnerChanged"),
	}, name, before, after))
}

// answer serves the bus's own methods.
func (b *testBus) answer(from *testBusConn, msg *dbus.Message) {
	var arg string
	if len(msg.Body) > 0 {
		arg, _ = msg.Body[0].(string)
	}
	switch headerString(msg, dbus.FieldMember) {
	case "Hello":
		from.send(busReply(msg, from.name))
	case "AddMatch":
		rule := map[string]string{}
		for _, part := range strings.Split(arg, ",") {
			key, value, _ := strings.Cut(part, "=")
			rule[key] = strings.Trim(value, "'")
		}
		b.mu.Lock()
		from.rules = append(from.rules, rule)
		b.mu.Unlock()
		from.send(busReply(msg))
	case "RequestName":
		b.mu.Lock()
		b.owners[arg] = from.name
		b.mu.Unlock()
		from.send(busReply(msg, uint32(dbus.RequestNameReplyPrimaryOwner)))
		b.ownerChanged(arg, "", from.name)
	case "ReleaseName":
		b.mu.Lock()
		owned := b.owners[arg] == from.name
		if owned {
			delete(b.owners, arg)
		}
		b.mu.Unlock()
		if !owned {
			from.send(busReply(msg, uint32(dbus.ReleaseNameReplyNotOwner)))
			return
		}
		b.ownerChanged(arg, from.name, "")
		from.send(busReply(msg, uint32(dbus.ReleaseNameReplyReleased)))
	case "GetNameOwner":
		b.mu.Lock()
		owner := b.owners[arg]
		b.mu.Unlock()
		if owner == "" {
			from.send(busError(msg, errNameHasNoOwner))
			return
		}
		from.send(busReply(msg, owner))
	default:
		from.send(busError(msg, errUnknownMethod))
	}
}

// silentBus accepts a connection and never says a word.
func silentBus(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "plexd-bus")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "bus")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					t.Errorf("accept: %v", err)
				}
				return
			}
			wg.Go(func() {
				_, _ = io.Copy(io.Discard, conn)
				_ = conn.Close()
			})
		}
	})
	t.Cleanup(func() {
		_ = listener.Close()
		wg.Wait()
		_ = os.RemoveAll(dir)
	})
	return "unix:path=" + path
}
