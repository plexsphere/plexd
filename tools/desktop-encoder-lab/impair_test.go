package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"runtime"
	"testing"
	"time"
)

func TestImpairedConn_DropsAndDelays(t *testing.T) {
	const (
		delay = 50 * time.Millisecond
		loss  = 0.02
		seed  = 288
	)
	t.Run("wrapped side writes", func(t *testing.T) {
		wrapped := newImpairedConn(impairTestUDP(t), delay, loss, seed)
		closeImpairedOnCleanup(t, wrapped)
		plain := impairTestUDP(t)
		checkImpairedPath(t, wrapped, plain, delay, impairedDrops(seed, impairedWriteStream, loss))
	})
	t.Run("wrapped side reads", func(t *testing.T) {
		wrapped := newImpairedConn(impairTestUDP(t), delay, loss, seed)
		closeImpairedOnCleanup(t, wrapped)
		plain := impairTestUDP(t)
		checkImpairedPath(t, plain, wrapped, delay, impairedDrops(seed, impairedReadStream, loss))
	})
}

// impairTestDatagrams is how many datagrams checkImpairedPath sends. It
// sends them in bursts of impairTestBurst with a pause of
// impairTestPause between, about 12 per millisecond, so that a receiver
// that stalls for tens of milliseconds still finds room in its socket
// buffer: loopback then loses nothing, and every loss is the impairment's.
const (
	impairTestDatagrams = 10_000
	impairTestBurst     = 25
	impairTestPause     = 2 * time.Millisecond
)

// checkImpairedPath sends impairTestDatagrams datagrams from one socket to
// the other, each carrying its number and its send time, and checks that
// between 1 % and 3 % are lost, that none arrives earlier than delay after
// its write, and that exactly the datagrams the generator dropped are
// missing, in order.
func checkImpairedPath(t *testing.T, from, to net.PacketConn, delay time.Duration, dropped []bool) {
	t.Helper()
	var want []uint32
	for seq, d := range dropped {
		if !d {
			want = append(want, uint32(seq))
		}
	}

	start := time.Now()
	sent := make(chan struct{})
	var sendErr error
	go func() {
		defer close(sent)
		var b [12]byte
		for seq := range impairTestDatagrams {
			if seq > 0 && seq%impairTestBurst == 0 {
				time.Sleep(impairTestPause)
			}
			binary.BigEndian.PutUint32(b[0:], uint32(seq))
			binary.BigEndian.PutUint64(b[4:], uint64(time.Since(start)))
			if _, err := from.WriteTo(b[:], to.LocalAddr()); err != nil {
				sendErr = fmt.Errorf("write datagram %d: %w", seq, err)
				return
			}
		}
	}()

	// Read until nothing has arrived for ten times the delay after the
	// last write, so that a datagram that should have been dropped counts.
	var got []uint32
	var early int
	var firstEarly string
	buf := make([]byte, 64)
read:
	for {
		if err := to.SetReadDeadline(time.Now().Add(10 * delay)); err != nil {
			t.Fatal(err)
		}
		n, _, err := to.ReadFrom(buf)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			select {
			case <-sent:
				break read
			default:
				continue
			}
		}
		if err != nil {
			t.Fatalf("read after %d datagrams: %v", len(got), err)
		}
		arrived := time.Since(start)
		if n != 12 {
			t.Fatalf("read a datagram of %d bytes, want 12", n)
		}
		seq := binary.BigEndian.Uint32(buf[0:])
		if after := arrived - time.Duration(binary.BigEndian.Uint64(buf[4:])); after < delay {
			if early == 0 {
				firstEarly = fmt.Sprintf("datagram %d arrived %v after its write", seq, after)
			}
			early++
		}
		got = append(got, seq)
	}
	if sendErr != nil {
		t.Fatal(sendErr)
	}

	if early > 0 {
		t.Errorf("%d datagrams arrived earlier than %v after their write; first: %s", early, delay, firstEarly)
	}
	lost := impairTestDatagrams - len(got)
	if share := float64(lost) / impairTestDatagrams; share < 0.01 || share > 0.03 {
		t.Errorf("%d of %d datagrams lost (%.2f %%), want 1 %% to 3 %%", lost, impairTestDatagrams, 100*share)
	}
	// The datagrams that arrived are exactly those the generator kept, in
	// order: one it kept that did not arrive was lost by loopback, and the
	// share above would count more than the impairment.
	for i := range min(len(got), len(want)) {
		if got[i] != want[i] {
			t.Fatalf("arrival %d is datagram %d, want %d, the next one the generator kept", i, got[i], want[i])
		}
	}
	if len(got) != len(want) {
		t.Fatalf("%d datagrams arrived, want the %d the generator kept", len(got), len(want))
	}
}

// impairedDrops replays the generator of one direction: which of the
// first impairTestDatagrams datagrams it drops.
func impairedDrops(seed, stream uint64, loss float64) []bool {
	r := rand.New(rand.NewPCG(seed, stream))
	dropped := make([]bool, impairTestDatagrams)
	for i := range dropped {
		dropped[i] = r.Float64() < loss
	}
	return dropped
}

func TestImpairedConn_ReadDeadline(t *testing.T) {
	const delay = 200 * time.Millisecond
	c := newImpairedConn(impairTestUDP(t), delay, 0, 288)
	closeImpairedOnCleanup(t, c)
	plain := impairTestUDP(t)
	buf := make([]byte, 64)

	if err := c.SetDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) || !os.IsTimeout(err) {
		t.Errorf("ReadFrom after a past SetDeadline: %v, want a timeout", err)
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}

	// A datagram that arrives before the deadline but is due after it.
	if _, err := plain.WriteTo([]byte("late"), c.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if err := c.SetReadDeadline(time.Now().Add(delay / 4)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("ReadFrom of a datagram due after the deadline: %v, want a timeout", err)
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	n, addr, err := c.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "late" || addr.String() != plain.LocalAddr().String() {
		t.Errorf("ReadFrom = %q from %v, want %q from %v", buf[:n], addr, "late", plain.LocalAddr())
	}

	// A deadline set while ReadFrom waits ends the wait.
	read := make(chan error, 1)
	go func() {
		_, _, err := c.ReadFrom(make([]byte, 64))
		read <- err
	}()
	time.Sleep(delay / 4)
	if err := c.SetReadDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-read:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("waiting ReadFrom after SetReadDeadline: %v, want a timeout", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadFrom still waits 5 s after its deadline")
	}
}

func TestImpairedConn_CloseEndsReadsAndGoroutines(t *testing.T) {
	c := newImpairedConn(impairTestUDP(t), time.Hour, 0, 288)
	plain := impairTestUDP(t)
	// A write that waits an hour is still queued when Close comes.
	if _, err := c.WriteTo([]byte("queued"), plain.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 1)
	go func() {
		_, _, err := c.ReadFrom(make([]byte, 64))
		read <- err
	}()

	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-read:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("ReadFrom after Close: %v, want net.ErrClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadFrom still waits 5 s after Close")
	}
	if _, err := c.WriteTo([]byte("late"), plain.LocalAddr()); !errors.Is(err, net.ErrClosed) {
		t.Errorf("WriteTo after Close: %v, want net.ErrClosed", err)
	}

	// Close waits for the connection's goroutines, so none is left.
	stacks := make([]byte, 1<<20)
	stacks = stacks[:runtime.Stack(stacks, true)]
	for _, frame := range []string{"(*impairedConn)", "(*delayQueue)"} {
		if bytes.Contains(stacks, []byte(frame)) {
			t.Fatalf("a goroutine in %s is left after Close:\n%s", frame, stacks)
		}
	}
}

// impairTestUDP returns a UDP socket on 127.0.0.1 with buffers larger than
// the default, closed when the test ends unless an impairedConn closed it.
func impairTestUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close %v: %v", conn.LocalAddr(), err)
		}
	})
	if err := conn.SetReadBuffer(1 << 20); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetWriteBuffer(1 << 20); err != nil {
		t.Fatal(err)
	}
	return conn
}

// closeImpairedOnCleanup closes c when the test ends, before the cleanup
// of the socket it wraps.
func closeImpairedOnCleanup(t *testing.T, c net.PacketConn) {
	t.Helper()
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("close the impaired connection: %v", err)
		}
	})
}
