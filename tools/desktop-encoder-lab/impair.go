package main

import (
	"bytes"
	"math/rand/v2"
	"net"
	"os"
	"sync"
	"time"
)

// The PCG streams of an impaired connection's two generators. Both start
// from the seed newImpairedConn gets; the stream keeps the directions
// apart, so the datagrams dropped in one do not depend on the traffic of
// the other, and a run with the same seed drops the same positions of
// each direction's sequence.
const (
	impairedWriteStream = 1 // one number per datagram WriteTo accepts, in call order
	impairedReadStream  = 2 // one number per datagram read from the socket, in arrival order
)

// impairedConn is a net.PacketConn that delays every datagram in both
// directions and drops a share of them. browse wraps its UDP socket in one
// for the impaired condition, so the same delay and loss apply on every
// operating system and need no root. A datagram is dropped when its
// generator's next Float64 is below loss.
type impairedConn struct {
	conn  net.PacketConn
	delay time.Duration
	loss  float64

	writeMu   sync.Mutex
	writeRand *rand.Rand
	// writeErrs holds, per destination, the error of a delayed write; the
	// next WriteTo to that destination returns it. Keeping it per
	// destination stops one unreachable ICE candidate's errors from
	// failing the writes to another.
	writeErrs map[string]error

	readRand *rand.Rand // used by receive only

	out delayQueue // accepted by WriteTo, written to the socket by send
	in  delayQueue // read from the socket by receive, returned by ReadFrom

	closed    chan struct{}
	closeOnce sync.Once
	done      sync.WaitGroup
}

// newImpairedConn wraps conn so that every datagram written or read waits
// delay and a share of loss is dropped, decided by PCG generators seeded
// with seed. From now on two goroutines of its own read conn and write the
// delayed datagrams to it; Close closes conn and ends them.
func newImpairedConn(conn net.PacketConn, delay time.Duration, loss float64, seed uint64) net.PacketConn {
	c := &impairedConn{
		conn:      conn,
		delay:     delay,
		loss:      loss,
		writeRand: rand.New(rand.NewPCG(seed, impairedWriteStream)),
		writeErrs: map[string]error{},
		readRand:  rand.New(rand.NewPCG(seed, impairedReadStream)),
		out:       delayQueue{changed: make(chan struct{})},
		in:        delayQueue{changed: make(chan struct{})},
		closed:    make(chan struct{}),
	}
	c.done.Go(c.send)
	c.done.Go(c.receive)
	return c
}

// WriteTo drops p or schedules its write for delay from now, after every
// datagram accepted before it. It returns at once.
func (c *impairedConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	key := addr.String()
	if err, ok := c.writeErrs[key]; ok {
		delete(c.writeErrs, key)
		return 0, err
	}
	if c.writeRand.Float64() < c.loss {
		return len(p), nil
	}
	c.out.push(delayedDatagram{due: time.Now().Add(c.delay), data: bytes.Clone(p), addr: addr})
	return len(p), nil
}

// send writes each accepted datagram to the socket once it is due.
func (c *impairedConn) send() {
	for {
		d, err := c.out.pop(c.closed)
		if err != nil {
			return // closed: out has no deadline and no error of its own
		}
		if _, err := c.conn.WriteTo(d.data, d.addr); err != nil {
			c.writeMu.Lock()
			c.writeErrs[d.addr.String()] = err
			c.writeMu.Unlock()
		}
	}
}

// receive reads every datagram from the socket as it arrives, drops a
// share and queues the rest for ReadFrom. A read error ends it; ReadFrom
// returns that error once the datagrams queued before it are read.
func (c *impairedConn) receive() {
	buf := make([]byte, 64<<10) // the largest UDP payload fits
	for {
		n, addr, err := c.conn.ReadFrom(buf)
		if err != nil {
			c.in.fail(err)
			return
		}
		if c.readRand.Float64() < c.loss {
			continue
		}
		c.in.push(delayedDatagram{due: time.Now().Add(c.delay), data: bytes.Clone(buf[:n]), addr: addr})
	}
}

// ReadFrom returns the next datagram no earlier than delay after it arrived
// at the socket. It honours the read deadline, returns net.ErrClosed after
// Close, and the socket's read error once every datagram before it is
// read. A datagram longer than p is truncated, as a UDP socket does.
func (c *impairedConn) ReadFrom(p []byte) (int, net.Addr, error) {
	d, err := c.in.pop(c.closed)
	if err != nil {
		return 0, nil, err
	}
	return copy(p, d.data), d.addr, nil
}

// Close closes the socket and waits for both goroutines to end. Datagrams
// still waiting are dropped, as on a path that went away.
func (c *impairedConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	err := c.conn.Close()
	c.done.Wait()
	return err
}

func (c *impairedConn) LocalAddr() net.Addr { return c.conn.LocalAddr() }

// SetDeadline sets the read deadline of ReadFrom and the socket's write
// deadline, which the delayed writes meet.
func (c *impairedConn) SetDeadline(t time.Time) error {
	c.in.setDeadline(t)
	return c.conn.SetWriteDeadline(t)
}

// SetReadDeadline sets the deadline of ReadFrom only: receive keeps
// reading the socket without one, so datagrams arrive while nobody reads.
func (c *impairedConn) SetReadDeadline(t time.Time) error {
	c.in.setDeadline(t)
	return nil
}

func (c *impairedConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

// delayedDatagram is a datagram held until due.
type delayedDatagram struct {
	due  time.Time
	data []byte
	addr net.Addr
}

// delayQueue holds datagrams until they are due. Every datagram is due a
// fixed delay after it was pushed, so the oldest is always the next due
// and the queue keeps the order of its pushes.
type delayQueue struct {
	mu       sync.Mutex
	items    []delayedDatagram
	err      error         // returned by pop once items is empty
	deadline time.Time     // pop gives up at the deadline; zero waits
	changed  chan struct{} // closed when a waiting pop has to look again
}

func (q *delayQueue) push(d delayedDatagram) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.items = append(q.items, d)
	if len(q.items) == 1 {
		q.wake() // a pop may be waiting for the empty queue
	}
}

// fail makes pop return err once the queue is empty.
func (q *delayQueue) fail(err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.err = err
	q.wake()
}

func (q *delayQueue) setDeadline(t time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.deadline = t
	q.wake()
}

// wake makes every waiting pop look at the queue again. q.mu is held.
func (q *delayQueue) wake() {
	close(q.changed)
	q.changed = make(chan struct{})
}

// pop waits until the oldest datagram is due and removes it. It returns
// net.ErrClosed once closed is closed and os.ErrDeadlineExceeded once the
// deadline has passed, both before a due datagram, as a socket does, and
// the queue's error once it is empty.
func (q *delayQueue) pop(closed <-chan struct{}) (delayedDatagram, error) {
	for {
		select {
		case <-closed:
			return delayedDatagram{}, net.ErrClosed
		default:
		}
		q.mu.Lock()
		now := time.Now()
		if !q.deadline.IsZero() && !now.Before(q.deadline) {
			q.mu.Unlock()
			return delayedDatagram{}, os.ErrDeadlineExceeded
		}
		var wakeAt time.Time
		if len(q.items) > 0 {
			d := q.items[0]
			if !now.Before(d.due) {
				q.items[0] = delayedDatagram{}
				q.items = q.items[1:]
				q.mu.Unlock()
				return d, nil
			}
			wakeAt = d.due
		} else if q.err != nil {
			err := q.err
			q.mu.Unlock()
			return delayedDatagram{}, err
		}
		if !q.deadline.IsZero() && (wakeAt.IsZero() || q.deadline.Before(wakeAt)) {
			wakeAt = q.deadline
		}
		changed := q.changed
		q.mu.Unlock()

		var timer *time.Timer
		var timeout <-chan time.Time
		if !wakeAt.IsZero() {
			timer = time.NewTimer(wakeAt.Sub(now))
			timeout = timer.C
		}
		select {
		case <-closed:
		case <-changed:
		case <-timeout:
		}
		if timer != nil {
			timer.Stop()
		}
	}
}
