//go:build linux

package pipewire

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fakeDaemon plays the daemon and Mutter on the other end of a socket pair.
// The set-up and the tear-down come from a recorded exchange, with descriptors
// of its own behind them. In between it writes pictures into the buffers and
// runs the cycles of the graph, the way the daemon's source does it.
type fakeDaemon struct {
	t        *testing.T
	socket   *conn
	messages []recordedMessage
	source   uint32
	version  uint32
	// clock is the node whose clock drives the graph once the link is made.
	clock uint32
	// mix is the link of the port that withdraw and supply hand buffers to.
	mix uint32

	global uint32
	blocks map[uint32]int
	format videoFormat

	own, driver *mapping
	wake        int
	wakeDriver  int
	area        *mapping
	buffers     []buffer
	// bufferBlocks are the blocks of memory behind buffers.
	bufferBlocks map[uint32]bool
	// warnings counts what the client logged as a warning.
	warnings atomic.Int32
}

func fakeLogger(t *testing.T) *slog.Logger {
	return slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// counting counts the warnings that pass through it.
type counting struct {
	slog.Handler
	warnings *atomic.Int32
}

func (c counting) Handle(ctx context.Context, r slog.Record) error {
	if r.Level >= slog.LevelWarn {
		c.warnings.Add(1)
	}
	return c.Handler.Handle(ctx, r)
}

func (c counting) WithAttrs(attrs []slog.Attr) slog.Handler {
	return counting{c.Handler.WithAttrs(attrs), c.warnings}
}

func (c counting) WithGroup(name string) slog.Handler {
	return counting{c.Handler.WithGroup(name), c.warnings}
}

// startStream starts a Stream against a daemon that has not said anything yet.
// Connect's result arrives on the channel.
func startStream(t *testing.T, recording string, wait time.Duration) (*fakeDaemon, <-chan connected) {
	t.Helper()
	checkReleased(t)
	client, daemon := socketPair(t)
	messages, header := readRecording(t, recording)
	d := &fakeDaemon{
		t: t, socket: newConn(daemon), messages: messages,
		source: header["source"], version: header["server_version"], clock: header["source"],
		blocks: make(map[uint32]int), wake: -1, wakeDriver: -1,
	}
	t.Cleanup(d.close)
	result := make(chan connected, 1)
	go func() {
		logger := slog.New(counting{fakeLogger(t).Handler(), &d.warnings})
		s, err := open(t.Context(), client, d.source, wait, logger)
		result <- connected{s, err}
	}()
	return d, result
}

type connected struct {
	stream *Stream
	err    error
}

// connectStream plays the recorded set-up and returns the running Stream.
func connectStream(t *testing.T, recording string) (*fakeDaemon, *Stream) {
	t.Helper()
	d, result := startStream(t, recording, 5*time.Second)
	d.play(started)
	r := <-result
	if r.err != nil {
		t.Fatalf("Connect: %v", r.err)
	}
	t.Cleanup(func() { _ = r.stream.Close() })
	// Connect returns on the buffers, which come before the start.
	d.ping()
	return d, r.stream
}

// checkReleased fails the test when it ends with descriptors or shared memory
// it did not begin with.
func checkReleased(t *testing.T) {
	t.Helper()
	// The runtime's poller keeps descriptors of its own from its first use on.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = r.Close(), w.Close()
	before := openDescriptors(t)
	t.Cleanup(func() {
		if now := openDescriptors(t); now != before {
			t.Errorf("%d descriptors are open, %d were before", now, before)
		}
		if left := mappedMemory(t); left != "" {
			t.Errorf("memory is still mapped:\n%s", left)
		}
	})
}

func (d *fakeDaemon) close() {
	for _, m := range []*mapping{d.own, d.driver, d.area} {
		m.unmap()
	}
	for i := range d.buffers {
		d.buffers[i].unmap()
	}
	for _, fd := range d.blocks {
		_ = unix.Close(fd)
	}
	closeAll([]int{d.wake, d.wakeDriver})
	d.socket.close()
}

// The points of a recording play stops behind.

func everything(any) bool { return false }

func started(event any) bool {
	command, ok := event.(commandEvent)
	return ok && command.command == commandStart
}

func formatSet(event any) bool {
	format, ok := event.(formatEvent)
	return ok && format.format != nil
}

func nodeBound(event any) bool {
	bound, ok := event.(boundEvent)
	return ok && bound.object == nodeObject
}

func linkBound(event any) bool {
	bound, ok := event.(boundEvent)
	return ok && bound.object == linkObject
}

// play plays the recorded messages up to the first event last accepts. It
// compares what the client sends with the recording, byte for byte.
func (d *fakeDaemon) play(last func(event any) bool) {
	d.t.Helper()
	for len(d.messages) > 0 {
		recorded := d.messages[0]
		d.messages = d.messages[1:]
		if recorded.from == fromClient {
			d.expect(recorded)
			continue
		}
		event, err := decode(recorded.object, recorded.opcode, recorded.payload)
		if err != nil {
			d.t.Fatalf("the recording does not decode: %v", err)
		}
		fds := d.describe(recorded.descriptors)
		d.observe(event, fds)
		if err := sendWithDescriptors(d.socket.socket, recorded.object, recorded.opcode, recorded.payload, fds...); err != nil {
			d.t.Fatalf("send %s: %v", recorded, err)
		}
		closeAll(fds)
		if last(event) {
			return
		}
	}
}

// takeLinkRemoval takes the last removal of the link out of the rest of the
// recording and returns it, so that play stops short of the end of the node.
func (d *fakeDaemon) takeLinkRemoval() recordedMessage {
	d.t.Helper()
	for i := len(d.messages) - 1; i >= 0; i-- {
		m := d.messages[i]
		if m.from == fromClient {
			continue
		}
		event, err := decode(m.object, m.opcode, m.payload)
		if removed, ok := event.(removedEvent); err == nil && ok && removed.object == linkObject {
			d.messages = slices.Delete(d.messages, i, i+1)
			return m
		}
	}
	d.t.Fatal("the recording does not remove the link")
	return recordedMessage{}
}

func (d *fakeDaemon) expect(want recordedMessage) {
	d.t.Helper()
	got := d.receive()
	if got.object != want.object || got.opcode != want.opcode || !bytes.Equal(got.payload, want.payload) {
		d.t.Fatalf("the client sent\n%s\nwant\n%s",
			recordedMessage{from: fromClient, object: got.object, opcode: got.opcode, payload: got.payload}, want)
	}
}

func (d *fakeDaemon) receive() *message {
	d.t.Helper()
	_ = d.socket.socket.SetReadDeadline(time.Now().Add(10 * time.Second))
	m, err := d.socket.read()
	if err != nil {
		d.t.Fatalf("read from the client: %v", err)
	}
	return m
}

// await returns the next message of the client to object with opcode, and
// passes over the others.
func (d *fakeDaemon) await(object uint32, opcode uint8) *message {
	d.t.Helper()
	for {
		m := d.receive()
		if m.object == object && m.opcode == opcode {
			return m
		}
	}
}

func (d *fakeDaemon) send(object uint32, opcode uint8, payload []byte, fds ...int) {
	d.t.Helper()
	if err := sendWithDescriptors(d.socket.socket, object, opcode, payload, fds...); err != nil {
		d.t.Fatalf("send: %v", err)
	}
}

// describe makes the descriptors a recorded message came with.
func (d *fakeDaemon) describe(descriptors []string) []int {
	d.t.Helper()
	var fds []int
	for _, kind := range descriptors {
		size, isMemory := strings.CutPrefix(kind, "memfd:")
		if !isMemory {
			fds = append(fds, d.eventfd())
			continue
		}
		var n int64
		if _, err := fmt.Sscan(size, &n); err != nil {
			d.t.Fatal(err)
		}
		fds = append(fds, d.memfd(n))
	}
	return fds
}

func (d *fakeDaemon) eventfd() int {
	d.t.Helper()
	fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		d.t.Fatal(err)
	}
	return fd
}

func (d *fakeDaemon) memfd(size int64) int {
	d.t.Helper()
	fd, err := unix.MemfdCreate("fake-pipewire", unix.MFD_CLOEXEC)
	if err != nil {
		d.t.Fatal(err)
	}
	if err := unix.Ftruncate(fd, size); err != nil {
		d.t.Fatal(err)
	}
	return fd
}

func (d *fakeDaemon) dup(fd int) int {
	d.t.Helper()
	copied, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		d.t.Fatal(err)
	}
	return copied
}

// observe keeps the fake's end of what an event sets up, before the client
// learns of it.
func (d *fakeDaemon) observe(event any, fds []int) {
	d.t.Helper()
	switch e := event.(type) {
	case boundEvent:
		if e.object == nodeObject {
			d.global = e.global
		}
	case memoryEvent:
		if old, ok := d.blocks[e.id]; ok {
			_ = unix.Close(old)
		}
		d.blocks[e.id] = d.dup(fds[e.fd])
	case memoryGoneEvent:
		_ = unix.Close(d.blocks[e.id])
		delete(d.blocks, e.id)
	case transportEvent:
		d.own = d.record(e.activation)
		d.wake = d.dup(fds[e.wake])
	case nodeAreaEvent:
		// The clock in the record of the node that drives the graph names it.
		if e.kind == ioPosition {
			m := d.mapped(e.area)
			id := d.clock
			if e.area.memory == 0 {
				id = d.global
			}
			m.store(4, id)
			m.unmap()
		}
	case activationEvent:
		if e.node != d.source {
			return
		}
		if e.record.memory == noID {
			d.driver.unmap()
			_ = unix.Close(d.wakeDriver)
			d.driver, d.wakeDriver = nil, -1
			return
		}
		d.driver = d.record(e.record)
		d.wakeDriver = d.dup(fds[e.signal])
	case portAreaEvent:
		d.area.unmap()
		d.area = nil
		if e.area.memory != noID {
			d.area = d.mapped(e.area)
		}
	case formatEvent:
		if e.format != nil {
			d.format = *e.format
		}
	case buffersEvent:
		// Buffers without memory are of no use to either end.
		if slices.ContainsFunc(e.buffers, func(b announcedBuffer) bool { return b.kind == noID }) {
			return
		}
		for i := range d.buffers {
			d.buffers[i].unmap()
		}
		d.buffers, d.bufferBlocks = nil, make(map[uint32]bool)
		for _, a := range e.buffers {
			d.bufferBlocks[a.shell.memory], d.bufferBlocks[a.pixels.memory] = true, true
			d.buffers = append(d.buffers, buffer{shell: d.mapped(a.shell), chunk: int(a.chunk), pixels: d.mapped(a.pixels)})
		}
	}
}

func (d *fakeDaemon) mapped(r region) *mapping {
	d.t.Helper()
	m, err := mapShared(d.blocks[r.memory], r.offset, r.size, true)
	if err != nil {
		d.t.Fatal(err)
	}
	return m
}

func (d *fakeDaemon) record(r region) *mapping {
	d.t.Helper()
	m := d.mapped(r)
	m.store(activationStatus, statusInactive)
	m.store(activationServerVersion, d.version)
	return m
}

// draw writes a picture into buffer i, with stride bytes per row. Every pixel
// follows from seed and its place.
func (d *fakeDaemon) draw(i int, seed byte, stride int) {
	b := d.buffers[i]
	for y := range d.format.height {
		for x := range d.format.width * bytesPerPixel {
			b.pixels.data[y*stride+x] = pixel(seed, x, y)
		}
	}
	d.chunk(i, 0, uint32(len(b.pixels.data)), uint32(stride), 0)
}

func pixel(seed byte, x, y int) byte { return seed + byte(x) + byte(7*y) }

func (d *fakeDaemon) chunk(i int, offset, size, stride, flags uint32) {
	b := d.buffers[i]
	b.shell.store(b.chunk+chunkOffset, offset)
	b.shell.store(b.chunk+chunkSize, size)
	b.shell.store(b.chunk+chunkStride, stride)
	b.shell.store(b.chunk+chunkFlags, flags)
}

// cycle is one cycle of the graph that offers buffer, as node_ready of the
// daemon starts it and process_node ends it. It returns the buffer the client
// gave back, or noID.
func (d *fakeDaemon) cycle(buffer uint32) uint32 {
	d.t.Helper()
	d.area.store(areaBuffer, buffer)
	d.area.store(areaStatus, areaHasData)
	return d.wakeUp()
}

// wakeUp is a cycle of the graph that leaves the port's area as it is, as when
// Mutter had no new picture. It returns the buffer the area names afterwards.
func (d *fakeDaemon) wakeUp() uint32 {
	d.t.Helper()
	if d.version >= 1 {
		// node_ready skips a node that did not follow this driver or is not
		// ready, and the cycle ends without it.
		if got := d.own.load(activationDriver); got != d.clock {
			d.t.Fatalf("the client follows driver %d, want %d", got, d.clock)
		}
		if got := d.own.load(activationStatus); got != statusFinished {
			d.t.Fatalf("the client's status is %d before a cycle, want %d", got, statusFinished)
		}
	}
	// Version 1 refuses a wake-up of a driver that is not ready for it. In
	// version 0 nobody resets the driver's status first.
	if d.version >= 1 {
		d.driver.store(activationStatus, statusNotTriggered)
	} else {
		d.driver.store(activationStatus, statusFinished)
	}
	d.driver.store(activationPending, 1)
	d.own.store(activationStatus, statusTriggered)
	signalFd(d.t, d.wake)

	if !waitFd(d.t, d.wakeDriver, 5*time.Second) {
		d.t.Fatal("the client did not signal the driver")
	}
	if got := d.own.load(activationStatus); got != statusFinished {
		d.t.Errorf("the client's status is %d after a cycle, want %d", got, statusFinished)
	}
	if got := d.driver.load(activationStatus); got != statusTriggered {
		d.t.Errorf("the driver's status is %d after a cycle, want %d", got, statusTriggered)
	}
	if got := d.area.load(areaStatus); got != areaNeedsData {
		d.t.Errorf("the area's status is %d after a cycle, want %d", got, areaNeedsData)
	}
	return d.area.load(areaBuffer)
}

func signalFd(t *testing.T, fd int) {
	t.Helper()
	if _, err := unix.Write(fd, order.AppendUint64(nil, 1)); err != nil {
		t.Fatal(err)
	}
}

// waitFd waits for a signal of an eventfd and takes it.
func waitFd(t *testing.T, fd int, wait time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(wait)
	for {
		left := time.Until(deadline)
		if left < 0 {
			return false
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(poll, int(math.Ceil(float64(left)/float64(time.Millisecond))))
		if err != nil && !errors.Is(err, unix.EINTR) {
			t.Fatal(err)
		}
		if n > 0 {
			var count [8]byte
			if _, err := unix.Read(fd, count[:]); err != nil {
				t.Fatal(err)
			}
			return true
		}
	}
}

// resize changes the size of the monitor: the daemon withdraws the buffers and
// the format, names a new one, and hands out new buffers of stride bytes per
// row once the client answered.
func (d *fakeDaemon) resize(width, height, stride, count int) {
	d.t.Helper()
	d.withdraw()
	d.supply(width, height, stride, count)
}

// tell sends an event to the node, and keeps the fake's end of it.
func (d *fakeDaemon) tell(opcode uint8, payload []byte, fds ...int) {
	d.t.Helper()
	event, err := decode(nodeObject, opcode, payload)
	if err != nil {
		d.t.Fatal(err)
	}
	d.observe(event, fds)
	d.send(nodeObject, opcode, payload, fds...)
}

// withdraw takes the buffers and the format away.
func (d *fakeDaemon) withdraw() {
	d.t.Helper()
	for id := range d.bufferBlocks {
		d.remove(id)
	}
	d.tell(nodePortUseBuffers, buffersMessage(d.mix, 0, 0, 0, 0))
	d.tell(nodePortSetParam, podStruct(podInt(0), podInt(0), podID(paramFormat), podInt(0), pod(typeNone, nil)))
	d.expect(recordedMessage{object: nodeObject, opcode: nodePortUpdate, payload: portUpdate(nil)})
}

// supply names a format and hands out count buffers for it.
func (d *fakeDaemon) supply(width, height, stride, count int) {
	d.t.Helper()
	d.tell(nodePortSetParam, formatMessage(uint32(width), uint32(height)))
	d.expect(recordedMessage{object: nodeObject, opcode: nodePortUpdate, payload: portUpdate(&videoFormat{width, height})})

	const first = 100
	size := stride * height
	for i := range count + 1 {
		length := int64(size)
		if i == 0 {
			length = int64(count * chunkBytes)
		}
		fd := d.memfd(length)
		d.announce(uint32(first+i), dataMemFd, fd)
		_ = unix.Close(fd)
	}
	d.tell(nodePortUseBuffers, buffersMessage(d.mix, first, count, dataMemID, uint32(size)))
	d.ping()
}

// ping waits until the client served everything sent before.
func (d *fakeDaemon) ping() {
	d.t.Helper()
	d.send(coreObject, corePing, podStruct(podInt(nodeObject), podInt(77)))
	d.expect(recordedMessage{object: coreObject, opcode: corePong, payload: podStruct(podInt(nodeObject), podInt(77))})
}

// announce sends a block of memory.
func (d *fakeDaemon) announce(id, kind uint32, fd int) {
	d.t.Helper()
	d.observe(memoryEvent{id: id, kind: kind, fd: 0}, []int{fd})
	d.send(coreObject, coreAddMemory, podStruct(podInt(int32(id)), podID(kind), pod(typeFd, order.AppendUint64(nil, 0)), podInt(3)), fd)
}

// remove takes a block of memory away.
func (d *fakeDaemon) remove(id uint32) {
	d.t.Helper()
	d.observe(memoryGoneEvent{id: id}, nil)
	d.send(coreObject, coreRemoveMemory, podStruct(podInt(int32(id))))
}

func formatMessage(width, height uint32) []byte {
	return podStruct(podInt(0), podInt(0), podID(paramFormat), podInt(0), podObject(objectFormat, paramFormat,
		podProperty(formatMediaType, podID(mediaVideo)),
		podProperty(formatMediaSubtype, podID(mediaRaw)),
		podProperty(formatVideoFormat, podID(videoBGRx)),
		podProperty(formatVideoSize, podSize(width, height))))
}

// buffersMessage hands out count buffers to the link mix, whose shells lie in
// the block first and whose pixels in the blocks after it.
func buffersMessage(mix, first uint32, count int, kind, size uint32) []byte {
	fields := [][]byte{podInt(0), podInt(0), podInt(int32(mix)), podInt(0), podInt(int32(count))}
	for i := range count {
		fields = append(fields,
			podInt(int32(first)), podInt(int32(i*chunkBytes)), podInt(chunkBytes), podInt(0), podInt(1),
			podID(kind), podInt(int32(first)+int32(i)+1), podInt(3), podInt(0), podInt(int32(size)))
	}
	return podStruct(fields...)
}
