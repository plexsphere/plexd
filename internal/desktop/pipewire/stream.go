//go:build linux

// Package pipewire receives the pictures of one PipeWire node, the one Mutter
// creates for a recorded monitor. It speaks the native protocol of the daemon
// directly, because no Go client for it exists, and only as much of it as one
// input node with buffers in shared memory needs.
//
// The client creates a node with one input port, tells the daemon the one
// picture format it takes and has it linked to Mutter's node. The daemon and
// Mutter then agree on a size and on buffers, which the client maps. From
// there on no message passes for a picture: Mutter writes it into a buffer,
// names the buffer in an area both ends map, and the client's eventfd is
// signaled. A screen that does not change signals nothing.
package pipewire

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/plexsphere/plexd/internal/desktop/screen"
)

const (
	// bufferTimeout is how long Connect waits for the first buffers.
	bufferTimeout = 5 * time.Second
	// maxRelinks is how often in a row the link is made again for buffers the
	// daemon handed out too early.
	maxRelinks = 20
)

// errUnfilled reports buffers the daemon handed out before Mutter had put its
// memory into them.
var errUnfilled = errors.New("the buffers have no memory yet")

var (
	// ErrNoSharedMemory is returned by Connect when the node delivers no
	// buffer in shared memory.
	ErrNoSharedMemory = errors.New("desktop: pipewire: no buffer in shared memory")
	// ErrNoPicture is returned by Copy before the first picture, which a
	// still screen can hold back, after a change of the size until the next
	// one, and after the end. A stream that is about to end keeps its picture
	// until Done is closed.
	ErrNoPicture = errors.New("desktop: pipewire: no picture arrived yet")
	// ErrSourceGone is a Stream's Err after the node that delivered the
	// pictures went away. Mutter ends its node when the monitor changes.
	ErrSourceGone = errors.New("desktop: pipewire: the recorded node is gone")
)

// Stream is a connection that receives pictures. Its methods may be called
// from several goroutines.
type Stream struct {
	conn   *conn
	source uint32
	logger *slog.Logger

	changed chan struct{}
	ready   chan struct{}
	done    chan struct{}
	// released is closed after done, once the memory and the descriptors are
	// released.
	released chan struct{}

	// The goroutine that reads the socket owns these.
	memories map[uint32]memory
	linked   bool
	// relinking is set while the daemon removes the link at this client's
	// wish.
	relinking bool
	relinks   int
	wakes     *os.File
	woken     sync.WaitGroup

	// shared guards the mappings. The goroutine that reads the socket holds it
	// to change them, everyone who touches one holds it for reading.
	shared  sync.RWMutex
	global  uint32
	own     *activation
	running bool
	driver  uint32
	peers   map[uint32]*peer
	mix     uint32
	area    *mapping
	buffers []buffer
	// withdrawn says that the daemon took the buffers back. They stay mapped
	// for the newest picture in them, and no further one is taken from them
	// or given back. Mutter takes its buffers back before its node ends,
	// about a millisecond before the link goes, and the end of the stream is
	// no change of the size.
	withdrawn bool

	// copies admits one Copy at a time. It is taken before shared, and mu
	// after it.
	copies sync.Mutex

	mu         sync.Mutex
	format     *videoFormat
	queue      queue
	complained bool
	ended      bool
	err        error
}

// memory is a block of memory the daemon announced.
type memory struct {
	fd   int
	kind uint32
}

// Connect connects to the daemon behind socketPath and links to the node
// nodeID, a global id as Mutter's signal PipeWireStreamAdded names it. It
// returns when the link is made and the buffers are there. That is before a
// first picture, because a still screen may not send one. ctx bounds Connect
// and not the Stream.
func Connect(ctx context.Context, socketPath string, nodeID uint32, logger *slog.Logger) (*Stream, error) {
	var dialer net.Dialer
	c, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("desktop: pipewire: connect: %w", err)
	}
	return open(ctx, c.(*net.UnixConn), nodeID, bufferTimeout, logger)
}

// open runs a Stream on a connected socket, which it takes over.
func open(ctx context.Context, socket *net.UnixConn, nodeID uint32, wait time.Duration, logger *slog.Logger) (*Stream, error) {
	s := &Stream{
		conn:     newConn(socket),
		source:   nodeID,
		logger:   logger.With("component", "desktop"),
		changed:  make(chan struct{}, 1),
		ready:    make(chan struct{}),
		done:     make(chan struct{}),
		released: make(chan struct{}),
		memories: make(map[uint32]memory),
		driver:   nodeID,
		peers:    make(map[uint32]*peer),
		mix:      noID,
	}
	go s.run()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-s.ready:
		return s, nil
	case <-s.done:
		<-s.released
		return nil, s.Err()
	case <-timer.C:
		_ = s.Close()
		return nil, fmt.Errorf("%w within %s", ErrNoSharedMemory, wait)
	case <-ctx.Done():
		_ = s.Close()
		return nil, fmt.Errorf("desktop: pipewire: connect: %w", ctx.Err())
	}
}

// Changed holds a value when a picture arrived since it was last received.
func (s *Stream) Changed() <-chan struct{} { return s.changed }

// Done is closed when the stream ended. Err says why.
func (s *Stream) Done() <-chan struct{} { return s.done }

// Err returns why the stream ended on its own: nil while it runs, and when
// Close ended it.
func (s *Stream) Err() error {
	select {
	case <-s.done:
	default:
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// Close ends the stream and waits until its memory and descriptors are
// released.
func (s *Stream) Close() error {
	s.end(nil)
	<-s.released
	return nil
}

// Size returns the size of the pictures. It changes with the monitor.
func (s *Stream) Size() (w, h int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.format == nil {
		return 0, 0
	}
	return s.format.width, s.format.height
}

// Copy copies the newest picture into dst, which it resizes. The picture stays
// the newest until another one arrives or Done is closed, so Copy can be called
// again.
func (s *Stream) Copy(dst *screen.Image) error {
	s.copies.Lock()
	defer s.copies.Unlock()
	s.shared.RLock()
	defer s.shared.RUnlock()
	select {
	case <-s.done:
		// The stream ended, and its buffers go next.
		return ErrNoPicture
	default:
	}

	s.mu.Lock()
	p, ok := s.queue.beginCopy()
	format := s.format
	s.mu.Unlock()
	if !ok {
		return ErrNoPicture
	}
	// The copy runs without mu, so that a picture that arrives in the
	// meantime does not hold Mutter up.
	err := guarded(func() {
		s.buffers[p.buffer].copyTo(dst, *format, p.offset, p.stride)
	})
	s.mu.Lock()
	s.queue.endCopy()
	s.mu.Unlock()
	if err != nil {
		return fmt.Errorf("desktop: pipewire: copy the picture: %w", err)
	}
	return nil
}

// end ends the stream with the first error it is called with.
func (s *Stream) end(err error) {
	s.mu.Lock()
	if !s.ended {
		s.ended, s.err = true, err
	}
	s.mu.Unlock()
	_ = s.conn.socket.Close()
}

func (s *Stream) run() {
	defer close(s.released)
	err := s.serve()
	if err != nil && !errors.Is(err, ErrNoSharedMemory) && !errors.Is(err, ErrSourceGone) {
		err = fmt.Errorf("desktop: pipewire: %w", err)
	}
	s.end(err)
	// Done comes before the picture goes, so that a Copy without a picture on
	// a stream whose Done is open means one before the first picture or a
	// change of the size, never the end. A Copy that still runs holds the
	// release up, and not Done.
	close(s.done)

	s.stopWakes()
	s.shared.Lock()
	defer s.shared.Unlock()
	s.dropBuffers()
	s.area.unmap()
	if s.own != nil {
		s.own.unmap()
	}
	for _, p := range s.peers {
		p.close()
	}
	s.area, s.own, s.peers = nil, nil, nil
	for _, m := range s.memories {
		_ = unix.Close(m.fd)
	}
	s.conn.close()
}

// serve talks to the daemon until the connection ends.
func (s *Stream) serve() error {
	for _, m := range []struct {
		object  uint32
		opcode  uint8
		payload []byte
	}{
		{coreObject, coreHello, helloMessage()},
		{clientObject, clientUpdateProperties, clientProperties()},
		{coreObject, coreCreateObject, createNode()},
		{nodeObject, nodeUpdate, updateNode()},
		{nodeObject, nodePortUpdate, portUpdate(nil)},
		{nodeObject, nodeSetActive, activateNode()},
	} {
		if err := s.conn.write(m.object, m.opcode, m.payload); err != nil {
			return err
		}
	}
	for {
		m, err := s.conn.read()
		if err != nil {
			return err
		}
		event, err := decode(m.object, m.opcode, m.payload)
		if err == nil {
			if fault := guarded(func() { err = s.handle(event, m) }); fault != nil {
				err = fault
			}
		}
		m.release()
		if err != nil {
			return err
		}
	}
}

// handle acts on one event. m holds the descriptors that came with it.
func (s *Stream) handle(event any, m *message) error {
	switch e := event.(type) {
	case pingEvent:
		return s.conn.write(coreObject, corePong, podStruct(podInt(int32(e.id)), podInt(int32(e.sequence))))
	case errorEvent:
		return s.refused(e)
	case boundEvent:
		return s.bound(e)
	case removedEvent:
		if e.object == linkObject {
			if s.relinking {
				s.relinking, s.linked = false, false
				return s.link()
			}
			return ErrSourceGone
		}
		if e.object == nodeObject {
			return errors.New("the daemon removed the node of this client")
		}
	case memoryEvent:
		fd, err := m.take(e.fd)
		if err != nil {
			return err
		}
		s.forget(e.id)
		s.memories[e.id] = memory{fd: fd, kind: e.kind}
	case memoryGoneEvent:
		// What is mapped from it stays mapped until its user is replaced.
		s.forget(e.id)
	case transportEvent:
		return s.setTransport(e, m)
	case nodeAreaEvent:
		if e.kind == ioPosition {
			return s.setPosition(e.area)
		}
	case commandEvent:
		return s.command(e.command)
	case formatEvent:
		return s.setFormat(e.format)
	case mixEvent:
		s.setMix(e)
	case buffersEvent:
		err := s.setBuffers(e)
		if errors.Is(err, errUnfilled) {
			return s.relink()
		}
		return err
	case portAreaEvent:
		return s.setArea(e)
	case activationEvent:
		return s.setPeer(e, m)
	}
	return nil
}

// refused turns an error of the daemon into this stream's. Every object of the
// connection is needed, so each error ends it.
func (s *Stream) refused(e errorEvent) error {
	reason := fmt.Errorf("the daemon refused object %d: %s (%w)", e.object, e.text, unix.Errno(-e.result))
	if e.object == linkObject && s.linked && !s.isReady() {
		// The link was made, and the two ends did not agree on a format or on
		// buffers: Mutter has the picture on the GPU only.
		return fmt.Errorf("%w: %w", ErrNoSharedMemory, reason)
	}
	return reason
}

func (s *Stream) isReady() bool {
	select {
	case <-s.ready:
		return true
	default:
		return false
	}
}

func (s *Stream) bound(e boundEvent) error {
	switch e.object {
	case nodeObject:
		s.shared.Lock()
		s.global = e.global
		s.shared.Unlock()
		s.logger.Debug("pipewire node created", "node", e.global, "source", s.source)
		return s.link()
	case linkObject:
		s.linked = true
	}
	return nil
}

func (s *Stream) link() error {
	return s.conn.write(coreObject, coreCreateObject, createLink(s.source, s.global))
}

// relink has the daemon remove the link. The answer to that makes it again.
//
// A change of the port while the link is set up can make the daemon hand the
// buffers on before Mutter put its memory into them. They arrive without any,
// and the daemon takes the link for complete and never sends them again.
// PipeWire 1.0.5 with WirePlumber did that to 7 of 25 first links to a node
// Mutter had just made, 1.6.2 to none of 25. One more link mended each.
func (s *Stream) relink() error {
	if s.relinking {
		return nil
	}
	if s.relinks == maxRelinks {
		return fmt.Errorf("%w: the link was made %d times, and its buffers were empty each time", ErrNoSharedMemory, maxRelinks+1)
	}
	s.relinks++
	s.relinking = true
	s.logger.Debug("pipewire buffers without memory, linking again", "attempt", s.relinks)
	return s.conn.write(coreObject, coreDestroyObject, destroyLink())
}

func (s *Stream) forget(id uint32) {
	if m, ok := s.memories[id]; ok {
		_ = unix.Close(m.fd)
		delete(s.memories, id)
	}
}

// mapRegion maps a range of a block the daemon announced.
func (s *Stream) mapRegion(r region, writable bool) (*mapping, error) {
	m, ok := s.memories[r.memory]
	if !ok {
		return nil, fmt.Errorf("%w: block %d was not announced", errUnmappable, r.memory)
	}
	return mapShared(m.fd, r.offset, r.size, writable)
}

// setTransport takes the node's activation record and the eventfd that wakes
// it.
func (s *Stream) setTransport(e transportEvent, m *message) error {
	fd, err := m.take(e.wake)
	if err != nil {
		return err
	}
	// The runtime's poller waits on the descriptor, which costs nothing while
	// no picture arrives, and only Close can interrupt that wait. The daemon
	// creates its eventfds nonblocking, and both ends share the flag.
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("the node's eventfd: %w", err)
	}
	wakes := os.NewFile(uintptr(fd), "pipewire-wake")
	mapped, err := s.mapRegion(e.activation, true)
	if err != nil {
		_ = wakes.Close()
		return err
	}
	own, err := newActivation(mapped)
	if err != nil {
		mapped.unmap()
		_ = wakes.Close()
		return err
	}
	own.announce()
	s.logger.Debug("pipewire activation mapped", "versioned", own.versioned)

	s.stopWakes()
	s.shared.Lock()
	if s.own != nil {
		s.own.unmap()
	}
	s.own, s.running = own, false
	s.shared.Unlock()

	s.wakes = wakes
	s.woken.Go(func() { s.follow(wakes) })
	return nil
}

func (s *Stream) stopWakes() {
	if s.wakes != nil {
		_ = s.wakes.Close()
		s.wakes = nil
	}
	s.woken.Wait()
}

// setPosition learns which node drives the graph: the clock in the area is the
// driver's, and its second word is the driver's id.
func (s *Stream) setPosition(area region) error {
	if area.memory == noID {
		return nil
	}
	m, err := s.mapRegion(area, false)
	if err != nil {
		return err
	}
	defer m.unmap()
	if !m.holds(0, 8) {
		return fmt.Errorf("%w: a clock of %d bytes", errUnmappable, area.size)
	}
	s.shared.Lock()
	defer s.shared.Unlock()
	s.driver = m.load(4)
	if s.own != nil && s.running {
		s.own.follow(s.driver)
	}
	return nil
}

// command starts and stops the node. Mutter's node runs while something is
// linked to it, so nothing but the daemon stops this one.
func (s *Stream) command(id uint32) error {
	if id != commandStart && id != commandPause && id != commandSuspend {
		return nil
	}
	s.shared.Lock()
	defer s.shared.Unlock()
	if s.own == nil {
		return errors.New("a command arrived before the activation record")
	}
	s.running = id == commandStart
	if s.running {
		s.own.follow(s.driver)
		s.own.start()
		return nil
	}
	if s.own.stop() {
		return s.notifyPeers()
	}
	return nil
}

// setFormat takes the format the two ends agreed on, or its withdrawal. A new
// one makes the buffers void, and the daemon allocates new ones once it knows
// what the port needs for it. A withdrawal keeps the newest picture: it comes
// before the end of the stream as well as before a new size.
func (s *Stream) setFormat(format *videoFormat) error {
	s.shared.Lock()
	if format == nil {
		s.withdrawn = true
	} else {
		s.dropBuffers()
	}
	s.mu.Lock()
	if format != nil {
		// The size stays known while the next format is settled.
		s.format = format
	}
	s.complained = false
	s.mu.Unlock()
	s.shared.Unlock()
	if format != nil {
		s.logger.Debug("pipewire format set", "width", format.width, "height", format.height)
	}
	return s.conn.write(nodeObject, nodePortUpdate, portUpdate(format))
}

// setMix follows the link of the port. Another program can attach a second one
// to it, which this client leaves alone.
func (s *Stream) setMix(e mixEvent) {
	s.shared.Lock()
	defer s.shared.Unlock()
	switch {
	case e.peer != noID && s.mix == noID:
		s.mix = e.mix
	case e.peer == noID && s.mix == e.mix:
		// Mutter's node loses its link so a moment before it ends, and its
		// picture stays until the end.
		s.mix = noID
		s.withdrawn = true
		s.area.unmap()
		s.area = nil
	}
}

func (s *Stream) setArea(e portAreaEvent) error {
	if e.kind != ioBuffers {
		return nil
	}
	s.shared.Lock()
	defer s.shared.Unlock()
	if e.mix != s.mix {
		return nil
	}
	s.area.unmap()
	s.area = nil
	if e.area.memory == noID {
		return nil
	}
	area, err := s.mapRegion(e.area, true)
	if err != nil {
		return err
	}
	if !area.holds(0, ioBuffersBytes) {
		area.unmap()
		return fmt.Errorf("%w: a buffer area of %d bytes", errUnmappable, e.area.size)
	}
	s.area = area
	return nil
}

func (s *Stream) setBuffers(e buffersEvent) error {
	s.shared.Lock()
	defer s.shared.Unlock()
	if e.mix != s.mix {
		return nil
	}
	if len(e.buffers) == 0 {
		s.withdrawn = true
		return nil
	}
	s.dropBuffers()
	if s.format == nil {
		return errors.New("buffers arrived before a format")
	}
	if slices.ContainsFunc(e.buffers, func(b announcedBuffer) bool { return b.kind == noID }) {
		return errUnfilled
	}
	for _, announced := range e.buffers {
		b, err := s.mapBuffer(announced)
		if err != nil {
			return err
		}
		s.buffers = append(s.buffers, b)
	}
	s.relinks = 0
	s.logger.Debug("pipewire buffers mapped", "count", len(s.buffers))
	if !s.isReady() {
		close(s.ready)
	}
	return nil
}

func (s *Stream) mapBuffer(a announcedBuffer) (buffer, error) {
	if kind := s.memories[a.pixels.memory].kind; a.kind != dataMemID || kind != dataMemFd {
		return buffer{}, fmt.Errorf("%w: its data is of type %d in memory of type %d", ErrNoSharedMemory, a.kind, kind)
	}
	shell, err := s.mapRegion(a.shell, false)
	if err != nil {
		return buffer{}, err
	}
	if !shell.holds(a.chunk, chunkBytes) {
		shell.unmap()
		return buffer{}, fmt.Errorf("%w: a buffer of %d bytes with its chunk at %d", errUnmappable, a.shell.size, a.chunk)
	}
	pixels, err := s.mapRegion(a.pixels, false)
	if err != nil {
		shell.unmap()
		return buffer{}, err
	}
	return buffer{shell: shell, chunk: int(a.chunk), pixels: pixels}, nil
}

// dropBuffers releases the buffers and with them the newest picture. The
// caller holds shared.
func (s *Stream) dropBuffers() {
	for i := range s.buffers {
		s.buffers[i].unmap()
	}
	s.buffers, s.withdrawn = nil, false
	s.mu.Lock()
	s.queue = queue{}
	s.mu.Unlock()
}

// setPeer adds or removes a node to signal at the end of a cycle.
func (s *Stream) setPeer(e activationEvent, m *message) error {
	s.shared.Lock()
	defer s.shared.Unlock()
	if old, ok := s.peers[e.node]; ok {
		old.close()
		delete(s.peers, e.node)
	}
	if e.record.memory == noID {
		return nil
	}
	fd, err := m.take(e.signal)
	if err != nil {
		return err
	}
	mapped, err := s.mapRegion(e.record, true)
	if err != nil {
		_ = unix.Close(fd)
		return err
	}
	record, err := newActivation(mapped)
	if err != nil {
		mapped.unmap()
		_ = unix.Close(fd)
		return err
	}
	s.peers[e.node] = &peer{activation: record, signal: fd}
	return nil
}

// follow serves the node's cycles until the eventfd is closed.
func (s *Stream) follow(wakes *os.File) {
	var count [8]byte
	for {
		if _, err := wakes.Read(count[:]); err != nil {
			if !errors.Is(err, os.ErrClosed) {
				s.end(fmt.Errorf("desktop: pipewire: wait for a picture: %w", err))
			}
			return
		}
		arrived, err := s.cycle()
		if err != nil {
			s.end(fmt.Errorf("desktop: pipewire: %w", err))
			return
		}
		if arrived {
			select {
			case s.changed <- struct{}{}:
			default:
			}
		}
	}
}

// cycle is the node's part in one cycle of the graph: it takes the picture
// that waits in the port's area, gives a buffer back, and signals the nodes
// that wait for this one. It reports whether a picture arrived.
func (s *Stream) cycle() (arrived bool, err error) {
	s.shared.RLock()
	defer s.shared.RUnlock()
	fault := guarded(func() {
		if !s.running || !s.own.begin() {
			return
		}
		arrived = s.exchange()
		if s.own.finish() {
			err = s.notifyPeers()
		}
	})
	if fault != nil {
		return false, fault
	}
	return arrived, err
}

func (s *Stream) notifyPeers() error {
	for id, p := range s.peers {
		// The daemon also names the node itself while it has no driver.
		if id == s.global {
			continue
		}
		if err := p.notify(); err != nil {
			return err
		}
	}
	return nil
}

func (s *Stream) exchange() (arrived bool) {
	if s.area == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	status := s.area.load(areaStatus)
	if status == areaHasData && !s.withdrawn {
		arrived = s.accept(s.area.load(areaBuffer))
	}
	if status != areaNeedsData || s.area.load(areaBuffer) == noID {
		back := noID
		if !s.withdrawn {
			back = s.queue.giveBack()
		}
		s.area.store(areaBuffer, back)
		s.area.store(areaStatus, areaNeedsData)
	}
	return arrived
}

// accept takes the buffer id as the newest picture when it holds one.
func (s *Stream) accept(id uint32) bool {
	// The graph can run before the buffers are there.
	if len(s.buffers) == 0 {
		return false
	}
	if uint64(id) >= uint64(len(s.buffers)) {
		s.complain("pipewire named an unknown buffer", "buffer", id)
		return false
	}
	offset, stride, ok, err := s.buffers[id].locate(*s.format)
	if err != nil {
		s.complain("pipewire delivered an unusable picture", "error", err)
	}
	if !ok {
		s.queue.skip(id)
		return false
	}
	s.queue.put(picture{buffer: id, offset: offset, stride: stride})
	return true
}

// complain logs a picture that was dropped, once per format.
func (s *Stream) complain(text string, args ...any) {
	if !s.complained {
		s.complained = true
		s.logger.Warn(text, args...)
	}
}
