//go:build linux

package pipewire

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// The recorded exchanges: what TestPipeWire_Real wrote with
// PLEXD_RECORD_PIPEWIRE against the two versions, with the header lines moved
// up. PipeWire 1.0 leaves the version of the activation record at 0. In the
// exchange with 1.0.5 the first buffers came without memory, and the client
// made the link again.
const (
	recording10 = "testdata/mutter-46.2-pipewire-1.0.5.txt"
	recording16 = "testdata/mutter-50.1-pipewire-1.6.2.txt"
)

var recordings = []struct{ name, path string }{
	{"PipeWire 1.0.5", recording10},
	{"PipeWire 1.6.2", recording16},
}

// expectPicture waits for a picture and compares it with the one draw wrote.
func expectPicture(t *testing.T, s *Stream, width, height int, seed byte) {
	t.Helper()
	await(t, s)
	var img screen.Image
	if err := s.Copy(&img); err != nil {
		t.Fatalf("Copy: %v", err)
	}
	comparePicture(t, &img, width, height, seed)
}

func comparePicture(t *testing.T, img *screen.Image, width, height int, seed byte) {
	t.Helper()
	if img.Width != width || img.Height != height || len(img.Pix) != width*height*4 {
		t.Fatalf("the picture is %d by %d in %d bytes, want %d by %d", img.Width, img.Height, len(img.Pix), width, height)
	}
	for y := range height {
		for x := range width * 4 {
			if got, want := img.Pix[y*img.Stride+x], pixel(seed, x, y); got != want {
				t.Fatalf("byte %d of row %d is %d, want %d", x, y, got, want)
			}
		}
	}
}

func expectEnd(t *testing.T, s *Stream) error {
	t.Helper()
	select {
	case <-s.Done():
		return s.Err()
	case <-time.After(5 * time.Second):
		t.Fatal("the stream did not end")
		return nil
	}
}

// TestPipeWire plays the recorded exchanges with both versions, descriptors
// included, and receives pictures in between. Its other cases end the
// connection in every way the other end can, before Connect returns and while
// the stream runs.
func TestPipeWire(t *testing.T) {
	for _, recording := range recordings {
		t.Run(recording.name, func(t *testing.T) {
			d, s := connectStream(t, recording.path)
			width, height := s.Size()
			if width != 1000 || height != 700 {
				t.Errorf("Size() = %d, %d, want 1000, 700", width, height)
			}

			// The screen is still: the stream is connected without a picture.
			var img screen.Image
			if err := s.Copy(&img); !errors.Is(err, ErrNoPicture) {
				t.Errorf("Copy without a picture: %v, want ErrNoPicture", err)
			}

			wantVersion, wantDriver := uint32(0), uint32(0)
			if d.version >= 1 {
				wantVersion, wantDriver = 1, d.source
			}
			if got := d.own.load(activationClientVersion); got != wantVersion {
				t.Errorf("the client wrote version %d, want %d", got, wantVersion)
			}
			if got := d.own.load(activationDriver); got != wantDriver {
				t.Errorf("the client wrote driver %d, want %d", got, wantDriver)
			}

			// Each picture stays with the client until the next one, so every
			// cycle gives back the buffer of the one before.
			wantBack := noID
			for i := range 2 * len(d.buffers) {
				next := i % len(d.buffers)
				d.draw(next, byte(i), width*4)
				if got := d.cycle(uint32(next)); got != wantBack {
					t.Errorf("cycle %d gave back buffer %d, want %d", i, int32(got), int32(wantBack))
				}
				wantBack = uint32(next)
				expectPicture(t, s, width, height, byte(i))
			}

			// The monitor goes away: the rest of the recording.
			d.play(everything)
			if err := expectEnd(t, s); !errors.Is(err, ErrSourceGone) {
				t.Errorf("the stream ended with %v, want ErrSourceGone", err)
			}
			if err := s.Copy(&img); !errors.Is(err, ErrNoPicture) {
				t.Errorf("Copy after the end: %v, want ErrNoPicture", err)
			}
			if n := d.warnings.Load(); n != 0 {
				t.Errorf("the client logged %d warnings", n)
			}
		})
	}
	failsCleanly(t)
	t.Run("lost while running", lostWhileRunning)
}

// TestPipeWire_StopsBetweenStarts checks that a node the daemon paused stays
// out of the graph, and takes part again after the next start.
func TestPipeWire_StopsBetweenStarts(t *testing.T) {
	for _, recording := range recordings {
		t.Run(recording.name, func(t *testing.T) {
			d, s := connectStream(t, recording.path)
			command := func(id uint32) {
				d.send(nodeObject, nodeCommand, podStruct(podObject(0x30002, id)))
				d.ping()
			}
			command(commandPause)
			if d.version >= 1 {
				if got := d.own.load(activationStatus); got != statusInactive {
					t.Errorf("the status after a pause is %d, want %d", got, statusInactive)
				}
			}
			d.draw(0, 1, 4000)
			d.area.store(areaBuffer, 0)
			d.area.store(areaStatus, areaHasData)
			d.driver.store(activationPending, 1)
			signalFd(t, d.wake)
			if waitFd(t, d.wakeDriver, 100*time.Millisecond) {
				t.Error("a paused node signaled the driver")
			}
			select {
			case <-s.Changed():
				t.Error("a paused node took a picture")
			default:
			}

			command(commandStart)
			d.cycle(0)
			expectPicture(t, s, 1000, 700, 1)
		})
	}
}

// TestPipeWire_FollowsTheClock links to a node that another one drives. The
// client names the driver the clock names, or the daemon leaves it out.
func TestPipeWire_FollowsTheClock(t *testing.T) {
	d, result := startStream(t, recording16, 5*time.Second)
	d.clock = 77
	d.play(started)
	r := <-result
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer func() { _ = r.stream.Close() }()
	d.ping()
	d.draw(0, 1, 4000)
	d.cycle(0)
	expectPicture(t, r.stream, 1000, 700, 1)
}

// TestPipeWire_StaleWakeUp signals a node whose status the daemon did not set
// to triggered, as after a cycle that ended without it. From version 1 on the
// node leaves that cycle alone.
func TestPipeWire_StaleWakeUp(t *testing.T) {
	d, s := connectStream(t, recording16)
	d.draw(0, 1, 4000)
	d.area.store(areaBuffer, 0)
	d.area.store(areaStatus, areaHasData)
	d.driver.store(activationStatus, statusNotTriggered)
	d.driver.store(activationPending, 1)
	signalFd(t, d.wake)
	if waitFd(t, d.wakeDriver, 200*time.Millisecond) {
		t.Error("a stale wake-up signaled the driver")
	}
	select {
	case <-s.Changed():
		t.Error("a stale wake-up took a picture")
	default:
	}
	if got := d.own.load(activationStatus); got != statusFinished {
		t.Errorf("the status is %d after a stale wake-up, want %d", got, statusFinished)
	}
	d.draw(1, 2, 4000)
	d.cycle(1)
	expectPicture(t, s, 1000, 700, 2)
}

// TestPipeWire_RelinksAgainLater makes the link again and again on a running
// stream. Buffers with memory in between start the count afresh. Buffers
// without memory that come again before the link is gone remove it only once.
func TestPipeWire_RelinksAgainLater(t *testing.T) {
	d, s := connectStream(t, recording16)
	for i := range maxRelinks + 2 {
		d.send(nodeObject, nodePortUseBuffers, buffersMessage(d.mix, 0, 2, noID, 0))
		d.await(coreObject, coreDestroyObject)
		d.send(nodeObject, nodePortUseBuffers, buffersMessage(d.mix, 0, 2, noID, 0))
		// The answer to the ping comes next, and no second removal before it.
		d.ping()
		d.send(coreObject, coreRemoveID, podStruct(podInt(linkObject)))
		d.await(coreObject, coreCreateObject)
		d.supply(1000, 700, 4000, 3)
		d.draw(1, byte(i), 4000)
		d.cycle(1)
		expectPicture(t, s, 1000, 700, byte(i))
	}
}

// TestPipeWire_OwesASignal pauses a node in the middle of a cycle. It still has
// to count the driver down, which would wait for it otherwise.
func TestPipeWire_OwesASignal(t *testing.T) {
	d, _ := connectStream(t, recording16)
	d.driver.store(activationStatus, statusNotTriggered)
	d.driver.store(activationPending, 1)
	d.own.store(activationStatus, statusNotTriggered)
	d.send(nodeObject, nodeCommand, podStruct(podObject(0x30002, commandPause)))
	if !waitFd(t, d.wakeDriver, 5*time.Second) {
		t.Error("the client left the driver waiting")
	}
}

// TestPipeWire_Resize changes the size of the monitor within one stream, with
// rows wider than the picture, and goes back.
func TestPipeWire_Resize(t *testing.T) {
	d, s := connectStream(t, recording16)
	d.draw(0, 1, 4000)
	d.cycle(0)
	expectPicture(t, s, 1000, 700, 1)

	shown := struct {
		width, height int
		seed          byte
	}{1000, 700, 1}
	for i, size := range [][2]int{{33, 17}, {1000, 700}} {
		width, height := size[0], size[1]
		stride := width*4 + 64
		d.withdraw()
		// The graph can run while the port has no buffers.
		if got := d.cycle(0); got != noID {
			t.Errorf("the client gave back buffer %d without buffers", int32(got))
		}
		// The withdrawal comes before the end of a stream too, and the
		// picture stays until the next size is named.
		var img screen.Image
		if err := s.Copy(&img); err != nil {
			t.Fatalf("Copy after the withdrawal: %v", err)
		}
		comparePicture(t, &img, shown.width, shown.height, shown.seed)
		d.supply(width, height, stride, 3)
		if err := s.Copy(&img); !errors.Is(err, ErrNoPicture) {
			t.Errorf("Copy between two sizes: %v, want ErrNoPicture", err)
		}
		if w, h := s.Size(); w != width || h != height {
			t.Errorf("Size() = %d, %d, want %d, %d", w, h, width, height)
		}
		d.draw(2, byte(40+i), stride)
		d.cycle(2)
		expectPicture(t, s, width, height, byte(40+i))
		shown.width, shown.height, shown.seed = width, height, byte(40+i)
	}
	if n := d.warnings.Load(); n != 0 {
		t.Errorf("the client logged %d warnings", n)
	}
}

// TestPipeWire_ClosesRemovedMemory takes blocks of memory away while the
// stream runs: one that nothing uses, and those of the buffers. The client
// closes each at once, where it would otherwise keep a block as large as a
// picture until the daemon happens to use its id again. What it mapped from a
// block stays mapped until new buffers replace it, so the newest picture can
// still be read.
func TestPipeWire_ClosesRemovedMemory(t *testing.T) {
	d, s := connectStream(t, recording16)
	d.draw(0, 1, 4000)
	d.cycle(0)
	expectPicture(t, s, 1000, 700, 1)

	// A block is open twice: at the fake's end and at the client's.
	before := openDescriptors(t)
	fd := d.memfd(4096)
	d.announce(500, dataMemFd, fd)
	_ = unix.Close(fd)
	d.ping()
	if now := openDescriptors(t); now != before+2 {
		t.Fatalf("%d descriptors are open after AddMem, want %d", now, before+2)
	}
	d.remove(500)
	d.ping()
	if now := openDescriptors(t); now != before {
		t.Errorf("RemoveMem left %d descriptors open", now-before)
	}

	removed := make(map[uint64]bool)
	for id := range d.bufferBlocks {
		var st unix.Stat_t
		if err := unix.Fstat(d.blocks[id], &st); err != nil {
			t.Fatal(err)
		}
		removed[st.Ino] = true
		d.remove(id)
	}
	d.ping()
	if now, want := openDescriptors(t), before-2*len(removed); now != want {
		t.Errorf("RemoveMem of the buffers' memory left %d descriptors open", now-want)
	}
	var img screen.Image
	if err := s.Copy(&img); err != nil {
		t.Fatalf("Copy after RemoveMem: %v", err)
	}
	comparePicture(t, &img, 1000, 700, 1)

	d.supply(1000, 700, 4000, 3)
	for inode := range mappedInodes(t) {
		if removed[inode] {
			t.Errorf("the removed block with inode %d is still mapped after new buffers", inode)
		}
	}
	d.draw(1, 2, 4000)
	d.cycle(1)
	expectPicture(t, s, 1000, 700, 2)
}

// mappedInodes returns the inodes of the shared memory files that are mapped.
func mappedInodes(t *testing.T) map[uint64]bool {
	t.Helper()
	inodes := make(map[uint64]bool)
	for line := range strings.Lines(mappedMemory(t)) {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			t.Fatalf("a line of /proc/self/maps without an inode: %q", line)
		}
		inode, err := strconv.ParseUint(fields[4], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		inodes[inode] = true
	}
	return inodes
}

// TestPipeWire_NewFormatDropsTheBuffers names a new size while the buffers of
// the old one are mapped, with no UseBuffers without buffers before it. Their
// picture has the old size, so none is left to copy until new buffers bring
// one.
func TestPipeWire_NewFormatDropsTheBuffers(t *testing.T) {
	d, s := connectStream(t, recording16)
	d.draw(0, 1, 4000)
	d.cycle(0)
	expectPicture(t, s, 1000, 700, 1)

	const width, height, stride = 33, 17, 33 * 4
	d.tell(nodePortSetParam, formatMessage(width, height))
	d.expect(recordedMessage{object: nodeObject, opcode: nodePortUpdate, payload: portUpdate(&videoFormat{width, height})})
	var img screen.Image
	if err := s.Copy(&img); !errors.Is(err, ErrNoPicture) {
		t.Errorf("Copy after a new format: %v, want ErrNoPicture", err)
	}
	d.supply(width, height, stride, 3)
	d.draw(1, 2, stride)
	d.cycle(1)
	expectPicture(t, s, width, height, 2)
}

// TestPipeWire_FollowsTheLink loses the link of the port and gets another one.
// The area of the old link goes with it, and the pictures come through the new
// one. The picture of the old link stays until new buffers replace it: Mutter's
// node loses its link that way a moment before it ends, and the end of a
// stream is no change of the size.
func TestPipeWire_FollowsTheLink(t *testing.T) {
	d, s := connectStream(t, recording16)
	d.draw(0, 1, 4000)
	d.cycle(0)
	expectPicture(t, s, 1000, 700, 1)

	mixInfo := func(peer int32) {
		d.send(nodeObject, nodePortSetMixInfo,
			podStruct(podInt(0), podInt(0), podInt(int32(d.mix)), podInt(peer), podStruct(podInt(0))))
	}
	mixInfo(-1)
	d.ping()
	var img screen.Image
	if err := s.Copy(&img); err != nil {
		t.Fatalf("Copy after the link went: %v", err)
	}
	comparePicture(t, &img, 1000, 700, 1)

	d.mix = 1
	mixInfo(43)
	fd := d.memfd(4096)
	d.announce(600, dataMemFd, fd)
	_ = unix.Close(fd)
	d.tell(nodePortSetIO, podStruct(podInt(0), podInt(0), podInt(int32(d.mix)), podID(ioBuffers),
		podInt(600), podInt(0), podInt(ioBuffersBytes)))
	d.supply(1000, 700, 4000, 3)
	if err := s.Copy(&img); !errors.Is(err, ErrNoPicture) {
		t.Errorf("Copy with the buffers of the new link: %v, want ErrNoPicture", err)
	}
	d.draw(1, 2, 4000)
	d.cycle(1)
	expectPicture(t, s, 1000, 700, 2)
}

// TestPipeWire_KeepsThePictureToTheEnd plays the recorded end of Mutter's node
// short of the removal of the link: the daemon takes the buffers, the link's
// mix and the format back first, about a millisecond before. The picture stays
// until the stream ends, so that a stream without a picture whose Done is open
// is one that changes its size.
func TestPipeWire_KeepsThePictureToTheEnd(t *testing.T) {
	for _, recording := range recordings {
		t.Run(recording.name, func(t *testing.T) {
			d, s := connectStream(t, recording.path)
			d.draw(0, 1, 4000)
			d.cycle(0)
			expectPicture(t, s, 1000, 700, 1)

			removal := d.takeLinkRemoval()
			d.play(everything)
			var img screen.Image
			if err := s.Copy(&img); err != nil {
				t.Fatalf("Copy before the link went: %v", err)
			}
			comparePicture(t, &img, 1000, 700, 1)
			if w, h := s.Size(); w != 1000 || h != 700 {
				t.Errorf("Size() = %d, %d, want 1000, 700", w, h)
			}

			d.messages = append(d.messages, removal)
			d.play(everything)
			if err := expectEnd(t, s); !errors.Is(err, ErrSourceGone) {
				t.Errorf("the stream ended with %v, want ErrSourceGone", err)
			}
			if err := s.Copy(&img); !errors.Is(err, ErrNoPicture) {
				t.Errorf("Copy after the end: %v, want ErrNoPicture", err)
			}
		})
	}
}

// TestPipeWire_EndsWhileACopyRuns ends a stream while a copy reads its picture.
// Done comes at once and not after the copy, and Close waits until the copy is
// done and the memory is released.
func TestPipeWire_EndsWhileACopyRuns(t *testing.T) {
	d, s := connectStream(t, recording16)
	d.draw(0, 1, 4000)
	d.cycle(0)
	expectPicture(t, s, 1000, 700, 1)
	removal := d.takeLinkRemoval()
	d.play(everything)

	// What a Copy holds while it reads the buffer.
	s.shared.RLock()
	d.messages = append(d.messages, removal)
	d.play(everything)
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		s.shared.RUnlock()
		t.Fatal("the end waited for the copy")
	}
	closed := make(chan struct{})
	go func() {
		_ = s.Close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Error("Close returned while a copy read the buffer")
	case <-time.After(50 * time.Millisecond):
	}
	s.shared.RUnlock()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after the copy")
	}
	s.shared.RLock()
	defer s.shared.RUnlock()
	if s.buffers != nil || s.area != nil || s.own != nil {
		t.Error("Close returned before the buffers were released")
	}
}

// TestPipeWire_LeavesABufferMutterHasNotTaken runs a cycle while the port's
// area still names the buffer the client gave back last: Mutter had no new
// picture and has not taken that buffer yet. Written over, the buffer would be
// lost to Mutter for good.
func TestPipeWire_LeavesABufferMutterHasNotTaken(t *testing.T) {
	d, s := connectStream(t, recording16)
	var given uint32
	for i := range 2 {
		d.draw(i, byte(i), 4000)
		given = d.cycle(uint32(i))
		expectPicture(t, s, 1000, 700, byte(i))
	}
	if given != 0 {
		t.Fatalf("the client gave back buffer %d, want 0", int32(given))
	}
	if got := d.wakeUp(); got != 0 {
		t.Errorf("the area names buffer %d after a cycle without a picture, want 0, which Mutter has not taken", int32(got))
	}
	d.draw(2, 3, 4000)
	if got := d.cycle(2); got != 1 {
		t.Errorf("the client gave back buffer %d, want 1", int32(got))
	}
	expectPicture(t, s, 1000, 700, 3)
}

// TestPipeWire_SkipsUnusablePictures checks that a chunk that does not describe
// a whole picture is skipped, and its buffer given back at once.
func TestPipeWire_SkipsUnusablePictures(t *testing.T) {
	d, s := connectStream(t, recording16)
	const row, size = 4000, 4000 * 700
	d.draw(0, 1, row)
	d.cycle(0)
	expectPicture(t, s, 1000, 700, 1)

	for _, tc := range []struct {
		name                        string
		offset, size, stride, flags uint32
	}{
		{"corrupted", 0, size, row, chunkCorrupted},
		{"empty", 0, 0, row, 0},
		{"half", 0, size / 2, row, 0},
		{"shifted", row, size, row, 0},
		{"narrow stride", 0, size, row - 4, 0},
		{"wide stride", 0, size, row + 4, 0},
		{"no stride", 0, size, 0, 0},
		{"negative stride", 0, size, uint32(1<<32 - row), 0},
		{"largest", 0, 1<<32 - 1, 1<<32 - 1, 0},
	} {
		d.draw(1, 99, row)
		d.chunk(1, tc.offset, tc.size, tc.stride, tc.flags)
		if got := d.cycle(1); got != 1 {
			t.Errorf("%s: the client gave back buffer %d, want 1", tc.name, int32(got))
		}
		select {
		case <-s.Changed():
			t.Errorf("%s: the picture was taken", tc.name)
		default:
		}
	}
	// A buffer that does not exist.
	if got := d.cycle(uint32(len(d.buffers))); got != noID {
		t.Errorf("the client gave back buffer %d, want none", int32(got))
	}

	var img screen.Image
	if err := s.Copy(&img); err != nil {
		t.Fatalf("Copy: %v", err)
	}
	comparePicture(t, &img, 1000, 700, 1)

	if n := d.warnings.Load(); n != 1 {
		t.Errorf("the client logged %d warnings, want one for the format", n)
	}

	// An offset counts modulo the buffer, and a size over it is cut off.
	d.draw(1, 2, row)
	d.chunk(1, size, 1<<31, row, 0)
	d.cycle(1)
	expectPicture(t, s, 1000, 700, 2)
}

// TestPipeWire_ShrunkMemory takes a buffer's memory away under the client. The
// copy then fails, where the fault would end the process otherwise.
func TestPipeWire_ShrunkMemory(t *testing.T) {
	d, s := connectStream(t, recording16)
	d.resize(64, 64, 256, 3)
	d.draw(0, 1, 256)
	d.cycle(0)
	expectPicture(t, s, 64, 64, 1)
	if err := unix.Ftruncate(d.blocks[101], 0); err != nil {
		t.Fatal(err)
	}
	var img screen.Image
	if err := s.Copy(&img); !errors.Is(err, errUnmappable) {
		t.Errorf("Copy from memory that is gone: %v, want %v", err, errUnmappable)
	}
	d.draw(1, 2, 256)
	d.cycle(1)
	expectPicture(t, s, 64, 64, 2)
}

// failsCleanly ends the connection in every way the other end can, each in a
// subtest of t, before Connect returns. The client returns an error and
// releases all it holds.
func failsCleanly(t *testing.T) {
	refusal := func(object uint32, text string) []byte {
		return podStruct(podInt(int32(object)), podInt(9), podInt(-int32(unix.EINVAL)), podString(text))
	}
	header := func(object uint32, opcode uint8, size, descriptors uint32) []byte {
		return appendWords(nil, object, uint32(opcode)<<24|size, 0, descriptors)
	}
	write := func(d *fakeDaemon, b []byte) {
		d.t.Helper()
		if _, err := d.socket.socket.Write(b); err != nil {
			d.t.Fatal(err)
		}
	}
	dmaBuf := func(d *fakeDaemon) {
		const first = 200
		for i := range uint32(2) {
			fd := d.memfd(4000 * 700)
			d.announce(first+i, 2+i, fd)
			_ = unix.Close(fd)
		}
		d.send(nodeObject, nodePortUseBuffers, buffersMessage(d.mix, first, 1, dataMemID, 4000*700))
	}
	for _, tc := range []struct {
		name string
		// until says how much of the recording comes first.
		until func(any) bool
		fail  func(d *fakeDaemon)
		want  error
		text  string
	}{
		{"lost at once", nil, func(d *fakeDaemon) { d.socket.close() }, io.EOF, "closed the connection"},
		{"lost on the way", formatSet, func(d *fakeDaemon) { d.socket.close() }, nil, ""},
		{"truncated header", nodeBound, func(d *fakeDaemon) {
			write(d, header(coreObject, corePing, 32, 0)[:7])
			d.socket.close()
		}, io.ErrUnexpectedEOF, "inside a message"},
		{"truncated message", nodeBound, func(d *fakeDaemon) {
			write(d, append(header(coreObject, corePing, 32, 0), 1, 2, 3))
			d.socket.close()
		}, io.ErrUnexpectedEOF, "inside a message"},
		{"truncated arguments", nodeBound, func(d *fakeDaemon) {
			d.send(coreObject, corePing, podStruct(podInt(2)))
		}, errMalformed, "event 2 of object 0"},
		{"arguments of another type", nodeBound, func(d *fakeDaemon) {
			d.send(coreObject, coreBoundID, podStruct(podInt(linkObject), podString("37")))
		}, errMalformed, "type 8"},
		{"over the size limit", nodeBound, func(d *fakeDaemon) {
			write(d, header(nodeObject, nodePortSetParam, maxPayloadBytes+1, 0))
		}, errTooLarge, "1048577 bytes"},
		{"descriptor announced and not sent", nodeBound, func(d *fakeDaemon) {
			payload := podStruct(podInt(50), podID(dataMemFd), pod(typeFd, order.AppendUint64(nil, 0)), podInt(3))
			write(d, append(header(coreObject, coreAddMemory, uint32(len(payload)), 1), payload...))
		}, errMissingDescriptor, "has 1 and 0 arrived"},
		{"descriptor not announced", nodeBound, func(d *fakeDaemon) {
			d.send(coreObject, coreAddMemory, podStruct(podInt(50), podID(dataMemFd), pod(typeFd, order.AppendUint64(nil, 0)), podInt(3)))
		}, errMissingDescriptor, "number 0 of 0"},
		{"descriptor index out of range", nodeBound, func(d *fakeDaemon) {
			fd := d.eventfd()
			defer func() { _ = unix.Close(fd) }()
			d.send(nodeObject, nodeTransport, podStruct(pod(typeFd, order.AppendUint64(nil, 7)), pod(typeFd, order.AppendUint64(nil, 0)),
				podInt(0), podInt(0), podInt(2312)), fd)
		}, errMissingDescriptor, "number 7 of 1"},
		{"unknown memory", linkBound, func(d *fakeDaemon) {
			d.send(nodeObject, nodeSetIO, podStruct(podID(ioPosition), podInt(99), podInt(0), podInt(64)))
		}, errUnmappable, "block 99"},
		{"range outside its memory", linkBound, func(d *fakeDaemon) {
			d.send(nodeObject, nodeSetIO, podStruct(podID(ioPosition), podInt(0), podInt(2300), podInt(64)))
		}, errUnmappable, "64 bytes at 2300 of 2312"},
		{"record too short", nodeBound, func(d *fakeDaemon) {
			memory, wake := d.memfd(100), d.eventfd()
			defer closeAll([]int{memory, wake})
			d.announce(60, dataMemFd, memory)
			d.send(nodeObject, nodeTransport, podStruct(pod(typeFd, order.AppendUint64(nil, 0)), pod(typeFd, order.AppendUint64(nil, 0)),
				podInt(60), podInt(0), podInt(100)), wake)
		}, errUnmappable, "record of 100 bytes"},
		{"refused node", linkBound, func(d *fakeDaemon) {
			d.send(coreObject, coreError, refusal(nodeObject, "no permission"))
		}, unix.EINVAL, "object 2: no permission"},
		{"no such source", nodeBound, func(d *fakeDaemon) {
			d.send(coreObject, coreError, refusal(linkObject, "unknown output node 32"))
		}, unix.EINVAL, "object 3: unknown output node 32"},
		{"no common format", linkBound, func(d *fakeDaemon) {
			d.send(coreObject, coreError, refusal(linkObject, "no more input formats"))
		}, ErrNoSharedMemory, "no more input formats"},
		{"another format", linkBound, func(d *fakeDaemon) {
			d.send(nodeObject, nodePortSetParam, podStruct(podInt(0), podInt(0), podID(paramFormat), podInt(0),
				podObject(objectFormat, paramFormat, podProperty(formatMediaType, podID(mediaVideo)),
					podProperty(formatMediaSubtype, podID(mediaRaw)), podProperty(formatVideoFormat, podID(11)))))
		}, nil, "only 8 was offered"},
		{"a picture without a size", linkBound, func(d *fakeDaemon) {
			d.send(nodeObject, nodePortSetParam, formatMessage(0, 700))
		}, nil, "0 by 700"},
		{"memory of the GPU", formatSet, dmaBuf, ErrNoSharedMemory, "memory of type 3"},
		{"buffers that stay empty", formatSet, func(d *fakeDaemon) {
			for range maxRelinks {
				d.send(nodeObject, nodePortUseBuffers, buffersMessage(d.mix, 0, 2, noID, 0))
				if m := d.await(coreObject, coreDestroyObject); !bytes.Equal(m.payload, destroyLink()) {
					d.t.Fatalf("the client removed %x, want the link", m.payload)
				}
				d.send(coreObject, coreRemoveID, podStruct(podInt(linkObject)))
				d.await(coreObject, coreCreateObject)
			}
			d.send(nodeObject, nodePortUseBuffers, buffersMessage(d.mix, 0, 2, noID, 0))
		}, ErrNoSharedMemory, "made 21 times"},
		{"no buffers", formatSet, func(*fakeDaemon) {}, ErrNoSharedMemory, "within"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wait := 5 * time.Second
			if tc.name == "no buffers" {
				wait = 50 * time.Millisecond
			}
			d, result := startStream(t, recording16, wait)
			if tc.until != nil {
				d.play(tc.until)
			}
			tc.fail(d)
			var r connected
			select {
			case r = <-result:
			case <-time.After(10 * time.Second):
				t.Fatal("Connect did not return")
			}
			if r.err == nil {
				_ = r.stream.Close()
				t.Fatal("Connect succeeded")
			}
			if tc.want != nil && !errors.Is(r.err, tc.want) {
				t.Errorf("Connect: %v, want %v", r.err, tc.want)
			}
			if tc.want != ErrNoSharedMemory && errors.Is(r.err, ErrNoSharedMemory) {
				t.Errorf("Connect blames the memory: %v", r.err)
			}
			if !strings.HasPrefix(r.err.Error(), "desktop: pipewire: ") || !strings.Contains(r.err.Error(), tc.text) {
				t.Errorf("Connect: %q does not say %q", r.err, tc.text)
			}
		})
	}
}

// lostWhileRunning ends a running stream with the reason.
func lostWhileRunning(t *testing.T) {
	d, s := connectStream(t, recording16)
	if err := s.Err(); err != nil {
		t.Errorf("Err of a running stream: %v", err)
	}
	d.draw(0, 1, 4000)
	d.cycle(0)
	expectPicture(t, s, 1000, 700, 1)
	d.socket.close()
	if err := expectEnd(t, s); err == nil {
		t.Error("the stream ended without an error")
	}
	if err := s.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

// TestPipeWire_Close ends a stream from several goroutines, while one copies.
func TestPipeWire_Close(t *testing.T) {
	d, s := connectStream(t, recording10)
	d.draw(0, 1, 4000)
	d.cycle(0)
	await(t, s)
	copied := make(chan error, 1)
	go func() {
		var img screen.Image
		for {
			if err := s.Copy(&img); err != nil {
				copied <- err
				return
			}
		}
	}()
	closed := make(chan error, 2)
	for range cap(closed) {
		go func() { closed <- s.Close() }()
	}
	for range cap(closed) {
		if err := <-closed; err != nil {
			t.Errorf("Close: %v", err)
		}
	}
	if err := <-copied; !errors.Is(err, ErrNoPicture) {
		t.Errorf("Copy after Close: %v, want ErrNoPicture", err)
	}
	if err := s.Err(); err != nil {
		t.Errorf("Err after Close: %v", err)
	}
}

// TestPipeWire_KeepsABufferWhileItIsCopied lets pictures arrive during a copy.
func TestPipeWire_KeepsABufferWhileItIsCopied(t *testing.T) {
	var q queue
	if _, ok := q.beginCopy(); ok {
		t.Error("a copy began without a picture")
	}
	q.put(picture{buffer: 0})
	p, ok := q.beginCopy()
	if !ok || p.buffer != 0 {
		t.Fatalf("beginCopy() = %v, %v", p, ok)
	}
	q.put(picture{buffer: 1})
	if got := q.giveBack(); got != noID {
		t.Errorf("buffer %d went back during the copy", got)
	}
	q.put(picture{buffer: 2})
	if got := q.giveBack(); got != 1 {
		t.Errorf("giveBack() = %d, want 1, which nobody reads", int32(got))
	}
	q.endCopy()
	if got := q.giveBack(); got != 0 {
		t.Errorf("giveBack() = %d, want 0 after the copy", int32(got))
	}
	// The newest stays after a copy of it.
	if p, _ := q.beginCopy(); p.buffer != 2 {
		t.Errorf("the newest is buffer %d, want 2", p.buffer)
	}
	q.endCopy()
	if got := q.giveBack(); got != noID {
		t.Errorf("the newest buffer %d went back", got)
	}
	// A picture in the buffer that already holds the newest replaces it.
	q.put(picture{buffer: 2, offset: 8})
	q.skip(2)
	if got := q.giveBack(); got != noID {
		t.Errorf("the newest buffer %d went back", got)
	}
}

// TestConnect dials a daemon that never answers, and one that is not there.
func TestConnect(t *testing.T) {
	checkReleased(t)
	path := filepath.Join(t.TempDir(), "pipewire-0")
	if _, err := Connect(t.Context(), path, 1, fakeLogger(t)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Connect without a daemon: %v, want %v", err, os.ErrNotExist)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := Connect(ctx, path, 1, fakeLogger(t)); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Connect to a silent daemon: %v, want %v", err, context.DeadlineExceeded)
	}
}

// TestGuarded_OtherPanics passes on a panic that is not a fault of the memory.
func TestGuarded_OtherPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("the panic was swallowed")
		}
	}()
	_ = guarded(func() { panic("a bug") })
}

// FuzzPipeWireDecode feeds the framing and the decoder of the events with what
// a daemon might send. The seeds are the recorded messages.
func FuzzPipeWireDecode(f *testing.F) {
	for _, recording := range recordings {
		messages, _ := readRecording(f, recording.path)
		for _, m := range messages {
			if m.from == fromDaemon {
				f.Add(append(appendWords(nil, m.object, uint32(m.opcode)<<24|uint32(len(m.payload)), 0, uint32(len(m.descriptors))), m.payload...), uint8(2))
			}
		}
	}
	f.Add([]byte{0, 0, 0, 0, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0}, uint8(0))
	f.Fuzz(func(t *testing.T, stream []byte, descriptors uint8) {
		c := &conn{data: append([]byte(nil), stream...)}
		for i := range descriptors {
			// Numbers no open descriptor has.
			c.fds = append(c.fds, 1<<30+int(i))
		}
		for {
			before := len(c.data)
			m, err := c.parse()
			if m == nil || err != nil {
				return
			}
			if len(c.data) >= before {
				t.Fatal("a message took no data")
			}
			event, err := decode(m.object, m.opcode, m.payload)
			if err != nil && event != nil {
				t.Fatalf("an event and an error: %v, %v", event, err)
			}
			if e, ok := event.(formatEvent); ok && e.format != nil {
				if w, h := e.format.width, e.format.height; w < 1 || h < 1 || w > maxSide || h > maxSide {
					t.Fatalf("a picture of %d by %d", w, h)
				}
			}
			if e, ok := event.(buffersEvent); ok && len(e.buffers) > maxAnnouncedBuffers {
				t.Fatalf("%d buffers", len(e.buffers))
			}
		}
	})
}
