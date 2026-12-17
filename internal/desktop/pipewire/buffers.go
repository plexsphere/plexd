//go:build linux

package pipewire

import (
	"fmt"

	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// Where the fields of a port's buffer area and of a chunk lie: struct
// spa_io_buffers and struct spa_chunk.
const (
	areaStatus = 0
	areaBuffer = 4

	chunkOffset = 0
	chunkSize   = 4
	chunkStride = 8
	chunkFlags  = 12
	chunkBytes  = 16

	chunkCorrupted = 1 << 0
)

// What a port's buffer area says.
const (
	areaNeedsData = 1
	areaHasData   = 2
)

// buffer is one of the buffers pictures arrive in.
type buffer struct {
	shell  *mapping
	chunk  int
	pixels *mapping
}

func (b *buffer) unmap() {
	b.shell.unmap()
	b.pixels.unmap()
}

// picture is a picture in a buffer, with the place its chunk gave it.
type picture struct {
	buffer         uint32
	offset, stride int
}

// locate reads the chunk of the buffer, each field once, because Mutter shares
// its memory and can write it at any time. ok is false for a buffer that
// carries no picture: Mutter marks a failed copy as corrupted and leaves its
// size at 0.
func (b *buffer) locate(format videoFormat) (offset, stride int, ok bool, err error) {
	flags := b.shell.load(b.chunk + chunkFlags)
	size := uint64(b.shell.load(b.chunk + chunkSize))
	if flags&chunkCorrupted != 0 || size == 0 {
		return 0, 0, false, nil
	}
	length := uint64(len(b.pixels.data))
	start := uint64(b.shell.load(b.chunk+chunkOffset)) % length
	step := b.shell.load(b.chunk + chunkStride)
	row := uint64(format.width) * bytesPerPixel
	need := uint64(step)*uint64(format.height-1) + row
	if step > maxInt32 || uint64(step) < row || need > min(size, length-start) {
		return 0, 0, false, fmt.Errorf("a picture of %d by %d with a stride of %d bytes does not fit %d bytes at %d of %d",
			format.width, format.height, int32(step), size, start, length)
	}
	return int(start), int(step), true, nil
}

// copyTo copies the picture of size format at offset into dst.
func (b *buffer) copyTo(dst *screen.Image, format videoFormat, offset, stride int) {
	dst.Resize(format.width, format.height)
	src := b.pixels.data[offset:]
	if stride == dst.Stride {
		copy(dst.Pix, src)
		return
	}
	for y := range format.height {
		copy(dst.Pix[y*dst.Stride:(y+1)*dst.Stride], src[y*stride:])
	}
}

// queue says which buffer holds the newest picture and which ones go back to
// Mutter. The client keeps the newest until a newer one arrives, because a
// picture of a still screen is asked for again and again, and gives back one
// per cycle, which is all the port's area has room for.
type queue struct {
	newest *picture
	// copying is the buffer a Copy reads at the moment. It does not go back
	// before the copy is done.
	copying *uint32
	spent   []uint32
}

// put makes p the newest picture.
func (q *queue) put(p picture) {
	old := q.newest
	q.newest = &p
	if old != nil && old.buffer != p.buffer && !q.isCopying(old.buffer) {
		q.spent = append(q.spent, old.buffer)
	}
}

// skip gives buffer back unread.
func (q *queue) skip(buffer uint32) {
	if q.newest == nil || q.newest.buffer != buffer {
		q.spent = append(q.spent, buffer)
	}
}

// giveBack returns the next buffer for Mutter, or noID.
func (q *queue) giveBack() uint32 {
	if len(q.spent) == 0 {
		return noID
	}
	next := q.spent[0]
	q.spent = append(q.spent[:0], q.spent[1:]...)
	return next
}

func (q *queue) isCopying(buffer uint32) bool { return q.copying != nil && *q.copying == buffer }

// beginCopy returns the newest picture and keeps its buffer until endCopy.
func (q *queue) beginCopy() (picture, bool) {
	if q.newest == nil {
		return picture{}, false
	}
	p := *q.newest
	q.copying = &p.buffer
	return p, true
}

func (q *queue) endCopy() {
	if q.newest != nil && q.copying != nil && q.newest.buffer != *q.copying {
		q.spent = append(q.spent, *q.copying)
	}
	q.copying = nil
}
