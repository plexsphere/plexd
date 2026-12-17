//go:build linux

package pipewire

import (
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

// maxMapBytes bounds one mapping. It is the largest picture the client offers
// to take.
const maxMapBytes = maxSide * maxSide * bytesPerPixel

// errUnmappable is returned for a range of shared memory that cannot be used.
var errUnmappable = errors.New("unusable shared memory")

// region names a range of a memory block the daemon announced.
type region struct{ memory, offset, size uint32 }

// mapping is a range of shared memory. Other processes write it at any time,
// so its words are read and written with atomics, once each.
type mapping struct {
	data []byte
	// pages is what was mapped: data, widened to whole pages.
	pages []byte
}

// mapShared maps size bytes at offset of the file behind fd, which the caller
// keeps and may close afterwards.
func mapShared(fd int, offset, size uint32, writable bool) (*mapping, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("%w: %w", errUnmappable, err)
	}
	end := uint64(offset) + uint64(size)
	if size == 0 || st.Size < 0 || end > uint64(st.Size) {
		return nil, fmt.Errorf("%w: %d bytes at %d of %d", errUnmappable, size, offset, st.Size)
	}
	lead := offset % uint32(unix.Getpagesize())
	length := uint64(lead) + uint64(size)
	if length > maxMapBytes {
		return nil, fmt.Errorf("%w: %d bytes are over the limit", errUnmappable, size)
	}
	prot := unix.PROT_READ
	if writable {
		prot |= unix.PROT_WRITE
	}
	pages, err := unix.Mmap(fd, int64(offset-lead), int(length), prot, unix.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("%w: mmap: %w", errUnmappable, err)
	}
	return &mapping{data: pages[lead:], pages: pages}, nil
}

// unmap releases the mapping. It may be nil.
func (m *mapping) unmap() {
	if m != nil {
		_ = unix.Munmap(m.pages)
	}
}

// holds reports whether the mapping has size bytes at offset, aligned for the
// atomics.
func (m *mapping) holds(offset, size uint64) bool {
	return offset%4 == 0 && uintptr(unsafe.Pointer(&m.data[0]))%4 == 0 && offset+size <= uint64(len(m.data))
}

func (m *mapping) word(offset int) *uint32 {
	return (*uint32)(unsafe.Pointer(&m.data[offset : offset+4][0]))
}

func (m *mapping) load(offset int) uint32     { return atomic.LoadUint32(m.word(offset)) }
func (m *mapping) store(offset int, v uint32) { atomic.StoreUint32(m.word(offset), v) }
func (m *mapping) swap(offset int, v uint32) uint32 {
	return atomic.SwapUint32(m.word(offset), v)
}

func (m *mapping) compareAndSwap(offset int, old, v uint32) bool {
	return atomic.CompareAndSwapUint32(m.word(offset), old, v)
}

// decrement takes one off a signed count and returns what is left.
func (m *mapping) decrement(offset int) int32 {
	return int32(atomic.AddUint32(m.word(offset), ^uint32(0)))
}

// guarded runs f, which touches shared memory. Its owner can shrink the file
// behind it at any time unless it is sealed, and the next access then raises
// SIGBUS, which would end the process. This makes it an error.
func guarded(f func()) (err error) {
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		fault, ok := r.(interface {
			runtime.Error
			Addr() uintptr
		})
		if !ok {
			panic(r)
		}
		err = fmt.Errorf("%w: its owner took it away: %w", errUnmappable, fault)
	}()
	f()
	return nil
}
