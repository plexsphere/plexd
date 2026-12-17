//go:build linux

package gnome

import (
	"errors"
	"strings"
	"testing"

	"github.com/plexsphere/plexd/internal/desktop/pipewire"
	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// TestOpenPipeWire proves that the refusals of the pipewire package arrive as
// the ones the backend acts on. The wait for buffers is pipewire's own 5 s.
func TestOpenPipeWire(t *testing.T) {
	t.Parallel()
	t.Run("no socket", func(t *testing.T) {
		t.Parallel()
		_, err := openPipeWire(t.Context(), "/nonexistent/pipewire-0", 42, discard())
		if err == nil || errors.Is(err, errNoSharedMemory) {
			t.Errorf("openPipeWire = %v, want an error of the connection", err)
		}
	})
	t.Run("no buffers", func(t *testing.T) {
		t.Parallel()
		// A daemon that never answers hands out no buffer.
		socket := strings.TrimPrefix(silentBus(t), "unix:path=")
		_, err := openPipeWire(t.Context(), socket, 42, discard())
		if !errors.Is(err, errNoSharedMemory) {
			t.Errorf("openPipeWire = %v, want %v", err, errNoSharedMemory)
		}
	})
}

// TestStream_CopyWithoutPicture proves that a stream with no picture to give
// says so in the error Grab looks for.
func TestStream_CopyWithoutPicture(t *testing.T) {
	var img screen.Image
	if err := (stream{new(pipewire.Stream)}).Copy(&img); !errors.Is(err, errNoPicture) {
		t.Errorf("Copy = %v, want %v", err, errNoPicture)
	}
}
