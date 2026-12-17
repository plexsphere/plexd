//go:build linux

package gnome

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/plexsphere/plexd/internal/desktop/pipewire"
	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// stream is a pipewire.Stream with the errors of this package.
type stream struct{ *pipewire.Stream }

// Copy returns errNoPicture whenever pipewire has none to give: before the
// first picture, between two sizes, and after the stream ended.
func (s stream) Copy(dst *screen.Image) error {
	err := s.Stream.Copy(dst)
	if errors.Is(err, pipewire.ErrNoPicture) {
		return errNoPicture
	}
	return err
}

// openPipeWire is options.openPicture outside the tests.
func openPipeWire(ctx context.Context, socket string, nodeID uint32, logger *slog.Logger) (picture, error) {
	s, err := pipewire.Connect(ctx, socket, nodeID, logger)
	if errors.Is(err, pipewire.ErrNoSharedMemory) {
		return nil, fmt.Errorf("%w: %w", errNoSharedMemory, err)
	}
	if err != nil {
		return nil, err
	}
	return stream{s}, nil
}
