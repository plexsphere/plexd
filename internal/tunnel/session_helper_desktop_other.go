//go:build darwin || (linux && !amd64 && !arm64)

package tunnel

import (
	"crypto/ed25519"
	"log/slog"
	"net"
)

// runDesktopHelper refuses the mode: plexd opens no screen on this platform, and
// so it never asks for one.
func runDesktopHelper(_ *net.UnixConn, _ decodedLaunchRequest, _ []ed25519.PublicKey, _ HelperDesktopConfig, refuse func(string) error, _ *slog.Logger) error {
	return refuse("desktop sessions are not supported on this platform")
}
