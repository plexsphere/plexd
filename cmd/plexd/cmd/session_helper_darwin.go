//go:build darwin

package cmd

import (
	"crypto/ed25519"
	"errors"
	"log/slog"

	"github.com/plexsphere/plexd/internal/tunnel"
)

// sessionHelperTrust returns the keys plexd passed the child helper. macOS has
// no helper socket and no trust anchor of its own: plexd runs as root under
// launchd with no sandbox, so a helper with a key plexd cannot write would
// guard nothing. plexd opens no screen on macOS.
func sessionHelperTrust(_ *slog.Logger) ([]ed25519.PublicKey, tunnel.HelperDesktopConfig, error) {
	var none tunnel.HelperDesktopConfig
	if !sessionHelperChild {
		return nil, none, errors.New("plexd session-helper: plexd starts it as its own child (--child); macOS has no helper socket")
	}
	if len(sessionHelperTrustedKeys) == 0 {
		return nil, none, errors.New("--child needs at least one --trusted-key")
	}
	keys, err := parseTrustedKeys(sessionHelperTrustedKeys)
	return keys, none, err
}
