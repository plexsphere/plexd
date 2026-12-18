//go:build !(linux && (amd64 || arm64))

package cmd

import (
	"context"
	"log/slog"
	"sync"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/tunnel"
)

// desktopSessionDeps returns the reporter alone: this build serves no desktop
// sessions, and the dispatcher settles their entries as unsupported. It names
// nothing that serves a screen, so the linker leaves the WebRTC stack out.
func desktopSessionDeps(_ bool, _ *api.Ed25519Verifier, reporter tunnel.DesktopReporter, _ func() []string, _ *slog.Logger) tunnel.DesktopSessionDeps {
	return tunnel.DesktopSessionDeps{Reporter: reporter}
}

// startDesktopStatusReporter sends no report: for a node that never reported,
// the control plane issues no desktop session and answers 409
// desktop_not_served.
func startDesktopStatusReporter(context.Context, *sync.WaitGroup, *api.ControlPlane, string, bool, *slog.Logger) {
}
