//go:build !(linux && (amd64 || arm64))

package cmd

import (
	"context"
	"log/slog"
	"sync"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/tunnel"
)

// desktopKeeperDir is where the keepers of new desktops listen on the builds
// that serve desktop sessions. This build keeps none and never reads it; it is
// declared so that TestMain points it away from the host on every build.
var desktopKeeperDir = tunnel.DefaultDesktopKeeperDir

// desktopSessionDeps returns the reporter alone: this build serves no desktop
// sessions, and the dispatcher settles their entries as unsupported. It names
// nothing that serves a screen, so the linker leaves the WebRTC stack out, and
// it keeps no new desktop, so there is no Keeper either. It offers no relayed
// path and ignores the relay wiring.
func desktopSessionDeps(_ bool, _ *api.Ed25519Verifier, reporter tunnel.DesktopReporter, _ func() []string, _ desktopRelayWiring, _ *slog.Logger) tunnel.DesktopSessionDeps {
	return tunnel.DesktopSessionDeps{Reporter: reporter}
}

// desktopHeartbeatFeatures returns no feature: this build serves no desktop
// sessions, so it never declares desktop_relay.
func desktopHeartbeatFeatures(_, _ bool) []string {
	return nil
}

// sweepKeptDesktops does nothing: this build keeps no new desktop.
func sweepKeptDesktops(context.Context, *sync.WaitGroup, *slog.Logger) {
}

// startDesktopStatusReporter sends no report: for a node that never reported,
// the control plane issues no desktop session and answers 409
// desktop_not_served.
func startDesktopStatusReporter(context.Context, *sync.WaitGroup, *api.ControlPlane, string, bool, *slog.Logger) {
}
