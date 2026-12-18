//go:build linux && (amd64 || arm64)

package cmd

import (
	"context"
	"log/slog"
	"sync"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/tunnel"
)

// This file holds what plexd up needs to serve a screen: the WebRTC stack
// behind desktop.Connect, the session helper's desktop mode and the status
// report. Only the builds that serve desktop sessions compile it, and
// up_desktop_other.go stands in for it elsewhere, so that plexd up adds none of
// it to the other builds.

// desktopSessionDeps returns what the session manager serves desktop sessions
// with. allowed is false when the node's operator turned them off, through
// tunnel.desktop_sessions_enabled or tunnel.enabled. Such a node gets the
// reporter alone: the manager refuses its desktop entries and posts their
// turned_off rows through it, and nothing in plexd can open the screen.
//
// The STUN servers are read at every attach, because an agent setting can
// change them while plexd runs.
func desktopSessionDeps(allowed bool, verifier *api.Ed25519Verifier, reporter tunnel.DesktopReporter, stunServers func() []string, logger *slog.Logger) tunnel.DesktopSessionDeps {
	deps := tunnel.DesktopSessionDeps{Reporter: reporter}
	if !allowed {
		return deps
	}
	deps.Keys = verifier
	deps.Opener = newDesktopOpener(verifier, logger)
	deps.Connect = desktop.Connect
	deps.STUNServers = stunServers
	return deps
}

// newDesktopOpener returns the opener desktop sessions open the screen through:
// the session helper, which finds the screen and starts the screen agent as the
// user it belongs to.
//
// A child helper started from inside plexd's sandbox could neither read a
// user's display nor become that user, so under systemd a missing socket
// declines every attach, and OpenDesktop names the remedy to the viewer. It is
// warned about once here as well, apart from the warning about ssh sessions,
// which a node may serve without desktop sessions and the other way round.
func newDesktopOpener(verifier *api.Ed25519Verifier, logger *slog.Logger) desktop.Opener {
	if helperSocketMissingUnderSystemd() {
		logger.Warn("plexd-session-helper.socket is not listening; desktop sessions are declined, since plexd's own sandbox cannot reach a screen",
			"socket", sessionHelperSocket,
		)
	}
	return helperDesktopOpener{newSessionHelperClient(verifier, logger)}
}

// helperDesktopOpener opens the screen through the session helper.
type helperDesktopOpener struct {
	client *tunnel.SessionHelperClient
}

func (o helperDesktopOpener) Open(ctx context.Context, req desktop.OpenRequest, onAwaiting func()) (desktop.Source, error) {
	return o.client.OpenDesktop(ctx, req, onAwaiting)
}

// startDesktopStatusReporter tells the control plane, from a goroutine of its
// own, whether this node serves desktop sessions. enabled is false when the
// node's operator turned them off. The configuration is read once per start, so
// the one report of a start covers every change; the goroutine ends once the
// control plane took the report or refused it, or with ctx.
func startDesktopStatusReporter(ctx context.Context, wg *sync.WaitGroup, client *api.ControlPlane, nodeID string, enabled bool, logger *slog.Logger) {
	reporter := desktop.NewStatusReporter(client, nodeID, enabled, logger)
	wg.Add(1)
	go func() {
		defer wg.Done()
		reporter.Run(ctx)
	}()
}
