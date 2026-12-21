//go:build linux && (amd64 || arm64)

package cmd

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/tunnel"
)

// This file holds what plexd up needs to serve a screen: the WebRTC stack
// behind desktop.Connect, the session helper's desktop mode and the status
// report. Only the builds that serve desktop sessions compile it, and
// up_desktop_other.go stands in for it elsewhere, so that plexd up adds none of
// it to the other builds.

// desktopKeeperDir is where the session helpers that keep a new desktop
// listen. The tests point it away from the host's, which TestMain does for
// every test of the package.
var desktopKeeperDir = tunnel.DefaultDesktopKeeperDir

// keptDesktopStartSweepTimeout bounds the sweep sweepKeptDesktops runs at the
// start, as the session dispatcher bounds its own.
const keptDesktopStartSweepTimeout = 10 * time.Second

// desktopSessionDeps returns what the session manager serves desktop sessions
// with. allowed is false when the node's operator turned them off, through
// tunnel.desktop_sessions_enabled or tunnel.enabled. Such a node gets the
// reporter and the keeper alone: the manager refuses its desktop entries and
// posts their turned_off rows through the reporter, the keeper ends the new
// desktops an earlier start kept, and nothing in plexd can open the screen.
//
// The STUN servers are read at every attach, because an agent setting can
// change them while plexd runs. A node that serves desktop sessions also
// gets relay, with which each attach fetches its relay offer and offers the
// relayed path through a bridge; one that refuses them gets none of it. A
// zero relay, which plexd up passes when WireGuard setup failed, fetches no
// offer and offers no relayed path.
func desktopSessionDeps(allowed bool, verifier *api.Ed25519Verifier, reporter tunnel.DesktopReporter, stunServers func() []string, relay desktopRelayWiring, logger *slog.Logger) tunnel.DesktopSessionDeps {
	deps := tunnel.DesktopSessionDeps{Reporter: reporter}
	if !allowed {
		// Not through newDesktopOpener: its warning about the helper's socket
		// is for a node that serves desktop sessions, and ending a desktop
		// needs no helper.
		deps.Keeper = helperDesktopOpener{newDesktopHelperClient(verifier, logger)}
		return deps
	}
	opener := newDesktopOpener(verifier, logger)
	deps.Keys = verifier
	deps.Opener = opener
	deps.Keeper = opener
	deps.Connect = desktop.Connect
	deps.STUNServers = stunServers
	deps.Relays = relay.Relays
	deps.PeerMeshAddr = relay.PeerMeshAddr
	deps.MeshAddr = relay.MeshAddr
	deps.OpenPinhole = relay.OpenPinhole
	return deps
}

// desktopHeartbeatFeatures returns the heartbeat features of desktop
// sessions: desktop_relay when the node's operator allows desktop sessions
// and WireGuard came up, so that the relayed path has the mesh address it
// gathers on, and none otherwise. This build serves desktop sessions, and
// plexd up wires their relayed path under the same two conditions, so the
// node fetches a relay offer only when it declares desktop_relay.
func desktopHeartbeatFeatures(allowed, wgReady bool) []string {
	if !allowed || !wgReady {
		return nil
	}
	return []string{api.FeatureDesktopRelay}
}

// newDesktopOpener returns the opener desktop sessions open the screen through:
// the session helper, which finds the screen and starts the screen agent as the
// user it belongs to, or starts and keeps a new desktop.
//
// A child helper started from inside plexd's sandbox could neither read a
// user's display nor become that user, so under systemd a missing socket
// declines every attach, and OpenDesktop names the remedy to the viewer. It is
// warned about once here as well, apart from the warning about ssh sessions,
// which a node may serve without desktop sessions and the other way round.
func newDesktopOpener(verifier *api.Ed25519Verifier, logger *slog.Logger) helperDesktopOpener {
	if helperSocketMissingUnderSystemd() {
		logger.Warn("plexd-session-helper.socket is not listening; desktop sessions are declined, since plexd's own sandbox cannot reach a screen",
			"socket", sessionHelperSocket,
		)
	}
	return helperDesktopOpener{newDesktopHelperClient(verifier, logger)}
}

// newDesktopHelperClient returns the session helper's client as
// newSessionHelperClient builds it, looking for the keepers of new desktops in
// desktopKeeperDir.
func newDesktopHelperClient(verifier *api.Ed25519Verifier, logger *slog.Logger) *tunnel.SessionHelperClient {
	client := newSessionHelperClient(verifier, logger)
	client.SetDesktopKeeperDir(desktopKeeperDir)
	return client
}

// helperDesktopOpener opens the screen through the session helper, and ends
// the new desktops the helpers keep.
type helperDesktopOpener struct {
	client *tunnel.SessionHelperClient
}

func (o helperDesktopOpener) Open(ctx context.Context, req desktop.OpenRequest, onAwaiting func()) (desktop.Source, error) {
	return o.client.OpenDesktop(ctx, req, onAwaiting)
}

func (o helperDesktopOpener) End(ctx context.Context, sessionID string) error {
	return o.client.EndDesktop(ctx, sessionID)
}

func (o helperDesktopOpener) Sweep(ctx context.Context, live []string) error {
	return o.client.SweepDesktops(ctx, live)
}

// sweepKeptDesktops ends every new desktop this node keeps, from a goroutine of
// its own that wg tracks, within keptDesktopStartSweepTimeout. plexd up calls
// it when desktop sessions are not allowed, so a node whose operator turned
// them off ends what an earlier start kept at once. The session dispatcher
// sweeps after each pass as well, but only after a successful pull.
func sweepKeptDesktops(ctx context.Context, wg *sync.WaitGroup, logger *slog.Logger) {
	// The sweep never starts a child helper, so the client needs no keys.
	client := newDesktopHelperClient(nil, logger)
	wg.Go(func() {
		ctx, cancel := context.WithTimeout(ctx, keptDesktopStartSweepTimeout)
		defer cancel()
		if err := client.SweepDesktops(ctx, nil); err != nil {
			logger.Warn("kept desktops were not swept", "error", err)
		}
	})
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
