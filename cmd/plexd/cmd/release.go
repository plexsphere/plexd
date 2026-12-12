package cmd

import (
	"github.com/plexsphere/plexd/internal/actions"
	"github.com/plexsphere/plexd/internal/upgrade"
)

// pinnedReleases is the actions.PinnedReleases of plexd up: the release the
// last state pull's plexd_release block pins, which holder holds, fetched
// from the control plane's mirror through dl, the control plane client.
type pinnedReleases struct {
	holder *upgrade.ReleaseHolder
	dl     upgrade.Downloader
}

var _ actions.PinnedReleases = pinnedReleases{}

// Pinned returns a fetcher of the pinned release's assets on the mirror and
// the SHA-256 of this host's binary, when the last state pull pins version
// for this host.
func (p pinnedReleases) Pinned(version string) (actions.ReleaseFetcher, string, bool) {
	r, ok := p.holder.Pinned(version)
	if !ok {
		return nil, "", false
	}
	return upgrade.NewMirrorFetcher(p.dl, r), r.SHA256, true
}
