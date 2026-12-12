package upgrade

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/plexsphere/plexd/internal/api"
)

// MirrorPlatforms lists the platforms the control plane's plexd download
// mirror serves, which the checksums of its plexd_release block name.
var MirrorPlatforms = []string{"linux-amd64", "linux-arm64", "linux-mipsle"}

// Platform returns the platform of the host as the mirror names it: the
// operating system and the architecture joined by "-", such as linux-amd64.
func Platform() string {
	return goos + "-" + runtime.GOARCH
}

// ChecksumRequired reports whether a service.upgrade dispatch must carry a
// checksum on this host: true unless the mirror serves its platform, whose
// pinned release can stand in for the checksum.
func ChecksumRequired() bool {
	return !slices.Contains(MirrorPlatforms, Platform())
}

// sha256Pattern matches a SHA-256 digest of the plexd_release block.
var sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// DecodeRelease decodes the plexd_release block of a state pull. A nil
// block and the JSON null give nil and no error: no release is pinned.
// Otherwise the block must be a JSON object, whose unknown members are
// ignored, with a version that is not empty, a download_url that is an
// absolute http or https URL with a host, no user info and no trailing
// "/", and checksums whose entries each name a platform, once, with a
// sha256 of 64 lowercase hex digits. The error names the rule the block
// breaks, never a value.
func DecodeRelease(raw json.RawMessage) (*api.NodeStatePlexdRelease, error) {
	if trimmed := bytes.TrimSpace(raw); len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, errors.New("the block is not a JSON object")
	}
	var r api.NodeStatePlexdRelease
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, errors.New("a member of the block is not of its JSON type")
	}
	if r.Version == "" {
		return nil, errors.New("version is empty")
	}
	if err := checkDownloadURL(r.DownloadURL); err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(r.Checksums))
	for i, c := range r.Checksums {
		switch {
		case c.Platform == "":
			return nil, fmt.Errorf("checksums[%d].platform is empty", i)
		case seen[c.Platform]:
			return nil, fmt.Errorf("checksums[%d].platform is listed twice", i)
		case !sha256Pattern.MatchString(c.SHA256):
			return nil, fmt.Errorf("checksums[%d].sha256 is not 64 lowercase hex digits", i)
		}
		seen[c.Platform] = true
	}
	return &r, nil
}

// checkDownloadURL refuses a download_url that is not an absolute http or
// https URL with a host, one with user info, and one ending in "/".
func checkDownloadURL(raw string) error {
	u, err := url.Parse(raw)
	switch {
	case err != nil || !u.IsAbs():
		return errors.New("download_url is not an absolute URL")
	case u.Scheme != "http" && u.Scheme != "https":
		return errors.New("download_url is not an http or https URL")
	case u.Host == "":
		return errors.New("download_url has no host")
	case u.User != nil:
		return errors.New("download_url carries user info")
	case strings.HasSuffix(raw, "/"):
		return errors.New("download_url ends in /")
	}
	return nil
}

// PinnedRelease is the release a state pull pins for this host: the
// block's version and mirror, the host's platform and the SHA-256 the
// block gives for it.
type PinnedRelease struct {
	Version     string
	DownloadURL string
	Platform    string
	SHA256      string
}

// ReleaseHolder holds the plexd_release block of the last state pull.
type ReleaseHolder struct {
	logger *slog.Logger

	mu      sync.Mutex
	release *api.NodeStatePlexdRelease
	// ignoredLogged tells whether "plexd release block ignored" was
	// logged since a block last decoded.
	ignoredLogged bool
}

// NewReleaseHolder returns a holder that holds no block yet.
func NewReleaseHolder(logger *slog.Logger) *ReleaseHolder {
	return &ReleaseHolder{logger: logger}
}

// Handle is a reconcile.DispatchHandler: it replaces the held block with
// the pull's, because the contract keeps nothing from an earlier pull. A
// null block or an absent member clears it, and a nil snapshot changes
// nothing. A block DecodeRelease refuses clears it too, and logs Warn
// "plexd release block ignored" with the reason, once until a block
// decodes. A block whose version or download URL differs from the one held
// logs Info "plexd release pinned".
func (h *ReleaseHolder) Handle(_ context.Context, desired *api.NodeStateSnapshot) {
	if desired == nil {
		return
	}
	r, err := DecodeRelease(desired.PlexdRelease)
	h.mu.Lock()
	defer h.mu.Unlock()
	held := h.release
	h.release = r
	if err != nil {
		if !h.ignoredLogged {
			h.logger.Warn("plexd release block ignored", "reason", err.Error())
			h.ignoredLogged = true
		}
		return
	}
	if r == nil {
		return
	}
	h.ignoredLogged = false
	if held == nil || held.Version != r.Version || held.DownloadURL != r.DownloadURL {
		h.logger.Info("plexd release pinned", "version", r.Version, "download_url", r.DownloadURL)
	}
}

// Pinned returns the release the held block pins for version on this
// host. It is false unless a block is held, version equals the block's
// once a leading "v" is trimmed from both, and the block's checksums list
// Platform().
func (h *ReleaseHolder) Pinned(version string) (PinnedRelease, bool) {
	h.mu.Lock()
	r := h.release
	h.mu.Unlock()
	if r == nil || strings.TrimPrefix(version, "v") != strings.TrimPrefix(r.Version, "v") {
		return PinnedRelease{}, false
	}
	platform := Platform()
	i := slices.IndexFunc(r.Checksums, func(c api.PlexdPlatformChecksum) bool { return c.Platform == platform })
	if i < 0 {
		return PinnedRelease{}, false
	}
	return PinnedRelease{Version: r.Version, DownloadURL: r.DownloadURL, Platform: platform, SHA256: r.Checksums[i].SHA256}, true
}

// Downloader downloads an asset of the plexd download mirror.
// *api.ControlPlane implements it.
type Downloader interface {
	DownloadRelease(ctx context.Context, url string) (io.ReadCloser, error)
}

// MirrorFetcher downloads the assets of a pinned release from the
// control plane's mirror. It fetches the release it was built for: the
// version its methods take is unused, because the mirror serves one
// release.
type MirrorFetcher struct {
	dl Downloader
	r  PinnedRelease
}

// NewMirrorFetcher returns a fetcher of r's assets through dl.
func NewMirrorFetcher(dl Downloader, r PinnedRelease) *MirrorFetcher {
	return &MirrorFetcher{dl: dl, r: r}
}

// FetchBinary downloads the binary of the pinned release for its platform
// and returns its body, capped at maxBinaryBytes as Fetcher caps it. The
// caller must close the returned reader.
func (f *MirrorFetcher) FetchBinary(ctx context.Context, _ string) (io.ReadCloser, error) {
	body, err := f.download(ctx, f.r.Platform)
	if err != nil {
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(body, maxBinaryBytes), body}, nil
}

// FetchBundle downloads the Sigstore bundle of the pinned release's
// binary, read through an io.LimitReader capped at maxBundleBytes.
func (f *MirrorFetcher) FetchBundle(ctx context.Context, _ string) ([]byte, error) {
	asset := f.r.Platform + ".sigstore.json"
	body, err := f.download(ctx, asset)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, maxBundleBytes))
	if err != nil {
		return nil, fmt.Errorf("read pinned release asset %s: %w", asset, err)
	}
	return data, nil
}

// download downloads asset from the mirror.
func (f *MirrorFetcher) download(ctx context.Context, asset string) (io.ReadCloser, error) {
	body, err := f.dl.DownloadRelease(ctx, f.r.DownloadURL+"/"+asset)
	if err != nil {
		return nil, fmt.Errorf("download pinned release asset %s: %w", asset, err)
	}
	return body, nil
}
