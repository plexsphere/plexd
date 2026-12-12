package cmd

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/upgrade"
)

// recordingDownloader serves body for every URL and records the URLs.
type recordingDownloader struct {
	urls []string
}

func (d *recordingDownloader) DownloadRelease(_ context.Context, url string) (io.ReadCloser, error) {
	d.urls = append(d.urls, url)
	return io.NopCloser(strings.NewReader("asset")), nil
}

// pinnedReleases pins what the holder holds for this host: the fetcher
// downloads from the block's mirror, and the SHA-256 is the block's for
// upgrade.Platform(). A version the block does not name pins nothing.
func TestPinnedReleases(t *testing.T) {
	sum := strings.Repeat("d", 64)
	holder := upgrade.NewReleaseHolder(slog.New(slog.DiscardHandler))
	holder.Handle(context.Background(), &api.NodeStateSnapshot{PlexdRelease: json.RawMessage(
		`{"version":"v9.9.7","download_url":"http://mock-api:8080/downloads/plexd","checksums":[` +
			`{"platform":"` + upgrade.Platform() + `","sha256":"` + sum + `"}]}`)})
	dl := &recordingDownloader{}
	p := pinnedReleases{holder: holder, dl: dl}

	if _, _, ok := p.Pinned("9.9.6"); ok {
		t.Error("Pinned(9.9.6) = true against a block of v9.9.7")
	}
	fetcher, got, ok := p.Pinned("9.9.7")
	if !ok || got != sum {
		t.Fatalf("Pinned(9.9.7) = %q, %v, want the block's SHA-256", got, ok)
	}
	body, err := fetcher.FetchBinary(context.Background(), "9.9.7")
	if err != nil {
		t.Fatalf("FetchBinary: %v", err)
	}
	_ = body.Close()
	if want := "http://mock-api:8080/downloads/plexd/" + upgrade.Platform(); len(dl.urls) != 1 || dl.urls[0] != want {
		t.Errorf("downloaded %q, want [%s]", dl.urls, want)
	}
}
