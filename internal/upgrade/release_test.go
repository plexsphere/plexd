package upgrade

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/plexsphere/plexd/internal/api"
)

// The SHA-256 digests the test blocks carry.
var (
	digestAMD64  = strings.Repeat("a", 64)
	digestARM64  = strings.Repeat("b", 64)
	digestMIPSLE = strings.Repeat("c", 64)
)

// releaseBlock returns a plexd_release block of version at the contract's
// example mirror with the checksums of the three mirror platforms.
func releaseBlock(version string) string {
	return `{"version":"` + version + `","download_url":"https://api.plexsphere.example.com/downloads/plexd","checksums":[` +
		`{"platform":"linux-amd64","sha256":"` + digestAMD64 + `"},` +
		`{"platform":"linux-arm64","sha256":"` + digestARM64 + `"},` +
		`{"platform":"linux-mipsle","sha256":"` + digestMIPSLE + `"}]}`
}

// digestOf returns the test blocks' digest of platform, "" for a platform
// they do not list.
func digestOf(platform string) string {
	switch platform {
	case "linux-amd64":
		return digestAMD64
	case "linux-arm64":
		return digestARM64
	case "linux-mipsle":
		return digestMIPSLE
	}
	return ""
}

func TestDecodeRelease_NullAndAbsent(t *testing.T) {
	for _, raw := range []json.RawMessage{nil, json.RawMessage("null"), json.RawMessage(" null ")} {
		r, err := DecodeRelease(raw)
		if r != nil || err != nil {
			t.Errorf("DecodeRelease(%q) = %+v, %v, want nil, nil", raw, r, err)
		}
	}
}

// The contract's example decodes, and an unknown member is ignored.
func TestDecodeRelease_TheContractsExample(t *testing.T) {
	raw := strings.Replace(releaseBlock("v0.46.0"), `{"version"`, `{"mirror_index":"/downloads/plexd","version"`, 1)
	r, err := DecodeRelease(json.RawMessage(raw))
	if err != nil {
		t.Fatalf("DecodeRelease: %v", err)
	}
	want := api.NodeStatePlexdRelease{
		Version:     "v0.46.0",
		DownloadURL: "https://api.plexsphere.example.com/downloads/plexd",
		Checksums: []api.PlexdPlatformChecksum{
			{Platform: "linux-amd64", SHA256: digestAMD64},
			{Platform: "linux-arm64", SHA256: digestARM64},
			{Platform: "linux-mipsle", SHA256: digestMIPSLE},
		},
	}
	if r == nil || r.Version != want.Version || r.DownloadURL != want.DownloadURL || len(r.Checksums) != 3 ||
		r.Checksums[0] != want.Checksums[0] || r.Checksums[1] != want.Checksums[1] || r.Checksums[2] != want.Checksums[2] {
		t.Errorf("DecodeRelease = %+v, want %+v", r, want)
	}
}

// Each rule's violation is refused with an error that names the rule and
// carries no value of the block.
func TestDecodeRelease_Refusals(t *testing.T) {
	base := releaseBlock("v0.46.0")
	withURL := func(u string) string {
		return strings.Replace(base, "https://api.plexsphere.example.com/downloads/plexd", u, 1)
	}
	tests := []struct {
		name, raw, want string
	}{
		{"an array", `[1,2]`, "the block is not a JSON object"},
		{"a string", `"v0.46.0"`, "the block is not a JSON object"},
		{"a version of another type", `{"version":46,"download_url":"https://m.example/d","checksums":[]}`, "a member of the block is not of its JSON type"},
		{"an empty version", strings.Replace(base, `"v0.46.0"`, `""`, 1), "version is empty"},
		{"a relative download_url", withURL("/downloads/plexd"), "download_url is not an absolute URL"},
		{"an ftp download_url", withURL("ftp://mirror.example/downloads/plexd"), "download_url is not an http or https URL"},
		{"a trailing /", withURL("https://mirror.example/downloads/plexd/"), "download_url ends in /"},
		{"user info", withURL("https://ops:secret@mirror.example/downloads/plexd"), "download_url carries user info"},
		{"no host", withURL("https:///downloads/plexd"), "download_url has no host"},
		{"a sha256 of 63 digits", strings.Replace(base, digestARM64, digestARM64[:63], 1), "checksums[1].sha256 is not 64 lowercase hex digits"},
		{"an uppercase sha256", strings.Replace(base, digestARM64, strings.ToUpper(digestARM64), 1), "checksums[1].sha256 is not 64 lowercase hex digits"},
		{"a platform listed twice", strings.Replace(base, `"linux-mipsle"`, `"linux-amd64"`, 1), "checksums[2].platform is listed twice"},
		{"an empty platform", strings.Replace(base, `"linux-arm64"`, `""`, 1), "checksums[1].platform is empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := DecodeRelease(json.RawMessage(tt.raw))
			if r != nil || err == nil || err.Error() != tt.want {
				t.Fatalf("DecodeRelease = %+v, %v, want nil and %q", r, err, tt.want)
			}
			for _, value := range []string{"secret", "ftp://", digestARM64[:63], "linux-amd64"} {
				if strings.Contains(err.Error(), value) {
					t.Errorf("the error %q holds the value %q", err, value)
				}
			}
		})
	}
}

// syncLog is a log sink the tests read while the holder writes.
type syncLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// lines returns the lines that hold msg.
func (l *syncLog) lines(msg string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for line := range strings.SplitSeq(l.buf.String(), "\n") {
		if strings.Contains(line, `msg="`+msg+`"`) {
			out = append(out, line)
		}
	}
	return out
}

func newTestHolder() (*ReleaseHolder, *syncLog) {
	logs := &syncLog{}
	return NewReleaseHolder(slog.New(slog.NewTextHandler(logs, nil))), logs
}

// handle hands h a pull whose plexd_release member is raw, nil for none.
func handle(h *ReleaseHolder, raw string) {
	snap := &api.NodeStateSnapshot{}
	if raw != "" {
		snap.PlexdRelease = json.RawMessage(raw)
	}
	h.Handle(context.Background(), snap)
}

// With goos linux, Pinned returns the block's SHA-256 for the platform of
// runtime.GOARCH, comparing versions with a leading "v" trimmed. The CI
// architectures the mirror does not serve read false.
func TestReleaseHolder_Pinned(t *testing.T) {
	setGOOS(t, "linux")
	want := digestOf("linux-" + runtime.GOARCH)
	tests := []struct {
		block, version string
	}{
		{"v0.46.0", "0.46.0"},
		{"v0.46.0", "v0.46.0"},
		{"0.46.0", "v0.46.0"},
	}
	for _, tt := range tests {
		h, _ := newTestHolder()
		handle(h, releaseBlock(tt.block))
		r, ok := h.Pinned(tt.version)
		if want == "" {
			if ok {
				t.Errorf("block %s, Pinned(%s) = %+v, true, want false on %s", tt.block, tt.version, r, runtime.GOARCH)
			}
			continue
		}
		wantRelease := PinnedRelease{
			Version:     tt.block,
			DownloadURL: "https://api.plexsphere.example.com/downloads/plexd",
			Platform:    "linux-" + runtime.GOARCH,
			SHA256:      want,
		}
		if !ok || r != wantRelease {
			t.Errorf("block %s, Pinned(%s) = %+v, %v, want %+v, true", tt.block, tt.version, r, ok, wantRelease)
		}
	}
}

// Pinned is false for another version, on darwin, for a block without the
// platform, and after a pull whose block is null, absent or malformed
// following one with a valid block. A nil snapshot keeps the held block.
func TestReleaseHolder_NotPinned(t *testing.T) {
	setGOOS(t, "linux")
	pinned := func(h *ReleaseHolder) bool {
		_, ok := h.Pinned("v0.46.0")
		return ok
	}
	// hostBlock lists the host's own platform, so it pins the host on
	// every architecture the test runs on.
	hostBlock := `{"version":"v0.46.0","download_url":"https://api.plexsphere.example.com/downloads/plexd",` +
		`"checksums":[{"platform":"linux-` + runtime.GOARCH + `","sha256":"` + digestAMD64 + `"}]}`

	h, _ := newTestHolder()
	handle(h, hostBlock)
	if !pinned(h) {
		t.Fatal("Pinned(v0.46.0) = false after a valid block, want true")
	}
	if _, ok := h.Pinned("v0.47.0"); ok {
		t.Error("Pinned(v0.47.0) = true against a block of v0.46.0")
	}
	h.Handle(context.Background(), nil)
	if !pinned(h) {
		t.Error("a nil snapshot dropped the held block")
	}

	setGOOS(t, "darwin")
	if pinned(h) {
		t.Error("Pinned = true with goos darwin")
	}
	setGOOS(t, "linux")

	handle(h, strings.Replace(hostBlock, "linux-"+runtime.GOARCH, "linux-none", 1))
	if pinned(h) {
		t.Error("Pinned = true for a block whose checksums lack the platform")
	}

	for _, next := range []string{"null", "", `{"version":""}`} {
		handle(h, hostBlock)
		if !pinned(h) {
			t.Fatal("Pinned = false after a valid block")
		}
		handle(h, next)
		if pinned(h) {
			t.Errorf("Pinned = true after a pull whose block is %q", next)
		}
	}
}

// Two malformed blocks in a row log the Warn line once, and a valid block
// between them makes the second log it again. A new valid block logs the
// Info line once.
func TestReleaseHolder_Logs(t *testing.T) {
	h, logs := newTestHolder()
	handle(h, `[1]`)
	handle(h, `{"version":""}`)
	ignored := logs.lines("plexd release block ignored")
	if len(ignored) != 1 || !strings.Contains(ignored[0], "level=WARN") || !strings.Contains(ignored[0], `reason="the block is not a JSON object"`) {
		t.Fatalf("ignored lines after two malformed blocks = %q, want one Warn with the first reason", ignored)
	}

	handle(h, releaseBlock("v0.46.0"))
	handle(h, releaseBlock("v0.46.0"))
	pinnedLines := logs.lines("plexd release pinned")
	if len(pinnedLines) != 1 || !strings.Contains(pinnedLines[0], "level=INFO") || !strings.Contains(pinnedLines[0], "version=v0.46.0") ||
		!strings.Contains(pinnedLines[0], "download_url=https://api.plexsphere.example.com/downloads/plexd") {
		t.Errorf("pinned lines after the same block twice = %q, want one Info with the version and the URL", pinnedLines)
	}

	handle(h, `{"version":""}`)
	if n := len(logs.lines("plexd release block ignored")); n != 2 {
		t.Errorf("ignored lines after a valid block and a malformed one = %d, want 2", n)
	}

	handle(h, releaseBlock("v0.47.0"))
	if n := len(logs.lines("plexd release pinned")); n != 2 {
		t.Errorf("pinned lines after a new version = %d, want 2", n)
	}
}

// ChecksumRequired is false on the three linux platforms the mirror serves
// and true on every other host.
func TestChecksumRequired(t *testing.T) {
	setGOOS(t, "linux")
	want := runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" && runtime.GOARCH != "mipsle"
	if got := ChecksumRequired(); got != want {
		t.Errorf("ChecksumRequired() with goos linux on %s = %v, want %v", runtime.GOARCH, got, want)
	}
	setGOOS(t, "darwin")
	if !ChecksumRequired() {
		t.Error("ChecksumRequired() with goos darwin = false, want true")
	}
}

// fakeDownloader answers DownloadRelease with body, or err, and records the
// URLs it was asked for.
type fakeDownloader struct {
	body string
	err  error
	urls []string
}

func (d *fakeDownloader) DownloadRelease(_ context.Context, url string) (io.ReadCloser, error) {
	d.urls = append(d.urls, url)
	if d.err != nil {
		return nil, d.err
	}
	return io.NopCloser(strings.NewReader(d.body)), nil
}

// testPinned is the release the fetcher tests download.
var testPinned = PinnedRelease{
	Version:     "v0.46.0",
	DownloadURL: "https://api.plexsphere.example.com/downloads/plexd",
	Platform:    "linux-amd64",
	SHA256:      digestAMD64,
}

// FetchBinary asks for <download_url>/<platform> and FetchBundle for that
// plus .sigstore.json; the version they take is unused.
func TestMirrorFetcher_URLs(t *testing.T) {
	dl := &fakeDownloader{body: "asset"}
	f := NewMirrorFetcher(dl, testPinned)
	body, err := f.FetchBinary(context.Background(), "v9.9.9")
	if err != nil {
		t.Fatalf("FetchBinary: %v", err)
	}
	data, _ := io.ReadAll(body)
	_ = body.Close()
	if string(data) != "asset" {
		t.Errorf("binary = %q, want asset", data)
	}
	if bundle, err := f.FetchBundle(context.Background(), "v9.9.9"); err != nil || string(bundle) != "asset" {
		t.Errorf("FetchBundle = %q, %v, want asset", bundle, err)
	}
	want := []string{
		"https://api.plexsphere.example.com/downloads/plexd/linux-amd64",
		"https://api.plexsphere.example.com/downloads/plexd/linux-amd64.sigstore.json",
	}
	if len(dl.urls) != 2 || dl.urls[0] != want[0] || dl.urls[1] != want[1] {
		t.Errorf("requested %q, want %q", dl.urls, want)
	}
}

// A downloader error comes back wrapped with the asset's name, and the
// *api.APIError stays reachable.
func TestMirrorFetcher_Errors(t *testing.T) {
	cold := &api.APIError{StatusCode: 502, Code: "plexd_download_upstream_unavailable", Message: "the upstream release is unavailable"}
	f := NewMirrorFetcher(&fakeDownloader{err: cold}, testPinned)

	_, err := f.FetchBinary(context.Background(), "")
	if want := "download pinned release asset linux-amd64: " + cold.Error(); err == nil || err.Error() != want {
		t.Errorf("FetchBinary error = %v, want %q", err, want)
	}
	var apiErr *api.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != "plexd_download_upstream_unavailable" {
		t.Errorf("errors.As(FetchBinary error) = %+v, want the *api.APIError", apiErr)
	}
	if _, err := f.FetchBundle(context.Background(), ""); err == nil ||
		!strings.HasPrefix(err.Error(), "download pinned release asset linux-amd64.sigstore.json: ") {
		t.Errorf("FetchBundle error = %v, want it to name the bundle asset", err)
	}
}

// A binary longer than maxBinaryBytes reads short at the cap.
func TestMirrorFetcher_CapsTheBinary(t *testing.T) {
	prev := maxBinaryBytes
	maxBinaryBytes = 4
	t.Cleanup(func() { maxBinaryBytes = prev })

	body, err := NewMirrorFetcher(&fakeDownloader{body: "0123456789"}, testPinned).FetchBinary(context.Background(), "")
	if err != nil {
		t.Fatalf("FetchBinary: %v", err)
	}
	defer body.Close()
	data, err := io.ReadAll(body)
	if err != nil || string(data) != "0123" {
		t.Errorf("binary = %q, %v, want the first 4 bytes", data, err)
	}
}
