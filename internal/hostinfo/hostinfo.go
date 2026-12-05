// Package hostinfo reads the platform the node runs on: the kernel release
// and the operating system's name, which the heartbeat reports beside the
// GOOS and GOARCH of the running binary.
package hostinfo

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/plexsphere/plexd/internal/api"
)

// maxOSReleaseBytes is the most of an os-release file readOSRelease reads.
const maxOSReleaseBytes = 64 << 10

// Read returns the platform of the running binary and its host. OS and Arch
// are runtime.GOOS and runtime.GOARCH. Kernel is the kernel release, and
// Distribution the operating system's name: the PRETTY_NAME of
// /etc/os-release on Linux, "macOS <version>" on macOS, and the product name
// and display version from the registry on Windows. Each value is held to
// the control plane's rules before it is returned, so a source that fails or
// gives a value the control plane refuses costs that member, never the
// heartbeat. Read logs what it leaves off, and never the refused value.
func Read(logger *slog.Logger) api.NodePlatform {
	return read(runtime.GOOS, runtime.GOARCH, KernelRelease, distribution, logger.With("component", "hostinfo"))
}

// read is Read with its sources passed in.
func read(goos, goarch string, kernel, dist func() (string, error), logger *slog.Logger) api.NodePlatform {
	p := api.NodePlatform{OS: goos, Arch: goarch}

	// A kernel release is never cut: a cut release would name another one.
	switch k, err := kernel(); {
	case err != nil:
		logger.Warn("node platform: kernel release not read", "error", err)
	case k == "":
	case len(k) > api.MaxPlatformKernelBytes || !isText(k):
		logger.Warn("node platform: kernel release left off, it is not 1 to 64 bytes of UTF-8 without control characters", "bytes", len(k))
	default:
		p.Kernel = k
	}

	switch d, err := dist(); {
	case errors.Is(err, fs.ErrNotExist), err == nil && d == "":
		logger.Debug("node platform: no distribution")
	case err != nil:
		logger.Warn("node platform: distribution not read", "error", err)
	case !isText(d):
		logger.Warn("node platform: distribution left off, it is not UTF-8 without control characters", "bytes", len(d))
	default:
		p.Distribution = cutUTF8(d, api.MaxPlatformDistributionBytes)
		if len(p.Distribution) < len(d) {
			logger.Debug("node platform: distribution cut", "bytes", len(d))
		}
	}
	return p
}

// isText reports whether s is valid UTF-8 without a rune below U+0020 and
// without U+007F, the rule the control plane holds a kernel release and a
// distribution to. U+0080 to U+009F pass.
func isText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// cutUTF8 returns s cut to at most limit bytes at the last rune boundary
// within them, so a valid UTF-8 s stays valid.
func cutUTF8(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	i := limit
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

// readOSRelease returns the PRETTY_NAME of the os-release file at path, read
// up to maxOSReleaseBytes. The error of opening the file is returned as is,
// so a missing file matches fs.ErrNotExist.
func readOSRelease(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxOSReleaseBytes))
	if err != nil {
		return "", fmt.Errorf("hostinfo: read %s: %w", path, err)
	}
	return parseOSRelease(string(data)), nil
}

// parseOSRelease returns the value of the last PRETTY_NAME assignment in
// data, by the rules of os-release(5), or "" when no line assigns it. Lines
// are trimmed, and empty lines and comments are skipped. A double-quoted
// value is unquoted, and \", \\, \` and \$ become the escaped character
// while any other backslash stays. A single-quoted value is taken literally,
// and an unquoted one as is.
func parseOSRelease(data string) string {
	name := ""
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			name = osReleaseValue(strings.TrimSpace(v))
		}
	}
	return name
}

// osReleaseValue returns the assigned value v without its quotes.
func osReleaseValue(v string) string {
	if len(v) < 2 || v[0] != v[len(v)-1] {
		return v
	}
	switch v[0] {
	case '\'':
		return v[1 : len(v)-1]
	case '"':
		inner := v[1 : len(v)-1]
		var b strings.Builder
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) && strings.IndexByte("\"\\`$", inner[i+1]) >= 0 {
				i++
			}
			b.WriteByte(inner[i])
		}
		return b.String()
	}
	return v
}

// windowsProductName returns the name Windows reports as its distribution:
// the registry's ProductName and DisplayVersion, trimmed and joined by a
// space, or "" without a product. Windows 11 keeps "Windows 10" in
// ProductName, so a product that starts with it is renamed from build 22000
// on. Server builds keep their name: Server 2022 is build 20348, and Server
// 2025's name starts with "Windows Server".
func windowsProductName(product, display string, build uint32) string {
	product, display = strings.TrimSpace(product), strings.TrimSpace(display)
	if product == "" {
		return ""
	}
	if rest, ok := strings.CutPrefix(product, "Windows 10"); ok && build >= 22000 {
		product = "Windows 11" + rest
	}
	if display == "" {
		return product
	}
	return product + " " + display
}
