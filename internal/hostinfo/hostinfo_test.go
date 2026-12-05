package hostinfo

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unicode/utf8"

	"github.com/plexsphere/plexd/internal/api"
)

// captureLogger returns a logger that writes every level as text into the
// returned buffer.
func captureLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})), &buf
}

// logLines returns the lines of logs logged at level with message msg.
func logLines(logs *bytes.Buffer, level, msg string) []string {
	var found []string
	for _, line := range strings.Split(logs.String(), "\n") {
		if strings.Contains(line, "level="+level+" ") && strings.Contains(line, `msg="`+msg+`"`) {
			found = append(found, line)
		}
	}
	return found
}

// source returns a fake source that answers value and err.
func source(value string, err error) func() (string, error) {
	return func() (string, error) { return value, err }
}

func TestParseOSRelease(t *testing.T) {
	for _, tt := range []struct {
		name, data, want string
	}{
		{name: "double quotes", data: "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n", want: "Ubuntu 24.04.1 LTS"},
		{name: "single quotes", data: "PRETTY_NAME='Fedora Linux 41'\n", want: "Fedora Linux 41"},
		{name: "unquoted", data: "PRETTY_NAME=Distroless\n", want: "Distroless"},
		{name: "escapes", data: "PRETTY_NAME=\"a \\\"b\\\" \\\\ \\` \\$ \\n\"\n", want: "a \"b\" \\ ` $ \\n"},
		{name: "two assignments", data: "PRETTY_NAME=\"first\"\nPRETTY_NAME=\"second\"\n", want: "second"},
		{name: "commented assignment", data: "#PRETTY_NAME=\"x\"\nNAME=\"y\"\n", want: ""},
		{name: "longer key", data: "PRETTY_NAME_EXTRA=\"x\"\n", want: ""},
		{name: "CRLF line ends", data: "NAME=\"Debian GNU/Linux\"\r\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\r\n", want: "Debian GNU/Linux 12 (bookworm)"},
		{name: "empty value", data: "PRETTY_NAME=\"\"\n", want: ""},
		{name: "empty input", data: "", want: ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseOSRelease(tt.data); got != tt.want {
				t.Errorf("parseOSRelease(%q) = %q, want %q", tt.data, got, tt.want)
			}
		})
	}
}

func TestReadOSRelease(t *testing.T) {
	dir := t.TempDir()

	t.Run("missing path", func(t *testing.T) {
		_, err := readOSRelease(filepath.Join(dir, "missing"))
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("error = %v, want one that matches fs.ErrNotExist", err)
		}
	})

	t.Run("directory", func(t *testing.T) {
		_, err := readOSRelease(dir)
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			t.Errorf("error = %v, want one that does not match fs.ErrNotExist", err)
		}
	})

	t.Run("file", func(t *testing.T) {
		path := filepath.Join(dir, "os-release")
		if err := os.WriteFile(path, []byte("NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := readOSRelease(path)
		if err != nil || got != "Ubuntu 24.04.1 LTS" {
			t.Errorf("readOSRelease = %q, %v, want %q, nil", got, err, "Ubuntu 24.04.1 LTS")
		}
	})

	// The only PRETTY_NAME line starts at byte 65,536, the first byte past
	// what readOSRelease reads.
	t.Run("assignment past the read limit", func(t *testing.T) {
		comment := "#" + strings.Repeat("x", 62) + "\n"
		data := strings.Repeat(comment, maxOSReleaseBytes/len(comment)) + "PRETTY_NAME=\"late\"\n"
		data += strings.Repeat(comment, (70<<10-len(data))/len(comment))
		if !strings.HasPrefix(data[maxOSReleaseBytes:], "PRETTY_NAME=") || len(data) < 69<<10 {
			t.Fatalf("fixture: the assignment starts at %d of %d bytes", strings.Index(data, "PRETTY_NAME="), len(data))
		}
		path := filepath.Join(dir, "large")
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := readOSRelease(path)
		if err != nil || got != "" {
			t.Errorf("readOSRelease = %q, %v, want \"\", nil", got, err)
		}
	})
}

func TestRead_Happy(t *testing.T) {
	logger, logs := captureLogger()
	got := read("linux", "amd64", source("6.8.0-147-generic", nil), source("Ubuntu 24.04.1 LTS", nil), logger)
	want := api.NodePlatform{OS: "linux", Arch: "amd64", Kernel: "6.8.0-147-generic", Distribution: "Ubuntu 24.04.1 LTS"}
	if got != want {
		t.Errorf("read = %+v, want %+v", got, want)
	}
	if strings.Contains(logs.String(), "level=WARN") {
		t.Errorf("logs hold a Warn:\n%s", logs)
	}
}

func TestRead_Empty(t *testing.T) {
	logger, logs := captureLogger()
	got := read("darwin", "arm64", source("", nil), source("", nil), logger)
	if want := (api.NodePlatform{OS: "darwin", Arch: "arm64"}); got != want {
		t.Errorf("read = %+v, want %+v", got, want)
	}
	if strings.Contains(logs.String(), "level=WARN") {
		t.Errorf("logs hold a Warn:\n%s", logs)
	}
}

func TestRead_Absent(t *testing.T) {
	logger, logs := captureLogger()
	got := read("linux", "amd64", source("6.8.0-147-generic", nil), source("", fmt.Errorf("hostinfo: %w", fs.ErrNotExist)), logger)
	if got.Distribution != "" {
		t.Errorf("Distribution = %q, want empty", got.Distribution)
	}
	if n := len(logLines(logs, "DEBUG", "node platform: no distribution")); n != 1 {
		t.Errorf("%d Debug lines 'node platform: no distribution', want 1:\n%s", n, logs)
	}
	if strings.Contains(logs.String(), "level=WARN") {
		t.Errorf("logs hold a Warn:\n%s", logs)
	}
}

func TestRead_UpstreamErrors(t *testing.T) {
	logger, logs := captureLogger()
	got := read("linux", "amd64",
		source("", errors.New("uname: operation not permitted")),
		source("", &fs.PathError{Op: "open", Path: "/etc/os-release", Err: syscall.EACCES}),
		logger)
	if want := (api.NodePlatform{OS: "linux", Arch: "amd64"}); got != want {
		t.Errorf("read = %+v, want %+v", got, want)
	}
	kernel := logLines(logs, "WARN", "node platform: kernel release not read")
	if len(kernel) != 1 || !strings.Contains(kernel[0], `error="uname: operation not permitted"`) {
		t.Errorf("kernel Warn lines = %q, want one whose error is the uname error", kernel)
	}
	if n := len(logLines(logs, "WARN", "node platform: distribution not read")); n != 1 {
		t.Errorf("%d Warn lines 'node platform: distribution not read', want 1:\n%s", n, logs)
	}
	if n := strings.Count(logs.String(), "level=WARN"); n != 2 {
		t.Errorf("%d Warn lines, want 2:\n%s", n, logs)
	}
}

func TestRead_Bounds(t *testing.T) {
	const (
		kernelLeftOff = "node platform: kernel release left off, it is not 1 to 64 bytes of UTF-8 without control characters"
		distLeftOff   = "node platform: distribution left off, it is not UTF-8 without control characters"
	)

	t.Run("kernel of 64 bytes kept, 65 left off", func(t *testing.T) {
		logger, logs := captureLogger()
		k64 := strings.Repeat("k", api.MaxPlatformKernelBytes)
		if got := read("linux", "amd64", source(k64, nil), source("", nil), logger); got.Kernel != k64 {
			t.Errorf("Kernel = %q, want the 64-byte release", got.Kernel)
		}
		k65 := k64 + "k"
		if got := read("linux", "amd64", source(k65, nil), source("", nil), logger); got.Kernel != "" {
			t.Errorf("Kernel = %q, want the 65-byte release left off", got.Kernel)
		}
		lines := logLines(logs, "WARN", kernelLeftOff)
		if len(lines) != 1 || !strings.Contains(lines[0], "bytes=65") {
			t.Errorf("Warn lines = %q, want one with bytes=65", lines)
		}
	})

	t.Run("distribution of 128 bytes kept unchanged", func(t *testing.T) {
		logger, logs := captureLogger()
		d128 := strings.Repeat("d", api.MaxPlatformDistributionBytes)
		if got := read("linux", "amd64", source("", nil), source(d128, nil), logger); got.Distribution != d128 {
			t.Errorf("Distribution = %q, want the 128-byte name", got.Distribution)
		}
		if strings.Contains(logs.String(), "distribution cut") {
			t.Errorf("a 128-byte name was logged as cut:\n%s", logs)
		}
	})

	t.Run("ASCII distribution of 129 bytes cut to 128", func(t *testing.T) {
		logger, logs := captureLogger()
		d129 := strings.Repeat("d", api.MaxPlatformDistributionBytes+1)
		if got := read("linux", "amd64", source("", nil), source(d129, nil), logger); got.Distribution != d129[:api.MaxPlatformDistributionBytes] {
			t.Errorf("Distribution = %q (%d bytes), want the first 128 bytes", got.Distribution, len(got.Distribution))
		}
		lines := logLines(logs, "DEBUG", "node platform: distribution cut")
		if len(lines) != 1 || !strings.Contains(lines[0], "bytes=129") {
			t.Errorf("Debug lines = %q, want one with bytes=129", lines)
		}
	})

	t.Run("cut at a rune boundary", func(t *testing.T) {
		logger, _ := captureLogger()
		ascii := strings.Repeat("d", api.MaxPlatformDistributionBytes-1)
		got := read("linux", "amd64", source("", nil), source(ascii+"é", nil), logger)
		if got.Distribution != ascii || !utf8.ValidString(got.Distribution) {
			t.Errorf("Distribution = %q, want the 127 ASCII bytes", got.Distribution)
		}
	})

	for _, bad := range []string{"\n", "\x1b", "\x7f", "\xff"} {
		t.Run(fmt.Sprintf("value holding %q left off", bad), func(t *testing.T) {
			logger, logs := captureLogger()
			kernel := "kernel-value" + bad
			dist := "distribution-value" + bad
			got := read("linux", "amd64", source(kernel, nil), source(dist, nil), logger)
			if got.Kernel != "" || got.Distribution != "" {
				t.Errorf("read = %+v, want both members left off", got)
			}
			if n := len(logLines(logs, "WARN", kernelLeftOff)); n != 1 {
				t.Errorf("%d Warn lines %q, want 1:\n%s", n, kernelLeftOff, logs)
			}
			if n := len(logLines(logs, "WARN", distLeftOff)); n != 1 {
				t.Errorf("%d Warn lines %q, want 1:\n%s", n, distLeftOff, logs)
			}
			for _, value := range []string{"kernel-value", "distribution-value"} {
				if strings.Contains(logs.String(), value) {
					t.Errorf("logs hold the refused value %q:\n%s", value, logs)
				}
			}
		})
	}

	t.Run("U+0085 kept", func(t *testing.T) {
		logger, logs := captureLogger()
		const d = "Distro\u0085Name"
		if got := read("linux", "amd64", source("", nil), source(d, nil), logger); got.Distribution != d {
			t.Errorf("Distribution = %q, want %q", got.Distribution, d)
		}
		if strings.Contains(logs.String(), "level=WARN") {
			t.Errorf("logs hold a Warn:\n%s", logs)
		}
	})
}

func TestWindowsProductName(t *testing.T) {
	for _, tt := range []struct {
		product, display string
		build            uint32
		want             string
	}{
		{"Windows Server 2025 Datacenter", "24H2", 26100, "Windows Server 2025 Datacenter 24H2"},
		{"Windows 10 Pro", "23H2", 22631, "Windows 11 Pro 23H2"},
		{"Windows 10 Pro", "22H2", 19045, "Windows 10 Pro 22H2"},
		{"Windows Server 2022 Standard", "", 20348, "Windows Server 2022 Standard"},
		{"", "24H2", 26100, ""},
		{"  Windows 11 Home ", " 24H2", 26100, "Windows 11 Home 24H2"},
	} {
		if got := windowsProductName(tt.product, tt.display, tt.build); got != tt.want {
			t.Errorf("windowsProductName(%q, %q, %d) = %q, want %q", tt.product, tt.display, tt.build, got, tt.want)
		}
	}
}

// commandOutput returns the output of name with args, trimmed of space.
func commandOutput(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		t.Fatalf("%s %s: %v", name, strings.Join(args, " "), err)
	}
	return strings.TrimSpace(string(out))
}

// TestRead_RealHost compares what Read finds on the host it runs on with
// what the host's own tools print.
func TestRead_RealHost(t *testing.T) {
	logger, logs := captureLogger()
	got := Read(logger)

	token := regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,31}$`)
	if got.OS != runtime.GOOS || got.Arch != runtime.GOARCH {
		t.Errorf("OS, Arch = %q, %q, want %q, %q", got.OS, got.Arch, runtime.GOOS, runtime.GOARCH)
	}
	if !token.MatchString(got.OS) || !token.MatchString(got.Arch) {
		t.Errorf("OS %q or Arch %q does not match %s", got.OS, got.Arch, token)
	}

	switch runtime.GOOS {
	case "linux":
		if want := commandOutput(t, "uname", "-r"); got.Kernel != want {
			t.Errorf("Kernel = %q, want uname -r's %q", got.Kernel, want)
		}
		if _, err := os.Stat("/etc/os-release"); err == nil {
			out, err := exec.Command("sh", "-c", `. /etc/os-release && printf %s "$PRETTY_NAME"`).Output()
			if err != nil {
				t.Fatalf("source /etc/os-release: %v", err)
			}
			if want := cutUTF8(string(out), api.MaxPlatformDistributionBytes); got.Distribution != want {
				t.Errorf("Distribution = %q, want the PRETTY_NAME %q", got.Distribution, want)
			}
		}
	case "darwin":
		if want := commandOutput(t, "uname", "-r"); got.Kernel != want {
			t.Errorf("Kernel = %q, want uname -r's %q", got.Kernel, want)
		}
		if want := "macOS " + commandOutput(t, "sw_vers", "-productVersion"); got.Distribution != want {
			t.Errorf("Distribution = %q, want %q", got.Distribution, want)
		}
	case "windows":
		if !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(got.Kernel) {
			t.Errorf("Kernel = %q, want major.minor.build", got.Kernel)
		}
		if !strings.HasPrefix(got.Distribution, "Windows ") {
			t.Errorf("Distribution = %q, want a name that starts with \"Windows \"", got.Distribution)
		}
	}
	if strings.Contains(logs.String(), "level=WARN") {
		t.Errorf("logs hold a Warn:\n%s", logs)
	}
}

func TestKernelRelease(t *testing.T) {
	k, err := KernelRelease()
	if err != nil {
		t.Fatalf("KernelRelease() error = %v", err)
	}
	if k == "" {
		t.Error("KernelRelease() = \"\", want the running kernel release")
	}
}
