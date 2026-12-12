package cmd

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/paths"
)

// TestWarnIfConfigAbsent_SurvivesLogLevelError pins the missing-config line
// against the log level. plexd up runs its logger at the configured level, and
// a DaemonSet on --log-level error that loses its ConfigMap would otherwise
// come up on the default data_dir, find no identity, and register as a new
// node on every restart with nothing on stderr to say so.
func TestWarnIfConfigAbsent_SurvivesLogLevelError(t *testing.T) {
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stderr = w
	t.Cleanup(func() { os.Stderr = old })

	// The command logger at this level drops warn-level records, which is why
	// the helper must not route through it.
	var level slog.LevelVar
	level.Set(slog.LevelError)
	setupLogger(&level).Warn("dropped by the level filter")
	warnIfConfigAbsent(false, "/etc/plexd/config.yaml", "/var/lib/plexd")
	warnIfConfigAbsent(true, "/etc/plexd/found.yaml", "/srv/plexd")

	if err := w.Close(); err != nil {
		t.Fatalf("close pipe: %v", err)
	}
	os.Stderr = old
	captured, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read pipe: %v", err)
	}

	output := string(captured)
	if strings.Contains(output, "dropped by the level filter") {
		t.Fatalf("setupLogger at level error should drop warn records, got: %s", output)
	}
	for _, want := range []string{"config file not found", "/etc/plexd/config.yaml", "/var/lib/plexd"} {
		if !strings.Contains(output, want) {
			t.Errorf("stderr should contain %q, got: %s", want, output)
		}
	}
	if strings.Contains(output, "/etc/plexd/found.yaml") {
		t.Errorf("a found config file must not warn, got: %s", output)
	}
}

func TestRootCommand_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{})

	_ = rootCmd.Execute()

	output := buf.String()
	if !strings.Contains(output, "plexd") {
		t.Errorf("help output should contain 'plexd', got: %s", output)
	}
	if !strings.Contains(output, "node agent") {
		t.Errorf("help output should contain 'node agent', got: %s", output)
	}
}

func TestRootCommand_RegistrationFlags(t *testing.T) {
	output := executeHelp(t, "--help")

	for _, flag := range []string{"--project-id", "--resource-handle", "--requested-resource-id"} {
		if !strings.Contains(output, flag) {
			t.Errorf("help output should contain %q, got: %s", flag, output)
		}
	}
}

// TestRootCommand_LogLevelHelp pins that --log-level has no default of its
// own. cobra would print one, and a default would outrank PLEXD_LOG_LEVEL and
// the file's log_level, which is how the file's level was lost before. The
// help names info as the level that applies when nothing sets one.
func TestRootCommand_LogLevelHelp(t *testing.T) {
	output := executeHelp(t, "--help")

	var line string
	for _, l := range strings.Split(output, "\n") {
		if strings.Contains(l, "--log-level") {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("help output has no --log-level line, got: %s", output)
	}
	if !strings.HasSuffix(line, "log level: debug, info, warn, error (default info)") {
		t.Errorf("--log-level help = %q, want it to end in the levels and (default info)", line)
	}
	if strings.Contains(output, `(default "info")`) {
		t.Errorf("help output prints a default of info for a flag, want none, got: %s", output)
	}
	if flag := rootCmd.PersistentFlags().Lookup("log-level"); flag.DefValue != "" {
		t.Errorf("--log-level default = %q, want none", flag.DefValue)
	}
}

// TestRootCommand_HelpDoesNotPrintTheProxyVariable pins that --help does not
// print PLEXD_API_PROXY, whose value can hold a password. cobra prints a
// flag's default, and init fixes the defaults when the process starts, so a
// t.Setenv here would come too late to show a leak. The test runs --help in a
// copy of itself that starts with the variable set.
func TestRootCommand_HelpDoesNotPrintTheProxyVariable(t *testing.T) {
	const child = "PLEXD_TEST_HELP_CHILD"
	if os.Getenv(child) != "" {
		rootCmd.SetOut(os.Stdout)
		rootCmd.SetArgs([]string{"--help"})
		if err := rootCmd.Execute(); err != nil {
			t.Fatal(err)
		}
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), child+"=1", "PLEXD_API_PROXY=http://u:hunter2@proxy.example:3128")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("plexd --help: %v\n%s", err, output)
	}
	if !strings.Contains(string(output), "--api-proxy") {
		t.Errorf("help lacks --api-proxy:\n%s", output)
	}
	if strings.Contains(string(output), "hunter2") {
		t.Errorf("help prints the password of PLEXD_API_PROXY:\n%s", output)
	}
}

// TestNoteIgnoredProxyEnv pins when plexd says that its control plane client
// does not follow the host's proxy variable, and that it never logs the value.
func TestNoteIgnoredProxyEnv(t *testing.T) {
	const (
		message = "HTTPS_PROXY is set but the control plane client does not read it, " +
			"set api.proxy_url, --api-proxy or PLEXD_API_PROXY to use a proxy"
		value = "http://u:hunter2@proxy.example:3128"
	)
	// Environment names ignore case on Windows, so the lower-case variable is
	// found under the upper-case name there.
	lowerCase := "https_proxy"
	if runtime.GOOS == "windows" {
		lowerCase = "HTTPS_PROXY"
	}

	tests := []struct {
		name     string
		set      []string
		proxyURL string
		want     string // the variable the line names, or empty for no line
	}{
		{name: "HTTPS_PROXY", set: []string{"HTTPS_PROXY"}, want: "HTTPS_PROXY"},
		{name: "https_proxy", set: []string{"https_proxy"}, want: lowerCase},
		{name: "both", set: []string{"HTTPS_PROXY", "https_proxy"}, want: "HTTPS_PROXY"},
		{name: "neither"},
		{name: "a proxy is configured", set: []string{"HTTPS_PROXY", "https_proxy"}, proxyURL: "http://proxy.example"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Both are emptied before either is set: on Windows they are one
			// variable, and emptying the second would erase the first.
			t.Setenv("HTTPS_PROXY", "")
			t.Setenv("https_proxy", "")
			for _, variable := range tt.set {
				t.Setenv(variable, value)
			}

			var logs bytes.Buffer
			noteIgnoredProxyEnv(api.Config{ProxyURL: tt.proxyURL}, slog.New(slog.NewTextHandler(&logs, nil)))

			got := logs.String()
			if tt.want == "" {
				if got != "" {
					t.Errorf("logged %q, want nothing", got)
				}
				return
			}
			want := `level=INFO msg="` + message + `" variable=` + tt.want + "\n"
			if strings.Count(got, "\n") != 1 || !strings.HasSuffix(got, want) {
				t.Errorf("logged %q, want one line that ends in %q", got, want)
			}
			if strings.Contains(got, "hunter2") {
				t.Errorf("logged %q, want it without the variable's value", got)
			}
		})
	}
}

func TestApplyAPIEnvOverrides_PinnedKeys(t *testing.T) {
	const (
		a = "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio="
		b = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
		c = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	)
	file := []string{c}
	tests := []struct {
		name  string
		unset bool
		value string
		want  []string
	}{
		{name: "two entries", value: " " + a + " , " + b + " ", want: []string{a, b}},
		{name: "unset", unset: true, want: file},
		{name: "empty", value: "", want: file},
		{name: "blank", value: "  ", want: file},
		{name: "a trailing comma", value: a + ",", want: []string{a, ""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PLEXD_API_PINNED_KEYS", tt.value)
			if tt.unset {
				os.Unsetenv("PLEXD_API_PINNED_KEYS")
			}
			cfg := api.Config{BaseURL: "https://cp.example", PinnedKeys: slices.Clone(file)}
			applyAPIEnvOverrides(&cfg)
			if !slices.Equal(cfg.PinnedKeys, tt.want) {
				t.Errorf("PinnedKeys = %q, want %q", cfg.PinnedKeys, tt.want)
			}
		})
	}

	t.Run("validation names the empty entry", func(t *testing.T) {
		t.Setenv("PLEXD_API_PINNED_KEYS", a+",")
		cfg := api.Config{BaseURL: "https://cp.example"}
		applyAPIEnvOverrides(&cfg)
		const want = "api: config: pinned_keys[1]: not 44 characters of padded standard base64 of 32 bytes"
		if err := cfg.Validate(); err == nil || err.Error() != want {
			t.Errorf("Validate() = %v, want %q", err, want)
		}
	})
}

// TestRootCommand_ConfigFlagDefault pins the --config default to the platform
// configuration file, and keeps PLEXD_CONFIG ahead of it. The path is the
// first thing every command touches, so a default that resolved against the
// current drive on Windows would send the daemon to C:\etc\plexd.
func TestRootCommand_ConfigFlagDefault(t *testing.T) {
	// The flag is registered in init(), so its default froze against the
	// environment as it stood then. This assertion therefore has to run before
	// any t.Setenv below touches PLEXD_CONFIG.
	flag := rootCmd.PersistentFlags().Lookup("config")
	if flag == nil {
		t.Fatal("rootCmd has no --config flag")
	}
	if want := envOrDefault("PLEXD_CONFIG", paths.ConfigFile()); flag.DefValue != want {
		t.Errorf("--config default = %q, want %q", flag.DefValue, want)
	}

	t.Run("empty PLEXD_CONFIG falls back to the platform path", func(t *testing.T) {
		t.Setenv("PLEXD_CONFIG", "")

		if got, want := envOrDefault("PLEXD_CONFIG", paths.ConfigFile()), paths.ConfigFile(); got != want {
			t.Errorf("envOrDefault = %q, want %q", got, want)
		}
	})

	t.Run("PLEXD_CONFIG overrides the platform path", func(t *testing.T) {
		custom := filepath.Join(t.TempDir(), "config.yaml")
		t.Setenv("PLEXD_CONFIG", custom)

		if got := envOrDefault("PLEXD_CONFIG", paths.ConfigFile()); got != custom {
			t.Errorf("envOrDefault = %q, want %q", got, custom)
		}
	})
}

func TestRootCommand_Version(t *testing.T) {
	SetVersionInfo("1.2.3", "abc123", "2025-01-01")

	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"--version"})

	_ = rootCmd.Execute()

	output := buf.String()
	if !strings.Contains(output, "1.2.3") {
		t.Errorf("version output should contain '1.2.3', got: %s", output)
	}
	if !strings.Contains(output, "abc123") {
		t.Errorf("version output should contain 'abc123', got: %s", output)
	}
	if !strings.Contains(output, "2025-01-01") {
		t.Errorf("version output should contain '2025-01-01', got: %s", output)
	}
}

func TestRootCommand_UnknownSubcommand(t *testing.T) {
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"nonexistent"})

	_ = rootCmd.Execute()

	// Cobra without a Run function prints help for unknown args.
	// Verify it still outputs something sensible rather than crashing.
	output := buf.String()
	if !strings.Contains(output, "plexd") {
		t.Errorf("output for unknown subcommand should contain 'plexd', got: %s", output)
	}
}
