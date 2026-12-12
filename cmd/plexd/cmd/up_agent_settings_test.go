package cmd

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRunUp_LogsAtTheFileLevel pins the repair of the file's log_level
// through the real entry point. A config file that says log_level: debug,
// with neither --log-level nor PLEXD_LOG_LEVEL set, used to log at Info,
// because the flag's default of info outranked the file. The file's mode
// fails validation, which runAgent checks right after it builds the logger,
// so runUp returns with the logger built and nothing started.
func TestRunUp_LogsAtTheFileLevel(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := "mode: not-a-mode\nlog_level: debug\ndata_dir: " + dir + "\napi:\n  base_url: https://cp.example.com\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("PLEXD_LOG_LEVEL", "")

	// A run without --log-level holds the flag's default.
	flag := rootCmd.PersistentFlags().Lookup("log-level")
	if flag == nil {
		t.Fatal("rootCmd has no --log-level flag")
	}
	oldCfgFile, oldAPIURL, oldAPIProxy, oldMode, oldLogLevel := cfgFile, apiURL, apiProxy, mode, logLevel
	t.Cleanup(func() {
		cfgFile, apiURL, apiProxy, mode, logLevel = oldCfgFile, oldAPIURL, oldAPIProxy, oldMode, oldLogLevel
	})
	cfgFile, apiURL, apiProxy, mode, logLevel = path, "", "", "", flag.DefValue

	var (
		leveler slog.Leveler
		handler slog.Handler
	)
	build := newLogHandler
	t.Cleanup(func() { newLogHandler = build })
	newLogHandler = func(lvl slog.Leveler) slog.Handler {
		leveler, handler = lvl, build(lvl)
		return handler
	}

	err := runUp(upCmd, nil)
	if err == nil || !strings.Contains(err.Error(), "invalid mode") {
		t.Fatalf("runUp() = %v, want the validation failure of the mode", err)
	}
	if leveler == nil {
		t.Fatal("runUp built no log handler before validation")
	}
	if got := leveler.Level(); got != slog.LevelDebug {
		t.Errorf("log level = %v, want %v from the file", got, slog.LevelDebug)
	}
	if !handler.Enabled(t.Context(), slog.LevelDebug) {
		t.Error("the log handler is not enabled for Debug, want it to log at the file's level")
	}
}

// TestParseLogLevel pins the mapping of level names: the four names map to
// their slog levels, and any other name, the empty one included, reads as
// info.
func TestParseLogLevel(t *testing.T) {
	tests := []struct {
		name string
		want slog.Level
	}{
		{"debug", slog.LevelDebug},
		{"info", slog.LevelInfo},
		{"warn", slog.LevelWarn},
		{"error", slog.LevelError},
		{"", slog.LevelInfo},
		{"trace", slog.LevelInfo},
		{"DEBUG", slog.LevelInfo},
	}
	for _, tt := range tests {
		if got := parseLogLevel(tt.name); got != tt.want {
			t.Errorf("parseLogLevel(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}
