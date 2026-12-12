// Package cmd implements the plexd CLI commands.
package cmd

import (
	"cmp"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/paths"
)

// warnIfConfigAbsent reports a missing config file once, at warn level, so a
// mistyped --config stays visible on the file-less path. The data dir is named
// alongside the path because it decides which identity the command reads and
// writes, and without a file it is the built-in default rather than a
// configured one.
//
// It writes through its own stderr handler instead of the command's logger:
// plexd up's logger is level-filtered, so --log-level error would drop this
// line — and that is the deployment where it matters most, since a pod that
// lost its ConfigMap emits no other signal before it registers as a new node.
// A missing config file is a startup fact, not routine chatter.
func warnIfConfigAbsent(found bool, path, dataDir string) {
	if found {
		return
	}
	slog.New(slog.NewTextHandler(os.Stderr, nil)).Warn(
		"config file not found, continuing with defaults and overrides",
		"path", path, "data_dir", dataDir)
}

// envOrDefault returns the value of the environment variable named by key,
// or defaultVal if the variable is not set or empty.
func envOrDefault(key, defaultVal string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return defaultVal
}

// applyAPIEnvOverrides applies the environment overrides of the control plane
// client's settings, and --api-proxy. plexd up and plexd join both build that
// client, and both call this before they validate, so each variable outranks
// the file's key in either command and the validation rules see the merged
// values. An empty or unset variable leaves the file's value alone.
//
// PLEXD_API_PINNED_KEYS replaces the file's pinned_keys with its
// comma-separated entries, each trimmed. It keeps an empty entry, which
// Validate then refuses by its index. A variable of whitespace alone leaves
// the file's list.
//
// --api-proxy outranks PLEXD_API_PROXY. It is resolved here and does not take
// its default from the variable as --api does: cobra prints a flag's default
// in --help, which would print a password the variable holds.
func applyAPIEnvOverrides(cfg *api.Config) {
	cfg.TLSCAFile = envOrDefault("PLEXD_API_TLS_CA_FILE", cfg.TLSCAFile)
	cfg.ProxyURL = cmp.Or(apiProxy, os.Getenv("PLEXD_API_PROXY"), cfg.ProxyURL)
	cfg.ProxyCAFile = envOrDefault("PLEXD_API_PROXY_CA_FILE", cfg.ProxyCAFile)
	cfg.ProxyPasswordFile = envOrDefault("PLEXD_API_PROXY_PASSWORD_FILE", cfg.ProxyPasswordFile)
	if pins := os.Getenv("PLEXD_API_PINNED_KEYS"); strings.TrimSpace(pins) != "" {
		cfg.PinnedKeys = strings.Split(pins, ",")
		for i, pin := range cfg.PinnedKeys {
			cfg.PinnedKeys[i] = strings.TrimSpace(pin)
		}
	}
}

// noteIgnoredProxyEnv logs one line when HTTPS_PROXY or https_proxy is set and
// no proxy is configured. Other programs on the host follow the variable and
// the control plane client does not, which a failed dial would not explain.
// The line names the variable and never its value, which can hold a password.
func noteIgnoredProxyEnv(cfg api.Config, logger *slog.Logger) {
	if cfg.ProxyURL != "" {
		return
	}
	for _, variable := range []string{"HTTPS_PROXY", "https_proxy"} {
		if os.Getenv(variable) != "" {
			logger.Info("HTTPS_PROXY is set but the control plane client does not read it, "+
				"set api.proxy_url, --api-proxy or PLEXD_API_PROXY to use a proxy",
				"variable", variable)
			return
		}
	}
}

var (
	cfgFile  string
	logLevel string
	apiURL   string
	apiProxy string
	mode     string

	projectID           string
	resourceHandle      string
	requestedResourceID string
)

// Build info set from main.
var (
	buildVersion = "dev"
	buildCommit  = "none"
	buildDate    = "unknown"
)

// SetVersionInfo sets the version info from build-time ldflags.
func SetVersionInfo(version, commit, date string) {
	buildVersion = version
	buildCommit = commit
	buildDate = date
	rootCmd.Version = buildVersion
	rootCmd.SetVersionTemplate(fmt.Sprintf("plexd version {{.Version}}\ncommit: %s\nbuilt: %s\n", buildCommit, buildDate))
}

var rootCmd = &cobra.Command{
	Use:   "plexd",
	Short: "plexd is the Plexsphere node agent",
	Long: "plexd is a node agent that runs on every node in a Plexsphere-managed environment.\n" +
		"It connects to the control plane, registers the node, establishes encrypted\n" +
		"WireGuard mesh tunnels, enforces network policies, and continuously reconciles local state.",
	// No Run function — prints help by default.
}

func init() {
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", envOrDefault("PLEXD_CONFIG", paths.ConfigFile()), "config file path")
	// --log-level has no default of its own: loadMergedConfig falls back to
	// PLEXD_LOG_LEVEL, then the file's log_level, then info, and a default
	// here would hide both.
	rootCmd.PersistentFlags().StringVar(&logLevel, "log-level", "", "log level: debug, info, warn, error (default info)")
	rootCmd.PersistentFlags().StringVar(&apiURL, "api", os.Getenv("PLEXD_API"), "control plane API URL (overrides config)")
	rootCmd.PersistentFlags().StringVar(&apiProxy, "api-proxy", "", "HTTP proxy URL for the control plane (overrides config)")
	rootCmd.PersistentFlags().StringVar(&mode, "mode", envOrDefault("PLEXD_MODE", ""), "operating mode: node or bridge (overrides config)")
	rootCmd.PersistentFlags().StringVar(&projectID, "project-id", envOrDefault("PLEXD_PROJECT_ID", ""), "platform project UUID for registration (overrides config)")
	rootCmd.PersistentFlags().StringVar(&resourceHandle, "resource-handle", envOrDefault("PLEXD_RESOURCE_HANDLE", ""), "platform resource handle for registration (overrides config)")
	rootCmd.PersistentFlags().StringVar(&requestedResourceID, "requested-resource-id", envOrDefault("PLEXD_REQUESTED_RESOURCE_ID", ""), "override resource id when substrate naming differs (overrides config)")

	rootCmd.Version = buildVersion
	rootCmd.SetVersionTemplate(fmt.Sprintf("plexd version {{.Version}}\ncommit: %s\nbuilt: %s\n", buildCommit, buildDate))
}

// Execute runs the root command.
func Execute() error {
	return rootCmd.Execute()
}
