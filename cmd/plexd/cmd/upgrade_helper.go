package cmd

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/plexsphere/plexd/internal/agent"
	"github.com/plexsphere/plexd/internal/upgrade"
)

// upgradeHelperExecutable resolves the binary the helper replaces. It is a
// package var so tests can point the helper at a temporary file.
var upgradeHelperExecutable = os.Executable

var upgradeHelperCmd = &cobra.Command{
	Use:   "upgrade-helper",
	Short: "Install the release service.upgrade staged",
	Long: "Install the release service.upgrade staged in <data_dir>/upgrade: verify its\n" +
		"Sigstore bundle against the upgrade section of the configuration file, then\n" +
		"replace this binary with it.\n\n" +
		"It is not run by hand. plexd starts plexd-upgrade-helper.service, which runs it\n" +
		"as root outside plexd's sandbox. It takes nothing from plexd but the two staged\n" +
		"files.",
	Hidden:       true,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runUpgradeHelper,
}

func init() {
	rootCmd.AddCommand(upgradeHelperCmd)
}

// runUpgradeHelper reads its configuration from --config alone, and nothing
// from the environment, so that a plexd under an attacker's control can make
// it install only a binary the configured release identity signed.
func runUpgradeHelper(_ *cobra.Command, _ []string) error {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	cfg, _, err := agent.ParseConfig(cfgFile)
	if err != nil {
		return fmt.Errorf("upgrade helper: %w", err)
	}
	verifier, err := upgrade.NewVerifier(cfg.Upgrade)
	if err != nil {
		return fmt.Errorf("upgrade helper: %w", err)
	}

	// The unit starts the installed binary, so the helper replaces the file it
	// runs from, which Unix allows.
	binaryPath, err := upgradeHelperExecutable()
	if err != nil {
		return fmt.Errorf("upgrade helper: resolve executable path: %w", err)
	}
	binaryPath, err = filepath.EvalSymlinks(binaryPath)
	if err != nil {
		return fmt.Errorf("upgrade helper: resolve symlinks: %w", err)
	}

	sum, err := upgrade.ApplyStaged(upgrade.StageDir(cfg.DataDir), binaryPath, verifier)
	if err != nil {
		return fmt.Errorf("upgrade helper: %w", err)
	}
	logger.Info("staged release installed", "path", binaryPath, "sha256", sum)
	return nil
}
