//go:build unix && !darwin

package packaging

import (
	"log/slog"
	"path/filepath"
)

// The install paths on every Unix but macOS, unchanged from what plexd shipped
// before it resolved them per platform.
//
// The constraint is "unix && !darwin" rather than "linux" for the reason
// internal/paths/paths_unix.go gives: naming the file defaults_linux.go would
// carry an implicit linux constraint and leave freebsd without a definition.

func defaultBinaryPath() string { return "/usr/local/bin/plexd" }

func defaultUnitFilePath() string { return "/etc/systemd/system/plexd.service" }

// defaultLogDir is empty because journald keeps the daemon's output.
func defaultLogDir() string { return "" }

// NewServiceManager returns the host's own service manager.
func NewServiceManager(logger *slog.Logger) ServiceManager {
	return NewSystemdManager(NewSystemdController(), logger)
}

// NewUpgradeHelper returns the helper that installs a release staged in
// stageDir through plexd-upgrade-helper.service beside the default unit file.
// It is available only where systemd runs and the unit is installed.
func NewUpgradeHelper(stageDir string) *UpgradeHelper {
	unitPath := filepath.Join(filepath.Dir(DefaultUnitFilePath), UpgradeHelperServiceUnitName)
	return NewSystemdUpgradeHelper(NewSystemdController(), unitPath, stageDir)
}
