package packaging

import "os"

// UpgradeHelper installs a staged release through plexd-upgrade-helper.service.
// service.upgrade stages the release it verified in StageDir and calls Install;
// the unit runs `plexd upgrade-helper` outside plexd's sandbox, which checks
// the staged binary again and replaces the installed one.
type UpgradeHelper struct {
	ctl      SystemdController
	unitPath string
	stageDir string
}

// NewSystemdUpgradeHelper returns the UpgradeHelper that starts the unit at
// unitPath through ctl, for a release staged in stageDir.
func NewSystemdUpgradeHelper(ctl SystemdController, unitPath, stageDir string) *UpgradeHelper {
	return &UpgradeHelper{ctl: ctl, unitPath: unitPath, stageDir: stageDir}
}

// Available reports whether systemd can be driven and the helper unit is
// installed. It is read on every call, so a plexd install that adds the unit
// takes effect without a restart of plexd. A nil helper, the one macOS and
// Windows build, is never available.
func (h *UpgradeHelper) Available() bool {
	if h == nil || !h.ctl.IsAvailable() {
		return false
	}
	_, err := os.Stat(h.unitPath)
	return err == nil
}

// StageDir returns the directory a release is staged in, or "" for a nil
// helper.
func (h *UpgradeHelper) StageDir() string {
	if h == nil {
		return ""
	}
	return h.stageDir
}

// Install starts the helper unit and returns once it has exited. The unit is a
// oneshot, so systemctl start returns its result, and its error carries
// systemctl's output, which names the journal the helper's own error is in.
// The unit's TimeoutStartSec bounds the run.
func (h *UpgradeHelper) Install() error {
	return h.ctl.Start(UpgradeHelperServiceUnitName)
}
