package packaging

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestUpgradeHelper_Available(t *testing.T) {
	unitPath := filepath.Join(t.TempDir(), UpgradeHelperServiceUnitName)
	if err := os.WriteFile(unitPath, []byte(GenerateUpgradeHelperServiceUnit(InstallConfig{})), 0o644); err != nil {
		t.Fatalf("write unit file: %v", err)
	}
	missing := filepath.Join(t.TempDir(), UpgradeHelperServiceUnitName)

	var nilHelper *UpgradeHelper
	for _, tc := range []struct {
		name   string
		helper *UpgradeHelper
		want   bool
	}{
		{"nil helper", nilHelper, false},
		{"systemd not available", NewSystemdUpgradeHelper(&mockSystemdController{available: false}, unitPath, "/stage"), false},
		{"unit file missing", NewSystemdUpgradeHelper(&mockSystemdController{available: true}, missing, "/stage"), false},
		{"systemd and the unit file", NewSystemdUpgradeHelper(&mockSystemdController{available: true}, unitPath, "/stage"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.helper.Available(); got != tc.want {
				t.Errorf("Available() = %v, want %v", got, tc.want)
			}
		})
	}

	// The unit file is looked up on every call: a plexd install that writes it
	// later makes the helper available without a new UpgradeHelper.
	later := NewSystemdUpgradeHelper(&mockSystemdController{available: true}, missing, "/stage")
	if later.Available() {
		t.Fatal("Available() = true before the unit file exists")
	}
	if err := os.WriteFile(missing, nil, 0o644); err != nil {
		t.Fatalf("write unit file: %v", err)
	}
	if !later.Available() {
		t.Error("Available() = false after the unit file was written, want true")
	}

	if got := nilHelper.StageDir(); got != "" {
		t.Errorf("StageDir() of a nil helper = %q, want empty", got)
	}
	if got := later.StageDir(); got != "/stage" {
		t.Errorf("StageDir() = %q, want /stage", got)
	}
}

func TestUpgradeHelper_InstallStartsTheUnit(t *testing.T) {
	ctl := &mockSystemdController{available: true}
	h := NewSystemdUpgradeHelper(ctl, "/unused", "/stage")

	if err := h.Install(); err != nil {
		t.Fatalf("Install() = %v", err)
	}
	if len(ctl.startCalls) != 1 || ctl.startCalls[0] != "plexd-upgrade-helper.service" {
		t.Errorf("Start calls = %v, want [plexd-upgrade-helper.service]", ctl.startCalls)
	}

	startErr := errors.New("packaging: systemctl start: Job for plexd-upgrade-helper.service failed: exit status 1")
	ctl = &mockSystemdController{available: true, startErr: startErr}
	h = NewSystemdUpgradeHelper(ctl, "/unused", "/stage")
	if err := h.Install(); err != startErr {
		t.Errorf("Install() = %v, want the controller's error unchanged", err)
	}
	if len(ctl.startCalls) != 1 {
		t.Errorf("Start called %d times, want 1", len(ctl.startCalls))
	}
}
