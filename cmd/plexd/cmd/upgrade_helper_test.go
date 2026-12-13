package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"

	"github.com/plexsphere/plexd/internal/upgrade"
)

// upgradeFixtureDir holds the signed release fixture internal/upgrade tests
// verify, which the Makefile's upgrade-fixture target regenerates.
const upgradeFixtureDir = "../../../internal/upgrade/testdata"

// upgradeHelperFixture returns the fixture binary and its bundle.
func upgradeHelperFixture(t *testing.T) (blob, bundleJSON []byte) {
	t.Helper()
	blob, err := os.ReadFile(filepath.Join(upgradeFixtureDir, "fixture.bin"))
	if err != nil {
		t.Fatalf("read fixture.bin: %v", err)
	}
	bundleJSON, err = os.ReadFile(filepath.Join(upgradeFixtureDir, "fixture.sigstore.json"))
	if err != nil {
		t.Fatalf("read fixture.sigstore.json: %v", err)
	}
	return blob, bundleJSON
}

// upgradeHelperConfig writes a configuration file whose data_dir is dataDir
// and whose upgrade section accepts the fixture's signing identity, read from
// the fixture's certificate so the test survives a regenerated fixture, and
// returns its path.
func upgradeHelperConfig(t *testing.T, dataDir string, bundleJSON []byte) string {
	t.Helper()
	var b bundle.Bundle
	if err := b.UnmarshalJSON(bundleJSON); err != nil {
		t.Fatalf("parse fixture bundle: %v", err)
	}
	vc, err := b.VerificationContent()
	if err != nil {
		t.Fatalf("fixture verification content: %v", err)
	}
	cert := vc.Certificate()
	if cert == nil {
		t.Fatal("fixture bundle has no leaf certificate")
	}
	summary, err := certificate.SummarizeCertificate(cert)
	if err != nil {
		t.Fatalf("summarize fixture certificate: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	content := "data_dir: '" + dataDir + "'\n" +
		"upgrade:\n" +
		"  signing_identity_regexp: '^" + regexp.QuoteMeta(summary.SubjectAlternativeName) + "$'\n" +
		"  signing_issuer: '" + summary.Issuer + "'\n"
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return cfgPath
}

// stageUpgrade writes binary and bundle into dataDir's stage directory.
func stageUpgrade(t *testing.T, dataDir string, binary, bundleJSON []byte) {
	t.Helper()
	stageDir := upgrade.StageDir(dataDir)
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		t.Fatalf("create stage directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, upgrade.StagedBinaryName), binary, 0o600); err != nil {
		t.Fatalf("stage binary: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, upgrade.StagedBundleName), bundleJSON, 0o600); err != nil {
		t.Fatalf("stage bundle: %v", err)
	}
}

// pointUpgradeHelperAt points the helper's executable seam at a temporary
// file holding "old binary", restores the seam and the config flag on
// cleanup, and returns the file's path.
func pointUpgradeHelperAt(t *testing.T) string {
	t.Helper()
	target := filepath.Join(t.TempDir(), "plexd")
	if err := os.WriteFile(target, []byte("old binary"), 0o755); err != nil {
		t.Fatalf("write stand-in binary: %v", err)
	}
	oldExecutable := upgradeHelperExecutable
	oldCfgFile := cfgFile
	upgradeHelperExecutable = func() (string, error) { return target, nil }
	t.Cleanup(func() {
		upgradeHelperExecutable = oldExecutable
		cfgFile = oldCfgFile
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
	})
	return target
}

func TestUpgradeHelperCommand_InstallsTheStagedRelease(t *testing.T) {
	blob, bundleJSON := upgradeHelperFixture(t)
	dataDir := t.TempDir()
	cfgPath := upgradeHelperConfig(t, dataDir, bundleJSON)
	stageUpgrade(t, dataDir, blob, bundleJSON)
	target := pointUpgradeHelperAt(t)

	if out, err := executeCmd(t, "upgrade-helper", "--config", cfgPath); err != nil {
		t.Fatalf("plexd upgrade-helper = %v\n%s", err, out)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read replaced binary: %v", err)
	}
	if !bytes.Equal(got, blob) {
		t.Errorf("binary = %q, want the fixture's bytes %q", got, blob)
	}
}

func TestUpgradeHelperCommand_RefusesAnUnsignedStage(t *testing.T) {
	_, bundleJSON := upgradeHelperFixture(t)
	dataDir := t.TempDir()
	cfgPath := upgradeHelperConfig(t, dataDir, bundleJSON)
	stageUpgrade(t, dataDir, []byte("a binary nobody signed"), bundleJSON)
	target := pointUpgradeHelperAt(t)

	_, err := executeCmd(t, "upgrade-helper", "--config", cfgPath)
	if err == nil {
		t.Fatal("plexd upgrade-helper = nil, want the stage refused")
	}
	for _, want := range []string{"upgrade helper:", "staged release refused"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to contain %q", err, want)
		}
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read binary: %v", err)
	}
	if string(got) != "old binary" {
		t.Errorf("binary = %q, want it unchanged", got)
	}
}

func TestUpgradeHelperCommand_MalformedConfig(t *testing.T) {
	blob, bundleJSON := upgradeHelperFixture(t)
	dataDir := t.TempDir()
	stageUpgrade(t, dataDir, blob, bundleJSON)
	target := pointUpgradeHelperAt(t)
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("data_dir: '"+dataDir+"'\nupgrade: [\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	_, err := executeCmd(t, "upgrade-helper", "--config", cfgPath)
	if err == nil {
		t.Fatal("plexd upgrade-helper = nil, want the config refused")
	}
	for _, want := range []string{"upgrade helper:", "agent: config: parse"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to contain %q", err, want)
		}
	}
	stageDir := upgrade.StageDir(dataDir)
	for name, want := range map[string][]byte{upgrade.StagedBinaryName: blob, upgrade.StagedBundleName: bundleJSON} {
		got, err := os.ReadFile(filepath.Join(stageDir, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("staged %s = %d bytes, %v; want it untouched", name, len(got), err)
		}
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "old binary" {
		t.Errorf("binary = %q, %v; want it unchanged", got, err)
	}
}
