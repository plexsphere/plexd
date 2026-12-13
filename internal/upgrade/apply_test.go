package upgrade

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// recordingVerifier is a BundleVerifier that returns err and records what it
// was asked to verify.
type recordingVerifier struct {
	err       error
	calls     int
	gotBundle []byte
	gotHex    string
}

func (v *recordingVerifier) Verify(bundleJSON []byte, sha256Hex string) error {
	v.calls++
	v.gotBundle = bundleJSON
	v.gotHex = sha256Hex
	return v.err
}

// applyFixture is a stage directory and an installed binary, each in a
// temporary directory of its own.
type applyFixture struct {
	stageDir   string
	binaryPath string
}

func newApplyFixture(t *testing.T) applyFixture {
	t.Helper()
	f := applyFixture{
		stageDir:   filepath.Join(t.TempDir(), "upgrade"),
		binaryPath: filepath.Join(t.TempDir(), "plexd"),
	}
	if err := os.Mkdir(f.stageDir, 0o700); err != nil {
		t.Fatalf("create stage directory: %v", err)
	}
	if err := os.WriteFile(f.binaryPath, []byte("old binary"), 0o755); err != nil {
		t.Fatalf("write installed binary: %v", err)
	}
	return f
}

// stage writes the staged binary and, when bundle is not nil, the bundle.
func (f applyFixture) stage(t *testing.T, binary, bundle []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.stageDir, StagedBinaryName), binary, 0o600); err != nil {
		t.Fatalf("stage binary: %v", err)
	}
	if bundle != nil {
		if err := os.WriteFile(filepath.Join(f.stageDir, StagedBundleName), bundle, 0o600); err != nil {
			t.Fatalf("stage bundle: %v", err)
		}
	}
}

// assertInstalled fails unless the installed binary holds want.
func (f applyFixture) assertInstalled(t *testing.T, want []byte) {
	t.Helper()
	got, err := os.ReadFile(f.binaryPath)
	if err != nil {
		t.Fatalf("read installed binary: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("installed binary = %q, want %q", got, want)
	}
}

// assertStageEmpty fails if either staged file survived.
func (f applyFixture) assertStageEmpty(t *testing.T) {
	t.Helper()
	for _, name := range []string{StagedBinaryName, StagedBundleName} {
		if _, err := os.Lstat(filepath.Join(f.stageDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("staged %s survived: Lstat error = %v", name, err)
		}
	}
}

// assertNoTempFiles fails if a .plexd-upgrade-* file is left beside the binary.
func (f applyFixture) assertNoTempFiles(t *testing.T) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(f.binaryPath), ".plexd-upgrade-*"))
	if err != nil {
		t.Fatalf("glob temp files: %v", err)
	}
	if len(matches) != 0 {
		t.Errorf("temp files left beside the binary: %v", matches)
	}
}

func TestApplyStaged_InstallsVerifiedBinary(t *testing.T) {
	f := newApplyFixture(t)
	binary := []byte("staged plexd binary")
	bundle := []byte(`{"bundle":true}`)
	f.stage(t, binary, bundle)
	sum := sha256.Sum256(binary)
	want := hex.EncodeToString(sum[:])
	verifier := &recordingVerifier{}

	got, err := ApplyStaged(f.stageDir, f.binaryPath, verifier)
	if err != nil {
		t.Fatalf("ApplyStaged() = %v", err)
	}
	if got != want {
		t.Errorf("ApplyStaged() = %q, want the staged binary's SHA-256 %q", got, want)
	}
	f.assertInstalled(t, binary)
	if runtime.GOOS != "windows" {
		info, err := os.Stat(f.binaryPath)
		if err != nil {
			t.Fatalf("stat installed binary: %v", err)
		}
		if info.Mode().Perm() != 0o755 {
			t.Errorf("installed binary mode = %o, want 0755", info.Mode().Perm())
		}
	}
	if verifier.calls != 1 || verifier.gotHex != want || !bytes.Equal(verifier.gotBundle, bundle) {
		t.Errorf("verifier saw %d calls, digest %q, bundle %q; want 1, %q, %q", verifier.calls, verifier.gotHex, verifier.gotBundle, want, bundle)
	}
	f.assertStageEmpty(t)
	f.assertNoTempFiles(t)
}

func TestApplyStaged_RealFixture(t *testing.T) {
	bundleJSON, _ := loadFixture(t)
	verifier, err := NewVerifier(acceptConfig(t, bundleJSON))
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	blob, err := os.ReadFile("testdata/fixture.bin")
	if err != nil {
		t.Fatalf("read fixture.bin: %v", err)
	}
	f := newApplyFixture(t)
	f.stage(t, blob, bundleJSON)

	if _, err := ApplyStaged(f.stageDir, f.binaryPath, verifier); err != nil {
		t.Fatalf("ApplyStaged() = %v", err)
	}
	f.assertInstalled(t, blob)
	f.assertStageEmpty(t)
}

func TestApplyStaged_NoStagedBinary(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, f applyFixture)
	}{
		{"empty stage directory", func(*testing.T, applyFixture) {}},
		{"missing stage directory", func(t *testing.T, f applyFixture) {
			if err := os.Remove(f.stageDir); err != nil {
				t.Fatalf("remove stage directory: %v", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newApplyFixture(t)
			tc.prepare(t, f)
			verifier := &recordingVerifier{}

			_, err := ApplyStaged(f.stageDir, f.binaryPath, verifier)
			if err == nil || !strings.Contains(err.Error(), "no staged release in") {
				t.Fatalf("ApplyStaged() = %v, want an error containing 'no staged release in'", err)
			}
			f.assertInstalled(t, []byte("old binary"))
			if verifier.calls != 0 {
				t.Errorf("verifier called %d times, want 0", verifier.calls)
			}
		})
	}
}

func TestApplyStaged_NoStagedBundle(t *testing.T) {
	f := newApplyFixture(t)
	f.stage(t, []byte("staged plexd binary"), nil)

	_, err := ApplyStaged(f.stageDir, f.binaryPath, &recordingVerifier{})
	if err == nil || !strings.Contains(err.Error(), "no staged bundle in") {
		t.Fatalf("ApplyStaged() = %v, want an error containing 'no staged bundle in'", err)
	}
	f.assertInstalled(t, []byte("old binary"))
	f.assertStageEmpty(t)
}

func TestApplyStaged_EmptyBinary(t *testing.T) {
	f := newApplyFixture(t)
	f.stage(t, []byte{}, []byte(`{"bundle":true}`))
	verifier := &recordingVerifier{}

	_, err := ApplyStaged(f.stageDir, f.binaryPath, verifier)
	if err == nil || !strings.Contains(err.Error(), "staged binary is empty") {
		t.Fatalf("ApplyStaged() = %v, want an error containing 'staged binary is empty'", err)
	}
	if verifier.calls != 0 {
		t.Errorf("verifier called %d times, want 0", verifier.calls)
	}
	f.assertInstalled(t, []byte("old binary"))
}

func TestApplyStaged_NotARegularFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs a privilege the Windows runner does not grant")
	}
	f := newApplyFixture(t)
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("not for the helper"), 0o600); err != nil {
		t.Fatalf("write symlink target: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(f.stageDir, StagedBinaryName)); err != nil {
		t.Fatalf("symlink staged binary: %v", err)
	}
	if err := os.WriteFile(filepath.Join(f.stageDir, StagedBundleName), []byte(`{"bundle":true}`), 0o600); err != nil {
		t.Fatalf("stage bundle: %v", err)
	}
	verifier := &recordingVerifier{}

	_, err := ApplyStaged(f.stageDir, f.binaryPath, verifier)
	if err == nil || !strings.Contains(err.Error(), "staged binary is not a regular file") {
		t.Fatalf("ApplyStaged() = %v, want an error containing 'staged binary is not a regular file'", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("the symlink's target is gone: %v", err)
	}
	if string(got) != "not for the helper" {
		t.Errorf("symlink target = %q, want it unchanged", got)
	}
	if verifier.calls != 0 {
		t.Errorf("verifier called %d times, want 0", verifier.calls)
	}
	f.assertInstalled(t, []byte("old binary"))
	f.assertNoTempFiles(t)
}

func TestApplyStaged_StageDirNotADirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs a privilege the Windows runner does not grant")
	}
	// The stage directory is a symlink to a directory that holds files of the
	// staged names, such as the binary's own directory. Nothing there may be
	// read or removed.
	f := newApplyFixture(t)
	elsewhere := t.TempDir()
	for _, name := range []string{StagedBinaryName, StagedBundleName} {
		if err := os.WriteFile(filepath.Join(elsewhere, name), []byte("keep "+name), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	if err := os.Remove(f.stageDir); err != nil {
		t.Fatalf("remove stage directory: %v", err)
	}
	if err := os.Symlink(elsewhere, f.stageDir); err != nil {
		t.Fatalf("symlink stage directory: %v", err)
	}
	verifier := &recordingVerifier{}

	_, err := ApplyStaged(f.stageDir, f.binaryPath, verifier)
	if err == nil || !strings.Contains(err.Error(), "is not a directory") {
		t.Fatalf("ApplyStaged() = %v, want an error containing 'is not a directory'", err)
	}
	for _, name := range []string{StagedBinaryName, StagedBundleName} {
		got, err := os.ReadFile(filepath.Join(elsewhere, name))
		if err != nil || string(got) != "keep "+name {
			t.Errorf("%s behind the symlink = %q, %v; want it unchanged", name, got, err)
		}
	}
	if verifier.calls != 0 {
		t.Errorf("verifier called %d times, want 0", verifier.calls)
	}
	f.assertInstalled(t, []byte("old binary"))
}

func TestApplyStaged_OversizedBinary(t *testing.T) {
	orig := maxBinaryBytes
	maxBinaryBytes = 8
	t.Cleanup(func() { maxBinaryBytes = orig })

	f := newApplyFixture(t)
	f.stage(t, []byte("nine byte"), []byte(`{"bundle":true}`))
	verifier := &recordingVerifier{}

	_, err := ApplyStaged(f.stageDir, f.binaryPath, verifier)
	if err == nil || !strings.Contains(err.Error(), "staged binary exceeds 8 bytes") {
		t.Fatalf("ApplyStaged() = %v, want an error containing 'staged binary exceeds 8 bytes'", err)
	}
	if verifier.calls != 0 {
		t.Errorf("verifier called %d times, want 0", verifier.calls)
	}
	f.assertInstalled(t, []byte("old binary"))
	f.assertStageEmpty(t)
}

func TestApplyStaged_VerificationFails(t *testing.T) {
	f := newApplyFixture(t)
	f.stage(t, []byte("unsigned plexd binary"), []byte(`{"bundle":true}`))
	verifyErr := errors.New("upgrade: verify bundle: untrusted signer")

	_, err := ApplyStaged(f.stageDir, f.binaryPath, &recordingVerifier{err: verifyErr})
	if err == nil || !strings.Contains(err.Error(), "staged release refused") {
		t.Fatalf("ApplyStaged() = %v, want an error containing 'staged release refused'", err)
	}
	if !errors.Is(err, verifyErr) {
		t.Errorf("ApplyStaged() = %v, want it to wrap the verifier's error", err)
	}
	f.assertInstalled(t, []byte("old binary"))
	f.assertStageEmpty(t)
	f.assertNoTempFiles(t)
}

func TestApplyStaged_BinaryDirNotWritable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not honour POSIX directory permissions")
	}
	if os.Geteuid() == 0 {
		t.Skip("root writes a directory whatever its mode")
	}
	f := newApplyFixture(t)
	f.stage(t, []byte("staged plexd binary"), []byte(`{"bundle":true}`))
	dir := filepath.Dir(f.binaryPath)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatalf("chmod binary directory: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	_, err := ApplyStaged(f.stageDir, f.binaryPath, &recordingVerifier{})
	if err == nil || !strings.Contains(err.Error(), "create temp file") {
		t.Fatalf("ApplyStaged() = %v, want an error containing 'create temp file'", err)
	}
	f.assertInstalled(t, []byte("old binary"))
	f.assertStageEmpty(t)
}

func TestApplyStaged_SweepsOrphanedTempFiles(t *testing.T) {
	f := newApplyFixture(t)
	orphan := filepath.Join(filepath.Dir(f.binaryPath), ".plexd-upgrade-old")
	if err := os.WriteFile(orphan, []byte("partial copy"), 0o600); err != nil {
		t.Fatalf("write orphaned temp file: %v", err)
	}
	f.stage(t, []byte("staged plexd binary"), []byte(`{"bundle":true}`))

	if _, err := ApplyStaged(f.stageDir, f.binaryPath, &recordingVerifier{}); err != nil {
		t.Fatalf("ApplyStaged() = %v", err)
	}
	if _, err := os.Stat(orphan); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("orphaned temp file survived: Stat error = %v", err)
	}
	f.assertNoTempFiles(t)
}
