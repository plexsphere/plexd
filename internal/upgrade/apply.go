package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// The names of a release staged for the upgrade helper, inside StageDir.
const (
	StagedBinaryName = "plexd"
	StagedBundleName = "plexd.sigstore.json"
)

// StageDir is where service.upgrade stages a release for the upgrade helper.
// plexd and the helper both derive it from data_dir of the same configuration
// file.
func StageDir(dataDir string) string { return filepath.Join(dataDir, "upgrade") }

// BundleVerifier is the part of Verifier that ApplyStaged needs.
type BundleVerifier interface {
	Verify(bundleJSON []byte, sha256Hex string) error
}

// ApplyStaged installs the release staged in stageDir at binaryPath, and
// returns the lowercase hex SHA-256 of the installed binary. It is the upgrade
// helper's step, which runs outside plexd's sandbox: plexd can write stageDir,
// so nothing staged there is trusted until verifier accepts the bundle for the
// bytes ApplyStaged copied into a temporary file beside binaryPath, a
// directory plexd cannot write. A staged file that changes after the copy
// changes nothing.
//
// It removes the staged binary and bundle on every return, so a refused stage
// is not applied by a later run, and its temporary file on every error.
// Removal errors are ignored. It does not compare versions: a release older
// than the running one is installed like any other.
func ApplyStaged(stageDir, binaryPath string, verifier BundleVerifier) (sha256Hex string, err error) {
	// stageDir must be a directory and not a symlink to one: the removals
	// below would otherwise delete files of those names wherever it points,
	// such as the installed binary itself.
	info, err := os.Lstat(stageDir)
	if errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("upgrade: apply: no staged release in %s", stageDir)
	}
	if err != nil {
		return "", fmt.Errorf("upgrade: apply: stage directory: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("upgrade: apply: stage directory %s is not a directory", stageDir)
	}

	binPath := filepath.Join(stageDir, StagedBinaryName)
	bundlePath := filepath.Join(stageDir, StagedBundleName)
	defer func() {
		_ = os.Remove(binPath)
		_ = os.Remove(bundlePath)
	}()

	binInfo, err := lstatStaged(binPath, "binary", "release", stageDir, maxBinaryBytes)
	if err != nil {
		return "", err
	}
	if binInfo.Size() == 0 {
		return "", errors.New("upgrade: apply: staged binary is empty")
	}
	bundleInfo, err := lstatStaged(bundlePath, "bundle", "bundle", stageDir, maxBundleBytes)
	if err != nil {
		return "", err
	}
	bundle, err := readStagedBundle(bundlePath, bundleInfo)
	if err != nil {
		return "", err
	}

	// Sweep what an earlier helper that was killed between CreateTemp and
	// Rename left behind, as service.upgrade does for an in-place upgrade.
	dir := filepath.Dir(binaryPath)
	orphans, _ := filepath.Glob(filepath.Join(dir, ".plexd-upgrade-*"))
	for _, orphan := range orphans {
		_ = os.Remove(orphan)
	}
	tmp, err := os.CreateTemp(dir, ".plexd-upgrade-*")
	if err != nil {
		return "", fmt.Errorf("upgrade: apply: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	installed := false
	defer func() {
		if !installed {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	sum, err := copyStagedBinary(tmp, binPath, binInfo)
	if err != nil {
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		return "", fmt.Errorf("upgrade: apply: sync binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("upgrade: apply: close binary: %w", err)
	}

	if err := verifier.Verify(bundle, sum); err != nil {
		return "", fmt.Errorf("upgrade: apply: staged release refused: %w", err)
	}

	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return "", fmt.Errorf("upgrade: apply: chmod binary: %w", err)
	}
	if err := os.Rename(tmpPath, binaryPath); err != nil {
		return "", fmt.Errorf("upgrade: apply: replace binary: %w", err)
	}
	installed = true
	return sum, nil
}

// lstatStaged checks the staged file at path without following a symlink: it
// must exist, be a regular file, and hold at most limit bytes. noun names the
// file in the errors, and missing names what is missing when it does not
// exist.
func lstatStaged(path, noun, missing, stageDir string, limit int64) (fs.FileInfo, error) {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("upgrade: apply: no staged %s in %s", missing, stageDir)
	case err != nil:
		return nil, fmt.Errorf("upgrade: apply: stat staged %s: %w", noun, err)
	case !info.Mode().IsRegular():
		return nil, fmt.Errorf("upgrade: apply: staged %s is not a regular file", noun)
	case info.Size() > limit:
		return nil, fmt.Errorf("upgrade: apply: staged %s exceeds %d bytes", noun, limit)
	}
	return info, nil
}

// openStaged opens the staged file at path and checks that it is the file
// lstatStaged saw, so a file swapped for a symlink between the two calls is
// refused rather than followed. step prefixes an error of the open itself.
func openStaged(path, noun, step string, info fs.FileInfo) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("upgrade: apply: %s: %w", step, err)
	}
	opened, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("upgrade: apply: %s: %w", step, err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		_ = f.Close()
		return nil, fmt.Errorf("upgrade: apply: staged %s is not a regular file", noun)
	}
	return f, nil
}

// readStagedBundle reads the staged bundle, at most maxBundleBytes of it. An
// empty bundle is left to the verifier, which refuses it.
func readStagedBundle(path string, info fs.FileInfo) ([]byte, error) {
	f, err := openStaged(path, "bundle", "read staged bundle", info)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBundleBytes))
	if err != nil {
		return nil, fmt.Errorf("upgrade: apply: read staged bundle: %w", err)
	}
	return data, nil
}

// copyStagedBinary copies the staged binary into dst, at most maxBinaryBytes
// of it, and returns the hex SHA-256 of the bytes it copied.
func copyStagedBinary(dst io.Writer, path string, info fs.FileInfo) (string, error) {
	src, err := openStaged(path, "binary", "copy staged binary", info)
	if err != nil {
		return "", err
	}
	defer src.Close()
	hasher := sha256.New()
	if _, err := io.Copy(io.MultiWriter(dst, hasher), io.LimitReader(src, maxBinaryBytes)); err != nil {
		return "", fmt.Errorf("upgrade: apply: copy staged binary: %w", err)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}
