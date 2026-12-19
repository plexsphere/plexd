//go:build linux

package cmd

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/plexsphere/plexd/internal/agent"
	"github.com/plexsphere/plexd/internal/fsutil"
	"github.com/plexsphere/plexd/internal/registration"
	"github.com/plexsphere/plexd/internal/tunnel"
)

// selectHelperMode reports whether the helper runs socket-activated (systemd
// Accept=yes hands it one connection as fd 3) rather than as plexd's child,
// and refuses a combination that is neither or both.
func selectHelperMode(listenPID, listenFDs string, pid int, child bool, trustedKeys []string) (bool, error) {
	activated := listenPID == strconv.Itoa(pid) && listenFDs == "1"
	switch {
	case activated == child:
		return false, errors.New("plexd session-helper: start it through plexd-session-helper.socket or let plexd start it (--child)")
	case activated && len(trustedKeys) > 0:
		return false, errors.New("--trusted-key is only valid with --child")
	case child && len(trustedKeys) == 0:
		return false, errors.New("--child needs at least one --trusted-key")
	}
	return activated, nil
}

// sessionHelperTrust returns the keys the helper verifies session tokens
// against, and whether it opens the screen at all: the socket-activated helper's
// trust anchor and the node's configuration, or the keys plexd passed a child
// helper. A configuration that cannot be read ends the helper without an answer,
// which refuses a request of either kind. Only the socket-activated helper gets
// the command of a new desktop's unit, and the Reload a keeper reads the
// configuration with again: a child ends with plexd, and so cannot keep a
// desktop.
//
// DECISION: a child helper does not check the opt-out, as it checks no
// configuration at all (parseTrustedKeys). plexd did, and could open the screen
// without the child as well.
func sessionHelperTrust(logger *slog.Logger) ([]ed25519.PublicKey, tunnel.HelperDesktopConfig, error) {
	socket, err := selectHelperMode(os.Getenv("LISTEN_PID"), os.Getenv("LISTEN_FDS"), os.Getpid(), sessionHelperChild, sessionHelperTrustedKeys)
	if err != nil {
		return nil, tunnel.HelperDesktopConfig{}, err
	}
	screen := tunnel.HelperDesktopConfig{Allowed: true, AgentCommand: desktopAgentCommand}
	if !socket {
		keys, err := parseTrustedKeys(sessionHelperTrustedKeys)
		return keys, screen, err
	}

	// The process the helper starts must not believe it was socket-activated.
	for _, name := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		_ = os.Unsetenv(name)
	}
	path := cfgFile
	cfg, key, err := readHelperTrust(path, logger)
	if err != nil {
		return nil, tunnel.HelperDesktopConfig{}, err
	}
	screen.Allowed = cfg.Tunnel.DesktopSessionsAllowed()
	screen.NewDesktopSession = cfg.Tunnel.NewDesktopSession
	screen.DesktopUnitCommand = desktopUnitCommand(logger)
	screen.Reload = func() (bool, []ed25519.PublicKey, error) {
		cfg, key, err := readHelperTrust(path, logger)
		if err != nil {
			return false, nil, err
		}
		return cfg.Tunnel.DesktopSessionsAllowed(), []ed25519.PublicKey{key}, nil
	}
	return []ed25519.PublicKey{key}, screen, nil
}

// readHelperTrust reads the node's configuration at path and the key the
// socket-activated helper verifies session tokens against
// (resolveHelperSigningKey), from the session-signing-key beside it.
func readHelperTrust(path string, logger *slog.Logger) (*agent.AgentConfig, ed25519.PublicKey, error) {
	cfg, _, err := agent.ParseConfig(path)
	if err != nil {
		return nil, nil, fmt.Errorf("session helper: %w", err)
	}
	key, err := resolveHelperSigningKey(cfg, filepath.Join(filepath.Dir(path), "session-signing-key"), logger)
	if err != nil {
		return nil, nil, err
	}
	return cfg, key, nil
}

// desktopUnitExecutable names the binary the helper runs from. Tests replace
// it.
var desktopUnitExecutable = os.Executable

// desktopUnitCommand is the command line the unit of a new desktop runs: the
// agent of the helper's binary, by its path, from a shell (desktopUnitShell).
// systemd starts the unit as the session's user, so /proc/self/exe would name
// systemd's own binary there. After an upgrade replaced the binary, the kernel
// names the old one with " (deleted)" behind the path, and the path names the
// new release, which is what a desktop started after the upgrade runs. Without
// a path the helper declines new desktops.
func desktopUnitCommand(logger *slog.Logger) []string {
	exe, err := desktopUnitExecutable()
	if err != nil {
		logger.Warn("session helper cannot name its binary, so it declines new desktops", "error", err)
		return nil
	}
	return desktopUnitShell(strings.TrimSuffix(exe, " (deleted)"), "desktop-agent", "--new-desktop")
}

// desktopUnitScript runs its arguments as a child of the shell and exits with
// their status. The command after them keeps the shell from replacing itself
// with them, as a shell may do with the last command of its script.
const desktopUnitScript = `"$0" "$@"; exit $?`

// desktopUnitShell is the command line that runs argv from /bin/sh, which stays
// the unit's main process.
//
// DECISION: the agent is not the unit's main process. systemd forks (sd-pam)
// from the main process for the unit's PAM session, and (sd-pam) closes that
// session only when its parent's process id changed by the time the parent's
// death signal reached it. The kernel sends that signal when the thread that
// forked (sd-pam) ends. In a process of many threads, such as the agent, that
// thread can end before the others, and the kernel then hands (sd-pam) to one
// of them, so the id is the same and the close is skipped: no close in the
// journal and the audit log, and no close step of a module such as pam_mount.
// With the node's CPUs busy it happened at every end of a desktop. A shell
// has one thread.
func desktopUnitShell(argv ...string) []string {
	return append([]string{"/bin/sh", "-c", desktopUnitScript}, argv...)
}

// desktopAgentCommand is the command line of the screen agent, or of the card
// that stands in for a screen nobody can read. The helper starts the binary it
// runs from, through /proc, and not a path: an upgrade puts a new binary at the
// old path, and the helper of a running stream would otherwise start an agent of
// another release at the next switch of the screen.
func desktopAgentCommand(card bool) *exec.Cmd {
	args := []string{"desktop-agent"}
	if card {
		args = append(args, "--card")
	}
	return exec.Command("/proc/self/exe", args...)
}

// resolveHelperSigningKey returns the key the socket-activated helper verifies
// session tokens against. A configured tunnel.session_signing_public_key wins
// and leaves the pin alone. Otherwise the key pinned at pinPath is used; on the
// first run, with no pin yet, the identity's signing key is pinned there. plexd
// cannot write pinPath: both units make /etc read-only for it.
func resolveHelperSigningKey(cfg *agent.AgentConfig, pinPath string, logger *slog.Logger) (ed25519.PublicKey, error) {
	if s := cfg.Tunnel.SessionSigningPublicKey; s != "" {
		key, err := tunnel.ParseSessionSigningPublicKey(s)
		if err != nil {
			return nil, fmt.Errorf("session helper: tunnel.session_signing_public_key: %w", err)
		}
		return key, nil
	}

	data, err := os.ReadFile(pinPath)
	switch {
	case err == nil:
		key, err := tunnel.ParseSessionSigningPublicKey(string(data))
		if err != nil {
			return nil, fmt.Errorf("session helper: pinned key %s is malformed: %w", pinPath, err)
		}
		return key, nil
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("session helper: read pinned key %s: %w", pinPath, err)
	}

	id, err := registration.LoadIdentity(cfg.DataDir)
	if errors.Is(err, registration.ErrNotRegistered) {
		return nil, fmt.Errorf("session helper: node is not registered; no signing key to pin: %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("session helper: %w", err)
	}
	key, err := tunnel.ParseSessionSigningPublicKey(id.SigningPublicKey)
	if err != nil {
		return nil, fmt.Errorf("session helper: identity signing key: %w", err)
	}
	pin := []byte(base64.StdEncoding.EncodeToString(key) + "\n")
	if err := fsutil.WriteFileAtomic(filepath.Dir(pinPath), filepath.Base(pinPath), pin, 0o644); err != nil {
		return nil, fmt.Errorf("session helper: pin the signing key at %s: %w", pinPath, err)
	}
	sum := sha256.Sum256(key)
	logger.Info("pinned the session signing key", "path", pinPath, "sha256", hex.EncodeToString(sum[:]))
	return key, nil
}
