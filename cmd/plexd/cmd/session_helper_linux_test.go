//go:build linux

package cmd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/plexsphere/plexd/internal/agent"
	"github.com/plexsphere/plexd/internal/registration"
)

func newHelperTestKey(t *testing.T) (ed25519.PublicKey, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, base64.StdEncoding.EncodeToString(pub)
}

// saveHelperTestIdentity registers a node in dataDir whose signing key is key.
func saveHelperTestIdentity(t *testing.T, dataDir, key string) {
	t.Helper()
	nsk := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if err := registration.SaveIdentity(dataDir, &registration.NodeIdentity{
		NodeID:           "0e9f8a36-7c43-4d0a-9f5e-1b2c3d4e5f60",
		MeshIP:           "10.99.0.1",
		SigningPublicKey: key,
		SigningKeyID:     "kid-1",
		PrivateKey:       make([]byte, 32),
		NodeSecretKey:    nsk,
	}); err != nil {
		t.Fatalf("SaveIdentity() error: %v", err)
	}
}

func TestResolveHelperSigningKey(t *testing.T) {
	configured, configuredB64 := newHelperTestKey(t)
	pinned, pinnedB64 := newHelperTestKey(t)
	identity, identityB64 := newHelperTestKey(t)

	t.Run("configured key wins and leaves the pin absent", func(t *testing.T) {
		dir := t.TempDir()
		pin := filepath.Join(dir, "session-signing-key")
		saveHelperTestIdentity(t, dir, identityB64)
		cfg := &agent.AgentConfig{DataDir: dir}
		cfg.Tunnel.SessionSigningPublicKey = configuredB64

		key, err := resolveHelperSigningKey(cfg, pin, discardLogger())
		if err != nil {
			t.Fatalf("resolveHelperSigningKey() error: %v", err)
		}
		if !key.Equal(configured) {
			t.Error("the configured key was not used")
		}
		if _, err := os.Stat(pin); !os.IsNotExist(err) {
			t.Errorf("the pin was written although a key is configured (stat error %v)", err)
		}
	})

	t.Run("configured key wins over an existing pin", func(t *testing.T) {
		dir := t.TempDir()
		pin := filepath.Join(dir, "session-signing-key")
		if err := os.WriteFile(pin, []byte(pinnedB64+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg := &agent.AgentConfig{DataDir: dir}
		cfg.Tunnel.SessionSigningPublicKey = configuredB64

		key, err := resolveHelperSigningKey(cfg, pin, discardLogger())
		if err != nil {
			t.Fatalf("resolveHelperSigningKey() error: %v", err)
		}
		if !key.Equal(configured) {
			t.Error("the configured key was not used")
		}
		if data, _ := os.ReadFile(pin); string(data) != pinnedB64+"\n" {
			t.Errorf("pin = %q, want it untouched", data)
		}
	})

	t.Run("existing pin is used without identity.json", func(t *testing.T) {
		dir := t.TempDir()
		pin := filepath.Join(dir, "session-signing-key")
		if err := os.WriteFile(pin, []byte(pinnedB64+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		key, err := resolveHelperSigningKey(&agent.AgentConfig{DataDir: filepath.Join(dir, "no-data")}, pin, discardLogger())
		if err != nil {
			t.Fatalf("resolveHelperSigningKey() error: %v", err)
		}
		if !key.Equal(pinned) {
			t.Error("the pinned key was not used")
		}
	})

	// plexd can write identity.json, so a pin, once taken, must win over it.
	t.Run("existing pin wins over identity.json", func(t *testing.T) {
		dir := t.TempDir()
		pin := filepath.Join(dir, "session-signing-key")
		if err := os.WriteFile(pin, []byte(pinnedB64+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		saveHelperTestIdentity(t, dir, identityB64)

		key, err := resolveHelperSigningKey(&agent.AgentConfig{DataDir: dir}, pin, discardLogger())
		if err != nil {
			t.Fatalf("resolveHelperSigningKey() error: %v", err)
		}
		if !key.Equal(pinned) {
			t.Error("the pinned key was not used")
		}
		if data, _ := os.ReadFile(pin); string(data) != pinnedB64+"\n" {
			t.Errorf("pin = %q, want it untouched", data)
		}
	})

	t.Run("absent pin is written from the identity", func(t *testing.T) {
		dir := t.TempDir()
		pin := filepath.Join(dir, "session-signing-key")
		saveHelperTestIdentity(t, dir, identityB64)

		key, err := resolveHelperSigningKey(&agent.AgentConfig{DataDir: dir}, pin, discardLogger())
		if err != nil {
			t.Fatalf("resolveHelperSigningKey() error: %v", err)
		}
		if !key.Equal(identity) {
			t.Error("the identity's key was not used")
		}
		info, err := os.Stat(pin)
		if err != nil {
			t.Fatalf("the pin was not written: %v", err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Errorf("pin mode = %o, want 644", info.Mode().Perm())
		}
		data, _ := os.ReadFile(pin)
		if string(data) != identityB64+"\n" {
			t.Errorf("pin = %q, want the identity's key", data)
		}
	})

	for _, tc := range []struct {
		name       string
		configured string
		setup      func(t *testing.T, dir, pin string)
		wantPrefix string
	}{
		{
			name: "malformed pin",
			setup: func(t *testing.T, dir, pin string) {
				saveHelperTestIdentity(t, dir, identityB64)
				if err := os.WriteFile(pin, []byte("garbage"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			wantPrefix: "session helper: pinned key " + "%PIN%" + " is malformed: ",
		},
		{
			name:       "not registered",
			setup:      func(*testing.T, string, string) {},
			wantPrefix: "session helper: node is not registered; no signing key to pin",
		},
		{
			name: "pin path is a directory",
			setup: func(t *testing.T, _, pin string) {
				if err := os.Mkdir(pin, 0o755); err != nil {
					t.Fatal(err)
				}
			},
			wantPrefix: "session helper: read pinned key ",
		},
		{
			name:       "malformed configured key",
			configured: "not base64!",
			setup:      func(*testing.T, string, string) {},
			wantPrefix: "session helper: tunnel.session_signing_public_key: ",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			pin := filepath.Join(dir, "session-signing-key")
			tc.setup(t, dir, pin)
			cfg := &agent.AgentConfig{DataDir: dir}
			cfg.Tunnel.SessionSigningPublicKey = tc.configured
			_, err := resolveHelperSigningKey(cfg, pin, discardLogger())
			want := strings.ReplaceAll(tc.wantPrefix, "%PIN%", pin)
			if err == nil || !strings.HasPrefix(err.Error(), want) {
				t.Fatalf("error = %v, want prefix %q", err, want)
			}
		})
	}
}

func TestSelectHelperMode(t *testing.T) {
	pid := os.Getpid()
	own := strconv.Itoa(pid)
	const neither = "plexd session-helper: start it through plexd-session-helper.socket or let plexd start it (--child)"

	for _, tc := range []struct {
		name           string
		listenPID, fds string
		child          bool
		keys           []string
		wantSocket     bool
		wantErr        string
	}{
		{name: "socket-activated", listenPID: own, fds: "1", wantSocket: true},
		{name: "child with a key", child: true, keys: []string{"k"}},
		{name: "trusted key in socket mode", listenPID: own, fds: "1", keys: []string{"k"}, wantErr: "--trusted-key is only valid with --child"},
		{name: "child without a key", child: true, wantErr: "--child needs at least one --trusted-key"},
		{name: "neither", wantErr: neither},
		{name: "both", listenPID: own, fds: "1", child: true, keys: []string{"k"}, wantErr: neither},
		{name: "another process's activation", listenPID: strconv.Itoa(pid + 1), fds: "1", wantErr: neither},
		{name: "two activated descriptors", listenPID: own, fds: "2", wantErr: neither},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socket, err := selectHelperMode(tc.listenPID, tc.fds, pid, tc.child, tc.keys)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("error: %v", err)
			}
			if socket != tc.wantSocket {
				t.Errorf("socket = %v, want %v", socket, tc.wantSocket)
			}
		})
	}
}

// The socket-activated helper asks the node's configuration whether it may open
// the screen, so a compromised plexd cannot undo the operator's opt-out. A
// configuration nobody can read refuses every request.
func TestSessionHelperTrust_DesktopOptOut(t *testing.T) {
	prevFile, prevChild, prevKeys := cfgFile, sessionHelperChild, sessionHelperTrustedKeys
	t.Cleanup(func() { cfgFile, sessionHelperChild, sessionHelperTrustedKeys = prevFile, prevChild, prevKeys })
	key, keyB64 := newHelperTestKey(t)

	activate := func(t *testing.T, yaml string) {
		t.Helper()
		dir := t.TempDir()
		cfgFile = filepath.Join(dir, "config.yaml")
		if err := os.WriteFile(cfgFile, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		sessionHelperChild, sessionHelperTrustedKeys = false, nil
		t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
		t.Setenv("LISTEN_FDS", "1")
	}

	for _, tc := range []struct {
		name, tunnel string
		want         bool
	}{
		{"no key", "", true},
		{"desktop_sessions_enabled: true", "  desktop_sessions_enabled: true\n", true},
		{"desktop_sessions_enabled: false", "  desktop_sessions_enabled: false\n", false},
		{"enabled: false", "  enabled: false\n", false},
		{"ssh sessions alone are off", "  ssh_sessions_enabled: false\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			activate(t, "tunnel:\n  session_signing_public_key: "+keyB64+"\n"+tc.tunnel)
			keys, screen, err := sessionHelperTrust(discardLogger())
			if err != nil {
				t.Fatalf("sessionHelperTrust() error: %v", err)
			}
			if screen.Allowed != tc.want {
				t.Errorf("Allowed = %v, want %v", screen.Allowed, tc.want)
			}
			if len(keys) != 1 || !keys[0].Equal(key) {
				t.Errorf("keys = %v, want the configured one", keys)
			}
		})
	}

	t.Run("configuration that does not parse", func(t *testing.T) {
		activate(t, "tunnel: [")
		if _, screen, err := sessionHelperTrust(discardLogger()); err == nil || screen.Allowed {
			t.Errorf("sessionHelperTrust() = Allowed %v, error %v; want a refusal", screen.Allowed, err)
		}
	})

	t.Run("child helper leaves the check to plexd", func(t *testing.T) {
		activate(t, "tunnel:\n  desktop_sessions_enabled: false\n")
		t.Setenv("LISTEN_PID", "")
		sessionHelperChild, sessionHelperTrustedKeys = true, []string{keyB64}
		_, screen, err := sessionHelperTrust(discardLogger())
		if err != nil || !screen.Allowed {
			t.Errorf("sessionHelperTrust() = Allowed %v, error %v; want it allowed", screen.Allowed, err)
		}
	})
}

// The socket-activated helper hands its keeper the way to read the node's
// configuration again, as the helper read it at the start: an opt-out, a new
// configured or pinned key and a configuration that no longer parses reach a
// desktop the helper keeps. A child helper reads no configuration, and hands
// none.
func TestSessionHelperTrust_Reload(t *testing.T) {
	prevFile, prevChild, prevKeys, prevExe := cfgFile, sessionHelperChild, sessionHelperTrustedKeys, desktopUnitExecutable
	t.Cleanup(func() {
		cfgFile, sessionHelperChild, sessionHelperTrustedKeys, desktopUnitExecutable = prevFile, prevChild, prevKeys, prevExe
	})
	desktopUnitExecutable = func() (string, error) { return "/usr/bin/plexd", nil }
	first, firstB64 := newHelperTestKey(t)
	second, secondB64 := newHelperTestKey(t)
	pinned, pinnedB64 := newHelperTestKey(t)
	dir := t.TempDir()
	cfgFile = filepath.Join(dir, "config.yaml")
	write := func(t *testing.T, name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(t, "config.yaml", "tunnel:\n  session_signing_public_key: "+firstB64+"\n")
	sessionHelperChild, sessionHelperTrustedKeys = false, nil
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
	t.Setenv("LISTEN_FDS", "1")
	keys, screen, err := sessionHelperTrust(discardLogger())
	if err != nil {
		t.Fatalf("sessionHelperTrust() error: %v", err)
	}
	if !screen.Allowed || len(keys) != 1 || !keys[0].Equal(first) {
		t.Fatalf("sessionHelperTrust() = Allowed %v, keys %v; want allowed with the configured key", screen.Allowed, keys)
	}
	if screen.Reload == nil {
		t.Fatal("the socket-activated helper hands its keeper no Reload")
	}

	for _, tc := range []struct {
		name, config, pin string
		allowed           bool
		key               ed25519.PublicKey
	}{
		{name: "unchanged", config: "tunnel:\n  session_signing_public_key: " + firstB64 + "\n", allowed: true, key: first},
		{name: "opt-out", config: "tunnel:\n  session_signing_public_key: " + firstB64 + "\n  desktop_sessions_enabled: false\n", key: first},
		{name: "tunnel off", config: "tunnel:\n  session_signing_public_key: " + firstB64 + "\n  enabled: false\n", key: first},
		{name: "a new configured key", config: "tunnel:\n  session_signing_public_key: " + secondB64 + "\n", allowed: true, key: second},
		{name: "the pinned key", config: "tunnel:\n  ssh_sessions_enabled: true\n", pin: pinnedB64 + "\n", allowed: true, key: pinned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write(t, "config.yaml", tc.config)
			if tc.pin != "" {
				write(t, "session-signing-key", tc.pin)
			}
			allowed, keys, err := screen.Reload()
			if err != nil {
				t.Fatalf("Reload() error: %v", err)
			}
			if allowed != tc.allowed || len(keys) != 1 || !keys[0].Equal(tc.key) {
				t.Errorf("Reload() = %v, %v; want %v and the one key %v", allowed, keys, tc.allowed, tc.key)
			}
		})
	}

	t.Run("a configuration that does not parse", func(t *testing.T) {
		write(t, "config.yaml", "tunnel: [")
		allowed, keys, err := screen.Reload()
		if err == nil || !strings.HasPrefix(err.Error(), "session helper: ") || allowed || keys != nil {
			t.Errorf("Reload() = %v, %v, %v; want the error of the start and nothing allowed", allowed, keys, err)
		}
	})

	t.Run("a pinned key that is malformed", func(t *testing.T) {
		write(t, "config.yaml", "tunnel:\n  ssh_sessions_enabled: true\n")
		write(t, "session-signing-key", "garbage")
		allowed, keys, err := screen.Reload()
		if want := "session helper: pinned key " + filepath.Join(dir, "session-signing-key") + " is malformed: "; err == nil || !strings.HasPrefix(err.Error(), want) || allowed || keys != nil {
			t.Errorf("Reload() = %v, %v, %v; want an error with the prefix %q", allowed, keys, err, want)
		}
	})

	t.Run("child helper", func(t *testing.T) {
		t.Setenv("LISTEN_PID", "")
		sessionHelperChild, sessionHelperTrustedKeys = true, []string{firstB64}
		_, screen, err := sessionHelperTrust(discardLogger())
		if err != nil {
			t.Fatalf("sessionHelperTrust() error: %v", err)
		}
		if screen.Reload != nil {
			t.Error("a child helper hands a Reload, but reads no configuration")
		}
	})
}

// The agent runs from the binary the helper runs from, and its command line
// tells nothing about the session.
func TestDesktopAgentCommand(t *testing.T) {
	for _, tc := range []struct {
		card bool
		want string
	}{
		{false, "/proc/self/exe desktop-agent"},
		{true, "/proc/self/exe desktop-agent --card"},
	} {
		cmd := desktopAgentCommand(tc.card)
		if got := strings.Join(cmd.Args, " "); got != tc.want || cmd.Path != "/proc/self/exe" {
			t.Errorf("desktopAgentCommand(%v) = %q with args %q, want %q", tc.card, cmd.Path, got, tc.want)
		}
	}
}

// The shell of a desktop unit runs its arguments as its child, with their
// arguments as they are, and exits with their status: it stays the unit's
// main process and does not replace itself with them. The script runs under
// bash too, the /bin/sh of some distributions, which replaces itself with
// the only command of a script.
func TestDesktopUnitShell(t *testing.T) {
	argv := desktopUnitShell("/bin/sh", "-c", `echo "$PPID" "$1"; exit 7`, "sh", "an argument with spaces")
	shells := []string{argv[0]}
	if bash, err := exec.LookPath("bash"); err == nil {
		shells = append(shells, bash)
	}
	for _, shell := range shells {
		t.Run(shell, func(t *testing.T) {
			cmd := exec.Command(shell, argv[1:]...)
			out, err := cmd.Output()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 7 {
				t.Fatalf("the shell ended with %v, want status 7", err)
			}
			if got, want := strings.TrimSpace(string(out)), strconv.Itoa(cmd.Process.Pid)+" an argument with spaces"; got != want {
				t.Errorf("the command printed %q, want %q: its parent is the shell", got, want)
			}
		})
	}
}

// The socket-activated helper keeps new desktops: it passes on the configured
// desktop and starts the unit from the path of its own binary, from a shell,
// also after an upgrade replaced it. A child helper keeps none.
func TestSessionHelperTrust_NewDesktop(t *testing.T) {
	prevFile, prevChild, prevKeys, prevExe := cfgFile, sessionHelperChild, sessionHelperTrustedKeys, desktopUnitExecutable
	t.Cleanup(func() {
		cfgFile, sessionHelperChild, sessionHelperTrustedKeys, desktopUnitExecutable = prevFile, prevChild, prevKeys, prevExe
	})
	_, keyB64 := newHelperTestKey(t)
	cfgFile = filepath.Join(t.TempDir(), "config.yaml")
	yaml := "tunnel:\n  session_signing_public_key: " + keyB64 + "\n  new_desktop_session: gnome\n"
	if err := os.WriteFile(cfgFile, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	activated := func(t *testing.T) {
		sessionHelperChild, sessionHelperTrustedKeys = false, nil
		t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
		t.Setenv("LISTEN_FDS", "1")
	}
	want := []string{"/bin/sh", "-c", `"$0" "$@"; exit $?`, "/usr/bin/plexd", "desktop-agent", "--new-desktop"}

	for _, exe := range []string{"/usr/bin/plexd", "/usr/bin/plexd (deleted)"} {
		t.Run(exe, func(t *testing.T) {
			activated(t)
			desktopUnitExecutable = func() (string, error) { return exe, nil }
			_, screen, err := sessionHelperTrust(discardLogger())
			if err != nil {
				t.Fatalf("sessionHelperTrust() error: %v", err)
			}
			if screen.NewDesktopSession != "gnome" || !slices.Equal(screen.DesktopUnitCommand, want) {
				t.Errorf("NewDesktopSession = %q, DesktopUnitCommand = %q; want gnome and %q", screen.NewDesktopSession, screen.DesktopUnitCommand, want)
			}
		})
	}

	t.Run("no path of the binary", func(t *testing.T) {
		activated(t)
		desktopUnitExecutable = func() (string, error) { return "", errors.New("readlink /proc/self/exe: no such file or directory") }
		var logs bytes.Buffer
		_, screen, err := sessionHelperTrust(slog.New(slog.NewTextHandler(&logs, nil)))
		if err != nil {
			t.Fatalf("sessionHelperTrust() error: %v", err)
		}
		if screen.DesktopUnitCommand != nil {
			t.Errorf("DesktopUnitCommand = %q, want none", screen.DesktopUnitCommand)
		}
		if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "readlink /proc/self/exe") {
			t.Errorf("the helper did not warn:\n%s", logs.String())
		}
	})

	t.Run("child helper", func(t *testing.T) {
		desktopUnitExecutable = func() (string, error) { return "/usr/bin/plexd", nil }
		t.Setenv("LISTEN_PID", "")
		sessionHelperChild, sessionHelperTrustedKeys = true, []string{keyB64}
		_, screen, err := sessionHelperTrust(discardLogger())
		if err != nil {
			t.Fatalf("sessionHelperTrust() error: %v", err)
		}
		if screen.DesktopUnitCommand != nil || screen.NewDesktopSession != "" {
			t.Errorf("NewDesktopSession = %q, DesktopUnitCommand = %q; want neither for a child", screen.NewDesktopSession, screen.DesktopUnitCommand)
		}
	})
}
