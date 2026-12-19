package tunnel

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestDesktopKeeperSocket pins the keeper socket's name: the id never becomes
// part of a path, so no id leaves the directory or collides with another. The
// test runs on every build, so dir and the path use the platform's separator.
func TestDesktopKeeperSocket(t *testing.T) {
	dir := filepath.FromSlash("/run/plexd-desktops")
	if got, want := desktopKeeperSocket(dir, "sess-1"), filepath.Join(dir, "abe633f3a47a2758174eabe9160daf36.sock"); got != want {
		t.Errorf("desktopKeeperSocket(sess-1) = %q, want %q", got, want)
	}
	seen := map[string]string{}
	for _, id := range []string{"", "sess-1", "sess-2", "../../etc/passwd", "a/b", strings.Repeat("x", 4096)} {
		path := desktopKeeperSocket(dir, id)
		if filepath.Dir(path) != dir {
			t.Errorf("desktopKeeperSocket(%q) = %q, outside %s", id, path, dir)
		}
		if name := filepath.Base(path); len(name) != 37 || !strings.HasSuffix(name, ".sock") {
			t.Errorf("desktopKeeperSocket(%q) names %q, want 32 hex characters and .sock", id, name)
		}
		if other, ok := seen[path]; ok {
			t.Errorf("%q and %q share the socket %s", id, other, path)
		}
		seen[path] = id
	}
}
