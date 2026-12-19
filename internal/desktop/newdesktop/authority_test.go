//go:build linux

package newdesktop

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// The entry Xvfb was measured with: the family 0xFFFF, an empty address and
// display number, the name of the protocol and the 16 bytes of the cookie,
// every length in two bytes, big-endian.
func TestWriteAuthority(t *testing.T) {
	dir := t.TempDir()
	path, cookie, err := writeAuthority(dir)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(path) != dir || !regexp.MustCompile(`^plexd-desktop-[0-9]+\.xauth$`).MatchString(filepath.Base(path)) {
		t.Errorf("the authority file is %s, want plexd-desktop-*.xauth in %s", path, dir)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode(); mode != 0o600 {
		t.Errorf("the authority file has the mode %v, want -rw-------", mode)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cookie) != 16 {
		t.Fatalf("the cookie has %d bytes, want 16", len(cookie))
	}
	want := append([]byte{
		0xff, 0xff, // family
		0x00, 0x00, // address
		0x00, 0x00, // display number
		0x00, 0x12, 'M', 'I', 'T', '-', 'M', 'A', 'G', 'I', 'C', '-', 'C', 'O', 'O', 'K', 'I', 'E', '-', '1',
		0x00, 0x10,
	}, cookie...)
	if len(data) != 44 || !bytes.Equal(data, want) {
		t.Errorf("the authority file holds % x, want the 44 bytes % x", data, want)
	}

	// Every desktop gets a cookie and a file of its own.
	other, otherCookie, err := writeAuthority(dir)
	if err != nil {
		t.Fatal(err)
	}
	if other == path || bytes.Equal(otherCookie, cookie) {
		t.Errorf("two desktops got %s and %s with the cookies % x and % x, want two of each", path, other, cookie, otherCookie)
	}
}

func TestWriteAuthority_NoDirectory(t *testing.T) {
	path, cookie, err := writeAuthority(filepath.Join(t.TempDir(), "missing"))
	if err == nil || path != "" || cookie != nil {
		t.Errorf("writeAuthority into a missing directory = %q, % x, %v; want an error", path, cookie, err)
	}
}
