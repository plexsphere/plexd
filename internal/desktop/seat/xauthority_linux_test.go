//go:build linux

package seat

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// cookieOf returns a cookie that differs for every c.
func cookieOf(c byte) []byte { return bytes.Repeat([]byte{c}, cookieBytes) }

// authorityEntry returns one entry of an authority file.
func authorityEntry(family uint16, address, number, protocol string, data []byte) []byte {
	entry := binary.BigEndian.AppendUint16(nil, family)
	for _, field := range [][]byte{[]byte(address), []byte(number), []byte(protocol), data} {
		entry = binary.BigEndian.AppendUint16(entry, uint16(len(field)))
		entry = append(entry, field...)
	}
	return entry
}

func TestParseAuthority(t *testing.T) {
	local := func(number string, c byte) []byte {
		return authorityEntry(familyLocal, "node1", number, cookieProtocol, cookieOf(c))
	}
	tests := []struct {
		name string
		data []byte
		want []byte
		err  error
	}{
		{"local", local("0", 'a'), cookieOf('a'), nil},
		{"wild", authorityEntry(familyWild, "", "0", cookieProtocol, cookieOf('a')), cookieOf('a'), nil},
		{"any number", local("", 'a'), cookieOf('a'), nil},
		{"first of two", append(local("0", 'a'), local("0", 'b')...), cookieOf('a'), nil},
		{"behind another display", append(local("1", 'a'), local("0", 'b')...), cookieOf('b'), nil},
		{"behind another protocol", append(authorityEntry(familyLocal, "node1", "0", "XDM-AUTHORIZATION-1", cookieOf('a')), local("0", 'b')...), cookieOf('b'), nil},
		{"behind a TCP address", append(authorityEntry(0, "\x7f\x00\x00\x01", "0", cookieProtocol, cookieOf('a')), local("0", 'b')...), cookieOf('b'), nil},
		{"before a torn entry", append(local("0", 'a'), 1), cookieOf('a'), nil},
		{"other display only", local("10", 'a'), nil, errNoCookie},
		{"short cookie", authorityEntry(familyLocal, "node1", "0", cookieProtocol, []byte("abc")), nil, errNoCookie},
		{"empty file", nil, nil, errNoCookie},
		{"half a family", []byte{1}, nil, io.ErrUnexpectedEOF},
		{"no length", []byte{1, 0, 0}, nil, io.ErrUnexpectedEOF},
		{"length past the end", []byte{1, 0, 0xff, 0xff, 'x'}, nil, io.ErrUnexpectedEOF},
		{"torn cookie", local("0", 'a')[:30], nil, io.ErrUnexpectedEOF},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseAuthority(tt.data, 0)
			if !bytes.Equal(got, tt.want) || !errors.Is(err, tt.err) {
				t.Errorf("parseAuthority = %q, %v, want %q, %v", got, err, tt.want, tt.err)
			}
		})
	}
}

func FuzzParseAuthority(f *testing.F) {
	entry := authorityEntry(familyLocal, "node1", "0", cookieProtocol, cookieOf('a'))
	f.Add(entry, 0)
	f.Add(append(authorityEntry(familyWild, "", "", "XDM-AUTHORIZATION-1", nil), entry...), 7)
	f.Add(entry[:len(entry)-1], 0)
	f.Add([]byte{1, 0, 0xff, 0xff}, 0)
	f.Fuzz(func(t *testing.T, data []byte, display int) {
		cookie, err := parseAuthority(data, display)
		if (err == nil) != (len(cookie) == cookieBytes) {
			t.Errorf("parseAuthority = %d bytes, %v", len(cookie), err)
		}
		if err == nil && !bytes.Contains(data, cookie) {
			t.Error("the cookie is not in the file")
		}
	})
}

// ownedBy is an xServers that takes every file for one of uid.
func ownedBy(uid uint32) xServers {
	return xServers{owner: func(fs.FileInfo) uint32 { return uid }}
}

func writeAuthority(t *testing.T, number string, cookie []byte) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "Xauthority")
	if err := os.WriteFile(file, authorityEntry(familyLocal, "node1", number, cookieProtocol, cookie), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestReadAuthority_IgnoresForeignOwner(t *testing.T) {
	const session, other = 1000, 1001
	tests := []struct {
		name   string
		owner  uint32
		server uint32
		want   bool
	}{
		{"user's file, user's server", session, session, true},
		{"user's file, root's server", session, 0, true},
		{"root's file, root's server", 0, 0, true},
		// The user chose that server's command line.
		{"root's file, user's server", 0, session, false},
		{"third user's file, root's server", other, 0, false},
		{"third user's file, user's server", other, session, false},
	}
	file := writeAuthority(t, "0", cookieOf('a'))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cookie, err := ownedBy(tt.owner).readAuthority(file, 0, tt.server, session)
			if tt.want {
				if err != nil || !bytes.Equal(cookie, cookieOf('a')) {
					t.Errorf("readAuthority = %q, %v, want the cookie", cookie, err)
				}
				return
			}
			if err == nil || cookie != nil {
				t.Errorf("readAuthority = %q, %v, want an error", cookie, err)
			}
		})
	}
}

func TestReadAuthority_RefusesOtherFiles(t *testing.T) {
	const uid = 1000
	dir := t.TempDir()
	target := writeAuthority(t, "0", cookieOf('a'))
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	pipe := filepath.Join(dir, "pipe")
	if err := unix.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	// A pipe in use gives up an entry and then keeps its reader waiting.
	entry := authorityEntry(familyLocal, "node1", "0", cookieProtocol, cookieOf('a'))
	pipeInUse := filepath.Join(dir, "pipe-in-use")
	if err := unix.Mkfifo(pipeInUse, 0o600); err != nil {
		t.Fatal(err)
	}
	writer, err := os.OpenFile(pipeInUse, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Close() }()
	if _, err := writer.Write(entry); err != nil {
		t.Fatal(err)
	}
	large := filepath.Join(dir, "large")
	if err := os.WriteFile(large, append(entry, make([]byte, maxAuthorityBytes)...), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Dir(target))
	files := map[string]string{
		"a link":          link,
		"a pipe":          pipe,
		"a pipe in use":   pipeInUse,
		"a directory":     dir,
		"a large file":    large,
		"a missing file":  filepath.Join(dir, "missing"),
		"a relative path": filepath.Base(target),
	}
	for name, file := range files {
		t.Run(name, func(t *testing.T) {
			if cookie, err := ownedBy(uid).readAuthority(file, 0, uid, uid); err == nil {
				t.Errorf("readAuthority = %q, want an error", cookie)
			}
		})
	}

	// An error goes to the log, so it must not repeat what the file holds.
	if _, err := ownedBy(uid).readAuthority(target, 1, uid, uid); !errors.Is(err, errNoCookie) || strings.Contains(err.Error(), string(cookieOf('a'))) {
		t.Errorf("readAuthority for another display = %v, want errNoCookie", err)
	}
}
