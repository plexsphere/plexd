//go:build linux

package newdesktop

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
)

// The one entry of the authority file of a new desktop: a cookie for every
// address and display.
const (
	familyWild     = 0xffff
	cookieProtocol = "MIT-MAGIC-COOKIE-1"
	cookieBytes    = 16
)

// authorityEntry returns an entry of an X authority file, in the format of
// Xau(3): the family, the address, the display number, the name of the
// protocol and its data, each but the family as a 16-bit length and the
// bytes, every number big-endian. The address and the number are empty, so
// the entry fits every display the server has.
func authorityEntry(cookie []byte) []byte {
	b := make([]byte, 0, 5*2+len(cookieProtocol)+len(cookie))
	b = binary.BigEndian.AppendUint16(b, familyWild)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(cookieProtocol)))
	b = append(b, cookieProtocol...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(cookie)))
	return append(b, cookie...)
}

// writeAuthority writes an authority file with a new cookie into dir, the
// user's runtime directory, which only the user can enter. The file has the
// mode 0600 os.CreateTemp gives it, and the cookie comes from crypto/rand.
func writeAuthority(dir string) (path string, cookie []byte, err error) {
	cookie = make([]byte, cookieBytes)
	if _, err := rand.Read(cookie); err != nil {
		return "", nil, fmt.Errorf("desktop: new desktop: make a cookie: %w", err)
	}
	f, err := os.CreateTemp(dir, "plexd-desktop-*.xauth")
	if err != nil {
		return "", nil, fmt.Errorf("desktop: new desktop: %w", err)
	}
	_, writeErr := f.Write(authorityEntry(cookie))
	if err := errors.Join(writeErr, f.Close()); err != nil {
		_ = os.Remove(f.Name())
		return "", nil, fmt.Errorf("desktop: new desktop: %w", err)
	}
	return f.Name(), cookie, nil
}
