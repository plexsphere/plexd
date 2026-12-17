//go:build linux

package seat

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// maxAuthorityBytes bounds an authority file. The one an X server is started
// with holds an entry or two of less than 100 bytes.
const maxAuthorityBytes = 64 << 10

// The families of an authority entry that stand for a local connection, and
// the one protocol whose data is a plain cookie.
const (
	familyLocal = 256
	familyWild  = 65535

	cookieProtocol = "MIT-MAGIC-COOKIE-1"
	cookieBytes    = 16
)

// errNoCookie reports an authority file without an entry that fits.
var errNoCookie = errors.New("no " + cookieProtocol + " for this display")

// readAuthority returns the cookie of display from the authority file of an X
// server that serverUID started for a session of sessionUID.
//
// The file must belong to the session's user. One of root counts too when root
// started the server: any other server with such a file on its command line
// could not have read it itself, and would learn a secret of root's.
func (x xServers) readAuthority(file string, display int, serverUID, sessionUID uint32) ([]byte, error) {
	if !filepath.IsAbs(file) {
		return nil, fmt.Errorf("%q is relative to the X server's directory", file)
	}
	// The user can put anything at a path of theirs: a link to a file they
	// cannot read, or a pipe that blocks the open.
	f, err := os.OpenFile(file, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is no regular file", file)
	}
	if owner := x.owner(info); owner != sessionUID && (owner != 0 || serverUID != 0) {
		return nil, fmt.Errorf("%s belongs to uid %d", file, owner)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxAuthorityBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxAuthorityBytes {
		return nil, fmt.Errorf("%s holds more than %d bytes", file, maxAuthorityBytes)
	}
	cookie, err := parseAuthority(data, display)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return cookie, nil
}

// parseAuthority returns the cookie of the first entry in data that opens
// display over a local connection. An entry is a family of two bytes and four
// fields, each behind its length as two bytes in big-endian order: address,
// display number, protocol and cookie. An empty number stands for every
// display; GDM writes one, since it starts Xorg before the number is known. The
// address of a local entry is the host name it was written under and is not
// compared, as it goes stale when the host gets another name.
func parseAuthority(data []byte, display int) ([]byte, error) {
	number := strconv.Itoa(display)
	for len(data) > 0 {
		if len(data) < 2 {
			return nil, io.ErrUnexpectedEOF
		}
		family := binary.BigEndian.Uint16(data)
		data = data[2:]
		var fields [4][]byte
		for i := range fields {
			if len(data) < 2 {
				return nil, io.ErrUnexpectedEOF
			}
			size := int(binary.BigEndian.Uint16(data))
			if data = data[2:]; len(data) < size {
				return nil, io.ErrUnexpectedEOF
			}
			fields[i], data = data[:size], data[size:]
		}
		_, entryNumber, protocol, cookie := fields[0], fields[1], fields[2], fields[3]
		if (family == familyLocal || family == familyWild) &&
			(len(entryNumber) == 0 || string(entryNumber) == number) &&
			string(protocol) == cookieProtocol && len(cookie) == cookieBytes {
			return bytes.Clone(cookie), nil
		}
	}
	return nil, errNoCookie
}
