//go:build !windows

package timeserver

import (
	"errors"
	"syscall"
)

// portGuard reports why plexd must not open UDP port 123 although it could.
// Only Windows has such a reason.
func portGuard() error { return nil }

// isAddrGone reports whether err says that the address to listen on is not
// the host's, or not yet: the bind's EADDRNOTAVAIL for an address that left
// its interface or is in duplicate address detection, and ENODEV for an IPv6
// link-local address whose interface is gone.
func isAddrGone(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.ENODEV)
}
