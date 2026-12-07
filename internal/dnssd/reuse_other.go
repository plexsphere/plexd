//go:build !windows

package dnssd

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// reuseControl is the net.ListenConfig control of the mDNS sockets. It sets
// SO_REUSEADDR and SO_REUSEPORT before the socket binds, so the socket
// shares port 5353 with the host's own mDNS daemons, avahi-daemon,
// systemd-resolved or mDNSResponder, and with the other plexd sockets on
// it. An option the kernel refuses fails the listen.
func reuseControl(_, _ string, c syscall.RawConn) error {
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
			sockErr = os.NewSyscallError("setsockopt SO_REUSEADDR", err)
			return
		}
		if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
			sockErr = os.NewSyscallError("setsockopt SO_REUSEPORT", err)
		}
	}); err != nil {
		return err
	}
	return sockErr
}
