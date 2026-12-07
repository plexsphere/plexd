package dnssd

import (
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

// reuseControl is the net.ListenConfig control of the mDNS sockets. It sets
// SO_REUSEADDR before the socket binds, so the socket shares port 5353 with
// the Windows DNS Client and with the other plexd sockets on it. Windows
// has no SO_REUSEPORT: there SO_REUSEADDR alone lets sockets share a port.
// An option the system refuses fails the listen.
func reuseControl(_, _ string, c syscall.RawConn) error {
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		if err := windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1); err != nil {
			sockErr = os.NewSyscallError("setsockopt SO_REUSEADDR", err)
		}
	}); err != nil {
		return err
	}
	return sockErr
}
