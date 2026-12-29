//go:build !windows

package timeserver

import (
	"os"
	"syscall"
	"testing"
)

// errsAddrGone holds the errors of a bind to an address that is not the
// host's, or not yet.
var errsAddrGone = []error{
	os.NewSyscallError("bind", syscall.EADDRNOTAVAIL),
	os.NewSyscallError("bind", syscall.ENODEV),
}

func TestIsAddrGone(t *testing.T) {
	for _, err := range errsAddrGone {
		if !isAddrGone(err) {
			t.Errorf("isAddrGone(%v) = false", err)
		}
	}
	for _, err := range []error{nil, os.NewSyscallError("bind", syscall.EADDRINUSE), os.NewSyscallError("bind", syscall.EACCES)} {
		if isAddrGone(err) {
			t.Errorf("isAddrGone(%v) = true", err)
		}
	}
}
