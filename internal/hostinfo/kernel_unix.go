//go:build unix

package hostinfo

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// KernelRelease returns the release of the running kernel, as uname -r
// prints it. macOS gives Darwin's release (25.1.0).
func KernelRelease() (string, error) {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return "", fmt.Errorf("hostinfo: uname: %w", err)
	}
	return unix.ByteSliceToString(uts.Release[:]), nil
}
