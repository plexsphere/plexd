//go:build windows

package hostinfo

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// KernelRelease returns the running Windows version as
// major.minor.build (10.0.26100). It never fails.
func KernelRelease() (string, error) {
	v := windows.RtlGetVersion()
	return fmt.Sprintf("%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber), nil
}
