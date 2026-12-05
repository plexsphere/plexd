//go:build darwin

package hostinfo

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// distribution returns "macOS " and the product version macOS reports in
// kern.osproductversion (macOS 26.1), or "" when it reports none. An
// unknown sysctl name is ENOENT, which matches fs.ErrNotExist.
func distribution() (string, error) {
	v, err := unix.Sysctl("kern.osproductversion")
	if err != nil {
		return "", fmt.Errorf("hostinfo: sysctl kern.osproductversion: %w", err)
	}
	if v == "" {
		return "", nil
	}
	return "macOS " + v, nil
}
