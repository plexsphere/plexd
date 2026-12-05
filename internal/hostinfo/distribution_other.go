//go:build !darwin && !windows

package hostinfo

// osReleasePath is the os-release file whose PRETTY_NAME names the
// distribution. A containerized plexd reads its own image's file.
const osReleasePath = "/etc/os-release"

// distribution returns the PRETTY_NAME of /etc/os-release. A missing file
// matches fs.ErrNotExist.
func distribution() (string, error) {
	return readOSRelease(osReleasePath)
}
