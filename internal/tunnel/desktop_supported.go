//go:build linux && (amd64 || arm64)

package tunnel

// desktopSessionsSupported is true where plexd can serve a screen: Linux on
// the two architectures the desktop subpackages are built and measured for.
const desktopSessionsSupported = true
