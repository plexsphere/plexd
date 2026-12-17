//go:build !(linux && (amd64 || arm64))

package tunnel

// desktopSessionsSupported is false everywhere else: the dispatcher settles
// desktop entries as unsupported, and CreateSession refuses them. CreateSession
// tests it where it would build the session, so that the linker leaves out the
// session and the WebRTC stack behind it.
const desktopSessionsSupported = false
