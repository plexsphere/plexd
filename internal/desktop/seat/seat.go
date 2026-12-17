// Package seat finds the screen of the node through logind: the active session
// of seat0, who it belongs to, and how its display is reached.
package seat

// NoLogind is the sentence of a node whose logind does not answer. A State
// carries it, and so does a caller whose Watch failed.
const NoLogind = "logind does not answer on this Node"

// State is what is on the node's screen. Unavailable is empty for a screen that
// can be opened; otherwise it is the sentence that says why not, and the other
// members hold what is known.
type State struct {
	Unavailable string

	// SessionID is logind's id of the active session, "" when there is none.
	SessionID string
	// UID and GID are the session's user as logind has them: a display manager
	// may run its sign-in screen under a user /etc/passwd does not list.
	UID, GID uint32
	// NobodySignedIn is true for a sign-in screen.
	NobodySignedIn bool
	// Locked is true for a locked Wayland session, which is Unavailable.
	Locked bool

	// Display is frame.DisplayX11 or frame.DisplayWayland.
	Display string
	// XDisplay and XCookie reach an X display; XCookie is empty when the
	// display has none, and it is a secret.
	XDisplay int
	XCookie  []byte
	// Desktop is logind's name of the session's desktop, such as "ubuntu:GNOME".
	Desktop string
	// RuntimeDir is the user's XDG_RUNTIME_DIR, where its bus listens.
	RuntimeDir string
}
