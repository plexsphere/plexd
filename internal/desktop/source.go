// Package desktop serves the streams of desktop sessions: it speaks the
// negotiation of the agent contract with a viewer, runs the WebRTC connection
// to it, and reports whether the node serves desktop sessions at all.
//
// The screen itself is behind a seam, Opener and Source. The package and its
// seam carry no build tag, so the transport compiles and is tested on every
// platform; what captures a screen lives in the subpackages. plexd never holds
// a picture that is not encoded.
package desktop

import (
	"context"
	"time"
)

// OpenRequest names the session an attach belongs to. Token is the session
// token the viewer's hello carried: the opener verifies it again where plexd
// has no say, so a request plexd made up opens no screen. It is a bearer
// secret and is never logged.
type OpenRequest struct {
	SessionID string
	Token     string
	// NewDesktop is true for a token of the mode new_desktop: the opener starts
	// a desktop for the token's user, or finds the one it keeps for the
	// session, in place of the node's screen.
	NewDesktop bool
}

// Opener finds the screen of a session and opens it.
type Opener interface {
	// Open finds the screen and asks for approval when the token requires it,
	// or starts or finds the new desktop req asks for, which asks nobody.
	// onAwaiting, when not nil, is called at most once, before the question is
	// shown; plexd passes nil for a new desktop. The returned Source is idle:
	// nothing is encoded before its Start.
	//
	// A failure the contract has a decline reason for is a *DeclineError. Any
	// other error ends the attach as screen_unavailable with a fixed detail,
	// and the error itself reaches the log only. Canceling ctx withdraws the
	// question and ends the open.
	Open(ctx context.Context, req OpenRequest, onAwaiting func()) (Source, error)
}

// Keeper ends the new desktops a node keeps between the attaches of their session.
type Keeper interface {
	// End ends the desktop kept for the session sessionID and returns once it
	// is gone. Where none is kept it returns nil at once.
	End(ctx context.Context, sessionID string) error
	// Sweep ends every kept desktop whose session is none of live: the
	// sessions that are live, and those still wanted that are not live yet.
	Sweep(ctx context.Context, live []string) error
}

// Source is an open screen. Its methods may be called from several goroutines,
// and after Close they do nothing.
type Source interface {
	// Events yields what the screen produces, in order. A receiver that falls
	// behind holds the source back: no frame is dropped, because each one
	// builds on the one before it. The channel is closed at the end, after an
	// EndedEvent unless Close came first.
	Events() <-chan Event
	// Start says that a viewer is attached: the source shows the notice and
	// encodes from here on, beginning with a key frame.
	Start()
	// RequestKeyFrame makes the next frame a key frame, and produces one even
	// when the screen does not change.
	RequestKeyFrame()
	// SetBitrate sets the bitrate the encoder aims at.
	SetBitrate(kbps int)
	// Input injects one input event of the viewer.
	Input(InputMessage)
	// SetClipboard puts text on the screen's clipboard.
	SetClipboard(text string)
	// Close ends the source: it releases what the viewer still holds down,
	// takes the notice away and waits until the screen is let go.
	Close() error
}

// Event is what a Source yields: a FrameEvent, a ClipboardEvent or an
// EndedEvent.
type Event interface{ event() }

// FrameEvent is one encoded frame, VP9 profile 0.
type FrameEvent struct {
	KeyFrame bool
	// CaptureTime is when the picture was read, on a monotonic clock whose
	// epoch is unspecified and the same for every frame of a source.
	CaptureTime time.Duration
	Data        []byte
}

// ClipboardEvent is a text that was copied on the screen.
type ClipboardEvent struct{ Text string }

// EndedEvent says that the source ended on its own. Detail says why, for the
// log.
type EndedEvent struct{ Detail string }

func (FrameEvent) event()     {}
func (ClipboardEvent) event() {}
func (EndedEvent) event()     {}

// DeclineError is a refusal the contract has a reason for. Reason is one of the
// api.DesktopDecline* values. Detail is the free text an operator reads; it
// holds no secret, and CleanDetail shapes it where it leaves plexd.
type DeclineError struct {
	Reason string
	Detail string
}

func (e *DeclineError) Error() string {
	if e.Detail == "" {
		return "desktop: declined: " + e.Reason
	}
	return "desktop: declined: " + e.Reason + ": " + e.Detail
}
