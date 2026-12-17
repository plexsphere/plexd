package screen

import "errors"

var (
	// ErrCannotAsk is returned by Backend.Ask for a screen that offers no way
	// to ask a question.
	ErrCannotAsk = errors.New("desktop: screen: no way to ask for approval")
	// ErrCaptureClosed is a Backend's Err after the compositor closed the
	// capture: the screen locked, or the person pressed its stop button.
	ErrCaptureClosed = errors.New("desktop: screen: the compositor closed the capture")
)

// The sentences the person at the screen reads.
const (
	// NoticeText says that the screen is being shared.
	NoticeText = "This screen is being shared through plexsphere"
	// ApprovalText is the question before a session that needs approval.
	ApprovalText = "Someone asks to see and control this screen through plexsphere."
	// AllowLabel and RefuseLabel are the two answers.
	AllowLabel  = "Allow"
	RefuseLabel = "Refuse"
)
