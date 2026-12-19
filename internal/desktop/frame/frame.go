// Package frame is the framing of the messages plexd, its session helper and
// the screen agent exchange while a desktop stream is open, and while a helper
// keeps a new desktop between streams. Both connections, plexd to the helper
// and the helper to the agent, carry it in both directions: one type byte, the
// length of the payload as four bytes in big-endian order, the payload.
package frame

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// Type is the first byte of a message. A reader skips a type it does not know:
// a helper started after an upgrade is newer than the plexd that still runs.
type Type byte

// What the helper sends plexd, and the agent sends the helper.
const (
	// Approval says that the question is shown to the person at the screen.
	Approval Type = 'A'
	// Allowed says that the person allowed the session. Only the agent sends
	// it, and the helper keeps it to itself.
	Allowed Type = 'Y'
	// Opened says that the screen is open and Start can follow.
	Opened Type = 'O'
	// Frame is one encoded frame; see EncodeFrame.
	Frame Type = 'F'
	// Ended is the last message: the JSON of an End.
	Ended Type = 'E'
)

// What plexd sends the helper, and the helper sends the agent.
const (
	// Setup is the first message the agent reads: the JSON of a SetupMessage.
	// plexd never sends it.
	Setup Type = 'T'
	// Start says that a viewer is attached.
	Start Type = 'S'
	// KeyFrame asks for a key frame.
	KeyFrame Type = 'K'
	// Bitrate sets the encoder's bitrate; see EncodeBitrate.
	Bitrate Type = 'B'
	// Input is one input message, the contract's JSON.
	Input Type = 'I'
	// Pause says that no viewer is attached any more: the agent stops encoding
	// and lets go of what the viewer held down until the next Start. Only the
	// keeper of a new desktop sends it, to the agent.
	Pause Type = 'P'
)

// Clipboard is a text, as UTF-8, in either direction.
const Clipboard Type = 'C'

// The limits on a payload. A message over its limit ends the connection.
const (
	MaxFrameBytes   = 8 << 20
	MaxMessageBytes = 64 << 10
)

const headerBytes = 5

// ErrTooLarge is returned for a message over its size limit.
var ErrTooLarge = errors.New("desktop: frame: message exceeds its size limit")

func limit(t Type) int {
	if t == Frame {
		return MaxFrameBytes
	}
	return MaxMessageBytes
}

// Read reads one message. It returns io.EOF when r ends before a message, and
// io.ErrUnexpectedEOF when it ends inside one.
func Read(r io.Reader) (Type, []byte, error) {
	var header [headerBytes]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	t := Type(header[0])
	size := binary.BigEndian.Uint32(header[1:])
	if uint64(size) > uint64(limit(t)) {
		return t, nil, fmt.Errorf("%w: type %q with %d bytes", ErrTooLarge, byte(t), size)
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(r, payload); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return t, nil, err
	}
	return t, payload, nil
}

// Writer writes messages. It is safe for use by several goroutines, and each
// message reaches the connection in one Write.
type Writer struct {
	mu sync.Mutex
	w  io.Writer
}

// NewWriter returns a Writer on w.
func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// Write writes one message. A payload over its limit is refused with
// ErrTooLarge and nothing is written.
func (w *Writer) Write(t Type, payload []byte) error {
	if len(payload) > limit(t) {
		return fmt.Errorf("%w: type %q with %d bytes", ErrTooLarge, byte(t), len(payload))
	}
	msg := make([]byte, headerBytes+len(payload))
	msg[0] = byte(t)
	binary.BigEndian.PutUint32(msg[1:], uint32(len(payload)))
	copy(msg[headerBytes:], payload)

	w.mu.Lock()
	defer w.mu.Unlock()
	_, err := w.w.Write(msg)
	return err
}

// WriteJSON writes v, marshalled, as one message.
func (w *Writer) WriteJSON(t Type, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("desktop: frame: encode message %q: %w", byte(t), err)
	}
	return w.Write(t, data)
}

const (
	frameHeaderBytes = 9
	frameFlagKey     = 1 << 0
)

// EncodeFrame returns the payload of a Frame: a flag byte whose bit 0 marks a
// key frame, the capture time in microseconds as eight bytes in big-endian
// order, and the VP9 data.
func EncodeFrame(keyFrame bool, captured time.Duration, data []byte) []byte {
	payload := make([]byte, frameHeaderBytes+len(data))
	if keyFrame {
		payload[0] = frameFlagKey
	}
	binary.BigEndian.PutUint64(payload[1:], uint64(captured.Microseconds()))
	copy(payload[frameHeaderBytes:], data)
	return payload
}

// DecodeFrame takes the payload of a Frame apart. data aliases payload.
func DecodeFrame(payload []byte) (keyFrame bool, captured time.Duration, data []byte, err error) {
	if len(payload) <= frameHeaderBytes {
		return false, 0, nil, errors.New("desktop: frame: frame carries no data")
	}
	micros := binary.BigEndian.Uint64(payload[1:])
	if micros > uint64(1<<63-1)/uint64(time.Microsecond) {
		return false, 0, nil, errors.New("desktop: frame: capture time out of range")
	}
	return payload[0]&frameFlagKey != 0, time.Duration(micros) * time.Microsecond, payload[frameHeaderBytes:], nil
}

// EncodeBitrate returns the payload of a Bitrate: kbit/s as four bytes in
// big-endian order.
func EncodeBitrate(kbps int) []byte {
	return binary.BigEndian.AppendUint32(nil, uint32(max(kbps, 0)))
}

// DecodeBitrate reads the payload of a Bitrate.
func DecodeBitrate(payload []byte) (kbps int, err error) {
	if len(payload) != 4 {
		return 0, fmt.Errorf("desktop: frame: bitrate with %d bytes", len(payload))
	}
	v := binary.BigEndian.Uint32(payload)
	if v == 0 || v > 1<<30 {
		return 0, errors.New("desktop: frame: bitrate out of range")
	}
	return int(v), nil
}

// The kinds of an End.
const (
	// EndDeclined means the screen did not open: Reason is the contract's
	// decline reason.
	EndDeclined = "declined"
	// EndClosed means an open screen ended.
	EndClosed = "closed"
)

// EndCaptureClosed is the Reason of an EndClosed with which the agent says that
// the compositor closed its capture. The helper finds out whether the screen
// locked or the person pressed the stop button.
const EndCaptureClosed = "capture_closed"

// End is the payload of an Ended message.
type End struct {
	Kind   string `json:"kind"`
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// The display protocols of a SetupMessage.
const (
	DisplayX11     = "x11"
	DisplayWayland = "wayland"
	// DisplayCard is no screen: the agent encodes a picture that says Card.
	DisplayCard = "card"
	// DisplayNew is a desktop the agent starts itself, as the user it runs
	// as: Session names which one.
	DisplayNew = "new"
)

// SetupMessage tells the agent what to open. It travels on the agent's
// connection and never on its command line, because XCookie is a secret.
type SetupMessage struct {
	Display string `json:"display"`
	// XDisplay is the number of the X display, and XCookie its
	// MIT-MAGIC-COOKIE-1, empty when the display has none.
	XDisplay int    `json:"x_display,omitempty"`
	XCookie  []byte `json:"x_cookie,omitempty"`
	// Desktop is the name logind has for the session's desktop, which a
	// refusal of an unsupported compositor repeats.
	Desktop string `json:"desktop,omitempty"`
	// ApprovalRequired makes the agent ask before it opens the screen.
	ApprovalRequired bool `json:"approval_required,omitempty"`
	// Card is the sentence of a DisplayCard.
	Card string `json:"card,omitempty"`
	// Session is the desktop of a DisplayNew: the value of the configuration
	// key tunnel.new_desktop_session, auto, gnome or the name of an X session.
	Session string `json:"session,omitempty"`
}
