package desktop

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/plexsphere/plexd/internal/api"
)

// ProtocolVersion is the version of the negotiation this package speaks.
const ProtocolVersion = 1

// MaxChannelMessageBytes is the contract's limit on one data channel message.
const MaxChannelMessageBytes = 16384

// The types of the input messages.
const (
	InputKey           = "key"
	InputPointerMove   = "pointer_move"
	InputPointerButton = "pointer_button"
	InputPointerScroll = "pointer_scroll"
)

// maxPointerButton is the highest button the contract numbers, as
// MouseEvent.button does.
const maxPointerButton = 4

// InputMessage is one input event of the viewer, the contract's
// DesktopInputMessage. Type is one of the Input* values and says which of the
// other members count.
type InputMessage struct {
	Type string
	// Code is the W3C KeyboardEvent.code of a key.
	Code string
	// Pressed tells a key or button that went down from one that was released.
	Pressed bool
	// X and Y are a position from 0 to 1 across and down the picture.
	X, Y float64
	// Button is a pointer button from 0 to 4.
	Button int
	// DX and DY are the CSS pixels the viewer scrolled by.
	DX, DY float64
}

// inputWire is an InputMessage on the wire. The members are pointers, so a
// message without a member its type needs is told from one with a zero.
type inputWire struct {
	Type    string   `json:"type"`
	Code    *string  `json:"code,omitempty"`
	Pressed *bool    `json:"pressed,omitempty"`
	X       *float64 `json:"x,omitempty"`
	Y       *float64 `json:"y,omitempty"`
	Button  *int     `json:"button,omitempty"`
	DX      *float64 `json:"dx,omitempty"`
	DY      *float64 `json:"dy,omitempty"`
}

// ParseInput decodes one message of the input channel. ok is false for what is
// dropped: anything but a JSON object, an unknown type, a missing member, a key
// code without an entry in the key table, a button outside 0 to 4, a position
// outside 0 to 1, and a number that is not finite.
func ParseInput(data []byte) (msg InputMessage, ok bool) {
	var w inputWire
	if len(data) > MaxChannelMessageBytes || json.Unmarshal(data, &w) != nil {
		return InputMessage{}, false
	}
	switch w.Type {
	case InputKey:
		if w.Code == nil || w.Pressed == nil {
			return InputMessage{}, false
		}
		if _, known := EvdevKey(*w.Code); !known {
			return InputMessage{}, false
		}
		return InputMessage{Type: w.Type, Code: *w.Code, Pressed: *w.Pressed}, true
	case InputPointerMove:
		if !inPicture(w.X) || !inPicture(w.Y) {
			return InputMessage{}, false
		}
		return InputMessage{Type: w.Type, X: *w.X, Y: *w.Y}, true
	case InputPointerButton:
		if w.Button == nil || w.Pressed == nil || *w.Button < 0 || *w.Button > maxPointerButton {
			return InputMessage{}, false
		}
		return InputMessage{Type: w.Type, Button: *w.Button, Pressed: *w.Pressed}, true
	case InputPointerScroll:
		if !finite(w.DX) || !finite(w.DY) {
			return InputMessage{}, false
		}
		return InputMessage{Type: w.Type, DX: *w.DX, DY: *w.DY}, true
	default:
		return InputMessage{}, false
	}
}

// Encode returns the message as the contract's JSON, with the members its type
// has.
func (m InputMessage) Encode() []byte {
	w := inputWire{Type: m.Type}
	switch m.Type {
	case InputKey:
		w.Code, w.Pressed = &m.Code, &m.Pressed
	case InputPointerMove:
		w.X, w.Y = &m.X, &m.Y
	case InputPointerButton:
		w.Button, w.Pressed = &m.Button, &m.Pressed
	case InputPointerScroll:
		w.DX, w.DY = &m.DX, &m.DY
	}
	// Only a number that is not finite could fail, and ParseInput admits none.
	data, _ := json.Marshal(w)
	return data
}

func finite(f *float64) bool {
	return f != nil && !math.IsNaN(*f) && !math.IsInf(*f, 0)
}

// inPicture is false for a NaN, which compares false with everything.
func inPicture(f *float64) bool {
	return f != nil && *f >= 0 && *f <= 1
}

// clipboardMessageType is the type of the one message on the clipboard channel.
const clipboardMessageType = "clipboard"

type clipboardWire struct {
	Type string  `json:"type"`
	Text *string `json:"text"`
}

// ParseClipboard decodes one message of the clipboard channel. ok is false for
// anything but a clipboard message that carries a text.
func ParseClipboard(data []byte) (text string, ok bool) {
	var w clipboardWire
	if len(data) > MaxChannelMessageBytes || json.Unmarshal(data, &w) != nil {
		return "", false
	}
	if w.Type != clipboardMessageType || w.Text == nil {
		return "", false
	}
	return *w.Text, true
}

// EncodeClipboard returns the clipboard message that carries text. ok is false
// for a text whose message would pass MaxChannelMessageBytes, and for one that
// is not valid UTF-8: JSON has no form for it.
func EncodeClipboard(text string) (data []byte, ok bool) {
	// The message is longer than its text, so a long text is turned away before
	// it is encoded.
	if len(text) > MaxChannelMessageBytes || !utf8.ValidString(text) {
		return nil, false
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// A copied piece of HTML would grow sixfold at every angle bracket.
	enc.SetEscapeHTML(false)
	if err := enc.Encode(clipboardWire{Type: clipboardMessageType, Text: &text}); err != nil {
		return nil, false
	}
	data = bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	return data, len(data) <= MaxChannelMessageBytes
}

// CleanDetail shapes a decline detail for the contract: valid UTF-8 without
// control characters, at most api.MaxDesktopDeclineDetailChars characters. The
// declined message and the session_declined row both go through it, so they say
// the same.
func CleanDetail(detail string) string {
	clean := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(detail, ""))
	chars := 0
	for i := range clean {
		if chars == api.MaxDesktopDeclineDetailChars {
			return clean[:i]
		}
		chars++
	}
	return clean
}
