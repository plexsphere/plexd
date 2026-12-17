package desktop

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/plexsphere/plexd/internal/api"
)

// The messages are the DesktopInputMessage rows of the contract's "The data
// channels" (plexsphere/plexsphere@47ea9214).
func TestParseInput(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want InputMessage
	}{
		{"key down", `{"type":"key","code":"KeyA","pressed":true}`, InputMessage{Type: InputKey, Code: "KeyA", Pressed: true}},
		{"key up", `{"type":"key","code":"ShiftLeft","pressed":false}`, InputMessage{Type: InputKey, Code: "ShiftLeft"}},
		{"pointer at the origin", `{"type":"pointer_move","x":0,"y":0}`, InputMessage{Type: InputPointerMove}},
		{"pointer at the far corner", `{"type":"pointer_move","x":1,"y":1}`, InputMessage{Type: InputPointerMove, X: 1, Y: 1}},
		{"button", `{"type":"pointer_button","button":4,"pressed":true}`, InputMessage{Type: InputPointerButton, Button: 4, Pressed: true}},
		{"scroll", `{"type":"pointer_scroll","dx":-1.5,"dy":120}`, InputMessage{Type: InputPointerScroll, DX: -1.5, DY: 120}},
		{"unknown member", `{"type":"pointer_scroll","dx":0,"dy":1,"mode":"line"}`, InputMessage{Type: InputPointerScroll, DY: 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := ParseInput([]byte(tt.in))
			if !ok || got != tt.want {
				t.Fatalf("ParseInput = %+v, %v, want %+v, true", got, ok, tt.want)
			}
			// The helper and the agent read what Encode writes.
			again, ok := ParseInput(got.Encode())
			if !ok || again != tt.want {
				t.Errorf("ParseInput(Encode()) = %+v, %v, want %+v, true", again, ok, tt.want)
			}
		})
	}
}

func TestParseInput_Drops(t *testing.T) {
	tests := []struct{ name, in string }{
		{"empty message", ``},
		{"invalid JSON", `{"type":"key"`},
		{"null", `null`},
		{"array", `[]`},
		{"no type", `{"code":"KeyA","pressed":true}`},
		{"unknown type", `{"type":"touch","x":0,"y":0}`},
		{"unknown code", `{"type":"key","code":"KeyÄ","pressed":true}`},
		{"empty code", `{"type":"key","code":"","pressed":true}`},
		{"power key", `{"type":"key","code":"Power","pressed":true}`},
		{"key without code", `{"type":"key","pressed":true}`},
		{"key without pressed", `{"type":"key","code":"KeyA"}`},
		{"button 5", `{"type":"pointer_button","button":5,"pressed":true}`},
		{"button -1", `{"type":"pointer_button","button":-1,"pressed":true}`},
		{"half a button", `{"type":"pointer_button","button":0.5,"pressed":true}`},
		{"button without pressed", `{"type":"pointer_button","button":0}`},
		{"position above 1", `{"type":"pointer_move","x":1.0001,"y":0}`},
		{"position below 0", `{"type":"pointer_move","x":0,"y":-0.1}`},
		{"position without y", `{"type":"pointer_move","x":0}`},
		{"position out of float64", `{"type":"pointer_move","x":1e999,"y":0}`},
		{"position not a number", `{"type":"pointer_move","x":NaN,"y":0}`},
		{"scroll out of float64", `{"type":"pointer_scroll","dx":0,"dy":-1e999}`},
		{"scroll without dx", `{"type":"pointer_scroll","dy":1}`},
		{"over the size limit", `{"type":"key","code":"KeyA","pressed":true,"pad":"` + strings.Repeat("x", MaxChannelMessageBytes) + `"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, ok := ParseInput([]byte(tt.in)); ok {
				t.Errorf("ParseInput = %+v, true, want it dropped", got)
			}
		})
	}
}

func TestClipboardMessage(t *testing.T) {
	for _, text := range []string{"", "plain", "Grüße, 世界 \U0001F600", "a\nb\tc", `<b>"quoted"</b> & more`} {
		data, ok := EncodeClipboard(text)
		if !ok {
			t.Fatalf("EncodeClipboard(%q) refused the text", text)
		}
		got, ok := ParseClipboard(data)
		if !ok || got != text {
			t.Errorf("ParseClipboard(%s) = %q, %v, want %q, true", data, got, ok, text)
		}
	}
	if data, _ := EncodeClipboard("<a>"); string(data) != `{"type":"clipboard","text":"<a>"}` {
		t.Errorf("EncodeClipboard(<a>) = %s", data)
	}
	for _, in := range []string{``, `null`, `{"type":"clipboard"}`, `{"type":"clipboard","text":1}`, `{"type":"paste","text":"x"}`} {
		if got, ok := ParseClipboard([]byte(in)); ok {
			t.Errorf("ParseClipboard(%s) = %q, true, want it dropped", in, got)
		}
	}
}

// TestClipboard_Bound pins the edge of the contract's 16,384 bytes: the message
// counts, not the text in it.
func TestClipboard_Bound(t *testing.T) {
	frame := len(`{"type":"clipboard","text":""}`)
	fits := strings.Repeat("x", MaxChannelMessageBytes-frame)

	data, ok := EncodeClipboard(fits)
	if !ok || len(data) != MaxChannelMessageBytes {
		t.Fatalf("EncodeClipboard of %d bytes = %d bytes, %v, want %d, true", len(fits), len(data), ok, MaxChannelMessageBytes)
	}
	if _, ok := ParseClipboard(data); !ok {
		t.Error("ParseClipboard dropped a message at the bound")
	}
	if _, ok := EncodeClipboard(fits + "x"); ok {
		t.Error("EncodeClipboard accepted a text whose message passes the bound")
	}
	// Every newline takes two bytes in JSON.
	if _, ok := EncodeClipboard(strings.Repeat("\n", MaxChannelMessageBytes/2)); ok {
		t.Error("EncodeClipboard counted the text instead of the message")
	}
	if _, ok := ParseClipboard(append(data[:len(data)-1:len(data)-1], "  }"...)); ok {
		t.Error("ParseClipboard accepted a message over the bound")
	}
	if _, ok := EncodeClipboard("\xff"); ok {
		t.Error("EncodeClipboard accepted text that is not UTF-8")
	}
}

func TestCleanDetail(t *testing.T) {
	long := strings.Repeat("ü", api.MaxDesktopDeclineDetailChars)
	tests := []struct{ name, in, want string }{
		{"empty", "", ""},
		{"plain", "no session is active on seat0", "no session is active on seat0"},
		{"control characters", "a\x00b\nc\td\x7fe\u0085f", "abcdef"},
		{"invalid UTF-8", "a\xffb", "ab"},
		{"at the limit", long, long},
		{"over the limit", long + "x", long},
		{"control characters do not count", strings.Repeat("\n", 300) + "x", "x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := CleanDetail(tt.in)
			if got != tt.want {
				t.Errorf("CleanDetail = %q, want %q", got, tt.want)
			}
			if !utf8.ValidString(got) {
				t.Errorf("CleanDetail = %q is not valid UTF-8", got)
			}
		})
	}
}
