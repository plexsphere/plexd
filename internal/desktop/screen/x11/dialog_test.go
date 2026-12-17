//go:build linux

package x11

import (
	"bytes"
	"image"
	"image/color"
	"math"
	"net"
	"strings"
	"testing"

	"github.com/jezek/xgb/xproto"

	"github.com/plexsphere/plexd/internal/desktop/screen"
)

func testDialog() *approvalDialog {
	return newApprovalDialog([buttonCount]image.Rectangle{
		buttonRefuse: image.Rect(10, 50, 60, 80),
		buttonAllow:  image.Rect(70, 50, 120, 80),
	})
}

// TestApprovalDialog_Keyboard walks through the dialog without a mouse.
func TestApprovalDialog_Keyboard(t *testing.T) {
	tests := []struct {
		name      string
		keys      []xproto.Keysym
		want      answer
		wantFocus int
	}{
		{name: "at first", wantFocus: buttonRefuse},
		{name: "Enter at first", keys: []xproto.Keysym{keyEnter}, want: answerRefuse},
		{name: "Space at first", keys: []xproto.Keysym{keySpace}, want: answerRefuse},
		{name: "Tab", keys: []xproto.Keysym{keyTab}, wantFocus: buttonAllow},
		{name: "Tab twice", keys: []xproto.Keysym{keyTab, keyTab}, wantFocus: buttonRefuse},
		{name: "Shift and Tab", keys: []xproto.Keysym{keyBackTab}, wantFocus: buttonAllow},
		{name: "Shift and Tab twice", keys: []xproto.Keysym{keyBackTab, keyBackTab}, wantFocus: buttonRefuse},
		{name: "Right", keys: []xproto.Keysym{keyRight}, wantFocus: buttonAllow},
		{name: "Right stays on the last button", keys: []xproto.Keysym{keyRight, keyRight}, wantFocus: buttonAllow},
		{name: "Left", keys: []xproto.Keysym{keyRight, keyLeft}, wantFocus: buttonRefuse},
		{name: "Left stays on the first button", keys: []xproto.Keysym{keyLeft}, wantFocus: buttonRefuse},
		{name: "Down and Up", keys: []xproto.Keysym{keyDown, keyUp}, wantFocus: buttonRefuse},
		{name: "Tab and Enter", keys: []xproto.Keysym{keyTab, keyEnter}, want: answerAllow, wantFocus: buttonAllow},
		{name: "Tab and Space", keys: []xproto.Keysym{keyTab, keySpace}, want: answerAllow, wantFocus: buttonAllow},
		{name: "the number pad", keys: []xproto.Keysym{keyPadRight, keyPadEnter}, want: answerAllow, wantFocus: buttonAllow},
		{name: "Escape at first", keys: []xproto.Keysym{keyEscape}, want: answerRefuse},
		{name: "Escape with the focus on Allow", keys: []xproto.Keysym{keyTab, keyEscape}, want: answerRefuse, wantFocus: buttonAllow},
		{name: "letters", keys: []xproto.Keysym{'a', 'y', 0xffe1}, wantFocus: buttonRefuse},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := testDialog()
			got := answerNone
			for i, key := range tt.keys {
				if got != answerNone {
					t.Fatalf("answered %d before key %d", got, i)
				}
				got = d.key(key)
			}
			if got != tt.want || d.focus != tt.wantFocus {
				t.Errorf("answer %d with the focus on %d, want %d and %d", got, d.focus, tt.want, tt.wantFocus)
			}
		})
	}
}

func TestApprovalDialog_Mouse(t *testing.T) {
	refuse, allow, beside := image.Pt(20, 60), image.Pt(119, 79), image.Pt(65, 60)
	tests := []struct {
		name        string
		press, lift image.Point
		want        answer
		wantFocus   int
	}{
		{name: "Allow", press: allow, lift: allow, want: answerAllow, wantFocus: buttonAllow},
		{name: "Refuse", press: refuse, lift: refuse, want: answerRefuse},
		{name: "between the buttons", press: beside, lift: beside},
		{name: "pulled off the button", press: allow, lift: beside, wantFocus: buttonAllow},
		{name: "pulled from one button to the other", press: refuse, lift: allow},
		{name: "pulled onto a button", press: beside, lift: allow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := testDialog()
			d.press(tt.press.X, tt.press.Y)
			if got := d.release(tt.lift.X, tt.lift.Y); got != tt.want || d.focus != tt.wantFocus {
				t.Errorf("answer %d with the focus on %d, want %d and %d", got, d.focus, tt.want, tt.wantFocus)
			}
			if got := d.release(allow.X, allow.Y); got != answerNone {
				t.Errorf("a second release answered %d", got)
			}
		})
	}
}

// TestLetsIn checks how a dialog whose connection ended tells a killed client
// from a server that went away: a new connection with the same cookie.
func TestLetsIn(t *testing.T) {
	cookie := []byte("0123456789abcdef")
	for _, tt := range []struct {
		name   string
		answer []byte
		want   bool
	}{
		{name: "the server lets it in", answer: accepted(testSetup(24, 32, 0xff0000, 0xff00, 0xff)), want: true},
		{name: "the server refuses the cookie", answer: failed("Invalid MIT-MAGIC-COOKIE-1 key")},
		{name: "the server hangs up"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opened := make(chan []byte, 1)
			fakeServer(t, func(conn net.Conn, got []byte) {
				opened <- got
				_, _ = conn.Write(tt.answer)
			})
			b := &backend{display: testDisplay, cookie: cookie}
			if got := b.letsIn(t.Context()); got != tt.want {
				t.Errorf("letsIn = %v, want %v", got, tt.want)
			}
			if got := <-opened; !bytes.Equal(got, hello(cookie)) {
				t.Errorf("opened with %q, want %q", got, hello(cookie))
			}
		})
	}
	t.Run("no server listens", func(t *testing.T) {
		useSocketDir(t)
		b := &backend{display: testDisplay, cookie: cookie}
		if b.letsIn(t.Context()) {
			t.Error("letsIn = true without a server")
		}
	})
}

// TestLayoutDialog checks that everything lies inside the window and apart from
// each other on every size of monitor, the ring around the focus included.
func TestLayoutDialog(t *testing.T) {
	for _, monitor := range []area{
		{width: 1920, height: 1080}, {width: 3840, height: 2160}, {width: 7680, height: 4320},
		{width: 640, height: 480}, {width: 320, height: 240}, {width: 1080, height: 1920},
	} {
		l := layoutDialog(screen.ApprovalText, monitor)
		window := image.Rect(0, 0, l.width, l.height)
		if got := strings.Join(l.lines, " "); got != screen.ApprovalText {
			t.Errorf("%+v: the lines say %q", monitor, got)
		}
		for _, line := range l.lines {
			if w, _ := screen.TextSize(line, dialogTextSize*l.scale); w == 0 || w > l.width {
				t.Errorf("%+v: line %q is %d wide in a window of %d", monitor, line, w, l.width)
			}
		}
		ring := (ringGap + ringWidth) * l.scale
		for i, r := range l.buttons {
			if !r.Inset(-ring).In(window) || r.Min.Y-ring < dialogPad*l.scale+len(l.lines)*l.lineHeight {
				t.Errorf("%+v: button %d at %v does not fit into %v under the text", monitor, i, r, window)
			}
			if w, h := screen.TextSize(buttonLabels[i], dialogTextSize*l.scale); w > r.Dx() || h > r.Dy() {
				t.Errorf("%+v: the label %q does not fit into %v", monitor, buttonLabels[i], r)
			}
		}
		if l.buttons[buttonRefuse].Inset(-ring).Overlaps(l.buttons[buttonAllow]) {
			t.Errorf("%+v: the buttons touch", monitor)
		}
	}
}

// TestDialogLayout_DrawsTheFocus checks that the ring is around the button with
// the focus and around no other.
func TestDialogLayout_DrawsTheFocus(t *testing.T) {
	l := layoutDialog(screen.ApprovalText, area{width: 1920, height: 1080})
	ring := uint32(focusRing.R)<<16 | uint32(focusRing.G)<<8 | uint32(focusRing.B)
	for focus := range buttonCount {
		img := l.draw(focus)
		for i, r := range l.buttons {
			got := pixelAt(img, r.Min.X-ringGap-1, r.Min.Y+r.Dy()/2) == ring
			if got != (i == focus) {
				t.Errorf("focus on %d: ring around %d = %v", focus, i, got)
			}
		}
	}
}

// TestDrawNotice checks that the notice holds its text and nothing is cut off.
func TestDrawNotice(t *testing.T) {
	for _, scale := range []int{1, 2} {
		img := drawNotice(screen.NoticeText, scale)
		ground := pixelAt(img, 0, 0)
		inked := 0
		for y := range img.Height {
			for x := range img.Width {
				if pixelAt(img, x, y) == ground {
					continue
				}
				inked++
				if x < noticePadX*scale || x >= img.Width-noticePadX*scale || y < noticePadY*scale || y >= img.Height-noticePadY*scale {
					t.Fatalf("scale %d: the text reaches %d,%d", scale, x, y)
				}
			}
		}
		if inked < 500*scale {
			t.Errorf("scale %d: %d pixels of text", scale, inked)
		}
	}
}

// TestContrast holds the colours to the ratios their comment names.
func TestContrast(t *testing.T) {
	luminance := func(c color.RGBA) float64 {
		linear := func(v uint8) float64 {
			f := float64(v) / 255
			if f <= 0.04045 {
				return f / 12.92
			}
			return math.Pow((f+0.055)/1.055, 2.4)
		}
		return 0.2126*linear(c.R) + 0.7152*linear(c.G) + 0.0722*linear(c.B)
	}
	for _, tt := range []struct {
		name string
		a, b color.RGBA
		want float64
	}{
		{"notice", noticeInk, noticeGround, 7},
		{"question", dialogInk, dialogGround, 7},
		{"label", dialogInk, buttonGround, 7},
		{"focus ring", focusRing, dialogGround, 3},
		{"edge of a button", buttonEdge, dialogGround, 3},
	} {
		a, b := luminance(tt.a), luminance(tt.b)
		if ratio := (max(a, b) + 0.05) / (min(a, b) + 0.05); ratio < tt.want {
			t.Errorf("%s: contrast %.1f, want at least %.1f", tt.name, ratio, tt.want)
		}
	}
}

func TestScaleOf(t *testing.T) {
	for height, want := range map[int]int{240: 1, 768: 1, 1080: 1, 1440: 1, 2160: 2, 4320: 4} {
		if got := scaleOf(area{width: 1000, height: height}); got != want {
			t.Errorf("scaleOf(%d rows) = %d, want %d", height, got, want)
		}
	}
}

func TestNoticePosition(t *testing.T) {
	if x, y := noticePosition(area{x: 1920, y: 360, width: 1280, height: 720}, 400); x != 2360 || y != 360 {
		t.Errorf("noticePosition = %d,%d, want 2360,360", x, y)
	}
	if x, y := noticePosition(area{x: 10, y: 20, width: 100, height: 100}, 400); x != 10 || y != 20 {
		t.Errorf("noticePosition on a narrow monitor = %d,%d, want 10,20", x, y)
	}
}
