//go:build linux

package x11

import (
	"image"
	"image/color"

	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// The colours of the windows. Every text stands out from its ground by more
// than 7 to 1, and the ring that marks the focus by more than 3 to 1.
var (
	noticeGround = color.RGBA{0x1f, 0x29, 0x37, 0xff}
	noticeInk    = color.RGBA{0xff, 0xff, 0xff, 0xff}
	dialogGround = color.RGBA{0xf9, 0xfa, 0xfb, 0xff}
	dialogInk    = color.RGBA{0x11, 0x18, 0x27, 0xff}
	buttonGround = color.RGBA{0xe5, 0xe7, 0xeb, 0xff}
	buttonEdge   = color.RGBA{0x6b, 0x72, 0x80, 0xff}
	focusRing    = color.RGBA{0x1d, 0x4e, 0xd8, 0xff}
)

// The sizes of the windows in pixels, before scaleOf.
const (
	noticeTextSize = 14
	noticePadX     = 16
	noticePadY     = 8

	dialogTextSize = 16
	dialogWidth    = 540
	dialogPad      = 24
	dialogMargin   = 8
	buttonWidth    = 128
	buttonHeight   = 40
	buttonGap      = 16
	ringGap        = 2
	ringWidth      = 3
)

// drawNotice draws the notice: one line of text on a dark ground.
func drawNotice(text string, scale int) *screen.Image {
	size := noticeTextSize * scale
	width, height := screen.TextSize(text, size)
	img := newImage(width+2*noticePadX*scale, height+2*noticePadY*scale, noticeGround)
	screen.DrawText(img, noticePadX*scale, noticePadY*scale, text, size, noticeInk)
	return img
}

// dialogLayout is where the parts of the approval dialog lie.
type dialogLayout struct {
	scale         int
	width, height int
	lines         []string
	lineHeight    int
	buttons       [buttonCount]image.Rectangle
}

// layoutDialog arranges the dialog for a monitor: the question, broken into
// lines, above the two buttons.
func layoutDialog(text string, monitor area) dialogLayout {
	l := dialogLayout{scale: scaleOf(monitor)}
	pad, gap := dialogPad*l.scale, buttonGap*l.scale
	bw, bh := buttonWidth*l.scale, buttonHeight*l.scale
	l.width = max(min(dialogWidth*l.scale, monitor.width-2*dialogMargin*l.scale), 2*bw+gap+2*pad)
	l.lines = screen.WrapText(text, dialogTextSize*l.scale, l.width-2*pad)
	_, l.lineHeight = screen.TextSize(text, dialogTextSize*l.scale)
	top := pad + len(l.lines)*l.lineHeight + pad
	l.height = top + bh + pad
	left := (l.width - 2*bw - gap) / 2
	for i := range l.buttons {
		x := left + i*(bw+gap)
		l.buttons[i] = image.Rect(x, top, x+bw, top+bh)
	}
	return l
}

// draw draws the dialog with the focus on the button focus.
func (l *dialogLayout) draw(focus int) *screen.Image {
	img := newImage(l.width, l.height, dialogGround)
	size := dialogTextSize * l.scale
	centred := func(r image.Rectangle, text string) {
		w, h := screen.TextSize(text, size)
		screen.DrawText(img, r.Min.X+(r.Dx()-w)/2, r.Min.Y+(r.Dy()-h)/2, text, size, dialogInk)
	}
	for i, line := range l.lines {
		y := dialogPad*l.scale + i*l.lineHeight
		centred(image.Rect(0, y, l.width, y+l.lineHeight), line)
	}
	for i, r := range l.buttons {
		if i == focus {
			screen.Fill(img, r.Inset(-(ringGap+ringWidth)*l.scale), focusRing)
			screen.Fill(img, r.Inset(-ringGap*l.scale), dialogGround)
		}
		screen.Fill(img, r, buttonEdge)
		screen.Fill(img, r.Inset(l.scale), buttonGround)
		centred(r, buttonLabels[i])
	}
	return img
}

func newImage(width, height int, ground color.RGBA) *screen.Image {
	img := &screen.Image{}
	img.Resize(width, height)
	screen.Fill(img, image.Rect(0, 0, width, height), ground)
	return img
}
