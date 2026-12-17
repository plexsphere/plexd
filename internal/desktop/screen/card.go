package screen

import (
	"context"
	"image"
	"image/color"
	"time"
)

const (
	cardWidth, cardHeight = 1280, 720
	cardTextSize          = 36
	cardTextWidth         = 1000
	cardLineGap           = 12
)

var (
	cardBackground = color.RGBA{R: 32, G: 34, B: 38, A: 255}
	cardText       = color.RGBA{R: 236, G: 238, B: 240, A: 255}
)

// card is the Backend that stands in for a screen nobody may read: one picture
// with the sentence that says why.
type card struct {
	picture Image
}

// NewCard returns a Backend without a screen. Its picture never changes and
// shows text, wrapped and centred. It drops all input and every clipboard text.
func NewCard(text string) (Backend, error) {
	c := &card{}
	c.picture.Resize(cardWidth, cardHeight)
	Fill(&c.picture, image.Rect(0, 0, cardWidth, cardHeight), cardBackground)

	lines := WrapText(text, cardTextSize, cardTextWidth)
	_, lineHeight := TextSize("", cardTextSize)
	y := (cardHeight - len(lines)*(lineHeight+cardLineGap) + cardLineGap) / 2
	for _, line := range lines {
		width, _ := TextSize(line, cardTextSize)
		DrawText(&c.picture, (cardWidth-width)/2, y, line, cardTextSize, cardText)
		y += lineHeight + cardLineGap
	}
	return c, nil
}

// Ask fails: nobody sits in front of a card.
func (c *card) Ask(context.Context, func()) (bool, error) { return false, ErrCannotAsk }

func (c *card) Open(context.Context) error { return nil }
func (c *card) ShowNotice() error          { return nil }

func (c *card) Changed() <-chan struct{} { return nil }

func (c *card) Grab(img *Image) error {
	img.Resize(cardWidth, cardHeight)
	copy(img.Pix, c.picture.Pix)
	return nil
}

func (c *card) SetInterval(time.Duration) {}

func (c *card) Key(uint16, bool) error             { return nil }
func (c *card) PointerMove(float64, float64) error { return nil }
func (c *card) PointerButton(int, bool) error      { return nil }
func (c *card) Wheel(int, int) error               { return nil }

func (c *card) Copied() <-chan string     { return nil }
func (c *card) SetClipboard(string) error { return nil }

func (c *card) Done() <-chan struct{} { return nil }
func (c *card) Err() error            { return nil }
func (c *card) Close() error          { return nil }
