package screen

import (
	"image"
	"image/color"
	"strings"
	"sync"

	"golang.org/x/image/font"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/opentype"
	"golang.org/x/image/math/fixed"
)

// The card and the windows of the X11 backend draw their text with Go Regular,
// which is part of the binary: the agent opens no font file and asks no font
// server.

var regular = sync.OnceValue(func() *opentype.Font {
	f, err := opentype.Parse(goregular.TTF)
	if err != nil {
		// The font is compiled in, so this fails for everybody or for nobody.
		panic("desktop: screen: parse Go Regular: " + err.Error())
	}
	return f
})

// newFace returns the font at size pixels. A face is not safe for use by
// several goroutines, so each call of an exported function makes its own.
func newFace(size int) font.Face {
	face, err := opentype.NewFace(regular(), &opentype.FaceOptions{
		Size: float64(max(size, 1)),
		// At 72 DPI a point is a pixel.
		DPI:     72,
		Hinting: font.HintingFull,
	})
	if err != nil {
		panic("desktop: screen: open Go Regular: " + err.Error())
	}
	return face
}

// Fill paints the rectangle r of img, cut to the picture.
func Fill(img *Image, r image.Rectangle, c color.RGBA) {
	r = r.Intersect(image.Rect(0, 0, img.Width, img.Height))
	for y := r.Min.Y; y < r.Max.Y; y++ {
		row := img.Pix[y*img.Stride:]
		for x := r.Min.X; x < r.Max.X; x++ {
			p := row[4*x:][:4]
			p[0], p[1], p[2], p[3] = c.B, c.G, c.R, 0xff
		}
	}
}

// TextSize returns the width in pixels of text on one line, and the height of a
// line, when it is drawn at size pixels.
func TextSize(text string, size int) (width, lineHeight int) {
	face := newFace(size)
	return font.MeasureString(face, text).Ceil(), lineHeightOf(face)
}

func lineHeightOf(face font.Face) int {
	m := face.Metrics()
	return (m.Ascent + m.Descent).Ceil()
}

// DrawText draws text on one line with its top left corner at x, y, in letters
// of size pixels. What passes the edge of the picture is cut off.
func DrawText(img *Image, x, y int, text string, size int, c color.RGBA) {
	face := newFace(size)
	d := font.Drawer{
		Dst:  canvas{img},
		Src:  image.NewUniform(c),
		Face: face,
		Dot:  fixed.Point26_6{X: fixed.I(x), Y: fixed.I(y + face.Metrics().Ascent.Ceil())},
	}
	d.DrawString(text)
}

// WrapText breaks text into lines of at most width pixels when they are drawn
// at size pixels. It breaks between words, and inside one that fills a line by
// itself.
func WrapText(text string, size, width int) []string {
	face := newFace(size)
	fits := func(s string) bool { return font.MeasureString(face, s).Ceil() <= width }
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		if line != "" {
			if fits(line + " " + word) {
				line += " " + word
				continue
			}
			lines = append(lines, line)
			line = ""
		}
		for _, r := range word {
			if line != "" && !fits(line+string(r)) {
				lines = append(lines, line)
				line = ""
			}
			line += string(r)
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

// canvas lets the font package draw on an Image.
type canvas struct{ img *Image }

func (c canvas) ColorModel() color.Model { return color.RGBAModel }

func (c canvas) Bounds() image.Rectangle { return image.Rect(0, 0, c.img.Width, c.img.Height) }

func (c canvas) At(x, y int) color.Color {
	p := c.img.Pix[y*c.img.Stride+4*x:][:4]
	return color.RGBA{R: p[2], G: p[1], B: p[0], A: 0xff}
}

func (c canvas) Set(x, y int, to color.Color) {
	rgba := color.RGBAModel.Convert(to).(color.RGBA)
	p := c.img.Pix[y*c.img.Stride+4*x:][:4]
	p[0], p[1], p[2], p[3] = rgba.B, rgba.G, rgba.R, 0xff
}
