package main

import (
	"fmt"
	"image"
	"image/color"
	"sync"

	"golang.org/x/image/font"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/opentype"
	"golang.org/x/image/math/fixed"
)

// charset is the set of characters the cards draw and the legibility count
// compares against: 0-9, A-Z, a-z.
const charset = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// textSizes are the pixel sizes of the text in the pictures.
var textSizes = []int{9, 11, 13}

// glyphSet holds the grey anti-aliased coverage of every printable ASCII
// character of Go Mono at one pixel size. Each glyph is drawn once, at an
// integer pen position, so a character has the same pixels wherever a
// picture puts it, and a cell of cellW x cellH holds all of its ink.
type glyphSet struct {
	cellW  int
	cellH  int
	masks  [128]*image.Alpha
	ascent int
}

// glyphSets loads the glyph sets of all textSizes on its first call.
var glyphSets = sync.OnceValues(loadGlyphSets)

// glyphs returns the glyph set for one of textSizes.
func glyphs(size int) *glyphSet {
	sets, err := glyphSets()
	if err != nil {
		panic(err)
	}
	g, ok := sets[size]
	if !ok {
		panic(fmt.Sprintf("font: no glyph set for size %d", size))
	}
	return g
}

func loadGlyphSets() (map[int]*glyphSet, error) {
	f, err := opentype.Parse(gomono.TTF)
	if err != nil {
		return nil, fmt.Errorf("font: parse Go Mono: %w", err)
	}
	sets := make(map[int]*glyphSet, len(textSizes))
	for _, size := range textSizes {
		face, err := opentype.NewFace(f, &opentype.FaceOptions{
			Size:    float64(size),
			DPI:     72,
			Hinting: font.HintingNone,
		})
		if err != nil {
			return nil, fmt.Errorf("font: face at %d px: %w", size, err)
		}
		m := face.Metrics()
		adv, _ := face.GlyphAdvance('M')
		g := &glyphSet{
			cellW:  adv.Ceil(),
			ascent: m.Ascent.Ceil(),
		}
		g.cellH = g.ascent + m.Descent.Ceil()
		for c := 32; c < 127; c++ {
			mask := image.NewAlpha(image.Rect(0, 0, g.cellW, g.cellH))
			d := font.Drawer{
				Dst:  mask,
				Src:  image.Opaque,
				Face: face,
				Dot:  fixed.P(0, g.ascent),
			}
			d.DrawString(string(rune(c)))
			g.masks[c] = mask
		}
		if err := face.Close(); err != nil {
			return nil, fmt.Errorf("font: close face at %d px: %w", size, err)
		}
		sets[size] = g
	}
	return sets, nil
}

// draw paints character ch into the cell whose top left corner is (x, y):
// the cell is filled with bg and the glyph's coverage blends fg over it.
// A character outside printable ASCII draws an empty cell.
func (g *glyphSet) draw(dst *image.RGBA, x, y int, ch byte, fg, bg color.RGBA) {
	var mask *image.Alpha
	if ch < 128 {
		mask = g.masks[ch]
	}
	for row := 0; row < g.cellH; row++ {
		py := y + row
		if py < dst.Rect.Min.Y || py >= dst.Rect.Max.Y {
			continue
		}
		for col := 0; col < g.cellW; col++ {
			px := x + col
			if px < dst.Rect.Min.X || px >= dst.Rect.Max.X {
				continue
			}
			var a uint8
			if mask != nil {
				a = mask.Pix[row*mask.Stride+col]
			}
			i := dst.PixOffset(px, py)
			dst.Pix[i+0] = blend(bg.R, fg.R, a)
			dst.Pix[i+1] = blend(bg.G, fg.G, a)
			dst.Pix[i+2] = blend(bg.B, fg.B, a)
			dst.Pix[i+3] = 0xff
		}
	}
}

// drawText paints s from (x, y) on, one cell per byte.
func (g *glyphSet) drawText(dst *image.RGBA, x, y int, s string, fg, bg color.RGBA) {
	for i := 0; i < len(s); i++ {
		g.draw(dst, x+i*g.cellW, y, s[i], fg, bg)
	}
}

// blend mixes from and to by a/255, rounded to the nearest value.
func blend(from, to, a uint8) uint8 {
	v := int(from)*(255-int(a)) + int(to)*int(a)
	return uint8((v + 127) / 255)
}
