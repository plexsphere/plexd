package main

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/draw"
	"image/png"
	"math"
	"strings"
	"sync"
)

// The text size and the capture time the legibility gate reads, which the
// crops show: the 11-pixel blocks, 1,000 ms after the card first showed.
const (
	legibilitySize = 11
	legibilityAtMS = 1000
)

// countMisread counts the misread characters of every block of card in
// capture, the PNG of the page's canvas taken atMS after the card first
// showed. It compares each character cell with every character of charset
// rendered in the block's size and colours, by the sum of squared RGB
// differences, and counts the cell when another character is strictly
// nearer than the one drawn there; a tie is read as the drawn character.
func countMisread(capture []byte, card, atMS int) ([]Misread, error) {
	img, err := legibilityPicture(capture)
	if err != nil {
		return nil, err
	}
	refs := glyphRefs()
	blocks := cardBlocks(card)
	out := make([]Misread, 0, len(blocks))
	var cell []uint8
	for _, b := range blocks {
		ref := refs[glyphRefKey{b.Size, b.Pair.Name}]
		count := 0
		for i := 0; i < len(b.Text); i++ {
			cell = cellRGB(img, b.cellRect(i), cell[:0])
			drawn := strings.IndexByte(charset, b.Text[i])
			limit := sumSquares(cell, ref[drawn], math.MaxInt)
			for c := range ref {
				if c != drawn && sumSquares(cell, ref[c], limit) < limit {
					count++
					break
				}
			}
		}
		out = append(out, Misread{Card: card, AtMS: atMS, Size: b.Size, Pair: b.Pair.Name, Count: count, Of: len(b.Text)})
	}
	return out, nil
}

// cropLegibilityBlocks returns a PNG of the legibilitySize blocks of card in
// img, margin included, stacked top to bottom in colorPairs order, so that
// a reviewer can read by eye what countMisread counted.
func cropLegibilityBlocks(img image.Image, card int) ([]byte, error) {
	if err := checkCaptureSize(img.Bounds()); err != nil {
		return nil, err
	}
	var rects []image.Rectangle
	var size image.Point
	for _, b := range cardBlocks(card) {
		if b.Size != legibilitySize {
			continue
		}
		r := b.bounds()
		rects = append(rects, r)
		size.X = max(size.X, r.Dx())
		size.Y += r.Dy()
	}
	crop := image.NewRGBA(image.Rectangle{Max: size})
	y := 0
	for _, r := range rects {
		draw.Draw(crop, image.Rect(0, y, r.Dx(), y+r.Dy()), img, r.Min.Add(img.Bounds().Min), draw.Src)
		y += r.Dy()
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, crop); err != nil {
		return nil, fmt.Errorf("legibility: encode crop: %w", err)
	}
	return buf.Bytes(), nil
}

// legibilityPicture decodes a capture into RGBA pixels. A PNG with an alpha
// channel, as a canvas may write it, decodes as NRGBA; converting it keeps
// the colours of its opaque pixels.
func legibilityPicture(capture []byte) (*image.RGBA, error) {
	if len(capture) == 0 {
		return nil, errors.New("legibility: empty capture")
	}
	img, err := png.Decode(bytes.NewReader(capture))
	if err != nil {
		return nil, fmt.Errorf("legibility: decode capture: %w", err)
	}
	if err := checkCaptureSize(img.Bounds()); err != nil {
		return nil, err
	}
	if rgba, ok := img.(*image.RGBA); ok {
		return rgba, nil
	}
	rgba := image.NewRGBA(img.Bounds())
	draw.Draw(rgba, rgba.Rect, img, img.Bounds().Min, draw.Src)
	return rgba, nil
}

func checkCaptureSize(r image.Rectangle) error {
	if r.Dx() != frameWidth || r.Dy() != frameHeight {
		return fmt.Errorf("legibility: picture is %dx%d, want %dx%d", r.Dx(), r.Dy(), frameWidth, frameHeight)
	}
	return nil
}

// glyphRefKey names the size and colour pair a set of references is drawn
// in.
type glyphRefKey struct {
	size int
	pair string
}

// glyphRefs renders, once, every character of charset in every text size
// and colour pair of the card: per key, the RGB bytes of each character's
// cell in charset order.
var glyphRefs = sync.OnceValue(func() map[glyphRefKey][][]uint8 {
	refs := make(map[glyphRefKey][][]uint8, len(textSizes)*len(colorPairs))
	for _, size := range textSizes {
		g := glyphs(size)
		cell := image.NewRGBA(image.Rect(0, 0, g.cellW, g.cellH))
		for _, pair := range colorPairs {
			chars := make([][]uint8, len(charset))
			for i := range chars {
				g.draw(cell, 0, 0, charset[i], pair.FG, pair.BG)
				chars[i] = cellRGB(cell, cell.Rect, nil)
			}
			refs[glyphRefKey{size, pair.Name}] = chars
		}
	}
	return refs
})

// cellRGB appends the R, G and B bytes of the pixels of r in img, row by
// row, to dst. r is in the coordinates of a picture whose top left corner
// is (0, 0).
func cellRGB(img *image.RGBA, r image.Rectangle, dst []uint8) []uint8 {
	r = r.Add(img.Rect.Min)
	for y := r.Min.Y; y < r.Max.Y; y++ {
		row := img.Pix[img.PixOffset(r.Min.X, y):img.PixOffset(r.Max.X, y)]
		for x := 0; x < len(row); x += 4 {
			dst = append(dst, row[x], row[x+1], row[x+2])
		}
	}
	return dst
}

// sumSquares returns the sum of squared differences of a and b. It stops
// as soon as the sum reaches limit, because the caller only asks whether
// it stays below.
func sumSquares(a, b []uint8, limit int) int {
	sum := 0
	for i := range a {
		d := int(a[i]) - int(b[i])
		sum += d * d
		if sum >= limit {
			return sum
		}
	}
	return sum
}
