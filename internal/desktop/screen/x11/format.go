//go:build linux

package x11

import (
	"fmt"

	"github.com/jezek/xgb/xproto"

	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// bytesPerPixel is the size of a pixel in every format the backend reads: the
// depths 24 and 32 are both stored in 32 bits.
const bytesPerPixel = 4

// pixelFormat says at which byte of a pixel the server keeps its blue, green
// and red.
type pixelFormat struct{ blue, green, red int }

// imageFormat is the order of a screen.Image, which nearly every X server has
// too.
var imageFormat = pixelFormat{blue: 0, green: 1, red: 2}

// formatOf returns the pixel format of a screen's root window. The error names
// the depth: a screen with 16 or 30 bits is one plexd does not read.
func formatOf(setup *xproto.SetupInfo, s *xproto.ScreenInfo) (pixelFormat, error) {
	if s.RootDepth != 24 && s.RootDepth != 32 {
		return pixelFormat{}, fmt.Errorf("a colour depth of %d bits, and plexd reads 24 and 32 only", s.RootDepth)
	}
	stored := false
	for _, f := range setup.PixmapFormats {
		if f.Depth == s.RootDepth {
			stored = f.BitsPerPixel == 8*bytesPerPixel && f.ScanlinePad == 32
		}
	}
	if !stored {
		return pixelFormat{}, fmt.Errorf("a colour depth of %d bits that it does not store in 32", s.RootDepth)
	}
	for _, d := range s.AllowedDepths {
		for _, v := range d.Visuals {
			if d.Depth != s.RootDepth || v.VisualId != s.RootVisual {
				continue
			}
			f, ok := formatOfMasks(v.RedMask, v.GreenMask, v.BlueMask, setup.ImageByteOrder)
			if !ok {
				return pixelFormat{}, fmt.Errorf("a colour depth of %d bits with the masks %#x, %#x and %#x, and plexd reads 8 bits per colour only",
					s.RootDepth, v.RedMask, v.GreenMask, v.BlueMask)
			}
			return f, nil
		}
	}
	return pixelFormat{}, fmt.Errorf("a colour depth of %d bits without a visual", s.RootDepth)
}

// formatOfMasks turns the masks of a visual into byte positions. ok is false
// unless each mask is one byte of the pixel and no two are the same.
func formatOfMasks(red, green, blue uint32, byteOrder byte) (f pixelFormat, ok bool) {
	index := func(mask uint32) int {
		for i := range bytesPerPixel {
			if mask == 0xff<<(8*i) {
				if byteOrder == xproto.ImageOrderMSBFirst {
					return bytesPerPixel - 1 - i
				}
				return i
			}
		}
		return -1
	}
	f = pixelFormat{blue: index(blue), green: index(green), red: index(red)}
	if f.blue < 0 || f.green < 0 || f.red < 0 {
		return pixelFormat{}, false
	}
	return f, f.blue != f.green && f.green != f.red && f.red != f.blue
}

// toImage copies src, rows of the server's pixels without padding, into img,
// which it makes w by h pixels.
func (f pixelFormat) toImage(img *screen.Image, src []byte, w, h int) {
	img.Resize(w, h)
	if f == imageFormat {
		copy(img.Pix, src[:w*h*bytesPerPixel])
		return
	}
	src = src[:len(img.Pix)]
	for i := 0; i < len(img.Pix); i += bytesPerPixel {
		p := src[i : i+bytesPerPixel]
		img.Pix[i], img.Pix[i+1], img.Pix[i+2] = p[f.blue], p[f.green], p[f.red]
	}
}

// fromImage returns img in the server's pixels, as PutImage takes them.
func (f pixelFormat) fromImage(img *screen.Image) []byte {
	row := img.Width * bytesPerPixel
	out := make([]byte, row*img.Height)
	for y := range img.Height {
		src, dst := img.Pix[y*img.Stride:][:row], out[y*row:][:row]
		for i := 0; i < row; i += bytesPerPixel {
			dst[i+f.blue], dst[i+f.green], dst[i+f.red] = src[i], src[i+1], src[i+2]
		}
	}
	return out
}
