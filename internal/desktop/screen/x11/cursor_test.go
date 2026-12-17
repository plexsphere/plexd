//go:build linux

package x11

import (
	"testing"

	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// grey returns a picture of w by h pixels with every byte at level.
func grey(w, h int, level byte) *screen.Image {
	img := &screen.Image{}
	img.Resize(w, h)
	for i := range img.Pix {
		img.Pix[i] = level
	}
	return img
}

// pixelAt returns the pixel at x and y as 0xRRGGBB.
func pixelAt(img *screen.Image, x, y int) uint32 {
	p := img.Pix[y*img.Stride+x*bytesPerPixel:]
	return uint32(p[2])<<16 | uint32(p[1])<<8 | uint32(p[0])
}

func TestComposeCursor(t *testing.T) {
	const ground = 0x646464
	// A cursor of 3 by 2 pixels with its hot spot at 1, 1.
	opaque := &cursorImage{width: 3, height: 2, hotX: 1, hotY: 1, pix: []uint32{
		0xff000001, 0xff000002, 0xff000003,
		0xff000004, 0xff000005, 0xff000006,
	}}
	type at struct{ x, y int }
	tests := []struct {
		name string
		x, y int
		want map[at]uint32
	}{
		{name: "inside", x: 4, y: 3, want: map[at]uint32{
			{3, 2}: 1, {4, 2}: 2, {5, 2}: 3, {3, 3}: 4, {4, 3}: 5, {5, 3}: 6}},
		{name: "over the left edge", x: 0, y: 3, want: map[at]uint32{
			{0, 2}: 2, {1, 2}: 3, {0, 3}: 5, {1, 3}: 6}},
		{name: "over the upper edge", x: 4, y: 0, want: map[at]uint32{
			{3, 0}: 4, {4, 0}: 5, {5, 0}: 6}},
		{name: "over the right edge", x: 7, y: 3, want: map[at]uint32{
			{6, 2}: 1, {7, 2}: 2, {6, 3}: 4, {7, 3}: 5}},
		{name: "over the lower edge", x: 4, y: 6, want: map[at]uint32{
			{3, 5}: 1, {4, 5}: 2, {5, 5}: 3}},
		{name: "in the upper left corner", x: 0, y: 0, want: map[at]uint32{{0, 0}: 5, {1, 0}: 6}},
		{name: "in the lower right corner", x: 8, y: 6, want: map[at]uint32{{7, 5}: 1}},
		{name: "beside the picture", x: -2, y: 3, want: nil},
		{name: "below the picture", x: 4, y: 7, want: nil},
		{name: "far away", x: 30000, y: -30000, want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			img := grey(8, 6, 0x64)
			composeCursor(img, opaque, tt.x, tt.y)
			for y := range img.Height {
				for x := range img.Width {
					want, drawn := tt.want[at{x, y}]
					if !drawn {
						want = ground
					}
					if got := pixelAt(img, x, y); got != want {
						t.Errorf("pixel %d,%d = %#06x, want %#06x", x, y, got, want)
					}
				}
			}
			if got := opaque.covers(tt.x, tt.y, img.Width, img.Height); got != (tt.want != nil) {
				t.Errorf("covers = %v, want %v", got, tt.want != nil)
			}
		})
	}
}

func TestComposeCursor_Alpha(t *testing.T) {
	tests := []struct {
		name  string
		pixel uint32
		want  uint32
	}{
		{name: "nothing", pixel: 0x00000000, want: 0x646464},
		{name: "a shadow", pixel: 0x80000000, want: 0x323232},
		{name: "half red", pixel: 0x80800000, want: 0xb23232},
		{name: "opaque", pixel: 0xff102030, want: 0x102030},
		{name: "a colour above its alpha", pixel: 0x80ffffff, want: 0xffffff},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			img := grey(1, 1, 0x64)
			composeCursor(img, &cursorImage{width: 1, height: 1, pix: []uint32{tt.pixel}}, 0, 0)
			if got := pixelAt(img, 0, 0); got != tt.want {
				t.Errorf("pixel = %#06x, want %#06x", got, tt.want)
			}
		})
	}
}

func TestPointerShows(t *testing.T) {
	monitor := area{x: 1000, y: 100, width: 800, height: 600}
	cursor := &cursorImage{width: 16, height: 16, pix: make([]uint32, 256)}
	tests := []struct {
		name string
		at   pointer
		c    *cursorImage
		want bool
	}{
		{name: "on the monitor", at: pointer{x: 1200, y: 300, here: true}, c: cursor, want: true},
		{name: "reaching in from the left", at: pointer{x: 990, y: 300, here: true}, c: cursor, want: true},
		{name: "on the monitor beside it", at: pointer{x: 200, y: 300, here: true}, c: cursor},
		{name: "on another screen", at: pointer{x: 1200, y: 300}, c: cursor},
		{name: "no cursor", at: pointer{x: 1200, y: 300, here: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.at.shows(tt.c, monitor); got != tt.want {
				t.Errorf("shows = %v, want %v", got, tt.want)
			}
		})
	}
}
