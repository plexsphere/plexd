package screen

import (
	"image"
	"math/rand/v2"
	"testing"
)

// noise returns a picture of random pixels, the same for the same size.
func noise(w, h int) *Image {
	rnd := rand.New(rand.NewPCG(uint64(w), uint64(h)))
	img := &Image{}
	img.Resize(w, h)
	for i := range img.Pix {
		img.Pix[i] = byte(rnd.Uint32())
	}
	return img
}

// plainI420 converts as the encoder lab does, pixel by pixel.
func plainI420(src *Image) *image.YCbCr {
	dst := image.NewYCbCr(image.Rect(0, 0, src.Width, src.Height), image.YCbCrSubsampleRatio420)
	pixel := func(x, y int) (r, g, b int) {
		p := src.Pix[min(y, src.Height-1)*src.Stride+4*min(x, src.Width-1):]
		return int(p[2]), int(p[1]), int(p[0])
	}
	for y := range src.Height {
		for x := range src.Width {
			r, g, b := pixel(x, y)
			dst.Y[y*dst.YStride+x] = uint8((yR*r + yG*g + yB*b + 16<<16 + 1<<15) >> 16)
		}
	}
	for y := range (src.Height + 1) / 2 {
		for x := range (src.Width + 1) / 2 {
			var r, g, b int
			for _, p := range [][2]int{{0, 0}, {1, 0}, {0, 1}, {1, 1}} {
				pr, pg, pb := pixel(2*x+p[0], 2*y+p[1])
				r, g, b = r+pr, g+pg, b+pb
			}
			i := y*dst.CStride + x
			dst.Cb[i] = uint8((cbR*r + cbG*g + cbB*b + 128<<18 + 1<<17) >> 18)
			dst.Cr[i] = uint8((crR*r + crG*g + crB*b + 128<<18 + 1<<17) >> 18)
		}
	}
	return dst
}

func TestToI420(t *testing.T) {
	for _, size := range [][2]int{{1, 1}, {2, 2}, {3, 1}, {1, 3}, {64, 48}, {65, 47}, {33, 2}} {
		src := noise(size[0], size[1])
		got := image.NewYCbCr(image.Rect(0, 0, src.Width, src.Height), image.YCbCrSubsampleRatio420)
		toI420(got, src)
		want := plainI420(src)
		for name, planes := range map[string][2][]byte{
			"Y": {got.Y, want.Y}, "Cb": {got.Cb, want.Cb}, "Cr": {got.Cr, want.Cr},
		} {
			if string(planes[0]) != string(planes[1]) {
				t.Errorf("%dx%d: plane %s differs from the conversion pixel by pixel", src.Width, src.Height, name)
			}
		}
	}
}

// The corners of the colour cube are where a sum would leave its lane.
func TestToI420_Extremes(t *testing.T) {
	for _, tt := range []struct {
		name      string
		bgr       [3]byte
		y, cb, cr byte
	}{
		{"black", [3]byte{0, 0, 0}, 16, 128, 128},
		{"white", [3]byte{255, 255, 255}, 235, 128, 128},
		{"red", [3]byte{0, 0, 255}, 81, 90, 240},
		{"green", [3]byte{0, 255, 0}, 145, 54, 34},
		{"blue", [3]byte{255, 0, 0}, 41, 240, 110},
	} {
		src := &Image{}
		src.Resize(4, 2)
		for i := 0; i < len(src.Pix); i += 4 {
			copy(src.Pix[i:], tt.bgr[:])
			src.Pix[i+3] = 0xff
		}
		got := image.NewYCbCr(image.Rect(0, 0, 4, 2), image.YCbCrSubsampleRatio420)
		toI420(got, src)
		for i := range got.Y {
			if got.Y[i] != tt.y {
				t.Errorf("%s: Y[%d] = %d, want %d", tt.name, i, got.Y[i], tt.y)
			}
		}
		for i := range got.Cb {
			if got.Cb[i] != tt.cb || got.Cr[i] != tt.cr {
				t.Errorf("%s: Cb, Cr = %d, %d, want %d, %d", tt.name, got.Cb[i], got.Cr[i], tt.cb, tt.cr)
			}
		}
	}
}

// A backend may hand over rows with padding behind them.
func TestToI420_Stride(t *testing.T) {
	packed := noise(6, 4)
	padded := &Image{Width: 6, Height: 4, Stride: 40, Pix: make([]byte, 4*40-16)}
	for y := range 4 {
		copy(padded.Pix[y*padded.Stride:], packed.Pix[y*packed.Stride:][:24])
	}
	got := image.NewYCbCr(image.Rect(0, 0, 6, 4), image.YCbCrSubsampleRatio420)
	toI420(got, padded)
	if want := plainI420(packed); string(got.Y) != string(want.Y) || string(got.Cb) != string(want.Cb) {
		t.Error("rows with padding convert differently")
	}
}

func TestHalve(t *testing.T) {
	src := noise(9, 5)
	var got Image
	halve(&got, src)
	if got.Width != 4 || got.Height != 2 {
		t.Fatalf("size = %dx%d, want 4x2", got.Width, got.Height)
	}
	for y := range got.Height {
		for x := range got.Width {
			for c := range 4 {
				sum := 2
				for _, p := range [][2]int{{0, 0}, {1, 0}, {0, 1}, {1, 1}} {
					sum += int(src.Pix[(2*y+p[1])*src.Stride+4*(2*x+p[0])+c])
				}
				if have := got.Pix[y*got.Stride+4*x+c]; int(have) != sum/4 {
					t.Errorf("pixel %d,%d byte %d = %d, want %d", x, y, c, have, sum/4)
				}
			}
		}
	}
}

func BenchmarkToI420(b *testing.B) {
	src := noise(1920, 1080)
	dst := image.NewYCbCr(image.Rect(0, 0, 1920, 1080), image.YCbCrSubsampleRatio420)
	for b.Loop() {
		toI420(dst, src)
	}
}

func BenchmarkHalve(b *testing.B) {
	src := noise(3840, 2160)
	var dst Image
	for b.Loop() {
		halve(&dst, src)
	}
}
