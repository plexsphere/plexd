package screen

import (
	"bytes"
	"testing"
	"time"

	"github.com/thesyncim/govpx"
)

// testKbps is the bitrate of the tests, whose pictures are small.
const testKbps = 2000

// solid returns a picture of one colour, given as red, green, blue.
func solid(w, h int, rgb [3]byte) *Image {
	img := &Image{}
	img.Resize(w, h)
	paint(img, 0, 0, w, h, rgb)
	return img
}

// paint fills the rectangle from x0, y0 to x1, y1.
func paint(img *Image, x0, y0, x1, y1 int, rgb [3]byte) {
	for y := y0; y < y1; y++ {
		for x := x0; x < x1; x++ {
			copy(img.Pix[y*img.Stride+4*x:], []byte{rgb[2], rgb[1], rgb[0], 0})
		}
	}
}

// mustEncode encodes img and returns a copy of the frame.
func mustEncode(t *testing.T, e *encoder, img *Image, keyFrame bool) (data []byte, isKeyFrame bool) {
	t.Helper()
	data, isKeyFrame, err := e.encode(img, keyFrame, testKbps, minInterval)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Clone(data), isKeyFrame
}

func newTestEncoder(t *testing.T) *encoder {
	t.Helper()
	e := &encoder{}
	t.Cleanup(func() {
		if err := e.close(); err != nil {
			t.Error(err)
		}
	})
	return e
}

// decoder decodes frames with the decoder of the same library.
type decoder struct {
	t   *testing.T
	vp9 *govpx.VP9Decoder
}

func newDecoder(t *testing.T) *decoder {
	t.Helper()
	vp9, err := govpx.NewVP9Decoder(govpx.VP9DecoderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vp9.Close() })
	return &decoder{t: t, vp9: vp9}
}

func (d *decoder) decode(data []byte) govpx.Image {
	d.t.Helper()
	if err := d.vp9.Decode(data); err != nil {
		d.t.Fatalf("decode a frame of %d bytes: %v", len(data), err)
	}
	img, ok := d.vp9.NextFrame()
	if !ok {
		d.t.Fatal("the decoder returned no picture")
	}
	return img
}

// rgbAt returns the colour of a decoded pixel.
func rgbAt(img govpx.Image, x, y int) [3]byte {
	luma := 1.164384 * (float64(img.Y[y*img.YStride+x]) - 16)
	cb := float64(img.U[y/2*img.UStride+x/2]) - 128
	cr := float64(img.V[y/2*img.VStride+x/2]) - 128
	clamp := func(v float64) byte { return byte(min(max(v+0.5, 0), 255)) }
	return [3]byte{
		clamp(luma + 1.596027*cr),
		clamp(luma - 0.391762*cb - 0.812968*cr),
		clamp(luma + 2.017232*cb),
	}
}

// checkColour fails t when the pixel at x, y is not close to want.
func checkColour(t *testing.T, img govpx.Image, x, y int, want [3]byte) {
	t.Helper()
	got := rgbAt(img, x, y)
	for c := range got {
		if d := int(got[c]) - int(want[c]); d < -10 || d > 10 {
			t.Errorf("pixel %d,%d is %v, want about %v", x, y, got, want)
			return
		}
	}
}

func TestEncoder_Colours(t *testing.T) {
	patches := [][3]byte{
		{0, 0, 0}, {255, 255, 255}, {255, 0, 0}, {0, 255, 0}, {0, 0, 255}, {128, 128, 128}, {250, 128, 20}, {20, 90, 160},
	}
	img := solid(128, 64, patches[0])
	for i, rgb := range patches {
		x, y := i%4*32, i/4*32
		paint(img, x, y, x+32, y+32, rgb)
	}
	data, _ := mustEncode(t, newTestEncoder(t), img, false)
	got := newDecoder(t).decode(data)
	for i, rgb := range patches {
		checkColour(t, got, i%4*32+16, i/4*32+16, rgb)
	}
}

func TestEncoder_Halves4K(t *testing.T) {
	img := solid(3840, 2160, [3]byte{0, 0, 255})
	paint(img, 1920, 0, 3840, 1080, [3]byte{255, 0, 0})
	data, keyFrame := mustEncode(t, newTestEncoder(t), img, false)
	if !keyFrame {
		t.Error("the first frame is no key frame")
	}
	got := newDecoder(t).decode(data)
	if got.Width != 1920 || got.Height != 1080 {
		t.Fatalf("a screen of 3840x2160 is encoded at %dx%d, want 1920x1080", got.Width, got.Height)
	}
	checkColour(t, got, 1440, 270, [3]byte{255, 0, 0})
	checkColour(t, got, 480, 270, [3]byte{0, 0, 255})
	checkColour(t, got, 1440, 810, [3]byte{0, 0, 255})
}

func TestEncoder_Fit(t *testing.T) {
	for _, tt := range []struct {
		name       string
		w, h       int
		outW, outH int
	}{
		{"1080p", 1920, 1080, 1920, 1080},
		{"at the limit", 2560, 1600, 2560, 1600},
		{"a column over the limit", 2561, 1600, 1280, 800},
		{"8192x2048 takes two steps", 8192, 2048, 2048, 512},
	} {
		// The bottom rows are enough to see that the picture came along.
		img := &Image{}
		img.Resize(tt.w, tt.h)
		paint(img, 0, tt.h-8, tt.w/2, tt.h, [3]byte{10, 20, 30})
		paint(img, tt.w/2, tt.h-8, tt.w, tt.h, [3]byte{200, 100, 50})
		got := (&encoder{}).fit(img)
		if got.Width != tt.outW || got.Height != tt.outH {
			t.Errorf("%s: %dx%d becomes %dx%d, want %dx%d", tt.name, tt.w, tt.h, got.Width, got.Height, tt.outW, tt.outH)
			continue
		}
		last := got.Pix[(got.Height-1)*got.Stride:]
		if left, right := last[:3], last[4*(got.Width-1):][:3]; !bytes.Equal(left, []byte{30, 20, 10}) || !bytes.Equal(right, []byte{50, 100, 200}) {
			t.Errorf("%s: the last row begins with %v and ends with %v", tt.name, left, right)
		}
	}
}

func TestEncoder_OddSizes(t *testing.T) {
	for _, size := range [][2]int{{1, 1}, {65, 33}, {35, 66}, {66, 35}} {
		img := solid(size[0], size[1], [3]byte{200, 40, 40})
		data, _ := mustEncode(t, newTestEncoder(t), img, false)
		got := newDecoder(t).decode(data)
		if got.Width != size[0] || got.Height != size[1] {
			t.Errorf("a picture of %v decodes at %dx%d", size, got.Width, got.Height)
			continue
		}
		checkColour(t, got, size[0]-1, size[1]-1, [3]byte{200, 40, 40})
	}
}

func TestEncoder_SizeChange(t *testing.T) {
	e, d := newTestEncoder(t), newDecoder(t)
	small, large := solid(64, 48, [3]byte{0, 200, 0}), solid(96, 64, [3]byte{0, 0, 200})
	for i, step := range []struct {
		img      *Image
		keyFrame bool
	}{{small, true}, {small, false}, {large, true}, {large, false}, {small, true}} {
		data, keyFrame := mustEncode(t, e, step.img, false)
		if keyFrame != step.keyFrame {
			t.Errorf("frame %d: key frame = %v, want %v", i, keyFrame, step.keyFrame)
		}
		if got := d.decode(data); got.Width != step.img.Width || got.Height != step.img.Height {
			t.Errorf("frame %d decodes at %dx%d, want %dx%d", i, got.Width, got.Height, step.img.Width, step.img.Height)
		}
	}
}

func TestEncoder_KeyFrameOnDemand(t *testing.T) {
	e := newTestEncoder(t)
	img := solid(64, 48, [3]byte{90, 90, 90})
	for i, ask := range []bool{false, false, false, true, false} {
		_, keyFrame := mustEncode(t, e, img, ask)
		if want := i == 0 || ask; keyFrame != want {
			t.Errorf("frame %d: key frame = %v, want %v", i, keyFrame, want)
		}
	}
}

func TestEncoder_EmptyPicture(t *testing.T) {
	if _, _, err := newTestEncoder(t).encode(&Image{}, true, testKbps, minInterval); err == nil {
		t.Error("a picture without a pixel was encoded")
	}
}

// The encoder counts frames and knows no time, so it is told more than the
// bitrate when they are further apart than it thinks.
func TestEncoder_Bitrate(t *testing.T) {
	e := newTestEncoder(t)
	img := solid(32, 32, [3]byte{1, 2, 3})
	for _, tt := range []struct {
		kbps     int
		interval time.Duration
		want     int
	}{
		{2000, minInterval, 2000},
		{2000, 2 * minInterval, 4000},
		{8000, maxInterval, 48484},
		{0, minInterval, 1},
		{300, minInterval, 300},
	} {
		if _, _, err := e.encode(img, false, tt.kbps, tt.interval); err != nil {
			t.Fatal(err)
		}
		if e.kbps != tt.want {
			t.Errorf("at %d kbit/s with a frame every %v the encoder is told %d, want %d", tt.kbps, tt.interval, e.kbps, tt.want)
		}
	}
}

// BenchmarkEncoder measures one frame of a page that scrolls by a line, with
// the conversion in it.
func BenchmarkEncoder(b *testing.B) {
	const w, h = 1920, 1080
	page := solid(w, h+256, [3]byte{255, 255, 255})
	for y := 4; y < page.Height-16; y += 18 {
		for x := 20; x < w-20; x += 9 {
			if (x*7+y*13)%11 != 0 {
				paint(page, x, y, x+2+(x*y)%4, y+10, [3]byte{30, 30, 30})
			}
		}
	}
	e := &encoder{}
	defer func() { _ = e.close() }()
	n := 0
	for b.Loop() {
		view := &Image{Pix: page.Pix[n%256*page.Stride:], Stride: page.Stride, Width: w, Height: h}
		if _, _, err := e.encode(view, false, 2000, minInterval); err != nil {
			b.Fatal(err)
		}
		n += 18
	}
}
