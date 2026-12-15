package main

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"strings"
	"testing"
)

func TestLegibility_SourceCardReadsClean(t *testing.T) {
	for card := range cardCount {
		got, err := countMisread(legibilityPNG(t, drawCard(card*cardFrames)), card, 1000)
		if err != nil {
			t.Fatalf("card %d: %v", card, err)
		}
		checkMisread(t, card, 1000, got, make([]int, 15))
	}
}

// TestLegibility_ReadsAPNGWithAlpha reads a capture whose PNG has an alpha
// channel, which decodes as NRGBA rather than RGBA.
func TestLegibility_ReadsAPNGWithAlpha(t *testing.T) {
	// Every pixel of the card is opaque, so its RGBA bytes are its NRGBA
	// bytes too.
	src := drawCard(0)
	img := &image.NRGBA{Pix: src.Pix, Stride: src.Stride, Rect: src.Rect}
	img.Pix[3] = 0xfe // one strip pixel not quite opaque makes the encoder keep alpha
	capture := legibilityPNG(t, img)
	if decoded, err := png.Decode(bytes.NewReader(capture)); err != nil {
		t.Fatal(err)
	} else if _, ok := decoded.(*image.NRGBA); !ok {
		t.Fatalf("the capture decodes as %T, want *image.NRGBA", decoded)
	}
	got, err := countMisread(capture, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	checkMisread(t, 0, 200, got, make([]int, 15))
}

func TestLegibility_CountsPlantedSwaps(t *testing.T) {
	img := drawCard(0)
	blocks := cardBlocks(0)
	// Five cells in five blocks of all three sizes: blocks 0 to 4 are 9
	// pixels, 5 to 9 are 11 and 10 to 14 are 13, in colorPairs order.
	plants := []struct{ block, cell int }{
		{0, 0},
		{3, 117},
		{6, 42},
		{12, 199},
		{14, 88},
	}
	want := make([]int, len(blocks))
	var nine bool
	for _, p := range plants {
		b := blocks[p.block]
		drawn := strings.IndexByte(charset, b.Text[p.cell])
		other := charset[(drawn+1)%len(charset)]
		r := b.cellRect(p.cell)
		glyphs(b.Size).draw(img, r.Min.X, r.Min.Y, other, b.Pair.FG, b.Pair.BG)
		want[p.block]++
		nine = nine || b.Size == 9
	}
	if !nine {
		t.Fatal("no 9-pixel cell is planted")
	}

	got, err := countMisread(legibilityPNG(t, img), 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	checkMisread(t, 0, 1000, got, want)
	total := 0
	for _, m := range got {
		total += m.Count
	}
	if total != len(plants) {
		t.Errorf("%d misread in total, want %d", total, len(plants))
	}
}

func TestLegibility_RejectsBadCaptures(t *testing.T) {
	cases := []struct {
		name    string
		capture []byte
		want    string // the whole error text, or its prefix if it ends in ": "
	}{
		{"empty", nil, "legibility: empty capture"},
		{"not a PNG", []byte("GIF89a not a PNG"), "legibility: decode capture: "},
		{"another size", legibilityPNG(t, image.NewRGBA(image.Rect(0, 0, 1280, 720))), "legibility: picture is 1280x720, want 1920x1080"},
	}
	for _, c := range cases {
		got, err := countMisread(c.capture, 0, 1000)
		if got != nil {
			t.Errorf("%s: got %d rows with the error, want none", c.name, len(got))
		}
		switch {
		case err == nil:
			t.Errorf("%s: no error, want %q", c.name, c.want)
		case strings.HasSuffix(c.want, ": "):
			if !strings.HasPrefix(err.Error(), c.want) || len(err.Error()) == len(c.want) {
				t.Errorf("%s: error %q, want %q and its cause", c.name, err, c.want)
			}
		case err.Error() != c.want:
			t.Errorf("%s: error %q, want %q", c.name, err, c.want)
		}
	}
}

func TestLegibility_CropsTheElevenPixelBlocks(t *testing.T) {
	src := drawCard(cardFrames)
	data, err := cropLegibilityBlocks(src, 1)
	if err != nil {
		t.Fatal(err)
	}
	crop, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("the crop does not decode: %v", err)
	}

	var rects []image.Rectangle
	var want image.Point
	for _, b := range cardBlocks(1) {
		if b.Size == 11 {
			r := b.bounds()
			rects = append(rects, r)
			want.X = max(want.X, r.Dx())
			want.Y += r.Dy()
		}
	}
	if len(rects) != len(colorPairs) {
		t.Fatalf("%d blocks of 11 pixels, want %d", len(rects), len(colorPairs))
	}
	if got := crop.Bounds().Size(); got != want {
		t.Fatalf("crop is %v, want %v", got, want)
	}
	y := 0
	for i, r := range rects {
		for py := r.Min.Y; py < r.Max.Y; py++ {
			for px := r.Min.X; px < r.Max.X; px++ {
				if got, want := color.RGBAModel.Convert(crop.At(px-r.Min.X, y+py-r.Min.Y)), src.At(px, py); got != want {
					t.Fatalf("pair %s: crop pixel (%d,%d) is %v, want %v from (%d,%d)", colorPairs[i].Name, px-r.Min.X, y+py-r.Min.Y, got, want, px, py)
				}
			}
		}
		y += r.Dy()
	}

	if _, err := cropLegibilityBlocks(image.NewRGBA(image.Rect(0, 0, 1280, 720)), 0); err == nil || err.Error() != "legibility: picture is 1280x720, want 1920x1080" {
		t.Errorf("crop of a 1280x720 picture: %v, want legibility: picture is 1280x720, want 1920x1080", err)
	}
}

// checkMisread checks that rows are one per block of card captured atMS,
// in cardBlocks order, with want[i] misread in block i.
func checkMisread(t *testing.T, card, atMS int, rows []Misread, want []int) {
	t.Helper()
	blocks := cardBlocks(card)
	if len(rows) != len(blocks) {
		t.Fatalf("card %d: %d rows, want %d", card, len(rows), len(blocks))
	}
	for i, b := range blocks {
		w := Misread{Card: card, AtMS: atMS, Size: b.Size, Pair: b.Pair.Name, Count: want[i], Of: 200}
		if rows[i] != w {
			t.Errorf("card %d block %d: %+v, want %+v", card, i, rows[i], w)
		}
	}
}

// legibilityPNG encodes img as a capture, at the fastest compression
// because the race detector slows the default level to about a second.
func legibilityPNG(t *testing.T, img image.Image) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestSpeed}
	if err := enc.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
