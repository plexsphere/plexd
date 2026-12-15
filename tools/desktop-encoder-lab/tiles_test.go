package main

import (
	"bytes"
	"fmt"
	"image"
	"image/draw"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// wantTiles are the tile candidates of boundary 4, in registration order.
var wantTiles = []struct{ id, library, tile, backend string }{
	{"tiles-jpeg", libJPEG, "jpeg", "image/jpeg"},
	{"tiles-png", libPNG, "png", "image/png"},
	{"tiles-webp", libNativeWebP, "webp", "nativewebp"},
}

// tileSpecs returns the registered tile candidates and fails the test
// unless they are wantTiles.
func tileSpecs(t *testing.T) []Spec {
	t.Helper()
	var got []Spec
	for _, s := range specs() {
		if s.Class == ClassTiles {
			got = append(got, s)
		}
	}
	if len(got) != len(wantTiles) {
		t.Fatalf("%d tile candidates are registered, want %d", len(got), len(wantTiles))
	}
	for i, w := range wantTiles {
		s := got[i]
		if s.ID != w.id || s.Library != w.library || s.Tile != w.tile || s.Video != nil {
			t.Fatalf("tile candidate %d is %s, library %s, tile %q, video %v; want %s, library %s, tile %q, no video",
				i, s.ID, s.Library, s.Tile, s.Video, w.id, w.library, w.tile)
		}
	}
	return got
}

// tileSpec returns the registered tile candidate with the given ID.
func tileSpec(t *testing.T, id string) Spec {
	t.Helper()
	for _, s := range tileSpecs(t) {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("no tile candidate %s", id)
	return Spec{}
}

// openTile opens a candidate for the reference picture and closes it when
// the test ends.
func openTile(t *testing.T, s Spec) Candidate {
	t.Helper()
	c := s.New()
	if err := c.Open(frameWidth, frameHeight, frameRate, 2); err != nil {
		t.Fatalf("open %s: %v", s.ID, err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("close %s: %v", s.ID, err)
		}
	})
	return c
}

// encodeTiles encodes frame n and checks the framing every output of a
// tile candidate has: every message within the bound and of frame n, and
// the end-of-frame flag on the last message and on no other.
func encodeTiles(t *testing.T, c Candidate, frame *image.RGBA, n int, keyFrame bool) Output {
	t.Helper()
	out, err := c.Encode(frame, n, keyFrame)
	if err != nil {
		t.Fatalf("frame %d: %v", n, err)
	}
	for i, m := range out.Messages {
		if len(m) > tileMessageMax {
			t.Errorf("frame %d message %d has %d bytes, over %d", n, i, len(m), tileMessageMax)
		}
		h, _, err := parseTileMessage(m)
		if err != nil {
			t.Fatalf("frame %d message %d: %v", n, i, err)
		}
		if h.Frame != uint32(n) {
			t.Errorf("frame %d message %d carries frame %d", n, i, h.Frame)
		}
		if last := i == len(out.Messages)-1; h.endOfFrame() != last {
			t.Errorf("frame %d message %d of %d: end of frame is %t", n, i+1, len(out.Messages), h.endOfFrame())
		}
	}
	return out
}

// tileRects returns the rectangles an output sends, in order.
func tileRects(t *testing.T, out Output) []image.Rectangle {
	t.Helper()
	var rects []image.Rectangle
	for _, m := range out.Messages {
		h, _, err := parseTileMessage(m)
		if err != nil {
			t.Fatal(err)
		}
		if h.Chunk == 0 {
			rects = append(rects, h.rect())
		}
	}
	return rects
}

// tileReceiver rebuilds the picture a browser page shows from the messages
// of a tile candidate, the way the page paints them: it joins the chunks of
// each rectangle and decodes them, and paints all rectangles of a frame
// together when the frame's end-of-frame message arrives.
type tileReceiver struct {
	picture *image.RGBA
	head    tileHeader // chunk 0 of the rectangle being received
	next    uint16     // the chunk expected next; 0 between rectangles
	payload []byte     // the rectangle's chunks so far
	pending []tileImage
}

// tileImage is one decoded rectangle waiting for the end of its frame.
type tileImage struct {
	rect image.Rectangle
	img  image.Image
}

func newTileReceiver(width, height int) *tileReceiver {
	return &tileReceiver{picture: image.NewRGBA(image.Rect(0, 0, width, height))}
}

// receive takes the next message in the order it was sent and reports
// whether it ended a frame; picture then shows that frame.
func (r *tileReceiver) receive(msg []byte) (bool, error) {
	h, payload, err := parseTileMessage(msg)
	if err != nil {
		return false, err
	}
	if h.Chunk != r.next {
		return false, fmt.Errorf("frame %d: chunk %d of %v, want chunk %d", h.Frame, h.Chunk, h.rect(), r.next)
	}
	if h.Chunk == 0 {
		if !h.rect().In(r.picture.Rect) {
			return false, fmt.Errorf("frame %d: %v is outside the picture", h.Frame, h.rect())
		}
		r.head, r.payload = h, r.payload[:0]
	} else if h.Format != r.head.Format || h.Frame != r.head.Frame || h.rect() != r.head.rect() || h.Chunks != r.head.Chunks {
		return false, fmt.Errorf("frame %d: chunk %d of %v does not continue frame %d's %v", h.Frame, h.Chunk, h.rect(), r.head.Frame, r.head.rect())
	}
	r.payload = append(r.payload, payload...)
	if r.next = h.Chunk + 1; r.next < h.Chunks {
		return false, nil
	}
	r.next = 0
	img, err := decodeTile(h, r.payload)
	if err != nil {
		return false, err
	}
	r.pending = append(r.pending, tileImage{h.rect(), img})
	if !h.endOfFrame() {
		return false, nil
	}
	for _, p := range r.pending {
		draw.Draw(r.picture, p.rect, p.img, p.img.Bounds().Min, draw.Src)
	}
	r.pending = r.pending[:0]
	return true, nil
}

// decodeTile decodes the joined chunks of one rectangle and checks that the
// image is of the header's format and the rectangle's size.
func decodeTile(h tileHeader, data []byte) (image.Image, error) {
	img, name, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("frame %d: decode %v: %w", h.Frame, h.rect(), err)
	}
	if f, _ := tileFormatOf(h.Format); name != f.name {
		return nil, fmt.Errorf("frame %d: %v is a %s image, the header says %s", h.Frame, h.rect(), name, f.name)
	}
	if got := img.Bounds().Size(); got != h.rect().Size() {
		return nil, fmt.Errorf("frame %d: %v decodes to %dx%d", h.Frame, h.rect(), got.X, got.Y)
	}
	return img, nil
}

// receiveAll passes one output's messages to rx and checks that the last
// message, and no other, ends the frame.
func receiveAll(t *testing.T, rx *tileReceiver, out Output) {
	t.Helper()
	for i, m := range out.Messages {
		ended, err := rx.receive(m)
		if err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
		if last := i == len(out.Messages)-1; ended != last {
			t.Fatalf("message %d of %d: ended the frame is %t", i+1, len(out.Messages), ended)
		}
	}
}

// psnr returns the peak signal-to-noise ratio of got against want over the
// red, green and blue channels of the whole picture, in dB.
func psnr(got, want *image.RGBA) float64 {
	var sum int64
	b := want.Rect
	for y := b.Min.Y; y < b.Max.Y; y++ {
		g, w := got.Pix[got.PixOffset(b.Min.X, y):], want.Pix[want.PixOffset(b.Min.X, y):]
		for x := 0; x < 4*b.Dx(); x += 4 {
			for c := range 3 {
				d := int64(g[x+c]) - int64(w[x+c])
				sum += d * d
			}
		}
	}
	if sum == 0 {
		return math.Inf(1)
	}
	mse := float64(sum) / float64(3*b.Dx()*b.Dy())
	return 10 * math.Log10(255*255/mse)
}

// fullRows are the rectangles of a frame that sends every cell: one per
// grid row, the last row 56 pixels high.
func fullRows() []image.Rectangle {
	var rows []image.Rectangle
	for y := 0; y < frameHeight; y += tileCell {
		rows = append(rows, image.Rect(0, y, frameWidth, min(y+tileCell, frameHeight)))
	}
	return rows
}

func TestTiles_UnchangedFrameSendsNothing(t *testing.T) {
	for _, s := range tileSpecs(t) {
		t.Run(s.ID, func(t *testing.T) {
			t.Parallel()
			c := openTile(t, s)
			if got := tileRects(t, encodeTiles(t, c, drawCard(0), 0, false)); !slices.Equal(got, fullRows()) {
				t.Fatalf("the first frame sent %v, want every cell: %v", got, fullRows())
			}
			// A new picture with the same pixels, so that the candidate has
			// to compare pixels.
			if out := encodeTiles(t, c, drawCard(0), 1, false); out.Messages != nil {
				t.Errorf("an unchanged frame sent %d messages, want none", len(out.Messages))
			}
		})
	}
}

// TestTiles_KeyFrameSendsEveryCell uses one format only: which cells a
// frame sends does not depend on the format.
func TestTiles_KeyFrameSendsEveryCell(t *testing.T) {
	c := openTile(t, tileSpec(t, "tiles-png"))
	encodeTiles(t, c, drawCard(0), 0, false)
	if got := tileRects(t, encodeTiles(t, c, drawCard(0), 1, true)); !slices.Equal(got, fullRows()) {
		t.Errorf("an unchanged key frame sent %v, want every cell: %v", got, fullRows())
	}
}

func TestTiles_RoundTrip(t *testing.T) {
	// Card 0 as a key frame, then its next frame with the first character
	// of three blocks overdrawn: a change in a few cells of several grid
	// rows, which the receiver paints over the picture it has.
	changed := drawCard(1)
	blocks := cardBlocks(0)
	for _, b := range []cardBlock{blocks[0], blocks[7], blocks[14]} {
		r := b.cellRect(0)
		other := charset[(strings.IndexByte(charset, b.Text[0])+1)%len(charset)]
		glyphs(b.Size).draw(changed, r.Min.X, r.Min.Y, other, b.Pair.FG, b.Pair.BG)
	}
	frames := []struct {
		n   int
		src *image.RGBA
		key bool
	}{{0, drawCard(0), true}, {1, changed, false}}

	for i, s := range tileSpecs(t) {
		t.Run(s.ID, func(t *testing.T) {
			t.Parallel()
			c := openTile(t, s)
			rx := newTileReceiver(frameWidth, frameHeight)
			for _, f := range frames {
				out := encodeTiles(t, c, f.src, f.n, f.key)
				if out.Backend != wantTiles[i].backend {
					t.Errorf("frame %d: backend %q, want %q", f.n, out.Backend, wantTiles[i].backend)
				}
				receiveAll(t, rx, out)
				db := psnr(rx.picture, f.src)
				if s.Tile == "jpeg" {
					if db <= 30 {
						t.Errorf("frame %d: rebuilt picture has a PSNR of %.1f dB, want above 30", f.n, db)
					}
					continue
				}
				if !bytes.Equal(rx.picture.Pix, f.src.Pix) {
					t.Errorf("frame %d: rebuilt picture differs from the source (PSNR %.1f dB)", f.n, db)
				}
			}
		})
	}
}

func TestTiles_ChunksAtTheMessageBound(t *testing.T) {
	c := openTile(t, tileSpec(t, "tiles-png"))
	rx := newTileReceiver(frameWidth, frameHeight)
	first := drawCard(0)
	receiveAll(t, rx, encodeTiles(t, c, first, 0, true))

	// Noise does not compress, so the cell's PNG is larger than its 48 KiB
	// of pixels and takes several messages.
	noisy := cloneRGBA(first)
	cell := image.Rect(4*tileCell, 3*tileCell, 5*tileCell, 4*tileCell)
	rnd := rand.New(rand.NewPCG(sceneSeed, 1))
	for y := cell.Min.Y; y < cell.Max.Y; y++ {
		for x := cell.Min.X; x < cell.Max.X; x++ {
			i, v := noisy.PixOffset(x, y), rnd.Uint32()
			noisy.Pix[i], noisy.Pix[i+1], noisy.Pix[i+2] = byte(v), byte(v>>8), byte(v>>16)
		}
	}
	out := encodeTiles(t, c, noisy, 1, false)
	if len(out.Messages) < 2 {
		t.Fatalf("the noise cell went into %d message, want more than one", len(out.Messages))
	}
	for i, m := range out.Messages {
		h, _, err := parseTileMessage(m)
		if err != nil {
			t.Fatal(err)
		}
		if h.rect() != cell || int(h.Chunk) != i || int(h.Chunks) != len(out.Messages) {
			t.Errorf("message %d is chunk %d of %d of %v, want chunk %d of %d of %v", i, h.Chunk, h.Chunks, h.rect(), i, len(out.Messages), cell)
		}
	}
	receiveAll(t, rx, out)
	if !bytes.Equal(rx.picture.Pix, noisy.Pix) {
		t.Errorf("the picture rebuilt from %d messages differs from the source", len(out.Messages))
	}
}

// TestTiles_MergesChangedCellsInARow uses one format only, as
// TestTiles_KeyFrameSendsEveryCell does.
func TestTiles_MergesChangedCellsInARow(t *testing.T) {
	c := openTile(t, tileSpec(t, "tiles-png"))
	first := drawCard(0)
	encodeTiles(t, c, first, 0, true)

	next := cloneRGBA(first)
	// One changed pixel in each of these cells, by column and row of the grid.
	for _, cell := range []image.Point{{0, 1}, {1, 1}, {3, 1}, {1, 2}, {14, 8}} {
		next.Pix[next.PixOffset(cell.X*tileCell+5, cell.Y*tileCell+5)] ^= 0xff
	}
	want := []image.Rectangle{
		image.Rect(0, 128, 256, 256),       // the neighbours 0 and 1 of row 1 merge
		image.Rect(384, 128, 512, 256),     // cell 3 is no neighbour of cell 1
		image.Rect(128, 256, 256, 384),     // rows do not merge
		image.Rect(1792, 1024, 1920, 1080), // the last row is smaller
	}
	if got := tileRects(t, encodeTiles(t, c, next, 1, false)); !slices.Equal(got, want) {
		t.Errorf("sent %v, want %v", got, want)
	}
}

func TestParseTileMessage(t *testing.T) {
	h := tileHeader{Format: tileFormatWebP, Flags: tileFlagEndOfFrame, Frame: 0x01020304, X: 1792, Y: 1024, Width: 128, Height: 56, Chunk: 2, Chunks: 3}
	msg := append(appendTileHeader(nil, h), make([]byte, tilePayloadMax)...)
	wire := []byte{'P', '1', 3, 1, 1, 2, 3, 4, 0x07, 0x00, 0x04, 0x00, 0x00, 0x80, 0x00, 0x38, 0, 2, 0, 3}
	if !bytes.Equal(msg[:tileHeaderSize], wire) {
		t.Fatalf("header is % x, want % x", msg[:tileHeaderSize], wire)
	}
	got, payload, err := parseTileMessage(msg)
	if err != nil || got != h || len(payload) != tilePayloadMax {
		t.Fatalf("parse = %+v, %d bytes, %v; want %+v, %d bytes", got, len(payload), err, h, tilePayloadMax)
	}

	with := func(change func(b []byte)) []byte {
		b := slices.Clone(msg[:tileHeaderSize+1])
		change(b)
		return b
	}
	for _, c := range []struct {
		name string
		msg  []byte
		err  string
	}{
		{"short", msg[:tileHeaderSize-1], "tiles: message of 19 bytes is shorter than its 20-byte header"},
		{"over the bound", append(slices.Clone(msg), 0), "tiles: message of 16385 bytes is over the bound of 16384"},
		{"magic", with(func(b []byte) { b[1] = '2' }), `tiles: message starts with "P2", want "P1"`},
		{"format", with(func(b []byte) { b[2] = 4 }), "tiles: unknown format 4"},
		{"flags", with(func(b []byte) { b[3] = 3 }), "tiles: unknown flags 0x3"},
		{"empty rectangle", with(func(b []byte) { b[13] = 0 }), "tiles: empty rectangle 0x56"},
		{"chunk index", with(func(b []byte) { b[17] = 3 }), "tiles: chunk 3 of 3"},
		{"end of frame early", with(func(b []byte) { b[17] = 1 }), "tiles: end of frame on chunk 1 of 3"},
	} {
		if _, _, err := parseTileMessage(c.msg); err == nil || err.Error() != c.err {
			t.Errorf("%s: error %v, want %s", c.name, err, c.err)
		}
	}
}
