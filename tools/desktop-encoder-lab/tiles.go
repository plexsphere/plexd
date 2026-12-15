package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/draw"
	"image/jpeg"
	"image/png"
	"io"
	"math"

	"github.com/HugoSmits86/nativewebp"
)

// The framing of the picture data channel. A message is at most
// tileMessageMax bytes, the bound the other desktop channels have: a
// tileHeaderSize-byte header and up to tilePayloadMax bytes of one
// rectangle's encoded image. The header is big-endian:
//
//	0-1   'P', '1'
//	2     format: tileFormatJPEG, tileFormatPNG or tileFormatWebP
//	3     flags: tileFlagEndOfFrame
//	4-7   frame number
//	8-15  x, y, width, height of the rectangle in the picture
//	16-19 chunk index and chunk count of the rectangle's image
const (
	tileMessageMax     = 16384
	tileHeaderSize     = 20
	tilePayloadMax     = tileMessageMax - tileHeaderSize
	tileFlagEndOfFrame = 1 << 0
)

// tileMagic opens every message.
const tileMagic = "P1"

// The format byte of the header.
const (
	tileFormatJPEG = 1
	tileFormatPNG  = 2
	tileFormatWebP = 3
)

// tileCell is the side of the grid's cells: a cell is sent again when any
// of its pixels changed.
const tileCell = 128

// tileHeader is the header of one picture channel message.
type tileHeader struct {
	Format byte
	Flags  byte
	Frame  uint32
	X      uint16
	Y      uint16
	Width  uint16
	Height uint16
	Chunk  uint16
	Chunks uint16
}

// endOfFrame reports whether the message is the last of its frame, so the
// receiver paints the frame's rectangles.
func (h tileHeader) endOfFrame() bool { return h.Flags&tileFlagEndOfFrame != 0 }

// rect returns the rectangle of the picture the message's image covers.
func (h tileHeader) rect() image.Rectangle {
	return image.Rect(int(h.X), int(h.Y), int(h.X)+int(h.Width), int(h.Y)+int(h.Height))
}

// appendTileHeader appends h in its wire form to b.
func appendTileHeader(b []byte, h tileHeader) []byte {
	b = append(b, tileMagic[0], tileMagic[1], h.Format, h.Flags)
	b = binary.BigEndian.AppendUint32(b, h.Frame)
	for _, v := range [...]uint16{h.X, h.Y, h.Width, h.Height, h.Chunk, h.Chunks} {
		b = binary.BigEndian.AppendUint16(b, v)
	}
	return b
}

// parseTileMessage splits one picture channel message into its header and
// its payload, a chunk of one rectangle's encoded image. The payload
// shares b's memory.
func parseTileMessage(b []byte) (tileHeader, []byte, error) {
	if len(b) < tileHeaderSize {
		return tileHeader{}, nil, fmt.Errorf("tiles: message of %d bytes is shorter than its %d-byte header", len(b), tileHeaderSize)
	}
	if len(b) > tileMessageMax {
		return tileHeader{}, nil, fmt.Errorf("tiles: message of %d bytes is over the bound of %d", len(b), tileMessageMax)
	}
	if string(b[0:2]) != tileMagic {
		return tileHeader{}, nil, fmt.Errorf("tiles: message starts with %q, want %q", b[0:2], tileMagic)
	}
	h := tileHeader{
		Format: b[2],
		Flags:  b[3],
		Frame:  binary.BigEndian.Uint32(b[4:8]),
		X:      binary.BigEndian.Uint16(b[8:10]),
		Y:      binary.BigEndian.Uint16(b[10:12]),
		Width:  binary.BigEndian.Uint16(b[12:14]),
		Height: binary.BigEndian.Uint16(b[14:16]),
		Chunk:  binary.BigEndian.Uint16(b[16:18]),
		Chunks: binary.BigEndian.Uint16(b[18:20]),
	}
	if _, ok := tileFormatOf(h.Format); !ok {
		return tileHeader{}, nil, fmt.Errorf("tiles: unknown format %d", h.Format)
	}
	if h.Flags&^tileFlagEndOfFrame != 0 {
		return tileHeader{}, nil, fmt.Errorf("tiles: unknown flags %#x", h.Flags)
	}
	if h.Width == 0 || h.Height == 0 {
		return tileHeader{}, nil, fmt.Errorf("tiles: empty rectangle %dx%d", h.Width, h.Height)
	}
	if h.Chunk >= h.Chunks {
		return tileHeader{}, nil, fmt.Errorf("tiles: chunk %d of %d", h.Chunk, h.Chunks)
	}
	if h.endOfFrame() && h.Chunk != h.Chunks-1 {
		return tileHeader{}, nil, fmt.Errorf("tiles: end of frame on chunk %d of %d", h.Chunk, h.Chunks)
	}
	return h, b[tileHeaderSize:], nil
}

// tileFormat is one image format of the tile candidates.
type tileFormat struct {
	name    string // Spec.Tile, and the candidate's ID after "tiles-"
	code    byte   // the header's format byte
	library string // the library whose `targets` rows decide the build gate
	backend string // Output.Backend
	encode  func(w io.Writer, img image.Image) error
}

var tileFormats = []tileFormat{
	{
		name: "jpeg", code: tileFormatJPEG, library: libJPEG, backend: "image/jpeg",
		encode: func(w io.Writer, img image.Image) error {
			return jpeg.Encode(w, img, &jpeg.Options{Quality: 85})
		},
	},
	{
		name: "png", code: tileFormatPNG, library: libPNG, backend: "image/png",
		encode: func(w io.Writer, img image.Image) error {
			enc := png.Encoder{CompressionLevel: png.BestSpeed}
			return enc.Encode(w, img)
		},
	},
	{
		// nativewebp encodes lossless only. BestSpeed, as for PNG: on the
		// lab's pictures it is both faster and smaller than the default
		// level that nil options select.
		name: "webp", code: tileFormatWebP, library: libNativeWebP, backend: "nativewebp",
		encode: func(w io.Writer, img image.Image) error {
			return nativewebp.Encode(w, img, &nativewebp.Options{CompressionLevel: nativewebp.BestSpeed})
		},
	},
}

// tileFormatOf returns the format with the given header byte.
func tileFormatOf(code byte) (tileFormat, bool) {
	for _, f := range tileFormats {
		if f.code == code {
			return f, true
		}
	}
	return tileFormat{}, false
}

func init() {
	for _, f := range tileFormats {
		register(Spec{
			ID:      "tiles-" + f.name,
			Class:   ClassTiles,
			Library: f.library,
			Tile:    f.name,
			New:     func() Candidate { return &tileCandidate{format: f} },
		})
	}
}

// tileCandidate sends the cells of the picture that changed since the
// frame before, as images of one format on the picture data channel.
type tileCandidate struct {
	format        tileFormat
	width, height int
	// prev holds the pixels the receiver has; nil until the first frame.
	prev *image.RGBA
	buf  bytes.Buffer
}

func (c *tileCandidate) ID() string { return "tiles-" + c.format.name }

// Open prepares a stream of width x height pictures. The image encoders
// have no frame rate and run on the calling goroutine, so fps and threads
// do not change what they do.
func (c *tileCandidate) Open(width, height, fps, threads int) error {
	if width <= 0 || height <= 0 || width > math.MaxUint16 || height > math.MaxUint16 {
		return fmt.Errorf("%s: picture is %dx%d, want 1 to %d pixels a side", c.ID(), width, height, math.MaxUint16)
	}
	c.width, c.height = width, height
	c.prev = nil
	return nil
}

// Encode returns the messages of frame n: every changed rectangle's image,
// in chunks, the last message flagged as the end of the frame. The first
// frame and a key frame send every cell; a frame without a changed cell
// sends nothing.
func (c *tileCandidate) Encode(frame *image.RGBA, n int, keyFrame bool) (Output, error) {
	if frame.Rect != image.Rect(0, 0, c.width, c.height) {
		return Output{}, fmt.Errorf("%s: frame is %v, want %dx%d", c.ID(), frame.Rect, c.width, c.height)
	}
	if n < 0 || uint64(n) > math.MaxUint32 {
		return Output{}, fmt.Errorf("%s: frame number %d does not fit the header", c.ID(), n)
	}
	rects := c.changedRects(frame, keyFrame || c.prev == nil)
	out := Output{Backend: c.format.backend}
	for _, r := range rects {
		c.buf.Reset()
		if err := c.format.encode(&c.buf, frame.SubImage(r)); err != nil {
			return Output{}, fmt.Errorf("%s: encode %v: %w", c.ID(), r, err)
		}
		msgs, err := c.chunk(uint32(n), r, c.buf.Bytes())
		if err != nil {
			return Output{}, err
		}
		out.Messages = append(out.Messages, msgs...)
	}
	if len(out.Messages) > 0 {
		out.Messages[len(out.Messages)-1][3] |= tileFlagEndOfFrame // byte 3 holds the flags
	}
	// prev changes only once every rectangle is in out, so a failed frame
	// leaves it equal to what the receiver has.
	if c.prev == nil {
		c.prev = image.NewRGBA(frame.Rect)
	}
	for _, r := range rects {
		draw.Draw(c.prev, r, frame, r.Min, draw.Src)
	}
	return out, nil
}

// changedRects returns the rectangles to send: in each row of the grid,
// every run of neighbouring cells that differ from prev, or all cells.
func (c *tileCandidate) changedRects(frame *image.RGBA, all bool) []image.Rectangle {
	var rects []image.Rectangle
	for y0 := 0; y0 < c.height; y0 += tileCell {
		y1 := min(y0+tileCell, c.height)
		run := -1 // x of the run's first cell while a run is open
		for x0 := 0; x0 < c.width; x0 += tileCell {
			cell := image.Rect(x0, y0, min(x0+tileCell, c.width), y1)
			if all || !samePixels(c.prev, frame, cell) {
				if run < 0 {
					run = x0
				}
				continue
			}
			if run >= 0 {
				rects = append(rects, image.Rect(run, y0, x0, y1))
				run = -1
			}
		}
		if run >= 0 {
			rects = append(rects, image.Rect(run, y0, c.width, y1))
		}
	}
	return rects
}

// samePixels reports whether a and b hold the same pixels in r.
func samePixels(a, b *image.RGBA, r image.Rectangle) bool {
	n := 4 * r.Dx()
	for y := r.Min.Y; y < r.Max.Y; y++ {
		i, j := a.PixOffset(r.Min.X, y), b.PixOffset(r.Min.X, y)
		if !bytes.Equal(a.Pix[i:i+n], b.Pix[j:j+n]) {
			return false
		}
	}
	return true
}

// chunk splits the encoded image of r into messages of at most
// tileMessageMax bytes.
func (c *tileCandidate) chunk(frame uint32, r image.Rectangle, data []byte) ([][]byte, error) {
	count := (len(data) + tilePayloadMax - 1) / tilePayloadMax
	if count > math.MaxUint16 {
		return nil, fmt.Errorf("%s: %v encodes to %d bytes, over %d chunks", c.ID(), r, len(data), math.MaxUint16)
	}
	h := tileHeader{
		Format: c.format.code,
		Frame:  frame,
		X:      uint16(r.Min.X),
		Y:      uint16(r.Min.Y),
		Width:  uint16(r.Dx()),
		Height: uint16(r.Dy()),
		Chunks: uint16(count),
	}
	msgs := make([][]byte, 0, count)
	for i := range count {
		h.Chunk = uint16(i)
		part := data[i*tilePayloadMax : min((i+1)*tilePayloadMax, len(data))]
		msg := appendTileHeader(make([]byte, 0, tileHeaderSize+len(part)), h)
		msgs = append(msgs, append(msg, part...))
	}
	return msgs, nil
}

// Close drops the kept frame.
func (c *tileCandidate) Close() error {
	c.prev = nil
	return nil
}
