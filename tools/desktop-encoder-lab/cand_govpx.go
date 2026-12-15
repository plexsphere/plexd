package main

import (
	"bytes"
	"fmt"
	"image"

	"github.com/thesyncim/govpx"
)

// The settings every video candidate encodes with.
const (
	videoBitrateKbps = 8000
	// noPeriodicKeyFrames is a key frame interval no run reaches, so that
	// only the first frame and the frames Encode is asked for are key
	// frames.
	noPeriodicKeyFrames = 1 << 30
	// govpxSpeed is the speed preset of go-vp8 and the go-vp9 candidates,
	// the one govpx's VP9 encoder chooses for real time by itself.
	govpxSpeed = 8
)

func init() {
	register(Spec{
		ID:      "go-vp8",
		Class:   ClassGo,
		Library: libGovpx,
		Video:   codecVP8,
		New:     func() Candidate { return &vp8Candidate{} },
	})
	register(Spec{
		ID:      "go-vp9",
		Class:   ClassGo,
		Library: libGovpx,
		Video:   codecVP9Profile0,
		New: func() Candidate {
			return &vp9Candidate{id: "go-vp9", profile: 0, subsampling: govpx.Subsampling420}
		},
	})
	register(Spec{
		ID:      "go-vp9-444",
		Class:   ClassGo,
		Library: libGovpx,
		Video:   codecVP9Profile1,
		New: func() Candidate {
			return &vp9Candidate{id: "go-vp9-444", profile: 1, subsampling: govpx.Subsampling444}
		},
	})
}

// vp8Candidate encodes VP8 with govpx.
type vp8Candidate struct {
	enc *govpx.VP8Encoder
	pic *image.YCbCr
	// buf receives the encoded frame; Encode returns a copy of it.
	buf []byte
}

func (c *vp8Candidate) ID() string { return "go-vp8" }

func (c *vp8Candidate) Open(width, height, fps, threads int) error {
	enc, err := govpx.NewVP8Encoder(govpx.EncoderOptions{
		Width:             width,
		Height:            height,
		FPS:               fps,
		Threads:           threads,
		RateControlMode:   govpx.RateControlCBR,
		TargetBitrateKbps: videoBitrateKbps,
		Deadline:          govpx.DeadlineRealtime,
		// A negative value pins the speed. govpx's automatic choice, 0,
		// times each frame against a fixed share of its budget rather than
		// the real encode time, which holds 1080p at speed 4, the slowest
		// real-time preset; both govpx codecs run at speed 8 instead.
		CpuUsed: -govpxSpeed,
		// 1 turns libvpx's screen content mode on; 2 would also let the
		// rate control discard inter frames that overshoot their budget,
		// even with frame dropping off.
		ScreenContentMode: 1,
		KeyFrameInterval:  noPeriodicKeyFrames,
	})
	if err != nil {
		return fmt.Errorf("go-vp8: open: %w", err)
	}
	c.enc = enc
	c.pic = image.NewYCbCr(image.Rect(0, 0, width, height), image.YCbCrSubsampleRatio420)
	c.buf = make([]byte, encodeBufferSize(width, height))
	return nil
}

func (c *vp8Candidate) Encode(frame *image.RGBA, n int, keyFrame bool) (Output, error) {
	rgbaToI420(c.pic, frame)
	var flags govpx.EncodeFlags
	if keyFrame {
		flags = govpx.EncodeForceKeyFrame
	}
	src := govpx.Image{
		Width:   c.pic.Rect.Dx(),
		Height:  c.pic.Rect.Dy(),
		Y:       c.pic.Y,
		U:       c.pic.Cb,
		V:       c.pic.Cr,
		YStride: c.pic.YStride,
		UStride: c.pic.CStride,
		VStride: c.pic.CStride,
	}
	// The time stamp counts frames at the rate Open was given, so a frame
	// the caller skipped shows as a gap to the rate control.
	res, err := c.enc.EncodeInto(c.buf, src, uint64(n), 1, flags)
	if err != nil {
		return Output{}, fmt.Errorf("go-vp8: frame %d: %w", n, err)
	}
	return Output{Frame: bytes.Clone(res.Data), Backend: "govpx"}, nil
}

func (c *vp8Candidate) Close() error {
	if c.enc == nil {
		return nil
	}
	if err := c.enc.Close(); err != nil {
		return fmt.Errorf("go-vp8: close: %w", err)
	}
	return nil
}

// vp9Candidate encodes VP9 with govpx: profile 0 at 4:2:0, or profile 1
// at 4:4:4.
type vp9Candidate struct {
	id          string
	profile     uint8
	subsampling govpx.ChromaSubsampling

	enc *govpx.VP9Encoder
	pic *image.YCbCr
	buf []byte
}

func (c *vp9Candidate) ID() string { return c.id }

func (c *vp9Candidate) Open(width, height, fps, threads int) error {
	enc, err := govpx.NewVP9Encoder(govpx.VP9EncoderOptions{
		Width:       width,
		Height:      height,
		Profile:     c.profile,
		Subsampling: c.subsampling,
		FPS:         fps,
		// VP9's threads choose the tile columns, which govpx encodes in
		// parallel.
		Threads:             threads,
		Deadline:            govpx.DeadlineRealtime,
		CpuUsed:             govpxSpeed,
		ScreenContentMode:   int8(govpx.VP9ScreenContentScreen),
		TargetBitrateKbps:   videoBitrateKbps,
		RateControlModeSet:  true,
		RateControlMode:     govpx.RateControlCBR,
		MaxKeyframeInterval: noPeriodicKeyFrames,
		// The colour conversion is BT.601 limited range; VP9 can say so.
		ColorSpace: govpx.VP9ColorSpaceBT601,
		ColorRange: govpx.VP9ColorRangeStudio,
	})
	if err != nil {
		return fmt.Errorf("%s: open: %w", c.id, err)
	}
	c.enc = enc
	ratio := image.YCbCrSubsampleRatio420
	if c.subsampling == govpx.Subsampling444 {
		ratio = image.YCbCrSubsampleRatio444
	}
	c.pic = image.NewYCbCr(image.Rect(0, 0, width, height), ratio)
	c.buf = make([]byte, encodeBufferSize(width, height))
	return nil
}

// Encode encodes one frame. govpx's VP9 encoder takes no time stamp: it
// counts calls as frames at the rate Open was given, so unlike VP8 it does
// not see a frame the caller skipped, and its bit rate falls with the
// frame rate.
func (c *vp9Candidate) Encode(frame *image.RGBA, n int, keyFrame bool) (Output, error) {
	if c.subsampling == govpx.Subsampling444 {
		rgbaToI444(c.pic, frame)
	} else {
		rgbaToI420(c.pic, frame)
	}
	var flags govpx.EncodeFlags
	if keyFrame {
		flags = govpx.EncodeForceKeyFrame
	}
	res, err := c.enc.EncodeIntoWithFlagsResult(c.pic, c.buf, flags)
	if err != nil {
		return Output{}, fmt.Errorf("%s: frame %d: %w", c.id, n, err)
	}
	return Output{Frame: bytes.Clone(res.Data), Backend: "govpx"}, nil
}

func (c *vp9Candidate) Close() error {
	if c.enc == nil {
		return nil
	}
	if err := c.enc.Close(); err != nil {
		return fmt.Errorf("%s: close: %w", c.id, err)
	}
	return nil
}

// encodeBufferSize is the size of the buffer a govpx encoder writes one
// frame into: govpx's own estimate for a frame of any content.
func encodeBufferSize(width, height int) int {
	return max(width*height*3, 64*1024)
}

// The colour conversions from RGBA to the encoders' YCbCr: BT.601 with
// limited range (Y 16 to 235, Cb and Cr 16 to 240), in 16-bit fixed point.
// The coefficients are the rows of the full-range BT.601 matrix scaled by
// 219/255 for Y and 224/255 for Cb and Cr, in units of 1/65536; the Cb and
// Cr rows sum to zero, so a grey pixel has no chroma.
const (
	yR, yG, yB    = 16829, 33039, 6416
	cbR, cbG, cbB = -9714, -19070, 28784
	crR, crG, crB = 28784, -24103, -4681
)

// lumaOf returns the Y of one pixel.
func lumaOf(r, g, b int) uint8 {
	return uint8((yR*r + yG*g + yB*b + 16<<16 + 1<<15) >> 16)
}

// chromaOf returns Cb and Cr of the sum of 1<<shift pixels' r, g and b, so
// that a 4:2:0 sample averages its four pixels before the matrix.
func chromaOf(r, g, b, shift int) (cb, cr uint8) {
	s := 16 + shift
	cb = uint8((cbR*r + cbG*g + cbB*b + 128<<s + 1<<(s-1)) >> s)
	cr = uint8((crR*r + crG*g + crB*b + 128<<s + 1<<(s-1)) >> s)
	return cb, cr
}

// rgbaToI420 converts src into dst, a 4:2:0 picture of the same size.
func rgbaToI420(dst *image.YCbCr, src *image.RGBA) {
	rgbaTo420(src, dst.Y, dst.YStride, dst.Cb, dst.Cr, dst.CStride, 1)
}

// rgbaToNV12 converts src into an NV12 picture: the luma plane y with rows
// of yStride bytes, and the plane uv of interleaved Cb and Cr samples with
// rows of uvStride bytes.
func rgbaToNV12(y []byte, yStride int, uv []byte, uvStride int, src *image.RGBA) {
	rgbaTo420(src, y, yStride, uv, uv[1:], uvStride, 2)
}

// rgbaTo420 writes the 4:2:0 conversion of src: luma into y, and the
// chroma sample of column i of a chroma row at offset i*step of that row
// in cb and in cr. I420 has separate planes and step 1; NV12 interleaves
// both in one plane with step 2. A picture with an odd width or height
// repeats its last column or row for the chroma of the edge.
func rgbaTo420(src *image.RGBA, y []byte, yStride int, cb, cr []byte, cStride, step int) {
	w, h := src.Rect.Dx(), src.Rect.Dy()
	for row := 0; row < h; row++ {
		s := src.Pix[src.PixOffset(src.Rect.Min.X, src.Rect.Min.Y+row):]
		d := y[row*yStride : row*yStride+w]
		for x := range d {
			p := s[4*x : 4*x+3 : 4*x+3]
			d[x] = lumaOf(int(p[0]), int(p[1]), int(p[2]))
		}
	}
	for cy := 0; cy < (h+1)/2; cy++ {
		top := src.Pix[src.PixOffset(src.Rect.Min.X, src.Rect.Min.Y+2*cy):]
		bottom := src.Pix[src.PixOffset(src.Rect.Min.X, src.Rect.Min.Y+min(2*cy+1, h-1)):]
		for cx := 0; cx < (w+1)/2; cx++ {
			left, right := 4*2*cx, 4*min(2*cx+1, w-1)
			r := int(top[left]) + int(top[right]) + int(bottom[left]) + int(bottom[right])
			g := int(top[left+1]) + int(top[right+1]) + int(bottom[left+1]) + int(bottom[right+1])
			b := int(top[left+2]) + int(top[right+2]) + int(bottom[left+2]) + int(bottom[right+2])
			i := cy*cStride + cx*step
			cb[i], cr[i] = chromaOf(r, g, b, 2)
		}
	}
}

// rgbaToI444 converts src into dst, a 4:4:4 picture of the same size.
func rgbaToI444(dst *image.YCbCr, src *image.RGBA) {
	w, h := src.Rect.Dx(), src.Rect.Dy()
	for row := 0; row < h; row++ {
		s := src.Pix[src.PixOffset(src.Rect.Min.X, src.Rect.Min.Y+row):]
		y := dst.Y[row*dst.YStride : row*dst.YStride+w]
		cb := dst.Cb[row*dst.CStride : row*dst.CStride+w]
		cr := dst.Cr[row*dst.CStride : row*dst.CStride+w]
		for x := range y {
			p := s[4*x : 4*x+3 : 4*x+3]
			r, g, b := int(p[0]), int(p[1]), int(p[2])
			y[x] = lumaOf(r, g, b)
			cb[x], cr[x] = chromaOf(r, g, b, 0)
		}
	}
}
