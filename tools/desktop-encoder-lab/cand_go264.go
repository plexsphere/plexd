package main

import (
	"fmt"
	"image"

	go264 "github.com/oops1/go.264"
)

func init() {
	register(Spec{
		ID:      "go-h264",
		Class:   ClassReference,
		Library: libGo264,
		Video:   codecH264High,
		New:     func() Candidate { return &go264Candidate{} },
	})
}

// go264Candidate encodes H.264 High with go.264 in software. It is a
// reference row: the decision cannot choose it, because H.264 is not
// royalty-free.
type go264Candidate struct {
	enc *go264.Encoder
	pic *image.YCbCr
	// i420 is the buffer the planes of pic lie in, back to back: the
	// layout go.264's Encode takes.
	i420 []byte
}

func (c *go264Candidate) ID() string { return "go-h264" }

func (c *go264Candidate) Open(width, height, fps, threads int) error {
	enc, err := go264.NewEncoder(go264.EncoderConfig{
		Width:   width,
		Height:  height,
		FPSNum:  fps,
		FPSDen:  1,
		GOPSize: noPeriodicKeyFrames,
		// go.264's CBR flag pads the stream with filler data so that its
		// buffer never overflows, which sends the full rate even for an
		// idle screen; libvpx's CBR, which the VP8 and VP9 rows run,
		// sends no padding. A target rate held by a buffer of one
		// second compares like with like.
		BitrateKbps:    videoBitrateKbps,
		VBVMaxrateKbps: videoBitrateKbps,
		VBVBufferKbits: videoBitrateKbps,
		// The rate control starts at QP until it has measured a picture.
		// 26 is go.264's default on its hardware paths; the processor
		// path takes 0 literally and codes the first pictures almost
		// losslessly, which empties the buffer for those that follow.
		QP: 26,
		// CABAC and the 8x8 transform make the stream High profile.
		CABAC:        true,
		Transform8x8: true,
		// go.264 encodes the slices of a picture in parallel, one
		// goroutine each.
		Slices:        threads,
		ForceSoftware: true,
	})
	if err != nil {
		return fmt.Errorf("go-h264: open: %w", err)
	}
	c.enc = enc
	// go.264 takes even sizes only, so the chroma planes are exactly half
	// as wide and high.
	ySize, cSize := width*height, width/2*(height/2)
	c.i420 = make([]byte, ySize+2*cSize)
	c.pic = &image.YCbCr{
		Y:              c.i420[:ySize],
		Cb:             c.i420[ySize : ySize+cSize],
		Cr:             c.i420[ySize+cSize:],
		YStride:        width,
		CStride:        width / 2,
		SubsampleRatio: image.YCbCrSubsampleRatio420,
		Rect:           image.Rect(0, 0, width, height),
	}
	return nil
}

// Encode returns one access unit as an Annex B byte stream: go.264 writes
// start codes, and the parameter sets in front of every IDR picture.
func (c *go264Candidate) Encode(frame *image.RGBA, n int, keyFrame bool) (Output, error) {
	rgbaToI420(c.pic, frame)
	if keyFrame {
		c.enc.ForceKeyFrame()
	}
	au, err := c.enc.Encode(c.i420)
	if err != nil {
		return Output{}, fmt.Errorf("go-h264: frame %d: %w", n, err)
	}
	return Output{Frame: au, Backend: c.enc.Backend()}, nil
}

func (c *go264Candidate) Close() error {
	if c.enc == nil {
		return nil
	}
	if err := c.enc.Close(); err != nil {
		return fmt.Errorf("go-h264: close: %w", err)
	}
	return nil
}
