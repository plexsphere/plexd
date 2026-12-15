package main

// This file and cand_os_darwin.go hold the same candidate. hwmediacodec
// may be imported from these two files only: on Linux it reaches its
// backends through dlopen, which makes the binary dynamic. The files
// differ in the name of the software encoder.

import (
	"context"
	"errors"
	"fmt"
	"image"
	"time"

	"github.com/shibukawa/hwmediacodec"
)

// softwareEncoder names the encoder hwmediacodec falls back to on a
// machine without a hardware engine: the Microsoft H.264 encoder, a
// software transform of Media Foundation.
const softwareEncoder = "mediafoundation software"

func init() {
	register(Spec{
		ID:      "os-h264",
		Class:   ClassOS,
		Library: libHWMediaCodec,
		Video:   codecH264Baseline,
		New:     func() Candidate { return &osH264Candidate{} },
	})
}

// isUnsupported reports whether err says that the operating system offers
// no encoder for the request.
func isUnsupported(err error) bool { return errors.Is(err, hwmediacodec.ErrUnsupported) }

// The encoder hands its packets over asynchronously, from a thread of its
// own, and hwmediacodec has no call that waits for one: Encode asks every
// packetPoll for the packet of its frame, for at most packetWait.
// hwmediacodec signals no dropped frame, so a frame the system encoder
// drops costs Encode the whole wait; packetWait keeps that below eight
// frame periods at 30 per second. A packet that arrives after the wait is
// returned with a later frame's, so its bytes still count.
const (
	packetWait = 250 * time.Millisecond
	packetPoll = time.Millisecond
)

// osH264Candidate encodes H.264 Baseline with the operating system's
// encoder through hwmediacodec: on the hardware engine where the machine
// has one, in software otherwise.
type osH264Candidate struct {
	enc      hwmediacodec.Encoder
	hardware bool
	backend  string
	fps      int
	frame    hwmediacodec.Frame
}

func (c *osH264Candidate) ID() string { return "os-h264" }

// HardwareAvailable reports whether hwmediacodec listed a hardware H.264
// encoder when the candidate was opened.
func (c *osH264Candidate) HardwareAvailable() bool { return c.hardware }

// Open opens the encoder. The operating system's encoder runs on threads
// of its own, so threads does not reach it.
func (c *osH264Candidate) Open(width, height, fps, threads int) error {
	ctx := context.Background()
	hardware, backend, err := h264Engine(ctx)
	if err != nil {
		return fmt.Errorf("os-h264: open: %w", err)
	}
	// Set before the encoder is opened, so that a row of an encoder that
	// cannot be opened still says whether the system lists a hardware one.
	c.hardware, c.backend = hardware, backend
	opts := []hwmediacodec.EncoderOption{
		hwmediacodec.WithSoftwareFallback(),
		hwmediacodec.WithLowLatency(),
		hwmediacodec.WithProfile(hwmediacodec.ProfileBaseline),
		hwmediacodec.WithBitrate(videoBitrateKbps * 1000),
		hwmediacodec.WithFrameRate(float64(fps)),
		hwmediacodec.WithKeyframeInterval(noPeriodicKeyFrames),
	}
	// Every video encoder runs at a constant bit rate. An engine that has no
	// constant bit rate runs at an average one instead, and the backend name
	// says so, rather than the candidate being unavailable.
	enc, err := hwmediacodec.NewEncoder(ctx, hwmediacodec.H264, width, height,
		append(opts, hwmediacodec.WithRateControl(hwmediacodec.CBR))...)
	if isUnsupported(err) {
		enc, err = hwmediacodec.NewEncoder(ctx, hwmediacodec.H264, width, height, opts...)
		c.backend += ", average bit rate"
	}
	if err != nil {
		return fmt.Errorf("os-h264: open: %w", err)
	}
	c.enc, c.fps = enc, fps
	cw, ch := (width+1)/2, (height+1)/2
	c.frame = hwmediacodec.Frame{
		Width:   width,
		Height:  height,
		Format:  hwmediacodec.NV12,
		Planes:  [][]byte{make([]byte, width*height), make([]byte, 2*cw*ch)},
		Strides: []int{width, 2 * cw},
	}
	return nil
}

// h264Engine reports whether hwmediacodec lists a hardware H.264 encoder,
// the test hwmediacodec.HasHardware makes, and names the encoder
// NewEncoder will use: the first hardware encoder listed, since NewEncoder
// tries the backends in the order Probe lists them, or softwareEncoder.
// One Probe answers both, so the two cannot disagree.
func h264Engine(ctx context.Context) (hardware bool, name string, err error) {
	caps, err := hwmediacodec.Probe(ctx)
	if err != nil {
		return false, "", err
	}
	for _, c := range caps {
		if c.Codec != hwmediacodec.H264 || c.Direction != hwmediacodec.Encode || !c.Hardware {
			continue
		}
		name = c.Backend + " hardware"
		if c.Device != "" {
			name += " (" + c.Device + ")"
		}
		return true, name, nil
	}
	return false, softwareEncoder, nil
}

// Encode sends the frame and waits up to packetWait for its packet. The
// output holds every packet that arrived meanwhile, in decode order:
// normally just the frame's access unit, an Annex B byte stream with the
// parameter sets in front of a key frame. When the encoder dropped the
// frame or still holds it at the deadline, the output has no frame, and a
// packet that arrives later is returned in front of a later frame's.
func (c *osH264Candidate) Encode(frame *image.RGBA, n int, keyFrame bool) (Output, error) {
	rgbaToNV12(c.frame.Planes[0], c.frame.Strides[0], c.frame.Planes[1], c.frame.Strides[1], frame)
	c.frame.PTS = int64(n) * int64(hwmediacodec.DefaultTimeScale) / int64(c.fps)
	c.frame.ForceKeyframe = keyFrame
	ctx := context.Background()
	if err := c.enc.Send(ctx, &c.frame); err != nil {
		return Output{}, fmt.Errorf("os-h264: frame %d: %w", n, err)
	}
	out := Output{Backend: c.backend}
	deadline := time.Now().Add(packetWait)
	for {
		p, err := c.enc.Receive(ctx)
		switch {
		case err == nil:
			out.Frame = append(out.Frame, p.Data...)
			if p.PTS >= c.frame.PTS {
				return out, nil
			}
		case !errors.Is(err, hwmediacodec.ErrAgain):
			return Output{}, fmt.Errorf("os-h264: frame %d: %w", n, err)
		case time.Now().After(deadline):
			return out, nil
		default:
			time.Sleep(packetPoll)
		}
	}
}

func (c *osH264Candidate) Close() error {
	if c.enc == nil {
		return nil
	}
	if err := c.enc.Close(); err != nil {
		return fmt.Errorf("os-h264: close: %w", err)
	}
	return nil
}
