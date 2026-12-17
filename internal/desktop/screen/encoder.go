package screen

import (
	"errors"
	"fmt"
	"image"
	"time"

	"github.com/thesyncim/govpx"
)

// The settings of the encoder are those the spike measured (#288,
// tools/desktop-encoder-lab).
const (
	// encoderThreads chooses the tile columns, which govpx encodes in parallel.
	encoderThreads = 2
	// encoderSpeed is the preset govpx chooses for real time by itself.
	encoderSpeed = 8
	// encoderFPS is what the encoder takes the frame rate for: it takes no time
	// stamps and counts calls, whatever their distance. See scaleBitrate.
	encoderFPS = 30
	// noPeriodicKeyFrames is a key frame interval no stream reaches, so a key
	// frame comes first and on request only.
	noPeriodicKeyFrames = 1 << 30
)

// maxPixels is the largest picture that is encoded as it is, 2560 by 1600. The
// spike measured 1080p, and the cost grows with the pixels.
const maxPixels = 2560 * 1600

// encoder turns pictures into VP9 frames, profile 0. It is not safe for use by
// several goroutines.
type encoder struct {
	vp9 *govpx.VP9Encoder
	// kbps is what vp9 was told last, which scaleBitrate made of the bitrate.
	kbps int
	// half holds a halved picture, and pic the converted one.
	half Image
	pic  *image.YCbCr
	buf  []byte
}

// encode encodes img as one frame of a stream of kbps that has a frame every
// interval. The first frame of a size is a key frame, and so is one asked for.
// data is valid until the next call.
func (e *encoder) encode(img *Image, keyFrame bool, kbps int, interval time.Duration) (data []byte, isKeyFrame bool, err error) {
	if img.Width <= 0 || img.Height <= 0 {
		return nil, false, fmt.Errorf("desktop: screen: a picture of %dx%d pixels", img.Width, img.Height)
	}
	img = e.fit(img)
	kbps = scaleBitrate(kbps, interval)
	if e.vp9 == nil || e.pic.Rect.Dx() != img.Width || e.pic.Rect.Dy() != img.Height {
		if err := e.open(img.Width, img.Height, kbps); err != nil {
			return nil, false, err
		}
	}
	if kbps != e.kbps {
		if err := e.vp9.SetBitrateKbps(kbps); err != nil {
			return nil, false, fmt.Errorf("desktop: screen: set the bitrate to %d kbit/s: %w", kbps, err)
		}
		e.kbps = kbps
	}
	toI420(e.pic, img)
	var flags govpx.EncodeFlags
	if keyFrame {
		flags = govpx.EncodeForceKeyFrame
	}
	res, err := e.vp9.EncodeIntoWithFlagsResult(e.pic, e.buf, flags)
	if err != nil {
		return nil, false, fmt.Errorf("desktop: screen: encode a picture of %dx%d pixels: %w", img.Width, img.Height, err)
	}
	if len(res.Data) == 0 {
		return nil, false, errors.New("desktop: screen: the encoder returned no frame")
	}
	return res.Data, res.KeyFrame, nil
}

// fit returns img, halved in each direction until it is small enough to encode.
func (e *encoder) fit(img *Image) *Image {
	for img.Width*img.Height > maxPixels && img.Width > 1 && img.Height > 1 {
		// The second time both are the same memory. halve reads each pixel
		// before it writes over it, but it needs the size that was.
		whole := *img
		halve(&e.half, &whole)
		img = &e.half
	}
	return img
}

// open replaces the encoder by one for pictures of width by height pixels.
func (e *encoder) open(width, height, kbps int) error {
	if err := e.close(); err != nil {
		return err
	}
	vp9, err := govpx.NewVP9Encoder(govpx.VP9EncoderOptions{
		Width:               width,
		Height:              height,
		Profile:             0,
		Subsampling:         govpx.Subsampling420,
		FPS:                 encoderFPS,
		Threads:             encoderThreads,
		Deadline:            govpx.DeadlineRealtime,
		CpuUsed:             encoderSpeed,
		ScreenContentMode:   int8(govpx.VP9ScreenContentScreen),
		TargetBitrateKbps:   kbps,
		RateControlModeSet:  true,
		RateControlMode:     govpx.RateControlCBR,
		MaxKeyframeInterval: noPeriodicKeyFrames,
		ColorSpace:          govpx.VP9ColorSpaceBT601,
		ColorRange:          govpx.VP9ColorRangeStudio,
	})
	if err != nil {
		return fmt.Errorf("desktop: screen: open the encoder for %dx%d pixels: %w", width, height, err)
	}
	e.vp9, e.kbps = vp9, kbps
	e.pic = image.NewYCbCr(image.Rect(0, 0, width, height), image.YCbCrSubsampleRatio420)
	// govpx's own estimate for a frame of any content.
	e.buf = make([]byte, max(width*height*3, 64<<10))
	return nil
}

func (e *encoder) close() error {
	if e.vp9 == nil {
		return nil
	}
	vp9 := e.vp9
	e.vp9 = nil
	if err := vp9.Close(); err != nil {
		return fmt.Errorf("desktop: screen: close the encoder: %w", err)
	}
	return nil
}

// scaleBitrate returns what the encoder has to be told to reach kbps when a
// frame comes once per interval. It divides its bitrate among encoderFPS frames
// a second and cannot be told otherwise: at 5 frames a second and 2,000 kbit/s
// it produced 306.
func scaleBitrate(kbps int, interval time.Duration) int {
	return max(1, int(int64(kbps)*int64(interval)/int64(minInterval)))
}
