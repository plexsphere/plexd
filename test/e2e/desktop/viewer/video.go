package main

import (
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"log"
	"sync"
	"time"

	"github.com/pion/rtcp"
	"github.com/pion/rtp"
	"github.com/pion/rtp/codecs"
	"github.com/pion/webrtc/v4"
	"github.com/thesyncim/govpx"
)

// videoReport is the part of the report that says what was decoded.
type videoReport struct {
	// Frames counts the decoded frames, KeyFrames the key frames among them.
	Frames    int `json:"frames"`
	KeyFrames int `json:"key_frames"`
	// Lost counts how often the stream had to start over with a key frame,
	// because a packet never came or a frame did not decode.
	Lost   int `json:"lost"`
	Width  int `json:"width"`
	Height int `json:"height"`
}

// video decodes the one track of a stream and holds its last picture.
type video struct {
	mu   sync.Mutex
	seen videoReport
	last *image.YCbCr
}

func newVideo() *video { return &video{} }

func (v *video) report() videoReport {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.seen
}

// receive reads the track until the connection closes.
func (v *video) receive(pc *webrtc.PeerConnection, track *webrtc.TrackRemote) {
	log.Printf("node: track %s", track.Codec().MimeType)
	decoder, err := govpx.NewVP9Decoder(govpx.VP9DecoderOptions{})
	if err != nil {
		log.Printf("open the decoder: %v", err)
		return
	}
	defer decoder.Close()

	var frames assembler
	startOver := func(why string) {
		log.Printf("start over with a key frame: %s", why)
		frames = assembler{}
		v.mu.Lock()
		v.seen.Lost++
		v.mu.Unlock()
		if err := pc.WriteRTCP([]rtcp.Packet{&rtcp.PictureLossIndication{MediaSSRC: uint32(track.SSRC())}}); err != nil {
			log.Printf("ask for a key frame: %v", err)
		}
	}
	for {
		packet, _, err := track.ReadRTP()
		if err != nil {
			return
		}
		complete, err := frames.add(packet, time.Now())
		if err != nil {
			startOver(err.Error())
			continue
		}
		for _, f := range complete {
			if err := v.decode(decoder, f); err != nil {
				startOver(err.Error())
				break
			}
		}
	}
}

func (v *video) decode(decoder *govpx.VP9Decoder, f frame) error {
	if err := decoder.Decode(f.data); err != nil {
		return fmt.Errorf("decode a frame of %d bytes: %w", len(f.data), err)
	}
	decoded, ok := decoder.NextFrame()
	if !ok {
		return errors.New("a frame yields no picture")
	}
	picture := copyPicture(decoded)
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.seen.Width != decoded.Width || v.seen.Height != decoded.Height {
		log.Printf("node: picture of %dx%d", decoded.Width, decoded.Height)
	}
	v.last = picture
	v.seen.Frames++
	if f.key {
		v.seen.KeyFrames++
	}
	v.seen.Width, v.seen.Height = decoded.Width, decoded.Height
	return nil
}

// copyPicture copies a picture whose planes belong to the decoder.
func copyPicture(from govpx.Image) *image.YCbCr {
	to := image.NewYCbCr(image.Rect(0, 0, from.Width, from.Height), image.YCbCrSubsampleRatio420)
	for y := range from.Height {
		copy(to.Y[y*to.YStride:][:from.Width], from.Y[y*from.YStride:])
	}
	for y := range (from.Height + 1) / 2 {
		copy(to.Cb[y*to.CStride:][:to.CStride], from.U[y*from.UStride:][:(from.Width+1)/2])
		copy(to.Cr[y*to.CStride:][:to.CStride], from.V[y*from.VStride:][:(from.Width+1)/2])
	}
	return to
}

var errNoPicture = errors.New("no picture was decoded yet")

// colourAt returns the mean colour of the 5 by 5 pixels around a point. The
// codec blurs a colour, and one pixel alone can be off.
func (v *video) colourAt(x, y int) (color.RGBA, error) {
	v.mu.Lock()
	picture := v.last
	v.mu.Unlock()
	if picture == nil {
		return color.RGBA{}, errNoPicture
	}
	area := image.Rect(x-2, y-2, x+3, y+3).Intersect(picture.Rect)
	if !image.Pt(x, y).In(picture.Rect) {
		return color.RGBA{}, fmt.Errorf("%d,%d is outside the picture of %dx%d", x, y, picture.Rect.Dx(), picture.Rect.Dy())
	}
	var r, g, b int
	for py := area.Min.Y; py < area.Max.Y; py++ {
		for px := area.Min.X; px < area.Max.X; px++ {
			c := pixel(picture, px, py)
			r, g, b = r+int(c.R), g+int(c.G), b+int(c.B)
		}
	}
	n := area.Dx() * area.Dy()
	return color.RGBA{R: uint8(r / n), G: uint8(g / n), B: uint8(b / n), A: 255}, nil
}

// writePNG writes the last picture.
func (v *video) writePNG(w io.Writer) error {
	v.mu.Lock()
	picture := v.last
	v.mu.Unlock()
	if picture == nil {
		return errNoPicture
	}
	out := image.NewRGBA(picture.Rect)
	for y := range picture.Rect.Dy() {
		for x := range picture.Rect.Dx() {
			out.SetRGBA(x, y, pixel(picture, x, y))
		}
	}
	return png.Encode(w, out)
}

// pixel converts one pixel from BT.601 in studio range, which a WebRTC viewer
// assumes for VP9. Go's own conversion takes the full range.
func pixel(picture *image.YCbCr, x, y int) color.RGBA {
	luma := 1.164 * (float64(picture.Y[picture.YOffset(x, y)]) - 16)
	i := picture.COffset(x, y)
	cb, cr := float64(picture.Cb[i])-128, float64(picture.Cr[i])-128
	return color.RGBA{
		R: clamp(luma + 1.596*cr),
		G: clamp(luma - 0.392*cb - 0.813*cr),
		B: clamp(luma + 2.017*cb),
		A: 255,
	}
}

func clamp(v float64) uint8 { return uint8(max(0, min(255, v+0.5))) }

// The limits on what waits for a missing packet. The node sends a packet again
// when it is asked to, which takes a round trip.
const (
	maxWaiting  = 2000
	maxWaitTime = 2 * time.Second
)

// frame is one encoded frame.
type frame struct {
	data []byte
	key  bool
}

// assembler puts the packets of a track in order and joins them into frames. It
// hands a frame over with its last packet. pion's sample builder waits for the
// packet after it, which on a still screen never comes.
type assembler struct {
	started bool
	// next is the number of the packet to go on with, and waiting holds the ones
	// that came before it did.
	next     uint16
	waiting  map[uint16]*rtp.Packet
	gapSince time.Time
	// current is the frame that is not complete yet.
	current frame
}

// add takes a packet and returns the frames it completes. An error means that a
// packet is lost for good.
func (a *assembler) add(packet *rtp.Packet, now time.Time) ([]frame, error) {
	if !a.started {
		// A stream can be joined at the first packet of a key frame only.
		var vp9 codecs.VP9Packet
		if _, err := vp9.Unmarshal(packet.Payload); err != nil || !vp9.B || vp9.P {
			return nil, nil
		}
		a.started, a.next, a.waiting = true, packet.SequenceNumber, make(map[uint16]*rtp.Packet)
	}
	if int16(packet.SequenceNumber-a.next) < 0 {
		// It was sent twice.
		return nil, nil
	}
	a.waiting[packet.SequenceNumber] = packet

	var complete []frame
	for {
		p, ok := a.waiting[a.next]
		if !ok {
			break
		}
		delete(a.waiting, a.next)
		a.next++
		a.gapSince = time.Time{}
		if len(p.Payload) == 0 {
			continue // padding
		}
		var vp9 codecs.VP9Packet
		data, err := vp9.Unmarshal(p.Payload)
		if err != nil {
			return complete, fmt.Errorf("packet %d: %w", p.SequenceNumber, err)
		}
		if vp9.B {
			a.current = frame{key: !vp9.P}
		}
		a.current.data = append(a.current.data, data...)
		if p.Marker {
			complete = append(complete, a.current)
			a.current = frame{}
		}
	}
	if len(a.waiting) == 0 {
		return complete, nil
	}
	if a.gapSince.IsZero() {
		a.gapSince = now
	}
	if len(a.waiting) > maxWaiting || now.Sub(a.gapSince) > maxWaitTime {
		return complete, fmt.Errorf("packet %d did not come", a.next)
	}
	return complete, nil
}
