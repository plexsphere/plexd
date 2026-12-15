package main

import (
	"cmp"
	"image"
	"slices"
	"strings"
)

// Candidate is one way of turning the pictures into what a browser shows:
// a video encoder or a tile encoder.
type Candidate interface {
	ID() string
	Open(width, height, fps, threads int) error // threads is 2 in every measured run
	Encode(frame *image.RGBA, n int, keyFrame bool) (Output, error)
	Close() error
}

// Output is what one Encode call produced: either one encoded video frame,
// or the messages of the picture data channel. Backend names what encoded
// it, for example a hardware engine or a software fallback.
type Output struct {
	Frame    []byte
	Messages [][]byte
	Backend  string
}

// Size returns the number of bytes the output puts on the wire, without
// packetization.
func (o Output) Size() int {
	n := len(o.Frame)
	for _, m := range o.Messages {
		n += len(m)
	}
	return n
}

// Class groups the candidates the way the choice ranks them.
type Class string

const (
	ClassOS        Class = "operating system"
	ClassGo        Class = "Go"
	ClassReference Class = "Go, reference only"
	ClassTiles     Class = "tiles"
	ClassBaseline  Class = "baseline"
)

// VideoCodec is what a browser has to decode for a video candidate: the
// RTP codec's MIME type, clock rate and fmtp line.
type VideoCodec struct {
	MimeType  string
	ClockRate uint32
	Fmtp      string
}

// The codecs of the video candidates. The registry and the rule's table of
// candidates both take them from here, so the fmtp line the decision page
// names is the one browse offered and the browsers negotiated.
var (
	codecH264Baseline = &VideoCodec{MimeType: "video/H264", ClockRate: 90000, Fmtp: "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f"}
	codecH264High     = &VideoCodec{MimeType: "video/H264", ClockRate: 90000, Fmtp: "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=64001f"}
	codecVP8          = &VideoCodec{MimeType: "video/VP8", ClockRate: 90000}
	codecVP9Profile0  = &VideoCodec{MimeType: "video/VP9", ClockRate: 90000, Fmtp: "profile-id=0"}
	codecVP9Profile1  = &VideoCodec{MimeType: "video/VP9", ClockRate: 90000, Fmtp: "profile-id=1"}
)

// The libraries `targets` builds, as they appear in its rows and in Spec.
const (
	libGovpx        = "github.com/thesyncim/govpx"
	libGo264        = "github.com/oops1/go.264"
	libHWMediaCodec = "github.com/shibukawa/hwmediacodec"
	libPurego       = "github.com/ebitengine/purego"
	libNativeWebP   = "github.com/HugoSmits86/nativewebp"
	libPNG          = "image/png"
	libJPEG         = "image/jpeg"
)

// The build variants of a `targets` row and of an `encode` row's build.
const (
	variantPlain     = "plain"
	variantNoHWAccel = "go264_nohwaccel" // go.264 built with -tags go264_nohwaccel
	variantSIMD      = "simd"            // built with GOEXPERIMENT=simd
)

// Spec registers one candidate.
type Spec struct {
	ID    string
	Class Class
	// Library is the library whose `targets` rows decide the build gate.
	Library string
	// Video is set for a candidate that sends a video track.
	Video *VideoCodec
	// Tile is the image format of a tile candidate: jpeg, png or webp.
	Tile string
	New  func() Candidate
}

// candidateOrder is the order of boundary 4's table; specs sort by it.
var candidateOrder = []string{
	"os-h264", "go-vp8", "go-vp9", "go-vp9-444", "go-h264",
	"tiles-jpeg", "tiles-png", "tiles-webp", "null",
}

var registry []Spec

// register adds a candidate. Each candidate's file registers it from init.
func register(s Spec) {
	registry = append(registry, s)
}

// specs returns every registered candidate, in candidateOrder, followed by
// any others (tests register their own) in name order.
func specs() []Spec {
	out := slices.Clone(registry)
	slices.SortStableFunc(out, func(a, b Spec) int {
		return cmp.Or(cmp.Compare(rankIn(candidateOrder, a.ID), rankIn(candidateOrder, b.ID)), strings.Compare(a.ID, b.ID))
	})
	return out
}

// rankIn returns the index of v in order, or len(order) for a value order
// does not hold, so that unknown values sort last.
func rankIn(order []string, v string) int {
	if i := slices.Index(order, v); i >= 0 {
		return i
	}
	return len(order)
}

// specByID returns the registered candidate with the given ID.
func specByID(id string) (Spec, bool) {
	for _, s := range registry {
		if s.ID == id {
			return s, true
		}
	}
	return Spec{}, false
}

// nullCandidate encodes nothing. Its CPU time is the cost of drawing the
// scene, which encode subtracts from every other candidate's.
type nullCandidate struct{}

func (nullCandidate) ID() string                                 { return "null" }
func (nullCandidate) Open(width, height, fps, threads int) error { return nil }
func (nullCandidate) Encode(*image.RGBA, int, bool) (Output, error) {
	return Output{Backend: "none"}, nil
}
func (nullCandidate) Close() error { return nil }

func init() {
	register(Spec{ID: "null", Class: ClassBaseline, New: func() Candidate { return nullCandidate{} }})
}
