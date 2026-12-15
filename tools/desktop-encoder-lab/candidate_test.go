package main

import (
	"fmt"
	"image"
	"image/color"
	"strconv"
	"strings"
	"testing"
)

func TestCandidates_EncodeOneFrame(t *testing.T) {
	for _, s := range specs() {
		// The null candidate encodes nothing, and the candidates encode_test.go
		// registers exit, block or sleep on purpose.
		if s.Class == ClassBaseline || strings.HasPrefix(s.ID, "test-") {
			continue
		}
		t.Run(s.ID, func(t *testing.T) {
			c := s.New()
			if c.ID() != s.ID {
				t.Errorf("ID() = %q, want %q", c.ID(), s.ID)
			}
			if err := c.Open(frameWidth, frameHeight, frameRate, 2); err != nil {
				if isUnsupported(err) {
					t.Logf("unavailable: %v", err)
					return
				}
				t.Fatalf("Open: %v", err)
			}
			t.Cleanup(func() {
				if err := c.Close(); err != nil {
					t.Errorf("Close: %v", err)
				}
			})
			if h, ok := c.(interface{ HardwareAvailable() bool }); ok {
				t.Logf("hardware available: %v", h.HardwareAvailable())
			} else if s.Class == ClassOS {
				t.Error("the operating system candidate does not report HardwareAvailable")
			}

			first, err := c.Encode(drawCard(0), 0, true)
			if err != nil {
				t.Fatalf("Encode(frame 0, key frame): %v", err)
			}
			if first.Size() == 0 {
				t.Fatal("Encode(frame 0, key frame) produced nothing")
			}
			if first.Backend == "" {
				t.Error("Encode(frame 0, key frame) names no backend")
			}
			if s.Video != nil {
				checkProfile(t, s.Video, first.Frame)
			}
			t.Logf("backend %s, key frame of %d bytes", first.Backend, first.Size())

			if _, err := c.Encode(drawCard(1), 1, false); err != nil {
				t.Fatalf("Encode(frame 1): %v", err)
			}
		})
	}
}

// checkProfile checks that a key frame is of the profile the candidate's
// fmtp line negotiates: profile-id for VP9, the profile_idc byte of
// profile-level-id for H.264. VP8 has a single profile.
func checkProfile(t *testing.T, v *VideoCodec, frame []byte) {
	t.Helper()
	params := map[string]string{}
	for _, p := range strings.Split(v.Fmtp, ";") {
		if k, val, ok := strings.Cut(p, "="); ok {
			params[k] = val
		}
	}
	switch v.MimeType {
	case "video/VP9":
		// The uncompressed header starts with the 2-bit frame marker, then
		// profile_low_bit and profile_high_bit.
		got := strconv.Itoa(int(frame[0]>>5&1 | (frame[0]>>4&1)<<1))
		if want := params["profile-id"]; got != want {
			t.Errorf("key frame is VP9 profile %s, fmtp %q says %s", got, v.Fmtp, want)
		}
	case "video/H264":
		profile, ok := spsProfile(frame)
		if !ok {
			t.Fatal("key frame has no SPS")
		}
		got := fmt.Sprintf("%02x", profile)
		if want := params["profile-level-id"][:2]; got != want {
			t.Errorf("key frame has profile_idc %s, fmtp %q says %s", got, v.Fmtp, want)
		}
	}
}

// spsProfile returns the profile_idc of the first sequence parameter set
// in an Annex B byte stream.
func spsProfile(annexB []byte) (byte, bool) {
	for i := 0; i+4 < len(annexB); i++ {
		if annexB[i] == 0 && annexB[i+1] == 0 && annexB[i+2] == 1 && annexB[i+3]&0x1f == 7 {
			return annexB[i+4], true
		}
	}
	return 0, false
}

func TestConvert_BT601LimitedRange(t *testing.T) {
	cases := []struct {
		name      string
		rgb       color.RGBA
		y, cb, cr byte
	}{
		{"white", rgb(0xffffff), 235, 128, 128},
		{"black", rgb(0x000000), 16, 128, 128},
		{"red", rgb(0xff0000), 81, 90, 240},
		{"green", rgb(0x00ff00), 145, 54, 34},
		{"blue", rgb(0x0000ff), 41, 240, 110},
	}
	// An odd size takes the edge paths of the 4:2:0 conversions.
	const w, h = 5, 3
	for _, c := range cases {
		src := newFilled(w, h, c.rgb)

		i420 := image.NewYCbCr(src.Rect, image.YCbCrSubsampleRatio420)
		rgbaToI420(i420, src)
		checkPlane(t, c.name+" I420 Y", i420.Y, c.y)
		checkPlane(t, c.name+" I420 Cb", i420.Cb, c.cb)
		checkPlane(t, c.name+" I420 Cr", i420.Cr, c.cr)

		i444 := image.NewYCbCr(src.Rect, image.YCbCrSubsampleRatio444)
		rgbaToI444(i444, src)
		checkPlane(t, c.name+" I444 Y", i444.Y, c.y)
		checkPlane(t, c.name+" I444 Cb", i444.Cb, c.cb)
		checkPlane(t, c.name+" I444 Cr", i444.Cr, c.cr)

		cw, ch := (w+1)/2, (h+1)/2
		y, uv := make([]byte, w*h), make([]byte, 2*cw*ch)
		rgbaToNV12(y, w, uv, 2*cw, src)
		checkPlane(t, c.name+" NV12 Y", y, c.y)
		for i := 0; i < len(uv); i += 2 {
			if uv[i] != c.cb || uv[i+1] != c.cr {
				t.Errorf("%s NV12 chroma sample %d is %d/%d, want %d/%d", c.name, i/2, uv[i], uv[i+1], c.cb, c.cr)
				break
			}
		}
	}
}

func checkPlane(t *testing.T, name string, plane []byte, want byte) {
	t.Helper()
	for i, v := range plane {
		if v != want {
			t.Errorf("%s sample %d is %d, want %d", name, i, v, want)
			return
		}
	}
}
