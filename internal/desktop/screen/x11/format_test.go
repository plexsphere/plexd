//go:build linux

package x11

import (
	"bytes"
	"strings"
	"testing"

	"github.com/jezek/xgb/xproto"

	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// testSetup is the setup of a server with one screen of the given depth.
func testSetup(depth, bitsPerPixel byte, red, green, blue uint32) *xproto.SetupInfo {
	const visual = 0x21
	return &xproto.SetupInfo{
		Status:               1,
		ProtocolMajorVersion: 11,
		ResourceIdBase:       0x200000,
		ResourceIdMask:       0x1fffff,
		MaximumRequestLength: 0xffff,
		RootsLen:             1,
		PixmapFormatsLen:     2,
		MinKeycode:           8,
		MaxKeycode:           255,
		PixmapFormats: []xproto.Format{
			{Depth: 1, BitsPerPixel: 1, ScanlinePad: 32},
			{Depth: depth, BitsPerPixel: bitsPerPixel, ScanlinePad: 32},
		},
		Roots: []xproto.ScreenInfo{{
			Root: 0x100, WidthInPixels: 1280, HeightInPixels: 720,
			RootVisual: visual, RootDepth: depth, AllowedDepthsLen: 1,
			AllowedDepths: []xproto.DepthInfo{{Depth: depth, VisualsLen: 1, Visuals: []xproto.VisualInfo{{
				VisualId: visual, Class: 4, BitsPerRgbValue: 8,
				RedMask: red, GreenMask: green, BlueMask: blue,
			}}}},
		}},
	}
}

func TestFormatOf(t *testing.T) {
	tests := []struct {
		name             string
		depth, bits      byte
		red, green, blue uint32
		byteOrder        byte
		want             pixelFormat
		wantErr          string
	}{
		{name: "24 bits", depth: 24, bits: 32, red: 0xff0000, green: 0xff00, blue: 0xff, want: imageFormat},
		{name: "32 bits", depth: 32, bits: 32, red: 0xff0000, green: 0xff00, blue: 0xff, want: imageFormat},
		{name: "red first", depth: 24, bits: 32, red: 0xff, green: 0xff00, blue: 0xff0000, want: pixelFormat{blue: 2, green: 1, red: 0}},
		{name: "highest byte first", depth: 24, bits: 32, red: 0xff0000, green: 0xff00, blue: 0xff,
			byteOrder: xproto.ImageOrderMSBFirst, want: pixelFormat{blue: 3, green: 2, red: 1}},
		{name: "16 bits", depth: 16, bits: 16, red: 0xf800, green: 0x7e0, blue: 0x1f, wantErr: "depth of 16 bits,"},
		{name: "30 bits", depth: 30, bits: 32, red: 0x3ff00000, green: 0xffc00, blue: 0x3ff, wantErr: "depth of 30 bits,"},
		{name: "24 bits packed", depth: 24, bits: 24, red: 0xff0000, green: 0xff00, blue: 0xff, wantErr: "depth of 24 bits that it does not store in 32"},
		{name: "uneven masks", depth: 32, bits: 32, red: 0x3ff00000, green: 0xffc00, blue: 0x3ff, wantErr: "depth of 32 bits with the masks 0x3ff00000"},
		{name: "two masks the same", depth: 24, bits: 32, red: 0xff, green: 0xff00, blue: 0xff, wantErr: "depth of 24 bits with the masks"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setup := testSetup(tt.depth, tt.bits, tt.red, tt.green, tt.blue)
			setup.ImageByteOrder = tt.byteOrder
			got, err := formatOf(setup, &setup.Roots[0])
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("formatOf error = %v, want one with %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("formatOf = %+v, %v, want %+v", got, err, tt.want)
			}
		})
	}
}

func TestPixelFormat_Conversion(t *testing.T) {
	// Two rows of two pixels: blue, green, red, unused.
	bgrx := []byte{1, 2, 3, 0, 4, 5, 6, 0, 7, 8, 9, 0, 10, 11, 12, 0}
	tests := []struct {
		name   string
		format pixelFormat
		server []byte
	}{
		{name: "the same order", format: imageFormat, server: bgrx},
		{name: "red first", format: pixelFormat{blue: 2, green: 1, red: 0},
			server: []byte{3, 2, 1, 0, 6, 5, 4, 0, 9, 8, 7, 0, 12, 11, 10, 0}},
		{name: "highest byte first", format: pixelFormat{blue: 3, green: 2, red: 1},
			server: []byte{0, 3, 2, 1, 0, 6, 5, 4, 0, 9, 8, 7, 0, 12, 11, 10}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			img := &screen.Image{}
			// A segment may be longer than the picture.
			tt.format.toImage(img, append(bytes.Clone(tt.server), 0xee, 0xee, 0xee, 0xee), 2, 2)
			if img.Width != 2 || img.Height != 2 || img.Stride != 8 {
				t.Fatalf("image is %dx%d with a stride of %d, want 2x2 and 8", img.Width, img.Height, img.Stride)
			}
			for i := range bgrx {
				if i%bytesPerPixel != 3 && img.Pix[i] != bgrx[i] {
					t.Fatalf("toImage = %v, want %v", img.Pix, bgrx)
				}
			}
			if got := tt.format.fromImage(&screen.Image{Pix: bgrx, Stride: 8, Width: 2, Height: 2}); !bytes.Equal(got, tt.server) {
				t.Errorf("fromImage = %v, want %v", got, tt.server)
			}
		})
	}
}
