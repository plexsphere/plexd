//go:build linux

package x11

import (
	"math"
	"testing"

	"github.com/plexsphere/plexd/internal/desktop"
)

func TestPointerPosition(t *testing.T) {
	beside := area{x: 1920, y: 360, width: 1280, height: 720}
	above := area{x: -640, y: -480, width: 640, height: 480}
	uhd := area{width: 3840, height: 2160}
	tests := []struct {
		name         string
		monitor      area
		x, y         float64
		wantX, wantY int16
	}{
		{name: "upper left corner of a second monitor", monitor: beside, wantX: 1920, wantY: 360},
		{name: "its middle", monitor: beside, x: 0.5, y: 0.5, wantX: 2560, wantY: 720},
		{name: "its last pixel", monitor: beside, x: 1, y: 1, wantX: 3199, wantY: 1079},
		{name: "a monitor at a negative place", monitor: above, x: 0.25, y: 0.5, wantX: -480, wantY: -240},
		// The viewer sees this screen at 1920 by 1080. The middle of the pixel
		// 960, 270 of that picture is the pixel 1921, 541 of the screen.
		{name: "a 4K screen in its own pixels", monitor: uhd, x: 960.5 / 1920, y: 270.5 / 1080, wantX: 1921, wantY: 541},
		{name: "the last pixel of a 4K screen", monitor: uhd, x: 1, y: 1, wantX: 3839, wantY: 2159},
		{name: "no number", monitor: beside, x: math.NaN(), y: math.Inf(-1), wantX: 1920, wantY: 360},
		{name: "beyond what X11 can name", monitor: area{x: 32000, width: 3840, height: 2160}, x: 1, wantX: math.MaxInt16},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if x, y := pointerPosition(tt.monitor, tt.x, tt.y); x != tt.wantX || y != tt.wantY {
				t.Errorf("pointerPosition = %d,%d, want %d,%d", x, y, tt.wantX, tt.wantY)
			}
		})
	}
}

func TestKeycodeOf(t *testing.T) {
	for code, want := range map[string]byte{"KeyA": 38, "ShiftLeft": 50, "Enter": 36, "ArrowUp": 111, "MediaSelect": 234} {
		key, known := desktop.EvdevKey(code)
		if !known {
			t.Fatalf("%s is missing in the key table", code)
		}
		if got, ok := keycodeOf(key, 8, 255); !ok || got != want {
			t.Errorf("keycodeOf(%s) = %d, %v, want %d", code, got, ok, want)
		}
	}
	for _, key := range []uint16{0, 248, math.MaxUint16} {
		if got, ok := keycodeOf(key, 9, 255); ok {
			t.Errorf("keycodeOf(%d) = %d, want none", key, got)
		}
	}
}

func TestWheelButton(t *testing.T) {
	tests := []struct {
		steps      int
		wantButton byte
		wantCount  int
	}{
		{steps: 0, wantButton: wheelDown},
		{steps: 3, wantButton: wheelDown, wantCount: 3},
		{steps: -2, wantButton: wheelUp, wantCount: 2},
		{steps: math.MaxInt, wantButton: wheelDown, wantCount: maxWheelSteps},
		{steps: math.MinInt, wantButton: wheelUp, wantCount: maxWheelSteps},
	}
	for _, tt := range tests {
		if button, count := wheelButton(tt.steps, wheelUp, wheelDown); button != tt.wantButton || count != tt.wantCount {
			t.Errorf("wheelButton(%d) = button %d, %d times, want %d, %d times", tt.steps, button, count, tt.wantButton, tt.wantCount)
		}
	}
}
