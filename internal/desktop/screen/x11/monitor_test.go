//go:build linux

package x11

import (
	"testing"

	"github.com/jezek/xgb/randr"
)

func TestPrimaryMonitor(t *testing.T) {
	whole := area{width: 4480, height: 1440}
	left := randr.MonitorInfo{Width: 2560, Height: 1440}
	right := randr.MonitorInfo{X: 2560, Y: 360, Width: 1920, Height: 1080}
	primary := right
	primary.Primary = true
	tests := []struct {
		name     string
		monitors []randr.MonitorInfo
		want     area
	}{
		{name: "none", want: whole},
		{name: "the primary one", monitors: []randr.MonitorInfo{left, primary}, want: area{x: 2560, y: 360, width: 1920, height: 1080}},
		{name: "the first when none is primary", monitors: []randr.MonitorInfo{left, right}, want: area{width: 2560, height: 1440}},
		{name: "one that shows nothing", monitors: []randr.MonitorInfo{{Primary: true}, right}, want: area{x: 2560, y: 360, width: 1920, height: 1080}},
		{name: "over the edge of the screen", monitors: []randr.MonitorInfo{{X: 4000, Y: -100, Width: 1920, Height: 1080, Primary: true}},
			want: area{x: 4000, width: 480, height: 980}},
		{name: "beside the screen", monitors: []randr.MonitorInfo{{X: 5000, Width: 1920, Height: 1080, Primary: true}}, want: whole},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := primaryMonitor(tt.monitors, whole); got != tt.want {
				t.Errorf("primaryMonitor = %+v, want %+v", got, tt.want)
			}
		})
	}
}
