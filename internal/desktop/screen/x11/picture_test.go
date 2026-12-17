//go:build linux

package x11

import (
	"slices"
	"testing"

	"github.com/jezek/xgb/xproto"
)

func TestStrips(t *testing.T) {
	tests := []struct {
		name          string
		rows          strip
		stride, limit int
		want          []strip
	}{
		{name: "no rows", rows: strip{y: 4}, stride: 100, limit: 1000},
		{name: "one", rows: strip{rows: 10}, stride: 100, limit: 1000, want: []strip{{0, 10}}},
		{name: "a short last one", rows: strip{y: 3, rows: 25}, stride: 100, limit: 1000, want: []strip{{3, 10}, {13, 10}, {23, 5}}},
		{name: "a row over the limit", rows: strip{y: 7, rows: 2}, stride: 2000, limit: 1000, want: []strip{{7, 1}, {8, 1}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := strips(tt.rows, tt.stride, tt.limit); !slices.Equal(got, tt.want) {
				t.Errorf("strips = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDamagedRows(t *testing.T) {
	monitor := area{x: 1920, y: 100, width: 1280, height: 720}
	tests := []struct {
		name     string
		complete bool
		extents  xproto.Rectangle
		want     strip
	}{
		{name: "a picture that was not read yet", extents: xproto.Rectangle{X: 2000, Y: 200, Width: 5, Height: 5}, want: strip{rows: 720}},
		{name: "nothing", complete: true},
		{name: "inside", complete: true, extents: xproto.Rectangle{X: 2000, Y: 200, Width: 5, Height: 20}, want: strip{y: 100, rows: 20}},
		{name: "on another monitor", complete: true, extents: xproto.Rectangle{X: 10, Y: 200, Width: 1900, Height: 20}},
		{name: "over the edges", complete: true, extents: xproto.Rectangle{Width: 3200, Height: 1000}, want: strip{rows: 720}},
		{name: "over the lower edge", complete: true, extents: xproto.Rectangle{X: 1900, Y: 800, Width: 100, Height: 100}, want: strip{y: 700, rows: 20}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := damagedRows(tt.extents, &picture{monitor: monitor, complete: tt.complete}); got != tt.want {
				t.Errorf("damagedRows = %+v, want %+v", got, tt.want)
			}
		})
	}
}
