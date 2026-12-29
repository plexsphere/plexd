package timeserver

import (
	"bytes"
	"testing"
	"time"
)

func TestHeader(t *testing.T) {
	t.Run("round trip", func(t *testing.T) {
		wire := make([]byte, headerLen)
		for i := range wire {
			wire[i] = byte(i*7 + 0x91)
		}
		h, ok := parseHeader(wire)
		if !ok {
			t.Fatal("parseHeader refused 48 bytes")
		}
		if got := h.marshal(); !bytes.Equal(got[:], wire) {
			t.Errorf("marshal = % x\nwant      % x", got, wire)
		}
	})

	t.Run("fields", func(t *testing.T) {
		wire := []byte{
			0xe4, 2, 6, 0xec, // leap 3, version 4, mode 4, stratum 2, poll 6, precision -20
			0, 1, 0x80, 0, // root delay 1.5 s
			0, 0, 0x40, 0, // root dispersion 0.25 s
			192, 0, 2, 1,
			1, 0, 0, 0, 0, 0, 0, 1,
			2, 0, 0, 0, 0, 0, 0, 2,
			3, 0, 0, 0, 0, 0, 0, 3,
			4, 0, 0, 0, 0, 0, 0, 4,
			0xff, 0xff, // an extension field, which is ignored
		}
		want := header{
			leap: 3, version: 4, mode: 4, stratum: 2, poll: 6, precision: -20,
			rootDelay:      shortTimeOf(1500 * time.Millisecond),
			rootDispersion: shortTimeOf(250 * time.Millisecond),
			refID:          [4]byte{192, 0, 2, 1},
			reference:      1<<56 | 1,
			origin:         2<<56 | 2,
			receive:        3<<56 | 3,
			transmit:       4<<56 | 4,
		}
		if got, ok := parseHeader(wire); !ok || got != want {
			t.Errorf("parseHeader = %+v, %v\nwant          %+v", got, ok, want)
		}
	})

	t.Run("too short", func(t *testing.T) {
		for _, b := range [][]byte{nil, {}, make([]byte, headerLen-1)} {
			if _, ok := parseHeader(b); ok {
				t.Errorf("parseHeader accepted %d bytes", len(b))
			}
		}
	})

	t.Run("timestamps", func(t *testing.T) {
		for _, tt := range []struct {
			at   time.Time
			want timestamp
		}{
			// 2026 counts from 1900 and 2040 from 2036-02-07 06:28:16 UTC.
			{time.Date(2026, 12, 29, 12, 0, 0, 500_000_000, time.UTC), 4007534400<<32 | 1<<31},
			{time.Date(2040, 6, 1, 0, 0, 0, 0, time.UTC), 136143104 << 32},
		} {
			ts := timestampOf(tt.at)
			if ts != tt.want {
				t.Errorf("timestampOf(%v) = %d, want %d", tt.at, ts, tt.want)
			}
			if got := ts.time(); !got.Equal(tt.at) {
				t.Errorf("the timestamp of %v reads as %v", tt.at, got.UTC())
			}
		}
	})

	t.Run("spans", func(t *testing.T) {
		for _, d := range []time.Duration{0, 15625 * time.Microsecond, time.Second, 65535 * time.Second} {
			if got := shortTimeOf(d).duration(); got != d {
				t.Errorf("shortTimeOf(%v).duration() = %v", d, got)
			}
		}
		if got := shortTime(1<<32 - 1).duration(); got < 65535*time.Second || got >= 65536*time.Second {
			t.Errorf("the longest span reads as %v", got)
		}
	})
}
