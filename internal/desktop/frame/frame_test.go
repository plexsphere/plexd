package frame

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

func header(t Type, size uint32) []byte {
	return binary.BigEndian.AppendUint32([]byte{byte(t)}, size)
}

func TestFrame_RoundTrip(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	want := []struct {
		t       Type
		payload string
	}{
		{Opened, ""},
		{Clipboard, "Grüße"},
		{Type('?'), "from a newer helper"},
		{Frame, strings.Repeat("x", MaxMessageBytes+1)},
		{Clipboard, strings.Repeat("y", MaxMessageBytes)},
	}
	for _, m := range want {
		if err := w.Write(m.t, []byte(m.payload)); err != nil {
			t.Fatalf("Write(%q): %v", byte(m.t), err)
		}
	}
	for _, m := range want {
		got, payload, err := Read(&buf)
		if err != nil || got != m.t || string(payload) != m.payload {
			t.Fatalf("Read = %q, %d bytes, %v, want %q with %d bytes", byte(got), len(payload), err, byte(m.t), len(m.payload))
		}
	}
	if _, _, err := Read(&buf); err != io.EOF {
		t.Errorf("Read at the end = %v, want io.EOF", err)
	}
}

func TestFrame_OverLimit(t *testing.T) {
	tests := []struct {
		name string
		t    Type
		size uint32
	}{
		{"frame", Frame, MaxFrameBytes + 1},
		{"clipboard", Clipboard, MaxMessageBytes + 1},
		{"unknown type", Type('?'), MaxMessageBytes + 1},
		{"largest length", Frame, 1<<32 - 1},
		// The first bytes of a helper's JSON refusal.
		{"JSON line", Type('{'), binary.BigEndian.Uint32([]byte(`"err`))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The limit is judged by the header, before anything is allocated
			// for the payload.
			if _, _, err := Read(bytes.NewReader(header(tt.t, tt.size))); !errors.Is(err, ErrTooLarge) {
				t.Errorf("Read = %v, want ErrTooLarge", err)
			}
		})
	}

	var buf bytes.Buffer
	if err := NewWriter(&buf).Write(Clipboard, make([]byte, MaxMessageBytes+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("Write = %v, want ErrTooLarge", err)
	}
	if buf.Len() != 0 {
		t.Errorf("a refused message put %d bytes on the connection", buf.Len())
	}
}

func TestFrame_Truncated(t *testing.T) {
	whole := append(header(Clipboard, 4), "text"...)
	for n := 1; n < len(whole); n++ {
		if _, _, err := Read(bytes.NewReader(whole[:n])); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("Read of %d of %d bytes = %v, want io.ErrUnexpectedEOF", n, len(whole), err)
		}
	}
}

func TestEncodeFrame(t *testing.T) {
	payload := EncodeFrame(true, 1500*time.Microsecond, []byte{0x82, 0x49})
	if want := []byte{1, 0, 0, 0, 0, 0, 0, 0x05, 0xdc, 0x82, 0x49}; !bytes.Equal(payload, want) {
		t.Fatalf("EncodeFrame = %x, want %x", payload, want)
	}
	key, captured, data, err := DecodeFrame(payload)
	if err != nil || !key || captured != 1500*time.Microsecond || !bytes.Equal(data, []byte{0x82, 0x49}) {
		t.Errorf("DecodeFrame = %v, %v, %x, %v", key, captured, data, err)
	}
	if key, _, _, err := DecodeFrame(EncodeFrame(false, 0, []byte{1})); err != nil || key {
		t.Errorf("DecodeFrame of an inter frame = %v, %v, want false, nil", key, err)
	}
	for _, bad := range [][]byte{nil, payload[:9], append([]byte{0, 0xff}, make([]byte, 9)...)} {
		if _, _, _, err := DecodeFrame(bad); err == nil {
			t.Errorf("DecodeFrame(%x) returned no error", bad)
		}
	}
}

func TestBitrate(t *testing.T) {
	if got, err := DecodeBitrate(EncodeBitrate(2000)); err != nil || got != 2000 {
		t.Errorf("DecodeBitrate = %d, %v, want 2000", got, err)
	}
	for _, bad := range [][]byte{nil, {1, 2, 3}, {0, 0, 0, 0}, {0xff, 0xff, 0xff, 0xff}} {
		if got, err := DecodeBitrate(bad); err == nil {
			t.Errorf("DecodeBitrate(%x) = %d, want an error", bad, got)
		}
	}
}

// TestWriter_Concurrent pins that a message reaches the connection whole: the
// helper writes frames, the clipboard and the end from several goroutines.
func TestWriter_Concurrent(t *testing.T) {
	pr, pw := io.Pipe()
	w := NewWriter(pw)
	var wg sync.WaitGroup
	for _, typ := range []Type{Frame, Clipboard} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if err := w.Write(typ, bytes.Repeat([]byte{byte(typ)}, 300)); err != nil {
					t.Errorf("Write: %v", err)
					return
				}
			}
		}()
	}
	go func() {
		wg.Wait()
		pw.Close()
	}()
	count := 0
	for {
		typ, payload, err := Read(pr)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
		if !bytes.Equal(payload, bytes.Repeat([]byte{byte(typ)}, 300)) {
			t.Fatalf("message %q arrived damaged", byte(typ))
		}
		count++
	}
	if count != 200 {
		t.Errorf("read %d messages, want 200", count)
	}
}

// FuzzFrame feeds Read what a broken or hostile peer may send: it returns an
// error or a message within its limit, and never panics.
func FuzzFrame(f *testing.F) {
	f.Add([]byte{})
	f.Add(append(header(Clipboard, 4), "text"...))
	f.Add(append(header(Frame, 11), EncodeFrame(true, time.Second, []byte{1, 2})...))
	f.Add(append(header(Bitrate, 4), EncodeBitrate(300)...))
	f.Add(append(header(Pause, 0), header(Start, 0)...))
	f.Add(header(Frame, 1<<32-1))
	f.Add([]byte(`{"error":"token refused"}` + "\n"))
	f.Fuzz(func(t *testing.T, in []byte) {
		r := bytes.NewReader(in)
		for {
			typ, payload, err := Read(r)
			if err != nil {
				return
			}
			if len(payload) > limit(typ) {
				t.Fatalf("Read returned %d bytes for %q", len(payload), byte(typ))
			}
			_, _, _, _ = DecodeFrame(payload)
			_, _ = DecodeBitrate(payload)
		}
	})
}
