//go:build linux

package x11

import (
	"bytes"
	"strings"
	"testing"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
)

const (
	testUTF8 = xproto.Atom(301)
	testIncr = xproto.Atom(302)
)

func textProperty(text string) property {
	return property{kind: testUTF8, format: 8, value: []byte(text)}
}

// incrProperty announces a text of at least size bytes.
func incrProperty(size uint32) property {
	value := make([]byte, 4)
	xgb.Put32(value, size)
	return property{kind: testIncr, format: 32, value: value}
}

func TestTextReader(t *testing.T) {
	full := strings.Repeat("x", maxCopiedBytes)
	tests := []struct {
		name  string
		begin property
		parts []property
		// want is how the last property ends the read.
		want     progress
		wantText string
	}{
		{name: "one property", begin: textProperty("Grüße, 世界"), want: readDone, wantText: "Grüße, 世界"},
		{name: "a text at the bound", begin: textProperty(full), want: readDone, wantText: full},
		{name: "a text over the bound", begin: textProperty(full + "x"), want: readDropped},
		{name: "a property longer than what was read", begin: property{kind: testUTF8, format: 8, value: []byte("x"), more: true}, want: readDropped},
		{name: "another kind", begin: property{kind: 99, format: 8, value: []byte("x")}, want: readDropped},
		{name: "another format", begin: property{kind: testUTF8, format: 32, value: []byte("xxxx")}, want: readDropped},
		{name: "nothing", begin: property{}, want: readDropped},

		{name: "several parts", begin: incrProperty(5), want: readDone, wantText: "Grüße",
			// The second part begins in the middle of a character.
			parts: []property{textProperty("Gr\xc3"), textProperty("\xbcße"), textProperty("")}},
		{name: "parts without an announced size", begin: property{kind: testIncr, format: 32}, want: readDone, wantText: "ab",
			parts: []property{textProperty("a"), textProperty("b"), textProperty("")}},
		{name: "parts announced over the bound", begin: incrProperty(maxCopiedBytes + 1), want: readDropped},
		{name: "parts that pass the bound", begin: incrProperty(1), want: readDropped,
			// The parts after the bound are still taken, so that the owner
			// gets to its end.
			parts: []property{textProperty(full), textProperty("x"), textProperty("y"), textProperty("")}},
		{name: "a part of another kind", begin: incrProperty(1), want: readDropped,
			parts: []property{textProperty("a"), {kind: 99, format: 8, value: []byte("b")}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := textReader{utf8: testUTF8, incr: testIncr}
			got := r.begin(tt.begin)
			for i, p := range tt.parts {
				if got != readOn {
					t.Fatalf("part %d: the read had ended with %d", i, got)
				}
				got = r.part(p)
			}
			if got != tt.want {
				t.Fatalf("the read ended with %d, want %d", got, tt.want)
			}
			if tt.want != readDone {
				return
			}
			if text, ok := r.result(); !ok || text != tt.wantText {
				t.Errorf("result = %q, %v, want %q", text, ok, tt.wantText)
			}
		})
	}
}

func TestTextReader_Result(t *testing.T) {
	tests := []struct {
		name   string
		text   []byte
		want   string
		wantOK bool
	}{
		{name: "a zero byte at the end", text: []byte("text\x00"), want: "text", wantOK: true},
		{name: "nothing"},
		{name: "a zero byte alone", text: []byte{0}},
		{name: "no UTF-8", text: []byte("Gr\xfcn")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := textReader{text: bytes.Clone(tt.text)}
			if got, ok := r.result(); ok != tt.wantOK || ok && got != tt.want {
				t.Errorf("result = %q, %v, want %q, %v", got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

// TestSelection_News plays copies on both sides: the viewer hears of a text
// only when it does not hold it already.
func TestSelection_News(t *testing.T) {
	var s selection
	steps := []struct {
		name, viewer, screen string
		news                 bool
	}{
		{name: "the first copy", screen: "a", news: true},
		{name: "the same text again", screen: "a"},
		{name: "the viewer copies", viewer: "b"},
		{name: "a clipboard manager takes that text over", screen: "b"},
		{name: "another copy", screen: "c", news: true},
		{name: "the viewer's text, copied on the screen", screen: "b", news: true},
	}
	for _, step := range steps {
		if step.viewer != "" {
			s.offer(step.viewer)
			if s.offered != step.viewer {
				t.Fatalf("%s: offered = %q, want %q", step.name, s.offered, step.viewer)
			}
			continue
		}
		if got := s.copiedText(step.screen); got != step.news {
			t.Errorf("%s: news = %v, want %v", step.name, got, step.news)
		}
	}
	if s.offered != "b" {
		t.Errorf("offered = %q after copies on the screen, want %q", s.offered, "b")
	}
}

// TestYieldCopied_KeepsTheNewest checks that a loop that does not read holds
// nothing up and finds the newest texts.
func TestYieldCopied_KeepsTheNewest(t *testing.T) {
	b := &backend{copied: make(chan string, copiedBacklog)}
	for _, text := range []string{"1", "2", "3", "4", "5", "6"} {
		b.yieldCopied(text)
	}
	for _, want := range []string{"3", "4", "5", "6"} {
		if got := <-b.Copied(); got != want {
			t.Errorf("Copied = %q, want %q", got, want)
		}
	}
}
