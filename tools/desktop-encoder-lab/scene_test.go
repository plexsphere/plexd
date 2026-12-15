package main

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"testing"
)

func TestScenes_Deterministic(t *testing.T) {
	if len(scenes) != 6 {
		t.Fatalf("%d scenes, want 6", len(scenes))
	}
	for _, s := range scenes {
		t.Run(s.name, func(t *testing.T) {
			for _, n := range []int{0, 1, 7, 8, 89, 90, 299} {
				a, b := s.draw(n), s.draw(n)
				if a.Rect != image.Rect(0, 0, frameWidth, frameHeight) {
					t.Fatalf("frame %d is %v, want 1920x1080", n, a.Rect)
				}
				if !bytes.Equal(a.Pix, b.Pix) {
					t.Fatalf("frame %d differs between two calls", n)
				}
				if &a.Pix[0] == &b.Pix[0] {
					t.Fatalf("frame %d: two calls share one buffer", n)
				}
			}
		})
	}
}

// TestScenes_Move checks that every scene but card changes between frames
// beyond the strip, so a scene is not accidentally a still picture.
func TestScenes_Move(t *testing.T) {
	below := image.Rect(0, stripRows, frameWidth, frameHeight)
	for _, s := range scenes {
		a, b := s.draw(0), s.draw(10)
		same := bytes.Equal(a.SubImage(below).(*image.RGBA).Pix, b.SubImage(below).(*image.RGBA).Pix)
		if s.name == "card" {
			if !same {
				t.Errorf("card: frames 0 and 10 of one card differ below the strip")
			}
			continue
		}
		if same {
			t.Errorf("%s: frames 0 and 10 are the same below the strip", s.name)
		}
	}
}

func TestFrameStrip_SurvivesJPEG(t *testing.T) {
	cases := []struct{ frame, card int }{{0, 0}, {1, 2}, {299, 1}, {1<<24 - 1, 255}, {0xa5a5a5, 0x5a}}
	for _, c := range cases {
		img := drawCard(0)
		drawStrip(img, c.frame, c.card)
		var buf bytes.Buffer
		if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 50}); err != nil {
			t.Fatal(err)
		}
		decoded, err := jpeg.Decode(&buf)
		if err != nil {
			t.Fatal(err)
		}
		frame, card, err := readStrip(decoded)
		if err != nil {
			t.Fatalf("frame %d card %d: %v", c.frame, c.card, err)
		}
		if frame != c.frame || card != c.card {
			t.Errorf("read frame %d card %d, want frame %d card %d", frame, card, c.frame, c.card)
		}
	}

	grey := newFilled(frameWidth, frameHeight, color.RGBA{0x80, 0x80, 0x80, 0xff})
	if _, _, err := readStrip(grey); err == nil || err.Error() != "strip: cell 0 is neither black nor white" {
		t.Errorf("readStrip(grey) error = %v, want strip: cell 0 is neither black nor white", err)
	}
}

func TestScenes_CardNumberInStrip(t *testing.T) {
	for _, n := range []int{0, 89, 90, 180, 269, 270} {
		frame, card, err := readStrip(drawCard(n))
		if err != nil {
			t.Fatal(err)
		}
		if frame != n || card != cardOf(n) {
			t.Errorf("frame %d: strip reads frame %d card %d, want card %d", n, frame, card, cardOf(n))
		}
	}
}

func TestCardBlocks_Layout(t *testing.T) {
	blocks := cardBlocks(0)
	if len(blocks) != 15 {
		t.Fatalf("%d blocks, want 15", len(blocks))
	}
	frame := image.Rect(0, stripRows, frameWidth, frameHeight)
	for i, a := range blocks {
		if len(a.Text) != 200 || a.Cols*a.Rows != 200 {
			t.Errorf("block %d holds %d characters in %dx%d cells, want 200", i, len(a.Text), a.Cols, a.Rows)
		}
		if !a.bounds().In(frame) {
			t.Errorf("block %d %v is not inside the picture below the strip", i, a.bounds())
		}
		for j, b := range blocks[i+1:] {
			if a.bounds().Overlaps(b.bounds()) {
				t.Errorf("blocks %d and %d overlap", i, i+1+j)
			}
		}
	}
	if cardBlocks(1)[0].Text == blocks[0].Text {
		t.Error("cards 0 and 1 have the same text")
	}
}
