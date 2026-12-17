package screen

import (
	"errors"
	"image"
	"image/color"
	"slices"
	"strings"
	"testing"
)

// inked returns the smallest rectangle that holds every pixel of img that is
// not of the colour background.
func inked(img *Image, background color.RGBA) image.Rectangle {
	var r image.Rectangle
	for y := range img.Height {
		for x := range img.Width {
			p := img.Pix[y*img.Stride+4*x:]
			if p[0] != background.B || p[1] != background.G || p[2] != background.R {
				r = r.Union(image.Rect(x, y, x+1, y+1))
			}
		}
	}
	return r
}

func TestCard(t *testing.T) {
	for _, text := range []string{
		"the screen is locked",
		"the screen is locked, and GNOME lets no other program read a locked screen",
		"the Wayland compositor of this session (" + strings.Repeat("ab", 108) + ") is not supported",
	} {
		c, err := NewCard(text)
		if err != nil {
			t.Fatal(err)
		}
		var img Image
		if err := c.Grab(&img); err != nil {
			t.Fatal(err)
		}
		if img.Width != 1280 || img.Height != 720 {
			t.Fatalf("the card is %dx%d, want 1280x720", img.Width, img.Height)
		}
		r := inked(&img, cardBackground)
		if r.Empty() {
			t.Fatalf("%q: nothing is drawn", text)
		}
		if left, right := r.Min.X, img.Width-r.Max.X; left < 100 || left-right > 8 || right-left > 8 {
			t.Errorf("%q: %d pixels are free on the left and %d on the right", text, left, right)
		}
		if above, below := r.Min.Y, img.Height-r.Max.Y; above < 100 || above-below > 20 || below-above > 20 {
			t.Errorf("%q: %d pixels are free above and %d below", text, above, below)
		}
		if _, err := c.Ask(t.Context(), func() { t.Error("a card shows a question") }); !errors.Is(err, ErrCannotAsk) {
			t.Errorf("Ask = %v, want ErrCannotAsk", err)
		}
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	}
}

func TestWrapText(t *testing.T) {
	const size, width = 20, 200
	for _, tt := range []struct {
		text string
		want []string
	}{
		{"", nil},
		{"short", []string{"short"}},
		{"  spaces \n and   lines  ", []string{"spaces and lines"}},
		{"This screen is being shared through plexsphere", []string{"This screen is being", "shared through", "plexsphere"}},
	} {
		if got := WrapText(tt.text, size, width); !slices.Equal(got, tt.want) {
			t.Errorf("WrapText(%q) = %q, want %q", tt.text, got, tt.want)
		}
	}

	long := strings.Repeat("äb", 60)
	lines := WrapText("a "+long+" z", size, width)
	if got, want := strings.Join(lines, ""), "a"+long+"z"; strings.ReplaceAll(got, " ", "") != want {
		t.Errorf("a long word comes out as %q", got)
	}
	for _, line := range lines {
		if w, _ := TextSize(line, size); w > width {
			t.Errorf("line %q is %d pixels wide, want at most %d", line, w, width)
		}
	}
	if got := WrapText("ab", size, 1); !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("a width below one letter gives %q", got)
	}
}

func TestDrawText(t *testing.T) {
	white, black := color.RGBA{R: 255, G: 255, B: 255, A: 255}, color.RGBA{A: 255}
	img := &Image{}
	img.Resize(200, 60)
	Fill(img, image.Rect(-10, -10, 300, 300), white)
	DrawText(img, 20, 10, "Refuse", 24, black)
	width, height := TextSize("Refuse", 24)
	want := image.Rect(20, 10, 20+width, 10+height)
	if got := inked(img, white); got.Empty() || !got.In(want) {
		t.Errorf("the text covers %v, want it inside %v", got, want)
	}
	// Text over the edge is cut off, not written into the next row or past the
	// end of the picture.
	DrawText(img, 180, 50, "Refuse", 24, black)
	DrawText(img, -30, -10, "Refuse", 24, black)
}
