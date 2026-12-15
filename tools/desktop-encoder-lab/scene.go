package main

import (
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"math"
	"math/rand/v2"
	"sync"
)

// The reference picture of the measurement: 1920x1080 at up to 30 frames
// per second, 8 bits per channel.
const (
	frameWidth  = 1920
	frameHeight = 1080
	frameRate   = 30
)

// sceneSeed fixes every random choice of the pictures, so every run on
// every machine encodes the same pixels.
const sceneSeed = 288

// The strip: the top stripRows rows of every picture are stripCells cells
// of stripCell x stripCell pixels, black for 0 and white for 1. Cells 0 to
// 23 spell the frame number, most significant bit first, and cells 24 to 31
// the card number.
const (
	stripRows      = 16
	stripCell      = 16
	stripCells     = 32
	stripFrameBits = 24
)

// A card is shown for cardFrames frames (3 s), and the card scene cycles
// through cardCount cards.
const (
	cardFrames = 90
	cardCount  = 3
)

// sceneFunc draws frame n of a scene. It is a pure function of n: two
// calls with the same n return the same pixels.
type sceneFunc func(n int) *image.RGBA

type scene struct {
	name string
	draw sceneFunc
}

// scenes lists every scene in the order the tables show them.
var scenes = []scene{
	{"idle", drawIdle},
	{"typing", drawTyping},
	{"scroll", drawScroll},
	{"drag", drawDrag},
	{"motion", drawMotion},
	{"card", drawCard},
}

// encodeScenes are the scenes `encode` measures; `browse` sends card and
// then scroll.
var encodeScenes = []string{"idle", "typing", "scroll", "drag", "motion"}

// sceneNamed returns the draw function of the named scene.
func sceneNamed(name string) (sceneFunc, error) {
	for _, s := range scenes {
		if s.name == name {
			return s.draw, nil
		}
	}
	return nil, fmt.Errorf("scene: unknown scene %q", name)
}

func rgb(hex uint32) color.RGBA {
	return color.RGBA{R: uint8(hex >> 16), G: uint8(hex >> 8), B: uint8(hex), A: 0xff}
}

var (
	desktopBG  = rgb(0x4c566a)
	windowBG   = rgb(0x2e3440)
	windowFG   = rgb(0xd8dee9)
	terminalBG = rgb(0x1e1e1e)
	terminalFG = rgb(0xc0c0c0)
	gradientA  = rgb(0x5e81ac)
	gradientB  = rgb(0xbf616a)
)

// colorPair is one foreground and background pair of the card.
type colorPair struct {
	Name string
	FG   color.RGBA
	BG   color.RGBA
}

// colorPairs are the five pairs the legibility gate reads.
var colorPairs = []colorPair{
	{"#000000 on #ffffff", rgb(0x000000), rgb(0xffffff)},
	{"#d8dee9 on #2e3440", rgb(0xd8dee9), rgb(0x2e3440)},
	{"#ff5555 on #1e1e1e", rgb(0xff5555), rgb(0x1e1e1e)},
	{"#50fa7b on #1e1e1e", rgb(0x50fa7b), rgb(0x1e1e1e)},
	{"#6272a4 on #1e1e1e", rgb(0x6272a4), rgb(0x1e1e1e)},
}

// newFilled returns a width x height picture filled with c.
func newFilled(width, height int, c color.RGBA) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	fillRect(img, img.Rect, c)
	return img
}

// fillRect fills r, clipped to img, with c.
func fillRect(img *image.RGBA, r image.Rectangle, c color.RGBA) {
	draw.Draw(img, r, image.NewUniform(c), image.Point{}, draw.Src)
}

// cloneRGBA returns a copy of src that shares no memory with it.
func cloneRGBA(src *image.RGBA) *image.RGBA {
	dst := &image.RGBA{Pix: make([]byte, len(src.Pix)), Stride: src.Stride, Rect: src.Rect}
	copy(dst.Pix, src.Pix)
	return dst
}

// blit copies src onto dst with src's top left corner at (x, y), clipped.
func blit(dst, src *image.RGBA, x, y int) {
	draw.Draw(dst, src.Rect.Add(image.Pt(x, y)), src, src.Rect.Min, draw.Src)
}

// drawStrip writes frame and card into the top rows of img.
func drawStrip(img *image.RGBA, frame, card int) {
	fillRect(img, image.Rect(0, 0, frameWidth, stripRows), rgb(0x000000))
	for i := 0; i < stripCells; i++ {
		var bit int
		if i < stripFrameBits {
			bit = (frame >> (stripFrameBits - 1 - i)) & 1
		} else {
			bit = (card >> (stripCells - 1 - i)) & 1
		}
		if bit == 1 {
			fillRect(img, image.Rect(i*stripCell, 0, (i+1)*stripCell, stripRows), rgb(0xffffff))
		}
	}
}

// readStrip reads the frame and card number back from the strip of img. It
// takes the mean brightness of the central 8x8 pixels of each cell and
// thresholds it at half brightness; a cell within 32 of the threshold is
// neither black nor white, which is an error.
func readStrip(img image.Image) (frame, card int, err error) {
	b := img.Bounds()
	if b.Dx() < stripCells*stripCell || b.Dy() < stripRows {
		return 0, 0, fmt.Errorf("strip: picture is %dx%d, too small for the strip", b.Dx(), b.Dy())
	}
	var bits uint32
	for i := 0; i < stripCells; i++ {
		var sum int
		for y := 4; y < 12; y++ {
			for x := i*stripCell + 4; x < i*stripCell+12; x++ {
				sum += luma(img, b.Min.X+x, b.Min.Y+y)
			}
		}
		mean := sum / 64
		switch {
		case mean < 96:
		case mean >= 160:
			bits |= 1 << (stripCells - 1 - i)
		default:
			return 0, 0, fmt.Errorf("strip: cell %d is neither black nor white", i)
		}
	}
	return int(bits >> (stripCells - stripFrameBits)), int(bits & 0xff), nil
}

// luma returns the brightness of one pixel, 0 to 255.
func luma(img image.Image, x, y int) int {
	if rgba, ok := img.(*image.RGBA); ok {
		i := rgba.PixOffset(x, y)
		p := rgba.Pix[i : i+3 : i+3]
		return (299*int(p[0]) + 587*int(p[1]) + 114*int(p[2])) / 1000
	}
	r, g, bl, _ := img.At(x, y).RGBA()
	return (299*int(r>>8) + 587*int(g>>8) + 114*int(bl>>8)) / 1000
}

// sceneRand returns the random source of one stream of a scene.
func sceneRand(stream uint64) *rand.Rand {
	return rand.New(rand.NewPCG(sceneSeed, stream))
}

// randomChars returns n characters of charset.
func randomChars(r *rand.Rand, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = charset[r.IntN(len(charset))]
	}
	return string(b)
}

// randomLine returns words of charset characters separated by single
// spaces, at most width characters long.
func randomLine(r *rand.Rand, width int) string {
	n := r.IntN(width + 1)
	b := make([]byte, 0, n)
	for len(b) < n {
		if len(b) > 0 {
			b = append(b, ' ')
		}
		w := 2 + r.IntN(8)
		for j := 0; j < w && len(b) < n; j++ {
			b = append(b, charset[r.IntN(len(charset))])
		}
	}
	return string(b)
}

// The window of the idle and typing scenes: 13-pixel text on #2e3440.
var (
	windowRect     = image.Rect(320, 160, 1600, 880)
	windowPad      = 16
	windowTextSize = 13
)

// windowLayout returns the columns and text lines of the window, and the
// first line the typing scene types into.
func windowLayout() (cols, lines, typingLine int) {
	g := glyphs(windowTextSize)
	cols = (windowRect.Dx() - 2*windowPad) / g.cellW
	lines = (windowRect.Dy() - 2*windowPad) / g.cellH
	return cols, lines, lines - 4
}

var windowBase = sync.OnceValue(func() *image.RGBA {
	img := newFilled(frameWidth, frameHeight, desktopBG)
	fillRect(img, windowRect, windowBG)
	g := glyphs(windowTextSize)
	cols, _, typingLine := windowLayout()
	r := sceneRand(1)
	for line := 0; line < typingLine; line++ {
		g.drawText(img, windowRect.Min.X+windowPad, windowRect.Min.Y+windowPad+line*g.cellH, randomLine(r, cols), windowFG, windowBG)
	}
	return img
})

// cursorVisible blinks the cursor at 2 Hz: on for the first half of every
// 15-frame period.
func cursorVisible(n int) bool { return n%15 < 8 }

// drawCursor paints the 8x16 cursor at the given column and line of the
// window when it is visible in frame n.
func drawCursor(img *image.RGBA, n, col, line int) {
	if !cursorVisible(n) {
		return
	}
	g := glyphs(windowTextSize)
	x := windowRect.Min.X + windowPad + col*g.cellW
	y := windowRect.Min.Y + windowPad + line*g.cellH
	fillRect(img, image.Rect(x, y, x+8, y+16), windowFG)
}

func drawIdle(n int) *image.RGBA {
	img := cloneRGBA(windowBase())
	_, _, typingLine := windowLayout()
	drawCursor(img, n, 0, typingLine)
	drawStrip(img, n, 0)
	return img
}

var typingText = sync.OnceValue(func() string {
	return randomLine(sceneRand(2), 4000)
})

func drawTyping(n int) *image.RGBA {
	img := cloneRGBA(windowBase())
	g := glyphs(windowTextSize)
	cols, lines, typingLine := windowLayout()
	area := cols * (lines - typingLine)
	text := typingText()
	typed := (n / 3) % area // one more character every 100 ms
	var col, line int
	for i := 0; i < typed; i++ {
		col, line = i%cols, typingLine+i/cols
		g.draw(img, windowRect.Min.X+windowPad+col*g.cellW, windowRect.Min.Y+windowPad+line*g.cellH, text[i%len(text)], windowFG, windowBG)
	}
	if typed > 0 {
		col++
		if col == cols {
			col, line = 0, line+1
		}
	} else {
		col, line = 0, typingLine
	}
	drawCursor(img, n, col, line)
	drawStrip(img, n, 0)
	return img
}

// The scroll scene is a full-screen terminal of 13-pixel text: frame n
// shows lines n to n+scrollLines-1 of an endless sequence of random lines.
const scrollTextSize = 13

func scrollLine(k int, width int) string {
	return randomLine(sceneRand(1_000_000+uint64(k)), width)
}

func drawScroll(n int) *image.RGBA {
	img := newFilled(frameWidth, frameHeight, terminalBG)
	g := glyphs(scrollTextSize)
	cols := frameWidth / g.cellW
	lines := (frameHeight - stripRows) / g.cellH
	for i := 0; i < lines; i++ {
		g.drawText(img, 0, stripRows+i*g.cellH, scrollLine(n+i, cols), terminalFG, terminalBG)
	}
	drawStrip(img, n, 0)
	return img
}

// The drag scene moves a 640x480 window of text 8 pixels a frame, back and
// forth across a two-colour gradient.
var (
	dragWindowSize = image.Pt(640, 480)
	dragStep       = 8
)

var dragBackground = sync.OnceValue(func() *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, frameWidth, frameHeight))
	for x := 0; x < frameWidth; x++ {
		a := uint8(x * 255 / (frameWidth - 1))
		c := color.RGBA{blend(gradientA.R, gradientB.R, a), blend(gradientA.G, gradientB.G, a), blend(gradientA.B, gradientB.B, a), 0xff}
		fillRect(img, image.Rect(x, 0, x+1, frameHeight), c)
	}
	return img
})

var dragWindow = sync.OnceValue(func() *image.RGBA {
	img := newFilled(dragWindowSize.X, dragWindowSize.Y, windowBG)
	g := glyphs(windowTextSize)
	cols := (dragWindowSize.X - 2*windowPad) / g.cellW
	lines := (dragWindowSize.Y - 2*windowPad) / g.cellH
	r := sceneRand(3)
	for line := 0; line < lines; line++ {
		g.drawText(img, windowPad, windowPad+line*g.cellH, randomLine(r, cols), windowFG, windowBG)
	}
	return img
})

// dragPosition returns the window's top left corner in frame n.
func dragPosition(n int) image.Point {
	travel := frameWidth - dragWindowSize.X
	x := (n * dragStep) % (2 * travel)
	if x > travel {
		x = 2*travel - x
	}
	return image.Pt(x, (frameHeight-dragWindowSize.Y)/2)
}

func drawDrag(n int) *image.RGBA {
	img := cloneRGBA(dragBackground())
	p := dragPosition(n)
	blit(img, dragWindow(), p.X, p.Y)
	drawStrip(img, n, 0)
	return img
}

// The motion scene is a 640x360 region of a moving plasma, a sum of sines,
// in the middle of the desktop: the stand-in for video.
var motionRect = image.Rect(640, 360, 1280, 720)

// plasma tables: sineTable holds one period of a sine in 1024 steps scaled
// to -64..64, and palette maps the sum of four of them to a colour.
var (
	sineTable = sync.OnceValue(func() [1024]int {
		var t [1024]int
		for i := range t {
			t[i] = int(math.Round(64 * math.Sin(2*math.Pi*float64(i)/1024)))
		}
		return t
	})
	plasmaPalette = sync.OnceValue(func() [513]color.RGBA {
		var p [513]color.RGBA
		for i := range p {
			v := float64(i) / 512 * 2 * math.Pi
			p[i] = color.RGBA{
				R: uint8(128 + 127*math.Sin(v)),
				G: uint8(128 + 127*math.Sin(v+2*math.Pi/3)),
				B: uint8(128 + 127*math.Sin(v+4*math.Pi/3)),
				A: 0xff,
			}
		}
		return p
	})
	motionBase = sync.OnceValue(func() *image.RGBA {
		return newFilled(frameWidth, frameHeight, desktopBG)
	})
)

func drawMotion(n int) *image.RGBA {
	img := cloneRGBA(motionBase())
	sin := sineTable()
	pal := plasmaPalette()
	w, h := motionRect.Dx(), motionRect.Dy()
	for y := 0; y < h; y++ {
		sy := sin[(y*6+n*9)&1023]
		i := img.PixOffset(motionRect.Min.X, motionRect.Min.Y+y)
		for x := 0; x < w; x++ {
			v := sin[(x*4+n*13)&1023] + sy + sin[((x+y)*3+n*7)&1023] + sin[((x-2*y)*2-n*11)&1023]
			c := pal[v+256]
			img.Pix[i], img.Pix[i+1], img.Pix[i+2], img.Pix[i+3] = c.R, c.G, c.B, 0xff
			i += 4
		}
	}
	drawStrip(img, n, 0)
	return img
}

// cardBlock is one block of the card: Rows lines of Cols characters of one
// size in one colour pair. (X, Y) is the top left corner of its first cell.
type cardBlock struct {
	Size int
	Pair colorPair
	X, Y int
	Cols int
	Rows int
	Text string // Cols*Rows characters, line by line
}

// cardBlockPad is the margin of background colour around a block's text.
const cardBlockPad = 8

// cardBlocks returns the 15 blocks of card c: for each size, one block per
// colour pair, 200 random characters each.
func cardBlocks(c int) []cardBlock {
	blocks := make([]cardBlock, 0, len(textSizes)*len(colorPairs))
	for si, size := range textSizes {
		for pi, pair := range colorPairs {
			r := sceneRand(10_000 + uint64(c)*100 + uint64(si*len(colorPairs)+pi))
			blocks = append(blocks, cardBlock{
				Size: size,
				Pair: pair,
				X:    96 + si*600,
				Y:    64 + pi*200,
				Cols: 40,
				Rows: 5,
				Text: randomChars(r, 200),
			})
		}
	}
	return blocks
}

// cellRect returns the rectangle of the character at index i of the block.
func (b cardBlock) cellRect(i int) image.Rectangle {
	g := glyphs(b.Size)
	x := b.X + (i%b.Cols)*g.cellW
	y := b.Y + (i/b.Cols)*g.cellH
	return image.Rect(x, y, x+g.cellW, y+g.cellH)
}

// bounds returns the block's background rectangle, text and margin.
func (b cardBlock) bounds() image.Rectangle {
	g := glyphs(b.Size)
	return image.Rect(b.X-cardBlockPad, b.Y-cardBlockPad, b.X+b.Cols*g.cellW+cardBlockPad, b.Y+b.Rows*g.cellH+cardBlockPad)
}

var cardPictures = sync.OnceValue(func() [cardCount]*image.RGBA {
	var cards [cardCount]*image.RGBA
	for c := range cards {
		img := newFilled(frameWidth, frameHeight, desktopBG)
		for _, b := range cardBlocks(c) {
			fillRect(img, b.bounds(), b.Pair.BG)
			g := glyphs(b.Size)
			for i := 0; i < len(b.Text); i++ {
				r := b.cellRect(i)
				g.draw(img, r.Min.X, r.Min.Y, b.Text[i], b.Pair.FG, b.Pair.BG)
			}
		}
		cards[c] = img
	}
	return cards
})

// cardOf returns the card frame n of the card scene shows.
func cardOf(n int) int { return (n / cardFrames) % cardCount }

func drawCard(n int) *image.RGBA {
	c := cardOf(n)
	img := cloneRGBA(cardPictures()[c])
	drawStrip(img, n, c)
	return img
}
