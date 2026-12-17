// Command xwindow is the X11 application of the desktop e2e suite. It shows a
// window of four fields, red, green, blue and white, writes into the white one
// what is typed, and prints a line for every key and button it receives:
//
//	key down 38 a
//	text ab
//	button 1 down 420 310
//
// The positions are those on the screen, and a text line holds everything typed
// so far. The pointer over the window is a magenta square, so that a picture
// shows where it is. The window belongs to no window manager and takes the
// keyboard itself.
//
// With -pressed it opens no window. It prints the codes of the keys the server
// holds down, separated by spaces, and exits.
//
// With -close it opens no window either. It asks the window of that name to
// close, as a window manager does when its close button is pressed, and exits.
package main

import (
	"flag"
	"fmt"
	"log"
	"strings"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
)

// cursorSize is the length of the pointer's sides. The hot spot is its upper
// left corner.
const cursorSize = 24

func main() {
	pressed := flag.Bool("pressed", false, "print the keys that are held down and exit")
	geometry := flag.String("geometry", "640x400+200+200", "size and place of the window")
	closeName := flag.String("close", "", "ask the window of this name to close and exit")
	flag.Parse()
	conn, err := xgb.NewConn()
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	switch {
	case *pressed:
		err = printPressed(conn)
	case *closeName != "":
		err = askToClose(conn, *closeName)
	default:
		err = show(conn, *geometry)
	}
	if err != nil {
		log.Fatal(err)
	}
}

// askToClose sends the window named name the message WM_DELETE_WINDOW of the
// ICCCM. Only a top-level window is looked for.
func askToClose(conn *xgb.Conn, name string) error {
	atom := func(name string) (xproto.Atom, error) {
		reply, err := xproto.InternAtom(conn, false, uint16(len(name)), name).Reply()
		if err != nil {
			return 0, err
		}
		return reply.Atom, nil
	}
	protocols, err := atom("WM_PROTOCOLS")
	if err != nil {
		return err
	}
	deleteWindow, err := atom("WM_DELETE_WINDOW")
	if err != nil {
		return err
	}
	root := xproto.Setup(conn).DefaultScreen(conn).Root
	tree, err := xproto.QueryTree(conn, root).Reply()
	if err != nil {
		return err
	}
	for _, child := range tree.Children {
		title, err := xproto.GetProperty(conn, false, child, xproto.AtomWmName, xproto.GetPropertyTypeAny, 0, 1024).Reply()
		if err != nil || string(title.Value) != name {
			continue
		}
		data := xproto.ClientMessageDataUnionData32New([]uint32{uint32(deleteWindow), xproto.TimeCurrentTime, 0, 0, 0})
		event := xproto.ClientMessageEvent{Format: 32, Window: child, Type: protocols, Data: data}
		return xproto.SendEventChecked(conn, false, child, xproto.EventMaskNoEvent, string(event.Bytes())).Check()
	}
	return fmt.Errorf("no window is named %q", name)
}

func printPressed(conn *xgb.Conn) error {
	reply, err := xproto.QueryKeymap(conn).Reply()
	if err != nil {
		return err
	}
	var codes []string
	for code := range len(reply.Keys) * 8 {
		if reply.Keys[code/8]&(1<<(code%8)) != 0 {
			codes = append(codes, fmt.Sprint(code))
		}
	}
	fmt.Println(strings.Join(codes, " "))
	return nil
}

// window is the one window with what was typed into it.
type window struct {
	conn          *xgb.Conn
	id            xproto.Window
	gc            xproto.Gcontext
	width, height uint16
	keys          *xproto.GetKeyboardMappingReply
	lowest        xproto.Keycode
	text          []rune
}

func show(conn *xgb.Conn, geometry string) error {
	var w window
	var x, y int16
	if _, err := fmt.Sscanf(geometry, "%dx%d+%d+%d", &w.width, &w.height, &x, &y); err != nil {
		return fmt.Errorf("-geometry %q: %w", geometry, err)
	}
	w.conn = conn
	setup := xproto.Setup(conn)
	screen := setup.DefaultScreen(conn)
	w.lowest = setup.MinKeycode
	var err error
	if w.keys, err = xproto.GetKeyboardMapping(conn, setup.MinKeycode, byte(setup.MaxKeycode-setup.MinKeycode+1)).Reply(); err != nil {
		return err
	}
	cursor, err := magentaCursor(conn, screen.Root)
	if err != nil {
		return err
	}
	if w.id, err = xproto.NewWindowId(conn); err != nil {
		return err
	}
	const events = xproto.EventMaskExposure | xproto.EventMaskStructureNotify |
		xproto.EventMaskKeyPress | xproto.EventMaskKeyRelease |
		xproto.EventMaskButtonPress | xproto.EventMaskButtonRelease
	if err := xproto.CreateWindowChecked(conn, screen.RootDepth, w.id, screen.Root, x, y, w.width, w.height, 0,
		xproto.WindowClassInputOutput, screen.RootVisual,
		xproto.CwBackPixel|xproto.CwOverrideRedirect|xproto.CwEventMask|xproto.CwCursor,
		[]uint32{screen.WhitePixel, 1, events, uint32(cursor)}).Check(); err != nil {
		return err
	}
	if w.gc, err = w.newGC(); err != nil {
		return err
	}
	if err := xproto.MapWindowChecked(conn, w.id).Check(); err != nil {
		return err
	}
	for {
		event, xerr := conn.WaitForEvent()
		switch {
		case xerr != nil:
			return xerr
		case event == nil:
			return fmt.Errorf("the X server closed the connection")
		}
		switch event := event.(type) {
		case xproto.MapNotifyEvent:
			xproto.SetInputFocus(conn, xproto.InputFocusPointerRoot, w.id, xproto.TimeCurrentTime)
			fmt.Println("ready")
		case xproto.ExposeEvent:
			w.draw()
		case xproto.KeyPressEvent:
			w.key(event)
		case xproto.KeyReleaseEvent:
			fmt.Printf("key up %d %s\n", event.Detail, name(w.symbol(event.Detail, event.State)))
		case xproto.ButtonPressEvent:
			fmt.Printf("button %d down %d %d\n", event.Detail, event.RootX, event.RootY)
		case xproto.ButtonReleaseEvent:
			fmt.Printf("button %d up %d %d\n", event.Detail, event.RootX, event.RootY)
		}
	}
}

// magentaCursor makes a pointer that is one magenta square.
func magentaCursor(conn *xgb.Conn, root xproto.Window) (xproto.Cursor, error) {
	mask, err := xproto.NewPixmapId(conn)
	if err != nil {
		return 0, err
	}
	gc, err := xproto.NewGcontextId(conn)
	if err != nil {
		return 0, err
	}
	cursor, err := xproto.NewCursorId(conn)
	if err != nil {
		return 0, err
	}
	xproto.CreatePixmap(conn, 1, mask, xproto.Drawable(root), cursorSize, cursorSize)
	xproto.CreateGC(conn, gc, xproto.Drawable(mask), xproto.GcForeground, []uint32{1})
	xproto.PolyFillRectangle(conn, xproto.Drawable(mask), gc, []xproto.Rectangle{{Width: cursorSize, Height: cursorSize}})
	return cursor, xproto.CreateCursorChecked(conn, cursor, mask, mask, 0xffff, 0, 0xffff, 0xffff, 0, 0xffff, 0, 0).Check()
}

func (w *window) newGC() (xproto.Gcontext, error) {
	font, err := xproto.NewFontId(w.conn)
	if err != nil {
		return 0, err
	}
	// The X server has this font built in.
	if err := xproto.OpenFontChecked(w.conn, font, uint16(len("fixed")), "fixed").Check(); err != nil {
		return 0, err
	}
	gc, err := xproto.NewGcontextId(w.conn)
	if err != nil {
		return 0, err
	}
	return gc, xproto.CreateGCChecked(w.conn, gc, xproto.Drawable(w.id),
		xproto.GcBackground|xproto.GcFont, []uint32{0xffffff, uint32(font)}).Check()
}

// draw paints the four fields and the text. The root visual of the suite's
// Xvfb is 24 bits deep with red on top, so a pixel is its colour.
func (w *window) draw() {
	halfW, halfH := w.width/2, w.height/2
	for _, f := range []struct {
		x, y   int16
		colour uint32
	}{
		{0, 0, 0xff0000}, {int16(halfW), 0, 0x00ff00}, {0, int16(halfH), 0x0000ff}, {int16(halfW), int16(halfH), 0xffffff},
	} {
		xproto.ChangeGC(w.conn, w.gc, xproto.GcForeground, []uint32{f.colour})
		xproto.PolyFillRectangle(w.conn, xproto.Drawable(w.id), w.gc, []xproto.Rectangle{{X: f.x, Y: f.y, Width: halfW, Height: halfH}})
	}
	if len(w.text) == 0 {
		return
	}
	// One request holds 255 characters, more than the suite types.
	line := make([]byte, 0, 255)
	for _, r := range w.text[max(0, len(w.text)-cap(line)):] {
		line = append(line, byte(min(r, 0xff)))
	}
	xproto.ChangeGC(w.conn, w.gc, xproto.GcForeground, []uint32{0})
	xproto.ImageText8(w.conn, byte(len(line)), xproto.Drawable(w.id), w.gc, int16(halfW)+10, int16(halfH)+20, string(line))
}

func (w *window) key(event xproto.KeyPressEvent) {
	symbol := w.symbol(event.Detail, event.State)
	fmt.Printf("key down %d %s\n", event.Detail, name(symbol))
	const backspace = 0xff08
	switch {
	case symbol == backspace && len(w.text) > 0:
		w.text = w.text[:len(w.text)-1]
	case printable(symbol):
		w.text = append(w.text, rune(symbol))
	default:
		return
	}
	fmt.Printf("text %s\n", string(w.text))
	w.draw()
}

// symbol returns the keysym of a key in the first group of the layout.
func (w *window) symbol(code xproto.Keycode, state uint16) xproto.Keysym {
	row := w.keys.Keysyms[int(code-w.lowest)*int(w.keys.KeysymsPerKeycode):]
	if state&xproto.ModMaskShift != 0 && w.keys.KeysymsPerKeycode > 1 && row[1] != 0 {
		return row[1]
	}
	return row[0]
}

// printable says whether a keysym is a character of Latin-1, whose keysyms are
// the characters themselves.
func printable(symbol xproto.Keysym) bool {
	return symbol >= 0x20 && symbol <= 0x7e || symbol >= 0xa0 && symbol <= 0xff
}

func name(symbol xproto.Keysym) string {
	if printable(symbol) {
		return string(rune(symbol))
	}
	return fmt.Sprintf("0x%x", uint32(symbol))
}

func init() {
	log.SetFlags(0)
	log.SetPrefix("xwindow: ")
}
