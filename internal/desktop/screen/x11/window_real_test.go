//go:build linux

package x11

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"testing"
	"time"

	"github.com/jezek/xgb/xproto"

	"github.com/plexsphere/plexd/internal/desktop"
	"github.com/plexsphere/plexd/internal/desktop/screen"
)

// find returns the window that carries title, 0 when there is none, and
// whether it lies above all others.
func (c *client) find(title string) (window xproto.Window, onTop bool) {
	c.t.Helper()
	tree, err := xproto.QueryTree(c.conn, c.root).Reply()
	must(c.t, err)
	for i, w := range tree.Children {
		name, err := xproto.GetProperty(c.conn, false, w, c.atom("_NET_WM_NAME"), xproto.GetPropertyTypeAny, 0, 64).Reply()
		if err == nil && string(name.Value) == title {
			return w, i == len(tree.Children)-1
		}
	}
	return 0, false
}

func (c *client) place(window xproto.Window) area {
	c.t.Helper()
	g, err := xproto.GetGeometry(c.conn, xproto.Drawable(window)).Reply()
	must(c.t, err)
	return area{x: int(g.X), y: int(g.Y), width: int(g.Width), height: int(g.Height)}
}

func (c *client) viewable(window xproto.Window) bool {
	a, err := xproto.GetWindowAttributes(c.conn, window).Reply()
	return err == nil && a.MapState == xproto.MapStateViewable
}

func TestNotice_Real(t *testing.T) {
	const red = 0xc81e1e
	s := startXvfb(t, 24)
	c := newClient(t, s)
	under := c.window(440, 0, 400, 300, red, xproto.EventMaskButtonPress)
	must(t, xproto.SetInputFocusChecked(c.conn, xproto.InputFocusPointerRoot, under, 0).Check())
	b := mustOpen(t, s)
	b.SetInterval(20 * time.Millisecond)
	if w, _ := c.find(screen.NoticeText); w != 0 {
		t.Fatal("the notice is there before ShowNotice")
	}
	waitQuiet(t, b)

	must(t, b.ShowNotice())
	must(t, b.ShowNotice())
	window, onTop := c.find(screen.NoticeText)
	if window == 0 || !onTop || !c.viewable(window) {
		t.Fatalf("notice = window %d, on top %v", window, onTop)
	}
	at := c.place(window)
	if at.y != 0 || at.x != (1280-at.width)/2 || at.width < 200 || at.height < 20 {
		t.Errorf("notice at %+v, want it at the top centre", at)
	}
	waitChanged(t, b)
	img := grabUntil(t, b, "the notice", func(img *screen.Image) bool {
		return pixelAt(img, at.x, at.y) == uint32(noticeGround.R)<<16|uint32(noticeGround.G)<<8|uint32(noticeGround.B)
	})
	inked := false
	for x := at.x; x < at.x+at.width; x++ {
		inked = inked || pixelAt(img, x, at.y+at.height/2) == 0xffffff
	}
	if !inked {
		t.Error("the notice shows no text")
	}

	// It takes neither the click nor the focus.
	must(t, b.PointerMove(640.5/1280, (float64(at.y+at.height/2)+0.5)/720))
	must(t, b.PointerButton(0, true))
	must(t, b.PointerButton(0, false))
	if ev := waitEvent[xproto.ButtonPressEvent](c); ev.Event != under {
		t.Errorf("the click went to window %d, want %d", ev.Event, under)
	}
	if focus, err := xproto.GetInputFocus(c.conn).Reply(); err != nil || focus.Focus != under {
		t.Errorf("focus = %+v, %v, want window %d", focus, err, under)
	}

	// A window beside it changes nothing, one over it brings it up again.
	c.window(0, 400, 100, 100, red, 0)
	time.Sleep(2 * noticeCheckInterval)
	if _, onTop := c.find(screen.NoticeText); onTop {
		t.Error("the notice was raised although nothing covered it")
	}
	cover := c.window(600, 0, 100, 100, red, xproto.EventMaskVisibilityChange)
	covered := time.Now()
	for {
		if _, onTop := c.find(screen.NoticeText); onTop {
			break
		}
		if time.Since(covered) > realWait {
			t.Fatal("the notice stays under another window")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// A window that raises itself again at once, as a screen locker does. Each
	// raise of the notice is a ConfigureNotify on its window, and the cover
	// answers it with a raise of its own.
	must(t, xproto.ChangeWindowAttributesChecked(c.conn, window, xproto.CwEventMask, []uint32{xproto.EventMaskStructureNotify}).Check())
	raiseCover := func() {
		t.Helper()
		must(t, xproto.ConfigureWindowChecked(c.conn, cover, xproto.ConfigWindowStackMode, []uint32{xproto.StackModeAbove}).Check())
	}
	raiseCover()
	raised := 0
	for end := time.After(3 * noticeCheckInterval); end != nil; {
		select {
		case ev, ok := <-c.events:
			if !ok {
				t.Fatal("the client lost its connection")
			}
			if ev, ok := ev.(xproto.ConfigureNotifyEvent); ok && ev.Window == window {
				raised++
				raiseCover()
			}
		case <-end:
			end = nil
		}
	}
	if raised < 1 || raised > 4 {
		t.Errorf("raised %d times in 3 s against a window that raises itself, want once per second", raised)
	}

	// It follows the monitor.
	setResolution(t, b, 800, 600)
	for start := time.Now(); c.place(window).x != (800-at.width)/2; time.Sleep(10 * time.Millisecond) {
		if time.Since(start) > realWait {
			t.Fatalf("notice at %+v on a screen of 800 by 600", c.place(window))
		}
	}

	must(t, b.Close())
	if w, _ := c.find(screen.NoticeText); w != 0 {
		t.Error("the notice is there after Close")
	}
}

// TestNotice_FollowsTheMonitor_Real moves the notice to a monitor that changed
// where run could not move it: while the notice was made, and in a Grab before
// the event came.
func TestNotice_FollowsTheMonitor_Real(t *testing.T) {
	wantAt := func(t *testing.T, c *client, window xproto.Window, x int) {
		t.Helper()
		for start := time.Now(); c.place(window).x != x; time.Sleep(10 * time.Millisecond) {
			if time.Since(start) > realWait {
				t.Fatalf("notice at %+v, want it at x %d", c.place(window), x)
			}
		}
	}

	t.Run("a change while it is made", func(t *testing.T) {
		s := startXvfb(t, 24)
		c := newClient(t, s)
		b := mustOpen(t, s)
		// It was laid out for the monitor before, and run took over the one
		// of now in the meantime.
		n, err := b.createNotice(area{width: 800, height: 600})
		must(t, err)
		if at := c.place(n.window); at.x != (800-n.width)/2 {
			t.Fatalf("notice made at %+v", at)
		}
		b.keepNotice(n)
		wantAt(t, c, n.window, (1280-n.width)/2)
	})

	t.Run("a change a grab saw first", func(t *testing.T) {
		s := startXvfb(t, 24)
		c := newClient(t, s)
		b := mustOpen(t, s)
		must(t, b.ShowNotice())
		window, _ := c.find(screen.NoticeText)
		wantAt(t, c, window, (1280-b.notice.width)/2)

		// The screen was 1600 by 900, and the event that it became smaller is
		// still on its way: the Grab finds out first.
		old := area{width: 1600, height: 900}
		b.mu.Lock()
		b.monitor, b.notice.on = old, old
		x := (old.width - b.notice.width) / 2
		b.mu.Unlock()
		must(t, xproto.ConfigureWindowChecked(c.conn, window, xproto.ConfigWindowX, []uint32{uint32(x)}).Check())
		img := &screen.Image{}
		must(t, b.Grab(img))
		if img.Width != 1280 || img.Height != 720 {
			t.Fatalf("picture of %dx%d, want 1280x720", img.Width, img.Height)
		}
		wantAt(t, c, window, (1280-b.notice.width)/2)
	})
}

// TestApprovalDialog_Real answers the dialog with the keyboard and the mouse, on
// a server without a window manager.
func TestApprovalDialog_Real(t *testing.T) {
	s := startXvfb(t, 24)
	c := newClient(t, s)
	other := c.window(0, 0, 50, 50, 0, 0)
	layout := layoutDialog(screen.ApprovalText, area{width: 1280, height: 720})

	type result struct {
		allowed bool
		err     error
	}
	stroke := func(t *testing.T, b *backend, codes ...string) {
		t.Helper()
		for _, code := range codes {
			key, _ := desktop.EvdevKey(code)
			must(t, b.Key(key, true))
			must(t, b.Key(key, false))
		}
	}
	click := func(button int) func(*testing.T, *backend, xproto.Window, context.CancelFunc) {
		return func(t *testing.T, b *backend, window xproto.Window, _ context.CancelFunc) {
			at, r := c.place(window), layout.buttons[button]
			must(t, b.PointerMove((float64(at.x+r.Min.X+r.Dx()/2)+0.5)/1280, (float64(at.y+r.Min.Y+r.Dy()/2)+0.5)/720))
			must(t, b.PointerButton(0, true))
			must(t, b.PointerButton(0, false))
		}
	}
	typing := func(codes ...string) func(*testing.T, *backend, xproto.Window, context.CancelFunc) {
		return func(t *testing.T, b *backend, _ xproto.Window, _ context.CancelFunc) { stroke(t, b, codes...) }
	}
	tests := []struct {
		name    string
		act     func(*testing.T, *backend, xproto.Window, context.CancelFunc)
		want    bool
		wantErr error
	}{
		{name: "Enter", act: typing("Enter")},
		{name: "Tab and Enter", act: typing("Tab", "Enter"), want: true},
		{name: "Shift and Tab and Space", want: true, act: func(t *testing.T, b *backend, _ xproto.Window, _ context.CancelFunc) {
			shift, _ := desktop.EvdevKey("ShiftLeft")
			must(t, b.Key(shift, true))
			stroke(t, b, "Tab")
			must(t, b.Key(shift, false))
			stroke(t, b, "Space")
		}},
		{name: "arrow and number pad", act: typing("ArrowRight", "NumpadEnter"), want: true},
		{name: "Escape", act: typing("Tab", "Escape")},
		{name: "a click on Allow", act: click(buttonAllow), want: true},
		{name: "a click on Refuse", act: click(buttonRefuse)},
		{name: "closed by the window manager", act: func(t *testing.T, _ *backend, window xproto.Window, _ context.CancelFunc) {
			data := xproto.ClientMessageDataUnionData32New([]uint32{uint32(c.atom("WM_DELETE_WINDOW")), 0, 0, 0, 0})
			ev := xproto.ClientMessageEvent{Format: 32, Window: window, Type: c.atom("WM_PROTOCOLS"), Data: data}
			must(t, xproto.SendEventChecked(c.conn, false, window, 0, string(ev.Bytes())).Check())
		}},
		{name: "withdrawn", wantErr: context.Canceled,
			act: func(_ *testing.T, _ *backend, _ xproto.Window, cancel context.CancelFunc) { cancel() }},
		// xkill and the force quit of a window manager end the connection of
		// the window's client.
		{name: "its client killed", act: func(t *testing.T, _ *backend, window xproto.Window, _ context.CancelFunc) {
			must(t, xproto.KillClientChecked(c.conn, uint32(window)).Check())
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			must(t, xproto.SetInputFocusChecked(c.conn, xproto.InputFocusPointerRoot, other, 0).Check())
			b := mustConnect(t, s)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			shown := make(chan struct{})
			answered := make(chan result, 1)
			go func() {
				allowed, err := b.Ask(ctx, func() { close(shown) })
				answered <- result{allowed, err}
			}()
			select {
			case <-shown:
			case r := <-answered:
				t.Fatalf("answered before the question was shown: %+v", r)
			case <-time.After(realWait):
				t.Fatal("the question is not shown")
			}
			window, _ := c.find(dialogTitle)
			if window == 0 || !c.viewable(window) {
				t.Fatalf("no dialog although it was said to be shown")
			}
			if at := c.place(window); at.x != (1280-at.width)/2 || at.y != (720-at.height)/2 || at.width != layout.width {
				t.Errorf("dialog at %+v, want it in the middle", at)
			}
			if focus, err := xproto.GetInputFocus(c.conn).Reply(); err != nil || focus.Focus != window {
				t.Errorf("focus = %+v, %v, want the dialog %d", focus, err, window)
			}
			select {
			case r := <-answered:
				t.Fatalf("answered by itself: %+v", r)
			default:
			}

			tt.act(t, b, window, cancel)
			select {
			case r := <-answered:
				if r.allowed != tt.want || !errors.Is(r.err, tt.wantErr) {
					t.Errorf("answer = %v, %v, want %v, %v", r.allowed, r.err, tt.want, tt.wantErr)
				}
			case <-time.After(realWait):
				t.Fatal("no answer")
			}
			must(t, b.Close())
			if w, _ := c.find(dialogTitle); w != 0 {
				t.Error("the dialog is still there")
			}
		})
	}

	// A server that goes away with the question takes the screen with it:
	// nobody refused.
	t.Run("the server gone", func(t *testing.T) {
		s := startXvfb(t, 24)
		b := mustConnect(t, s)
		shown := make(chan struct{})
		answered := make(chan result, 1)
		go func() {
			allowed, err := b.Ask(t.Context(), func() { close(shown) })
			answered <- result{allowed, err}
		}()
		select {
		case <-shown:
		case <-time.After(realWait):
			t.Fatal("the question is not shown")
		}
		s.kill()
		select {
		case r := <-answered:
			if r.allowed {
				t.Fatal("allowed without a server")
			}
			wantDecline(t, r.err, fmt.Sprintf("the X server of display :%d closed the connection", s.display))
		case <-time.After(realWait):
			t.Fatal("no answer")
		}
	})
}

// TestApprovalDialog_Focus_Real looks at the ring around the button with the
// focus, through the eyes of the person at the screen.
func TestApprovalDialog_Focus_Real(t *testing.T) {
	s := startXvfb(t, 24)
	c := newClient(t, s)
	b := mustOpen(t, s)
	layout := layoutDialog(screen.ApprovalText, area{width: 1280, height: 720})
	ctx, cancel := context.WithCancel(t.Context())
	shown := make(chan struct{})
	ended := make(chan error, 1)
	go func() {
		_, err := b.Ask(ctx, func() { close(shown) })
		ended <- err
	}()
	select {
	case <-shown:
	case <-time.After(realWait):
		t.Fatal("the question is not shown")
	}
	window, _ := c.find(dialogTitle)
	at := c.place(window)
	ring := uint32(focusRing.R)<<16 | uint32(focusRing.G)<<8 | uint32(focusRing.B)
	ringAround := func(img *screen.Image, button int) bool {
		r := layout.buttons[button]
		return pixelAt(img, at.x+r.Min.X+r.Dx()/2, at.y+r.Min.Y-ringGap-1) == ring
	}
	grabUntil(t, b, "the ring around Refuse", func(img *screen.Image) bool {
		return ringAround(img, buttonRefuse) && !ringAround(img, buttonAllow)
	})
	tab, _ := desktop.EvdevKey("Tab")
	must(t, b.Key(tab, true))
	must(t, b.Key(tab, false))
	grabUntil(t, b, "the ring around Allow", func(img *screen.Image) bool {
		return ringAround(img, buttonAllow) && !ringAround(img, buttonRefuse)
	})
	cancel()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Errorf("Ask = %v, want context.Canceled", err)
	}
}

// TestClose_HungServer_Real checks that Close comes back from a server that no
// longer answers, with a call waiting for it.
func TestClose_HungServer_Real(t *testing.T) {
	s := startXvfb(t, 24)
	b := mustOpen(t, s)
	must(t, s.cmd.Process.Signal(syscall.SIGSTOP))
	grabbed := make(chan error, 1)
	go func() { grabbed <- b.Grab(&screen.Image{}) }()
	select {
	case err := <-grabbed:
		t.Fatalf("Grab = %v although the server is stopped", err)
	case <-time.After(quiet):
	}
	// The agent waits this long for Close, its closeStep, and then ends without
	// letting go of the screen.
	const agentWaits = 450 * time.Millisecond
	start := time.Now()
	must(t, b.Close())
	if took := time.Since(start); took > agentWaits {
		t.Errorf("Close took %v, longer than the agent waits", took)
	}
	if err := <-grabbed; err == nil {
		t.Error("Grab succeeds without an answer")
	}
	select {
	case <-b.Done():
		t.Errorf("Done is closed after Close, with %v", b.Err())
	default:
	}
}
