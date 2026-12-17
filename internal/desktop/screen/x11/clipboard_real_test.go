//go:build linux

package x11

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
)

func (c *client) atom(name string) xproto.Atom {
	c.t.Helper()
	reply, err := xproto.InternAtom(c.conn, false, uint16(len(name)), name).Reply()
	must(c.t, err)
	return reply.Atom
}

// copyText makes window the owner of the clipboard.
func (c *client) copyText(window xproto.Window) {
	c.t.Helper()
	must(c.t, xproto.SetSelectionOwnerChecked(c.conn, window, c.atom("CLIPBOARD"), xproto.TimeCurrentTime).Check())
}

// property sets a property of another client's window.
func (c *client) setProperty(window xproto.Window, property, kind xproto.Atom, format byte, value []byte) {
	c.t.Helper()
	must(c.t, xproto.ChangePropertyChecked(c.conn, xproto.PropModeReplace, window, property, kind,
		format, uint32(len(value)*8/int(format)), value).Check())
}

// answer waits for the request for the clipboard and answers it with the text,
// in the parts given when there is more than one, the way the ICCCM describes
// as INCR.
func (c *client) answer(announced uint32, parts ...string) {
	c.t.Helper()
	ev := waitEvent[xproto.SelectionRequestEvent](c)
	if ev.Target != c.atom("UTF8_STRING") {
		c.t.Fatalf("asked for the target %d, want UTF8_STRING", ev.Target)
	}
	notify := func(property xproto.Atom) {
		reply := xproto.SelectionNotifyEvent{Time: ev.Time, Requestor: ev.Requestor, Selection: ev.Selection, Target: ev.Target, Property: property}
		must(c.t, xproto.SendEventChecked(c.conn, false, ev.Requestor, 0, string(reply.Bytes())).Check())
	}
	switch len(parts) {
	case 0:
		notify(0)
		return
	case 1:
		c.setProperty(ev.Requestor, ev.Property, c.atom("UTF8_STRING"), 8, []byte(parts[0]))
		notify(ev.Property)
		return
	}
	must(c.t, xproto.ChangeWindowAttributesChecked(c.conn, ev.Requestor, xproto.CwEventMask, []uint32{xproto.EventMaskPropertyChange}).Check())
	size := make([]byte, 4)
	xgb.Put32(size, announced)
	c.setProperty(ev.Requestor, ev.Property, c.atom("INCR"), 32, size)
	notify(ev.Property)
	if announced > maxCopiedBytes {
		return
	}
	for _, part := range append(parts, "") {
		for waitEvent[xproto.PropertyNotifyEvent](c).State != xproto.PropertyDelete {
		}
		c.setProperty(ev.Requestor, ev.Property, c.atom("UTF8_STRING"), 8, []byte(part))
	}
}

// paste asks the owner of the clipboard for a target.
func (c *client) paste(window xproto.Window, target string) (kind xproto.Atom, value []byte) {
	c.t.Helper()
	property := c.atom("TEST_PASTE")
	must(c.t, xproto.ConvertSelectionChecked(c.conn, window, c.atom("CLIPBOARD"), c.atom(target), property, xproto.TimeCurrentTime).Check())
	ev := waitEvent[xproto.SelectionNotifyEvent](c)
	if ev.Property == xproto.AtomNone {
		return 0, nil
	}
	reply, err := xproto.GetProperty(c.conn, true, window, property, xproto.GetPropertyTypeAny, 0, 1<<20).Reply()
	must(c.t, err)
	return reply.Type, reply.Value
}

func wantCopied(t *testing.T, b *backend, want string) {
	t.Helper()
	select {
	case got := <-b.Copied():
		if got != want {
			t.Fatalf("copied %d bytes, want %d: %.40q, want %.40q", len(got), len(want), got, want)
		}
	case <-time.After(realWait):
		t.Fatalf("nothing copied within %v", realWait)
	}
}

func wantNotCopied(t *testing.T, b *backend) {
	t.Helper()
	select {
	case got := <-b.Copied():
		t.Fatalf("copied %.40q", got)
	case <-time.After(quiet):
	}
}

// TestClipboard_Real copies and pastes in both directions against another
// client.
func TestClipboard_Real(t *testing.T) {
	s := startXvfb(t, 24)
	c := newClient(t, s)
	window := c.window(0, 0, 10, 10, 0, 0)
	c.copyText(window)
	b := mustOpen(t, s)

	// What the clipboard holds at Open stays where it is.
	wantNotCopied(t, b)
	for len(c.events) > 0 {
		if ev, ok := (<-c.events).(xproto.SelectionRequestEvent); ok {
			t.Fatalf("the backend asked for the text at Open: %v", ev)
		}
	}

	full := strings.Repeat("ü", maxCopiedBytes/2)
	c.copyText(window)
	c.answer(0, "Grüße, 世界 \U0001f44b")
	wantCopied(t, b, "Grüße, 世界 \U0001f44b")
	c.copyText(window)
	c.answer(0, full)
	wantCopied(t, b, full)
	c.copyText(window)
	c.answer(0, full+"x")
	wantNotCopied(t, b)
	c.copyText(window)
	c.answer(0)
	wantNotCopied(t, b)

	// In parts, the second of which begins inside a character.
	c.copyText(window)
	c.answer(7, "Gr\xc3", "\xbc", "ße")
	wantCopied(t, b, "Grüße")
	c.copyText(window)
	c.answer(1, full, "x", "y")
	wantNotCopied(t, b)
	c.copyText(window)
	c.answer(maxCopiedBytes+1, "never", "asked for")
	wantNotCopied(t, b)

	// The viewer's text, as another program pastes it.
	for _, text := range []string{"Schöne Grüße ✓", full} {
		must(t, b.SetClipboard(text))
		if kind, got := c.paste(window, "UTF8_STRING"); kind != c.atom("UTF8_STRING") || string(got) != text {
			t.Errorf("pasted %.40q of the type %d, want %.40q", got, kind, text)
		}
	}
	kind, targets := c.paste(window, "TARGETS")
	var offered []xproto.Atom
	for v := range slices.Chunk(targets, 4) {
		offered = append(offered, xproto.Atom(xgb.Get32(v)))
	}
	if want := []xproto.Atom{c.atom("TARGETS"), c.atom("TIMESTAMP"), c.atom("UTF8_STRING")}; kind != xproto.AtomAtom || !slices.Equal(offered, want) {
		t.Errorf("targets %v of the type %d, want %v", offered, kind, want)
	}
	if kind, since := c.paste(window, "TIMESTAMP"); kind != xproto.AtomInteger || len(since) != 4 || bytes.Equal(since, make([]byte, 4)) {
		t.Errorf("timestamp %v of the type %d", since, kind)
	}
	if _, got := c.paste(window, "image/png"); got != nil {
		t.Errorf("pasted a picture of %d bytes", len(got))
	}
	wantNotCopied(t, b)

	// A clipboard manager takes the viewer's text over, and then somebody
	// copies another one.
	c.copyText(window)
	c.answer(0, full)
	wantNotCopied(t, b)
	c.copyText(window)
	c.answer(0, "new")
	wantCopied(t, b, "new")
	if err := b.SetClipboard(strings.Repeat("x", 1<<20)); err == nil {
		t.Error("a text longer than a request is accepted")
	}
}

// TestClipboard_SlowOwner_Real checks that the viewer's text beats an older one
// that arrives after it, and that an owner that never answers holds up the next
// one only until its time is over.
func TestClipboard_SlowOwner_Real(t *testing.T) {
	s := startXvfb(t, 24)
	c := newClient(t, s)
	window := c.window(0, 0, 10, 10, 0, 0)
	b := mustOpen(t, s)

	c.copyText(window)
	for deadline := time.Now().Add(realWait); len(c.events) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("nobody asks for the text")
		}
	}
	must(t, b.SetClipboard("the viewer's"))
	c.answer(0, "the older one")
	wantNotCopied(t, b)

	c.copyText(window)
	waitEvent[xproto.SelectionRequestEvent](c)
	c.copyText(window)
	asked := time.Now()
	time.Sleep(transferTimeout - time.Second)
	c.answer(0, "the next one")
	wantCopied(t, b, "the next one")
	if waited := time.Since(asked); waited < transferTimeout-time.Second || waited > transferTimeout+time.Second {
		t.Errorf("the next text came after %v, want about %v", waited, transferTimeout)
	}
}
