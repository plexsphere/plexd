package desktop

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// viewerEnd returns a Negotiation and the viewer's end of its connection. Call
// it inside a synctest bubble: both ends are closed and waited for there.
func viewerEnd(t *testing.T) (*Negotiation, net.Conn) {
	t.Helper()
	node, viewer := net.Pipe()
	n := NewNegotiation(node)
	t.Cleanup(func() {
		viewer.Close()
		n.Close()
		<-n.Gone()
	})
	return n, viewer
}

// write sends parts one Write after the other, as separate WebSocket messages
// arrive, and fails the test when the node does not take them all.
func write(t *testing.T, viewer net.Conn, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if _, err := io.WriteString(viewer, part); err != nil {
			t.Errorf("write to the node: %v", err)
			return
		}
	}
}

func TestLineReader(t *testing.T) {
	const hello = `{"type":"hello","protocol":1,"token":"tok"}` + "\n"
	padded := func(size int) string {
		const head, tail = `{"type":"hello","protocol":1,"token":"tok","pad":"`, "\"}\n"
		return head + strings.Repeat("x", size-len(head)-len(tail)) + tail
	}
	tests := []struct {
		name  string
		parts []string
	}{
		{"one message", []string{hello}},
		{"three messages", []string{hello[:7], hello[7:30], hello[30:]}},
		{"newline on its own", []string{strings.TrimSuffix(hello, "\n"), "\n"}},
		{"unknown type before hello", []string{`{"type":"later","protocol":"x"}` + "\n" + hello}},
		{"no type before hello", []string{"{}\n", `{"type":7}` + "\n", hello}},
		{"the longest line", []string{padded(MaxLineBytes)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n, viewer := viewerEnd(t)
				go write(t, viewer, tt.parts...)
				got, err := n.Hello(t.Context())
				if err != nil || got != (Hello{Protocol: 1, Token: "tok"}) {
					t.Errorf("Hello = %+v, %v, want protocol 1 and the token", got, err)
				}
			})
		})
	}
}

func TestNegotiate_HelloLimits(t *testing.T) {
	tests := []struct {
		name  string
		line  string
		want  error
		after time.Duration
	}{
		{"line too long", `{"type":"hello","pad":"` + strings.Repeat("x", MaxLineBytes) + `"}` + "\n", errLineTooLong, 0},
		{"no newline in sight", strings.Repeat("x", MaxLineBytes), errLineTooLong, 0},
		{"invalid JSON", `{"type":"hello",` + "\n", errLineNotJSON, 0},
		{"two objects on a line", "{} {}\n", errLineNotJSON, 0},
		{"not an object", `"hello"` + "\n", errLineNotJSON, 0},
		{"empty line", "\n", errLineNotJSON, 0},
		{"invalid UTF-8", "{\"type\":\"hello\",\"token\":\"\xff\"}\n", errLineNotJSON, 0},
		{"member of the wrong type", `{"type":"hello","protocol":"1"}` + "\n", errLineNotJSON, 0},
		{"another first message", `{"type":"answer","sdp":""}` + "\n", errFirstMessage, 0},
		{"silence", "", errNoHello, helloTimeout},
		{"half a line", `{"type":"hello"`, errNoHello, helloTimeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n, viewer := viewerEnd(t)
				go func() { _, _ = io.WriteString(viewer, tt.line) }()
				start := time.Now()
				_, err := n.Hello(t.Context())
				if !errors.Is(err, tt.want) {
					t.Errorf("Hello = %v, want %v", err, tt.want)
				}
				if got := time.Since(start); got != tt.after {
					t.Errorf("Hello returned after %v, want %v", got, tt.after)
				}
			})
		})
	}

	t.Run("viewer closes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n, viewer := viewerEnd(t)
			viewer.Close()
			if _, err := n.Hello(t.Context()); !errors.Is(err, errViewerGone) {
				t.Errorf("Hello = %v, want %v", err, errViewerGone)
			}
		})
	})
	t.Run("canceled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n, _ := viewerEnd(t)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := n.Hello(ctx); !errors.Is(err, context.Canceled) {
				t.Errorf("Hello = %v, want %v", err, context.Canceled)
			}
		})
	})
}

// TestNegotiation_Messages compares the node's messages with the members the
// contract's "The negotiation" gives them (plexsphere/plexsphere@47ea9214).
func TestNegotiation_Messages(t *testing.T) {
	tests := []struct {
		name string
		send func(*Negotiation) error
		want string
	}{
		{"awaiting_approval", (*Negotiation).AwaitingApproval, `{"type":"awaiting_approval"}`},
		{"declined", func(n *Negotiation) error { return n.Decline(api.DesktopDeclineScreenUnavailable, "no\nscreen") },
			`{"type":"declined","reason":"screen_unavailable","detail":"noscreen"}`},
		{"declined without detail", func(n *Negotiation) error { return n.Decline(api.DesktopDeclineTurnedOff, "") },
			`{"type":"declined","reason":"turned_off"}`},
		{"ready", func(n *Negotiation) error { return n.ready([]string{"stun:a:3478", "stun:[::1]:3478"}) },
			`{"type":"ready","protocol":1,"ice_servers":[{"urls":["stun:a:3478"]},{"urls":["stun:[::1]:3478"]}],"paths":["direct"]}`},
		{"ready without servers", func(n *Negotiation) error { return n.ready(nil) },
			`{"type":"ready","protocol":1,"ice_servers":[],"paths":["direct"]}`},
		{"offer", func(n *Negotiation) error { return n.offer("v=0\r\n") }, `{"type":"offer","sdp":"v=0\r\n"}`},
		{"candidate", func(n *Negotiation) error { return n.candidate("candidate:1", "0", 1) },
			`{"type":"candidate","candidate":"candidate:1","sdp_mid":"0","sdp_mline_index":1}`},
		{"last candidate", func(n *Negotiation) error { return n.candidate("", "", 0) },
			`{"type":"candidate","candidate":"","sdp_mid":"","sdp_mline_index":0}`},
		{"connected", (*Negotiation).connected, `{"type":"connected","path":"direct"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n, viewer := viewerEnd(t)
				sent := make(chan error, 1)
				go func() { sent <- tt.send(n) }()
				line, err := bufio.NewReader(viewer).ReadString('\n')
				if err != nil || line != tt.want+"\n" {
					t.Errorf("the viewer read %q, %v, want %q", line, err, tt.want)
				}
				if err := <-sent; err != nil {
					t.Errorf("send: %v", err)
				}
			})
		})
	}

	t.Run("a message over the limit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n, _ := viewerEnd(t)
			if err := n.offer(strings.Repeat("x", MaxLineBytes)); !errors.Is(err, errLineTooLong) {
				t.Errorf("offer = %v, want %v", err, errLineTooLong)
			}
		})
	})
}

// TestNegotiation_DeclineWaitsForTheViewer pins that the node gives its last
// message time to arrive: it closes when the viewer does, or after a second.
func TestNegotiation_DeclineWaitsForTheViewer(t *testing.T) {
	for _, closes := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			n, viewer := viewerEnd(t)
			// A candidate nobody waited for is read and dropped.
			write(t, viewer, `{"type":"candidate","candidate":""}`+"\n")
			done := make(chan time.Duration, 1)
			start := time.Now()
			go func() {
				_ = n.Decline(api.DesktopDeclineTurnedOff, "")
				done <- time.Since(start)
			}()
			r := bufio.NewReader(viewer)
			if _, err := r.ReadString('\n'); err != nil {
				t.Fatalf("read declined: %v", err)
			}
			want := lingerTimeout
			if closes {
				viewer.Close()
				want = 0
			}
			if got := <-done; got != want {
				t.Errorf("viewer closes = %v: Decline returned after %v, want %v", closes, got, want)
			}
			if !closes {
				if _, err := r.ReadByte(); err != io.EOF {
					t.Errorf("read after Decline = %v, want io.EOF", err)
				}
			}
		})
	}
}

// TestNegotiation_GoneWhileNobodyReads pins that a viewer that leaves is
// noticed while the node waits for something else.
func TestNegotiation_GoneWhileNobodyReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, viewer := viewerEnd(t)
		select {
		case <-n.Gone():
			t.Fatal("Gone is closed while the viewer is connected")
		default:
		}
		viewer.Close()
		<-n.Gone()
	})
}
