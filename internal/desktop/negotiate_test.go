package desktop

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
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

// testRelays are two bridges of an offer as the contract's example has them:
// one with UDP and TLS URLs, one with a UDP URL alone.
var testRelays = []Relay{
	{
		NodeID:   "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1",
		URLs:     []string{"turn:203.0.113.50:3478?transport=udp", "turn:[2001:db8::50]:3478?transport=udp", "turns:relay.example.com:443?transport=tcp"},
		Username: "1:1797689600:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0",
		// The contract's test vector.
		Credential: "iigpBjTtX3jwsoTyo7W9QzTq+WVX46JabqXrXZQ6voI=",
	},
	{
		NodeID:     "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c2",
		URLs:       []string{"turn:198.51.100.7:3478?transport=udp"},
		Username:   "1:1797689600:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0",
		Credential: "c2Vjb25kIGJyaWRnZSdzIGNyZWRlbnRpYWwgICAgICA=",
	},
}

// The ice_servers entries of testRelays, as the viewer reads them.
const (
	testRelayServer1 = `{"urls":["turn:203.0.113.50:3478?transport=udp","turn:[2001:db8::50]:3478?transport=udp","turns:relay.example.com:443?transport=tcp"],` +
		`"username":"1:1797689600:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0","credential":"iigpBjTtX3jwsoTyo7W9QzTq+WVX46JabqXrXZQ6voI="}`
	testRelayServer2 = `{"urls":["turn:198.51.100.7:3478?transport=udp"],` +
		`"username":"1:1797689600:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0","credential":"c2Vjb25kIGJyaWRnZSdzIGNyZWRlbnRpYWwgICAgICA="}`
	testRelayServers = testRelayServer1 + "," + testRelayServer2
)

// hideCredentials replaces the credential of each of relays in s, so that no
// failure message shows one.
func hideCredentials(s string, relays []Relay) string {
	for _, r := range relays {
		if r.Credential != "" {
			s = strings.ReplaceAll(s, r.Credential, "<credential of "+r.NodeID+">")
		}
	}
	return s
}

// TestNegotiation_Messages compares the node's messages with the members the
// contract's "The negotiation" gives them (plexsphere/plexsphere@47ea9214), and
// "The relayed path" for ready and connected (plexsphere/plexsphere@22ca4725).
func TestNegotiation_Messages(t *testing.T) {
	stun := []string{"stun:a:3478", "stun:[::1]:3478"}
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
		{"declined without a path", func(n *Negotiation) error {
			return n.Decline(api.DesktopDeclineNoPath, api.DesktopNoPathNoCandidatePair)
		}, `{"type":"declined","reason":"no_path","detail":"no candidate pair connected"}`},
		{"ready", func(n *Negotiation) error { return n.ready(stun, nil, readyPaths(nil, false)) },
			`{"type":"ready","protocol":1,"ice_servers":[{"urls":["stun:a:3478"]},{"urls":["stun:[::1]:3478"]}],"paths":["direct"]}`},
		{"ready without servers", func(n *Negotiation) error { return n.ready(nil, nil, readyPaths(nil, false)) },
			`{"type":"ready","protocol":1,"ice_servers":[],"paths":["direct"]}`},
		// The STUN servers come first, then one TURN server per bridge.
		{"ready with relays", func(n *Negotiation) error { return n.ready(stun, testRelays, readyPaths(testRelays, false)) },
			`{"type":"ready","protocol":1,"ice_servers":[{"urls":["stun:a:3478"]},{"urls":["stun:[::1]:3478"]},` + testRelayServers + `],"paths":["direct","relay"]}`},
		{"ready with relays alone", func(n *Negotiation) error { return n.ready(nil, testRelays[:1], readyPaths(testRelays[:1], false)) },
			`{"type":"ready","protocol":1,"ice_servers":[` + testRelayServer1 + `],"paths":["direct","relay"]}`},
		{"ready on the relayed path alone", func(n *Negotiation) error { return n.ready(stun, testRelays, readyPaths(testRelays, true)) },
			`{"type":"ready","protocol":1,"ice_servers":[{"urls":["stun:a:3478"]},{"urls":["stun:[::1]:3478"]},` + testRelayServers + `],"paths":["relay"]}`},
		{"offer", func(n *Negotiation) error { return n.offer("v=0\r\n") }, `{"type":"offer","sdp":"v=0\r\n"}`},
		{"candidate", func(n *Negotiation) error { return n.candidate("candidate:1", new("0"), new(uint16(0))) },
			`{"type":"candidate","candidate":"candidate:1","sdp_mid":"0","sdp_mline_index":0}`},
		{"last candidate", func(n *Negotiation) error { return n.candidate("", nil, nil) },
			`{"type":"candidate","candidate":""}`},
		{"connected", func(n *Negotiation) error { return n.connected(api.DesktopPathDirect) }, `{"type":"connected","path":"direct"}`},
		{"connected over a relay", func(n *Negotiation) error { return n.connected(api.DesktopPathRelay) }, `{"type":"connected","path":"relay"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n, viewer := viewerEnd(t)
				sent := make(chan error, 1)
				go func() { sent <- tt.send(n) }()
				line, err := bufio.NewReader(viewer).ReadString('\n')
				if err != nil || line != tt.want+"\n" {
					t.Errorf("the viewer read %q, %v, want %q", hideCredentials(line, testRelays), err, hideCredentials(tt.want, testRelays))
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

	// A stream that found no path is declined after ready, once Connect cut its
	// writes at the limit.
	t.Run("decline after ready", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n, viewer := viewerEnd(t)
			lines := bufio.NewReader(viewer)
			go func() {
				if err := n.ready(nil, testRelays[:1], readyPaths(testRelays[:1], true)); err != nil {
					t.Errorf("ready: %v", err)
				}
			}()
			if line, err := lines.ReadString('\n'); err != nil || !strings.HasPrefix(line, `{"type":"ready"`) {
				t.Fatalf("the viewer read %q, %v, want ready", hideCredentials(line, testRelays), err)
			}
			n.cutWrites()
			if err := n.candidate("", nil, nil); !errors.Is(err, errWritesCut) {
				t.Errorf("candidate after the cut = %v, want %v", err, errWritesCut)
			}
			declined := make(chan error, 1)
			go func() { declined <- n.Decline(api.DesktopDeclineNoPath, api.DesktopNoPathNoCandidatePair) }()
			want := `{"type":"declined","reason":"no_path","detail":"no candidate pair connected"}` + "\n"
			if line, err := lines.ReadString('\n'); err != nil || line != want {
				t.Errorf("the viewer read %q, %v, want %q", line, err, want)
			}
			viewer.Close()
			if err := <-declined; err != nil {
				t.Errorf("Decline = %v", err)
			}
		})
	})
}

// TestRelay_KeepsTheCredentialOut pins that neither a log line nor fmt shows a
// relay's credential. slog's JSON handler marshals a slice of relays whole, so
// none is logged.
func TestRelay_KeepsTheCredentialOut(t *testing.T) {
	relays := slices.Clone(testRelays)
	relays[0].MeshAddr = netip.MustParseAddr("10.99.0.2")
	var text, json bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("relays", "relay", relays[0], "relays", relays)
	slog.New(slog.NewJSONHandler(&json, nil)).Info("relays", "relay", relays[0])
	printed := []string{
		text.String(),
		json.String(),
		fmt.Sprintf("%v %+v %s %#v", relays[0], relays[0], relays[0], relays[0]),
		fmt.Sprintf("%v %+v %#v", relays, relays, relays),
	}
	for _, out := range printed {
		for _, r := range relays {
			if strings.Contains(out, r.Credential) {
				t.Errorf("printed the credential of %s: %s", r.NodeID, hideCredentials(out, relays))
			}
		}
		if !strings.Contains(out, relays[0].NodeID) || !strings.Contains(out, "10.99.0.2") {
			t.Errorf("printed %s, want the node id and the mesh address", hideCredentials(out, relays))
		}
	}
}

// TestNegotiation_CutWrites pins what Connect's limit does to a viewer that
// reads nothing: the write under way ends at once, and the connection stays
// open for a Decline, which a viewer that reads after all still gets.
func TestNegotiation_CutWrites(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, viewer := viewerEnd(t)
		start := time.Now()
		sent := make(chan error, 1)
		go func() { sent <- n.offer("v=0\r\n") }()
		time.Sleep(time.Second)
		n.cutWrites()
		if err := <-sent; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("offer = %v, want %v", err, os.ErrDeadlineExceeded)
		}
		if got := time.Since(start); got != time.Second {
			t.Errorf("the write ended after %v, want 1s", got)
		}
		select {
		case <-n.closed:
			t.Fatal("cutWrites closed the negotiation")
		default:
		}

		declined := make(chan error, 1)
		go func() { declined <- n.Decline(api.DesktopDeclineNoPath, "") }()
		want := `{"type":"declined","reason":"no_path"}` + "\n"
		if line, err := bufio.NewReader(viewer).ReadString('\n'); err != nil || line != want {
			t.Errorf("the viewer read %q, %v, want %q", line, err, want)
		}
		viewer.Close()
		if err := <-declined; err != nil {
			t.Errorf("Decline = %v", err)
		}
		<-n.closed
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
