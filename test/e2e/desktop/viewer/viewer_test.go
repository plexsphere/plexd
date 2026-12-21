package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/rtp"
	"github.com/pion/rtp/codecs"
	"github.com/pion/turn/v5"
	"github.com/pion/webrtc/v4"
	"github.com/thesyncim/govpx"
)

func TestMain(m *testing.M) {
	includeLoopback = true
	os.Exit(m.Run())
}

// waitLimit bounds every wait for something that has to happen.
const waitLimit = 20 * time.Second

// node stands in for plexd on the far end of a relay.
type node struct {
	t    *testing.T
	conn net.Conn
	in   *bufio.Reader

	pc        *webrtc.PeerConnection
	track     *webrtc.TrackLocalStaticRTP
	packets   rtp.Packetizer
	control   *webrtc.DataChannel
	clipboard *webrtc.DataChannel
	// received are the messages of the viewer, each behind its channel's name.
	received chan string
	writeMu  sync.Mutex

	// heardMu guards heard, the candidate attributes the viewer trickled.
	heardMu sync.Mutex
	heard   []string
}

// viewerCandidates returns the candidate attributes the viewer trickled so far.
func (n *node) viewerCandidates() []string {
	n.heardMu.Lock()
	defer n.heardMu.Unlock()
	return slices.Clone(n.heard)
}

func (n *node) must(err error) {
	n.t.Helper()
	if err != nil {
		n.t.Fatal(err)
	}
}

func (n *node) send(v any) {
	n.t.Helper()
	line, err := json.Marshal(v)
	n.must(err)
	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	_, err = n.conn.Write(append(line, '\n'))
	n.must(err)
}

func (n *node) read() message {
	n.t.Helper()
	line, err := n.in.ReadBytes('\n')
	n.must(err)
	var m message
	n.must(json.Unmarshal(line, &m))
	return m
}

// connect runs the node's side of the negotiation, with iceServers as the
// ice_servers of its ready message, and waits for the channels.
func (n *node) connect(iceServers ...map[string]any) {
	n.t.Helper()
	if iceServers == nil {
		iceServers = []map[string]any{}
	}
	n.send(map[string]any{"type": "ready", "protocol": 1, "ice_servers": iceServers, "paths": []string{"direct"}})
	var settings webrtc.SettingEngine
	settings.SetIncludeLoopbackCandidate(true)
	settings.SetInterfaceFilter(func(name string) bool { return strings.HasPrefix(strings.ToLower(name), "lo") })
	settings.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	pc, err := webrtc.NewAPI(webrtc.WithSettingEngine(settings), webrtc.WithMediaEngine(vp9Only(n.t))).NewPeerConnection(webrtc.Configuration{})
	n.must(err)
	n.pc = pc
	n.t.Cleanup(func() { _ = pc.Close() })
	n.track, err = webrtc.NewTrackLocalStaticRTP(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP9, ClockRate: 90000, SDPFmtpLine: "profile-id=0"}, "screen", "desktop")
	n.must(err)
	_, err = pc.AddTransceiverFromTrack(n.track, webrtc.RTPTransceiverInit{Direction: webrtc.RTPTransceiverDirectionSendonly})
	n.must(err)
	n.packets = rtp.NewPacketizerWithOptions(1200, &codecs.VP9Payloader{}, rtp.NewRandomSequencer(), 90000)

	var open sync.WaitGroup
	channel := func(label string) *webrtc.DataChannel {
		c, err := pc.CreateDataChannel(label, nil)
		n.must(err)
		open.Add(1)
		c.OnOpen(open.Done)
		c.OnMessage(func(m webrtc.DataChannelMessage) { n.received <- label + " " + string(m.Data) })
		return c
	}
	n.control = channel("control")
	channel("input")
	n.clipboard = channel("clipboard")

	pc.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c == nil {
			n.send(map[string]any{"type": "candidate", "candidate": ""})
			return
		}
		init := c.ToJSON()
		n.send(map[string]any{"type": "candidate", "candidate": init.Candidate, "sdp_mid": init.SDPMid, "sdp_mline_index": init.SDPMLineIndex})
	})
	offer, err := pc.CreateOffer(nil)
	n.must(err)
	// The offer goes out before SetLocalDescription starts to gather, so no
	// candidate overtakes it, as none overtakes plexd's offer. The viewer
	// cannot add a candidate before it has the offer.
	n.send(map[string]any{"type": "offer", "sdp": offer.SDP})
	n.must(pc.SetLocalDescription(offer))

	answer := n.read()
	if answer.Type != "answer" {
		n.t.Fatalf("the viewer sent %q, want its answer first", answer.Type)
	}
	n.must(pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: answer.SDP}))
	go func() {
		for {
			line, err := n.in.ReadBytes('\n')
			if err != nil {
				return
			}
			var m message
			if json.Unmarshal(line, &m) == nil && m.Candidate != nil {
				if *m.Candidate != "" {
					n.heardMu.Lock()
					n.heard = append(n.heard, *m.Candidate)
					n.heardMu.Unlock()
				}
				_ = pc.AddICECandidate(webrtc.ICECandidateInit{Candidate: *m.Candidate, SDPMid: m.SDPMid, SDPMLineIndex: m.SDPMLineIndex})
			}
		}
	}()
	open.Wait()
	n.send(map[string]any{"type": "connected", "path": "direct"})
}

func vp9Only(t *testing.T) *webrtc.MediaEngine {
	t.Helper()
	var media webrtc.MediaEngine
	if err := media.RegisterCodec(webrtc.RTPCodecParameters{
		RTPCodecCapability: webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP9, ClockRate: 90000, SDPFmtpLine: "profile-id=0"},
		PayloadType:        96,
	}, webrtc.RTPCodecTypeVideo); err != nil {
		t.Fatal(err)
	}
	return &media
}

// show sends a key frame of w by h pixels whose left half is red and whose right
// half is blue, in BT.601 and studio range.
func (n *node) show(w, h int) {
	n.t.Helper()
	enc, err := govpx.NewVP9Encoder(govpx.VP9EncoderOptions{
		Width: w, Height: h, FPS: 30, TargetBitrateKbps: 2000, Deadline: govpx.DeadlineRealtime, CpuUsed: 8,
	})
	n.must(err)
	defer enc.Close()
	picture := image.NewYCbCr(image.Rect(0, 0, w, h), image.YCbCrSubsampleRatio420)
	for y := range h {
		for x := range w {
			luma, cb, cr := byte(82), byte(90), byte(240)
			if x >= w/2 {
				luma, cb, cr = 41, 240, 110
			}
			picture.Y[picture.YOffset(x, y)] = luma
			picture.Cb[picture.COffset(x, y)], picture.Cr[picture.COffset(x, y)] = cb, cr
		}
	}
	res, err := enc.EncodeIntoWithFlagsResult(picture, make([]byte, w*h*3+65536), govpx.EncodeForceKeyFrame)
	n.must(err)
	for _, p := range n.packets.Packetize(res.Data, 3000) {
		n.must(n.track.WriteRTP(p))
	}
}

// startNode starts a viewer with the ICE transport policy and a relay,
// attaches the viewer as "a" with the token, and returns the node's end and the
// base URL of the viewer.
func startNode(t *testing.T, token string, policy webrtc.ICETransportPolicy) (*node, string) {
	t.Helper()
	control := newControl(policy)
	api := httptest.NewServer(control.handler())
	t.Cleanup(func() {
		api.Close()
		for _, a := range control.attaches {
			a.close()
		}
	})
	relay, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	call(t, http.MethodPost, api.URL+"/a", fmt.Sprintf(`{"address":%q,"token":%q}`, relay.Addr(), token), http.StatusOK)
	conn, err := relay.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &node{t: t, conn: conn, in: bufio.NewReader(conn), received: make(chan string, 16)}, api.URL + "/a"
}

// call makes one request and returns the body of the answer.
func call(t *testing.T, method, url, body string, want int) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != want {
		t.Fatalf("%s %s = %d %s, want %d", method, url, res.StatusCode, data, want)
	}
	return string(data)
}

// await polls the report until ok holds.
func await(t *testing.T, url, what string, ok func(report) bool) report {
	t.Helper()
	r, _ := awaitMembers(t, url, what, ok)
	return r
}

// awaitMembers polls the report until ok holds, and returns it twice from the
// same answer: as a report, and as its members by their JSON names, which the
// suite's jq reads. The second pins those names, which a report decoded into a
// report would not.
func awaitMembers(t *testing.T, url, what string, ok func(report) bool) (report, map[string]any) {
	t.Helper()
	deadline := time.Now().Add(waitLimit)
	for {
		body := []byte(call(t, http.MethodGet, url, "", http.StatusOK))
		var r report
		if err := json.Unmarshal(body, &r); err != nil {
			t.Fatal(err)
		}
		if ok(r) {
			var members map[string]any
			if err := json.Unmarshal(body, &members); err != nil {
				t.Fatal(err)
			}
			return r, members
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: the report stays at %+v", what, r)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// pairMembers returns the selected pair as the JSON members the suite reads.
func pairMembers(s *selectedPair) map[string]any {
	end := func(e pairEnd) map[string]any {
		return map[string]any{"type": e.Type, "address": e.Address, "port": float64(e.Port)}
	}
	return map[string]any{"local": end(s.Local), "remote": end(s.Remote)}
}

func TestViewer_PlaysAStream(t *testing.T) {
	n, url := startNode(t, "the-token", webrtc.ICETransportPolicyAll)
	if hello := n.read(); hello.Type != "hello" || hello.Protocol != 1 || hello.Token != "the-token" {
		t.Fatalf("the viewer opened with %+v", hello)
	}
	n.send(map[string]string{"type": "awaiting_approval"})
	n.connect()
	r, members := awaitMembers(t, url, "connected", func(r report) bool { return r.State == stateConnected && r.Selected != nil })
	if want := []string{"awaiting_approval", "ready", "offer", "connected"}; !slices.Equal(r.Messages, want) {
		t.Errorf("messages = %v, want %v", r.Messages, want)
	}
	checkLoopbackHosts(t, r, members)
	// The node's end of the pair is one of its candidates, or the address a
	// check of it came from.
	selected := r.Selected
	if s := selected; s.Local.Type != "host" || s.Local.Address == "" || s.Local.Port == 0 ||
		!slices.Contains([]string{"host", "prflx"}, s.Remote.Type) || !slices.Contains(r.Candidates, s.Remote.Address) || s.Remote.Port == 0 {
		t.Errorf("the selected pair is %+v, want a host candidate of the viewer and one at a candidate of the node", *s)
	}
	if got, want := members["selected"], pairMembers(selected); !reflect.DeepEqual(got, want) {
		t.Errorf("selected = %v, want %v", got, want)
	}

	// A picture is there although no packet follows its last one.
	n.show(320, 240)
	r = await(t, url, "the first picture", func(r report) bool { return r.Frames == 1 })
	if r.Width != 320 || r.Height != 240 || r.KeyFrames != 1 {
		t.Errorf("after a key frame of 320x240: %+v", r.videoReport)
	}
	for x, want := range map[int][3]int{80: {254, 0, 0}, 240: {0, 0, 254}} {
		var red, green, blue int
		got := call(t, http.MethodGet, fmt.Sprintf("%s/pixel?x=%d&y=120", url, x), "", http.StatusOK)
		if _, err := fmt.Sscanf(got, "#%02x%02x%02x\n", &red, &green, &blue); err != nil {
			t.Fatalf("pixel = %q: %v", got, err)
		}
		for i, c := range []int{red, green, blue} {
			if c < want[i]-12 || c > want[i]+12 {
				t.Errorf("the colour at %d,120 is %q, want about %v", x, got, want)
				break
			}
		}
	}
	call(t, http.MethodGet, url+"/pixel?x=320&y=0", "", http.StatusConflict)
	shot, err := png.Decode(bytes.NewReader([]byte(call(t, http.MethodGet, url+"/picture", "", http.StatusOK))))
	if err != nil || shot.Bounds().Dx() != 320 || shot.Bounds().Dy() != 240 {
		t.Errorf("the picture is %v, %v, want a PNG of 320x240", shot, err)
	}

	// The screen changes its size without a new negotiation.
	n.show(400, 200)
	await(t, url, "the larger picture", func(r report) bool { return r.Frames == 2 && r.Width == 400 && r.Height == 200 })

	call(t, http.MethodPost, url+"/input", "{\"type\":\"key\"}\nnot json\n", http.StatusOK)
	call(t, http.MethodPost, url+"/clipboard", "<a> ü\n", http.StatusOK)
	got := []string{<-n.received, <-n.received, <-n.received}
	slices.Sort(got)
	if want := []string{`clipboard {"type":"clipboard","text":"<a> ü\n"}`, "input not json", `input {"type":"key"}`}; !slices.Equal(got, want) {
		t.Errorf("the node received %q, want %q", got, want)
	}

	n.must(n.clipboard.SendText(`{"type":"clipboard","text":"grün"}`))
	n.must(n.control.SendText(`{"type":"ended","reason":"taken_over"}`))
	r = await(t, url, "the node's texts", func(r report) bool { return len(r.Clipboard) == 1 && len(r.EndedReasons) == 1 })
	if r.Clipboard[0] != "grün" || r.EndedReasons[0] != "taken_over" {
		t.Errorf("clipboard %q, ended %q", r.Clipboard, r.EndedReasons)
	}
	n.must(n.pc.Close())
	_, members = awaitMembers(t, url, "the end", func(r report) bool { return r.State == stateEnded })
	// The pair stays in the report after the stream ended.
	if got, want := members["selected"], pairMembers(selected); !reflect.DeepEqual(got, want) {
		t.Errorf("after the end selected = %v, want %v", got, want)
	}
}

// checkLoopbackHosts checks that node_candidates names a host candidate for
// each of the report's candidates, in their order, and that each is on
// loopback, where the stand-in node gathers alone.
func checkLoopbackHosts(t *testing.T, r report, members map[string]any) {
	t.Helper()
	if len(r.Candidates) == 0 {
		t.Error("the report names no candidate of the node")
	}
	want := []any{}
	for _, address := range r.Candidates {
		if a, err := netip.ParseAddr(address); err != nil || !a.IsLoopback() {
			t.Errorf("the node's candidate at %q is not on loopback", address)
		}
		want = append(want, map[string]any{"type": "host", "address": address})
	}
	if got := members["node_candidates"]; !reflect.DeepEqual(got, want) {
		t.Errorf("node_candidates = %v, want %v", got, want)
	}
}

// checkNoStream checks the members of a report whose stream never came up: it
// has no selected pair, and node_candidates is empty rather than null.
func checkNoStream(t *testing.T, members map[string]any) {
	t.Helper()
	if s, ok := members["selected"]; ok {
		t.Errorf("selected = %v, want none without a stream", s)
	}
	if got := members["node_candidates"]; !reflect.DeepEqual(got, []any{}) {
		t.Errorf("node_candidates = %v, want []", got)
	}
}

func TestViewer_ReportsAttachesWithoutAStream(t *testing.T) {
	t.Run("declined", func(t *testing.T) {
		n, url := startNode(t, "x", webrtc.ICETransportPolicyAll)
		n.read()
		n.send(map[string]string{"type": "declined", "reason": "turned_off", "detail": "off"})
		n.must(n.conn.Close())
		r, members := awaitMembers(t, url, "declined", func(r report) bool { return r.State != stateNegotiating })
		if r.State != stateDeclined || r.DeclineReason != "turned_off" || r.DeclineDetail != "off" {
			t.Errorf("report = %+v", r)
		}
		checkNoStream(t, members)
	})
	t.Run("closed", func(t *testing.T) {
		n, url := startNode(t, "x", webrtc.ICETransportPolicyAll)
		n.read()
		n.must(n.conn.Close())
		r, members := awaitMembers(t, url, "failed", func(r report) bool { return r.State != stateNegotiating })
		if r.State != stateFailed || r.Error == "" {
			t.Errorf("report = %+v", r)
		}
		checkNoStream(t, members)
	})
}

func TestViewer_PassesTURNCredentials(t *testing.T) {
	stun := webrtc.ICEServer{URLs: []string{"stun:stun.example.org:3478"}}
	relayURLs := []string{"turn:203.0.113.7:3478?transport=udp", "turns:relay.example.org:443?transport=tcp"}
	for _, tc := range []struct {
		name    string
		servers string
		want    []webrtc.ICEServer
		// refused means that pion refuses the servers, as a browser does.
		refused bool
	}{
		{name: "none", servers: `[]`},
		{
			name:    "STUN without a username and a credential",
			servers: `[{"urls":["stun:stun.example.org:3478"]}]`,
			want:    []webrtc.ICEServer{stun},
		},
		{
			name: "STUN first, then a relay over UDP and TLS",
			servers: `[{"urls":["stun:stun.example.org:3478"]},
				{"urls":["turn:203.0.113.7:3478?transport=udp","turns:relay.example.org:443?transport=tcp"],
				"username":"1:1797689600:s:n","credential":"iigp+W="}]`,
			want: []webrtc.ICEServer{stun, {
				URLs: relayURLs, Username: "1:1797689600:s:n", Credential: "iigp+W=", CredentialType: webrtc.ICECredentialTypePassword,
			}},
		},
		{
			name:    "unknown members",
			servers: `[{"urls":["turn:203.0.113.7:3478?transport=udp"],"username":"u","credential":"c","priority":1}]`,
			want: []webrtc.ICEServer{{
				URLs: relayURLs[:1], Username: "u", Credential: "c", CredentialType: webrtc.ICECredentialTypePassword,
			}},
		},
		{
			name:    "a relay without a credential",
			servers: `[{"urls":["turn:203.0.113.7:3478?transport=udp"],"username":"u"}]`,
			want:    []webrtc.ICEServer{{URLs: relayURLs[:1], Username: "u"}},
			refused: true,
		},
		{
			name:    "a relay without a username",
			servers: `[{"urls":["turn:203.0.113.7:3478?transport=udp"],"credential":"c"}]`,
			want:    []webrtc.ICEServer{{URLs: relayURLs[:1], Credential: "c", CredentialType: webrtc.ICECredentialTypePassword}},
			refused: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ready := `{"type":"ready","protocol":1,"ice_servers":` + tc.servers + `,"paths":["direct","relay"]}`
			config, err := configuration([]byte(ready), webrtc.ICETransportPolicyAll)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(config.ICEServers, tc.want) {
				t.Errorf("ICE servers = %+v, want %+v", config.ICEServers, tc.want)
			}
			pc, err := newPeerConnection(config)
			if err == nil {
				_ = pc.Close()
			}
			if refused := err != nil; refused != tc.refused {
				t.Errorf("the peer connection: %v, want refused %v", err, tc.refused)
			}
		})
	}
}

func TestViewer_RelayOnlyPolicy(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want options
	}{
		{args: nil, want: options{listen: ":9000", policy: webrtc.ICETransportPolicyAll}},
		{args: []string{"-relay-only"}, want: options{listen: ":9000", policy: webrtc.ICETransportPolicyRelay}},
		{args: []string{"-listen", "127.0.0.1:9001", "-relay-only=false"}, want: options{listen: "127.0.0.1:9001", policy: webrtc.ICETransportPolicyAll}},
	} {
		got, err := parseFlags(tc.args)
		if err != nil || got != tc.want {
			t.Errorf("parseFlags(%q) = %+v, %v, want %+v", tc.args, got, err, tc.want)
		}
		config, err := configuration([]byte(`{"type":"ready","ice_servers":[]}`), got.policy)
		if err != nil || config.ICETransportPolicy != tc.want.policy {
			t.Errorf("with %q the configuration's policy is %s, %v, want %s", tc.args, config.ICETransportPolicy, err, tc.want.policy)
		}
	}
}

// startTURN starts a TURN server on loopback that admits username with
// credential under the realm plexsphere and relays from 127.0.0.1, and returns
// its address.
func startTURN(t *testing.T, username, credential string) netip.AddrPort {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, err := turn.NewServer(turn.ServerConfig{
		Realm: "plexsphere",
		AuthHandler: func(ra *turn.RequestAttributes) (string, []byte, bool) {
			if ra.Username != username {
				return "", nil, false
			}
			return username, turn.GenerateAuthKey(username, "plexsphere", credential), true
		},
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn:            conn,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{RelayAddress: net.IPv4(127, 0, 0, 1), Address: "127.0.0.1"},
		}},
	})
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

func TestViewer_RelaysThroughATURNServer(t *testing.T) {
	// A username and a credential of the contract's shape, with colons and
	// base64, which the viewer hands to pion as they are.
	const (
		username   = "1:1797689600:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0"
		credential = "iigpBjTtX3jwsoTyo7W9QzTq+WVX46JabqXrXZQ6voI="
	)
	server := startTURN(t, username, credential)
	n, url := startNode(t, "x", webrtc.ICETransportPolicyRelay)
	n.read()
	n.connect(map[string]any{"urls": []string{"turn:" + server.String() + "?transport=udp"}, "username": username, "credential": credential})
	r, members := awaitMembers(t, url, "connected", func(r report) bool { return r.State == stateConnected && r.Selected != nil })
	if s := r.Selected; s.Local.Type != "relay" || s.Local.Address != "127.0.0.1" || s.Local.Port == 0 || s.Local.Port == server.Port() ||
		!slices.Contains(r.Candidates, s.Remote.Address) || s.Remote.Port == 0 {
		t.Errorf("the selected pair is %+v, want a relay candidate of the viewer and one at a candidate of the node", *s)
	}
	if got, want := members["selected"], pairMembers(r.Selected); !reflect.DeepEqual(got, want) {
		t.Errorf("selected = %v, want %v", got, want)
	}
	// The relay policy is the viewer's alone: the node still trickles host
	// candidates.
	checkLoopbackHosts(t, r, members)
	heard := n.viewerCandidates()
	if len(heard) == 0 {
		t.Error("the viewer trickled no candidate")
	}
	for _, c := range heard {
		if candidateType(c) != "relay" {
			t.Errorf("the viewer trickled %q, want relay candidates alone", c)
		}
	}
	n.show(160, 120)
	await(t, url, "a picture through the relay", func(r report) bool { return r.Frames == 1 })
}

func TestCandidateType(t *testing.T) {
	for candidate, want := range map[string]string{
		"candidate:1 1 udp 2130706431 10.99.0.1 50000 typ host":                                 "host",
		"candidate:2 1 udp 1694498815 203.0.113.9 50001 typ srflx raddr 0.0.0.0 rport 50000":    "srflx",
		"candidate:3 1 udp 16777215 10.99.0.2 49152 typ relay raddr 192.0.2.4 rport 3478":       "relay",
		"candidate:4 1 udp 1862270975 10.99.0.2 49152 typ prflx raddr 0.0.0.0 rport 0 ufrag ab": "prflx",
		"candidate:5 1 udp 2130706431 10.99.0.1 50000":                                          "",
		"candidate:6 1 udp 2130706431 10.99.0.1 50000 type host":                                "",
		"": "",
	} {
		if got := candidateType(candidate); got != want {
			t.Errorf("candidateType(%q) = %q, want %q", candidate, got, want)
		}
	}
}

// packet returns the packet with number seq of a frame of one byte per packet.
func packet(seq uint16, first, last, key bool) *rtp.Packet {
	descriptor := byte(0)
	if first {
		descriptor |= 0x08
	}
	if last {
		descriptor |= 0x04
	}
	if !key {
		descriptor |= 0x40
	}
	return &rtp.Packet{Header: rtp.Header{SequenceNumber: seq, Marker: last}, Payload: []byte{descriptor, byte(seq)}}
}

func TestAssembler(t *testing.T) {
	now := time.Now()
	var a assembler
	var got []string
	add := func(at time.Time, packets ...*rtp.Packet) error {
		for _, p := range packets {
			complete, err := a.add(p, at)
			if err != nil {
				return err
			}
			for _, f := range complete {
				got = append(got, fmt.Sprintf("%v %v", f.key, f.data))
			}
		}
		return nil
	}
	// The stream is joined at the key frame, over the end of the numbers, with
	// one packet too late and one sent twice.
	err := add(now,
		packet(65533, true, true, false),
		packet(65534, true, false, true), packet(0, false, true, true), packet(65535, false, false, true), packet(65535, false, false, true),
		packet(1, true, true, false))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"true [254 255 0]", "false [1]"}; !slices.Equal(got, want) {
		t.Errorf("frames = %q, want %q", got, want)
	}

	if err := add(now, packet(3, true, true, false)); err != nil {
		t.Errorf("a gap is given up at once: %v", err)
	}
	if err := add(now.Add(maxWaitTime+time.Millisecond), packet(4, true, true, false)); err == nil {
		t.Error("a gap is waited for without an end")
	}
}
