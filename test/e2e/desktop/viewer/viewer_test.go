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
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/rtp"
	"github.com/pion/rtp/codecs"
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

// connect runs the node's side of the negotiation and waits for the channels.
func (n *node) connect() {
	n.t.Helper()
	n.send(map[string]any{"type": "ready", "protocol": 1, "ice_servers": []any{}, "paths": []string{"direct"}})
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
	n.must(pc.SetLocalDescription(offer))
	n.send(map[string]any{"type": "offer", "sdp": offer.SDP})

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

// startNode starts a viewer and a relay, attaches the viewer as "a" with the
// token, and returns the node's end and the base URL of the viewer.
func startNode(t *testing.T, token string) (*node, string) {
	t.Helper()
	control := newControl()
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
	deadline := time.Now().Add(waitLimit)
	for {
		var r report
		if err := json.Unmarshal([]byte(call(t, http.MethodGet, url, "", http.StatusOK)), &r); err != nil {
			t.Fatal(err)
		}
		if ok(r) {
			return r
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: the report stays at %+v", what, r)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestViewer_PlaysAStream(t *testing.T) {
	n, url := startNode(t, "the-token")
	if hello := n.read(); hello.Type != "hello" || hello.Protocol != 1 || hello.Token != "the-token" {
		t.Fatalf("the viewer opened with %+v", hello)
	}
	n.send(map[string]string{"type": "awaiting_approval"})
	n.connect()
	r := await(t, url, "connected", func(r report) bool { return r.State == stateConnected })
	if want := []string{"awaiting_approval", "ready", "offer", "connected"}; !slices.Equal(r.Messages, want) {
		t.Errorf("messages = %v, want %v", r.Messages, want)
	}
	if len(r.Candidates) == 0 {
		t.Error("the report names no candidate of the node")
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
	await(t, url, "the end", func(r report) bool { return r.State == stateEnded })
}

func TestViewer_ReportsAttachesWithoutAStream(t *testing.T) {
	t.Run("declined", func(t *testing.T) {
		n, url := startNode(t, "x")
		n.read()
		n.send(map[string]string{"type": "declined", "reason": "turned_off", "detail": "off"})
		n.must(n.conn.Close())
		r := await(t, url, "declined", func(r report) bool { return r.State != stateNegotiating })
		if r.State != stateDeclined || r.DeclineReason != "turned_off" || r.DeclineDetail != "off" {
			t.Errorf("report = %+v", r)
		}
	})
	t.Run("closed", func(t *testing.T) {
		n, url := startNode(t, "x")
		n.read()
		n.must(n.conn.Close())
		r := await(t, url, "failed", func(r report) bool { return r.State != stateNegotiating })
		if r.State != stateFailed || r.Error == "" {
			t.Errorf("report = %+v", r)
		}
	})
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
