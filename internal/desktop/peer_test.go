//go:build linux && (amd64 || arm64)

package desktop

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/interceptor"
	"github.com/pion/rtcp"
	"github.com/pion/rtp"
	"github.com/pion/rtp/codecs"
	"github.com/pion/webrtc/v4"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/nat"
)

// testWait bounds every wait on a condition. Only a failing test reaches it.
const testWait = 20 * time.Second

// ---------------------------------------------------------------------------
// A source and a viewer
// ---------------------------------------------------------------------------

// fakeSource is a Source that records its calls and yields what a test puts in
// its events.
type fakeSource struct {
	events chan Event
	// hang, when set, holds Input up until it is closed, as a session helper that
	// reads nothing does.
	hang chan struct{}

	mu    sync.Mutex
	calls []sourceCall
}

type sourceCall struct {
	what string
	at   time.Time
}

func newFakeSource() *fakeSource { return &fakeSource{events: make(chan Event)} }

func (s *fakeSource) record(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, sourceCall{fmt.Sprintf(format, args...), time.Now()})
}

func (s *fakeSource) Events() <-chan Event     { return s.events }
func (s *fakeSource) Start()                   { s.record("start") }
func (s *fakeSource) RequestKeyFrame()         { s.record("key frame") }
func (s *fakeSource) SetBitrate(kbps int)      { s.record("bitrate %d", kbps) }
func (s *fakeSource) SetClipboard(text string) { s.record("clipboard %s", text) }
func (s *fakeSource) Close() error             { s.record("close"); return nil }

func (s *fakeSource) Input(m InputMessage) {
	s.record("input %s", m.Encode())
	if s.hang != nil {
		<-s.hang
	}
}

// recorded returns the calls that start with prefix.
func (s *fakeSource) recorded(prefix string) []sourceCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []sourceCall
	for _, c := range s.calls {
		if strings.HasPrefix(c.what, prefix) {
			out = append(out, c)
		}
	}
	return out
}

// names returns the calls that start with prefix by name.
func (s *fakeSource) names(prefix string) []string {
	var out []string
	for _, c := range s.recorded(prefix) {
		out = append(out, c.what)
	}
	return out
}

// emit hands the stream an event.
func (s *fakeSource) emit(t *testing.T, e Event) {
	t.Helper()
	select {
	case s.events <- e:
	case <-time.After(testWait):
		t.Fatalf("the stream did not take %T", e)
	}
}

// eventually waits until ok holds.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(testWait); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// receive waits for a value of c.
func receive[T any](t *testing.T, what string, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(testWait):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

// nodeMessage is a message of the node, with the members a test has to tell from
// absent ones as pointers.
type nodeMessage struct {
	Type          string          `json:"type"`
	ICEServers    json.RawMessage `json:"ice_servers"`
	Paths         []string        `json:"paths"`
	SDP           string          `json:"sdp"`
	Candidate     string          `json:"candidate"`
	SDPMid        *string         `json:"sdp_mid"`
	SDPMLineIndex *uint16         `json:"sdp_mline_index"`
	Path          string          `json:"path"`
	Reason        string          `json:"reason"`
	Detail        string          `json:"detail"`
}

// viewerOptions are the ways a viewer of a test differs from a browser on the
// same host.
type viewerOptions struct {
	// settings changes the viewer's own WebRTC settings.
	settings func(*webrtc.SettingEngine)
	// media is the viewer's media engine, every codec pion knows when nil.
	media *webrtc.MediaEngine
	// candidates returns what the viewer sends in place of one candidate.
	candidates func(candidate string) []string
	// early are candidates the viewer sends before its answer.
	early []string
	// deaf keeps the viewer from taking the node's candidates.
	deaf bool
	// answers is how often the viewer sends its answer, once when 0.
	answers int
	// answer changes the answer the viewer sends, though not its own.
	answer func(sdp string) string
	// configuration is the viewer's peer connection's: its ICE servers and its
	// policy.
	configuration webrtc.Configuration
}

// feedbackCounter counts the transport-wide feedback a viewer sends.
type feedbackCounter struct{ count *atomic.Int32 }

func (f feedbackCounter) NewInterceptor(string) (interceptor.Interceptor, error) { return f, nil }

func (f feedbackCounter) BindRTCPWriter(writer interceptor.RTCPWriter) interceptor.RTCPWriter {
	return interceptor.RTCPWriterFunc(func(packets []rtcp.Packet, attributes interceptor.Attributes) (int, error) {
		for _, packet := range packets {
			if _, ok := packet.(*rtcp.TransportLayerCC); ok {
				f.count.Add(1)
			}
		}
		return writer.Write(packets, attributes)
	})
}

func (feedbackCounter) BindRTCPReader(reader interceptor.RTCPReader) interceptor.RTCPReader {
	return reader
}

func (feedbackCounter) BindLocalStream(_ *interceptor.StreamInfo, writer interceptor.RTPWriter) interceptor.RTPWriter {
	return writer
}

func (feedbackCounter) UnbindLocalStream(*interceptor.StreamInfo) {}

func (feedbackCounter) BindRemoteStream(_ *interceptor.StreamInfo, reader interceptor.RTPReader) interceptor.RTPReader {
	return reader
}

func (feedbackCounter) UnbindRemoteStream(*interceptor.StreamInfo) {}
func (feedbackCounter) Close() error                               { return nil }

// viewer is the viewer's end of a negotiation and its peer connection, built like
// a browser's: pion with all its codecs and interceptors.
type viewer struct {
	t    *testing.T
	opts viewerOptions
	conn net.Conn
	pc   *webrtc.PeerConnection
	read chan struct{} // closed when the node's end closed

	// messages holds every message of the node, in order.
	messages  chan nodeMessage
	channels  chan *webrtc.DataChannel
	control   chan string
	clipboard chan string
	track     chan *webrtc.TrackRemote
	// closed is closed when the viewer's connection is.
	closed chan struct{}
	// feedback counts the transport-wide feedback the viewer sent.
	feedback atomic.Int32

	writeMu sync.Mutex
}

// isLoopback keeps the loopback interface, whatever the platform calls it.
func isLoopback(name string) bool {
	iface, err := net.InterfaceByName(name)
	return err == nil && iface.Flags&net.FlagLoopback != 0
}

// loopbackNetwork connects over loopback. It reaches what the host's network
// does, and loopback.
var loopbackNetwork = network{keep: isLoopback, loopback: true, reach: func(ip net.IP) bool {
	return ip.IsLoopback() || reachable(ip, routeType)
}}

func newViewer(t *testing.T, conn net.Conn, opts viewerOptions) *viewer {
	t.Helper()
	v := &viewer{
		t:         t,
		opts:      opts,
		conn:      conn,
		read:      make(chan struct{}),
		messages:  make(chan nodeMessage, 256),
		channels:  make(chan *webrtc.DataChannel, 3),
		control:   make(chan string, 16),
		clipboard: make(chan string, 16),
		track:     make(chan *webrtc.TrackRemote, 1),
		closed:    make(chan struct{}),
	}
	var settings webrtc.SettingEngine
	settings.LoggerFactory = pionLogs{slog.New(slog.DiscardHandler)}
	settings.SetInterfaceFilter(isLoopback)
	settings.SetIncludeLoopbackCandidate(true)
	settings.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	if opts.settings != nil {
		opts.settings(&settings)
	}
	media := opts.media
	if media == nil {
		media = &webrtc.MediaEngine{}
		if err := media.RegisterDefaultCodecs(); err != nil {
			t.Fatalf("register the viewer's codecs: %v", err)
		}
	}
	// The first one registered sees what the others write.
	chain := &interceptor.Registry{}
	chain.Add(feedbackCounter{&v.feedback})
	if err := webrtc.RegisterDefaultInterceptors(media, chain); err != nil {
		t.Fatalf("register the viewer's interceptors: %v", err)
	}
	pc, err := webrtc.NewAPI(webrtc.WithSettingEngine(settings), webrtc.WithMediaEngine(media),
		webrtc.WithInterceptorRegistry(chain)).NewPeerConnection(opts.configuration)
	if err != nil {
		t.Fatalf("create the viewer's peer connection: %v", err)
	}
	v.pc = pc
	// pion may report the state twice.
	closed := sync.OnceFunc(func() { close(v.closed) })
	pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		if state == webrtc.PeerConnectionStateClosed {
			closed()
		}
	})
	pc.OnTrack(func(track *webrtc.TrackRemote, _ *webrtc.RTPReceiver) { v.track <- track })
	pc.OnDataChannel(func(channel *webrtc.DataChannel) {
		switch channel.Label() {
		case channelControl:
			channel.OnMessage(func(m webrtc.DataChannelMessage) { v.control <- string(m.Data) })
		case channelClipboard:
			channel.OnMessage(func(m webrtc.DataChannelMessage) { v.clipboard <- string(m.Data) })
		}
		channel.OnOpen(func() { v.channels <- channel })
	})
	go v.negotiate()
	t.Cleanup(v.close)
	return v
}

// close lets go of everything the viewer has. The negotiation ends first: until
// it has, a candidate of the node may still reach a peer connection that is
// closed, which refuses it.
func (v *viewer) close() {
	v.conn.Close()
	<-v.read
	if err := v.pc.GracefulClose(); err != nil {
		v.t.Errorf("close the viewer: %v", err)
	}
}

// send writes one message to the node. A node that is gone is no failure.
func (v *viewer) send(message map[string]any) {
	line, err := json.Marshal(message)
	if err != nil {
		v.t.Errorf("encode: %v", err)
		return
	}
	v.writeMu.Lock()
	defer v.writeMu.Unlock()
	_, _ = v.conn.Write(append(line, '\n'))
}

func (v *viewer) sendCandidate(candidate string) {
	v.send(map[string]any{"type": "candidate", "candidate": candidate, "sdp_mid": "0", "sdp_mline_index": 0})
}

// negotiate answers the node until its end closes.
func (v *viewer) negotiate() {
	defer close(v.read)
	lines := bufio.NewReaderSize(v.conn, MaxLineBytes)
	for {
		line, err := lines.ReadSlice('\n')
		if err != nil {
			return
		}
		var msg nodeMessage
		if err := json.Unmarshal(line, &msg); err != nil {
			v.t.Errorf("the node sent %q: %v", line, err)
			return
		}
		v.messages <- msg
		switch msg.Type {
		case messageOffer:
			v.answer(msg.SDP)
		case messageCandidate:
			if v.opts.deaf {
				continue
			}
			if err := v.pc.AddICECandidate(webrtc.ICECandidateInit{
				Candidate: msg.Candidate, SDPMid: msg.SDPMid, SDPMLineIndex: msg.SDPMLineIndex,
			}); err != nil {
				v.t.Errorf("the viewer refuses the candidate %q: %v", msg.Candidate, err)
			}
		}
	}
}

func (v *viewer) answer(offer string) {
	v.pc.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c == nil {
			v.send(map[string]any{"type": "candidate", "candidate": ""})
			return
		}
		candidates := []string{c.ToJSON().Candidate}
		if v.opts.candidates != nil {
			candidates = v.opts.candidates(candidates[0])
		}
		for _, candidate := range candidates {
			v.sendCandidate(candidate)
		}
	})
	for _, candidate := range v.opts.early {
		v.sendCandidate(candidate)
	}
	if err := v.pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: offer}); err != nil {
		v.t.Errorf("the viewer refuses the offer: %v", err)
		return
	}
	answer, err := v.pc.CreateAnswer(nil)
	if err != nil {
		v.t.Errorf("answer: %v", err)
		return
	}
	sent := answer.SDP
	if v.opts.answer != nil {
		sent = v.opts.answer(sent)
	}
	for range max(v.opts.answers, 1) {
		v.send(map[string]any{"type": "answer", "sdp": sent})
	}
	if err := v.pc.SetLocalDescription(answer); err != nil {
		v.t.Errorf("set the answer: %v", err)
	}
}

// channel returns the open channels by label.
func (v *viewer) openChannels() map[string]*webrtc.DataChannel {
	v.t.Helper()
	open := map[string]*webrtc.DataChannel{}
	for range 3 {
		channel := receive(v.t, "a data channel", v.channels)
		open[channel.Label()] = channel
	}
	return open
}

// attach is one attach of a test: a stream over loopback with both its ends.
type attach struct {
	stream   Stream
	src      *fakeSource
	viewer   *viewer
	channels map[string]*webrtc.DataChannel
	inputs   *atomic.Int32
	logs     *logBuffer
}

// newAttach connects a viewer and waits until its channels are open. It does not
// start the stream.
func newAttach(t *testing.T, opts viewerOptions) *attach {
	t.Helper()
	return newAttachWith(t, opts, StreamConfig{}, loopbackNetwork)
}

// newAttachWith is newAttach with the node's configuration cfg, whose input
// callback and logger it sets, over nw.
func newAttachWith(t *testing.T, opts viewerOptions, cfg StreamConfig, nw network) *attach {
	t.Helper()
	node, conn := net.Pipe()
	logger, logs := newTestLogger()
	a := &attach{src: newFakeSource(), viewer: newViewer(t, conn, opts), inputs: &atomic.Int32{}, logs: logs}
	cfg.OnInput = func() { a.inputs.Add(1) }
	cfg.Logger = logger
	connected, err := connect(t.Context(), NewNegotiation(node), a.src, cfg, nw)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	a.stream = connected
	t.Cleanup(func() { connected.End(api.TerminatedByPlexdClose) })
	// Connect returns once everything is up, the channels on its side included.
	s := connected.(*stream)
	if state := s.pc.ConnectionState(); state != webrtc.PeerConnectionStateConnected {
		t.Errorf("connected in the state %s", state)
	}
	for _, channel := range []*webrtc.DataChannel{s.control, s.input, s.clipboard} {
		if state := channel.ReadyState(); state != webrtc.DataChannelStateOpen {
			t.Errorf("connected with the channel %s %s", channel.Label(), state)
		}
	}
	a.channels = a.viewer.openChannels()
	return a
}

func (a *attach) sendText(t *testing.T, channel, text string) {
	t.Helper()
	if err := a.channels[channel].SendText(text); err != nil {
		t.Fatalf("send on %s: %v", channel, err)
	}
}

// ended waits until the stream ended and returns its detail.
func (a *attach) ended(t *testing.T) string {
	t.Helper()
	receive(t, "the end of the stream", a.stream.Done())
	return a.stream.Detail()
}

// vp9Frame returns a frame of size bytes that begins like one of the encoder: the
// payloader reads the header of every frame. The rest is random.
func vp9Frame(key bool, size int) []byte {
	// Frame marker, profile 0, and the bits for a shown inter frame.
	header := []byte{0x86}
	if key {
		// The same for a key frame, the sync code, BT.601 studio range, and 640
		// by 360 pixels.
		header = []byte{0x82, 0x49, 0x83, 0x42, 0x20, 0x27, 0xf0, 0x16, 0x70}
	}
	frame := make([]byte, size)
	random := rand.NewChaCha8([32]byte{byte(size)})
	_, _ = random.Read(frame)
	copy(frame, header)
	return frame
}

// videoFrame is a frame as the viewer put it together.
type videoFrame struct {
	data      []byte
	timestamp uint32
}

// frameReader puts the frames of a track together.
type frameReader struct {
	track *webrtc.TrackRemote
	// arrived, when set, sees each packet as it arrives.
	arrived func(*rtp.Packet)
	held    map[uint16]*rtp.Packet
	next    uint16
	begun   bool
}

// frame returns the next whole frame. A packet that overtook another waits.
func (r *frameReader) frame(t *testing.T) videoFrame {
	t.Helper()
	var frame videoFrame
	var packets int
	if err := r.track.SetReadDeadline(time.Now().Add(testWait)); err != nil {
		t.Fatalf("set the read deadline: %v", err)
	}
	for {
		packet := r.held[r.next]
		if packet == nil || !r.begun {
			received, _, err := r.track.ReadRTP()
			if err != nil {
				t.Fatalf("read the video after %d packets of a frame: %v", packets, err)
			}
			if r.arrived != nil {
				r.arrived(received)
			}
			if !r.begun {
				r.begun, r.next, r.held = true, received.SequenceNumber, map[uint16]*rtp.Packet{}
			}
			r.held[received.SequenceNumber] = received
			continue
		}
		delete(r.held, r.next)
		r.next++

		var vp9 codecs.VP9Packet
		payload, err := vp9.Unmarshal(packet.Payload)
		if err != nil {
			t.Fatalf("packet %d is not VP9: %v", packet.SequenceNumber, err)
		}
		if packets == 0 {
			frame.timestamp = packet.Timestamp
		} else if packet.Timestamp != frame.timestamp {
			t.Fatalf("packet %d of a frame has the timestamp %d, want %d", packets, packet.Timestamp, frame.timestamp)
		}
		packets++
		frame.data = append(frame.data, payload...)
		if packet.Marker {
			return frame
		}
	}
}

// ---------------------------------------------------------------------------
// The way to connected
// ---------------------------------------------------------------------------

func TestPeer_Connect(t *testing.T) {
	a := newAttach(t, viewerOptions{})

	for label, want := range map[string]string{channelControl: "", channelInput: "", channelClipboard: ""} {
		channel := a.channels[label]
		if channel == nil {
			t.Fatalf("no channel %q", label)
		}
		if !channel.Ordered() || channel.MaxRetransmits() != nil || channel.MaxPacketLifeTime() != nil || channel.Protocol() != want {
			t.Errorf("%s: ordered %v, retransmits %v, lifetime %v, protocol %q, want an ordered, reliable channel",
				label, channel.Ordered(), channel.MaxRetransmits(), channel.MaxPacketLifeTime(), channel.Protocol())
		}
	}

	// The viewer's answer came after the offer, so everything up to connected is
	// there once the channels are open on both ends.
	var types []string
	var offer string
	for {
		msg := receive(t, "connected", a.viewer.messages)
		if msg.Type != messageCandidate {
			types = append(types, msg.Type)
		}
		if msg.Type == messageOffer {
			offer = msg.SDP
		}
		if msg.Type == messageCandidate && len(types) < 2 {
			t.Error("a candidate came before the offer")
		}
		if msg.Type == messageConnected {
			if msg.Path != api.DesktopPathDirect {
				t.Errorf("connected over %q, want %q", msg.Path, api.DesktopPathDirect)
			}
			break
		}
	}
	if want := []string{messageReady, messageOffer, messageConnected}; !slices.Equal(types, want) {
		t.Errorf("messages = %v, want %v", types, want)
	}
	if path, relayNodeID := a.stream.Path(); path != api.DesktopPathDirect || relayNodeID != "" {
		t.Errorf("Path = %q, %q, want %q without a bridge", path, relayNodeID, api.DesktopPathDirect)
	}

	for _, want := range []string{
		"a=rtpmap:96 VP9/90000", "a=fmtp:96 profile-id=0", "a=sendonly",
		"a=rtcp-fb:96 nack\r", "a=rtcp-fb:96 nack pli\r", "a=rtcp-fb:96 ccm fir\r", "a=rtcp-fb:96 transport-cc\r",
		"a=max-message-size:262144\r",
	} {
		if !strings.Contains(offer, want) {
			t.Errorf("the offer has no %q:\n%s", want, offer)
		}
	}
	for part, want := range map[string]int{"m=": 2, "m=video": 1, "m=application": 1, "a=rtpmap:": 1, "a=candidate": 0} {
		if got := strings.Count(offer, part); got != want {
			t.Errorf("the offer has %d times %q, want %d:\n%s", got, part, want, offer)
		}
	}

	// Nothing is encoded before Start.
	if got := a.src.names(""); len(got) != 0 {
		t.Errorf("calls before Start = %q, want none", got)
	}
	a.stream.Start()
	if got, want := a.src.names(""), []string{"bitrate 2000", "start"}; !slices.Equal(got, want) {
		t.Errorf("calls after Start = %q, want %q", got, want)
	}
	if got := a.logs.lines("level=WARN"); len(got) != 0 {
		t.Errorf("warnings = %q, want none", got)
	}
	// pion's lines end up in the same log, and only at Debug.
	if all, debug := a.logs.lines("desktop: pion: "), a.logs.lines("desktop: pion: ", "level=DEBUG", "scope="); len(all) == 0 || len(all) != len(debug) {
		t.Errorf("%d lines of pion, %d of them at Debug with a scope, want all of them", len(all), len(debug))
	}
}

// TestPeer_ConnectedWaitsForAll pins what connected waits for: the connection
// and each of the three channels. On loopback they all come up within a moment
// of each other, so an attach would not notice one that is left out.
func TestPeer_ConnectedWaitsForAll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, _ := viewerEnd(t)
		logger, _ := newTestLogger()
		s, err := newStream(n, newFakeSource(), StreamConfig{Logger: logger}, nil, noNetwork)
		if err != nil {
			t.Fatalf("new stream: %v", err)
		}
		defer s.abandon()
		for i := range 3 {
			s.arrived()
			select {
			case <-s.up:
				t.Fatalf("up after %d of the connection and the three channels", i+1)
			default:
			}
		}
		s.arrived()
		select {
		case <-s.up:
		default:
			t.Fatal("not up after the connection and the three channels")
		}
	})
}

// deafViewer is the viewer's end of a negotiation that takes every message and
// sends what a test writes.
func deafViewer(t *testing.T, conn net.Conn) (messages <-chan nodeMessage) {
	t.Helper()
	out := make(chan nodeMessage, 64)
	go func() {
		defer close(out)
		lines := bufio.NewReaderSize(conn, MaxLineBytes)
		for {
			line, err := lines.ReadSlice('\n')
			if err != nil {
				return
			}
			var msg nodeMessage
			if err := json.Unmarshal(line, &msg); err != nil {
				t.Errorf("the node sent %q: %v", line, err)
			}
			out <- msg
		}
	}()
	return out
}

// noNetwork leaves no interface to gather from. It opens no socket, so a test can
// run on synctest's clock.
var noNetwork = network{keep: func(string) bool { return false }}

// TestPeer_GivesUp covers the ends of an attach before connected that need no
// viewer behind the negotiation. None of them may hang on a node without a
// candidate.
func TestPeer_GivesUp(t *testing.T) {
	errStopped := errors.New("a later attach took over")
	tests := []struct {
		name string
		// act runs once the node sent everything it has.
		act     func(viewer net.Conn, cancel context.CancelCauseFunc)
		want    error
		step    string
		after   time.Duration
		nClosed bool
	}{
		{name: "no answer", want: errConnectTimeout, step: "waiting for the answer", after: 30 * time.Second, nClosed: true},
		{name: "the viewer leaves", want: errViewerGone, step: "waiting for the answer",
			act: func(viewer net.Conn, _ context.CancelCauseFunc) { viewer.Close() }},
		{name: "the viewer breaks the contract", want: errLineNotJSON, step: "waiting for the answer",
			act: func(viewer net.Conn, _ context.CancelCauseFunc) { _, _ = io.WriteString(viewer, "not JSON\n") }},
		{name: "an answer that is no SDP", step: "answer",
			act: func(viewer net.Conn, _ context.CancelCauseFunc) {
				_, _ = io.WriteString(viewer, `{"type":"answer","sdp":"not SDP"}`+"\n")
			}},
		{name: "canceled", want: errStopped, step: "waiting for the answer", nClosed: true,
			act: func(_ net.Conn, cancel context.CancelCauseFunc) { cancel(errStopped) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n, conn := viewerEnd(t)
				messages := deafViewer(t, conn)
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				var types []string
				go func() {
					for msg := range messages {
						types = append(types, msg.Type)
						if msg.Type == messageCandidate && tt.act != nil {
							tt.act(conn, cancel)
						}
					}
				}()
				src := newFakeSource()
				logger, _ := newTestLogger()
				start := time.Now()

				stream, err := connect(ctx, n, src, StreamConfig{Logger: logger}, noNetwork)

				if stream != nil || err == nil {
					t.Fatalf("connect = %v, %v, want an error", stream, err)
				}
				if !strings.HasPrefix(err.Error(), "desktop: stream: "+tt.step+": ") || tt.want != nil && !errors.Is(err, tt.want) {
					t.Errorf("connect = %v, want %v at %q", err, tt.want, tt.step)
				}
				// None of them found no path: the viewer never answered.
				if errors.Is(err, ErrNoPath) {
					t.Errorf("connect = %v, want no %v", err, ErrNoPath)
				}
				if got := time.Since(start); got != tt.after {
					t.Errorf("connect returned after %v, want %v", got, tt.after)
				}
				synctest.Wait()
				// The node had no candidate and said so.
				if want := []string{messageReady, messageOffer, messageCandidate}; !slices.Equal(types, want) {
					t.Errorf("messages = %v, want %v", types, want)
				}
				if got := src.names(""); len(got) != 0 {
					t.Errorf("calls of the source = %q, want none: it is the caller's", got)
				}
				select {
				case <-n.closed:
					if !tt.nClosed {
						t.Error("the negotiation is closed, want it left to the caller")
					}
				default:
					if tt.nClosed {
						t.Error("the negotiation is open, though its time was up")
					}
				}
			})
		})
	}
}

// TestPeer_TimeoutCutsAWriteShort pins the bound against a viewer that reads
// nothing: the write of ready alone would wait for its own timeout.
func TestPeer_TimeoutCutsAWriteShort(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, _ := viewerEnd(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		logger, _ := newTestLogger()
		start := time.Now()
		_, err := connect(ctx, n, newFakeSource(), StreamConfig{Logger: logger}, noNetwork)
		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), ": ready: ") {
			t.Errorf("connect = %v, want %v at ready", err, context.DeadlineExceeded)
		}
		if got := time.Since(start); got != time.Second {
			t.Errorf("connect returned after %v, want 1s", got)
		}
	})
}

// TestWhenDone pins the stop of whenDone, with which Connect cuts the writes
// of the negotiation at its limit: once the limit started the cut, stop waits
// for it, so no cut lands on a decline that follows Connect; before the limit,
// stop keeps the cut from running at all.
func TestWhenDone(t *testing.T) {
	t.Run("started", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			release := make(chan struct{})
			var ran atomic.Bool
			stop := whenDone(ctx, func() {
				<-release
				ran.Store(true)
			})
			cancel()
			synctest.Wait()
			stopped := make(chan struct{})
			go func() {
				stop()
				close(stopped)
			}()
			synctest.Wait()
			select {
			case <-stopped:
				t.Fatal("stop returned while f still ran")
			default:
			}
			close(release)
			<-stopped
			if !ran.Load() {
				t.Error("f did not run to its end before stop returned")
			}
			stop()
		})
	})
	t.Run("stopped before", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			var ran atomic.Bool
			stop := whenDone(ctx, func() { ran.Store(true) })
			stop()
			cancel()
			synctest.Wait()
			if ran.Load() {
				t.Error("f ran after stop")
			}
			stop()
		})
	})
}

// TestPeer_LeavesBeforeConnected has a viewer that answered, so ICE runs, and
// left before the stream was up.
func TestPeer_LeavesBeforeConnected(t *testing.T) {
	node, conn := net.Pipe()
	// Without the viewer's address the node cannot reach it, and without the
	// node's the viewer does not call either.
	v := newViewer(t, conn, viewerOptions{
		settings:   func(s *webrtc.SettingEngine) { s.SetInterfaceFilter(func(string) bool { return false }) },
		candidates: func(string) []string { return nil },
	})
	go func() {
		for msg := range v.messages {
			if msg.Type == messageCandidate && msg.Candidate == "" {
				conn.Close()
				return
			}
		}
	}()
	src := newFakeSource()
	n := NewNegotiation(node)
	defer n.Close()
	logger, _ := newTestLogger()

	_, err := connect(t.Context(), n, src, StreamConfig{Logger: logger}, loopbackNetwork)

	// ICE was checking, but a viewer that left is told nothing.
	if !errors.Is(err, errViewerGone) || errors.Is(err, ErrNoPath) {
		t.Errorf("connect = %v, want %v and no %v", err, errViewerGone, ErrNoPath)
	}
	if got := src.names(""); len(got) != 0 {
		t.Errorf("calls of the source = %q, want none", got)
	}
}

// TestPeer_NeedsVideo has viewers that take no picture. Their channels would come
// up, over a stream whose frames go nowhere.
func TestPeer_NeedsVideo(t *testing.T) {
	vp8 := &webrtc.MediaEngine{}
	if err := vp8.RegisterCodec(webrtc.RTPCodecParameters{
		RTPCodecCapability: webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: 90000},
		PayloadType:        96,
	}, webrtc.RTPCodecTypeVideo); err != nil {
		t.Fatal(err)
	}
	// rewrite changes the answer by replacing each old text with its new one.
	rewrite := func(t *testing.T, oldNew ...string) func(string) string {
		return func(sdp string) string {
			for i := 0; i < len(oldNew); i += 2 {
				if !strings.Contains(sdp, oldNew[i]) {
					t.Errorf("the answer has no %q:\n%s", oldNew[i], sdp)
				}
				sdp = strings.Replace(sdp, oldNew[i], oldNew[i+1], 1)
			}
			return sdp
		}
	}
	tests := []struct {
		name string
		opts func(t *testing.T) viewerOptions
		want error
	}{
		// pion refuses an answer that keeps the section open without a codec of
		// the offer.
		{"no VP9", func(*testing.T) viewerOptions { return viewerOptions{media: vp8} }, webrtc.ErrUnsupportedCodec},
		// A browser rejects the section instead, and pion takes that.
		{"rejected and inactive", func(t *testing.T) viewerOptions {
			return viewerOptions{answer: rewrite(t, "m=video 9 ", "m=video 0 ", "a=recvonly", "a=inactive")}
		}, errNoVideo},
		{"rejected", func(t *testing.T) viewerOptions {
			return viewerOptions{answer: rewrite(t, "m=video 9 ", "m=video 0 ")}
		}, errNoVideo},
		{"inactive", func(t *testing.T) viewerOptions {
			return viewerOptions{answer: rewrite(t, "a=recvonly", "a=inactive")}
		}, errNoVideo},
		{"sends only", func(t *testing.T) viewerOptions {
			return viewerOptions{answer: rewrite(t, "a=recvonly", "a=sendonly")}
		}, errNoVideo},
		{"inactive for the whole session", func(t *testing.T) viewerOptions {
			return viewerOptions{answer: rewrite(t, "a=recvonly\r\n", "", "m=video ", "a=inactive\r\nm=video ")}
		}, errNoVideo},
		// The section's own direction comes first.
		{"inactive for the session but not the video", func(t *testing.T) viewerOptions {
			return viewerOptions{answer: rewrite(t, "m=video ", "a=inactive\r\nm=video ")}
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node, conn := net.Pipe()
			newViewer(t, conn, tt.opts(t))
			n := NewNegotiation(node)
			defer n.Close()
			logger, _ := newTestLogger()

			stream, err := connect(t.Context(), n, newFakeSource(), StreamConfig{Logger: logger}, loopbackNetwork)

			if stream != nil {
				stream.End(api.TerminatedByPlexdClose)
			}
			switch {
			case tt.want == nil && err != nil:
				t.Errorf("connect = %v, want a stream", err)
			case tt.want != nil && (!errors.Is(err, tt.want) || !strings.Contains(err.Error(), ": answer: ")):
				t.Errorf("connect = %v, want %v at the answer", err, tt.want)
			}
		})
	}
}

func TestNegotiate_ReadyServers(t *testing.T) {
	tests := []struct {
		name     string
		servers  []string
		relays   []Relay
		disabled bool // the direct path
		want     string
		paths    []string
		left     []string // what is left out, each with one line
	}{
		{name: "none", want: `[]`},
		{name: "two", servers: []string{"stun.example.org:3478", "192.0.2.7:19302"},
			want: `[{"urls":["stun:stun.example.org:3478"]},{"urls":["stun:192.0.2.7:19302"]}]`},
		{name: "IPv6", servers: []string{"[2001:db8::1]:3478"}, want: `[{"urls":["stun:[2001:db8::1]:3478"]}]`},
		{name: "bad ones among good ones",
			servers: []string{"bad entry", "a.example:3478", "2001:db8::1:3478", "b.example", "c.example:stun", "d.example:0",
				"e.example:65536", ":3478", "f g:3478", "stun:h.example:3478", "[fe80::1%eth0]:3478", "i.example?x:1", "z_1.Example:1"},
			want: `[{"urls":["stun:a.example:3478"]},{"urls":["stun:z_1.Example:1"]}]`,
			left: []string{"bad entry", "2001:db8::1:3478", "b.example", "c.example:stun", "d.example:0",
				"e.example:65536", ":3478", "f g:3478", "stun:h.example:3478", "[fe80::1%eth0]:3478", "i.example?x:1"}},
		{name: "only a bad one", servers: []string{"bad entry"}, want: `[]`, left: []string{"bad entry"}},
		// The bridges follow the STUN servers, the one of an unknown mesh address
		// as well.
		{name: "two bridges", servers: []string{"stun.example.org:3478", "bad entry"}, relays: testRelays,
			want:  `[{"urls":["stun:stun.example.org:3478"]},` + testRelayServers + `]`,
			paths: []string{api.DesktopPathDirect, api.DesktopPathRelay}, left: []string{"bad entry"}},
		// The viewer learns of the STUN servers without the direct path too.
		{name: "two bridges without the direct path", servers: []string{"stun.example.org:3478"}, relays: testRelays, disabled: true,
			want:  `[{"urls":["stun:stun.example.org:3478"]},` + testRelayServers + `]`,
			paths: []string{api.DesktopPathRelay}},
		{name: "a bridge alone", relays: testRelays[1:], want: `[` + testRelayServer2 + `]`,
			paths: []string{api.DesktopPathDirect, api.DesktopPathRelay}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n, conn := viewerEnd(t)
				messages := deafViewer(t, conn)
				logger, logs := newTestLogger()
				failed := make(chan error, 1)
				go func() {
					_, err := connect(t.Context(), n, newFakeSource(), StreamConfig{
						STUNServers: tt.servers, MeshAddr: nodeMeshAddr, Relays: tt.relays, DirectPathDisabled: tt.disabled,
						Logger: logger,
					}, memoryMesh(newMemoryConn(netip.AddrPortFrom(nodeMeshAddr, 40000))))
					failed <- err
				}()

				paths := tt.paths
				if paths == nil {
					paths = []string{api.DesktopPathDirect}
				}
				if msg := <-messages; msg.Type != messageReady || string(msg.ICEServers) != tt.want {
					t.Errorf("%s with ice_servers %s, want ready with %s", msg.Type,
						hideCredentials(string(msg.ICEServers), tt.relays), hideCredentials(tt.want, tt.relays))
				} else if !slices.Equal(msg.Paths, paths) {
					t.Errorf("paths = %q, want %q", msg.Paths, paths)
				}
				// pion takes the URLs as well, or there would be no offer.
				if msg := <-messages; msg.Type != messageOffer {
					t.Errorf("%s, want offer", msg.Type)
				}
				// The mesh socket's candidate comes with a relay offer alone.
				msg := <-messages
				if msg.Type == messageCandidate && msg.Candidate != "" && tt.relays != nil {
					if c := parseCandidate(t, msg.Candidate); c.address != nodeMeshAddr || c.port != 40000 {
						t.Errorf("candidate %+v, want the mesh socket's", c)
					}
					msg = <-messages
				}
				if msg.Type != messageCandidate || msg.Candidate != "" {
					t.Errorf("%s %q, want the end of the candidates", msg.Type, msg.Candidate)
				}
				conn.Close()
				if err := <-failed; !errors.Is(err, errViewerGone) {
					t.Errorf("connect = %v, want %v", err, errViewerGone)
				}
				lines := logs.lines("level=WARN")
				if len(lines) != len(tt.left) {
					t.Errorf("warnings = %q, want one for each of %q", lines, tt.left)
				}
				for i, server := range tt.left[:min(len(tt.left), len(lines))] {
					if !strings.Contains(lines[i], server) {
						t.Errorf("warning = %q, want it to name %q", lines[i], server)
					}
				}
			})
		})
	}
}

// ---------------------------------------------------------------------------
// Candidates
// ---------------------------------------------------------------------------

func TestPeer_CandidateFilter(t *testing.T) {
	t.Run("injected", func(t *testing.T) {
		const up = net.FlagUp | net.FlagBroadcast | net.FlagMulticast
		flags := map[string]net.Flags{
			"lo": net.FlagUp | net.FlagLoopback, "ens3": up, "wlan0": up, "docker0": up, "br-1a2b3c4d5e6f": up, "veth12ab": up,
			"plexd0": up, "wg-ua-1": net.FlagUp | net.FlagPointToPoint, "tun0": net.FlagUp | net.FlagPointToPoint,
		}
		keep := interfaceFilter("plexd0", func(name string) (net.Flags, error) {
			f, ok := flags[name]
			if !ok {
				return 0, errors.New("no such interface")
			}
			return f, nil
		})
		for name := range flags {
			if got, want := keep(name), name == "ens3" || name == "wlan0"; got != want {
				t.Errorf("keep(%q) = %v, want %v", name, got, want)
			}
		}
		if keep("gone0") {
			t.Error("keep kept an interface whose flags cannot be read")
		}
	})

	// The same over what pion gathers on the host the test runs on, whose Docker
	// bridge, tunnels and loopback are the interfaces to leave out.
	t.Run("gathered", func(t *testing.T) {
		allowed := func(iface net.Interface, meshInterface string) bool {
			return iface.Name != meshInterface && !nat.IsVirtualInterface(iface.Name) &&
				iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) == 0
		}
		owners := map[string][]net.Interface{}
		ifaces, err := net.Interfaces()
		if err != nil {
			t.Fatal(err)
		}
		for _, iface := range ifaces {
			addrs, err := iface.Addrs()
			if err != nil {
				t.Fatal(err)
			}
			for _, addr := range addrs {
				if ipnet, ok := addr.(*net.IPNet); ok {
					owners[ipnet.IP.String()] = append(owners[ipnet.IP.String()], iface)
				}
			}
		}
		// used returns the names of the interfaces the candidates belong to.
		used := func(meshInterface string) (names []string) {
			for _, candidate := range gather(t, meshInterface) {
				fields := strings.Fields(candidate)
				if len(fields) < 8 || fields[2] != "udp" || fields[7] != "host" {
					t.Errorf("candidate = %q, want a UDP host candidate", candidate)
					continue
				}
				i := slices.IndexFunc(owners[fields[4]], func(iface net.Interface) bool { return allowed(iface, meshInterface) })
				if i < 0 {
					t.Errorf("candidate = %q of %v, want none of those", candidate, owners[fields[4]])
					continue
				}
				names = append(names, owners[fields[4]][i].Name)
			}
			return names
		}
		names := used("")
		t.Logf("candidates of %v", names)
		if len(names) == 0 {
			if usable := slices.DeleteFunc(ifaces, func(iface net.Interface) bool {
				return iface.Flags&net.FlagUp == 0 || !allowed(iface, "") || !hasIPv4(iface)
			}); len(usable) > 0 {
				t.Errorf("no candidate, want one of %v", usable)
			}
			return
		}
		// One of them as the mesh interface is left out as well.
		if again := used(names[0]); slices.Contains(again, names[0]) {
			t.Errorf("candidates of %v, though %s is the mesh interface", again, names[0])
		}
	})
}

// hasIPv4 reports whether iface has an IPv4 address other hosts can reach.
func hasIPv4(iface net.Interface) bool {
	addrs, err := iface.Addrs()
	return err == nil && slices.ContainsFunc(addrs, func(addr net.Addr) bool {
		ipnet, ok := addr.(*net.IPNet)
		return ok && ipnet.IP.To4() != nil && ipnet.IP.IsGlobalUnicast()
	})
}

// gather returns the candidates an attach offers on this host.
func gather(t *testing.T, meshInterface string) (candidates []string) {
	t.Helper()
	node, conn := net.Pipe()
	messages := deafViewer(t, conn)
	n := NewNegotiation(node)
	defer n.Close()
	logger, _ := newTestLogger()
	failed := make(chan error, 1)
	go func() {
		_, err := Connect(t.Context(), n, newFakeSource(), StreamConfig{MeshInterface: meshInterface, Logger: logger})
		failed <- err
	}()
	for {
		msg := receive(t, "the end of the candidates", messages)
		if msg.Type != messageCandidate {
			continue
		}
		if msg.Candidate == "" {
			if msg.SDPMid != nil || msg.SDPMLineIndex != nil {
				t.Error("the end of the candidates names a media section, want none")
			}
			break
		}
		if msg.SDPMid == nil || *msg.SDPMid != "0" || msg.SDPMLineIndex == nil || *msg.SDPMLineIndex != 0 {
			t.Errorf("candidate = %+v, want it to name the first media section", msg)
		}
		candidates = append(candidates, msg.Candidate)
	}
	conn.Close()
	if err := receive(t, "connect", failed); !errors.Is(err, errViewerGone) {
		t.Errorf("connect = %v, want %v", err, errViewerGone)
	}
	return candidates
}

// TestPeer_ViewerAddresses has viewers that name an address of the node itself
// or of the hosts around it, as a token holder may who wants the node to send to
// a service that listens there for its own host or network alone.
func TestPeer_ViewerAddresses(t *testing.T) {
	t.Run("filter", func(t *testing.T) {
		// The kernel routes every address as unicast here, so what is refused is
		// refused before it is asked.
		unicast := func(net.IP) (int, error) { return unix.RTN_UNICAST, nil }
		for address, want := range map[string]bool{
			"127.0.0.1": false, "127.1.2.3": false, "::1": false, "::ffff:127.0.0.1": false,
			"0.0.0.0": false, "::": false, "::ffff:0.0.0.0": false,
			"224.0.0.251": false, "239.255.255.250": false, "ff02::fb": false, "ff05::1:3": false,
			"255.255.255.255": false, "::ffff:255.255.255.255": false,
			"192.0.2.7": true, "10.1.2.3": true, "100.64.0.1": true, "2001:db8::1": true, "fe80::1": true,
		} {
			ip := net.ParseIP(address)
			if got := reachable(ip, unicast); got != want {
				t.Errorf("reachable(%s) = %v, want %v", address, got, want)
			}
			if four := ip.To4(); four != nil {
				if got := reachable(four, unicast); got != want {
					t.Errorf("reachable(%s in four bytes) = %v, want %v", address, got, want)
				}
			}
		}
		if reachable(net.IP{127, 0, 1}, unicast) {
			t.Error("reachable took an address of three bytes")
		}
	})

	t.Run("types", func(t *testing.T) {
		types := map[netip.Addr]int{
			netip.MustParseAddr("192.168.1.255"): unix.RTN_BROADCAST,
			netip.MustParseAddr("192.168.1.0"):   unix.RTN_BROADCAST,
			netip.MustParseAddr("192.168.1.10"):  unix.RTN_LOCAL,
			netip.MustParseAddr("2001:db8::10"):  unix.RTN_LOCAL,
			netip.MustParseAddr("2001:db8::"):    unix.RTN_ANYCAST,
			netip.MustParseAddr("192.0.2.66"):    unix.RTN_BLACKHOLE,
		}
		typeOf := func(ip net.IP) (int, error) {
			addr, _ := netip.AddrFromSlice(ip)
			if addr.Is4In6() {
				t.Errorf("the kernel was asked about %s, want the IPv4 address", addr)
			}
			if routeType, ok := types[addr]; ok {
				return routeType, nil
			}
			return unix.RTN_UNICAST, nil
		}
		for address, want := range map[string]bool{
			"192.168.1.255": false, "::ffff:192.168.1.255": false, "192.168.1.0": false,
			"192.168.1.10": false, "2001:db8::10": false, "2001:db8::": false, "192.0.2.66": false,
			"192.168.1.254": true, "::ffff:192.168.1.254": true, "2001:db8::ffff": true,
		} {
			if got := reachable(net.ParseIP(address), typeOf); got != want {
				t.Errorf("reachable(%s) = %v, want %v", address, got, want)
			}
		}

		unasked := func(net.IP) (int, error) { return 0, errors.New("no netlink") }
		for _, address := range []string{"192.0.2.7", "2001:db8::1"} {
			if reachable(net.ParseIP(address), unasked) {
				t.Errorf("%s is reachable although the kernel could not be asked", address)
			}
		}
	})

	// The host's kernel: every address its local table routes to the host itself,
	// as a broadcast or as anycast is refused. On an older kernel the table holds
	// the first address of each network as a broadcast too.
	t.Run("kernel", func(t *testing.T) {
		reach := hostNetwork("plexd0").reach
		checked := 0
		for _, r := range localRoutes(t, nil) {
			// The kernel takes no route of a link without carrier when
			// ignore_routes_with_linkdown is set.
			if r.Dst == nil || r.Flags&unix.RTNH_F_LINKDOWN != 0 ||
				(r.Type != unix.RTN_LOCAL && r.Type != unix.RTN_BROADCAST && r.Type != unix.RTN_ANYCAST) {
				continue
			}
			checked++
			// An interface that went away since the list took its routes along.
			if reach(r.Dst.IP) && len(localRoutes(t, r.Dst)) > 0 {
				t.Errorf("reach(%s) = true, a route of type %d in the local table", r.Dst.IP, r.Type)
			}
		}
		if checked == 0 {
			t.Fatal("the local table holds no route to the host itself")
		}
		t.Logf("checked %d routes of the local table", checked)
	})

	// An address beside the host's own on one of its networks is another host's,
	// which the kernel routes as unicast.
	t.Run("unicast", func(t *testing.T) {
		reach := hostNetwork("plexd0").reach
		var special []netip.Prefix
		for _, r := range localRoutes(t, nil) {
			if r.Dst != nil && r.Type != unix.RTN_UNICAST {
				addr, _ := netip.AddrFromSlice(r.Dst.IP)
				ones, _ := r.Dst.Mask.Size()
				special = append(special, netip.PrefixFrom(addr.Unmap(), ones))
			}
		}
		ifaces, err := net.Interfaces()
		if err != nil {
			t.Fatal(err)
		}
		others := 0
		for _, iface := range ifaces {
			if iface.Flags&net.FlagRunning == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range addrs {
				n, ok := a.(*net.IPNet)
				if !ok || n.IP.To4() == nil {
					continue
				}
				addr, _ := netip.AddrFromSlice(n.IP.To4())
				ones, _ := n.Mask.Size()
				network := netip.PrefixFrom(addr, ones).Masked()
				for other := network.Addr().Next(); ones <= 29 && network.Contains(other); other = other.Next() {
					if slices.ContainsFunc(special, func(p netip.Prefix) bool { return p.Contains(other) }) {
						continue
					}
					others++
					if !reach(other.AsSlice()) {
						t.Errorf("reach(%s) = false, another host's address on %s of %s", other, network, iface.Name)
					}
					break
				}
			}
		}
		if others == 0 {
			t.Skip("no interface with carrier is on an IPv4 network of /29 or wider")
		}
		t.Logf("checked %d addresses of other hosts", others)
	})

	// The same on the wire: a node whose own candidates are on loopback would
	// call the service at once.
	t.Run("sent", func(t *testing.T) {
		service, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer service.Close()
		node, conn := net.Pipe()
		newViewer(t, conn, viewerOptions{
			early:      []string{fmt.Sprintf("candidate:1 1 udp 2130706431 127.0.0.1 %d typ host", service.LocalAddr().(*net.UDPAddr).Port)},
			candidates: func(string) []string { return nil },
			deaf:       true,
		})
		n := NewNegotiation(node)
		defer n.Close()
		logger, logs := newTestLogger()
		ctx, cancel := context.WithCancel(t.Context())
		failed := make(chan error, 1)
		go func() {
			_, err := connect(ctx, n, newFakeSource(), StreamConfig{Logger: logger},
				network{keep: isLoopback, loopback: true, reach: hostNetwork("").reach})
			failed <- err
		}()
		defer func() {
			cancel()
			if err := receive(t, "connect", failed); !errors.Is(err, context.Canceled) {
				t.Errorf("connect = %v, want %v", err, context.Canceled)
			}
		}()

		buf := make([]byte, 1500)
		for deadline := time.Now().Add(testWait); len(logs.lines("refused a candidate of the viewer", "address=127.0.0.1")) == 0; {
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for the candidate to be refused")
			}
			if err := service.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if size, from, err := service.ReadFrom(buf); err == nil {
				t.Fatalf("the node sent %d bytes from %v to the service the viewer named", size, from)
			}
		}
	})

	// The same for an address pion learns from a check that arrives: the node
	// would answer it where it came from. No check comes from the limited
	// broadcast address on the wire, so the node's socket makes it look so.
	t.Run("checked", func(t *testing.T) {
		socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		socketOfNode := &broadcastConn{PacketConn: socket}
		mux := webrtc.NewICEUDPMux(nil, socketOfNode)
		t.Cleanup(func() { _ = mux.Close() })
		node, conn := net.Pipe()
		// The viewer names no candidate, so the node learns of it from its checks
		// alone.
		newViewer(t, conn, viewerOptions{candidates: func(string) []string { return nil }})
		n := NewNegotiation(node)
		defer n.Close()
		logger, logs := newTestLogger()
		ctx, cancel := context.WithCancel(t.Context())
		failed := make(chan error, 1)
		go func() {
			_, err := connect(ctx, n, newFakeSource(), StreamConfig{Logger: logger},
				network{keep: isLoopback, loopback: true, reach: loopbackNetwork.reach, mux: mux})
			failed <- err
		}()
		defer func() {
			cancel()
			if err := receive(t, "connect", failed); !errors.Is(err, context.Canceled) {
				t.Errorf("connect = %v, want %v", err, context.Canceled)
			}
		}()

		eventually(t, "the address of a check to be refused", func() bool {
			if to := socketOfNode.sent.Load(); to != nil {
				t.Fatalf("the node sent to %v, where a check of the viewer came from", to)
			}
			return len(logs.lines("refused a candidate of the viewer", "address=255.255.255.255")) > 0
		})
	})
}

// localRoutes lists the routes of the kernel's local table, to dst alone when it
// is set. The kernel marks a dump interrupted when a route changes while it
// runs, as Docker's do here; the list is then taken again.
func localRoutes(t *testing.T, dst *net.IPNet) []netlink.Route {
	t.Helper()
	filter, mask := &netlink.Route{Table: unix.RT_TABLE_LOCAL}, netlink.RT_FILTER_TABLE
	if dst != nil {
		filter.Dst, mask = dst, mask|netlink.RT_FILTER_DST
	}
	for range 3 {
		routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, filter, mask)
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			if err != nil {
				t.Fatal(err)
			}
			return routes
		}
	}
	t.Fatal("the dump of the local table was interrupted three times")
	return nil
}

// broadcastConn is a UDP socket on which every packet seems to come from the
// limited broadcast address. It sends nothing there, and keeps the first address
// of that kind it was asked to send to.
type broadcastConn struct {
	net.PacketConn
	sent atomic.Pointer[net.UDPAddr]
}

func (c *broadcastConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if from, ok := addr.(*net.UDPAddr); ok {
		addr = &net.UDPAddr{IP: net.IPv4bcast, Port: from.Port}
	}
	return n, addr, err
}

func (c *broadcastConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if to, ok := addr.(*net.UDPAddr); ok && to.IP.Equal(net.IPv4bcast) {
		c.sent.CompareAndSwap(nil, to)
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

// TestPeer_HiddenAddress connects a viewer as a browser is without a permission:
// the only candidate it names is a .local one, and the node finds it through the
// viewer's own checks. Candidates that are no use at all do no harm either, nor
// does a second answer.
func TestPeer_HiddenAddress(t *testing.T) {
	const hidden = "candidate:1 1 udp 2113937151 4c9ee2b9-8c1f-4d3a-9c0e-5d6f7a8b9c0d.local 50000 typ host"
	useless := []string{"candidate:", "candidate:nonsense", "candidate:2 1 udp 1 not-an-address 1 typ host", hidden}
	a := newAttach(t, viewerOptions{
		early:      useless,
		candidates: func(string) []string { return useless },
		answers:    2,
	})
	if got := a.logs.lines("level=WARN"); len(got) != 0 {
		t.Errorf("warnings = %q, want none", got)
	}
	// pion asks no multicast question for the name.
	if got := a.logs.lines("scope=mdns"); len(got) != 0 {
		t.Errorf("log = %q, want no mDNS", got)
	}
	a.stream.Start()
	a.sendText(t, channelInput, `{"type":"key","code":"KeyA","pressed":true}`)
	eventually(t, "the key", func() bool { return len(a.src.recorded("input")) == 1 })
}

// TestPeer_EarlyCandidate has a viewer whose only candidate comes before its
// answer, and which calls nobody itself.
func TestPeer_EarlyCandidate(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := webrtc.NewICEUDPMux(nil, socket)
	t.Cleanup(func() { _ = mux.Close() })
	a := newAttach(t, viewerOptions{
		settings:   func(s *webrtc.SettingEngine) { s.SetICEUDPMux(mux) },
		early:      []string{fmt.Sprintf("candidate:1 1 udp 2130706431 127.0.0.1 %d typ host", socket.LocalAddr().(*net.UDPAddr).Port)},
		candidates: func(string) []string { return nil },
		deaf:       true,
	})
	if got := a.logs.lines("ignored a candidate"); len(got) != 0 {
		t.Errorf("log = %q, want no candidate to be refused", got)
	}
}

// TestPeer_LateCandidates pins what happens to the negotiation behind connected:
// it stays open for the viewer's last candidates and closes with the viewer.
func TestPeer_LateCandidates(t *testing.T) {
	t.Parallel()
	a := newAttach(t, viewerOptions{})
	for msg := receive(t, "connected", a.viewer.messages); msg.Type != messageConnected; {
		msg = receive(t, "connected", a.viewer.messages)
	}
	// An address in a network for documentation: nothing answers there.
	a.viewer.sendCandidate("candidate:9 1 udp 1 192.0.2.9 9 typ host")
	a.viewer.sendCandidate("candidate:malformed")
	eventually(t, "the late candidates", func() bool { return len(a.logs.lines("ignored a candidate")) == 1 })
	select {
	case <-a.viewer.read:
		t.Error("the node closed the negotiation at once")
	default:
	}
	start := time.Now()
	receive(t, "the node to close the negotiation", a.viewer.read)
	if waited := time.Since(start); waited > lateCandidateTimeout+2*time.Second {
		t.Errorf("the node closed the negotiation after %v, want at most %v", waited, lateCandidateTimeout)
	}
	select {
	case <-a.stream.Done():
		t.Errorf("the stream ended with its negotiation: %s", a.stream.Detail())
	default:
	}
}

// ---------------------------------------------------------------------------
// Video
// ---------------------------------------------------------------------------

func TestPeer_Frames(t *testing.T) {
	a := newAttach(t, viewerOptions{})
	a.stream.Start()

	// The clock of a host that is up for 400 days. The last two frames were
	// captured at the same time, as a key frame of a still screen may be.
	const up = 400 * 24 * time.Hour
	captured := []time.Duration{up, up + 33*time.Millisecond, up + 200*time.Millisecond, up + 10*time.Second, up + 10*time.Second}
	ticks := []uint32{0, 2970, 18000, 900000, 900001}
	sizes := []int{60000, 1, 1200, 25000, 9}

	var reader frameReader
	var first uint32
	for i := range captured {
		want := vp9Frame(i == 0 || i == 4, sizes[i])
		a.src.emit(t, FrameEvent{KeyFrame: i == 0 || i == 4, CaptureTime: captured[i], Data: want})
		if reader.track == nil {
			reader.track = receive(t, "the video track", a.viewer.track)
			if codec := reader.track.Codec(); codec.MimeType != webrtc.MimeTypeVP9 || codec.ClockRate != 90000 {
				t.Errorf("track = %+v, want VP9 at 90 kHz", codec)
			}
		}
		got := reader.frame(t)
		if !bytes.Equal(got.data, want) {
			t.Fatalf("frame %d: the viewer got %d bytes that differ from the %d the source sent", i, len(got.data), len(want))
		}
		if i == 0 {
			first = got.timestamp
		}
		if got.timestamp-first != ticks[i] {
			t.Errorf("frame %d: timestamp %d after the first, want %d", i, got.timestamp-first, ticks[i])
		}
	}
}

// TestPeer_KeyFrameNotPaced pins that a key frame leaves at once. A pacer at the
// estimate holds a key frame of 1080p, about 400 KB, back for a second at 2
// Mbit/s, though the encoder keeps to the bitrate on average.
//
// The burst of about 340 packets overflows the viewer's receive buffer on
// loopback, as it may on a real path, so the viewer gets part of the frame only
// after it asked for it again. It asks only for a packet a later one showed to
// be missing, so the screen goes on changing here: the frames behind the key
// frame show where its lost tail ended. A still screen sends no later frame,
// and the node relies on the viewer to ask for a key frame when a frame stays
// incomplete, as a browser does within its frame timeout.
//
// How long the viewer takes to get back what it lost depends on the path and
// on the load of the host, not on the node, so the bound is on the burst: it
// has left once its last packet or one of a later frame arrived.
func TestPeer_KeyFrameNotPaced(t *testing.T) {
	// pion's replay window of 64 packets would take a packet that comes again
	// behind more than 64 newer ones for a replay and drop it.
	a := newAttach(t, viewerOptions{settings: func(s *webrtc.SettingEngine) { s.SetSRTPReplayProtectionWindow(1024) }})
	a.stream.Start()
	start := time.Now()
	var first *rtp.Packet
	var left time.Duration
	reader := frameReader{arrived: func(packet *rtp.Packet) {
		if first == nil {
			first = packet
		}
		if left == 0 && (packet.Marker || packet.Timestamp != first.Timestamp) {
			left = time.Since(start)
		}
	}}
	key := vp9Frame(true, 400_000)
	a.src.emit(t, FrameEvent{KeyFrame: true, Data: key})
	stop := make(chan struct{})
	var screen sync.WaitGroup
	screen.Go(func() {
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for i := 1; ; i++ {
			select {
			case <-tick.C:
			case <-stop:
				return
			}
			select {
			case a.src.events <- FrameEvent{CaptureTime: time.Duration(i) * 20 * time.Millisecond, Data: vp9Frame(false, 100)}:
			case <-stop:
				return
			}
		}
	})
	defer screen.Wait()
	defer close(stop)
	reader.track = receive(t, "the video track", a.viewer.track)
	if got := reader.frame(t); !bytes.Equal(got.data, key) {
		t.Fatalf("the viewer got %d bytes that differ from the key frame", len(got.data))
	}
	t.Logf("the burst left after %v, the key frame was whole after %v", left, time.Since(start))
	if left > 500*time.Millisecond {
		t.Errorf("the key frame left after %v, want it at once", left)
	}
}

func TestRTPClock(t *testing.T) {
	var clock rtpClock
	for i, step := range []struct {
		at   time.Duration
		want uint32
	}{
		{5 * time.Second, 0},
		{5*time.Second + 11*time.Microsecond, 1}, // 0.99 ticks
		{5*time.Second + 11*time.Microsecond, 1},
		{5*time.Second + 33*time.Microsecond, 1}, // catches up: 2.97 ticks after 2
		{5*time.Second + time.Millisecond, 87},   // 90 after 3
		{4 * time.Second, 1},                     // a clock that goes back still rises
		{5*time.Second + 2*time.Millisecond, 89}, // 180 after 91
		{10 * time.Hour, math.MaxInt32},          // 3.2e9 ticks, past half the range
		{10*time.Hour + time.Second, 90000},
		{28 * time.Hour, math.MaxInt32},
		{29 * time.Hour, 324000000}, // nanoseconds times the rate overflow in between
	} {
		if got := clock.advance(step.at); got != step.want {
			t.Errorf("step %d: advance(%v) = %d, want %d", i, step.at, got, step.want)
		}
	}
}

// TestPeer_Feedback sends the two requests for a key frame and one for a lost
// packet as a viewer does.
func TestPeer_Feedback(t *testing.T) {
	// pion takes the packet it has already for a replay otherwise.
	a := newAttach(t, viewerOptions{settings: func(s *webrtc.SettingEngine) { s.DisableSRTPReplayProtection(true) }})
	a.stream.Start()
	a.src.emit(t, FrameEvent{KeyFrame: true, Data: vp9Frame(true, 500)})
	track := receive(t, "the video track", a.viewer.track)
	sent, _, err := track.ReadRTP()
	if err != nil {
		t.Fatal(err)
	}
	ssrc := uint32(track.SSRC())
	report := func(packets ...rtcp.Packet) {
		t.Helper()
		if err := a.viewer.pc.WriteRTCP(packets); err != nil {
			t.Fatalf("send a report: %v", err)
		}
	}

	report(&rtcp.TransportLayerNack{MediaSSRC: ssrc, Nacks: []rtcp.NackPair{{PacketID: sent.SequenceNumber}}})
	again, _, err := track.ReadRTP()
	if err != nil {
		t.Fatal(err)
	}
	if again.SequenceNumber != sent.SequenceNumber || !bytes.Equal(again.Payload, sent.Payload) {
		t.Errorf("packet %d came after a request for %d, want the same packet again", again.SequenceNumber, sent.SequenceNumber)
	}
	if got := a.src.recorded("key frame"); len(got) != 0 {
		t.Fatalf("a lost packet asked for a key frame")
	}

	// A report that makes no sense does not end the others: transport-wide
	// feedback about one packet, and nothing of it behind the header.
	report(&rtcp.RawPacket{0x8f, 205, 0, 4, 0, 0, 0, 1, byte(ssrc >> 24), byte(ssrc >> 16), byte(ssrc >> 8), byte(ssrc), 0, 0, 0, 1, 0, 0, 0, 0})
	report(&rtcp.PictureLossIndication{MediaSSRC: ssrc})
	eventually(t, "the key frame after a PLI", func() bool { return len(a.src.recorded("key frame")) == 1 })
	report(&rtcp.FullIntraRequest{MediaSSRC: ssrc, FIR: []rtcp.FIREntry{{SSRC: ssrc, SequenceNumber: 1}}})
	eventually(t, "the key frame after a FIR", func() bool { return len(a.src.recorded("key frame")) == 2 })
	calls := a.src.recorded("key frame")
	if got := a.logs.lines("ignored a report of the viewer"); len(got) != 1 {
		t.Errorf("log = %q, want one line for the report that makes no sense", got)
	}
	if gap := calls[1].at.Sub(calls[0].at); gap < keyFrameInterval {
		t.Errorf("the second key frame was asked for after %v, want at least %v", gap, keyFrameInterval)
	}
}

// startedStream returns a stream without a connection whose loops a test runs one
// by one.
func startedStream(src Source) *stream {
	return &stream{
		src:            src,
		keyFrameWanted: make(chan struct{}, 1),
		estimated:      make(chan struct{}, 1),
		done:           make(chan struct{}),
	}
}

func TestPeer_KeyFrameRate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := newFakeSource()
		s := startedStream(src)
		s.workers.Go(s.requestKeyFrames)
		start := time.Now()

		// Ten requests in 90 ms, then one that has a window for itself.
		for range 10 {
			signal(s.keyFrameWanted)
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(1400 * time.Millisecond)
		signal(s.keyFrameWanted)
		time.Sleep(time.Second)

		var at []time.Duration
		for _, call := range src.recorded("key frame") {
			at = append(at, call.at.Sub(start))
		}
		// The last of the ten is not lost: it is answered when the window ends.
		if want := []time.Duration{0, 500 * time.Millisecond, 1500 * time.Millisecond}; !slices.Equal(at, want) {
			t.Errorf("key frames at %v, want %v", at, want)
		}
		close(s.done)
		s.workers.Wait()
	})
}

// fakeEstimator is an estimate a test sets.
type fakeEstimator struct{ bits atomic.Int64 }

func (e *fakeEstimator) GetTargetBitrate() int { return int(e.bits.Load()) }

func TestPeer_Bitrate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := newFakeSource()
		s := startedStream(src)
		estimator := &fakeEstimator{}
		s.estimator = estimator
		s.workers.Go(s.followEstimate)
		for _, step := range []struct {
			kbps int
			want string
		}{
			{2100, ""}, {2199, ""}, {2200, "bitrate 2200"}, {2000, ""}, {1980, "bitrate 1980"},
			{310, "bitrate 310"}, {290, "bitrate 300"}, {100, ""}, {301, ""},
			{7900, "bitrate 7900"}, {7950, ""}, {8000, "bitrate 8000"}, {20000, ""}, {7300, ""}, {7200, "bitrate 7200"},
		} {
			before := len(src.recorded("bitrate"))
			estimator.bits.Store(int64(step.kbps) * 1000)
			signal(s.estimated)
			synctest.Wait()
			got := strings.Join(src.names("bitrate")[before:], ", ")
			if got != step.want {
				t.Errorf("an estimate of %d kbit/s: %q, want %q", step.kbps, got, step.want)
			}
		}
		close(s.done)
		s.workers.Wait()
	})
}

// TestPeer_EstimateMoves proves that the viewer's transport-wide feedback reaches
// the estimator and the estimate the source: on a fast path it climbs from where
// it starts.
func TestPeer_EstimateMoves(t *testing.T) {
	a := newAttach(t, viewerOptions{})
	a.stream.Start()
	stop := make(chan struct{})
	var feeder sync.WaitGroup
	feeder.Go(func() {
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for i := 0; ; i++ {
			select {
			case <-tick.C:
			case <-stop:
				return
			}
			select {
			case a.src.events <- FrameEvent{KeyFrame: i == 0, CaptureTime: time.Duration(i) * 20 * time.Millisecond, Data: vp9Frame(i == 0, 4000)}:
			case <-stop:
				return
			}
		}
	})
	defer feeder.Wait()
	defer close(stop)
	track := receive(t, "the video track", a.viewer.track)
	// Read the video until the viewer closes, or its interceptors see none of it.
	go func() {
		for {
			if _, _, err := track.ReadRTP(); err != nil {
				return
			}
		}
	}()
	eventually(t, "a second bitrate", func() bool { return len(a.src.recorded("bitrate")) > 1 })
	// The estimate would move without it as well, on the loss in the receiver
	// reports alone.
	if a.viewer.feedback.Load() == 0 {
		t.Error("the viewer sent no transport-wide feedback")
	}
	var kbps int
	if _, err := fmt.Sscanf(a.src.names("bitrate")[1], "bitrate %d", &kbps); err != nil || kbps < minBitrate || kbps > maxBitrate || kbps == startBitrate {
		t.Errorf("the second bitrate is %d, %v, want another one from %d to %d", kbps, err, minBitrate, maxBitrate)
	}
}

// ---------------------------------------------------------------------------
// Input and clipboard
// ---------------------------------------------------------------------------

func TestPeer_Input(t *testing.T) {
	a := newAttach(t, viewerOptions{})

	// What arrives before Start waits for it. It is the viewer's activity already.
	const key = `{"type":"key","code":"KeyA","pressed":true}`
	a.sendText(t, channelInput, key)
	a.sendText(t, channelClipboard, `{"type":"clipboard","text":"early"}`)
	eventually(t, "the activity", func() bool { return a.inputs.Load() == 2 })
	if got := a.src.names(""); len(got) != 0 {
		t.Errorf("calls before Start = %q, want none", got)
	}
	a.stream.Start()
	eventually(t, "both messages", func() bool { return len(a.src.recorded("input")) == 1 && len(a.src.recorded("clipboard")) == 1 })

	// Every message counts as activity, also one that is dropped.
	dropped := []string{"", "not JSON", `{"type":"key","code":"Nonsense","pressed":true}`, `{"type":"pointer_button","button":5,"pressed":true}`,
		`{"type":"pointer_move","x":1.5,"y":0}`}
	for _, message := range dropped {
		a.sendText(t, channelInput, message)
	}
	a.sendText(t, channelInput, `{"type":"pointer_move","x":0.5,"y":0.25}`)
	a.sendText(t, channelClipboard, `{"type":"other"}`)
	a.sendText(t, channelClipboard, `{"type":"clipboard","text":"Grüße"}`)
	// The node sends on control only, so a message there is no input.
	a.sendText(t, channelControl, key)

	eventually(t, "the last input", func() bool { return len(a.src.recorded("input")) == 2 })
	eventually(t, "the last clipboard", func() bool { return len(a.src.recorded("clipboard")) == 2 })
	if got, want := a.src.names("input"), []string{"input " + key, `input {"type":"pointer_move","x":0.5,"y":0.25}`}; !slices.Equal(got, want) {
		t.Errorf("input = %q, want %q", got, want)
	}
	if got, want := a.src.names("clipboard"), []string{"clipboard early", "clipboard Grüße"}; !slices.Equal(got, want) {
		t.Errorf("clipboard = %q, want %q", got, want)
	}
	if got, want := a.inputs.Load(), int32(2+len(dropped)+1+2); got != want {
		t.Errorf("activity = %d, want %d", got, want)
	}
}

func TestPeer_OversizedMessages(t *testing.T) {
	a := newAttach(t, viewerOptions{})
	a.stream.Start()
	const head, tail = `{"type":"clipboard","text":"`, `"}`
	text := func(size int) string { return strings.Repeat("x", size-len(head)-len(tail)) }

	a.sendText(t, channelClipboard, head+text(MaxChannelMessageBytes+1)+tail)
	a.sendText(t, channelClipboard, head+text(200000)+tail)
	a.sendText(t, channelInput, `{"type":"key","code":"KeyB","pressed":true,"pad":"`+strings.Repeat("x", 20000)+`"}`)
	// The channels work on, and the limit itself is allowed.
	a.sendText(t, channelClipboard, head+text(MaxChannelMessageBytes)+tail)
	a.sendText(t, channelInput, `{"type":"key","code":"KeyA","pressed":true}`)

	eventually(t, "the two messages within the limit", func() bool {
		return len(a.src.recorded("input")) == 1 && len(a.src.recorded("clipboard")) == 1
	})
	if got := a.src.names("input"); !strings.Contains(got[0], "KeyA") {
		t.Errorf("input = %q, want KeyA alone", got)
	}
	if got := a.src.names("clipboard")[0]; got != "clipboard "+text(MaxChannelMessageBytes) {
		t.Errorf("the clipboard got %d bytes, want the message at the limit", len(got))
	}
	if got := a.inputs.Load(); got != 5 {
		t.Errorf("activity = %d, want 5: a dropped message counts", got)
	}
	if got := a.logs.lines("level=WARN"); len(got) != 1 || !strings.Contains(got[0], "channel=clipboard bytes=16385 limit=16384") {
		t.Errorf("warnings = %q, want one for the first of them", got)
	}
}

func TestPeer_Clipboard(t *testing.T) {
	a := newAttach(t, viewerOptions{})
	a.stream.Start()
	message := func(text string) string {
		data, ok := EncodeClipboard(text)
		if !ok {
			t.Fatalf("%d bytes do not fit", len(text))
		}
		return string(data)
	}
	// Each step ends with a text that is sent, so one that should not have been
	// sent shows up before it.
	a.src.emit(t, ClipboardEvent{Text: "first"})
	if got := receive(t, "the first text", a.viewer.clipboard); got != message("first") {
		t.Errorf("the viewer got %s, want %s", got, message("first"))
	}

	a.sendText(t, channelClipboard, message("from the viewer"))
	eventually(t, "the viewer's text", func() bool { return len(a.src.recorded("clipboard")) == 1 })
	a.src.emit(t, ClipboardEvent{Text: "from the viewer"})
	a.src.emit(t, ClipboardEvent{Text: strings.Repeat("x", MaxChannelMessageBytes)})
	a.src.emit(t, ClipboardEvent{Text: "from the viewer"})
	a.src.emit(t, ClipboardEvent{Text: "<Grüße>\n"})
	if got := receive(t, "the second text", a.viewer.clipboard); got != message("<Grüße>\n") {
		t.Errorf("the viewer got %s, want %s: no echo, and no text over the limit", got, message("<Grüße>\n"))
	}

	// The viewer's clipboard holds another text now, so its own one is news.
	a.src.emit(t, ClipboardEvent{Text: "from the viewer"})
	if got := receive(t, "the viewer's own text", a.viewer.clipboard); got != message("from the viewer") {
		t.Errorf("the viewer got %s, want %s", got, message("from the viewer"))
	}
	// An empty text is a text.
	a.src.emit(t, ClipboardEvent{})
	if got := receive(t, "the empty text", a.viewer.clipboard); got != message("") {
		t.Errorf("the viewer got %s, want %s", got, message(""))
	}
}

// ---------------------------------------------------------------------------
// The end
// ---------------------------------------------------------------------------

func TestPeer_End(t *testing.T) {
	for _, reason := range []string{
		api.TerminatedByTTLExpired, api.TerminatedByIdleTimeout, api.TerminatedByOperatorRevoke, api.TerminatedByPlexdClose, EndedTakenOver,
	} {
		t.Run(reason, func(t *testing.T) {
			a := newAttach(t, viewerOptions{})
			a.stream.Start()
			a.src.emit(t, FrameEvent{KeyFrame: true, Data: vp9Frame(true, 3000)})

			start := time.Now()
			var both sync.WaitGroup
			for range 2 {
				both.Go(func() { a.stream.End(reason) })
			}
			both.Wait()
			if took := time.Since(start); took > endedTimeout+peerCloseTimeout {
				t.Errorf("End took %v", took)
			}

			if got, want := receive(t, "ended", a.viewer.control), `{"type":"ended","reason":"`+reason+`"}`; got != want {
				t.Errorf("control = %s, want %s", got, want)
			}
			receive(t, "the viewer's connection to close", a.viewer.closed)
			if got := a.src.names("close"); len(got) != 1 {
				t.Errorf("the source was closed %d times, want once", len(got))
			}
			if got := a.ended(t); !strings.Contains(got, reason) {
				t.Errorf("Detail = %q, want it to name %q", got, reason)
			}
			select {
			case <-a.viewer.read:
			case <-time.After(testWait):
				t.Error("the negotiation is still open")
			}
		})
	}
}

// TestPeer_EndsWithTheSource pins that the viewer learns of an end that began at
// the screen, too.
func TestPeer_EndsWithTheSource(t *testing.T) {
	tests := []struct {
		name string
		end  func(*testing.T, *fakeSource)
		want string
	}{
		{"with a reason", func(t *testing.T, s *fakeSource) { s.emit(t, EndedEvent{Detail: "another user signed in"}) }, "another user signed in"},
		{"without one", func(_ *testing.T, s *fakeSource) { close(s.events) }, "the screen ended"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := newAttach(t, viewerOptions{})
			a.stream.Start()
			tt.end(t, a.src)
			if got := a.ended(t); !strings.Contains(got, tt.want) {
				t.Errorf("Detail = %q, want it to contain %q", got, tt.want)
			}
			// The reason of a later End no longer counts.
			a.stream.End(api.TerminatedByTTLExpired)
			if got, want := receive(t, "ended", a.viewer.control), `{"type":"ended","reason":"plexd_close"}`; got != want {
				t.Errorf("control = %s, want %s", got, want)
			}
			if got := a.src.names("close"); len(got) != 1 {
				t.Errorf("the source was closed %d times, want once", len(got))
			}
		})
	}
}

// TestPeer_ViewerCloses pins that a viewer that closes ends the stream at once,
// and that the source is let go without an End: a key may still be down.
func TestPeer_ViewerCloses(t *testing.T) {
	for _, started := range []bool{true, false} {
		t.Run(fmt.Sprintf("started %v", started), func(t *testing.T) {
			a := newAttach(t, viewerOptions{})
			if started {
				a.stream.Start()
			}
			start := time.Now()
			if err := a.viewer.pc.Close(); err != nil {
				t.Fatal(err)
			}
			if got := a.ended(t); got != "the viewer closed the stream" {
				t.Errorf("Detail = %q", got)
			}
			if took := time.Since(start); took > iceDisconnectedTimeout {
				t.Errorf("the stream ended after %v, want at once", took)
			}
			eventually(t, "the source to close", func() bool { return len(a.src.recorded("close")) == 1 })
			a.stream.End(api.TerminatedByPlexdClose)
			a.stream.Start()
			a.stream.End(api.TerminatedByPlexdClose)
			if got := a.src.names("close"); len(got) != 1 {
				t.Errorf("the source was closed %d times, want once", len(got))
			}
		})
	}
}

// vanishingConn is a UDP socket whose host disappears: from then on nothing
// leaves it and nothing arrives.
type vanishingConn struct {
	net.PacketConn
	gone atomic.Bool
}

func (c *vanishingConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.gone.Load() {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *vanishingConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil || !c.gone.Load() {
			return n, addr, err
		}
	}
}

// TestPeer_ViewerGone has a viewer that vanishes without a word, as a killed
// process does. Nothing but ICE notices, so it takes the timeouts.
func TestPeer_ViewerGone(t *testing.T) {
	t.Parallel()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn := &vanishingConn{PacketConn: socket}
	mux := webrtc.NewICEUDPMux(nil, conn)
	t.Cleanup(func() { _ = mux.Close() })
	a := newAttach(t, viewerOptions{settings: func(s *webrtc.SettingEngine) { s.SetICEUDPMux(mux) }})
	a.stream.Start()
	a.sendText(t, channelInput, `{"type":"key","code":"KeyA","pressed":true}`)
	eventually(t, "the key", func() bool { return len(a.src.recorded("input")) == 1 })

	start := time.Now()
	conn.gone.Store(true)
	if got := a.ended(t); got != "the connection to the viewer failed" {
		t.Errorf("Detail = %q", got)
	}
	took := time.Since(start)
	// The viewer was heard last up to one keepalive before, and the state is
	// looked at once per keepalive.
	const timeouts = iceDisconnectedTimeout + iceFailedTimeout
	if took < timeouts-iceKeepaliveInterval-time.Second || took > timeouts+2*iceKeepaliveInterval {
		t.Errorf("the stream ended after %v, want about %v", took, timeouts)
	}
	eventually(t, "the source to close", func() bool { return len(a.src.recorded("close")) == 1 })
}

// TestPeer_EndWithoutTheViewer pins that End waits no longer than it may for a
// viewer that does not take its message.
func TestPeer_EndWithoutTheViewer(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn := &vanishingConn{PacketConn: socket}
	mux := webrtc.NewICEUDPMux(nil, conn)
	t.Cleanup(func() { _ = mux.Close() })
	a := newAttach(t, viewerOptions{settings: func(s *webrtc.SettingEngine) { s.SetICEUDPMux(mux) }})
	a.stream.Start()
	conn.gone.Store(true)

	start := time.Now()
	a.stream.End(api.TerminatedByTTLExpired)
	if took := time.Since(start); took < endedTimeout || took > endedTimeout+2*peerCloseTimeout {
		t.Errorf("End took %v, want %v for the message and at most %v to close", took, endedTimeout, peerCloseTimeout)
	}
	// The source did not wait for the viewer.
	if closed := a.src.recorded("close")[0].at.Sub(start); closed > endedTimeout/2 {
		t.Errorf("the source was closed after %v, want at once", closed)
	}
}

// slowConn delays what it sends by delay, in order.
type slowConn struct {
	net.PacketConn
	delay   time.Duration
	queue   chan slowPacket
	sending sync.WaitGroup
	close   sync.Once
}

type slowPacket struct {
	data []byte
	addr net.Addr
	due  time.Time
}

func newSlowConn(conn net.PacketConn, delay time.Duration) *slowConn {
	s := &slowConn{PacketConn: conn, delay: delay, queue: make(chan slowPacket, 4096)}
	s.sending.Go(func() {
		for packet := range s.queue {
			time.Sleep(time.Until(packet.due))
			_, _ = s.PacketConn.WriteTo(packet.data, packet.addr)
		}
	})
	return s
}

func (s *slowConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	s.queue <- slowPacket{bytes.Clone(p), addr, time.Now().Add(s.delay)}
	return len(p), nil
}

func (s *slowConn) Close() error {
	s.close.Do(func() {
		close(s.queue)
		s.sending.Wait()
	})
	return s.PacketConn.Close()
}

// TestPeer_EndOnASlowPath pins that End waits until the viewer has its message.
// The clipboard texts ahead of it fill the window of the association, so pion
// has not even sent it when End closes.
func TestPeer_EndOnASlowPath(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn := newSlowConn(socket, 100*time.Millisecond)
	mux := webrtc.NewICEUDPMux(nil, conn)
	t.Cleanup(func() { _ = mux.Close() })
	a := newAttach(t, viewerOptions{settings: func(s *webrtc.SettingEngine) { s.SetICEUDPMux(mux) }})
	a.stream.Start()
	for i := range 3 {
		a.src.emit(t, ClipboardEvent{Text: strings.Repeat(string(rune('a'+i)), 16000)})
	}

	a.stream.End(api.TerminatedByTTLExpired)
	if got, want := receive(t, "ended", a.viewer.control), `{"type":"ended","reason":"ttl_expired"}`; got != want {
		t.Errorf("control = %s, want %s", got, want)
	}
}

// TestPeer_EndWithAHangingSource pins that End waits no longer than it may for
// pion, whose graceful close waits for the message the source has not taken.
func TestPeer_EndWithAHangingSource(t *testing.T) {
	a := newAttach(t, viewerOptions{})
	a.src.hang = make(chan struct{})
	defer close(a.src.hang)
	a.stream.Start()
	a.sendText(t, channelInput, `{"type":"key","code":"KeyA","pressed":true}`)
	eventually(t, "the key", func() bool { return len(a.src.recorded("input")) == 1 })

	start := time.Now()
	a.stream.End(api.TerminatedByTTLExpired)
	if took := time.Since(start); took < peerCloseTimeout || took > endedTimeout+2*peerCloseTimeout {
		t.Errorf("End took %v, want at most %v for the message and %v to close", took, endedTimeout, peerCloseTimeout)
	}
	receive(t, "the viewer's connection to close", a.viewer.closed)
}
