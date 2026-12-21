package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/interceptor"
	"github.com/pion/webrtc/v4"
)

// dialTimeout bounds the connection to the relay, which is on the same network.
const dialTimeout = 10 * time.Second

// maxLineBytes is the contract's limit on one negotiation message.
const maxLineBytes = 65536

// The data channels of the contract.
const (
	channelControl   = "control"
	channelInput     = "input"
	channelClipboard = "clipboard"
)

// The states of an attach.
const (
	stateNegotiating = "negotiating"
	stateConnected   = "connected"
	// stateDeclined means the node answered declined.
	stateDeclined = "declined"
	// stateEnded means the stream was up and is not any more.
	stateEnded = "ended"
	// stateFailed means the stream never came up, and the node gave no reason.
	stateFailed = "failed"
)

// attachRequest is what the suite posts to start an attach. Token is sent as is,
// so the suite can send a bad one, and so is Protocol.
type attachRequest struct {
	Address  string `json:"address"`
	Token    string `json:"token"`
	Protocol int    `json:"protocol"`
}

// report is what the suite reads about an attach.
type report struct {
	State string `json:"state"`
	// Error says why an attach failed or a stream ended without a message.
	Error string `json:"error,omitempty"`
	// Messages are the types of the negotiation messages the node sent, in
	// order. A candidate is not among them.
	Messages []string `json:"messages"`
	// DeclineReason and DeclineDetail are those of the declined message.
	DeclineReason string `json:"decline_reason,omitempty"`
	DeclineDetail string `json:"decline_detail,omitempty"`
	// Ready is the node's ready message as it came.
	Ready json.RawMessage `json:"ready,omitempty"`
	// Candidates are the addresses of the node's ICE candidates.
	Candidates []string `json:"candidates"`
	// NodeCandidates are the type and address of each candidate the node
	// trickled, in the order they came.
	NodeCandidates []candidateReport `json:"node_candidates"`
	// Selected is the candidate pair ICE selected, read when the peer
	// connection connected. It stays after the stream ended.
	Selected *selectedPair `json:"selected,omitempty"`
	// EndedReasons are the reasons of the messages on the control channel.
	EndedReasons []string `json:"ended_reasons"`
	// Clipboard holds every text the node sent.
	Clipboard []string `json:"clipboard"`
	videoReport
}

// candidateReport is the type and the address of one candidate: host, srflx,
// prflx or relay.
type candidateReport struct {
	Type    string `json:"type"`
	Address string `json:"address"`
}

// pairEnd is one candidate of the selected pair.
type pairEnd struct {
	candidateReport
	Port uint16 `json:"port"`
}

// selectedPair is the candidate pair a stream runs on. Local is the viewer's
// candidate and Remote the node's. When the stream runs through a TURN
// server, Local is a relay candidate at the server's relayed address.
type selectedPair struct {
	Local  pairEnd `json:"local"`
	Remote pairEnd `json:"remote"`
}

// newPairEnd returns the type, address and port of a candidate of the pair.
func newPairEnd(c *webrtc.ICECandidate) pairEnd {
	return pairEnd{candidateReport: candidateReport{Type: c.Typ.String(), Address: c.Address}, Port: c.Port}
}

// message is a negotiation message of either side.
type message struct {
	Type          string  `json:"type"`
	Protocol      int     `json:"protocol,omitempty"`
	Token         string  `json:"token,omitempty"`
	Reason        string  `json:"reason,omitempty"`
	Detail        string  `json:"detail,omitempty"`
	SDP           string  `json:"sdp,omitempty"`
	Candidate     *string `json:"candidate,omitempty"`
	SDPMid        *string `json:"sdp_mid,omitempty"`
	SDPMLineIndex *uint16 `json:"sdp_mline_index,omitempty"`
}

// attach is one attach to a session and the stream that comes of it.
type attach struct {
	video *video
	// policy is the ICE transport policy of the peer connection.
	policy webrtc.ICETransportPolicy
	// closed is closed by close and ends run.
	closed    chan struct{}
	closeOnce sync.Once

	// writeMu keeps the lines of the negotiation apart.
	writeMu sync.Mutex

	mu       sync.Mutex
	conn     net.Conn
	pc       *webrtc.PeerConnection
	channels map[string]*webrtc.DataChannel
	seen     report
}

func newAttach(policy webrtc.ICETransportPolicy) *attach {
	return &attach{
		video:    newVideo(),
		policy:   policy,
		closed:   make(chan struct{}),
		channels: make(map[string]*webrtc.DataChannel),
		// Empty lists, so that the suite never compares with null.
		seen: report{
			State: stateNegotiating, Messages: []string{}, Candidates: []string{},
			NodeCandidates: []candidateReport{}, EndedReasons: []string{}, Clipboard: []string{},
		},
	}
}

func (a *attach) report() report {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.seen
	r.Messages = slices.Clone(r.Messages)
	r.Candidates = slices.Clone(r.Candidates)
	r.NodeCandidates = slices.Clone(r.NodeCandidates)
	r.EndedReasons = slices.Clone(r.EndedReasons)
	r.Clipboard = slices.Clone(r.Clipboard)
	r.videoReport = a.video.report()
	return r
}

// run negotiates until the node closes the negotiation, and leaves the stream
// running behind it.
func (a *attach) run(request attachRequest) {
	err := a.negotiate(request)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.seen.State != stateNegotiating {
		// The node may close the negotiation once the stream is up, and after it
		// declined.
		return
	}
	a.seen.State, a.seen.Error = stateFailed, err.Error()
	log.Printf("attach failed: %v", err)
}

// negotiate returns when the connection ends, which is always an error.
func (a *attach) negotiate(request attachRequest) error {
	conn, err := net.DialTimeout("tcp", request.Address, dialTimeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	a.mu.Lock()
	a.conn = conn
	a.mu.Unlock()
	select {
	case <-a.closed:
		return errors.New("closed by the suite")
	default:
	}
	if err := a.write(message{Type: "hello", Protocol: request.Protocol, Token: request.Token}); err != nil {
		return err
	}
	r := bufio.NewReaderSize(conn, maxLineBytes)
	for {
		line, err := r.ReadSlice('\n')
		if err != nil {
			return fmt.Errorf("the negotiation ended: %w", err)
		}
		if err := a.take(line); err != nil {
			return err
		}
	}
}

// take handles one message of the node.
func (a *attach) take(line []byte) error {
	var m message
	if err := json.Unmarshal(line, &m); err != nil {
		return fmt.Errorf("the node sent a line that is no message: %w", err)
	}
	if m.Type != "candidate" {
		log.Printf("node: %s", m.Type)
		a.mu.Lock()
		a.seen.Messages = append(a.seen.Messages, m.Type)
		a.mu.Unlock()
	}
	switch m.Type {
	case "declined":
		a.mu.Lock()
		a.seen.State, a.seen.DeclineReason, a.seen.DeclineDetail = stateDeclined, m.Reason, m.Detail
		a.mu.Unlock()
	case "ready":
		a.mu.Lock()
		a.seen.Ready = bytes.Clone(bytes.TrimSpace(line))
		a.mu.Unlock()
		return a.prepare(line)
	case "offer":
		return a.answer(m.SDP)
	case "candidate":
		return a.addCandidate(m)
	case "connected":
		a.mu.Lock()
		// A short stream can have ended already.
		if a.seen.State == stateNegotiating {
			a.seen.State = stateConnected
		}
		a.mu.Unlock()
	}
	return nil
}

// prepare creates the peer connection with the servers of the ready message.
func (a *attach) prepare(ready []byte) error {
	config, err := configuration(ready, a.policy)
	if err != nil {
		return err
	}
	pc, err := newPeerConnection(config)
	if err != nil {
		return err
	}
	pc.OnICECandidate(a.sendCandidate)
	pc.OnTrack(func(track *webrtc.TrackRemote, _ *webrtc.RTPReceiver) { a.video.receive(pc, track) })
	pc.OnDataChannel(a.addChannel)
	pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		log.Printf("peer connection: %s", state)
		switch state {
		case webrtc.PeerConnectionStateConnected:
			a.noteSelectedPair(pc)
		case webrtc.PeerConnectionStateFailed, webrtc.PeerConnectionStateClosed:
			a.end("the peer connection is " + state.String())
		}
	})
	a.mu.Lock()
	a.pc = pc
	a.mu.Unlock()
	return nil
}

// configuration returns the configuration of the peer connection for a ready
// message: one ICE server per entry of its ice_servers, with the entry's
// username and credential, and the ICE transport policy of the viewer.
func configuration(ready []byte, policy webrtc.ICETransportPolicy) (webrtc.Configuration, error) {
	var servers struct {
		ICEServers []struct {
			URLs     []string `json:"urls"`
			Username string   `json:"username"`
			// Credential is nil when the entry has none, as a browser's
			// RTCIceServer leaves it undefined.
			Credential *string `json:"credential"`
		} `json:"ice_servers"`
	}
	if err := json.Unmarshal(ready, &servers); err != nil {
		return webrtc.Configuration{}, err
	}
	config := webrtc.Configuration{ICETransportPolicy: policy}
	for _, s := range servers.ICEServers {
		server := webrtc.ICEServer{URLs: s.URLs, Username: s.Username}
		// The contract's credential is a password. pion checks the entry as a
		// browser does: a turn: or turns: URL without a username or without a
		// credential fails the peer connection.
		if s.Credential != nil {
			server.Credential, server.CredentialType = *s.Credential, webrtc.ICECredentialTypePassword
		}
		config.ICEServers = append(config.ICEServers, server)
	}
	return config, nil
}

// noteSelectedPair keeps the candidate pair ICE selected for the report.
func (a *attach) noteSelectedPair(pc *webrtc.PeerConnection) {
	pair, err := pc.SCTP().Transport().ICETransport().GetSelectedCandidatePair()
	if err != nil || pair == nil {
		log.Printf("the selected candidate pair is unknown: %v", err)
		return
	}
	log.Printf("selected candidate pair: %s", pair)
	selected := &selectedPair{Local: newPairEnd(pair.Local), Remote: newPairEnd(pair.Remote)}
	a.mu.Lock()
	a.seen.Selected = selected
	a.mu.Unlock()
}

// newPeerConnection returns a connection that receives VP9 and nothing else, as
// the contract's picture is.
func newPeerConnection(config webrtc.Configuration) (*webrtc.PeerConnection, error) {
	var settings webrtc.SettingEngine
	settings.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4, webrtc.NetworkTypeUDP6})
	settings.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	settings.SetIncludeLoopbackCandidate(includeLoopback)
	var media webrtc.MediaEngine
	if err := media.RegisterCodec(webrtc.RTPCodecParameters{
		RTPCodecCapability: webrtc.RTPCodecCapability{
			MimeType: webrtc.MimeTypeVP9, ClockRate: 90000, SDPFmtpLine: "profile-id=0",
			RTCPFeedback: []webrtc.RTCPFeedback{{Type: "nack"}, {Type: "nack", Parameter: "pli"}, {Type: "ccm", Parameter: "fir"}},
		},
		PayloadType: 98,
	}, webrtc.RTPCodecTypeVideo); err != nil {
		return nil, err
	}
	// Retransmission requests, receiver reports and the transport-wide feedback
	// the node's bandwidth estimate lives on.
	var interceptors interceptor.Registry
	if err := webrtc.RegisterDefaultInterceptors(&media, &interceptors); err != nil {
		return nil, err
	}
	return webrtc.NewAPI(
		webrtc.WithSettingEngine(settings),
		webrtc.WithMediaEngine(&media),
		webrtc.WithInterceptorRegistry(&interceptors),
	).NewPeerConnection(config)
}

// includeLoopback lets the tests connect over loopback.
var includeLoopback = false

func (a *attach) answer(sdp string) error {
	pc, err := a.peer()
	if err != nil {
		return err
	}
	if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: sdp}); err != nil {
		return err
	}
	answer, err := pc.CreateAnswer(nil)
	if err != nil {
		return err
	}
	// The answer goes out before SetLocalDescription starts to gather, so no
	// candidate overtakes it.
	if err := a.write(message{Type: "answer", SDP: answer.SDP}); err != nil {
		return err
	}
	return pc.SetLocalDescription(answer)
}

func (a *attach) addCandidate(m message) error {
	if m.Candidate == nil {
		return errors.New("the node sent a candidate message without a candidate")
	}
	pc, err := a.peer()
	if err != nil {
		return err
	}
	if *m.Candidate != "" {
		c := candidateReport{Type: candidateType(*m.Candidate), Address: candidateAddress(*m.Candidate)}
		log.Printf("node: candidate %s %s", c.Type, c.Address)
		a.mu.Lock()
		a.seen.Candidates = append(a.seen.Candidates, c.Address)
		a.seen.NodeCandidates = append(a.seen.NodeCandidates, c)
		a.mu.Unlock()
	}
	return pc.AddICECandidate(webrtc.ICECandidateInit{
		Candidate: *m.Candidate, SDPMid: m.SDPMid, SDPMLineIndex: m.SDPMLineIndex,
	})
}

// candidateAddress returns the address in a candidate attribute, its fifth
// field.
func candidateAddress(candidate string) string {
	fields := strings.Fields(candidate)
	if len(fields) < 5 {
		return candidate
	}
	return fields[4]
}

// candidateType returns the type in a candidate attribute, its eighth field,
// which follows the keyword typ, or "" when the attribute names no type.
func candidateType(candidate string) string {
	fields := strings.Fields(candidate)
	if len(fields) < 8 || fields[6] != "typ" {
		return ""
	}
	return fields[7]
}

func (a *attach) peer() (*webrtc.PeerConnection, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pc == nil {
		return nil, errors.New("the node sent an offer or a candidate before ready")
	}
	return a.pc, nil
}

func (a *attach) sendCandidate(c *webrtc.ICECandidate) {
	empty := ""
	m := message{Type: "candidate", Candidate: &empty}
	if c != nil {
		init := c.ToJSON()
		m.Candidate, m.SDPMid, m.SDPMLineIndex = &init.Candidate, init.SDPMid, init.SDPMLineIndex
	}
	if err := a.write(m); err != nil {
		// The node closes the negotiation while candidates are still found.
		log.Printf("send a candidate: %v", err)
	}
}

// write sends one message as one line.
func (a *attach) write(m message) error {
	line, err := json.Marshal(m)
	if err != nil {
		return err
	}
	a.mu.Lock()
	conn := a.conn
	a.mu.Unlock()
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	_, err = conn.Write(append(line, '\n'))
	return err
}

func (a *attach) addChannel(channel *webrtc.DataChannel) {
	a.mu.Lock()
	a.channels[channel.Label()] = channel
	a.mu.Unlock()
	channel.OnMessage(func(m webrtc.DataChannelMessage) {
		var fields struct {
			Type   string  `json:"type"`
			Reason string  `json:"reason"`
			Text   *string `json:"text"`
		}
		if err := json.Unmarshal(m.Data, &fields); err != nil || !m.IsString {
			a.end(fmt.Sprintf("the node sent %d bytes on %s that are no message", len(m.Data), channel.Label()))
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		switch {
		case channel.Label() == channelControl && fields.Type == "ended":
			log.Printf("node: ended, %s", fields.Reason)
			a.seen.EndedReasons = append(a.seen.EndedReasons, fields.Reason)
		case channel.Label() == channelClipboard && fields.Type == "clipboard" && fields.Text != nil:
			log.Printf("node: clipboard, %d bytes", len(*fields.Text))
			a.seen.Clipboard = append(a.seen.Clipboard, *fields.Text)
		}
	})
}

// send sends one message on a channel as it is, valid or not.
func (a *attach) send(label, text string) error {
	a.mu.Lock()
	channel := a.channels[label]
	a.mu.Unlock()
	if channel == nil || channel.ReadyState() != webrtc.DataChannelStateOpen {
		return fmt.Errorf("the channel %s is not open", label)
	}
	return channel.SendText(text)
}

// clipboardMessage returns text as a message of the clipboard channel.
func clipboardMessage(text string) (string, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	// As a browser's JSON.stringify writes it.
	enc.SetEscapeHTML(false)
	err := enc.Encode(struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}{"clipboard", text})
	return strings.TrimSuffix(b.String(), "\n"), err
}

// end notes that the stream is over.
func (a *attach) end(why string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch a.seen.State {
	case stateConnected:
		a.seen.State, a.seen.Error = stateEnded, why
	case stateNegotiating:
		a.seen.State, a.seen.Error = stateFailed, why
	}
}

// close leaves: it closes the negotiation and the stream.
func (a *attach) close() {
	a.closeOnce.Do(func() { close(a.closed) })
	a.mu.Lock()
	conn, pc := a.conn, a.pc
	a.mu.Unlock()
	if conn != nil {
		conn.Close()
	}
	if pc != nil {
		if err := pc.GracefulClose(); err != nil {
			log.Printf("close the peer connection: %v", err)
		}
	}
}
