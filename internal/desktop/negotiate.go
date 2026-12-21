package desktop

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/plexsphere/plexd/internal/api"
)

// MaxLineBytes is the contract's limit on one negotiation message, the newline
// included.
const MaxLineBytes = 65536

const (
	// helloTimeout bounds the wait for the viewer's hello.
	helloTimeout = 10 * time.Second
	// lineWriteTimeout bounds the write of one message.
	lineWriteTimeout = 10 * time.Second
	// lingerTimeout is how long a negotiation that said its last word waits for
	// the viewer to close before it closes itself.
	lingerTimeout = time.Second
	// pendingMessages is how many of the viewer's messages wait to be read. A
	// viewer trickles a few dozen candidates at most.
	pendingMessages = 64
)

// The types of the negotiation messages.
const (
	messageHello            = "hello"
	messageAwaitingApproval = "awaiting_approval"
	messageDeclined         = "declined"
	messageReady            = "ready"
	messageOffer            = "offer"
	messageAnswer           = "answer"
	messageCandidate        = "candidate"
	messageConnected        = "connected"
)

// The reasons a negotiation ends without an answer to the viewer. None of them
// holds a byte the viewer sent, because the line may have carried the token.
var (
	errLineTooLong  = fmt.Errorf("desktop: negotiation: a line exceeds %d bytes", MaxLineBytes)
	errLineNotJSON  = errors.New("desktop: negotiation: a line is not a JSON object")
	errFirstMessage = errors.New("desktop: negotiation: the first message is not hello")
	errNoHello      = errors.New("desktop: negotiation: no hello in time")
	errViewerGone   = errors.New("desktop: negotiation: the viewer closed the connection")
	errClosed       = errors.New("desktop: negotiation: closed")
	errWritesCut    = errors.New("desktop: negotiation: the time to set up the stream ran out")
)

// Hello is the viewer's first message.
type Hello struct {
	Protocol int
	// Token is the session token. It is a bearer secret and is never logged.
	Token string
}

// viewerMessage is a message of the viewer whose type this package knows.
// Candidate keeps the names of the contract, which differ from the ones
// WebRTC's own JSON has.
type viewerMessage struct {
	Type          string `json:"type"`
	Protocol      int    `json:"protocol"`
	Token         string `json:"token"`
	SDP           string `json:"sdp"`
	Candidate     string `json:"candidate"`
	SDPMid        string `json:"sdp_mid"`
	SDPMLineIndex uint16 `json:"sdp_mline_index"`
}

// Negotiation is the connection over which a viewer and the node set up one
// stream: UTF-8 JSON objects, one per line. A goroutine reads it from the start
// on, so a viewer that leaves is noticed while the node waits for something
// else, an approval above all.
type Negotiation struct {
	conn net.Conn

	messages chan viewerMessage
	gone     chan struct{} // closed when nothing more is read
	readErr  error         // why, set before gone is closed

	writeMu sync.Mutex
	// deadlineMu orders cutWrites against the deadline a write sets, which a
	// write in progress holds writeMu through.
	deadlineMu sync.Mutex
	cut        bool // set by cutWrites under deadlineMu

	closed    chan struct{}
	closeOnce sync.Once
}

// NewNegotiation starts to read conn, which it owns from now on. The caller
// ends it with Close.
func NewNegotiation(conn net.Conn) *Negotiation {
	n := &Negotiation{
		conn:     conn,
		messages: make(chan viewerMessage, pendingMessages),
		gone:     make(chan struct{}),
		closed:   make(chan struct{}),
	}
	go n.read()
	return n
}

// read hands over the viewer's messages until the connection ends or breaks
// the contract. The line is the unit, not the WebSocket message: conn yields
// bytes wherever the messages were split.
func (n *Negotiation) read() {
	defer close(n.gone)
	r := bufio.NewReaderSize(n.conn, MaxLineBytes)
	for {
		line, err := r.ReadSlice('\n')
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			n.readErr = errLineTooLong
			return
		case err != nil:
			n.readErr = errViewerGone
			return
		}
		msg, known, err := parseViewerMessage(line)
		if err != nil {
			n.readErr = err
			return
		}
		if !known {
			continue
		}
		select {
		case n.messages <- msg:
		case <-n.closed:
			n.readErr = errClosed
			return
		}
	}
}

// parseViewerMessage decodes one line. known is false for a message whose type
// the contract does not give the viewer, which the node ignores whatever else
// the message holds.
func parseViewerMessage(line []byte) (msg viewerMessage, known bool, err error) {
	if !utf8.Valid(line) || !bytes.HasPrefix(bytes.TrimSpace(line), []byte("{")) || !json.Valid(line) {
		return viewerMessage{}, false, errLineNotJSON
	}
	var typed struct {
		Type json.RawMessage `json:"type"`
	}
	if json.Unmarshal(line, &typed) != nil {
		return viewerMessage{}, false, errLineNotJSON
	}
	var name string
	if json.Unmarshal(typed.Type, &name) != nil {
		return viewerMessage{}, false, nil
	}
	switch name {
	case messageHello, messageAnswer, messageCandidate:
	default:
		return viewerMessage{}, false, nil
	}
	if json.Unmarshal(line, &msg) != nil {
		return viewerMessage{}, false, errLineNotJSON
	}
	return msg, true, nil
}

// next returns the viewer's next message. A message read before the connection
// ended is still returned.
func (n *Negotiation) next(ctx context.Context) (viewerMessage, error) {
	select {
	case msg := <-n.messages:
		return msg, nil
	default:
	}
	select {
	case msg := <-n.messages:
		return msg, nil
	case <-n.gone:
		select {
		case msg := <-n.messages:
			return msg, nil
		default:
			return viewerMessage{}, n.readErr
		}
	case <-n.closed:
		return viewerMessage{}, errClosed
	case <-ctx.Done():
		return viewerMessage{}, ctx.Err()
	}
}

// Hello reads the viewer's first message, for at most ten seconds. After an
// error the connection is closed without an answer and without a row: the
// contract has neither for a viewer that does not speak it.
func (n *Negotiation) Hello(ctx context.Context) (Hello, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, helloTimeout, errNoHello)
	defer cancel()
	msg, err := n.next(ctx)
	switch {
	case err != nil && ctx.Err() != nil:
		return Hello{}, context.Cause(ctx)
	case err != nil:
		return Hello{}, err
	case msg.Type != messageHello:
		return Hello{}, errFirstMessage
	}
	return Hello{Protocol: msg.Protocol, Token: msg.Token}, nil
}

// Gone is closed once the viewer closed the connection, or sent what the
// contract does not allow.
func (n *Negotiation) Gone() <-chan struct{} { return n.gone }

// AwaitingApproval tells the viewer that the person at the node is being asked.
func (n *Negotiation) AwaitingApproval() error {
	return n.send(struct {
		Type string `json:"type"`
	}{messageAwaitingApproval})
}

// Decline tells the viewer that the node serves no stream for this attach, and
// closes the connection once the viewer read it. reason is one of the
// api.DesktopDecline* values. It works after ready too, also once Connect ran
// out of time: a stream that found no path is declined there.
func (n *Negotiation) Decline(reason, detail string) error {
	err := n.write(struct {
		Type   string `json:"type"`
		Reason string `json:"reason"`
		Detail string `json:"detail,omitempty"`
	}{messageDeclined, reason, CleanDetail(detail)}, true)
	if err == nil {
		n.linger()
	}
	n.Close()
	return err
}

// iceServer is one entry of ready's ice_servers, as WebRTC's RTCIceServer
// describes it. A STUN server has no username and no credential.
type iceServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
}

// ready sends the ready message. urls are the STUN URLs of the node, which
// come first, and relays the bridges of the offer, one TURN server each with
// its URLs as the offer has them. Neither makes an empty list, never null.
// paths are the paths the node offers, in the contract's order.
func (n *Negotiation) ready(urls []string, relays []Relay, paths []string) error {
	servers := make([]iceServer, 0, len(urls)+len(relays))
	for _, u := range urls {
		servers = append(servers, iceServer{URLs: []string{u}})
	}
	for _, r := range relays {
		servers = append(servers, iceServer{URLs: r.URLs, Username: r.Username, Credential: r.Credential})
	}
	return n.send(struct {
		Type       string      `json:"type"`
		Protocol   int         `json:"protocol"`
		ICEServers []iceServer `json:"ice_servers"`
		Paths      []string    `json:"paths"`
	}{messageReady, ProtocolVersion, servers, paths})
}

// readyPaths are the paths ready offers: relay with an offered bridge, and
// direct unless the target turned it off. A target without either gets no
// ready at all.
func readyPaths(relays []Relay, directPathDisabled bool) []string {
	switch {
	case len(relays) == 0:
		return []string{api.DesktopPathDirect}
	case directPathDisabled:
		return []string{api.DesktopPathRelay}
	default:
		return []string{api.DesktopPathDirect, api.DesktopPathRelay}
	}
}

func (n *Negotiation) offer(sdp string) error {
	return n.send(struct {
		Type string `json:"type"`
		SDP  string `json:"sdp"`
	}{messageOffer, sdp})
}

// candidate sends one trickled candidate. An empty one ends the node's side and
// comes without a media section, which the contract's schema leaves optional: a
// browser refuses a sdp_mid that names no section of the offer, the empty one
// included, and takes a candidate without both members as the end of all.
func (n *Negotiation) candidate(candidate string, sdpMid *string, sdpMLineIndex *uint16) error {
	return n.send(struct {
		Type          string  `json:"type"`
		Candidate     string  `json:"candidate"`
		SDPMid        *string `json:"sdp_mid,omitempty"`
		SDPMLineIndex *uint16 `json:"sdp_mline_index,omitempty"`
	}{messageCandidate, candidate, sdpMid, sdpMLineIndex})
}

// connected tells the viewer that the stream is up over path, one of the
// api.DesktopPath* values.
func (n *Negotiation) connected(path string) error {
	return n.send(struct {
		Type string `json:"type"`
		Path string `json:"path"`
	}{messageConnected, path})
}

// send writes one message as one line, in one Write and so in one WebSocket
// message. Once cutWrites ran it writes nothing.
func (n *Negotiation) send(v any) error {
	return n.write(v, false)
}

// write is send, and with afterCut it writes after cutWrites as well.
func (n *Negotiation) write(v any, afterCut bool) error {
	line, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("desktop: negotiation: encode: %w", err)
	}
	line = append(line, '\n')
	if len(line) > MaxLineBytes {
		return fmt.Errorf("%w on the node's side", errLineTooLong)
	}
	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	if err := n.armWrite(afterCut); err != nil {
		return err
	}
	if _, err := n.conn.Write(line); err != nil {
		return fmt.Errorf("desktop: negotiation: write: %w", err)
	}
	return nil
}

// armWrite gives the write that follows its own deadline, unless cutWrites
// ran and afterCut is false.
func (n *Negotiation) armWrite(afterCut bool) error {
	n.deadlineMu.Lock()
	defer n.deadlineMu.Unlock()
	if n.cut && !afterCut {
		return errWritesCut
	}
	if err := n.conn.SetWriteDeadline(time.Now().Add(lineWriteTimeout)); err != nil {
		return fmt.Errorf("desktop: negotiation: write: %w", err)
	}
	return nil
}

// cutWrites ends a write that is under way and refuses every later one but a
// Decline. Unlike Close it leaves the connection open: a viewer that reads
// nothing cannot hold Connect past its time, and the caller can still tell a
// viewer that reads why the attach ends.
func (n *Negotiation) cutWrites() {
	n.deadlineMu.Lock()
	defer n.deadlineMu.Unlock()
	n.cut = true
	// A deadline in the past ends the write that waits. A connection that has
	// none under way sets its next deadline afresh.
	_ = n.conn.SetWriteDeadline(time.Unix(1, 0))
}

// linger reads on until the viewer closes, for at most lingerTimeout. A close
// with bytes of the viewer still unread would reset the connection, and the
// node's last message could be lost with it.
func (n *Negotiation) linger() {
	timeout := time.NewTimer(lingerTimeout)
	defer timeout.Stop()
	for {
		select {
		case <-n.messages:
		case <-n.gone:
			return
		case <-n.closed:
			return
		case <-timeout.C:
			return
		}
	}
}

// Close closes the connection. It is safe to call more than once.
func (n *Negotiation) Close() {
	n.closeOnce.Do(func() {
		close(n.closed)
		n.conn.Close()
	})
}
