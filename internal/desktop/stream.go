package desktop

import (
	"fmt"
	"log/slog"
	"net/netip"
)

// StreamConfig is what Connect builds a stream from.
type StreamConfig struct {
	// STUNServers are the STUN servers in force at this attach, as host:port.
	STUNServers []string
	// MeshInterface is the name of the mesh interface, whose addresses are no
	// candidates.
	MeshInterface string
	// OnInput is called for every message the viewer sends on the input and
	// clipboard channels, dropped ones included: each is the activity a
	// session_active row reports. It must not block.
	OnInput func()
	Logger  *slog.Logger
}

// Relay is one bridge of the control plane's relay offer: its TURN server's
// URLs and what admits the stream there. The node hands URLs, Username and
// Credential on to the viewer as they are and never uses them itself.
type Relay struct {
	// NodeID is the bridge's node id, which a relayed stream names.
	NodeID string
	// MeshAddr is the bridge's mesh address, where its relay sends from. It is
	// invalid when the node does not know it.
	MeshAddr netip.Addr
	URLs     []string
	Username string
	// Credential is a bearer secret until the session ends. It is never
	// logged.
	Credential string
}

// LogValue renders the relay for a log line without its credential.
func (r Relay) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("node_id", r.NodeID),
		slog.String("mesh_address", r.meshAddress()),
		slog.Any("urls", r.URLs),
	)
}

// String renders the relay for %v, %+v and %s without its credential.
func (r Relay) String() string {
	return fmt.Sprintf("{NodeID:%s MeshAddr:%s URLs:%v}", r.NodeID, r.meshAddress(), r.URLs)
}

// GoString renders the relay for %#v without its credential.
func (r Relay) GoString() string {
	return fmt.Sprintf("desktop.Relay{NodeID:%#v, MeshAddr:%#v, URLs:%#v}", r.NodeID, r.meshAddress(), r.URLs)
}

// meshAddress is the bridge's mesh address as a log line shows it, empty when
// it is unknown.
func (r Relay) meshAddress() string {
	if !r.MeshAddr.IsValid() {
		return ""
	}
	return r.MeshAddr.String()
}

// Stream is a connected stream to one viewer. It owns its Source.
type Stream interface {
	// Start starts the source and sends what it yields. It is called once.
	Start()
	// End tells the viewer reason on the control channel, waits a moment for it
	// to arrive, and closes the stream and its source. reason is one of the
	// api.TerminatedBy* values or EndedTakenOver. A stream that ended already is
	// only cleaned up. End returns once everything is closed, and is safe to
	// call more than once.
	End(reason string)
	// Done is closed when the stream ended: through End, because the viewer is
	// gone, or because the source ended, which Detail tells apart for the log.
	Done() <-chan struct{}
	Detail() string
}

// EndedTakenOver is the reason on the control channel of a stream a later
// attach took over.
const EndedTakenOver = "taken_over"
