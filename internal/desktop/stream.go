package desktop

import "log/slog"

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
