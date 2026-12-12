package nat

import (
	"slices"
	"sync/atomic"
)

// ServerList holds the STUN servers plexd asks, in the order it tries them,
// and lets another goroutine replace them while discovery and the path MTU
// probe run. The agent settings put a delivered list in it, and the host's
// own list back when the control plane delivers none. It is safe for
// concurrent use.
type ServerList struct {
	servers atomic.Pointer[[]string]
}

// NewServerList returns a list holding a copy of servers.
func NewServerList(servers []string) *ServerList {
	l := &ServerList{}
	l.Store(servers)
	return l
}

// Load returns a copy of the servers held.
func (l *ServerList) Load() []string {
	return slices.Clone(*l.servers.Load())
}

// Store replaces the servers held with a copy of servers.
func (l *ServerList) Store(servers []string) {
	c := slices.Clone(servers)
	l.servers.Store(&c)
}
