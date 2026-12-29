package timeserver

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/plexsphere/plexd/internal/nat"
)

// scanInterval is the time between two scans of the host's addresses.
const scanInterval = 15 * time.Second

// Options is what New builds a Server from.
type Options struct {
	// Logger receives the server's lines; nil discards them.
	Logger *slog.Logger
	// Dial opens the socket to one server; nil dials UDP.
	Dial func(ctx context.Context, server netip.AddrPort) (net.Conn, error)
}

// Server is the time server of the host. Every method is safe for concurrent
// use, and none calls back into its caller.
//
// Its mutex is held for no lookup, dial, query, listing of the interfaces or
// return path, and for no wait for a goroutine. SetServers can therefore be
// called with a lock held.
type Server struct {
	logger *slog.Logger
	dial   func(ctx context.Context, server netip.AddrPort) (net.Conn, error)

	// These reach the host. The tests of the package replace them before
	// they use the server.

	clock      func() (elapsed, slept time.Duration)
	lookup     func(ctx context.Context, name string) ([]netip.Addr, error)
	interfaces func() ([]nat.Interface, error)

	// wg counts the goroutines. Each starts with mu held and closed unset.
	wg sync.WaitGroup

	mu     sync.Mutex
	closed bool

	// sources holds one source per entry of the list in force, in its order,
	// and is empty while none is.
	sources []*source
	// stopScan ends the scans of the list in force.
	stopScan context.CancelFunc
	// listIsNew is set until the first scan of a list.
	listIsNew  bool
	returnPath ReturnPath
	// nonces holds the transmit timestamps of the queries that wait for an
	// answer.
	nonces map[timestamp]bool

	// sleep finds a suspend of the host, and epoch counts the ones found.
	sleep sleepMeter
	epoch int
	// estimate is the sample whose time the time server gives, nil while it
	// trusts none. followed is the entry it came from.
	estimate *sample
	followed *source
	// noTimeLogged and disagreementLogged say that the line of a condition
	// is written.
	noTimeLogged       bool
	disagreementLogged bool

	// hostAddrs holds the addresses of the last listing of the interfaces
	// that succeeded. listFailed says that the last one failed.
	hostAddrs  map[netip.Addr]bool
	listFailed bool
}

// New returns a time server that does nothing until SetServers gives it a
// list.
func New(o Options) *Server {
	s := &Server{
		logger:     o.Logger,
		dial:       o.Dial,
		clock:      readClock,
		lookup:     lookupName,
		interfaces: nat.SystemInterfaces,
		stopScan:   func() {},
		nonces:     map[timestamp]bool{},
	}
	if s.logger == nil {
		s.logger = slog.New(slog.DiscardHandler)
	}
	s.logger = s.logger.With("component", "timeserver")
	if s.dial == nil {
		s.dial = dialUDP
	}
	return s
}

// lookupName returns the addresses of name.
func lookupName(ctx context.Context, name string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", name)
}

// dialUDP connects a UDP socket to server, from a port the system picks.
func dialUDP(ctx context.Context, server netip.AddrPort) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "udp", server.String())
}

// SetServers puts a list of servers in force, names or addresses in the order
// of their preference. An entry the list before held too keeps its socket and
// its samples. A nil or empty list withdraws the one before. After Close it
// does nothing. An error would say why no list is in force.
//
// SetServers waits for no lookup and no answer.
func (s *Server) SetServers(servers []string) error {
	// The sources judge their addresses by this listing.
	l := s.listInterfaces()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.inForceLocked(servers) {
		return nil
	}
	s.takeListingLocked(l)
	if len(servers) == 0 {
		s.stopLocked()
	} else {
		s.startLocked(servers)
	}
	s.settleLocked()
	return nil
}

// inForceLocked reports whether servers is the list in force.
func (s *Server) inForceLocked(servers []string) bool {
	return slices.EqualFunc(s.sources, servers, func(src *source, entry string) bool { return src.entry == entry })
}

// startLocked puts servers in force: it keeps the sources of the entries it
// knows, starts the others and stops those that left the list.
func (s *Server) startLocked(servers []string) {
	if len(s.sources) == 0 {
		// The host may have slept before, which no sample knows of.
		_, slept := s.clock()
		s.sleep = sleepMeter{largest: slept}
	}
	before := s.sources
	s.sources = make([]*source, 0, len(servers))
	for _, entry := range servers {
		i := slices.IndexFunc(before, func(src *source) bool { return src.entry == entry })
		if i >= 0 {
			s.sources = append(s.sources, before[i])
			continue
		}
		src := s.newSource(entry)
		s.sources = append(s.sources, src)
		s.wg.Go(src.run)
	}
	for _, src := range before {
		if !slices.Contains(s.sources, src) {
			src.stopLocked()
		}
	}
	s.stopScan()
	ctx, cancel := context.WithCancel(context.Background())
	s.stopScan = cancel
	s.wg.Go(func() { s.scanLoop(ctx) })
	s.listIsNew, s.noTimeLogged = true, false
	s.logger.Info("time server: NTP servers in force", "servers", servers)
}

// stopLocked stops the sources and the scans.
func (s *Server) stopLocked() {
	for _, src := range s.sources {
		src.stopLocked()
	}
	if len(s.sources) > 0 {
		s.logger.Info("time server: no NTP servers in force")
	}
	s.sources = nil
	s.stopScan()
}

// SetReturnPath sets how the sources open the way back for the answers of a
// server. It counts from the next query of each source on.
func (s *Server) SetReturnPath(p ReturnPath) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.returnPath = p
}

// Close closes every socket, stops every goroutine and waits for them. It is
// for good.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	s.stopLocked()
	s.mu.Unlock()
	s.wg.Wait()
}

// listing is the outcome of a listing of the host's interfaces.
type listing struct {
	ifaces []nat.Interface
	err    error
}

// listInterfaces lists the host's interfaces.
func (s *Server) listInterfaces() *listing {
	ifaces, err := s.interfaces()
	return &listing{ifaces: ifaces, err: err}
}

// takeListingLocked takes a listing. A failed one keeps the addresses of the
// listing before.
func (s *Server) takeListingLocked(l *listing) {
	if l.err != nil {
		if !s.listFailed {
			s.logger.Warn("time server: interfaces not listed", "error", l.err)
		}
		s.listFailed = true
		return
	}
	s.listFailed = false
	s.hostAddrs = hostAddresses(l.ifaces)
}

// scanLoop scans the host's addresses every scanInterval until ctx ends.
func (s *Server) scanLoop(ctx context.Context) {
	ticker := time.NewTicker(scanInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.scan(ctx)
		}
	}
}

// scan lists the host's addresses, which the sources judge theirs by, and
// looks at the estimate.
func (s *Server) scan(ctx context.Context) {
	l := s.listInterfaces()
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	s.listIsNew = false
	s.takeListingLocked(l)
	s.settleLocked()
}
