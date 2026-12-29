package timeserver

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/nat"
)

// scanInterval is the time between two scans of the host's addresses, and
// the least time between the two checks that must find a held port free.
const scanInterval = 15 * time.Second

// Options is what New builds a Server from.
type Options struct {
	// Config is the local time_server section.
	Config Config
	// Logger receives the server's lines; nil discards them.
	Logger *slog.Logger
	// Port is the UDP port to answer on; 0 is 123. The servers are asked at
	// port 123 in any case.
	Port uint16
	// Dial opens the socket to one server; nil dials UDP.
	Dial func(ctx context.Context, server netip.AddrPort) (net.Conn, error)
}

// Server is the time server of the host. Every method is safe for concurrent
// use, and none calls back into its caller.
//
// Its mutex is held for no lookup, dial, query, reply, listing of the
// interfaces, check of the port guard or return path, and for no wait for a
// goroutine. SetServers can therefore be called with a lock held.
type Server struct {
	logger  *slog.Logger
	enabled bool
	port    uint16
	dial    func(ctx context.Context, server netip.AddrPort) (net.Conn, error)

	// These reach the host. The tests of the package replace them before
	// they use the server.

	clock      func() (elapsed, slept time.Duration)
	lookup     func(ctx context.Context, name string) ([]netip.Addr, error)
	interfaces func() ([]nat.Interface, error)
	listen     func(addr netip.AddrPort) (socket, error)
	guard      func() error

	changed chan struct{}
	// wg counts the goroutines. Each starts with mu held and closed unset.
	wg sync.WaitGroup

	mu     sync.Mutex
	closed bool

	// given says that the control plane gave a list, in force or not.
	given bool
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

	// heldErr is why localAddr did not open last, until it counts as free
	// again, and freeSince the first check since then that could open it.
	heldErr   error
	freeSince time.Time
	// sockets holds the open sockets by the address they were opened for,
	// which names a zone by its index where a socket names the interface.
	sockets map[netip.Addr]socket
	// failed holds the addresses beside localAddr that did not open.
	failed map[netip.Addr]bool

	// mark is the mark of the control plane, nil while none was delivered.
	mark *bool
	// ifaces and hostAddrs come from the last listing of the interfaces that
	// succeeded. listed says that one did since the Node was marked, and
	// listFailed that the last one failed.
	ifaces     []nat.Interface
	hostAddrs  map[netip.Addr]bool
	listed     bool
	listFailed bool

	// state is what State returns.
	state string
}

// New returns a time server that does nothing until SetServers gives it a
// list.
func New(o Options) *Server {
	s := &Server{
		logger:     o.Logger,
		enabled:    o.Config.IsEnabled(),
		port:       o.Port,
		dial:       o.Dial,
		clock:      readClock,
		lookup:     lookupName,
		interfaces: nat.SystemInterfaces,
		listen:     listenUDP,
		guard:      portGuard,
		changed:    make(chan struct{}, 1),
		stopScan:   func() {},
		nonces:     map[timestamp]bool{},
		sockets:    map[netip.Addr]socket{},
		failed:     map[netip.Addr]bool{},
	}
	if s.logger == nil {
		s.logger = slog.New(slog.DiscardHandler)
	}
	s.logger = s.logger.With("component", "timeserver")
	if s.port == 0 {
		s.port = ntpPort
	}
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
// its samples. The list that is in force already only repeats the checks of
// the port. An error says why UDP port 123 on 127.0.0.1 did not open, and no
// list is in force then. The caller tries again from time to time.
//
// A nil or empty list withdraws the one before. Every socket is closed when
// SetServers returns. After Close it does nothing and returns nil.
//
// SetServers waits for no lookup and no answer.
func (s *Server) SetServers(servers []string) error {
	if len(servers) == 0 {
		s.withdraw()
		return nil
	}
	s.mu.Lock()
	closed, inForce := s.closed, s.inForceLocked(servers)
	s.mu.Unlock()
	if closed {
		return nil
	}
	guardErr := s.askGuard()
	// The sources judge their addresses by this listing.
	var l *listing
	if guardErr == nil && !inForce {
		l = s.listInterfaces()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	defer s.settleLocked()
	s.given = true
	if guardErr != nil {
		s.freeSince = time.Time{}
		s.stopLocked()
		return guardErr
	}
	if err := s.openLocalLocked(); err != nil {
		s.stopLocked()
		return err
	}
	if s.inForceLocked(servers) {
		return nil
	}
	s.takeListingLocked(l)
	s.startLocked(servers)
	s.openAddressesLocked()
	return nil
}

// askGuard returns why the time server must not take its port. The guard
// knows UDP port 123 alone.
func (s *Server) askGuard() error {
	if s.port != ntpPort {
		return nil
	}
	return s.guard()
}

// withdraw forgets the list and what was found out about the port.
func (s *Server) withdraw() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.given = false
	s.heldErr, s.freeSince = nil, time.Time{}
	s.stopLocked()
	s.settleLocked()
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

// stopLocked stops the sources and the scans and closes every socket.
func (s *Server) stopLocked() {
	for _, src := range s.sources {
		src.stopLocked()
	}
	if len(s.sources) > 0 {
		s.logger.Info("time server: no NTP servers in force")
	}
	s.sources = nil
	s.stopScan()
	for addr := range s.sockets {
		s.closeLocked(addr)
	}
	clear(s.failed)
}

// SetServe takes the mark of the control plane: whether this Node serves
// other machines. While a list is in force, it opens the time server on every
// address of the host, or closes it on all but 127.0.0.1. With enabled false
// it only keeps the mark, and so it does after Close.
func (s *Server) SetServe(serve bool) {
	s.mu.Lock()
	starts := serve && !s.servesLocked() && s.enabled && !s.closed
	s.mu.Unlock()
	var l *listing
	if starts {
		l = s.listInterfaces()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	before := s.mark
	s.mark = &serve
	if s.closed || before != nil && *before == serve {
		return
	}
	if before != nil || serve {
		s.logger.Info("time server: mark changed", "serve", serve)
	}
	if serve && !s.enabled {
		s.logger.Info("time server: marked as time server, but time_server.enabled is false")
	}
	s.listed = false
	s.takeListingLocked(l)
	if len(s.sources) > 0 {
		s.openAddressesLocked()
	}
	s.settleLocked()
}

// Mark returns the mark SetServe took last, nil while it took none.
func (s *Server) Mark() *bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mark == nil {
		return nil
	}
	mark := *s.mark
	return &mark
}

// servesLocked reports whether the time server answers other machines while a
// list is in force.
func (s *Server) servesLocked() bool {
	return s.mark != nil && *s.mark && s.enabled
}

// SetReturnPath sets how the sources open the way back for the answers of a
// server. It counts from the next query of each source on.
func (s *Server) SetReturnPath(p ReturnPath) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.returnPath = p
}

// State returns the state of the contract that holds, empty while the Node is
// not marked as a time server. It is the state at the last change or scan, so
// the end of the trust in an estimate shows at the next scan.
func (s *Server) State() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// Changed returns the channel that receives a value after a change of State.
// Changes nobody received yet become one value.
func (s *Server) Changed() <-chan struct{} {
	return s.changed
}

// stateLocked returns the first state of the contract that holds.
func (s *Server) stateLocked() string {
	switch {
	case s.mark == nil || !*s.mark:
		return ""
	case !s.enabled:
		return api.TimeServerOptedOut
	case !s.given:
		return api.TimeServerNoNTPServers
	case len(s.sources) == 0 || len(s.failed) > 0 || !s.listed:
		return api.TimeServerBindFailed
	case s.estimate == nil:
		return api.TimeServerUnsynchronised
	}
	return api.TimeServerServing
}

// Close closes every socket, stops every goroutine and waits for them. It is
// for good, and State keeps the last state.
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

// takeListingLocked takes a listing, or none when l is nil. A failed one
// keeps the interfaces of the listing before.
//
// The listing leaves out an interface whose addresses it could not read, and
// reports no error for it. The time server then closes the sockets of that
// interface and opens them again at the next scan.
func (s *Server) takeListingLocked(l *listing) {
	if l == nil {
		return
	}
	if l.err != nil {
		if !s.listFailed {
			s.logger.Warn("time server: interfaces not listed", "error", l.err)
		}
		s.listFailed = true
		return
	}
	s.listFailed = false
	s.listed = true
	s.ifaces = l.ifaces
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

// scan opens the sockets of new addresses, closes those of addresses that are
// gone, tries again what failed and looks at the estimate. The scans run for a
// Node that is not marked too, because the sources and the replies on
// 127.0.0.1 depend on the host's addresses.
func (s *Server) scan(ctx context.Context) {
	l := s.listInterfaces()
	guardErr := s.askGuard()
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	s.listIsNew = false
	s.takeListingLocked(l)
	// 127.0.0.1 is closed here only after failed reads. Another program can
	// have taken the port since, and the guard can refuse it by now, open or
	// not.
	if guardErr == nil && s.openLocalLocked() == nil {
		s.openAddressesLocked()
	} else {
		s.stopLocked()
	}
	s.settleLocked()
}
