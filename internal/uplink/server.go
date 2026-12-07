package uplink

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/dnssd"
	"github.com/plexsphere/plexd/internal/hostfw"
)

const (
	// The listener's bounds. NewServer copies them into the server, where
	// a test lowers them.

	// maxPending bounds the connections between accept and an open tunnel,
	// so clients that never finish a handshake hold at most this many
	// goroutines.
	maxPending = 256
	// maxTunnels bounds the open tunnels, and with them the copy buffers at
	// 2 * 16 KiB each, 128 MiB in all.
	maxTunnels = 4096
	// handshakeTimeout bounds the TLS handshake and the request header.
	handshakeTimeout = 10 * time.Second

	// maxRequestHeader bounds the request line and its header fields.
	maxRequestHeader = 8 << 10
	// copyBufferSize is the size of each direction's copy buffer.
	copyBufferSize = 16 << 10
	// refusalLogEvery is the shortest gap between two refusal lines of one
	// reason.
	refusalLogEvery = 10 * time.Second
	// proxyAuthenticate is the challenge of a 407.
	proxyAuthenticate = `Basic realm="plexd uplink"`
)

// copyBuffers holds the tunnels' copy buffers.
var copyBuffers = sync.Pool{New: func() any { return new([copyBufferSize]byte) }}

// ServerConfig is what NewServer builds a Server from.
type ServerConfig struct {
	// Config is the local uplink section, which Validate accepted.
	Config Config
	// DataDir holds the listener's TLS key.
	DataDir string
	// BaseURL is api.base_url: its host and port are a destination of
	// every role.
	BaseURL string
	// Dial connects a tunnel to its destination, on the node's
	// first-ranked path and never through another uplink Node:
	// (*api.ControlPlane).DialTunnel.
	Dial func(ctx context.Context, address string) (net.Conn, error)
	// ConnectTimeout bounds Dial, api.connect_timeout; 0 sets no bound.
	ConnectTimeout time.Duration
	// MeshInterface is the name of the mesh interface, whose addresses
	// are never reported.
	MeshInterface string
	// MeshIP returns the node's mesh IP, which is never reported, or an
	// invalid address while there is none. The mesh IP is assigned after
	// the server is built and moves with a readdress, so it is read at
	// every scan. Nil means none.
	MeshIP func() netip.Addr
	// Ports opens the listener's port in the host firewall; nil where
	// plexd opens nothing.
	Ports hostfw.InputPorts
	// Status receives running and bind_failed.
	Status *StatusTracker
	// Logger receives the server's lines.
	Logger *slog.Logger
	// NodeID is the node's id, which the announcement names.
	NodeID string
	// Announcer answers mDNS queries for the running listener on the
	// node's links. Nil announces nothing.
	Announcer Announcer
}

// Announcer answers mDNS queries for the listener a Server runs. The
// server calls Announce, never while it holds its own lock, with the
// service of the running listener whenever that differs from the one it
// announced last, and with nil once when the listener stops.
type Announcer interface {
	// Announce answers for svc from now on; nil stops announcing. It does
	// not change svc.
	Announce(svc *dnssd.Service)
}

// Server is the uplink listener: a TLS listener that answers CONNECT only,
// admits by source range, access key and destination, and copies the bytes
// of each admitted tunnel without ending the TLS session inside it.
//
// Apply and Stop never run at the same time. Stop is for good: plexd up
// calls it at shutdown, while a pull may still be applied, and an Apply
// after it serves nothing. RefreshAddresses may run beside either.
type Server struct {
	cfg          ServerConfig
	logger       *slog.Logger
	baseDest     string
	hint         string // the control-plane hint the announcement carries
	localSources []netip.Prefix
	localKeys    []localKey

	maxPending       int
	maxTunnels       int
	handshakeTimeout time.Duration
	now              func() time.Time
	interfaces       func() ([]netInterface, error)

	// conns counts the accept loops and connection goroutines.
	conns sync.WaitGroup

	// applyMu serializes Apply and Stop, so no accept loop starts while a
	// stop waits for conns. stopped is set by Stop.
	applyMu sync.Mutex
	stopped bool

	mu          sync.Mutex
	tlsConfig   *tls.Config // nil until the key is loaded
	fingerprint string
	role        *role // nil while no role is served
	ln          net.Listener
	port        int
	boundAt     time.Time
	pending     map[net.Conn]struct{}
	tunnels     map[*tunnel]struct{}
	addrs       []netip.Addr
	inNames     []string

	logMu    sync.Mutex
	refusals map[string]*refusalCount

	// announceMu orders the calls of the Announcer, so that the last one
	// names the last state; it is taken before mu. announced is the
	// service announced last, nil while none is.
	announceMu sync.Mutex
	announced  *dnssd.Service
}

// localKey is an access key of the local configuration.
type localKey struct {
	name, secret string
}

// refusalCount is the rate limit of one refusal reason's log line.
type refusalCount struct {
	last       time.Time
	suppressed int
}

// NewServer returns a server that serves nothing until Apply. With
// uplink.enabled true it reads the secret of each local access key, and
// fails when a file cannot be read or its secret, without trailing line
// ends, is not 32 to 256 bytes of 0x21 to 0x7E.
func NewServer(cfg ServerConfig) (*Server, error) {
	base, err := url.Parse(cfg.BaseURL)
	if err != nil || base.Hostname() == "" {
		return nil, fmt.Errorf("uplink: base_url %q names no host", cfg.BaseURL)
	}
	port := base.Port()
	if port == "" {
		port = "443"
		if base.Scheme == "http" {
			port = "80"
		}
	}
	hint, err := dnssd.ControlPlaneHint(cfg.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("uplink: control-plane hint: %w", err)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Status == nil {
		cfg.Status = NewStatusTracker()
	}
	if cfg.Dial == nil {
		var d net.Dialer
		cfg.Dial = func(ctx context.Context, address string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", address)
		}
	}
	s := &Server{
		cfg:              cfg,
		logger:           cfg.Logger,
		baseDest:         net.JoinHostPort(strings.ToLower(base.Hostname()), port),
		hint:             hint,
		maxPending:       maxPending,
		maxTunnels:       maxTunnels,
		handshakeTimeout: handshakeTimeout,
		now:              time.Now,
		interfaces:       systemInterfaces,
		pending:          map[net.Conn]struct{}{},
		tunnels:          map[*tunnel]struct{}{},
		refusals:         map[string]*refusalCount{},
	}
	if !cfg.Config.Enabled {
		return s, nil
	}
	for i, raw := range cfg.Config.AllowedSources {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("uplink: config: allowed_sources[%d]: %w", i, err)
		}
		s.localSources = append(s.localSources, p.Masked())
	}
	for i, k := range cfg.Config.AccessKeys {
		secret, err := api.ReadUplinkAccessKeySecretFile(k.SecretFile)
		if err != nil {
			return nil, fmt.Errorf("uplink: config: access_keys[%d]: secret_file: %w", i, err)
		}
		s.localKeys = append(s.localKeys, localKey{name: k.Name, secret: secret})
	}
	return s, nil
}

// loadKey loads the listener's TLS key and makes its certificate, once. A
// failure is retried at the next call.
func (s *Server) loadKey() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tlsConfig != nil {
		return nil
	}
	key, err := LoadOrGenerateKey(s.cfg.DataDir, s.logger)
	if err != nil {
		return err
	}
	fingerprint, err := Fingerprint(&key.PublicKey)
	if err != nil {
		return err
	}
	cert, err := certificate(key, time.Now())
	if err != nil {
		return err
	}
	s.tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	s.fingerprint = fingerprint
	return nil
}

// role is what a served role admits.
type role struct {
	port int
	// sources are the effective source ranges.
	sources []netip.Prefix
	// keyRequired says a request must name a key: the pull or the local
	// configuration holds one.
	keyRequired bool
	// keys maps a key name to its secrets, from the pull and the local
	// configuration.
	keys map[string][]string
	// destinations holds the allowed host:port targets, hosts lowercase.
	destinations map[string]bool
}

// newRole computes the role serve and pullKeys assign under the local
// configuration.
func (s *Server) newRole(serve *api.NodeStateUplinkServe, pullKeys map[string]string) (*role, error) {
	if serve.ListenPort < 1 || serve.ListenPort > 65535 {
		return nil, fmt.Errorf("uplink: serve: listen_port %d is not 1 to 65535", serve.ListenPort)
	}
	pull := make([]netip.Prefix, 0, len(serve.AllowedSources))
	for _, raw := range serve.AllowedSources {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("uplink: serve: allowed_sources: %w", err)
		}
		pull = append(pull, p.Masked())
	}
	r := &role{
		port:         serve.ListenPort,
		sources:      effectiveSources(pull, s.localSources),
		keyRequired:  len(serve.AccessKeys) > 0 || len(s.localKeys) > 0,
		keys:         map[string][]string{},
		destinations: map[string]bool{s.baseDest: true},
	}
	for name, secret := range pullKeys {
		r.keys[name] = append(r.keys[name], secret)
	}
	for _, k := range s.localKeys {
		r.keys[k.name] = append(r.keys[k.name], k.secret)
	}
	for _, d := range serve.Destinations {
		r.destinations[net.JoinHostPort(strings.ToLower(d.Host), strconv.Itoa(d.Port))] = true
	}
	return r, nil
}

// effectiveSources intersects the pull's source ranges with the local
// ones: of every overlapping pair it keeps the narrower prefix. Without
// local ranges the pull's stand as they are. The result is sorted and holds
// each prefix once.
func effectiveSources(pull, local []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	if len(local) == 0 {
		out = slices.Clone(pull)
	}
	for _, p := range pull {
		for _, l := range local {
			if !p.Overlaps(l) {
				continue
			}
			if p.Bits() >= l.Bits() {
				out = append(out, p)
			} else {
				out = append(out, l)
			}
		}
	}
	slices.SortFunc(out, netip.Prefix.Compare)
	return slices.Compact(out)
}

// allowsSource reports whether a lies in an effective source range.
func (r *role) allowsSource(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range r.sources {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// authorize checks a Proxy-Authorization value. Without a key in the role
// every request passes, and the name is empty. With one, the value must be
// Basic credentials whose user-id names a held key and whose password is
// its secret; sum is the SHA-256 of that secret, which re-admission
// compares.
func (r *role) authorize(header string) (name string, sum [sha256.Size]byte, ok bool) {
	if !r.keyRequired {
		return "", sum, true
	}
	user, password, ok := parseBasic(header)
	if !ok {
		return "", sum, false
	}
	match := 0
	for _, secret := range r.keys[user] {
		match |= subtle.ConstantTimeCompare([]byte(password), []byte(secret))
	}
	if match != 1 {
		return "", sum, false
	}
	return user, sha256.Sum256([]byte(password)), true
}

// parseBasic returns the credentials of a Basic authorization value.
func parseBasic(header string) (user, password string, ok bool) {
	const prefix = "Basic "
	if len(header) < len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(header[len(prefix):])
	if err != nil {
		return "", "", false
	}
	return strings.Cut(string(decoded), ":")
}

// destination returns the request target in the form the destinations are
// held in, and whether the role allows it.
func (r *role) destination(target string) (string, bool) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return "", false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", false
	}
	d := net.JoinHostPort(strings.ToLower(host), strconv.FormatUint(n, 10))
	return d, r.destinations[d]
}

// admits reports whether the role still allows the open tunnel t: its
// source, its destination, and, when the role requires a key, the key it
// was admitted with. A tunnel admitted without a key is closed once a key
// is required.
func (r *role) admits(t *tunnel) bool {
	if !r.allowsSource(t.source) || !r.destinations[t.destination] {
		return false
	}
	if !r.keyRequired {
		return true
	}
	if t.key == "" {
		return false
	}
	match := 0
	for _, secret := range r.keys[t.key] {
		sum := sha256.Sum256([]byte(secret))
		match |= subtle.ConstantTimeCompare(sum[:], t.sum[:])
	}
	return match == 1
}

// Apply serves the role serve assigns, with pullKeys, the secrets of the
// pull's access keys by name. It loads the TLS key on first use, binds the
// listener on serve's port or keeps it, rebinds it on a changed port,
// keeping the open tunnels, and closes each open tunnel the role no longer
// allows. A failed bind leaves no listener, records bind_failed and
// returns the error; the next Apply binds again. A nil serve stops the
// role, and the next Apply serves again. After Stop, Apply serves nothing
// and returns ErrStopped. Before it returns, Apply announces the listener
// it leaves, or that none runs.
func (s *Server) Apply(serve *api.NodeStateUplinkServe, pullKeys map[string]string) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if s.stopped {
		return ErrStopped
	}
	// Deferred before s.mu is taken below, so it runs once s.mu is
	// released.
	defer s.announce()
	if serve == nil {
		s.stopRoleLocked()
		return nil
	}
	if err := s.loadKey(); err != nil {
		return err
	}
	r, err := s.newRole(serve, pullKeys)
	if err != nil {
		return err
	}
	if len(r.sources) == 0 {
		s.logger.Warn("uplink: no source range is allowed by both the pull and uplink.allowed_sources",
			"pull", serve.AllowedSources, "local", s.cfg.Config.AllowedSources)
	}
	addrs, names := s.scanAddresses()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.role = r
	for t := range s.tunnels {
		if !r.admits(t) {
			t.closeLocked(true)
		}
	}
	if s.ln != nil && s.port != r.port {
		s.ln.Close()
		s.ln = nil
		s.logger.Info("uplink: listener stopped", "port", s.port)
	}
	var bindErr error
	if s.ln == nil {
		bindErr = s.bindLocked(r.port)
	}
	if s.ln != nil {
		s.cfg.Status.Set(Status{
			State:       api.UplinkStateRunning,
			ListenPort:  uint16(s.port),
			BoundAt:     s.boundAt,
			Fingerprint: s.fingerprint,
		})
	}
	s.setAddressesLocked(addrs, names)
	s.setInputPortLocked()
	return bindErr
}

// bindLocked binds the listener on port, on both families, and starts its
// accept loop. A failure records bind_failed.
func (s *Server) bindLocked(port int) error {
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		s.logger.Warn("uplink: listener cannot bind", "port", port, "error", err)
		s.cfg.Status.Set(Status{State: api.UplinkStateBindFailed, ListenPort: uint16(port)})
		return fmt.Errorf("uplink: listen on port %d: %w", port, err)
	}
	s.ln = ln
	s.port = port
	s.boundAt = time.Now()
	s.logger.Info("uplink: listening", "port", port, "fingerprint", s.fingerprint)
	s.conns.Go(func() { s.acceptLoop(ln) })
	return nil
}

// ErrStopped is what Apply returns after Stop.
var ErrStopped = errors.New("uplink: server stopped")

// Stop closes the listener, every pending connection and every tunnel,
// closes the port in the host firewall, returns once every connection
// goroutine has ended, and then stops the announcement. It is for good: a
// later Apply serves nothing.
func (s *Server) Stop() {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.stopped = true
	s.stopRoleLocked()
	s.announce()
}

// stopRoleLocked closes everything Stop closes. The caller holds applyMu.
func (s *Server) stopRoleLocked() {
	s.mu.Lock()
	if s.ln != nil {
		s.ln.Close()
		s.ln = nil
		s.logger.Info("uplink: listener stopped", "port", s.port)
	}
	s.role = nil
	for conn := range s.pending {
		conn.Close()
	}
	for t := range s.tunnels {
		t.closeLocked(false)
	}
	s.setInputPortLocked()
	s.mu.Unlock()
	s.conns.Wait()
}

// RefreshAddresses scans the addresses a status report names and returns
// them. A changed set signals the status tracker and, while the listener
// runs, opens the port on the interfaces that carry them and announces
// them.
func (s *Server) RefreshAddresses() []netip.Addr {
	addrs, names := s.scanAddresses()
	s.mu.Lock()
	s.setAddressesLocked(addrs, names)
	s.setInputPortLocked()
	out := slices.Clone(s.addrs)
	s.mu.Unlock()
	s.announce()
	return out
}

// announce hands the Announcer the service of the running listener, or nil
// while none runs, when that differs from the service it announced last.
// The caller does not hold s.mu.
func (s *Server) announce() {
	if s.cfg.Announcer == nil {
		return
	}
	s.announceMu.Lock()
	defer s.announceMu.Unlock()
	s.mu.Lock()
	var svc *dnssd.Service
	if s.ln != nil {
		svc = &dnssd.Service{
			NodeID:       s.cfg.NodeID,
			Port:         s.port,
			Fingerprint:  s.fingerprint,
			ControlPlane: s.hint,
			Addresses:    slices.Clone(s.addrs),
		}
	}
	s.mu.Unlock()
	if sameService(svc, s.announced) {
		return
	}
	s.announced = svc
	s.cfg.Announcer.Announce(svc)
}

// sameService reports whether a and b announce the same: both nil, or
// equal in every field.
func sameService(a, b *dnssd.Service) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.NodeID == b.NodeID && a.Port == b.Port && a.Fingerprint == b.Fingerprint &&
		a.ControlPlane == b.ControlPlane && slices.Equal(a.Addresses, b.Addresses)
}

// addresses returns the addresses of the last scan.
func (s *Server) addresses() []netip.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.addrs)
}

// scanAddresses reads the reportable addresses and their interfaces. A
// failed listing keeps the last set.
func (s *Server) scanAddresses() ([]netip.Addr, []string) {
	ifaces, err := s.interfaces()
	if err != nil {
		s.logger.Debug("uplink: network interfaces cannot be listed", "error", err)
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.addrs, s.inNames
	}
	var meshIP netip.Addr
	if s.cfg.MeshIP != nil {
		meshIP = s.cfg.MeshIP()
	}
	return reportableAddresses(ifaces, s.cfg.MeshInterface, meshIP)
}

// setAddressesLocked stores the scanned set, and signals the tracker when
// the addresses changed.
func (s *Server) setAddressesLocked(addrs []netip.Addr, names []string) {
	if !slices.Equal(addrs, s.addrs) {
		s.cfg.Status.notify()
	}
	s.addrs, s.inNames = addrs, names
}

// setInputPortLocked hands the host firewall the port of the running
// listener, its effective sources and the interfaces that carry the
// reported addresses, or nil while no listener runs.
func (s *Server) setInputPortLocked() {
	if s.cfg.Ports == nil {
		return
	}
	if s.ln == nil || s.role == nil {
		s.cfg.Ports.SetInputPort(nil)
		return
	}
	s.cfg.Ports.SetInputPort(&hostfw.InputPort{
		Port:    uint16(s.port),
		Sources: slices.Clone(s.role.sources),
		In:      slices.Clone(s.inNames),
	})
}

// acceptLoop accepts the connections of ln until it is closed.
func (s *Server) acceptLoop(ln net.Listener) {
	var delay time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// Out of file descriptors or a like failure: wait, as
			// net/http's server does, and accept again.
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			s.logger.Debug("uplink: accept failed", "error", err)
			time.Sleep(delay)
			continue
		}
		delay = 0
		s.accept(conn)
	}
}

// accept runs step 1 of the admission: a source outside the effective
// ranges, or one above maxPending pending connections, is closed before any
// TLS byte.
func (s *Server) accept(conn net.Conn) {
	var source netip.Addr
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		source = a.AddrPort().Addr().Unmap()
	}
	s.mu.Lock()
	reason := ""
	switch {
	case s.role == nil:
		// Stopped while this connection was accepted.
		s.mu.Unlock()
		conn.Close()
		return
	case !s.role.allowsSource(source):
		reason = "source"
	case len(s.pending) >= s.maxPending:
		reason = "capacity"
	default:
		s.pending[conn] = struct{}{}
		tlsConfig := s.tlsConfig
		s.conns.Go(func() { s.serveConn(conn, source, tlsConfig) })
	}
	s.mu.Unlock()
	if reason != "" {
		conn.Close()
		s.refused(source, reason)
	}
}

// serveConn runs steps 2 to 8 of the admission on an accepted connection.
func (s *Server) serveConn(raw net.Conn, source netip.Addr, tlsConfig *tls.Config) {
	defer func() {
		s.mu.Lock()
		delete(s.pending, raw)
		s.mu.Unlock()
	}()
	conn := tls.Server(raw, tlsConfig)
	_ = raw.SetDeadline(time.Now().Add(s.handshakeTimeout))
	if err := conn.Handshake(); err != nil {
		raw.Close()
		s.refused(source, "handshake")
		return
	}
	limited := &io.LimitedReader{R: conn, N: maxRequestHeader}
	reader := bufio.NewReader(limited)
	req, err := http.ReadRequest(reader)
	if err != nil {
		// A connection that failed, ended or ran out of time or header
		// space is closed; a request ReadRequest cannot parse is answered.
		var opErr *net.OpError
		if limited.N <= 0 || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
			errors.Is(err, os.ErrDeadlineExceeded) || errors.As(err, &opErr) {
			raw.Close()
			s.refused(source, "handshake")
			return
		}
		s.refused(source, "request")
		s.answer(conn, http.StatusBadRequest, nil)
		return
	}
	_ = raw.SetDeadline(time.Time{})
	if req.Method != http.MethodConnect {
		s.refused(source, "method")
		s.answer(conn, http.StatusMethodNotAllowed, http.Header{"Allow": {http.MethodConnect}})
		return
	}

	t, status, reason := s.admit(req, source, raw)
	if t == nil {
		switch reason {
		case "":
		case "destination":
			s.refused(source, reason, "target", req.URL.Host)
		default:
			s.refused(source, reason)
		}
		if status == 0 {
			raw.Close()
			return
		}
		var header http.Header
		if status == http.StatusProxyAuthRequired {
			header = http.Header{"Proxy-Authenticate": {proxyAuthenticate}}
		}
		s.answer(conn, status, header)
		return
	}

	ctx := t.ctx
	if s.cfg.ConnectTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.cfg.ConnectTimeout)
		defer cancel()
	}
	upstream, dialErr := s.cfg.Dial(ctx, t.destination)

	s.mu.Lock()
	closed := t.closed
	switch {
	case closed:
		// An Apply or Stop closed the tunnel while it was dialed.
	case dialErr != nil:
		t.cancel()
		delete(s.tunnels, t)
	default:
		t.upstream = upstream
		delete(s.pending, raw)
	}
	s.mu.Unlock()
	switch {
	case closed:
		if dialErr == nil {
			upstream.Close()
		}
		s.finish(t, 0, 0)
		return
	case dialErr != nil:
		s.refused(source, "dial", "error", dialErr)
		s.answer(conn, http.StatusBadGateway, nil)
		return
	}

	_ = raw.SetWriteDeadline(time.Now().Add(s.handshakeTimeout))
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		s.finish(t, 0, 0)
		return
	}
	_ = raw.SetDeadline(time.Time{})
	// The client may have sent tunnel bytes behind its request; the reader
	// holds them, and they go first.
	early, _ := reader.Peek(reader.Buffered())
	up, down := relay(conn, upstream, early)
	s.finish(t, up, down)
}

// admit runs steps 4 to 6 of the admission under the role in force, and
// opens a tunnel for an admitted request. A refused request returns the
// status to answer, 0 to close without one, and the reason.
func (s *Server) admit(req *http.Request, source netip.Addr, raw net.Conn) (t *tunnel, status int, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.role
	if r == nil {
		// Stopped while this request was read.
		return nil, 0, ""
	}
	// An Apply between accept and here may have narrowed the sources.
	if !r.allowsSource(source) {
		return nil, 0, "source"
	}
	name, sum, ok := r.authorize(req.Header.Get("Proxy-Authorization"))
	if !ok {
		return nil, http.StatusProxyAuthRequired, "auth"
	}
	destination, ok := r.destination(req.URL.Host)
	if !ok {
		return nil, http.StatusForbidden, "destination"
	}
	if len(s.tunnels) >= s.maxTunnels {
		return nil, http.StatusServiceUnavailable, "capacity"
	}
	ctx, cancel := context.WithCancel(context.Background())
	t = &tunnel{
		source:      source,
		key:         name,
		sum:         sum,
		destination: destination,
		start:       time.Now(),
		client:      raw,
		ctx:         ctx,
		cancel:      cancel,
	}
	s.tunnels[t] = struct{}{}
	return t, 0, ""
}

// answer writes a response with status and header and no body, and closes
// the connection.
func (s *Server) answer(conn *tls.Conn, status int, header http.Header) {
	if header == nil {
		header = http.Header{}
	}
	_ = conn.SetWriteDeadline(time.Now().Add(s.handshakeTimeout))
	resp := &http.Response{StatusCode: status, ProtoMajor: 1, ProtoMinor: 1, Header: header, Close: true}
	_ = resp.Write(conn)
	_ = conn.CloseWrite()
	conn.NetConn().Close()
}

// finish removes an ended tunnel and logs it.
func (s *Server) finish(t *tunnel, up, down int64) {
	s.mu.Lock()
	t.closeLocked(false)
	delete(s.tunnels, t)
	revoked := t.revoked
	s.mu.Unlock()
	attrs := []any{
		"source", t.source.String(),
		"destination", t.destination,
		"key", t.key,
		"bytes_up", up,
		"bytes_down", down,
		"duration", time.Since(t.start).Round(time.Millisecond).String(),
	}
	if revoked {
		attrs = append(attrs, "revoked", true)
	}
	s.logger.Info("uplink: tunnel closed", attrs...)
}

// refused logs a refused connection, at most once per reason per 10 s; the
// next line of that reason counts the lines left out.
func (s *Server) refused(source netip.Addr, reason string, attrs ...any) {
	s.logMu.Lock()
	now := s.now()
	c := s.refusals[reason]
	if c != nil && now.Sub(c.last) < refusalLogEvery {
		c.suppressed++
		s.logMu.Unlock()
		return
	}
	if c == nil {
		c = &refusalCount{}
		s.refusals[reason] = c
	}
	suppressed := c.suppressed
	c.last, c.suppressed = now, 0
	s.logMu.Unlock()

	line := append([]any{"source", source.String(), "reason", reason}, attrs...)
	if suppressed > 0 {
		line = append(line, "suppressed", suppressed)
	}
	s.logger.Info("uplink: connection refused", line...)
}

// tunnel is an admitted CONNECT, from its admission to its end.
type tunnel struct {
	source      netip.Addr
	key         string
	sum         [sha256.Size]byte
	destination string
	start       time.Time
	client      net.Conn
	ctx         context.Context
	cancel      context.CancelFunc

	// Guarded by Server.mu.
	upstream net.Conn
	closed   bool
	revoked  bool
}

// closeLocked ends the tunnel: it cancels its dial and closes both
// connections. revoked marks a tunnel an Apply no longer allows. The caller
// holds Server.mu.
func (t *tunnel) closeLocked(revoked bool) {
	if t.closed {
		return
	}
	t.closed, t.revoked = true, revoked
	t.cancel()
	t.client.Close()
	if t.upstream != nil {
		t.upstream.Close()
	}
}

// relay copies the bytes of a tunnel both ways, early first, until both
// directions ended, and returns the bytes sent up and down. The end of one
// direction half-closes the other side; an error, or a side that cannot
// half-close, closes both.
func relay(conn *tls.Conn, upstream net.Conn, early []byte) (up, down int64) {
	raw := conn.NetConn()
	var wg sync.WaitGroup
	wg.Go(func() {
		var err error
		up, err = copyBuffered(upstream, io.MultiReader(bytes.NewReader(early), conn))
		if err != nil || closeWrite(upstream) != nil {
			raw.Close()
			upstream.Close()
		}
	})
	down, err := copyBuffered(conn, upstream)
	if err != nil || conn.CloseWrite() != nil {
		raw.Close()
		upstream.Close()
	}
	wg.Wait()
	raw.Close()
	upstream.Close()
	return up, down
}

// copyBuffered copies src to dst through a buffer of the pool, and returns
// the bytes written.
func copyBuffered(dst io.Writer, src io.Reader) (int64, error) {
	buf := copyBuffers.Get().(*[copyBufferSize]byte)
	defer copyBuffers.Put(buf)
	// The wrappers hide ReadFrom and WriteTo, which would copy through a
	// buffer of their own.
	return io.CopyBuffer(writerOnly{dst}, readerOnly{src}, buf[:])
}

type writerOnly struct{ io.Writer }

type readerOnly struct{ io.Reader }

// closeWrite half-closes conn.
func closeWrite(conn net.Conn) error {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("uplink: connection cannot half-close")
}
