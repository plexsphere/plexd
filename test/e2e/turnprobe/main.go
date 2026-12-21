// Command turnprobe is the TURN client of the systemd e2e suite. It speaks to
// a bridge's desktop relay over UDP or TLS as a viewer's browser does: it
// allocates a relayed address, creates a permission for one peer and relays
// one datagram to it, and it checks that the relay did what the suite
// expects.
//
//	turnprobe -server 172.18.0.3:3478 -username U -credential C \
//	    -peer 10.99.0.2:7311 -expect echo
//	turnprobe -server 172.18.0.3:443 -transport tls -server-name relay.example \
//	    -ca /dev/stdin -username U -credential C -peer 10.99.0.2:7311 -expect echo
//
// -expect names the outcome that passes:
//
//   - echo: the Allocate succeeds, the CreatePermission for -peer succeeds,
//     and a datagram sent from the relayed address to -peer, a UDP echo,
//     comes back with the same bytes.
//   - allocate-refused: the server answers the Allocate with an error
//     response.
//   - permission-refused: the Allocate succeeds, and the server answers the
//     CreatePermission for -peer with an error response.
//   - unreachable: nothing listens on -server, so the kernel refuses the
//     datagram with an ICMP port unreachable or the connection with a reset.
//     An Allocate without an answer is no refusal: a firewall that drops
//     looks the same.
//
// It prints one line to standard output and exits 0 when it saw the expected
// outcome. It prints what it saw instead to standard error and exits 1
// otherwise, and it exits 2 on a usage error. The realm comes from the
// server's 401, as it does for every pion client. The credential is never
// printed.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/pion/logging"
	"github.com/pion/stun/v4"
	"github.com/pion/turn/v5"
)

// The outcomes -expect names.
//
// DECISION: unreachable is an outcome of its own and no kind of
// allocate-refused. An error response shows that a relay listens, and a
// wrong or expired credential draws one as well, so only the kernel's
// refusal shows that a bridge binds no relay socket, as an opted-out one
// must not.
const (
	expectEcho              = "echo"
	expectAllocateRefused   = "allocate-refused"
	expectPermissionRefused = "permission-refused"
	expectUnreachable       = "unreachable"
)

// resendInterval is how long the echo waits for its datagram to come back
// before it sends it again, since UDP may lose it on either leg.
const resendInterval = time.Second

// quietLogs silences pion. Its client logs from goroutines of its own, the
// channel bind a relayed write starts among them, and those can outlive run
// and its writers. The probe reports every outcome itself.
var quietLogs = &logging.DefaultLoggerFactory{Writer: io.Discard, DefaultLogLevel: logging.LogLevelDisabled}

// config is what the flags ask for.
type config struct {
	server     string
	transport  string
	serverName string
	roots      *x509.CertPool // nil: the system's roots
	username   string
	credential string
	peer       netip.AddrPort
	expect     string
	timeout    time.Duration
}

// outcome is what the probe saw: kind is the -expect value it satisfies, or
// "" for an outcome no -expect names, and detail is the line that says what
// happened.
type outcome struct {
	kind   string
	detail string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run probes the server as args ask and returns the exit code: 0 when it saw
// the expected outcome, 1 when it saw another one and 2 on a usage error.
func run(args []string, stdout, stderr io.Writer) int {
	cfg, ok := parseArgs(args, stderr)
	if !ok {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), cfg.timeout)
	defer cancel()
	got := probe(ctx, cfg)
	if got.kind != cfg.expect {
		fmt.Fprintf(stderr, "turnprobe: want %s, got %s\n", cfg.expect, got.detail)
		return 1
	}
	fmt.Fprintf(stdout, "turnprobe: %s\n", got.detail)
	return 0
}

// parseArgs reads the flags. On a usage error it writes the error and the
// usage to stderr and returns false.
func parseArgs(args []string, stderr io.Writer) (config, bool) {
	var cfg config
	fs := flag.NewFlagSet("turnprobe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: turnprobe -server host:port [-transport udp|tls] [-server-name name] [-ca file]")
		fmt.Fprintln(stderr, "         -username name -credential secret -peer ip:port")
		fmt.Fprintln(stderr, "         -expect echo|allocate-refused|permission-refused|unreachable [-timeout duration]")
		fs.PrintDefaults()
	}
	fs.StringVar(&cfg.server, "server", "", "address of the TURN server (host:port)")
	fs.StringVar(&cfg.transport, "transport", "udp", "transport to the server: udp, or tls over TCP")
	fs.StringVar(&cfg.serverName, "server-name", "", "with tls, the name the ClientHello sends and the certificate must hold; empty is the host of -server")
	caFile := fs.String("ca", "", "with tls, a PEM file of the roots the server's certificate must chain to; empty is the system's roots")
	fs.StringVar(&cfg.username, "username", "", "username of the long-term credential")
	fs.StringVar(&cfg.credential, "credential", "", "password of the long-term credential, never printed")
	peer := fs.String("peer", "", "address the relayed datagram goes to (ip:port), a UDP echo for -expect echo")
	fs.StringVar(&cfg.expect, "expect", "", "outcome that passes: echo, allocate-refused, permission-refused or unreachable")
	fs.DurationVar(&cfg.timeout, "timeout", 10*time.Second, "limit of the whole probe")
	if err := fs.Parse(args); err != nil {
		// The flag package has written the error and the usage.
		return config{}, false
	}
	if err := cfg.complete(fs.Args(), *peer, *caFile); err != nil {
		fmt.Fprintf(stderr, "turnprobe: %v\n", err)
		fs.Usage()
		return config{}, false
	}
	return cfg, true
}

// complete checks the flags that parsed and fills in what they name: the
// peer's address and the roots of -ca.
func (cfg *config) complete(rest []string, peer, caFile string) error {
	if len(rest) > 0 {
		return fmt.Errorf("unexpected argument %q", rest[0])
	}
	if cfg.server == "" {
		return errors.New("-server is required")
	}
	if err := checkHostPort(cfg.server); err != nil {
		return fmt.Errorf("-server: %w", err)
	}
	switch cfg.transport {
	case "udp":
		if cfg.serverName != "" || caFile != "" {
			return errors.New("-server-name and -ca need -transport tls")
		}
	case "tls":
		if caFile != "" {
			roots, err := loadRoots(caFile)
			if err != nil {
				return fmt.Errorf("-ca: %w", err)
			}
			cfg.roots = roots
		}
	default:
		return fmt.Errorf("-transport %q is neither udp nor tls", cfg.transport)
	}
	if cfg.username == "" {
		return errors.New("-username is required")
	}
	if cfg.credential == "" {
		return errors.New("-credential is required")
	}
	if peer == "" {
		return errors.New("-peer is required")
	}
	addr, err := netip.ParseAddrPort(peer)
	if err != nil {
		return fmt.Errorf("-peer: %w", err)
	}
	if addr.Port() == 0 {
		return fmt.Errorf("-peer %q has port 0", peer)
	}
	// A permission names an address, and the relay compares it unmapped.
	cfg.peer = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	switch cfg.expect {
	case expectEcho, expectAllocateRefused, expectPermissionRefused, expectUnreachable:
	case "":
		return errors.New("-expect is required")
	default:
		return fmt.Errorf("-expect %q is none of %s, %s, %s and %s", cfg.expect, expectEcho, expectAllocateRefused, expectPermissionRefused, expectUnreachable)
	}
	if cfg.timeout <= 0 {
		return fmt.Errorf("-timeout %s is not positive", cfg.timeout)
	}
	return nil
}

// checkHostPort accepts host:port with a host and a port from 1 to 65535.
func checkHostPort(s string) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return err
	}
	if host == "" {
		return fmt.Errorf("%q has no host", s)
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return fmt.Errorf("port %q is no number from 1 to 65535", port)
	}
	return nil
}

// loadRoots reads a PEM file that holds one certificate or more.
func loadRoots(file string) (*x509.CertPool, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("%s holds no PEM certificate", file)
	}
	return roots, nil
}

// probe runs the exchange against the server and returns what it saw. It goes
// only as far as -expect needs: allocate-refused and unreachable end after the
// Allocate and permission-refused after the CreatePermission.
func probe(ctx context.Context, cfg config) outcome {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	conn, err := dial(ctx, cfg)
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			return outcome{kind: expectUnreachable, detail: fmt.Sprintf("nothing listens on %s: %v", cfg.server, err)}
		}
		return outcome{detail: fmt.Sprintf("no connection to %s: %v", cfg.server, err)}
	}
	watched := &watchedConn{remoteConn: conn, lost: cancel}
	client, err := turn.NewClient(&turn.ClientConfig{
		TURNServerAddr: conn.RemoteAddr().String(),
		Username:       cfg.username,
		Password:       cfg.credential,
		Conn:           watched,
		LoggerFactory:  quietLogs,
		// The relayed address has to reach the peer, so it is of the
		// peer's family, whatever family carries the requests.
		RequestedAddressFamily: requestedFamily(cfg.peer.Addr()),
	})
	if err != nil {
		_ = conn.Close()
		return outcome{detail: fmt.Sprintf("TURN client: %v", err)}
	}
	// Closing the client ends every transaction that still waits, which a
	// CreatePermission does without a context, and closing the socket ends
	// pion's read loop. Nothing outlives the limit this way.
	closeAll := func() {
		client.Close()
		_ = watched.Close()
	}
	stop := context.AfterFunc(ctx, closeAll)
	defer func() {
		stop()
		closeAll()
	}()
	if err := client.Listen(); err != nil {
		return outcome{detail: fmt.Sprintf("TURN client: %v", err)}
	}

	relay, err := client.AllocateWithContext(ctx)
	if err != nil {
		c := watched.causeOf(ctx, err, cfg.timeout)
		switch {
		case c.errorResponse:
			return outcome{kind: expectAllocateRefused, detail: "allocate refused: " + c.text}
		case c.nothingListens:
			return outcome{kind: expectUnreachable, detail: fmt.Sprintf("nothing listens on %s: %s", cfg.server, c.text)}
		default:
			return outcome{detail: "allocate failed: " + c.text}
		}
	}
	// Runs before closeAll, so the Refresh that ends the allocation leaves
	// while the socket is open.
	defer relay.Close()
	relayed := relay.LocalAddr().String()
	if cfg.expect == expectAllocateRefused || cfg.expect == expectUnreachable {
		return outcome{detail: "allocated relayed address " + relayed}
	}

	if err := client.CreatePermission(net.UDPAddrFromAddrPort(cfg.peer)); err != nil {
		c := watched.causeOf(ctx, err, cfg.timeout)
		if c.errorResponse {
			return outcome{kind: expectPermissionRefused, detail: fmt.Sprintf("permission for %s refused on relayed address %s: %s", cfg.peer.Addr(), relayed, c.text)}
		}
		return outcome{detail: fmt.Sprintf("permission for %s on relayed address %s failed: %s", cfg.peer.Addr(), relayed, c.text)}
	}
	if cfg.expect == expectPermissionRefused {
		return outcome{detail: fmt.Sprintf("permission for %s granted on relayed address %s", cfg.peer.Addr(), relayed)}
	}

	if err := echo(ctx, relay, cfg.peer); err != nil {
		return outcome{detail: fmt.Sprintf("no echo from %s through relayed address %s: %s", cfg.peer, relayed, watched.causeOf(ctx, err, cfg.timeout).text)}
	}
	return outcome{kind: expectEcho, detail: fmt.Sprintf("echo ok over %s: relayed address %s, peer %s", cfg.transport, relayed, cfg.peer)}
}

// remoteConn is the client's socket to the server: a net.PacketConn to pion,
// with the server's address, which pion compares with the source of an
// indication.
type remoteConn interface {
	net.PacketConn
	RemoteAddr() net.Addr
}

// dial opens the socket to the server: a connected UDP socket, or a TLS
// connection whose stream pion reads as datagrams through turn.NewSTUNConn,
// as its TLS client example does.
func dial(ctx context.Context, cfg config) (remoteConn, error) {
	if cfg.transport == "tls" {
		d := tls.Dialer{Config: &tls.Config{
			ServerName: cfg.serverName,
			RootCAs:    cfg.roots,
			MinVersion: tls.VersionTLS12,
		}}
		conn, err := d.DialContext(ctx, "tcp", cfg.server)
		if err != nil {
			return nil, err
		}
		return turn.NewSTUNConn(conn), nil
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", cfg.server)
	if err != nil {
		return nil, err
	}
	return datagramConn{conn.(*net.UDPConn)}, nil
}

// datagramConn is a connected UDP socket that pion uses as a net.PacketConn.
// Every datagram goes to the server and comes from it.
//
// DECISION: the socket is connected, unlike the one of pion's UDP example,
// because only a connected socket hears that nothing listens on the server's
// port: the kernel turns the ICMP port unreachable into ECONNREFUSED on it.
// The suite's opted-out bridge binds no relay socket, so the refusal it must
// see is that one, -expect unreachable, and not the silence of a firewall
// that drops. Windows reports no such error for UDP, and there a closed port
// reads as a timeout.
type datagramConn struct {
	*net.UDPConn
}

// ReadFrom reads a datagram of the server.
func (c datagramConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.Read(b)
	return n, c.RemoteAddr(), err
}

// WriteTo sends a datagram to the server, which is every to pion passes.
func (c datagramConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	return c.Write(b)
}

// watchedConn keeps the first error the client's socket returned in either
// direction and calls lost then. pion's read loop ends on a read error
// without a word, and a failed retransmission drops its cause, so only here
// does the kernel's refusal stay visible.
type watchedConn struct {
	remoteConn
	lost func()

	mu  sync.Mutex
	err error
}

// ReadFrom reads from the socket and keeps its error.
func (c *watchedConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.remoteConn.ReadFrom(b)
	if err != nil {
		c.fail(err)
	}
	return n, addr, err
}

// WriteTo writes to the socket and keeps its error.
func (c *watchedConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	n, err := c.remoteConn.WriteTo(b, addr)
	if err != nil {
		c.fail(err)
	}
	return n, err
}

// fail keeps err when it is the first, and then calls lost.
func (c *watchedConn) fail(err error) {
	c.mu.Lock()
	first := c.err == nil
	if first {
		c.err = err
	}
	c.mu.Unlock()
	if first {
		c.lost()
	}
}

// failure returns the first error of the socket, or nil.
func (c *watchedConn) failure() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// cause is why a step failed: an error response of the server, nothing
// listening on the server's address, or something else, such as no answer
// within the limit.
type cause struct {
	text           string
	errorResponse  bool
	nothingListens bool
}

// causeOf finds out why a step failed with err. The server's error response
// comes first, then the socket's own error, then the limit of the probe.
func (c *watchedConn) causeOf(ctx context.Context, err error, limit time.Duration) cause {
	var turnErr *stun.TurnError
	if errors.As(err, &turnErr) {
		// pion's server sends its 401 and 403 without a reason phrase.
		text := "error " + strconv.Itoa(int(turnErr.ErrorCodeAttr.Code))
		if len(turnErr.ErrorCodeAttr.Reason) > 0 {
			text += " " + string(turnErr.ErrorCodeAttr.Reason)
		}
		return cause{text: text, errorResponse: true}
	}
	// net.ErrClosed is the probe closing the socket at the limit.
	if lost := c.failure(); lost != nil && !errors.Is(lost, net.ErrClosed) {
		if errors.Is(lost, syscall.ECONNREFUSED) {
			return cause{text: lost.Error(), nothingListens: true}
		}
		return cause{text: "connection lost: " + lost.Error()}
	}
	// echo can see its deadline pass a moment before ctx does.
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return cause{text: fmt.Sprintf("no answer within %s", limit)}
	}
	return cause{text: err.Error()}
}

// requestedFamily is the family of addr as REQUESTED-ADDRESS-FAMILY names it.
func requestedFamily(addr netip.Addr) turn.RequestedAddressFamily {
	if addr.Is4() {
		return turn.RequestedAddressFamilyIPv4
	}
	return turn.RequestedAddressFamilyIPv6
}

// echo sends one datagram from the relayed address to peer and waits until the
// same bytes come back from peer. It sends the datagram again every
// resendInterval until ctx ends. A datagram of peer with other bytes is an
// error at once, and one of another address is ignored.
func echo(ctx context.Context, relay net.PacketConn, peer netip.AddrPort) error {
	payload := []byte("turnprobe " + rand.Text())
	to := net.UDPAddrFromAddrPort(peer)
	deadline, ok := ctx.Deadline()
	if !ok {
		return errors.New("echo needs a limit")
	}
	buf := make([]byte, 1500)
	for {
		if _, err := relay.WriteTo(payload, to); err != nil {
			return fmt.Errorf("send: %w", err)
		}
		wait := time.Now().Add(resendInterval)
		if wait.After(deadline) {
			wait = deadline
		}
		if err := relay.SetReadDeadline(wait); err != nil {
			return err
		}
		for {
			n, from, err := relay.ReadFrom(buf)
			if isTimeout(err) {
				break
			}
			if err != nil {
				return fmt.Errorf("receive: %w", err)
			}
			if addrPortOf(from) != peer {
				continue
			}
			if !bytes.Equal(buf[:n], payload) {
				return fmt.Errorf("%s answered %d bytes that differ from the %d it was sent", peer, n, len(payload))
			}
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
	}
}

// isTimeout reports whether err is a read that ran into its deadline.
func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// addrPortOf is the unmapped address and port of a UDP address, and the zero
// AddrPort for any other address.
func addrPortOf(addr net.Addr) netip.AddrPort {
	udp, ok := addr.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	ap := udp.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}
