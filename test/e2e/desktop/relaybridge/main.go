// Command relaybridge is the stand-in bridge of the desktop e2e suite. It runs
// plexd's desktop relay, the DesktopRelay of internal/bridge, as a bridge of
// the fixture's mesh serves it over UDP: a viewer allocates a relayed address
// on the bridge's mesh address and reaches the suite's node through it.
//
//	relaybridge -bearer nsk_e2e_… [-node-id 0190a8b8-…-a0a0a0a0a0b1]
//	    [-mesh-iface wg0] [-mesh-addr 10.99.0.2] [-udp-port 3478]
//	    [-peer 0190a8b8-…-a0a0a0a0a0a3=10.99.0.1]…
//
// The mock serves one node and derives the credential of every bridge it
// offers from its one NSK, so the relay takes its NSK from the mock's bearer
// envelope, which the suite reads from GET /test/bearer: the fixture keeps
// one source of the key. -node-id is the fixture peer the bridge poses as,
// the node id the mock's offer names, from which the relay key is derived.
// The peers are the targets the relay admits, as the peers of a pull list
// them.
//
// It serves no relay over TLS, since it has neither an ingress listener nor an
// ACME account. It opens no pinhole, since its container runs no plexd
// firewall: the pinhole under test is the node's. It sends no status report,
// since the mock takes reports from its own node alone.
//
// It logs to standard error in slog's text format at Debug, the relay's own
// lines among them, which the suite reads with docker logs. It serves until
// SIGTERM or SIGINT, then closes every allocation and exits 0. It exits 1 when
// the relay does not serve and 2 on a usage error. No line it writes holds the
// NSK or a credential.
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/bridge"
	"github.com/plexsphere/plexd/internal/policy"
)

const (
	// defaultNodeID is the fixture peer ...a0b1 at 10.99.0.2, the bridge
	// the suite's relay offer names.
	defaultNodeID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1"
	// defaultPeer is the suite's node: the mock's node id at the mesh
	// address the mock assigns it.
	defaultPeer = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3=10.99.0.1"

	// envelopeIDLen and envelopeNSKLen are the parts of a bearer envelope's
	// payload: the node's UUID, then its NSK.
	envelopeIDLen  = 16
	envelopeNSKLen = 32
)

// lowercaseUUID matches a canonical lowercase UUID, the only node id a relay
// username names.
var lowercaseUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// options are what the flags ask for.
type options struct {
	nodeID    string
	nsk       []byte
	meshIface string
	meshAddr  netip.Addr
	udpPort   int
	peers     []api.SnapshotPeer
}

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

// run serves the relay as args ask until SIGTERM or SIGINT and returns the
// exit code.
func run(args []string, stderr io.Writer) int {
	opts, err := parseFlags(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		return 2
	}
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := serve(ctx, opts, logger, newDesktopRelay); err != nil {
		logger.Error("relaybridge failed", "component", "relaybridge", "error", err)
		return 1
	}
	return 0
}

// parseFlags reads the flags in args. On an error it writes the error and the
// usage to stderr; the error never repeats the bearer envelope.
func parseFlags(args []string, stderr io.Writer) (options, error) {
	fs := flag.NewFlagSet("relaybridge", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: relaybridge -bearer nsk_<env>_<payload> [-node-id uuid] [-mesh-iface name]")
		fmt.Fprintln(stderr, "         [-mesh-addr ip] [-udp-port port] [-peer <node id>=<mesh ip>]...")
		fs.PrintDefaults()
	}
	nodeID := fs.String("node-id", defaultNodeID, "node id of the bridge, from which the relay key is derived")
	bearer := fs.String("bearer", "", "the mock's bearer envelope from GET /test/bearer, whose NSK the relay key is derived from; never printed")
	meshIface := fs.String("mesh-iface", "wg0", "mesh interface each relayed socket is bound to")
	meshAddr := fs.String("mesh-addr", "10.99.0.2", "the bridge's mesh address, on which each allocation's relayed address lies")
	udpPort := fs.Int("udp-port", bridge.DefaultDesktopRelayUDPPort, "UDP port the relay serves TURN on, on every address")
	var peers peerList
	fs.Var(&peers, "peer", "a target the relay admits, <node id>=<mesh ip>; repeatable (default "+defaultPeer+")")
	if err := fs.Parse(args); err != nil {
		// The flag package has written the error and the usage.
		return options{}, err
	}
	opts, err := complete(fs.Args(), *bearer, *meshAddr, peers)
	if err != nil {
		fmt.Fprintf(stderr, "relaybridge: %v\n", err)
		fs.Usage()
		return options{}, err
	}
	opts.nodeID, opts.meshIface, opts.udpPort = *nodeID, *meshIface, *udpPort
	return opts, nil
}

// complete checks the flags the flag package cannot and fills in what they
// name: the NSK of the bearer envelope, the mesh address and the peers, the
// suite's node when -peer was not given. The node id and the port are the
// relay's to judge.
func complete(rest []string, bearer, meshAddr string, peers peerList) (options, error) {
	if len(rest) > 0 {
		return options{}, fmt.Errorf("unexpected argument %q", rest[0])
	}
	if bearer == "" {
		return options{}, errors.New("-bearer is required")
	}
	nsk, err := nskFromEnvelope(bearer)
	if err != nil {
		return options{}, fmt.Errorf("-bearer: %w", err)
	}
	addr, err := netip.ParseAddr(meshAddr)
	if err != nil {
		return options{}, fmt.Errorf("-mesh-addr: %w", err)
	}
	if len(peers) == 0 {
		if err := peers.Set(defaultPeer); err != nil {
			return options{}, fmt.Errorf("default -peer: %w", err)
		}
	}
	return options{nsk: nsk, meshAddr: addr.Unmap(), peers: peers}, nil
}

// nskFromEnvelope returns the NSK an NSK bearer envelope carries. The envelope
// is nsk_<env>_<payload>, and the payload the unpadded base64url of the node's
// 16-byte UUID followed by its 32-byte NSK, as internal/registration builds it
// and the mock's BearerEnvelope does. The payload's alphabet holds "_", so
// everything after the second "_" is the payload. No error repeats the
// envelope or a part of it.
func nskFromEnvelope(envelope string) ([]byte, error) {
	parts := strings.SplitN(envelope, "_", 3)
	if len(parts) != 3 || parts[0] != "nsk" || parts[1] == "" || parts[2] == "" {
		return nil, errors.New("not an envelope of the form nsk_<env>_<payload>")
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil {
		// The decoder's error names an offset into the payload alone, but the
		// text stays fixed all the same.
		return nil, errors.New("the payload is not unpadded base64url")
	}
	if len(payload) != envelopeIDLen+envelopeNSKLen {
		return nil, fmt.Errorf("the payload holds %d bytes, want %d", len(payload), envelopeIDLen+envelopeNSKLen)
	}
	return payload[envelopeIDLen:], nil
}

// peerList is the -peer flag: the targets the relay admits, in the order
// given, each as a pull's peers list it.
type peerList []api.SnapshotPeer

func (l *peerList) String() string {
	if l == nil {
		return ""
	}
	list := make([]string, 0, len(*l))
	for _, p := range *l {
		list = append(list, p.NodeID+"="+p.MeshIP)
	}
	return strings.Join(list, ",")
}

// Set adds the peer <node id>=<mesh ip>.
func (l *peerList) Set(s string) error {
	p, err := parsePeer(s)
	if err != nil {
		return err
	}
	*l = append(*l, p)
	return nil
}

// parsePeer parses <node id>=<mesh ip>. The node id is a canonical lowercase
// UUID, as a relay username names its target, and the mesh address is
// written as netip prints it, unmapped.
func parsePeer(s string) (api.SnapshotPeer, error) {
	id, ip, ok := strings.Cut(s, "=")
	if !ok {
		return api.SnapshotPeer{}, errors.New("want <node id>=<mesh ip>")
	}
	if !lowercaseUUID.MatchString(id) {
		return api.SnapshotPeer{}, fmt.Errorf("node id %q is no canonical lowercase UUID", id)
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return api.SnapshotPeer{}, fmt.Errorf("mesh ip: %w", err)
	}
	return api.SnapshotPeer{NodeID: id, MeshIP: addr.Unmap().String()}, nil
}

// desktopRelay is what serve uses of a bridge.DesktopRelay.
type desktopRelay interface {
	Apply(block *api.DesktopRelayConfig, peers []api.SnapshotPeer) error
	Start()
	Close() error
}

// relayBuilder builds the relay serve runs from its dependencies.
type relayBuilder func(bridge.DesktopRelayDeps, *slog.Logger) (desktopRelay, error)

// newDesktopRelay is the relayBuilder of the command: plexd's
// bridge.DesktopRelay. A test gives serve another, since Start binds the UDP
// port on every address of the host.
func newDesktopRelay(deps bridge.DesktopRelayDeps, logger *slog.Logger) (desktopRelay, error) {
	relay, err := bridge.NewDesktopRelay(deps, logger)
	if err != nil {
		return nil, err
	}
	return relay, nil
}

// serve runs the relay newRelay builds until ctx is done, then closes it. It
// returns an error when the relay refuses its configuration or does not serve
// its UDP port.
func serve(ctx context.Context, opts options, logger *slog.Logger, newRelay relayBuilder) error {
	log := logger.With("component", "relaybridge")
	status := bridge.NewDesktopRelayStatusTracker()
	meshAddr := opts.meshAddr
	relay, err := newRelay(bridge.DesktopRelayDeps{
		NodeID:        opts.nodeID,
		NSK:           opts.nsk,
		UDPPort:       opts.udpPort,
		MeshIP:        func() netip.Addr { return meshAddr },
		MeshInterface: opts.meshIface,
		Pinholes:      noPinholes{},
		Status:        status,
	}, logger)
	// The relay keeps the key it derived, and needs the NSK no more.
	clear(opts.nsk)
	if err != nil {
		return fmt.Errorf("relaybridge: %w", err)
	}
	// The peers come first, so no viewer meets a relay that knows no target.
	if err := relay.Apply(nil, opts.peers); err != nil {
		return errors.Join(fmt.Errorf("relaybridge: apply the peers: %w", err), relay.Close())
	}
	relay.Start()
	req := status.Request()
	if req.State != api.DesktopRelayServing {
		// Start logged the bind's error.
		return errors.Join(fmt.Errorf("relaybridge: the relay is %q on udp port %d, want %q", req.State, opts.udpPort, api.DesktopRelayServing), relay.Close())
	}
	log.Info("relaybridge serving",
		"node_id", opts.nodeID,
		"udp_port", req.UDPPort,
		"mesh_address", meshAddr.String(),
		"mesh_interface", opts.meshIface,
		"peers", len(opts.peers),
	)
	<-ctx.Done()
	if err := relay.Close(); err != nil {
		return fmt.Errorf("relaybridge: %w", err)
	}
	log.Info("relaybridge stopped")
	return nil
}

// noPinholes opens no pinhole. The stand-in bridge's container runs no plexd
// firewall, so its mesh admits the relayed leg as it is; the pinhole the suite
// checks is the node's.
type noPinholes struct{}

func (noPinholes) OpenPinhole(policy.Pinhole) (func(), error) { return func() {}, nil }
