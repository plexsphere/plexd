package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
)

// tailscaleStatus is the subset of "tailscale status --json" output we parse.
type tailscaleStatus struct {
	TailscaleIPs []string `json:"TailscaleIPs"`
}

// tailscaleInterface is the interface tailscaled creates on Linux, and the
// one the client's status names when no interface carries its address.
const tailscaleInterface = "tailscale0"

// TailscaleProvider wraps the Tailscale CLI (tailscale/tailscaled) to join a
// Tailscale network on a bridge node, enabling Tailscale users to access mesh
// resources. TailscaleProvider is concurrent-safe via mu.
type TailscaleProvider struct {
	exec   CommandExecutor
	logger *slog.Logger

	// ifaceByAddr returns the name of the interface that carries an
	// address, "" when none does. It is a seam: interfaceByAddr in
	// production, a fake in tests.
	ifaceByAddr func(ip string) string

	// mu protects running, ip, ifaceName, daemonHandle.
	mu           sync.Mutex
	running      bool
	ip           string
	ifaceName    string
	daemonHandle CommandHandle
}

// NewTailscaleProvider creates a new TailscaleProvider.
func NewTailscaleProvider(exec CommandExecutor, logger *slog.Logger) *TailscaleProvider {
	return &TailscaleProvider{
		exec:        exec,
		logger:      logger,
		ifaceByAddr: interfaceByAddr,
	}
}

// Name returns the provider identifier.
func (p *TailscaleProvider) Name() string {
	return "tailscale"
}

// Start launches tailscaled and joins the Tailscale network with the auth
// key, advertising meshCIDR as a route so the tailnet reaches the mesh through
// the bridge. tailscaled runs under ctx, which ends it; tailscale up and
// tailscale status run under a timeout of vendorJoinTimeout derived from ctx.
// The key is passed on tailscale's command line and never logged.
func (p *TailscaleProvider) Start(ctx context.Context, key string, meshCIDR string) error {
	if key == "" {
		return errors.New("bridge: tailscale: auth key is empty")
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	// Start tailscaled daemon with in-memory state.
	handle, err := p.exec.Start(ctx, "tailscaled", "--state=mem:")
	if err != nil {
		return fmt.Errorf("bridge: tailscale: start tailscaled: %w", err)
	}
	p.daemonHandle = handle

	// The join commands, and the tailscale down that cleans up after a
	// failed one, share this bound. Once it has run out, tailscale down
	// fails at once and stopping the daemon ends the session.
	joinCtx, cancel := context.WithTimeout(ctx, vendorJoinTimeout)
	defer cancel()

	// Join the Tailscale network.
	if _, err := p.exec.Run(joinCtx, "tailscale", "up", "--authkey="+key, "--accept-routes", "--advertise-routes="+meshCIDR); err != nil {
		// Best-effort cleanup of daemon.
		_ = handle.Stop()
		p.daemonHandle = nil
		return fmt.Errorf("bridge: tailscale: tailscale up: %w", err)
	}

	// Query status to discover assigned IP.
	out, err := p.exec.Run(joinCtx, "tailscale", "status", "--json")
	if err != nil {
		// Best-effort cleanup.
		_, _ = p.exec.Run(joinCtx, "tailscale", "down")
		_ = handle.Stop()
		p.daemonHandle = nil
		return fmt.Errorf("bridge: tailscale: tailscale status: %w", err)
	}

	var status tailscaleStatus
	if err := json.Unmarshal(out, &status); err != nil {
		// Best-effort cleanup.
		_, _ = p.exec.Run(joinCtx, "tailscale", "down")
		_ = handle.Stop()
		p.daemonHandle = nil
		return fmt.Errorf("bridge: tailscale: parse status: %w", err)
	}

	if len(status.TailscaleIPs) > 0 {
		p.ip = status.TailscaleIPs[0]
	}
	// tailscaled names its interface tailscale0 on Linux and runs on a utunN
	// on macOS, and the client reports neither, so the interface is the one
	// that carries the client's address.
	p.ifaceName = tailscaleInterface
	if p.ip != "" {
		if name := p.ifaceByAddr(p.ip); name != "" {
			p.ifaceName = name
		}
	}
	p.running = true

	p.logger.Info("tailscale provider started",
		"component", "bridge",
		"ip", p.ip,
		"interface", p.ifaceName,
	)

	return nil
}

// Stop gracefully shuts down Tailscale and the daemon process.
// Idempotent: calling Stop when not running returns nil.
//
// The daemon plexd started takes its interface with it, whatever tailscale
// down returned. An interface that still carries the client's address after a
// failed tailscale down belongs to a tailscaled of the host, which goes on
// forwarding: Stop then returns the error and the client stays running, so
// that the next Stop runs the command again.
func (p *TailscaleProvider) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.running {
		return nil
	}

	// Disconnect from Tailscale network.
	_, downErr := p.exec.Run(context.Background(), "tailscale", "down")

	// Stop daemon.
	if p.daemonHandle != nil {
		if err := p.daemonHandle.Stop(); err != nil {
			p.logger.Error("bridge: tailscale: stop tailscaled failed",
				"component", "bridge",
				"error", err,
			)
		}
		p.daemonHandle = nil
	}

	if downErr != nil {
		if p.ip != "" && p.ifaceByAddr(p.ip) != "" {
			return fmt.Errorf("bridge: tailscale: tailscale down: %w", downErr)
		}
		p.logger.Error("bridge: tailscale: tailscale down failed",
			"component", "bridge",
			"error", downErr,
		)
	}

	p.running = false
	p.ip = ""
	p.ifaceName = ""

	p.logger.Info("tailscale provider stopped",
		"component", "bridge",
	)

	return nil
}

// Leave runs tailscale down, whichever tailscaled answers it.
func (p *TailscaleProvider) Leave() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if err := leaveNetwork(p.exec, "tailscale"); err != nil {
		return fmt.Errorf("bridge: tailscale: tailscale down: %w", err)
	}
	p.running = false
	p.ip = ""
	p.ifaceName = ""
	return nil
}

// Status returns the current provider status.
func (p *TailscaleProvider) Status() ProviderStatus {
	p.mu.Lock()
	defer p.mu.Unlock()

	return ProviderStatus{
		Running:       p.running,
		InterfaceName: p.ifaceName,
		IP:            p.ip,
	}
}

// interfaceByAddr returns the name of the first interface of the host that
// carries ip, and "" when none does or ip is no address.
func interfaceByAddr(ip string) string {
	return interfaceWithAddr(ip, net.Interfaces, (*net.Interface).Addrs)
}

// interfaceWithAddr is interfaceByAddr over the interfaces list returns, with
// the addresses addrsOf returns for each. When the list or the addresses of an
// interface cannot be read and no other one carries ip, it returns
// tailscaleInterface: Stop takes a client whose interface is gone for stopped,
// and that is not known then.
func interfaceWithAddr(ip string, list func() ([]net.Interface, error), addrsOf func(*net.Interface) ([]net.Addr, error)) string {
	want, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	ifaces, err := list()
	if err != nil {
		return tailscaleInterface
	}
	none := ""
	for _, ifc := range ifaces {
		addrs, err := addrsOf(&ifc)
		if err != nil {
			none = tailscaleInterface
			continue
		}
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if got, ok := netip.AddrFromSlice(n.IP); ok && got.Unmap() == want.Unmap() {
				return ifc.Name
			}
		}
	}
	return none
}
