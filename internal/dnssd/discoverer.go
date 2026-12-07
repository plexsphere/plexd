package dnssd

import "log/slog"

// DiscovererConfig configures a Discoverer.
type DiscovererConfig struct {
	// MeshInterface is the name of the mesh's WireGuard interface,
	// wireguard.interface_name. mDNS never asks on it, and the host's
	// resolver configuration is read without it where the platform names
	// the interfaces a resolver belongs to.
	MeshInterface string
	// Logger receives the discoverer's lines. Nil discards them.
	Logger *slog.Logger
}

// Discoverer finds uplink Nodes on the site's network: in the site's DNS
// under the host's search domains, and on the local links with mDNS. It
// holds no sockets between browses.
type Discoverer struct {
	cfg    DiscovererConfig
	logger *slog.Logger
}

// NewDiscoverer returns a Discoverer configured by cfg.
func NewDiscoverer(cfg DiscovererConfig) *Discoverer {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Discoverer{cfg: cfg, logger: logger}
}
