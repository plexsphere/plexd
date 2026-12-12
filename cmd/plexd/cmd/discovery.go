package cmd

import (
	"log/slog"

	"github.com/plexsphere/plexd/internal/agent"
	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/dnssd"
	"github.com/plexsphere/plexd/internal/uplink"
)

// newUplinkDiscoverer indirects buildUplinkDiscoverer so tests can hand
// plexd up and plexd join a fake discoverer, or none. A real one reads the
// host's resolver configuration, queries those resolvers and multicasts
// mDNS queries on the host's links once every ranked route to the control
// plane has failed. TestMain replaces it with a function that returns nil.
var newUplinkDiscoverer = buildUplinkDiscoverer

// newUplinkAnnouncer indirects buildUplinkAnnouncer so tests can hand
// plexd up a recording announcer, or none. A real one binds the mDNS port
// and answers queries on the host's links while the uplink listener runs.
// TestMain replaces it with a function that returns nil.
var newUplinkAnnouncer = buildUplinkAnnouncer

// buildUplinkDiscoverer returns the discoverer that looks for uplink Nodes
// in the site's DNS and over mDNS when every ranked route to the control
// plane has failed, or an untyped nil unless enabled is set and
// cfg.API.DiscoveryPossible() holds: the base URL is https and the
// certificate verification is on. enabled is api.discovery.enabled, or
// the discovery_enabled value the control plane delivered in its place.
// The discoverer never asks on wireguard.interface_name. On macOS the
// mesh utun has another name, but it is point-to-point and so left out
// anyway. Building the discoverer opens nothing.
func buildUplinkDiscoverer(cfg *agent.AgentConfig, enabled bool, logger *slog.Logger) api.Discoverer {
	if !enabled || !cfg.API.DiscoveryPossible() {
		return nil
	}
	return dnssd.NewDiscoverer(dnssd.DiscovererConfig{
		MeshInterface: cfg.WireGuard.InterfaceName,
		Logger:        logger.With("component", "discovery"),
	})
}

// buildUplinkAnnouncer returns the responder that answers mDNS queries for
// the uplink listener on the node's links other than meshInterface, or an
// untyped nil unless uplink.enabled consents to serve a role and
// uplink.announce is not false. The uplink server takes a nil Announcer as
// announcing nothing. Building the responder opens nothing; it binds its
// sockets when the server first announces a running listener.
func buildUplinkAnnouncer(cfg *agent.AgentConfig, meshInterface string, logger *slog.Logger) uplink.Announcer {
	if !cfg.Uplink.Enabled || !cfg.Uplink.AnnounceEnabled() {
		return nil
	}
	return dnssd.NewResponder(dnssd.ResponderConfig{
		MeshInterface: meshInterface,
		Logger:        logger,
	})
}
