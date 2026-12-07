package cmd

import (
	"log/slog"
	"testing"

	"github.com/plexsphere/plexd/internal/agent"
	"github.com/plexsphere/plexd/internal/dnssd"
)

// The tests below call the build functions themselves, not the seams that
// TestMain replaces. Neither opens a socket: dnssd.NewDiscoverer and
// dnssd.NewResponder open nothing until Discover and Announce run, which
// no test here calls.

// TestBuildUplinkDiscoverer pins when plexd up and plexd join get a
// discoverer: only while api.discovery is on, the base URL is https and
// the certificate verification is on. Every other configuration gets an
// untyped nil, which the callers' nil check sees as none.
func TestBuildUplinkDiscoverer(t *testing.T) {
	off := false
	tests := []struct {
		name   string
		mutate func(cfg *agent.AgentConfig)
		want   bool
	}{
		{
			name:   "discovery enabled false",
			mutate: func(cfg *agent.AgentConfig) { cfg.API.Discovery.Enabled = &off },
		},
		{
			name:   "an http base URL",
			mutate: func(cfg *agent.AgentConfig) { cfg.API.BaseURL = "http://cp.example" },
		},
		{
			name:   "tls_insecure_skip_verify with the discovery key unset",
			mutate: func(cfg *agent.AgentConfig) { cfg.API.TLSInsecureSkipVerify = true },
		},
		{
			name:   "an https base URL",
			mutate: func(*agent.AgentConfig) {},
			want:   true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &agent.AgentConfig{}
			cfg.API.BaseURL = "https://cp.example"
			cfg.WireGuard.InterfaceName = "plexd0"
			tt.mutate(cfg)

			d := buildUplinkDiscoverer(cfg, slog.New(slog.DiscardHandler))
			if !tt.want {
				if d != nil {
					t.Errorf("buildUplinkDiscoverer() = %T, want an untyped nil", d)
				}
				return
			}
			if got, ok := d.(*dnssd.Discoverer); !ok || got == nil {
				t.Errorf("buildUplinkDiscoverer() = %T, want a non-nil *dnssd.Discoverer", d)
			}
		})
	}
}

// TestBuildUplinkAnnouncer pins when plexd up hands the uplink server an
// announcer: only with uplink.enabled and uplink.announce not false. Every
// other configuration gets an untyped nil, which the server takes as
// announcing nothing.
func TestBuildUplinkAnnouncer(t *testing.T) {
	off := false
	tests := []struct {
		name   string
		mutate func(cfg *agent.AgentConfig)
		want   bool
	}{
		{
			name:   "uplink enabled false",
			mutate: func(cfg *agent.AgentConfig) { cfg.Uplink.Enabled = false },
		},
		{
			name:   "announce false",
			mutate: func(cfg *agent.AgentConfig) { cfg.Uplink.Announce = &off },
		},
		{
			name:   "enabled with announce unset",
			mutate: func(*agent.AgentConfig) {},
			want:   true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &agent.AgentConfig{}
			cfg.Uplink.Enabled = true
			tt.mutate(cfg)

			a := buildUplinkAnnouncer(cfg, "plexd0", slog.New(slog.DiscardHandler))
			if !tt.want {
				if a != nil {
					t.Errorf("buildUplinkAnnouncer() = %T, want an untyped nil", a)
				}
				return
			}
			if got, ok := a.(*dnssd.Responder); !ok || got == nil {
				t.Errorf("buildUplinkAnnouncer() = %T, want a non-nil *dnssd.Responder", a)
			}
		})
	}
}
