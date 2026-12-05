package uplink

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/reconcile"
)

// The bounds the contract sets on a serve block.
const (
	maxServeSources    = 32
	maxServeAccessKeys = 8
)

// ValidateServe checks what the contract bounds in a serve block: a
// listen_port of 1 to 65535; 1 to 32 allowed_sources, each a prefix
// without host bits; at most 8 access_keys, each with a lowercase UUID as
// id and a name that is not empty and holds no ':'; and destinations with
// a host and a port of 1 to 65535.
func ValidateServe(s *api.NodeStateUplinkServe) error {
	if s.ListenPort < 1 || s.ListenPort > 65535 {
		return fmt.Errorf("uplink: serve: listen_port %d is not 1 to 65535", s.ListenPort)
	}
	if n := len(s.AllowedSources); n < 1 || n > maxServeSources {
		return fmt.Errorf("uplink: serve: allowed_sources holds %d entries, want 1 to %d", n, maxServeSources)
	}
	for i, raw := range s.AllowedSources {
		if p, err := netip.ParsePrefix(raw); err != nil || p.Masked() != p {
			return fmt.Errorf("uplink: serve: allowed_sources[%d]: %q is not a prefix without host bits", i, raw)
		}
	}
	if n := len(s.AccessKeys); n > maxServeAccessKeys {
		return fmt.Errorf("uplink: serve: access_keys holds %d entries, at most %d", n, maxServeAccessKeys)
	}
	for i, k := range s.AccessKeys {
		if !isLowercaseUUID(k.ID) {
			return fmt.Errorf("uplink: serve: access_keys[%d]: id %q is not a lowercase UUID", i, k.ID)
		}
		if k.Name == "" || strings.Contains(k.Name, ":") {
			return fmt.Errorf("uplink: serve: access_keys[%d]: name %q is empty or holds a ':'", i, k.Name)
		}
	}
	for i, d := range s.Destinations {
		if d.Host == "" {
			return fmt.Errorf("uplink: serve: destinations[%d]: host is empty", i)
		}
		if d.Port < 1 || d.Port > 65535 {
			return fmt.Errorf("uplink: serve: destinations[%d]: port %d is not 1 to 65535", i, d.Port)
		}
	}
	return nil
}

// isLowercaseUUID reports whether s is 36 characters of lowercase hex in
// 8-4-4-4-12 groups.
func isLowercaseUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// DispatchHandler applies the pull's uplink block on every successful pull.
// consent is uplink.enabled.
//
//   - A pull without the block, or with null, changes nothing: a control
//     plane that predates the role never writes it.
//   - A serve block ValidateServe refuses changes nothing and logs Warn
//     "uplink: invalid uplink block, keeping the role held".
//   - serve null stops the server, drops the held access keys and records
//     stopped.
//   - A role without consent serves nothing and records not_consented,
//     with a Warn whenever the status becomes not_consented.
//   - A role with consent loads the TLS key, fetches the access keys and
//     applies the role, and the server records running or bind_failed. A
//     key that does not load records stopped and logs Error "uplink: TLS
//     key unusable".
//
// Each pull retries what failed at the last one: the key load, the key
// fetches and a failed bind.
func DispatchHandler(srv *Server, keys *Keys, consent bool, logger *slog.Logger) reconcile.DispatchHandler {
	status := srv.cfg.Status
	return func(ctx context.Context, desired *api.NodeStateSnapshot) {
		if desired == nil || desired.Uplink == nil {
			return
		}
		serve := desired.Uplink.Serve
		if serve != nil {
			if err := ValidateServe(serve); err != nil {
				logger.Warn("uplink: invalid uplink block, keeping the role held", "error", err)
				return
			}
		}
		switch {
		case serve == nil:
			_ = srv.Apply(nil, nil)
			keys.Apply(ctx, nil)
			status.Set(Status{State: api.UplinkStateStopped})
		case !consent:
			if prev, _ := status.Get(); prev.State != api.UplinkStateNotConsented {
				logger.Warn("uplink: the control plane assigns the uplink role, but uplink.enabled is false",
					"listen_port", serve.ListenPort)
			}
			status.Set(Status{State: api.UplinkStateNotConsented})
		default:
			if err := srv.loadKey(); err != nil {
				logger.Error("uplink: TLS key unusable", "path", filepath.Join(srv.cfg.DataDir, tlsKeyFileName), "error", err)
				status.Set(Status{State: api.UplinkStateStopped})
				return
			}
			// Apply logs a failed bind and records bind_failed itself;
			// ValidateServe already refused every block Apply refuses,
			// and after Stop, at shutdown, nothing is to be served.
			_ = srv.Apply(serve, keys.Apply(ctx, serve.AccessKeys))
		}
	}
}
