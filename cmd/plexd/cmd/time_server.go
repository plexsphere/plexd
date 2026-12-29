package cmd

import (
	"net/netip"

	"github.com/plexsphere/plexd/internal/policy"
	"github.com/plexsphere/plexd/internal/timeserver"
)

// newTimeServerReturnPath returns how the time server gets the answers of the
// NTP servers it asks over the mesh through a firewall backend that keeps no
// state for UDP (timeServerNeedsReturnPath): it opens a pinhole through
// openPinhole between its socket and the server.
//
// A query needs the pinhole when it leaves from own, the node's mesh address,
// and enforcer's installed ruleset admits it. A ruleset that does not admit it
// drops the query itself, and a pinhole would let through what the Policy
// denies.
func newTimeServerReturnPath(enforcer *policy.Enforcer, own *ownMeshIP, openPinhole func(local netip.AddrPort, remote netip.Addr) (func(), error)) timeserver.ReturnPath {
	return timeserver.ReturnPath{
		Needed: func(local, server netip.AddrPort) bool {
			if meshIP, ok := own.Addr(); !ok || local.Addr() != meshIP {
				return false
			}
			admitted, enforced := enforcer.AdmitsUDPDial(local.Addr(), server)
			return enforced && admitted
		},
		Open: func(local, server netip.AddrPort) (func(), error) {
			return openPinhole(local, server.Addr())
		},
	}
}
