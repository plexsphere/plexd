// Package hostfw keeps the paths plexd forwards open in the host firewall.
//
// On Linux plexd forwards packets through the kernel's forward hook on four
// paths: a border Node's transit between peers of an Area, bridge mode's
// access routes, user access and site-to-site tunnels. nftables passes a
// packet only when every base chain on a hook accepts it, so the accept in
// plexd's own forward chain ends only that chain: a forward base chain of
// another table, such as Docker's ip filter FORWARD with policy drop, still
// drops the packet. The guard (guard_linux.go) finds those chains, opens each
// path with an accept where the host firewall takes its operator's rules, and
// reports what it may not or cannot open.
//
// This file is built on every platform, so the bridge managers can hand their
// paths to a Paths whatever the platform; only Linux builds a guard.
package hostfw

// Path is one direction of a path plexd forwards: packets that arrive on In
// and leave through Out. Kind is one of the api.ForwardingPath constants, and
// ID the provider ID of a user_access path or the tunnel ID of a
// site_to_site path, empty otherwise. A path that goes both ways is two
// Paths.
type Path struct {
	Kind string
	ID   string
	In   string
	Out  string
}

// Paths is the set of paths a guard keeps open. It is keyed by all four
// fields of a Path, so two kinds that forward between the same interfaces are
// two members, and they share one accept rule.
//
// Add ignores a path with an empty In or Out, because its rule would match
// every interface. Remove of a path not in the set does nothing. Both are
// safe for concurrent use and never block on the firewall: the guard checks
// the firewall on its own goroutine.
type Paths interface {
	Add(paths ...Path)
	Remove(paths ...Path)
}
