package cmd

import (
	"log/slog"
	"sync"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/bridge"
	"github.com/plexsphere/plexd/internal/hostfw"
)

// areaForwardingDeclaration decides whether the node declares area_forwarding, at start and for every heartbeat.
//
// plexd up builds one on a node that declares area_routes, has a forwarding
// switch and leaves wireguard.area_forwarding on. Each check probes the
// switch of the mesh interface (bridge.TransitFlag.ProbeTransit): a switch
// that can be written, or that cannot be written but already reads a value
// other than 0, declares the feature, and anything else does not. A host
// operator who lowers a switch plexd cannot write therefore withdraws the
// feature from the next heartbeat, and one who raises it declares it again,
// without a restart.
//
// Every check that declares hands the area transit, from the mesh interface
// back into it, to the host firewall guard; the guard's set ignores a path it
// holds. DECISION: area transit is checked for the whole run, whatever border
// says (per the author, #274). The pull's border is the active state, marked
// and declared, so a Node that dropped its report once border turned false
// would flap in and out of the border order. The accept has no effect on a
// Node that forwards nothing between peers: its TransitBlock drop and a
// lowered switch still stop transit. A withdrawal therefore removes no path
// either, and the path stays until the drain's Close.
type areaForwardingDeclaration struct {
	flag   bridge.TransitFlag
	iface  string
	paths  hostfw.Paths
	logger *slog.Logger

	// mu guards checked and declared, and serialises the checks, so a
	// change is logged once.
	mu sync.Mutex
	// checked is set by the first check.
	checked bool
	// declared is the answer of the last check.
	declared bool
}

func newAreaForwardingDeclaration(flag bridge.TransitFlag, iface string, paths hostfw.Paths, logger *slog.Logger) *areaForwardingDeclaration {
	return &areaForwardingDeclaration{
		flag:   flag,
		iface:  iface,
		paths:  paths,
		logger: logger,
	}
}

// check probes the switch, records the answer, logs a change, and returns whether area_forwarding is declared.
//
// It logs only on the first check and when the answer changes: "area
// forwarding declared" at Info with interface and switch (writable or on)
// when it declares, "area forwarding unavailable, the forwarding switch of
// the mesh interface cannot be written" at Info with error when the first
// check does not, and "area forwarding withdrawn, the forwarding switch of
// the mesh interface cannot be written" at Warn with interface and error
// when a check does not declare after one that did. A nil paths is skipped.
func (d *areaForwardingDeclaration) check() bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	probe, err := d.flag.ProbeTransit(d.iface)
	declared := err == nil
	if declared && d.paths != nil {
		d.paths.Add(hostfw.Path{
			Kind: api.ForwardingPathAreaTransit,
			In:   d.iface,
			Out:  d.iface,
		})
	}

	switch {
	case declared && (!d.checked || !d.declared):
		d.logger.Info("area forwarding declared",
			"interface", d.iface,
			"switch", probe.String(),
		)
	case !declared && !d.checked:
		d.logger.Info("area forwarding unavailable, the forwarding switch of the mesh interface cannot be written",
			"error", err,
		)
	case !declared && d.declared:
		d.logger.Warn("area forwarding withdrawn, the forwarding switch of the mesh interface cannot be written",
			"interface", d.iface,
			"error", err,
		)
	}
	d.checked = true
	d.declared = declared
	return declared
}

// Declared returns the answer the last check recorded: false before the first check and on a nil receiver.
func (d *areaForwardingDeclaration) Declared() bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.declared
}
