package policy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sync"

	"github.com/plexsphere/plexd/internal/api"
)

// ErrInvalidRuleset marks a policy revision the engine cannot translate into
// firewall rules. It is a permanent property of the revision's rules, not a
// transient backend failure: retrying the identical revision can never succeed,
// so callers must not hold state back waiting for it to clear. It also marks a
// provider's device rules that DeviceEnforcer.Apply cannot translate.
var ErrInvalidRuleset = errors.New("policy: invalid ruleset")

// Enforcer combines a PolicyEngine with a FirewallController to enforce
// network policies on the local node.
type Enforcer struct {
	engine   *PolicyEngine
	firewall FirewallController
	cfg      Config
	logger   *slog.Logger
	connLog  *ConnLogger

	// mu guards every field below. Sync, ApplyFirewallRules, SetTransit,
	// OpenPinhole and the close it returns, Teardown and DropCounts hold it
	// across their backend calls, so the record always describes what the
	// backend holds.
	mu sync.Mutex

	// generation counts the applies that got past the engine. It names an
	// apply in the log tags, so a tag from one ruleset never names a rule of
	// another.
	generation uint64

	// installed is the policy the backend holds, nil standing for the
	// default deny alone; hasInstalled tells whether the backend holds a
	// ruleset of plexd's at all. installs counts the applies the backend
	// accepted, so it names the install whose counters the backend keeps: a
	// failed apply leaves the chain, and its counters, as they were.
	installed    *api.PolicySnapshot
	hasInstalled bool
	installs     uint64
	// installedRules is the rule list the backend holds, in the order it was
	// handed over; set beside installed, and read by AdmitsTCPDial.
	installedRules []FirewallRule
	// installedIface is the interface the installed ruleset was built for,
	// set beside installed. The apply a pinhole's opening or closing runs
	// builds the ruleset for it again.
	installedIface string

	// pinholes holds the open pinholes by the id OpenPinhole gave each, and
	// nextPinhole is the last id given. Every apply carries the allows of
	// those for its interface (pinholeRulesLocked).
	pinholes    map[uint64]heldPinhole
	nextPinhole uint64
	// pinholesStale tells that the apply of a pinhole's opening or close
	// failed, so the backend may hold its allows while the Enforcer holds no
	// pinhole for them. The next apply removes them, and Sync applies even
	// the block that is installed until one succeeds.
	// pinholesRetryFailing tells that such a Sync apply failed since the
	// last successful apply, so a repeat logs at Debug.
	pinholesStale        bool
	pinholesRetryFailing bool

	// closed is set by Teardown. A closed Enforcer touches the backend no
	// more, so a pull that the reconciler dispatches while plexd shuts down
	// cannot install the chain Teardown removed.
	closed bool

	// transit holds the transit mode SetTransit set per interface. An
	// interface without an entry is at TransitUnset.
	transit map[string]TransitMode

	// status is what Status returns; changed carries Sync's signal.
	status  Status
	changed chan struct{}

	// failKey names the last failed apply, its fingerprint and reason, so a
	// repeat logs at Debug; it is empty after a successful apply.
	failKey string

	// lastDrops are the drop counts read last, and dropsFailing tells
	// whether the latest reads failed, so the failure is logged once.
	lastDrops    dropCounts
	dropsFailing bool
}

// NewEnforcer creates an Enforcer. The firewall parameter may be nil if no
// firewall backend is available; in that case ApplyFirewallRules is a no-op.
// When the firewall can report the connections its logged rules admit, its
// reports go to the Enforcer's ConnLogger.
func NewEnforcer(engine *PolicyEngine, firewall FirewallController, cfg Config, logger *slog.Logger) *Enforcer {
	cfg.ApplyDefaults()
	e := &Enforcer{
		engine:   engine,
		firewall: firewall,
		cfg:      cfg,
		logger:   logger.With("component", "policy"),
		connLog:  NewConnLogger(logger),
		changed:  make(chan struct{}, 1),
	}
	if reporter, ok := firewall.(ConnReporter); ok {
		reporter.SetConnSink(e.connLog)
	}
	return e
}

// ConnLogger returns the logger that writes a line for each connection a
// logged rule admits. plexd up runs its summary loop and, where no platform
// log source reads plexd's output, forwards its lines.
func (e *Enforcer) ConnLogger() *ConnLogger {
	return e.connLog
}

// ApplyFirewallRules builds firewall rules from the merged policy and applies
// them via the FirewallController. A nil policy yields a default-deny-only
// ruleset — deny-by-default is plexd's documented posture.
//
// The bool reports whether the ruleset actually reached the kernel. Enforcement
// being disabled and the absence of a firewall backend are no-ops that return
// (false, nil), so callers cannot mistake either for a successful apply and
// claim an enforcement that never happened.
//
// A ruleset the engine refuses to translate is reported as ErrInvalidRuleset so
// callers can tell a permanently broken revision from a transient netlink
// failure.
//
// Every rule with log: true gets the tag "<generation>/<index>", the index
// being the rule's position in the policy's rules. The ConnLogger learns the
// tags before the firewall does, so an event the kernel produces right after
// the apply finds its rule, and forgets them again when the apply fails, so
// repeated failures never push the installed ruleset's tags out of it.
//
// DECISION: the logged rules go ahead of the unlogged ones, each group in the
// order given, and the default deny stays last. Every rule is an allow and
// order carries no verdict, so the move changes nothing that passes or drops.
// It makes every backend's first match a logged rule whenever one allows the
// connection, so a narrow logged rule still logs behind a Project's allow-all
// policy. A connection is named after the first logged rule in revision order
// that allows it. The backends see the reordered list, so a WFP filter's #<i>
// and a pf line's position follow it, while a line's rule stays the revision
// index.
//
// A successful apply records the policy as the one the backend holds, which
// Sync compares the next pull against. It does not count as applying a
// pull's block: the startup baseline, ApplyFirewallRules(nil, iface), leaves
// Status's HasApplied false until Sync adopts a pull.
//
// Every apply carries the allows of the open pinholes (OpenPinhole) between
// the policy's rules and the default deny.
func (e *Enforcer) ApplyFirewallRules(policy *api.PolicySnapshot, iface string) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return false, nil
	}
	return e.applyLocked(policy, iface)
}

// applyLocked is ApplyFirewallRules with e.mu held.
func (e *Enforcer) applyLocked(policy *api.PolicySnapshot, iface string) (bool, error) {
	return e.applyAtLocked(policy, iface, slog.LevelInfo)
}

// applyAtLocked is applyLocked with level as the level of its "applied
// firewall rules" line: Debug for the apply a pinhole's opening or closing
// runs, so that a stream adds no Info line of its own, and Info for every
// other apply.
func (e *Enforcer) applyAtLocked(policy *api.PolicySnapshot, iface string, level slog.Level) (bool, error) {
	if !e.cfg.IsEnabled() {
		return false, nil
	}
	if e.firewall == nil {
		e.logger.Warn("no firewall backend available, skipping rule enforcement")
		return false, nil
	}

	var rules []api.PolicyRule
	if policy != nil {
		rules = policy.Rules
	}
	fwRules, err := e.engine.BuildFirewallRules(rules, iface)
	if err != nil {
		return false, fmt.Errorf("policy: enforce: %w: %w", ErrInvalidRuleset, err)
	}

	e.generation++
	for i, r := range rules {
		if r.Log {
			fwRules[i].LogTag = fmt.Sprintf("%d/%d", e.generation, i)
		}
	}
	slices.SortStableFunc(fwRules, func(a, b FirewallRule) int {
		return untagged(a) - untagged(b)
	})
	// The pinholes go in after the tags, which index fwRules by the
	// policy's rules, and ahead of the default deny, which the engine puts
	// last and the sort leaves there.
	if len(e.pinholes) > 0 {
		fwRules = slices.Insert(fwRules, len(fwRules)-1, e.pinholeRulesLocked(iface)...)
	}

	revisionID := ""
	if policy != nil {
		revisionID = policy.RevisionID
	}
	e.connLog.SetRuleset(revisionID, fwRules)

	if err := e.firewall.EnsureChain(e.cfg.ChainName); err != nil {
		e.connLog.Revert()
		return false, fmt.Errorf("policy: enforce: %w", err)
	}
	if err := e.firewall.ApplyRules(e.cfg.ChainName, fwRules); err != nil {
		e.connLog.Revert()
		return false, fmt.Errorf("policy: enforce: %w", err)
	}

	e.installed = policy.Clone()
	e.hasInstalled = true
	e.installedRules = fwRules
	e.installedIface = iface
	e.installs++
	// The backend holds the allows of exactly the open pinholes now.
	e.pinholesStale, e.pinholesRetryFailing = false, false
	e.logger.Log(context.Background(), level, "applied firewall rules", "count", len(fwRules), "chain", e.cfg.ChainName)
	return true, nil
}

// SetTransit sets what the firewall does, ahead of the rules, with a packet
// that arrives on iface and leaves through it: a packet one mesh peer sends
// to another through this node. iface is the interface the rules are built
// for, the one Sync, ApplyFirewallRules and Withdraw take.
//
// It returns nil and touches nothing for a closed Enforcer and for the mode
// it already holds for iface. With enforcement disabled (policy.enabled:
// false), without a firewall backend, or with a backend that is no
// TransitController, it records the mode and returns nil without a backend
// call: plexd installs no rule there that could carry it.
//
// Otherwise it hands the mode to the backend's SetTransit and, when a
// ruleset is installed, applies that ruleset again, so the kernel holds the
// mode when SetTransit returns. Without an installed ruleset the next apply
// carries it. A failed apply hands the backend the old mode back, leaves the
// mode the Enforcer holds as it was and returns the error as "policy:
// transit: %w", so the next call with the new mode applies again. The chain
// stays as it was then, because every backend replaces a chain whole or
// leaves it.
//
// The backend keeps the mode, so every later apply carries it: Sync,
// ApplyFirewallRules and Withdraw keep the transit rules of the mode held.
// The apply SetTransit runs is an install like any other, which restarts
// the drop counts, and it changes nothing that Status reports.
func (e *Enforcer) SetTransit(iface string, mode TransitMode) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	old := e.transit[iface]
	if old == mode {
		return nil
	}

	if backend, ok := e.firewall.(TransitController); ok && e.cfg.IsEnabled() {
		backend.SetTransit(iface, mode)
		if e.hasInstalled {
			if _, err := e.applyLocked(e.installed, iface); err != nil {
				backend.SetTransit(iface, old)
				return fmt.Errorf("policy: transit: %w", err)
			}
		}
	}
	if e.transit == nil {
		e.transit = make(map[string]TransitMode)
	}
	e.transit[iface] = mode
	return nil
}

// Pinhole is one opening in the mesh firewall between one socket of plexd's
// and one peer: UDP from Remote to the socket, and UDP from the socket to
// Remote.
//
// DECISION: the mesh leg of a relayed desktop stream is opened by a pinhole
// per stream (author, 2026-12-21, #290). plexd's mesh firewall ends in a
// default deny, and the control plane compiles no Policy rule for this leg,
// so plexd opens the address and port of its own socket toward the one peer
// of the stream for as long as the stream or the allocation lives, on the
// Node and on the bridge, and closes it afterwards. No fixed port and no
// standing exemption exist. A pinhole names no remote port: on the bridge
// TURN permissions are per address (RFC 8656 section 9), so the Node's port
// is unknown when the allocation is made, and on the Node the bridge's
// relayed port is known only from the viewer's candidates. The local socket
// is plexd's own, so no other process can use the opening.
type Pinhole struct {
	// Interface is the mesh interface the policy's rules are built for, the
	// one Sync, ApplyFirewallRules and Withdraw take: the OS name of the
	// WireGuard interface, utunN on macOS.
	Interface string
	// Local is plexd's own socket, its address and port.
	Local netip.AddrPort
	// Remote is the one peer.
	Remote netip.Addr
}

// heldPinhole is a pinhole the Enforcer holds.
type heldPinhole struct {
	Pinhole
	// leftOut tells that an apply for another interface than the
	// pinhole's left its allows out, which logged one Warn.
	leftOut bool
}

// rules returns the pinhole's two allows, both for udp on Interface and
// marked as a pinhole's: in, from Remote to the socket's address with the
// socket's port as the destination port, and out, from the socket's address
// to Remote with the socket's port as the source port.
func (p Pinhole) rules() (in, out FirewallRule) {
	local, remote := p.Local.Addr().String(), p.Remote.String()
	in = FirewallRule{
		Interface: p.Interface,
		SrcIP:     remote,
		DstIP:     local,
		Port:      int(p.Local.Port()),
		Protocol:  "udp",
		Action:    "allow",
		pinhole:   true,
	}
	out = FirewallRule{
		Interface: p.Interface,
		SrcIP:     local,
		DstIP:     remote,
		SrcPort:   int(p.Local.Port()),
		Protocol:  "udp",
		Action:    "allow",
		pinhole:   true,
	}
	return in, out
}

// validate refuses a pinhole that would open more than one socket toward one
// peer: an empty Interface, which a backend would render for every interface
// or refuse, an invalid or unspecified address, and local port 0, which as a
// rule's port means every port. It refuses as well what FirewallRule.Validate
// refuses of its allows, such as a local address and a remote one of
// different families, or a zone.
func (p Pinhole) validate() error {
	switch {
	case p.Interface == "":
		return errors.New("interface name is empty")
	case !p.Local.Addr().IsValid():
		return errors.New("invalid local address")
	case p.Local.Addr().IsUnspecified():
		return fmt.Errorf("unspecified local address %s", p.Local.Addr())
	case p.Local.Port() == 0:
		return errors.New("local port 0 would open every port")
	case !p.Remote.IsValid():
		return errors.New("invalid remote address")
	case p.Remote.IsUnspecified():
		return fmt.Errorf("unspecified remote address %s", p.Remote)
	}
	in, out := p.rules()
	if err := in.Validate(); err != nil {
		return err
	}
	return out.Validate()
}

// OpenPinhole opens p: it adds two UDP allows ahead of the default deny and
// applies the installed ruleset with them, from p.Remote to p.Local.Addr()
// with p.Local.Port() as the destination port, and from p.Local.Addr() to
// p.Remote with p.Local.Port() as the source port. The Enforcer holds them
// until the returned close removes them and applies the ruleset again, so
// every apply in between carries them: Sync, ApplyFirewallRules, Withdraw
// and SetTransit. A second call of close does nothing.
//
// The returned close is never nil, so a caller can defer it whatever the
// error. With enforcement disabled (policy.enabled: false), without a
// firewall backend, or on a closed Enforcer, OpenPinhole makes no backend
// call, holds nothing and returns a close that does nothing, and a nil
// error, whatever p holds: there is no default deny to open, so a node that
// enforces nothing logs no pinhole failure. Without an installed ruleset it
// holds the pinhole without a backend call, and the first apply carries it.
//
// An apply carries the allows of the pinholes for the interface it builds
// the rules for, and no others. Only a pinhole opened before the first
// apply can name another interface, since OpenPinhole cannot check it
// against an installed ruleset then. Such a pinhole stays out of every
// apply for another interface, with one Warn, until its close, so a name
// no backend resolves never fails the applies of the policy.
//
// An IPv4-mapped address in p is unmapped first, since a socket bound to an
// IPv4 address may report it mapped. A pinhole that validate refuses, or one
// whose Interface is not the one the installed ruleset was built for, is
// refused before any backend call. A failed apply returns its error, as
// every refusal, behind "policy: pinhole:" and leaves no pinhole held. The
// backend may hold the pinhole's allows all the same: WFPController adds
// the new filters before it deletes the old ones, and returns an error with
// the new filters in place when the delete fails. So a failed opening marks
// the pinholes stale, as a failed close does.
//
// An opening or a closing is one apply: it restarts the drop counts, as
// every apply does, and its "applied firewall rules" line is at Debug. A
// close whose apply fails logs one Warn and forgets the pinhole. After a
// failed opening or close the next apply removes the pinhole's allows, and
// until one succeeds Sync applies even the block that is installed, without
// rejecting it when that apply fails. Teardown forgets every pinhole.
//
// A closed pinhole stops every new flow at once. On Linux the replies of a
// flow that ran while it was open still pass until connection tracking
// forgets the flow, as they do after any rule is removed (ApplyRules of
// NftablesController); its owner closes the socket together with the
// pinhole.
//
// DECISION: the allows of every pinhole come in a fixed order, all the
// inbound ones by the order of their opening, then all the outbound ones.
// The inbound ones name a destination port and no source port, so on Linux
// they join one run of set rules, the policy's trailing run where it ends
// in unlogged allows, and a mesh packet costs a lookup, not a walk, however
// many pinholes are open. An outbound allow names a source port, which no
// set key holds, so each one is a rule of its own.
func (e *Enforcer) OpenPinhole(p Pinhole) (close func(), err error) {
	noop := func() {}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || !e.cfg.IsEnabled() || e.firewall == nil {
		return noop, nil
	}

	p.Local = netip.AddrPortFrom(p.Local.Addr().Unmap(), p.Local.Port())
	p.Remote = p.Remote.Unmap()
	if verr := p.validate(); verr != nil {
		return noop, fmt.Errorf("policy: pinhole: %w", verr)
	}
	if e.hasInstalled && p.Interface != e.installedIface {
		return noop, fmt.Errorf("policy: pinhole: interface %q is not the policy's interface %q", p.Interface, e.installedIface)
	}

	e.nextPinhole++
	id := e.nextPinhole
	if e.pinholes == nil {
		e.pinholes = make(map[uint64]heldPinhole)
	}
	e.pinholes[id] = heldPinhole{Pinhole: p}
	if e.hasInstalled {
		if _, aerr := e.applyAtLocked(e.installed, e.installedIface, slog.LevelDebug); aerr != nil {
			delete(e.pinholes, id)
			e.pinholesStale = true
			return noop, fmt.Errorf("policy: pinhole: %w", aerr)
		}
	}

	return sync.OnceFunc(func() { e.closePinhole(id) }), nil
}

// closePinhole forgets the pinhole id and applies the installed ruleset
// without its allows. It does nothing for an id the Enforcer no longer holds,
// which Teardown cleared, and makes no backend call on a closed Enforcer,
// without an installed ruleset, or for a pinhole on another interface than
// the installed ruleset's, which that ruleset left out. A failed apply marks
// the pinholes stale and logs one Warn.
func (e *Enforcer) closePinhole(id uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, ok := e.pinholes[id]
	if !ok {
		return
	}
	delete(e.pinholes, id)
	if e.closed || !e.hasInstalled || p.Interface != e.installedIface {
		return
	}
	if _, err := e.applyAtLocked(e.installed, e.installedIface, slog.LevelDebug); err != nil {
		e.pinholesStale = true
		e.logger.Warn("policy pinhole close not applied, the next apply removes it",
			"interface", p.Interface,
			"local", p.Local,
			"remote", p.Remote,
			"error", err,
		)
	}
}

// pinholeRulesLocked returns the allows of the open pinholes on iface, the
// interface of the apply: every inbound allow in the order the pinholes were
// opened, then every outbound allow in the same order. A pinhole on another
// interface is left out, and the first apply that leaves it out logs a Warn.
func (e *Enforcer) pinholeRulesLocked(iface string) []FirewallRule {
	ids := slices.Sorted(maps.Keys(e.pinholes))
	ins := make([]FirewallRule, 0, 2*len(ids))
	var outs []FirewallRule
	for _, id := range ids {
		h := e.pinholes[id]
		if h.Interface != iface {
			if !h.leftOut {
				h.leftOut = true
				e.pinholes[id] = h
				e.logger.Warn("policy pinhole left out, its interface is not the policy's",
					"interface", h.Interface,
					"policy_interface", iface,
					"local", h.Local,
					"remote", h.Remote,
				)
			}
			continue
		}
		in, out := h.rules()
		ins = append(ins, in)
		outs = append(outs, out)
	}
	return append(ins, outs...)
}

// AdmitsTCPDial reports whether the ruleset the backend holds lets a socket of
// the node send TCP from src, the node's mesh address, to dst. enforced is
// false, and admitted true, while enforcement is disabled, no backend exists,
// no ruleset is installed, or the Enforcer is closed.
//
// It enforces nothing: the kernel does, and a caller uses the answer only to
// name why a dial it already made failed. A ruleset admits the dial when one
// of its allow rules matches the dial's addresses, protocol and destination
// port, as FirewallRule.admits matches a connection event; the default deny
// alone, which the startup baseline and a pull with policy: null install,
// admits nothing.
func (e *Enforcer) AdmitsTCPDial(src netip.Addr, dst netip.AddrPort) (admitted, enforced bool) {
	return e.admitsDial(ipProtoTCP, src, dst)
}

// AdmitsUDPDial reports whether the ruleset the backend holds lets a socket of
// the node send UDP datagrams from src, the node's mesh address, to dst. It
// answers as AdmitsTCPDial does: enforced is false, and admitted true, while
// enforcement is disabled, no backend exists, no ruleset is installed, or the
// Enforcer is closed. Otherwise the dial is admitted when an allow rule for
// udp, or for every protocol, matches its addresses and destination port; a
// tcp rule admits no UDP dial, and the default deny alone admits nothing. A
// rule with a source port admits no dial of either protocol: a dial has no
// source port before it is made.
func (e *Enforcer) AdmitsUDPDial(src netip.Addr, dst netip.AddrPort) (admitted, enforced bool) {
	return e.admitsDial(ipProtoUDP, src, dst)
}

// admitsDial answers AdmitsTCPDial and AdmitsUDPDial for a dial of the IP
// protocol proto, ipProtoTCP or ipProtoUDP, from src to dst: it matches the
// dial as a connection event against the allow rules of the installed
// ruleset.
func (e *Enforcer) admitsDial(proto uint8, src netip.Addr, dst netip.AddrPort) (admitted, enforced bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.cfg.IsEnabled() || e.firewall == nil || !e.hasInstalled || e.closed {
		return true, false
	}
	ev := ConnEvent{Src: src, Dst: dst.Addr(), Protocol: proto, DstPort: dst.Port()}
	for i := range e.installedRules {
		r := &e.installedRules[i]
		if r.Action == "allow" && r.admits(ev) {
			return true, true
		}
	}
	return false, true
}

// untagged sorts a rule without a log tag after one with a tag.
func untagged(r FirewallRule) int {
	if r.LogTag == "" {
		return 1
	}
	return 0
}

// Preflight reports whether this node can enforce policy at all, without
// changing any kernel state. It answers the question the first
// ApplyFirewallRules would otherwise answer — but that call happens after
// registration has spent a redemption of its bootstrap token, so a node that
// can never install a chain has to learn it here instead.
//
// The two no-op paths of ApplyFirewallRules are no-ops here as well: with
// enforcement disabled or no firewall backend compiled in, there is no
// enforcement to be unable to perform. A backend that fails the probe is an
// error — that node was told to enforce and cannot.
func (e *Enforcer) Preflight() error {
	if !e.cfg.IsEnabled() {
		return nil
	}
	if e.firewall == nil {
		return nil
	}
	if err := e.firewall.Probe(); err != nil {
		return fmt.Errorf("policy: preflight: %w", err)
	}
	e.logger.Debug("firewall backend available", "chain", e.cfg.ChainName)
	return nil
}

// Teardown removes the firewall chain and its rules. It is safe to call when
// the firewall backend is nil. It clears the record of what is installed and
// applied, so Status no longer claims a ruleset the backend dropped, forgets
// every open pinhole, whose close then does nothing, and closes the
// Enforcer: Sync, ApplyFirewallRules and OpenPinhole touch the backend no
// more.
//
// DECISION: plexd up tears the chain down before it waits for the
// reconciler, which can still be inside a cycle whose pull it fetched before
// the shutdown. The dispatch handler syncs every pull, so without the close
// that cycle would install the chain again after Teardown removed it.
func (e *Enforcer) Teardown() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true
	e.installed, e.hasInstalled, e.installedRules, e.installedIface = nil, false, nil, ""
	e.pinholes, e.pinholesStale, e.pinholesRetryFailing = nil, false, false
	e.status.HasApplied, e.status.Applied = false, nil
	e.clearRejectedLocked()
	if e.firewall == nil {
		return nil
	}
	if err := e.firewall.FlushChain(e.cfg.ChainName); err != nil {
		return fmt.Errorf("policy: teardown: %w", err)
	}
	if err := e.firewall.DeleteChain(e.cfg.ChainName); err != nil {
		return fmt.Errorf("policy: teardown: %w", err)
	}
	return nil
}
