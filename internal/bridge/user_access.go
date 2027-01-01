// Package bridge provides bridge mode functionality including user access integration.
package bridge

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/hostfw"
	"github.com/plexsphere/plexd/internal/policy"
)

// The reasons a user access provider is down for. Each is the reason of the
// provider's entry in a user access status report and of its "user access
// provider down" line. The control plane's agent contract lists every one, and
// the control plane stores any token of the reason grammar.
const (
	// UserAccessReasonInvalidProvider: a member of the entry is missing or
	// malformed, or the entry clashes with an earlier one of the block. It is
	// not retried until the entry changes.
	UserAccessReasonInvalidProvider = "invalid_provider"
	// UserAccessReasonKindNotServed: this plexd serves no provider of the
	// kind, because the platform has no mesh source rewrite, as no platform
	// but Linux, macOS and Windows has one, the kind is unknown, or no client
	// of the kind is built in. It is not retried until the entry changes.
	UserAccessReasonKindNotServed = "kind_not_served"
	// UserAccessReasonKeyUnavailable: the key of a wireguard provider's
	// interface could not be read or created.
	UserAccessReasonKeyUnavailable = "key_unavailable"
	// UserAccessReasonBindFailed: the interface of a wireguard provider
	// cannot listen on its port, which another socket holds.
	UserAccessReasonBindFailed = "bind_failed"
	// UserAccessReasonSetupFailed: the provider's interface, its forwarding
	// or its source rewrite could not be set up, or a tailscale provider has
	// no mesh CIDR to advertise.
	UserAccessReasonSetupFailed = "setup_failed"
	// UserAccessReasonAuthSecretNotListed: the secret inventory does not list
	// the Secret a vendor provider names.
	UserAccessReasonAuthSecretNotListed = "auth_secret_not_listed"
	// UserAccessReasonAuthSecretUnreadable: the inventory lists the Secret,
	// but it could not be fetched.
	UserAccessReasonAuthSecretUnreadable = "auth_secret_unreadable"
	// UserAccessReasonJoinFailed: the vendor client did not join its network
	// with the key, or reports no interface after it did.
	UserAccessReasonJoinFailed = "join_failed"
	// UserAccessReasonClientMissing: the host has no client of the kind.
	UserAccessReasonClientMissing = "client_missing"
	// UserAccessReasonPolicyNotApplied: the provider's current device rules
	// are not in force, or the platform cannot judge the traffic of its
	// vendor client, so nothing the provider's devices send is forwarded.
	UserAccessReasonPolicyNotApplied = "policy_not_applied"
)

// The reasons a device of a wireguard provider is not served, the reason of a
// "user access device not served" line. The provider stays up.
const (
	userAccessDeviceInvalidKey       = "invalid_public_key"
	userAccessDeviceInvalidAddress   = "invalid_address"
	userAccessDeviceOutsidePool      = "address_outside_pool"
	userAccessDeviceInterfaceAddress = "address_is_interface"
	userAccessDeviceDuplicateKey     = "duplicate_public_key"
	userAccessDeviceDuplicateAddress = "duplicate_address"
	userAccessDeviceConfigureFailed  = "configure_failed"
)

// SecretValueFetcher reads the value of one version of a Secret the node may
// read: the key a vendor user access provider joins its network with.
type SecretValueFetcher interface {
	FetchSecretValue(ctx context.Context, name string, version int) ([]byte, error)
}

// DeviceRules applies the device rules of the providers: what the devices of
// one provider may send into the mesh and to the bridge's own mesh address.
// *policy.DeviceEnforcer implements it. It takes interfaces by the operating
// system's name.
type DeviceRules interface {
	// Apply puts the rules of p in force on p.Interface, in place of the
	// ones before; without a rule nothing passes. After an error the ones
	// before or the new ones may be in force, or none.
	Apply(p policy.ProviderRules) error
	// Keep removes the rules of every interface not in ifaces, also those a
	// process that was killed left behind.
	Keep(ifaces []string) error
}

// UserAccessDeps are what a UserAccessManager serves providers with.
type UserAccessDeps struct {
	// Access creates and removes the interfaces of wireguard providers.
	Access AccessController
	// Routes switches forwarding on between a provider's interface and the
	// mesh interface. Without ReleaseForwarding the manager never switches
	// it off: a provider's interface is deleted with the provider, and on
	// Linux the knob DisableForwarding would turn is the mesh interface's
	// own, which belongs to the bridge manager.
	Routes RouteController
	// ReleaseForwarding gives back every forwarding pair the manager claimed
	// with Routes.DisableForwarding: when a provider that is up is torn down,
	// and when a bring-up fails after its forwarding was switched on. It is
	// for a platform with one forwarding knob for the whole host, macOS,
	// whose route controller restores the knob once its last pair lets go.
	ReleaseForwarding bool
	// Rewriter rewrites the source of device traffic to the bridge's mesh
	// address: nftables on Linux, pf on macOS, and on Windows
	// wireguard.MeshRewriter inside the process, between a wireguard
	// provider's device and the mesh device. A vendor client's adapter is no
	// device of the process, so on Windows it gets no rewrite: the vendor's
	// client already sends with the host's address, and, while device rules
	// are applied, is served only when its provider carries none. nil, on a
	// platform without a rewrite: it serves no provider; one that passes its
	// checks reads kind_not_served, one that fails them invalid_provider.
	Rewriter MeshSourceRewriter
	// Keys keeps the private key of each wireguard provider's interface. It
	// must not be nil.
	Keys *InterfaceKeyStore
	// Secrets fetches a vendor provider's join key. It must not be nil while
	// Clients holds a client.
	Secrets SecretValueFetcher
	// Clients holds the vendor client of each vendor kind this plexd serves,
	// by kind. A kind without a client reads kind_not_served.
	Clients map[string]UserAccessClient
	// MeshInterface is the name of the mesh interface.
	MeshInterface string
	// MeshCIDR is the Domain mesh prefix a tailscale provider advertises as
	// a route; empty when the node has none, which leaves a tailscale
	// provider down with setup_failed.
	MeshCIDR string
	// ForwardPaths is the host firewall guard's set of forwarded paths
	// (internal/hostfw): a provider that forwards into the mesh adds both
	// directions between the mesh interface and its interface, with its id,
	// and removes them when it is torn down. nil, as on a platform without a
	// guard, does nothing.
	ForwardPaths hostfw.Paths
	// DeviceRules applies the device rules of each provider that carries
	// some, an empty list included, before the provider's interface forwards
	// anything or has a peer. nil applies none: every provider is forwarded
	// unfiltered, whatever its rules.
	DeviceRules DeviceRules
	// VendorTrafficOnInterface is whether what the users of a vendor client
	// send arrives on the client's interface, where DeviceRules judges it.
	// It is true on Linux alone: elsewhere the clients route subnet traffic
	// in user space, so a tailscale or netbird provider with rules is down
	// with policy_not_applied. Its client is not started, and is disconnected
	// at each attempt, whoever connected it.
	VendorTrafficOnInterface bool
	Logger                   *slog.Logger
}

// UserAccessManager serves the user access providers of the state pull's
// bridge.user_access block: a WireGuard interface for each wireguard provider,
// and a joined vendor client for each tailscale or netbird provider, each
// forwarding into the mesh with its source rewritten to the bridge's mesh
// address. Each provider is served on its own, so one that is down leaves the
// others up. UserAccessManager is concurrent-safe via mu.
//
// TakeRules, Apply, SyncSecretInventory and Retry are called from the
// reconciler's goroutine alone. The last three fetch a Secret and start a
// vendor client outside mu, so Teardown and the status readers do not wait for
// a join.
type UserAccessManager struct {
	access    AccessController
	routes    RouteController
	rewriter  MeshSourceRewriter
	keys      *InterfaceKeyStore
	secrets   SecretValueFetcher
	clients   map[string]UserAccessClient
	meshIface string
	meshCIDR  string
	logger    *slog.Logger
	now       func() time.Time

	// releaseForwarding is UserAccessDeps.ReleaseForwarding.
	releaseForwarding bool
	// forwardPaths is UserAccessDeps.ForwardPaths. It is safe for
	// concurrent use and never blocks on the firewall, so the manager calls
	// it under mu.
	forwardPaths hostfw.Paths
	// deviceRules is UserAccessDeps.DeviceRules. The manager calls it under
	// mu, as it calls the controllers.
	deviceRules DeviceRules
	// vendorOnInterface is UserAccessDeps.VendorTrafficOnInterface.
	vendorOnInterface bool

	// mu protects the fields below from concurrent access by the reconcile
	// loop, Teardown and the status readers.
	mu sync.Mutex

	active bool
	// ctx is the context the vendor clients run under; Teardown cancels it.
	ctx    context.Context
	cancel context.CancelFunc
	// enabled is the Enabled of the last applied block.
	enabled bool
	// providers holds every provider of the last applied block with a valid,
	// unrepeated id, in block order; none while the block is not enabled.
	providers []*userAccessProvider
	// inventory is the last secret inventory, version by Secret name; nil
	// until the first SyncSecretInventory.
	inventory map[string]int
	// invalidIDs holds the "user access provider down" lines of the last
	// block Apply or TakeRules got for entries without state, so each is
	// logged once.
	invalidIDs map[string]struct{}
	// applied is whether an Apply ran since Setup. keepRules calls nothing
	// before: the pull handler runs ahead of the reconcile handler, and a
	// Keep without names would remove the rules a killed process left on a
	// vendor interface that still forwards.
	applied bool
	// pending is whether the last block TakeRules got lists other providers
	// than the manager holds, which an Apply has to bring in line.
	pending bool
	// leftover holds, by the operating system's name, the interfaces on which
	// the peers or the client of a provider may still send although it is
	// down or gone, each with the empty rule set that closes it. Each stays
	// in every Keep until the rules of a provider are in force on it again,
	// one without rules is up on it, or a failed bring-up removed it.
	leftover map[string]policy.ProviderRules
	// clientOf holds, by vendor kind, the key of the provider whose users the
	// client may carry: the one it was last started for, or whose rules judge
	// a client that may run although plexd did not start it. It is "" while
	// that may be more than one.
	clientOf map[string]string
	// clientIface holds, by vendor kind, the interface the client reported at
	// its last start in this run, and until then the one it takes by default.
	clientIface map[string]string

	// changed carries ReportChanged's signal; capacity 1.
	changed chan struct{}
}

// userAccessConnectedAge is the oldest handshake that counts a device of a
// wireguard provider as connected.
const userAccessConnectedAge = 180 * time.Second

// userAccessProvider is what the manager holds for one provider of the block.
// Its fields are read and written under the manager's mu while the manager
// holds it; Teardown stops the providers it detached outside mu.
type userAccessProvider struct {
	// entry is the provider as the last block Apply served lists it, or a
	// later one TakeRules took over; its ID is as pulled.
	entry api.UserAccessProvider
	// key is the id lower-cased, which names the key file and the interface.
	key string
	// check is why the entry is invalid_provider, nil when it passed its own
	// checks.
	check error

	// settled is false until the first attempt to bring the provider up has
	// an outcome; an unsettled provider is not reported. Only a vendor join,
	// which runs outside mu, leaves a provider unsettled for a while.
	settled bool
	up      bool
	// reason says why the provider is down; empty while it is up.
	reason string
	// attempts counts the consecutive failed attempts; nextAttempt is when
	// Retry may try again.
	attempts    int
	nextAttempt time.Time
	// refusal is the text of the error that last kept the device rules from
	// going in force, which a later attempt may fail with otherwise.
	refusal string
	// superseded is whether the last pulled block no longer lists the
	// provider as the manager holds it. The Apply of the same cycle replaces
	// or removes it, and Retry leaves it down until then.
	superseded bool

	// iface is the interface the provider serves on while it is up: its
	// WireGuard interface, or the one its vendor client reports. It is the
	// name the access controller, the status report and the log lines take.
	iface string
	// osIface is the name the operating system knows iface by, which
	// forwarding and the source rewrite take: the utunN behind a wireguard
	// provider's interface on macOS, and iface itself everywhere else.
	osIface string
	// forwarded holds the two directions forwardIntoMesh handed the host
	// firewall guard while the provider is up. They are kept as handed
	// over, because an Apply that keeps the provider may list its id in
	// another case, and stopProvider has to remove the paths the guard
	// holds.
	forwarded []hostfw.Path

	// pool and ifaceAddr are the pool of a wireguard provider and its
	// interface's address in it, as of the last attempt to bring it up. They
	// outlast the interface, because the rule set that closes one that was
	// not removed names the pool.
	pool      netip.Prefix
	ifaceAddr netip.Addr

	// A wireguard provider while it is up: the public key of its interface,
	// the devices configured on the interface by public key, and the "user
	// access device not served" lines logged for its devices.
	publicKey string
	devices   map[string]userAccessDevice
	skipped   map[deviceSkip]struct{}

	// client is a vendor provider's client while it is up.
	client UserAccessClient

	// judged is the interface the provider's device rules judge, by the
	// operating system's name, whether or not the last ones went in force
	// there; empty without rules. keepRules names it. A wireguard provider
	// clears it when its interface goes, since macOS hands a freed utunN to
	// the next device. A vendor provider keeps it while the block lists it,
	// down or up, because its client may run while it is down.
	judged string
	// unfiltered is whether the line on a provider without device rules was
	// logged; it is logged once while the rules are absent.
	unfiltered bool
}

// userAccessDevice is a device configured on a provider's interface.
type userAccessDevice struct {
	id      string
	address netip.Addr
}

// deviceSkip identifies a "user access device not served" line.
type deviceSkip struct {
	deviceID string
	reason   string
}

// userAccessJoin is one vendor join that runs outside mu: the fetch of the
// provider's Secret, at the version the inventory lists, and the client's
// start under the manager's context.
type userAccessJoin struct {
	p       *userAccessProvider
	client  UserAccessClient
	secret  string
	version int
	ctx     context.Context
}

// NewUserAccessManager creates a UserAccessManager. It serves nothing until
// Setup.
func NewUserAccessManager(deps UserAccessDeps) *UserAccessManager {
	return &UserAccessManager{
		access:    deps.Access,
		routes:    deps.Routes,
		rewriter:  deps.Rewriter,
		keys:      deps.Keys,
		secrets:   deps.Secrets,
		clients:   deps.Clients,
		meshIface: deps.MeshInterface,
		meshCIDR:  deps.MeshCIDR,
		logger:    deps.Logger,
		now:       time.Now,
		changed:   make(chan struct{}, 1),

		releaseForwarding: deps.ReleaseForwarding,
		forwardPaths:      deps.ForwardPaths,
		deviceRules:       deps.DeviceRules,
		vendorOnInterface: deps.VendorTrafficOnInterface,
	}
}

// Setup removes what a process that was killed left behind, with
// CleanupUserAccess, so that a provider's interface can be created again
// under its name, creates the context the vendor clients run under, and marks
// the manager active. A failed cleanup fails Setup and leaves the manager
// inactive.
func (m *UserAccessManager) Setup() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.active {
		return nil
	}
	if err := CleanupUserAccess(m.access, m.rewriter); err != nil {
		return fmt.Errorf("bridge: user access: clean up: %w", err)
	}
	m.ctx, m.cancel = context.WithCancel(context.Background())
	m.leftover = make(map[string]policy.ProviderRules)
	m.clientOf = make(map[string]string)
	m.clientIface = map[string]string{
		api.UserAccessKindTailscale: tailscaleInterface,
		api.UserAccessKindNetbird:   netbirdInterface,
	}
	m.active = true

	m.logger.Info("user access manager started", "component", "bridge")
	return nil
}

// Teardown stops every vendor client, removes every source rewrite and every
// interface, cancels the context the clients run under and marks the manager
// inactive. It keeps the key files, so a provider comes back with its key
// after a restart. Errors are joined; the cleanup continues past a failure.
// Idempotent: calling Teardown when inactive returns nil. It leaves the
// device rules in force, because a vendor client that does not count as
// running is not stopped; plexd up removes them once the mesh interface is
// gone. It signals ReportChanged when it returns.
func (m *UserAccessManager) Teardown() error {
	defer m.signalReport()
	m.mu.Lock()
	if !m.active {
		m.mu.Unlock()
		return nil
	}
	held := m.providers
	cancel := m.cancel
	m.active = false
	m.enabled = false
	m.providers = nil
	m.inventory = nil
	m.invalidIDs = nil
	m.applied = false
	m.pending = false
	m.mu.Unlock()

	// Nothing reads the held providers once the manager is inactive, and a
	// join that finishes now stops its own client. A provider that is up goes
	// before cancel, which ends its client's daemon, and one that is down after
	// it, because its client gives no status while it starts.
	var errs []error
	stop := func(p *userAccessProvider) {
		if _, err := m.stopProvider(p); err != nil {
			errs = append(errs, err)
		}
	}
	var down []*userAccessProvider
	for _, p := range held {
		if p.up {
			stop(p)
		} else {
			down = append(down, p)
		}
	}
	cancel()
	for _, p := range down {
		stop(p)
	}

	if len(errs) == 0 {
		m.logger.Info("user access manager stopped", "component", "bridge")
	}
	return errors.Join(errs...)
}

// Apply serves the block whole. It does nothing while the manager is not
// active.
//
//   - The key files of every provider the block lists are kept, whatever
//     Enabled says, and every other key file is deleted; the zero block
//     deletes them all.
//   - A block with Enabled false serves no provider.
//   - A held provider the block does not serve is torn down.
//   - A held provider whose entry is unchanged is kept: a wireguard provider
//     unchanged in its listen_port and address_pool, a vendor provider
//     unchanged in its auth_secret_name. The devices of a running wireguard
//     interface are brought in line with the entry by public key. Any other
//     change tears the provider down and brings it up again, with its kept
//     key.
//   - Changed device rules of a kept provider are put in force in place. When
//     they cannot be, the provider is stopped and reads policy_not_applied.
//   - A new provider is brought up, and so is one that reads
//     policy_not_applied and whose rules changed, in block order.
//
// A provider that cannot be brought up is down with its reason, and Retry
// tries again when the reason allows it. Apply ends, after every join it
// started, with one Keep of the interfaces whose device rules stay in force,
// and signals ReportChanged when it returns.
func (m *UserAccessManager) Apply(ctx context.Context, block api.UserAccessConfig) {
	defer m.signalReport()
	m.mu.Lock()
	if !m.active {
		m.mu.Unlock()
		return
	}
	m.enabled = block.Enabled
	m.applied = true
	m.pending = false

	keep := make(map[string]struct{})
	for _, e := range block.Providers {
		if api.ValidUserAccessProviderID(e.ID) {
			keep[strings.ToLower(e.ID)] = struct{}{}
		}
	}
	var entries []api.UserAccessProvider
	if block.Enabled {
		entries = block.Providers
	}
	planned := m.planLocked(entries)

	held := make(map[string]*userAccessProvider, len(m.providers))
	for _, p := range m.providers {
		held[p.key] = p
	}
	listed := make(map[string]struct{}, len(planned))
	// kept holds the providers that stay, each with what kept its rules from
	// going in force.
	kept := make(map[*userAccessProvider]error)
	var next []*userAccessProvider
	for _, np := range planned {
		listed[np.key] = struct{}{}
		p := held[np.key]
		if p != nil {
			m.claimLocked(p, np)
		}
		if p != nil && p.unchanged(np) {
			kept[p] = m.refreshLocked(p, p.take(np.entry))
			next = append(next, p)
			continue
		}
		if p != nil {
			np.unfiltered = p.unfiltered && np.entry.Rules == nil
		}
		next = append(next, np)
	}

	for _, p := range m.providers {
		if _, ok := kept[p]; ok {
			continue
		}
		_, relisted := listed[p.key]
		iface := p.iface
		if m.stopLocked(p) && !relisted {
			m.logger.Info("user access provider removed",
				"component", "bridge",
				"provider_id", p.entry.ID,
				"interface", iface,
			)
		}
	}
	m.providers = next

	if err := m.keys.Prune(keep); err != nil {
		m.logger.Error("bridge: user access: prune keys failed",
			"component", "bridge",
			"error", err,
		)
	}

	m.takeDownLocked(kept, false)
	m.takeDownLocked(kept, true)
	var joins []*userAccessJoin
	for _, p := range next {
		// A provider without a time for its next attempt is new, or it got
		// other rules after the last ones could not be applied.
		if p.up || !p.nextAttempt.IsZero() {
			continue
		}
		if j := m.attemptLocked(p); j != nil {
			joins = append(joins, j)
		}
	}
	m.mu.Unlock()

	m.runJoins(ctx, joins)
	m.keepRules()
}

// TakeRules puts the device rules of a pulled block in force on the providers
// the manager holds. The pull handler calls it ahead of Retry, whose joins can
// take minutes, and ahead of every reconcile handler of the cycle, one of
// which may give a mesh address the rules before still allow to another node.
// It does nothing without a DeviceRules, and nothing while the manager is not
// active.
//
//   - A held provider that Apply would keep takes the pulled entry over, and
//     its devices and rules are brought in line as Apply does it. Retry then
//     brings one that is down up under the pulled entry, and at once when it
//     reads policy_not_applied and its rules changed.
//   - Any other held provider is superseded: the Apply of the cycle removes or
//     replaces it, and Retry leaves it down until then. With rules, its own or
//     those the block carries for it, its interface passes nothing meanwhile,
//     and one that was up reads policy_not_applied; one that is down keeps its
//     reason. It is stopped when the interface cannot be closed, or when
//     nothing on this platform judges its client.
//   - The client of a vendor provider with rules may run although no held
//     provider judges it or is up on it. Its interface passes nothing until
//     Apply then, or, where nothing judges it, it is disconnected.
//
// TakeRules brings no provider up, joins no network and calls no Keep. It
// signals ReportChanged when it returns.
//
// overdue is whether the block of the call before listed other providers than
// the manager held and no Apply ran since. The reconciler calls no reconcile
// handler for a pull that equals the last state every handler applied, also
// when a later cycle changed the providers and another handler failed in it.
// What TakeRules superseded would stay down then, so the caller applies the
// block.
func (m *UserAccessManager) TakeRules(block api.UserAccessConfig) (overdue bool) {
	if m.deviceRules == nil {
		return false
	}
	defer m.signalReport()
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active {
		return false
	}
	// A closing that failed is repeated ahead of everything that takes long.
	m.closeLeftoverLocked()
	var entries []api.UserAccessProvider
	if block.Enabled {
		entries = block.Providers
	}
	planned := m.planLocked(entries)
	listed := make(map[string]*userAccessProvider)
	for _, np := range planned {
		listed[np.key] = np
	}
	kept := 0
	errs := make(map[*userAccessProvider]error)
	for _, p := range m.providers {
		np := listed[p.key]
		if np != nil {
			m.claimLocked(p, np)
		}
		if np != nil && p.unchanged(np) {
			errs[p] = m.refreshLocked(p, p.take(np.entry))
			kept++
			continue
		}
		p.superseded = true
		switch {
		case !p.up:
			// The client of a vendor provider may run although plexd did not
			// start it.
			m.rememberLocked(p, p.judged)
		case p.judged != "":
			errs[p] = m.deviceRules.Apply(p.noRules(p.judged))
		case np != nil && m.judges(np):
			// claimLocked named no interface: nothing judges the client.
			errs[p] = errNotJudged(p.entry.Kind)
		}
	}
	m.takeDownLocked(errs, false)
	m.shutClientsLocked(planned)
	m.takeDownLocked(errs, true)

	overdue = m.pending
	m.pending = kept < max(len(m.providers), len(listed))
	return overdue
}

// shutClientsLocked keeps the client of each vendor provider of planned with
// rules out of the mesh until Apply. The host may have started the client
// before, and the Apply that judges it comes behind the mesh peers and joins
// that can take minutes. It leaves out a client whose provider stays, which is
// judged already, and one a held provider is up on, which carries the users of
// that one until Apply stops it. The caller holds mu.
func (m *UserAccessManager) shutClientsLocked(planned []*userAccessProvider) {
	for _, np := range planned {
		kind := np.entry.Kind
		client := m.clients[kind]
		if client == nil || np.check != nil || !m.judges(np) ||
			slices.ContainsFunc(m.providers, func(p *userAccessProvider) bool {
				return p.entry.Kind == kind && (p.up || p.key == np.key && !p.superseded)
			}) {
			continue
		}
		if m.vendorOnInterface {
			m.rememberLocked(np, m.clientIface[kind])
			continue
		}
		if err := client.Leave(); err != nil {
			m.logger.Error("bridge: user access: disconnect client failed",
				"component", "bridge",
				"provider_id", np.entry.ID,
				"kind", kind,
				"error", err,
			)
		}
	}
}

// SyncSecretInventory replaces the secret inventory the vendor providers take
// their Secret's version from, then calls Retry. A provider that is up keeps
// its join when the inventory lists a new version of its Secret or none; the
// version the inventory lists is used at the next join. It does nothing while
// the manager is not active.
func (m *UserAccessManager) SyncSecretInventory(ctx context.Context, inventory []api.NodeStateSecret) {
	m.mu.Lock()
	if !m.active {
		m.mu.Unlock()
		return
	}
	m.inventory = secretInventory(inventory)
	m.mu.Unlock()

	m.Retry(ctx)
}

// Retry brings up again every provider that is down for bind_failed,
// setup_failed, key_unavailable, auth_secret_not_listed,
// auth_secret_unreadable, join_failed, client_missing or policy_not_applied
// and whose next attempt is due on the manager's clock. The delay after a
// failed attempt is 5 s, doubling per consecutive failure to 60 s, or the
// Retry-After of an API error when that is longer. invalid_provider and
// kind_not_served are not retried until the entry changes, and a provider
// TakeRules superseded is left to Apply. After the run's first Apply it ends,
// after its joins, with one Keep of the interfaces whose device rules stay in
// force, whether or not a provider was due. It does nothing while the manager
// is not active. It signals ReportChanged when it returns.
func (m *UserAccessManager) Retry(ctx context.Context) {
	defer m.signalReport()
	m.mu.Lock()
	if !m.active {
		m.mu.Unlock()
		return
	}
	now := m.now()
	var joins []*userAccessJoin
	for _, p := range m.providers {
		if p.up || !p.settled || p.superseded || !retryable(p.reason) || now.Before(p.nextAttempt) {
			continue
		}
		if j := m.attemptLocked(p); j != nil {
			joins = append(joins, j)
		}
	}
	m.mu.Unlock()

	m.runJoins(ctx, joins)
	m.keepRules()
}

// retryable reports whether Retry brings a provider down for reason up again.
func retryable(reason string) bool {
	switch reason {
	case UserAccessReasonBindFailed, UserAccessReasonSetupFailed, UserAccessReasonKeyUnavailable,
		UserAccessReasonAuthSecretNotListed, UserAccessReasonAuthSecretUnreadable,
		UserAccessReasonJoinFailed, UserAccessReasonClientMissing,
		UserAccessReasonPolicyNotApplied:
		return true
	}
	return false
}

// ProviderReports returns one report per provider of the last applied block
// with a valid id no earlier entry carried, in block order, and nil while the
// manager is not active. A provider whose first attempt has no outcome yet, a
// vendor provider joining for the first time, is left out until it has one.
//
// A provider that is down reports its reason, and one that TakeRules superseded
// and closed reads policy_not_applied until Apply. A wireguard provider that is
// up reports the public key of its interface and how many of the devices
// configured on it completed a handshake at most 180 s ago on the manager's
// clock, read with one PeerHandshakes call per such provider; a failed read
// counts none.
func (m *UserAccessManager) ProviderReports() []UserAccessProviderReport {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active {
		return nil
	}
	out := make([]UserAccessProviderReport, 0, len(m.providers))
	for _, p := range m.providers {
		if !p.settled {
			continue
		}
		r := UserAccessProviderReport{ProviderID: p.entry.ID, Kind: p.entry.Kind}
		r.Health, r.Reason = p.health()
		if r.Health == api.UserAccessHealthUp {
			r.PublicKey = p.publicKey
			r.ConnectedDevices = m.connectedDevicesLocked(p)
		}
		out = append(out, r)
	}
	return out
}

// ReportChanged returns the channel the manager signals, without blocking,
// when what ProviderReports returns may have changed: at the end of every
// Apply, every TakeRules on a bridge that applies device rules, every Retry,
// and so every SyncSecretInventory, and Teardown. Several signals before the
// reader wakes collapse into one. The signals are liberal; the reader compares
// before it acts. A change of connected devices alone signals nothing.
func (m *UserAccessManager) ReportChanged() <-chan struct{} {
	return m.changed
}

// signalReport signals ReportChanged without blocking: a full channel already
// carries the signal.
func (m *UserAccessManager) signalReport() {
	select {
	case m.changed <- struct{}{}:
	default:
	}
}

// health returns the health and the reason the reports give for p. A provider
// that TakeRules superseded and closed is down until Apply, since it applies no
// rules of the last pull.
func (p *userAccessProvider) health() (health, reason string) {
	switch {
	case !p.up:
		return api.UserAccessHealthDown, p.reason
	case p.superseded && p.judged != "":
		return api.UserAccessHealthDown, UserAccessReasonPolicyNotApplied
	}
	return api.UserAccessHealthUp, ""
}

// connectedDevicesLocked returns how many devices configured on the interface
// of p, a wireguard provider that is up, completed a handshake at most
// userAccessConnectedAge ago on the manager's clock. It reads the interface
// once; a failed read counts none and is logged at Debug. Any other provider
// counts none. The caller holds mu.
func (m *UserAccessManager) connectedDevicesLocked(p *userAccessProvider) int {
	if !p.up || p.entry.Kind != api.UserAccessKindWireGuard {
		return 0
	}
	handshakes, err := m.access.PeerHandshakes(p.iface)
	if err != nil {
		m.logger.Debug("bridge: user access: read handshakes failed",
			"component", "bridge",
			"provider_id", p.entry.ID,
			"interface", p.iface,
			"error", err,
		)
		return 0
	}
	now := m.now()
	n := 0
	for pk := range p.devices {
		// wgctrl gives a zero time for a peer that never completed a
		// handshake.
		if at, ok := handshakes[pk]; ok && !at.IsZero() && now.Sub(at) <= userAccessConnectedAge {
			n++
		}
	}
	return n
}

// UserAccessStatus returns the user access status for the node API's
// status.user-access report: the Enabled of the last applied block and one
// entry per provider the manager holds, in block order, with the health, the
// reason and the count of connected devices ProviderReports reports. It returns
// nil while the manager is not active.
func (m *UserAccessManager) UserAccessStatus() *api.UserAccessInfo {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.active {
		return nil
	}
	info := &api.UserAccessInfo{Enabled: m.enabled}
	for _, p := range m.providers {
		if !p.settled {
			continue
		}
		pi := api.UserAccessProviderInfo{
			ID:        p.entry.ID,
			Slug:      p.entry.Slug,
			Kind:      p.entry.Kind,
			Interface: p.iface,
			Devices:   len(p.devices),
		}
		pi.Health, pi.Reason = p.health()
		if pi.Health == api.UserAccessHealthUp {
			pi.ConnectedDevices = m.connectedDevicesLocked(p)
		}
		if p.entry.Kind == api.UserAccessKindWireGuard {
			pi.ListenPort = p.entry.ListenPort
		}
		info.Providers = append(info.Providers, pi)
	}
	return info
}

// planLocked returns the state of each entry with a valid id no earlier entry
// carried, compared without case, in block order, with the verdict of the
// entry's own checks. An entry with an invalid or repeated id gets no state,
// since the control plane refuses a whole report for one; it is logged once
// while the block lists it. The caller holds mu.
//
// A wireguard entry claims its interface name and a vendor entry its kind,
// whatever the rest of its checks say, so a later entry's verdict depends
// only on the ids and kinds before it.
func (m *UserAccessManager) planLocked(entries []api.UserAccessProvider) []*userAccessProvider {
	var out []*userAccessProvider
	seen := make(map[string]struct{})
	ifaces := make(map[string]struct{})
	kinds := make(map[string]struct{})
	logged := make(map[string]struct{})
	for _, e := range entries {
		var invalid error
		key := strings.ToLower(e.ID)
		if !api.ValidUserAccessProviderID(e.ID) {
			invalid = errors.New("the id is no UUID other than the zero UUID")
		} else if _, dup := seen[key]; dup {
			invalid = errors.New("an earlier provider of the block has the same id")
		}
		if invalid != nil {
			line := e.ID + "\x00" + invalid.Error()
			logged[line] = struct{}{}
			if _, ok := m.invalidIDs[line]; !ok {
				m.logDown(e, UserAccessReasonInvalidProvider, invalid)
			}
			continue
		}
		seen[key] = struct{}{}

		var check error
		switch e.Kind {
		case api.UserAccessKindWireGuard:
			_, _, check = wireGuardEntry(e)
			name := userAccessInterfaceName(key)
			if _, taken := ifaces[name]; taken && check == nil {
				check = fmt.Errorf("an earlier provider of the block takes the interface name %s", name)
			}
			ifaces[name] = struct{}{}
		case api.UserAccessKindTailscale, api.UserAccessKindNetbird:
			if !api.ValidSecretName(e.AuthSecretName) {
				check = fmt.Errorf("auth_secret_name %q is no Secret name", e.AuthSecretName)
			} else if _, taken := kinds[e.Kind]; taken {
				check = fmt.Errorf("an earlier provider of the block has the kind %s", e.Kind)
			}
			kinds[e.Kind] = struct{}{}
		}
		out = append(out, &userAccessProvider{entry: e, key: key, check: check})
	}
	m.invalidIDs = logged
	return out
}

// unchanged reports whether the held provider p serves np's entry as it is:
// same kind, same verdict of the checks, and for a wireguard provider the same
// listen_port and address_pool, for a vendor provider the same
// auth_secret_name. Slug, max_devices, devices and rules change in place.
func (p *userAccessProvider) unchanged(np *userAccessProvider) bool {
	old, e := p.entry, np.entry
	if old.Kind != e.Kind || errText(p.check) != errText(np.check) {
		return false
	}
	switch e.Kind {
	case api.UserAccessKindWireGuard:
		return old.ListenPort == e.ListenPort && old.AddressPool == e.AddressPool
	case api.UserAccessKindTailscale, api.UserAccessKindNetbird:
		return old.AuthSecretName == e.AuthSecretName
	}
	return true
}

// claimLocked names the interface p serves on as judged when np, the entry the
// block lists for p now, carries rules. An entry without rules judged none, and
// an interface that something may still send on after a call that failed is
// closed only when it is judged. The client of a vendor provider is judged on
// Linux alone. The caller holds mu.
func (m *UserAccessManager) claimLocked(p, np *userAccessProvider) {
	if p.up && m.judges(np) && (p.entry.Kind == api.UserAccessKindWireGuard || m.vendorOnInterface) {
		p.judged = p.osIface
	}
}

// take replaces the entry of p by one it serves as it is, and reports whether
// the device rules changed. Rules that turned absent judge no interface. A
// provider that is down because its rules could not be applied is due at once
// when it gets others.
func (p *userAccessProvider) take(entry api.UserAccessProvider) (rulesChanged bool) {
	rulesChanged = !reflect.DeepEqual(p.entry.Rules, entry.Rules)
	p.entry = entry
	p.superseded = false
	if entry.Rules == nil {
		p.judged = ""
	}
	if rulesChanged && p.reason == UserAccessReasonPolicyNotApplied {
		p.attempts, p.nextAttempt = 0, time.Time{}
	}
	return rulesChanged
}

// errText returns err's text, or "" for nil.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// wireGuardEntry checks the members of a wireguard entry and returns its pool,
// masked, and the interface's address in it, the pool's first host address.
func wireGuardEntry(e api.UserAccessProvider) (netip.Prefix, netip.Addr, error) {
	if e.ListenPort < 1 || e.ListenPort > 65535 {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("listen_port %d is outside 1 to 65535", e.ListenPort)
	}
	pool, err := netip.ParsePrefix(e.AddressPool)
	if err != nil || !pool.Addr().Is4() || pool.Bits() > 30 {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("address_pool %q is no IPv4 prefix of length 30 or shorter", e.AddressPool)
	}
	pool = pool.Masked()
	return pool, pool.Addr().Next(), nil
}

// userAccessInterfaceName returns the name of a wireguard provider's
// interface: UserAccessInterfacePrefix and the last 8 hex digits of its id,
// lower case, wg-ua-a0a0a0e1 for 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1. The
// first digits of a UUIDv7 are its timestamp and repeat for providers created
// within a minute. The 14 characters fit the kernel's limit of 15. id is a
// valid provider id.
func userAccessInterfaceName(id string) string {
	id = strings.ToLower(id)
	return UserAccessInterfacePrefix + id[len(id)-8:]
}

// attemptLocked tries to bring p up. A wireguard provider's attempt completes
// here; a vendor provider's checks run here, and its fetch and start are
// returned as a join to run outside mu, or nil when a check failed. The
// caller holds mu.
func (m *UserAccessManager) attemptLocked(p *userAccessProvider) *userAccessJoin {
	if p.check != nil {
		m.downLocked(p, UserAccessReasonInvalidProvider, p.check)
		return nil
	}
	switch p.entry.Kind {
	case api.UserAccessKindWireGuard:
		if m.rewriter == nil {
			m.downLocked(p, UserAccessReasonKindNotServed, errors.New("this platform has no mesh source rewrite"))
			return nil
		}
		m.bringUpWireGuardLocked(p)
		return nil
	case api.UserAccessKindTailscale, api.UserAccessKindNetbird:
		return m.prepareJoinLocked(p)
	default:
		m.downLocked(p, UserAccessReasonKindNotServed, fmt.Errorf("kind %q is not known", p.entry.Kind))
		return nil
	}
}

// bringUpWireGuardLocked creates a wireguard provider's interface with its
// kept key on its port, with the first host address of its pool, puts its
// device rules in force, switches forwarding on into the mesh, rewrites the
// source of what the interface forwards there, and configures its devices, so
// that no peer exists before the rules stand. A failure after the interface
// was created removes it again. The caller holds mu.
func (m *UserAccessManager) bringUpWireGuardLocked(p *userAccessProvider) {
	name := userAccessInterfaceName(p.key)
	p.pool, p.ifaceAddr, _ = wireGuardEntry(p.entry) // checked by planLocked

	key, err := m.keys.LoadOrCreate(p.key)
	if err != nil {
		m.downLocked(p, UserAccessReasonKeyUnavailable, err)
		return
	}
	if err := m.access.CreateInterface(name, key[:], p.entry.ListenPort, netip.PrefixFrom(p.ifaceAddr, p.pool.Bits()).String()); err != nil {
		// The controller removes an interface it created before it fails;
		// this also removes one of the same name it could not create over,
		// which may have peers from a time without rules.
		if m.judges(p) {
			p.judged = osInterfaceName(m.access, name)
		}
		m.dropInterfaceLocked(p, name)
		reason := UserAccessReasonSetupFailed
		if errors.Is(err, ErrListenPortInUse) {
			reason = UserAccessReasonBindFailed
		}
		m.downLocked(p, reason, err)
		return
	}
	osIface := osInterfaceName(m.access, name)
	want, order, skips := p.checkDevices()
	if m.judges(p) {
		if err := m.applyRulesLocked(p, osIface, want, order); err != nil {
			m.dropInterfaceLocked(p, name)
			m.downLocked(p, UserAccessReasonPolicyNotApplied, err)
			return
		}
	}
	if err := m.forwardIntoMesh(p, name, osIface); err != nil {
		m.dropInterfaceLocked(p, name)
		m.downLocked(p, UserAccessReasonSetupFailed, err)
		return
	}

	p.iface, p.osIface = name, osIface
	p.publicKey = key.PublicKey().String()
	p.devices = make(map[string]userAccessDevice)
	p.skipped = nil
	m.configureDevicesLocked(p, want, order, skips)
	m.upLocked(p)
}

// forwardIntoMesh switches forwarding on between osIface, the interface iface
// of p by the operating system's name, and the mesh interface, and rewrites
// the source of what osIface forwards into the mesh. A failed rewrite gives
// the forwarding claim back; a failure to do so is logged, and the rewrite's
// error is returned. Once both steps succeeded, both directions between the
// mesh interface and osIface go to the host firewall guard, with p's id,
// and p keeps them for stopProvider. A wireguard and a vendor provider both
// come up through here.
func (m *UserAccessManager) forwardIntoMesh(p *userAccessProvider, iface, osIface string) error {
	if err := m.routes.EnableForwarding(m.meshIface, osIface); err != nil {
		return fmt.Errorf("enable forwarding: %w", err)
	}
	if err := m.rewriter.AddMeshSourceRewrite(osIface, m.meshIface); err != nil {
		if rerr := m.disableForwarding(osIface); rerr != nil {
			m.logger.Error("bridge: user access: release forwarding failed",
				"component", "bridge",
				"provider_id", p.entry.ID,
				"interface", iface,
				"error", rerr,
			)
		}
		return fmt.Errorf("add mesh source rewrite: %w", err)
	}
	p.forwarded = meshPaths(api.ForwardingPathUserAccess, p.entry.ID, m.meshIface, osIface)
	if m.forwardPaths != nil {
		m.forwardPaths.Add(p.forwarded...)
	}
	return nil
}

// disableForwarding gives back the forwarding pair the manager claimed for
// osIface when ReleaseForwarding asks for it, and does nothing otherwise.
func (m *UserAccessManager) disableForwarding(osIface string) error {
	if !m.releaseForwarding {
		return nil
	}
	if err := m.routes.DisableForwarding(m.meshIface, osIface); err != nil {
		return fmt.Errorf("bridge: user access: release forwarding %s: %w", osIface, err)
	}
	return nil
}

// syncDevicesLocked brings the peers of a running wireguard interface, and with
// device rules the rules, in line with p's entry. With rules the peers that
// vanished or moved to another address go first, then the rules of the new
// list go in force, then the new and moved devices are configured: in any other
// order a device could use the rules of another that held its address before.
// Without rules a moved device is configured again in place. An error means
// that the rules of the entry are not in force. The caller holds mu.
func (m *UserAccessManager) syncDevicesLocked(p *userAccessProvider) error {
	want, order, skips := p.checkDevices()
	judged := m.judges(p)
	if err := m.removeDevicesLocked(p, want, judged); err != nil {
		return err
	}
	if judged {
		if err := m.applyRulesLocked(p, p.osIface, want, order); err != nil {
			return err
		}
	}
	m.configureDevicesLocked(p, want, order, skips)
	return nil
}

// checkDevices checks the devices of p's entry against p's pool and returns the
// ones to serve by public key, those keys in the entry's order, and the ones to
// skip: a device whose public key is not 44 characters of standard base64 of 32
// bytes, whose address is no IPv4 address inside the pool or is the
// interface's address, or that repeats the key or the address of an earlier
// device. No two devices to serve share an address.
func (p *userAccessProvider) checkDevices() (want map[string]userAccessDevice, order []string, skips []deviceSkip) {
	want = make(map[string]userAccessDevice)
	addrs := make(map[netip.Addr]struct{})
	skip := func(d api.UserAccessDevice, reason string) {
		skips = append(skips, deviceSkip{deviceID: d.ID, reason: reason})
	}

	for _, d := range p.entry.Devices {
		raw, err := base64.StdEncoding.DecodeString(d.PublicKey)
		if len(d.PublicKey) != 44 || err != nil || len(raw) != 32 {
			skip(d, userAccessDeviceInvalidKey)
			continue
		}
		pk := base64.StdEncoding.EncodeToString(raw)
		addr, err := netip.ParseAddr(d.Address)
		switch {
		case err != nil || !addr.Is4():
			skip(d, userAccessDeviceInvalidAddress)
			continue
		case !p.pool.Contains(addr):
			skip(d, userAccessDeviceOutsidePool)
			continue
		case addr == p.ifaceAddr:
			skip(d, userAccessDeviceInterfaceAddress)
			continue
		}
		if _, dup := want[pk]; dup {
			skip(d, userAccessDeviceDuplicateKey)
			continue
		}
		if _, dup := addrs[addr]; dup {
			skip(d, userAccessDeviceDuplicateAddress)
			continue
		}
		want[pk] = userAccessDevice{id: d.ID, address: addr}
		addrs[addr] = struct{}{}
		order = append(order, pk)
	}
	return want, order, skips
}

// removeDevicesLocked removes the peers of p's interface that want does not
// hold, and with moved also those want holds with another address, which
// configureDevicesLocked adds again. A peer the controller fails to remove
// stays configured and is tried again the next time the devices are brought in
// line. With moved it returns an error when such a peer still holds an address
// that want gives to another device. The caller holds mu.
func (m *UserAccessManager) removeDevicesLocked(p *userAccessProvider, want map[string]userAccessDevice, moved bool) error {
	var held error
	for _, pk := range slices.Sorted(maps.Keys(p.devices)) {
		cur := p.devices[pk]
		if d, ok := want[pk]; ok && (!moved || d.address == cur.address) {
			continue
		}
		err := m.access.RemovePeer(p.iface, pk)
		if err == nil {
			delete(p.devices, pk)
			continue
		}
		m.logger.Error("bridge: user access: remove device failed",
			"component", "bridge",
			"provider_id", p.entry.ID,
			"device_id", cur.id,
			"error", err,
		)
		for taker, d := range want {
			if moved && taker != pk && d.address == cur.address {
				held = errors.Join(held, fmt.Errorf("device %s still holds the address %s of device %s", cur.id, cur.address, d.id))
			}
		}
	}
	return held
}

// configureDevicesLocked configures each device of want that is not configured
// with its address on p's interface, as a /32 and in the entry's order. Each
// device of skips, and each one the controller fails to configure, is logged
// once while it lasts. The caller holds mu.
func (m *UserAccessManager) configureDevicesLocked(p *userAccessProvider, want map[string]userAccessDevice, order []string, skips []deviceSkip) {
	skipped := make(map[deviceSkip]struct{})
	skip := func(s deviceSkip, err error) {
		skipped[s] = struct{}{}
		if _, ok := p.skipped[s]; ok {
			return
		}
		attrs := []any{
			"component", "bridge",
			"provider_id", p.entry.ID,
			"device_id", s.deviceID,
			"reason", s.reason,
		}
		if err != nil {
			attrs = append(attrs, "error", err)
		}
		m.logger.Warn("user access device not served", attrs...)
	}
	for _, s := range skips {
		skip(s, nil)
	}

	for _, pk := range order {
		d := want[pk]
		if cur, ok := p.devices[pk]; ok && cur.address == d.address {
			p.devices[pk] = d
			continue
		}
		if err := m.access.ConfigurePeer(p.iface, pk, []string{d.address.String() + "/32"}, ""); err != nil {
			skip(deviceSkip{deviceID: d.id, reason: userAccessDeviceConfigureFailed}, err)
			continue
		}
		p.devices[pk] = d
	}
	p.skipped = skipped
}

// judges reports whether the manager puts device rules in force for p: it has a
// DeviceRules, and the entry carries rules. An empty list allows nothing. An
// absent one comes from a control plane that predates device rules, and what
// p's devices send is forwarded unfiltered.
func (m *UserAccessManager) judges(p *userAccessProvider) bool {
	return m.deviceRules != nil && p.entry.Rules != nil
}

// applyRulesLocked puts the device rules of p's entry in force on osIface, an
// interface by the operating system's name, for the served devices, whose
// public keys order lists as the entry does. A vendor provider has none. judged
// takes the name before the call, because after an error the rules that stood on
// osIface may still stand, and a Keep without the name would remove them. The
// caller holds mu.
//
// Should two devices carry one id, a rule for that id judges the first, so that
// equal entries give equal rules.
//
// The interface of a wireguard provider goes after an error. The client of a
// vendor provider may run although plexd does not start it, so its interface
// passes nothing from then on until the rules can be applied.
func (m *UserAccessManager) applyRulesLocked(p *userAccessProvider, osIface string, served map[string]userAccessDevice, order []string) error {
	p.judged = osIface
	rules := p.noRules(osIface)
	rules.Rules = p.entry.Rules
	// A wireguard provider that is not up yet has an interface created just now.
	rules.Fresh = p.entry.Kind == api.UserAccessKindWireGuard && !p.up
	rules.Devices = make(map[string]netip.Addr, len(served))
	for _, pk := range order {
		id := strings.ToLower(served[pk].id)
		if _, dup := rules.Devices[id]; !dup {
			rules.Devices[id] = served[pk].address
		}
	}
	err := m.deviceRules.Apply(rules)
	switch {
	case err == nil:
		// They judge what an earlier provider left on osIface as well.
		delete(m.leftover, osIface)
	case p.entry.Kind != api.UserAccessKindWireGuard:
		m.rememberLocked(p, osIface)
	}
	return err
}

// noRules returns the rule set that allows nothing on osIface, an interface of
// p by the operating system's name.
func (p *userAccessProvider) noRules(osIface string) policy.ProviderRules {
	return policy.ProviderRules{ProviderID: p.entry.ID, Interface: osIface, Pool: p.pool}
}

// judgeVendorLocked puts the device rules of a vendor provider in force for its
// client, before its first join as well, so that a client that already runs is
// judged before plexd starts it. They go on the interface clientIface names. It
// fails on a platform where the traffic of a client's users does not arrive on
// its interface. The caller holds mu.
//
// When the client was another provider's before, p's rules would let the users
// of that one through. Nothing passes then, and join puts p's rules in force
// once the client started for p.
func (m *UserAccessManager) judgeVendorLocked(p *userAccessProvider) error {
	kind := p.entry.Kind
	if !m.vendorOnInterface {
		return errNotJudged(kind)
	}
	osIface := m.clientIface[kind]
	if of, ok := m.clientOf[kind]; ok && of != p.key {
		m.leftover[osIface] = p.noRules(osIface)
		return m.deviceRules.Apply(m.leftover[osIface])
	}
	m.clientOf[kind] = p.key
	return m.applyRulesLocked(p, osIface, nil, nil)
}

// errNotJudged returns why a vendor provider with device rules is down on a
// platform where the traffic of its client's users does not arrive on the
// client's interface.
func errNotJudged(kind string) error {
	return fmt.Errorf("this platform cannot judge the traffic of a %s client, so plexd disconnects it", kind)
}

// takeDownLocked takes down each provider that errs holds an error for: the
// wireguard providers, or with vendor the others. Its callers put the rules of
// every provider in force first and call it for the wireguard providers ahead
// of the others: one whose rules were refused forwards under the ones before
// until its interface is gone, and stopping or disconnecting a vendor client can
// take long. The caller holds mu.
func (m *UserAccessManager) takeDownLocked(errs map[*userAccessProvider]error, vendor bool) {
	for _, p := range m.providers {
		if err := errs[p]; err != nil && (p.entry.Kind != api.UserAccessKindWireGuard) == vendor {
			m.notAppliedLocked(p, err)
		}
	}
}

// notAppliedLocked takes p down with policy_not_applied, because err kept its
// device rules from going in force. The client of a vendor provider that is down
// may still be connected: after a stop that failed, by an earlier plexd, or by
// the host. Where nothing judges it, it is disconnected, and again at each later
// attempt, since a client of the host can connect on its own. The caller holds
// mu.
func (m *UserAccessManager) notAppliedLocked(p *userAccessProvider, err error) {
	switch {
	case p.up:
		m.stopLocked(p)
	case p.entry.Kind != api.UserAccessKindWireGuard && !m.vendorOnInterface:
		err = errors.Join(err, m.clients[p.entry.Kind].Leave())
	}
	m.downLocked(p, UserAccessReasonPolicyNotApplied, err)
}

// refreshLocked brings p, a provider that stays, in line with its entry: the
// peers and rules of a running wireguard interface, and the rules of a vendor
// provider. rulesChanged is whether the entry's rules are others than before.
// Changed rules of a vendor provider that is down go in force too, because its
// client may run; Retry looks after one whose rules did not change. An error
// means that the rules of the entry are not in force. The caller holds mu.
func (m *UserAccessManager) refreshLocked(p *userAccessProvider, rulesChanged bool) error {
	m.logUnfilteredLocked(p)
	switch {
	case p.entry.Kind == api.UserAccessKindWireGuard:
		if p.up {
			return m.syncDevicesLocked(p)
		}
	case m.judges(p) && (p.up || rulesChanged && retryable(p.reason)):
		return m.judgeVendorLocked(p)
	}
	return nil
}

// logUnfilteredLocked logs, once while it lasts, that p is up without device
// rules although the manager applies them. The caller holds mu.
func (m *UserAccessManager) logUnfilteredLocked(p *userAccessProvider) {
	if m.deviceRules == nil || p.entry.Rules != nil {
		p.unfiltered = false
		return
	}
	if !p.up || p.unfiltered {
		return
	}
	p.unfiltered = true
	m.logger.Info("user access provider has no device rules, its traffic is forwarded unfiltered",
		"component", "bridge",
		"provider_id", p.entry.ID,
		"slug", p.entry.Slug,
		"kind", p.entry.Kind,
	)
}

// dropInterfaceLocked removes the interface name of a bring-up of p that
// failed, or the one that was in its way. The next Keep leaves it out, unless it
// could not be removed, which is logged. The caller holds mu.
func (m *UserAccessManager) dropInterfaceLocked(p *userAccessProvider, name string) {
	osIface := osInterfaceName(m.access, name) // not known once it is gone
	if err := m.access.RemoveInterface(name); err != nil {
		m.logger.Error("bridge: user access: remove interface failed",
			"component", "bridge",
			"provider_id", p.entry.ID,
			"interface", name,
			"error", err,
		)
		m.rememberLocked(p, p.judged)
	} else {
		delete(m.leftover, osIface) // the name may go to another device
	}
	p.judged = ""
}

// stopLocked stops p, logs an error, and closes the interface p left. It
// reports whether p stopped without an error. The caller holds mu.
func (m *UserAccessManager) stopLocked(p *userAccessProvider) bool {
	iface := p.iface
	left, err := m.stopProvider(p)
	m.rememberLocked(p, left)
	if err != nil {
		m.logger.Error("bridge: user access: tear down provider failed",
			"component", "bridge",
			"provider_id", p.entry.ID,
			"interface", iface,
			"error", err,
		)
		return false
	}
	return true
}

// rememberLocked closes osIface, an interface p left on which its peers or its
// client may still send, and adds it to leftover. An empty name is no
// interface. The caller holds mu.
func (m *UserAccessManager) rememberLocked(p *userAccessProvider, osIface string) {
	if osIface == "" {
		return
	}
	m.leftover[osIface] = p.noRules(osIface)
	m.closeLocked(m.leftover[osIface])
}

// closeLeftoverLocked closes every interface in leftover again, which costs
// nothing while the empty set stands and repeats a call that failed. The caller
// holds mu.
func (m *UserAccessManager) closeLeftoverLocked() {
	for _, osIface := range slices.Sorted(maps.Keys(m.leftover)) {
		m.closeLocked(m.leftover[osIface])
	}
}

// closeLocked puts none, the empty rule set of an interface, in force. After a
// failure, which it logs, the rules before may still stand. The caller holds
// mu.
func (m *UserAccessManager) closeLocked(none policy.ProviderRules) {
	if err := m.deviceRules.Apply(none); err != nil {
		m.logger.Error("bridge: user access: close interface failed",
			"component", "bridge",
			"provider_id", none.ProviderID,
			"interface", none.Interface,
			"error", err,
		)
	}
}

// keepRules has the device rules removed of every interface that neither a
// provider of the block is judged on nor an earlier one left something sending
// on. What an earlier one left is closed again first. Apply and Retry call
// keepRules once each, without mu, after their joins. It does nothing before
// the first Apply, and nothing once the manager is not active: a pass that ends
// after Teardown holds no provider, and a Keep without names would open what
// still forwards. A failed Keep is logged, and the next pass makes it again.
func (m *UserAccessManager) keepRules() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.deviceRules == nil || !m.active || !m.applied {
		return
	}
	keep := make(map[string]struct{}, len(m.providers)+len(m.leftover))
	for _, p := range m.providers {
		if p.judged != "" {
			keep[p.judged] = struct{}{}
		}
	}
	m.closeLeftoverLocked()
	for osIface := range m.leftover {
		keep[osIface] = struct{}{}
	}
	if err := m.deviceRules.Keep(slices.Sorted(maps.Keys(keep))); err != nil {
		m.logger.Error("bridge: user access: remove device rules failed",
			"component", "bridge",
			"error", err,
		)
	}
}

// prepareJoinLocked runs the checks of a vendor provider that need no fetch
// and returns its join, or nil when a check put the provider down. The
// provider's device rules go in force ahead of the checks of its mesh CIDR and
// its Secret, because its client may run although plexd does not start it. The
// caller holds mu.
func (m *UserAccessManager) prepareJoinLocked(p *userAccessProvider) *userAccessJoin {
	client := m.clients[p.entry.Kind]
	switch {
	case m.rewriter == nil:
		m.downLocked(p, UserAccessReasonKindNotServed, errors.New("this platform has no mesh source rewrite"))
		return nil
	case client == nil:
		m.downLocked(p, UserAccessReasonKindNotServed, fmt.Errorf("no %s client is built in", p.entry.Kind))
		return nil
	}
	if m.judges(p) {
		if err := m.judgeVendorLocked(p); err != nil {
			m.notAppliedLocked(p, err)
			return nil
		}
	}
	if p.entry.Kind == api.UserAccessKindTailscale && m.meshCIDR == "" {
		// Checked before the inventory: without a route the client would
		// join a tailnet that cannot reach the mesh.
		m.downLocked(p, UserAccessReasonSetupFailed, errors.New("the node has no mesh CIDR to advertise"))
		return nil
	}
	version, listed := m.inventory[p.entry.AuthSecretName]
	if !listed {
		m.downLocked(p, UserAccessReasonAuthSecretNotListed, fmt.Errorf("the secret inventory does not list %q", p.entry.AuthSecretName))
		return nil
	}
	// A start that fails may have joined p's network, or left the client in
	// that of another provider.
	if of, ok := m.clientOf[p.entry.Kind]; ok && of != p.key {
		m.clientOf[p.entry.Kind] = ""
	} else {
		m.clientOf[p.entry.Kind] = p.key
	}
	return &userAccessJoin{p: p, client: client, secret: p.entry.AuthSecretName, version: version, ctx: m.ctx}
}

// runJoins runs each join in turn: it fetches the Secret and starts the
// client outside mu, then, under mu, switches forwarding on for the client's
// interface and adds its source rewrite. A join that finishes after Teardown
// stops the client it started.
func (m *UserAccessManager) runJoins(ctx context.Context, joins []*userAccessJoin) {
	for _, j := range joins {
		m.join(ctx, j)
	}
}

// join runs one vendor join.
func (m *UserAccessManager) join(ctx context.Context, j *userAccessJoin) {
	value, err := m.secrets.FetchSecretValue(ctx, j.secret, j.version)
	if err != nil {
		m.joinFailed(j, UserAccessReasonAuthSecretUnreadable, err)
		return
	}
	// The value is never logged.
	key := strings.TrimSpace(string(value))
	clear(value)

	if err := j.client.Start(j.ctx, key, m.meshCIDR); err != nil {
		reason := UserAccessReasonJoinFailed
		if errors.Is(err, exec.ErrNotFound) {
			reason = UserAccessReasonClientMissing
		}
		m.joinFailed(j, reason, err)
		return
	}
	iface := j.client.Status().InterfaceName
	if iface == "" {
		m.stopClient(j)
		m.joinFailed(j, UserAccessReasonJoinFailed, errors.New("the client reports no interface"))
		return
	}

	m.mu.Lock()
	if !m.active {
		m.mu.Unlock()
		m.stopClient(j)
		return
	}
	m.clientOf[j.p.entry.Kind], m.clientIface[j.p.entry.Kind] = j.p.key, iface
	// The client may name its interface otherwise than the rules were put in
	// force for ahead of its start, or they were not put in force, because the
	// client was another provider's.
	if _, closed := m.leftover[iface]; m.judges(j.p) && (closed || j.p.judged != iface) {
		if err := m.applyRulesLocked(j.p, iface, nil, nil); err != nil {
			m.mu.Unlock()
			m.stopClient(j)
			m.joinFailed(j, UserAccessReasonPolicyNotApplied, err)
			return
		}
	}
	if err := m.forwardIntoMesh(j.p, iface, iface); err != nil {
		m.mu.Unlock()
		m.stopClient(j)
		m.joinFailed(j, UserAccessReasonSetupFailed, err)
		return
	}
	// A vendor client reports the name the operating system knows its
	// interface by.
	j.p.iface, j.p.osIface = iface, iface
	j.p.client = j.client
	m.upLocked(j.p)
	m.mu.Unlock()
}

// joinFailed records a failed join, unless the manager went inactive. A start
// that failed can leave the client running, netbird after netbird status
// failed. Its interface stays judged while the block lists the provider, and is
// closed when the provider leaves, whatever a later attempt made of the reason.
func (m *UserAccessManager) joinFailed(j *userAccessJoin, reason string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active {
		m.downLocked(j.p, reason, err)
	}
}

// stopClient stops the client of a join that does not serve, and closes the
// interface of one that does not stop. It is called without mu.
func (m *UserAccessManager) stopClient(j *userAccessJoin) {
	err := j.client.Stop()
	if err == nil {
		return
	}
	m.logger.Error("bridge: user access: stop client failed",
		"component", "bridge",
		"provider_id", j.p.entry.ID,
		"kind", j.p.entry.Kind,
		"error", err,
	)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active {
		m.rememberLocked(j.p, j.p.judged)
	}
}

// stopProvider tears down what p serves on: a vendor provider's client is
// stopped, a wireguard provider's interface removed, and the source rewrite of
// either removed, its paths handed back to the host firewall guard, and with
// ReleaseForwarding its forwarding claim is given back. A provider that is
// down holds nothing to tear down, apart from a client that a failed stop left
// connected and that nothing judges. p reads down afterwards.
//
// left is the judged interface when something may still send there: the peers
// of a wireguard provider whose interface was not removed, the client of a
// vendor provider that did not stop, or that of one that was down, which may
// run although plexd did not start it. An error of a later step leaves nothing.
// stopProvider touches nothing of the manager, because Teardown calls it
// without mu.
func (m *UserAccessManager) stopProvider(p *userAccessProvider) (left string, err error) {
	if !p.up {
		// Where nothing judges it, such a client must not outlive its provider,
		// the one of its kind that passed its checks.
		if c := m.clients[p.entry.Kind]; c != nil && p.check == nil && !m.vendorOnInterface && c.Status().Running {
			if err := c.Leave(); err != nil {
				return "", fmt.Errorf("bridge: user access: disconnect %s client: %w", p.entry.Kind, err)
			}
		}
		return p.judged, nil
	}
	var errs []error
	if p.client != nil {
		if err := p.client.Stop(); err != nil {
			errs = append(errs, fmt.Errorf("bridge: user access: stop %s client: %w", p.entry.Kind, err))
			left = p.judged
		}
	} else {
		if err := m.access.RemoveInterface(p.iface); err != nil {
			errs = append(errs, fmt.Errorf("bridge: user access: remove interface %s: %w", p.iface, err))
			left = p.judged
		}
		p.judged = ""
	}
	if err := m.rewriter.RemoveMeshSourceRewrite(p.osIface, m.meshIface); err != nil {
		errs = append(errs, fmt.Errorf("bridge: user access: remove mesh source rewrite %s: %w", p.osIface, err))
	}
	if m.forwardPaths != nil {
		m.forwardPaths.Remove(p.forwarded...)
	}
	if err := m.disableForwarding(p.osIface); err != nil {
		errs = append(errs, err)
	}
	p.up = false
	p.iface, p.osIface, p.publicKey, p.client = "", "", "", nil
	p.forwarded = nil
	p.devices, p.skipped = nil, nil
	return left, errors.Join(errs...)
}

// upLocked records that p is up and logs it. What an earlier provider left on
// its interface is judged by p's rules from here on, or, without rules, no
// more. The caller holds mu.
func (m *UserAccessManager) upLocked(p *userAccessProvider) {
	p.settled, p.up = true, true
	p.reason = ""
	p.attempts, p.nextAttempt = 0, time.Time{}
	delete(m.leftover, p.osIface)

	attrs := []any{
		"component", "bridge",
		"provider_id", p.entry.ID,
		"slug", p.entry.Slug,
		"kind", p.entry.Kind,
		"interface", p.iface,
	}
	if p.entry.Kind == api.UserAccessKindWireGuard {
		attrs = append(attrs, "listen_port", p.entry.ListenPort)
	}
	m.logger.Info("user access provider up", attrs...)
	m.logUnfilteredLocked(p)
}

// downLocked records a failed attempt to bring p up: p is down for reason,
// and its next attempt is due after the retry delay. The provider's down line
// is logged when the reason changed, for the first attempt under changed
// rules, whose error may name another rule, and when an attempt refused the
// rules otherwise than the one before, as when a client that was disconnected
// connected again and now stays connected. The caller holds mu.
func (m *UserAccessManager) downLocked(p *userAccessProvider, reason string, err error) {
	changed := !p.settled || p.up || p.reason != reason || p.attempts == 0 ||
		reason == UserAccessReasonPolicyNotApplied && p.refusal != errText(err)
	p.refusal = errText(err)
	p.settled, p.up = true, false
	p.reason = reason
	p.attempts++
	p.nextAttempt = m.now().Add(certRetryDelay(p.attempts, err))
	if changed {
		m.logDown(p.entry, reason, err)
	}
}

// logDown logs that a provider is down for reason.
func (m *UserAccessManager) logDown(e api.UserAccessProvider, reason string, err error) {
	m.logger.Warn("user access provider down",
		"component", "bridge",
		"provider_id", e.ID,
		"slug", e.Slug,
		"kind", e.Kind,
		"reason", reason,
		"error", err,
	)
}
