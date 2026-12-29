package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/plexsphere/plexd/internal/agent"
	"github.com/plexsphere/plexd/internal/agentsettings"
	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/nat"
	"github.com/plexsphere/plexd/internal/reconcile"
	"github.com/plexsphere/plexd/internal/timeserver"
)

// newAgentSettingsManager indirects agentsettings.New so a test can build
// the manager with a trial_timeout below the 30 s AgentConfig.Validate
// allows. New takes Options.Config as it is and validates nothing.
var newAgentSettingsManager = agentsettings.New

// localAgentSettings returns the host's own value of each setting key the
// control plane can deliver, and where it comes from, after the flags and
// the environment variables were merged into cfg. A value is local when
// the host's configuration names it and default otherwise:
//
//   - log_level is the level the process logger starts at, one of the four
//     level names, an unknown name reading as info as parseLogLevel reads
//     it. It is local when --log-level, PLEXD_LOG_LEVEL or the file names a
//     level.
//   - heartbeat_interval and reconcile_interval are local when the file sets
//     heartbeat.interval or reconcile.interval.
//   - proxy is local when a proxy URL is set from any layer.
//   - discovery_enabled is local when the file sets api.discovery.enabled,
//     true or false.
//   - stun_servers is nat.stun_servers after defaulting, local when the file
//     sets nat.stun_servers, an empty list included.
//
// uplink_choice and ntp_servers have no local value. DiscoveryPossible tells
// the manager whether a delivered discovery_enabled: true can take effect at
// all.
func localAgentSettings(cfg *agent.AgentConfig) agentsettings.Local {
	source := func(set bool) agentsettings.Source {
		if set {
			return agentsettings.SourceLocal
		}
		return agentsettings.SourceDefault
	}
	return agentsettings.Local{
		LogLevel:                strings.ToLower(parseLogLevel(cfg.LogLevel).String()),
		LogLevelSource:          source(cfg.Explicit.LogLevel),
		HeartbeatInterval:       cfg.Heartbeat.Interval,
		HeartbeatIntervalSource: source(cfg.Explicit.HeartbeatInterval),
		ReconcileInterval:       cfg.Reconcile.Interval,
		ReconcileIntervalSource: source(cfg.Explicit.ReconcileInterval),
		ProxySource:             source(cfg.API.ProxyURL != ""),
		DiscoveryEnabled:        cfg.API.Discovery.IsEnabled(),
		DiscoveryEnabledSource:  source(cfg.API.Discovery.Enabled != nil),
		DiscoveryPossible:       cfg.API.DiscoveryPossible(),
		STUNServers:             slices.Clone(cfg.NAT.STUNServers),
		STUNServersSource:       source(cfg.Explicit.STUNServers),
	}
}

// intervalFanout hands the heartbeat interval in force to every loop that
// ticks on it. A loop registers its setter with add where it is built, and
// set hands a new interval to every registered loop. add hands a loop that
// registers after a set the last interval set, so a value restored at start
// or delivered while plexd runs reaches a loop built later without a change
// of its constructor.
//
// The setters run with the fan-out's lock held, so each must return at once
// and must not call back into the fan-out. Every SetInterval of the loops
// hands the value over through a pace.Setter, which never blocks.
type intervalFanout struct {
	mu sync.Mutex
	// last is the interval set last, 0 before the first set.
	last time.Duration
	fns  []func(time.Duration)
	// names holds the name of each loop registered, in the order of fns.
	names []string
}

// newIntervalFanout builds the fan-out of runAgent. A test replaces it to
// read the loops runAgent registers.
var newIntervalFanout = func() *intervalFanout { return &intervalFanout{} }

// add registers fn, the setter of the loop name, and calls it with the
// interval set last. Before the first set it calls nothing: the loop runs
// on the interval it was built with.
func (f *intervalFanout) add(name string, fn func(time.Duration)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fns = append(f.fns, fn)
	f.names = append(f.names, name)
	if f.last > 0 {
		fn(f.last)
	}
}

// registered returns the names of the loops registered so far, in the
// order they registered.
func (f *intervalFanout) registered() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.names)
}

// set records d and calls every registered setter with it.
func (f *intervalFanout) set(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = d
	for _, fn := range f.fns {
		fn(d)
	}
}

// reconcileControl is what the agent settings take from the reconciler:
// its interval and a pull at once. *reconcile.Reconciler implements it.
type reconcileControl interface {
	SetInterval(d time.Duration)
	TriggerReconcile()
}

// agentSettingsApplier puts the values the agent settings manager decides
// in force in plexd up: the level of the process logger, the interval of
// the heartbeat and the loops on its cadence, the interval of the
// reconciler, the proxy, the uplink choice and the discovery switch of the
// control plane client, the STUN servers endpoint discovery and the path MTU
// probe ask, and the NTP servers the time server asks.
//
// The manager calls it with the manager's lock held, so no method calls
// back into the manager. The reconciler is built long after the manager,
// which restores the stored settings right after registration, so it is
// handed over with setReconciler once it exists. Before that the reconcile
// interval setter and triggerReconcile do nothing. Restore never sets an
// interval and asks for no pull, and Observe and the trial timers run only
// once the reconciler runs, so nothing is lost.
type agentSettingsApplier struct {
	levelVar *slog.LevelVar
	fanout   *intervalFanout
	client   *api.ControlPlane
	cfg      *agent.AgentConfig
	logger   *slog.Logger
	// stunServers is the list the NAT discoverer and the path MTU probe
	// read the STUN servers from.
	stunServers *nat.ServerList
	// timeServer offers the host the time of the NTP servers.
	timeServer *timeserver.Server

	mu         sync.Mutex
	reconciler reconcileControl
}

var _ agentsettings.Applier = (*agentSettingsApplier)(nil)

// setReconciler hands the applier the reconciler once it is built.
func (a *agentSettingsApplier) setReconciler(r reconcileControl) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.reconciler = r
}

// currentReconciler returns the reconciler, nil before setReconciler.
func (a *agentSettingsApplier) currentReconciler() reconcileControl {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.reconciler
}

// triggerReconcile asks the reconciler for a pull at once. Before the
// reconciler is built it does nothing.
func (a *agentSettingsApplier) triggerReconcile() {
	if r := a.currentReconciler(); r != nil {
		r.TriggerReconcile()
	}
}

// SetLogLevel sets the level of the process logger. Its handler reads the
// level for every record, so the next line logged already follows it.
func (a *agentSettingsApplier) SetLogLevel(level string) {
	a.levelVar.Set(parseLogLevel(level))
}

// SetHeartbeatInterval re-paces the heartbeat and every loop on its
// cadence, the loops built later included.
func (a *agentSettingsApplier) SetHeartbeatInterval(d time.Duration) {
	a.fanout.set(d)
}

// SetReconcileInterval sets the interval of the reconciler. Before the
// reconciler is built it does nothing.
func (a *agentSettingsApplier) SetReconcileInterval(d time.Duration) {
	if r := a.currentReconciler(); r != nil {
		r.SetInterval(d)
	}
}

// CheckProxy reports why the client would refuse p as its proxy.
func (a *agentSettingsApplier) CheckProxy(p api.ProxyOverride) error {
	return a.client.CheckProxy(p)
}

// SetProxy makes p the proxy of the client's first route, nil the local
// proxy or none.
func (a *agentSettingsApplier) SetProxy(p *api.ProxyOverride) error {
	return a.client.SetProxy(p)
}

// SetUplinkChoice ranks the uplink Nodes the client tries, nil returning to
// no choice.
func (a *agentSettingsApplier) SetUplinkChoice(ids []string) {
	a.client.SetUplinkChoice(ids)
}

// SetDiscovery hands the client the discoverer plexd up builds for
// enabled, which is none unless enabled is set and the client can discover.
// Without a discoverer the client drops the routes it discovered.
func (a *agentSettingsApplier) SetDiscovery(enabled bool) {
	a.client.SetDiscoverer(newUplinkDiscoverer(a.cfg, enabled, a.logger))
}

// SetSTUNServers makes servers the STUN servers the next discovery and the
// next path MTU probe ask. A discovery or probe already running keeps the
// servers it started with.
func (a *agentSettingsApplier) SetSTUNServers(servers []string) {
	a.stunServers.Store(servers)
}

// SetNTPServers makes servers the NTP servers the time server takes the time
// from, nil withdrawing them. The error says why UDP port 123 on 127.0.0.1
// did not open.
func (a *agentSettingsApplier) SetNTPServers(servers []string) error {
	return a.timeServer.SetServers(servers)
}

// observeContained runs fn, a cycle observer, and logs a panic in it as
// the reconciler logs a panic of its cycle observer. plexd up runs the
// state store's observer through it, so the agent settings manager, which
// observes the same cycle after it, still counts the pull when the store
// panics: a trial on a path that works is then not rolled back.
func observeContained(ctx context.Context, logger *slog.Logger, fn reconcile.DispatchHandler, desired *api.NodeStateSnapshot) {
	defer func() {
		if v := recover(); v != nil {
			logger.Error("cycle observer panicked",
				"component", "reconcile",
				"error", fmt.Errorf("%v\n%s", v, debug.Stack()),
			)
		}
	}()
	fn(ctx, desired)
}
