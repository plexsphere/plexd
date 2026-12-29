package agentsettings

import (
	"cmp"
	"context"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// Applier puts a value in force. The manager calls it with its lock held, so
// an Applier must not call back into the manager. Each setter but
// SetNTPServers is called only when the value in force changes.
type Applier interface {
	// SetLogLevel sets the level of the process logger.
	SetLogLevel(level string)
	// SetHeartbeatInterval re-paces the heartbeat and the loops on its
	// cadence.
	SetHeartbeatInterval(d time.Duration)
	// SetReconcileInterval sets the interval of the reconciler. The manager
	// calls it from Observe only, on the reconcile goroutine.
	SetReconcileInterval(d time.Duration)
	// CheckProxy reports why SetProxy would refuse p. Its error text is the
	// detail plexd reports, so it must not repeat the URL or the password.
	CheckProxy(p api.ProxyOverride) error
	// SetProxy makes p the proxy of the control plane client's first route;
	// nil returns it to the local proxy, or to none.
	SetProxy(p *api.ProxyOverride) error
	// SetUplinkChoice ranks the uplink Nodes the client tries; nil returns
	// to no choice.
	SetUplinkChoice(ids []string)
	// SetDiscovery switches the client's uplink discovery on or off.
	SetDiscovery(enabled bool)
	// SetSTUNServers makes servers the STUN servers endpoint discovery and
	// the path MTU probe ask, in order. The manager hands it a copy.
	SetSTUNServers(servers []string)
	// SetNTPServers makes servers the NTP servers plexd takes the time it
	// offers from, first choice first, and nil withdraws the list. An error
	// means that the list is not in force, and its text, which must not be
	// empty, is the detail plexd reports. The manager hands it a copy and
	// calls it from Restore, Observe and Run, so it must not wait for the
	// network.
	//
	// DECISION: the manager calls it with an unchanged list for every block
	// and every ntpRecheckInterval. The port plexd offers the time on can
	// be freed or taken while the list stays the same, and a host whose
	// clock is wrong may complete no pull at all, because certificate
	// checks fail.
	SetNTPServers(servers []string) error
}

// Options configures a Manager.
type Options struct {
	// DataDir is the directory FileName is kept in.
	DataDir string
	// NodeID is the node's id, the node the stored file belongs to and the
	// caller of the password fetch.
	NodeID string
	// NSK is the node secret key, which proxy password envelopes open under.
	NSK []byte
	// Config is the agent_settings section, validated by the caller. A zero
	// TrialTimeout means DefaultTrialTimeout.
	Config Config
	// Local holds the host's own values and their sources.
	Local Local
	// Applier puts the values in force.
	Applier Applier
	// Passwords fetches the password of a delivered proxy.
	Passwords PasswordFetcher
	// TriggerReconcile asks for a state pull at once. nil does nothing.
	TriggerReconcile func()
	// Notify tells the reporter that Report may have changed. nil does
	// nothing.
	Notify func()
	// Logger receives the manager's log lines. nil discards them.
	Logger *slog.Logger
}

// keyState is what plexd did with the delivered value of one key, and why
// for a state that carries a detail.
type keyState struct {
	state  State
	detail string
}

// appliedValues holds the delivered values in force of the keys applied at
// once. A nil member means the local value.
type appliedValues struct {
	logLevel    *string
	heartbeat   *time.Duration
	reconcile   *time.Duration
	stunServers []string
	// ntpServers is the last valid list delivered, nil for none: the key
	// has no local value. It is held while Manager.ntpFailure keeps it out
	// of force, so that the next try has a list to hand over.
	ntpServers []string
}

// Manager applies the agent_settings block of each state pull over the
// host's own values, keeps a path change on trial until a state pull
// succeeds after it, and rolls it back when none does. It keeps what it
// applied in FileName, so a restart resumes on the same values, and builds
// the report of what it did with each key.
//
// One mutex guards the state: Observe runs on the reconcile goroutine, the
// trial and window timers and the recheck of the NTP servers in Run. The
// lock is held while the Applier puts a value in force and while the file
// is written, so a rollback and an Observe never interleave. It is not held
// across the password fetch.
// Every lock is released by a defer: the reconciler's cycle observer
// recovers a panic of Observe, and a panic in the Applier, the store or the
// logger must not leave the lock held for every later pull, Run and Report.
// No password, CA bundle or proxy URL reaches a log line.
type Manager struct {
	dataDir          string
	nodeID           string
	nsk              []byte
	cfg              Config
	local            Local
	applier          Applier
	passwords        PasswordFetcher
	triggerReconcile func()
	notifyFn         func()
	logger           *slog.Logger
	timeout          time.Duration
	// wake tells Run that the trial or the rollback window changed.
	wake chan struct{}

	mu sync.Mutex
	// revision is the revision of the last block processed, "" before one.
	revision string
	// delivered lists the keys the last block processed carries, in
	// catalog order.
	delivered []string
	states    map[string]keyState
	applied   appliedValues
	// ntpFailure is the text of the last error of SetNTPServers, "" when
	// it put the held list in force and while no list is held.
	ntpFailure string
	// confirmed is the path tuple that last worked.
	confirmed pathTuple
	trial     *trial
	rejected  *rejection
	// phase counts the changes of the trial and the rollback window, so a
	// timer of Run armed for an earlier one does nothing.
	phase uint64
	// held holds the opened proxy passwords by password id.
	held map[string]*heldPassword
	// report is the report as of the last settled state.
	report api.AgentSettingsStatusRequest
	// ignoredLogged tells whether "agent settings block ignored" was logged
	// since a block last decoded.
	ignoredLogged bool
	// refusedLogged holds the keys the last refusal logged.
	refusedLogged []string
	// written is the content of the last successful write, nil before one.
	written []byte
	// storeFailing tells whether the last write failed, so a run of
	// failures logs once.
	storeFailing bool
}

// New returns a Manager. It does not validate opts.Config, which
// AgentConfig.Validate does. Until Restore or Observe runs, every key reads
// not_delivered and the local value is in force.
func New(opts Options) *Manager {
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	cfg := opts.Config
	cfg.Pinned = slices.Clone(cfg.Pinned)
	m := &Manager{
		dataDir:          opts.DataDir,
		nodeID:           opts.NodeID,
		nsk:              slices.Clone(opts.NSK),
		cfg:              cfg,
		local:            opts.Local,
		applier:          opts.Applier,
		passwords:        opts.Passwords,
		triggerReconcile: opts.TriggerReconcile,
		notifyFn:         opts.Notify,
		logger:           logger.With("component", "agentsettings"),
		timeout:          cmp.Or(cfg.TrialTimeout, DefaultTrialTimeout),
		wake:             make(chan struct{}, 1),
		states:           make(map[string]keyState, len(Catalog)),
		held:             map[string]*heldPassword{},
	}
	if m.applier == nil {
		m.applier = nopApplier{}
	}
	if m.passwords == nil {
		m.passwords = noPasswords{}
	}
	for _, key := range Catalog {
		m.states[key] = keyState{state: StateNotDelivered}
	}
	m.settleLocked()
	return m
}

// trigger asks for a state pull. It is called without the lock.
func (m *Manager) trigger() {
	if m.triggerReconcile != nil {
		m.triggerReconcile()
	}
}

// notify tells the reporter that Report may have changed. It is called
// without the lock.
func (m *Manager) notify() {
	if m.notifyFn != nil {
		m.notifyFn()
	}
}

// wakeRun tells Run to look at the trial and the window again.
func (m *Manager) wakeRun() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// LogLevel returns the log level in force.
func (m *Manager) LogLevel() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.logLevelLocked()
}

// HeartbeatInterval returns the heartbeat interval in force.
func (m *Manager) HeartbeatInterval() time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.heartbeatLocked()
}

// ReconcileInterval returns the reconcile interval in force.
func (m *Manager) ReconcileInterval() time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reconcileLocked()
}

// DiscoveryEnabled returns the discovery switch in force, the one on trial
// included.
func (m *Manager) DiscoveryEnabled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.effDiscovery(m.inForceLocked().discovery)
}

func (m *Manager) logLevelLocked() string {
	if m.applied.logLevel != nil {
		return *m.applied.logLevel
	}
	return m.local.LogLevel
}

func (m *Manager) heartbeatLocked() time.Duration {
	if m.applied.heartbeat != nil {
		return *m.applied.heartbeat
	}
	return m.local.HeartbeatInterval
}

func (m *Manager) reconcileLocked() time.Duration {
	if m.applied.reconcile != nil {
		return *m.applied.reconcile
	}
	return m.local.ReconcileInterval
}

// stunServersLocked returns the STUN servers in force. The caller must not
// modify the result.
func (m *Manager) stunServersLocked() []string {
	if m.applied.stunServers != nil {
		return m.applied.stunServers
	}
	return m.local.STUNServers
}

// inForceLocked returns the path tuple in force: the trial's while one runs,
// else the confirmed one.
func (m *Manager) inForceLocked() pathTuple {
	if m.trial != nil {
		return m.trial.tuple
	}
	return m.confirmed
}

// effDiscovery returns the discovery switch d means, nil the local one.
func (m *Manager) effDiscovery(d *bool) bool {
	if d == nil {
		return m.local.DiscoveryEnabled
	}
	return *d
}

// overrideLocked returns the proxy p names with its held password, nil for
// the local proxy.
func (m *Manager) overrideLocked(p *proxyValue) *api.ProxyOverride {
	if p == nil {
		return nil
	}
	o := &api.ProxyOverride{URL: p.URL}
	if p.CABundle != "" {
		o.CABundle = []byte(p.CABundle)
	}
	if h := m.held[p.PasswordID]; p.PasswordID != "" && h != nil {
		o.Password = string(h.password)
	}
	return o
}

// checkPlaceholderPassword stands in for a password plexd has not fetched
// yet when it checks a proxy, so CheckProxy applies its rules for a proxy
// with a password before the fetch.
const checkPlaceholderPassword = "placeholder"

// delivery is what plexd makes of the member of one key in a block.
type delivery struct {
	// state is not_delivered, pinned, invalid, failed or applied, which a
	// path key still has to put on trial.
	state     State
	detail    string
	logLevel  string
	interval  time.Duration
	proxy     proxyValue
	choice    []string
	discovery bool
	servers   []string
}

// Observe applies the agent_settings block of a state pull that succeeded.
// It runs at the end of every cycle whose fetch succeeded, on the reconcile
// goroutine.
//
// Every call counts as a successful pull: a running trial is confirmed, and
// a rollback whose window is open becomes final. Then a nil snapshot, an
// absent member and null change no setting. A block that is not a JSON
// object, or whose revision is not 64 lowercase hex characters, is ignored
// whole, and Warn "agent settings block ignored" is logged once until a
// block decodes. With agent_settings.accept false, each key the block
// carries is refused and nothing applies. Otherwise each member is decoded on
// its own, a value that breaks its key's rule is invalid, a proxy whose
// password cannot be had and an NTP server list the Applier cannot put in
// force are failed, and every other value is applied, a change of a path key
// on trial.
func (m *Manager) Observe(ctx context.Context, desired *api.NodeStateSnapshot) {
	b, ds, fetchID, settled := m.decidePull(desired)
	if settled {
		m.notify()
		return
	}

	var fetched *heldPassword
	var fetchDetail string
	if fetchID != "" {
		fetched, fetchDetail = m.fetchPassword(ctx, fetchID)
	}

	started, running := m.applyPull(b, ds, fetchID, fetched, fetchDetail)
	if started {
		m.trigger()
	}
	if !running {
		m.notify()
	}
}

// decidePull is the part of Observe before the password fetch, under the
// lock. It counts the pull and decodes desired's block. An absent or
// ignored block, or one the host refuses, is settled here, and settled is
// true. Otherwise it returns the block, its decided members and the id of
// the password to fetch, "" for none.
func (m *Manager) decidePull(desired *api.NodeStateSnapshot) (b *block, ds map[string]*delivery, fetchID string, settled bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.countPullLocked()
	var raw []byte
	if desired != nil {
		raw = desired.AgentSettings
	}
	b, outcome, reason := decodeBlock(raw)
	switch outcome {
	case blockIgnored:
		if !m.ignoredLogged {
			m.logger.Warn("agent settings block ignored", "reason", reason)
			m.ignoredLogged = true
		}
		fallthrough
	case blockAbsent:
		m.pruneLocked()
		m.storeLocked()
		m.settleLocked()
		return nil, nil, "", true
	}
	m.ignoredLogged = false
	if !m.cfg.Accepts() {
		m.refuseLocked(b)
		m.settleLocked()
		return nil, nil, "", true
	}
	ds = m.decideLocked(b)
	if p := ds[KeyProxy]; p.state == StateApplied && p.proxy.PasswordID != "" && m.held[p.proxy.PasswordID] == nil {
		fetchID = p.proxy.PasswordID
	}
	return b, ds, fetchID, false
}

// applyPull is the part of Observe after the password fetch, under the
// lock. It keeps the password fetched for fetchID, or fails the proxy with
// fetchDetail, and applies the decided members of b. It reports whether a
// trial started and whether one runs.
func (m *Manager) applyPull(b *block, ds map[string]*delivery, fetchID string, fetched *heldPassword, fetchDetail string) (started, running bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case fetchDetail != "":
		ds[KeyProxy].state, ds[KeyProxy].detail = StateFailed, fetchDetail
	case fetched != nil:
		if old := m.held[fetchID]; old != nil {
			clear(old.password)
		}
		m.held[fetchID] = fetched
	}
	started = m.applyLocked(b, ds)
	running = m.trial != nil
	if !running {
		m.settleLocked()
	}
	return started, running
}

// refuseLocked records b without applying it: each key it carries is
// refused, the others not delivered. Info "delivered agent settings refused:
// agent_settings.accept is false" names the refused keys when they change.
func (m *Manager) refuseLocked(b *block) {
	m.revision = b.revision
	var refused []string
	for _, key := range Catalog {
		if b.carries(key) {
			m.states[key] = keyState{state: StateRefused}
			refused = append(refused, key)
		} else {
			m.states[key] = keyState{state: StateNotDelivered}
		}
	}
	m.delivered = refused
	if len(refused) > 0 && !slices.Equal(refused, m.refusedLogged) {
		m.logger.Info("delivered agent settings refused: agent_settings.accept is false", "keys", refused)
	}
	m.refusedLogged = refused
}

// decideLocked decodes each member of b by its key's rule.
func (m *Manager) decideLocked(b *block) map[string]*delivery {
	out := make(map[string]*delivery, len(Catalog))
	for _, key := range Catalog {
		d := &delivery{state: StateApplied}
		out[key] = d
		raw, ok := b.members[key]
		switch {
		case !ok:
			d.state = StateNotDelivered
			continue
		case m.cfg.IsPinned(key):
			d.state = StatePinned
			continue
		}
		invalid := func(detail string) { d.state, d.detail = StateInvalid, detail }
		switch key {
		case KeyLogLevel:
			if d.logLevel, ok = decodeLogLevel(raw); !ok {
				invalid(detailLogLevel)
			}
		case KeyHeartbeatInterval:
			if d.interval, ok = decodeSeconds(raw, minHeartbeatSeconds, maxHeartbeatSeconds); !ok {
				invalid(detailHeartbeatInterval)
			}
		case KeyReconcileInterval:
			if d.interval, ok = decodeSeconds(raw, minReconcileSeconds, maxReconcileSeconds); !ok {
				invalid(detailReconcileInterval)
			}
		case KeyProxy:
			var detail string
			if d.proxy, detail = decodeProxy(raw); detail != "" {
				invalid(detail)
				continue
			}
			check := api.ProxyOverride{URL: d.proxy.URL, CABundle: []byte(d.proxy.CABundle)}
			if d.proxy.PasswordID != "" {
				check.Password = checkPlaceholderPassword
			}
			if err := m.applier.CheckProxy(check); err != nil {
				invalid(sanitizeDetail(err.Error()))
			}
		case KeyUplinkChoice:
			if d.choice, ok = decodeUplinkChoice(raw); !ok {
				invalid(detailUplinkChoice)
			}
		case KeyDiscoveryEnabled:
			var detail string
			if d.discovery, detail = decodeDiscovery(raw, m.local.DiscoveryPossible); detail != "" {
				invalid(detail)
			}
		case KeySTUNServers:
			if d.servers, ok = decodeSTUNServers(raw); !ok {
				invalid(detailSTUNServers)
			}
		case KeyNTPServers:
			if d.servers, ok = decodeNTPServers(raw); !ok {
				invalid(detailNTPServers)
			}
		}
	}
	return out
}

// keySnapshot is a key's state and value in force, which tell whether a
// change is worth a log line.
type keySnapshot struct {
	st    keyState
	value string
}

// snapshotLocked returns the state and the value in force of every key.
func (m *Manager) snapshotLocked() map[string]keySnapshot {
	out := make(map[string]keySnapshot, len(Catalog))
	path := m.inForceLocked()
	for _, key := range Catalog {
		out[key] = keySnapshot{st: m.states[key], value: m.valueKeyLocked(key, path)}
	}
	return out
}

// valueKeyLocked returns the value of key in force in a form two values
// compare in. For proxy it holds the URL, so it never reaches a log line.
func (m *Manager) valueKeyLocked(key string, path pathTuple) string {
	switch key {
	case KeyLogLevel:
		return m.logLevelLocked()
	case KeyHeartbeatInterval:
		return m.heartbeatLocked().String()
	case KeyReconcileInterval:
		return m.reconcileLocked().String()
	case KeyProxy:
		if path.proxy == nil {
			return ""
		}
		return path.proxy.URL + "\x00" + path.proxy.CABundle + "\x00" + path.proxy.PasswordID
	case KeyUplinkChoice:
		return strings.Join(path.choice, ",")
	case KeyDiscoveryEnabled:
		return strconv.FormatBool(m.effDiscovery(path.discovery))
	case KeySTUNServers:
		return strings.Join(m.stunServersLocked(), ",")
	case KeyNTPServers:
		return strings.Join(m.ntpInForceLocked(), ",")
	}
	return ""
}

// applyLocked applies the decided members of b and reports whether a trial
// started.
func (m *Manager) applyLocked(b *block, ds map[string]*delivery) bool {
	before := m.snapshotLocked()
	m.revision = b.revision
	m.delivered = m.delivered[:0:0]
	for _, key := range Catalog {
		if b.carries(key) {
			m.delivered = append(m.delivered, key)
		}
		m.states[key] = keyState{state: ds[key].state, detail: ds[key].detail}
	}

	applyAtOnce(&m.applied.logLevel, ds[KeyLogLevel], ds[KeyLogLevel].logLevel, m.local.LogLevel, m.applier.SetLogLevel)
	applyAtOnce(&m.applied.heartbeat, ds[KeyHeartbeatInterval], ds[KeyHeartbeatInterval].interval, m.local.HeartbeatInterval, m.applier.SetHeartbeatInterval)
	applyAtOnce(&m.applied.reconcile, ds[KeyReconcileInterval], ds[KeyReconcileInterval].interval, m.local.ReconcileInterval, m.applier.SetReconcileInterval)
	m.applySTUNServersLocked(ds[KeySTUNServers])
	m.applyNTPServersLocked(ds[KeyNTPServers])
	started := m.applyPathLocked(ds)

	m.pruneLocked()
	m.logChangesLocked(before)
	m.storeLocked()
	return started
}

// applyAtOnce applies a key that needs no trial: a delivered value d holds
// as v takes the place of the one in force, absent and pinned return to
// local, and invalid and failed keep what is in force. set is called only
// when the value in force changes.
func applyAtOnce[T comparable](held **T, d *delivery, v, local T, set func(T)) {
	old := local
	if *held != nil {
		old = **held
	}
	switch d.state {
	case StateNotDelivered, StatePinned:
		*held = nil
	case StateApplied:
		*held = &v
	}
	now := local
	if *held != nil {
		now = **held
	}
	if now != old {
		set(now)
	}
}

// applySTUNServersLocked applies stun_servers by applyAtOnce's rule: a
// delivered list takes the place of the one in force, absent and pinned
// return to the local list, and invalid and failed keep what is in force.
// SetSTUNServers gets a copy, only when the list in force changes; the same
// servers in another order are another list.
func (m *Manager) applySTUNServersLocked(d *delivery) {
	old := m.stunServersLocked()
	switch d.state {
	case StateNotDelivered, StatePinned:
		m.applied.stunServers = nil
	case StateApplied:
		m.applied.stunServers = slices.Clone(d.servers)
	}
	if now := m.stunServersLocked(); !slices.Equal(now, old) {
		m.applier.SetSTUNServers(slices.Clone(now))
	}
}

// applyPathLocked computes the path tuple the block asks for and puts a
// change of it on trial. It reports whether a trial started.
//
// The target takes the delivered value of an applied key, the local value
// of an absent or pinned one, and the confirmed value of an invalid or
// failed one. A target equal to the final rejected tuple starts no trial,
// and the rejected keys stay rolled_back; any other target ends the
// rejection. A target whose effect equals the confirmed tuple's is
// confirmed at once, so a delivered discovery switch equal to the local one
// changes only its source.
func (m *Manager) applyPathLocked(ds map[string]*delivery) bool {
	target := m.confirmed.clone()
	for _, key := range pathKeys {
		d := ds[key]
		switch d.state {
		case StateNotDelivered, StatePinned:
			setMember(&target, key, nil)
		case StateApplied:
			setMember(&target, key, d)
		}
	}

	if m.rejected != nil {
		if m.sameEffectLocked(target, m.rejected.tuple) {
			m.adoptLocked(target, m.rejected.keys)
			for _, key := range m.rejected.keys {
				m.states[key] = keyState{state: StateRolledBack, detail: m.rolledBackDetail()}
			}
			return false
		}
		m.rejected = nil
		m.phase++
	}

	changed := m.changedLocked(target, m.confirmed)
	m.adoptLocked(target, changed)
	if len(changed) == 0 {
		return false
	}
	if slices.Contains(changed, KeyProxy) {
		if err := m.applier.SetProxy(m.overrideLocked(target.proxy)); err != nil {
			m.states[KeyProxy] = keyState{state: StateFailed, detail: detailProxyNotApplied}
			target.proxy = m.confirmed.clone().proxy
			changed = slices.DeleteFunc(changed, func(k string) bool { return k == KeyProxy })
		}
	}
	if slices.Contains(changed, KeyUplinkChoice) {
		m.applier.SetUplinkChoice(slices.Clone(target.choice))
	}
	if slices.Contains(changed, KeyDiscoveryEnabled) {
		m.applier.SetDiscovery(m.effDiscovery(target.discovery))
	}
	if len(changed) == 0 {
		return false
	}
	m.trial = &trial{tuple: target, keys: changed, started: time.Now()}
	m.phase++
	m.wakeRun()
	m.logger.Info("agent settings path change on trial", "keys", changed, "timeout", m.timeout)
	return true
}

// setMember sets the member of key in t to the value d delivers, nil to the
// local value.
func setMember(t *pathTuple, key string, d *delivery) {
	switch key {
	case KeyProxy:
		t.proxy = nil
		if d != nil {
			p := d.proxy
			t.proxy = &p
		}
	case KeyUplinkChoice:
		t.choice = nil
		if d != nil {
			t.choice = slices.Clone(d.choice)
		}
	case KeyDiscoveryEnabled:
		t.discovery = nil
		if d != nil {
			v := d.discovery
			t.discovery = &v
		}
	}
}

// sameEffectLocked reports whether a and b put the same path in force.
func (m *Manager) sameEffectLocked(a, b pathTuple) bool {
	return len(m.changedLocked(a, b)) == 0
}

// changedLocked returns the path keys whose value in force differs between
// target and base, in catalog order.
func (m *Manager) changedLocked(target, base pathTuple) []string {
	var out []string
	if !sameProxy(target.proxy, base.proxy) {
		out = append(out, KeyProxy)
	}
	if !slices.Equal(target.choice, base.choice) {
		out = append(out, KeyUplinkChoice)
	}
	if m.effDiscovery(target.discovery) != m.effDiscovery(base.discovery) {
		out = append(out, KeyDiscoveryEnabled)
	}
	return out
}

// adoptLocked makes the confirmed members of the path keys outside except
// those of target. Their effect is the same, so only their source changes.
func (m *Manager) adoptLocked(target pathTuple, except []string) {
	t := target.clone()
	if !slices.Contains(except, KeyProxy) {
		m.confirmed.proxy = t.proxy
	}
	if !slices.Contains(except, KeyUplinkChoice) {
		m.confirmed.choice = t.choice
	}
	if !slices.Contains(except, KeyDiscoveryEnabled) {
		m.confirmed.discovery = t.discovery
	}
}

// pruneLocked drops the passwords no confirmed, trial or rejected proxy
// names.
func (m *Manager) pruneLocked() {
	named := m.namedPasswordsLocked()
	for id, h := range m.held {
		if !slices.Contains(named, id) {
			clear(h.password)
			delete(m.held, id)
		}
	}
}

// namedPasswordsLocked returns the password ids the confirmed, trial and
// rejected proxies name.
func (m *Manager) namedPasswordsLocked() []string {
	var out []string
	add := func(p *proxyValue) {
		if p != nil && p.PasswordID != "" && !slices.Contains(out, p.PasswordID) {
			out = append(out, p.PasswordID)
		}
	}
	add(m.confirmed.proxy)
	if m.trial != nil {
		add(m.trial.tuple.proxy)
	}
	if m.rejected != nil {
		add(m.rejected.tuple.proxy)
	}
	slices.Sort(out)
	return out
}

// logChangesLocked logs each key whose state, detail or applied value
// changed since before: Info "delivered agent setting applied" with the
// key and, except for proxy, the value; Warn "delivered agent setting
// invalid" and Warn "delivered agent setting not applied" with the key and
// the detail; and Info "delivered agent setting pinned, the local value
// applies" with the key.
func (m *Manager) logChangesLocked(before map[string]keySnapshot) {
	after := m.snapshotLocked()
	for _, key := range Catalog {
		was, now := before[key], after[key]
		switch now.st.state {
		case StateApplied:
			if was.st.state == StateApplied && was.value == now.value {
				continue
			}
			attrs := []any{"key", key}
			if key != KeyProxy {
				attrs = append(attrs, "value", now.value)
			}
			m.logger.Info("delivered agent setting applied", attrs...)
		case StateInvalid:
			if was.st != now.st {
				m.logger.Warn("delivered agent setting invalid", "key", key, "detail", now.st.detail)
			}
		case StateFailed:
			if was.st != now.st {
				m.logger.Warn("delivered agent setting not applied", "key", key, "detail", now.st.detail)
			}
		case StatePinned:
			if was.st.state != StatePinned {
				m.logger.Info("delivered agent setting pinned, the local value applies", "key", key)
			}
		}
	}
}

// nopApplier is the Applier of a manager built without one.
type nopApplier struct{}

func (nopApplier) SetLogLevel(string)                 {}
func (nopApplier) SetHeartbeatInterval(time.Duration) {}
func (nopApplier) SetReconcileInterval(time.Duration) {}
func (nopApplier) CheckProxy(api.ProxyOverride) error { return nil }
func (nopApplier) SetProxy(*api.ProxyOverride) error  { return nil }
func (nopApplier) SetUplinkChoice([]string)           {}
func (nopApplier) SetDiscovery(bool)                  {}
func (nopApplier) SetSTUNServers([]string)            {}
func (nopApplier) SetNTPServers([]string) error       { return nil }
