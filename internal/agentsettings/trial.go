package agentsettings

import (
	"context"
	"slices"
	"time"
)

// trialProbeInterval is how often Run asks for a state pull while a trial
// runs and during the window after a rollback. Without it, a reconcile
// interval above the trial window would let the window pass with no pull
// tried. Tests shorten it.
var trialProbeInterval = 10 * time.Second

// trial is a path change on trial: the tuple in force and the keys that
// changed against the confirmed tuple.
type trial struct {
	tuple pathTuple
	keys  []string
	// started is when the trial window opened.
	started time.Time
	// resumed tells that Restore resumed the trial from the file, so its
	// window opens when Run starts.
	resumed bool
}

// rejection is a trial that was rolled back: its tuple and keys. It is final
// once a state pull succeeded within one more trial window after the
// rollback, and a final rejection keeps the same delivered tuple from
// another trial.
type rejection struct {
	tuple pathTuple
	keys  []string
	final bool
	// at is when the rollback happened, which opens its window.
	at time.Time
}

// rolledBackDetail is the detail of a rolled-back key.
func (m *Manager) rolledBackDetail() string {
	return "no state pull succeeded within " + m.timeout.String()
}

// countPullLocked counts a successful state pull: it confirms a running
// trial, which logs Info "agent settings path change confirmed" with its
// keys, and makes a rejection whose window is open final.
func (m *Manager) countPullLocked() {
	if t := m.trial; t != nil {
		m.confirmed = t.tuple.clone()
		m.trial = nil
		m.phase++
		m.wakeRun()
		m.logger.Info("agent settings path change confirmed", "keys", t.keys)
	}
	if m.rejected != nil && !m.rejected.final {
		m.rejected.final = true
		m.phase++
		m.wakeRun()
	}
}

// Run keeps the time of the trial and of the window after a rollback, until
// ctx ends, and returns nil then. While either runs, it calls
// TriggerReconcile every trialProbeInterval. A trial no state pull confirms
// within trial_timeout is rolled back; a window no state pull ends within
// one more trial_timeout drops the rejection. A trial Restore resumed gets
// its full trial_timeout from the moment Run starts.
//
// Run also hands a held list of NTP servers to the Applier again every
// ntpRecheckInterval, whether or not a trial runs.
func (m *Manager) Run(ctx context.Context) error {
	m.startResumedTrial()

	recheck := time.NewTicker(ntpRecheckInterval)
	defer recheck.Stop()
	seen := ^uint64(0)
	var nextProbe time.Time
	for {
		id, origin, deadline, active := m.currentPhase()
		if !active {
			select {
			case <-ctx.Done():
				return nil
			case <-m.wake:
			case <-recheck.C:
				m.recheckNTPServers()
			}
			continue
		}
		if id != seen {
			seen = id
			nextProbe = origin.Add(trialProbeInterval)
		}
		next, probe := deadline, false
		if nextProbe.Before(deadline) {
			next, probe = nextProbe, true
		}
		timer := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-m.wake:
			timer.Stop()
		case <-recheck.C:
			timer.Stop()
			m.recheckNTPServers()
		case <-timer.C:
			if probe {
				nextProbe = nextProbe.Add(trialProbeInterval)
				m.probe(id)
			} else {
				m.expire(id)
			}
		}
	}
}

// startResumedTrial opens the window of a trial Restore resumed, now.
func (m *Manager) startResumedTrial() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.trial != nil && m.trial.resumed {
		m.trial.started = time.Now()
		m.trial.resumed = false
		m.phase++
	}
}

// currentPhase returns the phase Run keeps the time of: its id, when it
// started, when it ends, and whether one runs at all.
func (m *Manager) currentPhase() (id uint64, origin, deadline time.Time, active bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.trial != nil:
		return m.phase, m.trial.started, m.trial.started.Add(m.timeout), true
	case m.rejected != nil && !m.rejected.final:
		return m.phase, m.rejected.at, m.rejected.at.Add(m.timeout), true
	}
	return m.phase, time.Time{}, time.Time{}, false
}

// probe asks for a state pull while the phase id still runs.
func (m *Manager) probe(id uint64) {
	if cur, _, _, active := m.currentPhase(); active && cur == id {
		m.trigger()
	}
}

// expire ends the phase id: a trial is rolled back, a window drops its
// rejection. A phase that changed since does nothing.
func (m *Manager) expire(id uint64) {
	if m.endPhase(id) {
		m.trigger()
		m.notify()
	}
}

// endPhase is the part of expire under the lock. It reports whether it
// rolled a trial back.
func (m *Manager) endPhase(id uint64) (rolledBack bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.phase != id {
		return false
	}
	switch {
	case m.trial != nil:
		m.rollbackLocked()
		m.settleLocked()
		return true
	case m.rejected != nil && !m.rejected.final:
		m.dropRejectionLocked()
	}
	return false
}

// rollbackLocked returns the trial's keys to their confirmed values, an
// earlier delivered proxy with its password, and stores the trial's tuple
// as a rejection whose window opens now. Each key of the trial reports
// rolled_back. It logs Warn "agent settings path change rolled back" with
// the keys and the timeout.
func (m *Manager) rollbackLocked() {
	t := m.trial
	m.trial = nil
	for _, key := range t.keys {
		switch key {
		case KeyProxy:
			if err := m.applier.SetProxy(m.overrideLocked(m.confirmed.proxy)); err != nil {
				m.logger.Warn("delivered agent setting not applied", "key", KeyProxy, "detail", detailProxyNotApplied)
			}
		case KeyUplinkChoice:
			m.applier.SetUplinkChoice(slices.Clone(m.confirmed.choice))
		case KeyDiscoveryEnabled:
			m.applier.SetDiscovery(m.effDiscovery(m.confirmed.discovery))
		}
		m.states[key] = keyState{state: StateRolledBack, detail: m.rolledBackDetail()}
	}
	m.rejected = &rejection{tuple: t.tuple, keys: t.keys, at: time.Now()}
	m.phase++
	m.logger.Warn("agent settings path change rolled back", "keys", t.keys, "timeout", m.timeout)
	m.pruneLocked()
	m.storeLocked()
}

// dropRejectionLocked drops a rejection whose window passed without a state
// pull: the rollback proved nothing, so the next pull tries the delivered
// value again. It logs Info "agent settings rollback proved nothing, the
// delivered value is tried again" with the keys.
func (m *Manager) dropRejectionLocked() {
	keys := m.rejected.keys
	m.rejected = nil
	m.phase++
	m.logger.Info("agent settings rollback proved nothing, the delivered value is tried again", "keys", keys)
	m.pruneLocked()
	m.storeLocked()
}
