package agentsettings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/fsutil"
)

const (
	// FileName is the file in the data directory that keeps the delivered
	// settings in force across a restart.
	FileName = "agent-settings.json"
	// fileVersion is the version of storedFile this binary writes and
	// restores.
	fileVersion = 1
	// filePerm is the mode of the file: it sits beside the node's private
	// key and node secret key, and holds sealed proxy passwords.
	filePerm = 0o600
)

// storedFile is the JSON document in FileName.
type storedFile struct {
	// Version is fileVersion. A file of another version is not restored,
	// and the next write replaces it.
	Version int `json:"version"`
	// NodeID is the node the settings were delivered to.
	NodeID string `json:"node_id"`
	// Revision is the revision of the last block processed.
	Revision string `json:"revision"`
	// Delivered lists the keys that block carries, in catalog order.
	Delivered []string `json:"delivered"`
	// Applied holds the delivered values in force of the keys applied at
	// once, by their member names.
	Applied storedApplied `json:"applied"`
	// Path is the confirmed path tuple.
	Path storedPath `json:"path"`
	// Trial is the path change on trial, nil while none runs.
	Trial *storedTrial `json:"trial,omitempty"`
	// Rejected is the last rejected path change, nil while none is held.
	Rejected *storedRejection `json:"rejected,omitempty"`
	// Faults holds the state and detail of each key that is invalid,
	// failed or rolled back. It leaves out a failed ntp_servers, which
	// describes the port at one moment: a restart tries the port again.
	Faults map[string]storedFault `json:"faults,omitempty"`
	// ProxyPasswords holds the envelopes of the passwords the path, trial
	// and rejected proxies name, sealed under the node secret key as the
	// control plane served them. It never holds a password.
	ProxyPasswords []storedPassword `json:"proxy_passwords,omitempty"`
}

// storedApplied holds the delivered values in force of the keys applied at
// once; a member left out means the local value. NTPServers is the list
// held, in force or not, and left out it means that none is held.
type storedApplied struct {
	LogLevel                 *string  `json:"log_level,omitempty"`
	HeartbeatIntervalSeconds *int64   `json:"heartbeat_interval_seconds,omitempty"`
	ReconcileIntervalSeconds *int64   `json:"reconcile_interval_seconds,omitempty"`
	STUNServers              []string `json:"stun_servers,omitempty"`
	NTPServers               []string `json:"ntp_servers,omitempty"`
}

// storedPath is a path tuple; a member left out means the local value.
type storedPath struct {
	Proxy            *storedProxy `json:"proxy,omitempty"`
	UplinkChoice     []string     `json:"uplink_choice,omitempty"`
	DiscoveryEnabled *bool        `json:"discovery_enabled,omitempty"`
}

// storedProxy is a delivered proxy as the block names it.
type storedProxy struct {
	URL        string `json:"url"`
	CABundle   string `json:"ca_bundle,omitempty"`
	PasswordID string `json:"password_id,omitempty"`
}

// storedTrial is a path change on trial.
type storedTrial struct {
	Path storedPath `json:"path"`
	Keys []string   `json:"keys"`
}

// storedRejection is a rolled-back path change.
type storedRejection struct {
	Path  storedPath `json:"path"`
	Keys  []string   `json:"keys"`
	Final bool       `json:"final"`
}

// storedFault is the state and detail of a key that is invalid, failed or
// rolled back.
type storedFault struct {
	State  State  `json:"state"`
	Detail string `json:"detail"`
}

// storedPassword is the envelope of a proxy password as the fetch served it.
type storedPassword struct {
	PasswordID string `json:"password_id"`
	Envelope   []byte `json:"envelope"`
}

// toStoredPath returns t in its stored form.
// The result shares t's values, so it is for a marshal under the lock.
func toStoredPath(t pathTuple) storedPath {
	return storedPath{Proxy: (*storedProxy)(t.proxy), UplinkChoice: t.choice, DiscoveryEnabled: t.discovery}
}

// tuple returns a copy of s as a path tuple.
func (s storedPath) tuple() pathTuple {
	return pathTuple{proxy: (*proxyValue)(s.Proxy), choice: s.UplinkChoice, discovery: s.DiscoveryEnabled}.clone()
}

// fileLocked returns the state as the file keeps it. The result shares the
// manager's values, so storeLocked marshals it under the lock.
func (m *Manager) fileLocked() *storedFile {
	f := &storedFile{
		Version:   fileVersion,
		NodeID:    m.nodeID,
		Revision:  m.revision,
		Delivered: append([]string{}, m.delivered...),
		Path:      toStoredPath(m.confirmed),
		Applied:   storedApplied{LogLevel: m.applied.logLevel, STUNServers: m.applied.stunServers, NTPServers: m.applied.ntpServers},
	}
	if v := m.applied.heartbeat; v != nil {
		seconds := int64(*v / time.Second)
		f.Applied.HeartbeatIntervalSeconds = &seconds
	}
	if v := m.applied.reconcile; v != nil {
		seconds := int64(*v / time.Second)
		f.Applied.ReconcileIntervalSeconds = &seconds
	}
	if t := m.trial; t != nil {
		f.Trial = &storedTrial{Path: toStoredPath(t.tuple), Keys: t.keys}
	}
	if r := m.rejected; r != nil {
		f.Rejected = &storedRejection{Path: toStoredPath(r.tuple), Keys: r.keys, Final: r.final}
	}
	for _, key := range Catalog {
		st := m.states[key]
		if key == KeyNTPServers && st.state == StateFailed {
			// This fault describes the port at one moment, so the file
			// leaves it out.
			continue
		}
		if st.state.carriesDetail() {
			if f.Faults == nil {
				f.Faults = map[string]storedFault{}
			}
			f.Faults[key] = storedFault{State: st.state, Detail: st.detail}
		}
	}
	for _, id := range m.namedPasswordsLocked() {
		if h := m.held[id]; h != nil {
			f.ProxyPasswords = append(f.ProxyPasswords, storedPassword{PasswordID: id, Envelope: h.envelope})
		}
	}
	return f
}

// storeLocked writes the file when its content differs from the last
// successful write. Nothing is written while the host refuses delivered
// settings or before a block was processed. A failed write logs Warn "agent
// settings not stored" once per run of failures, and the next call tries
// again; the write that ends the run logs Info "agent settings stored
// again".
func (m *Manager) storeLocked() {
	if !m.cfg.Accepts() || m.revision == "" {
		return
	}
	data, err := json.Marshal(m.fileLocked())
	if err == nil && m.written != nil && bytes.Equal(data, m.written) {
		return
	}
	if err == nil {
		err = fsutil.WriteFileAtomic(m.dataDir, FileName, data, filePerm)
	}
	if err != nil {
		if !m.storeFailing {
			m.logger.Warn("agent settings not stored", "error", err)
			m.storeFailing = true
		}
		return
	}
	if m.storeFailing {
		m.logger.Info("agent settings stored again")
		m.storeFailing = false
	}
	m.written = data
}

// Restore applies the stored settings, before the first state pull. It runs
// once, before Run and Observe.
//
// Without a file it restores nothing. A file that does not decode, of
// another version or of another node is not restored, logs Warn "stored
// agent settings not restored" with the error, and the next write replaces
// it. With agent_settings.accept false the file is removed, nothing
// applies, Info "delivered agent settings refused: agent_settings.accept is
// false" names its delivered keys, and the report names its revision and
// those keys as refused.
//
// Otherwise every key that is not pinned gets its stored value: the log
// level, the STUN servers, the NTP servers, the proxy, the uplink choice and
// the discovery switch through the Applier, the intervals through
// HeartbeatInterval and ReconcileInterval, which the caller builds its loops
// from. A stored trial is applied in place of the confirmed path and resumes
// when Run starts; a rejection that is not final is dropped. A stored proxy
// whose envelope does not open, or that CheckProxy or SetProxy now refuses,
// logs Warn "stored delivered proxy dropped" with the detail, and the local
// proxy applies until a pull delivers it again. NTP servers SetNTPServers
// refuses log Warn "delivered agent setting not applied" with the key and
// the detail, and Run tries them again. Info "delivered agent settings
// restored" names the keys whose delivered value is in force.
//
// Restore notifies the reporter unless a trial resumed.
func (m *Manager) Restore() {
	if !m.restoreAndSettle() {
		m.notify()
	}
}

// restoreAndSettle is the part of Restore under the lock. It reports
// whether a trial resumed.
func (m *Manager) restoreAndSettle() (resumed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	resumed = m.restoreLocked()
	m.settleLocked()
	return resumed
}

// restoreLocked restores the file and reports whether a trial resumed.
func (m *Manager) restoreLocked() bool {
	path := filepath.Join(m.dataDir, FileName)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	var f *storedFile
	if err == nil {
		f, err = m.decodeFile(data)
	}
	if err != nil {
		m.logger.Warn("stored agent settings not restored", "error", err)
	}
	if !m.cfg.Accepts() {
		if rmErr := os.Remove(path); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
			m.logger.Warn("stored agent settings not removed", "error", rmErr)
		}
		if f != nil {
			m.refuseStoredLocked(f)
		}
		return false
	}
	if f == nil {
		return false
	}
	return m.restoreFileLocked(f)
}

// refuseStoredLocked reports the delivered keys of f as refused.
func (m *Manager) refuseStoredLocked(f *storedFile) {
	m.revision = f.Revision
	refused := []string{}
	for _, key := range Catalog {
		if slices.Contains(f.Delivered, key) {
			m.states[key] = keyState{state: StateRefused}
			refused = append(refused, key)
		}
	}
	m.delivered = refused
	m.refusedLogged = refused
	m.logger.Info("delivered agent settings refused: agent_settings.accept is false", "keys", refused)
}

// restoreFileLocked puts the settings of f in force and reports whether a
// trial resumed.
func (m *Manager) restoreFileLocked(f *storedFile) bool {
	pinned := m.cfg.IsPinned
	m.revision = f.Revision
	m.delivered = nil
	for _, key := range Catalog {
		if slices.Contains(f.Delivered, key) {
			m.delivered = append(m.delivered, key)
		}
	}
	if v := f.Applied.LogLevel; v != nil && !pinned(KeyLogLevel) {
		level := *v
		m.applied.logLevel = &level
	}
	if v := f.Applied.HeartbeatIntervalSeconds; v != nil && !pinned(KeyHeartbeatInterval) {
		d := secondsDuration(*v)
		m.applied.heartbeat = &d
	}
	if v := f.Applied.ReconcileIntervalSeconds; v != nil && !pinned(KeyReconcileInterval) {
		d := secondsDuration(*v)
		m.applied.reconcile = &d
	}
	if v := f.Applied.STUNServers; v != nil && !pinned(KeySTUNServers) {
		m.applied.stunServers = slices.Clone(v)
	}
	if v := f.Applied.NTPServers; v != nil && !pinned(KeyNTPServers) {
		m.applied.ntpServers = slices.Clone(v)
	}
	faults := map[string]keyState{}
	for key, fault := range f.Faults {
		faults[key] = keyState{state: fault.State, detail: fault.Detail}
	}
	envelopes := map[string][]byte{}
	for _, p := range f.ProxyPasswords {
		envelopes[p.PasswordID] = p.Envelope
	}

	confirmed := f.Path.tuple()
	m.unpinLocked(&confirmed, pathTuple{})
	if confirmed.proxy != nil {
		if st := m.restoreProxyLocked(confirmed.proxy, envelopes); st.state != "" {
			faults[KeyProxy] = st
			confirmed.proxy = nil
		}
	}
	m.confirmed = confirmed

	if f.Trial != nil {
		t := &trial{tuple: f.Trial.Path.tuple(), resumed: true}
		m.unpinLocked(&t.tuple, confirmed)
		if t.tuple.proxy != nil && !sameProxy(t.tuple.proxy, confirmed.proxy) {
			if st := m.restoreProxyLocked(t.tuple.proxy, envelopes); st.state != "" {
				faults[KeyProxy] = st
				t.tuple.proxy = confirmed.clone().proxy
			}
		}
		if t.keys = m.changedLocked(t.tuple, confirmed); len(t.keys) > 0 {
			m.trial = t
			m.phase++
		}
	}
	if r := f.Rejected; r != nil && r.Final && m.trial == nil {
		m.rejected = &rejection{tuple: r.Path.tuple(), keys: slices.Clone(r.Keys), final: true}
		if p := m.rejected.tuple.proxy; p != nil && p.PasswordID != "" && m.held[p.PasswordID] == nil {
			if pw, err := openProxyPassword(m.nsk, envelopes[p.PasswordID], m.nodeID, p.PasswordID); err == nil {
				m.held[p.PasswordID] = &heldPassword{password: pw, envelope: slices.Clone(envelopes[p.PasswordID])}
			}
		}
	}

	m.applyRestoredLocked(faults)
	path := m.inForceLocked()
	for _, key := range Catalog {
		delivered := slices.Contains(m.delivered, key)
		fault, faulty := faults[key]
		switch {
		case pinned(key) && delivered:
			m.states[key] = keyState{state: StatePinned}
		case pinned(key):
			m.states[key] = keyState{state: StateNotDelivered}
		case faulty:
			m.states[key] = fault
		case m.rejected != nil && slices.Contains(m.rejected.keys, key):
			m.states[key] = keyState{state: StateRolledBack, detail: m.rolledBackDetail()}
		case delivered && m.deliveredInForceLocked(key, path):
			m.states[key] = keyState{state: StateApplied}
		default:
			m.states[key] = keyState{state: StateNotDelivered}
		}
	}
	m.pruneLocked()

	if written, err := json.Marshal(f); err == nil {
		m.written = written
	}
	m.storeLocked()

	var inForce []string
	for _, key := range Catalog {
		if m.deliveredInForceLocked(key, path) {
			inForce = append(inForce, key)
		}
	}
	if len(inForce) > 0 {
		m.logger.Info("delivered agent settings restored", "keys", inForce, "revision", m.revision)
	}
	return m.trial != nil
}

// unpinLocked sets each pinned member of t to the local value, or to the
// member of base when base is the confirmed tuple a trial is compared to.
func (m *Manager) unpinLocked(t *pathTuple, base pathTuple) {
	base = base.clone()
	if m.cfg.IsPinned(KeyProxy) {
		t.proxy = base.proxy
	}
	if m.cfg.IsPinned(KeyUplinkChoice) {
		t.choice = base.choice
	}
	if m.cfg.IsPinned(KeyDiscoveryEnabled) {
		t.discovery = base.discovery
	}
}

// restoreProxyLocked opens the stored password of p and checks p. It
// returns the zero keyState when p can be put in force, else the state and
// detail the proxy key reports, and logs Warn "stored delivered proxy
// dropped" with the detail.
func (m *Manager) restoreProxyLocked(p *proxyValue, envelopes map[string][]byte) keyState {
	drop := func(st keyState) keyState {
		m.logger.Warn("stored delivered proxy dropped", "detail", st.detail)
		return st
	}
	if p.PasswordID != "" && m.held[p.PasswordID] == nil {
		envelope := envelopes[p.PasswordID]
		password, err := openProxyPassword(m.nsk, envelope, m.nodeID, p.PasswordID)
		if err != nil {
			return drop(keyState{state: StateFailed, detail: detailPasswordEnvelope})
		}
		m.held[p.PasswordID] = &heldPassword{password: password, envelope: slices.Clone(envelope)}
	}
	if err := m.applier.CheckProxy(*m.overrideLocked(p)); err != nil {
		return drop(keyState{state: StateInvalid, detail: sanitizeDetail(err.Error())})
	}
	return keyState{}
}

// applyRestoredLocked puts the restored values in force through the
// Applier, each only when it differs from the local value: the log level,
// the STUN servers, a held list of NTP servers, then the path tuple in
// force. A proxy SetProxy refuses is dropped, and faults gets its state.
// NTP servers SetNTPServers refuses stay held, and faults gets their state
// unless it holds invalid for the key.
func (m *Manager) applyRestoredLocked(faults map[string]keyState) {
	if level := m.logLevelLocked(); level != m.local.LogLevel {
		m.applier.SetLogLevel(level)
	}
	if servers := m.stunServersLocked(); !slices.Equal(servers, m.local.STUNServers) {
		m.applier.SetSTUNServers(slices.Clone(servers))
	}
	if m.applied.ntpServers != nil {
		m.syncNTPServersLocked()
		if m.ntpFailure != "" && faults[KeyNTPServers].state != StateInvalid {
			faults[KeyNTPServers] = keyState{state: StateFailed, detail: m.ntpFailure}
		}
	}
	path := m.inForceLocked()
	if path.proxy != nil {
		if err := m.applier.SetProxy(m.overrideLocked(path.proxy)); err != nil {
			st := keyState{state: StateFailed, detail: detailProxyNotApplied}
			m.logger.Warn("stored delivered proxy dropped", "detail", st.detail)
			faults[KeyProxy] = st
			m.confirmed.proxy = nil
			if t := m.trial; t != nil {
				t.tuple.proxy = nil
				if t.keys = m.changedLocked(t.tuple, m.confirmed); len(t.keys) == 0 {
					m.trial = nil
				}
			}
		}
	}
	path = m.inForceLocked()
	if path.choice != nil {
		m.applier.SetUplinkChoice(slices.Clone(path.choice))
	}
	if d := m.effDiscovery(path.discovery); d != m.local.DiscoveryEnabled {
		m.applier.SetDiscovery(d)
	}
}

// secondsDuration returns s seconds as a duration.
func secondsDuration(s int64) time.Duration {
	return time.Duration(s) * time.Second
}

// decodeFile decodes data, the content of FileName, and checks that it is a
// file this binary wrote for this node.
func (m *Manager) decodeFile(data []byte) (*storedFile, error) {
	var f storedFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("agentsettings: stored settings do not decode: %w", err)
	}
	if f.Version != fileVersion {
		return nil, fmt.Errorf("agentsettings: stored settings have version %d, want %d", f.Version, fileVersion)
	}
	if f.NodeID != m.nodeID {
		return nil, fmt.Errorf("agentsettings: stored settings belong to node %q", f.NodeID)
	}
	if err := f.validate(); err != nil {
		return nil, fmt.Errorf("agentsettings: stored settings: %w", err)
	}
	return &f, nil
}

// validate checks every value of f by the rules of its key.
func (f *storedFile) validate() error {
	if !revisionPattern.MatchString(f.Revision) {
		return errors.New("revision is not 64 lowercase hex characters")
	}
	if err := checkKeys("delivered", f.Delivered, Catalog, false); err != nil {
		return err
	}
	a := f.Applied
	if a.LogLevel != nil && !validLogLevel(*a.LogLevel) {
		return errors.New("applied: log_level " + detailLogLevel)
	}
	if v := a.HeartbeatIntervalSeconds; v != nil && (*v < minHeartbeatSeconds || *v > maxHeartbeatSeconds) {
		return errors.New("applied: heartbeat_interval_seconds " + detailHeartbeatInterval)
	}
	if v := a.ReconcileIntervalSeconds; v != nil && (*v < minReconcileSeconds || *v > maxReconcileSeconds) {
		return errors.New("applied: reconcile_interval_seconds " + detailReconcileInterval)
	}
	if a.STUNServers != nil && !validServers(a.STUNServers, canonicalSTUNServer) {
		return errors.New("applied: stun_servers " + detailSTUNServers)
	}
	if a.NTPServers != nil && !validServers(a.NTPServers, canonicalNTPServer) {
		return errors.New("applied: ntp_servers " + detailNTPServers)
	}
	if err := f.Path.validate("path"); err != nil {
		return err
	}
	if t := f.Trial; t != nil {
		if err := t.Path.validate("trial.path"); err != nil {
			return err
		}
		if err := checkKeys("trial.keys", t.Keys, pathKeys, true); err != nil {
			return err
		}
	}
	if r := f.Rejected; r != nil {
		if err := r.Path.validate("rejected.path"); err != nil {
			return err
		}
		if err := checkKeys("rejected.keys", r.Keys, pathKeys, true); err != nil {
			return err
		}
	}
	for key, fault := range f.Faults {
		if !slices.Contains(Catalog, key) {
			return fmt.Errorf("faults: %q is not a setting key", key)
		}
		if !fault.State.carriesDetail() {
			return fmt.Errorf("faults: %s: state %q is not invalid, failed or rolled_back", key, fault.State)
		}
	}
	for i, p := range f.ProxyPasswords {
		if !isLowercaseUUID(p.PasswordID) {
			return fmt.Errorf("proxy_passwords[%d]: password_id %s", i, detailPasswordID)
		}
		if n := len(p.Envelope); n < api.MinProxyPasswordEnvelopeSize || n > api.MaxProxyPasswordEnvelopeSize {
			return fmt.Errorf("proxy_passwords[%d]: envelope is not %d to %d bytes", i,
				api.MinProxyPasswordEnvelopeSize, api.MaxProxyPasswordEnvelopeSize)
		}
	}
	return nil
}

// validate checks a stored path tuple, named name in an error.
func (s storedPath) validate(name string) error {
	if p := s.Proxy; p != nil {
		if p.URL == "" {
			return errors.New(name + ".proxy: url is empty")
		}
		if p.PasswordID != "" && !isLowercaseUUID(p.PasswordID) {
			return errors.New(name + ".proxy: " + detailPasswordID)
		}
	}
	if s.UplinkChoice != nil && !validUplinkChoice(s.UplinkChoice) {
		return errors.New(name + ".uplink_choice: " + detailUplinkChoice)
	}
	return nil
}

// checkKeys checks that keys lists distinct members of allowed, at least one
// when nonEmpty, named name in an error.
func checkKeys(name string, keys, allowed []string, nonEmpty bool) error {
	if nonEmpty && len(keys) == 0 {
		return errors.New(name + " is empty")
	}
	for i, key := range keys {
		if !slices.Contains(allowed, key) {
			return fmt.Errorf("%s[%d]: %q is not allowed here", name, i, key)
		}
		if slices.Contains(keys[:i], key) {
			return fmt.Errorf("%s[%d]: %q is listed twice", name, i, key)
		}
	}
	return nil
}
