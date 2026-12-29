package agentsettings

import (
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/plexsphere/plexd/internal/api"
)

// maxDetailBytes is the longest detail the report carries.
const maxDetailBytes = 256

// Report returns the agent settings report as of the last settled state:
// while a trial runs, the report built before it started. It lists one
// entry per key in catalog order, names the revision of the last block
// processed, absent before the first, and says whether the host accepts
// delivered settings. The caller owns the result.
func (m *Manager) Report() api.AgentSettingsStatusRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloneReport(m.report)
}

// settleLocked builds the report of the state as it is now.
func (m *Manager) settleLocked() {
	m.report = m.buildReportLocked()
}

// buildReportLocked builds the report of each key: the source of the value
// in force, control_plane when a delivered value is, the key's local source
// otherwise, and local for a pinned key; the value in force, never for
// proxy; and the detail of an invalid, failed or rolled-back key.
func (m *Manager) buildReportLocked() api.AgentSettingsStatusRequest {
	r := api.AgentSettingsStatusRequest{
		Accepts:  m.cfg.Accepts(),
		Settings: make([]api.AgentSettingReportEntry, 0, len(Catalog)),
	}
	if m.revision != "" {
		rev := m.revision
		r.Revision = &rev
	}
	path := m.inForceLocked()
	for _, key := range Catalog {
		st := m.states[key]
		e := api.AgentSettingReportEntry{
			Key:   key,
			State: string(st.state),
			Value: m.valueLocked(key, path),
		}
		switch {
		case st.state == StatePinned:
			e.Source = string(SourceLocal)
		case st.state != StateRefused && m.deliveredInForceLocked(key, path):
			e.Source = string(SourceControlPlane)
		default:
			e.Source = string(m.local.source(key))
		}
		if st.state.carriesDetail() {
			e.Detail = sanitizeDetail(st.detail)
		}
		r.Settings = append(r.Settings, e)
	}
	return r
}

// deliveredInForceLocked reports whether a delivered value of key is in
// force, path being the path tuple in force.
func (m *Manager) deliveredInForceLocked(key string, path pathTuple) bool {
	switch key {
	case KeyLogLevel:
		return m.applied.logLevel != nil
	case KeyHeartbeatInterval:
		return m.applied.heartbeat != nil
	case KeyReconcileInterval:
		return m.applied.reconcile != nil
	case KeyProxy:
		return path.proxy != nil
	case KeyUplinkChoice:
		return path.choice != nil
	case KeyDiscoveryEnabled:
		return path.discovery != nil
	case KeySTUNServers:
		return m.applied.stunServers != nil
	case KeyNTPServers:
		return m.ntpInForceLocked() != nil
	}
	return false
}

// valueLocked returns the report's value of key in force: the level's name,
// an interval of whole positive seconds as a Go duration, the discovery
// switch as true or false, the chosen node ids joined by commas, the STUN
// servers and the NTP servers joined by commas; nil for proxy, for no
// choice, for no list of NTP servers in force, and for a value the report
// cannot carry.
func (m *Manager) valueLocked(key string, path pathTuple) *string {
	var v string
	switch key {
	case KeyLogLevel:
		if v = m.logLevelLocked(); !validLogLevel(v) {
			return nil
		}
	case KeyHeartbeatInterval:
		return durationValue(m.heartbeatLocked())
	case KeyReconcileInterval:
		return durationValue(m.reconcileLocked())
	case KeyUplinkChoice:
		if path.choice == nil {
			return nil
		}
		v = strings.Join(path.choice, ",")
	case KeyDiscoveryEnabled:
		v = strconv.FormatBool(m.effDiscovery(path.discovery))
	case KeySTUNServers:
		servers := m.stunServersLocked()
		if !reportableSTUNServers(servers) {
			return nil
		}
		v = strings.Join(servers, ",")
	case KeyNTPServers:
		servers := m.ntpInForceLocked()
		if servers == nil {
			return nil
		}
		v = strings.Join(servers, ",")
	default:
		return nil
	}
	return &v
}

// durationValue returns d as a Go duration, nil unless d is a whole,
// positive number of seconds.
func durationValue(d time.Duration) *string {
	if d <= 0 || d%time.Second != 0 {
		return nil
	}
	s := d.String()
	return &s
}

// sanitizeDetail replaces every control character and every byte that is
// not UTF-8 in s with a space, and cuts the result to at most 256 bytes at
// a rune boundary.
func sanitizeDetail(s string) string {
	var b strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		if (r == utf8.RuneError && size == 1) || unicode.IsControl(r) {
			r = ' '
		}
		if b.Len()+utf8.RuneLen(r) > maxDetailBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// cloneReport returns a copy of r that shares no memory with it.
func cloneReport(r api.AgentSettingsStatusRequest) api.AgentSettingsStatusRequest {
	out := r
	if r.Revision != nil {
		rev := *r.Revision
		out.Revision = &rev
	}
	out.Settings = slices.Clone(r.Settings)
	if out.Settings == nil {
		out.Settings = []api.AgentSettingReportEntry{}
	}
	for i, e := range out.Settings {
		if e.Value != nil {
			v := *e.Value
			out.Settings[i].Value = &v
		}
	}
	return out
}
