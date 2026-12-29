package agentsettings

import (
	"encoding/json"
	"net/netip"
	"slices"
	"time"
)

// detailNTPServers is the detail of an ntp_servers member plexd cannot use.
const detailNTPServers = "not 1 to 8 distinct NTP server names or addresses"

// ntpRecheckInterval is how often Run hands a held list to the Applier
// again, so a port that was freed or taken shows without a state pull.
const ntpRecheckInterval = 30 * time.Second

// canonicalNTPServer reports whether s is an NTP server in the canonical
// form the control plane sends, the form its ParseAgentNtpServer returns
// unchanged: an IP address or a name, without a port. An address carries no
// zone and no brackets, is not unspecified, loopback, multicast or
// link-local unicast, judged on the address it maps, and is written in its
// canonical text form. A plain IPv4 link-local address is the exception,
// because cloud providers serve time at one, such as 169.254.169.123. A
// name is what validDNSName accepts.
func canonicalNTPServer(s string) bool {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return validDNSName(s)
	}
	if addr.Zone() != "" || addr.String() != s {
		return false
	}
	if addr.Is4() && addr.IsLinkLocalUnicast() {
		return true
	}
	u := addr.Unmap()
	return !u.IsUnspecified() && !u.IsLoopback() && !u.IsMulticast() && !u.IsLinkLocalUnicast()
}

// decodeNTPServers decodes a delivered ntp_servers: a JSON array of 1 to 8
// distinct canonical servers, at most 1024 bytes joined by commas.
func decodeNTPServers(raw json.RawMessage) ([]string, bool) {
	return decodeServers(raw, canonicalNTPServer)
}

// ntpInForceLocked returns the list of NTP servers in force: the one held,
// or nil while none is held or the Applier could not put it in force. The
// caller must not modify the result.
func (m *Manager) ntpInForceLocked() []string {
	if m.ntpFailure != "" {
		return nil
	}
	return m.applied.ntpServers
}

// applyNTPServersLocked applies ntp_servers: a delivered list takes the
// place of the one held, invalid keeps it, and absent and pinned drop it
// with one SetNTPServers(nil). A list that is held then goes to the Applier
// again, changed or not.
func (m *Manager) applyNTPServersLocked(d *delivery) {
	switch d.state {
	case StateNotDelivered, StatePinned:
		if m.applied.ntpServers != nil {
			m.applied.ntpServers, m.ntpFailure = nil, ""
			// The key reads not_delivered or pinned, which carry no
			// detail, so an error has no place in the report.
			_ = m.applier.SetNTPServers(nil)
		}
		return
	case StateApplied:
		m.applied.ntpServers = slices.Clone(d.servers)
	}
	if m.applied.ntpServers != nil {
		m.syncNTPServersLocked()
	}
}

// syncNTPServersLocked hands the held list to SetNTPServers and keeps the
// text of its error in ntpFailure. An error turns the state applied of the
// key into failed with that text as detail, and nil turns failed back into
// applied; logChangesLocked logs both.
//
// Every other state stays: invalid says what plexd did with the value in the
// block, and Restore sets the state after this call. logChangesLocked sees
// no failure in such a state, so each new one is logged here: Warn
// "delivered agent setting not applied" with the key and the detail.
func (m *Manager) syncNTPServersLocked() {
	failure := ""
	if err := m.applier.SetNTPServers(slices.Clone(m.applied.ntpServers)); err != nil {
		failure = sanitizeDetail(err.Error())
	}
	changed := failure != m.ntpFailure
	m.ntpFailure = failure

	state := m.states[KeyNTPServers].state
	switch {
	case state != StateApplied && state != StateFailed:
		if changed && failure != "" {
			m.logger.Warn("delivered agent setting not applied", "key", KeyNTPServers, "detail", failure)
		}
	case failure != "":
		m.states[KeyNTPServers] = keyState{state: StateFailed, detail: failure}
	default:
		m.states[KeyNTPServers] = keyState{state: StateApplied}
	}
}

// recheckNTPServers hands a held list to the Applier again and notifies the
// reporter when that changed the report. Run calls it every
// ntpRecheckInterval.
func (m *Manager) recheckNTPServers() {
	if m.recheckAndSettle() {
		m.notify()
	}
}

// recheckAndSettle is the part of recheckNTPServers under the lock. It
// reports whether the key's state or value in force changed and the report
// holds the change. While a trial runs the report stays as it was, and the
// end of the trial brings the change. The file needs no write: it keeps the
// held list and no failure to put it in force.
func (m *Manager) recheckAndSettle() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.applied.ntpServers == nil {
		return false
	}
	before := m.snapshotLocked()
	m.syncNTPServersLocked()
	m.logChangesLocked(before)
	if m.trial != nil || m.snapshotLocked()[KeyNTPServers] == before[KeyNTPServers] {
		return false
	}
	m.settleLocked()
	return true
}
