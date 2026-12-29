package agentsettings

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"time"
)

// Source names where the value in force of a setting key comes from, as the
// report says it.
type Source string

// The three sources of a value.
const (
	// SourceDefault is plexd's built-in default.
	SourceDefault Source = "default"
	// SourceLocal is the host's configuration file, flags or environment.
	SourceLocal Source = "local"
	// SourceControlPlane is the agent_settings block of the state pull.
	SourceControlPlane Source = "control_plane"
)

// State is what plexd did with the delivered value of a setting key, as the
// report says it. plexd applies every key while it runs, so it never reports
// the contract's pending_restart.
type State string

// The states plexd reports.
const (
	// StateNotDelivered says the block sets no value for the key.
	StateNotDelivered State = "not_delivered"
	// StateApplied says the delivered value is in force.
	StateApplied State = "applied"
	// StatePinned says the host pins the key and keeps its own value.
	StatePinned State = "pinned"
	// StateRefused says the host refuses every delivered setting.
	StateRefused State = "refused"
	// StateInvalid says plexd cannot use the delivered value.
	StateInvalid State = "invalid"
	// StateFailed says applying the delivered value failed.
	StateFailed State = "failed"
	// StateRolledBack says plexd applied the delivered path value and undid
	// it, because no state pull succeeded within the trial window.
	StateRolledBack State = "rolled_back"
)

// carriesDetail reports whether an entry in state s carries a detail.
func (s State) carriesDetail() bool {
	return s == StateInvalid || s == StateFailed || s == StateRolledBack
}

// Local holds the host's own value of each setting key and where it comes
// from: the value that applies while the control plane delivers none, and
// the value a pinned key keeps. uplink_choice and ntp_servers have no local
// value, so their source is SourceDefault. DiscoveryPossible tells whether
// the client can discover uplink Nodes at all: it needs an https base URL
// and certificate verification. STUNServers is nat.stun_servers after
// defaulting: the host's list, or the built-in one.
type Local struct {
	LogLevel                string
	LogLevelSource          Source
	HeartbeatInterval       time.Duration
	HeartbeatIntervalSource Source
	ReconcileInterval       time.Duration
	ReconcileIntervalSource Source
	ProxySource             Source
	DiscoveryEnabled        bool
	DiscoveryEnabledSource  Source
	DiscoveryPossible       bool
	STUNServers             []string
	STUNServersSource       Source
}

// source returns the local source of key.
func (l *Local) source(key string) Source {
	switch key {
	case KeyLogLevel:
		return l.LogLevelSource
	case KeyHeartbeatInterval:
		return l.HeartbeatIntervalSource
	case KeyReconcileInterval:
		return l.ReconcileIntervalSource
	case KeyProxy:
		return l.ProxySource
	case KeyDiscoveryEnabled:
		return l.DiscoveryEnabledSource
	case KeySTUNServers:
		return l.STUNServersSource
	}
	return SourceDefault
}

// The members of the agent_settings block whose names differ from their
// keys, and the revision.
const (
	memberRevision          = "revision"
	memberHeartbeatInterval = "heartbeat_interval_seconds"
	memberReconcileInterval = "reconcile_interval_seconds"
)

// memberOf returns the block member that delivers key.
func memberOf(key string) string {
	switch key {
	case KeyHeartbeatInterval:
		return memberHeartbeatInterval
	case KeyReconcileInterval:
		return memberReconcileInterval
	}
	return key
}

// pathKeys are the keys whose change is applied on trial: each can cut the
// node off from the control plane.
var pathKeys = []string{KeyProxy, KeyUplinkChoice, KeyDiscoveryEnabled}

// The bounds of the delivered values.
const (
	minHeartbeatSeconds = 10
	maxHeartbeatSeconds = 3600
	minReconcileSeconds = 10
	maxReconcileSeconds = 1200
	maxUplinkChoice     = 16
)

// The details plexd reports for a delivered value it cannot use or apply.
const (
	detailLogLevel            = "not a log level"
	detailHeartbeatInterval   = "not 10 to 3600 whole seconds"
	detailReconcileInterval   = "not 10 to 1200 whole seconds"
	detailUplinkChoice        = "not 1 to 16 distinct node ids"
	detailDiscoveryEnabled    = "not a boolean"
	detailDiscoveryImpossible = "discovery needs an https base_url and certificate verification"
	detailProxyObject         = "not a proxy object"
	detailPasswordID          = "password_id is not a lowercase UUID"
	detailPasswordNotFound    = "proxy password not found"
	detailPasswordNotServed   = "control plane does not serve proxy passwords"
	detailPasswordEnvelope    = "proxy password envelope does not open"
	detailPasswordFetch       = "proxy password fetch failed"
	detailProxyNotApplied     = "proxy not applied"
)

// revisionPattern is the text form of a settings revision: the hex SHA-256
// the control plane computes.
var revisionPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// logLevels are the names a log level takes.
var logLevels = []string{"debug", "info", "warn", "error"}

// validLogLevel reports whether s names a log level.
func validLogLevel(s string) bool {
	return slices.Contains(logLevels, s)
}

// isLowercaseUUID reports whether s is 36 characters of lowercase hex in
// 8-4-4-4-12 groups.
func isLowercaseUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// proxyValue is a delivered proxy as the block names it. It never holds the
// password, only the id plexd fetches it by.
type proxyValue struct {
	URL        string
	CABundle   string
	PasswordID string
}

// pathTuple holds the delivered values of the three path keys. A nil member
// means the local value: the local proxy or none, no uplink choice, and the
// local discovery switch.
type pathTuple struct {
	proxy     *proxyValue
	choice    []string
	discovery *bool
}

// clone returns a copy of t that shares no memory with it.
func (t pathTuple) clone() pathTuple {
	out := pathTuple{choice: slices.Clone(t.choice)}
	if t.proxy != nil {
		p := *t.proxy
		out.proxy = &p
	}
	if t.discovery != nil {
		d := *t.discovery
		out.discovery = &d
	}
	return out
}

// sameProxy reports whether a and b name the same proxy, nil the local one.
func sameProxy(a, b *proxyValue) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// blockOutcome is what decodeBlock made of a block.
type blockOutcome int

const (
	// blockAbsent is a nil block or null: keep what is held.
	blockAbsent blockOutcome = iota
	// blockIgnored is a block that is not an object or carries no valid
	// revision: keep what is held.
	blockIgnored
	// blockDecoded is a block whose members apply.
	blockDecoded
)

// block is a decoded agent_settings block: its revision and the raw member
// of each setting key it carries. A member that is JSON null is left out,
// and so is every member that delivers no key of Catalog.
type block struct {
	revision string
	members  map[string]json.RawMessage
}

// carries reports whether b delivers a value for key.
func (b *block) carries(key string) bool {
	_, ok := b.members[key]
	return ok
}

// decodeBlock decodes raw, the pull's agent_settings member. For an ignored
// block it returns the reason, which names no value.
func decodeBlock(raw json.RawMessage) (*block, blockOutcome, string) {
	if isNull(raw) {
		return nil, blockAbsent, ""
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, blockIgnored, "the block is not a JSON object"
	}
	var revision string
	if err := json.Unmarshal(members[memberRevision], &revision); err != nil || !revisionPattern.MatchString(revision) {
		return nil, blockIgnored, "revision is not 64 lowercase hex characters"
	}
	b := &block{revision: revision, members: map[string]json.RawMessage{}}
	for _, key := range Catalog {
		if m, ok := members[memberOf(key)]; ok && !isNull(m) {
			b.members[key] = m
		}
	}
	return b, blockDecoded, ""
}

// isNull reports whether raw is absent or the JSON null.
func isNull(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

// decodeLogLevel decodes a delivered log_level.
func decodeLogLevel(raw json.RawMessage) (string, bool) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil || !validLogLevel(s) {
		return "", false
	}
	return s, true
}

// decodeSeconds decodes a delivered interval of whole seconds from lo to hi.
// raw is valid JSON, so only an integer literal parses: a number with a
// fraction or an exponent, a string and every other type do not.
func decodeSeconds(raw json.RawMessage, lo, hi int64) (time.Duration, bool) {
	v, err := strconv.ParseInt(string(bytes.TrimSpace(raw)), 10, 64)
	if err != nil || v < lo || v > hi {
		return 0, false
	}
	return time.Duration(v) * time.Second, true
}

// decodeUplinkChoice decodes a delivered uplink_choice: 1 to 16 distinct
// lowercase UUIDs.
func decodeUplinkChoice(raw json.RawMessage) ([]string, bool) {
	var ids []string
	if err := json.Unmarshal(raw, &ids); err != nil {
		return nil, false
	}
	if !validUplinkChoice(ids) {
		return nil, false
	}
	return ids, true
}

// validUplinkChoice reports whether ids holds 1 to 16 distinct lowercase
// UUIDs.
func validUplinkChoice(ids []string) bool {
	if len(ids) < 1 || len(ids) > maxUplinkChoice {
		return false
	}
	for i, id := range ids {
		if !isLowercaseUUID(id) || slices.Contains(ids[:i], id) {
			return false
		}
	}
	return true
}

// decodeDiscovery decodes a delivered discovery_enabled. true needs a client
// that can discover. It returns the detail of a value it refuses.
func decodeDiscovery(raw json.RawMessage, possible bool) (bool, string) {
	var v bool
	if err := json.Unmarshal(raw, &v); err != nil {
		return false, detailDiscoveryEnabled
	}
	if v && !possible {
		return false, detailDiscoveryImpossible
	}
	return v, ""
}

// decodeProxy decodes a delivered proxy: an object with a string url and
// the optional strings ca_bundle and password_id, a null one counting as
// absent. Other members are ignored. A password_id must be a lowercase
// UUID. It returns the detail of a value it refuses.
func decodeProxy(raw json.RawMessage) (proxyValue, string) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil || members == nil {
		return proxyValue{}, detailProxyObject
	}
	var p proxyValue
	if err := json.Unmarshal(members["url"], &p.URL); err != nil || isNull(members["url"]) {
		return proxyValue{}, detailProxyObject
	}
	optional := func(name string, into *string) bool {
		m := members[name]
		return isNull(m) || json.Unmarshal(m, into) == nil
	}
	if !optional("ca_bundle", &p.CABundle) || !optional("password_id", &p.PasswordID) {
		return proxyValue{}, detailProxyObject
	}
	if !isNull(members["password_id"]) && !isLowercaseUUID(p.PasswordID) {
		return proxyValue{}, detailPasswordID
	}
	return p, ""
}
