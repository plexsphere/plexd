package bridge

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/turn/v5"
)

// The test vector of "The relay credential" in plexsphere's agent contract.
const (
	desktopRelayVectorBridge     = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1"
	desktopRelayVectorKey        = "1c8be29c8126e4c3cc907e962b23531bf007b460ae86b39454dc100281c8a2dc"
	desktopRelayVectorSession    = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2"
	desktopRelayVectorTarget     = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0"
	desktopRelayVectorExpiry     = 1797689600 // 2026-12-19T14:13:20Z
	desktopRelayVectorUsername   = "1:1797689600:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0"
	desktopRelayVectorCredential = "iigpBjTtX3jwsoTyo7W9QzTq+WVX46JabqXrXZQ6voI="
)

// desktopRelayVectorNow lies a day before the vector's expiry, which has
// passed by the time these tests run, so that the vector's username parses.
var desktopRelayVectorNow = time.Unix(desktopRelayVectorExpiry, 0).Add(-24 * time.Hour)

// desktopRelayVectorNSK returns the vector's node secret key, the 32 bytes
// 00 to 1f.
func desktopRelayVectorNSK() []byte {
	nsk := make([]byte, 32)
	for i := range nsk {
		nsk[i] = byte(i)
	}
	return nsk
}

// TestDesktopRelayCredential_AgentContractVector reproduces the contract's
// vector: the relay key derived from the NSK 00..1f and the bridge node id,
// and the credential of the vector's username under that key. The username
// parses into its expiry, session id and target node id.
func TestDesktopRelayCredential_AgentContractVector(t *testing.T) {
	if desktopRelayRealm != "plexsphere" {
		t.Errorf("desktopRelayRealm = %q, want %q", desktopRelayRealm, "plexsphere")
	}

	key, err := desktopRelayKey(desktopRelayVectorNSK(), desktopRelayVectorBridge)
	if err != nil {
		t.Fatalf("desktopRelayKey: %v", err)
	}
	if got := hex.EncodeToString(key); got != desktopRelayVectorKey {
		t.Errorf("relay key = %s, want %s", got, desktopRelayVectorKey)
	}

	cred := desktopRelayCredential(key, desktopRelayVectorUsername)
	if cred != desktopRelayVectorCredential {
		t.Errorf("credential = %q, want %q", cred, desktopRelayVectorCredential)
	}
	if len(cred) != 44 {
		t.Errorf("credential has %d characters, want 44", len(cred))
	}
	if raw, err := base64.StdEncoding.DecodeString(cred); err != nil || len(raw) != 32 {
		t.Errorf("credential decodes to %d bytes (err %v), want 32: standard padded base64 of HMAC-SHA256", len(raw), err)
	}

	u, err := parseDesktopRelayUsername(desktopRelayVectorUsername, desktopRelayVectorNow)
	if err != nil {
		t.Fatalf("parseDesktopRelayUsername(vector): %v", err)
	}
	wantExpiry := time.Date(2026, 12, 19, 14, 13, 20, 0, time.UTC)
	if !u.Expiry.Equal(wantExpiry) {
		t.Errorf("Expiry = %v, want %v", u.Expiry, wantExpiry)
	}
	if u.SessionID != desktopRelayVectorSession {
		t.Errorf("SessionID = %q, want %q", u.SessionID, desktopRelayVectorSession)
	}
	if u.TargetNodeID != desktopRelayVectorTarget {
		t.Errorf("TargetNodeID = %q, want %q", u.TargetNodeID, desktopRelayVectorTarget)
	}

	// Any other username, key or byte of the NSK gives another credential.
	if other := desktopRelayCredential(key, strings.Replace(desktopRelayVectorUsername, "1797689600", "1797689601", 1)); other == cred {
		t.Error("a username with another expiry has the vector's credential")
	}
	nsk := desktopRelayVectorNSK()
	nsk[31] ^= 1
	otherKey, err := desktopRelayKey(nsk, desktopRelayVectorBridge)
	if err != nil {
		t.Fatalf("desktopRelayKey(other NSK): %v", err)
	}
	if desktopRelayCredential(otherKey, desktopRelayVectorUsername) == cred {
		t.Error("another NSK gives the vector's credential")
	}
	otherBridge, err := desktopRelayKey(desktopRelayVectorNSK(), "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c2")
	if err != nil {
		t.Fatalf("desktopRelayKey(other bridge): %v", err)
	}
	if desktopRelayCredential(otherBridge, desktopRelayVectorUsername) == cred {
		t.Error("another bridge node id gives the vector's credential")
	}
}

// TestParseDesktopRelayUsername_Refuses pins every refusal of the username
// parse: each error carries the package's prefix and names its cause.
func TestParseDesktopRelayUsername_Refuses(t *testing.T) {
	const (
		s = desktopRelayVectorSession
		n = desktopRelayVectorTarget
	)
	now := desktopRelayVectorNow
	future := "1797689600"
	tests := []struct {
		name     string
		username string
		now      time.Time
		want     []string
	}{
		{"empty", "", now, []string{"is empty"}},
		{"version 2", "2:" + future + ":" + s + ":" + n, now, []string{`version "2" is not 1`}},
		{"version 0", "0:" + future + ":" + s + ":" + n, now, []string{`version "0" is not 1`}},
		{"version 1 with a leading zero", "01:" + future + ":" + s + ":" + n, now, []string{`version "01" is not 1`}},
		{"version 2 with a key id", "2:" + future + ":" + s + ":" + n + ":k", now, []string{`version "2" is not 1`}},
		{"version 2 without its fields", "2:" + future, now, []string{`version "2" is not 1`}},
		{"version 1 alone", "1", now, []string{"has 1 fields, want 4"}},
		{"three fields", "1:" + future + ":" + s, now, []string{"has 3 fields, want 4"}},
		{"five fields", "1:" + future + ":" + s + ":" + n + ":x", now, []string{"has 5 fields, want 4"}},
		{"one field", "plexsphere", now, []string{"has 1 fields, want 4"}},
		{"expiry with letters", "1:17976896ab:" + s + ":" + n, now, []string{`expiry "17976896ab" is no decimal number`}},
		{"expiry with a plus sign", "1:+1797689600:" + s + ":" + n, now, []string{`expiry "+1797689600" is no decimal number`}},
		{"negative expiry", "1:-1:" + s + ":" + n, now, []string{`expiry "-1" is no decimal number`}},
		{"empty expiry", "1::" + s + ":" + n, now, []string{`expiry "" is no decimal number`}},
		{"fractional expiry", "1:1797689600.5:" + s + ":" + n, now, []string{`expiry "1797689600.5" is no decimal number`}},
		{"expiry past int64", "1:99999999999999999999:" + s + ":" + n, now, []string{`expiry "99999999999999999999" is out of range`}},
		{"expiry at now", "1:" + future + ":" + s + ":" + n, time.Unix(desktopRelayVectorExpiry, 0), []string{"expired at 2026-12-19T14:13:20Z"}},
		{"expiry before now", "1:" + future + ":" + s + ":" + n, time.Unix(desktopRelayVectorExpiry+1, 0), []string{"expired at 2026-12-19T14:13:20Z"}},
		{"expiry zero", "1:0:" + s + ":" + n, now, []string{"expired at 1970-01-01T00:00:00Z"}},
		{"uppercase session id", "1:" + future + ":" + strings.ToUpper(s) + ":" + n, now, []string{"session id", "no canonical lowercase UUID", "uppercase hex digit"}},
		{"uppercase target node id", "1:" + future + ":" + s + ":" + strings.ToUpper(n), now, []string{"target node id", "no canonical lowercase UUID", "uppercase hex digit"}},
		{"session id without hyphens", "1:" + future + ":" + strings.ReplaceAll(s, "-", "") + ":" + n, now, []string{"session id", "no canonical lowercase UUID", "no hyphens"}},
		{"target node id without hyphens", "1:" + future + ":" + s + ":" + strings.ReplaceAll(n, "-", ""), now, []string{"target node id", "no canonical lowercase UUID", "no hyphens"}},
		{"empty session id", "1:" + future + "::" + n, now, []string{"session id", "is empty"}},
		{"session id that is no UUID", "1:" + future + ":desktop-approval:" + n, now, []string{"session id", `holds 's', which is no hex digit`}},
		{"session id with braces", "1:" + future + ":{" + s + "}:" + n, now, []string{"session id", `holds '{', which is no hex digit`}},
		{"target node id one short", "1:" + future + ":" + s + ":" + n[:35], now, []string{"target node id", "has 35 characters, want 36"}},
		{"target node id with moved hyphens", "1:" + future + ":" + s + ":" + "0190a8b8a-0c0-7a0a-8a0a-a0a0a0a0a0a0", now, []string{"target node id", "8-4-4-4-12 groups"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseDesktopRelayUsername(tt.username, tt.now)
			if err == nil {
				t.Fatalf("parseDesktopRelayUsername(%q) = %+v, want an error", tt.username, got)
			}
			if got != (desktopRelayUsername{}) {
				t.Errorf("parseDesktopRelayUsername(%q) returned %+v beside its error, want the zero value", tt.username, got)
			}
			msg := err.Error()
			if !strings.HasPrefix(msg, "bridge: desktop relay: username: ") {
				t.Errorf("error %q lacks the prefix %q", msg, "bridge: desktop relay: username: ")
			}
			for _, w := range tt.want {
				if !strings.Contains(msg, w) {
					t.Errorf("error %q does not name %q", msg, w)
				}
			}
		})
	}
}

// TestParseDesktopRelayUsername_Accepts covers the edges a refusal sits
// beside: an expiry one second after now, and an expiry with a leading zero,
// which is a decimal number and which only a matching credential admits.
func TestParseDesktopRelayUsername_Accepts(t *testing.T) {
	expiry := time.Unix(desktopRelayVectorExpiry, 0)
	for name, tt := range map[string]struct {
		username string
		now      time.Time
	}{
		"one second before the expiry": {desktopRelayVectorUsername, expiry.Add(-time.Second)},
		"leading zero":                 {"1:01797689600:" + desktopRelayVectorSession + ":" + desktopRelayVectorTarget, desktopRelayVectorNow},
	} {
		t.Run(name, func(t *testing.T) {
			u, err := parseDesktopRelayUsername(tt.username, tt.now)
			if err != nil {
				t.Fatalf("parseDesktopRelayUsername(%q): %v", tt.username, err)
			}
			if !u.Expiry.Equal(expiry) || u.SessionID != desktopRelayVectorSession || u.TargetNodeID != desktopRelayVectorTarget {
				t.Errorf("parseDesktopRelayUsername(%q) = %+v", tt.username, u)
			}
		})
	}
}

// TestDesktopRelayKey_Refuses pins the refusals of the key derivation: an
// NSK that is not 32 bytes and a bridge node id that is no canonical
// lowercase UUID. No error holds a byte of the NSK.
func TestDesktopRelayKey_Refuses(t *testing.T) {
	nsk := desktopRelayVectorNSK()
	tests := []struct {
		name   string
		nsk    []byte
		nodeID string
		want   []string
	}{
		{"no NSK", nil, desktopRelayVectorBridge, []string{"node secret key has 0 bytes, want 32"}},
		{"NSK of 31 bytes", nsk[:31], desktopRelayVectorBridge, []string{"node secret key has 31 bytes, want 32"}},
		{"NSK of 33 bytes", append(desktopRelayVectorNSK(), 0x20), desktopRelayVectorBridge, []string{"node secret key has 33 bytes, want 32"}},
		{"empty node id", nsk, "", []string{"bridge node id", "is empty"}},
		{"uppercase node id", nsk, strings.ToUpper(desktopRelayVectorBridge), []string{"bridge node id", "no canonical lowercase UUID", "uppercase hex digit"}},
		{"node id without hyphens", nsk, strings.ReplaceAll(desktopRelayVectorBridge, "-", ""), []string{"bridge node id", "no canonical lowercase UUID", "no hyphens"}},
		{"node id that is no UUID", nsk, "node-1", []string{"bridge node id", `holds 'n', which is no hex digit`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := desktopRelayKey(tt.nsk, tt.nodeID)
			if err == nil {
				t.Fatalf("desktopRelayKey = %x, want an error", key)
			}
			if key != nil {
				t.Errorf("desktopRelayKey returned %d key bytes beside its error, want none", len(key))
			}
			msg := err.Error()
			if !strings.HasPrefix(msg, "bridge: desktop relay: key: ") {
				t.Errorf("error %q lacks the prefix %q", msg, "bridge: desktop relay: key: ")
			}
			for _, w := range tt.want {
				if !strings.Contains(msg, w) {
					t.Errorf("error %q does not name %q", msg, w)
				}
			}
			if len(tt.nsk) > 0 && strings.Contains(msg, hex.EncodeToString(tt.nsk)) {
				t.Errorf("error %q holds the NSK", msg)
			}
		})
	}
}

// TestDesktopRelayAuthenticate drives the TURN server's auth handler. It
// admits the contract vector's username in the plexsphere realm for every
// method pion asks it for, with the long-term key of the vector's
// credential, and refuses another realm, which pion never compares itself,
// an expired username and one that does not parse. Each refusal logs one
// Debug line with its cause and no line holds the credential.
func TestDesktopRelayAuthenticate(t *testing.T) {
	newRelay := func(t *testing.T, now time.Time) (*DesktopRelay, *relayLog) {
		t.Helper()
		logger, logs := newRelayLogger()
		r, err := NewDesktopRelay(DesktopRelayDeps{
			NodeID:  desktopRelayVectorBridge,
			NSK:     desktopRelayVectorNSK(),
			UDPPort: DefaultDesktopRelayUDPPort,
			MeshIP:  func() netip.Addr { return netip.MustParseAddr("10.99.0.1") },
		}, logger)
		if err != nil {
			t.Fatalf("NewDesktopRelay: %v", err)
		}
		r.now = func() time.Time { return now }
		return r, logs
	}
	client := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 50000}
	wantKey := turn.GenerateAuthKey(desktopRelayVectorUsername, "plexsphere", desktopRelayVectorCredential)

	t.Run("the vector in every method", func(t *testing.T) {
		r, logs := newRelay(t, desktopRelayVectorNow)
		for _, method := range []stun.Method{stun.MethodAllocate, stun.MethodRefresh, stun.MethodCreatePermission, stun.MethodChannelBind} {
			userID, key, ok := r.authenticate(&turn.RequestAttributes{
				Username: desktopRelayVectorUsername,
				Realm:    "plexsphere",
				SrcAddr:  client,
				Method:   method,
			})
			if !ok || userID != desktopRelayVectorUsername || !bytes.Equal(key, wantKey) {
				t.Errorf("%s: authenticate = %q, %x, %v, want the username, %x, true", method, userID, key, ok, wantKey)
			}
		}
		if got := logs.String(); got != "" {
			t.Errorf("an admitted request logged:\n%s", got)
		}
	})

	expiry := time.Unix(desktopRelayVectorExpiry, 0)
	tests := []struct {
		name     string
		username string
		realm    string
		now      time.Time
		reason   string
	}{
		{"another realm", desktopRelayVectorUsername, "other", desktopRelayVectorNow, "realm"},
		{"no realm", desktopRelayVectorUsername, "", desktopRelayVectorNow, "realm"},
		{"the realm in uppercase", desktopRelayVectorUsername, "PLEXSPHERE", desktopRelayVectorNow, "realm"},
		{"the realm with a space", desktopRelayVectorUsername, "plexsphere ", desktopRelayVectorNow, "realm"},
		{"at its expiry", desktopRelayVectorUsername, "plexsphere", expiry, "username"},
		{"after its expiry", desktopRelayVectorUsername, "plexsphere", expiry.Add(time.Hour), "username"},
		{"no username", "", "plexsphere", desktopRelayVectorNow, "username"},
		{"another version", "2" + desktopRelayVectorUsername[1:], "plexsphere", desktopRelayVectorNow, "username"},
		{"an uppercase target", strings.ToUpper(desktopRelayVectorUsername), "plexsphere", desktopRelayVectorNow, "username"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, logs := newRelay(t, tt.now)
			userID, key, ok := r.authenticate(&turn.RequestAttributes{
				Username: tt.username,
				Realm:    tt.realm,
				SrcAddr:  client,
				Method:   stun.MethodRefresh,
			})
			if ok || userID != "" || key != nil {
				t.Errorf("authenticate = %q, %x, %v, want a refusal", userID, key, ok)
			}
			line := relayLogLine(t, logs, "desktop relay: request refused")
			for _, want := range []string{"level=DEBUG", "component=bridge", "reason=" + tt.reason, "method=Refresh", "client=192.0.2.7:50000"} {
				if !strings.Contains(line, want) {
					t.Errorf("refusal line %q lacks %q", line, want)
				}
			}
			if n := strings.Count(logs.String(), "\n"); n != 1 {
				t.Errorf("a refusal logged %d lines, want 1:\n%s", n, logs.String())
			}
			if strings.Contains(logs.String(), desktopRelayVectorCredential) {
				t.Errorf("the refusal line holds the credential")
			}
		})
	}

	// pion calls OnAuth with its verdict on the request's MESSAGE-INTEGRITY.
	// A request whose credential does not match its username is refused
	// there; the line names the username and never a credential.
	t.Run("a credential that does not match", func(t *testing.T) {
		r, logs := newRelay(t, desktopRelayVectorNow)
		r.onAuth(client, nil, "UDP", desktopRelayVectorUsername, "plexsphere", "Allocate", true)
		if got := logs.String(); got != "" {
			t.Errorf("an admitted verdict logged:\n%s", got)
		}
		r.onAuth(client, nil, "UDP", desktopRelayVectorUsername, "plexsphere", "Allocate", false)
		line := relayLogLine(t, logs, "desktop relay: request refused")
		for _, want := range []string{"level=DEBUG", "reason=credential", "method=Allocate", "client=192.0.2.7:50000", "username=" + desktopRelayVectorUsername} {
			if !strings.Contains(line, want) {
				t.Errorf("refusal line %q lacks %q", line, want)
			}
		}
	})
}
