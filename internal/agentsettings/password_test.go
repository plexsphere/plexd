package agentsettings

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// TestOpenProxyPassword covers the envelope: it opens under the node
// secret key with the contract's additional data, the ids taken in their
// lowercase form, and every other key, id, tag or size fails with the one
// error that carries no detail.
func TestOpenProxyPassword(t *testing.T) {
	nsk := bytes.Repeat([]byte{7}, 32)
	good := sealPassword(t, nsk, mgrNodeID, pwFirst, []byte("proxy-secret"))
	tests := []struct {
		name               string
		nsk, data          []byte
		nodeID, passwordID string
		want               string
	}{
		{name: "opens", nsk: nsk, data: good, nodeID: mgrNodeID, passwordID: pwFirst, want: "proxy-secret"},
		{name: "uppercase ids", nsk: nsk, data: good, nodeID: strings.ToUpper(mgrNodeID), passwordID: strings.ToUpper(pwFirst), want: "proxy-secret"},
		{name: "another node", nsk: nsk, data: good, nodeID: uplinkA, passwordID: pwFirst},
		{name: "another password id", nsk: nsk, data: good, nodeID: mgrNodeID, passwordID: pwSecond},
		{name: "another key", nsk: bytes.Repeat([]byte{8}, 32), data: good, nodeID: mgrNodeID, passwordID: pwFirst},
		{name: "a short key", nsk: nsk[:16], data: good, nodeID: mgrNodeID, passwordID: pwFirst},
		{name: "a short envelope", nsk: nsk, data: good[:27], nodeID: mgrNodeID, passwordID: pwFirst},
		{name: "an empty password", nsk: nsk, data: sealPassword(t, nsk, mgrNodeID, pwFirst, nil), nodeID: mgrNodeID, passwordID: pwFirst},
		{name: "a 257-byte password", nsk: nsk, data: sealPassword(t, nsk, mgrNodeID, pwFirst, bytes.Repeat([]byte("x"), 257)), nodeID: mgrNodeID, passwordID: pwFirst},
		{name: "a 256-byte password", nsk: nsk, data: sealPassword(t, nsk, mgrNodeID, pwFirst, bytes.Repeat([]byte("x"), 256)), nodeID: mgrNodeID, passwordID: pwFirst, want: strings.Repeat("x", 256)},
		{name: "a 1-byte password", nsk: nsk, data: sealPassword(t, nsk, mgrNodeID, pwFirst, []byte("x")), nodeID: mgrNodeID, passwordID: pwFirst, want: "x"},
		{
			name: "an uplink access key's additional data", nsk: nsk, nodeID: mgrNodeID, passwordID: pwFirst,
			data: sealWithAAD(t, nsk, []byte("plexsphere/tenancy/uplink-access-key/v1|"+mgrNodeID+"|"+pwFirst), []byte("x")),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := openProxyPassword(tt.nsk, tt.data, tt.nodeID, tt.passwordID)
			if tt.want == "" {
				if !errors.Is(err, errPasswordOpen) || got != nil {
					t.Errorf("openProxyPassword() = %q, %v, want errPasswordOpen", got, err)
				}
				return
			}
			if err != nil || string(got) != tt.want {
				t.Errorf("openProxyPassword() = %q, %v, want %q", got, err, tt.want)
			}
		})
	}
	if msg := errPasswordOpen.Error(); strings.Contains(msg, pwFirst) || strings.Contains(msg, "secret") {
		t.Errorf("the open error carries an input: %s", msg)
	}
}

// TestProxyPasswordAAD pins the additional data byte for byte, as the
// control plane seals it.
func TestProxyPasswordAAD(t *testing.T) {
	got := string(proxyPasswordAAD(" "+strings.ToUpper(mgrNodeID), pwFirst))
	want := "plexsphere/tenancy/agent-proxy-password/v1|" + mgrNodeID + "|" + pwFirst
	if got != want {
		t.Errorf("proxyPasswordAAD() = %q, want %q", got, want)
	}
}

// TestObserve_PasswordsHeldForNamedProxiesOnly covers the held passwords:
// once no confirmed, trial or rejected proxy names an id, its password and
// envelope are dropped, and a later block naming it fetches it again.
func TestObserve_PasswordsHeldForNamedProxiesOnly(t *testing.T) {
	h := newHarness(t)
	h.observe(blk(revA, proxyMember(proxyOne, pwFirst)))
	h.observe("")
	h.observe(blk(revB, proxyMember(proxyTwo, pwSecond)))
	h.observe("")
	h.wantFetches(pwFirst, pwSecond)
	h.m.mu.Lock()
	_, first := h.m.held[pwFirst]
	_, second := h.m.held[pwSecond]
	h.m.mu.Unlock()
	if first || !second {
		t.Errorf("held first %v, second %v, want only the confirmed second", first, second)
	}
	if f := readStoredFile(t, h.dir); len(f.ProxyPasswords) != 1 || f.ProxyPasswords[0].PasswordID != pwSecond {
		t.Errorf("stored envelopes = %s, want only the second", mustJSON(t, f.ProxyPasswords))
	}
	h.observe(blk(revA, proxyMember(proxyOne, pwFirst)))
	h.wantFetches(pwFirst)
}
