package bridge

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/pion/turn/v5"
)

// The credential of the desktop relay, as the "The relay credential" section
// of plexsphere's agent contract defines it. The control plane hands a viewer
// a username and a credential for each bridge it offers, and the bridge
// derives the same credential from its own node secret key to check them.
//
//   - The relay key is HKDF-SHA256 with the bridge's 32-byte node secret key
//     as the input keying material, the 16 bytes of the bridge's node id as
//     the salt and desktopRelayKeyInfo as the info, 32 bytes long.
//   - The username is "1:<expiry>:<session id>:<target node id>": the format
//     version, the expiry in Unix seconds and two canonical lowercase UUIDs.
//   - The credential is the standard padded base64 of the HMAC-SHA256 of the
//     username under the relay key, 44 characters.
//
// DECISION: no log line and no error names the node secret key, the relay
// key or a credential. The username is no secret: a TURN request over UDP
// carries it in the clear, and only the credential proves it.
const (
	// desktopRelayRealm is the realm of every desktop relay credential. The
	// TURN server announces it and refuses a request under another one.
	desktopRelayRealm = "plexsphere"

	// desktopRelayKeyInfo is the HKDF info of the relay key.
	desktopRelayKeyInfo = "plexsphere-desktop-relay-v1"

	// desktopRelayKeySize is the length of the relay key and of the node
	// secret key it is derived from, in bytes.
	desktopRelayKeySize = 32

	// desktopRelayUsernameVersion is the first field of every username this
	// plexd accepts.
	desktopRelayUsernameVersion = "1"

	// desktopRelayUsernameFields is the number of colon-separated fields of a
	// version 1 username.
	desktopRelayUsernameFields = 4
)

// desktopRelayUsername is a parsed desktop relay username: when it expires,
// the desktop session it was issued for, and the node whose mesh address the
// relayed traffic goes to.
type desktopRelayUsername struct {
	// Expiry is the first instant at which the username is refused.
	Expiry time.Time
	// SessionID is the id of the desktop session, a canonical lowercase UUID.
	SessionID string
	// TargetNodeID is the node id of the session's target, a canonical
	// lowercase UUID.
	TargetNodeID string
}

// desktopRelayKey derives the relay key of the bridge bridgeNodeID from its
// node secret key nsk. It refuses an nsk that is not 32 bytes and a
// bridgeNodeID that is no canonical lowercase UUID. The returned key is 32
// bytes; the caller keeps it and drops nsk.
func desktopRelayKey(nsk []byte, bridgeNodeID string) ([]byte, error) {
	if len(nsk) != desktopRelayKeySize {
		return nil, fmt.Errorf("bridge: desktop relay: key: the node secret key has %d bytes, want %d", len(nsk), desktopRelayKeySize)
	}
	if problem := lowercaseUUIDProblem(bridgeNodeID); problem != "" {
		return nil, fmt.Errorf("bridge: desktop relay: key: bridge node id %.64q is no canonical lowercase UUID: %s", bridgeNodeID, problem)
	}
	salt, err := hex.DecodeString(strings.ReplaceAll(bridgeNodeID, "-", ""))
	if err != nil {
		return nil, fmt.Errorf("bridge: desktop relay: key: bridge node id %q: %w", bridgeNodeID, err)
	}
	key, err := hkdf.Key(sha256.New, nsk, salt, desktopRelayKeyInfo, desktopRelayKeySize)
	if err != nil {
		return nil, fmt.Errorf("bridge: desktop relay: key: %w", err)
	}
	return key, nil
}

// desktopRelayCredential returns the credential of username under the relay
// key: the standard padded base64 of HMAC-SHA256(key, username).
func desktopRelayCredential(key []byte, username string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(username))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// parseDesktopRelayUsername parses a version 1 desktop relay username,
// "1:<expiry>:<session id>:<target node id>", and refuses it unless its
// expiry lies after now. The expiry is decimal Unix seconds without a sign,
// and both ids are canonical lowercase UUIDs. Every error names its cause
// and the field it found it in; a field is quoted to at most 64 characters.
//
// The parse proves nothing about who sent the username: only a credential
// that matches it does.
func parseDesktopRelayUsername(username string, now time.Time) (desktopRelayUsername, error) {
	if username == "" {
		return desktopRelayUsername{}, fmt.Errorf("bridge: desktop relay: username: is empty")
	}
	fields := strings.Split(username, ":")
	// DECISION: the version is checked before the number of fields. The
	// contract leaves room for a later version that adds a key id, a fifth
	// field, so a username of another version is refused as a version this
	// plexd cannot read, not as a malformed version 1. A username without a
	// colon has no version field to read and is refused by its field count.
	if len(fields) > 1 && fields[0] != desktopRelayUsernameVersion {
		return desktopRelayUsername{}, fmt.Errorf("bridge: desktop relay: username: version %.64q is not %s", fields[0], desktopRelayUsernameVersion)
	}
	if len(fields) != desktopRelayUsernameFields {
		return desktopRelayUsername{}, fmt.Errorf("bridge: desktop relay: username: has %d fields, want %d", len(fields), desktopRelayUsernameFields)
	}
	expiry, err := parseDesktopRelayExpiry(fields[1])
	if err != nil {
		return desktopRelayUsername{}, err
	}
	if !expiry.After(now) {
		return desktopRelayUsername{}, fmt.Errorf("bridge: desktop relay: username: expired at %s", expiry.UTC().Format(time.RFC3339))
	}
	if problem := lowercaseUUIDProblem(fields[2]); problem != "" {
		return desktopRelayUsername{}, fmt.Errorf("bridge: desktop relay: username: session id %.64q is no canonical lowercase UUID: %s", fields[2], problem)
	}
	if problem := lowercaseUUIDProblem(fields[3]); problem != "" {
		return desktopRelayUsername{}, fmt.Errorf("bridge: desktop relay: username: target node id %.64q is no canonical lowercase UUID: %s", fields[3], problem)
	}
	return desktopRelayUsername{Expiry: expiry, SessionID: fields[2], TargetNodeID: fields[3]}, nil
}

// authenticate is the turn.AuthHandler of the desktop relay. pion calls it for
// every Allocate, Refresh, CreatePermission and ChannelBind, so a username
// whose expiry passed refreshes nothing and gets no new permission. It refuses
// a realm other than desktopRelayRealm, which pion never compares itself, and
// a username that does not parse or has expired. For any other username it
// returns the username as the user id and the long-term key of its
// credential, MD5(username:plexsphere:credential), which pion checks the
// request's MESSAGE-INTEGRITY against; onAuth logs a mismatch.
//
// Each refusal logs one Debug line with its cause. It may name the username,
// which a TURN request over UDP carries in the clear, and never the
// credential.
func (r *DesktopRelay) authenticate(ra *turn.RequestAttributes) (userID string, key []byte, ok bool) {
	if ra.Realm != desktopRelayRealm {
		r.logger.Debug("desktop relay: request refused",
			"reason", "realm",
			"method", ra.Method.String(),
			"client", addrString(ra.SrcAddr),
		)
		return "", nil, false
	}
	if _, err := parseDesktopRelayUsername(ra.Username, r.now()); err != nil {
		r.logger.Debug("desktop relay: request refused",
			"reason", "username",
			"method", ra.Method.String(),
			"client", addrString(ra.SrcAddr),
			"error", err,
		)
		return "", nil, false
	}
	credential := desktopRelayCredential(r.key, ra.Username)
	return ra.Username, turn.GenerateAuthKey(ra.Username, desktopRelayRealm, credential), true
}

// onAuth is the EventHandler.OnAuth of the desktop relay. pion calls it once
// it checked a request's MESSAGE-INTEGRITY against the key authenticate
// returned; a false verdict is a request whose credential does not match its
// username, and is logged at Debug. A username authenticate refused reaches
// no verdict.
func (r *DesktopRelay) onAuth(src, _ net.Addr, _, username, _, method string, verdict bool) {
	if verdict {
		return
	}
	r.logger.Debug("desktop relay: request refused",
		"reason", "credential",
		"method", method,
		"client", addrString(src),
		"username", username,
	)
}

// parseDesktopRelayExpiry parses the expiry field of a username: one or more
// decimal digits, no sign, that fit an int64 of Unix seconds.
func parseDesktopRelayExpiry(field string) (time.Time, error) {
	digits := field != "" && strings.Trim(field, "0123456789") == ""
	if !digits {
		return time.Time{}, fmt.Errorf("bridge: desktop relay: username: expiry %.64q is no decimal number", field)
	}
	secs, err := strconv.ParseInt(field, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("bridge: desktop relay: username: expiry %.64q is out of range", field)
	}
	return time.Unix(secs, 0), nil
}

// lowercaseUUIDProblem returns why s is no canonical lowercase UUID, 36
// characters of lowercase hex in 8-4-4-4-12 groups, and "" when it is one.
// It accepts what isLowercaseUUID in internal/uplink accepts, and names the
// cause of a refusal.
func lowercaseUUIDProblem(s string) string {
	if s == "" {
		return "it is empty"
	}
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c == '-':
		case c >= 'A' && c <= 'F':
			return "it holds an uppercase hex digit"
		default:
			return fmt.Sprintf("it holds %q, which is no hex digit", c)
		}
	}
	if !strings.Contains(s, "-") {
		return "it has no hyphens"
	}
	if len(s) != 36 {
		return fmt.Sprintf("it has %d characters, want 36", len(s))
	}
	for i := range len(s) {
		hyphen := i == 8 || i == 13 || i == 18 || i == 23
		if hyphen != (s[i] == '-') {
			return "its hyphens are not those of 8-4-4-4-12 groups"
		}
	}
	return ""
}
