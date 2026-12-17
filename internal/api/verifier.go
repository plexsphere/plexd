package api

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"
)

// DefaultStalenessWindow is the maximum age of an event before it is considered stale.
const DefaultStalenessWindow = 5 * time.Minute

// ---------------------------------------------------------------------------
// Ed25519Verifier
// ---------------------------------------------------------------------------

// Ed25519Verifier verifies Envelope signatures using Ed25519 keys selected by
// key id. It supports rotation by holding a current key and an optional
// previous key that stays accepted until a transition deadline.
type Ed25519Verifier struct {
	mu                sync.RWMutex
	currentKID        string
	currentKey        ed25519.PublicKey
	previousKID       string
	previousKey       ed25519.PublicKey
	transitionExpires time.Time
}

// NewEd25519Verifier returns a new verifier that accepts envelopes signed with
// the given key and carrying the given key id.
func NewEd25519Verifier(keyID string, key ed25519.PublicKey) *Ed25519Verifier {
	return &Ed25519Verifier{
		currentKID: keyID,
		currentKey: key,
	}
}

// Rotate installs a new current signing key from a signing_key_rotated event.
// The previous key is retained as a grace entry only when the rotation names a
// previous key id the verifier currently holds and a non-zero transition
// deadline; otherwise no grace entry is kept. On any error the installed keys
// are left unchanged.
func (v *Ed25519Verifier) Rotate(rot SigningKeyRotation) error {
	if rot.KeyID == "" {
		return fmt.Errorf("api: verifier: rotation missing key_id")
	}
	decoded, err := base64.StdEncoding.DecodeString(rot.PublicKey)
	if err != nil {
		return fmt.Errorf("api: verifier: rotation public key: %w", err)
	}
	if len(decoded) != ed25519.PublicKeySize {
		return fmt.Errorf("api: verifier: rotation public key: invalid length: got %d, want %d", len(decoded), ed25519.PublicKeySize)
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	var graceKID string
	var graceKey ed25519.PublicKey
	if rot.PreviousKeyID != "" && !rot.TransitionExpires.IsZero() {
		switch rot.PreviousKeyID {
		case v.currentKID:
			graceKID, graceKey = v.currentKID, v.currentKey
		case v.previousKID:
			graceKID, graceKey = v.previousKID, v.previousKey
		}
	}

	v.currentKID = rot.KeyID
	v.currentKey = ed25519.PublicKey(decoded)
	if len(graceKey) > 0 {
		v.previousKID = graceKID
		v.previousKey = graceKey
		v.transitionExpires = rot.TransitionExpires
	} else {
		v.previousKID = ""
		v.previousKey = nil
		v.transitionExpires = time.Time{}
	}
	return nil
}

// Install makes the signing key a state pull carried the current key. It
// reports whether anything changed: a key whose id and bytes both equal the
// current pair is a no-op that leaves a rotation's grace entry alone, while any
// other key replaces the current one and drops the grace entry, because the
// node trusts exactly one key of its Domain. Comparing the bytes as well as the
// id is what lets a pull repair a pair persisted torn. On any error the
// installed keys are left unchanged.
func (v *Ed25519Verifier) Install(key NodeStateSigningKey) (bool, error) {
	if key.KeyID == "" {
		return false, errors.New("api: verifier: install: missing key_id")
	}
	decoded, err := base64.StdEncoding.DecodeString(key.PublicKey)
	if err != nil {
		return false, fmt.Errorf("api: verifier: install: public key: %w", err)
	}
	if len(decoded) != ed25519.PublicKeySize {
		return false, fmt.Errorf("api: verifier: install: public key: invalid length: got %d, want %d", len(decoded), ed25519.PublicKeySize)
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if key.KeyID == v.currentKID && v.currentKey.Equal(ed25519.PublicKey(decoded)) {
		return false, nil
	}
	v.currentKID = key.KeyID
	v.currentKey = ed25519.PublicKey(decoded)
	v.previousKID = ""
	v.previousKey = nil
	v.transitionExpires = time.Time{}
	return true, nil
}

// Current returns the current key id and public key: the pair the key
// changes of a state pull are walked from. The key is not copied; Install
// and Rotate replace it rather than change it, and a caller must not change
// it either.
func (v *Ed25519Verifier) Current() (string, ed25519.PublicKey) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.currentKID, v.currentKey
}

// TrustedKeys returns the signing keys a session token may be signed with at
// now: the current key, plus the previous key while its rotation grace window
// is open. The slice is fresh on every call, so a caller may keep it. It is
// what tunnel.SigningKeySource asks for.
func (v *Ed25519Verifier) TrustedKeys(now time.Time) []ed25519.PublicKey {
	v.mu.RLock()
	defer v.mu.RUnlock()
	keys := []ed25519.PublicKey{v.currentKey}
	if len(v.previousKey) > 0 && now.Before(v.transitionExpires) {
		keys = append(keys, v.previousKey)
	}
	return keys
}

// Verify checks the freshness and Ed25519 signature of an event envelope. It
// refuses an envelope without issued_at, one issued more than
// DefaultStalenessWindow ago, and one issued more than that window ahead of
// now, and then checks the signature with VerifySignature.
func (v *Ed25519Verifier) Verify(_ context.Context, env Envelope) error {
	if env.IssuedAt.IsZero() {
		return fmt.Errorf("api: verifier: missing issued_at")
	}
	if time.Since(env.IssuedAt) > DefaultStalenessWindow {
		return fmt.Errorf("api: verifier: event is stale")
	}
	if env.IssuedAt.After(time.Now().Add(DefaultStalenessWindow)) {
		return fmt.Errorf("api: verifier: event timestamp is in the future")
	}
	if err := v.VerifySignature(env); err != nil {
		return err
	}

	// No replay-tracking step, by design: the events contract carries no nonce,
	// so there is nothing unique to record here. Replay protection is delegated
	// to (a) the TLS transport, which keeps captured envelopes off the wire, and
	// (b) the idempotence of what a verified event triggers — every production
	// event drives an authoritative reconcile pull, a replayed rotate_keys only
	// re-requests a rotation the control plane rejects (409) when none is
	// pending, and a replayed session_revoked can only close a session the
	// control plane already revoked, which never becomes live again, so it finds
	// nothing to close. A replayed session_connect makes the node open a
	// connection the control plane refuses with 404 session_connection_not_found
	// once the request expired, and a login or a desktop negotiation on any
	// connection still needs the session token. This is a deliberate trade-off
	// of the no-nonce contract, not an oversight; see
	// docs/reference/core/event-verification.md.
	return nil
}

// VerifySignature checks an envelope's Ed25519 signature and leaves issued_at
// alone. It selects the verifying key by the envelope's key id, honouring the
// rotation grace window for the previous key, and checks the signature over
// SignedMessage, the SHA-512 digest of the envelope's canonical bytes.
//
// A hook_version envelope needs this without Verify's freshness window: its
// issued_at is the instant the version was signed, often days before the node
// fetches it, so Verify would refuse every one as stale. issued_at is still
// part of the canonical bytes, so a changed value fails the signature. What
// keeps an old version from being installed is the pull, which names the
// version and the script's checksum the installer has to find.
func (v *Ed25519Verifier) VerifySignature(env Envelope) error {
	if env.Signature == "" {
		return fmt.Errorf("api: verifier: missing signature")
	}

	v.mu.RLock()
	var key ed25519.PublicKey
	switch {
	case env.KeyID != "" && env.KeyID == v.currentKID:
		key = v.currentKey
	case env.KeyID != "" && env.KeyID == v.previousKID && time.Now().Before(v.transitionExpires):
		key = v.previousKey
	}
	v.mu.RUnlock()

	if len(key) == 0 {
		return fmt.Errorf("api: verifier: unknown signing key id")
	}

	sigBytes, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil {
		return fmt.Errorf("api: verifier: signature verification failed")
	}
	// The canonical form gets its own error: an envelope plexd cannot
	// canonicalise names that cause in the "event verification failed" line,
	// instead of reading like a signature made with the wrong key.
	msg, err := SignedMessage(env)
	if err != nil {
		return fmt.Errorf("api: verifier: canonical form: %w", err)
	}
	if !ed25519.Verify(key, msg, sigBytes) {
		return fmt.Errorf("api: verifier: signature verification failed")
	}
	return nil
}
