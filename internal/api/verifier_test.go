package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

// testDomainScope is the wire scope the test envelopes are signed under: the
// Domain of the agent contract's worked example.
const testDomainScope = "domain:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1"

// signEnvelope returns an envelope signed the way the control plane signs one,
// over the SHA-512 digest of its canonical bytes, with priv, carrying the given
// key id, issued_at and payload under testDomainScope.
func signEnvelope(t *testing.T, priv ed25519.PrivateKey, keyID string, issuedAt time.Time, payload json.RawMessage) Envelope {
	t.Helper()
	env := Envelope{
		ID:       "evt-001",
		Type:     "policy_updated",
		Scope:    testDomainScope,
		KeyID:    keyID,
		IssuedAt: issuedAt,
		Payload:  payload,
	}
	msg, err := SignedMessage(env)
	if err != nil {
		t.Fatalf("signed message: %v", err)
	}
	env.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
	return env
}

func generateKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return pub, priv
}

func TestEd25519Verifier_ValidSignature(t *testing.T) {
	pub, priv := generateKey(t)
	v := NewEd25519Verifier("kid-1", pub)

	env := signEnvelope(t, priv, "kid-1", time.Now(), json.RawMessage(`{"peer_id":"node-1"}`))
	if err := v.Verify(context.Background(), env); err != nil {
		t.Fatalf("expected nil error, got: %v", err)
	}
}

// TestEd25519Verifier_SignsTheDigest pins what the signature covers: the
// SHA-512 digest of the canonical bytes, not the bytes themselves. The payload
// carries unsorted keys and a float so the canonical form has work to do.
func TestEd25519Verifier_SignsTheDigest(t *testing.T) {
	pub, priv := generateKey(t)
	v := NewEd25519Verifier("kid-1", pub)
	payload := json.RawMessage(`{"z":1.50,"a":{"y":[2,1],"b":"x"}}`)

	env := signEnvelope(t, priv, "kid-1", time.Now(), payload)
	if err := v.Verify(context.Background(), env); err != nil {
		t.Fatalf("envelope signed over the digest: %v", err)
	}

	canonical, err := CanonicalBytes(env)
	if err != nil {
		t.Fatalf("canonical bytes: %v", err)
	}
	env.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, canonical))
	err = v.Verify(context.Background(), env)
	if err == nil || err.Error() != "api: verifier: signature verification failed" {
		t.Errorf("envelope signed over the raw canonical bytes: error = %v, want %q", err, "api: verifier: signature verification failed")
	}
}

// TestEd25519Verifier_CanonicalFormError pins that an envelope plexd cannot
// canonicalise is refused with its cause, not as a bad signature.
func TestEd25519Verifier_CanonicalFormError(t *testing.T) {
	pub, priv := generateKey(t)
	v := NewEd25519Verifier("kid-1", pub)

	env := signEnvelope(t, priv, "kid-1", time.Now(), json.RawMessage(`{}`))
	env.Scope = "node"
	err := v.Verify(context.Background(), env)
	const prefix = "api: verifier: canonical form: api: envelope: canonical scope"
	if err == nil || !strings.HasPrefix(err.Error(), prefix) {
		t.Errorf("error = %v, want prefix %q", err, prefix)
	}
}

func TestEd25519Verifier_TamperedPayload(t *testing.T) {
	pub, priv := generateKey(t)
	v := NewEd25519Verifier("kid-1", pub)

	env := signEnvelope(t, priv, "kid-1", time.Now(), json.RawMessage(`{"peer_id":"node-1"}`))
	env.Payload = json.RawMessage(`{"peer_id":"node-2"}`)

	err := v.Verify(context.Background(), env)
	if err == nil {
		t.Fatal("expected error for tampered envelope, got nil")
	}
	if err.Error() != "api: verifier: signature verification failed" {
		t.Errorf("error = %q, want %q", err.Error(), "api: verifier: signature verification failed")
	}
}

func TestEd25519Verifier_UnknownAndEmptyKeyID(t *testing.T) {
	pub, priv := generateKey(t)
	v := NewEd25519Verifier("kid-1", pub)

	tests := []struct {
		name  string
		keyID string
	}{
		{"unknown key id", "kid-unknown"},
		{"empty key id", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := signEnvelope(t, priv, tt.keyID, time.Now(), json.RawMessage(`{}`))
			err := v.Verify(context.Background(), env)
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if err.Error() != "api: verifier: unknown signing key id" {
				t.Errorf("error = %q, want %q", err.Error(), "api: verifier: unknown signing key id")
			}
		})
	}
}

func TestEd25519Verifier_Rotation(t *testing.T) {
	oldPub, oldPriv := generateKey(t)
	newPub, newPriv := generateKey(t)
	newPubB64 := base64.StdEncoding.EncodeToString(newPub)

	t.Run("previous kid accepted during transition", func(t *testing.T) {
		v := NewEd25519Verifier("kid-old", oldPub)
		if err := v.Rotate(SigningKeyRotation{
			KeyID:             "kid-new",
			PublicKey:         newPubB64,
			PreviousKeyID:     "kid-old",
			TransitionExpires: time.Now().Add(time.Hour),
		}); err != nil {
			t.Fatalf("rotate: %v", err)
		}
		// New key + new kid verifies.
		if err := v.Verify(context.Background(), signEnvelope(t, newPriv, "kid-new", time.Now(), json.RawMessage(`{}`))); err != nil {
			t.Errorf("new kid failed to verify: %v", err)
		}
		// Old key + old kid still verifies within the grace window.
		if err := v.Verify(context.Background(), signEnvelope(t, oldPriv, "kid-old", time.Now(), json.RawMessage(`{}`))); err != nil {
			t.Errorf("previous kid failed to verify during transition: %v", err)
		}
	})

	t.Run("previous kid rejected after transition", func(t *testing.T) {
		v := NewEd25519Verifier("kid-old", oldPub)
		// Inject an already-expired transition deadline.
		if err := v.Rotate(SigningKeyRotation{
			KeyID:             "kid-new",
			PublicKey:         newPubB64,
			PreviousKeyID:     "kid-old",
			TransitionExpires: time.Now().Add(-time.Hour),
		}); err != nil {
			t.Fatalf("rotate: %v", err)
		}
		err := v.Verify(context.Background(), signEnvelope(t, oldPriv, "kid-old", time.Now(), json.RawMessage(`{}`)))
		if err == nil {
			t.Fatal("expected error for expired previous kid, got nil")
		}
		if err.Error() != "api: verifier: unknown signing key id" {
			t.Errorf("error = %q, want %q", err.Error(), "api: verifier: unknown signing key id")
		}
	})

	t.Run("empty previous key id installs no grace", func(t *testing.T) {
		v := NewEd25519Verifier("kid-old", oldPub)
		if err := v.Rotate(SigningKeyRotation{
			KeyID:             "kid-new",
			PublicKey:         newPubB64,
			TransitionExpires: time.Now().Add(time.Hour),
		}); err != nil {
			t.Fatalf("rotate: %v", err)
		}
		err := v.Verify(context.Background(), signEnvelope(t, oldPriv, "kid-old", time.Now(), json.RawMessage(`{}`)))
		if err == nil || err.Error() != "api: verifier: unknown signing key id" {
			t.Errorf("error = %v, want %q", err, "api: verifier: unknown signing key id")
		}
	})

	t.Run("zero transition expires installs no grace", func(t *testing.T) {
		v := NewEd25519Verifier("kid-old", oldPub)
		if err := v.Rotate(SigningKeyRotation{
			KeyID:         "kid-new",
			PublicKey:     newPubB64,
			PreviousKeyID: "kid-old",
		}); err != nil {
			t.Fatalf("rotate: %v", err)
		}
		err := v.Verify(context.Background(), signEnvelope(t, oldPriv, "kid-old", time.Now(), json.RawMessage(`{}`)))
		if err == nil || err.Error() != "api: verifier: unknown signing key id" {
			t.Errorf("error = %v, want %q", err, "api: verifier: unknown signing key id")
		}
	})
}

func TestEd25519Verifier_TrustedKeys(t *testing.T) {
	oldPub, _ := generateKey(t)
	newPub, _ := generateKey(t)

	v := NewEd25519Verifier("kid-old", oldPub)
	now := time.Now()

	if got := v.TrustedKeys(now); len(got) != 1 || !got[0].Equal(oldPub) {
		t.Fatalf("TrustedKeys before rotation = %d keys, want only the current key", len(got))
	}

	transition := now.Add(time.Hour)
	if err := v.Rotate(SigningKeyRotation{
		KeyID:             "kid-new",
		PublicKey:         base64.StdEncoding.EncodeToString(newPub),
		PreviousKeyID:     "kid-old",
		TransitionExpires: transition,
	}); err != nil {
		t.Fatalf("rotate: %v", err)
	}

	inside := v.TrustedKeys(now)
	if len(inside) != 2 || !inside[0].Equal(newPub) || !inside[1].Equal(oldPub) {
		t.Fatalf("TrustedKeys inside the window = %d keys, want the current and the previous key", len(inside))
	}

	// The slice is the caller's: overwriting it must not reach the verifier.
	inside[0] = oldPub
	if got := v.TrustedKeys(now); !got[0].Equal(newPub) {
		t.Error("mutating the returned slice changed the verifier's current key")
	}

	for _, at := range []time.Time{transition, transition.Add(time.Second)} {
		after := v.TrustedKeys(at)
		if len(after) != 1 || !after[0].Equal(newPub) {
			t.Errorf("TrustedKeys at %v = %d keys, want only the current key", at.Sub(now), len(after))
		}
	}
}

func TestEd25519Verifier_RotateErrors(t *testing.T) {
	oldPub, oldPriv := generateKey(t)
	newPub, _ := generateKey(t)

	tests := []struct {
		name    string
		rot     SigningKeyRotation
		wantErr string // exact when set
		prefix  string // prefix when set
	}{
		{
			name:    "empty key id",
			rot:     SigningKeyRotation{PublicKey: base64.StdEncoding.EncodeToString(newPub)},
			wantErr: "api: verifier: rotation missing key_id",
		},
		{
			name:   "non-base64 public key",
			rot:    SigningKeyRotation{KeyID: "kid-new", PublicKey: "not-base64!!!"},
			prefix: "api: verifier: rotation public key: ",
		},
		{
			name:   "wrong length public key",
			rot:    SigningKeyRotation{KeyID: "kid-new", PublicKey: base64.StdEncoding.EncodeToString([]byte("short"))},
			prefix: "api: verifier: rotation public key: ",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := NewEd25519Verifier("kid-old", oldPub)
			err := v.Rotate(tt.rot)
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if tt.wantErr != "" && err.Error() != tt.wantErr {
				t.Errorf("error = %q, want %q", err.Error(), tt.wantErr)
			}
			if tt.prefix != "" && !strContains(err.Error(), tt.prefix) {
				t.Errorf("error = %q, want prefix %q", err.Error(), tt.prefix)
			}
			// Keys unchanged: an envelope under the old kid still verifies.
			if err := v.Verify(context.Background(), signEnvelope(t, oldPriv, "kid-old", time.Now(), json.RawMessage(`{}`))); err != nil {
				t.Errorf("old kid failed to verify after rejected rotation: %v", err)
			}
		})
	}
}

// installKey is the NodeStateSigningKey a state pull would carry for pub.
func installKey(keyID string, pub ed25519.PublicKey) NodeStateSigningKey {
	return NodeStateSigningKey{KeyID: keyID, PublicKey: base64.StdEncoding.EncodeToString(pub)}
}

// Current follows the current key through Install and Rotate, and keeps
// nothing of a grace entry.
func TestEd25519Verifier_Current(t *testing.T) {
	oldPub, _ := generateKey(t)
	newPub, _ := generateKey(t)
	rotatedPub, _ := generateKey(t)
	want := func(t *testing.T, v *Ed25519Verifier, wantID string, wantKey ed25519.PublicKey) {
		t.Helper()
		if id, key := v.Current(); id != wantID || !key.Equal(wantKey) {
			t.Errorf("Current() = %s, want %s with its key", id, wantID)
		}
	}
	v := NewEd25519Verifier("kid-old", oldPub)
	want(t, v, "kid-old", oldPub)
	if _, err := v.Install(installKey("kid-new", newPub)); err != nil {
		t.Fatal(err)
	}
	want(t, v, "kid-new", newPub)
	rot := SigningKeyRotation{KeyID: "kid-rotated", PublicKey: base64.StdEncoding.EncodeToString(rotatedPub), PreviousKeyID: "kid-new", TransitionExpires: time.Now().Add(time.Hour)}
	if err := v.Rotate(rot); err != nil {
		t.Fatal(err)
	}
	want(t, v, "kid-rotated", rotatedPub)
}

func TestEd25519Verifier_Install(t *testing.T) {
	oldPub, oldPriv := generateKey(t)
	newPub, newPriv := generateKey(t)

	t.Run("new pair replaces the current key", func(t *testing.T) {
		v := NewEd25519Verifier("kid-old", oldPub)
		changed, err := v.Install(installKey("kid-new", newPub))
		if err != nil || !changed {
			t.Fatalf("Install = %v, %v; want true, nil", changed, err)
		}
		if got := v.TrustedKeys(time.Now()); len(got) != 1 || !got[0].Equal(newPub) {
			t.Errorf("TrustedKeys = %d keys, want only the installed key", len(got))
		}
		if err := v.Verify(context.Background(), signEnvelope(t, newPriv, "kid-new", time.Now(), json.RawMessage(`{}`))); err != nil {
			t.Errorf("envelope under the installed key: %v", err)
		}
		err = v.Verify(context.Background(), signEnvelope(t, oldPriv, "kid-old", time.Now(), json.RawMessage(`{}`)))
		if err == nil || err.Error() != "api: verifier: unknown signing key id" {
			t.Errorf("envelope under the replaced key: error = %v, want %q", err, "api: verifier: unknown signing key id")
		}
	})

	t.Run("same pair keeps the grace entry", func(t *testing.T) {
		v := NewEd25519Verifier("kid-old", oldPub)
		if err := v.Rotate(SigningKeyRotation{
			KeyID:             "kid-new",
			PublicKey:         base64.StdEncoding.EncodeToString(newPub),
			PreviousKeyID:     "kid-old",
			TransitionExpires: time.Now().Add(time.Hour),
		}); err != nil {
			t.Fatalf("rotate: %v", err)
		}
		changed, err := v.Install(installKey("kid-new", newPub))
		if err != nil || changed {
			t.Fatalf("Install = %v, %v; want false, nil", changed, err)
		}
		if got := v.TrustedKeys(time.Now()); len(got) != 2 {
			t.Errorf("TrustedKeys = %d keys, want the current and the grace key", len(got))
		}
	})

	t.Run("a different key drops the grace entry", func(t *testing.T) {
		otherPub, _ := generateKey(t)
		v := NewEd25519Verifier("kid-old", oldPub)
		if err := v.Rotate(SigningKeyRotation{
			KeyID:             "kid-new",
			PublicKey:         base64.StdEncoding.EncodeToString(newPub),
			PreviousKeyID:     "kid-old",
			TransitionExpires: time.Now().Add(time.Hour),
		}); err != nil {
			t.Fatalf("rotate: %v", err)
		}
		changed, err := v.Install(installKey("kid-x", otherPub))
		if err != nil || !changed {
			t.Fatalf("Install = %v, %v; want true, nil", changed, err)
		}
		if got := v.TrustedKeys(time.Now()); len(got) != 1 || !got[0].Equal(otherPub) {
			t.Errorf("TrustedKeys = %d keys, want only the installed key", len(got))
		}
		err = v.Verify(context.Background(), signEnvelope(t, oldPriv, "kid-old", time.Now(), json.RawMessage(`{}`)))
		if err == nil || err.Error() != "api: verifier: unknown signing key id" {
			t.Errorf("envelope under the grace key: error = %v, want %q", err, "api: verifier: unknown signing key id")
		}
	})

	t.Run("same key id with other bytes replaces the key", func(t *testing.T) {
		v := NewEd25519Verifier("kid-1", oldPub)
		changed, err := v.Install(installKey("kid-1", newPub))
		if err != nil || !changed {
			t.Fatalf("Install = %v, %v; want true, nil", changed, err)
		}
		if err := v.Verify(context.Background(), signEnvelope(t, newPriv, "kid-1", time.Now(), json.RawMessage(`{}`))); err != nil {
			t.Errorf("envelope under the installed bytes: %v", err)
		}
	})
}

func TestEd25519Verifier_InstallErrors(t *testing.T) {
	oldPub, oldPriv := generateKey(t)

	tests := []struct {
		name    string
		key     NodeStateSigningKey
		wantErr string // exact when set
		prefix  string // prefix when set
	}{
		{
			name:    "empty key id",
			key:     installKey("", oldPub),
			wantErr: "api: verifier: install: missing key_id",
		},
		{
			name:   "non-base64 public key",
			key:    NodeStateSigningKey{KeyID: "kid-new", PublicKey: "%%%"},
			prefix: "api: verifier: install: public key:",
		},
		{
			name:    "31-byte public key",
			key:     NodeStateSigningKey{KeyID: "kid-new", PublicKey: base64.StdEncoding.EncodeToString(make([]byte, 31))},
			wantErr: "api: verifier: install: public key: invalid length: got 31, want 32",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := NewEd25519Verifier("kid-old", oldPub)
			changed, err := v.Install(tt.key)
			if err == nil || changed {
				t.Fatalf("Install = %v, %v; want false and an error", changed, err)
			}
			if tt.wantErr != "" && err.Error() != tt.wantErr {
				t.Errorf("error = %q, want %q", err.Error(), tt.wantErr)
			}
			if tt.prefix != "" && !strings.HasPrefix(err.Error(), tt.prefix) {
				t.Errorf("error = %q, want prefix %q", err.Error(), tt.prefix)
			}
			// Keys unchanged: an envelope under the old kid still verifies.
			if err := v.Verify(context.Background(), signEnvelope(t, oldPriv, "kid-old", time.Now(), json.RawMessage(`{}`))); err != nil {
				t.Errorf("old kid failed to verify after a rejected install: %v", err)
			}
		})
	}
}

// TestEd25519Verifier_InstallConcurrent runs Install against Verify and
// TrustedKeys; under -race it proves the reconcile goroutine may install while
// the event stream verifies and ssh logins read the keys.
func TestEd25519Verifier_InstallConcurrent(t *testing.T) {
	pubA, privA := generateKey(t)
	pubB, _ := generateKey(t)
	v := NewEd25519Verifier("kid-a", pubA)
	env := signEnvelope(t, privA, "kid-a", time.Now(), json.RawMessage(`{}`))

	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(3)
		go func() {
			defer wg.Done()
			for j := range 50 {
				if (i+j)%2 == 0 {
					_, _ = v.Install(installKey("kid-a", pubA))
				} else {
					_, _ = v.Install(installKey("kid-b", pubB))
				}
			}
		}()
		go func() {
			defer wg.Done()
			for range 50 {
				_ = v.Verify(context.Background(), env)
			}
		}()
		go func() {
			defer wg.Done()
			for range 50 {
				_ = v.TrustedKeys(time.Now())
			}
		}()
	}
	wg.Wait()
}

func TestEd25519Verifier_FreshnessAndSignatureErrors(t *testing.T) {
	pub, priv := generateKey(t)

	tests := []struct {
		name    string
		env     Envelope
		wantErr string
	}{
		{
			name: "missing signature",
			env: Envelope{
				ID: "evt-1", Type: "policy_updated", KeyID: "kid-1",
				IssuedAt: time.Now(), Payload: json.RawMessage(`{}`), Signature: "",
			},
			wantErr: "api: verifier: missing signature",
		},
		{
			name: "zero issued_at",
			env: Envelope{
				ID: "evt-1", Type: "policy_updated", KeyID: "kid-1",
				IssuedAt: time.Time{}, Payload: json.RawMessage(`{}`), Signature: "c29tZXNpZw==",
			},
			wantErr: "api: verifier: missing issued_at",
		},
		{
			name: "stale issued_at",
			env: Envelope{
				ID: "evt-1", Type: "policy_updated", KeyID: "kid-1",
				IssuedAt: time.Now().Add(-6 * time.Minute), Payload: json.RawMessage(`{}`), Signature: "c29tZXNpZw==",
			},
			wantErr: "api: verifier: event is stale",
		},
		{
			name: "future issued_at",
			env: Envelope{
				ID: "evt-1", Type: "policy_updated", KeyID: "kid-1",
				IssuedAt: time.Now().Add(10 * time.Minute), Payload: json.RawMessage(`{}`), Signature: "c29tZXNpZw==",
			},
			wantErr: "api: verifier: event timestamp is in the future",
		},
		{
			name: "undecodable base64 signature",
			env: Envelope{
				ID: "evt-1", Type: "policy_updated", KeyID: "kid-1",
				IssuedAt: time.Now(), Payload: json.RawMessage(`{}`), Signature: "not-valid-base64!!!",
			},
			wantErr: "api: verifier: signature verification failed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := NewEd25519Verifier("kid-1", pub)
			err := v.Verify(context.Background(), tt.env)
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if err.Error() != tt.wantErr {
				t.Errorf("error = %q, want %q", err.Error(), tt.wantErr)
			}
		})
	}

	// Sanity: a genuinely signed envelope under the same kid verifies, proving the
	// cases above fail on their specific defect rather than a mis-seeded key.
	if err := NewEd25519Verifier("kid-1", pub).Verify(context.Background(), signEnvelope(t, priv, "kid-1", time.Now(), json.RawMessage(`{}`))); err != nil {
		t.Fatalf("valid envelope should verify: %v", err)
	}
}

// TestEd25519Verifier_VerifySignatureIgnoresFreshness pins the split between
// the two checks: a hook version is signed once, when it is published, so an
// envelope signed long ago passes VerifySignature while Verify, which guards
// the event stream, refuses the same envelope as stale.
func TestEd25519Verifier_VerifySignatureIgnoresFreshness(t *testing.T) {
	pub, priv := generateKey(t)
	v := NewEd25519Verifier("kid-1", pub)

	env := signEnvelope(t, priv, "kid-1", time.Now().Add(-30*24*time.Hour), json.RawMessage(`{"name":"backup-db","version":2}`))
	if err := v.VerifySignature(env); err != nil {
		t.Errorf("VerifySignature on a 30-day-old envelope: %v", err)
	}
	err := v.Verify(context.Background(), env)
	if err == nil || err.Error() != "api: verifier: event is stale" {
		t.Errorf("Verify on a 30-day-old envelope: error = %v, want %q", err, "api: verifier: event is stale")
	}
}

func TestEd25519Verifier_VerifySignatureErrors(t *testing.T) {
	pub, priv := generateKey(t)
	issuedAt := time.Now().Add(-30 * 24 * time.Hour)

	tests := []struct {
		name    string
		mutate  func(t *testing.T, env *Envelope)
		wantErr string
	}{
		{
			name:    "unknown key id",
			mutate:  func(_ *testing.T, env *Envelope) { env.KeyID = "kid-unknown" },
			wantErr: "api: verifier: unknown signing key id",
		},
		{
			name:    "empty key id",
			mutate:  func(_ *testing.T, env *Envelope) { env.KeyID = "" },
			wantErr: "api: verifier: unknown signing key id",
		},
		{
			name:    "empty signature",
			mutate:  func(_ *testing.T, env *Envelope) { env.Signature = "" },
			wantErr: "api: verifier: missing signature",
		},
		{
			name: "flipped signature byte",
			mutate: func(t *testing.T, env *Envelope) {
				t.Helper()
				sig, err := base64.StdEncoding.DecodeString(env.Signature)
				if err != nil {
					t.Fatalf("decode signature: %v", err)
				}
				sig[0] ^= 0x01
				env.Signature = base64.StdEncoding.EncodeToString(sig)
			},
			wantErr: "api: verifier: signature verification failed",
		},
		{
			name:    "changed issued_at",
			mutate:  func(_ *testing.T, env *Envelope) { env.IssuedAt = env.IssuedAt.Add(time.Second) },
			wantErr: "api: verifier: signature verification failed",
		},
		{
			name:    "undecodable base64 signature",
			mutate:  func(_ *testing.T, env *Envelope) { env.Signature = "not-valid-base64!!!" },
			wantErr: "api: verifier: signature verification failed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := signEnvelope(t, priv, "kid-1", issuedAt, json.RawMessage(`{}`))
			tt.mutate(t, &env)
			err := NewEd25519Verifier("kid-1", pub).VerifySignature(env)
			if err == nil || err.Error() != tt.wantErr {
				t.Errorf("error = %v, want %q", err, tt.wantErr)
			}
		})
	}

	t.Run("canonical form", func(t *testing.T) {
		env := signEnvelope(t, priv, "kid-1", issuedAt, json.RawMessage(`{}`))
		env.Scope = "node"
		err := NewEd25519Verifier("kid-1", pub).VerifySignature(env)
		const prefix = "api: verifier: canonical form: "
		if err == nil || !strings.HasPrefix(err.Error(), prefix) {
			t.Errorf("error = %v, want prefix %q", err, prefix)
		}
	})
}

// VerifySignature selects the key the way Verify does: the previous key while
// its rotation grace window is open, and no longer once it closes.
func TestEd25519Verifier_VerifySignatureRotation(t *testing.T) {
	oldPub, oldPriv := generateKey(t)
	newPub, newPriv := generateKey(t)
	newPubB64 := base64.StdEncoding.EncodeToString(newPub)
	issuedAt := time.Now().Add(-30 * 24 * time.Hour)

	rotated := func(t *testing.T, expires time.Time) *Ed25519Verifier {
		t.Helper()
		v := NewEd25519Verifier("kid-old", oldPub)
		if err := v.Rotate(SigningKeyRotation{
			KeyID:             "kid-new",
			PublicKey:         newPubB64,
			PreviousKeyID:     "kid-old",
			TransitionExpires: expires,
		}); err != nil {
			t.Fatalf("rotate: %v", err)
		}
		return v
	}

	t.Run("during the grace window", func(t *testing.T) {
		v := rotated(t, time.Now().Add(time.Hour))
		if err := v.VerifySignature(signEnvelope(t, newPriv, "kid-new", issuedAt, json.RawMessage(`{}`))); err != nil {
			t.Errorf("current key: %v", err)
		}
		if err := v.VerifySignature(signEnvelope(t, oldPriv, "kid-old", issuedAt, json.RawMessage(`{}`))); err != nil {
			t.Errorf("previous key during its grace window: %v", err)
		}
	})
	t.Run("after the grace window", func(t *testing.T) {
		v := rotated(t, time.Now().Add(-time.Hour))
		err := v.VerifySignature(signEnvelope(t, oldPriv, "kid-old", issuedAt, json.RawMessage(`{}`)))
		if err == nil || err.Error() != "api: verifier: unknown signing key id" {
			t.Errorf("previous key after its grace window: error = %v, want %q", err, "api: verifier: unknown signing key id")
		}
	})
}
