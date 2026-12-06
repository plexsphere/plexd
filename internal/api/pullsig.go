package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// The signed pull, as the "Signed pull" section of plexsphere's agent
// contract (docs/reference/api/plexd-agent-contract.md) describes it: the
// node sends a fresh nonce with every pull, and the control plane answers
// with a signature over the node's id, that nonce and the body bytes, under
// the Domain signing key the pull hands out.
//
// DECISION: the check sits in FetchState, not in a dispatch handler. The
// reconciler and the SSE poll then refuse alike, and a refused pull reaches
// no handler, no cycle observer and no stored state. A pull without a
// signature while not required keeps today's behaviour, signing key install
// included: a node registered by an earlier release cannot tell a stripped
// header from a control plane that predates the signature.
const (
	// PullNonceHeader carries the nonce of a state pull request.
	PullNonceHeader = "Plexsphere-Pull-Nonce"
	// PullSignatureHeader carries the signature envelope of a state pull's
	// answer, the standard base64 of its compact JSON.
	PullSignatureHeader = "Plexsphere-Pull-Signature"
	// EventTypeNodeState is the type of a state pull's signature envelope.
	EventTypeNodeState = "node_state"
	// EventTypeSigningKeyChange is the type of a key change statement.
	EventTypeSigningKeyChange = "signing_key_change"
)

// ErrPullRefused is wrapped by FetchState's error for a pull whose signature
// is missing while required, or fails a check. The refused pull is applied
// nowhere.
var ErrPullRefused = errors.New("api: state pull refused")

// envelopeMembers are the members of a signed envelope on the wire.
var envelopeMembers = []string{"id", "type", "scope", "key_id", "issued_at", "payload", "signature"}

// PullVerification configures the check of state pulls.
type PullVerification struct {
	// Verifier holds the key the node trusts, from which a pull's key
	// changes are walked. Nil verifies nothing.
	Verifier *Ed25519Verifier
	// Required refuses every pull without a valid signature, as after a
	// registration that answered pull_signed: true or an earlier verified
	// signed pull.
	Required bool
	// OnRequired persists the requirement. It is called after the first
	// verified pull while not required, and after each later one until it
	// returns nil. Nil persists nothing and counts as done.
	OnRequired func() error
}

// pullVerifier is the state SetPullVerification installs.
type pullVerifier struct {
	verifier   *Ed25519Verifier
	onRequired func() error
	logger     *slog.Logger
	required   atomic.Bool

	// mu keeps OnRequired from running twice at a time; persisted is set
	// once it returned nil.
	mu        sync.Mutex
	persisted bool
}

// SetPullVerification makes FetchState send a nonce with every pull and
// check the signature of its answer. Without a call, or with a nil
// Verifier, FetchState sends no nonce and checks nothing. It is safe for
// concurrent use.
func (c *ControlPlane) SetPullVerification(pv PullVerification) {
	if pv.Verifier == nil {
		c.pullVerify.Store(nil)
		return
	}
	v := &pullVerifier{
		verifier:   pv.Verifier,
		onRequired: pv.OnRequired,
		logger:     c.logger,
		persisted:  pv.Required,
	}
	v.required.Store(pv.Required)
	c.pullVerify.Store(v)
}

// verified records a verified pull: the requirement holds from now on, and
// OnRequired is called until it persisted it.
func (v *pullVerifier) verified() {
	if v.required.CompareAndSwap(false, true) {
		v.logger.Info("state pulls must be signed from now on", "component", "api")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.persisted {
		return
	}
	if v.onRequired != nil {
		if err := v.onRequired(); err != nil {
			v.logger.Warn("pull signature requirement not persisted; retrying on the next signed pull", "component", "api", "error", err)
			return
		}
	}
	v.persisted = true
}

// pullRefused returns the error of a refused pull.
func pullRefused(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrPullRefused, fmt.Sprintf(format, args...))
}

// fetchVerifiedState is FetchState under v: it sends a fresh nonce, reads
// the body whole, decodes it as FetchState always did, and then checks the
// signature over the bytes it read.
func (c *ControlPlane) fetchVerifiedState(ctx context.Context, path, nodeID string, v *pullVerifier) (*NodeStateSnapshot, error) {
	var raw [16]byte
	_, _ = rand.Read(raw[:]) // never returns an error
	nonce := base64.RawURLEncoding.EncodeToString(raw[:])

	req, err := c.newRequest(ctx, http.MethodGet, path, "", nil, false)
	if err != nil {
		return nil, err
	}
	req.Header.Set(PullNonceHeader, nonce)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, errorFromResponse(resp)
	}

	// decodedBody cuts a gzip stream off at its limit without an error, so
	// it is given one byte more than the cap, and a body that reaches that
	// byte is refused rather than hashed short.
	var body []byte
	var snapshot NodeStateSnapshot
	if resp.StatusCode != http.StatusNoContent {
		reader, err := decodedBody(resp, maxResponseSize+1)
		if err != nil {
			return nil, err
		}
		body, err = io.ReadAll(io.LimitReader(reader, maxResponseSize+1))
		if err != nil {
			return nil, fmt.Errorf("api: state pull: read body: %w", err)
		}
		if len(body) > maxResponseSize {
			return nil, fmt.Errorf("api: state pull: body exceeds %d bytes", maxResponseSize)
		}
		if err := json.NewDecoder(bytes.NewReader(body)).Decode(&snapshot); err != nil {
			return nil, fmt.Errorf("api: decode response: %w", err)
		}
	}

	if err := v.check(resp.Header.Values(PullSignatureHeader), nodeID, nonce, body, snapshot.SigningKey); err != nil {
		return nil, err
	}
	return &snapshot, nil
}

// check verifies the signature headers of one pull, in the contract's
// order, against the node's id, the nonce sent, the body bytes and the
// pull's signing_key. A pull without a signature passes while not required.
func (v *pullVerifier) check(headers []string, nodeID, nonce string, body []byte, sk *NodeStateSigningKey) error {
	if len(headers) > 1 {
		return pullRefused("%s header given twice", PullSignatureHeader)
	}
	if len(headers) == 0 || headers[0] == "" {
		if v.required.Load() {
			return pullRefused("no %s header", PullSignatureHeader)
		}
		return nil
	}

	env, err := parsePullSignature(headers[0])
	if err != nil {
		return err
	}
	if env.Type != EventTypeNodeState {
		return pullRefused("signature envelope type %q is not %s", env.Type, EventTypeNodeState)
	}
	if sk == nil {
		return pullRefused("signed pull carries no signing_key")
	}
	heldID, heldKey := v.verifier.Current()
	key, err := walkKeyChanges(heldID, heldKey, *sk)
	if err != nil {
		return pullRefused("%s", err)
	}
	if env.KeyID != sk.KeyID {
		return pullRefused("signature envelope key_id %q is not signing_key.key_id %q", env.KeyID, sk.KeyID)
	}
	if !verifiesUnder(key, env) {
		return pullRefused("signature does not verify under %s", env.KeyID)
	}
	// A payload that is no such object leaves every member empty, which the
	// node_id check refuses.
	var payload NodeStatePullPayload
	_ = json.Unmarshal(env.Payload, &payload)
	if !strings.EqualFold(payload.NodeID, nodeID) {
		return pullRefused("node_id %q is not this node", payload.NodeID)
	}
	if payload.Nonce != nonce {
		return pullRefused("nonce differs from the one sent")
	}
	sum := sha256.Sum256(body)
	if payload.BodySHA256 != base64.StdEncoding.EncodeToString(sum[:]) {
		return pullRefused("body_sha256 differs from the body received")
	}
	v.verified()
	return nil
}

// parsePullSignature decodes a Plexsphere-Pull-Signature value into the
// envelope it carries.
func parsePullSignature(value string) (Envelope, error) {
	data, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return Envelope{}, pullRefused("%s is not standard base64", PullSignatureHeader)
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(data, &members) != nil || len(members) != len(envelopeMembers) ||
		slices.ContainsFunc(envelopeMembers, func(m string) bool { _, ok := members[m]; return !ok }) {
		return Envelope{}, pullRefused("signature envelope does not have exactly the seven envelope members")
	}
	env, err := ParseEnvelope(data)
	if err != nil {
		return Envelope{}, pullRefused("signature envelope: %s", err)
	}
	return env, nil
}

// walkKeyChanges walks sk.KeyChanges from the held pair and returns the key
// it reached, which must be sk.PublicKey. While the held id is not sk.KeyID,
// it takes the first statement after the last one it used whose key_id is
// the held id, checks it under the held key, and holds the key its payload
// names, so it takes at most len(sk.KeyChanges) steps. It never changes the
// verifier: the dispatch handler installs the pull's key once the pull is
// applied.
func walkKeyChanges(heldID string, heldKey ed25519.PublicKey, sk NodeStateSigningKey) (ed25519.PublicKey, error) {
	next := 0
	for heldID != sk.KeyID {
		i := slices.IndexFunc(sk.KeyChanges[next:], func(st Envelope) bool { return st.KeyID == heldID })
		if i < 0 {
			return nil, fmt.Errorf("no key change path from %s to %s", heldID, sk.KeyID)
		}
		st := sk.KeyChanges[next+i]
		next += i + 1
		if st.Type != EventTypeSigningKeyChange {
			return nil, fmt.Errorf("key change statement %s: type %q is not %s", st.ID, st.Type, EventTypeSigningKeyChange)
		}
		if !verifiesUnder(heldKey, st) {
			return nil, fmt.Errorf("key change statement %s: signature does not verify under %s", st.ID, heldID)
		}
		var p SigningKeyChangePayload
		_ = json.Unmarshal(st.Payload, &p)
		key, err := base64.StdEncoding.DecodeString(p.PublicKey)
		if p.KeyID == "" || err != nil || len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("key change statement %s: payload is not a key id and a 32-byte public key", st.ID)
		}
		heldID, heldKey = p.KeyID, key
	}
	want, err := base64.StdEncoding.DecodeString(sk.PublicKey)
	if err != nil || !heldKey.Equal(ed25519.PublicKey(want)) {
		return nil, fmt.Errorf("key %s has a public key other than signing_key.public_key", sk.KeyID)
	}
	return heldKey, nil
}

// verifiesUnder reports whether env's signature verifies under key over
// SignedMessage.
func verifiesUnder(key ed25519.PublicKey, env Envelope) bool {
	sig, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return false
	}
	msg, err := SignedMessage(env)
	return err == nil && ed25519.Verify(key, msg, sig)
}
