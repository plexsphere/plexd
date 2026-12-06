package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	pullNodeID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a2"
	pullScope  = "domain:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1"
)

// testKey is a Domain signing key of a test.
type testKey struct {
	id   string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newTestKey(t *testing.T, id string) testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{id: id, pub: pub, priv: priv}
}

// signingKey returns the key as a pull's signing_key, with key_changes [].
func (k testKey) signingKey(changes ...Envelope) *NodeStateSigningKey {
	return &NodeStateSigningKey{KeyID: k.id, PublicKey: base64.StdEncoding.EncodeToString(k.pub), KeyChanges: append([]Envelope{}, changes...)}
}

// sign returns env with the signature of priv over SignedMessage.
func sign(t *testing.T, priv ed25519.PrivateKey, env Envelope) Envelope {
	t.Helper()
	msg, err := SignedMessage(env)
	if err != nil {
		t.Fatalf("SignedMessage: %v", err)
	}
	env.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
	return env
}

// statement returns k's key change statement, with id, naming next.
func (k testKey) statement(t *testing.T, id string, next testKey) Envelope {
	t.Helper()
	payload, err := json.Marshal(SigningKeyChangePayload{KeyID: next.id, PublicKey: base64.StdEncoding.EncodeToString(next.pub)})
	if err != nil {
		t.Fatal(err)
	}
	return sign(t, k.priv, Envelope{ID: id, Type: EventTypeSigningKeyChange, Scope: pullScope, KeyID: k.id, IssuedAt: time.Now().UTC(), Payload: payload})
}

// pullAnswer is one answer of a pullServer, which an edit may change
// before it is signed and sent.
type pullAnswer struct {
	body    []byte
	payload NodeStatePullPayload
	env     Envelope // Payload is filled from payload when signed
	signer  ed25519.PrivateKey
}

// signedHeader signs a's envelope and returns its header value.
func (a *pullAnswer) signedHeader(t *testing.T) string {
	t.Helper()
	payload, err := json.Marshal(a.payload)
	if err != nil {
		t.Fatal(err)
	}
	a.env.Payload = payload
	data, err := json.Marshal(sign(t, a.signer, a.env))
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(data)
}

// pullServer is a control plane that signs every state pull as the
// contract says, under signer, with the body carrying sk.
type pullServer struct {
	*httptest.Server
	t *testing.T

	mu      sync.Mutex
	signer  testKey
	sk      *NodeStateSigningKey
	edit    func(*pullAnswer)
	headers func(*pullAnswer) []string // nil sends the signed header
	gzip    bool
	nonces  []string
}

func newPullServer(t *testing.T, signer testKey) *pullServer {
	t.Helper()
	s := &pullServer{t: t, signer: signer, sk: signer.signingKey()}
	s.Server = newStateServer(t, s.serveState)
	return s
}

// set changes how s answers from the next pull on.
func (s *pullServer) set(change func(*pullServer)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(s)
}

// unsigned makes s answer without a header.
func (s *pullServer) unsigned() {
	s.set(func(s *pullServer) { s.headers = func(*pullAnswer) []string { return nil } })
}

// signed makes s answer signed again, without edits.
func (s *pullServer) signed() {
	s.set(func(s *pullServer) { s.edit, s.headers = nil, nil })
}

func (s *pullServer) serveState(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	nonce := r.Header.Get(PullNonceHeader)
	s.nonces = append(s.nonces, nonce)

	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(map[string]any{"signing_key": s.sk, "peers": []any{}}); err != nil {
		s.t.Error(err)
	}
	a := &pullAnswer{
		body:    buf.Bytes(),
		payload: NodeStatePullPayload{NodeID: r.PathValue("node"), Nonce: nonce},
		env:     Envelope{ID: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1", Type: EventTypeNodeState, Scope: pullScope, KeyID: s.signer.id, IssuedAt: time.Now().UTC()},
		signer:  s.signer.priv,
	}
	sum := sha256.Sum256(a.body)
	a.payload.BodySHA256 = base64.StdEncoding.EncodeToString(sum[:])
	if s.edit != nil {
		s.edit(a)
	}
	headers := []string{a.signedHeader(s.t)}
	if s.headers != nil {
		headers = s.headers(a)
	}
	for _, h := range headers {
		w.Header().Add(PullSignatureHeader, h)
	}
	w.Header().Set("Content-Type", "application/json")
	body := a.body
	if s.gzip {
		var zipped bytes.Buffer
		zw := gzip.NewWriter(&zipped)
		_, _ = zw.Write(body)
		_ = zw.Close()
		body = zipped.Bytes()
		w.Header().Set("Content-Encoding", "gzip")
	}
	_, _ = w.Write(body)
}

// sentNonces returns the nonces the pulls so far carried.
func (s *pullServer) sentNonces() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.nonces...)
}

// pullClient is a client of a pull server that holds held, verifies
// under it and counts its OnRequired calls.
type pullClient struct {
	*ControlPlane
	verifier   *Ed25519Verifier
	logs       *logCapture
	onRequired atomic.Int64
	failNext   atomic.Bool // makes the next OnRequired fail
}

func newPullClient(t *testing.T, s *httptest.Server, held testKey, required bool) *pullClient {
	t.Helper()
	pc := &pullClient{verifier: NewEd25519Verifier(held.id, held.pub), logs: &logCapture{}}
	pc.ControlPlane = newProxyClient(t, Config{BaseURL: s.URL}, slog.New(pc.logs))
	pc.SetPullVerification(PullVerification{Verifier: pc.verifier, Required: required, OnRequired: func() error {
		pc.onRequired.Add(1)
		if pc.failNext.Swap(false) {
			return errors.New("disk full")
		}
		return nil
	}})
	return pc
}

func (pc *pullClient) pull() (*NodeStateSnapshot, error) {
	return pc.FetchState(context.Background(), pullNodeID)
}

// wantRefused fails unless err is a refused pull with reason.
func wantRefused(t *testing.T, err error, reason string) {
	t.Helper()
	if !errors.Is(err, ErrPullRefused) || !strings.Contains(err.Error(), reason) {
		t.Errorf("FetchState = %v, want a refused pull with %q", err, reason)
	}
}

// newStateServer serves handler on the state path of pullNodeID.
func newStateServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/nodes/{node}/state", handler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestFetchState_SignedPull(t *testing.T) {
	held := newTestKey(t, "domain-2026-05")
	s := newPullServer(t, held)
	pc := newPullClient(t, s.Server, held, false)

	for range 2 {
		snap, err := pc.pull()
		if err != nil {
			t.Fatalf("FetchState = %v, want the snapshot", err)
		}
		if snap.SigningKey == nil || snap.SigningKey.KeyID != held.id {
			t.Errorf("snapshot signing_key = %+v, want %s", snap.SigningKey, held.id)
		}
	}
	nonces := s.sentNonces()
	pattern := regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	for _, n := range nonces {
		if !pattern.MatchString(n) {
			t.Errorf("nonce %q does not match %s", n, pattern)
		}
	}
	if len(nonces) != 2 || nonces[0] == nonces[1] {
		t.Errorf("nonces = %q, want two different ones", nonces)
	}
}

// Without SetPullVerification, or with a nil Verifier, a pull carries no
// nonce and its header is not read. With a nil OnRequired, a verified pull
// still makes the signature required.
func TestFetchState_WithoutPullVerification(t *testing.T) {
	held, other := newTestKey(t, "domain-2026-05"), newTestKey(t, "domain-other")
	s := newPullServer(t, held)
	s.set(func(s *pullServer) { s.edit = func(a *pullAnswer) { a.signer = other.priv } })
	for name, setup := range map[string]func(*ControlPlane){
		"no SetPullVerification": func(*ControlPlane) {},
		"a nil Verifier":         func(c *ControlPlane) { c.SetPullVerification(PullVerification{Required: true}) },
	} {
		t.Run(name, func(t *testing.T) {
			c := newProxyClient(t, Config{BaseURL: s.URL}, discardLogger())
			setup(c)
			snap, err := c.FetchState(context.Background(), pullNodeID)
			if err != nil || snap.SigningKey == nil || snap.SigningKey.KeyID != held.id {
				t.Errorf("FetchState = %+v, %v, want the snapshot", snap, err)
			}
		})
	}
	for _, n := range s.sentNonces() {
		if n != "" {
			t.Errorf("a pull carried the nonce %q, want none", n)
		}
	}

	t.Run("a nil OnRequired", func(t *testing.T) {
		s.signed()
		c := newProxyClient(t, Config{BaseURL: s.URL}, discardLogger())
		c.SetPullVerification(PullVerification{Verifier: NewEd25519Verifier(held.id, held.pub)})
		if _, err := c.FetchState(context.Background(), pullNodeID); err != nil {
			t.Fatalf("FetchState = %v, want the snapshot", err)
		}
		s.unsigned()
		_, err := c.FetchState(context.Background(), pullNodeID)
		wantRefused(t, err, "no Plexsphere-Pull-Signature header")
	})
}

func TestFetchState_SignatureHeaderAbsent(t *testing.T) {
	held := newTestKey(t, "domain-2026-05")
	for name, headers := range map[string][]string{"no header": nil, "an empty value": {""}} {
		t.Run(name, func(t *testing.T) {
			s := newPullServer(t, held)
			s.set(func(s *pullServer) { s.headers = func(*pullAnswer) []string { return headers } })
			snap, err := newPullClient(t, s.Server, held, false).pull()
			if err != nil || snap.SigningKey == nil {
				t.Errorf("FetchState while not required = %+v, %v, want the snapshot", snap, err)
			}
			_, err = newPullClient(t, s.Server, held, true).pull()
			wantRefused(t, err, "no Plexsphere-Pull-Signature header")
		})
	}
}

// membersHeader returns the header of a's signed envelope with change
// applied to its members.
func membersHeader(t *testing.T, a *pullAnswer, change func(map[string]any)) []string {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(a.signedHeader(t))
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]any
	if err := json.Unmarshal(data, &members); err != nil {
		t.Fatal(err)
	}
	change(members)
	if data, err = json.Marshal(members); err != nil {
		t.Fatal(err)
	}
	return []string{base64.StdEncoding.EncodeToString(data)}
}

// Each case fails one check. The header is read while not required as
// well, the verifier keeps its key, and OnRequired is not called.
func TestFetchState_SignedPullRefusals(t *testing.T) {
	held, other := newTestKey(t, "domain-2026-05"), newTestKey(t, "domain-other")
	otherBody := sha256.Sum256([]byte("other"))
	tests := []struct {
		name    string
		edit    func(*pullAnswer)
		headers func(*pullAnswer) []string
		nullKey bool
		reason  string
	}{
		{name: "the header given twice", headers: func(a *pullAnswer) []string { h := a.signedHeader(t); return []string{h, h} },
			reason: "Plexsphere-Pull-Signature header given twice"},
		{name: "not base64", headers: func(*pullAnswer) []string { return []string{"not base64!"} },
			reason: "Plexsphere-Pull-Signature is not standard base64"},
		{name: "six members", headers: func(a *pullAnswer) []string {
			return membersHeader(t, a, func(m map[string]any) { delete(m, "scope") })
		}, reason: "signature envelope does not have exactly the seven envelope members"},
		{name: "eight members", headers: func(a *pullAnswer) []string {
			return membersHeader(t, a, func(m map[string]any) { m["extra"] = 1 })
		}, reason: "signature envelope does not have exactly the seven envelope members"},
		{name: "an issued_at that is not a time", headers: func(a *pullAnswer) []string {
			return membersHeader(t, a, func(m map[string]any) { m["issued_at"] = "yesterday" })
		}, reason: "signature envelope: api: envelope:"},
		{name: "type policy_updated", edit: func(a *pullAnswer) { a.env.Type = EventPolicyUpdated },
			reason: `signature envelope type "policy_updated" is not node_state`},
		{name: "a null signing_key", nullKey: true, reason: "signed pull carries no signing_key"},
		{name: "another key_id", edit: func(a *pullAnswer) { a.env.KeyID = other.id },
			reason: `signature envelope key_id "domain-other" is not signing_key.key_id "domain-2026-05"`},
		{name: "a signature by another key", edit: func(a *pullAnswer) { a.signer = other.priv },
			reason: "signature does not verify under domain-2026-05"},
		{name: "another node_id", edit: func(a *pullAnswer) { a.payload.NodeID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff" },
			reason: `node_id "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ff" is not this node`},
		{name: "no nonce", edit: func(a *pullAnswer) { a.payload.Nonce = "" },
			reason: "nonce differs from the one sent"},
		{name: "another nonce", edit: func(a *pullAnswer) { a.payload.Nonce = "AAAAAAAAAAAAAAAAAAAAAA" },
			reason: "nonce differs from the one sent"},
		{name: "a body_sha256 of other bytes", edit: func(a *pullAnswer) { a.payload.BodySHA256 = base64.StdEncoding.EncodeToString(otherBody[:]) },
			reason: "body_sha256 differs from the body received"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newPullServer(t, held)
			s.set(func(s *pullServer) {
				s.edit, s.headers = tt.edit, tt.headers
				if tt.nullKey {
					s.sk = nil
				}
			})
			pc := newPullClient(t, s.Server, held, false)
			snap, err := pc.pull()
			if snap != nil {
				t.Errorf("FetchState returned %+v, want no snapshot", snap)
			}
			wantRefused(t, err, tt.reason)
			if id, key := pc.verifier.Current(); id != held.id || !key.Equal(held.pub) {
				t.Errorf("Current() = %s, want %s with its key", id, held.id)
			}
			if n := pc.onRequired.Load(); n != 0 {
				t.Errorf("OnRequired called %d times, want 0", n)
			}
		})
	}

	// The control: the node id compares without case.
	t.Run("the node id in upper case", func(t *testing.T) {
		s := newPullServer(t, held)
		s.set(func(s *pullServer) {
			s.edit = func(a *pullAnswer) { a.payload.NodeID = strings.ToUpper(a.payload.NodeID) }
		})
		if _, err := newPullClient(t, s.Server, held, false).pull(); err != nil {
			t.Errorf("FetchState = %v, want the snapshot", err)
		}
	})
}

func TestFetchState_SignedPullBody(t *testing.T) {
	held := newTestKey(t, "domain-2026-05")
	gzipped := func(data []byte) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write(data)
		_ = zw.Close()
		return buf.Bytes()
	}
	tooLarge := bytes.Repeat([]byte(" "), maxResponseSize+1)
	const exceeds = "api: state pull: body exceeds 10485760 bytes"

	t.Run("gzip", func(t *testing.T) {
		s := newPullServer(t, held)
		s.set(func(s *pullServer) { s.gzip = true })
		if _, err := newPullClient(t, s.Server, held, false).pull(); err != nil {
			t.Errorf("FetchState = %v, want the snapshot", err)
		}
	})

	for name, handler := range map[string]http.HandlerFunc{
		"a plain body one byte too large": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(tooLarge) },
		"a gzip body one byte too large": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(gzipped(tooLarge))
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := newPullClient(t, newStateServer(t, handler), held, false).pull()
			if err == nil || err.Error() != exceeds {
				t.Errorf("FetchState = %v, want %q", err, exceeds)
			}
		})
	}

	t.Run("204", func(t *testing.T) {
		srv := newStateServer(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
		snap, err := newPullClient(t, srv, held, false).pull()
		if err != nil || snap == nil || snap.SigningKey != nil {
			t.Errorf("FetchState while not required = %+v, %v, want an empty snapshot", snap, err)
		}
		_, err = newPullClient(t, srv, held, true).pull()
		wantRefused(t, err, "no Plexsphere-Pull-Signature header")
	})

	t.Run("a body cut off", func(t *testing.T) {
		srv := newStateServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte(`{"peers":`))
		})
		_, err := newPullClient(t, srv, held, false).pull()
		if err == nil || !strings.HasPrefix(err.Error(), "api: state pull: read body:") {
			t.Errorf("FetchState = %v, want an error starting %q", err, "api: state pull: read body:")
		}
	})

	t.Run("500", func(t *testing.T) {
		srv := newStateServer(t, func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "boom", http.StatusInternalServerError) })
		_, err := newPullClient(t, srv, held, false).pull()
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusInternalServerError {
			t.Errorf("FetchState = %v, want an *APIError of 500", err)
		}
	})

	t.Run("an empty 200", func(t *testing.T) {
		srv := newStateServer(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		_, err := newPullClient(t, srv, held, false).pull()
		if err == nil || err.Error() != "api: decode response: EOF" {
			t.Errorf("FetchState = %v, want api: decode response: EOF", err)
		}
	})
}

func TestFetchState_PullSignatureRequirement(t *testing.T) {
	const (
		info = "state pulls must be signed from now on"
		warn = "pull signature requirement not persisted; retrying on the next signed pull"
	)
	held := newTestKey(t, "domain-2026-05")
	wantCalls := func(t *testing.T, pc *pullClient, want int64) {
		t.Helper()
		if got := pc.onRequired.Load(); got != want {
			t.Errorf("OnRequired called %d times, want %d", got, want)
		}
	}
	pull := func(t *testing.T, pc *pullClient) {
		t.Helper()
		if _, err := pc.pull(); err != nil {
			t.Fatalf("FetchState = %v, want the snapshot", err)
		}
	}

	t.Run("a verified pull makes it required", func(t *testing.T) {
		s := newPullServer(t, held)
		pc := newPullClient(t, s.Server, held, false)
		pull(t, pc)
		wantCalls(t, pc, 1)
		pull(t, pc)
		wantCalls(t, pc, 1)
		if lines := pc.logs.find(info); len(lines) != 1 || lines[0].level != slog.LevelInfo {
			t.Errorf("%q lines = %+v, want one INFO", info, lines)
		}
		s.unsigned()
		_, err := pc.pull()
		wantRefused(t, err, "no Plexsphere-Pull-Signature header")
	})

	t.Run("OnRequired fails once", func(t *testing.T) {
		s := newPullServer(t, held)
		pc := newPullClient(t, s.Server, held, false)
		pc.failNext.Store(true)
		pull(t, pc)
		wantCalls(t, pc, 1)
		if lines := pc.logs.find(warn); len(lines) != 1 || lines[0].level != slog.LevelWarn || lines[0].attrs["error"] != "disk full" {
			t.Errorf("%q lines = %+v, want one WARN with error=disk full", warn, lines)
		}
		s.unsigned()
		_, err := pc.pull()
		wantRefused(t, err, "no Plexsphere-Pull-Signature header")
		s.signed()
		pull(t, pc)
		wantCalls(t, pc, 2)
		pull(t, pc)
		wantCalls(t, pc, 2)
	})

	t.Run("required from the start", func(t *testing.T) {
		pc := newPullClient(t, newPullServer(t, held).Server, held, true)
		pull(t, pc)
		wantCalls(t, pc, 0)
		if lines := pc.logs.find(info); len(lines) != 0 {
			t.Errorf("%q lines = %+v, want none", info, lines)
		}
	})
}

func TestFetchState_SignedPullConcurrent(t *testing.T) {
	held := newTestKey(t, "domain-2026-05")
	pc := newPullClient(t, newPullServer(t, held).Server, held, false)
	errs := make(chan error, 100)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for range 50 {
				if _, err := pc.pull(); err != nil {
					errs <- err
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("FetchState = %v", err)
	}
	if n := pc.onRequired.Load(); n != 1 {
		t.Errorf("OnRequired called %d times, want 1", n)
	}
}

func TestWalkKeyChanges(t *testing.T) {
	a, b, c, d := newTestKey(t, "A"), newTestKey(t, "B"), newTestKey(t, "C"), newTestKey(t, "D")
	ab := a.statement(t, "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", b)
	bc := b.statement(t, "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", c)
	ba := b.statement(t, "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b3", a)
	ab2 := a.statement(t, "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b4", b)

	flipped := ab
	sig, _ := base64.StdEncoding.DecodeString(flipped.Signature)
	sig[0] ^= 1
	flipped.Signature = base64.StdEncoding.EncodeToString(sig)

	wrongType := ab
	wrongType.Type = EventTypeNodeState
	wrongType = sign(t, a.priv, wrongType)

	short := ab
	short.Payload = json.RawMessage(fmt.Sprintf(`{"key_id":"B","public_key":%q}`, base64.StdEncoding.EncodeToString(b.pub[:31])))
	short = sign(t, a.priv, short)

	withKeyOf := func(sk *NodeStateSigningKey, k testKey) NodeStateSigningKey {
		sk.PublicKey = base64.StdEncoding.EncodeToString(k.pub)
		return *sk
	}

	chain := make([]testKey, 17)
	var statements []Envelope
	for i := range chain {
		chain[i] = newTestKey(t, fmt.Sprintf("K%d", i))
		if i > 0 {
			statements = append(statements, chain[i-1].statement(t, fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-%012d", i), chain[i]))
		}
	}

	tests := []struct {
		name    string
		held    testKey
		sk      NodeStateSigningKey
		want    ed25519.PublicKey
		wantErr string
	}{
		{name: "A to C", held: a, sk: *c.signingKey(ab, bc), want: c.pub},
		{name: "B skips A to B", held: b, sk: *c.signingKey(ab, bc), want: c.pub},
		{name: "no statement names A", held: a, sk: *c.signingKey(bc), wantErr: "no key change path from A to C"},
		{name: "a flipped signature byte", held: a, sk: *c.signingKey(flipped, bc),
			wantErr: "key change statement " + ab.ID + ": signature does not verify under A"},
		{name: "type node_state", held: a, sk: *c.signingKey(wrongType, bc),
			wantErr: "key change statement " + ab.ID + `: type "node_state" is not signing_key_change`},
		{name: "a payload key of 31 bytes", held: a, sk: *c.signingKey(short, bc),
			wantErr: "key change statement " + ab.ID + ": payload is not a key id and a 32-byte public key"},
		{name: "the chain reaches C with D's key", held: a, sk: withKeyOf(c.signingKey(ab, bc), d),
			wantErr: "key C has a public key other than signing_key.public_key"},
		{name: "C held with D's key stored", held: c, sk: withKeyOf(c.signingKey(), d),
			wantErr: "key C has a public key other than signing_key.public_key"},
		{name: "a loop", held: a, sk: *c.signingKey(ab, ba, ab2), wantErr: "no key change path from B to C"},
		{name: "16 statements", held: chain[0], sk: *chain[16].signingKey(statements...), want: chain[16].pub},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := walkKeyChanges(tt.held.id, tt.held.pub, tt.sk)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Errorf("walkKeyChanges = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !got.Equal(tt.want) {
				t.Errorf("walkKeyChanges = %x, %v, want %x", got, err, tt.want)
			}
		})
	}
}
