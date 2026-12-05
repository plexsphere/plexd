package uplink

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

const (
	keysNodeID  = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1"
	keysOtherID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a2"
	keyID1      = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1"
	keyID2      = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2"
	keyID3      = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b3"
)

var keysNSK = bytes.Repeat([]byte{0x42}, 32)

// secretOf is a valid secret for a key id: 43 printable bytes without a
// space that differ per id.
func secretOf(id string) string { return "secret-" + id }

// sealAccessKey seals plaintext as the control plane seals a fetched
// access key: AES-256-GCM under nsk, a random nonce in front, and the
// additional data of caller, uplink and key, each id in its canonical
// form.
func sealAccessKey(t *testing.T, nsk []byte, caller, uplink, keyID string, plaintext []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(nsk)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	aad := "plexsphere/tenancy/uplink-access-key/v1|" + caller + "|" + uplink + "|" + keyID
	return gcm.Seal(nonce, nonce, plaintext, []byte(aad))
}

// fetchCall is one call of the fake fetcher.
type fetchCall struct {
	nodeID, uplinkNodeID, keyID string
}

// fakeFetcher answers every fetch with respond, by default a valid
// envelope of secretOf(keyID), and records the calls.
type fakeFetcher struct {
	t       *testing.T
	mu      sync.Mutex
	calls   []fetchCall
	respond func(ctx context.Context, keyID string) (*api.UplinkAccessKeyEnvelope, error)
}

func (f *fakeFetcher) FetchUplinkAccessKey(ctx context.Context, nodeID, uplinkNodeID, keyID string) (*api.UplinkAccessKeyEnvelope, error) {
	f.mu.Lock()
	f.calls = append(f.calls, fetchCall{nodeID, uplinkNodeID, keyID})
	respond := f.respond
	f.mu.Unlock()
	if respond != nil {
		return respond(ctx, keyID)
	}
	return f.valid(keyID), nil
}

// valid is the envelope the control plane would send for keyID.
func (f *fakeFetcher) valid(keyID string) *api.UplinkAccessKeyEnvelope {
	return &api.UplinkAccessKeyEnvelope{Data: sealAccessKey(f.t, keysNSK, keysNodeID, keysNodeID, keyID, []byte(secretOf(keyID))), Name: "ignored"}
}

func (f *fakeFetcher) setRespond(respond func(ctx context.Context, keyID string) (*api.UplinkAccessKeyEnvelope, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.respond = respond
}

// keyIDs returns the key ids fetched so far, and fails on a call whose node
// ids are not the node's own.
func (f *fakeFetcher) keyIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if c.nodeID != keysNodeID || c.uplinkNodeID != keysNodeID {
			f.t.Errorf("fetch of %s for node %s and uplink %s, want both %s", c.keyID, c.nodeID, c.uplinkNodeID, keysNodeID)
		}
		out = append(out, c.keyID)
	}
	return out
}

func newTestKeys(t *testing.T) (*Keys, *fakeFetcher, *logBuffer) {
	t.Helper()
	f := &fakeFetcher{t: t}
	logger, logs := newLogger()
	return NewKeys(f, keysNodeID, keysNSK, logger), f, logs
}

func refs(pairs ...string) []api.UplinkAccessKeyRef {
	var out []api.UplinkAccessKeyRef
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, api.UplinkAccessKeyRef{ID: pairs[i], Name: pairs[i+1]})
	}
	return out
}

func TestKeys_FetchesEachNewIDOnce(t *testing.T) {
	k, f, _ := newTestKeys(t)
	if k.budget != 20*time.Second {
		t.Errorf("budget = %v, want 20s", k.budget)
	}
	got := k.Apply(context.Background(), refs(keyID1, "alpha", keyID2, "beta"))
	want := map[string]string{"alpha": secretOf(keyID1), "beta": secretOf(keyID2)}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("first Apply = %v, want %v", got, want)
	}
	if ids := f.keyIDs(); !reflect.DeepEqual(ids, []string{keyID1, keyID2}) {
		t.Errorf("fetched %v, want %s and %s", ids, keyID1, keyID2)
	}

	if got := k.Apply(context.Background(), refs(keyID1, "alpha", keyID2, "beta")); !reflect.DeepEqual(got, want) {
		t.Errorf("second Apply = %v, want %v", got, want)
	}
	if ids := f.keyIDs(); len(ids) != 2 {
		t.Errorf("fetched %v after the second Apply, want no new fetch", ids)
	}

	// A new id is fetched; a renamed one follows the pull's name.
	got = k.Apply(context.Background(), refs(keyID1, "alpha2", keyID2, "beta", keyID3, "gamma"))
	want = map[string]string{"alpha2": secretOf(keyID1), "beta": secretOf(keyID2), "gamma": secretOf(keyID3)}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("third Apply = %v, want %v", got, want)
	}
	if ids := f.keyIDs(); !reflect.DeepEqual(ids, []string{keyID1, keyID2, keyID3}) {
		t.Errorf("fetched %v, want one fetch of %s more", ids, keyID3)
	}
}

// The control plane writes the ids in lowercase; a node id in another case
// opens the envelope all the same.
func TestKeys_IDsInTheAdditionalDataAreLowercase(t *testing.T) {
	f := &fakeFetcher{t: t}
	logger, _ := newLogger()
	k := NewKeys(f, strings.ToUpper(keysNodeID), keysNSK, logger)
	f.setRespond(func(_ context.Context, keyID string) (*api.UplinkAccessKeyEnvelope, error) {
		return f.valid(strings.ToLower(keyID)), nil
	})
	if got := k.Apply(context.Background(), refs(strings.ToUpper(keyID1), "alpha")); got["alpha"] != secretOf(keyID1) {
		t.Errorf("Apply = %v, want alpha opened", got)
	}
}

func TestKeys_NotFound(t *testing.T) {
	k, f, logs := newTestKeys(t)
	f.setRespond(func(context.Context, string) (*api.UplinkAccessKeyEnvelope, error) {
		return nil, &api.APIError{StatusCode: 404, Code: "uplink_access_key_not_found"}
	})
	for i := range 2 {
		if got := k.Apply(context.Background(), refs(keyID1, "alpha")); len(got) != 0 {
			t.Errorf("Apply %d = %v, want no key", i+1, got)
		}
	}
	if ids := f.keyIDs(); len(ids) != 2 {
		t.Errorf("fetched %v, want one fetch per Apply", ids)
	}
	warned := logs.records(t, "uplink: access key not found")
	if len(warned) != 1 || warned[0]["key_id"] != keyID1 || warned[0]["level"] != "WARN" {
		t.Errorf("warnings = %v, want one Warn with key_id %s", warned, keyID1)
	}

	f.setRespond(nil)
	if got := k.Apply(context.Background(), refs(keyID1, "alpha")); got["alpha"] != secretOf(keyID1) {
		t.Errorf("Apply once the key exists = %v, want alpha", got)
	}
}

func TestKeys_TransientFailuresRetryWithTheNextPull(t *testing.T) {
	tests := []struct {
		name    string
		respond func(ctx context.Context, keyID string) (*api.UplinkAccessKeyEnvelope, error)
		budget  time.Duration
		want    string
	}{
		{
			name: "503 uplink_access_key_unavailable",
			respond: func(context.Context, string) (*api.UplinkAccessKeyEnvelope, error) {
				return nil, &api.APIError{StatusCode: 503, Code: "uplink_access_key_unavailable"}
			},
			want: "503",
		},
		{
			name: "a network error",
			respond: func(context.Context, string) (*api.UplinkAccessKeyEnvelope, error) {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
			},
			want: "connection refused",
		},
		{
			name: "the budget ends",
			respond: func(ctx context.Context, _ string) (*api.UplinkAccessKeyEnvelope, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			},
			budget: 50 * time.Millisecond,
			want:   context.DeadlineExceeded.Error(),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k, f, logs := newTestKeys(t)
			if tt.budget > 0 {
				k.budget = tt.budget
			}
			f.setRespond(tt.respond)
			if got := k.Apply(context.Background(), refs(keyID1, "alpha")); len(got) != 0 {
				t.Errorf("Apply = %v, want no key", got)
			}
			infos := logs.records(t, "uplink: access key fetch failed, retrying with the next pull")
			if len(infos) != 1 || infos[0]["key_id"] != keyID1 || infos[0]["level"] != "INFO" || !strings.Contains(fmt.Sprint(infos[0]["error"]), tt.want) {
				t.Errorf("records = %v, want one Info with key_id %s and an error holding %q", infos, keyID1, tt.want)
			}

			f.setRespond(nil)
			if got := k.Apply(context.Background(), refs(keyID1, "alpha")); got["alpha"] != secretOf(keyID1) {
				t.Errorf("next Apply = %v, want alpha", got)
			}
			if ids := f.keyIDs(); len(ids) != 2 {
				t.Errorf("fetched %v, want the key fetched again", ids)
			}
		})
	}
}

func TestKeys_EnvelopeThatDoesNotOpen(t *testing.T) {
	tampered := func(t *testing.T) []byte {
		data := sealAccessKey(t, keysNSK, keysNodeID, keysNodeID, keyID1, []byte(secretOf(keyID1)))
		data[len(data)-1] ^= 1
		return data
	}
	tests := []struct {
		name string
		data func(t *testing.T) []byte
	}{
		{"sealed for another node", func(t *testing.T) []byte {
			return sealAccessKey(t, keysNSK, keysOtherID, keysOtherID, keyID1, []byte(secretOf(keyID1)))
		}},
		{"a tampered byte", tampered},
		{"31 bytes", func(t *testing.T) []byte {
			return sealAccessKey(t, keysNSK, keysNodeID, keysNodeID, keyID1, bytes.Repeat([]byte("s"), 31))
		}},
		{"257 bytes", func(t *testing.T) []byte {
			return sealAccessKey(t, keysNSK, keysNodeID, keysNodeID, keyID1, bytes.Repeat([]byte("s"), 257))
		}},
		{"a space", func(t *testing.T) []byte {
			return sealAccessKey(t, keysNSK, keysNodeID, keysNodeID, keyID1, []byte(strings.Repeat("s", 31)+" "))
		}},
		{"under another key", func(t *testing.T) []byte {
			return sealAccessKey(t, bytes.Repeat([]byte{0x43}, 32), keysNodeID, keysNodeID, keyID1, []byte(secretOf(keyID1)))
		}},
		{"shorter than a nonce and a tag", func(*testing.T) []byte { return make([]byte, 27) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k, f, logs := newTestKeys(t)
			data := tt.data(t)
			f.setRespond(func(context.Context, string) (*api.UplinkAccessKeyEnvelope, error) {
				return &api.UplinkAccessKeyEnvelope{Data: data, Name: "alpha"}, nil
			})
			if got := k.Apply(context.Background(), refs(keyID1, "alpha")); len(got) != 0 {
				t.Errorf("Apply = %v, want no key", got)
			}
			warned := logs.records(t, "uplink: access key envelope does not open")
			if len(warned) != 1 || warned[0]["key_id"] != keyID1 || warned[0]["level"] != "WARN" {
				t.Errorf("warnings = %v, want one Warn with key_id %s", warned, keyID1)
			}
		})
	}

	// A body the client already refused as malformed is the same failure.
	k, f, logs := newTestKeys(t)
	f.setRespond(func(context.Context, string) (*api.UplinkAccessKeyEnvelope, error) {
		return nil, fmt.Errorf("%w: body is not 60 to 284 bytes", api.ErrUplinkAccessKeyEnvelope)
	})
	k.Apply(context.Background(), refs(keyID1, "alpha"))
	if n := len(logs.records(t, "uplink: access key envelope does not open")); n != 1 {
		t.Errorf("warnings for a malformed body = %d, want 1", n)
	}
}

func TestKeys_NotServed(t *testing.T) {
	k, f, logs := newTestKeys(t)
	f.setRespond(func(context.Context, string) (*api.UplinkAccessKeyEnvelope, error) {
		return nil, &api.APIError{StatusCode: 404, Code: "not_found"}
	})
	for i := range 2 {
		if got := k.Apply(context.Background(), refs(keyID1, "alpha", keyID2, "beta")); len(got) != 0 {
			t.Errorf("Apply %d = %v, want no key", i+1, got)
		}
	}
	// The first refusal ends each Apply's fetches.
	if ids := f.keyIDs(); !reflect.DeepEqual(ids, []string{keyID1, keyID1}) {
		t.Errorf("fetched %v, want %s once per Apply", ids, keyID1)
	}
	infos := logs.records(t, "uplink: control plane does not serve access keys")
	if len(infos) != 1 || infos[0]["level"] != "INFO" {
		t.Errorf("records = %v, want one Info", infos)
	}
}

func TestKeys_DropsWhatThePullNoLongerNames(t *testing.T) {
	k, _, _ := newTestKeys(t)
	k.Apply(context.Background(), refs(keyID1, "alpha", keyID2, "beta"))
	secret := k.held[keyID1].secret
	got := k.Apply(context.Background(), refs(keyID2, "beta"))
	if want := map[string]string{"beta": secretOf(keyID2)}; !reflect.DeepEqual(got, want) {
		t.Errorf("Apply = %v, want %v", got, want)
	}
	if _, ok := k.held[keyID1]; ok {
		t.Errorf("held %s after the pull stopped naming it", keyID1)
	}
	if !bytes.Equal(secret, make([]byte, len(secret))) {
		t.Errorf("the dropped secret was not cleared: %q", secret)
	}
	if got := k.Apply(context.Background(), nil); len(got) != 0 {
		t.Errorf("Apply without keys = %v, want none", got)
	}
}

func TestValidSecret(t *testing.T) {
	tests := []struct {
		s    string
		want bool
	}{
		{strings.Repeat("a", 31), false},
		{strings.Repeat("a", 32), true},
		{strings.Repeat("~", 256), true},
		{strings.Repeat("!", 257), false},
		{strings.Repeat("a", 31) + " ", false},
		{strings.Repeat("a", 31) + "\x7f", false},
		{strings.Repeat("a", 31) + "\n", false},
		{strings.Repeat("a", 31) + "é", false},
	}
	for _, tt := range tests {
		if got := validSecret([]byte(tt.s)); got != tt.want {
			t.Errorf("validSecret(%q) = %v, want %v", tt.s, got, tt.want)
		}
	}
}
