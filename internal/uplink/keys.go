package uplink

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// accessKeyAADPrefix is the versioned domain-separation tag the control
// plane binds into every access key envelope's additional data. It must
// stay byte-identical to the control plane's, or no envelope opens.
const accessKeyAADPrefix = "plexsphere/tenancy/uplink-access-key/v1|"

// fetchBudget bounds the fetches of one Apply.
const fetchBudget = 20 * time.Second

// The bounds of an access key's secret, the control plane's: 32 to 256
// bytes, each a printable ASCII character other than space.
const (
	minSecretLen = 32
	maxSecretLen = 256
)

// errAccessKeyOpen is returned for every way an envelope fails to open or
// holds a secret out of bounds. It carries no detail: the inputs are key
// material.
var errAccessKeyOpen = errors.New("uplink: access key envelope does not open")

// AccessKeyFetcher fetches the sealed secret of an access key.
// *api.ControlPlane implements it.
type AccessKeyFetcher interface {
	FetchUplinkAccessKey(ctx context.Context, nodeID, uplinkNodeID, keyID string) (*api.UplinkAccessKeyEnvelope, error)
}

// Keys holds the secrets of the access keys the pull names, by key id, in
// memory only. Apply fetches each id it does not hold, under one budget of
// 20 s per Apply, and opens its envelope under the node secret key. Every
// failure skips that key for the Apply, and the next pull tries again.
//
// Apply is not safe for concurrent use: the dispatch handler calls it once
// per pull, in turn. No secret, envelope or key reaches a log line.
type Keys struct {
	fetcher AccessKeyFetcher
	nodeID  string
	nsk     []byte
	logger  *slog.Logger
	budget  time.Duration

	held map[string]*accessKey
	// notFound holds the ids whose "access key not found" was logged.
	notFound  map[string]bool
	notServed bool
}

// accessKey is one held key: the pull's name for it and its secret.
type accessKey struct {
	name   string
	secret []byte
}

// NewKeys returns Keys for the node nodeID, whose node secret key is nsk.
func NewKeys(fetcher AccessKeyFetcher, nodeID string, nsk []byte, logger *slog.Logger) *Keys {
	return &Keys{
		fetcher:  fetcher,
		nodeID:   nodeID,
		nsk:      nsk,
		logger:   logger,
		budget:   fetchBudget,
		held:     map[string]*accessKey{},
		notFound: map[string]bool{},
	}
}

// Apply makes the held keys those refs name, and returns their secrets by
// the pull's name. A key refs no longer names is dropped and its secret
// cleared; a key it names that Apply does not hold is fetched, with the
// node's own id as the uplink node, and opened. A key whose fetch or open
// fails is left out of the result:
//
//   - 404 uplink_access_key_not_found logs Warn "uplink: access key not
//     found" with key_id, once per id;
//   - a control plane that does not serve the operation
//     (api.IsUplinkAccessKeyNotServed) logs Info "uplink: control plane
//     does not serve access keys" once, and ends the fetches of the Apply;
//   - an envelope that does not open, or holds a secret out of bounds,
//     logs Warn "uplink: access key envelope does not open" with key_id;
//   - any other failure, 503 uplink_access_key_unavailable, a network
//     error or the end of the budget, logs Info "uplink: access key fetch
//     failed, retrying with the next pull" with key_id and error.
func (k *Keys) Apply(ctx context.Context, refs []api.UplinkAccessKeyRef) map[string]string {
	named := make(map[string]bool, len(refs))
	for _, r := range refs {
		named[r.ID] = true
	}
	for id, key := range k.held {
		if !named[id] {
			clear(key.secret)
			delete(k.held, id)
		}
	}
	for id := range k.notFound {
		if !named[id] {
			delete(k.notFound, id)
		}
	}

	ctx, cancel := context.WithTimeout(ctx, k.budget)
	defer cancel()
	for _, r := range refs {
		if key, ok := k.held[r.ID]; ok {
			key.name = r.Name
			continue
		}
		secret, more := k.fetch(ctx, r.ID)
		if secret != nil {
			k.held[r.ID] = &accessKey{name: r.Name, secret: secret}
		}
		if !more {
			break
		}
	}

	out := make(map[string]string, len(k.held))
	for _, key := range k.held {
		out[key.name] = string(key.secret)
	}
	return out
}

// fetch fetches and opens the key id, logs a failure, and returns its
// secret, nil on a failure. more is false when the control plane does not
// serve the operation, so no other key is worth a fetch.
func (k *Keys) fetch(ctx context.Context, id string) (secret []byte, more bool) {
	env, err := k.fetcher.FetchUplinkAccessKey(ctx, k.nodeID, k.nodeID, id)
	var apiErr *api.APIError
	switch {
	case err == nil:
	case api.IsUplinkAccessKeyNotServed(err):
		if !k.notServed {
			k.logger.Info("uplink: control plane does not serve access keys")
		}
		k.notServed = true
		return nil, false
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound:
		if !k.notFound[id] {
			k.logger.Warn("uplink: access key not found", "key_id", id)
		}
		k.notFound[id] = true
		return nil, true
	case errors.Is(err, api.ErrUplinkAccessKeyEnvelope):
		k.logger.Warn("uplink: access key envelope does not open", "key_id", id)
		return nil, true
	default:
		k.logger.Info("uplink: access key fetch failed, retrying with the next pull", "key_id", id, "error", err)
		return nil, true
	}
	delete(k.notFound, id)
	secret, err = openAccessKey(k.nsk, env.Data, k.nodeID, id)
	if err != nil {
		k.logger.Warn("uplink: access key envelope does not open", "key_id", id)
		return nil, true
	}
	return secret, true
}

// accessKeyAAD is the additional data the control plane seals the key
// keyID for the node nodeID under: the tag, the caller's id, the uplink
// node's id, which is the caller's own, and the key id. The control plane
// writes the ids in their canonical lowercase form.
func accessKeyAAD(nodeID, keyID string) []byte {
	node := strings.ToLower(strings.TrimSpace(nodeID))
	return []byte(accessKeyAADPrefix + node + "|" + node + "|" + strings.ToLower(strings.TrimSpace(keyID)))
}

// openAccessKey opens data, <12-byte nonce> || <ciphertext and 16-byte
// tag>, with AES-256-GCM under nsk and the key's additional data, and
// returns the secret. Every failure, and a secret out of bounds, returns
// errAccessKeyOpen.
func openAccessKey(nsk, data []byte, nodeID, keyID string) ([]byte, error) {
	block, err := aes.NewCipher(nsk)
	if err != nil || len(nsk) != 32 {
		return nil, errAccessKeyOpen
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(data) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errAccessKeyOpen
	}
	secret, err := gcm.Open(nil, data[:gcm.NonceSize()], data[gcm.NonceSize():], accessKeyAAD(nodeID, keyID))
	if err != nil {
		return nil, errAccessKeyOpen
	}
	if !validSecret(secret) {
		clear(secret)
		return nil, errAccessKeyOpen
	}
	return secret, nil
}

// validSecret reports whether s is 32 to 256 bytes of 0x21 to 0x7E.
func validSecret(s []byte) bool {
	if len(s) < minSecretLen || len(s) > maxSecretLen {
		return false
	}
	for _, c := range s {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}
