package agentsettings

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// proxyPasswordAADPrefix is the versioned domain-separation tag the control
// plane binds into every proxy password envelope's additional data. It must
// stay byte-identical to the control plane's, or no envelope opens.
const proxyPasswordAADPrefix = "plexsphere/tenancy/agent-proxy-password/v1|"

// passwordFetchBudget bounds the password fetch of one pull.
const passwordFetchBudget = 20 * time.Second

// maxProxyPasswordSize is the longest password an envelope may hold.
const maxProxyPasswordSize = 256

// errPasswordOpen is returned for every way an envelope fails to open or
// holds a password out of bounds. It carries no detail: the inputs are key
// material.
var errPasswordOpen = errors.New("agentsettings: proxy password envelope does not open")

// PasswordFetcher fetches the sealed password of a delivered proxy.
// *api.ControlPlane implements it.
type PasswordFetcher interface {
	FetchProxyPassword(ctx context.Context, nodeID, passwordID string) ([]byte, error)
}

// heldPassword is an opened proxy password and the envelope it came in, the
// form the store keeps.
type heldPassword struct {
	password []byte
	envelope []byte
}

// proxyPasswordAAD is the additional data the control plane seals the
// password passwordID under for the node nodeID: the tag, the node's id and
// the password's id, each in its canonical lowercase form.
func proxyPasswordAAD(nodeID, passwordID string) []byte {
	canonical := func(id string) string { return strings.ToLower(strings.TrimSpace(id)) }
	return []byte(proxyPasswordAADPrefix + canonical(nodeID) + "|" + canonical(passwordID))
}

// openProxyPassword opens data, <12-byte nonce> || <ciphertext and 16-byte
// tag>, with AES-256-GCM under nsk and the password's additional data, and
// returns the password. Every failure, and a password outside 1 to 256
// bytes, returns errPasswordOpen.
func openProxyPassword(nsk, data []byte, nodeID, passwordID string) ([]byte, error) {
	if len(nsk) != 32 {
		return nil, errPasswordOpen
	}
	block, err := aes.NewCipher(nsk)
	if err != nil {
		return nil, errPasswordOpen
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(data) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errPasswordOpen
	}
	password, err := gcm.Open(nil, data[:gcm.NonceSize()], data[gcm.NonceSize():], proxyPasswordAAD(nodeID, passwordID))
	if err != nil {
		return nil, errPasswordOpen
	}
	if len(password) < 1 || len(password) > maxProxyPasswordSize {
		clear(password)
		return nil, errPasswordOpen
	}
	return password, nil
}

// fetchPassword fetches the password passwordID under the fetch budget and
// opens it. On a failure it returns the detail the proxy key reports:
//
//   - 404 proxy_password_not_found: "proxy password not found";
//   - a control plane that does not serve the operation
//     (api.IsProxyPasswordNotServed): "control plane does not serve proxy
//     passwords";
//   - an envelope out of bounds or one that does not open under the node
//     secret key: "proxy password envelope does not open";
//   - every other error, 503 proxy_password_unavailable, a network error
//     and the end of the budget included: "proxy password fetch failed".
//
// It runs without the manager's lock, so it touches no state of m.
func (m *Manager) fetchPassword(ctx context.Context, passwordID string) (*heldPassword, string) {
	ctx, cancel := context.WithTimeout(ctx, passwordFetchBudget)
	defer cancel()
	envelope, err := m.passwords.FetchProxyPassword(ctx, m.nodeID, passwordID)
	switch {
	case err == nil:
	case api.IsProxyPasswordNotServed(err):
		return nil, detailPasswordNotServed
	case errors.Is(err, api.ErrNotFound):
		return nil, detailPasswordNotFound
	case errors.Is(err, api.ErrProxyPasswordEnvelope):
		return nil, detailPasswordEnvelope
	default:
		return nil, detailPasswordFetch
	}
	password, err := openProxyPassword(m.nsk, envelope, m.nodeID, passwordID)
	if err != nil {
		return nil, detailPasswordEnvelope
	}
	return &heldPassword{password: password, envelope: slices.Clone(envelope)}, ""
}

// noPasswords is the PasswordFetcher of a manager built without one: the
// control plane serves no password through it.
type noPasswords struct{}

func (noPasswords) FetchProxyPassword(context.Context, string, string) ([]byte, error) {
	return nil, &api.APIError{StatusCode: http.StatusNotImplemented, Code: "proxy_password_not_provisioned"}
}
