package uplink

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/reconcile"
)

// ValidateUplinks checks what the contract bounds in the pull's uplinks
// list: at most 16 entries; each node_id a lowercase UUID, used once; 1 to
// 8 addresses, each an IP literal or a host name; a port of 1 to 65535; a
// priority of 0 to 65535; a fingerprint of 44 characters of padded
// standard base64 of 32 bytes; and an access_key that is null or has a
// lowercase UUID as id and a name that is not empty and holds no ':'.
func ValidateUplinks(entries []api.NodeStateUplinkEntry) error {
	return validateUplinks(entries, api.MaxUplinks)
}

// validateUplinks is ValidateUplinks with limit entries at most.
func validateUplinks(entries []api.NodeStateUplinkEntry, limit int) error {
	if n := len(entries); n > limit {
		return fmt.Errorf("uplink: uplinks holds %d entries, at most %d", n, limit)
	}
	seen := make(map[string]int, len(entries))
	for i, e := range entries {
		fail := func(format string, args ...any) error {
			return fmt.Errorf("uplink: uplinks[%d]: %s", i, fmt.Sprintf(format, args...))
		}
		if !isLowercaseUUID(e.NodeID) {
			return fail("node_id %q is not a lowercase UUID", e.NodeID)
		}
		if j, ok := seen[e.NodeID]; ok {
			return fail("node_id %q is already the node_id of uplinks[%d]", e.NodeID, j)
		}
		seen[e.NodeID] = i
		if n := len(e.Addresses); n < 1 || n > api.MaxUplinkAddresses {
			return fail("addresses holds %d entries, want 1 to %d", n, api.MaxUplinkAddresses)
		}
		for j, a := range e.Addresses {
			if !api.ValidUplinkAddress(a) {
				return fail("addresses[%d]: %q is not an IP literal or a host name", j, a)
			}
		}
		if e.Port < 1 || e.Port > 65535 {
			return fail("port %d is not 1 to 65535", e.Port)
		}
		if e.Priority < 0 || e.Priority > 65535 {
			return fail("priority %d is not 0 to 65535", e.Priority)
		}
		if _, err := api.ParseUplinkFingerprint(e.Fingerprint); err != nil {
			return fail("fingerprint: %v", err)
		}
		if k := e.AccessKey; k != nil {
			if !isLowercaseUUID(k.ID) {
				return fail("access_key: id %q is not a lowercase UUID", k.ID)
			}
			if k.Name == "" {
				return fail("access_key: name is required")
			}
			if strings.Contains(k.Name, ":") {
				return fail("access_key: name %q holds a ':'", k.Name)
			}
		}
	}
	return nil
}

// SealedAccessKey is a held access key of an uplink Node as the store
// keeps it: the envelope as the fetch served it, still sealed under the
// node secret key, never the secret.
type SealedAccessKey struct {
	UplinkNodeID string `json:"uplink_node_id"`
	KeyID        string `json:"key_id"`
	Name         string `json:"name"`
	Envelope     []byte `json:"envelope"`
}

// PathClient is the control plane client Routes hands the uplink Nodes
// to. *api.ControlPlane implements it.
type PathClient interface {
	AccessKeyFetcher
	SetUplinks(routes []api.UplinkRoute)
	Path() api.ControlPlanePath
}

// keyRef names an access key of an uplink Node.
type keyRef struct {
	uplinkNodeID, keyID string
}

// heldKey is a fetched access key: its secret and its envelope.
type heldKey struct {
	secret   []byte
	envelope []byte
}

// Routes holds the pull's list of the uplink Nodes the node may reach the
// control plane through, and the access keys they need, and hands the
// usable entries to the client as routes. A key is fetched once, with the
// node's own id as caller, and held in memory with its envelope until the
// list no longer names it.
//
// While the client's path names an uplink Node the list leaves out, or
// lists with a key not held yet, Routes keeps the entry and key it held
// for it and passes them as retained, so a node whose only path is that
// Node keeps a path to pull a corrected list through. The next pull at
// which the path no longer names the Node drops them.
//
// Routes is not safe for concurrent use: Restore runs before the
// reconciler starts, and the dispatch handler and Stored run on the
// reconcile goroutine. No secret or envelope reaches a log line.
type Routes struct {
	client PathClient
	nodeID string
	nsk    []byte
	logger *slog.Logger
	budget time.Duration

	// entries is the list the last pull or Restore applied, nil until one
	// did.
	entries *[]api.NodeStateUplinkEntry
	held    map[keyRef]*heldKey
	// retained is the entry kept for the uplink Node in use, nil while
	// none is.
	retained *api.NodeStateUplinkEntry
	// notFound holds the keys whose "access key not found" was logged.
	notFound  map[keyRef]bool
	notServed bool
}

// NewRoutes returns Routes for the node nodeID, whose node secret key is
// nsk, that hands its routes to client.
func NewRoutes(client PathClient, nodeID string, nsk []byte, logger *slog.Logger) *Routes {
	return &Routes{
		client:   client,
		nodeID:   nodeID,
		nsk:      nsk,
		logger:   logger,
		budget:   fetchBudget,
		held:     map[keyRef]*heldKey{},
		notFound: map[keyRef]bool{},
	}
}

// RoutesDispatchHandler applies the pull's uplinks list on every
// successful pull. A pull without the uplink block or the list, or with
// null, changes nothing: the contract reads an absent member as no change.
// A list ValidateUplinks refuses changes nothing and logs Warn "uplink:
// uplink Nodes not applied". Otherwise every key the list names that r
// does not hold is fetched, under one budget of 20 s per pull, and the
// client gets the entries whose key is held or that need none. A failed
// fetch is logged as Keys logs it, with uplink_node_id, and tried again at
// the next pull.
func RoutesDispatchHandler(r *Routes) reconcile.DispatchHandler {
	return func(ctx context.Context, desired *api.NodeStateSnapshot) {
		if desired == nil || desired.Uplink == nil || desired.Uplink.Uplinks == nil {
			return
		}
		entries := desired.Uplink.Uplinks
		if err := ValidateUplinks(entries); err != nil {
			r.logger.Warn("uplink: uplink Nodes not applied", "error", err)
			return
		}
		r.apply(ctx, entries)
	}
}

// apply makes entries, which ValidateUplinks accepted, the held list.
func (r *Routes) apply(ctx context.Context, entries []api.NodeStateUplinkEntry) {
	ctx, cancel := context.WithTimeout(ctx, r.budget)
	defer cancel()
	more := true
	for _, e := range entries {
		if e.AccessKey == nil || !more {
			continue
		}
		ref := keyRef{e.NodeID, e.AccessKey.ID}
		if r.held[ref] != nil {
			continue
		}
		var key *heldKey
		key, more = r.fetch(ctx, ref)
		if key != nil {
			r.held[ref] = key
		}
	}

	r.retain(entries)
	list := slices.Clone(entries)
	r.entries = &list
	r.dropUnnamed()
	r.client.SetUplinks(r.routes())
}

// retain decides the retained entry before entries, the list being
// applied, replaces the held one. While the client's path names an uplink
// Node that entries holds no usable entry for, the entry r held for it is
// kept; otherwise none is.
func (r *Routes) retain(entries []api.NodeStateUplinkEntry) {
	inUse := ""
	if path := r.client.Path(); path.Kind == api.ControlPlanePathUplink {
		inUse = path.UplinkNodeID
	}
	usableInUse := func(e api.NodeStateUplinkEntry) bool { return e.NodeID == inUse && r.usable(e) }
	if inUse == "" || slices.ContainsFunc(entries, usableInUse) {
		r.retained = nil
		return
	}
	if r.retained != nil && r.retained.NodeID == inUse {
		return
	}
	r.retained = nil
	if i := slices.IndexFunc(r.listed(), usableInUse); i >= 0 {
		kept := r.listed()[i]
		r.retained = &kept
		r.logger.Info("uplink: the uplink Node in use is no longer listed, kept while it works", "uplink_node_id", inUse)
	}
}

// listed returns the entries of the held list.
func (r *Routes) listed() []api.NodeStateUplinkEntry {
	if r.entries == nil {
		return nil
	}
	return *r.entries
}

// usable reports whether e needs no key or its key is held.
func (r *Routes) usable(e api.NodeStateUplinkEntry) bool {
	return e.AccessKey == nil || r.held[keyRef{e.NodeID, e.AccessKey.ID}] != nil
}

// dropUnnamed clears the held keys that neither the held list nor the
// retained entry names, and forgets the "not found" of keys no longer
// named.
func (r *Routes) dropUnnamed() {
	named := map[keyRef]bool{}
	for _, e := range append(r.stored(), r.listed()...) {
		if e.AccessKey != nil {
			named[keyRef{e.NodeID, e.AccessKey.ID}] = true
		}
	}
	for ref, key := range r.held {
		if !named[ref] {
			clear(key.secret)
			delete(r.held, ref)
		}
	}
	for ref := range r.notFound {
		if !named[ref] {
			delete(r.notFound, ref)
		}
	}
}

// stored returns the held list as the client uses it: the retained entry
// in place of the listed entry of its node, or after the list when it has
// none.
func (r *Routes) stored() []api.NodeStateUplinkEntry {
	out := slices.Clone(r.listed())
	if r.retained == nil {
		return out
	}
	if i := slices.IndexFunc(out, func(e api.NodeStateUplinkEntry) bool { return e.NodeID == r.retained.NodeID }); i >= 0 {
		out[i] = *r.retained
		return out
	}
	return append(out, *r.retained)
}

// routes returns the client's routes: the usable entries of the stored
// list, the retained one marked.
func (r *Routes) routes() []api.UplinkRoute {
	var out []api.UplinkRoute
	for _, e := range r.stored() {
		if !r.usable(e) {
			continue
		}
		fp, _ := api.ParseUplinkFingerprint(e.Fingerprint)
		route := api.UplinkRoute{
			NodeID:      e.NodeID,
			Addresses:   slices.Clone(e.Addresses),
			Port:        e.Port,
			Priority:    e.Priority,
			Fingerprint: fp,
			Retained:    r.retained != nil && e.NodeID == r.retained.NodeID,
		}
		if e.AccessKey != nil {
			route.KeyName = e.AccessKey.Name
			route.KeySecret = string(r.held[keyRef{e.NodeID, e.AccessKey.ID}].secret)
		}
		out = append(out, route)
	}
	return out
}

// fetch fetches and opens the key ref, logs a failure as Keys.fetch does,
// with uplink_node_id, and returns the key, nil on a failure. more is
// false when the control plane does not serve the operation, so no other
// key is worth a fetch.
func (r *Routes) fetch(ctx context.Context, ref keyRef) (key *heldKey, more bool) {
	attrs := []any{"uplink_node_id", ref.uplinkNodeID, "key_id", ref.keyID}
	env, err := r.client.FetchUplinkAccessKey(ctx, r.nodeID, ref.uplinkNodeID, ref.keyID)
	var apiErr *api.APIError
	switch {
	case err == nil:
	case api.IsUplinkAccessKeyNotServed(err):
		if !r.notServed {
			r.logger.Info("uplink: control plane does not serve access keys")
		}
		r.notServed = true
		return nil, false
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound:
		if !r.notFound[ref] {
			r.logger.Warn("uplink: access key not found", attrs...)
		}
		r.notFound[ref] = true
		return nil, true
	case errors.Is(err, api.ErrUplinkAccessKeyEnvelope):
		r.logger.Warn("uplink: access key envelope does not open", attrs...)
		return nil, true
	default:
		r.logger.Info("uplink: access key fetch failed, retrying with the next pull", append(attrs, "error", err)...)
		return nil, true
	}
	delete(r.notFound, ref)
	secret, err := openAccessKey(r.nsk, env.Data, r.nodeID, ref.uplinkNodeID, ref.keyID)
	if err != nil {
		r.logger.Warn("uplink: access key envelope does not open", attrs...)
		return nil, true
	}
	return &heldKey{secret: secret, envelope: env.Data}, true
}

// Stored returns what the store keeps of r: the held list, the retained
// entry included, nil while no pull or Restore set one, and the envelopes
// of the keys that list names, ordered by uplink node id, then key id.
func (r *Routes) Stored() (*[]api.NodeStateUplinkEntry, []SealedAccessKey) {
	if r.entries == nil {
		return nil, nil
	}
	entries := r.stored()
	var keys []SealedAccessKey
	for _, e := range entries {
		if e.AccessKey == nil {
			continue
		}
		if key := r.held[keyRef{e.NodeID, e.AccessKey.ID}]; key != nil {
			keys = append(keys, SealedAccessKey{
				UplinkNodeID: e.NodeID,
				KeyID:        e.AccessKey.ID,
				Name:         e.AccessKey.Name,
				Envelope:     slices.Clone(key.envelope),
			})
		}
	}
	slices.SortFunc(keys, func(a, b SealedAccessKey) int {
		return cmp.Or(strings.Compare(a.UplinkNodeID, b.UplinkNodeID), strings.Compare(a.KeyID, b.KeyID))
	})
	return &entries, keys
}

// Restore applies a stored list and its envelopes, before the first pull.
// Nil entries restore nothing and log nothing. Entries ValidateUplinks
// refuses restore nothing and log Warn "uplink: stored uplink Nodes not
// restored"; a stored list may hold one entry more than a pull's, the
// retained one. An envelope that does not open logs Warn "uplink: access key
// envelope does not open", and its entry is left out of the routes. Then
// the client gets the routes, and Restore logs Info "uplink: uplink Nodes
// restored". A restored key is not fetched again while a pull names it.
func (r *Routes) Restore(entries *[]api.NodeStateUplinkEntry, keys []SealedAccessKey) {
	if entries == nil {
		return
	}
	if err := validateUplinks(*entries, api.MaxUplinks+1); err != nil {
		r.logger.Warn("uplink: stored uplink Nodes not restored", "error", err)
		return
	}
	sealed := make(map[keyRef][]byte, len(keys))
	for _, k := range keys {
		sealed[keyRef{k.UplinkNodeID, k.KeyID}] = k.Envelope
	}
	opened := 0
	for _, e := range *entries {
		if e.AccessKey == nil {
			continue
		}
		ref := keyRef{e.NodeID, e.AccessKey.ID}
		envelope, ok := sealed[ref]
		if !ok {
			continue
		}
		secret, err := openAccessKey(r.nsk, envelope, r.nodeID, ref.uplinkNodeID, ref.keyID)
		if err != nil {
			r.logger.Warn("uplink: access key envelope does not open", "uplink_node_id", ref.uplinkNodeID, "key_id", ref.keyID)
			continue
		}
		r.held[ref] = &heldKey{secret: secret, envelope: slices.Clone(envelope)}
		opened++
	}
	list := slices.Clone(*entries)
	r.entries = &list
	r.client.SetUplinks(r.routes())
	r.logger.Info("uplink: uplink Nodes restored", "entries", len(list), "keys", opened)
}
