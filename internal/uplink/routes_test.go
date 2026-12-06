package uplink

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

var _ PathClient = (*api.ControlPlane)(nil)

// The uplink Nodes and access keys of the tests. The node itself is
// keysNodeID.
const (
	routesA = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1"
	routesB = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c2"
	keyA1   = "0190a8b8-a0c0-7a0a-8a0a-00000000a001"
	keyA2   = "0190a8b8-a0c0-7a0a-8a0a-00000000a002"
	keyB1   = "0190a8b8-a0c0-7a0a-8a0a-00000000b001"

	routesFingerprint = "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio="
)

// routesClient is a fake PathClient: it records the SetUplinks calls and
// the fetches, answers Path from a field, and serves, unless respond is
// set, the envelope the control plane seals for the node: under the AAD of
// the node, the uplink Node and the key.
type routesClient struct {
	t       *testing.T
	mu      sync.Mutex
	path    api.ControlPlanePath
	sets    [][]api.UplinkRoute
	fetches []fetchCall
	respond func(ctx context.Context, uplinkNodeID, keyID string) (*api.UplinkAccessKeyEnvelope, error)
}

func (c *routesClient) FetchUplinkAccessKey(ctx context.Context, nodeID, uplinkNodeID, keyID string) (*api.UplinkAccessKeyEnvelope, error) {
	c.mu.Lock()
	c.fetches = append(c.fetches, fetchCall{nodeID, uplinkNodeID, keyID})
	respond := c.respond
	c.mu.Unlock()
	if respond != nil {
		return respond(ctx, uplinkNodeID, keyID)
	}
	return c.envelope(uplinkNodeID, keyID), nil
}

// envelope is the envelope the control plane serves the node for the key
// keyID of uplinkNodeID.
func (c *routesClient) envelope(uplinkNodeID, keyID string) *api.UplinkAccessKeyEnvelope {
	return &api.UplinkAccessKeyEnvelope{Data: sealAccessKey(c.t, keysNSK, keysNodeID, uplinkNodeID, keyID, []byte(secretOf(keyID)))}
}

func (c *routesClient) SetUplinks(routes []api.UplinkRoute) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sets = append(c.sets, routes)
}

func (c *routesClient) Path() api.ControlPlanePath {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.path
}

func (c *routesClient) setPath(p api.ControlPlanePath) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.path = p
}

// fetched returns the key ids fetched so far, and fails on a fetch whose
// caller is not the node.
func (c *routesClient) fetched() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, f := range c.fetches {
		if f.nodeID != keysNodeID {
			c.t.Errorf("fetch of %s by %s, want the node %s", f.keyID, f.nodeID, keysNodeID)
		}
		out = append(out, f.uplinkNodeID+"/"+f.keyID)
	}
	return out
}

// setCount returns how many times SetUplinks ran.
func (c *routesClient) setCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.sets)
}

// lastSet returns the routes of the last SetUplinks call.
func (c *routesClient) lastSet() []api.UplinkRoute {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.sets) == 0 {
		c.t.Fatal("SetUplinks never ran")
	}
	return c.sets[len(c.sets)-1]
}

// routesRig is Routes with its fake client, its dispatch handler and its
// captured log. Its cleanup checks that no secret reached the log.
type routesRig struct {
	routes *Routes
	client *routesClient
	apply  func(*api.NodeStateSnapshot)
	logs   *logBuffer
}

func newRoutesRig(t *testing.T) *routesRig {
	t.Helper()
	c := &routesClient{t: t, path: api.ControlPlanePath{Kind: api.ControlPlanePathDirect}}
	logger, logs := newLogger()
	r := NewRoutes(c, keysNodeID, keysNSK, logger)
	handler := RoutesDispatchHandler(r)
	t.Cleanup(func() { wantNoSecretLogged(t, logs) })
	return &routesRig{
		routes: r,
		client: c,
		apply:  func(s *api.NodeStateSnapshot) { handler(context.Background(), s) },
		logs:   logs,
	}
}

// wantNoSecretLogged fails when a secret of the tests' keys, or its
// base64 form, appears in logs.
func wantNoSecretLogged(t *testing.T, logs *logBuffer) {
	t.Helper()
	text := logs.String()
	for _, id := range []string{keyA1, keyA2, keyB1} {
		for _, secret := range []string{secretOf(id), base64.StdEncoding.EncodeToString([]byte(secretOf(id)))} {
			if strings.Contains(text, secret) {
				t.Errorf("the log holds the secret of %s", id)
			}
		}
	}
}

// uplinkEntry returns a valid entry for id, with the key keyID unless it
// is empty.
func uplinkEntry(id, keyID string) api.NodeStateUplinkEntry {
	e := api.NodeStateUplinkEntry{NodeID: id, Addresses: []string{"192.0.2.10"}, Port: 8443, Priority: 100, Fingerprint: routesFingerprint}
	if keyID != "" {
		e.AccessKey = &api.UplinkAccessKeyRef{ID: keyID, Name: "name-" + keyID[len(keyID)-4:]}
	}
	return e
}

// uplinksPull returns a pull whose uplinks list holds entries, an empty
// list for none.
func uplinksPull(entries ...api.NodeStateUplinkEntry) *api.NodeStateSnapshot {
	list := append([]api.NodeStateUplinkEntry{}, entries...)
	return &api.NodeStateSnapshot{Uplink: &api.NodeStateUplink{Uplinks: list}}
}

// routeIDs returns the node ids of routes, with the key name and
// whether it is retained.
func routeIDs(routes []api.UplinkRoute) []string {
	var out []string
	for _, r := range routes {
		out = append(out, fmt.Sprintf("%s key=%q retained=%v", r.NodeID, r.KeyName, r.Retained))
	}
	return out
}

// routeOf returns the route for id in routes, failing when there is none.
func routeOf(t *testing.T, routes []api.UplinkRoute, id string) api.UplinkRoute {
	t.Helper()
	for _, r := range routes {
		if r.NodeID == id {
			return r
		}
	}
	t.Fatalf("routes %v hold no route for %s", routeIDs(routes), id)
	return api.UplinkRoute{}
}

func TestValidateUplinks_AcceptsSixteen(t *testing.T) {
	entries := make([]api.NodeStateUplinkEntry, 16)
	for i := range entries {
		entries[i] = uplinkEntry(fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0%02x", i), "")
	}
	entries[0].AccessKey = &api.UplinkAccessKeyRef{ID: keyA1, Name: "site-a"}
	entries[1].Addresses = []string{"2001:db8::1", "uplink.example", "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6"}
	entries[2].Port, entries[2].Priority = 65535, 0
	entries[3].Port, entries[3].Priority = 1, 65535
	if err := ValidateUplinks(entries); err != nil {
		t.Errorf("ValidateUplinks(16 valid entries) = %v, want nil", err)
	}
}

func TestValidateUplinks_Refuses(t *testing.T) {
	with := func(change func(*api.NodeStateUplinkEntry)) []api.NodeStateUplinkEntry {
		e := uplinkEntry(routesA, keyA1)
		change(&e)
		return []api.NodeStateUplinkEntry{e}
	}
	seventeen := make([]api.NodeStateUplinkEntry, 17)
	for i := range seventeen {
		seventeen[i] = uplinkEntry(fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0%02x", i), "")
	}
	nine := make([]string, 9)
	for i := range nine {
		nine[i] = fmt.Sprintf("192.0.2.%d", i+1)
	}
	upper := strings.ToUpper(routesA)

	tests := []struct {
		name    string
		entries []api.NodeStateUplinkEntry
		want    string
	}{
		{"17 entries", seventeen, "uplink: uplinks holds 17 entries, at most 16"},
		{"uppercase node_id", with(func(e *api.NodeStateUplinkEntry) { e.NodeID = upper }), `uplink: uplinks[0]: node_id "` + upper + `" is not a lowercase UUID`},
		{"duplicate node_id", []api.NodeStateUplinkEntry{uplinkEntry(routesA, ""), uplinkEntry(routesA, "")}, `uplink: uplinks[1]: node_id "` + routesA + `" is already the node_id of uplinks[0]`},
		{"0 addresses", with(func(e *api.NodeStateUplinkEntry) { e.Addresses = nil }), "uplink: uplinks[0]: addresses holds 0 entries, want 1 to 8"},
		{"9 addresses", with(func(e *api.NodeStateUplinkEntry) { e.Addresses = nine }), "uplink: uplinks[0]: addresses holds 9 entries, want 1 to 8"},
		{"address with a port", with(func(e *api.NodeStateUplinkEntry) { e.Addresses = []string{"10.0.0.1:8443"} }), `uplink: uplinks[0]: addresses[0]: "10.0.0.1:8443" is not an IP literal or a host name`},
		{"port 0", with(func(e *api.NodeStateUplinkEntry) { e.Port = 0 }), "uplink: uplinks[0]: port 0 is not 1 to 65535"},
		{"priority 65536", with(func(e *api.NodeStateUplinkEntry) { e.Priority = 65536 }), "uplink: uplinks[0]: priority 65536 is not 0 to 65535"},
		{"43-character fingerprint", with(func(e *api.NodeStateUplinkEntry) { e.Fingerprint = routesFingerprint[:43] }), "uplink: uplinks[0]: fingerprint: not 44 characters of padded standard base64 of 32 bytes"},
		{"key id not a lowercase UUID", with(func(e *api.NodeStateUplinkEntry) { e.AccessKey.ID = strings.ToUpper(keyA1) }), `uplink: uplinks[0]: access_key: id "` + strings.ToUpper(keyA1) + `" is not a lowercase UUID`},
		{"empty key name", with(func(e *api.NodeStateUplinkEntry) { e.AccessKey.Name = "" }), "uplink: uplinks[0]: access_key: name is required"},
		{"key name with a colon", with(func(e *api.NodeStateUplinkEntry) { e.AccessKey.Name = "site:a" }), `uplink: uplinks[0]: access_key: name "site:a" holds a ':'`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := ValidateUplinks(tt.entries); err == nil || err.Error() != tt.want {
				t.Errorf("ValidateUplinks = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestRoutes_AbsentListChangesNothing(t *testing.T) {
	rig := newRoutesRig(t)
	rig.apply(uplinksPull(uplinkEntry(routesA, keyA1)))
	entries, keys := rig.routes.Stored()
	sets := rig.client.setCount()

	for name, pull := range map[string]*api.NodeStateSnapshot{
		"nil snapshot":   nil,
		"no uplink":      {},
		"no uplinks":     {Uplink: &api.NodeStateUplink{}},
		"serve, no list": {Uplink: &api.NodeStateUplink{Serve: &api.NodeStateUplinkServe{ListenPort: 8443}}},
	} {
		rig.apply(pull)
		if got := rig.client.setCount(); got != sets {
			t.Errorf("%s: SetUplinks ran %d more times, want none", name, got-sets)
		}
		gotEntries, gotKeys := rig.routes.Stored()
		if fmt.Sprint(*gotEntries, gotKeys) != fmt.Sprint(*entries, keys) {
			t.Errorf("%s: Stored() changed to %v, %v", name, *gotEntries, gotKeys)
		}
	}

	fresh := newRoutesRig(t)
	fresh.apply(nil)
	if entries, keys := fresh.routes.Stored(); entries != nil || keys != nil {
		t.Errorf("Stored() before any list = %v, %v, want nil", entries, keys)
	}
}

func TestRoutes_EmptyListClearsEverything(t *testing.T) {
	rig := newRoutesRig(t)
	rig.apply(uplinksPull(uplinkEntry(routesA, keyA1)))
	secret := rig.routes.held[keyRef{routesA, keyA1}].secret

	rig.apply(uplinksPull())
	if got := rig.client.lastSet(); len(got) != 0 {
		t.Errorf("SetUplinks(%v), want no routes", routeIDs(got))
	}
	if !bytes.Equal(secret, make([]byte, len(secret))) {
		t.Error("the held secret was not cleared")
	}
	if len(rig.routes.held) != 0 {
		t.Errorf("holds %d keys, want none", len(rig.routes.held))
	}
	entries, keys := rig.routes.Stored()
	if entries == nil || len(*entries) != 0 || len(keys) != 0 {
		t.Errorf("Stored() = %v, %v, want a pointer to an empty list and no keys", entries, keys)
	}
}

func TestRoutes_InvalidListKeepsTheRoutes(t *testing.T) {
	rig := newRoutesRig(t)
	rig.apply(uplinksPull(uplinkEntry(routesA, keyA1)))
	entries, keys := rig.routes.Stored()
	sets := rig.client.setCount()

	invalid := uplinkEntry(routesB, "")
	invalid.Port = 0
	rig.apply(uplinksPull(invalid))
	if got := rig.client.setCount(); got != sets {
		t.Errorf("SetUplinks ran %d more times, want none", got-sets)
	}
	recs := rig.logs.records(t, "uplink: uplink Nodes not applied")
	if len(recs) != 1 || recs[0]["level"] != "WARN" || !strings.Contains(fmt.Sprint(recs[0]["error"]), "port 0") {
		t.Errorf("logged %v, want one Warn naming the port", recs)
	}
	gotEntries, gotKeys := rig.routes.Stored()
	if fmt.Sprint(*gotEntries, gotKeys) != fmt.Sprint(*entries, keys) {
		t.Errorf("Stored() changed to %v, %v", *gotEntries, gotKeys)
	}
	if rig.routes.held[keyRef{routesA, keyA1}] == nil {
		t.Error("the held key was dropped")
	}
}

func TestRoutes_FetchesAKeyOnce(t *testing.T) {
	rig := newRoutesRig(t)
	pull := uplinksPull(uplinkEntry(routesA, keyA1))
	rig.apply(pull)
	rig.apply(pull)

	if got := rig.client.fetched(); len(got) != 1 || got[0] != routesA+"/"+keyA1 {
		t.Errorf("fetched %v, want %s/%s once", got, routesA, keyA1)
	}
	route := routeOf(t, rig.client.lastSet(), routesA)
	if route.KeySecret != secretOf(keyA1) || route.KeyName != "name-a001" {
		t.Errorf("route key = %q, secret of %d bytes, want name-a001 and the opened secret", route.KeyName, len(route.KeySecret))
	}
	if want, _ := api.ParseUplinkFingerprint(routesFingerprint); route.Fingerprint != want || route.Port != 8443 || route.Priority != 100 || route.Retained {
		t.Errorf("route = %+v, want the entry's fingerprint, port and priority, not retained", route)
	}
}

func TestRoutes_ServingSideEnvelopeDoesNotOpen(t *testing.T) {
	rig := newRoutesRig(t)
	rig.client.respond = func(_ context.Context, _, keyID string) (*api.UplinkAccessKeyEnvelope, error) {
		return &api.UplinkAccessKeyEnvelope{Data: sealAccessKey(t, keysNSK, keysNodeID, keysNodeID, keyID, []byte(secretOf(keyID)))}, nil
	}
	rig.apply(uplinksPull(uplinkEntry(routesA, keyA1)))

	if got := rig.client.lastSet(); len(got) != 0 {
		t.Errorf("SetUplinks(%v), want the entry left out", routeIDs(got))
	}
	recs := rig.logs.records(t, "uplink: access key envelope does not open")
	if len(recs) != 1 || recs[0]["level"] != "WARN" || recs[0]["uplink_node_id"] != routesA || recs[0]["key_id"] != keyA1 {
		t.Errorf("logged %v, want one Warn with uplink_node_id and key_id", recs)
	}
}

func TestRoutes_KeyNotFound(t *testing.T) {
	rig := newRoutesRig(t)
	rig.client.respond = func(context.Context, string, string) (*api.UplinkAccessKeyEnvelope, error) {
		return nil, &api.APIError{StatusCode: 404, Code: "uplink_access_key_not_found"}
	}
	pull := uplinksPull(uplinkEntry(routesA, keyA1))
	rig.apply(pull)
	rig.apply(pull)

	recs := rig.logs.records(t, "uplink: access key not found")
	if len(recs) != 1 || recs[0]["level"] != "WARN" || recs[0]["uplink_node_id"] != routesA || recs[0]["key_id"] != keyA1 {
		t.Errorf("logged %v, want one Warn over two pulls", recs)
	}
	if got := rig.client.lastSet(); len(got) != 0 {
		t.Errorf("SetUplinks(%v), want the entry left out", routeIDs(got))
	}
}

func TestRoutes_KeyUnavailableIsFetchedAgain(t *testing.T) {
	for name, fail := range map[string]func(context.Context) error{
		"503": func(context.Context) error {
			return &api.APIError{StatusCode: 503, Code: "uplink_access_key_unavailable"}
		},
		"end of the budget": func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		},
	} {
		t.Run(name, func(t *testing.T) {
			rig := newRoutesRig(t)
			rig.routes.budget = 50 * time.Millisecond
			rig.client.respond = func(ctx context.Context, _, _ string) (*api.UplinkAccessKeyEnvelope, error) {
				return nil, fail(ctx)
			}
			pull := uplinksPull(uplinkEntry(routesA, keyA1))
			rig.apply(pull)

			recs := rig.logs.records(t, "uplink: access key fetch failed, retrying with the next pull")
			if len(recs) != 1 || recs[0]["level"] != "INFO" || recs[0]["uplink_node_id"] != routesA || recs[0]["key_id"] != keyA1 {
				t.Errorf("logged %v, want one Info with uplink_node_id and key_id", recs)
			}
			if got := rig.client.lastSet(); len(got) != 0 {
				t.Errorf("SetUplinks(%v), want the entry left out", routeIDs(got))
			}

			rig.client.respond = nil
			rig.apply(pull)
			if got := rig.client.fetched(); len(got) != 2 {
				t.Errorf("fetched %v, want the key again at the next pull", got)
			}
			routeOf(t, rig.client.lastSet(), routesA)
		})
	}
}

func TestRoutes_NotServedEndsThePullsFetches(t *testing.T) {
	rig := newRoutesRig(t)
	rig.client.respond = func(context.Context, string, string) (*api.UplinkAccessKeyEnvelope, error) {
		return nil, &api.APIError{StatusCode: 404, Code: "not_found"}
	}
	pull := uplinksPull(uplinkEntry(routesA, keyA1), uplinkEntry(routesB, keyB1))
	rig.apply(pull)
	if got := rig.client.fetched(); len(got) != 1 {
		t.Errorf("fetched %v in the pull, want one fetch", got)
	}
	rig.apply(pull)
	if recs := rig.logs.records(t, "uplink: control plane does not serve access keys"); len(recs) != 1 || recs[0]["level"] != "INFO" {
		t.Errorf("logged %v, want one Info over two pulls", recs)
	}
}

func TestRoutes_EntryWithoutAKey(t *testing.T) {
	rig := newRoutesRig(t)
	rig.apply(uplinksPull(uplinkEntry(routesA, "")))
	if got := rig.client.fetched(); len(got) != 0 {
		t.Errorf("fetched %v, want nothing", got)
	}
	if route := routeOf(t, rig.client.lastSet(), routesA); route.KeyName != "" || route.KeySecret != "" {
		t.Errorf("route holds key %q, want none", route.KeyName)
	}
}

func TestRoutes_RetainsTheEntryInUse(t *testing.T) {
	rig := newRoutesRig(t)
	rig.apply(uplinksPull(uplinkEntry(routesA, keyA1), uplinkEntry(routesB, keyB1)))
	rig.client.setPath(api.ControlPlanePath{Kind: api.ControlPlanePathUplink, UplinkNodeID: routesA})
	secretA := rig.routes.held[keyRef{routesA, keyA1}].secret

	onlyB := uplinksPull(uplinkEntry(routesB, keyB1))
	rig.apply(onlyB)
	rig.apply(onlyB)
	routes := rig.client.lastSet()
	if a := routeOf(t, routes, routesA); !a.Retained || a.KeySecret != secretOf(keyA1) {
		t.Errorf("A = retained %v with a secret of %d bytes, want retained with its secret", a.Retained, len(a.KeySecret))
	}
	if b := routeOf(t, routes, routesB); b.Retained {
		t.Error("B is retained, want it applied")
	}
	recs := rig.logs.records(t, "uplink: the uplink Node in use is no longer listed, kept while it works")
	if len(recs) != 1 || recs[0]["level"] != "INFO" || recs[0]["uplink_node_id"] != routesA {
		t.Errorf("logged %v, want one Info over two pulls", recs)
	}
	entries, keys := rig.routes.Stored()
	if fmt.Sprint(nodeIDs(*entries)) != fmt.Sprint([]string{routesB, routesA}) || fmt.Sprint(keyIDs(keys)) != fmt.Sprint([]string{keyA1, keyB1}) {
		t.Errorf("Stored() = %v, %v, want B and A with their keys", nodeIDs(*entries), keyIDs(keys))
	}

	// The next pull at which the path no longer names A drops it.
	rig.client.setPath(api.ControlPlanePath{Kind: api.ControlPlanePathUplink, UplinkNodeID: routesB})
	rig.apply(onlyB)
	if got := rig.client.lastSet(); len(got) != 1 || got[0].NodeID != routesB {
		t.Errorf("SetUplinks(%v), want B alone", routeIDs(got))
	}
	if !bytes.Equal(secretA, make([]byte, len(secretA))) {
		t.Error("A's secret was not cleared")
	}
	entries, keys = rig.routes.Stored()
	if fmt.Sprint(nodeIDs(*entries)) != fmt.Sprint([]string{routesB}) || fmt.Sprint(keyIDs(keys)) != fmt.Sprint([]string{keyB1}) {
		t.Errorf("Stored() = %v, %v, want B and its key alone", nodeIDs(*entries), keyIDs(keys))
	}
}

func TestRoutes_RetainsTheHeldKeyUntilTheNewOneIsFetched(t *testing.T) {
	rig := newRoutesRig(t)
	rig.apply(uplinksPull(uplinkEntry(routesA, keyA1)))
	rig.client.setPath(api.ControlPlanePath{Kind: api.ControlPlanePathUplink, UplinkNodeID: routesA})
	rig.client.respond = func(context.Context, string, string) (*api.UplinkAccessKeyEnvelope, error) {
		return nil, &api.APIError{StatusCode: 503, Code: "uplink_access_key_unavailable"}
	}

	newKey := uplinksPull(uplinkEntry(routesA, keyA2))
	rig.apply(newKey)
	if a := routeOf(t, rig.client.lastSet(), routesA); !a.Retained || a.KeySecret != secretOf(keyA1) {
		t.Errorf("A = retained %v, key %q, want retained with the held key", a.Retained, a.KeyName)
	}
	if entries, keys := rig.routes.Stored(); len(*entries) != 1 || (*entries)[0].AccessKey.ID != keyA1 || fmt.Sprint(keyIDs(keys)) != fmt.Sprint([]string{keyA1}) {
		t.Errorf("Stored() = %+v, %v, want A with the held key", *entries, keyIDs(keys))
	}

	rig.client.respond = nil
	rig.apply(newKey)
	if a := routeOf(t, rig.client.lastSet(), routesA); a.Retained || a.KeySecret != secretOf(keyA2) || a.KeyName != "name-a002" {
		t.Errorf("A = retained %v, key %q, want the new key", a.Retained, a.KeyName)
	}
	if rig.routes.held[keyRef{routesA, keyA1}] != nil {
		t.Error("the old key is still held")
	}
}

func TestRoutes_Restore(t *testing.T) {
	source := newRoutesRig(t)
	source.apply(uplinksPull(uplinkEntry(routesA, keyA1), uplinkEntry(routesB, keyB1)))
	entries, keys := source.routes.Stored()

	rig := newRoutesRig(t)
	rig.routes.Restore(entries, keys)
	if got := rig.client.setCount(); got != 1 {
		t.Fatalf("SetUplinks ran %d times, want once", got)
	}
	routes := rig.client.lastSet()
	for _, want := range []struct{ id, key string }{{routesA, keyA1}, {routesB, keyB1}} {
		if r := routeOf(t, routes, want.id); r.KeySecret != secretOf(want.key) {
			t.Errorf("restored %s holds a secret of %d bytes, want its key's", want.id, len(r.KeySecret))
		}
	}
	recs := rig.logs.records(t, "uplink: uplink Nodes restored")
	if len(recs) != 1 || recs[0]["level"] != "INFO" || recs[0]["entries"] != float64(2) || recs[0]["keys"] != float64(2) {
		t.Errorf("logged %v, want one Info with entries=2 keys=2", recs)
	}

	rig.apply(uplinksPull(uplinkEntry(routesA, keyA1), uplinkEntry(routesB, keyB1)))
	if got := rig.client.fetched(); len(got) != 0 {
		t.Errorf("fetched %v after the restore, want nothing", got)
	}
}

func TestRoutes_RestoreNothing(t *testing.T) {
	rig := newRoutesRig(t)
	rig.routes.Restore(nil, nil)
	if got := rig.client.setCount(); got != 0 {
		t.Errorf("SetUplinks ran %d times for nil entries, want never", got)
	}
	if text := rig.logs.String(); text != "" {
		t.Errorf("logged %q for nil entries, want nothing", text)
	}

	invalid := []api.NodeStateUplinkEntry{uplinkEntry(routesA, ""), uplinkEntry(routesA, "")}
	rig.routes.Restore(&invalid, nil)
	if got := rig.client.setCount(); got != 0 {
		t.Errorf("SetUplinks ran %d times for refused entries, want never", got)
	}
	if recs := rig.logs.records(t, "uplink: stored uplink Nodes not restored"); len(recs) != 1 || recs[0]["level"] != "WARN" {
		t.Errorf("logged %v, want one Warn", recs)
	}
	if entries, _ := rig.routes.Stored(); entries != nil {
		t.Errorf("Stored() = %v after a refused restore, want nil", *entries)
	}
}

func TestRoutes_RestoreLeavesOutAnEnvelopeThatDoesNotOpen(t *testing.T) {
	source := newRoutesRig(t)
	source.apply(uplinksPull(uplinkEntry(routesA, keyA1), uplinkEntry(routesB, keyB1)))
	entries, keys := source.routes.Stored()
	keys[0].Envelope[len(keys[0].Envelope)-1] ^= 0xff

	rig := newRoutesRig(t)
	rig.routes.Restore(entries, keys)
	if got := rig.client.lastSet(); len(got) != 1 || got[0].NodeID != routesB {
		t.Errorf("SetUplinks(%v), want B alone", routeIDs(got))
	}
	recs := rig.logs.records(t, "uplink: access key envelope does not open")
	if len(recs) != 1 || recs[0]["uplink_node_id"] != routesA || recs[0]["key_id"] != keyA1 {
		t.Errorf("logged %v, want one Warn for A's key", recs)
	}
}

// A stored list holds the retained entry beside a full pull's list.
func TestRoutes_RestoreTakesAFullListAndTheRetainedEntry(t *testing.T) {
	entries := make([]api.NodeStateUplinkEntry, api.MaxUplinks+1)
	for i := range entries {
		entries[i] = uplinkEntry(fmt.Sprintf("0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0%02x", i), "")
	}
	rig := newRoutesRig(t)
	rig.routes.Restore(&entries, nil)
	if got := rig.client.lastSet(); len(got) != api.MaxUplinks+1 {
		t.Errorf("restored %d routes, want %d", len(got), api.MaxUplinks+1)
	}
}

func nodeIDs(entries []api.NodeStateUplinkEntry) []string {
	var out []string
	for _, e := range entries {
		out = append(out, e.NodeID)
	}
	return out
}

func keyIDs(keys []SealedAccessKey) []string {
	var out []string
	for _, k := range keys {
		out = append(out, k.KeyID)
	}
	return out
}
