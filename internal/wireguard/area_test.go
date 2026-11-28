package wireguard

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/reconcile"
)

// ---------------------------------------------------------------------------
// Area routes: validation and assignment
// ---------------------------------------------------------------------------

// The messages of the lines setAreaRoutes logs.
const (
	areaAssignedMsg      = "wireguard: area route assigned"
	areaMovedMsg         = "wireguard: area route moved"
	areaReleasedMsg      = "wireguard: area route released"
	areaRouteSkippedMsg  = "wireguard: area route not programmed"
	areaPrefixSkippedMsg = "wireguard: area prefix not programmed"
)

// areaLines are the lines setAreaRoutes logs.
var areaLines = []string{areaAssignedMsg, areaMovedMsg, areaReleasedMsg, areaRouteSkippedMsg, areaPrefixSkippedMsg}

// areaEntry returns a routes entry of an area block for the Area areaID with
// prefixes and via.
func areaEntry(areaID string, prefixes []string, via ...string) api.NodeStateAreaRoute {
	return api.NodeStateAreaRoute{AreaID: areaID, Prefixes: prefixes, Via: via}
}

// areaBlock returns the area block of a node of the Area area-home that is no
// border Node, with routes.
func areaBlock(routes ...api.NodeStateAreaRoute) *api.NodeStateArea {
	return &api.NodeStateArea{ID: "area-home", Routes: routes}
}

// pullArea runs the handler on a pull whose peers are peers, whose
// shared_subnets block is shared and whose area block is area, with diff as
// the reconciler computed it.
func (h *sharedHarness) pullArea(peers []api.SnapshotPeer, shared []api.NodeStateSharedSubnet, area *api.NodeStateArea, diff reconcile.StateDiff) error {
	desired := &api.NodeStateSnapshot{Peers: peers, SharedSubnets: shared, Area: area}
	return h.handler(context.Background(), desired, diff)
}

// mustPullArea is pullArea for a run that must succeed.
func (h *sharedHarness) mustPullArea(peers []api.SnapshotPeer, shared []api.NodeStateSharedSubnet, area *api.NodeStateArea, diff reconcile.StateDiff) {
	h.t.Helper()
	if err := h.pullArea(peers, shared, area, diff); err != nil {
		h.t.Fatalf("handler: %v", err)
	}
}

// areaRecord returns a copy of what the manager records for the route of
// areaID, and false when it holds no such route.
func (h *sharedHarness) areaRecord(areaID string) (areaRoute, bool) {
	h.mgr.mu.Lock()
	defer h.mgr.mu.Unlock()
	r, ok := h.mgr.area[areaID]
	if !ok {
		return areaRoute{}, false
	}
	c := *r
	c.prefixes = slices.Clone(r.prefixes)
	c.via = slices.Clone(r.via)
	return c, true
}

// requireAreaHolder fails the test unless the holder of the route of areaID
// is want, "" for a route the manager does not hold.
func (h *sharedHarness) requireAreaHolder(areaID, want string) {
	h.t.Helper()
	r, _ := h.areaRecord(areaID)
	if r.holder != want {
		h.t.Errorf("holder of area route %s = %q, want %q", areaID, r.holder, want)
	}
}

// requireNoAreaRoute fails the test unless the manager holds no Area route
// and no Area prefix.
func (h *sharedHarness) requireNoAreaRoute(when string) {
	h.t.Helper()
	h.mgr.mu.Lock()
	defer h.mgr.mu.Unlock()
	if len(h.mgr.area) != 0 || len(h.mgr.areaPrefix) != 0 {
		h.t.Errorf("%s: Area routes %v and prefixes %v, want none", when, slices.Sorted(maps.Keys(h.mgr.area)), h.mgr.areaPrefix)
	}
}

// requireNoAreaLine fails the test unless no line of areaLines was logged
// since the last reset.
func (h *sharedHarness) requireNoAreaLine(when string) {
	h.t.Helper()
	for _, msg := range areaLines {
		if lines := logLines(h.logs.String(), msg); len(lines) > 0 {
			h.t.Errorf("%s logged %q:\n%s", when, msg, strings.Join(lines, "\n"))
		}
	}
}

// TestSetAreaRoutes_NilAndEmptyBlockHoldNoRoute proves "setAreaRoutes with a
// nil block and with an empty routes holds no route, logs nothing on a
// manager that held none, and logs wireguard: area route released for each
// route it held". The two held routes are released in area_id order, though
// the pull listed them the other way round, and their holders are written
// without the prefixes.
func TestSetAreaRoutes_NilAndEmptyBlockHoldNoRoute(t *testing.T) {
	for name, area := range map[string]*api.NodeStateArea{
		"nil":          nil,
		"empty routes": {ID: "area-home", Border: true, Routes: []api.NodeStateAreaRoute{}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newSharedHarness(t)
			peers := []api.SnapshotPeer{bridgeA(), bridgeB()}
			h.mustPullArea(peers, nil, area, reconcile.StateDiff{PeersToAdd: peers})
			h.requireNoAreaRoute("a first pull")
			h.requireNoAreaLine("a manager that held no route")
			h.requireWrites("add peer-a [10.99.0.2/32]", "add peer-b [10.99.0.3/32]")

			h.mustPullArea(peers, nil, areaBlock(
				areaEntry("area-y", []string{"10.62.0.0/16"}, "peer-b"),
				areaEntry("area-x", []string{"10.61.0.0/16"}, "peer-a"),
			), reconcile.StateDiff{})
			h.requireAreaHolder("area-x", "peer-a")
			h.requireAreaHolder("area-y", "peer-b")

			h.reset()
			h.mustPullArea(peers, nil, area, reconcile.StateDiff{})
			h.requireNoAreaRoute("after the routes were released")
			out := h.logs.String()
			requireLogLine(t, out, areaReleasedMsg, "level=INFO", "component=wireguard", "area_id=area-x", "border=peer-a")
			requireLogLine(t, out, areaReleasedMsg, "level=INFO", "component=wireguard", "area_id=area-y", "border=peer-b")
			lines := logLines(out, areaReleasedMsg)
			if len(lines) != 2 || !strings.Contains(lines[0], "area_id=area-x") {
				t.Errorf("released lines = %q, want area-x and then area-y", lines)
			}
			h.requireWrites("add peer-a [10.99.0.2/32]", "add peer-b [10.99.0.3/32]")

			h.reset()
			h.mustPullArea(peers, nil, area, reconcile.StateDiff{})
			h.requireNoAreaLine("a pull that releases nothing")
			h.requireWrites()
		})
	}
}

// TestAreaRoutes_NilDesiredKeepsTheRoutes proves that a handler run with a
// nil desired, which carries no pull, keeps the Area routes and writes
// nothing, while a desired whose area is nil releases them.
func TestAreaRoutes_NilDesiredKeepsTheRoutes(t *testing.T) {
	h := newSharedHarness(t)
	peers := []api.SnapshotPeer{bridgeA(), bridgeB()}
	h.mustPullArea(peers, nil, areaBlock(areaEntry("area-x", []string{"10.61.0.0/16"}, "peer-a", "peer-b")),
		reconcile.StateDiff{PeersToAdd: peers})

	h.reset()
	if err := h.handler(context.Background(), nil, reconcile.StateDiff{}); err != nil {
		t.Fatalf("handler with a nil desired: %v", err)
	}
	if n := callCount(&h.ctrl.mockController); n != 0 {
		t.Errorf("calls with a nil desired = %d, want none", n)
	}
	h.requireNoAreaLine("a nil desired")
	h.requireAreaHolder("area-x", "peer-a")

	h.mustPullArea(peers, nil, nil, reconcile.StateDiff{})
	h.requireNoAreaRoute("a desired whose area is nil")
}

// TestAreaRoutes_RouteGoesOnTheFirstViaEntry proves "a route with two
// prefixes and via of two peers is assigned to the first entry, the handler
// writes that peer with its mesh /32, its routed subnets, the shared subnets
// it holds and the two prefixes in that order, and the other peer without
// them". The pull lists the prefixes out of order, and the write sorts them.
func TestAreaRoutes_RouteGoesOnTheFirstViaEntry(t *testing.T) {
	h := newSharedHarness(t)
	h.mgr.now = func() time.Time { return selectionStart }
	peers := []api.SnapshotPeer{bridgeA("10.50.0.0/16"), bridgeB()}

	h.mustPullArea(peers,
		entries(sharedEntry(sharedSubnet10_20, "peer-a", "peer-b")),
		areaBlock(areaEntry("area-x", []string{"10.99.0.9/32", "10.61.0.0/16"}, "peer-a", "peer-b")),
		reconcile.StateDiff{PeersToAdd: peers})

	h.requireWrites(
		"add peer-a [10.99.0.2/32 10.50.0.0/16 10.20.0.0/16 10.61.0.0/16 10.99.0.9/32]",
		"add peer-b [10.99.0.3/32]",
	)
	requireLogLine(t, h.logs.String(), areaAssignedMsg,
		"level=INFO", "component=wireguard", "area_id=area-x", "border=peer-a", "prefixes=2", "via=2")
	h.requireAreaHolder("area-x", "peer-a")
	r, _ := h.areaRecord("area-x")
	if want := []string{"10.61.0.0/16", "10.99.0.9/32"}; !slices.Equal(r.prefixes, want) {
		t.Errorf("prefixes of the route = %v, want %v", r.prefixes, want)
	}
	if want := []string{"peer-a", "peer-b"}; !slices.Equal(r.via, want) {
		t.Errorf("via of the route = %v, want %v", r.via, want)
	}
	if !r.since.Equal(selectionStart) {
		t.Errorf("since of a new route = %v, want the time of the call, %v", r.since, selectionStart)
	}

	// The same pull again writes nothing.
	h.reset()
	h.mustPullArea(peers,
		entries(sharedEntry(sharedSubnet10_20, "peer-a", "peer-b")),
		areaBlock(areaEntry("area-x", []string{"10.99.0.9/32", "10.61.0.0/16"}, "peer-a", "peer-b")),
		reconcile.StateDiff{})
	h.requireWrites()
	h.requireNoAreaLine("the same pull again")
}

// TestSetAreaRoutes_SkippedRoutes proves "the skip reasons duplicate, no_via
// and no_prefix for a route, each with its Warn line, and that via keeps the
// first eight usable entries after unknown and repeated ids are dropped". A
// route skipped for no_via still makes a later route of its area_id a
// duplicate, and a skipped route's prefixes stay off every peer.
func TestSetAreaRoutes_SkippedRoutes(t *testing.T) {
	t.Run("reasons", func(t *testing.T) {
		h := newSharedHarness(t)
		peers := []api.SnapshotPeer{bridgeA(), bridgeB()}
		h.mustPullArea(peers, nil, areaBlock(
			areaEntry("area-x", []string{"10.61.0.0/16"}, "peer-a"),
			areaEntry("area-x", []string{"10.62.0.0/16"}, "peer-b"),
			areaEntry("area-y", []string{"10.63.0.0/16"}),
			areaEntry("area-z", []string{"10.64.0.0/16"}, "peer-gone", "peer-unknown", "peer-gone"),
			areaEntry("area-z", []string{"10.65.0.0/16"}, "peer-b"),
			areaEntry("area-w", []string{"fd00::/64", "10.99.0.2/32"}, "peer-b"),
			areaEntry("area-v", nil, "peer-b"),
		), reconcile.StateDiff{PeersToAdd: peers})

		out := h.logs.String()
		for _, skip := range []struct{ areaID, reason string }{
			{"area-x", "duplicate"},
			{"area-y", "no_via"},
			{"area-z", "no_via"},
			{"area-z", "duplicate"},
			{"area-w", "no_prefix"},
			{"area-v", "no_prefix"},
		} {
			requireLogLine(t, out, areaRouteSkippedMsg,
				"level=WARN", "component=wireguard", "area_id="+skip.areaID, "reason="+skip.reason)
		}
		if n := len(logLines(out, areaRouteSkippedMsg)); n != 6 {
			t.Errorf("route not programmed lines = %d, want 6:\n%s", n, out)
		}
		if n := len(logLines(out, areaAssignedMsg)); n != 1 {
			t.Errorf("assigned lines = %d, want 1 for the first area-x route:\n%s", n, out)
		}
		h.requireWrites(
			"add peer-a [10.99.0.2/32 10.61.0.0/16]",
			"add peer-b [10.99.0.3/32]",
		)
		h.mgr.mu.Lock()
		held := slices.Sorted(maps.Keys(h.mgr.area))
		prefixes := maps.Clone(h.mgr.areaPrefix)
		h.mgr.mu.Unlock()
		if want := []string{"area-x"}; !slices.Equal(held, want) {
			t.Errorf("Area routes = %v, want %v", held, want)
		}
		if want := map[string]string{"10.61.0.0/16": "area-x"}; !maps.Equal(prefixes, want) {
			t.Errorf("areaPrefix = %v, want %v", prefixes, want)
		}
	})

	t.Run("the first eight usable via entries", func(t *testing.T) {
		h := newSharedHarness(t)
		var peers []api.SnapshotPeer
		var ids []string
		for i := range 10 {
			id := fmt.Sprintf("peer-%d", i)
			ids = append(ids, id)
			peers = append(peers, routedPeer(id, fmt.Sprintf("10.99.0.%d", 10+i), byte(0x10+i)))
		}
		padded := append([]string{"peer-gone", ids[0], ids[0], "peer-unknown"}, ids[1:]...)

		h.mustPullArea(peers, nil, areaBlock(
			areaEntry("area-x", []string{"10.61.0.0/16"}, ids...),
			areaEntry("area-y", []string{"10.62.0.0/16"}, padded...),
		), reconcile.StateDiff{PeersToAdd: peers})

		for _, id := range []string{"area-x", "area-y"} {
			r, ok := h.areaRecord(id)
			if !ok {
				t.Fatalf("no Area route %s", id)
			}
			if want := ids[:api.MaxAreaRouteVia]; !slices.Equal(r.via, want) {
				t.Errorf("via of %s = %v, want %v", id, r.via, want)
			}
			if r.holder != ids[0] {
				t.Errorf("holder of %s = %q, want %q", id, r.holder, ids[0])
			}
		}
		requireLogLine(t, h.logs.String(), areaAssignedMsg, "area_id=area-y", "border=peer-0", "prefixes=1", "via=8")
	})
}

// TestCheckAreaPrefix_Reasons proves "the skip reasons invalid (an IPv6
// prefix, host bits set, an empty string), wider_than_mesh (0.0.0.0/0 and a
// prefix one bit shorter than the mesh), inside_local_network, peer_address
// and duplicate (against a shared subnet, a peer's routed subnet and an
// earlier Area prefix) for a prefix, and that a host prefix and a range
// inside the mesh are accepted". Each skipped prefix logs its Warn line with
// the prefix as the pull carried it, and the accepted ones land on A sorted.
func TestCheckAreaPrefix_Reasons(t *testing.T) {
	h := newSharedHarness(t)
	h.mgr.SetLocalPrefixes(func() ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, nil
	})
	peers := []api.SnapshotPeer{bridgeA("10.50.0.0/16"), bridgeB(), bridgeC("10.40.0.1/16")}

	h.mustPullArea(peers,
		entries(sharedEntry(sharedSubnet10_20, "peer-b")),
		areaBlock(
			areaEntry("area-x", []string{
				"fd00::/64",
				"10.61.0.1/16",
				"",
				"0.0.0.0/0",
				"10.99.0.0/23",
				"192.168.1.128/25",
				"10.99.0.3/32",
				sharedSubnet10_20,
				"10.50.0.0/16",
				"10.99.0.64/26",
				"10.61.0.0/16",
				"10.99.0.9/32",
				"10.40.0.0/16",
			}, "peer-a"),
			areaEntry("area-y", []string{"10.61.0.0/16", "10.62.0.0/16"}, "peer-c"),
		),
		reconcile.StateDiff{PeersToAdd: peers})

	out := h.logs.String()
	for _, skip := range []struct{ areaID, prefix, reason string }{
		{"area-x", "fd00::/64", "invalid"},
		{"area-x", "10.61.0.1/16", "invalid"},
		{"area-x", `""`, "invalid"},
		{"area-x", "0.0.0.0/0", "wider_than_mesh"},
		{"area-x", "10.99.0.0/23", "wider_than_mesh"},
		{"area-x", "192.168.1.128/25", "inside_local_network"},
		{"area-x", "10.99.0.3/32", "peer_address"},
		{"area-x", sharedSubnet10_20, "duplicate"},
		{"area-x", "10.50.0.0/16", "duplicate"},
		{"area-y", "10.61.0.0/16", "duplicate"},
	} {
		requireLogLine(t, out, areaPrefixSkippedMsg,
			"level=WARN", "component=wireguard", "area_id="+skip.areaID, "prefix="+skip.prefix, "reason="+skip.reason)
	}
	if n := len(logLines(out, areaPrefixSkippedMsg)); n != 10 {
		t.Errorf("prefix not programmed lines = %d, want 10:\n%s", n, out)
	}
	if lines := logLines(out, areaRouteSkippedMsg); len(lines) > 0 {
		t.Errorf("a route with an accepted prefix was skipped:\n%s", strings.Join(lines, "\n"))
	}
	requireLogLine(t, out, areaAssignedMsg, "area_id=area-x", "border=peer-a", "prefixes=4", "via=1")

	// C's 10.40.0.1/16 has host bits set, so it is no subnet of C and leaves
	// 10.40.0.0/16 to the route: the parsed entry is compared as it is, the
	// way routedSubnetsLocked compares an entry with the shared subnets.
	h.requireWrites(
		"add peer-a [10.99.0.2/32 10.50.0.0/16 10.40.0.0/16 10.61.0.0/16 10.99.0.9/32 10.99.0.64/26]",
		"add peer-b [10.99.0.3/32 10.20.0.0/16]",
		"add peer-c [10.99.0.4/32 10.62.0.0/16]",
	)
	if got, want := routeCalls(&h.ctrl.mockController), []string{
		"AddRoute 10.20.0.0/16 plexd0",
		"AddRoute 10.40.0.0/16 plexd0",
		"AddRoute 10.50.0.0/16 plexd0",
		"AddRoute 10.61.0.0/16 plexd0",
		"AddRoute 10.62.0.0/16 plexd0",
	}; !slices.Equal(got, want) {
		t.Errorf("route calls = %v, want %v", got, want)
	}
}

// TestSetAreaRoutes_HolderRules proves "the holder is the recorded one while
// via lists it, the first connected entry when it left via, and the first
// entry when none is connected". A new route takes the first connected entry
// over the first entry, too.
func TestSetAreaRoutes_HolderRules(t *testing.T) {
	setup := func(t *testing.T) (*sharedHarness, []api.SnapshotPeer) {
		t.Helper()
		h := newSharedHarness(t)
		peers := []api.SnapshotPeer{bridgeA(), bridgeB(), bridgeC()}
		h.mustPullArea(peers, nil, nil, reconcile.StateDiff{PeersToAdd: peers})
		return h, peers
	}
	connect := func(h *sharedHarness, ids ...string) {
		h.mgr.mu.Lock()
		defer h.mgr.mu.Unlock()
		for _, id := range ids {
			h.mgr.dial[id].connected = true
		}
	}
	route := func(via ...string) *api.NodeStateArea {
		return areaBlock(areaEntry("area-x", []string{"10.61.0.0/16"}, via...))
	}

	t.Run("the recorded holder while via lists it", func(t *testing.T) {
		h, peers := setup(t)
		h.mustPullArea(peers, nil, route("peer-a", "peer-b"), reconcile.StateDiff{})
		h.requireAreaHolder("area-x", "peer-a")
		since := func() time.Time { r, _ := h.areaRecord("area-x"); return r.since }()
		connect(h, "peer-b")

		h.reset()
		h.mustPullArea(peers, nil, route("peer-b", "peer-a"), reconcile.StateDiff{})
		h.requireAreaHolder("area-x", "peer-a")
		h.requireWrites()
		h.requireNoAreaLine("via reordered around the holder")
		if r, _ := h.areaRecord("area-x"); !r.since.Equal(since) {
			t.Errorf("since of a kept holder = %v, want %v", r.since, since)
		}
	})

	t.Run("the first connected entry when the holder left via", func(t *testing.T) {
		h, peers := setup(t)
		h.mustPullArea(peers, nil, route("peer-a", "peer-b", "peer-c"), reconcile.StateDiff{})
		h.requireAreaHolder("area-x", "peer-a")
		connect(h, "peer-c")

		h.reset()
		h.mustPullArea(peers, nil, route("peer-b", "peer-c"), reconcile.StateDiff{})
		h.requireAreaHolder("area-x", "peer-c")
		requireLogLine(t, h.logs.String(), areaMovedMsg,
			"level=INFO", "component=wireguard", "area_id=area-x", "from=peer-a", "to=peer-c", "reason=pull")
		h.requireWrites(
			"add peer-c [10.99.0.4/32 10.61.0.0/16]",
			"add peer-a [10.99.0.2/32]",
		)
	})

	t.Run("the first entry when none is connected", func(t *testing.T) {
		h, peers := setup(t)
		h.mustPullArea(peers, nil, route("peer-a", "peer-b", "peer-c"), reconcile.StateDiff{})
		h.requireAreaHolder("area-x", "peer-a")

		h.reset()
		h.mustPullArea(peers, nil, route("peer-b", "peer-c"), reconcile.StateDiff{})
		h.requireAreaHolder("area-x", "peer-b")
		requireLogLine(t, h.logs.String(), areaMovedMsg, "area_id=area-x", "from=peer-a", "to=peer-b", "reason=pull")
	})

	t.Run("a new route on the first connected entry", func(t *testing.T) {
		h, peers := setup(t)
		connect(h, "peer-b")
		h.mustPullArea(peers, nil, route("peer-a", "peer-b"), reconcile.StateDiff{})
		h.requireAreaHolder("area-x", "peer-b")
		requireLogLine(t, h.logs.String(), areaAssignedMsg, "area_id=area-x", "border=peer-b")
	})
}

// TestAreaRoutes_MovedPrefixGoesOnTheGainingPeerFirst proves "a pull that
// moves a prefix from one route to another writes the gaining peer before
// the losing one, and a peer whose write failed keeps its record and is
// written again on the next run". 10.62.0.0/16 moves from the route on A to
// the route on B; B is written first although A sorts before it, so the
// device never holds the prefix on no peer, and the route stays.
func TestAreaRoutes_MovedPrefixGoesOnTheGainingPeerFirst(t *testing.T) {
	before := areaBlock(
		areaEntry("area-x", []string{"10.61.0.0/16", "10.62.0.0/16"}, "peer-a"),
		areaEntry("area-y", []string{"10.70.0.0/16"}, "peer-b"),
	)
	after := areaBlock(
		areaEntry("area-x", []string{"10.61.0.0/16"}, "peer-a"),
		areaEntry("area-y", []string{"10.62.0.0/16", "10.70.0.0/16"}, "peer-b"),
	)

	t.Run("written in order", func(t *testing.T) {
		h := newSharedHarness(t)
		peers := []api.SnapshotPeer{bridgeA(), bridgeB()}
		h.mustPullArea(peers, nil, before, reconcile.StateDiff{PeersToAdd: peers})

		h.reset()
		h.mustPullArea(peers, nil, after, reconcile.StateDiff{})
		h.requireWrites(
			"add peer-b [10.99.0.3/32 10.62.0.0/16 10.70.0.0/16]",
			"add peer-a [10.99.0.2/32 10.61.0.0/16]",
		)
		if got := routeCalls(&h.ctrl.mockController); len(got) != 0 {
			t.Errorf("route calls = %v, want none: the union of the routed subnets is unchanged", got)
		}
	})

	t.Run("a failed write is tried again", func(t *testing.T) {
		h, kc := newKeyFailHarness(t)
		peers := []api.SnapshotPeer{bridgeA(), bridgeB()}
		h.mustPullArea(peers, nil, before, reconcile.StateDiff{PeersToAdd: peers})

		addErr := errors.New("netlink: device busy")
		kc.setFail(0x0b, addErr)
		h.reset()
		err := h.pullArea(peers, nil, after, reconcile.StateDiff{})
		if !errors.Is(err, addErr) {
			t.Fatalf("handler = %v, want it to wrap %v", err, addErr)
		}
		if want := "wireguard: write routed subnets of peer peer-b: "; !strings.Contains(err.Error(), want) {
			t.Errorf("handler error = %q, want it to contain %q", err, want)
		}
		h.requireWrites("add peer-b [10.99.0.3/32 10.62.0.0/16 10.70.0.0/16]")
		h.mgr.mu.Lock()
		a, b := h.mgr.dial["peer-a"].peer, h.mgr.dial["peer-b"].peer
		h.mgr.mu.Unlock()
		if want := []string{"10.70.0.0/16"}; !slices.Equal(b.RoutedSubnets, want) {
			t.Errorf("record of B after its failed write = %v, want %v", b.RoutedSubnets, want)
		}
		if want := []string{"10.61.0.0/16", "10.62.0.0/16"}; !slices.Equal(a.RoutedSubnets, want) {
			t.Errorf("record of A = %v, want %v: A keeps the prefix until B has it", a.RoutedSubnets, want)
		}

		kc.setFail(0x0b, nil)
		h.reset()
		h.mustPullArea(peers, nil, after, reconcile.StateDiff{})
		h.requireWrites(
			"add peer-b [10.99.0.3/32 10.62.0.0/16 10.70.0.0/16]",
			"add peer-a [10.99.0.2/32 10.61.0.0/16]",
		)
	})
}

// TestAreaRoutes_FailedUpdateOrAddIsLeftOutOfTheWrites proves "an UpdatePeer
// or AddPeer error is returned joined by the handler and the failed peer is
// left out of the writes of that run". A holds the route; its update or add
// fails on the device, and the shared subnet writes do not write it again
// with the prefix. The run applied again writes it once.
func TestAreaRoutes_FailedUpdateOrAddIsLeftOutOfTheWrites(t *testing.T) {
	for _, tt := range []struct {
		name string
		diff func(a api.SnapshotPeer) reconcile.StateDiff
		line string
	}{
		{"update", func(a api.SnapshotPeer) reconcile.StateDiff {
			return reconcile.StateDiff{PeersToUpdate: []api.SnapshotPeer{a}}
		}, "reconcile: update peer failed"},
		{"add", func(a api.SnapshotPeer) reconcile.StateDiff {
			return reconcile.StateDiff{PeersToAdd: []api.SnapshotPeer{a}}
		}, "reconcile: add peer failed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h, kc := newKeyFailHarness(t)
			first := []api.SnapshotPeer{bridgeA(), bridgeB()}
			h.mustPullArea(first, nil, nil, reconcile.StateDiff{PeersToAdd: first})

			a := bridgeA("10.50.0.0/16")
			peers := []api.SnapshotPeer{a, bridgeB()}
			area := areaBlock(areaEntry("area-x", []string{"10.61.0.0/16"}, "peer-a", "peer-b"))
			addErr := errors.New("netlink: device busy")
			kc.setFail(0x0a, addErr)
			h.reset()

			err := h.pullArea(peers, nil, area, tt.diff(a))
			if !errors.Is(err, addErr) {
				t.Fatalf("handler = %v, want it to wrap %v", err, addErr)
			}
			requireLogLine(t, h.logs.String(), tt.line, "level=ERROR", "component=wireguard", "peer_id=peer-a")
			h.requireWrites("add peer-a [10.99.0.2/32 10.50.0.0/16 10.61.0.0/16]")
			h.requireAreaHolder("area-x", "peer-a")
			h.mgr.mu.Lock()
			recorded := h.mgr.dial["peer-a"].peer.RoutedSubnets
			h.mgr.mu.Unlock()
			if recorded != nil {
				t.Errorf("record of A after its failed write = %v, want it as it was", recorded)
			}

			kc.setFail(0x0a, nil)
			h.reset()
			h.mustPullArea(peers, nil, area, tt.diff(a))
			h.requireWrites("add peer-a [10.99.0.2/32 10.50.0.0/16 10.61.0.0/16]")
		})
	}
}

// TestSyncSharedSubnets_KeepsAnAreaPrefixUntilTheNewHolderHasIt: a pull
// moves the route from A to C, a peer it adds, and C's add fails, so the
// manager tracks no C. A is not written without the prefix, as for a shared
// subnet whose holder is untracked, so the device still carries it on A and
// its route stays. The next run, which the reconciler makes with the same
// add, adds C with it; the first round writes C again, because A's record
// still lists the prefix C holds, and the second writes A without it.
func TestSyncSharedSubnets_KeepsAnAreaPrefixUntilTheNewHolderHasIt(t *testing.T) {
	h, kc := newKeyFailHarness(t)
	first := []api.SnapshotPeer{bridgeA(), bridgeB()}
	h.mustPullArea(first, nil, areaBlock(areaEntry("area-x", []string{"10.61.0.0/16"}, "peer-a")),
		reconcile.StateDiff{PeersToAdd: first})

	c := bridgeC()
	peers := []api.SnapshotPeer{bridgeA(), bridgeB(), c}
	area := areaBlock(areaEntry("area-x", []string{"10.61.0.0/16"}, "peer-c", "peer-b"))
	addErr := errors.New("netlink: device busy")
	kc.setFail(0x0c, addErr)
	h.reset()
	if err := h.pullArea(peers, nil, area, reconcile.StateDiff{PeersToAdd: []api.SnapshotPeer{c}}); !errors.Is(err, addErr) {
		t.Fatalf("handler = %v, want it to wrap %v", err, addErr)
	}
	h.requireAreaHolder("area-x", "peer-c")
	h.requireWrites("add peer-c [10.99.0.4/32 10.61.0.0/16]")
	if calls := routeCalls(&h.ctrl.mockController); slices.Contains(calls, "RemoveRoute 10.61.0.0/16 plexd0") {
		t.Errorf("route calls = %v, want the route kept while peer-a carries the prefix", calls)
	}

	kc.setFail(0x0c, nil)
	h.reset()
	h.mustPullArea(peers, nil, area, reconcile.StateDiff{PeersToAdd: []api.SnapshotPeer{c}})
	h.requireWrites(
		"add peer-c [10.99.0.4/32 10.61.0.0/16]",
		"add peer-c [10.99.0.4/32 10.61.0.0/16]",
		"add peer-a [10.99.0.2/32]",
	)
}

// TestSyncSharedSubnets_NarrowsARecordOfAnAreaPrefixThePullNoLongerLists:
// the pull drops the holder A, and its removal fails, so A stays on the
// device and in the manager. The step writes the new holder B with the
// prefix and then A without it, as it narrows the record of a shared
// subnet's former holder.
func TestSyncSharedSubnets_NarrowsARecordOfAnAreaPrefixThePullNoLongerLists(t *testing.T) {
	h := newSharedHarness(t)
	peers := []api.SnapshotPeer{bridgeA(), bridgeB()}
	h.mustPullArea(peers, nil, areaBlock(areaEntry("area-x", []string{"10.61.0.0/16"}, "peer-a", "peer-b")),
		reconcile.StateDiff{PeersToAdd: peers})

	removeErr := errors.New("netlink: device busy")
	h.ctrl.mu.Lock()
	h.ctrl.removePeerErr = removeErr
	h.ctrl.mu.Unlock()
	h.reset()
	err := h.pullArea([]api.SnapshotPeer{bridgeB()}, nil,
		areaBlock(areaEntry("area-x", []string{"10.61.0.0/16"}, "peer-a", "peer-b")),
		reconcile.StateDiff{PeersToRemove: []string{"peer-a"}})
	if !errors.Is(err, removeErr) {
		t.Fatalf("handler = %v, want it to wrap %v", err, removeErr)
	}
	requireLogLine(t, h.logs.String(), areaMovedMsg, "area_id=area-x", "from=peer-a", "to=peer-b", "reason=pull")
	h.requireWrites(
		"remove peer-a",
		"add peer-b [10.99.0.3/32 10.61.0.0/16]",
		"add peer-a [10.99.0.2/32]",
	)
}

// TestSyncSharedSubnets_RewritesTheHolderOfAnAreaPrefixAnotherRecordLists
// plants the records a move between snapshotPeer and UpdatePeer leaves: the
// route went to B, and A was written back with the prefix, so the device
// gave it to A. The first round writes B again, though its record lists the
// prefix, and the second writes A without it. A second run writes nothing.
func TestSyncSharedSubnets_RewritesTheHolderOfAnAreaPrefixAnotherRecordLists(t *testing.T) {
	h := newSharedHarness(t)
	peers := []api.SnapshotPeer{bridgeA(), bridgeB()}
	h.mustPullArea(peers, nil, areaBlock(areaEntry("area-x", []string{"10.61.0.0/16"}, "peer-a", "peer-b")),
		reconcile.StateDiff{PeersToAdd: peers})

	h.mgr.mu.Lock()
	h.mgr.area["area-x"].holder = "peer-b"
	b := h.mgr.dial["peer-b"]
	b.peer.RoutedSubnets = []string{"10.61.0.0/16"}
	b.peer.AllowedIPs = []string{"10.99.0.3/32", "10.61.0.0/16"}
	h.mgr.mu.Unlock()

	h.reset()
	if err := h.mgr.syncSharedSubnets(peers, testMesh, nil); err != nil {
		t.Fatalf("syncSharedSubnets: %v", err)
	}
	h.requireWrites(
		"add peer-b [10.99.0.3/32 10.61.0.0/16]",
		"add peer-a [10.99.0.2/32]",
	)

	h.reset()
	if err := h.mgr.syncSharedSubnets(peers, testMesh, nil); err != nil {
		t.Fatalf("syncSharedSubnets again: %v", err)
	}
	h.requireWrites()
}

// TestAreaRoutes_RoutesOnlyThePrefixesOutsideTheMesh proves "wantedPeerRoutes
// holds a site subnet of an Area route and no prefix inside the mesh prefix,
// and releasing the route removes the site subnet's route". The route holds
// a site subnet, the host prefix of a node of another Area and the range of
// another Area inside testMesh.
func TestAreaRoutes_RoutesOnlyThePrefixesOutsideTheMesh(t *testing.T) {
	h := newSharedHarness(t)
	peers := []api.SnapshotPeer{bridgeA("10.50.0.0/16"), bridgeB()}
	h.mustPullArea(peers, nil,
		areaBlock(areaEntry("area-x", []string{"10.61.0.0/16", "10.99.0.9/32", "10.99.0.64/26"}, "peer-a")),
		reconcile.StateDiff{PeersToAdd: peers})

	h.requireWrites(
		"add peer-a [10.99.0.2/32 10.50.0.0/16 10.61.0.0/16 10.99.0.9/32 10.99.0.64/26]",
		"add peer-b [10.99.0.3/32]",
	)
	if got, want := slices.Sorted(maps.Keys(h.mgr.wantedPeerRoutes())), []string{"10.50.0.0/16", "10.61.0.0/16"}; !slices.Equal(got, want) {
		t.Errorf("wantedPeerRoutes() = %v, want %v", got, want)
	}
	if got, want := routeCalls(&h.ctrl.mockController), []string{"AddRoute 10.50.0.0/16 plexd0", "AddRoute 10.61.0.0/16 plexd0"}; !slices.Equal(got, want) {
		t.Errorf("route calls = %v, want %v", got, want)
	}

	h.reset()
	h.mustPullArea(peers, nil, nil, reconcile.StateDiff{})
	h.requireWrites("add peer-a [10.99.0.2/32 10.50.0.0/16]")
	if got, want := routeCalls(&h.ctrl.mockController), []string{"RemoveRoute 10.61.0.0/16 plexd0"}; !slices.Equal(got, want) {
		t.Errorf("route calls after the release = %v, want %v", got, want)
	}
	if got, want := slices.Sorted(maps.Keys(h.mgr.wantedPeerRoutes())), []string{"10.50.0.0/16"}; !slices.Equal(got, want) {
		t.Errorf("wantedPeerRoutes() after the release = %v, want %v", got, want)
	}
}

// TestWantedPeerRoutes_LeavesOutTheMesh pins the rule of wantedPeerRoutes on
// the records alone: a subnet the mesh prefix contains, the mesh prefix
// itself included, is left out, and an entry that does not parse, a subnet
// that only overlaps the mesh, and every subnet of a manager without a mesh
// prefix are kept.
func TestWantedPeerRoutes_LeavesOutTheMesh(t *testing.T) {
	record := []string{"10.99.0.9/32", "10.99.0.0/24", "10.99.0.64/26", "10.98.0.0/15", "10.61.0.0/16", "not-a-prefix"}
	for _, tt := range []struct {
		name string
		mesh netip.Prefix
		want []string
	}{
		{"mesh prefix", testMesh, []string{"10.61.0.0/16", "10.98.0.0/15", "not-a-prefix"}},
		{"no mesh prefix", netip.Prefix{}, slices.Sorted(slices.Values(record))},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mgr := NewManager(&mockController{}, Config{}, discardLogger())
			mgr.meshPrefix = tt.mesh
			mgr.dial["peer-a"] = &dialState{peer: api.Peer{ID: "peer-a", RoutedSubnets: record}}
			if got := slices.Sorted(maps.Keys(mgr.wantedPeerRoutes())); !slices.Equal(got, tt.want) {
				t.Errorf("wantedPeerRoutes() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestAreaRoutes_MeshPeerStatsNameNoAreaPrefix proves
// "MeshPeerStat.SharedSubnets of a peer that holds Area prefixes lists none
// of them": A holds a shared subnet and an Area route, B an Area route alone.
func TestAreaRoutes_MeshPeerStatsNameNoAreaPrefix(t *testing.T) {
	h := newSharedHarness(t)
	peers := []api.SnapshotPeer{bridgeA(), bridgeB()}
	keyA, _ := testKey(0x0a)
	keyB, _ := testKey(0x0b)
	h.ctrl.stats = []PeerStat{{PublicKey: keyA}, {PublicKey: keyB}}

	h.mustPullArea(peers,
		entries(sharedEntry(sharedSubnet10_20, "peer-a")),
		areaBlock(
			areaEntry("area-x", []string{"10.61.0.0/16", "10.99.0.9/32"}, "peer-a"),
			areaEntry("area-y", []string{"10.62.0.0/16"}, "peer-b"),
		),
		reconcile.StateDiff{PeersToAdd: peers})

	stats, err := h.mgr.MeshPeerStats()
	if err != nil {
		t.Fatalf("MeshPeerStats: %v", err)
	}
	if len(stats) != 2 {
		t.Fatalf("MeshPeerStats() = %+v, want the two peers", stats)
	}
	for _, s := range stats {
		var want []string
		if s.NodeID == "peer-a" {
			want = []string{sharedSubnet10_20}
		}
		if !slices.Equal(s.SharedSubnets, want) || (want == nil) != (s.SharedSubnets == nil) {
			t.Errorf("SharedSubnets of %s = %#v, want %#v", s.NodeID, s.SharedSubnets, want)
		}
	}
}

// TestAreaRoutes_PrefixesOfTwoRoutesOnOnePeerSortAsOneGroup proves that a
// peer that holds two Area routes carries their prefixes behind its shared
// subnets as one list sorted by address and then by prefix length, and that
// a shared subnet move onto it keeps that order (see withHeldLocked).
func TestAreaRoutes_PrefixesOfTwoRoutesOnOnePeerSortAsOneGroup(t *testing.T) {
	h := newSharedHarness(t)
	peers := []api.SnapshotPeer{bridgeA("10.50.0.0/16"), bridgeB()}
	h.mustPullArea(peers,
		entries(sharedEntry("10.30.0.0/16", "peer-a"), sharedEntry(sharedSubnet10_20, "peer-b", "peer-a")),
		areaBlock(
			areaEntry("area-x", []string{"10.99.0.9/32", "10.63.0.0/16"}, "peer-a"),
			areaEntry("area-y", []string{"10.62.0.0/16", "10.99.0.64/26"}, "peer-a"),
		),
		reconcile.StateDiff{PeersToAdd: peers})
	h.requireWrites(
		"add peer-a [10.99.0.2/32 10.50.0.0/16 10.30.0.0/16 10.62.0.0/16 10.63.0.0/16 10.99.0.9/32 10.99.0.64/26]",
		"add peer-b [10.99.0.3/32 10.20.0.0/16]",
	)

	h.reset()
	h.mgr.mu.Lock()
	err := h.mgr.moveSharedSubnet(sharedSubnet10_20, "peer-b", "peer-a", h.mgr.now())
	h.mgr.mu.Unlock()
	if err != nil {
		t.Fatalf("moveSharedSubnet: %v", err)
	}
	h.requireWrites(
		"add peer-a [10.99.0.2/32 10.50.0.0/16 10.20.0.0/16 10.30.0.0/16 10.62.0.0/16 10.63.0.0/16 10.99.0.9/32 10.99.0.64/26]",
		"add peer-b [10.99.0.3/32]",
	)
}

// TestSetAreaRoutes_RestartsTheWatchOfJoiningViaEntriesAndNewHolders pins
// which peers a pull restarts the bridge watch's window of: a via entry that
// joins the watched peers, the holder of a new route, and the peer a pull
// moves a route to. A via entry that was watched already, as a via entry or
// as the bridge of a shared subnet, and gets no route keeps its window. A
// restart also ends the run of passes that found the path alive, so a stale
// upSince never counts towards border_back.
func TestSetAreaRoutes_RestartsTheWatchOfJoiningViaEntriesAndNewHolders(t *testing.T) {
	h := newWatchHarness(t, 15*time.Second, bridgeA(), bridgeB(), bridgeC())
	old := selectionStart.Add(-time.Hour)
	plant := func() {
		h.mgr.mu.Lock()
		defer h.mgr.mu.Unlock()
		for _, st := range h.mgr.dial {
			st.aliveAt, st.echoAt, st.upSince = old, old, old
		}
	}
	route := func(after time.Duration, routes ...api.NodeStateAreaRoute) {
		h.t.Helper()
		h.clock.Set(selectionStart.Add(after))
		h.mgr.setAreaRoutes(areaBlock(routes...), h.peers, testMesh, nil)
	}
	requireWatch := func(when string, want map[string]time.Time) {
		t.Helper()
		for id, at := range want {
			st := h.dialState(id)
			if at.Equal(old) {
				if !st.aliveAt.Equal(old) || !st.echoAt.Equal(old) || !st.upSince.Equal(old) {
					t.Errorf("%s: window of %s restarted (aliveAt %v, echoAt %v, upSince %v), want it kept", when, id, st.aliveAt, st.echoAt, st.upSince)
				}
				continue
			}
			if !st.aliveAt.Equal(at) || !st.echoAt.IsZero() || !st.upSince.IsZero() {
				t.Errorf("%s: %s has aliveAt %v, echoAt %v and upSince %v, want %v, zero and zero", when, id, st.aliveAt, st.echoAt, st.upSince, at)
			}
		}
	}

	h.share(0, sharedEntry(sharedSubnet10_20, "peer-c"))
	plant()
	route(time.Second, areaEntry("area-x", []string{"10.61.0.0/16"}, "peer-a", "peer-b", "peer-c"))
	first := selectionStart.Add(time.Second)
	requireWatch("the first route", map[string]time.Time{"peer-a": first, "peer-b": first, "peer-c": old})

	plant()
	route(2*time.Second,
		areaEntry("area-x", []string{"10.61.0.0/16"}, "peer-a", "peer-b", "peer-c"),
		areaEntry("area-y", []string{"10.62.0.0/16"}, "peer-c", "peer-b"),
	)
	requireWatch("a second route", map[string]time.Time{"peer-a": old, "peer-b": old, "peer-c": selectionStart.Add(2 * time.Second)})

	plant()
	h.reset()
	route(3*time.Second,
		areaEntry("area-x", []string{"10.61.0.0/16"}, "peer-b", "peer-c"),
		areaEntry("area-y", []string{"10.62.0.0/16"}, "peer-c", "peer-b"),
	)
	requireLogLine(t, h.logs.String(), areaMovedMsg, "area_id=area-x", "from=peer-a", "to=peer-b", "reason=pull")
	requireWatch("a pull that moves the route", map[string]time.Time{"peer-a": old, "peer-b": selectionStart.Add(3 * time.Second), "peer-c": old})
	if r, _ := h.areaRecord("area-x"); !r.since.Equal(selectionStart.Add(3 * time.Second)) {
		t.Errorf("since of the moved route = %v, want the time of the pull", r.since)
	}
}

// ---------------------------------------------------------------------------
// Area routes: the walk over via
// ---------------------------------------------------------------------------

// The messages of the walk's lines beside areaMovedMsg.
const (
	areaNoLiveMsg     = "wireguard: area route has no live border node"
	areaMoveFailedMsg = "wireguard: area route move failed"
)

// areaPrefix61 is the prefix of the route the walk tests hand to the border
// Nodes.
const areaPrefix61 = "10.61.0.0/16"

// routeAreas applies a pull's area block holding routes at selectionStart
// plus after, with the bridges as the pull's peers, as the reconcile
// handler's two steps apply it.
func (h *watchHarness) routeAreas(after time.Duration, routes ...api.NodeStateAreaRoute) {
	h.t.Helper()
	h.clock.Set(selectionStart.Add(after))
	h.mgr.setAreaRoutes(areaBlock(routes...), h.peers, testMesh, nil)
	if err := h.mgr.syncSharedSubnets(h.peers, testMesh, nil); err != nil {
		h.t.Fatalf("syncSharedSubnets: %v", err)
	}
}

// requireNoAreaMove fails the test unless no Area route move was logged
// since the last reset and the holder of area-x is still holder.
func (h *watchHarness) requireNoAreaMove(when, holder string) {
	h.t.Helper()
	if lines := logLines(h.logs.String(), areaMovedMsg); len(lines) > 0 {
		h.t.Fatalf("%s: logged a move:\n%s", when, strings.Join(lines, "\n"))
	}
	h.requireAreaHolder("area-x", holder)
}

// TestWalkAreaRoutes_DeadBorderMovesOneWindowAfterItsLastPacket proves "a
// route moves to the second entry with reason=border_dead once the holder's
// path has been silent for the window, and not one pass earlier". Under
// 15 s, neither border Node answers a round-trip probe, so the window is
// 14 s. The move writes B with the prefix before A without it, each without
// an endpoint, so the device keeps its own.
func TestWalkAreaRoutes_DeadBorderMovesOneWindowAfterItsLastPacket(t *testing.T) {
	h := newWatchHarness(t, 15*time.Second, bridgeA(), bridgeB())
	h.routeAreas(0, areaEntry("area-x", []string{areaPrefix61}, "peer-a", "peer-b"))
	h.requireAreaHolder("area-x", "peer-a")
	h.rx["peer-a"] = movesUntil(10 * time.Second)
	h.rx["peer-b"] = movesEveryPass
	h.reset()

	h.passes(time.Second, 23*time.Second)
	h.requireNoAreaMove("13 s after A's last packet", "peer-a")
	h.requireWrites()

	h.mustPass(24 * time.Second)
	requireLogLine(t, h.logs.String(), areaMovedMsg, "level=INFO", "component=wireguard", "area_id=area-x",
		"from=peer-a", "to=peer-b", "reason=border_dead", "silent_for=14s", "window=14s")
	h.requireAreaHolder("area-x", "peer-b")
	h.requireWrites(
		"add peer-b [10.99.0.3/32 10.61.0.0/16]",
		"add peer-a [10.99.0.2/32]",
	)
	for _, cfg := range addPeerConfigs(t, &h.ctrl.mockController) {
		if cfg.Endpoint != "" {
			t.Errorf("a move write carries endpoint %q, want none so the device keeps its own", cfg.Endpoint)
		}
	}
	if r, _ := h.areaRecord("area-x"); !r.since.Equal(selectionStart.Add(24 * time.Second)) {
		t.Errorf("since after the move = %v, want the pass at 24 s", r.since)
	}

	h.passes(25*time.Second, 40*time.Second)
	if n := h.lines(areaMovedMsg); n != 1 {
		t.Errorf("moved lines after 16 more passes = %d, want 1: B is alive and A dead", n)
	}
	h.requireAreaHolder("area-x", "peer-b")
}

// TestWalkAreaRoutes_EarlierBorderAliveForTheTimeTakesTheRouteBack proves "it
// moves back to the first entry with reason=border_back once that entry's
// path has been alive for the failure-detection time without a break, and
// not when the path dropped in between". A's last packet arrives at the pass
// at 10 s, so the route moves to B at 24 s.
func TestWalkAreaRoutes_EarlierBorderAliveForTheTimeTakesTheRouteBack(t *testing.T) {
	setup := func(t *testing.T, rxA func(time.Duration) uint64) *watchHarness {
		t.Helper()
		h := newWatchHarness(t, 15*time.Second, bridgeA(), bridgeB())
		h.routeAreas(0, areaEntry("area-x", []string{areaPrefix61}, "peer-a", "peer-b"))
		h.rx["peer-a"] = rxA
		h.rx["peer-b"] = movesEveryPass
		h.passes(time.Second, 24*time.Second)
		requireLogLine(t, h.logs.String(), areaMovedMsg, "from=peer-a", "to=peer-b", "reason=border_dead")
		h.requireAreaHolder("area-x", "peer-b")
		h.reset()
		return h
	}

	// A's counter moves again on every pass from 30 s on.
	t.Run("alive without a break", func(t *testing.T) {
		h := setup(t, func(after time.Duration) uint64 {
			if after < 30*time.Second {
				return movesUntil(10 * time.Second)(after)
			}
			return 1000 + movesEveryPass(after)
		})
		h.passes(25*time.Second, 44*time.Second)
		h.requireNoAreaMove("14 s after A's return", "peer-b")
		if up := h.dialState("peer-a").upSince; !up.Equal(selectionStart.Add(30 * time.Second)) {
			t.Errorf("upSince of A = %v, want the pass at 30 s", up)
		}

		h.mustPass(45 * time.Second)
		requireLogLine(t, h.logs.String(), areaMovedMsg, "level=INFO", "component=wireguard", "area_id=area-x",
			"from=peer-b", "to=peer-a", "reason=border_back", "silent_for=0s", "window=14s")
		h.requireAreaHolder("area-x", "peer-a")
		h.requireWrites(
			"add peer-a [10.99.0.2/32 10.61.0.0/16]",
			"add peer-b [10.99.0.3/32]",
		)

		h.passes(46*time.Second, 70*time.Second)
		if n := h.lines(areaMovedMsg); n != 1 {
			t.Errorf("moved lines after the move back = %d, want 1", n)
		}
	})

	// A's counter moves at the pass at 30 s alone, so the pass at 44 s finds
	// its path dead again, and moves again on every pass from 50 s on.
	t.Run("a break in between", func(t *testing.T) {
		h := setup(t, func(after time.Duration) uint64 {
			switch {
			case after < 30*time.Second:
				return movesUntil(10 * time.Second)(after)
			case after < 50*time.Second:
				return 1000
			}
			return 2000 + movesEveryPass(after)
		})
		h.passes(25*time.Second, 43*time.Second)
		if up := h.dialState("peer-a").upSince; !up.Equal(selectionStart.Add(30 * time.Second)) {
			t.Fatalf("upSince of A at 43 s = %v, want the pass at 30 s", up)
		}
		h.mustPass(44 * time.Second)
		if up := h.dialState("peer-a").upSince; !up.IsZero() {
			t.Fatalf("upSince of A after the pass that found its path dead = %v, want zero", up)
		}
		h.passes(45*time.Second, 64*time.Second)
		h.requireNoAreaMove("15 s after A's first return, and 14 s after its second", "peer-b")

		h.mustPass(65 * time.Second)
		requireLogLine(t, h.logs.String(), areaMovedMsg, "from=peer-b", "to=peer-a", "reason=border_back")
		h.requireAreaHolder("area-x", "peer-a")
	})
}

// TestWalkAreaRoutes_RejoinedViaEntryWaitsTheTimeBeforeItTakesTheRouteBack
// proves that a via entry that leaves via and joins it again takes the
// route back only once its path has been alive for the failure-detection
// time since it rejoined: the passes that did not watch it are no evidence,
// and a run counted before is none either. A's path is alive on every pass.
// A holds the route, a pull at 11 s lists B alone, and a pull at 21 s lists
// A again ahead of B, so the run of A's path starts again at the pass at
// 22 s.
func TestWalkAreaRoutes_RejoinedViaEntryWaitsTheTimeBeforeItTakesTheRouteBack(t *testing.T) {
	h := newWatchHarness(t, 15*time.Second, bridgeA(), bridgeB())
	h.rx["peer-a"] = movesEveryPass
	h.rx["peer-b"] = movesEveryPass
	h.routeAreas(0, areaEntry("area-x", []string{areaPrefix61}, "peer-a", "peer-b"))
	h.passes(time.Second, 10*time.Second)
	h.requireAreaHolder("area-x", "peer-a")

	h.routeAreas(11*time.Second, areaEntry("area-x", []string{areaPrefix61}, "peer-b"))
	h.requireAreaHolder("area-x", "peer-b")
	h.passes(12*time.Second, 20*time.Second)

	h.routeAreas(21*time.Second, areaEntry("area-x", []string{areaPrefix61}, "peer-a", "peer-b"))
	h.reset()
	h.passes(22*time.Second, 36*time.Second)
	h.requireNoAreaMove("14 s after the first pass that watched A again", "peer-b")
	if up := h.dialState("peer-a").upSince; !up.Equal(selectionStart.Add(22 * time.Second)) {
		t.Errorf("upSince of A = %v, want the pass at 22 s", up)
	}

	h.mustPass(37 * time.Second)
	requireLogLine(t, h.logs.String(), areaMovedMsg, "from=peer-b", "to=peer-a", "reason=border_back")
	h.requireAreaHolder("area-x", "peer-a")
}

// TestWalkAreaRoutes_NoLiveBorder proves "with no live entry a route on the
// second entry moves to the first, and a route on the first stays and logs
// wireguard: area route has no live border node once". The line comes again
// once the holder's path was alive in between.
func TestWalkAreaRoutes_NoLiveBorder(t *testing.T) {
	// The device never reports A, so its path is never alive. B's last
	// packet arrives at the pass at 5 s.
	t.Run("a route on the second entry moves to the first", func(t *testing.T) {
		h := newWatchHarness(t, 15*time.Second, bridgeA(), bridgeB())
		h.routeAreas(0, areaEntry("area-x", []string{areaPrefix61}, "peer-b"))
		h.routeAreas(0, areaEntry("area-x", []string{areaPrefix61}, "peer-a", "peer-b"))
		h.requireAreaHolder("area-x", "peer-b")
		h.rx["peer-b"] = movesUntil(5 * time.Second)
		h.reset()

		h.passes(time.Second, 18*time.Second)
		h.requireNoAreaMove("13 s after B's last packet", "peer-b")
		h.mustPass(19 * time.Second)
		requireLogLine(t, h.logs.String(), areaMovedMsg, "from=peer-b", "to=peer-a", "reason=border_dead",
			"silent_for=14s", "window=14s")
		h.requireAreaHolder("area-x", "peer-a")
		h.requireWrites(
			"add peer-a [10.99.0.2/32 10.61.0.0/16]",
			"add peer-b [10.99.0.3/32]",
		)
		if n := h.lines(areaNoLiveMsg); n != 0 {
			t.Errorf("no live border lines at the move = %d, want 0", n)
		}

		h.passes(20*time.Second, 50*time.Second)
		requireLogLine(t, h.logs.String(), areaNoLiveMsg, "level=WARN", "component=wireguard", "area_id=area-x",
			"border=peer-a", "silent_for=20s", "window=14s")
		if n := h.lines(areaNoLiveMsg); n != 1 {
			t.Errorf("no live border lines over 31 passes on the first entry = %d, want 1", n)
		}
		if n := h.lines(areaMovedMsg); n != 1 {
			t.Errorf("moved lines = %d, want the one move to the first entry", n)
		}
	})

	// Both border Nodes' last packets arrive at the pass at 5 s; A's come
	// back at 51 s to 53 s.
	t.Run("a route on the first entry stays", func(t *testing.T) {
		h := newWatchHarness(t, 15*time.Second, bridgeA(), bridgeB())
		h.routeAreas(0, areaEntry("area-x", []string{areaPrefix61}, "peer-a", "peer-b"))
		h.rx["peer-a"] = func(after time.Duration) uint64 {
			if after < 51*time.Second {
				return movesUntil(5 * time.Second)(after)
			}
			return 1000 + movesUntil(53*time.Second)(after)
		}
		h.rx["peer-b"] = movesUntil(5 * time.Second)
		h.reset()

		h.passes(time.Second, 18*time.Second)
		if n := h.lines(areaNoLiveMsg); n != 0 {
			t.Fatalf("no live border lines 13 s after the last packets = %d, want 0", n)
		}
		h.mustPass(19 * time.Second)
		requireLogLine(t, h.logs.String(), areaNoLiveMsg, "level=WARN", "component=wireguard", "area_id=area-x",
			"border=peer-a", "silent_for=14s", "window=14s")

		h.passes(20*time.Second, 50*time.Second)
		if n := h.lines(areaNoLiveMsg); n != 1 {
			t.Errorf("no live border lines over the passes from 19 s to 50 s = %d, want 1", n)
		}
		h.requireNoAreaMove("with every border Node dead", "peer-a")
		h.requireWrites()

		h.passes(51*time.Second, 66*time.Second)
		if n := h.lines(areaNoLiveMsg); n != 1 {
			t.Fatalf("no live border lines 13 s after A's return = %d, want 1", n)
		}
		h.mustPass(67 * time.Second)
		if n := h.lines(areaNoLiveMsg); n != 2 {
			t.Fatalf("no live border lines once A stopped again = %d, want 2", n)
		}
		h.requireNoAreaMove("with every border Node dead again", "peer-a")
		h.requireWrites()
	})
}

// TestMoveAreaRoute_FailedFirstWriteIsTriedOnTheNextPass proves "moveAreaRoute
// returns an error wrapping the controller's with wireguard: move area route
// when the first write fails, changes no record, and succeeds on the next
// pass".
func TestMoveAreaRoute_FailedFirstWriteIsTriedOnTheNextPass(t *testing.T) {
	h := newWatchHarness(t, 15*time.Second, bridgeA(), bridgeB())
	h.routeAreas(0, areaEntry("area-x", []string{areaPrefix61}, "peer-a", "peer-b"))
	h.rx["peer-a"] = movesUntil(5 * time.Second)
	h.rx["peer-b"] = movesEveryPass
	h.passes(time.Second, 18*time.Second)
	before, _ := h.areaRecord("area-x")

	addErr := errors.New("add-refused")
	h.reset()
	h.ctrl.mu.Lock()
	h.ctrl.addPeerErr = addErr
	h.ctrl.mu.Unlock()
	err := h.pass(19 * time.Second)
	if !errors.Is(err, addErr) {
		t.Fatalf("selectEndpoints = %v, want it to wrap %v", err, addErr)
	}
	if want := "wireguard: move area route area-x to peer peer-b: "; !strings.HasPrefix(err.Error(), want) {
		t.Errorf("selectEndpoints error = %q, want it to start with %q", err, want)
	}
	requireLogLine(t, h.logs.String(), areaMoveFailedMsg, "level=WARN", "component=wireguard", "area_id=area-x",
		"from=peer-a", "to=peer-b", "error=add-refused")
	h.requireNoAreaMove("after the failed write", "peer-a")
	h.requireWrites("add peer-b [10.99.0.3/32 10.61.0.0/16]")
	if after, _ := h.areaRecord("area-x"); after.holder != before.holder || !after.since.Equal(before.since) || after.stuck != before.stuck {
		t.Errorf("record of the route after the failed write = %+v, want it as it was, %+v", after, before)
	}
	if b := h.dialState("peer-b").peer; b.RoutedSubnets != nil || !slices.Equal(b.AllowedIPs, []string{"10.99.0.3/32"}) {
		t.Errorf("record of B after the failed write = %v %v, want it as it was", b.RoutedSubnets, b.AllowedIPs)
	}
	if a := h.dialState("peer-a").peer; !slices.Equal(a.RoutedSubnets, []string{areaPrefix61}) {
		t.Errorf("record of A after the failed write = %v, want it as it was", a.RoutedSubnets)
	}

	h.reset()
	h.ctrl.mu.Lock()
	h.ctrl.addPeerErr = nil
	h.ctrl.mu.Unlock()
	h.mustPass(20 * time.Second)
	requireLogLine(t, h.logs.String(), areaMovedMsg, "from=peer-a", "to=peer-b", "reason=border_dead", "silent_for=15s")
	h.requireAreaHolder("area-x", "peer-b")
	h.requireWrites(
		"add peer-b [10.99.0.3/32 10.61.0.0/16]",
		"add peer-a [10.99.0.2/32]",
	)
}

// TestMoveAreaRoute_FailedSecondWriteRecordsTheMove proves that a failed write
// of a peer that loses the prefixes logs the move failed line, records the
// new holder and the peer without the prefixes, and returns nil. Each border
// Node has a routed subnet of its own and holds a shared subnet, so the
// writes show the order of routedSubnets: its own subnets, the shared ones
// it holds, then the Area prefixes, each group sorted.
func TestMoveAreaRoute_FailedSecondWriteRecordsTheMove(t *testing.T) {
	h := newWatchHarness(t, 15*time.Second, bridgeA("10.50.0.0/16"), bridgeB("10.40.0.0/16"))
	h.share(0,
		sharedEntry(sharedSubnet10_20, "peer-a", "peer-b"),
		sharedEntry("10.30.0.0/16", "peer-b", "peer-a"),
	)
	h.routeAreas(0, areaEntry("area-x", []string{"10.99.0.9/32", areaPrefix61}, "peer-a", "peer-b"))
	h.requireAreaHolder("area-x", "peer-a")
	if a := h.dialState("peer-a").peer; !slices.Equal(a.RoutedSubnets, []string{"10.50.0.0/16", sharedSubnet10_20, areaPrefix61, "10.99.0.9/32"}) {
		t.Fatalf("record of A = %v, want its own subnet, the shared one it holds, then the two prefixes", a.RoutedSubnets)
	}

	addErr := errors.New("add-refused")
	h.mgr.ctrl = &addHookController{statsController: h.ctrl, onAdd: func(cfg PeerConfig) {
		if sharedPeerName(cfg.PublicKey) == "peer-b" {
			h.ctrl.mu.Lock()
			h.ctrl.addPeerErr = addErr
			h.ctrl.mu.Unlock()
		}
	}}
	h.reset()
	movedAt := selectionStart.Add(30 * time.Second)
	h.mgr.mu.Lock()
	h.mgr.area["area-x"].stuck = true
	err := h.mgr.moveAreaRoute("area-x", "peer-b", movedAt)
	r := *h.mgr.area["area-x"]
	h.mgr.mu.Unlock()

	if err != nil {
		t.Fatalf("moveAreaRoute with a failed second write = %v, want nil", err)
	}
	h.requireWrites(
		"add peer-b [10.99.0.3/32 10.40.0.0/16 10.30.0.0/16 10.61.0.0/16 10.99.0.9/32]",
		"add peer-a [10.99.0.2/32 10.50.0.0/16 10.20.0.0/16]",
	)
	requireLogLine(t, h.logs.String(), areaMoveFailedMsg, "level=WARN", "component=wireguard", "area_id=area-x",
		"from=peer-a", "to=peer-b", "error=add-refused")
	if r.holder != "peer-b" || !r.since.Equal(movedAt) || r.stuck {
		t.Errorf("record of the route = holder %q since %v stuck %v, want peer-b since %v, not stuck", r.holder, r.since, r.stuck, movedAt)
	}
	if a := h.dialState("peer-a").peer; !slices.Equal(a.RoutedSubnets, []string{"10.50.0.0/16", sharedSubnet10_20}) ||
		!slices.Equal(a.AllowedIPs, []string{"10.99.0.2/32", "10.50.0.0/16", sharedSubnet10_20}) {
		t.Errorf("record of A = %v %v, want it without the prefixes the device moved off it", a.RoutedSubnets, a.AllowedIPs)
	}
	if n := h.lines(areaMovedMsg); n != 0 {
		t.Errorf("moved lines = %d, want none: the caller logs the move", n)
	}
}

// TestWalkAreaRoutes_NoFailureDetectionTimeMovesNothing proves "no route moves
// while no failure-detection time is held". B rekeys at 150 s and stays
// connected; A's handshake goes stale at 180 s. No probe goes out either.
func TestWalkAreaRoutes_NoFailureDetectionTimeMovesNothing(t *testing.T) {
	h := newWatchHarness(t, 0, bridgeA(), bridgeB())
	h.routeAreas(0, areaEntry("area-x", []string{areaPrefix61}, "peer-a", "peer-b"))
	h.rx["peer-a"] = movesUntil(5 * time.Second)
	h.rx["peer-b"] = movesEveryPass
	h.reset()

	for after := EndpointSelectionInterval; after <= 300*time.Second; after += EndpointSelectionInterval {
		if after >= 150*time.Second {
			h.handshake["peer-b"] = selectionStart.Add(150 * time.Second)
		}
		h.mustPass(after)
	}
	if st := h.dialState("peer-a"); st.connected {
		t.Fatalf("A still connected at 300 s, want its handshake stale")
	}
	if st := h.dialState("peer-b"); !st.connected {
		t.Fatalf("B not connected at 300 s, want it connected")
	}
	if len(h.probe.sent) != 0 {
		t.Errorf("probes = %v, want none without a failure-detection time", h.probe.sent)
	}
	h.requireNoAreaMove("without a failure-detection time", "peer-a")
	for _, msg := range []string{areaNoLiveMsg, areaMoveFailedMsg} {
		if lines := logLines(h.logs.String(), msg); len(lines) > 0 {
			t.Errorf("without a failure-detection time logged %q:\n%s", msg, strings.Join(lines, "\n"))
		}
	}
	h.requireWrites()
}

// TestWatchBridges_StimulatesAViaEntryOfNoSharedSubnet proves "the watch
// sends a stimulus to a via peer that is a bridge of no shared subnet": the
// manager holds an Area route and no shared subnet. A answers round-trip
// probes and gets a round-trip request on each pass; B gets the discard
// probe on each pass.
func TestWatchBridges_StimulatesAViaEntryOfNoSharedSubnet(t *testing.T) {
	h := newWatchHarness(t, 15*time.Second, bridgeA(), bridgeB())
	conn := h.openEcho()
	h.prove("peer-a")
	h.routeAreas(0, areaEntry("area-x", []string{areaPrefix61}, "peer-a", "peer-b"))
	h.rx["peer-a"] = movesEveryPass
	h.rx["peer-b"] = movesEveryPass
	h.mgr.mu.Lock()
	shared := len(h.mgr.shared)
	h.mgr.mu.Unlock()
	if shared != 0 {
		t.Fatalf("shared subnets = %d, want none", shared)
	}

	h.passes(time.Second, 10*time.Second)
	if n := len(requestsTo(conn, meshA)); n != 10 {
		t.Errorf("round-trip requests to A over 10 passes = %d, want 10", n)
	}
	if n := probesTo(h.probe, meshA); n != 0 {
		t.Errorf("discard probes to the proven A = %d, want none", n)
	}
	if n := probesTo(h.probe, meshB); n != 10 {
		t.Errorf("discard probes to B over 10 passes = %d, want 10", n)
	}
	h.requireNoAreaMove("over 10 passes with both border Nodes alive", "peer-a")
}

// TestWalkAreaRoutes_FirstEntryThatNeverConnectsLosesTheRoute proves that a
// route assigned to a first entry that never connects, while no entry was
// connected, moves to a live standby one window after the assignment, and so
// does one whose holder has no dial state, counted from the holder's since.
func TestWalkAreaRoutes_FirstEntryThatNeverConnectsLosesTheRoute(t *testing.T) {
	for _, tt := range []struct {
		name      string
		dialState bool
		writes    []string
	}{
		{"never connected", true, []string{"add peer-b [10.99.0.3/32 10.61.0.0/16]", "add peer-a [10.99.0.2/32]"}},
		{"without a dial state", false, []string{"add peer-b [10.99.0.3/32 10.61.0.0/16]"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newWatchHarness(t, 15*time.Second, bridgeA(), bridgeB())
			h.routeAreas(time.Second, areaEntry("area-x", []string{areaPrefix61}, "peer-a", "peer-b"))
			h.requireAreaHolder("area-x", "peer-a")
			if !tt.dialState {
				h.mgr.mu.Lock()
				delete(h.mgr.dial, "peer-a")
				h.mgr.mu.Unlock()
			}
			h.rx["peer-b"] = movesEveryPass
			h.reset()

			h.passes(2*time.Second, 14*time.Second)
			h.requireNoAreaMove("13 s after the assignment", "peer-a")
			h.mustPass(15 * time.Second)
			requireLogLine(t, h.logs.String(), areaMovedMsg, "level=INFO", "from=peer-a", "to=peer-b",
				"reason=border_dead", "silent_for=14s", "window=14s")
			h.requireAreaHolder("area-x", "peer-b")
			h.requireWrites(tt.writes...)
		})
	}
}

// TestWalkAreaRoutes_FirstEntryWithoutADialStateTakesTheRouteWithoutAWrite
// pins what rule 2 of walkAreaRoutes does when no entry is alive and the
// first entry has no dial state: the first entry becomes the holder, nothing
// is written, and the peer that carries the prefix keeps it, as the shared
// subnet writes keep a prefix whose holder is untracked. The next pass that
// finds the new holder dead for the time logs the no live border line.
func TestWalkAreaRoutes_FirstEntryWithoutADialStateTakesTheRouteWithoutAWrite(t *testing.T) {
	h := newWatchHarness(t, 15*time.Second, bridgeA(), bridgeB())
	h.routeAreas(0, areaEntry("area-x", []string{areaPrefix61}, "peer-b"))
	h.routeAreas(0, areaEntry("area-x", []string{areaPrefix61}, "peer-a", "peer-b"))
	h.requireAreaHolder("area-x", "peer-b")
	h.mgr.mu.Lock()
	delete(h.mgr.dial, "peer-a")
	h.mgr.mu.Unlock()
	h.rx["peer-b"] = movesUntil(5 * time.Second)
	h.reset()

	h.passes(time.Second, 19*time.Second)
	requireLogLine(t, h.logs.String(), areaMovedMsg, "from=peer-b", "to=peer-a", "reason=border_dead")
	h.requireAreaHolder("area-x", "peer-a")
	h.requireWrites()
	if b := h.dialState("peer-b").peer; !slices.Equal(b.RoutedSubnets, []string{areaPrefix61}) {
		t.Errorf("record of B = %v, want it to keep the prefix while A is untracked", b.RoutedSubnets)
	}

	h.passes(20*time.Second, 32*time.Second)
	if n := h.lines(areaNoLiveMsg); n != 0 {
		t.Fatalf("no live border lines 13 s after the move = %d, want 0", n)
	}
	h.mustPass(33 * time.Second)
	requireLogLine(t, h.logs.String(), areaNoLiveMsg, "area_id=area-x", "border=peer-a", "silent_for=14s", "window=14s")
	h.requireWrites()
}

// TestSetFailureDetection_RestartsTheWindowOfEveryViaEntry pins that a change
// of the failure-detection time restarts the bridge watch's window of each
// via entry of an Area route, which watchedLocked lists beside the bridges
// of the shared subnets.
func TestSetFailureDetection_RestartsTheWindowOfEveryViaEntry(t *testing.T) {
	h := newWatchHarness(t, 15*time.Second, bridgeA(), bridgeB(), bridgeC())
	h.routeAreas(0, areaEntry("area-x", []string{areaPrefix61}, "peer-a", "peer-b"))
	old := selectionStart.Add(-time.Hour)
	h.mgr.mu.Lock()
	for _, st := range h.mgr.dial {
		st.aliveAt, st.echoAt = old, old
	}
	h.mgr.mu.Unlock()

	h.clock.Set(selectionStart.Add(time.Second))
	if _, changed := h.mgr.SetFailureDetection(5 * time.Second); !changed {
		t.Fatal("SetFailureDetection(5s) changed nothing")
	}
	for id, want := range map[string]time.Time{"peer-a": selectionStart.Add(time.Second), "peer-b": selectionStart.Add(time.Second), "peer-c": old} {
		if st := h.dialState(id); !st.aliveAt.Equal(want) {
			t.Errorf("aliveAt of %s = %v, want %v", id, st.aliveAt, want)
		}
	}
}
