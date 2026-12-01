package wireguard_test

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/reconcile"
	"github.com/plexsphere/plexd/internal/wireguard"
)

// areaMovedLine is what a node logs when it moves an Area route to another
// border Node.
const areaMovedLine = "wireguard: area route moved"

// lastLogged returns the last line of log that carries msg, "" when none
// does.
func lastLogged(log, msg string) string {
	var last string
	for line := range strings.SplitSeq(log, "\n") {
		if strings.Contains(line, `msg="`+msg+`"`) {
			last = line
		}
	}
	return last
}

// TestAreaRouteIntegration_DeadBorderMovesTheRouteAndBack proves "traffic to
// an Area prefix reaches the first border, then the second after the first
// is closed, then the first again after it returns": node N with the border
// Nodes A and B of its Area on wireguard-go, 5 s held, the discard probe
// written into the TUN, and one route of another Area, 10.61.0.0/16, with
// via A then B. It reads no moved line over 20 idle seconds and a packet to
// 10.61.0.9 on A's TUN; it removes N from A's device with RemovePeerByID and
// reads moved to B with reason=border_dead within 20 s and the next packet on
// B's TUN; it adds N to A's device again and reads moved back to A with
// reason=border_back within 30 s and the next packet on A's TUN.
//
// It is built like TestSharedSubnetIntegration_DeadBridgeMovesTheSubnetToTheStandby,
// whose comments give the reasons: every node runs the production keepalive
// of 25 s, so only a border Node's WireGuard answering N's discard probes,
// within its 10 s KeepaliveTimeout, keeps its path alive inside the 14 s
// window, detectSilence of the 15 s floor, because no round-trip probe runs.
// The pull reaches N through the reconcile handler and carries only what the
// route needs: the handler refuses the loopback endpoints the border Nodes
// are dialed on, so AddPeer added them before. The pull is sent only once
// pings cross both pairs both ways, because a handshake collision drops the
// data of a pair's first session for 15 s, and once N has logged both border
// Nodes as selected: a new route goes to the first connected entry of via,
// and a border Node is connected only once a selection pass, every 100 ms,
// has found its handshake.
//
// The same collision can follow A's return, when A's new initiation crosses
// one of N's retries. The test waits for pings to cross between N and A
// before it reads the move back, and reads the last moved line, so a flap
// that such a collision causes, a move back to B followed by a second move
// to A, ends on A before the packet is sent.
func TestAreaRouteIntegration_DeadBorderMovesTheRouteAndBack(t *testing.T) {
	t.Parallel()
	const (
		areaID = "area-far"
		prefix = "10.61.0.0/16"
	)
	site := netip.MustParseAddr("10.61.0.9")

	n := newMeshNodeKeepalive(t, "node-n", "10.99.0.1", wireguard.DefaultPersistentKeepalive)
	a := newMeshNodeKeepalive(t, "node-a", "10.99.0.2", wireguard.DefaultPersistentKeepalive)
	b := newMeshNodeKeepalive(t, "node-b", "10.99.0.3", wireguard.DefaultPersistentKeepalive)

	for _, border := range []*meshNode{a, b} {
		if err := border.mgr.AddPeer(n.peerDirect()); err != nil {
			t.Fatalf("%s: AddPeer(%s): %v", border.id, n.id, err)
		}
	}
	for _, border := range []*meshNode{a, b} {
		if err := n.mgr.AddPeer(border.peerDirect()); err != nil {
			t.Fatalf("%s: AddPeer(%s): %v", n.id, border.id, err)
		}
	}
	if d, changed := n.mgr.SetFailureDetection(5 * time.Second); d != 5*time.Second || !changed {
		t.Fatalf("%s: SetFailureDetection(5s) = %v, %t, want 5s, true", n.id, d, changed)
	}
	n.mgr.SetRelayProbe(n.sendProbe)
	n.startSelection()
	pingBoth(t, n, a, 1, 30*time.Second)
	pingBoth(t, n, b, 1, 30*time.Second)
	for _, border := range []*meshNode{a, b} {
		if !waitFor(5*time.Second, func() bool {
			return logged(n.logs.String(), "wireguard: endpoint selected", "peer_id="+border.id)
		}) {
			t.Fatalf("%s: %s is not connected 5s after pings crossed", n.id, border.id)
		}
	}

	desired := &api.NodeStateSnapshot{
		Peers: []api.SnapshotPeer{
			{NodeID: a.id, PublicKey: a.key.PublicKey().String(), MeshIP: a.ip.String()},
			{NodeID: b.id, PublicKey: b.key.PublicKey().String(), MeshIP: b.ip.String()},
		},
		Area: &api.NodeStateArea{
			ID: "area-home",
			Routes: []api.NodeStateAreaRoute{
				{AreaID: areaID, Prefixes: []string{prefix}, Via: []string{a.id, b.id}},
			},
		},
	}
	if err := wireguard.ReconcileHandler(n.mgr, nil)(context.Background(), desired, reconcile.StateDiff{}); err != nil {
		t.Fatalf("%s: reconcile handler: %v", n.id, err)
	}
	if !logged(n.logs.String(), "wireguard: area route assigned", "area_id="+areaID, "border="+a.id) {
		t.Fatalf(`%s: no "wireguard: area route assigned" line with border=%s`, n.id, a.id)
	}

	// Idle: nothing crosses but N's probes, the border Nodes' answers to
	// them and the 25 s keepalives.
	if waitFor(20*time.Second, func() bool { return logged(n.logs.String(), areaMovedLine) }) {
		t.Fatalf("%s: logged %q while both border Nodes sat idle and alive", n.id, areaMovedLine)
	}
	requirePingArrives(t, n, a, site, 5*time.Second)

	if err := a.mgr.RemovePeerByID(n.id); err != nil {
		t.Fatalf("%s: RemovePeerByID(%s): %v", a.id, n.id, err)
	}
	removedAt := time.Now()
	dead := []string{"area_id=" + areaID, "from=" + a.id, "to=" + b.id, "reason=border_dead", "window=14s"}
	if !waitFor(20*time.Second, func() bool { return logged(n.logs.String(), areaMovedLine, dead...) }) {
		t.Fatalf("%s: no %q line with %v within 20s of %s dropping it", n.id, areaMovedLine, dead, a.id)
	}
	t.Logf("%s moved %s to %s %v after %s dropped it", n.id, areaID, b.id, time.Since(removedAt).Round(time.Millisecond), a.id)
	requirePingArrives(t, n, b, site, 5*time.Second)

	if err := a.mgr.AddPeer(n.peerDirect()); err != nil {
		t.Fatalf("%s: AddPeer(%s) again: %v", a.id, n.id, err)
	}
	returnedAt := time.Now()
	pingBoth(t, n, a, 2, 30*time.Second)
	back := []string{"area_id=" + areaID, "from=" + b.id, "to=" + a.id, "reason=border_back"}
	onA := func() bool {
		return logged(lastLogged(n.logs.String(), areaMovedLine), areaMovedLine, back...)
	}
	if !waitFor(30*time.Second, onA) {
		t.Fatalf("%s: the last %q line is %q, want one with %v within 30s of %s's return",
			n.id, areaMovedLine, lastLogged(n.logs.String(), areaMovedLine), back, a.id)
	}
	t.Logf("%s moved %s back to %s %v after %s returned", n.id, areaID, a.id, time.Since(returnedAt).Round(time.Millisecond), a.id)
	requirePingArrives(t, n, a, site, 5*time.Second)
}
