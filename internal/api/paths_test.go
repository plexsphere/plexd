package api

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/proxytest"
)

// A control plane that accepts TCP and never speaks TLS holds the
// handshake of the direct route only until the request timeout. net/http
// detaches the dial from the request, so without that bound the handshake
// would outlive the request with its connection and its goroutine, which
// goleak (leak_test.go) would find.
func TestPaths_DirectHandshakeIsBounded(t *testing.T) {
	ended := make(chan error, 1)
	silent := fakeControlPlaneListener(t, func(conn net.Conn) {
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err := io.Copy(io.Discard, conn)
		ended <- err
	})
	c := newProxyClient(t, Config{
		BaseURL:        "https://" + strings.TrimPrefix(silent, "http://"),
		RequestTimeout: 300 * time.Millisecond,
	}, discardLogger())

	start := time.Now()
	if err := getHealth(c); err == nil {
		t.Fatal("GetJSON against a listener that never speaks TLS = nil, want an error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("GetJSON returned after %v, want within 2s", elapsed)
	}
	select {
	case err := <-ended:
		if errors.Is(err, os.ErrDeadlineExceeded) {
			t.Error("the connection was still open 5s later, want it closed after the request timeout")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the listener saw no connection")
	}
}

// The four lines a client logs about its paths.
var pathLines = []string{
	"control plane path failed",
	"control plane path changed",
	"control plane unreachable on every path",
	"control plane reachable again",
}

// pathLineCount returns how many of the four path lines logs holds.
func pathLineCount(logs *logCapture) int {
	n := 0
	for _, msg := range pathLines {
		n += len(logs.find(msg))
	}
	return n
}

// wantLine fails unless logs holds exactly one line msg, and returns it.
func wantLine(t *testing.T, logs *logCapture, msg string) capturedLog {
	t.Helper()
	lines := logs.find(msg)
	if len(lines) != 1 {
		t.Fatalf("logged %q %d times, want once: %+v", msg, len(lines), lines)
	}
	return lines[0]
}

// wantAttrs fails when line lacks one of want's attributes or holds
// another value.
func wantAttrs(t *testing.T, line capturedLog, want map[string]string) {
	t.Helper()
	for k, v := range want {
		if got, ok := line.attrs[k]; !ok || got != v {
			t.Errorf("%q: %s = %q, want %q (attributes %v)", line.msg, k, got, v, line.attrs)
		}
	}
}

func TestPaths_OneRouteLogsNothing(t *testing.T) {
	logs := &logCapture{}
	c := newProxyClient(t, Config{BaseURL: "https://" + closedAddr(t)}, slog.New(logs))

	_, err := c.dialControlPlane(context.Background(), "tcp", c.cpAddress)
	opErr, ok := err.(*net.OpError)
	if !ok || opErr.Op != "dial" {
		t.Errorf("dial = %T %v, want the route's own *net.OpError with Op dial", err, err)
	}
	if err := getHealth(c); !errors.As(err, &opErr) || opErr.Op != "dial" {
		t.Errorf("GetJSON = %v, want a *net.OpError with Op dial", err)
	}
	if n := pathLineCount(logs); n != 0 {
		t.Errorf("logged %d path lines, want none", n)
	}
}

func TestPaths_Ranking(t *testing.T) {
	const local = "0190A8B8-A0C0-7A0A-8A0A-A0A0A0A0A000"
	c := newProxyClient(t, Config{
		BaseURL: "https://cp.example",
		Uplinks: []UplinkConfig{{NodeID: local, Addresses: []string{"192.0.2.1"}, Port: 8443, Fingerprint: uplinkFingerprint}},
	}, discardLogger())
	pull := func(id string, priority int) UplinkRoute {
		return UplinkRoute{NodeID: id, Addresses: []string{"192.0.2.2"}, Port: 8443, Priority: priority}
	}
	c.SetUplinks([]UplinkRoute{pull(uplinkC, 200), pull(uplinkB, 100), pull(uplinkA, 100)})

	uplink := func(id string) ControlPlanePath {
		return ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: id}
	}
	// Priority first, then the pull's routes before the local ones, then
	// the node id.
	want := []ControlPlanePath{
		{Kind: ControlPlanePathDirect},
		uplink(uplinkA),
		uplink(uplinkB),
		uplink(strings.ToLower(local)),
		uplink(uplinkC),
	}
	if got := c.rankedPaths(); !slices.Equal(got, want) {
		t.Errorf("ranking = %v, want %v", got, want)
	}

	proxied := newProxyClient(t, Config{BaseURL: "https://cp.example", ProxyURL: "http://proxy.example:3128"}, discardLogger())
	proxied.SetUplinks([]UplinkRoute{pull(uplinkA, 0)})
	if got := proxied.rankedPaths(); got[0] != (ControlPlanePath{Kind: ControlPlanePathProxy}) {
		t.Errorf("ranking with a proxy = %v, want the proxy first", got)
	}
}

// After SetNodeID(X) the route for X is skipped: the walk goes past it to
// the next route.
func TestPaths_NeverTheNodeItself(t *testing.T) {
	r := newUplinkRig(t, Config{})
	self := r.startStandin(t, proxytest.Options{})
	other := r.startStandin(t, proxytest.Options{})
	selfRoute, otherRoute := self.route(t, uplinkA), other.route(t, uplinkB)
	selfRoute.Priority, otherRoute.Priority = 10, 20
	r.direct.down.Store(true)
	r.c.SetUplinks([]UplinkRoute{selfRoute, otherRoute})
	r.c.SetNodeID(strings.ToUpper(uplinkA))

	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON: %v", err)
	}
	if got := self.front.accepted.Load(); got != 0 {
		t.Errorf("the node's own route was dialed %d times, want never", got)
	}
	if got, want := r.c.Path(), (ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkB}); got != want {
		t.Errorf("Path() = %+v, want %+v", got, want)
	}
	if slices.Contains(r.c.rankedPaths(), (ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkA})) {
		t.Errorf("ranking %v names the node itself", r.c.rankedPaths())
	}
}

func TestPaths_FailsOverToAnUplink(t *testing.T) {
	r := newUplinkRig(t, Config{})
	a := r.startStandin(t, proxytest.Options{})
	r.direct.down.Store(true)
	r.c.SetUplinks([]UplinkRoute{a.route(t, uplinkA)})

	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON: %v", err)
	}
	if got, want := r.c.Path(), (ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkA}); got != want {
		t.Errorf("Path() = %+v, want %+v", got, want)
	}
	failed := wantLine(t, r.logs, "control plane path failed")
	if failed.level != slog.LevelWarn {
		t.Errorf("path failed at %v, want WARN", failed.level)
	}
	wantAttrs(t, failed, map[string]string{"component": "api", "path": "direct"})
	changed := wantLine(t, r.logs, "control plane path changed")
	if changed.level != slog.LevelInfo {
		t.Errorf("path changed at %v, want INFO", changed.level)
	}
	wantAttrs(t, changed, map[string]string{
		"component": "api", "from": "direct", "to": "uplink",
		"to_uplink_node_id": uplinkA, "address": a.front.addr(), "reason": "failover",
	})

	// Each request dials anew; the failure of the direct route is logged
	// once.
	for i := range 3 {
		r.c.httpClient.CloseIdleConnections()
		if err := getHealth(r.c); err != nil {
			t.Fatalf("GetJSON %d: %v", i+2, err)
		}
	}
	if n := len(r.logs.find("control plane path failed")); n != 1 {
		t.Errorf("logged path failed %d times, want once", n)
	}
}

func TestPaths_NoRouteWorks(t *testing.T) {
	r := newUplinkRig(t, Config{})
	a := r.startStandin(t, proxytest.Options{})
	broken := a.route(t, uplinkA)
	_, broken.Fingerprint = standinTLS(t)
	r.direct.down.Store(true)
	r.c.SetUplinks([]UplinkRoute{broken})

	for i := range 3 {
		err := getHealth(r.c)
		var opErr *net.OpError
		if !errors.As(err, &opErr) || opErr.Op != "dial" {
			t.Fatalf("GetJSON %d = %v, want the direct route's *net.OpError", i+1, err)
		}
		_ = uplinkErrorOf(t, err)
		// The refusal reads differently on each platform, so the direct
		// route's error is found by its own text.
		text := err.Error()
		if d, u := strings.Index(text, opErr.Error()), strings.Index(text, "api: uplink Node"); d < 0 || u < d {
			t.Errorf("GetJSON %d = %q, want the direct route's error before the uplink's", i+1, text)
		}
	}
	unreachable := wantLine(t, r.logs, "control plane unreachable on every path")
	if unreachable.level != slog.LevelWarn {
		t.Errorf("unreachable at %v, want WARN", unreachable.level)
	}
	wantAttrs(t, unreachable, map[string]string{"component": "api", "paths": "2"})
	if n := len(r.logs.find("control plane reachable again")); n != 0 {
		t.Fatalf("logged reachable again %d times before a success", n)
	}

	r.direct.down.Store(false)
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON after the direct route recovered: %v", err)
	}
	again := wantLine(t, r.logs, "control plane reachable again")
	wantAttrs(t, again, map[string]string{"component": "api", "path": "direct"})
}

func TestPaths_OneWalkForConcurrentRequests(t *testing.T) {
	r := newUplinkRig(t, Config{})
	a := r.startStandin(t, proxytest.Options{})
	r.direct.down.Store(true)
	r.c.SetUplinks([]UplinkRoute{a.route(t, uplinkA)})

	start := make(chan struct{})
	errs := make(chan error, 10)
	for range 10 {
		go func() {
			<-start
			errs <- getHealth(r.c)
		}()
	}
	close(start)
	for i := range 10 {
		if err := <-errs; err != nil {
			t.Errorf("request %d: %v", i+1, err)
		}
	}
	wantLine(t, r.logs, "control plane path changed")
	if got, want := r.c.Path(), (ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkA}); got != want {
		t.Errorf("Path() = %+v, want %+v", got, want)
	}
}

func TestPaths_KeepsARetainedActiveRoute(t *testing.T) {
	r := newUplinkRig(t, Config{})
	a := r.startStandin(t, proxytest.Options{})
	r.direct.down.Store(true)
	route := a.route(t, uplinkA)
	r.c.SetUplinks([]UplinkRoute{route})
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON: %v", err)
	}

	route.Retained = true
	r.c.SetUplinks([]UplinkRoute{route})
	want := ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkA}
	if got := r.c.Path(); got != want {
		t.Errorf("Path() after SetUplinks with A retained = %+v, want %+v", got, want)
	}
	if err := getHealth(r.c); err != nil {
		t.Errorf("GetJSON on the retained route: %v", err)
	}
}

func TestPaths_DroppedActiveRouteStartsFromTheTop(t *testing.T) {
	const local = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a000"
	r := newUplinkRig(t, Config{
		Uplinks: []UplinkConfig{{NodeID: local, Addresses: []string{"192.0.2.1"}, Port: 8443, Fingerprint: uplinkFingerprint}},
	})
	a := r.startStandin(t, proxytest.Options{})
	b := r.startStandin(t, proxytest.Options{})
	r.direct.down.Store(true)
	routeA := a.route(t, uplinkA)
	routeA.Priority = 0
	r.c.SetUplinks([]UplinkRoute{routeA})
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON: %v", err)
	}

	r.direct.down.Store(false)
	dials := r.direct.dials.Load()
	r.c.SetUplinks([]UplinkRoute{b.route(t, uplinkB)})
	if got, want := r.c.Path(), (ControlPlanePath{Kind: ControlPlanePathDirect}); got != want {
		t.Errorf("Path() after A was dropped = %+v, want %+v", got, want)
	}
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON after A was dropped: %v", err)
	}
	if r.direct.dials.Load() == dials {
		t.Error("the next request did not dial the direct route")
	}
	if got := b.front.accepted.Load(); got != 0 {
		t.Errorf("B was dialed %d times, want never", got)
	}

	want := []ControlPlanePath{{Kind: ControlPlanePathDirect}, {Kind: ControlPlanePathUplink, UplinkNodeID: local}}
	for name, routes := range map[string][]UplinkRoute{"nil": nil, "empty": {}} {
		r.c.SetUplinks(routes)
		if got := r.c.rankedPaths(); !slices.Equal(got, want) {
			t.Errorf("ranking after SetUplinks(%s) = %v, want %v", name, got, want)
		}
	}
}

func TestPaths_UploadHostTakesTheActiveRouteOnce(t *testing.T) {
	r := newUplinkRig(t, Config{})
	a := r.startStandin(t, proxytest.Options{})
	r.direct.down.Store(true)
	r.c.SetUplinks([]UplinkRoute{a.route(t, uplinkA)})
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON: %v", err)
	}
	upload := r.ca.Server(t, okJSONHandler())
	lines, dials := pathLineCount(r.logs), r.direct.dials.Load()

	resp, err := r.c.httpClient.Get(upload.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("GET of the upload host = nil, want the stand-in's refusal")
	}
	if uerr := uplinkErrorOf(t, err); uerr.StatusCode != 403 {
		t.Errorf("StatusCode = %d, want 403", uerr.StatusCode)
	}
	if got := pathLineCount(r.logs); got != lines {
		t.Errorf("logged %d path lines for the upload host, want none", got-lines)
	}
	if got := r.direct.dials.Load(); got != dials {
		t.Errorf("the direct route was dialed %d times for the upload host, want no walk", got-dials)
	}
	if got, want := r.c.Path(), (ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkA}); got != want {
		t.Errorf("Path() = %+v, want %+v", got, want)
	}
}
