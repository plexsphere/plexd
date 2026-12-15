package api

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/plexsphere/plexd/internal/proxytest"
	"github.com/plexsphere/plexd/internal/tlstest"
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

// A client that skips the verification ranks no uplink route, whatever the
// pull lists, and says so once per set of node ids. The client that
// verifies is the control: it ranks both routes and fails over to one.
func TestPaths_SkipVerifyRanksNoUplink(t *testing.T) {
	const warning = "uplink Nodes not used: tls_insecure_skip_verify is set"
	for _, skipVerify := range []bool{true, false} {
		t.Run(fmt.Sprintf("skip verify %v", skipVerify), func(t *testing.T) {
			r := newUplinkRig(t, Config{TLSInsecureSkipVerify: skipVerify})
			a := r.startStandin(t, proxytest.Options{})
			b := r.startStandin(t, proxytest.Options{})
			routeA, routeB := a.route(t, uplinkA), b.route(t, uplinkB)
			r.c.SetUplinks([]UplinkRoute{routeA, routeB})

			direct := ControlPlanePath{Kind: ControlPlanePathDirect}
			want := []ControlPlanePath{direct}
			if !skipVerify {
				want = append(want,
					ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkA},
					ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkB})
			}
			if got := r.c.rankedPaths(); !slices.Equal(got, want) {
				t.Errorf("ranking = %v, want %v", got, want)
			}
			if got := r.c.Path(); got != direct {
				t.Errorf("Path() = %+v, want %+v", got, direct)
			}

			r.direct.down.Store(true)
			err := getHealth(r.c)
			dialed := a.front.accepted.Load() + b.front.accepted.Load()
			if skipVerify {
				var opErr *net.OpError
				if !errors.As(err, &opErr) || opErr.Op != "dial" {
					t.Errorf("GetJSON = %v, want the direct route's own *net.OpError", err)
				}
				var uerr *UplinkError
				if errors.As(err, &uerr) || dialed != 0 {
					t.Errorf("GetJSON = %v after %d dials of an uplink route, want none tried", err, dialed)
				}
			} else if err != nil || dialed == 0 {
				t.Errorf("GetJSON = %v after %d dials of an uplink route, want a failover to one", err, dialed)
			}

			counts := func() []string {
				var out []string
				for _, line := range r.logs.find(warning) {
					if line.level != slog.LevelWarn || line.attrs["component"] != "api" {
						t.Errorf("warning %+v, want WARN with component=api", line)
					}
					out = append(out, line.attrs["count"])
				}
				return out
			}
			// check wants the warnings so far to carry the counts so far
			// plus added, and none on the control.
			var wantCounts []string
			check := func(step string, added ...string) {
				t.Helper()
				if skipVerify {
					wantCounts = append(wantCounts, added...)
				}
				if got := counts(); !slices.Equal(got, wantCounts) {
					t.Errorf("%s: warnings with count %v, want %v", step, got, wantCounts)
				}
			}
			check("two routes", "2")
			// The same two node ids, in another order and with another
			// port, warn no further.
			routeB.Port++
			r.c.SetUplinks([]UplinkRoute{routeB, routeA})
			check("the same two")
			r.c.SetUplinks([]UplinkRoute{routeA, routeB, b.route(t, uplinkC)})
			check("a third id", "3")
			r.c.SetUplinks(nil)
			check("an empty list")
			if skipVerify {
				if got := r.c.rankedPaths(); !slices.Equal(got, []ControlPlanePath{direct}) {
					t.Errorf("ranking after the empty list = %v, want direct alone", got)
				}
			}
		})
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

// keepAlive sends a request through r's client and reads the whole
// answer, so its connection stays open and idle after it. getHealth closes
// the body unread, which closes the connection.
func keepAlive(t *testing.T, r *uplinkRig) {
	t.Helper()
	resp, err := r.c.httpClient.Get(r.cp.URL + "/v1/health")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatalf("read the answer: %v", err)
	}
}

// runProbe runs c's probe every interval until the test ends.
func runProbe(t *testing.T, c *ControlPlane, interval time.Duration) {
	t.Helper()
	old := pathReprobeInterval
	pathReprobeInterval = interval
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.RunPathProbe(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		pathReprobeInterval = old
	})
}

// waitFor fails the test unless cond holds within limit, and returns how
// long it took.
func waitFor(t *testing.T, limit time.Duration, what string, cond func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for !cond() {
		if time.Since(start) > limit {
			t.Fatalf("%s: not within %v", what, limit)
		}
		time.Sleep(5 * time.Millisecond)
	}
	return time.Since(start)
}

// pathIs returns a condition that holds while c's path is want.
func pathIs(c *ControlPlane, want ControlPlanePath) func() bool {
	return func() bool { return c.Path() == want }
}

// waitForChanges waits for the line "control plane path changed" whose
// attribute key is value, which a client logs after its path changed, and
// fails unless exactly one such line is logged.
func waitForChanges(t *testing.T, logs *logCapture, key, value string) capturedLog {
	t.Helper()
	var lines []capturedLog
	find := func() bool {
		lines = lines[:0]
		for _, e := range logs.find("control plane path changed") {
			if e.attrs[key] == value {
				lines = append(lines, e)
			}
		}
		return len(lines) > 0
	}
	waitFor(t, 5*time.Second, "the path change line with "+key+"="+value, find)
	if len(lines) != 1 {
		t.Fatalf("logged %d path changes with %s=%s, want 1: %+v", len(lines), key, value, lines)
	}
	return lines[0]
}

// linesFor returns the lines msg that logs holds for the route path names.
func linesFor(logs *logCapture, msg, path string) []capturedLog {
	var out []capturedLog
	for _, e := range logs.find(msg) {
		if e.attrs["path"] == path {
			out = append(out, e)
		}
	}
	return out
}

// The probe's timing is the test's subject, so the client verifies with Go's
// own verifier on every platform (see trustOnly).
func TestPaths_ReturnsToThePreferredRoute(t *testing.T) {
	const interval = 50 * time.Millisecond
	r := newUplinkRig(t, Config{})
	trustOnly(t, r.c, r.ca)
	a := r.startStandin(t, proxytest.Options{})
	r.direct.down.Store(true)
	r.c.SetUplinks([]UplinkRoute{a.route(t, uplinkA)})
	runProbe(t, r.c, interval)
	// The failover closes the idle connections, and net/http then also
	// closes the one its request took once that is done; the second request
	// leaves a connection through A idle.
	keepAlive(t, r)
	keepAlive(t, r)
	uplinkPath := ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkA}
	if got := r.c.Path(); got != uplinkPath {
		t.Fatalf("Path() = %+v, want %+v", got, uplinkPath)
	}

	// The probe dials the failing direct route every interval, and its
	// failure stays logged once.
	time.Sleep(5 * interval)
	if n := len(linesFor(r.logs, "control plane path failed", "direct")); n != 1 {
		t.Errorf("logged the direct route's failure %d times while it kept failing, want once", n)
	}

	if open := a.back.accepted.Load() - a.back.ended.Load(); open != 1 {
		t.Fatalf("%d of A's tunnels are open before the return, want its idle one", open)
	}

	r.direct.down.Store(false)
	took := waitFor(t, 5*time.Second, "the return to the direct route", pathIs(r.c, ControlPlanePath{Kind: ControlPlanePathDirect}))
	if took > 5*interval {
		t.Errorf("returned to the direct route after %v, want within 5 probe intervals (%v)", took, 5*interval)
	}
	// The path changes before its line is logged.
	preferred := waitForChanges(t, r.logs, "reason", "preferred")
	wantAttrs(t, preferred, map[string]string{
		"component": "api", "from": "uplink", "from_uplink_node_id": uplinkA, "to": "direct",
	})
	waitFor(t, 5*time.Second, "A's idle tunnel to close", func() bool {
		return a.back.accepted.Load() > 0 && a.back.ended.Load() == a.back.accepted.Load()
	})

	// Once it has worked, the direct route's next failure is logged again.
	r.direct.down.Store(true)
	r.c.httpClient.CloseIdleConnections()
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON after the direct route failed again: %v", err)
	}
	time.Sleep(5 * interval)
	if n := len(linesFor(r.logs, "control plane path failed", "direct")); n != 2 {
		t.Errorf("logged the direct route's failure %d times, want twice", n)
	}
}

func TestPaths_ProbeDialsNothingAtTheTop(t *testing.T) {
	const interval = 50 * time.Millisecond
	r := newUplinkRig(t, Config{})
	a := r.startStandin(t, proxytest.Options{})
	r.c.SetUplinks([]UplinkRoute{a.route(t, uplinkA)})
	runProbe(t, r.c, interval)

	time.Sleep(10 * interval)
	if got := r.direct.dials.Load(); got != 0 {
		t.Errorf("the direct route was dialed %d times, want never", got)
	}
	if got := a.front.accepted.Load(); got != 0 {
		t.Errorf("A was dialed %d times, want never", got)
	}
}

func TestPaths_SetUplinksWakesTheProbe(t *testing.T) {
	r := newUplinkRig(t, Config{})
	a := r.startStandin(t, proxytest.Options{})
	b := r.startStandin(t, proxytest.Options{})
	r.direct.down.Store(true)
	routeA := a.route(t, uplinkA)
	r.c.SetUplinks([]UplinkRoute{routeA})
	runProbe(t, r.c, time.Hour)
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON: %v", err)
	}

	routeB := b.route(t, uplinkB)
	routeB.Priority = 0
	r.c.SetUplinks([]UplinkRoute{routeA, routeB})
	waitFor(t, time.Second, "B to become the active route", pathIs(r.c, ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkB}))
	toB := waitForChanges(t, r.logs, "to_uplink_node_id", uplinkB)
	wantAttrs(t, toB, map[string]string{"reason": "preferred", "from_uplink_node_id": uplinkA})
}

// net/http cancels a dial nobody waits for when idle connections are
// closed. Such a dial fails on a route that works, so it moves no path,
// runs no discovery and logs nothing, although another route would work.
func TestPaths_CanceledDialMovesNothing(t *testing.T) {
	shortenDiscovery(t, 0)
	r := newUplinkRig(t, Config{})
	a := r.startStandin(t, proxytest.Options{})
	b := r.startStandin(t, proxytest.Options{})
	r.direct.down.Store(true)
	routeA, routeB := a.route(t, uplinkA), b.route(t, uplinkB)
	routeB.Priority = 200
	r.c.SetUplinks([]UplinkRoute{routeA, routeB})
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON: %v", err)
	}
	d := &fakeDiscoverer{}
	r.c.SetDiscoverer(d)
	lines, tunnelsB := pathLineCount(r.logs), b.proxy.Stats().Tunnels

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	conn, err := r.c.dialControlPlane(ctx, "tcp", r.c.cpAddress)
	if err == nil {
		_ = conn.Close()
		t.Fatal("the canceled dial returned a connection, want its error")
	}
	if got, want := r.c.Path(), (ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkA}); got != want {
		t.Errorf("Path() after the canceled dial = %+v, want %+v", got, want)
	}
	if got := b.proxy.Stats().Tunnels - tunnelsB; got != 0 {
		t.Errorf("B carried %d new tunnels, want none", got)
	}
	if n := len(d.recorded()); n != 0 {
		t.Errorf("Discover called %d times, want never", n)
	}
	if n := pathLineCount(r.logs) - lines; n != 0 {
		t.Errorf("the canceled dial logged %d path lines, want none", n)
	}
}

func TestPaths_ProbeEndsWithItsContext(t *testing.T) {
	c := newProxyClient(t, Config{BaseURL: "https://cp.example"}, discardLogger())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.RunPathProbe(ctx)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunPathProbe did not return after its context ended")
	}
}

// A retained A ranks above B, so the probe would try it again if it were
// still ranked once B took over.
func TestPaths_DropsARetainedRouteOnceAnotherIsActive(t *testing.T) {
	const interval = 50 * time.Millisecond
	r := newUplinkRig(t, Config{})
	a := r.startStandin(t, proxytest.Options{})
	b := r.startStandin(t, proxytest.Options{})
	r.direct.down.Store(true)
	routeA, routeB := a.route(t, uplinkA), b.route(t, uplinkB)
	routeB.Priority = 200
	r.c.SetUplinks([]UplinkRoute{routeA})
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON: %v", err)
	}
	routeA.Retained = true
	r.c.SetUplinks([]UplinkRoute{routeA, routeB})
	runProbe(t, r.c, interval)

	a.front.setDown(true)
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON after A failed: %v", err)
	}
	if got, want := r.c.Path(), (ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkB}); got != want {
		t.Fatalf("Path() after A failed = %+v, want %+v", got, want)
	}
	dials := a.front.accepted.Load()
	a.front.setDown(false)
	time.Sleep(10 * interval)
	if got := a.front.accepted.Load() - dials; got != 0 {
		t.Errorf("A was dialed %d times after B took over, want never", got)
	}
}

func TestPaths_EventStreamKeepsItsPath(t *testing.T) {
	const interval = 50 * time.Millisecond
	mux := http.NewServeMux()
	mux.Handle("/", okJSONHandler())
	mux.HandleFunc("GET /v1/nodes/n1/events", func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		for {
			if _, err := io.WriteString(w, "data: tick\n\n"); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-time.After(20 * time.Millisecond):
			case <-req.Context().Done():
				return
			}
		}
	})
	r := newUplinkRigServing(t, Config{}, mux)
	a := r.startStandin(t, proxytest.Options{})
	r.direct.down.Store(true)
	r.c.SetUplinks([]UplinkRoute{a.route(t, uplinkA)})

	resp, err := r.c.ConnectSSE(context.Background(), "n1", "")
	if err != nil {
		t.Fatalf("ConnectSSE: %v", err)
	}
	defer resp.Body.Close()
	stream := bufio.NewReader(resp.Body)
	readTick := func(when string) {
		t.Helper()
		if line, err := stream.ReadString('\n'); err != nil || line != "data: tick\n" {
			t.Fatalf("read %q (%v) from the stream %s, want a tick", line, err, when)
		}
		_, _ = stream.ReadString('\n')
	}
	readTick("through A")

	r.direct.down.Store(false)
	runProbe(t, r.c, interval)
	waitFor(t, 5*time.Second, "the return to the direct route", pathIs(r.c, ControlPlanePath{Kind: ControlPlanePathDirect}))
	for range 3 {
		readTick("after the return")
	}

	tunnels, dials := a.proxy.Stats().Tunnels, r.direct.dials.Load()
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON after the return: %v", err)
	}
	if got := a.proxy.Stats().Tunnels; got != tunnels {
		t.Errorf("A carried %d new tunnels, want none", got-tunnels)
	}
	if r.direct.dials.Load() == dials {
		t.Error("the request after the return did not dial the direct route")
	}
}

// heldResponse is a control plane route, GET /v1/held, whose answer waits
// until the test releases it, so the request's connection is busy while the
// test changes the path.
type heldResponse struct {
	entered, release chan struct{}
}

// newHeldResponse returns a heldResponse and a handler that serves it beside
// okJSONHandler for every other path.
func newHeldResponse() (*heldResponse, http.Handler) {
	h := &heldResponse{entered: make(chan struct{}), release: make(chan struct{})}
	var once sync.Once
	mux := http.NewServeMux()
	mux.Handle("/", okJSONHandler())
	mux.HandleFunc("GET /v1/held", func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(h.entered) })
		select {
		case <-h.release:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{}")
	})
	return h, mux
}

// start sends GET /v1/held through c and returns once the control plane
// holds it. The returned channel yields the request's error after the test
// released it and the body was read to its end, which hands the connection
// back to the idle pool before the read returns.
func (h *heldResponse) start(t *testing.T, c *ControlPlane, baseURL string) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		resp, err := c.httpClient.Get(baseURL + "/v1/held")
		if err != nil {
			done <- err
			return
		}
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		done <- err
	}()
	select {
	case <-h.entered:
	case err := <-done:
		t.Fatalf("the held request ended before the control plane held it: %v", err)
	}
	return done
}

// getTracingReuse sends GET /v1/health through c, reads the answer to its
// end and returns, for each connection net/http took for it, whether that
// connection was reused.
func getTracingReuse(t *testing.T, c *ControlPlane, baseURL string) []bool {
	t.Helper()
	var reused []bool
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = append(reused, info.Reused) }}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, baseURL+"/v1/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		t.Fatalf("GET after the path changed: %v", err)
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatalf("read the answer: %v", err)
	}
	return reused
}

// A connection busy while SetProxy replaced route 0 returns to the idle
// pool when its answer ends, once a request started after the change, as
// the pull a trial triggers does: net/http closes a connection that turns
// idle after CloseIdleConnections only until its next request. The request
// that takes the busy connection fails before writing a byte, and net/http
// sends it again on a new connection through the new proxy, so a request
// after the change never travels the old path.
func TestPaths_ConnectionBusyAtSetProxyIsNotReused(t *testing.T) {
	ca := tlstest.NewCA(t)
	held, handler := newHeldResponse()
	cp := ca.Server(t, handler)
	c := newProxyClient(t, Config{BaseURL: cp.URL, TLSCAFile: ca.File()}, discardLogger())
	trustOnly(t, c, ca)
	p := startProxy(t, proxytest.Options{})

	done := held.start(t, c, cp.URL)
	if err := c.SetProxy(&ProxyOverride{URL: "http://" + p.Addr().String()}); err != nil {
		t.Fatalf("SetProxy: %v", err)
	}
	if err := getHealth(c); err != nil {
		t.Fatalf("GetJSON after SetProxy: %v", err)
	}
	close(held.release)
	if err := <-done; err != nil {
		t.Fatalf("the held request: %v", err)
	}

	if got, want := getTracingReuse(t, c, cp.URL), []bool{true, false}; !slices.Equal(got, want) {
		t.Errorf("connections taken (reused) = %v, want %v: the busy one, then a new one", got, want)
	}
	if got := p.Stats().Tunnels; got != 2 {
		t.Errorf("proxy tunnels = %d, want 2: the two requests after SetProxy", got)
	}
}

// The same holds when the active route moves from one uplink Node to
// another: the connection through A that was busy at the move does not
// carry the next request, B does.
func TestPaths_ConnectionBusyAtARouteChangeIsNotReused(t *testing.T) {
	held, handler := newHeldResponse()
	r := newUplinkRigServing(t, Config{}, handler)
	a := r.startStandin(t, proxytest.Options{})
	b := r.startStandin(t, proxytest.Options{})
	r.direct.down.Store(true)
	routeA, routeB := a.route(t, uplinkA), b.route(t, uplinkB)
	routeB.Priority = 200
	r.c.SetUplinks([]UplinkRoute{routeA, routeB})
	runProbe(t, r.c, time.Hour)

	done := held.start(t, r.c, r.cp.URL)
	if got, want := r.c.Path(), (ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkA}); got != want {
		t.Fatalf("Path() with the held request = %+v, want %+v", got, want)
	}
	routeB.Priority = 0
	r.c.SetUplinks([]UplinkRoute{routeA, routeB})
	waitFor(t, 5*time.Second, "B to become the active route", pathIs(r.c, ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkB}))
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON after the move: %v", err)
	}
	close(held.release)
	if err := <-done; err != nil {
		t.Fatalf("the held request: %v", err)
	}

	tunnelsA, tunnelsB := a.proxy.Stats().Tunnels, b.proxy.Stats().Tunnels
	if got, want := getTracingReuse(t, r.c, r.cp.URL), []bool{true, false}; !slices.Equal(got, want) {
		t.Errorf("connections taken (reused) = %v, want %v: the busy one, then a new one", got, want)
	}
	if got := b.proxy.Stats().Tunnels - tunnelsB; got != 1 {
		t.Errorf("B carried %d new tunnels, want 1", got)
	}
	if got := a.proxy.Stats().Tunnels - tunnelsA; got != 0 {
		t.Errorf("A carried %d new tunnels, want none", got)
	}
}

// A session connection opened before a path change keeps carrying its
// bytes after it: the guard leaves a WebSocket alone.
func TestPaths_SessionConnectionOutlivesAPathChange(t *testing.T) {
	ca := tlstest.NewCA(t)
	mux := http.NewServeMux()
	mux.Handle("/", okJSONHandler())
	mux.HandleFunc("GET /v1/nodes/n1/sessions/s1/connections/c1", func(w http.ResponseWriter, r *http.Request) {
		if ws := acceptSessionConn(t, w, r); ws != nil {
			conn := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
			_, _ = io.Copy(conn, conn)
		}
	})
	cp := ca.Server(t, mux)
	c := newProxyClient(t, Config{BaseURL: cp.URL, TLSCAFile: ca.File()}, discardLogger())
	trustOnly(t, c, ca)
	p := startProxy(t, proxytest.Options{})

	conn := openTestSessionConn(t, c)
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	echo := func(when, msg string) {
		t.Helper()
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatalf("write to the session connection %s: %v", when, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != msg {
			t.Fatalf("session connection %s returned %q (%v), want %q", when, got, err, msg)
		}
	}
	echo("before the change", "ping")

	if err := c.SetProxy(&ProxyOverride{URL: "http://" + p.Addr().String()}); err != nil {
		t.Fatalf("SetProxy: %v", err)
	}
	echo("after the change", "pong")
	if err := getHealth(c); err != nil {
		t.Fatalf("GetJSON after the change: %v", err)
	}
	if got := p.Stats().Tunnels; got != 1 {
		t.Errorf("proxy tunnels = %d, want 1: the request after the change", got)
	}
}

// pausedUploadHalf is the size of each half of a pausedUpload's body.
const pausedUploadHalf = 1 << 20

// pausedUpload is a control plane route, POST /v1/upload, that reads the
// request body to its end, and a request body for it whose second half
// waits until the test resumes it, so the body is in flight while the test
// changes the path.
type pausedUpload struct {
	paused, resume chan struct{}
	resumeOnce     sync.Once
	// received yields the number of body bytes the control plane read.
	received chan int64
}

// newPausedUpload returns a pausedUpload and a handler that serves it beside
// okJSONHandler for every other path.
func newPausedUpload() (*pausedUpload, http.Handler) {
	u := &pausedUpload{paused: make(chan struct{}), resume: make(chan struct{}), received: make(chan int64, 1)}
	mux := http.NewServeMux()
	mux.Handle("/", okJSONHandler())
	mux.HandleFunc("POST /v1/upload", func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		u.received <- n
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{}")
	})
	return u, mux
}

// Read is the pause between the halves of the body: it tells the test that
// the first half was written and returns io.EOF once the test resumed.
func (u *pausedUpload) Read([]byte) (int, error) {
	close(u.paused)
	<-u.resume
	return 0, io.EOF
}

// resumeBody lets the second half of the body follow the first.
func (u *pausedUpload) resumeBody() {
	u.resumeOnce.Do(func() { close(u.resume) })
}

// start sends POST /v1/upload through c and returns once the first half of
// its body was written to the connection. The returned channel yields the
// request's error after the test resumed the body and the answer was read
// to its end, which hands the connection back to the idle pool before the
// read returns.
func (u *pausedUpload) start(t *testing.T, c *ControlPlane, baseURL string) <-chan error {
	t.Helper()
	t.Cleanup(u.resumeBody)
	half := strings.Repeat("x", pausedUploadHalf)
	body := io.MultiReader(strings.NewReader(half), u, strings.NewReader(half))
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/v1/upload", body)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = 2 * pausedUploadHalf
	done := make(chan error, 1)
	go func() {
		resp, err := c.httpClient.Do(req)
		if err != nil {
			done <- err
			return
		}
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		done <- err
	}()
	select {
	case <-u.paused:
	case err := <-done:
		t.Fatalf("the upload ended before the first half of its body was written: %v", err)
	}
	return done
}

// finish resumes the body and fails the test unless the upload succeeded
// with the whole body read by the control plane.
func (u *pausedUpload) finish(t *testing.T, done <-chan error) {
	t.Helper()
	u.resumeBody()
	if err := <-done; err != nil {
		t.Fatalf("the upload whose body was in flight at the path change: %v", err)
	}
	if got := <-u.received; got != 2*pausedUploadHalf {
		t.Errorf("the control plane read %d bytes of the upload, want %d", got, 2*pausedUploadHalf)
	}
}

// A request whose body is still being written when SetProxy replaces
// route 0 finishes on the direct route it started on: the guard checks the
// first write of a request only, and net/http would not send the request
// again once part of its body was written. Its connection then carries no
// later request: the next one fails on it with nothing written and goes
// through the new proxy.
func TestPaths_BodyInFlightAtSetProxyFinishesOnItsRoute(t *testing.T) {
	ca := tlstest.NewCA(t)
	upload, handler := newPausedUpload()
	cp := ca.Server(t, handler)
	c := newProxyClient(t, Config{BaseURL: cp.URL, TLSCAFile: ca.File()}, discardLogger())
	trustOnly(t, c, ca)
	p := startProxy(t, proxytest.Options{})

	done := upload.start(t, c, cp.URL)
	if err := c.SetProxy(&ProxyOverride{URL: "http://" + p.Addr().String()}); err != nil {
		t.Fatalf("SetProxy: %v", err)
	}
	if err := getHealth(c); err != nil {
		t.Fatalf("GetJSON after SetProxy: %v", err)
	}
	upload.finish(t, done)
	if got := p.Stats().Tunnels; got != 1 {
		t.Fatalf("proxy tunnels after the upload = %d, want 1: the request after SetProxy", got)
	}

	if got, want := getTracingReuse(t, c, cp.URL), []bool{true, false}; !slices.Equal(got, want) {
		t.Errorf("connections taken (reused) = %v, want %v: the upload's, then a new one", got, want)
	}
	if got := p.Stats().Tunnels; got != 2 {
		t.Errorf("proxy tunnels = %d, want 2: the two requests after SetProxy", got)
	}
}

// The same holds when the probe moves the active route from one uplink
// Node to another: the body in flight through A finishes through A, and B
// carries the request after it.
func TestPaths_BodyInFlightAtARouteChangeFinishesOnItsRoute(t *testing.T) {
	upload, handler := newPausedUpload()
	r := newUplinkRigServing(t, Config{}, handler)
	a := r.startStandin(t, proxytest.Options{})
	b := r.startStandin(t, proxytest.Options{})
	r.direct.down.Store(true)
	routeA, routeB := a.route(t, uplinkA), b.route(t, uplinkB)
	routeB.Priority = 200
	r.c.SetUplinks([]UplinkRoute{routeA, routeB})
	runProbe(t, r.c, time.Hour)

	done := upload.start(t, r.c, r.cp.URL)
	if got, want := r.c.Path(), (ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkA}); got != want {
		t.Fatalf("Path() with the upload in flight = %+v, want %+v", got, want)
	}
	routeB.Priority = 0
	r.c.SetUplinks([]UplinkRoute{routeA, routeB})
	waitFor(t, 5*time.Second, "B to become the active route", pathIs(r.c, ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkB}))
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON after the move: %v", err)
	}
	tunnelsA := a.proxy.Stats().Tunnels
	upload.finish(t, done)

	tunnelsB := b.proxy.Stats().Tunnels
	if got, want := getTracingReuse(t, r.c, r.cp.URL), []bool{true, false}; !slices.Equal(got, want) {
		t.Errorf("connections taken (reused) = %v, want %v: the upload's, then a new one", got, want)
	}
	if got := b.proxy.Stats().Tunnels - tunnelsB; got != 1 {
		t.Errorf("B carried %d new tunnels, want 1", got)
	}
	if got := a.proxy.Stats().Tunnels - tunnelsA; got != 0 {
		t.Errorf("A carried %d new tunnels after the upload, want none", got)
	}
}

// uplinkD is a fourth uplink Node, which the discovery tests use.
const uplinkD = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d4"

// discoverCall is one call of a fakeDiscoverer: its controlPlane argument,
// when it came, and its context's deadline.
type discoverCall struct {
	controlPlane string
	at           time.Time
	deadline     time.Time
	hasDeadline  bool
}

// fakeDiscoverer is a Discoverer that records each call and returns its
// routes. With block set a call returns nothing once its context ends; with
// hold set it returns its routes after hold, or earlier when its context
// ends. before, when set, runs at the start of each call.
type fakeDiscoverer struct {
	routes []UplinkRoute
	block  bool
	hold   time.Duration
	before func()

	mu    sync.Mutex
	calls []discoverCall
}

func (d *fakeDiscoverer) Discover(ctx context.Context, controlPlane string) []UplinkRoute {
	call := discoverCall{controlPlane: controlPlane, at: time.Now()}
	call.deadline, call.hasDeadline = ctx.Deadline()
	d.mu.Lock()
	d.calls = append(d.calls, call)
	d.mu.Unlock()
	if d.before != nil {
		d.before()
	}
	switch {
	case d.block:
		<-ctx.Done()
		return nil
	case d.hold > 0:
		select {
		case <-time.After(d.hold):
		case <-ctx.Done():
		}
	}
	return slices.Clone(d.routes)
}

// recorded returns the calls so far.
func (d *fakeDiscoverer) recorded() []discoverCall {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.calls)
}

// waitOutInterval returns once the discovery of the last call started at
// least discoveryInterval ago, so the next failed dial discovers again.
func (d *fakeDiscoverer) waitOutInterval(t *testing.T) {
	t.Helper()
	calls := d.recorded()
	if len(calls) == 0 {
		t.Fatal("no discovery ran, want one to wait out")
	}
	time.Sleep(time.Until(calls[len(calls)-1].at.Add(discoveryInterval)))
}

// shortenDiscovery sets discoveryInterval to 200 ms, and discoveryTimeout to
// timeout unless that is zero, until the test ends.
func shortenDiscovery(t *testing.T, timeout time.Duration) {
	t.Helper()
	oldInterval, oldTimeout := discoveryInterval, discoveryTimeout
	discoveryInterval = 200 * time.Millisecond
	if timeout != 0 {
		discoveryTimeout = timeout
	}
	t.Cleanup(func() { discoveryInterval, discoveryTimeout = oldInterval, oldTimeout })
}

// discovered returns u as a route a discovery found from source.
func discovered(u UplinkRoute, source string) UplinkRoute {
	u.Discovered = source
	return u
}

// closedRoute returns a route for nodeID at a closed loopback port, whose
// fingerprint pins a key no listener holds.
func closedRoute(t *testing.T, nodeID string) UplinkRoute {
	t.Helper()
	host, port := splitAddr(t, closedAddr(t))
	_, pin := standinTLS(t)
	return UplinkRoute{NodeID: nodeID, Addresses: []string{host}, Port: port, Priority: 100, Fingerprint: pin}
}

// wantOwnDialError fails unless err holds the direct route's *net.OpError
// with Op dial and no join of several routes' errors.
func wantOwnDialError(t *testing.T, err error) {
	t.Helper()
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Op != "dial" {
		t.Errorf("error = %v, want the direct route's *net.OpError with Op dial", err)
	}
	var joined interface{ Unwrap() []error }
	if errors.As(err, &joined) {
		t.Errorf("error = %v, want the direct route's own error, not a join", err)
	}
}

// joinedErrors returns the errors that err joins, failing the test when it
// joins none.
func joinedErrors(t *testing.T, err error) []error {
	t.Helper()
	var joined interface{ Unwrap() []error }
	if !errors.As(err, &joined) {
		t.Fatalf("error %v joins no errors", err)
	}
	return joined.Unwrap()
}

// uplinkErrorsOf returns every *UplinkError in err's tree, depth first.
func uplinkErrorsOf(err error) []*UplinkError {
	var out []*UplinkError
	var walk func(error)
	walk = func(err error) {
		if uerr, ok := err.(*UplinkError); ok {
			out = append(out, uerr)
			return
		}
		switch e := err.(type) {
		case interface{ Unwrap() []error }:
			for _, inner := range e.Unwrap() {
				walk(inner)
			}
		case interface{ Unwrap() error }:
			if inner := e.Unwrap(); inner != nil {
				walk(inner)
			}
		}
	}
	walk(err)
	return out
}

func TestPaths_DiscoveryFindingNothingKeepsTheRouteError(t *testing.T) {
	shortenDiscovery(t, 0)
	logs := &logCapture{}
	addr := closedAddr(t)
	c := newProxyClient(t, Config{BaseURL: "https://" + addr}, slog.New(logs))
	d := &fakeDiscoverer{}
	c.SetDiscoverer(d)

	wantOwnDialError(t, getHealth(c))
	if n := pathLineCount(logs); n != 0 {
		t.Errorf("logged %d path lines, want none", n)
	}
	calls := d.recorded()
	if len(calls) != 1 || calls[0].controlPlane != addr {
		t.Errorf("Discover calls = %+v, want one with %q", calls, addr)
	}
}

func TestPaths_DiscoveryRunsOncePerInterval(t *testing.T) {
	shortenDiscovery(t, 0)
	c := newProxyClient(t, Config{BaseURL: "https://" + closedAddr(t)}, discardLogger())
	d := &fakeDiscoverer{}
	c.SetDiscoverer(d)

	for i := range 2 {
		wantOwnDialError(t, getHealth(c))
		if n := len(d.recorded()); n != 1 {
			t.Fatalf("Discover called %d times after request %d, want once", n, i+1)
		}
	}
	d.waitOutInterval(t)
	wantOwnDialError(t, getHealth(c))
	if n := len(d.recorded()); n != 2 {
		t.Errorf("Discover called %d times after the interval, want twice", n)
	}
}

func TestPaths_DiscoveredRouteCarriesTheRequest(t *testing.T) {
	shortenDiscovery(t, 0)
	r := newUplinkRig(t, Config{})
	a := r.startStandin(t, proxytest.Options{})
	r.direct.down.Store(true)
	d := &fakeDiscoverer{routes: []UplinkRoute{discovered(a.route(t, uplinkA), "dns")}}
	r.c.SetDiscoverer(d)

	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON: %v", err)
	}
	if got, want := r.c.Path(), (ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkA}); got != want {
		t.Errorf("Path() = %+v, want %+v", got, want)
	}
	if calls := d.recorded(); len(calls) != 1 || calls[0].controlPlane != r.cpAddr {
		t.Errorf("Discover calls = %+v, want one with %q", calls, r.cpAddr)
	}
	if got := a.proxy.Stats().Tunnels; got != 1 {
		t.Errorf("stand-in tunnels = %d, want 1", got)
	}
	failed := wantLine(t, r.logs, "control plane path failed")
	if failed.level != slog.LevelWarn {
		t.Errorf("path failed at %v, want WARN", failed.level)
	}
	wantAttrs(t, failed, map[string]string{"component": "api", "path": "direct"})
	if v, ok := failed.attrs["discovered"]; ok {
		t.Errorf("the direct route's failure carries discovered=%q, want none", v)
	}
	changed := wantLine(t, r.logs, "control plane path changed")
	if changed.level != slog.LevelInfo {
		t.Errorf("path changed at %v, want INFO", changed.level)
	}
	wantAttrs(t, changed, map[string]string{
		"component": "api", "from": "direct", "to": "uplink", "to_uplink_node_id": uplinkA,
		"to_discovered": "dns", "address": a.front.addr(), "reason": "failover",
	})
}

func TestPaths_DiscoveryIsBounded(t *testing.T) {
	shortenDiscovery(t, 300*time.Millisecond)
	c := newProxyClient(t, Config{BaseURL: "https://" + closedAddr(t)}, discardLogger())
	d := &fakeDiscoverer{block: true}
	c.SetDiscoverer(d)

	start := time.Now()
	err := getHealth(c)
	if elapsed := time.Since(start); elapsed > discoveryTimeout+time.Second {
		t.Errorf("the request failed after %v, want within %v", elapsed, discoveryTimeout+time.Second)
	}
	wantOwnDialError(t, err)
	calls := d.recorded()
	if len(calls) != 1 {
		t.Fatalf("Discover called %d times, want once", len(calls))
	}
	if !calls[0].hasDeadline {
		t.Fatal("Discover's context has no deadline")
	}
	if away := calls[0].deadline.Sub(calls[0].at); away > discoveryTimeout {
		t.Errorf("Discover's deadline was %v away, want at most %v", away, discoveryTimeout)
	}
}

func TestPaths_DiscoveryNeverRuns(t *testing.T) {
	tests := []struct {
		name string
		cfg  func(addr string) Config
		set  func(c *ControlPlane, d Discoverer)
	}{
		{
			name: "without a discoverer",
			cfg:  func(addr string) Config { return Config{BaseURL: "https://" + addr} },
			set:  func(*ControlPlane, Discoverer) {},
		},
		{
			name: "after SetDiscoverer(nil)",
			cfg:  func(addr string) Config { return Config{BaseURL: "https://" + addr} },
			set: func(c *ControlPlane, d Discoverer) {
				c.SetDiscoverer(d)
				c.SetDiscoverer(nil)
			},
		},
		{
			name: "with tls_insecure_skip_verify",
			cfg:  func(addr string) Config { return Config{BaseURL: "https://" + addr, TLSInsecureSkipVerify: true} },
			set:  func(c *ControlPlane, d Discoverer) { c.SetDiscoverer(d) },
		},
		{
			name: "with an http base URL",
			cfg:  func(addr string) Config { return Config{BaseURL: "http://" + addr} },
			set:  func(c *ControlPlane, d Discoverer) { c.SetDiscoverer(d) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			shortenDiscovery(t, 0)
			logs := &logCapture{}
			c := newProxyClient(t, tt.cfg(closedAddr(t)), slog.New(logs))
			d := &fakeDiscoverer{}
			tt.set(c, d)

			for range 2 {
				wantOwnDialError(t, getHealth(c))
			}
			if n := len(d.recorded()); n != 0 {
				t.Errorf("Discover called %d times, want never", n)
			}
			if n := pathLineCount(logs); n != 0 {
				t.Errorf("logged %d path lines, want none", n)
			}
		})
	}

	t.Run("while a local route works", func(t *testing.T) {
		shortenDiscovery(t, 0)
		r := newUplinkRig(t, Config{})
		s := r.startStandin(t, proxytest.Options{})
		host, port := splitAddr(t, s.front.addr())
		c := newProxyClient(t, Config{
			BaseURL:   r.cp.URL,
			TLSCAFile: r.ca.File(),
			Uplinks: []UplinkConfig{{
				NodeID: uplinkA, Addresses: []string{host}, Port: port,
				Fingerprint: base64.StdEncoding.EncodeToString(s.pin[:]),
			}},
		}, discardLogger())
		gateDirect(t, c).down.Store(true)
		d := &fakeDiscoverer{}
		c.SetDiscoverer(d)

		for i := range 3 {
			c.httpClient.CloseIdleConnections()
			if err := getHealth(c); err != nil {
				t.Fatalf("GetJSON %d through the local route: %v", i+1, err)
			}
		}
		if got, want := c.Path(), (ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkA}); got != want {
			t.Errorf("Path() = %+v, want %+v", got, want)
		}
		if n := len(d.recorded()); n != 0 {
			t.Errorf("Discover called %d times while the local route works, want never", n)
		}
	})
}

// The local route C and the pull route A fail before the discovery runs,
// and both discovered routes fail after it.
func TestPaths_DiscoveryAfterEveryKnownRouteFailed(t *testing.T) {
	shortenDiscovery(t, 0)
	local := closedRoute(t, uplinkC)
	r := newUplinkRig(t, Config{Uplinks: []UplinkConfig{{
		NodeID: local.NodeID, Addresses: local.Addresses, Port: local.Port,
		Fingerprint: base64.StdEncoding.EncodeToString(local.Fingerprint[:]),
	}}})
	a := r.startStandin(t, proxytest.Options{})
	pull := a.route(t, uplinkA)
	_, pull.Fingerprint = standinTLS(t)
	r.c.SetUplinks([]UplinkRoute{pull})
	b := r.startStandin(t, proxytest.Options{})
	viaDNS := b.route(t, uplinkB)
	_, viaDNS.Fingerprint = standinTLS(t)

	failedBefore := -1
	d := &fakeDiscoverer{
		routes: []UplinkRoute{discovered(viaDNS, "dns"), discovered(closedRoute(t, uplinkD), "mdns")},
		before: func() { failedBefore = len(r.logs.find("control plane path failed")) },
	}
	r.direct.down.Store(true)
	r.c.SetDiscoverer(d)

	err := getHealth(r.c)
	if n := len(d.recorded()); n != 1 {
		t.Fatalf("Discover called %d times, want once", n)
	}
	if failedBefore != 3 {
		t.Errorf("%d path failures were logged when Discover ran, want 3: direct, A and C", failedBefore)
	}
	if got := b.front.accepted.Load(); got == 0 {
		t.Error("the discovered route through B was not tried")
	}

	errs := joinedErrors(t, err)
	if len(errs) != 5 {
		t.Fatalf("GetJSON joins %d errors, want 5: %v", len(errs), err)
	}
	var opErr *net.OpError
	if !errors.As(errs[0], &opErr) || opErr.Op != "dial" || len(uplinkErrorsOf(errs[0])) != 0 {
		t.Errorf("error 1 = %v, want the direct route's", errs[0])
	}
	for i, id := range []string{uplinkA, uplinkC, uplinkB, uplinkD} {
		if got := uplinkErrorOf(t, errs[i+1]).NodeID; got != id {
			t.Errorf("error %d names uplink Node %s, want %s", i+2, got, id)
		}
	}

	unreachable := wantLine(t, r.logs, "control plane unreachable on every path")
	wantAttrs(t, unreachable, map[string]string{"component": "api", "paths": "5"})
	for id, source := range map[string]string{uplinkB: "dns", uplinkD: "mdns"} {
		var lines []capturedLog
		for _, e := range r.logs.find("control plane path failed") {
			if e.attrs["uplink_node_id"] == id {
				lines = append(lines, e)
			}
		}
		if len(lines) != 1 {
			t.Errorf("logged the failure of %s %d times, want once", id, len(lines))
			continue
		}
		wantAttrs(t, lines[0], map[string]string{"path": "uplink", "discovered": source})
	}
}

func TestPaths_DiscoveredRoutesRankLast(t *testing.T) {
	shortenDiscovery(t, 0)
	const local = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a000"
	priority := 65535
	localRoute := closedRoute(t, local)
	r := newUplinkRig(t, Config{Uplinks: []UplinkConfig{{
		NodeID: local, Addresses: localRoute.Addresses, Port: localRoute.Port, Priority: &priority,
		Fingerprint: base64.StdEncoding.EncodeToString(localRoute.Fingerprint[:]),
	}}})
	pullA, pullB := closedRoute(t, uplinkA), closedRoute(t, uplinkB)
	pullA.Priority, pullB.Priority = 65535, 0
	r.c.SetUplinks([]UplinkRoute{pullA, pullB})
	first := closedRoute(t, uplinkC)
	first.Priority = 0
	d := &fakeDiscoverer{routes: []UplinkRoute{discovered(first, "dns")}}
	r.direct.down.Store(true)
	r.c.SetDiscoverer(d)

	if err := getHealth(r.c); err == nil {
		t.Fatal("GetJSON = nil, want every route to fail")
	}
	uplink := func(id string) ControlPlanePath {
		return ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: id}
	}
	want := []ControlPlanePath{{Kind: ControlPlanePathDirect}, uplink(uplinkB), uplink(uplinkA), uplink(local), uplink(uplinkC)}
	if got := r.c.rankedPaths(); !slices.Equal(got, want) {
		t.Errorf("ranking = %v, want %v", got, want)
	}
}

// The local route to A fails, and the discovery finds A's listener under
// another node id.
func TestPaths_DiscoveredRouteTakesTheKeyOfItsFingerprint(t *testing.T) {
	shortenDiscovery(t, 0)
	r := newUplinkRig(t, Config{})
	s := r.startStandin(t, proxytest.Options{Username: uplinkKeyName, Password: uplinkKeySecret})
	_, closedPort := splitAddr(t, closedAddr(t))
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte(uplinkKeySecret), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := &logCapture{}
	c := newProxyClient(t, Config{
		BaseURL:   r.cp.URL,
		TLSCAFile: r.ca.File(),
		Uplinks: []UplinkConfig{{
			NodeID: uplinkA, Addresses: []string{"127.0.0.1"}, Port: closedPort,
			Fingerprint: base64.StdEncoding.EncodeToString(s.pin[:]),
			AccessKey:   &UplinkAccessKeyConfig{Name: uplinkKeyName, SecretFile: secret},
		}},
	}, slog.New(logs))
	gateDirect(t, c).down.Store(true)
	c.SetDiscoverer(&fakeDiscoverer{routes: []UplinkRoute{discovered(s.route(t, uplinkB), "dns")}})

	before := s.proxy.Stats()
	err := getHealth(c)
	if err != nil {
		t.Fatalf("GetJSON through the discovered route: %v", err)
	}
	after := s.proxy.Stats()
	if after.Tunnels-before.Tunnels != 1 || after.RefusedAuth != before.RefusedAuth {
		t.Errorf("stand-in stats %+v after %+v, want one more tunnel and no 407", after, before)
	}
	if got, want := c.Path(), (ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkA}); got != want {
		t.Errorf("Path() = %+v, want %+v", got, want)
	}
	changed := wantLine(t, logs, "control plane path changed")
	wantAttrs(t, changed, map[string]string{"to_uplink_node_id": uplinkA, "to_discovered": "dns", "reason": "failover"})
	wantNoSecrets(t, logs, err)
}

// A pull route with a key fails, and the discovered listener's key is one
// no route pins. The record itself carries a key, which the client drops.
func TestPaths_DiscoveredRouteWithAnUnknownFingerprintGetsNoKey(t *testing.T) {
	shortenDiscovery(t, 0)
	r := newUplinkRig(t, Config{})
	cfg, pin := standinTLS(t)
	type connect struct {
		method        string
		authorization bool
	}
	seen := make(chan connect, 4)
	listener := fakeControlPlaneListener(t, func(conn net.Conn) {
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		tlsConn := tls.Server(conn, cfg)
		req, err := http.ReadRequest(bufio.NewReader(tlsConn))
		if err != nil {
			return
		}
		_, authorization := req.Header["Proxy-Authorization"]
		seen <- connect{req.Method, authorization}
		_, _ = io.WriteString(tlsConn, "HTTP/1.1 407 Proxy Authentication Required\r\n"+
			"Proxy-Authenticate: Basic realm=\"uplink\"\r\nContent-Length: 0\r\n\r\n")
	})
	host, port := splitAddr(t, strings.TrimPrefix(listener, "http://"))
	r.c.SetUplinks([]UplinkRoute{withKey(closedRoute(t, uplinkA))})
	r.c.SetDiscoverer(&fakeDiscoverer{routes: []UplinkRoute{withKey(UplinkRoute{
		NodeID: uplinkB, Addresses: []string{host}, Port: port, Priority: 100, Fingerprint: pin, Discovered: "dns",
	})}})
	r.direct.down.Store(true)

	err := getHealth(r.c)
	var refusal *UplinkError
	for _, uerr := range uplinkErrorsOf(err) {
		if uerr.NodeID == uplinkB {
			refusal = uerr
		}
	}
	if refusal == nil || refusal.StatusCode != 407 {
		t.Errorf("GetJSON = %v, want B's *UplinkError with StatusCode 407", err)
	}
	select {
	case got := <-seen:
		if got.method != http.MethodConnect || got.authorization {
			t.Errorf("the listener read %+v, want a CONNECT without Proxy-Authorization", got)
		}
	default:
		t.Fatal("the listener read no request")
	}
	if n := len(seen); n != 0 {
		t.Errorf("the listener read %d more requests, want none", n)
	}
	wantNoSecrets(t, r.logs, err)
}

func TestPaths_DiscoveryContradictingAPullRouteIsNotDialed(t *testing.T) {
	const contradicts = "discovered uplink Node contradicts a known one"
	shortenDiscovery(t, 0)
	r := newUplinkRig(t, Config{})
	s := r.startStandin(t, proxytest.Options{})
	pull := closedRoute(t, uplinkA)
	r.c.SetUplinks([]UplinkRoute{pull})
	d := &fakeDiscoverer{routes: []UplinkRoute{discovered(s.route(t, uplinkA), "mdns")}}
	r.direct.down.Store(true)
	r.c.SetDiscoverer(d)

	if err := getHealth(r.c); err == nil {
		t.Fatal("GetJSON = nil, want every route to fail")
	}
	line := wantLine(t, r.logs, contradicts)
	if line.level != slog.LevelWarn {
		t.Errorf("%q at %v, want WARN", contradicts, line.level)
	}
	wantAttrs(t, line, map[string]string{"uplink_node_id": uplinkA, "discovered": "mdns"})
	want := []ControlPlanePath{{Kind: ControlPlanePathDirect}, {Kind: ControlPlanePathUplink, UplinkNodeID: uplinkA}}
	if got := r.c.rankedPaths(); !slices.Equal(got, want) {
		t.Errorf("ranking = %v, want %v", got, want)
	}

	// Ranking again and failing again within the interval log nothing
	// more; the next discovery run logs again.
	r.c.SetUplinks([]UplinkRoute{pull})
	if err := getHealth(r.c); err == nil {
		t.Fatal("second GetJSON = nil, want every route to fail")
	}
	if n := len(r.logs.find(contradicts)); n != 1 {
		t.Errorf("logged %q %d times within one discovery run, want once", contradicts, n)
	}
	d.waitOutInterval(t)
	if err := getHealth(r.c); err == nil {
		t.Fatal("third GetJSON = nil, want every route to fail")
	}
	if calls, n := len(d.recorded()), len(r.logs.find(contradicts)); calls != 2 || n != 2 {
		t.Errorf("logged %q %d times over %d discovery runs, want once per run of 2", contradicts, n, calls)
	}
	if got := s.front.accepted.Load(); got != 0 {
		t.Errorf("the contradicting listener was dialed %d times, want never", got)
	}
}

func TestPaths_DiscoveryNeverRanksTheNodeItself(t *testing.T) {
	shortenDiscovery(t, 0)
	r := newUplinkRig(t, Config{})
	s := r.startStandin(t, proxytest.Options{})
	r.c.SetNodeID(strings.ToUpper(uplinkA))
	d := &fakeDiscoverer{routes: []UplinkRoute{discovered(s.route(t, uplinkA), "dns")}}
	r.direct.down.Store(true)
	r.c.SetDiscoverer(d)

	wantOwnDialError(t, getHealth(r.c))
	if n := len(d.recorded()); n != 1 {
		t.Errorf("Discover called %d times, want once", n)
	}
	if got := s.front.accepted.Load(); got != 0 {
		t.Errorf("the node's own listener was dialed %d times, want never", got)
	}
	if got, want := r.c.rankedPaths(), []ControlPlanePath{{Kind: ControlPlanePathDirect}}; !slices.Equal(got, want) {
		t.Errorf("ranking = %v, want %v", got, want)
	}
	if n := pathLineCount(r.logs); n != 0 {
		t.Errorf("logged %d path lines, want none", n)
	}
}

// The probe's timing is the test's subject, so the client verifies with Go's
// own verifier on every platform (see trustOnly).
func TestPaths_ReturnsToTheDirectRouteFromADiscoveredOne(t *testing.T) {
	const interval = 50 * time.Millisecond
	shortenDiscovery(t, 0)
	r := newUplinkRig(t, Config{})
	trustOnly(t, r.c, r.ca)
	a := r.startStandin(t, proxytest.Options{})
	r.direct.down.Store(true)
	d := &fakeDiscoverer{routes: []UplinkRoute{discovered(a.route(t, uplinkA), "dns")}}
	r.c.SetDiscoverer(d)
	runProbe(t, r.c, interval)
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON: %v", err)
	}
	if got, want := r.c.Path(), (ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkA}); got != want {
		t.Fatalf("Path() = %+v, want %+v", got, want)
	}

	r.direct.down.Store(false)
	waitFor(t, 5*time.Second, "the return to the direct route", pathIs(r.c, ControlPlanePath{Kind: ControlPlanePathDirect}))
	preferred := waitForChanges(t, r.logs, "reason", "preferred")
	wantAttrs(t, preferred, map[string]string{
		"component": "api", "from": "uplink", "from_uplink_node_id": uplinkA, "from_discovered": "dns", "to": "direct",
	})
	if n := len(d.recorded()); n != 1 {
		t.Errorf("Discover called %d times, want once: the probe never discovers", n)
	}
}

func TestPaths_OneDiscoveryForConcurrentRequests(t *testing.T) {
	shortenDiscovery(t, 0)
	c := newProxyClient(t, Config{BaseURL: "https://" + closedAddr(t)}, discardLogger())
	d := &fakeDiscoverer{hold: 100 * time.Millisecond}
	c.SetDiscoverer(d)

	start := make(chan struct{})
	errs := make(chan error, 10)
	for range 10 {
		go func() {
			<-start
			errs <- getHealth(c)
		}()
	}
	close(start)
	for range 10 {
		wantOwnDialError(t, <-errs)
	}
	if n := len(d.recorded()); n != 1 {
		t.Errorf("Discover called %d times for ten concurrent requests, want once", n)
	}
}

// SetUplinkChoice([b, a]) ranks route 0, b and a, then the local route, then
// the discovered routes. The pull route c is not ranked, and neither is the
// discovered route whose fingerprint resolves to c, while a discovered
// route of an unknown node still ranks last. SetUplinkChoice(nil) restores
// the order by priority.
func TestPaths_UplinkChoiceRanking(t *testing.T) {
	shortenDiscovery(t, 0)
	const local = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a000"
	priority := 65535
	localRoute := closedRoute(t, local)
	r := newUplinkRig(t, Config{Uplinks: []UplinkConfig{{
		NodeID: local, Addresses: localRoute.Addresses, Port: localRoute.Port, Priority: &priority,
		Fingerprint: base64.StdEncoding.EncodeToString(localRoute.Fingerprint[:]),
	}}})
	pullA, pullB, pullC := closedRoute(t, uplinkA), closedRoute(t, uplinkB), closedRoute(t, uplinkC)
	pullA.Priority, pullB.Priority, pullC.Priority = 100, 200, 0
	r.c.SetUplinks([]UplinkRoute{pullA, pullB, pullC})
	asC := closedRoute(t, uplinkD)
	asC.Fingerprint = pullC.Fingerprint
	unknown := closedRoute(t, uplinkD)
	r.c.SetDiscoverer(&fakeDiscoverer{routes: []UplinkRoute{discovered(asC, "dns"), discovered(unknown, "mdns")}})
	r.c.SetUplinkChoice([]string{uplinkB, strings.ToUpper(uplinkA)})

	r.direct.down.Store(true)
	if err := getHealth(r.c); err == nil {
		t.Fatal("GetJSON = nil, want every route to fail")
	}
	uplink := func(id string) ControlPlanePath {
		return ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: id}
	}
	direct := ControlPlanePath{Kind: ControlPlanePathDirect}
	want := []ControlPlanePath{direct, uplink(uplinkB), uplink(uplinkA), uplink(local), uplink(uplinkD)}
	if got := r.c.rankedPaths(); !slices.Equal(got, want) {
		t.Errorf("ranking with the choice = %v, want %v", got, want)
	}
	if n := len(r.logs.find("discovered uplink Node contradicts a known one")); n != 0 {
		t.Errorf("logged %d contradictions, want none: the discovered route resolved to c", n)
	}

	r.c.SetUplinkChoice(nil)
	want = []ControlPlanePath{direct, uplink(uplinkC), uplink(uplinkA), uplink(uplinkB), uplink(local), uplink(uplinkC), uplink(uplinkD)}
	if got := r.c.rankedPaths(); !slices.Equal(got, want) {
		t.Errorf("ranking without a choice = %v, want %v", got, want)
	}
}

// A choice that names no pull route ranks none. The active pull route
// then is not ranked: route 0 becomes active, and the idle connection
// through the uplink Node is closed, so the next request takes a new one.
func TestPaths_UplinkChoiceWithoutPullRoutes(t *testing.T) {
	r := newUplinkRig(t, Config{})
	a := r.startStandin(t, proxytest.Options{})
	r.direct.down.Store(true)
	r.c.SetUplinks([]UplinkRoute{a.route(t, uplinkA)})
	// The failover closes the idle connections, and net/http then also
	// closes the one its request took once that is done; the second request
	// leaves a connection through A idle.
	keepAlive(t, r)
	keepAlive(t, r)
	if got, want := r.c.Path(), (ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkA}); got != want {
		t.Fatalf("Path() = %+v, want %+v", got, want)
	}

	r.direct.down.Store(false)
	r.c.SetUplinkChoice([]string{uplinkD})
	direct := ControlPlanePath{Kind: ControlPlanePathDirect}
	if got := r.c.rankedPaths(); !slices.Equal(got, []ControlPlanePath{direct}) {
		t.Errorf("ranking = %v, want route 0 alone", got)
	}
	if got := r.c.Path(); got != direct {
		t.Errorf("Path() = %+v, want %+v", got, direct)
	}
	tunnels, dials := a.proxy.Stats().Tunnels, r.direct.dials.Load()
	if got, want := getTracingReuse(t, r.c, r.cp.URL), []bool{false}; !slices.Equal(got, want) {
		t.Errorf("connections taken (reused) = %v, want %v: the idle one through A was closed", got, want)
	}
	if got := a.proxy.Stats().Tunnels; got != tunnels {
		t.Errorf("A carried %d new tunnels, want none", got-tunnels)
	}
	if r.direct.dials.Load() == dials {
		t.Error("the request after the choice did not dial the direct route")
	}
}

// SetDiscoverer(nil) removes the discovered routes from the ranking. An
// active discovered route gives way to route 0, and a discoverer set
// afterwards runs at the next failed dial although discoveryInterval has
// not passed.
func TestPaths_SetDiscovererNilDropsDiscoveredRoutes(t *testing.T) {
	r := newUplinkRig(t, Config{})
	s := r.startStandin(t, proxytest.Options{})
	found := discovered(s.route(t, uplinkD), "mdns")
	r.c.SetDiscoverer(&fakeDiscoverer{routes: []UplinkRoute{found}})
	r.direct.down.Store(true)
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON through the discovered route: %v", err)
	}
	discoveredPath := ControlPlanePath{Kind: ControlPlanePathUplink, UplinkNodeID: uplinkD}
	if got := r.c.Path(); got != discoveredPath {
		t.Fatalf("Path() = %+v, want %+v", got, discoveredPath)
	}

	r.direct.down.Store(false)
	r.c.SetDiscoverer(nil)
	direct := ControlPlanePath{Kind: ControlPlanePathDirect}
	if got := r.c.rankedPaths(); !slices.Equal(got, []ControlPlanePath{direct}) {
		t.Errorf("ranking after SetDiscoverer(nil) = %v, want route 0 alone", got)
	}
	if got := r.c.Path(); got != direct {
		t.Errorf("Path() after SetDiscoverer(nil) = %+v, want %+v", got, direct)
	}
	tunnels := s.proxy.Stats().Tunnels
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON after SetDiscoverer(nil): %v", err)
	}
	if got := s.proxy.Stats().Tunnels; got != tunnels {
		t.Errorf("the discovered route carried %d new tunnels, want none", got-tunnels)
	}

	again := &fakeDiscoverer{routes: []UplinkRoute{found}}
	r.c.SetDiscoverer(again)
	r.direct.down.Store(true)
	if err := getHealth(r.c); err != nil {
		t.Fatalf("GetJSON with a new discoverer: %v", err)
	}
	if n := len(again.recorded()); n != 1 {
		t.Errorf("the new discoverer ran %d times, want once", n)
	}
	if got := r.c.Path(); got != discoveredPath {
		t.Errorf("Path() with the new discoverer = %+v, want %+v", got, discoveredPath)
	}
}

// A discovery run in flight when SetDiscoverer is called stores nothing:
// its routes are never ranked, and the walk it served fails with the
// direct route's own error.
func TestPaths_DiscoveryInFlightAtSetDiscovererStoresNothing(t *testing.T) {
	tests := []struct {
		name string
		next Discoverer
	}{
		{name: "nil"},
		{name: "another discoverer", next: &fakeDiscoverer{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newProxyClient(t, Config{BaseURL: "https://" + closedAddr(t)}, discardLogger())
			entered, release := make(chan struct{}), make(chan struct{})
			d := &fakeDiscoverer{
				routes: []UplinkRoute{discovered(closedRoute(t, uplinkD), "mdns")},
				before: func() {
					close(entered)
					<-release
				},
			}
			c.SetDiscoverer(d)

			errs := make(chan error, 1)
			go func() { errs <- getHealth(c) }()
			select {
			case <-entered:
			case err := <-errs:
				t.Fatalf("GetJSON returned %v before the discovery ran", err)
			}
			c.SetDiscoverer(tt.next)
			close(release)
			wantOwnDialError(t, <-errs)
			if got, want := c.rankedPaths(), []ControlPlanePath{{Kind: ControlPlanePathDirect}}; !slices.Equal(got, want) {
				t.Errorf("ranking = %v, want route 0 alone", got)
			}
		})
	}
}
