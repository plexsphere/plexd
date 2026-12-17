//go:build linux && (amd64 || arm64)

package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/desktop"
)

const (
	desktopDisabledMsg  = "desktop sessions are disabled on this node; declining the session"
	desktopRowFailedMsg = "desktop session row failed; it is not posted again"
	turnedOffRow        = "session_declined turned_off"
)

// optedOutConfigs are the two switches that turn desktop sessions off.
func optedOutConfigs() map[string]Config {
	off := false
	return map[string]Config{
		"desktop_sessions_enabled: false": {DesktopSessionsEnabled: &off},
		"enabled: false":                  {Enabled: false, MaxSessions: 10, DefaultTimeout: 5 * time.Minute},
	}
}

// newOptedOutHarness wires what a node that refuses desktop sessions has: the
// reporter, and nothing that could open a screen.
func newOptedOutHarness(t *testing.T, cfg Config) *desktopHarness {
	t.Helper()
	h := newDesktopHarness(t, cfg)
	h.mgr.SetDesktopSessionDeps(DesktopSessionDeps{Reporter: h.rows})
	return h
}

func TestDispatcher_DesktopOptedOut(t *testing.T) {
	for name, cfg := range optedOutConfigs() {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newOptedOutHarness(t, cfg)
				entry := desktopEntry(desktopTestID, time.Now().Add(5*time.Minute))
				// A block that lists the entry twice still draws one row.
				snapshot := sessionsSnapshot(entry, entry)
				for range 3 {
					h.d.Handle(context.Background(), snapshot)
				}
				h.requireRows(t, turnedOffRow)
				if h.mgr.ActiveCount() != 0 {
					t.Error("a turned-off session is live")
				}
				if n := h.logged(desktopDisabledMsg); n != 1 {
					t.Errorf("the refusal was logged %d times across three pulls, want once", n)
				}
				for _, msg := range []string{"session listener setup failed", "tunneling is disabled; no listener provisioned"} {
					if h.logged(msg) != 0 {
						t.Errorf("the refusal was logged as %q", msg)
					}
				}

				// The entry leaves the pull, and nothing of it stays behind. A
				// session issued under the same id is a new one.
				if !h.mgr.optedOut.holds(desktopTestID) {
					t.Error("the turned-off session is not remembered while its entry stands")
				}
				h.d.Handle(context.Background(), sessionsSnapshot())
				if h.mgr.optedOut.holds(desktopTestID) {
					t.Error("the turned-off session is remembered after its entry left")
				}
				h.requireRows(t, turnedOffRow)
				h.d.Handle(context.Background(), snapshot)
				h.requireRows(t, turnedOffRow, turnedOffRow)
			})
		})
	}

	t.Run("a failed row is not repeated", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newOptedOutHarness(t, optedOutConfigs()["enabled: false"])
			h.rows.answer = func(ctx context.Context, _ api.DesktopActivity) error { <-ctx.Done(); return ctx.Err() }
			// Posts that get no answer are waited for together.
			expires := time.Now().Add(5 * time.Minute)
			snapshot := sessionsSnapshot(desktopEntry("sess-1", expires), desktopEntry("sess-2", expires), desktopEntry("sess-3", expires))
			start := time.Now()
			h.d.Handle(context.Background(), snapshot)
			if got := time.Since(start); got != sessionStartedReportTimeout {
				t.Errorf("the pull took %v, want %v", got, sessionStartedReportTimeout)
			}
			h.d.Handle(context.Background(), snapshot)
			if n := len(h.journal.rows()); n != 3 {
				t.Errorf("%d rows for three sessions, want 3", n)
			}
			if n := h.logged(desktopRowFailedMsg); n != 3 {
				t.Errorf("%d failures logged, want 3", n)
			}
		})
	})

	// A control plane that answers no row holds the pull for one bound, not for
	// one per kind of row: the turned_off rows go out beside the started ones.
	t.Run("beside a session_started row", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newOptedOutHarness(t, optedOutConfigs()["desktop_sessions_enabled: false"])
			deps, _ := newSSHTestDeps(t, &mockReporter{}, &fakeLauncher{})
			h.mgr.SetSSHSessionDeps(deps)
			stalled := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
			h.rows.answerStarted = stalled
			h.rows.answer = func(ctx context.Context, _ api.DesktopActivity) error { return stalled(ctx) }
			expires := time.Now().Add(5 * time.Minute)
			start := time.Now()
			h.d.Handle(context.Background(), sessionsSnapshot(sshEntry("sess-ssh", "ops", expires), desktopEntry(desktopTestID, expires)))
			if got := time.Since(start); got != sessionStartedReportTimeout {
				t.Errorf("the pull took %v, want %v", got, sessionStartedReportTimeout)
			}
			got := h.journal.with("row ")
			slices.Sort(got)
			if want := []string{"row session_declined turned_off", "row session_started ssh"}; !slices.Equal(got, want) {
				t.Errorf("rows = %q, want %q", got, want)
			}
		})
	})

	t.Run("without a reporter", func(t *testing.T) {
		h := newOptedOutHarness(t, optedOutConfigs()["enabled: false"])
		h.mgr.SetDesktopSessionDeps(DesktopSessionDeps{})
		h.d.Handle(context.Background(), sessionsSnapshot(desktopEntry(desktopTestID, time.Now().Add(5*time.Minute))))
		if h.logged(desktopRowFailedMsg) != 1 {
			t.Errorf("the missing reporter is not logged:\n%s", h.logs)
		}
	})

	// The other kinds keep what they had.
	t.Run("the other kinds", func(t *testing.T) {
		echo := startEchoServer(t)
		expires := time.Now().Add(5 * time.Minute)
		entries := func(t *testing.T) *api.NodeStateSnapshot {
			return sessionsSnapshot(desktopEntry(desktopTestID, expires), echoSession(t, "sess-tcp", echo), sshEntry("sess-ssh", "ops", expires))
		}

		h := newOptedOutHarness(t, optedOutConfigs()["enabled: false"])
		h.d.Handle(context.Background(), entries(t))
		if n := h.logged("tunneling is disabled; no listener provisioned"); n != 2 || h.mgr.ActiveCount() != 0 {
			t.Errorf("tunneling off: %d entries settled and %d live, want 2 and 0", n, h.mgr.ActiveCount())
		}
		if got := h.journal.rows(); !slices.Equal(got, []string{turnedOffRow}) {
			t.Errorf("tunneling off: rows = %q, want %q", got, turnedOffRow)
		}

		h = newOptedOutHarness(t, optedOutConfigs()["desktop_sessions_enabled: false"])
		// The tcp listener binds to the harness's mesh interface, which only a
		// live node has: on another host the bind fails with ENODEV.
		h.mgr.meshIface = ""
		deps, _ := newSSHTestDeps(t, &mockReporter{}, &fakeLauncher{})
		h.mgr.SetSSHSessionDeps(deps)
		h.d.Handle(context.Background(), entries(t))
		if n := h.mgr.ActiveCount(); n != 2 {
			t.Errorf("desktop sessions off: %d sessions live, want the tcp and the ssh one", n)
		}
	})
}

// attachOptedOut sends a session_connect event for desktopTestID through the
// handler and returns the viewer.
func (h *desktopHarness) attachOptedOut(t *testing.T, connectionID string) *desktopViewer {
	t.Helper()
	node, viewer := net.Pipe()
	connector := &fakeConnector{open: func(context.Context) (net.Conn, error) { return node, nil }}
	if err := h.d.SessionConnectHandler(connector)(t.Context(), connectEnvelope(connectPayload(t, desktopTestID, connectionID))); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	if got := connector.opened(); len(got) != 1 || got[0] != [2]string{desktopTestID, connectionID} {
		t.Fatalf("opened %v, want one connection %s", got, connectionID)
	}
	return newDesktopViewer(t, viewer)
}

func TestSessionConnect_DeclinesOptedOut(t *testing.T) {
	for name, cfg := range optedOutConfigs() {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// A node that serves no ssh session either says the same.
				off := false
				cfg.SSHSessionsEnabled = &off
				h := newOptedOutHarness(t, cfg)
				h.d.Handle(context.Background(), sessionsSnapshot(desktopEntry(desktopTestID, time.Now().Add(5*time.Minute))))
				h.requireRows(t, turnedOffRow)

				// Whatever the hello says, the answer is the same.
				for i, protocol := range []int{1, 2} {
					v := h.attachOptedOut(t, "conn-"+string(rune('1'+i)))
					v.requireQuiet(t)
					v.hello(t, protocol, "secret-token")
					v.requireRead(t, declinedMessage(api.DesktopDeclineTurnedOff, ""))
					v.requireClosed(t)
				}
				h.requireRows(t, turnedOffRow, turnedOffRow, turnedOffRow)
				if strings.Contains(h.logs.String(), "secret-token") {
					t.Error("the log holds the token")
				}

				// A viewer that says no hello gets no answer and no row.
				v := h.attachOptedOut(t, "conn-3")
				v.send(t, "{\n")
				v.requireClosed(t)
				h.requireRows(t, turnedOffRow, turnedOffRow, turnedOffRow)

				// Only a session the pull listed is answered.
				err := h.mgr.ConnectSession("sess-other", "conn-4", func(context.Context) (net.Conn, error) {
					t.Error("an attach to an unknown session was opened")
					return nil, errors.New("dialed")
				})
				if err == nil {
					t.Error("an attach to an unknown session was served")
				}
			})
		})
	}
}

// The attaches to turned-off sessions are few and short, and end with the
// manager.
func TestSessionConnect_OptedOutIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newOptedOutHarness(t, optedOutConfigs()["enabled: false"])
		h.d.Handle(context.Background(), sessionsSnapshot(desktopEntry(desktopTestID, time.Now().Add(5*time.Minute))))
		refusedDial := func(context.Context) (net.Conn, error) {
			t.Error("an attach over the limit was opened")
			return nil, errors.New("dialed")
		}

		var silent []*desktopViewer
		for range maxOptedOutAttaches {
			silent = append(silent, h.attachOptedOut(t, "conn"))
		}
		if err := h.mgr.ConnectSession(desktopTestID, "conn", refusedDial); !errors.Is(err, errDesktopOptOutLimit) {
			t.Errorf("ConnectSession over the limit = %v, want %v", err, errDesktopOptOutLimit)
		}
		// A silent viewer keeps its slot for as long as a hello may take.
		time.Sleep(10 * time.Second)
		for _, v := range silent {
			v.requireClosed(t)
		}
		// An attach whose connection the control plane refuses keeps none.
		refusal := errors.New("404 session_connection_not_found")
		for range maxOptedOutAttaches + 1 {
			if err := h.mgr.ConnectSession(desktopTestID, "conn", func(context.Context) (net.Conn, error) { return nil, refusal }); !errors.Is(err, refusal) {
				t.Errorf("a refused dial = %v, want it to wrap %v", err, refusal)
			}
		}

		v := h.attachOptedOut(t, "conn")
		dialing := make(chan error, 1)
		go func() {
			dialing <- h.mgr.ConnectSession(desktopTestID, "conn", func(ctx context.Context) (net.Conn, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			})
		}()
		synctest.Wait()
		start := time.Now()
		h.mgr.Shutdown()
		if got := time.Since(start); got != 0 {
			t.Errorf("Shutdown waited %v for a silent viewer", got)
		}
		v.requireClosed(t)
		if err := <-dialing; !errors.Is(err, errSessionClosedWhileConnecting) {
			t.Errorf("the dial in flight = %v, want %v", err, errSessionClosedWhileConnecting)
		}
		if err := h.mgr.ConnectSession(desktopTestID, "conn", refusedDial); !errors.Is(err, ErrSessionNotLive) {
			t.Errorf("ConnectSession after the shutdown = %v, want %v", err, ErrSessionNotLive)
		}
		h.requireRows(t, turnedOffRow)
	})
}

// The pull writes the set of turned-off sessions while session_connect events
// read it.
func TestSessionConnect_OptedOutConcurrentWithHandle(t *testing.T) {
	h := newOptedOutHarness(t, optedOutConfigs()["enabled: false"])
	listed := sessionsSnapshot(desktopEntry(desktopTestID, time.Now().Add(5*time.Minute)))
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 200 {
			h.d.Handle(context.Background(), listed)
			h.d.Handle(context.Background(), sessionsSnapshot())
		}
	})
	for range 4 {
		wg.Go(func() {
			for range 200 {
				_ = h.mgr.ConnectSession(desktopTestID, "conn", func(context.Context) (net.Conn, error) {
					return nil, errors.New("refused")
				})
			}
		})
	}
	wg.Wait()
}

// earlyAttach sends a session_connect event for sessionID whose payload carries
// expiresAt, or none when it is zero. open answers the dial; nil hands the node
// the one end of a pipe, whose other end is returned.
func (h *desktopHarness) earlyAttach(t *testing.T, sessionID string, expiresAt time.Time, open func(context.Context) (net.Conn, error)) (*fakeConnector, net.Conn) {
	t.Helper()
	payload := map[string]any{"session_id": sessionID, "connection_id": "conn-early"}
	if !expiresAt.IsZero() {
		payload["expires_at"] = expiresAt
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var viewer net.Conn
	if open == nil {
		var node net.Conn
		node, viewer = net.Pipe()
		t.Cleanup(func() { node.Close() })
		open = func(context.Context) (net.Conn, error) { return node, nil }
	}
	connector := &fakeConnector{open: open}
	if err := h.d.SessionConnectHandler(connector)(t.Context(), connectEnvelope(string(data))); err != nil {
		t.Fatal(err)
	}
	return connector, viewer
}

// After a restart the control plane can ask for an attach before the first
// pull. The attach waits for that pull: the viewer of a turned-off session reads
// why, and an ssh or desktop session the pull makes live serves it.
func TestSessionConnect_WaitsForTheFirstPull(t *testing.T) {
	expires := func() time.Time { return time.Now().Add(10 * time.Second) }
	// requireHeld fails the test once the attach did not wait 9 s for the pull.
	requireHeld := func(t *testing.T, connector *fakeConnector) {
		t.Helper()
		time.Sleep(9 * time.Second)
		synctest.Wait()
		if got := connector.opened(); len(got) != 0 {
			t.Fatalf("opened %v before the first pull", got)
		}
	}

	for name, cfg := range optedOutConfigs() {
		t.Run("turned off by "+name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newOptedOutHarness(t, cfg)
				connector, conn := h.earlyAttach(t, desktopTestID, expires(), nil)
				requireHeld(t, connector)

				h.d.Handle(context.Background(), sessionsSnapshot(desktopEntry(desktopTestID, time.Now().Add(5*time.Minute))))
				synctest.Wait()
				if got := connector.opened(); len(got) != 1 {
					t.Fatalf("opened %v after the first pull, want one connection", got)
				}
				v := newDesktopViewer(t, conn)
				v.hello(t, desktop.ProtocolVersion, "secret-token")
				v.requireRead(t, declinedMessage(api.DesktopDeclineTurnedOff, ""))
				v.requireClosed(t)
				// The pull's row, and the attach's.
				h.requireRows(t, turnedOffRow, turnedOffRow)
				if n := h.logged(connectOpenedMsg); n != 1 {
					t.Errorf("%q logged %d times, want once:\n%s", connectOpenedMsg, n, h.logs)
				}
			})
		})
	}

	t.Run("a live desktop session", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newDesktopHarness(t, Config{})
			// The attach goes on once the session is live, and does not wait for
			// its session_started row, which this control plane never answers.
			h.rows.answerStarted = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
			connector, conn := h.earlyAttach(t, desktopTestID, expires(), nil)
			requireHeld(t, connector)

			handled := make(chan struct{})
			go func() {
				defer close(handled)
				h.d.Handle(context.Background(), sessionsSnapshot(desktopEntry(desktopTestID, time.Now().Add(20*time.Minute))))
			}()
			synctest.Wait()
			if got := connector.opened(); len(got) != 1 {
				t.Fatalf("opened %v while the session_started row is posted, want one connection", got)
			}
			v := newDesktopViewer(t, conn)
			v.hello(t, desktop.ProtocolVersion, h.token(t, nil))
			synctest.Wait()
			h.peer.stream(t, 1)
			h.requireRows(t, "stream_started direct")
			select {
			case <-handled:
				t.Error("the pull returned before its session_started row timed out")
			default:
			}
			<-handled
		})
	})

	t.Run("a live ssh session", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newDesktopHarness(t, Config{})
			deps, _ := newSSHTestDeps(t, &mockReporter{}, &fakeLauncher{})
			h.mgr.SetSSHSessionDeps(deps)
			// A refused open still shows that the attach reached the session.
			refusal := errors.New("404 session_connection_not_found")
			connector, _ := h.earlyAttach(t, "sess-ssh", expires(), func(context.Context) (net.Conn, error) { return nil, refusal })
			requireHeld(t, connector)

			h.d.Handle(context.Background(), sessionsSnapshot(sshEntry("sess-ssh", "ops", time.Now().Add(5*time.Minute))))
			synctest.Wait()
			if got := connector.opened(); len(got) != 1 {
				t.Fatalf("opened %v after the first pull, want one connection", got)
			}
			if n := h.logged(connectFailedMsg); n != 1 {
				t.Errorf("%q logged %d times, want once:\n%s", connectFailedMsg, n, h.logs)
			}
		})
	})
}

// An attach whose deadline passes before the first pull ends as it did without
// the wait, and the pull that comes later answers it no more.
func TestSessionConnect_FirstPullWaitIsBounded(t *testing.T) {
	// ends is what an attach to a session nobody knows ends with.
	ends := map[string]string{
		"desktop_sessions_enabled: false": connectNoLiveMsg,
		"enabled: false":                  connectRefusedMsg,
	}
	for _, tt := range []struct {
		name string
		// expiresAt is the payload's expires_at from now; zero leaves it out.
		expiresAt time.Duration
		waits     time.Duration
	}{
		{"until its expires_at", 10 * time.Second, 10 * time.Second},
		{"without an expires_at", 0, sessionConnectTimeout},
		{"with an expires_at far off", time.Hour, sessionConnectTimeout},
		{"past its expires_at", -time.Second, 0},
	} {
		for name, cfg := range optedOutConfigs() {
			t.Run(tt.name+" with "+name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					h := newOptedOutHarness(t, cfg)
					var expiresAt time.Time
					if tt.expiresAt != 0 {
						expiresAt = time.Now().Add(tt.expiresAt)
					}
					connector, _ := h.earlyAttach(t, desktopTestID, expiresAt, nil)
					if tt.waits > 0 {
						time.Sleep(tt.waits - time.Second)
						synctest.Wait()
						if n := h.logged(ends[name]); n != 0 {
							t.Fatalf("the attach ended before %v:\n%s", tt.waits, h.logs)
						}
						time.Sleep(time.Second)
					}
					synctest.Wait()
					if n := h.logged(ends[name]); n != 1 {
						t.Errorf("%q logged %d times after %v, want once:\n%s", ends[name], n, tt.waits, h.logs)
					}

					h.d.Handle(context.Background(), sessionsSnapshot(desktopEntry(desktopTestID, time.Now().Add(5*time.Minute))))
					synctest.Wait()
					if got := connector.opened(); len(got) != 0 {
						t.Errorf("opened %v, want nothing", got)
					}
					h.requireRows(t, turnedOffRow)
				})
			})
		}
	}
}
