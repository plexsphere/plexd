package desktop

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// The composition root hands the reporter the control-plane client; this
// assertion keeps the seam satisfiable by it.
var _ StatusClient = (*api.ControlPlane)(nil)

const testNodeID = "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1"

// logBuffer holds the log lines of a test. It is safe for concurrent use.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// lines returns the log lines that contain every one of parts.
func (b *logBuffer) lines(parts ...string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for line := range strings.Lines(b.buf.String()) {
		if !slices.ContainsFunc(parts, func(p string) bool { return !strings.Contains(line, p) }) {
			out = append(out, strings.TrimSuffix(line, "\n"))
		}
	}
	return out
}

// newTestLogger returns a logger that keeps every level, and what it logged.
func newTestLogger() (*slog.Logger, *logBuffer) {
	logs := &logBuffer{}
	return slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})), logs
}

// fakeStatusClient answers the n-th report with answers[n], the last one again
// and again, and records when each report arrived.
type fakeStatusClient struct {
	answers []error
	// cancel, when set, is called while the first report is on its way.
	cancel context.CancelFunc

	nodeIDs []string
	reports []api.DesktopStatusRequest
	at      []time.Time
}

func (c *fakeStatusClient) ReportDesktopStatus(ctx context.Context, nodeID string, req api.DesktopStatusRequest) (*api.DesktopStatusResponse, error) {
	answer := c.answers[min(len(c.at), len(c.answers)-1)]
	c.nodeIDs = append(c.nodeIDs, nodeID)
	c.reports = append(c.reports, req)
	c.at = append(c.at, time.Now())
	if c.cancel != nil {
		c.cancel()
		return nil, ctx.Err()
	}
	if answer != nil {
		return nil, answer
	}
	return &api.DesktopStatusResponse{AcceptedAt: time.Now()}, nil
}

// waits returns the time between each report and the next.
func (c *fakeStatusClient) waits() []time.Duration {
	var out []time.Duration
	for i := 1; i < len(c.at); i++ {
		out = append(out, c.at[i].Sub(c.at[i-1]))
	}
	return out
}

func apiError(status int, code string) error {
	return &api.APIError{StatusCode: status, Code: code, Message: "test"}
}

// TestStatusReporter holds the reporter to the table of answers in the
// contract's "Desktop status" (plexsphere/plexsphere@47ea9214).
func TestStatusReporter(t *testing.T) {
	refusedConnection := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	tests := []struct {
		name   string
		answer error
		resend bool
		log    []string
	}{
		{"200", nil, false, []string{"level=INFO", "desktop status: reported", "state=enabled"}},
		{"400 malformed", apiError(400, "malformed_desktop_status_request"), false, []string{"level=WARN", "malformed_desktop_status_request"}},
		{"400 invalid", apiError(400, "invalid_desktop_status"), false, []string{"level=WARN", "invalid_desktop_status"}},
		{"401 unauthorized", apiError(401, "unauthorized"), false, []string{"level=WARN", "unauthorized"}},
		{"401 nsk_invalid", apiError(401, "nsk_invalid"), false, []string{"level=WARN", "nsk_invalid"}},
		{"401 nsk_revoked", apiError(401, "nsk_revoked"), false, []string{"level=WARN", "nsk_revoked"}},
		{"403", apiError(403, "node_id_mismatch"), false, []string{"level=WARN", "node_id_mismatch"}},
		{"404 node gone", apiError(404, "desktop_status_node_gone"), false, []string{"level=WARN", "desktop_status_node_gone"}},
		{"404 another code", apiError(404, "not_found"), false, []string{"level=INFO", "does not accept desktop status reports", "code=not_found"}},
		{"404 empty", apiError(404, ""), false, []string{"level=INFO", "does not accept desktop status reports", "status=404"}},
		{"413", apiError(413, "desktop_status_body_too_large"), false, []string{"level=WARN", "desktop_status_body_too_large"}},
		{"429", apiError(429, ""), false, []string{"level=WARN", "HTTP 429"}},
		{"500", apiError(500, "internal"), true, []string{"level=WARN", "send failed", "retry_in=1s"}},
		{"501", apiError(501, "desktop_status_not_provisioned"), true, []string{"level=WARN", "send failed", "retry_in=1s"}},
		{"503", apiError(503, ""), true, []string{"level=WARN", "send failed", "retry_in=1s"}},
		{"refused connection", fmt.Errorf("api: %w", refusedConnection), true, []string{"level=WARN", "connection refused", "retry_in=1s"}},
		{"refused credential", fmt.Errorf("api: %w", api.ErrCredentialRefused), true, []string{"level=DEBUG", "send failed", "retry_in=1s"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client := &fakeStatusClient{answers: []error{tt.answer, nil}}
				logger, logs := newTestLogger()
				r := NewStatusReporter(client, testNodeID, true, logger)
				r.random = func() float64 { return 0 }

				r.Run(t.Context())

				want := 1
				if tt.resend {
					want = 2
				}
				if len(client.at) != want {
					t.Fatalf("reports = %d, want %d", len(client.at), want)
				}
				if got := logs.lines(); len(got) != want {
					t.Errorf("log = %q, want %d lines", got, want)
				}
				if len(logs.lines(append(tt.log, "component=desktop")...)) != 1 {
					t.Errorf("log = %q, want one line with %q", logs.lines(), tt.log)
				}
			})
		})
	}
}

func TestStatusReporter_Waits(t *testing.T) {
	full := []time.Duration{1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300, 300}
	for i := range full {
		full[i] *= time.Second
	}
	// 12 failures, then a 200.
	answers := append(slices.Repeat([]error{apiError(500, "internal")}, len(full)), nil)

	run := func(t *testing.T, random func() float64) []time.Duration {
		client := &fakeStatusClient{answers: answers}
		logger, _ := newTestLogger()
		r := NewStatusReporter(client, testNodeID, true, logger)
		if random != nil {
			r.random = random
		}
		r.Run(t.Context())
		return client.waits()
	}

	t.Run("nothing taken off", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			if got := run(t, func() float64 { return 0 }); !slices.Equal(got, full) {
				t.Errorf("waits = %v, want %v", got, full)
			}
		})
	})
	t.Run("half of the share taken off", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			want := slices.Clone(full)
			for i := range want {
				want[i] = want[i] * 9 / 10
			}
			if got := run(t, func() float64 { return 0.5 }); !slices.Equal(got, want) {
				t.Errorf("waits = %v, want %v", got, want)
			}
		})
	})
	t.Run("at random", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			got := run(t, nil)
			if len(got) != len(full) {
				t.Fatalf("waits = %v, want %d of them", got, len(full))
			}
			for i, wait := range got {
				if wait > full[i] || wait < full[i]*8/10 {
					t.Errorf("wait %d = %v, want %v less at most 20 %%", i, wait, full[i])
				}
			}
			if slices.Equal(got, full) {
				t.Error("every wait is the full one, want a random share taken off")
			}
		})
	})
}

func TestStatusReporter_Canceled(t *testing.T) {
	t.Run("during a wait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client := &fakeStatusClient{answers: []error{apiError(500, "internal")}}
			logger, logs := newTestLogger()
			r := NewStatusReporter(client, testNodeID, true, logger)
			r.random = func() float64 { return 0 }
			ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
			defer cancel()

			start := time.Now()
			r.Run(ctx)

			if got := time.Since(start); got != 1500*time.Millisecond {
				t.Errorf("Run returned after %v, want 1.5s", got)
			}
			if len(client.at) != 2 {
				t.Errorf("reports = %d, want 2", len(client.at))
			}
			if got := logs.lines(); len(got) != 2 {
				t.Errorf("log = %q, want the two failures and nothing about the end", got)
			}
		})
	})
	t.Run("during a send", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			client := &fakeStatusClient{answers: []error{nil}, cancel: cancel}
			logger, logs := newTestLogger()

			NewStatusReporter(client, testNodeID, true, logger).Run(ctx)

			if len(client.at) != 1 {
				t.Errorf("reports = %d, want 1", len(client.at))
			}
			if got := logs.lines(); len(got) != 0 {
				t.Errorf("log = %q, want none", got)
			}
		})
	})
}

// TestStatusReporter_OnTheWire runs the reporter against the control-plane
// client: the bodies of both states, and a 404 as a control plane without the
// route sends it.
func TestStatusReporter_OnTheWire(t *testing.T) {
	tests := []struct {
		name    string
		enabled bool
		status  int
		body    string
		want    string
	}{
		{"enabled", true, 200, `{"accepted_at":"2026-12-17T08:00:00Z"}`, `{"state":"enabled","modes":["current_screen","new_desktop"]}`},
		{"opted out", false, 200, `{"accepted_at":"2026-12-17T08:00:00Z"}`, `{"state":"opted_out"}`},
		{"empty 404", true, 404, "", `{"state":"enabled","modes":["current_screen","new_desktop"]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requests := make(chan string, 2)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("read the body: %v", err)
				}
				requests <- r.Method + " " + r.URL.Path + " " + string(body)
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			}))
			defer srv.Close()
			logger, _ := newTestLogger()
			client, err := api.NewControlPlane(api.Config{BaseURL: srv.URL}, "test", logger)
			if err != nil {
				t.Fatalf("NewControlPlane: %v", err)
			}
			// The bound is reached only when the reporter does not stop.
			ctx, cancel := context.WithTimeoutCause(t.Context(), 10*time.Second, errors.New("the reporter did not stop"))
			defer cancel()

			NewStatusReporter(client, testNodeID, tt.enabled, logger).Run(ctx)

			if err := context.Cause(ctx); err != nil {
				t.Fatal(err)
			}
			want := "PUT /v1/nodes/" + testNodeID + "/desktop-status " + tt.want
			if got := <-requests; got != want {
				t.Errorf("request = %s, want %s", got, want)
			}
			if len(requests) != 0 {
				t.Errorf("a second request followed: %s", <-requests)
			}
		})
	}
}
