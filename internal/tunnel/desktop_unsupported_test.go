//go:build !(linux && (amd64 || arm64))

package tunnel

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// desktopRowCounter is a DesktopReporter that counts the rows.
type desktopRowCounter struct{ rows int }

func (c *desktopRowCounter) ReportDesktopActivity(context.Context, string, api.DesktopActivity) error {
	c.rows++
	return nil
}

// Where plexd has no screen to serve, a desktop entry is settled like a k8s one:
// one warning, no session, no activity row. The node's configuration changes
// nothing, because its desktop status is never reported there.
func TestDispatcher_DesktopUnsupported(t *testing.T) {
	off := false
	for _, tt := range []struct {
		name string
		cfg  Config
	}{
		{"allowed", Config{}},
		{"turned off", Config{DesktopSessionsEnabled: &off}},
		{"tunneling off", Config{Enabled: false, MaxSessions: 10}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mgr := newTestManager(t, tt.cfg)
			rows := &desktopRowCounter{}
			mgr.SetDesktopSessionDeps(DesktopSessionDeps{Reporter: rows})
			reporter := &mockReporter{}
			logs := newCountingHandler()
			d := NewDispatcher(mgr, reporter, slog.New(logs))

			entry := api.NodeStateSession{
				SessionID: "sess-desktop",
				JTI:       "sess-desktop",
				Kind:      api.SessionKindDesktop,
				Target:    api.SessionTarget{Desktop: &api.SessionTargetDesktop{Mode: api.DesktopModeCurrentScreen}},
				ExpiresAt: time.Now().Add(5 * time.Minute),
			}
			d.Handle(context.Background(), sessionsSnapshot(entry))
			d.Handle(context.Background(), sessionsSnapshot(entry))

			if mgr.ActiveCount() != 0 {
				t.Errorf("expected ActiveCount()=0, got %d", mgr.ActiveCount())
			}
			if n := logs.count("unsupported session kind; no listener provisioned"); n != 1 {
				t.Errorf("unsupported-kind warned %d times across two pulls, want 1", n)
			}
			reporter.mu.Lock()
			defer reporter.mu.Unlock()
			if len(reporter.startedCalls) != 0 || rows.rows != 0 {
				t.Errorf("%d started and %d desktop rows, want none", len(reporter.startedCalls), rows.rows)
			}

			if _, err := mgr.CreateSession(context.Background(), entry); !errors.Is(err, ErrDesktopSessionsUnsupported) {
				t.Errorf("CreateSession() error = %v, want ErrDesktopSessionsUnsupported", err)
			}
		})
	}
}
