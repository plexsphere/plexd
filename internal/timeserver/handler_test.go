package timeserver

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/reconcile"
)

// The dispatch handler hands a mark that decodes to the time server, and every
// other member leaves the mark held as it is.
func TestDispatchHandler(t *testing.T) {
	const invalidMark = "time server: invalid time_server block, keeping the mark held"

	// A time server without a list opens no port.
	start := func(t *testing.T) (*Server, reconcile.DispatchHandler, *statusLog) {
		logger, logs := newStatusLogger()
		srv := New(Options{Logger: logger})
		t.Cleanup(srv.Close)
		return srv, DispatchHandler(srv, logger), logs
	}
	pull := func(timeServer string) *api.NodeStateSnapshot {
		return &api.NodeStateSnapshot{TimeServer: json.RawMessage(timeServer)}
	}
	ctx := context.Background()
	wantMark := func(t *testing.T, srv *Server, after string, want bool) {
		t.Helper()
		if got := srv.Mark(); got == nil || *got != want {
			t.Errorf("Mark() after %s = %v, want %t", after, got, want)
		}
	}

	t.Run("true and false reach the time server", func(t *testing.T) {
		srv, handle, _ := start(t)
		handle(ctx, pull(`{"serve":true}`))
		wantMark(t, srv, "serve true", true)
		handle(ctx, pull(`{"serve":false}`))
		wantMark(t, srv, "serve false", false)
		handle(ctx, pull(`{"serve":true,"other":1}`))
		wantMark(t, srv, "serve true beside an unknown member", true)
	})

	t.Run("nil, absent and null change nothing", func(t *testing.T) {
		srv, handle, logs := start(t)
		sayNothing := func() {
			handle(ctx, nil)
			handle(ctx, &api.NodeStateSnapshot{})
			handle(ctx, pull("null"))
		}
		sayNothing()
		if got := srv.Mark(); got != nil {
			t.Errorf("Mark() = %t before any mark arrived, want nil", *got)
		}
		handle(ctx, pull(`{"serve":true}`))
		sayNothing()
		wantMark(t, srv, "pulls without a mark", true)
		if n := len(logs.records(t, invalidMark)); n != 0 {
			t.Errorf("%d warnings for pulls without a mark, want 0", n)
		}
	})

	for _, raw := range []string{`{}`, `"yes"`, `[]`, `{"serve":null}`, `{"serve":"yes"}`} {
		t.Run("invalid "+raw, func(t *testing.T) {
			srv, handle, logs := start(t)
			handle(ctx, pull(`{"serve":true}`))
			handle(ctx, pull(raw))
			handle(ctx, pull(raw))
			wantMark(t, srv, raw, true)
			warned := logs.records(t, invalidMark)
			if len(warned) != 1 || warned[0]["level"] != "WARN" || warned[0]["component"] != "timeserver" || warned[0]["error"] == nil {
				t.Errorf("warnings = %v, want one of component timeserver with the error", warned)
			}
		})
	}

	t.Run("only a valid mark ends a run of invalid ones", func(t *testing.T) {
		_, handle, logs := start(t)
		for _, step := range []struct {
			raw  string
			want int // warnings so far
		}{
			{`{}`, 1},
			{`"yes"`, 1},
			{``, 1},
			{`null`, 1},
			{`[]`, 1},
			{`{"serve":false}`, 1},
			{`{}`, 2},
		} {
			handle(ctx, pull(step.raw))
			if n := len(logs.records(t, invalidMark)); n != step.want {
				t.Errorf("%d warnings after time_server %q, want %d", n, step.raw, step.want)
			}
		}
	})
}
