package timeserver

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/reconcile"
)

// DispatchHandler hands the time server mark of every successful pull to srv.
//
//   - A pull without the member, or with null, changes nothing and logs
//     nothing: a control plane that predates the mark never writes it, and
//     srv keeps the mark it holds.
//   - A member that does not decode or has no serve keeps the mark held too
//     and logs Warn "time server: invalid time_server block, keeping the mark
//     held", once until a member with a serve arrives.
func DispatchHandler(srv *Server, logger *slog.Logger) reconcile.DispatchHandler {
	logger = logger.With("component", "timeserver")
	// Dispatch handlers run on the reconcile goroutine alone, so invalid
	// needs no lock.
	invalid := false
	return func(_ context.Context, desired *api.NodeStateSnapshot) {
		if desired == nil || len(desired.TimeServer) == 0 {
			return
		}
		var mark *api.NodeStateTimeServer
		err := json.Unmarshal(desired.TimeServer, &mark)
		if err == nil {
			// A literal null decodes to a nil mark.
			if mark == nil {
				return
			}
			if mark.Serve == nil {
				err = errors.New("serve is missing")
			}
		}
		if err != nil {
			if !invalid {
				logger.Warn("time server: invalid time_server block, keeping the mark held", "error", err)
				invalid = true
			}
			return
		}
		invalid = false
		srv.SetServe(*mark.Serve)
	}
}
