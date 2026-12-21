//go:build !(linux && (amd64 || arm64))

package cmd

import (
	"log/slog"
	"testing"
)

// desktopSessionsServed says that this build serves no desktop sessions.
const desktopSessionsServed = false

// A build that serves no desktop sessions wires the reporter alone, whatever
// the configuration says, and none of the relayed path's wiring.
func TestDesktopSessionDeps_ReporterOnly(t *testing.T) {
	reporter := &controlPlaneSessionReporter{nodeID: upTestNodeID}
	stunServers := func() []string { return []string{"stun.example:3478"} }
	relay, pinholes := testDesktopRelayWiring(reporter)
	for _, allowed := range []bool{true, false} {
		deps := desktopSessionDeps(allowed, nil, reporter, stunServers, relay, slog.New(slog.DiscardHandler))
		if !reporterAlone(deps, reporter) {
			t.Errorf("desktopSessionDeps(%v) = %+v, want the reporter alone", allowed, deps)
		}
	}
	if got := pinholes(); len(got) != 0 {
		t.Errorf("pinholes opened through the wiring = %q, want none", got)
	}
}

// A build that serves no desktop sessions never declares desktop_relay.
func TestDesktopHeartbeatFeatures(t *testing.T) {
	for _, allowed := range []bool{true, false} {
		for _, wgReady := range []bool{true, false} {
			if got := desktopHeartbeatFeatures(allowed, wgReady); got != nil {
				t.Errorf("desktopHeartbeatFeatures(%v, %v) = %q, want none", allowed, wgReady, got)
			}
		}
	}
}

// TestRunUp_SendsNoDesktopStatus pins that a build that serves no desktop
// sessions sends no desktop status report, so the control plane issues no
// desktop session for the node.
func TestRunUp_SendsNoDesktopStatus(t *testing.T) {
	rig := newAgentSettingsRigWithTunnel(t, "{}", "", "")
	shutdown := startRunUp(t)
	defer shutdown()

	rig.waitForFirstReport(t)
	// The report would leave at the start, before the reconciler's first
	// pull; three pulls later it would have arrived.
	pulls := rig.cp.pullsVia(viaDirect)
	waitUntil(t, "three more state pulls", func() bool { return rig.cp.pullsVia(viaDirect) >= pulls+3 })
	if got := rig.cp.desktopStatusReports(); len(got) != 0 {
		t.Errorf("desktop status reports = %q, want none", got)
	}
}
