package cmd

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/plexsphere/plexd/internal/bridge"
)

// The start lines of a bridge that opts out of public ingress, pinned
// verbatim: operators and the systemd suite match them.
const (
	publicIngressOptedOutMsg      = "public ingress: opted out by bridge.ingress_enabled, no public listener is opened"
	publicIngressOptedOutRelayMsg = "public ingress: opted out by bridge.ingress_enabled, no ingress rule is served, the desktop relay may open its TLS port"
)

// A bridge that opts out of public ingress says so in one Info line at
// start. With the desktop relay off as well, no public listener opens, as
// before the relay. With the relay on, the line says that no ingress rule is
// served but that the relay may open its TLS port, and names the port. A
// bridge that serves public ingress says nothing here, whatever the relay's
// switch says.
func TestLogPublicIngressOptOut(t *testing.T) {
	off, on := false, true
	tests := []struct {
		name         string
		cfg          bridge.Config
		want         string
		wantTLSPort  string
		wantNoTLSKey bool
	}{
		{
			name: "ingress and the relay on",
			cfg:  bridge.Config{DesktopRelayTLSPort: 443},
		},
		{
			name: "ingress on, the relay off",
			cfg:  bridge.Config{IngressEnabled: &on, DesktopRelayEnabled: &off, DesktopRelayTLSPort: 443},
		},
		{
			name:         "ingress and the relay off",
			cfg:          bridge.Config{IngressEnabled: &off, DesktopRelayEnabled: &off, DesktopRelayTLSPort: 443},
			want:         publicIngressOptedOutMsg,
			wantNoTLSKey: true,
		},
		{
			name:        "ingress off, the relay unset",
			cfg:         bridge.Config{IngressEnabled: &off, DesktopRelayTLSPort: 443},
			want:        publicIngressOptedOutRelayMsg,
			wantTLSPort: "443",
		},
		{
			name:        "ingress off, the relay on another TLS port",
			cfg:         bridge.Config{IngressEnabled: &off, DesktopRelayEnabled: &on, DesktopRelayTLSPort: 8443},
			want:        publicIngressOptedOutRelayMsg,
			wantTLSPort: "8443",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := newRecordingHandler()
			logPublicIngressOptOut(slog.New(logs), tt.cfg)

			if tt.want == "" {
				if n := len(logs.messagesContaining("")); n != 0 {
					t.Fatalf("logged %d lines, want none: %q", n, logs.messagesContaining(""))
				}
				return
			}
			if n := logs.countAt(slog.LevelInfo); n != 1 {
				t.Fatalf("logged %d Info lines, want 1: %q", n, logs.messagesContaining(""))
			}
			if n := logs.count(slog.LevelInfo, tt.want); n != 1 {
				t.Fatalf("Info %q logged %d times, want 1; got %q", tt.want, n, logs.messagesContaining(""))
			}
			attrs := logs.attrsOf(slog.LevelInfo, tt.want)
			if attrs["component"] != "bridge" {
				t.Errorf("component = %q, want bridge", attrs["component"])
			}
			port, ok := attrs["tls_port"]
			switch {
			case tt.wantNoTLSKey && ok:
				t.Errorf("tls_port = %q, want no tls_port key", port)
			case !tt.wantNoTLSKey && port != tt.wantTLSPort:
				t.Errorf("tls_port = %q, want %s", port, tt.wantTLSPort)
			}
		})
	}
}

// bridge.desktop_relay_enabled: true outside bridge mode stops plexd up at
// its configuration check, with an error that names the key, before it
// registers: registration spends a redemption of the bootstrap token.
func TestRunUp_RefusesDesktopRelayOutsideBridgeMode(t *testing.T) {
	apiBase, requests := countingControlPlane(t)
	useFirewallController(t, nil)
	writeUpConfig(t, apiBase, upDaemonYAML(t)+"bridge:\n  desktop_relay_enabled: true\n")

	err := runUpUntilError(t)
	if err == nil {
		t.Fatal("runUp() = nil, want the configuration refused")
	}
	if !strings.Contains(err.Error(), "desktop_relay_enabled") {
		t.Errorf("runUp() error = %v, want it to name desktop_relay_enabled", err)
	}
	if got := requests.Load(); got != 0 {
		t.Errorf("control plane received %d requests, want 0: the refusal comes before registration", got)
	}
}

// A node outside bridge mode sends no desktop relay status report: only a
// bridge serves the relay or opts out of it. Its reporter would send at
// once when it starts, and the reconciler's first pull comes later, so
// three pulls on none has arrived.
func TestRunUp_SendsNoDesktopRelayStatusOutsideBridgeMode(t *testing.T) {
	rig := newAgentSettingsRig(t, "{}")
	logs := useRecordingDaemonLog(t)
	shutdown := startRunUp(t)
	defer shutdown()

	rig.waitForFirstReport(t)
	pulls := rig.cp.pullsVia(viaDirect)
	waitUntil(t, "three more state pulls", func() bool { return rig.cp.pullsVia(viaDirect) >= pulls+3 })
	if got := rig.cp.desktopRelayStatusReports(); len(got) != 0 {
		t.Errorf("desktop relay status reports = %q, want none", got)
	}
	if got := logs.messagesContaining("desktop relay"); len(got) != 0 {
		t.Errorf("logged %q, want no desktop relay line outside bridge mode", got)
	}
}
