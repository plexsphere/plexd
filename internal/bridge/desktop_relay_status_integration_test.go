package bridge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// desktopRelayStatusControlPlane is an httptest control plane serving
// PUT /v1/nodes/{node_id}/desktop-relay-status with the gates of "Desktop
// relay status" in plexsphere's agent contract and the decode of plexsphere's
// handler: the NSK bearer, the node before the body, a 4096-byte cap, a
// strict decode into pointer members that refuses unknown members at the top
// and inside tls, null, a non-object and trailing data, ports that are
// integer literals, and then the rules of each state. It answers 200 with its
// own receive time and records every body it accepts, and records every 400.
type desktopRelayStatusControlPlane struct {
	srv    *httptest.Server
	client *api.ControlPlane

	mu       sync.Mutex
	accepted []string
	refused  []string
}

// desktopRelayStatusWire is the report as the control plane decodes it.
type desktopRelayStatusWire struct {
	State   *string                  `json:"state"`
	UDPPort *desktopRelayPortMember  `json:"udp_port"`
	TLS     *desktopRelayTLSWireBody `json:"tls"`
}

type desktopRelayTLSWireBody struct {
	Host   *string                 `json:"host"`
	Port   *desktopRelayPortMember `json:"port"`
	State  *string                 `json:"state"`
	Reason *string                 `json:"reason"`
}

// desktopRelayPortMember accepts a JSON integer literal alone, and records
// whether it lies in 1..65535: a port out of range is invalid, not malformed.
type desktopRelayPortMember struct{ inRange bool }

var desktopRelayIntegerLiteral = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

func (p *desktopRelayPortMember) UnmarshalJSON(b []byte) error {
	if !desktopRelayIntegerLiteral.Match(b) {
		return fmt.Errorf("a port is no integer literal")
	}
	v, err := strconv.ParseInt(string(b), 10, 64)
	p.inRange = err == nil && v >= 1 && v <= 65535
	return nil
}

// desktopRelayReason is the grammar of tls.reason.
var desktopRelayReason = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

func newDesktopRelayStatusControlPlane(t *testing.T) *desktopRelayStatusControlPlane {
	t.Helper()
	cp := &desktopRelayStatusControlPlane{}
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /v1/nodes/{node_id}/desktop-relay-status", cp.serve)
	cp.srv = httptest.NewServer(mux)
	t.Cleanup(cp.srv.Close)

	client, err := api.NewControlPlane(api.Config{BaseURL: cp.srv.URL}, "1.0.0-test", discardLogger())
	if err != nil {
		t.Fatalf("NewControlPlane: %v", err)
	}
	client.SetAuthToken(testRelayStatusNSK)
	cp.client = client
	return cp
}

func (cp *desktopRelayStatusControlPlane) problem(w http.ResponseWriter, status int, code, detail string) {
	if status == http.StatusBadRequest {
		cp.mu.Lock()
		cp.refused = append(cp.refused, code+": "+detail)
		cp.mu.Unlock()
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": status, "code": code, "detail": detail})
}

func (cp *desktopRelayStatusControlPlane) serve(w http.ResponseWriter, r *http.Request) {
	receivedAt := time.Now().UTC()
	if r.Header.Get("Authorization") != "Bearer "+testRelayStatusNSK {
		cp.problem(w, http.StatusUnauthorized, "unauthorized", "missing or wrong bearer")
		return
	}
	if r.PathValue("node_id") != testRelayNodeID {
		cp.problem(w, http.StatusForbidden, "node_id_mismatch", "the bearer belongs to another node")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		cp.problem(w, http.StatusRequestEntityTooLarge, "desktop_relay_status_body_too_large", "the body exceeds 4096 bytes")
		return
	}
	report, detail := decodeDesktopRelayStatus(body)
	if detail != "" {
		cp.problem(w, http.StatusBadRequest, "malformed_desktop_relay_status_request", detail)
		return
	}
	if detail := desktopRelayStatusInvalid(report); detail != "" {
		cp.problem(w, http.StatusBadRequest, "invalid_desktop_relay_status", detail)
		return
	}
	cp.mu.Lock()
	cp.accepted = append(cp.accepted, string(body))
	cp.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"accepted_at": receivedAt.Format(time.RFC3339Nano)})
}

// decodeDesktopRelayStatus decodes body as the server does, and returns why
// it is malformed, or "" when it is not.
func decodeDesktopRelayStatus(body []byte) (desktopRelayStatusWire, string) {
	var report desktopRelayStatusWire
	if bytes.Equal(bytes.TrimSpace(body), []byte("null")) {
		return report, "the body is null"
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&report); err != nil {
		return report, "the body is no report object"
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return report, "data follows the report"
	}
	return report, ""
}

// desktopRelayStatusInvalid returns the member whose rule report breaks, or
// "" when it breaks none.
func desktopRelayStatusInvalid(report desktopRelayStatusWire) string {
	if report.State == nil {
		return "state is required"
	}
	switch *report.State {
	case api.DesktopRelayServing, api.DesktopRelayBindFailed:
		if report.UDPPort == nil {
			return "udp_port is required"
		}
		if !report.UDPPort.inRange {
			return "udp_port is out of range"
		}
	case api.DesktopRelayOptedOut:
		if report.UDPPort != nil {
			return "udp_port is refused on opted_out"
		}
		if report.TLS != nil {
			return "tls is refused on opted_out"
		}
		return ""
	default:
		return "state is not one of the enum"
	}
	tls := report.TLS
	if tls == nil {
		return ""
	}
	switch {
	case tls.Host == nil:
		return "tls.host is required"
	case !desktopRelayHostValid(*tls.Host):
		return "tls.host is no exact DNS host name"
	case tls.Port == nil:
		return "tls.port is required"
	case !tls.Port.inRange:
		return "tls.port is out of range"
	case tls.State == nil:
		return "tls.state is required"
	}
	switch *tls.State {
	case api.DesktopRelayTLSServing, api.DesktopRelayTLSCertificateNotReady, api.DesktopRelayTLSBindFailed:
	default:
		return "tls.state is not one of the enum"
	}
	if tls.Reason != nil {
		if *tls.State != api.DesktopRelayTLSCertificateNotReady {
			return "tls.reason is refused beside this tls.state"
		}
		if !desktopRelayReason.MatchString(*tls.Reason) {
			return "tls.reason breaks its grammar"
		}
	}
	return ""
}

// desktopRelayHostValid is the server's host rule.
func desktopRelayHostValid(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" || len(host) > 253 || strings.Contains(host, "*") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		if strings.IndexFunc(label, func(c rune) bool {
			return (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-'
		}) >= 0 {
			return false
		}
	}
	return true
}

// waitForBody waits up to 2 s for the control plane to accept want after the
// bodies a test has already seen, and returns how many it has seen then.
// Bodies equal to the one seen last before want are skipped: the reporter
// repeats its report on each tick.
func (cp *desktopRelayStatusControlPlane) waitForBody(t *testing.T, seen int, step, want string) int {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		cp.mu.Lock()
		accepted := append([]string(nil), cp.accepted...)
		cp.mu.Unlock()
		last := ""
		if seen > 0 {
			last = accepted[seen-1]
		}
		for ; seen < len(accepted); seen++ {
			switch accepted[seen] {
			case want:
				return seen + 1
			case last:
			default:
				t.Fatalf("%s: accepted %s, want %s", step, accepted[seen], want)
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %s not accepted within 2s", step, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// wantNoRefusal fails the test if the control plane answered 400 to a report.
func (cp *desktopRelayStatusControlPlane) wantNoRefusal(t *testing.T) {
	t.Helper()
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if len(cp.refused) != 0 {
		t.Errorf("answered 400 to %d reports: %s", len(cp.refused), strings.Join(cp.refused, "; "))
	}
}

// TestDesktopRelayStatus_AgainstTheContract runs a relay and its reporter
// against a control plane that enforces the contract, over the wire. Each
// report the bridge sends is accepted: a bind that fails on a held port, the
// periodic retry that binds once the port is free, each tls member, a pull
// without the block, and an opted-out bridge.
func TestDesktopRelayStatus_AgainstTheContract(t *testing.T) {
	t.Run("a relay whose port frees up", func(t *testing.T) {
		cp := newDesktopRelayStatusControlPlane(t)
		holder := listenLoopbackUDP(t, loopback)
		port := addrPortOf(t, holder.LocalAddr()).Port()
		status := NewDesktopRelayStatusTracker()
		r, err := NewDesktopRelay(DesktopRelayDeps{
			NodeID:  desktopRelayVectorBridge,
			NSK:     desktopRelayVectorNSK(),
			UDPPort: int(port),
			MeshIP:  func() netip.Addr { return loopback },
			Status:  status,
		}, discardLogger())
		if err != nil {
			t.Fatalf("NewDesktopRelay: %v", err)
		}
		t.Cleanup(func() { _ = r.Close() })
		r.listenUDP = loopbackListenUDP(r)
		r.Start()

		reporter := NewDesktopRelayStatusReporter(20*time.Millisecond, testRelayNodeID, cp.client, status, r.RetryBind, discardLogger())
		startDesktopRelayStatusReporter(t, reporter)
		seen := cp.waitForBody(t, 0, "a held port", fmt.Sprintf(`{"state":"bind_failed","udp_port":%d}`, port))

		_ = holder.Close()
		serving := fmt.Sprintf(`{"state":"serving","udp_port":%d}`, port)
		seen = cp.waitForBody(t, seen, "the port freed", serving)

		for _, tt := range []struct {
			tls  *api.DesktopRelayStatusTLS
			want string
		}{
			{testTLSMember(api.DesktopRelayTLSCertificateNotReady, "acme_not_issued"), `,"tls":{"host":"relay.example.com","port":443,"state":"certificate_not_ready","reason":"acme_not_issued"}}`},
			{testTLSMember(api.DesktopRelayTLSCertificateNotReady, ""), `,"tls":{"host":"relay.example.com","port":443,"state":"certificate_not_ready"}}`},
			{testTLSMember(api.DesktopRelayTLSBindFailed, "acme_not_issued"), `,"tls":{"host":"relay.example.com","port":443,"state":"bind_failed"}}`},
			{testTLSMember(api.DesktopRelayTLSServing, ""), `,"tls":{"host":"relay.example.com","port":443,"state":"serving"}}`},
		} {
			status.SetTLS(tt.tls)
			seen = cp.waitForBody(t, seen, "tls "+tt.tls.State, strings.TrimSuffix(serving, "}")+tt.want)
		}

		if err := r.Apply(nil, nil); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		cp.waitForBody(t, seen, "a pull without the block", serving)
		cp.wantNoRefusal(t)
	})

	t.Run("an opted-out bridge", func(t *testing.T) {
		cp := newDesktopRelayStatusControlPlane(t)
		status := NewDesktopRelayStatusTracker()
		status.SetOptedOut()
		reporter := NewDesktopRelayStatusReporter(time.Hour, testRelayNodeID, cp.client, status, nil, discardLogger())
		startDesktopRelayStatusReporter(t, reporter)
		cp.waitForBody(t, 0, "opted out", `{"state":"opted_out"}`)
		cp.wantNoRefusal(t)
	})

	// The control plane above proves the reports only as far as it enforces
	// the contract, so it is checked against bodies the contract refuses.
	t.Run("the control plane refuses what the contract refuses", func(t *testing.T) {
		cp := newDesktopRelayStatusControlPlane(t)
		const malformed, invalid = "malformed_desktop_relay_status_request", "invalid_desktop_relay_status"
		tests := []struct {
			body     string
			wantCode string
		}{
			{``, malformed},
			{`null`, malformed},
			{`[]`, malformed},
			{`{"state":"serving","udp_port":3478,"bound_seconds":0}`, malformed},
			{`{"state":"serving","udp_port":3478,"tls":{"host":"relay.example.com","port":443,"state":"serving","ttl":1}}`, malformed},
			{`{"state":"serving","udp_port":"3478"}`, malformed},
			{`{"state":"serving","udp_port":3478.0}`, malformed},
			{`{"state":"serving","udp_port":3e3}`, malformed},
			{`{"state":"serving","udp_port":3478}{}`, malformed},
			{`{}`, invalid},
			{`{"state":null}`, invalid},
			{`{"state":"stopped"}`, invalid},
			{`{"state":"serving"}`, invalid},
			{`{"state":"serving","udp_port":0}`, invalid},
			{`{"state":"bind_failed","udp_port":65536}`, invalid},
			{`{"state":"serving","udp_port":99999999999999999999}`, invalid},
			{`{"state":"opted_out","udp_port":3478}`, invalid},
			{`{"state":"opted_out","tls":{"host":"relay.example.com","port":443,"state":"serving"}}`, invalid},
			{`{"state":"serving","udp_port":3478,"tls":{}}`, invalid},
			{`{"state":"serving","udp_port":3478,"tls":{"host":"*.example.com","port":443,"state":"serving"}}`, invalid},
			{`{"state":"serving","udp_port":3478,"tls":{"host":"relay.example.com.","port":443,"state":"serving"}}`, invalid},
			{`{"state":"serving","udp_port":3478,"tls":{"host":"relay.example.com","port":443,"state":"serving","reason":"acme_not_issued"}}`, invalid},
			{`{"state":"serving","udp_port":3478,"tls":{"host":"relay.example.com","port":443,"state":"certificate_not_ready","reason":"Not-Issued"}}`, invalid},
		}
		for _, tt := range tests {
			req, err := http.NewRequest(http.MethodPut, cp.srv.URL+"/v1/nodes/"+testRelayNodeID+"/desktop-relay-status", strings.NewReader(tt.body))
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Header.Set("Authorization", "Bearer "+testRelayStatusNSK)
			resp, err := cp.srv.Client().Do(req)
			if err != nil {
				t.Fatalf("PUT %s: %v", tt.body, err)
			}
			var problem struct {
				Code string `json:"code"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&problem)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest || problem.Code != tt.wantCode {
				t.Errorf("PUT %s = %d %q, want 400 %q", tt.body, resp.StatusCode, problem.Code, tt.wantCode)
			}
		}
	})
}
