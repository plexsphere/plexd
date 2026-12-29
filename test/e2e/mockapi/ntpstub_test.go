package mockapi_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/plexsphere/plexd/test/e2e/mockapi"
)

// ntpRig is a mock whose /test/configure-ntp and /test/ntp reach an NTP stub
// that serves on 127.0.0.1 until the test ends.
type ntpRig struct {
	stub *mockapi.NTPStub
	ts   *httptest.Server
}

// newNTPRig builds an ntpRig.
func newNTPRig(t *testing.T) *ntpRig {
	t.Helper()
	stub, stop := startNTPStub(t)
	t.Cleanup(func() {
		if err := stop(); err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	srv := mockapi.New()
	srv.SetNTPStub(stub)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &ntpRig{stub: stub, ts: ts}
}

// startNTPStub binds a stub on 127.0.0.1 with a port the kernel picks and
// serves it until stop is called, as serveUntilStop does.
func startNTPStub(t *testing.T) (stub *mockapi.NTPStub, stop func() error) {
	t.Helper()
	stub, err := mockapi.ListenNTP("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenNTP: %v", err)
	}
	return stub, serveUntilStop(t, stub.Serve)
}

// configure posts body to POST /test/configure-ntp and fails the test unless
// the mock answers 204.
func (rig *ntpRig) configure(t *testing.T, body string) {
	t.Helper()
	if status, data := testRoute(t, rig.ts, http.MethodPost, "/test/configure-ntp", body); status != http.StatusNoContent {
		t.Fatalf("POST /test/configure-ntp %s: status %d, want 204 (body: %s)", body, status, data)
	}
}

// wantQueries fails the test unless GET /test/ntp answers want queries.
func (rig *ntpRig) wantQueries(t *testing.T, want int) {
	t.Helper()
	status, body := testRoute(t, rig.ts, http.MethodGet, "/test/ntp", "")
	if got := string(bytes.TrimSpace(body)); status != http.StatusOK || got != fmt.Sprintf(`{"queries":%d}`, want) {
		t.Errorf("GET /test/ntp = %d %s, want 200 with %d queries", status, got, want)
	}
}

// ntpQuery returns a 48-byte NTP packet of the version and the mode with the
// poll value 6 and the transmit timestamp nonce.
func ntpQuery(version, mode byte, nonce uint64) []byte {
	query := make([]byte, 48)
	query[0] = version<<3 | mode
	query[2] = 6
	binary.BigEndian.PutUint64(query[40:], nonce)
	return query
}

// ask sends query to the stub and returns the reply, failing the test when
// none comes within stubReplyTimeout.
func (rig *ntpRig) ask(t *testing.T, query []byte) []byte {
	t.Helper()
	conn := dialStub(t, "udp", rig.stub.Addr())
	sendStub(t, conn, query)
	reply, err := readStub(conn, stubReplyTimeout)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	return reply
}

// ntpTime returns the time a timestamp names. One whose top bit is set counts
// from 1900, any other from 2036, as RFC 4330 section 3 reads it.
func ntpTime(timestamp uint64) time.Time {
	seconds := int64(timestamp>>32) - 2208988800
	if timestamp>>63 == 0 {
		seconds += 1 << 32
	}
	return time.Unix(seconds, int64(timestamp&0xffffffff*uint64(time.Second)>>32))
}

// wantAnswer asks the stub with a query of version 4 and fails the test
// unless the reply has the leap indicator, the stratum and the reference id
// given and a time that is offset ahead of the host's clock.
func (rig *ntpRig) wantAnswer(t *testing.T, leap, stratum byte, refID string, offset time.Duration) {
	t.Helper()
	const nonce = 0x0123456789abcdef
	// A timestamp cuts the time to 2^-32 s, so it can read a little earlier.
	before := time.Now().Add(offset - time.Microsecond)
	reply := rig.ask(t, ntpQuery(4, 3, nonce))
	after := time.Now().Add(offset)
	if len(reply) != 48 {
		t.Fatalf("reply of %d bytes, want 48", len(reply))
	}
	// The poll value of the query, the precision -20, no root delay and no
	// root dispersion.
	head := append([]byte{leap<<6 | 4<<3 | 4, stratum, 6, 0xec, 0, 0, 0, 0, 0, 0, 0, 0}, refID...)
	if !bytes.Equal(reply[:16], head) {
		t.Errorf("reply starts with %x, want %x", reply[:16], head)
	}
	if origin := binary.BigEndian.Uint64(reply[24:]); origin != nonce {
		t.Errorf("origin timestamp = %#x, want the query's transmit timestamp %#x", origin, uint64(nonce))
	}
	reference, received := binary.BigEndian.Uint64(reply[16:]), binary.BigEndian.Uint64(reply[32:])
	if reference != received {
		t.Errorf("reference timestamp = %#x, want the receive timestamp %#x", reference, received)
	}
	receive, transmit := ntpTime(received), ntpTime(binary.BigEndian.Uint64(reply[40:]))
	if receive.Before(before) || transmit.Before(receive) || transmit.After(after) {
		t.Errorf("received at %s and sent at %s, want both in order between %s and %s", receive, transmit, before, after)
	}
}

const (
	ntpPrimaryRefID = "LOCL"
	ntpServerRefID  = "\xc6\x33\x64\x7b" // 198.51.100.123
)

// TestNTPStub pins what the NTP stub answers and counts, and the two routes a
// suite drives it with.
func TestNTPStub(t *testing.T) {
	t.Run("gives the true time of stratum 1 by default", func(t *testing.T) {
		rig := newNTPRig(t)
		rig.wantQueries(t, 0)
		rig.wantAnswer(t, 0, 1, ntpPrimaryRefID, 0)
		rig.wantQueries(t, 1)
	})

	t.Run("answers versions 1 to 4 with 48 bytes", func(t *testing.T) {
		rig := newNTPRig(t)
		for version := byte(1); version <= 4; version++ {
			// 20 bytes of a key id and a digest follow the header.
			reply := rig.ask(t, append(ntpQuery(version, 3, uint64(version)), make([]byte, 20)...))
			if len(reply) != 48 || reply[0] != version<<3|4 {
				t.Errorf("reply to version %d = %x, want 48 bytes of mode 4 and the same version", version, reply)
			}
		}
		rig.wantQueries(t, 4)
	})

	t.Run("gives the time the offset asks for", func(t *testing.T) {
		rig := newNTPRig(t)
		for _, seconds := range []int64{
			3600, -3600,
			14 * 365 * 24 * 3600, // past 2036, where the timestamps start again at zero
			1 << 30, -(1 << 30),
		} {
			rig.configure(t, fmt.Sprintf(`{"offset_seconds":%d}`, seconds))
			rig.wantAnswer(t, 0, 1, ntpPrimaryRefID, time.Duration(seconds)*time.Second)
		}
	})

	t.Run("counts the queries it drops", func(t *testing.T) {
		rig := newNTPRig(t)
		conn := dialStub(t, "udp", rig.stub.Addr())
		rig.configure(t, `{"drop":true}`)
		sendStub(t, conn, ntpQuery(4, 3, 1))
		if reply, err := readStub(conn, stubSilenceWindow); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("read while the stub drops = %x, %v; want no reply until the deadline", reply, err)
		}
		rig.configure(t, `{}`)
		sendStub(t, conn, ntpQuery(4, 3, 2))
		reply, err := readStub(conn, stubReplyTimeout)
		if err != nil {
			t.Fatalf("read once the stub answers again: %v", err)
		}
		if origin := binary.BigEndian.Uint64(reply[24:]); origin != 2 {
			t.Errorf("the first reply answers query %d, want the one sent after the drop ended", origin)
		}
		rig.wantQueries(t, 2)
	})

	t.Run("sends the leap indicator and the stratum", func(t *testing.T) {
		rig := newNTPRig(t)
		for _, tt := range []struct {
			body          string
			leap, stratum byte
			refID         string
		}{
			{`{"leap":1}`, 1, 1, ntpPrimaryRefID},
			{`{"leap":3}`, 3, 1, ntpPrimaryRefID},
			{`{"stratum":0}`, 0, 0, "INIT"},
			{`{"stratum":2}`, 0, 2, ntpServerRefID},
			{`{"leap":3,"stratum":16}`, 3, 16, ntpServerRefID},
		} {
			t.Run(tt.body, func(t *testing.T) {
				rig.configure(t, tt.body)
				rig.wantAnswer(t, tt.leap, tt.stratum, tt.refID, 0)
			})
		}
	})

	t.Run("replaces the whole answer with each POST", func(t *testing.T) {
		rig := newNTPRig(t)
		rig.configure(t, `{"offset_seconds":3600,"drop":true,"leap":3,"stratum":2}`)
		rig.configure(t, `{"offset_seconds":7200}`)
		rig.wantAnswer(t, 0, 1, ntpPrimaryRefID, 2*time.Hour)
		rig.configure(t, `{}`)
		rig.wantAnswer(t, 0, 1, ntpPrimaryRefID, 0)
	})

	t.Run("ignores what is no query", func(t *testing.T) {
		rig := newNTPRig(t)
		conn := dialStub(t, "udp", rig.stub.Addr())
		for _, mode := range []byte{0, 1, 2, 4, 5, 6, 7} {
			sendStub(t, conn, ntpQuery(4, mode, 1))
		}
		for _, version := range []byte{0, 5, 6, 7} {
			sendStub(t, conn, ntpQuery(version, 3, 1))
		}
		sendStub(t, conn, ntpQuery(4, 3, 1)[:47])
		sendStub(t, conn, nil)

		// The stub handles the datagrams of a socket in order, so the reply
		// to a query sent last coming first proves the others got none.
		sendStub(t, conn, ntpQuery(4, 3, 2))
		reply, err := readStub(conn, stubReplyTimeout)
		if err != nil {
			t.Fatalf("read reply: %v", err)
		}
		if origin := binary.BigEndian.Uint64(reply[24:]); origin != 2 {
			t.Errorf("the first reply answers a datagram with the timestamp %d, want the query's 2", origin)
		}
		if reply, err := readStub(conn, stubSilenceWindow); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("read after the reply = %x, %v; want no reply until the deadline", reply, err)
		}
		rig.wantQueries(t, 1)
	})

	t.Run("refuses a bad request and keeps its answer", func(t *testing.T) {
		rig := newNTPRig(t)
		rig.configure(t, `{"offset_seconds":3600}`)
		for _, body := range []string{
			``,
			`not json`,
			`null`,
			`[]`,
			`{"offset":3600}`,
			`{"drop":true} {}`,
			`{"drop":true}}`,
			`{"offset_seconds":1.5}`,
			`{"offset_seconds":"3600"}`,
			`{"offset_seconds":1073741825}`,
			`{"offset_seconds":-1073741825}`,
			`{"offset_seconds":9223372036854775808}`,
			`{"drop":1}`,
			`{"leap":4}`,
			`{"leap":-1}`,
			`{"stratum":17}`,
			`{"stratum":-1}`,
			`{"stratum":256}`,
		} {
			status, data := testRoute(t, rig.ts, http.MethodPost, "/test/configure-ntp", body)
			wantProblem(t, body, status, data, http.StatusBadRequest, "malformed_ntp_request")
		}
		rig.wantAnswer(t, 0, 1, ntpPrimaryRefID, time.Hour)
	})

	t.Run("answers 503 without a stub", func(t *testing.T) {
		_, ts := newTestServer(t)
		for _, tt := range []struct{ method, path, body string }{
			{http.MethodPost, "/test/configure-ntp", `{"offset_seconds":3600}`},
			{http.MethodPost, "/test/configure-ntp", `not json`},
			{http.MethodGet, "/test/ntp", ""},
		} {
			status, body := testRoute(t, ts, tt.method, tt.path, tt.body)
			wantProblem(t, tt.method+" "+tt.path+" "+tt.body, status, body, http.StatusServiceUnavailable, "ntp_stub_unavailable")
		}
	})

	t.Run("answers other methods with 405", func(t *testing.T) {
		rig := newNTPRig(t)
		for _, tt := range []struct{ method, path string }{
			{http.MethodGet, "/test/configure-ntp"},
			{http.MethodPut, "/test/configure-ntp"},
			{http.MethodPost, "/test/ntp"},
			{http.MethodDelete, "/test/ntp"},
		} {
			if status, body := testRoute(t, rig.ts, tt.method, tt.path, ""); status != http.StatusMethodNotAllowed {
				t.Errorf("%s %s: status %d, want 405 (body: %s)", tt.method, tt.path, status, body)
			}
		}
	})

	t.Run("frees the port when Serve returns", func(t *testing.T) {
		stub, stop := startNTPStub(t)
		if again, err := mockapi.ListenNTP(stub.Addr().String()); err == nil {
			t.Errorf("ListenNTP on %s = %v while the stub serves, want an error", stub.Addr(), again.Addr())
		}
		if err := stop(); err != nil {
			t.Errorf("Serve = %v, want nil", err)
		}
		again, err := mockapi.ListenNTP(stub.Addr().String())
		if err != nil {
			t.Fatalf("ListenNTP on %s after Serve returned: %v, want the port free", stub.Addr(), err)
		}
		ended, cancel := context.WithCancel(context.Background())
		cancel()
		if err := again.Serve(ended); err != nil {
			t.Errorf("Serve of the stub bound again = %v, want nil", err)
		}
		if err := again.Serve(context.Background()); err == nil {
			t.Error("a second Serve = nil, want the read's failure on the closed socket")
		}
	})
}
