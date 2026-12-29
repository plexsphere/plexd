//go:build darwin || windows

package timeserver

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"testing"
	"time"

	"github.com/plexsphere/plexd/internal/api"
)

// realHostWait bounds each wait for the host. It is long enough for the two
// checks of a port that was held, scanInterval apart.
const realHostWait = 45 * time.Second

// TestTimeServer_RealHost proves on the host itself that the system's own
// client gets the time from plexd at 127.0.0.1, sntp on macOS and w32tm on
// Windows, and that a marked Node answers at ::1 and at its own IPv4 address.
// The server plexd asks is a stub whose clock is an hour ahead, so a time from
// anywhere else shows. Neither client sets the clock.
//
// On Windows it also proves that plexd leaves the port to the Windows Time
// service until that service is disabled, and closes it at the next check
// once the service no longer is.
//
// It opens UDP port 123 on every address of the host and, on Windows, stops
// and disables the Windows Time service until it ends. So it runs only with
// PLEXD_TEST_REAL_TIMESERVER=1, which the CI step on the macOS and Windows
// runners sets.
func TestTimeServer_RealHost(t *testing.T) {
	if os.Getenv("PLEXD_TEST_REAL_TIMESERVER") != "1" {
		t.Skip("set PLEXD_TEST_REAL_TIMESERVER=1 to open UDP port 123 on this host and, on Windows, to disable the Windows Time service meanwhile")
	}
	testRealHost(t)
}

// newRealServer returns a time server on port 123 of the host. It asks the
// stub that dialHourAhead starts.
func newRealServer(t *testing.T) *Server {
	t.Helper()
	s := New(Options{
		Logger: slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelDebug})),
		Dial:   dialHourAhead(t),
	})
	t.Cleanup(s.Close)
	return s
}

// checkAnswers puts the stub in force and checks what clients of the host
// get: the test and the system's client at 127.0.0.1, and the test at the
// addresses of a marked Node. client is the command line of the system's
// client, and the first group of offset matches the seconds it prints.
func checkAnswers(t *testing.T, s *Server, offset *regexp.Regexp, client ...string) {
	t.Helper()
	if err := retry(func() error { return s.SetServers([]string{entry1}) }); err != nil {
		t.Fatalf("SetServers = %v for %v", err, realHostWait)
	}
	wantHourAhead(t, netip.AddrPortFrom(localAddr, ntpPort))

	ctx, cancel := context.WithTimeout(t.Context(), realHostWait)
	defer cancel()
	out, err := exec.CommandContext(ctx, client[0], client[1:]...).CombinedOutput()
	t.Logf("%q ended with %v:\n%s", client, err, out)
	match := offset.FindSubmatch(out)
	if match == nil {
		t.Fatalf("%s printed no offset", client[0])
	}
	ahead, err := time.ParseDuration(string(match[1]) + "s")
	if err != nil {
		t.Fatal(err)
	}
	if (ahead - time.Hour).Abs() > time.Second {
		t.Errorf("%s reads a time %v ahead, want 1h", client[0], ahead)
	}

	s.SetServe(true)
	if got := s.State(); got != api.TimeServerServing {
		t.Errorf("state %q of the marked Node, want %q", got, api.TimeServerServing)
	}
	for _, addr := range []netip.Addr{netip.IPv6Loopback(), hostIPv4(t)} {
		wantHourAhead(t, netip.AddrPortFrom(addr, ntpPort))
	}
}

// retry calls f about once a second until it returns nil, for up to
// realHostWait, and returns what it returned last.
func retry(f func() error) error {
	deadline := time.Now().Add(realHostWait)
	for {
		err := f()
		if err == nil || time.Now().After(deadline) {
			return err
		}
		time.Sleep(time.Second)
	}
}

// hostIPv4 returns the address the host reaches other networks from. The
// dial sends nothing.
func hostIPv4(t *testing.T) netip.Addr {
	t.Helper()
	conn, err := net.Dial("udp4", netip.AddrPortFrom(netip.MustParseAddr(entry1), ntpPort).String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
}
