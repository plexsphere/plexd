package timeserver

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// testRealHost is the part of TestTimeServer_RealHost for Windows, where the
// Windows Time service holds port 123 until it is stopped.
func testRealHost(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs Administrator to stop and disable the Windows Time service")
	}
	// The cleanups run in reverse order: the time server closes its port
	// before the service starts again.
	service := openTimeService(t)
	s := newRealServer(t)

	wantRefused(t, s)

	// A disabled service does not start again by itself.
	if err := setStartType(service, windows.SERVICE_DISABLED); err != nil {
		t.Fatalf("disable %s: %v", w32timeName, err)
	}
	stop := func() error {
		_, err := service.Control(svc.Stop)
		return err
	}
	if err := bring(service, svc.Stopped, stop); err != nil {
		t.Fatalf("stop %s: %v", w32timeName, err)
	}
	// 21:14:32, +3600.0000548s
	checkAnswers(t, s, regexp.MustCompile(`, ([+-]\d+\.\d+)s`),
		"w32tm", "/stripchart", "/computer:127.0.0.1", "/samples:1", "/dataonly")

	if err := setStartType(service, windows.SERVICE_DEMAND_START); err != nil {
		t.Fatalf("make the start of %s manual: %v", w32timeName, err)
	}
	wantRefused(t, s)
	sock, err := listenUDP(netip.AddrPortFrom(localAddr, ntpPort))
	if err != nil {
		t.Fatalf("the port is held after the refusal: %v", err)
	}
	sock.Close()
}

// wantRefused checks that plexd leaves the port to the service.
func wantRefused(t *testing.T, s *Server) {
	t.Helper()
	err := s.SetServers([]string{entry1})
	if err == nil || !strings.Contains(err.Error(), "the Windows Time service (W32Time) is not disabled") {
		t.Fatalf("SetServers = %v, want the refusal that names W32Time", err)
	}
}

// openTimeService opens the Windows Time service. The end of the test puts
// back the start type and the state it found.
func openTimeService(t *testing.T) *mgr.Service {
	t.Helper()
	handle, err := openW32Time(windows.SERVICE_QUERY_STATUS | windows.SERVICE_CHANGE_CONFIG | windows.SERVICE_START | windows.SERVICE_STOP)
	if err != nil {
		t.Fatalf("open %s: %v", w32timeName, err)
	}
	service := &mgr.Service{Name: w32timeName, Handle: handle}
	t.Cleanup(func() { _ = service.Close() })

	startType, err := w32timeStartType()
	if err != nil {
		t.Fatalf("read the start type of %s: %v", w32timeName, err)
	}
	status, err := service.Query()
	if err != nil {
		t.Fatalf("read the state of %s: %v", w32timeName, err)
	}
	t.Logf("%s as found: start type %d, state %d", w32timeName, startType, status.State)
	if startType == windows.SERVICE_DISABLED {
		t.Fatalf("%s is disabled on this host, so plexd has nothing to refuse", w32timeName)
	}
	t.Cleanup(func() {
		if err := setStartType(service, startType); err != nil {
			t.Errorf("put back the start type of %s: %v", w32timeName, err)
		}
		if status.State == svc.Stopped {
			return
		}
		if err := bring(service, svc.Running, func() error { return service.Start() }); err != nil {
			t.Errorf("start %s again: %v", w32timeName, err)
		}
	})
	return service
}

// setStartType changes the start type of the service and nothing else, where
// mgr.Service.UpdateConfig would write its account and command line too.
func setStartType(service *mgr.Service, startType uint32) error {
	return windows.ChangeServiceConfig(service.Handle, windows.SERVICE_NO_CHANGE, startType, windows.SERVICE_NO_CHANGE,
		nil, nil, nil, nil, nil, nil, nil)
}

// bring repeats request until the service is in the state want. Windows
// refuses a request while the service is about to start or to stop.
func bring(service *mgr.Service, want svc.State, request func() error) error {
	return retry(func() error {
		requestErr := request()
		status, err := service.Query()
		if err == nil && status.State != want {
			err = fmt.Errorf("state %d, want %d; the last request returned %v", status.State, want, requestErr)
		}
		return err
	})
}
