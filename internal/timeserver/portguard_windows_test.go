package timeserver

import (
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

// errsAddrGone holds the errors of a bind to an address that is not the
// host's, or not yet.
var errsAddrGone = []error{os.NewSyscallError("bind", windows.WSAEADDRNOTAVAIL)}

func TestIsAddrGone(t *testing.T) {
	for _, err := range errsAddrGone {
		if !isAddrGone(err) {
			t.Errorf("isAddrGone(%v) = false", err)
		}
	}
	for _, err := range []error{nil, os.NewSyscallError("bind", windows.WSAEADDRINUSE), os.NewSyscallError("bind", windows.WSAEACCES)} {
		if isAddrGone(err) {
			t.Errorf("isAddrGone(%v) = true", err)
		}
	}
}

func TestPortGuard(t *testing.T) {
	const (
		notDisabled = "could not open 127.0.0.1:123: the Windows Time service (W32Time) is not disabled, and it cannot share UDP port 123 with plexd"
		notRead     = "could not open 127.0.0.1:123: could not read the start type of the Windows Time service (W32Time): "
	)
	original := w32timeStartType
	t.Cleanup(func() { w32timeStartType = original })

	for _, tt := range []struct {
		name      string
		startType uint32
		err       error
		want      string
	}{
		{"automatic", windows.SERVICE_AUTO_START, nil, notDisabled},
		{"manual", windows.SERVICE_DEMAND_START, nil, notDisabled},
		{"disabled", windows.SERVICE_DISABLED, nil, ""},
		{"absent", 0, windows.ERROR_SERVICE_DOES_NOT_EXIST, ""},
		{"access denied", 0, windows.ERROR_ACCESS_DENIED, notRead + windows.ERROR_ACCESS_DENIED.Error()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w32timeStartType = func() (uint32, error) { return tt.startType, tt.err }
			var got string
			if err := portGuard(); err != nil {
				got = err.Error()
			}
			if got != tt.want {
				t.Errorf("portGuard() = %q, want %q", got, tt.want)
			}
		})
	}

	t.Run("another port than 123", func(t *testing.T) {
		w32timeStartType = func() (uint32, error) {
			t.Error("the start type was read for another port than 123")
			return windows.SERVICE_AUTO_START, nil
		}
		s := newHostServer(t, freePort(t).AddrPort().Port(), nil)
		if err := s.SetServers([]string{entry1}); err != nil {
			t.Errorf("SetServers = %v, want nil", err)
		}
	})

	// The runner has the service, whatever its start type is.
	t.Run("the service of this host", func(t *testing.T) {
		startType, err := original()
		if err != nil {
			t.Fatalf("read the start type of %s: %v", w32timeName, err)
		}
		if startType < windows.SERVICE_AUTO_START || startType > windows.SERVICE_DISABLED {
			t.Errorf("start type %d, want automatic, manual or disabled", startType)
		}
	})
}
