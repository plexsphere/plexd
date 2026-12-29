package timeserver

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// w32timeName is the name of the Windows Time service.
const w32timeName = "W32Time"

// openW32Time opens the Windows Time service with the access rights access.
func openW32Time(access uint32) (windows.Handle, error) {
	// mgr.Connect and mgr.OpenService would ask for every access right.
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseServiceHandle(manager) }()
	name, err := windows.UTF16PtrFromString(w32timeName)
	if err != nil {
		return 0, err
	}
	return windows.OpenService(manager, name, access)
}

// w32timeStartType returns the start type of the Windows Time service. Tests
// replace it.
var w32timeStartType = func() (uint32, error) {
	handle, err := openW32Time(windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return 0, err
	}
	service := &mgr.Service{Name: w32timeName, Handle: handle}
	defer func() { _ = service.Close() }()
	config, err := service.Config()
	return config.StartType, err
}

// portGuard refuses UDP port 123 unless the Windows Time service is disabled
// or absent. The service needs the port for its own queries, and a program
// that holds 127.0.0.1:123 before the service starts ends the host's time
// synchronization without an event log entry.
func portGuard() error {
	startType, err := w32timeStartType()
	switch {
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		return nil
	case err != nil:
		return fmt.Errorf("could not open 127.0.0.1:123: could not read the start type of the Windows Time service (%s): %w", w32timeName, err)
	case startType != windows.SERVICE_DISABLED:
		return fmt.Errorf("could not open 127.0.0.1:123: the Windows Time service (%s) is not disabled, and it cannot share UDP port 123 with plexd", w32timeName)
	}
	return nil
}

// isAddrGone reports whether err says that the address to listen on is not
// the host's, or not yet. Windows reports it as WSAEADDRNOTAVAIL, which Go
// does not equate with syscall.EADDRNOTAVAIL.
func isAddrGone(err error) bool {
	return errors.Is(err, windows.WSAEADDRNOTAVAIL)
}
