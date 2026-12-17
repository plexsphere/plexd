package screen

import (
	"bufio"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// realService is a notification service on a real bus. It presses the next
// button of press as soon as a question shows.
type realService struct {
	conn   *dbus.Conn
	press  chan string
	closed chan uint32
}

func (s *realService) GetCapabilities() ([]string, *dbus.Error) {
	return []string{"body", "actions"}, nil
}

func (s *realService) Notify(_ string, _ uint32, _, _, _ string, actions []string, _ map[string]dbus.Variant, _ int32) (uint32, *dbus.Error) {
	const id = uint32(5)
	if len(actions) > 0 {
		go func() { _ = s.conn.Emit(notifyPath, signalActionInvoked, id, <-s.press) }()
	}
	return id, nil
}

func (s *realService) CloseNotification(id uint32) *dbus.Error {
	s.closed <- id
	return nil
}

// TestNotifier_Real runs the notifier against a dbus-daemon, which proves the
// authentication, the match rule and the sender of the signals.
func TestNotifier_Real(t *testing.T) {
	if os.Getenv("PLEXD_TEST_REAL_DESKTOP") == "" {
		t.Skip("set PLEXD_TEST_REAL_DESKTOP=1 to run against a dbus-daemon")
	}
	daemon := exec.Command("dbus-daemon", "--session", "--nofork", "--print-address=1", "--address=unix:path="+t.TempDir()+"/bus")
	stdout, err := daemon.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = daemon.Process.Kill()
		_ = daemon.Wait()
	})
	address, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	address = strings.TrimSpace(address)

	logger := slog.New(slog.DiscardHandler)
	if _, err := NewNotifier(t.Context(), address, logger); err == nil {
		t.Fatal("NewNotifier succeeded on a bus without a notification service")
	}

	server, err := dbus.Connect(address)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	service := &realService{conn: server, press: make(chan string, 1), closed: make(chan uint32, 4)}
	if err := server.Export(service, notifyPath, notifyInterface); err != nil {
		t.Fatal(err)
	}
	if reply, err := server.RequestName(notifyBusName, dbus.NameFlagDoNotQueue); err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("RequestName = %v, %v", reply, err)
	}

	n, err := NewNotifier(t.Context(), address, logger)
	if err != nil {
		t.Fatal(err)
	}
	for press, want := range map[string]bool{actionAllow: true, actionRefuse: false} {
		service.press <- press
		shown := false
		allowed, err := n.Ask(t.Context(), func() { shown = true })
		if err != nil || allowed != want || !shown {
			t.Errorf("after the button %q: Ask = %v, %v, question shown %v", press, allowed, err, shown)
		}
		select {
		case <-service.closed:
		case <-time.After(5 * time.Second):
			t.Error("the answered question was not taken away")
		}
	}
	if err := n.ShowNotice(); err != nil {
		t.Fatal(err)
	}
	if err := n.Close(); err != nil {
		t.Error(err)
	}
	select {
	case <-service.closed:
	case <-time.After(5 * time.Second):
		t.Error("the notice was not withdrawn")
	}
}
