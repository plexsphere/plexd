package cmd

import (
	"errors"
	"log/slog"
	"reflect"
	"testing"

	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/bridge"
	"github.com/plexsphere/plexd/internal/hostfw"
)

// check declares area_forwarding while the switch can be written or is on,
// and logs only on the first check and on a change of the answer: an Info
// line when it declares, the Info line of today when the first check does
// not, and a Warn line when a check withdraws the feature. Every check that
// declares hands the guard the area transit, and a withdrawal takes nothing
// back. A nil paths is skipped.
func TestAreaForwardingDeclaration_Check(t *testing.T) {
	const iface = "plexd0"
	errUnwritable := errors.New("bridge: transit forwarding: open /proc/sys/net/ipv4/conf/plexd0/forwarding: read-only file system, and the switch reads 0")
	transit := hostfw.Path{Kind: api.ForwardingPathAreaTransit, In: iface, Out: iface}

	// newDeclaration returns a declaration over a fresh flag, a recording
	// guard as its paths and a recording log.
	newDeclaration := func() (*areaForwardingDeclaration, *recordingTransitFlag, *recordingHostFirewallGuard, *recordingHandler) {
		flag := &recordingTransitFlag{}
		guard := &recordingHostFirewallGuard{}
		logs := newRecordingHandler()
		return newAreaForwardingDeclaration(flag, iface, guard, slog.New(logs)), flag, guard, logs
	}

	t.Run("a writable switch", func(t *testing.T) {
		d, flag, guard, logs := newDeclaration()
		flag.set(bridge.TransitWritable, nil)
		if d.Declared() {
			t.Error("Declared() before the first check = true, want false")
		}
		if !d.check() {
			t.Fatal("check() on a writable switch = false, want true")
		}
		if n := logs.count(slog.LevelInfo, areaForwardingDeclaredMsg); n != 1 {
			t.Errorf("Info %q logged %d times, want once", areaForwardingDeclaredMsg, n)
		}
		if attrs := logs.attrsOf(slog.LevelInfo, areaForwardingDeclaredMsg); attrs["interface"] != iface || attrs["switch"] != "writable" {
			t.Errorf("Info %q attrs = %v, want interface %s and switch writable", areaForwardingDeclaredMsg, attrs, iface)
		}
		if added, _ := guard.recordedPaths(); !reflect.DeepEqual(added, []hostfw.Path{transit}) {
			t.Errorf("paths added = %+v, want %+v", added, transit)
		}
		if got := flag.recorded(); !reflect.DeepEqual(got, []string{"ProbeTransit " + iface}) {
			t.Errorf("forwarding switch calls = %q, want one probe of %s", got, iface)
		}
	})

	t.Run("a switch that is on and cannot be written", func(t *testing.T) {
		d, flag, _, logs := newDeclaration()
		flag.set(bridge.TransitAlreadyOn, nil)
		if !d.check() {
			t.Fatal("check() on a switch that is on = false, want true")
		}
		if attrs := logs.attrsOf(slog.LevelInfo, areaForwardingDeclaredMsg); attrs["interface"] != iface || attrs["switch"] != "on" {
			t.Errorf("Info %q attrs = %v, want interface %s and switch on", areaForwardingDeclaredMsg, attrs, iface)
		}
	})

	t.Run("a switch that cannot be used", func(t *testing.T) {
		d, flag, guard, logs := newDeclaration()
		flag.set(0, errUnwritable)
		if d.check() {
			t.Fatal("check() on a failing probe = true, want false")
		}
		if n := logs.count(slog.LevelInfo, areaForwardingUnavailableMsg); n != 1 {
			t.Errorf("Info %q logged %d times, want once", areaForwardingUnavailableMsg, n)
		}
		if attrs := logs.attrsOf(slog.LevelInfo, areaForwardingUnavailableMsg); attrs["error"] != errUnwritable.Error() {
			t.Errorf("Info %q attrs = %v, want error %q", areaForwardingUnavailableMsg, attrs, errUnwritable)
		}
		if n := logs.count(slog.LevelInfo, areaForwardingDeclaredMsg); n != 0 {
			t.Errorf("Info %q logged %d times, want none", areaForwardingDeclaredMsg, n)
		}
		if added, _ := guard.recordedPaths(); added != nil {
			t.Errorf("paths added = %+v, want none", added)
		}
		if d.Declared() {
			t.Error("Declared() after a failing check = true, want false")
		}
	})

	t.Run("withdrawn and declared again", func(t *testing.T) {
		d, flag, guard, logs := newDeclaration()
		flag.set(bridge.TransitAlreadyOn, nil)
		if !d.check() {
			t.Fatal("first check() = false, want true")
		}

		flag.set(0, errUnwritable)
		if d.check() {
			t.Fatal("check() after the switch read 0 = true, want false")
		}
		if n := logs.count(slog.LevelWarn, areaForwardingWithdrawnMsg); n != 1 {
			t.Errorf("Warn %q logged %d times, want once", areaForwardingWithdrawnMsg, n)
		}
		if attrs := logs.attrsOf(slog.LevelWarn, areaForwardingWithdrawnMsg); attrs["interface"] != iface || attrs["error"] != errUnwritable.Error() {
			t.Errorf("Warn %q attrs = %v, want interface %s and error %q", areaForwardingWithdrawnMsg, attrs, iface, errUnwritable)
		}
		if d.Declared() {
			t.Error("Declared() after the withdrawal = true, want false")
		}
		before := logs.countAt(slog.LevelInfo) + logs.countAt(slog.LevelWarn)
		if d.check() {
			t.Fatal("a second check() with the switch at 0 = true, want false")
		}
		if after := logs.countAt(slog.LevelInfo) + logs.countAt(slog.LevelWarn); after != before {
			t.Errorf("a second failing check logged %d line(s), want none", after-before)
		}
		if n := logs.count(slog.LevelInfo, areaForwardingUnavailableMsg); n != 0 {
			t.Errorf("Info %q logged %d times, want none: it is the line of the first check alone", areaForwardingUnavailableMsg, n)
		}
		added, removed := guard.recordedPaths()
		if !reflect.DeepEqual(added, []hostfw.Path{transit}) || removed != nil {
			t.Errorf("after the withdrawal paths added = %+v and removed = %+v, want %+v added and none removed", added, removed, transit)
		}

		flag.set(bridge.TransitAlreadyOn, nil)
		if !d.check() {
			t.Fatal("check() after the switch read 1 again = false, want true")
		}
		if n := logs.count(slog.LevelInfo, areaForwardingDeclaredMsg); n != 2 {
			t.Errorf("Info %q logged %d times, want twice", areaForwardingDeclaredMsg, n)
		}
		if !d.Declared() {
			t.Error("Declared() after the switch read 1 again = false, want true")
		}
		if _, removed := guard.recordedPaths(); removed != nil {
			t.Errorf("paths removed = %+v, want none", removed)
		}
	})

	t.Run("no paths", func(t *testing.T) {
		flag := &recordingTransitFlag{}
		d := newAreaForwardingDeclaration(flag, iface, nil, slog.New(newRecordingHandler()))
		if d.Declared() {
			t.Error("Declared() before the first check = true, want false")
		}
		if !d.check() {
			t.Error("check() with nil paths on a writable switch = false, want true")
		}
		flag.set(0, errUnwritable)
		if d.check() {
			t.Error("check() with nil paths on a failing probe = true, want false")
		}
	})
}

// Declared on a nil declaration, the one plexd up holds on a node that may
// not declare area_forwarding, returns false.
func TestAreaForwardingDeclaration_NilReceiver(t *testing.T) {
	var d *areaForwardingDeclaration
	if d.Declared() {
		t.Error("Declared() on a nil *areaForwardingDeclaration = true, want false")
	}
}
