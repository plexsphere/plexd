package desktop

import "testing"

// TestKeymap spot-checks the table against input-event-codes.h and pins what
// every entry must hold: one key per code, and an X11 key code, 8 higher, that
// still fits the 8..255 X11 has.
func TestKeymap(t *testing.T) {
	for code, want := range map[string]uint16{
		"Escape": 1, "Digit1": 2, "Digit0": 11, "KeyQ": 16, "KeyA": 30, "KeyZ": 44, "KeyM": 50,
		"Enter": 28, "ShiftLeft": 42, "Backslash": 43, "Space": 57, "F1": 59, "F10": 68,
		"Numpad7": 71, "Numpad0": 82, "IntlBackslash": 86, "F12": 88, "NumpadEnter": 96,
		"AltRight": 100, "ArrowUp": 103, "ArrowDown": 108, "Delete": 111, "MetaLeft": 125,
		"ContextMenu": 127, "F13": 183, "F24": 194,
	} {
		if got, known := EvdevKey(code); !known || got != want {
			t.Errorf("EvdevKey(%q) = %d, %v, want %d, true", code, got, known, want)
		}
	}

	seen := make(map[uint16]string)
	for code, key := range evdevKeys {
		if other, dup := seen[key]; dup {
			t.Errorf("%q and %q both map to %d", code, other, key)
		}
		seen[key] = code
		if key == 0 || key+8 > 255 {
			t.Errorf("%q maps to %d, which X11 cannot name", code, key)
		}
	}

	for _, code := range []string{"", "keya", "Unidentified", "Power", "Sleep", "WakeUp", "Fn"} {
		if got, known := EvdevKey(code); known {
			t.Errorf("EvdevKey(%q) = %d, true, want unknown", code, got)
		}
	}
}
