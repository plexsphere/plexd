package timeserver

import (
	"os"
	"regexp"
	"testing"
)

// testRealHost is the part of TestTimeServer_RealHost for macOS, whose own time
// service leaves port 123 free.
func testRealHost(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to open UDP port 123")
	}
	// +3600.000011 +/- 0.000100 127.0.0.1 127.0.0.1
	checkAnswers(t, newRealServer(t), regexp.MustCompile(`([+-]\d+\.\d+) \+/- `), "sntp", "127.0.0.1")
}
