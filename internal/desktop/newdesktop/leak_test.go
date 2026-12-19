//go:build linux

package newdesktop

import (
	"os"
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	if os.Getenv(standInEnv) != "" {
		runStandIn()
		return
	}
	goleak.VerifyTestMain(m)
}
