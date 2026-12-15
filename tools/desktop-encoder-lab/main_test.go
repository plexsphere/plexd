package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// labAsMainEnv makes a test binary started as a child behave as the lab:
// encode starts os.Executable() with encode-one, which in a test is the
// test binary itself.
const labAsMainEnv = "DESKTOP_ENCODER_LAB_AS_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(labAsMainEnv) == "1" && len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-test.") {
		os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
	}
	os.Setenv(labAsMainEnv, "1")
	os.Exit(m.Run())
}

func TestRun_UnknownSubcommand(t *testing.T) {
	for _, args := range [][]string{nil, {"capture"}} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 2 {
			t.Errorf("run(%q) = %d, want 2", args, code)
		}
		for _, name := range []string{"targets", "encode", "browse", "report"} {
			if !strings.Contains(stderr.String(), "  "+name+"\n") {
				t.Errorf("run(%q) usage does not name %s:\n%s", args, name, stderr.String())
			}
		}
		if strings.Contains(stderr.String(), "encode-one") {
			t.Errorf("run(%q) usage names the child subcommand encode-one", args)
		}
	}
}
