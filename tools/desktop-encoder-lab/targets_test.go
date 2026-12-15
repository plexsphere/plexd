package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTargets_RecordsAFailedBuildAsARow(t *testing.T) {
	png := targetStubs[slices.IndexFunc(targetStubs, func(s stub) bool { return s.library == libPNG })]
	broken := stub{
		library:  "lab/broken",
		licence:  "BSD-3-Clause",
		variants: []string{variantPlain},
		source:   "package main\n\nfunc main() { notDeclared() }\n",
	}
	oldStubs, oldTargets := targetStubs, releaseTargets
	targetStubs, releaseTargets = []stub{png, broken}, []target{{"linux", "amd64", ""}}
	t.Cleanup(func() { targetStubs, releaseTargets = oldStubs, oldTargets })

	out := filepath.Join(t.TempDir(), "targets.json")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"targets", "-out", out}, &stdout, &stderr); code != 0 {
		t.Fatalf("targets exited %d:\n%s", code, stderr.String())
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var f TargetsFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	if f.Schema != resultSchema || len(f.Targets) != 2 {
		t.Fatalf("schema %d with %d rows, want schema %d with 2 rows:\n%s", f.Schema, len(f.Targets), resultSchema, data)
	}

	built := f.Targets[0]
	if built.Library != libPNG || !built.Built || built.Error != "" {
		t.Errorf("first row = %+v, want image/png built", built)
	}
	if built.SizeOverEmptyBytes == nil || *built.SizeOverEmptyBytes <= 0 {
		t.Errorf("image/png size over empty = %v, want a positive size", built.SizeOverEmptyBytes)
	}
	if built.PTInterp == nil || *built.PTInterp {
		t.Errorf("image/png pt_interp = %v, want false", built.PTInterp)
	}

	failed := f.Targets[1]
	if failed.Library != "lab/broken" || failed.Variant != variantPlain || failed.GOOS != "linux" || failed.GOARCH != "amd64" {
		t.Errorf("second row = %+v, want lab/broken plain linux/amd64", failed)
	}
	if failed.Built || !strings.HasSuffix(failed.Error, "undefined: notDeclared") {
		t.Errorf("broken stub: built %v, error %q; want not built with the compiler's undefined: notDeclared", failed.Built, failed.Error)
	}
	if failed.SizeOverEmptyBytes != nil || failed.PTInterp != nil {
		t.Errorf("broken stub has a size %v or pt_interp %v", failed.SizeOverEmptyBytes, failed.PTInterp)
	}
	if want := "targets: lab/broken plain linux/amd64 failed: " + failed.Error + "\n"; !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr lacks %q:\n%s", want, stderr.String())
	}
}

func TestTargets_NoToolchain(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	out := filepath.Join(t.TempDir(), "targets.json")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"targets", "-out", out}, &stdout, &stderr); code == 0 {
		t.Fatal("targets succeeded without a go binary on PATH")
	}
	if !strings.HasPrefix(stderr.String(), "targets: go build: ") {
		t.Errorf("stderr = %q, want it to start with targets: go build: ", stderr.String())
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("targets wrote %s: %v", out, err)
	}
}

// TestTargets_StubsArePinnedByTheLabsGoMod checks that every library stub
// finds its version in the lab's go.mod, the indirect purego included.
func TestTargets_StubsArePinnedByTheLabsGoMod(t *testing.T) {
	goDirective, versions := parseGoMod(labGoMod)
	if goDirective != "1.27.4" {
		t.Errorf("go directive = %q, want 1.27.4", goDirective)
	}
	for _, s := range targetStubs {
		if isStd(s.library) {
			if s.library != libPNG && s.library != libJPEG {
				t.Errorf("%s is taken for a standard library package", s.library)
			}
			continue
		}
		if v := versions[s.library]; !strings.HasPrefix(v, "v") {
			t.Errorf("%s: version %q in the lab's go.mod", s.library, v)
		}
	}
}
