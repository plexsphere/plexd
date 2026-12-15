package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// labReport runs lab report with args.
func labReport(args ...string) (code int, stderr string) {
	var out, errOut bytes.Buffer
	code = run(append([]string{"report"}, args...), &out, &errOut)
	return code, errOut.String()
}

// reportTestPage is a page with prose around every marker pair and old
// text between them that report replaces.
func reportTestPage() string {
	var b strings.Builder
	b.WriteString("---\ntitle: Desktop Video Encoder Decision\n---\n\n# Desktop Video Encoder Decision\n\nProse report never touches, {{ even this }}.\n")
	for _, name := range reportTables {
		fmt.Fprintf(&b, "\n## The %s table\n\n<!-- lab:%s:begin -->\nold %s table\n<!-- lab:%s:end -->\n\nProse after the %s table.\n", name, name, name, name, name)
	}
	return b.String()
}

// setupReport writes the fixture's result files and the test page into a
// temporary directory and returns their paths.
func setupReport(t *testing.T, fx *reportFixture) (results, page string) {
	t.Helper()
	dir := t.TempDir()
	results = filepath.Join(dir, "results")
	page = filepath.Join(dir, "docs", "video-encoder-decision.md")
	for _, d := range []string{results, filepath.Dir(page)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fx.write(t, results)
	if err := os.WriteFile(page, []byte(reportTestPage()), 0o644); err != nil {
		t.Fatal(err)
	}
	return results, page
}

// reportRegion returns the text between the marker pair of a table.
func reportRegion(t *testing.T, page []byte, name string) string {
	t.Helper()
	start, end, err := markedRegion(page, name)
	if err != nil {
		t.Fatal(err)
	}
	return string(page[start:end])
}

// outsideMarkers returns the page without the text between its marker
// pairs.
func outsideMarkers(t *testing.T, page []byte) string {
	t.Helper()
	for _, name := range reportTables {
		start, end, err := markedRegion(page, name)
		if err != nil {
			t.Fatal(err)
		}
		page = slices.Concat(page[:start], page[end:])
	}
	return string(page)
}

func readReportPage(t *testing.T, page string) []byte {
	t.Helper()
	data, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestReport_Inputs(t *testing.T) {
	t.Run("an empty or missing results directory", func(t *testing.T) {
		_, page := setupReport(t, newReportFixture(t))
		empty := t.TempDir()
		for _, dir := range []string{empty, filepath.Join(empty, "missing")} {
			code, stderr := labReport("-results", dir, "-page", page)
			if want := "report: no results in " + dir + "\n"; code != 1 || stderr != want {
				t.Errorf("report -results %s = %d, %q; want 1, %q", dir, code, stderr, want)
			}
		}
	})

	t.Run("a file with another schema", func(t *testing.T) {
		// The second layout changes a field's type too, which schema 1 cannot
		// decode: the schema is still what the error names.
		for _, content := range []string{`{"schema": 2, "meta": {"goos": "linux"}}`, `{"schema": 2, "meta": {"cpu_count": "4"}}`} {
			for _, name := range []string{"linux-amd64.json", "targets.json"} {
				results, page := setupReport(t, newReportFixture(t))
				path := filepath.Join(results, name)
				if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
				for _, check := range []bool{false, true} {
					args := []string{"-results", results, "-page", page}
					if check {
						args = append(args, "-check")
					}
					code, stderr := labReport(args...)
					if want := "report: " + path + ": schema 2, want 1\n"; code != 1 || stderr != want {
						t.Errorf("%s holding %s: report %q = %d, %q; want 1, %q", name, content, args, code, stderr, want)
					}
				}
			}
		}
	})

	t.Run("a candidate the rule does not know", func(t *testing.T) {
		fx := newReportFixture(t)
		fx.Legs["linux-arm64"].Encode[0].Candidate = "go-av1"
		results, page := setupReport(t, fx)
		code, stderr := labReport("-results", results, "-page", page)
		if want := "report: " + filepath.Join(results, "linux-arm64.json") + ": unknown candidate \"go-av1\"\n"; code != 1 || stderr != want {
			t.Errorf("report = %d, %q; want 1, %q", code, stderr, want)
		}
	})

	t.Run("a missing leg renders not measured", func(t *testing.T) {
		fx := newReportFixture(t)
		delete(fx.Legs, "linux-arm64")
		delete(fx.Legs, "windows-amd64")
		results, page := setupReport(t, fx)
		if code, stderr := labReport("-results", results, "-page", page); code != 0 {
			t.Fatalf("report = %d:\n%s", code, stderr)
		}
		data := readReportPage(t, page)
		want := map[string][]string{
			"cost": {
				"| linux-arm64 | not measured | not measured | not measured | not measured | not measured | not measured |\n",
				"| `go-vp8` | idle | linux-arm64 | not measured | not measured | not measured | not measured | not measured | not measured | not measured |\n",
				"| `os-h264` | scroll | windows-amd64 | not measured |",
			},
			"browsers":     {"| `go-vp9` | clean | windows-amd64 | not measured |", "| `go-vp9` | impaired | windows-amd64 | not measured |"},
			"capabilities": {"| windows-amd64 | not measured | not measured | not measured |\n"},
			"legibility":   {"| `tiles-png` | windows-amd64 | not measured | not measured | not measured | not measured | not measured |\n"},
			"gates":        {"| Windows | `go-vp8` | pass | pass | fail: windows-amd64 not measured |"},
			"decision": {
				"| Windows | no candidate qualifies |",
				"`go-vp9` fails gate 5 on linux-arm64 (linux-arm64 not measured)",
			},
		}
		for name, lines := range want {
			got := reportRegion(t, data, name)
			for _, line := range lines {
				if !strings.Contains(got, line) {
					t.Errorf("table %s does not hold %q:\n%s", name, line, got)
				}
			}
		}
		// os-h264 is no candidate on Linux, so it has no placeholder there.
		if got := reportRegion(t, data, "cost"); strings.Contains(got, "| `os-h264` | idle | linux-arm64 |") {
			t.Errorf("table cost shows os-h264 on linux-arm64:\n%s", got)
		}
		crops, err := os.ReadDir(filepath.Join(filepath.Dir(page), reportCropDir))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range crops {
			if strings.HasPrefix(e.Name(), "windows-") {
				t.Errorf("report wrote crop %s from a missing leg", e.Name())
			}
		}

		fx.Targets = nil
		results, page = setupReport(t, fx)
		if code, stderr := labReport("-results", results, "-page", page); code != 0 {
			t.Fatalf("report without targets.json = %d:\n%s", code, stderr)
		}
		if got := reportRegion(t, readReportPage(t, page), "targets"); !strings.Contains(got, "| not measured | not measured | not measured |") {
			t.Errorf("table targets without targets.json:\n%s", got)
		}
	})
}

func TestReport_CostCells(t *testing.T) {
	// The null row's figures after the subtraction are 0; the table shows
	// its raw figures, the cost of drawing the scene, the system's too.
	null := EncodeRow{
		Build: variantPlain, Backend: "none", FPS: 30, RawCPUCores: 0.2,
		SystemCPUCores: new(0.0), RawSystemCPUCores: new(0.6),
	}
	if got, want := costCells(null, gateCandidates["null"])[3], "0.20 drawing (system 0.60)"; got != want {
		t.Errorf("null row: cores %q, want %q", got, want)
	}
	measured := EncodeRow{
		Build: variantPlain, Backend: "videotoolbox software", Hardware: new(false), FPS: 30,
		CPUCores: 0.3, RawCPUCores: 0.5, SystemCPUCores: new(0.4), RawSystemCPUCores: new(1.0),
	}
	cells := costCells(measured, gateCandidates["os-h264"])
	if got, want := cells[1], "videotoolbox software, HasHardware false"; got != want {
		t.Errorf("os-h264 row: backend %q, want %q", got, want)
	}
	if got, want := cells[3], "0.30 (system 0.40)"; got != want {
		t.Errorf("os-h264 row: cores %q, want %q", got, want)
	}
	unavailable := EncodeRow{Build: variantPlain, Hardware: new(true), Unavailable: "os-h264: open: hwmediacodec: unsupported"}
	if got, want := costCells(unavailable, gateCandidates["os-h264"])[1], "unavailable: os-h264: open: hwmediacodec: unsupported, HasHardware true"; got != want {
		t.Errorf("unavailable os-h264 row: %q, want %q", got, want)
	}
}

func TestReport_CheckDetectsDrift(t *testing.T) {
	fx := newReportFixture(t)
	results, page := setupReport(t, fx)
	cropDir := filepath.Join(filepath.Dir(page), reportCropDir)
	check := func() (int, string) {
		t.Helper()
		return labReport("-results", results, "-page", page, "-check")
	}

	code, stderr := check()
	if code != 1 || !strings.Contains(stderr, "report: "+page+": table targets differs from the results\n") {
		t.Errorf("report -check before report = %d:\n%s\nwant 1 naming table targets", code, stderr)
	}

	if code, stderr := labReport("-results", results, "-page", page); code != 0 {
		t.Fatalf("report = %d:\n%s", code, stderr)
	}
	written := readReportPage(t, page)
	if got, want := outsideMarkers(t, written), outsideMarkers(t, []byte(reportTestPage())); got != want {
		t.Errorf("report changed the page outside its markers:\n%s\nwant:\n%s", got, want)
	}
	for _, name := range reportTables {
		if got := reportRegion(t, written, name); strings.Contains(got, "old "+name+" table") {
			t.Errorf("table %s still holds the old text:\n%s", name, got)
		}
	}

	var wantCrops []string
	for _, o := range reportOSes {
		for _, id := range candidateOrder {
			if c := gateCandidates[id]; browsedOn(c, o.GOOS) {
				wantCrops = append(wantCrops, o.GOOS+"-"+id+".png")
			}
		}
	}
	slices.Sort(wantCrops)
	entries, err := os.ReadDir(cropDir)
	if err != nil {
		t.Fatal(err)
	}
	var gotCrops []string
	for _, e := range entries {
		gotCrops = append(gotCrops, e.Name())
	}
	if !slices.Equal(gotCrops, wantCrops) {
		t.Errorf("crops %q, want %q", gotCrops, wantCrops)
	}
	crop, err := os.ReadFile(filepath.Join(cropDir, "darwin-os-h264.png"))
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := base64.StdEncoding.DecodeString(fx.browse(t, "darwin-arm64", "os-h264", conditionClean, "chrome").CropPNG); !bytes.Equal(crop, want) {
		t.Error("darwin-os-h264.png is not the decoded crop_png of Chrome's clean row on darwin-arm64")
	}

	if code, stderr := check(); code != 0 {
		t.Fatalf("report -check after report = %d:\n%s", code, stderr)
	}
	if code, stderr := labReport("-results", results, "-page", page); code != 0 {
		t.Fatalf("second report = %d:\n%s", code, stderr)
	}
	if again := readReportPage(t, page); !bytes.Equal(again, written) {
		t.Error("a second report of the same results wrote other bytes")
	}

	// One digit changed inside a generated table.
	start, end, err := markedRegion(written, "cost")
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(written[start:end], []byte("| 30.0 |"))
	if i < 0 {
		t.Fatalf("table cost has no fps of 30.0:\n%s", written[start:end])
	}
	drifted := slices.Clone(written)
	drifted[start+i+2] = '4'
	if err := os.WriteFile(page, drifted, 0o644); err != nil {
		t.Fatal(err)
	}
	code, stderr = check()
	if want := "report: " + page + ": table cost differs from the results\n"; code != 1 || !strings.Contains(stderr, want) {
		t.Errorf("report -check after a changed digit = %d:\n%s\nwant 1 and %q", code, stderr, want)
	}
	if strings.Contains(stderr, "table targets") {
		t.Errorf("report -check names a table that did not change:\n%s", stderr)
	}
	if got := readReportPage(t, page); !bytes.Equal(got, drifted) {
		t.Error("report -check wrote the page")
	}
	if err := os.WriteFile(page, written, 0o644); err != nil {
		t.Fatal(err)
	}

	// A deleted crop and a crop report would not write.
	deleted := filepath.Join(cropDir, "linux-go-vp8.png")
	stale := filepath.Join(cropDir, "linux-go-av1.png")
	if err := os.Remove(deleted); err != nil {
		t.Fatal(err)
	}
	code, stderr = check()
	if want := "report: " + deleted + ": missing\n"; code != 1 || !strings.Contains(stderr, want) {
		t.Errorf("report -check after a deleted crop = %d:\n%s\nwant 1 and %q", code, stderr, want)
	}
	if err := os.WriteFile(stale, crop, 0o644); err != nil {
		t.Fatal(err)
	}
	code, stderr = check()
	if want := "report: " + stale + ": not written by report\n"; code != 1 || !strings.Contains(stderr, want) {
		t.Errorf("report -check after a stale crop = %d:\n%s\nwant 1 and %q", code, stderr, want)
	}
	if _, err := os.Stat(deleted); err == nil {
		t.Error("report -check wrote a crop")
	}

	if code, stderr := labReport("-results", results, "-page", page); code != 0 {
		t.Fatalf("report after drift = %d:\n%s", code, stderr)
	}
	if _, err := os.Stat(stale); err == nil {
		t.Error("report left a crop it would not write")
	}
	if code, stderr := check(); code != 0 {
		t.Errorf("report -check after report = %d:\n%s", code, stderr)
	}
}

func TestReport_MissingMarkerPair(t *testing.T) {
	results, page := setupReport(t, newReportFixture(t))
	text := strings.Replace(reportTestPage(), "<!-- lab:gates:end -->\n", "", 1)
	if err := os.WriteFile(page, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"-results", results, "-page", page}, {"-results", results, "-page", page, "-check"}} {
		code, stderr := labReport(args...)
		want := "report: " + page + ": marker pair <!-- lab:gates:begin --> and <!-- lab:gates:end --> not found\n"
		if code != 1 || stderr != want {
			t.Errorf("report %q = %d, %q; want 1, %q", args, code, stderr, want)
		}
	}
	if got := string(readReportPage(t, page)); got != text {
		t.Error("report wrote a page that lacks a marker pair")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(page), reportCropDir)); err == nil {
		t.Error("report wrote crops beside a page that lacks a marker pair")
	}
}

func TestReport_CellsAreEscaped(t *testing.T) {
	fx := newReportFixture(t)
	r := fx.browse(t, "linux-amd64", "go-vp8", conditionClean, "edge")
	r.Outcome, r.Error = outcomeNotNegotiated, "answer: {{{.Media}}} | m=video 0 <nil>\nsecond line"
	for i := range fx.Targets.Targets {
		if tr := &fx.Targets.Targets[i]; !tr.Built {
			tr.Error = "x | </script> <!-- y -->"
		}
	}
	results, page := setupReport(t, fx)
	if code, stderr := labReport("-results", results, "-page", page); code != 0 {
		t.Fatalf("report = %d:\n%s", code, stderr)
	}
	data := readReportPage(t, page)
	for _, name := range reportTables {
		got := reportRegion(t, data, name)
		if strings.Contains(got, "{{") {
			t.Errorf("table %s holds a Vue interpolation:\n%s", name, got)
		}
		for i := 0; i < len(got)-1; i++ {
			if got[i] == '<' && opensTag(got[i+1]) {
				t.Errorf("table %s holds raw HTML at %q", name, got[i:min(len(got), i+20)])
			}
		}
		// Every line of a table has as many cells as its header.
		cells := -1
		for _, line := range strings.Split(got, "\n") {
			if !strings.HasPrefix(line, "|") {
				cells = -1
				continue
			}
			n := strings.Count(line, "|") - strings.Count(line, `\|`)
			if cells < 0 {
				cells = n
			} else if n != cells {
				t.Errorf("table %s: line has %d cell borders, its header %d:\n%s", name, n, cells, line)
			}
		}
	}
	if got := reportRegion(t, data, "browsers"); !strings.Contains(got, `not negotiated (answer: { { {.Media}}} \| m=video 0 &lt;nil> second line)`) {
		t.Errorf("table browsers does not hold the escaped error:\n%s", got)
	}
}

// TestReport_PageMatchesResults checks that the decision page and its
// crops are what report writes from the committed result files. It fails
// until the result files of one workflow run are committed to results/
// and report has written the page from them.
func TestReport_PageMatchesResults(t *testing.T) {
	const (
		results = "results"
		page    = "../../docs/reference/desktop/video-encoder-decision.md"
	)
	code, stderr := labReport("-results", results, "-page", page, "-check")
	if code == 0 {
		return
	}
	var missing []string
	for _, name := range append([]string{"targets"}, reportLegs...) {
		if path := filepath.Join(results, name+".json"); !reportFileExists(path) {
			missing = append(missing, path)
		}
	}
	if !reportFileExists(page) {
		missing = append(missing, page)
	}
	if len(missing) > 0 {
		t.Errorf("missing: %s", strings.Join(missing, ", "))
	}
	t.Fatalf("lab report -results %s -page %s -check = %d:\n%s"+
		"Commit the result files of one workflow run to %s/, then run lab report -results %s -page %s to write the page's tables and crops.",
		results, page, code, stderr, results, results, page)
}

func reportFileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
