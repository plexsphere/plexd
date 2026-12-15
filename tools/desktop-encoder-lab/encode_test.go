package main

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The test candidates run only inside an encode-one child: test-fail exits
// the process and test-block never returns. A test that walks specs() must
// skip IDs that start with "test-".
func init() {
	register(Spec{ID: "test-fail", New: func() Candidate { return failingCandidate{} }})
	register(Spec{ID: "test-block", New: func() Candidate { return blockingCandidate{} }})
	register(Spec{ID: "test-slow", New: func() Candidate { return &slowCandidate{last: -1} }})
	// test-govpx stands in for a govpx candidate, which -simd-binary runs a
	// second time; it encodes nothing, as null does.
	register(Spec{ID: "test-govpx", Library: libGovpx, New: func() Candidate { return nullCandidate{} }})
	register(Spec{ID: "test-unavailable", New: func() Candidate { return unavailableCandidate{} }})
}

// failingCandidate writes two lines to stderr and exits 1, as an encoder
// that crashes does.
type failingCandidate struct{}

func (failingCandidate) ID() string                                 { return "test-fail" }
func (failingCandidate) Open(width, height, fps, threads int) error { return nil }
func (failingCandidate) Close() error                               { return nil }
func (failingCandidate) Encode(*image.RGBA, int, bool) (Output, error) {
	fmt.Fprintln(os.Stderr, "test-fail: first line")
	fmt.Fprintln(os.Stderr, "test-fail: second line")
	os.Exit(1)
	return Output{}, nil
}

// blockingCandidate never finishes its first frame. It sleeps rather than
// waits on a channel, so the runtime does not end the child as deadlocked.
type blockingCandidate struct{}

func (blockingCandidate) ID() string                                 { return "test-block" }
func (blockingCandidate) Open(width, height, fps, threads int) error { return nil }
func (blockingCandidate) Close() error                               { return nil }
func (blockingCandidate) Encode(*image.RGBA, int, bool) (Output, error) {
	time.Sleep(24 * time.Hour)
	return Output{}, nil
}

// unavailableCandidate cannot be opened, as os-h264 on a machine whose
// system has no encoder for it, and says that the machine lists a hardware
// encoder.
type unavailableCandidate struct{}

func (unavailableCandidate) ID() string { return "test-unavailable" }
func (unavailableCandidate) Open(width, height, fps, threads int) error {
	return errors.New("test-unavailable: open: no encoder")
}
func (unavailableCandidate) Close() error            { return nil }
func (unavailableCandidate) HardwareAvailable() bool { return true }
func (unavailableCandidate) Encode(*image.RGBA, int, bool) (Output, error) {
	return Output{}, errors.New("test-unavailable: Encode called on an encoder that was never opened")
}

// latestFrameWinsFrames is the run length of TestEncode_LatestFrameWins,
// whose last frame slowCandidate must have encoded when it is closed.
const latestFrameWinsFrames = 90

// slowFrameBytes is the size of every frame slowCandidate encodes.
const slowFrameBytes = 1000

// slowCandidate takes 100 ms per frame. It fails the run when the pictures
// it gets break the rules of encode-one: a key frame first and never again,
// frame numbers that only grow, a picture whose strip matches its number,
// and the last frame encoded.
type slowCandidate struct {
	calls int
	last  int
}

func (*slowCandidate) ID() string                                 { return "test-slow" }
func (*slowCandidate) Open(width, height, fps, threads int) error { return nil }

func (c *slowCandidate) Encode(frame *image.RGBA, n int, keyFrame bool) (Output, error) {
	time.Sleep(100 * time.Millisecond)
	if keyFrame != (c.calls == 0) {
		return Output{}, fmt.Errorf("call %d: keyFrame is %t", c.calls, keyFrame)
	}
	if n <= c.last {
		return Output{}, fmt.Errorf("frame %d after frame %d", n, c.last)
	}
	if got, _, err := readStrip(frame); err != nil || got != n {
		return Output{}, fmt.Errorf("frame %d: the strip reads %d (%v)", n, got, err)
	}
	c.calls++
	c.last = n
	return Output{Frame: make([]byte, slowFrameBytes), Backend: "sleep"}, nil
}

func (c *slowCandidate) Close() error {
	if c.last != latestFrameWinsFrames-1 {
		return fmt.Errorf("the last frame encoded is %d, want %d", c.last, latestFrameWinsFrames-1)
	}
	return nil
}

// runEncodeForTest runs encode with args and returns the leg file it wrote
// and what it wrote to stderr.
func runEncodeForTest(t *testing.T, args ...string) (*LegFile, string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "leg.json")
	var stderr bytes.Buffer
	if code := run(append([]string{"encode", "-out", out}, args...), io.Discard, &stderr); code != 0 {
		t.Fatalf("encode %q exited %d:\n%s", args, code, stderr.String())
	}
	leg, err := readResultFile[LegFile](out)
	if err != nil {
		t.Fatal(err)
	}
	if leg == nil {
		t.Fatalf("encode %q wrote no file", args)
	}
	return leg, stderr.String()
}

// rowOf returns the plain row of one candidate on one scene.
func rowOf(t *testing.T, leg *LegFile, candidate, scene string) EncodeRow {
	t.Helper()
	for _, r := range leg.Encode {
		if r.Candidate == candidate && r.Scene == scene && r.Build == variantPlain {
			return r
		}
	}
	t.Fatalf("no row for %s on %s in %+v", candidate, scene, leg.Encode)
	return EncodeRow{}
}

func TestEncode_RowsPerCandidateAndScene(t *testing.T) {
	var ids []string
	for _, s := range specs() {
		if !strings.HasPrefix(s.ID, "test-") {
			ids = append(ids, s.ID)
		}
	}
	start := time.Now()
	leg, stderr := runEncodeForTest(t, "-frames", "30", "-candidates", strings.Join(ids, ","), "-note", "suite=encode-test")
	t.Logf("%d candidates on %d scenes took %v", len(ids), len(encodeScenes), time.Since(start).Round(time.Millisecond))

	if leg.Schema != 1 {
		t.Errorf("schema %d, want 1", leg.Schema)
	}
	if m := leg.Meta; m.GOOS != runtime.GOOS || m.GOARCH != runtime.GOARCH || m.GoVersion == "" || m.Started == "" || m.CPUCount == 0 || m.Notes["suite"] != "encode-test" {
		t.Errorf("meta %+v lacks this machine or the note suite=encode-test", m)
	}
	if want := len(ids) * len(encodeScenes); len(leg.Encode) != want {
		t.Errorf("%d rows, want %d: one per candidate and scene", len(leg.Encode), want)
	}
	if lines := strings.Count(stderr, "encode: "); lines != len(leg.Encode) {
		t.Errorf("stderr has %d run lines for %d rows:\n%s", lines, len(leg.Encode), stderr)
	}

	seen := map[[2]string]bool{}
	for _, r := range leg.Encode {
		key := [2]string{r.Candidate, r.Scene}
		if seen[key] {
			t.Errorf("two rows for %s on %s", r.Candidate, r.Scene)
		}
		seen[key] = true
		if r.Build != variantPlain {
			t.Errorf("%s on %s: build %q, want plain", r.Candidate, r.Scene, r.Build)
		}
	}
	for _, id := range ids {
		for _, scene := range encodeScenes {
			r := rowOf(t, leg, id, scene)
			if r.Error != "" {
				t.Errorf("%s on %s: error %s", id, scene, r.Error)
				continue
			}
			if r.Unavailable != "" {
				t.Logf("%s on %s: unavailable: %s", id, scene, r.Unavailable)
				continue
			}
			null := rowOf(t, leg, "null", scene)
			checkMeasuredRow(t, r, null)
		}
	}
}

// checkMeasuredRow checks the figures of a row whose candidate ran, against
// the null row of its scene.
func checkMeasuredRow(t *testing.T, r, null EncodeRow) {
	t.Helper()
	name := r.Candidate + " on " + r.Scene
	if r.FramesOffered != 30 || r.FramesEncoded <= 0 || r.FramesEncoded > r.FramesOffered {
		t.Errorf("%s: %d of %d frames encoded, want 30 offered and at least one encoded", name, r.FramesEncoded, r.FramesOffered)
	}
	if want := float64(r.FramesEncoded); math.Abs(r.FPS-want) > 1e-9 {
		t.Errorf("%s: fps %v, want %v for a 1 s run", name, r.FPS, want)
	}
	if !(0 <= r.EncodeMSP50 && r.EncodeMSP50 <= r.EncodeMSP95 && r.EncodeMSP95 <= r.EncodeMSMax) {
		t.Errorf("%s: encode ms p50 %v, p95 %v, max %v are not in order", name, r.EncodeMSP50, r.EncodeMSP95, r.EncodeMSMax)
	}
	if r.RawCPUCores <= 0 || r.PeakRSSBytes <= 0 || r.Backend == "" {
		t.Errorf("%s: raw_cpu_cores %v, peak_rss_bytes %d, backend %q; want all set", name, r.RawCPUCores, r.PeakRSSBytes, r.Backend)
	}
	if r.Candidate == "null" {
		if r.CPUCores != 0 || r.KbitS != 0 {
			t.Errorf("%s: cpu_cores %v, kbit_s %v, want 0 for the baseline", name, r.CPUCores, r.KbitS)
		}
	} else {
		if want := r.RawCPUCores - null.RawCPUCores; r.CPUCores != want {
			t.Errorf("%s: cpu_cores %v, want raw %v minus null %v", name, r.CPUCores, r.RawCPUCores, null.RawCPUCores)
		}
		if r.KbitS <= 0 {
			t.Errorf("%s: kbit_s %v, want more than 0", name, r.KbitS)
		}
	}
	if runtime.GOOS == "darwin" {
		if r.RawSystemCPUCores == nil || r.SystemCPUCores == nil {
			t.Errorf("%s: raw_system_cpu_cores or system_cpu_cores is missing on darwin", name)
		}
	} else if r.RawSystemCPUCores != nil || r.SystemCPUCores != nil {
		t.Errorf("%s: system CPU figures are set on %s", name, runtime.GOOS)
	}
}

func TestEncode_ChildFailureIsARow(t *testing.T) {
	// null runs before the test candidates, so the second scene shows that
	// the runs went on after the first failure.
	leg, stderr := runEncodeForTest(t, "-frames", "3", "-candidates", "test-fail", "-scenes", "idle,typing")
	if len(leg.Encode) != 4 {
		t.Fatalf("%d rows, want null and test-fail on two scenes: %+v", len(leg.Encode), leg.Encode)
	}
	for _, scene := range []string{"idle", "typing"} {
		if r := rowOf(t, leg, "test-fail", scene); r.Error != "test-fail: second line" {
			t.Errorf("test-fail on %s: error %q, want the last line of its stderr", scene, r.Error)
		}
		if r := rowOf(t, leg, "null", scene); r.Error != "" || r.FramesEncoded == 0 {
			t.Errorf("null on %s: %+v, want a measured row", scene, r)
		}
	}
	if want := "encode: test-fail plain typing error: test-fail: second line\n"; !strings.Contains(stderr, want) {
		t.Errorf("stderr lacks %q:\n%s", want, stderr)
	}
}

func TestEncode_UnavailableKeepsTheHardwareFlag(t *testing.T) {
	row, err := encodeOne("test-unavailable", "idle", variantPlain, 3)
	if err != nil {
		t.Fatal(err)
	}
	if row.Unavailable != "test-unavailable: open: no encoder" {
		t.Errorf("unavailable %q, want the error of Open", row.Unavailable)
	}
	if row.Hardware == nil || !*row.Hardware {
		t.Errorf("hardware %v, want true: an encoder that cannot be opened still says whether the machine lists a hardware one", row.Hardware)
	}
	if row.FramesEncoded != 0 || row.Backend != "" {
		t.Errorf("%d frames encoded by backend %q, want none", row.FramesEncoded, row.Backend)
	}
}

func TestEncode_ChildTimeout(t *testing.T) {
	start := time.Now()
	leg, _ := runEncodeForTest(t, "-frames", "3", "-child-timeout", "2s", "-candidates", "test-block", "-scenes", "idle")
	took := time.Since(start)
	t.Logf("took %v", took.Round(time.Millisecond))
	if r := rowOf(t, leg, "test-block", "idle"); r.Error != "timeout" {
		t.Errorf("test-block: error %q, want timeout", r.Error)
	}
	if r := rowOf(t, leg, "null", "idle"); r.Error != "" {
		t.Errorf("null: error %q", r.Error)
	}
	if took > 20*time.Second {
		t.Errorf("encode took %v with a 2 s child timeout: the child was not killed", took)
	}
}

func TestEncode_LatestFrameWins(t *testing.T) {
	leg, _ := runEncodeForTest(t, "-frames", fmt.Sprint(latestFrameWinsFrames), "-candidates", "test-slow", "-scenes", "idle")
	r := rowOf(t, leg, "test-slow", "idle")
	if r.Error != "" {
		t.Fatalf("test-slow: error %s", r.Error)
	}
	t.Logf("test-slow: %d of %d frames encoded, fps %.2f, encode ms p50 %.1f", r.FramesEncoded, r.FramesOffered, r.FPS, r.EncodeMSP50)
	if r.FramesOffered != latestFrameWinsFrames {
		t.Errorf("frames_offered %d, want %d", r.FramesOffered, latestFrameWinsFrames)
	}
	if r.FPS < 8.5 || r.FPS > 11 {
		t.Errorf("fps %.2f, want about 10 of 30 offered", r.FPS)
	}
	if r.EncodeMSP50 < 100 {
		t.Errorf("encode_ms_p50 %.1f, want at least the 100 ms the candidate sleeps", r.EncodeMSP50)
	}
	nominal := float64(latestFrameWinsFrames) / frameRate
	if want := float64(r.FramesEncoded*slowFrameBytes) * 8 / 1000 / nominal; math.Abs(r.KbitS-want) > 1e-9 {
		t.Errorf("kbit_s %v, want %v", r.KbitS, want)
	}
	if want := r.RawCPUCores - rowOf(t, leg, "null", "idle").RawCPUCores; r.CPUCores != want {
		t.Errorf("cpu_cores %v, want %v: raw minus the null row of idle", r.CPUCores, want)
	}
}

func TestEncode_SIMDBinaryRunsGovpxTwice(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	leg, _ := runEncodeForTest(t, "-frames", "3", "-simd-binary", self, "-candidates", "test-govpx", "-scenes", "idle")
	var builds []string
	for _, r := range leg.Encode {
		if r.Error != "" {
			t.Errorf("%s %s: error %s", r.Candidate, r.Build, r.Error)
		}
		builds = append(builds, r.Candidate+" "+r.Build)
	}
	if got, want := strings.Join(builds, ", "), "null plain, test-govpx plain, test-govpx simd"; got != want {
		t.Errorf("runs %s, want %s", got, want)
	}
	null := rowOf(t, leg, "null", "idle")
	for _, r := range leg.Encode {
		if want := r.RawCPUCores - null.RawCPUCores; r.Error == "" && r.CPUCores != want {
			t.Errorf("%s %s: cpu_cores %v, want %v: raw minus the plain null row", r.Candidate, r.Build, r.CPUCores, want)
		}
	}
}

func TestParsePSTime(t *testing.T) {
	for _, c := range []struct {
		in   string
		want time.Duration
	}{
		{"0:00.03", 30 * time.Millisecond},
		{"  0:01.50", 1500 * time.Millisecond},
		{"12:34.56", 12*time.Minute + 34560*time.Millisecond},
		{"1234:05.00", 1234*time.Minute + 5*time.Second},
		{"00:00:07", 7 * time.Second},
		{"01:02:03", time.Hour + 2*time.Minute + 3*time.Second},
		{"2-03:04:05", 51*time.Hour + 4*time.Minute + 5*time.Second},
		{"0:00.1", 100 * time.Millisecond},
	} {
		got, err := parsePSTime(c.in)
		if err != nil || got != c.want {
			t.Errorf("parsePSTime(%q) = %v, %v; want %v", c.in, got, err, c.want)
		}
	}
	for _, in := range []string{"", "7", "1:2:3:4", "-1:00", "1:xx", "1:00.", "1:00.x", "1-02:03", "1-", "+1:00", "1:-1"} {
		if _, err := parsePSTime(in); err == nil {
			t.Errorf("parsePSTime(%q) did not fail", in)
		}
	}

	total, err := sumPSTimes([]byte("  0:01.50\n\n 1:00.00\r\n01:00:00\n"))
	if want := time.Hour + time.Minute + 1500*time.Millisecond; err != nil || total != want {
		t.Errorf("sumPSTimes = %v, %v; want %v", total, err, want)
	}
	if _, err := sumPSTimes([]byte("0:01.00\nbogus\n")); err == nil || !strings.Contains(err.Error(), `"bogus"`) {
		t.Errorf("sumPSTimes with a bad line: error %v, want one naming the line", err)
	}
}

func TestEncode_Usage(t *testing.T) {
	out := filepath.Join(t.TempDir(), "leg.json")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"encode"}, "encode: -out is required"},
		{[]string{"encode", "-out", out, "-candidates", "go-vp7"}, `encode: -candidates: unknown candidate "go-vp7"`},
		{[]string{"encode", "-out", out, "-scenes", "card"}, `encode: -scenes: "card" is not one of idle, typing, scroll, drag, motion`},
		{[]string{"encode", "-out", out, "-frames", "0"}, "encode: -frames is 0, want at least 1"},
		{[]string{"encode", "-out", out, "-note", "nokey"}, `encode: -note "nokey": want key=value`},
		{[]string{"encode", "-out", out, "-simd-binary", filepath.Join(t.TempDir(), "lab-simd")}, "encode: -simd-binary: "},
	} {
		var stderr bytes.Buffer
		if code := run(c.args, io.Discard, &stderr); code != 2 || !strings.Contains(stderr.String(), c.want) {
			t.Errorf("run(%q) = %d with %q, want 2 with %q", c.args, code, stderr.String(), c.want)
		}
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a usage error wrote %s (stat: %v)", out, err)
	}
}
