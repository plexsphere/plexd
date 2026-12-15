package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"image"
	"io"
	"math"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

func init() {
	commands["encode"] = runEncode
	commands["encode-one"] = runEncodeOne
}

// hardwareReporter is implemented by a candidate that can tell whether its
// encoder runs in hardware; encode-one records the answer in the row.
type hardwareReporter interface{ HardwareAvailable() bool }

// encodeThreads is the number of threads every measured run gives the
// encoder, and the GOMAXPROCS of the child that runs it.
const encodeThreads = 2

// childWaitDelay bounds how long the parent waits for a killed child's
// output pipes to close, in case the child left a process holding them.
const childWaitDelay = 5 * time.Second

// encodeRun is one child process: one candidate on one scene in one build.
type encodeRun struct {
	binary    string
	candidate string
	scene     string
	build     string
}

func runEncode(args []string, _, stderr io.Writer) int {
	fs := flag.NewFlagSet("encode", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "the leg file to write")
	simdBinary := fs.String("simd-binary", "", "a lab built with GOEXPERIMENT=simd, which runs the govpx candidates a second time")
	frames := fs.Int("frames", 300, "frames offered per run, at 30 per second")
	childTimeout := fs.Duration("child-timeout", 60*time.Second, "time a run has to print its row before it is killed")
	candidates := fs.String("candidates", "", "comma-separated candidate IDs to run; empty runs all, and null always runs")
	sceneList := fs.String("scenes", "", "comma-separated scenes to encode; empty encodes all")
	var notes []string
	fs.Func("note", "key=value to record in the result's meta (repeatable)", func(s string) error {
		notes = append(notes, s)
		return nil
	})
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	usage := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "encode: "+format+"\n", a...)
		return 2
	}
	switch {
	case fs.NArg() > 0:
		return usage("unexpected argument %q", fs.Arg(0))
	case *out == "":
		return usage("-out is required")
	case *frames < 1:
		return usage("-frames is %d, want at least 1", *frames)
	case *childTimeout <= 0:
		return usage("-child-timeout is %v, want more than 0", *childTimeout)
	}
	wantCandidates := commaList(*candidates)
	for _, id := range wantCandidates {
		if _, ok := specByID(id); !ok {
			return usage("-candidates: unknown candidate %q", id)
		}
	}
	wantScenes := commaList(*sceneList)
	for _, name := range wantScenes {
		if !slices.Contains(encodeScenes, name) {
			return usage("-scenes: %q is not one of %s", name, strings.Join(encodeScenes, ", "))
		}
	}
	if *simdBinary != "" {
		if _, err := exec.LookPath(*simdBinary); err != nil {
			return usage("-simd-binary: %v", err)
		}
	}

	meta, err := collectMeta(notes)
	if err != nil {
		return usage("%v", err)
	}
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintf(stderr, "encode: find the lab's own binary: %v\n", err)
		return 1
	}

	var runs []encodeRun
	for _, spec := range specs() {
		// null is the baseline every other row's cpu_cores subtracts, so it
		// runs whatever -candidates names.
		if len(wantCandidates) > 0 && !slices.Contains(wantCandidates, spec.ID) && spec.ID != "null" {
			continue
		}
		for _, scene := range encodeScenes {
			if len(wantScenes) > 0 && !slices.Contains(wantScenes, scene) {
				continue
			}
			runs = append(runs, encodeRun{binary: self, candidate: spec.ID, scene: scene, build: variantPlain})
			if *simdBinary != "" && spec.Library == libGovpx {
				runs = append(runs, encodeRun{binary: *simdBinary, candidate: spec.ID, scene: scene, build: variantSIMD})
			}
		}
	}

	rows := make([]EncodeRow, 0, len(runs))
	for _, r := range runs {
		row := runEncodeChild(r, *frames, *childTimeout)
		fmt.Fprintln(stderr, encodeLogLine(row))
		rows = append(rows, row)
	}
	if err := subtractBaseline(rows); err != nil {
		fmt.Fprintf(stderr, "encode: %v\n", err)
		return 1
	}
	if err := writeJSON(*out, LegFile{Schema: resultSchema, Meta: meta, Encode: rows}); err != nil {
		fmt.Fprintf(stderr, "encode: write %s: %v\n", *out, err)
		return 1
	}
	return 0
}

// commaList splits a comma-separated flag value, dropping empty items.
func commaList(s string) []string {
	var out []string
	for item := range strings.SplitSeq(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// runEncodeChild runs one encode-one child with GOMAXPROCS set to
// encodeThreads and returns its row. A child that fails or does not finish within timeout is
// a row with Error set, never an error of the command.
func runEncodeChild(r encodeRun, frames int, timeout time.Duration) EncodeRow {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.binary, "encode-one",
		"-candidate", r.candidate,
		"-scene", r.scene,
		"-build", r.build,
		"-frames", strconv.Itoa(frames))
	cmd.Env = append(os.Environ(), "GOMAXPROCS="+strconv.Itoa(encodeThreads))
	cmd.WaitDelay = childWaitDelay
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()

	failed := EncodeRow{Candidate: r.candidate, Build: r.build, Scene: r.scene}
	if err != nil {
		if ctx.Err() != nil {
			failed.Error = "timeout"
		} else {
			failed.Error = cmp.Or(lastNonEmptyLine(stderr.Bytes()), err.Error())
		}
		return failed
	}
	var row EncodeRow
	// A library may print to stdout too; the row is the child's last line.
	if err := json.Unmarshal([]byte(lastNonEmptyLine(stdout.Bytes())), &row); err != nil {
		failed.Error = cmp.Or(lastNonEmptyLine(stderr.Bytes()), "no row on stdout: "+err.Error())
		return failed
	}
	return row
}

// lastNonEmptyLine returns the last line of b that is not blank, trimmed.
func lastNonEmptyLine(b []byte) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// encodeLogLine is the line encode writes to stderr when a run finished.
// It shows raw_cpu_cores, because the null baseline of a scene is known and
// subtracted only after all runs.
func encodeLogLine(row EncodeRow) string {
	head := fmt.Sprintf("encode: %s %s %s", row.Candidate, row.Build, row.Scene)
	switch {
	case row.Error != "":
		return head + " error: " + row.Error
	case row.Unavailable != "":
		return head + " unavailable: " + row.Unavailable
	}
	return fmt.Sprintf("%s fps=%.1f raw_cpu=%.2f kbit/s=%.0f", head, row.FPS, row.RawCPUCores, row.KbitS)
}

// subtractBaseline sets cpu_cores, and on darwin system_cpu_cores, of every
// measured row to its raw figure minus that of the plain null row of the
// same scene, which leaves the null rows at 0. Without a null row for a
// measured scene the figures cannot be computed, and that is an error.
func subtractBaseline(rows []EncodeRow) error {
	baseline := map[string]EncodeRow{}
	failed := map[string]string{}
	for _, r := range rows {
		if r.Candidate != "null" || r.Build != variantPlain {
			continue
		}
		if r.Error != "" || r.Unavailable != "" {
			failed[r.Scene] = cmp.Or(r.Error, r.Unavailable)
			continue
		}
		baseline[r.Scene] = r
	}
	for i := range rows {
		r := &rows[i]
		if r.Error != "" || r.Unavailable != "" {
			continue
		}
		base, ok := baseline[r.Scene]
		if !ok {
			return fmt.Errorf("scene %s: the null baseline failed: %s", r.Scene, failed[r.Scene])
		}
		r.CPUCores = r.RawCPUCores - base.RawCPUCores
		if r.RawSystemCPUCores != nil && base.RawSystemCPUCores != nil {
			v := *r.RawSystemCPUCores - *base.RawSystemCPUCores
			r.SystemCPUCores = &v
		}
	}
	return nil
}

func runEncodeOne(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("encode-one", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("candidate", "", "the candidate to run")
	sceneName := fs.String("scene", "", "the scene to encode")
	frames := fs.Int("frames", 300, "frames to offer, at 30 per second")
	build := fs.String("build", variantPlain, "the build of this binary: plain or simd")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	row, err := encodeOne(*id, *sceneName, *build, *frames)
	if err != nil {
		fmt.Fprintf(stderr, "encode-one: %v\n", err)
		return 1
	}
	if err := json.NewEncoder(stdout).Encode(row); err != nil {
		fmt.Fprintf(stderr, "encode-one: write row: %v\n", err)
		return 1
	}
	return 0
}

// encodeOne measures one candidate on one scene in this process. A
// candidate whose Open fails is a row with Unavailable set, and with
// Hardware set when the candidate tells whether the machine has a hardware
// encoder.
func encodeOne(id, sceneName, build string, frames int) (EncodeRow, error) {
	spec, ok := specByID(id)
	if !ok {
		return EncodeRow{}, fmt.Errorf("unknown candidate %q", id)
	}
	draw, err := sceneNamed(sceneName)
	if err != nil {
		return EncodeRow{}, err
	}
	if build != variantPlain && build != variantSIMD {
		return EncodeRow{}, fmt.Errorf("-build is %q, want %s or %s", build, variantPlain, variantSIMD)
	}
	if frames < 1 {
		return EncodeRow{}, fmt.Errorf("-frames is %d, want at least 1", frames)
	}

	row := EncodeRow{Candidate: id, Build: build, Scene: sceneName}
	c := spec.New()
	openErr := c.Open(frameWidth, frameHeight, frameRate, encodeThreads)
	if hr, ok := c.(hardwareReporter); ok {
		row.Hardware = new(hr.HardwareAvailable())
	}
	if openErr != nil {
		row.Unavailable = openErr.Error()
		return row, nil
	}
	err = measureEncode(c, draw, frames, &row)
	if cerr := c.Close(); cerr != nil {
		if err != nil {
			// The encode error leads: it is the likelier cause of both.
			return EncodeRow{}, fmt.Errorf("%w (close: %v)", err, cerr)
		}
		return EncodeRow{}, fmt.Errorf("close: %w", cerr)
	}
	if err != nil {
		return EncodeRow{}, err
	}
	return row, nil
}

// offeredFrame is one picture of the scene and its frame number.
type offeredFrame struct {
	n   int
	img *image.RGBA
}

// measureEncode offers frames pictures of draw to c at frameRate per second
// and fills in row's figures. Drawing runs in this process beside the
// encoder, so its CPU time counts; the null candidate measures that alone.
func measureEncode(c Candidate, draw sceneFunc, frames int, row *EncodeRow) error {
	var systemBefore time.Duration
	if runtime.GOOS == "darwin" {
		var err error
		if systemBefore, err = systemCPUTime(); err != nil {
			return err
		}
	}
	cpuBefore, _, err := processUsage()
	if err != nil {
		return err
	}

	start := time.Now()
	// The slot holds at most the one frame that waits for the encoder.
	slot := make(chan offeredFrame, 1)
	stop := make(chan struct{})
	go offerFrames(draw, frames, start, slot, stop)

	var durations []time.Duration
	var size int64
	for f := range slot {
		t0 := time.Now()
		out, err := c.Encode(f.img, f.n, len(durations) == 0)
		d := time.Since(t0)
		if err != nil {
			close(stop)
			for range slot {
				// Wait for the producer to stop before returning.
			}
			return fmt.Errorf("encode frame %d: %w", f.n, err)
		}
		durations = append(durations, d)
		size += int64(out.Size())
		if row.Backend == "" {
			row.Backend = out.Backend
		}
	}

	cpuAfter, peakRSS, err := processUsage()
	if err != nil {
		return err
	}
	// Every figure is per second of the run's nominal length, the same for
	// every candidate, so an encoder that finishes late does not thin out
	// its own figures by its longer run.
	nominal := float64(frames) / frameRate
	if runtime.GOOS == "darwin" {
		systemAfter, err := systemCPUTime()
		if err != nil {
			return err
		}
		v := (systemAfter - systemBefore).Seconds() / nominal
		row.RawSystemCPUCores = &v
	}

	slices.Sort(durations)
	row.FramesOffered = frames
	row.FramesEncoded = len(durations)
	row.FPS = float64(len(durations)) / nominal
	row.EncodeMSP50 = float64(nearestRank(durations, 0.50)) / float64(time.Millisecond)
	row.EncodeMSP95 = float64(nearestRank(durations, 0.95)) / float64(time.Millisecond)
	row.EncodeMSMax = float64(nearestRank(durations, 1)) / float64(time.Millisecond)
	row.RawCPUCores = (cpuAfter - cpuBefore).Seconds() / nominal
	row.KbitS = float64(size) * 8 / 1000 / nominal
	row.PeakRSSBytes = peakRSS
	return nil
}

// offerFrames draws frame n of the scene when it is due, at start +
// n/frameRate, and puts it into slot. A frame that still waits there is
// replaced, so the encoder always gets the latest picture and the replaced
// one is dropped. It closes slot after the last frame, or when stop closes.
func offerFrames(draw sceneFunc, frames int, start time.Time, slot chan offeredFrame, stop <-chan struct{}) {
	defer close(slot)
	timer := time.NewTimer(0)
	defer timer.Stop()
	for n := range frames {
		timer.Reset(time.Until(start.Add(time.Duration(n) * time.Second / frameRate)))
		select {
		case <-timer.C:
		case <-stop:
			return
		}
		f := offeredFrame{n: n, img: draw(n)}
		select {
		case slot <- f:
		default:
			// Only this goroutine sends, so after taking the waiting frame,
			// or finding the encoder took it first, the slot is free.
			select {
			case <-slot:
			default:
			}
			slot <- f
		}
	}
}

// nearestRank returns the p-th quantile (0 < p <= 1) of sorted, a
// non-empty ascending list, by the nearest-rank method.
func nearestRank[T any](sorted []T, p float64) T {
	return sorted[max(int(math.Ceil(p*float64(len(sorted))))-1, 0)]
}

// systemCPUTime returns the CPU time of all processes as /bin/ps lists it.
// On darwin VideoToolbox may encode in a system service, outside the lab's
// process, so its cost shows only in this sum.
func systemCPUTime() (time.Duration, error) {
	out, err := exec.Command("/bin/ps", "-A", "-o", "time=").Output()
	if err != nil {
		return 0, fmt.Errorf("ps: %w", err)
	}
	return sumPSTimes(out)
}

// sumPSTimes adds up the CPU times of ps output with one time per line.
func sumPSTimes(out []byte) (time.Duration, error) {
	var total time.Duration
	for line := range strings.Lines(string(out)) {
		if strings.TrimSpace(line) == "" {
			continue
		}
		d, err := parsePSTime(line)
		if err != nil {
			return 0, err
		}
		total += d
	}
	return total, nil
}

// parsePSTime parses a cumulative CPU time the way ps prints it:
// [[dd-]hh:]mm:ss[.ff]. darwin prints mm:ss.ff with minutes past 59;
// procps prints hh:mm:ss and dd-hh:mm:ss.
func parsePSTime(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	d, ok := psTime(s)
	if !ok {
		return 0, fmt.Errorf("ps: cannot parse CPU time %q", s)
	}
	return d, nil
}

func psTime(s string) (time.Duration, bool) {
	var days uint64
	clock := s
	if d, rest, ok := strings.Cut(s, "-"); ok {
		var err error
		if days, err = strconv.ParseUint(d, 10, 16); err != nil {
			return 0, false
		}
		clock = rest
	}
	fields := strings.Split(clock, ":")
	if len(fields) < 2 || len(fields) > 3 || (s != clock && len(fields) != 3) {
		return 0, false
	}
	whole, frac, hasFrac := strings.Cut(fields[len(fields)-1], ".")
	fields[len(fields)-1] = whole
	var secs uint64
	for _, f := range fields {
		v, err := strconv.ParseUint(f, 10, 32)
		if err != nil {
			return 0, false
		}
		secs = secs*60 + v
	}
	total := time.Duration(days)*24*time.Hour + time.Duration(secs)*time.Second
	if hasFrac {
		if frac == "" || len(frac) > 9 {
			return 0, false
		}
		v, err := strconv.ParseUint(frac, 10, 32)
		if err != nil {
			return 0, false
		}
		total += time.Duration(v) * time.Duration(math.Pow10(9-len(frac)))
	}
	return total, true
}
