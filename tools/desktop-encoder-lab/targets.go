package main

import (
	"debug/elf"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
)

func init() {
	commands["targets"] = targetsCommand
}

// labGoMod pins every library a stub requires to the version the lab
// itself is built with. It is embedded because the lab's binary links only
// the libraries of its own operating system, so its build information does
// not list them all.
//
//go:embed go.mod
var labGoMod string

// target is one release target of plexd, as .github/workflows/release.yml
// builds it.
type target struct {
	goos, goarch, gomips string
}

func (t target) String() string { return t.goos + "/" + t.goarch }

// releaseTargets are the seven targets every stub is built for. A test
// replaces it to build for fewer.
var releaseTargets = []target{
	{"linux", "amd64", ""},
	{"linux", "arm64", ""},
	{"linux", "mipsle", "softfloat"},
	{"darwin", "amd64", ""},
	{"darwin", "arm64", ""},
	{"windows", "amd64", ""},
	{"windows", "arm64", ""},
}

// stub is the one-call program `targets` builds for one library.
type stub struct {
	// library is a module the lab requires, or a standard library package.
	library string
	// licence is the SPDX identifier of the library's LICENSE file.
	licence  string
	variants []string
	// source is the stub's main.go.
	source string
}

// targetStubs are the stubs in the order of their rows. A test replaces it
// with a stub of its own.
var targetStubs = []stub{
	{libGovpx, "BSD-3-Clause", []string{variantPlain, variantSIMD}, `package main

import "github.com/thesyncim/govpx"

func main() {
	enc, err := govpx.NewVP8Encoder(govpx.EncoderOptions{Width: 64, Height: 64, FPS: 30})
	if err != nil {
		panic(err)
	}
	if err := enc.Close(); err != nil {
		panic(err)
	}
}
`},
	{libGo264, "BSD-2-Clause", []string{variantPlain, variantNoHWAccel}, `package main

import go264 "github.com/oops1/go.264"

func main() {
	enc, err := go264.NewEncoder(go264.EncoderConfig{Width: 64, Height: 64, FPSNum: 30, FPSDen: 1})
	if err != nil {
		panic(err)
	}
	if err := enc.Close(); err != nil {
		panic(err)
	}
}
`},
	{libHWMediaCodec, "Apache-2.0", []string{variantPlain}, `package main

import (
	"context"

	"github.com/shibukawa/hwmediacodec"
)

func main() {
	enc, err := hwmediacodec.NewEncoder(context.Background(), hwmediacodec.H264, 64, 64)
	if err != nil {
		panic(err)
	}
	if err := enc.Close(); err != nil {
		panic(err)
	}
}
`},
	{libPurego, "Apache-2.0", []string{variantPlain}, `package main

import "github.com/ebitengine/purego"

func main() {
	if _, err := purego.Dlopen("libc.so.6", purego.RTLD_NOW|purego.RTLD_GLOBAL); err != nil {
		panic(err)
	}
}
`},
	{libPNG, "BSD-3-Clause", []string{variantPlain}, `package main

import (
	"image"
	"image/png"
	"io"
)

func main() {
	if err := png.Encode(io.Discard, image.NewRGBA(image.Rect(0, 0, 64, 64))); err != nil {
		panic(err)
	}
}
`},
	{libJPEG, "BSD-3-Clause", []string{variantPlain}, `package main

import (
	"image"
	"image/jpeg"
	"io"
)

func main() {
	if err := jpeg.Encode(io.Discard, image.NewRGBA(image.Rect(0, 0, 64, 64)), nil); err != nil {
		panic(err)
	}
}
`},
	{libNativeWebP, "MIT", []string{variantPlain}, `package main

import (
	"image"
	"io"

	"github.com/HugoSmits86/nativewebp"
)

func main() {
	if err := nativewebp.Encode(io.Discard, image.NewRGBA(image.Rect(0, 0, 64, 64)), nil); err != nil {
		panic(err)
	}
}
`},
}

// emptySource is the program every stub's size is measured against.
const emptySource = "package main\n\nfunc main() {}\n"

// variantBuild returns the build tags and the GOEXPERIMENT of a variant.
func variantBuild(variant string) (tags, experiment string) {
	switch variant {
	case variantNoHWAccel:
		return "go264_nohwaccel", ""
	case variantSIMD:
		return "", "simd"
	}
	return "", ""
}

// isStd reports whether path is a standard library package: its first
// element has no dot, the rule the go command uses.
func isStd(path string) bool {
	first, _, _ := strings.Cut(path, "/")
	return !strings.Contains(first, ".")
}

func targetsCommand(args []string, _, stderr io.Writer) int {
	fs := flag.NewFlagSet("targets", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "write the build facts to `file`")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *out == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: lab targets -out <file>")
		return 2
	}
	if err := runTargets(*out, stderr); err != nil {
		fmt.Fprintln(stderr, "targets: "+err.Error())
		return 1
	}
	return 0
}

// build is one go build of a stub, or of the empty program, for one
// target, and what it produced.
type build struct {
	stub    int // index into targetStubs, or -1 for the empty program
	variant string
	target  target

	built    bool
	failure  string // the first error line when not built
	size     int64
	ptInterp *bool
}

// label names the build in the lines on stderr: library, variant, target.
func (b *build) label() string {
	name := "empty program"
	if b.stub >= 0 {
		name = targetStubs[b.stub].library
	}
	return name + " " + b.variant + " " + b.target.String()
}

// stubModule is the temporary module of one stub.
type stubModule struct {
	dir         string
	version     string
	goDirective string
	// failure is set when the module could not be resolved; every build of
	// the stub is then a row with this error.
	failure string
}

// targetsRun holds what the builds of one `targets` run share.
type targetsRun struct {
	goBin  string
	binDir string
	stderr io.Writer
	mu     sync.Mutex // serialises the lines on stderr
}

func runTargets(outFile string, stderr io.Writer) (err error) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		return fmt.Errorf("go build: %w", err)
	}
	meta, err := collectMeta(nil)
	if err != nil {
		return err
	}
	goDirective, versions := parseGoMod(labGoMod)

	tmp, err := os.MkdirTemp("", "desktop-encoder-lab-targets-")
	if err != nil {
		return err
	}
	defer func() {
		if rmErr := os.RemoveAll(tmp); rmErr != nil {
			err = errors.Join(err, rmErr)
		}
	}()
	r := &targetsRun{goBin: goBin, binDir: filepath.Join(tmp, "bin"), stderr: stderr}
	if err := os.Mkdir(r.binDir, 0o755); err != nil {
		return err
	}

	emptyDir := filepath.Join(tmp, "empty")
	if err := writeStubModule(emptyDir, goDirective, "", "", emptySource); err != nil {
		return err
	}
	modules := make([]stubModule, len(targetStubs))
	for i, s := range targetStubs {
		m, err := r.prepare(filepath.Join(tmp, "stub-"+strconv.Itoa(i)), goDirective, versions, s)
		if err != nil {
			return err
		}
		modules[i] = m
	}

	builds := planBuilds()
	jobs := make(chan int)
	errs := make([]error, len(builds))
	var wg sync.WaitGroup
	// A go build already compiles packages in parallel, so half the cores'
	// worth of builds keeps the machine busy without thrashing it.
	for range min(max(1, runtime.NumCPU()/2), len(builds)) {
		wg.Go(func() {
			for i := range jobs {
				b := &builds[i]
				if b.stub < 0 {
					errs[i] = r.buildOne(b, i, emptyDir, "")
				} else {
					errs[i] = r.buildOne(b, i, modules[b.stub].dir, modules[b.stub].failure)
				}
			}
		})
	}
	for i := range builds {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}

	rows := targetRows(builds, modules)
	if err := writeJSON(outFile, TargetsFile{Schema: resultSchema, Meta: meta, Targets: rows}); err != nil {
		return fmt.Errorf("write %s: %w", outFile, err)
	}
	return nil
}

// planBuilds lists the builds of a run: first the empty program for every
// target, once per GOEXPERIMENT the variants use, then every stub's
// variants and targets in the order of the rows.
func planBuilds() []build {
	var builds []build
	experiments := map[string]bool{}
	for _, s := range targetStubs {
		for _, v := range s.variants {
			if _, exp := variantBuild(v); !experiments[exp] {
				experiments[exp] = true
				for _, t := range releaseTargets {
					builds = append(builds, build{stub: -1, variant: v, target: t})
				}
			}
		}
	}
	for i, s := range targetStubs {
		for _, v := range s.variants {
			for _, t := range releaseTargets {
				builds = append(builds, build{stub: i, variant: v, target: t})
			}
		}
	}
	return builds
}

// targetRows turns the stubs' builds into rows. A stub's size is measured
// against the empty program built for the same target with the same
// GOEXPERIMENT; build tags do not change an empty program.
func targetRows(builds []build, modules []stubModule) []TargetRow {
	type baselineKey struct {
		target     target
		experiment string
	}
	baseline := map[baselineKey]*build{}
	var rows []TargetRow
	for i := range builds {
		b := &builds[i]
		_, exp := variantBuild(b.variant)
		if b.stub < 0 {
			baseline[baselineKey{b.target, exp}] = b
			continue
		}
		s, m := targetStubs[b.stub], modules[b.stub]
		row := TargetRow{
			Library:     s.library,
			Version:     m.version,
			Variant:     b.variant,
			GOOS:        b.target.goos,
			GOARCH:      b.target.goarch,
			Built:       b.built,
			Error:       b.failure,
			PTInterp:    b.ptInterp,
			GoDirective: m.goDirective,
			Licence:     s.licence,
		}
		// planBuilds puts every empty program before the stubs.
		if empty := baseline[baselineKey{b.target, exp}]; b.built && empty.built {
			over := b.size - empty.size
			row.SizeOverEmptyBytes = &over
		}
		rows = append(rows, row)
	}
	return rows
}

// parseGoMod returns the go directive of a go.mod file and the version it
// requires of each module.
func parseGoMod(gomod string) (goDirective string, versions map[string]string) {
	versions = map[string]string{}
	inRequire := false
	for line := range strings.Lines(gomod) {
		line, _, _ = strings.Cut(line, "//")
		f := strings.Fields(line)
		switch {
		case len(f) == 0:
		case inRequire && f[0] == ")":
			inRequire = false
		case inRequire && len(f) == 2:
			versions[f[0]] = f[1]
		case f[0] == "go" && len(f) == 2:
			goDirective = f[1]
		case f[0] == "require" && len(f) == 2 && f[1] == "(":
			inRequire = true
		case f[0] == "require" && len(f) == 3:
			versions[f[1]] = f[2]
		}
	}
	return goDirective, versions
}

// writeStubModule writes a module that requires at most one module, at
// version, and holds one main package.
func writeStubModule(dir, goDirective, require, version, source string) error {
	if err := os.Mkdir(dir, 0o755); err != nil {
		return err
	}
	gomod := "module labstub\n\ngo " + goDirective + "\n"
	if require != "" {
		gomod += "\nrequire " + require + " " + version + "\n"
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(gomod), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "main.go"), []byte(source), 0o644)
}

// prepare writes a stub's module, requiring only the library at the lab's
// version, and lets go mod tidy resolve the rest from the library's own
// go.mod.
func (r *targetsRun) prepare(dir, goDirective string, versions map[string]string, s stub) (stubModule, error) {
	m := stubModule{dir: dir}
	var require string
	if !isStd(s.library) {
		require = s.library
		m.version = versions[s.library]
		if m.version == "" {
			return stubModule{}, fmt.Errorf("%s: the lab's go.mod does not require it", s.library)
		}
	}
	if err := writeStubModule(dir, goDirective, require, m.version, s.source); err != nil {
		return stubModule{}, err
	}
	if _, failure, err := r.goCommand(dir, goEnv(), "mod", "tidy"); err != nil || failure != "" {
		m.failure = failure
		return m, err
	}
	if require == "" {
		return m, nil
	}
	out, failure, err := r.goCommand(dir, goEnv(), "list", "-m", "-f", "{{.GoVersion}}", require)
	if err != nil || failure != "" {
		m.failure = failure
		return m, err
	}
	m.goDirective = strings.TrimSpace(string(out))
	return m, nil
}

// buildOne builds b in the module in dir, or records failure when the
// module could not be resolved, and prints one line about it.
func (r *targetsRun) buildOne(b *build, i int, dir, failure string) error {
	if failure == "" {
		var err error
		if failure, err = r.goBuild(b, i, dir); err != nil {
			return err
		}
	}
	b.built, b.failure = failure == "", failure

	line := "targets: " + b.label() + " built"
	if !b.built {
		line = "targets: " + b.label() + " failed: " + b.failure
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err := fmt.Fprintln(r.stderr, line)
	return err
}

// goBuild runs CGO_ENABLED=0 go build -ldflags "-s -w" for b's target and
// variant, and measures the binary.
func (r *targetsRun) goBuild(b *build, i int, dir string) (failure string, err error) {
	tags, experiment := variantBuild(b.variant)
	out := filepath.Join(r.binDir, strconv.Itoa(i))
	args := []string{"build", "-ldflags=-s -w", "-o", out}
	if tags != "" {
		args = append(args, "-tags", tags)
	}
	env := goEnv("CGO_ENABLED=0", "GOOS="+b.target.goos, "GOARCH="+b.target.goarch, "GOEXPERIMENT="+experiment)
	if b.target.gomips != "" {
		env = append(env, "GOMIPS="+b.target.gomips)
	}
	if _, failure, err := r.goCommand(dir, env, append(args, ".")...); err != nil || failure != "" {
		return failure, err
	}

	fi, err := os.Stat(out)
	if err != nil {
		return "", fmt.Errorf("%s: %w", b.label(), err)
	}
	b.size = fi.Size()
	if b.target.goos == "linux" {
		interp, err := hasPTInterp(out)
		if err != nil {
			return "", fmt.Errorf("%s: read ELF: %w", b.label(), err)
		}
		b.ptInterp = &interp
	}
	return "", nil
}

// goEnv returns the environment of a go command: the process's, with
// GOFLAGS emptied, because the workflow sets -tags=go264_nohwaccel there
// for the lab itself, and GOEXPERIMENT emptied, followed by extra. A later
// entry of a key overrides an earlier one.
func goEnv(extra ...string) []string {
	return append(os.Environ(), append([]string{"GOFLAGS=", "GOEXPERIMENT="}, extra...)...)
}

// goCommand runs go with args in dir. A go command that ran and failed
// returns the first error line of its output as failure; one that could
// not be run at all is the error.
func (r *targetsRun) goCommand(dir string, env []string, args ...string) (out []byte, failure string, err error) {
	cmd := exec.Command(r.goBin, args...)
	cmd.Dir = dir
	cmd.Env = env
	out, err = cmd.CombinedOutput()
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		if failure = firstErrorLine(out); failure == "" {
			failure = exitErr.Error()
		}
		return out, failure, nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("go build: %w", err)
	}
	return out, "", nil
}

// firstErrorLine returns the first line of a go command's output that
// reports an error: not a "# package" header and not a download notice.
func firstErrorLine(out []byte) string {
	for line := range strings.Lines(string(out)) {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "# ") && !strings.HasPrefix(line, "go: downloading ") {
			return line
		}
	}
	return ""
}

// hasPTInterp reports whether the ELF file at path has a PT_INTERP program
// header, that is whether it needs a dynamic loader to start.
func hasPTInterp(path string) (bool, error) {
	f, err := elf.Open(path)
	if err != nil {
		return false, err
	}
	interp := slices.ContainsFunc(f.Progs, func(p *elf.Prog) bool { return p.Type == elf.PT_INTERP })
	return interp, f.Close()
}
