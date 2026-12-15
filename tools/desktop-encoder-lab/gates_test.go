package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// reportFixture is a set of synthetic result files. As built, every
// candidate but go-h264 passes every gate on every operating system it is
// judged on.
type reportFixture struct {
	Targets *TargetsFile
	Legs    map[string]*LegFile
}

// reportFixtureScrollCores and reportFixtureScrollKbitS are the figures on
// scroll that order the choice: among the Go encoders go-vp9, go-vp8,
// go-vp9-444; among the tiles tiles-webp, tiles-jpeg, tiles-png. go-h264
// gets the best figures of all, because no figure may rescue it.
var (
	reportFixtureScrollCores = map[string]float64{
		"os-h264": 0.20, "go-vp8": 0.40, "go-vp9": 0.30, "go-vp9-444": 0.50, "go-h264": 0.05,
		"tiles-jpeg": 0.60, "tiles-png": 0.70, "tiles-webp": 0.80,
	}
	reportFixtureScrollKbitS = map[string]float64{"tiles-jpeg": 3000, "tiles-png": 5000, "tiles-webp": 2000}
)

func newReportFixture(t *testing.T) *reportFixture {
	t.Helper()
	fx := &reportFixture{
		Targets: &TargetsFile{
			Schema: resultSchema,
			Meta:   Meta{GOOS: "linux", GOARCH: "amd64", OSVersion: "Ubuntu 24.04.3 LTS", GoVersion: "go1.27.4", Started: "2026-12-15T10:00:00Z"},
		},
		Legs: map[string]*LegFile{},
	}
	libraries := []struct{ library, variant, version, licence, goDirective string }{
		{libGovpx, variantPlain, "v0.5.3", "BSD-3-Clause", "1.27.4"},
		{libGovpx, variantSIMD, "v0.5.3", "BSD-3-Clause", "1.27.4"},
		{libGo264, variantPlain, "v1.14.0", "BSD-2-Clause", "1.26"},
		{libGo264, variantNoHWAccel, "v1.14.0", "BSD-2-Clause", "1.26"},
		{libHWMediaCodec, variantPlain, "v0.6.0", "Apache-2.0", "1.27.0"},
		{libJPEG, variantPlain, "", "BSD-3-Clause", ""},
		{libPNG, variantPlain, "", "BSD-3-Clause", ""},
		{libNativeWebP, variantPlain, "v1.3.0", "MIT", "1.24"},
	}
	for _, l := range libraries {
		for _, target := range releaseTargets {
			size := int64(900_000)
			r := TargetRow{
				Library: l.library, Version: l.version, Variant: l.variant,
				GOOS: target.goos, GOARCH: target.goarch, Built: true,
				SizeOverEmptyBytes: &size, Licence: l.licence, GoDirective: l.goDirective,
			}
			if target.goos == "linux" {
				dynamic := target.goarch != "mipsle" &&
					(l.library == libHWMediaCodec || l.library == libGo264 && l.variant == variantPlain)
				r.PTInterp = &dynamic
			}
			if l.library == libHWMediaCodec && target.goarch == "mipsle" {
				r.Built, r.Error, r.SizeOverEmptyBytes, r.PTInterp = false, "purego/syscall.go:41:9: undefined: syscall_syscallN", nil, nil
			}
			fx.Targets.Targets = append(fx.Targets.Targets, r)
		}
	}

	for _, leg := range reportLegs {
		goos, goarch, _ := strings.Cut(leg, "-")
		f := &LegFile{
			Schema: resultSchema,
			Meta: Meta{
				GOOS: goos, GOARCH: goarch, CPUModel: "Test CPU", CPUCount: 4, OSVersion: goos + " test",
				ImageOS: goos + "-test", ImageVersion: "20261215.1", GoVersion: "go1.27.4", Started: "2026-12-15T10:00:00Z",
			},
		}
		for _, id := range candidateOrder {
			c := gateCandidates[id]
			if !c.judgedOn(goos) {
				continue
			}
			builds := []string{variantPlain}
			if c.Library == libGovpx {
				builds = append(builds, variantSIMD)
			}
			for _, build := range builds {
				for _, scene := range encodeScenes {
					f.Encode = append(f.Encode, reportFixtureEncodeRow(id, build, scene, goos))
				}
			}
		}
		if slices.ContainsFunc(reportOSes, func(o reportOS) bool { return o.Deciding == leg }) {
			reportFixtureBrowse(t, f, leg, goos)
		}
		fx.Legs[leg] = f
	}
	return fx
}

func reportFixtureEncodeRow(id, build, scene, goos string) EncodeRow {
	r := EncodeRow{
		Candidate: id, Build: build, Scene: scene, Backend: "test encoder",
		FramesOffered: 300, FramesEncoded: 300, FPS: 30,
		EncodeMSP50: 5, EncodeMSP95: 9, EncodeMSMax: 12,
		CPUCores: reportFixtureScrollCores[id], KbitS: 8000, PeakRSSBytes: 64 << 20,
	}
	if kbit, ok := reportFixtureScrollKbitS[id]; ok {
		r.KbitS = kbit
	}
	if scene != "scroll" {
		r.CPUCores, r.KbitS = 0.01, 10
	}
	if id == "null" {
		r.CPUCores, r.KbitS = 0, 0
	}
	r.RawCPUCores = r.CPUCores + 0.1
	if id == "os-h264" {
		hw := false
		r.Hardware = &hw
		if goos == "darwin" {
			system := r.CPUCores + 0.01
			r.SystemCPUCores = &system
		}
	}
	return r
}

// reportFixtureBrowse adds the capabilities and browse rows of a leg that
// runs browse.
func reportFixtureBrowse(t *testing.T, f *LegFile, leg, goos string) {
	t.Helper()
	browsers := []string{"chrome", "edge", "firefox"}
	if leg == gateSafariLeg {
		browsers = append(browsers, "safari")
	}
	for _, b := range browsers {
		f.Capabilities = append(f.Capabilities, CapabilityRow{
			Browser: b, BrowserVersion: "158.0.1", UserAgent: "test " + b,
			Codecs: []CodecCapability{
				{MimeType: "video/VP8", ClockRate: 90000},
				{MimeType: "video/rtx", ClockRate: 90000, SDPFmtpLine: "apt=96"},
				{MimeType: "video/VP9", ClockRate: 90000, SDPFmtpLine: "profile-id=0"},
				{MimeType: "video/VP9", ClockRate: 90000, SDPFmtpLine: "profile-id=1"},
				{MimeType: "video/H264", ClockRate: 90000, SDPFmtpLine: "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f"},
				{MimeType: "video/rtx", ClockRate: 90000, SDPFmtpLine: "apt=96"},
			},
		})
	}
	for _, id := range candidateOrder {
		c := gateCandidates[id]
		if c.Class == ClassBaseline || !c.judgedOn(goos) {
			continue
		}
		for _, condition := range []string{conditionClean, conditionImpaired} {
			for _, b := range browsers {
				firstPicture, fps, p50, p95, freezes := 120.0, 29.5, 40.0, 80.0, 0
				r := BrowseRow{
					Browser: b, BrowserVersion: "158.0.1", Candidate: id, Condition: condition, Outcome: outcomeOK,
					Backend: "test encoder", Decoder: "test decoder",
					FirstPictureMS: &firstPicture, FPS: &fps, LatencyMSP50: &p50, LatencyMSP95: &p95, Freezes: &freezes,
					Misread: reportFixtureMisread(),
				}
				if b == "chrome" && condition == conditionClean {
					r.CropPNG = reportFixtureCrop(t, leg, id)
				}
				f.Browse = append(f.Browse, r)
			}
		}
	}
}

// reportFixtureMisread returns a clean count for every block of three
// cards at both capture times.
func reportFixtureMisread() []Misread {
	var out []Misread
	for card := range cardCount {
		for _, at := range browseCaptureTimes {
			for _, size := range textSizes {
				for _, p := range colorPairs {
					out = append(out, Misread{Card: card, AtMS: at, Size: size, Pair: p.Name, Count: 0, Of: 200})
				}
			}
		}
	}
	return out
}

// reportFixtureCrop returns a small PNG, different for every leg and
// candidate, as base64.
func reportFixtureCrop(t *testing.T, leg, id string) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 4, 2))
	img.Set(0, 0, color.RGBA{R: uint8(rankIn(reportLegs, leg)), G: uint8(rankIn(candidateOrder, id)), A: 0xff})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// write writes the fixture's files into dir.
func (fx *reportFixture) write(t *testing.T, dir string) {
	t.Helper()
	if fx.Targets != nil {
		if err := writeJSON(filepath.Join(dir, "targets.json"), fx.Targets); err != nil {
			t.Fatal(err)
		}
	}
	for leg, f := range fx.Legs {
		if err := writeJSON(filepath.Join(dir, leg+".json"), f); err != nil {
			t.Fatal(err)
		}
	}
}

// decide writes the fixture's files, reads them back as report does and
// applies the rule.
func (fx *reportFixture) decide(t *testing.T) (*reportInputs, map[string]osDecision) {
	t.Helper()
	dir := t.TempDir()
	fx.write(t, dir)
	in, err := loadReportInputs(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]osDecision{}
	for _, d := range decide(in) {
		out[d.OS.GOOS] = d
	}
	return in, out
}

func (fx *reportFixture) encode(t *testing.T, leg, id, scene, build string) *EncodeRow {
	t.Helper()
	for i := range fx.Legs[leg].Encode {
		r := &fx.Legs[leg].Encode[i]
		if r.Candidate == id && r.Scene == scene && r.Build == build {
			return r
		}
	}
	t.Fatalf("fixture has no %s row of %s on %s %s", build, id, leg, scene)
	return nil
}

func (fx *reportFixture) browse(t *testing.T, leg, id, condition, browser string) *BrowseRow {
	t.Helper()
	for i := range fx.Legs[leg].Browse {
		r := &fx.Legs[leg].Browse[i]
		if r.Candidate == id && r.Condition == condition && r.Browser == browser {
			return r
		}
	}
	t.Fatalf("fixture has no %s row of %s on %s in %s", condition, id, leg, browser)
	return nil
}

func evaluationOf(t *testing.T, d osDecision, id string) gateEvaluation {
	t.Helper()
	for _, e := range d.Evaluations {
		if e.Candidate == id {
			return e
		}
	}
	t.Fatalf("%s: %s was not judged", d.OS.Name, id)
	return gateEvaluation{}
}

// wantGate checks one gate of a candidate: pass, or fail with a figure that
// holds want.
func wantGate(t *testing.T, d osDecision, id string, gate int, pass bool, want string) {
	t.Helper()
	g := evaluationOf(t, d, id).Gates[gate]
	switch {
	case pass && !g.Pass:
		t.Errorf("%s: %s fails gate %d %s (%s), want pass", d.OS.Name, id, gate+1, gateNames[gate], g.Figure)
	case !pass && g.Pass:
		t.Errorf("%s: %s passes gate %d %s, want fail with %q", d.OS.Name, id, gate+1, gateNames[gate], want)
	case !pass && !strings.Contains(g.Figure, want):
		t.Errorf("%s: %s fails gate %d %s with %q, want it to hold %q", d.OS.Name, id, gate+1, gateNames[gate], g.Figure, want)
	}
}

func TestGates(t *testing.T) {
	t.Run("a candidate that passes all is chosen", func(t *testing.T) {
		fx := newReportFixture(t)
		_, ds := fx.decide(t)
		for _, o := range reportOSes {
			d := ds[o.GOOS]
			for _, e := range d.Evaluations {
				if e.Candidate == "go-h264" {
					continue
				}
				if g, failed := e.firstFailure(); failed {
					t.Errorf("%s: %s fails gate %d %s (%s), want pass", o.Name, e.Candidate, g+1, gateNames[g], e.Gates[g].Figure)
				}
			}
		}
		if d := ds["linux"]; d.Choice != "go-vp9" {
			t.Errorf("Linux: choice %q, want go-vp9", d.Choice)
		}
	})

	t.Run("os-h264 is not judged on Linux", func(t *testing.T) {
		fx := newReportFixture(t)
		_, ds := fx.decide(t)
		for _, e := range ds["linux"].Evaluations {
			if e.Candidate == "os-h264" || e.Candidate == "null" {
				t.Errorf("Linux: %s was judged", e.Candidate)
			}
		}
		wantGate(t, ds["windows"], "os-h264", gateBuild, true, "")
	})

	t.Run("go-h264 fails gate 2 with any figures", func(t *testing.T) {
		fx := newReportFixture(t)
		_, ds := fx.decide(t)
		for _, o := range reportOSes {
			d := ds[o.GOOS]
			e := evaluationOf(t, d, "go-h264")
			for gate, g := range e.Gates {
				if gate == gateLicence {
					wantGate(t, d, "go-h264", gate, false, "reference only")
				} else if !g.Pass {
					t.Errorf("%s: go-h264 fails gate %d %s (%s); the fixture gives it passing figures", o.Name, gate+1, gateNames[gate], g.Figure)
				}
			}
			if d.Choice == "go-h264" || d.Fallback == "go-h264" {
				t.Errorf("%s: go-h264 is the choice or the fallback", o.Name)
			}
		}
	})

	t.Run("the build gate reads the release targets and PT_INTERP", func(t *testing.T) {
		fx := newReportFixture(t)
		for i := range fx.Targets.Targets {
			r := &fx.Targets.Targets[i]
			if r.Library == libGovpx && r.Variant == variantPlain && r.GOOS == "linux" && r.GOARCH == "arm64" {
				dynamic := true
				r.PTInterp = &dynamic
			}
			if r.Library == libNativeWebP && r.GOOS == "windows" && r.GOARCH == "arm64" {
				r.Built, r.Error = false, "build failed"
			}
		}
		_, ds := fx.decide(t)
		wantGate(t, ds["linux"], "go-vp8", gateBuild, false, "linux/arm64 has PT_INTERP")
		wantGate(t, ds["darwin"], "go-vp8", gateBuild, true, "")
		wantGate(t, ds["windows"], "tiles-webp", gateBuild, false, "windows/arm64 not built")
		wantGate(t, ds["linux"], "tiles-webp", gateBuild, true, "")
		// hwmediacodec is dynamic on Linux and fails linux/mipsle, which
		// does not matter on the systems os-h264 is judged on.
		wantGate(t, ds["darwin"], "os-h264", gateBuild, true, "")

		fx.Targets = nil
		_, ds = fx.decide(t)
		wantGate(t, ds["linux"], "go-vp8", gateBuild, false, "targets.json not measured")
	})

	t.Run("a simd row never rescues a failing plain row", func(t *testing.T) {
		fx := newReportFixture(t)
		fx.encode(t, "linux-amd64", "go-vp9", "scroll", variantPlain).CPUCores = 1.5
		fx.encode(t, "linux-amd64", "go-vp9", "scroll", variantSIMD).CPUCores = 0.2
		// Sorted by build in reverse, the simd rows come first in the file.
		slices.SortStableFunc(fx.Legs["linux-amd64"].Encode, func(a, b EncodeRow) int {
			return strings.Compare(b.Build, a.Build)
		})
		_, ds := fx.decide(t)
		wantGate(t, ds["linux"], "go-vp9", gatePlainBuild, true, "")
		wantGate(t, ds["linux"], "go-vp9", gateCost, false, "scroll: 1.50 cores > 1.00")
		if ds["linux"].Choice != "go-vp8" {
			t.Errorf("Linux: choice %q, want go-vp8", ds["linux"].Choice)
		}

		fx.encode(t, "linux-amd64", "go-vp9", "scroll", variantPlain).Build = "simd"
		_, ds = fx.decide(t)
		wantGate(t, ds["linux"], "go-vp9", gatePlainBuild, false, "scroll: no plain row, simd only")
	})

	t.Run("cpu_cores 1.01 on scroll fails gate 5", func(t *testing.T) {
		fx := newReportFixture(t)
		fx.encode(t, "linux-amd64", "go-vp9", "scroll", variantPlain).CPUCores = 1.01
		_, ds := fx.decide(t)
		wantGate(t, ds["linux"], "go-vp9", gateCost, false, "scroll: 1.01 cores > 1.00")
		wantGate(t, ds["linux"], "go-vp8", gateCost, true, "")
	})

	t.Run("the limits of gate 5 pass", func(t *testing.T) {
		fx := newReportFixture(t)
		scroll := fx.encode(t, "linux-amd64", "go-vp9", "scroll", variantPlain)
		scroll.FPS, scroll.CPUCores, scroll.KbitS = 15, 1.0, 10_000
		fx.encode(t, "linux-amd64", "go-vp9", "idle", variantPlain).CPUCores = 0.05
		_, ds := fx.decide(t)
		wantGate(t, ds["linux"], "go-vp9", gateCost, true, "")
	})

	t.Run("gate 5 fails each figure past its limit", func(t *testing.T) {
		fx := newReportFixture(t)
		scroll := fx.encode(t, "linux-amd64", "go-vp9", "scroll", variantPlain)
		scroll.FPS, scroll.KbitS = 14.9, 10_001
		fx.encode(t, "linux-amd64", "go-vp9", "idle", variantPlain).CPUCores = 0.06
		fx.encode(t, "linux-amd64", "go-vp8", "scroll", variantPlain).Unavailable = "encoder: unsupported"
		fx.encode(t, "linux-amd64", "go-vp9-444", "idle", variantPlain).Error = "timeout"
		_, ds := fx.decide(t)
		wantGate(t, ds["linux"], "go-vp9", gateCost, false, "scroll: 14.9 fps < 15.0, scroll: 10001 kbit/s > 10000, idle: 0.06 cores > 0.05")
		wantGate(t, ds["linux"], "go-vp8", gateCost, false, "scroll: unavailable: encoder: unsupported")
		wantGate(t, ds["linux"], "go-vp9-444", gateCost, false, "idle: error: timeout")
	})

	t.Run("a figure past its limit shows the digits that put it there", func(t *testing.T) {
		fx := newReportFixture(t)
		scroll := fx.encode(t, "linux-amd64", "go-vp9", "scroll", variantPlain)
		scroll.FPS, scroll.CPUCores, scroll.KbitS = 14.96, 1.004, 10_000.4
		fx.encode(t, "linux-amd64", "go-vp9", "idle", variantPlain).CPUCores = 0.0504
		_, ds := fx.decide(t)
		wantGate(t, ds["linux"], "go-vp9", gateCost, false,
			"scroll: 14.96 fps < 15.0, scroll: 10000.4 kbit/s > 10000, scroll: 1.004 cores > 1.00, idle: 0.0504 cores > 0.05")
	})

	t.Run("os-h264 is held to the larger of process and system CPU", func(t *testing.T) {
		fx := newReportFixture(t)
		r := fx.encode(t, "darwin-arm64", "os-h264", "scroll", variantPlain)
		system := 1.2
		r.CPUCores, r.SystemCPUCores = 0.3, &system
		_, ds := fx.decide(t)
		wantGate(t, ds["darwin"], "os-h264", gateCost, false, "scroll: 1.20 system cores > 1.00")
	})

	t.Run("3 misread of 200 in one pair fails gate 6", func(t *testing.T) {
		fx := newReportFixture(t)
		r := fx.browse(t, "linux-amd64", "go-vp9", conditionClean, "edge")
		for i := range r.Misread {
			m := &r.Misread[i]
			if m.Card == 1 && m.AtMS == 1000 && m.Size == 11 && m.Pair == colorPairs[2].Name {
				m.Count = 3
			}
			// Counts the gate does not read change nothing.
			if m.AtMS == 200 || m.Size != 11 {
				m.Count = 50
			}
		}
		other := fx.browse(t, "linux-amd64", "go-vp8", conditionClean, "edge")
		for i := range other.Misread {
			if m := &other.Misread[i]; m.AtMS == 1000 && m.Size == 11 {
				m.Count = 2
			}
		}
		_, ds := fx.decide(t)
		wantGate(t, ds["linux"], "go-vp9", gateLegibility, false, "edge: 3/200 misread, #ff5555 on #1e1e1e, card 1")
		wantGate(t, ds["linux"], "go-vp8", gateLegibility, true, "")
	})

	t.Run("Safari on darwin-arm64 is evidence on every system", func(t *testing.T) {
		fx := newReportFixture(t)
		r := fx.browse(t, gateSafariLeg, "go-vp8", conditionClean, "safari")
		r.Misread[len(r.Misread)-1].Count = 9 // card 2, 1,000 ms, 13 px: not read
		for i := range r.Misread {
			if m := &r.Misread[i]; m.AtMS == 1000 && m.Size == 11 && m.Pair == colorPairs[0].Name {
				m.Count = 4
			}
		}
		fx.browse(t, gateSafariLeg, "go-vp9", conditionClean, "safari").Outcome = outcomeNotOffered
		// An encoder that could not be opened is not offered either; the
		// figure names the error, so that the browser is not blamed.
		r = fx.browse(t, gateSafariLeg, "go-vp9-444", conditionClean, "safari")
		r.Outcome, r.Error = outcomeNotOffered, "open: go-vp9-444: no encoder"
		_, ds := fx.decide(t)
		for _, o := range reportOSes {
			wantGate(t, ds[o.GOOS], "go-vp8", gateLegibility, false, "safari: 4/200 misread")
			wantGate(t, ds[o.GOOS], "go-vp9", gateBrowsers, false, "safari: not offered")
			if g := evaluationOf(t, ds[o.GOOS], "go-vp9").Gates[gateBrowsers]; strings.Contains(g.Figure, "(") {
				t.Errorf("%s: go-vp9 fails gate 4 with %q, want no error beside an outcome without one", o.Name, g.Figure)
			}
			wantGate(t, ds[o.GOOS], "go-vp9-444", gateBrowsers, false, "safari: not offered (open: go-vp9-444: no encoder)")
		}
	})

	t.Run("an absent misread fails gate 6", func(t *testing.T) {
		fx := newReportFixture(t)
		r := fx.browse(t, "linux-amd64", "go-vp9", conditionClean, "firefox")
		r.Misread, r.Error = nil, "legibility: empty capture"
		_, ds := fx.decide(t)
		wantGate(t, ds["linux"], "go-vp9", gateBrowsers, true, "")
		wantGate(t, ds["linux"], "go-vp9", gateLegibility, false, "firefox: misread absent (legibility: empty capture)")

		fx = newReportFixture(t)
		r = fx.browse(t, "linux-amd64", "go-vp9", conditionClean, "chrome")
		r.Misread = slices.DeleteFunc(r.Misread, func(m Misread) bool { return m.Pair == colorPairs[4].Name })
		_, ds = fx.decide(t)
		wantGate(t, ds["linux"], "go-vp9", gateLegibility, false, "chrome: #6272a4 on #1e1e1e not captured")
	})

	t.Run("a card without a count fails gate 6", func(t *testing.T) {
		fx := newReportFixture(t)
		r := fx.browse(t, "linux-amd64", "go-vp8", conditionClean, "firefox")
		r.Misread = slices.DeleteFunc(r.Misread, func(m Misread) bool { return m.Card == 1 })
		r.Error = "no capture of card 1 at 200 ms"
		_, ds := fx.decide(t)
		wantGate(t, ds["linux"], "go-vp8", gateBrowsers, true, "")
		var want []string
		for _, p := range colorPairs {
			want = append(want, "firefox: "+p.Name+" card 1 not captured")
		}
		wantGate(t, ds["linux"], "go-vp8", gateLegibility, false, strings.Join(want, ", "))
		if d := ds["linux"]; d.Choice == "go-vp8" || d.Fallback == "go-vp8" {
			t.Errorf("Linux: choice %q fallback %q; go-vp8 was chosen on two of three cards", d.Choice, d.Fallback)
		}
	})

	t.Run("a missing leg fails as not measured", func(t *testing.T) {
		fx := newReportFixture(t)
		delete(fx.Legs, gateSafariLeg)
		_, ds := fx.decide(t)
		wantGate(t, ds["linux"], "go-vp9", gateBrowsers, false, "safari: darwin-arm64 not measured")
		wantGate(t, ds["darwin"], "go-vp9", gatePlainBuild, false, "darwin-arm64 not measured")
		wantGate(t, ds["darwin"], "go-vp9", gateCost, false, "darwin-arm64 not measured")
	})

	t.Run("with no passing candidate no candidate qualifies", func(t *testing.T) {
		fx := newReportFixture(t)
		const leg = "windows-amd64"
		for _, scene := range gateCostScenes {
			fx.encode(t, leg, "os-h264", scene, variantPlain).Unavailable = "hwmediacodec: unsupported"
		}
		edge := fx.browse(t, leg, "go-vp8", conditionClean, "edge")
		edge.Outcome, edge.Error = outcomeNotNegotiated, "the answer rejects the video section (port 0)\nsecond line"
		fx.encode(t, leg, "go-vp9", "scroll", variantPlain).CPUCores = 1.2
		misread := fx.browse(t, leg, "go-vp9-444", conditionClean, "firefox").Misread
		for i := range misread {
			if m := &misread[i]; m.AtMS == 1000 && m.Size == 11 && m.Pair == colorPairs[1].Name && m.Card == 0 {
				m.Count = 5
			}
		}
		for i := range fx.Targets.Targets {
			if r := &fx.Targets.Targets[i]; r.Library == libJPEG && r.GOOS == "windows" && r.GOARCH == "arm64" {
				r.Built, r.Error = false, "build failed"
			}
		}
		fx.encode(t, leg, "tiles-png", "scroll", variantPlain).KbitS = 20_000
		fx.encode(t, leg, "tiles-webp", "scroll", variantPlain).Build = variantSIMD

		in, ds := fx.decide(t)
		d := ds["windows"]
		if d.Choice != "" || d.Fallback != "" {
			t.Fatalf("Windows: choice %q fallback %q, want none", d.Choice, d.Fallback)
		}
		want := map[string]struct {
			gate   int
			figure string
		}{
			"os-h264":    {gateCost, "scroll: unavailable: hwmediacodec: unsupported, idle: unavailable: hwmediacodec: unsupported"},
			"go-vp8":     {gateBrowsers, "edge: not negotiated (the answer rejects the video section (port 0))"},
			"go-vp9":     {gateCost, "scroll: 1.20 cores > 1.00"},
			"go-vp9-444": {gateLegibility, "firefox: 5/200 misread, #d8dee9 on #2e3440, card 0"},
			"go-h264":    {gateLicence, "reference only"},
			"tiles-jpeg": {gateBuild, "windows/arm64 not built"},
			"tiles-png":  {gateCost, "scroll: 20000 kbit/s > 10000"},
			"tiles-webp": {gatePlainBuild, "scroll: no plain row, simd only"},
		}
		if len(d.Evaluations) != len(want) {
			t.Errorf("Windows: %d candidates judged, want %d", len(d.Evaluations), len(want))
		}
		for _, e := range d.Evaluations {
			w := want[e.Candidate]
			g, failed := e.firstFailure()
			if !failed || g != w.gate || e.Gates[g].Figure != w.figure {
				t.Errorf("Windows: %s first fails gate %d (%q), want gate %d (%q)", e.Candidate, g+1, e.Gates[g].Figure, w.gate+1, w.figure)
			}
		}

		row := decisionRow(t, renderDecision(in, decide(in)), "Windows")
		if !strings.Contains(row, "| no candidate qualifies |") {
			t.Errorf("decision row for Windows does not say no candidate qualifies:\n%s", row)
		}
		for _, id := range candidateOrder {
			w, ok := want[id]
			if !ok {
				continue
			}
			if s := mdText(fmt.Sprintf("`%s`: gate %d %s (%s)", id, w.gate+1, gateNames[w.gate], w.figure)); !strings.Contains(row, s) {
				t.Errorf("decision row for Windows does not hold %q:\n%s", s, row)
			}
		}
	})
}

// decisionRow returns the line of the decision table of one operating
// system.
func decisionRow(t *testing.T, table, osName string) string {
	t.Helper()
	for _, line := range strings.Split(table, "\n") {
		if strings.HasPrefix(line, "| "+osName+" |") {
			return line
		}
	}
	t.Fatalf("decision table has no row for %s:\n%s", osName, table)
	return ""
}

func TestGates_ChoiceAndFallback(t *testing.T) {
	t.Run("os-h264 before a Go encoder before tiles", func(t *testing.T) {
		fx := newReportFixture(t)
		// A tile candidate cheaper than every Go encoder still comes after
		// them.
		fx.encode(t, "darwin-arm64", "tiles-webp", "scroll", variantPlain).CPUCores = 0.01
		_, ds := fx.decide(t)
		for _, goos := range []string{"darwin", "windows"} {
			if d := ds[goos]; d.Choice != "os-h264" || d.Fallback != "go-vp9" {
				t.Errorf("%s: choice %q fallback %q, want os-h264 and go-vp9", d.OS.Name, d.Choice, d.Fallback)
			}
		}
		if d := ds["linux"]; d.Choice != "go-vp9" || d.Fallback != "go-vp8" {
			t.Errorf("Linux: choice %q fallback %q, want go-vp9 and go-vp8", d.Choice, d.Fallback)
		}
	})

	t.Run("Go encoders by cpu_cores on scroll", func(t *testing.T) {
		fx := newReportFixture(t)
		fx.encode(t, "linux-amd64", "go-vp9-444", "scroll", variantPlain).CPUCores = 0.25
		// Another leg's figures do not order the choice.
		fx.encode(t, "linux-arm64", "go-vp8", "scroll", variantPlain).CPUCores = 0.01
		_, ds := fx.decide(t)
		if d := ds["linux"]; d.Choice != "go-vp9-444" || d.Fallback != "go-vp9" {
			t.Errorf("Linux: choice %q fallback %q, want go-vp9-444 and go-vp9", d.Choice, d.Fallback)
		}
	})

	t.Run("tiles by kbit_s on scroll", func(t *testing.T) {
		fx := newReportFixture(t)
		for _, id := range []string{"go-vp8", "go-vp9", "go-vp9-444"} {
			fx.encode(t, "linux-amd64", id, "scroll", variantPlain).CPUCores = 1.5
		}
		_, ds := fx.decide(t)
		if d := ds["linux"]; d.Choice != "tiles-webp" || d.Fallback != "tiles-jpeg" {
			t.Errorf("Linux: choice %q fallback %q, want tiles-webp and tiles-jpeg", d.Choice, d.Fallback)
		}
	})

	t.Run("the fallback is never os-h264", func(t *testing.T) {
		fx := newReportFixture(t)
		for _, id := range []string{"go-vp8", "go-vp9", "go-vp9-444", "tiles-jpeg", "tiles-png", "tiles-webp"} {
			fx.encode(t, "windows-amd64", id, "scroll", variantPlain).FPS = 10
		}
		in, ds := fx.decide(t)
		if d := ds["windows"]; d.Choice != "os-h264" || d.Fallback != "" {
			t.Errorf("Windows: choice %q fallback %q, want os-h264 and none", d.Choice, d.Fallback)
		}
		if row := decisionRow(t, renderDecision(in, decide(in)), "Windows"); !strings.Contains(row, "| none qualifies |") {
			t.Errorf("decision row for Windows does not say no fallback qualifies:\n%s", row)
		}

		fx = newReportFixture(t)
		fx.encode(t, "windows-amd64", "os-h264", "idle", variantPlain).CPUCores = 0.2
		_, ds = fx.decide(t)
		if d := ds["windows"]; d.Choice != "go-vp9" || d.Fallback != "go-vp8" {
			t.Errorf("Windows: choice %q fallback %q, want go-vp9 and go-vp8", d.Choice, d.Fallback)
		}
	})

	t.Run("a failing gate 5 on the other architecture is stated", func(t *testing.T) {
		fx := newReportFixture(t)
		fx.encode(t, "linux-arm64", "go-vp9", "scroll", variantPlain).FPS = 12
		in, ds := fx.decide(t)
		d := ds["linux"]
		if d.Choice != "go-vp9" {
			t.Fatalf("Linux: choice %q, want go-vp9", d.Choice)
		}
		want := "`go-vp9` fails gate 5 on linux-arm64 (scroll: 12.0 fps < 15.0)"
		if !slices.Contains(d.Notes, want) {
			t.Errorf("Linux: notes %q, want %q", d.Notes, want)
		}
		if row := decisionRow(t, renderDecision(in, decide(in)), "Linux"); !strings.Contains(row, want) {
			t.Errorf("decision row for Linux does not state %q:\n%s", want, row)
		}
	})

	t.Run("os-h264 on Windows carries the Safari note", func(t *testing.T) {
		fx := newReportFixture(t)
		in, _ := fx.decide(t)
		decisions := decide(in)
		want := "Safari's evidence for `os-h264` on Windows is its row of darwin-arm64"
		table := renderDecision(in, decisions)
		if row := decisionRow(t, table, "Windows"); !strings.Contains(row, want) {
			t.Errorf("decision row for Windows does not hold %q:\n%s", want, row)
		}
		if row := decisionRow(t, table, "macOS"); strings.Contains(row, "Safari") {
			t.Errorf("decision row for macOS has a Safari note:\n%s", row)
		}
		if gates := renderGates(in, decisions); !strings.Contains(gates, want) {
			t.Errorf("gates table has no note %q:\n%s", want, gates)
		}
	})
}

// TestGates_CandidatesMatchTheRegistry checks that the rule describes every
// candidate registered on this machine as the registry does: browse offers
// the registry's codec, and the decision table prints the rule's.
func TestGates_CandidatesMatchTheRegistry(t *testing.T) {
	for _, s := range specs() {
		if strings.HasPrefix(s.ID, "test-") {
			continue
		}
		c, ok := gateCandidates[s.ID]
		if !ok {
			t.Errorf("%s is registered, and the rule does not know it", s.ID)
			continue
		}
		if c.Class != s.Class || c.Library != s.Library || !reflect.DeepEqual(c.Video, s.Video) || c.Tile != s.Tile {
			t.Errorf("%s: the rule has class %q, library %q, video %+v, tile %q; the registry %q, %q, %+v, %q",
				s.ID, c.Class, c.Library, c.Video, c.Tile, s.Class, s.Library, s.Video, s.Tile)
		}
	}
}
