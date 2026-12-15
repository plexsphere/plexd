package main

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

// The rule of plexsphere/plexd#288, boundary 8: six gates per candidate
// and operating system, and a fixed order in which the first candidate
// that passes them all is chosen. No encoder is named by judgement.

// gateCandidate is what the rule knows of a candidate. report takes the
// candidates it judges from the result files and what they are from this
// table, not from the registry: the registry of the machine report runs on
// holds only that operating system's candidates, and report judges all
// three.
type gateCandidate struct {
	Class   Class
	Library string
	// Variant is the targets variant of Library the lab builds the
	// candidate with; the build gate reads its rows.
	Variant string
	// GOOS lists the operating systems the candidate is judged on; empty
	// means all of them.
	GOOS  []string
	Video *VideoCodec
	Tile  string
}

func (c gateCandidate) judgedOn(goos string) bool {
	return len(c.GOOS) == 0 || slices.Contains(c.GOOS, goos)
}

var gateCandidates = map[string]gateCandidate{
	"os-h264": {
		Class: ClassOS, Library: libHWMediaCodec, Variant: variantPlain, GOOS: []string{"darwin", "windows"},
		Video: codecH264Baseline,
	},
	"go-vp8":     {Class: ClassGo, Library: libGovpx, Variant: variantPlain, Video: codecVP8},
	"go-vp9":     {Class: ClassGo, Library: libGovpx, Variant: variantPlain, Video: codecVP9Profile0},
	"go-vp9-444": {Class: ClassGo, Library: libGovpx, Variant: variantPlain, Video: codecVP9Profile1},
	"go-h264":    {Class: ClassReference, Library: libGo264, Variant: variantNoHWAccel, Video: codecH264High},
	"tiles-jpeg": {Class: ClassTiles, Library: libJPEG, Variant: variantPlain, Tile: "jpeg"},
	"tiles-png":  {Class: ClassTiles, Library: libPNG, Variant: variantPlain, Tile: "png"},
	"tiles-webp": {Class: ClassTiles, Library: libNativeWebP, Variant: variantPlain, Tile: "webp"},
	"null":       {Class: ClassBaseline},
}

// reportOS is one operating system the rule decides for. The cost and
// browser gates read its deciding leg; the leg of its other architecture
// is shown beside it, and a chosen candidate that fails gate 5 there is
// chosen with that stated.
type reportOS struct {
	GOOS     string
	Name     string
	Deciding string
	Other    string
	// SystemEncoder is the interface os-h264 reaches on this system.
	SystemEncoder string
}

var reportOSes = []reportOS{
	{GOOS: "linux", Name: "Linux", Deciding: "linux-amd64", Other: "linux-arm64"},
	{GOOS: "darwin", Name: "macOS", Deciding: "darwin-arm64", Other: "darwin-amd64", SystemEncoder: "VideoToolbox"},
	{GOOS: "windows", Name: "Windows", Deciding: "windows-amd64", Other: "windows-arm64", SystemEncoder: "Media Foundation"},
}

// gateBrowserNames are the browsers that must play a chosen encoding.
// Safari runs on gateSafariLeg only, so its rows there are its evidence
// for every operating system.
var gateBrowserNames = []string{"chrome", "edge", "firefox", "safari"}

const gateSafariLeg = "darwin-arm64"

// The limits the author set on 2026-12-15.
const (
	gateScrollMinFPS   = 15
	gateScrollMaxCores = 1.0
	gateScrollMaxKbitS = 10_000
	gateIdleMaxCores   = 0.05
	// At most 1 % of a block's characters may be misread: 2 of 200.
	gateMisreadMaxPercent = 1
)

// gateCostScenes are the scenes gate 5 reads.
var gateCostScenes = []string{"scroll", "idle"}

// The gates, in the order the rule applies them; the page numbers them
// from 1.
const (
	gateBuild = iota
	gateLicence
	gatePlainBuild
	gateBrowsers
	gateCost
	gateLegibility
	gateCount
)

var gateNames = [gateCount]string{"build", "licence", "plain build", "browsers", "cost", "legibility"}

// gateResult is one gate of one candidate on one operating system. A
// failing gate names the figures it failed on.
type gateResult struct {
	Pass   bool
	Figure string
}

var gatePass = gateResult{Pass: true}

func gateFail(figure string) gateResult { return gateResult{Figure: figure} }

// gateFrom passes when no figure failed.
func gateFrom(failed []string) gateResult {
	if len(failed) == 0 {
		return gatePass
	}
	return gateFail(strings.Join(failed, ", "))
}

// gateEvaluation is the six gates of one candidate on one operating
// system.
type gateEvaluation struct {
	Candidate string
	Gates     [gateCount]gateResult
}

// firstFailure returns the first gate the candidate fails, or false when it
// passes all six.
func (e gateEvaluation) firstFailure() (int, bool) {
	for i, g := range e.Gates {
		if !g.Pass {
			return i, true
		}
	}
	return 0, false
}

// osDecision is the rule's outcome on one operating system.
type osDecision struct {
	OS reportOS
	// Evaluations holds every candidate judged on the operating system, in
	// candidateOrder.
	Evaluations []gateEvaluation
	// Choice and Fallback are candidate IDs, empty when none qualifies.
	Choice   string
	Fallback string
	// Notes state what the choice and the fallback carry with them.
	Notes []string
}

// decide applies the rule on every operating system.
func decide(in *reportInputs) []osDecision {
	out := make([]osDecision, 0, len(reportOSes))
	for _, o := range reportOSes {
		out = append(out, decideOS(in, o))
	}
	return out
}

func decideOS(in *reportInputs, o reportOS) osDecision {
	d := osDecision{OS: o}
	var passing []string
	for _, id := range in.Candidates {
		c := gateCandidates[id]
		if c.Class == ClassBaseline || !c.judgedOn(o.GOOS) {
			continue
		}
		e := judge(in, id, o)
		d.Evaluations = append(d.Evaluations, e)
		if _, failed := e.firstFailure(); !failed {
			passing = append(passing, id)
		}
	}
	deciding := in.Legs[o.Deciding]
	slices.SortStableFunc(passing, func(a, b string) int {
		ca, cb := gateCandidates[a], gateCandidates[b]
		return cmp.Or(
			cmp.Compare(choiceRank(ca.Class), choiceRank(cb.Class)),
			cmp.Compare(choiceFigure(deciding, a), choiceFigure(deciding, b)),
			cmp.Compare(rankIn(candidateOrder, a), rankIn(candidateOrder, b)),
		)
	})
	if len(passing) == 0 {
		return d
	}
	d.Choice = passing[0]
	// A Node whose VideoToolbox or Media Foundation encoder is missing at
	// run time needs a fallback, so it is never the operating system's.
	for _, id := range passing[1:] {
		if gateCandidates[id].Class != ClassOS {
			d.Fallback = id
			break
		}
	}
	for _, id := range []string{d.Choice, d.Fallback} {
		if id == "" {
			continue
		}
		c := gateCandidates[id]
		if g := judgeCost(in.Legs[o.Other], o.Other, id, c); !g.Pass {
			d.Notes = append(d.Notes, fmt.Sprintf("`%s` fails gate %d on %s (%s)", id, gateCost+1, o.Other, g.Figure))
		}
		if c.Class == ClassOS && o.Deciding != gateSafariLeg {
			d.Notes = append(d.Notes, safariNote(id, o))
		}
	}
	return d
}

// safariNote says where Safari's evidence for an operating system's own
// encoder comes from when Safari did not run on that system: the same
// codec and profile, encoded by another system's encoder.
func safariNote(id string, o reportOS) string {
	var from string
	for _, s := range reportOSes {
		if s.Deciding == gateSafariLeg {
			from = s.SystemEncoder
		}
	}
	return fmt.Sprintf("Safari's evidence for `%s` on %s is its row of %s, the same codec from %s, not from %s",
		id, o.Name, gateSafariLeg, from, o.SystemEncoder)
}

// choiceRank is a class's place in the choice: the operating system's
// encoder, then the Go encoders, then the tiles.
func choiceRank(c Class) int {
	switch c {
	case ClassOS:
		return 0
	case ClassGo:
		return 1
	case ClassTiles:
		return 2
	}
	return 3
}

// choiceFigure orders the candidates of one class: a Go encoder by
// cpu_cores on scroll, a tile candidate by kbit_s on scroll, both from the
// plain row of the deciding leg.
func choiceFigure(leg *LegFile, id string) float64 {
	r := plainEncodeRow(leg, id, "scroll")
	if r == nil {
		return math.Inf(1)
	}
	switch gateCandidates[id].Class {
	case ClassGo:
		return r.CPUCores
	case ClassTiles:
		return r.KbitS
	}
	return 0
}

// judge evaluates the six gates of one candidate on one operating system.
func judge(in *reportInputs, id string, o reportOS) gateEvaluation {
	c := gateCandidates[id]
	leg := in.Legs[o.Deciding]
	ev := browserEvidenceOf(in, id, o)
	e := gateEvaluation{Candidate: id}
	e.Gates[gateBuild] = judgeBuild(in.Targets, c, o.GOOS)
	e.Gates[gateLicence] = judgeLicence(c)
	e.Gates[gatePlainBuild] = judgePlainBuild(leg, o.Deciding, id)
	e.Gates[gateBrowsers] = judgeBrowsers(ev)
	e.Gates[gateCost] = judgeCost(leg, o.Deciding, id, c)
	e.Gates[gateLegibility] = judgeLegibility(ev)
	return e
}

// judgeBuild is gate 1: the library builds for every release target of
// the operating system, and on Linux without PT_INTERP, because a dynamic
// binary cannot start in plexd's distroless image.
func judgeBuild(t *TargetsFile, c gateCandidate, goos string) gateResult {
	if t == nil {
		return gateFail("targets.json not measured")
	}
	var fails []string
	for _, target := range releaseTargets {
		if target.goos != goos {
			continue
		}
		name := target.String()
		r := gateTargetRow(t, c.Library, c.Variant, target.goos, target.goarch)
		switch {
		case r == nil:
			fails = append(fails, name+" not measured")
		case !r.Built:
			fails = append(fails, name+" not built")
		case r.PTInterp != nil && *r.PTInterp:
			fails = append(fails, name+" has PT_INTERP")
		}
	}
	return gateFrom(fails)
}

// judgeLicence is gate 2: go.264 is measured as a reference and can never
// be chosen.
func judgeLicence(c gateCandidate) gateResult {
	if c.Class == ClassReference {
		return gateFail("reference only")
	}
	return gatePass
}

// judgePlainBuild is gate 3: the figures gate 5 reads come from a plain go
// build. A simd row stands beside a plain one and never replaces it.
func judgePlainBuild(leg *LegFile, legName, id string) gateResult {
	if leg == nil {
		return gateFail(legName + " not measured")
	}
	var fails []string
	for _, scene := range gateCostScenes {
		if plainEncodeRow(leg, id, scene) != nil {
			continue
		}
		reason := "no row"
		for _, r := range leg.Encode {
			if r.Candidate == id && r.Scene == scene {
				reason = "no plain row, " + r.Build + " only"
				break
			}
		}
		fails = append(fails, scene+": "+reason)
	}
	return gateFrom(fails)
}

// judgeCost is gate 5 on one leg: on scroll at least 15 fps at no more
// than one core and 10,000 kbit/s, on idle no more than 0.05 core, read
// from plain rows only.
func judgeCost(leg *LegFile, legName, id string, c gateCandidate) gateResult {
	if leg == nil {
		return gateFail(legName + " not measured")
	}
	var fails []string
	for _, scene := range gateCostScenes {
		r := plainEncodeRow(leg, id, scene)
		switch {
		case r == nil:
			fails = append(fails, scene+": no plain row")
			continue
		case r.Unavailable != "":
			fails = append(fails, scene+": unavailable: "+r.Unavailable)
			continue
		case r.Error != "":
			fails = append(fails, scene+": error: "+r.Error)
			continue
		}
		cores, system := gateCores(r, c)
		unit := "cores"
		if system {
			unit = "system cores"
		}
		maxCores := gateIdleMaxCores
		if scene == "scroll" {
			maxCores = gateScrollMaxCores
			if r.FPS < gateScrollMinFPS {
				fails = append(fails, fmt.Sprintf("scroll: %s fps < %s", gateFigure(r.FPS, gateScrollMinFPS, cellFPS), cellFPS(gateScrollMinFPS)))
			}
			if r.KbitS > gateScrollMaxKbitS {
				fails = append(fails, fmt.Sprintf("scroll: %s kbit/s > %s", gateFigure(r.KbitS, gateScrollMaxKbitS, cellKbit), cellKbit(gateScrollMaxKbitS)))
			}
		}
		if cores > maxCores {
			fails = append(fails, fmt.Sprintf("%s: %s %s > %s", scene, gateFigure(cores, maxCores, cellCores), unit, cellCores(maxCores)))
		}
	}
	return gateFrom(fails)
}

// gateFigure formats a figure that broke its limit as the tables show it,
// or with every digit it has where the tables' precision would show the
// limit itself, so that a figure of 1.004 cores reads "1.004 cores > 1.00"
// rather than "1.00 cores > 1.00".
func gateFigure(v, limit float64, cell func(float64) string) string {
	if s := cell(v); s != cell(limit) {
		return s
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// gateCores is the CPU figure gate 5 reads. For the operating system's
// encoder it is the larger of the process's and the whole system's,
// because VideoToolbox may encode in a system service outside the lab's
// process; system is true when the system's figure is the larger.
func gateCores(r *EncodeRow, c gateCandidate) (cores float64, system bool) {
	if c.Class == ClassOS && r.SystemCPUCores != nil && *r.SystemCPUCores > r.CPUCores {
		return *r.SystemCPUCores, true
	}
	return r.CPUCores, false
}

// browserEvidence is the clean row of one browser that gates 4 and 6 read
// for a candidate on an operating system.
type browserEvidence struct {
	Browser string
	Leg     string
	Row     *BrowseRow
	// Absent says why Row is nil.
	Absent string
}

// browserEvidenceOf returns the rows of gateBrowserNames: Chrome, Edge and
// Firefox from the operating system's deciding leg, Safari from
// gateSafariLeg.
func browserEvidenceOf(in *reportInputs, id string, o reportOS) []browserEvidence {
	out := make([]browserEvidence, 0, len(gateBrowserNames))
	for _, b := range gateBrowserNames {
		e := browserEvidence{Browser: b, Leg: o.Deciding}
		if b == "safari" {
			e.Leg = gateSafariLeg
		}
		leg := in.Legs[e.Leg]
		if leg == nil {
			e.Absent = e.Leg + " not measured"
		} else if e.Row = cleanBrowseRow(leg, id, b); e.Row == nil {
			e.Absent = "no row on " + e.Leg
		}
		out = append(out, e)
	}
	return out
}

// judgeBrowsers is gate 4: every browser played the candidate on clean. A
// failing row names its error beside its outcome, because "not offered"
// is also the outcome of a candidate whose encoder could not be opened.
func judgeBrowsers(ev []browserEvidence) gateResult {
	var fails []string
	for _, e := range ev {
		switch {
		case e.Row == nil:
			fails = append(fails, e.Browser+": "+e.Absent)
		case e.Row.Outcome != outcomeOK:
			fail := e.Browser + ": " + e.Row.Outcome
			if line, _, _ := strings.Cut(e.Row.Error, "\n"); line != "" {
				fail += " (" + strings.TrimSpace(line) + ")"
			}
			fails = append(fails, fail)
		}
	}
	return gateFrom(fails)
}

// judgeLegibility is gate 6: in every browser of gate 4 and every card, at
// most 1 % of the 11-pixel characters of each colour pair are misread
// 1,000 ms after the card showed. A count that is absent fails, because a
// capture nobody could read proves nothing, and so does a card without a
// count.
func judgeLegibility(ev []browserEvidence) gateResult {
	var fails []string
	for _, e := range ev {
		if e.Row == nil {
			fails = append(fails, e.Browser+": "+e.Absent)
			continue
		}
		if len(e.Row.Misread) == 0 {
			reason := e.Browser + ": misread absent"
			if e.Row.Error != "" {
				reason += " (" + e.Row.Error + ")"
			}
			fails = append(fails, reason)
			continue
		}
		// Each pair names its worst failing card only, so that the figure
		// stays short enough to read in a table.
		for _, pair := range colorPairs {
			var seen [cardCount]bool
			var worst *Misread
			for i := range e.Row.Misread {
				m := &e.Row.Misread[i]
				if m.Size != legibilitySize || m.AtMS != legibilityAtMS || m.Pair != pair.Name {
					continue
				}
				if 0 <= m.Card && m.Card < cardCount {
					seen[m.Card] = true
				}
				if m.Of > 0 && m.Count*100 <= m.Of*gateMisreadMaxPercent {
					continue
				}
				if worst == nil || m.Count > worst.Count {
					worst = m
				}
			}
			if !slices.Contains(seen[:], true) {
				fails = append(fails, fmt.Sprintf("%s: %s not captured", e.Browser, pair.Name))
				continue
			}
			for card, ok := range seen {
				if !ok {
					fails = append(fails, fmt.Sprintf("%s: %s card %d not captured", e.Browser, pair.Name, card))
				}
			}
			if worst != nil {
				fails = append(fails, fmt.Sprintf("%s: %d/%d misread, %s, card %d", e.Browser, worst.Count, worst.Of, pair.Name, worst.Card))
			}
		}
	}
	return gateFrom(fails)
}

// gateTargetRow returns the targets row of one library variant on one
// target, or nil.
func gateTargetRow(t *TargetsFile, library, variant, goos, goarch string) *TargetRow {
	for i := range t.Targets {
		r := &t.Targets[i]
		if r.Library == library && r.Variant == variant && r.GOOS == goos && r.GOARCH == goarch {
			return r
		}
	}
	return nil
}

// plainEncodeRow returns the plain-build row of a candidate on a scene, or
// nil.
func plainEncodeRow(leg *LegFile, id, scene string) *EncodeRow {
	if leg == nil {
		return nil
	}
	for i := range leg.Encode {
		r := &leg.Encode[i]
		if r.Candidate == id && r.Scene == scene && r.Build == variantPlain {
			return r
		}
	}
	return nil
}

// cleanBrowseRow returns a candidate's row on condition clean in one
// browser, or nil.
func cleanBrowseRow(leg *LegFile, id, browser string) *BrowseRow {
	for i := range leg.Browse {
		r := &leg.Browse[i]
		if r.Candidate == id && r.Condition == conditionClean && r.Browser == browser {
			return r
		}
	}
	return nil
}
