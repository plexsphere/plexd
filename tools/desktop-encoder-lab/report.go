package main

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

func init() {
	commands["report"] = runReport
}

// reportTables are the tables report generates, each between the marker
// pair <!-- lab:<name>:begin --> and <!-- lab:<name>:end --> of the page.
var reportTables = []string{"targets", "cost", "browsers", "capabilities", "legibility", "gates", "decision"}

// reportLegs are the legs of the measure job, in the order the tables
// show them: per operating system the deciding leg, then the other.
var reportLegs = func() []string {
	var legs []string
	for _, o := range reportOSes {
		legs = append(legs, o.Deciding, o.Other)
	}
	return legs
}()

// reportCropDir is the directory beside the page that holds the crops.
const reportCropDir = "encoder-crops"

// notMeasured fills the cells of a result file that is missing.
const notMeasured = "not measured"

// reportLibraryOrder and reportVariantOrder order the targets table.
var (
	reportLibraryOrder = []string{libGovpx, libGo264, libHWMediaCodec, libPurego, libJPEG, libPNG, libNativeWebP}
	reportVariantOrder = []string{variantPlain, variantNoHWAccel, variantSIMD}
)

func runReport(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("report", flag.ContinueOnError)
	flags.SetOutput(stderr)
	resultsDir := flags.String("results", "", "directory of targets.json and the six leg files")
	page := flags.String("page", "", "the decision page whose marked tables report rewrites")
	check := flags.Bool("check", false, "write nothing, and exit 1 when the page or a crop differs from the results")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *resultsDir == "" || *page == "" || flags.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: lab report -results <dir> -page <file> [-check]")
		return 2
	}
	if err := reportPage(*resultsDir, *page, *check, stderr); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

// reportPage renders the tables and crops from the results and writes
// them, or with check compares them with what is on disk and names every
// difference on stderr.
func reportPage(resultsDir, page string, check bool, stderr io.Writer) error {
	in, err := loadReportInputs(resultsDir)
	if err != nil {
		return err
	}
	crops, err := reportCrops(in)
	if err != nil {
		return err
	}
	tables := renderTables(in)
	old, err := os.ReadFile(page)
	if err != nil {
		return fmt.Errorf("report: %w", err)
	}
	cropDir := filepath.Join(filepath.Dir(page), reportCropDir)

	if check {
		diffs, err := pageDifferences(page, old, tables)
		if err != nil {
			return err
		}
		cropDiffs, err := cropDifferences(cropDir, crops)
		if err != nil {
			return err
		}
		diffs = append(diffs, cropDiffs...)
		for _, d := range diffs {
			fmt.Fprintln(stderr, d)
		}
		if len(diffs) > 0 {
			return fmt.Errorf("report: %d differences from the results in %s; run report without -check to rewrite them", len(diffs), resultsDir)
		}
		fmt.Fprintf(stderr, "report: %s and %s match the results in %s\n", page, cropDir, resultsDir)
		return nil
	}

	// Every marker pair is found before anything is written, so a page
	// that lacks one is left as it was.
	updated, err := rewritePage(old, tables)
	if err != nil {
		return fmt.Errorf("report: %s: %w", page, err)
	}
	if err := writeCrops(cropDir, crops); err != nil {
		return err
	}
	if err := os.WriteFile(page, updated, 0o644); err != nil {
		return fmt.Errorf("report: %w", err)
	}
	fmt.Fprintf(stderr, "report: wrote %d tables to %s and %d crops to %s\n", len(reportTables), page, len(crops), cropDir)
	return nil
}

// reportInputs are the result files report reads. A missing file is nil.
type reportInputs struct {
	Dir     string
	Targets *TargetsFile
	Legs    map[string]*LegFile
	// Candidates are the candidate IDs the leg files name, in
	// candidateOrder.
	Candidates []string
}

// loadReportInputs reads targets.json and the leg files of dir.
func loadReportInputs(dir string) (*reportInputs, error) {
	in := &reportInputs{Dir: dir, Legs: map[string]*LegFile{}}
	t, err := readResultFile[TargetsFile](filepath.Join(dir, "targets.json"))
	if err != nil {
		return nil, fmt.Errorf("report: %w", err)
	}
	in.Targets = t
	found := t != nil
	seen := map[string]bool{}
	for _, leg := range reportLegs {
		path := filepath.Join(dir, leg+".json")
		f, err := readResultFile[LegFile](path)
		if err != nil {
			return nil, fmt.Errorf("report: %w", err)
		}
		if f == nil {
			continue
		}
		found = true
		in.Legs[leg] = f
		ids := make([]string, 0, len(f.Encode)+len(f.Browse))
		for _, r := range f.Encode {
			ids = append(ids, r.Candidate)
		}
		for _, r := range f.Browse {
			ids = append(ids, r.Candidate)
		}
		for _, id := range ids {
			if seen[id] {
				continue
			}
			// A candidate the rule does not know would silently drop out
			// of the decision.
			if _, ok := gateCandidates[id]; !ok {
				return nil, fmt.Errorf("report: %s: unknown candidate %q", path, id)
			}
			seen[id] = true
			in.Candidates = append(in.Candidates, id)
		}
	}
	if !found {
		return nil, fmt.Errorf("report: no results in %s", dir)
	}
	slices.SortFunc(in.Candidates, func(a, b string) int {
		return cmp.Compare(rankIn(candidateOrder, a), rankIn(candidateOrder, b))
	})
	return in, nil
}

// renderTables returns the body of every table of reportTables by name.
func renderTables(in *reportInputs) map[string]string {
	decisions := decide(in)
	return map[string]string{
		"targets":      renderTargets(in),
		"cost":         renderCost(in),
		"browsers":     renderBrowsers(in),
		"capabilities": renderCapabilities(in),
		"legibility":   renderLegibility(in),
		"gates":        renderGates(in, decisions),
		"decision":     renderDecision(in, decisions),
	}
}

func renderTargets(in *reportInputs) string {
	header := []string{"Library", "Version", "Variant", "Licence", "Go directive"}
	for _, target := range releaseTargets {
		header = append(header, target.String())
	}
	t := newMDTable(header...)
	if in.Targets == nil {
		t.row(slices.Repeat([]string{notMeasured}, len(header))...)
		return t.String()
	}
	type libraryVariant struct{ library, variant string }
	var keys []libraryVariant
	for _, r := range in.Targets.Targets {
		if k := (libraryVariant{r.Library, r.Variant}); !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b libraryVariant) int {
		return cmp.Or(
			cmp.Compare(rankIn(reportLibraryOrder, a.library), rankIn(reportLibraryOrder, b.library)),
			strings.Compare(a.library, b.library),
			cmp.Compare(rankIn(reportVariantOrder, a.variant), rankIn(reportVariantOrder, b.variant)),
			strings.Compare(a.variant, b.variant),
		)
	})
	for _, k := range keys {
		var version, licence, goDirective string
		for _, r := range in.Targets.Targets {
			if r.Library == k.library && r.Variant == k.variant {
				version = cmp.Or(version, r.Version)
				licence = cmp.Or(licence, r.Licence)
				goDirective = cmp.Or(goDirective, r.GoDirective)
			}
		}
		cells := []string{"`" + k.library + "`", version, k.variant, licence, goDirective}
		for _, target := range releaseTargets {
			cells = append(cells, targetCell(gateTargetRow(in.Targets, k.library, k.variant, target.goos, target.goarch)))
		}
		t.row(cells...)
	}
	m := in.Targets.Meta
	return mdText(fmt.Sprintf("Built with %s on %s, started %s.", m.GoVersion, m.OSVersion, m.Started)) + "\n\n" + t.String()
}

func targetCell(r *TargetRow) string {
	switch {
	case r == nil:
		return notMeasured
	case !r.Built:
		return "not built: " + r.Error
	}
	cell := "built"
	if r.PTInterp != nil && *r.PTInterp {
		cell += ", PT_INTERP"
	}
	if r.SizeOverEmptyBytes != nil {
		cell += fmt.Sprintf(", %+.2f MiB", float64(*r.SizeOverEmptyBytes)/(1<<20))
	}
	return cell
}

func renderCost(in *reportInputs) string {
	runners := newMDTable("Leg", "Runner image", "Operating system", "CPU", "Go", "Started", "Notes")
	for _, leg := range reportLegs {
		f := in.Legs[leg]
		if f == nil {
			runners.row(append([]string{leg}, slices.Repeat([]string{notMeasured}, 6)...)...)
			continue
		}
		m := f.Meta
		var notes []string
		for _, k := range slices.Sorted(maps.Keys(m.Notes)) {
			notes = append(notes, k+"="+m.Notes[k])
		}
		runners.row(leg, strings.TrimSpace(m.ImageOS+" "+m.ImageVersion), m.OSVersion,
			fmt.Sprintf("%s, %d CPUs", m.CPUModel, m.CPUCount), m.GoVersion, m.Started, strings.Join(notes, ", "))
	}

	t := newMDTable("Candidate", "Scene", "Leg", "Build", "Backend", "FPS", "CPU cores", "kbit/s", "Encode p95 ms", "Peak RSS MiB")
	for _, id := range in.Candidates {
		c := gateCandidates[id]
		for _, scene := range encodeScenes {
			for _, leg := range reportLegs {
				lead := []string{"`" + id + "`", scene, leg}
				f := in.Legs[leg]
				var rows []EncodeRow
				if f != nil {
					for _, r := range f.Encode {
						if r.Candidate == id && r.Scene == scene {
							rows = append(rows, r)
						}
					}
				}
				slices.SortStableFunc(rows, func(a, b EncodeRow) int {
					return cmp.Compare(rankIn(reportVariantOrder, a.Build), rankIn(reportVariantOrder, b.Build))
				})
				if len(rows) == 0 && c.judgedOn(legGOOS(leg)) {
					t.row(append(lead, slices.Repeat([]string{reportPlaceholder(f)}, 7)...)...)
				}
				for _, r := range rows {
					t.row(append(lead, costCells(r, c)...)...)
				}
			}
		}
	}
	return runners.String() + "\n" + t.String()
}

func costCells(r EncodeRow, c gateCandidate) []string {
	hardware := ""
	if r.Hardware != nil {
		hardware = fmt.Sprintf(", HasHardware %t", *r.Hardware)
	}
	switch {
	case r.Unavailable != "":
		return []string{r.Build, "unavailable: " + r.Unavailable + hardware, "", "", "", "", ""}
	case r.Error != "":
		return []string{r.Build, "error: " + r.Error, "", "", "", "", ""}
	}
	cores, system := cellCores(r.CPUCores), r.SystemCPUCores
	// The baseline's figures are what every other row has subtracted; its
	// raw figures are what a reader wants: the cost of drawing the scene.
	if c.Class == ClassBaseline {
		cores, system = cellCores(r.RawCPUCores)+" drawing", r.RawSystemCPUCores
	}
	if system != nil {
		cores += " (system " + cellCores(*system) + ")"
	}
	return []string{r.Build, r.Backend + hardware, cellFPS(r.FPS), cores, cellKbit(r.KbitS), cellMS(r.EncodeMSP95), cellMiB(r.PeakRSSBytes)}
}

// browseRowsOf returns a candidate's rows on one condition, in the order
// of gateBrowserNames.
func browseRowsOf(f *LegFile, id, condition string) []BrowseRow {
	if f == nil {
		return nil
	}
	var rows []BrowseRow
	for _, r := range f.Browse {
		if r.Candidate == id && r.Condition == condition {
			rows = append(rows, r)
		}
	}
	slices.SortStableFunc(rows, func(a, b BrowseRow) int { return reportCompareBrowsers(a.Browser, b.Browser) })
	return rows
}

// browsedOn reports whether the browse tables show a placeholder when a
// candidate has no row on an operating system's deciding leg.
func browsedOn(c gateCandidate, goos string) bool {
	return c.Class != ClassBaseline && c.judgedOn(goos)
}

// reportPlaceholder fills the cells of a candidate that has no row on a
// leg.
func reportPlaceholder(f *LegFile) string {
	if f == nil {
		return notMeasured
	}
	return "no row"
}

// reportCompareBrowsers orders browsers as gateBrowserNames does, others
// after them by name.
func reportCompareBrowsers(a, b string) int {
	return cmp.Or(cmp.Compare(rankIn(gateBrowserNames, a), rankIn(gateBrowserNames, b)), strings.Compare(a, b))
}

func renderBrowsers(in *reportInputs) string {
	t := newMDTable("Candidate", "Condition", "Leg", "Browser", "Outcome", "First picture ms", "FPS", "Latency p50 / p95 ms", "Freezes", "Decoder")
	for _, id := range in.Candidates {
		c := gateCandidates[id]
		for _, condition := range []string{conditionClean, conditionImpaired} {
			for _, o := range reportOSes {
				lead := []string{"`" + id + "`", condition, o.Deciding}
				f := in.Legs[o.Deciding]
				rows := browseRowsOf(f, id, condition)
				if len(rows) == 0 && browsedOn(c, o.GOOS) {
					t.row(append(lead, slices.Repeat([]string{reportPlaceholder(f)}, 7)...)...)
				}
				for _, r := range rows {
					outcome := r.Outcome
					if r.Error != "" {
						outcome += " (" + r.Error + ")"
					}
					latency := ""
					if r.LatencyMSP50 != nil || r.LatencyMSP95 != nil {
						latency = cellOptFloat(r.LatencyMSP50, cellMS) + " / " + cellOptFloat(r.LatencyMSP95, cellMS)
					}
					decoder := r.Decoder
					if r.PowerEfficient != nil && *r.PowerEfficient {
						decoder += ", power efficient"
					}
					t.row(append(lead, r.Browser, outcome, cellOptFloat(r.FirstPictureMS, cellMS), cellOptFloat(r.FPS, cellFPS), latency, cellOptInt(r.Freezes), decoder)...)
				}
			}
		}
	}
	return t.String()
}

func renderCapabilities(in *reportInputs) string {
	t := newMDTable("Leg", "Browser", "Version", "Video codecs")
	for _, o := range reportOSes {
		f := in.Legs[o.Deciding]
		var caps []CapabilityRow
		if f != nil {
			caps = slices.Clone(f.Capabilities)
		}
		slices.SortStableFunc(caps, func(a, b CapabilityRow) int { return reportCompareBrowsers(a.Browser, b.Browser) })
		if len(caps) == 0 {
			t.row(append([]string{o.Deciding}, slices.Repeat([]string{reportPlaceholder(f)}, 3)...)...)
		}
		for _, c := range caps {
			var codecs []string
			for _, codec := range c.Codecs {
				s := codec.MimeType
				if codec.SDPFmtpLine != "" {
					s += " `" + codec.SDPFmtpLine + "`"
				}
				if !slices.Contains(codecs, s) {
					codecs = append(codecs, s)
				}
			}
			t.row(o.Deciding, c.Browser, c.BrowserVersion, strings.Join(codecs, ", "))
		}
	}
	return t.String()
}

func renderLegibility(in *reportInputs) string {
	var pairs []string
	for _, p := range colorPairs {
		pairs = append(pairs, p.Name)
	}
	block := cardBlocks(0)[0]
	lead := fmt.Sprintf("Worst count of misread characters of the %d of a block, over the cards captured on condition clean, per colour pair in the order %s; a dash is a pair not captured.",
		block.Cols*block.Rows, strings.Join(pairs, ", "))

	header := []string{"Candidate", "Leg", "Browser", "At ms"}
	for _, size := range textSizes {
		header = append(header, fmt.Sprintf("%d px", size))
	}
	t := newMDTable(header...)
	for _, id := range in.Candidates {
		c := gateCandidates[id]
		for _, o := range reportOSes {
			f := in.Legs[o.Deciding]
			rows := browseRowsOf(f, id, conditionClean)
			if len(rows) == 0 && browsedOn(c, o.GOOS) {
				t.row(append([]string{"`" + id + "`", o.Deciding}, slices.Repeat([]string{reportPlaceholder(f)}, len(header)-2)...)...)
			}
			for _, r := range rows {
				if len(r.Misread) == 0 {
					t.row(append([]string{"`" + id + "`", o.Deciding, r.Browser, ""}, slices.Repeat([]string{"absent"}, len(textSizes))...)...)
					continue
				}
				for _, at := range browseCaptureTimes {
					cells := []string{"`" + id + "`", o.Deciding, r.Browser, strconv.Itoa(at)}
					for _, size := range textSizes {
						cells = append(cells, legibilityCell(r.Misread, at, size))
					}
					t.row(cells...)
				}
			}
		}
	}
	return mdText(lead) + "\n\n" + t.String()
}

// legibilityCell returns the highest count of each colour pair at one
// capture time and size, over all cards, in the order of colorPairs.
func legibilityCell(misread []Misread, at, size int) string {
	counts := make([]string, 0, len(colorPairs))
	for _, p := range colorPairs {
		worst := -1
		for _, m := range misread {
			if m.AtMS == at && m.Size == size && m.Pair == p.Name {
				worst = max(worst, m.Count)
			}
		}
		if worst < 0 {
			counts = append(counts, "-")
		} else {
			counts = append(counts, strconv.Itoa(worst))
		}
	}
	return strings.Join(counts, " / ")
}

func renderGates(in *reportInputs, decisions []osDecision) string {
	header := []string{"OS", "Candidate"}
	for i, name := range gateNames {
		header = append(header, fmt.Sprintf("%d %s", i+1, name))
	}
	t := newMDTable(header...)
	var notes []string
	for _, id := range in.Candidates {
		c := gateCandidates[id]
		if c.Class == ClassBaseline || len(c.GOOS) == 0 {
			continue
		}
		var names []string
		for _, o := range reportOSes {
			if c.judgedOn(o.GOOS) {
				names = append(names, o.Name)
			}
		}
		notes = append(notes, fmt.Sprintf("`%s` is judged on %s only.", id, strings.Join(names, " and ")))
	}
	for _, d := range decisions {
		for _, e := range d.Evaluations {
			cells := []string{d.OS.Name, "`" + e.Candidate + "`"}
			for _, g := range e.Gates {
				if g.Pass {
					cells = append(cells, "pass")
				} else {
					cells = append(cells, "fail: "+g.Figure)
				}
			}
			t.row(cells...)
			if gateCandidates[e.Candidate].Class == ClassOS && d.OS.Deciding != gateSafariLeg {
				notes = append(notes, safariNote(e.Candidate, d.OS)+".")
			}
		}
	}
	out := t.String()
	for _, n := range notes {
		out += "\n" + mdText(n) + "\n"
	}
	return out
}

func renderDecision(in *reportInputs, decisions []osDecision) string {
	t := newMDTable("OS", "Encoder", "Library or interface", "Carried by", "Browser decodes", "Fallback", "Note")
	for _, d := range decisions {
		if d.Choice == "" {
			var fails []string
			for _, e := range d.Evaluations {
				g, _ := e.firstFailure()
				fails = append(fails, fmt.Sprintf("`%s`: gate %d %s (%s)", e.Candidate, g+1, gateNames[g], e.Gates[g].Figure))
			}
			t.row(d.OS.Name, "no candidate qualifies", "", "", "", "", strings.Join(fails, "; "))
			continue
		}
		c := gateCandidates[d.Choice]
		library := "`" + c.Library + "`"
		if v := reportLibraryVersion(in.Targets, c); v != "" {
			library += " " + v
		}
		if c.Class == ClassOS {
			library = d.OS.SystemEncoder + " through " + library
		}
		fallback := "none qualifies"
		if d.Fallback != "" {
			fallback = "`" + d.Fallback + "`, " + browserDecodes(gateCandidates[d.Fallback])
		}
		t.row(d.OS.Name, "`"+d.Choice+"`", library, carriedBy(c), browserDecodes(c), fallback, strings.Join(d.Notes, "; "))
	}
	return t.String()
}

// reportLibraryVersion returns the version targets recorded for a
// candidate's library, or "" when none is recorded.
func reportLibraryVersion(t *TargetsFile, c gateCandidate) string {
	if t == nil {
		return ""
	}
	for _, r := range t.Targets {
		if r.Library == c.Library && r.Variant == c.Variant && r.Version != "" {
			return r.Version
		}
	}
	return ""
}

func carriedBy(c gateCandidate) string {
	if c.Video != nil {
		return "video track"
	}
	return "`picture` channel"
}

// browserDecodes names what the browser decodes: the codec and its fmtp
// line, or the image format of the tiles.
func browserDecodes(c gateCandidate) string {
	if c.Video == nil {
		return "image/" + c.Tile
	}
	if c.Video.Fmtp == "" {
		return c.Video.MimeType
	}
	return c.Video.MimeType + " `" + c.Video.Fmtp + "`"
}

// reportCrops returns the crops report writes, by file name: for each
// operating system and candidate, the crop_png of the candidate's Chrome
// row on condition clean on the deciding leg, decoded.
func reportCrops(in *reportInputs) (map[string][]byte, error) {
	crops := map[string][]byte{}
	for _, o := range reportOSes {
		f := in.Legs[o.Deciding]
		if f == nil {
			continue
		}
		for _, id := range in.Candidates {
			r := cleanBrowseRow(f, id, "chrome")
			if r == nil || r.CropPNG == "" {
				continue
			}
			data, err := base64.StdEncoding.DecodeString(r.CropPNG)
			if err != nil {
				return nil, fmt.Errorf("report: %s: crop_png of %s in chrome: %w", filepath.Join(in.Dir, o.Deciding+".json"), id, err)
			}
			crops[o.GOOS+"-"+id+".png"] = data
		}
	}
	return crops, nil
}

// markedRegion returns the offsets of the text between the marker pair of
// a table: from the line after its begin marker to the start of its end
// marker's line.
func markedRegion(page []byte, name string) (start, end int, err error) {
	begin, stop := "<!-- lab:"+name+":begin -->", "<!-- lab:"+name+":end -->"
	start, end = -1, -1
	for off := 0; off < len(page) && end < 0; {
		line, next := page[off:], len(page)
		if i := bytes.IndexByte(line, '\n'); i >= 0 {
			line, next = line[:i], off+i+1
		}
		switch {
		case start < 0 && string(line) == begin:
			start = next
		case start >= 0 && string(line) == stop:
			end = off
		}
		off = next
	}
	if start < 0 || end < 0 {
		return 0, 0, fmt.Errorf("marker pair %s and %s not found", begin, stop)
	}
	return start, end, nil
}

// regionText is what report writes between a marker pair: the table's
// body set off by blank lines, so Markdown reads it as a block of its own.
func regionText(body string) string {
	return "\n" + body + "\n"
}

// rewritePage replaces the text between every marker pair with its table.
func rewritePage(page []byte, tables map[string]string) ([]byte, error) {
	out := page
	for _, name := range reportTables {
		start, end, err := markedRegion(out, name)
		if err != nil {
			return nil, err
		}
		out = slices.Concat(out[:start], []byte(regionText(tables[name])), out[end:])
	}
	return out, nil
}

// pageDifferences names every table whose text in the page differs from
// what report would write.
func pageDifferences(path string, page []byte, tables map[string]string) ([]string, error) {
	var diffs []string
	for _, name := range reportTables {
		start, end, err := markedRegion(page, name)
		if err != nil {
			return nil, fmt.Errorf("report: %s: %w", path, err)
		}
		if string(page[start:end]) != regionText(tables[name]) {
			diffs = append(diffs, fmt.Sprintf("report: %s: table %s differs from the results", path, name))
		}
	}
	return diffs, nil
}

// cropDifferences names every crop that is missing or differs, and every
// file in dir report would not write.
func cropDifferences(dir string, crops map[string][]byte) ([]string, error) {
	var diffs []string
	for _, name := range slices.Sorted(maps.Keys(crops)) {
		path := filepath.Join(dir, name)
		data, err := os.ReadFile(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			diffs = append(diffs, fmt.Sprintf("report: %s: missing", path))
		case err != nil:
			return nil, fmt.Errorf("report: %w", err)
		case !bytes.Equal(data, crops[name]):
			diffs = append(diffs, fmt.Sprintf("report: %s: differs from the results", path))
		}
	}
	stale, err := staleCrops(dir, crops)
	if err != nil {
		return nil, err
	}
	for _, name := range stale {
		diffs = append(diffs, fmt.Sprintf("report: %s: not written by report", filepath.Join(dir, name)))
	}
	return diffs, nil
}

// staleCrops returns the names of the entries of dir that are not crops,
// in name order.
func staleCrops(dir string, crops map[string][]byte) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("report: %w", err)
	}
	var stale []string
	for _, e := range entries {
		if _, ok := crops[e.Name()]; !ok {
			stale = append(stale, e.Name())
		}
	}
	return stale, nil
}

// writeCrops writes every crop into dir and removes what else is there.
func writeCrops(dir string, crops map[string][]byte) error {
	stale, err := staleCrops(dir, crops)
	if err != nil {
		return err
	}
	if len(crops) > 0 {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("report: %w", err)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(crops)) {
		if err := os.WriteFile(filepath.Join(dir, name), crops[name], 0o644); err != nil {
			return fmt.Errorf("report: %w", err)
		}
	}
	for _, name := range stale {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			return fmt.Errorf("report: %w", err)
		}
	}
	return nil
}

// mdTable writes a Markdown table.
type mdTable struct {
	b strings.Builder
}

func newMDTable(header ...string) *mdTable {
	t := &mdTable{}
	t.row(header...)
	t.b.WriteString("|" + strings.Repeat("---|", len(header)) + "\n")
	return t
}

func (t *mdTable) row(cells ...string) {
	t.b.WriteString("|")
	for _, c := range cells {
		if c == "" {
			t.b.WriteString(" |")
			continue
		}
		t.b.WriteString(" " + mdText(c) + " |")
	}
	t.b.WriteString("\n")
}

func (t *mdTable) String() string { return t.b.String() }

var mdReplacer = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "|", `\|`)

// mdText escapes text from a result file, an error text above all, so that
// it cannot end a table cell, open raw HTML or open a Vue interpolation,
// which VitePress would try to compile. A "<" that cannot open a tag is
// kept, so that a figure such as "12.0 fps < 15.0" reads as it is.
func mdText(s string) string {
	s = mdReplacer.Replace(s)
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '<' && i+1 < len(s) && opensTag(s[i+1]) {
			b.WriteString("&lt;")
			continue
		}
		b.WriteByte(s[i])
	}
	s = b.String()
	for strings.Contains(s, "{{") {
		s = strings.ReplaceAll(s, "{{", "{ {")
	}
	return s
}

// opensTag reports whether c after a "<" starts an HTML tag, comment,
// declaration or processing instruction in Markdown.
func opensTag(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c == '/' || c == '!' || c == '?'
}

// legGOOS returns the operating system of a leg such as linux-amd64.
func legGOOS(leg string) string {
	goos, _, _ := strings.Cut(leg, "-")
	return goos
}

func cellFPS(v float64) string   { return strconv.FormatFloat(v, 'f', 1, 64) }
func cellCores(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) }
func cellKbit(v float64) string  { return strconv.FormatFloat(v, 'f', 0, 64) }
func cellMS(v float64) string    { return strconv.FormatFloat(v, 'f', 1, 64) }
func cellMiB(b int64) string     { return strconv.FormatFloat(float64(b)/(1<<20), 'f', 1, 64) }

func cellOptFloat(v *float64, format func(float64) string) string {
	if v == nil {
		return ""
	}
	return format(*v)
}

func cellOptInt(v *int) string {
	if v == nil {
		return ""
	}
	return strconv.Itoa(*v)
}
