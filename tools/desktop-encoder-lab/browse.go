package main

// browse measures how each candidate arrives in the browsers of the
// operating system it runs on (boundary 6 of plexsphere/plexd#288). The lab
// is the offerer, as the Node is in the agent contract: per browser,
// candidate and condition it opens a WebRTC peer connection to a page the
// browser loaded from the lab, streams the card and scroll scenes, and turns
// what the page reports into one row.
//
// The lab and the page speak JSON over HTTP on 127.0.0.1 and a port the
// kernel picks. The page's URL carries its session, s, and every request
// repeats it; a request about a run also names the run, run. A request of a
// session or run that is no longer current gets 410 Gone, which stops the
// page. A long poll that has nothing to say after browseLongPoll answers
// {"again": true}, and the page asks again.
//
//	GET  /?s=S               the page, which loads /lab.js
//	GET  /lab.js             the page's script
//	POST /capabilities?s=S   the page's first call: {"user_agent": ...,
//	                         "codecs": [{"mime_type", "clock_rate",
//	                         "sdp_fmtp_line"}]} from
//	                         RTCRtpReceiver.getCapabilities('video')
//	GET  /next?s=S           long poll for the next run, answered once the
//	                         lab's ICE gathering finished: {"run": R,
//	                         "kind": "video" or "tiles", "width", "height",
//	                         "offer": {"type": "offer", "sdp": ...}}; or
//	                         {"done": true} when the browser has no run left
//	POST /answer?s=S&run=R   the answer once the page's ICE gathering
//	                         finished: {"type": "answer", "sdp": ...}, or
//	                         {"error": ...} when the page could not answer
//	GET  /wait?s=S&run=R     long poll: {"end": true} after the lab sent the
//	                         last frame and a grace, or {"abort": ...} when
//	                         the run ended without a stream
//	POST /capture?s=S&run=R&card=K&at=MS
//	                         the canvas as image/png, 200 and 1,000 ms after
//	                         card K first showed
//	POST /end?s=S&run=R      after the captures: {"frames": [[frame,
//	                         unix_ms], ...] for every picture shown, "stats":
//	                         {the receiver's getStats() values}, "errors":
//	                         [...]}
//
// One browser process serves all runs of its browser, one after the other.
// A run whose page posts no end within -end-timeout kills the process, and
// a fresh one, with a fresh profile, serves the next run.

import (
	"bytes"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"image"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/interceptor"
	"github.com/pion/logging"
	"github.com/pion/rtcp"
	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media"
)

func init() {
	commands["browse"] = runBrowse
}

//go:embed web/index.html web/lab.js
var webFiles embed.FS

// The impaired condition: every datagram of the lab's UDP socket, in both
// directions, waits browseImpairDelay, and browseImpairLoss of them are
// dropped, from a PCG generator seeded with browseImpairSeed.
const (
	browseImpairDelay = 50 * time.Millisecond
	browseImpairLoss  = 0.02
	browseImpairSeed  = 288
)

// The stream: the cards, cardFrames frames each, and then the scroll scene,
// whose strip carries browseScrollCard as its card number so that its frame
// numbers continue those of the cards.
const (
	browseCardPhase  = cardCount * cardFrames
	browseScrollCard = 255
)

// browseCaptureTimes are the times after a card first showed at which the
// page posts its canvas.
var browseCaptureTimes = []int{200, legibilityAtMS}

const (
	// browseGrace is how long the lab waits after its last frame before it
	// tells the page that the stream is over, so the last frames arrive.
	browseGrace = time.Second
	// browseDrainMax bounds the wait for the picture channel's buffer to
	// empty before the grace starts.
	browseDrainMax = 5 * time.Second
	// browseTileBuffer is the most the picture channel may hold unsent
	// before the lab sends the next frame; a frame that becomes due
	// meanwhile replaces the one that waits, as on a slow path.
	browseTileBuffer = 1 << 20
	// browseLongPoll is how long a long poll waits before it answers
	// {"again": true}, below every browser's request timeout.
	browseLongPoll = 20 * time.Second
	// browseGatherMax bounds the lab's own ICE gathering, which with host
	// candidates only takes milliseconds.
	browseGatherMax = 30 * time.Second
)

// browseConditionNames are the conditions, in the order rows are written.
var browseConditionNames = []string{conditionClean, conditionImpaired}

// browserNames are the browsers browse knows, in the order it runs them.
var browserNames = []string{"chrome", "edge", "firefox", "safari"}

// defaultBrowsers are the browsers browse requires when -browsers is not
// given: Chrome, Edge and Firefox everywhere, and Safari on macOS.
func defaultBrowsers() []string {
	if runtime.GOOS == "darwin" {
		return []string{"chrome", "edge", "firefox", "safari"}
	}
	return []string{"chrome", "edge", "firefox"}
}

// defaultBrowserPath is a browser's binary when its flag is not given: the
// vendor's install path on macOS and Windows, a name on PATH elsewhere.
func defaultBrowserPath(name string) string {
	switch runtime.GOOS {
	case "darwin":
		return map[string]string{
			"chrome":  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"edge":    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"firefox": "/Applications/Firefox.app/Contents/MacOS/firefox",
		}[name]
	case "windows":
		return map[string]string{
			"chrome":  `C:\Program Files\Google\Chrome\Application\chrome.exe`,
			"edge":    `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
			"firefox": `C:\Program Files\Mozilla Firefox\firefox.exe`,
		}[name]
	}
	return map[string]string{"chrome": "google-chrome", "edge": "microsoft-edge", "firefox": "firefox"}[name]
}

// browseConfig is what the flags of browse ask for.
type browseConfig struct {
	out           string
	captures      string
	browsers      []browserSpec
	candidates    []Spec
	conditions    []string
	iceTimeout    time.Duration
	endTimeout    time.Duration
	scrollSeconds int
}

// totalFrames is the number of frames of one stream.
func (c *browseConfig) totalFrames() int { return browseCardPhase + c.scrollSeconds*frameRate }

func runBrowse(args []string, _, stderr io.Writer) int {
	fs := flag.NewFlagSet("browse", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "the leg file to add the browser rows to; encode's rows in it are kept")
	captures := fs.String("captures", "", "the directory the page's captures are written to")
	paths := map[string]*string{}
	for _, name := range []string{"chrome", "edge", "firefox"} {
		paths[name] = fs.String(name, defaultBrowserPath(name), "the "+name+" binary")
	}
	paths["safari"] = fs.String("safaridriver", "/usr/bin/safaridriver", "the safaridriver binary, which starts Safari on darwin")
	browserList := fs.String("browsers", strings.Join(defaultBrowsers(), ","), "comma-separated browsers to run, all of them required")
	iceTimeout := fs.Duration("ice-timeout", 15*time.Second, "time from the answer to a connected peer connection before a run is no connection")
	endTimeout := fs.Duration("end-timeout", 120*time.Second, "time from handing out the offer to the page's end before a run is timeout")
	scrollSeconds := fs.Int("scroll-seconds", 6, "seconds of the scroll scene after the 9 s of cards")
	candidateList := fs.String("candidates", "", "comma-separated candidate IDs to run; empty runs all")
	conditionList := fs.String("conditions", "", "comma-separated conditions, clean and impaired; empty runs both")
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
		fmt.Fprintf(stderr, "browse: "+format+"\n", a...)
		return 2
	}
	switch {
	case fs.NArg() > 0:
		return usage("unexpected argument %q", fs.Arg(0))
	case *out == "":
		return usage("-out is required")
	case *captures == "":
		return usage("-captures is required")
	case *iceTimeout <= 0:
		return usage("-ice-timeout is %v, want more than 0", *iceTimeout)
	case *endTimeout <= 0:
		return usage("-end-timeout is %v, want more than 0", *endTimeout)
	case *scrollSeconds < 0:
		return usage("-scroll-seconds is %d, want 0 or more", *scrollSeconds)
	}
	cfg := browseConfig{
		out:           *out,
		captures:      *captures,
		iceTimeout:    *iceTimeout,
		endTimeout:    *endTimeout,
		scrollSeconds: *scrollSeconds,
	}

	names := commaList(*browserList)
	if len(names) == 0 {
		return usage("-browsers names no browser")
	}
	for _, name := range names {
		switch {
		case !slices.Contains(browserNames, name):
			return usage("-browsers: %q is not one of %s", name, strings.Join(browserNames, ", "))
		case name == "safari" && runtime.GOOS != "darwin":
			return usage("-browsers: safari runs on darwin only")
		}
	}
	all := browseCandidates()
	if ids := commaList(*candidateList); len(ids) > 0 {
		for _, id := range ids {
			if _, ok := specByID(id); !ok {
				return usage("-candidates: unknown candidate %q", id)
			}
			if !slices.ContainsFunc(all, func(s Spec) bool { return s.ID == id }) {
				return usage("-candidates: %s sends nothing to a browser", id)
			}
		}
		all = slices.DeleteFunc(all, func(s Spec) bool { return !slices.Contains(ids, s.ID) })
	}
	cfg.candidates = all
	cfg.conditions = browseConditionNames
	if conds := commaList(*conditionList); len(conds) > 0 {
		for _, c := range conds {
			if !slices.Contains(browseConditionNames, c) {
				return usage("-conditions: %q is not one of %s", c, strings.Join(browseConditionNames, ", "))
			}
		}
		cfg.conditions = slices.DeleteFunc(slices.Clone(browseConditionNames), func(c string) bool { return !slices.Contains(conds, c) })
	}
	fresh, err := collectMeta(notes)
	if err != nil {
		return usage("%v", err)
	}

	// A required browser that is missing fails the command before anything
	// starts: a silent gap would let a candidate qualify unseen.
	for _, name := range browserNames {
		if !slices.Contains(names, name) {
			continue
		}
		path, err := exec.LookPath(*paths[name])
		if err != nil {
			fmt.Fprintf(stderr, "browse: %s: executable not found at %s\n", name, *paths[name])
			return 1
		}
		cfg.browsers = append(cfg.browsers, browserSpec{Name: name, Path: path})
	}

	leg, err := readResultFile[LegFile](cfg.out)
	if err != nil {
		fmt.Fprintf(stderr, "browse: %v\n", err)
		return 1
	}
	if leg == nil {
		leg = &LegFile{Schema: resultSchema, Meta: fresh}
	} else {
		for k, v := range fresh.Notes {
			if leg.Meta.Notes == nil {
				leg.Meta.Notes = map[string]string{}
			}
			leg.Meta.Notes[k] = v
		}
	}
	leg.Capabilities, leg.Browse = nil, nil
	if err := os.MkdirAll(cfg.captures, 0o755); err != nil {
		fmt.Fprintf(stderr, "browse: %v\n", err)
		return 1
	}
	if err := browse(&cfg, leg, stderr); err != nil {
		fmt.Fprintf(stderr, "browse: %v\n", err)
		return 1
	}
	return 0
}

// browseCandidates are the candidates browse sends: every registered one
// but the baseline, which sends nothing, and the test candidates, which
// exit or block on purpose.
func browseCandidates() []Spec {
	return slices.DeleteFunc(specs(), func(s Spec) bool {
		return s.Class == ClassBaseline || strings.HasPrefix(s.ID, "test-")
	})
}

// browse runs every browser of cfg and writes leg after every row, so that
// a leg cut short keeps what it measured. A browser that fails to start or
// to load the page fails the command once the other browsers have run.
func browse(cfg *browseConfig, leg *LegFile, stderr io.Writer) error {
	pionLog, err := os.Create(filepath.Join(cfg.captures, "pion.log"))
	if err != nil {
		return err
	}
	defer pionLog.Close()
	logs := &logging.DefaultLoggerFactory{Writer: pionLog, DefaultLogLevel: logging.LogLevelWarn}

	srv, err := startLabServer()
	if err != nil {
		return err
	}
	defer srv.close()

	write := func() error {
		if err := writeJSON(cfg.out, leg); err != nil {
			return fmt.Errorf("write %s: %w", cfg.out, err)
		}
		return nil
	}
	var failed []string
	for _, b := range cfg.browsers {
		br := &browserRunner{cfg: cfg, spec: b, srv: srv, logs: logs, stderr: stderr}
		err := br.runAll(func(row BrowseRow) error {
			leg.Browse = append(leg.Browse, row)
			fmt.Fprintln(stderr, browseLogLine(row))
			return write()
		}, func(c CapabilityRow) error {
			leg.Capabilities = append(leg.Capabilities, c)
			if leg.Meta.Browsers == nil {
				leg.Meta.Browsers = map[string]string{}
			}
			leg.Meta.Browsers[c.Browser] = c.BrowserVersion
			return write()
		})
		if err != nil {
			fmt.Fprintf(stderr, "browse: %s: %v\n", b.Name, err)
			failed = append(failed, b.Name)
		}
	}
	if err := write(); err != nil {
		return err
	}
	if len(failed) > 0 {
		return fmt.Errorf("%s did not complete its runs", strings.Join(failed, ", "))
	}
	return nil
}

// browseLogLine is the line browse writes to stderr when a run finished.
func browseLogLine(r BrowseRow) string {
	line := fmt.Sprintf("browse: %s %s %s: %s", r.Browser, r.Candidate, r.Condition, r.Outcome)
	if r.Outcome == outcomeOK {
		opt := func(v *float64, prec int) string {
			if v == nil {
				return "-"
			}
			return strconv.FormatFloat(*v, 'f', prec, 64)
		}
		line += fmt.Sprintf(", first picture %s ms, %s fps, latency p50 %s ms", opt(r.FirstPictureMS, 0), opt(r.FPS, 1), opt(r.LatencyMSP50, 0))
		if r.Error != "" {
			line += ", error: " + r.Error
		}
		return line
	}
	if r.Error != "" {
		line += ": " + r.Error
	}
	return line
}

// browserRunner runs every candidate and condition in one browser.
type browserRunner struct {
	cfg    *browseConfig
	spec   browserSpec
	srv    *labServer
	logs   logging.LoggerFactory
	stderr io.Writer

	caps    *CapabilityRow
	proc    browserProcess
	sess    *pageSession
	started int // browser processes started, which numbers their logs
}

// errBrowserGone ends a browser's runs: its page could not be reached.
var errBrowserGone = errors.New("browser gone")

// runAll runs the browser's runs and reports each row and the capability
// row as they are known.
func (br *browserRunner) runAll(row func(BrowseRow) error, caps func(CapabilityRow) error) (err error) {
	defer br.stop(true)
	if err := br.ensurePage(); err != nil {
		return err
	}
	if err := caps(*br.caps); err != nil {
		return err
	}
	for _, spec := range br.cfg.candidates {
		for _, condition := range br.cfg.conditions {
			r, err := br.run(spec, condition)
			if err != nil {
				return fmt.Errorf("%s %s: %w", spec.ID, condition, err)
			}
			if err := row(r); err != nil {
				return err
			}
		}
	}
	return nil
}

// ensurePage starts the browser with the page, unless one runs, and waits
// for the page's capabilities.
func (br *browserRunner) ensurePage() error {
	if br.sess != nil {
		return nil
	}
	br.started++
	logPath := filepath.Join(br.cfg.captures, fmt.Sprintf("%s-%d.log", br.spec.Name, br.started))
	logFile, err := os.Create(logPath)
	if err != nil {
		return err
	}
	sess := br.srv.newSession()
	proc, err := launchBrowser(br.spec, br.srv.pageURL(sess), logFile)
	if err != nil {
		br.srv.endSession(sess, false)
		logFile.Close()
		return fmt.Errorf("start %s: %w", br.spec.Path, err)
	}
	br.proc, br.sess = &loggedProcess{browserProcess: proc, log: logFile}, sess

	timer := time.NewTimer(br.cfg.endTimeout)
	defer timer.Stop()
	select {
	case c := <-sess.caps:
		if br.caps == nil {
			br.caps = &CapabilityRow{
				Browser:        br.spec.Name,
				BrowserVersion: browserVersion(br.spec.Name, c.UserAgent),
				UserAgent:      c.UserAgent,
				Codecs:         c.Codecs,
			}
		}
		return nil
	case <-timer.C:
		br.stop(false)
		return fmt.Errorf("the page posted no capabilities within %v (browser log %s)", br.cfg.endTimeout, logPath)
	}
}

// stop ends the page's session and the browser process. finished tells
// the page that no run is left; otherwise its requests get 410 Gone.
func (br *browserRunner) stop(finished bool) {
	if br.sess == nil {
		return
	}
	br.srv.endSession(br.sess, finished)
	if err := br.proc.Stop(); err != nil {
		fmt.Fprintf(br.stderr, "browse: %s: stop: %v\n", br.spec.Name, err)
	}
	br.sess, br.proc = nil, nil
}

// loggedProcess closes the browser's log once the browser is stopped.
type loggedProcess struct {
	browserProcess
	log *os.File
}

func (p *loggedProcess) Stop() error {
	err := p.browserProcess.Stop()
	if cerr := p.log.Close(); err == nil {
		err = cerr
	}
	return err
}

// run sends one candidate under one condition to the browser and returns
// its row. An error is a failure of the lab, not of the candidate.
func (br *browserRunner) run(spec Spec, condition string) (BrowseRow, error) {
	row := BrowseRow{
		Browser:        br.spec.Name,
		BrowserVersion: br.caps.BrowserVersion,
		Candidate:      spec.ID,
		Condition:      condition,
	}
	if spec.Video != nil && !offeredBy(br.caps.Codecs, *spec.Video) {
		row.Outcome = outcomeNotOffered
		return row, nil
	}
	c := spec.New()
	if err := c.Open(frameWidth, frameHeight, frameRate, encodeThreads); err != nil {
		row.Outcome = outcomeNotOffered
		row.Error = "open: " + err.Error()
		return row, nil
	}
	defer func() {
		if err := c.Close(); err != nil && row.Error == "" {
			row.Error = "close: " + err.Error()
		}
	}()
	peer, err := newLabPeer(spec, condition == conditionImpaired, br.logs)
	if err != nil {
		return row, err
	}
	defer peer.close()
	if err := br.ensurePage(); err != nil {
		return row, err
	}

	run := br.srv.newRun(br.sess, spec, peer.offer)
	defer br.srv.endRun(run)
	timeout := func(format string, a ...any) (BrowseRow, error) {
		row.Outcome = outcomeTimeout
		row.Error = fmt.Sprintf(format, a...)
		br.stop(false)
		return row, nil
	}
	notNegotiated := func(reason string) (BrowseRow, error) {
		row.Outcome = outcomeNotNegotiated
		row.Error = reason
		run.finish(waitReply{Abort: outcomeNotNegotiated + ": " + reason})
		return row, nil
	}

	handout := time.NewTimer(br.cfg.endTimeout)
	defer handout.Stop()
	select {
	case br.sess.next <- run:
	case <-handout.C:
		return timeout("the page did not fetch the offer within %v", br.cfg.endTimeout)
	}
	deadline := time.Now().Add(br.cfg.endTimeout)

	var ans pageAnswer
	select {
	case ans = <-run.answers:
	case <-time.After(time.Until(deadline)):
		return timeout("the page posted no answer within %v of the offer", br.cfg.endTimeout)
	}
	if ans.Error != "" {
		return notNegotiated("page: " + ans.Error)
	}
	answer := webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: ans.SDP}
	if reason := answerRejects(answer, spec.Video); reason != "" {
		return notNegotiated(reason)
	}
	if err := peer.pc.SetRemoteDescription(answer); err != nil {
		return notNegotiated("SetRemoteDescription: " + err.Error())
	}

	iceTimer := time.NewTimer(br.cfg.iceTimeout)
	defer iceTimer.Stop()
	endTimer := time.NewTimer(time.Until(deadline))
	defer endTimer.Stop()
	select {
	case <-peer.ready:
	case <-peer.failed:
		row.Outcome = outcomeNoConnection
		row.Error = "the peer connection failed (" + peer.state() + ")"
		run.finish(waitReply{Abort: outcomeNoConnection + ": " + row.Error})
		return row, nil
	case <-iceTimer.C:
		row.Outcome = outcomeNoConnection
		row.Error = fmt.Sprintf("not connected within %v of the answer (%s)", br.cfg.iceTimeout, peer.state())
		run.finish(waitReply{Abort: outcomeNoConnection + ": " + row.Error})
		return row, nil
	case <-endTimer.C:
		return timeout("not connected within %v of the offer (%s)", br.cfg.endTimeout, peer.state())
	}

	sr := peer.stream(c, browseScene, br.cfg.totalFrames(), deadline)
	if sr.backend != "" {
		row.Backend = sr.backend
	}
	if !sr.timedOut {
		peer.drain(deadline)
		select {
		case <-time.After(min(browseGrace, time.Until(deadline))):
		case <-peer.failed:
		}
	}
	run.finish(waitReply{End: true})

	var end pageEnd
	select {
	case end = <-run.ends:
	case <-time.After(time.Until(deadline)):
		return timeout("the page posted no end within %v of the offer", br.cfg.endTimeout)
	}
	row.Outcome = outcomeOK
	br.fillRow(&row, spec, run, end, sr)
	return row, nil
}

// browseScene is the stream browse sends: the three cards, then the scroll
// scene, whose strip carries the stream's frame number and
// browseScrollCard.
func browseScene(n int) *image.RGBA {
	if n < browseCardPhase {
		return drawCard(n)
	}
	img := drawScroll(n - browseCardPhase)
	drawStrip(img, n, browseScrollCard)
	return img
}

// fillRow computes a finished run's figures from what the page posted and
// when the lab sent each frame, reads the captures and writes them to the
// captures directory. A capture that is missing or cannot be read leaves
// the row without misread counts, so that the legibility gate fails rather
// than judge the cards that could be read.
func (br *browserRunner) fillRow(row *BrowseRow, spec Spec, run *browseRun, end pageEnd, sr streamResult) {
	var errs []string
	if sr.err != nil {
		errs = append(errs, sr.err.Error())
	}
	for _, e := range end.Errors {
		errs = append(errs, "page: "+e)
	}

	// The pictures the page showed: the first time it showed each frame.
	shown := map[int]bool{}
	var times []float64
	var latencies []float64
	var first *float64
	for _, f := range end.Frames {
		n, t := int(f[0]), f[1]
		times = append(times, t)
		if first == nil {
			first = &t
		}
		if shown[n] {
			continue
		}
		shown[n] = true
		if sent, ok := sr.sent[n]; ok {
			latencies = append(latencies, t-unixMS(sent))
		}
	}
	nominal := float64(br.cfg.totalFrames()) / frameRate
	row.FPS = new(round(float64(len(shown))/nominal, 100))
	if first != nil && !sr.firstSent.IsZero() {
		row.FirstPictureMS = new(round(*first-unixMS(sr.firstSent), 10))
	}
	if len(latencies) > 0 {
		slices.Sort(latencies)
		row.LatencyMSP50 = new(round(nearestRank(latencies, 0.50), 10))
		row.LatencyMSP95 = new(round(nearestRank(latencies, 0.95), 10))
	}
	row.Decoder = end.Stats.DecoderImplementation
	if spec.Video != nil {
		row.Freezes = end.Stats.FreezeCount
		row.FramesDecoded = end.Stats.FramesDecoded
		row.FramesDropped = end.Stats.FramesDropped
		row.NackCount = end.Stats.NackCount
		row.PLICount = end.Stats.PLICount
		row.PowerEfficient = end.Stats.PowerEfficientDecoder
	} else {
		row.Freezes = new(countFreezes(times))
	}
	if len(shown) == 0 {
		errs = append(errs, "the page showed no picture")
	}

	captures := run.takeCaptures()
	unread := false
	for card := range cardCount {
		for _, at := range browseCaptureTimes {
			data, ok := captures[captureKey{card, at}]
			if !ok {
				errs = append(errs, fmt.Sprintf("no capture of card %d at %d ms", card, at))
				unread = true
				continue
			}
			name := fmt.Sprintf("%s-%s-%s-card%d-%dms.png", row.Browser, row.Candidate, row.Condition, card, at)
			if err := os.WriteFile(filepath.Join(br.cfg.captures, name), data, 0o644); err != nil {
				errs = append(errs, err.Error())
			}
			misread, err := countMisread(data, card, at)
			if err != nil {
				errs = append(errs, fmt.Sprintf("card %d at %d ms: %v", card, at, err))
				unread = true
				continue
			}
			row.Misread = append(row.Misread, misread...)
			if row.Browser == "chrome" && row.Condition == conditionClean && card == 0 && at == legibilityAtMS {
				if img, err := legibilityPicture(data); err == nil {
					if crop, err := cropLegibilityBlocks(img, 0); err == nil {
						row.CropPNG = base64.StdEncoding.EncodeToString(crop)
					}
				}
			}
		}
	}
	if unread {
		row.Misread = nil
	}
	if len(errs) > 0 && row.Error == "" {
		row.Error = errs[0]
	}
}

// countFreezes counts the freezes in a list of picture times, by the rule
// of the WebRTC statistics' freezeCount: an interval between two pictures
// is a freeze when it is at least max(3 x the mean, the mean + 150 ms) of
// the up to 30 intervals before it.
func countFreezes(times []float64) int {
	var intervals []float64
	freezes := 0
	for i := 1; i < len(times); i++ {
		d := times[i] - times[i-1]
		if len(intervals) > 0 {
			window := intervals[max(0, len(intervals)-30):]
			var sum float64
			for _, v := range window {
				sum += v
			}
			mean := sum / float64(len(window))
			if d >= max(3*mean, mean+150) {
				freezes++
			}
		}
		intervals = append(intervals, d)
	}
	return freezes
}

func round(v, scale float64) float64 { return math.Round(v*scale) / scale }

// unixMS returns t in milliseconds since the Unix epoch, the unit of the
// page's Date.now().
func unixMS(t time.Time) float64 { return float64(t.UnixNano()) / 1e6 }

// browserVersion reads a browser's version from its user agent, or
// returns "unknown".
func browserVersion(name, userAgent string) string {
	markers := map[string][]string{
		"chrome":  {"HeadlessChrome/", "Chrome/"},
		"edge":    {"Edg/"},
		"firefox": {"Firefox/"},
		"safari":  {"Version/"},
	}[name]
	for _, m := range markers {
		if i := strings.Index(userAgent, m); i >= 0 {
			v := userAgent[i+len(m):]
			if j := strings.IndexAny(v, " ;)"); j >= 0 {
				v = v[:j]
			}
			if v != "" {
				return v
			}
		}
	}
	return "unknown"
}

// offeredBy reports whether a browser lists the codec and profile of a
// video candidate among the codecs it receives: the MIME type, compared
// without case, and for VP9 the profile-id, for H.264 the profile_idc and
// the packetization-mode, each with its default when absent.
func offeredBy(codecs []CodecCapability, v VideoCodec) bool {
	for _, c := range codecs {
		if !strings.EqualFold(c.MimeType, v.MimeType) {
			continue
		}
		if c.ClockRate != 0 && v.ClockRate != 0 && uint32(c.ClockRate) != v.ClockRate {
			continue
		}
		switch strings.ToLower(v.MimeType) {
		case "video/vp9":
			if fmtpParam(c.SDPFmtpLine, "profile-id", "0") != fmtpParam(v.Fmtp, "profile-id", "0") {
				continue
			}
		case "video/h264":
			if h264ProfileIDC(c.SDPFmtpLine) != h264ProfileIDC(v.Fmtp) ||
				fmtpParam(c.SDPFmtpLine, "packetization-mode", "0") != fmtpParam(v.Fmtp, "packetization-mode", "0") {
				continue
			}
		}
		return true
	}
	return false
}

// fmtpParam returns a parameter of an fmtp line, or def when it is absent.
func fmtpParam(line, key, def string) string {
	for item := range strings.SplitSeq(line, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(item), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), key) {
			return strings.ToLower(strings.TrimSpace(v))
		}
	}
	return def
}

// h264ProfileIDC returns the profile_idc of an H.264 fmtp line: the first
// two hex digits of profile-level-id, which defaults to Baseline.
func h264ProfileIDC(fmtp string) string {
	id := fmtpParam(fmtp, "profile-level-id", "42e01f")
	if len(id) < 2 {
		return id
	}
	return id[:2]
}

// answerRejects returns why an answer leaves the candidate nothing to send
// on, or "": the answer rejects the section of the video track or the
// picture channel with port 0, or the video section lists no format of the
// codec. An answer that does not parse is left to SetRemoteDescription.
func answerRejects(answer webrtc.SessionDescription, video *VideoCodec) string {
	parsed, err := answer.Unmarshal()
	if err != nil {
		return ""
	}
	kind := "application"
	if video != nil {
		kind = "video"
	}
	for _, m := range parsed.MediaDescriptions {
		if m.MediaName.Media != kind {
			continue
		}
		if m.MediaName.Port.Value == 0 {
			return "the answer rejects the " + kind + " section (port 0)"
		}
		if video == nil {
			return ""
		}
		name := strings.TrimPrefix(strings.ToLower(video.MimeType), "video/")
		for _, a := range m.Attributes {
			if a.Key != "rtpmap" {
				continue
			}
			pt, enc, _ := strings.Cut(a.Value, " ")
			codec, _, _ := strings.Cut(enc, "/")
			if slices.Contains(m.MediaName.Formats, pt) && strings.EqualFold(codec, name) {
				return ""
			}
		}
		return "the answer's video section has no " + video.MimeType + " format"
	}
	return "the answer has no " + kind + " section"
}

// labPeer is the lab's side of one run: a peer connection whose media
// engine knows only the candidate's codec, on a UDP socket of its own.
type labPeer struct {
	pc    *webrtc.PeerConnection
	mux   ice.UDPMux
	track *webrtc.TrackLocalStaticSample
	dc    *webrtc.DataChannel
	offer webrtc.SessionDescription

	ready     chan struct{} // closed once connected and, for tiles, the channel is open
	failed    chan struct{} // closed when the connection failed or closed
	readyOnce sync.Once
	failOnce  sync.Once
	connState atomic.Value // the last webrtc.PeerConnectionState, as a string

	keyFrame    atomic.Bool   // a PLI or FIR asked for a key frame
	bufferedLow chan struct{} // the picture channel's buffer fell below browseTileBuffer
	rtcpDone    chan struct{}
}

// newLabPeer builds the peer connection of one run and gathers its
// candidates: host candidates on every interface address, loopback
// included, from one UDP socket on the unspecified address, which the
// impaired condition wraps. No STUN server is used, and the multicast DNS
// mode is off, so the browser's .local candidates are ignored and its
// checks arrive as peer-reflexive.
func newLabPeer(spec Spec, impaired bool, logs logging.LoggerFactory) (_ *labPeer, err error) {
	udp, err := net.ListenPacket("udp", ":0")
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	conn := udp
	if impaired {
		conn = newImpairedConn(udp, browseImpairDelay, browseImpairLoss, browseImpairSeed)
	}
	// The mux owns the socket from here: closing it closes the socket, and
	// for the impaired condition ends the wrapper's goroutines.
	p := &labPeer{
		mux:         webrtc.NewICEUDPMux(logs.NewLogger("udpmux"), conn),
		ready:       make(chan struct{}),
		failed:      make(chan struct{}),
		bufferedLow: make(chan struct{}, 1),
		rtcpDone:    make(chan struct{}),
	}
	p.connState.Store(webrtc.PeerConnectionStateNew.String())
	defer func() {
		if err != nil {
			p.close()
		}
	}()

	var se webrtc.SettingEngine
	se.LoggerFactory = logs
	se.SetIncludeLoopbackCandidate(true)
	se.SetICEUDPMux(p.mux)
	se.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	me := &webrtc.MediaEngine{}
	ir := &interceptor.Registry{}
	var codec webrtc.RTPCodecCapability
	if spec.Video != nil {
		codec = webrtc.RTPCodecCapability{MimeType: spec.Video.MimeType, ClockRate: spec.Video.ClockRate, SDPFmtpLine: spec.Video.Fmtp}
		if err := me.RegisterCodec(webrtc.RTPCodecParameters{RTPCodecCapability: codec, PayloadType: 96}, webrtc.RTPCodecTypeVideo); err != nil {
			return nil, err
		}
		// NACK answers the browser's retransmission requests, which the
		// impaired condition needs, and adds the nack pli feedback that
		// lets the browser ask for a key frame.
		if err := webrtc.ConfigureNack(me, ir); err != nil {
			return nil, err
		}
		if err := webrtc.ConfigureRTCPReports(ir); err != nil {
			return nil, err
		}
	}
	api := webrtc.NewAPI(webrtc.WithMediaEngine(me), webrtc.WithSettingEngine(se), webrtc.WithInterceptorRegistry(ir))
	if p.pc, err = api.NewPeerConnection(webrtc.Configuration{}); err != nil {
		return nil, err
	}
	video := spec.Video != nil
	p.pc.OnConnectionStateChange(func(s webrtc.PeerConnectionState) {
		p.connState.Store(s.String())
		switch s {
		case webrtc.PeerConnectionStateConnected:
			// A tile candidate is ready when its channel opens, which
			// needs the connection first.
			if video {
				p.readyOnce.Do(func() { close(p.ready) })
			}
		case webrtc.PeerConnectionStateFailed, webrtc.PeerConnectionStateClosed:
			p.failOnce.Do(func() { close(p.failed) })
		}
	})

	if video {
		if p.track, err = webrtc.NewTrackLocalStaticSample(codec, "video", "desktop-encoder-lab"); err != nil {
			return nil, err
		}
		tr, err := p.pc.AddTransceiverFromTrack(p.track, webrtc.RTPTransceiverInit{Direction: webrtc.RTPTransceiverDirectionSendonly})
		if err != nil {
			return nil, err
		}
		go p.readRTCP(tr.Sender())
	} else {
		close(p.rtcpDone)
		if p.dc, err = p.pc.CreateDataChannel("picture", nil); err != nil {
			return nil, err
		}
		p.dc.OnOpen(func() { p.readyOnce.Do(func() { close(p.ready) }) })
		p.dc.SetBufferedAmountLowThreshold(browseTileBuffer)
		p.dc.OnBufferedAmountLow(func() {
			select {
			case p.bufferedLow <- struct{}{}:
			default:
			}
		})
	}

	offer, err := p.pc.CreateOffer(nil)
	if err != nil {
		return nil, err
	}
	gathered := webrtc.GatheringCompletePromise(p.pc)
	if err := p.pc.SetLocalDescription(offer); err != nil {
		return nil, err
	}
	select {
	case <-gathered:
	case <-time.After(browseGatherMax):
		return nil, fmt.Errorf("ICE gathering did not complete within %v", browseGatherMax)
	}
	p.offer = *p.pc.LocalDescription()
	return p, nil
}

// readRTCP reads the RTCP the browser sends, which runs it through the NACK
// interceptor, and asks for a key frame on every PLI and FIR.
func (p *labPeer) readRTCP(sender *webrtc.RTPSender) {
	defer close(p.rtcpDone)
	for {
		pkts, _, err := sender.ReadRTCP()
		if err != nil {
			return
		}
		for _, pkt := range pkts {
			switch pkt.(type) {
			case *rtcp.PictureLossIndication, *rtcp.FullIntraRequest:
				p.keyFrame.Store(true)
			}
		}
	}
}

func (p *labPeer) state() string {
	s, _ := p.connState.Load().(string)
	return "connection state " + s
}

// close closes the peer connection and then the mux, which closes the
// socket.
func (p *labPeer) close() {
	if p.pc != nil {
		_ = p.pc.Close()
		<-p.rtcpDone
	}
	_ = p.mux.Close()
}

// streamResult is what the lab sent in one run.
type streamResult struct {
	// sent is the time each frame was handed to Pion, by frame number.
	sent      map[int]time.Time
	firstSent time.Time
	backend   string
	timedOut  bool
	err       error
}

// stream encodes total frames of draw, offered at frameRate with the
// latest frame winning, and sends them on the track or the picture
// channel. The first frame and every frame after a PLI are key frames.
func (p *labPeer) stream(c Candidate, draw sceneFunc, total int, deadline time.Time) streamResult {
	res := streamResult{sent: map[int]time.Time{}}
	slot := make(chan offeredFrame, 1)
	stop := make(chan struct{})
	go offerFrames(draw, total, time.Now(), slot, stop)
	halt := func() {
		close(stop)
		for range slot {
			// Wait for the producer to stop.
		}
	}
	var prev time.Time
	first := true
	for f := range slot {
		if !time.Now().Before(deadline) {
			res.timedOut = true
			halt()
			break
		}
		select {
		case <-p.failed:
			res.err = fmt.Errorf("frame %d: the peer connection closed (%s)", f.n, p.state())
			halt()
			return res
		default:
		}
		key := first || p.keyFrame.Swap(false)
		first = false
		out, err := c.Encode(f.img, f.n, key)
		if err != nil {
			res.err = fmt.Errorf("encode frame %d: %w", f.n, err)
			halt()
			break
		}
		if res.backend == "" {
			res.backend = out.Backend
		}
		var sentAt time.Time
		if p.track != nil {
			if len(out.Frame) == 0 {
				continue
			}
			sentAt = time.Now()
			d := time.Second / frameRate
			if !prev.IsZero() {
				d = sentAt.Sub(prev)
			}
			prev = sentAt
			err = p.track.WriteSample(media.Sample{Data: out.Frame, Duration: d})
		} else {
			if len(out.Messages) == 0 {
				continue
			}
			if !p.waitBuffer(browseTileBuffer, deadline) {
				res.timedOut = true
				halt()
				break
			}
			sentAt = time.Now()
			for _, m := range out.Messages {
				if err = p.dc.Send(m); err != nil {
					break
				}
			}
		}
		if err != nil {
			res.err = fmt.Errorf("send frame %d: %w", f.n, err)
			halt()
			break
		}
		res.sent[f.n] = sentAt
		if res.firstSent.IsZero() {
			res.firstSent = sentAt
		}
	}
	return res
}

// waitBuffer waits until the picture channel holds at most limit bytes
// unsent. It returns false at the deadline or when the connection failed.
func (p *labPeer) waitBuffer(limit uint64, deadline time.Time) bool {
	for p.dc.BufferedAmount() > limit {
		select {
		case <-p.bufferedLow:
		case <-time.After(10 * time.Millisecond):
		case <-p.failed:
			return false
		}
		if !time.Now().Before(deadline) {
			return false
		}
	}
	return true
}

// drain waits, at most browseDrainMax, for the picture channel to send
// what it holds, so that the page has the last frame before it hears the
// stream ended.
func (p *labPeer) drain(deadline time.Time) {
	if p.dc == nil {
		return
	}
	p.waitBuffer(0, minTime(deadline, time.Now().Add(browseDrainMax)))
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// labServer serves the page and its endpoints to one session at a time.
type labServer struct {
	ln  net.Listener
	srv *http.Server

	mu      sync.Mutex
	sess    *pageSession
	nextRun int
}

// pageSession is one browser process's page.
type pageSession struct {
	id   string
	caps chan pageCapabilities // the first capabilities the page posts
	next chan *browseRun       // a run the lab hands to the page's /next
	over chan struct{}         // closed when the lab is done with the page
	done bool                  // set before over closes: the page's runs are done, not gone
	// runs holds every run of the session, so that a page still asking
	// about a run the lab has finished, such as /wait after a run that
	// was not negotiated, gets the run's last word rather than 410.
	runs map[string]*browseRun
}

// browseRun is one run between the lab and the page.
type browseRun struct {
	id      string
	kind    string
	offer   webrtc.SessionDescription
	answers chan pageAnswer
	ends    chan pageEnd

	overOnce  sync.Once
	over      chan struct{} // closed once overReply is what /wait answers
	overReply waitReply

	mu       sync.Mutex
	captures map[captureKey][]byte
}

type captureKey struct{ card, atMS int }

// pageCapabilities is what the page posts first.
type pageCapabilities struct {
	UserAgent string            `json:"user_agent"`
	Codecs    []CodecCapability `json:"codecs"`
}

// pageJob is what /next answers.
type pageJob struct {
	Again  bool                       `json:"again,omitempty"`
	Done   bool                       `json:"done,omitempty"`
	Run    string                     `json:"run,omitempty"`
	Kind   string                     `json:"kind,omitempty"`
	Width  int                        `json:"width,omitempty"`
	Height int                        `json:"height,omitempty"`
	Offer  *webrtc.SessionDescription `json:"offer,omitempty"`
}

// pageAnswer is what the page posts to /answer.
type pageAnswer struct {
	Type  string `json:"type"`
	SDP   string `json:"sdp"`
	Error string `json:"error"`
}

// waitReply is what /wait answers.
type waitReply struct {
	Again bool   `json:"again,omitempty"`
	End   bool   `json:"end,omitempty"`
	Abort string `json:"abort,omitempty"`
}

// pageEnd is what the page posts to /end.
type pageEnd struct {
	// Frames holds, for every picture the page showed, the frame number
	// its strip carries and the page's time, in Unix milliseconds.
	Frames [][2]float64 `json:"frames"`
	Stats  pageStats    `json:"stats"`
	Errors []string     `json:"errors"`
}

// pageStats are the receiver's getStats() values; for tiles only the
// decoder is set.
type pageStats struct {
	FramesDecoded         *int   `json:"frames_decoded"`
	FramesDropped         *int   `json:"frames_dropped"`
	FreezeCount           *int   `json:"freeze_count"`
	DecoderImplementation string `json:"decoder_implementation"`
	PowerEfficientDecoder *bool  `json:"power_efficient_decoder"`
	NackCount             *int   `json:"nack_count"`
	PLICount              *int   `json:"pli_count"`
}

// startLabServer serves the page on 127.0.0.1 and a port the kernel picks.
func startLabServer() (*labServer, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &labServer{ln: ln}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.serveFile("web/index.html", "text/html; charset=utf-8"))
	mux.HandleFunc("GET /lab.js", s.serveFile("web/lab.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("POST /capabilities", s.handleCapabilities)
	mux.HandleFunc("GET /next", s.handleNext)
	mux.HandleFunc("POST /answer", s.handleAnswer)
	mux.HandleFunc("GET /wait", s.handleWait)
	mux.HandleFunc("POST /capture", s.handleCapture)
	mux.HandleFunc("POST /end", s.handleEnd)
	s.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go s.srv.Serve(ln)
	return s, nil
}

func (s *labServer) close() { _ = s.srv.Close() }

func (s *labServer) pageURL(sess *pageSession) string {
	return "http://" + s.ln.Addr().String() + "/?s=" + sess.id
}

func (s *labServer) newSession() *pageSession {
	var b [12]byte
	_, _ = rand.Read(b[:])
	sess := &pageSession{
		id:   hex.EncodeToString(b[:]),
		caps: make(chan pageCapabilities, 1),
		next: make(chan *browseRun),
		over: make(chan struct{}),
		runs: map[string]*browseRun{},
	}
	s.mu.Lock()
	s.sess = sess
	s.mu.Unlock()
	return sess
}

// endSession ends a session: done tells its page that no run is left,
// otherwise its requests get 410 Gone.
func (s *labServer) endSession(sess *pageSession, done bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sess == sess {
		s.sess = nil
	}
	select {
	case <-sess.over:
	default:
		sess.done = done
		close(sess.over)
	}
}

func (s *labServer) newRun(sess *pageSession, spec Spec, offer webrtc.SessionDescription) *browseRun {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextRun++
	kind := "tiles"
	if spec.Video != nil {
		kind = "video"
	}
	r := &browseRun{
		id:       strconv.Itoa(s.nextRun),
		kind:     kind,
		offer:    offer,
		answers:  make(chan pageAnswer, 1),
		ends:     make(chan pageEnd, 1),
		over:     make(chan struct{}),
		captures: map[captureKey][]byte{},
	}
	sess.runs[r.id] = r
	return r
}

// endRun tells a page still waiting on the run that it is over, and drops
// what the run holds.
func (s *labServer) endRun(r *browseRun) {
	r.finish(waitReply{Abort: "the run is over"})
	r.takeCaptures()
}

// finish sets what /wait answers; only the first call counts.
func (r *browseRun) finish(reply waitReply) {
	r.overOnce.Do(func() {
		r.overReply = reply
		close(r.over)
	})
}

func (r *browseRun) takeCaptures() map[captureKey][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.captures
	r.captures = map[captureKey][]byte{}
	return c
}

func (s *labServer) serveFile(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := webFiles.ReadFile(name)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
	}
}

// session returns the current session if the request names it, and
// otherwise answers 410 Gone and returns nil.
func (s *labServer) session(w http.ResponseWriter, r *http.Request) *pageSession {
	s.mu.Lock()
	sess := s.sess
	s.mu.Unlock()
	if sess == nil || r.URL.Query().Get("s") != sess.id {
		http.Error(w, "no such session", http.StatusGone)
		return nil
	}
	return sess
}

// currentRun returns the run the request names, of the current session,
// and otherwise answers 410 Gone and returns nil.
func (s *labServer) currentRun(w http.ResponseWriter, r *http.Request) (*pageSession, *browseRun) {
	q := r.URL.Query()
	s.mu.Lock()
	sess := s.sess
	var run *browseRun
	if sess != nil && q.Get("s") == sess.id {
		run = sess.runs[q.Get("run")]
	}
	s.mu.Unlock()
	if run == nil {
		http.Error(w, "no such run", http.StatusGone)
		return nil, nil
	}
	return sess, run
}

func writeReply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

// readJSON decodes a request body of at most 16 MiB into v, or answers 400.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(v); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

func (s *labServer) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	sess := s.session(w, r)
	if sess == nil {
		return
	}
	var c pageCapabilities
	if !readJSON(w, r, &c) {
		return
	}
	select {
	case sess.caps <- c:
	default: // a page posts them once; a second post changes nothing
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *labServer) handleNext(w http.ResponseWriter, r *http.Request) {
	sess := s.session(w, r)
	if sess == nil {
		return
	}
	timer := time.NewTimer(browseLongPoll)
	defer timer.Stop()
	select {
	case run := <-sess.next:
		writeReply(w, pageJob{Run: run.id, Kind: run.kind, Width: frameWidth, Height: frameHeight, Offer: &run.offer})
	case <-sess.over:
		if sess.done {
			writeReply(w, pageJob{Done: true})
			return
		}
		http.Error(w, "the session is over", http.StatusGone)
	case <-timer.C:
		writeReply(w, pageJob{Again: true})
	case <-r.Context().Done():
	}
}

func (s *labServer) handleAnswer(w http.ResponseWriter, r *http.Request) {
	_, run := s.currentRun(w, r)
	if run == nil {
		return
	}
	var a pageAnswer
	if !readJSON(w, r, &a) {
		return
	}
	if a.Error == "" && a.SDP == "" {
		a.Error = "the answer has neither an SDP nor an error"
	}
	select {
	case run.answers <- a:
	default:
		http.Error(w, "the run has its answer", http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *labServer) handleWait(w http.ResponseWriter, r *http.Request) {
	sess, run := s.currentRun(w, r)
	if run == nil {
		return
	}
	timer := time.NewTimer(browseLongPoll)
	defer timer.Stop()
	select {
	case <-run.over:
		writeReply(w, run.overReply)
	case <-sess.over:
		http.Error(w, "the session is over", http.StatusGone)
	case <-timer.C:
		writeReply(w, waitReply{Again: true})
	case <-r.Context().Done():
	}
}

func (s *labServer) handleCapture(w http.ResponseWriter, r *http.Request) {
	_, run := s.currentRun(w, r)
	if run == nil {
		return
	}
	q := r.URL.Query()
	card, err1 := strconv.Atoi(q.Get("card"))
	at, err2 := strconv.Atoi(q.Get("at"))
	if err1 != nil || err2 != nil || card < 0 || card >= cardCount || !slices.Contains(browseCaptureTimes, at) {
		http.Error(w, "card or at out of range", http.StatusBadRequest)
		return
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(http.MaxBytesReader(w, r.Body, 64<<20)); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	run.mu.Lock()
	run.captures[captureKey{card, at}] = buf.Bytes()
	run.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (s *labServer) handleEnd(w http.ResponseWriter, r *http.Request) {
	_, run := s.currentRun(w, r)
	if run == nil {
		return
	}
	var e pageEnd
	if !readJSON(w, r, &e) {
		return
	}
	select {
	case run.ends <- e:
	default:
		http.Error(w, "the run has its end", http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
