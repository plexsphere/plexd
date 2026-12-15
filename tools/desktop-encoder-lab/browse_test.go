package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// browseForTest runs browse with the test binary as chrome, which the
// stand-in replaces, and returns the exit code, the leg file it wrote and
// its stderr.
func browseForTest(t *testing.T, out string, args ...string) (int, *LegFile, string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	captures := filepath.Join(filepath.Dir(out), "captures")
	// The logs of the stand-ins and Pion explain a failure.
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		logs, _ := filepath.Glob(filepath.Join(captures, "*.log"))
		for _, name := range logs {
			if data, err := os.ReadFile(name); err == nil && len(data) > 0 {
				t.Logf("%s:\n%s", filepath.Base(name), data)
			}
		}
	})
	args = append([]string{"-out", out, "-captures", captures, "-browsers", "chrome", "-chrome", exe}, args...)
	var stderr bytes.Buffer
	start := time.Now()
	code := runBrowse(args, io.Discard, &stderr)
	t.Logf("browse %s: exit %d after %v\n%s", strings.Join(args[6:], " "), code, time.Since(start).Round(time.Millisecond), stderr.String())
	leg, err := readResultFile[LegFile](out)
	if err != nil {
		t.Fatal(err)
	}
	return code, leg, stderr.String()
}

// browseRowOf returns the row of a candidate and condition.
func browseRowOf(t *testing.T, leg *LegFile, candidate, condition string) BrowseRow {
	t.Helper()
	if leg == nil {
		t.Fatal("no leg file")
	}
	for _, r := range leg.Browse {
		if r.Candidate == candidate && r.Condition == condition {
			return r
		}
	}
	t.Fatalf("no row for %s on %s in %+v", candidate, condition, leg.Browse)
	return BrowseRow{}
}

func TestBrowse_AgainstAStandInPeer(t *testing.T) {
	t.Run("clean", func(t *testing.T) {
		s := &standIn{codecs: standInVP8}
		useStandIn(t, s)
		dir := t.TempDir()
		out := filepath.Join(dir, "leg.json")
		// The leg already holds encode's rows, which browse keeps.
		encoded := EncodeRow{Candidate: "go-vp8", Build: "plain", Scene: "scroll"}
		if err := writeJSON(out, &LegFile{Schema: resultSchema, Meta: Meta{GOOS: "plan9", Notes: map[string]string{"kept": "yes"}}, Encode: []EncodeRow{encoded}}); err != nil {
			t.Fatal(err)
		}

		code, leg, stderr := browseForTest(t, out, "-candidates", "go-vp8,tiles-png", "-conditions", "clean", "-scroll-seconds", "1", "-end-timeout", "60s", "-note", "added=1")
		s.check(t)
		if code != 0 {
			t.Fatalf("exit %d, want 0", code)
		}
		if len(leg.Encode) != 1 || leg.Encode[0].Candidate != encoded.Candidate || leg.Encode[0].Scene != encoded.Scene {
			t.Errorf("encode rows %+v, want the one that was there", leg.Encode)
		}
		if leg.Meta.GOOS != "plan9" || leg.Meta.Notes["kept"] != "yes" || leg.Meta.Notes["added"] != "1" {
			t.Errorf("meta %+v, want the leg's meta with the note added", leg.Meta)
		}
		if got := leg.Meta.Browsers["chrome"]; got != "999.0.0.0" {
			t.Errorf("meta.browsers[chrome] = %q, want 999.0.0.0 from the user agent", got)
		}
		if len(leg.Capabilities) != 1 || leg.Capabilities[0].UserAgent != standInUserAgent || len(leg.Capabilities[0].Codecs) != 1 || leg.Capabilities[0].Codecs[0].MimeType != "video/VP8" {
			t.Errorf("capabilities %+v, want the stand-in's", leg.Capabilities)
		}
		if launches, stops, offers := s.counts(); launches != 1 || stops != 1 || offers != 2 {
			t.Errorf("%d launches, %d stops, %d offers; want one browser for both runs", launches, stops, offers)
		}
		if len(leg.Browse) != 2 {
			t.Errorf("%d rows, want 2", len(leg.Browse))
		}
		for _, cand := range []string{"go-vp8", "tiles-png"} {
			checkStandInRow(t, dir, browseRowOf(t, leg, cand, conditionClean), stderr)
		}
	})

	// The impaired condition delays and drops the lab's datagrams; the
	// stand-in's NACKs must get the lost packets of a key frame back.
	t.Run("impaired", func(t *testing.T) {
		s := &standIn{codecs: standInVP8}
		useStandIn(t, s)
		dir := t.TempDir()
		code, leg, stderr := browseForTest(t, filepath.Join(dir, "leg.json"), "-candidates", "go-vp8", "-conditions", "impaired", "-scroll-seconds", "0", "-end-timeout", "60s")
		s.check(t)
		if code != 0 {
			t.Fatalf("exit %d, want 0", code)
		}
		checkStandInRow(t, dir, browseRowOf(t, leg, "go-vp8", conditionImpaired), stderr)
	})
}

// checkStandInRow checks a row of a run the stand-in completed.
func checkStandInRow(t *testing.T, dir string, r BrowseRow, stderr string) {
	t.Helper()
	cand, cond := r.Candidate, r.Condition
	name := cand + " " + cond
	if r.Outcome != outcomeOK || r.Error != "" {
		t.Errorf("%s: outcome %q, error %q; want ok without an error", name, r.Outcome, r.Error)
	}
	if r.Browser != "chrome" || r.BrowserVersion != "999.0.0.0" {
		t.Errorf("%s: browser %q %q", name, r.Browser, r.BrowserVersion)
	}
	if r.FPS == nil || *r.FPS <= 0 || r.FirstPictureMS == nil || r.LatencyMSP50 == nil || r.LatencyMSP95 == nil || *r.LatencyMSP50 < 0 || *r.LatencyMSP95 < *r.LatencyMSP50 || r.Freezes == nil {
		t.Errorf("%s: fps %v, first picture %v, latency %v/%v, freezes %v; want all measured", name, r.FPS, r.FirstPictureMS, r.LatencyMSP50, r.LatencyMSP95, r.Freezes)
	}
	wantDecoder := "image decoders (stand-in)"
	if cand == "go-vp8" {
		wantDecoder = "govpx (stand-in)"
		if r.Backend != "govpx" || r.FramesDecoded == nil || *r.FramesDecoded == 0 || r.PLICount == nil {
			t.Errorf("%s: backend %q, frames decoded %v, plis %v", name, r.Backend, r.FramesDecoded, r.PLICount)
		}
	}
	if r.Decoder != wantDecoder {
		t.Errorf("%s: decoder %q, want %q", name, r.Decoder, wantDecoder)
	}

	// A misread count of 200 for every block of every card at both capture
	// times, and the captures they were read from.
	if want := cardCount * len(browseCaptureTimes) * 15; len(r.Misread) != want {
		t.Errorf("%s: %d misread entries, want %d", name, len(r.Misread), want)
	}
	blocks := map[[4]any]bool{}
	for _, m := range r.Misread {
		if m.Of != 200 || m.Count < 0 || m.Count > 200 {
			t.Errorf("%s: %+v, want a count of 200", name, m)
		}
		blocks[[4]any{m.Card, m.AtMS, m.Size, m.Pair}] = true
		// PNG tiles are lossless: a capture shows the card's characters as
		// drawn.
		if cand == "tiles-png" && m.AtMS == 1000 && m.Count != 0 {
			t.Errorf("%s: %+v, want none misread", name, m)
		}
	}
	if len(blocks) != len(r.Misread) {
		t.Errorf("%s: %d distinct blocks among %d misread entries", name, len(blocks), len(r.Misread))
	}
	for card := range cardCount {
		for _, at := range browseCaptureTimes {
			capture := filepath.Join(dir, "captures", fmt.Sprintf("chrome-%s-%s-card%d-%dms.png", cand, cond, card, at))
			if _, err := os.Stat(capture); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
	}

	// Chrome's clean rows carry the crop of the 11-pixel blocks.
	if cond == conditionClean {
		data, err := base64.StdEncoding.DecodeString(r.CropPNG)
		if err != nil || len(data) == 0 {
			t.Errorf("%s: crop_png %d bytes (%v), want a crop", name, len(r.CropPNG), err)
		} else if _, err := png.Decode(bytes.NewReader(data)); err != nil {
			t.Errorf("%s: crop_png: %v", name, err)
		}
	} else if r.CropPNG != "" {
		t.Errorf("%s: crop_png set on an impaired row", name)
	}
	if want := "browse: chrome " + name + ": ok, first picture "; !strings.Contains(stderr, want) {
		t.Errorf("stderr lacks %q", want)
	}
}

// TestBrowse_FillRowWithoutEveryCapture checks that a missing capture and
// one that is not a PNG each leave the row without misread counts, so that
// gate 6 cannot pass on the cards that could be read, while the captures
// and the crop that could be made are still written.
func TestBrowse_FillRowWithoutEveryCapture(t *testing.T) {
	cards := make([][]byte, cardCount)
	for card := range cardCount {
		cards[card] = legibilityPNG(t, drawCard(card*cardFrames))
	}
	spec, ok := specByID("tiles-png")
	if !ok {
		t.Fatal("tiles-png is not registered")
	}
	for _, tc := range []struct {
		name    string
		missing *captureKey
		broken  *captureKey
		error   string
	}{
		{"every capture", nil, nil, ""},
		{"one capture missing", &captureKey{2, legibilityAtMS}, nil, "no capture of card 2 at 1000 ms"},
		{"one capture not a PNG", nil, &captureKey{1, 200}, "card 1 at 200 ms: legibility: decode capture: png: invalid format: not a PNG file"},
		{"both", &captureKey{2, legibilityAtMS}, &captureKey{1, 200}, "card 1 at 200 ms: legibility: decode capture: png: invalid format: not a PNG file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			captures := map[captureKey][]byte{}
			for card := range cardCount {
				for _, at := range browseCaptureTimes {
					k := captureKey{card, at}
					switch {
					case tc.missing != nil && k == *tc.missing:
					case tc.broken != nil && k == *tc.broken:
						captures[k] = []byte("not a png")
					default:
						captures[k] = cards[card]
					}
				}
			}
			run := &browseRun{captures: captures}
			br := &browserRunner{cfg: &browseConfig{captures: dir}, spec: browserSpec{Name: "chrome"}}
			row := BrowseRow{Browser: "chrome", Candidate: spec.ID, Condition: conditionClean, Outcome: outcomeOK}
			br.fillRow(&row, spec, run, pageEnd{Frames: [][2]float64{{0, 1000}}}, streamResult{})

			if row.Error != tc.error {
				t.Errorf("error %q, want %q", row.Error, tc.error)
			}
			if tc.error == "" {
				if want := cardCount * len(browseCaptureTimes) * len(cardBlocks(0)); len(row.Misread) != want {
					t.Errorf("%d misread entries, want %d", len(row.Misread), want)
				}
			} else if row.Misread != nil {
				t.Errorf("%d misread entries, want none: a capture could not be read", len(row.Misread))
			}
			if row.CropPNG == "" {
				t.Error("no crop_png, although card 0 at 1,000 ms was captured")
			}
			for k := range captures {
				name := fmt.Sprintf("chrome-%s-%s-card%d-%dms.png", spec.ID, conditionClean, k.card, k.atMS)
				if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
					t.Errorf("capture not written: %v", err)
				}
			}
		})
	}
}

func TestBrowse_Outcomes(t *testing.T) {
	t.Run("not offered", func(t *testing.T) {
		s := &standIn{codecs: standInVP8}
		useStandIn(t, s)
		code, leg, stderr := browseForTest(t, filepath.Join(t.TempDir(), "leg.json"), "-candidates", "go-vp9", "-conditions", "clean")
		s.check(t)
		if code != 0 {
			t.Fatalf("exit %d, want 0", code)
		}
		if r := browseRowOf(t, leg, "go-vp9", conditionClean); r.Outcome != outcomeNotOffered || r.Error != "" {
			t.Errorf("outcome %q, error %q; want not offered", r.Outcome, r.Error)
		}
		if _, _, offers := s.counts(); offers != 0 {
			t.Errorf("%d offers, want none: a codec the browser does not list starts no stream", offers)
		}
		if !strings.Contains(stderr, "browse: chrome go-vp9 clean: not offered\n") {
			t.Errorf("stderr lacks the not offered line")
		}
	})

	notNegotiated := []struct {
		name  string
		s     *standIn
		cand  string
		error string
	}{
		{"video section rejected", &standIn{codecs: standInVP8, rejectMedia: true}, "go-vp8", "the answer rejects the video section (port 0)"},
		{"picture channel rejected", &standIn{codecs: standInVP8, rejectMedia: true}, "tiles-jpeg", "the answer rejects the application section (port 0)"},
		{"no fingerprint", &standIn{codecs: standInVP8, dropFingerprint: true}, "go-vp8", "SetRemoteDescription: SetRemoteDescription called with no fingerprint"},
	}
	for _, tc := range notNegotiated {
		t.Run("not negotiated/"+tc.name, func(t *testing.T) {
			useStandIn(t, tc.s)
			code, leg, _ := browseForTest(t, filepath.Join(t.TempDir(), "leg.json"), "-candidates", tc.cand, "-conditions", "clean")
			tc.s.check(t)
			if code != 0 {
				t.Fatalf("exit %d, want 0", code)
			}
			if r := browseRowOf(t, leg, tc.cand, conditionClean); r.Outcome != outcomeNotNegotiated || r.Error != tc.error {
				t.Errorf("outcome %q, error %q; want not negotiated, %q", r.Outcome, r.Error, tc.error)
			}
			if launches, stops, offers := tc.s.counts(); launches != 1 || stops != 1 || offers != 1 {
				t.Errorf("%d launches, %d stops, %d offers; want one each", launches, stops, offers)
			}
		})
	}

	t.Run("no connection", func(t *testing.T) {
		s := &standIn{codecs: standInVP8, foreignCredentials: true}
		useStandIn(t, s)
		start := time.Now()
		code, leg, _ := browseForTest(t, filepath.Join(t.TempDir(), "leg.json"), "-candidates", "tiles-png", "-conditions", "clean", "-ice-timeout", "2s")
		s.check(t)
		if code != 0 {
			t.Fatalf("exit %d, want 0", code)
		}
		r := browseRowOf(t, leg, "tiles-png", conditionClean)
		if r.Outcome != outcomeNoConnection || !strings.HasPrefix(r.Error, "not connected within 2s of the answer (connection state ") {
			t.Errorf("outcome %q, error %q; want no connection after 2s", r.Outcome, r.Error)
		}
		if took := time.Since(start); took < 2*time.Second {
			t.Errorf("took %v, less than the ICE timeout", took)
		}
		if launches, stops, _ := s.counts(); launches != 1 || stops != 1 {
			t.Errorf("%d launches, %d stops; want the browser kept for the next run", launches, stops)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		s := &standIn{codecs: standInVP8, noEnd: true}
		useStandIn(t, s)
		code, leg, _ := browseForTest(t, filepath.Join(t.TempDir(), "leg.json"), "-candidates", "tiles-png", "-end-timeout", "5s", "-scroll-seconds", "0")
		s.check(t)
		if code != 0 {
			t.Fatalf("exit %d, want 0", code)
		}
		for _, cond := range []string{conditionClean, conditionImpaired} {
			if r := browseRowOf(t, leg, "tiles-png", cond); r.Outcome != outcomeTimeout || r.Error != "the page posted no end within 5s of the offer" {
				t.Errorf("%s: outcome %q, error %q; want timeout", cond, r.Outcome, r.Error)
			}
		}
		// Each timeout kills the browser; the second run starts a fresh one.
		if launches, stops, offers := s.counts(); launches != 2 || stops != 2 || offers != 2 {
			t.Errorf("%d launches, %d stops, %d offers; want 2 each", launches, stops, offers)
		}
	})
}

func TestBrowse_MissingBrowser(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	prev := launchBrowser
	launchBrowser = func(b browserSpec, _ string, _ io.Writer) (browserProcess, error) {
		t.Errorf("%s started although firefox is missing", b.Name)
		return nil, errors.New("no browser starts in this test")
	}
	t.Cleanup(func() { launchBrowser = prev })

	dir := t.TempDir()
	out := filepath.Join(dir, "leg.json")
	missing := filepath.Join(dir, "no-such-dir", "firefox")
	var stderr bytes.Buffer
	code := runBrowse([]string{"-out", out, "-captures", filepath.Join(dir, "captures"), "-browsers", "chrome,edge,firefox", "-chrome", exe, "-edge", exe, "-firefox", missing}, io.Discard, &stderr)
	if code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	if want := "browse: firefox: executable not found at " + missing + "\n"; stderr.String() != want {
		t.Errorf("stderr %q, want %q", stderr.String(), want)
	}
	for _, path := range []string{out, filepath.Join(dir, "captures")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s exists (%v): nothing may start before every browser is found", path, err)
		}
	}
}

func TestBrowse_UsageErrors(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-captures", "c"}, "browse: -out is required\n"},
		{[]string{"-out", "o"}, "browse: -captures is required\n"},
		{[]string{"-out", "o", "-captures", "c", "-browsers", "opera"}, "browse: -browsers: \"opera\" is not one of chrome, edge, firefox, safari\n"},
		{[]string{"-out", "o", "-captures", "c", "-candidates", "go-vp7"}, "browse: -candidates: unknown candidate \"go-vp7\"\n"},
		{[]string{"-out", "o", "-captures", "c", "-candidates", "null"}, "browse: -candidates: null sends nothing to a browser\n"},
		{[]string{"-out", "o", "-captures", "c", "-conditions", "lossy"}, "browse: -conditions: \"lossy\" is not one of clean, impaired\n"},
		{[]string{"-out", "o", "-captures", "c", "-ice-timeout", "0s"}, "browse: -ice-timeout is 0s, want more than 0\n"},
	} {
		var stderr bytes.Buffer
		if code := runBrowse(tc.args, io.Discard, &stderr); code != 2 || stderr.String() != tc.want {
			t.Errorf("browse %q: exit %d, stderr %q; want 2, %q", tc.args, code, stderr.String(), tc.want)
		}
	}
}

func TestBrowse_OfferedBy(t *testing.T) {
	chrome := []CodecCapability{
		{MimeType: "video/VP8", ClockRate: 90000},
		{MimeType: "video/VP9", ClockRate: 90000, SDPFmtpLine: "profile-id=0"},
		{MimeType: "video/VP9", ClockRate: 90000, SDPFmtpLine: "profile-id=2"},
		{MimeType: "video/H264", ClockRate: 90000, SDPFmtpLine: "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f"},
		{MimeType: "video/H264", ClockRate: 90000, SDPFmtpLine: "level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=64001f"},
	}
	for _, tc := range []struct {
		v    VideoCodec
		want bool
	}{
		{VideoCodec{MimeType: "video/vp8", ClockRate: 90000}, true},
		{VideoCodec{MimeType: "video/VP9", ClockRate: 90000, Fmtp: "profile-id=0"}, true},
		{VideoCodec{MimeType: "video/VP9", ClockRate: 90000, Fmtp: "profile-id=1"}, false},
		{VideoCodec{MimeType: "video/VP9", ClockRate: 90000}, true}, // profile-id defaults to 0
		{VideoCodec{MimeType: "video/H264", ClockRate: 90000, Fmtp: "packetization-mode=1;profile-level-id=42001f"}, true},
		{VideoCodec{MimeType: "video/H264", ClockRate: 90000, Fmtp: "packetization-mode=1;profile-level-id=64001f"}, false}, // High in mode 0 only
		{VideoCodec{MimeType: "video/H264", ClockRate: 90000, Fmtp: "profile-level-id=64001f"}, true},
		{VideoCodec{MimeType: "video/AV1", ClockRate: 90000}, false},
	} {
		if got := offeredBy(chrome, tc.v); got != tc.want {
			t.Errorf("offeredBy(%+v) = %t, want %t", tc.v, got, tc.want)
		}
	}
}

func TestBrowse_BrowserVersion(t *testing.T) {
	for _, tc := range []struct{ name, ua, want string }{
		{"chrome", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/156.0.0.0 Safari/537.36", "156.0.0.0"},
		{"chrome", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.7390.55 Safari/537.36", "141.0.7390.55"},
		{"edge", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.3537.57", "141.0.3537.57"},
		{"firefox", "Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0", "153.0"},
		{"safari", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15", "26.0"},
		{"edge", "Mozilla/5.0 Chrome/141.0.0.0", "unknown"},
	} {
		if got := browserVersion(tc.name, tc.ua); got != tc.want {
			t.Errorf("browserVersion(%s, %q) = %q, want %q", tc.name, tc.ua, got, tc.want)
		}
	}
}

func TestBrowse_CountFreezes(t *testing.T) {
	// Pictures every 33 ms, one gap of 300 ms: at least 150 ms more than
	// the mean and three times it.
	times := []float64{0}
	for i := 1; i < 40; i++ {
		d := 33.0
		if i == 20 {
			d = 300
		}
		times = append(times, times[len(times)-1]+d)
	}
	if got := countFreezes(times); got != 1 {
		t.Errorf("countFreezes = %d, want 1", got)
	}
	if got := countFreezes(times[:20]); got != 0 {
		t.Errorf("countFreezes without the gap = %d, want 0", got)
	}
}
