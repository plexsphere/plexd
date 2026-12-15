package main

// The stand-in for a browser that the browse tests start through the
// launchBrowser seam. It is a goroutine, not a process, that does what
// web/lab.js does with a second Pion peer: it loads the page, posts the
// capabilities it is given, answers every offer, decodes VP8 with govpx and
// the picture channel's tiles with the image decoders, keeps a canvas of the
// picture it shows, reads the strip of every picture, posts the canvas 200
// and 1,000 ms after a card first shows, and posts its end. Its knobs make it
// misbehave the way TestBrowse_Outcomes needs.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/interceptor"
	"github.com/pion/logging"
	"github.com/pion/rtcp"
	"github.com/pion/rtp/codecs"
	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media"
	"github.com/pion/webrtc/v4/pkg/media/samplebuilder"
	"github.com/thesyncim/govpx"
)

// standInUserAgent is the user agent the stand-in posts; browse reads the
// version 999.0.0.0 from it for chrome.
const standInUserAgent = "Mozilla/5.0 (X11; Linux x86_64) desktop-encoder-lab stand-in HeadlessChrome/999.0.0.0"

// standInVP8 is the capability list of a stand-in that receives VP8 only.
var standInVP8 = []CodecCapability{{MimeType: "video/VP8", ClockRate: 90000}}

// standIn launches stand-ins and counts what they did.
type standIn struct {
	codecs []CodecCapability

	rejectMedia        bool // answer with port 0 on the media section
	dropFingerprint    bool // answer without the DTLS fingerprint
	foreignCredentials bool // answer with ICE credentials the stand-in's agent does not use
	noEnd              bool // never post the end of a run

	mu       sync.Mutex
	launches int
	stops    int
	offers   int
	problems []string
}

// useStandIn makes browse start s in place of a browser for the rest of
// the test.
func useStandIn(t *testing.T, s *standIn) {
	t.Helper()
	prev := launchBrowser
	launchBrowser = s.launch
	t.Cleanup(func() { launchBrowser = prev })
}

func (s *standIn) counts() (launches, stops, offers int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.launches, s.stops, s.offers
}

// problem records something the stand-in met that a browser's page would
// not: the test fails on it.
func (s *standIn) problem(format string, a ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.problems = append(s.problems, fmt.Sprintf(format, a...))
}

// check fails the test with every problem the stand-ins met.
func (s *standIn) check(t *testing.T) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.problems {
		t.Errorf("stand-in: %s", p)
	}
}

func (s *standIn) launch(b browserSpec, pageURL string, log io.Writer) (browserProcess, error) {
	s.mu.Lock()
	s.launches++
	s.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	p := &standInProcess{owner: s, cancel: cancel, done: make(chan struct{}), log: &stopWriter{w: log}}
	go func() {
		defer close(p.done)
		if err := s.serve(ctx, pageURL, p.log); err != nil && ctx.Err() == nil && !errors.Is(err, errGoneForStandIn) {
			s.problem("%s: %v", b.Name, err)
		}
	}()
	return p, nil
}

// standInProcess is a running stand-in. Stop ends it, as killing a browser
// ends its page.
type standInProcess struct {
	owner  *standIn
	cancel context.CancelFunc
	done   chan struct{}
	log    *stopWriter

	once sync.Once
	err  error
}

func (p *standInProcess) Stop() error {
	p.once.Do(func() {
		p.cancel()
		select {
		case <-p.done:
		case <-time.After(30 * time.Second):
			p.err = errors.New("the stand-in did not stop within 30 s")
		}
		p.log.stop()
		p.owner.mu.Lock()
		p.owner.stops++
		p.owner.mu.Unlock()
	})
	return p.err
}

// stopWriter writes to the browser's log until the stand-in stops; browse
// closes the log then, while Pion's goroutines may still log.
type stopWriter struct {
	mu      sync.Mutex
	w       io.Writer
	stopped bool
}

func (w *stopWriter) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return len(b), nil
	}
	return w.w.Write(b)
}

func (w *stopWriter) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.stopped = true
}

// errGoneForStandIn is the lab's 410: the page stops without a problem.
var errGoneForStandIn = errors.New("gone")

// pageClient makes the page's requests.
type pageClient struct {
	ctx     context.Context
	base    string
	session string
}

func (c *pageClient) do(method, path string, query map[string]string, body []byte, contentType string) ([]byte, error) {
	q := url.Values{"s": {c.session}}
	for k, v := range query {
		q.Set(k, v)
	}
	req, err := http.NewRequestWithContext(c.ctx, method, c.base+path+"?"+q.Encode(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusGone:
		return nil, fmt.Errorf("%s %s: %w", method, path, errGoneForStandIn)
	case resp.StatusCode/100 != 2:
		return nil, fmt.Errorf("%s %s: %s %s", method, path, resp.Status, strings.TrimSpace(string(data)))
	}
	return data, nil
}

func (c *pageClient) postJSON(path string, query map[string]string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = c.do(http.MethodPost, path, query, data, "application/json")
	return err
}

// poll asks a long poll again while the lab answers {"again": true}.
func (c *pageClient) poll(path string, query map[string]string, v any) error {
	for {
		data, err := c.do(http.MethodGet, path, query, nil, "")
		if err != nil {
			return err
		}
		var again struct {
			Again bool `json:"again"`
		}
		if err := json.Unmarshal(data, &again); err != nil {
			return fmt.Errorf("GET %s: %w", path, err)
		}
		if !again.Again {
			return json.Unmarshal(data, v)
		}
	}
}

// serve is the page: it loads, posts the capabilities and takes one run
// after the other until the lab has none left or ends the session.
func (s *standIn) serve(ctx context.Context, pageURL string, log io.Writer) error {
	u, err := url.Parse(pageURL)
	if err != nil {
		return err
	}
	c := &pageClient{ctx: ctx, base: u.Scheme + "://" + u.Host, session: u.Query().Get("s")}
	page, err := c.do(http.MethodGet, "/", nil, nil, "")
	if err != nil {
		return err
	}
	if !bytes.Contains(page, []byte(`src="lab.js"`)) {
		return fmt.Errorf("the page does not load lab.js:\n%s", page)
	}
	if script, err := c.do(http.MethodGet, "/lab.js", nil, nil, ""); err != nil {
		return err
	} else if !bytes.Contains(script, []byte("/capabilities")) {
		return errors.New("lab.js does not post the capabilities")
	}

	codecs := make([]map[string]any, 0, len(s.codecs))
	for _, cc := range s.codecs {
		codecs = append(codecs, map[string]any{"mime_type": cc.MimeType, "clock_rate": cc.ClockRate, "sdp_fmtp_line": cc.SDPFmtpLine})
	}
	if err := c.postJSON("/capabilities", nil, map[string]any{"user_agent": standInUserAgent, "codecs": codecs}); err != nil {
		return err
	}
	for {
		var job struct {
			Done   bool                      `json:"done"`
			Run    string                    `json:"run"`
			Kind   string                    `json:"kind"`
			Width  int                       `json:"width"`
			Height int                       `json:"height"`
			Offer  webrtc.SessionDescription `json:"offer"`
		}
		if err := c.poll("/next", nil, &job); err != nil {
			return err
		}
		if job.Done {
			return nil
		}
		s.mu.Lock()
		s.offers++
		s.mu.Unlock()
		r := &standInRun{c: c, id: job.Run, kind: job.Kind, log: log, cards: map[int]bool{}}
		if job.Width != frameWidth || job.Height != frameHeight {
			return fmt.Errorf("run %s: a canvas of %dx%d, want %dx%d", job.Run, job.Width, job.Height, frameWidth, frameHeight)
		}
		if err := s.runJob(r, job.Offer); err != nil {
			return fmt.Errorf("run %s: %w", job.Run, err)
		}
	}
}

// standInRun is one run on the stand-in's page.
type standInRun struct {
	c    *pageClient
	id   string
	kind string
	log  io.Writer

	work workQueue

	mu      sync.Mutex
	video   *image.YCbCr  // the picture shown, for a video run
	tiles   *tileReceiver // the picture shown, for a tiles run
	frames  [][2]float64
	cards   map[int]bool
	settled bool // no capture is scheduled any more
	decoded int
	plis    int
	errs    []string

	captures sync.WaitGroup
}

func (r *standInRun) query() map[string]string { return map[string]string{"run": r.id} }

func (r *standInRun) note(format string, a ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errs = append(r.errs, fmt.Sprintf(format, a...))
}

// newStandInPeer is the stand-in's peer connection: host candidates on
// loopback only, over UDP4, with the default codecs and interceptors, so
// that it asks for lost packets and reports as a browser does.
func newStandInPeer(log io.Writer) (*webrtc.PeerConnection, error) {
	var se webrtc.SettingEngine
	se.LoggerFactory = &logging.DefaultLoggerFactory{Writer: log, DefaultLogLevel: logging.LogLevelWarn}
	// The replay window of WebRTC's SRTP sessions. Pion's default of 64
	// packets refuses a retransmission that arrives after a key frame's
	// burst moved on, so the impaired condition would never show a picture.
	se.SetSRTPReplayProtectionWindow(1024)
	se.SetIncludeLoopbackCandidate(true)
	se.SetIPFilter(func(ip net.IP) bool { return ip.IsLoopback() })
	se.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
	se.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	me := &webrtc.MediaEngine{}
	if err := me.RegisterDefaultCodecs(); err != nil {
		return nil, err
	}
	ir := &interceptor.Registry{}
	if err := webrtc.RegisterDefaultInterceptors(me, ir); err != nil {
		return nil, err
	}
	api := webrtc.NewAPI(webrtc.WithMediaEngine(me), webrtc.WithSettingEngine(se), webrtc.WithInterceptorRegistry(ir))
	return api.NewPeerConnection(webrtc.Configuration{})
}

// runJob answers the offer, shows what arrives until the lab says the
// stream is over, and posts the end.
func (s *standIn) runJob(r *standInRun, offer webrtc.SessionDescription) (err error) {
	pc, err := newStandInPeer(r.log)
	if err != nil {
		return err
	}
	r.work.start()
	var (
		recvMu   sync.Mutex
		closing  bool
		receives sync.WaitGroup
	)
	// begin reports whether a receive goroutine may start; none does once
	// the run is being closed.
	begin := func() bool {
		recvMu.Lock()
		defer recvMu.Unlock()
		if closing {
			return false
		}
		receives.Add(1)
		return true
	}
	var dec *govpx.VP8Decoder
	defer func() {
		recvMu.Lock()
		closing = true
		recvMu.Unlock()
		_ = pc.Close()
		receives.Wait()
		r.work.stop()
		r.captures.Wait()
		if dec != nil {
			_ = dec.Close()
		}
	}()

	switch r.kind {
	case "video":
		if dec, err = govpx.NewVP8Decoder(govpx.DecoderOptions{}); err != nil {
			return err
		}
		r.video = image.NewYCbCr(image.Rect(0, 0, frameWidth, frameHeight), image.YCbCrSubsampleRatio420)
		pc.OnTrack(func(track *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
			if !begin() {
				return
			}
			defer receives.Done()
			r.readTrack(pc, track, dec)
		})
	case "tiles":
		r.tiles = newTileReceiver(frameWidth, frameHeight)
		pc.OnDataChannel(func(dc *webrtc.DataChannel) {
			if dc.Label() != "picture" {
				return
			}
			dc.OnMessage(func(msg webrtc.DataChannelMessage) {
				data := bytes.Clone(msg.Data)
				r.work.push(func() { r.receiveTile(data) })
			})
		})
	default:
		return fmt.Errorf("unknown kind %q", r.kind)
	}

	if err := pc.SetRemoteDescription(offer); err != nil {
		return fmt.Errorf("SetRemoteDescription: %w", err)
	}
	answer, err := pc.CreateAnswer(nil)
	if err != nil {
		return fmt.Errorf("CreateAnswer: %w", err)
	}
	gathered := webrtc.GatheringCompletePromise(pc)
	if err := pc.SetLocalDescription(answer); err != nil {
		return fmt.Errorf("SetLocalDescription: %w", err)
	}
	select {
	case <-gathered:
	case <-r.c.ctx.Done():
		return r.c.ctx.Err()
	}
	if err := r.c.postJSON("/answer", r.query(), map[string]string{"type": "answer", "sdp": s.misbehave(pc.LocalDescription().SDP)}); err != nil {
		return err
	}

	var reply struct {
		End   bool   `json:"end"`
		Abort string `json:"abort"`
	}
	if err := r.c.poll("/wait", r.query(), &reply); err != nil {
		return err
	}
	if reply.Abort != "" {
		fmt.Fprintf(r.log, "run %s: %s\n", r.id, reply.Abort)
		return nil
	}
	if !reply.End {
		return errors.New("/wait answered neither end nor abort")
	}
	if s.noEnd {
		<-r.c.ctx.Done()
		return r.c.ctx.Err()
	}
	// As the page settles: the pictures that arrived are shown, then every
	// capture is posted.
	if err := r.work.settle(r.c.ctx, 300*time.Millisecond); err != nil {
		return err
	}
	r.mu.Lock()
	r.settled = true
	r.mu.Unlock()
	r.captures.Wait()

	r.mu.Lock()
	stats := map[string]any{"decoder_implementation": "image decoders (stand-in)"}
	if r.kind == "video" {
		var times []float64
		for _, f := range r.frames {
			times = append(times, f[1])
		}
		stats = map[string]any{
			"frames_decoded":         r.decoded,
			"freeze_count":           countFreezes(times),
			"decoder_implementation": "govpx (stand-in)",
			"pli_count":              r.plis,
		}
	}
	end := map[string]any{"frames": r.frames, "stats": stats, "errors": r.errs}
	if r.frames == nil {
		end["frames"] = [][2]float64{}
	}
	if r.errs == nil {
		end["errors"] = []string{}
	}
	data, err := json.Marshal(end)
	r.mu.Unlock()
	if err != nil {
		return err
	}
	_, err = r.c.do(http.MethodPost, "/end", r.query(), data, "application/json")
	return err
}

var (
	sdpMediaPort = regexp.MustCompile(`(?m)^m=(video|application) [0-9]+ `)
	sdpUfrag     = regexp.MustCompile(`(?m)^a=ice-ufrag:[^\r\n]*`)
	sdpPwd       = regexp.MustCompile(`(?m)^a=ice-pwd:[^\r\n]*`)
	sdpPrint     = regexp.MustCompile(`(?m)^a=fingerprint:.*\r?\n`)
)

// misbehave changes the answer the way the stand-in's knobs ask.
func (s *standIn) misbehave(sdp string) string {
	if s.rejectMedia {
		sdp = sdpMediaPort.ReplaceAllString(sdp, "m=$1 0 ")
	}
	if s.dropFingerprint {
		sdp = sdpPrint.ReplaceAllString(sdp, "")
	}
	if s.foreignCredentials {
		sdp = sdpUfrag.ReplaceAllString(sdp, "a=ice-ufrag:standinforeign")
		sdp = sdpPwd.ReplaceAllString(sdp, "a=ice-pwd:standinforeignstandinforeignpw")
	}
	return sdp
}

// readTrack builds VP8 frames from the track's packets and queues them for
// the decoder.
func (r *standInRun) readTrack(pc *webrtc.PeerConnection, track *webrtc.TrackRemote, dec *govpx.VP8Decoder) {
	if !strings.EqualFold(track.Codec().MimeType, webrtc.MimeTypeVP8) {
		r.note("a track of %s, want VP8", track.Codec().MimeType)
		return
	}
	needKey := false
	var lastPLI time.Time
	requestKey := func() {
		needKey = true
		if time.Since(lastPLI) < 200*time.Millisecond {
			return
		}
		lastPLI = time.Now()
		r.mu.Lock()
		r.plis++
		r.mu.Unlock()
		_ = pc.WriteRTCP([]rtcp.Packet{&rtcp.PictureLossIndication{MediaSSRC: uint32(track.SSRC())}})
	}
	sb := samplebuilder.New(1000, &codecs.VP8Packet{}, track.Codec().ClockRate)
	for {
		pkt, _, err := track.ReadRTP()
		if err != nil {
			return
		}
		sb.Push(pkt)
		for sample := sb.Pop(); sample != nil; sample = sb.Pop() {
			r.work.push(func() {
				if sample.PrevDroppedPackets > 0 {
					fmt.Fprintf(r.log, "run %s: %d packets lost before a frame\n", r.id, sample.PrevDroppedPackets)
					requestKey()
				}
				r.decodeVideo(dec, sample, &needKey, requestKey)
			})
		}
	}
}

// decodeVideo decodes one frame and shows it. needKey and requestKey are
// used by the work queue's goroutine only.
func (r *standInRun) decodeVideo(dec *govpx.VP8Decoder, sample *media.Sample, needKey *bool, requestKey func()) {
	key := len(sample.Data) > 0 && sample.Data[0]&1 == 0
	if *needKey && !key {
		return
	}
	if err := dec.Decode(sample.Data); err != nil {
		fmt.Fprintf(r.log, "run %s: decode: %v\n", r.id, err)
		requestKey()
		return
	}
	*needKey = false
	img, ok := dec.NextFrame()
	if !ok {
		return
	}
	if img.Width != frameWidth || img.Height != frameHeight || img.BitDepth > 8 {
		r.note("a decoded picture of %dx%d, %d bits", img.Width, img.Height, img.BitDepth)
		return
	}
	r.mu.Lock()
	r.decoded++
	copyPlane(r.video.Y, r.video.YStride, img.Y, img.YStride, frameWidth, frameHeight)
	cw, ch := (frameWidth+1)/2, (frameHeight+1)/2
	copyPlane(r.video.Cb, r.video.CStride, img.U, img.UStride, cw, ch)
	copyPlane(r.video.Cr, r.video.CStride, img.V, img.VStride, cw, ch)
	strip := image.NewRGBA(image.Rect(0, 0, frameWidth, stripHeight))
	ycbcrToRGBA(strip, r.video)
	r.mu.Unlock()
	r.picture(strip)
}

// stripHeight is the height of the frame strip at the top of a picture.
const stripHeight = 16

func copyPlane(dst []byte, dstStride int, src []byte, srcStride, width, height int) {
	for y := range height {
		copy(dst[y*dstStride:y*dstStride+width], src[y*srcStride:y*srcStride+width])
	}
}

// ycbcrToRGBA converts src into the rows of dst by BT.601 with limited
// range, the inverse of what the Go encoders convert with and what a
// browser assumes for VP8.
func ycbcrToRGBA(dst *image.RGBA, src *image.YCbCr) {
	b := dst.Rect.Intersect(src.Rect)
	clamp := func(v int32) uint8 {
		v = (v + 1<<15) >> 16
		return uint8(max(0, min(255, v)))
	}
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			yy := (int32(src.Y[src.YOffset(x, y)]) - 16) * 76309
			ci := src.COffset(x, y)
			cb := int32(src.Cb[ci]) - 128
			cr := int32(src.Cr[ci]) - 128
			o := dst.PixOffset(x, y)
			dst.Pix[o+0] = clamp(yy + 104597*cr)
			dst.Pix[o+1] = clamp(yy - 25675*cb - 53279*cr)
			dst.Pix[o+2] = clamp(yy + 132201*cb)
			dst.Pix[o+3] = 0xff
		}
	}
}

// receiveTile passes one picture channel message to the tile receiver and
// shows the picture when the message ends a frame.
func (r *standInRun) receiveTile(msg []byte) {
	r.mu.Lock()
	ended, err := r.tiles.receive(msg)
	var strip *image.RGBA
	if ended {
		strip = image.NewRGBA(image.Rect(0, 0, frameWidth, stripHeight))
		copy(strip.Pix, r.tiles.picture.Pix)
	}
	r.mu.Unlock()
	if err != nil {
		r.note("tiles: %v", err)
		return
	}
	if ended {
		r.picture(strip)
	}
}

// picture records the picture just shown, by the strip at the top of img,
// and schedules the captures of a card shown for the first time.
func (r *standInRun) picture(img *image.RGBA) {
	t := unixMS(time.Now())
	frame, card, err := readStrip(img)
	if err != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.frames = append(r.frames, [2]float64{float64(frame), t})
	if card >= cardCount || r.cards[card] || r.settled {
		return
	}
	r.cards[card] = true
	for _, at := range browseCaptureTimes {
		r.captures.Add(1)
		time.AfterFunc(time.Duration(at)*time.Millisecond, func() {
			defer r.captures.Done()
			r.capture(card, at)
		})
	}
}

// capture posts the canvas as PNG.
func (r *standInRun) capture(card, at int) {
	canvas := image.NewRGBA(image.Rect(0, 0, frameWidth, frameHeight))
	r.mu.Lock()
	if r.video != nil {
		ycbcrToRGBA(canvas, r.video)
	} else {
		copy(canvas.Pix, r.tiles.picture.Pix)
	}
	r.mu.Unlock()
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestSpeed}
	if err := enc.Encode(&buf, canvas); err != nil {
		r.note("capture of card %d at %d ms: %v", card, at, err)
		return
	}
	query := r.query()
	query["card"] = strconv.Itoa(card)
	query["at"] = strconv.Itoa(at)
	if _, err := r.c.do(http.MethodPost, "/capture", query, buf.Bytes(), "image/png"); err != nil && r.c.ctx.Err() == nil && !errors.Is(err, errGoneForStandIn) {
		r.note("capture of card %d at %d ms: %v", card, at, err)
	}
}

// workQueue runs the decoding of a run on one goroutine, in the order the
// work arrived and without a bound, as a page's decoder queue does.
type workQueue struct {
	mu      sync.Mutex
	cond    *sync.Cond
	items   []func()
	busy    bool
	stopped bool
	last    time.Time // when the last item arrived
	done    chan struct{}
}

func (q *workQueue) start() {
	q.cond = sync.NewCond(&q.mu)
	q.done = make(chan struct{})
	q.last = time.Now()
	go func() {
		defer close(q.done)
		q.mu.Lock()
		defer q.mu.Unlock()
		for {
			for len(q.items) == 0 && !q.stopped {
				q.cond.Wait()
			}
			if q.stopped {
				return
			}
			f := q.items[0]
			q.items = q.items[1:]
			q.busy = true
			q.mu.Unlock()
			f()
			q.mu.Lock()
			q.busy = false
		}
	}()
}

func (q *workQueue) push(f func()) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stopped {
		return
	}
	q.items = append(q.items, f)
	q.last = time.Now()
	q.cond.Signal()
}

// settle waits until the queue is empty and no work arrived for quiet.
func (q *workQueue) settle(ctx context.Context, quiet time.Duration) error {
	for {
		q.mu.Lock()
		idle := len(q.items) == 0 && !q.busy && time.Since(q.last) >= quiet
		q.mu.Unlock()
		if idle {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// stop drops the work that waits and waits for the work that runs.
func (q *workQueue) stop() {
	q.mu.Lock()
	q.stopped = true
	q.items = nil
	q.cond.Broadcast()
	q.mu.Unlock()
	<-q.done
}
