// Command viewer is the far end of a desktop session for the desktop e2e suite:
// it attaches to a relay of the mock API, speaks the negotiation of the agent
// contract, receives the stream over WebRTC and decodes it. The suite drives it
// over HTTP, so that a shell script can ask what the viewer sees and make it
// type, click, scroll and copy.
//
// It shares no code with plexd on purpose. Both read the contract on their own,
// so a message one of them gets wrong does not pass because the other agrees.
//
//	POST   /{name}            attach: {"address":"mock-api:40123","token":"…"}
//	GET    /{name}            the state of the attach as JSON, see report
//	GET    /{name}/picture    the last picture as PNG
//	GET    /{name}/pixel      ?x=&y=, the colour around a point as #rrggbb
//	POST   /{name}/input      one message of the input channel per line, as is
//	POST   /{name}/clipboard  a text for the clipboard channel
//	DELETE /{name}            close the stream, as a viewer that leaves does
//
// A name stands for one attach, and attaching again under it replaces the one
// before. Nothing is sent that was not asked for, so a viewer left alone is one
// that only watches.
//
// With -relay-only every attach gathers relay candidates alone, as a browser
// whose iceTransportPolicy is "relay" does, so its stream comes up through a
// TURN server of the ready message or not at all.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pion/webrtc/v4"
)

// maxBody bounds what the suite posts. It is far over the contract's limit on a
// message, because the suite also sends messages past it.
const maxBody = 1 << 20

func main() {
	opts, err := parseFlags(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(0)
	}
	if err != nil {
		os.Exit(2)
	}
	srv := &http.Server{Addr: opts.listen, Handler: newControl(opts.policy).handler(), ReadHeaderTimeout: 10 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

// options are what the flags set.
type options struct {
	listen string
	// policy is the ICE transport policy of every attach.
	policy webrtc.ICETransportPolicy
}

// parseFlags reads the flags in args. On an error the flag set has printed it
// and the usage.
func parseFlags(args []string) (options, error) {
	flags := flag.NewFlagSet("viewer", flag.ContinueOnError)
	listen := flags.String("listen", ":9000", "address of the control API")
	relayOnly := flags.Bool("relay-only", false, "gather relay candidates alone, as the ICE transport policy relay does")
	if err := flags.Parse(args); err != nil {
		return options{}, err
	}
	opts := options{listen: *listen, policy: webrtc.ICETransportPolicyAll}
	if *relayOnly {
		opts.policy = webrtc.ICETransportPolicyRelay
	}
	return opts, nil
}

// control is the API the suite drives the viewer with.
type control struct {
	// policy is the ICE transport policy each attach starts with.
	policy webrtc.ICETransportPolicy

	mu       sync.Mutex
	attaches map[string]*attach
}

func newControl(policy webrtc.ICETransportPolicy) *control {
	return &control{policy: policy, attaches: make(map[string]*attach)}
}

func (c *control) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("POST /{name}", c.start)
	mux.HandleFunc("GET /{name}", c.with(func(w http.ResponseWriter, _ *http.Request, a *attach) error {
		w.Header().Set("Content-Type", "application/json")
		return json.NewEncoder(w).Encode(a.report())
	}))
	mux.HandleFunc("GET /{name}/picture", c.with(func(w http.ResponseWriter, _ *http.Request, a *attach) error {
		w.Header().Set("Content-Type", "image/png")
		return a.video.writePNG(w)
	}))
	mux.HandleFunc("GET /{name}/pixel", c.with(func(w http.ResponseWriter, r *http.Request, a *attach) error {
		x, xerr := strconv.Atoi(r.FormValue("x"))
		y, yerr := strconv.Atoi(r.FormValue("y"))
		if err := errors.Join(xerr, yerr); err != nil {
			return err
		}
		colour, err := a.video.colourAt(x, y)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "#%02x%02x%02x\n", colour.R, colour.G, colour.B)
		return err
	}))
	mux.HandleFunc("POST /{name}/input", c.with(func(w http.ResponseWriter, r *http.Request, a *attach) error {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			return err
		}
		for line := range strings.Lines(string(body)) {
			if err := a.send(channelInput, strings.TrimSuffix(line, "\n")); err != nil {
				return err
			}
		}
		return nil
	}))
	mux.HandleFunc("POST /{name}/clipboard", c.with(func(w http.ResponseWriter, r *http.Request, a *attach) error {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			return err
		}
		message, err := clipboardMessage(string(body))
		if err != nil {
			return err
		}
		return a.send(channelClipboard, message)
	}))
	mux.HandleFunc("DELETE /{name}", c.with(func(_ http.ResponseWriter, _ *http.Request, a *attach) error {
		a.close()
		return nil
	}))
	return mux
}

// start attaches and answers at once: what becomes of it is in the report.
func (c *control) start(w http.ResponseWriter, r *http.Request) {
	var request attachRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&request); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if request.Protocol == 0 {
		request.Protocol = 1
	}
	a := newAttach(c.policy)
	name := r.PathValue("name")
	c.mu.Lock()
	old := c.attaches[name]
	c.attaches[name] = a
	c.mu.Unlock()
	if old != nil {
		old.close()
	}
	go a.run(request)
}

// with looks the attach of the request up. An error of do is the suite's: it
// asked for something the stream does not have.
func (c *control) with(do func(http.ResponseWriter, *http.Request, *attach) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		a := c.attaches[r.PathValue("name")]
		c.mu.Unlock()
		if a == nil {
			http.Error(w, "no attach has this name", http.StatusNotFound)
			return
		}
		if err := do(w, r, a); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
		}
	}
}
