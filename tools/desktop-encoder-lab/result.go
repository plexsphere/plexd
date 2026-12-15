package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// resultSchema is the version of every result file this lab writes.
const resultSchema = 1

// Meta describes the machine and the run a result file comes from.
type Meta struct {
	GOOS         string            `json:"goos"`
	GOARCH       string            `json:"goarch"`
	CPUModel     string            `json:"cpu_model"`
	CPUCount     int               `json:"cpu_count"`
	OSVersion    string            `json:"os_version"`
	ImageOS      string            `json:"image_os,omitempty"`
	ImageVersion string            `json:"image_version,omitempty"`
	RunURL       string            `json:"run_url,omitempty"`
	Commit       string            `json:"commit,omitempty"`
	GoVersion    string            `json:"go_version"`
	Started      string            `json:"started"`
	Browsers     map[string]string `json:"browsers,omitempty"`
	Notes        map[string]string `json:"notes,omitempty"`
}

// TargetsFile is what `targets` writes.
type TargetsFile struct {
	Schema  int         `json:"schema"`
	Meta    Meta        `json:"meta"`
	Targets []TargetRow `json:"targets"`
}

// TargetRow is one build of one library's one-call program for one target.
type TargetRow struct {
	Library string `json:"library"`
	Version string `json:"version,omitempty"`
	Variant string `json:"variant"`
	GOOS    string `json:"goos"`
	GOARCH  string `json:"goarch"`
	Built   bool   `json:"built"`
	// Error is the first line of the compiler's error when Built is false.
	Error string `json:"error,omitempty"`
	// SizeOverEmptyBytes is the stripped binary's size minus that of an
	// empty program for the same target.
	SizeOverEmptyBytes *int64 `json:"size_over_empty_bytes,omitempty"`
	// PTInterp is set for a Linux target: whether the ELF file has a
	// PT_INTERP header, that is whether it is dynamically linked.
	PTInterp    *bool  `json:"pt_interp,omitempty"`
	GoDirective string `json:"go_directive,omitempty"`
	Licence     string `json:"licence,omitempty"`
}

// LegFile is what one leg of the workflow uploads as <leg>.json: `encode`
// writes Meta and Encode, `browse` adds Capabilities and Browse.
type LegFile struct {
	Schema       int             `json:"schema"`
	Meta         Meta            `json:"meta"`
	Encode       []EncodeRow     `json:"encode,omitempty"`
	Capabilities []CapabilityRow `json:"capabilities,omitempty"`
	Browse       []BrowseRow     `json:"browse,omitempty"`
}

// EncodeRow is one run of one candidate on one scene in a child process
// held to two cores.
type EncodeRow struct {
	Candidate string `json:"candidate"`
	Build     string `json:"build"`
	Scene     string `json:"scene"`
	Backend   string `json:"backend,omitempty"`
	// Hardware is set for os-h264: what HasHardware reported.
	Hardware      *bool   `json:"hardware,omitempty"`
	FramesOffered int     `json:"frames_offered"`
	FramesEncoded int     `json:"frames_encoded"`
	FPS           float64 `json:"fps"`
	EncodeMSP50   float64 `json:"encode_ms_p50"`
	EncodeMSP95   float64 `json:"encode_ms_p95"`
	EncodeMSMax   float64 `json:"encode_ms_max"`
	// CPUCores is the process's CPU seconds over the run's length minus the
	// null row of the same scene; RawCPUCores is before the subtraction.
	CPUCores     float64 `json:"cpu_cores"`
	RawCPUCores  float64 `json:"raw_cpu_cores"`
	KbitS        float64 `json:"kbit_s"`
	PeakRSSBytes int64   `json:"peak_rss_bytes"`
	// SystemCPUCores is the same figure over all processes, on darwin.
	SystemCPUCores    *float64 `json:"system_cpu_cores,omitempty"`
	RawSystemCPUCores *float64 `json:"raw_system_cpu_cores,omitempty"`
	// Unavailable is the error of a candidate whose Open failed.
	Unavailable string `json:"unavailable,omitempty"`
	// Error is the last line of a child's stderr when it failed, or
	// "timeout".
	Error string `json:"error,omitempty"`
}

// CapabilityRow is what a browser's RTCRtpReceiver.getCapabilities('video')
// listed.
type CapabilityRow struct {
	Browser        string            `json:"browser"`
	BrowserVersion string            `json:"browser_version"`
	UserAgent      string            `json:"user_agent"`
	Codecs         []CodecCapability `json:"codecs"`
}

// CodecCapability is one entry of RTCRtpReceiver.getCapabilities('video').codecs.
type CodecCapability struct {
	MimeType    string `json:"mime_type"`
	ClockRate   int    `json:"clock_rate"`
	SDPFmtpLine string `json:"sdp_fmtp_line,omitempty"`
}

// Browse outcomes.
const (
	outcomeOK            = "ok"
	outcomeNotOffered    = "not offered"
	outcomeNotNegotiated = "not negotiated"
	outcomeNoConnection  = "no connection"
	outcomeTimeout       = "timeout"
)

// Browse conditions.
const (
	conditionClean    = "clean"
	conditionImpaired = "impaired"
)

// BrowseRow is one candidate sent to one browser under one condition.
type BrowseRow struct {
	Browser        string   `json:"browser"`
	BrowserVersion string   `json:"browser_version"`
	Candidate      string   `json:"candidate"`
	Condition      string   `json:"condition"`
	Outcome        string   `json:"outcome"`
	Backend        string   `json:"backend,omitempty"`
	Decoder        string   `json:"decoder,omitempty"`
	PowerEfficient *bool    `json:"power_efficient_decoder,omitempty"`
	FirstPictureMS *float64 `json:"first_picture_ms,omitempty"`
	FPS            *float64 `json:"fps,omitempty"`
	LatencyMSP50   *float64 `json:"latency_ms_p50,omitempty"`
	LatencyMSP95   *float64 `json:"latency_ms_p95,omitempty"`
	Freezes        *int     `json:"freezes,omitempty"`
	FramesDecoded  *int     `json:"frames_decoded,omitempty"`
	FramesDropped  *int     `json:"frames_dropped,omitempty"`
	NackCount      *int     `json:"nack_count,omitempty"`
	PLICount       *int     `json:"pli_count,omitempty"`
	// Misread holds the misread count per card, capture time, size and
	// colour pair. It is absent when a capture could not be read.
	Misread []Misread `json:"misread,omitempty"`
	// CropPNG is set on Chrome's clean rows: the five 11-pixel blocks of
	// card 0 from the capture at 1,000 ms, as a base64 PNG, for the page.
	CropPNG string `json:"crop_png,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Misread is the number of misread characters of one block of one capture.
type Misread struct {
	Card  int    `json:"card"`
	AtMS  int    `json:"at_ms"`
	Size  int    `json:"size"`
	Pair  string `json:"pair"`
	Count int    `json:"count"`
	Of    int    `json:"of"`
}

// collectMeta describes this machine and, from the environment GitHub
// Actions sets, this run. notes are k=v pairs from -note flags.
func collectMeta(notes []string) (Meta, error) {
	m := Meta{
		GOOS:         runtime.GOOS,
		GOARCH:       runtime.GOARCH,
		CPUModel:     cpuModel(),
		CPUCount:     runtime.NumCPU(),
		OSVersion:    osVersion(),
		ImageOS:      os.Getenv("ImageOS"),
		ImageVersion: os.Getenv("ImageVersion"),
		Commit:       os.Getenv("GITHUB_SHA"),
		GoVersion:    runtime.Version(),
		Started:      time.Now().UTC().Format(time.RFC3339),
	}
	if server, repo, id := os.Getenv("GITHUB_SERVER_URL"), os.Getenv("GITHUB_REPOSITORY"), os.Getenv("GITHUB_RUN_ID"); server != "" && repo != "" && id != "" {
		m.RunURL = server + "/" + repo + "/actions/runs/" + id
	}
	for _, n := range notes {
		k, v, ok := strings.Cut(n, "=")
		if !ok || k == "" {
			return Meta{}, fmt.Errorf("-note %q: want key=value", n)
		}
		if m.Notes == nil {
			m.Notes = map[string]string{}
		}
		m.Notes[k] = v
	}
	return m, nil
}

// cpuModel returns the CPU's model name, or "unknown".
func cpuModel() string {
	switch runtime.GOOS {
	case "linux":
		if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
			s := bufio.NewScanner(bytes.NewReader(data))
			for s.Scan() {
				if k, v, ok := strings.Cut(s.Text(), ":"); ok && strings.TrimSpace(k) == "model name" {
					return strings.TrimSpace(v)
				}
			}
		}
		if out, err := exec.Command("lscpu").Output(); err == nil {
			s := bufio.NewScanner(bytes.NewReader(out))
			for s.Scan() {
				if k, v, ok := strings.Cut(s.Text(), ":"); ok && strings.TrimSpace(k) == "Model name" {
					return strings.TrimSpace(v)
				}
			}
		}
	case "darwin":
		if out, err := exec.Command("sysctl", "-n", "machdep.cpu.brand_string").Output(); err == nil {
			return strings.TrimSpace(string(out))
		}
	case "windows":
		if out, err := exec.Command("reg", "query", `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0`, "/v", "ProcessorNameString").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				if _, v, ok := strings.Cut(line, "REG_SZ"); ok {
					return strings.TrimSpace(v)
				}
			}
		}
	}
	return "unknown"
}

// osVersion returns the operating system's name and version, or "unknown".
func osVersion() string {
	switch runtime.GOOS {
	case "linux":
		if data, err := os.ReadFile("/etc/os-release"); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
					return strings.Trim(v, `"`)
				}
			}
		}
	case "darwin":
		name, err1 := exec.Command("sw_vers", "-productName").Output()
		version, err2 := exec.Command("sw_vers", "-productVersion").Output()
		if err1 == nil && err2 == nil {
			return strings.TrimSpace(string(name)) + " " + strings.TrimSpace(string(version))
		}
	case "windows":
		if out, err := exec.Command("cmd", "/c", "ver").Output(); err == nil {
			return strings.TrimSpace(string(out))
		}
	}
	return "unknown"
}

// writeJSON writes v to path as indented JSON with a trailing newline.
func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// readResultFile reads a result file, a TargetsFile or a LegFile. A
// missing file is (nil, nil). The schema is read before anything else, so
// that a file with another schema is that error, however else its layout
// changed.
func readResultFile[T any](path string) (*T, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var head struct {
		Schema int `json:"schema"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if head.Schema != resultSchema {
		return nil, fmt.Errorf("%s: schema %d, want %d", path, head.Schema, resultSchema)
	}
	f := new(T)
	if err := json.Unmarshal(data, f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}
