---
title: Desktop Video Encoder Decision
package: tools/desktop-encoder-lab
---

# Desktop Video Encoder Decision

plexd serves no desktop session yet. [plexsphere/plexsphere#1226](https://github.com/plexsphere/plexsphere/issues/1226) adds a `desktop` session kind in which plexd streams a Node's screen to a browser over WebRTC, and [#289](https://github.com/plexsphere/plexd/issues/289) builds that stream in plexd. This page records which encoder #289 will use on Linux, macOS and Windows, and which one it falls back to. The candidates were measured by `tools/desktop-encoder-lab`, a Go module of its own inside this repository, on GitHub-hosted runners through the workflow `.github/workflows/desktop-encoder-lab.yml`, and a rule the author fixed before the measurement chose from the figures.

The tables of the decision and of the measurements are written by the lab's `report` subcommand from the result files under `tools/desktop-encoder-lab/results/`, the artifacts of one workflow run, committed unchanged, so no measured figure on this page is typed by hand. The lab's test `TestReport_PageMatchesResults` fails when a table and the files disagree. It runs in the lab's workflow, which runs on pull requests that change the lab or the workflow, not on a pull request that changes only this page; `report -check` checks the page by hand, as [the last section](#how-to-repeat-the-measurement) shows.

## Decision

For each operating system the table names the chosen encoder, with its library and version or the system interface it uses, what the browser decodes (a video track with its codec and `fmtp` line, or the image format of tiles on the `picture` data channel), and the fallback. Where no candidate passed, the table says that no candidate qualifies and names each candidate's first failing gate with its figures; no encoder is then chosen by judgement.

<!-- lab:decision:begin -->
<!-- lab:decision:end -->

To be filled in from the run: the choice and the fallback of each operating system in words, with any condition the rule attached to them.

### What adopting it costs

plexd's root module says `go 1.26.0`, and its workflows install Go with `go-version: '1.26'`. govpx v0.5.3, the library of the three Go encoders, says `go 1.27.4`, so a Go encoder, chosen or as the fallback, raises plexd's `go` directive to 1.27.4, and the workflows' `go-version` with it. hwmediacodec v0.6.0, the library of `os-h264`, says `go 1.27.0`, which 1.27.4 covers. The tile encoders need no newer Go: `image/jpeg` and `image/png` are in the standard library, and nativewebp v1.3.0 says `go 1.22.2`. The chosen library and the fallback's library become requirements of the root `go.mod`; how plexd pins or forks them is #289's decision.

No build tag is part of the cost. The lab is built with `-tags go264_nohwaccel` only because it imports go.264, whose VA-API and NVENC backends would otherwise make its Linux binary dynamic; go.264 can never be chosen, so plexd never imports it. govpx needs no tag, and since a plain `go build` decides, #289 builds plexd as `.github/workflows/release.yml` does, with `CGO_ENABLED=0` and no `GOEXPERIMENT`.

An import of hwmediacodec has to be confined to files whose names end in `_darwin.go` or `_windows.go`, as the lab confines it to `cand_os_darwin.go` and `cand_os_windows.go`. On Linux the package reaches NVENC, Intel VPL and VA-API through purego, and a `dlopen` without cgo gives the Linux binary a `PT_INTERP` header: such a binary does not start in `gcr.io/distroless/static-debian12`, the base of plexd's image (`deploy/docker/Dockerfile`), and the build for `linux/mipsle` fails in purego v0.11.1. The file name keeps the import out of every Linux target, as it keeps purego out of them today (`internal/metrics/mach_darwin.go`, `internal/tunnel/pty_darwin.go`). A Linux Node therefore has no `os-h264`, and a Node whose VideoToolbox or Media Foundation encoder is missing at run time uses the fallback.

## The rules

The author of [#288](https://github.com/plexsphere/plexd/issues/288) set these rules on 2026-12-15, before anything was measured:

- An encoder compiled into plexd must be royalty-free: VP8, VP9 and the image formats of the tiles. `github.com/oops1/go.264` is measured as a reference row and can never be chosen. H.264 from an operating system's own encoder is eligible.
- macOS and Windows are measured on GitHub-hosted runners only. No figure from other hardware enters the record.
- The harness is committed as a nested module, with a workflow and the result files.
- Chrome, Edge, Firefox and Safari must all decode a chosen encoding.
- A library that is months old and has one maintainer is eligible. The record states its age, maintainers, licence and the exact version measured. How plexd pins or forks it stays with #289.
- A plain `go build` decides. Figures from a build with `GOEXPERIMENT=simd` are recorded beside it and qualify nothing.
- The reference picture is 1920x1080 at up to 30 frames per second, 8 bits per channel. No other size is measured.
- A candidate fits the Node when, held to 2 CPU cores, it delivers at least 15 frames per second on full-screen scrolling text at no more than 1.0 core and 10,000 kbit/s, and uses no more than 0.05 core on an idle screen.
- Text is legible when, 1,000 ms after the picture stopped changing, at most 1 % of the characters of 11-pixel monospace text are misread in each of five colour pairs.

### The six gates

`report` evaluates six gates per candidate and operating system. The cost and browser gates read the operating system's deciding leg, `linux-amd64`, `darwin-arm64` or `windows-amd64`; the other three legs, `linux-arm64`, `darwin-amd64` and `windows-arm64`, are shown beside them.

1. Build: the library builds for every release target of the operating system with `CGO_ENABLED=0`, and no Linux binary has a `PT_INTERP` header. `os-h264` is judged on darwin and windows only.
2. Licence: `go-h264` fails; every other candidate passes.
3. Plain build: only rows of the plain build are read, so a row of the `GOEXPERIMENT=simd` build never rescues a failing plain row.
4. Browsers: the outcome is `ok` on the `clean` condition in Chrome, Edge and Firefox on the operating system's deciding leg, and in Safari on `darwin-arm64`. For `os-h264` on Windows, Safari's evidence is the `os-h264` row of `darwin-arm64`, an H.264 baseline stream from another encoder.
5. Cost: on `scroll`, at least 15 frames per second, at most 1.0 core and at most 10,000 kbit/s; on `idle`, at most 0.05 core. For `os-h264` on macOS the larger of the lab's own CPU time and that of all processes counts, because VideoToolbox may encode in a system service outside the lab's process.
6. Legibility: at 11 pixels and 1,000 ms, on `clean`, at most 2 of 200 characters misread in each of the five colour pairs on each of the three cards, in every browser of gate 4. A capture that is missing or could not be read fails the gate.

### The choice

The choice for an operating system is the first candidate that passes all six gates, in this order: `os-h264`; then the Go encoders, the one with fewer cores on `scroll` first; then the tile encoders, the one with fewer kbit/s on `scroll` first. The fallback is the next candidate that passes and is not an operating system encoder, because a Node whose VideoToolbox or Media Foundation encoder is missing at run time needs one. A candidate that passes on its deciding leg and fails gate 5 on the other architecture of its operating system is chosen, and the decision says so. When no candidate passes on an operating system, the decision says that no candidate qualifies, with each candidate's first failing gate and its figures.

## Candidates

| ID | Class | Encoder | What the browser decodes |
|----|-------|---------|--------------------------|
| `os-h264` | operating system, darwin and windows only | the system's H.264 encoder through `github.com/shibukawa/hwmediacodec` v0.6.0: VideoToolbox on macOS, Media Foundation on Windows, baseline profile, software fallback allowed | H.264 video track |
| `go-vp8` | Go | `github.com/thesyncim/govpx` v0.5.3, VP8 | VP8 video track |
| `go-vp9` | Go | govpx v0.5.3, VP9 profile 0 | VP9 video track, `profile-id=0` |
| `go-vp9-444` | Go | govpx v0.5.3, VP9 profile 1 at 4:4:4 | VP9 video track, `profile-id=1` |
| `go-h264` | Go, reference only | `github.com/oops1/go.264` v1.14.0, software, CABAC | H.264 video track |
| `tiles-jpeg` | tiles | `image/jpeg`, quality 85 | JPEG tiles on a `picture` data channel |
| `tiles-png` | tiles | `image/png`, `png.BestSpeed` | PNG tiles on a `picture` data channel |
| `tiles-webp` | tiles | `github.com/HugoSmits86/nativewebp` v1.3.0, lossless | WebP tiles on a `picture` data channel |
| `null` | baseline | encodes nothing | nothing; its CPU time is the cost of drawing the scene |

Every video encoder runs at a constant 8,000 kbit/s and 30 frames per second, at its real-time deadline, in its screen-content mode where it has one, on two threads, with a key frame only on the first frame and when the browser asks for one. The three govpx candidates run at speed preset 8, the preset govpx's VP9 encoder chooses for real time by itself; govpx's own choice for VP8 stays at speed 4, its slowest real-time preset, at 1920x1080, because it times each frame against a fixed share of the frame's budget rather than the real encode time. The colour conversion from RGBA, to I420 or to I444 for `go-vp9-444`, is part of each encode, so its cost counts. A tile encoder compares each frame with the one before on a grid of 128x128 cells, merges changed cells that are neighbours in a row into one rectangle, encodes each rectangle, and sends the result in messages of at most 16,384 bytes; a frame without a change sends nothing. That framing serves the measurement, and whether #289 keeps it is #289's decision if tiles are chosen. A candidate whose encoder cannot be opened on a runner, such as `os-h264` without the system encoder, is recorded as unavailable with the error text.

The operating system's encoders on Linux, VA-API, NVENC and Intel VPL, are not candidates: they are reached through `dlopen`, which makes the Linux binary dynamic, so they fail the build gate before any speed matters. `github.com/gen2brain/gav1d` v0.4.1 encodes AV1 all-intra at 4:2:0 only, so it is neither a video encoder for a stream nor a sharper tile format, and is not measured.

To be filled in from the run: Age, first tag, maintainers and licence of each library are filled in from the run.

## Build targets

`lab targets` builds a one-call program of each library with `CGO_ENABLED=0 go build -ldflags "-s -w"` for the seven release targets, go.264 with and without `-tags go264_nohwaccel` and govpx with and without `GOEXPERIMENT=simd`. A row is one build: whether it built or the compiler's first error line, the size over an empty program, for a Linux target whether the binary has a `PT_INTERP` header and is therefore dynamically linked, and the library's `go` directive and licence.

<!-- lab:targets:begin -->
<!-- lab:targets:end -->

## Cost on the Node

`lab encode` runs every candidate available on a leg on the scenes `idle`, `typing`, `scroll`, `drag` and `motion`, each in a child process held to two cores that is offered 300 frames at 30 per second; a frame that falls due while the encoder is busy replaces the one waiting and counts as dropped. Cores are the child's CPU time over the run minus that of `null` on the same scene, so 1.0 means one core busy for the whole run, and rows of the `GOEXPERIMENT=simd` build stand beside the plain rows without qualifying anything.

<!-- lab:cost:begin -->
<!-- lab:cost:end -->

## Arrival in the browser

`lab browse` sends the `card` scene for 9 s and then `scroll` for 6 s to each browser over WebRTC, the lab being the offerer as a Node is, once on a `clean` path and once `impaired`, with every datagram in both directions delayed by 50 ms and 2 % of them dropped. A row is one browser, candidate and condition: its outcome (`ok`, `not offered`, `not negotiated`, `no connection` or `timeout`), the decoder the browser used, the time to the first picture, the frame rate, the latency from the lab's send to the browser's picture at the 50th and 95th percentile, and the freezes.

<!-- lab:browsers:begin -->
<!-- lab:browsers:end -->

## Browser capabilities

The video codecs each browser listed in `RTCRtpReceiver.getCapabilities('video')`, with their `fmtp` lines, before any stream started. A candidate whose codec and profile a browser does not list is `not offered` in that browser and was not sent to it.

<!-- lab:capabilities:begin -->
<!-- lab:capabilities:end -->

## Legibility

The browser posted its picture 200 ms and 1,000 ms after each card first showed, and the lab compared every character cell with all 62 characters of the font in the block's size and colours, counting a cell as misread when another character matches it better. A cell holds, for one size and capture time, the worst count of misread characters of 200 over the cards, for each of the five colour pairs in the order the table's lead names; gate 6 reads the 11 px column of the 1,000 ms rows on `clean`.

<!-- lab:legibility:begin -->
<!-- lab:legibility:end -->

## Gate results

The result of each candidate in [the six gates](#the-six-gates) on each operating system, with the figures behind a failed gate. A candidate is chosen only when it passes all six; the order among those that pass is [the choice](#the-choice).

<!-- lab:gates:begin -->
<!-- lab:gates:end -->

## Crops

`lab report` writes `docs/reference/desktop/encoder-crops/<os>-<candidate>.png` for each operating system and candidate: the five 11-pixel blocks, one per colour pair, from Chrome's capture at 1,000 ms on the operating system's deciding leg. They let a reviewer check the misread count by eye and overrule it.

To be filled in from the run: the crops of each operating system's chosen encoder and fallback, embedded here once the result files are committed.

## What the runners could not show

Hosted runners are virtual machines, and by the author's rule the record holds no figure from a Mac or PC with a hardware encoder of its own. `os-h264` asks the system for its H.264 encoder and allows a software fallback, and its rows record whether the system reported a hardware encoder; where it did not, the figures are those of the system's software encoder, not of a hardware engine. On Linux the operating system's encoders are not measured at all, because they fail the build gate. A runner label that GitHub no longer offers fails its leg, and the tables then show that leg as not measured.

To be filled in from the run: whether `os-h264` ran in hardware or in software on `macos-latest` and on `windows-latest`, and the state of the `Server-Media-Foundation` feature on `windows-latest`.

## How to repeat the measurement

The workflow `.github/workflows/desktop-encoder-lab.yml` runs on a pull request that changes `tools/desktop-encoder-lab/` or the workflow, and on demand through `workflow_dispatch`, from `main` once the lab is merged:

```sh
gh workflow run desktop-encoder-lab.yml --ref main
```

Its `check` job runs the lab's tests and `lab targets` on `ubuntu-latest`. Its `measure` job runs `lab encode` on `ubuntu-latest`, `ubuntu-24.04-arm`, `macos-latest`, `macos-26-intel`, `windows-latest` and `windows-11-arm`, and `lab browse` on the deciding legs, `ubuntu-latest`, `macos-latest` and `windows-latest`. The jobs upload `targets.json` as the artifact `desktop-encoder-lab-targets` and each leg's `<leg>.json` with its captures as `desktop-encoder-lab-<leg>`. To renew the record, download the artifacts of one run, copy the seven result files unchanged into `tools/desktop-encoder-lab/results/`, and run `report`:

```sh
gh run download <run-id> --dir /tmp/lab-run
cp /tmp/lab-run/desktop-encoder-lab-*/*.json tools/desktop-encoder-lab/results/
cd tools/desktop-encoder-lab
go run -tags go264_nohwaccel . report -results results -page ../../docs/reference/desktop/video-encoder-decision.md
```

The lab runs locally as well, from `tools/desktop-encoder-lab` with Go 1.27.4; Go 1.21 or newer fetches that version itself, as the module's `go` directive asks, unless `GOTOOLCHAIN` is `local`. `browse` starts Chrome, Edge and Firefox, and on macOS Safari, from their vendors' install paths or, on Linux, from `PATH`; the flags `-chrome`, `-edge` and `-firefox` name another binary. On macOS, Safari's WebDriver must be enabled once with `sudo safaridriver --enable`, as the workflow does, or `-browsers chrome,edge,firefox` leaves Safari out. A local run measures the machine it runs on and does not enter the record:

```sh
cd tools/desktop-encoder-lab
go run -tags go264_nohwaccel . targets -out targets.json
go build -tags go264_nohwaccel -o lab .
GOEXPERIMENT=simd go build -tags go264_nohwaccel -o lab-simd .
./lab encode -out linux-amd64.json -simd-binary ./lab-simd
./lab browse -out linux-amd64.json -captures captures
```

`report -check` writes nothing and exits 1 when the page or a crop differs from what the result files give. That is the path `TestReport_PageMatchesResults` runs, so the lab's tests fail when a table on this page was edited by hand or the result files changed without a new `report`. The workflow runs those tests only on a pull request that changes the lab or the workflow; after a change to this page or its crops alone, run `report -check` by hand:

```sh
go run -tags go264_nohwaccel . report -results results -page ../../docs/reference/desktop/video-encoder-decision.md -check
go test -tags go264_nohwaccel -race -count=1 ./...
```
