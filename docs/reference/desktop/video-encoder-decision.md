---
title: Desktop Video Encoder Decision
package: tools/desktop-encoder-lab
---

# Desktop Video Encoder Decision

plexd serves [desktop sessions](desktop-sessions.md) on Linux: the `desktop` session kind of [plexsphere/plexsphere#1226](https://github.com/plexsphere/plexsphere/issues/1226), in which plexd streams a Node's screen to a browser over WebRTC, built in plexd by [#289](https://github.com/plexsphere/plexd/issues/289). This page records the measurement that came before it, [#288](https://github.com/plexsphere/plexd/issues/288): which encoders fit a Node on Linux, macOS and Windows, by a rule the author fixed before anything was measured. The candidates were measured by `tools/desktop-encoder-lab`, a Go module of its own inside this repository, on GitHub-hosted runners through the workflow `.github/workflows/desktop-encoder-lab.yml`. No candidate passed the rule on any operating system. #289 uses `go-vp9` on Linux all the same, by the author's choice; [What #289 uses](#what-289-uses) says what it changes and what it costs.

The tables of the decision and of the measurements are written by the lab's `report` subcommand from the result files under `tools/desktop-encoder-lab/results/`, the artifacts of one workflow run, committed unchanged, so no measured figure on this page is typed by hand. The lab's test `TestReport_PageMatchesResults` fails when a table and the files disagree. It runs in the lab's workflow, which runs on pull requests that change the lab or the workflow, not on a pull request that changes only this page; `report -check` checks the page by hand, as [the last section](#how-to-repeat-the-measurement) shows.

## Decision

For each operating system the table names the chosen encoder, with its library and version or the system interface it uses, what the browser decodes (a video track with its codec and `fmtp` line, or the image format of tiles on the `picture` data channel), and the fallback. Where no candidate passed, the table says that no candidate qualifies and names each candidate's first failing gate with its figures; no encoder is then chosen by judgement.

<!-- lab:decision:begin -->

| OS | Encoder | Library or interface | Carried by | Browser decodes | Fallback | Note |
|---|---|---|---|---|---|---|
| Linux | no candidate qualifies | | | | | `go-vp8`: gate 5 cost (scroll: 13283 kbit/s > 10000, scroll: 1.55 cores > 1.00, idle: 0.83 cores > 0.05); `go-vp9`: gate 5 cost (scroll: 1.43 cores > 1.00, idle: 1.04 cores > 0.05); `go-vp9-444`: gate 4 browsers (firefox: not offered, safari: not offered); `go-h264`: gate 2 licence (reference only); `tiles-jpeg`: gate 5 cost (scroll: 87841 kbit/s > 10000, scroll: 1.01 cores > 1.00); `tiles-png`: gate 5 cost (scroll: 75361 kbit/s > 10000, scroll: 1.01 cores > 1.00); `tiles-webp`: gate 5 cost (scroll: 1.6 fps < 15.0, scroll: 1.10 cores > 1.00, idle: 0.27 cores > 0.05) |
| macOS | no candidate qualifies | | | | | `os-h264`: gate 5 cost (scroll: 1.86 system cores > 1.00, idle: 0.71 system cores > 0.05); `go-vp8`: gate 5 cost (scroll: 14784 kbit/s > 10000, scroll: 1.30 cores > 1.00, idle: 0.79 cores > 0.05); `go-vp9`: gate 5 cost (scroll: 1.17 cores > 1.00, idle: 0.91 cores > 0.05); `go-vp9-444`: gate 4 browsers (firefox: not offered, safari: not offered); `go-h264`: gate 2 licence (reference only); `tiles-jpeg`: gate 5 cost (scroll: 111004 kbit/s > 10000); `tiles-png`: gate 5 cost (scroll: 75288 kbit/s > 10000, idle: 0.10 cores > 0.05); `tiles-webp`: gate 5 cost (scroll: 1.9 fps < 15.0, idle: 0.35 cores > 0.05) |
| Windows | no candidate qualifies | | | | | `os-h264`: gate 4 browsers (chrome: not offered (open: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057))), edge: not offered (open: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057))), firefox: not offered); `go-vp8`: gate 5 cost (scroll: 15283 kbit/s > 10000, scroll: 1.14 cores > 1.00, idle: 0.43 cores > 0.05); `go-vp9`: gate 5 cost (idle: 0.61 cores > 0.05); `go-vp9-444`: gate 4 browsers (firefox: not offered, safari: not offered); `go-h264`: gate 2 licence (reference only); `tiles-jpeg`: gate 5 cost (scroll: 111715 kbit/s > 10000); `tiles-png`: gate 5 cost (scroll: 107764 kbit/s > 10000, scroll: 1.05 cores > 1.00); `tiles-webp`: gate 5 cost (scroll: 2.6 fps < 15.0, scroll: 1.07 cores > 1.00, idle: 0.19 cores > 0.05) |

<!-- lab:decision:end -->

The record is [run 49569970211](https://github.com/plexsphere/plexd/actions/runs/49569970211) of 2026-12-15. In it no candidate qualifies on Linux, on macOS or on Windows, so this page names no encoder and no fallback for any operating system, and no condition of the rule applies. The table gives each candidate's first failing gate with its figures; [the gate results](#gate-results) give every gate.

Every candidate that passes the first four gates on an operating system fails gate 5, the cost on the Node:

- `go-vp8` and `go-vp9` use more than 0.05 core on `idle` on every deciding leg. `go-vp8` also sends more than 10,000 kbit/s on `scroll` on all three, and `go-vp9` uses more than 1.0 core on `scroll` on Linux and on macOS.
- `tiles-jpeg` and `tiles-png` send more than 10,000 kbit/s on `scroll` on every deciding leg, and `tiles-webp` delivers fewer than 15 frames per second there.
- `os-h264` on macOS uses more than 1.0 core on `scroll` and more than 0.05 core on `idle`, counted, as gate 5 prescribes for it, over all processes of the runner rather than the lab's alone. On `idle` the lab's own process exceeds 0.05 core as well; on `scroll` only the count over all processes exceeds 1.0 core.

`os-h264` on Windows fails gate 4 instead, because it never encoded a frame: Media Foundation's H.264 encoder refused low-latency mode on both Windows legs, as [what the runners could not show](#what-the-runners-could-not-show) describes. `go-vp9-444` fails gate 4 because neither Firefox nor Safari lists VP9 profile 1, and `go-h264` fails gate 2 as the reference row it is.

### What adopting it costs

No candidate needs a newer Go than plexd's: the root module says `go 1.27.5`, and its workflows install Go with `go-version: '1.27'`. govpx v0.5.3, the library of the three Go encoders, says `go 1.27.4`, and hwmediacodec v0.6.0, the library of `os-h264`, says `go 1.27.0`. Of the tile encoders, `image/jpeg` and `image/png` are in the standard library, and nativewebp v1.3.0 says `go 1.22.2`. The chosen library and the fallback's library become requirements of the root `go.mod`; #289 pins govpx at v0.5.3 in the root `go.mod` like any other module, and forks nothing.

No build tag is part of the cost. The lab is built with `-tags go264_nohwaccel` only because it imports go.264, whose VA-API and NVENC backends would otherwise make its Linux binary dynamic; go.264 can never be chosen, so plexd never imports it. govpx needs no tag, and since a plain `go build` decides, #289 builds plexd as `.github/workflows/release.yml` does, with `CGO_ENABLED=0` and no `GOEXPERIMENT`.

An import of hwmediacodec has to be confined to files whose names end in `_darwin.go` or `_windows.go`, as the lab confines it to `cand_os_darwin.go` and `cand_os_windows.go`. On Linux the package reaches NVENC, Intel VPL and VA-API through purego, and a `dlopen` without cgo gives the Linux binary a `PT_INTERP` header: such a binary does not start in `gcr.io/distroless/static-debian12`, the base of plexd's image (`deploy/docker/Dockerfile`), and the build for `linux/mipsle` fails in purego v0.11.1. The file name keeps the import out of every Linux target, as it keeps purego out of them today (`internal/metrics/mach_darwin.go`, `internal/tunnel/pty_darwin.go`). A Linux Node therefore has no `os-h264`, and a Node whose VideoToolbox or Media Foundation encoder is missing at run time uses the fallback.

## What #289 uses {#what-289-uses}

The author of [#289](https://github.com/plexsphere/plexd/issues/289) settled the encoder on 2026-12-17: the picture of a desktop session is one VP9 video track, encoded by govpx v0.5.3, the library of `go-vp9`. No candidate passed the cost gate, so this is a choice, not an outcome of the rule. On Linux `go-vp9` passed the first four gates, the browsers included, and failed gate 5 on CPU alone: 1.43 cores on `scroll` and 1.04 on `idle`. `go-vp8` failed the same gate on bitrate as well.

The encoder runs in the screen agent, `plexd desktop-agent`, a process with neither plexd's privileges nor root's, which the session helper starts as the screen's user, or which the unit of a new desktop starts as the session's user. It uses the lab's settings: profile 0, 4:2:0, CBR, `DeadlineRealtime`, `CpuUsed` 8, screen content mode, 2 threads, and BT.601 studio range. A key frame comes first and then only when the viewer asks for one.

Two things differ from the lab, and they set the price:

- **A frame only when the screen changed.** The lab offers every scene, `idle` included, 300 frames at 30 per second. The agent encodes a frame only after the screen changed, so a still screen encodes nothing and costs nothing. A blinking cursor still costs about 0.12 core instead of gate 5's 0.05.
- **A frame rate that fits one core.** A pacer keeps the frame interval between 33 and 200 ms. Every 2 s it reads the agent's CPU time, lengthens the interval when the agent used more than one core, and shortens it below 0.8 core. Fast scrolling at 1080p therefore drops to roughly 15 to 18 frames per second.

govpx divides its bitrate among 30 frames a second, whatever the time between two frames: at 5 frames a second and a target of 2,000 kbit/s it produced 306 kbit/s. The agent therefore tells it the target scaled by the frame interval over 33 ms.

Measured for #289 on a Ryzen 9 6900HX at 1080p, and so outside this page's rule, which admits only GitHub-hosted runners: 0.12 core for a blinking cursor, 0.34 for typing, 1.19 cores at 30 and 0.76 at 15 frames per second for scrolling, about 8.3 Mbit/s, and about 240 MiB while a viewer is attached. See [Cost](desktop-sessions.md#cost).

#289 serves no desktop session on macOS or Windows, so `os-h264` and the fallbacks stay unchosen there.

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

The libraries as they stood on 2026-12-15, the day of the run, read from their GitHub repositories: the first tag is the oldest tag and the date of its commit, and the contributors are those the GitHub API counts with anonymous ones included. purego is measured in the build targets only, as the library through which hwmediacodec and go.264 reach `dlopen`.

| Library | Version measured | Licence | Owner | Repository created | First tag | Tags | Contributors |
|---|---|---|---|---|---|---|---|
| `github.com/thesyncim/govpx` | v0.5.3 | BSD-3-Clause | the user `thesyncim` | 2026-05-06 | v0.1.0, 2026-11-24 | 13 | 2 |
| `github.com/oops1/go.264` | v1.14.0 | BSD-2-Clause | the user `oops1` | 2026-08-30 | v1.0.0, 2026-08-31 | 21 | 2 |
| `github.com/shibukawa/hwmediacodec` | v0.6.0 | Apache-2.0 | the user `shibukawa` | 2026-10-08 | v0.1.0, 2026-10-09 | 38 | 2 |
| `github.com/HugoSmits86/nativewebp` | v1.3.0 | MIT | the user `HugoSmits86` | 2024-12-25 | v0.9.0, 2024-12-25 | 13 | 2 |
| `github.com/ebitengine/purego` | v0.11.1 | Apache-2.0 | the organization `ebitengine` | 2022-05-14 | v0.1.0, 2022-09-13 | 95 | 30 |
| `image/jpeg`, `image/png` | go1.27.4 | BSD-3-Clause | the organization `golang` | 2014-08-19, as a mirror of the Go repository | weekly.2009-11-06, 2009-11-06 | 504 | 3,081 |

Most of go.264's commits carry an author that is not linked to a GitHub account, and that author is one of its two contributors.

## Build targets

`lab targets` builds a one-call program of each library with `CGO_ENABLED=0 go build -ldflags "-s -w"` for the seven release targets, go.264 with and without `-tags go264_nohwaccel` and govpx with and without `GOEXPERIMENT=simd`. A row is one build: whether it built or the compiler's first error line, the size over an empty program, for a Linux target whether the binary has a `PT_INTERP` header and is therefore dynamically linked, and the library's `go` directive and licence.

<!-- lab:targets:begin -->

Built with go1.27.4 on Ubuntu 26.04.1 LTS, started 2026-12-15T15:07:54Z.

| Library | Version | Variant | Licence | Go directive | linux/amd64 | linux/arm64 | linux/mipsle | darwin/amd64 | darwin/arm64 | windows/amd64 | windows/arm64 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `github.com/thesyncim/govpx` | v0.5.3 | plain | BSD-3-Clause | 1.27.4 | built, +1.06 MiB | built, +1.00 MiB | built, +1.06 MiB | built, +1.09 MiB | built, +0.95 MiB | built, +1.11 MiB | built, +0.96 MiB |
| `github.com/thesyncim/govpx` | v0.5.3 | simd | BSD-3-Clause | 1.27.4 | built, +1.41 MiB | built, +1.25 MiB | built, +1.06 MiB | built, +1.43 MiB | built, +1.27 MiB | built, +1.45 MiB | built, +1.27 MiB |
| `github.com/oops1/go.264` | v1.14.0 | plain | BSD-2-Clause | 1.26 | built, PT_INTERP, +1.58 MiB | built, PT_INTERP, +1.44 MiB | built, +0.50 MiB | built, +0.53 MiB | built, +0.51 MiB | built, +0.77 MiB | built, +0.73 MiB |
| `github.com/oops1/go.264` | v1.14.0 | go264_nohwaccel | BSD-2-Clause | 1.26 | built, +0.41 MiB | built, +0.38 MiB | built, +0.50 MiB | built, +0.54 MiB | built, +0.51 MiB | built, +0.77 MiB | built, +0.73 MiB |
| `github.com/shibukawa/hwmediacodec` | v0.6.0 | plain | Apache-2.0 | 1.27.0 | built, PT_INTERP, +0.90 MiB | built, PT_INTERP, +0.88 MiB | not built: /home/runner/go/pkg/mod/github.com/ebitengine/purego@v0.11.1/func.go:372:32: undefined: syscall_syscallN | built, +0.69 MiB | built, +0.73 MiB | built, +0.99 MiB | built, +0.78 MiB |
| `github.com/ebitengine/purego` | v0.11.1 | plain | Apache-2.0 | 1.25.0 | built, PT_INTERP, +0.43 MiB | built, PT_INTERP, +0.44 MiB | not built: /home/runner/go/pkg/mod/github.com/ebitengine/purego@v0.11.1/func.go:372:32: undefined: syscall_syscallN | built, +0.55 MiB | built, +0.58 MiB | not built: ./main.go:6:22: undefined: purego.Dlopen | not built: ./main.go:6:22: undefined: purego.Dlopen |
| `image/jpeg` | | plain | BSD-3-Clause | | built, +0.11 MiB | built, +0.12 MiB | built, +0.12 MiB | built, +0.11 MiB | built, +0.10 MiB | built, +0.11 MiB | built, +0.11 MiB |
| `image/png` | | plain | BSD-3-Clause | | built, +0.57 MiB | built, +0.56 MiB | built, +0.69 MiB | built, +0.70 MiB | built, +0.65 MiB | built, +0.72 MiB | built, +0.68 MiB |
| `github.com/HugoSmits86/nativewebp` | v1.3.0 | plain | MIT | 1.22.2 | built, +0.44 MiB | built, +0.44 MiB | built, +0.50 MiB | built, +0.56 MiB | built, +0.52 MiB | built, +0.59 MiB | built, +0.56 MiB |

<!-- lab:targets:end -->

## Cost on the Node

`lab encode` runs every candidate available on a leg on the scenes `idle`, `typing`, `scroll`, `drag` and `motion`, each in a child process held to two cores that is offered 300 frames at 30 per second; a frame that falls due while the encoder is busy replaces the one waiting and counts as dropped. Cores are the child's CPU time over the run minus that of `null` on the same scene, so 1.0 means one core busy for the whole run, and rows of the `GOEXPERIMENT=simd` build stand beside the plain rows without qualifying anything.

<!-- lab:cost:begin -->

| Leg | Runner image | Operating system | CPU | Go | Started | Notes |
|---|---|---|---|---|---|---|
| linux-amd64 | ubuntu26 20261129.15.1 | Ubuntu 26.04.1 LTS | AMD EPYC 7763 64-Core Processor, 4 CPUs | go1.27.4 | 2026-12-15T15:00:41Z | |
| linux-arm64 | ubuntu24-arm64 20261207.207.1 | Ubuntu 24.04.5 LTS | Neoverse-V3, 4 CPUs | go1.27.4 | 2026-12-15T15:00:36Z | |
| darwin-arm64 | macos26 20261207.0551.1 | macOS 26.7.3 | Apple M1 (Virtual), 3 CPUs | go1.27.4 | 2026-12-15T15:00:51Z | |
| darwin-amd64 | macos26 20261208.0923.1 | macOS 26.7.3 | Intel(R) Core(TM) i7-8700B CPU @ 3.20GHz, 4 CPUs | go1.27.4 | 2026-12-15T15:01:17Z | |
| windows-amd64 | win25-vs2026 20261207.335.1 | Microsoft Windows [Version 10.0.26100.33828] | AMD EPYC 9V45 96-Core Processor, 4 CPUs | go1.27.4 | 2026-12-15T15:02:20Z | media_foundation=Available |
| windows-arm64 | win11-vs2026-arm64 20261207.238.1 | Microsoft Windows [Version 10.0.26200.9974] | Cobalt 100, 4 CPUs | go1.27.4 | 2026-12-15T15:01:22Z | |

| Candidate | Scene | Leg | Build | Backend | FPS | CPU cores | kbit/s | Encode p95 ms | Peak RSS MiB |
|---|---|---|---|---|---|---|---|---|---|
| `os-h264` | idle | darwin-arm64 | plain | videotoolbox hardware, average bit rate, HasHardware true | 29.3 | 0.22 (system 0.71) | 318 | 23.4 | 109.5 |
| `os-h264` | idle | darwin-amd64 | plain | unavailable: os-h264: open: hwmediacodec: videotoolbox: VTCompressionSessionCreate failed: invalid parameter (status -12902), HasHardware false | | | | | |
| `os-h264` | idle | windows-amd64 | plain | unavailable: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057)), HasHardware false | | | | | |
| `os-h264` | idle | windows-arm64 | plain | unavailable: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057)), HasHardware false | | | | | |
| `os-h264` | typing | darwin-arm64 | plain | videotoolbox hardware, average bit rate, HasHardware true | 29.3 | 0.23 (system 1.59) | 322 | 25.0 | 110.3 |
| `os-h264` | typing | darwin-amd64 | plain | unavailable: os-h264: open: hwmediacodec: videotoolbox: VTCompressionSessionCreate failed: invalid parameter (status -12902), HasHardware false | | | | | |
| `os-h264` | typing | windows-amd64 | plain | unavailable: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057)), HasHardware false | | | | | |
| `os-h264` | typing | windows-arm64 | plain | unavailable: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057)), HasHardware false | | | | | |
| `os-h264` | scroll | darwin-arm64 | plain | videotoolbox hardware, average bit rate, HasHardware true | 29.9 | 0.07 (system 1.86) | 1529 | 24.3 | 102.6 |
| `os-h264` | scroll | darwin-amd64 | plain | unavailable: os-h264: open: hwmediacodec: videotoolbox: VTCompressionSessionCreate failed: invalid parameter (status -12902), HasHardware false | | | | | |
| `os-h264` | scroll | windows-amd64 | plain | unavailable: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057)), HasHardware false | | | | | |
| `os-h264` | scroll | windows-arm64 | plain | unavailable: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057)), HasHardware false | | | | | |
| `os-h264` | drag | darwin-arm64 | plain | videotoolbox hardware, average bit rate, HasHardware true | 29.6 | 0.26 (system -0.11) | 282 | 26.6 | 111.4 |
| `os-h264` | drag | darwin-amd64 | plain | unavailable: os-h264: open: hwmediacodec: videotoolbox: VTCompressionSessionCreate failed: invalid parameter (status -12902), HasHardware false | | | | | |
| `os-h264` | drag | windows-amd64 | plain | unavailable: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057)), HasHardware false | | | | | |
| `os-h264` | drag | windows-arm64 | plain | unavailable: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057)), HasHardware false | | | | | |
| `os-h264` | motion | darwin-arm64 | plain | videotoolbox hardware, average bit rate, HasHardware true | 29.7 | 0.22 (system 0.32) | 1202 | 27.7 | 109.8 |
| `os-h264` | motion | darwin-amd64 | plain | unavailable: os-h264: open: hwmediacodec: videotoolbox: VTCompressionSessionCreate failed: invalid parameter (status -12902), HasHardware false | | | | | |
| `os-h264` | motion | windows-amd64 | plain | unavailable: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057)), HasHardware false | | | | | |
| `os-h264` | motion | windows-arm64 | plain | unavailable: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057)), HasHardware false | | | | | |
| `go-vp8` | idle | linux-amd64 | plain | govpx | 29.9 | 0.83 | 608 | 22.5 | 169.2 |
| `go-vp8` | idle | linux-amd64 | simd | govpx | 30.0 | 0.67 | 688 | 20.4 | 162.5 |
| `go-vp8` | idle | linux-arm64 | plain | govpx | 30.0 | 0.38 | 688 | 9.4 | 160.5 |
| `go-vp8` | idle | linux-arm64 | simd | govpx | 30.0 | 0.33 | 688 | 8.4 | 168.4 |
| `go-vp8` | idle | darwin-arm64 | plain | govpx | 29.7 | 0.79 (system 1.80) | 606 | 34.7 | 170.6 |
| `go-vp8` | idle | darwin-arm64 | simd | govpx | 29.0 | 0.67 (system 1.35) | 632 | 39.6 | 179.4 |
| `go-vp8` | idle | darwin-amd64 | plain | govpx | 28.0 | 1.13 (system 3.50) | 567 | 47.9 | 187.5 |
| `go-vp8` | idle | darwin-amd64 | simd | govpx | 29.7 | 0.89 (system 3.83) | 613 | 28.5 | 163.7 |
| `go-vp8` | idle | windows-amd64 | plain | govpx | 30.0 | 0.43 | 688 | 12.0 | 158.5 |
| `go-vp8` | idle | windows-amd64 | simd | govpx | 30.0 | 0.33 | 688 | 9.9 | 158.1 |
| `go-vp8` | idle | windows-arm64 | plain | govpx | 30.0 | 0.53 | 688 | 13.5 | 159.7 |
| `go-vp8` | idle | windows-arm64 | simd | govpx | 29.5 | 0.45 | 650 | 18.1 | 174.7 |
| `go-vp8` | typing | linux-amd64 | plain | govpx | 29.9 | 0.79 | 643 | 21.9 | 161.2 |
| `go-vp8` | typing | linux-amd64 | simd | govpx | 30.0 | 0.61 | 707 | 17.8 | 162.5 |
| `go-vp8` | typing | linux-arm64 | plain | govpx | 30.0 | 0.36 | 707 | 8.9 | 176.0 |
| `go-vp8` | typing | linux-arm64 | simd | govpx | 30.0 | 0.32 | 707 | 8.1 | 160.8 |
| `go-vp8` | typing | darwin-arm64 | plain | govpx | 29.4 | 0.72 (system 1.68) | 602 | 27.6 | 178.8 |
| `go-vp8` | typing | darwin-arm64 | simd | govpx | 29.7 | 0.58 (system 0.08) | 702 | 25.7 | 163.7 |
| `go-vp8` | typing | darwin-amd64 | plain | govpx | 29.7 | 1.01 (system -0.66) | 640 | 28.6 | 155.8 |
| `go-vp8` | typing | darwin-amd64 | simd | govpx | 29.4 | 0.90 (system 0.26) | 600 | 30.6 | 182.9 |
| `go-vp8` | typing | windows-amd64 | plain | govpx | 30.0 | 0.43 | 707 | 11.8 | 158.8 |
| `go-vp8` | typing | windows-amd64 | simd | govpx | 30.0 | 0.35 | 707 | 9.8 | 174.2 |
| `go-vp8` | typing | windows-arm64 | plain | govpx | 28.5 | 0.53 | 683 | 15.6 | 174.4 |
| `go-vp8` | typing | windows-arm64 | simd | govpx | 30.0 | 0.48 | 707 | 12.6 | 166.2 |
| `go-vp8` | scroll | linux-amd64 | plain | govpx | 23.5 | 1.55 | 13283 | 53.3 | 181.7 |
| `go-vp8` | scroll | linux-amd64 | simd | govpx | 29.9 | 1.28 | 15579 | 38.1 | 173.8 |
| `go-vp8` | scroll | linux-arm64 | plain | govpx | 30.0 | 0.89 | 15283 | 19.5 | 155.7 |
| `go-vp8` | scroll | linux-arm64 | simd | govpx | 30.0 | 0.70 | 15283 | 16.8 | 156.0 |
| `go-vp8` | scroll | darwin-arm64 | plain | govpx | 27.4 | 1.30 (system 2.04) | 14784 | 50.4 | 167.2 |
| `go-vp8` | scroll | darwin-arm64 | simd | govpx | 28.9 | 1.00 (system 1.60) | 15240 | 47.1 | 167.6 |
| `go-vp8` | scroll | darwin-amd64 | plain | govpx | 7.6 | 0.80 (system 2.90) | 7291 | 406.5 | 218.3 |
| `go-vp8` | scroll | darwin-amd64 | simd | govpx | 20.0 | 1.28 (system 3.25) | 11829 | 72.8 | 183.0 |
| `go-vp8` | scroll | windows-amd64 | plain | govpx | 30.0 | 1.14 | 15283 | 28.2 | 178.2 |
| `go-vp8` | scroll | windows-amd64 | simd | govpx | 30.0 | 0.76 | 15283 | 19.8 | 161.1 |
| `go-vp8` | scroll | windows-arm64 | plain | govpx | 29.8 | 1.24 | 15861 | 33.9 | 162.5 |
| `go-vp8` | scroll | windows-arm64 | simd | govpx | 30.0 | 0.89 | 15283 | 21.8 | 153.9 |
| `go-vp8` | drag | linux-amd64 | plain | govpx | 29.9 | 0.82 | 1384 | 22.2 | 162.4 |
| `go-vp8` | drag | linux-amd64 | simd | govpx | 30.0 | 0.65 | 1342 | 18.8 | 163.1 |
| `go-vp8` | drag | linux-arm64 | plain | govpx | 30.0 | 0.37 | 1342 | 9.4 | 161.3 |
| `go-vp8` | drag | linux-arm64 | simd | govpx | 30.0 | 0.34 | 1342 | 8.6 | 169.3 |
| `go-vp8` | drag | darwin-arm64 | plain | govpx | 30.0 | 0.74 (system 1.88) | 1342 | 25.0 | 171.8 |
| `go-vp8` | drag | darwin-arm64 | simd | govpx | 29.8 | 0.57 (system 1.00) | 1340 | 24.5 | 164.3 |
| `go-vp8` | drag | darwin-amd64 | plain | govpx | 29.8 | 1.10 (system -2.70) | 1382 | 30.4 | 180.3 |
| `go-vp8` | drag | darwin-amd64 | simd | govpx | 29.9 | 0.89 (system 2.75) | 1384 | 25.8 | 171.3 |
| `go-vp8` | drag | windows-amd64 | plain | govpx | 30.0 | 0.43 | 1342 | 11.8 | 190.6 |
| `go-vp8` | drag | windows-amd64 | simd | govpx | 30.0 | 0.36 | 1342 | 10.5 | 158.7 |
| `go-vp8` | drag | windows-arm64 | plain | govpx | 30.0 | 0.51 | 1342 | 13.5 | 160.6 |
| `go-vp8` | drag | windows-arm64 | simd | govpx | 30.0 | 0.44 | 1342 | 12.5 | 168.0 |
| `go-vp8` | motion | linux-amd64 | plain | govpx | 29.9 | 0.83 | 1925 | 21.8 | 160.0 |
| `go-vp8` | motion | linux-amd64 | simd | govpx | 30.0 | 0.64 | 1927 | 17.9 | 168.5 |
| `go-vp8` | motion | linux-arm64 | plain | govpx | 30.0 | 0.37 | 1927 | 8.9 | 158.5 |
| `go-vp8` | motion | linux-arm64 | simd | govpx | 30.0 | 0.33 | 1927 | 8.2 | 158.6 |
| `go-vp8` | motion | darwin-arm64 | plain | govpx | 29.8 | 0.64 (system 0.53) | 1918 | 26.8 | 177.9 |
| `go-vp8` | motion | darwin-arm64 | simd | govpx | 30.0 | 0.41 (system -0.08) | 1927 | 19.5 | 177.8 |
| `go-vp8` | motion | darwin-amd64 | plain | govpx | 29.5 | 1.08 (system 3.36) | 1902 | 29.1 | 170.7 |
| `go-vp8` | motion | darwin-amd64 | simd | govpx | 29.8 | 0.99 (system 3.70) | 1913 | 36.8 | 170.6 |
| `go-vp8` | motion | windows-amd64 | plain | govpx | 30.0 | 0.47 | 1927 | 12.2 | 173.3 |
| `go-vp8` | motion | windows-amd64 | simd | govpx | 30.0 | 0.38 | 1927 | 10.3 | 172.6 |
| `go-vp8` | motion | windows-arm64 | plain | govpx | 30.0 | 0.52 | 1927 | 13.5 | 158.3 |
| `go-vp8` | motion | windows-arm64 | simd | govpx | 30.0 | 0.46 | 1927 | 12.5 | 180.6 |
| `go-vp9` | idle | linux-amd64 | plain | govpx | 29.9 | 1.04 | 654 | 27.2 | 236.4 |
| `go-vp9` | idle | linux-amd64 | simd | govpx | 29.9 | 0.85 | 654 | 24.2 | 221.6 |
| `go-vp9` | idle | linux-arm64 | plain | govpx | 30.0 | 0.49 | 652 | 11.3 | 219.1 |
| `go-vp9` | idle | linux-arm64 | simd | govpx | 30.0 | 0.44 | 652 | 11.1 | 219.4 |
| `go-vp9` | idle | darwin-arm64 | plain | govpx | 29.7 | 0.91 (system 1.83) | 648 | 36.6 | 226.7 |
| `go-vp9` | idle | darwin-arm64 | simd | govpx | 29.8 | 0.50 (system 1.17) | 649 | 20.8 | 258.9 |
| `go-vp9` | idle | darwin-amd64 | plain | govpx | 19.0 | 0.96 (system 3.44) | 470 | 153.5 | 216.7 |
| `go-vp9` | idle | darwin-amd64 | simd | govpx | 29.1 | 1.24 (system 2.24) | 637 | 36.6 | 248.2 |
| `go-vp9` | idle | windows-amd64 | plain | govpx | 30.0 | 0.61 | 652 | 15.9 | 219.6 |
| `go-vp9` | idle | windows-amd64 | simd | govpx | 30.0 | 0.52 | 652 | 13.7 | 219.2 |
| `go-vp9` | idle | windows-arm64 | plain | govpx | 29.9 | 0.70 | 654 | 16.9 | 220.2 |
| `go-vp9` | idle | windows-arm64 | simd | govpx | 30.0 | 0.60 | 652 | 15.6 | 220.1 |
| `go-vp9` | typing | linux-amd64 | plain | govpx | 29.8 | 1.07 | 672 | 28.9 | 244.2 |
| `go-vp9` | typing | linux-amd64 | simd | govpx | 29.9 | 0.87 | 678 | 25.0 | 221.4 |
| `go-vp9` | typing | linux-arm64 | plain | govpx | 30.0 | 0.49 | 675 | 11.6 | 219.0 |
| `go-vp9` | typing | linux-arm64 | simd | govpx | 30.0 | 0.44 | 675 | 11.0 | 219.6 |
| `go-vp9` | typing | darwin-arm64 | plain | govpx | 28.2 | 0.69 (system 1.47) | 645 | 31.3 | 227.6 |
| `go-vp9` | typing | darwin-arm64 | simd | govpx | 29.8 | 0.72 (system 1.29) | 675 | 33.7 | 227.2 |
| `go-vp9` | typing | darwin-amd64 | plain | govpx | 27.0 | 1.35 (system 0.51) | 627 | 45.7 | 232.4 |
| `go-vp9` | typing | darwin-amd64 | simd | govpx | 28.5 | 1.21 (system 2.65) | 653 | 38.4 | 232.7 |
| `go-vp9` | typing | windows-amd64 | plain | govpx | 30.0 | 0.60 | 675 | 16.1 | 227.5 |
| `go-vp9` | typing | windows-amd64 | simd | govpx | 30.0 | 0.53 | 675 | 14.3 | 219.1 |
| `go-vp9` | typing | windows-arm64 | plain | govpx | 30.0 | 0.74 | 675 | 17.2 | 220.2 |
| `go-vp9` | typing | windows-arm64 | simd | govpx | 30.0 | 0.61 | 675 | 15.2 | 220.0 |
| `go-vp9` | scroll | linux-amd64 | plain | govpx | 26.2 | 1.43 | 7612 | 50.8 | 234.0 |
| `go-vp9` | scroll | linux-amd64 | simd | govpx | 29.6 | 1.30 | 7965 | 38.5 | 227.3 |
| `go-vp9` | scroll | linux-arm64 | plain | govpx | 29.9 | 0.77 | 8072 | 21.2 | 225.0 |
| `go-vp9` | scroll | linux-arm64 | simd | govpx | 29.9 | 0.66 | 8072 | 18.4 | 224.8 |
| `go-vp9` | scroll | darwin-arm64 | plain | govpx | 25.6 | 1.17 (system 2.32) | 7478 | 60.5 | 241.5 |
| `go-vp9` | scroll | darwin-arm64 | simd | govpx | 29.3 | 0.81 (system 1.23) | 7981 | 40.5 | 241.1 |
| `go-vp9` | scroll | darwin-amd64 | plain | govpx | 12.1 | 1.20 (system 3.25) | 5334 | 187.9 | 247.2 |
| `go-vp9` | scroll | darwin-amd64 | simd | govpx | 17.9 | 1.20 (system 1.81) | 6588 | 93.8 | 231.7 |
| `go-vp9` | scroll | windows-amd64 | plain | govpx | 29.8 | 0.93 | 7986 | 25.8 | 218.0 |
| `go-vp9` | scroll | windows-amd64 | simd | govpx | 29.8 | 0.73 | 7951 | 20.3 | 217.6 |
| `go-vp9` | scroll | windows-arm64 | plain | govpx | 29.8 | 1.10 | 7986 | 30.4 | 235.3 |
| `go-vp9` | scroll | windows-arm64 | simd | govpx | 29.9 | 0.92 | 8072 | 26.3 | 219.2 |
| `go-vp9` | drag | linux-amd64 | plain | govpx | 29.8 | 1.16 | 1097 | 29.9 | 243.4 |
| `go-vp9` | drag | linux-amd64 | simd | govpx | 29.9 | 0.92 | 1140 | 24.9 | 229.0 |
| `go-vp9` | drag | linux-arm64 | plain | govpx | 30.0 | 0.50 | 1094 | 13.0 | 226.6 |
| `go-vp9` | drag | linux-arm64 | simd | govpx | 30.0 | 0.45 | 1094 | 12.0 | 226.6 |
| `go-vp9` | drag | darwin-arm64 | plain | govpx | 29.9 | 0.72 (system 1.78) | 1140 | 31.6 | 234.6 |
| `go-vp9` | drag | darwin-arm64 | simd | govpx | 29.8 | 0.50 (system 0.22) | 1087 | 23.6 | 235.3 |
| `go-vp9` | drag | darwin-amd64 | plain | govpx | 24.5 | 1.32 (system 3.70) | 2614 | 54.6 | 241.0 |
| `go-vp9` | drag | darwin-amd64 | simd | govpx | 27.4 | 1.21 (system 3.44) | 1532 | 53.5 | 233.0 |
| `go-vp9` | drag | windows-amd64 | plain | govpx | 30.0 | 0.63 | 1094 | 16.5 | 227.1 |
| `go-vp9` | drag | windows-amd64 | simd | govpx | 30.0 | 0.53 | 1094 | 14.3 | 226.8 |
| `go-vp9` | drag | windows-arm64 | plain | govpx | 30.0 | 0.75 | 1094 | 19.1 | 227.5 |
| `go-vp9` | drag | windows-arm64 | simd | govpx | 30.0 | 0.63 | 1094 | 16.5 | 227.1 |
| `go-vp9` | motion | linux-amd64 | plain | govpx | 29.9 | 1.18 | 2284 | 30.9 | 225.0 |
| `go-vp9` | motion | linux-amd64 | simd | govpx | 30.0 | 1.01 | 2289 | 27.3 | 225.7 |
| `go-vp9` | motion | linux-arm64 | plain | govpx | 30.0 | 0.53 | 2289 | 11.7 | 207.4 |
| `go-vp9` | motion | linux-arm64 | simd | govpx | 30.0 | 0.46 | 2289 | 10.5 | 223.5 |
| `go-vp9` | motion | darwin-arm64 | plain | govpx | 30.0 | 0.94 (system 1.34) | 2289 | 30.8 | 224.7 |
| `go-vp9` | motion | darwin-arm64 | simd | govpx | 29.3 | 0.86 (system 1.45) | 2242 | 41.8 | 232.4 |
| `go-vp9` | motion | darwin-amd64 | plain | govpx | 26.4 | 1.24 (system -5.66) | 2043 | 57.5 | 198.4 |
| `go-vp9` | motion | darwin-amd64 | simd | govpx | 24.4 | 1.06 (system 3.19) | 1874 | 68.9 | 253.8 |
| `go-vp9` | motion | windows-amd64 | plain | govpx | 30.0 | 0.68 | 2289 | 17.4 | 224.5 |
| `go-vp9` | motion | windows-amd64 | simd | govpx | 30.0 | 0.58 | 2289 | 14.4 | 224.1 |
| `go-vp9` | motion | windows-arm64 | plain | govpx | 30.0 | 0.79 | 2289 | 18.1 | 217.5 |
| `go-vp9` | motion | windows-arm64 | simd | govpx | 29.6 | 0.64 | 2262 | 20.2 | 223.5 |
| `go-vp9-444` | idle | linux-amd64 | plain | govpx | 29.7 | 1.28 | 662 | 33.7 | 267.6 |
| `go-vp9-444` | idle | linux-amd64 | simd | govpx | 29.9 | 1.10 | 666 | 30.6 | 252.9 |
| `go-vp9-444` | idle | linux-arm64 | plain | govpx | 30.0 | 0.68 | 661 | 15.0 | 250.5 |
| `go-vp9-444` | idle | linux-arm64 | simd | govpx | 30.0 | 0.57 | 661 | 13.4 | 251.0 |
| `go-vp9-444` | idle | darwin-arm64 | plain | govpx | 26.5 | 1.36 (system 1.97) | 604 | 54.0 | 265.4 |
| `go-vp9-444` | idle | darwin-arm64 | simd | govpx | 29.9 | 0.84 (system 0.70) | 666 | 31.2 | 259.2 |
| `go-vp9-444` | idle | darwin-amd64 | plain | govpx | 15.7 | 0.81 (system 3.74) | 425 | 195.9 | 272.1 |
| `go-vp9-444` | idle | darwin-amd64 | simd | govpx | 27.7 | 1.17 (system 0.87) | 624 | 51.1 | 264.5 |
| `go-vp9-444` | idle | windows-amd64 | plain | govpx | 29.9 | 0.75 | 666 | 18.8 | 251.4 |
| `go-vp9-444` | idle | windows-amd64 | simd | govpx | 30.0 | 0.65 | 661 | 16.9 | 250.7 |
| `go-vp9-444` | idle | windows-arm64 | plain | govpx | 29.9 | 0.90 | 666 | 21.5 | 251.8 |
| `go-vp9-444` | idle | windows-arm64 | simd | govpx | 30.0 | 0.77 | 661 | 18.2 | 251.5 |
| `go-vp9-444` | typing | linux-amd64 | plain | govpx | 29.8 | 1.34 | 682 | 35.3 | 235.9 |
| `go-vp9-444` | typing | linux-amd64 | simd | govpx | 29.9 | 1.17 | 689 | 31.5 | 252.9 |
| `go-vp9-444` | typing | linux-arm64 | plain | govpx | 30.0 | 0.68 | 685 | 15.3 | 250.6 |
| `go-vp9-444` | typing | linux-arm64 | simd | govpx | 30.0 | 0.56 | 685 | 13.3 | 250.7 |
| `go-vp9-444` | typing | darwin-arm64 | plain | govpx | 29.7 | 1.03 (system 0.96) | 685 | 36.8 | 259.1 |
| `go-vp9-444` | typing | darwin-arm64 | simd | govpx | 29.8 | 0.77 (system 1.14) | 682 | 33.8 | 274.9 |
| `go-vp9-444` | typing | darwin-amd64 | plain | govpx | 28.4 | 1.35 (system 2.65) | 658 | 43.0 | 248.3 |
| `go-vp9-444` | typing | darwin-amd64 | simd | govpx | 29.9 | 1.11 (system 0.37) | 689 | 32.5 | 248.8 |
| `go-vp9-444` | typing | windows-amd64 | plain | govpx | 29.9 | 0.75 | 689 | 19.4 | 251.4 |
| `go-vp9-444` | typing | windows-amd64 | simd | govpx | 30.0 | 0.65 | 685 | 16.1 | 250.2 |
| `go-vp9-444` | typing | windows-arm64 | plain | govpx | 29.6 | 0.95 | 680 | 20.9 | 251.9 |
| `go-vp9-444` | typing | windows-arm64 | simd | govpx | 30.0 | 0.81 | 685 | 18.4 | 251.9 |
| `go-vp9-444` | scroll | linux-amd64 | plain | govpx | 20.1 | 1.45 | 6988 | 64.3 | 260.5 |
| `go-vp9-444` | scroll | linux-amd64 | simd | govpx | 27.3 | 1.41 | 7766 | 50.4 | 261.5 |
| `go-vp9-444` | scroll | linux-arm64 | plain | govpx | 29.9 | 0.94 | 8067 | 25.7 | 249.8 |
| `go-vp9-444` | scroll | linux-arm64 | simd | govpx | 29.9 | 0.80 | 8067 | 22.2 | 243.4 |
| `go-vp9-444` | scroll | darwin-arm64 | plain | govpx | 26.8 | 1.15 (system 2.04) | 7446 | 55.1 | 267.8 |
| `go-vp9-444` | scroll | darwin-arm64 | simd | govpx | 29.8 | 0.56 (system 0.96) | 7956 | 29.0 | 251.6 |
| `go-vp9-444` | scroll | darwin-amd64 | plain | govpx | 12.7 | 1.07 (system 1.32) | 5088 | 212.9 | 260.5 |
| `go-vp9-444` | scroll | darwin-amd64 | simd | govpx | 24.8 | 1.18 (system 1.69) | 7250 | 57.7 | 272.8 |
| `go-vp9-444` | scroll | windows-amd64 | plain | govpx | 29.8 | 1.02 | 7991 | 28.1 | 244.4 |
| `go-vp9-444` | scroll | windows-amd64 | simd | govpx | 29.9 | 0.85 | 8067 | 23.3 | 242.8 |
| `go-vp9-444` | scroll | windows-arm64 | plain | govpx | 29.6 | 1.29 | 7952 | 33.4 | 251.4 |
| `go-vp9-444` | scroll | windows-arm64 | simd | govpx | 29.8 | 1.09 | 7909 | 28.5 | 243.8 |
| `go-vp9-444` | drag | linux-amd64 | plain | govpx | 29.5 | 1.35 | 1078 | 36.7 | 273.3 |
| `go-vp9-444` | drag | linux-amd64 | simd | govpx | 29.9 | 1.18 | 1208 | 31.9 | 252.3 |
| `go-vp9-444` | drag | linux-arm64 | plain | govpx | 30.0 | 0.70 | 1133 | 16.9 | 250.3 |
| `go-vp9-444` | drag | linux-arm64 | simd | govpx | 30.0 | 0.61 | 1133 | 15.3 | 250.8 |
| `go-vp9-444` | drag | darwin-arm64 | plain | govpx | 30.0 | 0.89 (system 0.91) | 1133 | 32.7 | 258.9 |
| `go-vp9-444` | drag | darwin-arm64 | simd | govpx | 27.2 | 0.83 (system 1.25) | 1275 | 42.0 | 275.9 |
| `go-vp9-444` | drag | darwin-amd64 | plain | govpx | 26.9 | 1.35 (system 0.88) | 1839 | 52.3 | 249.8 |
| `go-vp9-444` | drag | darwin-amd64 | simd | govpx | 24.3 | 1.47 (system 2.64) | 2052 | 64.8 | 272.9 |
| `go-vp9-444` | drag | windows-amd64 | plain | govpx | 29.9 | 0.73 | 1208 | 19.5 | 251.5 |
| `go-vp9-444` | drag | windows-amd64 | simd | govpx | 30.0 | 0.69 | 1133 | 17.8 | 250.5 |
| `go-vp9-444` | drag | windows-arm64 | plain | govpx | 29.9 | 0.96 | 1208 | 23.5 | 251.3 |
| `go-vp9-444` | drag | windows-arm64 | simd | govpx | 30.0 | 0.84 | 1133 | 25.5 | 251.1 |
| `go-vp9-444` | motion | linux-amd64 | plain | govpx | 28.9 | 1.62 | 6117 | 42.0 | 267.3 |
| `go-vp9-444` | motion | linux-amd64 | simd | govpx | 30.0 | 1.43 | 6338 | 36.9 | 252.2 |
| `go-vp9-444` | motion | linux-arm64 | plain | govpx | 30.0 | 0.84 | 6338 | 17.7 | 265.5 |
| `go-vp9-444` | motion | linux-arm64 | simd | govpx | 30.0 | 0.72 | 6338 | 15.6 | 249.7 |
| `go-vp9-444` | motion | darwin-arm64 | plain | govpx | 28.2 | 1.41 (system 1.20) | 5983 | 46.2 | 274.7 |
| `go-vp9-444` | motion | darwin-arm64 | simd | govpx | 30.0 | 0.81 (system 0.55) | 6338 | 25.1 | 234.7 |
| `go-vp9-444` | motion | darwin-amd64 | plain | govpx | 16.5 | 1.37 (system 3.28) | 3527 | 129.8 | 264.2 |
| `go-vp9-444` | motion | darwin-amd64 | simd | govpx | 20.3 | 1.54 (system 3.50) | 4310 | 67.2 | 264.1 |
| `go-vp9-444` | motion | windows-amd64 | plain | govpx | 30.0 | 0.96 | 6338 | 23.3 | 251.1 |
| `go-vp9-444` | motion | windows-amd64 | simd | govpx | 30.0 | 0.81 | 6338 | 19.1 | 250.6 |
| `go-vp9-444` | motion | windows-arm64 | plain | govpx | 30.0 | 1.14 | 6338 | 28.4 | 251.6 |
| `go-vp9-444` | motion | windows-arm64 | simd | govpx | 29.2 | 0.91 | 6160 | 30.9 | 251.2 |
| `go-h264` | idle | linux-amd64 | plain | cpu | 4.4 | 1.76 | 284 | 292.2 | 139.7 |
| `go-h264` | idle | linux-arm64 | plain | cpu | 4.4 | 1.81 | 284 | 284.7 | 140.3 |
| `go-h264` | idle | darwin-arm64 | plain | cpu | 3.6 | 1.73 (system 1.62) | 283 | 338.4 | 145.1 |
| `go-h264` | idle | darwin-amd64 | plain | cpu | 2.2 | 1.49 (system 2.28) | 282 | 913.1 | 133.1 |
| `go-h264` | idle | windows-amd64 | plain | cpu | 6.9 | 1.76 | 287 | 169.6 | 136.1 |
| `go-h264` | idle | windows-arm64 | plain | cpu | 3.4 | 1.77 | 283 | 369.5 | 136.9 |
| `go-h264` | typing | linux-amd64 | plain | cpu | 4.2 | 1.76 | 294 | 292.0 | 132.7 |
| `go-h264` | typing | linux-arm64 | plain | cpu | 4.4 | 1.83 | 294 | 282.5 | 138.9 |
| `go-h264` | typing | darwin-arm64 | plain | cpu | 3.3 | 1.75 (system 1.73) | 301 | 400.1 | 142.0 |
| `go-h264` | typing | darwin-amd64 | plain | cpu | 2.8 | 1.67 (system 2.37) | 290 | 738.2 | 131.2 |
| `go-h264` | typing | windows-amd64 | plain | cpu | 6.8 | 1.78 | 297 | 158.3 | 140.0 |
| `go-h264` | typing | windows-arm64 | plain | cpu | 3.3 | 1.79 | 301 | 373.3 | 138.2 |
| `go-h264` | scroll | linux-amd64 | plain | cpu | 2.2 | 1.79 | 815 | 1112.6 | 126.5 |
| `go-h264` | scroll | linux-arm64 | plain | cpu | 2.1 | 1.93 | 798 | 1013.5 | 126.9 |
| `go-h264` | scroll | darwin-arm64 | plain | cpu | 1.8 | 1.92 (system 2.13) | 732 | 1534.7 | 127.8 |
| `go-h264` | scroll | darwin-amd64 | plain | cpu | 1.6 | 1.61 (system 2.48) | 662 | 1618.3 | 128.5 |
| `go-h264` | scroll | windows-amd64 | plain | cpu | 3.3 | 1.89 | 1067 | 695.4 | 121.9 |
| `go-h264` | scroll | windows-arm64 | plain | cpu | 1.7 | 2.04 | 708 | 1565.2 | 125.3 |
| `go-h264` | drag | linux-amd64 | plain | cpu | 4.9 | 1.83 | 1388 | 261.0 | 151.3 |
| `go-h264` | drag | linux-arm64 | plain | cpu | 4.7 | 1.89 | 1308 | 270.5 | 140.8 |
| `go-h264` | drag | darwin-arm64 | plain | cpu | 3.3 | 1.88 (system 1.93) | 960 | 378.6 | 146.7 |
| `go-h264` | drag | darwin-amd64 | plain | cpu | 3.4 | 1.82 (system 2.76) | 988 | 360.0 | 144.4 |
| `go-h264` | drag | windows-amd64 | plain | cpu | 8.5 | 1.82 | 1639 | 217.5 | 142.3 |
| `go-h264` | drag | windows-arm64 | plain | cpu | 3.5 | 1.85 | 1013 | 368.9 | 138.5 |
| `go-h264` | motion | linux-amd64 | plain | cpu | 5.0 | 1.84 | 1410 | 270.5 | 147.5 |
| `go-h264` | motion | linux-arm64 | plain | cpu | 4.8 | 1.88 | 1359 | 234.6 | 130.7 |
| `go-h264` | motion | darwin-arm64 | plain | cpu | 3.7 | 1.79 (system 1.61) | 1068 | 374.7 | 145.4 |
| `go-h264` | motion | darwin-amd64 | plain | cpu | 2.5 | 1.51 (system 3.65) | 739 | 1262.7 | 144.7 |
| `go-h264` | motion | windows-amd64 | plain | cpu | 8.1 | 1.90 | 2239 | 140.0 | 154.9 |
| `go-h264` | motion | windows-arm64 | plain | cpu | 3.7 | 1.88 | 1064 | 329.5 | 136.6 |
| `tiles-jpeg` | idle | linux-amd64 | plain | image/jpeg | 30.0 | 0.05 | 427 | 1.7 | 72.8 |
| `tiles-jpeg` | idle | linux-arm64 | plain | image/jpeg | 30.0 | 0.03 | 427 | 1.1 | 71.6 |
| `tiles-jpeg` | idle | darwin-arm64 | plain | image/jpeg | 30.0 | 0.03 (system 0.42) | 427 | 3.2 | 74.6 |
| `tiles-jpeg` | idle | darwin-amd64 | plain | image/jpeg | 29.9 | 0.05 (system 1.42) | 426 | 2.5 | 67.9 |
| `tiles-jpeg` | idle | windows-amd64 | plain | image/jpeg | 30.0 | 0.05 | 427 | 1.8 | 69.9 |
| `tiles-jpeg` | idle | windows-arm64 | plain | image/jpeg | 30.0 | 0.01 | 427 | 2.0 | 70.9 |
| `tiles-jpeg` | typing | linux-amd64 | plain | image/jpeg | 30.0 | 0.06 | 655 | 1.9 | 72.7 |
| `tiles-jpeg` | typing | linux-arm64 | plain | image/jpeg | 30.0 | 0.03 | 655 | 1.2 | 72.1 |
| `tiles-jpeg` | typing | darwin-arm64 | plain | image/jpeg | 30.0 | 0.05 (system 0.33) | 655 | 5.6 | 74.9 |
| `tiles-jpeg` | typing | darwin-amd64 | plain | image/jpeg | 30.0 | 0.06 (system -0.02) | 655 | 2.8 | 68.0 |
| `tiles-jpeg` | typing | windows-amd64 | plain | image/jpeg | 30.0 | 0.07 | 655 | 2.2 | 70.0 |
| `tiles-jpeg` | typing | windows-arm64 | plain | image/jpeg | 30.0 | 0.05 | 655 | 2.0 | 70.9 |
| `tiles-jpeg` | scroll | linux-amd64 | plain | image/jpeg | 23.6 | 1.01 | 87841 | 50.1 | 89.9 |
| `tiles-jpeg` | scroll | linux-arm64 | plain | image/jpeg | 30.0 | 0.82 | 111715 | 28.4 | 63.3 |
| `tiles-jpeg` | scroll | darwin-arm64 | plain | image/jpeg | 29.8 | 0.71 (system 0.02) | 111004 | 36.4 | 76.0 |
| `tiles-jpeg` | scroll | darwin-amd64 | plain | image/jpeg | 16.5 | 0.96 (system 1.78) | 61519 | 72.1 | 92.3 |
| `tiles-jpeg` | scroll | windows-amd64 | plain | image/jpeg | 30.0 | 0.85 | 111715 | 33.1 | 71.6 |
| `tiles-jpeg` | scroll | windows-arm64 | plain | image/jpeg | 28.8 | 0.99 | 107134 | 40.8 | 88.6 |
| `tiles-jpeg` | drag | linux-amd64 | plain | image/jpeg | 30.0 | 0.30 | 20121 | 9.9 | 74.1 |
| `tiles-jpeg` | drag | linux-arm64 | plain | image/jpeg | 30.0 | 0.19 | 20121 | 6.5 | 73.0 |
| `tiles-jpeg` | drag | darwin-arm64 | plain | image/jpeg | 30.0 | 0.31 (system 0.18) | 20121 | 16.0 | 92.1 |
| `tiles-jpeg` | drag | darwin-amd64 | plain | image/jpeg | 29.9 | 0.41 (system 1.32) | 20053 | 16.4 | 84.8 |
| `tiles-jpeg` | drag | windows-amd64 | plain | image/jpeg | 30.0 | 0.20 | 20121 | 7.5 | 71.2 |
| `tiles-jpeg` | drag | windows-arm64 | plain | image/jpeg | 30.0 | 0.24 | 20121 | 9.3 | 72.3 |
| `tiles-jpeg` | motion | linux-amd64 | plain | image/jpeg | 30.0 | 0.23 | 5474 | 7.6 | 64.8 |
| `tiles-jpeg` | motion | linux-arm64 | plain | image/jpeg | 30.0 | 0.14 | 5474 | 4.9 | 63.6 |
| `tiles-jpeg` | motion | darwin-arm64 | plain | image/jpeg | 30.0 | 0.27 (system 0.00) | 5474 | 14.2 | 98.5 |
| `tiles-jpeg` | motion | darwin-amd64 | plain | image/jpeg | 29.8 | 0.35 (system -1.32) | 5438 | 12.4 | 75.5 |
| `tiles-jpeg` | motion | windows-amd64 | plain | image/jpeg | 30.0 | 0.18 | 5474 | 6.4 | 69.6 |
| `tiles-jpeg` | motion | windows-arm64 | plain | image/jpeg | 29.9 | 0.19 | 5456 | 7.8 | 77.9 |
| `tiles-png` | idle | linux-amd64 | plain | image/png | 30.0 | 0.04 | 405 | 1.8 | 86.1 |
| `tiles-png` | idle | linux-arm64 | plain | image/png | 30.0 | 0.03 | 405 | 1.1 | 85.2 |
| `tiles-png` | idle | darwin-arm64 | plain | image/png | 30.0 | 0.10 (system -0.02) | 405 | 5.0 | 89.0 |
| `tiles-png` | idle | darwin-amd64 | plain | image/png | 30.0 | 0.08 (system 1.24) | 405 | 3.7 | 81.4 |
| `tiles-png` | idle | windows-amd64 | plain | image/png | 30.0 | 0.04 | 405 | 1.7 | 67.1 |
| `tiles-png` | idle | windows-arm64 | plain | image/png | 30.0 | 0.04 | 405 | 1.8 | 84.5 |
| `tiles-png` | typing | linux-amd64 | plain | image/png | 30.0 | 0.05 | 772 | 2.0 | 86.5 |
| `tiles-png` | typing | linux-arm64 | plain | image/png | 30.0 | 0.03 | 772 | 1.2 | 85.2 |
| `tiles-png` | typing | darwin-arm64 | plain | image/png | 30.0 | 0.11 (system -0.01) | 772 | 5.5 | 72.3 |
| `tiles-png` | typing | darwin-amd64 | plain | image/png | 30.0 | 0.06 (system -0.00) | 772 | 2.5 | 81.2 |
| `tiles-png` | typing | windows-amd64 | plain | image/png | 30.0 | 0.05 | 772 | 1.8 | 67.3 |
| `tiles-png` | typing | windows-arm64 | plain | image/png | 30.0 | 0.05 | 772 | 2.0 | 84.6 |
| `tiles-png` | scroll | linux-amd64 | plain | image/png | 17.2 | 1.01 | 75361 | 65.5 | 97.2 |
| `tiles-png` | scroll | linux-arm64 | plain | image/png | 25.3 | 1.00 | 110805 | 41.8 | 86.7 |
| `tiles-png` | scroll | darwin-arm64 | plain | image/png | 17.2 | 0.83 (system 0.98) | 75288 | 74.5 | 105.0 |
| `tiles-png` | scroll | darwin-amd64 | plain | image/png | 14.3 | 0.95 (system 1.73) | 62562 | 87.8 | 90.1 |
| `tiles-png` | scroll | windows-amd64 | plain | image/png | 24.6 | 1.05 | 107764 | 47.8 | 87.9 |
| `tiles-png` | scroll | windows-arm64 | plain | image/png | 20.5 | 0.98 | 89844 | 56.0 | 96.3 |
| `tiles-png` | drag | linux-amd64 | plain | image/png | 30.0 | 0.39 | 31443 | 13.1 | 80.6 |
| `tiles-png` | drag | linux-arm64 | plain | image/png | 30.0 | 0.25 | 31443 | 8.5 | 77.3 |
| `tiles-png` | drag | darwin-arm64 | plain | image/png | 30.0 | 0.41 (system 0.45) | 31443 | 20.8 | 88.6 |
| `tiles-png` | drag | darwin-amd64 | plain | image/png | 29.9 | 0.47 (system 0.61) | 31338 | 19.8 | 95.2 |
| `tiles-png` | drag | windows-amd64 | plain | image/png | 30.0 | 0.26 | 31443 | 12.0 | 68.8 |
| `tiles-png` | drag | windows-arm64 | plain | image/png | 30.0 | 0.32 | 31443 | 11.4 | 78.4 |
| `tiles-png` | motion | linux-amd64 | plain | image/png | 30.0 | 0.50 | 56208 | 16.8 | 83.2 |
| `tiles-png` | motion | linux-arm64 | plain | image/png | 30.0 | 0.35 | 56208 | 11.7 | 67.9 |
| `tiles-png` | motion | darwin-arm64 | plain | image/png | 30.0 | 0.49 (system 0.24) | 56208 | 24.8 | 92.7 |
| `tiles-png` | motion | darwin-amd64 | plain | image/png | 30.0 | 0.53 (system 0.53) | 56208 | 19.7 | 87.9 |
| `tiles-png` | motion | windows-amd64 | plain | image/png | 30.0 | 0.41 | 56208 | 15.6 | 66.1 |
| `tiles-png` | motion | windows-arm64 | plain | image/png | 30.0 | 0.41 | 56208 | 15.1 | 81.5 |
| `tiles-webp` | idle | linux-amd64 | plain | nativewebp | 28.0 | 0.27 | 214 | 12.3 | 106.3 |
| `tiles-webp` | idle | linux-arm64 | plain | nativewebp | 28.9 | 0.16 | 219 | 7.7 | 100.8 |
| `tiles-webp` | idle | darwin-arm64 | plain | nativewebp | 28.8 | 0.35 (system 0.25) | 219 | 15.5 | 101.2 |
| `tiles-webp` | idle | darwin-amd64 | plain | nativewebp | 27.9 | 0.33 (system 0.85) | 214 | 14.3 | 96.5 |
| `tiles-webp` | idle | windows-amd64 | plain | nativewebp | 28.7 | 0.19 | 219 | 7.6 | 95.6 |
| `tiles-webp` | idle | windows-arm64 | plain | nativewebp | 28.6 | 0.18 | 216 | 9.1 | 95.0 |
| `tiles-webp` | typing | linux-amd64 | plain | nativewebp | 28.0 | 0.36 | 421 | 12.9 | 106.1 |
| `tiles-webp` | typing | linux-arm64 | plain | nativewebp | 28.9 | 0.20 | 429 | 8.4 | 96.9 |
| `tiles-webp` | typing | darwin-arm64 | plain | nativewebp | 28.8 | 0.36 (system 0.18) | 429 | 18.3 | 100.7 |
| `tiles-webp` | typing | darwin-amd64 | plain | nativewebp | 27.6 | 0.41 (system -0.34) | 416 | 18.3 | 96.5 |
| `tiles-webp` | typing | windows-amd64 | plain | nativewebp | 28.8 | 0.24 | 429 | 8.3 | 99.3 |
| `tiles-webp` | typing | windows-arm64 | plain | nativewebp | 28.6 | 0.25 | 427 | 10.0 | 95.0 |
| `tiles-webp` | scroll | linux-amd64 | plain | nativewebp | 1.6 | 1.10 | 2723 | 723.3 | 114.8 |
| `tiles-webp` | scroll | linux-arm64 | plain | nativewebp | 2.8 | 1.08 | 4793 | 390.3 | 105.2 |
| `tiles-webp` | scroll | darwin-arm64 | plain | nativewebp | 1.9 | 0.96 (system 1.01) | 3243 | 669.8 | 116.4 |
| `tiles-webp` | scroll | darwin-amd64 | plain | nativewebp | 1.4 | 1.02 (system 0.97) | 2365 | 967.3 | 120.7 |
| `tiles-webp` | scroll | windows-amd64 | plain | nativewebp | 2.6 | 1.07 | 4434 | 425.2 | 115.4 |
| `tiles-webp` | scroll | windows-arm64 | plain | nativewebp | 2.1 | 1.06 | 3610 | 522.9 | 115.8 |
| `tiles-webp` | drag | linux-amd64 | plain | nativewebp | 6.1 | 1.04 | 2427 | 184.5 | 115.3 |
| `tiles-webp` | drag | linux-arm64 | plain | nativewebp | 11.0 | 1.03 | 4444 | 104.8 | 111.7 |
| `tiles-webp` | drag | darwin-arm64 | plain | nativewebp | 9.1 | 0.97 (system 1.36) | 3673 | 153.5 | 116.9 |
| `tiles-webp` | drag | darwin-amd64 | plain | nativewebp | 5.5 | 1.02 (system 1.02) | 2222 | 239.8 | 104.6 |
| `tiles-webp` | drag | windows-amd64 | plain | nativewebp | 10.3 | 1.00 | 4157 | 112.8 | 113.9 |
| `tiles-webp` | drag | windows-arm64 | plain | nativewebp | 8.2 | 1.00 | 3312 | 142.1 | 115.8 |
| `tiles-webp` | motion | linux-amd64 | plain | nativewebp | 7.8 | 1.05 | 10415 | 140.0 | 109.4 |
| `tiles-webp` | motion | linux-arm64 | plain | nativewebp | 13.7 | 1.02 | 18289 | 72.9 | 107.3 |
| `tiles-webp` | motion | darwin-arm64 | plain | nativewebp | 10.0 | 0.94 (system 0.87) | 13372 | 132.2 | 111.4 |
| `tiles-webp` | motion | darwin-amd64 | plain | nativewebp | 7.1 | 1.02 (system 1.06) | 9484 | 177.1 | 103.8 |
| `tiles-webp` | motion | windows-amd64 | plain | nativewebp | 13.0 | 1.02 | 17364 | 76.8 | 110.4 |
| `tiles-webp` | motion | windows-arm64 | plain | nativewebp | 10.3 | 1.00 | 13752 | 101.4 | 115.3 |
| `null` | idle | linux-amd64 | plain | none | 30.0 | 0.05 drawing | 0 | 0.0 | 56.7 |
| `null` | idle | linux-arm64 | plain | none | 30.0 | 0.03 drawing | 0 | 0.0 | 55.6 |
| `null` | idle | darwin-arm64 | plain | none | 30.0 | 0.07 drawing (system 0.24) | 0 | 0.0 | 58.8 |
| `null` | idle | darwin-amd64 | plain | none | 30.0 | 0.09 drawing (system 0.04) | 0 | 0.0 | 75.6 |
| `null` | idle | windows-amd64 | plain | none | 30.0 | 0.02 drawing | 0 | 0.0 | 53.6 |
| `null` | idle | windows-arm64 | plain | none | 30.0 | 0.05 drawing | 0 | 0.0 | 54.9 |
| `null` | typing | linux-amd64 | plain | none | 30.0 | 0.05 drawing | 0 | 0.0 | 56.7 |
| `null` | typing | linux-arm64 | plain | none | 30.0 | 0.03 drawing | 0 | 0.0 | 55.6 |
| `null` | typing | darwin-arm64 | plain | none | 30.0 | 0.07 drawing (system 0.30) | 0 | 0.0 | 58.4 |
| `null` | typing | darwin-amd64 | plain | none | 30.0 | 0.10 drawing (system 1.20) | 0 | 0.0 | 68.0 |
| `null` | typing | windows-amd64 | plain | none | 30.0 | 0.02 drawing | 0 | 0.0 | 53.7 |
| `null` | typing | windows-arm64 | plain | none | 30.0 | 0.02 drawing | 0 | 0.0 | 55.0 |
| `null` | scroll | linux-amd64 | plain | none | 30.0 | 0.31 drawing | 0 | 0.0 | 40.7 |
| `null` | scroll | linux-arm64 | plain | none | 30.0 | 0.13 drawing | 0 | 0.0 | 39.7 |
| `null` | scroll | darwin-arm64 | plain | none | 30.0 | 0.38 drawing (system 0.43) | 0 | 0.0 | 43.2 |
| `null` | scroll | darwin-amd64 | plain | none | 30.0 | 0.41 drawing (system 0.63) | 0 | 0.0 | 42.9 |
| `null` | scroll | windows-amd64 | plain | none | 30.0 | 0.15 drawing | 0 | 0.0 | 37.5 |
| `null` | scroll | windows-arm64 | plain | none | 30.0 | 0.17 drawing | 0 | 0.0 | 39.0 |
| `null` | drag | linux-amd64 | plain | none | 30.0 | 0.05 drawing | 0 | 0.0 | 57.8 |
| `null` | drag | linux-arm64 | plain | none | 30.0 | 0.03 drawing | 0 | 0.0 | 56.8 |
| `null` | drag | darwin-arm64 | plain | none | 30.0 | 0.08 drawing (system 0.13) | 0 | 0.0 | 60.0 |
| `null` | drag | darwin-amd64 | plain | none | 30.0 | 0.08 drawing (system 0.18) | 0 | 0.0 | 53.0 |
| `null` | drag | windows-amd64 | plain | none | 30.0 | 0.03 drawing | 0 | 0.0 | 54.8 |
| `null` | drag | windows-arm64 | plain | none | 30.0 | 0.05 drawing | 0 | 0.0 | 56.1 |
| `null` | motion | linux-amd64 | plain | none | 30.0 | 0.07 drawing | 0 | 0.0 | 56.1 |
| `null` | motion | linux-arm64 | plain | none | 30.0 | 0.04 drawing | 0 | 0.0 | 55.0 |
| `null` | motion | darwin-arm64 | plain | none | 30.0 | 0.12 drawing (system 0.44) | 0 | 0.0 | 74.2 |
| `null` | motion | darwin-amd64 | plain | none | 30.0 | 0.10 drawing (system 0.19) | 0 | 0.0 | 51.5 |
| `null` | motion | windows-amd64 | plain | none | 30.0 | 0.02 drawing | 0 | 0.0 | 60.3 |
| `null` | motion | windows-arm64 | plain | none | 30.0 | 0.06 drawing | 0 | 0.0 | 54.6 |

<!-- lab:cost:end -->

## Arrival in the browser

`lab browse` sends the `card` scene for 9 s and then `scroll` for 6 s to each browser over WebRTC, the lab being the offerer as a Node is, once on a `clean` path and once `impaired`, with every datagram in both directions delayed by 50 ms and 2 % of them dropped. A row is one browser, candidate and condition: its outcome (`ok`, `not offered`, `not negotiated`, `no connection` or `timeout`), the decoder the browser used, the time to the first picture, the frame rate, the latency from the lab's send to the browser's picture at the 50th and 95th percentile, and the freezes.

The page stamps each picture with `Date.now()`, the system clock the lab stamps its sends with. `performance.timeOrigin + performance.now()` follows a monotonic clock instead, and on `macos-latest` it ran more than 100 ms apart from the system clock in an earlier run, which made latencies negative. On a `picture` channel the page decodes each rectangle with `createImageBitmap` and paints it as soon as it and every rectangle before it are decoded, and reads the strip once the last rectangle of a frame is painted. While the page decoded all rectangles of a frame first and painted them together at its end, Safari 27.2 left most of them black, without an error. No gate reads latency or freezes.

<!-- lab:browsers:begin -->

| Candidate | Condition | Leg | Browser | Outcome | First picture ms | FPS | Latency p50 / p95 ms | Freezes | Decoder |
|---|---|---|---|---|---|---|---|---|---|
| `os-h264` | clean | darwin-arm64 | chrome | ok | 976.2 | 13.5 | 73.5 / 133.9 | 1 | |
| `os-h264` | clean | darwin-arm64 | edge | ok | 546.4 | 18.2 | 47.3 / 94.3 | 0 | |
| `os-h264` | clean | darwin-arm64 | firefox | ok | 414.4 | 29.0 | 60.0 / 79.9 | 0 | |
| `os-h264` | clean | darwin-arm64 | safari | ok | 673.2 | 23.7 | 121.3 / 161.0 | 0 | |
| `os-h264` | clean | windows-amd64 | chrome | not offered (open: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057))) | | | | | |
| `os-h264` | clean | windows-amd64 | edge | not offered (open: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057))) | | | | | |
| `os-h264` | clean | windows-amd64 | firefox | not offered | | | | | |
| `os-h264` | impaired | darwin-arm64 | chrome | ok | 444.4 | 13.5 | 130.7 / 207.3 | 2 | |
| `os-h264` | impaired | darwin-arm64 | edge | ok | 239.9 | 17.3 | 117.1 / 175.1 | 1 | |
| `os-h264` | impaired | darwin-arm64 | firefox | ok | 243.8 | 28.1 | 114.0 / 457.9 | 2 | |
| `os-h264` | impaired | darwin-arm64 | safari | ok | 396.3 | 22.9 | 168.5 / 284.6 | 5 | |
| `os-h264` | impaired | windows-amd64 | chrome | not offered (open: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057))) | | | | | |
| `os-h264` | impaired | windows-amd64 | edge | not offered (open: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057))) | | | | | |
| `os-h264` | impaired | windows-amd64 | firefox | not offered | | | | | |
| `go-vp8` | clean | linux-amd64 | chrome | ok | 132.1 | 23.4 | 53.8 / 77.2 | 0 | |
| `go-vp8` | clean | linux-amd64 | edge | ok | 498.1 | 22.9 | 65.2 / 88.0 | 0 | |
| `go-vp8` | clean | linux-amd64 | firefox | ok | 339.5 | 23.7 | 57.6 / 87.8 | 0 | |
| `go-vp8` | clean | darwin-arm64 | chrome | ok | 119.3 | 10.9 | 117.1 / 250.5 | 3 | |
| `go-vp8` | clean | darwin-arm64 | edge | ok | 71.3 | 17.5 | 84.3 / 138.9 | 0 | |
| `go-vp8` | clean | darwin-arm64 | firefox | ok | 61.7 | 16.7 | 90.0 / 359.7 | 8 | |
| `go-vp8` | clean | darwin-arm64 | safari | ok | 94.9 | 21.0 | 94.9 / 189.5 | 0 | |
| `go-vp8` | clean | windows-amd64 | chrome | ok | 24.1 | 27.7 | 55.4 / 74.5 | 0 | |
| `go-vp8` | clean | windows-amd64 | edge | ok | 23.0 | 28.4 | 40.7 / 60.1 | 0 | |
| `go-vp8` | clean | windows-amd64 | firefox | ok | 1605.2 | 26.8 | 49.5 / 96.8 | 0 | |
| `go-vp8` | impaired | linux-amd64 | chrome | ok | 196.7 | 20.2 | 119.7 / 253.5 | 5 | |
| `go-vp8` | impaired | linux-amd64 | edge | ok | 198.3 | 20.9 | 108.8 / 202.7 | 2 | |
| `go-vp8` | impaired | linux-amd64 | firefox | ok | 198.4 | 23.7 | 110.5 / 218.3 | 1 | |
| `go-vp8` | impaired | darwin-arm64 | chrome | ok | 380.6 | 8.7 | 226.5 / 446.0 | 7 | |
| `go-vp8` | impaired | darwin-arm64 | edge | ok | 226.2 | 15.4 | 154.6 / 326.3 | 6 | |
| `go-vp8` | impaired | darwin-arm64 | firefox | ok | 211.5 | 25.1 | 140.8 / 224.1 | 2 | |
| `go-vp8` | impaired | darwin-arm64 | safari | ok | 206.1 | 20.8 | 116.3 / 222.3 | 4 | |
| `go-vp8` | impaired | windows-amd64 | chrome | ok | 177.7 | 22.8 | 96.7 / 195.0 | 2 | |
| `go-vp8` | impaired | windows-amd64 | edge | ok | 176.9 | 20.9 | 112.7 / 227.8 | 3 | |
| `go-vp8` | impaired | windows-amd64 | firefox | ok | 178.9 | 24.5 | 89.3 / 276.8 | 5 | |
| `go-vp9` | clean | linux-amd64 | chrome | ok | 86.2 | 23.4 | 47.2 / 77.1 | 0 | |
| `go-vp9` | clean | linux-amd64 | edge | ok | 275.5 | 23.5 | 49.4 / 83.3 | 0 | |
| `go-vp9` | clean | linux-amd64 | firefox | ok | 241.0 | 24.4 | 55.2 / 102.3 | 0 | |
| `go-vp9` | clean | darwin-arm64 | chrome | ok | 136.5 | 13.2 | 167.4 / 254.8 | 0 | |
| `go-vp9` | clean | darwin-arm64 | edge | ok | 51.9 | 17.4 | 184.4 / 236.1 | 0 | |
| `go-vp9` | clean | darwin-arm64 | firefox | ok | 95.4 | 25.7 | 113.0 / 210.9 | 0 | |
| `go-vp9` | clean | darwin-arm64 | safari | ok | 476.2 | 19.9 | 111.5 / 163.6 | 2 | |
| `go-vp9` | clean | windows-amd64 | chrome | ok | 21.6 | 28.5 | 51.4 / 80.6 | 0 | |
| `go-vp9` | clean | windows-amd64 | edge | ok | 22.7 | 28.8 | 51.3 / 90.6 | 0 | |
| `go-vp9` | clean | windows-amd64 | firefox | ok | 34.9 | 29.1 | 61.9 / 104.0 | 0 | |
| `go-vp9` | impaired | linux-amd64 | chrome | ok | 191.3 | 17.7 | 99.8 / 197.7 | 4 | |
| `go-vp9` | impaired | linux-amd64 | edge | ok | 417.5 | 17.1 | 98.3 / 195.0 | 5 | |
| `go-vp9` | impaired | linux-amd64 | firefox | ok | 206.6 | 23.8 | 113.0 / 206.6 | 3 | |
| `go-vp9` | impaired | darwin-arm64 | chrome | ok | 452.6 | 11.0 | 133.7 / 282.5 | 6 | |
| `go-vp9` | impaired | darwin-arm64 | edge | ok | 210.8 | 14.8 | 113.3 / 206.6 | 3 | |
| `go-vp9` | impaired | darwin-arm64 | firefox | ok | 225.9 | 25.9 | 119.3 / 222.2 | 3 | |
| `go-vp9` | impaired | darwin-arm64 | safari | ok | 296.8 | 18.0 | 157.3 / 214.4 | 5 | |
| `go-vp9` | impaired | windows-amd64 | chrome | ok | 172.8 | 18.8 | 91.4 / 175.9 | 3 | |
| `go-vp9` | impaired | windows-amd64 | edge | ok | 172.7 | 18.7 | 103.2 / 176.2 | 5 | |
| `go-vp9` | impaired | windows-amd64 | firefox | ok | 187.2 | 23.1 | 83.5 / 187.2 | 5 | |
| `go-vp9-444` | clean | linux-amd64 | chrome | ok | 44.1 | 21.5 | 54.3 / 81.9 | 0 | |
| `go-vp9-444` | clean | linux-amd64 | edge | ok | 43.3 | 21.6 | 51.7 / 85.2 | 0 | |
| `go-vp9-444` | clean | linux-amd64 | firefox | not offered | | | | | |
| `go-vp9-444` | clean | darwin-arm64 | chrome | ok | 82.5 | 16.3 | 77.9 / 115.2 | 1 | |
| `go-vp9-444` | clean | darwin-arm64 | edge | ok | 77.8 | 15.4 | 116.1 / 188.4 | 2 | |
| `go-vp9-444` | clean | darwin-arm64 | firefox | not offered | | | | | |
| `go-vp9-444` | clean | darwin-arm64 | safari | not offered | | | | | |
| `go-vp9-444` | clean | windows-amd64 | chrome | ok | 26.5 | 27.9 | 45.2 / 69.7 | 0 | |
| `go-vp9-444` | clean | windows-amd64 | edge | ok | 26.1 | 26.8 | 56.5 / 80.2 | 0 | |
| `go-vp9-444` | clean | windows-amd64 | firefox | not offered | | | | | |
| `go-vp9-444` | impaired | linux-amd64 | chrome | ok | 200.6 | 16.5 | 99.1 / 198.8 | 5 | |
| `go-vp9-444` | impaired | linux-amd64 | edge | ok | 204.9 | 16.9 | 105.9 / 190.1 | 5 | |
| `go-vp9-444` | impaired | linux-amd64 | firefox | not offered | | | | | |
| `go-vp9-444` | impaired | darwin-arm64 | chrome | ok | 203.4 | 13.6 | 124.5 / 208.2 | 4 | |
| `go-vp9-444` | impaired | darwin-arm64 | edge | ok | 268.6 | 13.2 | 139.9 / 243.1 | 9 | |
| `go-vp9-444` | impaired | darwin-arm64 | firefox | not offered | | | | | |
| `go-vp9-444` | impaired | darwin-arm64 | safari | not offered | | | | | |
| `go-vp9-444` | impaired | windows-amd64 | chrome | ok | 178.1 | 19.4 | 101.4 / 182.7 | 4 | |
| `go-vp9-444` | impaired | windows-amd64 | edge | ok | 292.1 | 20.5 | 105.6 / 177.0 | 3 | |
| `go-vp9-444` | impaired | windows-amd64 | firefox | not offered | | | | | |
| `go-h264` | clean | linux-amd64 | chrome | not offered | | | | | |
| `go-h264` | clean | linux-amd64 | edge | not offered | | | | | |
| `go-h264` | clean | linux-amd64 | firefox | not offered | | | | | |
| `go-h264` | clean | darwin-arm64 | chrome | not offered | | | | | |
| `go-h264` | clean | darwin-arm64 | edge | not offered | | | | | |
| `go-h264` | clean | darwin-arm64 | firefox | not offered | | | | | |
| `go-h264` | clean | darwin-arm64 | safari | not negotiated (the answer rejects the video section (port 0)) | | | | | |
| `go-h264` | clean | windows-amd64 | chrome | not offered | | | | | |
| `go-h264` | clean | windows-amd64 | edge | not offered | | | | | |
| `go-h264` | clean | windows-amd64 | firefox | not offered | | | | | |
| `go-h264` | impaired | linux-amd64 | chrome | not offered | | | | | |
| `go-h264` | impaired | linux-amd64 | edge | not offered | | | | | |
| `go-h264` | impaired | linux-amd64 | firefox | not offered | | | | | |
| `go-h264` | impaired | darwin-arm64 | chrome | not offered | | | | | |
| `go-h264` | impaired | darwin-arm64 | edge | not offered | | | | | |
| `go-h264` | impaired | darwin-arm64 | firefox | not offered | | | | | |
| `go-h264` | impaired | darwin-arm64 | safari | not negotiated (the answer rejects the video section (port 0)) | | | | | |
| `go-h264` | impaired | windows-amd64 | chrome | not offered | | | | | |
| `go-h264` | impaired | windows-amd64 | edge | not offered | | | | | |
| `go-h264` | impaired | windows-amd64 | firefox | not offered | | | | | |
| `tiles-jpeg` | clean | linux-amd64 | chrome | ok | 37.2 | 24.8 | 0.8 / 37.2 | 1 | createImageBitmap image/jpeg |
| `tiles-jpeg` | clean | linux-amd64 | edge | ok | 68.5 | 24.7 | 0.8 / 46.0 | 1 | createImageBitmap image/jpeg |
| `tiles-jpeg` | clean | linux-amd64 | firefox | ok | 63.3 | 25.2 | 1.1 / 31.7 | 0 | createImageBitmap image/jpeg |
| `tiles-jpeg` | clean | darwin-arm64 | chrome | ok | 23.8 | 26.3 | 2.1 / 38.1 | 0 | createImageBitmap image/jpeg |
| `tiles-jpeg` | clean | darwin-arm64 | edge | ok | 27.5 | 25.5 | 1.9 / 56.9 | 1 | createImageBitmap image/jpeg |
| `tiles-jpeg` | clean | darwin-arm64 | firefox | ok | 26.0 | 22.6 | 2.0 / 74.5 | 3 | createImageBitmap image/jpeg |
| `tiles-jpeg` | clean | darwin-arm64 | safari | ok | 161.5 | 21.7 | 3.5 / 264.0 | 0 | createImageBitmap image/jpeg |
| `tiles-jpeg` | clean | windows-amd64 | chrome | ok | 13.5 | 27.7 | 0.9 / 18.4 | 0 | createImageBitmap image/jpeg |
| `tiles-jpeg` | clean | windows-amd64 | edge | ok | 11.9 | 28.2 | 1.0 / 16.3 | 0 | createImageBitmap image/jpeg |
| `tiles-jpeg` | clean | windows-amd64 | firefox | ok | 16.9 | 26.1 | 1.6 / 26.7 | 0 | createImageBitmap image/jpeg |
| `tiles-jpeg` | impaired | linux-amd64 | chrome | ok | 973.5 | 18.2 | 3323.9 / 7704.2 | 9 | createImageBitmap image/jpeg |
| `tiles-jpeg` | impaired | linux-amd64 | edge | ok | 1070.9 | 18.1 | 3343.2 / 7664.3 | 13 | createImageBitmap image/jpeg |
| `tiles-jpeg` | impaired | linux-amd64 | firefox | ok | 1016.1 | 18.1 | 3131.4 / 8026.1 | 10 | createImageBitmap image/jpeg |
| `tiles-jpeg` | impaired | darwin-arm64 | chrome | ok | 1102.8 | 18.1 | 3415.0 / 8890.1 | 14 | createImageBitmap image/jpeg |
| `tiles-jpeg` | impaired | darwin-arm64 | edge | ok | 1062.4 | 18.1 | 3558.0 / 9047.0 | 13 | createImageBitmap image/jpeg |
| `tiles-jpeg` | impaired | darwin-arm64 | firefox | ok | 2699.3 | 18.1 | 5533.3 / 9711.2 | 9 | createImageBitmap image/jpeg |
| `tiles-jpeg` | impaired | darwin-arm64 | safari | ok | 1091.0 | 18.1 | 4148.8 / 8773.3 | 10 | createImageBitmap image/jpeg |
| `tiles-jpeg` | impaired | windows-amd64 | chrome | ok | 1162.5 | 18.1 | 3307.7 / 9151.4 | 14 | createImageBitmap image/jpeg |
| `tiles-jpeg` | impaired | windows-amd64 | edge | ok | 1261.1 | 18.2 | 3586.5 / 8716.7 | 10 | createImageBitmap image/jpeg |
| `tiles-jpeg` | impaired | windows-amd64 | firefox | ok | 2424.6 | 18.1 | 4885.6 / 9377.0 | 9 | createImageBitmap image/jpeg |
| `tiles-png` | clean | linux-amd64 | chrome | ok | 23.0 | 23.3 | 0.8 / 37.5 | 0 | createImageBitmap image/png |
| `tiles-png` | clean | linux-amd64 | edge | ok | 21.7 | 23.2 | 0.8 / 37.8 | 0 | createImageBitmap image/png |
| `tiles-png` | clean | linux-amd64 | firefox | ok | 28.3 | 23.3 | 1.2 / 37.1 | 0 | createImageBitmap image/png |
| `tiles-png` | clean | darwin-arm64 | chrome | ok | 28.9 | 22.9 | 1.8 / 56.1 | 0 | createImageBitmap image/png |
| `tiles-png` | clean | darwin-arm64 | edge | ok | 43.6 | 23.6 | 1.9 / 47.4 | 0 | createImageBitmap image/png |
| `tiles-png` | clean | darwin-arm64 | firefox | ok | 63.9 | 21.4 | 2.3 / 103.5 | 1 | createImageBitmap image/png |
| `tiles-png` | clean | darwin-arm64 | safari | ok | 99.5 | 21.0 | 3.3 / 97.2 | 0 | createImageBitmap image/png |
| `tiles-png` | clean | windows-amd64 | chrome | ok | 14.8 | 25.6 | 0.8 / 21.0 | 0 | createImageBitmap image/png |
| `tiles-png` | clean | windows-amd64 | edge | ok | 15.3 | 25.9 | 0.8 / 19.8 | 0 | createImageBitmap image/png |
| `tiles-png` | clean | windows-amd64 | firefox | ok | 23.0 | 24.5 | 1.4 / 32.2 | 0 | createImageBitmap image/png |
| `tiles-png` | impaired | linux-amd64 | chrome | ok | 3508.1 | 14.2 | 7984.0 / 12689.9 | 7 | createImageBitmap image/png |
| `tiles-png` | impaired | linux-amd64 | edge | ok | 2587.5 | 16.7 | 7589.1 / 13606.0 | 10 | createImageBitmap image/png |
| `tiles-png` | impaired | linux-amd64 | firefox | ok | 3099.7 | 14.3 | 7888.7 / 13027.1 | 5 | createImageBitmap image/png |
| `tiles-png` | impaired | darwin-arm64 | chrome | ok | 1783.1 | 16.7 | 7289.2 / 13979.3 | 7 | createImageBitmap image/png |
| `tiles-png` | impaired | darwin-arm64 | edge | ok | 3532.9 | 13.9 | 8322.7 / 13622.5 | 8 | createImageBitmap image/png |
| `tiles-png` | impaired | darwin-arm64 | firefox | ok | 3320.8 | 13.9 | 8249.5 / 13694.8 | 5 | createImageBitmap image/png |
| `tiles-png` | impaired | darwin-arm64 | safari | ok | 1939.1 | 15.9 | 7541.4 / 13972.9 | 10 | createImageBitmap image/png |
| `tiles-png` | impaired | windows-amd64 | chrome | ok | 2667.0 | 16.3 | 7011.0 / 13886.7 | 9 | createImageBitmap image/png |
| `tiles-png` | impaired | windows-amd64 | edge | ok | 1942.5 | 16.7 | 6888.6 / 13970.8 | 9 | createImageBitmap image/png |
| `tiles-png` | impaired | windows-amd64 | firefox | ok | 3333.5 | 14.3 | 7758.3 / 12836.9 | 5 | createImageBitmap image/png |
| `tiles-webp` | clean | linux-amd64 | chrome | ok | 35.5 | 16.0 | 0.5 / 14.3 | 11 | createImageBitmap image/webp |
| `tiles-webp` | clean | linux-amd64 | edge | ok | 20.8 | 15.9 | 0.6 / 16.5 | 11 | createImageBitmap image/webp |
| `tiles-webp` | clean | linux-amd64 | firefox | ok | 76.0 | 15.9 | 0.9 / 25.6 | 10 | createImageBitmap image/webp |
| `tiles-webp` | clean | darwin-arm64 | chrome | ok | 27.3 | 17.3 | 1.2 / 20.3 | 11 | createImageBitmap image/webp |
| `tiles-webp` | clean | darwin-arm64 | edge | ok | 36.4 | 17.2 | 1.2 / 22.9 | 11 | createImageBitmap image/webp |
| `tiles-webp` | clean | darwin-arm64 | firefox | ok | 44.8 | 16.9 | 1.6 / 33.4 | 11 | createImageBitmap image/webp |
| `tiles-webp` | clean | darwin-arm64 | safari | ok | 53.4 | 16.9 | 1.7 / 42.9 | 10 | createImageBitmap image/webp |
| `tiles-webp` | clean | windows-amd64 | chrome | ok | 15.7 | 17.4 | 0.7 / 11.0 | 11 | createImageBitmap image/webp |
| `tiles-webp` | clean | windows-amd64 | edge | ok | 11.6 | 17.5 | 0.6 / 10.2 | 11 | createImageBitmap image/webp |
| `tiles-webp` | clean | windows-amd64 | firefox | ok | 19.8 | 17.6 | 1.1 / 18.1 | 11 | createImageBitmap image/webp |
| `tiles-webp` | impaired | linux-amd64 | chrome | ok | 870.5 | 15.7 | 1503.5 / 2261.2 | 11 | createImageBitmap image/webp |
| `tiles-webp` | impaired | linux-amd64 | edge | ok | 869.1 | 15.7 | 1339.1 / 2530.4 | 12 | createImageBitmap image/webp |
| `tiles-webp` | impaired | linux-amd64 | firefox | ok | 2084.6 | 15.5 | 2683.8 / 3824.4 | 7 | createImageBitmap image/webp |
| `tiles-webp` | impaired | darwin-arm64 | chrome | ok | 858.3 | 16.5 | 1730.2 / 6504.3 | 11 | createImageBitmap image/webp |
| `tiles-webp` | impaired | darwin-arm64 | edge | ok | 816.5 | 16.7 | 1697.2 / 3514.8 | 12 | createImageBitmap image/webp |
| `tiles-webp` | impaired | darwin-arm64 | firefox | ok | 1740.1 | 16.5 | 2457.9 / 4024.0 | 10 | createImageBitmap image/webp |
| `tiles-webp` | impaired | darwin-arm64 | safari | ok | 838.7 | 16.2 | 1811.8 / 4078.5 | 11 | createImageBitmap image/webp |
| `tiles-webp` | impaired | windows-amd64 | chrome | ok | 761.0 | 16.7 | 1453.2 / 2745.9 | 11 | createImageBitmap image/webp |
| `tiles-webp` | impaired | windows-amd64 | edge | ok | 863.3 | 16.8 | 1007.5 / 3072.3 | 13 | createImageBitmap image/webp |
| `tiles-webp` | impaired | windows-amd64 | firefox | ok | 2122.9 | 16.7 | 2617.6 / 5343.7 | 8 | createImageBitmap image/webp |

<!-- lab:browsers:end -->

## Browser capabilities

The video codecs each browser listed in `RTCRtpReceiver.getCapabilities('video')`, with their `fmtp` lines, before any stream started. A candidate whose codec and profile a browser does not list is `not offered` in that browser and was not sent to it.

<!-- lab:capabilities:begin -->

| Leg | Browser | Version | Video codecs |
|---|---|---|---|
| linux-amd64 | chrome | 158.0.0.0 | video/VP8, video/rtx, video/VP9 `profile-id=0`, video/VP9 `profile-id=2`, video/VP9 `profile-id=1`, video/VP9 `profile-id=3`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42e01f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=4d001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=4d001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=f4001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=f4001f`, video/AV1 `level-idx=5;profile=0;tier=0`, video/AV1 `level-idx=5;profile=1;tier=0`, video/red, video/ulpfec, video/flexfec-03 `repair-window=10000000` |
| linux-amd64 | edge | 158.0.0.0 | video/VP8, video/rtx, video/VP9 `profile-id=0`, video/VP9 `profile-id=2`, video/VP9 `profile-id=1`, video/VP9 `profile-id=3`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42e01f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=4d001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=4d001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=f4001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=f4001f`, video/AV1 `level-idx=5;profile=0;tier=0`, video/AV1 `level-idx=5;profile=1;tier=0`, video/red, video/ulpfec, video/flexfec-03 `repair-window=10000000` |
| linux-amd64 | firefox | 161.0 | video/VP8 `max-fs=12288;max-fr=60`, video/rtx, video/VP9 `max-fs=12288;max-fr=60`, video/AV1 `profile=0;level-idx=9;tier=0`, video/ulpfec, video/red |
| darwin-arm64 | chrome | 158.0.0.0 | video/VP8, video/rtx, video/VP9 `profile-id=0`, video/VP9 `profile-id=2`, video/VP9 `profile-id=1`, video/VP9 `profile-id=3`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42e01f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=4d001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=4d001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=f4001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=f4001f`, video/AV1 `level-idx=5;profile=0;tier=0`, video/AV1 `level-idx=5;profile=1;tier=0`, video/H265 `level-id=180;profile-id=1;tier-flag=0;tx-mode=SRST`, video/H265 `level-id=180;profile-id=2;tier-flag=0;tx-mode=SRST`, video/red, video/ulpfec, video/flexfec-03 `repair-window=10000000` |
| darwin-arm64 | edge | 158.0.0.0 | video/VP8, video/rtx, video/VP9 `profile-id=0`, video/VP9 `profile-id=2`, video/VP9 `profile-id=1`, video/VP9 `profile-id=3`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42e01f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=4d001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=4d001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=f4001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=f4001f`, video/AV1 `level-idx=5;profile=0;tier=0`, video/AV1 `level-idx=5;profile=1;tier=0`, video/red, video/ulpfec, video/flexfec-03 `repair-window=10000000` |
| darwin-arm64 | firefox | 161.0 | video/VP8 `max-fs=12288;max-fr=60`, video/rtx, video/VP9 `max-fs=12288;max-fr=60`, video/H264 `profile-level-id=42e01f;level-asymmetry-allowed=1;packetization-mode=1`, video/H264 `profile-level-id=42e01f;level-asymmetry-allowed=1`, video/H264 `profile-level-id=42001f;level-asymmetry-allowed=1;packetization-mode=1`, video/H264 `profile-level-id=42001f;level-asymmetry-allowed=1`, video/AV1 `profile=0;level-idx=9;tier=0`, video/ulpfec, video/red |
| darwin-arm64 | safari | 27.2 | video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640c1f`, video/rtx, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=640c1f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42e01f`, video/H265, video/VP8, video/VP9 `profile-id=0`, video/VP9 `profile-id=2`, video/AV1, video/red, video/ulpfec, video/flexfec-03 `repair-window=10000000` |
| windows-amd64 | chrome | 158.0.0.0 | video/VP8, video/rtx, video/VP9 `profile-id=0`, video/VP9 `profile-id=2`, video/VP9 `profile-id=1`, video/VP9 `profile-id=3`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42e01f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=4d001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=4d001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=f4001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=f4001f`, video/AV1 `level-idx=5;profile=0;tier=0`, video/AV1 `level-idx=5;profile=1;tier=0`, video/red, video/ulpfec, video/flexfec-03 `repair-window=10000000` |
| windows-amd64 | edge | 158.0.0.0 | video/VP8, video/rtx, video/VP9 `profile-id=0`, video/VP9 `profile-id=2`, video/VP9 `profile-id=1`, video/VP9 `profile-id=3`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42e01f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=4d001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=4d001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=f4001f`, video/H264 `level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=f4001f`, video/AV1 `level-idx=5;profile=0;tier=0`, video/AV1 `level-idx=5;profile=1;tier=0`, video/red, video/ulpfec, video/flexfec-03 `repair-window=10000000` |
| windows-amd64 | firefox | 161.0 | video/VP8 `max-fs=12288;max-fr=60`, video/rtx, video/VP9 `max-fs=12288;max-fr=60`, video/AV1 `profile=0;level-idx=9;tier=0`, video/ulpfec, video/red |

<!-- lab:capabilities:end -->

## Legibility

The browser posted its picture 200 ms and 1,000 ms after each card first showed, and the lab compared every character cell with all 62 characters of the font in the block's size and colours, counting a cell as misread when another character matches it better. A cell holds, for one size and capture time, the worst count of misread characters of 200 over the cards, for each of the five colour pairs in the order the table's lead names; gate 6 reads the 11 px column of the 1,000 ms rows on `clean`.

<!-- lab:legibility:begin -->

Worst count of misread characters of the 200 of a block, over the cards captured on condition clean, per colour pair in the order #000000 on #ffffff, #d8dee9 on #2e3440, #ff5555 on #1e1e1e, #50fa7b on #1e1e1e, #6272a4 on #1e1e1e; a dash is a pair not captured.

| Candidate | Leg | Browser | At ms | 9 px | 11 px | 13 px |
|---|---|---|---|---|---|---|
| `os-h264` | darwin-arm64 | chrome | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `os-h264` | darwin-arm64 | chrome | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `os-h264` | darwin-arm64 | edge | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `os-h264` | darwin-arm64 | edge | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `os-h264` | darwin-arm64 | firefox | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `os-h264` | darwin-arm64 | firefox | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `os-h264` | darwin-arm64 | safari | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `os-h264` | darwin-arm64 | safari | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `os-h264` | windows-amd64 | chrome | | absent | absent | absent |
| `os-h264` | windows-amd64 | edge | | absent | absent | absent |
| `os-h264` | windows-amd64 | firefox | | absent | absent | absent |
| `go-vp8` | linux-amd64 | chrome | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp8` | linux-amd64 | chrome | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp8` | linux-amd64 | edge | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp8` | linux-amd64 | edge | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp8` | linux-amd64 | firefox | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp8` | linux-amd64 | firefox | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp8` | darwin-arm64 | chrome | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp8` | darwin-arm64 | chrome | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp8` | darwin-arm64 | edge | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp8` | darwin-arm64 | edge | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp8` | darwin-arm64 | firefox | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp8` | darwin-arm64 | firefox | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp8` | darwin-arm64 | safari | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp8` | darwin-arm64 | safari | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp8` | windows-amd64 | chrome | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp8` | windows-amd64 | chrome | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp8` | windows-amd64 | edge | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp8` | windows-amd64 | edge | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp8` | windows-amd64 | firefox | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp8` | windows-amd64 | firefox | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | linux-amd64 | chrome | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | linux-amd64 | chrome | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | linux-amd64 | edge | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | linux-amd64 | edge | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | linux-amd64 | firefox | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | linux-amd64 | firefox | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | darwin-arm64 | chrome | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | darwin-arm64 | chrome | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | darwin-arm64 | edge | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | darwin-arm64 | edge | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | darwin-arm64 | firefox | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | darwin-arm64 | firefox | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | darwin-arm64 | safari | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | darwin-arm64 | safari | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | windows-amd64 | chrome | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | windows-amd64 | chrome | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | windows-amd64 | edge | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | windows-amd64 | edge | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | windows-amd64 | firefox | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9` | windows-amd64 | firefox | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9-444` | linux-amd64 | chrome | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9-444` | linux-amd64 | chrome | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9-444` | linux-amd64 | edge | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9-444` | linux-amd64 | edge | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9-444` | linux-amd64 | firefox | | absent | absent | absent |
| `go-vp9-444` | darwin-arm64 | chrome | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9-444` | darwin-arm64 | chrome | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9-444` | darwin-arm64 | edge | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9-444` | darwin-arm64 | edge | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9-444` | darwin-arm64 | firefox | | absent | absent | absent |
| `go-vp9-444` | darwin-arm64 | safari | | absent | absent | absent |
| `go-vp9-444` | windows-amd64 | chrome | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9-444` | windows-amd64 | chrome | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9-444` | windows-amd64 | edge | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9-444` | windows-amd64 | edge | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `go-vp9-444` | windows-amd64 | firefox | | absent | absent | absent |
| `go-h264` | linux-amd64 | chrome | | absent | absent | absent |
| `go-h264` | linux-amd64 | edge | | absent | absent | absent |
| `go-h264` | linux-amd64 | firefox | | absent | absent | absent |
| `go-h264` | darwin-arm64 | chrome | | absent | absent | absent |
| `go-h264` | darwin-arm64 | edge | | absent | absent | absent |
| `go-h264` | darwin-arm64 | firefox | | absent | absent | absent |
| `go-h264` | darwin-arm64 | safari | | absent | absent | absent |
| `go-h264` | windows-amd64 | chrome | | absent | absent | absent |
| `go-h264` | windows-amd64 | edge | | absent | absent | absent |
| `go-h264` | windows-amd64 | firefox | | absent | absent | absent |
| `tiles-jpeg` | linux-amd64 | chrome | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-jpeg` | linux-amd64 | chrome | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-jpeg` | linux-amd64 | edge | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-jpeg` | linux-amd64 | edge | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-jpeg` | linux-amd64 | firefox | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-jpeg` | linux-amd64 | firefox | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-jpeg` | darwin-arm64 | chrome | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-jpeg` | darwin-arm64 | chrome | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-jpeg` | darwin-arm64 | edge | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-jpeg` | darwin-arm64 | edge | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-jpeg` | darwin-arm64 | firefox | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-jpeg` | darwin-arm64 | firefox | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-jpeg` | darwin-arm64 | safari | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-jpeg` | darwin-arm64 | safari | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-jpeg` | windows-amd64 | chrome | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-jpeg` | windows-amd64 | chrome | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-jpeg` | windows-amd64 | edge | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-jpeg` | windows-amd64 | edge | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-jpeg` | windows-amd64 | firefox | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-jpeg` | windows-amd64 | firefox | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | linux-amd64 | chrome | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | linux-amd64 | chrome | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | linux-amd64 | edge | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | linux-amd64 | edge | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | linux-amd64 | firefox | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | linux-amd64 | firefox | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | darwin-arm64 | chrome | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | darwin-arm64 | chrome | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | darwin-arm64 | edge | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | darwin-arm64 | edge | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | darwin-arm64 | firefox | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | darwin-arm64 | firefox | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | darwin-arm64 | safari | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | darwin-arm64 | safari | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | windows-amd64 | chrome | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | windows-amd64 | chrome | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | windows-amd64 | edge | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | windows-amd64 | edge | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | windows-amd64 | firefox | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-png` | windows-amd64 | firefox | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | linux-amd64 | chrome | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | linux-amd64 | chrome | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | linux-amd64 | edge | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | linux-amd64 | edge | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | linux-amd64 | firefox | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | linux-amd64 | firefox | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | darwin-arm64 | chrome | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | darwin-arm64 | chrome | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | darwin-arm64 | edge | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | darwin-arm64 | edge | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | darwin-arm64 | firefox | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | darwin-arm64 | firefox | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | darwin-arm64 | safari | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | darwin-arm64 | safari | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | windows-amd64 | chrome | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | windows-amd64 | chrome | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | windows-amd64 | edge | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | windows-amd64 | edge | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | windows-amd64 | firefox | 200 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| `tiles-webp` | windows-amd64 | firefox | 1000 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |

<!-- lab:legibility:end -->

## Gate results

The result of each candidate in [the six gates](#the-six-gates) on each operating system, with the figures behind a failed gate. A candidate is chosen only when it passes all six; the order among those that pass is [the choice](#the-choice).

<!-- lab:gates:begin -->

| OS | Candidate | 1 build | 2 licence | 3 plain build | 4 browsers | 5 cost | 6 legibility |
|---|---|---|---|---|---|---|---|
| Linux | `go-vp8` | pass | pass | pass | pass | fail: scroll: 13283 kbit/s > 10000, scroll: 1.55 cores > 1.00, idle: 0.83 cores > 0.05 | pass |
| Linux | `go-vp9` | pass | pass | pass | pass | fail: scroll: 1.43 cores > 1.00, idle: 1.04 cores > 0.05 | pass |
| Linux | `go-vp9-444` | pass | pass | pass | fail: firefox: not offered, safari: not offered | fail: scroll: 1.45 cores > 1.00, idle: 1.28 cores > 0.05 | fail: firefox: misread absent, safari: misread absent |
| Linux | `go-h264` | pass | fail: reference only | pass | fail: chrome: not offered, edge: not offered, firefox: not offered, safari: not negotiated (the answer rejects the video section (port 0)) | fail: scroll: 2.2 fps < 15.0, scroll: 1.79 cores > 1.00, idle: 1.76 cores > 0.05 | fail: chrome: misread absent, edge: misread absent, firefox: misread absent, safari: misread absent (the answer rejects the video section (port 0)) |
| Linux | `tiles-jpeg` | pass | pass | pass | pass | fail: scroll: 87841 kbit/s > 10000, scroll: 1.01 cores > 1.00 | pass |
| Linux | `tiles-png` | pass | pass | pass | pass | fail: scroll: 75361 kbit/s > 10000, scroll: 1.01 cores > 1.00 | pass |
| Linux | `tiles-webp` | pass | pass | pass | pass | fail: scroll: 1.6 fps < 15.0, scroll: 1.10 cores > 1.00, idle: 0.27 cores > 0.05 | pass |
| macOS | `os-h264` | pass | pass | pass | pass | fail: scroll: 1.86 system cores > 1.00, idle: 0.71 system cores > 0.05 | pass |
| macOS | `go-vp8` | pass | pass | pass | pass | fail: scroll: 14784 kbit/s > 10000, scroll: 1.30 cores > 1.00, idle: 0.79 cores > 0.05 | pass |
| macOS | `go-vp9` | pass | pass | pass | pass | fail: scroll: 1.17 cores > 1.00, idle: 0.91 cores > 0.05 | pass |
| macOS | `go-vp9-444` | pass | pass | pass | fail: firefox: not offered, safari: not offered | fail: scroll: 1.15 cores > 1.00, idle: 1.36 cores > 0.05 | fail: firefox: misread absent, safari: misread absent |
| macOS | `go-h264` | pass | fail: reference only | pass | fail: chrome: not offered, edge: not offered, firefox: not offered, safari: not negotiated (the answer rejects the video section (port 0)) | fail: scroll: 1.8 fps < 15.0, scroll: 1.92 cores > 1.00, idle: 1.73 cores > 0.05 | fail: chrome: misread absent, edge: misread absent, firefox: misread absent, safari: misread absent (the answer rejects the video section (port 0)) |
| macOS | `tiles-jpeg` | pass | pass | pass | pass | fail: scroll: 111004 kbit/s > 10000 | pass |
| macOS | `tiles-png` | pass | pass | pass | pass | fail: scroll: 75288 kbit/s > 10000, idle: 0.10 cores > 0.05 | pass |
| macOS | `tiles-webp` | pass | pass | pass | pass | fail: scroll: 1.9 fps < 15.0, idle: 0.35 cores > 0.05 | pass |
| Windows | `os-h264` | pass | pass | pass | fail: chrome: not offered (open: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057))), edge: not offered (open: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057))), firefox: not offered | fail: scroll: unavailable: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057)), idle: unavailable: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057)) | fail: chrome: misread absent (open: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057))), edge: misread absent (open: os-h264: open: hwmediacodec: h264 encode is unsupported by mediafoundation: low-latency mode is not supported by H264 Encoder MFT (invalid argument (0x80070057))), firefox: misread absent |
| Windows | `go-vp8` | pass | pass | pass | pass | fail: scroll: 15283 kbit/s > 10000, scroll: 1.14 cores > 1.00, idle: 0.43 cores > 0.05 | pass |
| Windows | `go-vp9` | pass | pass | pass | pass | fail: idle: 0.61 cores > 0.05 | pass |
| Windows | `go-vp9-444` | pass | pass | pass | fail: firefox: not offered, safari: not offered | fail: scroll: 1.02 cores > 1.00, idle: 0.75 cores > 0.05 | fail: firefox: misread absent, safari: misread absent |
| Windows | `go-h264` | pass | fail: reference only | pass | fail: chrome: not offered, edge: not offered, firefox: not offered, safari: not negotiated (the answer rejects the video section (port 0)) | fail: scroll: 3.3 fps < 15.0, scroll: 1.89 cores > 1.00, idle: 1.76 cores > 0.05 | fail: chrome: misread absent, edge: misread absent, firefox: misread absent, safari: misread absent (the answer rejects the video section (port 0)) |
| Windows | `tiles-jpeg` | pass | pass | pass | pass | fail: scroll: 111715 kbit/s > 10000 | pass |
| Windows | `tiles-png` | pass | pass | pass | pass | fail: scroll: 107764 kbit/s > 10000, scroll: 1.05 cores > 1.00 | pass |
| Windows | `tiles-webp` | pass | pass | pass | pass | fail: scroll: 2.6 fps < 15.0, scroll: 1.07 cores > 1.00, idle: 0.19 cores > 0.05 | pass |

`os-h264` is judged on macOS and Windows only.

Safari's evidence for `os-h264` on Windows is its row of darwin-arm64, the same codec from VideoToolbox, not from Media Foundation.

<!-- lab:gates:end -->

## Crops

`lab report` writes `docs/reference/desktop/encoder-crops/<os>-<candidate>.png` for each operating system and candidate: the five 11-pixel blocks, one per colour pair, from Chrome's capture at 1,000 ms on the operating system's deciding leg. They let a reviewer check the misread count by eye and overrule it.

No encoder was chosen, so the crops below are those of every candidate Chrome showed, from the first card. `go-h264` has none, because Chrome lists no H.264 High profile and so was not offered it, and `os-h264` has none on Windows, where it never encoded a frame. The misread counts behind them are in [the legibility table](#legibility).

### Linux

| Candidate | Chrome's picture at 1,000 ms on linux-amd64 |
|---|---|
| `go-vp8` | ![The 11-pixel text of the first card in five colour pairs, as Chrome showed it from go-vp8 on linux-amd64](./encoder-crops/linux-go-vp8.png) |
| `go-vp9` | ![The 11-pixel text of the first card in five colour pairs, as Chrome showed it from go-vp9 on linux-amd64](./encoder-crops/linux-go-vp9.png) |
| `go-vp9-444` | ![The 11-pixel text of the first card in five colour pairs, as Chrome showed it from go-vp9-444 on linux-amd64](./encoder-crops/linux-go-vp9-444.png) |
| `tiles-jpeg` | ![The 11-pixel text of the first card in five colour pairs, as Chrome showed it from tiles-jpeg on linux-amd64](./encoder-crops/linux-tiles-jpeg.png) |
| `tiles-png` | ![The 11-pixel text of the first card in five colour pairs, as Chrome showed it from tiles-png on linux-amd64](./encoder-crops/linux-tiles-png.png) |
| `tiles-webp` | ![The 11-pixel text of the first card in five colour pairs, as Chrome showed it from tiles-webp on linux-amd64](./encoder-crops/linux-tiles-webp.png) |

### macOS

| Candidate | Chrome's picture at 1,000 ms on darwin-arm64 |
|---|---|
| `os-h264` | ![The 11-pixel text of the first card in five colour pairs, as Chrome showed it from os-h264 on darwin-arm64](./encoder-crops/darwin-os-h264.png) |
| `go-vp8` | ![The 11-pixel text of the first card in five colour pairs, as Chrome showed it from go-vp8 on darwin-arm64](./encoder-crops/darwin-go-vp8.png) |
| `go-vp9` | ![The 11-pixel text of the first card in five colour pairs, as Chrome showed it from go-vp9 on darwin-arm64](./encoder-crops/darwin-go-vp9.png) |
| `go-vp9-444` | ![The 11-pixel text of the first card in five colour pairs, as Chrome showed it from go-vp9-444 on darwin-arm64](./encoder-crops/darwin-go-vp9-444.png) |
| `tiles-jpeg` | ![The 11-pixel text of the first card in five colour pairs, as Chrome showed it from tiles-jpeg on darwin-arm64](./encoder-crops/darwin-tiles-jpeg.png) |
| `tiles-png` | ![The 11-pixel text of the first card in five colour pairs, as Chrome showed it from tiles-png on darwin-arm64](./encoder-crops/darwin-tiles-png.png) |
| `tiles-webp` | ![The 11-pixel text of the first card in five colour pairs, as Chrome showed it from tiles-webp on darwin-arm64](./encoder-crops/darwin-tiles-webp.png) |

### Windows

| Candidate | Chrome's picture at 1,000 ms on windows-amd64 |
|---|---|
| `go-vp8` | ![The 11-pixel text of the first card in five colour pairs, as Chrome showed it from go-vp8 on windows-amd64](./encoder-crops/windows-go-vp8.png) |
| `go-vp9` | ![The 11-pixel text of the first card in five colour pairs, as Chrome showed it from go-vp9 on windows-amd64](./encoder-crops/windows-go-vp9.png) |
| `go-vp9-444` | ![The 11-pixel text of the first card in five colour pairs, as Chrome showed it from go-vp9-444 on windows-amd64](./encoder-crops/windows-go-vp9-444.png) |
| `tiles-jpeg` | ![The 11-pixel text of the first card in five colour pairs, as Chrome showed it from tiles-jpeg on windows-amd64](./encoder-crops/windows-tiles-jpeg.png) |
| `tiles-png` | ![The 11-pixel text of the first card in five colour pairs, as Chrome showed it from tiles-png on windows-amd64](./encoder-crops/windows-tiles-png.png) |
| `tiles-webp` | ![The 11-pixel text of the first card in five colour pairs, as Chrome showed it from tiles-webp on windows-amd64](./encoder-crops/windows-tiles-webp.png) |

## What the runners could not show

Hosted runners are virtual machines, and by the author's rule the record holds no figure from a Mac or PC with a hardware encoder of its own. `os-h264` asks the system for its H.264 encoder and allows a software fallback, and its rows record whether the system reported a hardware encoder; where it did not, the figures are those of the system's software encoder, not of a hardware engine. On Linux the operating system's encoders are not measured at all, because they fail the build gate. A runner label that GitHub no longer offers fails its leg, and the tables then show that leg as not measured.

In the record's run:

- On `macos-latest`, an Apple M1 virtual machine, hwmediacodec found a hardware H.264 encoder through VideoToolbox, and `os-h264` ran on it: in hardware, as far as the system reports. That encoder refused constant bit rate control, so the lab ran it with average bit rate control, as its backend in the cost table says. Gate 5 reads its CPU time over all processes of the runner, less that of `null` on the same scene, so other work on the runner enters the figure; on `drag` it came out below zero.
- On `windows-latest` hwmediacodec found no hardware H.264 encoder through Media Foundation, so `os-h264` would have run in software, on the Microsoft encoder its error names `H264 Encoder MFT`. It never ran: that encoder refused low-latency mode, which the lab asks for, with `0x80070057` (invalid argument), so every `os-h264` row there is unavailable. On `windows-11-arm`, a Windows 11 client, the encoder refused it in the same words.
- On `windows-latest`, `Get-WindowsFeature` gave the `Server-Media-Foundation` feature the install state `Available`, the state of a feature that can be installed and is not; the cost table's notes column carries it as `media_foundation=Available`.
- On `macos-26-intel`, hwmediacodec found no hardware H.264 encoder, and VideoToolbox did not create a compression session (`VTCompressionSessionCreate` status -12902, invalid parameter), so that leg has no `os-h264` figures either.

No row measures `os-h264` on Windows without low-latency mode.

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
