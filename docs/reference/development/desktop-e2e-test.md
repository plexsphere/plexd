---
title: Desktop E2E Test
package: test/e2e/desktop
---

# Desktop E2E Test

Runs plexd, its session helper and its screen agent the way a Node with a screen runs them, and checks the [desktop sessions](../desktop/desktop-sessions.md) of plexsphere/plexd#289 and the [new desktops](../desktop/desktop-sessions.md#new-desktops) of plexsphere/plexd#291 criterion by criterion. The Node is an Ubuntu 26.04 container with systemd and logind, in which real sessions on `seat0` hold the screen: an Xvfb, or a headless GNOME Shell on Wayland. New desktops start there as plexd starts them on a Node: XFCE on Xvfb, or a headless GNOME Shell, in a logind session without a seat. The [mock API](mock-api-server.md) is the control plane. A viewer in a container of its own attaches through the mock's relay, receives the stream over WebRTC and decodes it.

## Running it

```bash
make test-e2e-desktop                              # every phase
bash test/e2e/desktop/test.sh status x11-input     # chosen phases, in the order given
```

The script needs `docker`, `curl` and `jq` on the host, and no Go: everything builds in Docker. Without arguments it runs every phase in the [order below](#phases). A name that is no phase ends it before anything starts. Each phase prints `=== <phase> PASSED in <n>s ===`, and the run ends with `=== ALL PASSED in <n>s: ... ===` and the time of each phase.

`LOG_DIR` names the directory the logs go to. When it is unset, the script makes one with `mktemp` and prints its path at the end.

## Images

`test/e2e/desktop/Dockerfile` has three stages. The script passes the `go` version of `go.mod` as `GO_VERSION`.

| Stage | Base | What it holds |
|---|---|---|
| `build` | `golang:${GO_VERSION}-alpine` | Builds plexd, the mock API, the viewer and the X11 test window statically, and compiles the tests of `./internal/desktop/...`, `./internal/tunnel` and `./cmd/plexd/cmd` with `go test -c` |
| `peers`, tagged `plexd-desktop-peers:e2e` | `gcr.io/distroless/static-debian12` | The mock API and the viewer |
| `node`, tagged `plexd-desktop-node:e2e` | `ubuntu:26.04` | systemd and logind, `libpam-systemd`, `dbus-user-session`, GNOME Shell 50.1, PipeWire and WirePlumber, Xvfb, `xdotool`, `xclip`, `x11-utils` and `x11-xserver-utils`, and XFCE for new desktops: `xfce4-session`, `xfwm4`, `xfce4-panel` and `xfdesktop4`; the users `alice` (1000), `bob` (1001), `mallory` (1002), `locked` (1003), whose password is locked and whose account expired in 1970, so that PAM's `login` service refuses it a session, and `greeter`; plexd's units from `deploy/systemd`; the compiled tests in `/opt/tests` |

The node image masks the units of udev, sysctl, kernel modules, timers and getty. logind is not masked.

## Containers

| Container | Image | Purpose |
|---|---|---|
| `plexd-e2e-desktop-mock` | `plexd-desktop-peers:e2e` | The mock API on port 8080, with the network alias `mock-api` |
| `plexd-e2e-desktop-viewer` | `plexd-desktop-peers:e2e` | The viewer, with its control API on port 9000 |
| `plexd-e2e-desktop-victim` | `plexd-desktop-peers:e2e` | A second viewer, which the phase `viewer-killed` kills |
| `plexd-e2e-desktop-node` | `plexd-desktop-node:e2e` | The Node: systemd as PID 1, plexd, `plexd-session-helper.socket` and the sessions on `seat0` |

All four share the network `plexd-e2e-desktop`. The names, the network and the ports are the suite's own, and Docker picks the host ports, so the suite runs beside the other suites. Ports are published on `127.0.0.1` only. The setup also adds a bridge named `docker0` with `172.31.99.1/24` to the Node, so that `x11-picture` can show that no candidate names it.

### The Node container

The Node runs with `--privileged --cgroupns=private --tmpfs /run --tmpfs /tmp`, because systemd, logind and plexd's kernel WireGuard need it, and Docker then hands it every device of the host. `test/e2e/desktop/init.sh`, the image's entry point, keeps it off the host's screen, consoles and kernel settings before systemd starts:

- It empties the container's own `/dev` except its core nodes, so `dri`, `tty*`, `input`, `fb*` and `vcs*` are gone. Without `/dev/tty0` logind knows no virtual consoles: a session on `seat0` is active as soon as it starts.
- It remounts `/sys` read-only, and `/proc/sys` too except the settings of the container's own network, and masks `/proc/sysrq-trigger`. `/sys/fs/cgroup` stays writable, and `--cgroupns=private` shows only the container's part of it.

A safety run with `--network none` listed the host's `/dev` and compared the checksums of its `dri`, `tty`, `input`, `fb` and `vcs` nodes before and after: they were the same. Never run the Node container with `--network host`.

### Sessions on seat0

The suite starts each session as a display manager does: a `systemd-run` unit with `PAMName=login`, which logind takes as a session of the user and activates. The commands are Xvfb for X11 user and sign-in screens, `gnome-shell --headless --wayland` for GNOME, and `sleep` stand-ins for a text console, a KDE Wayland session and a Wayland sign-in screen, whose `Type`, `Class` and `Desktop` the unit sets. Every X screen on `seat0` is 1600x900; a new desktop is 1920x1080. The suite drives the lock screen of GNOME with logind's `SetLockedHint`, because GNOME's real lock screen does not run without GDM.

## The viewer and the test windows

`test/e2e/desktop/viewer` is a viewer written in Go that shares no code with plexd. It attaches through the mock's relay, speaks the contract's negotiation and decodes VP9 with govpx. It uses an RTP assembler of its own, because pion's sample builder holds back the last frame of a still screen. Its control API on port 9000:

| Route | Purpose |
|---|---|
| `GET /` | Answers once the viewer is ready |
| `POST /{name}` | Starts an attach under the name, with `address`, `token` and an optional `protocol` |
| `GET /{name}` | The report of the attach: `state`, `messages`, `decline_reason`, `decline_detail`, `ready`, `candidates`, `ended_reasons`, `clipboard`, `frames`, `key_frames`, `lost`, `width` and `height` |
| `GET /{name}/picture` | The latest picture as PNG |
| `GET /{name}/pixel?x=&y=` | The colour at a place, as `#rrggbb` |
| `POST /{name}/input` | Sends one raw message per line on the `input` channel, invalid ones included |
| `POST /{name}/clipboard` | Sends the raw body on the `clipboard` channel, oversized ones included |
| `DELETE /{name}` | Closes the viewer's end |

`test/e2e/desktop/xwindow` is an X11 window with four coloured fields and a magenta 24x24 cursor. It prints `ready` and a line for each key, text and button it receives. `-pressed` prints the keys the X server holds down, and `-close NAME` closes a window with `WM_DELETE_WINDOW`, as a window manager does.

`test/e2e/desktop/gnome-window.js` is a GTK 4 window for GNOME, run with `gjs`: red and green fields with an editor below them. It prints `shown`, `active`, `button`, `scroll` and `text` lines.

## Phases

| Phase | What it checks |
|---|---|
| `status` | The status report's body after a plain start, `{"modes":["current_screen","new_desktop"],"state":"enabled"}`, and `{"state":"opted_out"}` with `desktop_sessions_enabled: false` and with `tunnel.enabled: false` |
| `opt-out` | One `session_declined` row with `turned_off` for an entry across repeated pulls, and `turned_off` for an attach, with a row of its own |
| `x11-picture` | The colours of the window at their places, the cursor drawn in and following, no frame in 5 s while nothing changes, and no candidate on loopback, the mesh interface or `docker0` |
| `x11-notice` | No notice before the attach; the notice window at the top while streaming, in the picture and not focused; gone after the end |
| `x11-input` | Typing with Shift, moving, clicking within 1 pixel, scrolling (120 pixels are 2 steps, 60 back are 1), invalid messages dropped, and a held key released when the viewer leaves |
| `x11-clipboard` | No text on attach, non-ASCII text both ways, more than 16,384 bytes dropped both ways, and the next text passes |
| `x11-resize` | A resolution change with `xrandr`, 1600x900 to 1280x720 and back, on the same negotiation, and a click at the new scale |
| `takeover` | A second attach takes the stream over: the first viewer reads `ended` with `taken_over`; the rows are `session_started`, `stream_started`, `stream_started` and then `stream_ended` |
| `endings` | `ttl_expired`, `idle_timeout` with exactly one `session_active` row from one input, `operator_revoke` from `session_revoked`, and `plexd_close` from a drained entry and from `systemctl stop plexd`; each reaches the viewer, is the last row, and leaves nothing running |
| `viewer-killed` | `docker kill` of a viewer that holds a key gives `stream_ended` within 40 s and no `session_ended`, the key is released, and a new attach works |
| `privileges` | The agent's uid and gid are the user's, it has no supplementary groups and no effective capabilities, its environment is exactly `DBUS_SESSION_BUS_ADDRESS`, `GOMAXPROCS`, `PATH` and `XDG_RUNTIME_DIR`; no token piece or X cookie on any command line or in any environment; no helper or agent left after the stream and after `SIGKILL` of plexd |
| `x11-greeter` | The sign-in screen is streamed, and when the user's session takes the seat the picture follows with a new key frame on the same negotiation |
| `unreadable` | The decline detail and the last row for each screen plexd cannot read: no session, a text console, a KDE Wayland session, a Wayland sign-in screen, a locked GNOME session, an X authority file owned by another user, a logind stopped with `SIGSTOP`, and a missing helper socket |
| `approval` | The X11 question: Tab and Enter allow, and nothing streams before; Enter on the first focus, Escape, `WM_DELETE_WINDOW` and the window's destruction refuse with `approval_refused`; no answer in 60 s gives `approval_timed_out`; an active sign-in screen gives `approval_timed_out` with `nobody is signed in to approve the session` |
| `approval-switch` | An approved stream ends with `plexd_close` when another user's session takes `seat0`, and that user's screen is never shown |
| `gnome-session` | GNOME Shell's picture, typing, clicking, text both ways, no consent prompt of GNOME, and the card while the screen is locked |
| `gnome-approval` | The question as a notification of GNOME Shell: nothing but `awaiting_approval` reaches the viewer before the answer; the phase opens the list with Super+V, unfolds the question and clicks `Allow`, the viewer decodes a picture, and Escape closes the list again |
| `gnome-idle` | The agent's CPU time on a still GNOME screen: fewer than 50 ticks of 1/100 s in 10 s, that is below 0.05 core |
| `new-x11` | With nobody signed in, an attach for `alice` whose token carries `approval_required` shows a 1920x1080 picture, the viewer reads exactly `ready`, `offer` and `connected`, and no session takes `seat0`; one desktop unit holds a logind session of `alice` without a seat and of the class `user`, in which Xvfb and `xfce4-session` run as `alice`; a window started on the desktop is in the picture and takes a click and typed text; the rows are `session_started` and `stream_started` |
| `new-keep` | The X server runs on with the same pid after the viewer left, and a second attach shows the same window; a third attach takes the stream over, the first viewer reads `taken_over`, and the X server stays the same |
| `new-restart` | After a restart of plexd the X server runs on with the same pid, and once plexd serves the session again the next attach shows the same window |
| `new-endings` | `ttl_expired`, `idle_timeout` (12 s) and `operator_revoke` each leave no process, no unit, no logind session and no keeper socket of the desktop, and the desktop's `(sd-pam)` logs the close of the PAM session after `ttl_expired`; a desktop stays while plexd is stopped, and when its session left the pull meanwhile it ends within 30 s of plexd's start; after a `SIGKILL` of the keeper no process and no unit of the desktop is left within 10 s, and its `(sd-pam)` closed the PAM session; a `SIGKILL` of `xfce4-session` ends the stream with a `stream_ended` row, and the next attach gets a new X server; with the Node pinned to one CPU that a loop keeps busy, a desktop whose session left the pull and one whose unit `systemctl stop` stopped leave nothing within 30 s, and their `(sd-pam)` closed the PAM session |
| `new-refusals` | The viewer's detail and the last `session_declined` row for a user that does not exist (`user_unknown`), for `locked`, whom PAM refuses, for `new_desktop_session: kde` written without a restart of plexd, for a plexd binary that `alice` cannot execute, whose shell line the desktop's journal has, and for a stopped `plexd-session-helper.socket` with its socket file removed; with the socket back the attach gets a desktop |
| `new-gnome` | With `new_desktop_session: gnome` an attach for `bob` connects within 70 s and shows a 1920x1080 picture of `gnome-shell --headless --wayland --virtual-monitor 1920x1080` in the unit's logind session, without a seat, and nothing is left of it within 15 s after its session left the pull; with `bob`'s GNOME Shell on `seat0` an attach is declined with `user "bob" already runs GNOME Shell, which runs once per user`, and no frame reaches the viewer |
| `new-privileges` | The X authority file has mode 0600 and belongs to `alice`, `/run/plexd-desktops` has mode 0700 and belongs to root; `xdpyinfo` reaches the display with the file and neither as `bob` nor as root without it; the agent's uid and gid are 1000 with no effective capabilities, its cgroup is the scope of its logind session, and every process there runs as `alice`; no token piece and not the cookie on any command line, in any environment or in any journal line |
| `real` | The gated Go tests that need an X server, a D-Bus daemon, GNOME or root, run inside the Node |
| `journals` | No 24-character piece of any session token's claims or signature in any journal, read with `journalctl -o verbose`, and no crash. It needs an earlier phase that minted a token, so it fails on purpose when it runs alone |

The suite notes pieces of every token it mints in a file outside `LOG_DIR`, which CI uploads, and removes the file at the end.

### The phase real

`REAL_TESTS` in `test.sh` lists each gated test with its test binary and the user it runs as. Each must print its `PASS` line, and the list must equal what `-test.list '_Real$'` names in every compiled binary, so a new gated test that the list misses fails the phase. The phase starts a GNOME session of `alice` first, checks that `setpriv` is there, and runs each test with `PLEXD_TEST_REAL_DESKTOP=1` and `alice`'s runtime directory and session bus. The X11 tests run as `root`, because `TestPicture_Real` starts an Xvfb as `nobody` with `setpriv`, which needs root, to check a server that may not attach the shared memory of the user who runs the test. Their output goes to `real-tests.log` in `LOG_DIR`:

| Binary | User | Tests |
|---|---|---|
| `seat` | `alice` | `TestWatcher_Real` |
| `screen` | `alice` | `TestNotifier_Real` |
| `pipewire` | `alice` | `TestPipeWire_Real` |
| `gnome` | `alice` | `TestGNOME_Real` |
| `x11` | `root` | `TestConnect_Real`, `TestConnect_Depth_Real`, `TestPicture_Real`, `TestMonitors_Real`, `TestInput_Real`, `TestClipboard_Real`, `TestClipboard_SlowOwner_Real`, `TestNotice_Real`, `TestNotice_FollowsTheMonitor_Real`, `TestApprovalDialog_Real`, `TestApprovalDialog_Focus_Real`, `TestClose_HungServer_Real` |
| `tunnel` | `root` | `TestDesktopAgentCommand_Real`, `TestStartDesktopUnit_Real` |
| `cmd` | `alice` | `TestDesktopAgentOpener_Notifier_Real` |

`TestStartDesktopUnit_Real` asks the Node's systemd for a desktop unit of `bob` that runs two `sleep`s on a socketpair, as the keeper does, and checks that the main process runs as `bob` with the socket on fd 0, that the scope of its logind session holds both processes, and that the kill leaves the scope's cgroup empty and neither the logind session nor the unit behind. For the user `plexd-nosuch` it checks the decline `systemd does not know user "plexd-nosuch"` and that systemd forgot the unit.

## Logs

An exit trap writes what every container knows to `LOG_DIR` on every way out, then removes the containers and the network:

| File | Contents |
|---|---|
| `<container>.log` | `docker logs` of the mock, the viewers and the Node |
| `journal.log` | The Node's whole journal |
| `journal-plexd.log` | The journal of `plexd` and of `plexd-session-helper@*` |
| `journal-desktop.log` | The journal of the new desktops under the identifier `plexd-desktop`: their agents and the desktops' programs |
| `sessions.log` | logind's sessions, `seat0`'s status, the keeper sockets in `/run/plexd-desktops` and the Node's processes |
| `windows.log` | What the test windows printed |
| `real-tests.log` | The output of the gated tests of the phase `real` |
| `viewer-a.json`, `viewer-b.json`, `viewer-a.png`, `viewer-b.png` | The reports and the last pictures of the attaches `a` and `b` |

On a failure the script prints the last 60 lines of plexd's and the helper's journal and the last 20 lines of the viewer.

## CI

The job `desktop-e2e` of `.github/workflows/e2e.yml` runs `make test-e2e-desktop` on `ubuntu-latest` within 45 minutes, with `LOG_DIR` set to `desktop-e2e-logs` in the runner's temporary directory (`runner.temp`), and uploads that directory as the artifact `desktop-e2e-logs` on failure. It sets up no Go. See [E2E Workflow](e2e-workflow.md#desktop-e2e).

## Measured times

Measured on the development host while other work loaded it, at a load average of 7 to 10.

- A cold build of the Node image (`docker build --no-cache`) took 440 s: 176 s for the apt layer, 78 s to download the Go modules and build, 34 s for the test users and 198 s to export. With the apt layer cached and Go changed, a build took 57 to 101 s; fully cached, 9 s.
- The Node image is 1.75 GB on disk and 471 MB compressed with gzip; the peers image is 37.5 MB.
- A full run of the suite took 520 s, 419 s of it after the images were built. The longest phases were `new-endings` (77 s), `approval` (65 s), `real` (53 s), `unreadable` (36 s) and `endings` (34 s).

A cold CI run is estimated at about 15 minutes from these numbers; the job's timeout is 45 minutes.

## Limits

- `gnome-approval` clicks GNOME 50.1's notification list at fixed coordinates: the unfold button at (625,73) and `Allow` at (377,178). A GNOME update that moves them breaks the phase.
- GNOME's lock screen is driven with `SetLockedHint`, not with GNOME's own lock, which needs GDM.
- Every session runs without a GPU.

## See Also

- [Desktop Sessions](../desktop/desktop-sessions.md)
- [E2E Workflow](e2e-workflow.md)
- [Mock API Server](mock-api-server.md)
- [Systemd E2E Test](systemd-e2e-test.md)
