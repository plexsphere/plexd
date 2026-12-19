---
title: Desktop Sessions
package: internal/desktop
---

# Desktop Sessions

plexd on Linux serves both modes of a `desktop` session, the session kind [plexsphere/plexsphere#1226](https://github.com/plexsphere/plexsphere/issues/1226) adds. In the mode `current_screen` an operator opens the screen of a Node in the browser and works on it with keyboard, pointer and clipboard while the person at the Node sees what happens. In the mode `new_desktop` plexd starts a desktop of its own for the operating system user the session names, on a Node where nobody needs to sit or be signed in, and keeps it between attaches (see [New desktops](#new-desktops)). plexd sends the picture as one VP9 video track over WebRTC, straight from the Node to the browser. No VNC or RDP server runs beside it, and the control plane never carries the picture.

plexd implements its half of the "Desktop sessions" section of plexsphere's agent contract (`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere, read at `47ea9214`) unchanged. The wire types are in [API Types](../core/api-types.md#desktop-status), the routes in [API Endpoints](../core/api-endpoints.md#desktop-status), and the session lifecycle that desktop sessions share with `ssh` and `tcp` sessions in [Secure Access Tunneling](../networking/secure-access-tunneling.md). Why the picture is VP9 is recorded in the [Video Encoder Decision](video-encoder-decision.md#what-289-uses).

## Coverage

plexd serves desktop sessions on Linux on amd64 and arm64. On every other target, `linux/mipsle`, macOS and Windows included, it settles a `desktop` entry with the warning `unsupported session kind; no listener provisioned`, as it settles every kind it does not serve, and sends no [status report](#the-status-report), so the control plane refuses to issue the session with `409 desktop_not_served`.

The mode `current_screen` shares the screen of whoever sits at the Node, the active session on `seat0` as logind names it. The table below lists what plexd does with each screen. The mode `new_desktop` starts an X session on an Xvfb server, or GNOME Shell in headless mode, for the token's user, in a logind session without a seat; [New desktops](#new-desktops) describes what it needs and how it runs.

| The active session on `seat0` | What plexd does |
|---|---|
| An X11 desktop session | Serves it. The picture comes from the X server, the input goes in through XTEST and the clipboard is the `CLIPBOARD` selection. |
| An X11 lock screen or sign-in screen | Serves it, as any X11 screen. The sign-in screen counts as nobody signed in for the [approval](#approval). |
| GNOME on Wayland, unlocked | Serves it through Mutter's remote desktop and screen cast interfaces. The picture arrives over PipeWire in shared memory. |
| GNOME on Wayland, locked | Declines a new attach with `screen_unavailable`. A running stream shows a [card](#following-the-seat) until the screen is unlocked. |
| A sign-in screen on Wayland | Declines with `screen_unavailable`: `nobody is signed in, and this Node's sign-in screen does not let another program read it`. |
| Another Wayland compositor | Declines with `screen_unavailable` and names logind's `Desktop` of the session, for example `the Wayland compositor of this session (KDE) is not supported`. |
| A text console | Declines with `screen_unavailable`: `the active session on seat0 is a text console`. |
| No active session, or a host without logind | Declines with `screen_unavailable`: `no session is active on seat0`, or `logind does not answer on this Node`. |

GNOME 50 has no X11 session any more, so GNOME on Wayland is the screen of default Ubuntu 26.04 and Fedora desktops. GNOME Shell permits remote access only in an unlocked user session and closes running ones when the screen locks. plexd respects that block: on GNOME it declines at the sign-in and the lock screen, and serves both only on X11.

A Node without a screen reports `enabled` too, because the contract has no third state, and declines its `current_screen` attaches with `screen_unavailable`. Such a Node serves `new_desktop` sessions when it has what a [new desktop needs](#what-a-node-needs), so turning desktop sessions off there turns off new desktops as well.

## Configuration

Desktop sessions are on by default, in both modes. One key turns them off, both modes at once:

```yaml
tunnel:
  desktop_sessions_enabled: false
```

`tunnel.enabled: false` turns them off too, with every other session kind. See [configuration](../core/configuration.md#tunnel). With either, the node reports `opted_out`, the control plane issues no new desktop session for it, and plexd declines the sessions issued before with `turned_off`:

- The dispatcher settles a `desktop` entry of a pull, logs `desktop sessions are disabled on this node; declining the session` at Warn, and posts one `session_declined` row with `turned_off` for it, however many pulls list it.
- An attach to such a session is still answered. plexd opens the connection, reads `hello` and declines with `turned_off` and no detail. At most 4 such attaches run at once; one more is not connected.
- The root session helper reads `/etc/plexd/config.yaml` itself and refuses a desktop request with `turned_off` and the detail `desktop sessions are disabled on this node`, so plexd cannot open a screen the operator turned off. The [keeper](#the-keeper) of a new desktop reads the file and its trust anchor again for each later attach and refuses the attach the same way. The desktop it keeps runs on until plexd's next start or its token's `exp` (see [Limits of new desktops](#limits-of-new-desktops)).
- At its start plexd ends every new desktop an earlier start kept (see [Lifetime](#lifetime)).

The key takes effect when plexd starts. Every start sends the [status report](#the-status-report) again.

One more key says which desktop a new desktop is:

```yaml
tunnel:
  new_desktop_session: auto
```

`auto`, the default, takes an X session when the Node has Xvfb and an X session, and GNOME Shell otherwise; `gnome` takes GNOME Shell only; any other value names one X session (see [Choosing the desktop](#choosing-the-desktop)). A value that is not `auto`, `gnome` or a name of 1 to 64 letters, digits, `.`, `_`, `+` and `-`, starting with a letter or a digit, makes plexd refuse to start with `tunnel: config: new_desktop_session: want auto, gnome or the name of an X session`, with `tunnel.enabled: false` too. The session helper reads the key at each new desktop it starts, so a change counts for the desktops started after it, without a restart of plexd; a kept desktop stays what it is.

The STUN servers of the ICE negotiation are those of [`nat.stun_servers`](../networking/nat-traversal.md#server-list), or of a `stun_servers` list the control plane delivers as an [agent setting](../core/agent-settings.md), read at every attach. Approval is a property of the session: the control plane signs `approval_required` into the session token, and plexd applies it to the current screen alone.

## The status report

Once at every start plexd sends `PUT /v1/nodes/{node_id}/desktop-status` with `{"state":"enabled","modes":["current_screen","new_desktop"]}`, or `{"state":"opted_out"}` when the [configuration](#configuration) turns desktop sessions off. A Node lists `new_desktop` whenever it serves desktop sessions, whether or not it can start a desktop: what it lacks is a decline of the attach, with a detail that names it (see [Decline details](#decline-details)). It retries after a transport error and after a `5xx` answer, `501` included, starting at 1 s and doubling to at most 5 minutes, each wait up to 20 % shorter. A credential the [heartbeat has parked](../core/heartbeat-service.md#credential-park) counts as a transport error, logged at Debug, because it can come back. It stops at `200` and at any `4xx` answer, `401` included, and after a refusal sends no report until plexd starts again. See [API Endpoints](../core/api-endpoints.md#desktop-status).

## How an attach runs

For the current screen three processes take part. A new desktop has a keeper and a desktop unit of its own, which [New desktops](#new-desktops) describes; plexd's part is the same for both modes.

- **plexd**, the sandboxed daemon, verifies the session token, runs the negotiation and the WebRTC peer, applies the expiry, the idle timeout and the revocation, and posts the activity rows. It never sees an unencoded picture.
- **`plexd session-helper`** in `desktop` mode runs as root outside plexd's sandbox. It verifies the token again against its own [trust anchor](../networking/secure-access-tunneling.md#trust-anchor), finds the screen through logind, starts the screen agent as the screen's user, and passes whole messages between the agent and plexd. See [Session helper](../networking/secure-access-tunneling.md#session-helper).
- **`plexd desktop-agent`**, a hidden command the helper starts as `/proc/self/exe desktop-agent`, runs as the screen's user. It asks for approval, captures and encodes the screen, puts the viewer's input on it, keeps the clipboard in step and shows the notice. It reads its setup, the X cookie included, from file descriptor 3. From its environment it reads `DBUS_SESSION_BUS_ADDRESS`, on GNOME also `XDG_RUNTIME_DIR` to find PipeWire's socket `pipewire-0`, and, through the Go runtime, `GOMAXPROCS`. See [plexd desktop-agent](../deployment/bare-metal-packaging.md#plexd-desktop-agent).

A desktop session opens no listener. The pull's `sessions` block makes it ready, plexd posts `session_started` and logs `desktop session ready`, and the session waits for attaches. Each attach is a `session_connect` event: plexd dials the control plane's [connection route](../core/api-endpoints.md#get-v1-nodes-node-id-sessions-session-id-connections-connection-id) with its NSK bearer, and the control plane splices the viewer onto it. The connection carries the negotiation alone, one JSON object per line of at most 65,536 bytes. A `session_connect` that arrives before plexd has provisioned the first `sessions` block since its start waits for it, at most until the event's `expires_at` and never longer than 15 s, so an attach after a restart is served, or declined with `turned_off` when the configuration turns desktop sessions off. `expires_at` only bounds that wait and never refuses an attach.

1. **hello.** The viewer's first line must come within 10 s. plexd declines a `protocol` other than 1 with `protocol_unsupported` and the detail `this node speaks protocol 1`, then a token that does not verify with `token_refused` and a detail that names the failed check, such as `expired`, then a `new_desktop` token without a `user` with `user_unknown` and `the session token names no user`, and a mode that is neither `current_screen` nor `new_desktop` with `new_desktop_unavailable` and `this node does not serve the mode "<mode>"`. The token is checked as for an ssh session: signature, kind and `target.kind` `desktop`, session id, `nbf` and `exp`. plexd reads the mode, the user and `approval_required` from the signed target.
2. **The screen.** plexd asks the session helper to open the screen and waits at most 75 s for it, which leaves room for the 60 s of an [approval](#approval). The helper sends `awaiting_approval` on through plexd when it shows the question. A refusal of the helper becomes the decline the [table below](#decline-details) lists. When the active session is an X11 session whose X server takes no connection yet, the helper looks again every 500 ms for up to 10 s before it declines, because logind announces a session before its X server listens; another active session starts the 10 s again. For a `new_desktop` token plexd asks the keeper of the session's desktop instead, or the session helper where no keeper listens, and sends no `awaiting_approval`; the start of a desktop fits the same 75 s (see [New desktops](#new-desktops)).
3. **ready.** plexd sends `ready` with protocol 1, `paths: ["direct"]` and `ice_servers` built from the STUN servers in force as `stun:<host>:<port>`, or an empty list. A STUN server that is not `host:port` is left out with the Warn `desktop: left out a STUN server that is not host:port`.
4. **offer, answer and candidates.** plexd sends the offer, reads the viewer's answer, and both sides trickle candidates; plexd ends its own with an empty `candidate`. An answer that takes no video is refused.
5. **connected.** Once ICE and DTLS are up and the three data channels are open, plexd sends `connected`, posts `stream_started` with the path `direct`, logs `desktop stream started`, and starts the stream. The negotiation stays open 5 s more for late candidates, then plexd closes it. The stream goes on without it.

Steps 3 to 5 share a limit of 30 s. When it passes, or the viewer leaves before `connected`, the attach ends without a row, because the contract has no reason for it, and plexd logs `desktop attach ended without a stream` at Info with the step: `hello`, `screen` or `stream`.

### The stream

The stream carries one `sendonly` video track, `video/VP9` with `profile-id=0` at 90 kHz, and three data channels plexd creates, `control`, `input` and `clipboard`, ordered and reliable.

- **Picture.** The agent encodes a frame only when the screen changed, so a still screen sends nothing and costs nothing. A key frame comes first and then only on request: a PLI or FIR of the viewer asks for one, at most once per 500 ms. A picture larger than 2560x1600 is halved. The agent keeps the frame interval between 33 and 200 ms: every 2 s it reads its own CPU time, lengthens the interval when it used more than one core, and shortens it below 0.8 core, aiming at 0.9.
- **Bitrate.** A congestion controller with transport-wide feedback sets the encoder's bitrate, starting at 2,000 kbit/s and kept between 300 and 8,000 kbit/s.
- **Input.** A key is named by its `KeyboardEvent.code`. Scrolling adds up CSS pixels and turns the wheel one step per 60, at most 20 steps per message. An unknown key code, a button outside 0 to 4, a position outside 0 to 1 and a number that is not finite are dropped. When a stream ends for any reason, the agent releases every key and button the viewer still holds.
- **Clipboard.** Text travels on change only, never on attach, never when it equals the text last received, and never when its message would pass 16,384 bytes.
- **Messages.** A message of the viewer over 16,384 bytes is dropped, and plexd logs `desktop: dropped a message of the viewer over the size limit` at Warn once per stream.
- **Activity.** Only the viewer's messages on `input` and `clipboard` count as activity for the idle timeout. The `session_active` rows report them as for every session kind; pings, pictures and candidates do not.
- **A vanished viewer.** plexd gives a viewer up 15 s after its last sign of life (ICE's 5 s disconnected and 10 s failed timeouts), releases its held keys, and posts `stream_ended`.

### One stream per session

A session serves one stream at a time. A later attach takes the place of an attach still in progress at once, so a viewer that reloads its page leaves no question behind; the earlier attach ends without a row. A running stream stays until the new attach connected. Then the old viewer reads `ended` with the reason `taken_over`, and plexd posts `stream_started` for the new stream and no `stream_ended` for the old one.

plexd posts `stream_ended` only when a stream ends on its own while the session lives on: the viewer left or vanished, ICE failed, DTLS closed, or the screen or the new desktop ended. The session helper, or the keeper of a new desktop, ends the screen at the session token's `exp` at the latest. The session stays and takes the next attach; after a new desktop ended, that attach starts a new one.

### The end of a session

A session closes for the reasons every session kind knows: its expiry, the entry's `expires_at` capped at `tunnel.default_timeout` (`ttl_expired`), the idle timeout (`idle_timeout`), a verified `session_revoked` event (`operator_revoke` for an operator-driven `revoke_reason`, or the sweeper's `ttl_expired` and `idle_timeout`), or the entry leaving the `sessions` block and the end of plexd (`plexd_close`). plexd sends the reason to the viewer in `ended`, waits at most 1 s for it to arrive, closes the stream and posts `session_ended` with `terminated_by`, as the last row of the session. Every close but the end of plexd also ends the session's new desktop, when one is kept (see [Lifetime](#lifetime)). It logs `desktop session closed` with the `duration`.

plexd posts the rows of one session in order from one goroutine, each bounded by 15 s. A row that fails is logged at Warn, `desktop session row failed; it is not posted again`, and never ends a stream. At most 64 rows wait; past that plexd drops one and logs `desktop session row dropped; too many are waiting`.

## Approval

When the token of a `current_screen` session carries `approval_required`, the agent asks the person at the screen before it captures anything, so a refusal means nothing was ever read. A new desktop asks nobody, whatever its token says: it shows nobody's screen, and nobody sits at it to answer (see [New desktops](#new-desktops)). The question says `Someone asks to see and control this screen through plexsphere.` with the buttons `Allow` and `Refuse`, and stands 60 s.

- With a notification service on the session bus that offers actions, such as GNOME Shell's, the question is a notification with the two actions.
- On X11 without such a service, the agent opens its own dialog, titled `Share this screen?`. Tab moves between the buttons and Enter presses one. `Refuse` has the focus first, so Enter alone refuses.
- On GNOME without such a service, nothing can ask, and the attach is declined with `approval_timed_out` and `this session offers no way to ask for approval`.
- The viewer reads `awaiting_approval` while the question is shown.

`Allow` starts the stream. `Refuse`, Escape, and closing the question or its window, by the window manager or with `xkill`, decline with `approval_refused`. No answer within 60 s declines with `approval_timed_out`. When nobody is signed in, the sign-in screen is active and the attach is declined with `approval_timed_out` and `nobody is signed in to approve the session`; a session without a way to ask gets `approval_timed_out` and `this session offers no way to ask for approval`. A missing session, a text console and an unreachable logind keep their `screen_unavailable` decline with approval required too.

An approved stream belongs to the person who approved it. When another user takes `seat0`, the sign-in screen included, the stream ends before that user's screen is shown: the viewer reads `ended` with `plexd_close`, plexd posts `stream_ended`, and the detail `the screen changed to another user than the one who approved the session` is in the log. The session stays, and its next attach asks again. A moment without an active session, as during a login, does not end it.

## The notice

While a stream runs, the person at the Node sees `This screen is being shared through plexsphere`:

- On X11 the agent shows a window of its own at the top of the screen, which takes no focus and is part of the picture. It goes when the stream ends.
- On GNOME the notice is a notification of GNOME Shell, beside GNOME's own indicator of a remote session, whose stop button ends the stream. Without a notification service on the session bus, only GNOME's own indicator shows, and the stream goes on. An agent that cannot reach the service on the bus logs `no notification service on the session bus` at Info.

A notice that fails to show ends the stream, so nobody watches a screen whose user was not told: the window on X11, or on GNOME a notification the service does not take once the agent reached it.

A new desktop shows no notice: nobody sits at it, and the notice would be in the picture.

## Following the seat

During a stream of the current screen the session helper follows `seat0` through logind:

- A new active session stops the agent and starts one for the new session. The picture follows with a new key frame on the same negotiation, so the viewer stays connected through a login or a user switch.
- A login switches through a moment without an active session. The helper gives a new session about 10 s to become readable and keeps the old picture meanwhile.
- A screen plexd cannot read during a stream, such as a locked GNOME session or a Wayland sign-in screen, shows a card: a still picture with the sentence of the [decline](#decline-details), drawn by a card agent that runs as the user `nobody`. The card does not read the screen, and the helper looks again every 5 s. Unlocking starts the user's agent again.
- When Mutter closes its session, the helper waits up to 2 s for logind's `LockedHint`. When it turns true, the screen locked and the card shows. Otherwise the person pressed GNOME's stop button, and the stream ends.

A new desktop runs in a logind session without a seat and follows no seat.

## New desktops

A session of the mode `new_desktop` streams a desktop that plexd starts for the operating system user the session token names, the token's `user`. The control plane names the user when it issues the session, as for an `ssh` session, and no second credential is involved. The desktop starts at the session's first attach and is kept between attaches and across a restart of plexd until the session ends, so an operator comes back to the same desktop after a dropped connection or an upgrade of plexd.

### What starts

Five processes take part:

- **plexd** admits the attach, runs the negotiation and the stream, and applies the expiry, the idle timeout and the revocation, as for the current screen. It finds the desktop through the socket of its keeper, and asks the session helper on `/run/plexd-session-helper.sock` where no keeper listens.
- **The keeper** is the instance of `plexd session-helper` that served the session's first attach, running as root outside plexd's sandbox. It starts the desktop unit, stays for as long as the desktop lives, and passes whole messages between the desktop's agent and the attach that streams it. See [The keeper](#the-keeper).
- **`plexd desktop-agent --new-desktop`** runs in the desktop unit, a transient systemd service named `plexd-desktop-<pid of the keeper>.service`, as the child of the unit's main process, `/bin/sh`. It runs as the token's user inside a logind session of that user, starts the desktop, captures and encodes it, and puts the viewer's input and clipboard text on it. Its connection to the keeper is its standard input, and its setup comes there. It ends when the shell ends, and the shell when it ends.
- **The X server or GNOME Shell** is a child of the agent: an Xvfb server with the program of an X session on it, or GNOME Shell in headless mode. See [Choosing the desktop](#choosing-the-desktop).
- **The programs of the desktop** are what the X session or GNOME Shell starts in turn, such as XFCE's window manager and panel.

The keeper starts the unit with systemd's D-Bus method `StartTransientUnit` and the properties `Description` (`plexd desktop for <user>`), `Type=exec`, `User`, `PAMName=login`, `WorkingDirectory=-~` (the user's home, when it exists), `Environment=XDG_SESSION_CLASS=user`, its socket as `StandardInputFileDescriptor`, `StandardOutput=journal`, `StandardError=journal`, `SyslogIdentifier=plexd-desktop`, `CollectMode=inactive-or-failed`, which has systemd forget the unit once it ended, failed or not, and `AddRef`, which keeps a unit that failed to start loaded until the keeper read its exit status. pam_systemd opens a logind session of the class `user` for the unit, without a seat, and logind starts the user's manager, which runs the user's session bus, and PipeWire where it is installed, in `/run/user/<uid>`. The unit sets no `XDG_SEAT`, no `XDG_SESSION_TYPE` and no variable of plexd's own, because the whole desktop inherits its environment; PAM sets `PATH`, from `/etc/environment`. The agent bounds its own threads to 2, as the helper bounds those of a screen agent through `GOMAXPROCS`.

The unit runs `/bin/sh -c '"$0" "$@"; exit $?' /usr/local/bin/plexd desktop-agent --new-desktop` after a default install: the shell runs the agent by the path of the binary the keeper runs, and not through `/proc/self/exe`, which would name systemd's own binary in the unit. The user must be able to execute that path.

The shell stays the unit's main process, because systemd forks `(sd-pam)` from the main process for the unit's PAM session, and `(sd-pam)` runs the close of that session only when its parent's process id changed by the time its parent's death signal reached it. The kernel sends that signal when the thread that forked `(sd-pam)` ends. In a process of many threads, such as the agent, that thread can end before the others, and the kernel then hands `(sd-pam)` to one of them: the id is the same, and the close is skipped. On a Node whose CPUs were busy that happened at every end of a desktop. The shell has one thread. It runs the agent as its child and exits with the agent's status; the `exit $?` keeps a shell such as bash from replacing itself with the agent. A stop or a kill of the unit reaches the shell alone, because pam_systemd moves the unit's process into the scope of its logind session: the agent asks the kernel for `SIGTERM` when the shell ends, and stops.

The first attach runs like this:

1. plexd finds no keeper of the session, so it sends the request to the session helper's socket, and systemd starts a helper instance for it.
2. The helper checks the configuration, the token and the request as for the current screen (see [Desktop mode](../networking/secure-access-tunneling.md#desktop-mode)), and becomes the keeper: it looks the token's user up in `/etc/passwd`, takes the session's keeper socket, and starts the desktop unit. It waits at most 20 s for systemd's start job, during which PAM and logind open the session.
3. The keeper sends the agent the setup of a new desktop with the value of `tunnel.new_desktop_session`. The agent checks that PAM gave it a logind session, chooses the desktop and starts it: Xvfb within 10 s and the X session within 1 s, or GNOME Shell within 30 s.
4. Once the agent opened the desktop, the keeper answers plexd, which sends `ready` and goes on as for the current screen.

The start fits the 75 s plexd waits for a screen. One that does not is declined with `screen_unavailable` and `the session helper could not open the screen`, as any screen that does not open in time, and the keeper ends the half-started desktop once plexd closed the connection. plexd serves one attach of a session at a time, so a later attach of the session while the desktop starts replaces the first, as any later attach does: plexd closes the first, the keeper ends the half-started desktop, and the later attach starts the desktop anew. See [Limits of new desktops](#limits-of-new-desktops).

A new desktop asks nobody for approval and shows no notice, also when its token carries `approval_required`: it shows nobody's screen, and nobody sits at it. plexd sends no `awaiting_approval`, and the keeper never asks the agent to ask. It logs the token's `approval_required` with `session helper keeps a new desktop, which asks nobody for approval`.

### What a Node needs

- Linux on amd64 or arm64.
- systemd and logind on the system bus. A bus without systemd declines with `systemd does not answer on this Node`.
- `plexd-session-helper.socket`, which `plexd install` writes and plexd pulls in. A child of plexd ends with plexd and cannot keep a desktop, so without the socket every new desktop is declined, whatever plexd's privileges.
- The token's user in `/etc/passwd`. NSS sources such as LDAP or SSSD are not consulted, as for ssh sessions.
- A PAM service `login` that admits the user and runs pam_systemd, which opens the logind session and sets `XDG_RUNTIME_DIR`.
- A desktop to start: Xvfb and an X session, such as XFCE's `xfce.desktop`; or GNOME Shell with PipeWire and the user's session bus, whose address pam_systemd sets in `DBUS_SESSION_BUS_ADDRESS` when the user's manager runs one, as `dbus-user-session` provides on Debian and Ubuntu.

The desktop E2E suite's Node, Ubuntu 26.04, has both desktops from the packages `xvfb`, `xfce4-session`, `xfwm4`, `xfce4-panel`, `xfdesktop4`, `gnome-shell`, `pipewire`, `wireplumber`, `dbus-user-session` and `libpam-systemd` (see [Desktop E2E Test](../development/desktop-e2e-test.md#images)). [Bare-Metal Packaging](../deployment/bare-metal-packaging.md#plexd-desktop-agent) lists what a host installs.

### Choosing the desktop

`tunnel.new_desktop_session` chooses:

- `auto`, the default, takes the first usable X session in the order of their names, GNOME's left out, when `Xvfb` is on `PATH`, and otherwise GNOME Shell when `gnome-shell` is on `PATH`.
- `gnome` takes GNOME Shell only.
- Any other value takes the X session of that name only.

An X session is a file `<name>.desktop` in the directory `xsessions` under each directory of `XDG_DATA_DIRS`, or of `/usr/local/share:/usr/share` when the variable is unset or empty. A relative directory is ignored, and the first directory wins for a name. Of the group `[Desktop Entry]` plexd reads `Exec`, `TryExec`, `DesktopNames`, `Hidden` and `NoDisplay`. A session is usable when it has an `Exec` other than `default`, neither `Hidden` nor `NoDisplay` is `true`, and the program its `TryExec` names, when it names one, is on `PATH`. An `Exec` of `default` is what Debian's lightdm writes for the distribution's `Xsession` wrapper, which plexd does not run. A session whose `DesktopNames` lists `GNOME`, in any case and also as part of an item such as `ubuntu:GNOME`, starts GNOME: `auto` skips it, and a value that names it is declined, because plexd starts GNOME as GNOME Shell. `PATH` and `XDG_DATA_DIRS` are those of the agent's environment, which PAM set.

The keeper reads the key when it starts, and sends it to the agent. The agent checks a name against the rule of the [configuration](#configuration) again before it looks for the file, because the helper does not validate the file it reads: a name that breaks the rule is declined as `the X session "<name>" is not installed`.

### The X session

1. The agent writes an X authority file, `plexd-desktop-<random>.xauth` in the user's runtime directory, with mode 0600. It holds one entry for every display of the server: `MIT-MAGIC-COOKIE-1` and 16 bytes from `crypto/rand`.
2. It starts `Xvfb -displayfd 3 -screen 0 1920x1080x24 -nolisten tcp -noreset -auth <file>`. Xvfb picks a free display, listens on no TCP port, refuses every client without the cookie, root included, and writes the display's number to fd 3 once it takes clients. The agent reads it within 10 s.
3. It starts the session's `Exec` as `/bin/sh -lc 'exec <Exec>'`, a login shell that gives the session the user's profile, with the agent's environment and `DISPLAY`, `XAUTHORITY`, `XDG_SESSION_TYPE=x11`, `XDG_SESSION_DESKTOP` and `DESKTOP_SESSION` set to the session's name, and `XDG_CURRENT_DESKTOP` set to its `DesktopNames` joined with `:`, or left out when there are none. Its standard input is `/dev/null`, and its output goes to the agent's journal.
4. The start counts once the program ran for 1 s. One that ends sooner is declined; a second XFCE session of a user who runs one already ends that way.

plexd runs the session's `Exec` itself and not the distribution's `Xsession` wrapper, which differs per distribution and on Ubuntu starts `gnome-session`. The agent captures the X server as it captures an X11 screen on `seat0`, with the cookie it wrote.

### GNOME Shell

1. The agent needs the user's session bus in `DBUS_SESSION_BUS_ADDRESS`. When `org.gnome.Shell`, `org.gnome.Mutter.ScreenCast` or `org.gnome.Mutter.RemoteDesktop` has an owner there, the user runs GNOME Shell already, which runs once per user, and the attach is declined before anything starts.
2. It starts `gnome-shell --headless --wayland --virtual-monitor 1920x1080` through `/bin/sh -lc`, with `XDG_SESSION_TYPE=wayland`, `XDG_CURRENT_DESKTOP=GNOME` and `XDG_SESSION_DESKTOP=gnome`.
3. It waits until the process it started owns both names of Mutter. The connection to the session bus, the check of step 1 and this wait take at most 30 s together. When another process owns one of them, it kills the shell it started and declines. This check keeps a new desktop from capturing a GNOME screen the user runs on a seat, which has a notice and an approval a new desktop does not.

plexd starts GNOME Shell alone, without `gnome-session`, its settings daemon and its keyring. The agent captures it as it captures GNOME on `seat0`, through Mutter's screen cast and PipeWire.

### The keeper

The keeper listens on `/run/plexd-desktops/<id>.sock`, where `<id>` is the first 32 hex characters of the SHA-256 of the session id, so no session id becomes a file name. It creates the directory with mode 0700, takes the directory's exclusive `flock`, replaces a socket file nobody listens on, and gives its socket mode 0600. While another keeper answers on the path, it declines. plexd takes the same lock before it removes a socket nobody listens on, so neither removes a socket the other just bound.

- plexd sends each attach of a `new_desktop` token to the keeper socket of its session first. A socket that is missing (`ENOENT`) or that nobody listens on (`ECONNREFUSED`) sends the request to the session helper's socket, and so does any other error of the dial, after the Warn `cannot reach the keeper of the session's desktop; asking the session helper`. A `current_screen` attach never looks for a keeper.
- The keeper serves root alone, and closes a connection whose peer is not uid 0 at once. It refuses a malformed request as the helper does, and a request of any mode but `desktop` and `desktop-end` with `unknown mode "<mode>"`: a keeper never runs a shell or a command.
- It checks a later attach as the helper checks the first: the configuration, which it reads again from `/etc/plexd/config.yaml` with its trust anchor for each later attach, then the token against that trust anchor. An opt-out refuses the attach as the helper refuses one, and plexd declines it with `turned_off`; a configuration the keeper cannot read refuses it with `the session helper cannot read the node's configuration`, which plexd declines as `screen_unavailable`. A refused attach leaves the desktop running. The token must be one of the keeper's own session, of the mode `new_desktop` and for the desktop's user. A token of another mode or user is declined with `the desktop of this session runs for user "<name>"`.
- An admitted attach reads at once that the desktop is open. It becomes the attach that streams the desktop when plexd starts its stream: the one that streamed it before ends with `a later attach took the desktop`, and the agent is paused, gets the new attach's last bitrate and starts again with a key frame. The new attach gets no frame before that key frame.
- When the attach that streams the desktop ends, the agent pauses: it stops encoding and capturing, lets go of the keys and buttons the viewer held, and sends neither frames nor clipboard text until the next attach starts it. A kept desktop without a viewer costs no encoder time. An attach that ends never ends the desktop. A write to plexd that does not complete within 10 s counts as the attach's end, so a stuck plexd does not hold the keeper.
- A request of the mode `desktop-end` ends the desktop. It carries no token, and the keeper checks no session id in it, because plexd's [sweep](#lifetime) knows a keeper by its socket alone; the keeper serves root alone. The keeper closes that connection once everything of the desktop is gone.

### Lifetime

The desktop runs until one of these ends it:

- **The session closes.** When plexd closes the session, at its expiry or its idle timeout, on a revocation, or when its entry leaves the `sessions` block, it sends the keeper `desktop-end` once the session drained, and waits at most 5 s; an error is logged as `kept desktop did not end` at Warn. The end of plexd ends no kept desktop: its keeper keeps it, and plexd finds it again at the session's next attach after its restart.
- **The sweep.** At the end of each pass over the `sessions` block, which runs after each successful pull, plexd ends every kept desktop whose session is neither live nor left for a retry, within 10 s: one whose session was revoked or left the block while plexd was down. A session the pass could not provision, for example past `tunnel.max_sessions`, keeps its desktop, because the next pass tries it again. When desktop sessions are turned off, plexd also sweeps once at its start, before the first pull, with no session live, so turning them off ends every kept desktop at the next start. A pass whose `sessions` block is absent sweeps nothing, and neither does a shutdown.
- **The token's `exp`.** The keeper ends the desktop at the latest `exp` of the tokens it admitted, whatever plexd does, and the attach that streams it reads `the session token expired`. While plexd is down nobody applies a revocation or the idle timeout, so `exp` alone bounds the desktop then.
- **A stop of the keeper.** `SIGTERM`, `SIGINT` and `SIGHUP`, as a stop of the keeper's unit sends them, end the desktop with `the session helper that kept the desktop was stopped`.
- **The desktop ends on its own.** The X server, the session's program or GNOME Shell ended, and the stream ends with the agent's sentence, such as `the X session xfce ended (status 0)`, `Xvfb ended (status 1)` or `GNOME Shell ended (status 1)`, with `signal <name>` in place of the status after a signal. An agent whose connection broke without a last word gives `the desktop's agent ended unexpectedly`, and one that takes no more messages `the desktop's agent stopped taking input`. The session stays, and its next attach starts a new desktop.
- **The first attach leaves before the desktop opened.**

To end the desktop, the keeper stops listening and removes its socket first, and declines an attach it has not answered yet: with the decline of the start when the desktop ends because its start failed, and with `the desktop of this session just ended; attach again` at any other end. It tells the agent to stop and gives it 1.5 s, and then has systemd kill the unit with `SIGKILL`, which reaches the shell, the unit's main process; an agent that did not stop yet stops when the shell ends. It gives the scope of the unit's logind session 2 s to empty, kills what is left there with `SIGKILL`, and has systemd forget the unit. The scope holds `(sd-pam)`, which systemd forks from the shell for the unit's PAM session and which closes that session once the shell ended; the 2 s let it run the close steps of the PAM stack. The agent ends the desktop itself on every way out it controls, the end of its connection to the keeper and the end of the shell included: it sends `SIGTERM` to the session's program and the X server, or to GNOME Shell, waits at most 1 s, sends `SIGKILL` to every other process of its own cgroup but the shell and the `(sd-pam)` of the shell or the agent in at most three passes, and removes the authority file. A keeper killed with `SIGKILL` therefore leaves no desktop behind, only its socket file. The keeper of the session's next attach replaces that file, or the first sweep that finds the session neither live nor left for a retry removes it. The agent then ends with status 0, also when the keeper's end reset the connection, the shell with it, and systemd forgets their unit.

### Logs of a new desktop

The keeper logs to the journal of its helper instance, `plexd-session-helper@*.service`, with the `session_id` on every line; [The session helper and the agent](#the-session-helper-and-the-agent) lists its lines. The desktop unit's standard output and standard error go to the journal under the identifier `plexd-desktop`: the agent's own lines, which [The unit of a new desktop](#the-unit-of-a-new-desktop) lists, and the output of Xvfb, of the session's programs and of GNOME Shell.

```bash
journalctl -t plexd-desktop                   # the agent of a new desktop and the desktop's programs
journalctl -u 'plexd-session-helper@*'        # the keeper
journalctl -u 'plexd-desktop-*'               # systemd's own lines about the desktop units
```

### Limits of new desktops

- **One switch for both modes.** `tunnel.desktop_sessions_enabled: false` turns new desktops off with the current screen. No key turns off one mode alone.
- **The mode is listed on every Linux Node that serves desktop sessions.** A Node that cannot start a desktop declines the attach with a detail that names what it lacks.
- **PAM's `login` service is the only gate.** plexd adds no rule of its own on accounts. root, and an account whose shell is `nologin`, get a desktop when PAM admits them, because plexd runs the desktop's programs through `/bin/sh` and not through the user's shell.
- **No approval and no notice.** A new desktop starts and streams without asking anybody, whatever `approval_required` says.
- **Users of `/etc/passwd` alone.** A user that only LDAP or SSSD knows is declined with `user_unknown`.
- **No desktop without the helper's socket, and none past its keeper.** A stop of the keeper's helper unit, or a reboot, ends the desktop.
- **No revocation and no idle timeout while plexd is down.** Only the token's `exp` ends the desktop then.
- **A kept desktop outlives an opt-out until plexd starts again.** The keeper reads `/etc/plexd/config.yaml` and its trust anchor again for each later attach, so `desktop_sessions_enabled: false` or a new pinned key refuses the next attach at once. The desktop itself runs on until the next start of plexd ends it, or its token's `exp`. A later `new_desktop_session` counts for the next desktop only.
- **A kept desktop stays on its release.** After an upgrade of plexd, the keeper and the agent of a desktop kept from before run the release they started with, while plexd runs the new one. Each side skips a message type it does not know. A desktop started after the upgrade runs the new release.
- **Leftovers after two kills.** When the keeper and the agent are both killed with `SIGKILL`, what is left of the desktop runs as the user until its logind session ends.
- **An attach while the desktop starts starts it again.** A viewer that attaches again while its desktop starts, after a reload of its page for example, replaces the first attach, and the desktop starts from the beginning. The keeper ends the half-started desktop meanwhile. When its agent is slow to stop, that takes up to 3.5 s: 1.5 s for the agent, then up to 2 s for the scope of its logind session to empty before what is left there is killed. Until the desktop is gone, GNOME's guard against a second GNOME Shell of the user, or an XFCE session that gives up because one runs, can decline the later attach. Attach again.
- **A screen locker can lock a kept desktop.** One that runs inside the desktop locks it as on any desktop, and the next viewer sees its lock screen.
- **On GNOME a lock or the stop button ends the desktop.** Mutter closes its screen cast when GNOME Shell locks the screen or when somebody presses the stop button of GNOME's indicator of a remote session. The agent ends with it, and so does the desktop.
- **GNOME Shell alone.** No `gnome-session`, settings daemon or keyring runs beside it.
- **No `Xsession` wrapper.** An X session runs its `Exec` through a login shell, so a session that relies on the distribution's wrapper may miss what the wrapper sets up.
- **A fixed size.** A new desktop is 1920x1080. The viewer cannot change it, because the contract has no message for it; a program inside the desktop can, with RandR.
- **One GNOME Shell and one XFCE session per user.** The desktops refuse a second one themselves. plexd reports what they do: a decline when the second one gives up within 1 s, as XFCE does, and an ended stream otherwise.
- **`new_desktop_session` is a key of the Node.** The control plane cannot deliver it as an agent setting.
- **What a kept desktop costs was not measured.** The agent encodes nothing while no viewer is attached, and the desktop's programs run on.
- **Only Ubuntu 26.04 was tried.** Other distributions differ in the `PATH` and the `XDG_DATA_DIRS` their PAM sets, and plexd finds Xvfb, GNOME Shell and the X sessions through them.
- **`plexd uninstall` with a kept desktop was not tried.** It stops plexd and `plexd-session-helper.socket`; whether a running keeper stops with them is not known, and the desktop ends at its token's `exp` at the latest.

## Ports and traffic

plexd opens no port in the host's firewall, and the stream needs none. ICE gathers host and server-reflexive candidates over UDP, IPv4 and IPv6, on ports the kernel picks. Both ends send connectivity checks, so the host's connection tracking admits the answers.

| Direction | Protocol | Destination | Purpose |
|---|---|---|---|
| Outbound, and its answers | UDP, kernel-picked ports | The viewer's candidates | The stream: ICE checks, DTLS, SRTP video and SCTP data channels |
| Outbound | UDP, the STUN servers' ports | The STUN servers in force | The server-reflexive candidate |
| Outbound | TCP/443 | The control plane | The negotiation, over the session connection's WebSocket |

plexd offers no candidate on loopback, on the mesh interface, on point-to-point interfaces, on interfaces whose flags it cannot read, or on interfaces whose names start like the container, bridge, overlay and VPN interfaces of [endpoint candidates](../networking/nat-traversal.md#gathering) (`docker`, `br-`, `veth` and the others). It sends checks only to a viewer candidate that the node's kernel routes as unicast to another host. It sends none to a loopback, unspecified or multicast address, to the limited broadcast address `255.255.255.255`, to an address of the node itself, or to an address the kernel routes as a broadcast, such as the last address of a network the node is on. This holds whether the viewer names the candidate or the node learns it from a check that arrives. While the kernel cannot be asked, plexd sends no check at all. mDNS candidates are off: a browser that hides its address behind a `.local` name is found through its own checks.

The only path is `direct`. The contract defines no relay for desktop sessions, so a viewer and a Node that cannot reach each other over UDP get no stream: the attach ends after 30 s without a row.

An HTTP proxy does not carry the stream. See [What does not use this proxy](../../how-to/http-proxy.md#what-does-not-use-this-proxy).

## Cost

Measured for the issue on a Ryzen 9 6900HX at 1920x1080:

| Screen | CPU of the agent | Note |
|---|---|---|
| Still | none | no frame is encoded |
| Blinking cursor | about 0.12 core | |
| Typing | about 0.34 core | |
| Scrolling at 30 frames per second | about 1.19 cores | |
| Scrolling at 15 frames per second | about 0.76 core | about 8.3 Mbit/s |

The agent needs about 240 MiB of memory while a viewer is attached. For the current screen nothing runs otherwise: plexd starts the helper and the agent per attach. A new desktop keeps its keeper, its agent and its programs between attaches, and its agent encodes nothing while no viewer is attached; what a kept desktop costs was not measured.

Above one core the pacer lengthens the interval, so fast scrolling at 1080p drops to roughly 15 to 18 frames per second. On dense scrolling text the encoder does not hold a low target: at a target of 2,000 kbit/s it produced 12,400 kbit/s at 19 frames per second in the agent's own measurement on a loaded host, because the pacer watches CPU only. A picture that came out coarse while scrolling stays coarse until the screen changes again: the last of 30 scrolled frames of dense text had 21 dB luma PSNR, readable but noisy.

The desktop E2E suite measured 2 ticks of 1/100 s of the agent's CPU time in 10 s on a still GNOME screen, on a loaded development host. See [Desktop E2E Test](../development/desktop-e2e-test.md).

## Decline details

Every decline sends `declined` to the viewer, posts `session_declined` with the same reason and detail, and closes the connection. Details are cut to 256 characters and stripped of control characters. No detail holds token content but the token's `user`, which the details of a new desktop name, and a mode plexd does not serve.

| Reason | Detail | Cause |
|---|---|---|
| `turned_off` | none from plexd; `desktop sessions are disabled on this node` from the helper or the keeper | The [configuration](#configuration) turns desktop sessions off |
| `protocol_unsupported` | `this node speaks protocol 1` | The viewer's `protocol` is not 1 |
| `token_refused` | the failed check: `malformed`, `algorithm is not EdDSA`, `signature does not verify against a trusted key`, `issued for another kind of session`, `issued for another session`, `not yet valid` or `expired` | plexd refused the token |
| `token_refused` | `the session helper does not trust the key that signed the token` | The helper's pinned key is older than the key that signed the token; see [Trust anchor](../networking/secure-access-tunneling.md#trust-anchor) |
| `token_refused` | `the session helper refused the token: ` and the check | The helper refused the token for another reason |
| `new_desktop_unavailable` | `this node does not serve the mode "<mode>"` from plexd; `this Node does not serve the mode "<mode>"` from the helper | The token names a mode that is neither `current_screen` nor `new_desktop` |
| `user_unknown` | `the session token names no user` | A `new_desktop` token without a `user` |
| `user_unknown` | `user "<name>" does not exist on this node` | `/etc/passwd` does not list the token's user; LDAP and SSSD are not consulted |
| `new_desktop_unavailable` | `the session helper is not installed; run plexd install and restart plexd` | No `/run/plexd-session-helper.sock`: a child of plexd cannot keep a desktop, so plexd declines whatever its privileges. A helper that cannot name its own binary declines the same way and logs `session helper cannot name its binary, so it declines new desktops` |
| `new_desktop_unavailable` | `the session helper cannot read the users of this Node` | The keeper cannot read `/etc/passwd`, or the token's user has an entry there whose uid or gid is not a number; its journal has `session helper cannot read the users` with the error |
| `new_desktop_unavailable` | `the desktop of this session is already kept; attach again` | The request reached the helper's socket while a keeper of the session listens, for example because plexd could not dial it |
| `new_desktop_unavailable` | `the session helper cannot keep a desktop: ` and the error | The keeper cannot create or lock `/run/plexd-desktops`, or cannot listen there |
| `new_desktop_unavailable` | `the desktop of this session runs for user "<name>"` | A later attach's token is not of the mode `new_desktop`, or names another user than the kept desktop's |
| `new_desktop_unavailable` | `the desktop of this session just ended; attach again` | The attach reached the keeper while it ended the desktop |
| `new_desktop_unavailable` | `systemd does not answer on this Node` | The system bus or systemd does not answer the keeper |
| `new_desktop_unavailable` | `systemd refused the desktop unit (<D-Bus error name>)` | systemd answered a call of the start with an error other than those of a bus without systemd |
| `new_desktop_unavailable` | `systemd did not start the desktop unit in time` | The start job of the desktop unit did not end within 20 s |
| `new_desktop_unavailable` | `PAM's login service refused a session for user "<name>"` | The unit's executor exited with status 224: PAM refused, for example a locked or expired account |
| `new_desktop_unavailable` | `systemd does not know user "<name>"` | The unit's executor exited with status 217 |
| `new_desktop_unavailable` | `user "<name>" cannot run /bin/sh` | The unit's executor exited with status 203: the user cannot execute the shell that runs the agent. A user who cannot execute plexd's binary gets `the session helper could not start the desktop` instead, because the shell starts it after the unit started |
| `new_desktop_unavailable` | `systemd could not start the desktop unit (status <n>)` | Any other status, `0` when systemd did not tell |
| `new_desktop_unavailable` | `PAM's login service opened no logind session for user "<name>"` | The agent has no `XDG_RUNTIME_DIR`, or it is no directory: the `login` service runs no pam_systemd, or logind made no runtime directory |
| `new_desktop_unavailable` | `this Node has no desktop to start: it needs Xvfb and an X session, or GNOME Shell` | `auto` found neither |
| `new_desktop_unavailable` | `the X session "<name>" is not installed` | The named session has no file, is not usable, or its name breaks the rule of the key |
| `new_desktop_unavailable` | `the X session "<name>" starts GNOME; set tunnel.new_desktop_session to gnome` | The named session's `DesktopNames` lists `GNOME` |
| `new_desktop_unavailable` | `Xvfb is not installed` | A named session, and no `Xvfb` on `PATH` |
| `new_desktop_unavailable` | `GNOME Shell is not installed` | `gnome`, and no `gnome-shell` on `PATH` |
| `new_desktop_unavailable` | `the agent cannot write an X authority file into <directory>` | The agent cannot write into its runtime directory |
| `new_desktop_unavailable` | `Xvfb ended before it offered a display` | Xvfb could not be started, ended, wrote nothing within 10 s, or wrote no display number |
| `new_desktop_unavailable` | `the X session "<name>" could not be started` | `/bin/sh` could not be started |
| `new_desktop_unavailable` | `the X session "<name>" ended right after its start (status <n>); user "<user>" may already run it`, with `signal <name>` after a signal | The session's program ended within 1 s, as a second XFCE session of the same user does |
| `new_desktop_unavailable` | `user "<user>" has no session bus` | GNOME Shell, and no `DBUS_SESSION_BUS_ADDRESS` in the agent's environment |
| `new_desktop_unavailable` | `the session bus of user "<user>" does not answer` | The agent cannot connect to the user's session bus, or the bus does not answer |
| `new_desktop_unavailable` | `user "<user>" already runs GNOME Shell, which runs once per user` | `org.gnome.Shell` or a name of Mutter has an owner on the user's bus before the start |
| `new_desktop_unavailable` | `GNOME Shell could not be started` | `/bin/sh` could not be started |
| `new_desktop_unavailable` | `GNOME Shell ended before it offered its screen (status <n>)`, with `signal <name>` after a signal | GNOME Shell ended within the 30 s it has to own Mutter's names |
| `new_desktop_unavailable` | `GNOME Shell did not offer its screen in time` | GNOME Shell did not own both names of Mutter within 30 s |
| `new_desktop_unavailable` | `another GNOME Shell of user "<user>" owns the session bus` | Another process owns a name of Mutter; the agent killed the shell it started |
| `new_desktop_unavailable` | `the session helper could not start the desktop` | Every other cause of a new desktop that did not start: the agent declined for a reason that is not its own, or ended before it opened the desktop, or the unit did not start for a cause without a sentence; the keeper's journal names it. When the shell could not run plexd's binary, the unit's journal has the shell's line, such as `/usr/local/bin/plexd: 1: /usr/local/bin/plexd: Permission denied` |
| `screen_unavailable` | `no session is active on seat0` | Nobody's session holds the seat |
| `screen_unavailable` | `the active session on seat0 is a text console` | The active session is a text console |
| `screen_unavailable` | `logind does not answer on this Node` | The helper cannot reach logind on the system bus |
| `screen_unavailable` | `nobody is signed in, and this Node's sign-in screen does not let another program read it` | A Wayland sign-in screen is active |
| `screen_unavailable` | `the screen is locked, and GNOME lets no other program read a locked screen` | The GNOME session is locked |
| `screen_unavailable` | `the Wayland compositor of this session (<Desktop>) is not supported`, without the parenthesis when the session names no `Desktop` | A Wayland session without Mutter's screen cast interface |
| `screen_unavailable` | `the X server of display :<n> refused the connection` | The X server takes no connection: its socket did not answer the helper within the 10 s an attach waits, or it refused the agent, for example because the cookie the helper found does not open it |
| `screen_unavailable` | `the X server of display :<n> has a colour depth of <d> bits` and why plexd does not read it, such as `, and plexd reads 24 and 32 only` | The screen's colour depth is not 24 or 32 bits, or its pixels do not hold 8 bits per colour in 32 bits |
| `screen_unavailable` | `the X server of display :<n> lacks the extension <name>` | The X server offers no XFIXES, DAMAGE or XTEST |
| `screen_unavailable` | `GNOME delivered no picture in shared memory within 5 s` | Mutter offered no shared-memory buffer |
| `screen_unavailable` | `the session helper is not installed; run plexd install and restart plexd` | A `current_screen` attach, no `/run/plexd-session-helper.sock`, and plexd lacks the privileges to become the screen's user |
| `screen_unavailable` | `the session helper could not open the screen` | Every other cause; the helper's or the agent's log names it. A new desktop gets it too when it does not open within 75 s, when the helper or keeper gives no answer, and when either refuses the request for a cause without a decline of its own, such as a keeper that cannot read the configuration again |
| `approval_refused` | none | The person refused, pressed Escape or closed the question |
| `approval_timed_out` | none | No answer within 60 s |
| `approval_timed_out` | `nobody is signed in to approve the session` | Approval is required and the sign-in screen is active |
| `approval_timed_out` | `this session offers no way to ask for approval` | Approval is required and the session can show no question |

The screen agent may decline with three reasons only: `screen_unavailable`, `approval_refused` and `approval_timed_out`. The helper turns any other reason of an agent into `screen_unavailable` with `the session helper could not open the screen` and logs `screen agent declined for a reason that is not its own` at Warn, so an agent, which runs as the screen's user, cannot report a token or an opt-out decline. The agent of a new desktop may decline with `new_desktop_unavailable` only. Its keeper passes that decline on with the agent's detail, turns any other reason into `new_desktop_unavailable` with `the session helper could not start the desktop`, and logs `the desktop's agent declined for a reason that is not its own` at Warn.

A stream whose screen ends while the session lives sends `ended` with `plexd_close` to the viewer and posts `stream_ended`, which carries no reason. plexd logs the cause as the `detail` of `desktop stream ended`, after `the screen ended: `. Such details include `the screen agent ended unexpectedly`, `the screen agent stopped taking input`, `the screen changed to another user than the one who approved the session`, `the session token expired`, and on X11 `the X server of display :<n> closed the connection`. A new desktop adds the sentence of the program that ended, such as `the X session xfce ended (status 0)`, `Xvfb ended (status 1)` or `GNOME Shell ended (status 1)`, and the keeper's `the desktop's agent ended unexpectedly`, `the desktop's agent stopped taking input`, `the desktop ended`, `the session helper that kept the desktop was stopped`, `the desktop of this session was ended` and `a later attach took the desktop`.

## Logs

### plexd

plexd logs with `component=tunnel` and the `session_id` of the session.

| Level | Message | Attributes | Meaning |
|---|---|---|---|
| Info | `desktop session ready` | | The session takes attaches |
| Info | `desktop attach ended without a stream` | `connection_id`, `step`, `error` | The viewer left, the time ran out or a newer attach took the place, at `hello`, `screen` or `stream` |
| Info, Warn | `desktop attach declined` | `connection_id`, `reason`, `detail`; at Warn also `error` | A decline. Warn, with `error`, when the token failed plexd's check or the screen failed to open with an error, such as the 75 s bound or a broken connection to the helper. Info for the protocol, the mode, a `new_desktop` token without a user, the opt-out, and every decline the helper, the keeper, plexd's client of the helper (`the session helper is not installed; run plexd install and restart plexd`) or the agent words, the approval's included |
| Info | `desktop stream started` | `connection_id` | `connected` was sent |
| Info | `desktop stream ended` | `connection_id`, `detail` | The stream ended; `detail` says why |
| Warn | `desktop session row failed; it is not posted again` | `phase`, `error` | The control plane did not take a row |
| Warn | `desktop session row dropped; too many are waiting` | `phase` | 64 rows were waiting |
| Warn | `timed out waiting for the desktop session to drain` | | The close waited longer than 2 s for the session's goroutines |
| Info | `desktop session closed` | `duration` | The session ended |
| Warn | `desktop sessions are disabled on this node; declining the session` | | A pull lists a desktop session while they are turned off |
| Warn | `timed out waiting for the attaches to turned-off desktop sessions to drain` | | The opt-out answers outlived plexd's shutdown bound |
| Warn | `session helper refused to open the screen` | `session_id`, `reason` | The helper or a keeper refused the request before it opened anything, for example the token |
| Warn | `session helper gave no answer` | `session_id`, `error` | The connection to the helper or the keeper ended before it opened or declined |
| Warn | `cannot reach the keeper of the session's desktop; asking the session helper` | `session_id`, `error` | The dial of a keeper socket failed with another error than a missing socket or one nobody listens on |
| Warn | `kept desktop did not end` | `error` | The keeper of the closed session's new desktop did not end it within 5 s, or refused |
| Info | `ended a kept desktop without a live session` | `socket` | The sweep ended a kept desktop, or removed a keeper socket nobody listens on; without a `session_id` |
| Warn | `a kept desktop without a live session did not end` | `socket`, `error` | The sweep could not end that desktop; without a `session_id` |
| Warn | `kept desktops were not swept` | `error` | The sweep could not read `/run/plexd-desktops`; without a `session_id`, and without `component=tunnel` when it is the sweep at plexd's start on a node with desktop sessions turned off |
| Warn | `desktop: left out a STUN server that is not host:port` | `server` | A STUN server in force has no port |
| Warn | `desktop: dropped a message of the viewer over the size limit` | `channel`, `bytes`, `limit` | Once per stream |
| Warn | `desktop: closing the screen failed` | `error` | The source of a stream that ended did not close cleanly |
| Debug | `desktop: refused a candidate of the viewer at an address the node does not send to` | `address` | A viewer candidate on loopback, unspecified, multicast or `255.255.255.255`, on an address of the node itself or on a broadcast address, or one the node's kernel has no route to |

At its start under systemd, with desktop sessions on, plexd logs `plexd-session-helper.socket is not listening; desktop sessions are declined, since plexd's own sandbox cannot reach a screen` at Warn, with the `socket`, when the session helper's socket does not listen. Unless plexd's effective capabilities hold `CAP_SETUID` and `CAP_SETGID`, such a node then declines every `current_screen` attach with `screen_unavailable` and `the session helper is not installed; run plexd install and restart plexd`. It declines every `new_desktop` attach with `new_desktop_unavailable` and the same detail, whatever its capabilities.

pion's own log goes to Debug. The status report logs with `component=desktop`:

| Level | Message | Attributes | Meaning |
|---|---|---|---|
| Info | `desktop status: reported` | `state`, `accepted_at` | The control plane took the report |
| Warn, Debug | `desktop status: send failed` | `error`, `retry_in` | A transport error or a `5xx`, at Debug while the heartbeat has parked the credential; it is sent again |
| Info | `desktop status: control plane does not accept desktop status reports` | `status`, `code` | A `404` with another code than `desktop_status_node_gone`: a control plane without the route |
| Warn | `desktop status: report refused` | `error` | Any other `4xx`, `401` included; it is not sent again before the next start |

The control plane refusing a `session_active` row logs `control plane refused the session_active row; it revokes the session one idle timeout after it started` at Warn, as for every session kind.

### The session helper and the agent

The helper logs to the journal of its unit, `plexd-session-helper@*.service`, or to plexd's journal when it runs as plexd's child. The standard error of a screen agent goes to the helper's journal; the agent of a new desktop logs under the identifier `plexd-desktop` (see [The unit of a new desktop](#the-unit-of-a-new-desktop)). Every line of the helper after `session helper opens the screen` carries the `session_id`, and so does every line of a keeper.

| Level | Message | Attributes | Meaning |
|---|---|---|---|
| Warn | `session helper refused a request` | `session_id`, `reason` | The helper refused the request before it opened anything: a malformed request, a wrong number of descriptors, the opt-out, a token it refused, or a request that names a user, a command or a terminal. A keeper also refuses a request of another mode than `desktop` and `desktop-end` (`unknown mode "<mode>"`), and a later attach when it cannot read the node's configuration again (`the session helper cannot read the node's configuration`). plexd logs `session helper refused to open the screen` |
| Info | `session helper opens the screen` | `approval_required` | The token verified |
| Warn | `session helper declined a request` | `session_id`, `reason`, `detail` | The helper declined an attach: the token names a mode that is neither `current_screen` nor `new_desktop`; as a keeper, one of the declines of the [table](#decline-details) that come before the desktop unit starts, such as an unknown user; or, for a later attach to a kept desktop, `the desktop of this session runs for user "<name>"`, or `the desktop of this session just ended; attach again` when the attach arrives while the keeper ends the desktop |
| Info | `screen agent started` | `uid`, `pid`, `card` | An agent runs; `card` is true for the card agent |
| Info | `screen agent opened its screen` | `uid`, `pid`, `card` | The agent sent `O` |
| Error | `screen agent opened the screen without an approval` | `uid`, `pid` | An agent sent `O` without `Allow` while the token requires approval; the attach is declined with `screen_unavailable` |
| Info | `screen of the active session cannot be opened yet` | `uid`, `detail` | The helper waits for a new session or shows the card |
| Debug | `screen agent could not open the screen` | `uid`, `pid`, `detail` | During a stream, the agent of another screen declined; the helper tries again at its next look at the seat |
| Warn | `screen agent does not open the screen` | `uid`, `pid` | During a stream, the agent of another screen did not open it within 10 s |
| Warn | `screen ended before it was open` | `uid`, `pid`, `reason`, `detail` | The screen ended before the agent opened it; the attach is declined with `screen_unavailable` |
| Warn | `screen agent declined for a reason that is not its own` | `uid`, `pid`, `reason`, `detail` | An agent declined with another reason than `screen_unavailable`, `approval_refused` and `approval_timed_out`; the attach is declined with `screen_unavailable` and `the session helper could not open the screen` |
| Info | `screen closed` | `uid`, `pid`, `reason`, `detail` | The screen ended during the stream |
| Warn | `screen agent lost` | `uid`, `pid`, `error` | The agent's connection broke |
| Info | `screen agent exited` | `uid`, `pid`, `status` | The agent's process ended |
| Error | `screen agent did not start` | `uid`, `card`, `error` | The helper could not start the agent |
| Warn | `logind does not answer` | `error` | The helper reaches no logind |
| Info | `desktop stream ended by the session helper` | `kind`, `reason`, `detail` | The helper ended the stream |
| Info | `desktop stream ended by plexd` | | plexd hung up |
| Info | `desktop stream stopped by a signal` | `signal` | The helper got `SIGTERM`, `SIGINT` or `SIGHUP` and stopped as when plexd hangs up |
| Warn | `connection to plexd broke` | `error`; a keeper adds `attach` | The helper's connection to plexd failed |
| Warn | `session helper cannot name its binary, so it declines new desktops` | `error` | The socket-activated helper found no path of its own binary for the desktop unit |
| Info | `session helper keeps a new desktop, which asks nobody for approval` | `session_id`, `user`, `approval_required` | The token of a new desktop verified, and the helper becomes its keeper |
| Warn | `session helper cannot read the users` | `error` | The keeper cannot read `/etc/passwd`, or the user's entry there is malformed; the attach is declined |
| Warn | `session helper cannot read the node's configuration, so it refuses the attach` | `error` | The keeper could not read the configuration or its trust anchor again for a later attach |
| Error | `session helper could not start the desktop unit` | `error` | The start of the unit failed for a cause without a decline of its own; the attach is declined with `the session helper could not start the desktop` |
| Info | `desktop started` | `user`, `unit`, `pid`, `logind_session` | The desktop unit runs; `pid` is its main process's, the shell that runs the agent, and `logind_session` is empty without a logind session |
| Info | `desktop opened` | `unit` | The agent started the desktop and opened it |
| Debug | `desktop attach admitted` | `attach`, `first` | An attach passed the keeper's checks |
| Info | `desktop attached` | `attach` | The attach streams the desktop |
| Info | `desktop detached` | `attach`, `reason` | The attach that streamed the desktop ended: `plexd hung up`, `a later attach took the desktop`, or the error of its connection |
| Info | `desktop's agent exited` | `pid` | The unit's main process, the shell, ended, which it does with the agent |
| Warn | `connection to the desktop's agent broke` | `error` | The agent's connection failed with another error than its end |
| Warn | `the desktop's agent sent a last message that is not valid` | `error` | The agent's last message did not decode |
| Warn | `the desktop's agent declined for a reason that is not its own` | `kind`, `reason`, `detail` | The agent of a new desktop declined with another reason than `new_desktop_unavailable`; the attach is declined with `the session helper could not start the desktop` |
| Info | `session helper was asked to end the desktop` | | A `desktop-end` request arrived |
| Info | `desktop ended` | `reason` | Everything of the desktop is gone. `reason` is `an end request`, `the session token expired`, `signal terminated`, `signal interrupt` or `signal hangup` (a stop of the keeper by `SIGTERM`, `SIGINT` or `SIGHUP`), `the desktop's agent ended`, `the desktop's agent declined`, `the desktop's agent did not open the desktop`, `the desktop's agent stopped taking input`, `the desktop unit did not start` or `the first attach left before the desktop was open` |
| Warn | `session helper closed a connection that is not root's` | `uid`, `error` | A peer that is not uid 0 connected to the keeper's socket |
| Warn | `session helper could not read a request` | `error` | A connection to the keeper's socket sent no request within 10 s, or a broken one |
| Warn | `session helper could not take a connection` | `error` | The keeper's accept failed; it tries again after 100 ms |
| Error | `session helper dropped a message to plexd` | `attach`, `type` | The keeper had no room for a message to an attach |

The helper's look at the seat logs with `component=desktop`. Each Warn comes once for a problem, and again only after a readable screen, in another session or for another cause:

| Level | Message | Attributes | Meaning |
|---|---|---|---|
| Warn | `logind does not answer` | `error` | logind stopped answering; the helper connects again, and the screen is `logind does not answer on this Node` until logind answers |
| Warn | `logind gave an answer that cannot be used` | `error` | A property of the seat or the session is missing or of another type; the connection stays, and the screen is `the session helper could not open the screen` |
| Warn | `X server does not answer` | `session`, `user`, `error` | The socket of the session's X server takes no connection |
| Warn | `no X server found for the active session` | `session`, `user`, `error` | The helper finds no X server that belongs to the session |
| Warn | `no X cookie found, connecting without one` | `session`, `user`, `error` | The agent connects to the X server without a cookie |
| Warn | `active session has no display` | `session`, `user`, `error` | The session's type is none of `x11`, `wayland` and `tty` |
| Info | `connection to logind lost, connecting again` | | The connection to the system bus ended |
| Info | `connected to logind again` | | |
| Debug | `logind does not answer` | `error` | An attempt to connect again failed |

The agent logs text to its standard error. Its lines include:

| Level | Message | Attributes | Meaning |
|---|---|---|---|
| Info | `no notification service on the session bus` | `error` | The agent reaches no notification service: on X11 it asks in a window of its own, and on GNOME it cannot ask and shows only GNOME's own indicator |
| Warn | `X server refused the connection` | `display`, `error` | The X server did not take the agent's connection |
| Info | `the screen ended` | `kind`, `reason`, `detail`, `error` | The agent's last message to the helper |

### The unit of a new desktop

The desktop unit `plexd-desktop-<pid>.service` writes its standard output and standard error to the journal under the identifier `plexd-desktop`: `journalctl -t plexd-desktop`. The agent of a new desktop logs text there, its lines of the table above included, and Xvfb, the program of the X session, the programs it starts and GNOME Shell write their own output there. The agent's lines about the desktop carry `component=desktop`:

| Level | Message | Attributes | Meaning |
|---|---|---|---|
| Info | `a new desktop started` | `session`, and `display` for an X session | The X session on its display, or GNOME Shell (`gnome`), runs |
| Info | `the new desktop ended` | | The agent ended the desktop and every process of its cgroup but the shell and the `(sd-pam)` of the shell or the agent |
| Info | `the keeper's connection ended` | `error` | The keeper's end reset the connection, or a write found the keeper gone; the agent ended the desktop and exits with status 0 |
| Warn | `the new desktop did not end cleanly` | `error` | A program of the desktop outlived its kill, the cgroup could not be read, or the authority file stays |
| Warn | `the X authority file could not be written` | `error` | The attach is declined with `the agent cannot write an X authority file into <directory>` |
| Warn | `Xvfb could not be started` | `error` | The attach is declined with `Xvfb ended before it offered a display` |
| Warn | `the program of the X session could not be started` | `session`, `error` | `/bin/sh` could not be started |
| Warn | `GNOME Shell could not be started` | `error` | `/bin/sh` could not be started |
| Warn | `the session bus does not answer` | `error` | The user's session bus did not answer |
| Warn | `a program of the desktop that did not start outlived its kill` | | A start that failed could not end what it started |
| Warn | `the X authority file of the desktop that did not start stays` | `error` | A start that failed could not remove its authority file |

The keeper's own lines are in the journal of its helper instance, and systemd's lines about the unit, such as its start and its end, under `journalctl -u 'plexd-desktop-*'`.

## Limits

- **The lock behaviour on GNOME is proven against a fake Mutter, not on a physical GNOME seat.** GNOME's real lock screen does not run without GDM, so the desktop E2E suite drives the card with logind's `LockedHint`.
- **Mutter with a GPU is unproven.** Every GNOME run had no GPU. With one, Mutter has to copy the picture into shared memory, which plexd asks for by offering the format without a modifier and buffers of type `MemFd` only. When no such buffer arrives within 5 s, the attach is declined with `GNOME delivered no picture in shared memory within 5 s`.
- **Each GNOME agent moves the pointer.** Mutter makes the pointer and the keyboard of a remote desktop session with the first event that needs them, and a headless GNOME Shell lost the first input of a stream until its windows had them. So when the agent starts Mutter's remote desktop session, at every attach and at every switch to a GNOME screen, it moves the pointer 1 pixel right and 1 pixel down and sends key 0, which Mutter refuses: nothing is pressed, and Mutter logs `Unknown/invalid virtual device key 0x0 pressed` once.
- **A process a screen agent leaves in a session of its own can outlive it.** The helper kills the agent's process group after the agent exits. Under `plexd-session-helper.socket`, `KillMode=control-group` ends what is left when the helper exits; a child helper's leftover stays in plexd's cgroup as an orphan.
- **No relay.** The only path is `direct`; see [Ports and traffic](#ports-and-traffic).
- **No viewer on the Node itself.** plexd sends no check to an address of the Node itself, so a viewer that runs on the Node and offers only the Node's addresses gets no path. Run the viewer on another host.
- **The question can be answered by a running viewer.** The question for a later attach appears on the screen that a running stream shares, and that stream's viewer can press `Allow` with the pointer.
- **Screen readers.** The X11 dialog and the X11 notice are drawn by the agent and are invisible to screen readers. A notification is read as the desktop reads notifications.
- **The clipboard leaves with the agent.** Clipboard text a viewer set is held by the agent, so it is gone from the Node's clipboard when the agent ends.
- **`startx` from a text console is declined.** logind keeps such a session's `Type` at `tty`, so plexd declines it as a text console.
- **Contract features plexd does not serve yet:** the screens and new desktops of macOS and Windows.
- **New desktops have limits of their own;** see [Limits of new desktops](#limits-of-new-desktops).

## See Also

- [Secure Access Tunneling](../networking/secure-access-tunneling.md): sessions, the session helper and its trust anchor
- [Security & Trust Model](../../guide/security.md#threat-model): the threat rows of desktop sessions
- [Troubleshooting](../../guide/troubleshooting.md#a-desktop-session-is-declined-or-shows-nothing)
- [Desktop E2E Test](../development/desktop-e2e-test.md)
- [Video Encoder Decision](video-encoder-decision.md)
