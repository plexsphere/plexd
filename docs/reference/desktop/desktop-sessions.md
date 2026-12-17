---
title: Desktop Sessions
package: internal/desktop
---

# Desktop Sessions

plexd on Linux serves the `current_screen` mode of a `desktop` session, the session kind [plexsphere/plexsphere#1226](https://github.com/plexsphere/plexsphere/issues/1226) adds. An operator opens the screen of a Node in the browser and works on it with keyboard, pointer and clipboard while the person at the Node sees what happens. plexd sends the screen as one VP9 video track over WebRTC, straight from the Node to the browser. No VNC or RDP server runs beside it, and the control plane never carries the picture.

plexd implements its half of the "Desktop sessions" section of plexsphere's agent contract (`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere, read at `47ea9214`) unchanged. The wire types are in [API Types](../core/api-types.md#desktop-status), the routes in [API Endpoints](../core/api-endpoints.md#desktop-status), and the session lifecycle that desktop sessions share with `ssh` and `tcp` sessions in [Secure Access Tunneling](../networking/secure-access-tunneling.md). Why the picture is VP9 is recorded in the [Video Encoder Decision](video-encoder-decision.md#what-289-uses).

## Coverage

plexd serves desktop sessions on Linux on amd64 and arm64. On every other target, `linux/mipsle`, macOS and Windows included, it settles a `desktop` entry with the warning `unsupported session kind; no listener provisioned`, as it settles every kind it does not serve, and sends no [status report](#the-status-report), so the control plane refuses to issue the session with `409 desktop_not_served`.

The mode is `current_screen`: the screen of whoever sits at the Node, the active session on `seat0` as logind names it. An attach in the mode `new_desktop` is declined with `new_desktop_unavailable`.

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

A Node without a screen reports `enabled` too, because the contract has no third state, and declines its attaches with `screen_unavailable`.

## Configuration

Desktop sessions are on by default. One key turns them off:

```yaml
tunnel:
  desktop_sessions_enabled: false
```

`tunnel.enabled: false` turns them off too, with every other session kind. See [configuration](../core/configuration.md#tunnel). With either, the node reports `opted_out`, the control plane issues no new desktop session for it, and plexd declines the sessions issued before with `turned_off`:

- The dispatcher settles a `desktop` entry of a pull, logs `desktop sessions are disabled on this node; declining the session` at Warn, and posts one `session_declined` row with `turned_off` for it, however many pulls list it.
- An attach to such a session is still answered. plexd opens the connection, reads `hello` and declines with `turned_off` and no detail. At most 4 such attaches run at once; one more is not connected.
- The root session helper reads `/etc/plexd/config.yaml` itself and refuses a desktop request with `turned_off` and the detail `desktop sessions are disabled on this node`, so plexd cannot open a screen the operator turned off.

The key takes effect when plexd starts. Every start sends the [status report](#the-status-report) again.

Nothing else needs configuring. The STUN servers of the ICE negotiation are those of [`nat.stun_servers`](../networking/nat-traversal.md#server-list), or of a `stun_servers` list the control plane delivers as an [agent setting](../core/agent-settings.md), read at every attach. Approval is a property of the session: the control plane signs `approval_required` into the session token.

## The status report

Once at every start plexd sends `PUT /v1/nodes/{node_id}/desktop-status` with `{"state":"enabled","modes":["current_screen"]}`, or `{"state":"opted_out"}` when the [configuration](#configuration) turns desktop sessions off. It retries after a transport error and after a `5xx` answer, `501` included, starting at 1 s and doubling to at most 5 minutes, each wait up to 20 % shorter. A credential the [heartbeat has parked](../core/heartbeat-service.md#credential-park) counts as a transport error, logged at Debug, because it can come back. It stops at `200` and at any `4xx` answer, `401` included, and after a refusal sends no report until plexd starts again. See [API Endpoints](../core/api-endpoints.md#desktop-status).

## How an attach runs

Three processes take part:

- **plexd**, the sandboxed daemon, verifies the session token, runs the negotiation and the WebRTC peer, applies the expiry, the idle timeout and the revocation, and posts the activity rows. It never sees an unencoded picture.
- **`plexd session-helper`** in `desktop` mode runs as root outside plexd's sandbox. It verifies the token again against its own [trust anchor](../networking/secure-access-tunneling.md#trust-anchor), finds the screen through logind, starts the screen agent as the screen's user, and passes whole messages between the agent and plexd. See [Session helper](../networking/secure-access-tunneling.md#session-helper).
- **`plexd desktop-agent`**, a hidden command the helper starts as `/proc/self/exe desktop-agent`, runs as the screen's user. It asks for approval, captures and encodes the screen, puts the viewer's input on it, keeps the clipboard in step and shows the notice. It reads its setup, the X cookie included, from file descriptor 3. From its environment it reads `DBUS_SESSION_BUS_ADDRESS`, on GNOME also `XDG_RUNTIME_DIR` to find PipeWire's socket `pipewire-0`, and, through the Go runtime, `GOMAXPROCS`. See [plexd desktop-agent](../deployment/bare-metal-packaging.md#plexd-desktop-agent).

A desktop session opens no listener. The pull's `sessions` block makes it ready, plexd posts `session_started` and logs `desktop session ready`, and the session waits for attaches. Each attach is a `session_connect` event: plexd dials the control plane's [connection route](../core/api-endpoints.md#get-v1-nodes-node-id-sessions-session-id-connections-connection-id) with its NSK bearer, and the control plane splices the viewer onto it. The connection carries the negotiation alone, one JSON object per line of at most 65,536 bytes. A `session_connect` that arrives before plexd has provisioned the first `sessions` block since its start waits for it, at most until the event's `expires_at` and never longer than 15 s, so an attach after a restart is served, or declined with `turned_off` when the configuration turns desktop sessions off. `expires_at` only bounds that wait and never refuses an attach.

1. **hello.** The viewer's first line must come within 10 s. plexd declines a `protocol` other than 1 with `protocol_unsupported` and the detail `this node speaks protocol 1`, then a token that does not verify with `token_refused` and a detail that names the failed check, such as `expired`, and then a mode other than `current_screen` with `new_desktop_unavailable` and `this node serves its current screen only`. The token is checked as for an ssh session: signature, kind and `target.kind` `desktop`, session id, `nbf` and `exp`. plexd reads the mode, the user and `approval_required` from the signed target.
2. **The screen.** plexd asks the session helper to open the screen and waits at most 75 s for it, which leaves room for the 60 s of an [approval](#approval). The helper sends `awaiting_approval` on through plexd when it shows the question. A refusal of the helper becomes the decline the [table below](#decline-details) lists. When the active session is an X11 session whose X server takes no connection yet, the helper looks again every 500 ms for up to 10 s before it declines, because logind announces a session before its X server listens; another active session starts the 10 s again.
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

plexd posts `stream_ended` only when a stream ends on its own while the session lives on: the viewer left or vanished, ICE failed, DTLS closed, or the screen ended. The session helper ends the screen at the session token's `exp` at the latest. The session stays and takes the next attach.

### The end of a session

A session closes for the reasons every session kind knows: its expiry, the entry's `expires_at` capped at `tunnel.default_timeout` (`ttl_expired`), the idle timeout (`idle_timeout`), a verified `session_revoked` event (`operator_revoke` for an operator-driven `revoke_reason`, or the sweeper's `ttl_expired` and `idle_timeout`), or the entry leaving the `sessions` block and the end of plexd (`plexd_close`). plexd sends the reason to the viewer in `ended`, waits at most 1 s for it to arrive, closes the stream and posts `session_ended` with `terminated_by`, as the last row of the session. It logs `desktop session closed` with the `duration`.

plexd posts the rows of one session in order from one goroutine, each bounded by 15 s. A row that fails is logged at Warn, `desktop session row failed; it is not posted again`, and never ends a stream. At most 64 rows wait; past that plexd drops one and logs `desktop session row dropped; too many are waiting`.

## Approval

When the token carries `approval_required`, the agent asks the person at the screen before it captures anything, so a refusal means nothing was ever read. The question says `Someone asks to see and control this screen through plexsphere.` with the buttons `Allow` and `Refuse`, and stands 60 s.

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

## Following the seat

During a stream the session helper follows `seat0` through logind:

- A new active session stops the agent and starts one for the new session. The picture follows with a new key frame on the same negotiation, so the viewer stays connected through a login or a user switch.
- A login switches through a moment without an active session. The helper gives a new session about 10 s to become readable and keeps the old picture meanwhile.
- A screen plexd cannot read during a stream, such as a locked GNOME session or a Wayland sign-in screen, shows a card: a still picture with the sentence of the [decline](#decline-details), drawn by a card agent that runs as the user `nobody`. The card does not read the screen, and the helper looks again every 5 s. Unlocking starts the user's agent again.
- When Mutter closes its session, the helper waits up to 2 s for logind's `LockedHint`. When it turns true, the screen locked and the card shows. Otherwise the person pressed GNOME's stop button, and the stream ends.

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

The agent needs about 240 MiB of memory while a viewer is attached, and nothing runs otherwise: plexd starts the helper and the agent per attach.

Above one core the pacer lengthens the interval, so fast scrolling at 1080p drops to roughly 15 to 18 frames per second. On dense scrolling text the encoder does not hold a low target: at a target of 2,000 kbit/s it produced 12,400 kbit/s at 19 frames per second in the agent's own measurement on a loaded host, because the pacer watches CPU only. A picture that came out coarse while scrolling stays coarse until the screen changes again: the last of 30 scrolled frames of dense text had 21 dB luma PSNR, readable but noisy.

The desktop E2E suite measured 2 ticks of 1/100 s of the agent's CPU time in 10 s on a still GNOME screen, on a loaded development host. See [Desktop E2E Test](../development/desktop-e2e-test.md).

## Decline details

Every decline sends `declined` to the viewer, posts `session_declined` with the same reason and detail, and closes the connection. Details are cut to 256 characters and stripped of control characters. No detail holds token content.

| Reason | Detail | Cause |
|---|---|---|
| `turned_off` | none from plexd; `desktop sessions are disabled on this node` from the helper | The [configuration](#configuration) turns desktop sessions off |
| `protocol_unsupported` | `this node speaks protocol 1` | The viewer's `protocol` is not 1 |
| `token_refused` | the failed check: `malformed`, `algorithm is not EdDSA`, `signature does not verify against a trusted key`, `issued for another kind of session`, `issued for another session`, `not yet valid` or `expired` | plexd refused the token |
| `token_refused` | `the session helper does not trust the key that signed the token` | The helper's pinned key is older than the key that signed the token; see [Trust anchor](../networking/secure-access-tunneling.md#trust-anchor) |
| `token_refused` | `the session helper refused the token: ` and the check | The helper refused the token for another reason |
| `new_desktop_unavailable` | `this node serves its current screen only` | The attach asks for `new_desktop` |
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
| `screen_unavailable` | `the session helper is not installed; run plexd install and restart plexd` | No `/run/plexd-session-helper.sock`, and plexd lacks the privileges to become the screen's user |
| `screen_unavailable` | `the session helper could not open the screen` | Every other cause; the helper's or the agent's log names it |
| `approval_refused` | none | The person refused, pressed Escape or closed the question |
| `approval_timed_out` | none | No answer within 60 s |
| `approval_timed_out` | `nobody is signed in to approve the session` | Approval is required and the sign-in screen is active |
| `approval_timed_out` | `this session offers no way to ask for approval` | Approval is required and the session can show no question |

The screen agent may decline with three reasons only: `screen_unavailable`, `approval_refused` and `approval_timed_out`. The helper turns any other reason of an agent into `screen_unavailable` with `the session helper could not open the screen` and logs `screen agent declined for a reason that is not its own` at Warn, so an agent, which runs as the screen's user, cannot report a token or an opt-out decline.

A stream whose screen ends while the session lives sends `ended` with `plexd_close` to the viewer and posts `stream_ended`, which carries no reason. plexd logs the cause as the `detail` of `desktop stream ended`, after `the screen ended: `. Such details include `the screen agent ended unexpectedly`, `the screen agent stopped taking input`, `the screen changed to another user than the one who approved the session`, `the session token expired`, and on X11 `the X server of display :<n> closed the connection`.

## Logs

### plexd

plexd logs with `component=tunnel` and the `session_id` of the session.

| Level | Message | Attributes | Meaning |
|---|---|---|---|
| Info | `desktop session ready` | | The session takes attaches |
| Info | `desktop attach ended without a stream` | `connection_id`, `step`, `error` | The viewer left, the time ran out or a newer attach took the place, at `hello`, `screen` or `stream` |
| Info, Warn | `desktop attach declined` | `connection_id`, `reason`, `detail`; at Warn also `error` | A decline. Warn, with `error`, when the token failed plexd's check or the screen failed to open with an error, such as the 75 s bound or a broken connection to the helper. Info for the protocol, the mode, the opt-out, and every decline the helper, plexd's client of the helper (`the session helper is not installed; run plexd install and restart plexd`) or the agent words, the approval's included |
| Info | `desktop stream started` | `connection_id` | `connected` was sent |
| Info | `desktop stream ended` | `connection_id`, `detail` | The stream ended; `detail` says why |
| Warn | `desktop session row failed; it is not posted again` | `phase`, `error` | The control plane did not take a row |
| Warn | `desktop session row dropped; too many are waiting` | `phase` | 64 rows were waiting |
| Warn | `timed out waiting for the desktop session to drain` | | The close waited longer than 2 s for the session's goroutines |
| Info | `desktop session closed` | `duration` | The session ended |
| Warn | `desktop sessions are disabled on this node; declining the session` | | A pull lists a desktop session while they are turned off |
| Warn | `timed out waiting for the attaches to turned-off desktop sessions to drain` | | The opt-out answers outlived plexd's shutdown bound |
| Warn | `session helper refused to open the screen` | `session_id`, `reason` | The helper refused the request before it opened anything, for example the token |
| Warn | `session helper gave no answer` | `session_id`, `error` | The helper's connection ended before it opened or declined |
| Warn | `desktop: left out a STUN server that is not host:port` | `server` | A STUN server in force has no port |
| Warn | `desktop: dropped a message of the viewer over the size limit` | `channel`, `bytes`, `limit` | Once per stream |
| Warn | `desktop: closing the screen failed` | `error` | The source of a stream that ended did not close cleanly |
| Debug | `desktop: refused a candidate of the viewer at an address the node does not send to` | `address` | A viewer candidate on loopback, unspecified, multicast or `255.255.255.255`, on an address of the node itself or on a broadcast address, or one the node's kernel has no route to |

At its start under systemd, with desktop sessions on, plexd logs `plexd-session-helper.socket is not listening; desktop sessions are declined, since plexd's own sandbox cannot reach a screen` at Warn, with the `socket`, when the session helper's socket does not listen. Unless plexd's effective capabilities hold `CAP_SETUID` and `CAP_SETGID`, such a node then declines every attach with `the session helper is not installed; run plexd install and restart plexd`.

pion's own log goes to Debug. The status report logs with `component=desktop`:

| Level | Message | Attributes | Meaning |
|---|---|---|---|
| Info | `desktop status: reported` | `state`, `accepted_at` | The control plane took the report |
| Warn, Debug | `desktop status: send failed` | `error`, `retry_in` | A transport error or a `5xx`, at Debug while the heartbeat has parked the credential; it is sent again |
| Info | `desktop status: control plane does not accept desktop status reports` | `status`, `code` | A `404` with another code than `desktop_status_node_gone`: a control plane without the route |
| Warn | `desktop status: report refused` | `error` | Any other `4xx`, `401` included; it is not sent again before the next start |

The control plane refusing a `session_active` row logs `control plane refused the session_active row; it revokes the session one idle timeout after it started` at Warn, as for every session kind.

### The session helper and the agent

The helper logs to the journal of its unit, `plexd-session-helper@*.service`, or to plexd's journal when it runs as plexd's child. The agent's standard error goes to the helper's journal. Every line of the helper after `session helper opens the screen` carries the `session_id`.

| Level | Message | Attributes | Meaning |
|---|---|---|---|
| Warn | `session helper refused a request` | `session_id`, `reason` | The helper refused the request before it opened anything: a malformed request, a wrong number of descriptors, the opt-out, a token it refused, or a request that names a user, a command or a terminal. plexd logs `session helper refused to open the screen` |
| Info | `session helper opens the screen` | `approval_required` | The token verified |
| Warn | `session helper declined a request` | `session_id`, `reason`, `detail` | The token asks for another mode than `current_screen` |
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
| Warn | `connection to plexd broke` | `error` | The helper's connection to plexd failed |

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

## Limits

- **The lock behaviour on GNOME is proven against a fake Mutter, not on a physical GNOME seat.** GNOME's real lock screen does not run without GDM, so the desktop E2E suite drives the card with logind's `LockedHint`.
- **Mutter with a GPU is unproven.** Every GNOME run had no GPU. With one, Mutter has to copy the picture into shared memory, which plexd asks for by offering the format without a modifier and buffers of type `MemFd` only. When no such buffer arrives within 5 s, the attach is declined with `GNOME delivered no picture in shared memory within 5 s`.
- **Each GNOME agent moves the pointer.** Mutter makes the pointer and the keyboard of a remote desktop session with the first event that needs them, and a headless GNOME Shell lost the first input of a stream until its windows had them. So when the agent starts Mutter's remote desktop session, at every attach and at every switch to a GNOME screen, it moves the pointer 1 pixel right and 1 pixel down and sends key 0, which Mutter refuses: nothing is pressed, and Mutter logs `Unknown/invalid virtual device key 0x0 pressed` once.
- **A process an agent leaves in a session of its own can outlive it.** The helper kills the agent's process group after the agent exits. Under `plexd-session-helper.socket`, `KillMode=control-group` ends what is left when the helper exits; a child helper's leftover stays in plexd's cgroup as an orphan.
- **No relay.** The only path is `direct`; see [Ports and traffic](#ports-and-traffic).
- **No viewer on the Node itself.** plexd sends no check to an address of the Node itself, so a viewer that runs on the Node and offers only the Node's addresses gets no path. Run the viewer on another host.
- **The question can be answered by a running viewer.** The question for a later attach appears on the screen that a running stream shares, and that stream's viewer can press `Allow` with the pointer.
- **Screen readers.** The X11 dialog and the X11 notice are drawn by the agent and are invisible to screen readers. A notification is read as the desktop reads notifications.
- **The clipboard leaves with the agent.** Clipboard text a viewer set is held by the agent, so it is gone from the Node's clipboard when the agent ends.
- **`startx` from a text console is declined.** logind keeps such a session's `Type` at `tty`, so plexd declines it as a text console.
- **Contract features plexd does not serve yet:** `new_desktop`, and the macOS and Windows screens.

## See Also

- [Secure Access Tunneling](../networking/secure-access-tunneling.md): sessions, the session helper and its trust anchor
- [Security & Trust Model](../../guide/security.md#threat-model): the threat rows of desktop sessions
- [Troubleshooting](../../guide/troubleshooting.md#a-desktop-session-is-declined-or-shows-nothing)
- [Desktop E2E Test](../development/desktop-e2e-test.md)
- [Video Encoder Decision](video-encoder-decision.md)
