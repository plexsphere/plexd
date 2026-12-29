---
title: Time Server
package: internal/timeserver
---

# Time Server

plexd asks the NTP servers the control plane delivers in the agent setting [`ntp_servers`](../core/agent-settings.md#the-settings), keeps its own estimate of the time from their answers, and answers NTP queries on UDP port 123 from that estimate. The time client of the host finds it at `127.0.0.1`. While the control plane marks the Node as a time server, plexd also answers on every other address of the host, so its mesh peers and the machines of its local network can take the time from it. plexd relays no query and sets no clock: the time client that asks it sets the clock.

A list and a mark take effect with the pull that carries them, at most one reconcile interval after an operator set them, and without a restart. Without a list plexd offers no time and leaves the port to other programs. The list has no local counterpart: a host that wants servers of its own names them in its own time client.

The wire contract is the "Agent settings" and "Time servers" sections of the [agent contract at plexsphere `b6d56881`](https://github.com/plexsphere/plexsphere/blob/b6d5688149a6f30e55ad1a9b346ac5263cf0a47c/docs/reference/api/plexd-agent-contract.md#time-servers). The contract leaves three things to plexd, and this page defines them: the name of the local switch, how plexd weighs the servers' answers, and how long it trusts its estimate.

## The Mark and the Switch

`timeserver.DispatchHandler` reads the pull's `time_server` member on every successful pull:

| Pull | `time_server.enabled` | Result |
|---|---|---|
| `time_server` absent or `null` | any | nothing changes |
| `{"serve": true}` | true | while a list is in force, plexd answers on every address of the host |
| `{"serve": true}` | false | plexd opens no address beside `127.0.0.1` and reports `opted_out`; Info `time server: marked as time server, but time_server.enabled is false` |
| `{"serve": false}` | any | plexd closes every address but `127.0.0.1` and sends no further report |
| a member that does not decode, or one without `serve` or with `serve: null` | any | nothing changes; Warn `time server: invalid time_server block, keeping the mark held`, once until a member decodes |

The switch is local, and no agent setting carries it:

```yaml
time_server:
  enabled: true   # false answers no other machine, also when the control plane marks this Node
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Consent to answer other machines. An omitted key reads as `true`. `PLEXD_TIME_SERVER_ENABLED` overrides it |

`false` turns off serving other machines only. With a list in force the programs of the host still find plexd at `127.0.0.1`. To turn that off as well, [pin](../core/agent-settings.md#pinning-a-key) `ntp_servers`. Because the switch is on by default, a mark alone makes a host serve. Set it to `false` on a host that must never answer others.

plexd reads the switch once, when it starts, so restart plexd after a change. The variable is parsed with Go's `strconv.ParseBool`. Any other value leaves the key as the file or the default set it and logs Warn `invalid PLEXD_TIME_SERVER_ENABLED, leaving time_server.enabled unchanged`.

plexd stores the mark it holds as `time_server` in `desired-state.json` (see [Stored state](../core/reconciliation.md#stored-state)). A pull without the member keeps the stored mark. `plexd up` reads it at step 4c with `statestore.ReadTimeServer`, before the stored list, so a restarted plexd serves before its first pull, whatever the host's clock says. It ignores the restore marker and the maximum age of the stored state, and a withdrawal at the [maximum age](../core/reconciliation.md#withdrawal) keeps the mark. A file that does not decode or belongs to another node leaves the Node unmarked until a pull and logs Warn `stored time server mark not read`.

## Pointing a Time Client at plexd

plexd offers the time, and a client on the host has to take it. Point the client at `127.0.0.1`, not at `localhost`, which can resolve to `::1`. plexd answers there only on a marked Node. The port is 123 and cannot be changed, because systemd-timesyncd takes a host name or an address and no port.

### chrony

In `/etc/chrony/chrony.conf`, or `/etc/chrony.conf` on Red Hat systems:

```text
server 127.0.0.1 iburst
```

Take out the other `server` and `pool` lines, or chrony asks those servers too. Take out every `allow` line as well: with one, `chronyd` opens port 123 itself. Then restart chrony.

### systemd-timesyncd

In `/etc/systemd/timesyncd.conf`:

```ini
[Time]
NTP=127.0.0.1
```

Then run `systemctl restart systemd-timesyncd`.

### ntpd

`ntpd` cannot be this client, because it opens port 123 itself, and only one program can hold it. On a host that keeps its `ntpd`, name the servers in the `ntpd` configuration and pin `ntp_servers`, as [A host with an NTP daemon of its own](#a-host-with-an-ntp-daemon-of-its-own) says. To take the time from plexd, replace `ntpd` with chrony or systemd-timesyncd.

### Windows

The Windows Time service (`W32Time`) needs port 123 for its own queries and cannot share it, so plexd opens the port only while that service is disabled or absent. Otherwise `ntp_servers` reads `failed`, and the detail names the service. plexd never changes the service. A Windows host has two ways to take the time from plexd:

- Disable the service in an elevated PowerShell, and run another time client against `127.0.0.1`, one that does not open port 123 itself:

  ```powershell
  Set-Service W32Time -StartupType Disabled
  Stop-Service W32Time
  ```

  plexd opens the port within 30 s, without a restart.
- Keep the service and point it at a marked Node on another machine, here `10.42.0.7`. Give the address the flag `0x8`, which makes the service send client queries. Without it the service may ask as a symmetric peer, and plexd answers client queries only:

  ```powershell
  w32tm /config /manualpeerlist:"10.42.0.7,0x8" /syncfromflags:manual /update
  ```

  A delivered `ntp_servers` stays `failed` on this host. Pin the key, and it reads `pinned` instead.

See the [Windows Installation Guide](../../how-to/windows-installation.md) for the rest of a Windows setup.

### Checking the answer

Each of these commands asks plexd and sets no clock:

| Platform | Command | Shows |
|---|---|---|
| Linux, with chrony installed | `chronyd -Q -t 8 -f /dev/null 'server 127.0.0.1 iburst maxsamples 1'` | `System clock wrong by <n> seconds (ignored)`, or `Timeout reached` when plexd gives no time |
| macOS | `sntp 127.0.0.1` | the offset of the host's clock |
| Windows | `w32tm /stripchart /computer:127.0.0.1 /samples:1` | the offset of the host's clock |

To check a marked Node, run the command on another machine with the address of the Node in place of `127.0.0.1`.

## Asking the Servers

plexd asks every entry of the list, each on its own schedule:

1. It asks an address as it is and looks a name up with the host's resolver, within 5 s. It skips an address that is unspecified, loopback, multicast or one of the host's own, since an entry can name the Node itself. An IPv4-mapped IPv6 address counts as the IPv4 address it maps.
2. It sends a query over UDP to port 123 of the server, from a port the system picks, and waits 2 s for the answer.
3. After a usable answer it asks again 64 s later. After misses in a row it waits 2, 4, 8, 16, 32 and then 64 s.
4. After every third miss in a row it goes on to the next address of the name. Past the last address it looks the name up again.

The query is a 48-byte NTP header: version 4, client mode, a random transmit timestamp, and zero everywhere else. It tells a server nothing about the host's clock. It goes straight to the server, because the HTTP proxy and the uplink Nodes carry no NTP. The host therefore needs outbound UDP port 123 to every server.

plexd drops a datagram that is shorter than 48 bytes, is no server answer or does not repeat the random timestamp, and goes on waiting. These are misses:

| Miss | What it means |
|---|---|
| No answer within 2 s | the server is out of reach, or a firewall drops the query or the answer |
| A failed lookup, or a name without a usable address | the host's resolver does not know the name, or the name leads to the Node itself |
| A dial, send or read that fails, such as `ENETUNREACH` or `ECONNREFUSED` | the host has no route, or the server's port is closed |
| Leap indicator 3, stratum 15 or more, or a zero receive or transmit timestamp | the server has no time itself |
| A root distance of 1 s or more | the server's own error is too large (see [Limits](#limits)) |
| Stratum 2 or more with one of the host's own addresses as reference | the server takes its time from this Node |
| Stratum 0, a kiss code | the server asks for fewer queries, or refuses them |

A loopback address as reference is no miss: a server whose own time client asks its local plexd answers with `127.0.0.1` there. A longer loop ends by itself, because each round adds one to the stratum and to the error bound, but that can take more than an hour (see [Limits](#limits)).

Of the kiss codes, `RATE` doubles the entry's wait after a usable answer, from 64 s up to 1024 s, and the next query waits that long too. After `DENY` and `RSTR` plexd asks that address no more while the entry stays in the list, and goes on to the next address of the name. Any other code is a plain miss.

An entry that both the old and the new list hold keeps its socket and its samples when the list changes.

### Servers on the Mesh

An entry can be a mesh address, such as that of a marked Node. The Policy then has to let this node send to UDP port 123 there, and let the marked Node accept it. Linux and Windows let the answer back in. On macOS the policy's anchor keeps no state for UDP (see [pf & WFP Firewall Controllers](./pf-wfp-firewall.md)), so while an enforced Policy admits the query, plexd opens a [pinhole](./network-policy.md#openpinhole) between its socket and the server, and closes it with the socket or before the first query the Policy no longer admits. A pinhole that does not open is logged once at Warn, and plexd sends the query anyway.

## The Estimate

plexd follows one server and averages none. Each entry keeps its last 8 samples. A sample has an error bound: half the server's root delay, plus its root dispersion, plus half the measured round trip, plus 100 ppm of the sample's age. The sample with the smallest bound stands for its server, and it says that the time lies within that bound on either side.

plexd chooses again after every sample, after every miss, after a change of the list and when a bound runs out:

1. Only an entry whose bound is at most 1 s counts. An entry with 3 or more misses in a row is stale, and stale entries count only while no fresh one does.
2. plexd takes the largest group of entries that agree, which are those whose spans share a point. Two entries that resolve to the same address count as one. Of two groups of the same size it takes the one with the earliest entry of the list, then the next earliest.
3. It follows the first entry of that group in list order.

The operator's order therefore decides between servers that agree, and one wrong server among three is outvoted. Two servers that disagree cannot be told apart: plexd follows the first and, once every entry has answered or missed, logs Warn `time server: servers disagree`. A followed server that stops answering is replaced after at most 76 s, unless `RATE` lengthened its wait: 64 s to the next query and 12 s for three misses.

plexd trusts the estimate while its bound is at most 1 s, the `MAXDIST` of RFC 5905. The bound grows with the time since the last answer, so an estimate outlives its servers by less than 2 h 47 min. When it ends, plexd logs Warn `time server: no trusted time` and answers as a server without time.

The estimate runs on a clock that no time client adjusts: `CLOCK_MONOTONIC_RAW` on Linux, `CLOCK_UPTIME_RAW` on macOS and the unbiased interrupt time on Windows. The client on the host steers the system clock by plexd's answers, so an estimate on the system clock would follow itself. The unadjusted clock stands still while the host sleeps. When plexd sees that the host slept for more than 10 ms, it drops every sample, asks every server at once, and gives no time until one answered.

A new sample of a server that does not overlap an older one drops the older. The server's clock stepped, as it does at a leap second.

## Answering

plexd answers a client query, NTP mode 3, of version 1 to 4 and at least 48 bytes. It sends one 48-byte header per query, never more than it received:

| Field | Value |
|---|---|
| Leap indicator | the followed server's |
| Version, poll | the query's |
| Mode | 4 |
| Stratum | the followed server's plus 1 |
| Precision | -20 |
| Root delay | the followed server's plus the measured round trip |
| Root dispersion | the followed server's, grown by 100 ppm of the sample's age |
| Reference id | the IPv4 address of the followed server, or the first four bytes of the MD5 hash of its IPv6 address |
| Reference timestamp | the time of the followed sample |
| Origin timestamp | the query's transmit timestamp |
| Receive and transmit timestamps | the estimate, read when plexd starts on the query and right before it sends the answer |

Without a trusted estimate the answer says so: leap indicator 3, stratum 0, reference id `INIT`, and no time. A time client ignores such an answer and keeps its clock.

plexd gives no answer at all to:

- a mode other than 3, so never to the control and monitoring modes 6 and 7
- a version other than 1 to 4, and a datagram shorter than 48 bytes
- one of its own queries, which an entry that leads back to the Node through a NAT would bring
- on `127.0.0.1`, a source that is neither a loopback address nor one of the host's own

An answer waits at most 1 ms for room in the send buffer of its socket. plexd then drops it, because its transmit timestamp gets older while it waits.

## The Port

The socket on `127.0.0.1` is the condition for everything else. While plexd cannot open it, no list is in force: plexd asks no server, opens no other address, and `ntp_servers` reads `failed` in the [agent settings report](../core/agent-settings.md#the-report) with the error as its detail:

| Cause | `detail` |
|---|---|
| Another program holds the port | `could not open 127.0.0.1:123: bind: address already in use` on Linux and macOS |
| plexd may not open a port below 1024 | `could not open 127.0.0.1:123: bind: permission denied` |
| On Windows, the Windows Time service is not disabled | `could not open 127.0.0.1:123: the Windows Time service (W32Time) is not disabled, and it cannot share UDP port 123 with plexd` |
| On Windows, plexd cannot read the start type of the service | `could not open 127.0.0.1:123: could not read the start type of the Windows Time service (W32Time): <error>` |

On Linux the port needs `CAP_NET_BIND_SERVICE`. The shipped `plexd.service` grants it, and so does the shipped Kubernetes DaemonSet, as `NET_BIND_SERVICE`. A unit or DaemonSet of an earlier release may lack it (see [Troubleshooting](../../guide/troubleshooting.md#agent-settings-are-not-applied)).

plexd checks the port again every 30 s and with every pull that carries the settings block. The key turns from `failed` to `applied`, or back, at the first check that ends differently, without a pull and without a restart. Once an opening failed, plexd keeps the port only after two checks at least 15 s apart found it free. A restart of `ntpd` frees the port for a moment, and an `ntpd` that finds it taken exits. A withdrawn list closes every socket at once, so another program can open the port right after.

On a marked Node plexd opens one more UDP socket for each address of every interface that is up, `::1` and the IPv6 link-local addresses included, and no wildcard socket. A scan every 15 s opens the sockets of new addresses, closes those of addresses that are gone, and tries again what failed. On Windows it also closes every socket once the Windows Time service is no longer disabled. An address that does not open logs Warn `time server: port not opened`, and the Node reports `bind_failed` while the other addresses answer. After 10 failed reads in a row plexd closes a socket and opens it again at the next scan. When the interfaces cannot be listed, plexd keeps the sockets it has and logs Warn `time server: interfaces not listed`.

### A host with an NTP daemon of its own

plexd leaves the port to a daemon that holds it. It leaves the port alone through a restart of the daemon, and takes it when the daemon stays stopped. To keep plexd off the port for good, pin the key and restart plexd:

```yaml
agent_settings:
  pinned: [ntp_servers]
```

The key then reads `pinned` in place of `failed`. A marked Node with a pinned key has no list and reports `no_ntp_servers`.

At boot the daemon has to start first, because it exits when it finds the port taken. The systemd unit therefore carries `After=ntpd.service ntp.service ntpsec.service`. The line orders the starts and does not wait until the daemon has opened its port. chrony is not in it, because chrony can be a client of plexd. On OpenWRT the init script starts plexd at 99, after the router's own `ntpd` at 98. A router set up with the script of an earlier release needs the new script, then `/etc/init.d/plexd disable`, then `/etc/init.d/plexd enable`, because `enable` alone keeps the old start link (see `deploy/openwrt/README.md`).

## Reaching a Marked Node

The mark opens no firewall:

- A mesh peer reaches the time server only when a Policy allows UDP port 123 to the Node. The `allow-all` Policy does.
- For every other machine the host's firewall decides. Allow inbound UDP port 123 there yourself. plexd's [host firewall guard](./host-firewall.md#the-input-port) does not open it.

A marked Node with a public address and an open port 123 answers anyone. Restrict the sources in the host's firewall. plexd limits no source to a rate: it sends one answer per query, never longer than the query, so nobody can use the Node to amplify traffic.

## The Status Report

While the Node is marked, a reporter sends the first of these states that holds with [`PUT /v1/nodes/{id}/time-server-status`](../core/api-endpoints.md#put-time-server-status), as `{"state": "serving"}`:

| State | Holds when | What to do |
|---|---|---|
| `opted_out` | `time_server.enabled` is false | set the switch to `true` and restart plexd, or take the mark away |
| `no_ntp_servers` | plexd has no list: no level sets one, the host pins the key or refuses delivered settings, or the delivered value is invalid and no earlier list is held | read the `ntp_servers` entry of the [agent settings report](../core/agent-settings.md#the-report) |
| `bind_failed` | plexd has a list, and UDP port 123 did not open on `127.0.0.1` or on another address of the host | read the detail of `ntp_servers`, or the Warn `time server: port not opened` for another address |
| `unsynchronised` | the port is open, and plexd has no trusted time | read the reason in the Warn `time server: server gives no time` |
| `serving` | plexd answers with the time | nothing |

The two reports answer two questions. `ntp_servers` reads `applied` when plexd uses the list, also when no server answers, and the Node then reports `unsynchronised` here. When another program holds the port, no list is in force, and the Node reports `bind_failed` and not `no_ntp_servers`, because the port is the cause. A marked Node also reads `bind_failed` until its interfaces could be listed once.

The reporter runs on a goroutine of its own (17l of `plexd up`). It sends at start, at once on every change, and once per `heartbeat.interval` (30 s by default) while nothing changes. The end of the trust in an estimate shows within 15 s. It sends nothing while the Node is not marked and nothing at shutdown: the contract has no stopped state, and the control plane shows `report_stale` once three heartbeat intervals passed without a report. No answer changes the cadence:

| Answer | What the reporter does |
|---|---|
| `200` | It logs Debug `time server status: accepted`. |
| `404` with any code but `time_server_status_node_gone` | The control plane predates the mark. It logs Info `time server status: control plane does not accept time server status reports, retrying every interval` once per run of such answers. |
| `404 time_server_status_node_gone` | The node was removed. It logs Warn `time server status: rejected, this node was removed` on every send. |
| `401` or `403` | It logs Debug `time server status: send failed`. The heartbeat names a refused credential. |
| Anything else, such as `400 malformed_time_server_status`, `501 time_server_status_not_provisioned` or a network error | It logs Warn `time server status: send failed` once per run of failures. |

## Limits

- plexd answers at `127.0.0.1` and not at `localhost`: a client that resolves `localhost` to `::1` gets no answer on a Node without the mark.
- A marked Node serves other machines only when a Policy and the host's firewall allow UDP port 123 (see [Reaching a Marked Node](#reaching-a-marked-node)).
- plexd does not use a server whose root distance is 1 s or more. The root distance is half the server's root delay, plus its root dispersion, plus half the round trip to it. Such a server reads as one that gives no time, although it answers.
- Marked Nodes that stand in one list with the server they follow each count as a server of their own. When that server's clock steps, five or more of them can confirm each other's old time and outvote it until their error bound passes 1 s, less than 2 h 47 min later. Name at most four marked Nodes beside the server they follow.
- An address is safer than a name where the host's resolver checks DNSSEC. That check needs the right time, so a host whose clock is wrong may not resolve the name of the server that would correct it.
- A virtual machine that was paused gives the old time until the next answer of a server, up to 64 s: its clock stood still, and nothing tells plexd so.
- A node whose only server is a mesh address may not get the time back when its clock is wrong. With a wrong clock the state pull can fail at the certificate check, and a [state age limit](../core/reconciliation.md#state-freshness) can keep the stored peers from being restored. The node then has no peer to ask. List a second server that the node reaches without the mesh, or set the clock by hand.
- After an interrupted restore, step 18 removes `desired-state.json`. The mark read at step 4c stays held for that run and is stored again at its first successful pull, but a second restart before a pull starts unmarked. The Node then serves no other machine until a pull carries the mark again.
- After a restart the mesh address opens up to 15 s later than the other addresses. plexd reads the stored mark before it creates the mesh interface, and a scan finds the new address. An NTP server on the mesh is delayed as well: on a host with a default route the first queries leave from another address of the host and get no answer, and plexd asks from the mesh address only after the third miss, about 20 s after the start. A node without another server logs the Warns `time server: server gives no time` and `time server: no trusted time` until then, and a marked one reports `unsynchronised`.
- An address that is not usable yet, such as one in duplicate address detection, gives `EADDRNOTAVAIL`. plexd tries it again at every scan and counts it as no failed opening, so the Node does not report `bind_failed` for it. An IPv6 link-local address whose interface is gone counts the same way.
- A host upgraded with `service.upgrade` keeps the unit an earlier release wrote, without the line that starts `ntpd` first. At the next boot plexd can take the port before the host's `ntpd`, which then exits. On a host with an `ntpd` and a delivered list, run `plexd install`, which writes the unit again, add the [drop-in for the start order](../deployment/bare-metal-packaging.md#unit-file-directives), or pin `ntp_servers`.
- A pull that carries the first mark and the first list may report `no_ntp_servers` once before `unsynchronised` or `serving`, because plexd applies the settings after the mark.
- While a [path change runs on trial](../core/agent-settings.md#trial-and-rollback), the agent settings report holds a changed state of `ntp_servers` back until the trial ends, up to `agent_settings.trial_timeout`. The time server report is not held back, so for that time the two reports can disagree.
- A machine on a network of a marked Node can ask from many made-up addresses of that network. The answers to them fill the send buffer of the socket, so other clients of that one address miss a part of their answers. The Node's other addresses and `127.0.0.1` answer as before.
- plexd speaks plain NTP and cannot tell a server's answer from one that a program on the path forged. See [Security & Trust Model](../../guide/security.md) for what follows from that.

## Log Lines

All carry `component=timeserver`. plexd writes each line when its condition starts and not again while it lasts.

| Level | Message | Attributes | When |
|---|---|---|---|
| Info | `time server: NTP servers in force` | `servers` | A list is in force, and `127.0.0.1` is open |
| Info | `time server: no NTP servers in force` | | The list was withdrawn, or `127.0.0.1` closed |
| Info | `time server: following server` | `server` (the entry of the list), `address`, `stratum` | plexd follows another server |
| Warn | `time server: server gives no time` | `server`, `address`, `reason` | The third miss in a row |
| Info | `time server: server gives time again` | `server`, `address` | The first usable answer after the line above |
| Info | `time server: entry names this host, not asked` | `server` | An entry leads to the host's own addresses alone; in place of `server gives no time` |
| Warn | `time server: servers disagree` | `following`, `outside` (a list of entries) | The span of an entry lies outside the followed group, once every entry has answered or missed |
| Warn | `time server: no trusted time` | | An estimate ended, or a new list gave none within 15 s |
| Info | `time server: mark changed` | `serve` | A pull or the stored state marked the Node, or a pull took the mark away |
| Info | `time server: marked as time server, but time_server.enabled is false` | | The Node is marked and the switch is off |
| Warn | `time server: invalid time_server block, keeping the mark held` | `error` | A pull's `time_server` does not decode or has no `serve`; once until one decodes |
| Warn | `time server: port not opened` | `address`, `error` | An address beside `127.0.0.1` did not open |
| Warn | `time server: interfaces not listed` | `error` | The interfaces of the host could not be listed |
| Warn | `time server: return path not opened` | `server`, `address`, `error` | On macOS, the pinhole to a server on the mesh did not open |
| Info | `time server status: reporter started` | `interval` | plexd started |
| Info | `time server status: control plane does not accept time server status reports, retrying every interval` | `status`, `code` | Once per run of such answers |
| Info | `time server status: control plane accepts time server status reports` | | The first accepted report after the line above |
| Warn | `time server status: rejected, this node was removed` | `code` | On every send |
| Warn | `time server status: send failed` | `error` | Once per run of failures, and at Debug after it |

`time server: port opened` and `time server: port closed` name an `address` beside `127.0.0.1` at Debug, because container hosts add and remove addresses all the time. A read or an answer that fails logs Debug `time server: read failed` or `time server: reply not sent` each time.

A `127.0.0.1` that does not open is logged by the manager of the agent settings, as Warn `delivered agent setting not applied` with `component=agentsettings`, `key=ntp_servers` and the `detail` (see [Log lines](../core/agent-settings.md#log-lines)). `plexd up` logs two lines of its own:

| Level | Message | Attributes |
|---|---|---|
| Warn | `invalid PLEXD_TIME_SERVER_ENABLED, leaving time_server.enabled unchanged` | `value` |
| Warn | `stored time server mark not read` | `error` |

## Wiring in plexd up

`plexd up` builds the time server at step 4c with `timeserver.New`, from the `time_server` section. It hands it the stored mark and gives it to the applier of the agent settings, whose `SetNTPServers` calls `SetServers`, before the stored settings are restored. It registers the dispatch handler after those of the uplink Node and passes `Mark` to the state store's observer. On macOS it sets the return path once the policy is in place. The reporter starts as goroutine 17l at `heartbeat.interval`, and `SetInterval` re-paces it with a delivered `heartbeat_interval` (see [Loops on the Heartbeat Interval](../core/heartbeat-service.md#loops-on-the-heartbeat-interval)). At shutdown `Close` runs beside the uplink listener's `Stop` and before the policy goes.

```go
type Options struct {
	Config Config
	Logger *slog.Logger
	Port   uint16 // 0 is 123
	// Dial opens the socket to one server; nil dials UDP.
	Dial func(ctx context.Context, server netip.AddrPort) (net.Conn, error)
}

type ReturnPath struct {
	Needed func(local, server netip.AddrPort) bool
	Open   func(local, server netip.AddrPort) (func(), error)
}

func New(o Options) *Server
func (s *Server) SetServers(servers []string) error
func (s *Server) SetServe(serve bool)
func (s *Server) Mark() *bool
func (s *Server) SetReturnPath(p ReturnPath)
func (s *Server) State() string
func (s *Server) Changed() <-chan struct{}
func (s *Server) Close()

func DispatchHandler(srv *Server, logger *slog.Logger) reconcile.DispatchHandler
func NewStatusReporter(interval time.Duration, nodeID string, client StatusClient, srv *Server, logger *slog.Logger) *StatusReporter
func (r *StatusReporter) SetInterval(d time.Duration)
func (r *StatusReporter) Run(ctx context.Context) error
```

`SetServers` returns an error while the list is not in force, and its text is the detail the agent settings report. `nil` withdraws the list. The same list again repeats only the check of the port. It waits for no lookup and no answer, because the settings manager calls it with its lock held. `State` is empty while the Node is not marked. `Mark` is nil while no mark was delivered. After `Close`, `SetServers` and `SetServe` open nothing, and `SetServe` still records the mark, so a pull applied during the shutdown stores the right one.

## Tests

`internal/timeserver` tests the packet, the schedule of the queries, every unusable answer and kiss code, the choice of the server, the end of the trust, the replies, the held port, the scan of the addresses, the states and the reporter. The waits run in fake time. `cmd/plexd/cmd` tests that `plexd up` answers from a delivered list, after a restart from the stored one, and that it reports `serving` and `opted_out`.

`TestTimeServer_RealHost` runs on GitHub's macOS and Windows runners alone, in the step `Run real time server tests` of the [CI Workflow](../development/ci-workflow.md): it opens port 123 and is asked by the system's own client. Phase 27 of the [systemd E2E test](../development/systemd-e2e-test.md#_27-time-server) runs the unit against two NTP servers with chrony as the client: a held port, a changed list, a restart without the control plane, a Policy, the mark and the switch. The [Kubernetes E2E test](../development/kubernetes-e2e-test.md) opens the port under the shipped DaemonSet.
