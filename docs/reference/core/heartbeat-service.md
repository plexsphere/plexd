---
title: Heartbeat Service
package: internal/agent
feature: PXD-0025
---

# Heartbeat Service

The `internal/agent` package implements the `HeartbeatService`, which sends periodic heartbeat requests to the control plane and processes directive flags from the response. The same package holds the [`HandshakeReporter`](#handshake-reporter), which reports the WireGuard handshake with each mesh peer at the heartbeat interval.

## Config

| Field      | Type            | Default | Description                    |
|------------|-----------------|---------|--------------------------------|
| `Interval` | `time.Duration` | `30s`   | Heartbeat send interval, until `SetInterval` changes it |
| `NodeID`   | `string`        | —       | Node identifier (required)     |

## Heartbeat Loop

`HeartbeatService.Run(ctx)` operates as follows:

![The heartbeat loop between the HeartbeatService and the control plane. The service sends an initial heartbeat, then loops every 30 seconds, which is configurable, or after the probe delay while it is parked. In each pass it builds a HeartbeatRequest and posts it to /v1/nodes/{id}/heartbeat. On 200 OK the control plane answers with a HeartbeatResponse: if the service is parked, it unparks by calling onCredentialRefused(false); if reconcile is true, it calls TriggerReconcile(); if rotate_keys is true, it calls onRotateKeys(). On 401 Unauthorized the service gets ErrUnauthorized, counts the refusal and parks on the third by calling onCredentialRefused(true). On any other error it logs the error and continues.](../../diagrams/core-heartbeat-loop.svg)

1. Send one heartbeat immediately on start
2. After every send, wait for the interval (`heartbeat.interval`, default 30s, or the value `SetInterval` set last), or for the probe delay while the service is parked (see [Credential Park](#credential-park)). A `SetInterval` while the service waits, and is not parked, restarts the wait: the next heartbeat goes out one new interval after the change
3. When the wait ends, build and send a `HeartbeatRequest`
4. Process the `HeartbeatResponse` directive flags
5. Continue until context is cancelled

`Run()` always returns nil.

## Request Payload

The heartbeat request is built by an optional `buildRequest` function. If not set, a zero-valued `HeartbeatRequest` is sent. The builder typically collects runtime state:

```go
type HeartbeatRequest struct {
    ClientNow         time.Time           `json:"client_now"`
    BinaryChecksum    string              `json:"binary_checksum"`
    BinaryVersion     string              `json:"binary_version"`
    NATSummary        map[string]any      `json:"nat_summary"`
    Features          []string            `json:"features,omitempty"`
    ForwardingBlocked []ForwardingBlocked `json:"forwarding_blocked,omitempty"`
    Platform          *NodePlatform       `json:"platform,omitempty"`
    ControlPlanePath  *ControlPlanePath   `json:"control_plane_path,omitempty"`
}

type ForwardingBlocked struct {
    Path    string `json:"path"`
    ID      string `json:"id,omitempty"`
    In      string `json:"in"`
    Out     string `json:"out"`
    Backend string `json:"backend"`
    Table   string `json:"table"`
    Chain   string `json:"chain"`
    Reason  string `json:"reason"`
}

const FeatureMeshReaddress = "mesh_readdress"

const (
    FeatureAreaRoutes     = "area_routes"
    FeatureAreaForwarding = "area_forwarding"
)

const FeatureDesktopRelay = "desktop_relay"

const FeatureUserAccessPolicy = "user_access_policy"

type NodePlatform struct {
    OS           string `json:"os"`
    Arch         string `json:"arch"`
    Kernel       string `json:"kernel,omitempty"`
    Distribution string `json:"distribution,omitempty"`
}

type ControlPlanePath struct {
    Kind         string `json:"kind"`
    UplinkNodeID string `json:"uplink_node_id,omitempty"`
}

const (
    ControlPlanePathDirect = "direct"
    ControlPlanePathProxy  = "proxy"
    ControlPlanePathUplink = "uplink"
)
```

`NATSummary` is always a non-nil map so it marshals as a JSON object: `{}`
before NAT discovery has a result, otherwise `{"endpoint", "nat_type"}`. A
`null` value is rejected by the control plane.

`Features` lists the features the node declares. A nil or empty list leaves the
member off, so a node that declares nothing sends no `features` member.
`plexd up` computes the list once per
run, after WireGuard setup, and its builder, `buildHeartbeatRequest`, sends it
on every heartbeat. The list holds, in this order:

1. `mesh_readdress` (`api.FeatureMeshReaddress`), when the WireGuard interface
   came up and `wgMgr.CanReaddress()` is true. The control plane moves a node
   to another mesh address only while its latest heartbeat declared it, and the
   node follows the `mesh_ip` of its next pull (see
   [Mesh address changes](../networking/wireguard.md#mesh-address-changes)). A
   node whose interface did not come up, whose controller cannot replace an
   address, or whose interface carries the host `/32` fallback does not declare
   it and is never moved.
2. `area_routes` (`api.FeatureAreaRoutes`), when the WireGuard interface came
   up and `wgMgr.CanRouteAreas()` is true: the mesh IP is IPv4 and the manager
   has the route controller as its peer router, on Linux, macOS and Windows. A
   node with the host `/32` fallback declares it too. The control plane shapes
   a node's peers by its Area only while its latest heartbeat declared it.
3. `desktop_relay` (`api.FeatureDesktopRelay`), on Linux on amd64 and arm64
   alone, the builds that serve desktop sessions, when `tunnel.enabled` and
   `tunnel.desktop_sessions_enabled` allow desktop sessions and the WireGuard
   interface came up, so the relayed path has the mesh address it gathers on.
   It does not depend on `area_routes`. In a Domain whose
   `desktop_direct_path_disabled` setting is on, the control plane issues a
   `desktop` session only on a node whose latest heartbeat declared it (see
   [the relay offer](api-endpoints.md#get-v1-nodes-node-id-sessions-session-id-desktop-relays)).
   Other builds never declare it.
4. `user_access_policy` (`api.FeatureUserAccessPolicy`), on a bridge alone, on
   Linux, macOS and Windows, when `bridge.user_access_enabled` is not `false`
   and `policy.enabled` is on. Such a bridge judges what the devices of a user
   access provider send into the mesh by the provider's `rules`, and reports a
   provider whose rules it cannot apply `down` with `policy_not_applied` (see
   [Policy and Device Traffic](../bridge/user-access-integration.md#policy-and-device-traffic)).
   It does not depend on the WireGuard interface: a bridge that runs on
   although its interface did not come up declares it too, and keeps every
   provider with `rules` down. The control plane opens the destinations of a
   Policy whose source is a provider or a device only while the bridge's latest
   heartbeat declared it.
5. `area_forwarding` (`api.FeatureAreaForwarding`), on Linux alone, when
   `area_routes` is declared, `wireguard.area_forwarding` is not `false`, and
   `ProbeTransit` finds that the forwarding switch of the mesh interface can
   be written, or cannot be written and already reads `1`. The control plane
   counts a marked border Node active only while it declared both. A Linux
   node that declares `area_routes` without it logs
   `area forwarding disabled by wireguard.area_forwarding` or
   `area forwarding unavailable, the forwarding switch of the mesh interface cannot be written`
   at Info at start; macOS and Windows log nothing.

A bridge that can do all five sends
`["mesh_readdress","area_routes","desktop_relay","user_access_policy","area_forwarding"]`,
and a node that is no bridge sends the list without `user_access_policy`. A
node whose WireGuard interface did not come up sends no `features` member,
except a bridge that applies device rules, which sends
`["user_access_policy"]`.
The list is fixed for the run, except `area_forwarding`: the request builder
checks the switch again for every heartbeat and parked probe. A switch plexd
cannot write that drops to `0` withdraws the feature from the next heartbeat
with the Warn
`area forwarding withdrawn, the forwarding switch of the mesh interface cannot be written`,
and one that reads `1` again declares it again. See
[Declaring the features](../networking/wireguard.md#declaring-the-features).

`ForwardingBlocked` lists each direction of a path the node forwards that a
forward chain outside plexd drops and plexd did not open. On every heartbeat
`buildHeartbeatRequest` takes the last report of the Linux
[host firewall guard](../networking/host-firewall.md), its `Blocked()`, so the
member reflects the guard's last check, not a check of its own. A nil or empty
report leaves the member off, so it appears only while a path is blocked. macOS
and Windows build no guard and never send it. An entry looks like this:

```json
{"path":"area_transit","in":"plexd0","out":"plexd0","backend":"nftables","table":"ip filter","chain":"FORWARD","reason":"opening_disabled"}
```

The entries are sorted by `path`, `id`, `in` and `out`, and there are at most
`api.MaxForwardingBlocked` (1,027) of them. See
[The Heartbeat Report](../networking/host-firewall.md#the-heartbeat-report) for
the members and their values.

`Platform` and `ControlPlanePath` are pointers, and `buildHeartbeatRequest`
sets both on every heartbeat, so every heartbeat `plexd up` sends carries the
`platform` and `control_plane_path` members, whatever the node declares. The
control plane shows both on the Node read, in plexctl and in the Console.

`Platform` is the platform the node runs on. `plexd up` reads it once per run
with `hostinfo.Read`, after the binary checksum and before step 8 creates the
heartbeat service: the kernel release and the distribution change only with a
reboot or an upgrade, and either one restarts plexd. `OS` and `Arch` are
`runtime.GOOS` and `runtime.GOARCH` of the running binary. The other two come
from these sources:

| OS | `Kernel` | `Distribution` |
|----|----------|----------------|
| Linux | The release `uname` gives, as `uname -r` prints it (`6.8.0-147-generic`) | The `PRETTY_NAME` of `/etc/os-release`, read up to 64 KiB and unquoted by the rules of os-release(5). A missing file means no distribution, and `/usr/lib/os-release` is not read |
| macOS | Darwin's release from `uname` (`25.1.0`) | `macOS` and the version `sysctl kern.osproductversion` gives (`macOS 26.1`) |
| Windows | `major.minor.build` from `RtlGetVersion` (`10.0.26100`) | `ProductName` and `DisplayVersion` of `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, joined by a space (`Windows Server 2025 Datacenter 24H2`). Windows 11 keeps `Windows 10` in `ProductName`, so a product that starts with `Windows 10` becomes `Windows 11` from build 22000 on |

A containerized plexd reads its own image's `/etc/os-release`. plexd's images
are `gcr.io/distroless/static-debian12`, whose `PRETTY_NAME` is `Distroless`,
so a Kubernetes or Docker node reports the distribution `Distroless` beside the
host's kernel release. plexd adds no hostPath mount, RBAC rule or API-server
call for it. The contract names the `PRETTY_NAME` of `/etc/os-release` as the
distribution.
[plexsphere/plexsphere#1284](https://github.com/plexsphere/plexsphere/issues/1284)
brings its text in line for macOS and Windows, and the control plane accepts
their values unchanged.

The control plane refuses the whole heartbeat with `400 invalid_platform` when
`platform` breaks one of the rules of
[Platform and control-plane path](https://github.com/plexsphere/plexsphere/blob/main/docs/reference/api/plexd-agent-contract.md#platform-and-control-plane-path),
and the node then reads `stale`. `os` and `arch` must match
`^[a-z0-9][a-z0-9_]{0,31}$`, which every `GOOS` and `GOARCH` of a plexd build
does. `kernel` holds 1 to 64 bytes and `distribution` 1 to 128 bytes, each
valid UTF-8 with no rune below U+0020 and no U+007F; U+0080 to U+009F are
allowed, and an empty string means absent. `hostinfo.Read` holds each value to
these rules before it returns it, so a source that fails or gives a value the
control plane refuses costs the node that key, never its heartbeat. A kernel
release that breaks them is left off and never cut, since a cut release would
name another one. A distribution that is not UTF-8 or holds a control
character is left off, and one longer than `api.MaxPlatformDistributionBytes`
(128) bytes is cut at the last whole UTF-8 character within 128 bytes.
`hostinfo.Read` logs what it leaves off, never the refused value, and its lines
carry `component=hostinfo`:

| Level | Message | When |
|-------|---------|------|
| Warn  | `node platform: kernel release not read` | The kernel release cannot be read; carries `error` |
| Warn  | `node platform: kernel release left off, it is not 1 to 64 bytes of UTF-8 without control characters` | The kernel release is longer than `api.MaxPlatformKernelBytes` (64) bytes, is not UTF-8 or holds a control character; carries `bytes`, its length |
| Debug | `node platform: no distribution` | No `/etc/os-release` or no `kern.osproductversion`, a registry that names no product, or an empty value |
| Warn  | `node platform: distribution not read` | Any other read error of the distribution; carries `error` |
| Warn  | `node platform: distribution left off, it is not UTF-8 without control characters` | The distribution is not UTF-8 or holds a control character; carries `bytes`, its length |
| Debug | `node platform: distribution cut` | The distribution was longer than 128 bytes and was cut at the last whole UTF-8 character within them; carries `bytes`, its length before the cut |

After the read, `plexd up` logs once at Info
`heartbeat reports the node platform and control-plane path` with `os`, `arch`,
`kernel` and `distribution`. The path is left out: it can change while plexd
runs. This line carries no `component` key.

`ControlPlanePath` is the path the node reaches the control plane on. The
request builder reads it from the client for every heartbeat with
`client.Path()`, one atomic load, so each heartbeat names the path the client
moved to since the last one. `ControlPlane.Path()` returns the path of the
active route (see
[Paths to the Control Plane](control-plane-client.md#paths-to-the-control-plane)):
`{"kind":"direct"}`, `{"kind":"proxy"}` when that route is the HTTP proxy
(`api.proxy_url`, `--api-proxy` or `PLEXD_API_PROXY`, or the `proxy` the
[agent settings](agent-settings.md#applying) deliver in their place), or
`{"kind":"uplink","uplink_node_id":"<id>"}` when it is an uplink Node. It never
names the proxy or an address, so no URL, host or credentials reach the
heartbeat, and the client never ranks a route through the node itself.
The control plane refuses a `kind` that does not match
`^[a-z][a-z0-9_]{0,31}$`, an `uplink_node_id` on another kind than `uplink`,
and for `uplink` an `uplink_node_id` that is missing, is not a UUID of 36
characters or is the Node's own id, with `400 invalid_control_plane_path`.

## Response Handling

The control plane returns a `HeartbeatResponse` with directive flags:

```go
type HeartbeatResponse struct {
    AcceptedAt time.Time `json:"accepted_at"`
    Reconcile  bool      `json:"reconcile"`
    RotateKeys bool      `json:"rotate_keys"`
}
```

On acceptance, `accepted_at` is logged at **debug** level alongside the local
send time so operators can estimate the clock skew between the node and the
control plane.

| Flag          | Action                                              |
|---------------|-----------------------------------------------------|
| `reconcile`   | Call `ReconcileTrigger.TriggerReconcile()`           |
| `rotate_keys` | Call the `onRotateKeys` callback                    |

## Error Handling

### 401 Unauthorized

A heartbeat answered `401` (`api.ErrUnauthorized`) counts as a refusal of the node's credential, whatever its problem code. The control plane answers `nsk_invalid` for a removed Node and `nsk_revoked` for a revoked credential, the mock API server answers `unauthorized`, and an older control plane sends no code. Only the heartbeat counts refusals: a `401` on another route is logged by its caller and does not count.

A refusal below `CredentialRefusedThreshold` (3) logs a Warn with the count. Three refused heartbeats with no accepted heartbeat between them park the service (see [Credential Park](#credential-park)). Only an accepted heartbeat resets the count.

### Clock Skew

When the heartbeat is rejected with the `clock_skew` problem code — the control plane found `client_now` more than 60s from its own time — the service logs at **error** level, instructing the operator to synchronize the system clock via NTP. There is no extra retry; the next attempt is the next 30s tick, or the next probe while parked.

### A Control Plane That Predates a Heartbeat Member

A control plane that predates the `features`, `forwarding_blocked`, `platform` or `control_plane_path` member decodes the heartbeat with unknown members refused, and answers `400 malformed_heartbeat_request` for every heartbeat that carries it. When a heartbeat that carried `Features`, `ForwardingBlocked`, `Platform` or `ControlPlanePath` is rejected with that code, the service logs `agent: heartbeat: rejected as malformed, a control plane that predates the features, forwarding_blocked, platform or control_plane_path member refuses it; upgrade the control plane` at **error** level, with `error`. The next heartbeat is sent unchanged, every member included: there is no fallback that leaves a member off (see [Upgrade order](#upgrade-order)). `plexd up` sends `platform` and `control_plane_path` on every heartbeat, so against a control plane without [plexsphere/plexsphere#1283](https://github.com/plexsphere/plexsphere/pull/1283) every heartbeat of a release after v0.44.0 logs this line, whatever the node declares. The same code for a heartbeat that carries none of the four members is logged as any other failed send.

### Other Errors

Non-401 errors are logged at error level. They leave the refusal count unchanged, because they say nothing about the credential. The heartbeat loop continues after the configured interval, or, while parked, after the doubled probe delay.

## Credential Park

Parking calls the `onCredentialRefused` callback with `true` and logs one Error line that names the cause and the way to enrol again. In `plexd up` the callback marks the shared control-plane client refused first, so no loop sends between the decision and the gate. From then on every request that presents the NSK bearer fails locally with `api.ErrCredentialRefused` before any I/O (see [Authentication](control-plane-client.md#authentication)). The heartbeat is exempt, and so is `POST /v1/register`, which carries no bearer. The callback then sets the node-API metadata key `control_plane_credential` to `refused`, which `plexd status` reports, and turns `/readyz` to `503` with `not ready: node credential refused` (see [health](configuration.md#health)).

The data plane stays up while parked: the WireGuard interface, the peers, the firewall, the mesh server and the local node API keep running.

`CredentialRefusedThreshold` and `MaxCredentialProbeInterval` are constants, not configuration keys. The parked state is not persisted: a restarted agent starts unparked and parks again within three heartbeats if the credential is still refused.

### Probe Schedule

While parked, the heartbeat is a probe of the credential. The first probe goes out twice the interval in force after parking. Every probe that fails, refused or otherwise, doubles the delay. No delay exceeds `MaxCredentialProbeInterval` (1h), the first one included. A `SetInterval` while parked leaves the probe delay alone: the service keeps its schedule, and the new interval applies once a probe is accepted.

At the default 30s interval the agent parks on the third refused heartbeat, about 60s after the first. It then probes 1, 3, 7, 15, 31 and 63 minutes after parking, and hourly after that.

### Resume and Recovery

A probe answered `200` unparks the service: it calls `onCredentialRefused(false)`, logs one Info line and returns to the interval in force. The `reconcile` and `rotate_keys` flags of that response are handled as on any accepted heartbeat. Every other loop resumes on its next cycle without a restart, the SSE stream included: while parked it retries behind the gate, which refuses each connect before any request, and it reconnects at its next attempt after the resume, within 75s while it backs off, or within 60s once it is in the polling fallback (see [Failure Classification](control-plane-client.md#failure-classification)).

A control-plane fault that refuses every NSK parks the agent the same way, and the next accepted probe clears it with no operator action. The credential of a removed Node is not accepted again. To enrol the machine again, run `plexd deregister`, provide a fresh bootstrap token, and restart plexd (see [Troubleshooting](../../guide/troubleshooting.md#node-removed-from-the-control-plane)).

### Quiet Failure Logs

While parked, the loops that call the control plane on every cycle fail locally on every cycle. These lines then drop to Debug, from Warn or, for `poll failed`, from Error, with the same message and attributes, so the park line is the one an operator sees:

| Message | Source |
|---------|--------|
| `FetchState failed` | `internal/reconcile`: the state pull |
| `agent: handshake report: send failed` | `internal/agent`: the handshake reporter |
| `agent: capability report: send failed` | `internal/agent`: the [capability reporter](../actions/remote-actions-hooks.md#retries), which keeps a pending manifest and retries it about every 5 seconds, so it delivers within about one such delay of the mark lifting |
| `agent: key rotation: resubmitting the staged rotation failed, retrying` | `internal/agent`: the key-rotation recovery sweep, which resubmits a staged rotation key with a backoff capped at 2 minutes |
| `endpoint report failed` | `internal/nat`: the endpoint discoverer |
| `nat: endpoint candidates: send failed` | `internal/nat`: the endpoint candidate publisher |
| `relay status: send failed` | `internal/bridge`: the relay status reporter, in bridge mode |
| `policy status: send failed` | `internal/policy`: the [policy status reporter](../networking/network-policy.md#policy-status-report), which sends again on every tick while its last send failed |
| `metrics report failed`, `local metrics report failed` | `internal/metrics` |
| `log report failed`, `local log report failed` | `internal/logfwd` |
| `audit report failed`, `local audit report failed` | `internal/auditfwd` |
| `buffer overflow, dropping oldest entries` | `internal/logfwd` and `internal/auditfwd`: the forwarder buffer, which repeats the line on every collect cycle once the refused reports have filled it |
| `using cached credential` | `internal/metrics`, `internal/logfwd` and `internal/auditfwd`: the local endpoint's credential fetch. A decrypt failure still logs at Warn |
| `report delete failed`, `report put failed` | `internal/nodeapi`: the report sync |
| `SSE credential refused, backing off` | `internal/api`: the event stream's reconnect engine, which keeps retrying behind the gate on its backoff. A `401` from the control plane logs it at Warn |
| `poll failed` | `internal/api`: the event stream's polling fallback, which the engine enters after 5 minutes of failed connects |

A failure line drops to Debug only when its error is `api.ErrCredentialRefused`, and the overflow line only while the forwarder's last report failed that way, which happens only while the heartbeat is parked. Every other error at these sites, and every other overflow, keeps its Warn, and `poll failed` its Error. Nothing else changes: the loops keep their buffers, their dirty report keys and their cadence, and deliver what those buffers still hold on resume. The log and audit forwarders and the metrics manager hold at most twice their batch size and drop the oldest entries beyond that, so a long park leaves only the newest ones to deliver.

Every other control-plane call keeps its logging, because none fails on every cycle while parked. Edge-PSK fetches, execution callbacks, session reports and integrity-violation reports (filed when a hook delivered for execution fails its pinned checksum) are started by a state pull, which the gate refuses, so nothing new starts while parked. Work a pull started before the park, such as an open session or a running action, logs a refused callback once per event. A secret request through the local node API is answered `503` and logs `secret fetch failed` at Error, once per request. The key-rotation sweep's `agent: key rotation: reusing the staged rotation key` repeats with each resubmit and stays at Info, because it is not a failure line.

### Logging

Every heartbeat line carries `component=heartbeat`.

| Level | Message | When |
|-------|---------|------|
| Warn  | `agent: heartbeat: credential refused` | A refused heartbeat below the threshold; carries `error`, `consecutive` and `threshold` |
| Error | `agent: heartbeat: node credential refused, the Node was removed from the control plane or its credential revoked; control-plane calls suspended` | The service parks; carries `node_id`, `code` (the problem code, empty when the answer carries none), `consecutive`, `next_probe` and `enrol_again` (`run 'plexd deregister', provide a fresh bootstrap token, and restart plexd`) |
| Debug | `agent: heartbeat: probe refused` | A probe is refused while parked; carries `error` and `next_probe` |
| Info  | `agent: heartbeat: node credential accepted again, control-plane calls resumed` | A probe is accepted and the service unparks |
| Error | `agent: heartbeat: rejected for clock skew, synchronize the system clock via NTP` | `400 clock_skew`; carries `error` |
| Error | `agent: heartbeat: rejected as malformed, a control plane that predates the features, forwarding_blocked, platform or control_plane_path member refuses it; upgrade the control plane` | `400 malformed_heartbeat_request` for a heartbeat that carried `features`, `forwarding_blocked`, `platform` or `control_plane_path`; carries `error` |
| Error | `agent: heartbeat: send failed` | Any other failed send but a `401`; carries `error` |

## Callbacks

| Method                | Signature      | Description                                |
|-----------------------|----------------|--------------------------------------------|
| `SetReconcileTrigger` | `ReconcileTrigger` | Reconciler to trigger on `reconcile=true` |
| `SetOnCredentialRefused` | `func(refused bool)` | Called with `true` when the service parks and with `false` when a probe is accepted again |
| `SetOnRotateKeys`     | `func()`       | Called on `rotate_keys=true`               |
| `SetBuildRequest`     | `func() HeartbeatRequest` | Custom request builder          |
| `SetInterval`         | `time.Duration` | Changes the interval while `Run` runs; a value of 0 or less is ignored. `Run` takes it at its next select, and a value set before `Run` applies from the first wait. A parked service keeps its probe delay (see [Probe Schedule](#probe-schedule)). Safe for concurrent use; see [Loops on the Heartbeat Interval](#loops-on-the-heartbeat-interval) |

## Handshake Reporter

`HandshakeReporter` (`internal/agent/handshakes.go`) reports, for every mesh peer, the age of the latest completed WireGuard handshake and the endpoint WireGuard used for it to `POST /v1/nodes/{node_id}/handshakes`. The control plane derives each mesh edge's status, mode, handshake age and endpoint from these reports, and turns an endpoint at least two nodes report for the same peer into a peer-observed endpoint on the pulls of every node of the Domain except that peer (see [Peer-observed endpoints](../networking/peer-endpoint-exchange.md#peer-observed-endpoints)). An entry also carries `rtt_microseconds`, the round-trip time to the peer through the tunnel, when the [round-trip probe](../networking/wireguard.md#round-trip-probe) holds a value for the peer. The control plane ranks a pair's relays by it and shows it on the mesh edge. The entry of a bridge that holds a [shared subnet](../networking/wireguard.md#shared-subnets) carries `shared_subnets`, the subnets of the pull's `shared_subnets` block the node routes through that bridge, so an operator can tell a node that failed over from one that did not. See [Control Plane API Endpoints](api-endpoints.md#mesh-edge-health) for the wire format and status codes.

```go
func NewHandshakeReporter(interval time.Duration, nodeID string, client HandshakeReportClient, source MeshPeerStatsSource, logger *slog.Logger) *HandshakeReporter

func (r *HandshakeReporter) Run(ctx context.Context) error
func (r *HandshakeReporter) SetInterval(d time.Duration)
```

A non-positive `interval` becomes `DefaultHeartbeatInterval` (30s). `SetInterval` changes the interval while `Run` runs and ignores a value of 0 or less; `Run` takes it at its next select, restarts its ticker and sends the next report one new interval after the change, and a value set before `Run` applies from the first tick. Every log line carries `component=handshake-report`. `Run` returns nil once its context is done.

### Cadence

The reporter is a loop of its own that ticks at the heartbeat interval, `heartbeat.interval` or a delivered `heartbeat_interval` (see [Loops on the Heartbeat Interval](#loops-on-the-heartbeat-interval)). It does not ride on the heartbeat request, because a slow report would then delay the liveness signal. It sends nothing when `Run` starts, since no handshake can exist yet, and then reports on every tick. A tick with no handshake sends `"peers": []`: the contract asks for one report per heartbeat interval, and an empty report is valid and records nothing.

`plexd up` starts the reporter only when the WireGuard interface came up. Otherwise it logs `wireguard unavailable, skipping peer reconcile handler, handshake reports, tunnel metrics, endpoint selection and endpoint candidates` and sends no report. The report has no configuration key of its own: it follows the heartbeat interval.

A failed report is never retried within its tick. The next tick reads the device again and builds a fresh body with a fresh `observed_at` and fresh ages, because the control plane anchors each age on its own receive time and a replayed age would make the handshake look newer than it was. There is no final report on shutdown either.

Each tick runs these steps in order:

1. Read `MeshPeerStats()` from the source. A read error logs a Warn and sends nothing this tick.
2. Take `observed_at` from the clock, in UTC. It is taken after the read, so no age comes out negative on a steady clock.
3. Build the body with `buildHandshakeReport`.
4. Send it with `ReportHandshakes`.
5. Classify the answer: a cancelled context returns silently, a not-served answer logs only on the transition into that state (see [Not-served behavior](#not-served-behavior)), and every other answer logs one of the lines below.

### Build rules

`buildHandshakeReport(observedAt time.Time, stats []wireguard.MeshPeerStat) (req api.HandshakeReportRequest, skipped, truncated, sharedCut int)` turns the device read into the request body. `req.Peers` is never nil. One bad entry gets the whole report refused with a `400`, so the builder applies the contract's rules before anything is sent:

| Peer | Result |
|------|--------|
| `LastHandshake` is zero | Left out without a count: the contract omits a peer with no handshake |
| `NodeID` is not a UUID, or is `00000000-0000-0000-0000-000000000000` | Left out and counted in `skipped`: one such ID gets the whole report refused with `400 malformed_handshake_report` |
| Endpoint is invalid, has port 0, or an unspecified address | Left out and counted in `skipped` |
| Endpoint is an IPv4-mapped IPv6 address (`[::ffff:198.51.100.7]:51820`) | Unmapped to `198.51.100.7:51820`; otherwise the control plane's `mode: relayed` comparison against each of the peer's plain-IPv4 relays never matches |
| Endpoint carries an IPv6 zone (`[fe80::1%eth0]:51820`) | Zone stripped to `[fe80::1]:51820`. The control plane refuses a zoned endpoint with `400 handshake_endpoint_unparseable` for the whole report, and leaving the peer out instead would make a working link-local edge read `never_reported` |
| `NodeID` appears twice | The entry with the smaller age is kept, with its own `rtt_microseconds` and `shared_subnets` or without them, as that entry has them |
| `RTT` is above zero | The entry carries `rtt_microseconds`, rendered by `rttMicroseconds` |
| `RTT` is zero or negative | The entry carries no `rtt_microseconds`, so it holds the three required members alone, or beside `shared_subnets` |
| `SharedSubnets` holds entries | The entry carries `shared_subnets`, the list in the stat's order: the shared subnets whose holder the peer is, sorted by address and then by prefix length |
| `SharedSubnets` holds more than `api.MaxHandshakeSharedSubnets` (256) entries | The list is cut after its 256th entry, and the entries left out are counted in `sharedCut` |
| `SharedSubnets` is nil or empty | The entry carries no `shared_subnets`, which the control plane reads as none and clears what it stored for the edge |

The endpoint is rendered with `netip.AddrPort.String()`, which puts an IPv6 host in brackets. The age is `observedAt` minus `LastHandshake`, floored to whole seconds, so 4.9s reports as 4. A negative age, from a wall clock stepped back, reports as 0, and an age above `math.MaxInt32` reports as 2147483647.

`rtt_microseconds` comes from `MeshPeerStat.RTT`, the latest value of the [round-trip probe](../networking/wireguard.md#round-trip-probe), through `rttMicroseconds(d time.Duration) *int32`. It returns nil for `d <= 0`, which the device read uses for a peer without a value, and the member then stays off the wire. Otherwise it returns `d` in whole microseconds, truncated, raised to 1 when below, since a time under a microsecond is still a measurement and the contract refuses 0, and capped at 2147483647 (`math.MaxInt32`), the contract's ceiling. So 23.4 ms reports as 23400, 300 ns as 1 and 3000 s as 2147483647.

Entries are sorted by age ascending, then by `peer_node_id`. Beyond `api.MaxHandshakeReportPeers` (4096) the oldest entries are cut and counted in `truncated`, so the report keeps the most recent handshakes.

`shared_subnets` comes from `MeshPeerStat.SharedSubnets`, which the WireGuard manager fills for the bridge that holds each [shared subnet](../networking/wireguard.md#shared-subnets) when the device is read. The manager accepted each subnet as an IPv4 prefix without host bits and keeps it once, in canonical form, so the builder copies the list onto the entry in its order. A peer without a completed handshake has no entry, so a subnet held by a bridge that never connected is not reported. The member travels only for a subnet a pull named in `shared_subnets`: against a control plane that predates the block no entry carries it.

### Not-served behavior

A control plane that predates the operation answers `404`, and one that has not wired its handshake recording service answers `501 handshakes_not_provisioned`. `api.IsHandshakeReportNotServed` is true for both. The reporter logs the not-served line once, on the transition into that state, and keeps trying every tick. When a report is accepted again it logs the recovery line once and clears the state. This is the pattern `PlatformReporter` uses for `501 observability_ingest_not_provisioned`. Every other failure, a `501` with another code included, logs at Warn or Error on every tick it occurs, except `api.ErrCredentialRefused` while the heartbeat is parked, which logs `agent: handshake report: send failed` at Debug (see [Quiet Failure Logs](#quiet-failure-logs)).

### Upgrade order

No plexd release through v0.38.0 sends `rtt_microseconds`. The control plane decodes a report with unknown fields refused, so a control plane older than [plexsphere/plexsphere#1145](https://github.com/plexsphere/plexsphere/pull/1145) refuses every report of a plexd that sends the member with `400 malformed_handshake_report` and records nothing of it, its handshake ages and endpoints included. The reporter logs that as any failed send: `agent: handshake report: send failed` at Warn, with an `error` that starts with `api: HTTP 400 (malformed_handshake_report):`, on every tick whose report carries the member, until the control plane is upgraded. Per the author there is no fallback: the reporter does not detect such a control plane and does not leave the member off for it. Upgrade the control plane first.

A pair measures each other only when both nodes run a plexd with the probe. A peer on an older plexd, a plain WireGuard peer and a node whose host firewall drops UDP port 7911 answer no probe, so the node reports them with their handshake age and endpoint and without `rtt_microseconds`. The control plane takes either end's value for a node and a relay bridge: when the node reports no time for the bridge, the time the bridge reports for the node counts. One answering side is therefore enough for the ranking, and a pair whose nodes report no round-trip time dials its relays in the Domain order.

No plexd release through v0.38.0 sends `shared_subnets` either, and a control plane that predates the member refuses a report that carries it with `400 malformed_handshake_report`, as an unknown member, and records nothing of that report. The reporter has no fallback for it either, as it has none for `rtt_microseconds`, and needs none: it sends the member only for a subnet a pull named in `shared_subnets`, which such a control plane never does. During a rolling deploy of a control plane that gains the member, a report with the member can reach a replica that refuses it. The reporter logs `agent: handshake report: send failed` for that tick, and the next tick builds a fresh report. A node on v0.38.0 or older beside upgraded nodes reports no `shared_subnets` and routes each shared subnet through its carrier.

The heartbeat follows the same rule. No plexd release through v0.39.0 sends the heartbeat's `features` member. The control plane decodes a heartbeat with unknown members refused, so a control plane that predates the member refuses every heartbeat of a plexd that declares a feature, such as `mesh_readdress` or `area_routes`, with `400 malformed_heartbeat_request` and records none of them. The node then reads as offline there, and it receives no `reconcile` or `rotate_keys` flag until the control plane is upgraded. The service logs the refusal at Error on every heartbeat (see [A Control Plane That Predates a Heartbeat Member](#a-control-plane-that-predates-a-heartbeat-member)) and sends the next one unchanged. Per the author there is no fallback: the service does not detect such a control plane and does not leave the member off for it. Upgrade the control plane first. A node that declares nothing, because its WireGuard interface did not come up, sends no `features` member, so with a release through v0.44.0 it is not affected; a later release is refused for its `platform` and `control_plane_path` members (see below). A node whose interface carries the host `/32` fallback declared nothing in earlier releases and declares `area_routes` now, so against such a control plane its heartbeats are refused as well; the same rule holds: the control plane is upgraded first. A control plane that reads `features` accepts a name it does not know, so one that predates device rules refuses no heartbeat for `user_access_policy`. A control plane that predates the pull's `mesh_ip` member leaves it out, and the node keeps its address.

No plexd release through v0.43.0 sends the heartbeat's `forwarding_blocked` member, and the same rule holds for it. A control plane that predates [plexsphere/plexsphere#1228](https://github.com/plexsphere/plexsphere/issues/1228) refuses every heartbeat that carries it with `400 malformed_heartbeat_request`, and the service logs the same Error line. The member is `omitempty`, so only a Linux node whose host firewall drops a path it forwards, and which plexd did not open, sends it: a node that declares `area_forwarding` or runs a bridge, on a host whose firewall plexd may not or cannot open, such as one with `policy.open_host_firewall: false`, `policy.enabled: false` or a legacy iptables table that drops the path (see [Host Firewall Guard](../networking/host-firewall.md)). There is no fallback for it either. Upgrade the control plane first.

No plexd release through v0.44.0 sends the heartbeat's `platform` or `control_plane_path` member, and the same rule holds for both. Unlike `features` and `forwarding_blocked`, they are not left off for any node: every heartbeat of a release after v0.44.0 carries both (see [Request Payload](#request-payload)). A control plane without [plexsphere/plexsphere#1283](https://github.com/plexsphere/plexsphere/pull/1283) therefore refuses every heartbeat of every node of such a release with `400 malformed_heartbeat_request`, whatever the node declares, so a node that declares nothing or has nothing blocked is refused too. The service logs the same Error line on every heartbeat and has no fallback for these members either. Upgrade the control plane first.

### Logging

| Level | Message | When |
|-------|---------|------|
| Info  | `agent: handshake report: started` | `Run` starts; carries `interval` |
| Warn  | `agent: handshake report: read peer stats failed` | The device read failed; carries `error`. Nothing is sent that tick |
| Debug | `agent: handshake report: skipped peers` | `skipped > 0`; carries `count` |
| Warn  | `agent: handshake report: more peers than the contract allows, reporting the most recent` | `truncated > 0`; carries `peers` and `max` |
| Warn  | `agent: handshake report: more shared subnets than the contract allows` | `sharedCut > 0`; carries `count`, the number of shared subnets left out over all entries, and `max` (256) |
| Info  | `agent: handshake report: control plane does not accept handshake reports, retrying every interval` | The first not-served answer; carries `status` and `code` |
| Error | `agent: handshake report: rejected for clock skew, synchronize the system clock via NTP` | `400 handshake_clock_skew`: `observed_at` is more than 60s from the control plane's time |
| Debug | `agent: handshake report: send failed` | `api.ErrCredentialRefused`: the heartbeat is parked and no request was sent; carries `error` |
| Warn  | `agent: handshake report: send failed` | Any other failure except a refused credential; carries `error` |
| Info  | `agent: handshake report: control plane accepts handshake reports` | The first accepted report after a not-served answer |
| Debug | `agent: handshake report: accepted` | Every accepted report; carries `sent`, `with_rtt` (the number of sent entries that carry `rtt_microseconds`), `with_shared_subnets` (the number of sent entries that carry `shared_subnets`), `recorded`, `ignored` and `accepted_at` |

## Integration Wiring

In `plexd up`, the heartbeat service is wired as follows:

```
HeartbeatService
├── client: ControlPlane (sends heartbeat RPCs)
├── reconcileTrigger: Reconciler (triggers state reconciliation)
├── buildRequest: buildHeartbeatRequest (the platform from hostinfo.Read, read once per run; the path from client.Path(), read for every heartbeat)
├── onCredentialRefused: credentialRefusedPublisher (marks the shared client refused, then the node-API cache and the health listener; set at step 12, once the node API server exists)
└── onRotateKeys: starts a mesh key rotation (rotator.Rotate) in its own goroutine; the Domain signing key arrives with the state pull's signing_key block instead
```

The handshake reporter starts after the heartbeat goroutine (step `17a`), only when the WireGuard interface came up:

```
HandshakeReporter
├── interval: heartbeat.interval (the heartbeat config with defaults applied), re-paced through the interval fan-out
├── nodeID: registration identity
├── client: ControlPlane (sends ReportHandshakes RPCs)
└── source: wireguard.Manager (MeshPeerStats reads the device and the round-trip probe's values)
```

On the same condition step `17f` starts `wgMgr.RunRTTProbe(ctx, hbCfg.Interval)`, the [round-trip probe](../networking/wireguard.md#round-trip-probe), whose values `MeshPeerStats` hands to the reporter as `MeshPeerStat.RTT`. It runs at the same interval, its first round half an interval after it starts, so a round's answers are in before the report that follows. `wgMgr.SetRTTProbeInterval` keeps that phase when the interval changes: the next round runs half the new interval after the change, and the handshake reporter's next report one new interval after it.

## Loops on the Heartbeat Interval

`heartbeat.interval` paces thirteen loops. The `heartbeat_interval` the [agent settings](agent-settings.md#the-settings) deliver re-paces all of them while plexd runs, without a restart, so the delivered value means what the local key means:

| Loop | Package | Setter | Started by `plexd up` |
|------|---------|--------|-----------------------|
| `HeartbeatService` | `internal/agent` | `SetInterval` | Step 17, on every node |
| `HandshakeReporter` | `internal/agent` | `SetInterval` | Step 17a, when the WireGuard interface came up |
| `RelayStatusReporter` | `internal/bridge` | `SetInterval` | Step 17d, in bridge mode ([Relay Status Report](../bridge/nat-relay.md#relay-status-report)) |
| `IngressStatusReporter` | `internal/bridge` | `SetInterval` | Step 17d, in bridge mode ([Ingress Status Report](../bridge/public-ingress.md#ingress-status-report)) |
| `UserAccessStatusReporter` | `internal/bridge` | `SetInterval` | Step 17d, in bridge mode ([User Access Status Report](../bridge/user-access-integration.md#user-access-status-report)) |
| `SiteToSiteStatusReporter` | `internal/bridge` | `SetInterval` | Step 17d, in bridge mode ([Site-to-Site Status Report](../bridge/site-to-site-vpn.md#site-to-site-status-report)) |
| `DesktopRelayStatusReporter` | `internal/bridge` | `SetInterval` | Step 17d, in bridge mode ([Desktop Relay Status Report](../bridge/desktop-relay.md#desktop-relay-status-report)) |
| `StatusReporter` | `internal/policy` | `SetInterval` | Step 17e, on every node ([Policy status report](../networking/network-policy.md#policy-status-report)) |
| `Manager.RunRTTProbe` | `internal/wireguard` | `SetRTTProbeInterval` | Step 17f, when the WireGuard interface came up ([Round-trip probe](../networking/wireguard.md#round-trip-probe)) |
| `Guard` | `internal/hostfw` | `SetInterval` | Step 17g, on Linux ([Host Firewall Guard](../networking/host-firewall.md)) |
| `StatusReporter` | `internal/uplink` | `SetInterval` | Step 17h, on every node ([The Status Report](../networking/uplink-node.md#the-status-report)) |
| `StatusReporter` | `internal/timeserver` | `SetInterval` | Step 17l, on every node ([The Status Report](../networking/time-server.md#the-status-report)) |
| `statusReportPublisher` | `cmd/plexd/cmd` | `SetInterval` | Step 19a, the per-key status reports of the node API |

Each loop holds a `pace.Setter` (`internal/pace`, a package that imports nothing of plexd):

```go
func NewSetter() *Setter
func (s *Setter) Set(d time.Duration)          // never blocks; d <= 0 is ignored; the latest value wins
func (s *Setter) Changed() <-chan time.Duration // the same channel for the life of s
```

The zero value is ready to use, so a loop built as a struct literal takes a value too, and a nil `*Setter` ignores `Set` and returns a channel that never delivers. `Set` replaces a value the loop has not taken yet, so a loop sees only the latest. Each loop selects on `Changed()` beside its ticker or timer, stores the value and resets the ticker or timer, so the next tick comes one new interval after the change. At the top of its `Run` the loop takes a value already waiting without blocking, so a value set before `Run` applies from the first tick, and a loop's `started` line, where it logs one, names it as `interval`. Two loops differ: a parked `HeartbeatService` keeps its probe delay (see [Probe Schedule](#probe-schedule)), and `RunRTTProbe` runs its next round half the new interval after the change and one round per new interval after that, the phase it starts with, so a round's answers stay in before the handshake report that follows. A loop's other timers, such as the 5 s gap of the bridge reporters' on-change sends, keep their constants.

`plexd up` hands a delivered interval to the loops through `intervalFanout` (`cmd/plexd/cmd/agent_settings.go`), which a mutex guards. Each loop registers its setter with `add`, under a name such as `heartbeat` or `round-trip probe`, where `plexd up` builds it, and the agent settings applier's `SetHeartbeatInterval` calls `set`, which calls every registered setter. `add` replays the last `set` to a loop that registers after it, so no constructor changes its arguments: after `Restore`, the fan-out carries the manager's `HeartbeatInterval()` when it differs from the local value, and a restored interval reaches every loop built later. A loop `plexd up` does not start, such as a bridge reporter outside bridge mode, does not register. The manager calls `SetHeartbeatInterval` only when the interval in force changes, so a pull that repeats the interval resets no ticker. The values `plexd up` passes to the constructors keep the local interval; only each loop's own copy changes. See [Applying a delivered setting](agent-settings.md#applying).

## Interfaces

```go
type HeartbeatClient interface {
    Heartbeat(ctx context.Context, nodeID string, req HeartbeatRequest) (*HeartbeatResponse, error)
}

type ReconcileTrigger interface {
    TriggerReconcile()
}

type HandshakeReportClient interface {
    ReportHandshakes(ctx context.Context, nodeID string, req api.HandshakeReportRequest) (*api.HandshakeReportResponse, error)
}

type MeshPeerStatsSource interface {
    MeshPeerStats() ([]wireguard.MeshPeerStat, error)
}
```

All four interfaces are small and testable. The `HeartbeatClient` and `HandshakeReportClient` are satisfied by `*api.ControlPlane`, `ReconcileTrigger` by `*reconcile.Reconciler`, and `MeshPeerStatsSource` by `*wireguard.Manager`.
