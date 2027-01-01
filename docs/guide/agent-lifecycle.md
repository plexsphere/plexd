---
title: Agent Lifecycle
---

# Agent Lifecycle

> For architecture diagrams and platform support, see [Architecture](/guide/architecture). For a visual overview of communication channels, see [Platform Communication & Mesh](/guide/platform-communication).

![The agent starts, computing the binary checksum and scanning the hooks, then registers, configures tunnels and runs NAT discovery with STUN. It then enters the connected steady state, in which it runs the heartbeat, the NAT refresh, reconciliation, the SSE stream, policy enforcement, the observation of logs and audit, the access proxy, the action dispatcher, the hook file watcher and the node API server. On shutdown or a command it moves to shutdown: it stops accepting new work, drains in-flight executions for up to 30 seconds and then cancels them, tears down the tunnels and stops its subsystems. The local identity is kept.](../diagrams/architecture-agent-lifecycle.svg)

1. **Start** - Read config, locate bootstrap token, compute binary SHA-256 checksum, scan and checksum all declared hooks.
2. **Register** - POST the bootstrap token and the public key to the control plane (`POST /v1/register`); receive the node identity, the keys and a peer snapshot. Capabilities (binary info, available actions, hooks with checksums) are not part of registration: plexd publishes them afterwards with `PUT /v1/nodes/{node_id}/capabilities`.
3. **Configure Tunnels** - Set up mesh interfaces and establish tunnels to all authorized peers.
4. **NAT Discovery** - Determine public endpoint via STUN and report it to the control plane, which returns a freshness deadline (`stale_after`) that schedules the next report. Peer endpoints arrive separately via SSE.
5. **Connected** - Enter steady state: send heartbeats, stream peer/policy/action/state updates via SSE, report observability data, forward logs, collect audit data, serve access requests, dispatch actions, watch hook files for changes, serve node API, refresh STUN endpoints, reconcile periodically.
6. **Shutdown** - On a shutdown signal or explicit command: graceful local shutdown with cleanup (see details below).

## Steady State

### Heartbeat Protocol

plexd sends a heartbeat to the control plane at `heartbeat.interval` (default 30s) via `POST /v1/nodes/{node_id}/heartbeat`.

Heartbeat payload:

```json
{
  "client_now": "2026-07-19T19:32:35Z",
  "binary_checksum": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "binary_version": "1.2.3",
  "nat_summary": { "endpoint": "203.0.113.10:51820", "nat_type": "full_cone" },
  "features": ["mesh_readdress", "area_routes", "desktop_relay", "area_forwarding"],
  "platform": { "os": "linux", "arch": "amd64", "kernel": "6.8.0-147-generic", "distribution": "Ubuntu 24.04.1 LTS" },
  "control_plane_path": { "kind": "direct" }
}
```

`nat_summary` is always a JSON object — `{}` before NAT discovery has a result. `features` names what the node declares it can do, in this order:

- `mesh_readdress`, when it can follow a move to another mesh address while it runs: the WireGuard interface came up with the Domain mesh CIDR, and its controller can replace an address (see [Mesh Address Changes](#mesh-address-changes)).
- `area_routes`, when the WireGuard interface came up with an IPv4 mesh IP and a route controller, on Linux, macOS and Windows: the node then follows its Area, and the control plane gives it the peers of its own Area and routes to the other Areas through border Nodes (see [Areas](#areas)).
- `desktop_relay`, on Linux on amd64 and arm64 alone, when the configuration allows desktop sessions (`tunnel.enabled` and `tunnel.desktop_sessions_enabled` are not `false`) and the WireGuard interface came up: the node fetches a relay offer for every desktop attach and streams through a bridge's relay, and only such a node gets a desktop session whose Domain turned the direct path off (see [The relayed path](../reference/desktop/desktop-sessions.md#the-relayed-path)).
- `user_access_policy`, on a bridge that serves user access with `policy.enabled` on: the bridge judges what the devices of its user access providers send into the mesh by device rules, and the control plane opens the destinations of a Policy whose source is a provider or a device only while the bridge declares the feature (see [Policy and Device Traffic](../reference/bridge/user-access-integration.md#policy-and-device-traffic)).
- `area_forwarding`, on Linux alone, when the node also declares `area_routes`, `wireguard.area_forwarding` is not `false`, and the forwarding switch of the mesh interface can be written or already reads `1`, as in a container on a host that forwards: a Node the Domain admin marks as a border Node then forwards between Areas.

The list is fixed for the run, except `area_forwarding`, which plexd checks again for every heartbeat: a switch it cannot write withdraws the feature once it reads `0`, and declares it again once it reads `1`. A node that declares nothing leaves the member off. A control plane that predates the member refuses every heartbeat that carries it, and plexd has no fallback, so upgrade the control plane before the agents.

A Linux node also sends `forwarding_blocked` while the host's firewall drops a path the guard checks and plexd did not open it: transit between peers of an Area, which every Linux node that declares `area_forwarding` checks whether or not it is a border Node, bridge mode's access routes, a user access provider or a site-to-site tunnel. Each entry names one direction, the chain that drops it and why plexd did not open it:

```json
"forwarding_blocked": [
  {"path": "area_transit", "in": "plexd0", "out": "plexd0", "backend": "nftables", "table": "ip filter", "chain": "FORWARD", "reason": "opening_disabled"}
]
```

The member is absent while nothing is blocked, and macOS and Windows never send it. A control plane that predates it refuses every heartbeat that carries it, as it does for `features`, so the same upgrade order holds (see [Host Firewall Guard](../reference/networking/host-firewall.md)).

Every heartbeat also carries `platform` and `control_plane_path`. `platform` names the platform the node runs on: `os` and `arch` are the `GOOS` and `GOARCH` of the running binary, `kernel` is the kernel release, and `distribution` the operating system's name. On Linux these are the release `uname -r` prints and the `PRETTY_NAME` of `/etc/os-release`. A plexd in a container reads its own image's `/etc/os-release`. plexd's images are `gcr.io/distroless/static-debian12`, whose `PRETTY_NAME` is `Distroless`, so a Kubernetes or Docker node reports `Distroless` beside the host's kernel release. macOS reports Darwin's release, such as `25.1.0`, and `macOS` with its version, such as `macOS 26.1`. Windows reports its version as major.minor.build, such as `10.0.26100`, and the product name and display version from the registry, such as `Windows Server 2025 Datacenter 24H2`. plexd reads the platform once at start and holds the kernel release and the distribution to the control plane's rules before it sends them, so a broken value costs the node that key, never its heartbeat (see [Request Payload](../reference/core/heartbeat-service.md#request-payload)). `control_plane_path` names the path the client uses to reach the control plane, read for every heartbeat: `{"kind": "proxy"}` when plexd goes through an [HTTP proxy](../how-to/http-proxy.md) (`api.proxy_url`), `{"kind": "uplink", "uplink_node_id": "<id>"}` when it goes through an [uplink Node](../reference/networking/uplink-node.md#reaching-the-control-plane-through-uplink-nodes), and `{"kind": "direct"}` otherwise. It never names the proxy and never an uplink Node's address: no URL, host or credentials reach the heartbeat. No plexd release through v0.44.0 sends either member, and a control plane that predates them refuses every heartbeat of a later release, whatever the node declares, so upgrade the control plane first (see [Troubleshooting](/guide/troubleshooting#every-heartbeat-refused-after-an-agent-upgrade)).

The control plane responds with `accepted_at` (its receive time, used to estimate clock skew) plus the directive flags below:

| Response | Meaning |
|---|---|
| `200 OK` | Heartbeat acknowledged, no action required |
| `200 OK` + `{ "reconcile": true }` | Trigger immediate reconciliation (out-of-band hint) |
| `200 OK` + `{ "rotate_keys": true }` | Trigger the mesh-key rotation flow: generate, stage, submit, swap (redundant with SSE, serves as fallback) |
| `400 Bad Request` + `{ "code": "clock_skew" }` | `client_now` drifted more than 60s from the control plane; sync the system clock via NTP |
| `400 Bad Request` + `{ "code": "malformed_heartbeat_request" }` | The control plane cannot read the heartbeat. One that predates `features`, `forwarding_blocked`, `platform` or `control_plane_path` answers this to every heartbeat that carries the member, so it records none of them; upgrade the control plane (see [Troubleshooting](/guide/troubleshooting#every-heartbeat-refused-after-an-agent-upgrade)) |
| `401 Unauthorized` + `{ "code": "nsk_invalid" }` (or `nsk_revoked`, `unauthorized`) | The node's credential is refused. Three refused heartbeats with no accepted one between them park the agent: it stops calling the control plane and keeps probing with the heartbeat (see [Credential Park](../reference/core/heartbeat-service.md#credential-park)) |

If a node misses **3 consecutive heartbeats** (i.e. no heartbeat received for `3 x heartbeat.interval`), the control plane marks the node as `unreachable` and notifies peer nodes. After **10 consecutive missed heartbeats**, the node is marked `offline` and its peers remove it from their active tunnel configuration. The node re-establishes tunnels automatically when it comes back online and resumes heartbeats.

### SSE Reconnection

The SSE stream is the primary channel for real-time updates. An open stream stays up until the control plane closes it, or until `api.sse_idle_timeout` (90s by default) passes without a byte arriving, keep-alive comments included. `api.request_timeout` bounds only setting the stream up. When the connection drops:

1. plexd detects the disconnect and begins reconnection with **exponential backoff**: 1s, 2s, 4s, 8s, ... up to a maximum of 60s.
2. **Jitter** of +/-25% is applied to each backoff interval to prevent thundering herd effects when many nodes reconnect simultaneously (e.g. after a control plane restart).
3. On reconnection, plexd sends the `Last-Event-ID` header (from the last successfully processed SSE event) so the control plane can replay missed events.
4. After a successful reconnect, plexd triggers an **immediate reconciliation** to catch any updates that may have been missed during the disconnect window.
5. If the SSE stream cannot be re-established after 5 minutes, plexd falls back to polling the full state at `reconcile.interval` until the SSE stream recovers.

A reconnect the control plane answers `401` is retried on the same schedule. A `401` does not always mean the credential is gone: a control plane whose credential store is briefly unavailable refuses every node at once. While the heartbeat is parked on the refusal (see [Credential Park](../reference/core/heartbeat-service.md#credential-park)), the retries stay local and send nothing. Once the control plane accepts the credential again, the stream reconnects at its next attempt, without a restart.

## Shutdown and Deregistration

### Graceful shutdown

When the running agent (`plexd up`) receives a shutdown signal (`SIGTERM`,
`SIGINT`) it performs a graceful **local** shutdown. It sends **no** deregister
call to the control plane — removing a node from the platform is operator-driven.

1. **Stop accepting new work** - Stop accepting new action requests and SSE events.
2. **Drain in-flight executions** - Wait for all running action/hook executions to complete (up to the 30s drain timeout). After the grace period, running executions are cancelled and reported as `cancelled` to the control plane.
3. **Tear down tunnels** - Remove all WireGuard peers from the `plexd0` interface and delete the interface. A bridge removes the device rules of its user access providers after that, so they judge what a device sends for as long as the interface exists.
4. **Stop subsystems** - Stop log forwarding, audit collection, observability reporting, access proxy, and heartbeat.

The local identity is left in place, so the agent re-attaches on its next start,
and so is the state of its last successful pull, which the next start applies
before its first pull (see [Offline Behavior](#offline-behavior)).
Once the node stops sending heartbeats the control plane marks it `unreachable`,
then `offline`, and its peers drop it from their tunnel configuration (see
[Heartbeat Protocol](#heartbeat-protocol)).

### `plexd deregister`

`plexd deregister` is a separate, **local-only** cleanup command; it makes no
request to the control plane. It removes the node's `identity.json` from
`data_dir` and prints that platform-side removal is operator-driven. With
`--purge` it additionally removes the whole `data_dir` (all identity and key
files, cached state) and the registration token file. `--purge` does **not**
remove the host service (the systemd unit, the launchd daemon or the Windows
service) — use `plexd uninstall` for that. See the
[CLI Reference](/reference/core/cli#plexd-deregister) for the exact output and
exit codes.

## Operational Behavior

### Offline Behavior

plexd is designed to remain functional when the control plane is temporarily unreachable:

- **Mesh connectivity persists:** Established WireGuard tunnels continue to operate independently of the control plane. Peers can communicate as long as the tunnels are up.
- **The last pulled state is stored:** After every successful state pull, plexd writes the peers with their edge PSKs (the envelopes as the control plane served them, still sealed under the node secret key), the policy, the bridge block with the names and versions of the secret inventory, the `shared_subnets`, `failure_detection` and `area` blocks, and the node's mark as a time server to `<data_dir>/desired-state.json`. At start it applies that state before its first pull, so a node that restarts without control plane connectivity comes back with the tunnels to its known peers and the firewall it last applied, and its first successful pull changes only what differs. The `dns` block is not stored, so mesh names do not resolve until the first pull. No Secret value is stored either: a bridge part that needs one fetches it at the restore, and without the control plane it stays down until a pull. The signing key and the mesh address live in the identity files, as before. A node that never pulled starts with no peers behind the default deny. The stored `area` block brings back the node's Area routes and, on a Linux border Node, its forwarding; the border Node a route is on lives in memory only, so each route starts on its first border Node again. The file keeps version 1: a file an earlier release wrote restores without Area routes until the first pull, and an earlier release that reads a newer file ignores the `area` member, restores the smaller peer set of the node's Area, and meshes with the whole Domain again after its first heartbeat, which declares no Area feature. The stored bridge block brings back the device rules of the user access providers. A file an earlier release wrote holds none, so a bridge with `policy.enabled` on that starts from one lets no user access device into the mesh until its first pull. The stored mark lets a node marked as a time server answer other machines again before its first pull (see [Time Server](/reference/networking/time-server)). See [Stored state](/reference/core/reconciliation#stored-state).
- **The control plane can bound the stored state's age:** A pull may carry a `state_freshness` block with a maximum age, counted from the node's last successful pull. A stored state older than the limit is not restored at start, and a running node whose last successful pull is older than the limit withdraws its peers, its policy and its bridge block, releases its Area routes, stops forwarding between peers, and waits behind the default deny until a pull succeeds. Without such a block no limit applies, and a node keeps its tunnels and its policy for as long as its pulls fail. The limit does not withdraw the mark as a time server: a marked node goes on serving the time. See [State freshness](/reference/core/reconciliation#state-freshness).
- **Delivered agent settings are stored:** The settings the control plane delivered and plexd applied, such as a log level or a proxy, are kept in `<data_dir>/agent-settings.json`, apart from the stored state, and applied at start before the first request, so a node that restarts without the control plane comes back on the same proxy and uplink choice and asks the same NTP servers. A proxy's password is kept only as the envelope sealed under the node secret key. See [Stored settings](/reference/core/agent-settings#stored-settings).
- **Buffered telemetry:** Log, audit, and observability data are buffered in local ringbuffers and drained when connectivity is restored.
- **No new peers:** New peers cannot be added while offline, as peer key exchange requires the control plane. Existing peers continue to work.
- **Heartbeat failure:** After 3 missed heartbeats, the control plane marks the node as `unreachable`. This does not affect the node's local operation.
- **Actions are unavailable while the control plane is unreachable:** Action dispatches arrive in the `executions` block of the state pull, so they need the control plane, not the event stream. A node whose SSE stream is descoped or disconnected but whose pull still succeeds keeps executing dispatches — just at the reconciliation cadence instead of within milliseconds, because `action_request` only pulls the next reconcile forward. Local runs of built-in actions through `plexd actions run` need no control plane and stay available, unless `actions.enabled` is `false`.
- **Secrets are unavailable:** Secret values are fetched in real-time from the control plane and never cached in plaintext. When the control plane is unreachable, secret read requests return `503 Service Unavailable`. Metadata and data entries remain available from the local cache.

### Upgrade Process

plexd supports in-place upgrades triggered by the control plane via the `service.upgrade` built-in action. The binary comes from the release channel, or from the control plane's mirror when the state pull pins the version, and every upgrade is gated on both a checksum and an offline Sigstore signature check — a release the platform did not sign is refused.

1. The control plane queues an execution for `action: service.upgrade` in the `executions` block of the state pull, with the target `version` and expected binary `checksum` among its `parameters`. When the same pull's `plexd_release` block pins that version and lists the node's platform, the `checksum` may be left out, and the block's SHA-256 takes its place (see [From the control plane's mirror](../reference/actions/remote-actions-hooks.md#upgrade-from-the-mirror)).
2. plexd downloads the release binary for the platform it runs on into a temporary file, computing its SHA-256 as it streams. A pinned version comes from the mirror the block names, `<download_url>/<os>-<arch>`, over the node's path to the control plane and under its CA and key pins. Any other version comes from the configured release channel (`{upgrade.release_base_url}/{tag}/plexd-{os}-{arch}`, with a `.exe` suffix on Windows and `{tag}` the `v`-prefixed version).
3. plexd compares the download's SHA-256 to the dispatched `checksum`, or to the block's for a pinned version. A mismatch ends the action with the terminal status `checksum_mismatch` (exit 1) and the running binary is untouched.
4. plexd downloads the release's Sigstore bundle (`plexd-{os}-{arch}.sigstore.json`, carrying the `.exe` on Windows, or `<download_url>/<os>-<arch>.sigstore.json` from the mirror) and verifies it **offline** against the embedded Sigstore public-good trusted root: the signing certificate's issuer and SAN must match `upgrade.signing_issuer` / `upgrade.signing_identity_regexp`, and the signed artifact digest must match the downloaded binary. A release with no bundle asset fails the bundle download and is refused; a bundle that fails verification ends the action with the terminal status `bundle_verification_failed` (exit 1) and the temporary file is removed. In both cases the running binary is untouched.
5. Once both checks pass, plexd replaces the current binary and restarts through the host's service manager. Under systemd with `plexd-upgrade-helper.service` installed, plexd downloads into `<data_dir>/upgrade` instead of beside the binary, stages the release there, and starts that unit: running outside plexd's sandbox, it verifies the bundle again against the configuration file plexd cannot write and renames its own copy over the binary (see [Upgrade helper unit](../reference/deployment/bare-metal-packaging.md#upgrade-helper-unit)). Without the unit, and on macOS and Windows, plexd makes the new binary executable (`chmod 0755`) and replaces the current binary itself. The restart is `systemctl restart plexd` on Linux, `launchctl kickstart -k system/com.plexsphere.plexd` on macOS, a detached `Restart-Service plexd` on Windows. On Linux and macOS the replacement is a single rename over the running executable; Windows refuses to rename over a running image, so the running binary is renamed to `plexd.exe.old` first and a failed swap puts it back. The terminal status is `upgraded` on a successful restart, `upgraded_restart_pending` when the service manager is unavailable, or `upgraded_restart_failed` when the restart command errors.
6. If the new binary fails to start (crash loop), systemd stops after five restarts in 60 seconds. launchd and the Windows SCM have no such limit and keep restarting every five seconds, so on those two an operator has to intervene. Manual intervention or a follow-up upgrade is required in every case.

Rollback is a new `service.upgrade` action pointing to a previous version (a version published without a Sigstore bundle is refused by the signature check).

**Sigstore root rotation.** Verification chains to the Sigstore public-good trusted root vendored into the binary, so it needs no network access — but that embedded copy can go stale. If Sigstore rotates its public-good root, releases signed under the new keys no longer chain for an already-deployed node, and every upgrade to such a release is refused with `bundle_verification_failed` while the running binary is left untouched. Because the refreshed root normally ships inside a plexd release, the upgrade path itself is blocked and must be repaired out of band: point `upgrade.trusted_root_path` at a current `trusted_root.json` (or reinstall the package), then re-issue the upgrade.

### Mesh IP Allocation

Each node receives a unique mesh IP from the `10.100.0.0/16` range during registration. IPs are assigned by the control plane, which may later move a node to another address (see [Mesh Address Changes](#mesh-address-changes)).

- **Format:** `10.100.x.y/32` (single host address per node)
- **Uniqueness:** Guaranteed by the control plane within a tenant
- **Persistence:** The mesh IP is stored in `identity.json` in `data_dir` and reused across restarts. An address the node was moved to replaces it there
- **Decommission:** When a node is removed from the platform (operator-driven), its mesh IP is returned to the pool after a cooldown period (to avoid conflicts with cached peer configurations on other nodes)
- **Bridge nodes:** Typically assigned from a reserved range (e.g. `10.100.255.x`) by convention, but this is a control plane policy, not enforced by plexd

### Mesh Address Changes

The control plane may move a node to another mesh address, for example when a Domain admin moves it into an Area that has an address range. Every state pull carries the node's address as `mesh_ip`, and the node follows a changed value with its next pull, at most one reconcile interval later (60s by default). No event announces a move. The node's peers learn the new address with their own pulls, and until both sides of a pair have pulled, the pair has no connectivity.

plexd replaces the address on the mesh interface in place, so the interface, its peers and their tunnels stay up. The parts of plexd that hold the address follow it: the mesh DNS resolver on Linux, the listeners of new tcp sessions, the round-trip probe, the dial policy of public ingress, the time server of a marked Node within 15 s, and on a bridge the site-to-site tunnels on macOS, which plexd builds again with the new address, and the in-process source rewrite on Windows. Only what was bound to the old address ends. A tcp session ends with `terminated_by: plexd_close` and its operator opens a new one, while ssh and desktop sessions stay: neither binds a listener on the mesh. A desktop stream on the direct path offers no candidate on the mesh interface. A stream on the relayed path keeps its socket on the old address, so it ends once ICE gives the viewer up, and the session's next attach gathers on the new address (see [The relayed path](../reference/desktop/desktop-sessions.md#the-relayed-path)). plexd writes the new address to `identity.json`, so a restart brings the interface up with it.

The control plane moves a node only while its latest heartbeat declared `mesh_readdress` (see [Heartbeat Protocol](#heartbeat-protocol)). A node that cannot follow does not declare `mesh_readdress` and is never moved: its WireGuard interface did not come up, its identity carries no usable Domain mesh CIDR, or its platform has no WireGuard controller. A node moves only inside the mesh prefix its interface came up with, the Domain mesh CIDR of its registration. A control plane that predates `mesh_ip` sends no member, and the node keeps its address. See [Mesh address changes](/reference/networking/wireguard#mesh-address-changes) for how plexd applies a move, and [Troubleshooting](/guide/troubleshooting#a-moved-node-does-not-follow-its-new-mesh-address) for the log lines of a move that did not complete.

### Areas

A Domain admin can group the nodes of a Domain into Areas and mark the nodes that carry an Area's traffic out of it as border Nodes. A node that declares `area_routes` (see [Heartbeat Protocol](#heartbeat-protocol)) then holds tunnels to the nodes of its own Area and to no other, and its state pull carries an `area` block with one route per other Area: the prefixes of that Area and the border Nodes to send them through. plexd keeps every prefix of a route on one border Node's allowed IPs, routes the prefixes outside the mesh through the mesh interface, and moves a route to another border Node within the Domain's failure-detection time when its border Node dies, and back once an earlier one has been alive that long. A Linux border Node forwards between its peers with the source unchanged and ahead of its own ruleset, so the destination's ruleset still judges the original sender. A node that receives `"area": null`, or a pull without the block, behaves as it did before Areas. See [Area routes](/reference/networking/wireguard#area-routes).

Only a Linux node forwards between Areas. A marked macOS or Windows Node follows its Area as an ordinary node and reads `inactive` in `plexctl node list`. An operator keeps a Linux host from forwarding other Projects' traffic with `wireguard.area_forwarding: false`; the host then declares no `area_forwarding`, and the control plane counts it as no border Node (see [Configuration Reference](/reference/core/configuration#wireguard)).

**Rollout.** Nothing has to be configured. A node that runs a release with Areas declares `area_routes` with its first heartbeat, and in a Domain with Areas its next pull lists the nodes of its Area alone and carries the routes, so cross-Area traffic moves onto the border Nodes as the nodes are upgraded. An Area whose marked border Nodes still run an earlier release has no active border Node, and a node of that Area that upgrades first loses the other Areas until one of its border Nodes follows. Upgrade the border Nodes first. A control plane that predates the heartbeat's `features` member refuses every heartbeat that carries it, so upgrade the control plane before the agents.

**Rollback.** A node rolled back to an earlier release declares no Area feature, and the control plane serves it the whole Domain again with the next pull after its first heartbeat.

### Reconciliation

The reconciliation loop (`reconcile.interval`, default 60s) ensures that the local state matches the control plane's desired state. It acts as a consistency fallback for the real-time SSE event stream.

Each reconciliation cycle:

1. **Pull the state snapshot** from `GET /v1/nodes/{node_id}/state` — the `NodeStateSnapshot` envelope with the node's mesh address `mesh_ip`, which a control plane that predates the member leaves out, and its always-present blocks (`peers`, `reachability`, `policy`, `bridge`, `state`, `reports`, `executions`, `sessions`, `secrets`, `signing_key`, `hooks`, `dns`, `failure_detection`, `shared_subnets`, `area`, `state_freshness`, `uplink`, `agent_settings`, `plexd_release`, `time_server`). A `null` block means "not populated", except for `area`, whose `null` means that the Areas do not shape the node, `agent_settings`, whose `null` means that the node keeps the settings it holds, and `time_server`: the node keeps the mark it holds when the member is `null` or missing, as in the pull of a control plane that predates it. plexd takes the maximum age of the `state_freshness` block right after the pull (see [Offline Behavior](#offline-behavior)).
2. **Dispatch** the delivery-queue blocks. Today that is `executions`, the channel through which the control plane delivers action dispatches. This step runs on **every** successful pull, before the diff, so a queued action executes even when nothing has drifted. The merged `policy` block is applied on this step too, by the [policy dispatch handler](/reference/networking/network-policy#dispatchhandler): plexd rebuilds the firewall rules when the block is not the ruleset it installed, so a block it could not apply is applied again on every pull. A changed `mesh_ip` is applied on this step as well, right after the signing key and ahead of the other handlers, so the rest of the cycle runs on the new address, and a step of the move that failed is tried again on the next pull (see [Mesh Address Changes](#mesh-address-changes)). On a bridge a changed device rule of a user access provider takes effect on this step too, ahead of the corrections below (see [Policy and Device Traffic](../reference/bridge/user-access-integration.md#policy-and-device-traffic)). The mark of the `time_server` member reaches the [time server](/reference/networking/time-server) on this step too.
3. **Diff** the snapshot against the local snapshot by presence: peer add/remove/update, per-block change flags for policy, bridge, and the state/reports buckets, a flag for a changed `shared_subnets` list, and one for a changed `area` block. `executions` is a queue rather than desired state, so it is neither stored nor diffed.
4. **Apply corrections** for any detected drift:
   - Add, update or remove WireGuard peers. Membership comes from the `peers` block, AllowedIPs are derived as `mesh_ip/32` followed by the peer's `routed_subnets` that plexd accepts, the networks behind a bridge's site-to-site tunnels, which plexd routes through the mesh interface (see [Routed subnets](/reference/networking/wireguard#routed-subnets)). A site subnet that the `shared_subnets` block names is on the allowed IPs of one of its bridges at a time, starting on the first; endpoint selection moves it to the next live bridge once the path to its bridge has been dead for the Domain's failure-detection time (see [Shared subnets](/reference/networking/wireguard#shared-subnets)). The endpoint is the first entry of the peer's dial order (its `endpoint_candidates` on a subnet this node is also on, its usable direct `endpoint`, its other candidates, then its relays from `fallback_endpoints`, or from `fallback_endpoint` on a control plane that predates the set), which endpoint selection moves along until a handshake completes. The PSK is the edge PSK plexd fetched for the peer's current public key; a peer gets none while plexd holds no PSK for it, for example with `wireguard.edge_psk: false`. plexd syncs the edge PSKs on every successful pull before the diff, so a new peer can get its PSK in the same cycle that adds it (see [Pre-Shared Keys](/guide/security#pre-shared-keys-psk))
   - Keep the prefixes of each route of the `area` block on the allowed IPs of one of its border Nodes and route those outside the mesh through the mesh interface; then, on Linux, make the node forward between its peers when the block marks it an active border Node, and keep it from forwarding between them otherwise (see [Areas](#areas))
   - Reconcile the bridge subtrees (relay, user access, ingress, site-to-site); a relay serves the Nodes of the pull's `peers` and of its `relay_peers`
   - Feed the node state cache from the `state` block
5. **Store the pull** in `<data_dir>/desired-state.json` at the end of the cycle, when the stored blocks changed, and on every pull while a maximum age applies. This step runs also when nothing drifted or a correction failed, and never on a failed pull (see [Offline Behavior](#offline-behavior)).
6. **Apply the agent settings** of the `agent_settings` block right after the store, on every successful pull: the log level, the heartbeat and reconcile intervals, the proxy, the uplink choice, the discovery switch, the STUN servers and the NTP servers the control plane delivers, unless the host pins a key or refuses delivered settings. A change of the proxy, the uplink choice or the discovery switch runs on trial, and every successful pull confirms a change on trial. plexd keeps the delivered settings in force in `<data_dir>/agent-settings.json` (see [Agent Settings](/reference/core/agent-settings)).

The pull is one-way for most blocks: plexd does not report drift back to the control plane, except for the policy block, the `uplink` block, the `agent_settings` block and the `time_server` member. For the policy block plexd reports which ruleset it applied, which it rejected and why, and what its default deny dropped, as its [policy status report](/reference/networking/network-policy#policy-status-report). A node the `uplink` block assigns the uplink role reports the state of its listener with its [uplink status report](/reference/networking/uplink-node#the-status-report). For the `agent_settings` block plexd reports key by key which value is in force, where it comes from, and whether it applied, pinned, refused or rolled back the delivered value, with its [agent settings report](/reference/core/agent-settings#the-report). A node the `time_server` member marks as a time server reports whether it serves the time, and what keeps it from serving, with its time server status report (see [Time Server](/reference/networking/time-server)). A bridge also reports the state of each site-to-site tunnel of its pull, whether it is up, why not, and whether its remote site answers, with its [site-to-site status report](/reference/bridge/site-to-site-vpn). Applied-correction visibility for the other blocks will return as node-authored state reports (issue #23). Reconciliation is also triggered immediately after SSE reconnection (see [SSE Reconnection](#sse-reconnection)).

## See Also

- [Architecture](/guide/architecture) — Platform support, architecture diagrams, mesh topology
- [Platform Communication & Mesh](/guide/platform-communication) — Visual overview of communication channels
- [Agent Internals](/concepts) — Subsystem details, startup/shutdown sequences, SSE event types
