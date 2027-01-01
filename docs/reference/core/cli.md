---
title: CLI Reference
package: cmd/plexd
feature: PXD-0025
---

# CLI Reference

The `plexd` binary is a single static executable providing node agent lifecycle management, local state queries, and administrative operations.

## Global Flags

| Flag          | Default                     | Description                                |
|---------------|-----------------------------|--------------------------------------------|
| `--config`    | `/etc/plexd/config.yaml` (Linux) | Path to the configuration file ([per platform](configuration.md#platform-defaults)) |
| `--log-level` | none                        | Log level: `debug`, `info`, `warn`, `error`; `--help` reads `(default info)` |
| `--api`       | —                           | Control plane API URL (overrides config)   |
| `--api-proxy` | —                           | HTTP proxy URL for the control plane (env `PLEXD_API_PROXY`; overrides config) |
| `--mode`      | —                           | Operating mode: `node` or `bridge`         |
| `--project-id` | —                          | Platform project UUID for registration (env `PLEXD_PROJECT_ID`; overrides config) |
| `--resource-handle` | —                     | Platform resource handle for registration (env `PLEXD_RESOURCE_HANDLE`; overrides config) |
| `--requested-resource-id` | —               | Resource ID override when substrate naming differs (env `PLEXD_REQUESTED_RESOURCE_ID`; overrides config) |
| `--version`   | —                           | Print version, commit hash, and build date |

`--log-level` has no default of its own, so `plexd --help` shows none and says `(default info)`. `plexd up` takes the level from the flag, then `PLEXD_LOG_LEVEL`, then the file's `log_level`, and `info` when none names one. A level the control plane delivers replaces it while `plexd up` runs (see [Agent Settings](agent-settings.md)). The other commands do not read it.

`plexd up` also reads `PLEXD_AGENT_SETTINGS_ACCEPT` and `PLEXD_AGENT_SETTINGS_PINNED`, which take the place of the file's `agent_settings.accept` and `agent_settings.pinned`: a host can refuse every delivered setting, or keep its own value of the keys it lists (see [Environment Variables](environment-variables.md) and [Local configuration](agent-settings.md#local-configuration)).

`--api-proxy` applies to `plexd up` and `plexd join`. Every local user can read a command's flags in the process list, so use the flag only for a URL without a password. Keep the password out of the URL, in the file that `api.proxy_password_file` names. You can also set a URL with a password in `PLEXD_API_PROXY`; a file that sets this variable, such as `/etc/plexd/environment`, must then be readable by root only. See [HTTP proxy](configuration.md#http-proxy).

## Build-Time Variables

The binary embeds version metadata via ldflags:

```
-ldflags "-X main.version=1.2.3 -X main.commit=abc123 -X main.date=2025-01-01"
```

## Commands

### `plexd up`

Start the agent daemon. Registers with the control plane, connects to the SSE event stream, starts the heartbeat service, reconciler, and local node API server.

```
plexd up [--config /path/to/config.yaml] [--log-level debug]
```

**Initialization:**

1. Parse config, apply CLI flag overrides, apply `PLEXD_*` env overrides
2. Set up structured logger on a level variable, which a delivered `log_level` sets while plexd runs
2a. Build the policy enforcer and pre-flight the firewall backend — fatal on failure
2b. Load the `tls_ca_file` of every local endpoint that sets a `url`, fatal on failure (see [CA bundle](configuration.md#ca-bundle))
3. Create control plane client
4. Register (or load existing identity) — fatal on failure
4a. Start the health listener before the registration call (unless `health.enabled` is `false`)
4b. Restore the uplink Nodes the last pull stored, so a node whose only path is an uplink Node reaches the control plane before its first pull
4c. Build the time server and hand it the time server mark the last pull stored, then build the agent settings manager and its reporter and call `Restore`, which puts the [stored agent settings](agent-settings.md#stored-settings) in force before the first request on the restored path
5. Create Ed25519 verifier from the control plane's signing public key
5a. Initialize WireGuard — create interface, configure address, bring up
5a-1. Build the edge PSK store (unless `wireguard.edge_psk` turns it off)
5a-2. Build the local endpoint candidate filter
5a-3. Bind the mesh DNS resolver (unless `dns.enabled` is `false`)
5b. Initialize NAT traversal and peer exchange
5c. Install the deny-by-default firewall baseline — fatal on failure
5d. Initialize tunnel mesh server with JWT verifier
5e. Initialize bridge subsystem (bridge mode only — ACME, ingress, desktop relay, user access, site-to-site)
6. Create SSE manager with handlers for signing keys, WireGuard peers, tunnel, policy, and bridge events
7. Create reconciler with handlers for WireGuard, policy, and bridge reconciliation, at the reconcile interval the agent settings manager holds: the local `reconcile.interval`, or a stored delivered one
8. Create heartbeat service with subsystem status enrichment and key-rotation callbacks; its credential-refused callback is set in step 12, once the node API server exists
9. Create integrity store + verifier
10. Create action executor, register 11 built-in actions, register the action dispatcher on the reconciler, list the `PlexdHook` resources in a pod's namespace, build the capability reporter. In a pod, also build the PlexdHook runner that runs a dispatched `PlexdHook` as a Job, and hand it to the executor; a pod with an empty ServiceAccount namespace, without `MY_NODE_NAME`, or whose Job client cannot be built logs a `plexd hook runs disabled` warning and runs no PlexdHook
11. Create hook watcher, then run its first scan of `hooks_dir` and wait for it, for at most 10 seconds
12. Create node API server, wire reconcile handler; register the policy's withdraw handler and set the cycle observer on the reconciler: the state store's observer, in its own recover, followed by the agent settings manager's `Observe`
13. Create metrics collectors + manager
14. Create log sources + forwarder
15. Create audit sources + forwarder

**Goroutines:** Health Listener, SSE, Heartbeat, Handshake Reporter, Endpoint Selection, Mesh MTU Re-probe, Policy Status Reporter, Reconciler, Key Rotation Recovery, Node API, Status Report Publisher, Hook Watcher, Rollout Hook Watcher, Rollout Installer, Capability Reporter, PlexdHook Inventory, Integrity Verifier, Metrics, Log Forwarder, Connection Log Summary, Audit Forwarder, Peer Exchange, Endpoint Candidate Publisher, Mesh Server, Mesh DNS Resolver, Uplink Status Reporter, Control Plane Path Probe, Agent Settings Manager, Agent Settings Reporter, Time Server Status Reporter, and in bridge mode the relay, ingress, user access, site-to-site and desktop relay status reporters. The capability reporter sends the boot manifest when it starts and retries it until one is accepted, then reports each hook or `PlexdHook` change. The agent settings manager (`manager.Run`) keeps the time of a delivered path change on trial and rolls it back, and the agent settings reporter (`reporter.Run`) sends `PUT /v1/nodes/{node_id}/agent-settings-status`; both start beside the control plane path probe (see [Agent Settings](agent-settings.md#wiring)). Every loop on `heartbeat.interval` registers with a fan-out, through which a delivered `heartbeat_interval` re-paces it. The PlexdHook inventory returns at once outside a cluster. The Reconciler goroutine (step 18) first applies the state the last successful pull stored in `<data_dir>/desired-state.json`, before its first pull, so a node that restarts while the control plane is unreachable comes back with its peers and its policy (see [Stored state](reconciliation.md#stored-state)). A bridge's NAT relay starts and stops from the reconciler when the state pull enables or disables it, not as a startup goroutine, and so does the [uplink listener](../networking/uplink-node.md) when a pull assigns or withdraws the uplink role. The [time server](../networking/time-server.md) opens UDP port 123 and asks the NTP servers while a delivered `ntp_servers` list is in force, from step 4c on when the list is restored.

**Shutdown:** On SIGTERM/SIGINT — cancel context, revert the mesh DNS registration (when the resolver runs), `sseMgr.Shutdown()`, then `executor.Shutdown()`, mesh server shutdown, bridge teardowns (bridge mode), the uplink listener's stop, the time server's close, the host firewall guard's close (Linux), policy enforcer teardown, WireGuard teardown, the removal of the user access providers' device rules once the mesh interface is gone (bridge mode), wait for the goroutines for at most 30s. `plexd up` exits with 0 whether or not the wait timed out.

For the full startup and shutdown sequence, see [Architecture and Concepts](../../concepts.md).

**Exit codes:** 0 on clean shutdown, 1 on error.

### `plexd join`

Register this node with the control plane and exit. Does not start the agent daemon.

```
plexd join [--token-file /path/to/token]
```

| Flag           | Default | Description                      |
|----------------|---------|----------------------------------|
| `--token-file` | —       | Path to bootstrap token file     |

**Output:** Prints `node_id` and `mesh_ip` to stdout.

**Exit codes:** 0 on success, 1 on error.

### `plexd install`

Register plexd with the host's service manager. Requires root privileges on Unix and an elevated shell on Windows.

```
plexd install [--api-url https://api.example.com] [--token TOKEN] [--token-file /path] [--ca-file /path/ca.pem]
```

| Flag           | Default | Description                      |
|----------------|---------|----------------------------------|
| `--api-url`    | —       | Control plane API URL            |
| `--token`      | —       | Bootstrap token value            |
| `--token-file` | —       | Path to bootstrap token file     |
| `--ca-file`    | —       | Path to a PEM CA bundle plexd trusts for the control plane |

`--ca-file` copies the certificates of the bundle, and no private key, to `control-plane-ca.pem` in the config directory (`/etc/plexd/control-plane-ca.pem` on Linux, `/Library/Application Support/plexd/control-plane-ca.pem` on macOS, `%ProgramData%\plexd\control-plane-ca.pem` on Windows) and sets `api.tls_ca_file` to that path in the `config.yaml` it generates. The file is checked before anything is written, so a bundle that cannot be read or holds no certificate fails the install and leaves the host unchanged. An existing `config.yaml` is preserved: the bundle is still copied, and the install warns `existing config preserved, api.tls_ca_file not written`, so add the key by hand. See [CA bundle](configuration.md#ca-bundle).

What is registered, and what "registered" means, differs per platform:

| Platform | What is registered                                                | State afterwards                          |
|----------|-------------------------------------------------------------------|-------------------------------------------|
| Linux    | a systemd unit at `/etc/systemd/system/plexd.service`             | written, not enabled                      |
| macOS    | a LaunchDaemon plist at `/Library/LaunchDaemons/com.plexsphere.plexd.plist`, plus a newsyslog rotation rule | loaded by launchd at the next boot        |
| Windows  | a Windows service `plexd` with automatic start, plus the Event Log source `plexd` | started at the next boot                  |

The service is never started by the install itself: `--api-url` is optional, so an install can legitimately precede a usable configuration. Start it now with one of:

```sh
systemctl enable --now plexd                                                    # Linux
sudo launchctl bootstrap system /Library/LaunchDaemons/com.plexsphere.plexd.plist  # macOS
sc start plexd                                                                  # Windows
```

**Exit codes:** 0 on success, 1 on error.

### `plexd uninstall`

Stop and unregister the plexd system service on every platform, then remove the binary. Requires root privileges on Unix and an elevated shell on Windows.

```
plexd uninstall [--purge]
```

| Flag      | Default | Description                               |
|-----------|---------|-------------------------------------------|
| `--purge` | `false` | Also remove data and config directories   |

`--purge` removes the CA bundle that `plexd install --ca-file` copied along with the config directory, and a plain `plexd uninstall` keeps it beside the `config.yaml` that names it.

On Windows the binary is a running image whenever `plexd uninstall` runs from the installed path, and Windows refuses to delete one. It is renamed to `plexd.exe.old` and removed at the next reboot.

**Exit codes:** 0 on success, 1 on error.

### `plexd deregister`

Remove this node's local identity. This is a **local-only** cleanup: it makes no
request to the control plane. Removing the node from the control plane is
operator-driven and is done on the platform.

```
plexd deregister [--purge]
```

| Flag      | Default | Description                                                      |
|-----------|---------|------------------------------------------------------------------|
| `--purge` | `false` | Also remove `data_dir` and the registration token file          |

Plain `plexd deregister` removes `identity.json` from `data_dir` and prints:

```
local identity removed (/var/lib/plexd/identity.json)
node removal from the control plane is operator-driven on the platform
```

The command is idempotent: when no `identity.json` exists in the configured
`data_dir` it prints `no local identity found (nothing to do)` and exits `0`.
If the identity file exists but cannot be removed, it fails with
`plexd deregister: remove identity: <error>` and a non-zero exit.

With `--purge`, the command additionally removes the entire `data_dir` (all
identity and key files, cached state) and the registration token file, then
prints `local data purged`. `--purge` does **not** disable any systemd unit; use
[`plexd uninstall`](#plexd-uninstall) to remove the service.

`--purge` requires a config file: when none exists at the `--config` path it
fails with `plexd deregister: --purge needs a config file: ...` and removes
nothing. Without a file `data_dir` would be the built-in `/var/lib/plexd`, so a
mistyped `--config` would wipe an unrelated directory while leaving the node's
real key material — still valid against the control plane — in place.

Passing `--config` explicitly asserts that the file is there. When it is not,
the command fails with `plexd deregister: no config file at ...` and touches
nothing, because `data_dir` would silently fall back to `/var/lib/plexd`: a
mistyped path would otherwise remove an unrelated `identity.json` and report a
decommission, or report `nothing to do` for a node whose real identity is
elsewhere on disk. Without the flag the default path is the file-less
deployment, which stays idempotent and names the `data_dir` it used in the
warning it logs.

**Exit codes:** 0 on success, 1 on error.

### `plexd status`

Show node agent status by querying the local agent via the local endpoint (`/var/run/plexd/api.sock` on Linux and macOS, the named pipe `\\.\pipe\plexd` on Windows; see [Platform defaults](configuration.md#platform-defaults)).

```
plexd status
```

Displays metadata entry count, data key count, secret key count, and report key count. If the agent is not running, prints an error.

When the control plane refuses the node's credential and the agent has parked (see [Credential Park](heartbeat-service.md#credential-park)), the metadata carries `control_plane_credential: refused`, and two lines follow the counts after a blank line:

```
Metadata entries: 2
Data keys:        0
Secret keys:      0
Report keys:      0

The control plane refuses this node's credential: the Node was removed or its credential revoked.
To enrol again, run 'plexd deregister', provide a fresh bootstrap token, and restart plexd.

Metadata:
  control_plane_credential: refused
  delivery_mode: streaming
```

`Secret keys` counts the names `GET /v1/state` lists, which are only the names the caller may see: `0` for a caller the secret policy refuses (on Linux and macOS, one that is neither root nor a member of `plexd-secrets`).

### `plexd peers`

List mesh peers from the local agent.

```
plexd peers
```

### `plexd policies`

List network policies from the local agent.

```
plexd policies
```

Reads [`GET /v1/policies`](nodeapi.md#get-v1-policies) and prints one row per rule of the policy block plexd applied:

```
REVISION                              SRC           DST           PORT  PROTOCOL  LOG
0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1  10.99.0.0/24  10.99.0.0/24  *     any       no
0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1  10.99.0.0/24  0.0.0.0/0     443   tcp       yes
0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1  fd00:99::/64  fd00:99::/64  443   tcp       no
```

The format makes every rule an allow, so the table has no action column. `PORT` is the destination port, a range as `<from>-<to>`, or `*` for none. `LOG` is `yes` for a rule with `log: true`: plexd logs `policy rule allowed connection` for each connection such a rule allows. The rows come in the block's order, so in a line with the block's `revision_id` the `rule` value is the row's position, counted from 0; see [Connection logging](../networking/network-policy.md#connection-logging). The default deny plexd appends is not a rule of the block and is not listed. Neither are the device rules a bridge applies to its user access providers, which come with the `bridge` block (see [Policy and Device Traffic](../bridge/user-access-integration.md#policy-and-device-traffic)). With no rule to show, the command prints `No policies active.`

The block plexd applied is not always the block of its last pull. plexd keeps the ruleset it applied before when it cannot apply a revision, and applies no ruleset while enforcement is off. The command says so ahead of the table, from the members of the body, in this order:

| State | Output |
|---|---|
| `enforcement` is `disabled` | `Policy enforcement is disabled (policy.enabled: false). No ruleset is applied.` |
| `enforcement` is `unavailable` | `Policy enforcement is unavailable: this platform has no firewall backend. No ruleset is applied.` |
| Either of the two, with `received` | Also `Received revision <revision_id> (fingerprint <fingerprint>) is not enforced.`, from `received`. No table follows |
| `enforcing`, `applied` false | `No ruleset from the control plane is applied yet.`, then the rejection line of the next row when `rejected` is present. No table follows |
| `enforcing`, `applied`, not `in_sync`, `rejected` present | `Received revision <revision_id> (fingerprint <fingerprint>) is not applied: <reason> (tried <attempts> times).`, from `rejected`, then `Showing the ruleset applied before it.`, an empty line, and the table or `No policies active.` |
| `enforcing`, `applied`, not `in_sync`, no `rejected` | `The ruleset below is not the one the node received last.`, an empty line, and the table or `No policies active.` |
| `enforcing`, `applied`, `in_sync`, or a body without `enforcement` | The table or `No policies active.` alone |

A body without `enforcement` is the one an agent of an earlier release serves, which held the block of its last pull; the command prints its table as before. For a node that could not apply its latest revision:

```
Received revision 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c2 (fingerprint q7vZ4Zx0d8nU1m3oW5bJk2pQ9rT6yH4sL0aE8cV1fG4=) is not applied: policy: enforce: policy: invalid ruleset: policy: rule 0: unsupported action "deny" (tried 3 times).
Showing the ruleset applied before it.

REVISION                              SRC           DST           PORT  PROTOCOL  LOG
0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1  10.99.0.0/24  10.99.0.0/24  *     any       no
```

plexd applies a rejected revision again on every state pull, so `tried` counts up while the reason stays the same; see [Error Handling](../networking/network-policy.md#error-handling). The command exits `0` in every one of these states. Without a running agent it fails with the socket error.

### `plexd state`

Show a JSON summary of the local agent state.

```
plexd state
```

#### `plexd state get <type> <key>`

Fetch a specific state entry. Type must be `metadata`, `data`, or `report`.

```
plexd state get metadata node_id
plexd state get data config.yaml
plexd state get report health
```

**Exit codes:** 0 on success, 1 if not found or agent not running.

#### `plexd state report <key> --data <json>`

Write a report entry via the local agent.

```
plexd state report health --data '{"status":"ok"}'
```

| Flag     | Required | Description                           |
|----------|----------|---------------------------------------|
| `--data` | yes      | JSON payload for the report entry     |

### `plexd logs`

Stream the agent's own log from wherever the host's service manager keeps it.

```
plexd logs [--follow]
```

| Flag       | Default | Description           |
|------------|---------|-----------------------|
| `-f`/`--follow` | `false` | Follow log output (refused on Windows) |

What the command runs, per platform:

| Platform | Log | Command |
|----------|-----|---------|
| Linux    | journald | `journalctl -u plexd --no-pager`, plus `-f` with `--follow` |
| macOS    | `/Library/Logs/plexd/plexd.log`, the launchd plist's `StandardErrorPath` | `tail -n 100`, plus `-f` with `--follow` |
| Windows  | Application Event Log, provider `plexd` | `Get-WinEvent` through `powershell.exe`, the 100 most recent records, oldest first |

The macOS tail is 100 lines because newsyslog lets that file reach 10 MiB before it rotates; journalctl keeps the whole journal for the unit. Windows renders `TimeCreated`, `LevelDisplayName` and `Message`; a channel holding no `plexd` record prints nothing and exits 0.

A host with no reader for its log is not a failure. The command names where the log lives and exits `0`:

```
journalctl not found; logs may be available on stdout of the plexd process
no daemon log at /Library/Logs/plexd/plexd.log; a console plexd up writes to its terminal
tail not found; read /Library/Logs/plexd/plexd.log directly
powershell.exe not found; read the Application Event Log with Event Viewer
```

The macOS message about a missing file is the ordinary answer on a host where nobody ran `plexd install`: a console `plexd up` writes to its terminal rather than to that file. Anything else that stops the file being read — a directory that denies the lookup — fails with `plexd logs: stat …` and exit `1`.

`--follow` on Windows fails with `plexd logs: --follow is not supported on windows; use Event Viewer or Get-WinEvent` and exit `1`. The Event Log's live feed is a subscription with no command-line form, so printing a snapshot to somebody who asked to keep watching would be the wrong answer.

**Exit codes:** 0 on success and on every message above, 1 when the reader fails.

### `plexd log-status`

Show log forwarding configuration status.

```
plexd log-status
```

### `plexd audit`

Show audit log collection status.

```
plexd audit
```

### `plexd actions`

List available actions.

```
plexd actions
```

#### `plexd actions run <name>`

Run a built-in action on the local agent through the node API. Hooks are refused, and so is every run while `actions.enabled` is `false`.

```
plexd actions run diagnostics.collect --param include_network=false
```

| Flag      | Default | Description                         |
|-----------|---------|-------------------------------------|
| `--param` | —       | Action parameter in `key=value` format (repeatable) |

**Built-in actions:**

| Name | Description | Parameters |
|------|-------------|------------|
| `diagnostics.collect` | Collect system diagnostics (CPU, memory, disk, network) | `include_network`, `include_processes` |
| `diagnostics.ping_peer` | Ping a mesh peer and report latency | `peer_id` (required), `count` |
| `diagnostics.traceroute_peer` | Traceroute to a mesh peer | `peer_id` (required), `max_hops` |
| `service.restart` | Ask the host's service manager to restart plexd | — |
| `service.reload_config` | Send SIGHUP to reload config (Unix only; fails on Windows) | — |
| `service.upgrade` | Download a release binary, from the control plane's mirror when the state pull pins the version, verify its checksum and Sigstore bundle, then swap and restart | `version` (required), `checksum` (required, except for a version the state pull pins on `linux-amd64`, `linux-arm64` and `linux-mipsle`) |
| `system.info` | Report OS, kernel, hardware, and runtime info | — |
| `health.check` | Run all health checks and report status | `include_peers` |
| `mesh.reconnect` | Tear down and re-establish all mesh tunnels | — |
| `config.dump` | Return the local configuration (secrets redacted), without the [delivered agent settings](agent-settings.md#precedence) in force | — |
| `logs.snapshot` | Capture recent logs from ring buffer | `lines`, `since` |

### `plexd hooks`

Manage action hooks.

#### `plexd hooks list`

List all registered action hooks, from `GET /v1/hooks`, in the columns `NAME`, `SOURCE`, `VERSION`, `CHECKSUM` (the first 12 characters) and `DESCRIPTION`. `SOURCE` is `local` for a hook in `hooks_dir` and `rollout` for a hook plexd installed from a version the control plane published. `VERSION` is that published version, and empty for a `local` hook:

```text
NAME       SOURCE   VERSION  CHECKSUM         DESCRIPTION
backup-db  rollout  2        44403dc87411...  Dump the application database
deploy     local             9f86d081884c...  Deploy
```

A version plexd could not install is not listed: it reaches the control plane in the capability manifest's `hook_rollout_errors`. See [Rolled-out Hooks](../actions/remote-actions-hooks.md#rolled-out-hooks).

#### `plexd hooks verify`

Run integrity verification on all registered hooks.

#### `plexd hooks reload`

Re-scan `hooks_dir` and, while rolled-out hooks are on, the rollout directory `<data_dir>/hooks`, and print the result: a `Status:` line and a `Hooks:` count of the hooks the agent lists, the same as `plexd hooks list`. The scan needs no running hook watch, so this is how to refresh the list on a node that logged `hook watcher stopped` or `rolled-out hook watcher stopped`.

A hook that fails to hash keeps its last digest, and the agent logs a warning. When a directory cannot be read, the agent still rescans the other one, answers `500`, leaves the list of the directory that failed as it was, and the command exits non-zero with `plexd hooks reload: unexpected status 500: ...`.

A reload feeds the [capability manifest](../actions/remote-actions-hooks.md#capability-announcement) like any other hook change. It moves no [integrity pin](../actions/remote-actions-hooks.md#hook-integrity-pinning): an edited hand-placed hook runs again after an agent restart, not after a reload, and an edited rolled-out hook runs again once its script is deleted and the next pass fetches the listed version again, or once the control plane rolls out another version.

## Local Endpoint Communication

Commands that query local agent state (`status`, `peers`, `policies`, `state`, `log-status`, `audit`, `actions`, `hooks`) connect to the agent over HTTP at `/var/run/plexd/api.sock` (a Unix socket) on Linux and macOS, and at the named pipe `\\.\pipe\plexd` on Windows (see [Platform defaults](configuration.md#platform-defaults)). If the agent is not running, these commands return an error indicating the socket or pipe is unavailable.

## Configuration File

The default configuration file is `/etc/plexd/config.yaml` on Linux; macOS and Windows resolve their own, listed under [Platform defaults](configuration.md#platform-defaults). For the full YAML schema, see [Configuration Reference](configuration.md). For environment variable overrides, see [Environment Variables](environment-variables.md).
