---
title: Troubleshooting
---

# Troubleshooting

This guide covers the most common issues encountered when running plexd and how to diagnose them.

## Reading the daemon log

Every section below asks you to read the agent's own log. `plexd logs` finds it on any platform:

```bash
plexd logs        # recent entries
plexd logs -f     # follow (not supported on Windows)
```

Where it reads from, and the native command if you would rather use it directly:

| Platform | Log | Native command |
|----------|-----|----------------|
| Linux    | journald | `journalctl -u plexd` |
| macOS    | `/Library/Logs/plexd/plexd.log` | `tail -f /Library/Logs/plexd/plexd.log` |
| Windows  | Application Event Log, source `plexd` | `Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='plexd'}` |

A `plexd up` started by hand writes to its own terminal rather than to any of these, so a host that never ran `plexd install` has nothing for the command to read. It says so instead of failing.

## Agent fails to register

```bash
plexd status   # Check current state
plexd logs     # View service logs
```

Verify that the bootstrap token has not expired and that the node can reach the control plane API (`PLEXD_API`), or the HTTP proxy when `api.proxy_url` is set.

With an HTTP proxy, some errors show that the connection to the proxy failed, or that the proxy refused the tunnel. plexd retries each error in this list:

- `refused CONNECT to <host:port>: 407 Proxy Authentication Required` means the proxy asks for credentials that plexd did not send or that are wrong. Check the user name in `api.proxy_url` and the password in the URL or in `api.proxy_password_file`. plexd sends Basic authentication only, so a proxy that accepts only another scheme always answers `407`.
- `refused CONNECT to <host:port>: 403 Forbidden` means the proxy does not allow a tunnel to the control plane. Allow the host and port the error names. This is not the control plane's `403`, which stops the registration.
- `proxyconnect tcp: dial tcp …` means plexd cannot connect to the proxy. Check the host and port of `api.proxy_url`, whether the node resolves that host, and the firewalls between the node and the proxy.
- `proxyconnect tcp: tls: failed to verify certificate: x509: …` means plexd does not accept the certificate of an `https` proxy. With `certificate signed by unknown authority`, name the CA that signed it in `api.proxy_ca_file`. Any other text after `x509:` is usually about the certificate itself. When the certificate does not name the proxy's host or IP address, use a name from the certificate in `api.proxy_url`. An expired certificate has to be renewed. `api.tls_ca_file` and `tls_insecure_skip_verify` do not apply to the proxy. An `x509` error without `proxyconnect` is about the control plane's certificate. If its CA should be trusted already, look for a proxy that inspects TLS.
- `no certificate in the control plane's verified chain has a pinned key` means the control plane's certificate verified, but no certificate of its chain carries a key that `api.pinned_keys` or `PLEXD_API_PINNED_KEYS` names. See [Control plane key not pinned](#control-plane-key-not-pinned).
- `api: config: tls_insecure_skip_verify cannot be used with proxy_url` and `... cannot be used with uplinks` stop plexd before it registers: a proxy or an uplink Node on the path could read and change every request of a node that verifies nothing. Name the control plane's CA in `api.tls_ca_file` instead.
- `context deadline exceeded` and `unexpected EOF` name no hop, and both the proxy and the control plane can cause them. A proxy that accepts the connection and does not answer ends in the first one. Check the host and port of `api.proxy_url`, and whether that port expects `http` or `https`: an `http` URL for a TLS port often ends in `unexpected EOF`.

With uplink Nodes, from `api.uplinks` or the pull's `uplinks` list, the errors of each path name the uplink Node:

- `uplink Node <id> at <address>: the listener's key does not match the pinned fingerprint` means the listener at that address answered with another key than the entry's `fingerprint`. plexd sent nothing to it: no `CONNECT` and no access key. Compare the pin with the fingerprint in the uplink Node's `uplink: listening` line or its status report; a deleted `uplink-tls.key` gives the uplink Node a new key, which every client has to pin again.
- `uplink Node <id> at <address> refused CONNECT to <host:port>: 407 Proxy Authentication Required` means the listener does not accept the access key, or wants one the entry does not name. Check the entry's `access_key`; for a local entry, the secret in `secret_file`.
- `uplink Node <id> at <address> refused CONNECT to <host:port>: 403 Forbidden` means the uplink Node does not admit the control plane's host and port as a destination: it admits the host and port of its own `api.base_url`, which has to name the same host as this node's.
- `uplink Node <id> at <address>: dial tcp …` means plexd cannot connect to that address. An `EOF` or `connection reset by peer` instead means the listener closed the connection before the TLS handshake, which it does for a source outside its allowed ranges: check the uplink Node's `uplink: connection refused` line with `reason=source`.

The client logs the paths it uses with `component=api`: Warn `control plane path failed` names a path and its error, Info `control plane path changed` names the move and its `reason`, `failover` or `preferred`, and Warn `control plane unreachable on every path` lists every path it tried. The heartbeat's `control_plane_path` names the path in use. See [Reaching the Control Plane Through Uplink Nodes](../reference/networking/uplink-node.md#reaching-the-control-plane-through-uplink-nodes).

The line `HTTPS_PROXY is set but the control plane client does not read it, set api.proxy_url, --api-proxy or PLEXD_API_PROXY to use a proxy` at Info means that no proxy is configured for the control plane, although the host has a proxy variable. The key `variable` names it. When the node reaches its control plane directly, nothing needs to change. Otherwise set the proxy as [Reaching the Control Plane through an HTTP Proxy](../how-to/http-proxy.md) describes.

Until registration completes the node API is not up, so `plexd status` reports that the agent is not running; the log and `/readyz` say what registration is doing.

A log line `registration rate limited by the bootstrap token policy, waiting` does not mean the enrolment is broken. The bootstrap token is valid, and the BootstrapToken policy it was issued under limits how often it is redeemed, for example once per hour for a fleet that shares one token. plexd waits until the `retry_at` time the line names and then registers again on its own, as often as the policy asks; no action is needed. Meanwhile `/readyz` on the health listener answers `not ready: registration rate limited` (`curl -s http://127.0.0.1:9101/readyz` with the default `health.listen`). When the Project administrator loosens the policy, restart plexd to ask again at once instead of waiting.

## A node does not find an uplink Node

```bash
plexd logs | grep -E 'uplink discovery|control plane path'  # What discovery found and which paths failed
dig PTR _plexd-uplink._tcp.<domain>                          # The site's DNS, for each search domain of the host
avahi-browse -rt _plexd-uplink._tcp                          # The uplink Nodes that answer mDNS on the link (Linux)
```

A node looks for uplink Nodes with DNS-SD in the site's DNS and with mDNS on its links only when every path it knows has failed: the direct connection or the proxy, every `api.uplinks` entry and every uplink Node the state pull lists. It looks at most once a minute. Discovery is off with an `http` `api.base_url`, with `api.tls_insecure_skip_verify: true` and with `api.discovery.enabled: false`. In `plexd up` a `discovery_enabled` the control plane delivers takes the place of `api.discovery.enabled`, unless the host pins `discovery_enabled` or sets `agent_settings.accept: false`: a delivered `false` turns discovery off, and a delivered `true` turns it on, except beside an `http` base URL or `tls_insecure_skip_verify`. [Agent settings are not applied](#agent-settings-are-not-applied) names the lines that say which value is in force. An explicit `api.discovery.enabled: true` beside an `http` base URL or `tls_insecure_skip_verify` stops plexd with `api: config: discovery needs an https base_url` or `api: config: tls_insecure_skip_verify cannot be used with discovery`. See [Discovering Uplink Nodes](../reference/networking/uplink-node.md#discovering-uplink-nodes).

Each discovery ends in one of two lines at Info, with `component=discovery`:

- `uplink discovery found uplink Nodes` names how many it found in the site's DNS (`dns`) and on the links (`mdns`), and their node ids (`uplink_node_ids`). plexd then tries them after every other path. A Warn `control plane path failed` with `discovered=dns` or `discovered=mdns` names why one did not work, with the errors of [Agent fails to register](#agent-fails-to-register). A discovered uplink Node whose fingerprint is that of no `api.uplinks` entry and of no uplink Node the pull lists gets no access key, so a listener that asks for one answers `407`: add an `api.uplinks` entry with that fingerprint and its `access_key`. Warn `discovered uplink Node contradicts a known one` means a record names the node id of a known uplink Node with another fingerprint; plexd does not dial it. Correct the record's `fp`, or the entry's `fingerprint` when the uplink Node has a new key.
- `uplink discovery found no uplink Node` counts the search domains it browsed (`domains`) and the interfaces it asked on (`interfaces`). `domains=0` means the host has no search domain, or only `local`: plexd browses the last `search` or `domain` line of `/etc/resolv.conf`, and on Windows the adapters' search list. `interfaces=0` means no interface is up, multicast-capable and neither loopback nor point-to-point, or plexd could send its query out of none of them.

Both lines are logged at the first discovery and then only when the result changes. With `PLEXD_LOG_LEVEL=debug`, plexd also logs why it left something out:

- `uplink discovery: record skipped` names the `instance` and the `reason`, such as `fp missing or malformed` for a fingerprint that is not 44 characters of padded standard base64, or `no usable address` for an mDNS answer without an address plexd keeps.
- `uplink discovery: DNS query failed` names the `server`s asked, the `name` and `type` of the query and the `error`.
- `uplink discovery: resolver configuration not read` means plexd browsed no DNS domain.
- `uplink discovery: mDNS port 5353 taken, asking from another port` is harmless: the uplink Nodes then reply to that port.
- `uplink discovery: mDNS not used` names an `interface` and `family` plexd could not ask on.

`dig PTR _plexd-uplink._tcp.<domain>` should list one instance per uplink Node, and `dig SRV` and `dig TXT` of each instance its port, its target and its `id=`, `fp=` and `cp=` strings. The SRV target has to resolve on the node, because plexd dials it through the host's resolver.

`avahi-browse -rt _plexd-uplink._tcp` lists the uplink Nodes that answer on the link, each named by its node id. An uplink Node answers only while it serves the role, when `uplink.announce` is not `false`; its log shows `uplink: answering mDNS queries`, and Warn `uplink: mDNS responder cannot listen` when it cannot open UDP port 5353. mDNS needs UDP 5353 inbound and outbound on the link, on the node that asks and on the uplink Node that answers. plexd's host firewall guard does not open it, so a host firewall that drops it hides the uplink Nodes: allow UDP 5353 from the link and to `224.0.0.251` and `ff02::fb`. mDNS does not cross a router, so an uplink Node on another subnet has to be published in the site's DNS.

## Control plane key not pinned

```text
api: no certificate in the control plane's verified chain has a pinned key
```

The node has control plane key pins, from `api.pinned_keys` or `PLEXD_API_PINNED_KEYS`, and the control plane's TLS session verified, but no certificate of its chain carries a pinned key. plexd refuses the connection, and on a path with uplink Nodes it moves to the next path. Every connection to the control plane fails the same way, registration included, so the node neither registers nor pulls. Two causes are likely:

- A proxy that inspects TLS sits on the path, and the host trusts its CA, so its chain verifies. This is what the pins are for: the node is right to refuse it. Exempt the control plane's host from inspection at the proxy.
- The control plane's chain moved to a key no pin names, for example because its certificate moved to another CA, or because a pin names the leaf and the leaf was renewed with a new key. Pin the new key. On Linux, edit `PLEXD_API_PINNED_KEYS` in `/etc/plexd/environment`, where the join command wrote it, and restart plexd (`systemctl restart plexd`). On macOS and Windows the pins are in `api.pinned_keys` of `config.yaml`. The operator configures the control plane's pins, and [Configuration](../reference/core/configuration.md#control-plane-key-pins) shows how to compute the pin of a certificate.

At start plexd logs `control plane key pins loaded` with the `count` of pins it holds. A count other than expected points to the environment file or `config.yaml`.

## Node removed from the control plane

```bash
plexd status
plexd logs | grep "credential refused"
```

When the Node is removed from the control plane, or its credential revoked, the control plane answers every heartbeat `401`. After three refused heartbeats with no accepted one between them, about 60s at the default interval, the agent parks: it stops calling the control plane and logs one Error line:

```
agent: heartbeat: node credential refused, the Node was removed from the control plane or its credential revoked; control-plane calls suspended
```

The line carries `node_id`, `code` (the problem code of the refusal, `nsk_invalid` for a removed Node), `consecutive`, `next_probe` and `enrol_again`. The two refused heartbeats before it log a Warn, `agent: heartbeat: credential refused`. While parked, the other loops log their refused calls at Debug, so the park line is the one to look for (see [Quiet Failure Logs](../reference/core/heartbeat-service.md#quiet-failure-logs)). A long park fills the buffers of the metrics, log and audit pipelines, which then keep only their newest entries; the log and audit forwarders log that overflow at Debug as well. `plexd status` prints the same cause after the counts:

```
The control plane refuses this node's credential: the Node was removed or its credential revoked.
To enrol again, run 'plexd deregister', provide a fresh bootstrap token, and restart plexd.
```

`/readyz` answers `503` with `not ready: node credential refused`. The WireGuard interface, the firewall, the mesh server and the local node API stay up.

To enrol the machine again:

1. Run `plexd deregister` to remove the old identity (see [`plexd deregister`](../reference/core/cli.md#plexd-deregister)).
2. Provide a fresh bootstrap token from the control plane (see [Source Priority](../reference/core/registration.md#source-priority) for where plexd reads it).
3. Restart plexd. It registers as a new Node.

A fault on the control plane side refuses the credential the same way and parks the agent with the same line. The agent keeps probing with the heartbeat, after 1, 3, 7, 15, 31 and 63 minutes at the default interval and hourly after that, and resumes on its own on the next accepted probe. It then logs `agent: heartbeat: node credential accepted again, control-plane calls resumed`. If the Node still exists on the control plane, wait for that probe instead of enrolling again.

## Every heartbeat refused after an agent upgrade

```bash
plexd logs | grep 'agent: heartbeat'   # The heartbeat's lines
```

A plexd release after v0.39.0 declares on its heartbeat what the node can do, in the member `features`, a release after v0.43.0 reports in the member `forwarding_blocked` each path the host firewall drops and plexd did not open, and a release after v0.44.0 reports on every heartbeat the node's platform and its path to the control plane, in the members `platform` and `control_plane_path`. A control plane that predates a member decodes the heartbeat with unknown fields refused and answers every heartbeat that carries it with `400 malformed_heartbeat_request`. plexd logs one Error line per heartbeat:

```
agent: heartbeat: rejected as malformed, a control plane that predates the features, forwarding_blocked, platform or control_plane_path member refuses it; upgrade the control plane
```

Its `error` starts with `api: HTTP 400 (malformed_heartbeat_request):`. The control plane records none of these heartbeats, so it shows the node as `unreachable` and then `offline` (see [Heartbeat Protocol](agent-lifecycle.md#heartbeat-protocol)), and the node receives no `reconcile` or `rotate_keys` hint from it. The refusal does not count toward the [credential park](#node-removed-from-the-control-plane), and plexd sends the next heartbeat unchanged.

plexd has no fallback: it does not detect such a control plane and does not leave the member off for it. Upgrade the control plane first, then the agents. A control plane without [plexsphere/plexsphere#1283](https://github.com/plexsphere/plexsphere/pull/1283) refuses every node of a release after v0.44.0, whatever it declares, because every heartbeat carries `platform` and `control_plane_path`. With a release through v0.44.0, which sends neither, only a node that declares a feature, or reports a blocked path, is refused. plexd declares `mesh_readdress` when the node can follow a move to another mesh address: its WireGuard interface came up with the Domain mesh CIDR and its controller can replace an address. It declares `area_routes` whenever its WireGuard interface came up with an IPv4 mesh IP, a node with a host `/32` as its mesh prefix included, and on Linux `area_forwarding` as well when the node can forward between Areas (see [Declaring the features](../reference/networking/wireguard.md#declaring-the-features)). A Linux node on amd64 or arm64 also declares `desktop_relay` when its configuration allows desktop sessions and its WireGuard interface came up (see [The relayed path](../reference/desktop/desktop-sessions.md#the-relayed-path)). A bridge that serves user access with `policy.enabled` on declares `user_access_policy`, also when its WireGuard interface did not come up (see [Policy and Device Traffic](../reference/bridge/user-access-integration.md#policy-and-device-traffic)). With a release through v0.44.0, a node that declares nothing, because its WireGuard interface did not come up, sends no `features` and is accepted. A Linux node sends `forwarding_blocked` only while its host firewall drops a path the guard checks and plexd did not open it, the Area transit of every node that declares `area_forwarding` included, border Node or not, so against a control plane that knows `features` and predates [plexsphere/plexsphere#1228](https://github.com/plexsphere/plexsphere/issues/1228) only such a node of a release through v0.44.0 is refused, and its heartbeats are accepted again once nothing is blocked (see [A bridge or border Node forwards nothing through the host firewall](#a-bridge-or-border-node-forwards-nothing-through-the-host-firewall)). The same code on a heartbeat that carries none of these members logs `agent: heartbeat: send failed` instead, and points at another cause. No plexd release through v0.39.0 sends `features`, so rolling the agent back to one also ends the refusals: it keeps the mesh address its `identity.json` holds and is not moved again. See [Upgrade order](../reference/core/heartbeat-service.md#upgrade-order).

## An upgrade fails with a read-only file system

```bash
systemctl cat plexd-upgrade-helper.service
journalctl -u plexd-upgrade-helper.service
```

A `service.upgrade` whose Execution reports the `error`
`create temp file: open /usr/local/bin/.plexd-upgrade-<n>: read-only file system`
ran on a host whose units a release without the upgrade helper wrote. plexd's
unit keeps `/usr` read-only for plexd, and without
`plexd-upgrade-helper.service` plexd tries to write the new binary beside the
old one (see [Upgrade helper unit](../reference/deployment/bare-metal-packaging.md#upgrade-helper-unit)).
A self-upgrade replaces the binary alone and never writes units, so the first
command above prints `No files found`. Run `plexd install` again on the host,
which writes the units and keeps the configuration, then
`systemctl restart plexd`, and dispatch the upgrade again.

A host that carries a drop-in with `ReadWritePaths=/usr/local/bin` for plexd
keeps upgrading in place until `plexd install` writes the helper unit. From then
on plexd upgrades through the helper, and the drop-in can be removed: delete it,
then run `systemctl daemon-reload` and `systemctl restart plexd`.

An Execution whose `error` starts with `replace binary: upgrade helper:` reached
the helper, and the binary is still the old one. The error is systemctl's; the
helper's own is the `Error:` line of the second command above:

| Helper error | Meaning | What to do |
|------|---------|------------|
| `upgrade helper: upgrade: apply: staged release refused: …` | The bundle does not verify against `upgrade.signing_issuer` and `upgrade.signing_identity_regexp` of `/etc/plexd/config.yaml`. plexd checked the same bundle under the same file before it staged it, so the file changed in between, or the stage was not plexd's | Check the `upgrade` section of the configuration file, and what else writes `/var/lib/plexd/upgrade` |
| `upgrade helper: upgrade: apply: create temp file: …` | The binary's directory is not writable for root, such as a read-only `/usr` | Make the binary's filesystem writable, or install plexd on a writable one |
| `upgrade helper: upgrade: apply: no staged release in …`, `… staged binary is not a regular file`, `… stage directory … is not a directory` | The stage is missing or is not what plexd writes | Check what else writes `/var/lib/plexd/upgrade`, then dispatch the upgrade again |
| `upgrade helper: …` with a configuration error | The helper cannot read `/etc/plexd/config.yaml` or build its verifier | Correct the configuration file; plexd itself reads it only at start |

The helper's other errors are listed under
[plexd upgrade-helper](../reference/deployment/bare-metal-packaging.md#plexd-upgrade-helper).
An upgrade through the helper also needs the binary's size free twice: on the
filesystem of `/var/lib/plexd` and on that of `/usr/local/bin`.

## An upgrade from the control plane's mirror fails

```bash
plexd logs | grep -E 'plexd release (pinned|block ignored)'
```

A `service.upgrade` for a version that the state pull's `plexd_release` block pins for the node's platform downloads from the control plane's mirror, over the node's path to the control plane (see [From the control plane's mirror](../reference/actions/remote-actions-hooks.md#upgrade-from-the-mirror)). plexd logs `plexd release pinned` at Info with `version` and `download_url` when a pull pins another release. The Execution's terminal report on the control plane names what failed: its `error` for a download, its output's `status` and `message` for a verdict.

| What the report says | Meaning | What to do |
|------|---------|------------|
| `missing required parameter: checksum` | The pull pins no release for this version and platform, so the release channel needs a checksum. The block is `null`, names another version, does not list the platform, or was refused (`plexd release block ignored` at Warn with `reason`) | Pin the version for the node's platform on the control plane, or dispatch the checksum. The mirror serves `linux-amd64`, `linux-arm64` and `linux-mipsle` only |
| `checksum_mismatch`, `dispatched checksum <checksum> differs from the pinned release's <sha256>` | The dispatch names another binary than the pull pins. Nothing was downloaded | Dispatch the version alone, or with the pinned checksum |
| `checksum_mismatch`, `expected <sha256>, got <digest>` | The mirror served a binary whose SHA-256 is not the pinned one | Check the mirror's copy of the release on the control plane |
| `download binary: download pinned release asset <platform>: api: HTTP 502 (plexd_download_upstream_unavailable): …` | The mirror could not fetch the release itself yet | Dispatch the upgrade again later, and check the control plane's access to the release |
| `… api: HTTP 404 (…)` | The mirror serves no such asset | Check that the pinned release has a binary and a bundle for the node's platform |
| `… api: download release: …`, with a dial or TLS error | The node does not reach the mirror's host on its path. Through an uplink Node the host must be among the destinations of its pull; `api: no certificate in the control plane's verified chain has a pinned key` means the mirror's chain carries none of `api.pinned_keys` | Check the uplink Node's destinations, or the mirror's certificate against the pins |
| `… api: release download url scheme "http" is weaker than the control plane's` | The block names an `http` mirror for an `https` control plane | Correct the mirror's URL on the control plane |
| `bundle_verification_failed` | The bundle does not verify, as for an upgrade from the release channel | See [Remote Actions and Hooks](../reference/actions/remote-actions-hooks.md#service-upgrade) |

## No peers connected

```bash
plexd peers                                # List peer status
plexd logs | grep "NAT translates ports"   # Check for a port-translating router
```

Common causes: firewall blocking UDP traffic, STUN servers unreachable, or the node has not yet received its peer list from the control plane. A node whose pulls failed for longer than the maximum age the control plane set, or that restarted without restoring its stored state, has no peers either (see [A node withdrew its state or did not restore it](#a-node-withdrew-its-state-or-did-not-restore-it)).

A node behind a router that translates ports peers with every publicly reachable node but not with other nodes behind NAT. Its published endpoint carries the WireGuard listen port, and nothing forwards that port to the node, so peers behind NAT dial a port that never answers. The agent logs `NAT translates ports, the published endpoint assumes the WireGuard listen port is forwarded` when discovery first sees the router assign its own port, and reports `port_mapping` `translated` with every endpoint report. To fix it, forward the WireGuard listen port (UDP, `wireguard.listen_port`, 51820 by default) on the router to the node, or give the Domain a bridge that relays (see [NAT Relay](../reference/bridge/nat-relay.md)). Peers also receive the node's peer-observed endpoint, the mapping other nodes see in their handshakes with it, once at least two nodes of the Domain hold a direct handshake with it (see [Peer-observed endpoints](../reference/networking/peer-endpoint-exchange.md#peer-observed-endpoints)).

## A node withdrew its state or did not restore it

```bash
plexd logs | grep -E 'stored state|desired state|state freshness|FetchState failed'
```

plexd stores the state of its last successful pull in `<data_dir>/desired-state.json` and applies it at start, before its first pull. The control plane can set a maximum age for that state with the pull's `state_freshness` block. A node that lost its peers and its policy while its pulls failed, or that came back from a restart without them, names the reason in one of these lines (see [Stored state](../reference/core/reconciliation.md#stored-state) and [State freshness](../reference/core/reconciliation.md#state-freshness)):

| Line | Level | Meaning | What to do |
|------|-------|---------|------------|
| `desired state passed its maximum age, withdrawing`, then `desired state withdrawn` | Warn, Info | The last successful pull is older than the maximum age (`max_age`), so the running node removed its peers and shared subnets, left the default deny alone in place, stopped its relay and ingress and turned user access and site-to-site off, keeping their keys | Find out why the pulls fail from the `FetchState failed` lines. The next successful pull takes everything back |
| `desired state withdrawn` with `handler_failed=true`, `withdraw handler failed` | Info, Error | A part of the withdrawal failed. plexd retries it on every cycle whose pull fails (`withdrawal retried` at Debug) | Read the `error` of the `withdraw handler failed` or `handler failed` line |
| `stored state older than the limit, not restored` | Warn | The node restarted with a stored state older than the maximum age. It starts with no peers behind the default deny | Restore the connection to the control plane; the first pull brings the state |
| `stored state is newer than the clock, not restored` | Warn | Under a maximum age, `saved_at` lies more than 60 s ahead of the host clock, so plexd cannot measure the state's age | Sync the system clock via NTP and restart plexd |
| `stored state belongs to another node, not restored` | Warn | The file was written under another identity, for example before a `plexd deregister` without `--purge` and a new registration | Nothing; the first successful pull overwrites the file |
| `stored state unusable, not restored` | Warn | The file cannot be read or decoded, or a newer plexd wrote a `version` this one does not restore, for example after a downgrade. The `error` names which | Nothing; the file stays until the first successful pull overwrites it |
| `stored state discarded, the previous restore did not complete` | Warn | The previous start died while it applied the stored state, so plexd removed the file rather than risk the same crash on every start. The Node's mark as a time server went with it: this run still holds the mark, but a restart before the next successful pull starts without it | Read the log of the previous start for the crash. The next successful pull writes the file again |
| `stored state not restored, the restore marker cannot be written` | Warn | `data_dir` is not writable, so plexd could not mark the restore and did not start it | Check the free space and the permissions of `data_dir` |
| `stored state restore marker not removed, the next start discards the stored state` | Warn | The restore ran, but `desired-state.restoring` stayed, so the next start reads it as a restore that did not complete | Check `data_dir` as above |
| `stored state not written` | Warn | A pull could not be stored, so a restart without the control plane restores an older state or none. It is logged once per run of failures, and `stored state written again` at Info ends the run | Check `data_dir` as above |
| `wireguard: edge psk: stored envelope does not open` | Warn | A stored edge PSK envelope did not open under the node secret key, so the peer named by `peer_id` is programmed without a PSK, and the handshake with a peer that holds one fails until the first pull fetches the PSK | Nothing; the first successful pull fetches it |

A start that restored its state logs `stored state restored` at Info with `peers`, `policy_fingerprint`, `edge_psks`, `saved_at`, `age` and `handler_failed`. `no stored state` at Debug means there was no file, as on a node that never pulled. Even a successful restore leaves the `dns` block to the first pull: it is not stored, so mesh names do not resolve until then. A bridge part that needs a Secret value, such as a `terminate` ingress rule's certificate or a site-to-site tunnel's key, fetches it at the restore; with the control plane unreachable it stays down with its reason, such as `auth_secret_unreadable`, until a pull brings it up. A file an earlier release wrote holds no device rules, so on a bridge with `policy.enabled` on that starts from one the user access devices reach nothing in the mesh until the first pull (see [A user access device reaches no Node](#a-user-access-device-reaches-no-node)).

## A state pull is refused

```bash
plexd logs | grep -E 'state pull refused|state pulls must be signed'
```

A node whose control plane signs its pulls applies a pull only when its `Plexsphere-Pull-Signature` verifies (see [Signed State Pull](security.md#signed-state-pull)). A pull that fails a check is refused as a whole: plexd logs `FetchState failed` at Warn with an error that starts `api: state pull refused:`, applies and stores nothing of it, keeps its state and its signing key, and pulls again at its next reconcile. A run of refusals is a run of failed pulls, so a [maximum age](#a-node-withdrew-its-state-or-did-not-restore-it) can withdraw the state. The reason after the prefix names the check:

| Reason | Likely cause | What to do |
|--------|--------------|------------|
| `no Plexsphere-Pull-Signature header` | The node requires signed pulls, because registration said the control plane signs them or because it accepted a signed pull, and this answer had no header. Either something on the path stripped the header, or the control plane answered unsigned: it was rolled back below the signature, a replica of the previous release answered during a rolling update, or its Signing Service failed, which it logs as `state: pull not signed` | Restore signing on the control plane; the node converges at its next signed pull. A proxy that strips response headers has to pass this one. The node keeps requiring the signature: nothing on the node turns the requirement off short of enrolling again |
| `Plexsphere-Pull-Signature header given twice`, `Plexsphere-Pull-Signature is not standard base64`, `signature envelope does not have exactly the seven envelope members`, `signature envelope: …`, `signature envelope type "<type>" is not node_state` | The header was changed or added on the path; the control plane sends it once, in that form | Look for an intermediary that rewrites response headers |
| `signed pull carries no signing_key` | A header came with a body whose `signing_key` is `null`, which the control plane never signs | Look for an intermediary that changes the body |
| `no key change path from <held key_id> to <pulled key_id>` | The pull names a key that no key change statement leads to from the key the node holds: the node missed more than the 16 rotations a pull lists, for example because it was off through all of them, or its key changed without a statement. It is also what a pull signed under a key of an attacker's reads | Remove the Node on the control plane and enrol the machine again with `plexd deregister`, a fresh bootstrap token and a restart, as in [Node removed from the control plane](#node-removed-from-the-control-plane) (see [Signing Key Rotation](security.md#signing-key-rotation)) |
| `key change statement <id>: …`, `key <key_id> has a public key other than signing_key.public_key` | A statement does not verify under the key before it, or the body's public key differs from the key the statements lead to: something changed the body | Look for an intermediary that changes the body |
| `signature envelope key_id "<a>" is not signing_key.key_id "<b>"`, `signature does not verify under <key_id>` | The header and the body do not belong together, or either was changed on the path | Look for an intermediary that changes the header or the body |
| `node_id "<id>" is not this node` | The answer was signed for another node's pull | Look for an intermediary or a cache that mixes up the answers of different nodes |
| `nonce differs from the one sent` | The answer is an earlier pull's, replayed: its nonce is not the one this pull sent | Look for a cache that serves the state endpoint, or an attacker on the path |
| `body_sha256 differs from the body received` | The body bytes differ from the ones the control plane signed. A compressing intermediary is no cause: plexd hashes the body after it undid the `Content-Encoding` | Look for an intermediary that rewrites the body |

`state pulls must be signed from now on` at Info means the node accepted its first signed pull and requires the signature from now on. `pull signature requirement not persisted; retrying on the next signed pull` at Warn means plexd could not write `pull_signature_required` into `identity.json`: it keeps requiring the signature and writes it again on the next signed pull, so check the free space and the permissions of `data_dir`.

Two other pull errors are no refusal: `api: state pull: body exceeds 10485760 bytes` means the answer is larger than plexd reads, and `api: state pull: read body: …` means the connection ended before the whole body arrived.

## Agent settings are not applied

```bash
plexd logs | grep -E 'agent setting|stored delivered proxy|AGENT_SETTINGS'
```

The control plane delivers eight settings in the state pull's `agent_settings` block: the log level, the heartbeat and reconcile intervals, the proxy, the uplink choice, the discovery switch, the STUN servers and the NTP servers. plexd logs `delivered agent setting applied` at Info with `key` and `value` (no value for `proxy`) when a delivered value takes effect. A setting an operator set on the control plane that the node does not apply, or that the Node read shows as not in sync, names its reason in one of these lines, and the node's report reads the same state for the key (see [Agent Settings](../reference/core/agent-settings.md)):

| Line | Level | Meaning | What to do |
|------|-------|---------|------------|
| `delivered agent settings refused: agent_settings.accept is false` | Info | The host refuses every delivered setting: `agent_settings.accept` or `PLEXD_AGENT_SETTINGS_ACCEPT` is false. The report reads `accepts: false`, and each key in `keys` reads `refused` | The host owner decided this. To accept delivered settings, remove the key or set it to `true`, and restart plexd |
| `delivered agent setting pinned, the local value applies` | Info | `agent_settings.pinned` or `PLEXD_AGENT_SETTINGS_PINNED` names `key`, so the host keeps its own value and the report reads `pinned` | Remove the key from the list and restart plexd, or change the value on the host |
| `delivered agent setting invalid` | Warn | plexd cannot use the delivered value of `key`; `detail` names the rule it breaks, such as `not 10 to 3600 whole seconds`, `not 1 to 16 distinct node ids`, `not 1 to 8 distinct host:port servers`, `not 1 to 8 distinct NTP server names or addresses` or `proxy url carries a password`. The key keeps the value it had | Correct the value on the control plane. The details `discovery needs an https base_url and certificate verification` and `tls_insecure_skip_verify is set` name the host's configuration instead, which takes no delivered discovery switch and no delivered proxy |
| `delivered agent setting not applied` | Warn | plexd could not put the delivered value of `key` in force; `detail` says why. For `proxy`, the proxy in force stays, and the next pull tries again. For `ntp_servers`, plexd gives out no time and tries again every 30 s | A detail that starts with `could not open 127.0.0.1:123` belongs to `ntp_servers`; see [`ntp_servers` reads `failed`](#ntp-servers-reads-failed). The others belong to `proxy`. `proxy password not found`: the control plane serves no password under that id to this node; set the proxy's password again on the level that sets the proxy. `control plane does not serve proxy passwords`: the control plane predates the fetch. `proxy password envelope does not open`: the envelope was not sealed for this node, or something on the path changed it. `proxy password fetch failed`: a network error, a timeout or `503 proxy_password_unavailable`; it usually passes. `proxy not applied`: the client refused the proxy |
| `agent settings path change rolled back` | Warn | No state pull succeeded within `trial_timeout` after a change of the keys in `keys`, so plexd returned to the path settings that worked before. The report reads `rolled_back` with the detail `no state pull succeeded within <timeout>` | Check the delivered value: the proxy's address, user, password and CA bundle, or the chosen uplink Nodes. Once a pull succeeds after the rollback, plexd does not try the same value again, so correct it on the control plane; a changed value runs on trial again |
| `agent settings rollback proved nothing, the delivered value is tried again` | Info | No state pull succeeded after the rollback either, so the outage did not come from the change. The next pull tries the delivered value again | Find out why the pulls fail from the `FetchState failed` lines |
| `agent settings block ignored` | Warn | The pull's block is not a JSON object or carries no valid revision (`reason`), so plexd keeps the settings it holds. It is logged once until a block decodes | Look for an intermediary that changes the body, and check the control plane's version |
| `stored agent settings not restored` | Warn | `agent-settings.json` could not be used (`error`), for example because it belongs to another node or has another version, or because an earlier release reads a file that names a key it does not know, such as `ntp_servers`, so the start runs on the local values | Nothing; the next block the control plane delivers writes the file again |
| `stored delivered proxy dropped` | Warn | A stored delivered proxy could not be restored (`detail`), so the start uses the local proxy until a pull delivers the proxy again | If the node reaches the control plane only through the delivered proxy, set that proxy on the host (see [Reaching the Control Plane through an HTTP Proxy](../how-to/http-proxy.md)) |
| `agent settings not stored` | Warn | `agent-settings.json` could not be written, so a restart resumes on older values. It is logged once per run of failures, and `agent settings stored again` at Info ends the run | Check the free space and the permissions of `data_dir` |
| `agent settings report refused` | Warn | The control plane refused the report with `400` (`code`, `detail`). plexd does not send that report again until it changes | plexd and the control plane disagree on the report's rules; report the `code` and `detail` with both versions. A control plane that knows fewer keys refuses every report of a plexd that sends eight, with `ntp_servers` last, and answers `400 malformed_agent_settings_status`: upgrade the control plane, which the contract upgrades first, and then restart plexd, which sends the report again. The settings still apply meanwhile |
| `agent settings report not sent` | Warn | Sends of the report fail (`error`). plexd retries every 30 s and logs the line once per run of failures | Check the path to the control plane as for any failed request |
| `control plane does not serve the agent settings report` | Info | The control plane predates the report (`status` `404` or `501`). The settings still apply, but the Node read shows no sync state | Nothing on the node; upgrade the control plane to see the report |
| `invalid PLEXD_AGENT_SETTINGS_ACCEPT, leaving agent_settings.accept unchanged` | Warn | The variable holds a value `strconv.ParseBool` refuses, so the file's `agent_settings.accept`, or the default `true`, applies | Set it to `true` or `false` in the environment file and restart plexd |

A delivered `stun_servers` applies at the next STUN discovery, within `nat.refresh_interval`. When the servers it names do not answer, plexd logs `STUN binding failed` at Warn with `server` for each of them and reports no STUN endpoint, while the report still reads `applied`: check that the node reaches the servers on UDP (see [Error Handling](../reference/networking/nat-traversal.md#error-handling)).

A change of a path key logs `agent settings path change on trial` with `keys` and `timeout`, and `agent settings path change confirmed` at the next state pull that succeeds. Between the two lines plexd sends no report. `delivered agent settings restored` at start names the keys whose stored delivered value is in force. `plexd up` logs whether it accepts delivered settings and which keys it pins in its first line, `starting plexd`, as `agent_settings_accepted` and `agent_settings_pinned`.

## plexd gives out no time

```bash
plexd logs | grep -E 'ntp_servers|time server|TIME_SERVER'           # Why plexd does not answer, or answers without a time
sudo ss -lunp 'sport = :123'                                         # Linux: what holds the NTP port
chronyd -Q -t 8 -f /dev/null 'server 127.0.0.1 iburst maxsamples 1'  # Linux with chrony installed: ask plexd once
sntp 127.0.0.1                                                       # macOS: ask plexd once
```

While the control plane delivers `ntp_servers`, plexd asks those servers for the time and answers NTP queries on UDP port 123: at `127.0.0.1` for the programs of its own host, and on every other address of the host while the control plane marks the Node as a time server. plexd sets no clock. A machine follows plexd only when its time client asks `127.0.0.1` or a marked Node. Write `127.0.0.1` in the client and not `localhost`, which can resolve to `::1`, where a Node without the mark does not answer (see [Time Server](../reference/networking/time-server.md)).

`chronyd -Q` changes no clock. It prints `System clock wrong by <n> seconds (ignored)` when plexd gave it a time, and `Timeout reached` when it got none. On Windows `w32tm /stripchart /computer:127.0.0.1 /samples:1` asks plexd in the same way.

Two reports name the cause: the entry `ntp_servers` of the [agent settings report](../reference/core/agent-settings.md#the-report) says what plexd did with the list, and the time server status report of a marked Node says whether it serves. A Node whose servers do not answer reads `applied` in the first and `unsynchronised` in the second.

### `ntp_servers` reads `failed`

While plexd cannot open UDP port 123 on `127.0.0.1`, the list is not in force: plexd asks no server and answers on no other address either, and a marked Node reports `bind_failed`. plexd tries again every 30 s and with every pull, so the key turns `applied` without a restart once the cause is gone. While a change of the proxy, the uplink choice or the discovery switch is on trial, the agent settings report waits for its end, so it can show the change up to one `trial_timeout` later. The `detail` of the report and of the log line `delivered agent setting not applied` names the cause:

| Detail | Cause | What to do |
|--------|-------|------------|
| `could not open 127.0.0.1:123: bind: address already in use`, or Windows' own text after `bind:` | Another program holds the port, such as an `ntpd`, or a chrony that serves other machines | To keep that program, pin `ntp_servers` on the host, as described below the table. To take the time from plexd instead, stop and disable the program. plexd opens the port within about a minute |
| `could not open 127.0.0.1:123: bind: permission denied` | plexd runs without `CAP_NET_BIND_SERVICE`, for example under a systemd unit or a DaemonSet of an earlier release | On a systemd host run `plexd install`, which writes the current unit, or add the [drop-in for `CAP_NET_BIND_SERVICE`](../reference/deployment/bare-metal-packaging.md#unit-file-directives), then run `systemctl daemon-reload` and `systemctl restart plexd`. On Kubernetes apply the current DaemonSet (see [`ntp_servers` reads `failed`](../how-to/kubernetes-deployment.md#ntp-servers-reads-failed)) |
| `could not open 127.0.0.1:123: the Windows Time service (W32Time) is not disabled, and it cannot share UDP port 123 with plexd` | The start type of the Windows Time service is not `Disabled`. plexd leaves the port to the service even while it is stopped | Disable the service and run another NTP client, or keep it, pin `ntp_servers`, and point the service at a marked Node on another machine (see the [Windows guide](../how-to/windows-installation.md#ntp-servers-reads-failed-naming-w32time)) |
| `could not open 127.0.0.1:123: could not read the start type of the Windows Time service (W32Time): <error>` | plexd could not ask the Service Control Manager for the start type, so it does not open the port | Run `sc.exe qc w32time` in an elevated PowerShell and follow the error. The installed service runs as LocalSystem, which may read it |

On a host with an NTP daemon of its own, pin the key and restart plexd:

```yaml
agent_settings:
  pinned: [ntp_servers]
```

`PLEXD_AGENT_SETTINGS_PINNED=ntp_servers` in the environment file of the systemd unit does the same. The key then reads `pinned` in place of `failed`, and plexd never opens the port. Without the pin plexd takes the port once two checks at least 15 s apart found it free. A daemon that restarts within that time gets its port back. A daemon that stays stopped loses the port to plexd, and an `ntpd` that finds the port taken exits when it starts again.

A marked Node with the pin has no list and reports `no_ntp_servers` in place of `bind_failed`. It serves only with the port and the list, so on a host that keeps its own daemon take the mark away on the control plane and let the daemon answer the other machines. Remove the key from the list before you go back to a plexd release that does not know it: that release does not start and names `"ntp_servers" is not a setting key`.

An upgrade through `service.upgrade` replaces the binary and keeps the systemd unit. A unit of an earlier release lacks the line `After=ntpd.service ntp.service ntpsec.service`, so plexd can open the port at the next boot before the host's `ntpd` starts, which then exits. `systemctl cat plexd.service` shows whether the line is there. Run `plexd install` to write the current unit, or add the [drop-in for the start order](../reference/deployment/bare-metal-packaging.md#unit-file-directives). The line orders the starts only and does not wait until `ntpd` holds the port. With the key pinned the order does not matter.

### A marked Node does not serve

The time server status report names the first of these states that holds:

| State | Cause | What to do |
|-------|-------|------------|
| `opted_out` | `time_server.enabled` or `PLEXD_TIME_SERVER_ENABLED` is `false`, which `time server: marked as time server, but time_server.enabled is false` at Info names too. The programs of the host still get the time at `127.0.0.1` | The host owner decided this. To let the Node serve, remove the key or set it to `true`, and restart plexd |
| `no_ntp_servers` | plexd has no list: no level sets one, the host pins the key or refuses every delivered setting, or the delivered value is invalid and plexd held none before | Read the entry `ntp_servers` of the agent settings report, which says `not_delivered`, `pinned`, `refused` or `invalid` |
| `bind_failed` | `ntp_servers` reads `failed`, or plexd could not open the port on one of the host's other addresses, which `time server: port not opened` at Warn names with `address` and `error`. plexd answers on the addresses it opened and tries the others every 15 s | For `failed`, see above. For another address, stop the program that holds the port there |
| `unsynchronised` | plexd has no time it trusts. It answers a query with the leap indicator 3 and without a time, so that no client follows it | Find out why the servers give no time from the lines below |
| `serving` | plexd answers | When a client still gets nothing, the way to the Node is closed: the mark changes neither a Policy nor a firewall. Allow UDP port 123 to the Node in a Policy for its mesh peers, and in the host's firewall for every other machine |

A mark that was just set can read `no_ntp_servers` once before the state that lasts, when the pull that brings the mark also brings the first list.

The lines of the servers and of the mark:

| Line | Level | Meaning | What to do |
|------|-------|---------|------------|
| `time server: server gives no time` | Warn | The server in `server` gave no usable answer three times in a row. `address` is the address plexd asked, and `reason` says what failed: no answer, a refused or unreachable port, a failed lookup, or an answer plexd does not use, such as one of a server that is not synchronised itself or whose root distance is 1 s or more. plexd goes on asking, and `time server: server gives time again` at Info ends the run | Let the Node send UDP port 123 to the server. The queries pass neither the HTTP proxy nor an uplink Node. A server on the mesh needs a Policy that lets the Node send to it. For a failed lookup on a host whose clock is far off, list the server's address: a resolver that checks DNSSEC needs the right time |
| `time server: servers disagree` | Warn | The time of each server in `outside` does not agree with the time of the server in `following`, the one plexd follows | Check the clocks of all the servers named. With two servers that disagree plexd follows the first of the list, so name a third |
| `time server: entry names this host, not asked` | Info | An entry of the list resolves to an address of the Node itself, and plexd does not ask itself | Nothing, when the list goes to several Nodes and another entry gives this one the time |
| `time server: no trusted time` | Warn | No server gave a time within 15 s of a new list, or the last answer is too old: plexd trusts it for less than 2 h 47 min | Find the servers that give no time from the lines above |
| `time server: invalid time_server block, keeping the mark held` | Warn | The pull's `time_server` member does not decode or has no `serve`, so plexd keeps the mark it holds. It is logged once until a member decodes | Look for an intermediary that changes the body, and check the control plane's version |
| `stored time server mark not read` | Warn | `desired-state.json` could not be read (`error`), so a marked Node answers at `127.0.0.1` alone after a restart | Nothing; the first successful pull brings the mark |
| `invalid PLEXD_TIME_SERVER_ENABLED, leaving time_server.enabled unchanged` | Warn | The variable holds a value `strconv.ParseBool` refuses, so the file's `time_server.enabled`, or the default `true`, applies | Set it to `true` or `false` in the environment file and restart plexd |

Lines that start with `time server status:` are about the report itself. `time server status: control plane does not accept time server status reports, retrying every interval` at Info means the control plane predates the report. The Node serves all the same, and the control plane shows no state for it. `time server status: send failed` at Warn names the first of a run of other failures, and `time server status: rejected, this node was removed` at Warn means the control plane removed the Node.

## Tunnel established but no traffic

```bash
plexd policies        # Check active policies
plexd logs | grep mtu # Check the mesh MTU
sudo nft list table ip plexd-mss # Linux: the MSS clamp of forwarded TCP
```

Network policies may be blocking traffic. Verify that the desired communication is allowed by the policies configured in the control plane.

`plexd policies` lists the ruleset the node applied, which is not always the one the control plane serves. When plexd could not apply the latest revision, the command says so ahead of the table:

```text
Received revision 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c2 (fingerprint q7vZ4Zx0d8nU1m3oW5bJk2pQ9rT6yH4sL0aE8cV1fG4=) is not applied: policy: enforce: policy: invalid ruleset: policy: rule 0: unsupported action "deny" (tried 3 times).
Showing the ruleset applied before it.
```

The node enforces the rows that follow, the ruleset it applied before, and not the received revision. The text after `is not applied:` is plexd's error. One that holds `invalid ruleset`, as above, names a rule plexd cannot translate, and the revision fails the same way until the control plane serves another. Any other text is a failure of the node's firewall backend. plexd applies the revision again on every state pull and counts the attempts in `tried`. It logs the first failure at Error, as `policy revision rejected, keeping previous ruleset` or `reconcile: apply firewall rules failed`, and every repeat at Debug as `policy revision still rejected`. The control plane sees the revision as `rejected` from the node's [policy status report](../reference/networking/network-policy.md#policy-status-report). `Policy enforcement is disabled` or `is unavailable` means the node enforces no ruleset at all. See [`plexd policies`](../reference/core/cli.md#plexd-policies) for every state the command prints.

The policy filters both directions on the mesh interface: what arrives on it and what the node itself sends over it. A connection the node opens to a peer needs a rule from the node's mesh IP to the peer, and the peer's policy has to let it in. A Project's allow-all policy does both. UDP to port 9, plexd's relay liveness probe, passes without a rule, and so does UDP to port 7911, its round-trip probe, in both directions. To find a packet the node's own policy drops on its way out:

- On Linux a blocked UDP or ICMP send fails at once with `EPERM`, which a local program reports as `operation not permitted`. A blocked TCP connect times out instead. `sudo nft list chain inet plexd plexd-mesh-output` lists the output chain with its counters. The guard that opens the chain, `oifname != "plexd0" accept`, has none, and a set rule counts every packet its set admits, not each rule in the set. The counter of its last rule, the default deny, grows with every packet the chain drops.
- On macOS `sudo pfctl -a com.apple/plexd -vs rules` lists the anchor's rules with their counters. The counters of `block drop out quick on <utun> from (<utun>) to any label "plexd-default-deny"`, the default deny for what the Mac sends, grow with every packet it drops. `sudo pfctl -a com.apple/plexd -sl` prints the counters of both default deny lines under their label.
- On Windows `netsh wfp show filters file=-` lists plexd's outbound filters as `plexd <chain> #<i> outbound`, with ` v6` appended at the IPv6 layer. WFP keeps no per-filter counters, so a Windows node reports no drop counters to the control plane.

On Linux and macOS plexd sends the sum of the default deny's counters to the control plane as `drops` in its [policy status report](../reference/networking/network-policy.md#policy-status-report).

If pings and WireGuard handshakes pass but TCP connections over the mesh stall, the uplink may carry less than the mesh MTU plus WireGuard's 80 bytes of encapsulation. Small packets get through and full-size ones are lost without an error, so a connection hangs at its first full-size segment. SSH, for example, hangs in key exchange. A DS-Lite uplink over PPPoE carries 1452-byte packets, which fit a mesh MTU of at most 1372.

plexd sizes the interface to the uplink when it starts, and measures again every 10 minutes. The `wireguard interface configured` line shows what it chose:

```text
level=INFO msg="wireguard interface configured" component=wireguard interface=plexd0 listen_port=51820 mesh_ip=10.99.0.5 mtu=1372 mtu_source=probe path_mtu=1452
```

- `mtu` is the MTU the interface came up with, and `path_mtu` the largest IPv4 packet the probe got through to a STUN server.
- `mtu_source=probe` means the probe measured the uplink, and `config` that `wireguard.mtu` pins the MTU. `default` means the interface came up at 1420 unmeasured: either detection is off, which logs `mesh mtu detection disabled by nat.enabled`, or no STUN server answered, which logs `wireguard: mtu probe inconclusive, using the default mtu` with the error.
- A later change logs `wireguard: mesh mtu lowered` or `wireguard: mesh mtu raised` with `old_mtu`, `mtu` and `path_mtu`. A round without an answer logs `wireguard: mtu probe inconclusive, keeping the current mtu`, and an uplink too small even for the 1280-byte floor logs `wireguard: uplink carries less than the mesh minimum mtu`.

The probe measures only the outbound IPv4 path to the STUN servers. It cannot see a bottleneck on a path to a peer that the STUN traffic does not cross, and it gets no answer where UDP to the STUN servers is blocked. In those cases set `wireguard.mtu` to the path MTU minus 80, for example `1372` for a 1452-byte path, and restart plexd. A positive value pins the MTU and turns detection off. See [MTU detection](../reference/networking/wireguard.md#mtu-detection).

If TCP between hosts behind two nodes stalls or runs slow in one direction while the nodes themselves connect fine, look at the clamp of forwarded TCP. The end hosts negotiate their MSS between their own LANs, so every node lowers the MSS of the TCP SYNs it forwards across its mesh interface to its mesh MTU minus 40, in both directions. Just before the `wireguard interface configured` line, and whenever the MTU changes, plexd logs the value:

```text
level=INFO msg="wireguard: forwarded tcp mss clamped" component=wireguard interface=plexd0 mss=1332 mtu=1372
```

A line for a changed value also carries `old_mss`. On Linux `sudo nft list table ip plexd-mss` shows the clamp itself: one rule for `iifname "plexd0"` and one for `oifname "plexd0"`, each ending in `tcp option maxseg size set <mss>`. The `counter packets` value of each rule counts the SYNs it lowered, since a rule matches only a SYN that announces more than the clamp. The rules sit on the forward hook, so the node's own connections never count. On macOS and Windows plexd clamps inside its own process and has no table to list.

`wireguard: forwarded tcp mss clamp failed` at Warn means the clamp is missing and the mesh carries TCP as it did without one. A node without `CAP_NET_ADMIN` logs it with `error="wireguard: clamp mss on \"plexd0\": netlink receive: operation not permitted"`. The next MTU probe round tries again; with `wireguard.mtu` pinned or MTU detection off no round runs, and a restart tries again.

Each node clamps only to its own size, so a connection fits both uplinks only when the node behind the smaller one clamps. A far node that runs an older plexd, without the clamp, leaves forwarded TCP towards it unclamped: uploads towards a site behind a smaller uplink slow down where the path fragments, and stall where it drops fragments, while the other direction works. Upgrade plexd on that node. The clamp covers TCP alone, and a connection keeps the MSS it opened with, so reopen connections that were open before the MTU went down. See [Forwarded TCP](../reference/networking/wireguard.md#forwarded-tcp).

## A mesh edge shows no round-trip time

```bash
plexd logs | grep 'rtt probe'                          # The round-trip probe's lines
plexd logs | grep 'handshake report: send failed'      # Handshake reports the control plane refused
sudo wg show plexd0 latest-handshakes                  # Linux: the latest handshake with each peer
sudo ss -Hlunp 'sport = :7911'                         # Linux: the socket that holds UDP port 7911
```

plexd measures the round-trip time to each mesh peer with a UDP echo on port 7911 of the mesh address, once per heartbeat interval, and sends it as `rtt_microseconds` on the peer's entry in the [handshake report](../reference/core/heartbeat-service.md#handshake-reporter). The control plane ranks a pair's relays by it, and the Console prints it on the mesh edge. A peer that answers none of three probes in a row loses its value, about three heartbeat intervals after it stopped answering, and a change of the endpoint WireGuard uses for the peer clears the value until the next answer. A node reports a peer without a value as an entry with the handshake age and the endpoint alone. See [Round-trip probe](../reference/networking/wireguard.md#round-trip-probe).

Common causes: the peer runs no plexd with the probe, a host firewall drops UDP port 7911, the node holds no fresh handshake with the peer, the probe did not start or its socket did not open, the node's sends to the peer fail, or the control plane refuses the reports.

- A peer that runs a plexd release from before the probe, or a plain WireGuard peer without plexd, answers no probe, so the node reports it without a value. A pair measures each other only when both run a plexd with the probe.
- plexd's own policy passes UDP to port 7911 on the mesh interface without a rule on every platform, but plexd opens no port in a host firewall it does not manage, such as Windows Defender Firewall or the NixOS host firewall. A node behind such a firewall still measures its peers, since the answer to its own probe comes back, but answers none of their probes, so they report it without a value. The control plane takes either end's value for a node and a relay bridge, so the node's own measurement is enough for its relays' ranking. On Windows add the rule of step 4 of the [Windows installation guide](../how-to/windows-installation.md#_4-allow-inbound-wireguard-traffic). The NixOS rule belongs to plexsphere/plexsphere-node and is tracked in plexsphere/plexsphere-node#38.
- plexd probes only a peer whose latest handshake is younger than 180 seconds and whose mesh IP lies inside the Domain's mesh prefix. A peer without a fresh handshake gets no probe and has no value; see [No peers connected](#no-peers-connected). The value is the time through the tunnel as it runs now.
- No `wireguard: rtt probe started` line, with `interval` and `port=7911`, means the probe never started: the WireGuard interface did not come up. `wireguard: rtt probe unavailable, the controller cannot read peer stats` at Info means the WireGuard controller cannot read the device's peers, and the probe stopped.
- `wireguard: rtt probe listen failed` with `address` (`<mesh ip>:7911`) and `error` means the node could not bind its socket. On Linux the `error` ends in `bind: address already in use` when another program holds UDP port 7911 on the mesh address or on the wildcard address, in `bind: cannot assign requested address` when the mesh address is not yet assigned to the interface, and in `bind to interface <iface>: operation not permitted` on a kernel before Linux 5.7 when plexd runs without `CAP_NET_RAW`, which binding the socket to the mesh interface needs there. An `error` of `wireguard: rtt probe: mesh ip <ip> is not IPv4` means the registered mesh IP is no IPv4 address, and plexd never binds the wildcard address in its place. The line comes at Warn the first time and at Debug while the bind keeps failing. Meanwhile the node sends no probe and answers none, and every value it holds goes after three rounds. plexd tries the bind again on every round, so freeing the port is enough, without a restart.
- `wireguard: rtt probe send failed`, with `peer_id`, `mesh_ip` and `error`, names a peer the node could not send its probe to. It comes at Warn the first time for that peer and at Debug while the sends to it keep failing, and each failed send counts as an unanswered probe.
- A control plane older than plexsphere/plexsphere#1145 does not know the member. It decodes the report without unknown fields and refuses every report that carries the member with `400 malformed_handshake_report`, so it records nothing of that report, the handshake ages included. plexd logs `agent: handshake report: send failed` at Warn on every tick, with an `error` that starts `api: HTTP 400 (malformed_handshake_report):` and ends with the control plane's detail. plexd has no fallback: upgrade the control plane.

## A site stays on a dead bridge

```bash
plexd logs | grep 'shared subnet'                         # Assignments, moves and the two Warn lines
plexd logs | grep -E 'failure detection|endpoint selection'  # The time held, and whether endpoint selection runs
sudo wg show plexd0 allowed-ips                           # Linux: the bridge peer that carries the subnet
sudo wg show plexd0 latest-handshakes                     # Linux: the latest handshake with each bridge
```

When tunnels on several bridges of a Project list the same site subnet, the state pull names the bridges in `shared_subnets`, the carrier first, and plexd keeps the subnet on the allowed IPs of one bridge at a time. On a node that holds the Domain's failure-detection time, endpoint selection watches every bridge of the entry and moves the subnet to the next live bridge once the path to its bridge has been dead for that time, 14 to 15 s after the bridge's last packet at the default 15 s, and logs `wireguard: shared subnet moved` with `from`, `to` and `reason=bridge_dead`. `wg show plexd0 allowed-ips` lists the subnet beside exactly one peer, the bridge the node routes the site through. The node's handshake report names the subnet in the `shared_subnets` of that bridge's entry, which the control plane shows as the mesh edge's `shared_subnets`. See [Shared subnets](../reference/networking/wireguard.md#shared-subnets).

Common causes: no bridge of the entry is alive, the move's write failed, the bridge is judged against the 15-second floor, the node holds no failure-detection time or does not run endpoint selection, the node took no entry for the subnet, or the site answers through the dead bridge.

- `wireguard: shared subnet has no live bridge` at Warn, with `subnet`, `bridge`, `silent_for` and `window`, means the holder's path is dead and no other bridge of the entry answered within its window, so the subnet stays where it is. The line comes once until the holder changes or its path is alive again. Check the standbys' handshakes with `wg show`: a standby the node never completed a handshake with is never alive.
- `wireguard: shared subnet move failed` at Warn, with `subnet`, `from`, `to` and `error`, names a device write that failed. A failed write of the new holder changes nothing, endpoint selection logs `wireguard: endpoint selection pass failed` with the same error, and the next pass tries the move again. A failed write of the old holder leaves the subnet on the new holder.
- A bridge that answers no round-trip probe is judged against at least 15 seconds, whatever lower value the Domain sets: a bridge on a plexd release through v0.38.0, a plain WireGuard peer, and a bridge behind a host firewall that drops UDP port 7911. Its WireGuard answers the node's probe only within 10 seconds, so a shorter window would leave a healthy idle bridge, and the node waits 14 seconds on it. `rtt_microseconds` on the bridge's entry of the handshake report shows whether it answers; see [A mesh edge shows no round-trip time](#a-mesh-edge-shows-no-round-trip-time).
- No `wireguard: failure detection time set` line since the start means the node holds no failure-detection time, and then it moves no subnet on its own: it keeps the subnet where the pulls put it and leaves a dead bridge only when the control plane drops it from the entry. A node also moves nothing on its own while endpoint selection does not run: `wireguard: endpoint selection disabled, persistent_keepalive is 0s` means `wireguard.persistent_keepalive` is `0s`, and `wireguard: endpoint selection unavailable, the controller cannot read peer stats` that the WireGuard controller cannot read the device's peers.
- No `wireguard: shared subnet assigned` line for the subnet means the node took no entry for it. `wireguard: shared subnet not programmed` with `subnet` and `reason` names an entry it skipped: `no_bridge` when no bridge of the entry is a peer of the pull, and `invalid`, `overlaps_mesh`, `inside_local_network` or `duplicate` as for a routed subnet. A plexd release through v0.38.0 predates the block: it routes the subnet through its carrier and follows a carrier move with its next pull.
- A subnet that moved while the site still does not answer points at the return path. The remote site has to answer a flow through the tunnel it arrived on, or route the Domain mesh CIDR into the carrier's tunnel; see [Routes and Policy](../reference/bridge/site-to-site-vpn.md#routes-and-policy).

A restarted plexd starts every shared subnet on the first bridge of its entry again, since the holder lives in memory only, and moves it on once that bridge's window passes without an answer while a standby answers.

## Traffic to another Area does not arrive

```bash
plexd logs | grep -E 'area route|area prefix|area forwarding'   # Routes, moves, skips and forwarding
plexd logs | grep -E 'failure detection|endpoint selection'      # The time held, and whether the walk runs
sudo wg show plexd0 allowed-ips                                  # Linux: the border Node that carries each prefix
sudo nft list chain inet plexd plexd-mesh-forward                # Linux border Node: the transit rule and its counter
sysctl net.ipv4.conf.plexd0.forwarding                           # Linux border Node: the forwarding switch
plexd logs | grep 'host firewall'                                # Linux border Node: what the host firewall drops and what plexd opened
```

In a Domain with Areas a node holds tunnels to the nodes of its own Area, and a border Node also to the border Nodes of the other Areas. Its state pull carries one route per other Area in the `area` block: the prefixes of that Area and the border Nodes to send them through, `via`. plexd keeps the prefixes of each route on the allowed IPs of one border Node, routes those outside the mesh through the mesh interface, and moves the route to the next live border Node once its border Node's path has been dead for the Domain's failure-detection time, 14 to 15 s after the last packet at the default 15 s. A border Node forwards between its peers with the source unchanged, so the destination's policy judges the original sender. `wg show plexd0 allowed-ips` lists each prefix beside exactly one peer, the border Node the node sends it through. No report names that border Node: the log lines show it. See [Area routes](../reference/networking/wireguard.md#area-routes).

Common causes: the node does not apply Areas, the pull carries no route for the Area, plexd skipped the route or a prefix, no border Node of the route is alive, a move's write failed, the border Node does not forward, or the destination's policy refuses the original sender.

- `wireguard: area route assigned`, with `area_id`, `border`, `prefixes` and `via`, says the node took the route and on which border Node it put the prefixes. No such line for an Area means the node took no route for it. A node whose heartbeat does not declare `area_routes`, or a Domain without Areas, receives `"area": null` and every node of the Domain as a peer, and logs no Area line at all. The pull carries no route for an Area that has no active border Node either: a marked node counts only while it runs a release that declares `area_forwarding`, on Linux, with `wireguard.area_forwarding` not `false`.
- `wireguard: area route not programmed`, with `area_id` and `reason`, names a route plexd skipped: `duplicate` when an earlier route carries the same `area_id`, `no_via` when no entry of `via` is a peer of the pull, and `no_prefix` when no prefix of the route passed its checks. `wireguard: area prefix not programmed`, with `area_id`, `prefix` and `reason`, names a prefix plexd skipped: `invalid` for one that is no IPv4 prefix without host bits, `wider_than_mesh` for one that holds the whole mesh prefix and more, `inside_local_network` for one inside a network of this host's interfaces, `peer_address` for a peer's own address, which stays on that peer, and `duplicate` for one that repeats a shared subnet, a peer's routed subnet or an earlier prefix. The first two reasons point at the control plane's plan; `inside_local_network` at an address range of the Area that collides with this host's network.
- `wireguard: area route moved` names a move: `reason=pull` when a pull no longer listed the border Node, `reason=border_dead` when the walk left a dead one, with `silent_for` and `window`, and `reason=border_back` when it moved the route back to an earlier border Node that has been alive for the failure-detection time. A route that flaps between two border Nodes points at a path that keeps dying; compare their handshakes with `wg show plexd0 latest-handshakes`.
- `wireguard: area route has no live border node` at Warn, with `area_id`, `border`, `silent_for` and `window`, means the path to every border Node of the route is dead, so the route stays on its first entry. The line comes once until the border Node changes or its path is alive again. Check the border Nodes' handshakes and whether they still run: the walk heals the loss of a border Node, not a single dead tunnel to one that other nodes still reach.
- `wireguard: area route move failed` at Warn, with `area_id`, `from`, `to` and `error`, names a device write that failed. A failed write of the new border Node changes nothing, endpoint selection logs `wireguard: endpoint selection pass failed` with the same error, and the next pass tries again.
- `wireguard: area route released` with `area_id` and `border` means a pull no longer names the route, or carries `"area": null`; a node whose desired state passed its maximum age releases its routes too (see [A node withdrew its state or did not restore it](#a-node-withdrew-its-state-or-did-not-restore-it)).
- No `wireguard: failure detection time set` line, `wireguard: endpoint selection disabled, persistent_keepalive is 0s` or `wireguard: endpoint selection unavailable, the controller cannot read peer stats` means the node moves no route on its own: it keeps each route on its border Node until a pull moves it, as it keeps a shared subnet (see [A site stays on a dead bridge](#a-site-stays-on-a-dead-bridge)).

On the border Node itself, the lines of the Area forwarder say whether it forwards:

- `area forwarding enabled` with `interface` and `area_id` says the node forwards between its peers: its pull marks it a border Node, it raised the forwarding switch of the mesh interface where the switch read `0`, and its forward chain holds the transit accept, `meta nfproto ipv4 iifname "plexd0" oifname "plexd0" counter accept comment "plexd transit"`, whose counter grows with what it forwards. `area forwarding disabled` says it stopped, with the `area_id` it forwarded for. A node that applies Areas and is no border Node holds the transit drop, `iifname "plexd0" oifname "plexd0" counter drop`, instead, and forwards nothing between peers.
- `host firewall drops forwarded traffic` at Warn with `path=area_transit` means a forward chain of another table, such as Docker's `ip filter FORWARD`, drops what the node forwards between its peers, and plexd did not open it. The transit accept ends only plexd's own chain, so the node forwards nothing although it logged `area forwarding enabled`. The line's `reason` says why plexd did not open the path, and its `rule` is the rule to add; see [A bridge or border Node forwards nothing through the host firewall](#a-bridge-or-border-node-forwards-nothing-through-the-host-firewall). `host firewall opened for forwarding` with `path=area_transit` says plexd put its accept into such a chain itself.
- `area forwarding requested but not declared` at Warn means the pull marks the node a border Node while its heartbeat does not declare `area_forwarding`, so it forwards nothing. The line comes once per run of such pulls. The log says why:
  - `area forwarding disabled by wireguard.area_forwarding` at start means the host opted out with `wireguard.area_forwarding: false`. Remove the key and restart plexd.
  - `area forwarding unavailable, the forwarding switch of the mesh interface cannot be written`, with `error`, at start means plexd cannot write `/proc/sys/net/ipv4/conf/plexd0/forwarding` and the switch reads `0`: plexd declares the feature when it can write the switch or the switch already reads `1`. A container on a host that forwards needs no writable `/proc/sys`, because its new interface takes the switch at `1` from the host. In a container the line therefore means that the switch reads `0` there: the host does not forward, or something lowered the switch before plexd started. Turn IPv4 forwarding on for the host (`net.ipv4.conf.default.forwarding=1` before plexd starts, or the switch of `plexd0` itself), or give the container a writable `/proc/sys` and restart it. plexd checks the switch again for every heartbeat, so a switch that reads `1` later declares the feature with the next heartbeat, and logs `area forwarding declared`.
  - `area forwarding withdrawn, the forwarding switch of the mesh interface cannot be written` at Warn, with `interface` and `error`, means the switch of a node that cannot write it was lowered while plexd ran. Its next heartbeat stopped declaring `area_forwarding`, so the control plane makes it no border Node with its next pull. Find what lowered the switch: the first heartbeat after it reads `1` again declares the feature again, with a new `area forwarding declared`.
- A failed step returns `area forwarding: raise forwarding:`, `area forwarding: restore forwarding:` or `area forwarding: set transit rules:` with the cause, which the reconciler logs as `handler failed`, and the next cycle tries again.
- A border Node with `policy.enabled: false` holds no transit rule: the host's own firewall decides what it forwards, plexd opens nothing in it and reports a path it drops with reason `policy_disabled`, and nothing drops the ICMP redirects its kernel sends for a forwarded flow while `send_redirects` reads `1` on `all` or on `plexd0`. Kernel WireGuard turns both off whenever the device comes up, so only a later write, by the operator or a sysctl configuration, makes the kernel send them.
- A forwarded connection is not logged, because no rule with `log: true` admits it, and the policy's drop counters do not count the transit drop. The destination's policy decides as for a direct connection from the original sender: a rule there has to allow the sender's address.
- A macOS or Windows Node does not forward between Areas. One an admin marks reads `inactive` in `plexctl node list` and follows its Area as an ordinary node (see [Platform Support](platform-support.md#known-limitations)).

After a kill, the forwarding switch a border Node raised stays raised; the next start reads `1`, leaves it as it is, and its rules decide what the kernel forwards. `sudo sysctl -w net.ipv4.conf.plexd0.forwarding=0` lowers it by hand on a node that is no bridge.

## A bridge or border Node forwards nothing through the host firewall

```bash
plexd logs | grep 'host firewall'                 # What the guard opened, removed and reports
sudo nft -a list ruleset                          # Every table; plexd's accepts carry the comment "plexd forward <in> <out>"
sudo iptables -L FORWARD -v -n                    # Docker's FORWARD through iptables-nft: its policy and what it dropped
sudo iptables-legacy -S FORWARD                   # The legacy filter table, on a host that still uses it
```

On Linux a border Node forwards between its peers, and a bridge forwards its access routes, user access and site-to-site tunnels, through the kernel's forward hook. nftables passes a packet only when every base chain on that hook accepts it, so the accept in plexd's own chain, `inet plexd`, ends only that chain. A forward base chain of another table can still drop the packet: Docker's `ip filter FORWARD` has policy drop, and ufw with a forward policy of drop and firewalld do the same. The node then forwards nothing, connections through it time out, and `area forwarding enabled` and the bridge's status reports still read healthy.

plexd's [host firewall guard](../reference/networking/host-firewall.md) finds such a chain and, with the defaults, inserts an accept for each direction plexd forwards, at the head of `DOCKER-USER` when the chain jumps there, otherwise at the head of the chain that drops. It logs `host firewall opened for forwarding` with `path`, `in`, `out`, `table`, `chain` and `trigger`, and there is nothing to do. Where it may not or cannot open a direction, it logs at Warn:

```
level=WARN msg="host firewall drops forwarded traffic" component=hostfw path=area_transit in=plexd0 out=plexd0 backend=nftables table="ip filter" chain=FORWARD reason=opening_disabled rule="nft insert rule ip filter DOCKER-USER iifname \"plexd0\" oifname \"plexd0\" accept"
```

The heartbeat reports the same direction in `forwarding_blocked`, so a control plane that reads the member can stop counting the node as an active border Node and show the cause. The `reason` says why plexd did not open it:

| `reason` | Cause | What to do |
|---|---|---|
| `opening_disabled` | `policy.open_host_firewall: false` | Add the rule the line names, or remove the key and restart plexd |
| `policy_disabled` | `policy.enabled: false`: without plexd's chain behind the accept, nothing of plexd's would filter what passes, so plexd opens nothing | Add the rule the line names, or turn policy enforcement on |
| `legacy_backend` | The legacy iptables `filter` table drops the direction, and plexd only reads that table | Run the `iptables-legacy` command the line names |
| `open_failed` | plexd's insert failed; the line carries the `error`, such as `hostfw: insert into ip filter DOCKER-USER: no such file or directory` | The next check tries again; fix what the error names |

On a Docker host add the accept to `DOCKER-USER`, the chain Docker leaves to its operator and runs first in `FORWARD`. For a border Node:

```bash
sudo nft insert rule ip filter DOCKER-USER iifname "plexd0" oifname "plexd0" accept
# or, on a host without nft:
sudo iptables -I DOCKER-USER -i plexd0 -o plexd0 -j ACCEPT
```

A bridge needs one rule per direction of each path, such as `plexd0` to the access interface and back. Write the rule with interfaces alone. The guard recognizes such an accept, then opens nothing and reports nothing, and logs `host firewall no longer drops forwarded traffic` once the direction leaves the report. A rule that also matches addresses, connection state or marks is not recognized: plexd adds its own accept beside it, or, with opening off, keeps reporting the direction. A rule added with `nft` or `iptables` lives in the kernel only, so a reboot or a reload of the firewall that owns the table removes it; keep it in the host's firewall configuration.

A reload of firewalld or ufw that rewrites the table removes plexd's own accept too. The guard watches nftables and puts it back about 1 s after the change, and at the latest at the next `heartbeat.interval`; a legacy table is checked at that interval alone. Other lines point at the guard itself: `host firewall check failed` at Warn means plexd could not list the nftables ruleset and keeps its last report, `host firewall legacy iptables unreadable` that it could not read the legacy table, and `host firewall change watch unavailable` that it repairs only at the interval. See [Log Lines](../reference/networking/host-firewall.md#log-lines).

A control plane that predates [plexsphere/plexsphere#1228](https://github.com/plexsphere/plexsphere/issues/1228) refuses every heartbeat that carries `forwarding_blocked`; see [Every heartbeat refused after an agent upgrade](#every-heartbeat-refused-after-an-agent-upgrade).

## A user access device reaches no Node

```bash
plexd logs | grep -E 'user access|device rule|stored state'  # The rule sets applied, the lines of logged rules, each provider up or down, each device skipped
sudo nft list table inet plexd-devices                       # Linux: the rules of each provider's interface, with counters
sudo pfctl -a com.apple/plexd -vs rules                      # macOS: the lines whose label starts with plexd-device, with counters
```

plexd writes most of these lines once per change, so the one you need can be old. On macOS `plexd logs` shows the last 100 lines of the log file; `grep -E 'user access|device rule|stored state' /Library/Logs/plexd/plexd.log` finds an older one. On Windows search the Event Log in PowerShell:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='plexd'} |
  Where-Object Message -Match 'user access|device rule|stored state|source rewrite dropped' |
  Sort-Object TimeCreated | Format-List TimeCreated, LevelDisplayName, Message
```

A bridge judges what a user access device sends into the mesh, and to the bridge's own mesh address, by the device rules of the device's provider, which the control plane compiles from the Policies. There a device reaches what a Policy of the bridge's Project with the source `*`, its provider or the device itself allows, and nothing else. A Policy whose source is the bridge's Node does not cover the devices behind it. See [Policy and Device Traffic](../reference/bridge/user-access-integration.md#policy-and-device-traffic).

The bridge sends no answer to a packet it drops, so the device's connection times out, and no log line names the packet. A count alone shows what no device rule allowed:

| Platform | Where the count is |
|---|---|
| Linux | The last rule of the chains `<interface>-forward` and `<interface>-prerouting` |
| macOS | The lines with the label `plexd-device-deny` |
| Windows | `count` in the line `mesh source rewrite dropped packets` with `reason=device_rules`, which plexd writes at most once a minute. The rules run inside the plexd process, so no command of the host lists them |

To see which connections get through, set `log: true` on a rule: plexd then writes `device rule allowed connection` for each connection the rule allows.

Common causes: no Policy allows the device the connection, the bridge cannot apply the provider's rules, the destination Node does not let the bridge in, or the device has no tunnel to the bridge. When the devices lost their reach with an upgrade from a release without device rules, follow the Migration note on device rules under [policy](../reference/core/configuration.md#policy). It also says how to keep the behavior of the earlier release.

- `applied device rules` at Info names each rule set the bridge took, with `provider_id`, `interface` and `count`, the number of rules that can match a device the bridge serves. `count=0` for a provider that is up means that no Policy allows any of these devices anything. A provider created a moment ago can read `count=0` as well, because the control plane takes up to 30 s to compile the Policies that cover it. Author a Policy whose source is `*`, the provider or the device; the control plane's guide shows [one that lets a single device reach one port](https://github.com/plexsphere/plexsphere/blob/27d679ef70d027731a76f3057214316f794bcbda/docs/how-to/mesh/give-a-device-access-to-the-mesh.md#allow-the-device-to-reach-the-nodes). For a service on the bridge's own mesh address the destination of the Policy has to match the bridge's Node, and on a Windows bridge no Policy opens such a service (see [Windows](../reference/bridge/user-access-integration.md#windows)). plexd also logs `count=0` when it closes the interface of a provider that is down, or that a pull removes or rebuilds (see [Which device rules stay](../reference/bridge/user-access-integration.md#which-device-rules-stay)). On the control plane `plexctl policy ruleset <node-id>`, with the id of the bridge's Node, lists the compiled rules in the rows with `user-access:` under `SOURCE`, and `plexctl policy check` with `--user-access-source` checks one connection. `plexd policies` lists the `policy` block alone, not the device rules.
- `count=0` before `stored state restored`, on the first start after an upgrade from a release without device rules, means that the bridge runs on the state that release stored, which holds none. The devices reach nothing in the mesh until the first pull succeeds.
- `user access provider down` at Warn with `reason=policy_not_applied` means that the current rules of the provider are not in force, so the bridge serves none of its devices. An `error` such as `policy: device rules of provider "<id>": rule 2: port range 0-65535 out of bounds` names a rule plexd cannot translate by its position, counted from 0. One such rule refuses the whole set. The control plane accepts a port range that starts at 0 and plexd does not: change the Policy to ports from 1 on. `the mesh prefix is not known` means that the bridge's WireGuard interface did not come up, and `policy: nftables:` or `policy: pf:` behind the provider's id that the host's firewall did not take the rules. [Reasons](../reference/bridge/user-access-integration.md#reasons) lists the other causes. plexd tries a changed set at once and an unchanged one again after a while (see [Retry](../reference/bridge/user-access-integration.md#retry)).
- The same line with the error `this platform cannot judge the traffic of a tailscale client, so plexd disconnects it`, or of a `netbird` client, comes from a macOS or Windows bridge. The provider carries `rules`, an empty list included, which plexd cannot apply to such a client there. It starts no client, and at every attempt it disconnects one that runs, also one the host connected, when it finds the client's command on its own `PATH`. When the error goes on with `executable file not found`, or with another error of the command, the client may still be connected, and its users reach the mesh unjudged: disconnect it yourself. Serve the devices from a Linux bridge or with a `wireguard` provider. A bridge with `policy.enabled: false` serves the provider again, and it forwards the traffic of every device unfiltered. See [Device rules on macOS and Windows](../reference/bridge/vpn-providers.md#device-rules-on-macos-and-windows).
- Your own `tailscale` or `netbird` session on a macOS or Windows bridge ends again and again, every minute or two by default: the control plane lists a provider of that kind on the bridge, and plexd disconnects the client as above. It logs the `user access provider down` line once, not at each disconnect. To keep the session, remove the provider from the bridge Resource in the control plane, then connect the client again.
- The rules allow the connection and the destination Node does not answer: that Node judges the packet under its own rules for the bridge's mesh address. For a Policy whose source is a provider or a device, the control plane sends it such a rule only while the bridge declares the feature `user_access_policy`, which `plexctl bridge user-access status` shows under `APPLIES_POLICIES`. The control plane follows a change of that declaration within 30 s, and the destination Node gets or loses the rule with its next pull. A forward chain of the bridge's host firewall can drop the packet too (see [A bridge or border Node forwards nothing through the host firewall](#a-bridge-or-border-node-forwards-nothing-through-the-host-firewall)).
- An open TCP connection of a device can break although a rule allows it. On macOS it breaks when another rule for its destination changes or goes, and when plexd restarts, and the device has to open it again. On Linux an answer from a service on the bridge's mesh address, or from a host behind another interface of the bridge, can get lost when it comes more than 60 s after the device closed its sending side and neither side sends keepalives. See [Policy and Device Traffic](../reference/bridge/user-access-integration.md#policy-and-device-traffic).
- On macOS plexd drops what a device sends into the mesh, or to the bridge's mesh address, in IP fragments, whatever the rules allow.
- `connected_devices` `0` in the bridge's [user access status report](../reference/bridge/user-access-integration.md#user-access-status-report) means that no device of the `wireguard` provider completed a WireGuard handshake within the last 180 s, so nothing reaches the rules. Check the endpoint and the keys in the device's configuration, and whether the host's firewall lets the provider's UDP port in.

`user access provider has no device rules, its traffic is forwarded unfiltered` at Info means that the control plane sent no `rules` for the provider, as one that predates device rules does. `user access: policy enforcement is off, device traffic is forwarded unfiltered` means that `policy.enabled` is `false`. In both cases no device rule judges what a device sends into the mesh, and the destination Node's rules for the bridge's mesh address decide.

## A Linux relay forwards in the process

```bash
plexd logs | grep 'relay: kernel forwarding'          # Started, unavailable, attached, passes to the process, stopped
plexd logs | grep 'relay: kernel session'              # Debug: sessions the kernel took or refused
uname -r                                               # Linux 6.6 or newer is needed
systemctl show plexd -p CapabilityBoundingSet          # Linux: whether the unit grants CAP_BPF
sysctl net.ipv4.conf.plexd0.forwarding                 # The mesh interface's IPv4 forwarding flag
```

On Linux 6.6 or newer a relaying bridge forwards the transport datagrams of the sessions its relay placed in the kernel, through the eBPF program `relay_forward` at tcx ingress, and logs `relay: kernel forwarding started` with `listen_port` and `mesh_interface` each time the relay starts. Without that line, or after one of the lines below, the relay forwards every datagram in the plexd process. It relays as before, only slower and at a higher CPU cost: in the lab of 2026-11-26 a relayed pair got about 1.1 Gbit/s at 1.3 to 1.5 cores in the process, and 1.9 Gbit/s through the kernel. See [Kernel Forwarding](../reference/bridge/nat-relay.md#kernel-forwarding).

Common causes: plexd lacks `CAP_BPF`, the mesh interface did not exist when the relay started, the kernel is older than 6.6 or lacks tcx, forwarding is off on the mesh interface, or a read of the kernel's table failed.

- `relay: kernel forwarding unavailable, forwarding in the process` at Info, once per start of the relay, names in its `error` why the kernel path did not start. The relay tries again only when it starts again: when a pull disables and enables it, moves it to another `listen_port`, or plexd restarts.
- An `error` of that line that contains `map create: operation not permitted`, such as `bridge: relay: kernel forwarding: relaybpf: load: map relay_sessions: map create: operation not permitted (MEMLOCK may be too low, consider rlimit.RemoveMemlock)`, means plexd lacks `CAP_BPF`. The MEMLOCK hint comes from the eBPF library and does not apply on the 6.6 or newer kernels the kernel path needs, so raising `RLIMIT_MEMLOCK` changes nothing. A self-upgrade replaces the binary alone and keeps the unit an earlier release wrote, which lacks the capability. Run `plexd install` to write the unit again, or add the `bpf.conf` drop-in from [Unit file directives](../reference/deployment/bare-metal-packaging.md#unit-file-directives), then run `systemctl daemon-reload` and `systemctl restart plexd`. A Kubernetes pod needs `BPF` added to its capabilities, which the shipped DaemonSet does not add (see [Kubernetes Deployment](../reference/deployment/kubernetes-deployment.md#daemonset-configuration)).
- An `error` that starts with `bridge: relay: kernel forwarding: mesh interface "plexd0":` means that, when the relay started, the host had no interface of the name it gives, the `wireguard.interface_name` bridge setup ran with. The mesh interface was removed or renamed after plexd started; `ip link show plexd0` shows whether it exists. Restart plexd, which creates the interface again before the relay starts.
- An `error` that contains `relaybpf: tcx attach probe:` means the kernel has no tcx: it is older than Linux 6.6, which `uname -r` shows, or lacks tcx. Such a bridge relays in the process until it runs a kernel with tcx.
- `relay: kernel forwarding passes datagrams to the process, forwarding is off on the mesh interface` at Warn, with `mesh_interface`, at most once a minute, means the program's route lookups through the mesh interface fail, so every transport datagram passes to the process. Something wrote 0 to `net.ipv4.ip_forward` or `net.ipv4.conf.all.forwarding`, which writes the flag of every interface, and with it reset the mesh interface's flag that bridge setup turned on: `sysctl net.ipv4.conf.plexd0.forwarding` reads 0. Restart plexd, whose bridge setup writes the flag again, or set it back with `sudo sysctl -w net.ipv4.conf.plexd0.forwarding=1`. The line stops once the counter `fib_fwd_disabled` stops growing. For IPv6 the kernel path sets `net.ipv6.conf.plexd0.forwarding` itself, and `relay: ipv6 forwarding flag not set on the mesh interface` at Debug names a read or write of that flag that failed.
- `relay: kernel forwarding stopped, forwarding in the process` at Warn, with `error`, means a read of the kernel's table, or taking a session out of it, failed, and the relay closed the kernel path. The `error` names the call, such as `relaybpf: read sessions:`. The relay goes on in the process until it starts again, which a restart of plexd brings about.
- With the kernel path started, a pair whose datagrams still pass through the process shows up at Debug (`PLEXD_LOG_LEVEL=debug`). `relay: kernel session not installed` names why the kernel refused the pair's sessions: `address families differ` when the two peers reach the relay over IPv4 and IPv6, `link-local address`, or `is not Ethernet` for a route through a PPP, tun or WireGuard interface. Such a pair stays in the process by design. `relay: kernel forwarding counters` after every sweep counts where the datagrams went.

## A moved node does not follow its new mesh address

```bash
plexd logs | grep 'mesh address'                     # The moves and the steps that failed
ip -4 addr show plexd0                               # Linux: the address the mesh interface holds
sudo grep '"mesh_ip"' /var/lib/plexd/identity.json   # Linux: the address a restart starts from
```

The control plane can move a node to another mesh address, and does so only while the node's latest heartbeat declared `mesh_readdress`. Every state pull carries the address as `mesh_ip`, so the node follows a move with its next pull, at most one reconcile interval (60 s by default) later. Its peers learn the address with their own pulls, and a pair has no connectivity until both sides have pulled. plexd replaces the address on the mesh interface in place and logs `wireguard: mesh address replaced` with `interface`, `previous_mesh_ip` and `mesh_ip`, then `mesh address changed from state pull` with `previous_mesh_ip` and `mesh_ip`. The parts that hold the address follow, and plexd writes the address to `identity.json`. A restart logs `existing identity loaded` with the `mesh_ip` it starts from. See [Mesh Address Changes](agent-lifecycle.md#mesh-address-changes).

A move ends the tcp sessions that listened on the old address, which report `terminated_by: plexd_close`; their operators open new ones. ssh and desktop sessions stay. A desktop stream on the relayed path keeps its socket on the old address and ends once ICE gives the viewer up; the session's next attach gathers on the new address.

A moved node on Linux whose mesh names, its own and its peers', stopped resolving through systemd-resolved while `resolvectl status plexd0` names the new server is covered under [A mesh name does not resolve](#a-mesh-name-does-not-resolve).

Common causes: a step of the move failed, the interface cannot change its address while plexd runs, the write to `identity.json` failed, or the pull named an address plexd does not apply.

- `mesh address not applied; retrying on the next pull` with `step`, `mesh_ip` and `error` names a step of the move that failed. It comes at Error the first time for an address and at Debug while the step keeps failing. plexd calls the failed step again on every pull, so once its cause is gone the next pull completes the move without a restart.
- With `step=interface` the replace on the mesh interface failed, and the `error` starts with `wireguard: readdress:`. plexd keeps using the old address, moves no other part and writes nothing to `identity.json`. The next pull repeats the replace with the same two addresses, which also completes a replace that stopped halfway.
- With `step=mesh-dns` the resolver could not move its listener to the new address, and the `error` starts with `meshdns: rebind <address>:<port>:`. This happens on Linux only: on macOS and Windows the resolver listens on `127.0.0.1` and does not move. The resolver keeps its sockets on the old address, and its registration with systemd-resolved keeps naming that address, which the interface no longer holds. An `error` that ends in `bind: address already in use` means another program holds the resolver's port (`dns.listen_port`, 5354 by default) on the new address or on the wildcard address; free the port. A failed `mesh-dns` step does not stop the steps after it, and plexd writes the address to `identity.json` once the interface took it, whatever a later step does.
- The steps `sessions`, `site-to-site` and `mesh-rewriter` report no error, so the line names only `step=interface` or `step=mesh-dns`. `sessions` ends the tcp sessions on the old address, and new ones listen on the new address. `site-to-site` builds the site-to-site tunnels of a macOS bridge again with the new address. `mesh-rewriter` moves the in-process source rewrite of a Windows bridge to it.
- `mesh address cannot be applied while plexd runs; restart plexd to use it` at Error, once per address, means the pull carried a new address while the interface cannot change its address in place: the WireGuard interface did not come up (`wireguard setup failed, continuing without WireGuard` at start), its controller cannot replace an address, or it carries a host `/32` because the identity holds no usable Domain mesh CIDR. Such a node declares no `mesh_readdress`, so the control plane moved it while the latest heartbeat came from an earlier run of plexd that declared the feature. plexd writes the new address to `identity.json` and keeps the old one on the interface and in every other part, so peers that pulled the move cannot reach the node. Restart plexd, which brings the interface up with the address `identity.json` holds. When the interface did not come up, first remove the cause that the setup line's `error` names.
- `mesh address not persisted; retrying on the next pull` at Warn means the write to `identity.json` failed. Its `error` starts with `registration: commit mesh ip:`, and plexd writes again on every pull. The node runs on the new address, or, when plexd also logged `mesh address cannot be applied while plexd runs` for the address, still on the old one. A restart before a write succeeds starts from the old address in both cases. A node that ran on the new address moves again with the first pull after the restart. For a node that could not apply the address, remove the cause of the failed write and check that `identity.json` holds the new address before you restart plexd.
- `mesh address from state pull refused` at Warn, with `mesh_ip` and `error`, once per address, means plexd applies nothing of the pulled address and writes nothing: it is no IP address, or an unspecified, loopback or multicast one, or the interface refused it as IPv6, link-local or outside its mesh prefix. A node moves only inside the prefix its interface came up with, the Domain mesh CIDR of its registration.
- No `mesh address changed from state pull` line after a move means the node did not see it yet, or the control plane sends no `mesh_ip`: one that predates the member never moves a node. With `PLEXD_LOG_LEVEL=debug`, plexd logs `state pull carried no mesh_ip; keeping the address` on every pull without the member.

## A mesh name does not resolve

```bash
resolvectl status plexd0                      # The link's server, domains and default-route flag
resolvectl query db-1.openstack.lab.internal  # Ask systemd-resolved directly
resolvectl query --type=SRV _postgres._tcp.openstack.lab.internal  # A record of another type
resolvectl query host.corp.example.com        # A name under a forward zone
plexd logs | grep -E 'mesh dns|component=meshdns|dns block|PLEXD_DNS_ENABLED|(control plane|proxy) name'  # The resolver's log lines
```

On Linux, plexd answers the mesh names of its Domain on the Node's own mesh IP, port 5354 by default, and registers the Domain's zones with systemd-resolved on the mesh interface (`wireguard.interface_name`, `plexd0` by default). `resolvectl status plexd0` should list the server `<mesh IP>:5354`, the search domain, each routing domain with a leading `~` (every other zone that no zone above it covers, every reverse zone, and every forward zone of the Node's forwarding setting), and `-DefaultRoute`. With a catch-all it shows `+DefaultRoute` instead, and the domains end in `~.`. A link without that server has no registration. `resolvectl query` names the link an answer came from, so a mesh name answered through the mesh interface shows `plexd0`. A bare host name resolves through the search domain, and a mesh IP resolves to its name when the Domain's reverse zones cover it.

`resolvectl status plexd0` should also read `Current Scopes: DNS`. `Current Scopes: none` beside the listed server means systemd-resolved holds no address or no carrier for the link, so it sends the mesh names to its other servers, which answer `not found`. On plexd v0.40.0 this follows every move of the node to another mesh address: the move ends with the delete of a `/32` of the new address, which systemd-resolved takes as the removal of the address (see [Replacing the address on each platform](../reference/networking/wireguard.md#replacing-the-address-on-each-platform)). `systemctl restart plexd` brings the scope back, and so does `ip addr change <mesh IP>/<prefix length> dev plexd0`, run as root, without a restart. A release after v0.40.0 keeps the scope across a move.

plexd also answers the records the Domain and its Projects define. `resolvectl query` asks for addresses unless `--type` names another type, such as `--type=SRV`, `--type=MX` or `--type=TXT`. With `--type` it prints each record as `<name> IN <type> <data>`, followed by `-- link: plexd0`. A name that exists without a record of the type prints `does not have any RR of the requested type`. A CNAME whose target lies outside the mesh zones is answered as the CNAME alone, for the system resolver to follow. systemd-resolved follows it through its other servers, so `resolvectl query` shows the address without the link `plexd0`, and the target in parentheses. See [Answer Table](../reference/networking/mesh-dns.md#answer-table).

On macOS, plexd answers on `127.0.0.1`, port 5354 by default, because a Mac cannot reach its own utun mesh IP, and registers the Domain's zones in configd's dynamic store, from which mDNSResponder takes its per-domain resolvers. `scutil --dns` should list resolvers for the search domain and the routing domains, each with `nameserver[0] : 127.0.0.1` and a `port` line naming 5354, and the search domain also as a `search domain` of the primary resolver. `dig @127.0.0.1 -p 5354 <name>` asks plexd directly. `printf 'open\nlist State:/Network/Service/plexd-meshdns-.*/DNS\nquit\n' | sudo scutil` lists the keys plexd holds: `plexd-meshdns-search`, `plexd-meshdns-match-0` and any further match keys, and with a catch-all `plexd-meshdns-default`. A Mac that lists none has no registration. `dscacheutil -q host -a name <name>` resolves a name through the system resolver as other programs do and prints `ip_address: <address>`, and `dscacheutil -q host -a ip_address <mesh IP>` prints the name of a mesh IP that the Domain's reverse zones cover. `dig` and `nslookup` on macOS ask the servers in `/etc/resolv.conf` and so never reach a supplemental entry: a mesh name they do not resolve says nothing about plexd. mDNSResponder caches an answer for its TTL of 10 seconds, while plexd flushes the cache whenever it changes the registration, so an answer cached before the change, such as a negative one for a mesh name, does not outlive it. See [Registration on macOS](../reference/networking/mesh-dns.md#registration-on-macos).

On Windows, plexd answers on `127.0.0.1`, port 53, the only port the Name Resolution Policy Table sends to, and registers the Domain's zones as rules of that table, from which the DNS Client (`Dnscache`) takes the server for the names under each rule, and the search domain as the mesh adapter's search list. In PowerShell, `Get-DnsClientNrptPolicy` should list the search domain and the routing domains, each with a leading dot and the name server `127.0.0.1`, and with a catch-all also `.local` without a name server and `.`. `reg query "HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig" /s` lists the rule keys plexd holds: `plexd-meshdns-match-0` and any further match keys, and with a catch-all `plexd-meshdns-exempt-local` and `plexd-meshdns-default`. On a host whose Group Policy configures the table, `reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig" /s` lists the same keys there, and elsewhere it prints an error, because the key does not exist. A host that lists none has no registration. `Resolve-DnsName <name>` resolves a name through the DNS Client as other programs do, and `Resolve-DnsName -Server 127.0.0.1 <name>` asks plexd directly. `nslookup` asks the adapter's DNS server itself and bypasses the table, so a mesh name it does not resolve says nothing about plexd. plexd empties the DNS Client's cache whenever it registers or removes a rule, except in the cleanup after a failed registration. On a host whose Group Policy configures the table, the DNS Client follows a change of plexd's rules only after a machine policy notification, which plexd sends when it runs as the service; on the CI runner, which is not domain-joined, the DNS Client followed one within 0.6 seconds, and how long it takes on a domain-joined host was not measured. See [Registration on Windows](../reference/networking/mesh-dns.md#registration-on-windows).

The log lines say why a name is missing:

- No `mesh dns listening` line means the resolver did not start. `mesh dns disabled by dns.enabled` means `dns.enabled` is `false`. `wireguard unavailable, mesh dns not started` means the WireGuard interface did not come up. After a crash or a kill on Linux, the setup fails on the `plexd0` the killed run left behind, and the stop of this run deletes it, so restart plexd once more. `mesh dns not started, the mesh ip does not parse` means the mesh IP that registration assigned is not an IP address; its `mesh_ip` key shows it. `mesh dns listener cannot bind, mesh names are not answered` means another program holds the port; set `dns.listen_port` to a free one and restart plexd. On Windows its `hint` reads `free port 53 on 127.0.0.1, the only port the Name Resolution Policy Table sends to, or set dns.enabled: false`: another port would bind but stay unregistered, so stop the program that holds port 53 on `127.0.0.1`, or turn mesh DNS off.
- `mesh dns not registered, systemd-resolved is not usable` means the host has no systemd-resolved, one older than 246, or no reachable system bus. Its `reason` says which. A stopped systemd-resolved counts as none, because plexd does not start it. On macOS the line reads `mesh dns not registered, configd is not usable` and means `/usr/sbin/scutil` is missing; its `reason` reads `meshdns: scutil: /usr/sbin/scutil is missing: meshdns: no usable system resolver`. On Windows the line reads `mesh dns not registered, Dnscache is not usable` and means `dns.listen_port` is set to a port other than 53, which the Name Resolution Policy Table cannot send to, because a rule names its server by address only; its `reason` reads `meshdns: nrpt: the Name Resolution Policy Table sends queries to port 53 only, and the resolver listens on 127.0.0.1:<port>: meshdns: no usable system resolver`. Remove `dns.listen_port`, or set it to 53, and restart plexd. The resolver still answers on the `listen` address; see [Hosts without systemd-resolved](../reference/networking/mesh-dns.md#hosts-without-systemd-resolved).
- `mesh dns registration failed` carries the error systemd-resolved returned. `org.freedesktop.resolve1.LinkBusy` means systemd-networkd manages the link, which then cannot take settings over D-Bus. On macOS it carries the error of a scutil run, `meshdns: scutil: <op>: ...` with `<op>` `list`, `apply` or `revert`: for example `meshdns: scutil: apply: <output>` when scutil printed anything but `No such key` for the script that writes the keys, or `meshdns: scutil: list: context deadline exceeded` when scutil did not finish within the 5 seconds plexd gives it. See [scutil Errors](../reference/networking/mesh-dns.md#scutil-errors) for every form. After a failed `apply` script plexd removes every plexd key once and flushes nothing. On Windows it carries an error of the registry or of the search list, `meshdns: nrpt: <step>: <cause>` with `<step>` one of `list <store>`, `read <store> <key>`, `write <store> <key>`, `delete <store> <key>`, `open policy store`, `delete policy store` and `search list <iface>`, and `<store>` `local` or `policy`: for example `meshdns: nrpt: write local plexd-meshdns-match-0: <cause>`, or `meshdns: nrpt: search list plexd0: no such adapter` when no adapter carries the interface name. See [NRPT Errors](../reference/networking/mesh-dns.md#nrpt-errors) for every form. After a failed registration plexd clears the search list, deletes every plexd rule and flushes nothing. plexd tries again on every pull.
- `state pull carries no dns block, keeping the names held` means the control plane sent no names. A control plane that predates the block never sends one.
- `mesh dns skipped invalid entries` names the entries of the block plexd refused, up to five. A skipped record reads `record "<fqdn>" of type "<type>" <reason>`, and the other names and records keep answering. See [Records](../reference/networking/mesh-dns.md#records) for the checks. A skipped forward zone reads `forward zone "<zone>" <reason>` and a skipped resolver `resolver "<value>" of <owner> <reason>`, after the sentences of the records. A forward zone that a mesh zone shadows is skipped, because the mesh zone answers its names. See [Forward Zones and Resolvers](../reference/networking/mesh-dns.md#forward-zones-and-resolvers).

A program resolves through systemd-resolved only when `/etc/resolv.conf` or `nsswitch.conf` sends it there: `/etc/resolv.conf` names the stub listener `127.0.0.53`, or the `hosts` line of `/etc/nsswitch.conf` lists `resolve`. `resolvectl query` always asks systemd-resolved, so a name that `resolvectl query` answers and a program does not points at the program's resolver configuration. On the Node itself, `dig @<mesh IP> -p 5354 <name>` asks plexd's resolver directly. A query from any other address gets no answer, so the same command run in a container or Pod network fails by design.

systemd-resolved caches every answer for its TTL of 10 seconds, so a renamed host answers under its new name at most 10 seconds after the pull that carried the change. See [Mesh DNS](../reference/networking/mesh-dns.md).

### A forwarded name does not resolve

A name under a forward zone, or with a catch-all any name no other link's domain matches, goes from systemd-resolved to plexd, and plexd passes it on to the resolvers of the Node's forwarding setting on port 53. `resolvectl query` names the link `plexd0` for such an answer. On macOS mDNSResponder sends such a name to plexd through plexd's match entries or its default-resolver entry, and `dscacheutil -q host -a name <name>` asks for it. On Windows the DNS Client sends such a name to plexd through plexd's match rules or its rule for `.`, and `Resolve-DnsName <name>` asks for it. The log lines say where it stops:

- `mesh dns forwarding updated` with `forward_zones` and `catch_all` shows how many forward zones and catch-all resolvers plexd accepted. No such line, or zero counts, means the Node forwards nothing: the Node's Domain or Project holds no forwarding setting, or the control plane does not send the `forwarding` member. `dns block carries no forwarding member, keeping the forwarding held` means the control plane sent a block without the member, and plexd forwards as before.
- `mesh dns resolver does not answer` names the `resolver` and the `zone` (`.` for the catch-all) of a resolver that sent no reply in time or refused the connection, with the `error`. plexd asks it after the other resolvers of its zone for 30 seconds. `mesh dns resolver answers again` says it came back. A query that no resolver answers gets `SERVFAIL`, and with `PLEXD_LOG_LEVEL=debug` logs `mesh dns forwarded query failed`. systemd-resolved asks three times before a lookup fails, `resolvectl query` included. Resolvers that send nothing back make plexd wait its 4 seconds each time, so such a lookup fails with `SERVFAIL` only after about 12 seconds. Resolvers that refuse the query, with an ICMP port unreachable or a TCP reset, make plexd answer `SERVFAIL` at once, so the lookup fails at once too, and the `error` of `mesh dns resolver does not answer` names the refused connection. The mesh names keep answering meanwhile. See [Asking the Resolvers](../reference/networking/mesh-dns.md#asking-the-resolvers).
- A name that fails with `SERVFAIL` while no resolver is reported down got that code from the resolver itself, which plexd relays as it relays every reply. plexd asks the next resolver after a `SERVFAIL` or `REFUSED` and passes the last one on when none answers otherwise.

A resolver behind a bridge is reached through the mesh, so the Domain's network policy has to allow UDP and TCP port 53 from the Node to it. Without that rule the resolver never answers, and plexd logs `mesh dns resolver does not answer` with `error="context deadline exceeded"`. The Node's own policy filters what the Node sends over the mesh as well, so on Linux it drops a UDP query before it leaves: the attempt fails at once, and the `error` ends in `operation not permitted` instead. A resolver the Node reaches outside the mesh needs a route and a firewall that pass port 53 the same way.

A catch-all takes only the names no other link claims: a name under a domain that another link holds, such as a DHCP search domain on `eth0`, still goes to that link. A program that does not resolve through systemd-resolved never asks plexd. See [The Catch-All as Default Route](../reference/networking/mesh-dns.md#the-catch-all-as-default-route).

### A catch-all that does not answer

systemd-resolved does not fall back to another server for the names a catch-all takes, so a catch-all whose resolvers are all down fails every lookup of the host outside the mesh zones and the other links' domains with `SERVFAIL`. The mesh names keep answering, and plexd keeps reaching its control plane: when the control plane's name stops resolving, it dials the address the name last resolved to and logs `control plane name does not resolve, dialing its last address` (see [Dial Fallback](../reference/core/control-plane-client.md#dial-fallback)). With `api.proxy_url` set, the same holds for the name of the HTTP proxy, and the line starts with `proxy name`. To recover:

1. Correct the setting on the control plane: point the catch-all at resolvers that answer, or remove it. The next pull brings the setting within one reconcile interval. New catch-all resolvers take over at once, with no call to systemd-resolved. A removed catch-all makes plexd register the link again, without `~.` and with `-DefaultRoute`.
2. When the Node must resolve other names before that pull, `resolvectl revert plexd0` clears the link by hand. The mesh names and the forward zones then no longer resolve through systemd-resolved either, and plexd does not apply the same registration again: the link stays cleared until the registration changes, as it does when the catch-all is removed, or plexd restarts. New catch-all resolvers leave the registration as it was, so restart plexd after that correction to register the link again.
3. To turn mesh DNS off on the Node altogether, set `dns.enabled: false`, or `PLEXD_DNS_ENABLED=false`, and restart plexd. The start reverts the link, and plexd answers no mesh name and forwards nothing until you turn it on again (see [Stop, Crash and Opt-Out](../reference/networking/mesh-dns.md#stop-crash-and-opt-out)).

After a crash or a kill of plexd with a catch-all, the link keeps `~.` and nothing answers on its server, so every such lookup fails until plexd starts again, which reverts the link.

On macOS the catch-all is plexd's default-resolver entry, and macOS keeps the primary network service's resolver as a second default resolver. Whether macOS ever asks that resolver for a name the catch-all should take, for example after plexd answers `SERVFAIL` for a dead catch-all resolver, was not measured, so a catch-all on macOS does not guarantee that the catch-all resolvers see every name. Steps 1 and 3 hold there: a removed catch-all makes plexd remove its key `plexd-meshdns-default`, and a start with `dns.enabled: false` removes every plexd key. After a crash or a kill, the utun goes with the process, but the keys stay in configd's dynamic store until the next start of plexd removes them or a reboot clears them, and every name the default entry takes fails meanwhile. To remove them by hand without starting plexd, run `sudo scutil` with `open`, a `remove <key>` line for each key the list command above names, and `quit`. See [Registration on macOS](../reference/networking/mesh-dns.md#registration-on-macos).

On Windows the catch-all is plexd's rule for `.`, and it is exclusive: it takes every name that no more specific rule of the Name Resolution Policy Table matches, the host's DHCP suffixes and the names of its Active Directory domain included. A host in an Active Directory domain therefore resolves its domain's names only when the catch-all resolvers answer them, or a forward zone covers the domain. `.local` stays with multicast DNS, because plexd writes an exemption rule for it. Steps 1 and 3 hold there: a removed catch-all makes plexd delete its keys `plexd-meshdns-default` and `plexd-meshdns-exempt-local`, and a start with `dns.enabled: false` deletes every plexd key. Step 2 does not hold for long: a key deleted by hand comes back at the next machine policy change, when plexd's Group Policy watcher writes the rules again. After a crash or a kill, the adapter goes with the process, but the rules stay in the registry until the next start of plexd removes them or a reboot clears them, because the keys are volatile, and every name fails meanwhile. To remove them by hand without starting plexd, run `reg delete "HKLM\<store path>\<key>" /f` from an elevated shell for each plexd key the `reg query` commands above list, then `ipconfig /flushdns`. See [The Catch-All on Windows](../reference/networking/mesh-dns.md#the-catch-all-on-windows).

## An SSH login is refused

```bash
plexd logs | grep 'ssh login refused' # plexd: each refused login, with its user and the reason in error
```

The SSH client only sees `Permission denied`, whatever the reason is. plexd logs it as `ssh login refused` at Warn, with the `connection_id`, the `user` and the `error`. On macOS `plexd logs` shows the last 100 lines of the log file; `grep 'ssh login refused' /Library/Logs/plexd/plexd.log` finds an older one.

**The session may not run as the superuser.** The `error` reads:

```text
error="tunnel: ssh: the session may not run as the superuser: user \"toor\" has user id 0"
```

The session token denies the superuser, and the login user has user id 0 on this node. That is `root`, or a second name of the same account, such as `toor`. `id -u <name>` on the node prints the user id. The control plane denies the superuser in every SSH session it issues, unless the allowed login users that apply to the session name `root`. Either of these helps:

- Ask for a session with another login user.
- Have an admin add `root` to the allowed login users. The Project's own list applies when it has one, and the Domain's otherwise, so an entry in the Domain's list changes nothing for a Project with a list of its own. A list is complete: it must name every other login user in use as well, and a second name of user id 0 beside `root` when the login uses that name.

Then open a new session. An issued token keeps its statement, whatever the list says later.

plexd up to v0.54.0 did not read the statement. After an upgrade from such a release, a live session as a second name of user id 0 no longer accepts a login when its token denies the superuser.

**The account cannot be read.** An `error` such as `tunnel: ssh: read /etc/passwd: ...` or `user \"<name>\" has a malformed entry in /etc/passwd` means that the token denies the superuser and plexd could not find out the user id of the login user. On macOS the error names the local directory instead. Repair the account's entry, or the access to it.

**The token does not verify.** An `error` that starts with `tunnel: session token: ` names the failed check, such as `expired`. The session token is the password, so open a new session for a new one. `tunnel: ssh: login user does not match the session` means that the client logs in as another user than the session names.

A login as a user the node does not list is accepted, and the shell or command then fails with `user "<name>" does not exist on this node`.

See [Authentication](../reference/networking/secure-access-tunneling.md#authentication).

## A desktop session is declined or shows nothing

```bash
plexd logs | grep -E 'desktop|session_connect|session helper' # plexd: the session, each attach and its end
journalctl -u 'plexd-session-helper@*'                         # Linux: the helper, its look at the seat and the screen agent, and the keeper of a new desktop
loginctl seat-status seat0                                     # Linux: the session that holds the screen
journalctl -t plexd-desktop                                    # Linux: the agent of a new desktop and the desktop's programs
loginctl list-sessions                                         # Linux: the logind sessions, a new desktop's without a seat
ls /run/plexd-desktops                                         # Linux: the sockets of the kept new desktops
```

plexd serves desktop sessions on Linux on amd64 and arm64 (see [Desktop Sessions](../reference/desktop/desktop-sessions.md)). Where it went wrong shows in which of these lines exist.

**The control plane refuses to issue the session.** It reads the node's desktop status report. `409 desktop_not_served` means the node never reported: it runs on another platform, or the report did not land, which plexd logs as `desktop status: report refused` or, while it retries, `desktop status: send failed`. A control plane without the route draws `desktop status: control plane does not accept desktop status reports` at Info. `desktop status: report refused` names the answer in its `error`, such as `api: HTTP 401 (nsk_invalid): ...`. plexd sends no report after a `4xx`, a `401` included, until it starts again, so once the cause is gone, `systemctl restart plexd` sends the report again. `409 desktop_opted_out` means the node reported `opted_out`: its configuration sets `tunnel.desktop_sessions_enabled: false` or `tunnel.enabled: false`. Remove the key and restart plexd, which reports again at its start. In a Domain whose setting `desktop_direct_path_disabled` is on, `409 desktop_relay_not_served` means the node's latest heartbeat did not declare the feature `desktop_relay`, so the control plane will not hand it a session that must stay off the direct path. A node declares it on Linux on amd64 and arm64, when its configuration allows desktop sessions and its WireGuard interface came up; `wireguard setup failed, continuing without WireGuard` at start means it did not. A release that predates the relayed path never declares it. The desktop status checks come first, so a node without a desktop status report still reads `409 desktop_not_served`.

**The session never becomes ready.** Without `desktop session ready` for the session, the entry was settled: `unsupported session kind; no listener provisioned` on another platform, `desktop sessions are disabled on this node; declining the session` when the configuration turns them off, or `session listener setup failed` with the error, which the next pull retries.

**An attach is declined.** The viewer reads the reason and the detail, and plexd logs `desktop attach declined` with both. The [table of decline details](../reference/desktop/desktop-sessions.md#decline-details) names the cause of each. The common ones:

- `the session helper is not installed; run plexd install and restart plexd`: the host predates the session helper units, and plexd logged `plexd-session-helper.socket is not listening; desktop sessions are declined, since plexd's own sandbox cannot reach a screen` at its start. Run `plexd install && systemctl restart plexd`.
- `logind does not answer on this Node`: the helper reaches no logind on the system bus, as in most containers. `tunnel.desktop_sessions_enabled: false` turns off both modes, new desktops included, so set it only on a node that should serve neither; a node that only lacks a screen may still start new desktops.
- `no session is active on seat0`, `the active session on seat0 is a text console`: nobody's graphical session holds the seat. `loginctl seat-status seat0` shows which session does. An X server started with `startx` from a text console keeps the console's type and is declined as one.
- `the screen is locked, and GNOME lets no other program read a locked screen`, or the sign-in screen sentence: GNOME does not let plexd read these. Unlock the screen, or sign in, and attach again.
- `the Wayland compositor of this session (<Desktop>) is not supported`: plexd reads GNOME alone on Wayland. An X11 session of the same desktop is served.
- `the X server of display :<n> refused the connection`: the X server takes no connection. Either its socket did not answer the helper within the 10 s an attach waits for it, and the helper's journal has `X server does not answer` with the error, or the X server refused the agent, for example the cookie the helper found, and the agent's line `X server refused the connection` names the error.
- `token_refused` with `the session helper does not trust the key that signed the token`: the helper's pinned key is older than the Domain's signing key. See [Trust anchor](../reference/networking/secure-access-tunneling.md#trust-anchor).
- `the session helper could not open the screen`: every other cause. The helper's journal has the line that names it, such as `screen agent did not start`, `screen ended before it was open`, `screen agent declined for a reason that is not its own`, `no X server found for the active session` or `logind gave an answer that cannot be used`. A new desktop that did not open within 75 s is declined the same way.

**A new desktop is declined.** A `new_desktop` attach is declined with `user_unknown` or `new_desktop_unavailable`, and the detail names what the Node lacks or why it must not start the desktop:

- `the session token names no user`: the control plane issued the `new_desktop` session without a user. Issue it for one.
- `user "<name>" does not exist on this node`: the control plane issued the session for a user that `/etc/passwd` does not list. LDAP and SSSD users are not looked up. Create the local account, or issue the session for one.
- `the session may not run as the superuser: user "<name>" has user id 0`: the token denies the superuser, and the user is `root` or another name of user id 0. Issue the session for another user, or have an admin allow `root`, as for [an SSH login](#an-ssh-login-is-refused), and issue a new one.
- `the session helper is not installed; run plexd install and restart plexd`: a new desktop needs `plexd-session-helper.socket` on every host, whatever plexd's privileges. Run `plexd install && systemctl restart plexd`. A container or a Pod has no such socket and starts no new desktop.
- `systemd does not answer on this Node`: the keeper reaches no systemd on the system bus. A new desktop runs in a systemd unit.
- `PAM's login service refused a session for user "<name>"`: PAM's service `login` refused the account, for example because it is locked or expired. `journalctl -u 'plexd-desktop-*'` has systemd's line about the unit.
- `systemd does not know user "<name>"`, or `user "<name>" cannot run /bin/sh`: systemd could not become the user, or the user cannot execute the shell that runs the agent; give the user execute permission on `/bin/sh`.
- `systemd did not start the desktop unit in time`, `systemd refused the desktop unit (<D-Bus error name>)` or `systemd could not start the desktop unit (status <n>)`: `journalctl -u 'plexd-desktop-*'` shows what systemd did with the unit.
- `PAM's login service opened no logind session for user "<name>"`: the service `login` does not run pam_systemd, so the user has no runtime directory. Make the PAM service `login` run pam_systemd, which the package `libpam-systemd` provides on Debian and Ubuntu.
- `this Node has no desktop to start: it needs Xvfb and an X session, or GNOME Shell`, `Xvfb is not installed`, `GNOME Shell is not installed` or `the X session "<name>" is not installed`: install the desktop, such as `xvfb` and `xfce4-session` with `xfwm4`, `xfce4-panel` and `xfdesktop4`, or `gnome-shell` with `pipewire` and `dbus-user-session`, or set `tunnel.new_desktop_session` to one that is installed. `ls /usr/share/xsessions` lists the X sessions; one that is `Hidden`, `NoDisplay`, has no `Exec` or `Exec=default`, or whose `TryExec` is not on `PATH`, does not count.
- `the X session "<name>" starts GNOME; set tunnel.new_desktop_session to gnome`: plexd starts GNOME as GNOME Shell, not through its X session.
- `the X session "<name>" ended right after its start (status <n>); user "<user>" may already run it`: the session's program gave up within 1 s, as XFCE does for a user who runs it already, for example on the seat. `journalctl -t plexd-desktop` has its output.
- `user "<user>" has no session bus`, or `the session bus of user "<user>" does not answer`: GNOME Shell needs the user's session bus, which `dbus-user-session` provides through the user's manager.
- `user "<user>" already runs GNOME Shell, which runs once per user`, or `another GNOME Shell of user "<user>" owns the session bus`: the user runs GNOME elsewhere, such as on the seat. Sign that session out, or use an X session.
- `GNOME Shell ended before it offered its screen (status <n>)`, or `GNOME Shell did not offer its screen in time`: `journalctl -t plexd-desktop` has GNOME Shell's output.
- `the desktop of this session runs for user "<name>"`: the token of this attach names another user, or another mode, than the desktop the session keeps.
- `the desktop of this session just ended; attach again`, or `the desktop of this session is already kept; attach again`: the attach met the end of the desktop, or could not reach its keeper. Attach again.
- `the session helper could not start the desktop`: every other cause. The keeper's journal, `journalctl -u 'plexd-session-helper@*'`, has the line that names it, such as `session helper could not start the desktop unit` or `the desktop's agent declined for a reason that is not its own`. When `journalctl -t plexd-desktop` has `/usr/local/bin/plexd: 1: /usr/local/bin/plexd: Permission denied`, the user cannot execute plexd's binary; give the user execute permission on the binary and its directories.

**The attach finds no path.** An attach is declined with `no_path` when neither the direct path nor a bridge's relay carries the stream (see [The relayed path](../reference/desktop/desktop-sessions.md#the-relayed-path)). The detail says where:

- `no bridge relays`: the session's Domain turned the direct path off, and the control plane's relay offer named no bridge. It offers a bridge of the Domain only while the bridge's latest desktop relay status report is fresh and reads `serving`, the bridge has a public address, and, in a Domain with Areas, the bridge and the node hold a tunnel; [A bridge does not relay desktop streams](#a-bridge-does-not-relay-desktop-streams) covers the bridge. The same detail follows an offer whose entries plexd all dropped, each with `desktop relay offer entry dropped` at Warn, whose `missing` names the member the entry lacks.
- `relay offer unavailable`: the Domain turned the direct path off, and the fetch of the offer failed, or the Node fetched none because its WireGuard setup failed and it declares no `desktop_relay`, with the `error` `tunnel: no desktop relay fetcher is wired`. `desktop attach declined` at Warn carries the cause in its `error`, and with `PLEXD_LOG_LEVEL=debug` `desktop relay offer unavailable` names it with the number of `requests`. plexd asks once more after a transport error, the 5 s bound and a `200` whose body does not decode included, and after any `5xx` answer but `501`, and not after any other answer. A `404` whose code is not `session_not_found` comes from a control plane that predates the offer, and `501 desktop_relays_not_provisioned` means the deployment has not wired it.
- `no candidate pair connected`: after the viewer's answer, ICE failed, or found no candidate pair within the 30 s an attach has from `ready` to `connected`. Its `error` starts with `desktop: no candidate pair connected: waiting for ICE:`. On the direct path the host must let the node send UDP to the viewer's addresses and admit the answers, and the STUN servers in force must be reachable for the node to learn its public address; a STUN server without a port is left out with `desktop: left out a STUN server that is not host:port`. On the relayed path the viewer must reach the bridge's relay port, the bridge must be a peer in the node's last pull, and the node's mesh policy must pass the relayed leg: `desktop: opened no pinhole toward a bridge, the mesh policy may drop its relayed path` at Warn names a pinhole that did not open, and on the bridge `desktop relay: pinhole not opened` does. With `direct_path_disabled` the detail also comes before `ready`, when the node could not open its socket on the mesh address; the `error` then reads `desktop: no candidate pair connected: mesh socket:` and the cause, such as `the node has no mesh address`.

A control plane that predates the relayed path refuses the `no_path` row with `400 invalid_session_activity`, which plexd logs as `desktop session row failed; it is not posted again`; the viewer reads the decline all the same.

**The attach ends without a stream.** `desktop attach ended without a stream` names the `step`. At `stream`, the viewer left, or the 30 s limit passed while plexd still waited for the viewer's answer, for DTLS or for the data channels. At `hello`, the viewer sent nothing within 10 s; at `screen` or `relays`, for example the viewer left or a newer attach took its place while the screen opened or the relay offer was fetched.

**The stream ends.** `desktop stream ended` carries the `detail`. `the screen ended: ` and a sentence means the screen went away: the agent crashed or stopped taking input, the X server closed, another user took the seat of a stream that needed approval, the notice could not be shown, or the session token reached its `exp` (`the session token expired`). For a new desktop the sentence names the program that ended, such as `the X session xfce ended (status 0)` or `GNOME Shell ended (status 1)`, or a GNOME lock or the stop button of GNOME's indicator ended the desktop; the next attach starts a new one. `a later attach took the desktop` means another attach of the session now streams it. An idle viewer, one that only watches, is closed with `idle_timeout`, because only its input and clipboard messages count as activity.

## A bridge does not relay desktop streams

```bash
plexd logs | grep 'desktop relay'     # The relay, its TLS host, its certificate, its allocations and its status reports
sudo ss -lunp 'sport = :3478'          # Linux: what holds the relay's UDP port
sudo ss -ltnp 'sport = :443'           # Linux: what holds the relay's TLS port
ip route get <viewer address>          # Linux: the source address the bridge answers a viewer from
```

A node in bridge mode serves the desktop relay unless its configuration sets `bridge.desktop_relay_enabled: false`: TURN over UDP on `bridge.desktop_relay_udp_port`, 3478 by default, and TURN over TLS on `bridge.desktop_relay_tls_port`, 443 by default, under the desktop relay host the state pull names. It reports the relay's state with `PUT /v1/nodes/{node_id}/desktop-relay-status` at its start, on every change and once per heartbeat interval. The control plane offers the bridge to a desktop attach only while its latest report is fresh and reads `serving` and the bridge has a public address, and adds the `turns:` URL of the host only while the report's `tls` reads `serving` for that host. The control plane's read of the bridge Resource, `GetBridgeDesktopRelayStatus`, names the first of `not_reported`, `stale`, `opted_out`, `bind_failed`, `public_address_missing` and `relaying` that applies, and only a `relaying` bridge is offered; its `tls` member carries the state of the relay over TLS and the reason of `certificate_not_ready`. A node whose attach is declined with `no bridge relays` points here. See [Desktop Relay](../reference/bridge/desktop-relay.md).

Common causes: the relay is opted out, another program holds its UDP port, the control plane does not take the report, the relay over TLS has no certificate or no port, the host's firewall drops the relay's ports, or the bridge answers from another address than the one the viewer sent to.

- `desktop relay: opted out by bridge.desktop_relay_enabled, no relay socket is opened` at start, and `desktop_relay=false` in `bridge subsystem initialized`, mean the configuration turns the relay off, and the bridge reports `opted_out`. Remove the key and restart plexd.
- `desktop relay: udp bind failed` at Error, with `udp_port` and `error`, means the bridge could not bind the UDP port, for example because another program holds it, which `ss -lunp` names. The bridge reports `bind_failed` and keeps running. Before each periodic report it binds again: it logs `desktop relay: udp bind failed again` at Debug while the port stays held, and `desktop relay: serving over udp` once the bind succeeds, which a report then carries. A bridge that relays logs `desktop relay: serving over udp` at its start.
- `desktop relay status: control plane does not accept desktop relay status reports, retrying every interval` at Info, with `status` and `code`, means the control plane answered `404` and predates the report, so it offers no bridge; `desktop relay status: control plane accepts desktop relay status reports` at Info marks the first report it accepts after that. `desktop relay status: rejected, this node was removed` at Warn, on every send, means the control plane removed the bridge. `desktop relay status: send failed` names any other failure, at Warn for the first of a run of failures and at Debug for the rest; a refused credential, a `401` and a `403` get it at Debug only. With `PLEXD_LOG_LEVEL=debug`, `desktop relay status: accepted` shows every report with its `state`.
- plexd opens no port in the host's firewall for the relay, and the [host firewall guard](../reference/networking/host-firewall.md) does not either. Open UDP on `bridge.desktop_relay_udp_port` inbound, and TCP on `bridge.desktop_relay_tls_port` when the bridge serves a desktop relay host, in the host's firewall and in any cloud security group. See [Desktop Relay](../reference/bridge/desktop-relay.md#ports-and-the-host-firewall).
- The relay answers each viewer from the address the host's route lookup picks toward it. A bridge with two addresses of one family, such as a secondary IPv4 address or a preferred IPv6 temporary address, answers a viewer that sent to its other address from the wrong one, and a browser drops the answer. `ip route get <viewer address>` names the source in `src`: when it differs from the bridge's public address the offer names, give the bridge one address per family, or make the public address its preferred source. See [Desktop Relay](../reference/bridge/desktop-relay.md#limits).

The relay over UDP serves whatever becomes of the relay over TLS, so a viewer that reaches the bridge over UDP still streams. A viewer that can reach only TCP needs the relay over TLS: `desktop relay: tls host claimed`, with `host` and `tls_port`, says the bridge took the host from the pull, and `desktop relay: certificate obtained` that its certificate is issued. The report's `tls` says what holds it back:

| `tls.state` | `tls.reason` | Cause | What to do |
|---|---|---|---|
| `bind_failed` | | A tcp ingress rule without `sni_host` holds the TLS port, or the port did not bind. `bridge: ingress: listen failed` at Error, with `listen_port`, `protocol` and `error`, names a bind that failed, and adds `hint` for a permission error below port 1024 | Free the port, or move the rule or `bridge.desktop_relay_tls_port`; for a port below 1024 plexd needs `CAP_NET_BIND_SERVICE` |
| `certificate_not_ready` | `acme_directory_invalid` | The pull carries no ACME settings for the host, or their directory is no `https` URL. The bridge takes the `acme` member of the ingress block, and the one of the desktop relay block only when the ingress block has none; with `bridge.ingress_enabled: false` only the desktop relay block's counts | Have the control plane send ACME settings with an `https` directory for the bridge |
| `certificate_not_ready` | `acme_directory_not_allowed` | `bridge.acme_directory_urls` does not list the directory | Add the directory to `bridge.acme_directory_urls`, or send one it lists |
| `certificate_not_ready` | `acme_challenge_port_taken` | The TLS port is not 443, and a tcp ingress rule without `sni_host` holds 443, where the CA sends its TLS-ALPN challenge | Free port 443 for the challenge |
| `certificate_not_ready` | `acme_not_issued` | The order of the host's certificate has not succeeded yet. `desktop relay: certificate order failed` at Error, with `host`, `retry_in` and `error`, names each failure; the bridge orders again after 30 s, and twice as long after each further failure, at most an hour. A host of one label, which `desktop relay: tls host refused, the relay serves udp alone` at Warn names, reads the same, and no order runs for it | Let the CA reach the bridge on TCP 443 under the host, and point the host's DNS name at the bridge's public address. For a host of one label, set a desktop relay host of two labels or more on the bridge Resource |

A port that did not bind also fails the reconcile cycle, which logs `desktop relay reconcile: apply failed` at Error; the claim stays, and the ingress manager's next apply binds again. `desktop relay: tls host refused, the relay serves udp alone` at Warn means the host the pull names is no DNS name of two labels or more, so the bridge does not claim it and orders no certificate for it. For a host of one label, such as `relay`, the report's `tls` still names the host and reads `certificate_not_ready` with `acme_not_issued` for as long as the pull names it; for a wildcard or an empty host the report carries no `tls` member. `desktop relay: tls host not served, the bridge has no ingress manager or acme account` at Warn means the bridge lacks what the relay over TLS needs, and the report carries no `tls` member. In each of these cases the offer carries no `turns:` URL. A bridge with `bridge.ingress_enabled: false` still opens the TLS port for the relay, and logs `public ingress: opted out by bridge.ingress_enabled, no ingress rule is served, the desktop relay may open its TLS port` at start.

The lines of a viewer's allocations, most of them at Debug (`PLEXD_LOG_LEVEL=debug`):

| Level | Message | Keys | Cause |
|---|---|---|---|
| Debug | `desktop relay: request refused` | `reason`, `method`, `client`; `error` for `username`, `username` for `credential` | `realm`: the request names another realm than `plexsphere`. `username`: the username does not parse or its expiry passed. `credential`: the credential does not match the username under the bridge's relay key, which derives from the bridge's NSK |
| Debug | `desktop relay: allocation refused` | `reason`, `session_id`, `target_node_id`; `transport` and `error` but for the quotas, which carry `limit`; `reason` and `transport` alone for `tcp` | `username`: the username does not parse or its expiry passed. `target`: the username's node is no peer of the bridge's last state pull or has no valid mesh address there, or the bridge has applied no pull yet, or a pull moved or dropped the target while the allocation was made. `mesh_address`: the bridge has no mesh address. `address_family`: the viewer asked for another family than the bridge's mesh address, or the target's mesh address is of the other family. `bind`: the bridge could not bind a relayed address on its mesh address. `tcp`: the viewer asked for a TCP allocation. `quota_per_username`, `quota_total`: the quotas of the next row |
| Warn | `desktop relay: allocation quota reached` | `limit` | The bridge holds 512 allocations and refuses more, logged once until one ends; one username holds at most 16 |
| Debug | `desktop relay: permission refused` | `reason`, `transport`, `peer`; `session_id`, `target_node_id` with an allocation | `not_target`: the viewer asked to send to another address than its target node's mesh address. `unknown_client`, `ambiguous_client`: the client holds no allocation, or more than one |
| Info | `desktop relay: allocation created` | `session_id`, `target_node_id`, `transport`, `relayed_address` | An allocation toward a node's mesh address |
| Warn | `desktop relay: pinhole not opened` | `session_id`, `remote`, `local`, `error` | The bridge's mesh policy has no pinhole for the relayed address, so its default deny may drop the relayed leg; the allocation goes on |
| Debug | `desktop relay: allocation ended` | `session_id`, `target_node_id`, `transport`, `relayed_address`, `reason` | The allocation ended |

The node's side of a relayed attach, its offer, its socket on the mesh address and its pinholes, is under [A desktop session is declined or shows nothing](#a-desktop-session-is-declined-or-shows-nothing).

## Hook execution fails with integrity violation

```bash
plexd hooks verify    # Check all hook checksums
plexd logs            # Look for integrity_violation events
```

A checksum mismatch means the hook script changed after plexd pinned its digest. For a hand-placed hook in `hooks_dir`, plexd pins the digest the first time a plexd process discovers the hook. `plexd hooks reload` does not clear the mismatch: a reload re-scans the directory and reports what it finds, and it moves no pin. An edited hook runs again after an agent restart, not after a reload. The control plane holds a baseline of its own, the first digest it received for the hook, so an edit also raises an integrity alert there and dispatch stays refused until it accepts the new digest. See [What an Edit Does](../how-to/custom-hook-scripts.md#what-an-edit-does). A hook the control plane rolled out is pinned to the checksum the control plane delivered instead, so a restart does not clear its mismatch; see [Hand-placed and Rolled-out Hooks](../how-to/custom-hook-scripts.md#hand-placed-and-rolled-out-hooks). If the mismatch is unexpected, investigate whether the file was modified by an unauthorized process.

::: warning
An unexpected checksum mismatch could indicate that a hook script was modified by an unauthorized process. Investigate before you restart the agent, because a restart pins whatever bytes are on disk at that moment.
:::

## SSE stream keeps disconnecting

```bash
plexd status          # Check SSE connection state and reconnect count
plexd log-status      # Check if log forwarding is buffering (indicates connectivity issues)
```

Frequent SSE disconnections are typically caused by network instability, an overloaded proxy between the node and the control plane, or TLS inspection appliances that terminate long-lived connections. Check for HTTP proxies or firewalls with idle timeout settings shorter than the heartbeat interval (30s). plexd reconnects automatically with exponential backoff.

::: tip
If you are behind a corporate proxy or firewall, ensure that idle timeout settings are longer than the 30-second heartbeat interval.
:::

## Node marked as unreachable but is running

```bash
plexd status   # Verify heartbeat is being sent
plexd logs | grep heartbeat
```

If plexd is running but the control plane shows the node as `unreachable`, the heartbeat POST may be failing. Common causes: DNS resolution failure for the control plane API, expired TLS certificate on an intermediate proxy, or network partition. Check that `PLEXD_API` is reachable with `curl -s -o /dev/null -w "%{http_code}" $PLEXD_API/health`. With `api.proxy_url` set, add `--noproxy ''` and `--proxy` with that URL, and `--proxy-cacert` with `api.proxy_ca_file` when one is set. Write out the port of the URL, 80 for `http` and 443 for `https` when it has none, because curl uses 1080 for an `http` proxy without a port. `--noproxy ''` makes curl ignore `no_proxy`, as plexd does. For a proxy with credentials, use the URL without its userinfo and add `--proxy-user <user>`, so that curl asks for the password. A control plane that predates the heartbeat's `features` member refuses every heartbeat that carries it; see [Every heartbeat refused after an agent upgrade](#every-heartbeat-refused-after-an-agent-upgrade).
