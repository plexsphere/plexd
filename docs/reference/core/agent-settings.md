---
title: Agent Settings
package: internal/agentsettings
---

# Agent Settings

The control plane can change eight plexd settings on a node without a login on the host. A Domain, a Project and a single Node each set values for them, and every state pull carries the values that apply to the node in its `agent_settings` block. plexd applies them over its local configuration while it runs, without a restart, unless the host pins a key or refuses delivered settings. It reports key by key what it did with each value through `PUT /v1/nodes/{node_id}/agent-settings-status`. A delivered change of the path to the control plane runs on trial: when no state pull succeeds within the trial window, plexd returns to the path settings that last worked.

The wire contract is the "Agent settings" section of the [agent contract at plexsphere `b6d56881`](https://github.com/plexsphere/plexsphere/blob/b6d5688149a6f30e55ad1a9b346ac5263cf0a47c/docs/reference/api/plexd-agent-contract.md#agent-settings): the block, the report and the proxy password fetch. The contract leaves three things to plexd, and this page defines them: the names of the host's pin list and refuse switch, which settings apply while plexd runs, and the trial of a path change.

`internal/agentsettings` holds the manager, which applies the block, keeps the trial and stores what it applied, and the reporter, which sends the report. The package imports neither `internal/agent` nor `internal/reconcile`: `plexd up` hands it the local values and an applier that puts a value in force (see [Wiring in plexd up](#wiring)).

## The settings {#the-settings}

| Key | Pull member | Local value it overrides | Source is `local` when | Applies through |
|---|---|---|---|---|
| `log_level` | `log_level` | `log_level`, `--log-level`, `PLEXD_LOG_LEVEL` | the flag, the variable or the file names a level | the level of the process logger |
| `heartbeat_interval` | `heartbeat_interval_seconds` | `heartbeat.interval` | the file sets it | the heartbeat and the twelve loops on its cadence |
| `reconcile_interval` | `reconcile_interval_seconds` | `reconcile.interval` | the file sets it | the reconciler's ticker and its state age floor |
| `proxy` | `proxy` | `api.proxy_url`, `api.proxy_ca_file`, `api.proxy_password_file`, `--api-proxy`, `PLEXD_API_PROXY`, `PLEXD_API_PROXY_CA_FILE` and `PLEXD_API_PROXY_PASSWORD_FILE` | a local proxy URL is set | route 0 of the control plane client |
| `uplink_choice` | `uplink_choice` | nothing: plexd has no local equivalent | never, except when pinned | the ranking of the pull's uplink Nodes |
| `discovery_enabled` | `discovery_enabled` | `api.discovery.enabled` | the file sets it, `true` or `false` | the client's uplink discovery |
| `stun_servers` | `stun_servers` | `nat.stun_servers` | the file sets it, `[]` included | the STUN servers of endpoint discovery, the path MTU probe and the `ice_servers` of desktop sessions |
| `ntp_servers` | `ntp_servers` | nothing: plexd has no NTP servers of its own | never, except when pinned | the servers the [time server](../networking/time-server.md) asks, and its port on `127.0.0.1` |

When neither the host nor the control plane sets a key, plexd's built-in default applies, and the key's source is `default`. `uplink_choice` therefore reads `default` while no choice is delivered, and `ntp_servers` while no list is in force.

`proxy`, `uplink_choice` and `discovery_enabled` are the path keys. Each of them can cut the node off from the control plane, so a change of the value in force of any of them runs on trial (see [Trial and rollback](#trial-and-rollback)). The other five keys apply at once. Neither a STUN list nor a list of NTP servers can cut the node off from the control plane, so `stun_servers` and `ntp_servers` are no path keys.

Nothing outside the eight keys travels. The trust anchors `api.base_url`, `api.tls_ca_file`, `api.pinned_keys` and `api.tls_insecure_skip_verify`, and the consent switches `uplink.enabled`, `bridge.relay_enabled`, `bridge.ingress_enabled`, `bridge.user_access_enabled`, `bridge.site_to_site_enabled`, `actions.enabled` and `time_server.enabled`, are not keys. The control plane refuses an operator write that names one, and plexd ignores every member of the block outside the eight. `bridge.desktop_relay_enabled` is a local switch of the same kind and no key either; plexsphere's agent contract does not list it among the consent switches, and plexd ignores it in the block as it ignores every other member outside the eight. The forwarding of logs, metrics and audit records stays in the local file as well, and so do `nat.enabled` and `peer_exchange.enabled`: a delivered `stun_servers` changes which servers plexd asks, never whether it asks. `time_server.enabled: false` keeps the node from answering other machines and changes nothing about a delivered `ntp_servers` (see [The Mark and the Switch](../networking/time-server.md#the-mark-and-the-switch)).

### The block {#the-block}

A node whose Project sets the log level and the reconcile interval, and which sets its own proxy, reads:

```json
"agent_settings": {
  "revision": "3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c",
  "log_level": "warn",
  "reconcile_interval_seconds": 30,
  "proxy": {
    "url": "https://ops@proxy.example.com:3128",
    "password_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b7"
  }
}
```

plexd reads the block in these ways:

| Block | What plexd does |
|---|---|
| A member per key, beside `revision` | It applies each member over the local value, except for a pinned key. A key without a member returns to its local value. |
| `{"revision": …}` alone | No level sets a key. Every key returns to its local value. |
| `null`, or no `agent_settings` member | The control plane did not say this time, for example because it predates the block. plexd keeps what it holds. |
| Not a JSON object, or a `revision` that is absent or not 64 lowercase hex characters | plexd ignores the block whole and keeps what it holds. It logs Warn `agent settings block ignored` once until a block decodes. |

For `ntp_servers`, which has no local value, the return means that no list is in force: plexd offers no time and closes its port.

A member that is `null` counts as absent. A member outside the eight, such as `api_base_url`, is ignored and never reported. plexd applies the members of every block, also when the revision is the one it holds: the control plane caps the heartbeat interval at the Domain's reachability interval and narrows the uplink choice to the node's Area at each pull, so a delivered value can change under the same revision.

`api.NodeStateSnapshot` carries the block raw, as a `json.RawMessage` in `AgentSettings`, as it carries `state_freshness`. A member plexd cannot decode makes that one key `invalid` and never fails the pull that carries the peers and the policy.

Source: `internal/agentsettings/settings.go`, `internal/api/types.go`

## Precedence {#precedence}

From highest to lowest:

1. The value the control plane delivers in the `agent_settings` block, unless the host pins the key or refuses delivered settings
2. The CLI flag: `--log-level`, `--api-proxy`
3. The environment variable: `PLEXD_LOG_LEVEL`, `PLEXD_API_PROXY`, `PLEXD_API_PROXY_CA_FILE`, `PLEXD_API_PROXY_PASSWORD_FILE`
4. The configuration file
5. plexd's built-in default

Layers 2 to 5 make the local value, as the [Configuration Reference](configuration.md) describes them. `heartbeat.interval`, `reconcile.interval`, `api.discovery.enabled` and `nat.stun_servers` have no flag and no variable, so their local value is the file's or the default. `uplink_choice` and `ntp_servers` have no local value at all.

A delivered value wins over the host's own on purpose. A join command through a Cloud with a proxy writes that proxy into the host's environment as `PLEXD_API_PROXY`. Were the local value to win, no delivered proxy would ever reach a node that joined that way, which is the node an operator most needs to move to another proxy. The host keeps the last word with the pin list and the refuse switch of its local configuration.

A key the block does not deliver, a pinned key, and every key while the host refuses delivered settings use the local value. A block that stops delivering a key returns it to the local value.

The `config.dump` action prints the local configuration with its `agent_settings` section. It does not show a delivered value: the report and the log lines say which value is in force.

## Local configuration {#local-configuration}

The `agent_settings` section of the configuration file is the host's say over delivered settings:

```yaml
agent_settings:
  accept: true        # false refuses every delivered setting
  pinned: []          # setting keys the host keeps its own value for
  trial_timeout: 2m   # 30s to 1h
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `accept` | bool | `true` | Consent to delivered settings. `false` refuses every delivered setting. An omitted key reads as `true`, with and without a config file. `PLEXD_AGENT_SETTINGS_ACCEPT` overrides it. |
| `pinned` | list | `[]` | The setting keys the host keeps its own value for, each one of the eight keys at most once. `PLEXD_AGENT_SETTINGS_PINNED` replaces the list. |
| `trial_timeout` | duration | `2m` | How long a delivered path change has to prove itself with a successful state pull before plexd rolls it back, from `30s` to `1h`. It has no variable. |

`accept` defaults to `true` also without a config file, unlike `actions.enabled` (see [Running without a config file](configuration.md#running-without-a-config-file)): a delivered setting carries no code and no trust anchor, and a default of `false` would undo the rule that the control plane's value wins.

Validation runs on the merged configuration and returns the first error. `plexd up` stops with it before it registers, for example with `plexd up: agentsettings: config: pinned[0]: "api_base_url" is not a setting key`:

| Condition | Error |
|-----------|-------|
| A `pinned` entry outside the eight keys, an empty one included | `agentsettings: config: pinned[<i>]: "<key>" is not a setting key` |
| A `pinned` entry listed twice | `agentsettings: config: pinned[<i>]: "<key>" is listed twice` |
| `trial_timeout` outside 30s to 1h | `agentsettings: config: trial_timeout: <duration> is outside 30s to 1h` |

Two variables of `plexd up` override the section (see [Environment Variables](environment-variables.md#plexd-up-variables)):

- `PLEXD_AGENT_SETTINGS_ACCEPT` is parsed with Go's `strconv.ParseBool`, as `PLEXD_ACTIONS_ENABLED` is. `0`, `f`, `F`, `false`, `FALSE` and `False` refuse delivered settings, and `1`, `t`, `T`, `true`, `TRUE` and `True` accept them. Any other value leaves `accept` as the file or the default set it and logs Warn `invalid PLEXD_AGENT_SETTINGS_ACCEPT, leaving agent_settings.accept unchanged` with the value.
- `PLEXD_AGENT_SETTINGS_PINNED` is a comma-separated list of keys. A value that is not blank replaces the file's list with its entries, each trimmed of blanks, as `PLEXD_API_PINNED_KEYS` does. An empty entry is kept, so `proxy,` gives two entries and validation refuses the second.

### Pinning a key {#pinning-a-key}

A pinned key keeps the host's own value, whatever the block delivers. When the block delivers the key, plexd reports it `pinned` with the source `local`, also when the host sets no value of its own, and logs Info `delivered agent setting pinned, the local value applies`. A pinned `uplink_choice` keeps the node on the priority order of its uplink Nodes. When the block does not deliver a pinned key, the key reads `not_delivered`.

A pinned `ntp_servers` leaves the node without NTP servers, because plexd has none of its own. plexd then offers no time and leaves UDP port 123 to the host. Pin the key on a host whose own NTP daemon holds the port (see [A host with an NTP daemon of its own](../networking/time-server.md#a-host-with-an-ntp-daemon-of-its-own)).

A release of plexd that predates the key does not start with `ntp_servers` in `pinned` or in `PLEXD_AGENT_SETTINGS_PINNED`: it stops with `"ntp_servers" is not a setting key`. Pin the key once the host's plexd knows it, and take it out of the list before a downgrade.

### Refusing every delivered setting {#refusing}

With `accept: false` plexd applies nothing the block delivers. The report carries `accepts: false`, each key the block delivers reads `refused` with its local source, and the other keys read `not_delivered`. plexd logs Info `delivered agent settings refused: agent_settings.accept is false` with the refused keys when that set changes. It writes no [stored settings](#stored-settings), and a start removes the file an earlier run wrote.

A change of `accept` or `pinned` takes effect at the next start, as every other local key does: plexd does not read its configuration again while it runs. It is the host owner's decision, so plexd never runs it on trial. `plexd up` logs both in its startup line `starting plexd`, as `agent_settings_accepted` and `agent_settings_pinned`.

Source: `internal/agentsettings/config.go`, `internal/agent/config.go`, `cmd/plexd/cmd/up.go`

## Applying a delivered setting {#applying}

`Manager.Observe` runs at the end of every reconcile cycle whose fetch succeeded, as the reconciler's cycle observer right after the state store, on the reconcile goroutine. It decodes the block and decides each of the eight keys on its own, in this order:

1. With `accept: false`, a key the block delivers is `refused`, and nothing applies.
2. A key the block does not deliver is `not_delivered`, and the local value applies.
3. A pinned key is `pinned`, and the local value applies.
4. A value that breaks the rule of its key is `invalid`. The key keeps the value in force before the block.
5. A value plexd cannot apply is `failed`. The key keeps the value in force before the block. `ntp_servers` keeps none: no list is in force while it reads `failed`.
6. Every other value is `applied`. A log level, an interval, a STUN list and a list of NTP servers take effect at once, and a path key on trial.

plexd calls a key's setter only when the key's value in force changes, so the same block twice applies nothing the second time. `ntp_servers` is the exception (see [The recheck of the NTP servers](#ntp-recheck)). An `invalid` value after an applied one keeps the earlier delivered value, and the report names `control_plane` as its source.

### The rule of each member {#member-rules}

| Member | A valid value | Detail of an `invalid` one |
|---|---|---|
| `log_level` | `debug`, `info`, `warn` or `error` | `not a log level` |
| `heartbeat_interval_seconds` | an integer from 10 to 3600 | `not 10 to 3600 whole seconds` |
| `reconcile_interval_seconds` | an integer from 10 to 1200 | `not 10 to 1200 whole seconds` |
| `proxy` | an object with a string `url` and the optional strings `ca_bundle` and `password_id`, which [`CheckProxy`](#checkproxy) accepts | `not a proxy object`, `password_id is not a lowercase UUID`, or the text of `CheckProxy` |
| `uplink_choice` | an array of 1 to 16 distinct node ids, each a lowercase UUID | `not 1 to 16 distinct node ids` |
| `discovery_enabled` | `true` or `false`; `true` only on a client that can discover | `not a boolean`, or `discovery needs an https base_url and certificate verification` |
| `stun_servers` | an array of 1 to 8 distinct STUN servers in canonical `host:port` form, each at most 261 bytes, at most 1024 bytes joined by commas | `not 1 to 8 distinct host:port servers` |
| `ntp_servers` | an array of 1 to 8 distinct NTP servers in canonical form, names or addresses without a port, each at most 253 bytes, at most 1024 bytes joined by commas | `not 1 to 8 distinct NTP server names or addresses` |

A member of another JSON type gives the same detail as an out-of-range value of its key: `10.5`, `1e2` and `"30"` are not whole seconds. A client can discover when `api.base_url` is `https` and `tls_insecure_skip_verify` is not set (`api.Config.DiscoveryPossible()`). A `proxy` member ignores members other than its three, and a `ca_bundle` or `password_id` that is `null` counts as absent.

A STUN server is in canonical form when the control plane's `ParseAgentStunServer` would return it unchanged, and plexd takes each entry as it comes, never rewriting it:

- The port is digits only, without a leading zero, from 1 to 65535.
- The host is an IP address or a name. An address carries no zone, is not unspecified, loopback, multicast or link-local, judged on the IPv4 address an IPv4-mapped one maps, and is written in its canonical text form: `[2001:db8::1]:3478`, not `[2001:DB8::1]:3478` or `[2001:db8:0::1]:3478`. An IPv6 address sits in brackets and an IPv4 address does not.
- A name is 1 to 253 bytes of lowercase labels, each matching `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`, and its last label is not all digits. `STUN.example.com:3478` and `stun.example.com.:3478` are not canonical.

The order of the list is the order plexd asks the servers in, so the same servers in another order are another value.

An NTP server is in canonical form when the control plane's `ParseAgentNtpServer` would return it unchanged:

- It is an address or a name, without a port and without brackets: `192.0.2.1`, `2001:db8::1` or `ntp1.site.example`, not `ntp1.site.example:123` or `[2001:db8::1]`.
- An address follows the rules of a STUN server's address, with one exception: a plain IPv4 link-local address such as `169.254.169.123`, Amazon's time service, is valid. `::ffff:169.254.169.123` and `fe80::1` are not.
- A name follows the rules of a STUN server's name.

The order of this list is the operator's preference: plexd asks all of the servers and follows the first of those that agree (see [The Estimate](../networking/time-server.md#the-estimate)). The same servers in another order are therefore another value here too.

### CheckProxy {#checkproxy}

`ControlPlane.CheckProxy` applies the rules of `api.proxy_url` to a delivered proxy and a few of its own. plexd calls it before it fetches a password, with a stand-in password when the block names a `password_id`, so a proxy that could not use a password fails before the fetch. Its text is the detail of the `invalid` entry, and no text repeats the URL or the password:

| Condition | Detail |
|---|---|
| A URL over 512 bytes | `proxy url is longer than 512 bytes` |
| A URL that does not parse | `proxy url is not a valid URL` |
| A scheme other than `http` and `https` | `proxy url: scheme "<scheme>" is not supported, want http or https` |
| No host | `proxy url has no host` |
| A path other than `/`, a query or a fragment | `proxy url must not carry a path, query or fragment` |
| `api.base_url` is not `https` | `proxy url needs an https base_url` |
| `api.tls_insecure_skip_verify` is set | `tls_insecure_skip_verify is set` |
| A password in the URL | `proxy url carries a password` |
| A `password_id` without a user name in the URL | `proxy password needs a user name in the proxy url` |
| A `ca_bundle` over 6144 bytes | `proxy ca bundle is larger than 6144 bytes` |
| A `ca_bundle` beside an `http` URL | `proxy ca bundle needs an https proxy url` |
| A `ca_bundle` without a certificate | `proxy ca bundle holds no certificate` |

### How each value applies {#how-each-value-applies}

| Key | Setter | What changes while plexd runs |
|---|---|---|
| `log_level` | `SetLogLevel` | The `*slog.LevelVar` the process logger reads for every record, on the text handler, the macOS daemon log and the Windows Event Log. The next line logs at the new level. |
| `heartbeat_interval` | `SetHeartbeatInterval` | The heartbeat and the twelve loops on its cadence: the handshake reporter, the status report publisher, the policy status reporter, the round-trip probe, the uplink status reporter, the time server status reporter, the host firewall guard on Linux, and on a bridge the relay, ingress, user access, site-to-site and desktop relay status reporters. Each takes the interval through a `pace.Setter` and resets its ticker or timer, so its next tick comes one new interval after the change. A parked heartbeat keeps its probe delay and takes the interval once a probe is accepted. The round-trip probe runs its next round half the new interval after the change. |
| `reconcile_interval` | `SetReconcileInterval` | `Reconciler.SetInterval`, called from `Observe` on the reconcile goroutine. `Run` resets its ticker after the cycle, so the next cycle comes one new interval later, and the floor of the state's maximum age becomes three of the new intervals (see [State freshness](reconciliation.md#state-freshness)). |
| `proxy` | `SetProxy` | Route 0 of the control plane client, its requests and `DialTunnel` alike. The delivered proxy is built as `api.proxy_url` is: its CONNECTs carry Basic `Proxy-Authorization` of the URL's user and the fetched password, and an `https` proxy is verified against the system roots and `ca_bundle`. The bundle never verifies the control plane. Route 0 stays the active route when it was, the idle connections are closed, a connection on the replaced route 0 carries no further request, and the path probe is woken. `SetProxy(nil)` returns route 0 to the local proxy, with its password file's password, or to the direct connection. |
| `uplink_choice` | `SetUplinkChoice` | The ranking of the paths: route 0, then the pull's uplink Nodes the choice names, in the choice's order, then the `api.uplinks` entries by priority and node id, then the discovered uplink Nodes. A pull uplink Node outside the choice is not ranked, and neither is a discovered one that resolves to such a node. A chosen node without an entry in the pull's list is skipped. `nil` restores the priority order. When the active route falls out of the ranking, the top route becomes active and the idle connections are closed. |
| `discovery_enabled` | `SetDiscovery` | The client's discoverer, `client.SetDiscoverer(newUplinkDiscoverer(cfg, enabled, logger))`. `true` sets a DNS-SD and mDNS discoverer, `false` removes it and drops the uplink Nodes earlier runs found. When the active route was a discovered one, route 0 becomes active. |
| `stun_servers` | `SetSTUNServers` | The `nat.ServerList` that endpoint discovery and the path MTU probe read. Each `Discover` reads the list once at its start, so a delivered list takes effect at the next discovery, within `nat.refresh_interval` (60 s by default), and at the next round of the MTU probe, within 10 minutes. A discovery already running finishes with the servers it read. A desktop session reads the list at each attach, so the next attach offers the delivered servers as its `ice_servers`, and a stream already running keeps those it started with. The list is stored and reported `applied` also where neither of those two asks it: `nat.enabled: false` turns the MTU probe off, and `peer_exchange.enabled: false` endpoint discovery (see [The probe in plexd up](../networking/nat-traversal.md#the-probe-in-plexd-up)). Desktop sessions read it whatever those two switches say. |
| `ntp_servers` | `SetNTPServers` | The servers of the [time server](../networking/time-server.md). A list opens UDP port 123 on `127.0.0.1` and, on a Node marked as a time server, on every other address of the host, and plexd starts to ask the servers. A changed list keeps the samples of the servers both lists name. `nil` closes every socket. An error means that the list is not in force: the key reads `failed` with the error's text as its detail. |

The proxy, the uplink choice and the discovery switch change the paths [Paths to the Control Plane](control-plane-client.md#paths-to-the-control-plane) and [Reaching the Control Plane Through Uplink Nodes](../networking/uplink-node.md#reaching-the-control-plane-through-uplink-nodes) describe. The heartbeat's `control_plane_path` names the path in use, `proxy` for a delivered proxy too.

### The recheck of the NTP servers {#ntp-recheck}

A list of NTP servers is in force only while plexd holds UDP port 123 on `127.0.0.1`. Another program can take or free that port while the list stays the same. plexd therefore calls `SetNTPServers` with the list it holds for every block, and `Manager.Run` calls it every 30 s. The timer matters on a host whose clock is wrong: such a host may complete no pull at all, because certificate checks fail.

An error turns `applied` into `failed`, and the next call without one turns `failed` back into `applied`. A new error text replaces the detail. Each change is logged and reported once. A key that reads `invalid` stays `invalid`, because that says what plexd did with the value in the block, also while the earlier list it keeps loses its port. plexd then logs Warn `delivered agent setting not applied` with the port's error once.

The details name another program on the port, a missing right to open it, or the Windows Time service (see [The Port](../networking/time-server.md#the-port)).

### The proxy password {#the-proxy-password}

The block never carries a password: `proxy.password_id` names it. When a `proxy` passes its checks and names a `password_id` plexd does not hold, `Observe` fetches it with `GET /v1/nodes/{node_id}/proxy-passwords/{password_id}` under a budget of 20 s, without the manager's lock. The body is the envelope `<12-byte nonce> || <ciphertext and 16-byte tag>`, 29 to 284 bytes. plexd opens it with AES-256-GCM under the node secret key and this additional data, both ids lowercase:

```text
plexsphere/tenancy/agent-proxy-password/v1|<node id>|<password id>
```

A password outside 1 to 256 bytes does not open. plexd keeps the opened password in memory and the envelope as served in the [stored settings](#stored-settings), and a block that names the same id fetches nothing. A password no confirmed, trial or rejected proxy names is cleared from memory. The control plane gives a replaced password a new id, so plexd fetches it.

When the password cannot be had, `proxy` reads `failed`, the proxy in force before the block stays, and the next pull fetches again:

| Answer | Detail |
|---|---|
| `404` `proxy_password_not_found` | `proxy password not found` |
| A control plane that does not serve the fetch: a `404` with another code, or `501` `proxy_password_not_provisioned` | `control plane does not serve proxy passwords` |
| A body outside 29 to 284 bytes, or an envelope that does not open | `proxy password envelope does not open` |
| Every other error: `503` `proxy_password_unavailable`, a network error, the end of the 20 s budget | `proxy password fetch failed` |
| `SetProxy` refuses the proxy | `proxy not applied` |

No error and no log line holds the password or the envelope. The proxy URL appears only redacted, with its password as `xxxxx`, in the line `control plane reached through an HTTP proxy` that `SetProxy` logs when it puts the proxy in force (see [Log lines](#log-lines)). The client's errors and the lines of its dialer name the proxy by its host or address alone.

Source: `internal/agentsettings/manager.go`, `internal/agentsettings/password.go`, `internal/api/proxy.go`, `internal/api/paths.go`

## Trial and rollback {#trial-and-rollback}

A delivered proxy with a typo, a choice of uplink Nodes that no longer serve, or discovery switched off on a node that depends on it can cut the node off. A second delivery cannot repair that, because the node no longer pulls. plexd therefore keeps a path change on trial until a state pull succeeds after it.

The path settings are the values in force of `proxy` (its `url`, `ca_bundle` and `password_id`), `uplink_choice` and `discovery_enabled`. The confirmed path settings are the ones that last worked. They start as "nothing delivered", the local values. For each block, plexd computes the target path settings: the delivered value of an `applied` key, the local value of a `not_delivered` or `pinned` key, and the confirmed value of an `invalid` or `failed` key. Then:

1. **Start.** When the target differs from the confirmed path settings in effect, plexd applies the keys that changed, logs Info `agent settings path change on trial` with `keys` and `timeout`, and asks for a reconcile cycle at once. Observe runs as the cycle observer, so the other fetches of the cycle used the path the pull came on. A target that differs only in the source, such as a delivered `discovery_enabled` equal to the local value, is confirmed at once and starts no trial.
2. **Probe.** While a trial runs, and during the window after a rollback, `Manager.Run` asks for a reconcile cycle every 10 s. Without it, a `reconcile.interval` longer than the window would let the window pass without a pull.
3. **Confirm.** The next `Observe` confirms the trial, whatever its block holds, `null` and an ignored block included, and on whatever path the pull came. plexd logs Info `agent settings path change confirmed` with `keys`. The same call then goes on with its own block, which may start another trial.
4. **Roll back.** When `trial_timeout` passes without an `Observe`, plexd puts the confirmed values of the trial's keys back in force, an earlier delivered proxy with its password included. Each key of the trial reads `rolled_back` with the detail `no state pull succeeded within <trial_timeout>`, such as `no state pull succeeded within 2m0s`, and the source of the value now in force: `control_plane` when an earlier delivered value is back. plexd logs Warn `agent settings path change rolled back` with `keys` and `timeout`, stores the trial's settings as rejected, asks for a reconcile cycle at once, and reports.
5. **Window.** One more `trial_timeout` after the rollback decides whether the rollback holds.

A trial ends in one of three outcomes:

| Outcome | When | What follows |
|---|---|---|
| Confirmed | A state pull succeeds within `trial_timeout` | The change stays. Its keys read `applied`, or `not_delivered` after a return to the local value. |
| Rolled back, then final | No state pull succeeds within `trial_timeout`, and one succeeds within one more `trial_timeout` after the rollback | The restored settings reach the control plane, so the rejection is final. A block that delivers the rejected path settings again starts no trial, and their keys stay `rolled_back` across pulls. A block whose path settings differ ends the rejection and is handled as any other block, which starts a trial when they differ from the confirmed ones. |
| Rolled back, then dropped | No state pull succeeds within `trial_timeout`, nor within one more `trial_timeout` | The rollback proved nothing: the control plane is out of reach either way. plexd drops the rejection and logs Info `agent settings rollback proved nothing, the delivered value is tried again`. The next pull tries the delivered value again. |

These rules follow:

- The trial covers both directions: a delivered value, and the return to the local value when a block stops delivering one. Dropping a delivered proxy can cut a node off as a wrong proxy can.
- A trial is confirmed by any state pull that succeeds, on whatever ranked path. A wrong delivered proxy on a node that still reaches the control plane through an uplink Node therefore stays `applied`, and the heartbeat's `control_plane_path` shows the path in use.
- A block that changes only `log_level`, `heartbeat_interval`, `reconcile_interval`, `stun_servers` or `ntp_servers` starts no trial.
- An `invalid` or `failed` path key keeps its confirmed value. An invalid `proxy` beside a valid `uplink_choice` trials the choice alone.
- While a trial runs, plexd sends no report, also for the other keys of the block. It reports once the trial is confirmed or rolled back. A change of `ntp_servers` at a recheck waits as well. The [report of the time server](../networking/time-server.md#the-status-report) does not wait, so the two can disagree for up to `trial_timeout`.
- A rejected value is not retried on a timer: a wrong proxy would cut the node off for a trial window at every retry. Only a dropped rejection is tried again, at the next pull.
- A trial stored at a restart resumes with a full `trial_timeout` from the start of `Manager.Run` (see [Stored settings](#stored-settings)).

Source: `internal/agentsettings/trial.go`, `internal/agentsettings/manager.go`

## The report {#the-report}

plexd reports what it did with the block through `PUT /v1/nodes/{node_id}/agent-settings-status`, authenticated with its NSK:

```json
{
  "revision": "3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c",
  "accepts": true,
  "settings": [
    {"key": "log_level", "source": "control_plane", "state": "applied", "value": "warn"},
    {"key": "heartbeat_interval", "source": "default", "state": "not_delivered", "value": "30s"},
    {"key": "reconcile_interval", "source": "control_plane", "state": "applied", "value": "30s"},
    {"key": "proxy", "source": "local", "state": "rolled_back", "detail": "no state pull succeeded within 2m0s"},
    {"key": "uplink_choice", "source": "default", "state": "not_delivered"},
    {"key": "discovery_enabled", "source": "default", "state": "not_delivered", "value": "true"},
    {"key": "stun_servers", "source": "default", "state": "not_delivered", "value": "stun.l.google.com:19302,stun.cloudflare.com:3478"},
    {"key": "ntp_servers", "source": "control_plane", "state": "applied", "value": "ntp1.site.example,2001:db8::1"}
  ]
}
```

- `revision` is the revision of the last block plexd processed. It is absent before the first.
- `accepts` is `false` while `agent_settings.accept` is `false`.
- `settings` holds one entry per key, always all eight, in the catalog order `log_level`, `heartbeat_interval`, `reconcile_interval`, `proxy`, `uplink_choice`, `discovery_enabled`, `stun_servers`, `ntp_servers`.

The `source` of an entry names where the value in force comes from:

| `source` | plexd reports it when |
|---|---|
| `control_plane` | a delivered value is in force, also for a key that reads `invalid`, `failed` or `rolled_back` while an earlier delivered value stays in force |
| `local` | the key is pinned, or the host sets the key's value (see [The settings](#the-settings)) |
| `default` | otherwise: plexd's built-in default is in force, or no list for `ntp_servers` |

The `state` of an entry names what plexd did with the key's delivered value:

| `state` | plexd reports it when | `detail` |
|---|---|---|
| `not_delivered` | the block delivers no value for the key | none |
| `applied` | the delivered value is in force; the source is `control_plane` | none |
| `pinned` | the host pins the key and the block delivers it; the source is `local` | none |
| `refused` | the host refuses every delivered setting and the block delivers the key; only with `accepts: false` | none |
| `invalid` | the delivered value breaks the rule of its key | the rule (see [The rule of each member](#member-rules)) |
| `failed` | the proxy password could not be had, `SetProxy` refused the proxy, or `127.0.0.1:123` did not open for the NTP servers | the reason (see [The proxy password](#the-proxy-password) and [The recheck of the NTP servers](#ntp-recheck)) |
| `rolled_back` | plexd applied the path change and undid it | `no state pull succeeded within <trial_timeout>` |

The contract also defines `pending_restart`, for a value that applies after a restart. plexd never reports `pending_restart`: every key applies while it runs.

The `value` is the value in force: the level's name, an interval as a Go duration of whole, positive seconds such as `30s` or `1m0s`, `true` or `false`, the chosen node ids joined by commas, and the STUN servers and the NTP servers joined by commas. An interval that is not a whole number of seconds, such as a local `heartbeat.interval: 1500ms`, carries no value, and neither does `uplink_choice` without a choice. A STUN list carries no value when an entry is not in canonical form or the list joined by commas is longer than 1024 bytes, which only the host's own list can be, for example one with an uppercase name, and neither does an empty host list. `ntp_servers` carries no value while no list is in force. `proxy` never carries a value. A `detail` is sent only on `invalid`, `failed` and `rolled_back`, with every control character replaced by a space and cut to at most 256 bytes at a rune boundary. The control plane's report rules are in [`agent_settings_report.go` at `b6d56881`](https://github.com/plexsphere/plexsphere/blob/b6d5688149a6f30e55ad1a9b346ac5263cf0a47c/internal/identity/tenancy/agent_settings_report.go).

For `ntp_servers`, `applied` says that plexd uses the list. It does not say that a server answers or that the clock is right. A Node marked as a time server says in [a report of its own](../networking/time-server.md#the-status-report) whether it gives out the time.

At start, before a block was processed in this run, the report is rebuilt from the stored settings: a stored delivered key reads `refused` without consent, `pinned` when pinned, its stored `invalid`, `failed` or `rolled_back` entry when it has one, `rolled_back` when a final rejection names it, and `applied` otherwise. `ntp_servers` reads `failed` when its port does not open at this start.

The control plane sums the report up as the node's sync state, `agent_settings` on every Node read. No local command and no node API route shows the report: the log lines and the Node read carry it.

### Cadence {#cadence}

The manager tells the reporter that the report may have changed after `Restore`, unless a trial resumed, after every `Observe` that leaves no trial running, after a rollback, and after a recheck that changed the entry of `ntp_servers`, unless a trial runs. The reporter runs on its own goroutine, so a slow control plane never delays a pull. It reads the report and sends it when it differs from the last report the control plane accepted, the revision included. One report therefore follows the start, one a pull with a new revision, and one a change of an entry under the same revision. A pull that changes nothing sends none.

| Answer | What the reporter does |
|---|---|
| `200` | It keeps the report as accepted. |
| A network error, a `5xx`, a `403`, a `413`, `404` `agent_settings_status_node_gone` | It retries every 30 s and at the next notice, until a send succeeds. It logs Warn `agent settings report not sent` once per run of failures. |
| `400`, such as `invalid_agent_settings_status` | It logs Warn `agent settings report refused` with `code` and `detail`, and does not send that report again until the report changes. |
| A `404` with another code, or `501` `agent_settings_status_not_provisioned` | The control plane does not serve the report. It logs Info `control plane does not serve the agent settings report` once, and sends again only at the next notice. |
| `api.ErrCredentialRefused` | It retries every 30 s and at the next notice without a log line; the heartbeat names a refused credential. |

A control plane that predates the key `ntp_servers` refuses the whole report with `400 malformed_agent_settings_status`, because plexd always names all eight keys. It keeps the last report it accepted, if any. Upgrade the control plane before plexd. plexd does not repeat a refused report, so after a late upgrade of the control plane the next change of an entry or a restart of plexd sends it.

Each send runs under the reporter's context, so a send that hangs ends with the shutdown, without a log line.

Source: `internal/agentsettings/report.go`, `internal/agentsettings/reporter.go`, `internal/api/endpoints.go`

## Stored settings {#stored-settings}

plexd keeps the delivered settings in force in `<data_dir>/agent-settings.json`, `/var/lib/plexd/agent-settings.json` on Linux, so a restart resumes on the same values before its first pull. It writes the file atomically with mode 0600 whenever its content changes: at the end of an `Observe`, a rollback, a dropped rejection or a `Restore`. It writes nothing while `agent_settings.accept` is `false` or before it processed a block. The file is separate from `desired-state.json`: a rollback writes it off the reconcile goroutine that owns the state store, and plexd reads it before the reconciler exists, whatever the restore marker and the maximum age of the stored state say.

```json
{
  "version": 1,
  "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3",
  "revision": "3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c",
  "delivered": ["log_level", "proxy"],
  "applied": {"log_level": "debug"},
  "path": {
    "proxy": {
      "url": "https://ops@proxy.example.com:3128",
      "ca_bundle": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
      "password_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b7"
    }
  },
  "proxy_passwords": [
    {"password_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b7", "envelope": "<the envelope as served, base64>"}
  ]
}
```

| Member | Holds |
|---|---|
| `version` | `1`. A file of another version is not restored. |
| `node_id` | The node the settings were delivered to. |
| `revision` | The revision of the last block processed. |
| `delivered` | The keys that block carries, in catalog order. |
| `applied` | The delivered values in force of `log_level`, `heartbeat_interval_seconds`, `reconcile_interval_seconds`, `stun_servers` and `ntp_servers`. A member left out means the local value, and no list for `ntp_servers`. A list of NTP servers whose port did not open is stored as well. |
| `path` | The confirmed path settings: `proxy` with `url`, `ca_bundle` and `password_id`, `uplink_choice` and `discovery_enabled`. A member left out means the local value. |
| `trial` | The `path` and the `keys` of a path change on trial; absent while none runs. |
| `rejected` | The `path`, the `keys` and `final` of the last rolled-back path change; absent while none is held. |
| `faults` | The `state` and `detail` of each key that reads `invalid`, `failed` or `rolled_back`. A `failed` `ntp_servers` is left out: it describes the port at one moment, and a restart tries the port again. |
| `proxy_passwords` | The envelope of each password that `path`, `trial` and `rejected` name, sealed under the node secret key as the control plane served it, in base64. It never holds a password, and the file holds no `Proxy-Authorization` value. |

`Manager.Restore` runs once at start, at step 4c of `plexd up`, right after the uplink Nodes are restored at step 4b and before the first state pull:

1. Without a file it restores nothing. The report names no revision and reads every key `not_delivered` until the first pull.
2. A file that cannot be read, does not decode, has another version, belongs to another node or holds a value that breaks its key's rule is not restored. plexd logs Warn `stored agent settings not restored` with the error, and the next write replaces the file.
3. With `accept: false` plexd removes the file, also one it could not restore, applies nothing and logs Info `delivered agent settings refused: agent_settings.accept is false` with the file's delivered keys. The report of this start names the file's revision and reads those keys `refused`. A later start finds no file and reports no revision until its first pull.
4. Otherwise every key that is not pinned gets its stored value. The log level, the STUN servers, the NTP servers, the proxy, the uplink choice and the discovery switch go through the applier. A stored STUN list is in the `nat.ServerList` before the MTU probe and the discoverer start, so the first discovery of the run asks it. A stored list of NTP servers opens its port and asks the servers before the first pull, whatever the host's clock says. When the port does not open, plexd logs Warn `delivered agent setting not applied`, and the key reads `failed`, or keeps a stored `invalid`. The intervals do not go through the applier: `plexd up` builds the heartbeat loops from `HeartbeatInterval()` and the reconciler from `ReconcileInterval()`, which return the stored values.
5. A stored trial is applied in place of the confirmed path settings and resumes with a full `trial_timeout` from the start of `Manager.Run`: the host may have rebooted inside the window, and the confirmed settings may be the ones the operator is replacing. A stored rejection that is not final is dropped, and a final one is kept.
6. A stored proxy whose envelope does not open, which `CheckProxy` now refuses, or which `SetProxy` refuses is dropped with Warn `stored delivered proxy dropped`. The local proxy applies until a pull delivers it again, and that pull fetches the password again.
7. plexd logs Info `delivered agent settings restored` with the keys whose delivered value is in force and the revision, and rebuilds the report from the file. It notifies the reporter unless a trial resumed.

A file without `applied.stun_servers` or `applied.ntp_servers`, such as one an earlier release wrote, restores as before: the version stays `1`. A release that predates one of these two keys refuses a file that names it, logs `stored agent settings not restored`, and replaces the file at its next write. A downgrade therefore runs on the local values until its first pull, without a delivered proxy too, and so does an upgrade that plexd rolls back.

A write that fails logs Warn `agent settings not stored` once per run of failures and never fails the cycle: plexd keeps running on the values in memory. The first write that succeeds after such a run logs Info `agent settings stored again`.

`plexd deregister --purge` removes the file with `data_dir`. Without `--purge` the file stays, and a new registration under another node id does not restore it. See [File Permissions](key-storage.md#file-permissions) for the other files of `data_dir`.

Source: `internal/agentsettings/store.go`

## Log lines {#log-lines}

The manager's lines carry `component=agentsettings`. No line of the manager or the reporter carries a password, a CA bundle, a proxy URL or a `Proxy-Authorization` value, and `delivered agent setting applied` never carries a value for `proxy`.

| Level | Message | Attributes | When |
|---|---|---|---|
| Warn | `agent settings block ignored` | `reason`: `the block is not a JSON object` or `revision is not 64 lowercase hex characters` | A block that is not an object or has no valid revision; once until a block decodes |
| Info | `delivered agent settings refused: agent_settings.accept is false` | `keys` | With `accept: false`, when the set of refused keys changes and is not empty; at `Restore` with `accept: false` that finds a valid file, with the file's delivered keys |
| Info | `delivered agent setting applied` | `key`, `value` (the level's name, an interval such as `30s`, the node ids joined by commas, `true` or `false`, the STUN or the NTP servers joined by commas; none for `proxy`) | A key becomes `applied` or its applied value changes, a path key at the start of its trial included |
| Warn | `delivered agent setting invalid` | `key`, `detail` | A key becomes `invalid` or its detail changes |
| Warn | `delivered agent setting not applied` | `key`, `detail` | A key becomes `failed` or its detail changes; also at a rollback when `SetProxy` refuses the confirmed proxy (`key=proxy`, `detail=proxy not applied`), at `Restore` when the port of the stored NTP servers does not open, and once when an `invalid` `ntp_servers` keeps a list whose port does not open |
| Info | `delivered agent setting pinned, the local value applies` | `key` | A delivered key becomes `pinned` |
| Info | `agent settings path change on trial` | `keys`, `timeout` | A change of `proxy`, `uplink_choice` or `discovery_enabled` starts a trial |
| Info | `agent settings path change confirmed` | `keys` | The first successful pull after the trial started |
| Warn | `agent settings path change rolled back` | `keys`, `timeout` | No successful pull within `trial_timeout` of the trial's start, or of the start of `Manager.Run` for a resumed trial |
| Info | `agent settings rollback proved nothing, the delivered value is tried again` | `keys` | No successful pull within one more `trial_timeout` after a rollback |
| Warn | `agent settings not stored` | `error` | A write of `agent-settings.json` fails; once per run of failures |
| Info | `agent settings stored again` | none | The first write that succeeds after a run of failures |
| Warn | `stored agent settings not restored` | `error`, such as `agentsettings: stored settings have version 2, want 1` or `agentsettings: stored settings belong to node "<id>"` | `Restore` finds a file it cannot read, decode or accept |
| Warn | `stored agent settings not removed` | `error` | `Restore` with `accept: false` cannot remove the file |
| Warn | `stored delivered proxy dropped` | `detail`: `proxy password envelope does not open`, the text of `CheckProxy`, or `proxy not applied` | `Restore` drops a stored proxy, the confirmed one or the trial's |
| Info | `delivered agent settings restored` | `keys`, `revision` | `Restore` put at least one delivered value in force |

The reporter's lines:

| Level | Message | Attributes | When |
|---|---|---|---|
| Warn | `agent settings report not sent` | `error` | A send fails with an error other than a `400`, a not-served answer or a refused credential; once per run of failures, which the next successful send ends |
| Warn | `agent settings report refused` | `code`, `detail` (the control plane's own detail of the `400`) | The control plane answers `400`; once per refused report |
| Info | `control plane does not serve the agent settings report` | `status` (`404` or `501`), `code` | A not-served answer; once until a send succeeds |

Other packages log these lines for a delivered setting:

| Level | Message | Attributes | When |
|---|---|---|---|
| Info | `starting plexd` | `version`, `mode`, `actions_enabled`, `rollouts_enabled`, `agent_settings_accepted`, `agent_settings_pinned` | Every start of `plexd up` |
| Warn | `invalid PLEXD_AGENT_SETTINGS_ACCEPT, leaving agent_settings.accept unchanged` | `value` | `plexd up` reads a value of the variable that `strconv.ParseBool` refuses |
| Info | `control plane reached through an HTTP proxy` | `proxy` (the URL with its password as `xxxxx`), and `proxy_ca_file` when the local proxy sets one | `SetProxy` puts a delivered proxy in force, or returns to a local proxy |
| Info | `control plane reached directly` | none | `SetProxy(nil)` returns a client without a local proxy to the direct connection |
| Warn | `system certificate pool unavailable, trusting only the CA bundle` | `error` | A delivered `ca_bundle` is applied on a host whose system roots cannot be loaded |

The lines of the time server carry `component=timeserver` (see [Log Lines](../networking/time-server.md#log-lines)).

A delivered `log_level: debug` makes the Debug lines of every package appear from the next line on, in the journal, the macOS daemon log and the Windows Event Log alike.

## Wiring in plexd up {#wiring}

`runAgent` in `cmd/plexd/cmd/up.go` wires the manager and the reporter into the start:

1. Step 2 creates a `*slog.LevelVar` from the local level and builds the process logger on it. The handler seam `newLogHandler` takes a `slog.Leveler`, so the text handler, the macOS daemon log and the Windows Event Log read the level for every record.
2. The startup line `starting plexd` logs `agent_settings_accepted` and `agent_settings_pinned`.
3. Step 3 passes the local `api.discovery.enabled` to `newUplinkDiscoverer`, which builds a discoverer only when that switch is on and `DiscoveryPossible()` holds.
4. At step 4c, after the uplink Nodes are restored at step 4b, `plexd up` builds `stunServers := nat.NewServerList(cfg.NAT.STUNServers)`, which the applier, the path MTU probe and the NAT discoverer share. It also builds the [time server](../networking/time-server.md#wiring-in-plexd-up) and hands it the stored mark. It then builds the manager with `agentsettings.New` and its reporter with `agentsettings.NewReporter`, and calls `Restore`. The manager gets `data_dir`, the node id, the node secret key, the `agent_settings` section, the local values of `localAgentSettings` (`cmd/plexd/cmd/agent_settings.go`), the applier, the client as the password fetcher, the reconciler's trigger and the reporter's `Notify`. A run that resumes its identity sends its first request on the restored path.
5. Step 7 builds the reconciler with `reconcile.Config{Interval: manager.ReconcileInterval()}`.
6. Each of the thirteen loops on `heartbeat.interval` registers with the fan-out where it is built. The fan-out carries `manager.HeartbeatInterval()` when that differs from the local value, and replays its last value to a loop that registers after it, so no constructor changes its arguments.
7. Step 12 sets the reconciler's cycle observer to the state store's observer, run in its own recover, followed by `manager.Observe`. A panic in the store's observer logs Error `cycle observer panicked` with `component=reconcile` and the stack, the line the reconciler logs for a panic of its own observer, and `manager.Observe` still runs.
8. `manager.Run` and `reporter.Run` start as goroutines beside the control plane path probe.

The applier, `agentSettingsApplier` in `cmd/plexd/cmd/agent_settings.go`, puts each value in force:

| Setter | Calls |
|---|---|
| `SetLogLevel` | `Set` on the level var |
| `SetHeartbeatInterval` | the fan-out, which calls `SetInterval` on the heartbeat, the handshake reporter, the status report publisher, the policy, uplink and time server status reporters, the host firewall guard and the bridge's five status reporters, and `SetRTTProbeInterval` on the WireGuard manager |
| `SetReconcileInterval` | `Reconciler.SetInterval` |
| `CheckProxy`, `SetProxy` | `ControlPlane.CheckProxy`, `ControlPlane.SetProxy` |
| `SetUplinkChoice` | `ControlPlane.SetUplinkChoice` |
| `SetDiscovery` | `ControlPlane.SetDiscoverer(newUplinkDiscoverer(cfg, enabled, logger))` |
| `SetSTUNServers` | `Store` on the `nat.ServerList`, which `Discover` and the path MTU probe read |
| `SetNTPServers` | `SetServers` on the time server |

`localAgentSettings` reads the host's value and source of each key by the table in [The settings](#the-settings). A local level outside the four names reads as `info`, as the logger treats it.

The package's API:

```go
func New(opts Options) *Manager
func (m *Manager) Restore()
func (m *Manager) Observe(ctx context.Context, desired *api.NodeStateSnapshot)
func (m *Manager) Run(ctx context.Context) error
func (m *Manager) Report() api.AgentSettingsStatusRequest
func (m *Manager) LogLevel() string
func (m *Manager) HeartbeatInterval() time.Duration
func (m *Manager) ReconcileInterval() time.Duration
func (m *Manager) DiscoveryEnabled() bool

func NewReporter(nodeID string, client ReportClient, source ReportSource, logger *slog.Logger) *Reporter
func (r *Reporter) Notify()
func (r *Reporter) Run(ctx context.Context) error

type Applier interface {
	SetLogLevel(level string)
	SetHeartbeatInterval(d time.Duration)
	SetReconcileInterval(d time.Duration)
	CheckProxy(p api.ProxyOverride) error
	SetProxy(p *api.ProxyOverride) error // nil: the local proxy, or none
	SetUplinkChoice(ids []string)        // nil: no choice
	SetDiscovery(enabled bool)
	SetSTUNServers(servers []string)      // the local list when none is delivered
	SetNTPServers(servers []string) error // nil: no list; an error: the list is not in force
}
```

The manager guards its state with one mutex, because the cycle observer and the timers of `Run` both change it. It holds the lock while the applier puts a value in force and while it writes the file, so a rollback and an `Observe` never interleave, and it releases the lock for the password fetch. An applier must not call back into the manager.

Source: `cmd/plexd/cmd/up.go`, `cmd/plexd/cmd/agent_settings.go`, `internal/agentsettings/manager.go`

## Tests {#tests}

`internal/agentsettings` tests the package with a recording applier, a fake password fetcher and a fake report client. `config_test.go` covers the defaults and every validation error. `settings_test.go` and `manager_test.go` cover the block's decoding, every invalid value and its detail, the keys applied once, every rule of a STUN list and its report value, a block with only a revision, a nil, absent and `null` block, an ignored block, an unknown member, the pins, the refusal, the password fetch and each of its failures, a `SetProxy` error, and that a line is logged only on a change. `ntp_test.go` covers the rule of an NTP server, a held port, the recheck with and without a trial, and a withdrawn, a pinned and a refused list. `password_test.go` opens envelopes against the contract's additional data. `trial_test.go` covers the trial's start, its confirmation, the rollback to an earlier delivered proxy, the probe every `trialProbeInterval`, the final and the dropped rejection, the return to the local value, and which changes are trialed. `store_test.go` covers the file's mode and content, a stored STUN list, a stored list of NTP servers and the refusal of each, writes on change only, one Warn across failed writes, and every case of `Restore`. `report_test.go` and `reporter_test.go` cover the entries, the detail's cut, the cadence, the retries, a `400`, a not-served answer and a refused credential. `leak_test.go` checks that no goroutine outlives the tests.

`internal/pace` tests that the latest value wins. `internal/api` tests `CheckProxy` and `SetProxy` against `proxytest` stand-ins in `proxy_override_test.go`, the uplink choice, `SetDiscoverer(nil)` and the stale-connection guard in `paths_test.go`, and `ReportAgentSettingsStatus`, `FetchProxyPassword` and the two not-served helpers in `endpoints_test.go` and `errors_test.go`. `internal/reconcile` tests `SetInterval` and the floor that follows it. Each of the thirteen loops tests its `SetInterval` in its own package. `internal/agent` tests the section, its validation and the explicit keys. `cmd/plexd/cmd` tests the two variables, the precedence of the log level, the help of `--log-level`, the fan-out, `localAgentSettings`, and `runAgent` against a test control plane and `internal/proxytest`: a delivered working proxy carries the next pull and reads `applied`, and a delivered proxy on a closed port is rolled back.

`test/e2e/mockapi` tests that the mock accepts a report in each state plexd sends and refuses the reports the contract refuses, and that it serves the sealed passwords (see [Mock API Server](../development/mock-api-server.md#put-v1-nodes-id-agent-settings-status)). Phase 26 of the [systemd E2E test](../development/systemd-e2e-test.md#_26-agent-settings-from-the-control-plane) runs the unit with a delivered log level, reconcile interval and TLS proxy, restarts it on the stored proxy, rolls back a proxy on a closed port, returns to the local proxy, and checks a pin and the refusal. [Phase 27](../development/systemd-e2e-test.md#_27-time-server) delivers `ntp_servers`, also while another program holds the port.
