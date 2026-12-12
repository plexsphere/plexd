---
title: Uplink Node
package: internal/uplink, internal/dnssd
---

# Uplink Node

A site may let only one or two machines reach the outside. Its other machines then cannot reach the control plane, so they can neither join nor be managed. An uplink Node is a node that may reach the control plane and carries the control-plane traffic of its site's nodes: it serves a TLS listener that answers `CONNECT` only, admits the source ranges and access keys that both its operator and the control plane allow, and connects only to the control plane and to the destinations the control plane lists. It copies the bytes of each tunnel without ending the TLS session inside it, so it reads none of what it forwards.

The control plane assigns the role in the pull's `uplink` block. plexd serves it only when the node's own configuration consents with `uplink.enabled: true`. This page covers the serving side, `internal/uplink`, and the client side: how a node reaches the control plane through uplink Nodes and moves between them (see [Reaching the Control Plane Through Uplink Nodes](#reaching-the-control-plane-through-uplink-nodes)), and how it finds uplink Nodes with DNS-SD in the site's DNS and with mDNS on its links, `internal/dnssd` (see [Discovering Uplink Nodes](#discovering-uplink-nodes)). An install fetches through an uplink Node with the [curl recipe](#installing-through-an-uplink-node) below.

## Consent and the Role

`uplink.DispatchHandler` runs on every successful pull:

| Pull | `uplink.enabled` | Result |
|---|---|---|
| `uplink` absent or `null` | any | nothing changes |
| `serve` that `ValidateServe` refuses | any | nothing changes; Warn `uplink: invalid uplink block, keeping the role held` with `error` |
| `serve: null` | any | the listener stops, the held access keys are dropped, status `stopped` |
| `serve` set | false | nothing is served, status `not_consented`; Warn `uplink: the control plane assigns the uplink role, but uplink.enabled is false` with `listen_port` when the status becomes `not_consented` |
| `serve` set | true | the TLS key loads, the access keys are fetched, the role is applied; status `running` or `bind_failed`. A key that does not load gives status `stopped` and Error `uplink: TLS key unusable` with `path` and `error` |

Each pull retries what failed at the last one: the key load, the key fetches and a bind.

`ValidateServe` checks what the contract bounds in a `serve` block:

| Member | Rule | Error |
|---|---|---|
| `listen_port` | 1 to 65535 | `uplink: serve: listen_port <n> is not 1 to 65535` |
| `allowed_sources` | 1 to 32 entries | `uplink: serve: allowed_sources holds <n> entries, want 1 to 32` |
| `allowed_sources[i]` | a prefix without host bits | `uplink: serve: allowed_sources[<i>]: "<value>" is not a prefix without host bits` |
| `access_keys` | at most 8 entries | `uplink: serve: access_keys holds <n> entries, at most 8` |
| `access_keys[i].id` | a lowercase UUID | `uplink: serve: access_keys[<i>]: id "<value>" is not a lowercase UUID` |
| `access_keys[i].name` | not empty, no `:` | `uplink: serve: access_keys[<i>]: name "<value>" is empty or holds a ':'` |
| `destinations[i].host` | not empty | `uplink: serve: destinations[<i>]: host is empty` |
| `destinations[i].port` | 1 to 65535 | `uplink: serve: destinations[<i>]: port <n> is not 1 to 65535` |

The block's `uplinks` member lists an Area's serving uplink Nodes for the nodes that use them. This side does not read it.

## Configuration

```yaml
uplink:
  enabled: false            # consent to serve a role the pull assigns
  allowed_sources: []       # upper bound on the pull's ranges; unset or [] means no local bound
  access_keys:              # keys accepted beside the pull's
    - name: site-local
      secret_file: /etc/plexd/uplink-site-local.key
  announce: true            # answer mDNS queries for the listener while a role is served
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Consent. Without it plexd serves no role and reports `not_consented` when the pull assigns one |
| `allowed_sources` | none | At most 32 prefixes without host bits. The listener admits only the part of the pull's ranges that lies inside them. Unset or empty applies no local bound |
| `access_keys` | none | At most 8 keys the listener accepts beside the pull's. `name` is the user-id a client sends: not empty, no `:`, not used twice. `secret_file` holds the secret |
| `announce` | `true` | While a role is served, answer the mDNS queries for `_plexd-uplink._tcp` on the node's links, so that nodes of the site can [discover](#discovering-uplink-nodes) the listener. `false` answers nothing. It counts only with `enabled: true` |

`Validate` checks the section at start-up, in this order:

- `uplink: config: allowed_sources holds <n> entries, at most 32`
- `uplink: config: allowed_sources[<i>]: "<value>" is not a prefix without host bits`
- `uplink: config: access_keys holds <n> entries, at most 8`
- `uplink: config: access_keys[<i>]: name is required`, `... name "<value>" holds a ':'` or `... name "<value>" is already the name of access_keys[<j>]`
- `uplink: config: access_keys[<i>]: secret_file is required`

No secret is written inline. With `enabled: true`, `plexd up` reads each `secret_file` once, before the reconciler starts, and trims trailing `\r` and `\n`. A file it cannot read, or a secret that is not 32 to 256 bytes of 0x21 to 0x7E (the bounds the control plane's keys have), stops `plexd up` with `uplink: config: access_keys[<i>]: secret_file: <error>`. With `enabled: false` the files are not read and the section changes nothing. A configuration without the section validates as before.

## Admission

The role's **effective sources** are each pull prefix intersected with each local prefix: of every overlapping pair the narrower one is kept. Without local `allowed_sources` they are the pull's ranges. They are deduplicated and sorted. When none is left, the listener keeps running and admits no source, and each apply that produces this logs Warn `uplink: no source range is allowed by both the pull and uplink.allowed_sources` with `pull` and `local`.

The **destinations** are the host and port of `api.base_url` (443 for `https` and 80 for `http` when the URL names no port) and each `serve.destinations` entry, the host lowercased. The control plane lists its enrol address, the plexd download mirror and the object store there, so a node behind the uplink Node downloads a pinned plexd release through it (see [`DownloadRelease`](../core/control-plane-client.md#downloadrelease)).

A connection runs through these steps in order. Each refusal ends it and names a reason:

1. At accept, the source address, unmapped from `::ffff:a.b.c.d`, must lie in an effective source. Otherwise the TCP connection is closed before any TLS byte (reason `source`). Above 256 connections in steps 2 to 7 (`maxPending`) a new one is closed at accept (reason `capacity`).
2. The TLS handshake and the request header must complete within 10 s (`handshakeTimeout`), the header within 8 KiB. A failure closes the connection (reason `handshake`). A request that does not parse, such as a `CONNECT` to the port `+443`, is answered `400` (reason `request`).
3. A method other than `CONNECT` is answered `405` with `Allow: CONNECT` (reason `method`). Then the source is checked once more against the role in force, since an apply may have narrowed it after the accept, and the connection is closed if it no longer lies inside (reason `source`).
4. When the role holds a key, from the pull or from the configuration, the request must carry `Proxy-Authorization: Basic` whose user-id names a key and whose password equals its secret, compared in constant time. Otherwise `407` with `Proxy-Authenticate: Basic realm="plexd uplink"` (reason `auth`). A pull key whose secret could not be fetched is still required and matches nothing. A pull key and a local key of the same name each match with their own secret.
5. The request target must be `host:port` with a port of 1 to 65535 and name a destination, the host compared without case. Otherwise the answer is `403` (reason `destination`, with `target`).
6. At 4096 open tunnels (`maxTunnels`) the answer is `503` (reason `capacity`).
7. The tunnel is dialed on the node's first-ranked path to the control plane, through `api.proxy_url` when it is set and directly otherwise, never through another uplink Node, even while the node's own requests go through one (see [`DialTunnel`](../core/control-plane-client.md#dialtunnel)), bounded by `api.connect_timeout`. A tunnel therefore never chains through a second uplink Node. A failure is answered `502` (reason `dial`, with `error`).
8. The answer is `HTTP/1.1 200 Connection established`. The deadlines are cleared and the bytes are copied both ways with 16 KiB buffers from a pool, the bytes the client sent behind its request first, so `maxTunnels` bounds the buffers at 128 MiB. EOF on one side half-closes the other, and the tunnel ends when both directions ended. No idle timeout applies, so an event stream lasts. Go's default TCP keepalive stays on for both sides.

`maxPending`, `maxTunnels` and `handshakeTimeout` are constants. `NewServer` copies them into the server, where tests lower them.

### Changes While Serving

Every apply checks the open tunnels against the new role and closes those whose source, key or destination it no longer allows; they log `revoked=true`. A tunnel admitted without a key is closed once a key becomes required, and one whose key changed its secret is closed too. A changed `listen_port` closes the old listener and binds the new one, and keeps the admitted tunnels. A bind failure leaves no listener and the status `bind_failed`, and the next apply binds again. `serve: null` closes the listener and every tunnel. The listener binds `:<listen_port>`, both families.

## Access Keys

A pull key arrives as an id and a name; its secret does not travel in the pull. On each apply that serves, plexd fetches each id it does not hold yet with [`FetchUplinkAccessKey`](../core/api-endpoints.md#get-uplink-access-key), its own node id as the uplink Node, one key after the other under one budget of 20 s per apply. The envelope opens with AES-256-GCM under the node's NSK with the additional data `plexsphere/tenancy/uplink-access-key/v1|<node_id>|<uplink_node_id>|<key_id>`, the ids lowercase; on the serving side both node ids are its own. A secret outside 32 to 256 bytes of 0x21 to 0x7E counts as an envelope that does not open.

A failed fetch skips the key for this apply, and the next pull tries again:

| Failure | Log line |
|---|---|
| `404 uplink_access_key_not_found` | Warn `uplink: access key not found` with `key_id`, once per id |
| `503`, a network error, or the budget spent | Info `uplink: access key fetch failed, retrying with the next pull` with `key_id` and `error` |
| a control plane that does not serve the operation | Info `uplink: control plane does not serve access keys`; the remaining fetches of the apply are skipped, the local keys still work |
| an envelope that does not open | Warn `uplink: access key envelope does not open` with `key_id` |

An id the pull no longer names is dropped and its secret cleared at that apply. The serving side's secrets stay in memory: nothing is written to disk.

Local keys come from `uplink.access_keys` and are read once at start-up.

## The Listener's Key

The listener's key is `<data_dir>/uplink-tls.key`, an ECDSA P-256 key as a PKCS#8 PEM block `PRIVATE KEY`. The first apply that serves generates it, writes it atomically at mode 0600 and logs Info `uplink: generated TLS key` with `path` and `fingerprint`, so a node that never serves writes no file. A file with group or other permission bits logs Warn `uplink: TLS key file has unexpected permissions` with `path` and `mode`. A file that does not parse, or holds another key type, is never replaced: the role is reported `stopped` and Error `uplink: TLS key unusable` names the path, because a new key breaks every client's pin.

The **fingerprint** is the SHA-256 of the key's public key in PKIX DER, in padded standard base64, 44 characters: the form `curl --proxy-pinnedpubkey sha256//<fingerprint>` takes. plexd logs it in `uplink: listening` and reports it to the control plane. From the key file:

```sh
openssl pkey -in /var/lib/plexd/uplink-tls.key -pubout -outform DER | openssl dgst -sha256 -binary | base64
```

The certificate is self-signed in memory when the listener starts: subject CN `plexd uplink`, a random 128-bit serial, valid from one hour back for ten years, for server authentication, with no subject alternative name. Clients pin the key and do not verify the certificate. TLS 1.2 is the minimum. The key survives restarts and upgrades, so the fingerprint stays.

## The Status Report

The reporter sends [`PUT /v1/nodes/{id}/uplink-status`](../core/api-endpoints.md#put-uplink-status) on a goroutine of its own (17h of `plexd up`): on every change of the status and once per `heartbeat.interval` (30 s by default). It retries nothing within a tick and sends nothing before the first pull applied the block.

| State | Members |
|---|---|
| `running` | `listen_port`, `bound_seconds` (whole seconds since the bind, at most 315360000), `fingerprint`, `addresses` |
| `bind_failed` | `listen_port` |
| `stopped` | none |
| `not_consented` | none |

`addresses` are the addresses a client on the site can dial: the unicast addresses of the interfaces that are up, without loopback, link-local, multicast and unspecified addresses, without the mesh interface and the mesh IP. They are deduplicated, IPv4 before IPv6, sorted, at most 8. Each apply and each tick scans them again. A changed set sends a report at once and hands the host firewall guard the new interfaces. A `running` status without an address is reported `stopped`, and Warn `uplink: no address to report, reporting stopped` with `listen_port` is logged once until an address appears.

The reporter sends while `uplink.enabled` is true or while the role was assigned without consent: a node without consent from which the pull withdraws the role sends one `stopped`, then nothing.

At shutdown it sends `stopped`, bounded by 5 s, when the control plane accepted a report of this process, and logs Info `uplink status: reported stopped at shutdown`.

## Host Firewall

On Linux `plexd up` hands the [host firewall guard](./host-firewall.md#the-input-port) the listener's port, its effective sources and the interfaces that carry the reported addresses. When a foreign input base chain drops a connection to the port, the guard inserts an accept per source at the head of that chain, commented `plexd uplink <port> <prefix>`, or, when `policy.open_host_firewall` is false, logs the rule to add. `serve: null` and shutdown remove the accepts. The legacy iptables `INPUT` chain is not read.

macOS and Windows build no guard. There, allow inbound TCP to `listen_port` from the effective sources in the host's firewall yourself.

The guard opens the listener's TCP port alone, never UDP 5353. [Discovery](#discovering-uplink-nodes) over mDNS and the answers of an uplink Node to it need UDP 5353 inbound and outbound on the site's links, on the node that asks and on the uplink Node that answers. Allow it in the host's firewall yourself on every platform. A host firewall that drops inbound UDP 5353 hides the answers from the node that asks and the queries from the uplink Node.

## Reaching the Control Plane Through Uplink Nodes

A node behind an uplink Node reaches the control plane through its listener, a TLS CONNECT proxy whose key the node pins. The control plane's TLS session runs inside the tunnel, verified as on a direct connection, so the uplink Node forwards ciphertext. The node learns its uplink Nodes from two places: the local [`api.uplinks`](../core/configuration.md#uplink-nodes) entries, read at start, and the `uplinks` list of every pull, the serving uplink Nodes of its Area. When every path it knows fails, it also looks for uplink Nodes on its site's network with DNS-SD and mDNS (see [Discovering Uplink Nodes](#discovering-uplink-nodes)). All of them need an `https` `api.base_url`.

**Verification is required.** An uplink Node forwards ciphertext only while the node verifies the control plane's certificate. `api.tls_insecure_skip_verify: true` therefore cannot be used with `api.uplinks`: plexd stops at start with `api: config: tls_insecure_skip_verify cannot be used with uplinks`. While the option is set, the client also discovers nothing and ranks no entry of the pull's list: it stays on route 0 and logs Warn `uplink Nodes not used: tls_insecure_skip_verify is set` with the `count` of entries, once for each new set of uplink Nodes. [Control plane key pins](../core/configuration.md#control-plane-key-pins) work through the tunnel: the client checks `api.pinned_keys` on the control plane's TLS session inside it, as on a direct connection, so a chain whose keys no pin names fails that route's dial and the client moves on.

**Ranking.** The client ranks its routes: route 0, the direct connection or the [HTTP proxy](../core/configuration.md#http-proxy), a delivered one included, first; then the uplink Nodes by `priority`, the lower first, at an equal priority the pull's entry before the local one, then the lower `node_id`; and last the discovered uplink Nodes, whatever their priority (see [Ranking and keys](#ranking-and-keys)). An entry for the node's own id is never ranked. A pull entry whose access key plexd does not hold yet is left out until the key is fetched. See [Paths to the Control Plane](../core/control-plane-client.md#paths-to-the-control-plane).

**A delivered uplink choice.** The `uplink_choice` the [agent settings](../core/agent-settings.md#the-seven-settings) deliver, 1 to 16 node ids, narrows and orders the pull's entries, unless the host pins the key: the entries of the chosen Nodes rank right after route 0, in the choice's order, then the local entries by `priority` and `node_id`, then the discovered uplink Nodes. A pull entry the choice does not name is not ranked, the retained entry included, and neither is a discovered uplink Node that resolves to it. A chosen Node without a pull entry is skipped, and a choice that names no pull entry ranks none of them. A block without the member returns to the ranking by `priority`. plexd applies a changed choice on trial: when no state pull succeeds within `agent_settings.trial_timeout`, it returns to the choice in force before and reports `uplink_choice` as `rolled_back` (see [Trial and rollback](../core/agent-settings.md#trial-and-rollback)). The client side is `SetUplinkChoice` (see [Paths to the Control Plane](../core/control-plane-client.md#paths-to-the-control-plane)).

**The dial.** For an uplink Node the client tries its addresses in order. It checks the listener's key against the pinned `fingerprint` first and sends nothing to a listener whose key does not match: no CONNECT, no access key. It then sends the CONNECT to the control plane's `host:port` with the access key as `Proxy-Authorization: Basic`, when the entry has one, and runs the control plane's TLS handshake inside the tunnel. Each address that fails gives an [`*UplinkError`](../core/control-plane-client.md#error-types) naming the uplink Node and the address, `api: uplink Node <id> at <address>: the listener's key does not match the pinned fingerprint` for a wrong pin and `api: uplink Node <id> at <address> refused CONNECT to <host:port>: 407 Proxy Authentication Required` for a refused key; the route's error joins those of all its addresses. No error names the key or carries its secret.

**Failover.** A request takes the active route. When its dial fails and more than one route is ranked, the client walks the ranking from the top and makes the first route that works active. Requests that fail during the walk wait for it. A node whose uplink Node reboots therefore moves to another at its next dial, a heartbeat or a pull at the latest.

**Return.** While the active route is not the top one, a probe tries the routes above it every 60 s and at once after each pull, and returns to the first that works. A node therefore returns within about a minute after a better path comes back. The probe dials nothing while the top route is in use.

**The pull's list.** `uplink.RoutesDispatchHandler` applies the pull's list on every successful pull. A pull without the block or the list, or with `null`, changes nothing. A list `uplink.ValidateUplinks` refuses (more than 16 entries, a `node_id` that is no lowercase UUID or repeats, no address or more than 8, a port, priority or fingerprint out of bounds, or an `access_key` without a lowercase UUID or with a `:` in its name) changes nothing and logs Warn `uplink: uplink Nodes not applied`. Otherwise plexd fetches each access key it does not hold with [`FetchUplinkAccessKey`](../core/api-endpoints.md#get-uplink-access-key), the entry's `node_id` as the uplink Node, under one budget of 20 s per pull, and opens it as the serving side does. A held key is kept until the list no longer names it, and is replaced only by a fetch that succeeds. A failed fetch logs as on the serving side, with `uplink_node_id`, and is tried again at the next pull.

**The retained entry.** When a pull leaves out the uplink Node the client uses, or lists it with a key plexd does not hold, plexd keeps the entry and key it held for that Node and logs Info `uplink: the uplink Node in use is no longer listed, kept while it works` with `uplink_node_id`. The client keeps the route while it is active, so a node whose only path is that Node keeps a path to pull a corrected list through. Once the client uses another route, the next pull drops the entry. The retained entry is stored with the list.

**Stored.** The state store keeps the list as plexd holds it, the retained entry included, and the access keys' envelopes, still sealed under the NSK, in `desired-state.json` (see [Stored state](../core/reconciliation.md#stored-state)). `plexd up` restores them at step 4b, before anything else needs the control plane, ignoring the restore marker and the maximum age, so a node that restarts at a site without egress comes back through the uplink Nodes it stored, without a fetch. An envelope that does not open logs Warn `uplink: access key envelope does not open` and its entry is left out. A withdrawal at the [maximum age](../core/reconciliation.md#withdrawal) keeps the list.

A known limit: after an interrupted restore, step 18 removes `desired-state.json`. The list restored at step 4b stays held for that run and is stored again at its first successful pull, but a second restart before any pull starts with the local `api.uplinks` entries alone.

The client logs its paths with `component=api`:

| Level | Message | Attributes |
|---|---|---|
| Warn | `control plane path failed` | `path`, `uplink_node_id` for an uplink Node, `discovered` (`dns` or `mdns`) for a discovered one, `error`; once per route until it works again |
| Info | `control plane path changed` | `from`, `to`, `from_uplink_node_id`, `to_uplink_node_id`, `from_discovered` and `to_discovered` for a discovered uplink Node, `address`, `reason` (`failover` or `preferred`) |
| Warn | `control plane unreachable on every path` | `paths`, the number of ranked routes, the discovered ones included |
| Info | `control plane reachable again` | `path`, `uplink_node_id`, `discovered` for a discovered uplink Node |
| Warn | `uplink Nodes not used: tls_insecure_skip_verify is set` | `count`; once for each new set of uplink Nodes the pull lists |
| Warn | `discovered uplink Node contradicts a known one` | `uplink_node_id`, `discovered`; see [Ranking and keys](#ranking-and-keys) |

The heartbeat names the active path in `control_plane_path`, `{"kind":"uplink","uplink_node_id":"<id>"}` for an uplink Node.

## Discovering Uplink Nodes

A node that reaches the control plane on no path it knows can find uplink Nodes on its site's network with DNS-SD (RFC 6763): in the site's DNS, under the host's search domains, and on its local links with mDNS (RFC 6762). Both use the service type `_plexd-uplink._tcp`. A site's DNS team publishes the records once, or the uplink Nodes answer on the link for themselves, and every node that finds no other path picks them up, `plexd join` included.

Discovery is on by default, and [`api.discovery.enabled: false`](../core/configuration.md#uplink-discovery) turns it off. It needs an `https` `api.base_url` and the certificate verification on: with an `http` base URL or with `api.tls_insecure_skip_verify: true` it does nothing.

The `discovery_enabled` the [agent settings](../core/agent-settings.md#the-seven-settings) deliver takes the place of `api.discovery.enabled` in `plexd up`, unless the host pins the key or sets `agent_settings.accept: false`. `false` removes the discoverer from the client, which drops the uplink Nodes discovered so far and ranks again; `true` sets a new one, which runs at the next dial that fails. A delivered `true` on a node that cannot discover changes nothing and reports `discovery_enabled` as `invalid` with `discovery needs an https base_url and certificate verification`. plexd applies a change of the switch on trial: when no state pull succeeds within `agent_settings.trial_timeout`, it returns to the switch in force before and reports `discovery_enabled` as `rolled_back` (see [Trial and rollback](../core/agent-settings.md#trial-and-rollback)). `plexd join` reads no delivered setting and follows `api.discovery.enabled` alone.

**Paths, not trust.** A record comes from the network, so it carries no trust. The client dials a discovered uplink Node as any other (see **The dial** in [Reaching the Control Plane Through Uplink Nodes](#reaching-the-control-plane-through-uplink-nodes)): the listener's key must match the record's fingerprint before plexd sends anything, and the control plane's TLS handshake inside the tunnel is verified as on a direct connection, against the system roots, `api.tls_ca_file` and `api.pinned_keys`. A forged record therefore costs one dial. plexd sends an access key to a discovered listener only when its fingerprint equals that of a local or pull entry, and the key it sends is that entry's. Discovered routes are not stored: they live in the client alone, `desired-state.json` never holds them, and a restart discovers again. Every local and pull entry ranks above every discovered uplink Node, so the path probe moves the node to one of them, or to the direct connection, as soon as it works.

**When it runs.** The client discovers inside a dial to the control plane that failed, under the walk's lock: after a walk tried every ranked route and none worked, or at once when route 0 is the only ranked route. Discovery runs at most once per minute, counted from the start of the run before (`discoveryInterval`, 60 s), and one run takes at most 5 s (`discoveryTimeout`). A run browses the site's DNS and the links at the same time and replaces the routes the run before found. The client then tries each newly ranked route it has not tried in this walk, and the first that works becomes active with `reason=failover`. A dial that waits for the walk also waits for its discovery. With route 0 the only ranked route and nothing found, the dial returns route 0's error unchanged and logs no path line. The path probe and the tunnels a serving uplink Node opens never discover. See [Paths to the Control Plane](../core/control-plane-client.md#paths-to-the-control-plane) for the client's side.

### The Records

Under each browse domain `D` of the site's DNS, and under `local.` on the links:

```text
; site DNS, under each browse domain D
_plexd-uplink._tcp.D.                PTR  <label>._plexd-uplink._tcp.D.
<label>._plexd-uplink._tcp.D.        SRV  <priority> <weight> <port> <target>.
<label>._plexd-uplink._tcp.D.        TXT  "id=<uuid>" "fp=<44 characters>" "cp=<host>:<port>"
; mDNS, answered by the serving uplink Node itself
_plexd-uplink._tcp.local.            PTR  <node-id>._plexd-uplink._tcp.local.
<node-id>._plexd-uplink._tcp.local.  SRV  100 0 <listen port> <node-id>.local.
<node-id>._plexd-uplink._tcp.local.  TXT  "id=<node-id>" "fp=<fingerprint>" "cp=<host>:<port>"
<node-id>.local.                     A / AAAA  <the addresses of the status report>
```

The PTR record names an instance, which must be exactly one label in front of `_plexd-uplink._tcp.D.`: plexd ignores a PTR record that names anything else. The SRV record gives the listener's port and the host to dial, and the TXT record the uplink Node's identity. Only the first SRV and the first TXT record of an instance count.

The TXT strings follow RFC 6763 §6.4: keys compare in any letter case, the first string of a key wins, and a string without `=` and a key plexd does not know are ignored.

| Key | Required | Value |
|---|---|---|
| `id` | yes | The uplink Node's node id: a UUID in any letter case, which plexd lowercases |
| `fp` | yes | The fingerprint of the listener's key: 44 characters of padded standard base64 of 32 bytes, the form `api.uplinks` takes. The unpadded and the URL-safe forms are refused |
| `cp` | no | The `host:port` of the control plane the uplink Node forwards to, in the form plexd dials its own `api.base_url`: the host in its ASCII form, lowercased, with the URL's port, or with 443 for `https` and 80 otherwise when the URL names none, such as `api.example.com:443` for `https://api.example.com` |

`cp` orders the records and filters none. An uplink Node forwards to the host and port of its own `api.base_url` and to its role's destinations, which can hold the address a node's join command names, so a record whose `cp` names another address can still lead to the node's control plane. A record whose `cp` equals the node's own address, in any letter case, is tried first.

A browse skips an instance whose records make no valid record, and logs Debug `uplink discovery: record skipped` with `source`, `instance` and `reason`. It checks the reasons in this order:

| Reason | The instance |
|---|---|
| `no SRV record` | has no SRV record |
| `no TXT record` | has no TXT record |
| `port 0` | has an SRV record with port 0 |
| `no target` | has the SRV target `.` |
| `target is not a host name` | has an SRV target that, without its trailing dot, is neither an IP literal without a zone nor a host name of 1 to 253 bytes of letters, digits, `-` and `.` that starts and ends with a letter or a digit |
| `id missing or not a UUID` | has a TXT record without `id`, or with one that is not a UUID |
| `fp missing or malformed` | has a TXT record without `fp`, or with one that is not 44 characters of padded standard base64 of 32 bytes |
| `no usable address` | mDNS only: has no `A` or `AAAA` record of its target with an address the browse keeps |

An instance whose SRV or TXT query no server answered is skipped without this line: the failed query has a line of its own.

### Publishing in the Site's DNS

A site's DNS team publishes one instance per uplink Node under each domain in the search list of the site's hosts: a PTR record at `_plexd-uplink._tcp.<domain>.` that names the instance, and at the instance an SRV record and a TXT record. The values come from the control plane:

- `id`: the uplink Node's node id, as the control plane's read of the Node names it.
- `fp`: the `fingerprint` of the uplink Node's status report in the state `running` (see [The Status Report](#the-status-report)). The uplink Node also logs it in `uplink: listening`, and [The Listener's Key](#the-listener-s-key) shows how to compute it from the key file. It stays as long as `uplink-tls.key` does; a new key needs a new record.
- The SRV port: the role's `listen_port`, as the status report names it.
- The SRV target: a host name of the uplink Node whose `A` or `AAAA` records hold the `addresses` its status report names. The node dials the target through the host's resolver, as it dials the host names of `api.uplinks`.
- The SRV priority and weight: they order the discovered uplink Nodes among themselves, the lower priority first and at an equal priority the higher weight first. Every discovered uplink Node ranks after the local and pull entries, whatever its priority.
- `cp`: the control plane's `host:port` as the nodes' `api.base_url` names it, such as `api.example.com:443`.

A zone with two uplink Nodes:

```text
$ORIGIN site.example.com.
; one PTR record per uplink Node
_plexd-uplink._tcp           IN PTR  uplink-a._plexd-uplink._tcp
_plexd-uplink._tcp           IN PTR  uplink-b._plexd-uplink._tcp

; uplink Node A
uplink-a._plexd-uplink._tcp  IN SRV  10 0 8443 uplink-a
uplink-a._plexd-uplink._tcp  IN TXT  "id=0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1" "fp=KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=" "cp=api.example.com:443"
uplink-a                     IN A    192.0.2.10
uplink-a                     IN AAAA 2001:db8::10

; uplink Node B
uplink-b._plexd-uplink._tcp  IN SRV  20 0 8443 uplink-b
uplink-b._plexd-uplink._tcp  IN TXT  "id=0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d2" "fp=ERERERERERERERERERERERERERERERERERERERERERE=" "cp=api.example.com:443"
uplink-b                     IN A    192.0.2.11
```

Each instance label, here `uplink-a` and `uplink-b`, is one label without a dot; letters, digits and `-`, such as the uplink Node's host name, make a good one. plexd takes the uplink Node's identity from the TXT record, and the label only names the instance. To see what a node finds, ask the site's resolver: `dig PTR _plexd-uplink._tcp.site.example.com`, then `dig SRV` and `dig TXT` of each instance.

### The Browse in the Site's DNS

The browse asks the host's resolvers for the records under the host's search domains.

- **Off Windows** plexd reads `/etc/resolv.conf` as glibc does. Lines that start with `#` or `;` are comments. The first 3 `nameserver` lines that name an IP literal, with a zone only on an IPv6 link-local address, give the servers, at port 53. The last `search` or `domain` line with a value gives the domains: every field of a `search` line, the first of a `domain` line. macOS reads the same file.
- **On Windows** plexd reads the adapters that are up, are not the software loopback and are not the mesh interface. Their DNS servers, in order and without the site-local `fec0:0:0:ffff::1` to `::3`, give the first 3 servers, at port 53. The domains are the `SearchList` value of `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, split at commas, when it is not empty, and otherwise that key's `Domain` value followed by each adapter's DNS suffix.

Each domain is lowercased and loses a trailing dot. A domain is dropped when it is then empty, `local` or under `.local`, which mDNS covers, a repeat, or not a DNS name of labels of 1 to 63 letters, digits, `-` and `_`, at most 253 bytes. At most 6 domains are browsed. A configuration that cannot be read logs Debug `uplink discovery: resolver configuration not read`, and mDNS alone runs.

For each domain in order, the browse asks for the PTR records at `_plexd-uplink._tcp.<domain>.`, and then for the SRV and the TXT record of each instance, all instances of the domain at once. It asks about at most 16 instances per domain, each once.

Each query carries a random ID, RD set, one question of class IN and an EDNS0 OPT record with a UDP payload size of 1232. It asks the servers in order, each over a connected UDP socket, so only that server's datagrams are read, and reads until a reply with the query's ID and question arrives. A reply with TC set asks the same server again over TCP. Each server has 2 s for UDP and TCP together (`unicastTryTimeout`), or less when the run's deadline comes first. `SERVFAIL`, `REFUSED`, any other response code but `NOERROR` and `NXDOMAIN`, an answer section that does not parse, no reply in time and a network error move on to the next server. `NOERROR` and `NXDOMAIN` end the query: its records are the answer section's records of the queried name and type, none for `NXDOMAIN`. A CNAME is not followed. When no server answered, the browse logs Debug `uplink discovery: DNS query failed`, whose error reads `dnssd: <name> <type>: no server answered: ` followed by each server's error.

A record's address is the SRV target without its trailing dot. The browse does not resolve it: the uplink dial resolves it through the host's resolver when it dials.

### The Browse on the Links

The mDNS browse asks on the host's eligible interfaces: those that are up and multicast, neither loopback nor point-to-point, and not named `wireguard.interface_name`, at most 16, in the order the system lists them. Leaving out point-to-point interfaces leaves out every WireGuard, utun and tun interface, the mesh's own included, so plexd never asks or answers inside the mesh.

It opens one socket per family on port 5353 of the wildcard address, with `SO_REUSEADDR`, and `SO_REUSEPORT` except on Windows, so it shares the port with avahi-daemon, systemd-resolved, mDNSResponder and the Windows DNS Client. When a family cannot bind 5353, the browse logs Debug `uplink discovery: mDNS port 5353 taken, asking from another port` and asks from a port the system picks; the uplink Nodes then answer it with legacy unicast replies (RFC 6762 §6.7). Each socket joins `224.0.0.251` or `ff02::fb` on each eligible interface and sends one query out of it: ID 0 and one PTR question for `_plexd-uplink._tcp.local.` with the unicast-response bit clear. A family whose socket does not open, and an interface whose join or send fails, logs Debug `uplink discovery: mDNS not used`, and the browse goes on with the rest.

For 1 s (`mdnsWait`) the browse reads datagrams of at most 9000 bytes and keeps the answer and additional records of each response, QR set with opcode 0 and RCODE 0, that comes from port 5353 and from an on-link source. A source is on-link when it is an IPv6 link-local address or lies in a prefix of the interface the datagram arrived on, or, where the platform reports no arrival interface, as Windows does, in a prefix of any eligible interface (RFC 6762 §11). Any other datagram is dropped without a log line. Then the browse closes its sockets.

An instance needs its PTR, SRV and TXT records and an `A` or `AAAA` record of its SRV target among the kept records. Its addresses are IP literals, IPv4 before IPv6 and each family in the order they arrived, each once and at most 8, without loopback, link-local, multicast and unspecified addresses.

### Ranking and Keys

The discoverer returns the uplink Nodes in the order they are to be tried: a record whose `cp` equals the address the node dials for its own `api.base_url` first, then by SRV priority, the lower first, by weight, the higher first, records of the site's DNS before those of mDNS, and by node id. A node id that comes a second time in that order is dropped, and at most 16 uplink Nodes are returned.

The client ranks them after every local and pull entry, in that order, whatever their priority: a record never displaces a path that the node's configuration or the control plane vouches for. Before it ranks one, it resolves it against the local and pull entries it holds, a retained entry and an entry for the node's own id included, in their rank order:

1. When the discovered uplink Node's fingerprint equals that of an entry, it takes the node id and the access key of the first such entry. The key therefore goes only to a listener whose key matches that entry's pin.
2. Otherwise, when its node id is that of an entry, it is not ranked: the record contradicts a known uplink Node. The discovery run logs Warn `discovered uplink Node contradicts a known one` with `uplink_node_id` and `discovered` for it.
3. Otherwise it keeps its own node id and holds no key. plexd sends it no `Proxy-Authorization`, and a listener that asks for a key answers `407`.

A discovered uplink Node with the node's own id is never ranked, nor is a second one that resolves to an uplink Node already ranked as discovered, nor any while `api.tls_insecure_skip_verify` is set. A discovered route and a local or pull entry for one uplink Node are two routes: a local entry whose address does not answer and the discovered route to an address that does are both tried. The heartbeat names a discovered uplink Node `{"kind":"uplink","uplink_node_id":"<id>"}`, with the id these rules leave, as it names any other.

### Answering on the Link

While a role is served and its listener runs, the uplink Node answers the mDNS queries for it on its eligible interfaces, unless `uplink.announce` is `false`. The answers tell every host on the link the node's id, the listener's port and fingerprint, the `host:port` of its own `api.base_url` in the form of `cp`, and the addresses its status report names. It answers without probing, announcing or goodbye packets: every name it answers derives from its node id, which is unique, and only plexd reads the records.

The server announces the listener whenever an apply or an address scan leaves it running with another port, fingerprint or set of addresses than it announced last, and stops at `serve: null`, at shutdown and when the port does not bind. The first announcement opens a `udp4` and a `udp6` socket on port 5353 with the options of the browse, joins the family's group on every eligible interface, and logs Info `uplink: answering mDNS queries` with `port` and `fingerprint`. A later one scans the interfaces again and joins the new ones. A family that does not bind logs Debug `uplink: mDNS responder family not used` with `family` and `error`. When neither binds, or the interfaces cannot be listed, the responder does not run and logs Warn `uplink: mDNS responder cannot listen` with `error`, once until a later announcement binds. Stopping closes the sockets and logs Info `uplink: no longer answering mDNS queries`.

The responder answers a query, QR clear with opcode 0, whose questions of class IN, the unicast-response bit ignored, ask for these names in any letter case:

| Question | Answer section | Additional section |
|---|---|---|
| `PTR` of `_plexd-uplink._tcp.local.` | the PTR record to `<id>._plexd-uplink._tcp.local.` | the SRV, the TXT and the address records |
| `SRV`, `TXT` or `ANY` of `<id>._plexd-uplink._tcp.local.` | those records, the SRV and the TXT record for `ANY` | the address records |
| `A`, `AAAA` or `ANY` of `<id>.local.` | the address records of that family, of both for `ANY` | none |

Other questions get no answer, and a query none of whose questions is answered gets no reply. The records have a TTL of 120 s. The SRV record holds priority 100 (`api.DefaultUplinkPriority`), weight 0, the listener's port and the target `<id>.local.`, and the TXT record `id=`, `fp=` and `cp=`. The `A` and `AAAA` records hold the addresses of the status report that lie in a prefix of the interface the query arrived on, or all of them when none does or the platform reports no interface. A responder without an address answers nothing.

A query from source port 5353 gets a multicast answer, ID 0 and no question, to its family's group, out the interface it arrived on where the platform reports that (Linux and macOS) and out every eligible interface otherwise (Windows). At most one multicast answer leaves each interface in each family per second; later queries within that second get none. A query from any other port gets a legacy unicast reply to its source, with the query's ID, its question and a TTL of 10 s.

The responder applies the browse's on-link source check to every query: a datagram from any other source is dropped without a log line, so a host off the link gets no reply and the responder reflects nothing beyond the link. A datagram over 9000 bytes, and one that does not parse, is dropped the same way. It never answers inside the mesh, because the mesh interface is never eligible.

### UDP 5353

Discovery over mDNS and the answers to it need UDP 5353 inbound and outbound on the site's links: the queries go to `224.0.0.251` and `ff02::fb` at port 5353, and the answers come from port 5353. plexd's host firewall guard does not open it (see [Host Firewall](#host-firewall)), so allow it in the host's firewall on the nodes that ask and on the uplink Nodes that answer. The browse in the site's DNS asks the host's own resolvers on UDP and TCP port 53, as any lookup does.

### Discovery Log Lines

The discoverer's lines carry `component=discovery`, the contradiction line `component=api`, and the responder's lines `component=uplink`.

| Level | Message | Attributes |
|---|---|---|
| Debug | `uplink discovery: record skipped` | `source` (`dns` or `mdns`), `instance` (the instance's name without its trailing dot), `reason` (see [The Records](#the-records)) |
| Debug | `uplink discovery: DNS query failed` | `server` (the servers asked, each `host:port`, comma-separated), `name` (with its trailing dot), `type` (`PTR`, `SRV` or `TXT`), `error` |
| Debug | `uplink discovery: resolver configuration not read` | `error` |
| Debug | `uplink discovery: mDNS port 5353 taken, asking from another port` | `error` |
| Debug | `uplink discovery: mDNS not used` | `interface`, `family` (`udp4` or `udp6`), `error`; `interface` is empty when no socket of the family opened, and both are empty when the interfaces could not be listed or the query could not be built |
| Info | `uplink discovery found uplink Nodes` | `dns` and `mdns` (the uplink Nodes returned from each source), `uplink_node_ids` (their node ids, sorted, comma-separated); at the first run and when the node ids differ from the run before |
| Info | `uplink discovery found no uplink Node` | `domains` and `interfaces` (the numbers of search domains read and of interfaces asked on); at the first run and when the run before found some |
| Warn | `discovered uplink Node contradicts a known one` | `uplink_node_id`, `discovered` (`dns` or `mdns`); once per discovery run for each such record |
| Warn | `uplink: mDNS responder cannot listen` | `error`; once until a later announcement binds |
| Debug | `uplink: mDNS responder family not used` | `family`, `error` |
| Info | `uplink: answering mDNS queries` | `port`, `fingerprint` |
| Info | `uplink: no longer answering mDNS queries` | none |

`plexd join` logs at Info, so only the Info and Warn lines show there. `plexd up` logs the Debug lines with `PLEXD_LOG_LEVEL=debug`, `--log-level debug` or `log_level: debug` in the configuration file, and while the [agent settings](../core/agent-settings.md#the-seven-settings) deliver `log_level: debug`, without a restart.

## Installing Through an Uplink Node

A machine that reaches the control plane only through an uplink Node can fetch through it with curl:

```sh
curl -p --proxy https://<uplink>:<port> --proxy-insecure \
  --proxy-pinnedpubkey sha256//<fingerprint> \
  --proxy-user <name>:<secret> <url>
```

- `-p` makes curl send `CONNECT` for an `http://` URL too.
- `--proxy-insecure` is required: the certificate is self-signed, so `--proxy-pinnedpubkey` alone fails with exit 60. The pin is what authenticates the listener.
- A refused `CONNECT` exits 56; `-w '%{http_connect}'` prints its status (`407`, `403`).
- curl 8.14.1 and 8.23.0 enforce the proxy pin: a wrong pin exits 90 before the `CONNECT`, so the credentials never leave the client. curl 8.5.0, the version of Ubuntu 24.04, ignores the proxy pin and sends the credentials to any listener (measured 2026-12-05). Use a curl that enforces the pin.

## Log Lines

All carry `component=uplink`.

| Level | Message | Attributes |
|---|---|---|
| Info | `uplink: listening` | `port`, `fingerprint` |
| Info | `uplink: listener stopped` | `port` |
| Warn | `uplink: listener cannot bind` | `port`, `error` |
| Info | `uplink: tunnel closed` | `source`, `destination`, `key` (the name, empty without), `bytes_up`, `bytes_down`, `duration`, `revoked=true` when an apply closed it |
| Info | `uplink: connection refused` | `source`, `reason`, `target` for `destination`, `error` for `dial`; at most one line per reason per 10 s, the next one with `suppressed=<n>` |
| Warn | `uplink: no source range is allowed by both the pull and uplink.allowed_sources` | `pull`, `local` |
| Info | `uplink: generated TLS key` | `path`, `fingerprint` |
| Warn | `uplink: TLS key file has unexpected permissions` | `path`, `mode` |
| Error | `uplink: TLS key unusable` | `path`, `error` |
| Warn | `uplink: invalid uplink block, keeping the role held` | `error` |
| Warn | `uplink: the control plane assigns the uplink role, but uplink.enabled is false` | `listen_port` |
| Warn | `uplink: access key not found` | `key_id`, and `uplink_node_id` for a key of the pull's `uplinks` list |
| Info | `uplink: access key fetch failed, retrying with the next pull` | `key_id`, `error`, and `uplink_node_id` for a key of the pull's `uplinks` list |
| Info | `uplink: control plane does not serve access keys` | |
| Warn | `uplink: access key envelope does not open` | `key_id`, and `uplink_node_id` for a key of the pull's `uplinks` list |
| Warn | `uplink: uplink Nodes not applied` | `error` |
| Info | `uplink: the uplink Node in use is no longer listed, kept while it works` | `uplink_node_id` |
| Warn | `uplink: stored uplink Nodes not restored` | `error` |
| Info | `uplink: uplink Nodes restored` | `entries`, `keys` |
| Info | `uplink status: reported` | `state`, `listen_port`, `fingerprint`, `addresses`, on a change of what is reported |
| Warn | `uplink: no address to report, reporting stopped` | `listen_port` |
| Info | `uplink status: control plane does not accept uplink status reports, retrying every interval` | |
| Info | `uplink status: control plane accepts uplink status reports` | |
| Warn | `uplink status: rejected, this node was removed` | `code` |
| Warn | `uplink status: send failed` | `error` |
| Info | `uplink status: reported stopped at shutdown` | |
| Warn | `uplink status: shutdown report failed` | `error` |
| Info | `uplink: answering mDNS queries` | `port`, `fingerprint` |
| Info | `uplink: no longer answering mDNS queries` | |
| Warn | `uplink: mDNS responder cannot listen` | `error`; once until a later announcement binds |
| Debug | `uplink: mDNS responder family not used` | `family`, `error` |

No line carries a secret or a `Proxy-Authorization` value. The client's path lines carry `component=api` and are listed in [Reaching the Control Plane Through Uplink Nodes](#reaching-the-control-plane-through-uplink-nodes). The discoverer's lines carry `component=discovery` and are listed with the responder's in [Discovery Log Lines](#discovery-log-lines).

## Wiring in plexd up

`plexd up` builds the server after the host firewall guard, from the `uplink` section, `data_dir`, `api.base_url`, `api.connect_timeout`, the client's `DialTunnel`, the mesh interface's name and the mesh IP, which it reads at every scan because it moves with a readdress. It registers the dispatch handler for every node, since the control plane may assign the role to any node, and starts the reporter as goroutine 17h, at `heartbeat.interval`. `SetInterval` re-paces it while it runs, and `plexd up` registers it with the fan-out that carries a delivered `heartbeat_interval` (see [Loops on the Heartbeat Interval](../core/heartbeat-service.md#loops-on-the-heartbeat-interval)). At shutdown it stops the server before it closes the guard, so the guard's sweep runs after the listener is gone. A stopped server serves no pull the reconciler still applies.

For the client side, `plexd up` hands the client the node's id with `SetNodeID` after registration and builds `uplink.NewRoutes` at step 4b, where it restores the stored list with `statestore.ReadUplinks` and `Restore`. It registers `RoutesDispatchHandler` beside the serving side's handler, passes `Routes.Stored` to the state store's observer, and runs the client's path probe as goroutine 17i.

For discovery, `plexd up` builds the discoverer at step 3, right after the client, with `buildUplinkDiscoverer(cfg, enabled, logger)` (`cmd/plexd/cmd/discovery.go`): `nil` unless `enabled` is set and `api.DiscoveryPossible()` reports true, and otherwise `dnssd.NewDiscoverer` with `wireguard.interface_name` as the mesh interface and the logger with `component=discovery`. It hands it to the client with `SetDiscoverer` before registration, so a first registration whose every path fails discovers too. `plexd up` and `plexd join` pass `api.discovery.enabled` as `enabled`, and `plexd join` builds its discoverer after it builds its client. When a delivered `discovery_enabled` changes the switch, the agent settings applier's `SetDiscovery` calls `SetDiscoverer(newUplinkDiscoverer(cfg, enabled, logger))`, which hands the client `nil` for `false`. For the answers, step 5d-2 passes the server the registered node id as `NodeID` and the announcer of `buildUplinkAnnouncer`: `nil` unless `uplink.enabled` is true and `uplink.announce` is not `false`, and otherwise `dnssd.NewResponder` with the mesh interface's name on the host and the `component=uplink` logger. Neither opens a socket when it is built. Both go through the variables `newUplinkDiscoverer` and `newUplinkAnnouncer`, which the package's `TestMain` replaces with functions that return `nil`, so no test of `cmd/plexd/cmd` asks the host's resolvers or sends mDNS on its links.

`NewServer` computes the `cp` hint of its own `api.base_url` with `dnssd.ControlPlaneHint` and fails with `uplink: control-plane hint: ...` for a URL without a host. The server calls the announcer with its own lock released: with the service of the running listener after each `Apply` and `RefreshAddresses` that changed it, and with `nil` once when the listener stops. A `nil` `Announcer` announces nothing.

```go
func NewServer(cfg ServerConfig) (*Server, error)
func (s *Server) Apply(serve *api.NodeStateUplinkServe, pullKeys map[string]string) error
func (s *Server) Stop()
func (s *Server) RefreshAddresses() []netip.Addr

func NewKeys(fetcher AccessKeyFetcher, nodeID string, nsk []byte, logger *slog.Logger) *Keys
func DispatchHandler(srv *Server, keys *Keys, consent bool, logger *slog.Logger) reconcile.DispatchHandler
func NewStatusReporter(interval time.Duration, nodeID string, client StatusClient, tracker *StatusTracker, srv *Server, logger *slog.Logger) *StatusReporter
func (r *StatusReporter) SetInterval(d time.Duration)

func NewRoutes(client PathClient, nodeID string, nsk []byte, logger *slog.Logger) *Routes
func RoutesDispatchHandler(r *Routes) reconcile.DispatchHandler
func (r *Routes) Restore(entries *[]api.NodeStateUplinkEntry, keys []SealedAccessKey)
func (r *Routes) Stored() (*[]api.NodeStateUplinkEntry, []SealedAccessKey)
func ValidateUplinks(entries []api.NodeStateUplinkEntry) error

func LoadOrGenerateKey(dataDir string, logger *slog.Logger) (*ecdsa.PrivateKey, error)
func Fingerprint(pub crypto.PublicKey) (string, error)

// ServerConfig holds NodeID string and Announcer Announcer among its fields.
type Announcer interface {
	Announce(svc *dnssd.Service) // nil stops announcing
}
```

`Apply` after `Stop` serves nothing and returns `ErrStopped`.

`internal/dnssd` holds both sides of discovery:

```go
const ServiceType = "_plexd-uplink._tcp"

type Service struct {
	NodeID       string
	Port         int
	Fingerprint  string // 44 characters, as the status report names it
	ControlPlane string // the cp hint
	Addresses    []netip.Addr
}

type Record struct {
	Source, Instance, NodeID string // Source is "dns" or "mdns"
	Addresses                []string
	Port, Priority, Weight   int
	Fingerprint              [32]byte
	ControlPlane             string
}

func ControlPlaneHint(baseURL string) (string, error)

func NewDiscoverer(cfg DiscovererConfig) *Discoverer // MeshInterface, Logger
func (d *Discoverer) Discover(ctx context.Context, controlPlane string) []api.UplinkRoute
func (d *Discoverer) BrowseMDNS(ctx context.Context) []Record

func NewResponder(cfg ResponderConfig) *Responder // MeshInterface, Logger
func (r *Responder) Announce(svc *Service)
```

`ControlPlaneHint` returns the `cp` form of a base URL and `dnssd: base_url "<url>" names no host` for a URL without a host, the empty string included. `Discover` implements `api.Discoverer`, holds no socket between runs and returns once both browses have ended. `BrowseMDNS` runs the mDNS browse alone, for the mock API. `Announce` keeps its own copy of the service, and `Announce(nil)` returns once the sockets are closed and their goroutines have ended.

## Tests

`internal/uplink` tests the configuration, the key and its fingerprint against an `openssl` vector, every admission step and refusal against a real listener, revocation, a port change, a failed bind, the access key fetches against a sealed envelope, the dispatch handler's table, and the reporter on a fake clock. `cmd/plexd/cmd` tests that `plexd up` hands the guard the port and `nil` after `serve: null`, and that a bad section stops it. Phase 21 of the [systemd E2E test](../development/systemd-e2e-test.md#_21-serving-as-an-uplink-node) runs the listener under the unit with curl as the client, finds it with the mock's mDNS browse, and finds nothing once `announce: false` is set.

The client side is tested in `internal/api` (`uplinkdial_test.go` dials through a `proxytest` stand-in in front of a TLS control plane: the pin, the key, the addresses in order, the bounds, and that no secret reaches an error or a log; `paths_test.go` covers the ranking, the walk, the probe and the four path lines), in `internal/uplink` (`routes_test.go`: the pull's list, the key fetches, the retained entry, `Stored` and `Restore`), in `internal/statestore` (the two stored members and `ReadUplinks`), and in `cmd/plexd/cmd` (the restore at step 4b, also after an interrupted restore, the store of a pull's list, and another node's file). Phase 22 of the [systemd E2E test](../development/systemd-e2e-test.md#_22-reaching-the-control-plane-through-uplink-nodes) runs the unit through two of the mock's uplink stand-ins: failover, return, restore and the retained entry; phase 24 joins through one.

Discovery is tested in `internal/dnssd`, whose `TestMain` replaces the reading of the host's resolvers, the listing of its interfaces and the opening of mDNS sockets with functions that fail, so no test reads this host's resolvers or joins a group on its links unless it installs a fake (`TestMain_KeepsTestsOffTheHost`). `record_test.go` covers the TXT rules, the skip reasons and `ControlPlaneHint`; `resolvers_other_test.go` reads fixture `resolv.conf` files, and `TestSystemResolvers_Windows` the runner's real configuration in the unprivileged Windows run. `unicast_test.go` browses a fake DNS server on 127.0.0.1 that answers over UDP and TCP: two instances, `NXDOMAIN` and an empty answer, a truncated reply, the next server after `SERVFAIL` and after silence, every server failing, a reply with another ID, the instance names, the skipped SRV records and the end at the context's deadline. `mdns_test.go` and `responder_test.go` run the browse and the responder over an in-memory socket: the eligible interfaces, the records from one and from three responses, the addresses, the source check, the port 0 fallback, a family that fails, the answers of `answer`, the arrival interface's addresses, the limit on multicast answers, the interfaces an answer goes out on, and the warning and the stop of the responder; `FuzzCollectResponse` and `FuzzAnswer` feed both parsers. `discoverer_test.go` covers the order, the bound of 16, the summary lines, both browses at once and a resolver configuration that cannot be read. On the real network stack, `TestMDNS_RealNetns` (`mdns_real_linux_test.go`) runs a responder and a browse in two network namespaces joined by a veth pair while a foreign socket holds port 5353, and `TestMDNS_RealHost` (`mdns_real_test.go`) runs them on the links of a macOS or Windows runner while mDNSResponder or the DNS Client holds it; both run only in their CI steps (see [CI Workflow](../development/ci-workflow.md)).

`internal/api` tests the discovery step in `paths_test.go` with a fake discoverer and `proxytest` stand-ins: the route's own error when nothing is found, one run per interval and for concurrent requests, the bound, the cases that never discover, the walk that discovers after every known route failed, the ranking after the local and pull routes, the key of a known fingerprint, no key for an unknown one, the contradiction, the node's own id, and the return to the direct route; `config_test.go` covers `api.discovery`. `internal/uplink` tests `uplink.announce` and, with a recording announcer, every announcement of the server. `cmd/plexd/cmd` tests both builders (`TestBuildUplinkDiscoverer`, `TestBuildUplinkAnnouncer`), a `plexd join` that registers through a discovered uplink Node (`TestJoinCommand_JoinsThroughADiscoveredUplink`), and a `plexd up` that announces its listener and stops at shutdown (`TestRunUp_AnnouncesTheUplinkListener`). Phase 23 of the [systemd E2E test](../development/systemd-e2e-test.md#_23-discovering-uplink-nodes) runs the unit against the mock's DNS stub, which publishes the records, and an mDNS stand-in.
