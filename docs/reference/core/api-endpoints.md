---
title: Control Plane API Endpoints
---

# Control Plane API Endpoints

plexd requires the following API endpoints on the control plane. All endpoints use the `/v1` prefix and HTTPS. Authentication uses the NSK bearer envelope, which plexd builds from the node ID and the NSK that registration returns (see [BearerToken](registration.md#bearertoken)), unless noted otherwise. Request and response bodies are JSON (`Content-Type: application/json`) unless noted otherwise.

## Endpoint Summary

| # | Method | Path | Purpose |
|---|---|---|---|
| 1 | `POST` | `/v1/register` | Node registration |
| 2 | `GET` | `/v1/nodes/{node_id}/events` | SSE event stream |
| 3 | `POST` | `/v1/nodes/{node_id}/heartbeat` | Heartbeat |
| 4 | `POST` | `/v1/keys/rotate` | Key rotation |
| 5 | `PUT` | `/v1/nodes/{node_id}/capabilities` | Capability update |
| 6 | `PUT` | `/v1/nodes/{node_id}/endpoint` | NAT endpoint reporting |
| 7 | `GET` | `/v1/nodes/{node_id}/state` | State snapshot pull (reconciliation) |
| 8 | `GET` | `/v1/nodes/{node_id}/secrets/{key}` | Secret envelope fetch (NSK-encrypted octet-stream) |
| 9 | `PUT` | `/v1/nodes/{node_id}/state/reports/{key}` | Per-key state report upsert |
| 10 | `DELETE` | `/v1/nodes/{node_id}/state/reports/{key}` | Per-key state report delete |
| 11 | `POST` | `/v1/nodes/{node_id}/executions/{execution_id}` | Action execution callback |
| 12 | `POST` | `/v1/nodes/{node_id}/sessions/{session_id}` | Session activity record |
| 13 | `POST` | `/v1/nodes/{node_id}/metrics` | Metrics batch |
| 14 | `POST` | `/v1/nodes/{node_id}/logs` | Log batch |
| 15 | `POST` | `/v1/nodes/{node_id}/audit` | Audit batch |
| 16 | `POST` | `/v1/nodes/{node_id}/handshakes` | Per-peer WireGuard handshake report |
| 17 | `GET` | `/v1/nodes/{node_id}/peers/{peer_node_id}/psk` | Pairwise edge PSK (NSK-encrypted octet-stream) |
| 18 | `PUT` | `/v1/nodes/{node_id}/endpoint-candidates` | Local endpoint candidate reporting |
| 19 | `GET` | `/v1/nodes/{node_id}/sessions/{session_id}/connections/{connection_id}` | Connection of an ssh or desktop session (WebSocket upgrade) |
| 20 | `PUT` | `/v1/nodes/{node_id}/relay-status` | Relay status report (bridges) |
| 21 | `GET` | `/v1/nodes/{node_id}/hooks/{name}/versions/{version}` | Published hook version fetch (signed envelope and script) |
| 22 | `PUT` | `/v1/nodes/{node_id}/policy-status` | Policy status report |
| 23 | `PUT` | `/v1/nodes/{node_id}/ingress-status` | Ingress status report, with the state of each ingress rule (bridges) |
| 24 | `PUT` | `/v1/nodes/{node_id}/site-to-site-status` | Site-to-site status report, with the state of each site-to-site tunnel (bridges) |
| 25 | `PUT` | `/v1/nodes/{node_id}/uplink-status` | Uplink status report (nodes the pull assigns the uplink role) |
| 26 | `GET` | `/v1/nodes/{node_id}/uplinks/{uplink_node_id}/access-keys/{key_id}` | Uplink access key (NSK-encrypted octet-stream) |
| 27 | `PUT` | `/v1/nodes/{node_id}/agent-settings-status` | Agent settings report, with the state of each setting key |
| 28 | `GET` | `/v1/nodes/{node_id}/proxy-passwords/{password_id}` | Password of a delivered proxy (NSK-encrypted octet-stream) |
| 29 | `PUT` | `/v1/nodes/{node_id}/desktop-status` | Desktop status report: whether the node serves `desktop` sessions, and in which modes |
| 30 | `PUT` | `/v1/nodes/{node_id}/desktop-relay-status` | Desktop relay status report: whether the bridge serves the desktop relay over UDP and, while its pull names a relay host, over TLS (bridges) |
| 31 | `GET` | `/v1/nodes/{node_id}/sessions/{session_id}/desktop-relays` | Relay offer of a desktop session: the bridges whose relay may carry the stream, each with its TURN URLs and credential |
| 32 | `PUT` | `/v1/nodes/{node_id}/time-server-status` | Time server status report: whether the node answers the time queries of other machines (nodes the pull marks as time servers) |

## Registration & Identity

### POST /v1/register

Unauthenticated (`security: []`): the bootstrap token travels in the
request body, not an `Authorization` header. plexd sends no `Authorization`
header for this call.

**Request body:**

```json
{
  "project_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0",
  "resource_handle": "edge-router-01",
  "bootstrap_token": "psb_prod_aebagbafaydqqbrhibbsa3kqaq_node_xxxxxxxxxxxxxxxxxxxxxxxxxx",
  "nonce": "f3f8c0b8-7a0a-8a0a-a0a0-a0a0a0a0a0a0",
  "public_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
}
```

`requested_resource_id` may be added as an optional field. `hostname`,
`metadata`, and `capabilities` are no longer sent — capabilities are published
after registration via `PUT /v1/nodes/{node_id}/capabilities`.

**Response** (`201 Created`):

```json
{
  "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3",
  "mesh_ip": "100.64.0.1",
  "signing_public_key": "PUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=",
  "signing_key_id": "did:web:plexsphere.com#key-2026-04",
  "nsk": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
  "peer_snapshot": [],
  "domain_mesh_cidr": "100.64.0.0/10",
  "pull_signed": true
}
```

Each `peer_snapshot` entry is a narrow `RegisterPeer` (`node_id`, `mesh_ip`,
`public_key`, optional `fallback_endpoint`) — no `psk`, `allowed_ips`, or
`endpoint`.

`pull_signed` is `true` when the control plane signs every state pull, and
`false` when it runs without a Signing Service and signs none. A control plane
that predates the signature leaves it out, which plexd reads as `false`. plexd
logs the value as `pull_signed` on the `registration successful` line and keeps
a `true` as `pull_signature_required` in `identity.json`. With `true` it refuses
every state pull without a valid signature from its first pull on (see
[Signed pull](#signed-pull)).

**Errors** are RFC 9457 `application/problem+json` bodies (`type`, `title`,
`status`, `detail`, `instance`, an optional `correlation_id`, and an optional
machine-readable `code`). Every error response also carries the id on the
`X-Correlation-Id` response header; plexd reads the body member first and falls
back to the header, and reads neither from a response that is not
`application/problem+json`. plexd classifies each failure on the HTTP status and
`code`; unknown codes are tolerated. plexd carries the id it read into the error
string of the failed call, so an operator can quote it against the control-plane
log. No error answer counts as a **redemption** of the bootstrap token.

| Status | Problem `code`(s) | Meaning | plexd behavior |
|---|---|---|---|
| `201 Created` | — | Registration successful | — |
| `400 Bad Request` | `public_key_invalid` (or none) | Malformed public key, or an undecodable body | Stop |
| `401 Unauthorized` | — | Bootstrap token rejected | Stop |
| `403 Forbidden` | `kind_mismatch`, `project_mismatch`, `token_consumed`, `token_expired`, `token_revoked`, `nonce_collision` | Terminal denial: wrong token kind or project, token that reached its redemption limit, expired/revoked token, or replayed nonce | Stop |
| `404 Not Found` | `resource_not_found` | Resource handle could not be resolved | Stop |
| `409 Conflict` | — | Conflicting registration | Stop |
| `422 Unprocessable Entity` | — | Request invariant violation (empty/oversized field, non-UUID `project_id`) | Stop |
| `429 Too Many Requests` | `token_rate_limited` | The rate limit of the token's BootstrapToken policy refused this redemption; the token is valid and the refusal did not count as a redemption | Wait `Retry-After` with no time limit, then send the same request again (see [Rate-limited bootstrap token](registration.md#rate-limited-bootstrap-token)) |
| `429 Too Many Requests` | any other, or none | Rate limited, for example by the per-IP limiter's `rate_limited` before any token is looked up | Retry within `max_retry_duration`, honoring `Retry-After` |
| `503 Service Unavailable` | `pool_exhausted`, `subrange_exhausted`, `allocator_contention` | Address allocation temporarily unavailable | Retry with backoff |
| `500 Internal Server Error` | — | Server error | Retry with backoff |

## SSE Event Stream

### GET /v1/nodes/{node_id}/events

Long-lived SSE connection. Supports `Last-Event-ID` header for replay after reconnection. Each event is a signed envelope.

**Event types:**

| Event Type | Payload Summary |
|---|---|
| `peer_registered` | Opaque; triggers a reconcile. The new peer rides the state pull's `peers` block |
| `peer_deregistered` | Opaque; triggers a reconcile. The peer leaving the `peers` block is what removes it |
| `peer_psk_assigned` | Opaque; triggers a reconcile. The edge PSK itself comes from [`GET /v1/nodes/{node_id}/peers/{peer_node_id}/psk`](#edge-psk) |
| `peer_key_rotated` | Opaque; triggers a reconcile. The new key rides the `public_key` member of the `peers` block, and the change makes plexd fetch the edge PSK again |
| `peer_endpoint_changed` | Opaque; triggers a reconcile. The endpoint itself rides the `endpoint` member of the state pull's `peers` block |
| `policy_updated` | Full policy ruleset (L3/L4 rules scoped to mesh IPs) |
| `action_request` | Opaque; triggers a reconcile — the dispatch itself rides the `executions` block of the state pull |
| `session_setup` | Opaque; triggers a reconcile — the session itself rides the `sessions` block of the state pull |
| `session_revoked` | The revoked session's `session_id`, `jti` (equal to `session_id`), `revoked_at`, and `revoke_reason`. plexd closes the named session when it is live, reports the `terminated_by` its `revoke_reason` maps to, then triggers a reconcile. A payload that does not decode, or whose `session_id` is empty or differs from its `jti`, closes nothing and only triggers the reconcile. The session leaving the `sessions` block stays the teardown for a revocation whose event never arrives |
| `session_connect` | The ssh or desktop session a client attached to (`session_id`), the one-time `connection_id` of the connection the node is asked to open for it, and `expires_at`, after which the control plane no longer accepts that connection; `event_id` and `occurred_at` ride along and plexd ignores them. plexd opens the connection with [`GET /v1/nodes/{node_id}/sessions/{session_id}/connections/{connection_id}`](#get-v1-nodes-node-id-sessions-session-id-connections-connection-id) when the session is live, and also to decline the attach of a desktop session the node opted out of; it triggers no reconcile. A payload that does not decode, or whose `session_id` or `connection_id` is empty, opens nothing |
| `rotate_keys` | Key rotation trigger |
| `signing_key_rotated` | New signing key (`key_id`, `public_key`), `previous_key_id`, `transition_expires`. The state pull's `signing_key` block also carries the key (see [`GET /v1/nodes/{node_id}/state`](#get-v1-nodes-node-id-state)) |
| `node_state_updated` | Updated metadata and data entries |
| `node_secrets_updated` | The node's full secret inventory (names and versions, never values). Opaque; triggers a reconcile, because the inventory rides the state pull's `secrets` block (see [`GET /v1/nodes/{node_id}/state`](#get-v1-nodes-node-id-state)) |

| Response | Meaning |
|---|---|
| `200 OK` | SSE stream established (text/event-stream) |
| `401 Unauthorized` | Invalid node identity |
| `404 Not Found` | Unknown node ID |

## Heartbeat

### POST /v1/nodes/{node_id}/heartbeat

Sent at `heartbeat.interval` (default 30s), or at the `heartbeat_interval_seconds` the [agent settings](agent-settings.md#the-settings) deliver in its place.

**Request body:**

```json
{
  "client_now": "2026-07-19T19:32:35Z",
  "binary_checksum": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "binary_version": "1.2.3",
  "nat_summary": { "endpoint": "203.0.113.7:51820", "nat_type": "full_cone" },
  "features": ["mesh_readdress", "area_routes", "desktop_relay", "user_access_policy", "area_forwarding"],
  "forwarding_blocked": [
    {
      "path": "area_transit",
      "in": "plexd0",
      "out": "plexd0",
      "backend": "nftables",
      "table": "ip filter",
      "chain": "FORWARD",
      "reason": "opening_disabled"
    }
  ],
  "platform": {
    "os": "linux",
    "arch": "amd64",
    "kernel": "6.8.0-147-generic",
    "distribution": "Ubuntu 24.04.1 LTS"
  },
  "control_plane_path": { "kind": "direct" }
}
```

- `client_now` — RFC 3339 UTC timestamp, stamped fresh per request. The server rejects a skew greater than 60s in either direction.
- `binary_checksum` — SHA-256 of the running binary, computed once at startup. Accepted as 64-char lowercase hex or 44-char standard base64 of 32 bytes.
- `binary_version` — build version (`dev` when unset); never empty.
- `nat_summary` — **always** a JSON object: `{}` before NAT discovery has produced a result, otherwise `{ "endpoint": <public endpoint>, "nat_type": <wire enum> }`. A `null` value is rejected.
- `features`: the features the node declares, absent when it declares none. plexd declares `mesh_readdress` when the WireGuard interface came up and can replace its address in place, and the control plane moves a node to another mesh address only while its latest heartbeat declared it (see [Mesh address changes](../networking/wireguard.md#mesh-address-changes)). It declares `area_routes` when the WireGuard interface came up with an IPv4 mesh IP and a route controller, so it can keep the prefixes of an Area route on one peer and route those outside the mesh through the mesh interface, and `area_forwarding` on Linux when it declares `area_routes`, `wireguard.area_forwarding` is not `false`, and the forwarding switch of the mesh interface can be written or already reads `1`. The control plane shapes a node's peers by its Area only while its latest heartbeat declared `area_routes`, and counts a marked border Node active only while it also declared `area_forwarding` (see [Declaring the features](../networking/wireguard.md#declaring-the-features)). macOS and Windows declare `area_routes` and never `area_forwarding`. plexd declares `desktop_relay` on Linux on amd64 and arm64 when `tunnel.enabled` and `tunnel.desktop_sessions_enabled` allow desktop sessions and the WireGuard interface came up, so the relayed path has a mesh address to gather on; it lists it after `area_routes` and before `area_forwarding`. In a Domain whose `desktop_direct_path_disabled` setting is on, the control plane issues a `desktop` session only on a node whose latest heartbeat declared `desktop_relay`, and answers the request for one on any other node with `409 desktop_relay_not_served` (see [the relay offer](#get-v1-nodes-node-id-sessions-session-id-desktop-relays)). plexd declares `user_access_policy`, between `desktop_relay` and `area_forwarding`, on a bridge that serves user access with `policy.enabled` on, and the control plane opens the destinations of a Policy whose source is a user access provider or a device only while the bridge's latest heartbeat declared it (see [Request Payload](heartbeat-service.md#request-payload)). The list is fixed for the run, except `area_forwarding`, which plexd checks again for every heartbeat, so a switch it cannot write withdraws the feature from the next heartbeat once it reads `0`. No plexd release through v0.39.0 sends the member, and a control plane that predates it refuses every heartbeat that carries it with `400 malformed_heartbeat_request`; plexd has no fallback, so the control plane is upgraded first (see [Upgrade order](heartbeat-service.md#upgrade-order)).
- `forwarding_blocked`: each direction of a path the node forwards that a forward chain outside plexd drops and plexd did not open, absent while nothing is blocked (`omitempty`). Only Linux sends it, from the last check of the [host firewall guard](../networking/host-firewall.md); macOS and Windows never do. An entry names the first blocker plexd did not open, with these members:
  - `path`: `area_transit`, `bridge_access`, `user_access` or `site_to_site`.
  - `id`: the provider ID of a `user_access` path and the tunnel ID of a `site_to_site` path, absent for the other two.
  - `in` and `out`: the interface the packet arrives on and the one it leaves through.
  - `backend`: `nftables` or `iptables_legacy`.
  - `table`: `<family> <name>` as nft prints it, such as `ip filter`, for `nftables`, and `filter` for `iptables_legacy`.
  - `chain`: the base chain whose verdict drops the direction, such as `FORWARD`.
  - `reason`: `policy_disabled`, `opening_disabled`, `legacy_backend` or `open_failed` (see [Reasons](../networking/host-firewall.md#reasons)).

  The entries are sorted by `path`, `id`, `in` and `out`, at most 1,027 (`api.MaxForwardingBlocked`). No plexd release through v0.43.0 sends the member, and a control plane that predates [plexsphere/plexsphere#1228](https://github.com/plexsphere/plexsphere/issues/1228) refuses every heartbeat that carries it with `400 malformed_heartbeat_request`; plexd has no fallback, so the control plane is upgraded first (see [Upgrade order](heartbeat-service.md#upgrade-order)).
- `platform`: the platform the node runs on. `plexd up` reads it once per run and sends it on every heartbeat. `os` and `arch` are the `GOOS` and `GOARCH` of the running binary. `kernel` is the kernel release: what `uname -r` prints on Linux, Darwin's release on macOS (`25.1.0`), and `major.minor.build` from `RtlGetVersion` on Windows (`10.0.26100`). `distribution` is the operating system's name: the `PRETTY_NAME` of `/etc/os-release` on Linux, `macOS` and `kern.osproductversion` on macOS (`macOS 26.1`), and `ProductName` and `DisplayVersion` from the registry on Windows (`Windows Server 2025 Datacenter 24H2`). A containerized plexd reads its own image's `/etc/os-release`, so a Kubernetes or Docker node reports `Distroless` beside the host's kernel release. plexd holds both values to the control plane's rules before it sends them: it leaves off a kernel release that is not 1 to 64 bytes of UTF-8 without a rune below U+0020 or U+007F, and never cuts one; it leaves off a distribution that is not UTF-8 without such a rune, and cuts a longer one at the last whole UTF-8 character within 128 bytes. An empty, missing or refused value leaves its key off, and the heartbeat still goes out (see [Request Payload](heartbeat-service.md#request-payload)). No plexd release through v0.44.0 sends it, and a control plane that predates [plexsphere/plexsphere#1283](https://github.com/plexsphere/plexsphere/pull/1283) refuses every heartbeat that carries it with `400 malformed_heartbeat_request`; plexd has no fallback, so the control plane is upgraded first (see [Upgrade order](heartbeat-service.md#upgrade-order)).
- `control_plane_path`: the path the node reaches the control plane on, which `plexd up` reads from the client for every heartbeat. It is the path of the route the client uses when the heartbeat is sent: `direct`, `proxy` when that route is the HTTP proxy (`api.proxy_url`, `--api-proxy` or `PLEXD_API_PROXY`, or the `proxy` the [agent settings](agent-settings.md#applying) deliver in their place), or `uplink` with the uplink Node's `uplink_node_id` when plexd reaches the control plane through an uplink Node (see [Paths to the Control Plane](control-plane-client.md#paths-to-the-control-plane)). The member never names the proxy or an address: no URL, host or credentials reach the heartbeat, and `uplink_node_id` is never the node's own id. No plexd release through v0.44.0 sends it, and a control plane that predates [plexsphere/plexsphere#1283](https://github.com/plexsphere/plexsphere/pull/1283) refuses every heartbeat that carries it with `400 malformed_heartbeat_request`; plexd has no fallback, so the control plane is upgraded first (see [Upgrade order](heartbeat-service.md#upgrade-order)).

**Response** (`200 OK`):

```json
{
  "accepted_at": "2026-07-19T19:32:35Z",
  "reconcile": false,
  "rotate_keys": false
}
```

`accepted_at` is the server receive time; the agent logs it next to the local send time to estimate clock skew. `reconcile` triggers an immediate reconciliation; `rotate_keys` also triggers a reconcile.

**Errors** are RFC 9457 `application/problem+json` bodies with a machine-readable `code`:

| Status | Problem `code` | Meaning |
|---|---|---|
| `200 OK` | — | Heartbeat acknowledged |
| `400 Bad Request` | `malformed_heartbeat_request` | Strict-decode failure, or `nat_summary` absent, `null`, or not an object. A control plane that predates `features`, `forwarding_blocked`, `platform` or `control_plane_path` answers it for every heartbeat that carries the member, and plexd logs `agent: heartbeat: rejected as malformed, a control plane that predates the features, forwarding_blocked, platform or control_plane_path member refuses it; upgrade the control plane` (see [A Control Plane That Predates a Heartbeat Member](heartbeat-service.md#a-control-plane-that-predates-a-heartbeat-member)) |
| `400 Bad Request` | `invalid_features` | `features` holds more than 16 names, or a name that does not match `^[a-z][a-z0-9_]{0,31}$` |
| `400 Bad Request` | `invalid_platform` | `platform.os` or `platform.arch` does not match `^[a-z0-9][a-z0-9_]{0,31}$`, `kernel` is longer than 64 bytes or `distribution` longer than 128 bytes, or either is not UTF-8 or holds a rune below U+0020 or U+007F. An empty string means absent. The whole heartbeat is refused, and the node then reads `stale`. plexd checks its values first, so it does not send one the control plane refuses |
| `400 Bad Request` | `invalid_control_plane_path` | `control_plane_path.kind` does not match `^[a-z][a-z0-9_]{0,31}$`, `uplink_node_id` is set for another kind than `uplink`, or for `uplink` it is missing, is not a UUID of 36 characters, or is the Node's own id. The whole heartbeat is refused, and the node then reads `stale`. The control plane checks `features`, `forwarding_blocked`, `platform` and `control_plane_path` in this order, so a body that breaks several answers the code of the first |
| `400 Bad Request` | `clock_skew` | `client_now` more than 60s from server time |
| `400 Bad Request` | `binary_checksum_empty` | `binary_checksum` missing or not a valid SHA-256 encoding |
| `400 Bad Request` | `binary_version_empty` | `binary_version` missing |
| `401 Unauthorized` | `unauthorized`, `nsk_invalid`, `nsk_revoked` | NSK bearer credential missing, invalid, or revoked. Three refused heartbeats with no accepted one between them park the agent (see [Credential Park](heartbeat-service.md#credential-park)) |

## Key Management

### POST /v1/keys/rotate

Called after a `rotate_keys` signal — the heartbeat `rotate_keys` flag or a
`rotate_keys` SSE event — to complete a pending mesh-key rotation. The request
carries no node id; the server identifies the rotating node from its NSK bearer
credential. The node stages a fresh keypair before submitting its public key.

**Request body:**

```json
{
  "new_public_key": "base64-encoded-curve25519-public-key"
}
```

**Response** (`200 OK`) is a rotation receipt — never a peer list. The propagated
peer changes arrive via the next state pull. Once the rotation completes, plexd
fetches every edge PSK again from
[`GET /v1/nodes/{node_id}/peers/{peer_node_id}/psk`](#edge-psk).

```json
{
  "rotation_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1",
  "kid": "did:web:plexsphere.com#psk-2026-04",
  "wrap_key_version": 3
}
```

**Errors** are RFC 9457 `application/problem+json` bodies with a machine-readable `code`:

| Status | Problem `code` | Meaning |
|---|---|---|
| `200 OK` | — | Rotation completed; an idempotent retry of a completed rotation replays the prior receipt |
| `400 Bad Request` | `malformed_keys_rotate_request` | Body is unreadable or fails strict decoding |
| `401 Unauthorized` | `unauthorized`, `nsk_invalid`, `nsk_revoked` | NSK bearer credential missing, invalid, or revoked |
| `403 Forbidden` | — | ReBAC denial |
| `404 Not Found` | `keys_rotate_peer_not_found` | Rotating node is not a known peer |
| `409 Conflict` | `keys_rotate_no_pending_rotation` | No rotation is pending for this node |
| `413 Payload Too Large` | `keys_rotate_body_too_large` | Body exceeds 4 KiB |
| `422 Unprocessable Entity` | `keys_rotate_public_key_invalid` | `new_public_key` is not 32 bytes or is all-zero |
| `422 Unprocessable Entity` | `keys_rotate_public_key_unchanged` | `new_public_key` is byte-identical to the node's current key |
| `500 Internal Server Error` | — | Rotation transaction rolled back |

## Capabilities

### PUT /v1/nodes/{node_id}/capabilities

plexd sends its capability manifest at boot, after registration and its first
hook scan. It sends the manifest again when a script hook is added, changed, or
removed, when a hook's sidecar is edited or removed, when a pass of the rollout
installer changes the rolled-out hooks or the rollout errors, and when the
PlexdHook resources in its namespace change, within seconds of the change. A
send that matches the manifest last accepted is skipped. There is no periodic
re-send of a manifest the control plane holds, because every accepted PUT that
carries a drifted hook raises another integrity alert. The one timed send is the hourly
attempt after a refusal of the hook metadata, described below. See
[Capability Announcement](../actions/remote-actions-hooks.md#capability-announcement).

Each PUT is a snapshot: the control plane replaces its stored row with the body.
An absent `declared_hooks`, `plexd_hooks` or `hook_rollout_errors` key therefore
means none, never "unchanged".

**Request body** (`CapabilityManifestRequest`):

```json
{
  "binary_version": "v1.4.2",
  "binary_checksum": "XohImNooBHFR0OVvjcYpJ3NgPQ1qq73WKhHvch0VQtg=",
  "ssh_host_key_fingerprint": "SHA256:6QGz1Q4iE2zG5p2N3oRZb8ZsT4nKqJgY3oZmP8eFvWk=",
  "declared_hooks": [
    {
      "name": "post-install",
      "checksum": "XohImNooBHFR0OVvjcYpJ3NgPQ1qq73WKhHvch0VQtg=",
      "description": "Run after a package install",
      "parameters": [
        { "name": "package", "type": "string", "required": true, "description": "Package that was installed" }
      ],
      "timeout_seconds": 300,
      "sandbox_level": "none"
    },
    {
      "name": "backup-db",
      "checksum": "REA9yHQRkMbFu76wJTDLSMvpMnUd9WeDatQzSknU1Qg=",
      "sandbox_level": "none",
      "source": "rollout",
      "version": 2
    }
  ],
  "plexd_hooks": [
    {
      "name": "nightly-backup",
      "image_digest": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "parameters": { "retention": "7d" },
      "sandbox": true
    }
  ],
  "builtin_actions": [
    {
      "name": "service.upgrade",
      "description": "Upgrade plexd to a specified version",
      "parameters": [
        { "name": "version", "type": "string", "required": true, "description": "Target version" },
        { "name": "checksum", "type": "string", "required": true, "description": "Expected SHA-256 checksum" }
      ]
    }
  ],
  "hook_rollout_errors": [
    { "name": "rotate-logs", "version": 1, "code": "collision", "detail": "hooks_dir holds a hook of this name" }
  ]
}
```

| Field | Required | Description |
|---|---|---|
| `binary_version` | Yes | Agent version, non-empty after trimming |
| `binary_checksum` | Yes | SHA-256 of the running binary: 32 bytes, standard-padded base64 |
| `ssh_host_key_fingerprint` | No | `SHA256:<base64>` host-key fingerprint |
| `declared_hooks` | No | Script hooks from the hooks directory and the rolled-out hooks plexd installed, each a name, a 32-byte base64 payload digest, and what its sidecar declares; at most 128, unique names. The digest is the one the hook watcher last computed, which can differ from the executor's pin after an edit. A rolled-out hook's entry also carries `source` and `version` |
| `plexd_hooks` | No | `PlexdHook` resources in the ServiceAccount's namespace; at most 128, unique names. Absent outside Kubernetes, and absent from the first manifest when the boot list failed |
| `builtin_actions` | No | The builtin actions the agent implements, sorted by name; at most 128 actions, at most 64 parameters each |
| `hook_rollout_errors` | No | The published hook versions the last pull listed that plexd could not install, sorted by name; at most 64. Absent when there are none |

A `declared_hooks` entry carries `name` and `checksum`, and optionally what the
hook's sidecar declares: `description` (at most 4096 characters), `parameters`
(at most 64, each shaped like a `builtin_actions` parameter, with a `name` that is
non-empty after trimming and unique within the hook, and `name`, `type`, `default`
and `description` at most 4096 characters each), `timeout_seconds` (0 to 86400;
0 or absent means none declared) and `sandbox_level` (at most 64 characters,
free-form). Characters are Unicode code points, and a NUL in any of these strings
is refused. These fields describe the hook: they gate nothing at the control plane
and sit outside its digest. plexd applies the sidecar's `timeout` and `sandbox`,
which they report as `timeout_seconds` and `sandbox_level`, when it runs the hook.
A sidecar's content is readable by everyone who holds `read` at the
control plane, so it must hold no secret.

A hook plexd installed from a published version adds two members to its entry:
`source`, always `rollout`, and `version`, the version installed, 1 to
2147483647. The control plane then takes that version's published checksum as
the hook's baseline instead of the first digest the node reported. A hand-placed
hook's entry carries neither member; the contract reads an absent `source` as
`local`. A `hook_rollout_errors` entry carries the `name` and `version` the pull
listed, a `code` matching `^[a-z0-9_]{1,64}$` (plexd sends `collision`,
`verification_failed`, `fetch_failed` or `install_failed`), and an optional
`detail` of at most 1024 code points with no NUL. See
[Rolled-out Hooks](../actions/remote-actions-hooks.md#error-codes).

A `plexd_hooks` entry carries `name`, `image_digest` in canonical
`sha256:<64 lowercase hex>` form, and optionally `parameters` (a string map),
`timeout_seconds` (non-negative) and `sandbox`. plexd never sets
`timeout_seconds`, because the PlexdHook CRD has no timeout field. A
`builtin_actions` entry carries `name`, `description` and `parameters`; each
parameter carries `name`, `type`, `required`, `default` and `description`, in
the order the action registered them. An empty inventory is omitted, never sent
as `null` or `[]`.

The control plane refuses a manifest whole, binary version and checksum
included, so plexd sends only entries it knows are valid. A PlexdHook whose image
is not pinned by a digest is left out with a warning; see
[PlexdHook CRD](../actions/plexdhook-crd.md#capability-manifest-reporting). Past
128 hooks of either kind, plexd keeps the first 128 by name and logs how many it
dropped. A sidecar field past its limit is left off with a warning, and the hook
stays; see
[Sidecar Metadata Format](../actions/remote-actions-hooks.md#sidecar-metadata-format).

**Responses.** The contract answers `200 OK` with a `CapabilityManifestResponse`
(`accepted_at`, `fields_changed`, `host_key_changed`); plexd does not read the
body. Errors are RFC 9457 `application/problem+json` bodies with a
machine-readable `code`. A structural failure is a `400`; an advertised inventory
entry that breaks an invariant is a `422`:

| Status | Problem `code` | Meaning |
|---|---|---|
| `400 Bad Request` | `malformed_capabilities_request` | Body is not valid JSON or carries an unknown field |
| `400 Bad Request` | `binary_version_empty` | `binary_version` is missing or blank |
| `400 Bad Request` | `binary_checksum_invalid` | `binary_checksum` does not decode to 32 bytes |
| `400 Bad Request` | `ssh_host_key_fingerprint_invalid` | The fingerprint is set but not `SHA256:<base64>` |
| `400 Bad Request` | `declared_hook_invalid` | A declared hook has an empty name or a checksum that is not 32 bytes, its metadata breaks a limit, its `source` is neither `local` nor `rollout`, or its `version` is missing on a `rollout` entry, set on any other, or outside 1 to 2147483647 |
| `400 Bad Request` | `declared_hook_duplicate` | Two declared hooks share a name |
| `400 Bad Request` | `declared_hooks_too_many` | More than 128 declared hooks, or one hook with more than 64 parameters |
| `400 Bad Request` | `hook_rollout_errors_too_many` | More than 64 `hook_rollout_errors` entries |
| `400 Bad Request` | `hook_rollout_error_invalid` | A `hook_rollout_errors` entry breaks a limit |
| `401 Unauthorized` | `unauthorized`, `nsk_invalid`, `nsk_revoked` | NSK bearer credential missing, invalid, or revoked |
| `403 Forbidden` | `node_id_mismatch` | The NSK belongs to a different node than the path |
| `404 Not Found` | `capabilities_node_not_found` | No node row for the path |
| `413 Payload Too Large` | `capabilities_body_too_large` | Body exceeds 1 MiB, or 32 KiB on a control plane that predates hook metadata |
| `422 Unprocessable Entity` | `plexd_hook_invalid` | A `plexd_hooks` entry has an empty name, a non-canonical `image_digest`, or a negative `timeout_seconds` |
| `422 Unprocessable Entity` | `plexd_hook_duplicate` | Two `plexd_hooks` entries share a name |
| `422 Unprocessable Entity` | `plexd_hooks_too_many` | More than 128 `plexd_hooks` entries |
| `422 Unprocessable Entity` | `builtin_action_invalid` | An action has an empty name, or a parameter with an empty or repeated name |
| `422 Unprocessable Entity` | `builtin_action_duplicate` | Two actions share a name |
| `422 Unprocessable Entity` | `builtin_actions_too_many` | More than 128 actions, or one action with more than 64 parameters |
| `500 Internal Server Error` | `internal` | Server error |
| `501 Not Implemented` | `capabilities_not_provisioned` | The control plane has not wired its capability store yet |

plexd logs a failed report as a warning and retries it until one is accepted. The
delay starts at 5 seconds and doubles up to 5 minutes, with 25% jitter, and a
`429`'s longer `Retry-After`, in seconds, wins. A refusal is retried too: a refused PUT stores nothing
and raises nothing, and an upgraded control plane then clears the refusal with no
agent restart. plexd never drops the inventories to get a refused manifest
through. See [Retries](../actions/remote-actions-hooks.md#retries).

The one exception is hook metadata, which includes a rolled-out hook's `source`
and `version` and the `hook_rollout_errors` list. A manifest that carries it and
draws a `413`, or a `400` with `malformed_capabilities_request`,
`declared_hook_invalid`, `declared_hooks_too_many`,
`hook_rollout_errors_too_many`, or `hook_rollout_error_invalid`, takes no
backoff: it goes out again at once in a short form, each `declared_hooks` entry
holding `name` and `checksum` alone, with no `hook_rollout_errors`. A control
plane that predates the metadata answers that `400 malformed_capabilities_request`
for the unknown keys. plexd tries the wide form again when the built content
changes and otherwise about hourly, 45 to 75 minutes with jitter, and each hourly
attempt that is refused leaves one audit row at the control plane. See
[When Hook Metadata Is Refused](../actions/remote-actions-hooks.md#when-hook-metadata-is-refused).

## NAT Endpoint Discovery

### PUT /v1/nodes/{node_id}/endpoint

Called after STUN discovery, then on a deadline derived from the response (see below). The response carries no peer endpoints. Each peer's endpoint arrives as `endpoint` in the `peers` block of the [state pull](#get-v1-nodes-node-id-state), and a `peer_endpoint_changed` SSE event only brings that pull forward. The endpoint a node reports here is the one its peers receive for it.

**Request body:**

```json
{
  "endpoint": "203.0.113.7:51820",
  "nat_type": "full_cone",
  "port_mapping": "translated",
  "reported_at": "2026-07-19T19:32:35Z"
}
```

- `endpoint` — the discovered public endpoint as `ip:port`.
- `nat_type` — one of `full_cone`, `restricted`, `port_restricted`, `symmetric`, `unknown`.
- `port_mapping` — whether the NAT kept the STUN probe's source port. `preserved`: the published `endpoint` is what discovery observed. `translated`: the NAT assigned its own port, so `endpoint`, the observed address joined with the WireGuard listen port, holds only where the router forwards or preserves that port. Omitted when empty. The control plane refuses any other value, the empty string included, with `400 malformed_endpoint_request`. It stores the value and shows it beside the Node's endpoint on the Domain's mesh topology; peers never receive it on the state pull. The member needs a control plane with [plexsphere/plexsphere#892](https://github.com/plexsphere/plexsphere/issues/892). An older one strict-decodes the body and answers `400 malformed_endpoint_request` to every report, so the node's endpoint goes stale until the control plane is upgraded.
- `reported_at` — RFC 3339 UTC, stamped fresh per attempt.

**Response** (`200 OK`):

```json
{
  "accepted_at": "2026-07-19T19:32:35Z",
  "stale_after": "2026-07-19T19:37:35Z"
}
```

`stale_after` is the deadline after which the server considers the endpoint stale. The node re-reports 30s before `stale_after` (floored at `nat.min_report_interval`, default `10s`), capped by `nat.refresh_interval`; a zero or absent `stale_after` falls back to the refresh interval. A deadline that shortens the cadence below `refresh_interval` is logged at `Warn` on the node.

**Errors** are RFC 9457 `application/problem+json` bodies with a machine-readable `code`:

| Status | Problem `code` | Meaning |
|---|---|---|
| `200 OK` | — | Endpoint accepted |
| `400 Bad Request` | `malformed_endpoint_request` | Strict-decode failure, or `nat_type` or `port_mapping` outside its enum |
| `400 Bad Request` | `endpoint_clock_skew` | `reported_at` more than 60s from server time |
| `400 Bad Request` | `endpoint_unparseable` | `endpoint` is not a routable `ip:port` (bad port, or loopback/link-local/unspecified host) |
| `404 Not Found` | `endpoint_peer_not_found` | Node is not a known peer; heals via re-registration |
| `410 Gone` | `endpoint_peer_gone` | Node was removed; heals via re-registration |
| `413 Payload Too Large` | `endpoint_body_too_large` | Body exceeds 4 KiB |

### PUT /v1/nodes/{node_id}/endpoint-candidates

Reports the node's local interface addresses, each joined with its WireGuard
listen port, as endpoint candidates. Each report replaces every candidate the
node reported before. Peers receive them as `endpoint_candidates` in the `peers`
block of the [state pull](#get-v1-nodes-node-id-state), after the node's
peer-observed endpoints, and try them in their
[dial order](../networking/wireguard.md#dial-order). When both together exceed
8, the pull leaves off the trailing candidates. The operation is separate
from [`PUT /v1/nodes/{node_id}/endpoint`](#put-v1-nodes-node-id-endpoint), and
plexd reports on it from a loop of its own, so a node whose STUN discovery fails
still publishes its local addresses. See
[Local endpoint candidates](../networking/nat-traversal.md#local-endpoint-candidates)
for how plexd gathers them.

**Request body** (`EndpointCandidatesRequest`, at most 4 KiB):

```json
{
  "candidates": ["10.0.0.5:51820", "[fd00:10::5]:51820"],
  "reported_at": "2026-10-21T10:15:30Z"
}
```

- `candidates`: required array of 0 to 8 distinct entries. Each is an IPv4
  address or a bracketed IPv6 address without a zone, joined with a port in
  1..65535. The host is not loopback, link-local, multicast or unspecified.
  `null` is refused, and `[]` withdraws every earlier candidate.
- `reported_at`: required, RFC 3339 UTC, within 60s of server time.

`ReportEndpointCandidates` sends a nil `Candidates` as `[]`, and refuses more
than `MaxEndpointCandidates` (8) entries with an error matching
`ErrEndpointCandidatesTooMany` before any request.

**Response** (`200 OK`, `EndpointCandidatesResponse`):

```json
{
  "accepted_at": "2026-10-21T10:15:30Z",
  "stale_after": "2026-10-21T10:20:30Z"
}
```

`stale_after` is the deadline after which the control plane drops the set.
plexd schedules its next report from it as it does the endpoint report: 30s
before `stale_after`, floored at `nat.min_report_interval` and capped by
`nat.refresh_interval`. A zero `stale_after`, and any failure, gives
`refresh_interval`.

**Errors** are RFC 9457 `application/problem+json` bodies with a machine-readable `code`:

| Status | Problem `code` | Meaning | plexd behavior |
|---|---|---|---|
| `200 OK` | — | Set accepted; body is an `EndpointCandidatesResponse` | Logged at Debug; also at Info for the first accepted set and for a set that differs from the last accepted one, and once at Info after a not-served phase. The next report follows `stale_after` |
| `400 Bad Request` | `malformed_endpoint_candidates` | Body is not valid JSON, carries an unknown member or misses one; `candidates` is `null`, holds more than 8 entries or repeats an entry | Logged at Warn as `send failed`; retried next cycle |
| `400 Bad Request` | `endpoint_clock_skew` | `reported_at` more than 60s from server time | Logged at Warn as `rejected for clock skew`; retried next cycle |
| `400 Bad Request` | `endpoint_candidate_unparseable` | An entry is not a usable `host:port`; the `detail` names the entry index | Logged at Warn as `send failed`; retried next cycle |
| `401 Unauthorized` | `unauthorized`, `nsk_invalid`, `nsk_revoked` | NSK bearer credential missing, invalid, or revoked | Logged at Warn as `send failed`; retried next cycle |
| `403 Forbidden` | `node_id_mismatch` | The NSK belongs to a different node than the path | Logged at Warn as `send failed`; retried next cycle |
| `404 Not Found` | `endpoint_peer_not_found` | The control plane has not registered the node as a peer yet | Logged at Warn as `rejected, this node is not registered as a peer`; retried next cycle |
| `404 Not Found` | any other, or none | An older control plane that does not serve the operation | Logged once at Info as not served; plexd keeps reporting every cycle |
| `410 Gone` | `endpoint_peer_gone` | Node was removed | Logged at Warn as `rejected, this node is not registered as a peer`; retried next cycle |
| `413 Payload Too Large` | `endpoint_candidates_body_too_large` | Body exceeds 4 KiB | Logged at Warn as `send failed`; retried next cycle |
| `500 Internal Server Error` | — | Server error | Logged at Warn as `send failed`; retried next cycle |
| `501 Not Implemented` | `endpoint_candidates_not_provisioned` | The control plane has not provisioned the operation | Logged once at Info as not served; plexd keeps reporting every cycle |

`api.IsEndpointCandidatesNotServed` classifies the two not-served answers: a
`404` with any code but `endpoint_peer_not_found`, and a `501` carrying
`endpoint_candidates_not_provisioned`. A `404 endpoint_peer_not_found` is the
operation's own answer when the node reports before the control plane has
registered it as a peer, which a later cycle heals, so it is false. A `501` with
any other code is an ordinary failure and logged at Warn. Every failed report
waits `nat.refresh_interval` before the next one.

## Mesh Edge Health

### POST /v1/nodes/{node_id}/handshakes

Reports, for every mesh peer the node has completed a WireGuard handshake with,
the age of the latest handshake, the endpoint WireGuard used for it, when the
node measured one, the round-trip time to the peer through the tunnel and, for
a bridge, the shared site subnets the node routes through it. The
control plane keeps the latest observation per directed edge and derives each
mesh edge's `status`, `mode`, `handshake_age_seconds` and `endpoint` from it.
When at least two live nodes report a direct handshake with the same peer at the
same endpoint within the Domain's endpoint TTL, the control plane also lists that
endpoint as a peer-observed endpoint at the head of the peer's
`endpoint_candidates` on the [state pull](#get-v1-nodes-node-id-state) of every
node of the Domain except the peer, unless it equals the peer's `endpoint`, one
of its relays or one of its local candidates. The report carries no
transfer counters: per-peer `rx_bytes` and `tx_bytes` travel as `tunnel_health`
samples on the [metrics batch](#observability).

**Request body** (`HandshakeReportRequest`):

```json
{
  "observed_at": "2026-10-21T10:15:30Z",
  "peers": [
    {
      "peer_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a2",
      "last_handshake_age_seconds": 42,
      "endpoint": "198.51.100.7:51820",
      "rtt_microseconds": 23400,
      "shared_subnets": ["10.20.0.0/16"]
    },
    {
      "peer_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3",
      "last_handshake_age_seconds": 117,
      "endpoint": "[2001:db8::7]:51820"
    }
  ]
}
```

- `observed_at`: RFC 3339 UTC, the node's wall clock when it assembled the
  report. The server refuses a value more than 60s from its own time. The field
  only gates the request: the server anchors every age on its own receive time,
  so the node's clock never enters the edge status.
- `peers`: always an array, never `null`, with at most 4096 entries. It lists
  every peer the node has completed a handshake with and omits a peer with no
  handshake yet. An empty array is a valid report that records nothing.
- `peer_node_id`: the peer's node ID, a UUID that is not all zeros. No two
  entries may name the same peer. An ID that names the reporting node itself, an
  unknown node, a node of another Domain or a deregistered peer is counted as
  `ignored`, not refused.
- `last_handshake_age_seconds`: whole seconds since the latest completed
  handshake, measured when the report was assembled, between 0 and 2147483647.
- `endpoint`: the endpoint WireGuard currently uses for the peer, as `host:port`
  with an IPv6 host in brackets. The port is in 1..65535, the address is not
  unspecified, and the host carries no IPv6 zone.
- `rtt_microseconds`: optional, the round-trip time to the peer through the
  tunnel in whole microseconds as the node last measured it, an integer from 1
  to 2147483647. An absent member and `null` both mean no measurement and clear
  the value the control plane stored for that edge. Since
  [plexsphere/plexsphere#1145](https://github.com/plexsphere/plexsphere/pull/1145)
  the control plane ranks the relays a pair already holds for each other by
  these times, so the pair can dial a faster relay first, and shows the time on
  the mesh edge. plexd sends the member when its
  [round-trip probe](../networking/wireguard.md#round-trip-probe) holds a value
  for the peer, and leaves it off otherwise. The second entry above carries
  none.
- `shared_subnets`: optional, the subnets of the pull's
  [`shared_subnets`](#get-v1-nodes-node-id-state) the node routes through the
  peer when it assembles the report, at most 256 network prefixes in CIDR
  notation, none with host bits set and none repeated. An absent member,
  `null` and `[]` all mean none and clear what the control plane stored for
  that edge. The control plane stores the list sorted, does not compare it
  with its plan, shows it as the mesh edge's `shared_subnets`, and counts per
  bridge the nodes of the Project that do not read `unreachable` and whose
  stored report lists the subnet. plexd
  sends the member on the entry of the bridge that holds a shared subnet, and
  leaves it off every other entry (see
  [Shared subnets](../networking/wireguard.md#shared-subnets)). The second
  entry above carries none.

Every `400` refuses the whole report, so one bad entry would cost every edge in
it. plexd therefore applies these rules before it sends: it leaves out an entry
whose node ID is not a non-zero UUID or whose endpoint cannot be sent, unmaps an
IPv4-mapped IPv6 address, strips an IPv6 zone, keeps one entry per peer, raises
a round-trip time below a microsecond to 1 and caps one above the range at
2147483647, and cuts a `shared_subnets` list after its 256th entry. See
[Handshake Reporter](heartbeat-service.md#handshake-reporter) for the full build
rules.

**Response** (`200 OK`, `HandshakeReportResponse`):

```json
{
  "accepted_at": "2026-10-21T10:15:30.123Z",
  "recorded": 2,
  "ignored": 0
}
```

`accepted_at` is the server receive time every age was anchored on. `recorded`
counts the entries stored as the latest observation of their edge, `ignored` the
entries naming any other ID.

**Cadence.** plexd reports once per `heartbeat.interval` (default 30s), from a
loop of its own rather than inside the heartbeat, and only when its WireGuard
interface came up. It sends nothing when the loop starts, since no handshake can
exist yet, and then reports on every tick, an empty `peers` array included.

**No replay.** Every attempt carries a freshly assembled body with a new
`observed_at` and new ages. A failed report is never re-sent: the server anchors
each age on its receive time, so a replayed age would make the handshake look
newer than it was. The next tick sends a fresh report instead. `ReportHandshakes`
has no internal retry, and Go's HTTP transport does not replay a `POST`.

**Rollout.** No plexd release through v0.38.0 sends `rtt_microseconds`. A
control plane older than plexsphere/plexsphere#1145 decodes the report with
unknown fields refused, so it answers every report that carries the member with
`400 malformed_handshake_report` and records nothing of it. plexd has no
fallback: it sends the member whenever it holds a value, so the control plane is
upgraded first. A pair measures each other only when both nodes run a plexd with
the probe. A peer on an older plexd, a plain WireGuard peer and a node whose host
firewall drops UDP port 7911 are reported without the member. The control plane
takes either end's value for a node and a relay bridge, so one answering side is
enough for the ranking. See [Upgrade order](heartbeat-service.md#upgrade-order).

No plexd release through v0.38.0 sends `shared_subnets` either. A control plane
that predates the member refuses a report that carries it with
`400 malformed_handshake_report`, as an unknown member, and records nothing of
it. plexd has no fallback here either, and needs none: it sends the member only
for a subnet a pull named in `shared_subnets`, which such a control plane never
does. During a rolling deploy of a control plane that gains the member, a
report can reach a replica that refuses it; plexd logs the failed send for that
tick, and the next tick builds a fresh report.

**Errors** are RFC 9457 `application/problem+json` bodies with a machine-readable `code`:

| Status | Problem `code` | Meaning | plexd behavior |
|---|---|---|---|
| `200 OK` | — | Report accepted; body is a `HandshakeReportResponse` | Logged at Debug; after a not-served phase, one Info line that the control plane accepts reports |
| `400 Bad Request` | `malformed_handshake_report` | Body is not valid JSON or carries an unknown field, which `rtt_microseconds` is to a control plane older than plexsphere/plexsphere#1145 and `shared_subnets` to one that predates that member; `observed_at` or `peers` is missing; `peers` is `null` or holds more than 4096 entries; an entry misses `peer_node_id` or `last_handshake_age_seconds`, carries a zero `peer_node_id`, an age outside 0..2147483647, an `rtt_microseconds` outside 1..2147483647, or a `peer_node_id` another entry already named; a `shared_subnets` entry is not a network prefix without host bits, repeats an earlier entry of the list, or is the 257th, with a `detail` that names the entry by index, such as `peers[3].shared_subnets[1] is not a network prefix` | Logged at Warn; the next tick sends a fresh report. A control plane that refuses `rtt_microseconds` as unknown refuses every report that carries it, and plexd, which has no fallback, logs `agent: handshake report: send failed` at Warn on every tick whose report carries the member, with an `error` that starts with `api: HTTP 400 (malformed_handshake_report):` |
| `400 Bad Request` | `handshake_clock_skew` | `observed_at` more than 60s from server time | Logged at Error, asking the operator to synchronize the system clock via NTP; the next tick sends a fresh report |
| `400 Bad Request` | `handshake_endpoint_unparseable` | An `endpoint` is not a `host:port` pair, its port is 0, its address is unspecified, or it carries an IPv6 zone; the `detail` names the entry index | Logged at Warn; the next tick sends a fresh report |
| `401 Unauthorized` | `unauthorized`, `nsk_invalid`, `nsk_revoked` | NSK bearer credential missing, invalid, or revoked | Logged at Warn; the next tick sends a fresh report |
| `403 Forbidden` | `node_id_mismatch` | The NSK belongs to a different node than the path | Logged at Warn; the next tick sends a fresh report |
| `404 Not Found` | any, or none | An older control plane that does not serve the operation | Logged once at Info as not served; plexd keeps reporting every interval |
| `413 Payload Too Large` | `handshake_report_too_large` | Body exceeds 1 MiB | Logged at Warn; the next tick sends a fresh report |
| `500 Internal Server Error` | `internal` | Server error, for example a failed write of the observations | Logged at Warn; the next tick sends a fresh report |
| `501 Not Implemented` | `handshakes_not_provisioned` | The control plane has not wired its handshake recording service | Logged once at Info as not served; plexd keeps reporting every interval |

`api.IsHandshakeReportNotServed` classifies the two not-served answers. A `501`
with any other code is an ordinary failure and logged at Warn.

## Relay Status

### PUT /v1/nodes/{node_id}/relay-status

Reports the state of a bridge's relay, so the control plane stops assigning a
relay that does not run. The control plane keeps the latest report per node and
reads it only for a bridge whose relay is enabled. A relay whose report in force
is anything but `running` on the pulled `listen_port` reads `not_running`, and
its pairs move to another bridge within about 15s, or lose their
`fallback_endpoint` when the Domain has no other bridge that relays. See
[Relay Status Report](../bridge/nat-relay.md#relay-status-report) for how plexd
derives the state from its relay.

**Request body** (`RelayStatusRequest`, at most 4 KiB) takes one of four shapes:

```json
{ "state": "running", "listen_port": 51821, "bound_seconds": 30 }
```

```json
{ "state": "stopped" }
```

```json
{ "state": "bind_failed", "listen_port": 51821 }
```

```json
{ "state": "not_consented" }
```

- `state`: required, one of `running`, `stopped`, `bind_failed` and
  `not_consented`. `running` means the relay socket is bound on `listen_port`;
  `stopped`, that the relay does not run because the pull does not enable it,
  names a `listen_port` outside 1..65535, or plexd shuts down; `bind_failed`,
  that plexd could not bind `listen_port`; and `not_consented`, that the pull
  enables a relay that `bridge.relay_enabled` does not consent to.
- `listen_port`: the relay's UDP port, 1..65535. Required for `running` and
  `bind_failed`, forbidden otherwise.
- `bound_seconds`: whole seconds since the relay socket was bound,
  0..315360000. Required for `running`, forbidden otherwise. The server anchors
  the seconds on its own receive time, so the node's clock never enters the
  relay's health.

The control plane decodes the body with unknown members refused. A member the
state requires or forbids answers `400 invalid_relay_status` with a `detail`
naming the member. An unknown member, an out-of-range value or a `null` member
answers `400 malformed_relay_status`. `ReportRelayStatus` validates nothing,
because plexd builds only these four shapes: it floors `bound_seconds` to whole
seconds, sends 0 for a socket bound less than a second ago, and clamps the
value to 315360000.

**Response** (`200 OK`, `RelayStatusResponse`):

```json
{
  "accepted_at": "2026-10-30T10:15:30.123Z"
}
```

`accepted_at` is the server receive time `bound_seconds` was anchored on. A
report identical to the stored one only refreshes the instant the control plane
last saw it.

**Cadence.** plexd reports from a loop of its own, never from inside the relay
reconcile handler, so a slow control plane never delays a reconcile cycle. It
sends a report when the relay's state changes, and again once per
`heartbeat.interval` (default 30s) while nothing changes. The interval restarts
after every report sent on a change, so an unchanged state never goes out twice
in quick succession. The re-send keeps the report in force: the control plane
counts a report not repeated within three heartbeat intervals, 90s under the
default policy, as absent. When plexd shuts down it sends a last `stopped`,
bounded by 5s, so a bridge stopped for good gives up its pairs within about 15s
instead of waiting for its heartbeat to read stale. plexd sends nothing before
the relay reconcile handler first ran, because until then it does not know the
relay's state, and a node outside bridge mode sends nothing at all.

**No replay.** Every attempt carries a freshly built body with a new
`bound_seconds`. A failed report is not retried within its tick: the server
anchors `bound_seconds` on its receive time, so a replayed body would date the
bind later than it happened. The next tick, at most one interval later, sends a
fresh report instead. `ReportRelayStatus` has no internal retry, and Go's HTTP
transport does not replay a `PUT`.

**Errors** are RFC 9457 `application/problem+json` bodies with a machine-readable `code`:

| Status | Problem `code` | Meaning | plexd behavior |
|---|---|---|---|
| `200 OK` | — | Report accepted; body is a `RelayStatusResponse` | Logged at Debug; also at Info for the first accepted status and for one that differs from the last reported one, and once at Info after a not-served phase |
| `400 Bad Request` | `malformed_relay_status` | Body is not valid JSON, carries an unknown member or data after the report, or misses `state`; `state` is outside the four states, `listen_port` outside 1..65535 or `bound_seconds` outside 0..315360000; or `listen_port` or `bound_seconds` is `null` | Logged at Warn as `send failed`; the next tick sends a fresh report |
| `400 Bad Request` | `invalid_relay_status` | A member the state requires is missing, or one it forbids is present; the `detail` names the member | Logged at Warn as `send failed`; the next tick sends a fresh report |
| `401 Unauthorized` | `unauthorized`, `nsk_invalid`, `nsk_revoked` | NSK bearer credential missing, invalid, or revoked | Logged at Warn as `send failed`; the next tick sends a fresh report. Once the heartbeat has parked the agent on the refused credential, no request leaves and the failure is logged at Debug |
| `403 Forbidden` | `node_id_mismatch` | The NSK belongs to a different node than the path | Logged at Warn as `send failed`; the next tick sends a fresh report |
| `404 Not Found` | `relay_status_node_gone` | The node was removed while the request ran | Logged at Warn as `rejected, this node was removed` on every send; plexd keeps reporting every interval |
| `404 Not Found` | any other, or none | An older control plane that does not serve the operation | Logged once at Info as not served; plexd keeps reporting every interval and keeps relaying as the pull says |
| `413 Payload Too Large` | `relay_status_body_too_large` | Body exceeds 4 KiB | Logged at Warn as `send failed`; the next tick sends a fresh report |
| `500 Internal Server Error` | `internal` | Server error, for example a failed write of the report | Logged at Warn as `send failed`; the next tick sends a fresh report |
| `501 Not Implemented` | `relay_status_not_provisioned` | The control plane has not provisioned the operation | Logged once at Info as not served; plexd keeps reporting every interval and keeps relaying as the pull says |

`api.IsRelayStatusNotServed` classifies the two not-served answers: a `404`
with any code but `relay_status_node_gone`, and a `501` carrying
`relay_status_not_provisioned`. A `404 relay_status_node_gone` is the
operation's own answer, a verdict on the node rather than a missing route, so
it is false. A `501` with any other code is an ordinary failure and logged at
Warn. No answer stops the reporter, and none touches the relay. While the
control plane does not serve the report, plexd sends no `stopped` at shutdown.

## Ingress Status

### PUT /v1/nodes/{node_id}/ingress-status

Reports whether a bridge's local configuration serves public ingress, so the
control plane refuses an ingress rule that no listener would serve, and the
state of each ingress rule: its listener, its certificate, whether a target
took its last connection, request or client flow, the last dial to each of its
targets, and on a rule with `client_auth` whether the bridge verifies its
clients and the last client it refused per reason. While a bridge's report
reads `opted_out`, the control plane answers a create or an update of an
ingress rule on its bridge Resource with `409 bridge_ingress_opted_out`. It
keeps the rules stored before the opt-out, keeps delivering them in the
[`bridge.ingress`](#get-v1-nodes-node-id-state) block with `enabled: true`, and
allows a delete. A bridge that never reported reads `not_reported` and accepts
rules. See
[Ingress Status Report](../bridge/public-ingress.md#ingress-status-report) for
how plexd derives the state and each entry.

**Request body** (`IngressStatusRequest`, at most 2 MiB), for a rule whose
second target fails and whose bridge refused two of its clients:

```json
{
  "state": "enabled",
  "rules": [
    { "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1", "listener": "listening",
      "certificate": "ready", "dial": "succeeded", "dial_age_seconds": 2,
      "targets": [
        { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", "port": 8443, "dial": "succeeded", "dial_age_seconds": 2 },
        { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", "port": 8443, "dial": "failed", "dial_reason": "timeout", "dial_age_seconds": 14 }
      ],
      "client_auth_enforced": true,
      "client_refusals": [
        { "reason": "no_certificate", "age_seconds": 40 },
        { "reason": "unknown_authority", "age_seconds": 310 }
      ] },
    { "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f4", "listener": "not_listening", "listener_reason": "listen_failed" }
  ]
}
```

- `state`: required, one of `enabled` and `opted_out`. `enabled` means the
  local configuration serves the rules the pull enables:
  [`bridge.ingress_enabled`](configuration.md#bridge) is absent or `true`.
  `opted_out` means `bridge.ingress_enabled: false`: the bridge serves no
  ingress rule whatever the pull says. The desktop relay has its own switch,
  so such a bridge may still open the relay's TLS port (see
  [Desktop Relay Status](#desktop-relay-status)).
- `rules`: optional, at most 1,024 entries (`IngressStatusRule`), one per rule
  of the bridge's last applied block, in the order of the pull. An absent
  `rules`, a `null` and an empty array all mean no entries. An `opted_out`
  report carries none, and plexd omits the member when it has no entry.
  Each entry carries `id`, the rule's UUID, and `listener`, `listening` or
  `not_listening`; then `listener_reason` exactly when `listener` is
  `not_listening`, `certificate` (`not_required`, `ready` or `not_ready`) and
  `dial` (`none`, `succeeded` or `failed`) exactly when it is `listening`,
  `certificate_reason` exactly when `certificate` is `not_ready`,
  `dial_reason` exactly when `dial` is `failed`, and `dial_age_seconds`, the
  whole seconds from the dial to the report from 0 to 2147483647, exactly when
  `dial` is `succeeded` or `failed`. A reason is a token matching
  `^[a-z][a-z0-9_]{0,62}$`; the tokens plexd sends are listed in
  [Rule Entries](../bridge/public-ingress.md#rule-entries). A rule's `dial` is
  how its last connection, request or client flow ended: `succeeded` when a
  target took it, and `failed` only when no target took it, with the reason of
  the last target dialled for it.
- `targets`: optional on a rule entry, at most 8 entries
  (`IngressStatusTarget`), one per target of the rule, only on a `listening`
  entry. An absent `targets`, a `null` and an empty array all mean no entries.
  Each entry carries `node_id` and `port`, the target as the pull names it,
  and `dial`, how the last dial to that target ended; then `dial_reason`
  exactly when `dial` is `failed`, and `dial_age_seconds` exactly when it is
  `succeeded` or `failed`. The control plane matches an entry to a target of
  the rule by `node_id` and `port`, and reads a rule whose report shows a
  failed target while the rule's own `dial` did not fail as `degraded`. plexd
  sends `targets` only for a rule whose pull entry carried `targets`: a
  control plane that predates them refuses them as an unknown member, and its
  pull carries none.
- `client_auth_enforced`: optional on a rule entry, `true` when the bridge
  verifies every client of the rule against the rule's `client_auth.ca_bundle`,
  or serves no client of the rule; absent, `null` and `false` all mean it does
  not. `true` only on a `listening` entry. plexd sends it on every listening
  rule whose pull entry carries `client_auth`, a rule with `client_ca_invalid`
  included, and on no other. The control plane reads a rule that requires a
  client certificate as `client_auth_not_enforced` while its listening entry
  does not say `client_auth_enforced: true`.
- `client_refusals`: optional on a rule entry, at most 8 entries
  (`IngressStatusClientRefusal`), one per reason, with entries only when
  `client_auth_enforced` is `true`. An absent `client_refusals`, a `null` and
  an empty array all mean no refusals. Each entry carries `reason`, a reason
  token, and `age_seconds`, the seconds between the last refusal for that
  reason and the report from 0 to 2147483647, both always. No two entries of
  one rule name the same `reason`. plexd sends at most four, in the order
  `no_certificate`, `unknown_authority`, `certificate_expired`,
  `certificate_invalid`. The refusals change neither the rule's status nor its
  `changed_at`. plexd sends both members only for a rule whose pull entry
  carries `client_auth`: a control plane that predates them refuses them as
  unknown members, and its pull carries no `client_auth`.

The control plane decodes the body with unknown members refused, of the report
and of each entry. A body that is not one JSON object, an unknown member, data
after the report, a missing or `null` `state`, a value outside the two states,
more than 1,024 entries, and an entry with a missing, malformed or zero `id`,
without `listener`, with a facet outside its values, a reason outside the
grammar or a `dial_age_seconds` outside its range each answer
`400 malformed_ingress_status`. So do a `targets` that is not an array or holds
more than 8 entries, and a target entry that is not an object, carries an
unknown member or a member of the wrong type, or whose `node_id` is missing,
not a UUID or the zero UUID, whose `port` is outside 1..65535, whose `dial` is
missing or outside its values, or whose `dial_reason` or `dial_age_seconds`
breaks its rule. An `opted_out` report with entries, an `id` that repeats an
earlier entry, and an entry that breaks the presence rules above each answer
`400 invalid_ingress_status`, and so do target entries on a `not_listening`
entry, a target entry that breaks the presence rules of its `dial_reason` or
`dial_age_seconds`, and two target entries of one rule with the same `node_id`
and `port`. The `detail` names the entry by index, as
`rules[3] misses certificate while listener is listening` or
`rules[0].targets[1] repeats rules[0].targets[0]`, and never repeats an `id` or
a reason of the body; a missing or `null` `state` carries `state is missing`,
and another value `state is not one of enabled and opted_out`. The control
plane decodes each refusal entry on its own, as it does each rule entry, and
answers each defect of the two client authentication members:

| Defect | Answer |
|---|---|
| `client_auth_enforced` is not a boolean | `400 malformed_ingress_status`, with the `detail` `rules[i].client_auth_enforced is not a boolean` |
| `client_refusals` is not an array | `400 malformed_ingress_status`, with the `detail` `rules[i].client_refusals is not an array` |
| `client_refusals` holds more than 8 entries | `400 malformed_ingress_status`, with the `detail` `rules[i].client_refusals carries more than 8 entries` |
| a refusal entry is not an object | `400 malformed_ingress_status`, with the `detail` `rules[i].client_refusals[j] is not an object` |
| a refusal entry carries an unknown member | `400 malformed_ingress_status`, with the `detail` `rules[i].client_refusals[j] carries the unknown member <name>` when the name is a token of the reason grammar, and otherwise `rules[i].client_refusals[j] carries a member IngressStatusReportRuleClientRefusal does not define` |
| `reason` absent, `null` or not a reason token | `400 malformed_ingress_status`, with the `detail` `rules[i].client_refusals[j].reason is not a reason token` |
| `age_seconds` absent, `null` or outside 0..2147483647 | `400 malformed_ingress_status`, with the `detail` `rules[i].client_refusals[j].age_seconds is outside 0..2147483647` |
| `client_auth_enforced` `true` on a rule whose `listener` is `not_listening` | `400 invalid_ingress_status`, with the `detail` `rules[i] carries client_auth_enforced while listener is not_listening` |
| refusal entries on a rule without `client_auth_enforced` `true` | `400 invalid_ingress_status`, with the `detail` `rules[i] carries client_refusals while client_auth_enforced is not true` |
| two refusal entries of one rule with the same `reason` | `400 invalid_ingress_status`, with the `detail` `rules[i].client_refusals[j] repeats rules[i].client_refusals[k]` |

A `client_auth_enforced` of `false` or `null` on a `not_listening` entry is
accepted, and so is an absent, `null` or empty `client_refusals` on any entry.

`ReportIngressStatus` validates nothing, because the reporter builds only the
shapes the contract admits: it skips a rule whose `id` is no UUID in canonical
form or repeats an earlier one, and a target whose `node_id` is no such UUID or
whose `node_id`, compared without case, and `port` repeat an earlier target of
the rule. It sends `client_auth_enforced` only as `true` and only on a
listening entry, refusal entries only beside it, and each reason once.

**Response** (`200 OK`, `IngressStatusResponse`):

```json
{
  "accepted_at": "2026-11-16T10:15:30.123Z"
}
```

`accepted_at` is the server receive time. Every answer carries
`Cache-Control: no-store`.

**Cadence.** plexd reports from a loop of its own, started in bridge mode,
whether or not the bridge opts out. It sends the report once right after each
start, without waiting for the first state pull and so without entries; on
every change of a rule entry or a target entry, a change of a rule's
`client_auth_enforced` included, at most once per 5 s; and once per
`heartbeat.interval` (default 30s). The state comes from the local
configuration, which plexd reads once per start, so the send after each start
is the report on every change of the setting that the contract asks for: a
changed `bridge.ingress_enabled` takes effect, and is reported, with the
restart. A change sends only when the entries differ from those of the last
accepted report; a moving `dial_age_seconds` alone sends nothing, and neither
does a refused client or a moving `age_seconds`: the comparison ignores
`client_refusals`, so a refusal rides the next report, at the latest one
interval later. A failed report is not retried within its tick; the next tick,
at most one interval later, sends the report as it then is. plexd sends nothing
at shutdown, and a node outside bridge mode sends nothing at all. A bridge
sends at most one report per 5 s on change and one per interval, each rule
entry under 300 bytes, each target entry under 150 and each refusal entry under
60, so 1,024 rules of eight targets and four refusal entries each stay under
1.8 MB, within the 2 MiB cap.

**Sticky state, aging entries.** The control plane keeps the latest state per
node and never ages it, unlike the [relay status report](#relay-status), so a
bridge that reported `opted_out` and went offline stays opted out until it
reports `enabled`. Each report replaces the rule entries of the one before,
a rule entry's `client_refusals` replace the refusals stored for the rule, and
a bridge that has not reported for three heartbeat intervals has its rules
read `stale`. A report that repeats the stored state changes nothing: the stored
receive time stays that of the report that last changed the state. The report
never gates serving: a bridge serves as the pull says while a report fails or
the control plane does not serve the operation.

**Errors** are RFC 9457 `application/problem+json` bodies with a machine-readable `code`:

| Status | Problem `code` | Meaning | plexd behavior |
|---|---|---|---|
| `200 OK` | — | Report accepted; body is an `IngressStatusResponse` | Logged at Debug as `accepted` on every send; also at Info as `reported` for the first accepted send, and once at Info after a not-served phase |
| `400 Bad Request` | `malformed_ingress_status` | Body is not one JSON object, carries an unknown member or data after the report, misses `state` or sends it as `null` (`detail` `state is missing`), names a `state` outside the two (`detail` `state is not one of enabled and opted_out`), carries more than 1,024 entries, an entry whose member breaks its own rule (`detail` such as `rules[0].listener is not one of listening and not_listening`), more than 8 target entries on a rule, a target entry whose member breaks its own rule (`detail` such as `rules[0].targets[1].port is outside 1..65535`), or a `client_auth_enforced` or `client_refusals` that breaks its own rule (`detail` such as `rules[0].client_refusals[1].reason is not a reason token`; see the table above). A control plane that predates `rules` answers it to every `enabled` report with entries | Logged at Warn as `send failed` on every send; the next tick sends the report again. plexd has no fallback for a control plane that predates `rules` |
| `400 Bad Request` | `invalid_ingress_status` | An `opted_out` report with entries, an `id` that repeats an earlier entry, an entry that breaks the presence rules (`detail` such as `rules[1].id repeats rules[0].id`), target entries on a `not_listening` entry, a target entry that breaks the presence rules or repeats the `node_id` and `port` of an earlier one (`detail` such as `rules[0].targets[1] repeats rules[0].targets[0]`), a `client_auth_enforced` of `true` on a `not_listening` entry, refusal entries without it, or a refusal entry that repeats the `reason` of an earlier one (`detail` such as `rules[0].client_refusals[1] repeats rules[0].client_refusals[0]`) | Logged at Warn as `send failed`; the next tick sends the report again |
| `401 Unauthorized` | `unauthorized`, `nsk_invalid`, `nsk_revoked` | NSK bearer credential missing, invalid, or revoked | Logged at Warn as `send failed`; the next tick sends the report again. Once the heartbeat has parked the agent on the refused credential, no request leaves and the failure is logged at Debug |
| `403 Forbidden` | `node_id_mismatch` | The NSK belongs to a different node than the path | Logged at Warn as `send failed`; the next tick sends the report again |
| `404 Not Found` | `ingress_status_node_gone` | The node was removed while the request ran | Logged at Warn as `rejected, this node was removed` on every send; plexd keeps reporting every interval |
| `404 Not Found` | any other, or none | An older control plane that does not serve the operation | Logged once at Info as not served; plexd keeps reporting every interval and keeps serving as the pull says |
| `413 Payload Too Large` | `ingress_status_body_too_large` | Body exceeds 2 MiB | Logged at Warn as `send failed`; the next tick sends the report again |
| `500 Internal Server Error` | `internal` | Server error, for example a failed write of the report | Logged at Warn as `send failed`; the next tick sends the report again |
| `501 Not Implemented` | `ingress_status_not_provisioned` | The control plane has not provisioned the operation: its recording service is not wired | Logged once at Info as not served; plexd keeps reporting every interval and keeps serving as the pull says |

`api.IsIngressStatusNotServed` classifies the two not-served answers: a `404`
with any code but `ingress_status_node_gone`, and a `501` carrying
`ingress_status_not_provisioned`. A `404 ingress_status_node_gone` is the
operation's own answer, a verdict on the node rather than a missing route, so
it is false. A `501` with any other code is an ordinary failure and logged at
Warn. No answer stops the reporter, and none touches the listeners.

## User Access Status

### PUT /v1/nodes/{node_id}/user-access-status

Reports whether a bridge's local configuration serves user access, so the
control plane refuses a provider or a device that no bridge would serve, and
whether each user access provider of the bridge's pull is up. The report is
also how the public key of a `wireguard` provider's interface reaches the
control plane, which a device's configuration names as its peer's key. While a
bridge's report reads `opted_out`, the control plane answers a create or an
update of a provider, and a device admission, on its bridge Resource with
`409 bridge_user_access_opted_out`. It keeps the providers and devices stored
before the opt-out, keeps delivering them in the
[`bridge.user_access`](#get-v1-nodes-node-id-state) block with
`enabled: true`, and allows a delete. A bridge that never reported reads
`not_reported` and accepts providers and devices. The control plane's side is
[plexsphere/plexsphere#1108](https://github.com/plexsphere/plexsphere/pull/1108).
See [User Access Status Report](../bridge/user-access-integration.md#user-access-status-report)
for how plexd derives the state and each entry.

**Request body** (`UserAccessStatusRequest`, at most 64 KiB):

```json
{
  "state": "enabled",
  "providers": [
    { "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", "health": "up",
      "public_key": "hT2bUq7k3mS0eQ4vJ9xR1nC6pW8aL5dF2gH7jK0zY3M=", "connected_devices": 1 },
    { "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2", "health": "down", "reason": "auth_secret_not_listed" }
  ]
}
```

- `state`: required, one of `enabled` and `opted_out`. `enabled` means the
  local configuration serves the providers the pull enables:
  [`bridge.user_access_enabled`](configuration.md#bridge) is absent or `true`.
  `opted_out` means `bridge.user_access_enabled: false`: the bridge serves no
  provider whatever the pull says.
- `providers`: optional, at most 256 entries (`UserAccessStatusProvider`), one
  per provider of the bridge's last applied block, in the order of the pull.
  An absent `providers`, a `null` and an empty array all mean no entries. An
  `opted_out` report carries none, and plexd omits the member when it has no
  entry. Each entry carries `id`, the provider's UUID, and `health`, `up` or
  `down`; then `reason` exactly when `health` is `down`, and, only when it is
  `up`, `public_key`, the public key of a `wireguard` provider's interface in
  44 characters of standard base64, and `connected_devices`, the provider's
  devices whose latest WireGuard handshake is at most 180 seconds old, from 0
  to 1024. plexd sends both for a `wireguard` provider that is up and neither
  for a `tailscale` or `netbird` one. A bridge that declares
  `user_access_policy` reports a provider `up` only while it applies the
  provider's current `rules`, and `down` with `policy_not_applied` when it
  cannot apply them. A reason is a token matching
  `^[a-z][a-z0-9_]{0,62}$`; the tokens plexd sends are listed in
  [Reasons](../bridge/user-access-integration.md#reasons).

The control plane decodes the body with unknown members refused, of the report
and of each entry. A body that is not one JSON object, an unknown member, data
after the report, a missing or `null` `state`, a value outside the two states,
more than 256 entries, and an entry with a missing, malformed or zero `id`,
without `health`, with a `health` outside its values, a reason outside the
grammar, a malformed `public_key`, a `connected_devices` outside its range, or
a member the presence rules above forbid or require each answer
`400 malformed_user_access_status`. An `opted_out` report with entries and an
`id` that repeats an earlier entry each answer
`400 invalid_user_access_status`. The `detail` names the entry by index, as
`providers[3].reason is required while health is down`, and never repeats a
value of the body. A member of an entry sent as `null` reads as omitted.
`ReportUserAccessStatus` validates nothing, because the reporter builds only
the shapes the contract admits: it reports no provider whose `id` is no UUID in
canonical form or repeats an earlier one.

**Response** (`200 OK`, `UserAccessStatusResponse`):

```json
{
  "accepted_at": "2026-11-18T10:15:30.123Z"
}
```

`accepted_at` is the server receive time. Every answer carries
`Cache-Control: no-store`.

**Cadence.** plexd reports from a loop of its own, started in bridge mode,
whether or not the bridge opts out. It sends the report once right after each
start, without waiting for the first state pull and so without entries; on
every change of an entry's `id`, `health`, `reason` or `public_key`, at most
once per 5 s; and once per `heartbeat.interval` (default 30s). A moving
`connected_devices` alone sends nothing; the next tick carries it. The state
comes from the local configuration, which plexd reads once per start, so a
changed `bridge.user_access_enabled` takes effect, and is reported, with the
restart. A failed report is not retried within its tick. plexd sends nothing
at shutdown, and a node outside bridge mode sends nothing at all.

**Sticky state, aging entries.** The control plane keeps the latest state per
node and never ages it, so a bridge that reported `opted_out` and went offline
stays opted out until it reports `enabled`. Each report replaces the provider
entries of the one before, and a bridge that has not reported for three
heartbeat intervals of its Domain, 90 seconds under the default policy, has its
providers read `stale`. Every report renews that window, a repeat that changes
nothing included, so the report once per interval is load-bearing. An entry
whose `id` is no provider of the bridge Resource is ignored. The report never
gates serving: a bridge serves as the pull says while a report fails or the
control plane does not serve the operation.

**Errors** are RFC 9457 `application/problem+json` bodies with a machine-readable `code`:

| Status | Problem `code` | Meaning | plexd behavior |
|---|---|---|---|
| `200 OK` | — | Report accepted; body is a `UserAccessStatusResponse` | Logged at Debug as `accepted` on every send; also at Info as `reported` for the first accepted send, and once at Info after a not-served phase |
| `400 Bad Request` | `malformed_user_access_status` | Body is not one JSON object, carries an unknown member or data after the report, misses `state` or sends it as `null` (`detail` `state is missing`), names a `state` outside the two (`detail` `state is not one of enabled and opted_out`), carries more than 256 entries (`detail` `providers carries more than 256 entries`), or an entry that breaks a member rule or the presence rules (`detail` such as `providers[0].health is not one of up and down`) | Logged at Warn as `send failed` on every send; the next tick sends the report again |
| `400 Bad Request` | `invalid_user_access_status` | An `opted_out` report with entries (`detail` `an opted-out bridge reports no providers`) or an `id` that repeats an earlier entry (`detail` such as `providers[1].id repeats providers[0].id`) | Logged at Warn as `send failed`; the next tick sends the report again |
| `401 Unauthorized` | `unauthorized`, `nsk_invalid`, `nsk_revoked` | NSK bearer credential missing, invalid, or revoked | Logged at Warn as `send failed`; the next tick sends the report again. Once the heartbeat has parked the agent on the refused credential, no request leaves and the failure is logged at Debug |
| `403 Forbidden` | `node_id_mismatch` | The NSK belongs to a different node than the path | Logged at Warn as `send failed`; the next tick sends the report again |
| `404 Not Found` | `user_access_status_node_gone` | The node was removed while the request ran | Logged at Warn as `rejected, this node was removed` on every send; plexd keeps reporting every interval |
| `404 Not Found` | any other, or none | An older control plane that does not serve the operation | Logged once at Info as not served; plexd keeps reporting every interval and keeps serving as the pull says |
| `413 Payload Too Large` | `user_access_status_body_too_large` | Body exceeds 64 KiB | Logged at Warn as `send failed`; the next tick sends the report again |
| `500 Internal Server Error` | `internal` | Server error, for example a failed write of the report | Logged at Warn as `send failed`; the next tick sends the report again |
| `501 Not Implemented` | `user_access_status_not_provisioned` | The control plane has not provisioned the operation: its recording service is not wired | Logged once at Info as not served; plexd keeps reporting every interval and keeps serving as the pull says |

`api.IsUserAccessStatusNotServed` classifies the two not-served answers: a
`404` with any code but `user_access_status_node_gone`, and a `501` carrying
`user_access_status_not_provisioned`. A `404 user_access_status_node_gone` is
the operation's own answer, a verdict on the node rather than a missing route,
so it is false. A `501` with any other code is an ordinary failure and logged at
Warn. No answer stops the reporter, and none changes what the bridge serves.

## Site-to-Site Status

### PUT /v1/nodes/{node_id}/site-to-site-status

Reports whether a bridge's local configuration serves site-to-site tunnels, so
the control plane refuses a tunnel that no bridge would serve, and whether each
site-to-site tunnel of the bridge's pull is up and answered by its remote site.
The report is also how the public key of a `wireguard` tunnel's interface
reaches the control plane, which the remote site's configuration names as its
peer's key. While a bridge's report reads `opted_out`, the control plane answers
a create or an update of a tunnel on its bridge Resource with
`409 bridge_site_to_site_opted_out`. It keeps the tunnels stored before the
opt-out, keeps delivering them in the
[`bridge.site_to_site`](#get-v1-nodes-node-id-state) block with
`enabled: true`, and allows a delete. A bridge that never reported reads
`not_reported` and accepts tunnels. A report moves another node's pull only
through the control plane's plan of the shared site subnets: its next pass can
move the carrier of a shared subnet whose tunnel the report shows lost, and
with it the `routed_subnets` and `shared_subnets` the other nodes of the
Project pull. A subnet of one bridge alone follows the stored tunnels whatever
the bridge reports. The control plane's side is
[plexsphere/plexsphere#1109](https://github.com/plexsphere/plexsphere/pull/1109).
See [Site-to-Site VPN](../bridge/site-to-site-vpn.md) for how plexd derives the
state and each entry.

**Request body** (`SiteToSiteStatusRequest`, at most 64 KiB):

```json
{
  "state": "enabled",
  "tunnels": [
    { "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1", "health": "up",
      "public_key": "hT2bUq7k3mS0eQ4vJ9xR1nC6pW8aL5dF2gH7jK0zY3M=", "established": true },
    { "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2", "health": "down", "reason": "kind_not_served" }
  ]
}
```

- `state`: required, one of `enabled` and `opted_out`. `enabled` means the
  local configuration serves the tunnels the pull enables:
  [`bridge.site_to_site_enabled`](configuration.md#bridge) is absent or `true`.
  `opted_out` means `bridge.site_to_site_enabled: false`: the bridge serves no
  tunnel whatever the pull says.
- `tunnels`: optional, at most 256 entries (`SiteToSiteStatusTunnel`), one per
  tunnel of the bridge's last applied block, in the order of the pull. An
  absent `tunnels`, a `null` and an empty array all mean no entries. An
  `opted_out` report carries none, and plexd omits the member when it has no
  entry. Each entry carries `id`, the tunnel's UUID, and `health`, `up` or
  `down`; then `reason` exactly when `health` is `down`, `established` exactly
  when it is `up`, and, only when it is `up`, `public_key`, the public key of a
  `wireguard` tunnel's interface in 44 characters of standard base64. plexd
  sends `public_key` for a `wireguard` tunnel that is up and never for an
  `ipsec` or `openvpn` one. `established` is `true` when the remote site
  answers: for a `wireguard` tunnel the latest handshake with the remote peer
  is at most 180 seconds old, for an `ipsec` tunnel the IKE and child security
  associations stand, and for an `openvpn` tunnel the peer is connected. A
  reason is a token matching `^[a-z][a-z0-9_]{0,62}$`; the tokens plexd sends
  are listed on [Site-to-Site VPN](../bridge/site-to-site-vpn.md). Besides the
  contract's tokens, plexd sends `invalid_tunnel`, `setup_failed` and
  `key_unavailable`, which the control plane stores verbatim like any token of
  the grammar.

The control plane decodes the body with unknown members refused, of the report
and of each entry. A body that is not one JSON object, an unknown member, data
after the report, a missing or `null` `state`, a value outside the two states,
more than 256 entries, and an entry with a missing, malformed or zero `id`,
without `health`, with a `health` outside its values, a reason outside the
grammar, a malformed `public_key`, an `established` that is not a boolean, or a
member the presence rules above forbid or require each answer
`400 malformed_site_to_site_status`. An `opted_out` report with entries and an
`id` that repeats an earlier entry each answer
`400 invalid_site_to_site_status`. The `detail` names the entry by index, as
`tunnels[3].reason is required while health is down`, and never repeats a
value of the body. A member of an entry sent as `null` reads as omitted.
`ReportSiteToSiteStatus` validates nothing, because the reporter builds only
the shapes the contract admits: it reports no tunnel whose `id` is no UUID in
canonical form or repeats an earlier one.

**Response** (`200 OK`, `SiteToSiteStatusResponse`):

```json
{
  "accepted_at": "2026-11-18T10:15:30.123Z"
}
```

`accepted_at` is the server receive time. Every answer carries
`Cache-Control: no-store`.

**Cadence.** plexd reports from a loop of its own, started in bridge mode,
whether or not the bridge opts out. It sends the report once right after each
start, without waiting for the first state pull and so without entries; on
every change of an entry's `id`, `health`, `reason`, `public_key` or
`established`, at most once per 5 s; and once per `heartbeat.interval`
(default 30s). A change of `established` alone raises no signal of its own, so
it reaches the control plane with the next pull or the next tick, at most one
interval late. The state comes from the local configuration, which plexd reads
once per start, so a changed `bridge.site_to_site_enabled` takes effect, and is
reported, with the restart. A failed report is not retried within its tick.
plexd sends nothing at shutdown, and a node outside bridge mode sends nothing
at all.

**Sticky state, aging entries.** The control plane keeps the latest state per
node and never ages it, so a bridge that reported `opted_out` and went offline
stays opted out until it reports `enabled`. Each report replaces the tunnel
entries of the one before, and a bridge that has not reported for three
heartbeat intervals of its Domain, 90 seconds under the default policy, has its
tunnels read `stale`. Every report renews that window, a repeat that changes
nothing included, so the report once per interval is load-bearing. An entry
whose `id` is no tunnel of the bridge Resource is ignored. The control plane
derives each tunnel's state from the latest report: `established` while the
tunnel is up and its remote site answers, `connecting` while it is up and the
remote site does not answer, `down` with the reason, `stale`, `not_reported` or
`opted_out`. The report never gates serving: a bridge serves as the pull says
while a report fails or the control plane does not serve the operation.

**Errors** are RFC 9457 `application/problem+json` bodies with a machine-readable `code`:

| Status | Problem `code` | Meaning | plexd behavior |
|---|---|---|---|
| `200 OK` | — | Report accepted; body is a `SiteToSiteStatusResponse` | Logged at Debug as `accepted` on every send; also at Info as `reported` for the first accepted send, and once at Info after a not-served phase |
| `400 Bad Request` | `malformed_site_to_site_status` | Body is not one JSON object, carries an unknown member or data after the report, misses `state` or sends it as `null` (`detail` `state is missing`), names a `state` outside the two (`detail` `state is not one of enabled and opted_out`), carries more than 256 entries (`detail` `tunnels carries more than 256 entries`), or an entry that breaks a member rule or the presence rules (`detail` such as `tunnels[0].established is required while health is up`) | Logged at Warn as `send failed` on every send; the next tick sends the report again |
| `400 Bad Request` | `invalid_site_to_site_status` | An `opted_out` report with entries (`detail` `an opted-out bridge reports no tunnels`) or an `id` that repeats an earlier entry (`detail` such as `tunnels[1].id repeats tunnels[0].id`) | Logged at Warn as `send failed`; the next tick sends the report again |
| `401 Unauthorized` | `unauthorized`, `nsk_invalid`, `nsk_revoked` | NSK bearer credential missing, invalid, or revoked | Logged at Warn as `send failed`; the next tick sends the report again. Once the heartbeat has parked the agent on the refused credential, no request leaves and the failure is logged at Debug |
| `403 Forbidden` | `node_id_mismatch` | The NSK belongs to a different node than the path | Logged at Warn as `send failed`; the next tick sends the report again |
| `404 Not Found` | `site_to_site_status_node_gone` | The node was removed while the request ran | Logged at Warn as `rejected, this node was removed` on every send; plexd keeps reporting every interval |
| `404 Not Found` | any other, or none | An older control plane that does not serve the operation | Logged once at Info as not served; plexd keeps reporting every interval and keeps serving as the pull says |
| `413 Payload Too Large` | `site_to_site_status_body_too_large` | Body exceeds 64 KiB | Logged at Warn as `send failed`; the next tick sends the report again |
| `500 Internal Server Error` | `internal` | Server error, for example a failed write of the report | Logged at Warn as `send failed`; the next tick sends the report again |
| `501 Not Implemented` | `site_to_site_status_not_provisioned` | The control plane has not provisioned the operation: its recording service is not wired | Logged once at Info as not served; plexd keeps reporting every interval and keeps serving as the pull says |

`api.IsSiteToSiteStatusNotServed` classifies the two not-served answers: a
`404` with any code but `site_to_site_status_node_gone`, and a `501` carrying
`site_to_site_status_not_provisioned`. A `404 site_to_site_status_node_gone`
is the operation's own answer, a verdict on the node rather than a missing
route, so it is false. A `501` with any other code is an ordinary failure and
logged at Warn. No answer stops the reporter, and none changes what the bridge
serves.

## Policy Status

### PUT /v1/nodes/{node_id}/policy-status

Reports what the node did with the policy block of its
[state pulls](#get-v1-nodes-node-id-state): whether it enforces, which ruleset
it applied, which ruleset its latest apply failed on and why, and how many
packets and bytes its default deny dropped. Without the report the control
plane cannot tell a ruleset the node applied from one it refused, because a
node that refuses a revision keeps its previous ruleset while the pull goes on
serving the new one. The control plane keeps the latest report per node and
derives the node's policy status from it. A report that changes what the node
applied, rejected or enforces also appends a policy transition to the log of
the node's Project. See
[Policy status report](../networking/network-policy.md#policy-status-report)
for how plexd builds and sends it.

**Request body** (`PolicyStatusRequest`, at most 1 MiB):

```json
{
  "enforcement": "enforcing",
  "applied": {
    "fingerprint": "j7Hn2mF0oQ9rXcV8yZ1aB4cD6eF8gH0iJ2kL4mN6oM0=",
    "revisions": [
      { "policy_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1", "revision_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1" },
      { "policy_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d2", "revision_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c7" }
    ]
  },
  "rejected": {
    "fingerprint": "q7vZ4Zx0d8nU1m3oW5bJk2pQ9rT6yH4sL0aE8cV1fG4=",
    "revisions": [
      { "policy_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1", "revision_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c2" },
      { "policy_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d2", "revision_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c7" }
    ],
    "reason": "policy: enforce: policy: invalid ruleset: policy: rule 0: unsupported action \"deny\""
  },
  "drops": { "packets": 5, "bytes": 500 }
}
```

A node that applied a pull with `policy: null` sends `applied` without a
fingerprint, and a node with enforcement off sends `enforcement` alone:

```json
{ "enforcement": "enforcing", "applied": { "revisions": [] }, "drops": { "packets": 0, "bytes": 0 } }
```

```json
{ "enforcement": "disabled" }
```

- `enforcement`: required, one of `enforcing`, `disabled` and `unavailable`.
  `enforcing` means plexd programs the rulesets it applies, with its default
  deny after them; `disabled`, that `policy.enabled` is `false`; and
  `unavailable`, that enforcement is on but the platform has no firewall
  backend.
- `applied`: the ruleset the node applied last, as the `fingerprint` and the
  `revisions` of the pull's `policy` block, echoed byte for byte. `revisions` is
  required and holds at most 4096 pairs. `fingerprint` is absent, and
  `revisions` is `[]`, when the pull the node applied carried `policy: null`.
  `applied` is absent while the node has applied no pull's block since plexd
  started; plexd also leaves it out for an applied block without a fingerprint,
  which it cannot echo.
- `rejected`: the ruleset the node's latest apply failed on, as its
  `fingerprint` and `revisions`, and `reason`, all required. `reason` is
  plexd's error text, 1 to 1024 bytes of UTF-8 without control characters.
  plexd reports a ruleset its engine cannot translate and a failure of its
  firewall backend alike. Absent when the latest apply did not fail.
- `drops`: `packets` and `bytes`, both required integers of at least 0, that
  the node's default deny dropped since plexd last installed the ruleset. A
  counter below its previous value tells the control plane that the count
  restarted. It covers the `policy` block alone, not what a bridge drops under
  the `rules` of a user access provider. Linux and macOS send it; Windows does
  not, because WFP keeps no per-filter counters. Absent too while nothing is
  installed.

Each pair of `revisions` is `{policy_id, revision_id}`, in strictly ascending
`policy_id`, as the pull lists them. plexd echoes the ids as strings and never
parses them.

The control plane decodes the body with unknown members refused. A member of
the wrong JSON type, an unknown member or data after the report answers
`400 malformed_policy_status`; a missing or `null` required member and a value
that breaks a rule answer `400 invalid_policy_status`, with a `detail` naming
the member. `ReportPolicyStatus` sends a nil `revisions` as `[]`, on a copy,
and validates nothing else, because plexd builds only the shapes the contract
admits.

**Response** (`200 OK`, `PolicyStatusResponse`):

```json
{
  "accepted_at": "2026-11-13T10:15:30.123Z",
  "status": "rejected"
}
```

`accepted_at` is the server receive time the report is stored with. `status`
is the policy status the report derives against the ruleset the pull serves at
that moment, by the first matching condition:

| Condition | `status` |
|---|---|
| `enforcement` is not `enforcing` | `not_enforced` |
| `rejected` is present, the pull serves a `policy` block, and the rejected `fingerprint` equals the served one | `rejected` |
| `applied` is present and its `fingerprint` equals the served one; an `applied` without a fingerprint equals a pull that still carries `policy: null` | `applied` |
| Otherwise: the node has not yet reported the ruleset the pull serves | `pending` |

plexd logs `status` with each accepted report and acts on none of it.

**Cadence.** plexd reports from a loop of its own, never from inside the
reconcile cycle, so a slow control plane never delays a pull. It sends a report
on every change of what the node applied, rejected or enforces. On a tick of
`heartbeat.interval` (default 30s) it sends only when the drop counters moved
since the report the control plane accepted last, or when the last send
failed. A quiet node sends nothing, so the age of its last report is no
liveness signal. plexd sends one report at a time, nothing before its first
state pull, and nothing at shutdown: the contract defines no shutdown report,
and the control plane keeps the last one.

**Fresh state.** Every attempt builds the body from the node's current record
and counters, so a send after a failure carries the latest state, not the one
that failed. `ReportPolicyStatus` has no internal retry, and Go's HTTP
transport does not replay a `PUT`.

**Errors** are RFC 9457 `application/problem+json` bodies with a machine-readable `code`:

| Status | Problem `code` | Meaning | plexd behavior |
|---|---|---|---|
| `200 OK` | — | Report stored; body is a `PolicyStatusResponse` | Logged as `policy status: reported` at Info when what the node applied, rejected or enforces changed, at Debug when only the counters did; once at Info after a not-provisioned phase, that the control plane accepts reports |
| `400 Bad Request` | `malformed_policy_status` | The body is empty, is not one JSON object, carries a member of the wrong JSON type (a `policy_id` or `revision_id` that is not a UUID string, or a drop counter above the int64 range, included), an unknown member, or data after the report | Logged at Warn as `send failed`; the next tick sends again |
| `400 Bad Request` | `invalid_policy_status` | A required member is missing or `null`; `enforcement` is outside the three values; a `fingerprint` is not standard base64 of 32 bytes; a drop counter is negative; a `policy_id` or `revision_id` is zero; `revisions` are not strictly ascending by `policy_id` or hold more than 4096 pairs; or `reason` is empty, longer than 1024 bytes, not valid UTF-8, or carries a control character. The `detail` names the member | Logged at Warn as `send failed`; the next tick sends again |
| `401 Unauthorized` | `unauthorized`, `nsk_invalid`, `nsk_revoked` | NSK bearer credential missing, invalid, or revoked | Logged at Warn as `send failed`; the next tick sends again. Once the heartbeat has parked the agent on the refused credential, no request leaves and the failure is logged at Debug |
| `403 Forbidden` | `node_id_mismatch` | The NSK belongs to a different node than the path | Logged at Warn as `send failed`; the next tick sends again |
| `404 Not Found` | `policy_status_node_gone` | The node was removed while the report was in flight | Logged at Warn as `rejected, this node was removed` on every send; the next tick sends again |
| `404 Not Found` | any other, or none | A control plane that predates the report | Logged once at Info as not accepting reports; plexd sends no further report until it restarts, as the contract asks |
| `413 Payload Too Large` | `policy_status_body_too_large` | Body exceeds 1 MiB | Logged at Warn as `send failed`; the next tick sends again |
| `500 Internal Server Error` | `internal` | The report could not be recorded | Logged at Warn as `send failed`; the next tick sends again |
| `501 Not Implemented` | `policy_status_not_provisioned` | The control plane serves the operation, but its recording service is not wired | Logged once at Info as not provisioned; plexd sends again on every tick |
| `503 Service Unavailable` | `datastore_unavailable` | The control plane could not reach the store that holds the NSK; the answer carries `Retry-After` | Logged at Warn as `send failed`; the next tick sends again |

`api.IsPolicyStatusNotServed` classifies the `404` of a control plane without
the route: any code but `policy_status_node_gone`. Unlike the not-served
answers of the relay status report, that answer stops the reporter until plexd
restarts, as the contract asks.
`api.IsPolicyStatusNotProvisioned` classifies the `501` carrying
`policy_status_not_provisioned`, which does not stop it. A `501` with any other
code is an ordinary failure and logged at Warn.

## Desktop Status

### PUT /v1/nodes/{node_id}/desktop-status

Reports whether the node serves `desktop` sessions, and in which modes, so the
control plane issues no session the node would not serve. Before it issues one,
the control plane reads the report of the node behind the targeted Resource and
refuses the request for the session in three cases:

| Report | Answer to the request for a `desktop` session |
|---|---|
| none, because the node never reported | `409 desktop_not_served` |
| `state` is `opted_out` | `409 desktop_opted_out` |
| `modes` does not list the session's mode | `409 desktop_mode_not_offered` |

A report changes nothing about the sessions already issued: the control plane
revokes none, and a node that opted out afterwards declines their attaches with
`turned_off` (see [Session Activity](#session-activity)). plexsphere's agent
contract (`docs/reference/api/plexd-agent-contract.md` in
plexsphere/plexsphere) describes the report in "Desktop status", a part of its
section "Desktop sessions".

**Request body** (`DesktopStatusRequest`, at most 4 KiB). plexd sends one of two:

```json
{ "state": "enabled", "modes": ["current_screen", "new_desktop"] }
```

```json
{ "state": "opted_out" }
```

- `state`: required, one of `enabled` and `opted_out`. `opted_out` means the
  node's operator turned desktop sessions off: plexd reads `tunnel.enabled` or
  `tunnel.desktop_sessions_enabled` as `false` from its
  [configuration](configuration.md#tunnel). Otherwise it reports `enabled`.
- `modes`: the modes the node serves, each at most once. An `enabled` report
  lists at least one, and an `opted_out` report lists none; plexd leaves the
  member out there. `current_screen` shares the screen of whoever sits at the
  node. `new_desktop` starts a desktop of its own for the operating system user
  the session's target names. plexd lists both modes in every `enabled` report.

plexd serves desktop sessions on Linux on amd64 and arm64. On every other target
it sends no report, so the control plane answers `409 desktop_not_served` there.
A node without a screen reports `enabled` with both modes too, because the
contract has no third state. It declines its `current_screen` attaches with
`screen_unavailable`, and a node that cannot start a new desktop, or must not
start one for a user with user id 0, declines its `new_desktop` attaches with
`new_desktop_unavailable` and a detail that names the reason (see [Decline details](../desktop/desktop-sessions.md#decline-details)).

`ReportDesktopStatus` validates nothing and sends the request as passed.

**Response** (`200 OK`, `DesktopStatusResponse`):

```json
{
  "accepted_at": "2026-12-17T10:15:30.123Z"
}
```

`accepted_at` is the server receive time of the report.

**Cadence.** plexd sends the report once after each start. It reads its
configuration at start only, so a start is the only moment the report changes.
After a `5xx` answer or a transport error it sends the report again after 1 s,
and doubles the wait after each further failure up to 5 min, with up to 20 %
taken off each wait at random. A `200` and any `4xx` end the report until the
next start. Unlike the reports of a bridge, it is not repeated once per
`heartbeat.interval`, and the control plane never asks for it again.

**Sticky state.** The control plane keeps the latest report per node, bound to
the node's Resource, and every report replaces the one before it. It never ages
the `state`, so a node that reported `opted_out` and went offline stays opted
out until it reports `enabled`.

**Errors** are RFC 9457 `application/problem+json` bodies with a machine-readable
`code`. A `400` names the member in its `detail` and never repeats a value of the
body:

| Status | Problem `code` | Meaning | plexd behavior |
|---|---|---|---|
| `200 OK` | none | The report is stored; body is a `DesktopStatusResponse` | Sends the next report with the next start |
| `400 Bad Request` | `malformed_desktop_status_request` | The body is empty, is not one JSON object of the declared member types, carries a member other than `state` and `modes`, or carries data after the report | Logged once at Warn; plexd stops sending the report |
| `400 Bad Request` | `invalid_desktop_status` | `state` is missing or names neither state, `modes` names a mode outside the two or repeats one, an `enabled` report lists no mode, or an `opted_out` report lists one | Logged once at Warn; plexd stops sending the report |
| `401 Unauthorized` | `unauthorized`, `nsk_invalid`, `nsk_revoked` | NSK bearer credential missing, invalid, or revoked | Logged once at Warn; plexd stops sending the report |
| `403 Forbidden` | `node_id_mismatch` | The NSK belongs to a different node than the path | Logged once at Warn; plexd stops sending the report |
| `404 Not Found` | `desktop_status_node_gone` | The node was removed while the report was in flight | Logged once at Warn; plexd stops sending the report |
| `404 Not Found` | any other, or none | A control plane that predates the report, and so issues no `desktop` session | Logged once at Info; plexd stops sending the report |
| `413 Payload Too Large` | `desktop_status_body_too_large` | Body exceeds 4 KiB | Logged once at Warn; plexd stops sending the report |
| `500 Internal Server Error` | `internal` | The report is not stored, and the stored status stays as it was | Sends the report again with backoff |
| `501 Not Implemented` | `desktop_status_not_provisioned` | The deployment has not wired the desktop status | Sends the report again with backoff |

A `4xx` the table does not list, such as a `429`, ends the report too, and a
`5xx` it does not list is followed by another attempt.

`api.IsDesktopStatusNotServed` classifies the `404` of a control plane without
the route: any code but `desktop_status_node_gone`. Unlike the classifiers of
the bridge reports, it is false for the `501` of a deployment that has not wired
the report, because that answer does not end it.

## Desktop Relay Status

### PUT /v1/nodes/{node_id}/desktop-relay-status

Reports whether a bridge serves the desktop relay: TURN for the streams of
`desktop` sessions over UDP and, while its pull carries
[`bridge.desktop_relay`](#get-v1-nodes-node-id-state), over TLS under that
block's host. The control plane offers a bridge in the
[relay offer](#get-v1-nodes-node-id-sessions-session-id-desktop-relays) only
while its latest report is fresh and reads `serving`, and the bridge has a
public address. plexsphere's agent contract
(`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere)
describes the report in "Desktop relay status" and its `tls` member in "The
relay over TLS", parts of its section "Desktop sessions". See
[Desktop Relay Status Report](../bridge/desktop-relay.md#desktop-relay-status-report)
for how plexd derives the state from its relay.

**Request body** (`DesktopRelayStatusRequest`, at most 4 KiB) takes one of
three shapes:

```json
{ "state": "serving", "udp_port": 3478 }
```

```json
{ "state": "bind_failed", "udp_port": 3478 }
```

```json
{ "state": "opted_out" }
```

A bridge whose pull carries a relay host adds `tls` to a `serving` or
`bind_failed` report:

```json
{ "state": "serving", "udp_port": 3478, "tls": { "host": "relay.example.com", "port": 443, "state": "certificate_not_ready", "reason": "acme_not_issued" } }
```

- `state`: required, one of `serving`, `bind_failed` and `opted_out`, and it
  describes the relay over UDP alone, whatever becomes of the relay over TLS.
  `serving` means the relay answers TURN over UDP on `udp_port`;
  `bind_failed`, that plexd could not bind `udp_port`, as when another socket
  holds it; and `opted_out`, that
  [`bridge.desktop_relay_enabled`](configuration.md#bridge) is `false`, which
  turns off the relay over both transports.
- `udp_port`: the relay's UDP port, `bridge.desktop_relay_udp_port`, 1..65535.
  Required on `serving` and `bind_failed`, refused on `opted_out`, where plexd
  leaves it out.
- `tls`: the relay over TLS, `DesktopRelayStatusTLS`. plexd sends it with
  every `serving` or `bind_failed` report while its last applied pull carried
  a `bridge.desktop_relay` block whose host it claims or whose host is of one
  label, and never on `opted_out`. For a host of one label, which it does not
  claim, the member reads `certificate_not_ready` with `acme_not_issued`. It
  carries `host`, the block's host in lowercase; `port`,
  `bridge.desktop_relay_tls_port`; `state`, one of `serving`,
  `certificate_not_ready` and `bind_failed`; and `reason` beside
  `certificate_not_ready` alone. The reasons plexd sends are
  `acme_not_issued`, `acme_directory_invalid`, `acme_directory_not_allowed`
  and `acme_challenge_port_taken` (see
  [Reported States](../bridge/desktop-relay.md#reported-states)).

The control plane decodes the body with unknown members refused, of the report
and of `tls`. An empty body, an unknown member, a member of the wrong type and
data after the report answer `400 malformed_desktop_relay_status_request`. A
missing or unknown `state`, a `udp_port` missing on `serving` or `bind_failed`,
outside 1..65535 or present on `opted_out`, a `tls` on `opted_out`, and a `tls`
that misses `host`, `port` or `state`, names a `host` that is no exact DNS host
name, a `port` outside 1..65535 or a `state` outside its three, or carries a
`reason` beside another state or outside the reason grammar
`^[a-z][a-z0-9_]{0,62}$` answer `400 invalid_desktop_relay_status`. A `400`
names the member in its `detail` and never repeats a value of the body.
`ReportDesktopRelayStatus` validates nothing and sends the request as passed:
the reporter builds only these shapes.

**Response** (`200 OK`, `DesktopRelayStatusResponse`):

```json
{
  "accepted_at": "2026-12-22T10:15:30.123Z"
}
```

`accepted_at` is the server receive time of the report.

**Cadence.** plexd reports from a loop of its own, started in bridge mode
whether or not the bridge opts out. It sends the report at once when the loop
starts, since step 5e of `plexd up` set the state before, then at once on every
change of `state`, `udp_port` or the `tls` member, and once per
`heartbeat.interval` (default 30s). The interval restarts after every report
sent on a change, so an unchanged state never goes out twice in quick
succession. Before each periodic report plexd binds the UDP port again while
the last bind failed, so a port that was freed meanwhile reads `serving` in
that report. A failed report is not retried within its tick; the next change or
tick sends the state as it then is. plexd sends nothing at shutdown, because the
contract has no stopped state, and a node outside bridge mode sends nothing at
all.

**Aging.** The control plane keeps the latest report per node, and nothing of
it is sticky: a report is fresh for three heartbeat intervals of the node's
Domain, 90 s under the default policy, and a bridge whose report aged is
offered no more, whatever it reported. A node reports only for itself.

**Errors** are RFC 9457 `application/problem+json` bodies with a machine-readable
`code`. The `plexd behavior` column names the lines of
[Logging](../bridge/desktop-relay.md#logging), each with `component=bridge`; no
answer changes the cadence, and none touches the relay:

| Status | Problem `code` | Meaning | plexd behavior |
|---|---|---|---|
| `200 OK` | — | Report stored; body is a `DesktopRelayStatusResponse` | Logged at Debug as `desktop relay status: accepted`; once at Info as `desktop relay status: control plane accepts desktop relay status reports` after a not-served run |
| `400 Bad Request` | `malformed_desktop_relay_status_request` | The body is empty, is not one JSON object of the declared member types, carries a member other than `state`, `udp_port` and `tls`, carries a member inside `tls` other than `host`, `port`, `state` and `reason`, or carries data after the report | Logged at Warn as `desktop relay status: send failed` once per run of failures, then at Debug; the next change or tick sends the report again |
| `400 Bad Request` | `invalid_desktop_relay_status` | The report breaks a rule of `state`, `udp_port` or `tls` above | Logged at Warn as `send failed` once per run of failures, then at Debug |
| `401 Unauthorized` | `unauthorized`, `nsk_invalid`, `nsk_revoked` | NSK bearer credential missing, invalid, or revoked | Logged at Debug as `send failed`; the heartbeat names a refused node |
| `403 Forbidden` | `node_id_mismatch` | The NSK belongs to a different node than the path | Logged at Debug as `send failed` |
| `404 Not Found` | `desktop_relay_status_node_gone` | The node was removed while the report was in flight | Logged at Warn as `desktop relay status: rejected, this node was removed` on every send |
| `404 Not Found` | any other, or none | A control plane that predates the report, and so offers no relay | Logged once per run at Info as `desktop relay status: control plane does not accept desktop relay status reports, retrying every interval`; plexd keeps reporting every interval and keeps serving the relay |
| `413 Payload Too Large` | `desktop_relay_status_body_too_large` | Body exceeds 4 KiB | Logged at Warn as `send failed` once per run of failures, then at Debug |
| `500 Internal Server Error` | `internal` | The report is not stored, and the stored status stays as it was | Logged at Warn as `send failed` once per run of failures, then at Debug |
| `501 Not Implemented` | `desktop_relay_status_not_provisioned` | The deployment has not wired the desktop relay status | Logged at Warn as `send failed` once per run of failures, then at Debug |

A transport error is logged as a `5xx` is. A control plane that predates the
relay over TLS refuses a report with `tls` with
`400 malformed_desktop_relay_status_request`, but it sends no
`bridge.desktop_relay` block either, so plexd sends it no `tls`. While a
deployment rolls out, a replica of the previous release can still answer that
`400` to a bridge that holds the block; plexd keeps its cadence.

`api.IsDesktopRelayStatusNotServed` classifies the `404` of a control plane
without the route: any code but `desktop_relay_status_node_gone`. Unlike
`api.IsRelayStatusNotServed`, it is false for a `501`, which the reporter logs
as an ordinary failure.

## Edge PSK

### GET /v1/nodes/{node_id}/peers/{peer_node_id}/psk

Returns the pairwise WireGuard preshared key (PSK) of the edge between the node
and the peer `{peer_node_id}`, sealed under the node's NSK. The state pull never
carries a PSK, so plexd fetches one per edge from this operation and programs it
on the peer. The request has no body.

**Response** (`200 OK`) is `Content-Type: application/octet-stream`, not JSON:
the body is exactly 60 bytes (`api.EdgePSKEnvelopeSize`), the AES-256-GCM
envelope `<12-byte nonce> || <32-byte PSK ciphertext> || <16-byte GCM tag>`.
plexd refuses a body of any other length. The metadata rides in response
headers, and plexd refuses a response that lacks either `X-Plexsphere-PSK-*`
header:

| Header | Meaning |
|---|---|
| `X-Plexsphere-PSK-KID` | Key id of the NSK the envelope was sealed under. plexd holds one NSK, so the value selects nothing |
| `X-Plexsphere-PSK-Epoch` | The epoch of the PSK, bound into the additional authenticated data and used verbatim |
| `Cache-Control` | Always `no-store` |

plexd opens the envelope with AES-256-GCM under its 32-byte NSK, the same key
and layout as a [secret envelope](#secrets), but with this additional
authenticated data (AAD):

```text
plexsphere/mesh/edge-psk/v1|<node_id>|<peer_node_id>|<epoch>
```

`<node_id>` is this node's ID and `<peer_node_id>` the peer's, each trimmed and
lowercased; `<epoch>` is the `X-Plexsphere-PSK-Epoch` value exactly as served.
Binding the two IDs keeps a secret envelope (sealed with no AAD) or another
edge's envelope from opening as this edge's PSK. Binding the epoch makes the
header a trustworthy statement of the envelope's age. An envelope that does not
open is logged at Warn and installs nothing.

**Epoch rule.** plexd keeps the highest epoch it has accepted for each edge and
refuses an envelope whose epoch sorts below it, with a Warn line. The
comparison is a plain string comparison, which the fixed-width UTC epoch format
makes chronological, and an equal epoch is accepted. A mesh key rotation does
not rotate the NSK, so an older envelope would still open and reinstall a
retired key. The floor survives a change of the peer's public key and is
dropped when the peer leaves the `peers` block. It lives in memory. plexd
stores each envelope as served, still sealed under the NSK, with its epoch in
its [stored state](reconciliation.md#stored-state), and a restart that restores
the stored state opens the envelopes again and raises each edge's floor to the
stored epoch, so an older envelope is still refused. A node that restores no
stored state fetches every PSK again with no floor.

**Fetch rule.** plexd fetches a peer's PSK when the peer first appears in the
`peers` block of the [state pull](#get-v1-nodes-node-id-state), when its
`public_key` changes, and after this node completes its own key rotation. A
fetch that failed stays due, and once every peer's PSK is in hand, a pull with
an unchanged peer set sends no request. The fetches run on every successful
pull, in node ID order, before the reconcile handlers, so a new peer's PSK is
in hand when the WireGuard handler adds the peer in the same cycle. After its
own rotation, plexd keeps each old PSK on the device until the replacement
arrives. A `peer_psk_assigned` event only triggers a reconcile, and a fetch
that is still due runs on the pull it triggers. A PSK restored from the stored
state counts as fetched for its stored public key, so the first pull after a
restart fetches it only when the peer's key changed meanwhile. A peer whose
stored envelope did not open holds no PSK, so that pull fetches its PSK as for
a new peer.

When plexd has already programmed the peer under the public key the PSK was
fetched for, it installs the PSK by rewriting the peer's device entry with its
allowed IPs and the PSK, which leaves the device's endpoint for the peer as it
is. A failed install is logged at Warn and retried on the next pull without
another fetch. The WireGuard reconcile handler programs the PSK held for a
peer's current public key on every peer it adds or updates, so a PSK fetched
before its peer is programmed reaches the device that way. Keys, envelopes and
the NSK never reach a log line or an error.

plexd fetches edge PSKs only when its WireGuard interface came up and
[`wireguard.edge_psk`](configuration.md#wireguard) is true, the default. With
`edge_psk: false` it logs `edge psk disabled by wireguard.edge_psk` at Info and
programs no PSK. WireGuard needs the same PSK on both ends of a tunnel, and the
relay forwards UDP end to end, so an edge between a node that installs edge PSKs and one that
installs none fails, direct and relayed, until both ends match. During a
rolling upgrade, set `edge_psk: false` on the upgraded nodes and turn it back
on once every node of the Domain runs a plexd that installs edge PSKs.

**Errors** are RFC 9457 `application/problem+json` bodies with a machine-readable `code`:

| Status | Problem `code` | Meaning | plexd behavior |
|---|---|---|---|
| `200 OK` | — | Edge PSK envelope (octet-stream) with the headers above | Checked against the epoch floor, opened and installed; logged at Info as `wireguard: edge psk fetched` with `peer_id` and `epoch`. After a not-served phase, one Info line that the control plane serves edge PSKs |
| `401 Unauthorized` | `unauthorized`, `nsk_invalid`, `nsk_revoked` | NSK bearer credential missing, invalid, or revoked | Logged at Warn; the pass goes on to the next peer, and the next pull fetches again |
| `403 Forbidden` | `node_id_mismatch`, `node_deregistered` | The NSK belongs to a different node than the path, or this node was deregistered | Terminal for any code: logged at Error, and plexd sends no edge PSK request again until it restarts |
| `404 Not Found` | `peer_not_found` | The peer does not resolve to a live peer of the node's Domain yet, for example right after it registered | Logged at Debug; the pass goes on to the next peer, and the next pull retries |
| `404 Not Found` | any other, or none | An older control plane that does not serve the operation | Logged once at Info as not served; the pass stops, so such a control plane sees one request per pull |
| `409 Conflict` | `psk_not_ready` | The PSK of the edge has not been provisioned yet | Logged at Debug; the pass goes on to the next peer, and the next pull retries |
| `429 Too Many Requests` | `per_node_rate_limited` | Per-node fetch rate limit | Logged at Warn; the pass stops, and no pull fetches until `Retry-After` has passed (at least 1s) |
| `500 Internal Server Error` | — | Server error | Logged at Warn; the pass goes on to the next peer, and the next pull fetches again |
| `501 Not Implemented` | `psk_delivery_not_provisioned` | The control plane has not wired its PSK delivery | Logged once at Info as not served; the pass stops, so such a control plane sees one request per pull |

`api.IsEdgePSKNotServed` classifies the two not-served answers. A `501` with any
other code, a body that is not 60 bytes, or a missing header is an ordinary
failure: plexd logs it at Warn and goes on to the next peer. A transport error,
such as a refused connection or a request timeout, is logged at Warn and stops
the pass: it would meet every remaining peer the same way, and the fetches run
before the reconcile handlers, so a control plane that hangs costs one request
timeout per pull rather than one per peer.

## Uplink Status

### PUT /v1/nodes/{node_id}/uplink-status {#put-uplink-status}

Reports the state of the node's uplink listener, so the control plane lists only uplink Nodes that serve in its Areas' `uplinks`. See [The Status Report](../networking/uplink-node.md#the-status-report) for when plexd sends it.

**Request body** (`UplinkStatusRequest`, at most 4 KiB) takes one of four shapes:

```json
{ "state": "running", "listen_port": 8443, "bound_seconds": 30,
  "fingerprint": "WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo=", "addresses": ["192.168.10.5"] }
```

```json
{ "state": "stopped" }
```

```json
{ "state": "bind_failed", "listen_port": 8443 }
```

```json
{ "state": "not_consented" }
```

- `state`: required, one of `running`, `stopped`, `bind_failed` and `not_consented` (the constants `UplinkStateRunning`, `UplinkStateStopped`, `UplinkStateBindFailed` and `UplinkStateNotConsented`).
- `listen_port`: 1..65535. Required for `running` and `bind_failed`, forbidden otherwise.
- `bound_seconds`: whole seconds since the listener was bound, 0..315360000. Required for `running`, forbidden otherwise. The server anchors it on its own receive time.
- `fingerprint`: the SHA-256 of the listener key's public key in PKIX DER, 44 characters of padded standard base64. Required for `running`, forbidden otherwise.
- `addresses`: 1 to 8 distinct addresses a client can dial: not unspecified, loopback, multicast or link-local, without a zone. Required for `running`, forbidden otherwise.

The control plane refuses a body over 4 KiB with `413 uplink_status_body_too_large`, an unknown member, a `null`, a value outside its range or a malformed fingerprint or address with `400 malformed_uplink_status`, and a member the state requires or forbids, an address count outside 1..8, an address a client cannot dial or a repeated one with `400 invalid_uplink_status`. A path id other than the caller is `403 node_id_mismatch`. `ReportUplinkStatus` validates nothing, because plexd builds only these four shapes and clamps `bound_seconds` to 315360000.

**Response** (`200 OK`, `UplinkStatusResponse`):

```json
{ "accepted_at": "2026-12-05T10:15:30.123Z" }
```

`IsUplinkStatusNotServed` is true for a `404` whose code is not `uplink_status_node_gone`, and for `501 uplink_status_not_provisioned`: a control plane that does not serve the operation. `404 uplink_status_node_gone` means the node was removed.

## Uplink Access Keys

### GET /v1/nodes/{node_id}/uplinks/{uplink_node_id}/access-keys/{key_id} {#get-uplink-access-key}

Returns the secret of the access key `{key_id}` of the uplink Node `{uplink_node_id}`, sealed under the calling node's NSK. An uplink Node fetches the keys its own `serve` member names with its own id as `{uplink_node_id}`. A node that reaches the control plane through an uplink Node fetches the key an `uplinks` entry names with that entry's `node_id` as `{uplink_node_id}`. The request has no body.

**Response** (`200 OK`) is `Content-Type: application/octet-stream`: the AES-256-GCM envelope `<12-byte nonce> || <secret ciphertext> || <16-byte GCM tag>`, 60 to 284 bytes (`MinUplinkAccessKeyEnvelopeSize` and `MaxUplinkAccessKeyEnvelopeSize`), for a secret of 32 to 256 bytes. The header `X-Plexsphere-Uplink-Access-Key-Name` names the key, the user-id a client sends with the secret in `Proxy-Authorization: Basic`, and `Cache-Control` is `no-store`. `FetchUplinkAccessKey` returns an error wrapping `ErrUplinkAccessKeyEnvelope` for a body outside those bounds or a missing name header, and no error quotes the body.

plexd opens the envelope under its NSK with this additional authenticated data:

```text
plexsphere/tenancy/uplink-access-key/v1|<node_id>|<uplink_node_id>|<key_id>
```

The three ids are lowercase. A plaintext that is not 32 to 256 bytes of 0x21 to 0x7E is refused as an envelope that does not open.

| Status | Code | Meaning |
|---|---|---|
| `403` | `node_id_mismatch` | The path id is not the caller |
| `404` | `uplink_access_key_not_found` | The uplink Node serves no such key to the caller |
| `503` | `uplink_access_key_unavailable` | The key cannot be delivered now; plexd tries again with the next pull |

`IsUplinkAccessKeyNotServed` is true for a `404` whose code is not `uplink_access_key_not_found`, and for `501 uplink_access_key_not_provisioned`. See [Access Keys](../networking/uplink-node.md#access-keys).

## Agent Settings Status

### PUT /v1/nodes/{node_id}/agent-settings-status {#put-agent-settings-status}

Reports what the node did with the `agent_settings` block of its pull, key by key, as the "Agent settings" section of plexsphere's [agent contract](https://github.com/plexsphere/plexsphere/blob/b6d5688149a6f30e55ad1a9b346ac5263cf0a47c/docs/reference/api/plexd-agent-contract.md#agent-settings) describes it. See [The report](agent-settings.md#the-report) for when plexd sends it.

**Request body** (`AgentSettingsStatusRequest`, at most 16 KiB):

```json
{
  "revision": "3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c",
  "accepts": true,
  "settings": [
    {"key": "log_level", "source": "control_plane", "state": "applied", "value": "debug"},
    {"key": "heartbeat_interval", "source": "default", "state": "not_delivered", "value": "30s"},
    {"key": "reconcile_interval", "source": "local", "state": "pinned", "value": "1m0s"},
    {"key": "proxy", "source": "local", "state": "rolled_back", "detail": "no state pull succeeded within 2m0s"},
    {"key": "uplink_choice", "source": "default", "state": "not_delivered"},
    {"key": "discovery_enabled", "source": "default", "state": "invalid", "value": "true", "detail": "not a boolean"},
    {"key": "stun_servers", "source": "control_plane", "state": "applied", "value": "stun.site.example:3478,[2001:db8::1]:3478"},
    {"key": "ntp_servers", "source": "default", "state": "failed", "detail": "could not open 127.0.0.1:123: bind: address already in use"}
  ]
}
```

- `revision`: the `revision` of the last block plexd processed, 64 lowercase hex characters. Absent while plexd processed no block.
- `accepts`: `false` when the host refuses every delivered setting with `agent_settings.accept: false`.
- `settings`: 0 to 8 entries, each key at most once. plexd always sends eight, one per key in the order `log_level`, `heartbeat_interval`, `reconcile_interval`, `proxy`, `uplink_choice`, `discovery_enabled`, `stun_servers`, `ntp_servers`. Each entry names its `key`, the `source` of the value in force (`default`, `local` or `control_plane`), its `state` and, except for `proxy`, the `value` in force, at most 1024 bytes: a log level by name, an interval as a Go duration of whole seconds such as `30s`, `true` or `false`, node ids joined by commas, STUN servers joined by commas, each in the canonical `host:port` form, or NTP servers joined by commas, such as `ntp1.site.example,2001:db8::1`. `ntp_servers` carries no `value` while no list is in force. An entry in state `invalid`, `failed` or `rolled_back` carries a `detail`, at most 256 bytes without a control character.

The states are `not_delivered`, `applied`, `pinned`, `refused`, `invalid`, `failed` and `rolled_back`. The contract also defines `pending_restart`, and plexd never reports it: every key applies while plexd runs. The control plane holds a report to these rules: `applied` needs the source `control_plane` and `accepts: true`, `pinned` needs the source `local`, `refused` needs `accepts: false`, a `detail` belongs only to the three states above, `proxy` carries no value, and every other value parses for its key.

The control plane refuses a request without an NSK-authenticated node with `401`, a path id other than the caller with `403 node_id_mismatch`, a body over 16 KiB with `413 agent_settings_status_body_too_large`, a body that does not decode into the report, an empty body, an unknown member, a key, source or state outside its values, more than 8 entries or data after the report with `400 malformed_agent_settings_status`, and a report that breaks a rule above with `400 invalid_agent_settings_status`, whose `detail` names the member, such as `settings[0].source`, and never the value. A node removed while the report ran answers `404 agent_settings_status_node_gone`. `ReportAgentSettingsStatus` validates nothing, because the agent settings manager builds only reports within these rules. A control plane that predates `ntp_servers` does not know the key and answers every report of plexd with `400 malformed_agent_settings_status`, so upgrade the control plane before the nodes. plexd sends a refused report again only when the report changes or plexd starts (see [The report](agent-settings.md#the-report)).

**Response** (`200 OK`, `AgentSettingsStatusResponse`):

```json
{ "accepted_at": "2026-12-12T10:15:30.123Z" }
```

`IsAgentSettingsStatusNotServed` is true for a `404` whose code is not `agent_settings_status_node_gone`, and for `501 agent_settings_status_not_provisioned`: a control plane that does not serve the operation.

## Proxy Passwords

### GET /v1/nodes/{node_id}/proxy-passwords/{password_id} {#get-proxy-password}

Returns the password `{password_id}` of the proxy the node's `agent_settings` block delivers, sealed under the calling node's NSK. plexd fetches it when a delivered `proxy` names a `password_id` it does not hold, once per pull under a budget of 20 s. The request has no body.

**Response** (`200 OK`) is `Content-Type: application/octet-stream`: the AES-256-GCM envelope `<12-byte nonce> || <password ciphertext> || <16-byte GCM tag>`, 29 to 284 bytes (`MinProxyPasswordEnvelopeSize` and `MaxProxyPasswordEnvelopeSize`), for a password of 1 to 256 bytes. `Cache-Control` is `no-store`. `FetchProxyPassword` returns an error wrapping `ErrProxyPasswordEnvelope` for a body outside those bounds, and no error quotes the body.

plexd opens the envelope under its NSK with this additional authenticated data:

```text
plexsphere/tenancy/agent-proxy-password/v1|<node_id>|<password_id>
```

Both ids are lowercase. The additional data keeps the envelope apart from an uplink access key, a Secret and an edge PSK sealed under the same NSK, so none of them opens in the place of another. A plaintext that is not 1 to 256 bytes is refused as an envelope that does not open. plexd presents the password with the user name of the proxy's `url` as `Proxy-Authorization: Basic`, and keeps the envelope, still sealed under its NSK, in `agent-settings.json` while the confirmed proxy, the proxy on trial or the last rolled-back proxy names its id (see [Stored settings](agent-settings.md#stored-settings)).

| Status | Code | Meaning |
|---|---|---|
| `403` | `node_id_mismatch` | The path id is not the caller |
| `404` | `proxy_password_not_found` | The id is not the password of the proxy now effective for the caller: another node's password, a password since replaced or removed, or any id while no proxy with a password applies. plexd reports `proxy` as `failed` with `proxy password not found` |
| `503` | `proxy_password_unavailable` | The control plane cannot seal the password now. plexd reports `proxy` as `failed` with `proxy password fetch failed` and fetches again at the next pull |

The control plane leaves an `agent_settings.proxy_password.fetch` audit row for every fetch. `IsProxyPasswordNotServed` is true for a `404` whose code is not `proxy_password_not_found`, and for `501 proxy_password_not_provisioned`; plexd then reports `proxy` as `failed` with `control plane does not serve proxy passwords`. See [Applying a delivered setting](agent-settings.md#applying).

## Time Server Status

### PUT /v1/nodes/{node_id}/time-server-status {#put-time-server-status}

Reports whether a node the pull marks as a time server answers the time queries of other machines, as the "Time servers" section of plexsphere's [agent contract](https://github.com/plexsphere/plexsphere/blob/b6d5688149a6f30e55ad1a9b346ac5263cf0a47c/docs/reference/api/plexd-agent-contract.md#time-servers) describes it. See [The Status Report](../networking/time-server.md#the-status-report) for how plexd derives the state.

**Request body** (`TimeServerStatusRequest`, at most 4 KiB):

```json
{ "state": "serving" }
```

`state` is required and the only member. plexd sends the first of these states that holds:

| `state` | It holds when |
|---|---|
| `opted_out` | [`time_server.enabled`](configuration.md#time-server) is `false` |
| `no_ntp_servers` | plexd has no list of NTP servers to use: none is delivered, the host pins `ntp_servers` or refuses every delivered setting, or plexd cannot use the delivered value and holds no earlier list |
| `bind_failed` | plexd has a list and could not open UDP port 123 on at least one address of the host. A list whose `127.0.0.1` did not open reads `bind_failed` too, on Windows also while the Windows Time service is not disabled |
| `unsynchronised` | The port is open, and plexd has no time it trusts |
| `serving` | plexd answers time queries |

`ReportTimeServerStatus` validates nothing and sends the request as passed: the reporter sends only these states.

**Response** (`200 OK`, `TimeServerStatusResponse`):

```json
{ "accepted_at": "2026-12-29T10:15:30.123Z" }
```

`accepted_at` is the server receive time of the report.

**Cadence.** plexd reports from a loop of its own, on every node. It sends the report at once when the loop starts, at once on every change of the state, and once per `heartbeat.interval` (default 30s), or per `heartbeat_interval_seconds` when the [agent settings](agent-settings.md#the-settings) deliver one. While the pull does not mark the node, plexd sends nothing. A failed report is not retried within its tick; the next change or tick sends the state as it then is. plexd sends nothing at shutdown, because the contract has no stopped state. The mark applies before the agent settings of the same pull, so a pull that carries the first mark and the first list can draw one `no_ntp_servers` report before the state that lasts.

**Aging.** The control plane keeps the latest report per node. A report not repeated within three heartbeat intervals of the node's Domain, 90 s under the default policy, ages, and the node then reads `report_stale`.

**Errors** are RFC 9457 `application/problem+json` bodies with a machine-readable `code`. The `plexd behavior` column names log lines with `component=timeserver`. No answer changes the cadence, and none touches the time server:

| Status | Problem `code` | Meaning | plexd behavior |
|---|---|---|---|
| `200 OK` | — | Report stored; body is a `TimeServerStatusResponse` | Logged at Debug as `time server status: accepted`; once at Info as `time server status: control plane accepts time server status reports` after a not-served run |
| `400 Bad Request` | `malformed_time_server_status` | The body is empty, is not one JSON object, carries a member other than `state`, misses `state` or names an unknown one, or carries data after the report | Logged at Warn as `time server status: send failed` once per run of failures, then at Debug; the next change or tick sends the report again |
| `401 Unauthorized` | `unauthorized`, `nsk_invalid`, `nsk_revoked` | NSK bearer credential missing, invalid, or revoked | Logged at Debug as `send failed`; the heartbeat names a refused node |
| `403 Forbidden` | `node_id_mismatch` | The NSK belongs to a different node than the path | Logged at Debug as `send failed` |
| `404 Not Found` | `time_server_status_node_gone` | The node was removed while the report was in flight | Logged at Warn as `time server status: rejected, this node was removed` on every send |
| `404 Not Found` | any other, or none | A control plane that predates the mark, or a replica of one during a rolling update | Logged once per run at Info as `time server status: control plane does not accept time server status reports, retrying every interval`; plexd keeps reporting every interval and keeps serving |
| `413 Payload Too Large` | `time_server_status_body_too_large` | Body exceeds 4 KiB | Logged at Warn as `send failed` once per run of failures, then at Debug |
| `500 Internal Server Error` | `internal` | The report is not stored | Logged at Warn as `send failed` once per run of failures, then at Debug |
| `501 Not Implemented` | `time_server_status_not_provisioned` | The deployment has not wired the time server status | Logged at Warn as `send failed` once per run of failures, then at Debug |
| `503 Service Unavailable` | `datastore_unavailable` | The control plane cannot check the credential now | Logged at Warn as `send failed` once per run of failures, then at Debug |

A transport error is logged as a `5xx` is. `api.IsTimeServerStatusNotServed` classifies the `404` of a control plane without the route: any code but `time_server_status_node_gone`. It is false for a `501`.

## Reconciliation & State

### GET /v1/nodes/{node_id}/state

Called at `reconcile.interval` (default 60s), or at the `reconcile_interval_seconds` the
[agent settings](agent-settings.md#the-settings) deliver in its place, and on SSE reconnection. Returns the
`NodeStateSnapshot` envelope. Every block key is always present; a `null` value
means "block not populated" — the differ compares by presence, not by field
absence. plexd sends a nonce with every pull and checks the signature header of
the answer before it applies anything (see [Signed pull](#signed-pull)).

**Response** (`200 OK`):

```json
{
  "mesh_ip": "10.99.0.1",
  "peers": [
    {
      "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
      "mesh_ip": "10.99.0.2",
      "public_key": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
      "fallback_endpoint": "203.0.113.2:51820",
      "fallback_endpoints": ["203.0.113.2:51820", "203.0.113.3:51820"],
      "endpoint_candidates": ["192.0.2.10:51820"],
      "routed_subnets": ["10.50.0.0/16"]
    },
    {
      "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2",
      "mesh_ip": "10.99.0.3",
      "public_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
      "endpoint": "198.51.100.20:51820"
    }
  ],
  "reachability": {
    "state": "healthy",
    "last_heartbeat_at": "2026-01-01T00:00:00Z",
    "changed_at": "2026-01-01T00:00:00Z"
  },
  "policy": {
    "revision_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1",
    "fingerprint": "j7Hn2mF0oQ9rXcV8yZ1aB4cD6eF8gH0iJ2kL4mN6oM0=",
    "rules": [
      { "protocol": "any", "source_cidr": "10.99.0.0/24", "destination_cidr": "10.99.0.0/24" },
      { "protocol": "tcp", "source_cidr": "10.99.0.0/24", "destination_cidr": "0.0.0.0/0", "ports": { "from": 443, "to": 443 }, "log": true },
      { "protocol": "tcp", "source_cidr": "fd00:99::/64", "destination_cidr": "fd00:99::/64", "ports": { "from": 443, "to": 443 } }
    ],
    "revisions": [
      { "policy_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1", "revision_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1" },
      { "policy_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d2", "revision_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c7" }
    ]
  },
  "bridge": {
    "relay": {
      "enabled": true,
      "listen_port": 51820,
      "assignments": [
        {
          "peer_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
          "fallback_endpoint": "203.0.113.1",
          "fallback_endpoint_port": 51820
        }
      ],
      "relay_peers": [
        {
          "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b4",
          "public_key": "BAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiM="
        }
      ]
    },
    "user_access": null,
    "ingress": null,
    "site_to_site": null,
    "desktop_relay": null
  },
  "state": {
    "metadata": [
      { "key": "environment", "value": "production" },
      { "key": "region", "value": "eu-west-1" }
    ],
    "data": [
      { "key": "app/config", "value": "{\"log_level\":\"info\",\"max_conns\":100}" }
    ],
    "reports": []
  },
  "reports": {
    "metadata": [],
    "data": [],
    "reports": []
  },
  "executions": [
    {
      "execution_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1",
      "action": "diagnostics.collect",
      "type": "builtin",
      "parameters": { "include_network": true },
      "status": "pending",
      "requested_at": "2026-01-01T00:00:00Z",
      "expires_at": "2026-01-01T00:05:00Z"
    }
  ],
  "sessions": [
    {
      "session_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1",
      "jti": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1",
      "kind": "tcp",
      "target": { "tcp": { "host": "10.99.0.2", "port": 22 } },
      "expires_at": "2026-01-01T01:00:00Z",
      "idle_timeout_seconds": 900
    }
  ],
  "secrets": [
    { "name": "api-token", "version": 1 },
    { "name": "db-password", "version": 2 }
  ],
  "signing_key": {
    "key_id": "signing-domain-0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1-1767225600000000000",
    "public_key": "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
    "key_changes": []
  },
  "hooks": [
    { "name": "backup-db", "version": 2, "checksum": "REA9yHQRkMbFu76wJTDLSMvpMnUd9WeDatQzSknU1Qg=" },
    { "name": "rotate-logs", "version": 1, "checksum": "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=" }
  ],
  "dns": {
    "search_domain": "openstack.lab.internal",
    "zones": ["lab.internal", "openstack.lab.internal"],
    "hosts": [
      { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", "fqdn": "db-1.openstack.lab.internal", "mesh_ip": "10.99.0.2" },
      { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", "fqdn": "db-2.openstack.lab.internal", "mesh_ip": "10.99.0.3" },
      { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3", "fqdn": "web-1.openstack.lab.internal", "mesh_ip": "10.99.0.1" }
    ],
    "records": [
      { "fqdn": "_postgres._tcp.openstack.lab.internal", "type": "SRV", "target": "db.lab.internal", "priority": 0, "weight": 5, "port": 5432 },
      { "fqdn": "db.lab.internal", "type": "A", "address": "10.20.0.5" }
    ],
    "reverse_zones": ["0.99.10.in-addr.arpa"],
    "forwarding": {
      "forward_zones": [
        { "zone": "2.0.192.in-addr.arpa", "resolvers": ["10.1.2.3"] },
        { "zone": "corp.example.com", "resolvers": ["10.1.2.3", "10.1.2.4"] },
        { "zone": "corp.local", "resolvers": ["10.1.2.5"] }
      ],
      "catch_all": ["10.1.2.53"]
    }
  },
  "failure_detection": {
    "detect_after_seconds": 15
  },
  "shared_subnets": [
    {
      "subnet": "10.50.0.0/16",
      "bridges": [
        "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
        "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2"
      ]
    }
  ],
  "area": {
    "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1a1",
    "border": false,
    "routes": [
      {
        "area_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1a2",
        "prefixes": ["10.60.0.0/16", "10.99.0.128/25"],
        "via": [
          "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
          "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2"
        ]
      }
    ]
  },
  "state_freshness": {
    "max_age_seconds": 86400
  },
  "uplink": {
    "serve": {
      "listen_port": 8443,
      "allowed_sources": ["192.168.10.0/24"],
      "access_keys": [{"id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1", "name": "site-a"}],
      "destinations": [{"host": "releases.example.com", "port": 443}]
    },
    "uplinks": []
  },
  "agent_settings": {
    "revision": "3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c3f1c",
    "log_level": "warn",
    "reconcile_interval_seconds": 30,
    "proxy": {
      "url": "https://ops@proxy.example.com:3128",
      "password_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b7"
    },
    "stun_servers": ["stun.site.example:3478"],
    "ntp_servers": ["ntp1.site.example", "2001:db8::1"]
  },
  "plexd_release": {
    "version": "v0.46.0",
    "download_url": "https://plexsphere.example.com/downloads/plexd",
    "checksums": [
      {"platform": "linux-amd64", "sha256": "9f2c0e6a3b1d4f5e6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f"}
    ]
  },
  "time_server": {
    "serve": true
  }
}
```

`mesh_ip` is the mesh address the node must use, read from the node's row on
every pull, as the "Mesh address" section of plexsphere's agent contract
(`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere)
describes it. It is the address `POST /v1/register` returned until a Domain
admin moves the node, which the control plane does only while the node's
latest heartbeat declared `mesh_readdress` (see
[Heartbeat](#post-v1-nodes-node-id-heartbeat)). The control plane publishes no
event for a move, so the node learns its new address with its next pull. A
control plane that predates the member leaves the key out, which decodes to the
empty string, and the node keeps its address; a value of another JSON type
fails the pull's decode, as it does for `peers`. plexd reads the member on every
successful pull, drift or not. An address it applies replaces the one on the
mesh interface in place, moves the holders of the address with it and is
written into `identity.json`, so a restart starts from it. plexd refuses a value
that is no IP address or is unspecified, loopback or multicast, and the
WireGuard manager refuses one that is not IPv4, is link-local, or lies outside
the mesh prefix the interface was set up with. The member is not desired state: the differ neither stores nor
compares it. See [Mesh address changes](../networking/wireguard.md#mesh-address-changes).

A peer's `endpoint` is its direct WireGuard endpoint as `host:port` (an IPv6
host in brackets), the address the peer last reported through
[`PUT /v1/nodes/{node_id}/endpoint`](#put-v1-nodes-node-id-endpoint). It is
absent while the peer has no fresh NAT observation.

A peer's `endpoint_candidates` lists, as `host:port` strings, first the peer's
peer-observed endpoints, sorted by address and port. A peer-observed endpoint is
an address and port at which at least two live nodes of the Domain reported,
through [`POST /v1/nodes/{node_id}/handshakes`](#post-v1-nodes-node-id-handshakes),
a direct WireGuard handshake with the peer that completed within the Domain's
endpoint TTL. A handshake at one of the peer's relays (see `fallback_endpoints`
below) never counts. The control plane leaves one out when it equals the peer's
`endpoint`, one of its relays, one of its local candidates or an earlier entry, or when it
has port 0, a zone, or a loopback, link-local, multicast or unspecified address.
The peer's last accepted, unexpired local candidates from
[`PUT /v1/nodes/{node_id}/endpoint-candidates`](#put-v1-nodes-node-id-endpoint-candidates)
follow, in the order the peer sent them. The list holds at most 8 entries: when
both together exceed 8, the control plane drops the trailing local candidates.
Only nodes of the peer's Domain receive them. The member is absent when no entry
remains, and on every control plane that does not deliver it. A control plane
older than peer-observed endpoints lists only the local candidates.

A peer's `fallback_endpoints` lists the peer's relays as `host:port` strings
(an IPv6 host in brackets), in dial order, at most 4. The first is the relay of
the peer's assigned bridge. The standby relays follow it, in the order the
control plane ranks them. `fallback_endpoint` is always the list's first entry,
and the only relay a control plane older than the list sends. Both nodes of a
pair receive the same list for each other, and the list never names this node.
When this node is the peer's assigned bridge, the list starts with the peer's
first standby relay.
Both members are absent when the list is empty. plexd takes a peer's relay set
from `fallback_endpoints` when the list holds an entry, and then ignores
`fallback_endpoint` without checking that the two agree. Otherwise the set is
`fallback_endpoint` alone, or empty. A `null` list reads as an absent one, and
a value that is not an array of strings fails the pull's decode. plexd does not
validate the entries, since the contract allows a hostname there, and does not
cap their number. It skips an empty or repeated entry. A change of the list,
its order included, is enough for the differ to update the peer, so a pull that
only changes a standby reaches the WireGuard handler.

A peer's `routed_subnets` lists, as CIDRs, the networks behind the site-to-site
tunnels of the peer's bridge Resource that the node routes through the peer,
each prefix once, sorted by address and then by prefix length: a subnet that
only that bridge's tunnels list in the Project, a shared site subnet on the
entry of its carrier alone, and no subnet of the node's own tunnels. Only the
nodes whose Resource belongs to the bridge Resource's Project receive it. The
member is absent when the list would be empty and is never carried by the
registration response, so a node programs it from its first pull. A subnet of
one bridge alone follows the stored tunnels whatever the bridge reports about
them, and a shared subnet follows the control plane's plan. plexd adds the
entries it accepts to the peer's allowed IPs, after the mesh address, and
routes them through the mesh interface; it removes both when a pull no longer
lists them. plexd takes a subnet that `shared_subnets` names from that block
and not from this list (see `shared_subnets` below), so it puts a shared subnet
on the allowed IPs of the bridge that holds it, whichever peer lists it here. It skips an
entry that is no IPv4 prefix or has host bits set, one that overlaps the Domain
mesh prefix, one inside a network of one of the host's interfaces and one that
repeats an earlier entry, each with a Warn. A route admits no traffic by
itself: a Policy rule whose `destination_cidr` lies inside the network does.
A change of the list, its order included, is enough for the differ to update
the peer. See [Routed subnets](../networking/wireguard.md#routed-subnets).

The pull carries no PSK: plexd fetches the pairwise PSK of each edge from
[`GET /v1/nodes/{node_id}/peers/{peer_node_id}/psk`](#edge-psk).

plexd tries a peer's endpoints in a fixed dial order and keeps the first one
that completes a WireGuard handshake: the candidates on a subnet this node is
also on, then `endpoint` when it is usable, then the remaining candidates, then
the peer's relays in the order of its set. A candidate or `endpoint` equal to a
relay is left out, so the relays always end the order whole and in set order,
the same on both sides of a pair. A direct endpoint or candidate is usable
when it parses as an IP address and a non-zero port, carries no IPv6 zone,
names an address that is not unspecified, loopback, multicast or link-local (an
IPv4-mapped IPv6 address is unmapped first), and lies outside the Domain mesh
prefix (the node's own mesh IP as a host /32 when registration returned no
usable `domain_mesh_cidr`). plexd leaves a refused one out of the order, and
logs a refused `endpoint` at Warn and refused candidates at Debug.
A change of `endpoint`, `fallback_endpoint` or `endpoint_candidates`,
the candidates' order included, is enough for the differ to update the peer.
plexd tries each entry for one trial, the WireGuard keepalive plus 5 s, and
holds every relay longer: it tries each relay, the first and each standby, as
long as the entries before the first relay took together. Two nodes behind hard
NATs are then on the first relay at the same time. When the order starts with
the relays, each relay gets one trial. With the default keepalive, a peer with
nine entries before its first relay reaches that relay after about 270 s, stays
on it for about 270 s, and starts over after about 540 s. Only a relayed peer,
one last seen connected over one of its relays, dials the standbys. Any other
peer walks its order only up to and including the first relay.

plexd never switches a peer connected on a direct path. On a node that holds no
failure-detection time, a peer that runs over a relay and received nothing for
one trial gets a probe through the tunnel, and plexd dials the next relay of the
peer's set, on a fresh WireGuard session, when nothing comes back from the probe
within 15 s. A node that holds one (see `failure_detection` below) probes each
relayed peer on every pass, silent or not, and dials the next relay once the
peer has been silent for the time less one pass, 14 to 15 s after its last
packet at the default 15 s. plexd also dials the next relay when the handshake
goes stale, or when a relay's hold passes without a handshake. The next relay
after the last is the first, and for a set of one it is the same relay again.
Both sides of a pair hold the same set and detect a dead relay in the same
window, so they reach the same standby without a pull. On a pull, a peer that
dials a relay and is relayed or not connected moves at once to the pull's first
relay, on a fresh WireGuard session, when the pull names relays but no longer
its relay, or names a new first relay that is not its relay. Otherwise, a relayed
peer whose relay the pull still names keeps it, connected or not, a standby it
moved to on its own included: a pull that still names the dead first relay
first does not move it back. A pull never moves a peer connected over a direct
path WireGuard roamed to; plexd tells that path from the device's endpoint,
which it can compare only with a relay that is an address. Any other peer that
is not connected starts its walk over when a pull changes it, even when the
pull only changes a standby. A relayed peer tries its direct entries again in a
direct retry when a pull adds a direct entry that the peer's order did not hold
and that did not leave it or fail a retry in the last 10 min, or when a change
of the node's own local networks makes one of them on-link. A pull that adds
such an entry and takes the relay away runs the retry first and ends it on the
pull's first relay. The retry tries each direct entry for 10 s on a fresh
WireGuard session, which cuts the relayed one, and a handshake over a direct
entry leaves the relay. With the 5 s pass of a node that holds no
failure-detection time, a retry that fails costs the pair 10 to 15 s per entry,
about 1 min with four entries and up to 2 min 15 s with nine. With the 1 s pass
of the default 15 s, it costs 10 to 11 s per entry, up to 44 s with four
entries and 1 min 39 s with nine. Either way the handshake back over the relay
takes about 5 s more. A relayed peer also walks its
direct entries again when the pull drops every relay or the peer, its key
rotates, plexd restarts, or WireGuard roamed it to a direct path that then
failed. A plexd that predates `fallback_endpoints` dials only
`fallback_endpoint`, and dials it again when it fails, so a pair with one such
side fails over only when the control plane names a new first relay.
See [Dial order](../networking/wireguard.md#dial-order),
[Endpoint selection](../networking/wireguard.md#endpoint-selection),
[Relay liveness probe](../networking/wireguard.md#relay-liveness-probe),
[Failure detection time](../networking/wireguard.md#failure-detection-time) and
[Direct retry](../networking/wireguard.md#direct-retry).

`bridge.relay` asks a bridge to relay WireGuard for the pairs that hold it
among their relays. A bridge listens only when both its local
[`bridge.relay_enabled`](configuration.md#bridge) is true and the block carries
`enabled: true`. It then binds UDP `listen_port`, which is authoritative, and
forwards among the peers of the same pull's `peers` block and the Nodes of
the block's `relay_peers`, routing each datagram by its WireGuard header. A
standby relay therefore carries a pair without holding its assignment.
`relay_peers` lists, each as `node_id` and `public_key`, the Nodes the relay
serves that are no peer of the pull: in a Domain with Areas the pull's `peers`
are the bridge's own Area, and `relay_peers` the Nodes of the other Areas
whose pairs the relay serves. plexd adds a relay peer whose `node_id` no peer
and no earlier relay peer carries, and a Node that moves between the two lists
keeps its sessions. A control plane that predates the member leaves it out,
which plexd reads as none. Without local consent a bridge logs a Warn and
opens no socket. A `null` block, or `enabled: false`, stops a running relay.
`assignments` lists the peers whose first relay is this bridge, each as
`peer_node_id` with the `fallback_endpoint` host and `fallback_endpoint_port`
it dials. A peer that holds this bridge only as a standby relay is not listed.
plexd decodes and carries the list, and the relay does not read it. A change of `enabled`, `listen_port`, an assignment or `relay_peers` is bridge
drift. A node outside bridge mode ignores the block. See
[NAT Relay](../bridge/nat-relay.md).

`bridge.user_access` lists the user access providers of the bridge Resource,
by `slug` ascending, and carries `enabled`, the control plane's switch, which
it sends as `true` on every block. A bridge serves the providers when `enabled`
is true and its local configuration does not opt out with
[`bridge.user_access_enabled: false`](configuration.md#bridge), and reports
each provider's state with the
[user access status report](#user-access-status). Each provider carries `id`,
`slug`, `kind` (`wireguard`, `tailscale` or `netbird`) and `rules`. A
`wireguard` provider also carries `listen_port`, `address_pool`, `max_devices`
and `devices`, each device with `id`, `slug`, `public_key` and `address`; the
bridge serves it on a WireGuard interface of its own with each device as a
peer. A `tailscale` or `netbird` provider carries `auth_secret_name`, the
Secret of the bridge's Project that holds its join key, which the bridge
fetches in the version the `secrets` block lists. For every kind the bridge
forwards into the mesh what the provider's `rules` allow, with the source
rewritten to its mesh address. The block is whole, so a provider missing from a
later pull is torn down, and a `null` block serves no provider. The control
plane delivers the block in this shape since
[plexsphere/plexsphere#1108](https://github.com/plexsphere/plexsphere/pull/1108),
and `rules` since
[plexsphere/plexsphere#1174](https://github.com/plexsphere/plexsphere/issues/1174).
A node outside bridge mode ignores the block. See
[User Access Integration](../bridge/user-access-integration.md).

A provider's `rules` says what its devices may send into the mesh and to the
bridge's own mesh address. Every rule allows the traffic to `destination_cidr`
that its `protocol` (`tcp`, `udp`, `icmp` or `any`) and, for `tcp` and `udp`,
its `ports` range match, from the device `device_id` names or, without that
member, from every device of the provider. Rule order carries no meaning, and
replies pass without a rule. The bridge judges a packet before it rewrites the
source and drops what no rule allows. `[]` allows nothing. An absent `rules`
comes from a control plane that predates the member, and the bridge forwards
that provider's traffic unfiltered, as a bridge with `policy.enabled: false`
does for every provider. `log: true` asks for the line
`device rule allowed connection` for each connection the rule allows. One rule
plexd cannot translate takes the provider down with `policy_not_applied`,
whereas a rejected `policy` block leaves the ruleset before it in force. A macOS
or Windows bridge with `policy.enabled` on serves no `tailscale` or `netbird`
provider that carries `rules`, an empty list included, and reports it `down`
with the same reason. See
[Policy and Device Traffic](../bridge/user-access-integration.md#policy-and-device-traffic).

`bridge.ingress` lists the public ingress rules of the bridge Resource, by
`slug` ascending, and carries `enabled`, the control plane's switch, which it
sends as `true` on every block. A bridge serves the rules when `enabled` is
true and its local configuration does not opt out with
[`bridge.ingress_enabled: false`](configuration.md#bridge). A block whose
`enabled` is false or absent opens no listener for a rule, and a bridge that
opts out opens none for a rule whatever the block says and reports `opted_out`
with the [ingress status report](#ingress-status). Each rule carries
`id`, `slug`, `protocol` (`tcp` or `udp`; a rule without it is a `tcp` rule),
`listen_port`, `mode` (`passthrough`, `terminate` or `acme`), an optional
`sni_host`, `targets`, one to eight entries of a `node_id`, an `address` and a
`port` in round-robin order, the deprecated `target_node_id`, `target_address`
and `target_port`, which repeat the first entry of `targets`, and a
`terminate` rule also `certificate_secret_name`, the Secret of the bridge's
Project that holds its certificate chain and key. A `terminate` or `acme` rule
may carry `conditions`, an optional `path_prefix` and at most 8 `headers` of a
`name` and a `value`, and, with a path prefix other than `/`,
`strip_path_prefix`; both members are absent on a rule without them. A
`terminate` or `acme` rule may also carry `client_auth`, whose `ca_bundle`
holds the rule's client authorities, 1 to 8 CA certificates as PEM
`CERTIFICATE` blocks, as a control plane since
[plexsphere/plexsphere#1121](https://github.com/plexsphere/plexsphere/pull/1121)
sends it; a rule without the requirement carries no member. The bridge then
completes the TLS handshake only with a client whose certificate chains to one
of them, and serves no client of a rule whose bundle it cannot build its
authorities from (see
[Client Certificates](../bridge/public-ingress.md#client-certificates)). The
block's `acme` member, present exactly when a rule has mode `acme`, carries the
`directory_url` and the
optional `contact_email` of the ACME account the `acme` rules share. The
bridge opens one TCP listener per distinct `listen_port` of the `tcp` rules,
forwards a port whose rule names no `sni_host` without reading the stream, and
routes a port whose rules name hosts by the server name of each connection's
TLS ClientHello to one of the rule's targets. It forwards each connection,
request or client flow of a rule to one target by round robin, dials the next
target when a dial fails, and passes a target whose dial failed over for 30 s
(see [Several Targets](../bridge/public-ingress.md#several-targets)). A rule
without `targets`, as a control plane older than
[plexsphere/plexsphere#1120](https://github.com/plexsphere/plexsphere/pull/1120)
sends it, is served on `target_address:target_port` as its one target. A
`passthrough` rule forwards the TLS session unchanged. A `terminate` rule ends TLS with the certificate of its Secret, which
the bridge fetches in the version the `secrets` block lists, and an `acme` rule
with a certificate the bridge obtains at `directory_url`; both forward
plaintext to the target. Rules with `conditions` share one `listen_port` and
`sni_host`: the bridge reads each request of such a host and forwards it over
HTTP/1.1 to a target of the rule whose conditions it matches (see
[Routing a Request](../bridge/public-ingress.md#routing-a-request)). A `udp`
rule is a `passthrough` rule without `sni_host`: the bridge opens one UDP socket on its `listen_port`, which may be
the port number of a `tcp` rule, and forwards the datagrams of each client
address and port on a flow of their own to the flow's target (see
[Forwarding Datagrams](../bridge/public-ingress.md#forwarding-datagrams)).
The block is whole,
so a rule missing from a later pull is removed, and a `null` block closes the
listener of every rule; a port that the desktop relay's TLS claim holds stays
open for the claim (see `bridge.desktop_relay` below). A failed bind fails the
reconcile cycle, and the next pull retries it. A node outside bridge mode
ignores the block. See [Public Ingress](../bridge/public-ingress.md).

`bridge.site_to_site` lists the site-to-site tunnels of the bridge Resource,
by `slug` ascending, and carries `enabled`, the control plane's switch, which
it sends as `true` on every block; a bridge without tunnels gets no block. A
bridge serves the tunnels when `enabled` is true and its local configuration
does not opt out with
[`bridge.site_to_site_enabled: false`](configuration.md#bridge), and reports
each tunnel's state with the
[site-to-site status report](#site-to-site-status). Each tunnel carries `id`,
`slug`, `kind` (`wireguard`, `ipsec` or `openvpn`), `remote_host`, the remote
site's host name or IP address, `remote_port` and `allowed_subnets`, the 1 to
64 networks behind the remote site. A `wireguard` tunnel also carries
`listen_port`, `remote_public_key` and an optional `auth_secret_name`, the
Secret that holds its preshared key; the bridge serves it on a WireGuard
interface of its own with the remote site as its one peer and a private key it
keeps across restarts. An `ipsec` tunnel carries `auth_secret_name`, the Secret
that holds its IKE pre-shared key, and an `openvpn` tunnel the one that holds
its static key; the bridge hands either to the host's strongSwan or to an
`openvpn` process it starts. The bridge fetches a Secret in the version the
`secrets` block lists. For every kind the bridge routes `allowed_subnets` into
the tunnel and forwards what arrives from the tunnel into the mesh with the
source rewritten to its mesh address. A Linux bridge serves all three kinds,
and a macOS or Windows bridge `wireguard` tunnels alone, where an `ipsec` or
`openvpn` tunnel that passes its checks reads `kind_not_served`.
The block is whole, so a tunnel missing from a later pull is torn down, and a
`null` block serves no tunnel. The control plane delivers the block in this
shape since
[plexsphere/plexsphere#1109](https://github.com/plexsphere/plexsphere/pull/1109).
A node outside bridge mode ignores the block. See
[Site-to-Site VPN](../bridge/site-to-site-vpn.md) and
[Tunnel Providers](../bridge/tunnel-providers.md).

`bridge.desktop_relay` names the host a bridge serves its desktop relay over
TLS under, and the ACME account it obtains the host's certificate with, as the
control plane's `NodeStateBridgeDesktopRelay`:

```json
"bridge": {
  "desktop_relay": {
    "host": "relay.example.com",
    "acme": {
      "directory_url": "https://acme-v02.api.letsencrypt.org/directory",
      "contact_email": "ops@example.com"
    }
  }
}
```

`host` is an exact DNS host name of at most 253 characters, in lowercase and
never a wildcard. `acme` is the bridge's one ACME account, with the members of
the `bridge.ingress` block's `acme` and equal to it when both are present; the
control plane leaves it out when no directory resolves. The relay over UDP
needs no block: a bridge serves it on `bridge.desktop_relay_udp_port` whatever
the pull carries, unless
[`bridge.desktop_relay_enabled: false`](configuration.md#bridge) opts the host
out, which ignores the block too. With the block, the bridge claims the host on
the public ingress listener of `bridge.desktop_relay_tls_port`, also when
`bridge.ingress_enabled` is `false`, and orders the host's certificate through
the ACME account at once, without waiting for a client. On a port it shares
with `tcp` rules that name hosts, a ClientHello that names the relay host goes
to the relay before every rule, a wildcard rule that covers the name included.
The bridge orders it with the `acme` of the `bridge.ingress` block it last
applied when that block carries one, and with this block's otherwise; the
control plane sends both alike when the pull carries both. It reports the
relay over TLS in the `tls` member of its
[desktop relay status report](#desktop-relay-status): without either `acme`,
the member reads `certificate_not_ready` with `acme_directory_invalid`. A block
of another host starts over with the new host. An absent or `null` block, and a `null`
`bridge`, end the claim, close the connections the relay accepted under it,
take the host out of the ACME account and close the port when no ingress rule
holds it; the relay over UDP serves on. A host the claim refuses, one of a
single label or a wildcard, is not claimed and logs one Warn. For a host of a
single label the report's `tls` member names it with `certificate_not_ready`
and `acme_not_issued`, and a wildcard counts as no block. A failed
bind of the TLS port fails the reconcile cycle, and the next pull applies the
block again. A change of `host` or `acme` is bridge drift. A control plane
that predates the relay over TLS sends no block, and a node outside bridge
mode ignores it. See [The Relay over TLS](../bridge/desktop-relay.md#the-relay-over-tls).

`reachability` is the control plane's own verdict about this node, derived from
the heartbeats it has admitted. `state` is one of `healthy`, `stale`,
`unreachable`, or `never_reported`; the set is the control plane's to grow, so
plexd carries an unknown value through rather than rejecting it.
`never_reported` is the verdict a node is born with — its first heartbeat has
never been admitted — and `last_heartbeat_at` is absent for exactly as long as
that holds. `changed_at` is always present. The block is a diagnostic
projection, never desired state: plexd logs the verdict whenever it changes and
neither stores nor converges on it. The same projection is served at
`GET /v1/nodes/{node_id}/reachability`, which plexd does not call because the
pull already carries it.

`policy` is the node's merged network policy. Every rule allows the traffic
from `source_cidr` to `destination_cidr` that its `protocol` (`tcp`, `udp`,
`icmp` or `any`) and its optional `ports` range match, and rule order carries
no meaning. Both prefixes are IPv4 or both IPv6, `0.0.0.0/0` is every IPv4
address and `::/0` every IPv6 address, and `icmp` in an IPv6 rule is ICMPv6.
`log: true` asks for the rule's traffic to be logged: plexd writes the line
`policy rule allowed connection` to its own log for each connection such a
rule allows, naming the block's `revision_id` and the rule's index in `rules`,
and log forwarding carries the line to the control plane (see
[Connection logging](../networking/network-policy.md#connection-logging)).
plexd ends the ruleset with a default deny for both families, also when the
block is `null`. A rule
that still carries the `action` key of the format before
plexsphere/plexsphere#1058 is read as an allow when the value is `allow`. Any
other value, or any rule plexd cannot translate, rejects the whole revision:
the node keeps the ruleset it enforces, reports the revision as `rejected` in
its [policy status report](#policy-status), and applies it again on every pull.
plexd compares `fingerprint` byte for byte with the installed ruleset's on every
pull and never re-derives it from the rules: a block with the installed
fingerprint is not applied again. See
[Network Policy Enforcement](../networking/network-policy.md#buildfirewallrules).

`revisions` names every compiled row the block merges, one
`{policy_id, revision_id}` pair per row, in ascending `policy_id`, the order the
`fingerprint` covers. The first pair's `revision_id` equals the block's
`revision_id`. A control plane before plexsphere/plexsphere#1059 sends none.
plexd echoes the pairs of the block it applied or rejected in its
[policy status report](#policy-status) and never parses the ids.

`executions` is the delivery channel for action dispatches, and the only block
that is a delivery queue rather than desired state. It is always an array — `[]` when empty, never `null` —
ordered by `requested_at`, then `execution_id`. An entry keeps reappearing on
every pull until its execution reaches a terminal status through the
[execution callback](#action-execution-callbacks), so a consumer
must tolerate re-observing the same `execution_id`. `expires_at` is an absolute
UTC deadline, not a relative timeout; the entry carries no callback URL and no
hook checksum. A `started` entry may carry `cancel_requested_at` once an operator
cancelled its Execution; a cancel moves a `pending` or `ack` target to
`cancelled` at once, and that entry leaves the block. plexd reads the field on
its next pull and stops a run it holds: a killed hook, or a built-in that reports
the stop, is reported `cancelled`, and a run that finished first or does not
watch its context reports its real outcome. A `started` entry this process does not run is
still reported lost with `failed`, and a `pending` or `ack` entry carrying the
field is never started. See [Remote Actions and Hooks](/reference/actions/remote-actions-hooks)
for how plexd consumes it, and [Cancel](/reference/actions/remote-actions-hooks#cancel)
for what a cancelled run reports.

`sessions` carries the node's live mediated-access sessions. It is desired state
rather than a queue: an entry stands for as long as its session is valid, and its
disappearance — on revocation or hard expiry — is the teardown signal, so there is
no revocation callback to answer and no terminal status to report. A revocation
the control plane announces in a signed `session_revoked` event is normally closed by that
event first (see [SSE Event Stream](#sse-event-stream)). It is always an
array (`[]` when empty, never `null`). `kind` is one of `ssh`, `k8s`, `tcp`, or
`desktop` and selects the single member of `target`; `jti` equals `session_id` and
is carried opaquely; `expires_at` is an absolute UTC timestamp;
`idle_timeout_seconds` absent or `0` means the session has no idle window. See
[Secure Access Tunneling](/reference/networking/secure-access-tunneling) for how
plexd consumes it.

A `desktop` entry names the mode the node serves the session's attaches in:

```json
{
  "session_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2",
  "jti": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2",
  "kind": "desktop",
  "target": { "desktop": { "mode": "new_desktop", "user": "alice", "direct_path_disabled": true, "superuser_denied": true } },
  "expires_at": "2026-12-14T14:00:00Z",
  "idle_timeout_seconds": 900
}
```

`mode` is `current_screen` or `new_desktop` (see [Desktop Status](#desktop-status)).
A `new_desktop` target always carries `user`, the operating system user the new
desktop is started for, and a `current_screen` target never does. plexd reads
the mode and the user from the signed session token, not from this target, and
starts the new desktop of a `new_desktop` session as that user (see
[New desktops](../desktop/desktop-sessions.md#new-desktops)).
`approval_required` is present only when it is `true`: the person at the node
must approve a `current_screen` session before the node streams the screen. A
new desktop asks nobody, whatever the target says. The control plane
sets it when it issues the session, from the Domain's `desktop_approval_required`
setting, and signs it into the session token.
`direct_path_disabled` is likewise present only when it is `true`: the node
keeps the stream off the direct path. It offers one host candidate, on its mesh
address, asks no STUN server for itself, and sends connectivity checks only to
the mesh addresses of the bridges its
[relay offer](#get-v1-nodes-node-id-sessions-session-id-desktop-relays) names,
so the stream runs through a bridge's relay or the attach is declined with
`no_path`. The control plane sets it at issuance from the Domain's
`desktop_direct_path_disabled` setting, signs it into the session token, and
issues such a session only on a node that declared `desktop_relay`. plexd reads
it from the token it verified, as it reads the mode.
`superuser_denied` is present only when it is `true`, on a `new_desktop` target
and on the `target.ssh` of an `ssh` entry: the session may not run as an account
with user id 0, whatever its name. The control plane sets it at issuance, unless
the allowed login users that apply to the session name `root`, and a later
change of that list leaves an issued session as it was. This copy decides
nothing: plexd and its session helper read the member from the verified session
token, because the token's signature does not cover the entry, and a control
plane replica of an earlier release leaves the member out of it. A login or a
new desktop the token denies is refused (see
[Authentication](../networking/secure-access-tunneling.md#authentication) and
[Decline details](../desktop/desktop-sessions.md#decline-details)).

`signing_key` is the key the node's Domain signs event envelopes, session
tokens and state pulls with, as the "Domain signing key" section of plexsphere's agent contract
(`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere)
describes it. `key_id` is the id the key signs under and `public_key` is the
32-byte Ed25519 public key in standard base64, the encodings `POST /v1/register`
uses for `signing_key_id` and `signing_public_key`. `key_changes` lists the key
change statements that lead to the key, oldest first, at most 16, and `[]` when
there are none: each a signed envelope of type `signing_key_change` in which
the outgoing key, named by its `key_id`, signs a payload that names the
incoming key as `{"key_id": "…", "public_key": "…"}`. On a pull with a
signature, plexd walks the statements from the key it holds before it applies
anything, and refuses the pull when no path of statements reaches `key_id` or
the key reached is not `public_key` (see
[Key changes](event-verification.md#key-changes)). A node that missed more
rotations than the list holds finds no path, and needs enrolling again. The block is `null` when the
control plane cannot say: the Domain has no key yet, or the control plane could
not reach its Signing Service. plexd then keeps the key it holds, as it does when
a control plane older than the block leaves the key out; `null` never means
"drop the key". plexd reads the block on every successful pull, drift or
not. A key that differs from the one it holds goes into the verifier that checks
both [event envelopes](event-verification.md) and the tokens of ssh and desktop
sessions, replaces the current key and ends any rotation grace window, since a
node trusts exactly one key of its Domain. plexd logs it at Info as
`installed signing key from state pull` with `key_id` and `public_key`. A pulled
key that differs from the pair plexd persisted is written into the
`signing_public_key` file and `identity.json` (see
[Key Storage](key-storage.md#ed25519-signing-public-key)), so a restart starts
from it. A failed write is logged at Warn as
`signing key not persisted; retrying on the next pull` and retried on every
pull. A key plexd cannot install (an empty `key_id`, or a `public_key` that is
not 32 bytes of standard base64) changes nothing and is logged at Warn as
`signing key from state pull rejected` once, and not again until a pull carries
a different key. The block is not desired state: the differ neither stores nor
compares it. A Linux session helper that already pinned a key keeps its pin; see
[Trust anchor](../networking/secure-access-tunneling.md#trust-anchor).

`secrets` is the node's secret inventory, as the "Secret inventory" section of
plexsphere's agent contract (`docs/reference/api/plexd-agent-contract.md` in
plexsphere/plexsphere) describes it: one entry per Secret the node may read,
with its `name` and current `version`, never its value. A `name` matches
`^[a-z][a-z0-9_-]{0,62}$`, the grammar of the [secret fetch](#secrets), and a
`version` is an integer of at least 1. Entries are ordered by `name` ascending.
The control plane sends `[]` when the node may read nothing, never `null`. plexd
reads the block on every successful pull, drift or not, and replaces the secret
index that [`GET /v1/state/secrets`](nodeapi.md#get-v1-state-secrets) lists:
each entry's `name` becomes the listing's `key`, its `version` is kept, and so
is the pull's order. `[]` empties the index. A `null` value, or a key missing
because the control plane predates the block, means the control plane did not
say, and plexd keeps the index it holds. When the index changes, plexd logs
`secret index updated` at Info with `count`. plexd drops an entry whose name is
outside the grammar (`invalid name`), whose version is below 1
(`invalid version`), or whose name an earlier kept entry already has
(`duplicate name`; the first entry is kept). It logs each at Warn as
`secret inventory entry dropped` with `name`, `version` and `reason`, once, and
not again until the set of dropped entries changes.

The pull, not the `node_secrets_updated` event, writes the index. The event
carries the same full inventory, but plexd treats its payload as opaque and only
triggers a reconcile, so an event that arrives late can never roll the index
back. The cost is one extra state pull per inventory change. A failed pull
leaves the index as it is. The index holds no values:
`GET /v1/state/secrets/{key}` fetches the value live from
[`GET /v1/nodes/{node_id}/secrets/{key}`](#secrets), and a `403` or `404` there
never removes the entry from the index. Only an inventory that leaves the name
out removes it. A name granted moments ago can answer `403` for a few seconds:
the control plane writes the grant's reader tuple a few seconds after the grant,
and the pull reads the grants themselves.

`hooks` lists the published hook versions the node should run, as the
"Published hooks" section of plexsphere's agent contract
(`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere)
describes it: one entry per version a rollout assigns the node, with its `name`,
its `version` and the `checksum` of its script, never the script itself. A
`name` matches `^[a-z0-9][a-z0-9_-]{0,62}$`, a `version` is at least 1, and the
`checksum` is the SHA-256 of the script as 32 bytes of standard-padded base64.
Entries are ordered by `name` ascending. The block is the node's full desired
set, not a delta: plexd removes a hook it rolled out whose name the block no
longer lists, and `[]` removes every one. `null` means the control plane could
not compute the set; plexd then keeps every hook it installed, as it does when a
control plane older than the block leaves it out. plexd reads the block on every
successful pull, drift or not, hands it to the rollout installer, and fetches
each listed version it has not installed from
[`GET /v1/nodes/{node_id}/hooks/{name}/versions/{version}`](#get-v1-nodes-node-id-hooks-name-versions-version).
No event announces a change, so a new rollout reaches the node within one
reconcile interval, or sooner on a triggered pull. The block is not desired state
for the differ: the reconcile snapshot neither stores nor compares it. See
[Rolled-out Hooks](../actions/remote-actions-hooks.md#rolled-out-hooks).

`dns` carries the mesh DNS names and records of the node's Domain, and the
node's DNS forwarding setting, as the
"Mesh DNS names" section of plexsphere's agent contract
(`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere)
describes it. `search_domain` is the zone of the node's own Project. `zones`
lists the Domain's default domain and every Project zone, ascending. `hosts`
lists every node of the Domain, the pulling node included, each with its
`node_id`, its `fqdn` and its `mesh_ip`, ordered by `fqdn`. `records` lists
the DNS records of the Domain and of every Project, ordered by `fqdn`, then by
`type`. Each carries its `fqdn`, its `type`, one of `A`, `AAAA`, `CNAME`, `TXT`,
`SRV` and `MX`, and the members of that type: `address` for `A` and `AAAA`,
`target` for `CNAME`, `SRV` and `MX`, `priority` for `SRV` and `MX`, `weight`
and `port` for `SRV`, and `text` for `TXT`. A member the type does not take is
absent, and a `priority` or `weight` of 0 is sent as `0`. A `records` key that
is `null` or missing means the Domain has no records. `reverse_zones` lists the
`in-addr.arpa` or `ip6.arpa` zones that cover the Domain's mesh CIDR and
nothing wider. `forwarding` carries the DNS forwarding setting that applies to
the node: its Project's when the Project holds one, otherwise its Domain's,
otherwise two empty lists. `forward_zones` lists zones outside the mesh,
ascending, each with 1 to 3 `resolvers`, and `catch_all` lists 0 to 3
resolvers, which answer every name outside the mesh zones, the reverse zones
and the forward zones. A resolver is an IPv4 or IPv6 address, asked in list
order on port 53 over plain DNS. Every name is in lower case without a trailing
dot, and an empty list is `[]`. The block is the full set, not a delta: it
replaces the names and the records the node answers, and its `forwarding`
replaces the forwarding. `null`, or a key missing because the control plane
predates the block, means the control plane did not say, and plexd keeps the
names, the records and the forwarding it holds. A `forwarding` member that is
`null` or missing in a block keeps the forwarding alone, and two empty lists
end it. On Linux, macOS and Windows, a plexd whose mesh resolver
listens reads the block on every successful pull, drift or not. The resolver
answers `A`, `AAAA` and `PTR` queries for the names, and queries for the
records of all six types, on
the node's own mesh IP, port 5354 by default (on macOS on `127.0.0.1`, and on
Windows on `127.0.0.1`, port 53), and
plexd registers the zones and the search domain with systemd-resolved on the
mesh interface. The resolver
forwards a query for a name under a forward zone to the zone's resolvers, and
with a catch-all a query for any other name outside the mesh zones to the
catch-all resolvers, and relays the reply without caching it. plexd registers
the forward zones with systemd-resolved beside the mesh zones, and with a
catch-all it makes the mesh interface the host's default DNS route. On macOS
plexd writes the same zones, the search domain and the forward zones into
configd's dynamic store instead, and with a catch-all a default-resolver entry
(see [Registration on macOS](../networking/mesh-dns.md#registration-on-macos)).
On Windows plexd writes them as rules of the Name Resolution Policy Table,
from which the DNS Client (`Dnscache`) takes the server for those names, with
the search domain also on the mesh adapter's search list, and with a catch-all a
rule for every name
(see [Registration on Windows](../networking/mesh-dns.md#registration-on-windows)).
A forward zone that equals a zone or reverse zone of the block, or lies
under one, is skipped, so the mesh names always win. The resolver
follows a CNAME while its target lies under one of `zones` or `reverse_zones`,
and answers one whose target lies outside them with the CNAME alone, which
systemd-resolved follows. An answer too large for UDP is sent with TC set and
no records, so the client asks again over TCP. A pull that changes only hosts,
records or resolvers issues no call to
the system resolver, as long as the accepted forward zones stay the same
and an accepted catch-all resolver neither appears nor goes. plexd skips an
entry that breaks a rule of the contract, such as a zone under `arpa`, `local`
or `localhost`, a record of a type it does not answer, or a loopback resolver,
and logs `mesh dns skipped invalid entries` at Warn. The block is
not desired state for the differ: the reconcile snapshot neither stores nor
compares it. See [Mesh DNS](../networking/mesh-dns.md).

`failure_detection` carries the Domain's failure-detection time, as the
"Failure detection" section of plexsphere's agent contract
(`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere)
describes it. `detect_after_seconds` is a whole number of seconds from 5 to
180, and 15 for a Domain that never set it. It is how long a relayed peer may
stay silent before plexd dials the next relay of the peer's set, and how long
the path to the bridge that holds a shared subnet may stay dead before plexd
moves the subnet to the next live bridge of its entry (see `shared_subnets`
below), and the same for the border Node that holds an Area route (see `area`
below). plexd never switches the endpoint of a peer on a direct path. A plexd
whose WireGuard interface came up reads
the block on every successful pull, drift or not. No event carries a change,
so a new value reaches the node with its next pull, within one reconcile
interval (60 s by default), or sooner on a triggered pull. plexd stores the
last block a pull carried with the rest of its
[stored state](reconciliation.md#stored-state), and a start that restores that
state hands it to the WireGuard manager before the first pull, which delivers
it again. The block is
not desired state for the differ: the reconcile snapshot neither stores nor
compares it. See
[Failure detection time](../networking/wireguard.md#failure-detection-time).

plexd decodes the block leniently, so a malformed block never fails the pull
that carries the peers and the policy. `null`, or a key missing because the
control plane predates the block, means the control plane did not say: plexd
keeps the value of the last pull that carried one, and a node that never
received one keeps the built-in timing, one trial of silence and a 15 s probe,
and moves no shared subnet on its own.
A block plexd cannot decode, such as a string or a `detect_after_seconds` of
`15.5` or `"15"`, changes nothing and is logged at Warn as
`wireguard: failure detection block malformed`, once until a block decodes
again. A `detect_after_seconds` of zero or less, `{}` included, changes nothing.
A value from 1 to 4 applies 5 s, and one above 180 applies 180 s. plexd logs
each of these values at Warn as `wireguard: failure detection time out of range`
with `detect_after_seconds`, and with `applied` when it applied a bound, once
until a block carries another value. A value that changes the time in force is
logged at Info as `wireguard: failure detection time set` with `detect_after`,
`previous` and `pass`.

`shared_subnets` carries the bridges each shared site subnet of the node's
Project may be routed through, as the "Shared site subnets" section of
plexsphere's agent contract (`docs/reference/api/plexd-agent-contract.md` in
plexsphere/plexsphere) describes it. A shared site subnet is a subnet that
tunnels on two or more bridge Resources of the Project list. Each entry carries
`subnet`, in CIDR notation, and `bridges`, at most 8 node IDs, each the
`node_id` of a peer of the same pull: the carrier first, then the standbys in
the order the control plane ranks them. The block is required and never
`null`, `[]` when there is none, and its entries are sorted by address and then
by prefix length. The subnet also appears in the `routed_subnets` of the
carrier's peer entry. A subnet of the node's own tunnels gets no entry, and
neither does one whose plan holds no standby or that the plan has not ranked
yet. A node of another Project of the Domain receives `[]`. No event announces
a carrier move: the node takes the new order from its next pull.

plexd takes each shared subnet from the block, not from `routed_subnets`. An
absent key and `null` mean none, as `[]` does, and a value of another JSON type
fails the pull's decode, as a malformed `peers` does. plexd keeps the subnet on
the allowed IPs of exactly one bridge peer at a time, its holder, and starts on
the first entry of `bridges`. A pull that still lists the holder keeps the
subnet there, whichever entry is first, so a bridge that comes back stays a
standby. A pull that no longer lists the holder, or no longer names the subnet,
moves the subnet at once, to the first bridge or to the peer whose
`routed_subnets` lists it. On a node that holds a failure-detection time,
endpoint selection watches every bridge of every entry on each pass, and moves
the subnet to the next bridge whose path is alive, the first again after the
last, once the path to the holder has been dead for that time, without a pull.
With no live bridge the subnet stays. A bridge whose plexd answers the
round-trip probe is judged against the time less one pass, 14 s at the default
15 s, and any other bridge against at least 15 s: a bridge on a plexd through
v0.38.0, a plain WireGuard peer and a bridge behind a host firewall that drops
UDP port 7911 answer no round-trip probe. A node that holds no failure-detection
time, runs with `persistent_keepalive: 0s`, or whose controller cannot read
peer stats moves no subnet on its own and follows the pulls.

plexd skips an entry whose subnet is no IPv4 prefix or has host bits set,
overlaps the Domain mesh prefix, lies inside a network of one of the host's
interfaces or repeats an earlier entry, and an entry that names no bridge that
is a peer of the pull, each with a Warn. It drops a bridge that names no peer
of the pull or repeats an earlier one, and keeps at most 8. The differ compares
the block in order, the `bridges` of each entry included, so a pull that
changes only the order reaches the WireGuard handler. The holder lives in
memory only: a restarted plexd starts every shared subnet on the first bridge
again. The return path is the site's duty: the remote site answers a flow
through the tunnel it arrived on, or routes the Domain mesh CIDR into the
carrier's tunnel. plexd names the subnets it routes through each bridge in the
`shared_subnets` member of its
[handshake report](#post-v1-nodes-node-id-handshakes). No plexd release through
v0.38.0 reads the block or sends the member; such a release routes a shared
subnet through its carrier and follows a carrier move with its next pull. See
[Shared subnets](../networking/wireguard.md#shared-subnets).

`area` carries the node's Area and its routes to the other Areas, as the
"Areas" section of plexsphere's agent contract
(`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere)
describes it. `id` is the node's Area, and `border` tells whether the node is
an active border Node: a marked node whose agent declared both `area_routes`
and `area_forwarding`. `routes` holds one entry per other Area that has an
active border Node, each with its `area_id`, its `prefixes` and `via`. The
`prefixes` are the Area's address range when it has one, otherwise one host
prefix per node of that Area that is no peer, and the site subnets the node
reaches through that Area. `via` names the border Nodes to send them through,
each the `node_id` of a peer of the same pull, in one order for the whole
Domain: a node that is no border Node receives its own Area's border Nodes,
and a border Node those of the Area the route reaches. The control plane sends
the block only to a node whose latest heartbeat declared `area_routes`; every
other node, and every node of a Domain without Areas, receives `"area": null`
and every node of the Domain in `peers`. No event announces a change: the
node takes it from its next pull.

`null`, and a key a control plane that predates Areas never sends, mean the
Areas do not shape the node. Unlike `hooks` and `signing_key`, `null` is a
state here: plexd releases every Area route it programmed and stops
forwarding. A value of another JSON type fails the pull's decode, as a
malformed `peers` does. plexd keeps every prefix of a route on the allowed IPs
of exactly one entry of `via`, starting on the first one connected, or the
first while none is. It moves the prefixes to the first other live entry once
the path to the peer that has them has been dead for the failure-detection
time, and back to an earlier entry once that entry's path has been alive for
the same time, so a route settles on the first live entry, and on the first
entry while none is alive. A peer's own mesh address stays on that peer, also when a range of a
route contains it. plexd routes each prefix outside the Domain mesh prefix
through the mesh interface, as it does for `routed_subnets`, and adds no route
for a prefix inside it, which the interface address routes already. It skips a
route that repeats an earlier `area_id`, names no peer in `via` or keeps no
prefix, and a prefix that is no IPv4 prefix without host bits, is wider than
the mesh prefix, lies inside a network of one of the host's interfaces, is a
peer's host prefix, or repeats a shared subnet, a peer's routed subnet or an
earlier prefix, each with a Warn. It keeps at most 8 entries of `via`. On a
Linux node that declared `area_forwarding` and reads `border` true, plexd
forwards between its peers with the source unchanged and ahead of its own
compiled ruleset; with `border` false it forwards nothing between peers. The
differ compares the block by presence and in order, the `prefixes` and `via` of
each route included. plexd stores the block with its
[stored state](reconciliation.md#stored-state), and the holder of each route
lives in memory only. See
[Area routes](../networking/wireguard.md#area-routes).

`state_freshness` bounds how long the node acts on the desired state it holds
without a successful pull. `max_age_seconds` is the limit in whole seconds,
counted from the node's last successful pull. plexd stores the limit with its
[stored state](reconciliation.md#stored-state) and honors it in two places: a
stored state older than the limit is not restored at start, and a running node
whose last successful pull is older than the limit withdraws its peers, its
policy and its bridge block, releases its Area routes, stops forwarding between
peers, and waits behind the default deny until a pull succeeds. plexsphere/plexsphere#1177 serves the member. A control plane that
predates it sends no key, and no limit applies until a pull carries one. No
event carries a change: a new limit reaches the node with its next pull.

plexd decodes the block leniently, so a malformed block never fails the pull
that carries the peers and the policy:

- An absent key or `null` means the control plane did not say: plexd keeps the
  limit it holds, the stored one included.
- A block without `max_age_seconds`, or with `"max_age_seconds": null`,
  removes the limit, and plexd logs `state freshness limit removed` at Info.
- A whole number of 1 or more is the limit.
- A block `json.Unmarshal` refuses, such as a string or a fraction, keeps the
  limit plexd holds and is logged at Warn as `state freshness block malformed`,
  once until a block decodes again.
- A number below 1 keeps the limit plexd holds and is logged at Warn as
  `state freshness limit out of range` with `max_age_seconds`, once per run of
  the same value.

plexd applies `max(limit, 3 × reconcile interval)`, the reconcile interval in
force, `reconcile.interval` or a delivered `reconcile_interval_seconds`, and reads a value above
315,360,000 (ten years) as ten years. Under the floor, 180 s at the default
interval, a healthy node would withdraw its state between two pulls. A value
the floor raises is logged at Warn as
`state freshness limit below three reconcile intervals` with `max_age_seconds`
and `applied`, and a limit that changes what plexd applies at Info as
`state freshness limit set` with `max_age`. See
[State freshness](reconciliation.md#state-freshness).

`uplink` carries the node's uplink role and its Area's serving uplink Nodes, as the "Uplink Nodes" section of plexsphere's agent contract (`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere) describes it. `serve` is the role the node is assigned, `null` for none: the TCP `listen_port` of its listener, the `allowed_sources` that may connect (1 to 32 prefixes), the `access_keys` a client presents (at most 8, by `id` and `name`; the secret is fetched with [`GET .../access-keys/{key_id}`](#get-uplink-access-key)), and the `destinations` the listener connects to beside the control plane's own address. `uplinks` lists the Area's serving uplink Nodes, each with its `node_id`, `addresses`, `port`, `priority`, `fingerprint` and `access_key`. plexd ranks them after its direct connection or proxy and reaches the control plane through them when that fails, fetches each access key with [`GET .../access-keys/{key_id}`](#get-uplink-access-key) under the uplink Node's id, and stores the list with the keys' sealed envelopes in the [stored state](reconciliation.md#stored-state), so a restart without a direct route still finds a way out. A list it refuses, such as one with more than 16 entries, changes nothing and logs Warn `uplink: uplink Nodes not applied`. A control plane that predates the role never sends the key, and an absent key or `null` changes nothing: the node keeps the role it holds. A value of another JSON type fails the pull's decode. plexd serves the role only with `uplink.enabled: true`, applies the block on every successful pull with a dispatch handler, compares no drift, and does not store `serve` with the stored state. See [Uplink Node](../networking/uplink-node.md).

`agent_settings` carries the values of the eight agent settings the control plane delivers to the node, as the "Agent settings" section of plexsphere's [agent contract](https://github.com/plexsphere/plexsphere/blob/b6d5688149a6f30e55ad1a9b346ac5263cf0a47c/docs/reference/api/plexd-agent-contract.md#agent-settings) describes it. `revision` is required, 64 lowercase hex characters, and a member stands beside it for each key some level of the Domain sets: `log_level` (`debug`, `info`, `warn` or `error`), `heartbeat_interval_seconds` (10 to 3600), `reconcile_interval_seconds` (10 to 1200), `proxy` (`url`, `ca_bundle` and `password_id`; the password is fetched with [`GET .../proxy-passwords/{password_id}`](#get-proxy-password)), `uplink_choice` (1 to 16 node ids, which narrow and order the entries of `uplink.uplinks`), `discovery_enabled`, `stun_servers` (1 to 8 distinct `host:port` STUN servers, which replace `nat.stun_servers`) and `ntp_servers` (1 to 8 distinct NTP servers by DNS name or IP address, without a port, which the [time server](../networking/time-server.md) asks). A block of `revision` alone drops every value delivered before, and `null` keeps what the node holds. plexd applies each member over its local configuration unless the host pins the key or refuses every delivered setting, and reports what it did with [`PUT .../agent-settings-status`](#put-agent-settings-status).

plexd carries the block raw in `NodeStateSnapshot.AgentSettings`, as it carries `state_freshness`, and the agent settings manager decodes it at the end of every cycle whose fetch succeeded, in the cycle observer after the state store. A member plexd cannot use makes that one key `invalid` and never fails the pull that carries the peers and the policy. A block that is not a JSON object, or whose `revision` is not 64 lowercase hex characters, is ignored whole: plexd keeps what it holds and logs Warn `agent settings block ignored` once until a block decodes. A member outside the eight keys is ignored, and a `null` member counts as absent. plexd decodes every block it receives, also one under the revision it processed last. A change of `proxy`, `uplink_choice` or `discovery_enabled` is applied on trial and rolled back when no state pull succeeds within `agent_settings.trial_timeout`. A control plane that predates the block never sends the key, which plexd reads as `null`. See [Agent Settings](agent-settings.md).

`plexd_release` names the plexd release the control plane pins for the node and the mirror that serves it, as the "plexd release" section of plexsphere's [agent contract at `f87b3355`](https://github.com/plexsphere/plexsphere/blob/f87b3355e8e577c112a7c14ebf06140a605191ab/docs/reference/api/plexd-agent-contract.md#plexd-release) describes it: `version`, the `download_url` of the mirror without a trailing `/`, and per `platform` the `sha256` of its binary. A platform's binary is at `<download_url>/<platform>` and its Sigstore bundle at that URL plus `.sigstore.json`; the mirror needs no bearer token. The block stands for this pull alone: `null`, or a pull from a control plane that predates the block, pins no release, and plexd stores nothing of it.

plexd carries the block raw in `NodeStateSnapshot.PlexdRelease`, and the release holder's dispatch handler decodes it on every successful pull, right before the Execution dispatcher, so a `service.upgrade` Execution reads the block of the pull that carried it. A block that is not a JSON object or breaks a rule pins no release and logs Warn `plexd release block ignored` with `reason`, once until a block decodes, and never fails the pull. A version the block pins for the node's platform upgrades from the mirror without a dispatched `checksum`, over the node's path to the control plane (see [From the control plane's mirror](../actions/remote-actions-hooks.md#upgrade-from-the-mirror)).

`time_server` says whether an operator marked the node as a time server, as the "Time servers" section of plexsphere's [agent contract](https://github.com/plexsphere/plexsphere/blob/b6d5688149a6f30e55ad1a9b346ac5263cf0a47c/docs/reference/api/plexd-agent-contract.md#time-servers) describes it. The control plane sends it on every pull, never as `null`. While `serve` is `true` and a list of NTP servers is in force, plexd answers time queries at UDP port 123 on every address of the host, unless the host sets [`time_server.enabled: false`](configuration.md#time-server). On `false` it closes the port on every address but `127.0.0.1`. The mark opens no Policy and no host firewall. No event carries a change: it reaches the node with its next pull.

plexd carries the member raw in `NodeStateSnapshot.TimeServer`, and the time server's dispatch handler decodes it on every successful pull. A pull without the member, as a control plane that predates the mark sends it, and a `null` change nothing: the node keeps the mark it holds. A member that does not decode or has no `serve` keeps the mark too and logs Warn `time server: invalid time_server block, keeping the mark held`, once until one decodes, and never fails the pull. plexd compares no drift. It keeps the mark with its [stored state](reconciliation.md#the-time-server-mark-at-start), so a restarted node serves before its first pull, and the maximum age of `state_freshness` does not withdraw it. A marked node reports whether it serves with [`PUT .../time-server-status`](#put-time-server-status). See [Time Server](../networking/time-server.md).

#### Signed pull

plexd checks every state pull as the "Signed pull" section of plexsphere's
agent contract (`docs/reference/api/plexd-agent-contract.md` in
plexsphere/plexsphere) describes it, once `plexd up` has built its verifier.
Two headers carry the signature, and the body is the same bytes with or
without them:

| Header | In | Content |
|---|---|---|
| `Plexsphere-Pull-Nonce` | Request | 16 bytes from a cryptographic random source, as base64url without padding (22 characters), fresh for every pull |
| `Plexsphere-Pull-Signature` | Response | The standard base64 of the compact JSON of a signed envelope with the seven envelope members, whose `type` is `node_state`, whose `key_id` is the `signing_key.key_id` of the same body, and whose `payload` carries `node_id`, the `nonce` the request carried and `body_sha256`, the standard base64 of the SHA-256 of the body bytes with any `Content-Encoding` undone. The control plane sends it on a `200` to a node that authenticated with its NSK, whose body carries a `signing_key` |

plexd applies a pull with the header only when, in this order, the header
decodes to such an envelope, the envelope's `type` is `node_state`, the pull's
`signing_key.key_changes` lead from the key plexd holds to `signing_key`, the
envelope's `key_id` is `signing_key.key_id`, its signature verifies under that
key, and its payload names this node, the nonce sent and the hash of the body
received. `issued_at` and `scope` are compared to nothing. A pull that fails
a check is refused whole: no handler sees it, plexd keeps its state and its
key, and pulls again at its next reconcile. The reconciler logs the refusal at
Warn as `FetchState failed`, with an `error` that reads
`api: state pull refused: <reason>`. [Signed Pull](control-plane-client.md#signed-pull)
lists each check with its reason.

A pull without the header passes while plexd does not require the signature,
and its `signing_key` is installed as before. plexd requires it from its first
pull on when `POST /v1/register` answered `pull_signed: true`, and from its
first verified pull on otherwise, and keeps the requirement in `identity.json`
as `pull_signature_required`, so a restart requires it too. A node that
requires the signature refuses every answer without one, such as one from a
replica of an earlier release during a rolling update of the control plane or
from a control plane rolled back below the signature, and converges again once
a control plane that signs answers.

## Secrets

### GET /v1/nodes/{node_id}/secrets/{key}

Called on-demand when a consumer requests a secret via the Local Node API. The
local-endpoint reporters also call it to resolve their bearer token: a `403` or
`404` drops the token they cached, and every other failure keeps it. The
`{key}` is validated client-side against the name grammar
`^[a-z][a-z0-9_-]{0,62}$` **before any request is sent** — a name outside the
grammar fails locally without touching the control plane. An optional
`?version=N` query (`N` a positive integer) selects an older version; omitting it
returns the current version.

**Response** (`200 OK`) is `Content-Type: application/octet-stream`, not JSON:
the body is the raw AES-256-GCM envelope `<12-byte nonce> || <ciphertext +
16-byte GCM tag>`, opened with AES-256-GCM under the node's NSK. The ciphertext
is capped at 1 MiB (28 bytes of nonce + GCM-tag overhead on top). The metadata
rides in response headers rather than the body:

| Header | Meaning |
|---|---|
| `X-Plexsphere-Secret-Version` | Version of the returned secret (a positive integer) |
| `X-Plexsphere-Secret-KID` | Key id of the NSK the envelope was sealed under |
| `Cache-Control` | Always `no-store` — the plaintext is never cached |

**Errors** are RFC 9457 `application/problem+json` bodies with a machine-readable `code`:

| Status | Problem `code` | Meaning |
|---|---|---|
| `200 OK` | — | Encrypted secret envelope (octet-stream) |
| `401 Unauthorized` | — | Invalid node identity |
| `403 Forbidden` | `permission_denied` | Node not authorized to access this secret |
| `404 Not Found` | `secret_not_found` | Secret name does not exist |
| `404 Not Found` | `secret_version_not_found` | The requested `?version` does not exist |
| `429 Too Many Requests` | `per_node_rate_limited` | Per-node fetch rate limit; honor `Retry-After` |
| `429 Too Many Requests` | `per_domain_rate_limited` | Per-domain fetch rate limit; honor `Retry-After` |
| `500 Internal Server Error` | — | Server error |
| `501 Not Implemented` | `secrets_not_provisioned` | Secret storage is not provisioned for this node |
| `503 Service Unavailable` | `openbao_unavailable` | Secret backend temporarily unavailable |

## Published Hooks

### GET /v1/nodes/{node_id}/hooks/{name}/versions/{version} {#get-v1-nodes-node-id-hooks-name-versions-version}

Returns one published hook version, signed, with its script. plexd calls it from
the rollout installer for each version the [`hooks` block](#get-v1-nodes-node-id-state)
of the state pull lists and it has not installed, one fetch at a time, each under
a 30-second deadline. The request has no body.

`api.ControlPlane.FetchHookVersion(ctx, nodeID, name, version)` checks the name
against the grammar `^[a-z0-9][a-z0-9_-]{0,62}$` **before any request is sent**
and returns an error wrapping `api.ErrHookNameInvalid` for a name outside it. A
version below 1 returns
`api: fetch hook version "<name>": version must be >= 1, got <n>`, also without
a request. The grammar forbids every character a path escape would touch, so the
name goes into the path as it is.

**Response** (`200 OK`), a `NodeHookVersion`:

```json
{
  "envelope": {
    "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1",
    "type": "hook_version",
    "scope": "domain:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1",
    "key_id": "signing-domain-0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1-1767225600000000000",
    "issued_at": "2026-05-02T10:00:00Z",
    "payload": {
      "project_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
      "name": "backup-db",
      "version": 1,
      "checksum": "REA9yHQRkMbFu76wJTDLSMvpMnUd9WeDatQzSknU1Qg=",
      "description": "Dump the application database to /var/backups.",
      "parameters": [
        { "name": "database", "type": "string", "description": "Database to dump." }
      ],
      "timeout_seconds": 600,
      "sandbox_level": "none"
    },
    "signature": "…"
  },
  "script_base64": "IyEvYmluL3NoCnBnX2R1bXAgLUZjIGFwcCA+IC92YXIvYmFja3Vwcy9hcHAuZHVtcAo="
}
```

The envelope has the members of a [signed event envelope](event-verification.md#envelope),
with `type` `hook_version`, `id` the version id, `scope` the Domain of the hook's
Project, and `issued_at` the instant the version was signed. Its payload is a
`HookVersionPayload`: `project_id`, `name`, `version`, `checksum` in the encoding
of the pull entry's, and `sandbox_level`, always, and `description`,
`parameters` and `timeout_seconds` only when the version declares them. The
script sits outside the envelope, so the signature covers its checksum rather
than its bytes. See [API Types](api-types.md#published-hooks).

The body, decompressed first when the response is gzip-encoded, is capped at
4 MiB: a larger body returns
`api: hook version response exceeds the 4 MiB cap`, a gzip body that inflates
past the cap included. A body that does not
decode returns `api: decode hook version: <cause>`. `FetchHookVersion` verifies
nothing. The installer checks the envelope type, the pair in the payload, the
signature with `VerifySignature`, which has no freshness window because
`issued_at` can lie days back, and the script's SHA-256 against the payload's and
the pull entry's checksum, before it writes anything; see
[Verification](../actions/remote-actions-hooks.md#verification).

**Errors** are RFC 9457 `application/problem+json` bodies with a machine-readable
`code`. `FetchHookVersion` returns each as an `*api.APIError`, and the installer
reports every failure the same way:

| Status | Problem `code` | Meaning | plexd behavior |
|---|---|---|---|
| `200 OK` | — | The version, as above | Verified and installed, or reported `verification_failed` or `install_failed` |
| `401 Unauthorized` | `nsk_invalid`, `nsk_revoked` | The NSK does not resolve or is revoked | Reported `fetch_failed` with the error, less its `correlation_id`, as its detail, `actions: rollout: fetch failed` logged at Warn, and fetched again on the next pass |
| `403 Forbidden` | `node_id_mismatch` | The NSK belongs to another node than the path | As for `401` |
| `404 Not Found` | `hook_not_assigned` | The node's desired set does not list this version of this hook, as when the node's last pull predates a rollout change | As for `401`. The next pull lists the version the rollout now names |
| `500 Internal Server Error` | `hook_version_signature_invalid` | The stored version was changed after it was published, so its signature no longer verifies; a retry gets the same answer | As for `401` |
| `501 Not Implemented` | `published_hooks_not_provisioned` | The control plane has not wired published hooks | As for `401` |
| `503 Service Unavailable` | `signing_unavailable` | The version has to be signed again under the Domain's active key and the Signing Service cannot be reached | As for `401` |

A transport error and the 30-second deadline are reported as `fetch_failed` too.
There is no backoff of its own: a pass runs on each successful pull that carries
a non-null block, and each pass fetches each listed version that is not
installed once.

## Reports

The node publishes local report entries to the control plane one key at a time.
The Local Node API's per-key syncer flushes dirty keys in ascending order,
debounced (default 5s) to coalesce bursts. `{key}` follows the grammar
`^[a-z][a-z0-9._-]{0,127}$`, and the serialized `value` is capped at 4096 bytes.

### PUT /v1/nodes/{node_id}/state/reports/{key}

Upserts the report stored under `{key}`.

**Request body:**

```json
{
  "value": "{\"status\":\"healthy\",\"checked_at\":\"2025-01-15T10:30:00Z\"}",
  "workload_tag": "web"
}
```

- `value` — the opaque report payload; at most 4096 bytes.
- `workload_tag` — optional; attributes the report to a workload.

**Response** (`200 OK`):

```json
{
  "accepted_at": "2025-01-15T10:30:00Z",
  "key": "app-health"
}
```

| Status | Problem `code` | Meaning |
|---|---|---|
| `200 OK` | — | Report upserted |
| `400 Bad Request` | `invalid_report` | Key is outside the grammar, the body is malformed, or `value` exceeds 4096 bytes |
| `401 Unauthorized` | — | Invalid node identity |
| `501 Not Implemented` | `reports_not_provisioned` | State reports are not provisioned; the node suppresses report sync for 5 minutes |

### DELETE /v1/nodes/{node_id}/state/reports/{key}

Removes the report stored under `{key}`.

| Status | Problem `code` | Meaning |
|---|---|---|
| `204 No Content` | — | Report deleted |
| `400 Bad Request` | `invalid_report` | Key is outside the grammar |
| `404 Not Found` | `report_not_found` | No report exists for this key (the syncer treats this as success) |
| `501 Not Implemented` | `reports_not_provisioned` | State reports are not provisioned; the node suppresses report sync for 5 minutes |

## Action Execution Callbacks

### POST /v1/nodes/{node_id}/executions/{execution_id}

A single callback advances an execution through a closed state machine, posted
once per transition. The edge roster is closed and a terminal status is reachable
**only from `started`**:

![The callback states of an action execution. An execution starts at pending, moves to ack and then to started. From started it moves to one of three terminal states: succeeded, failed or cancelled. Started also has a transition back to itself, used only to declare an over-ceiling output size.](../../diagrams/core-execution-callback-states.svg)

- `pending` — the status a freshly dispatched entry carries in the `executions`
  block. It is never reported by a node.
- `ack` — sent when the node picks up an entry the pull reports as `pending`; it
  opens the invocation. An entry the pull already reports at `ack` is **not**
  re-acked — repeating a recorded transition is answered `409`.
- `started` — sent when the action begins running.
- `succeeded` | `failed` | `cancelled` — the terminal callback.

`ack → failed` and `ack → cancelled` are **not** legal edges. A node that refuses
to run an action (unknown action, actions disabled) therefore walks every
remaining legal edge before failing it — three callbacks for a `pending` entry
(`ack` → `started` → `failed`), two for an `ack` entry, one for a `started` entry.

Local backpressure — shutting down, an id already in flight, a saturated
concurrency slot — produces **no callback at all**: the entry stays in the
`executions` block and the next pull redelivers it.

When a callback is refused with `403` or `409`, plexd stops without running or
terminal-reporting the execution; other callback errors are logged and tolerated.

**Request body** (`ack`):

```json
{ "status": "ack" }
```

**Response** (`200 OK`) carries the new invocation status:

```json
{ "status": "ack" }
```

**Request body** (terminal `succeeded` with inline output). Output at most 16 KiB
travels base64-encoded in `output.inline`; `exit_code` is an explicit number:

```json
{
  "status": "succeeded",
  "exit_code": 0,
  "output": { "inline": "aGVsbG8gd29ybGQK" }
}
```

**Request body** (terminal `failed` for a rejected action):

```json
{ "status": "failed", "error": "unknown_action" }
```

**Errors** are RFC 9457 `application/problem+json` bodies with a machine-readable `code`:

| Status | Problem `code` | Meaning | plexd behavior |
|---|---|---|---|
| `200 OK` | — | Callback accepted; body carries the new status | — |
| `400 Bad Request` | `malformed_execution_callback` | Unreadable/strict-decode failure, status outside the reportable set, non-base64 inline output, or an `object_key`/`sha256` that does not match a received upload | Logged, tolerated |
| `403 Forbidden` | `nsk_node_mismatch` | Callback targets a node other than the caller's identity | Abort |
| `409 Conflict` | `invalid_state_transition` | Illegal lifecycle advance | Abort |
| `409 Conflict` | `execution_already_terminal` | Callback on an already-settled invocation | Abort |
| `413 Payload Too Large` | `inline_output_too_large` | `output.inline` decodes to more than 16 KiB | Logged, tolerated |

#### Over-ceiling output: declare, upload, reference

Output larger than 16 KiB does not travel inline. Instead the node re-posts
`started` declaring the byte count, uploads the raw bytes to a presigned URL, and
references the object on the terminal callback.

**Declaring callback** — re-post `started` with `declared_output_bytes`:

```json
{ "status": "started", "declared_output_bytes": 524288 }
```

**Response** (`200 OK`) carries a one-time presigned PUT URL. The node derives the
object key from the URL path:

```json
{
  "status": "started",
  "output_upload_url": "https://blob.plexsphere.com/exec-output/exec_a1b2c3d4?token=b1c2d3e4"
}
```

The node then `PUT`s the raw bytes to `output_upload_url` with
`Content-Type: application/octet-stream` and **no** bearer token — the presigned
URL carries its own authentication. That upload responds `404` for an unknown or
expired token, `409` if the URL has already been used, and `413` if the body
exceeds the declared size.

The node rejects an `output_upload_url` whose scheme is weaker than the
configured control-plane base URL, and does not follow redirects on the upload —
the body is captured action output and must not be re-sent in the clear or to a
host the control plane did not name directly.

**Terminal callback** — reference the uploaded object by key and lowercase-hex
SHA-256:

```json
{
  "status": "succeeded",
  "exit_code": 0,
  "output": {
    "object_key": "exec-output/exec_a1b2c3d4",
    "sha256": "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
  }
}
```

If any step of the upload leg fails, plexd falls back to truncated inline output
on the terminal callback.

## Session Activity

### POST /v1/nodes/{node_id}/sessions/{session_id}

A one-of activity record carrying exactly one of `ssh`, `k8s`, `tcp`, or
`desktop`. plexd emits `tcp` rows for a tcp session: a `session_started` row when
the listener comes up, `session_active` rows while the tunnel forwards bytes, and
a `session_ended` row on close. It emits `ssh` rows for an ssh session, served on
Linux and macOS: the two lifecycle rows, `session_started` and `session_ended`,
with no `session_active` row, plus two command rows around every `exec`. It emits `desktop` rows for a desktop session, served on
Linux on amd64 and arm64: the two lifecycle rows, `session_active` rows while
viewer input arrives, and a row for each stream that comes up or ends and for
each attach it declines. It emits no `k8s` rows.

**Request body** (tcp `session_started`). `listener_endpoint` is the address the node
actually bound, so the control plane has somewhere to send the operator; it is
set on started rows only:

```json
{
  "tcp": {
    "phase": "session_started",
    "target_host": "10.99.0.2",
    "target_port": 22,
    "listener_endpoint": "10.99.0.1:34567"
  }
}
```

**Request body** (tcp `session_ended`). `bytes_in` (operator→target) and `bytes_out`
(target→operator) are explicit, present even when `0`; `terminated_by` is one of
`ttl_expired`, `idle_timeout`, `operator_revoke`, or `plexd_close`. plexd sends
`operator_revoke` only for a session it closed because a verified
`session_revoked` event named it with an operator-driven `revoke_reason`
(`operator_request`, `policy_violation`, `identity_compromise`, or
`resource_decommissioned`) or with an empty or unrecognised one; the event's
`ttl_expired` and `idle_timeout` reasons are reported as `ttl_expired` and
`idle_timeout`. A revocation without the event reaches the node as the absence
of its entry, which is indistinguishable from a control plane that failed to
serve the block, so a drained entry is reported as `plexd_close`, also when a
pull drains it before the event arrives (the late event then finds no live
session to close):

```json
{
  "tcp": {
    "phase": "session_ended",
    "target_host": "10.99.0.2",
    "target_port": 22,
    "bytes_in": 4096,
    "bytes_out": 8192,
    "terminated_by": "plexd_close"
  }
}
```

**Request body** (tcp `session_active`). The row carries `phase` alone and says
that the tunnel forwarded bytes since the node's previous `session_active` row.
plexd posts the first one as soon as a byte crosses after an interval without a
row, then one at the end of each interval in which bytes crossed, and none once a
whole interval passed without a byte. The interval is
`min(60 s, idle_timeout_seconds / 4)`, or 60 s for an entry whose
`idle_timeout_seconds` is `0`. On a live session the control plane advances the
session's `last_active_at` and appends no row to its activity log (see
[Activity Reports](../networking/secure-access-tunneling.md#activity-reports)):

```json
{"tcp": {"phase": "session_active"}}
```

**Request body** (ssh `session_started` and `session_ended`). A lifecycle row
carries no command fields and no byte counters. An ssh session binds no
listener, so its started row carries no `listener_endpoint` and means the session
is ready to serve the connections the control plane asks for (see
[below](#get-v1-nodes-node-id-sessions-session-id-connections-connection-id));
the control plane still admits the started row with an endpoint that older
agents post:

```json
{"ssh": {"phase": "session_started"}}
```

```json
{"ssh": {"phase": "session_ended", "terminated_by": "idle_timeout"}}
```

**Request body** (ssh command rows). An `exec` fails closed: plexd posts the
first row before the command runs and runs it only once the row is accepted, and
the second once the command exited. Times are UTC:

```json
{"ssh": {"command": "uptime", "started_at": "2026-09-24T08:00:00Z"}}
```

```json
{
  "ssh": {
    "command": "uptime",
    "exit_code": 0,
    "started_at": "2026-09-24T08:00:00Z",
    "completed_at": "2026-09-24T08:00:03Z"
  }
}
```

**Request body** (desktop rows). A row never carries the picture or the input,
and no `listener_endpoint`, because a desktop session binds no listener. The six
phases:

| Phase | Row | plexd posts it |
|---|---|---|
| `session_started` | `{"desktop":{"phase":"session_started"}}` | once the session is ready to serve the attaches the control plane asks for |
| `session_active` | `{"desktop":{"phase":"session_active"}}` | while viewer input arrives, at the interval of the tcp row above |
| `stream_started` | `{"desktop":{"phase":"stream_started","path":"direct"}}` | when a stream comes up, with the `path` it runs over |
| `stream_ended` | `{"desktop":{"phase":"stream_ended"}}` | when the session is left without a stream |
| `session_declined` | `{"desktop":{"phase":"session_declined","decline_reason":"approval_refused"}}` | when it serves no stream for an attach |
| `session_ended` | `{"desktop":{"phase":"session_ended","terminated_by":"idle_timeout"}}` | when it stops serving the session |

- `path` is required on `stream_started` and refused on every other phase.
  `direct` is a peer-to-peer WebRTC connection between the viewer and the node
  with nothing relaying it, and `relay` runs through the relay of a bridge of
  the session's Domain.
- `relay_node_id` is required on `stream_started` with the path `relay`, and
  refused with `direct` and on every other phase. plexd names `relay` with the
  `node_id` of the relay offer entry whose bridge's mesh address the remote
  candidate of the selected candidate pair sits at. A relayed remote candidate
  at an address of no known bridge names the first entry whose bridge's mesh
  address the node does not know, or reports `direct` when the node knows them
  all, in both cases with one Warn:

  ```json
  {"desktop":{"phase":"stream_started","path":"relay","relay_node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1"}}
  ```

- `decline_reason` is required on `session_declined`, and `decline_detail` may
  add free text for the operator: at most 256 characters of UTF-8 without control
  characters, newline and tab included. Both are refused on every other phase.
  [API Types](api-types.md#sessions) lists the eleven reasons under
  **DesktopDecline constants**. `no_path` carries one of three details:
  `no bridge relays` and `relay offer unavailable`, sent before `ready` and in
  its place when the target carries `direct_path_disabled` and the attach holds
  no offer entry, and `no candidate pair connected`, sent after `ready` when
  ICE failed or was still checking at the 30 s limit, and before it when the
  target carries `direct_path_disabled` and plexd could not open its socket on
  the mesh address. A control plane that
  predates the relay refuses a `no_path` row with
  `400 invalid_session_activity`.
- `terminated_by` belongs to `session_ended` alone and takes the four values of
  the tcp row, chosen by the same rules.

Only viewer input counts as activity: a message on the stream's `input` channel
or a clipboard text from the viewer. A picture that changes does not, so a
session with an idle window whose viewer does nothing ends with `idle_timeout`.

A later attach takes a running stream over. plexd then posts `stream_started` for
the new stream and no `stream_ended` for the old one, and the control plane
overwrites the stream it records. When a session closes while its stream runs,
plexd posts `session_ended` alone, which clears the recorded stream as
`stream_ended` does. plexd posts each stream and decline row once and in order;
it logs a row the control plane does not accept, and the stream keeps running.

On a node that opted out of desktop sessions plexd starts no session for a
`desktop` entry and posts no `session_started` row. It posts one
`session_declined` row with `turned_off` for the entry, however many pulls carry
it, and one more for each later attach.

| Response | Meaning |
|---|---|
| `204 No Content` | Activity record accepted |
| `400 Bad Request` (`malformed_session_activity`) | Body is unreadable, fails strict decoding, violates the one-of contract, mixes the ssh lifecycle and command shapes, or populates a member other than the session's kind |
| `400 Bad Request` (`invalid_session_activity`) | A desktop row breaks a rule of its phase: an unknown phase, a member missing from its phase or sent on another, a value outside the ones above, or a `relay_node_id` that names no bridge node of the session's Domain |
| `400 Bad Request` (`malformed_session_activity_request`) | The body of a desktop row passes 8 KiB, or carries a `relay_node_id` that is no UUID |
| `403 Forbidden` (`nsk_node_mismatch`) | Record targets a node other than the caller's identity |
| `404 Not Found` (`session_not_found`) | No session resolves for this node and session id |
| `409 Conflict` (`session_already_revoked`) | The session has been revoked, and the row is not the one `session_ended` row such a session still records (see below) |
| `409 Conflict` (`session_expired`) | The session's `expires_at` has lapsed, and the row is not the one `session_ended` row such a session still records (see below) |

The two `409` answers are terminal states of the session: neither goes back to
live. A revoked or expired ssh, tcp or desktop session still records one row: the
`session_ended` row that closes its current `session_started` row, reported in
the member its kind calls for, is accepted with `204`. Every other row on such a
session, a second `session_ended` row included, is a `409`. plexd classifies them
with `api.IsSessionRevokedOrExpired` and reads them as the drain signal rather
than as a retryable error — a `session_started` row answered this way is settled instead
of re-posted, and a `session_ended` row answered this way is logged at Warn
carrying its `terminated_by` and, for a `tcp` row, the byte counters it failed to
deliver. A close caused by a drain or by a
`session_revoked` event posts its `session_ended` row into a session the control
plane already holds as revoked or expired, so that row is normally accepted. A
`409` to it means that end is already recorded, or that the control plane
predates
[plexsphere/plexsphere#931](https://github.com/plexsphere/plexsphere/issues/931)
and refuses every row on a revoked or expired session. The answer never closes a
session: the teardown stays with the `sessions` block drain (or a verified
`session_revoked` event), and while the block keeps carrying an entry answered
this way, every pull warns that its listener is still forwarding. On an ssh command
row that precedes an `exec` the answer means the command does not run, and it
closes the client's connection.

The `404` is not classified with them. It is the `sessions` block and the session
store disagreeing — two separate reads, so a lagging replica, a session record
written after the block was rendered, or a failover window all produce it — and
the entry standing in the block is the control plane still asking for the
session. It therefore keeps the ordinary handling, as every other answer does: a
started row is re-posted on the next pull and an ended row is logged at Error and
dropped.

A tcp or desktop `session_active` row is posted by the session's own reporter,
not by the pull, and plexd reads each answer to it this way: `204` means the row
is recorded; a `409` `session_already_revoked` or `session_expired` stops the
session's reports; a `400`, which a control plane that predates the row answers
as `400 invalid_session_activity`, is warned about once per session and not
retried, though later bytes or viewer input still post; every other answer, a
`401 nsk_invalid`, the `404`, a `5xx`, a transport error or a timeout among them,
is retried at the end of the interval. None of them closes the session.

### GET /v1/nodes/{node_id}/sessions/{session_id}/connections/{connection_id} {#get-v1-nodes-node-id-sessions-session-id-connections-connection-id}

The connection a verified `session_connect` event asks the node to open for one
of its ssh or desktop sessions, as plexsphere/plexsphere#928 defines it.
`{session_id}` and `{connection_id}` are the event payload's members,
path-escaped. The request is a WebSocket upgrade (RFC 6455) with no body, sent
over HTTP/1.1 through the same client, TLS settings and base URL as every other
call, with
`Authorization: Bearer <NSK bearer>` and `User-Agent: plexd/<version>`.
Compression is off. The control plane splices the client that attached to the
session onto the socket. For an ssh session each binary message carries raw SSH
bytes in either direction, so SSH runs end to end between the client and plexd.

For a desktop session the connection carries the negotiation that sets up the
stream, and never the stream itself. The stream runs directly or through a
bridge's relay, and never through the control plane. Each negotiation message is one UTF-8 JSON object on
one line, at most 65,536 bytes including its newline. The line is the unit, not
the WebSocket message: a line may span several binary messages, and plexd reads
it across them. The viewer's first line, `hello`, carries the session token, so
the control plane logs none of the lines and plexd never logs the token. The
control plane relays at most 262,144 bytes in each direction and closes the
connection past that. Either side may close it once the stream is up, and the
stream goes on. On a node that opted out of desktop sessions plexd still opens
the connection, reads `hello` and declines the attach with `turned_off`.

The control plane pings the connection every 30 s. plexd answers the pings and
does not count them as session activity, so they cannot hold an idle session
open. A text message closes the connection with status `1003`, a close with
`1000` or `1001` ends it normally. plexd closes its side with `1000` when it
can: it cancels a read in flight first, which closes the socket, so the control
plane may see the connection end without a close frame.

plexd does not judge `expires_at` against its own clock: the envelope verifier
admits envelopes up to 5 minutes off while the control plane waits seconds for
the connection, so a node clock slightly ahead would drop every request. The
control plane refuses a connection that comes too late with the `404`. A failed
open is not retried, because each attach mints a new `connection_id`.
A refused upgrade is returned as an `*APIError` carrying the status and the
problem `code`, read from the first 1024 bytes of the body, and plexd logs it at
Warn (`session connection to the control plane failed`).

| Response | Meaning |
|---|---|
| `101 Switching Protocols` | Connection accepted; the WebSocket carries the SSH bytes of an ssh session, or the negotiation of a desktop session, until either side closes it |
| `401 Unauthorized` | Invalid node identity |
| `403 Forbidden` (`nsk_node_mismatch`) | The path names a node other than the caller's identity |
| `404 Not Found` (`session_connection_not_found`) | No pending connection with this id for this node's session: unknown, minted for another session, already opened, or past its `expires_at` |
| `409 Conflict` (`session_not_active`) | The session is no longer active |
| `426 Upgrade Required` (`upgrade_required`) | The request is not a WebSocket upgrade |
| `501 Not Implemented` (`access_attach_not_provisioned`) | The control plane does not serve session connections |
| `502 Bad Gateway` (`session_connection_forward_failed`) | The control plane could not forward the connection to the replica the client is attached to |

### GET /v1/nodes/{node_id}/sessions/{session_id}/desktop-relays {#get-v1-nodes-node-id-sessions-session-id-desktop-relays}

The relay offer of a desktop session: the bridges of the session's Domain whose
relay may carry the stream to this node, each with its TURN URLs, a username
and a credential its relay checks alone. plexd fetches it once per attach of a
desktop session it serves, on a node that declares `desktop_relay` (Linux on
amd64 or arm64, desktop sessions allowed, WireGuard up), after it accepted the
session token of `hello` and opened the screen, which includes the approval of
a session with `approval_required`, and before it sends `ready`. The request
carries no body, and `{session_id}` is path-escaped. plexsphere's agent contract
(`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere)
describes it in "The relay offer" and derives the credential in "The relay
credential".

**Response** (`200 OK`, `DesktopRelayOfferResponse`):

```json
{
  "relays": [
    {
      "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1",
      "urls": ["turn:203.0.113.50:3478?transport=udp", "turn:[2001:db8::50]:3478?transport=udp", "turns:relay.example.com:443?transport=tcp"],
      "username": "1:1797689600:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0",
      "credential": "iigpBjTtX3jwsoTyo7W9QzTq+WVX46JabqXrXZQ6voI="
    }
  ]
}
```

- `relays`: at most 2 entries, `[]` when no bridge relays the stream at that
  moment. The control plane never sends it as `null`; plexd reads a `null` or
  an absent member as `[]`.
- `node_id`: the bridge's node, a peer of the calling node in its pull. plexd
  finds the bridge's mesh address among the peers of its last pull, and names
  the entry with it in `relay_node_id`.
- `urls`: one `turn:` URL with `?transport=udp` per address of the bridge's
  public address, IPv4 first and IPv6 in brackets, and, while the bridge
  serves the relay over TLS, one `turns:` URL with `?transport=tcp` as the
  last; at most three.
- `username`: `1:<expiry>:<session id>:<target node id>`, the same for every
  entry of one offer. TURN sends it in the clear.
- `credential`: the TURN password of `username` at this bridge, its own for
  every entry, a bearer secret until the session's expiry.

plexd drops an entry without `node_id`, `urls`, `username` or `credential`
with one Warn, `desktop relay offer entry dropped`, that names the missing
member and holds no credential; an offer left empty this way counts as
`relays: []`. It ignores a member of an entry it does not know. Once it opened
a socket on its mesh address, it hands each entry on to the viewer as one entry
of `ready`'s `ice_servers`, after the node's STUN servers, with every URL
unchanged, a `turns:` URL included, and lists `relay` in `paths`. Neither the
client nor the session logs the body: `DesktopRelayOfferResponse` and
`DesktopRelayOffer` print without the credential (see
[API Types](api-types.md#desktop-relay-offer)).

**Answers.** Each request ends after 5 s at the latest. plexd reads every
answer but `200` as an attach without an offer, and asks again once only after
a transport error, its own 5 s timeout included, or a `5xx` other than `501`:

| Status | Problem `code` | Meaning | plexd behavior |
|---|---|---|---|
| `200 OK` | — | The offer, `[]` when no bridge relays the stream | Hands each usable entry on in `ready`; logged at Debug as `desktop relay offer fetched` |
| `400 Bad Request` | `invalid_session_id` | The path's `session_id` is the zero UUID | Goes on without an offer after one request |
| `401 Unauthorized` | `unauthorized`, `nsk_invalid`, `nsk_revoked` | NSK bearer credential missing, invalid, or revoked | Goes on without an offer after one request |
| `403 Forbidden` | `node_id_mismatch` | The NSK belongs to a different node than the path | Goes on without an offer after one request |
| `404 Not Found` | `session_not_found` | No `desktop` session of this node resolves for the id | Goes on without an offer after one request |
| `404 Not Found` | any other, or none | A control plane that predates the offer | Goes on without an offer after one request |
| `409 Conflict` | `session_already_revoked` | The session is revoked or expired | Goes on without an offer after one request; the revocation reaches the session through the pull and `session_revoked` |
| `500 Internal Server Error` | `internal` | The offer could not be read | Asks once more, and goes on without an offer when that fails too |
| `501 Not Implemented` | `desktop_relays_not_provisioned` | The deployment has not wired the offer | Goes on without an offer after one request |

A `502`, `503` or `504` from a gateway in front of the control plane is asked
again as a `500` is. A request the client holds back because the heartbeat
parked the agent on a refused credential is not asked again. A fetch that ends
without an offer is logged at Debug as `desktop relay offer unavailable`, with
the number of requests and the error.

An attach without an offer goes on as with an empty one: `ready` lists no
`relay` in `paths`. With `direct_path_disabled` it is declined with `no_path`
in place of `ready`: with the detail `no bridge relays` after `relays: []`, an
answered offer without a usable entry included, and with `relay offer
unavailable` after any other answer (see
[Decline details](../desktop/desktop-sessions.md#decline-details)).

## Observability

All three ingest endpoints stamp an `X-Plexsphere-Sent-At` header (RFC 3339,
nanosecond precision, UTC) and gzip the request body when it exceeds 1 KiB
(`Content-Encoding: gzip`). Success is `202 Accepted` with an `IngestReceipt`
(`{ "accepted_at", "records" }`).

### POST /v1/nodes/{node_id}/metrics

`Content-Type: application/json` — a JSON array of `MetricSample`.

```json
[
  {
    "group": "node_resources",
    "name": "cpu_usage_percent",
    "value": 23.5,
    "timestamp": "2025-01-15T10:30:00Z"
  },
  {
    "group": "tunnel_health",
    "name": "rx_bytes",
    "value": 524288,
    "labels": { "peer_id": "n_peer456" },
    "timestamp": "2025-01-15T10:30:00Z"
  }
]
```

### POST /v1/nodes/{node_id}/logs

`Content-Type: application/x-ndjson` — one `LogLine` per line.

```
{"severity":"info","unit":"plexd","hostname":"web-01","message":"reconciliation completed, 0 drifts corrected","timestamp":"2025-01-15T10:30:00.123Z"}
{"severity":"info","unit":"sshd","hostname":"web-01","message":"Accepted publickey for admin","timestamp":"2025-01-15T10:30:01.456Z"}
```

### POST /v1/nodes/{node_id}/audit

`Content-Type: application/x-ndjson` — one `AuditEvent` per line.

```
{"source":"auditd","action":"open","outcome":"failure","timestamp":"2025-01-15T10:30:00.456Z"}
{"source":"k8s","action":"create","outcome":"success","timestamp":"2025-01-15T10:30:01.789Z"}
```

**Response** (`202 Accepted`):

```json
{ "accepted_at": "2025-01-15T10:30:00.123456789Z", "records": 2 }
```

**Errors** are RFC 9457 `application/problem+json` bodies with a machine-readable `code`:

| Status | Problem `code` | Meaning |
|---|---|---|
| `202 Accepted` | — | Batch accepted; body is an `IngestReceipt` |
| `400 Bad Request` | `ingest_batch_malformed` | Body is not a well-formed batch, or a record fails the group/severity/source enum, required-field, or zero-timestamp checks |
| `400 Bad Request` | `ingest_sent_at_invalid` | `X-Plexsphere-Sent-At` missing or not an RFC 3339 timestamp |
| `401 Unauthorized` | — | Invalid node identity |
| `413 Payload Too Large` | — | Batch exceeds server-side size limit |
| `415 Unsupported Media Type` | `ingest_encoding_unsupported` | `Content-Encoding` other than `gzip` or `identity` |
| `429 Too Many Requests` | — | Rate limit exceeded, retry with backoff |
| `501 Not Implemented` | `observability_ingest_not_provisioned` | Observability ingest is not provisioned; the node drops the batch |
